// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package transpiler

import (
	"fmt"
	"math"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func (t *Transpiler) validateMLAggsDepthR71(name string, spec esast.AggSpec, nctx *nestedCtx) {
	if t == nil || t.searchErr != nil {
		return
	}
	if spec.CategorizeText != nil && t.Schema != nil && len(t.Schema.Fields) > 0 {
		_, b := t.resolveFieldInNestedCtx(spec.CategorizeText.Field, true, nctx)
		if b.ESType == "" {
			if fp, isRT := t.runtimeFieldDefR65(spec.CategorizeText.Field); isRT {
				b.ESType = normalizeRuntimeESType(fp.Type)
			}
		}
		switch strings.ToLower(strings.TrimSpace(b.ESType)) {
		case "", "text", "keyword", "match_only_text", "constant_keyword":
		default:
			t.searchErr = fmt.Errorf("illegal_argument_exception: categorize_text agg [%s] only works on text and keyword fields, not [%s]", name, b.ESType)
			return
		}
	}
	if spec.FrequentItemSets != nil {
		if len(spec.SubAggs()) > 0 {
			t.searchErr = fmt.Errorf("aggregation_execution_exception: Aggregator [%s] of type [frequent_item_sets] cannot accept sub-aggregations", name)
			return
		}
		if t.Schema != nil && len(t.Schema.Fields) > 0 {
			for _, fld := range spec.FrequentItemSets.Fields {
				_, b := t.resolveFieldInNestedCtx(fld.Field, true, nctx)
				if b.ESType == "" {
					if fp, isRT := t.runtimeFieldDefR65(fld.Field); isRT {
						b.ESType = normalizeRuntimeESType(fp.Type)
					}
				}
				switch strings.ToLower(strings.TrimSpace(b.ESType)) {
				case "geo_point", "geo_shape", "point", "shape", "histogram",
					"aggregate_metric_double", "dense_vector", "sparse_vector",
					"rank_feature", "rank_features", "nested", "object":
					t.searchErr = fmt.Errorf("illegal_argument_exception: Field [%s] of type [%s] is not supported for aggregation [frequent_item_sets]", fld.Field, b.ESType)
					return
				}
			}
		}
		if spec.FrequentItemSets.Filter != nil {
			_ = t.CompileQuery(spec.FrequentItemSets.Filter, false, nctx)
		}
	}
}

func (t *Transpiler) compileSparseVectorQueryR71(sv *esast.SparseVectorQuerySpec, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if sv == nil || strings.TrimSpace(sv.Field) == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	resolvedField, b := t.resolveFieldInNestedCtx(sv.Field, false, nctx)
	if !t.checkFieldSearchable(resolvedField, b) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if t.Schema != nil && len(t.Schema.Fields) > 0 && b.ESType != "" && b.ESType != "sparse_vector" && b.ESType != "rank_features" {
		if t.searchErr == nil {
			if sv.QueryKind == "text_expansion" || sv.QueryKind == "weighted_tokens" {
				t.searchErr = fmt.Errorf("query_shard_exception: [%s] query failed on [%s]; [%s] is not an appropriate field type for this query", sv.QueryKind, resolvedField, b.ESType)
			} else {
				t.searchErr = fmt.Errorf("query_shard_exception: cannot execute [sparse_vector] query on [%s]; [%s] must be type [sparse_vector] but is type [%s]", resolvedField, resolvedField, b.ESType)
			}
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	weights := make(map[string]float64)
	if effToks := sv.EffectiveTokens(); len(effToks) > 0 {
		for k, w := range effToks {
			if tk := strings.TrimSpace(k); tk != "" && w > 0 && !math.IsNaN(w) && !math.IsInf(w, 0) {
				weights[tk] = w
			}
		}
	} else if qt := strings.TrimSpace(sv.EffectiveQueryText()); qt != "" {
		for _, tok := range strings.Fields(strings.ToLower(qt)) {
			weights[tok] += 1.0
		}
	}
	if len(weights) == 0 {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	toks := sortedMapKeys(weights)
	pruneEnabled := (sv.Prune != nil && *sv.Prune) || (sv.PruningConfig != nil && sv.Prune == nil)
	weightRatio := 0.4
	onlyScorePruned := false
	var explicitPruned map[string]bool
	var explicitKept map[string]bool
	hasExplicitPartition := false
	if pruneEnabled && sv.PruningConfig != nil {
		if twt, ok := parseFiniteFloatValue(sv.PruningConfig["tokens_weight_threshold"]); ok {
			weightRatio = twt
		}
		if osp, ok := normalizeBooleanQueryValue(sv.PruningConfig["only_score_pruned_tokens"]); ok {
			onlyScorePruned = osp
		}
		if rawP, hasP := sv.PruningConfig["_pruned_tokens"].(map[string]bool); hasP {
			explicitPruned = rawP
			hasExplicitPartition = true
		}
		if rawK, hasK := sv.PruningConfig["_kept_tokens"].(map[string]bool); hasK {
			explicitKept = rawK
			hasExplicitPartition = true
		}
	}

	var keptConds []string
	var prunedConds []string
	var keptScoreTerms []string
	var prunedScoreTerms []string
	for _, tok := range toks {
		w := weights[tok]
		col := t.buildSparseVectorTokenMaxWeightExprR63(resolvedField, tok, nctx)
		cond := fmt.Sprintf("(%s IS NOT NULL AND %s > 0)", col, col)
		sTerm := fmt.Sprintf("(GREATEST(COALESCE(TRY_CAST(%s AS DOUBLE), 0.0), 0.0) * %g)", col, w)

		isPruned := false
		if pruneEnabled {
			if hasExplicitPartition {
				if explicitPruned != nil && explicitPruned[tok] {
					isPruned = true
				} else if explicitKept != nil && explicitKept[tok] {
					isPruned = false
				}
			} else if w < weightRatio {
				isPruned = true
			}
		}
		if isPruned {
			prunedConds = append(prunedConds, cond)
			prunedScoreTerms = append(prunedScoreTerms, sTerm)
		} else {
			keptConds = append(keptConds, cond)
			keptScoreTerms = append(keptScoreTerms, sTerm)
		}
	}

	retrieveConds := keptConds
	effTerms := keptScoreTerms
	if pruneEnabled && onlyScorePruned {
		retrieveConds = prunedConds
		effTerms = prunedScoreTerms
	}
	if len(retrieveConds) == 0 {
		if hasExplicitPartition {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		// Legacy unit-test fallback when called standalone without proxy DF resolution.
		retrieveConds = append(append([]string(nil), keptConds...), prunedConds...)
		effTerms = append(append([]string(nil), keptScoreTerms...), prunedScoreTerms...)
	}
	whereSQL := retrieveConds[0]
	if len(retrieveConds) > 1 {
		whereSQL = "(" + strings.Join(retrieveConds, " OR ") + ")"
	}
	safeWhereSQL := whereSQL
	usesFT := false
	if sv.Filter != nil {
		fc := t.CompileQuery(sv.Filter, false, nctx)
		whereSQL = fmt.Sprintf("(%s AND (%s))", whereSQL, fc.WhereSQL)
		safeWhereSQL = fmt.Sprintf("(%s AND (%s))", safeWhereSQL, fc.EffectiveSafeWhere())
		usesFT = fc.UsesFulltextMatch
	}
	scoreSQL := "0.0"
	if inScoring && len(effTerms) > 0 {
		boost := 1.0
		if sv.Boost != nil {
			boost = *sv.Boost
		}
		if boost != 0 {
			sumExpr := effTerms[0]
			if len(effTerms) > 1 {
				sumExpr = "(" + strings.Join(effTerms, " + ") + ")"
			}
			if boost != 1.0 {
				scoreSQL = fmt.Sprintf("(%g * %s)", boost, sumExpr)
			} else {
				scoreSQL = sumExpr
			}
		}
	}
	return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: safeWhereSQL, ScoreSQL: scoreSQL, UsesFulltextMatch: usesFT}
}

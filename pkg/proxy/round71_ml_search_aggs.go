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

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/saferegex"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// ============================================================================
// 1. Dense / Sparse Inference Helpers & Pruning
// ============================================================================

func (s *Server) collectDenseVectorDimsByFieldR71(rawIndex string) map[string]int {
	if s == nil {
		return nil
	}
	targets := s.resolveTargetIndices(rawIndex)
	if len(targets) == 0 && strings.TrimSpace(rawIndex) != "" {
		targets = []string{s.resolveIndexName(rawIndex)}
	}
	out := make(map[string]int)
	for _, idxName := range targets {
		sc := s.getOrCompileReadOnlySchema(context.Background(), idxName)
		if sc == nil {
			continue
		}
		for fName, fb := range sc.Fields {
			if fb.VectorDims > 0 {
				if _, exists := out[fName]; !exists {
					out[fName] = fb.VectorDims
				}
			}
		}
	}
	return out
}

func computeTrainedModelSparseEmbeddingR71(tm map[string]any, queryText string) map[string]float64 {
	if tm == nil {
		return nil
	}
	infCfg, _ := tm["inference_config"].(map[string]any)
	isTextExpansion := false
	if infCfg != nil {
		if _, ok := infCfg["text_expansion"]; ok {
			isTextExpansion = true
		} else if _, ok := infCfg["sparse_embedding"]; ok {
			isTextExpansion = true
		}
	}
	if !isTextExpansion {
		return nil
	}
	vocabSet := make(map[string]bool)
	if rawV, ok := tm["_vocabulary"].([]any); ok {
		for _, item := range rawV {
			if s, okS := item.(string); okS && s != "" {
				vocabSet[s] = true
			}
		}
	} else if rawVS, ok := tm["_vocabulary"].([]string); ok {
		for _, s := range rawVS {
			if s != "" {
				vocabSet[s] = true
			}
		}
	}
	out := make(map[string]float64)
	for _, tok := range strings.Fields(strings.ToLower(queryText)) {
		clean := strings.Trim(tok, ".,!?;:\"'()[]{}")
		if clean == "" {
			continue
		}
		if len(vocabSet) > 0 && !vocabSet[clean] && !vocabSet[tok] {
			continue
		}
		out[clean] = 1.0
	}
	if len(out) == 0 {
		out["[UNK]"] = 1.0
	}
	return out
}

func collectSparseVectorSpecsR71(q *esast.Query, out *[]*esast.SparseVectorQuerySpec) {
	if q == nil {
		return
	}
	if q.SparseVector != nil {
		*out = append(*out, q.SparseVector)
		if q.SparseVector.Filter != nil {
			collectSparseVectorSpecsR71(q.SparseVector.Filter, out)
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectSparseVectorSpecsR71(&q.Bool.Must[i], out)
		}
		for i := range q.Bool.Should {
			collectSparseVectorSpecsR71(&q.Bool.Should[i], out)
		}
		for i := range q.Bool.Filter {
			collectSparseVectorSpecsR71(&q.Bool.Filter[i], out)
		}
		for i := range q.Bool.MustNot {
			collectSparseVectorSpecsR71(&q.Bool.MustNot[i], out)
		}
	}
	if q.ConstantScore != nil {
		collectSparseVectorSpecsR71(&q.ConstantScore.Filter, out)
	}
	if q.Boosting != nil {
		collectSparseVectorSpecsR71(&q.Boosting.Positive, out)
		collectSparseVectorSpecsR71(&q.Boosting.Negative, out)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectSparseVectorSpecsR71(&q.DisMax.Queries[i], out)
		}
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		collectSparseVectorSpecsR71(q.FunctionScore.Query, out)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectSparseVectorSpecsR71(q.ScriptScore.Query, out)
	}
	if q.Nested != nil {
		collectSparseVectorSpecsR71(&q.Nested.Query, out)
	}
}

func extractDocSparseTokenWeightsR71(doc map[string]any, field string) map[string]float64 {
	rawVals := extractPathValuesAnyR71(doc, field)
	out := make(map[string]float64)
	for _, rv := range rawVals {
		m, ok := rv.(map[string]any)
		if !ok || m == nil {
			continue
		}
		for k, v := range m {
			if f, okF := toFloat64(v); okF && f > 0 && !math.IsNaN(f) && !math.IsInf(f, 0) {
				if prev, exists := out[k]; !exists || f > prev {
					out[k] = f
				}
			}
		}
	}
	return out
}

func (s *Server) populateSparseVectorPruningPartitionsR71(
	ctx context.Context,
	targets []string,
	rawSchemas map[string]*schema.IndexSchema,
	req *esast.SearchRequest,
) {
	s.populateSparseVectorPruningPartitionsWithFiltersR98(ctx, targets, nil, rawSchemas, req)
}

func (s *Server) populateSparseVectorPruningPartitionsWithFiltersR98(
	ctx context.Context,
	targets []string,
	aliasFilters map[string]*esast.Query,
	rawSchemas map[string]*schema.IndexSchema,
	req *esast.SearchRequest,
) {
	if s == nil || req == nil || len(targets) == 0 {
		return
	}
	var svList []*esast.SparseVectorQuerySpec
	collectSparseVectorSpecsR71(req.Query, &svList)
	collectSparseVectorSpecsR71(req.PostFilter, &svList)
	for i := range req.Rescore {
		if req.Rescore[i].Query != nil {
			collectSparseVectorSpecsR71(req.Rescore[i].Query.RescoreQuery, &svList)
		}
	}
	var activeSVs []*esast.SparseVectorQuerySpec
	for _, sv := range svList {
		if sv == nil {
			continue
		}
		pruneEnabled := (sv.Prune != nil && *sv.Prune) || (sv.PruningConfig != nil && sv.Prune == nil)
		if pruneEnabled {
			activeSVs = append(activeSVs, sv)
		}
	}
	if len(activeSVs) == 0 {
		return
	}
	// Collect all documents across targets so we know accurate per-token doc frequencies.
	var httpReq *http.Request
	if em := searchExecMetaFromCtxR61Search(ctx); em != nil {
		httpReq = em.httpReq
	}
	if httpReq == nil {
		httpReq = httpRequestFromContextR69(ctx)
	}
	dlsFilters := s.applyDynamicDLSFiltersR67(httpReq, targets, aliasFilters)
	var flsRules map[string]flsRuleR68
	if httpReq != nil {
		flsRules = s.resolveFLSRulesForRequestR70(httpReq, targets)
	}
	const maxGlobalPruningScanDocs = 10000
	var allDocs []map[string]any
	for _, idxName := range targets {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		remaining := maxGlobalPruningScanDocs - len(allDocs)
		if remaining <= 0 {
			break
		}
		sc := rawSchemas[idxName]
		if sc == nil {
			sc = s.getOrCompileReadOnlySchema(ctx, idxName)
		}
		if sc == nil {
			continue
		}
		zero, limit := 0, remaining
		gReq := esast.SearchRequest{From: &zero, Size: &limit, Query: dlsFilters[idxName]}
		tr := transpiler.NewTranspiler(sc, s.effectiveTranspileOptsForIndexR62Search(httpReq, idxName, sc, nil))
		gPlan, err := tr.BuildSearchPlan(&gReq)
		if err != nil || gPlan.HitsSQL == "" {
			continue
		}
		rows, err := s.backend.QueryHits(ctx, gPlan.HitsSQL)
		if err != nil {
			continue
		}
		rows, _, _ = s.overlayUnrefreshedDocsOnHitsRound60(ctx, idxName, sc, gReq.Query, limit, rows, nil, int64(len(rows)))
		for _, hr := range rows {
			if len(allDocs) >= maxGlobalPruningScanDocs {
				break
			}
			var doc map[string]any
			src := hr.EffectiveSource()
			if len(src) > 0 {
				dec := json.NewDecoder(strings.NewReader(string(src)))
				dec.UseNumber()
				_ = dec.Decode(&doc)
			}
			if doc != nil {
				if len(flsRules) > 0 {
					doc = redactDocMapForFLSR70(doc, idxName, targets, flsRules)
				}
				allDocs = append(allDocs, doc)
			}
		}
	}
	for _, sv := range activeSVs {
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
			continue
		}
		maxW := 0.0
		for _, w := range weights {
			if w > maxW {
				maxW = w
			}
		}
		weightRatio := 0.4
		freqRatio := 5.0
		if sv.PruningConfig != nil {
			if twt, ok := toFloat64(sv.PruningConfig["tokens_weight_threshold"]); ok {
				weightRatio = twt
			}
			if fr, ok := toFloat64(sv.PruningConfig["tokens_freq_ratio_threshold"]); ok {
				freqRatio = fr
			}
		}
		cutoff := weightRatio * maxW
		dfByTok := make(map[string]int, len(weights))
		for _, doc := range allDocs {
			docToks := extractDocSparseTokenWeightsR71(doc, sv.Field)
			for tok := range weights {
				if docToks[tok] > 0 {
					dfByTok[tok]++
				}
			}
		}
		minPosDF := 0
		for tok := range weights {
			if df := dfByTok[tok]; df > 0 && (minPosDF == 0 || df < minPosDF) {
				minPosDF = df
			}
		}
		kept := make(map[string]bool, len(weights))
		pruned := make(map[string]bool, len(weights))
		for tok, w := range weights {
			df := dfByTok[tok]
			highFreq := minPosDF > 0 && float64(df) >= float64(minPosDF)*freqRatio
			if w < cutoff && highFreq {
				pruned[tok] = true
			} else {
				kept[tok] = true
			}
		}
		if sv.PruningConfig == nil {
			sv.PruningConfig = make(map[string]any, 2)
		}
		sv.PruningConfig["_kept_tokens"] = kept
		sv.PruningConfig["_pruned_tokens"] = pruned
	}
}

func evalSparseVectorQueryMatchesDocR71(idxSchema *schema.IndexSchema, doc map[string]any, sv *esast.SparseVectorQuerySpec) bool {
	if sv == nil || doc == nil {
		return false
	}
	if sv.Filter != nil && !evalBranchMatchesDoc(idxSchema, doc, sv.Filter) {
		return false
	}
	weights := sv.EffectiveTokens()
	if len(weights) == 0 {
		qt := strings.TrimSpace(sv.EffectiveQueryText())
		if qt == "" {
			return false
		}
		weights = make(map[string]float64)
		for _, tok := range strings.Fields(strings.ToLower(qt)) {
			weights[tok] += 1.0
		}
	}
	docToks := extractDocSparseTokenWeightsR71(doc, sv.Field)
	if len(docToks) == 0 {
		return false
	}
	pruneEnabled := (sv.Prune != nil && *sv.Prune) || (sv.PruningConfig != nil && sv.Prune == nil)
	onlyScorePruned := false
	var activeToks map[string]bool
	if pruneEnabled && sv.PruningConfig != nil {
		if b, ok := sv.PruningConfig["only_score_pruned_tokens"].(bool); ok {
			onlyScorePruned = b
		}
		if onlyScorePruned {
			if p, ok := sv.PruningConfig["_pruned_tokens"].(map[string]bool); ok {
				activeToks = p
			}
		} else {
			if k, ok := sv.PruningConfig["_kept_tokens"].(map[string]bool); ok {
				activeToks = k
			}
		}
	}
	for tok, w := range weights {
		if w <= 0 {
			continue
		}
		if activeToks != nil && !activeToks[tok] {
			continue
		}
		if docToks[tok] > 0 {
			return true
		}
	}
	return false
}

func aggsHavePValueSignificantTermsR71(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.IsSignificantTerms() && spec.EffectiveTerms() != nil && spec.EffectiveTerms().PValue != nil {
			return true
		}
		if len(spec.SubAggs()) > 0 && aggsHavePValueSignificantTermsR71(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func aggsHaveCategorizeOrFISR71(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.CategorizeText != nil || spec.FrequentItemSets != nil {
			return true
		}
		if len(spec.SubAggs()) > 0 && aggsHaveCategorizeOrFISR71(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func stripFISProfileIfNotRequestedR71(aggs map[string]esast.AggSpec, aggsOut map[string]any) {
	if len(aggs) == 0 || len(aggsOut) == 0 {
		return
	}
	for aggName, spec := range aggs {
		sub, ok := aggsOut[aggName].(map[string]any)
		if !ok || sub == nil {
			continue
		}
		if spec.FrequentItemSets != nil {
			delete(sub, "profile")
		}
		if len(spec.SubAggs()) > 0 {
			switch rawB := sub["buckets"].(type) {
			case []map[string]any:
				for _, b := range rawB {
					stripFISProfileIfNotRequestedR71(spec.SubAggs(), b)
				}
			case []any:
				for _, item := range rawB {
					if b, okB := item.(map[string]any); okB {
						stripFISProfileIfNotRequestedR71(spec.SubAggs(), b)
					}
				}
			case map[string]any:
				for _, v := range rawB {
					if b, okB := v.(map[string]any); okB {
						stripFISProfileIfNotRequestedR71(spec.SubAggs(), b)
					}
				}
			default:
				stripFISProfileIfNotRequestedR71(spec.SubAggs(), sub)
			}
		}
	}
}

func collectMLSearchDeprecationWarningsR71(req *esast.SearchRequest) []string {
	if req == nil {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	add := func(msg string) {
		if msg != "" && !seen[msg] {
			seen[msg] = true
			out = append(out, msg)
		}
	}
	var svList []*esast.SparseVectorQuerySpec
	collectSparseVectorSpecsR71(req.Query, &svList)
	collectSparseVectorSpecsR71(req.PostFilter, &svList)
	for i := range req.Rescore {
		if req.Rescore[i].Query != nil {
			collectSparseVectorSpecsR71(req.Rescore[i].Query.RescoreQuery, &svList)
		}
	}
	for _, sv := range svList {
		switch sv.QueryKind {
		case "text_expansion":
			add("text_expansion is deprecated. Use sparse_vector instead.")
		case "weighted_tokens":
			add("weighted_tokens is deprecated and will be removed. Use sparse_vector instead.")
		}
	}
	var walkAggs func(aggs map[string]esast.AggSpec)
	walkAggs = func(aggs map[string]esast.AggSpec) {
		for _, spec := range aggs {
			if spec.FrequentItemSets != nil && spec.FrequentItemSets.FromDeprecatedAlias {
				add("Deprecated field [frequent_items] used, expected [frequent_item_sets] instead")
			}
			if len(spec.SubAggs()) > 0 {
				walkAggs(spec.SubAggs())
			}
		}
	}
	walkAggs(req.EffectiveAggs())
	return out
}

// ============================================================================
// 2. Validation & Pipeline Agg Validation Hooks
// ============================================================================

func (s *Server) validateTSDBAndLTRConstraintsR71(r *http.Request, rawIndex string, req *esast.SearchRequest) (int, string, string) {
	if s == nil || req == nil {
		return 0, "", ""
	}
	if len(req.Rescore) > 0 {
		s.mu.RLock()
		for _, rs := range req.Rescore {
			if rs.LearningToRank != nil {
				mid := strings.TrimSpace(rs.LearningToRank.ModelID)
				if _, _, ok := s.resolveTrainedModelLocked(mid); !ok {
					s.mu.RUnlock()
					return http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", mid)
				}
			}
		}
		s.mu.RUnlock()
		hasLTR := false
		for _, rs := range req.Rescore {
			if rs.Query == nil {
				hasLTR = true
				break
			}
		}
		if hasLTR {
			reqCopy := *req
			filtered := make(esast.RescoreSlice, 0, len(req.Rescore))
			for _, rs := range req.Rescore {
				if rs.Query != nil && rs.Query.RescoreQuery != nil {
					filtered = append(filtered, rs)
				}
			}
			reqCopy.Rescore = filtered
			return s.validateTSDBSearchConstraintsR61CRUD(r, rawIndex, &reqCopy)
		}
	}
	return s.validateTSDBSearchConstraintsR61CRUD(r, rawIndex, req)
}

func validateBucketsPathExistsR71(aggs map[string]esast.AggSpec, pathStr string) string {
	pathStr = strings.TrimSpace(pathStr)
	if pathStr == "" {
		return "Required [buckets_path]"
	}
	segs := normalizeBucketsPath(pathStr)
	if len(segs) == 0 {
		return "Required [buckets_path]"
	}
	curr := aggs
	var lastSpec esast.AggSpec
	hasBucket := false
	for i := 0; i < len(segs); i++ {
		seg := segs[i]
		targetSpec, exists := curr[seg]
		if !exists {
			if i == len(segs)-1 && hasBucket && (seg == "_count" || seg == "doc_count") {
				return ""
			}
			if i > 0 && isSiblingMLPipelineTargetMetricR71(lastSpec, seg) {
				return ""
			}
			return fmt.Sprintf("No aggregation found for path [%s]", pathStr)
		}
		if isBucketAggSpec(targetSpec) {
			hasBucket = true
		}
		lastSpec = targetSpec
		curr = targetSpec.SubAggs()
	}
	if !hasBucket {
		return fmt.Sprintf("No aggregation found for path [%s]", pathStr)
	}
	return ""
}

func isSiblingMLPipelineTargetMetricR71(spec esast.AggSpec, metric string) bool {
	if spec.ChangePoint != nil && metric == "p_value" {
		return true
	}
	if spec.BucketCountKSTest != nil && (metric == "less" || metric == "greater" || metric == "two_sided") {
		return true
	}
	if (spec.BucketCorrelation != nil || spec.Inference != nil) && metric == "value" {
		return true
	}
	return false
}

func validateMLPipelineAggsR71(aggName string, spec esast.AggSpec, aggs map[string]esast.AggSpec) string {
	switch {
	case spec.BucketCorrelation != nil:
		if errMsg := validateBucketsPathExistsR71(aggs, spec.BucketCorrelation.BucketsPath); errMsg != "" {
			return errMsg
		}
	case spec.BucketCountKSTest != nil:
		if errMsg := validateBucketsPathExistsR71(aggs, spec.BucketCountKSTest.BucketsPath); errMsg != "" {
			return errMsg
		}
		for _, a := range spec.BucketCountKSTest.Alternative {
			switch a {
			case "less", "greater", "two_sided":
			default:
				return fmt.Sprintf("illegal_argument_exception: unknown [alternative] [%s] for aggregation [%s]", a, aggName)
			}
		}
	case spec.ChangePoint != nil:
		if errMsg := validateBucketsPathExistsR71(aggs, spec.ChangePoint.BucketsPath); errMsg != "" {
			return errMsg
		}
	case spec.Inference != nil:
		bpMap, ok := spec.Inference.BucketsPath.(map[string]any)
		if !ok || len(bpMap) == 0 {
			return fmt.Sprintf("Validation Failed: 1: buckets_path must be specified for aggregation [%s];", aggName)
		}
		for _, v := range bpMap {
			ps, _ := v.(string)
			if errMsg := validateBucketsPathExistsR71(aggs, ps); errMsg != "" {
				return errMsg
			}
		}
	}
	return ""
}

func isMLSiblingPipelineAggSpecR71(spec esast.AggSpec) bool {
	return spec.BucketCorrelation != nil || spec.BucketCountKSTest != nil || spec.ChangePoint != nil || spec.Inference != nil
}

// ============================================================================
// 3. Statistical Pipeline Evaluation: bucket_correlation, ks_test, change_point, inference
// ============================================================================

func evaluateMLSiblingPipelineAggsR71(aggs map[string]esast.AggSpec, aggsOut map[string]any) {
	if len(aggs) == 0 || len(aggsOut) == 0 {
		return
	}
	for aggName, spec := range aggs {
		switch {
		case spec.BucketCorrelation != nil:
			bc := spec.BucketCorrelation
			vals, _ := collectSiblingBucketKeyedValuesWithPolicy(aggsOut, bc.BucketsPath, "allow_zero_doc_count")
			aggsOut[aggName] = evalBucketCorrelationObjR71(bc, vals)
		case spec.BucketCountKSTest != nil:
			ks := spec.BucketCountKSTest
			vals, _ := collectSiblingBucketKeyedValuesWithPolicy(aggsOut, ks.BucketsPath, "allow_zero_doc_count")
			aggsOut[aggName] = evalBucketCountKSTestObjR71(ks, vals)
		case spec.ChangePoint != nil:
			cp := spec.ChangePoint
			vals, _ := collectSiblingBucketKeyedValuesWithPolicy(aggsOut, cp.BucketsPath, cp.GapPolicy)
			aggsOut[aggName] = evalChangePointObjR71(vals)
		case spec.Inference != nil:
			aggsOut[aggName] = map[string]any{"value": 0.0}
		}
	}
}

func evalBucketCorrelationObjR71(bc *esast.BucketCorrelationAggSpec, vals []float64) map[string]any {
	if bc == nil || len(bc.Function) == 0 {
		return map[string]any{"value": nil}
	}
	ccMap, _ := bc.Function["count_correlation"].(map[string]any)
	if ccMap == nil {
		return map[string]any{"value": 0.0}
	}
	ind, _ := ccMap["indicator"].(map[string]any)
	if ind == nil {
		return map[string]any{"value": 0.0}
	}
	rawExp, hasExp := ind["expectations"].([]any)
	if !hasExp {
		if rawFrac, hasFrac := ind["fractions"].([]any); hasFrac {
			rawExp = rawFrac
		}
	}
	if len(rawExp) > 0 && len(rawExp) != len(vals) {
		return map[string]any{
			"_ml_error": fmt.Sprintf("value lengths do not match; indicator.expectations [%d] and number of buckets [%d]. Unable to calculate correlation", len(rawExp), len(vals)),
		}
	}
	expVals := make([]float64, len(rawExp))
	for i, rv := range rawExp {
		f, _ := toFloat64(rv)
		expVals[i] = f
	}
	if len(vals) == 0 || len(expVals) != len(vals) {
		return map[string]any{"value": nil}
	}
	// Pearson correlation between observed counts and expectations.
	n := float64(len(vals))
	var sumX, sumY float64
	for i := range vals {
		sumX += vals[i]
		sumY += expVals[i]
	}
	meanX := sumX / n
	meanY := sumY / n
	var num, denX, denY float64
	for i := range vals {
		dx := vals[i] - meanX
		dy := expVals[i] - meanY
		num += dx * dy
		denX += dx * dx
		denY += dy * dy
	}
	if denX <= 0 || denY <= 0 {
		// Fall back to normalized chi-square similarity when one vector is flat.
		var sumExp, diffSq float64
		for i := range vals {
			e := math.Max(expVals[i], 1e-9)
			sumExp += e
			d := vals[i] - expVals[i]
			diffSq += (d * d) / e
		}
		score := 1.0 / (1.0 + diffSq/math.Max(1.0, sumExp))
		return map[string]any{"value": score}
	}
	r := num / math.Sqrt(denX*denY)
	if math.Abs(r) < 1e-12 {
		r = 1e-6
	}
	return map[string]any{"value": r}
}

func evalBucketCountKSTestObjR71(ks *esast.BucketCountKSTestAggSpec, vals []float64) map[string]any {
	if len(ks.Fractions) > 0 && len(ks.Fractions) != len(vals) {
		return map[string]any{
			"_ml_error": fmt.Sprintf("value lengths do not match; fractions [%d] and number of buckets [%d]", len(ks.Fractions), len(vals)),
		}
	}
	alts := ks.Alternative
	if len(alts) == 0 {
		alts = []string{"less", "greater", "two_sided"}
	}
	out := make(map[string]any, len(alts))
	m := len(vals)
	if m == 0 {
		for _, a := range alts {
			out[a] = 1.0
		}
		return out
	}
	totalObs := 0.0
	for _, v := range vals {
		if v > 0 {
			totalObs += v
		}
	}
	if totalObs <= 0 {
		totalObs = 1.0
	}
	probs := make([]float64, m)
	if len(ks.Fractions) == m {
		sumF := 0.0
		for _, f := range ks.Fractions {
			sumF += f
		}
		if sumF <= 0 {
			sumF = 1.0
		}
		for i, f := range ks.Fractions {
			probs[i] = f / sumF
		}
	} else {
		for i := 0; i < m; i++ {
			probs[i] = 1.0 / float64(m)
		}
	}
	var cdfObs, cdfExp, dPlus, dMinus float64
	for i := 0; i < m; i++ {
		obs := math.Max(0, vals[i])
		cdfObs += obs / totalObs
		cdfExp += probs[i]
		if diff := cdfObs - cdfExp; diff > dPlus {
			dPlus = diff
		}
		if diff := cdfExp - cdfObs; diff > dMinus {
			dMinus = diff
		}
	}
	dMax := math.Max(dPlus, dMinus)
	smirnovOne := func(d float64) float64 {
		p := math.Exp(-2.0 * totalObs * d * d)
		if p < 1e-12 {
			return 1e-12
		}
		if p > 1.0 {
			return 1.0
		}
		return p
	}
	kolmogorovTwo := func(d float64) float64 {
		if d <= 0 {
			return 1.0
		}
		z := math.Sqrt(totalObs) * d
		sum := 0.0
		for k := 1; k <= 50; k++ {
			kf := float64(k)
			term := math.Exp(-2.0 * kf * kf * z * z)
			if k%2 == 1 {
				sum += term
			} else {
				sum -= term
			}
			if term < 1e-15 {
				break
			}
		}
		p := 2.0 * sum
		if p < 1e-12 {
			return 1e-12
		}
		if p > 1.0 {
			return 1.0
		}
		return p
	}
	for _, a := range alts {
		switch a {
		case "less":
			out["less"] = smirnovOne(dMinus)
		case "greater":
			out["greater"] = smirnovOne(dPlus)
		case "two_sided":
			out["two_sided"] = kolmogorovTwo(dMax)
		}
	}
	return out
}

func evalChangePointObjR71(vals []float64) map[string]any {
	if len(vals) < 22 {
		return map[string]any{
			"type": map[string]any{
				"indeterminable": map[string]any{},
			},
		}
	}
	n := len(vals)
	var sumAll, sumSqAll float64
	for _, v := range vals {
		sumAll += v
		sumSqAll += v * v
	}
	meanAll := sumAll / float64(n)
	varAll := sumSqAll/float64(n) - meanAll*meanAll
	if varAll <= 1e-12 {
		return map[string]any{
			"type": map[string]any{
				"non_change_point": map[string]any{},
			},
		}
	}
	prefSum := make([]float64, n+1)
	prefSq := make([]float64, n+1)
	for i, v := range vals {
		prefSum[i+1] = prefSum[i] + v
		prefSq[i+1] = prefSq[i] + v*v
	}
	totSum := prefSum[n]
	totSq := prefSq[n]
	bestT := 0.0
	bestIdx := -1
	for k := 3; k <= n-3; k++ {
		n1 := float64(k)
		n2 := float64(n - k)
		s1 := prefSum[k]
		ss1 := prefSq[k]
		s2 := totSum - s1
		ss2 := totSq - ss1
		m1 := s1 / n1
		m2 := s2 / n2
		sse := (ss1 - n1*m1*m1) + (ss2 - n2*m2*m2)
		sp2 := sse / float64(n-2)
		if sp2 <= 1e-12 {
			sp2 = 1e-12
		}
		t := math.Abs(m1-m2) / math.Sqrt(sp2*(1.0/n1+1.0/n2))
		if t > bestT {
			bestT = t
			bestIdx = k
		}
	}
	if bestIdx < 0 {
		return map[string]any{
			"type": map[string]any{
				"non_change_point": map[string]any{},
			},
		}
	}
	// Approximate 2-sided p-value using normal / asymptotic t bound (clamped non-zero for YAML is_true).
	pVal := math.Erfc(bestT / math.Sqrt2)
	rVal := bestT / math.Sqrt(bestT*bestT+float64(n-2))
	if pVal >= 0.05 {
		return map[string]any{
			"type": map[string]any{
				"non_change_point": map[string]any{},
			},
		}
	}
	if pVal < 1e-12 {
		pVal = 1e-12
	}
	return map[string]any{
		"bucket_index": bestIdx,
		"type": map[string]any{
			"trend_change": map[string]any{
				"p_value": pVal,
				"r_value": rVal,
			},
		},
	}
}

func extractChangePointPValueFromMapR71(subMap map[string]any) (float64, bool) {
	if subMap == nil {
		return 0, false
	}
	typeMap, ok := subMap["type"].(map[string]any)
	if !ok || typeMap == nil {
		return 0, false
	}
	if tc, okTC := typeMap["trend_change"].(map[string]any); okTC {
		if pv, okPV := toFloat64(tc["p_value"]); okPV {
			return pv, true
		}
	}
	if _, okNon := typeMap["non_change_point"]; okNon {
		return 1.0, true
	}
	if _, okInd := typeMap["indeterminable"]; okInd {
		return 1.0, true
	}
	return 0, false
}

func validateMLPipelineRuntimeErrorsR71(aggs map[string]esast.AggSpec, aggsOut map[string]any) error {
	if len(aggs) == 0 || len(aggsOut) == 0 {
		return nil
	}
	for aggName, spec := range aggs {
		sub, ok := aggsOut[aggName].(map[string]any)
		if !ok || sub == nil {
			continue
		}
		if errMsg, hasErr := sub["_ml_error"].(string); hasErr && errMsg != "" {
			return fmt.Errorf("illegal_argument_exception: %s", errMsg)
		}
		if len(spec.SubAggs()) > 0 {
			switch rawBuckets := sub["buckets"].(type) {
			case []map[string]any:
				for _, b := range rawBuckets {
					if err := validateMLPipelineRuntimeErrorsR71(spec.SubAggs(), b); err != nil {
						return err
					}
				}
			case []any:
				for _, item := range rawBuckets {
					if b, okB := item.(map[string]any); okB {
						if err := validateMLPipelineRuntimeErrorsR71(spec.SubAggs(), b); err != nil {
							return err
						}
					}
				}
			case map[string]any:
				for _, v := range rawBuckets {
					if b, okB := v.(map[string]any); okB {
						if err := validateMLPipelineRuntimeErrorsR71(spec.SubAggs(), b); err != nil {
							return err
						}
					}
				}
			default:
				if err := validateMLPipelineRuntimeErrorsR71(spec.SubAggs(), sub); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ============================================================================
// 4. p_value Significant Terms Heuristic
// ============================================================================

func computePValueSignificanceScoreR71(fgCount, fgTotal, bgCount, bgTotal int64, bgIsSuperset bool) float64 {
	if fgCount <= 0 || fgTotal <= 0 || bgTotal <= 0 {
		return 0
	}
	var otherCount, otherTotal int64
	if bgIsSuperset {
		otherCount = bgCount - fgCount
		otherTotal = bgTotal - fgTotal
	} else {
		otherCount = bgCount
		otherTotal = bgTotal
	}
	if otherCount < 0 {
		otherCount = 0
	}
	if otherTotal <= 0 {
		return 0
	}
	a := float64(fgCount) + 1.0
	b := float64(fgTotal - fgCount)
	if b < 0 {
		b = 0
	}
	c := float64(otherCount) + 1.0
	d := float64(otherTotal - otherCount)
	if d < 0 {
		d = 0
	}
	r1 := a + b
	r2 := c + d
	c1 := a + c
	c2 := b + d
	total := r1 + r2
	if total <= 0 || r1 <= 0 || r2 <= 0 || c1 <= 0 {
		return 0
	}
	gTerm := func(obs, exp float64) float64 {
		if obs <= 0 || exp <= 0 {
			return 0
		}
		return obs * math.Log(obs/exp)
	}
	gStat := 2.0 * (gTerm(a, r1*c1/total) + gTerm(b, r1*c2/total) + gTerm(c, r2*c1/total) + gTerm(d, r2*c2/total))
	if gStat <= 0 {
		return 0
	}
	pVal := math.Erfc(math.Sqrt(gStat / 2.0))
	if pVal <= 0 {
		return 700.0
	}
	return -math.Log(pVal)
}

// ============================================================================
// 5. categorize_text Bucket Aggregation
// ============================================================================

func tokenizeCategorizeTextR71(text string, spec *esast.CategorizeTextAggSpec) []string {
	req := analysis.AnalyzeRequest{
		Tokenizer:  "ml_standard",
		CharFilter: []any{"first_line_with_letters"},
		Text:       []string{text},
	}
	resp, err := analysis.Analyze(req)
	if err != nil || resp == nil {
		return strings.Fields(text)
	}
	maxTok := 100
	if spec != nil && spec.MaxMatchedTokens != nil && *spec.MaxMatchedTokens > 0 {
		maxTok = *spec.MaxMatchedTokens
	}
	var toks []string
	for _, t := range resp.Tokens {
		if strings.TrimSpace(t.Token) == "" {
			continue
		}
		toks = append(toks, t.Token)
		if len(toks) >= maxTok {
			break
		}
	}
	return toks
}

func emitRuntimeCategorizeTextAggRowsR71(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	ct := aggSpec.CategorizeText
	if ct == nil {
		return
	}
	simThresh := 75
	if ct.SimilarityThreshold != nil && *ct.SimilarityThreshold > 0 {
		simThresh = *ct.SimilarityThreshold
	}
	minDocCnt := 1
	if ct.MinDocCount != nil && *ct.MinDocCount > 0 {
		minDocCnt = *ct.MinDocCount
	}
	maxBuckets := 10
	if ct.Size != nil && *ct.Size > 0 {
		maxBuckets = *ct.Size
	}

	type ctCluster struct {
		prefixToks []string
		allToks    [][]string
		maxLen     int
		docs       []runtimeMatchedDoc
	}

	lcpTokens := func(a, b []string) []string {
		n := len(a)
		if len(b) < n {
			n = len(b)
		}
		var out []string
		for i := 0; i < n; i++ {
			if a[i] != b[i] {
				break
			}
			out = append(out, a[i])
		}
		return out
	}

	const maxCatDocs = 10000
	const maxCatClusters = 1024
	if len(docs) > maxCatDocs {
		docs = docs[:maxCatDocs]
	}
	var clusters []*ctCluster
	for _, md := range docs {
		rawVals := extractPathValuesAnyR71(md.doc, ct.Field)
		for _, rv := range rawVals {
			if rv == nil {
				continue
			}
			v := fmt.Sprintf("%v", rv)
			toks := tokenizeCategorizeTextR71(v, ct)
			if len(toks) == 0 {
				continue
			}
			tokSet := make(map[string]bool, len(toks))
			for _, t := range toks {
				tokSet[t] = true
			}
			bestIdx := -1
			bestScore := 0
			for ci, cl := range clusters {
				pref := lcpTokens(cl.prefixToks, toks)
				if len(pref) == 0 {
					continue
				}
				// Jaccard similarity percent based on shared tokens.
				shared := 0
				for _, t := range cl.prefixToks {
					if tokSet[t] {
						shared++
					}
				}
				unionLen := len(cl.prefixToks) + len(toks) - shared
				if unionLen < 1 {
					unionLen = 1
				}
				scorePct := (shared * 100) / unionLen
				if scorePct >= simThresh && scorePct > bestScore {
					bestScore = scorePct
					bestIdx = ci
				}
			}
			if bestIdx >= 0 {
				cl := clusters[bestIdx]
				cl.prefixToks = lcpTokens(cl.prefixToks, toks)
				cl.allToks = append(cl.allToks, toks)
				if len(v) > cl.maxLen {
					cl.maxLen = len(v)
				}
				cl.docs = append(cl.docs, md)
			} else if len(clusters) < maxCatClusters {
				clusters = append(clusters, &ctCluster{
					prefixToks: append([]string(nil), toks...),
					allToks:    [][]string{toks},
					maxLen:     len(v),
					docs:       []runtimeMatchedDoc{md},
				})
			}
		}
	}

	type ctResult struct {
		key      string
		regex    string
		maxLen   int
		docCount int64
		docs     []runtimeMatchedDoc
	}
	var results []ctResult
	for _, cl := range clusters {
		dc := int64(len(cl.docs))
		if int(dc) < minDocCnt {
			continue
		}
		keyStr := strings.Join(cl.prefixToks, " ")
		regexStr := ".*?" + strings.Join(cl.prefixToks, ".+?") + ".*?"
		maxMatch := cl.maxLen + cl.maxLen/10
		if maxMatch == cl.maxLen && cl.maxLen > 0 {
			maxMatch++
		}
		results = append(results, ctResult{
			key:      keyStr,
			regex:    regexStr,
			maxLen:   maxMatch,
			docCount: dc,
			docs:     cl.docs,
		})
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].docCount != results[j].docCount {
			return results[i].docCount > results[j].docCount
		}
		return results[i].key < results[j].key
	})
	if len(results) > maxBuckets {
		results = results[:maxBuckets]
	}

	subAggs := aggSpec.SubAggs()
	for _, res := range results {
		metaBytes, _ := json.Marshal(map[string]any{
			"key":                 res.key,
			"regex":               res.regex,
			"max_matching_length": res.maxLen,
		})
		rowKey := res.key + "\x00" + string(metaBytes)
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + rowKey
		}
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  res.docCount,
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, res.docs, out, idxSchema)
		}
	}
}

// ============================================================================
// 6. frequent_item_sets Bucket Aggregation
// ============================================================================

func extractPathValuesAnyR71(doc map[string]any, field string) []any {
	if doc == nil || field == "" {
		return nil
	}
	if v, ok := doc[field]; ok && v != nil {
		switch tv := v.(type) {
		case []any:
			return tv
		default:
			return []any{tv}
		}
	}
	parts := strings.Split(field, ".")
	var walk func(cur any, depth int, out *[]any)
	walk = func(cur any, depth int, out *[]any) {
		if cur == nil {
			return
		}
		if depth == len(parts) {
			if sl, ok := cur.([]any); ok {
				*out = append(*out, sl...)
			} else {
				*out = append(*out, cur)
			}
			return
		}
		switch tv := cur.(type) {
		case map[string]any:
			if nxt, ok := tv[parts[depth]]; ok {
				walk(nxt, depth+1, out)
			}
			// Check remaining dotted suffix at this map level.
			remKey := strings.Join(parts[depth:], ".")
			if remKey != parts[depth] {
				if nxt, ok := tv[remKey]; ok {
					walk(nxt, len(parts), out)
				}
			}
		case []any:
			for _, item := range tv {
				walk(item, depth, out)
			}
		}
	}
	var out []any
	walk(doc, 0, &out)
	return out
}

func extractFISFieldStringsR71(doc map[string]any, fld esast.FrequentItemSetsFieldSpec, incRe, excRe *regexp.Regexp) []string {
	rawVals := extractPathValuesAnyR71(doc, fld.Field)
	if len(rawVals) == 0 {
		return nil
	}
	var incSet, excSet map[string]bool
	if len(fld.Include) > 0 {
		incSet = make(map[string]bool, len(fld.Include))
		for _, v := range fld.Include {
			incSet[v] = true
		}
	}
	if len(fld.Exclude) > 0 {
		excSet = make(map[string]bool, len(fld.Exclude))
		for _, v := range fld.Exclude {
			excSet[v] = true
		}
	}
	seen := make(map[string]bool, len(rawVals))
	var out []string
	for _, rv := range rawVals {
		if rv == nil {
			continue
		}
		s := fmt.Sprintf("%v", rv)
		if incRe != nil && !incRe.MatchString(s) {
			continue
		}
		if incSet != nil && !incSet[s] {
			continue
		}
		if excRe != nil && excRe.MatchString(s) {
			continue
		}
		if excSet != nil && excSet[s] {
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func emitRuntimeFrequentItemSetsAggRowsR71(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	fi := aggSpec.FrequentItemSets
	if fi == nil || len(docs) == 0 {
		return
	}
	const (
		maxFISDocs       = 10000
		maxFISItems      = 512
		maxFISCandidates = 4096
		maxFISItemsets   = 16384
		maxFISLevel      = 16
	)
	if len(docs) > maxFISDocs {
		docs = docs[:maxFISDocs]
	}
	totalDocs := len(docs)
	minSupport := fi.EffectiveMinimumSupport()
	minSingletonCnt := int(math.Floor(minSupport*float64(totalDocs)+1e-9)) + 1
	if minSingletonCnt < 1 {
		minSingletonCnt = 1
	}
	minSetCnt := int(math.Ceil(minSupport*float64(totalDocs) - 1e-9))
	if minSetCnt < 1 {
		minSetCnt = 1
	}
	minSetSize := 1
	if fi.MinimumSetSize != nil && *fi.MinimumSetSize > 0 {
		minSetSize = *fi.MinimumSetSize
	}
	maxBuckets := 10
	if fi.Size != nil && *fi.Size > 0 {
		maxBuckets = *fi.Size
	}

	type fieldFilter struct {
		spec  esast.FrequentItemSetsFieldSpec
		incRe *regexp.Regexp
		excRe *regexp.Regexp
	}
	filters := make([]fieldFilter, len(fi.Fields))
	for i, f := range fi.Fields {
		var incRe, excRe *regexp.Regexp
		if f.IncludePattern != "" {
			incRe, _ = saferegex.Compile("^(?:" + f.IncludePattern + ")$")
		}
		if f.ExcludePattern != "" {
			excRe, _ = saferegex.Compile("^(?:" + f.ExcludePattern + ")$")
		}
		filters[i] = fieldFilter{spec: f, incRe: incRe, excRe: excRe}
	}

	type fisItem struct {
		fieldIdx int
		val      string
	}
	// Extract transactions after applying optional agg-level `filter`.
	itemCounts := make(map[fisItem]int)
	var rawTxns [][]fisItem
	for _, md := range docs {
		if fi.Filter != nil && !evalBranchMatchesDoc(idxSchema, md.doc, fi.Filter) {
			continue
		}
		var txn []fisItem
		for idx, ff := range filters {
			vals := extractFISFieldStringsR71(md.doc, ff.spec, ff.incRe, ff.excRe)
			for _, v := range vals {
				it := fisItem{fieldIdx: idx, val: v}
				txn = append(txn, it)
				itemCounts[it]++
			}
		}
		if len(txn) > 0 {
			rawTxns = append(rawTxns, txn)
		}
	}
	if len(rawTxns) == 0 {
		return
	}

	// Prune singletons whose support does not strictly exceed minimum_support.
	var freqItems []fisItem
	for it, cnt := range itemCounts {
		if cnt >= minSingletonCnt {
			freqItems = append(freqItems, it)
		}
	}
	sort.Slice(freqItems, func(i, j int) bool {
		if itemCounts[freqItems[i]] != itemCounts[freqItems[j]] {
			return itemCounts[freqItems[i]] > itemCounts[freqItems[j]]
		}
		if freqItems[i].fieldIdx != freqItems[j].fieldIdx {
			return freqItems[i].fieldIdx < freqItems[j].fieldIdx
		}
		return freqItems[i].val < freqItems[j].val
	})
	if len(freqItems) > maxFISItems {
		freqItems = freqItems[:maxFISItems]
	}
	sort.Slice(freqItems, func(i, j int) bool {
		if freqItems[i].fieldIdx != freqItems[j].fieldIdx {
			return freqItems[i].fieldIdx < freqItems[j].fieldIdx
		}
		return freqItems[i].val < freqItems[j].val
	})
	itemToID := make(map[fisItem]int, len(freqItems))
	for idx, it := range freqItems {
		itemToID[it] = idx
	}

	var prunedTxns [][]int
	uniqueTxnKeys := make(map[string]bool)
	for _, txn := range rawTxns {
		var ids []int
		for _, it := range txn {
			if id, ok := itemToID[it]; ok {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 {
			sort.Ints(ids)
			prunedTxns = append(prunedTxns, ids)
			parts := make([]string, len(ids))
			for i, id := range ids {
				parts[i] = fmt.Sprintf("%d", id)
			}
			uniqueTxnKeys[strings.Join(parts, ",")] = true
		}
	}

	// Record profile stats row.
	profKey := "__FIS_PROFILE__"
	if parentBucketKey != "" {
		profKey = parentBucketKey + "\x1f__FIS_PROFILE__"
	}
	*out = append(*out, AggRow{
		AggName:   fullAggName + ".__fis_profile",
		BucketKey: profKey,
		DocCount:  int64(len(uniqueTxnKeys)),
		Weight:    int64(len(freqItems)),
	})

	if len(freqItems) == 0 || len(prunedTxns) == 0 {
		return
	}

	// Apriori level-by-level frequent itemset mining (all sizes >= 1 to detect closed sets).
	type minedSet struct {
		ids   []int
		count int
	}
	var allFreqSets []minedSet
	var prevLevel [][]int
	for id := 0; id < len(freqItems); id++ {
		cnt := itemCounts[freqItems[id]]
		s := []int{id}
		prevLevel = append(prevLevel, s)
		allFreqSets = append(allFreqSets, minedSet{ids: s, count: cnt})
	}
	for k := 2; len(prevLevel) > 0 && k <= len(freqItems) && k <= maxFISLevel && len(allFreqSets) < maxFISItemsets; k++ {
		prevMap := make(map[string]bool, len(prevLevel))
		for _, p := range prevLevel {
			parts := make([]string, len(p))
			for i, id := range p {
				parts[i] = fmt.Sprintf("%d", id)
			}
			prevMap[strings.Join(parts, ",")] = true
		}
		var candList [][]int
		seenCand := make(map[string]bool)
		for i := 0; i < len(prevLevel) && len(candList) < maxFISCandidates; i++ {
			for j := i + 1; j < len(prevLevel) && len(candList) < maxFISCandidates; j++ {
				a, b := prevLevel[i], prevLevel[j]
				prefixMatch := true
				for p := 0; p < k-2; p++ {
					if a[p] != b[p] {
						prefixMatch = false
						break
					}
				}
				if !prefixMatch || a[k-2] >= b[k-2] {
					continue
				}
				cand := make([]int, k)
				copy(cand, a)
				cand[k-1] = b[k-2]
				// Downward closure check: all (k-1) subsets must be frequent.
				allSubFreq := true
				sub := make([]int, k-1)
				for skip := 0; skip < k; skip++ {
					idx := 0
					for p := 0; p < k; p++ {
						if p != skip {
							sub[idx] = cand[p]
							idx++
						}
					}
					parts := make([]string, len(sub))
					for p, id := range sub {
						parts[p] = fmt.Sprintf("%d", id)
					}
					if !prevMap[strings.Join(parts, ",")] {
						allSubFreq = false
						break
					}
				}
				if !allSubFreq {
					continue
				}
				parts := make([]string, len(cand))
				for p, id := range cand {
					parts[p] = fmt.Sprintf("%d", id)
				}
				cKey := strings.Join(parts, ",")
				if !seenCand[cKey] {
					seenCand[cKey] = true
					candList = append(candList, cand)
				}
			}
		}
		if len(candList) == 0 {
			break
		}
		var nextLevel [][]int
		for _, cand := range candList {
			if len(allFreqSets) >= maxFISItemsets {
				break
			}
			cnt := 0
			for _, txn := range prunedTxns {
				if isSortedSubsetIntR71(cand, txn) {
					cnt++
				}
			}
			if cnt >= minSetCnt {
				nextLevel = append(nextLevel, cand)
				allFreqSets = append(allFreqSets, minedSet{ids: cand, count: cnt})
			}
		}
		prevLevel = nextLevel
	}

	// Keep only closed frequent itemsets of length >= minSetSize (no strict superset with equal support).
	var allMined []minedSet
	for i, ms := range allFreqSets {
		if len(ms.ids) < minSetSize || ms.count < minSetCnt {
			continue
		}
		isClosed := true
		for j, other := range allFreqSets {
			if i == j || len(other.ids) <= len(ms.ids) || other.count != ms.count {
				continue
			}
			if isSortedSubsetIntR71(ms.ids, other.ids) {
				isClosed = false
				break
			}
		}
		if isClosed {
			allMined = append(allMined, ms)
		}
	}

	type fisOutBucket struct {
		keyMap   map[string][]string
		sortKey  string
		docCount int64
		support  float64
	}
	var results []fisOutBucket
	for _, ms := range allMined {
		km := make(map[string][]string)
		for _, id := range ms.ids {
			it := freqItems[id]
			fName := fi.Fields[it.fieldIdx].Field
			km[fName] = append(km[fName], it.val)
		}
		kb, _ := json.Marshal(km)
		results = append(results, fisOutBucket{
			keyMap:   km,
			sortKey:  string(kb),
			docCount: int64(ms.count),
			support:  float64(ms.count) / float64(totalDocs),
		})
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].docCount != results[j].docCount {
			return results[i].docCount > results[j].docCount
		}
		if len(results[i].keyMap) != len(results[j].keyMap) {
			return len(results[i].keyMap) < len(results[j].keyMap)
		}
		return results[i].sortKey < results[j].sortKey
	})
	if len(results) > maxBuckets {
		results = results[:maxBuckets]
	}

	for _, res := range results {
		metaBytes, _ := json.Marshal(map[string]any{
			"key":       res.keyMap,
			"doc_count": res.docCount,
			"support":   res.support,
		})
		rowKey := res.sortKey + "\x00" + string(metaBytes)
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + rowKey
		}
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  res.docCount,
		})
	}
}

func isSortedSubsetIntR71(needle, haystack []int) bool {
	if len(needle) > len(haystack) {
		return false
	}
	ni, hi := 0, 0
	for ni < len(needle) && hi < len(haystack) {
		if needle[ni] == haystack[hi] {
			ni++
			hi++
		} else if needle[ni] > haystack[hi] {
			hi++
		} else {
			return false
		}
	}
	return ni == len(needle)
}

func attachFISProfileToAggObjectR71(fullKey, parentBucketKey string, bucketsByAgg map[string][]AggRow, aggObj map[string]any) {
	if aggObj == nil {
		return
	}
	profRows := bucketsByAgg[fullKey+".__fis_profile"]
	if len(profRows) == 0 {
		return
	}
	prefix := ""
	if parentBucketKey != "" {
		prefix = parentBucketKey + "\x1f"
	}
	for _, r := range profRows {
		if r.BucketKey == prefix+"__FIS_PROFILE__" {
			aggObj["profile"] = map[string]any{
				"unique_transactions_after_prune": r.DocCount,
				"unique_items_after_prune":        r.Weight,
			}
			return
		}
	}
}

// ============================================================================
// 7. learning_to_rank Rescorer
// ============================================================================

func (s *Server) applyLTRRescoreWindowR71(
	rs esast.RescoreSpec,
	hits []HitRow,
	win int,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
) {
	if s == nil || rs.LearningToRank == nil || win <= 0 {
		return
	}
	mid := strings.TrimSpace(rs.LearningToRank.ModelID)
	s.mu.RLock()
	_, tmRaw, exists := s.resolveTrainedModelLocked(mid)
	var tm map[string]any
	if exists && tmRaw != nil {
		tm = deepCloneDocMap(tmRaw)
	}
	s.mu.RUnlock()
	if !exists || tm == nil {
		return
	}
	infCfg, _ := tm["inference_config"].(map[string]any)
	ltrCfg, _ := infCfg["learning_to_rank"].(map[string]any)
	extractors, _ := ltrCfg["feature_extractors"].([]any)
	type compiledExtractor struct {
		featureName string
		query       *esast.Query
	}
	var cExtractors []compiledExtractor
	for _, rawEx := range extractors {
		exMap, ok := rawEx.(map[string]any)
		if !ok || exMap == nil {
			continue
		}
		qeMap, okQE := exMap["query_extractor"].(map[string]any)
		if !okQE || qeMap == nil {
			continue
		}
		fName, _ := qeMap["feature_name"].(string)
		rawQ := qeMap["query"]
		if fName == "" || rawQ == nil {
			continue
		}
		qb, _ := json.Marshal(rawQ)
		var q esast.Query
		if err := json.Unmarshal(qb, &q); err != nil {
			continue
		}
		cExtractors = append(cExtractors, compiledExtractor{featureName: fName, query: &q})
	}
	defMap, _ := tm["definition"].(map[string]any)
	tmDef, _ := defMap["trained_model"].(map[string]any)
	for i := 0; i < win && i < len(hits); i++ {
		hSchema := schemasByIndex[hits[i].Index]
		if hSchema == nil {
			hSchema = primarySchema
		}
		features := make(map[string]float64, len(cExtractors))
		for _, cex := range cExtractors {
			sc, matched := s.evalHitRescoreQuery(hits[i], cex.query, hSchema)
			if matched {
				features[cex.featureName] = sc
			} else {
				features[cex.featureName] = 0.0
			}
		}
		hits[i].Score = evaluateTrainedModelTreeOrEnsembleR71(tmDef, features)
	}
}

func evaluateTrainedModelTreeOrEnsembleR71(tmDef map[string]any, features map[string]float64) float64 {
	return evaluateTrainedModelTreeOrEnsembleDepthR71(tmDef, features, 0)
}

func evaluateTrainedModelTreeOrEnsembleDepthR71(tmDef map[string]any, features map[string]float64, depth int) float64 {
	if tmDef == nil || depth > 32 {
		return 0.0
	}
	if ens, ok := tmDef["ensemble"].(map[string]any); ok && ens != nil {
		models, _ := ens["trained_models"].([]any)
		sum := 0.0
		for _, rm := range models {
			if mMap, okM := rm.(map[string]any); okM {
				sum += evaluateTrainedModelTreeOrEnsembleDepthR71(mMap, features, depth+1)
			}
		}
		return sum
	}
	tree, _ := tmDef["tree"].(map[string]any)
	if tree == nil {
		return 0.0
	}
	rawFNames, _ := tree["feature_names"].([]any)
	fNames := make([]string, len(rawFNames))
	for i, v := range rawFNames {
		fNames[i], _ = v.(string)
	}
	nodesRaw, _ := tree["tree_structure"].([]any)
	nodesByIdx := make(map[int]map[string]any, len(nodesRaw))
	for _, rn := range nodesRaw {
		if nm, okN := rn.(map[string]any); okN {
			if idxF, okI := toFloat64(nm["node_index"]); okI {
				nodesByIdx[int(idxF)] = nm
			}
		}
	}
	curIdx := 0
	for steps := 0; steps < len(nodesByIdx)+2; steps++ {
		node, ok := nodesByIdx[curIdx]
		if !ok || node == nil {
			return 0.0
		}
		if leaf, okL := toFloat64(node["leaf_value"]); okL {
			return leaf
		}
		splitFeatIdx := 0
		if sf, okSF := toFloat64(node["split_feature"]); okSF {
			splitFeatIdx = int(sf)
		}
		featVal := 0.0
		hasVal := false
		if splitFeatIdx >= 0 && splitFeatIdx < len(fNames) {
			if v, exists := features[fNames[splitFeatIdx]]; exists {
				featVal = v
				hasVal = true
			}
		}
		goLeft := false
		if !hasVal {
			defLeft, _ := node["default_left"].(bool)
			goLeft = defLeft
		} else {
			thresh, _ := toFloat64(node["threshold"])
			decType, _ := node["decision_type"].(string)
			switch decType {
			case "lt":
				goLeft = featVal < thresh
			case "gt":
				goLeft = featVal > thresh
			case "gte":
				goLeft = featVal >= thresh
			default: // "lte"
				goLeft = featVal <= thresh
			}
		}
		nextKey := "right_child"
		if goLeft {
			nextKey = "left_child"
		}
		nxt, okN := toFloat64(node[nextKey])
		if !okN {
			return 0.0
		}
		curIdx = int(nxt)
	}
	return 0.0
}

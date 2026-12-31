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
	"encoding/json"
	"fmt"
	"math"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

// CompileQuery compiles a single `esast.Query` AST node into Doris SQL.
// Note: Apache Doris BE (`VMatchPredicate`) evaluates `MATCH_*` predicates strictly in `WHERE`
// scan pushdown, never inside `SELECT` projections, `COALESCE(...)`, or `array_exists(...)` lambdas.
func (t *Transpiler) CompileQuery(q *esast.Query, scoring bool, nctx *nestedCtx) CompiledQuery {
	if q == nil {
		return CompiledQuery{WhereSQL: "TRUE", ScoreSQL: "1.0"}
	}
	if t.queryDepth == 0 {
		t.compiledSQLBytes = 0
		t.budgetExceeded = false
	}
	if t.budgetExceeded {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	t.queryDepth++
	defer func() { t.queryDepth-- }()
	if t.queryDepth > maxQueryCompileDepth {
		t.budgetExceeded = true
		if t.searchErr == nil {
			t.searchErr = esTranspilerError(fmt.Sprintf("query_shard_exception: max query nesting depth [%d] exceeded", maxQueryCompileDepth))
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	res := t.compileQueryInner(q, scoring, nctx)
	clauseBytes := len(res.WhereSQL) + len(res.SafeWhereSQL) + len(res.ScoreSQL)
	if clauseBytes > maxCompiledSQLBytes || t.compiledSQLBytes > maxTotalCompiledBytes-clauseBytes {
		t.budgetExceeded = true
		if t.searchErr == nil {
			t.searchErr = esTranspilerError(fmt.Sprintf("too_many_clauses: compiled SQL size exceeds maximum (%d bytes)", maxCompiledSQLBytes))
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	t.compiledSQLBytes += clauseBytes
	return res
}

const maxDorisInListChunkSize = 4096

func formatChunkedPredicateR75(vals []string, joiner string, formatChunk func(string) string) string {
	if len(vals) <= maxDorisInListChunkSize {
		return formatChunk(strings.Join(vals, ", "))
	}
	parts := make([]string, 0, (len(vals)+maxDorisInListChunkSize-1)/maxDorisInListChunkSize)
	for i := 0; i < len(vals); i += maxDorisInListChunkSize {
		end := i + maxDorisInListChunkSize
		if end > len(vals) {
			end = len(vals)
		}
		parts = append(parts, formatChunk(strings.Join(vals[i:end], ", ")))
	}
	return "(" + strings.Join(parts, joiner) + ")"
}

func formatChunkedInListR75(lhs string, quotedVals []string, negate bool) string {
	if len(quotedVals) == 0 {
		if negate {
			return "TRUE"
		}
		return "FALSE"
	}
	op, joiner := "IN", " OR "
	if negate {
		op, joiner = "NOT IN", " AND "
	}
	return formatChunkedPredicateR75(quotedVals, joiner, func(chunk string) string {
		return fmt.Sprintf("%s %s (%s)", lhs, op, chunk)
	})
}

func formatChunkedArraysOverlapR75(arrExpr string, quotedVals []string) string {
	if len(quotedVals) == 0 {
		return "FALSE"
	}
	var unitSepVals, normalVals []string
	useArrayFunc := false
	for _, q := range quotedVals {
		if strings.Contains(q, "\x1f") || strings.Contains(q, `\x1f`) || strings.Contains(q, `\x1F`) {
			unitSepVals = append(unitSepVals, q)
			continue
		}
		if strings.HasPrefix(q, "TRY_CAST(") || strings.HasPrefix(q, "CAST(") {
			useArrayFunc = true
		}
		normalVals = append(normalVals, q)
	}
	var preds []string
	for _, q := range unitSepVals {
		preds = append(preds, fmt.Sprintf("array_contains(%s, %s)", arrExpr, q))
	}
	if len(normalVals) > 0 {
		preds = append(preds, formatChunkedPredicateR75(normalVals, " OR ", func(chunk string) string {
			if useArrayFunc {
				return fmt.Sprintf("arrays_overlap(%s, ARRAY(%s))", arrExpr, chunk)
			}
			return fmt.Sprintf("arrays_overlap(%s, [%s])", arrExpr, chunk)
		}))
	}
	if len(preds) == 1 {
		return preds[0]
	}
	return "(" + strings.Join(preds, " OR ") + ")"
}

func formatChunkedArrayExistsLowerInR75(arrExpr string, quotedVals []string) string {
	if len(quotedVals) == 0 {
		return "FALSE"
	}
	return formatChunkedPredicateR75(quotedVals, " OR ", func(chunk string) string {
		return fmt.Sprintf("array_exists(_x -> lower(_x) IN (%s), %s)", chunk, arrExpr)
	})
}

func (t *Transpiler) compileQueryInner(q *esast.Query, scoring bool, nctx *nestedCtx) CompiledQuery {
	switch {
	case q.MatchAll != nil:
		boost := 1.0
		if rawBoost, hasBoost := q.MatchAll["boost"]; hasBoost && rawBoost != nil {
			switch bv := rawBoost.(type) {
			case float64:
				boost = bv
			case json.Number:
				if f, err := bv.Float64(); err == nil {
					boost = f
				}
			case int:
				boost = float64(bv)
			case int64:
				boost = float64(bv)
			}
		}
		score := "1.0"
		if boost != 1.0 {
			score = fmt.Sprintf("%.4f", boost)
		}
		return CompiledQuery{WhereSQL: "TRUE", SafeWhereSQL: "TRUE", ScoreSQL: score}
	case q.MatchNone != nil:
		return CompiledQuery{WhereSQL: "FALSE", ScoreSQL: "0.0"}
	case q.Ids != nil:
		if len(q.Ids.Values) == 0 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		quoted := make([]string, 0, len(q.Ids.Values))
		for _, id := range q.Ids.Values {
			quoted = append(quoted, quoteStr(id))
		}
		pred := formatChunkedInListR75("`_id`", quoted, false)
		boost := 1.0
		if q.Ids.Boost != nil {
			boost = *q.Ids.Boost
		}
		score := fmt.Sprintf("%.4f", boost)
		if scoring {
			if len(q.Ids.ResolvedScores) > 0 {
				var cases []string
				for _, id := range q.Ids.Values {
					sc := q.Ids.ResolvedScores[id] * boost
					cases = append(cases, fmt.Sprintf("WHEN `_id` = %s THEN %.4f", quoteStr(id), sc))
				}
				score = fmt.Sprintf("(CASE %s ELSE 0.0 END)", strings.Join(cases, " "))
			} else {
				score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
			}
		}
		return CompiledQuery{
			WhereSQL:     pred,
			SafeWhereSQL: pred,
			ScoreSQL:     score,
		}
	case q.Bool != nil:
		return t.compileBool(q.Bool, scoring, nctx)
	case q.DisMax != nil:
		return t.compileDisMax(q.DisMax, scoring, nctx)
	case q.Boosting != nil:
		return t.compileBoosting(q.Boosting, scoring, nctx)
	case len(q.Term) > 0:
		keys := sortedMapKeys(q.Term)
		var preds, scores []string
		for _, field := range keys {
			entry := q.Term[field]
			cleanField, fBoost := parseFieldBoost(field, 1.0)
			if svCP, handled := t.compileSparseVectorTermQueryR63(cleanField, entry.Value, entry.Boost*fBoost, scoring, nctx); handled {
				preds = append(preds, svCP.WhereSQL)
				if scoring {
					scores = append(scores, svCP.ScoreSQL)
				}
				continue
			}
			pred := t.compileTermPredicate(cleanField, entry.Value, entry.CaseInsensitive, nctx)
			preds = append(preds, pred)
			if scoring {
				effB := entry.Boost * fBoost
				kwBoost := effB
				if t.activeHasKNN {
					kwBoost = effB * 0.4458
				}
				scExpr := fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, kwBoost)
				if pred != "FALSE" && entry.Value != nil {
					resolvedF, bText := t.resolveFieldInNestedCtx(cleanField, false, nctx)
					if _, tok, cs, handled := t.compileAnalyzedTextTermPredicateR63(cleanField, resolvedF, bText, entry.Value, entry.CaseInsensitive, nctx); handled && tok != "" {
						if bm25Sc, ok := t.compileBM25SingleTermScoreR63(cleanField, resolvedF, bText, tok, cs, effB, pred, nctx); ok {
							scExpr = bm25Sc
						}
					} else if bText.ESType == "text" && !strings.HasSuffix(cleanField, ".keyword") {
						rawTok := strings.TrimSpace(fmt.Sprintf("%v", entry.Value))
						if rawTok != "" {
							cs := !entry.CaseInsensitive && !bText.EffectiveLowercase(false)
							if bm25Sc, ok := t.compileBM25SingleTermScoreR63(cleanField, resolvedF, bText, rawTok, cs, effB, pred, nctx); ok {
								scExpr = bm25Sc
							}
						}
					}
				}
				scores = append(scores, scExpr)
			}
		}
		where := strings.Join(preds, " AND ")
		score := "0.0"
		if scoring && len(scores) > 0 {
			score = strings.Join(scores, " + ")
		}
		return CompiledQuery{WhereSQL: where, SafeWhereSQL: where, ScoreSQL: score}
	case q.Terms != nil:
		if len(q.Terms.Fields) == 0 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		fields := sortedMapKeys(q.Terms.Fields)
		var preds []string
		effBoost := q.Terms.Boost
		for _, field := range fields {
			cleanField, fBoost := parseFieldBoost(field, 1.0)
			effBoost *= fBoost
			preds = append(preds, t.compileTermsPredicateWithCI(cleanField, q.Terms.Fields[field], q.Terms.CaseInsensitive, nctx))
		}
		pred := strings.Join(preds, " AND ")
		score := "1.0"
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, effBoost)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	case len(q.TermsSet) > 0:
		fields := sortedMapKeys(q.TermsSet)
		var preds []string
		var scores []string
		for _, field := range fields {
			ts := q.TermsSet[field]
			cleanField, fBoost := parseFieldBoost(field, 1.0)
			fieldBoost := fBoost
			if ts.Boost != nil {
				fieldBoost = *ts.Boost * fBoost
			}
			resolvedField, b := t.resolveFieldInNestedCtx(cleanField, true, nctx)
			var fp string
			if !t.checkFieldSearchable(resolvedField, b) || t.isNonStandardQueryRestrictedField(cleanField, b, "terms_set") || len(ts.Terms) == 0 || b.Kind == schema.StoragePromotedVector {
				fp = "FALSE"
			} else {
				var uniqueTerms []any
				seenTerms := make(map[string]bool, len(ts.Terms))
				for _, tv := range ts.Terms {
					key := fmt.Sprintf("%T:%v", tv, tv)
					if !seenTerms[key] {
						seenTerms[key] = true
						uniqueTerms = append(uniqueTerms, tv)
					}
				}
				var termSums []string
				for _, tv := range uniqueTerms {
					tp := t.compileTermsSetTermPredicate(resolvedField, tv, nctx)
					termSums = append(termSums, fmt.Sprintf("CAST(COALESCE(%s, FALSE) AS INT)", tp))
				}
				if ts.MinimumShouldMatchField != "" {
					resolvedMSM, bMSM := t.resolveFieldInNestedCtx(ts.MinimumShouldMatchField, true, nctx)
					t.checkFieldDocValues(resolvedMSM, bMSM)
					if bMSM.ESType != "" {
						switch bMSM.ESType {
						case "byte", "short", "integer", "long", "unsigned_long", "float", "half_float", "scaled_float", "double", "boolean":
						default:
							if t.searchErr == nil {
								t.searchErr = fmt.Errorf("illegal_argument_exception: [terms_set] minimum_should_match_field [%s] must be a numeric field, got [%s]", ts.MinimumShouldMatchField, bMSM.ESType)
							}
							fp = "FALSE"
						}
					}
					if fp != "FALSE" {
						colRef := t.sqlNumericColumnRef(ts.MinimumShouldMatchField, nctx)
						fp = fmt.Sprintf("(%s IS NOT NULL AND ((%s) >= GREATEST(0, %s)))", colRef, strings.Join(termSums, " + "), colRef)
					}
				} else if ts.MinimumShouldMatchScript != nil {
					t.checkScriptDocValues(ts.MinimumShouldMatchScript, nctx)
					scriptExpr := t.compileTermsSetScriptThreshold(ts.MinimumShouldMatchScript, len(ts.Terms), nctx)
					threshExpr := "1"
					if scriptExpr != "1" {
						threshExpr = fmt.Sprintf("GREATEST(1, %s)", scriptExpr)
					}
					fp = fmt.Sprintf("((%s) >= %s)", strings.Join(termSums, " + "), threshExpr)
				} else {
					fp = fmt.Sprintf("((%s) >= 1)", strings.Join(termSums, " + "))
				}
			}
			preds = append(preds, fp)
			if scoring {
				scores = append(scores, fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", fp, fieldBoost))
			}
		}
		pred := strings.Join(preds, " AND ")
		score := "1.0"
		if scoring {
			if len(scores) == 1 {
				score = scores[0]
			} else {
				score = "(" + strings.Join(scores, " + ") + ")"
			}
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	case len(q.Fuzzy) > 0:
		keys := sortedMapKeys(q.Fuzzy)
		if len(keys) == 1 {
			fe := q.Fuzzy[keys[0]]
			return t.compileFuzzyFieldWithOpts(keys[0], fe.Value, "or", fe.Fuzziness, fe.CaseInsensitive, fe.PrefixLength, fe.Transpositions, fe.Boost, scoring, nctx)
		}
		var subs []esast.Query
		for _, k := range keys {
			fe := q.Fuzzy[k]
			subs = append(subs, esast.Query{Fuzzy: map[string]esast.FuzzyEntry{k: fe}})
		}
		return t.compileBool(&esast.BoolQuery{Must: subs}, scoring, nctx)
	case q.CombinedFields != nil:
		return t.compileCombinedFields(q.CombinedFields, scoring, nctx)
	case len(q.Range) > 0:
		keys := sortedMapKeys(q.Range)
		var preds, scores []string
		for _, field := range keys {
			rc := q.Range[field]
			cleanField, fBoost := parseFieldBoost(field, 1.0)
			boost := fBoost
			if rc.Boost != nil {
				boost = *rc.Boost * fBoost
			}
			p := t.compileRangePredicate(cleanField, rc, nctx)
			preds = append(preds, p)
			if scoring {
				scores = append(scores, fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", p, boost))
			}
		}
		pred := strings.Join(preds, " AND ")
		score := "1.0"
		if scoring && len(scores) > 0 {
			score = strings.Join(scores, " + ")
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	case q.Exists != nil:
		cleanField, fBoost := parseFieldBoost(q.Exists.Field, 1.0)
		pred := t.compileExistsPredicate(cleanField, nctx)
		boost := fBoost
		if q.Exists.Boost != nil {
			boost = *q.Exists.Boost * fBoost
		}
		score := "1.0"
		if boost != 1.0 {
			score = fmt.Sprintf("%.4f", boost)
		}
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	case len(q.Prefix) > 0:
		keys := sortedMapKeys(q.Prefix)
		var preds, scores []string
		for _, field := range keys {
			pe := q.Prefix[field]
			cleanField, fBoost := parseFieldBoost(field, 1.0)
			boost := fBoost
			if pe.HasBoost || pe.Boost != 0 {
				boost = pe.Boost * fBoost
			}
			p := t.compilePrefixPredicate(cleanField, pe.Value, pe.CaseInsensitive, nctx)
			preds = append(preds, p)
			if scoring {
				scores = append(scores, fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", p, boost))
			}
		}
		pred := strings.Join(preds, " AND ")
		score := "1.0"
		if scoring && len(scores) > 0 {
			score = strings.Join(scores, " + ")
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	case len(q.Wildcard) > 0:
		keys := sortedMapKeys(q.Wildcard)
		var preds, scores []string
		for _, field := range keys {
			we := q.Wildcard[field]
			cleanField, fBoost := parseFieldBoost(field, 1.0)
			boost := fBoost
			if we.HasBoost || we.Boost != 0 {
				boost = we.Boost * fBoost
			}
			p := t.compileWildcardPredicate(cleanField, we.Value, we.CaseInsensitive, nctx)
			preds = append(preds, p)
			if scoring {
				scores = append(scores, fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", p, boost))
			}
		}
		pred := strings.Join(preds, " AND ")
		score := "1.0"
		if scoring && len(scores) > 0 {
			score = strings.Join(scores, " + ")
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	case len(q.Regexp) > 0:
		keys := sortedMapKeys(q.Regexp)
		var preds []string
		var safePreds []string
		var scores []string
		usesFT := false
		compileSingleRegexp := func(field string, re esast.RegexpEntry) (string, string, bool) {
			origField := field
			if origField == "_ignored" && nctx == nil {
				if re.Flags != internalRawRE2Flag && !t.checkRegexLengthLimit(re.Value) {
					return "FALSE", "FALSE", false
				}
				if re.Flags == internalRawRE2Flag {
					pat := re.Value
					if re.CaseInsensitive && !strings.HasPrefix(pat, "(?i)") {
						pat = "(?i)" + pat
					}
					arrPred := fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND _x REGEXP %s, `_ignored`)", quoteStr(pat))
					return arrPred, arrPred, false
				}
				compiledRE, errRE := CompileLuceneRegexpToSQLPredicates(re.Value, re.Flags, re.CaseInsensitive)
				if errRE != nil {
					if !t.inLenientQuery && t.searchErr == nil {
						t.searchErr = errRE
					}
					return "FALSE", "FALSE", false
				}
				if compiledRE.IsEmpty {
					return "FALSE", "FALSE", false
				}
				arrPred := fmt.Sprintf("array_exists(_x -> %s, `_ignored`)", compiledRE.ArrayElemSQL("_x"))
				return arrPred, arrPred, false
			}
			field, b := t.resolveFieldInNestedCtx(field, true, nctx)
			if !t.checkFieldSearchable(field, b) || t.isNonStandardQueryRestrictedField(origField, b, "regexp") || b.Kind == schema.StoragePromotedVector {
				return "FALSE", "FALSE", false
			}
			if re.Flags != internalRawRE2Flag && !t.checkRegexLengthLimit(re.Value) {
				return "FALSE", "FALSE", false
			}
			effCI := re.CaseInsensitive || (nctx != nil && b.EffectiveLowercase(true))
			wantCI := effCI || (!t.isBoundToNestedCtx(field, b, nctx) && b.EffectiveLowercase(true))
			if re.Flags == internalRawRE2Flag {
				pat := re.Value
				if wantCI && !strings.HasPrefix(pat, "(?i)") {
					pat = "(?i)" + pat
				}
				if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
					arrColExpr := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
					if isInLambdaCtxR67(nctx) {
						if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
							arrColExpr = fmt.Sprintf("TRY_CAST(%s AS ARRAY<STRING>)", arrColExpr)
						}
						arrPred := flatArrayRegexpSQLR67(arrColExpr, pat)
						return arrPred, arrPred, false
					}
					elemExpr := "_x"
					if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
						elemExpr = "CAST(_x AS STRING)"
					}
					arrPred := fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND %s REGEXP %s, %s)", elemExpr, quoteStr(pat), typedArrayExistsArg(b, arrColExpr))
					return arrPred, arrPred, false
				}
				col := t.sqlColumnRef(field, true, nctx)
				if nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued && !nctx.inLambda {
					relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
					arrPred := fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND _x REGEXP %s, %s)", quoteStr(pat), sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col))
					return arrPred, arrPred, false
				}
				qPat := quoteStr(pat)
				safePred := fmt.Sprintf("(%s IS NOT NULL AND %s REGEXP %s)", col, col, qPat)
				return fmt.Sprintf("%s REGEXP %s", col, qPat), safePred, false
			}
			compiledRE, errRE := CompileLuceneRegexpToSQLPredicates(re.Value, re.Flags, wantCI)
			if errRE != nil {
				if !t.inLenientQuery && t.searchErr == nil {
					t.searchErr = errRE
				}
				return "FALSE", "FALSE", false
			}
			if compiledRE.IsEmpty {
				return "FALSE", "FALSE", false
			}
			if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
				arrColExpr := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
				if isInLambdaCtxR67(nctx) {
					if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
						arrColExpr = fmt.Sprintf("TRY_CAST(%s AS ARRAY<STRING>)", arrColExpr)
					}
					_, arrPred, _ := compiledRE.ScalarSQL(fmt.Sprintf("element_at(%s, 1)", arrColExpr), false, false)
					return arrPred, arrPred, false
				}
				elemExpr := "_x"
				if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
					elemExpr = "CAST(_x AS STRING)"
				}
				arrPred := fmt.Sprintf("array_exists(_x -> %s, %s)", compiledRE.ArrayElemSQL(elemExpr), typedArrayExistsArg(b, arrColExpr))
				return arrPred, arrPred, false
			}
			col := t.sqlColumnRef(field, true, nctx)
			if b.ESType == "flattened" {
				if isRoot, isSubKey := t.flattenedFieldMode(field, b); isSubKey {
					rawVar := t.flattenedRawVariantRef(field, b, nctx)
					_, scalarSafe, _ := compiledRE.ScalarSQL(col, false, false)
					if isInLambdaCtxR67(nctx) {
						return scalarSafe, scalarSafe, false
					}
					arrPred := fmt.Sprintf("(%s OR array_exists(_x -> %s, TRY_CAST(%s AS ARRAY<STRING>)))", scalarSafe, compiledRE.ArrayElemSQL("_x"), rawVar)
					return arrPred, arrPred, false
				} else if isRoot {
					return compiledRE.ScalarSQL(col, false, false)
				}
			}
			if nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued && !nctx.inLambda {
				relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
				arrPred := fmt.Sprintf("array_exists(_x -> %s, %s)", compiledRE.ArrayElemSQL("_x"), sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col))
				return arrPred, arrPred, false
			}
			isTokenizedText := b.DorisType == schema.DorisString && (schema.IsTextLikeESType(b.ESType) || field == "_all_text")
			allowMatchRegexp := nctx == nil && !b.NotIndexed && b.Kind != schema.StorageDynamicVariant && b.DorisType != schema.DorisVarchar && !effCI && !wantCI
			return compiledRE.ScalarSQL(col, allowMatchRegexp, isTokenizedText)
		}
		for _, field := range keys {
			re := q.Regexp[field]
			cleanField, fBoost := parseFieldBoost(field, 1.0)
			fieldBoost := fBoost
			if re.HasBoost || re.Boost != 0 {
				fieldBoost = re.Boost * fBoost
			}
			if strings.ContainsAny(cleanField, "*?") && t.Schema != nil {
				exp := t.expandFieldPatternForContext(cleanField, nctx)
				if len(exp) == 0 {
					if nctx != nil || (cleanField != "*" && len(t.Schema.Fields) > 0) {
						preds = append(preds, "FALSE")
						safePreds = append(safePreds, "FALSE")
						if scoring {
							scores = append(scores, "(CASE WHEN FALSE THEN 0.0000 ELSE 0.0 END)")
						}
						continue
					}
					w, sw, ft := compileSingleRegexp("_all_text", re)
					preds = append(preds, w)
					safePreds = append(safePreds, sw)
					if scoring {
						scores = append(scores, fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", sw, fieldBoost))
					}
					usesFT = usesFT || ft
					continue
				}
				var wDisj, swDisj []string
				for _, bf := range exp {
					w, sw, ft := compileSingleRegexp(bf.Field, re)
					wDisj = append(wDisj, w)
					swDisj = append(swDisj, sw)
					usesFT = usesFT || ft
				}
				var wCombined, swCombined string
				if len(wDisj) == 1 {
					wCombined = wDisj[0]
					swCombined = swDisj[0]
				} else {
					wCombined = "(" + strings.Join(wDisj, " OR ") + ")"
					swCombined = "(" + strings.Join(swDisj, " OR ") + ")"
				}
				preds = append(preds, wCombined)
				safePreds = append(safePreds, swCombined)
				if scoring {
					scores = append(scores, fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", swCombined, fieldBoost))
				}
				continue
			}
			w, sw, ft := compileSingleRegexp(cleanField, re)
			preds = append(preds, w)
			safePreds = append(safePreds, sw)
			if scoring {
				scores = append(scores, fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", sw, fieldBoost))
			}
			usesFT = usesFT || ft
		}
		safeWhere := strings.Join(safePreds, " AND ")
		scoreSQL := "1.0"
		if scoring && len(scores) > 0 {
			scoreSQL = strings.Join(scores, " + ")
		}
		return CompiledQuery{WhereSQL: strings.Join(preds, " AND "), SafeWhereSQL: safeWhere, ScoreSQL: scoreSQL, UsesFulltextMatch: usesFT}
	case len(q.Match) > 0:
		keys := sortedMapKeys(q.Match)
		if len(keys) == 1 {
			me := q.Match[keys[0]]
			cleanKey0, fBoost := parseFieldBoost(keys[0], 1.0)
			effBoost := me.Boost * fBoost
			qStr := ""
			if me.Query != nil {
				qStr = strings.TrimSpace(fmt.Sprintf("%v", me.Query))
			}
			if me.CutoffFrequency > 0 {
				if cp, ok := t.compileCommonTermsQueryR64(keys[0], qStr, me.Operator, "or", me.CutoffFrequency, me.MinimumShouldMatch, me.Analyzer, me.ZeroTermsQuery, me.Boost, scoring, nctx, false); ok {
					return cp
				}
			}
			if cp, ok := t.compileMatchWithAnalysisGraphOpts(keys[0], qStr, me.Operator, me.Analyzer, me.ZeroTermsQuery, me.MinimumShouldMatch, me.Fuzziness, me.PrefixLength, me.FuzzyTranspositions, me.AutoGenerateSynonymsPhraseQuery, me.Boost, scoring, nctx); ok {
				return cp
			}
			effKey0, b := t.resolveFieldInNestedCtx(cleanKey0, false, nctx)
			effAnalyzer := me.Analyzer
			if effAnalyzer == "" {
				effAnalyzer = b.Analyzer
			}
			filteredTokens, allStopwords := filterStopwordTokens(qStr, effAnalyzer, me.ZeroTermsQuery)
			if (qStr == "" || allStopwords) && strings.EqualFold(me.ZeroTermsQuery, "all") {
				return CompiledQuery{WhereSQL: "TRUE", SafeWhereSQL: "TRUE", ScoreSQL: fmt.Sprintf("%.4f", effBoost)}
			}
			if allStopwords {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			queryForMatch := me.Query
			if len(filteredTokens) > 0 && len(filteredTokens) < len(strings.Fields(qStr)) {
				qStr = strings.Join(filteredTokens, " ")
				queryForMatch = qStr
			}
			if me.MinimumShouldMatch != nil {
				tokens := strings.Fields(qStr)
				if !strings.ContainsAny(cleanKey0, "*?") && isExactKeywordField(effKey0, b) && qStr != "" {
					tokens = []string{qStr}
				}
				if len(tokens) == 1 && parseMinShouldMatch(me.MinimumShouldMatch, 1, true) > 1 {
					return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
				}
				if len(tokens) > 1 && !strings.EqualFold(me.Operator, "and") {
					var shoulds []esast.Query
					for _, tok := range tokens {
						shoulds = append(shoulds, esast.Query{
							Match: map[string]esast.MatchEntry{
								keys[0]: {
									Query:               tok,
									Operator:            "or",
									Analyzer:            me.Analyzer,
									Fuzziness:           me.Fuzziness,
									PrefixLength:        me.PrefixLength,
									FuzzyTranspositions: me.FuzzyTranspositions,
									Lenient:             me.Lenient,
									Boost:               1.0,
								},
							},
						})
					}
					boost := me.Boost
					return t.compileBool(&esast.BoolQuery{
						Should:             shoulds,
						MinimumShouldMatch: me.MinimumShouldMatch,
						Boost:              &boost,
					}, scoring, nctx)
				}
			}
			if me.Fuzziness != nil {
				return t.compileFuzzyFieldWithOpts(keys[0], queryForMatch, me.Operator, me.Fuzziness, false, me.PrefixLength, me.FuzzyTranspositions, me.Boost, scoring, nctx)
			}
			return t.compileMatchFieldWithAnalyzer(keys[0], queryForMatch, me.Operator, me.Analyzer, me.Boost, scoring, nctx)
		}
		var subs []esast.Query
		for _, k := range keys {
			subs = append(subs, esast.Query{Match: map[string]esast.MatchEntry{k: q.Match[k]}})
		}
		return t.compileBool(&esast.BoolQuery{Must: subs}, scoring, nctx)
	case len(q.MatchPhrase) > 0:
		keys := sortedMapKeys(q.MatchPhrase)
		if len(keys) == 1 {
			pe := q.MatchPhrase[keys[0]]
			if cp, ok := t.compileMatchPhraseWithAnalysisGraph(keys[0], pe.Query, pe.Slop, pe.Analyzer, pe.ZeroTermsQuery, false, pe.Boost, scoring, nctx); ok {
				return cp
			}
			cleanKey0, fBoost := parseFieldBoost(keys[0], 1.0)
			_, b := t.resolveFieldInNestedCtx(cleanKey0, false, nctx)
			effAnalyzer := pe.Analyzer
			if effAnalyzer == "" {
				effAnalyzer = b.Analyzer
			}
			filteredTokens, allStopwords := filterStopwordTokens(pe.Query, effAnalyzer, pe.ZeroTermsQuery)
			if (strings.TrimSpace(pe.Query) == "" || allStopwords) && strings.EqualFold(pe.ZeroTermsQuery, "all") {
				return CompiledQuery{WhereSQL: "TRUE", SafeWhereSQL: "TRUE", ScoreSQL: fmt.Sprintf("%.4f", pe.Boost*fBoost)}
			}
			if allStopwords {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			if len(filteredTokens) > 0 && len(filteredTokens) < len(strings.Fields(strings.TrimSpace(pe.Query))) {
				pe.Query = strings.Join(filteredTokens, " ")
			}
			return t.compileMatchPhraseField(keys[0], pe.Query, pe.Slop, pe.Boost, false, scoring, nctx)
		}
		var subs []esast.Query
		for _, k := range keys {
			subs = append(subs, esast.Query{MatchPhrase: map[string]esast.PhraseEntry{k: q.MatchPhrase[k]}})
		}
		return t.compileBool(&esast.BoolQuery{Must: subs}, scoring, nctx)
	case len(q.MatchPhrasePrefix) > 0:
		keys := sortedMapKeys(q.MatchPhrasePrefix)
		if len(keys) == 1 {
			pe := q.MatchPhrasePrefix[keys[0]]
			if cp, ok := t.compileMatchPhraseWithAnalysisGraph(keys[0], pe.Query, pe.Slop, pe.Analyzer, pe.ZeroTermsQuery, true, pe.Boost, scoring, nctx); ok {
				return cp
			}
			cleanKey0, fBoost := parseFieldBoost(keys[0], 1.0)
			_, b := t.resolveFieldInNestedCtx(cleanKey0, false, nctx)
			effAnalyzer := pe.Analyzer
			if effAnalyzer == "" {
				effAnalyzer = b.Analyzer
			}
			filteredTokens, allStopwords := filterStopwordTokens(pe.Query, effAnalyzer, pe.ZeroTermsQuery)
			if (strings.TrimSpace(pe.Query) == "" || allStopwords) && strings.EqualFold(pe.ZeroTermsQuery, "all") {
				return CompiledQuery{WhereSQL: "TRUE", SafeWhereSQL: "TRUE", ScoreSQL: fmt.Sprintf("%.4f", pe.Boost*fBoost)}
			}
			if allStopwords {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			if len(filteredTokens) > 0 && len(filteredTokens) < len(strings.Fields(strings.TrimSpace(pe.Query))) {
				pe.Query = strings.Join(filteredTokens, " ")
			}
			return t.compileMatchPhraseField(keys[0], pe.Query, pe.Slop, pe.Boost, true, scoring, nctx)
		}
		var subs []esast.Query
		for _, k := range keys {
			subs = append(subs, esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{k: q.MatchPhrasePrefix[k]}})
		}
		return t.compileBool(&esast.BoolQuery{Must: subs}, scoring, nctx)
	case len(q.MatchBoolPrefix) > 0:
		keys := sortedMapKeys(q.MatchBoolPrefix)
		if len(keys) == 1 {
			return t.compileMatchBoolPrefixRound62(keys[0], q.MatchBoolPrefix[keys[0]], scoring, nctx)
		}
		var subs []esast.Query
		for _, k := range keys {
			subs = append(subs, esast.Query{MatchBoolPrefix: map[string]esast.PhraseEntry{k: q.MatchBoolPrefix[k]}})
		}
		return t.compileBool(&esast.BoolQuery{Must: subs}, scoring, nctx)
	case len(q.Common) > 0:
		keys := sortedMapKeys(q.Common)
		if len(keys) == 1 {
			ce := q.Common[keys[0]]
			qStr := ""
			if ce.Query != nil {
				qStr = strings.TrimSpace(fmt.Sprintf("%v", ce.Query))
			}
			if qStr == "" {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			if cp, ok := t.compileCommonTermsQueryR64(keys[0], qStr, ce.LowFreqOperator, ce.HighFreqOperator, ce.CutoffFrequency, ce.MinimumShouldMatch, ce.Analyzer, "", ce.Boost, scoring, nctx, true); ok {
				return cp
			}
			lowOp := ce.LowFreqOperator
			if lowOp == "" {
				lowOp = "or"
			}
			highOp := ce.HighFreqOperator
			if highOp == "" {
				highOp = "or"
			}
			tokens := strings.Fields(qStr)
			var lowFreq, highFreq []string
			for _, tok := range tokens {
				cleanTok := strings.ToLower(strings.Trim(tok, ".,!?;:\"'()[]{}"))
				if ce.CutoffFrequency > 0 && defaultEnglishStopwords[cleanTok] {
					highFreq = append(highFreq, tok)
				} else {
					lowFreq = append(lowFreq, tok)
				}
			}
			activeTokens := lowFreq
			activeOp := lowOp
			if len(activeTokens) == 0 {
				activeTokens = highFreq
				activeOp = highOp
			}
			return t.CompileQuery(&esast.Query{
				Match: map[string]esast.MatchEntry{
					keys[0]: {
						Query:              strings.Join(activeTokens, " "),
						Operator:           activeOp,
						MinimumShouldMatch: ce.MinimumShouldMatch,
						Analyzer:           ce.Analyzer,
						Boost:              ce.Boost,
						HasBoost:           ce.HasBoost,
					},
				},
			}, scoring, nctx)
		}
		var subs []esast.Query
		for _, k := range keys {
			subs = append(subs, esast.Query{Common: map[string]esast.CommonTermsEntry{k: q.Common[k]}})
		}
		return t.compileBool(&esast.BoolQuery{Must: subs}, scoring, nctx)
	case q.MultiMatch != nil:
		return t.compileMultiMatch(q.MultiMatch, scoring, nctx)
	case q.QueryString != nil:
		prevQS := t.inQueryString
		t.inQueryString = true
		res := t.compileQueryStringEntry(q.QueryString, scoring, nctx, false)
		t.inQueryString = prevQS
		return res
	case q.SimpleQueryString != nil:
		prevQS := t.inQueryString
		t.inQueryString = true
		res := t.compileQueryStringEntry(q.SimpleQueryString, scoring, nctx, true)
		t.inQueryString = prevQS
		return res
	case q.Nested != nil:
		return t.compileNestedWithParent(q.Nested, scoring, nctx)
	case q.ConstantScore != nil:
		inner := t.CompileQuery(&q.ConstantScore.Filter, scoring, nctx)
		boost := 1.0
		if q.ConstantScore.Boost != nil {
			boost = *q.ConstantScore.Boost
		}
		safeCond := inner.EffectiveSafeWhere()
		scoreSQL := fmt.Sprintf("%.4f", boost)
		if scoring {
			scoreSQL = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", safeCond, boost)
		}
		return CompiledQuery{
			WhereSQL:          inner.WhereSQL,
			SafeWhereSQL:      safeCond,
			ScoreSQL:          scoreSQL,
			UsesFulltextMatch: false,
		}
	case q.FunctionScore != nil:
		return t.compileFunctionScore(q.FunctionScore, nctx)
	case q.ScriptScore != nil:
		return t.compileScriptScore(q.ScriptScore, scoring, nctx)
	case q.Script != nil:
		return t.compileScriptQuery(q.Script, scoring, nctx)
	case q.KNN != nil:
		return t.compileKNN(q.KNN, scoring, nctx)
	case q.GeoDistance != nil:
		return t.compileGeoDistance(q.GeoDistance, scoring, nctx)
	case q.GeoBoundingBox != nil:
		return t.compileGeoBoundingBox(q.GeoBoundingBox, scoring, nctx)
	case q.GeoPolygon != nil:
		return t.compileGeoPolygon(q.GeoPolygon, scoring, nctx)
	case q.GeoShape != nil:
		return t.compileGeoShape(q.GeoShape, scoring, nctx)
	case q.GeoGrid != nil:
		return t.compileGeoGrid(q.GeoGrid, scoring, nctx)
	case q.Wrapper != nil:
		return t.compileWrapperQuery(q.Wrapper, scoring, nctx)
	case q.Pinned != nil:
		return t.compilePinnedQuery(q.Pinned, scoring, nctx)
	case q.MoreLikeThis != nil:
		return t.compileMoreLikeThis(q.MoreLikeThis, scoring, nctx)
	case len(q.Intervals) > 0:
		return t.compileIntervalsQuery(q.Intervals, scoring, nctx)
	case len(q.SpanTerm) > 0 || q.SpanNear != nil || q.SpanOr != nil || q.SpanNot != nil || q.SpanFirst != nil || q.SpanMulti != nil || q.SpanContaining != nil || q.SpanWithin != nil || q.FieldMaskingSpan != nil:
		return t.compileSpanQuery(q, scoring, nctx)
	case q.RankFeature != nil:
		return t.compileRankFeature(q.RankFeature, scoring, nctx)
	case q.DistanceFeature != nil:
		return t.compileDistanceFeature(q.DistanceFeature, scoring, nctx)
	case q.HasChild != nil:
		return t.compileHasChild(q.HasChild, scoring, nctx)
	case q.HasParent != nil:
		return t.compileHasParent(q.HasParent, scoring, nctx)
	case q.ParentID != nil:
		return t.compileParentID(q.ParentID, scoring, nctx)
	case q.Percolate != nil:
		return t.compilePercolate(q.Percolate, scoring, nctx)
	case q.Rule != nil:
		return t.compileRuleQuery(q.Rule, scoring, nctx)
	case q.SparseVector != nil:
		return t.compileSparseVectorQuery(q.SparseVector, scoring, nctx)
	case q.Hybrid != nil:
		return t.compileHybridFallbackR74(q.Hybrid, scoring, nctx)
	}
	return CompiledQuery{WhereSQL: "TRUE", ScoreSQL: "1.0"}
}

func (t *Transpiler) compileHybridFallbackR74(hyb *esast.HybridQuerySpec, scoring bool, nctx *nestedCtx) CompiledQuery {
	if hyb == nil || len(hyb.Queries) == 0 {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	bq := &esast.BoolQuery{
		Should: hyb.Queries,
	}
	if hyb.Filter != nil {
		bq.Filter = esast.QuerySlice{*hyb.Filter}
	}
	res := t.compileBool(bq, scoring, nctx)
	if hyb.Boost != nil && scoring && *hyb.Boost != 1.0 {
		res.ScoreSQL = fmt.Sprintf("(%.4f * (%s))", *hyb.Boost, res.ScoreSQL)
	}
	return res
}

func (t *Transpiler) compileGeoDistance(gd *esast.GeoDistanceQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	if gd == nil || gd.Field == "" {
		return CompiledQuery{WhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	resolvedField, b := t.resolveFieldInNestedCtx(gd.Field, false, nctx)
	if !t.checkFieldSearchable(resolvedField, b) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType == "" && gd.IgnoreUnmapped {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType != "" && b.ESType != "geo_point" && b.ESType != "geo_shape" && (!t.inGeoGridQuery || (b.ESType != "point" && b.ESType != "shape")) {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("query_shard_exception: failed to find geo_point field [%s]", resolvedField)
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	tLonStr := strconv.FormatFloat(gd.Lon, 'f', -1, 64)
	tLatStr := strconv.FormatFloat(gd.Lat, 'f', -1, 64)
	distStr := strconv.FormatFloat(gd.DistanceMeters, 'f', -1, 64)

	var whereSQL string
	if nctx != nil && nctx.elemVar != "" && ((b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) || strings.HasPrefix(resolvedField, nctx.nestedPath+".")) {
		elemExpr := t.sqlColumnRef(resolvedField, true, nctx)
		latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
		lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
		whereSQL = fmt.Sprintf("(%s IS NOT NULL AND ST_Distance_Sphere(%s, %s, %s, %s) <= %s)",
			elemExpr, lonExpr, latExpr, tLonStr, tLatStr, distStr)
	} else if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
		arrCol := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
		if isInLambdaCtxR67(nctx) {
			elemExpr := fmt.Sprintf("element_at(%s, 1)", arrCol)
			latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
			lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
			whereSQL = fmt.Sprintf("(%s IS NOT NULL AND ST_Distance_Sphere(%s, %s, %s, %s) <= %s)",
				elemExpr, lonExpr, latExpr, tLonStr, tLatStr, distStr)
		} else {
			latExpr := "TRY_CAST(SPLIT_PART(_x, ',', 1) AS DOUBLE)"
			lonExpr := "TRY_CAST(SPLIT_PART(_x, ',', 2) AS DOUBLE)"
			whereSQL = fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND ST_Distance_Sphere(%s, %s, %s, %s) <= %s, %s)",
				lonExpr, latExpr, tLonStr, tLatStr, distStr, arrCol)
		}
	} else {
		latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(resolvedField, b)
		whereSQL = fmt.Sprintf("(%s AND ST_Distance_Sphere(%s, %s, %s, %s) <= %s)",
			notNullCond, lonExpr, latExpr, tLonStr, tLatStr, distStr)
	}

	scoreSQL := "1.0"
	if scoring && gd.Boost != nil {
		scoreSQL = fmt.Sprintf("%.4f", *gd.Boost)
	}
	return CompiledQuery{
		WhereSQL:     whereSQL,
		SafeWhereSQL: whereSQL,
		ScoreSQL:     scoreSQL,
	}
}

func (t *Transpiler) compileGeoBoundingBox(gb *esast.GeoBoundingBoxQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	if gb == nil || gb.Field == "" {
		return CompiledQuery{WhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	resolvedField, b := t.resolveFieldInNestedCtx(gb.Field, false, nctx)
	if !t.checkFieldSearchable(resolvedField, b) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType == "" && gb.IgnoreUnmapped {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType != "" && b.ESType != "geo_point" && b.ESType != "geo_shape" && (!t.inGeoGridQuery || (b.ESType != "point" && b.ESType != "shape")) {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("query_shard_exception: failed to find geo_point field [%s]", resolvedField)
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	topStr := strconv.FormatFloat(gb.Top, 'f', -1, 64)
	bottomStr := strconv.FormatFloat(gb.Bottom, 'f', -1, 64)
	leftStr := strconv.FormatFloat(gb.Left, 'f', -1, 64)
	rightStr := strconv.FormatFloat(gb.Right, 'f', -1, 64)

	buildBBoxCond := func(latExpr, lonExpr string) string {
		latCond := fmt.Sprintf("%s >= %s AND %s <= %s", latExpr, bottomStr, latExpr, topStr)
		var lonCond string
		if gb.Left <= gb.Right {
			lonCond = fmt.Sprintf("%s >= %s AND %s <= %s", lonExpr, leftStr, lonExpr, rightStr)
		} else {
			lonCond = fmt.Sprintf("(%s >= %s OR %s <= %s)", lonExpr, leftStr, lonExpr, rightStr)
		}
		return fmt.Sprintf("%s AND %s", latCond, lonCond)
	}

	var whereSQL string
	if nctx != nil && nctx.elemVar != "" && ((b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) || strings.HasPrefix(resolvedField, nctx.nestedPath+".")) {
		elemExpr := t.sqlColumnRef(resolvedField, true, nctx)
		latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
		lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
		whereSQL = fmt.Sprintf("(%s IS NOT NULL AND %s)", elemExpr, buildBBoxCond(latExpr, lonExpr))
	} else if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
		arrCol := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
		if isInLambdaCtxR67(nctx) {
			elemExpr := fmt.Sprintf("element_at(%s, 1)", arrCol)
			latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
			lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
			whereSQL = fmt.Sprintf("(%s IS NOT NULL AND %s)", elemExpr, buildBBoxCond(latExpr, lonExpr))
		} else {
			latExpr := "TRY_CAST(SPLIT_PART(_x, ',', 1) AS DOUBLE)"
			lonExpr := "TRY_CAST(SPLIT_PART(_x, ',', 2) AS DOUBLE)"
			whereSQL = fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND %s, %s)", buildBBoxCond(latExpr, lonExpr), arrCol)
		}
	} else {
		latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(resolvedField, b)
		whereSQL = fmt.Sprintf("(%s AND %s)", notNullCond, buildBBoxCond(latExpr, lonExpr))
	}

	scoreSQL := "1.0"
	if scoring && gb.Boost != nil {
		scoreSQL = fmt.Sprintf("%.4f", *gb.Boost)
	}
	return CompiledQuery{
		WhereSQL:     whereSQL,
		SafeWhereSQL: whereSQL,
		ScoreSQL:     scoreSQL,
	}
}

func (t *Transpiler) extractGeoPointExprs(resolvedField string, b schema.FieldBinding) (latExpr, lonExpr, notNullCond string) {
	if latR63, lonR63, nnR63 := t.BuildGeoPointOrShapeLatLonExprsR63(resolvedField, b); latR63 != "" {
		return latR63, lonR63, nnR63
	}
	if b.Kind == schema.StoragePromotedScalar && b.ColumnName != "" {
		col := fmt.Sprintf("`%s`", b.ColumnName)
		latExpr = fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", col)
		lonExpr = fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", col)
		notNullCond = fmt.Sprintf("%s IS NOT NULL", col)
		return latExpr, lonExpr, notNullCond
	}
	if t.unindexedFields != nil && resolvedField != "" {
		t.unindexedFields[strings.TrimSuffix(resolvedField, ".keyword")] = true
	}
	segs := b.SourceJSONPath
	if len(segs) == 0 {
		segs = strings.Split(resolvedField, ".")
	}
	var pathBuilder strings.Builder
	for _, seg := range segs {
		_, _ = fmt.Fprintf(&pathBuilder, "[%s]", quoteStr(seg))
	}
	docRef := fmt.Sprintf("`_doc`%s", pathBuilder.String())
	srcLat, srcLon := buildSingleGeoScalarLatLonSQLR63(sqlRuntimeSourceStringExpr(resolvedField))
	docCSVLat := fmt.Sprintf("CASE WHEN TRY_CAST(%s AS STRING) NOT LIKE '[%%' AND TRY_CAST(%s AS STRING) NOT REGEXP '^[[:space:]]*[A-Za-z{]' AND LOCATE(',', TRY_CAST(%s AS STRING)) > 0 THEN TRY_CAST(SPLIT_PART(TRY_CAST(%s AS STRING), ',', 1) AS DOUBLE) ELSE NULL END", docRef, docRef, docRef, docRef)
	docCSVLon := fmt.Sprintf("CASE WHEN TRY_CAST(%s AS STRING) NOT LIKE '[%%' AND TRY_CAST(%s AS STRING) NOT REGEXP '^[[:space:]]*[A-Za-z{]' AND LOCATE(',', TRY_CAST(%s AS STRING)) > 0 THEN TRY_CAST(SPLIT_PART(TRY_CAST(%s AS STRING), ',', 2) AS DOUBLE) ELSE NULL END", docRef, docRef, docRef, docRef)
	latExpr = fmt.Sprintf("COALESCE(TRY_CAST(%s['lat'] AS DOUBLE), %s, TRY_CAST(element_at(TRY_CAST(%s AS ARRAY<DOUBLE>), 2) AS DOUBLE), TRY_CAST(element_at(TRY_CAST(%s['coordinates'] AS ARRAY<DOUBLE>), 2) AS DOUBLE), %s)", docRef, docCSVLat, docRef, docRef, srcLat)
	lonExpr = fmt.Sprintf("COALESCE(TRY_CAST(%s['lon'] AS DOUBLE), %s, TRY_CAST(element_at(TRY_CAST(%s AS ARRAY<DOUBLE>), 1) AS DOUBLE), TRY_CAST(element_at(TRY_CAST(%s['coordinates'] AS ARRAY<DOUBLE>), 1) AS DOUBLE), %s)", docRef, docCSVLon, docRef, docRef, srcLon)
	notNullCond = fmt.Sprintf("%s IS NOT NULL AND %s IS NOT NULL", latExpr, lonExpr)
	return latExpr, lonExpr, notNullCond
}

func (t *Transpiler) compileKNN(kq *esast.KNNQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	return t.compileKNNRound61(kq, scoring, nctx)
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if k == "_name" && len(m) > 1 {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (t *Transpiler) compileDisMax(dm *esast.DisMaxQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	if dm == nil || len(dm.Queries) == 0 {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	var disjuncts, safeDisjuncts, scores []string
	usesFT := false
	for i := range dm.Queries {
		c := t.CompileQuery(&dm.Queries[i], scoring, nctx)
		if c.WhereSQL == "FALSE" && len(dm.Queries) > 1 {
			continue
		}
		disjuncts = append(disjuncts, fmt.Sprintf("(%s)", c.WhereSQL))
		safeDisjuncts = append(safeDisjuncts, fmt.Sprintf("(%s)", c.EffectiveSafeWhere()))
		if scoring {
			scores = append(scores, c.ScoreSQL)
		}
		usesFT = usesFT || c.UsesFulltextMatch
	}
	if len(disjuncts) == 0 {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	boost := 1.0
	if dm.Boost != nil {
		boost = *dm.Boost
	}
	scoreSQL := fmt.Sprintf("%.4f", boost)
	if scoring && len(scores) > 0 {
		maxExpr := scores[0]
		if len(scores) > 1 {
			maxExpr = fmt.Sprintf("GREATEST(%s)", strings.Join(scores, ", "))
		}
		tb := dm.TieBreaker
		if tb < 0 {
			tb = 0
		} else if tb > 1 {
			tb = 1
		}
		if tb > 0 && len(scores) > 1 {
			sumExpr := strings.Join(scores, " + ")
			scoreSQL = fmt.Sprintf("(%.4f * ((%.4f * %s) + (%.4f * (%s))))",
				boost, 1.0-tb, maxExpr, tb, sumExpr)
		} else {
			scoreSQL = fmt.Sprintf("(%.4f * %s)", boost, maxExpr)
		}
	}
	return CompiledQuery{
		WhereSQL:          "(" + strings.Join(disjuncts, " OR ") + ")",
		SafeWhereSQL:      "(" + strings.Join(safeDisjuncts, " OR ") + ")",
		ScoreSQL:          scoreSQL,
		UsesFulltextMatch: usesFT,
	}
}

func (t *Transpiler) compileBoosting(bq *esast.BoostingQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	if bq == nil {
		return CompiledQuery{WhereSQL: "TRUE", SafeWhereSQL: "TRUE", ScoreSQL: "1.0"}
	}
	pos := t.CompileQuery(&bq.Positive, scoring, nctx)
	neg := t.CompileQuery(&bq.Negative, true, nctx)
	negBoost := bq.EffectiveNegativeBoost()
	boost := 1.0
	if bq.Boost != nil {
		boost = *bq.Boost
	}
	scoreSQL := "1.0"
	if scoring {
		if queryContainsScript(&bq.Negative) || queryContainsScript(&bq.Positive) || containsSQLSubqueryR80(neg.EffectiveSafeWhere()) {
			scoreSQL = pos.ScoreSQL
		} else {
			negCond := neg.EffectiveSafeWhere()
			scoreSQL = fmt.Sprintf("(%.4f * (%s) * (CASE WHEN %s THEN %.4f ELSE 1.0 END))",
				boost, pos.ScoreSQL, negCond, negBoost)
		}
	}
	return CompiledQuery{
		WhereSQL:          pos.WhereSQL,
		SafeWhereSQL:      pos.EffectiveSafeWhere(),
		ScoreSQL:          scoreSQL,
		UsesFulltextMatch: pos.UsesFulltextMatch,
	}
}

func queryContainsScript(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Script != nil || q.ScriptScore != nil || QueryHasIntervalsScript(q) {
		return true
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.ScriptScore != nil {
			return true
		}
		for _, fn := range q.FunctionScore.Functions {
			if fn.ScriptScore != nil || queryContainsScript(fn.Filter) {
				return true
			}
		}
		if queryContainsScript(q.FunctionScore.Query) {
			return true
		}
	}
	if q.ConstantScore != nil && queryContainsScript(&q.ConstantScore.Filter) {
		return true
	}
	if q.Nested != nil && queryContainsScript(&q.Nested.Query) {
		return true
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil && queryContainsScript(q.Wrapper.Decoded) {
		return true
	}
	if q.Pinned != nil && queryContainsScript(q.Pinned.Organic) {
		return true
	}
	if q.Rule != nil && queryContainsScript(q.Rule.Organic) {
		return true
	}
	if q.HasChild != nil && queryContainsScript(&q.HasChild.Query) {
		return true
	}
	if q.HasParent != nil && queryContainsScript(&q.HasParent.Query) {
		return true
	}
	if q.SpanNear != nil {
		for i := range q.SpanNear.Clauses {
			if queryContainsScript(&q.SpanNear.Clauses[i]) {
				return true
			}
		}
	}
	if q.SpanOr != nil {
		for i := range q.SpanOr.Clauses {
			if queryContainsScript(&q.SpanOr.Clauses[i]) {
				return true
			}
		}
	}
	if q.SpanNot != nil && (queryContainsScript(q.SpanNot.Include) || queryContainsScript(q.SpanNot.Exclude)) {
		return true
	}
	if q.SpanFirst != nil && queryContainsScript(q.SpanFirst.Match) {
		return true
	}
	if q.SpanMulti != nil && queryContainsScript(q.SpanMulti.Match) {
		return true
	}
	if q.SpanContaining != nil && (queryContainsScript(q.SpanContaining.Big) || queryContainsScript(q.SpanContaining.Little)) {
		return true
	}
	if q.SpanWithin != nil && (queryContainsScript(q.SpanWithin.Big) || queryContainsScript(q.SpanWithin.Little)) {
		return true
	}
	if q.FieldMaskingSpan != nil && queryContainsScript(q.FieldMaskingSpan.Query) {
		return true
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryContainsScript(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		if queryContainsScript(&q.Boosting.Positive) || queryContainsScript(&q.Boosting.Negative) {
			return true
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryContainsScript(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsScript(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryContainsScript(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryContainsScript(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	return false
}

func queryContainsNestedScoring(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Nested != nil && !strings.EqualFold(q.Nested.ScoreMode, "none") {
		return true
	}
	if q.ConstantScore != nil && queryContainsNestedScoring(&q.ConstantScore.Filter) {
		return true
	}
	if q.FunctionScore != nil {
		if queryContainsNestedScoring(q.FunctionScore.Query) {
			return true
		}
		for i := range q.FunctionScore.Functions {
			if queryContainsNestedScoring(q.FunctionScore.Functions[i].Filter) {
				return true
			}
		}
	}
	if q.ScriptScore != nil && queryContainsNestedScoring(q.ScriptScore.Query) {
		return true
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil && queryContainsNestedScoring(q.Wrapper.Decoded) {
		return true
	}
	if q.Pinned != nil && queryContainsNestedScoring(q.Pinned.Organic) {
		return true
	}
	if q.Rule != nil && queryContainsNestedScoring(q.Rule.Organic) {
		return true
	}
	if q.HasChild != nil && queryContainsNestedScoring(&q.HasChild.Query) {
		return true
	}
	if q.HasParent != nil && queryContainsNestedScoring(&q.HasParent.Query) {
		return true
	}
	if q.SpanNear != nil {
		for i := range q.SpanNear.Clauses {
			if queryContainsNestedScoring(&q.SpanNear.Clauses[i]) {
				return true
			}
		}
	}
	if q.SpanOr != nil {
		for i := range q.SpanOr.Clauses {
			if queryContainsNestedScoring(&q.SpanOr.Clauses[i]) {
				return true
			}
		}
	}
	if q.SpanNot != nil && (queryContainsNestedScoring(q.SpanNot.Include) || queryContainsNestedScoring(q.SpanNot.Exclude)) {
		return true
	}
	if q.SpanFirst != nil && queryContainsNestedScoring(q.SpanFirst.Match) {
		return true
	}
	if q.SpanMulti != nil && queryContainsNestedScoring(q.SpanMulti.Match) {
		return true
	}
	if q.SpanContaining != nil && (queryContainsNestedScoring(q.SpanContaining.Big) || queryContainsNestedScoring(q.SpanContaining.Little)) {
		return true
	}
	if q.SpanWithin != nil && (queryContainsNestedScoring(q.SpanWithin.Big) || queryContainsNestedScoring(q.SpanWithin.Little)) {
		return true
	}
	if q.FieldMaskingSpan != nil && queryContainsNestedScoring(q.FieldMaskingSpan.Query) {
		return true
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryContainsNestedScoring(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		if queryContainsNestedScoring(&q.Boosting.Positive) || queryContainsNestedScoring(&q.Boosting.Negative) {
			return true
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryContainsNestedScoring(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsNestedScoring(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryContainsNestedScoring(&q.Bool.Should[i]) {
				return true
			}
		}
	}
	return false
}

func (t *Transpiler) compileBool(b *esast.BoolQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	var conjuncts []string
	var safeConjuncts []string
	var scoreTerms []string
	usesFT := false
	hasPositive := false
	allPosFalse := true
	hasNegFalse := false

	recordPosClause := func(w string) {
		hasPositive = true
		if w != "FALSE" && w != "(FALSE)" && w != "((FALSE))" {
			allPosFalse = false
		}
	}

	for i := range b.Must {
		c := t.CompileQuery(&b.Must[i], scoring, nctx)
		recordPosClause(c.WhereSQL)
		conjuncts = append(conjuncts, fmt.Sprintf("(%s)", c.WhereSQL))
		safeConjuncts = append(safeConjuncts, fmt.Sprintf("(%s)", c.EffectiveSafeWhere()))
		if scoring {
			scoreTerms = append(scoreTerms, c.ScoreSQL)
			usesFT = usesFT || c.UsesFulltextMatch
		}
	}
	for i := range b.Filter {
		c := t.CompileQuery(&b.Filter[i], false, nctx)
		recordPosClause(c.WhereSQL)
		conjuncts = append(conjuncts, fmt.Sprintf("(%s)", c.WhereSQL))
		safeConjuncts = append(safeConjuncts, fmt.Sprintf("(%s)", c.EffectiveSafeWhere()))
	}
	for i := range b.MustNot {
		c := t.CompileQuery(&b.MustNot[i], false, nctx)
		if queryContainsScript(&b.MustNot[i]) && (c.WhereSQL == "" || c.WhereSQL == "TRUE" || strings.Contains(c.WhereSQL, "(TRUE)")) {
			continue
		}
		var negW string
		if c.UsesFulltextMatch || strings.Contains(c.WhereSQL, "MATCH_") || strings.Contains(c.WhereSQL, "SEARCH(") || containsSQLSubqueryR80(c.WhereSQL) {
			// Doris BE does not allow MATCH_* or subqueries inside COALESCE(...)
			negW = negateFulltextWhereSQL(c.WhereSQL)
		} else if c.WhereSQL == "TRUE" || c.WhereSQL == "(TRUE)" {
			negW = "FALSE"
		} else if c.WhereSQL == "FALSE" || c.WhereSQL == "(FALSE)" {
			negW = "TRUE"
		} else {
			negW = negateBoolClauseSQLR66(c.WhereSQL)
		}
		if negW == "FALSE" || negW == "(FALSE)" {
			hasNegFalse = true
		}
		conjuncts = append(conjuncts, negW)
		sw := c.EffectiveSafeWhere()
		if strings.Contains(sw, "MATCH_") || strings.Contains(sw, "SEARCH(") || containsSQLSubqueryR80(sw) {
			safeConjuncts = append(safeConjuncts, negateFulltextWhereSQL(sw))
		} else if sw == "TRUE" || sw == "(TRUE)" {
			safeConjuncts = append(safeConjuncts, "FALSE")
		} else if sw == "FALSE" || sw == "(FALSE)" {
			safeConjuncts = append(safeConjuncts, "TRUE")
		} else {
			safeConjuncts = append(safeConjuncts, negateBoolClauseSQLR66(sw))
		}
	}
	minShould := 0
	if len(b.Should) > 0 {
		var disjuncts []string
		var safeDisjuncts []string
		shouldUsesFT := false
		for i := range b.Should {
			c := t.CompileQuery(&b.Should[i], scoring, nctx)
			if c.WhereSQL == "FALSE" && len(b.Should) > 1 {
				continue
			}
			disjuncts = append(disjuncts, fmt.Sprintf("(%s)", c.WhereSQL))
			safeDisjuncts = append(safeDisjuncts, fmt.Sprintf("(%s)", c.EffectiveSafeWhere()))
			if scoring {
				scoreTerms = append(scoreTerms, c.ScoreSQL)
				shouldUsesFT = shouldUsesFT || c.UsesFulltextMatch
			}
		}
		minShould = parseMinShouldMatch(b.MinimumShouldMatch, len(b.Should), len(b.Must) == 0 && len(b.Filter) == 0)
		if len(disjuncts) == 0 || minShould > len(disjuncts) {
			if minShould > 0 {
				recordPosClause("FALSE")
				conjuncts = append(conjuncts, "FALSE")
				safeConjuncts = append(safeConjuncts, "FALSE")
			}
		} else if minShould == 1 {
			joined := fmt.Sprintf("(%s)", strings.Join(disjuncts, " OR "))
			recordPosClause(joined)
			conjuncts = append(conjuncts, joined)
			safeConjuncts = append(safeConjuncts, fmt.Sprintf("(%s)", strings.Join(safeDisjuncts, " OR ")))
			usesFT = usesFT || shouldUsesFT
		} else if minShould > 1 {
			if minShould == len(disjuncts) {
				joined := fmt.Sprintf("(%s)", strings.Join(disjuncts, " AND "))
				recordPosClause(joined)
				conjuncts = append(conjuncts, joined)
				safeConjuncts = append(safeConjuncts, fmt.Sprintf("(%s)", strings.Join(safeDisjuncts, " AND ")))
				usesFT = usesFT || shouldUsesFT
			} else {
				hasSubqueryDisj := false
				for _, sd := range safeDisjuncts {
					if containsSQLSubqueryR80(sd) {
						hasSubqueryDisj = true
						break
					}
				}
				if hasSubqueryDisj {
					if combSQL, okComb := buildMinShouldMatchCombinationsR80(disjuncts, minShould); okComb {
						safeCombSQL, _ := buildMinShouldMatchCombinationsR80(safeDisjuncts, minShould)
						recordPosClause(combSQL)
						conjuncts = append(conjuncts, combSQL)
						safeConjuncts = append(safeConjuncts, safeCombSQL)
					} else {
						joined := fmt.Sprintf("(%s)", strings.Join(disjuncts, " OR "))
						recordPosClause(joined)
						conjuncts = append(conjuncts, joined)
						safeConjuncts = append(safeConjuncts, fmt.Sprintf("(%s)", strings.Join(safeDisjuncts, " OR ")))
					}
					usesFT = usesFT || shouldUsesFT
				} else {
					var intCasts []string
					for _, sd := range safeDisjuncts {
						intCasts = append(intCasts, fmt.Sprintf("CAST(COALESCE(%s, FALSE) AS INT)", sd))
					}
					msmCond := fmt.Sprintf("((%s) >= %d)", strings.Join(intCasts, " + "), minShould)
					joined := fmt.Sprintf("(%s)", strings.Join(disjuncts, " OR "))
					recordPosClause(joined)
					conjuncts = append(conjuncts, joined, msmCond)
					safeConjuncts = append(safeConjuncts, msmCond)
					usesFT = usesFT || shouldUsesFT
				}
			}
		}
	}

	if hasNegFalse || (hasPositive && allPosFalse) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}

	whereSQL := "TRUE"
	if len(conjuncts) > 0 {
		whereSQL = strings.Join(conjuncts, " AND ")
	}
	safeWhereSQL := "TRUE"
	if len(safeConjuncts) > 0 {
		safeWhereSQL = strings.Join(safeConjuncts, " AND ")
	}
	boost := 1.0
	if b.Boost != nil {
		boost = *b.Boost
	}
	scoreSQL := fmt.Sprintf("%.4f", boost)
	if scoring {
		if len(scoreTerms) == 0 {
			if safeWhereSQL != "TRUE" {
				scoreSQL = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", safeWhereSQL, boost)
			}
		} else {
			rawScore := fmt.Sprintf("(%.4f * (%s))", boost, strings.Join(scoreTerms, " + "))
			if len(b.Must) > 1 || (len(b.Must) > 0 && len(b.Should) > 0) || len(b.Filter) > 0 || len(b.MustNot) > 0 || minShould > 1 {
				scoreSQL = fmt.Sprintf("((CASE WHEN %s THEN 1.0000 ELSE 0.0 END) * %s)", safeWhereSQL, rawScore)
			} else {
				scoreSQL = rawScore
			}
		}
	}
	return CompiledQuery{
		WhereSQL:          whereSQL,
		SafeWhereSQL:      safeWhereSQL,
		ScoreSQL:          scoreSQL,
		UsesFulltextMatch: usesFT,
	}
}

func effectiveDorisScalarType(b schema.FieldBinding) schema.DorisScalarType {
	if b.DorisType == schema.DorisLargeIntArray {
		return schema.DorisLargeInt
	}
	if b.DorisType != schema.DorisString && b.DorisType != schema.DorisVarchar && b.DorisType != schema.DorisVariant {
		return b.DorisType
	}
	switch b.ESType {
	case "unsigned_long":
		return schema.DorisLargeInt
	case "date", "date_nanos", "long":
		return schema.DorisBigInt
	case "integer", "short", "byte", "token_count":
		return schema.DorisInt
	case "double", "float", "half_float", "scaled_float":
		return schema.DorisDouble
	case "boolean":
		return schema.DorisBoolean
	default:
		return b.DorisType
	}
}

func isScalarQueryCompatible(b schema.FieldBinding, queryVal any) bool {
	dt := effectiveDorisScalarType(b)
	s := strings.TrimSpace(fmt.Sprintf("%v", queryVal))
	switch dt {
	case schema.DorisLargeInt, schema.DorisLargeIntArray:
		if _, err := strconv.ParseUint(s, 10, 64); err == nil {
			return true
		}
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return true
		}
		f, err := strconv.ParseFloat(s, 64)
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case schema.DorisBigInt:
		if b.ESType == "date" || b.ESType == "date_nanos" || b.ESType == "" {
			if _, err := strconv.ParseInt(s, 10, 64); err == nil {
				return true
			}
			if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return true
			}
			_, ok := schema.ParseESDateWithFormatToEpochMillis(s, b.Format, time.Now().UTC())
			return ok
		}
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return true
		}
		if _, err := strconv.ParseUint(s, 10, 64); err == nil {
			return true
		}
		f, err := strconv.ParseFloat(s, 64)
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case schema.DorisInt, schema.DorisDouble:
		f, err := strconv.ParseFloat(s, 64)
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case schema.DorisBoolean:
		ls := strings.ToLower(s)
		return ls == "true" || ls == "false" || ls == "1" || ls == "0"
	default:
		return true
	}
}

func isExactKeywordField(field string, b schema.FieldBinding) bool {
	if field == "_id" || field == "_index" || field == "_version" || field == "_routing" {
		return true
	}
	return strings.HasSuffix(field, ".keyword") || b.ESType == "keyword" || b.ESType == "constant_keyword"
}

func isZeroFuzziness(fuzz any) bool {
	if fuzz == nil {
		return false
	}
	switch v := fuzz.(type) {
	case int:
		return v <= 0
	case int64:
		return v <= 0
	case float64:
		return v <= 0
	case json.Number:
		if f, err := v.Float64(); err == nil {
			return f <= 0
		}
	case string:
		s := strings.TrimSpace(v)
		if s == "0" || s == "0.0" {
			return true
		}
	}
	return false
}

func resolveFuzzyMaxEdits(fuzz any, wordRuneLen int) int {
	switch v := fuzz.(type) {
	case nil:
		if wordRuneLen < 3 {
			return 0
		}
		if wordRuneLen >= 6 {
			return 2
		}
		return 1
	case int:
		if v <= 0 {
			return 0
		}
		if v >= 2 {
			return 2
		}
		return 1
	case int64:
		if v <= 0 {
			return 0
		}
		if v >= 2 {
			return 2
		}
		return 1
	case float64:
		if v <= 0 {
			return 0
		}
		if v >= 2 {
			return 2
		}
		return 1
	case json.Number:
		if n, err := v.Int64(); err == nil {
			if n <= 0 {
				return 0
			}
			if n >= 2 {
				return 2
			}
			return 1
		}
		if f, err := v.Float64(); err == nil {
			if f <= 0 {
				return 0
			}
			if f >= 2 {
				return 2
			}
			return 1
		}
	case string:
		s := strings.ToUpper(strings.TrimSpace(v))
		switch s {
		case "0", "0.0":
			return 0
		case "1", "1.0":
			return 1
		case "2", "2.0":
			return 2
		}
		if s == "" || strings.HasPrefix(s, "AUTO") {
			low, high := 3, 6
			if strings.HasPrefix(s, "AUTO:") {
				parts := strings.Split(s[5:], ",")
				if len(parts) == 2 {
					if l, err1 := strconv.Atoi(strings.TrimSpace(parts[0])); err1 == nil {
						low = l
					}
					if h, err2 := strconv.Atoi(strings.TrimSpace(parts[1])); err2 == nil {
						high = h
					}
				}
			}
			if wordRuneLen < low {
				return 0
			}
			if wordRuneLen >= high {
				return 2
			}
			return 1
		}
	}
	return 1
}

func buildFuzzyEditDistanceRegex(word string, maxEdits int, prefixLen int, transpositions bool) string {
	runes := []rune(word)
	n := len(runes)
	if n == 0 {
		return ""
	}
	if n > 32 || maxEdits <= 0 {
		return regexp.QuoteMeta(word)
	}
	if prefixLen < 0 {
		prefixLen = 0
	}
	if prefixLen > n {
		prefixLen = n
	}
	fixedPrefix := ""
	if prefixLen > 0 {
		fixedPrefix = regexp.QuoteMeta(string(runes[:prefixLen]))
	}
	tail := runes[prefixLen:]
	m := len(tail)
	if m == 0 {
		if maxEdits >= 2 {
			return fixedPrefix + ".{0,2}"
		}
		return fixedPrefix + ".?"
	}
	esc := make([]string, m)
	for i, r := range tail {
		esc[i] = regexp.QuoteMeta(string(r))
	}
	seen := make(map[string]bool)
	var alts []string
	addAlt := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			alts = append(alts, p)
		}
	}
	addAlt(fixedPrefix + strings.Join(esc, ""))
	for i := 0; i < m; i++ {
		prefix := strings.Join(esc[:i], "")
		suffix := strings.Join(esc[i+1:], "")
		addAlt(fixedPrefix + prefix + ".?" + suffix)
	}
	for i := 0; i <= m; i++ {
		prefix := strings.Join(esc[:i], "")
		suffix := strings.Join(esc[i:], "")
		addAlt(fixedPrefix + prefix + "." + suffix)
	}
	if transpositions {
		for i := 0; i < m-1; i++ {
			prefix := strings.Join(esc[:i], "")
			suffix := strings.Join(esc[i+2:], "")
			addAlt(fixedPrefix + prefix + esc[i+1] + esc[i] + suffix)
		}
	}
	if maxEdits >= 2 && m <= 12 {
		for i := 0; i < m; i++ {
			for j := i + 1; j < m; j++ {
				p1 := strings.Join(esc[:i], "")
				p2 := strings.Join(esc[i+1:j], "")
				p3 := strings.Join(esc[j+1:], "")
				addAlt(fixedPrefix + p1 + ".?" + p2 + ".?" + p3)
			}
		}
		for i := 0; i <= m; i++ {
			prefix := strings.Join(esc[:i], "")
			suffix := strings.Join(esc[i:], "")
			addAlt(fixedPrefix + prefix + ".{0,2}" + suffix)
		}
		for i := 0; i < m; i++ {
			rem := make([]string, 0, m-1)
			rem = append(rem, esc[:i]...)
			rem = append(rem, esc[i+1:]...)
			for j := 0; j <= len(rem); j++ {
				addAlt(fixedPrefix + strings.Join(rem[:j], "") + ".?" + strings.Join(rem[j:], ""))
			}
		}
		if transpositions {
			for i := 0; i < m-1; i++ {
				swapped := make([]string, m)
				copy(swapped, esc)
				swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
				for j := 0; j < m; j++ {
					addAlt(fixedPrefix + strings.Join(swapped[:j], "") + ".?" + strings.Join(swapped[j+1:], ""))
				}
			}
		}
	}
	return strings.Join(alts, "|")
}

func (t *Transpiler) compileQueryStringEntry(qsq *esast.QueryStringQuery, scoring bool, nctx *nestedCtx, isSimple bool) CompiledQuery {
	if qsq == nil {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	eff := *qsq
	if strings.Contains(eff.DefaultField, "^") && len(eff.Fields) == 0 {
		eff.Fields = []string{eff.DefaultField}
		eff.DefaultField = ""
	}
	if eff.MinimumShouldMatch != nil {
		raw := strings.TrimSpace(eff.Query)
		simpleFlags := parseSimpleQueryFlags(eff.Flags, isSimple)
		tokens := tokenizeLuceneWithFlags(raw, isSimple, simpleFlags)
		if len(tokens) == 1 {
			core := strings.TrimSpace(strings.TrimLeft(tokens[0], "+-!"))
			isGroup := hasMatchingOuterParens(core)
			if !isGroup && !isSimple {
				if colonIdx := strings.IndexByte(core, ':'); colonIdx > 0 && core[colonIdx-1] != '\\' {
					if hasMatchingOuterParens(strings.TrimSpace(core[colonIdx+1:])) {
						isGroup = true
					}
				}
			}
			if !isGroup {
				if parseMinShouldMatch(eff.MinimumShouldMatch, 1, true) > 1 {
					return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
				}
				eff.MinimumShouldMatch = nil
			}
		}
	}
	return t.compileQueryStringWithMode(&eff, scoring, nctx, isSimple)
}

func (t *Transpiler) expandFieldPatternForContext(pattern string, nctx *nestedCtx) []schema.BoostedField {
	if nctx == nil || nctx.nestedPath == "" {
		return t.Schema.ExpandFieldPattern(pattern)
	}
	if t.Schema == nil {
		return nil
	}
	prefix := nctx.nestedPath + "."
	filterNested := func(in []schema.BoostedField) []schema.BoostedField {
		var out []schema.BoostedField
		for _, bf := range in {
			b := t.Schema.ResolveField(bf.Field)
			if b.NestedPath == nctx.nestedPath || strings.HasPrefix(bf.Field, prefix) {
				out = append(out, bf)
			}
		}
		return out
	}
	exp := filterNested(t.Schema.ExpandFieldPattern(pattern))
	if len(exp) == 0 && !strings.HasPrefix(pattern, prefix) {
		exp = filterNested(t.Schema.ExpandFieldPattern(prefix + pattern))
	}
	return exp
}

func parseFieldBoost(fieldWithBoost string, baseBoost float64) (string, float64) {
	if idx := strings.IndexByte(fieldWithBoost, '^'); idx >= 0 {
		cleanField := fieldWithBoost[:idx]
		if parsed, err := strconv.ParseFloat(fieldWithBoost[idx+1:], 64); err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) {
			return cleanField, baseBoost * parsed
		}
		return cleanField, baseBoost
	}
	return fieldWithBoost, baseBoost
}

func (t *Transpiler) compileFuzzyFieldWithOpts(
	field string,
	queryVal any,
	operator string,
	fuzziness any,
	caseInsensitive bool,
	prefixLength int,
	transpositions *bool,
	boost float64,
	scoring bool,
	nctx *nestedCtx,
) CompiledQuery {
	field, boost = parseFieldBoost(field, boost)
	if isZeroFuzziness(fuzziness) {
		if caseInsensitive {
			resolvedField, b := t.resolveFieldInNestedCtx(field, false, nctx)
			if isExactKeywordField(resolvedField, b) {
				return t.CompileQuery(&esast.Query{
					Term: map[string]esast.TermEntry{
						resolvedField: {Value: queryVal, CaseInsensitive: true, Boost: boost},
					},
				}, scoring, nctx)
			}
		}
		return t.compileMatchField(field, queryVal, operator, boost, scoring, nctx)
	}
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) == 0 {
			if nctx != nil || (field != "*" && len(t.Schema.Fields) > 0) {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			return t.compileFuzzyFieldWithOpts("_all_text", queryVal, operator, fuzziness, caseInsensitive, prefixLength, transpositions, boost, scoring, nctx)
		}
		var shoulds []esast.Query
		for _, bf := range exp {
			if caseInsensitive {
				shoulds = append(shoulds, esast.Query{
					Fuzzy: map[string]esast.FuzzyEntry{
						bf.Field: {
							Value:           queryVal,
							Fuzziness:       fuzziness,
							CaseInsensitive: true,
							PrefixLength:    prefixLength,
							Transpositions:  transpositions,
							Boost:           bf.Boost,
						},
					},
				})
			} else {
				shoulds = append(shoulds, esast.Query{
					Match: map[string]esast.MatchEntry{
						bf.Field: {
							Query:               queryVal,
							Operator:            operator,
							Fuzziness:           fuzziness,
							PrefixLength:        prefixLength,
							FuzzyTranspositions: transpositions,
							Boost:               bf.Boost,
						},
					},
				})
			}
		}
		b := boost
		return t.compileBool(&esast.BoolQuery{Should: shoulds, MinimumShouldMatch: 1, Boost: &b}, scoring, nctx)
	}
	origFuzzyField := field
	resolvedField, b := t.resolveFieldInNestedCtx(field, false, nctx)
	if !t.checkFieldSearchable(resolvedField, b) || t.isNonStandardQueryRestrictedField(origFuzzyField, b, "fuzzy") || b.Kind == schema.StoragePromotedVector {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if effDT := effectiveDorisScalarType(b); (b.Kind == schema.StoragePromotedScalar || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) && effDT != schema.DorisString && effDT != schema.DorisVarchar {
		return t.compileMatchField(field, queryVal, operator, boost, scoring, nctx)
	}
	if b.ESType == "ip" || schema.IsRangeFieldType(b.ESType) {
		return t.compileMatchField(field, queryVal, operator, boost, scoring, nctx)
	}
	queryStr := ""
	if queryVal != nil {
		queryStr = strings.TrimSpace(fmt.Sprintf("%v", queryVal))
	}
	if queryVal == nil || queryStr == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	allowTransp := true
	if transpositions != nil {
		allowTransp = *transpositions
	}
	if isExactKeywordField(resolvedField, b) {
		maxEdits := resolveFuzzyMaxEdits(fuzziness, len([]rune(queryStr)))
		if maxEdits <= 0 {
			return t.CompileQuery(&esast.Query{
				Term: map[string]esast.TermEntry{
					resolvedField: {Value: queryVal, CaseInsensitive: caseInsensitive, Boost: boost, HasBoost: true},
				},
			}, scoring, nctx)
		}
		pat := "^(" + buildFuzzyEditDistanceRegex(queryStr, maxEdits, prefixLength, allowTransp) + ")$"
		return t.CompileQuery(&esast.Query{
			Regexp: map[string]esast.RegexpEntry{
				resolvedField: {Value: pat, Flags: internalRawRE2Flag, CaseInsensitive: caseInsensitive || b.EffectiveLowercase(true), Boost: boost, HasBoost: true},
			},
		}, scoring, nctx)
	}
	tokens := strings.Fields(queryStr)
	if len(tokens) == 0 {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if len(tokens) == 1 {
		maxEdits := resolveFuzzyMaxEdits(fuzziness, len([]rune(tokens[0])))
		if maxEdits <= 0 {
			return t.compileMatchField(field, tokens[0], operator, boost, scoring, nctx)
		}
		pat := "(?i)(^|[^a-zA-Z0-9_])(" + buildFuzzyEditDistanceRegex(tokens[0], maxEdits, prefixLength, allowTransp) + ")($|[^a-zA-Z0-9_])"
		return t.CompileQuery(&esast.Query{
			Regexp: map[string]esast.RegexpEntry{
				resolvedField: {Value: pat, Flags: internalRawRE2Flag, CaseInsensitive: true, Boost: boost},
			},
		}, scoring, nctx)
	}
	var subQueries []esast.Query
	for _, tok := range tokens {
		maxEdits := resolveFuzzyMaxEdits(fuzziness, len([]rune(tok)))
		if maxEdits <= 0 {
			subQueries = append(subQueries, esast.Query{
				Match: map[string]esast.MatchEntry{
					resolvedField: {Query: tok, Operator: "or", Boost: 1.0},
				},
			})
			continue
		}
		pat := "(?i)(^|[^a-zA-Z0-9_])(" + buildFuzzyEditDistanceRegex(tok, maxEdits, prefixLength, allowTransp) + ")($|[^a-zA-Z0-9_])"
		subQueries = append(subQueries, esast.Query{
			Regexp: map[string]esast.RegexpEntry{
				resolvedField: {Value: pat, Flags: internalRawRE2Flag, CaseInsensitive: true, Boost: 1.0},
			},
		})
	}
	bBoost := boost
	if strings.EqualFold(operator, "and") {
		return t.compileBool(&esast.BoolQuery{Must: subQueries, Boost: &bBoost}, scoring, nctx)
	}
	return t.compileBool(&esast.BoolQuery{Should: subQueries, MinimumShouldMatch: 1, Boost: &bBoost}, scoring, nctx)
}

var defaultEnglishStopwords = map[string]bool{
	"a": true, "an": true, "and": true, "are": true, "as": true, "at": true,
	"be": true, "but": true, "by": true, "for": true, "if": true, "in": true,
	"into": true, "is": true, "it": true, "no": true, "not": true, "of": true,
	"on": true, "or": true, "such": true, "that": true, "the": true, "their": true,
	"then": true, "there": true, "these": true, "they": true, "this": true,
	"to": true, "was": true, "will": true, "with": true,
}

func filterStopwordTokens(qStr string, analyzer string, zeroTermsQuery string) (remaining []string, allFilteredOut bool) {
	trimmed := strings.TrimSpace(qStr)
	if trimmed == "" {
		return nil, false
	}
	rawTokens := strings.Fields(trimmed)
	if len(rawTokens) == 0 {
		return nil, false
	}
	lowerAnalyzer := strings.ToLower(strings.TrimSpace(analyzer))
	shouldFilter := lowerAnalyzer == "stop" || lowerAnalyzer == "english" || strings.EqualFold(zeroTermsQuery, "all")
	if !shouldFilter {
		return rawTokens, false
	}
	var kept []string
	for _, tok := range rawTokens {
		cleanTok := strings.ToLower(strings.Trim(tok, ".,!?;:\"'()[]{}"))
		if cleanTok == "" || defaultEnglishStopwords[cleanTok] {
			continue
		}
		kept = append(kept, tok)
	}
	if len(kept) == 0 {
		return nil, true
	}
	if lowerAnalyzer == "stop" || lowerAnalyzer == "english" {
		return kept, false
	}
	return rawTokens, false
}

func (t *Transpiler) compileMatchField(
	field string,
	queryVal any,
	operator string,
	boost float64,
	scoring bool,
	nctx *nestedCtx,
) CompiledQuery {
	return t.compileMatchFieldWithAnalyzer(field, queryVal, operator, "", boost, scoring, nctx)
}

func (t *Transpiler) compileMatchFieldWithAnalyzer(
	field string,
	queryVal any,
	operator string,
	explicitAnalyzer string,
	boost float64,
	scoring bool,
	nctx *nestedCtx,
) CompiledQuery {
	field, boost = parseFieldBoost(field, boost)
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) == 0 {
			if nctx != nil || (field != "*" && len(t.Schema.Fields) > 0) {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			return t.compileMatchFieldWithAnalyzer("_all_text", queryVal, operator, explicitAnalyzer, boost, scoring, nctx)
		}
		var disjuncts, safeDisjuncts, scores []string
		usesFT := false
		for _, bf := range exp {
			c := t.compileMatchFieldWithAnalyzer(bf.Field, queryVal, operator, explicitAnalyzer, boost*bf.Boost, scoring, nctx)
			if c.WhereSQL == "FALSE" && len(exp) > 1 {
				continue
			}
			disjuncts = append(disjuncts, fmt.Sprintf("(%s)", c.WhereSQL))
			safeDisjuncts = append(safeDisjuncts, fmt.Sprintf("(%s)", c.EffectiveSafeWhere()))
			if scoring {
				scores = append(scores, c.ScoreSQL)
			}
			usesFT = usesFT || c.UsesFulltextMatch
		}
		if len(disjuncts) == 0 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		whereSQL := disjuncts[0]
		safeWhereSQL := safeDisjuncts[0]
		if len(disjuncts) > 1 {
			whereSQL = "(" + strings.Join(disjuncts, " OR ") + ")"
			safeWhereSQL = "(" + strings.Join(safeDisjuncts, " OR ") + ")"
		}
		scoreExpr := "0.0"
		if scoring && len(scores) > 0 {
			if len(scores) == 1 {
				scoreExpr = scores[0]
			} else {
				scoreExpr = fmt.Sprintf("GREATEST(%s)", strings.Join(scores, ", "))
			}
		}
		return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: safeWhereSQL, ScoreSQL: scoreExpr, UsesFulltextMatch: usesFT}
	}
	origField := field
	field, b := t.resolveFieldInNestedCtx(field, false, nctx)
	if field == "_tsid" {
		if !t.inLenientQuery && t.searchErr == nil {
			t.searchErr = esTranspilerError("query_shard_exception: failed to create query: Field [_tsid] of type [_tsid] does not support match queries")
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if !t.checkFieldSearchable(field, b) || t.isNonStandardQueryRestrictedField(origField, b, "match") || b.Kind == schema.StoragePromotedVector {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType == "search_as_you_type" && strings.HasSuffix(origField, "._index_prefix") {
		return t.compileMatchPhraseField(field, fmt.Sprintf("%v", queryVal), 0, boost, true, scoring, nctx)
	}

	// IP fields and non-string promoted scalar/array columns (BIGINT, INT, DOUBLE, BOOLEAN, date) use term/CIDR equality instead of MATCH_*
	if b.ESType == "ip" {
		qStr := strings.TrimSpace(fmt.Sprintf("%v", queryVal))
		if queryVal == nil || qStr == "" {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		_, _, isCIDR := parseCIDRBounds(qStr)
		if !isCIDR && net.ParseIP(qStr) == nil {
			if tokens := strings.Fields(qStr); len(tokens) > 1 {
				var preds []string
				isAnd := strings.EqualFold(operator, "and")
				for _, tok := range tokens {
					tp := t.compileMatchField(field, tok, operator, boost, false, nctx).WhereSQL
					if tp == "FALSE" {
						if isAnd {
							return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
						}
						continue
					}
					preds = append(preds, tp)
				}
				if len(preds) == 0 {
					return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
				}
				joinOp := " OR "
				if isAnd {
					joinOp = " AND "
				}
				pred := preds[0]
				if len(preds) > 1 {
					pred = "(" + strings.Join(preds, joinOp) + ")"
				}
				score := "0.0"
				if scoring {
					score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
				}
				return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		pred := t.compileTermPredicate(field, qStr, false, nctx)
		score := "0.0"
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	}
	if effDT := effectiveDorisScalarType(b); (b.Kind == schema.StoragePromotedScalar || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield || b.ESType != "") && effDT != schema.DorisString && effDT != schema.DorisVarchar && effDT != schema.DorisVariant {
		if !isScalarQueryCompatible(b, queryVal) {
			if tokens := strings.Fields(strings.TrimSpace(fmt.Sprintf("%v", queryVal))); len(tokens) > 1 {
				var preds []string
				isAnd := strings.EqualFold(operator, "and")
				for _, tok := range tokens {
					tp := t.compileMatchField(field, tok, operator, boost, false, nctx).WhereSQL
					if tp == "FALSE" {
						if isAnd {
							return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
						}
						continue
					}
					preds = append(preds, tp)
				}
				if len(preds) == 0 {
					return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
				}
				joinOp := " OR "
				if isAnd {
					joinOp = " AND "
				}
				pred := preds[0]
				if len(preds) > 1 {
					pred = "(" + strings.Join(preds, joinOp) + ")"
				}
				score := "0.0"
				if scoring {
					score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
				}
				return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		pred := t.compileTermPredicate(field, queryVal, false, nctx)
		score := "0.0"
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	}

	if schema.IsRangeFieldType(b.ESType) {
		pred := t.compileTermPredicate(field, queryVal, false, nctx)
		score := "0.0"
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	}

	queryStr := fmt.Sprintf("%v", queryVal)
	if queryVal == nil || strings.TrimSpace(queryStr) == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if cp, ok := t.compileMatchWithAnalysisGraph(field, queryStr, operator, explicitAnalyzer, "", nil, nil, 0, nil, boost, scoring, nctx); ok {
		return cp
	}
	effAnalyzer := strings.TrimSpace(explicitAnalyzer)
	if effAnalyzer == "" {
		effAnalyzer = effectiveFieldSearchAnalyzer(b)
	}
	if !isExactKeywordField(field, b) {
		filteredTokens, allStopwords := filterStopwordTokens(queryStr, effAnalyzer, "")
		if allStopwords {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		if len(filteredTokens) > 0 && len(filteredTokens) < len(strings.Fields(queryStr)) {
			queryStr = strings.Join(filteredTokens, " ")
		}
	}
	if isExactKeywordField(field, b) || b.ESType == "wildcard" {
		if expAn := strings.TrimSpace(explicitAnalyzer); expAn != "" && !strings.EqualFold(expAn, "keyword") && !strings.EqualFold(expAn, "noop") {
			toks := TokenizeByAnalyzer(queryStr, expAn)
			if len(toks) == 0 {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			joinOp := " OR "
			if strings.EqualFold(operator, "and") {
				joinOp = " AND "
			}
			var parts []string
			for _, tok := range toks {
				parts = append(parts, t.compileTermPredicate(field, tok, false, nctx))
			}
			pred := parts[0]
			if len(parts) > 1 {
				pred = "(" + strings.Join(parts, joinOp) + ")"
			}
			score := "0.0"
			if scoring {
				score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
			}
			return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
		}
		if fp, okFP := t.lookupMappedFieldProperty(field, b); okFP && fp.SplitQueriesOnWhitespace != nil && *fp.SplitQueriesOnWhitespace {
			wsToks := strings.Fields(queryStr)
			if len(wsToks) == 0 {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			joinOp := " OR "
			if strings.EqualFold(operator, "and") {
				joinOp = " AND "
			}
			var parts []string
			for _, tok := range wsToks {
				parts = append(parts, t.compileTermPredicate(field, tok, false, nctx))
			}
			pred := parts[0]
			if len(parts) > 1 {
				pred = "(" + strings.Join(parts, joinOp) + ")"
			}
			score := "0.0"
			if scoring {
				kwB := boost
				if t.activeHasKNN {
					kwB = boost * 0.68
				}
				score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, kwB)
			}
			return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
		}
		pred := t.compileTermPredicate(field, queryVal, false, nctx)
		score := "0.0"
		if scoring {
			kwB := boost
			if t.activeHasKNN {
				kwB = boost * 0.68
			}
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, kwB)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	}

	if !isExactKeywordField(field, b) && strings.EqualFold(effAnalyzer, "whitespace") {
		wsTokens := TokenizeByAnalyzer(queryStr, "whitespace")
		if len(wsTokens) == 0 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		joinOp := " OR "
		if strings.EqualFold(operator, "and") {
			joinOp = " AND "
		}
		var parts []string
		if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
			arrCol := b.EffectiveArrayColumn(false)
			for _, tok := range wsTokens {
				tokPat := buildAnalyzedTokenRegex(tok, true)
				if isInLambdaCtxR67(nctx) {
					parts = append(parts, flatArrayRegexpSQLR67(fmt.Sprintf("`%s`", arrCol), tokPat))
				} else {
					rePat := quoteStr(tokPat)
					parts = append(parts, fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND _x REGEXP %s, `%s`)", rePat, arrCol))
				}
			}
		} else {
			col := t.sqlColumnRef(field, false, nctx)
			for _, tok := range wsTokens {
				rePat := quoteStr(buildAnalyzedTokenRegex(tok, true))
				parts = append(parts, fmt.Sprintf("(%s IS NOT NULL AND %s REGEXP %s)", col, col, rePat))
			}
		}
		pred := parts[0]
		if len(parts) > 1 {
			pred = "(" + strings.Join(parts, joinOp) + ")"
		}
		score := "0.0"
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
			if bm25Sc, ok := t.compileBM25MultiTokenMatchScoreR63(field, field, b, wsTokens, true, boost, pred, nctx); ok {
				score = bm25Sc
			}
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score, UsesFulltextMatch: false}
	}

	if !isExactKeywordField(field, b) && (effAnalyzer == "" || strings.EqualFold(effAnalyzer, "standard")) {
		uaxTokens := TokenizeByAnalyzer(queryStr, effAnalyzer)
		if hasInternalUnderscoreToken(uaxTokens) {
			joinOp := " OR "
			if strings.EqualFold(operator, "and") {
				joinOp = " AND "
			}
			var parts []string
			if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
				arrCol := b.EffectiveArrayColumn(false)
				for _, tok := range uaxTokens {
					tokPat := buildAnalyzedTokenRegex(tok, false)
					if isInLambdaCtxR67(nctx) {
						parts = append(parts, flatArrayRegexpSQLR67(fmt.Sprintf("`%s`", arrCol), tokPat))
					} else {
						rePat := quoteStr(tokPat)
						parts = append(parts, fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND _x REGEXP %s, `%s`)", rePat, arrCol))
					}
				}
			} else {
				col := t.sqlColumnRef(field, false, nctx)
				for _, tok := range uaxTokens {
					rePat := quoteStr(buildAnalyzedTokenRegex(tok, false))
					parts = append(parts, fmt.Sprintf("(%s IS NOT NULL AND %s REGEXP %s)", col, col, rePat))
				}
			}
			pred := parts[0]
			if len(parts) > 1 {
				pred = "(" + strings.Join(parts, joinOp) + ")"
			}
			score := "0.0"
			if scoring {
				score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
				if bm25Sc, ok := t.compileBM25MultiTokenMatchScoreR63(field, field, b, uaxTokens, false, boost, pred, nctx); ok {
					score = bm25Sc
				}
			}
			return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score, UsesFulltextMatch: false}
		}
	}

	if b.EffectiveLowercase(false) {
		queryStr = strings.ToLower(queryStr)
	}
	scorePred := t.projectionSafeTextMatchSQL(field, queryStr, operator, nctx)
	score := "0.0"
	if scoring {
		kwB := boost
		if t.activeHasKNN && isExactKeywordField(field, b) {
			kwB = boost * 0.4458
		}
		score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", scorePred, kwB)
		matchToks := TokenizeByAnalyzer(queryStr, effAnalyzer)
		if len(matchToks) == 0 {
			matchToks = strings.Fields(queryStr)
		}
		if bm25Sc, ok := t.compileBM25MultiTokenMatchScoreR63(field, field, b, matchToks, strings.EqualFold(effAnalyzer, "whitespace"), boost, scorePred, nctx); ok {
			score = bm25Sc
		}
	}

	// Inside nested `array_exists(_el -> ...)` lambdas or on untokenized array / dynamic variant / unindexed doc-values / non-text columns / unit-separator queries, use projection-safe matching.
	if nctx != nil || b.NotIndexed || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield ||
		((b.Kind == schema.StorageDynamicVariant || b.DorisType != schema.DorisString || !schema.IsTextLikeESType(b.ESType)) && field != "_all_text" && field != "*") ||
		containsUnitSepR95(queryStr) {
		return CompiledQuery{WhereSQL: scorePred, SafeWhereSQL: scorePred, ScoreSQL: score, UsesFulltextMatch: false}
	}

	matchOp := "MATCH_ANY"
	if strings.EqualFold(operator, "and") {
		matchOp = "MATCH_ALL"
	}
	col := t.sqlColumnRef(field, false, nil)
	lit := quoteStr(queryStr)
	pred := fmt.Sprintf("%s %s %s", col, matchOp, lit)
	return CompiledQuery{WhereSQL: pred, SafeWhereSQL: scorePred, ScoreSQL: score, UsesFulltextMatch: true}
}

func (t *Transpiler) compileMatchPhraseField(
	field string,
	queryStr string,
	slop int,
	boost float64,
	isPrefix bool,
	scoring bool,
	nctx *nestedCtx,
) CompiledQuery {
	field, boost = parseFieldBoost(field, boost)
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) == 0 {
			if nctx != nil || (field != "*" && len(t.Schema.Fields) > 0) {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			return t.compileMatchPhraseField("_all_text", queryStr, slop, boost, isPrefix, scoring, nctx)
		}
		var disjuncts, safeDisjuncts, scores []string
		usesFT := false
		for _, bf := range exp {
			c := t.compileMatchPhraseField(bf.Field, queryStr, slop, boost*bf.Boost, isPrefix, scoring, nctx)
			if c.WhereSQL == "FALSE" && len(exp) > 1 {
				continue
			}
			disjuncts = append(disjuncts, fmt.Sprintf("(%s)", c.WhereSQL))
			safeDisjuncts = append(safeDisjuncts, fmt.Sprintf("(%s)", c.EffectiveSafeWhere()))
			if scoring {
				scores = append(scores, c.ScoreSQL)
			}
			usesFT = usesFT || c.UsesFulltextMatch
		}
		if len(disjuncts) == 0 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		whereSQL := disjuncts[0]
		safeWhereSQL := safeDisjuncts[0]
		if len(disjuncts) > 1 {
			whereSQL = "(" + strings.Join(disjuncts, " OR ") + ")"
			safeWhereSQL = "(" + strings.Join(safeDisjuncts, " OR ") + ")"
		}
		scoreExpr := "0.0"
		if scoring && len(scores) > 0 {
			if len(scores) == 1 {
				scoreExpr = scores[0]
			} else {
				scoreExpr = fmt.Sprintf("GREATEST(%s)", strings.Join(scores, ", "))
			}
		}
		return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: safeWhereSQL, ScoreSQL: scoreExpr, UsesFulltextMatch: usesFT}
	}
	origPhraseField := field
	field, b := t.resolveFieldInNestedCtx(field, false, nctx)
	if !t.checkFieldSearchable(field, b) || t.isNonStandardQueryRestrictedField(origPhraseField, b, "match_phrase") || b.Kind == schema.StoragePromotedVector || strings.TrimSpace(queryStr) == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType == "ip" {
		qTrim := strings.TrimSpace(queryStr)
		_, _, isCIDR := parseCIDRBounds(qTrim)
		if !isCIDR && net.ParseIP(qTrim) == nil {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		pred := t.compileTermPredicate(field, qTrim, false, nctx)
		score := "0.0"
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	}
	if effDT := effectiveDorisScalarType(b); (b.Kind == schema.StoragePromotedScalar || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) && effDT != schema.DorisString && effDT != schema.DorisVarchar {
		if !isScalarQueryCompatible(b, queryStr) {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		pred := t.compileTermPredicate(field, queryStr, false, nctx)
		score := "0.0"
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	}
	if isExactKeywordField(field, b) {
		var pred string
		if isPrefix {
			pred = t.compilePrefixPredicate(field, queryStr, false, nctx)
		} else {
			pred = t.compileTermPredicate(field, queryStr, false, nctx)
		}
		score := "0.0"
		if scoring {
			score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", pred, boost)
		}
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: pred, ScoreSQL: score}
	}
	if !isExactKeywordField(field, b) {
		if cp, ok := t.compileMatchPhraseWithAnalysisGraph(field, queryStr, slop, "", "", isPrefix, boost, scoring, nctx); ok {
			return cp
		}
		filteredTokens, allStopwords := filterStopwordTokens(queryStr, b.Analyzer, "")
		if allStopwords {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		if len(filteredTokens) > 0 && len(filteredTokens) < len(strings.Fields(strings.TrimSpace(queryStr))) {
			queryStr = strings.Join(filteredTokens, " ")
		}
	}
	if isPrefix && !isExactKeywordField(field, b) {
		effAn := t.effectiveQueryAnalyzerName(b, "")
		isWS := strings.EqualFold(effAn, "whitespace")
		toks := TokenizeByAnalyzer(queryStr, effAn)
		if len(toks) > 0 {
			cp := t.multiTokenExactPhraseSQL(field, b, toks, slop, true, isWS, boost, scoring, nctx)
			if slop > 0 && len(toks) > 1 {
				var parts []string
				for i := 0; i < len(toks)-1; i++ {
					parts = append(parts, t.singleAnalyzedTokenSQL(field, b, toks[i], isWS, 1.0, false, nctx).WhereSQL)
				}
				parts = append(parts, t.compileAnalyzedTokenOrPhrasePrefixRegex(field, b, toks[len(toks)-1], !isWS, nctx))
				w := "(" + strings.Join(parts, " AND ") + ")"
				sc := "0.0"
				if scoring {
					sc = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", w, boost)
				}
				return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: sc}
			}
			if nctx != nil || b.NotIndexed || b.ESType == "search_as_you_type" || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield || b.Kind == schema.StorageDynamicVariant ||
				((b.DorisType != schema.DorisString || !schema.IsTextLikeESType(b.ESType)) && field != "_all_text") ||
				strings.EqualFold(effAn, "whitespace") ||
				((effAn == "" || strings.EqualFold(effAn, "standard")) && hasInternalUnderscoreToken(toks)) ||
				strings.Contains(queryStr, "~") ||
				containsUnitSepR95(queryStr) {
				cp.UsesFulltextMatch = false
				return cp
			}
			col := t.sqlColumnRef(field, false, nil)
			qStr := queryStr
			if b.EffectiveLowercase(false) {
				qStr = strings.ToLower(qStr)
			}
			pred := fmt.Sprintf("%s MATCH_PHRASE_PREFIX %s", col, quoteStr(qStr))
			return CompiledQuery{WhereSQL: pred, SafeWhereSQL: cp.WhereSQL, ScoreSQL: cp.ScoreSQL, UsesFulltextMatch: true}
		}
	}
	if b.EffectiveLowercase(false) {
		queryStr = strings.ToLower(queryStr)
	}
	safeOp := "phrase"
	if slop > 0 {
		safeOp = "and"
	}
	scorePred := t.projectionSafeTextMatchSQL(field, queryStr, safeOp, nctx)
	score := "0.0"
	if scoring {
		score = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", scorePred, boost)
		if !isPrefix {
			effAn := effectiveFieldSearchAnalyzer(b)
			pToks := TokenizeByAnalyzer(queryStr, effAn)
			if len(pToks) == 0 {
				pToks = strings.Fields(queryStr)
			}
			if bm25Sc, ok := t.compileBM25PhraseScoreR63(origPhraseField, field, b, pToks, strings.EqualFold(effAn, "whitespace"), boost, scorePred, nctx); ok {
				score = bm25Sc
			}
		}
	}
	effAn := effectiveFieldSearchAnalyzer(b)
	pToks := TokenizeByAnalyzer(queryStr, effAn)
	if strings.EqualFold(effAn, "whitespace") {
		if len(pToks) == 0 {
			pToks = strings.Fields(queryStr)
		}
		if len(pToks) > 0 {
			cp := t.multiTokenExactPhraseSQL(field, b, pToks, slop, isPrefix, true, boost, scoring, nctx)
			cp.UsesFulltextMatch = false
			if scoring && !isPrefix {
				if bm25Sc, ok := t.compileBM25PhraseScoreR63(origPhraseField, field, b, pToks, true, boost, cp.SafeWhereSQL, nctx); ok {
					cp.ScoreSQL = bm25Sc
				}
			}
			return cp
		}
		return CompiledQuery{WhereSQL: scorePred, SafeWhereSQL: scorePred, ScoreSQL: score, UsesFulltextMatch: false}
	}
	if nctx != nil || b.NotIndexed || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield || b.Kind == schema.StorageDynamicVariant ||
		((b.DorisType != schema.DorisString || !schema.IsTextLikeESType(b.ESType)) && field != "_all_text") ||
		((effAn == "" || strings.EqualFold(effAn, "standard")) && hasInternalUnderscoreToken(pToks)) ||
		strings.Contains(queryStr, "~") ||
		containsUnitSepR95(queryStr) {
		return CompiledQuery{WhereSQL: scorePred, SafeWhereSQL: scorePred, ScoreSQL: score, UsesFulltextMatch: false}
	}
	col := t.sqlColumnRef(field, false, nil)
	if isPrefix {
		pred := fmt.Sprintf("%s MATCH_PHRASE_PREFIX %s", col, quoteStr(queryStr))
		return CompiledQuery{WhereSQL: pred, SafeWhereSQL: scorePred, ScoreSQL: score, UsesFulltextMatch: true}
	}
	phrase := queryStr
	if slop > 0 {
		phrase = fmt.Sprintf("%s ~%d", phrase, slop)
	}
	pred := fmt.Sprintf("%s MATCH_PHRASE %s", col, quoteStr(phrase))
	return CompiledQuery{WhereSQL: pred, SafeWhereSQL: scorePred, ScoreSQL: score, UsesFulltextMatch: true}
}

// projectionSafeTextMatchSQL generates a SQL boolean expression that does NOT use `MATCH_*`,
// making it safe inside `SELECT (...) AS _score` projections and `array_exists(_el -> ...)` lambdas.
func (t *Transpiler) projectionSafeTextMatchSQL(field, queryStr, operator string, nctx *nestedCtx) string {
	field, b := t.resolveFieldInNestedCtx(field, false, nctx)
	if isExactKeywordField(field, b) {
		qTrim := strings.TrimSpace(queryStr)
		if b.IgnoreAbove > 0 && utf8.RuneCountInString(qTrim) > b.IgnoreAbove {
			return "FALSE"
		}
		if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
			arrCol := b.EffectiveArrayColumn(true)
			lit := quoteStr(qTrim)
			if isInLambdaCtxR67(nctx) {
				if b.EffectiveLowercase(true) {
					return flatArrayExactCISQLR67(fmt.Sprintf("`%s`", arrCol), qTrim)
				}
				return fmt.Sprintf("array_contains(`%s`, %s)", arrCol, lit)
			}
			if b.EffectiveLowercase(true) {
				return fmt.Sprintf("(array_exists(_x -> lower(_x) = lower(%s), `%s`))", lit, arrCol)
			}
			return fmt.Sprintf("(array_exists(_x -> _x = %s, `%s`))", lit, arrCol)
		}
		return "(" + t.compileTermPredicate(field, qTrim, false, nctx) + ")"
	}
	effAnalyzer := effectiveFieldSearchAnalyzer(b)
	isWS := strings.EqualFold(effAnalyzer, "whitespace")
	tokens := strings.Fields(strings.TrimSpace(queryStr))
	if len(tokens) == 0 || operator == "phrase" {
		tokens = []string{strings.TrimSpace(queryStr)}
	}
	joinOp := " OR "
	if strings.EqualFold(operator, "and") {
		joinOp = " AND "
	}

	if operator != "phrase" && (isWS || ((effAnalyzer == "" || strings.EqualFold(effAnalyzer, "standard")) && hasInternalUnderscoreToken(TokenizeByAnalyzer(queryStr, effAnalyzer)))) {
		toks := TokenizeByAnalyzer(queryStr, effAnalyzer)
		if len(toks) > 0 {
			if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
				arrCol := b.EffectiveArrayColumn(false)
				var parts []string
				for _, tok := range toks {
					tokPat := buildAnalyzedTokenRegex(tok, isWS)
					if isInLambdaCtxR67(nctx) {
						parts = append(parts, flatArrayRegexpSQLR67(fmt.Sprintf("`%s`", arrCol), tokPat))
					} else {
						rePat := quoteStr(tokPat)
						parts = append(parts, fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND _x REGEXP %s, `%s`)", rePat, arrCol))
					}
				}
				return "(" + strings.Join(parts, joinOp) + ")"
			}
			col := t.sqlColumnRef(field, false, nctx)
			var parts []string
			for _, tok := range toks {
				rePat := quoteStr(buildAnalyzedTokenRegex(tok, isWS))
				parts = append(parts, fmt.Sprintf("(%s IS NOT NULL AND %s REGEXP %s)", col, col, rePat))
			}
			return "(" + strings.Join(parts, joinOp) + ")"
		}
	}

	if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
		arrCol := b.EffectiveArrayColumn(false)
		var parts []string
		for _, tok := range tokens {
			likeLit := quoteStr("%" + escapeLikeLiteral(tok) + "%")
			if isInLambdaCtxR67(nctx) {
				parts = append(parts, fmt.Sprintf("lower(COALESCE(ARRAY_JOIN(`%s`, ' '), '')) LIKE lower(%s)", arrCol, likeLit))
			} else {
				parts = append(parts, fmt.Sprintf("array_exists(_x -> lower(_x) LIKE lower(%s), `%s`)", likeLit, arrCol))
			}
		}
		return "(" + strings.Join(parts, joinOp) + ")"
	}

	col := t.sqlColumnRef(field, false, nctx)
	var parts []string
	for _, tok := range tokens {
		likeLit := quoteStr("%" + escapeLikeLiteral(tok) + "%")
		parts = append(parts, fmt.Sprintf("lower(%s) LIKE lower(%s)", col, likeLit))
	}
	return "(" + strings.Join(parts, joinOp) + ")"
}

func (t *Transpiler) compileMultiMatch(mm *esast.MultiMatchQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	fields := mm.Fields
	if len(fields) == 0 {
		fields = []string{"_all_text"}
	}
	op := mm.Operator
	if op == "" {
		op = "or"
	}
	var allExpanded []schema.BoostedField
	for _, fpat := range fields {
		if fpat == "_all_text" && nctx != nil {
			if exp := t.expandFieldPatternForContext("*", nctx); len(exp) > 0 {
				allExpanded = append(allExpanded, exp...)
				continue
			}
		}
		allExpanded = append(allExpanded, t.expandFieldPatternForContext(fpat, nctx)...)
	}

	effAnalyzer := mm.Analyzer
	if effAnalyzer == "" && t.Schema != nil && len(allExpanded) > 0 {
		sharedStopAnalyzer := ""
		allShareStop := true
		for _, bf := range allExpanded {
			_, fb := t.resolveFieldInNestedCtx(bf.Field, false, nctx)
			a := strings.ToLower(strings.TrimSpace(fb.Analyzer))
			if a != "stop" && a != "english" {
				allShareStop = false
				break
			}
			if sharedStopAnalyzer == "" {
				sharedStopAnalyzer = a
			}
		}
		if allShareStop && sharedStopAnalyzer != "" {
			effAnalyzer = sharedStopAnalyzer
		}
	}

	qStr := ""
	if mm.Query != nil {
		qStr = strings.TrimSpace(fmt.Sprintf("%v", mm.Query))
	}
	filteredTokens, allStopwords := filterStopwordTokens(qStr, effAnalyzer, mm.ZeroTermsQuery)
	if (qStr == "" || allStopwords) && strings.EqualFold(mm.ZeroTermsQuery, "all") {
		boost := 1.0
		if mm.Boost != nil {
			boost = *mm.Boost
		}
		return CompiledQuery{WhereSQL: "TRUE", SafeWhereSQL: "TRUE", ScoreSQL: fmt.Sprintf("%.4f", boost)}
	}
	if qStr == "" || allStopwords {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	effQuery := mm.Query
	if len(filteredTokens) > 0 && len(filteredTokens) < len(strings.Fields(qStr)) {
		qStr = strings.Join(filteredTokens, " ")
		effQuery = qStr
	}
	mmType := strings.ToLower(mm.Type)
	if mmType == "bool_prefix" {
		if mm.Slop != 0 {
			if t.searchErr == nil {
				t.searchErr = esTranspilerError("illegal_argument_exception: [slop] not allowed for type [bool_prefix]")
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		allExpanded = t.expandMultiMatchBoolPrefixSAYTFields(allExpanded)
	}

	// Term-centric cross_fields (and combined_fields) token splitting
	if mmType == "cross_fields" || mmType == "combined_fields" {
		var tokens []string
		lowerAn := strings.ToLower(strings.TrimSpace(effAnalyzer))
		if lowerAn == "whitespace" || lowerAn == "keyword" {
			tokens = strings.Fields(qStr)
		} else {
			tokens = TokenizeByAnalyzer(qStr, effAnalyzer)
			if len(tokens) == 0 {
				tokens = strings.Fields(qStr)
			}
		}
		if len(tokens) == 1 && mm.MinimumShouldMatch != nil && parseMinShouldMatch(mm.MinimumShouldMatch, 1, true) > 1 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		if len(tokens) > 1 {
			var tokenQueries []esast.Query
			for _, tok := range tokens {
				tokenQueries = append(tokenQueries, esast.Query{
					MultiMatch: &esast.MultiMatchQuery{
						Query:               tok,
						Fields:              fields,
						Type:                "best_fields",
						Operator:            "or",
						Analyzer:            effAnalyzer,
						ZeroTermsQuery:      mm.ZeroTermsQuery,
						Fuzziness:           mm.Fuzziness,
						PrefixLength:        mm.PrefixLength,
						MaxExpansions:       mm.MaxExpansions,
						FuzzyTranspositions: mm.FuzzyTranspositions,
						Lenient:             mm.Lenient,
						TieBreaker:          mm.TieBreaker,
					},
				})
			}
			if strings.EqualFold(op, "and") {
				return t.compileBool(&esast.BoolQuery{
					Must:  tokenQueries,
					Boost: mm.Boost,
				}, scoring, nctx)
			}
			msm := mm.MinimumShouldMatch
			if msm == nil {
				msm = 1
			}
			return t.compileBool(&esast.BoolQuery{
				Should:             tokenQueries,
				MinimumShouldMatch: msm,
				Boost:              mm.Boost,
			}, scoring, nctx)
		}
	}

	var disjuncts []string
	var safeDisjuncts []string
	var scores []string
	usesFT := false

	hasCompatibleBoolPrefixField := false
	if mmType == "bool_prefix" && len(allExpanded) > 1 {
		for _, cand := range allExpanded {
			_, cfb := t.resolveFieldInNestedCtx(cand.Field, false, nctx)
			switch cfb.ESType {
			case "byte", "short", "integer", "long", "unsigned_long", "float", "half_float", "scaled_float", "double", "boolean", "date", "date_nanos", "ip":
			default:
				hasCompatibleBoolPrefixField = true
			}
		}
	}

	for _, bf := range allExpanded {
		var c CompiledQuery
		switch mmType {
		case "phrase":
			c = t.compileMatchPhraseField(bf.Field, qStr, mm.Slop, bf.Boost, false, scoring, nctx)
		case "phrase_prefix":
			c = t.compileMatchPhraseField(bf.Field, qStr, mm.Slop, bf.Boost, true, scoring, nctx)
		case "bool_prefix":
			effLenient := mm.Lenient
			if effLenient == nil && hasCompatibleBoolPrefixField {
				tVal := true
				effLenient = &tVal
			}
			autoSyn := mm.AutoGenerateSynonymsPhraseQuery
			if autoSyn == nil {
				autoSyn = t.autoGenSynPhraseQuery
			}
			c = t.compileMatchBoolPrefixRound62Opts(bf.Field, esast.PhraseEntry{
				Query:               qStr,
				Operator:            op,
				Analyzer:            mm.Analyzer,
				ZeroTermsQuery:      mm.ZeroTermsQuery,
				MinimumShouldMatch:  mm.MinimumShouldMatch,
				Fuzziness:           mm.Fuzziness,
				PrefixLength:        mm.PrefixLength,
				FuzzyTranspositions: mm.FuzzyTranspositions,
				Lenient:             effLenient,
				Boost:               bf.Boost,
			}, autoSyn, scoring, nctx)
		default:
			autoSyn := mm.AutoGenerateSynonymsPhraseQuery
			if autoSyn == nil {
				autoSyn = t.autoGenSynPhraseQuery
			}
			if mm.CutoffFrequency > 0 {
				if cp, ok := t.compileCommonTermsQueryR64(bf.Field, qStr, op, "or", mm.CutoffFrequency, mm.MinimumShouldMatch, mm.Analyzer, mm.ZeroTermsQuery, bf.Boost, scoring, nctx, false); ok {
					c = cp
					break
				}
			}
			if cp, ok := t.compileMatchWithAnalysisGraphOpts(bf.Field, qStr, op, mm.Analyzer, mm.ZeroTermsQuery, mm.MinimumShouldMatch, mm.Fuzziness, mm.PrefixLength, mm.FuzzyTranspositions, autoSyn, bf.Boost, scoring, nctx); ok {
				c = cp
			} else if mm.MinimumShouldMatch != nil && mmType != "cross_fields" {
				c = t.CompileQuery(&esast.Query{
					Match: map[string]esast.MatchEntry{
						bf.Field: {
							Query:                           effQuery,
							Operator:                        op,
							Analyzer:                        mm.Analyzer,
							ZeroTermsQuery:                  mm.ZeroTermsQuery,
							MinimumShouldMatch:              mm.MinimumShouldMatch,
							Fuzziness:                       mm.Fuzziness,
							PrefixLength:                    mm.PrefixLength,
							FuzzyTranspositions:             mm.FuzzyTranspositions,
							Lenient:                         mm.Lenient,
							AutoGenerateSynonymsPhraseQuery: autoSyn,
							Boost:                           bf.Boost,
						},
					},
				}, scoring, nctx)
			} else if mm.Fuzziness != nil {
				c = t.compileFuzzyFieldWithOpts(bf.Field, effQuery, op, mm.Fuzziness, false, mm.PrefixLength, mm.FuzzyTranspositions, bf.Boost, scoring, nctx)
			} else {
				c = t.compileMatchFieldWithAnalyzer(bf.Field, effQuery, op, mm.Analyzer, bf.Boost, scoring, nctx)
			}
		}
		if c.WhereSQL == "FALSE" && len(allExpanded) > 1 {
			continue
		}
		disjuncts = append(disjuncts, fmt.Sprintf("(%s)", c.WhereSQL))
		safeDisjuncts = append(safeDisjuncts, fmt.Sprintf("(%s)", c.EffectiveSafeWhere()))
		if scoring {
			scores = append(scores, c.ScoreSQL)
		}
		usesFT = usesFT || c.UsesFulltextMatch
	}

	if len(disjuncts) == 0 {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	scoreExpr := "1.0"
	if scoring && len(scores) > 0 {
		if (mmType == "" || mmType == "best_fields" || mmType == "bool_prefix" || mmType == "phrase" || mmType == "phrase_prefix" || mmType == "cross_fields") && len(scores) > 1 {
			maxExpr := fmt.Sprintf("GREATEST(%s)", strings.Join(scores, ", "))
			if mm.TieBreaker != nil && *mm.TieBreaker > 0 {
				sumExpr := fmt.Sprintf("(%s)", strings.Join(scores, " + "))
				scoreExpr = fmt.Sprintf("(%s + %.4f * (%s - %s))", maxExpr, *mm.TieBreaker, sumExpr, maxExpr)
			} else {
				scoreExpr = maxExpr
			}
		} else {
			scoreExpr = fmt.Sprintf("(%s)", strings.Join(scores, " + "))
		}
		if mm.Boost != nil && *mm.Boost != 1.0 {
			scoreExpr = fmt.Sprintf("(%.4f * %s)", *mm.Boost, scoreExpr)
		}
	}
	return CompiledQuery{
		WhereSQL:          fmt.Sprintf("(%s)", strings.Join(disjuncts, " OR ")),
		SafeWhereSQL:      fmt.Sprintf("(%s)", strings.Join(safeDisjuncts, " OR ")),
		ScoreSQL:          scoreExpr,
		UsesFulltextMatch: usesFT,
	}
}

func (t *Transpiler) compileCombinedFields(cf *esast.CombinedFieldsQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	if cf == nil {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	effSearchAnalyzer := func(fb schema.FieldBinding) string {
		sa := strings.ToLower(strings.TrimSpace(fb.SearchAnalyzer))
		if sa == "" {
			sa = strings.ToLower(strings.TrimSpace(fb.Analyzer))
		}
		if sa == "" {
			sa = "standard"
		}
		return sa
	}

	var validatedFields []string
	firstAnalyzer := ""
	firstField := ""
	checkResolvedBinding := func(displayName string, fb schema.FieldBinding) bool {
		if !t.checkFieldSearchable(displayName, fb) {
			return false
		}
		if fb.ESType != "" && fb.ESType != "text" && fb.ESType != "match_only_text" {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: combined_fields query only supports [text] fields, saw [%s] of type [%s]", displayName, fb.ESType)
			}
			return false
		}
		if fb.ESType == "text" || fb.ESType == "match_only_text" {
			sa := effSearchAnalyzer(fb)
			if firstAnalyzer == "" {
				firstAnalyzer = sa
				firstField = displayName
			} else if sa != firstAnalyzer {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: Cannot search with [combined_fields] query since fields [%s] and [%s] have different search analyzers [%s] vs [%s]", firstField, displayName, firstAnalyzer, sa)
				}
				return false
			}
		}
		return true
	}

	if len(cf.Fields) == 0 {
		if t.Schema != nil && len(t.Schema.Fields) > 0 {
			for _, bf := range t.expandFieldPatternForContext("*", nctx) {
				_, fb := t.resolveFieldInNestedCtx(bf.Field, false, nctx)
				if fb.ESType == "text" || fb.ESType == "match_only_text" {
					if !checkResolvedBinding(bf.Field, fb) {
						return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
					}
					validatedFields = append(validatedFields, bf.Field)
				}
			}
			if len(validatedFields) == 0 {
				validatedFields = []string{"_all_text"}
			}
		} else {
			validatedFields = []string{"_all_text"}
		}
	} else {
		for _, fpat := range cf.Fields {
			cleanPat, boost := parseFieldBoost(fpat, 1.0)
			if strings.ContainsAny(cleanPat, "*?") && t.Schema != nil {
				exp := t.expandFieldPatternForContext(fpat, nctx)
				if cleanPat == "*" {
					for _, bf := range exp {
						_, fb := t.resolveFieldInNestedCtx(bf.Field, false, nctx)
						if fb.ESType == "text" || fb.ESType == "match_only_text" || fb.ESType == "" {
							if !checkResolvedBinding(bf.Field, fb) {
								return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
							}
							if bf.Boost != 1.0 {
								validatedFields = append(validatedFields, fmt.Sprintf("%s^%g", bf.Field, bf.Boost))
							} else {
								validatedFields = append(validatedFields, bf.Field)
							}
						}
					}
					continue
				}
				for _, bf := range exp {
					_, fb := t.resolveFieldInNestedCtx(bf.Field, false, nctx)
					if !checkResolvedBinding(bf.Field, fb) {
						return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
					}
					if bf.Boost != 1.0 {
						validatedFields = append(validatedFields, fmt.Sprintf("%s^%g", bf.Field, bf.Boost))
					} else {
						validatedFields = append(validatedFields, bf.Field)
					}
				}
				continue
			}
			resolved, fb := t.resolveFieldInNestedCtx(cleanPat, false, nctx)
			if !checkResolvedBinding(resolved, fb) {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			if boost != 1.0 {
				validatedFields = append(validatedFields, fmt.Sprintf("%s^%g", cleanPat, boost))
			} else {
				validatedFields = append(validatedFields, cleanPat)
			}
		}
	}

	return t.compileMultiMatch(&esast.MultiMatchQuery{
		Query:              cf.Query,
		Fields:             validatedFields,
		Type:               "cross_fields",
		Operator:           cf.Operator,
		Analyzer:           firstAnalyzer,
		MinimumShouldMatch: cf.MinimumShouldMatch,
		ZeroTermsQuery:     cf.ZeroTermsQuery,
		Boost:              cf.Boost,
	}, scoring, nctx)
}

// negateBoolClauseSQLR66 negates a compiled boolean predicate for bool must_not and Painless empty checks.
// Single-column `col IS NOT NULL` checks compile directly to `col IS NULL` so Doris 4.1.3 evaluates
// null-bitmap predicates natively without `NOT COALESCE(..., FALSE)` wrapper indirection.
func containsSQLSubqueryR80(expr string) bool {
	upper := strings.ToUpper(expr)
	return strings.Contains(upper, "IN (SELECT ") || strings.Contains(upper, "EXISTS (SELECT ")
}

func buildMinShouldMatchCombinationsR80(clauses []string, k int) (string, bool) {
	n := len(clauses)
	if k <= 0 || k > n || n > 10 {
		return "", false
	}
	var combos []string
	var cur []string
	var rec func(idx int) bool
	rec = func(idx int) bool {
		if len(cur) == k {
			combos = append(combos, "("+strings.Join(cur, " AND ")+")")
			return len(combos) <= 64
		}
		if idx >= n || len(cur)+(n-idx) < k {
			return true
		}
		cur = append(cur, clauses[idx])
		ok := rec(idx + 1)
		cur = cur[:len(cur)-1]
		if !ok {
			return false
		}
		return rec(idx + 1)
	}
	if !rec(0) || len(combos) == 0 {
		return "", false
	}
	return "(" + strings.Join(combos, " OR ") + ")", true
}

func negateBoolClauseSQLR66(expr string) string {
	trimmed := unwrapOuterBalancedSQLParens(expr)
	if containsSQLSubqueryR80(trimmed) {
		return fmt.Sprintf("NOT (%s)", trimmed)
	}
	if strings.HasSuffix(trimmed, " IS NOT NULL") {
		colExpr := strings.TrimSpace(strings.TrimSuffix(trimmed, " IS NOT NULL"))
		if len(colExpr) >= 3 && strings.HasPrefix(colExpr, "`") && strings.HasSuffix(colExpr, "`") {
			inner := colExpr[1 : len(colExpr)-1]
			if !strings.ContainsAny(inner, "` \t\r\n") {
				return colExpr + " IS NULL"
			}
		}
	}
	return fmt.Sprintf("NOT COALESCE(%s, FALSE)", expr)
}

func unwrapOuterBalancedSQLParens(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		inSingle := false
		inDouble := false
		inBacktick := false
		balancedOuter := true
		for i := 0; i < len(s); i++ {
			ch := s[i]
			if inSingle {
				if ch == '\\' && i+1 < len(s) {
					i++
					continue
				}
				if ch == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						i++
						continue
					}
					inSingle = false
				}
				continue
			}
			if inDouble {
				if ch == '\\' && i+1 < len(s) {
					i++
					continue
				}
				if ch == '"' {
					inDouble = false
				}
				continue
			}
			if inBacktick {
				if ch == '`' {
					inBacktick = false
				}
				continue
			}
			switch ch {
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '`':
				inBacktick = true
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && i < len(s)-1 {
					balancedOuter = false
				}
			}
			if !balancedOuter {
				break
			}
		}
		if !balancedOuter || depth != 0 {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func isSQLIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func splitTopLevelSQLBoolOp(s, op string) []string {
	opLen := len(op)
	var parts []string
	depth := 0
	bracketDepth := 0
	inSingle := false
	inDouble := false
	inBacktick := false
	lastSplit := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		default:
			if depth == 0 && bracketDepth == 0 && i+opLen <= len(s) && strings.EqualFold(s[i:i+opLen], op) {
				prevOK := i > 0 && !isSQLIdentByte(s[i-1]) && s[i-1] != '`'
				nextOK := i+opLen < len(s) && !isSQLIdentByte(s[i+opLen]) && s[i+opLen] != '`'
				if prevOK && nextOK {
					// Watch out for `BETWEEN x AND y`: check if preceding segment has top-level `BETWEEN`
					if strings.EqualFold(op, "AND") && hasUnclosedTopLevelBetween(s[lastSplit:i]) {
						continue
					}
					parts = append(parts, strings.TrimSpace(s[lastSplit:i]))
					i += opLen - 1
					lastSplit = i + 1
				}
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}
	parts = append(parts, strings.TrimSpace(s[lastSplit:]))
	return parts
}

func hasUnclosedTopLevelBetween(seg string) bool {
	depth := 0
	inSingle := false
	inBacktick := false
	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if inSingle {
			if ch == '\\' && i+1 < len(seg) {
				i++
				continue
			}
			if ch == '\'' {
				if i+1 < len(seg) && seg[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && i+7 <= len(seg) && strings.EqualFold(seg[i:i+7], "BETWEEN") {
				prevOK := i == 0 || !isSQLIdentByte(seg[i-1])
				nextOK := i+7 == len(seg) || !isSQLIdentByte(seg[i+7])
				if prevOK && nextOK {
					return true
				}
			}
		}
	}
	return false
}

func findTopLevelMatchOperatorIndex(s string) int {
	depth := 0
	bracketDepth := 0
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		default:
			if depth == 0 && bracketDepth == 0 && i+6 < len(s) && strings.EqualFold(s[i:i+6], "MATCH_") {
				prevOK := i > 0 && !isSQLIdentByte(s[i-1]) && s[i-1] != '`'
				if prevOK {
					return i
				}
			}
		}
	}
	return -1
}

func negateFulltextWhereSQL(whereSQL string) string {
	trimmed := unwrapOuterBalancedSQLParens(whereSQL)
	if trimmed == "" || strings.EqualFold(trimmed, "TRUE") {
		return "FALSE"
	}
	if strings.EqualFold(trimmed, "FALSE") {
		return "TRUE"
	}
	if orParts := splitTopLevelSQLBoolOp(trimmed, "OR"); len(orParts) > 1 {
		negParts := make([]string, 0, len(orParts))
		for _, p := range orParts {
			negParts = append(negParts, negateFulltextWhereSQL(p))
		}
		return "(" + strings.Join(negParts, " AND ") + ")"
	}
	if andParts := splitTopLevelSQLBoolOp(trimmed, "AND"); len(andParts) > 1 {
		negParts := make([]string, 0, len(andParts))
		for _, p := range andParts {
			negParts = append(negParts, negateFulltextWhereSQL(p))
		}
		return "(" + strings.Join(negParts, " OR ") + ")"
	}
	if len(trimmed) > 3 && strings.EqualFold(trimmed[:3], "NOT") && !isSQLIdentByte(trimmed[3]) {
		rest := strings.TrimSpace(trimmed[3:])
		if strings.HasPrefix(strings.ToUpper(rest), "COALESCE(") {
			return rest
		}
		if strings.Contains(rest, "MATCH_") || strings.Contains(rest, "SEARCH(") {
			return "(" + unwrapOuterBalancedSQLParens(rest) + ")"
		}
	}
	if idx := findTopLevelMatchOperatorIndex(trimmed); idx > 0 {
		lhs := strings.TrimSpace(trimmed[:idx])
		if lhs != "" {
			return fmt.Sprintf("(%s IS NULL OR NOT (%s))", lhs, trimmed)
		}
	}
	if strings.HasPrefix(strings.ToUpper(trimmed), "SEARCH(") || strings.Contains(trimmed, "MATCH_") || strings.Contains(trimmed, "SEARCH(") || containsSQLSubqueryR80(trimmed) {
		return fmt.Sprintf("NOT (%s)", trimmed)
	}
	return fmt.Sprintf("NOT COALESCE((%s), FALSE)", trimmed)
}

func (t *Transpiler) resolveNestedCorrCol(nq *esast.NestedQuery) (corrCol string, early *CompiledQuery) {
	if nq == nil || nq.Path == "" {
		if nq != nil && nq.IgnoreUnmapped {
			cq := CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			return "", &cq
		}
	}
	var ok bool
	if t.Schema != nil && nq != nil {
		corrCol, ok = t.Schema.NestedRoots[nq.Path]
	}
	if !ok {
		if nq != nil && nq.IgnoreUnmapped {
			cq := CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			return "", &cq
		}
		if t.Schema != nil && nq != nil && (len(t.Schema.Fields) > 0 || len(t.Schema.NestedRoots) > 0) {
			_, isNonNestedField := t.Schema.Fields[nq.Path]
			if isNonNestedField || len(t.Schema.NestedRoots) > 0 || !t.inFilterAggQuery {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("[nested] failed to find nested object under path [%s]", nq.Path)
				}
				cq := CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
				return "", &cq
			}
		}
		if nq != nil {
			corrCol = "n__" + schema.SanitizeDorisIdentifier(nq.Path)
		}
	}
	return corrCol, nil
}

func queryHasDescendantNested(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Nested != nil {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryHasDescendantNested(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryHasDescendantNested(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryHasDescendantNested(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryHasDescendantNested(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryHasDescendantNested(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil && (queryHasDescendantNested(&q.Boosting.Positive) || queryHasDescendantNested(&q.Boosting.Negative)) {
		return true
	}
	if q.ConstantScore != nil && queryHasDescendantNested(&q.ConstantScore.Filter) {
		return true
	}
	if q.FunctionScore != nil && queryHasDescendantNested(q.FunctionScore.Query) {
		return true
	}
	if q.ScriptScore != nil && queryHasDescendantNested(q.ScriptScore.Query) {
		return true
	}
	return false
}

func (t *Transpiler) countNestedHops(parentPath, childPath string) int {
	if parentPath == "" || !strings.HasPrefix(childPath, parentPath+".") {
		return 0
	}
	if t.Schema == nil || len(t.Schema.NestedRoots) == 0 {
		return 1
	}
	rem := strings.TrimPrefix(childPath, parentPath+".")
	segs := strings.Split(rem, ".")
	hops := 0
	cur := parentPath
	for _, seg := range segs {
		cur += "." + seg
		if _, ok := t.Schema.NestedRoots[cur]; ok {
			hops++
		}
	}
	if hops == 0 {
		return 1
	}
	return hops
}

func liftNestedIDsByHops(idsExpr string, hops int) string {
	if hops <= 0 {
		return idsExpr
	}
	pat := `\.[^.|]+\|`
	if hops > 1 {
		pat = fmt.Sprintf(`(?:\.[^.|]+){%d}\|`, hops)
	}
	joined := fmt.Sprintf("CONCAT('|', ARRAY_JOIN(%s, '||'), '|')", idsExpr)
	stripped := fmt.Sprintf("REGEXP_REPLACE(%s, %s, '|')", joined, quoteStr(pat))
	return fmt.Sprintf("ARRAY_REMOVE(SPLIT_BY_STRING(%s, '|'), '')", stripped)
}

func flatNestedIDsExpr(corrCol, whereSQL, idJSONPath string) string {
	safeArr := fmt.Sprintf("IFNULL(`%s`, CAST([] AS ARRAY<STRING>))", corrCol)
	idExtract := fmt.Sprintf("COALESCE(json_extract_string(_el, %s), '')", quoteStr(idJSONPath))
	switch whereSQL {
	case "FALSE":
		return "CAST([] AS ARRAY<STRING>)"
	case "", "TRUE":
		return fmt.Sprintf("ARRAY_REMOVE(array_map(_el -> %s, %s), '')", idExtract, safeArr)
	default:
		return fmt.Sprintf("ARRAY_REMOVE(array_map(_el -> IF((%s), %s, ''), %s), '')", whereSQL, idExtract, safeArr)
	}
}

// compileFlatNestedMatchingIDs compiles a nested subtree that contains nested descendants into a
// flat expression evaluating to matching `_nested_id` strings (ARRAY<STRING>) without ever nesting
// higher-order lambdas inside another lambda body (which crashes Apache Doris 4.1.3 BE).
func (t *Transpiler) compileFlatNestedMatchingIDs(path, corrCol string, q *esast.Query) (string, bool) {
	allIDs := flatNestedIDsExpr(corrCol, "TRUE", "$._nested_id")
	if q == nil {
		return allIDs, false
	}
	if !queryHasDescendantNested(q) {
		inner := t.CompileQuery(q, false, &nestedCtx{
			nestedPath: path,
			elemVar:    "_el",
			inLambda:   true,
		})
		return flatNestedIDsExpr(corrCol, inner.WhereSQL, "$._nested_id"), inner.UsesFulltextMatch
	}
	if q.ConstantScore != nil {
		return t.compileFlatNestedMatchingIDs(path, corrCol, &q.ConstantScore.Filter)
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		return t.compileFlatNestedMatchingIDs(path, corrCol, q.FunctionScore.Query)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		return t.compileFlatNestedMatchingIDs(path, corrCol, q.ScriptScore.Query)
	}
	if q.Boosting != nil {
		return t.compileFlatNestedMatchingIDs(path, corrCol, &q.Boosting.Positive)
	}
	if q.DisMax != nil {
		if len(q.DisMax.Queries) == 0 {
			return "CAST([] AS ARRAY<STRING>)", false
		}
		var unionExpr string
		usesFT := false
		for i := range q.DisMax.Queries {
			subIDs, subFT := t.compileFlatNestedMatchingIDs(path, corrCol, &q.DisMax.Queries[i])
			usesFT = usesFT || subFT
			if unionExpr == "" {
				unionExpr = subIDs
			} else {
				unionExpr = fmt.Sprintf("ARRAY_UNION(%s, %s)", unionExpr, subIDs)
			}
		}
		return unionExpr, usesFT
	}
	if q.Nested != nil {
		childCorrCol, early := t.resolveNestedCorrCol(q.Nested)
		if early != nil {
			return "CAST([] AS ARRAY<STRING>)", false
		}
		if strings.HasPrefix(q.Nested.Path, path+".") {
			hops := t.countNestedHops(path, q.Nested.Path)
			if hops == 1 && !queryHasDescendantNested(&q.Nested.Query) {
				inner := t.CompileQuery(&q.Nested.Query, false, &nestedCtx{
					nestedPath: q.Nested.Path,
					elemVar:    "_el",
					inLambda:   true,
				})
				if inner.WhereSQL == "FALSE" {
					return "CAST([] AS ARRAY<STRING>)", inner.UsesFulltextMatch
				}
				childParentIDs := flatNestedIDsExpr(childCorrCol, inner.WhereSQL, "$._parent_id")
				return fmt.Sprintf("ARRAY_INTERSECT(%s, %s)", allIDs, childParentIDs), inner.UsesFulltextMatch
			}
			childIDs, usesFT := t.compileFlatNestedMatchingIDs(q.Nested.Path, childCorrCol, &q.Nested.Query)
			liftedIDs := liftNestedIDsByHops(childIDs, hops)
			return fmt.Sprintf("ARRAY_INTERSECT(%s, %s)", allIDs, liftedIDs), usesFT
		}
		childCQ := t.compileNestedWithParent(q.Nested, false, nil)
		return fmt.Sprintf("IF((%s), %s, CAST([] AS ARRAY<STRING>))", childCQ.WhereSQL, allIDs), childCQ.UsesFulltextMatch
	}
	if q.Bool != nil {
		b := q.Bool
		usesFT := false
		var plainConds []string
		var nestedConjunctions []string
		collectConj := func(clauses []esast.Query) {
			for i := range clauses {
				c := &clauses[i]
				if queryHasDescendantNested(c) {
					idsExpr, subFT := t.compileFlatNestedMatchingIDs(path, corrCol, c)
					usesFT = usesFT || subFT
					nestedConjunctions = append(nestedConjunctions, idsExpr)
				} else {
					compiled := t.CompileQuery(c, false, &nestedCtx{nestedPath: path, elemVar: "_el", inLambda: true})
					usesFT = usesFT || compiled.UsesFulltextMatch
					if compiled.WhereSQL == "FALSE" {
						plainConds = []string{"FALSE"}
					} else if compiled.WhereSQL != "" && compiled.WhereSQL != "TRUE" && (len(plainConds) != 1 || plainConds[0] != "FALSE") {
						plainConds = append(plainConds, fmt.Sprintf("(%s)", compiled.WhereSQL))
					}
				}
			}
		}
		collectConj(b.Must)
		collectConj(b.Filter)

		var curIDs string
		if len(plainConds) == 1 && plainConds[0] == "FALSE" {
			return "CAST([] AS ARRAY<STRING>)", usesFT
		} else if len(plainConds) > 0 {
			curIDs = flatNestedIDsExpr(corrCol, strings.Join(plainConds, " AND "), "$._nested_id")
		} else {
			curIDs = allIDs
		}
		for _, nc := range nestedConjunctions {
			curIDs = fmt.Sprintf("ARRAY_INTERSECT(%s, %s)", curIDs, nc)
		}

		if len(b.Should) > 0 {
			minShould := 0
			if len(b.Must) == 0 && len(b.Filter) == 0 {
				minShould = 1
			}
			if b.MinimumShouldMatch != nil {
				minShould = parseMinShouldMatch(b.MinimumShouldMatch, len(b.Should), len(b.Must) == 0 && len(b.Filter) == 0)
			}
			if minShould > len(b.Should) {
				return "CAST([] AS ARRAY<STRING>)", usesFT
			}
			if minShould >= 1 {
				var shouldIDs []string
				for i := range b.Should {
					sIDs, sFT := t.compileFlatNestedMatchingIDs(path, corrCol, &b.Should[i])
					usesFT = usesFT || sFT
					shouldIDs = append(shouldIDs, sIDs)
				}
				var shouldCombined string
				if minShould == 1 {
					shouldCombined = shouldIDs[0]
					for _, sIDs := range shouldIDs[1:] {
						shouldCombined = fmt.Sprintf("ARRAY_UNION(%s, %s)", shouldCombined, sIDs)
					}
				} else if minShould == len(shouldIDs) {
					shouldCombined = shouldIDs[0]
					for _, sIDs := range shouldIDs[1:] {
						shouldCombined = fmt.Sprintf("ARRAY_INTERSECT(%s, %s)", shouldCombined, sIDs)
					}
				} else {
					// Count how many should clauses match each candidate ID in O(K * M) memory without
					// nested lambdas or O(K * M^2) ARRAY_REPEAT string duplication: deduplicate each
					// clause's IDs, sort the concatenated matches, and compare element `j` with `j + minShould - 1`.
					dedupIDs := make([]string, len(shouldIDs))
					for idx, sIDs := range shouldIDs {
						dedupIDs[idx] = fmt.Sprintf("ARRAY_DISTINCT(IFNULL(%s, CAST([] AS ARRAY<STRING>)))", sIDs)
					}
					mergedExpr := fmt.Sprintf("ARRAY_SORT(ARRAY_CONCAT(%s))", strings.Join(dedupIDs, ", "))
					shiftedExpr := fmt.Sprintf("ARRAY_SLICE(ARRAY_CONCAT(%s, ARRAY_REPEAT('', %d)), %d)", mergedExpr, minShould-1, minShould)
					shouldCombined = fmt.Sprintf(
						"ARRAY_DISTINCT(ARRAY_REMOVE(array_map((_a, _b) -> IF(_a != '' AND _a = _b, _a, ''), %s, %s), ''))",
						mergedExpr, shiftedExpr,
					)
				}
				if len(b.Must) == 0 && len(b.Filter) == 0 {
					curIDs = shouldCombined
				} else {
					curIDs = fmt.Sprintf("ARRAY_INTERSECT(%s, %s)", curIDs, shouldCombined)
				}
			}
		}

		for i := range b.MustNot {
			mnIDs, mnFT := t.compileFlatNestedMatchingIDs(path, corrCol, &b.MustNot[i])
			usesFT = usesFT || mnFT
			curIDs = fmt.Sprintf("ARRAY_EXCEPT(%s, %s)", curIDs, mnIDs)
		}
		return curIDs, usesFT
	}
	inner := t.CompileQuery(q, false, &nestedCtx{
		nestedPath: path,
		elemVar:    "_el",
		inLambda:   true,
	})
	return flatNestedIDsExpr(corrCol, inner.WhereSQL, "$._nested_id"), inner.UsesFulltextMatch
}

func (t *Transpiler) compileNestedWithParent(nq *esast.NestedQuery, scoring bool, parentNctx *nestedCtx) CompiledQuery {
	if parentNctx == nil && nq != nil {
		if cp, ok := t.compileNestedKNNQueryR63(nq, scoring); ok {
			return cp
		}
	}
	corrCol, early := t.resolveNestedCorrCol(nq)
	if early != nil {
		return *early
	}
	if parentNctx != nil && parentNctx.inLambda {
		if nq.Path == parentNctx.nestedPath {
			return t.CompileQuery(&nq.Query, scoring, parentNctx)
		}
		var whereSQL string
		if strings.HasPrefix(nq.Path, parentNctx.nestedPath+".") && parentNctx.elemVar != "" {
			relSubPath := t.nestedRelativeJSONPath(nq.Path, false, parentNctx.nestedPath)
			subArrExpr := fmt.Sprintf("json_extract_string(%s, %s)", parentNctx.elemVar, quoteStr(relSubPath))
			whereSQL = fmt.Sprintf("(%s IS NOT NULL AND %s != '[]' AND %s != 'null')", subArrExpr, subArrExpr, subArrExpr)
		} else {
			whereSQL = fmt.Sprintf("(`%s` IS NOT NULL AND array_size(`%s`) > 0)", corrCol, corrCol)
		}
		if pf := t.extractNestedPrefilterWithLambda(nq.Path, &nq.Query, true); pf != "" {
			whereSQL = fmt.Sprintf("(%s AND %s)", whereSQL, pf)
		}
		scoreSQL := "1.0"
		if strings.EqualFold(nq.ScoreMode, "none") {
			scoreSQL = "0.0"
		} else if scoring {
			outerBoost := 1.0
			if nq.Boost != nil {
				outerBoost = *nq.Boost
			}
			scoreSQL = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", whereSQL, outerBoost)
		}
		return CompiledQuery{
			WhereSQL:     whereSQL,
			SafeWhereSQL: whereSQL,
			ScoreSQL:     scoreSQL,
		}
	}
	if parentNctx == nil && queryHasDescendantNested(&nq.Query) {
		idsExpr, usesFT := t.compileFlatNestedMatchingIDs(nq.Path, corrCol, &nq.Query)
		prefilter := t.extractNestedPrefilter(nq.Path, &nq.Query)
		whereSQL := fmt.Sprintf("(ARRAY_SIZE(%s) > 0)", idsExpr)
		if prefilter != "" {
			whereSQL = fmt.Sprintf("(%s AND %s)", prefilter, whereSQL)
		}
		scoreSQL := "1.0"
		if strings.EqualFold(nq.ScoreMode, "none") {
			scoreSQL = "0.0"
		} else if scoring {
			outerBoost := 1.0
			if nq.Boost != nil {
				outerBoost = *nq.Boost
			}
			scoreSQL = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", whereSQL, outerBoost)
		}
		return CompiledQuery{
			WhereSQL:          whereSQL,
			SafeWhereSQL:      whereSQL,
			ScoreSQL:          scoreSQL,
			UsesFulltextMatch: usesFT,
		}
	}
	elemVar := "_el"
	if parentNctx != nil && strings.HasPrefix(parentNctx.elemVar, "_el") {
		elemVar = parentNctx.elemVar + "2"
	}
	inner := t.CompileQuery(&nq.Query, scoring, &nestedCtx{
		nestedPath: nq.Path,
		elemVar:    elemVar,
		inLambda:   true,
	})
	innerWhere := inner.WhereSQL
	if innerWhere == "FALSE" {
		return CompiledQuery{
			WhereSQL:          "FALSE",
			SafeWhereSQL:      "FALSE",
			ScoreSQL:          "0.0",
			UsesFulltextMatch: false,
		}
	}
	if parentNctx != nil && parentNctx.nestedPath != "" && strings.HasPrefix(nq.Path, parentNctx.nestedPath+".") {
		parentCorr := fmt.Sprintf("json_extract_string(%s, '$._parent_id') = json_extract_string(%s, '$._nested_id')", elemVar, parentNctx.elemVar)
		innerWhere = fmt.Sprintf("(%s AND %s)", parentCorr, innerWhere)
	}
	prefilter := t.extractNestedPrefilter(nq.Path, &nq.Query)
	whereSQL := fmt.Sprintf("array_exists(%s -> %s, `%s`)", elemVar, innerWhere, corrCol)
	if prefilter != "" {
		whereSQL = fmt.Sprintf("(%s AND %s)", prefilter, whereSQL)
	}
	scoreSQL := "1.0"
	if strings.EqualFold(strings.TrimSpace(nq.ScoreMode), "none") {
		scoreSQL = "0.0"
	} else if scoring {
		outerBoost := 1.0
		if nq.Boost != nil {
			outerBoost = *nq.Boost
		}
		if inner.ScoreSQL != "" && inner.ScoreSQL != "1.0" && inner.ScoreSQL != "0.0" {
			aggFn := "ARRAY_AVG"
			switch strings.ToLower(strings.TrimSpace(nq.ScoreMode)) {
			case "max":
				aggFn = "ARRAY_MAX"
			case "min":
				aggFn = "ARRAY_MIN"
			case "sum":
				aggFn = "ARRAY_SUM"
			}
			childScoreAggExpr := fmt.Sprintf("COALESCE(%s(array_map(%s -> IF(%s, %s, NULL), `%s`)), 0.0)",
				aggFn, elemVar, innerWhere, inner.ScoreSQL, corrCol)
			boostStr := strconv.FormatFloat(outerBoost, 'g', -1, 64)
			scoreSQL = fmt.Sprintf("(CASE WHEN %s THEN (%s * (%s)) ELSE 0.0 END)", whereSQL, boostStr, childScoreAggExpr)
		} else {
			scoreSQL = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", whereSQL, outerBoost)
		}
	}
	return CompiledQuery{
		WhereSQL:          whereSQL,
		SafeWhereSQL:      whereSQL,
		ScoreSQL:          scoreSQL,
		UsesFulltextMatch: false,
	}
}

func (t *Transpiler) compileScriptScore(ss *esast.ScriptScoreQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	base := CompiledQuery{WhereSQL: "TRUE", SafeWhereSQL: "TRUE", ScoreSQL: "1.0"}
	if ss != nil && ss.Query != nil {
		base = t.CompileQuery(ss.Query, true, nctx)
	}
	if ss == nil {
		return base
	}
	scoreSQL := base.ScoreSQL
	scriptCompiled := false
	if ss.Script != nil {
		t.checkScriptDocValues(ss.Script, nctx)
		if expr, ok := t.compileMetricScriptExprWithOverride(ss.Script, "_score", base.ScoreSQL, nctx); ok {
			scoreSQL = fmt.Sprintf("(CASE WHEN (%s) < 0.0 THEN -1e308 ELSE (%s) END)", expr, expr)
			scriptCompiled = true
		}
	}
	if ss.Boost != nil && *ss.Boost != 1.0 {
		scoreSQL = fmt.Sprintf("(CASE WHEN (%s) <= -1e307 THEN -1e308 ELSE (%.4f * (%s)) END)", scoreSQL, *ss.Boost, scoreSQL)
	}
	whereSQL := base.WhereSQL
	safeWhereSQL := base.EffectiveSafeWhere()
	if ss.MinScore != nil && (ss.Script == nil || scriptCompiled) && !queryContainsScript(ss.Query) && !queryContainsNestedScoring(ss.Query) {
		minStr := strconv.FormatFloat(*ss.MinScore, 'g', -1, 64)
		minScoreCond := fmt.Sprintf("((%s >= %s) OR (%s <= -1e307))", scoreSQL, minStr, scoreSQL)
		if whereSQL == "" || whereSQL == "TRUE" {
			whereSQL = minScoreCond
		} else {
			whereSQL = fmt.Sprintf("(%s AND %s)", whereSQL, minScoreCond)
		}
		if safeWhereSQL == "" || safeWhereSQL == "TRUE" {
			safeWhereSQL = minScoreCond
		} else {
			safeWhereSQL = fmt.Sprintf("(%s AND %s)", safeWhereSQL, minScoreCond)
		}
	}
	if !scoring {
		scoreSQL = "1.0"
	} else if safeWhereSQL != "" && safeWhereSQL != "TRUE" && !containsSQLSubqueryR80(safeWhereSQL) {
		scoreSQL = fmt.Sprintf("(CASE WHEN %s THEN %s ELSE 0.0 END)", safeWhereSQL, scoreSQL)
	}
	return CompiledQuery{
		WhereSQL:          whereSQL,
		SafeWhereSQL:      safeWhereSQL,
		ScoreSQL:          scoreSQL,
		UsesFulltextMatch: base.UsesFulltextMatch,
	}
}

func (t *Transpiler) compileScriptQuery(sq *esast.ScriptQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	boost := 1.0
	if sq != nil && sq.Boost != nil {
		boost = *sq.Boost
	}
	whereSQL := "TRUE"
	if sq != nil && sq.Script != nil {
		t.checkScriptDocValues(sq.Script, nctx)
		if condSQL, ok := t.compileBooleanScriptComparison(sq.Script, nctx); ok && condSQL != "" {
			whereSQL = condSQL
		}
	}
	scoreSQL := "1.0"
	if scoring {
		if whereSQL != "TRUE" {
			scoreSQL = fmt.Sprintf("(CASE WHEN %s THEN %.4f ELSE 0.0 END)", whereSQL, boost)
		} else {
			scoreSQL = fmt.Sprintf("%.4f", boost)
		}
	}
	return CompiledQuery{
		WhereSQL:     whereSQL,
		SafeWhereSQL: whereSQL,
		ScoreSQL:     scoreSQL,
	}
}

func (t *Transpiler) compileBooleanScriptComparison(script any, nctx *nestedCtx) (string, bool) {
	s, params, ok := normalizeScriptSourceAndParams(script)
	if !ok || s == "" {
		return "", false
	}
	if strings.ContainsAny(s, ";?") || strings.Contains(s, "def ") || strings.Contains(s, "for ") ||
		strings.Contains(s, "while ") || strings.Contains(s, "if ") || strings.Contains(s, "ctx.") ||
		strings.Contains(s, "_source") || strings.Contains(s, ".contains(") || strings.Contains(s, "=~") ||
		strings.Contains(s, "_score") {
		return "", false
	}
	return t.parseBooleanScriptCond(s, params, nctx, 0)
}

func (t *Transpiler) parseBooleanScriptCond(s string, params map[string]any, nctx *nestedCtx, depth int) (string, bool) {
	if depth > 12 {
		return "", false
	}
	s = strings.TrimSpace(s)
	for hasMatchingThresholdParens(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return "", false
	}
	if s == "true" {
		return "TRUE", true
	}
	if s == "false" {
		return "FALSE", true
	}
	for _, logOp := range []struct{ op, sqlOp string }{{"||", " OR "}, {"&&", " AND "}} {
		if parts := splitTopLevelScriptToken(s, logOp.op); len(parts) > 1 {
			var compiledParts []string
			for _, p := range parts {
				cp, ok := t.parseBooleanScriptCond(p, params, nctx, depth+1)
				if !ok {
					return "", false
				}
				compiledParts = append(compiledParts, fmt.Sprintf("(%s)", cp))
			}
			return "(" + strings.Join(compiledParts, logOp.sqlOp) + ")", true
		}
	}
	if strings.HasPrefix(s, "!") {
		inner := strings.TrimSpace(s[1:])
		if field, tail, ok := parseDocFieldAccess(inner); ok && tail == ".empty" {
			resolved, b := t.resolveFieldInNestedCtx(field, true, nctx)
			t.checkFieldDocValues(resolved, b)
			return t.compileExistsPredicate(field, nctx), true
		}
		if cp, ok := t.parseBooleanScriptCond(inner, params, nctx, depth+1); ok {
			if cp == "TRUE" {
				return "FALSE", true
			}
			if cp == "FALSE" {
				return "TRUE", true
			}
			return fmt.Sprintf("NOT COALESCE(%s, FALSE)", cp), true
		}
		return "", false
	}
	if field, tail, ok := parseDocFieldAccess(s); ok && tail == ".empty" {
		resolved, b := t.resolveFieldInNestedCtx(field, true, nctx)
		t.checkFieldDocValues(resolved, b)
		return negateBoolClauseSQLR66(t.compileExistsPredicate(field, nctx)), true
	}
	resolveBoolLit := func(raw string) (bool, bool) {
		if raw == "true" {
			return true, true
		}
		if raw == "false" {
			return false, true
		}
		if strings.HasPrefix(raw, "params.") && params != nil {
			if bv, ok := params[strings.TrimPrefix(raw, "params.")].(bool); ok {
				return bv, true
			}
		}
		return false, false
	}
	for _, cmpOp := range []struct{ op, sqlOp string }{
		{">=", ">="},
		{"<=", "<="},
		{"!=", "!="},
		{"==", "="},
		{">", ">"},
		{"<", "<"},
	} {
		if parts := splitTopLevelScriptToken(s, cmpOp.op); len(parts) == 2 {
			lhsRaw := strings.TrimSpace(parts[0])
			rhsRaw := strings.TrimSpace(parts[1])
			if !t.scriptSideUsesOnlyScalarOrSize(lhsRaw, nctx) || !t.scriptSideUsesOnlyScalarOrSize(rhsRaw, nctx) {
				return "", false
			}
			if cmpOp.op == "==" || cmpOp.op == "!=" {
				checkBoolFieldVsLit := func(fieldRaw, litRaw string) (string, bool) {
					field, tail, okF := parseDocFieldAccess(fieldRaw)
					bv, okB := resolveBoolLit(litRaw)
					if !okF || (tail != "" && tail != ".value") || !okB || t.Schema == nil {
						return "", false
					}
					resolved, b := t.resolveFieldInNestedCtx(field, true, nctx)
					if effectiveDorisScalarType(b) != schema.DorisBoolean {
						return "", false
					}
					t.checkFieldDocValues(resolved, b)
					target := bv
					if cmpOp.op == "!=" {
						target = !bv
					}
					return t.compileTermPredicate(field, target, false, nctx), true
				}
				if cond, ok := checkBoolFieldVsLit(lhsRaw, rhsRaw); ok {
					return cond, true
				}
				if cond, ok := checkBoolFieldVsLit(rhsRaw, lhsRaw); ok {
					return cond, true
				}
			}
			if strL, isStrL, okL := t.parseStringScriptExpr(lhsRaw, params, "", "", nctx, 0); okL {
				if strR, isStrR, okR := t.parseStringScriptExpr(rhsRaw, params, "", "", nctx, 0); okR && (isStrL || isStrR) {
					return fmt.Sprintf("(%s %s %s)", strL, cmpOp.sqlOp, strR), true
				}
			}
			numL, okL := t.parseMetricScriptExpr(lhsRaw, params, "", "", nctx, 0)
			numR, okR := t.parseMetricScriptExpr(rhsRaw, params, "", "", nctx, 0)
			if okL && okR {
				return fmt.Sprintf("(%s %s %s)", numL, cmpOp.sqlOp, numR), true
			}
			return "", false
		}
	}
	if bv, ok := resolveBoolLit(s); ok {
		if bv {
			return "TRUE", true
		}
		return "FALSE", true
	}
	if field, tail, ok := parseDocFieldAccess(s); ok && (tail == "" || tail == ".value") {
		if t.Schema != nil && t.scriptSideUsesOnlyScalarOrSize(s, nctx) {
			resolved, b := t.resolveFieldInNestedCtx(field, true, nctx)
			if effectiveDorisScalarType(b) == schema.DorisBoolean {
				t.checkFieldDocValues(resolved, b)
				return t.compileTermPredicate(field, true, false, nctx), true
			}
		}
	}
	return "", false
}

func (t *Transpiler) scriptSideUsesOnlyScalarOrSize(expr string, nctx *nestedCtx) bool {
	rest := expr
	for {
		idx := strings.Index(rest, "doc[")
		if idx < 0 {
			break
		}
		sub := rest[idx:]
		field, tail, ok := parseDocFieldAccess(sub)
		if !ok {
			return false
		}
		if !strings.HasPrefix(tail, ".size()") && !strings.HasPrefix(tail, ".length") && !strings.HasPrefix(tail, ".empty") {
			if t.Schema != nil {
				_, b := t.resolveFieldInNestedCtx(field, true, nctx)
				if b.IsMultiValued || b.Kind == schema.StoragePromotedArray || (b.Kind == schema.StorageNestedSubfield && (nctx == nil || nctx.nestedPath != b.NestedPath)) || b.Kind == schema.StoragePromotedVector {
					return false
				}
			}
		}
		rest = sub[4:]
	}
	return true
}

func splitTopLevelScriptToken(s string, op string) []string {
	var parts []string
	depth := 0
	var inQuote byte
	lastStart := 0
	for i := 0; i <= len(s)-len(op); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			inQuote = ch
			continue
		}
		switch ch {
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && s[i:i+len(op)] == op {
				if len(op) == 1 && (op == ">" || op == "<") && i+1 < len(s) && s[i+1] == '=' {
					continue
				}
				parts = append(parts, s[lastStart:i])
				lastStart = i + len(op)
				i += len(op) - 1
			}
		}
	}
	if len(parts) > 0 {
		parts = append(parts, s[lastStart:])
	}
	return parts
}

func (t *Transpiler) extractNestedPrefilter(nestedPath string, q *esast.Query) string {
	return t.extractNestedPrefilterWithLambda(nestedPath, q, false)
}

func (t *Transpiler) extractNestedPrefilterWithLambda(nestedPath string, q *esast.Query, inLambda bool) string {
	if q == nil {
		return ""
	}
	nctx := &nestedCtx{nestedPath: nestedPath}
	if len(q.Term) > 0 {
		var parts []string
		for _, field := range sortedMapKeys(q.Term) {
			entry := q.Term[field]
			cleanField, _ := parseFieldBoost(field, 1.0)
			_, b := t.resolveFieldInNestedCtx(cleanField, true, nctx)
			if b.Kind == schema.StorageNestedSubfield && b.NestedPath == nestedPath && b.PrefilterArrayCol != "" {
				effLower := b.EffectiveLowercase(true)
				arrCol := b.EffectiveArrayColumn(true)
				if entry.CaseInsensitive && !effLower {
					continue
				}
				if b.ESType == "ip" {
					rawStr := fmt.Sprintf("%v", entry.Value)
					if startHex, endHex, isCIDR := parseCanonicalIPCIDRHexBounds(rawStr); isCIDR {
						if !inLambda {
							hexElem := sqlCanonicalIPHexExpr("_x")
							parts = append(parts, fmt.Sprintf("array_exists(_x -> %s >= %s AND %s <= %s, `%s`)", hexElem, quoteStr(startHex), hexElem, quoteStr(endHex), arrCol))
						}
						continue
					}
				}
				if b.ESType == "version" {
					if !inLambda {
						if strVal, ok := entry.Value.(string); ok && schema.ValidateSemver(strVal) {
							cleanVer := strings.SplitN(strings.TrimSpace(strVal), "+", 2)[0]
							parts = append(parts, fmt.Sprintf("array_exists(_x -> %s = %s, `%s`)", sqlStripSemverBuildExpr("_x"), quoteStr(cleanVer), arrCol))
						}
					}
					continue
				}
				if normStr, ok := normalizeNestedPrefilterValue(b, entry.Value, effLower, time.Now().UTC()); ok {
					parts = append(parts, fmt.Sprintf("array_contains(`%s`, %s)", arrCol, quoteStr(normStr)))
				}
			}
		}
		return strings.Join(parts, " AND ")
	}
	if q.Terms != nil && len(q.Terms.Fields) > 0 {
		var parts []string
		for _, field := range sortedMapKeys(q.Terms.Fields) {
			vals := q.Terms.Fields[field]
			cleanField, _ := parseFieldBoost(field, 1.0)
			_, b := t.resolveFieldInNestedCtx(cleanField, true, nctx)
			if b.Kind == schema.StorageNestedSubfield && b.NestedPath == nestedPath && b.PrefilterArrayCol != "" && len(vals) > 0 {
				effLower := b.EffectiveLowercase(true)
				if q.Terms.CaseInsensitive && !effLower {
					continue
				}
				arrCol := b.EffectiveArrayColumn(true)
				if b.ESType == "version" {
					if !inLambda {
						var verQuoted []string
						for _, v := range vals {
							if s, ok := v.(string); ok && schema.ValidateSemver(s) {
								verQuoted = append(verQuoted, quoteStr(strings.SplitN(strings.TrimSpace(s), "+", 2)[0]))
							}
						}
						if len(verQuoted) > 0 {
							parts = append(parts, fmt.Sprintf("array_exists(_x -> %s IN (%s), `%s`)", sqlStripSemverBuildExpr("_x"), strings.Join(verQuoted, ", "), arrCol))
						}
					}
					continue
				}
				if b.ESType == "ip" {
					hasCIDR := false
					var ipQuoted []string
					for _, v := range vals {
						rawStr := fmt.Sprintf("%v", v)
						if _, _, isCIDR := parseCIDRBounds(rawStr); isCIDR {
							hasCIDR = true
							break
						}
						if _, _, isV6CIDR := parseIPv6CIDRHexBounds(rawStr); isV6CIDR {
							hasCIDR = true
							break
						}
						if ip := net.ParseIP(strings.TrimSpace(rawStr)); ip != nil {
							ipQuoted = append(ipQuoted, quoteStr(ip.String()))
						}
					}
					if hasCIDR {
						continue
					}
					if len(ipQuoted) > 0 {
						parts = append(parts, formatChunkedArraysOverlapR75("`"+arrCol+"`", ipQuoted))
					}
					continue
				}
				now := time.Now().UTC()
				var quoted []string
				allValid := true
				for _, v := range vals {
					if normStr, ok := normalizeNestedPrefilterValue(b, v, effLower, now); ok {
						quoted = append(quoted, quoteStr(normStr))
					} else {
						allValid = false
						break
					}
				}
				if allValid && len(quoted) > 0 {
					parts = append(parts, formatChunkedArraysOverlapR75("`"+arrCol+"`", quoted))
				}
			}
		}
		return strings.Join(parts, " AND ")
	}
	if q.Exists != nil && q.Exists.Field != "" {
		preferKw := strings.HasSuffix(q.Exists.Field, ".keyword")
		_, b := t.resolveFieldInNestedCtx(q.Exists.Field, preferKw, nctx)
		if strings.HasSuffix(b.AliasTarget, ".keyword") {
			preferKw = true
		}
		if b.Kind == schema.StorageNestedSubfield && b.NestedPath == nestedPath && b.PrefilterArrayCol != "" {
			arrCol := b.EffectiveArrayColumn(preferKw)
			return fmt.Sprintf("(`%s` IS NOT NULL AND array_size(`%s`) > 0)", arrCol, arrCol)
		}
	}
	if q.Bool != nil {
		var parts []string
		for i := range q.Bool.Must {
			if pf := t.extractNestedPrefilterWithLambda(nestedPath, &q.Bool.Must[i], inLambda); pf != "" {
				parts = append(parts, pf)
			}
		}
		for i := range q.Bool.Filter {
			if pf := t.extractNestedPrefilterWithLambda(nestedPath, &q.Bool.Filter[i], inLambda); pf != "" {
				parts = append(parts, pf)
			}
		}
		return strings.Join(parts, " AND ")
	}
	return ""
}

func normalizeNestedPrefilterValue(b schema.FieldBinding, val any, effLower bool, now time.Time) (string, bool) {
	if val == nil {
		return "", false
	}
	effDT := effectiveDorisScalarType(b)
	if b.ESType == "boolean" || effDT == schema.DorisBoolean {
		bv, ok := normalizeBooleanQueryValue(val)
		if !ok {
			return "", false
		}
		if bv {
			return "true", true
		}
		return "false", true
	}
	if b.ESType == "ip" {
		ip := net.ParseIP(strings.TrimSpace(fmt.Sprintf("%v", val)))
		if ip == nil {
			return "", false
		}
		return ip.String(), true
	}
	if strVal, ok := val.(string); ok {
		if effLower && effDT != schema.DorisBigInt && effDT != schema.DorisLargeInt && effDT != schema.DorisInt && effDT != schema.DorisDouble && b.ESType != "date" && b.ESType != "date_nanos" {
			val = strings.ToLower(strVal)
		} else if b.ESType == "date" || b.ESType == "date_nanos" || (b.ESType == "" && effDT == schema.DorisBigInt) {
			ms, ok := schema.ParseESDateWithFormatToEpochMillis(strVal, b.Format, now)
			if !ok {
				return "", false
			}
			val = ms
		} else if effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt {
			trimmed := strings.TrimSpace(strVal)
			if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
				if b.ESType == "unsigned_long" && iv < 0 {
					return "", false
				}
				val = iv
			} else if b.ESType == "unsigned_long" {
				if u, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
					val = u
				} else if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv < 18446744073709551616.0 && fv == math.Trunc(fv) {
					val = uint64(fv)
				} else {
					return "", false
				}
			} else if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= float64(math.MinInt64) && fv < 9223372036854775808.0 {
				val = int64(fv)
			} else {
				return "", false
			}
		} else if effDT == schema.DorisDouble {
			trimmed := strings.TrimSpace(strVal)
			fv, err := strconv.ParseFloat(trimmed, 64)
			if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
				return "", false
			}
			val = fv
		}
	}
	val = normalizeScaledFloatValue(b, val)
	val = normalizeDateNanosValue(b.ESType, val)
	switch tv := val.(type) {
	case int64:
		return strconv.FormatInt(tv, 10), true
	case uint64:
		return strconv.FormatUint(tv, 10), true
	case int:
		return strconv.Itoa(tv), true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return "", false
		}
		return strconv.FormatFloat(tv, 'f', -1, 64), true
	case json.Number:
		if effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt {
			if iv, err := tv.Int64(); err == nil {
				if b.ESType == "unsigned_long" && iv < 0 {
					return "", false
				}
				return strconv.FormatInt(iv, 10), true
			}
			if b.ESType == "unsigned_long" {
				if u, err := strconv.ParseUint(tv.String(), 10, 64); err == nil {
					return strconv.FormatUint(u, 10), true
				}
				return "", false
			}
			if fv, err := tv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= float64(math.MinInt64) && fv < 9223372036854775808.0 {
				return strconv.FormatInt(int64(fv), 10), true
			}
			return "", false
		}
		if effDT == schema.DorisDouble {
			if fv, err := tv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return strconv.FormatFloat(fv, 'f', -1, 64), true
			}
			return "", false
		}
		return tv.String(), true
	default:
		return fmt.Sprintf("%v", val), true
	}
}

func (t *Transpiler) compileFunctionScore(fs *esast.FunctionScoreQuery, nctx *nestedCtx) CompiledQuery {
	base := CompiledQuery{WhereSQL: "TRUE", SafeWhereSQL: "TRUE", ScoreSQL: "1.0"}
	if fs.Query != nil {
		base = t.CompileQuery(fs.Query, true, nctx)
	}
	hasUncompilableScriptFn := false
	if fs.ScriptScore != nil {
		t.checkScriptDocValues(fs.ScriptScore.Script, nctx)
		if _, ok := t.compileMetricScriptExprWithOverride(fs.ScriptScore.Script, "_score", base.ScoreSQL, nctx); !ok {
			hasUncompilableScriptFn = true
		}
	}
	if fs.FieldValueFactor != nil && fs.FieldValueFactor.Field != "" {
		resolvedFVF, bFVF := t.resolveFieldInNestedCtx(fs.FieldValueFactor.Field, true, nctx)
		t.checkFieldDocValues(resolvedFVF, bFVF)
	}
	for _, df := range []*esast.DecayFunctionSpec{fs.Gauss, fs.Exp, fs.Linear} {
		if df != nil && df.Field != "" {
			resolvedDF, bDF := t.resolveFieldInNestedCtx(df.Field, true, nctx)
			t.checkFieldDocValues(resolvedDF, bDF)
		}
	}
	for i := range fs.Functions {
		if fs.Functions[i].FieldValueFactor != nil && fs.Functions[i].FieldValueFactor.Field != "" {
			resolvedFVF, bFVF := t.resolveFieldInNestedCtx(fs.Functions[i].FieldValueFactor.Field, true, nctx)
			t.checkFieldDocValues(resolvedFVF, bFVF)
		}
		for _, df := range []*esast.DecayFunctionSpec{fs.Functions[i].Gauss, fs.Functions[i].Exp, fs.Functions[i].Linear} {
			if df != nil && df.Field != "" {
				resolvedDF, bDF := t.resolveFieldInNestedCtx(df.Field, true, nctx)
				t.checkFieldDocValues(resolvedDF, bDF)
			}
		}
		if fs.Functions[i].ScriptScore != nil {
			t.checkScriptDocValues(fs.Functions[i].ScriptScore.Script, nctx)
		}
		if queryContainsScript(fs.Functions[i].Filter) {
			hasUncompilableScriptFn = true
			break
		}
		if fs.Functions[i].ScriptScore != nil {
			if _, ok := t.compileMetricScriptExprWithOverride(fs.Functions[i].ScriptScore.Script, "_score", base.ScoreSQL, nctx); !ok {
				hasUncompilableScriptFn = true
				break
			}
		}
	}
	if hasUncompilableScriptFn {
		if fs.Boost != nil && *fs.Boost != 1.0 {
			base.ScoreSQL = fmt.Sprintf("(%.4f * (%s))", *fs.Boost, base.ScoreSQL)
		}
		return base
	}
	funcs := fs.Functions
	if len(funcs) == 0 && (fs.FieldValueFactor != nil || fs.ScriptScore != nil || fs.RandomScore != nil || fs.Gauss != nil || fs.Exp != nil || fs.Linear != nil || fs.Weight != nil) {
		funcs = []esast.ScoreFunctionSpec{
			{
				Weight:           fs.Weight,
				FieldValueFactor: fs.FieldValueFactor,
				ScriptScore:      fs.ScriptScore,
				RandomScore:      fs.RandomScore,
				Gauss:            fs.Gauss,
				Exp:              fs.Exp,
				Linear:           fs.Linear,
			},
		}
	}
	if len(funcs) == 0 {
		if fs.BoostMode != "" || fs.MaxBoost != nil {
			combinedFuncs := "1.0"
			if fs.MaxBoost != nil {
				combinedFuncs = fmt.Sprintf("LEAST(%.4f, 1.0)", *fs.MaxBoost)
			}
			switch strings.ToLower(fs.BoostMode) {
			case "sum":
				base.ScoreSQL = fmt.Sprintf("((%s) + (%s))", base.ScoreSQL, combinedFuncs)
			case "avg":
				base.ScoreSQL = fmt.Sprintf("(((%s) + (%s)) / 2.0)", base.ScoreSQL, combinedFuncs)
			case "max":
				base.ScoreSQL = fmt.Sprintf("GREATEST(%s, %s)", base.ScoreSQL, combinedFuncs)
			case "min":
				base.ScoreSQL = fmt.Sprintf("LEAST(%s, %s)", base.ScoreSQL, combinedFuncs)
			case "replace":
				base.ScoreSQL = combinedFuncs
			default:
				base.ScoreSQL = fmt.Sprintf("((%s) * (%s))", base.ScoreSQL, combinedFuncs)
			}
		}
		if fs.Boost != nil && *fs.Boost != 1.0 {
			base.ScoreSQL = fmt.Sprintf("(%.4f * (%s))", *fs.Boost, base.ScoreSQL)
		}
		if fs.MinScore != nil && !queryContainsScript(fs.Query) && !queryContainsNestedScoring(fs.Query) {
			minCond := fmt.Sprintf("(%s >= %s)", base.ScoreSQL, strconv.FormatFloat(*fs.MinScore, 'g', -1, 64))
			base.WhereSQL = fmt.Sprintf("(%s) AND %s", base.WhereSQL, minCond)
			base.SafeWhereSQL = fmt.Sprintf("(%s) AND %s", base.EffectiveSafeWhere(), minCond)
		}
		if safeW := base.EffectiveSafeWhere(); safeW != "" && safeW != "TRUE" && !containsSQLSubqueryR80(safeW) {
			base.ScoreSQL = fmt.Sprintf("(CASE WHEN %s THEN %s ELSE 0.0 END)", safeW, base.ScoreSQL)
		}
		return base
	}
	scoreMode := strings.ToLower(fs.ScoreMode)
	isMultiplyMode := scoreMode == "" || scoreMode == "multiply"
	var funcExprs []string
	var rawValExprs []string
	var filterCondExprs []string
	var activeFilterConds []string
	var domainSentinelConds []string
	var avgWeights []float64
	hasUnfilteredFunc := false
	for _, fn := range funcs {
		weight := 1.0
		if fn.Weight != nil {
			weight = *fn.Weight
		}
		avgWeight := 1.0
		if fn.Weight != nil {
			avgWeight = *fn.Weight
		}
		avgWeights = append(avgWeights, avgWeight)
		if weight < 0 && t.searchErr == nil {
			t.searchErr = fmt.Errorf("illegal_argument_exception: weight in function_score must be non-negative, got [%v]", weight)
		}
		valExpr := fmt.Sprintf("%.4f", weight)
		canProduceSentinel := false
		if fn.ScriptScore != nil && fn.ScriptScore.Script != nil {
			if scriptExpr, ok := t.compileMetricScriptExprWithOverride(fn.ScriptScore.Script, "_score", base.ScoreSQL, nctx); ok {
				if fn.Weight != nil {
					valExpr = fmt.Sprintf("(CASE WHEN (%s) < 0.0 THEN -1e308 ELSE (%.4f * (%s)) END)", scriptExpr, weight, scriptExpr)
				} else {
					valExpr = fmt.Sprintf("(CASE WHEN (%s) < 0.0 THEN -1e308 ELSE (%s) END)", scriptExpr, scriptExpr)
				}
				canProduceSentinel = true
			}
		} else if fn.FieldValueFactor != nil {
			fvf := fn.FieldValueFactor
			col := t.sqlNumericColumnRef(fvf.Field, nctx)
			factor := 1.0
			if fvf.Factor != nil {
				factor = *fvf.Factor
			}
			colOrMissing := col
			if fvf.Missing != nil {
				colOrMissing = fmt.Sprintf("COALESCE(%s, %.4f)", col, *fvf.Missing)
			}
			scaled := fmt.Sprintf("(%.4f * %s)", factor, colOrMissing)
			var modExpr string
			switch strings.ToLower(fvf.Modifier) {
			case "log":
				modExpr = fmt.Sprintf("(CASE WHEN %s <= 0.0 THEN -1e308 ELSE LOG10(GREATEST(1e-300, %s)) END)", scaled, scaled)
			case "log1p":
				modExpr = fmt.Sprintf("(CASE WHEN %s <= -1.0 THEN -1e308 ELSE LOG10(GREATEST(1e-300, 1.0 + %s)) END)", scaled, scaled)
			case "log2p":
				modExpr = fmt.Sprintf("(CASE WHEN %s <= -2.0 THEN -1e308 ELSE LOG10(GREATEST(1e-300, 2.0 + %s)) END)", scaled, scaled)
			case "ln":
				modExpr = fmt.Sprintf("(CASE WHEN %s <= 0.0 THEN -1e308 ELSE LN(GREATEST(1e-300, %s)) END)", scaled, scaled)
			case "ln1p":
				modExpr = fmt.Sprintf("(CASE WHEN %s <= -1.0 THEN -1e308 ELSE LN(GREATEST(1e-300, 1.0 + %s)) END)", scaled, scaled)
			case "ln2p":
				modExpr = fmt.Sprintf("(CASE WHEN %s <= -2.0 THEN -1e308 ELSE LN(GREATEST(1e-300, 2.0 + %s)) END)", scaled, scaled)
			case "square":
				modExpr = fmt.Sprintf("((%s) * (%s))", scaled, scaled)
			case "sqrt":
				modExpr = fmt.Sprintf("(CASE WHEN %s < 0.0 THEN -1e308 ELSE SQRT(GREATEST(0.0, %s)) END)", scaled, scaled)
			case "reciprocal":
				modExpr = fmt.Sprintf("(CASE WHEN %s <= 0.0 THEN -1e308 ELSE (1.0 / GREATEST(1e-300, %s)) END)", scaled, scaled)
			case "", "none":
				modExpr = scaled
			default:
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: Unknown modifier [%s] for field_value_factor", fvf.Modifier)
				}
				modExpr = scaled
			}
			weightedFVF := fmt.Sprintf("(CASE WHEN (%s) < 0.0 THEN -1e308 ELSE (%.4f * %s) END)", modExpr, weight, modExpr)
			if fvf.Missing == nil {
				valExpr = fmt.Sprintf("(CASE WHEN %s IS NULL THEN 0.0 ELSE %s END)", col, weightedFVF)
			} else {
				valExpr = weightedFVF
			}
			canProduceSentinel = true
		} else if fn.RandomScore != nil {
			seedRaw := fn.RandomScore.Seed
			fieldRaw := fn.RandomScore.Field
			fieldCol := "`_id`"
			if fieldRaw != "" && fieldRaw != "_id" && fieldRaw != "_seq_no" && fieldRaw != "_uid" {
				fieldCol = t.sqlColumnRef(fieldRaw, true, nctx)
			}
			var randExpr string
			if seedRaw != nil {
				seedStr := quoteStr(fmt.Sprintf("%v", seedRaw))
				randExpr = fmt.Sprintf("(ABS(CAST(CONV(SUBSTRING(MD5(CONCAT(%s, ':', COALESCE(CAST(%s AS STRING), ''))), 1, 8), 16, 10) AS DOUBLE)) / 4294967296.0)", seedStr, fieldCol)
			} else {
				randExpr = "RAND()"
			}
			if fn.Weight != nil {
				valExpr = fmt.Sprintf("(%.4f * %s)", weight, randExpr)
			} else {
				valExpr = randExpr
			}
		} else if fn.Gauss != nil || fn.Exp != nil || fn.Linear != nil {
			var decayType string
			var df *esast.DecayFunctionSpec
			switch {
			case fn.Gauss != nil:
				decayType = "gauss"
				df = fn.Gauss
			case fn.Exp != nil:
				decayType = "exp"
				df = fn.Exp
			case fn.Linear != nil:
				decayType = "linear"
				df = fn.Linear
			}
			decayExpr := t.compileDecayFunction(decayType, df, nctx)
			if fn.Weight != nil {
				valExpr = fmt.Sprintf("(%.4f * (%s))", weight, decayExpr)
			} else {
				valExpr = decayExpr
			}
		}
		rawValExprs = append(rawValExprs, valExpr)
		if fn.Filter != nil {
			cond := t.CompileQuery(fn.Filter, true, nctx)
			condExpr := cond.EffectiveSafeWhere()
			if containsSQLSubqueryR80(condExpr) {
				hasUnfilteredFunc = true
				filterCondExprs = append(filterCondExprs, "")
				funcExprs = append(funcExprs, valExpr)
				if canProduceSentinel {
					domainSentinelConds = append(domainSentinelConds, fmt.Sprintf("(%s <= -1e307)", valExpr))
				}
			} else {
				filterCondExprs = append(filterCondExprs, condExpr)
				activeFilterConds = append(activeFilterConds, fmt.Sprintf("(%s)", condExpr))
				elseVal := "0.0"
				if isMultiplyMode {
					elseVal = "1.0"
				} else if scoreMode == "max" {
					elseVal = "-1e300"
				} else if scoreMode == "min" {
					elseVal = "1e308"
				}
				fExpr := fmt.Sprintf("(CASE WHEN %s THEN %s ELSE %s END)", condExpr, valExpr, elseVal)
				funcExprs = append(funcExprs, fExpr)
				if canProduceSentinel {
					domainSentinelConds = append(domainSentinelConds, fmt.Sprintf("(%s <= -1e307)", fExpr))
				}
			}
		} else {
			hasUnfilteredFunc = true
			filterCondExprs = append(filterCondExprs, "")
			funcExprs = append(funcExprs, valExpr)
			if canProduceSentinel {
				domainSentinelConds = append(domainSentinelConds, fmt.Sprintf("(%s <= -1e307)", valExpr))
			}
		}
	}

	var combinedFuncs string
	switch scoreMode {
	case "sum":
		combinedFuncs = strings.Join(funcExprs, " + ")
	case "avg":
		var weightTerms []string
		totalStaticWeight := 0.0
		for i, fc := range filterCondExprs {
			wStr := strconv.FormatFloat(avgWeights[i], 'f', -1, 64)
			if fc == "" {
				weightTerms = append(weightTerms, wStr)
				totalStaticWeight += avgWeights[i]
			} else {
				weightTerms = append(weightTerms, fmt.Sprintf("(CASE WHEN %s THEN %s ELSE 0.0 END)", fc, wStr))
			}
		}
		if len(activeFilterConds) > 0 {
			weightSumExpr := strings.Join(weightTerms, " + ")
			numSumExpr := strings.Join(funcExprs, " + ")
			combinedFuncs = fmt.Sprintf("(CASE WHEN (%s) > 0 THEN (%s) / (%s) ELSE 0.0 END)", weightSumExpr, numSumExpr, weightSumExpr)
		} else if len(funcExprs) == 1 && avgWeights[0] == 1.0 {
			combinedFuncs = funcExprs[0]
		} else if totalStaticWeight > 0 {
			combinedFuncs = fmt.Sprintf("((%s) / %s)", strings.Join(funcExprs, " + "), strconv.FormatFloat(totalStaticWeight, 'f', -1, 64))
		} else {
			combinedFuncs = "0.0"
		}
	case "max":
		if len(funcExprs) == 1 && !hasUnfilteredFunc {
			combinedFuncs = rawValExprs[0]
		} else if len(funcExprs) == 1 {
			combinedFuncs = funcExprs[0]
		} else {
			combinedFuncs = fmt.Sprintf("GREATEST(%s)", strings.Join(funcExprs, ", "))
		}
	case "min":
		if len(funcExprs) == 1 && !hasUnfilteredFunc {
			combinedFuncs = rawValExprs[0]
		} else if len(funcExprs) == 1 {
			combinedFuncs = funcExprs[0]
		} else {
			combinedFuncs = fmt.Sprintf("LEAST(%s)", strings.Join(funcExprs, ", "))
		}
	case "first":
		if len(funcExprs) == 1 {
			combinedFuncs = funcExprs[0]
		} else {
			var caseParts []string
			elseFallback := "1.0"
			hasUnfiltered := false
			for i := range funcs {
				if filterCondExprs[i] == "" {
					elseFallback = rawValExprs[i]
					hasUnfiltered = true
					break
				}
				caseParts = append(caseParts, fmt.Sprintf("WHEN %s THEN %s", filterCondExprs[i], rawValExprs[i]))
			}
			if len(caseParts) == 0 {
				combinedFuncs = elseFallback
			} else {
				if !hasUnfiltered && strings.ToLower(fs.BoostMode) == "replace" {
					elseFallback = base.ScoreSQL
				}
				combinedFuncs = fmt.Sprintf("(CASE %s ELSE %s END)", strings.Join(caseParts, " "), elseFallback)
			}
		}
	default:
		combinedFuncs = strings.Join(funcExprs, " * ")
	}
	if fs.MaxBoost != nil {
		combinedFuncs = fmt.Sprintf("LEAST(%.4f, %s)", *fs.MaxBoost, combinedFuncs)
	}

	var finalScore string
	switch strings.ToLower(fs.BoostMode) {
	case "sum":
		finalScore = fmt.Sprintf("((%s) + (%s))", base.ScoreSQL, combinedFuncs)
	case "avg":
		finalScore = fmt.Sprintf("(((%s) + (%s)) / 2.0)", base.ScoreSQL, combinedFuncs)
	case "max":
		finalScore = fmt.Sprintf("GREATEST(%s, %s)", base.ScoreSQL, combinedFuncs)
	case "min":
		finalScore = fmt.Sprintf("LEAST(%s, %s)", base.ScoreSQL, combinedFuncs)
	case "replace":
		finalScore = combinedFuncs
	default:
		finalScore = fmt.Sprintf("((%s) * (%s))", base.ScoreSQL, combinedFuncs)
	}
	if !hasUnfilteredFunc && len(activeFilterConds) > 0 {
		finalScore = fmt.Sprintf("(CASE WHEN (%s) THEN %s ELSE %s END)", strings.Join(activeFilterConds, " OR "), finalScore, base.ScoreSQL)
	}
	if fs.Boost != nil && *fs.Boost != 1.0 {
		finalScore = fmt.Sprintf("(%.4f * %s)", *fs.Boost, finalScore)
	}
	if len(domainSentinelConds) > 0 {
		finalScore = fmt.Sprintf("(CASE WHEN (%s) THEN -1e308 ELSE %s END)", strings.Join(domainSentinelConds, " OR "), finalScore)
	}
	whereSQL := base.WhereSQL
	safeWhereSQL := base.EffectiveSafeWhere()
	if fs.MinScore != nil && !hasUncompilableScriptFn && !queryContainsScript(fs.Query) && !queryContainsNestedScoring(fs.Query) {
		minStr := strconv.FormatFloat(*fs.MinScore, 'g', -1, 64)
		minScoreCond := fmt.Sprintf("(%s >= %s)", finalScore, minStr)
		if len(domainSentinelConds) > 0 {
			minScoreCond = fmt.Sprintf("((%s >= %s) OR (%s <= -1e307))", finalScore, minStr, finalScore)
		}
		if whereSQL == "" || whereSQL == "TRUE" {
			whereSQL = minScoreCond
		} else {
			whereSQL = fmt.Sprintf("(%s AND %s)", whereSQL, minScoreCond)
		}
		if safeWhereSQL == "" || safeWhereSQL == "TRUE" {
			safeWhereSQL = minScoreCond
		} else {
			safeWhereSQL = fmt.Sprintf("(%s AND %s)", safeWhereSQL, minScoreCond)
		}
	}
	if safeWhereSQL != "" && safeWhereSQL != "TRUE" && !containsSQLSubqueryR80(safeWhereSQL) {
		finalScore = fmt.Sprintf("(CASE WHEN %s THEN %s ELSE 0.0 END)", safeWhereSQL, finalScore)
	}
	return CompiledQuery{
		WhereSQL:          whereSQL,
		SafeWhereSQL:      safeWhereSQL,
		ScoreSQL:          finalScore,
		UsesFulltextMatch: base.UsesFulltextMatch,
	}
}

func resolveDecayArrayFn(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "max":
		return "array_max"
	case "avg":
		return "array_avg"
	case "sum":
		return "array_sum"
	default:
		return "array_min"
	}
}

func (t *Transpiler) compileDecayFunction(decayType string, df *esast.DecayFunctionSpec, nctx *nestedCtx) string {
	if df == nil || df.Field == "" {
		return "1.0"
	}
	decay := 0.5
	if df.Decay != nil && *df.Decay > 0 && *df.Decay < 1.0 {
		decay = *df.Decay
	}
	resolvedField, b := t.resolveFieldInNestedCtx(df.Field, true, nctx)

	isGeo := b.ESType == "geo_point"
	if !isGeo && b.Kind == schema.StorageDynamicVariant {
		if _, _, err := esast.ParseGeoPoint(df.Origin); err == nil {
			if _, _, errScale := esast.ParseGeoDistanceMeters(df.Scale); errScale == nil {
				if _, isNum := parseDecayNumericValue(df.Origin); !isNum {
					isGeo = true
				}
			}
		}
	}

	var distExpr string
	var notNullCond string
	var scaleVal float64
	var offsetVal float64
	isArrayField := (b.Kind == schema.StoragePromotedArray || (b.Kind == schema.StorageNestedSubfield && (nctx == nil || nctx.elemVar == "" || nctx.nestedPath != b.NestedPath))) && b.EffectiveArrayColumn(true) != ""

	if isGeo {
		lat, lon, err := esast.ParseGeoPoint(df.Origin)
		if err != nil {
			return "1.0"
		}
		_, sMeters, err := esast.ParseGeoDistanceMeters(df.Scale)
		if err != nil || sMeters <= 0 {
			return "1.0"
		}
		scaleVal = sMeters
		if df.Offset != nil {
			if _, oMeters, err := esast.ParseGeoDistanceMeters(df.Offset); err == nil && oMeters >= 0 {
				offsetVal = oMeters
			}
		}
		tLonStr := strconv.FormatFloat(lon, 'f', -1, 64)
		tLatStr := strconv.FormatFloat(lat, 'f', -1, 64)
		if nctx != nil && nctx.elemVar != "" && ((b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) || strings.HasPrefix(resolvedField, nctx.nestedPath+".")) {
			elemExpr := t.sqlColumnRef(resolvedField, true, nctx)
			latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
			lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
			notNullCond = fmt.Sprintf("%s IS NOT NULL", elemExpr)
			distExpr = fmt.Sprintf("COALESCE(ST_Distance_Sphere(%s, %s, %s, %s), 0.0)", lonExpr, latExpr, tLonStr, tLatStr)
		} else if isArrayField {
			arrCol := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
			if isInLambdaCtxR67(nctx) {
				elemExpr := fmt.Sprintf("element_at(%s, 1)", arrCol)
				latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
				lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
				notNullCond = fmt.Sprintf("(%s IS NOT NULL AND array_size(%s) > 0)", arrCol, arrCol)
				distExpr = fmt.Sprintf("COALESCE(ST_Distance_Sphere(%s, %s, %s, %s), 0.0)", lonExpr, latExpr, tLonStr, tLatStr)
			} else {
				notNullCond = fmt.Sprintf("(%s IS NOT NULL AND array_size(%s) > 0)", arrCol, arrCol)
				arrFn := resolveDecayArrayFn(df.MultiValueMode)
				distExpr = fmt.Sprintf("COALESCE(%s(array_map(_x -> ST_Distance_Sphere(TRY_CAST(SPLIT_PART(_x, ',', 2) AS DOUBLE), TRY_CAST(SPLIT_PART(_x, ',', 1) AS DOUBLE), %s, %s), %s)), 0.0)", arrFn, tLonStr, tLatStr, arrCol)
			}
		} else {
			var latExpr, lonExpr string
			latExpr, lonExpr, notNullCond = t.extractGeoPointExprs(resolvedField, b)
			distExpr = fmt.Sprintf("COALESCE(ST_Distance_Sphere(%s, %s, %s, %s), 0.0)", lonExpr, latExpr, tLonStr, tLatStr)
		}
	} else if b.ESType == "date" || b.ESType == "date_nanos" || isDateDecayOriginAndScale(df.Origin, df.Scale) {
		originMs, ok := parseDecayDateOriginMillis(df.Origin, b.Format, time.Now().UTC())
		if !ok {
			return "1.0"
		}
		if b.ESType == "date_nanos" {
			if niv, okN := normalizeDateNanosValue(b.ESType, originMs).(int64); okN {
				originMs = niv
			}
		}
		scaleMs, ok := parseDecayDurationMillis(df.Scale)
		if !ok || scaleMs <= 0 {
			return "1.0"
		}
		scaleVal = scaleMs
		if df.Offset != nil {
			if offMs, ok := parseDecayDurationMillis(df.Offset); ok && offMs >= 0 {
				offsetVal = offMs
			}
		}
		if isArrayField {
			arrCol := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
			notNullCond = fmt.Sprintf("(%s IS NOT NULL AND array_size(%s) > 0)", arrCol, arrCol)
			elemExpr := fmt.Sprintf("TRY_CAST(element_at(%s, 1) AS DOUBLE)", arrCol)
			mapValExpr := "TRY_CAST(_x AS DOUBLE)"
			if b.ESType == "date_nanos" {
				elemExpr = fmt.Sprintf("(TRY_CAST(element_at(%s, 1) AS DOUBLE) / 1000000.0)", arrCol)
				mapValExpr = "(TRY_CAST(_x AS DOUBLE) / 1000000.0)"
			}
			if isInLambdaCtxR67(nctx) {
				distExpr = fmt.Sprintf("ABS(COALESCE(%s, %.4f) - %.4f)", elemExpr, float64(originMs), float64(originMs))
			} else {
				arrFn := resolveDecayArrayFn(df.MultiValueMode)
				distExpr = fmt.Sprintf("COALESCE(%s(array_map(_x -> ABS(%s - %.4f), %s)), 0.0)", arrFn, mapValExpr, float64(originMs), arrCol)
			}
		} else {
			col := t.sqlNumericColumnRef(df.Field, nctx)
			notNullCond = fmt.Sprintf("%s IS NOT NULL", col)
			distExpr = fmt.Sprintf("ABS(COALESCE(%s, %.4f) - %.4f)", col, float64(originMs), float64(originMs))
		}
	} else {
		originNum, ok := parseDecayNumericValue(df.Origin)
		if !ok {
			return "1.0"
		}
		scaleNum, ok := parseDecayNumericValue(df.Scale)
		if !ok || scaleNum <= 0 {
			return "1.0"
		}
		scaleVal = scaleNum
		if df.Offset != nil {
			if offNum, ok := parseDecayNumericValue(df.Offset); ok && offNum >= 0 {
				offsetVal = offNum
			}
		}
		if isArrayField {
			arrCol := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
			notNullCond = fmt.Sprintf("(%s IS NOT NULL AND array_size(%s) > 0)", arrCol, arrCol)
			if isInLambdaCtxR67(nctx) {
				elemExpr := fmt.Sprintf("TRY_CAST(element_at(%s, 1) AS DOUBLE)", arrCol)
				distExpr = fmt.Sprintf("ABS(COALESCE(%s, %.4f) - %.4f)", elemExpr, originNum, originNum)
			} else {
				arrFn := resolveDecayArrayFn(df.MultiValueMode)
				distExpr = fmt.Sprintf("COALESCE(%s(array_map(_x -> ABS(TRY_CAST(_x AS DOUBLE) - %.4f), %s)), 0.0)", arrFn, originNum, arrCol)
			}
		} else {
			col := t.sqlNumericColumnRef(df.Field, nctx)
			notNullCond = fmt.Sprintf("%s IS NOT NULL", col)
			distExpr = fmt.Sprintf("ABS(COALESCE(%s, %.4f) - %.4f)", col, originNum, originNum)
		}
	}

	effDist := fmt.Sprintf("GREATEST(0.0, (%s) - %.4f)", distExpr, offsetVal)
	var rawDecayExpr string
	switch decayType {
	case "gauss":
		coeff := math.Log(decay) / (scaleVal * scaleVal)
		rawDecayExpr = fmt.Sprintf("EXP(%s * POW(%s, 2))", strconv.FormatFloat(coeff, 'g', 10, 64), effDist)
	case "exp":
		coeff := math.Log(decay) / scaleVal
		rawDecayExpr = fmt.Sprintf("EXP(%s * (%s))", strconv.FormatFloat(coeff, 'g', 10, 64), effDist)
	case "linear":
		slope := (1.0 - decay) / scaleVal
		rawDecayExpr = fmt.Sprintf("GREATEST(0.0, 1.0 - (%s * (%s)))", strconv.FormatFloat(slope, 'g', 10, 64), effDist)
	default:
		return "1.0"
	}
	if notNullCond != "" {
		return fmt.Sprintf("(CASE WHEN %s THEN %s ELSE 0.0 END)", notNullCond, rawDecayExpr)
	}
	return rawDecayExpr
}

func parseDecayNumericValue(raw any) (float64, bool) {
	switch v := raw.(type) {
	case float64:
		return v, !math.IsNaN(v) && !math.IsInf(v, 0)
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	default:
		return 0, false
	}
}

func isDateDecayOriginAndScale(origin, scale any) bool {
	if _, isNum := parseDecayNumericValue(scale); isNum {
		return false
	}
	_, ok := parseDecayDurationMillis(scale)
	return ok
}

func parseDecayDateOriginMillis(raw any, format string, now time.Time) (int64, bool) {
	if f, ok := parseDecayNumericValue(raw); ok {
		return int64(f), true
	}
	if s, ok := raw.(string); ok {
		return schema.ParseESDateWithFormatToEpochMillis(s, format, now)
	}
	return 0, false
}

func parseDecayDurationMillis(raw any) (float64, bool) {
	if f, ok := parseDecayNumericValue(raw); ok {
		return f, true
	}
	s, ok := raw.(string)
	if !ok {
		return 0, false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	idx := len(s)
	for idx > 0 {
		ch := s[idx-1]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			idx--
		} else {
			break
		}
	}
	numStr := strings.TrimSpace(s[:idx])
	unitStr := strings.TrimSpace(s[idx:])
	val, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0, false
	}
	switch unitStr {
	case "", "ms", "MS":
		return val, true
	case "s", "S":
		return val * 1000.0, true
	case "m":
		return val * 60.0 * 1000.0, true
	case "h", "H":
		return val * 3600.0 * 1000.0, true
	case "d", "D":
		return val * 86400.0 * 1000.0, true
	case "w", "W":
		return val * 7.0 * 86400.0 * 1000.0, true
	case "M":
		return val * 30.0 * 86400.0 * 1000.0, true
	case "y", "Y":
		return val * 365.0 * 86400.0 * 1000.0, true
	default:
		return 0, false
	}
}

func (t *Transpiler) compileTermsSetTermPredicate(field string, val any, nctx *nestedCtx) string {
	basePred := t.compileTermPredicate(field, val, false, nctx)
	if basePred == "FALSE" {
		return "FALSE"
	}
	field, b := t.resolveFieldInNestedCtx(field, true, nctx)
	if nctx != nil || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield ||
		b.Kind == schema.StoragePromotedVector || len(b.SourceJSONPath) == 0 ||
		field == "_id" || field == "_doc" || field == "_routing" || field == "_version" || field == "_index" || field == "_all_text" || field == "*" {
		return basePred
	}
	effLower := b.EffectiveLowercase(true)
	strVal := fmt.Sprintf("%v", val)
	if effLower {
		strVal = strings.ToLower(strVal)
	}
	var pathBuilder strings.Builder
	for _, seg := range b.SourceJSONPath {
		_, _ = fmt.Fprintf(&pathBuilder, "[%s]", quoteStr(seg))
	}
	var arrExpr string
	if effLower {
		arrExpr = fmt.Sprintf("array_exists(_x -> lower(_x) = %s, TRY_CAST(`_doc`%s AS ARRAY<STRING>))", quoteStr(strVal), pathBuilder.String())
	} else {
		arrExpr = fmt.Sprintf("array_contains(TRY_CAST(`_doc`%s AS ARRAY<STRING>), %s)", pathBuilder.String(), quoteStr(strVal))
	}
	return fmt.Sprintf("(%s OR %s)", basePred, arrExpr)
}

func formatArrayElemLiteralR93(b schema.FieldBinding, val any) string {
	if effectiveDorisScalarType(b) == schema.DorisDouble {
		switch v := val.(type) {
		case json.Number:
			if fv, err := v.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return quoteStr(strconv.FormatFloat(fv, 'f', -1, 64))
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				return quoteStr(strconv.FormatFloat(v, 'f', -1, 64))
			}
		case int64:
			return quoteStr(strconv.FormatFloat(float64(v), 'f', -1, 64))
		case int:
			return quoteStr(strconv.FormatFloat(float64(v), 'f', -1, 64))
		}
	}
	return quoteStr(fmt.Sprintf("%v", val))
}

func (t *Transpiler) compileTermPredicate(field string, val any, caseInsensitive bool, nctx *nestedCtx) string {
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) > 0 {
			var disjuncts []string
			for _, bf := range exp {
				disjuncts = append(disjuncts, t.compileTermPredicate(bf.Field, val, caseInsensitive, nctx))
			}
			if len(disjuncts) == 1 {
				return disjuncts[0]
			}
			return "(" + strings.Join(disjuncts, " OR ") + ")"
		}
	}
	origField := field
	if IsSubpathUnderAggregateMetricDoubleR63(t.Schema, origField) {
		return "FALSE"
	}
	if origField == "_ignored" && nctx == nil {
		if val == nil {
			return "FALSE"
		}
		qVal := quoteStr(fmt.Sprintf("%v", val))
		if caseInsensitive {
			return fmt.Sprintf("array_exists(_x -> lower(_x) = lower(%s), `_ignored`)", qVal)
		}
		return fmt.Sprintf("array_contains(`_ignored`, %s)", qVal)
	}
	isSAYTSub := strings.HasSuffix(origField, "._2gram") || strings.HasSuffix(origField, "._3gram") || strings.HasSuffix(origField, "._4gram") || strings.HasSuffix(origField, "._index_prefix")
	preferKW := !t.Opts.StrictTextTermRouting || strings.HasSuffix(origField, ".keyword") || isSAYTSub
	field, b := t.resolveFieldInNestedCtx(field, preferKW, nctx)
	if !t.checkFieldSearchable(field, b) || t.isNonStandardQueryRestrictedField(origField, b, "term") || b.Kind == schema.StoragePromotedVector {
		return "FALSE"
	}
	if b.ESType == "murmur3" {
		hv, okH := CoerceMurmur3TermValueR63(val)
		if !okH {
			return "FALSE"
		}
		val = hv
	}
	if b.IsVirtualSAYTSubfield && strings.HasSuffix(origField, "._index_prefix") {
		return t.compileSAYTIndexPrefixTerm(origField, b, val, caseInsensitive, nctx)
	}
	if b.IsVirtualSAYTSubfield && (strings.HasSuffix(origField, "._2gram") || strings.HasSuffix(origField, "._3gram") || strings.HasSuffix(origField, "._4gram")) {
		if val == nil {
			return "FALSE"
		}
		rawTerm := fmt.Sprintf("%v", val)
		if strings.TrimSpace(rawTerm) == "" {
			return "FALSE"
		}
		effAn := t.effectiveQueryAnalyzerName(b, "")
		caseSens := !caseInsensitive && !b.EffectiveLowercase(false)
		if effCfg := t.effectiveAnalysisConfig(); effCfg != nil {
			anCaseSens, _ := analyzerCaseAndWhitespaceFlagsR63(effAn, effCfg, t.Opts.AnalysisOpts)
			if caseInsensitive {
				caseSens = false
			} else {
				caseSens = anCaseSens
			}
		} else if strings.EqualFold(effAn, "whitespace") || strings.EqualFold(effAn, "keyword") || strings.EqualFold(effAn, "noop") {
			caseSens = !caseInsensitive
		}
		if arrCol := b.EffectiveArrayColumn(false); arrCol != "" && nctx == nil {
			if caseSens {
				return fmt.Sprintf("array_contains(`%s`, %s)", arrCol, quoteStr(rawTerm))
			}
			return fmt.Sprintf("array_exists(_x -> lower(_x) = lower(%s), `%s`)", quoteStr(rawTerm), arrCol)
		}
		return t.compileMatchPhraseField(field, rawTerm, 0, 1.0, false, false, nctx).WhereSQL
	}
	if b.ESType == "sparse_vector" {
		if svCP, handled := t.compileSparseVectorTermQueryR63(origField, val, 1.0, false, nctx); handled {
			return svCP.WhereSQL
		}
	}
	if b.ESType == "search_as_you_type" && strings.HasSuffix(origField, "._index_prefix") {
		return t.compilePrefixPredicate(field, fmt.Sprintf("%v", val), true, nctx)
	}
	if b.ESType == "search_as_you_type" && !b.IsVirtualSAYTSubfield && !strings.HasSuffix(origField, "._index_prefix") {
		if val == nil {
			return "FALSE"
		}
		rawTerm := fmt.Sprintf("%v", val)
		if strings.TrimSpace(rawTerm) == "" {
			return "FALSE"
		}
		if !strings.EqualFold(b.Analyzer, "keyword") && !strings.EqualFold(b.Analyzer, "noop") && strings.ContainsAny(rawTerm, " \t\r\n") {
			return "FALSE"
		}
		return t.compileMatchField(field, rawTerm, "and", 1.0, false, nctx).WhereSQL
	}
	if strVal, isStr := val.(string); isStr && t.fieldNormalizerName(field, b) != "" && t.effectiveAnalysisConfig() != nil {
		val = t.normalizeKeywordOrAnalyzerTerm(strVal, b, caseInsensitive)
	}
	if _, rtType, isRT := t.resolveScriptlessRuntimeField(origField); isRT && nctx == nil && rtType == "keyword" && val != nil {
		arrExpr := sqlRuntimeSourceArrayExpr(origField)
		qVal := quoteStr(fmt.Sprintf("%v", val))
		if caseInsensitive {
			return fmt.Sprintf("array_exists(_x -> lower(_x) = lower(%s), %s)", qVal, arrExpr)
		}
		return fmt.Sprintf("array_contains(%s, %s)", arrExpr, qVal)
	}
	if b.ESType == "long_range" && nctx == nil {
		return t.compileLongRangeOnRangeFieldR65(field, b, esast.RangeCond{
			GTE:      val,
			LTE:      val,
			Relation: "INTERSECTS",
		})
	}
	if schema.IsRangeFieldType(b.ESType) {
		qf, ok := coerceRangeFieldQueryScalar(val, b, b.Format, 0, false, false)
		if !ok {
			return "FALSE"
		}
		qLit := strconv.FormatFloat(qf, 'f', -1, 64)
		return t.compileRangePredOnRangeField(field, b, nctx, func(lowerSQL, upperSQL string) []string {
			return []string{
				fmt.Sprintf("%s <= %s", lowerSQL, qLit),
				fmt.Sprintf("%s >= %s", upperSQL, qLit),
			}
		})
	}
	if b.ESType == "ip" {
		if strVal, ok := val.(string); ok {
			if startHex, endHex, isCIDR := parseCanonicalIPCIDRHexBounds(strVal); isCIDR {
				sLit, eLit := quoteStr(startHex), quoteStr(endHex)
				if b.Kind == schema.StorageNestedSubfield && nctx != nil && nctx.nestedPath == b.NestedPath && b.IsMultiValued && !nctx.inLambda {
					rawCol := t.sqlColumnRef(field, true, nctx)
					relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
					hexElem := sqlCanonicalIPHexExpr("_x")
					return fmt.Sprintf("array_exists(_x -> %s >= %s AND %s <= %s, %s)", hexElem, sLit, hexElem, eLit, sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, rawCol))
				}
				if b.Kind == schema.StoragePromotedArray || (b.Kind == schema.StorageNestedSubfield && (nctx == nil || nctx.nestedPath != b.NestedPath)) {
					colName := b.EffectiveArrayColumn(true)
					if isInLambdaCtxR67(nctx) {
						hexElem := sqlCanonicalIPHexExpr(fmt.Sprintf("element_at(`%s`, 1)", colName))
						return fmt.Sprintf("(%s >= %s AND %s <= %s)", hexElem, sLit, hexElem, eLit)
					}
					hexElem := sqlCanonicalIPHexExpr("_x")
					return fmt.Sprintf("array_exists(_x -> %s >= %s AND %s <= %s, `%s`)", hexElem, sLit, hexElem, eLit, colName)
				}
				rawCol := t.sqlColumnRef(field, true, nctx)
				hexCol := sqlCanonicalIPHexExpr(rawCol)
				return fmt.Sprintf("(%s >= %s AND %s <= %s)", hexCol, sLit, hexCol, eLit)
			}
		}
		ip := net.ParseIP(strings.TrimSpace(fmt.Sprintf("%v", val)))
		if ip == nil {
			return "FALSE"
		}
		val = ip.String()
	}
	if b.ESType == "version" {
		strVal, ok := val.(string)
		if !ok || !schema.ValidateSemver(strVal) {
			return "FALSE"
		}
		cleanVer := strings.SplitN(strings.TrimSpace(strVal), "+", 2)[0]
		if b.IgnoreAbove > 0 && len([]rune(strings.TrimSpace(strVal))) > b.IgnoreAbove {
			return "FALSE"
		}
		qVer := quoteStr(cleanVer)
		switch b.Kind {
		case schema.StoragePromotedVector:
			return "FALSE"
		case schema.StoragePromotedArray:
			arrCol := b.EffectiveArrayColumn(true)
			if isInLambdaCtxR67(nctx) {
				return fmt.Sprintf("%s = %s", sqlStripSemverBuildExpr(fmt.Sprintf("element_at(`%s`, 1)", arrCol)), qVer)
			}
			return fmt.Sprintf("array_exists(_x -> %s = %s, `%s`)", sqlStripSemverBuildExpr("_x"), qVer, arrCol)
		case schema.StorageNestedSubfield:
			if nctx != nil && nctx.nestedPath == b.NestedPath {
				rawCol := t.sqlColumnRef(field, true, nctx)
				if b.IsMultiValued && !nctx.inLambda {
					relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
					return fmt.Sprintf("array_exists(_x -> %s = %s, %s)", sqlStripSemverBuildExpr("_x"), qVer, sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, rawCol))
				}
				return fmt.Sprintf("%s = %s", sqlStripSemverBuildExpr(rawCol), qVer)
			}
			if b.PrefilterArrayCol != "" {
				arrCol := b.EffectiveArrayColumn(true)
				if isInLambdaCtxR67(nctx) {
					return fmt.Sprintf("%s = %s", sqlStripSemverBuildExpr(fmt.Sprintf("element_at(`%s`, 1)", arrCol)), qVer)
				}
				return fmt.Sprintf("array_exists(_x -> %s = %s, `%s`)", sqlStripSemverBuildExpr("_x"), qVer, arrCol)
			}
		}
		rawCol := t.sqlColumnRef(field, true, nctx)
		return fmt.Sprintf("%s = %s", sqlStripSemverBuildExpr(rawCol), qVer)
	}
	if b.ESType == "text" && b.KeywordCompanion == "" && !strings.HasSuffix(field, ".keyword") {
		if _, isBool := val.(bool); isBool {
			return t.compileMatchField(field, fmt.Sprintf("%v", val), "or", 1.0, false, nctx).WhereSQL
		}
	}
	if textPred, _, _, handled := t.compileAnalyzedTextTermPredicateR63(origField, field, b, val, caseInsensitive, nctx); handled {
		return textPred
	}
	effLower := b.EffectiveLowercase(true)
	effDT := effectiveDorisScalarType(b)
	if _, isBool := val.(bool); isBool && b.ESType != "" && effDT != schema.DorisBoolean && effDT != schema.DorisString && effDT != schema.DorisVarchar {
		return "FALSE"
	}
	if b.ESType == "date_nanos" {
		ns, ok := parseDateNanosQueryScalar(val, b.Format, 0, time.Now().UTC(), false)
		if !ok {
			return "FALSE"
		}
		val = ns
	} else if effDT == schema.DorisBoolean {
		if bv, ok := normalizeBooleanQueryValue(val); ok {
			val = bv
		} else if b.ESType != "" {
			return "FALSE"
		}
	} else if b.ESType == "date" && b.Format != "" && !strings.Contains(strings.ToLower(b.Format), "epoch_millis") && val != nil {
		if strVal, isStr := val.(string); isStr {
			if ms, ok := schema.ParseESDateWithFormatAndLocaleToEpochMillis(strVal, b.Format, b.Locale, time.Now().UTC()); ok {
				val = ms
			} else if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
				val = iv
			} else {
				return "FALSE"
			}
		} else {
			numStr := ""
			switch nv := val.(type) {
			case int:
				numStr = strconv.Itoa(nv)
			case int64:
				numStr = strconv.FormatInt(nv, 10)
			case float64:
				if !math.IsNaN(nv) && !math.IsInf(nv, 0) && nv == math.Trunc(nv) {
					numStr = strconv.FormatInt(int64(nv), 10)
				}
			case json.Number:
				numStr = nv.String()
			}
			if numStr != "" {
				if ms, ok := schema.ParseESDateWithFormatAndLocaleToEpochMillis(numStr, b.Format, b.Locale, time.Now().UTC()); ok {
					val = ms
				}
			}
		}
	} else if strVal, ok := val.(string); ok {
		if effLower && effDT != schema.DorisBigInt && effDT != schema.DorisLargeInt && effDT != schema.DorisInt && effDT != schema.DorisDouble && b.ESType != "date" && b.ESType != "date_nanos" {
			val = strings.ToLower(strVal)
		} else if b.ESType == "date" || (b.ESType == "" && effDT == schema.DorisBigInt) {
			if ms, ok := schema.ParseESDateWithFormatAndLocaleToEpochMillis(strVal, b.Format, b.Locale, time.Now().UTC()); ok {
				val = ms
			} else if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
				val = iv
			} else if b.ESType == "date" {
				return "FALSE"
			}
		} else if effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt {
			trimmed := strings.TrimSpace(strVal)
			if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
				if b.ESType == "unsigned_long" {
					if iv < 0 {
						return "FALSE"
					}
					val = uint64(iv)
				} else {
					val = iv
				}
			} else if b.ESType == "unsigned_long" {
				if u, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
					val = u
				} else if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv < 18446744073709551616.0 && fv == math.Trunc(fv) {
					val = uint64(fv)
				} else {
					return "FALSE"
				}
			} else if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= float64(math.MinInt64) && fv < 9223372036854775808.0 {
				val = int64(fv)
			} else if b.ESType != "" {
				return "FALSE"
			}
		} else if effDT == schema.DorisDouble {
			if fv, err := strconv.ParseFloat(strings.TrimSpace(strVal), 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				val = fv
			} else if b.ESType != "" {
				return "FALSE"
			}
		}
	} else if val != nil && ((b.Kind == schema.StoragePromotedScalar || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) && (effDT == schema.DorisVarchar || effDT == schema.DorisString) || b.ESType == "flattened") {
		sv := fmt.Sprintf("%v", val)
		if effLower {
			sv = strings.ToLower(sv)
		}
		val = sv
	} else if b.ESType == "unsigned_long" {
		switch nv := val.(type) {
		case int:
			if nv < 0 {
				return "FALSE"
			}
			val = uint64(nv)
		case int64:
			if nv < 0 {
				return "FALSE"
			}
			val = uint64(nv)
		case uint64:
			val = nv
		case float64:
			if math.IsNaN(nv) || math.IsInf(nv, 0) || nv < 0 || nv != math.Trunc(nv) || nv >= 18446744073709551616.0 {
				return "FALSE"
			}
			val = uint64(nv)
		case json.Number:
			if u, err := strconv.ParseUint(nv.String(), 10, 64); err == nil {
				val = u
			} else if iv, err := nv.Int64(); err == nil {
				if iv < 0 {
					return "FALSE"
				}
				val = uint64(iv)
			} else if fv, err := nv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv == math.Trunc(fv) && fv < 18446744073709551616.0 {
				val = uint64(fv)
			} else {
				return "FALSE"
			}
		}
	} else if nv, ok := val.(json.Number); ok && (effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt) {
		if iv, err := nv.Int64(); err == nil {
			val = iv
		} else if b.ESType != "" {
			return "FALSE"
		}
	}
	val = normalizeScaledFloatValue(b, val)
	if b.IgnoreAbove > 0 && val != nil {
		if len([]rune(fmt.Sprintf("%v", val))) > b.IgnoreAbove {
			return "FALSE"
		}
	}
	lit := quoteValue(val)

	switch b.Kind {
	case schema.StoragePromotedVector:
		return "FALSE"
	case schema.StoragePromotedArray:
		if !t.isBoundToNestedCtx(field, b, nctx) {
			colName := b.EffectiveArrayColumn(true)
			if b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray {
				return fmt.Sprintf("array_contains(`%s`, TRY_CAST(%s AS LARGEINT))", colName, quoteValue(val))
			}
			if caseInsensitive && !effLower {
				if isInLambdaCtxR67(nctx) {
					return flatArrayExactCISQLR67(fmt.Sprintf("`%s`", colName), fmt.Sprintf("%v", val))
				}
				return fmt.Sprintf("array_exists(_x -> lower(_x) = lower(%s), `%s`)", quoteStr(fmt.Sprintf("%v", val)), colName)
			}
			return fmt.Sprintf("array_contains(`%s`, %s)", colName, formatArrayElemLiteralR93(b, val))
		}
	case schema.StorageNestedSubfield:
		if nctx != nil && nctx.nestedPath == b.NestedPath {
			relPath := t.nestedRelativeJSONPath(field, true, b.NestedPath)
			extracted := fmt.Sprintf("json_extract_string(%s, %s)", nctx.elemVar, quoteStr(relPath))
			valStr := fmt.Sprintf("%v", val)
			rawLit := quoteStr(valStr)
			if !caseInsensitive && !effLower {
				switch effDT {
				case schema.DorisDouble:
					arrExpr := sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, extracted)
					return fmt.Sprintf("array_contains(TRY_CAST(%s AS ARRAY<DOUBLE>), %s)", arrExpr, lit)
				case schema.DorisBigInt, schema.DorisInt:
					arrExpr := sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, extracted)
					return fmt.Sprintf("array_contains(TRY_CAST(%s AS ARRAY<BIGINT>), %s)", arrExpr, lit)
				case schema.DorisLargeInt:
					arrExpr := sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, extracted)
					return fmt.Sprintf("array_contains(TRY_CAST(%s AS ARRAY<LARGEINT>), %s)", arrExpr, lit)
				}
			}
			_, isStr := val.(string)
			if isStr || b.DorisType == schema.DorisString {
				if caseInsensitive || effLower {
					arrExpr := sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, fmt.Sprintf("lower(%s)", extracted))
					return fmt.Sprintf("array_contains(%s, %s)", arrExpr, quoteStr(strings.ToLower(valStr)))
				}
				return fmt.Sprintf("array_contains(%s, %s)", sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, extracted), rawLit)
			}
			return fmt.Sprintf("array_contains(%s, %s)", sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, extracted), rawLit)
		}
		if b.PrefilterArrayCol != "" {
			arrCol := b.EffectiveArrayColumn(true)
			if caseInsensitive && !effLower {
				if isInLambdaCtxR67(nctx) {
					return flatArrayExactCISQLR67(fmt.Sprintf("`%s`", arrCol), fmt.Sprintf("%v", val))
				}
				return fmt.Sprintf("array_exists(_x -> lower(_x) = lower(%s), `%s`)", quoteStr(fmt.Sprintf("%v", val)), arrCol)
			}
			return fmt.Sprintf("array_contains(`%s`, %s)", arrCol, formatArrayElemLiteralR93(b, val))
		}
	}

	if nctx == nil && t.isAutoPartitionDateField(b) {
		if dtStr, ms, ok := formatAutoPartitionDateLiteral(b, val); ok {
			colIdent := "`" + schema.EscapeDorisBacktickIdent(b.ColumnName) + "`"
			if ms == 0 && t.Schema != nil && !t.Schema.SourceDisabled() {
				return fmt.Sprintf("(%s = %s AND %s)", colIdent, quoteStr(dtStr), t.sourceJSONExistsSQLR70(field, b))
			}
			return fmt.Sprintf("%s = %s", colIdent, quoteStr(dtStr))
		}
		return "FALSE"
	}

	col := t.sqlTypedColumnRef(field, val, true, nctx)
	if b.ESType == "flattened" {
		valStr := fmt.Sprintf("%v", val)
		if isRoot, isSubKey := t.flattenedFieldMode(field, b); isRoot {
			jsonLeafPat := quoteStr("%" + escapeLikeLiteral(`"`+valStr+`"`) + "%")
			if caseInsensitive {
				return fmt.Sprintf("(lower(%s) = lower(%s) OR lower(%s) LIKE lower(%s))", col, lit, col, jsonLeafPat)
			}
			return fmt.Sprintf("(%s = %s OR %s LIKE %s)", col, lit, col, jsonLeafPat)
		} else if isSubKey {
			rawVar := t.flattenedRawVariantRef(field, b, nctx)
			strLit := quoteStr(valStr)
			if caseInsensitive {
				if isInLambdaCtxR67(nctx) {
					jsonLeafPat := quoteStr("%" + escapeLikeLiteral(`"`+valStr+`"`) + "%")
					return fmt.Sprintf("(lower(%s) = lower(%s) OR lower(CAST(%s AS STRING)) LIKE lower(%s))", col, lit, rawVar, jsonLeafPat)
				}
				return fmt.Sprintf("(lower(%s) = lower(%s) OR array_exists(_x -> lower(_x) = lower(%s), TRY_CAST(%s AS ARRAY<STRING>)))", col, lit, strLit, rawVar)
			}
			return fmt.Sprintf("(%s = %s OR array_contains(TRY_CAST(%s AS ARRAY<STRING>), %s))", col, lit, rawVar, strLit)
		}
	}
	if caseInsensitive {
		return fmt.Sprintf("lower(%s) = lower(%s)", col, lit)
	}
	return fmt.Sprintf("%s = %s", col, lit)
}

func (t *Transpiler) flattenedFieldMode(field string, b schema.FieldBinding) (isRootFlattened bool, isSubKeyFlattened bool) {
	if b.ESType != "flattened" {
		return false, false
	}
	clean := strings.TrimSuffix(field, ".keyword")
	if t.Schema != nil {
		if fb, ok := t.Schema.Fields[clean]; ok && fb.ESType == "flattened" {
			return true, false
		}
	}
	return false, true
}

func (t *Transpiler) flattenedRawVariantRef(field string, b schema.FieldBinding, nctx *nestedCtx) string {
	effField := field
	if b.AliasTarget != "" {
		effField = b.AliasTarget
	}
	if nctx != nil && nctx.elemVar != "" && (b.NestedPath == nctx.nestedPath || strings.HasPrefix(effField, nctx.nestedPath+".")) {
		relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
		return fmt.Sprintf("json_extract_string(%s, %s)", nctx.elemVar, quoteStr(relPath))
	}
	segs := b.SourceJSONPath
	if len(segs) == 0 {
		segs = strings.Split(strings.TrimSuffix(effField, ".keyword"), ".")
	}
	var pathBuilder strings.Builder
	for _, seg := range segs {
		_, _ = fmt.Fprintf(&pathBuilder, "[%s]", quoteStr(seg))
	}
	return fmt.Sprintf("`_doc`%s", pathBuilder.String())
}

func (t *Transpiler) compileTermsPredicateWithCI(field string, vals []any, caseInsensitive bool, nctx *nestedCtx) string {
	maxTerms := 65536
	if t.Schema != nil && t.Schema.MaxTermsCount > 0 {
		maxTerms = t.Schema.MaxTermsCount
	}
	if len(vals) > maxTerms {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("illegal_argument_exception: The number of terms [%d] used in the TermsQuery request has exceeded the allowed maximum of [%d]. This maximum can be set by changing the [index.max_terms_count] index level setting", len(vals), maxTerms)
		}
		return "FALSE"
	}
	for _, elem := range vals {
		if elem == nil {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: Terms cannot contain null")
			}
			return "FALSE"
		}
	}
	if len(vals) == 0 {
		return "FALSE"
	}
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) > 0 {
			var disjuncts []string
			for _, bf := range exp {
				disjuncts = append(disjuncts, t.compileTermsPredicateWithCI(bf.Field, vals, caseInsensitive, nctx))
			}
			if len(disjuncts) == 1 {
				return disjuncts[0]
			}
			return "(" + strings.Join(disjuncts, " OR ") + ")"
		}
	}
	origField := field
	if IsSubpathUnderAggregateMetricDoubleR63(t.Schema, origField) {
		return "FALSE"
	}
	if origField == "_ignored" && nctx == nil {
		qVals := make([]string, 0, len(vals))
		for _, v := range vals {
			s := fmt.Sprintf("%v", v)
			if caseInsensitive {
				s = strings.ToLower(s)
			}
			qVals = append(qVals, quoteStr(s))
		}
		if caseInsensitive {
			return formatChunkedArrayExistsLowerInR75("`_ignored`", qVals)
		}
		return formatChunkedArraysOverlapR75("`_ignored`", qVals)
	}
	if nctx == nil {
		if _, rtType, isRT := t.resolveScriptlessRuntimeField(origField); isRT && rtType == "keyword" {
			qVals := make([]string, 0, len(vals))
			for _, v := range vals {
				s := fmt.Sprintf("%v", v)
				if caseInsensitive {
					s = strings.ToLower(s)
				}
				qVals = append(qVals, quoteStr(s))
			}
			arrExpr := sqlRuntimeSourceArrayExpr(origField)
			if caseInsensitive {
				return formatChunkedArrayExistsLowerInR75(arrExpr, qVals)
			}
			return formatChunkedArraysOverlapR75(arrExpr, qVals)
		}
	}
	isSAYTSub := strings.HasSuffix(origField, "._2gram") || strings.HasSuffix(origField, "._3gram") || strings.HasSuffix(origField, "._4gram") || strings.HasSuffix(origField, "._index_prefix")
	field, b := t.resolveFieldInNestedCtx(field, true, nctx)
	if !t.checkFieldSearchable(field, b) || t.isNonStandardQueryRestrictedField(origField, b, "terms") || b.Kind == schema.StoragePromotedVector {
		return "FALSE"
	}
	if (b.IsVirtualSAYTSubfield || b.ESType == "search_as_you_type") && strings.HasSuffix(origField, "._index_prefix") {
		var disjuncts []string
		for _, v := range vals {
			disjuncts = append(disjuncts, t.compileSAYTIndexPrefixTerm(origField, b, v, caseInsensitive, nctx))
		}
		if len(disjuncts) == 0 {
			return "FALSE"
		}
		if len(disjuncts) == 1 {
			return disjuncts[0]
		}
		return "(" + strings.Join(disjuncts, " OR ") + ")"
	}
	if (isSAYTSub && b.IsVirtualSAYTSubfield && !strings.HasSuffix(origField, "._index_prefix")) || schema.IsRangeFieldType(b.ESType) || b.ESType == "flattened" || b.ESType == "murmur3" || b.ESType == "aggregate_metric_double" || ((b.ESType == "text" || b.ESType == "match_only_text") && b.KeywordCompanion == "" && !strings.HasSuffix(origField, ".keyword") && !strings.EqualFold(b.Analyzer, "keyword") && !strings.EqualFold(b.Analyzer, "noop")) {
		var disjuncts []string
		for _, v := range vals {
			disjuncts = append(disjuncts, t.compileTermPredicate(origField, v, caseInsensitive, nctx))
		}
		if len(disjuncts) == 1 {
			return disjuncts[0]
		}
		return "(" + strings.Join(disjuncts, " OR ") + ")"
	}
	if b.ESType == "version" {
		var quotedVers []string
		for _, v := range vals {
			strVal, ok := v.(string)
			if !ok || !schema.ValidateSemver(strVal) {
				continue
			}
			if b.IgnoreAbove > 0 && len([]rune(strings.TrimSpace(strVal))) > b.IgnoreAbove {
				continue
			}
			cleanVer := strings.SplitN(strings.TrimSpace(strVal), "+", 2)[0]
			quotedVers = append(quotedVers, quoteStr(cleanVer))
		}
		if len(quotedVers) == 0 {
			return "FALSE"
		}
		inList := strings.Join(quotedVers, ", ")
		switch b.Kind {
		case schema.StoragePromotedVector:
			return "FALSE"
		case schema.StoragePromotedArray:
			arrCol := b.EffectiveArrayColumn(true)
			if isInLambdaCtxR67(nctx) {
				return fmt.Sprintf("%s IN (%s)", sqlStripSemverBuildExpr(fmt.Sprintf("element_at(`%s`, 1)", arrCol)), inList)
			}
			return fmt.Sprintf("array_exists(_x -> %s IN (%s), `%s`)", sqlStripSemverBuildExpr("_x"), inList, arrCol)
		case schema.StorageNestedSubfield:
			if nctx != nil && nctx.nestedPath == b.NestedPath {
				rawCol := t.sqlColumnRef(field, true, nctx)
				if !nctx.inLambda {
					relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
					return fmt.Sprintf("array_exists(_x -> %s IN (%s), %s)", sqlStripSemverBuildExpr("_x"), inList, sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, rawCol))
				}
				return fmt.Sprintf("%s IN (%s)", sqlStripSemverBuildExpr(rawCol), inList)
			}
			if b.PrefilterArrayCol != "" {
				arrCol := b.EffectiveArrayColumn(true)
				if isInLambdaCtxR67(nctx) {
					return fmt.Sprintf("%s IN (%s)", sqlStripSemverBuildExpr(fmt.Sprintf("element_at(`%s`, 1)", arrCol)), inList)
				}
				return fmt.Sprintf("array_exists(_x -> %s IN (%s), `%s`)", sqlStripSemverBuildExpr("_x"), inList, arrCol)
			}
		}
		rawCol := t.sqlColumnRef(field, true, nctx)
		return fmt.Sprintf("%s IN (%s)", sqlStripSemverBuildExpr(rawCol), inList)
	}
	if b.ESType == "ip" {
		var canonIPs []any
		var cidrVals []string
		for _, v := range vals {
			rawStr := strings.TrimSpace(fmt.Sprintf("%v", v))
			if v == nil || rawStr == "" {
				continue
			}
			if _, _, isCIDR := parseCanonicalIPCIDRHexBounds(rawStr); isCIDR {
				cidrVals = append(cidrVals, rawStr)
				continue
			}
			if ip := net.ParseIP(rawStr); ip != nil {
				canonIPs = append(canonIPs, ip.String())
			}
		}
		if len(canonIPs) == 0 && len(cidrVals) == 0 {
			return "FALSE"
		}
		if len(cidrVals) > 0 {
			var disjuncts []string
			if len(canonIPs) > 0 {
				if ipPred := t.compileTermsPredicateWithCI(field, canonIPs, false, nctx); ipPred != "" && ipPred != "FALSE" {
					disjuncts = append(disjuncts, ipPred)
				}
			}
			for _, cidr := range cidrVals {
				if cPred := t.compileTermPredicate(field, cidr, false, nctx); cPred != "" && cPred != "FALSE" {
					disjuncts = append(disjuncts, cPred)
				}
			}
			if len(disjuncts) == 0 {
				return "FALSE"
			}
			if len(disjuncts) == 1 {
				return disjuncts[0]
			}
			return "(" + strings.Join(disjuncts, " OR ") + ")"
		}
		vals = canonIPs
	}
	effLower := b.EffectiveLowercase(true) || caseInsensitive
	isNestedBound := nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath
	isArrayCol := !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield)
	now := time.Now().UTC()
	effDT := effectiveDorisScalarType(b)
	quoted := make([]string, 0, len(vals))
	normalizedVals := make([]any, 0, len(vals))
	for _, v := range vals {
		if b.IgnoreAbove > 0 && v != nil && len([]rune(fmt.Sprintf("%v", v))) > b.IgnoreAbove {
			continue
		}
		if b.ESType == "date_nanos" {
			ns, ok := parseDateNanosQueryScalar(v, b.Format, 0, now, false)
			if !ok {
				continue
			}
			v = ns
		} else if effDT == schema.DorisBoolean {
			if bv, ok := normalizeBooleanQueryValue(v); ok {
				v = bv
			} else if b.ESType != "" {
				continue
			}
		} else if strVal, ok := v.(string); ok {
			if (effLower || (t.fieldNormalizerName(field, b) != "" && t.effectiveAnalysisConfig() != nil)) && effDT != schema.DorisBigInt && effDT != schema.DorisLargeInt && effDT != schema.DorisInt && effDT != schema.DorisDouble && b.ESType != "date" && b.ESType != "date_nanos" {
				v = t.normalizeKeywordOrAnalyzerTerm(strVal, b, effLower)
			} else if b.ESType == "date" || (b.ESType == "" && effDT == schema.DorisBigInt) {
				if ms, ok := schema.ParseESDateWithFormatToEpochMillis(strVal, b.Format, now); ok {
					v = ms
				} else if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
					v = iv
				} else if b.ESType == "date" {
					continue
				}
			} else if effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt {
				trimmed := strings.TrimSpace(strVal)
				if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
					if b.ESType == "unsigned_long" {
						if iv < 0 {
							continue
						}
						v = uint64(iv)
					} else {
						v = iv
					}
				} else if b.ESType == "unsigned_long" {
					if u, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
						v = u
					} else if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv < 18446744073709551616.0 && fv == math.Trunc(fv) {
						v = uint64(fv)
					} else {
						continue
					}
				} else if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= float64(math.MinInt64) && fv < 9223372036854775808.0 {
					v = int64(fv)
				} else if b.ESType != "" {
					continue
				}
			} else if effDT == schema.DorisDouble {
				if fv, err := strconv.ParseFloat(strings.TrimSpace(strVal), 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
					v = fv
				} else if b.ESType != "" {
					continue
				}
			}
		} else if v != nil && (b.Kind == schema.StoragePromotedScalar || b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) && (effDT == schema.DorisVarchar || effDT == schema.DorisString) {
			sv := fmt.Sprintf("%v", v)
			if effLower {
				sv = strings.ToLower(sv)
			}
			v = sv
		} else if b.ESType == "unsigned_long" {
			switch nv := v.(type) {
			case int:
				if nv < 0 {
					continue
				}
				v = uint64(nv)
			case int64:
				if nv < 0 {
					continue
				}
				v = uint64(nv)
			case uint64:
				v = nv
			case float64:
				if math.IsNaN(nv) || math.IsInf(nv, 0) || nv < 0 || nv != math.Trunc(nv) || nv >= 18446744073709551616.0 {
					continue
				}
				v = uint64(nv)
			case json.Number:
				if u, err := strconv.ParseUint(nv.String(), 10, 64); err == nil {
					v = u
				} else if iv, err := nv.Int64(); err == nil {
					if iv < 0 {
						continue
					}
					v = uint64(iv)
				} else if fv, err := nv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv == math.Trunc(fv) && fv < 18446744073709551616.0 {
					v = uint64(fv)
				} else {
					continue
				}
			}
		} else if nv, ok := v.(json.Number); ok && (effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt) {
			if iv, err := nv.Int64(); err == nil {
				v = iv
			} else if b.ESType != "" {
				continue
			}
		}
		v = normalizeScaledFloatValue(b, v)
		normalizedVals = append(normalizedVals, v)
		if isArrayCol {
			if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
				quoted = append(quoted, fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", quoteValue(v)))
			} else {
				quoted = append(quoted, formatArrayElemLiteralR93(b, v))
			}
		} else {
			quoted = append(quoted, quoteValue(v))
		}
	}
	if len(quoted) == 0 {
		return "FALSE"
	}
	if nctx == nil && t.isAutoPartitionDateField(b) {
		dtLits := make([]string, 0, len(normalizedVals))
		hasEpochZero := false
		for _, nv := range normalizedVals {
			if dtStr, ms, ok := formatAutoPartitionDateLiteral(b, nv); ok {
				dtLits = append(dtLits, quoteStr(dtStr))
				if ms == 0 {
					hasEpochZero = true
				}
			}
		}
		if len(dtLits) == 0 {
			return "FALSE"
		}
		colIdent := "`" + schema.EscapeDorisBacktickIdent(b.ColumnName) + "`"
		pred := formatChunkedInListR75(colIdent, dtLits, false)
		if hasEpochZero && t.Schema != nil && !t.Schema.SourceDisabled() {
			return fmt.Sprintf("(%s AND %s)", pred, t.autoPartitionDatePresenceSQL(field, b))
		}
		return pred
	}
	if isNestedBound {
		relPath := t.nestedRelativeJSONPath(field, true, b.NestedPath)
		extracted := fmt.Sprintf("json_extract_string(%s, %s)", nctx.elemVar, quoteStr(relPath))
		var arrExpr string
		quotedNested := quoted
		if !effLower && (effDT == schema.DorisDouble || effDT == schema.DorisBigInt || effDT == schema.DorisInt || effDT == schema.DorisLargeInt) {
			arrType := "BIGINT"
			switch effDT {
			case schema.DorisDouble:
				arrType = "DOUBLE"
			case schema.DorisLargeInt:
				arrType = "LARGEINT"
			}
			arrExpr = fmt.Sprintf("TRY_CAST(%s AS ARRAY<%s>)", sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, extracted), arrType)
		} else if effDT == schema.DorisBoolean {
			arrExpr = sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, extracted)
			quotedNested = make([]string, 0, len(normalizedVals))
			for _, nv := range normalizedVals {
				quotedNested = append(quotedNested, quoteStr(fmt.Sprintf("%v", nv)))
			}
		} else if effLower && (effDT == schema.DorisVarchar || effDT == schema.DorisString) {
			arrExpr = sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, fmt.Sprintf("lower(%s)", extracted))
			quotedNested = make([]string, 0, len(normalizedVals))
			for _, nv := range normalizedVals {
				quotedNested = append(quotedNested, quoteStr(strings.ToLower(fmt.Sprintf("%v", nv))))
			}
		} else {
			arrExpr = sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, extracted)
			quotedNested = make([]string, 0, len(normalizedVals))
			for _, nv := range normalizedVals {
				quotedNested = append(quotedNested, quoteStr(fmt.Sprintf("%v", nv)))
			}
		}
		return formatChunkedArraysOverlapR75(arrExpr, quotedNested)
	}
	if isArrayCol {
		colName := b.EffectiveArrayColumn(true)
		isLargeIntArr := b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray)
		if !isLargeIntArr && caseInsensitive && !b.EffectiveLowercase(true) {
			if isInLambdaCtxR67(nctx) {
				var disjuncts []string
				for _, nv := range normalizedVals {
					disjuncts = append(disjuncts, flatArrayExactCISQLR67(fmt.Sprintf("`%s`", colName), fmt.Sprintf("%v", nv)))
				}
				return "(" + strings.Join(disjuncts, " OR ") + ")"
			}
			return formatChunkedArrayExistsLowerInR75("`"+colName+"`", quoted)
		}
		return formatChunkedArraysOverlapR75("`"+colName+"`", quoted)
	}
	sampleVal := normalizedVals[0]
	for _, nv := range normalizedVals {
		if _, isU := nv.(uint64); isU {
			sampleVal = nv
			break
		}
		if fv, ok := nv.(float64); ok && fv != math.Trunc(fv) {
			sampleVal = nv
			break
		}
	}
	col := t.sqlTypedColumnRef(field, sampleVal, true, nctx)
	if (caseInsensitive && !b.EffectiveLowercase(true) && (effDT == schema.DorisVarchar || effDT == schema.DorisString)) ||
		(nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && effLower) {
		col = fmt.Sprintf("lower(%s)", col)
	}
	return formatChunkedInListR75(col, quoted, false)
}

func (t *Transpiler) compilePrefixPredicate(field, val string, caseInsensitive bool, nctx *nestedCtx) string {
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) == 0 {
			if nctx != nil || (field != "*" && len(t.Schema.Fields) > 0) {
				return "FALSE"
			}
			return t.compilePrefixSingleField("_all_text", val, caseInsensitive, nctx)
		}
		var disjuncts []string
		for _, bf := range exp {
			disjuncts = append(disjuncts, t.compilePrefixSingleField(bf.Field, val, caseInsensitive, nctx))
		}
		if len(disjuncts) == 1 {
			return disjuncts[0]
		}
		return "(" + strings.Join(disjuncts, " OR ") + ")"
	}
	return t.compilePrefixSingleField(field, val, caseInsensitive, nctx)
}

func (t *Transpiler) compilePrefixSingleField(field, val string, caseInsensitive bool, nctx *nestedCtx) string {
	origField := field
	if IsSubpathUnderAggregateMetricDoubleR63(t.Schema, origField) {
		return "FALSE"
	}
	if origField == "_ignored" && nctx == nil {
		likePat := quoteStr(escapeLikeLiteral(val) + "%")
		if caseInsensitive {
			return fmt.Sprintf("array_exists(_x -> lower(_x) LIKE lower(%s), `_ignored`)", likePat)
		}
		return fmt.Sprintf("array_exists(_x -> _x LIKE %s, `_ignored`)", likePat)
	}
	if pfxSQL, handled := t.compileAnalyzedFieldPrefix(origField, val, caseInsensitive, nctx); handled {
		return pfxSQL
	}
	if nctx == nil {
		if _, rtType, isRT := t.resolveScriptlessRuntimeField(origField); isRT && rtType == "keyword" {
			likePat := quoteStr(escapeLikeLiteral(val) + "%")
			arrExpr := sqlRuntimeSourceArrayExpr(origField)
			if caseInsensitive {
				return fmt.Sprintf("array_exists(_x -> lower(_x) LIKE lower(%s), %s)", likePat, arrExpr)
			}
			return fmt.Sprintf("array_exists(_x -> _x LIKE %s, %s)", likePat, arrExpr)
		}
	}
	field, b := t.resolveFieldInNestedCtx(field, true, nctx)
	if !t.checkFieldSearchable(field, b) || t.isNonStandardQueryRestrictedField(origField, b, "prefix") || b.Kind == schema.StoragePromotedVector {
		return "FALSE"
	}
	effLower := b.EffectiveLowercase(true)
	val = t.normalizeKeywordOrAnalyzerTerm(val, b, effLower)
	likePat := quoteStr(escapeLikeLiteral(val) + "%")
	if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
		colName := b.EffectiveArrayColumn(true)
		isLargeIntArr := b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray)
		if isInLambdaCtxR67(nctx) {
			jsonLeafPat := quoteStr("%" + escapeLikeLiteral(`"`+val) + "%")
			if caseInsensitive {
				return fmt.Sprintf("lower(CAST(`%s` AS STRING)) LIKE lower(%s)", colName, jsonLeafPat)
			}
			return fmt.Sprintf("CAST(`%s` AS STRING) LIKE %s", colName, jsonLeafPat)
		}
		arrArg := typedArrayExistsArg(b, fmt.Sprintf("`%s`", colName))
		elemVar := "_x"
		if isLargeIntArr {
			elemVar = "CAST(_x AS STRING)"
		}
		if caseInsensitive {
			return fmt.Sprintf("array_exists(_x -> lower(%s) LIKE lower(%s), %s)", elemVar, likePat, arrArg)
		}
		return fmt.Sprintf("array_exists(_x -> %s LIKE %s, %s)", elemVar, likePat, arrArg)
	}
	col := t.sqlColumnRef(field, true, nctx)
	if b.ESType == "flattened" {
		if isRoot, isSubKey := t.flattenedFieldMode(field, b); isRoot {
			jsonLeafPat := quoteStr("%" + escapeLikeLiteral(`"`+val) + "%")
			if caseInsensitive || (nctx != nil && effLower) {
				return fmt.Sprintf("(lower(%s) LIKE lower(%s) OR lower(%s) LIKE lower(%s))", col, likePat, col, jsonLeafPat)
			}
			return fmt.Sprintf("(%s LIKE %s OR %s LIKE %s)", col, likePat, col, jsonLeafPat)
		} else if isSubKey {
			rawVar := t.flattenedRawVariantRef(field, b, nctx)
			if isInLambdaCtxR67(nctx) {
				jsonLeafPat := quoteStr("%" + escapeLikeLiteral(`"`+val) + "%")
				if caseInsensitive || (nctx != nil && effLower) {
					return fmt.Sprintf("(lower(%s) LIKE lower(%s) OR lower(CAST(%s AS STRING)) LIKE lower(%s))", col, likePat, rawVar, jsonLeafPat)
				}
				return fmt.Sprintf("(%s LIKE %s OR CAST(%s AS STRING) LIKE %s)", col, likePat, rawVar, jsonLeafPat)
			}
			if caseInsensitive || (nctx != nil && effLower) {
				return fmt.Sprintf("(lower(%s) LIKE lower(%s) OR array_exists(_x -> lower(_x) LIKE lower(%s), TRY_CAST(%s AS ARRAY<STRING>)))", col, likePat, likePat, rawVar)
			}
			return fmt.Sprintf("(%s LIKE %s OR array_exists(_x -> _x LIKE %s, TRY_CAST(%s AS ARRAY<STRING>)))", col, likePat, likePat, rawVar)
		}
	}
	if nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued {
		if nctx.inLambda {
			jsonLeafPat := quoteStr("%" + escapeLikeLiteral(`"`+val) + "%")
			if caseInsensitive || effLower {
				return fmt.Sprintf("(lower(%s) LIKE lower(%s) OR lower(%s) LIKE lower(%s))", col, likePat, col, jsonLeafPat)
			}
			return fmt.Sprintf("(%s LIKE %s OR %s LIKE %s)", col, likePat, col, jsonLeafPat)
		}
		if caseInsensitive || effLower {
			relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
			return fmt.Sprintf("array_exists(_x -> lower(_x) LIKE lower(%s), %s)", likePat, sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col))
		}
		relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
		return fmt.Sprintf("array_exists(_x -> _x LIKE %s, %s)", likePat, sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col))
	}
	if caseInsensitive || (nctx != nil && effLower) {
		return fmt.Sprintf("lower(%s) LIKE lower(%s)", col, likePat)
	}
	return fmt.Sprintf("%s LIKE %s", col, likePat)
}

func (t *Transpiler) compileWildcardPredicate(field, val string, caseInsensitive bool, nctx *nestedCtx) string {
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) == 0 {
			if nctx != nil || (field != "*" && len(t.Schema.Fields) > 0) {
				return "FALSE"
			}
			return t.compileWildcardSingleField("_all_text", val, caseInsensitive, nctx)
		}
		var disjuncts []string
		for _, bf := range exp {
			disjuncts = append(disjuncts, t.compileWildcardSingleField(bf.Field, val, caseInsensitive, nctx))
		}
		if len(disjuncts) == 1 {
			return disjuncts[0]
		}
		return "(" + strings.Join(disjuncts, " OR ") + ")"
	}
	return t.compileWildcardSingleField(field, val, caseInsensitive, nctx)
}

func (t *Transpiler) compileWildcardSingleField(field, val string, caseInsensitive bool, nctx *nestedCtx) string {
	origField := field
	if IsSubpathUnderAggregateMetricDoubleR63(t.Schema, origField) {
		return "FALSE"
	}
	if origField == "_ignored" && nctx == nil {
		likePat := quoteStr(wildcardToLike(val))
		if caseInsensitive {
			return fmt.Sprintf("array_exists(_x -> lower(_x) LIKE lower(%s), `_ignored`)", likePat)
		}
		return fmt.Sprintf("array_exists(_x -> _x LIKE %s, `_ignored`)", likePat)
	}
	if nctx == nil {
		if _, rtType, isRT := t.resolveScriptlessRuntimeField(origField); isRT && rtType == "keyword" {
			likePat := quoteStr(wildcardToLike(val))
			arrExpr := sqlRuntimeSourceArrayExpr(origField)
			if caseInsensitive {
				return fmt.Sprintf("array_exists(_x -> lower(_x) LIKE lower(%s), %s)", likePat, arrExpr)
			}
			return fmt.Sprintf("array_exists(_x -> _x LIKE %s, %s)", likePat, arrExpr)
		}
	}
	if !strings.HasSuffix(origField, ".keyword") {
		rawField, rawB := t.resolveFieldInNestedCtx(origField, false, nctx)
		if !strings.HasSuffix(rawB.AliasTarget, ".keyword") && schema.IsTextLikeESType(rawB.ESType) && rawB.ESType != "completion" {
			effAn := effectiveFieldSearchAnalyzer(rawB)
			if !strings.EqualFold(effAn, "keyword") {
				if !t.checkFieldSearchable(rawField, rawB) || t.isNonStandardQueryRestrictedField(origField, rawB, "wildcard") || rawB.Kind == schema.StoragePromotedVector {
					return "FALSE"
				}
				rePat := buildAnalyzedTextWildcardRegex(val, effAn, caseInsensitive)
				if rePat == "$^" {
					return "FALSE"
				}
				qPat := quoteStr(rePat)
				if !t.isBoundToNestedCtx(rawField, rawB, nctx) && (rawB.Kind == schema.StoragePromotedArray || rawB.Kind == schema.StorageNestedSubfield) {
					arrCol := rawB.EffectiveArrayColumn(false)
					if isInLambdaCtxR67(nctx) {
						return flatArrayRegexpSQLR67(fmt.Sprintf("`%s`", arrCol), rePat)
					}
					return fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND _x REGEXP %s, `%s`)", qPat, arrCol)
				}
				col := t.sqlColumnRef(rawField, false, nctx)
				if nctx != nil && rawB.Kind == schema.StorageNestedSubfield && nctx.nestedPath == rawB.NestedPath && rawB.IsMultiValued && !nctx.inLambda {
					relPath := t.nestedRelativeJSONPath(rawField, false, nctx.nestedPath)
					return fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND _x REGEXP %s, %s)", qPat, sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col))
				}
				return fmt.Sprintf("(%s IS NOT NULL AND %s REGEXP %s)", col, col, qPat)
			}
		}
	}
	field, b := t.resolveFieldInNestedCtx(field, true, nctx)
	if !t.checkFieldSearchable(field, b) || t.isNonStandardQueryRestrictedField(origField, b, "wildcard") || b.Kind == schema.StoragePromotedVector {
		return "FALSE"
	}
	effLower := b.EffectiveLowercase(true)
	if effLower {
		val = strings.ToLower(val)
	}
	likePat := quoteStr(wildcardToLike(val))
	if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
		colName := b.EffectiveArrayColumn(true)
		isLargeIntArr := b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray)
		if isInLambdaCtxR67(nctx) {
			jsonLeafPat := quoteStr(`%"` + wildcardToLike(val) + `"%`)
			if caseInsensitive {
				return fmt.Sprintf("lower(CAST(`%s` AS STRING)) LIKE lower(%s)", colName, jsonLeafPat)
			}
			return fmt.Sprintf("CAST(`%s` AS STRING) LIKE %s", colName, jsonLeafPat)
		}
		arrArg := typedArrayExistsArg(b, fmt.Sprintf("`%s`", colName))
		elemVar := "_x"
		if isLargeIntArr {
			elemVar = "CAST(_x AS STRING)"
		}
		if caseInsensitive {
			return fmt.Sprintf("array_exists(_x -> lower(%s) LIKE lower(%s), %s)", elemVar, likePat, arrArg)
		}
		return fmt.Sprintf("array_exists(_x -> %s LIKE %s, %s)", elemVar, likePat, arrArg)
	}
	col := t.sqlColumnRef(field, true, nctx)
	if b.ESType == "flattened" {
		if isRoot, isSubKey := t.flattenedFieldMode(field, b); isRoot {
			jsonLeafPat := quoteStr(`%"` + wildcardToLike(val) + `"%`)
			if caseInsensitive || (nctx != nil && effLower) {
				return fmt.Sprintf("(lower(%s) LIKE lower(%s) OR lower(%s) LIKE lower(%s))", col, likePat, col, jsonLeafPat)
			}
			return fmt.Sprintf("(%s LIKE %s OR %s LIKE %s)", col, likePat, col, jsonLeafPat)
		} else if isSubKey {
			rawVar := t.flattenedRawVariantRef(field, b, nctx)
			if isInLambdaCtxR67(nctx) {
				jsonLeafPat := quoteStr(`%"` + wildcardToLike(val) + `"%`)
				if caseInsensitive || (nctx != nil && effLower) {
					return fmt.Sprintf("(lower(%s) LIKE lower(%s) OR lower(CAST(%s AS STRING)) LIKE lower(%s))", col, likePat, rawVar, jsonLeafPat)
				}
				return fmt.Sprintf("(%s LIKE %s OR CAST(%s AS STRING) LIKE %s)", col, likePat, rawVar, jsonLeafPat)
			}
			if caseInsensitive || (nctx != nil && effLower) {
				return fmt.Sprintf("(lower(%s) LIKE lower(%s) OR array_exists(_x -> lower(_x) LIKE lower(%s), TRY_CAST(%s AS ARRAY<STRING>)))", col, likePat, likePat, rawVar)
			}
			return fmt.Sprintf("(%s LIKE %s OR array_exists(_x -> _x LIKE %s, TRY_CAST(%s AS ARRAY<STRING>)))", col, likePat, likePat, rawVar)
		}
	}
	if nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued {
		if nctx.inLambda {
			jsonLeafPat := quoteStr(`%"` + wildcardToLike(val) + `"%`)
			if caseInsensitive || effLower {
				return fmt.Sprintf("(lower(%s) LIKE lower(%s) OR lower(%s) LIKE lower(%s))", col, likePat, col, jsonLeafPat)
			}
			return fmt.Sprintf("(%s LIKE %s OR %s LIKE %s)", col, likePat, col, jsonLeafPat)
		}
		if caseInsensitive || effLower {
			relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
			return fmt.Sprintf("array_exists(_x -> lower(_x) LIKE lower(%s), %s)", likePat, sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col))
		}
		relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
		return fmt.Sprintf("array_exists(_x -> _x LIKE %s, %s)", likePat, sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col))
	}
	if caseInsensitive || (nctx != nil && effLower) {
		return fmt.Sprintf("lower(%s) LIKE lower(%s)", col, likePat)
	}
	return fmt.Sprintf("%s LIKE %s", col, likePat)
}

func (t *Transpiler) compileRangePredicate(field string, rc esast.RangeCond, nctx *nestedCtx) string {
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) > 0 {
			var disjuncts []string
			for _, bf := range exp {
				disjuncts = append(disjuncts, t.compileRangeSingleField(bf.Field, rc, nctx))
			}
			if len(disjuncts) == 1 {
				return disjuncts[0]
			}
			return "(" + strings.Join(disjuncts, " OR ") + ")"
		}
	}
	return t.compileRangeSingleField(field, rc, nctx)
}

func leftPadDigits20(seg string) string {
	trimmed := strings.TrimLeft(seg, "0")
	if trimmed == "" {
		trimmed = "0"
	}
	if len(trimmed) < 20 {
		return strings.Repeat("0", 20-len(trimmed)) + trimmed
	}
	return trimmed
}

func formatSemverBoundKey(v string) string {
	s := strings.TrimSpace(v)
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	core := s
	prerelease := ""
	hasPre := false
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		core = s[:idx]
		prerelease = s[idx+1:]
		hasPre = true
	}
	parts := strings.Split(core, ".")
	for _, p := range parts {
		if !esast.IsAllASCIIDigits(p) {
			return "~" + strings.TrimSpace(v)
		}
	}
	padCore := func(i int) string {
		if i >= len(parts) {
			return strings.Repeat("0", 20)
		}
		return leftPadDigits20(parts[i])
	}
	nSegs := len(parts)
	if nSegs < 3 {
		nSegs = 3
	}
	// Join major.minor.patch with '.', and prefix any 4th+ numeric release segments with '~'
	// (0x7E > '-' 0x2D) so `1.2.3-rc.1` < `1.2.3` (`...0003~`) < `1.2.3.4-rc.1` < `1.2.3.4` (`...0003~...0004~`).
	coreJoined := padCore(0) + "." + padCore(1) + "." + padCore(2)
	for i := 3; i < nSegs; i++ {
		coreJoined += "~" + padCore(i)
	}
	if hasPre {
		preSegs := strings.Split(prerelease, ".")
		for i, seg := range preSegs {
			if esast.IsAllASCIIDigits(seg) {
				preSegs[i] = "0:" + leftPadDigits20(seg)
			} else {
				preSegs[i] = "1:" + seg
			}
		}
		// Space (' ', ASCII 0x20 < '0') separates pre-release identifiers so shorter prefix sets
		// (e.g., `1.0.0-alpha`) strictly precede longer sets (`1.0.0-alpha.1`) per SemVer 2.0.0 §11.4.4.
		return fmt.Sprintf("%s-%s", coreJoined, strings.Join(preSegs, " "))
	}
	return coreJoined + "~"
}

// CompareSemverStrings compares two Semantic Versioning 2.0.0 strings according to SemVer §11
// (ignoring `+build` metadata, numeric < non-numeric pre-release precedence, shorter < longer
// pre-release prefix sets, and pre-release < normal release).
func CompareSemverStrings(a, b string) int {
	ka := formatSemverBoundKey(a)
	kb := formatSemverBoundKey(b)
	return strings.Compare(ka, kb)
}

func sqlStripSemverBuildExpr(expr string) string {
	return fmt.Sprintf("COALESCE(SPLIT_PART(%s, '+', 1), %s)", expr, expr)
}

func sqlSemverSortKeyExpr(colExpr string) string {
	noBuild := fmt.Sprintf("COALESCE(SPLIT_PART(%s, '+', 1), %s, '')", colExpr, colExpr)
	core := fmt.Sprintf("COALESCE(SPLIT_PART(%s, '-', 1), %s, '')", noBuild, noBuild)
	c1 := fmt.Sprintf("COALESCE(SPLIT_PART(%s, '.', 1), %s, '')", core, core)
	c2 := fmt.Sprintf("COALESCE(SPLIT_PART(%s, '.', 2), '')", core)
	c3 := fmt.Sprintf("COALESCE(SPLIT_PART(%s, '.', 3), '')", core)
	c4 := fmt.Sprintf("COALESCE(SPLIT_PART(%s, '.', 4), '')", core)
	c5 := fmt.Sprintf("COALESCE(SPLIT_PART(%s, '.', 5), '')", core)
	maj := fmt.Sprintf("LPAD(IF(%s = '', '0', %s), 20, '0')", c1, c1)
	minV := fmt.Sprintf("LPAD(IF(%s = '', '0', %s), 20, '0')", c2, c2)
	pat := fmt.Sprintf("LPAD(IF(%s = '', '0', %s), 20, '0')", c3, c3)
	ext4 := fmt.Sprintf("IF(%s = '', '', CONCAT('~', LPAD(%s, 20, '0')))", c4, c4)
	ext5 := fmt.Sprintf("IF(%s = '', '', CONCAT('~', LPAD(%s, 20, '0')))", c5, c5)
	preRaw := fmt.Sprintf("COALESCE(SUBSTRING(%s, LOCATE('-', %s) + 1), '')", noBuild, noBuild)
	var preParts []string
	for k := 1; k <= 8; k++ {
		var seg string
		if k == 1 {
			seg = fmt.Sprintf("COALESCE(SPLIT_PART(%s, '.', 1), %s, '')", preRaw, preRaw)
		} else {
			seg = fmt.Sprintf("COALESCE(SPLIT_PART(%s, '.', %d), '')", preRaw, k)
		}
		padded := fmt.Sprintf("IF(%s REGEXP '^[0-9]+$', CONCAT('0:', LPAD(%s, 20, '0')), CONCAT('1:', %s))", seg, seg, seg)
		if k == 1 {
			preParts = append(preParts, padded)
		} else {
			preParts = append(preParts, fmt.Sprintf("IF(%s = '', '', CONCAT(' ', %s))", seg, padded))
		}
	}
	preJoined := fmt.Sprintf("CONCAT(%s)", strings.Join(preParts, ", "))
	pre := fmt.Sprintf("IF(LOCATE('-', %s) > 0, CONCAT('-', %s), '~')", noBuild, preJoined)
	validKey := fmt.Sprintf("CONCAT(%s, '.', %s, '.', %s, %s, %s, %s)", maj, minV, pat, ext4, ext5, pre)
	return fmt.Sprintf("IF(%s IS NULL, NULL, IF(%s REGEXP '^[0-9]+(\\\\.[0-9]+)*$', %s, CONCAT('~', %s)))", colExpr, core, validKey, colExpr)
}

func sqlExactHistogramPercentileBranch(fullAggName, pctKey, hVal, hCnt, hArrExpr, wCond string, q float64) string {
	return fmt.Sprintf(
		"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, "+
			"CAST(COALESCE(MIN(CASE WHEN `_cum_w` + 0.000000001 >= %.6f * `_tot_w` THEN "+
			"CASE WHEN ABS(`_cum_w` - %.6f * `_tot_w`) <= 0.000000001 THEN (`_hv` + COALESCE(`_next_hv`, `_hv`)) / 2.0 ELSE `_hv` END "+
			"ELSE NULL END), MAX(`_hv`), 0) AS DOUBLE) AS `_doc_count` "+
			"FROM (SELECT `_hv`, "+
			"SUM(`_hw`) OVER (ORDER BY `_hv` ASC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS `_cum_w`, "+
			"SUM(`_hw`) OVER () AS `_tot_w`, "+
			"LEAD(`_hv`) OVER (ORDER BY `_hv` ASC) AS `_next_hv` "+
			"FROM (SELECT %s AS `_hv`, SUM(%s) AS `_hw` FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_ht` AS `_helem`%s GROUP BY `_hv`) `_hbins`) `_hwcum` HAVING COUNT(`_hv`) > 0",
		quoteStr(fullAggName), quoteStr(pctKey), q, q, hVal, hCnt, hArrExpr, wCond,
	)
}

func sqlExactHistogramSubPercentileBranch(subFullPctKey, parentBucketExpr, hVal, hCnt, subFrom, subWhere string, q float64) string {
	return fmt.Sprintf(
		"SELECT %s AS `_agg_name`, `_bucket_key`, "+
			"CAST(COALESCE(MIN(CASE WHEN `_cum_w` + 0.000000001 >= %.6f * `_tot_w` THEN "+
			"CASE WHEN ABS(`_cum_w` - %.6f * `_tot_w`) <= 0.000000001 THEN (`_hv` + COALESCE(`_next_hv`, `_hv`)) / 2.0 ELSE `_hv` END "+
			"ELSE NULL END), MAX(`_hv`), 0) AS DOUBLE) AS `_doc_count` "+
			"FROM (SELECT `_bucket_key`, `_hv`, "+
			"SUM(`_hw`) OVER (PARTITION BY `_bucket_key` ORDER BY `_hv` ASC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS `_cum_w`, "+
			"SUM(`_hw`) OVER (PARTITION BY `_bucket_key`) AS `_tot_w`, "+
			"LEAD(`_hv`) OVER (PARTITION BY `_bucket_key` ORDER BY `_hv` ASC) AS `_next_hv` "+
			"FROM (SELECT %s AS `_bucket_key`, %s AS `_hv`, SUM(%s) AS `_hw` FROM %s WHERE %s GROUP BY `_bucket_key`, `_hv`) `_hbins`) `_hwcum` GROUP BY `_bucket_key` HAVING COUNT(`_hv`) > 0",
		quoteStr(subFullPctKey), q, q, parentBucketExpr, hVal, hCnt, subFrom, subWhere,
	)
}

func (t *Transpiler) compileRangeSingleField(field string, rc esast.RangeCond, nctx *nestedCtx) string {
	gt, gte, lt, lte := rc.NormalizedBounds()
	if gt == nil && gte == nil && lt == nil && lte == nil {
		return t.compileExistsPredicate(field, nctx)
	}
	origField := field
	if IsSubpathUnderAggregateMetricDoubleR63(t.Schema, origField) {
		return "FALSE"
	}
	field, b := t.resolveFieldInNestedCtx(field, true, nctx)
	if !t.checkFieldSearchable(field, b) || t.isNonStandardQueryRestrictedField(origField, b, "range") || b.Kind == schema.StoragePromotedVector {
		return "FALSE"
	}
	if schema.IsRangeFieldType(b.ESType) {
		return t.compileRangeOnRangeField(field, b, rc, nctx)
	}
	if b.ESType == "histogram" {
		hArrExpr := t.histogramArrayExpr(field, b, nctx)
		elemVar := "_x"
		if isInLambdaCtxR67(nctx) {
			elemVar = fmt.Sprintf("element_at(%s, 1)", hArrExpr)
		}
		conds := []string{
			fmt.Sprintf("%s IS NOT NULL", elemVar),
			fmt.Sprintf("%s != ''", elemVar),
			fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS BIGINT) > 0", elemVar),
		}
		addHistBound := func(op string, cand any) bool {
			if cand == nil {
				return true
			}
			fv, ok := parseFiniteFloatValue(cand)
			if !ok {
				if !t.inLenientQuery && t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: invalid numeric range bound [%v] for histogram field [%s]", cand, field)
				}
				return false
			}
			conds = append(conds, fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE) %s %s", elemVar, op, strconv.FormatFloat(fv, 'f', -1, 64)))
			return true
		}
		if !addHistBound(">", gt) || !addHistBound(">=", gte) || !addHistBound("<", lt) || !addHistBound("<=", lte) {
			return "FALSE"
		}
		if isInLambdaCtxR67(nctx) {
			return "(" + strings.Join(conds, " AND ") + ")"
		}
		return fmt.Sprintf("array_exists(_x -> (%s), %s)", strings.Join(conds, " AND "), hArrExpr)
	}
	if b.ESType == "version" {
		normVerBound := func(cand any) (string, bool) {
			if cand == nil {
				return "", true
			}
			return NormalizeESVersionRangeBoundR63(cand)
		}
		var gtVer, gteVer, ltVer, lteVer string
		var okV bool
		if gtVer, okV = normVerBound(gt); !okV {
			if !t.inLenientQuery && t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: invalid version range bound [%v] for field [%s]", gt, field)
			}
			return "FALSE"
		}
		if gteVer, okV = normVerBound(gte); !okV {
			if !t.inLenientQuery && t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: invalid version range bound [%v] for field [%s]", gte, field)
			}
			return "FALSE"
		}
		if ltVer, okV = normVerBound(lt); !okV {
			if !t.inLenientQuery && t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: invalid version range bound [%v] for field [%s]", lt, field)
			}
			return "FALSE"
		}
		if lteVer, okV = normVerBound(lte); !okV {
			if !t.inLenientQuery && t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: invalid version range bound [%v] for field [%s]", lte, field)
			}
			return "FALSE"
		}
		if gt != nil {
			gt = gtVer
		}
		if gte != nil {
			gte = gteVer
		}
		if lt != nil {
			lt = ltVer
		}
		if lte != nil {
			lte = lteVer
		}
		isNestedMultiVal := nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued
		if (!isInLambdaCtxR67(nctx) && (b.Kind == schema.StoragePromotedArray || (b.Kind == schema.StorageNestedSubfield && (nctx == nil || nctx.nestedPath != b.NestedPath)) || isNestedMultiVal)) ||
			(isInLambdaCtxR67(nctx) && !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield)) {
			colName := b.EffectiveArrayColumn(true)
			elemTarget := "_x"
			if isInLambdaCtxR67(nctx) {
				elemTarget = fmt.Sprintf("element_at(`%s`, 1)", colName)
			}
			verElem := sqlSemverSortKeyExpr(elemTarget)
			var elemParts []string
			if gt != nil {
				elemParts = append(elemParts, fmt.Sprintf("%s > %s", verElem, quoteStr(formatSemverBoundKey(fmt.Sprintf("%v", gt)))))
			}
			if gte != nil {
				elemParts = append(elemParts, fmt.Sprintf("%s >= %s", verElem, quoteStr(formatSemverBoundKey(fmt.Sprintf("%v", gte)))))
			}
			if lt != nil {
				elemParts = append(elemParts, fmt.Sprintf("%s < %s", verElem, quoteStr(formatSemverBoundKey(fmt.Sprintf("%v", lt)))))
			}
			if lte != nil {
				elemParts = append(elemParts, fmt.Sprintf("%s <= %s", verElem, quoteStr(formatSemverBoundKey(fmt.Sprintf("%v", lte)))))
			}
			if isInLambdaCtxR67(nctx) {
				return fmt.Sprintf("(%s IS NOT NULL AND %s)", elemTarget, strings.Join(elemParts, " AND "))
			}
			if isNestedMultiVal {
				rawCol := t.sqlColumnRef(field, true, nctx)
				relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
				return fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND %s, %s)", strings.Join(elemParts, " AND "), sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, rawCol))
			}
			return fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND %s, `%s`)", strings.Join(elemParts, " AND "), colName)
		}
		rawCol := t.sqlColumnRef(field, true, nctx)
		verCol := sqlSemverSortKeyExpr(rawCol)
		var parts []string
		if gt != nil {
			parts = append(parts, fmt.Sprintf("%s > %s", verCol, quoteStr(formatSemverBoundKey(fmt.Sprintf("%v", gt)))))
		}
		if gte != nil {
			parts = append(parts, fmt.Sprintf("%s >= %s", verCol, quoteStr(formatSemverBoundKey(fmt.Sprintf("%v", gte)))))
		}
		if lt != nil {
			parts = append(parts, fmt.Sprintf("%s < %s", verCol, quoteStr(formatSemverBoundKey(fmt.Sprintf("%v", lt)))))
		}
		if lte != nil {
			parts = append(parts, fmt.Sprintf("%s <= %s", verCol, quoteStr(formatSemverBoundKey(fmt.Sprintf("%v", lte)))))
		}
		return strings.Join(parts, " AND ")
	}
	if b.ESType == "ip" {
		for _, cand := range []any{gt, gte, lt, lte} {
			if cand == nil {
				continue
			}
			if _, ok := parseIPToUpperHex16(cand); !ok {
				if !t.inLenientQuery && t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: '%v' is not an IP string literal", cand)
				}
				return "FALSE"
			}
		}
		isNestedMultiVal := nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued
		if (!isInLambdaCtxR67(nctx) && (b.Kind == schema.StoragePromotedArray || (b.Kind == schema.StorageNestedSubfield && (nctx == nil || nctx.nestedPath != b.NestedPath)) || isNestedMultiVal)) ||
			(isInLambdaCtxR67(nctx) && !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield)) {
			colName := b.EffectiveArrayColumn(true)
			elemTarget := "_x"
			if isInLambdaCtxR67(nctx) {
				elemTarget = fmt.Sprintf("element_at(`%s`, 1)", colName)
			}
			hexElem := sqlCanonicalIPHexExpr(elemTarget)
			var elemParts []string
			if gt != nil {
				if h, ok := parseIPToUpperHex16(gt); ok {
					elemParts = append(elemParts, fmt.Sprintf("%s > %s", hexElem, quoteStr(h)))
				}
			}
			if gte != nil {
				if h, ok := parseIPToUpperHex16(gte); ok {
					elemParts = append(elemParts, fmt.Sprintf("%s >= %s", hexElem, quoteStr(h)))
				}
			}
			if lt != nil {
				if h, ok := parseIPToUpperHex16(lt); ok {
					elemParts = append(elemParts, fmt.Sprintf("%s < %s", hexElem, quoteStr(h)))
				}
			}
			if lte != nil {
				if h, ok := parseIPToUpperHex16(lte); ok {
					elemParts = append(elemParts, fmt.Sprintf("%s <= %s", hexElem, quoteStr(h)))
				}
			}
			if isInLambdaCtxR67(nctx) {
				return strings.Join(elemParts, " AND ")
			}
			if isNestedMultiVal {
				rawCol := t.sqlColumnRef(field, true, nctx)
				relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
				return fmt.Sprintf("array_exists(_x -> %s, %s)", strings.Join(elemParts, " AND "), sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, rawCol))
			}
			return fmt.Sprintf("array_exists(_x -> %s, `%s`)", strings.Join(elemParts, " AND "), colName)
		}
		rawCol := t.sqlColumnRef(field, true, nctx)
		hexCol := sqlCanonicalIPHexExpr(rawCol)
		var parts []string
		if gt != nil {
			if h, ok := parseIPToUpperHex16(gt); ok {
				parts = append(parts, fmt.Sprintf("%s > %s", hexCol, quoteStr(h)))
			}
		}
		if gte != nil {
			if h, ok := parseIPToUpperHex16(gte); ok {
				parts = append(parts, fmt.Sprintf("%s >= %s", hexCol, quoteStr(h)))
			}
		}
		if lt != nil {
			if h, ok := parseIPToUpperHex16(lt); ok {
				parts = append(parts, fmt.Sprintf("%s < %s", hexCol, quoteStr(h)))
			}
		}
		if lte != nil {
			if h, ok := parseIPToUpperHex16(lte); ok {
				parts = append(parts, fmt.Sprintf("%s <= %s", hexCol, quoteStr(h)))
			}
		}
		return strings.Join(parts, " AND ")
	}
	now := time.Now().UTC()
	if !t.inQueryString && b.ESType != "" && b.ESType != "date" && b.ESType != "date_nanos" && b.ESType != "date_range" && strings.TrimSpace(rc.TimeZone) != "" {
		if !t.inLenientQuery && t.searchErr == nil {
			t.searchErr = fmt.Errorf("query_shard_exception: range query does not support [time_zone] on non-date fields")
		}
		return "FALSE"
	}
	effFormat := rc.Format
	if effFormat == "" {
		effFormat = b.Format
	}
	isEpochSecond := strings.EqualFold(effFormat, "epoch_second")
	tzOffsetMs := esast.ParseTimeZoneOffsetMs(strings.TrimSpace(rc.TimeZone))

	switch b.ESType {
	case "date_nanos":
		parseNanosBound := func(cand any, roundUp bool) (any, bool) {
			if cand == nil {
				return nil, true
			}
			ns, ok := parseDateNanosQueryScalar(cand, effFormat, tzOffsetMs, now, roundUp)
			if !ok {
				if !t.inLenientQuery && t.searchErr == nil {
					t.searchErr = fmt.Errorf("parse_exception: failed to parse date field [%v] with format [%s]", cand, effFormat)
				}
				return nil, false
			}
			return ns, true
		}
		var ok bool
		if gt, ok = parseNanosBound(gt, true); !ok {
			return "FALSE"
		}
		if gte, ok = parseNanosBound(gte, false); !ok {
			return "FALSE"
		}
		if lt, ok = parseNanosBound(lt, false); !ok {
			return "FALSE"
		}
		if lte, ok = parseNanosBound(lte, true); !ok {
			return "FALSE"
		}
	case "unsigned_long":
		var okU bool
		gt, gte, lt, lte, okU = normalizeUnsignedLongRangeBounds(gt, gte, lt, lte)
		if !okU {
			return "FALSE"
		}
	default:
		coerceBound := func(v any, roundUp bool) any {
			if v == nil {
				return nil
			}
			if b.ESType == "flattened" {
				s := fmt.Sprintf("%v", v)
				if b.EffectiveLowercase(true) {
					s = strings.ToLower(s)
				}
				return s
			}
			switch effectiveDorisScalarType(b) {
			case schema.DorisBigInt, schema.DorisLargeInt:
				if effFormat != "" && (b.ESType == "date" || rc.Format != "") && (!strings.Contains(strings.ToLower(effFormat), "epoch") || strings.Contains(strings.ToLower(effFormat), "basic_date")) {
					switch iv := v.(type) {
					case int, int64, json.Number:
						if ms, ok := schema.ParseESDateBoundWithFormatAndLocaleToEpochMillis(fmt.Sprintf("%v", iv), effFormat, b.Locale, now, roundUp); ok {
							if tzOffsetMs != 0 && !strings.Contains(strings.ToLower(effFormat), "epoch") {
								ms -= tzOffsetMs
							}
							return ms
						}
					case float64:
						if !math.IsNaN(iv) && !math.IsInf(iv, 0) && iv == math.Trunc(iv) && iv >= float64(math.MinInt64) && iv < 9223372036854775808.0 {
							if ms, ok := schema.ParseESDateBoundWithFormatAndLocaleToEpochMillis(strconv.FormatInt(int64(iv), 10), effFormat, b.Locale, now, roundUp); ok {
								if tzOffsetMs != 0 && !strings.Contains(strings.ToLower(effFormat), "epoch") {
									ms -= tzOffsetMs
								}
								return ms
							}
						}
					}
				}
				if strVal, ok := v.(string); ok {
					trimmed := strings.TrimSpace(strVal)
					if effFormat != "" && (b.ESType == "date" || rc.Format != "") {
						if ms, ok := schema.ParseESDateBoundWithFormatAndLocaleToEpochMillis(strVal, effFormat, b.Locale, now, roundUp); ok {
							datePart := trimmed
							if idx := strings.Index(datePart, "||"); idx >= 0 {
								datePart = strings.TrimSpace(datePart[:idx])
							}
							if _, numErr := strconv.ParseFloat(datePart, 64); numErr != nil && !isEpochSecond &&
								tzOffsetMs != 0 && !strings.HasPrefix(datePart, "now") &&
								!strings.HasSuffix(datePart, "Z") && !strings.HasSuffix(datePart, "z") &&
								!strings.Contains(datePart[min(10, len(datePart)):], "+") &&
								!strings.Contains(datePart[min(10, len(datePart)):], "-") {
								ms -= tzOffsetMs
							}
							return ms
						}
					}
					if b.ESType == "date" || rc.Format != "" {
						if ms, ok := schema.ParseESDateBoundWithFormatAndLocaleToEpochMillis(strVal, effFormat, b.Locale, now, roundUp); ok {
							datePart := trimmed
							if idx := strings.Index(datePart, "||"); idx >= 0 {
								datePart = strings.TrimSpace(datePart[:idx])
							}
							if _, numErr := strconv.ParseFloat(datePart, 64); numErr != nil &&
								tzOffsetMs != 0 && !strings.HasPrefix(datePart, "now") &&
								!strings.HasSuffix(datePart, "Z") && !strings.HasSuffix(datePart, "z") &&
								!strings.Contains(datePart[min(10, len(datePart)):], "+") &&
								!strings.Contains(datePart[min(10, len(datePart)):], "-") {
								ms -= tzOffsetMs
							}
							return ms
						}
					}
					if !isEpochSecond {
						if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
							return iv
						}
						if b.ESType == "unsigned_long" {
							if u, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
								return u
							}
						}
					}
					if rawSec, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(rawSec) && !math.IsInf(rawSec, 0) {
						if isEpochSecond {
							return int64(rawSec * 1000)
						}
						if b.ESType == "unsigned_long" && rawSec >= 9223372036854775808.0 {
							if rawSec < 18446744073709551616.0 {
								return uint64(rawSec)
							}
							return uint64(math.MaxUint64)
						}
						if rawSec >= 9223372036854775808.0 {
							return int64(math.MaxInt64)
						}
						if rawSec < float64(math.MinInt64) {
							return int64(math.MinInt64)
						}
						return int64(rawSec)
					}
					if b.ESType == "" {
						if ms, ok := schema.ParseESDateBoundWithFormatAndLocaleToEpochMillis(strVal, effFormat, b.Locale, now, roundUp); ok {
							datePart := trimmed
							if idx := strings.Index(datePart, "||"); idx >= 0 {
								datePart = strings.TrimSpace(datePart[:idx])
							}
							if _, numErr := strconv.ParseFloat(datePart, 64); numErr != nil &&
								tzOffsetMs != 0 && !strings.HasPrefix(datePart, "now") &&
								!strings.HasSuffix(datePart, "Z") && !strings.HasSuffix(datePart, "z") &&
								!strings.Contains(datePart[min(10, len(datePart)):], "+") &&
								!strings.Contains(datePart[min(10, len(datePart)):], "-") {
								ms -= tzOffsetMs
							}
							return ms
						}
					}
				}
				if nv, ok := v.(json.Number); ok && !isEpochSecond {
					if iv, err := nv.Int64(); err == nil {
						return iv
					}
					if b.ESType == "unsigned_long" {
						if u, err := strconv.ParseUint(nv.String(), 10, 64); err == nil {
							return u
						}
					}
				}
				if isEpochSecond {
					switch nv := v.(type) {
					case int:
						return int64(nv) * 1000
					case int64:
						return nv * 1000
					case float64:
						return int64(nv * 1000)
					case json.Number:
						if i, err := nv.Int64(); err == nil {
							return i * 1000
						} else if f, err := nv.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
							return int64(f * 1000)
						}
					}
				}
			case schema.DorisInt:
				if strVal, ok := v.(string); ok {
					if i, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
						return i
					}
				}
			case schema.DorisDouble:
				if strVal, ok := v.(string); ok {
					if f, err := strconv.ParseFloat(strings.TrimSpace(strVal), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
						return normalizeScaledFloatValue(b, f)
					}
				}
				return normalizeScaledFloatValue(b, v)
			case schema.DorisVarchar, schema.DorisString:
				if b.ESType != "" {
					s := fmt.Sprintf("%v", v)
					if b.EffectiveLowercase(true) {
						s = strings.ToLower(s)
					}
					return s
				}
				if strVal, ok := v.(string); ok && b.EffectiveLowercase(true) {
					return strings.ToLower(strVal)
				}
			}
			return v
		}

		gt = coerceBound(gt, true)
		gte = coerceBound(gte, false)
		lt = coerceBound(lt, false)
		lte = coerceBound(lte, true)
	}

	if foldedGT, foldedGTE, foldedLT, foldedLTE, alwaysFalse := foldNumericRangeBoundsOutOfBounds(b, gt, gte, lt, lte); alwaysFalse {
		return "FALSE"
	} else {
		gt, gte, lt, lte = foldedGT, foldedGTE, foldedLT, foldedLTE
	}

	effDT := effectiveDorisScalarType(b)
	if effDT == schema.DorisBoolean {
		parseBoolBound := func(cand any) (any, bool) {
			if cand == nil {
				return nil, true
			}
			bv, ok := normalizeBooleanQueryValue(cand)
			if !ok {
				if b.ESType == "boolean" && !t.inLenientQuery && t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: failed to parse boolean range bound [%v] for field [%s]", cand, field)
				}
				return nil, false
			}
			return bv, true
		}
		var ok bool
		if gt, ok = parseBoolBound(gt); !ok {
			return "FALSE"
		}
		if gte, ok = parseBoolBound(gte); !ok {
			return "FALSE"
		}
		if lt, ok = parseBoolBound(lt); !ok {
			return "FALSE"
		}
		if lte, ok = parseBoolBound(lte); !ok {
			return "FALSE"
		}
	}
	if b.ESType != "" &&
		(effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt || effDT == schema.DorisDouble) {
		for _, cand := range []any{gt, gte, lt, lte} {
			if _, isStr := cand.(string); isStr {
				return "FALSE"
			}
		}
	}

	var sampleBound any
	for _, cand := range []any{gt, gte, lt, lte} {
		if cand == nil {
			continue
		}
		if sampleBound == nil {
			sampleBound = cand
		}
		switch fv := cand.(type) {
		case uint64:
			sampleBound = cand
		case float64:
			if fv != math.Trunc(fv) {
				sampleBound = cand
			}
		case json.Number:
			if _, err := fv.Int64(); err != nil {
				sampleBound = cand
			}
		}
	}

	if nctx != nil && nctx.inLambda && nctx.elemVar != "" && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath {
		arrElemType := ""
		switch b.ESType {
		case "float", "half_float", "scaled_float", "double":
			arrElemType = "DOUBLE"
		case "unsigned_long":
			arrElemType = "LARGEINT"
		case "byte", "short", "integer", "long", "date", "date_nanos":
			arrElemType = "BIGINT"
		case "":
			switch b.DorisType {
			case schema.DorisDouble:
				arrElemType = "DOUBLE"
			case schema.DorisLargeInt:
				arrElemType = "LARGEINT"
			case schema.DorisBigInt, schema.DorisInt:
				arrElemType = "BIGINT"
			default:
				switch sv := sampleBound.(type) {
				case uint64:
					arrElemType = "LARGEINT"
				case int, int64:
					arrElemType = "BIGINT"
				case float64:
					if sv == math.Trunc(sv) {
						arrElemType = "BIGINT"
					} else {
						arrElemType = "DOUBLE"
					}
				case json.Number:
					if _, err := sv.Int64(); err == nil {
						arrElemType = "BIGINT"
					} else if _, errU := strconv.ParseUint(sv.String(), 10, 64); errU == nil {
						arrElemType = "LARGEINT"
					} else {
						arrElemType = "DOUBLE"
					}
				}
			}
		}
		hasLower := gt != nil || gte != nil
		hasUpper := lt != nil || lte != nil
		if arrElemType != "" && ((hasLower != hasUpper) || (hasLower && hasUpper && b.IsMultiValued)) {
			col := t.sqlColumnRef(field, true, nctx)
			relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
			arrExpr := fmt.Sprintf("TRY_CAST(%s AS ARRAY<%s>)", sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col), arrElemType)
			var boundParts []string
			if gt != nil {
				boundParts = append(boundParts, fmt.Sprintf("ARRAY_MAX(%s) > %s", arrExpr, quoteValue(gt)))
			}
			if gte != nil {
				boundParts = append(boundParts, fmt.Sprintf("ARRAY_MAX(%s) >= %s", arrExpr, quoteValue(gte)))
			}
			if lt != nil {
				boundParts = append(boundParts, fmt.Sprintf("ARRAY_MIN(%s) < %s", arrExpr, quoteValue(lt)))
			}
			if lte != nil {
				boundParts = append(boundParts, fmt.Sprintf("ARRAY_MIN(%s) <= %s", arrExpr, quoteValue(lte)))
			}
			if hasLower && hasUpper && b.IsMultiValued {
				t.hasRuntimeOnlyNested = true
			}
			return strings.Join(boundParts, " AND ")
		}
	}

	isNestedMultiVal := nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued
	if (!isInLambdaCtxR67(nctx) && ((!t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield)) || isNestedMultiVal)) ||
		(isInLambdaCtxR67(nctx) && !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield)) {
		var targetVar string
		if isInLambdaCtxR67(nctx) {
			arrCol := b.EffectiveArrayColumn(true)
			if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
				targetVar = fmt.Sprintf("element_at(TRY_CAST(`%s` AS ARRAY<LARGEINT>), 1)", arrCol)
			} else {
				targetVar = fmt.Sprintf("element_at(`%s`, 1)", arrCol)
			}
		} else {
			targetVar = "_x"
		}
		elemExpr := targetVar
		switch b.ESType {
		case "boolean":
			elemExpr = fmt.Sprintf("TRY_CAST(%s AS BOOLEAN)", targetVar)
		case "unsigned_long":
			elemExpr = fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", targetVar)
		case "float", "half_float", "scaled_float", "double":
			elemExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", targetVar)
		case "byte", "short", "integer", "long", "date", "date_nanos":
			elemExpr = fmt.Sprintf("TRY_CAST(%s AS BIGINT)", targetVar)
		default:
			switch sv := sampleBound.(type) {
			case bool:
				elemExpr = fmt.Sprintf("TRY_CAST(%s AS BOOLEAN)", targetVar)
			case uint64:
				elemExpr = fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", targetVar)
			case int, int64:
				elemExpr = fmt.Sprintf("TRY_CAST(%s AS BIGINT)", targetVar)
			case float64:
				if sv == math.Trunc(sv) {
					elemExpr = fmt.Sprintf("TRY_CAST(%s AS BIGINT)", targetVar)
				} else {
					elemExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", targetVar)
				}
			case json.Number:
				if _, err := sv.Int64(); err == nil {
					elemExpr = fmt.Sprintf("TRY_CAST(%s AS BIGINT)", targetVar)
				} else if _, errU := strconv.ParseUint(sv.String(), 10, 64); errU == nil {
					elemExpr = fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", targetVar)
				} else {
					elemExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", targetVar)
				}
			}
		}
		var elemParts []string
		if gt != nil {
			elemParts = append(elemParts, fmt.Sprintf("%s > %s", elemExpr, quoteValue(gt)))
		}
		if gte != nil {
			elemParts = append(elemParts, fmt.Sprintf("%s >= %s", elemExpr, quoteValue(gte)))
		}
		if lt != nil {
			elemParts = append(elemParts, fmt.Sprintf("%s < %s", elemExpr, quoteValue(lt)))
		}
		if lte != nil {
			elemParts = append(elemParts, fmt.Sprintf("%s <= %s", elemExpr, quoteValue(lte)))
		}
		if isInLambdaCtxR67(nctx) {
			return strings.Join(elemParts, " AND ")
		}
		if isNestedMultiVal {
			col := t.sqlColumnRef(field, true, nctx)
			relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
			return fmt.Sprintf("array_exists(_x -> %s, %s)", strings.Join(elemParts, " AND "), sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, col))
		}
		if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
			return fmt.Sprintf("array_exists(_x -> %s, TRY_CAST(`%s` AS ARRAY<LARGEINT>))", strings.Join(elemParts, " AND "), b.EffectiveArrayColumn(true))
		}
		return fmt.Sprintf("array_exists(_x -> %s, %s)", strings.Join(elemParts, " AND "), typedEmptyArrayIfNullR91(b, fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))))
	}

	if nctx == nil {
		if _, rtType, isRT := t.resolveScriptlessRuntimeField(origField); isRT && (rtType == "double" || rtType == "long" || rtType == "boolean") {
			arrExpr := sqlRuntimeSourceArrayExpr(origField)
			elemExpr := "TRY_CAST(_x AS DOUBLE)"
			switch rtType {
			case "long":
				elemExpr = "TRY_CAST(_x AS BIGINT)"
			case "boolean":
				elemExpr = "CASE WHEN LOWER(_x) IN ('true', '1') THEN TRUE WHEN LOWER(_x) IN ('false', '0') THEN FALSE ELSE NULL END"
			}
			var elemParts []string
			if gt != nil {
				elemParts = append(elemParts, fmt.Sprintf("%s > %s", elemExpr, quoteValue(gt)))
			}
			if gte != nil {
				elemParts = append(elemParts, fmt.Sprintf("%s >= %s", elemExpr, quoteValue(gte)))
			}
			if lt != nil {
				elemParts = append(elemParts, fmt.Sprintf("%s < %s", elemExpr, quoteValue(lt)))
			}
			if lte != nil {
				elemParts = append(elemParts, fmt.Sprintf("%s <= %s", elemExpr, quoteValue(lte)))
			}
			return fmt.Sprintf("array_exists(_x -> (%s) IS NOT NULL AND %s, %s)", elemExpr, strings.Join(elemParts, " AND "), arrExpr)
		}
	}

	if nctx == nil && t.isAutoPartitionDateField(b) {
		colIdent := "`" + schema.EscapeDorisBacktickIdent(b.ColumnName) + "`"
		var parts []string
		var gtMs, gteMs, ltMs, lteMs *int64
		if gt != nil {
			dtStr, ms, ok := formatAutoPartitionDateLiteral(b, gt)
			if !ok {
				return "FALSE"
			}
			gtMs = &ms
			parts = append(parts, fmt.Sprintf("%s > %s", colIdent, quoteStr(dtStr)))
		}
		if gte != nil {
			dtStr, ms, ok := formatAutoPartitionDateLiteral(b, gte)
			if !ok {
				return "FALSE"
			}
			gteMs = &ms
			parts = append(parts, fmt.Sprintf("%s >= %s", colIdent, quoteStr(dtStr)))
		}
		if lt != nil {
			dtStr, ms, ok := formatAutoPartitionDateLiteral(b, lt)
			if !ok {
				return "FALSE"
			}
			ltMs = &ms
			parts = append(parts, fmt.Sprintf("%s < %s", colIdent, quoteStr(dtStr)))
		}
		if lte != nil {
			dtStr, ms, ok := formatAutoPartitionDateLiteral(b, lte)
			if !ok {
				return "FALSE"
			}
			lteMs = &ms
			parts = append(parts, fmt.Sprintf("%s <= %s", colIdent, quoteStr(dtStr)))
		}
		if epochZeroMatchesAutoPartRange(gtMs, gteMs, ltMs, lteMs) && t.Schema != nil && !t.Schema.SourceDisabled() {
			parts = append(parts, t.autoPartitionDatePresenceSQL(field, b))
		}
		return strings.Join(parts, " AND ")
	}

	col := t.sqlTypedColumnRef(field, sampleBound, true, nctx)

	var parts []string
	if gt != nil {
		parts = append(parts, fmt.Sprintf("%s > %s", col, quoteValue(gt)))
	}
	if gte != nil {
		parts = append(parts, fmt.Sprintf("%s >= %s", col, quoteValue(gte)))
	}
	if lt != nil {
		parts = append(parts, fmt.Sprintf("%s < %s", col, quoteValue(lt)))
	}
	if lte != nil {
		parts = append(parts, fmt.Sprintf("%s <= %s", col, quoteValue(lte)))
	}
	if b.ESType == "flattened" {
		if _, isSubKey := t.flattenedFieldMode(field, b); isSubKey {
			rawVar := t.flattenedRawVariantRef(field, b, nctx)
			var elemParts []string
			if gt != nil {
				elemParts = append(elemParts, fmt.Sprintf("_x > %s", quoteValue(gt)))
			}
			if gte != nil {
				elemParts = append(elemParts, fmt.Sprintf("_x >= %s", quoteValue(gte)))
			}
			if lt != nil {
				elemParts = append(elemParts, fmt.Sprintf("_x < %s", quoteValue(lt)))
			}
			if lte != nil {
				elemParts = append(elemParts, fmt.Sprintf("_x <= %s", quoteValue(lte)))
			}
			scalarCond := strings.Join(parts, " AND ")
			if isInLambdaCtxR67(nctx) {
				return scalarCond
			}
			if len(parts) > 1 {
				scalarCond = "(" + scalarCond + ")"
			}
			return fmt.Sprintf("(%s OR array_exists(_x -> _x IS NOT NULL AND %s, TRY_CAST(%s AS ARRAY<STRING>)))", scalarCond, strings.Join(elemParts, " AND "), rawVar)
		}
	}
	return strings.Join(parts, " AND ")
}

func (t *Transpiler) compileExistsPredicate(field string, nctx *nestedCtx) string {
	field, _ = parseFieldBoost(field, 1.0)
	if IsSubpathUnderAggregateMetricDoubleR63(t.Schema, field) {
		return "FALSE"
	}
	if field == "_routing" {
		return "(`_routing` IS NOT NULL AND `_routing` != '')"
	}
	if metaPred, isMeta := t.compileMetadataExistsPredicate(field); isMeta {
		return metaPred
	}
	if nctx == nil {
		if _, _, isRT := t.resolveScriptlessRuntimeField(field); isRT {
			expr := sqlRuntimeSourceStringExpr(field)
			return fmt.Sprintf("(%s IS NOT NULL AND %s != '[]')", expr, expr)
		}
	}
	if strings.ContainsAny(field, "*?") && t.Schema != nil {
		exp := t.expandFieldPatternForContext(field, nctx)
		if len(exp) == 0 {
			return "FALSE"
		}
		var disjuncts []string
		for _, bf := range exp {
			disjuncts = append(disjuncts, t.compileExistsPredicate(bf.Field, nctx))
		}
		if len(disjuncts) == 1 {
			return disjuncts[0]
		}
		return "(" + strings.Join(disjuncts, " OR ") + ")"
	}
	if t.Schema != nil && nctx == nil {
		if corrCol, ok := t.Schema.NestedRoots[field]; ok && corrCol != "" {
			return fmt.Sprintf("(`%s` IS NOT NULL AND array_size(`%s`) > 0)", corrCol, corrCol)
		}
	}
	preferKw := strings.HasSuffix(field, ".keyword")
	field, b := t.resolveFieldInNestedCtx(field, preferKw, nctx)
	if b.EnabledFalse {
		return "FALSE"
	}
	if b.ESType == "aggregate_metric_double" {
		return CompileAggregateMetricExistsExprR63(b)
	}
	if b.ESType == "semantic_text" && t.Schema != nil {
		if corrCol := t.Schema.NestedRoots[field+".inference.chunks"]; corrCol != "" {
			return fmt.Sprintf("(`%s` IS NOT NULL AND array_size(`%s`) > 0)", corrCol, corrCol)
		}
	}
	if strings.HasSuffix(b.AliasTarget, ".keyword") {
		preferKw = true
	}
	if !t.isBoundToNestedCtx(field, b, nctx) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
		arrCol := b.EffectiveArrayColumn(preferKw)
		return fmt.Sprintf("(`%s` IS NOT NULL AND array_size(`%s`) > 0)", arrCol, arrCol)
	}
	col := t.sqlColumnRef(field, preferKw, nctx)
	basePred := fmt.Sprintf("%s IS NOT NULL", col)
	if nctx == nil && t.isAutoPartitionDateField(b) {
		if t.Schema != nil && !t.Schema.SourceDisabled() {
			return t.sourceJSONExistsSQLR70(field, b)
		}
		return fmt.Sprintf("(%s IS NOT NULL AND %s != '1970-01-01 00:00:00.000')", col, col)
	}
	if nctx == nil && t.isANNVectorColumnR70(b) {
		return t.vectorFieldExistsPredR70(field, b)
	}
	if b.ESType == "flattened" || b.ESType == "histogram" || schema.IsRangeFieldType(b.ESType) {
		basePred = fmt.Sprintf("(%s IS NOT NULL AND %s != '{}' AND %s != 'null')", col, col, col)
	} else if nctx != nil && nctx.elemVar != "" && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath {
		relPath := t.nestedRelativeJSONPath(field, preferKw, b.NestedPath)
		escRelPath := EscapeDorisSQLString(relPath)
		basePred = fmt.Sprintf("(%s IS NOT NULL AND %s != '[]' AND %s != 'null' AND (LOWER(JSON_TYPE(TRY_CAST(%s AS JSON), '%s')) != 'array' OR ARRAY_MAX(TRY_CAST(%s AS ARRAY<STRING>)) IS NOT NULL))",
			col, col, col, nctx.elemVar, escRelPath, col)
	} else if nctx == nil && b.Kind == schema.StorageDynamicVariant && !b.NotIndexed && b.ESType != "object" && b.ESType != "nested" && (t.Schema == nil || !t.Schema.SourceDisabled()) && field != "_all_text" && field != "*" {
		basePred = t.sourceJSONExistsSQLR70(field, b)
	}
	if b.Kind == schema.StorageDynamicVariant && t.Schema != nil && nctx == nil && !strings.ContainsAny(field, "*?") {
		prefix := field + "."
		var disjuncts []string
		disjuncts = append(disjuncts, basePred)
		for _, fb := range t.Schema.OrderedFields {
			if strings.HasPrefix(fb.ESFieldPath, prefix) && !strings.HasSuffix(fb.ESFieldPath, ".keyword") && !strings.HasSuffix(fb.ESFieldPath, ".ngram") {
				disjuncts = append(disjuncts, t.compileExistsPredicate(fb.ESFieldPath, nctx))
			}
		}
		if len(disjuncts) > 1 {
			return "(" + strings.Join(disjuncts, " OR ") + ")"
		}
	}
	return basePred
}

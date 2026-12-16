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
	"math"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestTranspilerQueriesAndHelpersUncoveredR79Cov2(t *testing.T) {
	t.Parallel()

	ignAbove3 := 3
	falseBool := false
	sc := schema.CompileIndexSchema("es_db", "r79_cov2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts": {Type: "date"},
			"dn": {Type: "date_nanos", Format: "yyyy-MM-dd"},
			"ts_sec": {
				Type:   "date",
				Format: "epoch_second",
			},
			"hidden_txt": {
				Type:  "text",
				Index: &falseBool,
			},
			"txt": {
				Type:     "text",
				Analyzer: "standard",
			},
			"sayt_off": {
				Type:  "search_as_you_type",
				Index: &falseBool,
			},
			"kw_alias": {
				Type: "alias",
				Path: "tags.keyword",
			},
			"tags": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"keyword": {Type: "keyword", IgnoreAbove: ignAbove3},
				},
			},
			"rf_parent": {
				Type: "rank_features",
			},
			"loc": {
				Type:  "geo_shape",
				Index: &falseBool,
			},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"tag":   {Type: "keyword", Normalizer: "lowercase"},
					"plain": {Type: "keyword"},
					"name":  {Type: "text"},
					"score": {Type: "double"},
					"ts":    {Type: "date"},
				},
			},
			"ul": {
				Type: "unsigned_long",
			},
		},
	})
	sc.AutoPartitionColumn = "ts"
	sc.AutoPartitionInterval = "day"

	// Mark promoted array / nested fields to exercise lambda/array branches cleanly
	bTagsKW := sc.Fields["tags.keyword"]
	bTagsKW.Kind = schema.StoragePromotedArray
	bTagsKW.ColumnName = "f__tags__keyword_arr"
	bTagsKW.LowercaseNormalizer = true
	sc.Fields["tags.keyword"] = bTagsKW

	bTags := sc.Fields["tags"]
	bTags.Kind = schema.StoragePromotedArray
	bTags.ColumnName = "f__tags_arr"
	sc.Fields["tags"] = bTags

	bItemTag := sc.Fields["items.tag"]
	bItemTag.IsMultiValued = true
	sc.Fields["items.tag"] = bItemTag

	bUL := sc.Fields["ul"]
	bUL.DorisType = schema.DorisBigInt
	sc.Fields["ul"] = bUL

	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	compileJSON := func(tObj *Transpiler, raw string, scoring bool) CompiledQuery {
		t.Helper()
		var q esast.Query
		if err := json.Unmarshal([]byte(raw), &q); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		return tObj.CompileQuery(&q, scoring, nil)
	}

	// 1. transpiler_queries.go:L6676-6678: range query on epoch_second with fractional string
	cpSec := compileJSON(tr, `{"range":{"ts_sec":{"gte":"1700000000.5"}}}`, false)
	if cpSec.WhereSQL == "" || cpSec.WhereSQL == "FALSE" {
		t.Fatalf("expected epoch_second fractional range SQL, got %+v", cpSec)
	}

	// 2. transpiler_queries.go:L2631-2635: projectionSafeTextMatchSQL on keyword array inside lambda ctx
	nctxLambda := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	if s := tr.projectionSafeTextMatchSQL("tags.keyword", "Go", "or", nctxLambda); !strings.Contains(s, "f__tags__keyword_arr") {
		t.Fatalf("expected flatArrayExactCISQLR67 for lowercased array in lambda, got %q", s)
	}
	bTagsKWNoLC := sc.Fields["tags.keyword"]
	bTagsKWNoLC.LowercaseNormalizer = false
	sc.Fields["tags.keyword"] = bTagsKWNoLC
	if s := tr.projectionSafeTextMatchSQL("tags.keyword", "Go", "or", nctxLambda); !strings.Contains(s, "array_contains") {
		t.Fatalf("expected array_contains for non-lowercased array in lambda, got %q", s)
	}
	if s := tr.projectionSafeTextMatchSQL("tags.keyword", "toolong", "or", nctxLambda); s != "FALSE" {
		t.Fatalf("expected FALSE when ignore_above exceeded, got %q", s)
	}

	// 3. transpiler_queries.go:L3694-3699: compileFlatNestedMatchingIDs with non-bool query
	var qTerm esast.Query
	if err := json.Unmarshal([]byte(`{"term":{"items.plain":"x"}}`), &qTerm); err != nil {
		t.Fatalf("unmarshal nested term: %v", err)
	}
	if idSQL, _ := tr.compileFlatNestedMatchingIDs("items", "nested__items", &qTerm); !strings.Contains(idSQL, "_nested_id") {
		t.Fatalf("expected nested_id filter expr, got %q", idSQL)
	}

	// 4. transpiler_queries.go:L4233-4235: nested prefilter with invalid date value
	var qTerms esast.Query
	if err := json.Unmarshal([]byte(`{"terms":{"items.ts":["not-a-date"]}}`), &qTerms); err != nil {
		t.Fatalf("unmarshal nested terms: %v", err)
	}
	_ = tr.extractNestedPrefilter("items", &qTerms)

	// 5. transpiler_queries.go:L4875-4878: numeric decay on promoted array inside lambda ctx
	bNumArr := schema.FieldBinding{
		ESFieldPath: "scores",
		ColumnName:  "f__scores_arr",
		ESType:      "double",
		DorisType:   schema.DorisDouble,
		Kind:        schema.StoragePromotedArray,
	}
	sc.Fields["scores"] = bNumArr
	var qDecay esast.Query
	if err := json.Unmarshal([]byte(`{"function_score":{"query":{"match_all":{}},"functions":[{"gauss":{"scores":{"origin":10.0,"scale":5.0}}}]}}`), &qDecay); err != nil {
		t.Fatalf("unmarshal decay: %v", err)
	}
	dfScore := tr.compileDecayFunction("gauss", qDecay.FunctionScore.Functions[0].Gauss, nctxLambda)
	if !strings.Contains(dfScore, "element_at") {
		t.Fatalf("expected element_at in lambda decay score, got %q", dfScore)
	}

	// 6. transpiler_queries.go:L6063-6065: wildcard on NotIndexed text field
	if cpW1 := compileJSON(tr, `{"wildcard":{"hidden_txt":{"value":"foo*"}}}`, false); cpW1.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for wildcard on index:false text field, got %+v", cpW1)
	}
	if cpW2 := compileJSON(tr, `{"wildcard":{"txt":{"value":"foo*"}}}`, false); cpW2.WhereSQL == "" {
		t.Fatalf("expected non-empty SQL for wildcard on analyzed text field")
	}

	// 7. round72_transpiler_sort_queries.go:L3693-3699: decay origin as decimal float string on date_nanos
	cpDecayStr := compileJSON(tr, `{"function_score":{"query":{"match_all":{}},"functions":[{"gauss":{"dn":{"origin":"123.45","scale":"10d"}}}]}}`, true)
	if cpDecayStr.ScoreSQL == "" || cpDecayStr.ScoreSQL == "0.0" {
		t.Fatalf("expected decay score SQL for float-string origin on date_nanos, got %+v", cpDecayStr)
	}

	// 8. round72_transpiler_sort_queries.go:L2693-2699: geo_shape multipoint CONTAINS/INTERSECTS when field not geo/indexed
	cpGeoC := compileJSON(tr, `{"geo_shape":{"hidden_txt":{"shape":{"type":"multipoint","coordinates":[[1.0,2.0]]},"relation":"CONTAINS"}}}`, false)
	if cpGeoC.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for unindexed geo_shape multipoint CONTAINS, got %+v", cpGeoC)
	}
	cpGeoI := compileJSON(tr, `{"geo_shape":{"hidden_txt":{"shape":{"type":"multipoint","coordinates":[[1.0,2.0]]},"relation":"INTERSECTS"}}}`, false)
	if cpGeoI.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for unindexed geo_shape multipoint INTERSECTS, got %+v", cpGeoI)
	}

	// 9. round72_transpiler_sort_queries.go:L939-942: sqlTypedColumnRef on auto-partition date & unsigned_long
	if col := tr.sqlTypedColumnRef("ts", int64(1), false, nil); col == "" {
		t.Fatalf("expected non-empty auto-partition BIGINT expr")
	}
	if col := tr.sqlTypedColumnRef("ul", json.Number("18446744073709551615"), false, nil); col == "" {
		t.Fatalf("expected non-empty unsigned_long LARGEINT fallback expr")
	}

	// 10. transpiler_sort_helpers.go:L450-453 & L1375-1378
	if v := tr.coerceRangeAggBoundWithNow("dn", &esast.RangeAggSpec{}, "1700000000000", time.Now().UTC()); v == nil {
		t.Fatalf("expected integer string date_nanos bound coercion")
	}
	if szExpr, ok := tr.parseSafeThresholdExpr("doc['items.tag'].size()", nil, 0, nctxLambda, 0); !ok || !strings.Contains(szExpr, "array_size") {
		t.Fatalf("expected array_size for multivalued nested subfield .size(), got ok=%v expr=%q", ok, szExpr)
	}
}

func TestLuceneRound6162AndAggsUncoveredR79Cov2(t *testing.T) {
	t.Parallel()

	// 1. lucene.go:L74-76, L892-894, L2803-2809, L2962-2966
	scEmpty := schema.CompileIndexSchema("es_db", "r79_empty2", &esast.MappingSpec{})
	trEmpty := NewTranspiler(scEmpty, TranspilerOptions{})
	var qs esast.Query
	if err := json.Unmarshal([]byte(`{"query_string":{"fields":["*"],"query":"+ alpha"}}`), &qs); err != nil {
		t.Fatalf("unmarshal query_string: %v", err)
	}
	cpQS := trEmpty.CompileQuery(&qs, false, nil)
	if cpQS.WhereSQL == "" {
		t.Fatalf("expected query_string SQL")
	}

	// Lucene automaton regex empty concatenation and nested quantifier edges
	for _, pat := range []string{"()*", "()+", "a()"} {
		if _, err := CompileLuceneRegexpToSQLPredicates(pat, "ALL", false); err != nil {
			t.Fatalf("CompileLuceneRegexpToSQLPredicates(%q) unexpected err: %v", pat, err)
		}
	}
	if _, err := CompileLuceneRegexpToSQLPredicates("a(b&c)", "ALL", false); err == nil {
		t.Fatalf("expected error for nested intersection inside concatenation")
	}

	// 2. round61_transpiler.go:L463-467: EncodeGeotileKey clamped high/low latitudes
	if k1, ok := EncodeGeotileKey(90.0, 0.0, 2); !ok || k1 == "" {
		t.Fatalf("EncodeGeotileKey(90) failed")
	}
	if k2, ok := EncodeGeotileKey(-90.0, 0.0, 2); !ok || k2 == "" {
		t.Fatalf("EncodeGeotileKey(-90) failed")
	}
	// round61_transpiler.go:L266-284: ComputeESMedianAbsoluteDeviationWithVersion NaN/Inf/empty
	if got := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3}, 0, false); got == nil {
		t.Fatalf("expected MAD result with default compression")
	}

	// 3. round62_transpiler.go:L1623-1629, L1765-1766, L2428-2435, L2490-2494, L3067-3071, L3121-3125
	falseBool := false
	cfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"broken_an": {
				"type":      "custom",
				"tokenizer": "nonexistent_tok_r79",
			},
			"syn_an": {
				"type":      "custom",
				"tokenizer": "standard",
				"filter":    []any{"lowercase", "syn_f"},
			},
			"ws_custom": {
				"type":      "custom",
				"tokenizer": "whitespace",
			},
		},
		FilterDefs: map[string]map[string]any{
			"syn_f": {
				"type":     "synonym_graph",
				"synonyms": []any{"toolong1, toolong2 => toolong1, toolong2"},
			},
			"multi_syn_f": {
				"type":     "synonym_graph",
				"synonyms": []any{"aa bb => toolong1 toolong2, toolong3 toolong4"},
			},
		},
	}
	cfg.AnalyzerDefs["multi_syn_an"] = map[string]any{
		"type":      "custom",
		"tokenizer": "standard",
		"filter":    []any{"lowercase", "multi_syn_f"},
	}
	ign3 := 3
	scR62 := schema.CompileIndexSchema("es_db", "r79_r62", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sayt_off": {Type: "search_as_you_type", Index: &falseBool},
			"kw_alias": {Type: "alias", Path: "kw.keyword"},
			"kw": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"keyword": {Type: "keyword"},
				},
			},
			"rf_parent":     {Type: "rank_features"},
			"syn_txt":       {Type: "text", Analyzer: "syn_an", IgnoreAbove: ign3},
			"multi_syn_txt": {Type: "text", Analyzer: "multi_syn_an", IgnoreAbove: ign3},
			"bad_txt":       {Type: "text", Analyzer: "broken_an"},
			"ws_txt":        {Type: "text", Analyzer: "ws_custom"},
			"vec":           {Type: "dense_vector", Dims: 2},
		},
	})
	trR62 := NewTranspiler(scR62, TranspilerOptions{
		AnalysisConfig: cfg,
		TermDocFreqFn: func(colExpr string, terms []string, caseSensitive bool) (int, map[string]int) {
			return 1000, map[string]int{"highlong": 900, "hi": 900, "ok": 1, "lowlong": 1}
		},
	})

	// L1623-1629: prefix on alias to .keyword and index:false search_as_you_type
	if _, ok := trR62.compileAnalyzedFieldPrefix("kw_alias", "ab", false, nil); ok {
		t.Fatalf("expected alias to .keyword to return ok=false")
	}
	if pred, ok := trR62.compileAnalyzedFieldPrefix("sayt_off", "ab", false, nil); !ok || pred != "FALSE" {
		t.Fatalf("expected index:false SAYT prefix to return FALSE, got %q %v", pred, ok)
	}
	// L1765-1766: rank_feature under rank_features parent in RawMapping
	if _, bRF, _ := trR62.resolveRankFeatureBindingAndNullValue("rf_parent.topic", nil); bRF.ESType != "rank_features" {
		t.Fatalf("expected rank_features parent resolution, got %+v", bRF)
	}

	// L3121-3125: AnalyzeTokens error inside match_bool_prefix
	var qMBP esast.Query
	if err := json.Unmarshal([]byte(`{"match_bool_prefix":{"bad_txt":{"query":"hello world"}}}`), &qMBP); err != nil {
		t.Fatalf("unmarshal match_bool_prefix: %v", err)
	}
	if cp := trR62.CompileQuery(&qMBP, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE on broken analyzer in match_bool_prefix, got %+v", cp)
	}

	// L2977-2978: match_bool_prefix with whitespace analyzer
	var qMBPWS esast.Query
	if err := json.Unmarshal([]byte(`{"match_bool_prefix":{"ws_txt":{"query":"hello world"}}}`), &qMBPWS); err != nil {
		t.Fatalf("unmarshal ws match_bool_prefix: %v", err)
	}
	_ = trR62.CompileQuery(&qMBPWS, false, nil)

	// L2428-2435, L2490-2494: match graph with impossible segment (all tokens exceed IgnoreAbove)
	var qSynAnd, qSynOr esast.Query
	_ = json.Unmarshal([]byte(`{"match":{"syn_txt":{"query":"toolong1 ok","operator":"and"}}}`), &qSynAnd)
	_ = json.Unmarshal([]byte(`{"match":{"syn_txt":{"query":"toolong1 ok","operator":"or"}}}`), &qSynOr)
	_ = trR62.CompileQuery(&qSynAnd, true, nil)
	_ = trR62.CompileQuery(&qSynOr, true, nil)

	// L3067-3071: match_bool_prefix multi-word synonym segment with all alternatives FALSE
	var qMultiAnd, qMultiOr esast.Query
	_ = json.Unmarshal([]byte(`{"match_bool_prefix":{"multi_syn_txt":{"query":"aa bb ok","operator":"and"}}}`), &qMultiAnd)
	_ = json.Unmarshal([]byte(`{"match_bool_prefix":{"multi_syn_txt":{"query":"aa bb ok","operator":"or"}}}`), &qMultiOr)
	_ = trR62.CompileQuery(&qMultiAnd, true, nil)
	_ = trR62.CompileQuery(&qMultiOr, true, nil)

	// L2753-2760: common_terms without msm where one frequency group compiles to FALSE
	var qCommonHighF, qCommonLowF esast.Query
	_ = json.Unmarshal([]byte(`{"common":{"syn_txt":{"query":"highlong ok","cutoff_frequency":0.1,"low_freq_operator":"or","high_freq_operator":"or"}}}`), &qCommonHighF)
	_ = json.Unmarshal([]byte(`{"common":{"syn_txt":{"query":"hi lowlong","cutoff_frequency":0.1,"low_freq_operator":"or","high_freq_operator":"or"}}}`), &qCommonLowF)
	_ = trR62.CompileQuery(&qCommonHighF, true, nil)
	_ = trR62.CompileQuery(&qCommonLowF, true, nil)

	// L3582-3585: resolveDateHistogramBoundFloatPtr string fallback
	_ = trR62.resolveDateHistogramBoundFloatPtr(schema.FieldBinding{ESType: "date"}, "yyyy-MM-dd", "2026-03-09")

	// 4. transpiler.go:L876-881: match_all function_score + knn
	var reqKNN esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {"function_score": {"query": {"match_all": {}}, "weight": 2.0}},
		"knn": [{"field": "vec", "query_vector": [1.0, 0.0], "k": 1, "num_candidates": 5}]
	}`), &reqKNN); err != nil {
		t.Fatalf("unmarshal knn+function_score: %v", err)
	}
	if _, err := trR62.BuildSearchPlan(&reqKNN); err != nil {
		t.Fatalf("BuildSearchPlan knn+function_score failed: %v", err)
	}

	// 5. round60_transpiler.go:L962-1047: newHDRDoubleHistogram dynamic range clamping & errors
	_, _ = newHDRDoubleHistogram(6, []float64{1.0})
	_, _ = newHDRDoubleHistogram(1, []float64{-1.0})
	if h, err := newHDRDoubleHistogram(1, []float64{1e-20, 1e20}); err != nil || h == nil {
		t.Fatalf("newHDRDoubleHistogram wide range failed: %v", err)
	}

	// 6. round63_transpiler.go:L160-169 & L550-567: IPv4-in-IPv6 CIDR & BM25 zero/blank guards
	if _, ok := BuildIPv6PrefixMaskWhereSQL("ip", "bad"); ok {
		t.Fatalf("expected false for invalid CIDR")
	}
	if sql4, ok := BuildIPv6PrefixMaskWhereSQL("ip", "10.0.0.0/8"); !ok || sql4 == "" {
		t.Fatalf("expected IPv4 CIDR mapped in BuildIPv6PrefixMaskWhereSQL")
	}
	_ = buildBM25ClauseFromColAndPatternR63("col", "   ", false, 1.2, 0.75, 1.0, "TRUE")
	_ = buildBM25ClauseFromColAndPatternR63("col", "foo", false, 1.2, 0.75, 0, "TRUE")

	// 7. transpiler_aggs.go:L4258-4261: range agg with script and missing and no field
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"r": {
				"range": {
					"script": {"source": "doc['kw'].size()"},
					"missing": 0,
					"ranges": [{"from": 0, "to": 10}]
				}
			}
		}
	}`), &req); err != nil {
		t.Fatalf("unmarshal range agg: %v", err)
	}
	if _, err := trR62.BuildSearchPlan(&req); err != nil {
		t.Fatalf("BuildSearchPlan range agg script+missing failed: %v", err)
	}

	// 8. round62_transpiler.go:L1161-1199, L1229, L1547-1609: DisallowExpensiveQueries, isWildcardFieldType, index_prefixes
	scExp := schema.CompileIndexSchema("es_db", "r79_exp", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"wc_a": {Type: "wildcard"},
			"pfx_ws": {
				Type:     "search_as_you_type",
				Analyzer: "whitespace",
			},
			"ir": {Type: "integer_range"},
		},
	})
	trExp := NewTranspiler(scExp, TranspilerOptions{DisallowExpensiveQueries: true})
	if !trExp.isWildcardFieldType("wc_*", nil) {
		t.Fatalf("expected wildcard field type match")
	}
	for _, rawReq := range []string{
		`{"post_filter":{"wildcard":{"wc_a":"*"}}}`,
		`{"rescore":[{"query":{"rescore_query":{"wildcard":{"wc_a":"*"}}}}]}`,
		`{"aggs":{"f":{"filter":{"wildcard":{"wc_a":"*"}}}}}`,
		`{"aggs":{"fs":{"filters":{"filters":{"a":{"wildcard":{"wc_a":"*"}}}}}}}`,
		`{"aggs":{"fs2":{"filters":{"filters":[{"wildcard":{"wc_a":"*"}}]}}}}`,
		`{"aggs":{"n":{"nested":{"path":"items"},"aggs":{"c":{"value_count":{"field":"wc_a"}}}}}}`,
		`{"aggs":{"f_ok":{"filter":{"match_all":{}},"aggs":{"sub":{"filter":{"wildcard":{"wc_a":"*"}}}}}}}`,
	} {
		var r esast.SearchRequest
		if err := json.Unmarshal([]byte(rawReq), &r); err == nil {
			_ = trExp.validateDisallowExpensiveQueries(&r)
		}
	}
	var aliasQ esast.Query
	_ = json.Unmarshal([]byte(`{"wildcard":{"wc_a":"*"}}`), &aliasQ)
	_ = trExp.validateDisallowExpensiveQueries(&esast.SearchRequest{AliasFilter: &aliasQ})

	// index_prefixes / SAYT whitespace CI & >20 chars & blank prefix & lambda prefix
	_, _ = trExp.compileAnalyzedFieldPrefix("pfx_ws", "Ab", true, nil)
	_, _ = trExp.compileAnalyzedFieldPrefix("pfx_ws", "abcdefghijklmnopqrstu", true, nil)
	_, _ = trExp.compileAnalyzedFieldPrefix("pfx_ws", "abcdefghijklmnopqrstu", false, nil)
	_ = trExp.compileAnalyzedTokenOrPhrasePrefixRegex("pfx_ws", scExp.Fields["pfx_ws"], "   ", false, nil)
	bArrPfx := scExp.Fields["pfx_ws"]
	bArrPfx.Kind = schema.StoragePromotedArray
	_ = trExp.compileAnalyzedTokenOrPhrasePrefixRegex("pfx_ws", bArrPfx, "ab", false, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true})

	// 9. round72_transpiler_sort_queries.go:L1023-1025, L1099, L1650-1657, L1708-1716
	_ = parseMinShouldMatch("3<50%", 2, false)
	_ = quoteValue(json.Number("bad-num"))
	_, _ = clampFloat64ToInt64RangeBoundR65(float64(math.MaxInt64)-1, true)
	_, _ = clampFloat64ToInt64RangeBoundR65(float64(math.MinInt64)+1, false)
	var qIR1, qIR2 esast.Query
	_ = json.Unmarshal([]byte(`{"range":{"ir":{"lt":10,"relation":"CONTAINS"}}}`), &qIR1)
	_ = json.Unmarshal([]byte(`{"range":{"ir":{"gt":1,"relation":"CONTAINS"}}}`), &qIR2)
	_ = trExp.CompileQuery(&qIR1, false, nil)
	_ = trExp.CompileQuery(&qIR2, false, nil)
	_ = math.Abs(1.0)
}

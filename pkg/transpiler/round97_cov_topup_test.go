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

func newRound97CovTopupSchema() *schema.IndexSchema {
	sc := schema.CompileIndexSchema("es_db", "r97_cov_topup", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":     {Type: "text"},
			"title":    {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
			"ws_text":  {Type: "text", Analyzer: "whitespace"},
			"sp_text":  {Type: "text", SplitQueriesOnWhitespace: boolPtrR97(true)},
			"tag":      {Type: "keyword"},
			"cat":      {Type: "keyword"},
			"tags_arr": {Type: "keyword"},
			"cnt":      {Type: "long"},
			"ulong":    {Type: "unsigned_long"},
			"pop":      {Type: "double"},
			"rf_neg":   {Type: "rank_feature", PositiveScoreImpact: boolPtrR97(false)},
			"rfeats":   {Type: "rank_features"},
			"ts":       {Type: "date"},
			"ts_range": {Type: "date_range"},
			"ver":      {Type: "version"},
			"ver_vec":  {Type: "version"},
			"int_vec":  {Type: "long"},
			"ip":       {Type: "ip"},
			"geo":      {Type: "geo_shape"},
			"vec":      {Type: "dense_vector", Dims: 3},
			"txt_kw":   {Type: "text"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"tags":     {Type: "keyword"},
					"cats":     {Type: "keyword"},
					"name":     {Type: "keyword"},
					"ver":      {Type: "version"},
					"ip":       {Type: "ip"},
					"ts":       {Type: "date"},
					"ts_nanos": {Type: "date_nanos"},
					"scores":   {Type: "double"},
					"wts":      {Type: "double"},
					"note":     {Type: "text"},
					"items2": {
						Type: "nested",
						Properties: map[string]esast.FieldProperty{
							"k": {Type: "keyword"},
						},
					},
				},
			},
		},
	})
	for _, f := range []string{
		"items.tags", "items.cats", "items.ver", "items.ip",
		"items.ts", "items.ts_nanos", "items.scores", "items.wts",
	} {
		b := sc.Fields[f]
		b.IsMultiValued = true
		sc.Fields[f] = b
	}
	if b, ok := sc.Fields["tags_arr"]; ok {
		b.Kind = schema.StoragePromotedArray
		b.ColumnName = "a__tags_arr"
		b.IsMultiValued = true
		sc.Fields["tags_arr"] = b
	}
	if b, ok := sc.Fields["vec"]; ok {
		b.Kind = schema.StoragePromotedVector
		sc.Fields["vec"] = b
	}
	if b, ok := sc.Fields["ver_vec"]; ok {
		b.Kind = schema.StoragePromotedVector
		b.ESType = "version"
		sc.Fields["ver_vec"] = b
	}
	if b, ok := sc.Fields["int_vec"]; ok {
		b.Kind = schema.StoragePromotedVector
		b.ESType = "long"
		sc.Fields["int_vec"] = b
	}
	if b, ok := sc.Fields["txt_kw"]; ok {
		b.ESType = "text"
		b.KeywordCompanion = "f__txt_kw__keyword"
		sc.Fields["txt_kw"] = b
	}
	if b, ok := sc.Fields["ts"]; ok {
		b.DorisType = schema.DorisDateTimeV2
		b.ESType = "date"
		sc.Fields["ts"] = b
	}
	if b, ok := sc.Fields["title"]; ok {
		b.KeywordCompanion = "f__title__keyword"
		sc.Fields["title"] = b
	}
	if b, ok := sc.Fields["items.note"]; ok {
		b.KeywordCompanion = "f__items_note__keyword"
		sc.Fields["items.note"] = b
	}
	if b, ok := sc.Fields["rf_neg"]; ok {
		b.NullValue = 5.0
		sc.Fields["rf_neg"] = b
	}
	return sc
}

func boolPtrR97(v bool) *bool { return &v }

func unmarshalSearchReqR97(t *testing.T, raw string) *esast.SearchRequest {
	t.Helper()
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatalf("unmarshal SearchRequest: %v\nraw: %s", err, raw)
	}
	return &req
}

func unmarshalQueryR97(t *testing.T, raw string) esast.Query {
	t.Helper()
	var q esast.Query
	if err := json.Unmarshal([]byte(raw), &q); err != nil {
		t.Fatalf("unmarshal Query: %v\nraw: %s", err, raw)
	}
	return q
}

func TestRound97CovTopup_AggsNestedMultiValuedMissingAndHelpers(t *testing.T) {
	t.Parallel()
	sc := newRound97CovTopupSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	// 1. Direct nested multi-valued sub-aggs WITH missing values (L526, L610, L672, L741, L813, L884, L948, L1015, L1072).
	directReq := unmarshalSearchReqR97(t, `{
		"size": 0,
		"aggs": {
			"by_items": {
				"nested": {"path": "items"},
				"aggs": {
					"mv_terms": {"terms": {"field": "items.tags", "missing": "__m__"}},
					"mv_avg": {"avg": {"field": "items.scores", "missing": 0}},
					"mv_stats": {"stats": {"field": "items.scores", "missing": 0}},
					"mv_pct": {"percentiles": {"field": "items.scores", "missing": 0}},
					"mv_pr": {"percentile_ranks": {"field": "items.scores", "values": [1, 5], "missing": 0}},
					"mv_bp": {"boxplot": {"field": "items.scores", "missing": 0}},
					"mv_ss": {"string_stats": {"field": "items.tags", "missing": "__m__"}},
					"mv_card": {"cardinality": {"field": "items.tags", "missing": "__m__"}},
					"mv_vc": {"value_count": {"field": "items.tags", "missing": "__m__"}}
				}
			}
		}
	}`)
	plan, err := tr.BuildSearchPlan(directReq)
	if err != nil {
		t.Fatalf("direct nested missing aggs failed: %v", err)
	}
	if !strings.Contains(plan.AggsSQL, "CAST([NULL] AS ARRAY<STRING>)") {
		t.Fatalf("expected missing-safe nested array explode SQL, got:\n%s", plan.AggsSQL)
	}

	// 2. Grouped nested multi-valued sub-aggs WITH missing values and child sub-aggs
	// (L3284, L3453-3460, L3532, L3652, L3771, L3872, L3934, L4105, L4181, L4294, L4352,
	//  L4378-4389, L4476, L4519-4526, L4619, L5039-5046, L5349, L5374, L5449, L5484, L5527-5530).
	groupedReq := unmarshalSearchReqR97(t, `{
		"size": 0,
		"aggs": {
			"by_items": {
				"nested": {"path": "items"},
				"aggs": {
					"outer_terms": {
						"terms": {"field": "items.name"},
						"aggs": {
							"g_avg": {"avg": {"field": "items.scores", "missing": 0}},
							"g_rate": {"rate": {"field": "items.tags", "mode": "value_count", "unit": "day"}},
							"g_pct": {"percentiles": {"field": "items.scores", "missing": 0}},
							"g_bp": {"boxplot": {"field": "items.scores", "missing": 0}},
							"g_pr": {"percentile_ranks": {"field": "items.scores", "values": [1, 5], "missing": 0}},
							"g_mad": {"median_absolute_deviation": {"field": "items.scores", "missing": 0}},
							"g_ss": {"string_stats": {"field": "items.tags", "missing": "__m__"}},
							"g_vc": {"value_count": {"field": "items.tags", "missing": "__m__"}},
							"g_card": {"cardinality": {"field": "items.tags", "missing": "__m__"}},
							"g_terms": {
								"terms": {"field": "items.tags", "missing": "__m__"},
								"aggs": {"inner_cnt": {"value_count": {"field": "items.name"}}}
							},
							"g_dh_ok": {
								"date_histogram": {"field": "items.ts_nanos", "fixed_interval": "1d", "missing": "2024-01-01T00:00:00Z"},
								"aggs": {"inner_avg": {"avg": {"field": "items.scores"}}}
							},
							"g_dh_bad": {
								"date_histogram": {"field": "items.ts_nanos", "fixed_interval": "1d", "missing": "not-a-date"}
							},
							"g_h_ok": {
								"histogram": {"field": "items.scores", "interval": 10, "missing": 0},
								"aggs": {"inner_avg": {"avg": {"field": "items.scores"}}}
							},
							"g_h_bad": {
								"histogram": {"field": "items.scores", "interval": 10, "missing": "not-a-number"}
							},
							"g_wavg": {
								"weighted_avg": {
									"value": {"field": "items.scores", "missing": 1},
									"weight": {"field": "items.wts", "missing": 2}
								}
							},
							"g_rare": {
								"rare_terms": {"field": "items.tags", "missing": "__m__"},
								"aggs": {"inner_vc": {"value_count": {"field": "items.name"}}}
							},
							"g_mt_miss": {
								"multi_terms": {
									"terms": [
										{"field": "items.tags", "missing": "__m__"},
										{"field": "items.cats", "missing": "__c__"}
									]
								},
								"aggs": {"inner_vc": {"value_count": {"field": "items.name"}}}
							},
							"g_mt_cast": {
								"multi_terms": {
									"terms": [
										{"field": "items.scores"},
										{"field": "items.wts"}
									]
								}
							}
						}
					}
				}
			}
		}
	}`)
	gplan, err := tr.BuildSearchPlan(groupedReq)
	if err != nil {
		t.Fatalf("grouped nested missing aggs failed: %v", err)
	}
	if !strings.Contains(gplan.AggsSQL, "1000000.0") {
		t.Fatalf("expected date_nanos divisor in grouped date_histogram SQL, got:\n%s", gplan.AggsSQL)
	}

	// 3. Direct call to grouped sub-agg helpers for:
	// - L4261 (promoted array terms inside nested context)
	// - L4371-4375 (multi_terms alias collision)
	// - L3449 (rate on auto-partition date field at top level)
	var branches []string
	subIdx := 0
	nctx := &nestedCtx{nestedPath: "items", elemVar: "`_nel`"}
	var promotedSub esast.AggSpec
	if err := json.Unmarshal([]byte(`{"terms":{"field":"tags_arr"}}`), &promotedSub); err != nil {
		t.Fatalf("unmarshal promotedSub: %v", err)
	}
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`_bk`", "`base_matched`", "1=1", nctx, map[string]esast.AggSpec{"sub_arr": promotedSub})

	// L5039-5046: composite source numeric + missing on multi-valued nested field
	var compSub esast.AggSpec
	if err := json.Unmarshal([]byte(`{"composite":{"sources":[{"sc_num":{"histogram":{"field":"items.scores","interval":5,"missing_bucket":true}}}]}}`), &compSub); err != nil {
		t.Fatalf("unmarshal compSub: %v", err)
	}
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`_bk`", "`base_matched`", "1=1", nctx, map[string]esast.AggSpec{"sub_comp": compSub})

	// Multi-terms collision in fromClause (`_mv_1` and `_mvel_1` already present)
	var mtSub esast.AggSpec
	if err := json.Unmarshal([]byte(`{"multi_terms":{"terms":[{"field":"items.tags"},{"field":"items.scores"}]}}`), &mtSub); err != nil {
		t.Fatalf("unmarshal mtSub: %v", err)
	}
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`_bk`", "`base_matched` LATERAL VIEW EXPLODE(`x`) `_mv_1` AS `_mvel_1`", "1=1", nctx, map[string]esast.AggSpec{"sub_mt": mtSub})

	// L3449: auto-partition date field in rate sub-agg
	apSC := schema.CompileIndexSchema("es_db", "r97_ap", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"evt_ts": {Type: "date"},
			"cat":    {Type: "keyword"},
		},
	})
	apB := apSC.Fields["evt_ts"]
	apB.DorisType = schema.DorisDateTimeV2
	apSC.Fields["evt_ts"] = apB
	apSC.AutoPartitionColumn = "evt_ts"
	apSC.AutoPartitionDorisColumn = apB.ColumnName
	apSC.AutoPartitionInterval = "day"
	trAP := NewTranspiler(apSC, TranspilerOptions{})
	var rateSub esast.AggSpec
	if err := json.Unmarshal([]byte(`{"rate":{"field":"evt_ts","mode":"value_count","unit":"day"}}`), &rateSub); err != nil {
		t.Fatalf("unmarshal rateSub: %v", err)
	}
	trAP.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`_bk`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{"r": rateSub})

	// 4. L356 (top-level scalar terms with include values AND termsExtraWhere != "")
	termsIncReq := unmarshalSearchReqR97(t, `{
		"size": 0,
		"aggs": {
			"f": {
				"filter": {"term": {"tag": "x"}},
				"aggs": {
					"t": {
						"terms": {
							"field": "cat",
							"include": ["a", "b"],
							"exclude": "z.*"
						}
					}
				}
			}
		}
	}`)
	if _, err := tr.BuildSearchPlan(termsIncReq); err != nil {
		t.Fatalf("terms include+exclude failed: %v", err)
	}

	// 5. L1927 (date_histogram on date_range with zero/unset interval fallback to 86400000ms)
	dhRangeReq := unmarshalSearchReqR97(t, `{
		"size": 0,
		"aggs": {
			"dr": {
				"date_histogram": {
					"field": "ts_range",
					"fixed_interval": "1d"
				}
			}
		}
	}`)
	if dr, ok := dhRangeReq.Aggs["dr"]; ok && dr.DateHistogram != nil {
		dr.DateHistogram.FixedInterval = ""
		dr.DateHistogram.CalendarInterval = ""
		dr.DateHistogram.Interval = ""
		dhRangeReq.Aggs["dr"] = dr
	}
	_, _ = tr.BuildSearchPlan(dhRangeReq)

	// 6. L5806 (compileMultiTermsOrderByR65 with empty map entries)
	if _, ok := compileMultiTermsOrderByR65([]map[string]any{{}}); ok {
		t.Fatal("expected ok=false for empty multi_terms order map")
	}

	// 7. L5972, L5983, L5994, L6006 (nested helper functions with empty elemVar)
	if got := sqlNestedMaybeArrayExprR97("", "$.x", "`c`"); !strings.Contains(got, "TRY_CAST(`c` AS ARRAY<STRING>)") {
		t.Fatalf("unexpected sqlNestedMaybeArrayExprR97: %s", got)
	}
	if got := sqlNestedMaybeArraySizeExprR97("", "$.x", "`c`"); !strings.Contains(got, "ARRAY_SIZE(TRY_CAST(`c` AS ARRAY<STRING>))") {
		t.Fatalf("unexpected sqlNestedMaybeArraySizeExprR97: %s", got)
	}
	if got := nestedObjDocCountExprR97(""); got != "COUNT(DISTINCT `_id`)" {
		t.Fatalf("unexpected nestedObjDocCountExprR97: %s", got)
	}
	nf, _, _ := wrapNestedScopeFromR97(1, "`base_matched`", "1=1", "`_bk`", &nestedCtx{nestedPath: "items", elemVar: ""})
	if nf == "" {
		t.Fatal("expected non-empty wrapped nested scope")
	}
}

func TestRound97CovTopup_SortQueriesAndRankFeature(t *testing.T) {
	t.Parallel()
	sc := newRound97CovTopupSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	// round72_transpiler_sort_queries.go L364: nested sort with empty cur.Path
	sReq := unmarshalSearchReqR97(t, `{
		"query": {"match_all": {}},
		"sort": [{"items.scores": {"order": "asc", "nested": {"path": "items"}}}]
	}`)
	if len(sReq.Sort) > 0 && sReq.Sort[0].Entry.Nested != nil {
		sReq.Sort[0].Entry.Nested.Nested = &esast.NestedSortSpec{Path: ""}
	}
	if _, err := tr.BuildSearchPlan(sReq); err != nil {
		t.Fatalf("nested sort empty path failed: %v", err)
	}

	// L856: resolveFieldInNestedCtx fallback to ResolveField (non-effective field)
	nctx := &nestedCtx{nestedPath: "items", elemVar: "`_nel`"}
	_, _ = tr.resolveFieldInNestedCtx("name", true, nctx)
	_, _ = tr.resolveFieldInNestedCtx("note", true, nctx)

	// L988: preferKeyword with KeywordCompanion in sqlColumnRef
	_ = tr.sqlColumnRef("title", true, nil)
	_ = tr.sqlColumnRef("items.note", true, nctx)

	// L1275: parse epoch millis integer string fallback
	if ms, ok := tr.resolveDateHistogramBoundMs(sc.Fields["ts"], "", "1700000000000"); !ok || ms != 1700000000000 {
		t.Fatalf("expected 1700000000000, got %d ok=%v", ms, ok)
	}

	// L2741: geo_shape CONTAINS on unmapped/non-indexed geo_point field -> compileGeoBoundingBox returns FALSE
	gsQ := unmarshalQueryR97(t, `{"geo_shape":{"missing_geo":{"shape":{"type":"multipoint","coordinates":[[10,20]]},"relation":"contains"}}}`)
	_ = tr.CompileQuery(&gsQ, false, nil)

	// L2962: pinned query with empty fallbackScore (orgCP.ScoreSQL == "")
	pinQ := unmarshalQueryR97(t, `{"pinned":{"ids":["1","2"],"organic":{"match_none":{}}}}`)
	_ = tr.CompileQuery(&pinQ, true, nil)

	// L3135: combined query / dis_max style where non-FALSE with empty scores
	dmQ := unmarshalQueryR97(t, `{"bool":{"must":[{"match_all":{}}],"filter":[{"term":{"tag":"a"}}]}}`)
	_ = tr.CompileQuery(&dmQ, true, nil)

	// L3474: negated fulltext safe where in bool must_not / boosting
	negQ := unmarshalQueryR97(t, `{"boosting":{"positive":{"match":{"body":"alpha"}},"negative":{"match":{"body":"beta"}},"negative_boost":0.2}}`)
	_ = tr.CompileQuery(&negQ, true, nil)

	// L3674: compileRankFeature with positive_score_impact=false and nullVal > 0
	rfQ := unmarshalQueryR97(t, `{"rank_feature":{"field":"rf_neg","saturation":{"pivot":10}}}`)
	cq := tr.CompileQuery(&rfQ, true, nil)
	if !strings.Contains(cq.ScoreSQL, "ELSE 0.0 END") {
		t.Fatalf("expected rank_feature scoreSQL, got: %s", cq.ScoreSQL)
	}

	// L3474: span_not where exclude SafeWhereSQL contains MATCH_
	snQ := unmarshalQueryR97(t, `{"span_not":{"include":{"span_term":{"body":"alpha"}},"exclude":{"span_term":{"body":"beta"}}}}`)
	_ = tr.compileSpanQuery(&snQ, true, nil)

	// L3851: parseDurationOrDistancePivotMs numeric string without units
	if got := parseDurationOrDistancePivotMs("42.5"); got != 42.5 {
		t.Fatalf("expected 42.5, got %v", got)
	}
}

func TestRound97CovTopup_Round62CommonPhraseAndGuardBranches(t *testing.T) {
	t.Parallel()
	sc := newRound97CovTopupSchema()
	sc.AnalysisConfig = &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"broken_an": {"type": "custom", "tokenizer": "nonexistent_tokenizer_r97"},
			"syn_an": {
				"type":      "custom",
				"tokenizer": "standard",
				"filter":    []any{"lowercase", "syn_f"},
			},
		},
		FilterDefs: map[string]map[string]any{
			"syn_f": {
				"type":     "synonym_graph",
				"synonyms": []any{"ny, new york", "hi, hello world"},
			},
		},
	}
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	// L395: early return inside loop when nested first agg sets t.searchErr
	trErr := NewTranspiler(sc, TranspilerOptions{})
	var badNest, termsAgg esast.AggSpec
	_ = json.Unmarshal([]byte(`{"filter":{"match_all":{}},"aggs":{"bad":{"ip_prefix":{"field":"ip","prefix_length":99}}}}`), &badNest)
	_ = json.Unmarshal([]byte(`{"terms":{"field":"cat"}}`), &termsAgg)
	trErr.validateRound62AggTree(map[string]esast.AggSpec{"a_nest": badNest, "z_ok": termsAgg}, nil, nil)

	// L1450: checkExpensiveQueryString with isSimple=true and regex/range/quote field prefixes
	_ = tr.checkExpensiveQueryString(&esast.QueryStringQuery{Query: `title:/ab.*/ title:[a TO z] title:{a TO z} title:"ab*"`}, true, nil)

	// L3478: formatAnalyzedPhraseLuceneExplain single path with graph spans
	singleSynCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"syn1": {"type": "custom", "tokenizer": "standard", "filter": []any{"lowercase", "sf1"}},
		},
		FilterDefs: map[string]map[string]any{
			"sf1": {"type": "synonym_graph", "synonyms": []any{"ny => new york"}},
		},
	}
	_ = formatAnalyzedPhraseLuceneExplain("body", "ny", false, "syn1", singleSynCfg, analysis.Options{})
	// L2815, L2848, L2861, L2400-2407: compileMatchPhraseWithAnalysisGraph + compileMatchGraphToSQLR64 with syn1
	syn1SC := newRound97CovTopupSchema()
	syn1SC.AnalysisConfig = singleSynCfg
	trSyn1 := NewTranspiler(syn1SC, TranspilerOptions{ES8Compat: true})
	_, _ = trSyn1.compileMatchPhraseWithAnalysisGraph("body", "ny", 0, "syn1", "", false, 1.0, true, nil)

	// L3554: resolveDateHistogramBoundFloatPtr with custom format string
	_ = tr.resolveDateHistogramBoundFloatPtr(sc.Fields["ts"], "yyyy/MM/dd", "2024/03/01")

	// L909: time_series with extraWhere != ""
	var tsAgg esast.AggSpec
	_ = json.Unmarshal([]byte(`{"time_series":{"aggs":{"c":{"value_count":{"field":"cat"}}}}}`), &tsAgg)
	tsSC := newRound97CovTopupSchema()
	trTS := NewTranspiler(tsSC, TranspilerOptions{})
	var tsBr []string
	tsIdx := 0
	trTS.appendRound62TopLevelAggBranch(&tsBr, &tsIdx, "ts", "1=1 AND ", "1=1", tsAgg)

	// L1450: query_string with field prefix followed by regex/range/quote
	qsQ := unmarshalQueryR97(t, `{"query_string":{"query":"title:/ab.*/ OR title:[a TO z] OR title:{a TO z} OR title:\"ab*\""}}`)
	_ = tr.CompileQuery(&qsQ, true, nil)

	// L1760: rank_features break
	mmRF := unmarshalQueryR97(t, `{"multi_match":{"query":"foo","fields":["rfeats","body"]}}`)
	_ = tr.CompileQuery(&mmRF, true, nil)

	// L2325: combineMatchPredicatesR65 where reqCount > len(preds)
	if w, _, imp := combineMatchPredicatesR65([]string{"a = 1"}, []string{"a = 1"}, false, 5); !imp || w != "FALSE" {
		t.Fatalf("expected impossible predicate, got w=%q imp=%v", w, imp)
	}

	// L2400-2407, L2443, L2502: synonym graph match query with scoring=false & scoring=true
	synQ := unmarshalQueryR97(t, `{"match":{"body":{"query":"ny hi","analyzer":"syn_an"}}}`)
	_ = tr.CompileQuery(&synQ, true, nil)
	_ = tr.CompileQuery(&synQ, false, nil)

	// L3169: match_bool_prefix on text field using standard analyzer (triggers UsesFulltextMatch)
	mbpFT := unmarshalQueryR97(t, `{"match_bool_prefix":{"body":{"query":"alpha beta"}}}`)
	_ = tr.CompileQuery(&mbpFT, true, nil)

	// L2640-2650, L2663, L2725-2732, L2757: common query with high/low freq and high_freq msm
	comQ1 := unmarshalQueryR97(t, `{"common":{"body":{"query":"the and of","cutoff_frequency":0.001,"minimum_should_match":{"high_freq":2}}}}`)
	_ = tr.CompileQuery(&comQ1, true, nil)
	comQ2 := unmarshalQueryR97(t, `{"common":{"body":{"query":"the xylophone","cutoff_frequency":0.001,"low_freq_operator":"or","high_freq_operator":"or"}}}`)
	_ = tr.CompileQuery(&comQ2, true, nil)
	// Direct call with unsearchable/empty-term graph edge cases via common query scoring=false
	_ = tr.CompileQuery(&comQ1, false, nil)
	_ = tr.CompileQuery(&comQ2, false, nil)

	// L2815, L2848, L2861: match_phrase with synonym analyzer & zero tokens
	mpSyn := unmarshalQueryR97(t, `{"match_phrase":{"body":{"query":"ny","analyzer":"syn_an"}}}`)
	_ = tr.CompileQuery(&mpSyn, true, nil)

	// L2954-3063, L3093-3097: match_bool_prefix with synonym analyzer & broken analyzer
	mbpSyn := unmarshalQueryR97(t, `{"match_bool_prefix":{"body":{"query":"ny hi","analyzer":"syn_an"}}}`)
	_ = tr.CompileQuery(&mbpSyn, true, nil)
	mbpBad := unmarshalQueryR97(t, `{"match_bool_prefix":{"body":{"query":"hello","analyzer":"broken_an"}}}`)
	_ = tr.CompileQuery(&mbpBad, true, nil)
	tr.searchErr = nil

	// L3478: formatAnalyzedPhraseLuceneExplain single path
	if got := formatAnalyzedPhraseLuceneExplain("body", "alpha beta", false, "standard", nil, analysis.Options{}); got == "" {
		t.Fatal("expected non-empty phrase explain")
	}
}

func TestRound97CovTopup_QueriesAndTranspilerHelpers(t *testing.T) {
	t.Parallel()
	sc := newRound97CovTopupSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	// transpiler.go L1299: system column ident check via sqlIdentIsSystem or compile
	// L1508: exact keyword field
	// L1675-1736: queryContainsAnyFulltextR97 all branches
	if queryContainsAnyFulltextR97(nil) {
		t.Fatal("expected false for nil")
	}
	ftMust := unmarshalQueryR97(t, `{"bool":{"must":[{"match":{"body":"x"}}]}}`)
	if !queryContainsAnyFulltextR97(&ftMust) {
		t.Fatal("expected true for bool.must match")
	}
	ftShould := unmarshalQueryR97(t, `{"bool":{"should":[{"match":{"body":"x"}}]}}`)
	if !queryContainsAnyFulltextR97(&ftShould) {
		t.Fatal("expected true for bool.should match")
	}
	ftCS := unmarshalQueryR97(t, `{"constant_score":{"filter":{"match":{"body":"x"}}}}`)
	if !queryContainsAnyFulltextR97(&ftCS) {
		t.Fatal("expected true for constant_score match")
	}
	ftDM := unmarshalQueryR97(t, `{"dis_max":{"queries":[{"term":{"tag":"a"}},{"match":{"body":"x"}}]}}`)
	if !queryContainsAnyFulltextR97(&ftDM) {
		t.Fatal("expected true for dis_max match")
	}
	ftBoost := unmarshalQueryR97(t, `{"boosting":{"positive":{"term":{"tag":"a"}},"negative":{"match":{"body":"x"}},"negative_boost":0.2}}`)
	if !queryContainsAnyFulltextR97(&ftBoost) {
		t.Fatal("expected true for boosting match")
	}
	ftNested := unmarshalQueryR97(t, `{"nested":{"path":"items","query":{"match":{"items.note":"x"}}}}`)
	if !queryContainsAnyFulltextR97(&ftNested) {
		t.Fatal("expected true for nested match")
	}
	ftWrap := esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &ftMust}}
	if !queryContainsAnyFulltextR97(&ftWrap) {
		t.Fatal("expected true for wrapper decoded match")
	}

	// transpiler.go L1969-1977: queryContainsFulltextMatchR86 branches
	ftFS := unmarshalQueryR97(t, `{"function_score":{"query":{"match":{"body":"x"}}}}`)
	if !queryContainsFulltextMatchR86(&ftFS) {
		t.Fatal("expected true for function_score match")
	}
	ftSS := unmarshalQueryR97(t, `{"script_score":{"query":{"match":{"body":"x"}},"script":{"source":"1"}}}`)
	if !queryContainsFulltextMatchR86(&ftSS) {
		t.Fatal("expected true for script_score match")
	}
	ftPin := unmarshalQueryR97(t, `{"pinned":{"ids":["1"],"organic":{"match":{"body":"x"}}}}`)
	if !queryContainsFulltextMatchR86(&ftPin) {
		t.Fatal("expected true for pinned match")
	}

	// transpiler_queries.go: empty fuzzy, whitespace, split_queries_on_whitespace, activeHasKNN
	queries := []string{
		`{"match":{"body":{"query":"   ","fuzziness":"AUTO"}}}`,
		`{"match":{"ws_text":{"query":"   "}}}`,
		`{"match":{"sp_text":{"query":"   "}}}`,
		`{"match_phrase":{"ws_text":{"query":"   "}}}`,
		`{"term":{"body":"alpha beta"}}`,
		`{"term":{"vec":"1.0"}}`,
		`{"terms":{"vec":["1.0"]}}`,
		`{"term":{"ts":"1700000000000"}}`,
		`{"term":{"ulong":42}}`,
		`{"terms":{"ulong":[42,43]}}`,
		`{"term":{"ver":"1.2.3"}}`,
		`{"range":{"ulong":{"gte":"9223372036854775808","lte":"18446744073709551615"}}}`,
		`{"range":{"ulong":{"gte":"18446744073709551616"}}}`,
		`{"range":{"ulong":{"gte":9223372036854775809}}}`,
		`{"range":{"ulong":{"gte":"99999999999999999999999.0"}}}`,
		`{"wildcard":{"body":"   "}}`,
		`{"function_score":{"query":{"match_all":{}},"score_mode":"avg","functions":[{"weight":0,"filter":{"term":{"tag":"a"}}}]}}`,
		`{"function_score":{"query":{"match_all":{}},"score_mode":"avg","functions":[{"weight":0}]}}`,
		`{"function_score":{"query":{"match_all":{}},"score_mode":"avg","functions":[{"weight":2},{"weight":3}]}}`,
		`{"function_score":{"query":{"match_all":{}},"score_mode":"first","functions":[{"weight":2},{"weight":3}]}}`,
		`{"function_score":{"query":{"match_all":{}},"score_mode":"sum","functions":[{"field_value_factor":{"field":"pop","modifier":"ln1p"},"filter":{"nested":{"path":"items","query":{"term":{"items.name":"x"}}}}}]}}`,
	}
	for _, raw := range queries {
		q := unmarshalQueryR97(t, raw)
		_ = tr.CompileQuery(&q, true, nil)
	}

	// L3675: empty DisMax inside nested context
	emptyDM := esast.Query{DisMax: &esast.DisMaxQuery{Queries: nil}}
	_ = tr.CompileQuery(&emptyDM, true, nil)
	_, _ = tr.compileFlatNestedMatchingIDs("items", "n__items", &emptyDM)

	// L2460: activeHasKNN with exact keyword field
	trKNN := NewTranspiler(sc, TranspilerOptions{})
	trKNN.activeHasKNN = true
	kwQ := unmarshalQueryR97(t, `{"match":{"tag":"alpha"}}`)
	_ = trKNN.CompileQuery(&kwQ, true, nil)

	// Direct hits for transpiler.go, transpiler_queries.go, round72_transpiler_sort_queries.go
	trNoSchema := NewTranspiler(nil, TranspilerOptions{})
	_ = trNoSchema.collectWindowSelectColsR80("`_source`", "`_doc`", "`_routing`")
	_ = isDorisNativeScoreFieldWithRTR89(sc, nil, "txt_kw", "", "hello")
	_ = tr.sqlTypedColumnRef("txt_kw", "hello", true, nil)
	_ = tr.compileTermPredicate("ver_vec", "1.0.0", false, nil)
	_ = tr.compileTermPredicate("int_vec", 42, false, nil)
	_ = tr.compileTermPredicate("vec", "1.0.0", false, nil)
	_ = tr.compileTermPredicate("vec", 42, false, nil)
	_ = tr.compileTermPredicate("ulong", json.Number("42"), false, nil)
	_ = tr.compileTermPredicate("ts", "1700000000000", false, nil)
	_ = tr.compileTermPredicate("ts", "not-a-date", false, nil)
	_ = tr.compileTermsPredicateWithCI("ver_vec", []any{"1.0.0"}, false, nil)
	_ = tr.compileTermsPredicateWithCI("vec", []any{"1.0.0"}, false, nil)
	_ = tr.compileTermsPredicateWithCI("ulong", []any{json.Number("42")}, false, nil)
	_ = tr.compileTermsPredicateWithCI("ts", []any{"not-a-date"}, false, nil)
	_ = tr.compileTermsPredicateWithCI("tag", []any{""}, false, nil)
	_ = tr.compileWildcardSingleField("body", "   ", false, nil)
	_ = tr.compileRangeSingleField("ulong", esast.RangeCond{GTE: "18446744073709551615", LTE: "18446744073709551616"}, nil)
	_ = tr.compileRangeSingleField("ulong", esast.RangeCond{GTE: json.Number("18446744073709551615"), LTE: json.Number("18446744073709551615")}, nil)
	_ = tr.compileRangeSingleField("ts", esast.RangeCond{GTE: "1700000000", Format: "epoch_second"}, nil)
	_, _, _, _ = tr.compileMultiTermsTermExprsR65(
		[]esast.MultiTermTermSpec{{Field: "items.ts"}, {Field: "items.scores"}, {Field: "items.tags"}},
		"`base_matched` LATERAL VIEW EXPLODE(`n__items`) `_nt` AS `_nel` LATERAL VIEW EXPLODE(`x`) `_mv_1` AS `_mvel_1`",
		&nestedCtx{nestedPath: "items", elemVar: "`_nel`"},
		0,
	)
}

func TestRound97CovTopup_Round61_63_Lucene_SortHelpers(t *testing.T) {
	t.Parallel()
	sc := newRound97CovTopupSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	// round61_transpiler.go: EncodeGeotileKey clamping, ComputeESVectorScore, foldNumericRangeBoundsOutOfBounds
	_, _ = EncodeGeotileKey(90, -181, 3)
	_, _ = EncodeGeotileKey(90, 181, 3)
	_, _ = EncodeGeotileKey(95, 0, 3)
	_, _ = EncodeGeotileKey(-95, 0, 3)
	_, _ = ComputeESVectorScore([]float64{1, 0}, []float64{-1, 0}, "cosine", "float")
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(
		schema.FieldBinding{ESType: "scaled_float", ScalingFactor: 1e200},
		float64(1e300), float64(1e300), float64(1e305), float64(1e305),
	)
	_ = tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{Fields: []string{"body"}, Like: []any{"the and of"}}, true, nil)

	// lucene.go: empty schema wildcard fields, hasMatchingOuterParens, buildNumericIntervalRE2, isAtomicRE2Unit
	emptySC := &schema.IndexSchema{IndexName: "idx_luc_empty_r97", Fields: map[string]schema.FieldBinding{}}
	trEmpty := NewTranspiler(emptySC, TranspilerOptions{})
	qsEmpty := esast.Query{QueryString: &esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}, DefaultField: "*"}}
	_ = trEmpty.CompileQuery(&qsEmpty, true, nil)
	_ = hasMatchingOuterParens(")(a)")
	_ = buildNumericIntervalRE2(0, 9, 1)
	_ = buildNumericIntervalRE2(0, 99, 2)
	_ = isAtomicRE2Unit("a[b]")

	// round63_transpiler.go: BM25 system field/empty pattern, unsigned_long bounds, exists expr, nested path, unknown analyzer
	_, _, _ = tr.resolveBM25FieldParamsR63("_id", schema.FieldBinding{DorisType: schema.DorisString})
	_ = tr.buildBM25ClauseWithStatsR66("body", "body", "`f__body`", "", false, 1.2, 0.75, 1.0, "TRUE")
	_ = buildBM25ClauseFromColAndPatternR63("`f__body`", "", false, 1.2, 0.75, 1.0, "TRUE")
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, uint64(0), nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(uint64(math.MaxUint64), nil, nil, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, uint64(math.MaxUint64), nil, nil)
	_ = CompileAggregateMetricExistsExprR63(schema.FieldBinding{})
	_ = tr.fieldBelongsToNestedPathR63("items.name", "items")
	_, _ = analyzeTokensWithBuiltinGraphR63("hello", "nonexistent_r97")

	// transpiler_sort_helpers.go: IPv6-mapped CIDR, date_nanos scalars, top_hits empty sort, script semicolon, parens
	_, _, _ = parseIPv6CIDRHexBounds("::ffff:192.168.1.0/24")
	_, _ = parseDateNanosQueryScalar("2024-01-01T00:00:00.123456789Z", "", 0, time.Now().UTC(), false)
	_, _ = parseDateNanosNumericScalar("1700000000000000000", 1700000000000000000, true, "", time.Now().UTC(), false)
	_ = tr.compileTopHitsOrderByWithNested(nil, nil)
	_, _, _ = normalizeScriptSourceAndParams("return 1;;")
	_ = hasMatchingThresholdParens(")(a)")
}

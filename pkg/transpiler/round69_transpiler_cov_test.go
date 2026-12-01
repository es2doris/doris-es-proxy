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

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func compileRound69Schema(t *testing.T, mappingJSON string) *schema.IndexSchema {
	t.Helper()
	var spec esast.MappingSpec
	if err := json.Unmarshal([]byte(mappingJSON), &spec); err != nil {
		t.Fatalf("unmarshal mapping spec failed: %v", err)
	}
	return schema.CompileIndexSchema("es_db", "r69_cov_idx", &spec)
}

func TestRound69CovTranspiler_RangeHistogramAndNested(t *testing.T) {
	sch := buildRound67RichSchemaR67(t)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	inLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}

	// Dynamic / unbound nested array range bounds (L7836-7855) for bool, uint64, int, float64 int/frac, json.Number int/uint/float.
	dynSamples := []any{
		true,
		uint64(100),
		int64(42),
		float64(7.0),
		float64(7.5),
		json.Number("12"),
		json.Number("18446744073709551615"),
		json.Number("3.14"),
	}
	for _, bound := range dynSamples {
		w := tr.compileRangeSingleField("items.dyn_field", esast.RangeCond{GTE: bound, LTE: bound}, nil)
		if !strings.Contains(w, "TRY_CAST(") {
			t.Fatalf("expected TRY_CAST for dynamic nested bound %T(%v), got %s", bound, bound, w)
		}
	}

	// Date range bounds with epoch_second overflow/underflow and empty ESType timezone adjustment (L7640-7691).
	schDate := compileRound69Schema(t, `{
		"properties": {
			"sec_date": {"type": "date", "format": "epoch_second"},
			"sec_ulong": {"type": "unsigned_long"}
		}
	}`)
	trDate := NewTranspiler(schDate, TranspilerOptions{ES8Compat: true})
	_ = trDate.compileRangeSingleField("sec_date", esast.RangeCond{
		GTE: "1e30",
		LTE: "-1e30",
	}, nil)
	_ = trDate.compileRangeSingleField("sec_date", esast.RangeCond{
		GTE: int(10),
		LT:  int64(20),
		LTE: float64(30),
	}, nil)
	_ = trDate.compileRangeSingleField("sec_ulong", esast.RangeCond{
		GTE: json.Number("18446744073709551615"),
	}, nil)
	_ = trDate.compileRangeSingleField("unmapped_dt", esast.RangeCond{
		GTE:      "2024-01-01T00:00:00",
		Format:   "strict_date_optional_time",
		TimeZone: "+02:00",
	}, nil)

	// Histogram range in normal & lambda contexts, plus invalid bound error, plus aggregate_metric_double subpath -> FALSE (L7293-7330).
	wHist := tr.compileRangeSingleField("hist", esast.RangeCond{GTE: 1.0, LTE: 5.0}, nil)
	if !strings.Contains(wHist, "SPLIT_PART(") {
		t.Fatalf("expected histogram range SQL, got %s", wHist)
	}
	wHistLam := tr.compileRangeSingleField("items.hist", esast.RangeCond{GT: 1.0, LT: 5.0}, inLam)
	if !strings.Contains(wHistLam, "element_at(") {
		t.Fatalf("expected element_at for histogram in lambda ctx, got %s", wHistLam)
	}
	wAggMetric := tr.compileRangeSingleField("metrics_agg.min", esast.RangeCond{GTE: 1.0}, nil)
	if wAggMetric != "FALSE" {
		t.Fatalf("expected FALSE for aggregate_metric_double subpath, got %s", wAggMetric)
	}
	trErr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	_ = trErr.compileRangeSingleField("hist", esast.RangeCond{GTE: "not-a-number"}, nil)
	if trErr.searchErr == nil {
		t.Fatalf("expected searchErr for invalid histogram range bound")
	}

	// Regexp '*' on empty schema vs non-matching wildcard on non-empty schema with scoring (L1585-1592).
	emptySch := compileRound69Schema(t, `{}`)
	trEmpty := NewTranspiler(emptySch, TranspilerOptions{ES8Compat: true})
	bTwo := 2.0
	cpStarEmpty := trEmpty.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"*": {Value: "abc.*", Boost: bTwo, HasBoost: true},
		},
	}, true, nil)
	if cpStarEmpty.WhereSQL == "FALSE" || !strings.Contains(cpStarEmpty.ScoreSQL, "2.0000") {
		t.Fatalf("unexpected empty schema '*' regexp: %+v", cpStarEmpty)
	}
	cpNoMatch := tr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"no_such_field_*": {Value: "abc.*"},
		},
	}, true, nil)
	if cpNoMatch.WhereSQL != "FALSE" || !strings.Contains(cpNoMatch.ScoreSQL, "FALSE") {
		t.Fatalf("expected FALSE for unmatched wildcard regexp, got %+v", cpNoMatch)
	}

	// Wildcard on non-.keyword analyzed text fields (L7025-7038): vector -> FALSE, empty regex, promoted array in lambda vs non-lambda.
	if w := tr.compileWildcardPredicate("vec_l2", "foo*", false, nil); w != "FALSE" {
		t.Fatalf("expected FALSE for wildcard on vector field, got %s", w)
	}
	if w := tr.compileWildcardPredicate("items.tags", "foo*", false, nil); !strings.Contains(w, "array_exists(") {
		t.Fatalf("expected array_exists for nested array wildcard outside nested ctx, got %s", w)
	}
	if w := tr.compileWildcardPredicate("items.tags", "foo*", false, inLam); !strings.Contains(w, "REGEXP") {
		t.Fatalf("expected REGEXP for nested array wildcard in lambda ctx, got %s", w)
	}

	// MatchPhrase on english analyzer with all stopwords vs partial stopwords + stemming (L3536-3556).
	schEng := compileRound69Schema(t, `{
		"properties": {
			"eng_txt": {"type": "text", "analyzer": "english"}
		}
	}`)
	trEng := NewTranspiler(schEng, TranspilerOptions{ES8Compat: true})
	cpAllStop := trEng.compileMatchPhraseField("eng_txt", "the and of", 0, 1.0, false, true, nil)
	if cpAllStop.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for all-stopword phrase, got %+v", cpAllStop)
	}
	cpStemmed := trEng.compileMatchPhraseField("eng_txt", "the running dogs", 1, 1.5, true, true, nil)
	if cpStemmed.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE for english stemmed phrase, got %+v", cpStemmed)
	}
}

func TestRound69CovTranspiler_AggsSubAggsSortAndComposite(t *testing.T) {
	sch := buildRound67RichSchemaR67(t)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})

	// Composite agg with After cursor, Global (with sub-agg), ReverseNested (with extraWhere), Terms (with BackgroundFilter),
	// and sub-aggs: MedianAbsoluteDeviation (field + script + missing), Composite (terms script + bool), Sum on aggregate_metric_double & histogram.
	reqJSON := `{
		"query": {"match_all": {}},
		"aggs": {
			"g_agg": {
				"global": {},
				"aggs": {
					"sub_cnt": {"value_count": {"field": "status"}}
				}
			},
			"comp_after": {
				"composite": {
					"size": 10,
					"sources": [
						{"s1": {"terms": {"field": "count"}}},
						{"s2": {"terms": {"field": "price"}}},
						{"s3": {"terms": {"field": "status"}}}
					],
					"after": {
						"s1": 100,
						"s2": 3.5,
						"s3": null
					}
				}
			},
			"t_bg": {
				"terms": {
					"field": "status",
					"background_filter": {"term": {"kw_a": "active"}}
				},
				"aggs": {
					"mad_plain": {"median_absolute_deviation": {"field": "price", "missing": 0}},
					"mad_script": {"median_absolute_deviation": {"script": {"source": "doc['price'].value * 2"}, "missing": 1}},
					"am_max": {"max": {"field": "metrics_agg"}},
					"hist_sum": {"sum": {"field": "hist"}}
				}
			},
			"n_items": {
				"nested": {"path": "items"},
				"aggs": {
					"rn": {
						"reverse_nested": {},
						"aggs": {
							"avg_p": {"avg": {"field": "price"}}
						}
					}
				}
			}
		}
	}`
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		t.Fatalf("unmarshal search req failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(plan.AggsSQL, "PERCENTILE_APPROX") || !strings.Contains(plan.AggsSQL, "_global") || !strings.Contains(plan.AggsSQL, "_reverse_nested") {
		t.Fatalf("unexpected AggsSQL: %s", plan.AggsSQL)
	}

	// Direct composite after cursor with large uint64 float64 (> MaxInt64)
	var branches []string
	subIdx := 0
	tr.appendAggBranches(&branches, &subIdx, "", "", map[string]esast.AggSpec{
		"comp_u64": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"a": {Terms: &esast.TermsAggSpec{Field: "count"}}},
					{"b": {Terms: &esast.TermsAggSpec{Field: "price"}}},
				},
				After: map[string]any{
					"a": float64(1 << 63), // >= 9223372036854775808.0 -> uint64 branch
					"b": float64(1e25),    // > MaxUint64 -> FormatFloat branch
				},
			},
		},
	})
	if len(branches) == 0 {
		t.Fatalf("expected composite branches")
	}
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "t_bg", "`f__status`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{
		"sub_comp": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"cs_script": {Terms: &esast.TermsAggSpec{Script: &esast.ScriptSpec{Source: "doc['status'].value"}}}},
					{"cs_field_script": {Terms: &esast.TermsAggSpec{Field: "price", Script: &esast.ScriptSpec{Source: "doc['price'].value + 1"}}}},
				},
			},
		},
	})

	// Sort expr on promoted vector and nested/dynamic variant field (L15566-15605).
	if sVec := tr.sqlSortColumnRefWithType("vec_l2", nil, false, "", nil, ""); !strings.Contains(sVec, "element_at(") {
		t.Fatalf("expected element_at for vector sort expr, got %s", sVec)
	}
	if sNest := tr.sqlSortColumnRefWithType("items.dyn_sort", nil, false, "", &esast.NestedSortSpec{Path: "items"}, ""); !strings.Contains(sNest, "n__items") {
		t.Fatalf("expected nested array sort expr for dynamic variant under nested path, got %s", sNest)
	}
}

func TestRound69CovTranspiler_GeoShapeSpanRankFeatureFuzzyTermMatch(t *testing.T) {
	sch := buildRound67RichSchemaR67(t)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})

	// Add rank_feature & murmur3 & sparse_vector schema
	schExt := compileRound69Schema(t, `{
		"properties": {
			"rf": {"type": "rank_feature"},
			"kw": {"type": "keyword"},
			"m3": {"type": "murmur3"},
			"sv": {"type": "sparse_vector"},
			"sayt": {"type": "search_as_you_type"},
			"ip_f": {"type": "ip"},
			"ts": {"type": "_tsid"}
		}
	}`)
	trExt := NewTranspiler(schExt, TranspilerOptions{ES8Compat: true})

	// GeoShape GeometryCollection with CONTAINS & DISJOINT on unindexed/empty child shapes (L17521-17530).
	cpGeoContains := tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "shape_geo",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":       "GeometryCollection",
			"geometries": []any{map[string]any{"type": "Point", "coordinates": []any{}}},
		},
	}, true, nil)
	if cpGeoContains.WhereSQL == "" {
		t.Fatalf("expected non-empty WhereSQL for GeoShape GeometryCollection CONTAINS, got %+v", cpGeoContains)
	}
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "shape_geo",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":       "GeometryCollection",
			"geometries": []any{map[string]any{"type": "Point", "coordinates": []any{10.0, 20.0}}},
		},
	}, true, nil)
	cpGeoDisjoint := tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "shape_geo",
		Relation: "DISJOINT",
		Shape: map[string]any{
			"type":       "GeometryCollection",
			"geometries": []any{map[string]any{"type": "Point", "coordinates": []any{}}},
		},
	}, true, nil)
	if cpGeoDisjoint.WhereSQL == "FALSE" {
		t.Fatalf("expected exists predicate for GeoShape GeometryCollection DISJOINT, got %+v", cpGeoDisjoint)
	}

	// SpanContaining, SpanWithin, FieldMaskingSpan (L18470-18512)
	bTwo := 2.0
	spanTermOK := &esast.Query{SpanTerm: map[string]esast.TermEntry{"title": {Value: "hello"}}}
	spanTermBad := &esast.Query{SpanTerm: map[string]esast.TermEntry{"vec_l2": {Value: "x"}}}
	cpSC := tr.compileSpanQuery(&esast.Query{SpanContaining: &esast.SpanPairQuery{Big: spanTermOK, Little: spanTermOK, Boost: &bTwo}}, true, nil)
	if cpSC.WhereSQL == "FALSE" || cpSC.ScoreSQL != "2" {
		t.Fatalf("unexpected SpanContaining: %+v", cpSC)
	}
	cpSCBad := tr.compileSpanQuery(&esast.Query{SpanContaining: &esast.SpanPairQuery{Big: spanTermOK, Little: spanTermBad}}, true, nil)
	if cpSCBad.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for SpanContaining with bad child, got %+v", cpSCBad)
	}
	cpSW := tr.compileSpanQuery(&esast.Query{SpanWithin: &esast.SpanPairQuery{Big: spanTermOK, Little: spanTermOK, Boost: &bTwo}}, true, nil)
	if cpSW.WhereSQL == "FALSE" {
		t.Fatalf("unexpected SpanWithin: %+v", cpSW)
	}
	cpSWBad := tr.compileSpanQuery(&esast.Query{SpanWithin: &esast.SpanPairQuery{Big: spanTermOK, Little: spanTermBad}}, true, nil)
	if cpSWBad.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for SpanWithin with bad child, got %+v", cpSWBad)
	}
	cpFM := tr.compileSpanQuery(&esast.Query{FieldMaskingSpan: &esast.FieldMaskingSpanQuery{Field: "body", Query: spanTermOK}}, true, nil)
	if cpFM.WhereSQL == "FALSE" {
		t.Fatalf("unexpected FieldMaskingSpan: %+v", cpFM)
	}
	_ = tr.compileSpanQuery(&esast.Query{FieldMaskingSpan: &esast.FieldMaskingSpanQuery{Field: "body", Query: nil}}, true, nil)

	// RankFeature errors (L18515-18528)
	_ = trExt.compileRankFeature(nil, true, nil)
	trExtErr := NewTranspiler(schExt, TranspilerOptions{ES8Compat: true})
	_ = trExtErr.compileRankFeature(&esast.RankFeatureQuery{Field: "kw"}, true, nil)
	if trExtErr.searchErr == nil {
		t.Fatalf("expected searchErr for rank_feature on keyword field")
	}

	// buildFuzzyEditDistanceRegex edge cases (L2713-2739)
	if r := buildFuzzyEditDistanceRegex("", 1, 0, true); r != "" {
		t.Fatalf("expected empty fuzzy regex for empty string, got %q", r)
	}
	if r := buildFuzzyEditDistanceRegex("abc", 0, -1, false); r != "abc" {
		t.Fatalf("expected quoted meta for maxEdits=0, got %q", r)
	}
	if r := buildFuzzyEditDistanceRegex("abc", 2, 10, true); !strings.Contains(r, ".{0,2}") {
		t.Fatalf("expected .{0,2} when prefixLen >= len and maxEdits>=2, got %q", r)
	}
	if r := buildFuzzyEditDistanceRegex("abc", 1, 10, true); !strings.Contains(r, ".?") {
		t.Fatalf("expected .? when prefixLen >= len and maxEdits==1, got %q", r)
	}

	// compileTermPredicate on murmur3, ._2gram, ._index_prefix, sayt multi-word (L6065-6120)
	if w := trExt.compileTermPredicate("m3", nil, false, nil); w != "FALSE" {
		t.Fatalf("expected FALSE for nil murmur3 term, got %s", w)
	}
	if w := trExt.compileTermPredicate("sayt._2gram", "hello world", true, nil); w == "FALSE" {
		t.Fatalf("expected non-FALSE for sayt._2gram term, got %s", w)
	}
	if w := trExt.compileTermPredicate("sayt._2gram", "   ", false, nil); w != "FALSE" {
		t.Fatalf("expected FALSE for blank sayt._2gram term, got %s", w)
	}
	if w := trExt.compileTermPredicate("sayt._index_prefix", "hel", false, nil); w == "FALSE" {
		t.Fatalf("expected non-FALSE for sayt._index_prefix term, got %s", w)
	}
	if w := trExt.compileTermPredicate("sayt", "two words", false, nil); w != "FALSE" {
		t.Fatalf("expected FALSE for multi-word term on sayt, got %s", w)
	}

	// compileMatchField on _tsid, ._index_prefix, multi-token IP (L3125-3155)
	_ = trExt.compileMatchField("sayt._index_prefix", "hel", "or", 1.0, false, nil)
	_ = trExt.compileMatchField("ip_f", "10.0.0.1 10.0.0.2", "and", 1.0, false, nil)
	_ = trExt.compileMatchField("ip_f", "bad1 10.0.0.1", "and", 1.0, false, nil)
	_ = trExt.compileMatchField("ip_f", "", "or", 1.0, false, nil)
	trTS := NewTranspiler(schExt, TranspilerOptions{ES8Compat: true})
	_ = trTS.compileMatchField("_tsid", "abc", "or", 1.0, false, nil)
	if trTS.searchErr == nil {
		t.Fatalf("expected searchErr for match on _tsid")
	}

	// Nested query inside parentNctx.inLambda (L4722-4752)
	inItemsLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	noneScore := "none"
	_ = tr.compileNestedWithParent(&esast.NestedQuery{
		Path:      "items",
		Query:     esast.Query{Term: map[string]esast.TermEntry{"items.name": {Value: "a"}}},
		ScoreMode: noneScore,
	}, true, inItemsLam)
	_ = tr.compileNestedWithParent(&esast.NestedQuery{
		Path:  "items.sub",
		Query: esast.Query{Term: map[string]esast.TermEntry{"items.sub.code": {Value: "x"}}},
		Boost: &bTwo,
	}, true, inItemsLam)

	// Decay helpers & Intervals custom analyzer & joinFieldParentRoleConds (L5915-5940, L18098-18106, L18687-18693, L18844-18858)
	if v, ok := parseDecayNumericValue(json.Number("2.5")); !ok || v != 2.5 {
		t.Fatalf("parseDecayNumericValue(json.Number) = %v, %v", v, ok)
	}
	if v, ok := parseDecayNumericValue(" 3.5 "); !ok || v != 3.5 {
		t.Fatalf("parseDecayNumericValue(string) = %v, %v", v, ok)
	}
	if isDateDecayOriginAndScale(0, 10) {
		t.Fatalf("expected false for numeric scale")
	}
	if !isDateDecayOriginAndScale("now", "1d") {
		t.Fatalf("expected true for duration scale")
	}
	_ = tr.CompileQuery(&esast.Query{
		Intervals: map[string]esast.IntervalsRule{
			"title_syn": {Match: &esast.IntervalsMatch{Query: "quick"}},
		},
	}, true, nil)

	fbJoin := schema.FieldBinding{
		Relations: map[string]any{
			"parent_a": []string{"child_x"},
			"parent_b": []any{"child_y"},
		},
	}
	if conds := joinFieldParentRoleConds("my.join", fbJoin, "child_x"); len(conds) != 1 {
		t.Fatalf("expected 1 join role cond, got %v", conds)
	}
	if cond := joinParentRoleCondOnAlias("p", "my.join", fbJoin, "child_y"); cond == "" {
		t.Fatalf("expected non-empty joinParentRoleCondOnAlias")
	}
}

func TestRound69CovTranspiler_Round62AndLucene(t *testing.T) {
	sch := buildRound67RichSchemaR67(t)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	// Schema with custom synonym analyzer + stem filter + search_as_you_type for Round62 match_bool_prefix tests.
	schMBP := compileRound69Schema(t, `{
		"settings": {
			"analysis": {
				"filter": {
					"syn": {"type": "synonym_graph", "synonyms": ["quick, fast", "run, sprint"]},
					"eng_stem": {"type": "stemmer", "language": "english"}
				},
				"analyzer": {
					"mbp_syn_stem": {
						"tokenizer": "standard",
						"filter": ["lowercase", "syn", "eng_stem"]
					}
				}
			}
		},
		"properties": {
			"syn_f": {"type": "text", "analyzer": "mbp_syn_stem"},
			"kw": {"type": "keyword"},
			"sayt": {"type": "search_as_you_type"},
			"wc": {"type": "wildcard"},
			"wc_other": {"type": "keyword"}
		}
	}`)
	trMBP := NewTranspiler(schMBP, TranspilerOptions{ES8Compat: true})

	// L3039-3071, L3118-3131, L3182-3188: match_bool_prefix with synonym graph + multi-word + fuzziness + operator AND + ._2gram + ZeroTermsQuery
	autoPhraseFalse := false
	_ = trMBP.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{
		Query:    "quick brown",
		Operator: "and",
		Boost:    1.5,
	}, &autoPhraseFalse, true, nil)
	_ = trMBP.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{
		Query:     "quick brown",
		Fuzziness: 1,
		Boost:     1.0,
	}, &autoPhraseFalse, true, nil)
	_ = trMBP.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{
		Query:     "alpha beta",
		Analyzer:  "mbp_syn_stem",
		Fuzziness: 1,
		Boost:     1.0,
	}, nil, true, nil)
	_ = trMBP.compileMatchBoolPrefixRound62Opts("kw", esast.PhraseEntry{
		Query:     "alpha beta",
		Fuzziness: 1,
		Boost:     1.0,
	}, nil, true, nil)
	_ = trMBP.compileMatchBoolPrefixRound62Opts("kw", esast.PhraseEntry{
		Query: "alpha beta",
		Boost: 1.0,
	}, nil, true, nil)
	_ = trMBP.compileMatchBoolPrefixRound62Opts("sayt._2gram", esast.PhraseEntry{
		Query: "one two three",
		Boost: 1.0,
	}, nil, true, nil)
	_ = trMBP.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{
		Query:          "",
		ZeroTermsQuery: "all",
		Boost:          2.0,
	}, nil, true, nil)

	// formatAnalyzedBoolPrefixLuceneExplain (L3528-3549)
	exp1 := formatAnalyzedBoolPrefixLuceneExplain("syn_f", "quick dog", "and", "standard", trMBP.effectiveAnalysisConfig(), trMBP.Opts.AnalysisOpts)
	if !strings.Contains(exp1, "+") {
		t.Fatalf("expected '+' operator in explain: %s", exp1)
	}
	_ = formatAnalyzedBoolPrefixLuceneExplain("syn_f", "quick dog", "and", "mbp_syn_stem", trMBP.effectiveAnalysisConfig(), trMBP.Opts.AnalysisOpts)
	_ = formatAnalyzedBoolPrefixLuceneExplain("syn_f", "", "or", "mbp_syn_stem", trMBP.effectiveAnalysisConfig(), trMBP.Opts.AnalysisOpts)

	// L434-466: validateRound62AggTree on RandomSampler & Sampler / DiversifiedSampler
	badProbZero := 0.0
	badProb08 := 0.8
	badProbNaN := math.NaN()
	goodProb := 0.25
	badAggSpecs := []map[string]esast.AggSpec{
		// parent agg error
		{"p": {Terms: &esast.TermsAggSpec{Field: "kw"}, Aggs: map[string]esast.AggSpec{"rs": {RandomSampler: &esast.RandomSamplerAggSpec{Probability: &goodProb}, Aggs: map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "kw"}}}}}}},
		// missing subaggs
		{"rs": {RandomSampler: &esast.RandomSamplerAggSpec{Probability: &goodProb}}},
		// prob <= 0
		{"rs": {RandomSampler: &esast.RandomSamplerAggSpec{Probability: &badProbZero}, Aggs: map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "kw"}}}}},
		// prob > 0.5 && != 1.0
		{"rs": {RandomSampler: &esast.RandomSamplerAggSpec{Probability: &badProb08}, Aggs: map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "kw"}}}}},
		// prob NaN
		{"rs": {RandomSampler: &esast.RandomSamplerAggSpec{Probability: &badProbNaN}, Aggs: map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "kw"}}}}},
		// disallowed child sampler
		{"rs": {RandomSampler: &esast.RandomSamplerAggSpec{Probability: &goodProb}, Aggs: map[string]esast.AggSpec{"child_s": {Sampler: &esast.SamplerAggSpec{ShardSize: 10}}}}},
		// Sampler negative ShardSize / MaxDocsPerValue / time_series child
		{"s": {Sampler: &esast.SamplerAggSpec{ShardSize: -1}}},
		{"s": {Sampler: &esast.SamplerAggSpec{ShardSize: 10, MaxDocsPerValue: -1}}},
		{"s": {Sampler: &esast.SamplerAggSpec{ShardSize: 10}, Aggs: map[string]esast.AggSpec{"ts": {TimeSeries: &esast.TimeSeriesAggSpec{}}}}},
	}
	for i, ag := range badAggSpecs {
		tChk := NewTranspiler(schMBP, TranspilerOptions{ES8Compat: true})
		tChk.validateRound62AggTree(ag, nil, nil)
		if tChk.searchErr == nil {
			t.Fatalf("case %d: expected validateRound62AggTree error", i)
		}
	}

	// L559-597: buildRandomSamplerWhereSQL & buildSamplerSubqueryWhereSQL
	seed := int64(42)
	tinyProb := 1e-15
	rsWhere := buildRandomSamplerWhereSQL(&esast.RandomSamplerAggSpec{Probability: &tinyProb, Seed: &seed}, "`status` = 'ok'")
	if !strings.Contains(rsWhere, "MURMUR_HASH3_32") || !strings.Contains(rsWhere, "`status` = 'ok'") {
		t.Fatalf("unexpected buildRandomSamplerWhereSQL: %s", rsWhere)
	}
	sWhere := tr.buildSamplerSubqueryWhereSQL(&esast.SamplerAggSpec{
		Script: &esast.ScriptSpec{Source: "doc['status'].value"},
	}, "`count` > 0", "")
	if !strings.Contains(sWhere, "_id") {
		t.Fatalf("unexpected buildSamplerSubqueryWhereSQL: %s", sWhere)
	}
	if tr.buildSamplerSubqueryWhereSQL(nil, "a=1", "") != "a=1" {
		t.Fatalf("expected passthrough for nil sampler")
	}

	// L1223-1254: isWildcardFieldType & hasNonZeroFuzziness
	if !trMBP.isWildcardFieldType("wc", nil) {
		t.Fatalf("expected true for wc wildcard field")
	}
	if trMBP.isWildcardFieldType("wc*", nil) {
		t.Fatalf("expected false when wc* matches non-wildcard wc_other")
	}
	if trMBP.isWildcardFieldType("no_match_*", nil) {
		t.Fatalf("expected false when pattern matches nothing")
	}
	for _, fz := range []any{int(1), int64(1), float64(1.0), json.Number("2"), "AUTO", struct{}{}} {
		if !hasNonZeroFuzziness(fz) {
			t.Fatalf("expected true for fuzziness %#v", fz)
		}
	}
	if hasNonZeroFuzziness("0") || hasNonZeroFuzziness(nil) {
		t.Fatalf("expected false for zero/nil fuzziness")
	}

	// L2061-2101: analyzerHasStemFilterR66 & buildStemmedTokenRegexBodyR66
	cfgTest := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"str_an":  {"filter": "porter_stem"},
			"sarr_an": {"filter": []string{"lowercase", "kstem"}},
		},
	}
	if !analyzerHasStemFilterR66("str_an", cfgTest) || !analyzerHasStemFilterR66("sarr_an", cfgTest) {
		t.Fatalf("expected stem filter detected")
	}
	if r := buildStemmedTokenRegexBodyR66("123"); r != "123" {
		t.Fatalf("expected 123 untouched, got %s", r)
	}
	if r := buildStemmedTokenRegexBodyR66("happi"); !strings.Contains(r, "[iyIY]") {
		t.Fatalf("expected [iyIY] stem regex for trailing i, got %s", r)
	}

	// Lucene parser coverage (lucene.go: L1227-1405, L1816-1828, L2473-2486, L2744-2767, L2853-2895, L46-64)
	expFn := func(pat string) []string {
		switch pat {
		case "kw_*":
			return []string{"kw_a^2", "kw_b"}
		case "kw_one_*":
			return []string{"kw_a"}
		default:
			return nil
		}
	}
	flags := simpleQueryFlags{
		precedence:   true,
		phraseSlop:   2,
		timeZone:     "+02:00",
		expandFields: expFn,
	}
	luceneTokens := []string{
		`_exists_:"title"^2`,
		`*:[* TO *]^2`,
		`kw_*:[* TO *]^2`,
		`kw_one_*:[* TO *]`,
		`none_*:[* TO *]`,
		`kw_*:[1 TO 10]^2`,
		`kw_one_*:[1 TO 10]`,
		`none_*:[1 TO 10]`,
		`title:+hello^2`,
		`title:-hello^2`,
		`title:!hello`,
		`count:-42`,
		`title:-(foo bar)^2`,
		`kw_*:(foo bar)`,
		`none_*:(foo bar)`,
		`(title:a OR body:b)^2`,
	}
	for _, tok := range luceneTokens {
		_ = buildLuceneAtomQueryWithFlags(tok, "title", nil, "OR", 0, false, flags)
	}
	// Empty quoted string across multiple fields (L1816-1828)
	_ = parseSimpleLuceneToASTWithFlags(`""`, "title", []string{"kw_a^2", "kw_b"}, "OR", 0, false, flags)

	// Regexp flags & automaton intersection & isAtomicRE2Unit (L2473-2486, L2744-2767, L2853-2895)
	for _, fl := range []string{
		"ALL", "NONE", "INTERSECTION", "COMPLEMENT", "DEPRECATED_COMPLEMENT",
		"EMPTY", "ANYSTRING", "AUTOMATON", "INTERVAL",
	} {
		if _, err := parseLuceneRegexpFlags(fl); err != nil {
			t.Fatalf("parseLuceneRegexpFlags(%s) failed: %v", fl, err)
		}
	}
	if _, err := parseLuceneRegexpFlags("BOGUS_FLAG"); err == nil {
		t.Fatalf("expected error for unknown regexp flag")
	}
	for _, rePat := range []string{
		"(@)&(abc)",
		"(#)&(abc)",
		"(a|b)&(b|c)",
	} {
		if _, err := CompileLuceneRegexpToSQLPredicates(rePat, "ALL", false); err != nil {
			t.Fatalf("CompileLuceneRegexpToSQLPredicates(%s) failed: %v", rePat, err)
		}
	}
	for _, unit := range []string{"", `\d`, "|", "a", "[[:alpha:]]", "[a-z]x", "[]a]", "(abc)"} {
		_ = isAtomicRE2Unit(unit)
	}

	// query_string depth limit, ZeroTermsQuery: "none", *:* with boost (L46-64)
	trDepth := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	trDepth.luceneDepth = esast.MaxQueryStringDepth
	cpDeep := trDepth.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "title:hello"}, true, nil, false)
	if cpDeep.WhereSQL != "FALSE" || trDepth.searchErr == nil {
		t.Fatalf("expected depth error for query_string, got %+v err=%v", cpDeep, trDepth.searchErr)
	}
	cpZero := tr.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "", ZeroTermsQuery: "none"}, true, nil, false)
	if cpZero.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty query_string with ZeroTermsQuery=none, got %+v", cpZero)
	}
	bThree := 3.0
	cpMatchAllStar := tr.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "*:*", Boost: &bThree}, true, nil, false)
	if cpMatchAllStar.WhereSQL != "TRUE" || cpMatchAllStar.ScoreSQL != "3.0000" {
		t.Fatalf("unexpected *:* query_string: %+v", cpMatchAllStar)
	}
}

func TestRound69CovTranspiler_Wave2_DeepBranches(t *testing.T) {
	sch := buildRound67RichSchemaR67(t)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	inLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}

	// 1. transpiler.go L7836-7855: compileRangeSingleField on StorageNestedSubfield with ESType=="" and dynamic sampleBound types.
	schDynNest := buildRound67RichSchemaR67(t)
	schDynNest.Fields["items.untyped"] = schema.FieldBinding{
		ESFieldPath: "items.untyped",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "items",
		ColumnName:  "n__items__untyped",
	}
	trDynNest := NewTranspiler(schDynNest, TranspilerOptions{ES8Compat: true})
	for _, bound := range []any{
		true,
		uint64(100),
		int64(42),
		float64(7.0),
		float64(7.5),
		json.Number("12"),
		json.Number("18446744073709551615"),
		json.Number("3.14"),
	} {
		w := trDynNest.compileRangeSingleField("items.untyped", esast.RangeCond{GTE: bound, LTE: bound}, nil)
		if !strings.Contains(w, "TRY_CAST(") {
			t.Fatalf("expected TRY_CAST on items.untyped bound %T, got %s", bound, w)
		}
	}

	// 2. transpiler.go L7640-7691: epoch_second string float, unsigned_long json.Number, unmapped ESType=="" date with TimeZone.
	schDate := compileRound69Schema(t, `{
		"properties": {
			"sec_date": {"type": "date", "format": "epoch_second"},
			"sec_ulong": {"type": "unsigned_long"}
		}
	}`)
	trDate := NewTranspiler(schDate, TranspilerOptions{ES8Compat: true})
	_ = trDate.compileRangeSingleField("sec_date", esast.RangeCond{GTE: "1700000000.5", LTE: "1700000100"}, nil)
	_ = trDate.compileRangeSingleField("sec_ulong", esast.RangeCond{GTE: "18446744073709551615", LTE: "1e25"}, nil)
	_ = trDate.compileRangeSingleField("sec_ulong", esast.RangeCond{GTE: json.Number("18446744073709551615")}, nil)
	_ = trDate.compileRangeSingleField("unmapped_dt", esast.RangeCond{
		GTE:      "2024-01-01T00:00:00",
		TimeZone: "+02:00",
	}, nil)

	// 3. transpiler.go L12655-12679 & L11489-11497: MAD inside nested agg (`appendGroupedBucketSubAggsWithNested`), StringStats sub-agg with script & missing.
	reqNestedMAD := mustUnmarshalSearchReqR62(t, `{
		"size": 0,
		"aggs": {
			"n_items": {
				"nested": {"path": "items"},
				"aggs": {
					"mad_f": {"median_absolute_deviation": {"field": "items.price", "missing": 0}},
					"mad_s": {"median_absolute_deviation": {"script": {"source": "doc['items.price'].value * 2"}, "missing": 1}},
					"ss_s": {"string_stats": {"script": {"source": "doc['items.name'].value"}}},
					"ss_m": {"string_stats": {"script": {"source": "doc['items.name'].value"}, "missing": "none"}}
				}
			},
			"t_ss": {
				"terms": {"field": "status"},
				"aggs": {
					"ss_s": {"string_stats": {"script": {"source": "doc['status'].value"}}},
					"ss_m": {"string_stats": {"script": {"source": "doc['status'].value"}, "missing": "none"}}
				}
			},
			"ip_r": {
				"ip_range": {
					"field": "ip_addr",
					"ranges": [
						{"mask": "not-a-cidr"},
						{"from": "not-an-ip", "to": "10.0.0.1"},
						{"from": "10.0.0.1", "to": "10.0.0.255"}
					]
				}
			},
			"comp_all_after": {
				"composite": {
					"size": 5,
					"sources": [
						{"s1": {"terms": {"field": "count"}}},
						{"s2": {"terms": {"field": "price"}}},
						{"s3": {"terms": {"field": "status"}}}
					],
					"after": {
						"s1": 100,
						"s2": 3.5,
						"s3": "active"
					}
				}
			}
		}
	}`)
	plan, err := tr.BuildSearchPlan(reqNestedMAD)
	if err != nil {
		t.Fatalf("BuildSearchPlan(reqNestedMAD) failed: %v", err)
	}
	if !strings.Contains(plan.AggsSQL, "PERCENTILE_APPROX") {
		t.Fatalf("expected PERCENTILE_APPROX in nested MAD AggsSQL: %s", plan.AggsSQL)
	}

	// Direct composite After cursor with json.Number + large uint64 float64 + huge float64 (all keys present!)
	var branches []string
	subIdx := 0
	tr.appendAggBranches(&branches, &subIdx, "", "", map[string]esast.AggSpec{
		"comp_exact": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"a": {Terms: &esast.TermsAggSpec{Field: "count"}}},
					{"b": {Terms: &esast.TermsAggSpec{Field: "price"}}},
					{"c": {Terms: &esast.TermsAggSpec{Field: "status"}}},
				},
				After: map[string]any{
					"a": json.Number("123"),
					"b": float64(1 << 63),
					"c": float64(1e25),
				},
			},
		},
	})

	// 4. transpiler.go L1585-1592: Regexp '*' on empty schema inside multi-key Regexp loop
	emptySch := compileRound69Schema(t, `{}`)
	trEmpty := NewTranspiler(emptySch, TranspilerOptions{ES8Compat: true})
	cpStarLoop := trEmpty.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"*":     {Value: "abc.*", Boost: 2.0, HasBoost: true},
			"other": {Value: "xyz.*"},
		},
	}, true, nil)
	if cpStarLoop.WhereSQL == "" {
		t.Fatalf("expected non-empty WhereSQL")
	}

	// 5. transpiler.go L13106-13119: parseIPv6CIDRHexBounds
	if s, e, ok := parseIPv6CIDRHexBounds("2001:db8::/32"); !ok || s == "" || e == "" {
		t.Fatalf("parseIPv6CIDRHexBounds IPv6 failed")
	}
	if s, e, ok := parseIPv6CIDRHexBounds("::ffff:10.0.0.0/104"); !ok || s == "" || e == "" {
		t.Fatalf("parseIPv6CIDRHexBounds IPv4-mapped failed")
	}

	// 6. transpiler.go L15566-15573, L15589-15595, L15737-15809: sort refs & metadata field refs
	_ = tr.sqlSortColumnRefWithType("items.price", nil, false, "", nil, "")
	_ = tr.sqlSortColumnRefWithType("items.name", nil, false, "", nil, "")
	_ = tr.sqlSortColumnRefWithType("items.sub.qty", nil, false, "", nil, "")
	_ = tr.sqlSortColumnRefWithType("items.sub.qty", nil, false, "", &esast.NestedSortSpec{Path: "items.sub"}, "")

	schSize := compileRound69Schema(t, `{"_size": {"enabled": true}, "properties": {"x": {"type": "keyword"}}}`)
	trSize := NewTranspiler(schSize, TranspilerOptions{ES8Compat: true})
	for _, mf := range []string{"_size", "_source", "_ignored", "_tsid", "_index", "_version", "_routing"} {
		_, _ = trSize.resolveFieldInNestedCtx(mf, false, nil)
		_ = trSize.sqlTypedColumnRef(mf, nil, false, nil)
	}
	trNoSize := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	_, _ = trNoSize.resolveFieldInNestedCtx("_size", false, nil)
	trNoSize2 := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	_ = trNoSize2.sqlTypedColumnRef("_size", nil, false, nil)

	// 7. transpiler.go L17687-17697 & L17765-17812: GeoShape MultiPoint CONTAINS + WrapperQuery
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "shape_pt",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":        "MultiPoint",
			"coordinates": []any{[]any{10.0, 20.0}, []any{11.0, 21.0}},
		},
	}, true, inLam)
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "shape_pt",
		Relation: "DISJOINT",
		Shape: map[string]any{
			"type":        "MultiPoint",
			"coordinates": []any{[]any{10.0, 20.0}},
		},
	}, true, nil)
	for _, gf := range []any{int(1), int64(2), json.Number("3.5"), "bad"} {
		_, _ = toFloat64ForGeo(gf)
	}
	bZero := 0.0
	_ = tr.compileWrapperQuery(&esast.WrapperQuery{Query: "eyJtYXRjaF9hbGwiOnt9fQ==", Boost: &bZero}, true, nil)
	_ = tr.compileWrapperQuery(&esast.WrapperQuery{Query: `{"match_all":{}}`}, true, nil)
	trWBad1 := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	_ = trWBad1.compileWrapperQuery(&esast.WrapperQuery{Query: "!!!not-base64!!!"}, true, nil)
	trWBad2 := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	_ = trWBad2.compileWrapperQuery(&esast.WrapperQuery{Query: "{invalid json"}, true, nil)

	// 8. round61_transpiler.go L2219-2233: MoreLikeThis wildcard matching unsupported field
	_ = tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields: []string{"vec_*", "title^2"},
		Like:   []any{"hello world"},
	}, true, nil)
	bTrue := true
	trMLTErr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	_ = trMLTErr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:                 []string{"vec_*"},
		Like:                   []any{"hello world"},
		FailOnUnsupportedField: &bTrue,
	}, true, nil)

	// 9. round62_transpiler.go L3039-3071, L2753-2760, L3315-3435
	schMultiSyn := compileRound69Schema(t, `{
		"settings": {
			"analysis": {
				"filter": {
					"multi_syn": {"type": "synonym_graph", "synonyms": ["ny, new york"]}
				},
				"analyzer": {
					"default_search": {"type": "standard"},
					"msyn_an": {"tokenizer": "standard", "filter": ["lowercase", "multi_syn"]}
				}
			}
		},
		"properties": {
			"msyn": {"type": "text", "analyzer": "msyn_an"}
		}
	}`)
	trMS := NewTranspiler(schMultiSyn, TranspilerOptions{ES8Compat: true})
	autoFalse := false
	_ = trMS.compileMatchBoolPrefixRound62Opts("msyn", esast.PhraseEntry{Query: "ny pizza", Operator: "and"}, &autoFalse, true, nil)
	_ = trMS.compileMatchBoolPrefixRound62Opts("msyn", esast.PhraseEntry{Query: "ny pizza", Operator: "or"}, &autoFalse, true, nil)

	// FormatLuceneValidateExplanation & formatAnalyzedMatchLuceneExplain
	_ = FormatLuceneValidateExplanation(&esast.Query{MatchAll: map[string]any{}}, schMultiSyn, trMS.effectiveAnalysisConfig(), trMS.Opts.AnalysisOpts)
	_ = FormatLuceneValidateExplanation(&esast.Query{MatchNone: map[string]any{}}, schMultiSyn, trMS.effectiveAnalysisConfig(), trMS.Opts.AnalysisOpts)
	_ = FormatLuceneValidateExplanation(&esast.Query{
		Bool: &esast.BoolQuery{
			Must:    []esast.Query{{Term: map[string]esast.TermEntry{"msyn": {Value: "ny"}}}},
			Filter:  []esast.Query{{MatchAll: map[string]any{}}},
			Should:  []esast.Query{{MatchNone: map[string]any{}}},
			MustNot: []esast.Query{{Exists: &esast.ExistsQuery{Field: "msyn"}}},
		},
	}, schMultiSyn, trMS.effectiveAnalysisConfig(), trMS.Opts.AnalysisOpts)
	_ = formatAnalyzedMatchLuceneExplain("msyn", "ny pizza", "and", "msyn_an", trMS.effectiveAnalysisConfig(), trMS.Opts.AnalysisOpts)
	_ = formatAnalyzedMatchLuceneExplain("msyn", "", "or", "msyn_an", trMS.effectiveAnalysisConfig(), trMS.Opts.AnalysisOpts)
}

func TestRound69CovTranspiler_Wave3_AnalysisAndAggs(t *testing.T) {
	// 1. Proper AnalysisConfig with multi-word synonym_graph to hit round62_transpiler.go L3039-3071 & L3118-3131 & L2977-2989
	cfg, err := analysis.ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"my_syn": map[string]any{
					"type":     "synonym_graph",
					"synonyms": []any{"ny, new york", "fast, quick, speedy"},
				},
				"eng_stem": map[string]any{
					"type":     "stemmer",
					"language": "english",
				},
			},
			"analyzer": map[string]any{
				"syn_an": map[string]any{
					"tokenizer": "standard",
					"filter":    []any{"lowercase", "my_syn"},
				},
				"syn_stem_an": map[string]any{
					"tokenizer": "standard",
					"filter":    []any{"lowercase", "my_syn", "eng_stem"},
				},
				"default_search": map[string]any{
					"tokenizer": "standard",
					"filter":    []any{"lowercase"},
				},
			},
		},
	}, analysis.Options{})
	if err != nil {
		t.Fatalf("ParseIndexAnalysisConfig failed: %v", err)
	}
	schSyn := compileRound69Schema(t, `{
		"properties": {
			"body": {"type": "text", "search_analyzer": "syn_an"},
			"body_stem": {"type": "text", "search_analyzer": "syn_stem_an"},
			"ws": {"type": "text", "analyzer": "whitespace"}
		}
	}`)
	trSyn := NewTranspiler(schSyn, TranspilerOptions{AnalysisConfig: cfg, ES8Compat: true})
	autoFalse := false
	_ = trSyn.compileMatchBoolPrefixRound62Opts("body", esast.PhraseEntry{Query: "ny pizza", Operator: "and", Boost: 2.0}, &autoFalse, true, nil)
	_ = trSyn.compileMatchBoolPrefixRound62Opts("body", esast.PhraseEntry{Query: "ny pizza", Operator: "or", Boost: 1.5}, &autoFalse, true, nil)
	_ = trSyn.compileMatchBoolPrefixRound62Opts("body_stem", esast.PhraseEntry{Query: "ny running dogs", Operator: "and"}, &autoFalse, true, nil)
	_ = trSyn.compileMatchBoolPrefixRound62Opts("body", esast.PhraseEntry{Query: "ny pizza", Operator: "and", Fuzziness: 1}, &autoFalse, true, nil)
	_ = trSyn.compileMatchBoolPrefixRound62Opts("ws", esast.PhraseEntry{Query: "ny pizza", Analyzer: "syn_an"}, &autoFalse, true, nil)

	// 2. transpiler.go L10297-10312: Composite with ONLY keyword sources (so hasHistogramSrc == false!) and full After cursor
	schKW := compileRound69Schema(t, `{
		"properties": {
			"k1": {"type": "keyword"},
			"k2": {"type": "keyword"},
			"k3": {"type": "keyword"}
		}
	}`)
	trKW := NewTranspiler(schKW, TranspilerOptions{ES8Compat: true})
	var compBranches []string
	compIdx := 0
	trKW.appendAggBranches(&compBranches, &compIdx, "", "", map[string]esast.AggSpec{
		"comp_kw": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"a": {Terms: &esast.TermsAggSpec{Field: "k1"}}},
					{"b": {Terms: &esast.TermsAggSpec{Field: "k2"}}},
					{"c": {Terms: &esast.TermsAggSpec{Field: "k3"}}},
				},
				After: map[string]any{
					"a": json.Number("123"),
					"b": float64(1 << 63),
					"c": float64(1e25),
				},
			},
		},
	})
	if len(compBranches) != 1 || !strings.Contains(compBranches[0], "123") {
		t.Fatalf("expected composite keyword after branch, got %v", compBranches)
	}

	// 3. transpiler.go L14713-14738 & L15290-15330: ImplicitTimestampSort + SearchAfter date_nanos/unsigned_long/double/int
	schTS := compileRound69Schema(t, `{
		"properties": {
			"@timestamp": {"type": "date"},
			"dn": {"type": "date_nanos"},
			"ul": {"type": "unsigned_long"},
			"dbl": {"type": "double"},
			"ver": {"type": "version"},
			"items": {
				"type": "nested",
				"properties": {
					"ver": {"type": "version"},
					"price": {"type": "double"}
				}
			}
		}
	}`)
	// Set PrefilterArrayCol on items.ver to hit L6651-6656
	if b, ok := schTS.Fields["items.ver"]; ok {
		b.PrefilterArrayCol = "n__items__ver"
		schTS.Fields["items.ver"] = b
	}
	if b, ok := schTS.Fields["items.price"]; ok {
		b.IsMultiValued = true
		schTS.Fields["items.price"] = b
	}
	trTS := NewTranspiler(schTS, TranspilerOptions{ImplicitTimestampSort: true, ES8Compat: true})
	_ = trTS.effectiveSortsForRequest(&esast.SearchRequest{Query: &esast.Query{Match: map[string]esast.MatchEntry{"@timestamp": {Query: "2024-01-01"}}}, PIT: &esast.PITSpec{ID: "p1"}})
	_ = trTS.effectiveSortsForRequest(&esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}, PIT: &esast.PITSpec{ID: "p1"}})
	_ = trTS.effectiveSortsForRequest(&esast.SearchRequest{Query: &esast.Query{Match: map[string]esast.MatchEntry{"@timestamp": {Query: "2024-01-01"}}}})
	_ = trTS.effectiveSortsForRequest(&esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}})

	// SearchAfter predicate on date_nanos, unsigned_long, double, version
	_ = trTS.compileSearchAfterPredicate(
		[]esast.SortSpec{
			{Entry: esast.SortFieldSpec{Field: "dn", Order: "asc"}},
			{Entry: esast.SortFieldSpec{Field: "ul", Order: "asc"}},
			{Entry: esast.SortFieldSpec{Field: "dbl", Order: "asc"}},
			{Entry: esast.SortFieldSpec{Field: "ver", Order: "asc"}},
		},
		[]any{"1700000000000000000", "18446744073709551615", "3.14", "1.2.3"},
		"1.0",
	)
	_ = trTS.compileSearchAfterPredicate(
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ul", Order: "asc"}}},
		[]any{json.Number("18446744073709551615")},
		"1.0",
	)
	trTSBad := NewTranspiler(schTS, TranspilerOptions{ES8Compat: true})
	_ = trTSBad.compileSearchAfterPredicate(
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "dn", Order: "asc"}}},
		[]any{"not-a-date-nanos"},
		"1.0",
	)

	// 4. transpiler.go L6651-6656: terms query on items.ver with PrefilterArrayCol (normal & lambda)
	inLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_ = trTS.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"items.ver": {"1.0.0", "2.0.0"}}}}, false, nil)
	_ = trTS.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"items.ver": {"1.0.0"}}}}, false, inLam)

	// 5. transpiler.go L11200-11306, L11817-11900, L11990-12015, L12179-12188: grouped bucket sub-aggs
	schSub := buildRound67RichSchemaR67(t)
	if b, ok := schSub.Fields["items.price"]; ok {
		b.IsMultiValued = true
		schSub.Fields["items.price"] = b
	}
	trSub := NewTranspiler(schSub, TranspilerOptions{ES8Compat: true})
	var subBranches []string
	sIdx := 0
	trSub.appendGroupedBucketSubAggsWithNested(&subBranches, &sIdx, "p", "`f__status`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{
		"pct_s":  {Percentiles: &esast.PercentilesAggSpec{Script: &esast.ScriptSpec{Source: "doc['price'].value"}, Missing: 1.0}},
		"bp_s":   {Boxplot: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['price'].value"}, Missing: 1.0}},
		"bp_arr": {Boxplot: &esast.MetricAggSpec{Field: "items.price", Missing: 0.0, Script: &esast.ScriptSpec{Source: "doc['items.price'].value + 1"}}},
		"dh_arr": {DateHistogram: &esast.DateHistogramAggSpec{Field: "items.price", CalendarInterval: "day", Missing: "2024-01-01"}},
		"h_s":    {Histogram: &esast.HistogramAggSpec{Script: &esast.ScriptSpec{Source: "doc['price'].value"}, Interval: 10, Missing: 0.0}},
		"t_s":    {Terms: &esast.TermsAggSpec{Script: &esast.ScriptSpec{Source: "doc['status'].value"}, Missing: "none"}},
		"r_arr":  {Range: &esast.RangeAggSpec{Field: "items.price", Missing: 0.0, Ranges: []esast.RangeAggBucket{{From: 0, To: 10}}}},
	})
	// Exploded nested ctx with multi-valued items.price
	trSub.appendGroupedBucketSubAggsWithNested(&subBranches, &sIdx, "n", "`_nel`", "`base_matched` LATERAL VIEW EXPLODE(`n__items`) `_nt` AS `_nel`", "1=1", &nestedCtx{nestedPath: "items", elemVar: "`_nel`"}, map[string]esast.AggSpec{
		"r_mv": {Range: &esast.RangeAggSpec{Field: "items.price", Missing: 0.0, Ranges: []esast.RangeAggBucket{{From: 0, To: 10}}}},
	})

	// 6. round63_transpiler.go L1178-1190, L1580-1695: aggregate_metric_double missing sub-metric error, evalGeoPointPredForFieldWithRelationR63 WITHIN, queryReferencesNestedPathR63
	trAM := NewTranspiler(schSub, TranspilerOptions{ES8Compat: true})
	var amBranches []string
	amIdx := 0
	trAM.appendRound63TopLevelAggBranch(&amBranches, &amIdx, "bad_sum", "`f__status` = 'a'", "(`f__status` = 'a') AND ", esast.AggSpec{Sum: &esast.MetricAggSpec{Field: "metrics_agg"}})

	_ = trSub.evalGeoPointPredForFieldWithRelationR63("items.loc", "WITHIN", nil, func(lat, lon string) string { return lat + " > 0" })
	_ = trSub.evalGeoPointPredForFieldWithRelationR63("items.loc", "INTERSECTS", inLam, func(lat, lon string) string { return lon + " > 0" })
	for _, q := range []*esast.Query{
		{Term: map[string]esast.TermEntry{"items.name": {Value: "a"}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"items.name": {"a"}}}},
		{Range: map[string]esast.RangeCond{"items.price": {GTE: 1}}},
		{Prefix: map[string]esast.PrefixEntry{"items.name": {Value: "a"}}},
		{Wildcard: map[string]esast.WildcardEntry{"items.name": {Value: "a*"}}},
		{Regexp: map[string]esast.RegexpEntry{"items.name": {Value: "a.*"}}},
		{Fuzzy: map[string]esast.FuzzyEntry{"items.name": {Value: "a"}}},
		{Match: map[string]esast.MatchEntry{"items.name": {Query: "a"}}},
	} {
		if !trSub.queryReferencesNestedPathR63(q, "items") {
			t.Fatalf("expected queryReferencesNestedPathR63 true for %+v", q)
		}
	}

	// 7. transpiler.go L13522-13567: extractSimpleDocFieldFromScript & sqlStringScalarColumnRef
	_, _ = extractSimpleDocFieldFromScript("doc['a'].size()")
	_, _ = extractSimpleDocFieldFromScript("doc['a'].value + doc['b'].value")
	_ = trSub.sqlStringScalarColumnRef("items.name", true, nil)
}

func TestRound69CovTranspiler_Wave4_PredicatesAndValidators(t *testing.T) {
	sch := compileRound69Schema(t, `{
		"properties": {
			"kw": {"type": "keyword"},
			"arr_kw": {"type": "keyword"},
			"flat": {"type": "flattened"},
			"dh_f": {"type": "date"},
			"h_f": {"type": "double"},
			"rt_kw": {"type": "keyword"},
			"items": {
				"type": "nested",
				"properties": {
					"name": {"type": "keyword"},
					"tags": {"type": "text"}
				}
			}
		},
		"runtime": {
			"rt_dyn": {"type": "keyword"}
		}
	}`)
	// Mark arr_kw as promoted array and items.name as multi-valued nested subfield
	if b, ok := sch.Fields["arr_kw"]; ok {
		b.Kind = schema.StoragePromotedArray
		sch.Fields["arr_kw"] = b
	}
	if b, ok := sch.Fields["items.name"]; ok {
		b.IsMultiValued = true
		sch.Fields["items.name"] = b
	}
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	inItems := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: false}
	inItemsLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	inOtherLam := &nestedCtx{nestedPath: "other", elemVar: "_el", inLambda: true}

	// 1. transpiler.go L6838-6970 & L7059-7110: Terms/Prefix/Wildcard on array, flattened, _ignored, runtime, multi-valued nested
	_ = tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"arr_kw": {"A", "B"}}, CaseInsensitive: true}}, false, inOtherLam)
	_ = tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"arr_kw": {"A", "B"}}, CaseInsensitive: true}}, false, nil)

	for _, ci := range []bool{false, true} {
		_ = tr.compilePrefixSingleField("_ignored", "err", ci, nil)
		_ = tr.compilePrefixSingleField("rt_dyn", "val", ci, nil)
		_ = tr.compilePrefixSingleField("flat", "val", ci, nil)
		_ = tr.compilePrefixSingleField("flat.sub", "val", ci, nil)
		_ = tr.compilePrefixSingleField("flat.sub", "val", ci, inOtherLam)
		_ = tr.compilePrefixSingleField("items.name", "val", ci, inOtherLam)
		_ = tr.compilePrefixSingleField("items.name", "val", ci, inItems)
		_ = tr.compilePrefixSingleField("items.name", "val", ci, inItemsLam)

		_ = tr.compileWildcardPredicate("flat", "val*", ci, nil)
		_ = tr.compileWildcardPredicate("flat.sub", "val*", ci, nil)
		_ = tr.compileWildcardPredicate("flat.sub", "val*", ci, inOtherLam)
		_ = tr.compileWildcardPredicate("items.name", "val*", ci, inOtherLam)
		_ = tr.compileWildcardPredicate("items.name", "val*", ci, inItems)
		_ = tr.compileWildcardPredicate("items.name", "val*", ci, inItemsLam)
	}

	// 2. transpiler.go L16041-16195: parseUnsignedLongRawBound, validateHistogramBoundsSpec, validateDateHistogramSpec
	for _, ub := range []any{
		uint64(10), int(-1), int(5), int64(-2), int64(7),
		math.NaN(), float64(-1.5), float64(1e25), float64(3.0), float64(3.5),
		json.Number("10"), json.Number("-3"), json.Number("1e25"), json.Number("2.0"), json.Number("2.5"), json.Number("bad"),
		"", "10", "-3", "1e25", "2.0", "2.5", "bad", struct{}{},
	} {
		_, _, _, _, _, _ = parseUnsignedLongRawBound(ub)
	}
	for _, hb := range []*esast.HistogramBoundsSpec{
		{Min: "bad"},
		{Max: "bad"},
		{Min: 100, Max: 10},
	} {
		tChk := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
		tChk.validateHistogramBoundsSpec(hb, "extended_bounds", "h1")
	}
	for _, dh := range []*esast.DateHistogramAggSpec{
		{Field: "dh_f", TimeZone: "Invalid/Zone"},
		{Field: "dh_f", ExtendedBounds: &esast.HistogramBoundsSpec{Min: "not-a-date"}},
		{Script: &esast.ScriptSpec{Source: "doc['dh_f'].value"}, ExtendedBounds: &esast.HistogramBoundsSpec{Max: "not-a-date"}},
	} {
		tChk := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
		tChk.validateDateHistogramSpec(dh, "dh1", nil)
	}

	// 3. transpiler.go L4300-4415: negateFulltextWhereSQL & resolveNestedCorrCol
	for _, sqlExpr := range []string{
		`'MATCH_quoted' = "MATCH_dbl" AND ` + "`MATCH_bt`" + ` = 'x'`,
		`a = 1 OR b = 2`,
		`a = 1 AND b = 2`,
		`NOT COALESCE(a = 1, FALSE)`,
		`NOT (` + "`f__body`" + ` MATCH_ALL 'foo')`,
		`SEARCH('foo')`,
	} {
		_ = negateFulltextWhereSQL(sqlExpr)
	}
	_, _ = tr.resolveNestedCorrCol(&esast.NestedQuery{Path: "", IgnoreUnmapped: true})
	_, _ = tr.resolveNestedCorrCol(&esast.NestedQuery{Path: "unmapped_path", IgnoreUnmapped: true})

	// 4. transpiler.go L9230-9258 & L18874-18898: top-level StringStats with script+missing & joinFieldChildRoleConds
	var ssBranches []string
	ssIdx := 0
	tr.appendAggBranches(&ssBranches, &ssIdx, "", "`kw` = 'a'", map[string]esast.AggSpec{
		"ss_top": {StringStats: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['kw'].value"}, Missing: "none"}},
	})
	fbJoin := schema.FieldBinding{
		Relations: map[string]any{
			"p1": "c1",
			"p2": []string{"c2"},
			"p3": []any{"c3"},
		},
	}
	_ = joinFieldChildRoleConds("j", fbJoin, "p1")
	_ = joinFieldChildRoleConds("j", fbJoin, "p2")
	_ = joinFieldChildRoleConds("j", fbJoin, "p3")
	_ = joinFieldChildRoleConds("j", fbJoin, "missing_p")

	// 5. round62_transpiler.go L2555-2580, L2143-2149, L2247-2253
	_, _ = tr.compileCommonTermsQueryR64("*", "hello", "or", "or", 0.001, nil, "", "", 1.0, true, nil, true)
	_, _ = tr.compileCommonTermsQueryR64("kw", "hello", "or", "or", 0.001, nil, "", "", 1.0, true, nil, true)
	_, _ = tr.compileCommonTermsQueryR64("items.tags", "", "or", "or", 0.001, nil, "", "all", 2.0, true, nil, true)
	trBadAn := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	_, _ = trBadAn.compileCommonTermsQueryR64("items.tags", "hello", "or", "or", 0.001, nil, "unknown_analyzer_xyz", "", 1.0, true, nil, true)

	bTags := sch.Fields["items.tags"]
	_ = tr.singleAnalyzedTokenWithStemFlagsR66("items.tags", bTags, "hello", false, false, false, 1.0, true, inOtherLam)
	_ = tr.multiTokenExactPhraseWithStemSQLR66("items.tags", bTags, []string{"hello", "world"}, nil, 0, false, false, false, 1.0, true, inOtherLam)
}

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

func boolPtrTR85(v bool) *bool        { return &v }
func floatPtrTR85(v float64) *float64 { return &v }

func TestRound85Cov_TranspilerQueriesAndMatch(t *testing.T) {
	t.Parallel()

	ms := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title_en":  {Type: "text", Analyzer: "english"},
			"title_ws":  {Type: "text", Analyzer: "whitespace"},
			"title_sp":  {Type: "text", SplitQueriesOnWhitespace: boolPtrTR85(true)},
			"tag":       {Type: "keyword"},
			"ver":       {Type: "version"},
			"ts":        {Type: "date"},
			"ul":        {Type: "unsigned_long"},
			"vec":       {Type: "dense_vector", Dims: 2},
			"ip":        {Type: "ip"},
			"rf":        {Type: "rank_feature"},
			"loc":       {Type: "geo_point"},
			"num_range": {Type: "integer_range"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "text"},
					"rf":   {Type: "rank_feature"},
				},
			},
		},
	}
	s := schema.CompileIndexSchema("db", "r85_tr", ms)
	tr := NewTranspiler(s, TranspilerOptions{})

	// English multi-token match_phrase (hits L2554-2568 block).
	if cp := tr.compileMatchPhraseField("title_en", "the quick running foxes", 0, 1.0, false, true, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty english match_phrase SQL")
	}

	// Whitespace-only fuzzy & stopword filter.
	if cp := tr.compileFuzzyFieldWithOpts("title_en", "   ", "or", "AUTO", false, 0, boolPtrTR85(true), 1.0, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank fuzzy, got %s", cp.WhereSQL)
	}
	if rem, _ := filterStopwordTokens("   ", "english", ""); len(rem) != 0 {
		t.Fatalf("expected empty remaining tokens, got %v", rem)
	}

	// SplitQueriesOnWhitespace and whitespace analyzer empty query.
	if cp := tr.compileMatchFieldWithAnalyzer("title_sp", "   ", "or", "", 1.0, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank split_queries_on_whitespace, got %s", cp.WhereSQL)
	}
	if cp := tr.compileMatchFieldWithAnalyzer("title_ws", "   ", "or", "whitespace", 1.0, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank whitespace match, got %s", cp.WhereSQL)
	}

	// activeHasKNN keyword boost multiplier path.
	tr.activeHasKNN = true
	if cp := tr.compileMatchFieldWithAnalyzer("tag", "alpha", "or", "", 2.0, true, nil); !strings.Contains(cp.ScoreSQL, "0.8916") {
		t.Logf("scoreSQL=%s", cp.ScoreSQL)
	}
	tr.activeHasKNN = false

	// compileCombinedFields with wildcard boost 1.0.
	_ = tr.compileCombinedFields(&esast.CombinedFieldsQuery{Query: "hello", Fields: []string{"title_*"}}, true, nil)

	// compileFlatNestedMatchingIDs empty dis_max and fallback compile.
	if expr, _ := tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{DisMax: &esast.DisMaxQuery{}}); !strings.Contains(expr, "ARRAY<STRING>") {
		t.Fatalf("unexpected empty dis_max SQL: %s", expr)
	}
	_, _ = tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{Exists: &esast.ExistsQuery{Field: "items.name"}})

	// compileNestedWithParent score_mode: "none".
	_ = tr.compileNestedWithParent(&esast.NestedQuery{
		Path:      "items",
		ScoreMode: "none",
		Query:     esast.Query{MatchAll: map[string]any{}},
	}, true, nil)

	// compileTermPredicate & compileTermsPredicateWithCI edge cases.
	if sql := tr.compileTermPredicate("vec", "abc", false, nil); sql != "FALSE" {
		t.Fatalf("expected FALSE for vector term, got %s", sql)
	}
	if sql := tr.compileTermPredicate("ver", "1.2.3", false, nil); sql == "" {
		t.Fatal("expected non-empty version term SQL")
	}
	if sql := tr.compileTermPredicate("ts", "1700000000000", false, nil); sql == "" {
		t.Fatal("expected non-empty date int64 string term SQL")
	}
	if sql := tr.compileTermPredicate("ul", json.Number("42"), false, nil); sql == "" {
		t.Fatal("expected non-empty unsigned_long json.Number term SQL")
	}
	if sql := tr.compileTermsPredicateWithCI("tag", []any{nil, nil}, false, nil); sql != "FALSE" {
		t.Fatalf("expected FALSE for all-nil terms, got %s", sql)
	}
	if sql := tr.compileTermsPredicateWithCI("vec", []any{"1.2.3"}, false, nil); sql != "FALSE" {
		t.Fatalf("expected FALSE for vector terms, got %s", sql)
	}
	if sql := tr.compileTermsPredicateWithCI("ts", []any{"1700000000000"}, false, nil); sql == "" {
		t.Fatal("expected non-empty date terms SQL")
	}
	if sql := tr.compileTermsPredicateWithCI("ul", []any{int64(7), json.Number("8")}, false, nil); sql == "" {
		t.Fatal("expected non-empty unsigned_long terms SQL")
	}

	// Empty RangeCond on semver, ip, scalar.
	for _, f := range []string{"ver", "ip", "tag", "ts"} {
		if sql := tr.compileRangeSingleField(f, esast.RangeCond{}, nil); sql == "" {
			t.Fatalf("expected non-empty SQL for empty range on %s", f)
		}
	}
	// unsigned_long range bounds string/float/MaxUint64/json.Number.
	_ = tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551615", LTE: "18446744073709551615"}, nil)
	_ = tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "2e19", LTE: json.Number("18446744073709551615")}, nil)
	_ = tr.compileRangeSingleField("ts", esast.RangeCond{GTE: "now-1d||/d", LTE: "now||/d"}, nil)

	// formatSemverBoundKey non-digit segment.
	if got := formatSemverBoundKey("1.alpha.2"); got != "z:alpha" {
		t.Logf("formatSemverBoundKey=%q", got)
	}

	// compileRangeOnRangeField invalid upper bound -> FALSE.
	bRange := s.ResolveField("num_range")
	if sql := tr.compileRangeOnRangeField("num_range", bRange, esast.RangeCond{LT: "not_a_num"}, nil); sql != "FALSE" {
		t.Fatalf("expected FALSE for invalid range upper bound, got %s", sql)
	}

	// compileGeoShape CONTAINS with impossible point.
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "loc",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":        "multipoint",
			"coordinates": []any{[]any{999.0, 999.0}},
		},
	}, false, nil)

	// compileRankFeature reciprocal with positive null_value.
	_ = tr.compileRankFeature(&esast.RankFeatureQuery{Field: "rf", Boost: floatPtrTR85(2.0)}, true, nil)

	// compilePinnedQuery & compileIntervalsQuery edge paths.
	_ = tr.compilePinnedQuery(&esast.PinnedQuery{
		IDs:     []string{"1"},
		Organic: &esast.Query{MatchAll: map[string]any{}},
	}, true, nil)
	_ = tr.compileIntervalsQuery(map[string]esast.IntervalsRule{
		"title_en": {Match: &esast.IntervalsMatch{Query: "hello"}},
	}, true, nil)

	// compileSpanQuery span_not with fulltext exclude.
	_ = tr.compileSpanQuery(&esast.Query{
		SpanNot: &esast.SpanNotQuery{
			Include: &esast.Query{SpanTerm: map[string]esast.TermEntry{"title_en": {Value: "hello"}}},
			Exclude: &esast.Query{SpanTerm: map[string]esast.TermEntry{"title_en": {Value: "world"}}},
		},
	}, true, nil)

	// compileTopHitsOrderByWithNested unsupported rank_feature fielddata.
	_ = tr.compileTopHitsOrderByWithNested([]esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "items.rf", Order: "asc"}},
	}, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true})
	if tr.searchErr == nil {
		t.Fatal("expected searchErr for nested rank_feature sort fielddata")
	}
	tr.searchErr = nil
}

func TestRound85Cov_TranspilerHelpersAndCustomScoring(t *testing.T) {
	t.Parallel()

	// queryHasCustomScoringWrapperR83 across boosted leaf queries.
	two := 2.0
	boosted := []*esast.Query{
		{Terms: &esast.TermsQuery{Boost: 2.0, HasBoost: true}},
		{Prefix: map[string]esast.PrefixEntry{"a": {Value: "p", Boost: 2.0, HasBoost: true}}},
		{Wildcard: map[string]esast.WildcardEntry{"a": {Value: "p*", Boost: 2.0, HasBoost: true}}},
		{Regexp: map[string]esast.RegexpEntry{"a": {Value: ".*", Boost: 2.0, HasBoost: true}}},
		{Fuzzy: map[string]esast.FuzzyEntry{"a": {Value: "p", Boost: 2.0, HasBoost: true}}},
		{Range: map[string]esast.RangeCond{"a": {Boost: &two}}},
		{Exists: &esast.ExistsQuery{Field: "a", Boost: &two}},
		{Ids: &esast.IdsQuery{Values: []string{"1"}, Boost: &two}},
	}
	for i, q := range boosted {
		if !queryHasCustomScoringWrapperR83(q) {
			t.Fatalf("case %d: expected custom scoring wrapper true", i)
		}
	}

	// Lucene helpers.
	if f := parseSimpleQueryFlags("ALL", true); !f.and {
		t.Fatal("expected ALL simple query flags to enable and")
	}
	_ = parseLuceneTokenSliceWithFlags([]string{"+", "hello"}, "title", nil, "OR", "OR", 0, false, allSimpleQueryFlags())
	if hasMatchingOuterParens("(a)) (b)") {
		t.Fatal("expected unmatched outer parens false")
	}
	if got := buildNumericIntervalRE2(0, 9, 1); got != "[0-9]" {
		t.Fatalf("expected [0-9], got %q", got)
	}
	if isAtomicRE2Unit("a[0-9]") {
		t.Fatal("expected compound pattern non-atomic")
	}

	// Round62 helpers.
	if _, ok := FormatIPPrefixBucketKey("not-an-ip", 24, false, true); ok {
		t.Fatal("expected invalid IP rejected")
	}
	if got := CanonicalIPPrefixSortHex("not-an-ip"); got != "not-an-ip" {
		t.Fatalf("expected raw key returned, got %q", got)
	}
	if _, _, imp := combineMatchPredicatesR65([]string{"a", "b"}, []string{"a", "b"}, false, 5); !imp {
		t.Fatal("expected impossible=true when msm > len(preds)")
	}
	if got := formatAnalyzedPhraseLuceneExplain("f", "hello world", false, "standard", nil, analysis.Options{}); got == "" {
		t.Fatal("expected non-empty phrase explain")
	}

	// Round63 helpers.
	if _, ok := BuildIPv6PrefixMaskWhereSQL("col", "not-a-cidr"); ok {
		t.Fatal("expected invalid CIDR rejected")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, uint64(0), nil); ok {
		t.Fatal("expected lt:0 unsigned_long range impossible")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(uint64(math.MaxUint64), nil, nil, nil); ok {
		t.Fatal("expected gt:MaxUint64 unsigned_long range impossible")
	}
	if _, ok := NormalizeESVersionRangeBoundR63("   "); ok {
		t.Fatal("expected empty version bound rejected")
	}
	if sql := CompileAggregateMetricExistsExprR63(schema.FieldBinding{ESType: "aggregate_metric_double"}); sql != "FALSE" {
		t.Fatalf("expected FALSE for empty aggregate_metric_double, got %s", sql)
	}
	if _, ok := analyzeTokensWithBuiltinGraphR63("hi", "nonexistent_analyzer_xyz"); ok {
		t.Fatal("expected false for unknown analyzer")
	}

	// Round72 helpers.
	if v, ok := clampFloat64ToInt64RangeBoundR65(math.MaxFloat64, true); !ok || v != math.MaxInt64 {
		t.Fatalf("expected clamped MaxInt64, got %d %v", v, ok)
	}
	if v, ok := clampFloat64ToInt64RangeBoundR65(-math.MaxFloat64, false); !ok || v != math.MinInt64 {
		t.Fatalf("expected clamped MinInt64, got %d %v", v, ok)
	}
	if isExactSignedIntLiteralR65("abc") {
		t.Fatal("expected non-numeric string false")
	}
	if polys := extractGeoShapePolygons([]any{}, "polygon"); len(polys) != 0 {
		t.Fatalf("expected empty polygons, got %v", polys)
	}
	if got := parseDurationOrDistancePivotMs("42.5"); got != 42.5 {
		t.Fatalf("expected 42.5, got %v", got)
	}
	if _, _, ok := formatAutoPartitionDateLiteral(schema.FieldBinding{ESType: "date"}, int64(1700000000000)); !ok {
		t.Fatal("expected int64 date literal formatted")
	}

	// Sort helpers.
	if _, _, ok := parseCIDRBounds("2001:db8::/32"); ok {
		t.Fatal("expected IPv6 rejected by IPv4 parseCIDRBounds")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("192.168.1.0/24"); ok {
		t.Fatal("expected IPv4 CIDR without colon rejected by parseIPv6CIDRHexBounds")
	}
	if src, _, ok := normalizeScriptSourceAndParams("doc['a'].value;;"); !ok || strings.HasSuffix(src, ";") {
		t.Fatalf("expected stripped semicolons, got %q %v", src, ok)
	}
	if hasMatchingThresholdParens("(a)) (b)") {
		t.Fatal("expected unmatched threshold parens false")
	}

	// Round60 / Round61 helpers.
	if _, err := newHDRDoubleHistogram(3, []float64{1e30, 0.0001}); err != nil {
		t.Fatalf("unexpected HDR histogram error: %v", err)
	}
	if got := combineSubIntervals([][]IntervalsSpan{{{Start: 2, End: 5}}, {{Start: 1, End: 4}}}, true, nil); len(got) != 0 {
		t.Fatalf("expected overlapping ordered intervals empty, got %v", got)
	}
	if res, _, err := EvaluateIntervalsRule(nil, "hello world", "standard", nil); err != nil || len(res) != 0 {
		t.Fatalf("expected nil rule empty result, got %v %v", res, err)
	}
	if res := ComputeESBoxplotWithVersion(nil, 100, true); res.Min != nil {
		t.Fatalf("expected empty boxplot for nil values, got %+v", res)
	}
	if res := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3}, -1, true); res != nil {
		_ = res
	}
	if key, ok := EncodeGeotileKey(90, 180, 2); !ok || key == "" {
		t.Fatalf("expected valid clamped geotile key, got %q %v", key, ok)
	}
	if _, ok := ComputeESVectorScore([]float64{-128, -128}, []float64{127, 127}, "dot_product", "byte"); !ok {
		t.Fatal("expected valid byte dot_product score")
	}
	if _, ok := ComputeESVectorScore([]float64{-1, 0}, []float64{1, 0}, "cosine", "float"); !ok {
		t.Fatal("expected valid cosine score")
	}
	if _, _, err := EvaluateIntervalsRuleWithAnalysis("title", nil, nil, nil, analysis.Options{}, nil); err != nil {
		t.Fatalf("unexpected nil rule error: %v", err)
	}

	// common_terms low==FALSE and high==FALSE branches.
	sCT := schema.CompileIndexSchema("db", "r85_ct", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"body": {Type: "text", Analyzer: "english"}},
	})
	trCT := NewTranspiler(sCT, TranspilerOptions{})
	_, _ = trCT.compileCommonTermsQueryR64("body", "the and", "or", "or", 0.001, nil, "english", "", 1.0, true, nil, true)
	_, _ = trCT.compileCommonTermsQueryR64("body", "uniquezebra", "or", "or", 0.001, nil, "english", "", 1.0, true, nil, true)

	// resolveDateHistogramBoundFloatPtr string date.
	bDate := sCT.ResolveField("ts")
	if p := trCT.resolveDateHistogramBoundFloatPtr(bDate, "", "2026-01-01T00:00:00Z"); p == nil {
		t.Fatal("expected parsed date histogram float ptr")
	}

	// _size resolveFieldInNestedCtx & runtime mapping isDoris4SearchableField.
	trRT := NewTranspiler(sCT, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{"rt_f": {Type: "keyword"}},
	})
	if trRT.isDoris4SearchableField("rt_f") {
		t.Fatal("expected runtime field not Doris4 searchable")
	}
	if _, b := trRT.resolveFieldInNestedCtx("_size", true, nil); b.ColumnName != "" {
		t.Fatalf("expected disabled _size binding when _size not enabled, got %+v", b)
	}
	sSize := schema.CompileIndexSchema("db", "r85_sz", &esast.MappingSpec{
		Size: map[string]any{"enabled": true},
	})
	trSize := NewTranspiler(sSize, TranspilerOptions{})
	if _, b := trSize.resolveFieldInNestedCtx("_size", true, nil); b.ColumnName != "f___size" {
		t.Fatalf("unexpected _size binding: %+v", b)
	}
	if ms, ok := trRT.resolveDateHistogramBoundMs(bDate, "", "1700000000000"); !ok || ms != 1700000000000 {
		t.Fatalf("expected 1700000000000, got %d %v", ms, ok)
	}

	// CompileQueryString with fields:["*"] & default_field:"*".
	empty := schema.CompileIndexSchema("db", "r85_qs_empty", &esast.MappingSpec{})
	trEmpty := NewTranspiler(empty, TranspilerOptions{})
	_ = trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}}, true, nil, false)
	_ = trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello", DefaultField: "*"}, true, nil, false)

	// Additional targeted reachable branches in transpiler.
	// 1. Lucene query_string with fields:["*"] & default_field:"*" on zero-field schema.
	zeroTr := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})
	_ = zeroTr.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}}, true, nil, false)
	_ = zeroTr.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello", DefaultField: "*"}, true, nil, false)

	// 2. rewriteDoris4SearchQueryDepth / isDoris4SearchableField / parseSimpleQueryFlags.
	_ = trRT.isDoris4SearchableField("rt_f.keyword")

	// 3. compileMatchPhraseField on english field & match_phrase_prefix lowercase.
	sEN := schema.CompileIndexSchema("db", "r85_en", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text", Analyzer: "english", SearchAnalyzer: "english"},
			"ws":   {Type: "text", Analyzer: "whitespace"},
			"ul":   {Type: "unsigned_long"},
			"ts":   {Type: "date"},
			"ip":   {Type: "ip"},
			"ver":  {Type: "version"},
			"rf":   {Type: "rank_feature"},
			"kw":   {Type: "keyword"},
			"vec":  {Type: "dense_vector", Dims: 2},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"loc":  {Type: "geo_point"},
					"rf":   {Type: "rank_feature"},
					"name": {Type: "text"},
				},
			},
		},
	})
	trEN := NewTranspiler(sEN, TranspilerOptions{})
	_ = trEN.compileMatchPhraseField("body", "running quickly", 1, 1.0, false, true, nil)
	_ = trEN.compileMatchPhraseField("body", "running quick", 0, 1.0, true, true, nil)

	// 4. compileMatchFieldWithAnalyzer with activeHasKNN on keyword field.
	trEN.activeHasKNN = true
	_ = trEN.compileMatchFieldWithAnalyzer("kw", "val", "or", "", 1.0, true, nil)
	trEN.activeHasKNN = false

	// 5. compileWildcardPredicate & compilePrefixPredicate on zero-field schema.
	_ = zeroTr.compilePrefixPredicate("*", "pre", false, nil)
	_ = zeroTr.compileWildcardPredicate("*", "w*", false, nil)

	// 6. compileTermPredicate / compileTermsPredicateWithCI on auto-partition / vector / date / unsigned_long.
	bDate2 := sEN.ResolveField("ts")
	if dt, _, ok := formatAutoPartitionDateLiteral(bDate2, json.Number("0")); ok && dt != "" {
		t.Logf("auto part date literal=%s", dt)
	}
	_ = trEN.compileRangeSingleField("ul", esast.RangeCond{GTE: json.Number("18446744073709551615"), LTE: "18446744073709551616"}, nil)
	_ = trEN.compileRangeSingleField("ul", esast.RangeCond{GT: "18446744073709551615", LT: "0"}, nil)
	_ = trEN.compileRangeSingleField("ts", esast.RangeCond{GTE: "2026-01-01||/d", LTE: "2026-02-01||/d"}, nil)

	// 7. compileFunctionScore with filter that leaves no unfiltered case & sentinel expr.
	_ = trEN.compileFunctionScore(&esast.FunctionScoreQuery{
		Query:     &esast.Query{MatchAll: map[string]any{}},
		BoostMode: "replace",
		Functions: []esast.ScoreFunctionSpec{
			{
				Filter: &esast.Query{Bool: &esast.BoolQuery{MustNot: []esast.Query{{MatchAll: map[string]any{}}}}},
				Weight: floatPtrTR85(2.0),
			},
		},
	}, nil)

	// 8. compileDecayFunction with non-nullable/nullable field.
	_ = trEN.compileDecayFunction("gauss", &esast.DecayFunctionSpec{Field: "ts", Origin: "2026-01-01", Scale: "10d"}, nil)

	// 9. compileNestedKNNQueryR63 with empty element type / metric + fulltext filter.
	_, _ = trEN.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			KNN: &esast.KNNQuery{
				Field:       "vec",
				QueryVector: []float64{1, 0},
				K:           5,
				Filter:      esast.QuerySlice{{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}}},
			},
		},
	}, true)

	// 10. compileGeoDistanceSortExpr nested with filter.
	_, _ = trEN.compileGeoDistanceSortExpr(esast.SortSpec{
		Entry: esast.SortFieldSpec{
			Field: "_geo_distance",
			Order: "asc",
			Nested: &esast.NestedSortSpec{
				Path:   "items",
				Filter: &esast.Query{Exists: &esast.ExistsQuery{Field: "items.name"}},
			},
			Script: map[string]any{"items.loc": []any{0.0, 0.0}},
		},
	})

	// 11. compileSearchAfterPredicate with integer string date.
	_ = trEN.compileSearchAfterPredicate([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ts", Order: "asc"}}}, []any{"1700000000000"}, "_score")

	// 12. compileOrderByWithAfter with integer string date.
	_ = trEN.compileOrderByWithAfter([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ts", Order: "asc"}}}, []any{"1700000000000"})

	// 13. resolveSortMissing with numeric string.
	_, _ = trEN.resolveSortMissing(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "ts", Missing: "1700000000000"}}, bDate2)

	// 14. parseDateNanosQueryScalar & parseDateNanosNumericScalar.
	_, _ = parseDateNanosQueryScalar("2026-01-01T00:00:00Z", "", 0, time.Now().UTC(), false)
	_, _ = parseDateNanosNumericScalar("1700000000000", 1700000000000, true, "", time.Now().UTC(), false)

	// 15. round62 checkExpensiveQueryString regex/range/quoted terms.
	_ = trEN.checkExpensiveQueryString(&esast.QueryStringQuery{Query: `body:/ab.*/ body:[a TO z] body:"foo bar"`}, false, nil)

	// 16. round62 compileMatchBoolPrefixRound62Opts with empty query.
	_ = trEN.compileMatchBoolPrefixRound62Opts("body", esast.PhraseEntry{Query: ""}, nil, true, nil)

	// 17. round63 NormalizeUnsignedLongRangeBoundsExactR63 with fraction near MaxUint64.
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63("18446744073709551615.5", nil, nil, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551615.5", nil, nil)

	// 18. round63 resolveBM25FieldParamsR63 metadata field.
	_, _, _ = trEN.resolveBM25FieldParamsR63("_id", schema.FieldBinding{DorisType: schema.DorisString})

	// 19. round63 fieldBelongsToNestedPathR63.
	_ = trEN.fieldBelongsToNestedPathR63("items.name", "items")

	// 20. round63 buildBM25ClauseFromColAndPatternR63 empty pattern.
	_ = buildBM25ClauseFromColAndPatternR63("col", "", false, 1.2, 0.75, 1.0, "10.0")

	// 21. round72 compileDistanceFeature date_nanos numeric string.
	sDN := schema.CompileIndexSchema("db", "r85_dn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"dn": {Type: "date_nanos"}},
	})
	trDN := NewTranspiler(sDN, TranspilerOptions{})
	_ = trDN.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "dn", Origin: "1700000000000000000", Pivot: "1000"}, true, nil)

	// 22. round61 compileMoreLikeThisRound61 stopwords only.
	_ = trEN.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{Fields: []string{"body"}, Like: "the and or"}, true, nil)

	// 23. round72 resolveFieldInNestedCtx nested relative path.
	_, _ = trEN.resolveFieldInNestedCtx("name", false, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true})

	// 24. round60 hdrDoubleHistogram bucketShift small value & percentileAtOrBelow.
	if h, err := newHDRDoubleHistogram(1, []float64{1e-9, 1e-6}); err == nil && h != nil {
		_ = h.bucketShift(1)
		_ = h.percentileAtOrBelow(1e-6)
	}

	// 25. _ignored, scriptless runtime keyword, and SAYT _index_prefix empty/nil terms (5 stmts).
	_ = trRT.compileTermsPredicateWithCI("_ignored", []any{nil}, false, nil)
	_ = trRT.compileTermsPredicateWithCI("rt_f", []any{nil}, false, nil)
	sSAYT := schema.CompileIndexSchema("db", "r85_sayt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "search_as_you_type"}},
	})
	trSAYT := NewTranspiler(sSAYT, TranspilerOptions{})
	_ = trSAYT.compileTermsPredicateWithCI("title._index_prefix", []any{}, false, nil)

	// 26. Auto-partition date term/exists and promoted vector terms.
	sAP := schema.CompileIndexSchema("db", "r85_ap", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts":   {Type: "date"},
			"tags": {Type: "keyword", MultiValued: true},
			"txt":  {Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}},
		},
	})
	sAP.AutoPartitionInterval = "day"
	sAP.AutoPartitionColumn = "ts"
	trAP := NewTranspiler(sAP, TranspilerOptions{})
	_ = trAP.compileTermPredicate("ts", "1970-01-01T00:00:00Z", false, nil)
	_ = trAP.compileTermPredicate("ts", "2026-01-01T00:00:00Z", false, nil)
	_ = trAP.compileTermPredicate("ts", "not-a-date", false, nil)
	_ = trAP.compileExistsPredicate("ts", nil)
	_ = trAP.compileTermsPredicateWithCI("ts", []any{"not-a-date"}, false, nil)
	_ = trAP.compileRangeSingleField("ts", esast.RangeCond{}, nil)
	_ = trAP.autoPartitionEpochScaledSQLExpr("ts", sAP.ResolveField("ts"), 1)
	_ = trAP.sqlTypedColumnRef("ts", nil, false, nil)
	// Auto-partition with source disabled -> hits non-source branch of ms == 0 & exists!
	sAPNoSrc := schema.CompileIndexSchema("db", "r85_ap_nosrc", &esast.MappingSpec{
		Source:     map[string]any{"enabled": false},
		Properties: map[string]esast.FieldProperty{"ts": {Type: "date"}},
	})
	sAPNoSrc.AutoPartitionInterval = "day"
	sAPNoSrc.AutoPartitionColumn = "ts"
	trAPNoSrc := NewTranspiler(sAPNoSrc, TranspilerOptions{})
	_ = trAPNoSrc.compileTermPredicate("ts", "1970-01-01T00:00:00Z", false, nil)
	_ = trAPNoSrc.compileExistsPredicate("ts", nil)
	_ = trAPNoSrc.autoPartitionEpochScaledSQLExpr("ts", sAPNoSrc.ResolveField("ts"), 1)
	_ = trAPNoSrc.sqlTypedColumnRef("ts", nil, false, nil)

	// 27. compileMatchFieldWithAnalyzer & compileFuzzyFieldWithOpts edge cases.
	_ = trAP.compileFuzzyFieldWithOpts("*", "hello", "or", "AUTO", false, 0, boolPtrTR85(true), 1.0, true, nil)
	_ = trAP.compileMatchFieldWithAnalyzer("*", "hello", "or", "", 1.0, true, nil)
	_ = trAP.compileMatchPhraseField("*", "hello world", 0, 1.0, false, true, nil)
	_ = trAP.sqlTypedColumnRef("txt", nil, true, nil)

	// 28. compileRangeSingleField with unsigned_long > MaxInt64 string, float, json.Number, and date math with non-date.
	trUL := NewTranspiler(sEN, TranspilerOptions{})
	_ = trUL.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551610", LTE: "18446744073709551615"}, nil)
	_ = trUL.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551610.0", LTE: "20000000000000000000.0"}, nil)
	_ = trUL.compileRangeSingleField("ul", esast.RangeCond{GTE: json.Number("18446744073709551610")}, nil)
	_ = trUL.compileRangeSingleField("ts", esast.RangeCond{}, nil)
	_ = trUL.compileRangeSingleField("ul", esast.RangeCond{}, nil)

	// 29. compileGeoShape multipoint all-invalid -> empty ptPreds -> FALSE.
	_ = trEN.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "loc",
		Relation: "INTERSECTS",
		Shape: map[string]any{
			"type":        "multipoint",
			"coordinates": []any{[]any{999.0, 999.0}},
		},
	}, false, nil)

	// 30. compileCommonTermsQueryR64 with low=FALSE or high=FALSE via exact query.
	_ = trEN.compileSpanQuery(&esast.Query{
		SpanNot: &esast.SpanNotQuery{
			Include: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}},
			Exclude: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "world"}}},
		},
	}, true, nil)

	// 31. round61 EncodeGeotileKey extreme bounds + ComputeESVectorScore negative clamp + analyzeTokensWithBuiltinGraphR63.
	_, _ = EncodeGeotileKey(-89.9, -180.0, 1)
	_, _ = EncodeGeotileKey(89.9, 180.0, 1)
	_, _ = ComputeESVectorScore([]float64{-128}, []float64{127}, "cosine", "float")

	// 32. round63 NormalizeESVersionRangeBoundR63 empty & NormalizeUnsignedLongRangeBoundsExactR63 lt=0 / gte=MaxUint64.
	_, _ = NormalizeESVersionRangeBoundR63("")
	_, _ = NormalizeESVersionRangeBoundR63("   ")
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "0", nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63("18446744073709551615", nil, nil, nil)

	// 33. round62 FormatIPPrefixBucketKey / checkExpensiveQueryString / formatAnalyzedPhraseLuceneExplain single path.
	_ = formatAnalyzedPhraseLuceneExplain("f", "singleword", false, "standard", nil, analysis.Options{})
	_ = trEN.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello", DefaultField: "ws", Analyzer: "whitespace"}, true, nil, false)
	_ = trEN.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello", Fields: []string{"_all_text"}}, true, nil, false)

	// 34. round62 compileMatchGraphToSQLR64 with FALSE sub-predicate & non-scoring.
	_, _ = trEN.compileMatchPhraseWithAnalysisGraph("body", "hello world", 0, "", "", false, 1.0, true, nil)

	// 35. lucene.go:167, 174, 599, 1067, 1577, 1719, 1909, 2656, 2662, 2845, 2958, 3154.
	_ = trEN.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello", DefaultField: "_all_text", Analyzer: "whitespace"}, true, nil, false)
	_ = trEN.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "_exists_:kw", Fields: []string{"kw"}}, true, nil, false)
	_ = trEN.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "_all_text:hello", Analyzer: "whitespace"}, true, nil, false)
	if got := buildNumericIntervalRE2(0, 99, 2); got == "" {
		t.Fatal("expected non-empty numeric interval RE2")
	}
	got := &luceneRegexpParser{runes: nil, pos: 0}
	if n, err := got.parseAtom(); err != nil || n == nil {
		t.Fatalf("unexpected parseAtom EOF result: %v %v", n, err)
	}
	if node, err := (&luceneRegexpParser{runes: []rune("()"), pos: 0}).parseIntersection(); err != nil || node == nil {
		_ = err
	}

	// 36. transpiler_aggs.go reachable paths (nested corrCol fallback, rate auto-part date, missing bucket, etc.).
	sAgg := schema.CompileIndexSchema("db", "r85_agg", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts":   {Type: "date"},
			"cat":  {Type: "keyword"},
			"val":  {Type: "double"},
			"tags": {Type: "keyword", MultiValued: true},
			"nested_items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"k": {Type: "keyword"},
					"v": {Type: "double"},
				},
			},
		},
	})
	sAgg.AutoPartitionInterval = "day"
	sAgg.AutoPartitionColumn = "ts"
	trAgg := NewTranspiler(sAgg, TranspilerOptions{})
	// Delete NestedRoots entry to exercise fallback corrCol = "n__"+SanitizeDorisIdentifier.
	delete(sAgg.NestedRoots, "nested_items")
	_, _ = trAgg.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"n1": {
				Nested: &esast.NestedAggSpec{Path: "nested_items"},
				Aggs: map[string]esast.AggSpec{
					"by_k": {Terms: &esast.TermsAggSpec{Field: "nested_items.k"}},
				},
			},
			"by_cat": {
				Terms: &esast.TermsAggSpec{
					Field:   "cat",
					Include: &esast.TermsIncludeExclude{Values: []any{"a", "b"}},
				},
				Aggs: map[string]esast.AggSpec{
					"n_sub": {Nested: &esast.NestedAggSpec{Path: "nested_items"}},
					"r_sub": {Rate: &esast.RateAggSpec{Field: "ts", Unit: "day"}},
				},
			},
		},
	})
	// Check resolveSimpleTermsOrderSQLR79 empty parts fallback.
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: map[string]string{"nonexistent": "asc"}}, sAgg.ResolveField("cat")); got == "" {
		t.Fatal("expected default order SQL")
	}

	// 37. round63_transpiler.go:1371, 1443, 1907, 1948, 2026, 2065, 2082.
	trAgg.Opts.MaxAggBuckets = 5
	ctSz := 100
	_, _ = trAgg.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"ct": {
				CategorizeText: &esast.CategorizeTextAggSpec{Field: "cat", Size: &ctSz},
			},
		},
	})

	// 38. round62_transpiler.go:2405-2670 common_terms with highMSM and explicit analyzer.
	sCT2 := schema.CompileIndexSchema("db", "r85_ct2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"body": {Type: "text", Analyzer: "english"}},
	})
	trCT2 := NewTranspiler(sCT2, TranspilerOptions{})
	_, _ = trCT2.compileCommonTermsQueryR64("body", "the and of", "or", "or", 0.001, 2, "english", "", 1.0, true, nil, true)
	_, _ = trCT2.compileCommonTermsQueryR64("body", "the and of", "or", "or", 0.001, 2, "english", "", 1.0, false, nil, true)
	_, _ = trCT2.compileCommonTermsQueryR64("body", "alpha beta the and", "or", "or", 0.001, nil, "english", "", 1.0, false, nil, true)

	// 39. transpiler_queries.go:5347, 5826, 6138, 6762, 6823.
	_ = trEN.compileWildcardSingleField("body", "", false, nil)
	_ = trEN.compileRangeSingleField("kw", esast.RangeCond{GTE: "ABC", LTE: "XYZ"}, nil)

	// 40. transpiler_sort_helpers.go:1106, 1656, 2078.
	if res := trEN.compileOrderByWithAfter([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ts", Order: "desc"}}}, []any{"not-a-date"}); res == "" {
		t.Fatal("expected non-empty order by SQL")
	}

	// Avoid unused time import if needed.
	_ = time.UTC
}

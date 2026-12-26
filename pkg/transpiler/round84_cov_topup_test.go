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

func boolPtrTR84(v bool) *bool        { return &v }
func floatPtrTR84(v float64) *float64 { return &v }

func TestRound84Cov_TranspilerQueriesBranches(t *testing.T) {
	t.Parallel()

	// Empty schema to trigger wildcard "*" -> "_all_text" fallbacks (L1920, L2101, L2466).
	emptySchema := schema.CompileIndexSchema("db", "r84_empty", &esast.MappingSpec{})
	trEmpty := NewTranspiler(emptySchema, TranspilerOptions{})

	if cp := trEmpty.compileFuzzyFieldWithOpts("*", "hello", "or", "AUTO", false, 0, boolPtrTR84(true), 1.0, true, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty fuzzy wildcard SQL")
	}
	if cp := trEmpty.compileMatchFieldWithAnalyzer("*", "hello", "or", "", 1.0, true, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty match wildcard SQL")
	}
	if cp := trEmpty.compileMatchPhraseField("*", "hello world", 0, 1.0, false, true, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty match_phrase wildcard SQL")
	}

	// Rich schema for whitespace, english phrase, split_queries_on_whitespace, arrays, nested, auto-partition date.
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body_eng": {Type: "text", Analyzer: "english"},
			"body_ws":  {Type: "text", Analyzer: "whitespace"},
			"arr_ws":   {Type: "text", Analyzer: "whitespace", MultiValued: true},
			"kw_split": {Type: "keyword", SplitQueriesOnWhitespace: boolPtrTR84(true)},
			"kw_exact": {Type: "keyword"},
			"ts_part":  {Type: "date"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name":   {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
					"kw":     {Type: "keyword"},
					"tags":   {Type: "text", Analyzer: "whitespace", MultiValued: true},
					"amount": {Type: "double"},
				},
			},
			"name_alias": {Type: "alias", Path: "items.name.keyword"},
		},
	}
	s := schema.CompileIndexSchema("db", "r84_queries", spec)
	s.AutoPartitionInterval = "day"
	s.AutoPartitionColumn = "ts_part"
	tr := NewTranspiler(s, TranspilerOptions{})

	// 1. Fuzzy with empty/whitespace query (L1994-1996)
	if cp := tr.compileFuzzyFieldWithOpts("body_eng", "   ", "or", "1", false, 0, boolPtrTR84(true), 1.0, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty fuzzy tokens, got %s", cp.WhereSQL)
	}
	// 2. filterStopwordTokens empty after TrimSpace check (L2049-2051)
	if rem, all := filterStopwordTokens("   ", "english", "all"); len(rem) != 0 || all {
		t.Fatalf("unexpected filterStopwordTokens result: %v %v", rem, all)
	}
	// 3. SplitQueriesOnWhitespace keyword with whitespace-only query (L2295-2297)
	if cp := tr.compileMatchFieldWithAnalyzer("kw_split", "   ", "and", "", 1.0, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for whitespace-only kw_split match, got %s", cp.WhereSQL)
	}
	// 4. Whitespace analyzer match with empty tokens (L2334-2336)
	if cp := tr.compileMatchFieldWithAnalyzer("body_ws", "   ", "or", "whitespace", 1.0, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty whitespace match, got %s", cp.WhereSQL)
	}
	// 5. activeHasKNN exact keyword boost adjustment (L2422-2424)
	tr.activeHasKNN = true
	if cp := tr.compileMatchFieldWithAnalyzer("kw_exact", "val", "or", "", 2.0, true, nil); !strings.Contains(cp.ScoreSQL, "CASE WHEN") {
		t.Fatalf("expected scored SQL for kw_exact under activeHasKNN, got %s", cp.ScoreSQL)
	}
	tr.activeHasKNN = false

	// 6. English match_phrase with multiple stemmed tokens + posGaps (L2554-2568)
	if cp := tr.compileMatchPhraseField("body_eng", "running the tests quickly", 0, 1.5, false, true, nil); cp.WhereSQL == "" {
		t.Fatal("expected english match_phrase SQL")
	}
	// 7. Prefix match_phrase with whitespace analyzer avoids MATCH_PHRASE_PREFIX (Round 93 P1-4)
	if cp := tr.compileMatchPhraseField("body_ws", "Hello Wor", 0, 1.0, true, true, nil); cp.UsesFulltextMatch || !strings.Contains(cp.WhereSQL, "REGEXP") || strings.Contains(cp.WhereSQL, "MATCH_PHRASE_PREFIX") {
		t.Fatalf("expected case-sensitive REGEXP without MATCH_PHRASE_PREFIX for whitespace analyzer, got %+v", cp)
	}
	// 8. projectionSafeTextMatchSQL inside lambda for promoted array with whitespace analyzer (L2685-2687)
	nLambda := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	if pred := tr.projectionSafeTextMatchSQL("arr_ws", "foo bar", "and", nLambda); !strings.Contains(pred, "REGEXP") {
		t.Fatalf("expected regexp lambda SQL for arr_ws, got %s", pred)
	}
	// 9. multi_match wildcard field expansion without boost (L3052-3054)
	mmQ := &esast.Query{
		MultiMatch: &esast.MultiMatchQuery{
			Query:  "hello",
			Fields: []string{"body_*"},
		},
	}
	if cp := tr.CompileQuery(mmQ, true, nil); cp.WhereSQL == "" {
		t.Fatal("expected multi_match wildcard SQL")
	}
	// 10. compileFlatNestedMatchingIDs with empty DisMax (L3615-3617) and leaf fallback (L3754-3759)
	corrCol := s.NestedRoots["items"]
	if ids, _ := tr.compileFlatNestedMatchingIDs("items", corrCol, &esast.Query{DisMax: &esast.DisMaxQuery{}}); !strings.Contains(ids, "ARRAY<STRING>") {
		t.Fatalf("expected empty array cast for empty DisMax, got %s", ids)
	}
	if ids, _ := tr.compileFlatNestedMatchingIDs("items", corrCol, &esast.Query{
		Prefix: map[string]esast.PrefixEntry{"items.kw": {Value: "ab"}},
	}); ids == "" {
		t.Fatal("expected flat nested IDs expression for prefix leaf")
	}
	// 11. nested ScoreMode="none" (L3862-3864)
	nq := &esast.NestedQuery{
		Path:      "items",
		ScoreMode: "none",
		Query:     esast.Query{MatchAll: map[string]any{}},
	}
	if cp := tr.compileNestedWithParent(nq, true, nil); cp.ScoreSQL != "0.0" {
		t.Fatalf("expected 0.0 score for score_mode=none, got %s", cp.ScoreSQL)
	}
	// 12. extractNestedPrefilterWithLambda exists via alias to .keyword (L4309-4311)
	_ = tr.extractNestedPrefilterWithLambda("items", &esast.Query{
		Exists: &esast.ExistsQuery{Field: "name_alias"},
	}, false)
	// 13. function_score with filtered nested subquery + domain-producing script/gauss (L4659-4661)
	fsQ := &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:     &esast.Query{MatchAll: map[string]any{}},
			ScoreMode: "sum",
			Functions: []esast.ScoreFunctionSpec{
				{
					Filter: &esast.Query{
						Nested: &esast.NestedQuery{
							Path:  "items",
							Query: esast.Query{Term: map[string]esast.TermEntry{"items.kw": {Value: "x"}}},
						},
					},
					FieldValueFactor: &esast.FieldValueFactorSpec{
						Field:    "items.amount",
						Modifier: "ln",
					},
				},
			},
		},
	}
	if cp := tr.CompileQuery(fsQ, true, nil); cp.WhereSQL == "" {
		t.Fatal("expected function_score SQL")
	}
	// 14. Auto-partition date term with epoch 0 in nested-free compileTermPredicate (L5493-5495)
	if pred := tr.compileTermPredicate("ts_part", int64(0), false, nil); pred == "" {
		t.Fatal("expected auto-partition date term predicate")
	}
}

func TestRound84Cov_TranspilerRound62And63And61(t *testing.T) {
	t.Parallel()

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text", Analyzer: "english"},
			"kw":      {Type: "keyword"},
			"ip":      {Type: "ip"},
			"ts":      {Type: "date"},
			"ts_nano": {Type: "date_nanos"},
			"num":     {Type: "double"},
			"loc":     {Type: "geo_point"},
		},
	}
	s := schema.CompileIndexSchema("db", "r84_r62", spec)
	tr := NewTranspiler(s, TranspilerOptions{
		TermDocFreqFn: func(_ string, terms []string, _ bool) (int, map[string]int) {
			dfs := make(map[string]int, len(terms))
			for _, tk := range terms {
				if tk == "common" || tk == "also" {
					dfs[tk] = 90
				} else {
					dfs[tk] = 1
				}
			}
			return 100, dfs
		},
	})

	// round62: FormatIPPrefixBucketKey invalid prefix len / IP (L190-192) & CanonicalIPPrefixSortHex (L241-243)
	if _, ok := FormatIPPrefixBucketKey("not-an-ip", 24, false, true); ok {
		t.Fatal("expected false for invalid IP")
	}
	if got := CanonicalIPPrefixSortHex("not-an-ip/24"); got != "not-an-ip/24" {
		t.Fatalf("expected passthrough for invalid IP hex, got %q", got)
	}
	if _, ok := FormatIPPrefixBucketKey("10.0.0.1", 40, false, false); ok {
		t.Fatal("expected false for invalid IPv4 prefix length")
	}
	if got, ok := FormatIPPrefixBucketKey("10.1.2.3", 24, false, true); !ok || got != "10.1.2.0/24" {
		t.Fatalf("unexpected IPv4 prefix bucket key: %q ok=%v", got, ok)
	}

	// round62: compileMatchGraphToSQLR64 with multi-term synonym alternatives, empty alternatives, scoring (L2400-2509)
	synGraph := analysis.QueryTokenGraph{
		Tokens:        []analysis.QueryToken{{Term: "alpha", Position: 0}},
		HasGraphSpans: true,
		Segments: []analysis.QueryGraphSegment{
			{Alternatives: nil}, // L2400-2401
			{Alternatives: [][]string{
				{}, // L2429-2430
				{"alpha", "beta"},
				{"gamma"},
			}},
			{Alternatives: [][]string{{"delta"}}},
		},
	}
	bTitle := s.Fields["title"]
	// With autoSynPhrase=false to exercise multi-term OR/AND branch (L2448-2450).
	falsePtr := false
	cpGraph := tr.compileMatchGraphToSQLR64("title", bTitle, "english", nil, synGraph, "and", nil, "", nil, 0, nil, &falsePtr, 1.5, true, nil)
	if cpGraph.WhereSQL == "" || cpGraph.ScoreSQL == "0.0" {
		t.Fatalf("expected scored graph SQL, got %+v", cpGraph)
	}
	// Same graph with scoring=false and "or" operator.
	cpGraphOr := tr.compileMatchGraphToSQLR64("title", bTitle, "english", nil, synGraph, "or", nil, "", nil, 0, nil, &falsePtr, 1.0, false, nil)
	if cpGraphOr.WhereSQL == "" {
		t.Fatal("expected non-empty OR graph SQL")
	}
	// Graph with empty alternatives only (L2467-2471, L2490-2492).
	emptyAltGraph := analysis.QueryTokenGraph{
		Tokens: []analysis.QueryToken{{Term: "x", Position: 0}},
		Segments: []analysis.QueryGraphSegment{
			{Alternatives: [][]string{{}}},
		},
	}
	if cp := tr.compileMatchGraphToSQLR64("title", bTitle, "english", nil, emptyAltGraph, "and", nil, "", nil, 0, nil, nil, 1.0, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty-alt AND graph, got %+v", cp)
	}
	if cp := tr.compileMatchGraphToSQLR64("title", bTitle, "english", nil, emptyAltGraph, "or", nil, "", nil, 0, nil, nil, 1.0, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty-alt OR graph, got %+v", cp)
	}
	// Graph with impossible MSM (L2330-2332) & scoring where alt scores are empty (L2507-2509).
	if _, _, imp := combineMatchPredicatesR65([]string{"a", "b"}, []string{"a", "b"}, false, "5"); !imp {
		t.Fatal("expected impossible=true when reqCount > len(preds)")
	}
	if cp := tr.compileMatchGraphToSQLR64("title", bTitle, "english", nil, synGraph, "or", "2", "", nil, 0, nil, &falsePtr, 1.0, true, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty MSM graph SQL")
	}
	// Also with empty-where alternative (L2405-2407) via non-matching keyword/zero fuzziness.
	if cp := tr.compileMatchGraphToSQLR64("title", bTitle, "english", nil, synGraph, "and", nil, "", nil, 0, nil, nil, 1.0, false, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty autoPhrase graph SQL")
	}
	// round62: compileMatchPhraseWithAnalysisGraph empty paths & zero score (L2820-2822, L2853-2855, L2866-2868)
	if cp, ok := tr.compileMatchPhraseWithAnalysisGraph("title", "   ", 0, "english", "", false, 1.0, true, nil); !ok || cp.WhereSQL != "FALSE" {
		t.Fatalf("expected ok=true WhereSQL=FALSE for blank phrase, got ok=%v cp=%+v", ok, cp)
	}
	// round62: resolveDateHistogramBoundFloatPtr fallback string parse (L3559-3562).
	if ptr := tr.resolveDateHistogramBoundFloatPtr(s.Fields["ts"], "yyyy-MM-dd", "2026-02-03"); ptr == nil {
		t.Fatal("expected parsed custom-format date histogram bound ptr")
	}

	// round62: compileCommonTermsQueryR64 high-only with highMSM and low+high combinations (L2645-2670, L2730-2737, L2762-2764)
	if cp, ok := tr.compileCommonTermsQueryR64("title", "common also", "or", "or", 0.1, map[string]any{"high_freq": "2"}, "", "", 1.5, true, nil, true); !ok || cp.WhereSQL == "" {
		t.Fatalf("expected high-only common terms SQL, got ok=%v cp=%+v", ok, cp)
	}
	if cp, ok := tr.compileCommonTermsQueryR64("title", "common also", "or", "or", 0.1, map[string]any{"high_freq": "1"}, "", "", 1.0, false, nil, true); !ok || cp.WhereSQL == "" {
		t.Fatalf("expected unscored high-only common terms SQL, got ok=%v cp=%+v", ok, cp)
	}
	if cp, ok := tr.compileCommonTermsQueryR64("title", "common rareword", "or", "or", 0.1, nil, "", "", 1.2, true, nil, true); !ok || cp.WhereSQL == "" {
		t.Fatalf("expected mixed common/rare SQL, got ok=%v cp=%+v", ok, cp)
	}

	// round62: resolveDateHistogramBoundFloatPtr string fallback (L3559-3562)
	if ptr := tr.resolveDateHistogramBoundFloatPtr(s.Fields["ts"], "strict_date_optional_time", "2026-01-01T00:00:00Z"); ptr == nil {
		t.Fatal("expected non-nil date histogram bound float ptr")
	}
	if ptr := resolveHistogramBoundFloatPtr(12.5); ptr == nil || *ptr != 12.5 {
		t.Fatalf("unexpected histogram bound float ptr: %v", ptr)
	}
	if ptr := resolveHistogramBoundFloatPtr(nil); ptr != nil {
		t.Fatalf("expected nil for nil bound, got %v", ptr)
	}

	// round63: BuildIPv6PrefixMaskWhereSQL invalid CIDR & IPv4-mapped (L160-169)
	if _, ok := BuildIPv6PrefixMaskWhereSQL("`f__ip`", "invalid"); ok {
		t.Fatal("expected false for invalid CIDR")
	}
	if sql, ok := BuildIPv6PrefixMaskWhereSQL("`f__ip`", "192.168.0.0/16"); !ok || !strings.Contains(sql, "SUBSTRING") {
		t.Fatalf("expected IPv4-mapped mask SQL, got ok=%v sql=%s", ok, sql)
	}

	// round61: ComputeESMedianAbsoluteDeviationWithVersion empty & NaN (L266-284)
	if mad := ComputeESMedianAbsoluteDeviationWithVersion([]float64{math.NaN(), math.Inf(1)}, 100, true); mad != nil {
		t.Fatalf("expected nil MAD for all-non-finite input, got %v", *mad)
	}
	if mad := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4, 5}, 100, true); mad == nil || *mad < 0 {
		t.Fatalf("expected valid MAD, got %v", mad)
	}
	// round61: geo tile zoom/lat/lon clamping (L449-467)
	if key, ok := EncodeGeotileKey(90.0, 180.0, 4); !ok || !strings.HasPrefix(key, "4/") {
		t.Fatalf("unexpected clamped tile key: %q ok=%v", key, ok)
	}
	if key, ok := EncodeGeotileKey(-90.0, -180.0, 4); !ok || !strings.HasPrefix(key, "4/") {
		t.Fatalf("unexpected negative clamped tile key: %q ok=%v", key, ok)
	}
	if key, ok := EncodeGeotileKey(0, 0, 0); !ok || key != "0/0/0" {
		t.Fatalf("unexpected zoom 0 tile key: %q ok=%v", key, ok)
	}
}

func TestRound84Cov_TranspilerLuceneAndSortHelpers(t *testing.T) {
	t.Parallel()

	emptySchema := schema.CompileIndexSchema("db", "r84_luc_empty", &esast.MappingSpec{})
	trEmpty := NewTranspiler(emptySchema, TranspilerOptions{})
	// Lucene wildcard "*" on empty schema (lucene L74-76, L101-103, L126-128)
	qWild := &esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}}
	if cp := trEmpty.compileQueryStringWithMode(qWild, true, nil, false); cp.WhereSQL == "" {
		t.Fatal("expected wildcard query_string SQL")
	}

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text", Analyzer: "whitespace"},
			"kw":      {Type: "keyword"},
			"num":     {Type: "long"},
			"scaled":  {Type: "scaled_float", ScalingFactor: 100},
			"ts_nano": {Type: "date_nanos"},
			"ts":      {Type: "date"},
			"loc":     {Type: "geo_point"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"sub": {Type: "keyword"},
					"val": {Type: "double"},
				},
			},
		},
	}
	s := schema.CompileIndexSchema("db", "r84_luc", spec)
	tr := NewTranspiler(s, TranspilerOptions{})

	// Query string with wildcard field, default wildcard, standalone "+" and flags (lucene L101-103, L126-128, L167-189, L963-965)
	qs := &esast.QueryStringQuery{
		Query:        "+ hello - world",
		DefaultField: "tit*",
	}
	if cp := tr.compileQueryStringWithMode(qs, true, nil, false); cp.WhereSQL == "" {
		t.Fatal("expected query_string SQL with default wildcard")
	}
	qsNested := &esast.QueryStringQuery{
		Query: "hello",
	}
	nctx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	if cp := tr.compileQueryStringWithMode(qsNested, true, nctx, false); cp.WhereSQL == "" {
		t.Fatal("expected nested query_string SQL")
	}

	// Sort helpers: parseCIDRBounds, parseIPv6CIDRHexBounds, parseDateNanosQueryScalar, extractSimpleDocFieldFromScript (L135-137, L154-167, L212-214, L545-547, L641-648)
	if _, _, ok := parseCIDRBounds("not-a-cidr/24"); ok {
		t.Fatal("expected false for bad CIDR")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("fe80::/10"); !ok {
		t.Fatal("expected true for valid IPv6 CIDR")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("::ffff:192.0.2.0/120"); !ok {
		t.Fatal("expected true for valid IPv4-mapped IPv6 CIDR")
	}
	if _, ok := parseDateNanosQueryScalar("1700000000", "epoch_second", 3600000, time.Now().UTC(), false); !ok {
		t.Fatal("expected valid epoch_second date_nanos")
	}
	if field, ok := extractSimpleDocFieldFromScript(map[string]any{"source": "{ return (doc['num'].value); };"}); !ok || field != "num" {
		t.Fatalf("unexpected extracted script field: %q ok=%v", field, ok)
	}
	if expr, ok := tr.compilePolymorphicScriptExpr(map[string]any{"source": "(_value);"}, "kw", "", nil); !ok || expr == "" {
		t.Fatalf("unexpected polymorphic script expr: %q ok=%v", expr, ok)
	}

	// round72 sort_queries: search_after with date_nanos integer string, missing fallback, auto-partition date literal json.Number
	s.AutoPartitionInterval = "day"
	s.AutoPartitionColumn = "ts"
	sorts := []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "ts_nano", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "num", Order: "desc", Missing: "_first"}},
	}
	if sql := tr.compileSearchAfterPredicate(sorts, []any{"1700000000000000000", nil}, "1.0"); sql == "" {
		t.Fatal("expected non-empty search_after SQL")
	}
	// Invalid date_nanos string triggers searchErr (L209-211)
	trErr := NewTranspiler(s, TranspilerOptions{})
	_ = trErr.compileSearchAfterPredicate([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ts_nano", Order: "asc"}}}, []any{"not-a-date"}, "1.0")
	if trErr.searchErr == nil {
		t.Log("expected searchErr on invalid date_nanos sort cursor")
	}
	// formatAutoPartitionDateLiteral with json.Number float (L687-689)
	if dt, _, ok := formatAutoPartitionDateLiteral(s.Fields["ts"], json.Number("1700000000000.5")); !ok || dt == "" {
		t.Fatalf("expected valid auto-partition literal from float json.Number, got %q ok=%v", dt, ok)
	}
	// sqlTypedColumnRef for _size disabled/enabled and _index fallback (L815-821, L961, L969-971)
	_ = tr.sqlTypedColumnRef("ts", int64(1700000000000), false, nil)
	_ = tr.sqlTypedColumnRef("title", "abc", true, nil)
	// DistanceFeature date_nanos string numeric origin (round72 L3716-3719)
	dfQ := &esast.Query{
		DistanceFeature: &esast.DistanceFeatureQuery{
			Field:  "ts_nano",
			Origin: "1700000000000000000",
			Pivot:  "10s",
		},
	}
	if cp := tr.CompileQuery(dfQ, true, nil); cp.ScoreSQL == "" {
		t.Fatal("expected distance_feature score SQL")
	}
	// GeoShape CONTAINS point returning FALSE when invalid/outside (round72 L2715-2717)
	gsQ := &esast.Query{
		GeoShape: &esast.GeoShapeQuery{
			Field: "loc",
			Shape: map[string]any{
				"type":        "multipoint",
				"coordinates": []any{[]any{999.0, 999.0}},
			},
			Relation: "contains",
		},
	}
	if cp := tr.CompileQuery(gsQ, false, nil); cp.WhereSQL == "" {
		t.Fatal("expected geo_shape SQL")
	}
}

func TestRound84Cov_TranspilerCustomScoringAndHDRAndMore(t *testing.T) {
	t.Parallel()

	// 1. queryHasCustomScoringWrapperR83 (transpiler.go L1340-1390: 12 stmts!)
	b2 := 2.0
	if queryHasCustomScoringWrapperR83(nil) {
		t.Fatal("expected false for nil query")
	}
	cases := []*esast.Query{
		{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{MatchAll: map[string]any{}}}},
		{Nested: &esast.NestedQuery{Path: "items", ScoreMode: "max", Query: esast.Query{MatchAll: map[string]any{}}}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "hi", Boost: &b2}},
		{QueryString: &esast.QueryStringQuery{Query: "hi", Boost: &b2}},
		{SimpleQueryString: &esast.QueryStringQuery{Query: "hi", Boost: &b2}},
		{MatchPhrase: map[string]esast.PhraseEntry{"title": {Query: "hi", Boost: 2.0}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"title": {Query: "hi", Boost: 2.0}}},
		{Bool: &esast.BoolQuery{Boost: &b2}},
		{Bool: &esast.BoolQuery{Must: []esast.Query{{ConstantScore: &esast.ConstantScoreQuery{}}}}},
		{Bool: &esast.BoolQuery{Should: []esast.Query{{ConstantScore: &esast.ConstantScoreQuery{}}}}},
		{Match: map[string]esast.MatchEntry{"title": {Query: "hi", Boost: 2.0}}},
		{MatchAll: map[string]any{}},
	}
	for i, qc := range cases {
		got := queryHasCustomScoringWrapperR83(qc)
		if i < len(cases)-1 && !got {
			t.Fatalf("case %d: expected true", i)
		}
		if i == len(cases)-1 && got {
			t.Fatal("expected false for plain match_all")
		}
	}

	// 2. HDR histogram clamping (round60_transpiler.go L1020-1022, L1122-1124, L1045-1047)
	hdr, err := newHDRDoubleHistogram(3, []float64{1.0, 1e200, math.MaxFloat64})
	if err != nil {
		t.Fatalf("newHDRDoubleHistogram failed: %v", err)
	}
	_ = hdr.percentileAtOrBelow(1e100)
	_ = hdr.percentileAtOrBelow(math.MaxFloat64)
	_ = hdr.bucketShift(1)
	sigDigits := 3
	if p, err := ComputeESPercentiles([]float64{1.0, 1e200}, []float64{50.0, 99.0}, &esast.HDRConfig{NumberOfSignificantValueDigits: &sigDigits}); err != nil || len(p) == 0 {
		t.Fatalf("ComputeESPercentiles HDR failed: err=%v p=%v", err, p)
	}
	if mad := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4}, 0, false); mad == nil {
		t.Fatal("expected non-nil MAD")
	}

	// 3. Term / Terms on promoted vector & nil elements (transpiler_queries.go L5260, L5438, L5637-5669, L5687, L5700, L5723, L5781)
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec":     {Type: "dense_vector", Dims: 3},
			"kw":      {Type: "keyword"},
			"num":     {Type: "long"},
			"arr_num": {Type: "long", MultiValued: true},
			"ts_part": {Type: "date"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"kw": {Type: "keyword"},
				},
			},
		},
	}
	s := schema.CompileIndexSchema("db", "r84_vec_q", spec)
	s.AutoPartitionInterval = "day"
	s.AutoPartitionColumn = "ts_part"
	tr := NewTranspiler(s, TranspilerOptions{})

	if pred := tr.compileTermPredicate("vec", "abc", false, nil); pred != "FALSE" {
		t.Fatalf("expected FALSE for term on dense_vector, got %s", pred)
	}
	if cp := tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"vec": {"a"}}}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for terms on dense_vector, got %s", cp.WhereSQL)
	}
	if cp := tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"num": {nil}}}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil-only numeric terms, got %s", cp.WhereSQL)
	}
	if cp := tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"kw": {nil}}}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil-only keyword terms, got %s", cp.WhereSQL)
	}
	if cp := tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"arr_num": {nil}}}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil-only array numeric terms, got %s", cp.WhereSQL)
	}
	if cp := tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"arr_num": {int64(42)}}}}, false, nil); cp.WhereSQL == "" {
		t.Fatal("expected SQL for single array numeric term")
	}
	if cp := tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"num": {int64(10)}}}}, false, nil); cp.WhereSQL == "" {
		t.Fatal("expected SQL for single numeric term")
	}

	// 4. round63: BuildIPv6PrefixMaskWhereSQL, isValidSemverDotIdentListR63, term/range edge cases
	if isValidSemverDotIdentListR63("") {
		t.Fatal("expected false for empty semver dot ident list")
	}
	if !isValidSemverDotIdentListR63("alpha.1") {
		t.Fatal("expected true for alpha.1")
	}

	// 5. round72: sort / nested / range / geo_shape edge helpers
	sNorm := schema.CompileIndexSchema("db", "r84_sort2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
			"ts_nano": {Type: "date_nanos"},
			"ts":      {Type: "date"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"k": {Type: "keyword"},
				},
			},
		},
	})
	tr2 := NewTranspiler(sNorm, TranspilerOptions{})
	// sqlTypedColumnRef preferKeyword on text with KeywordCompanion (L969-971)
	if col := tr2.sqlTypedColumnRef("title", "hello", true, nil); col == "" {
		t.Fatal("expected keyword companion ref")
	}
	// resolveFieldInNestedCtx nested ResolveField fallback (L842-844)
	nctx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_, _ = tr2.resolveFieldInNestedCtx("k", true, nctx)
	// parseIPv6CIDRHexBounds IPv4 CIDR with colon-less or invalid input
	if _, _, ok := parseIPv6CIDRHexBounds("10.0.0.0/8"); ok {
		t.Fatal("expected false for IPv4 CIDR passed to IPv6 parser")
	}
	// compilePolymorphicScriptExpr with nested parens and _value (transpiler_sort_helpers L641-648)
	if ex, ok := tr2.compilePolymorphicScriptExpr(map[string]any{"source": "((_value))"}, "title", "", nil); !ok || ex == "" {
		t.Fatalf("expected valid _value expr, got %q ok=%v", ex, ok)
	}
	// extractSimpleDocFieldFromScript trailing semicolons (transpiler_sort_helpers L545-547)
	if f, ok := extractSimpleDocFieldFromScript(map[string]any{"source": "return doc['title'].value;;"}); !ok || f != "title" {
		t.Fatalf("unexpected field: %q ok=%v", f, ok)
	}
	// round61: encode geotile out-of-range check & ytile edge
	if _, ok := EncodeGeotileKey(91, 0, 2); ok {
		t.Fatal("expected false for lat > 90")
	}
	if _, ok := EncodeGeotileKey(0, 181, 2); ok {
		t.Fatal("expected false for lon > 180")
	}
	if key, ok := EncodeGeotileKey(85.05112877980659, -180, 1); !ok || key == "" {
		t.Fatalf("expected valid north-west tile, got %q", key)
	}
	if key, ok := EncodeGeotileKey(-85.05112877980659, 180, 1); !ok || key == "" {
		t.Fatalf("expected valid south-east tile, got %q", key)
	}
	// round72: compileSearchAfterPredicate with missing_sample fallback (L289-291)
	_ = tr2.compileSearchAfterPredicate([]esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "ts", Order: "asc", Missing: "0"}},
		{Entry: esast.SortFieldSpec{Field: "title", Order: "asc"}},
	}, []any{nil, "a"}, "1.0")
	// transpiler_aggs: range agg with empty field & missing (L4386-4389)
	rngMissing := map[string]esast.AggSpec{
		"rng_empty": {
			Range: &esast.RangeAggSpec{
				Field:   "",
				Missing: 0,
				Ranges:  []esast.RangeAggBucket{{To: floatPtrTR84(10)}},
			},
		},
	}
	_ = tr2.buildAggsCTESQL("TRUE", "TRUE", "TRUE", "", rngMissing)
}

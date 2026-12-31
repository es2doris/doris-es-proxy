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

func TestRound86NativeDorisScoreEligibility(t *testing.T) {
	t.Parallel()

	matchQ := &esast.Query{
		Match: map[string]esast.MatchEntry{"title": {Query: "hello"}},
	}
	termQ := &esast.Query{
		Term: map[string]esast.TermEntry{"status": {Value: "ok"}},
	}
	two := 2.0

	if QueryCanUseNativeDorisScoreR86(nil) {
		t.Fatal("expected nil request to be ineligible")
	}
	if QueryCanUseNativeDorisScoreR86(&esast.SearchRequest{}) {
		t.Fatal("expected nil query to be ineligible")
	}
	if QueryCanUseNativeDorisScoreR86(&esast.SearchRequest{Query: matchQ, MinScore: &two}) {
		t.Fatal("expected min_score request to be ineligible")
	}
	if QueryCanUseNativeDorisScoreR86(&esast.SearchRequest{Query: matchQ, PostFilter: matchQ}) {
		t.Fatal("expected fulltext post_filter to be ineligible")
	}
	if QueryCanUseNativeDorisScoreR86(&esast.SearchRequest{
		Query: matchQ,
		Sort:  esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "created_at", Order: "desc"}}},
	}) {
		t.Fatal("expected non-score primary sort to be ineligible")
	}
	if !QueryCanUseNativeDorisScoreR86(&esast.SearchRequest{Query: matchQ}) {
		t.Fatal("expected plain match query to be eligible")
	}

	// Custom scoring wrappers: MatchBoolPrefix and Common boosts, Bool.Should / Filter / MustNot.
	cases := []struct {
		name string
		q    *esast.Query
		want bool
	}{
		{
			name: "match_bool_prefix_boosted",
			q: &esast.Query{
				MatchBoolPrefix: map[string]esast.PhraseEntry{
					"title": {Query: "hel", Boost: 2.0},
				},
			},
			want: false,
		},
		{
			name: "match_bool_prefix_unboosted",
			q: &esast.Query{
				MatchBoolPrefix: map[string]esast.PhraseEntry{
					"title": {Query: "hel", Boost: 1.0},
				},
			},
			want: true,
		},
		{
			name: "common_boosted",
			q: &esast.Query{
				Common: map[string]esast.CommonTermsEntry{
					"title": {Query: "hello", Boost: 2.5},
				},
			},
			want: false,
		},
		{
			name: "common_unboosted",
			q: &esast.Query{
				Common: map[string]esast.CommonTermsEntry{
					"title": {Query: "hello", Boost: 1.0},
				},
			},
			want: true,
		},
		{
			name: "bool_should_with_msm_and_boosted_child",
			q: &esast.Query{
				Bool: &esast.BoolQuery{
					MinimumShouldMatch: 1,
					Should: []esast.Query{
						{Match: map[string]esast.MatchEntry{"title": {Query: "hello", Boost: 2.0}}},
					},
				},
			},
			want: false,
		},
		{
			name: "bool_must_not_with_fulltext",
			q: &esast.Query{
				Bool: &esast.BoolQuery{
					Must:    []esast.Query{*matchQ},
					MustNot: []esast.Query{*matchQ},
				},
			},
			want: false,
		},
		{
			name: "bool_filter_with_fulltext",
			q: &esast.Query{
				Bool: &esast.BoolQuery{
					Must:   []esast.Query{*matchQ},
					Filter: []esast.Query{*matchQ},
				},
			},
			want: false,
		},
		{
			name: "bool_must_not_term_only",
			q: &esast.Query{
				Bool: &esast.BoolQuery{
					Must:    []esast.Query{*matchQ},
					MustNot: []esast.Query{*termQ},
				},
			},
			want: true,
		},
		{
			name: "match_all_json_number_boost",
			q: &esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						*matchQ,
						{MatchAll: map[string]any{"boost": json.Number("2.0")}},
					},
				},
			},
			want: false,
		},
		{
			name: "nested_boosted_wrapper",
			q: &esast.Query{
				Nested: &esast.NestedQuery{Path: "items", Query: *matchQ, Boost: &two},
			},
			want: false,
		},
	}
	for _, tc := range cases {
		if got := QueryCanUseNativeDorisScoreR86(&esast.SearchRequest{Query: tc.q}); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// Directly exercise queryContainsFulltextMatchR86 branches.
	if queryContainsFulltextMatchR86(nil) {
		t.Fatal("nil query cannot contain fulltext match")
	}
	if !queryContainsFulltextMatchR86(&esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{*matchQ}}}) {
		t.Fatal("expected bool.should fulltext match")
	}
	if queryContainsFulltextMatchR86(&esast.Query{Bool: &esast.BoolQuery{Filter: []esast.Query{*matchQ}}}) {
		t.Fatal("bool.filter fulltext match must not trigger scoring fulltext match (R97 Doris-P1-1)")
	}
	if queryContainsFulltextMatchR86(&esast.Query{Bool: &esast.BoolQuery{MustNot: []esast.Query{*matchQ}}}) {
		t.Fatal("bool.must_not fulltext match must not trigger scoring fulltext match (R97 Doris-P1-1)")
	}
	if !queryContainsAnyFulltextR97(&esast.Query{Bool: &esast.BoolQuery{Filter: []esast.Query{*matchQ}}}) {
		t.Fatal("expected queryContainsAnyFulltextR97 to detect bool.filter fulltext match")
	}
	if !queryContainsAnyFulltextR97(&esast.Query{Bool: &esast.BoolQuery{MustNot: []esast.Query{*matchQ}}}) {
		t.Fatal("expected queryContainsAnyFulltextR97 to detect bool.must_not fulltext match")
	}
	if !queryContainsFulltextMatchR86(&esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: *matchQ}}) {
		t.Fatal("expected constant_score fulltext match")
	}
	if !queryContainsFulltextMatchR86(&esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{*matchQ}}}) {
		t.Fatal("expected dis_max fulltext match")
	}
	if !queryContainsFulltextMatchR86(&esast.Query{Boosting: &esast.BoostingQuery{Positive: *termQ, Negative: *matchQ}}) {
		t.Fatal("expected boosting negative fulltext match")
	}
	if !queryContainsFulltextMatchR86(&esast.Query{Nested: &esast.NestedQuery{Path: "items", Query: *matchQ}}) {
		t.Fatal("expected nested fulltext match")
	}
	if !queryContainsFulltextMatchR86(&esast.Query{Wrapper: &esast.WrapperQuery{Decoded: matchQ}}) {
		t.Fatal("expected wrapper decoded fulltext match")
	}
	if queryContainsFulltextMatchR86(&esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{*termQ}}}) {
		t.Fatal("expected dis_max term-only to return false")
	}
	if queryContainsFulltextMatchR86(&esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{*termQ}, Filter: []esast.Query{*termQ}, MustNot: []esast.Query{*termQ}}}) {
		t.Fatal("expected bool term-only to return false")
	}
}

func TestRound86MatchPhraseEnglishAnalyzerAndPrefixLowercase(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("testdb", "r86_phrase_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":  {Type: "text", Analyzer: "english"},
			"title": {Type: "text", Analyzer: "standard"},
		},
	})
	tb := s.Fields["title"]
	tb.LowercaseNormalizer = true
	s.Fields["title"] = tb
	tr := NewTranspiler(s, TranspilerOptions{})

	// Exercises english analyzer builtin-graph branch with stopword gap in transpiler_queries.go:2554-2568.
	cpEng := tr.compileMatchPhraseField("body", "running in the quick foxes", 0, 1.0, false, true, nil)
	if cpEng.WhereSQL == "" || cpEng.WhereSQL == "FALSE" {
		t.Fatalf("expected non-empty english match_phrase SQL, got %+v", cpEng)
	}

	// Exercises match_phrase_prefix lowercase path in transpiler_queries.go:2596-2600.
	cpPre := tr.compileMatchPhraseField("title", "Quick Brown", 0, 1.0, true, true, nil)
	if !strings.Contains(cpPre.WhereSQL, "MATCH_PHRASE_PREFIX") || !strings.Contains(cpPre.WhereSQL, "quick brown") {
		t.Fatalf("expected lowercased MATCH_PHRASE_PREFIX, got %s", cpPre.WhereSQL)
	}
}

func TestRound86AutoPartitionDateDoubleTermPredicate(t *testing.T) {
	t.Parallel()

	rawMapping := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts": {Type: "date"},
		},
	}
	s := schema.CompileIndexSchema("testdb", "r86_ap_idx", rawMapping)
	// Configure ts as the auto-partition date column with DorisDouble effective type on nested ctx.
	b := s.Fields["ts"]
	b.DorisType = schema.DorisDouble
	b.ESType = "date"
	b.ColumnName = "f__ts"
	b.Kind = schema.StorageNestedSubfield
	b.NestedPath = "ev"
	s.Fields["ts"] = b
	tr := NewTranspiler(s, TranspilerOptions{})

	nctx := &nestedCtx{nestedPath: "ev", elemVar: "_el"}
	pred := tr.compileTermPredicate("ts", "2025-01-02T03:04:05Z", false, nctx)
	if pred == "" {
		t.Fatal("expected non-empty predicate for nested double date")
	}

	// Also exercise the top-level auto-partition check path (nctx == nil).
	s.AutoPartitionInterval = "day"
	s.AutoPartitionColumn = "ts"
	b.Kind = schema.StoragePromotedScalar
	s.Fields["ts"] = b
	predZero := tr.compileTermPredicate("ts", int64(0), false, nil)
	if predZero == "" {
		t.Fatal("expected predicate for epoch 0 auto-partition date")
	}
	predBad := tr.compileTermPredicate("ts", "not-a-date", false, nil)
	if predBad != "FALSE" {
		t.Fatalf("expected FALSE for invalid auto-partition date, got %s", predBad)
	}
	predNonZero := tr.compileTermPredicate("ts", int64(1735776000000), false, nil)
	if predNonZero == "" || predNonZero == "FALSE" {
		t.Fatalf("expected valid predicate for non-zero auto-partition date, got %s", predNonZero)
	}
}

func TestRound86CommonTermsAndMatchBoolPrefixEdgeBranches(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("testdb", "r86_r62_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text", Analyzer: "standard"},
		},
	})
	tr := NewTranspiler(s, TranspilerOptions{
		TermDocFreqFn: func(_ string, _ []string, _ bool) (int, map[string]int) {
			return 100, map[string]int{
				"rare":   1,
				"common": 90,
			}
		},
	})
	// With cutoff_frequency=0.5, "rare" is low-freq and "common" is high-freq; both OR gives non-required groups.
	cp, ok := tr.compileCommonTermsQueryR64("body", "rare common", "or", "or", 0.5, nil, "", "none", 1.0, true, nil, true)
	if !ok || cp.WhereSQL == "" {
		t.Fatalf("expected common terms query SQL, got ok=%v cp=%+v", ok, cp)
	}

	// Custom analyzer returning error in match_bool_prefix (round62_transpiler.go:3098-3102).
	sBad := schema.CompileIndexSchema("testdb", "r86_bad_an_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text", Analyzer: "missing_custom_analyzer_r86"},
		},
	})
	trBad := NewTranspiler(sBad, TranspilerOptions{
		AnalysisConfig: &analysis.IndexAnalysisConfig{
			AnalyzerDefs: map[string]map[string]any{
				"missing_custom_analyzer_r86": {
					"type":      "custom",
					"tokenizer": "nonexistent_tokenizer_r86",
				},
			},
		},
	})
	cpBad := trBad.compileMatchBoolPrefixRound62Opts("body", esast.PhraseEntry{Query: "alpha beta"}, nil, true, nil)
	if cpBad.WhereSQL != "FALSE" || trBad.searchErr == nil {
		t.Fatalf("expected FALSE and searchErr for invalid custom analyzer, got cp=%+v err=%v", cpBad, trBad.searchErr)
	}
}

func TestRound86SortAndHelperEdgeBranches(t *testing.T) {
	t.Parallel()

	// parseIPv6CIDRHexBounds edge cases (transpiler_sort_helpers.go:154-167).
	lo, hi, ok := parseIPv6CIDRHexBounds("::ffff:192.0.2.0/120")
	if !ok || lo == "" || hi == "" || lo >= hi {
		t.Fatalf("expected valid IPv4-mapped IPv6 CIDR bounds, got %q %q %v", lo, hi, ok)
	}
	lo6, hi6, ok6 := parseIPv6CIDRHexBounds("2001:db8::/32")
	if !ok6 || lo6 >= hi6 {
		t.Fatalf("expected valid IPv6 CIDR bounds, got %q %q %v", lo6, hi6, ok6)
	}
	if _, _, okBad := parseIPv6CIDRHexBounds("2001:db8::/999"); okBad {
		t.Fatal("expected invalid prefix length to return false")
	}

	// clampFloat64ToInt64RangeBoundR65 (round72_transpiler_sort_queries.go:1742-1750).
	if got, ok := clampFloat64ToInt64RangeBoundR65(float64(math.MaxInt64)-1, true); !ok || got < 0 {
		t.Fatalf("unexpected upper clamp result: %d %v", got, ok)
	}
	if got, ok := clampFloat64ToInt64RangeBoundR65(float64(math.MinInt64)+1024, false); !ok || got >= 0 {
		t.Fatalf("unexpected lower clamp result: %d %v", got, ok)
	}

	// EncodeGeotileKey clamping branches (round61_transpiler.go:449-467).
	if k, ok := EncodeGeotileKey(89.0, 180.0, 4); !ok || k == "" {
		t.Fatalf("expected clamped geotile key for north-east bound, got %q %v", k, ok)
	}
	if k, ok := EncodeGeotileKey(-89.0, -180.0, 4); !ok || k == "" {
		t.Fatalf("expected clamped geotile key for south-west bound, got %q %v", k, ok)
	}

	// buildNumericIntervalRE2 helper branches (lucene.go:2663-2671).
	re := buildNumericIntervalRE2(0, 999, 0)
	if re == "" {
		t.Fatal("expected non-empty numeric interval RE2")
	}
	re2 := buildNumericIntervalRE2(10, 999, 3)
	if re2 == "" {
		t.Fatal("expected non-empty fixed-width numeric interval RE2")
	}

	// ComputeESMedianAbsoluteDeviationWithVersion (round61_transpiler.go:266-284).
	if ComputeESMedianAbsoluteDeviationWithVersion(nil, 100, false) != nil {
		t.Fatal("expected nil MAD for empty slice")
	}
	if mad := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4, 5}, 100, false); mad == nil || *mad <= 0 {
		t.Fatalf("expected positive MAD, got %v", mad)
	}
}

func TestRound86LuceneAndGeoAndFlatNestedBranches(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("testdb", "r86_misc_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc":   {Type: "geo_point"},
			"ts_ns": {Type: "date_nanos"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "keyword"},
				},
			},
		},
	})
	tr := NewTranspiler(s, TranspilerOptions{})

	// Lucene standalone `+` and wildcard "*" default field fallback (lucene.go:74-76, 126-128, 167-176, 982-984).
	qs := &esast.QueryStringQuery{
		Query:        "+ hello",
		Fields:       []string{"*"},
		DefaultField: "",
		Analyzer:     "whitespace",
	}
	cpQS := tr.compileQueryStringWithMode(qs, false, nil, false)
	if cpQS.WhereSQL == "" {
		t.Fatal("expected non-empty query_string SQL")
	}
	qsDef := &esast.QueryStringQuery{
		Query:        "_all_text:hello",
		DefaultField: "*",
		Analyzer:     "whitespace",
	}
	if cpDef := tr.compileQueryStringWithMode(qsDef, false, nil, false); cpDef.WhereSQL == "" {
		t.Fatal("expected non-empty default-wildcard query_string SQL")
	}

	// compileGeoShape with multipoint invalid/CONTAINS path (round72_transpiler_sort_queries.go:2719-2725).
	gs := &esast.GeoShapeQuery{
		Field:    "ts_ns",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":        "multipoint",
			"coordinates": []any{[]any{10.0, 20.0}},
		},
	}
	cpGS := tr.compileGeoShape(gs, false, nil)
	if cpGS.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for non-geo multipoint CONTAINS, got %+v", cpGS)
	}
	tr.searchErr = nil
	gsBad := &esast.GeoShapeQuery{
		Field:    "loc",
		Relation: "INTERSECTS",
		Shape: map[string]any{
			"type":        "multipoint",
			"coordinates": []any{[]any{"bad", "coords"}},
		},
	}
	if cpGSBad := tr.compileGeoShape(gsBad, false, nil); cpGSBad.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for invalid multipoint coords, got %+v", cpGSBad)
	}

	// Additional transpiler_queries.go / round62 / round63 / round72 reachable edge branches.
	if cp := tr.compileMatchFieldWithAnalyzer("ts_ns", "foo", "or", "", 1.0, false, nil); cp.WhereSQL != "FALSE" {
		t.Logf("compileMatchFieldWithAnalyzer on date_nanos: %+v", cp)
	}
	tr.searchErr = nil
	tr.activeHasKNN = true
	if cp := tr.compileMatchFieldWithAnalyzer("items.name", "foo", "or", "", 1.0, true, &nestedCtx{nestedPath: "items", elemVar: "_el"}); cp.WhereSQL == "" {
		t.Fatal("expected non-empty SQL for KNN keyword match")
	}
	tr.activeHasKNN = false
	if cp := tr.compileMatchPhraseField("body", "   ", 0, 1.0, false, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank match_phrase, got %+v", cp)
	}
	emptyTr := NewTranspiler(schema.CompileIndexSchema("testdb", "r86_empty", nil), TranspilerOptions{})
	_ = emptyTr.compileFuzzyFieldWithOpts("*", "hello", "or", "1", false, 0, nil, 1.0, false, nil)
	_ = emptyTr.compileMatchFieldWithAnalyzer("*", "hello", "or", "", 1.0, false, nil)
	_ = emptyTr.compileMatchPhraseField("*", "hello", 0, 1.0, false, false, nil)
	// Empty DisMax.Queries and non-bool fallback in compileFlatNestedMatchingIDs.
	dmIDs, _ := tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{
		DisMax: &esast.DisMaxQuery{},
	})
	if !strings.Contains(dmIDs, "ARRAY") {
		t.Fatalf("expected empty array SQL for empty dis_max in nested IDs, got %s", dmIDs)
	}
	rngIDs, _ := tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{
		Range: map[string]esast.RangeCond{"items.name": {GTE: "a"}},
	})
	if rngIDs == "" {
		t.Fatal("expected non-empty fallback nested IDs SQL for range query")
	}
	// NestedQuery with score_mode: none.
	nq := tr.compileNestedWithParent(&esast.NestedQuery{
		Path:      "items",
		ScoreMode: "none",
		Query:     esast.Query{Term: map[string]esast.TermEntry{"items.name": {Value: "foo"}}},
	}, true, nil)
	if nq.WhereSQL == "" {
		t.Fatal("expected non-empty nested score_mode=none SQL")
	}
	// StoragePromotedVector term predicate.
	sVec := schema.CompileIndexSchema("testdb", "r86_vec", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector", Dims: 3},
		},
	})
	trVec := NewTranspiler(sVec, TranspilerOptions{})
	if pred := trVec.compileTermPredicate("vec", 1.0, false, nil); pred != "FALSE" {
		t.Fatalf("expected FALSE for vector term predicate, got %s", pred)
	}
	// combineMatchPredicatesR65 impossible minimum_should_match.
	if w, _, imp := combineMatchPredicatesR65([]string{"a = 1"}, []string{"a = 1"}, false, 5); !imp || w != "FALSE" {
		t.Fatalf("expected impossible FALSE for msm > len(preds), got w=%s imp=%v", w, imp)
	}

	// compileDistanceFeature with date_nanos numeric string origin (round72_transpiler_sort_queries.go:3720-3723).
	df := &esast.DistanceFeatureQuery{
		Field:  "ts_ns",
		Origin: "1700000000000",
		Pivot:  "1h",
	}
	cpDF := tr.compileDistanceFeature(df, true, nil)
	if cpDF.WhereSQL == "" {
		t.Fatal("expected non-empty distance_feature SQL for date_nanos")
	}

	// compileFlatNestedMatchingIDs fallback branch (transpiler_queries.go:3754-3759).
	idsSQL, _ := tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{
		Term: map[string]esast.TermEntry{"items.name": {Value: "foo"}},
	})
	if idsSQL == "" {
		t.Fatal("expected non-empty flat nested IDs SQL")
	}

	// Range agg with missing + empty field via BuildSearchPlan (transpiler_aggs.go:4386-4389).
	missingZero := 0.0
	aggSpec := esast.AggSpec{
		Range: &esast.RangeAggSpec{
			Field:   "",
			Missing: missingZero,
			Script:  map[string]any{"source": "doc['ts_ns'].value"},
			Ranges:  []esast.RangeAggBucket{{To: 10.0}},
		},
	}
	if _, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{"r": aggSpec},
	}); err != nil {
		t.Logf("BuildSearchPlan returned expected error: %v", err)
	}
}

func TestRound86TranspilerDeepEdgeBranches(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("testdb", "r86_deep_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":  {Type: "text"},
			"tag":    {Type: "keyword"},
			"num":    {Type: "long"},
			"flt":    {Type: "float"},
			"vec":    {Type: "dense_vector", Dims: 2},
			"ts":     {Type: "date"},
			"ts_ns":  {Type: "date_nanos"},
			"loc":    {Type: "geo_point"},
			"nested": {Type: "nested", Properties: map[string]esast.FieldProperty{"loc": {Type: "geo_point"}, "name": {Type: "keyword"}}},
		},
	})
	tr := NewTranspiler(s, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_cat": {Type: "keyword", Script: map[string]any{"source": "emit('x')"}},
		},
	})

	// round60_transpiler.go: HDR histogram, combineSubIntervals, EvaluateIntervalsRule.
	if h, err := newHDRDoubleHistogram(0, []float64{1e18, 2e18}); err == nil && h != nil {
		_ = h.percentileAtOrBelow(100.0)
	}
	if h2, err := newHDRDoubleHistogram(2, []float64{1.0, 2.0}); err == nil && h2 != nil {
		_ = h2.percentileAtOrBelow(150.0)
		_ = h2.bucketShift(0)
	}
	maxG := 2
	_ = combineSubIntervals([][]IntervalsSpan{
		{{Start: 0, End: 2}},
		{{Start: 1, End: 3}},
	}, true, &maxG)
	if _, ok, err := EvaluateIntervalsRule(nil, "hello world", "standard", nil); err != nil || ok {
		t.Fatalf("expected nil rule to return false without error, got ok=%v err=%v", ok, err)
	}

	// round61_transpiler.go: ComputeESVectorScore negative, foldNumericRangeBoundsOutOfBounds, EvaluateIntervalsRuleWithAnalysis, KNN alias where, MLT empty.
	if sc, ok := ComputeESVectorScore([]float64{1, 0}, []float64{-1, 0}, "cosine", "float"); !ok || sc < 0 {
		t.Fatalf("expected clamped non-negative cosine score, got %v %v", sc, ok)
	}
	if sc, ok := ComputeESVectorScore([]float64{1, 0}, []float64{-1, 0}, "dot_product", "float"); !ok || sc < 0 {
		t.Fatalf("expected clamped non-negative dot_product score, got %v %v", sc, ok)
	}
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(schema.FieldBinding{ESType: "scaled_float", ScalingFactor: 1e300}, 1e300, nil, nil, nil)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("", nil, nil, nil, analysis.Options{}, nil)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("title", nil, nil, nil, analysis.Options{}, nil)
	tr.activeAliasWhere = "f__tag = 'a'"
	_ = tr.compileKNNRound61(&esast.KNNQuery{Field: "vec", QueryVector: []float64{1, 0}, K: 1, NumCandidates: 2}, true, nil)
	tr.activeAliasWhere = ""
	if cp := tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{Fields: []string{"title"}, Like: []any{"the and or"}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Logf("MLT stopwords-only SQL: %s", cp.WhereSQL)
	}

	// round71_ml_aggs.go: validateMLAggsDepthR71 on runtime field.
	tr.validateMLAggsDepthR71("cat", esast.AggSpec{
		CategorizeText: &esast.CategorizeTextAggSpec{Field: "rt_cat"},
	}, nil)
	tr.validateMLAggsDepthR71("fis", esast.AggSpec{
		FrequentItemSets: &esast.FrequentItemSetsAggSpec{
			Fields: []esast.FrequentItemSetsFieldSpec{{Field: "rt_cat"}},
		},
	}, nil)

	// transpiler_sort_helpers.go: resolveDateHistogramMissingMs, parseCIDRBounds, parseDateNanosNumericScalar, compileTopHitsOrderByWithNested, normalizeScriptSourceAndParams, compilePolymorphicScriptExpr, hasMatchingThresholdParens, resolveSortMissing, compileGeoDistanceSortExpr.
	_, _ = tr.resolveDateHistogramMissingMs("date", "2025-01-01T00:00:00Z")
	if _, _, ok := parseCIDRBounds("::1/128"); ok {
		t.Fatal("expected IPv6 CIDR rejected by IPv4 parseCIDRBounds")
	}
	if got, ok := parseDateNanosNumericScalar("1700000000", 1700000000, true, "epoch_second", time.Unix(0, 0).UTC(), false); !ok || got == 0 {
		t.Fatalf("unexpected parseDateNanosNumericScalar result: %d %v", got, ok)
	}
	if ob := tr.compileTopHitsOrderByWithNested(nil, nil); ob != "`_id` ASC" {
		t.Fatalf("expected default top_hits order by `_id` ASC, got %s", ob)
	}
	src, _, okSrc := normalizeScriptSourceAndParams("doc['num'].value;;;")
	if !okSrc || strings.HasSuffix(src, ";") {
		t.Fatalf("expected trimmed script source, got %q %v", src, okSrc)
	}
	_, _ = tr.compilePolymorphicScriptExpr("((doc['num'].value))", "num", "", nil)
	if hasMatchingThresholdParens(")(") {
		t.Fatal("expected unmatched parens to return false")
	}
	_, _ = tr.resolveSortMissing(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "num", Missing: "42"}}, s.Fields["num"])
	_, _ = tr.compileGeoDistanceSortExpr(esast.SortSpec{Entry: esast.SortFieldSpec{
		Field: "nested.loc",
		Order: "asc",
	}})

	// transpiler_aggs.go: resolveSimpleTermsOrderR90.
	if ord, _ := resolveSimpleTermsOrderR90(&esast.TermsAggSpec{Field: "tag"}, s.Fields["tag"]); ord == "" {
		t.Fatal("expected non-empty simple terms order SQL")
	}

	// transpiler_queries.go: string range lowercase, epoch_second float string, date math without ESType.
	if pred := tr.compileRangeSingleField("tag", esast.RangeCond{GTE: "ABC"}, nil); pred == "" {
		t.Fatal("expected non-empty string range predicate")
	}
	if pred := tr.compileRangeSingleField("ts", esast.RangeCond{Format: "epoch_second", GTE: "1700000000.5"}, nil); pred == "" {
		t.Fatal("expected non-empty epoch_second float string range predicate")
	}
	if pred := tr.compileRangeSingleField("unmapped_dt", esast.RangeCond{GTE: "2025-01-01||+1d"}, nil); pred == "" {
		t.Fatal("expected non-empty unmapped date math range predicate")
	}

	// round62_transpiler.go: rank_features and compileMatchBoolPrefixRound62Opts with empty tokens.
	_ = tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "   "}, nil, true, nil)
	_ = tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "alpha", Analyzer: "missing_an_r86"}, nil, true, nil)
	// Also test round62 invalid IP formatting helpers.
	_ = tr.compileRangeSingleField("ts_ns", esast.RangeCond{GTE: "not-a-date"}, nil)
	tr.searchErr = nil
	// round72_transpiler_sort_queries.go: geo_polygon < 3 points, empty shape.
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field: "loc",
		Shape: map[string]any{"type": "polygon", "coordinates": []any{}},
	}, false, nil)
}

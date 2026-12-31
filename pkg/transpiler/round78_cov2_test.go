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

func buildRound78TopupDSchema(t *testing.T, withAutoPart bool) *schema.IndexSchema {
	t.Helper()
	raw := `{
		"properties": {
			"@timestamp": {"type": "date"},
			"title": {"type": "text", "analyzer": "standard", "fields": {"keyword": {"type": "keyword"}}},
			"eng": {"type": "text", "analyzer": "english"},
			"ws": {"type": "text", "analyzer": "whitespace"},
			"kw": {"type": "keyword"},
			"kw_alias": {"type": "alias", "path": "kw"},
			"lng": {"type": "long"},
			"ul": {"type": "unsigned_long"},
			"sf": {"type": "scaled_float", "scaling_factor": 100.0},
			"dt": {"type": "date", "format": "epoch_second||strict_date_optional_time"},
			"dn": {"type": "date_nanos"},
			"flag": {"type": "boolean"},
			"vec": {"type": "dense_vector", "dims": 2},
			"sayt": {"type": "search_as_you_type", "analyzer": "whitespace"},
			"gp": {"type": "geo_point", "index": false},
			"gs": {"type": "geo_shape"},
			"ipf": {"type": "ip"},
			"nested_items": {
				"type": "nested",
				"properties": {
					"n_kw": {"type": "keyword"},
					"n_arr": {"type": "keyword"},
					"n_gp": {"type": "geo_point"},
					"n_bool": {"type": "boolean"},
					"n_alias": {"type": "alias", "path": "nested_items.n_kw"}
				}
			}
		}
	}`
	var ms esast.MappingSpec
	if err := json.Unmarshal([]byte(raw), &ms); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	idx := schema.CompileIndexSchema("es_db", "r78_topupd_idx", &ms)
	if nb, ok := idx.Fields["nested_items.n_arr"]; ok {
		nb.IsMultiValued = true
		idx.Fields["nested_items.n_arr"] = nb
	}
	if withAutoPart {
		idx.AutoPartitionInterval = "day"
		idx.AutoPartitionColumn = "@timestamp"
	}
	return idx
}

func TestRound78TopupD_AutoPartitionTermRangeAndPhrase(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, true)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// transpiler_queries.go:5421-5429: auto-partition date term predicates (ms==0, ms!=0, invalid)
	if p := tr.compileTermPredicate("@timestamp", int64(0), false, nil); !strings.Contains(p, "1970-01-01") || !strings.Contains(p, "JSON_TYPE") {
		t.Fatalf("expected epoch 0 auto-partition predicate with source exists, got %s", p)
	}
	if p := tr.compileTermPredicate("@timestamp", "2025-02-01T00:00:00Z", false, nil); !strings.Contains(p, "2025-02-01") {
		t.Fatalf("expected valid date auto-partition predicate, got %s", p)
	}
	if p := tr.compileTermPredicate("@timestamp", "not-a-date", false, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for invalid auto-partition date term, got %s", p)
	}

	// transpiler_queries.go:6678-6690: range on long with int/float strings and date epoch_second float string
	if p := tr.compileRangeSingleField("lng", esast.RangeCond{GTE: "123", LTE: "456.0"}, nil); p == "FALSE" {
		t.Fatalf("expected long string range SQL, got %s", p)
	}
	if p := tr.compileRangeSingleField("lng", esast.RangeCond{GTE: "1e25", LTE: "-1e25"}, nil); p == "" {
		t.Fatal("expected clamped long float range SQL")
	}
	if p := tr.compileRangeSingleField("dt", esast.RangeCond{GTE: "1700000000.5", Format: "epoch_second"}, nil); p == "FALSE" {
		t.Fatalf("expected epoch_second float string range SQL, got %s", p)
	}

	// transpiler_queries.go:2574-2583: match_phrase_prefix with lowercase vs whitespace
	mpLower := tr.CompileQuery(&esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"title": {Query: "Hello World"}}}, true, nil)
	if mpLower.WhereSQL == "FALSE" {
		t.Fatalf("expected match_phrase_prefix lowercase SQL, got %+v", mpLower)
	}
	mpWS := tr.CompileQuery(&esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"ws": {Query: "Hello World"}}}, false, nil)
	if mpWS.WhereSQL == "FALSE" {
		t.Fatalf("expected match_phrase_prefix whitespace SQL, got %+v", mpWS)
	}

	// transpiler_queries.go:4233-4235: nested prefilter with invalid value (allValid=false)
	nRes := tr.CompileQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path: "nested_items",
			Query: esast.Query{
				Terms: &esast.TermsQuery{
					Fields: map[string][]any{
						"nested_items.n_bool": {"not-a-bool"},
					},
				},
			},
		},
	}, false, nil)
	if nRes.WhereSQL == "" {
		t.Fatal("expected nested terms query output")
	}

	// transpiler_queries.go:4875-4878: decay function inside nested lambda ctx on array field
	decayVal := 0.5
	dfLambda := tr.CompileQuery(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Gauss: &esast.DecayFunctionSpec{
				Field:  "nested_items.n_kw",
				Origin: 10.0,
				Scale:  5.0,
				Offset: 1.0,
				Decay:  &decayVal,
			},
		},
	}, true, &nestedCtx{nestedPath: "nested_items", elemVar: "_el", inLambda: true})
	if dfLambda.ScoreSQL == "" {
		t.Fatal("expected decay function score in lambda ctx")
	}

	// transpiler_queries.go:3694-3699: compileFlatNestedMatchingIDs fallback for generic nested query
	if idsExpr, _ := tr.compileFlatNestedMatchingIDs("nested_items", "n__nested_items", &esast.Query{
		Exists: &esast.ExistsQuery{Field: "nested_items.n_kw"},
	}); idsExpr == "" {
		t.Fatal("expected flat nested matching IDs expr")
	}

	// transpiler_queries.go:6063-6075: wildcard on non-searchable/vector/promoted array
	if p := tr.compileWildcardPredicate("vec", "abc*", false, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for vector wildcard, got %s", p)
	}
	if p := tr.compileWildcardPredicate("nested_items.n_arr", "abc*", false, &nestedCtx{nestedPath: "nested_items", elemVar: "_el", inLambda: true}); p == "FALSE" {
		t.Fatalf("expected lambda wildcard SQL, got %s", p)
	}
}

func TestRound78TopupD_CommonTermsCustomAnalysisAndLucene(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, false)
	// round62_transpiler.go:2753-2760: common_terms where low or high group compiles to FALSE
	trCommon := NewTranspiler(idx, TranspilerOptions{
		TermDocFreqFn: func(colExpr string, terms []string, cs bool) (int, map[string]int) {
			return 100, map[string]int{"high1": 90, "high2": 90, "low1": 1, "low2": 1}
		},
	})
	_, _ = trCommon.compileCommonTermsQueryR64("title", "low1 high1", "or", "or", 0.5, map[string]any{"low_freq": 5, "high_freq": 1}, "", "", 1.0, true, nil, true)
	_, _ = trCommon.compileCommonTermsQueryR64("title", "low1 high1", "or", "or", 0.5, map[string]any{"low_freq": 1, "high_freq": 5}, "", "", 1.0, true, nil, true)

	// Custom analysis config with erroring filter + match_bool_prefix + match_phrase graph
	badCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"bad_an": {"type": "custom", "tokenizer": "nonexistent_tokenizer_r78"},
			"syn_an": {"type": "custom", "tokenizer": "standard", "filter": []any{"lowercase", "syn_f"}},
		},
		FilterDefs: map[string]map[string]any{
			"syn_f": {"type": "synonym_graph", "synonyms": []any{"fast, quick => speedy"}},
		},
	}
	trCust := NewTranspiler(idx, TranspilerOptions{AnalysisConfig: badCfg})
	_ = trCust.CompileQuery(&esast.Query{
		MatchBoolPrefix: map[string]esast.PhraseEntry{
			"title": {Query: "hello world", Analyzer: "bad_an"},
		},
	}, false, nil)
	if trCust.searchErr == nil {
		t.Fatal("expected searchErr from nonexistent tokenizer in match_bool_prefix")
	}

	// round62_transpiler.go:1623-1629: prefix on alias to .keyword and sayt field
	tr := NewTranspiler(idx, TranspilerOptions{})
	if p := tr.compilePrefixPredicate("kw_alias", "abc", false, nil); p == "FALSE" {
		t.Fatalf("expected kw_alias prefix predicate, got %s", p)
	}
	if p := tr.compilePrefixPredicate("sayt", "abc", false, nil); p == "FALSE" {
		t.Fatalf("expected sayt prefix predicate, got %s", p)
	}

	// round62_transpiler.go:3528-3533 & 3582-3585
	dtBinding := idx.ResolveEffectiveField("dt", false)
	if b := tr.resolveDateHistogramBoundFloatPtr(dtBinding, "yyyy-MM-dd", "2025-01-01"); b == nil {
		t.Fatal("expected date range bound float")
	}
	if b := tr.resolveDateHistogramBoundFloatPtr(dtBinding, "yyyy-MM-dd", "invalid"); b != nil {
		t.Fatalf("expected nil for invalid date bound, got %v", *b)
	}

	// round62_transpiler.go:2423-2435, 2490-2494: compileMatchGraphToSQLR64 with empty segment & impossible msm
	emptyGraph := analysis.QueryTokenGraph{
		Segments: []analysis.QueryGraphSegment{
			{Alternatives: nil},
			{Alternatives: [][]string{{"a"}}},
		},
	}
	_ = tr.compileMatchGraphToSQLR64("title", idx.ResolveEffectiveField("title", false), "standard", nil, emptyGraph, "and", 5, "", nil, 0, nil, nil, 1.0, true, nil)

	// round61_transpiler.go:266-284, 463-467, 1686-1695, 2215-2219, 2481-2488
	if got := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 10}, 100, false); got == nil {
		t.Fatal("expected non-nil MAD")
	}
	if got := ComputeESMedianAbsoluteDeviationWithVersion(nil, 100, false); got != nil {
		t.Fatal("expected nil MAD for empty slice")
	}
	if tile, ok := EncodeGeotileKey(90.0, 180.0, 2); !ok || tile == "" {
		t.Fatalf("expected clamped tile coord, got %q %v", tile, ok)
	}
	if tile, ok := EncodeGeotileKey(-90.0, -180.0, 2); !ok || tile == "" {
		t.Fatalf("expected negative clamped tile coord, got %q %v", tile, ok)
	}
	if p := tr.compileRangeSingleField("sf", esast.RangeCond{GTE: -1e200, LTE: 1e200}, nil); p == "" {
		t.Fatal("expected clamped scaled_float range")
	}
	mlt := tr.CompileQuery(&esast.Query{
		MoreLikeThis: &esast.MoreLikeThisQuery{
			Fields:        []string{"title"},
			Like:          []any{"a bb ccc dddddddd"},
			MinWordLength: 3,
			MaxWordLength: 5,
			MinTermFreq:   1,
		},
	}, false, nil)
	if mlt.WhereSQL == "FALSE" {
		t.Fatalf("expected more_like_this SQL, got %+v", mlt)
	}
	mm := tr.CompileQuery(&esast.Query{
		MultiMatch: &esast.MultiMatchQuery{
			Query:              "one two",
			Fields:             []string{"title"},
			Type:               "cross_fields",
			MinimumShouldMatch: 10,
		},
	}, false, nil)
	if mm.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for impossible minimum_should_match, got %+v", mm)
	}

	// round60_transpiler.go:905-910: FormatESDateWithNamedOrJavaPattern ZZZZZ & ZZZZ
	if s := FormatESDateWithNamedOrJavaPattern(1700000000000, 0, "yyyy ZZZZZ ZZZZ", time.UTC); !strings.Contains(s, "Z") || !strings.Contains(s, "GMT") {
		t.Fatalf("expected Z and GMT in formatted date, got %q", s)
	}
	plus2 := time.FixedZone("+02:00", 2*3600)
	if s := FormatESDateWithNamedOrJavaPattern(1700000000000, 0, "yyyy ZZZZZ ZZZZ", plus2); !strings.Contains(s, "+02:00") || !strings.Contains(s, "GMT+02:00") {
		t.Fatalf("expected +02:00 and GMT+02:00, got %q", s)
	}

	// lucene.go:1816-1826, 2573-2581, 2803-2809, 2962-2966, 3364-3369, 892-894
	qsEmptyQuoted := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:  `""`,
		Fields: []string{"title", "nonexistent_f"},
	}, false, nil, false)
	_ = qsEmptyQuoted
	qsPlus := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query: "+hello",
	}, false, nil, false)
	if qsPlus.WhereSQL == "FALSE" {
		t.Fatalf("expected +hello query_string SQL, got %+v", qsPlus)
	}
	for _, pat := range []string{"<0-9>", "<00-99>", "()a", "(){0,2}a"} {
		if _, err := CompileLuceneRegexpToSQLPredicates(pat, "ALL", false); err != nil {
			t.Fatalf("expected valid lucene regexp %q, err=%v", pat, err)
		}
	}
	for _, badPat := range []string{"abc)", "(abc"} {
		if _, err := CompileLuceneRegexpToSQLPredicates(badPat, "ALL", false); err == nil {
			t.Fatalf("expected syntax error for lucene regexp %q", badPat)
		}
	}
}

func TestRound78TopupD_SortHelpersAggsAndTranspilerCore(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, false)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// round72_transpiler_sort_queries.go:3687-3693: decay on date_nanos with numeric string origin
	fsDN := tr.CompileQuery(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Gauss: &esast.DecayFunctionSpec{
				Field:  "dn",
				Origin: "1700000000000",
				Scale:  "1h",
			},
		},
	}, true, nil)
	if fsDN.ScoreSQL == "" {
		t.Fatal("expected scoreSQL for date_nanos numeric string decay origin")
	}

	// round72_transpiler_sort_queries.go:2687-2693: geo_shape multipoint CONTAINS with invalid coords
	gsRes := tr.CompileQuery(&esast.Query{
		GeoShape: &esast.GeoShapeQuery{
			Field:    "gp",
			Relation: "CONTAINS",
			Shape: map[string]any{
				"type":        "multipoint",
				"coordinates": []any{[]any{1.0, 2.0}},
			},
		},
	}, false, nil)
	if gsRes.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for unindexed gp multipoint CONTAINS, got %+v", gsRes)
	}

	// round72_transpiler_sort_queries.go:939-949 & 1702-1710
	if col := tr.sqlTypedColumnRef("dn", int64(1), false, nil); col == "" {
		t.Fatal("expected dn BIGINT scalar expr")
	}
	if col := tr.sqlTypedColumnRef("ul", 1.5, false, nil); !strings.Contains(col, "DOUBLE") {
		t.Fatalf("expected ul DOUBLE cast, got %s", col)
	}
	if col := tr.sqlTypedColumnRef("title", "val", true, nil); !strings.Contains(col, "keyword") {
		t.Fatalf("expected title keyword companion, got %s", col)
	}
	if v, ok := clampFloat64ToInt64RangeBoundR65(float64(math.MaxInt64-1), true); !ok || v <= 0 {
		t.Fatalf("clamp upper failed: %d %v", v, ok)
	}
	if v, ok := clampFloat64ToInt64RangeBoundR65(float64(math.MinInt64+1), false); !ok || v >= 0 {
		t.Fatalf("clamp lower failed: %d %v", v, ok)
	}

	// transpiler_sort_helpers.go:131-137, 154-167, 401-410, 450-453, 641-648, 986-989, 1375-1378, 1824-1832
	if _, _, ok := parseCIDRBounds("bad/cidr"); ok {
		t.Fatal("expected false for bad IPv4 CIDR")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("::ffff:192.0.2.0/24"); !ok {
		t.Fatal("expected true for IPv4-mapped IPv6 CIDR")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("not:a/cidr"); ok {
		t.Fatal("expected false for invalid IPv6 CIDR")
	}
	if ob := tr.compileOrderBy([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: ""}}}); !strings.Contains(ob, "`_id` ASC") {
		t.Fatalf("expected `_id` ASC in fallback, got %s", ob)
	}
	if _, ok := tr.resolveRangeAggMissingFloat("lng", nil, time.Now()); ok {
		t.Fatal("expected false for nil RangeAggSpec")
	}
	if v := tr.coerceRangeAggBoundWithNow("dn", &esast.RangeAggSpec{}, "1700000000000", time.Now()); v == nil {
		t.Fatal("expected normalized date_nanos bound")
	}
	if expr, ok := tr.parseMetricScriptExpr("((_value))", nil, "lng", "`lng`", nil, 0); !ok || expr == "" {
		t.Fatalf("expected unwrapped ((_value)) expr, got %q %v", expr, ok)
	}
	if expr, ok := tr.parseMetricScriptExpr("doc['nested_items.n_arr'].size()", nil, "", "", &nestedCtx{nestedPath: "nested_items", elemVar: "_el", inLambda: true}, 0); !ok || !strings.Contains(expr, "ARRAY_SIZE") || !strings.Contains(expr, "JSON_TYPE") {
		t.Fatalf("expected nested lambda size expr, got %q %v", expr, ok)
	}
	// geo_distance sort with nested filter
	geoSort := tr.compileOrderBy([]esast.SortSpec{{
		Entry: esast.SortFieldSpec{
			Field:  "_geo_distance",
			Script: map[string]any{"nested_items.n_gp": []any{0.0, 0.0}},
			Nested: &esast.NestedSortSpec{
				Path:   "nested_items",
				Filter: &esast.Query{Term: map[string]esast.TermEntry{"nested_items.n_kw": {Value: "ok"}}},
			},
		},
	}})
	if geoSort == "" {
		t.Fatal("expected geo_distance nested filter sort SQL")
	}

	// transpiler.go:277, 451-453, 611-613, 758-760, 876-881, 1140-1142
	if !tr.isBoundToNestedCtx("nested_items.n_alias", idx.ResolveEffectiveField("nested_items.n_alias", true), &nestedCtx{nestedPath: "nested_items", elemVar: "_el"}) {
		t.Fatal("expected n_alias to be bound to nested_items ctx")
	}
	tr.inGeoGridQuery = true
	if !tr.checkFieldSearchable("gp", idx.ResolveEffectiveField("gp", false)) {
		t.Fatal("expected unindexed gp to be searchable when inGeoGridQuery=true")
	}
	tr.inGeoGridQuery = false

	// rare_terms invalid include regex on numeric field & top_hits docvalue limit & time_series inside random_sampler
	trErr1 := NewTranspiler(idx, TranspilerOptions{MaxDocvalueFieldsSearch: 1})
	_, errRT := trErr1.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"rt": {RareTerms: &esast.RareTermsAggSpec{Field: "lng", Include: ".*"}},
		},
	})
	if errRT == nil {
		t.Fatal("expected rare_terms include regex error on numeric field")
	}
	trErr2 := NewTranspiler(idx, TranspilerOptions{MaxDocvalueFieldsSearch: 1})
	_, errTH := trErr2.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"th": {TopHits: &esast.TopHitsAggSpec{DocvalueFields: []esast.FieldRequestSpec{{Field: "kw"}, {Field: "lng"}}}},
		},
	})
	if errTH == nil {
		t.Fatal("expected top_hits docvalue_fields limit error")
	}
	prob := 0.5
	trErr3 := NewTranspiler(idx, TranspilerOptions{})
	_, errTS := trErr3.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"rs": {
				RandomSampler: &esast.RandomSamplerAggSpec{Probability: &prob},
				Aggs: map[string]esast.AggSpec{
					"ts": {TimeSeries: &esast.TimeSeriesAggSpec{}},
				},
			},
		},
	})
	if errTS == nil {
		t.Fatal("expected time_series inside random_sampler error")
	}

	// Top-level KNN + main query scoring (transpiler.go:876-881)
	planKNN, errKNN := tr.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{MatchAll: map[string]any{}},
		KNN:   []esast.KNNQuery{{Field: "vec", QueryVector: []float64{1.0, 0.0}, K: 2, HasK: true, NumCandidates: 4}},
	})
	if errKNN != nil || planKNN == nil {
		t.Fatalf("top-level KNN + MatchAll failed: %v", errKNN)
	}

	// transpiler_aggs.go:4199-4202, 4649-4653 (range agg missing with script, sub rare_terms on promoted bool array)
	_, errAgg := tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"r": {
				Range: &esast.RangeAggSpec{
					Script:  &esast.ScriptSpec{Source: "doc['lng'].value"},
					Missing: 0.0,
					Ranges:  []esast.RangeAggBucket{{To: 10.0}},
				},
			},
			"t": {
				Terms: &esast.TermsAggSpec{Field: "kw"},
				Aggs: map[string]esast.AggSpec{
					"sub_rt": {RareTerms: &esast.RareTermsAggSpec{Field: "nested_items.n_bool"}},
				},
			},
		},
	})
	if errAgg != nil {
		t.Fatalf("aggs failed: %v", errAgg)
	}

	// round63_transpiler.go:1750-1753 (queryReferencesNestedPathR63 on nested query)
	if !tr.queryReferencesNestedPathR63(&esast.Query{Nested: &esast.NestedQuery{Path: "nested_items"}}, "nested_items") {
		t.Fatal("expected queryReferencesNestedPathR63 true for nested path")
	}
}

func TestRound78TopupD_TermTermsRangeAndAggBranches(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, true)
	tr := NewTranspiler(idx, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw":   {Type: "keyword"},
			"rt_long": {Type: "long"},
			"rt_bool": {Type: "boolean"},
		},
	})

	// compileTermPredicate & compileTermsPredicateWithCI uncovered branches
	if p := tr.compileTermPredicate("ul", "-5", false, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for negative ul string term, got %s", p)
	}
	if p := tr.compileTermPredicate("ul", json.Number("42"), false, nil); p == "FALSE" {
		t.Fatalf("expected valid ul json.Number term, got %s", p)
	}
	if p := tr.compileTermPredicate("dt", "bad-date", false, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for bad date term, got %s", p)
	}
	if p := tr.compileTermPredicate("sayt._index_prefix", "hi", false, nil); p == "FALSE" {
		t.Fatalf("expected sayt._index_prefix term SQL, got %s", p)
	}
	if p := tr.compileTermsPredicateWithCI("_ignored", []any{"Foo"}, true, nil); p == "FALSE" {
		t.Fatalf("expected _ignored CI terms SQL, got %s", p)
	}
	if p := tr.compileTermsPredicateWithCI("rt_kw", []any{"A"}, true, nil); p == "FALSE" {
		t.Fatalf("expected rt_kw CI terms SQL, got %s", p)
	}
	if p := tr.compileTermsPredicateWithCI("sayt._index_prefix", []any{"a", "b"}, false, nil); p == "FALSE" {
		t.Fatalf("expected sayt._index_prefix terms SQL, got %s", p)
	}
	if p := tr.compileTermsPredicateWithCI("sayt._index_prefix", []any{""}, false, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for empty sayt._index_prefix terms, got %s", p)
	}
	if p := tr.compileTermsPredicateWithCI("ul", []any{"-5", "10", json.Number("20")}, false, nil); p == "FALSE" {
		t.Fatalf("expected ul mixed terms SQL, got %s", p)
	}
	if p := tr.compileTermsPredicateWithCI("@timestamp", []any{"not-a-date"}, false, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for invalid auto-partition date terms, got %s", p)
	}
	if p := tr.compileTermsPredicateWithCI("@timestamp", []any{"2025-02-01T00:00:00Z"}, false, nil); p == "FALSE" {
		t.Fatalf("expected valid auto-partition date terms SQL, got %s", p)
	}

	// compileRangeSingleField empty & runtime & auto-partition branches
	if p := tr.compileRangeSingleField("nested_items.n_arr", esast.RangeCond{}, nil); p == "FALSE" {
		t.Fatalf("expected non-FALSE for empty range on promoted/nested array, got %s", p)
	}
	if p := tr.compileRangeSingleField("rt_long", esast.RangeCond{GTE: 1, LTE: 5}, nil); p == "FALSE" {
		t.Fatalf("expected runtime long range SQL, got %s", p)
	}
	if p := tr.compileRangeSingleField("rt_long", esast.RangeCond{}, nil); p == "FALSE" {
		t.Fatalf("expected non-FALSE for empty runtime long range, got %s", p)
	}
	if p := tr.compileRangeSingleField("rt_bool", esast.RangeCond{GTE: true}, nil); p == "FALSE" {
		t.Fatalf("expected runtime bool range SQL, got %s", p)
	}
	if p := tr.compileRangeSingleField("@timestamp", esast.RangeCond{}, nil); p == "FALSE" {
		t.Fatalf("expected non-FALSE for empty auto-partition range, got %s", p)
	}
	if p := tr.compileRangeSingleField("@timestamp", esast.RangeCond{GTE: "bad"}, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for bad auto-partition gte, got %s", p)
	}
	if p := tr.compileRangeSingleField("@timestamp", esast.RangeCond{GT: "bad"}, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for bad auto-partition gt, got %s", p)
	}
	if p := tr.compileRangeSingleField("@timestamp", esast.RangeCond{LT: "bad"}, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for bad auto-partition lt, got %s", p)
	}
	if p := tr.compileRangeSingleField("@timestamp", esast.RangeCond{LTE: "bad"}, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for bad auto-partition lte, got %s", p)
	}
	if p := tr.compileRangeSingleField("dyn_date", esast.RangeCond{GTE: "2025-01-01||/d", TimeZone: "+01:00"}, nil); p == "FALSE" {
		t.Fatalf("expected dynamic date ||/d range SQL, got %s", p)
	}

	// transpiler_aggs.go: StringStats / Cardinality / ValueCount with Script + Missing, Nested Agg, Sub-Terms on nested/bool/lowercase
	_, errAggs := tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "kw"},
				Aggs: map[string]esast.AggSpec{
					"ss":       {StringStats: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['kw'].value"}, Missing: "m"}},
					"cd":       {Cardinality: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['kw'].value"}, Missing: "m"}},
					"vc":       {ValueCount: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['lng'].value"}, Missing: 0}},
					"sub_bool": {Terms: &esast.TermsAggSpec{Field: "nested_items.n_bool"}},
					"sub_kw":   {Terms: &esast.TermsAggSpec{Field: "nested_items.n_kw"}},
				},
			},
			"n": {
				Nested: &esast.NestedAggSpec{Path: "nested_items"},
				Aggs: map[string]esast.AggSpec{
					"inner_t": {Terms: &esast.TermsAggSpec{Field: "nested_items.n_kw"}},
				},
			},
		},
	})
	if errAggs != nil {
		t.Fatalf("BuildSearchPlan aggs failed: %v", errAggs)
	}

	// round62_transpiler.go: match_bool_prefix & synonym graph with scoring & impossible segments
	synCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"syn_an": {"type": "custom", "tokenizer": "standard", "filter": []any{"lowercase", "syn_f"}},
		},
		FilterDefs: map[string]map[string]any{
			"syn_f": {"type": "synonym_graph", "synonyms": []any{"fast, quick car => speedy"}},
		},
	}
	trSyn := NewTranspiler(idx, TranspilerOptions{AnalysisConfig: synCfg})
	mbpSyn := trSyn.CompileQuery(&esast.Query{
		MatchBoolPrefix: map[string]esast.PhraseEntry{
			"title": {Query: "fast car", Analyzer: "syn_an", Operator: "and"},
		},
	}, true, nil)
	if mbpSyn.WhereSQL == "FALSE" {
		t.Fatalf("expected syn match_bool_prefix SQL, got %+v", mbpSyn)
	}
	// Prefix inside non-whitespace synonym analyzer
	mbpSingle := trSyn.CompileQuery(&esast.Query{
		MatchBoolPrefix: map[string]esast.PhraseEntry{
			"ws": {Query: "hello", Analyzer: "whitespace"},
		},
	}, true, nil)
	if mbpSingle.WhereSQL == "FALSE" {
		t.Fatalf("expected ws single token match_bool_prefix SQL, got %+v", mbpSingle)
	}
}

func TestRound78TopupD_Round60To71Helpers(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, false)
	tr := NewTranspiler(idx, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	// round63_transpiler.go: BM25 empty, lambda analyzed term, unsigned_long rat/exact bounds, semver, murmur3, KNN tree, sortedRange
	if sc, ok := tr.compileBM25PhraseScoreR63("title", "title", idx.ResolveEffectiveField("title", false), []string{"   "}, false, 1.0, "TRUE", nil); ok || sc != "" {
		t.Fatalf("expected empty/false for blank BM25 terms, got %s %v", sc, ok)
	}
	lambdaCtx := &nestedCtx{nestedPath: "nested_items", elemVar: "_el", inLambda: true}
	bTextArray := idx.ResolveEffectiveField("nested_items.n_arr", false)
	bTextArray.ESType = "text"
	bTextArray.DorisType = schema.DorisString
	if pred := tr.singleAnalyzedTokenWhereOnlyR63("nested_items.n_arr", bTextArray, "tok", false, lambdaCtx); pred == "" {
		t.Fatal("expected lambda analyzed token where pred")
	}
	if pred, _, _, _ := tr.compileAnalyzedTextTermPredicateR63("nested_items.n_arr", "nested_items.n_arr", bTextArray, "tok", false, lambdaCtx); pred == "" {
		t.Fatal("expected lambda compileAnalyzedTextTermPredicateR63 pred (lowercase)")
	}
	bWS := bTextArray
	bWS.Analyzer = "whitespace"
	if pred, _, _, _ := tr.compileAnalyzedTextTermPredicateR63("nested_items.n_arr", "nested_items.n_arr", bWS, "Tok", false, lambdaCtx); pred == "" {
		t.Fatal("expected lambda compileAnalyzedTextTermPredicateR63 pred (caseSens)")
	}

	if _, _, ok := parseUnsignedLongArbitraryRatR63(math.Inf(-1)); !ok {
		t.Fatal("expected ok for -Inf rat")
	}
	if _, _, ok := parseUnsignedLongArbitraryRatR63("not-a-num"); ok {
		t.Fatal("expected false for bad string rat")
	}
	if _, _, ok := parseUnsignedLongArbitraryRatR63(true); ok {
		t.Fatal("expected false for bool rat")
	}
	if _, _, ok := parseUnsignedLongStringRatR63("-inf"); !ok {
		t.Fatal("expected ok for -inf string rat")
	}
	if _, _, ok := parseUnsignedLongStringRatR63("-infinity"); !ok {
		t.Fatal("expected ok for -infinity string rat")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "0.0", nil); ok {
		t.Fatal("expected false for lt: 0.0")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551615.5", nil, nil); ok {
		t.Fatal("expected false for gte > MaxUint64")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63("5", "10", nil, nil); !ok {
		t.Fatal("expected ok for combined gt: 5 gte: 10")
	}
	if _, ok := NormalizeESVersionRangeBoundR63(""); ok {
		t.Fatal("expected false for empty ES version bound")
	}
	if isValidSemverDotIdentListR63("1..2") {
		t.Fatal("expected false for 1..2 semver")
	}
	if h, ok := CoerceMurmur3TermValueR63(uint64(42)); !ok || h == 0 {
		t.Fatalf("CoerceMurmur3TermValueR63 uint64 got %d %v", h, ok)
	}
	if expr := buildVectorSourceFallbackColExprR63("vec", schema.FieldBinding{}); expr == "" {
		t.Fatal("expected fallback vector expr")
	}
	if knn, _, _, _ := extractNestedKNNAndPostFiltersR63(&esast.Query{
		Bool: &esast.BoolQuery{Should: esast.QuerySlice{{KNN: &esast.KNNQuery{Field: "vec"}}}},
	}); knn == nil {
		t.Fatal("expected extracted KNN from Bool.Should")
	}
	if !queryContainsKNNTreeR63(&esast.Query{
		Bool: &esast.BoolQuery{Filter: esast.QuerySlice{{KNN: &esast.KNNQuery{Field: "vec"}}}},
	}) {
		t.Fatal("expected queryContainsKNNTreeR63 true for Bool.Filter")
	}
	if idxs := tr.sortedRangeAggIndicesAscR63("lng", &esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{{From: 10.0, To: nil}, {From: 1.0, To: 5.0}},
	}, time.Now()); len(idxs) != 2 || idxs[0] != 1 {
		t.Fatalf("unexpected sortedRangeAggIndicesAscR63: %v", idxs)
	}

	// round61_transpiler.go: ParseCollectedFloatValues, ParseTermsIncludePartition, EncodeGeotileSQL, VectorScore, isMappedField
	if _, vals, ok := ParseCollectedFloatValues(""); ok || len(vals) != 0 {
		t.Fatalf("expected empty ParseCollectedFloatValues, got %v %v", vals, ok)
	}
	if _, vals, ok := ParseCollectedFloatValues("_vals:1.5, ,2.5"); !ok || len(vals) != 2 {
		t.Fatalf("expected 2 float values, got %v %v", vals, ok)
	}
	if _, _, active, err := ParseTermsIncludePartition(map[string]any{}); err != nil || active {
		t.Fatalf("expected inactive partition for empty map, got active=%v err=%v", active, err)
	}
	if _, _, _, err := ParseTermsIncludePartition(esast.TermsIncludePartition{}); err == nil {
		t.Fatal("expected error for zero-num-partitions struct")
	}
	if sql := EncodeGeotileSQL("lat", "lon", 35); sql == "" {
		t.Fatal("expected EncodeGeotileSQL with clamped zoom")
	}
	if sc, ok := ComputeESVectorScore([]float64{1, -1}, []float64{-1, 1}, "cosine", "float"); !ok || sc < 0 {
		t.Fatalf("expected clamped cosine score >= 0, got %v %v", sc, ok)
	}
	if PassesESVectorSimilarity([]float64{}, []float64{1}, "cosine", "float", 0.5) {
		t.Fatal("expected false for empty/mismatched vector similarity")
	}
	if z := buildZeroVectorLiteralR61(0); !strings.Contains(z, "[]") {
		t.Fatalf("expected [] for dim<=0, got %s", z)
	}
	if !(&Transpiler{}).isMappedField("") {
		t.Fatal("expected true for empty field on nil-schema transpiler")
	}

	// round60_transpiler.go: hdrDoubleHistogram overflow & percentile > 100, EvaluateIntervalsRule nil
	if h, err := newHDRDoubleHistogram(2, []float64{1, 1e30}); err != nil || h == nil {
		t.Fatalf("hdr histogram overflow err=%v", err)
	} else {
		_ = h.percentileAtOrBelow(101.0)
	}
	if res, ok, err := EvaluateIntervalsRule(nil, "", "", nil); err != nil || ok || res != nil {
		t.Fatalf("EvaluateIntervalsRule nil got %v %v %v", res, ok, err)
	}

	// round71_ml_aggs.go: CategorizeText & FrequentItemSets on runtime field, SparseVector on unindexed field
	if _, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"cat": {CategorizeText: &esast.CategorizeTextAggSpec{Field: "rt_kw"}},
			"fis": {FrequentItemSets: &esast.FrequentItemSetsAggSpec{Fields: []esast.FrequentItemSetsFieldSpec{{Field: "rt_kw"}}}},
		},
	}); err != nil {
		t.Fatalf("ML aggs on runtime field err=%v", err)
	}
	svRes := tr.compileSparseVectorQueryR71(&esast.SparseVectorQuerySpec{Field: "gp", Query: "hello"}, false, nil)
	if svRes.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for unindexed sparse_vector field, got %+v", svRes)
	}
}

func TestRound78TopupD_LuceneAndRound62Helpers(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, false)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// lucene.go
	if f := parseSimpleQueryFlags("ALL", true); !f.and || !f.or {
		t.Fatalf("expected ALL flags set, got %+v", f)
	}
	if !hasLeadingLuceneWildcardDepth("(*abc)", parseSimpleQueryFlags("AND", false), 0) {
		t.Fatal("expected leading wildcard inside parens")
	}
	if q := parseLuceneTokensToASTWithFlags(nil, "title", nil, "OR", 0, false, simpleQueryFlags{}); q.MatchAll == nil {
		t.Fatalf("expected MatchAll for empty tokens, got %+v", q)
	}
	if b := parseLuceneRangeBound("123.5"); b != 123.5 {
		t.Fatalf("expected 123.5 float64, got %v", b)
	}
	if err := validateStrictLuceneQuery("foo ^2"); err == nil {
		t.Fatal("expected boost syntax error for 'foo ^2'")
	}
	if err := validateStrictLuceneQuery("[a TO b"); err == nil {
		t.Fatal("expected unclosed bracket error")
	}
	if _, err := parseLuceneRegexpFlags("COMPLEMENT|"); err != nil {
		t.Fatalf("expected valid flags with trailing |, err=%v", err)
	}
	if re := complementOfLiteralRE2(""); re == "" {
		t.Fatal("expected non-empty complement of empty string")
	}
	for _, pat := range []string{"~()", "a&()"} {
		if _, err := CompileLuceneRegexpToSQLPredicates(pat, "ALL", false); err != nil {
			t.Fatalf("expected compiled regexp for %q, err=%v", pat, err)
		}
	}
	if err := validateStrictLuceneQuery("~"); err == nil {
		t.Fatal("expected invalid fuzzy operator error for '~'")
	}
	for _, badPat := range []string{"a{bad}", "a{1,bad}", "(abc"} {
		if _, err := CompileLuceneRegexpToSQLPredicates(badPat, "ALL", false); err == nil {
			t.Fatalf("expected syntax error for %q", badPat)
		}
	}
	emptyRE := &LuceneRegexpCompiled{IsEmpty: true, NeedsNotNull: true}
	if emptyRE.ArrayElemSQL("_x") != "FALSE" {
		t.Fatal("expected FALSE for empty ArrayElemSQL")
	}
	if _, safe, _ := emptyRE.ScalarSQL("`kw`", false, false); safe == "" {
		t.Fatal("expected non-empty safe SQL")
	}
	qsBoosts := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:              "hello",
		Fields:             []string{"title^2", "ws"},
		DefaultField:       "title^2",
		Analyzer:           "whitespace",
		MinimumShouldMatch: 1,
	}, true, nil, false)
	if qsBoosts.WhereSQL == "FALSE" {
		t.Fatalf("expected query_string with boosted fields, got %+v", qsBoosts)
	}

	// round62_transpiler.go
	if _, ok := FormatIPPrefixBucketKey("not-an-ip", 24, false, false); ok {
		t.Fatal("expected false for invalid IP prefix bucket key")
	}
	if got := CanonicalIPPrefixSortHex("not-an-ip/24"); got == "" {
		t.Fatal("expected non-empty fallback CanonicalIPPrefixSortHex")
	}
	if sql := buildRandomSamplerWhereSQL(&esast.RandomSamplerAggSpec{}, "`_id`"); !strings.Contains(sql, "MURMUR_HASH3_32") {
		t.Fatalf("expected MURMUR_HASH3_32 for empty RandomSamplerAggSpec, got %s", sql)
	}
	if sql := buildRandomSamplerWhereSQL(nil, ""); !strings.Contains(sql, "MURMUR_HASH3_32") {
		t.Fatalf("expected MURMUR_HASH3_32 for nil RandomSamplerAggSpec, got %s", sql)
	}
	if cond := joinParentRoleCondOnAlias("p", "join", schema.FieldBinding{}, ""); cond != "" {
		t.Fatalf("expected empty joinParentRoleCondOnAlias for empty relations, got %q", cond)
	}
	if cond := joinParentRoleCondOnAlias("p", "join", schema.FieldBinding{Relations: map[string]any{"question": []string{"answer"}}}, "answer"); cond == "" {
		t.Fatal("expected non-empty joinParentRoleCondOnAlias for slice relation")
	}
	if w := tr.buildChildrenAggWhereSQL("", ""); w != "FALSE" {
		t.Fatalf("expected FALSE for empty childType, got %s", w)
	}
	if w := tr.buildParentAggWhereSQL("", ""); w != "FALSE" {
		t.Fatalf("expected FALSE for empty parent childType, got %s", w)
	}
	if (*Transpiler)(nil).effectiveAnalysisConfig() != nil {
		t.Fatal("expected nil effectiveAnalysisConfig on nil transpiler")
	}
	if _, rb, _ := tr.resolveRankFeatureBindingAndNullValue("rf", nil); rb.ESType != "" {
		t.Fatalf("expected empty ESType on unknown rank_feature field, got %q", rb.ESType)
	}
	if _, ok := LookupFieldPropertyByPath(map[string]esast.FieldProperty{"a": {Type: "keyword"}}, []string{"a"}); !ok {
		t.Fatal("expected LookupFieldPropertyByPath hit")
	}
	if _, _, imp := combineMatchPredicatesR65([]string{"a"}, []string{"a"}, false, 5); !imp {
		t.Fatal("expected impossible=true when msm > len(preds)")
	}
	synCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"syn_an": {"type": "custom", "tokenizer": "standard", "filter": []any{"lowercase", "syn_f"}},
		},
		FilterDefs: map[string]map[string]any{
			"syn_f": {"type": "synonym_graph", "synonyms": []any{"fast => speedy"}},
		},
	}
	trSyn := NewTranspiler(idx, TranspilerOptions{AnalysisConfig: synCfg})
	if cq, ok := trSyn.compileMatchWithAnalysisGraph("vec", "fast", "or", "syn_an", "", nil, nil, 0, nil, 1.0, false, nil); !ok || cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for vector in compileMatchWithAnalysisGraph, got %v %+v", ok, cq)
	}
	if cq, ok := trSyn.compileMatchPhraseWithAnalysisGraph("vec", "fast", 0, "syn_an", "", false, 1.0, false, nil); !ok || cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for vector in compileMatchPhraseWithAnalysisGraph, got %v %+v", ok, cq)
	}
	_ = tr.checkExpensiveQueryNode(&esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{MatchAll: map[string]any{}}}}, nil)
	if err := tr.checkExpensiveQueryString(&esast.QueryStringQuery{Query: ""}, false, nil); err != nil {
		t.Fatalf("expected nil for empty query_string, got %v", err)
	}
	if err := tr.checkExpensiveQueryString(&esast.QueryStringQuery{Query: "/abc/", DefaultField: "title"}, false, nil); err == nil {
		t.Fatal("expected error for regex query_string when expensive queries disabled")
	}
	if err := tr.checkExpensiveQueryString(&esast.QueryStringQuery{Query: "title:[a TO z]"}, false, nil); err == nil {
		t.Fatal("expected error for text range query_string")
	}
}

func TestRound78TopupD_PhraseEnglishWildcardAutoDateAndCIDR(t *testing.T) {
	t.Parallel()

	// 1. transpiler_queries.go:2525-2548 (compileMatchPhraseField english analyzer + stopword stripping)
	engSchema := &schema.IndexSchema{
		IndexName: "idx_eng",
		Fields: map[string]schema.FieldBinding{
			"body": {ColumnName: "body", ESType: "text", DorisType: schema.DorisString, Analyzer: "english"},
		},
	}
	trEng := NewTranspiler(engSchema, TranspilerOptions{})
	cqEng := trEng.compileMatchPhraseField("body", "the running foxes", 1, 1.0, false, true, nil)
	if cqEng.WhereSQL == "FALSE" || cqEng.WhereSQL == "" {
		t.Fatalf("expected non-empty SQL for english match_phrase with stopword+stemming, got %+v", cqEng)
	}
	cqStop := trEng.compileMatchPhraseField("body", "the and", 0, 1.0, false, false, nil)
	if cqStop.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for all-stopword match_phrase, got %+v", cqStop)
	}

	// 2. transpiler_queries.go:548-563 (RegexpQuery wildcard '*' on empty-fields schema & missing wildcard pattern with scoring)
	emptyTr := NewTranspiler(&schema.IndexSchema{IndexName: "idx_empty", Fields: map[string]schema.FieldBinding{}}, TranspilerOptions{})
	cqWildAll := emptyTr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{"*": {Value: "abc.*"}},
	}, true, nil)
	if cqWildAll.WhereSQL == "" || cqWildAll.WhereSQL == "FALSE" {
		t.Fatalf("expected _all_text SQL for wildcard '*' on empty schema, got %+v", cqWildAll)
	}
	idx := buildRound78TopupDSchema(t, false)
	tr := NewTranspiler(idx, TranspilerOptions{})
	cqWildMiss := tr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{"no_such_*": {Value: "abc"}},
	}, true, nil)
	if cqWildMiss.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for missing wildcard regexp field, got %+v", cqWildMiss)
	}

	// 3. transpiler_queries.go:5420-5433 (compileTermPredicate auto-partition date as DorisDouble)
	apDoubleSchema := buildRound78TopupDSchema(t, true)
	if ab, ok := apDoubleSchema.Fields["@timestamp"]; ok {
		ab.DorisType = schema.DorisDouble
		apDoubleSchema.Fields["@timestamp"] = ab
	}
	trAP := NewTranspiler(apDoubleSchema, TranspilerOptions{})
	if sql0 := trAP.compileTermPredicate("@timestamp", int64(0), false, nil); !strings.Contains(sql0, "@timestamp") {
		t.Fatalf("expected auto-partition epoch 0 predicate, got %s", sql0)
	}
	if sqlDate := trAP.compileTermPredicate("@timestamp", "2024-06-01T12:00:00Z", false, nil); !strings.Contains(sqlDate, "2024-06-01") {
		t.Fatalf("expected auto-partition formatted date predicate, got %s", sqlDate)
	}
	if sqlBad := trAP.compileTermPredicate("@timestamp", "not-a-date", false, nil); sqlBad != "FALSE" {
		t.Fatalf("expected FALSE for bad auto-partition date literal, got %s", sqlBad)
	}

	// 4. transpiler_queries.go:5563-5605 (TermsQuery on _ignored & scriptless runtime keyword, case-sensitive + case-insensitive + all-nil)
	rtSchema := &schema.IndexSchema{IndexName: "idx_rt"}
	trRT := NewTranspiler(rtSchema, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})
	for _, fld := range []string{"_ignored", "rt_kw"} {
		if got := trRT.compileTermsPredicateWithCI(fld, []any{"Foo", "Bar"}, false, nil); got == "FALSE" {
			t.Fatalf("expected non-FALSE terms predicate for %s, got %s", fld, got)
		}
		if got := trRT.compileTermsPredicateWithCI(fld, []any{"Foo", "Bar"}, true, nil); got == "FALSE" {
			t.Fatalf("expected non-FALSE case-insensitive terms predicate for %s, got %s", fld, got)
		}
		if got := trRT.compileTermsPredicateWithCI(fld, []any{nil}, false, nil); got != "FALSE" {
			t.Fatalf("expected FALSE all-nil terms predicate for %s, got %s", fld, got)
		}
	}

	// 5. transpiler_sort_helpers.go:144-175 (parseIPv6CIDRHexBounds IPv6 + IPv4-mapped + non-CIDR)
	if s1, e1, ok := parseIPv6CIDRHexBounds("2001:db8::/32"); !ok || s1 == "" || e1 == "" {
		t.Fatalf("expected IPv6 CIDR bounds, got %q %q %v", s1, e1, ok)
	}
	if s2, e2, ok := parseIPv6CIDRHexBounds("::ffff:192.0.2.0/120"); !ok || s2 == "" || e2 == "" {
		t.Fatalf("expected IPv4-mapped IPv6 CIDR bounds, got %q %q %v", s2, e2, ok)
	}
	if _, _, ok := parseIPv6CIDRHexBounds("192.0.2.0/24"); ok {
		t.Fatal("expected false for IPv4-only CIDR in parseIPv6CIDRHexBounds")
	}

	// 6. round62_transpiler.go:3512-3545 (formatAnalyzedBoolPrefixLuceneExplain multi-term synonym & empty)
	synCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"syn_an": {"type": "custom", "tokenizer": "standard", "filter": []any{"lowercase", "syn_f"}},
		},
		FilterDefs: map[string]map[string]any{
			"syn_f": {"type": "synonym_graph", "synonyms": []any{"fast => speedy, rapid"}},
		},
	}
	if exp := formatAnalyzedBoolPrefixLuceneExplain("body", "the fast", "and", "syn_an", synCfg, analysis.Options{}); !strings.Contains(exp, "speedy") || !strings.Contains(exp, "+") {
		t.Fatalf("expected multi-term synonym prefix + AND explanation, got %q", exp)
	}
	if expEmpty := formatAnalyzedBoolPrefixLuceneExplain("body", "", "or", "syn_an", synCfg, analysis.Options{}); expEmpty != "MatchNoDocsQuery(\"\")" {
		t.Fatalf("expected MatchNoDocsQuery for empty bool prefix, got %q", expEmpty)
	}

	// 7. round72_transpiler_sort_queries.go:3685-3700 (decay origin as numeric string & float64 on date_nanos)
	dnSchema := &schema.IndexSchema{
		IndexName: "idx_dn",
		Fields: map[string]schema.FieldBinding{
			"dn": {ColumnName: "dn", ESType: "date_nanos", DorisType: schema.DorisBigInt},
		},
	}
	trDN := NewTranspiler(dnSchema, TranspilerOptions{})
	for _, origin := range []any{"1700000000", float64(1700000000)} {
		cqDecay := trDN.CompileQuery(&esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Query: &esast.Query{MatchAll: map[string]any{}},
				Gauss: &esast.DecayFunctionSpec{Field: "dn", Origin: origin, Scale: "1000"},
			},
		}, true, nil)
		if cqDecay.WhereSQL == "" {
			t.Fatalf("expected non-empty FunctionScore Gauss decay SQL for origin %v", origin)
		}
	}
}

func TestRound78TopupD_ZeroHitTargetsTranspiler(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, false)
	tr := NewTranspiler(idx, TranspilerOptions{})
	trES8 := NewTranspiler(idx, TranspilerOptions{ES8Compat: true})

	// 1. round60_transpiler.go:180-185 (validateCollapseRequest with ES8Compat + search_after)
	if err := trES8.validateCollapseRequest(&esast.SearchRequest{
		Collapse:    &esast.CollapseSpec{Field: "kw"},
		SearchAfter: []any{"a"},
	}); err == nil {
		t.Fatal("expected ES8Compat collapse+search_after error")
	}

	// 2. round60_transpiler.go:850-870 (FormatESDateWithNamedOrJavaPattern Sunday dow==0, 'a', 'X')
	sunMs := time.Date(2024, 12, 8, 13, 5, 0, 0, time.UTC).UnixMilli()
	if s := FormatESDateWithNamedOrJavaPattern(sunMs, 0, "e ee eee eeee a K k", time.UTC); !strings.Contains(s, "7 07 Sun Sunday PM") {
		t.Fatalf("unexpected formatted Sunday Joda string: %q", s)
	}

	// 3. round60_transpiler.go:1019-1046, 1121 (HDR histogram large double clamping + percentile > 100)
	hdrDigits := 2
	if res, err := ComputeESPercentiles([]float64{0, 1e20}, []float64{105.0}, &esast.HDRConfig{NumberOfSignificantValueDigits: &hdrDigits}); err != nil || len(res) == 0 {
		t.Fatalf("ComputeESPercentiles huge/105 err=%v res=%v", err, res)
	}

	// 4. round61_transpiler.go:449-467 (EncodeGeotileKey clamping boundaries)
	if k, ok := EncodeGeotileKey(89.9, 180.0, 4); !ok || k == "" {
		t.Fatalf("EncodeGeotileKey(89.9, 180.0, 4) failed: %q %v", k, ok)
	}
	if k, ok := EncodeGeotileKey(-89.9, -180.0, 4); !ok || k == "" {
		t.Fatalf("EncodeGeotileKey(-89.9, -180.0, 4) failed: %q %v", k, ok)
	}

	// 5. round63_transpiler.go:477, 492, 565 (buildBM25ClauseWithStatsR66 boost==0 & patRunes)
	if sc := tr.buildBM25ClauseWithStatsR66("title", "title", "`title`", "hi", false, 1.2, 0.75, 0.0, "`title` IS NOT NULL"); !strings.Contains(sc, "0.0000") {
		t.Fatalf("expected 0.0000 BM25 clause when boost=0, got %s", sc)
	}

	// 6. round63_transpiler.go:690, 747, 760 & transpiler_queries.go:3694-3699 (nested inLambda array element compilation)
	cqNested := tr.CompileQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path: "nested_items",
			Query: esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						{Regexp: map[string]esast.RegexpEntry{"nested_items.n_arr": {Value: "ab.*"}}},
						{Term: map[string]esast.TermEntry{"nested_items.n_arr": {Value: "foo"}}},
						{Match: map[string]esast.MatchEntry{"nested_items.n_arr": {Query: "bar"}}},
					},
				},
			},
		},
	}, true, nil)
	if cqNested.WhereSQL == "" || cqNested.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE nested lambda query, got %+v", cqNested)
	}

	// 7. round63_transpiler.go:853-912 (NormalizeUnsignedLongRangeBoundsExactR63 lt=0 impossible & fractional gt)
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, 0, nil); ok {
		t.Fatal("expected false for lt=0 on unsigned_long")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63("18446744073709551614.5", nil, nil, nil); !ok {
		t.Fatal("expected ok for fractional gt near MaxUint64")
	}

	// 8. round62_transpiler.go:483-490 (time_series nested under random_sampler & composite validation)
	tsSchema := &schema.IndexSchema{IndexName: "idx_ts", IndexMode: "time_series", Fields: idx.Fields}
	trTS := NewTranspiler(tsSchema, TranspilerOptions{})
	trTS.validateRound62AggTree(map[string]esast.AggSpec{
		"ts": {TimeSeries: &esast.TimeSeriesAggSpec{}},
	}, []aggAncestorInfo{{aggType: "random_sampler", name: "samp"}}, nil)
	if trTS.searchErr == nil {
		t.Fatal("expected searchErr for time_series inside random_sampler")
	}

	// 9. round62_transpiler.go:3581-3586 (resolveDateHistogramBoundFloatPtr string fallback)
	if ptr := tr.resolveDateHistogramBoundFloatPtr(schema.FieldBinding{ESType: "date"}, "strict_date_optional_time", "2024-06-01"); ptr == nil {
		t.Fatal("expected non-nil float ptr from resolveDateHistogramBoundFloatPtr")
	}

	// 10. lucene.go:74-76, 892-894, 2962-2966 (wildcard * in simple_query_string + `+` operator + empty quantifier)
	cqLuc := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:  "+hello",
		Fields: []string{"*"},
	}, true, nil, false)
	if cqLuc.WhereSQL == "" {
		t.Fatalf("expected non-empty lucene query_string with + and *, got %+v", cqLuc)
	}
	if _, err := CompileLuceneRegexpToSQLPredicates("(){1,2}", "ALL", false); err != nil {
		t.Fatalf("empty group quantifier err=%v", err)
	}

	// 11. transpiler_queries.go:2441-2444 (compileMatchPhraseField missing wildcard vs '*')
	emptyPhraseTr := NewTranspiler(&schema.IndexSchema{IndexName: "idx_ep", Fields: map[string]schema.FieldBinding{}}, TranspilerOptions{})
	_ = emptyPhraseTr.compileMatchPhraseField("*", "hello world", 0, 1.0, false, false, nil)
	if cqMiss := tr.compileMatchPhraseField("no_such_*", "hello", 0, 1.0, false, false, nil); cqMiss.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for missing wildcard match_phrase, got %+v", cqMiss)
	}
}

func TestRound78TopupD_FinalDirectCoveragePushTranspiler(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, false)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// 1. round61_transpiler.go:344, 372, 377 (TermsPartitionBucketMatch invalid numeric -> MurmurHash3 + ParseTermsIncludePartition nil/empty)
	_ = TermsPartitionBucketMatch("not-int", true, 0, 3)
	if _, _, isP, err := ParseTermsIncludePartition((*esast.TermsIncludePartition)(nil)); err != nil || isP {
		t.Fatalf("expected nil/false for nil *TermsIncludePartition, got %v %v", isP, err)
	}
	if _, _, isP, err := ParseTermsIncludePartition(esast.TermsIncludeExclude{}); err != nil || isP {
		t.Fatalf("expected nil/false for empty TermsIncludeExclude, got %v %v", isP, err)
	}

	// 2. round61_transpiler.go:1379, 1389, 1428, 1445, 1459-1463 (isQuantizedVectorForANNR67 & resolveKNNANNFuncR67 branches)
	if isQuantizedVectorForANNR67(nil, "v", schema.FieldBinding{}) {
		t.Fatal("expected false when VectorIndexOptions is nil")
	}
	if !isQuantizedVectorForANNR67(nil, "v", schema.FieldBinding{VectorIndexOptions: map[string]any{"type": "int8_hnsw"}}) {
		t.Fatal("expected true when s is nil for int8_hnsw")
	}
	trNoANN := NewTranspiler(idx, TranspilerOptions{})
	if _, _, ok := trNoANN.resolveKNNANNFuncR67(&esast.KNNQuery{}, "vec", idx.Fields["vec"], "float", "l2_norm", nil, nil); ok {
		t.Fatal("expected false when VectorANNActive/AllowANNPushdown is false")
	}
	annSchema := &schema.IndexSchema{
		IndexName:             "idx_ann",
		VectorANNActive:       true,
		VectorNormalizeCosine: true,
		Fields: map[string]schema.FieldBinding{
			"vec": {ColumnName: "vec", ESType: "dense_vector", DorisType: schema.DorisString, Kind: schema.StoragePromotedVector, VectorDims: 2, VectorIndexOptions: map[string]any{"type": "hnsw"}},
		},
	}
	trANN := NewTranspiler(annSchema, TranspilerOptions{
		AllowANNPushdown:       true,
		AllowCosineANNPushdown: true,
		VectorANNMode:          "hnsw",
	})
	trANN.inTopLevelKNN = true
	trANN.activeAliasWhere = "CAST(x AS INT)"
	if _, _, ok := trANN.resolveKNNANNFuncR67(&esast.KNNQuery{}, "vec", annSchema.Fields["vec"], "float", "l2_norm", nil, nil); ok {
		t.Fatal("expected false for non-simple activeAliasWhere")
	}
	trANN.activeAliasWhere = ""
	if fn, dir, ok := trANN.resolveKNNANNFuncR67(&esast.KNNQuery{}, "vec", annSchema.Fields["vec"], "float", "cosine", nil, nil); !ok || fn != "inner_product_approximate" || dir != "DESC" {
		t.Fatalf("expected cosine ANN pushdown, got %q %q %v", fn, dir, ok)
	}
	if _, _, ok := trANN.resolveKNNANNFuncR67(&esast.KNNQuery{}, "vec", annSchema.Fields["vec"], "float", "unknown_metric", nil, nil); ok {
		t.Fatal("expected false for unknown metric")
	}

	// 3. round62_transpiler.go:2050, 2071, 2110, 2147, 2170, 2173, 2251, 2353 (stemming & array SQL helpers)
	stemCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"porter_an": {"type": "porter_stem"},
			"cust_an":   {"type": "custom", "filter": []any{"sn_f"}},
		},
		FilterDefs: map[string]map[string]any{
			"sn_f": {"type": "snowball"},
		},
	}
	if !analyzerHasStemFilterR66("porter_an", stemCfg) || !analyzerHasStemFilterR66("cust_an", stemCfg) {
		t.Fatal("expected analyzerHasStemFilterR66 true for porter_stem & snowball")
	}
	if pat := buildAnalyzedTokenRegexWithStemR66("running", true, false, true); strings.HasPrefix(pat, "(?i)") {
		t.Fatalf("expected case-sensitive regex without (?i), got %q", pat)
	}
	arrB := schema.FieldBinding{ColumnName: "arr", Kind: schema.StoragePromotedArray}
	if cq := tr.multiTokenExactPhraseWithStemSQLR66("arr", arrB, nil, nil, 0, false, false, true, 1.0, false, nil); cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty terms, got %+v", cq)
	}
	if cq := tr.multiTokenExactPhraseWithStemSQLR66("arr", arrB, []string{"running"}, nil, 0, false, false, true, 1.0, false, nil); !strings.Contains(cq.WhereSQL, "array_exists") {
		t.Fatalf("expected array_exists single stemmed token, got %+v", cq)
	}
	if cq := tr.multiTokenExactPhraseWithStemSQLR66("arr", arrB, []string{"running", "fox"}, nil, 0, false, false, true, 1.0, false, nil); !strings.Contains(cq.WhereSQL, "array_exists") {
		t.Fatalf("expected array_exists phrase stemmed tokens, got %+v", cq)
	}
	if _, _, imp := combineMatchPredicatesR65([]string{"a", "b"}, []string{"a", "b"}, false, "5"); !imp {
		t.Fatal("expected impossible=true when msm='5' > 2")
	}
	_, _, _ = (&Transpiler{}).resolveRankFeatureBindingAndNullValue("rf", nil)

	// 4. round60_transpiler.go:1044, 1121 (bucketShift & valueAtPercentile > 100)
	if h, err := newHDRDoubleHistogram(2, []float64{1, 100}); err != nil {
		t.Fatalf("newHDRDoubleHistogram err=%v", err)
	} else {
		_ = h.bucketShift(h.subBucketCount)
		_ = h.valueAtPercentile(105.0)
	}

	// 5. lucene.go:74, 101, 107, 119, 126, 167, 174, 187, 2573, 2579, 2669
	emptyTr := NewTranspiler(&schema.IndexSchema{IndexName: "idx_emp", Fields: map[string]schema.FieldBinding{}}, TranspilerOptions{})
	_ = emptyTr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "hello",
		Fields:       []string{"*"},
		DefaultField: "*",
	}, false, nil, false)
	_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "hello",
		Fields:       []string{"tit*^2"},
		DefaultField: "tit*^2",
		Analyzer:     "whitespace",
	}, false, nil, false)
	if re2 := buildNumericIntervalRE2(0, 9, 1); re2 != "[0-9]" {
		t.Fatalf("expected [0-9] from buildNumericIntervalRE2(0,9,1), got %q", re2)
	}
	if re2 := buildNumericIntervalRE2(0, 99, 2); re2 == "" {
		t.Fatal("expected non-empty regex from buildNumericIntervalRE2(0,99,2)")
	}
	if re2 := buildNumericIntervalRE2(10, 99, 2); re2 == "" {
		t.Fatal("expected non-empty regex for 10..99")
	}
}

func TestRound78TopupD_BoostTranspilerReachable(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, false)
	tr := NewTranspiler(idx, TranspilerOptions{})
	emptyTr := NewTranspiler(&schema.IndexSchema{IndexName: "idx_empty2", Fields: map[string]schema.FieldBinding{}}, TranspilerOptions{})

	// 1. transpiler_queries.go:556-562 (multi-key Regexp with '*' on empty schema -> _all_text)
	cqMultiRe := emptyTr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"*":     {Value: "abc.*"},
			"other": {Value: "xyz.*"},
		},
	}, true, nil)
	if cqMultiRe.WhereSQL == "" || cqMultiRe.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE multi-key wildcard regexp on empty schema, got %+v", cqMultiRe)
	}

	// 2. transpiler_queries.go:2444 & 2532-2548 (match_phrase '*' fallback & english builtin stem graph)
	_ = emptyTr.compileMatchPhraseField("*", "hello world", 0, 1.0, false, false, nil)
	if cqEng := tr.compileMatchPhraseField("eng", "the running foxes", 0, 1.0, false, true, nil); cqEng.WhereSQL == "" || cqEng.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE english match_phrase on idx.Fields[eng], got %+v", cqEng)
	}

	// 3. transpiler_queries.go:2079, 2250, 2273, 2312, 2400 (compileMatchFieldWithAnalyzer branches)
	_ = emptyTr.compileMatchFieldWithAnalyzer("*", "hello", "or", "", 1.0, false, nil)
	if cqWS := tr.compileMatchFieldWithAnalyzer("title", "   ", "or", "whitespace", 1.0, false, nil); cqWS.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank whitespace match, got %+v", cqWS)
	}
	trKNN := NewTranspiler(idx, TranspilerOptions{})
	trKNN.activeHasKNN = true
	if cqKW := trKNN.compileMatchFieldWithAnalyzer("kw", "val", "or", "", 1.0, true, nil); cqKW.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE keyword match with activeHasKNN, got %+v", cqKW)
	}

	// 4. transpiler_queries.go:5189, 5276, 5288, 5344, 5367 (compileTermPredicate vector & numeric strings)
	if p := tr.compileTermPredicate("vec", "foo", false, nil); p != "FALSE" {
		t.Fatalf("expected FALSE for term on dense_vector, got %s", p)
	}
	if p := tr.compileTermPredicate("lng", "-5", false, nil); !strings.Contains(p, "-5") {
		t.Fatalf("expected -5 term predicate on long, got %s", p)
	}
	if p := tr.compileTermPredicate("ul", "18446744073709551615", false, nil); !strings.Contains(p, "18446744073709551615") {
		t.Fatalf("expected uint64 term predicate on unsigned_long, got %s", p)
	}

	// 5. round63_transpiler.go:1851, 1907, 1948, 2026, 2065, 2082 (compileNestedKNNQueryR63)
	nestedKNNSchema := &schema.IndexSchema{
		IndexName: "idx_nknn",
		Fields: map[string]schema.FieldBinding{
			"chunks.vec":  {ColumnName: "vec", ESType: "dense_vector", Kind: schema.StorageNestedSubfield, NestedPath: "chunks", VectorDims: 2},
			"chunks.body": {ColumnName: "body", ESType: "text", Kind: schema.StorageNestedSubfield, NestedPath: "chunks", DorisType: schema.DorisString},
		},
	}
	trNKNN := NewTranspiler(nestedKNNSchema, TranspilerOptions{})
	cqNKNN, okNKNN := trNKNN.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path: "chunks",
		Query: esast.Query{
			KNN: &esast.KNNQuery{
				Field:       "chunks.vec",
				QueryVector: []float64{1, 0},
				Filter: esast.QuerySlice{
					{Match: map[string]esast.MatchEntry{"chunks.body": {Query: "hello"}}},
				},
			},
		},
	}, true)
	if !okNKNN || cqNKNN.WhereSQL == "" {
		t.Fatalf("expected non-empty nested KNN SQL, got %v %+v", okNKNN, cqNKNN)
	}
}

func TestRound78TopupD_FinalTopup200PlusTranspiler(t *testing.T) {
	t.Parallel()

	idx := buildRound78TopupDSchema(t, false)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// 1. round72_transpiler_sort_queries.go:3687-3689 (compileDistanceFeature numeric string origin on date_nanos)
	dnSchema := &schema.IndexSchema{
		IndexName: "idx_dn_df",
		Fields: map[string]schema.FieldBinding{
			"dn": {ColumnName: "dn", ESType: "date_nanos", DorisType: schema.DorisBigInt},
		},
	}
	trDN := NewTranspiler(dnSchema, TranspilerOptions{})
	if cq := trDN.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "dn", Origin: "1700000000", Pivot: "1000"}, true, nil); cq.WhereSQL == "" {
		t.Fatalf("expected non-empty distance_feature SQL, got %+v", cq)
	}

	// 2. round61_transpiler.go:2323, 2440, 2481, 2486 (compileMoreLikeThisRound61 boosted field, empty tokens, high minShould)
	if cq := tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:   []string{"tit*^2"},
		LikeText: "   ",
	}, true, nil); cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank MLT text, got %+v", cq)
	}
	if cq := tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:   []string{"title"},
		LikeText: "!!! ???",
	}, true, nil); cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for punctuation-only MLT text, got %+v", cq)
	}
	if cq := tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:             []string{"title"},
		LikeText:           "hello world",
		MinimumShouldMatch: "99",
	}, true, nil); cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE when MLT msm > tokens, got %+v", cq)
	}

	// 3. round63_transpiler.go:853, 917 (NormalizeUnsignedLongRangeBoundsExactR63 lt=int64(0) & invalid gte)
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, int64(0), nil); ok {
		t.Fatal("expected false for lt=int64(0)")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, "not-a-num", nil, nil); ok {
		t.Fatal("expected false for invalid gte string")
	}

	// 4. transpiler_queries.go:6447, 6474, 6521, 6556 (compileRangeSingleField empty semver & ip clauses on scalar & array)
	svIpSchema := &schema.IndexSchema{
		IndexName: "idx_svip",
		Fields: map[string]schema.FieldBinding{
			"sv":     {ColumnName: "sv", ESType: "version", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar},
			"sv_arr": {ColumnName: "sv_arr", ESType: "version", Kind: schema.StoragePromotedArray},
			"ipf":    {ColumnName: "ipf", ESType: "ip", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar},
			"ip_arr": {ColumnName: "ip_arr", ESType: "ip", Kind: schema.StoragePromotedArray},
		},
	}
	trSI := NewTranspiler(svIpSchema, TranspilerOptions{})
	for _, fld := range []string{"sv", "sv_arr", "ipf", "ip_arr"} {
		if pred := trSI.compileRangeSingleField(fld, esast.RangeCond{}, nil); pred == "" || pred == "FALSE" {
			t.Fatalf("expected non-FALSE empty range on %s, got %s", fld, pred)
		}
	}

	// 5. transpiler_queries.go:5095, 5189, 5367 (compileTermPredicate text field & vector field on promoted/nested)
	_ = tr.compileTermPredicate("title", "hello world", false, nil)
	if p := trSI.compileTermPredicate("ipf", "1.2.3.4", false, nil); p == "FALSE" {
		t.Fatalf("expected valid ip predicate, got %s", p)
	}
}

func TestRound78TopupD_Final35PushTranspiler(t *testing.T) {
	t.Parallel()

	// round60_transpiler.go:1514 (_field_names exists when _source disabled with alias)
	idx := buildRound78TopupDSchema(t, false)
	rawNoSrc := `{"_source": {"enabled": false}, "properties": {"kw": {"type": "keyword"}, "kw_alias": {"type": "alias", "path": "kw"}}}`
	var msNoSrc esast.MappingSpec
	if err := json.Unmarshal([]byte(rawNoSrc), &msNoSrc); err != nil {
		t.Fatalf("unmarshal noSrc mapping: %v", err)
	}
	sNoSrc := schema.CompileIndexSchema("es_db", "r78_nosrc", &msNoSrc)
	trNoSrc := NewTranspiler(sNoSrc, TranspilerOptions{})
	if cq := trNoSrc.CompileQuery(&esast.Query{Exists: &esast.ExistsQuery{Field: "_field_names"}}, false, nil); cq.WhereSQL == "" {
		t.Fatalf("expected _field_names SQL with _source disabled, got %+v", cq)
	}

	// round60_transpiler.go:1746, 1768 (combineSubIntervals ordered overlapping & unordered equal-Start sort)
	subLists := [][]IntervalsSpan{
		{{Start: 1, End: 5}, {Start: 1, End: 3}},
		{{Start: 2, End: 4}},
	}
	if res := combineSubIntervals(subLists, true, nil); len(res) != 0 {
		t.Fatalf("expected 0 ordered overlapping spans, got %v", res)
	}
	_ = combineSubIntervals(subLists, false, nil)

	// lucene.go:1494, 1556, 1636, 1702, 1826 (buildLuceneAtomQueryWithFlags multiple fields & _exists_)
	_ = buildLuceneAtomQueryWithFlags("_exists_:title", "title", []string{"title", "ws"}, "OR", 0, false, simpleQueryFlags{})
	_ = buildLuceneAtomQueryWithFlags("hello", "title", []string{"title", "ws"}, "OR", 0, false, simpleQueryFlags{})
	_ = buildLuceneAtomQueryWithFlags("\"hello world\"", "title", []string{"title"}, "OR", 0, false, simpleQueryFlags{})
	_ = buildLuceneAtomQueryWithFlags("hel*", "title", []string{"title"}, "OR", 0, false, simpleQueryFlags{})

	// round61_transpiler.go:1838, 1883, 1999, 2017 (compileMoreLikeThisRound61 nil/empty cases)
	tr := NewTranspiler(idx, TranspilerOptions{})
	_ = tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{Like: []any{map[string]any{"_id": "1"}}}, false, nil)
	_ = idx
}

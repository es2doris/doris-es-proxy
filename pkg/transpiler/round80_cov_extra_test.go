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

func boolPtrTrR80(b bool) *bool { return &b }

func TestRound80CovExtra_RangeMatchPhraseAndDistanceFeature(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_tr_extra", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ver":     {Type: "version"},
			"ip":      {Type: "ip"},
			"tags":    {Type: "version"},
			"ips":     {Type: "ip"},
			"dn":      {Type: "date_nanos"},
			"ul":      {Type: "unsigned_long"},
			"cnt":     {Type: "long"},
			"eng":     {Type: "text", Analyzer: "english"},
			"title":   {Type: "text"},
			"loc":     {Type: "geo_point"},
			"created": {Type: "date"},
			"n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ver": {Type: "version"},
					"ip":  {Type: "ip"},
					"loc": {Type: "geo_point"},
				},
			},
		},
	})
	// Force StoragePromotedArray for tags and ips to cover array branch
	if b, ok := sc.Fields["tags"]; ok {
		b.Kind = schema.StoragePromotedArray
		b.DorisType = schema.DorisString
		sc.Fields["tags"] = b
	}
	if b, ok := sc.Fields["ips"]; ok {
		b.Kind = schema.StoragePromotedArray
		b.DorisType = schema.DorisString
		sc.Fields["ips"] = b
	}

	tr := NewTranspiler(sc, TranspilerOptions{})

	// Range queries: version, ip, date_nanos, unsigned_long, long scientific string
	for _, q := range []esast.Query{
		{Range: map[string]esast.RangeCond{"ver": {GTE: "1.0.0", LTE: "2.0.0"}}},
		{Range: map[string]esast.RangeCond{"tags": {GT: "1.0.0", LT: "3.0.0"}}},
		{Range: map[string]esast.RangeCond{"ip": {GTE: "10.0.0.1", LTE: "10.0.0.10"}}},
		{Range: map[string]esast.RangeCond{"ips": {GT: "10.0.0.1", LT: "10.0.0.2"}}},
		{Range: map[string]esast.RangeCond{"dn": {GTE: "2024-01-01T00:00:00Z", LTE: "2024-01-02T00:00:00Z"}}},
		{Range: map[string]esast.RangeCond{"ul": {GTE: "10", LTE: "18446744073709551615"}}},
		{Range: map[string]esast.RangeCond{"cnt": {GTE: "1e3", LTE: "1e30"}}},
		{Range: map[string]esast.RangeCond{"cnt": {GTE: "-1e30"}}},
		{Range: map[string]esast.RangeCond{"cnt": {Format: "epoch_second", GTE: "1700000000"}}},
	} {
		cq := tr.CompileQuery(&q, true, nil)
		if cq.WhereSQL == "" {
			t.Fatalf("expected non-empty WhereSQL for range %+v", q.Range)
		}
	}

	// Error paths in range: invalid version, invalid ip, non-date timezone, invalid date_nanos
	for _, bad := range []esast.Query{
		{Range: map[string]esast.RangeCond{"ver": {GTE: "not_a_version"}}},
		{Range: map[string]esast.RangeCond{"ip": {GTE: "not_an_ip"}}},
		{Range: map[string]esast.RangeCond{"cnt": {GTE: 1, TimeZone: "+02:00"}}},
		{Range: map[string]esast.RangeCond{"dn": {GTE: "bad-date-nanos"}}},
	} {
		trErr := NewTranspiler(sc, TranspilerOptions{})
		cq := trErr.CompileQuery(&bad, false, nil)
		if cq.WhereSQL != "FALSE" || trErr.searchErr == nil {
			t.Fatalf("expected FALSE + searchErr for %+v, got %q err=%v", bad.Range, cq.WhereSQL, trErr.searchErr)
		}
	}

	// compileMatchPhraseField: wildcard expansion + english analyzer with stopword gap
	cqMP1 := tr.compileMatchPhraseField("*", "hello world", 0, 1.0, false, true, nil)
	if cqMP1.WhereSQL == "" {
		t.Fatalf("expected non-empty wildcard match_phrase")
	}
	cqMP2 := tr.compileMatchPhraseField("eng", "running the dogs", 1, 1.5, false, true, nil)
	if cqMP2.WhereSQL == "" || cqMP2.WhereSQL == "FALSE" {
		t.Fatalf("expected english stem match_phrase, got %q", cqMP2.WhereSQL)
	}
	cqMP3 := tr.compileMatchPhraseField("eng", "the and", 0, 1.0, false, true, nil)
	if cqMP3.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for all-stopwords match_phrase, got %q", cqMP3.WhereSQL)
	}

	// compileDistanceFeature: date_nanos + geo_point + invalid field
	cqDFDate := tr.compileDistanceFeature(&esast.DistanceFeatureQuery{
		Field:  "dn",
		Origin: "1700000000",
		Pivot:  "1d",
	}, true, nil)
	if cqDFDate.WhereSQL == "FALSE" {
		t.Fatalf("expected valid distance_feature on date_nanos, got %+v", cqDFDate)
	}
	cqDFGeo := tr.compileDistanceFeature(&esast.DistanceFeatureQuery{
		Field:  "loc",
		Origin: "37.77,-122.41",
		Pivot:  "10km",
	}, true, nil)
	if !strings.Contains(cqDFGeo.ScoreSQL, "ST_Distance_Sphere") {
		t.Fatalf("expected ST_Distance_Sphere in geo distance_feature, got %q", cqDFGeo.ScoreSQL)
	}
	trDFErr := NewTranspiler(sc, TranspilerOptions{})
	if cq := trDFErr.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "title", Origin: "1", Pivot: "1d"}, true, nil); cq.WhereSQL != "FALSE" || trDFErr.searchErr == nil {
		t.Fatalf("expected error for distance_feature on text field")
	}
}

func TestRound80CovExtra_LuceneCommonTermsAndHelpers(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_tr_lucene", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"body":  {Type: "text"},
			"kw":    {Type: "keyword"},
			"n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"txt": {Type: "text"},
				},
			},
		},
	})
	cfg, errCfg := analysis.ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"syn_f": map[string]any{
					"type":     "synonym_graph",
					"synonyms": []any{"fast, quick, speedy => fast", "nyc, new york"},
				},
			},
			"analyzer": map[string]any{
				"syn_an": map[string]any{
					"tokenizer": "standard",
					"filter":    []any{"lowercase", "syn_f"},
				},
			},
		},
	}, analysis.Options{})
	if errCfg != nil {
		t.Fatalf("ParseIndexAnalysisConfig failed: %v", errCfg)
	}
	tr := NewTranspiler(sc, TranspilerOptions{
		AnalysisConfig: cfg,
	})
	// Attach custom analyzer to title
	bTitle := sc.Fields["title"]
	bTitle.Analyzer = "syn_an"
	sc.Fields["title"] = bTitle

	// compileQueryStringWithMode: wildcard fields, default_field="*", split_on_whitespace=false, escape=true, nested ctx
	for _, qsq := range []*esast.QueryStringQuery{
		{Query: "hello world", Fields: []string{"*", "title^2"}},
		{Query: "hello", DefaultField: "*"},
		{Query: "hello world", DefaultField: "ti*", SplitOnWhitespace: boolPtrTrR80(false), Escape: boolPtrTrR80(true)},
		{Query: "", ZeroTermsQuery: "none"},
		{Query: "hello", Fields: []string{"*"}},
	} {
		cq := tr.compileQueryStringWithMode(qsq, true, nil, false)
		if cq.WhereSQL == "" {
			t.Fatalf("expected non-empty SQL for %+v", qsq)
		}
	}
	// Nested context wildcard expansion in query_string
	nctx := &nestedCtx{nestedPath: "n"}
	cqNest := tr.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello"}, true, nctx, false)
	if cqNest.WhereSQL == "" {
		t.Fatalf("expected non-empty nested query_string")
	}

	// compileMatchBoolPrefixRound62Opts with synonym graph, fuzziness, minimum_should_match
	autoSyn := true
	cqMBP := tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{
		Query:              "nyc fast",
		Operator:           "and",
		MinimumShouldMatch: 1,
	}, &autoSyn, true, nil)
	if cqMBP.WhereSQL == "" {
		t.Fatalf("expected non-empty match_bool_prefix SQL")
	}
	cqMBPFuzz := tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{
		Query:     "quick test",
		Fuzziness: "1",
	}, &autoSyn, true, nil)
	if cqMBPFuzz.WhereSQL == "" {
		t.Fatalf("expected non-empty fuzzy match_bool_prefix SQL")
	}

	// compileCommonTermsQueryR64 with low/high frequency cutoff
	var commonReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"common": {
				"body": {
					"query": "the quick brown fox",
					"cutoff_frequency": 0.001,
					"low_freq_operator": "or",
					"high_freq_operator": "and",
					"minimum_should_match": {"low_freq": 1, "high_freq": 1}
				}
			}
		}
	}`), &commonReq)
	if plan, err := tr.BuildSearchPlan(&commonReq); err != nil || plan.HitsSQL == "" {
		t.Fatalf("BuildSearchPlan common_terms failed: err=%v", err)
	}

	// luceneRegexpParser: intersection (&), complement (~), quantifiers ({1,3}, {2,}, ?), errors
	for _, pat := range []string{`ab&a.`, `~ab`, `~~ab`, `a{1,3}b{2,}c?`, `()`, ``} {
		_, _ = CompileLuceneRegexpToSQLPredicates(pat, "ALL", false)
	}
	for _, badPat := range []string{`a{`, `a{}`, `a{3,1}`, `a{x}`, `a{1,x}`} {
		if _, err := CompileLuceneRegexpToSQLPredicates(badPat, "ALL", false); err == nil {
			t.Fatalf("expected error for invalid regexp %q", badPat)
		}
	}
	if re := buildNumericIntervalRE2(5, 199, 3); re == "" {
		t.Fatalf("expected non-empty numeric interval RE2")
	}

	// parseIPv6CIDRHexBounds
	if s, e, ok := parseIPv6CIDRHexBounds("2001:db8::/32"); !ok || s == "" || e == "" {
		t.Fatalf("expected valid IPv6 CIDR bounds, got %q %q %v", s, e, ok)
	}
	if s, e, ok := parseIPv6CIDRHexBounds("::ffff:192.0.2.0/120"); !ok || s == "" || e == "" {
		t.Fatalf("expected valid IPv4-mapped IPv6 CIDR bounds, got %q %q %v", s, e, ok)
	}
	if _, _, ok := parseIPv6CIDRHexBounds("not-ipv6-cidr"); ok {
		t.Fatalf("expected false for non-IPv6 CIDR")
	}

	// ComputeESMedianAbsoluteDeviationWithVersion
	if got := ComputeESMedianAbsoluteDeviationWithVersion([]float64{math.NaN()}, 100, true); got != nil {
		t.Fatalf("expected nil for all-NaN MAD")
	}
	if got := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4, 5}, 100, true); got == nil || *got <= 0 {
		t.Fatalf("expected positive MAD, got %v", got)
	}

	// EncodeGeotileKey
	if k, ok := EncodeGeotileKey(89.9, 180.0, 35); !ok || !strings.HasPrefix(k, "29/") {
		t.Fatalf("expected clamped zoom=29 geotile key, got %q %v", k, ok)
	}
	if k, ok := EncodeGeotileKey(0, 0, -1); !ok || !strings.HasPrefix(k, "7/") {
		t.Fatalf("expected default zoom=7 geotile key, got %q %v", k, ok)
	}
	if _, ok := EncodeGeotileKey(math.NaN(), 0, 5); ok {
		t.Fatalf("expected false for NaN lat")
	}

	// NormalizeUnsignedLongRangeBoundsExactR63
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63("10", "15", "20", "12"); ok {
		t.Fatalf("expected false for inverted range")
	}
	if gt, gte, lt, lte, ok := NormalizeUnsignedLongRangeBoundsExactR63("-5", "10.5", "99999999999999999999999", "100"); !ok || gte == nil || lte == nil {
		t.Fatalf("unexpected NormalizeUnsignedLongRangeBoundsExactR63 result: %v %v %v %v %v", gt, gte, lt, lte, ok)
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551615.5", nil, nil); ok {
		t.Fatalf("expected false for fractional > MaxUint64")
	}

	// compileFunctionScore with score_mode min/max/first/avg + filters
	for _, sm := range []string{"min", "max", "first", "avg"} {
		var fsReq esast.SearchRequest
		_ = json.Unmarshal([]byte(`{
			"query": {
				"function_score": {
					"query": {"match_all": {}},
					"score_mode": "`+sm+`",
					"max_boost": 10.0,
					"functions": [
						{"filter": {"term": {"kw": "a"}}, "weight": 2.0},
						{"filter": {"term": {"kw": "b"}}, "weight": 3.0}
					]
				}
			}
		}`), &fsReq)
		if plan, err := tr.BuildSearchPlan(&fsReq); err != nil || plan.HitsSQL == "" {
			t.Fatalf("function_score %s failed: %v", sm, err)
		}
	}
}

func TestRound80CovExtra_TranspilerQueriesAndAggsWave2(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_tr_w2", &esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
		Properties: map[string]esast.FieldProperty{
			"sayt":  {Type: "search_as_you_type"},
			"hist":  {Type: "histogram"},
			"title": {Type: "text"},
			"num":   {Type: "double"},
			"ul":    {Type: "unsigned_long"},
			"n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"d": {Type: "double"},
				},
			},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	// 1. compileTermsPredicateWithCI on _ignored, runtime keyword, SAYT._index_prefix
	for _, tc := range []struct {
		field string
		vals  []any
		ci    bool
	}{
		{"_ignored", []any{nil, "Title"}, false},
		{"_ignored", []any{"Title"}, true},
		{"_ignored", []any{nil}, false},
		{"rt_kw", []any{nil, "A"}, false},
		{"rt_kw", []any{"A"}, true},
		{"rt_kw", []any{nil}, false},
		{"sayt._index_prefix", []any{"hel", "wor"}, false},
		{"sayt._index_prefix", nil, false},
	} {
		if sql := tr.compileTermsPredicateWithCI(tc.field, tc.vals, tc.ci, nil); sql == "" {
			t.Fatalf("expected non-empty SQL for %s", tc.field)
		}
	}

	// 2. compileTermPredicate in nested lambda context on DorisDouble
	nctxLambda := &nestedCtx{nestedPath: "n", elemVar: "_el"}
	if sql := tr.compileTermPredicate("n.d", 1.5, false, nctxLambda); !strings.Contains(sql, "1.5") {
		t.Fatalf("expected numeric term predicate in nested lambda, got %q", sql)
	}

	// 3. compileGeoBoundingBox on unsearchable field & compileDisMax empty
	if cq := tr.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{Field: "title"}, false, nil); cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for geo_bounding_box on text field, got %q", cq.WhereSQL)
	}
	if cq := tr.compileDisMax(&esast.DisMaxQuery{}, false, nil); cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty dis_max, got %q", cq.WhereSQL)
	}

	// 4. Scalar & fuzzy helpers
	if !isScalarQueryCompatible(schema.FieldBinding{ESType: "long"}, "123") {
		t.Fatalf("expected true for long compatible string")
	}
	if !isScalarQueryCompatible(schema.FieldBinding{ESType: "unsigned_long"}, "18446744073709551615") {
		t.Fatalf("expected true for unsigned_long compatible string")
	}
	if !isZeroFuzziness(int64(0)) {
		t.Fatalf("expected isZeroFuzziness(int64(0)) == true")
	}
	if resolveFuzzyMaxEdits(json.Number("0"), 5) != 0 {
		t.Fatalf("expected 0 edits for json.Number(0)")
	}
	var trNilSchema Transpiler
	if res := trNilSchema.expandFieldPatternForContext("foo*", nil); len(res) != 1 {
		t.Fatalf("expected 1 fallback for nil schema pattern expansion, got %v", res)
	}
	if cq := tr.compileFuzzyFieldWithOpts("", "   ", "or", "1", false, 0, nil, 1.0, false, nil); cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty fuzzy tokens")
	}

	// 5. Sort & date helpers: parseCIDRBounds, parseDateNanosQueryScalar, compileTopHitsOrderByWithNested, normalizeScriptSourceAndParams
	if _, _, ok := parseCIDRBounds("2001:db8::/32"); ok {
		t.Fatalf("expected false for IPv6 in IPv4 parseCIDRBounds")
	}
	if _, ok := parseDateNanosQueryScalar("1700000000000", "epoch_millis", 0, time.Now().UTC(), false); !ok {
		t.Fatalf("expected ok for epoch_millis date_nanos")
	}
	trSortErr := NewTranspiler(sc, TranspilerOptions{})
	if ob := trSortErr.compileTopHitsOrderByWithNested([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "hist"}}}, nil); ob == "" || trSortErr.searchErr == nil {
		t.Fatalf("expected searchErr for sorting on histogram")
	}
	if ob := tr.compileTopHitsOrderByWithNested(nil, nil); ob != "`_id` ASC" {
		t.Fatalf("expected `_id` ASC for empty sort, got %q", ob)
	}
	if src, _, _ := normalizeScriptSourceAndParams("doc['num'].value;;"); src != "doc['num'].value" {
		t.Fatalf("expected trimmed trailing semicolons, got %q", src)
	}

	// 6. Lucene helpers: empty schema query_string *, parseSimpleQueryFlags ALL, unmatched parens, + operator, applyLuceneQueryBoost
	scEmpty := schema.CompileIndexSchema("es_compat", "r80_empty", &esast.MappingSpec{})
	trEmpty := NewTranspiler(scEmpty, TranspilerOptions{})
	if cq := trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}}, true, nil, false); cq.WhereSQL == "" {
		t.Fatalf("expected non-empty SQL for wildcard * on empty schema")
	}
	if f := parseSimpleQueryFlags("ALL", true); !f.and || !f.or || !f.whitespace {
		t.Fatalf("expected ALL simple query flags")
	}
	if hasMatchingOuterParens("(a)(b)") {
		t.Fatalf("expected false for (a)(b)")
	}
	if s := sanitizeSimpleQueryInput("a)b", allSimpleQueryFlags()); s != "a b" {
		t.Fatalf("expected unmatched ) dropped, got %q", s)
	}
	if q := parseLuceneTokenSliceWithFlags([]string{"+", "foo"}, "title", nil, "OR", "OR", 0, false, allSimpleQueryFlags()); q.Match == nil && q.Bool == nil {
		t.Fatalf("expected parsed query for + foo")
	}
	if q := parseLuceneTokenSliceWithFlags(nil, "title", nil, "OR", "OR", 0, false, allSimpleQueryFlags()); q.MatchAll == nil {
		t.Fatalf("expected match_all for empty token slice")
	}
	bBoost := 2.0
	qBoost := esast.Query{Bool: &esast.BoolQuery{Boost: &bBoost}}
	applyLuceneQueryBoost(&qBoost, 3.0)
	if *qBoost.Bool.Boost != 6.0 {
		t.Fatalf("expected multiplied bool boost 6.0, got %v", *qBoost.Bool.Boost)
	}

	// 7. validateMLAggsDepthR71 runtime field lookup for categorize_text & frequent_item_sets
	trML := NewTranspiler(sc, TranspilerOptions{})
	trML.validateMLAggsDepthR71("cat_agg", esast.AggSpec{
		CategorizeText: &esast.CategorizeTextAggSpec{Field: "rt_kw"},
	}, nil)
	if trML.searchErr != nil {
		t.Fatalf("unexpected categorize_text error on runtime keyword: %v", trML.searchErr)
	}
	trML.validateMLAggsDepthR71("fis_agg", esast.AggSpec{
		FrequentItemSets: &esast.FrequentItemSetsAggSpec{Fields: []esast.FrequentItemSetsFieldSpec{{Field: "rt_kw"}}},
	}, nil)
	if trML.searchErr != nil {
		t.Fatalf("unexpected frequent_item_sets error on runtime keyword: %v", trML.searchErr)
	}
}

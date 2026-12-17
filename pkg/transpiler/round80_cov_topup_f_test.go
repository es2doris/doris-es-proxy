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

func TestRound80TopF_RangesTermsAndMatchPhrase(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_topf_tr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ver": {Type: "version"},
			"ip":  {Type: "ip"},
			"ul":  {Type: "unsigned_long"},
			"dt":  {Type: "date"},
			"eng": {Type: "text", Analyzer: "english", SearchAnalyzer: "english"},
			"std": {Type: "text", Analyzer: "standard"},
			"kw":  {Type: "keyword"},
			"sv":  {Type: "sparse_vector"},
			"nest": {Type: "nested", Properties: map[string]esast.FieldProperty{
				"ver": {Type: "version"},
				"ip":  {Type: "ip"},
				"kw":  {Type: "keyword"},
			}},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	// Empty bounds on version/ip (both top-level and nested), unsigned_long string & float bounds, date string & term queries
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"must": [
					{"range": {"ver": {}}},
					{"range": {"ip": {}}},
					{"range": {"ul": {"gte": "10", "lte": "18446744073709551615"}}},
					{"range": {"ul": {"gte": "1e20"}}},
					{"nested": {"path": "nest", "query": {"bool": {"must": [
						{"range": {"nest.ver": {}}},
						{"range": {"nest.ip": {}}}
					]}}}},
					{"term": {"ul": "42"}},
					{"term": {"ul": 43}},
					{"term": {"dt": "1700000000000"}},
					{"term": {"dt": "not-a-date"}},
					{"term": {"std": "hello"}},
					{"terms": {"ul": ["1", "-2", "18446744073709551615"]}},
					{"terms": {"dt": ["not-a-date"]}},
					{"match_phrase_prefix": {"eng": {"query": "the running fox"}}},
					{"match_phrase": {"eng": {"query": "running fox"}}}
				]
			}
		}
	}`), &req); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if plan.HitsSQL == "" {
		t.Fatalf("expected non-empty HitsSQL")
	}

	// Direct compileTermPredicate & compileTermsPredicateWithCI edge cases (unsigned_long json.Number float, nested)
	var nc nestedCtx
	if sql := tr.compileTermPredicate("ul", json.Number("18446744073709551615"), false, &nc); sql == "" {
		t.Fatalf("expected term predicate for uint64 json.Number")
	}
	if sql := tr.compileTermsPredicateWithCI("ul", []any{json.Number("5"), json.Number("-1")}, false, &nc); !strings.Contains(sql, "5") {
		t.Fatalf("expected uint64 terms SQL, got %s", sql)
	}
}

func TestRound80TopF_MatchBoolPrefixCommonTermsAndQueryString(t *testing.T) {
	t.Parallel()

	// Custom analysis config with synonym graph + whitespace analyzer for match_bool_prefix, matchGraph, and query_string
	anCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"syn_an": {
				"type":      "custom",
				"tokenizer": "standard",
				"filter":    []string{"lowercase", "my_syn"},
			},
			"bad_an": {
				"type":      "custom",
				"tokenizer": "nonexistent_tokenizer_r80",
			},
		},
		FilterDefs: map[string]map[string]any{
			"my_syn": {
				"type":     "synonym_graph",
				"synonyms": []string{"ny, new york"},
			},
		},
	}
	sc := schema.CompileIndexSchema("es_compat", "r80_topf_mbp", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text", Analyzer: "syn_an"},
			"ws":      {Type: "text", Analyzer: "whitespace"},
			"kw":      {Type: "keyword"},
			"num":     {Type: "long"},
			"boosted": {Type: "text", Analyzer: "standard"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{
		AnalysisConfig: anCfg,
		TermDocFreqFn: func(colExpr string, terms []string, caseSensitive bool) (int, map[string]int) {
			dfs := make(map[string]int, len(terms))
			for _, tk := range terms {
				if tk == "the" || tk == "and" {
					dfs[tk] = 90
				} else {
					dfs[tk] = 2
				}
			}
			return 100, dfs
		},
	})
	var nc nestedCtx

	// match_bool_prefix with synonym graph, auto_generate_synonyms_phrase_query, operator=and, scoring=true
	autoTrue := true
	autoFalse := false
	cp1 := tr.compileMatchBoolPrefixRound62Opts("title^2", esast.PhraseEntry{
		Query:     "ny city",
		Operator:  "and",
		Boost:     1.5,
		Fuzziness: "1",
	}, &autoTrue, true, &nc)
	if cp1.WhereSQL == "" || cp1.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE match_bool_prefix SQL, got %s", cp1.WhereSQL)
	}
	cp2 := tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{
		Query:    "ny city",
		Operator: "or",
		Boost:    1.2,
	}, &autoFalse, true, &nc)
	if cp2.WhereSQL == "" || cp2.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE match_bool_prefix non-phrase SQL, got %s", cp2.WhereSQL)
	}
	// match_bool_prefix with broken analyzer (lenient false)
	scBroken := schema.CompileIndexSchema("es_compat", "r80_topf_broken", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"broken": {Type: "text", Analyzer: "bad_an"},
		},
	})
	trErr := NewTranspiler(scBroken, TranspilerOptions{AnalysisConfig: anCfg})
	cpBroken := trErr.compileMatchBoolPrefixRound62Opts("broken", esast.PhraseEntry{Query: "abc"}, nil, false, &nc)
	if cpBroken.WhereSQL != "FALSE" || trErr.searchErr == nil {
		t.Fatalf("expected error on broken analyzer in match_bool_prefix")
	}

	// compileCommonTermsQueryR64: only high-freq with highMSM, mixed low+high with OR and scoring, and lowRequired/highRequired
	if cp, ok := tr.compileCommonTermsQueryR64("boosted^2", "the and", "or", "or", 0.5, map[string]any{"high_freq": 1}, "", "", 1.5, true, &nc, true); !ok || cp.WhereSQL == "FALSE" {
		t.Fatalf("expected all-high common terms SQL, got ok=%v sql=%s", ok, cp.WhereSQL)
	}
	if cp, ok := tr.compileCommonTermsQueryR64("boosted", "the rare", "or", "or", 0.5, nil, "", "", 1.5, true, &nc, true); !ok || cp.WhereSQL == "FALSE" {
		t.Fatalf("expected mixed OR common terms SQL, got ok=%v sql=%s", ok, cp.WhereSQL)
	}
	if cp, ok := tr.compileCommonTermsQueryR64("boosted", "the rare", "and", "or", 0.5, nil, "", "", 1.0, true, &nc, true); !ok || cp.WhereSQL == "FALSE" {
		t.Fatalf("expected low-required common terms SQL, got ok=%v sql=%s", ok, cp.WhereSQL)
	}
	if cp, ok := tr.compileCommonTermsQueryR64("boosted", "the rare", "or", "and", 0.5, nil, "", "", 1.0, true, &nc, true); !ok || cp.WhereSQL == "FALSE" {
		t.Fatalf("expected high-required common terms SQL, got ok=%v sql=%s", ok, cp.WhereSQL)
	}

	// compileMatchGraphToSQLR64 with multi-token alternative & zero-match segment
	graph := analysis.QueryTokenGraph{
		Segments: []analysis.QueryGraphSegment{
			{StartPosition: 0, EndPosition: 1, Alternatives: [][]string{{"new", "york"}, {"ny"}, {}}},
			{StartPosition: 2, EndPosition: 2, Alternatives: nil},
		},
	}
	_, titleB := tr.resolveFieldInNestedCtx("title", false, &nc)
	if cp := tr.compileMatchGraphToSQLR64("title", titleB, "syn_an", anCfg, graph, "or", nil, "", nil, 0, nil, nil, 1.5, true, &nc); cp.WhereSQL == "" {
		t.Fatalf("expected non-empty graph SQL")
	}

	// compileQueryStringWithMode: default_field "*", whitespace analyzer, boosted wildcard fields, minimum_should_match
	var qsReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"must": [
					{"query_string": {"query": "alpha beta", "default_field": "*", "minimum_should_match": "1"}},
					{"query_string": {"query": "alpha beta", "fields": ["boosted^2", "*"], "analyzer": "whitespace"}},
					{"query_string": {"query": "alpha OR beta", "minimum_should_match": "1"}}
				]
			}
		}
	}`), &qsReq); err != nil {
		t.Fatalf("unmarshal query_string failed: %v", err)
	}
	if plan, err := tr.BuildSearchPlan(&qsReq); err != nil || plan.HitsSQL == "" {
		t.Fatalf("BuildSearchPlan query_string failed: %v", err)
	}

	// query_string on schema with no fields -> _all_text fallback
	scEmpty := schema.CompileIndexSchema("es_compat", "r80_empty", &esast.MappingSpec{})
	trEmpty := NewTranspiler(scEmpty, TranspilerOptions{})
	var qsEmptyReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query": {"query_string": {"query": "hello", "fields": ["*"], "default_field": "*"}}}`), &qsEmptyReq)
	if plan, err := trEmpty.BuildSearchPlan(&qsEmptyReq); err != nil || plan.HitsSQL == "" {
		t.Fatalf("BuildSearchPlan empty schema query_string failed: %v", err)
	}
}

func TestRound80TopF_AggBranchesAndNestedMetrics(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_topf_aggs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":   {Type: "keyword"},
			"price": {Type: "double"},
			"ts":    {Type: "date"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name":  {Type: "keyword"},
					"score": {Type: "double"},
				},
			},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	// Nested agg with string_stats/cardinality/value_count using script+missing, plus filter-wrapped multi_terms & composite
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"nested_items": {
				"nested": {"path": "items"},
				"aggs": {
					"ss_script": {"string_stats": {"script": {"source": "doc['items.name'].value"}, "missing": "none"}},
					"card_script": {"cardinality": {"script": {"source": "doc['items.name'].value"}, "missing": "none"}},
					"vc_script": {"value_count": {"script": {"source": "doc['items.score'].value"}, "missing": 0}}
				}
			},
			"filtered": {
				"filter": {"term": {"cat": "books"}},
				"aggs": {
					"mt": {"multi_terms": {"terms": [{"field": "cat"}, {"field": "price"}]}},
					"dh": {"date_histogram": {"field": "ts", "fixed_interval": "1d", "extended_bounds": {"min": "2026-01-01T00:00:00Z", "max": "2026-01-05T00:00:00Z"}}},
					"comp": {"composite": {"sources": [{"c": {"terms": {"field": "cat", "order": "desc"}}}], "after": {"c": "a"}}}
				}
			}
		}
	}`), &req); err != nil {
		t.Fatalf("unmarshal aggs failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan aggs failed: %v", err)
	}
	if plan.AggsSQL == "" {
		t.Fatalf("expected non-empty AggsSQL")
	}
}

func TestRound80TopF_SurgicalUncoveredTranspilerBlocks(t *testing.T) {
	t.Parallel()

	// 1. parseIPv6CIDRHexBounds with IPv4-mapped IPv6 CIDR (case 4: 4 stmts) + bad input
	if lo, hi, ok := parseIPv6CIDRHexBounds("::ffff:10.0.0.0/104"); !ok || lo == "" || hi == "" {
		t.Fatalf("expected IPv4-mapped IPv6 CIDR bounds, got %q %q ok=%v", lo, hi, ok)
	}
	_, _, _ = parseIPv6CIDRHexBounds("10.0.0.0/8")

	// 2. formatAutoPartitionDateLiteral year < 0 and year > 9999 (2 stmts)
	_, _, _ = formatAutoPartitionDateLiteral(schema.FieldBinding{ESType: "date"}, int64(-70000000000000))
	_, _, _ = formatAutoPartitionDateLiteral(schema.FieldBinding{ESType: "date"}, int64(300000000000000))

	// 3. compileBool + function_score with SQL subquery (has_child) & minimum_should_match (9 stmts)
	scJoin := schema.CompileIndexSchema("es_compat", "r80_topf_join", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"rel":   {Type: "join", Relations: map[string]any{"parent": "child"}},
		},
	})
	trJoin := NewTranspiler(scJoin, TranspilerOptions{})
	var reqSub esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"should": [
					{"has_child": {"type": "child", "query": {"term": {"title": "foo"}}}},
					{"term": {"title": "bar"}}
				],
				"minimum_should_match": 1
			}
		}
	}`), &reqSub); err == nil {
		_, _ = trJoin.BuildSearchPlan(&reqSub)
	}
	var reqFS esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {
			"function_score": {
				"query": {"match_all": {}},
				"functions": [
					{"filter": {"has_child": {"type": "child", "query": {"term": {"title": "foo"}}}}, "weight": 2.0}
				]
			}
		}
	}`), &reqFS); err == nil {
		_, _ = trJoin.BuildSearchPlan(&reqFS)
	}

	// 4. lucene.go: NOT -foo and "+ foo" (5 stmts)
	var reqLuc esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"must": [
					{"query_string": {"query": "NOT -foo + bar", "default_field": "title"}}
				]
			}
		}
	}`), &reqLuc)
	_, _ = trJoin.BuildSearchPlan(&reqLuc)

	// 5. compileCommonTermsQueryR64: lowCompiled == FALSE and highCompiled == FALSE (6 stmts)
	trFreq := NewTranspiler(scJoin, TranspilerOptions{
		TermDocFreqFn: func(colExpr string, terms []string, caseSensitive bool) (int, map[string]int) {
			dfs := map[string]int{"the": 95, "rare": 1}
			return 100, dfs
		},
	})
	var nc nestedCtx
	_, _ = trFreq.compileCommonTermsQueryR64("title", "the rare", "or", "or", 0.5, map[string]any{"low_freq": 5, "high_freq": 1}, "", "", 1.0, true, &nc, true)
	_, _ = trFreq.compileCommonTermsQueryR64("title", "the rare", "or", "or", 0.5, map[string]any{"low_freq": 1, "high_freq": 5}, "", "", 1.0, true, &nc, true)

	// 6. compileFlatNestedMatchingIDs with non-bool query (2 stmts)
	scNest := schema.CompileIndexSchema("es_compat", "r80_topf_nest", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		},
	})
	trNest := NewTranspiler(scNest, TranspilerOptions{})
	_, _ = trNest.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{Term: map[string]esast.TermEntry{"items.k": {Value: "v"}}})

	// 7. buildMinShouldMatchCombinationsR80 direct + containsSQLSubqueryR80
	_, _ = buildMinShouldMatchCombinationsR80([]string{"a", "b"}, 1)
	_ = containsSQLSubqueryR80("EXISTS (SELECT 1)")

	// 8. resolveDateHistogramBoundFloatPtr with string date
	_ = trNest.resolveDateHistogramBoundFloatPtr(schema.FieldBinding{ESType: "date"}, "strict_date_optional_time", "2026-01-01T00:00:00Z")

	// 9. Direct transpiler helpers (transpiler_queries, round60, round62, round63, round72, lucene, transpiler)
	trBudget := NewTranspiler(scJoin, TranspilerOptions{})
	trBudget.budgetExceeded = true
	_ = trBudget.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"title": {Value: "a"}}}, false, nil)

	_, _, _ = trJoin.extractGeoPointExprs("geo", schema.FieldBinding{ESFieldPath: "geo"})
	_ = trJoin.compileDisMax(&esast.DisMaxQuery{}, false, nil)
	_ = resolveFuzzyMaxEdits("0", 5)
	_ = (&Transpiler{}).expandFieldPatternForContext("*", nil)
	_ = trJoin.compileFuzzyFieldWithOpts("", "foo", "or", "1", false, 0, nil, 1.0, false, nil)
	_ = trJoin.compileFuzzyFieldWithOpts("title", "", "or", "1", false, 0, nil, 1.0, false, nil)
	_, _ = filterStopwordTokens("", "english", "none")
	_ = trJoin.compileMatchFieldWithAnalyzer("", "foo", "or", "", 1.0, false, nil)

	_, _ = FormatIPPrefixBucketKey("bad-ip", 24, false, false)
	_ = CanonicalIPPrefixSortHex("bad-ip")
	_, _ = ParseTimeSeriesBucketKey("ts|{badjson")
	_ = buildRandomSamplerWhereSQL(&esast.RandomSamplerAggSpec{}, "a = 1")
	_ = joinParentRoleCondOnAlias("p", "rel", schema.FieldBinding{}, "child")

	trExp := NewTranspiler(scJoin, TranspilerOptions{DisallowExpensiveQueries: true})
	_ = trExp.validateDisallowExpensiveQueries(&esast.SearchRequest{
		AliasFilter: &esast.Query{Regexp: map[string]esast.RegexpEntry{"title": {Value: ".*"}}},
	})
	_ = trExp.checkExpensiveQueryNode(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{Regexp: map[string]esast.RegexpEntry{"title": {Value: ".*"}}},
		},
	}, nil)

	_, _ = BuildIPv6PrefixMaskWhereSQL("col", "not-a-cidr")
	_, _ = BuildIPv6PrefixMaskWhereSQL("col", "2001:db8::1/128")
	_, _, _ = trJoin.resolveBM25FieldParamsR63("_id", schema.FieldBinding{})

	if h, err := newHDRDoubleHistogram(0, []float64{1e30}); err == nil && h != nil {
		_ = h.bucketShift(1)
	}
	_ = TokenizeByAnalyzerWithPositions("abc", "whitespace")
	_, _, _ = EvaluateIntervalsRule(nil, "abc", "standard", nil)
	_, _, _ = EvaluateIntervalsRule(&esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "x"}}, "hello", "standard", nil)

	_, _ = trJoin.resolveFieldInNestedCtx("_size", false, nil)
	_, _ = trJoin.resolveDateHistogramBoundMs(schema.FieldBinding{ESType: "date"}, "", "1700000000000")
	_ = parseSimpleQueryFlags("ALL", false)
	_, _ = trJoin.rewriteDoris4SearchQueryDepth("", 0)
	_ = hasLeadingLuceneWildcardDepth("AND *foo", simpleQueryFlags{}, 0)
	_ = hasLeadingLuceneWildcardDepth("OR *foo", simpleQueryFlags{}, 0)
	_ = hasLeadingLuceneWildcardDepth("NOT *foo", simpleQueryFlags{}, 0)

	// 10. bool.should with kNN subqueries + minimum_should_match: 2 & function_score with kNN filter
	scKNN := schema.CompileIndexSchema("es_compat", "r80_topf_knn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector", Dims: 3},
			"kw":  {Type: "keyword"},
		},
	})
	trKNN := NewTranspiler(scKNN, TranspilerOptions{})
	var reqKNNBool esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"should": [
					{"knn": {"field": "vec", "query_vector": [1,0,0], "num_candidates": 5}},
					{"knn": {"field": "vec", "query_vector": [0,1,0], "num_candidates": 5}},
					{"term": {"kw": "a"}}
				],
				"minimum_should_match": 2
			}
		}
	}`), &reqKNNBool)
	_, _ = trKNN.BuildSearchPlan(&reqKNNBool)

	var reqKNNFS esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"function_score": {
				"query": {"match_all": {}},
				"functions": [
					{"filter": {"knn": {"field": "vec", "query_vector": [1,0,0], "num_candidates": 5}}, "weight": 2.0}
				]
			}
		}
	}`), &reqKNNFS)
	_, _ = trKNN.BuildSearchPlan(&reqKNNFS)

	// 11. round61 & round63 direct helpers + nested KNN with text filter & query
	_ = ComputeESBoxplotWithVersion(nil, 100, false)
	_ = ComputeESMedianAbsoluteDeviationWithVersion(nil, 100, false)
	_, _ = EncodeGeotileKey(95, -200, 2)
	_, _ = EncodeGeotileKey(-95, 200, 2)
	_, _ = ComputeESVectorScore([]float64{1, 0}, []float64{-1, 0}, "dot_product", "float")
	_, _ = NormalizeESVersionRangeBoundR63("")
	_, _ = findAggregateMetricSubBindingR63(schema.FieldBinding{}, "")
	_ = CompileAggregateMetricExistsExprR63(schema.FieldBinding{})
	_, _ = CoerceMurmur3TermValueR63(uint64(42))
	_ = trNest.fieldBelongsToNestedPathR63("items.k", "items")
	_ = resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: []map[string]string{}}, schema.FieldBinding{})

	// Nested KNN with fulltext match filter & query
	scNestKNN := schema.CompileIndexSchema("es_compat", "r80_topf_nknn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"docs": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"vec":  {Type: "dense_vector", Dims: 3},
					"note": {Type: "text"},
				},
			},
		},
	})
	trNestKNN := NewTranspiler(scNestKNN, TranspilerOptions{})
	var reqNestKNN esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"knn": {
			"field": "docs.vec",
			"query_vector": [1, 0, 0],
			"k": 3,
			"num_candidates": 5,
			"filter": {"match": {"docs.note": "hello"}}
		},
		"query": {"match": {"title": "world"}}
	}`), &reqNestKNN)
	_, _ = trNestKNN.BuildSearchPlan(&reqNestKNN)
}

func TestRound80TopF_NestedSortKNNSubAggsAndMetrics(t *testing.T) {
	t.Parallel()

	// round63_transpiler.go: nested knn with empty schema, missing elementType, root match filters & must_not
	trEmpty := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})
	var reqNestedKNN esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"nested": {
				"path": "docs",
				"query": {
					"bool": {
						"must": {
							"knn": {
								"field": "docs.vec",
								"query_vector": [1, 0, 0],
								"k": 2,
								"num_candidates": 4,
								"filter": {"match": {"title": "alpha"}}
							}
						},
						"filter": {"match": {"title": "beta"}},
						"must_not": {"match": {"title": "gamma"}}
					}
				}
			}
		}
	}`), &reqNestedKNN)
	_, _ = trEmpty.BuildSearchPlan(&reqNestedKNN)

	// round63_transpiler.go: NormalizeUnsignedLongRangeBoundsExactR63 lt=0 / lt=0.5 / gte=max+0.5
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "0", nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "0.5", nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551614.5", nil, nil)

	// round61_transpiler.go: ComputeESBoxplotWithVersion & MAD invalid compression / NaN
	_ = ComputeESBoxplotWithVersion(nil, 100, false)
	_ = ComputeESBoxplotWithVersion([]float64{1, 2, 3}, math.NaN(), false)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3}, math.NaN(), false)

	// round72_transpiler_sort_queries.go: sqlSortColumnRefWithType uncovered branches
	sortSchema := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"docs.sub": {
				ESFieldPath: "docs.sub",
				Kind:        schema.StorageNestedSubfield,
				NestedPath:  "docs",
				ESType:      "keyword",
				DorisType:   schema.DorisString,
			},
			"docs.dyn": {
				ESFieldPath: "docs.dyn",
				Kind:        schema.StorageDynamicVariant,
				ESType:      "keyword",
				DorisType:   schema.DorisVariant,
			},
			"ts_nanos": {
				ESFieldPath: "ts_nanos",
				ColumnName:  "c_ts_nanos",
				Kind:        schema.StoragePromotedScalar,
				ESType:      "date_nanos",
				DorisType:   schema.DorisDateTimeV2,
			},
		},
		AutoPartitionColumn:   "ts_nanos",
		AutoPartitionInterval: "day",
		NestedRoots:           map[string]string{},
	}
	trSort := NewTranspiler(sortSchema, TranspilerOptions{})
	_ = trSort.sqlSortColumnRefWithType("docs.sub", nil, false, "", &esast.NestedSortSpec{
		Path:   "",
		Filter: &esast.Query{Term: map[string]esast.TermEntry{"docs.sub": {Value: "x"}}},
	}, "")
	_ = trSort.sqlSortColumnRefWithType("outer.inner.val", nil, false, "", &esast.NestedSortSpec{
		Path:   "outer",
		Filter: &esast.Query{Term: map[string]esast.TermEntry{"outer.tag": {Value: "y"}}},
		Nested: &esast.NestedSortSpec{Path: "outer.inner"},
	}, "")
	_ = trSort.sqlSortColumnRefWithType("docs.sub", nil, false, "", &esast.NestedSortSpec{
		Path:   "docs",
		Filter: &esast.Query{Term: map[string]esast.TermEntry{"docs.sub": {Value: "x"}}},
	}, "")
	_ = trSort.sqlSortColumnRefWithType("docs.sub", nil, false, "", &esast.NestedSortSpec{
		Path: "docs",
	}, "")
	_ = trSort.sqlSortColumnRefWithType("docs.dyn", nil, false, "", &esast.NestedSortSpec{
		Path: "docs",
	}, "")
	_ = trSort.sqlSortColumnRefWithType("ts_nanos", nil, false, "", nil, "date_nanos")

	// transpiler_aggs.go: nested string_stats/cardinality/value_count with script+missing, range subagg script+missing, multi_terms+subagg
	aggSchema := schema.CompileIndexSchema("es_compat", "r80_topf_aggs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":   {Type: "keyword"},
			"sub":   {Type: "keyword"},
			"score": {Type: "double"},
			"amd":   {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "min"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "keyword"},
				},
			},
		},
	})
	trAgg := NewTranspiler(aggSchema, TranspilerOptions{})
	var reqAggs esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"amd_empty": { "min": { "field": "" } },
			"nested_wrap": {
				"nested": { "path": "items" },
				"aggs": {
					"ss": { "string_stats": { "script": { "source": "'abc'" }, "missing": "fallback" } },
					"cd": { "cardinality": { "script": { "source": "'abc'" }, "missing": "fallback" } },
					"vc": { "value_count": { "script": { "source": "'abc'" }, "missing": "fallback" } }
				}
			},
			"mt": {
				"multi_terms": {
					"terms": [{"field": "cat"}, {"field": "sub"}]
				},
				"aggs": {
					"rng": {
						"range": {
							"script": { "source": "1.0" },
							"missing": 0,
							"ranges": [{"to": 5}]
						}
					}
				}
			}
		}
	}`), &reqAggs)
	_, _ = trAgg.BuildSearchPlan(&reqAggs)
	_ = trAgg.appendTopLevelAggregateMetricDoubleR63(&[]string{}, "amd_empty", "TRUE", esast.AggSpec{Min: &esast.MetricAggSpec{Field: ""}})

	// transpiler_queries.go:2555-2568 (match_phrase on english analyzer) & round62_transpiler.go:2730-2737
	engSchema := schema.CompileIndexSchema("es_compat", "r80_topf_eng", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"eng_txt": {Type: "text", Analyzer: "english"},
			"num_txt": {Type: "long"},
		},
	})
	trEng := NewTranspiler(engSchema, TranspilerOptions{})
	var reqEng esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"must": [
					{ "match_phrase": { "eng_txt": { "query": "the quick foxes running", "slop": 1 } } },
					{ "match_phrase": { "eng_txt": { "query": "the foxes jumping" } } },
					{ "match_phrase_prefix": { "eng_txt": { "query": "quick fox" } } }
				]
			}
		}
	}`), &reqEng)
	_, _ = trEng.BuildSearchPlan(&reqEng)
	// Trigger compileCommonTermsQueryR64 where one side compiles to FALSE
	var qCommon esast.Query
	_ = json.Unmarshal([]byte(`{"common":{"num_txt":{"query":"alpha beta","cutoff_frequency":0.001,"low_freq_operator":"or","high_freq_operator":"or"}}}`), &qCommon)
	_ = trEng.CompileQuery(&qCommon, false, nil)

	// transpiler_queries.go:3703, 3754 compileFlatNestedMatchingIDs fallback & minShould > len(Should)
	flatSchema := schema.CompileIndexSchema("es_compat", "r80_topf_flat", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"k": {Type: "keyword"},
				},
			},
		},
	})
	trFlat := NewTranspiler(flatSchema, TranspilerOptions{})
	var qFlatMin, qFlatTerm esast.Query
	_ = json.Unmarshal([]byte(`{"bool":{"should":[{"term":{"items.k":"v"}}],"minimum_should_match":3}}`), &qFlatMin)
	_ = json.Unmarshal([]byte(`{"term":{"items.k":"v"}}`), &qFlatTerm)
	_, _ = trFlat.compileFlatNestedMatchingIDs("items", "n__items", &qFlatMin)
	_, _ = trFlat.compileFlatNestedMatchingIDs("items", "n__items", &qFlatTerm)

	// round62_transpiler.go: buildSamplerSubqueryWhereSQL script-field, time_series limit & subagg extraWhere, random_sampler with extraWhere
	_ = trFlat.buildSamplerSubqueryWhereSQL(&esast.SamplerAggSpec{
		Script: &esast.ScriptSpec{Source: "doc['items.k'].value"},
	}, "TRUE", "1.0")
	tsSchema := schema.CompileIndexSchema("es_compat", "r80_topf_ts", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts":  {Type: "date"},
			"val": {Type: "double"},
		},
	})
	trTS := NewTranspiler(tsSchema, TranspilerOptions{MaxAggBuckets: 5})
	var reqTS esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"size": 0,
		"query": {"range": {"val": {"gte": 1}}},
		"aggs": {"ts_agg": {"time_series": {"size": 50, "shard_size": 100}, "aggs": {"m": {"max": {"field": "val"}}}}}
	}`), &reqTS)
	_, _ = trTS.BuildSearchPlan(&reqTS)
}

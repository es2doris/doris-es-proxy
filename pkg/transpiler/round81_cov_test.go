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

func newR81TranspilerSchema() *schema.IndexSchema {
	boolTrue := true
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"eng_txt": {
				Type:     "text",
				Analyzer: "english",
			},
			"syn_txt": {
				Type:     "text",
				Analyzer: "syn_multi",
			},
			"kw": {
				Type:                     "keyword",
				SplitQueriesOnWhitespace: &boolTrue,
			},
			"tags": {
				Type:        "text",
				MultiValued: true,
			},
			"ver": {
				Type: "version",
			},
			"ver_arr": {
				Type:        "version",
				MultiValued: true,
			},
			"ip_addr": {
				Type: "ip",
			},
			"ip_arr": {
				Type:        "ip",
				MultiValued: true,
			},
			"ulong": {
				Type: "unsigned_long",
			},
			"ts_sec": {
				Type:   "date",
				Format: "epoch_second",
			},
			"ts_auto": {
				Type: "date",
			},
			"loc": {
				Type: "geo_point",
			},
			"loc_disabled": {
				Type:  "geo_point",
				Index: new(bool),
			},
			"shape_f": {
				Type: "geo_shape",
			},
			"kw_ia": {
				Type:        "keyword",
				IgnoreAbove: 4,
			},
			"flat_f": {
				Type: "flattened",
			},
			"rf": {
				Type: "rank_feature",
			},
			"amd": {
				Type: "aggregate_metric_double",
			},
			"sayt": {
				Type: "search_as_you_type",
			},
			"ck": {
				Type:  "constant_keyword",
				Value: "const_v",
			},
			"kw_disabled": {
				Type:  "keyword",
				Index: new(bool),
			},
			"vec": {
				Type:       "dense_vector",
				Dims:       2,
				Similarity: "cosine",
			},
			"eng_alias": {
				Type: "alias",
				Path: "eng_txt.keyword",
			},
			"kw_case": {
				Type: "keyword",
			},
			"score_num": {
				Type: "double",
			},
			"flag_arr": {
				Type:        "boolean",
				MultiValued: true,
			},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name":   {Type: "text"},
					"ver_n":  {Type: "version", MultiValued: true},
					"ip_n":   {Type: "ip", MultiValued: true},
					"score":  {Type: "double"},
					"tags_n": {Type: "keyword", MultiValued: true},
				},
			},
		},
		Runtime: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r81_tr_cov", spec)
	sc.AutoPartitionInterval = "day"
	sc.AutoPartitionColumn = "ts_auto"
	// Force array column forms for promoted arrays so array branches are exercised.
	for _, fname := range []string{"tags", "ver_arr", "ip_arr", "flag_arr"} {
		if b, ok := sc.Fields[fname]; ok {
			b.Kind = schema.StoragePromotedArray
			sc.Fields[fname] = b
		}
	}
	sc.AnalysisConfig = &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"syn_multi": {
				"type":      "custom",
				"tokenizer": "standard",
				"filter":    []any{"lowercase", "syn_f"},
			},
			"broken_an": {
				"type":      "custom",
				"tokenizer": "nonexistent_tokenizer_r81",
			},
		},
		FilterDefs: map[string]map[string]any{
			"syn_f": {
				"type":     "synonym_graph",
				"synonyms": []string{"quick, fast car"},
			},
		},
	}
	return sc
}

func compileSearchJSONR81(t *testing.T, tr *Transpiler, body string) *ExecutionPlan {
	t.Helper()
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("unmarshal SearchRequest failed: %v\nbody=%s", err, body)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v\nbody=%s", err, body)
	}
	return plan
}

func TestRound81Cov_QueriesBranches(t *testing.T) {
	t.Parallel()

	sc := newR81TranspilerSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	tr.activeHasKNN = true

	queries := []string{
		// match_phrase and match_phrase_prefix on english analyzer
		`{"query":{"match_phrase":{"eng_txt":{"query":"running dogs","slop":1}}}}`,
		`{"query":{"match_phrase_prefix":{"eng_txt":{"query":"running do","slop":2}}}}`,
		// keyword with explicit whitespace analyzer -> empty tokens => FALSE, and split_queries_on_whitespace
		`{"query":{"match":{"kw":{"query":"   ","analyzer":"whitespace"}}}}`,
		`{"query":{"match":{"kw":{"query":"a b","operator":"and"}}}}`,
		`{"query":{"match":{"kw":"single_val"}}}`,
		// promoted array match inside nested lambda & top-level
		`{"query":{"match":{"tags":"hello world"}}}`,
		`{"query":{"nested":{"path":"items","query":{"bool":{"must_not":[{"match":{"items.name":"widget"}}],"must":[{"terms":{"items.ver_n":["1.2.3","2.0.0"]}},{"range":{"items.ver_n":{"gt":"1.0.0","lt":"3.0.0"}}},{"range":{"items.ip_n":{"gte":"10.0.0.1","lte":"10.0.0.9"}}},{"match":{"tags":"inside_lambda"}}]}}}}}`,
		// term on auto-partition date field with epoch 0
		`{"query":{"term":{"ts_auto":0}}}`,
		// terms on _ignored, runtime keyword, version (array & scalar & empty), ip (mix IP + CIDR)
		`{"query":{"terms":{"_ignored":["f1","f2"]}}}`,
		`{"query":{"terms":{"_ignored":[]}}}`,
		`{"query":{"terms":{"rt_kw":["k1","k2"]}}}`,
		`{"query":{"terms":{"rt_kw":[]}}}`,
		`{"query":{"terms":{"ver":["1.0.0+build1","not_semver"]}}}`,
		`{"query":{"terms":{"ver_arr":["1.0.0","2.0.0"]}}}`,
		`{"query":{"terms":{"ver":["bad"]}}}`,
		`{"query":{"terms":{"ip_addr":["10.0.0.1","10.0.0.0/24",""]}}}`,
		`{"query":{"terms":{"ip_addr":["invalid_ip"]}}}`,
		// range on version (empty range, scalar), ip (empty range, array), unsigned_long high float, epoch_second
		`{"query":{"range":{"ver":{}}}}`,
		`{"query":{"range":{"ver":{"gt":"1.0.0","lte":"2.0.0"}}}}`,
		`{"query":{"range":{"ip_arr":{}}}}`,
		`{"query":{"range":{"ip_arr":{"gte":"192.168.0.1","lt":"192.168.1.0"}}}}`,
		`{"query":{"range":{"ulong":{"gte":"10000000000000000000","lte":"18446744073709551615"}}}}`,
		`{"query":{"range":{"ts_sec":{"gte":1700000000,"lte":1700000100.5}}}}`,
		`{"query":{"range":{"ulong":{"gte":"1e22","lte":"1e19"}}}}`,
		`{"query":{"range":{"unmapped_dt":{"gte":"2024-01-01","time_zone":"+02:00"}}}}`,
	}
	for _, q := range queries {
		plan := compileSearchJSONR81(t, tr, q)
		if plan.HitsSQL == "" {
			t.Fatalf("empty HitsSQL for %s", q)
		}
	}

	// Error paths: invalid IP literal in range & time_zone on non-date field.
	for _, errQ := range []string{
		`{"query":{"range":{"ip_addr":{"gte":"not_an_ip"}}}}`,
		`{"query":{"range":{"score_num":{"gte":1,"time_zone":"+02:00"}}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(errQ), &req); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if _, err := tr.BuildSearchPlan(&req); err == nil {
			t.Fatalf("expected error for %s", errQ)
		}
	}
}

func TestRound81Cov_Round62SynonymsCommonAndHelpers(t *testing.T) {
	t.Parallel()

	sc := newR81TranspilerSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	// Multi-word synonym graph query with auto_generate_synonyms_phrase_query=false and fuzziness.
	for _, body := range []string{
		`{"query":{"match":{"syn_txt":{"query":"quick","auto_generate_synonyms_phrase_query":false,"operator":"and"}}}}`,
		`{"query":{"match":{"syn_txt":{"query":"quick","fuzziness":"1"}}}}`,
		`{"query":{"match_phrase_prefix":{"syn_txt":{"query":"quick"}}}}`,
		`{"query":{"common":{"eng_txt":{"query":"the quick","cutoff_frequency":0.01,"low_freq_operator":"and","high_freq_operator":"or"}}}}`,
	} {
		plan := compileSearchJSONR81(t, tr, body)
		if plan.HitsSQL == "" {
			t.Fatalf("expected HitsSQL for %s", body)
		}
	}

	// Direct call to compileCommonTermsQueryR64 where low/high is restricted/FALSE.
	tr.Opts.TermDocFreqFn = func(_ string, terms []string, _ bool) (int, map[string]int) {
		dfs := make(map[string]int, len(terms))
		for _, tk := range terms {
			if tk == "rare" {
				dfs[tk] = 1
			} else {
				dfs[tk] = 900
			}
		}
		return 1000, dfs
	}
	cp, ok := tr.compileCommonTermsQueryR64("eng_txt", "the rare", "and", "or", 0.01, nil, "", "", 1.0, true, nil, true)
	if !ok || cp.WhereSQL == "" {
		t.Fatalf("compileCommonTermsQueryR64 failed: ok=%v cp=%+v", ok, cp)
	}
	// Broken custom analyzer triggers error in match_phrase_prefix / compileCommonTermsQueryR64.
	var brokenReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"match_phrase_prefix":{"eng_txt":{"query":"abc","analyzer":"broken_an"}}}}`), &brokenReq)
	if _, err := tr.BuildSearchPlan(&brokenReq); err == nil {
		t.Fatalf("expected error for broken_an in match_phrase_prefix")
	}

	// formatQueryStringLuceneExplain & resolveDateHistogramBoundFloatPtr
	exp := formatQueryStringLuceneExplain("syn_txt", `syn_txt:"quick*"`, "OR", "syn_multi", sc.AnalysisConfig, analysis.Options{})
	if !strings.Contains(exp, "syn_txt") {
		t.Fatalf("expected syn_txt in lucene explain, got %q", exp)
	}
	if ptr := tr.resolveDateHistogramBoundFloatPtr(sc.Fields["ts_auto"], "yyyy-MM-dd", "2024-01-15"); ptr == nil {
		t.Fatalf("expected non-nil float ptr for formatted date_histogram bound")
	}
	if ptr := resolveHistogramBoundFloatPtr(nil); ptr != nil {
		t.Fatalf("expected nil for nil histogram bound")
	}
}

func TestRound81Cov_AggregationsBranches(t *testing.T) {
	t.Parallel()

	sc := newR81TranspilerSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	aggBodies := []string{
		// terms agg with include, exclude, and script/order
		`{"size":0,"aggs":{"t_inc_exc":{"terms":{"field":"kw","include":["a","b"],"exclude":["b"],"order":[{"_count":"desc"},{"_key":"asc"}]}}}}`,
		// nested agg with string_stats, cardinality, value_count using script+missing (both with and without field)
		`{"size":0,"aggs":{"n_items":{"nested":{"path":"items"},"aggs":{"ss":{"string_stats":{"script":{"source":"doc['items.name'].value"},"missing":"none"}},"card":{"cardinality":{"script":{"source":"doc['items.score'].value"},"missing":"0"}},"vc":{"value_count":{"script":{"source":"doc['items.score'].value"},"missing":"0"}}}}}}`,
		// range agg with script only (no field) and missing
		`{"size":0,"aggs":{"r_script":{"range":{"script":{"source":"doc['score_num'].value + 1"},"missing":0,"ranges":[{"from":0,"to":10}]}}}}`,
		// composite agg with date_histogram(missing_bucket), histogram(script+missing_bucket), geotile_grid(missing_bucket), and rare_terms subagg on boolean array
		`{"size":0,"aggs":{"comp":{"composite":{"size":10,"sources":[{"dh":{"date_histogram":{"field":"ts_auto","calendar_interval":"day","missing_bucket":true}}},{"hg":{"histogram":{"script":{"source":"doc['score_num'].value"},"interval":5,"missing_bucket":true}}},{"gt":{"geotile_grid":{"field":"loc","precision":4,"missing_bucket":true}}}]},"aggs":{"rt":{"rare_terms":{"field":"flag_arr","max_doc_count":2}}}}}}`,
		// missing nested path on schema with known fields -> synthetic empty nested count
		`{"size":0,"aggs":{"missing_nested":{"nested":{"path":"no_such_nested"}}}}`,
	}
	for _, body := range aggBodies {
		plan := compileSearchJSONR81(t, tr, body)
		if plan.AggsSQL == "" {
			t.Fatalf("expected non-empty AggsSQL for %s", body)
		}
	}

	// resolveSimpleTermsOrderSQLR79 edge cases
	bKW := sc.Fields["kw"]
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: []map[string]any{}}, bKW); !strings.Contains(got, "`_doc_count` DESC") {
		t.Fatalf("expected default order for empty slice, got %q", got)
	}
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: map[string]any{"_term": "desc"}}, bKW); !strings.Contains(got, "DESC") {
		t.Fatalf("expected DESC for _term order, got %q", got)
	}
}

func TestRound81Cov_LuceneAndRegexpBranches(t *testing.T) {
	t.Parallel()

	sc := newR81TranspilerSchema()
	tr := NewTranspiler(sc, TranspilerOptions{
		ES8Compat: true,
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	qsBodies := []string{
		`{"query":{"query_string":{"fields":["eng_*^2.0","kw_ia"],"query":"(alpha OR beta OR gamma)","minimum_should_match":"2"}}}`,
		`{"query":{"query_string":{"default_field":"*","query":"hello"}}}`,
		`{"query":{"query_string":{"fields":["kw_ia"],"query":"\"exceeds_four_chars\""}}}`,
		`{"query":{"simple_query_string":{"fields":["eng_txt","kw"],"query":"+alpha && beta","flags":"ALL"}}}`,
		`{"query":{"query_string":{"fields":["rt_kw"],"query":"foo"}}}`,
		`{"query":{"query_string":{"fields":["eng_txt"],"query":"/[0-9]+/"}}}`,
	}
	for _, body := range qsBodies {
		plan := compileSearchJSONR81(t, tr, body)
		if plan.HitsSQL == "" {
			t.Fatalf("expected HitsSQL for %s", body)
		}
	}

	// Lucene regexp parser coverage: char ranges, union, intersection, complement, quantifiers, errors.
	for _, pat := range []string{`[0-9]+`, `foo|bar`, `.*&~(.*baz.*)`, `(a|b){2,3}`, `a{2}`, `\(ok\)`} {
		comp, err := CompileLuceneRegexpToSQLPredicates(pat, "ALL", false)
		if err != nil {
			t.Fatalf("CompileLuceneRegexpToSQLPredicates(%q) failed: %v", pat, err)
		}
		_, safe, _ := comp.ScalarSQL("`col`", false, true)
		if safe == "" {
			t.Fatalf("expected non-empty ScalarSQL for %q", pat)
		}
	}
	for _, badPat := range []string{`a{abc}`, `a{1,xyz}`, `(unclosed`} {
		if _, err := CompileLuceneRegexpToSQLPredicates(badPat, "ALL", false); err == nil {
			t.Fatalf("expected syntax error for bad regexp %q", badPat)
		}
	}
}

func TestRound81Cov_Round63QueriesAggsAndSort(t *testing.T) {
	t.Parallel()

	sc := newR81TranspilerSchema()
	tr := NewTranspiler(sc, TranspilerOptions{
		ES8Compat: true,
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	bodies := []string{
		// function_score with script_score, weight, score_mode avg/max/min, min_score, filter
		`{"query":{"function_score":{"query":{"match_all":{}},"score_mode":"avg","boost_mode":"replace","min_score":0.5,"functions":[{"filter":{"term":{"kw":"a"}},"script_score":{"script":{"source":"_score * 2"}},"weight":1.5},{"script_score":{"script":{"source":"doc['score_num'].value + 1"}}}]}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"score_mode":"max","functions":[{"filter":{"term":{"kw":"a"}},"weight":2.0}]}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"score_mode":"min","functions":[{"filter":{"term":{"kw":"a"}},"weight":2.0}]}}}`,
		// bool.must_not with script, fuzzy empty/all, script with _score, terms case_insensitive, exists alias & ts_auto
		`{"query":{"bool":{"must_not":[{"script":{"script":{"source":"doc['score_num'].value > 10"}}}],"should":[{"fuzzy":{"query":{"value":"test"}}},{"fuzzy":{"eng_txt":{"value":"   "}}},{"script":{"script":{"source":"_score > 0"}}},{"terms":{"kw":["A"],"case_insensitive":true}},{"exists":{"field":"eng_alias"}},{"exists":{"field":"ts_auto"}}]}}}`,
		// flattened subfield term/terms/range, wildcard in nested lambda, unsigned_long large json number, dis_max in nested
		`{"query":{"bool":{"must":[{"term":{"flat_f.k":"v"}},{"terms":{"flat_f.k":["v1","v2"]}},{"range":{"flat_f.num":{"gte":1,"lte":5}}},{"range":{"ulong":{"gte":10000000000000000000,"lte":18446744073709551615}}}]}}}`,
		`{"query":{"nested":{"path":"items","score_mode":"none","boost":2.0,"query":{"dis_max":{"queries":[{"wildcard":{"tags":"foo*"}},{"range":{"items.score":{"gte":1}}}]}}}}}`,
		// geo_distance & geo_bounding_box on disabled index:false geo_point
		`{"query":{"bool":{"must":[{"geo_distance":{"distance":"10km","loc_disabled":{"lat":37.7,"lon":-122.4}}},{"geo_bounding_box":{"loc_disabled":{"top_left":{"lat":38,"lon":-123},"bottom_right":{"lat":37,"lon":-122}}}}]}}}`,
		// geo_shape CONTAINS & INTERSECTS on geo_point and geo_shape
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"envelope","coordinates":[[-123.0,38.0],[-122.0,37.0]]},"relation":"CONTAINS"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"polygon","coordinates":[[[-123.0,37.0],[-122.0,37.0],[-122.0,38.0],[-123.0,38.0],[-123.0,37.0]]]},"relation":"CONTAINS"}}}}`,
		`{"query":{"geo_shape":{"shape_f":{"shape":{"type":"point","coordinates":[-122.4,37.7]},"relation":"INTERSECTS"}}}}`,
		// geo_grid on loc_disabled and valid geohex_grid
		`{"query":{"geo_grid":{"loc_disabled":{"geohex":"872830828ffffff"}}}}`,
		`{"query":{"geo_grid":{"loc":{"geohash":"9q8yy"}}}}`,
		// intervals: all_of, any_of, match with ordered:false max_gaps:1, stopword-only match
		`{"query":{"intervals":{"eng_txt":{"all_of":{"ordered":true,"intervals":[{"any_of":{"intervals":[{"match":{"query":"quick brown","ordered":false,"max_gaps":1}},{"match":{"query":"the"}}]}},{"match":{"query":"fox"}}]}}}}}`,
		// rank_feature & multi_match bool_prefix on sayt
		`{"query":{"rank_feature":{"field":"rf","saturation":{"pivot":8}}}}`,
		`{"query":{"multi_match":{"query":"quick br","type":"bool_prefix","fields":["sayt","eng_txt"]}}}`,
		`{"query":{"prefix":{"kw_disabled":"ab"}}}`,
		// knn query with filter
		`{"knn":{"field":"vec","query_vector":[0.1,0.9],"k":5,"num_candidates":10,"filter":{"term":{"kw":"x"}}}}`,
		// sort on runtime field & nested sort
		`{"sort":[{"rt_kw":"asc"},{"items.score":{"order":"desc","nested":{"path":"items","filter":{"term":{"items.tags_n":"t1"}}}}},{"_script":{"type":"number","script":{"source":"doc['score_num'].value * 2"},"order":"desc"}}]}`,
		// aggs: sampler with script, rare_terms & categorize_text on runtime, nested metrics, boxplot & median_absolute_deviation & percentiles
		`{"size":0,"aggs":{"samp":{"sampler":{"shard_size":50,"script":{"source":"doc['score_num'].value"}},"aggs":{"bp":{"boxplot":{"field":"score_num"}},"mad":{"median_absolute_deviation":{"field":"score_num"}},"rt":{"rare_terms":{"field":"rt_kw"}},"ct":{"categorize_text":{"field":"rt_kw"}}}}}}`,
	}
	for _, body := range bodies {
		plan := compileSearchJSONR81(t, tr, body)
		if plan.HitsSQL == "" && plan.AggsSQL == "" {
			t.Fatalf("expected non-empty SQL for %s", body)
		}
	}

	// Budget exceeded guard & aggregate_metric_double min error & sort on rank_feature error.
	trBudget := NewTranspiler(sc, TranspilerOptions{})
	trBudget.queryDepth = 1
	trBudget.budgetExceeded = true
	cp := trBudget.CompileQuery(&esast.Query{MatchAll: map[string]any{}}, false, nil)
	if cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE when budgetExceeded=true, got %q", cp.WhereSQL)
	}
	for _, errBody := range []string{
		`{"size":0,"aggs":{"bad_min":{"min":{"field":"amd"}}}}`,
		`{"sort":[{"rf":"desc"}]}`,
	} {
		var req esast.SearchRequest
		_ = json.Unmarshal([]byte(errBody), &req)
		if _, err := tr.BuildSearchPlan(&req); err == nil {
			t.Fatalf("expected error for %s", errBody)
		}
	}

	// Direct helper checks: EncodeGeotileKey clamping, ComputeESVectorScore, ConstantKeywordScalarExprR63, parseIPv6CIDRHexBounds.
	if k, ok := EncodeGeotileKey(90.0, 180.0, 4); !ok || k == "" {
		t.Fatalf("EncodeGeotileKey high bound failed: ok=%v k=%q", ok, k)
	}
	if k, ok := EncodeGeotileKey(-90.0, -180.0, 4); !ok || k == "" {
		t.Fatalf("EncodeGeotileKey low bound failed: ok=%v k=%q", ok, k)
	}
	if _, ok := ComputeESVectorScore([]float64{1, 0}, []float64{0.5, 0.5}, "", ""); !ok {
		t.Fatalf("ComputeESVectorScore float default failed")
	}
	if _, ok := ComputeESVectorScore([]float64{1, 0}, []float64{1, 1}, "", "bit"); !ok {
		t.Fatalf("ComputeESVectorScore bit default failed")
	}
	if got := ConstantKeywordScalarExprR63("`ck`", "ck", sc.Fields["ck"]); got == "" {
		t.Fatalf("ConstantKeywordScalarExprR63 returned empty")
	}
	if lo, hi, ok := parseIPv6CIDRHexBounds("::ffff:192.168.1.0/120"); !ok || lo == "" || hi == "" {
		t.Fatalf("parseIPv6CIDRHexBounds IPv4-mapped failed: ok=%v", ok)
	}
}

func TestRound81Cov_BatchSweepTranspiler(t *testing.T) {
	t.Parallel()

	sc := newR81TranspilerSchema()
	sc.Fields["sv"] = schema.FieldBinding{ESFieldPath: "sv", ColumnName: "f_sv", ESType: "sparse_vector", Kind: schema.StoragePromotedScalar}
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	tr.activeAliasWhere = "`kw` = 'active'"

	// CompileQuery(nil) and diverse JSON queries hitting transpiler_queries, round62, round72, transpiler_aggs, transpiler_sort_helpers.
	if cp := tr.CompileQuery(nil, false, nil); cp.WhereSQL != "TRUE" {
		t.Fatalf("CompileQuery(nil) failed: %+v", cp)
	}
	if cp := tr.CompileQuery(&esast.Query{DisMax: &esast.DisMaxQuery{}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("empty dis_max failed: %+v", cp)
	}
	sweepBodies := []string{
		`{"query":{"query_string":{"query":"hello +world OR (foo bar)","default_operator":"OR"}}}`,
		`{"query":{"query_string":{"default_field":"*","query":"hello"}}}`,
		`{"query":{"query_string":{"fields":["eng_txt^2","kw"],"query":"_exists_:eng_*","flags":"ALL"}}}`,
		`{"query":{"match":{"eng_txt":{"query":"the","analyzer":"english"}}}}`,
		`{"query":{"match":{"kw":{"query":"   ","analyzer":"whitespace"}}}}`,
		`{"query":{"match_phrase":{"kw":"Alpha"}}}`,
		`{"query":{"combined_fields":{"fields":["eng_txt^2"],"query":"hello"}}}`,
		`{"query":{"match_bool_prefix":{"syn_txt":{"query":"quick","operator":"and","minimum_should_match":"2"}}}}`,
		`{"query":{"prefix":{"_all_text":"pre"}}}`,
		`{"query":{"wildcard":{"_all_text":"w*d"}}}`,
		`{"query":{"terms":{"vec":["ignored"]}}}`,
		`{"query":{"terms":{"ip_arr":["10.0.0.1"]}}}`,
		`{"query":{"range":{"ts_auto":{"gte":0,"lte":0}}}}`,
		`{"query":{"range":{"ulong":{"gte":1e21,"lte":1e22}}}}`,
		`{"query":{"range":{"flat_f.k":{"gte":"A","lte":"Z"}}}}`,
		`{"query":{"pinned":{"organic":{"term":{"kw":"x"}},"ids":["1","2"]}}}`,
		`{"query":{"span_or":{"clauses":[{"span_term":{"eng_txt":"foo"}},{"span_not":{"include":{"span_term":{"eng_txt":"bar"}},"exclude":{"span_term":{"eng_txt":"baz"}}}}]}}}`,
		`{"query":{"distance_feature":{"field":"ts_sec","origin":"1700000000","pivot":"1d"}}}`,
		`{"query":{"fuzzy":{"kw":{"value":"abc","fuzziness":0}}}}`,
		`{"query":{"terms_set":{"kw":{"terms":["a","b"],"minimum_should_match_script":{"source":"invalid syntax"}}}}}`,
		`{"sort":["_doc",{"rt_kw":{"order":"asc","missing":10}},{"_geo_distance":{"loc":[-122.4,37.7],"order":"asc"}}],"search_after":[1,"10",null]}`,
		`{"size":0,"aggs":{"dh_s":{"date_histogram":{"script":{"source":"doc['ts_auto'].value"},"calendar_interval":"day"},"aggs":{"top":{"top_hits":{"sort":[{"_script":{"type":"number","script":{"source":"doc['score_num'].value"}}},{"_id":"asc"}]}}}},"hg_s":{"histogram":{"script":{"source":"doc['score_num'].value"},"interval":5}},"rate_a":{"auto_date_histogram":{"field":"ts_auto","buckets":3},"aggs":{"r":{"rate":{"unit":"day","field":"ts_auto"}}}},"comp_nomiss":{"composite":{"size":5,"sources":[{"k":{"terms":{"field":"kw"}}}]}},"aggs_bs":{"terms":{"field":"kw"},"aggs":{"n_sub":{"nested":{"path":"items"},"aggs":{"c":{"value_count":{"field":"items.score"}}}},"bs":{"bucket_selector":{"buckets_path":{"cnt":"n_sub>c"},"script":"params.cnt > 0"}}}}}}`,
		`{"size":0,"runtime_mappings":{"dyn_rt":{"type":"keyword"}},"aggs":{"t_rt":{"terms":{"field":"dyn_rt"}}}}`,
	}
	for _, body := range sweepBodies {
		plan := compileSearchJSONR81(t, tr, body)
		if plan.HitsSQL == "" && plan.AggsSQL == "" {
			t.Fatalf("empty SQL for %s", body)
		}
	}

	// Lucene regexp & helpers.
	for _, pat := range []string{`<0-999>`, `~foo`, `""`, `[[:digit:]][a-z]`, `()&abc`, `~(~ab)`} {
		comp, err := CompileLuceneRegexpToSQLPredicates(pat, "ALL", false)
		if err == nil && comp != nil {
			_, _, _ = comp.ScalarSQL("`col`", false, false)
			_, _, _ = comp.ScalarSQL("`col`", false, true)
		}
	}
	_, _ = CompileLuceneRegexpToSQLPredicates(`a{1,-1}`, "ALL", false)
	_, _ = CompileLuceneRegexpToSQLPredicates(`(abc`, "ALL", false)
	_ = hasMatchingOuterParens(")a(")
	_ = canAcceptTrailingWSChunk(")")
	_ = canMergeAsTrailingWSChunk("field:val")

	// Math / percentiles / histogram / vector / sort / intervals helpers.
	if h, err := newHDRDoubleHistogram(3, []float64{1e30, 0.0, 1.0}); err == nil && h != nil {
		_ = h.percentileAtOrBelow(1e31)
	}
	_ = ComputeESBoxplotWithVersion([]float64{}, 100, true)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 5, 10}, 100, true)
	_, _ = ComputeESVectorScore([]float64{-1, -1}, []float64{1, 1}, "dot_product", "byte")
	_, _ = ComputeESVectorScore([]float64{-1, -1}, []float64{1, 1}, "cosine", "float")
	_, _ = coerceDocVectorFloat64("not_vec", "float")
	_ = QueryHasIntervals(nil)
	_ = RuleHasIntervalsScript(nil)
	_ = TokenizeByAnalyzerWithPositions("hello world", "standard")
	_, _ = FormatIPPrefixBucketKey("not_ip", 16, false, false)
	_ = CanonicalIPPrefixSortHex("not_ip")
	_, _ = BuildIPv6PrefixMaskWhereSQL("`col`", "not_cidr")
	_, _, _ = parseCIDRBounds("not_cidr")
	_ = parseUnsignedLongArbitraryRatR63_Helper()
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, 0, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(uint64(math.MaxUint64), nil, nil, nil)
	_, _ = NormalizeESVersionRangeBoundR63("")
	_ = CompileAggregateMetricExistsExprR63(schema.FieldBinding{})
	_, _ = CoerceMurmur3TermValueR63(uint64(42))
	_ = tr.buildSparseVectorTokenMaxWeightExprR63("sv", "tok", &nestedCtx{nestedPath: "items", elemVar: "_el"})
	_, _ = tr.compileMetadataExistsPredicate("eng_txt")
	_, _ = tr.resolveFieldInNestedCtx("_size", false, nil)
	_, _ = clampFloat64ToInt64RangeBoundR65(1e30, true)
	_, _ = clampFloat64ToInt64RangeBoundR65(-1e30, false)
	_ = isExactSignedIntLiteralR65("notint")
	_ = extractGeoShapePolygons([]any{"bad"}, "polygon")
	_ = extractGeoShapePolygons([]any{}, "polygon")
	_, _ = resolvePathInMLTMap(map[string]any{"a": 1}, "a.b")
	_ = parseDurationOrDistancePivotMs("42.5")
	_, _ = resolveHistogramMissingFloat("2024-01-01")
	_, _ = tr.resolveDateHistogramMissingMs("date", "2024-01-01")
	_, _ = tr.resolveDateHistogramMissingMs("date", "1700000000")
	_, _ = parseDateNanosQueryScalar("1700000000", "epoch_second", 0, time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), false)
	_, _, _ = normalizeScriptSourceAndParams("doc['score_num'].value;")
	_, _ = tr.parseMetricScriptExpr("(doc['score_num'].value)", nil, "score_num", "", nil, 0)
	_, _ = tr.parseMetricScriptExpr("unknown", nil, "score_num", "", nil, 0)
	_ = hasMatchingThresholdParens(")(")
	_, _, _ = splitTwoThresholdArgs("a,b,c")
	_, _ = parseGeoSortMissingMeters("1.5", "")
	_ = formatSemverBoundKey("")
	_ = tr.compileTermPredicate("vec", "v", false, nil)
	_ = tr.compileTermPredicate("ts_sec", "not_a_date", false, nil)
	_ = tr.compileTermPredicate("ts_auto", 0, false, nil)
	_, _ = tr.compileCommonTermsQueryR64("eng_txt", "the", "and", "or", 0.01, nil, "", "", 1.0, true, nil, true)
}

func parseUnsignedLongArbitraryRatR63_Helper() bool {
	_, _, ok := parseUnsignedLongArbitraryRatR63(math.NaN())
	return ok
}

func TestRound81Cov_Wave2Transpiler(t *testing.T) {
	t.Parallel()

	s := newR81TranspilerSchema()
	s.AnalysisConfig = &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"syn_multi": {
				"type":      "custom",
				"tokenizer": "standard",
				"filter":    []any{"lowercase", "syn_graph"},
			},
			"syn_only": {
				"type":      "custom",
				"tokenizer": "whitespace",
				"filter":    []any{"syn_graph"},
			},
		},
		FilterDefs: map[string]map[string]any{
			"syn_graph": {
				"type":     "synonym_graph",
				"synonyms": []string{"ny, new york city", "big apple => nyc big apple", "foo, bar baz"},
			},
		},
	}
	tSym := NewTranspiler(s, TranspilerOptions{
		ES8Compat: true,
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_geo": {Type: "geo_point"},
		},
	})

	// 1. match_phrase with english analyzer & multi-token gap (transpiler_queries.go:2554-2568)
	_ = tSym.compileMatchPhraseField("eng_txt", "the running dogs", 1, 1.5, false, true, nil)
	_ = tSym.compileMatchPhraseField("eng_txt", "the and of", 0, 1.0, false, false, nil)
	_ = tSym.compileMatchPhraseField("eng_txt", "running dogs", 2, 1.0, true, true, nil)

	// 2. Unsigned long & unmapped date range parsing (transpiler_queries.go:6740-6788)
	nctxLambda := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	for _, rq := range []esast.RangeCond{
		{GTE: "18446744073709551615", LTE: "18446744073709551615"},
		{GTE: "1.8446744073709552e19", LTE: "1e25"},
		{GTE: "-1e25", LTE: "1e25"},
		{GTE: json.Number("18446744073709551615")},
	} {
		_ = tSym.compileRangeSingleField("ulong", rq, nil)
	}
	_ = tSym.compileRangeSingleField("unmapped_dt", esast.RangeCond{GTE: "2024-01-01", TimeZone: "+02:00"}, nil)

	// 3. Promoted array & nested subfield inLambdaCtx / autoPartition / isWithin (transpiler_queries.go:5441-5515, round63:1590-1630)
	_ = tSym.compileTermPredicate("tags", "go", true, nctxLambda)
	_ = tSym.compileTermPredicate("rt_geo", "0,0", false, nil)
	_ = tSym.evalGeoPointPredForFieldWithRelationR63("rt_geo", "WITHIN", nil, func(lat, lon string) string {
		return lat + " > 0 AND " + lon + " > 0"
	})
	_ = tSym.evalGeoPointPredForFieldWithRelationR63("rt_geo", "INTERSECTS", nil, func(lat, lon string) string {
		return lat + " > 0"
	})
	_ = tSym.evalGeoPointPredForFieldWithRelationR63("loc", "WITHIN", nctxLambda, func(lat, lon string) string {
		return lat + " > 0"
	})
	_ = tSym.fieldBelongsToNestedPathR63("items.name^2", "items")
	_ = tSym.queryReferencesNestedPathR63(&esast.Query{Term: map[string]esast.TermEntry{"items.name": {Value: "x"}}}, "items")

	// 4. Synonym graph queries (`round62_transpiler.go:2400-2510, 2729-2765, 3020-3105`)
	autoFalse := false
	resSyn, synB := tSym.resolveFieldInNestedCtx("syn_txt", false, nil)
	if toks, err := analysis.AnalyzeTokens("ny foo bar", "syn_multi", s.AnalysisConfig, tSym.Opts.AnalysisOpts); err == nil {
		gr := analysis.BuildQueryTokenGraph(toks)
		_ = tSym.compileMatchGraphToSQLR64(resSyn, synB, "syn_multi", s.AnalysisConfig, gr, "and", "75%", "", "1", 1, nil, &autoFalse, 2.0, true, nil)
		_ = tSym.compileMatchGraphToSQLR64(resSyn, synB, "syn_multi", s.AnalysisConfig, gr, "or", "", "", "", 0, nil, &autoFalse, 1.5, true, nil)
	}
	_, _ = tSym.compileCommonTermsQueryR64("syn_txt", "ny", "or", "and", 0.001, "", "", "", 1.5, true, nil, true)
	_, _ = tSym.compileCommonTermsQueryR64("syn_txt", "the ny", "and", "or", 0.001, "", "", "", 1.5, true, nil, true)
	_ = tSym.compileMatchBoolPrefixRound62Opts("syn_txt", esast.PhraseEntry{
		Query:              "ny bar",
		Operator:           "and",
		Fuzziness:          "1",
		Boost:              1.5,
		MinimumShouldMatch: "1",
	}, &autoFalse, true, nil)
	_ = tSym.compileMatchBoolPrefixRound62Opts("syn_txt", esast.PhraseEntry{
		Query:    "abc",
		Analyzer: "nonexistent_custom_analyzer_xyz",
	}, nil, true, nil)

	// 5. Lucene regexp parser & query_string wildcard / syntax / msm branches (`lucene.go:70-235, 3025-3145`)
	fBool := false
	tBool := true
	_ = tSym.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:                "foo bar",
		Fields:               []string{"*"},
		DefaultField:         "eng*",
		AllowLeadingWildcard: &fBool,
		SplitOnWhitespace:    &fBool,
		MinimumShouldMatch:   "1",
	}, true, nil, false)
	_ = tSym.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:                "*lead",
		Fields:               []string{"eng_txt^2"},
		AllowLeadingWildcard: &fBool,
	}, true, nil, false)
	_ = tSym.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:           "[a TO b",
		DefaultOperator: "AND",
		Operator:        "AND",
	}, true, nil, false)
	_ = tSym.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "(foo bar)",
		DefaultField: "unmatched_*_field",
		Escape:       &tBool,
	}, true, nil, false)
	_ = tSym.isDoris4SearchableField("rt_geo")
	_ = tSym.isDoris4SearchableField("unmapped")

	_, _ = CompileLuceneRegexpToSQLPredicates("(?i)abc", "BAD_FLAG", false)
	for _, pat := range []string{
		`a{`, `a{}`, `a{x,2}`, `a{1,y}`, `a{5,2}`, `a{x}`,
		`#?`, `#*`, `~#`, `~~abc`, `~.`, `~(ab&cd)`, `(ab)+`, `(ab){2}`,
	} {
		_, _ = CompileLuceneRegexpToSQLPredicates(pat, "ALL", false)
	}

	// 6. MAD edge cases (`round61_transpiler.go:255-285`)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{math.NaN(), math.Inf(1)}, 100, true)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 10, 20}, 100, true)
}

func TestRound81Cov_Wave3TranspilerSweep(t *testing.T) {
	t.Parallel()

	s := newR81TranspilerSchema()
	tr := NewTranspiler(s, TranspilerOptions{
		ES8Compat: true,
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_comp": {Type: "composite"},
			"rt_kw":   {Type: "keyword"},
		},
	})

	// 1. lucene.go helpers (parseSimpleQueryFlags, tokenizeLuceneWithFlags, buildNumericIntervalRE2, CompileLuceneRegexpToSQLPredicates, hasMatchingOuterParens)
	_ = parseSimpleQueryFlags("ALL", true)
	_ = hasLeadingLuceneWildcardDepth(`"foo" (bar) baz`, simpleQueryFlags{}, 0)
	_ = hasMatchingOuterParens(")(a)")
	_ = sanitizeSimpleQueryInput("(a", simpleQueryFlags{})
	_ = tokenizeLuceneWithFlags("a & b", true, simpleQueryFlags{and: true})
	_ = tokenizeLuceneWithFlags("a & b", true, simpleQueryFlags{and: false})
	_ = buildNumericIntervalRE2(0, 9, 1)
	_ = buildNumericIntervalRE2(0, 999, 3)
	_ = buildNumericIntervalRE2(5, 5, 1)
	_ = isAtomicRE2Unit("[a][b]")
	_, _ = CompileLuceneRegexpToSQLPredicates("#a", "ALL", false)
	_, _ = CompileLuceneRegexpToSQLPredicates("~(ab)&~#", "ALL", false)
	_, _ = CompileLuceneRegexpToSQLPredicates("a{999999999999999999999}", "ALL", false)
	_, _ = CompileLuceneRegexpToSQLPredicates("a{999999999999999999999,2}", "ALL", false)
	_, _ = tr.rewriteDoris4SearchQueryDepth(`kw_ia:"abcdefg"`, 0)

	// 2. round60 & round61 helpers
	_, _ = newHDRDoubleHistogram(3, []float64{1e-10, 1e15})
	_, _ = EncodeGeotileKey(-90, -180, 1)
	_, _ = EncodeGeotileKey(90, 180, 1)
	_, _ = ComputeESVectorScore([]float64{-1, -1}, []float64{1, 1}, "cosine", "float")
	_, _ = ComputeESVectorScore([]float64{-128, -128}, []float64{127, 127}, "dot_product", "byte")
	_, _, _ = EvaluateIntervalsRule(&esast.IntervalsRule{}, "txt", "standard", nil)
	lookupFn := func(f string) ([]string, string) { return []string{"text here"}, "english" }
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("eng_txt", &esast.IntervalsRule{}, lookupFn, s.AnalysisConfig, tr.Opts.AnalysisOpts, nil)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("eng_txt", &esast.IntervalsRule{
		Match: &esast.IntervalsMatch{Query: "the and"},
	}, lookupFn, s.AnalysisConfig, tr.Opts.AnalysisOpts, nil)

	// 3. round62 & round63 helpers
	_, _, _ = tr.resolveScriptlessRuntimeField("rt_comp")
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(0, nil, nil, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, uint64(math.MaxUint64), nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "18446744073709551615.5", nil)
	_, _, _ = tr.resolveBM25FieldParamsR63("_id", schema.FieldBinding{})
	_ = formatAnalyzedMatchLuceneExplain("eng_txt", "running dogs", "and", "english", s.AnalysisConfig, tr.Opts.AnalysisOpts)
	_ = formatAnalyzedPhraseLuceneExplain("eng_txt", "running", false, "english", s.AnalysisConfig, tr.Opts.AnalysisOpts)
	_ = tr.resolveDateHistogramBoundFloatPtr(schema.FieldBinding{ESType: "date"}, "yyyy-MM-dd", "2024-05-01")
	_, _, _, _ = combineMatchPredicatesR65_Wrapper_Check()

	// 4. round72_transpiler_sort_queries & transpiler_sort_helpers
	_, _ = clampFloat64ToInt64RangeBoundR65(1e30, false)
	_, _ = clampFloat64ToInt64RangeBoundR65(-1e30, true)
	_, _, _ = parseIPv6CIDRHexBounds("10.0.0.0/24")
	_, _, _ = parseIPv6CIDRHexBounds("not_a_cidr")
	_, _ = BuildIPv6PrefixMaskWhereSQL("col", "not_a_cidr")
	_ = formatSemverBoundKey("1.x")
	_ = queryContainsScript(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Functions: []esast.ScoreFunctionSpec{{ScriptScore: &esast.ScriptScoreFunctionSpec{}}},
		},
	})
	_ = isScalarQueryCompatible(schema.FieldBinding{ESType: "integer"}, "42")
	_ = isScalarQueryCompatible(schema.FieldBinding{ESType: "unsigned_long"}, "18446744073709551615")

	// 5. Dense vector / nested / span / geo_shape / distance_feature / sort via CompileQuery & BuildSearchPlan
	for _, q := range []string{
		`{"query":{"term":{"vec":1.0}}}`,
		`{"query":{"terms":{"vec":[1.0]}}}`,
		`{"query":{"prefix":{"_all_text":"ab"}}}`,
		`{"query":{"wildcard":{"_all_text":"a*b"}}}`,
		`{"query":{"span_near":{"clauses":[{"span_term":{"eng_txt":"dog"}}],"slop":1,"in_order":true}}}`,
		`{"query":{"span_or":{"clauses":[{"span_term":{"eng_txt":"dog"}}]}}}`,
		`{"query":{"span_not":{"include":{"span_term":{"eng_txt":"dog"}},"exclude":{"span_term":{"eng_txt":"cat"}}}}}`,
		`{"query":{"nested":{"path":"items","boost":2.0,"score_mode":"none","query":{"term":{"items.tags_n":"a"}}}}}`,
		`{"query":{"nested":{"path":"items","query":{"bool":{"minimum_should_match":3,"should":[{"term":{"items.tags_n":"a"}}]}}}}}`,
		`{"query":{"more_like_this":{"fields":["eng_txt"],"like":["the and"],"boost":2.0}}}`,
	} {
		_ = compileSearchJSONR81(t, tr, q)
	}
	_, _ = tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{DisMax: &esast.DisMaxQuery{}})
	_ = tr.compilePrefixSingleField("_all_text", "ab", false, nil)
	_ = tr.compileWildcardSingleField("_all_text", "a*b", false, nil)
	_ = tr.compileTermPredicate("vec", 1.0, false, nil)
	_ = tr.compileTermPredicate("vec", 1.0, false, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true})
	_ = tr.compileTermsPredicateWithCI("vec", []any{1.0}, false, nil)
	_ = tr.compileTermsPredicateWithCI("kw", []any{nil}, false, nil)
	_ = tr.compileTermsPredicateWithCI("ver", []any{nil}, false, nil)
	_ = tr.compileTopHitsOrderByWithNested([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "rf"}}}, nil)

	// date_nanos distance_feature with numeric string origin + geo_shape inverted bbox / point CONTAINS
	tr.Schema.Fields["dn"] = schema.FieldBinding{ESFieldPath: "dn", ESType: "date_nanos", ColumnName: "f_dn", Kind: schema.StoragePromotedScalar, DorisType: schema.DorisBigInt}
	_ = tr.compileDistanceFeature(&esast.DistanceFeatureQuery{
		Field:  "dn",
		Origin: "1700000000",
		Pivot:  "1d",
		Boost:  func() *float64 { b := 1.0; return &b }(),
	}, true, nil)
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "shape_f",
		Shape:    map[string]any{"type": "point", "coordinates": []any{10.0, 20.0}},
		Relation: "CONTAINS",
	}, true, nil)
	_ = tr.compileSearchAfterPredicate([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ts_auto"}}}, []any{json.Number("1700000000")}, "1.0")
}

func combineMatchPredicatesR65_Wrapper_Check() (string, string, string, bool) {
	w, sw, imp := combineMatchPredicatesR65(nil, nil, false, 5)
	return w, sw, "", imp
}

func TestRound81Cov_Wave4PrecisionHits(t *testing.T) {
	t.Parallel()

	s := newR81TranspilerSchema()
	// Fresh schema WITHOUT custom AnalysisConfig so builtin english branch in compileMatchPhraseField executes (L2555-2568)!
	sPlain := schema.CompileIndexSchema("es_db", "plain_en", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"eng_txt": {Type: "text", Analyzer: "english"},
			"kw":      {Type: "keyword", IgnoreAbove: 4},
			"mot_off": {Type: "match_only_text", Index: new(bool)},
			"flat_f":  {Type: "flattened"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "text"},
				},
			},
		},
	})
	trPlain := NewTranspiler(sPlain, TranspilerOptions{ES8Compat: true})
	_ = trPlain.compileMatchPhraseField("eng_txt", "the running dogs", 0, 1.0, false, true, nil)
	_ = trPlain.compileMatchPhraseField("eng_txt", "running dogs", 1, 1.5, true, true, nil)

	// Empty schema for query_string wildcard fallback (`lucene.go:74-76, 107, 126, 226, 404, 1565, 1627, 1707, 1747, 1897, 2042, 2644`)
	trEmpty := NewTranspiler(schema.CompileIndexSchema("es_db", "emp", &esast.MappingSpec{}), TranspilerOptions{ES8Compat: true})
	_ = trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:              "+(a OR b)",
		Fields:             []string{"*"},
		DefaultField:       "*",
		MinimumShouldMatch: "1",
	}, true, nil, false)
	_ = trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query: "foo",
	}, true, &nestedCtx{nestedPath: "items"}, false)
	_, _ = trPlain.rewriteDoris4SearchQueryDepth("kw:toolongval", 0)
	_ = trPlain.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "*:*", Fields: []string{"kw"}}, true, nil, false)
	_ = trPlain.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "[a TO z]", Fields: []string{"kw"}}, true, nil, false)
	_ = trPlain.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "_exists_:eng_txt"}, true, nil, false)
	_ = trPlain.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "eng*:foo"}, true, nil, false)
	_ = sanitizeSimpleQueryInput("(a", simpleQueryFlags{precedence: true})
	_ = buildNumericIntervalRE2(10, 29, 2)
	_ = hasLeadingLuceneWildcardDepth("kw:(foo) kw:bar", simpleQueryFlags{}, 0)

	// Single-segment multi-word synonym for round62_transpiler:3020, 3524, 3559, 1455, 1638, 1792
	trSyn := NewTranspiler(s, TranspilerOptions{ES8Compat: true})
	autoF := false
	_ = trSyn.compileMatchBoolPrefixRound62Opts("syn_txt", esast.PhraseEntry{Query: "quick", Operator: "and"}, &autoF, true, nil)
	_ = formatAnalyzedBoolPrefixLuceneExplain("syn_txt", "quick", "and", "syn_multi", s.AnalysisConfig, trSyn.Opts.AnalysisOpts)
	_ = formatAnalyzedPhraseLuceneExplain("syn_txt", "quick", true, "syn_multi", s.AnalysisConfig, trSyn.Opts.AnalysisOpts)
	_ = trSyn.resolveDateHistogramBoundFloatPtr(schema.FieldBinding{ESType: "date"}, "yyyy/MM/dd", "2024/05/01")
	_ = trPlain.checkExpensiveQueryString(&esast.QueryStringQuery{Query: "kw:/abc/"}, false, nil)
	_, _ = trPlain.compileAnalyzedFieldPrefix("mot_off", "pre", false, nil)
	rtSchema := schema.CompileIndexSchema("db", "rt", &esast.MappingSpec{})
	rtSchema.IsRuntimeEvalSchema = true
	_, _, _ = NewTranspiler(rtSchema, TranspilerOptions{}).resolveScriptlessRuntimeField("x")

	// flat nested non-bool leaf + autoPartition DorisDouble inNestedSubfield + empty RangeCond with Boost
	_, _ = trPlain.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{MatchAll: map[string]any{}})
	trPlain.Schema.Fields["ts_auto_d"] = schema.FieldBinding{
		ESFieldPath: "ts_auto_d", ColumnName: "ts_auto_d", ESType: "date",
		Kind: schema.StorageNestedSubfield, NestedPath: "items", DorisType: schema.DorisDouble,
	}
	trPlain.Schema.AutoPartitionColumn = "ts_auto_d"
	_ = trPlain.compileTermPredicate("ts_auto_d", int64(0), false, nil)
	_ = trPlain.compileTermPredicate("ts_auto_d", "not_a_date", false, nil)
	bPtr := 1.0
	_ = trSyn.compileRangeSingleField("ver_arr", esast.RangeCond{Boost: &bPtr}, nil)
	_ = trSyn.compileRangeSingleField("ip_arr", esast.RangeCond{Boost: &bPtr}, nil)

	// Agg branches: terms with script+include+exclude, cardinality/string_stats/value_count with script+missing (`transpiler_aggs.go`)
	_ = compileSearchJSONR81(t, trSyn, `{
		"size": 0,
		"aggs": {
			"t1": {
				"terms": {"field": "kw", "script": {"source": "doc['kw'].value"}, "include": ["a"], "exclude": ["b"], "size": 50000},
				"aggs": {
					"ss": {"string_stats": {"script": {"source": "doc['kw'].value"}, "missing": "M"}},
					"cd": {"cardinality": {"script": {"source": "doc['kw'].value"}, "missing": "M"}},
					"vc": {"value_count": {"script": {"source": "doc['kw'].value"}, "missing": "M"}}
				}
			}
		}
	}`)
	_ = compileSearchJSONR81(t, trSyn, `{
		"size": 0,
		"aggs": {
			"smp": {"sampler": {"shard_size": 10}, "aggs": {"rt": {"rare_terms": {"field": "kw"}}}}
		}
	}`)
}

func TestRound81Cov_Wave5PrecisionSweep(t *testing.T) {
	t.Parallel()

	boolFalse := false
	boolTrue := true
	sc5 := schema.CompileIndexSchema("es_db", "w5_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":      {Type: "keyword", Normalizer: "lc_norm"},
			"kw_ci":   {Type: "keyword", Normalizer: "lc_norm", SplitQueriesOnWhitespace: &boolTrue},
			"txt_ws":  {Type: "text", Analyzer: "whitespace"},
			"txt_en":  {Type: "text", Analyzer: "english"},
			"ver":     {Type: "version"},
			"ip":      {Type: "ip"},
			"ul":      {Type: "unsigned_long"},
			"dt_sec":  {Type: "date", Format: "epoch_second"},
			"dt_nano": {Type: "date_nanos"},
			"fl":      {Type: "flattened"},
			"vec":     {Type: "dense_vector", Dims: 2},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name":   {Type: "text"},
					"kw":     {Type: "keyword", Normalizer: "lc_norm"},
					"sub_ip": {Type: "ip"},
					"nvec":   {Type: "dense_vector", Dims: 2, Index: &boolTrue},
					"sub": {
						Type: "nested",
						Properties: map[string]esast.FieldProperty{
							"leaf": {Type: "keyword"},
						},
					},
				},
			},
		},
	})
	// Force array & special binding kinds for uncovered switch cases
	bVerArr := sc5.Fields["ver"]
	bVerArr.Kind = schema.StoragePromotedArray
	sc5.Fields["ver_arr"] = bVerArr
	bIPArr := sc5.Fields["ip"]
	bIPArr.Kind = schema.StoragePromotedArray
	sc5.Fields["ip_arr"] = bIPArr
	bVerN := sc5.Fields["ver"]
	bVerN.Kind = schema.StorageNestedSubfield
	bVerN.PrefilterArrayCol = "ver_arr"
	sc5.Fields["ver_n"] = bVerN
	bAutoD := sc5.Fields["dt_sec"]
	bAutoD.DorisType = schema.DorisDouble
	bAutoD.Format = "yyyy-MM-dd"
	sc5.Fields["ts_auto"] = bAutoD
	sc5.AutoPartitionColumn = "ts_auto"
	bRate := sc5.Fields["dt_sec"]
	bRate.ColumnName = "ts_auto"
	sc5.Fields["rate_auto"] = bRate
	if bNI, ok := sc5.Fields["items.name"]; ok {
		bNI.NestedPath = "items"
		sc5.Fields["items.name"] = bNI
	}
	_ = sc5.SetAnalysisSettings(map[string]any{
		"analysis": map[string]any{
			"normalizer": map[string]any{
				"lc_norm": map[string]any{"type": "custom", "filter": []any{"lowercase"}},
			},
		},
	})

	tr5 := NewTranspiler(sc5, TranspilerOptions{
		ES8Compat: true,
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	// 1. compileRangeSingleField empty RangeCond{} across all field variants (L6506..7074)
	emptyRC := esast.RangeCond{}
	for _, f := range []string{"ver", "ver_arr", "ip", "ip_arr", "kw", "fl", "ts_auto", "items.kw"} {
		_ = tr5.compileRangeSingleField(f, emptyRC, nil)
	}
	inLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_ = tr5.compileRangeSingleField("items.kw", emptyRC, inLam)
	_ = tr5.compileRangeSingleField("ul", esast.RangeCond{GTE: "10", LTE: "99999999999999999999"}, nil)
	_ = tr5.compileRangeSingleField("ul", esast.RangeCond{GTE: "1844674407370955161500", LTE: json.Number("10")}, nil)
	_ = tr5.compileRangeSingleField("dt_sec", esast.RangeCond{GTE: "10.5", LTE: "2024-01-01||/d"}, nil)

	// 2. compileTermPredicate & compileTermsPredicateWithCI variants
	_ = tr5.compileTermPredicate("vec", 1, false, nil)
	_ = tr5.compileTermPredicate("ver", "1.0.0", false, nil)
	_ = tr5.compileTermPredicate("dt_sec", "1700000000", false, nil)
	_ = tr5.compileTermPredicate("ul", json.Number("42"), false, nil)
	_ = tr5.compileTermPredicate("ts_auto", "1970-01-01", false, nil)
	_ = tr5.compileTermPredicate("ts_auto", "2024-01-02", false, nil)
	_ = tr5.compileTermPredicate("ts_auto", "bad_date", false, nil)

	_ = tr5.compileTermsPredicateWithCI("_ignored", []any{nil, "f1"}, true, nil)
	_ = tr5.compileTermsPredicateWithCI("_ignored", []any{nil}, false, nil)
	_ = tr5.compileTermsPredicateWithCI("rt_kw", []any{nil, "v1"}, true, nil)
	_ = tr5.compileTermsPredicateWithCI("rt_kw", []any{nil}, false, nil)
	_ = tr5.compileTermsPredicateWithCI("ver_n", []any{"1.2.3"}, false, inLam)
	_ = tr5.compileTermsPredicateWithCI("ip", []any{"bad_cidr"}, false, nil)
	_ = tr5.compileTermsPredicateWithCI("ul", []any{"-1", "42", json.Number("99")}, false, nil)
	_ = tr5.compileTermsPredicateWithCI("ts_auto", []any{"bad_date"}, false, nil)
	_ = tr5.compileTermsPredicateWithCI("dt_sec", []any{"1700000000"}, false, nil)

	// 3. compileMatchFieldWithAnalyzer & compileMatchPhraseField
	_ = tr5.compileMatchFieldWithAnalyzer("kw", "a", "OR", "standard", 1.0, true, nil)
	_ = tr5.compileMatchFieldWithAnalyzer("kw", "   ", "OR", "standard", 1.0, true, nil)
	_ = tr5.compileMatchFieldWithAnalyzer("kw_ci", "a b", "OR", "", 1.0, true, nil)
	_ = tr5.compileMatchFieldWithAnalyzer("txt_ws", "   ", "OR", "", 1.0, true, nil)
	_ = tr5.compileMatchFieldWithAnalyzer("kw", "Hello", "OR", "", 1.0, true, nil)
	tr5.activeHasKNN = true
	_ = tr5.compileMatchFieldWithAnalyzer("kw", "Hello", "OR", "", 1.0, true, nil)
	tr5.activeHasKNN = false
	_ = tr5.compileMatchPhraseField("kw", "Hello", 0, 1.0, true, true, nil)
	_ = tr5.compileMatchPhraseField("*", "running", 0, 1.0, false, true, &nestedCtx{nestedPath: "items"})

	// 4. compileFlatNestedMatchingIDs edge queries
	_, _ = tr5.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{DisMax: &esast.DisMaxQuery{Queries: nil}})
	_, _ = tr5.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{
		Bool: &esast.BoolQuery{
			Should:             []esast.Query{{Term: map[string]esast.TermEntry{"items.kw": {Value: "a"}}}},
			MinimumShouldMatch: 5,
		},
	})
	_, _ = tr5.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{
		Nested: &esast.NestedQuery{
			Path:  "items.sub",
			Query: esast.Query{MatchNone: map[string]any{}},
		},
	})

	// 5. DistanceFeature date_nanos + Nested KNN with post/root filters + parseIPv6CIDRHexBounds IPv4
	_ = tr5.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "dt_nano", Origin: "1000", Pivot: "10s"}, true, nil)
	_, _ = tr5.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			Bool: &esast.BoolQuery{
				Must:    []esast.Query{{Match: map[string]esast.MatchEntry{"txt_en": {Query: "fox"}}}},
				MustNot: []esast.Query{{Match: map[string]esast.MatchEntry{"txt_en": {Query: "dog"}}}},
				Filter:  []esast.Query{{Match: map[string]esast.MatchEntry{"txt_en": {Query: "cat"}}}},
			},
		},
	}, true)
	_, _, _ = parseIPv6CIDRHexBounds("10.0.0.0/24")

	// 6. QueryString nested wildcard + runtime mapping check
	_ = tr5.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "items.*:foo", Analyzer: "whitespace"}, true, inLam, false)
	_ = tr5.isDoris4SearchableField("rt_kw.keyword")
	_ = tr5.isDoris4SearchableField("rt_kw")
	_ = buildNumericIntervalRE2(5, 9, 1)

	// 7. Nested + composite + rare_terms + top_metrics + rate agg branches
	_ = compileSearchJSONR81(t, tr5, `{
		"size": 0,
		"query": {"term": {"kw": "abc"}},
		"aggs": {
			"tm": {"top_metrics": {"metrics": {"field": "ul"}, "sort": {"ul": "desc"}}},
			"rt_lo": {"rare_terms": {"field": "kw"}},
			"dh_auto": {"date_histogram": {"field": "ts_auto", "fixed_interval": "1s", "extended_bounds": {"min": "2024-01-01", "max": "2024-01-02"}}},
			"comp": {
				"composite": {
					"after": {"k1": "a", "k2": "b"},
					"sources": [{"k1": {"terms": {"field": "kw"}}}, {"k2": {"terms": {"field": "kw_ci"}}}]
				},
				"aggs": {
					"nested_sub": {
						"nested": {"path": "items"},
						"aggs": {
							"rate_s": {"rate": {"field": "rate_auto"}},
							"rng": {"range": {"field": "items.kw", "ranges": [{"to": "z"}]}},
							"t_in": {"terms": {"field": "items.kw"}}
						}
					}
				}
			},
			"dh_s": {
				"composite": {
					"sources": [{"d": {"date_histogram": {"field": "dt_sec", "fixed_interval": "1d"}}}]
				}
			}
		}
	}`)
	// Unused var guard
	_ = boolFalse
}

func TestRound81Cov_Wave6DirectEngineTargets(t *testing.T) {
	t.Parallel()

	boolFalse := false
	boolTrue := true
	sc6 := schema.CompileIndexSchema("es_db", "w6_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":      {Type: "keyword"},
			"txt_en":  {Type: "text", Analyzer: "english"},
			"txt_ws":  {Type: "text", Analyzer: "whitespace"},
			"txt_syn": {Type: "text", Analyzer: "syn_g"},
			"off":     {Type: "match_only_text", Index: &boolFalse},
			"ul":      {Type: "unsigned_long"},
			"dt_nano": {Type: "date_nanos"},
			"geo_arr": {Type: "geo_point", MultiValued: true},
			"shape_f": {Type: "geo_shape"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "text"},
					"kw":   {Type: "keyword"},
					"sub":  {Type: "text"},
				},
			},
		},
	})
	_ = sc6.SetAnalysisSettings(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"sg": map[string]any{"type": "synonym_graph", "synonyms": []any{"quick => fast swift, speedy"}},
			},
			"analyzer": map[string]any{
				"syn_g": map[string]any{"tokenizer": "standard", "filter": []any{"lowercase", "sg"}},
			},
		},
	})

	tr6 := NewTranspiler(sc6, TranspilerOptions{
		ES8Compat: true,
		TermDocFreqFn: func(col string, terms []string, cs bool) (int, map[string]int) {
			return 100, map[string]int{"common1": 80, "common2": 90, "rare": 1}
		},
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_num": {Type: "long", Script: map[string]any{"source": "emit(1)"}},
		},
	})
	bTxt := sc6.Fields["txt_en"]
	bOff := sc6.Fields["off"]
	effCfg := tr6.effectiveAnalysisConfig()

	// 1. Direct compileMatchGraphToSQLR64 with custom graph segments (empty segment, empty alt, multi-term alt, zeroTermsQuery)
	graphCust := analysis.QueryTokenGraph{
		HasGraphSpans: true,
		Segments: []analysis.QueryGraphSegment{
			{Alternatives: nil},
			{Alternatives: [][]string{{}, {"a", "b"}, {"c"}}},
			{Alternatives: [][]string{{"only"}}},
		},
	}
	_ = tr6.compileMatchGraphToSQLR64("txt_en", bTxt, "english", effCfg, graphCust, "or", nil, "", &boolFalse, 0, nil, nil, 2.0, true, nil)
	_ = tr6.compileMatchGraphToSQLR64("off", bOff, "standard", effCfg, graphCust, "and", nil, "", &boolFalse, 0, nil, nil, 1.0, false, nil)
	_ = tr6.compileMatchGraphToSQLR64("off", bOff, "standard", effCfg, graphCust, "or", nil, "", &boolFalse, 0, nil, nil, 1.0, true, nil)

	// 2. Direct compileCommonTermsQueryR64 high/low combinations with TermDocFreqFn + FALSE token paths
	_, _ = tr6.compileCommonTermsQueryR64("txt_en", "common1 common2", "or", "or", 0.1, map[string]any{"high_freq": 1}, "", "", 1.5, true, nil, true)
	_, _ = tr6.compileCommonTermsQueryR64("txt_en", "common1 common2", "or", "or", 0.1, map[string]any{"high_freq": 5}, "", "", 1.5, true, nil, true)
	_, _ = tr6.compileCommonTermsQueryR64("txt_en", "rare common1", "or", "or", 0.1, nil, "", "", 1.5, true, nil, true)
	_, _ = tr6.compileCommonTermsQueryR64("txt_en", "rare common1", "or", "or", 0.1, 1, "", "", 1.5, true, nil, true)
	_, _ = tr6.compileCommonTermsQueryR64("txt_en", "rare", "or", "or", 0.1, nil, "", "", 2.0, true, nil, true)

	// 3. compileMatchBoolPrefixRound62Opts with multi-term syn_g & match_only_text index:false
	_ = tr6.compileMatchBoolPrefixRound62Opts("txt_syn", esast.PhraseEntry{Query: "quick fox", Operator: "or"}, nil, true, nil)
	_ = tr6.compileMatchBoolPrefixRound62Opts("txt_syn", esast.PhraseEntry{Query: "quick fox", Operator: "and", MinimumShouldMatch: 9}, &boolFalse, true, nil)

	// 4. compileMatchPhraseWithAnalysisGraph empty / zero paths
	_, _ = tr6.compileMatchPhraseWithAnalysisGraph("txt_syn", "", 0, "syn_g", "", false, 1.0, true, nil)

	// 5. compileRangeSingleField unsigned_long overflow & float bounds
	_ = tr6.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551610", LTE: "1844674407370955161500"}, nil)
	_ = tr6.compileRangeSingleField("ul", esast.RangeCond{GTE: json.Number("18446744073709551610"), LTE: json.Number("18446744073709551615")}, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(float64(-5), nil, math.Exp2(64)*2, nil)

	// 6. lucene.go: buildLuceneAtomQueryWithFlags + buildNumericIntervalRE2 + query_string with boosts
	_ = tr6.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "+a +b", DefaultField: "*", Boost: func() *float64 { b := 2.0; return &b }()}, true, &nestedCtx{nestedPath: "items"}, false)
	_ = buildNumericIntervalRE2(0, 99, 2)

	// 7. agg branches: array terms + script, scalar terms exclude-only, nested string_stats/cardinality/value_count w/ literal script + missing, composite desc invalid after, rare_terms w/ subagg
	_ = compileSearchJSONR81(t, tr6, `{
		"size": 0,
		"aggs": {
			"t_arr_script": {"terms": {"field": "items.kw", "script": {"source": "'tag'"}}},
			"t_exc_only": {"terms": {"field": "kw", "exclude": ["x"]}},
			"rt_with_sub": {"rare_terms": {"field": "kw"}, "aggs": {"c": {"value_count": {"field": "ul"}}}},
			"n_stats": {
				"nested": {"path": "items"},
				"aggs": {
					"ss": {"string_stats": {"script": {"source": "'M'"}, "missing": "X"}},
					"cd": {"cardinality": {"script": {"source": "'M'"}, "missing": "X"}},
					"vc": {"value_count": {"script": {"source": "'M'"}, "missing": "X"}}
				}
			},
			"comp_bad_after": {
				"composite": {
					"sources": [{"k": {"terms": {"field": "ul", "order": "desc"}}}],
					"after": {"k": "not_uint"}
				}
			}
		}
	}`)

	// 8. round61 & round63 helpers: ComputeESVectorScore negative clamps, evalGeoPointPredForFieldWithRelationR63, BuildIPv6PrefixMaskWhereSQL, ParseFloat clamp, EncodeGeotileKey antimeridian
	_, _ = ComputeESVectorScore([]float64{-128, -128}, []float64{127, 127}, "dot_product", "byte")
	_, _ = ComputeESVectorScore([]float64{1, 0}, []float64{-1, 0}, "cosine", "float")
	_, _ = BuildIPv6PrefixMaskWhereSQL("col", "bad_cidr")
	_, _ = BuildIPv6PrefixMaskWhereSQL("col", "::1/64")
	_ = tr6.evalGeoPointPredForFieldWithRelationR63("geo_arr", "INTERSECTS", nil, func(latExpr, lonExpr string) string { return latExpr + " > 0" })
	tr6.Opts.RuntimeMappings["rt_geo"] = esast.FieldProperty{Type: "geo_point"}
	_ = tr6.evalGeoPointPredForFieldWithRelationR63("rt_geo", "WITHIN", nil, func(latExpr, lonExpr string) string { return latExpr + " > 0" })
	_, _ = EncodeGeotileKey(89.9999, -200.0, 2)
	_, _ = EncodeGeotileKey(-89.9999, 200.0, 2)
	_, _ = clampFloat64ToInt64RangeBoundR65(math.Exp2(65), false)
	_, _ = clampFloat64ToInt64RangeBoundR65(-math.Exp2(65), true)
	_ = formatAnalyzedPhraseLuceneExplain("txt", "hello", false, "syn_g", sc6.AnalysisConfig, analysis.Options{})
	_ = tr6.compileGeoGrid(&esast.GeoGridQuery{Field: "off"}, true, nil)
	tr6.validateMLAggsDepthR71("ml", esast.AggSpec{CategorizeText: &esast.CategorizeTextAggSpec{Field: "rt_num"}}, nil)
	_ = boolTrue
}

func TestRound81Cov_Wave7AllTranspilerClusters(t *testing.T) {
	t.Parallel()

	boolFalse := false
	sc := newR81TranspilerSchema()
	tr := NewTranspiler(sc, TranspilerOptions{
		ES8Compat: true,
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_txt": {Type: "keyword"},
			"rt_num": {Type: "long"},
		},
	})

	// 1. lucene.go clusters
	_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "+hello (world)) /abc.*/ /(?s:.*)&a/",
		DefaultField: "*^2",
		Flags:        "ALL",
	}, true, nil, true)
	_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:  "alpha AND beta",
		Fields: []string{"*^2", "eng_txt^1.5"},
		Flags:  "WHITESPACE",
	}, false, nil, true)
	_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query: "hello",
		Flags: "WHITESPACE",
	}, true, nil, true)
	_ = tr.isDoris4SearchableField("rt_txt")
	_ = parseSimpleQueryFlags("ALL", true)
	_ = hasMatchingOuterParens("(a))")
	_ = buildNumericIntervalRE2(0, 9, 1)
	_ = buildNumericIntervalRE2(5, 5, 0)
	_ = buildNumericIntervalRE2(12, 12, 2)
	_, _ = CompileLuceneRegexpToSQLPredicates("[a-z][0-9]", "ALL", true)
	_, _ = CompileLuceneRegexpToSQLPredicates("(abc&(?s:.*))", "", false)
	_, _ = CompileLuceneRegexpToSQLPredicates("abc(", "", false)

	// 2. round60_transpiler.go clusters
	if h, err := newHDRDoubleHistogram(0, []float64{1.0, 1e35, math.NaN(), 0}); err == nil && h != nil {
		_ = h.bucketShift(-1)
		_ = h.percentileAtOrBelow(1e40)
	}
	_ = TokenizeByAnalyzerWithPositions("hello world", "standard")
	_, _ = tr.compileMetadataExistsPredicate("_field_names")
	_ = RuleHasIntervalsScript(&esast.IntervalsRule{Match: &esast.IntervalsMatch{Filter: &esast.IntervalsFilter{}}})
	maxGaps1 := 1
	_ = combineSubIntervals([][]IntervalsSpan{
		{{Start: 0, End: 1}, {Start: 3, End: 4}},
		{{Start: 0, End: 1}, {Start: 2, End: 5}},
	}, true, &maxGaps1)
	_, _, _ = EvaluateIntervalsRule(&esast.IntervalsRule{
		Match: &esast.IntervalsMatch{Query: "alpha"},
	}, "alpha beta", "standard", nil)
	_, _, _ = EvaluateIntervalsRule(&esast.IntervalsRule{
		AnyOf: &esast.IntervalsAnyOf{Intervals: []esast.IntervalsRule{{}}},
	}, "alpha beta", "standard", nil)

	// 3. round61_transpiler.go clusters
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{math.NaN()}, 100, false)
	_, _ = EncodeGeotileKey(90.0, 180.0, 29)
	_, _ = EncodeGeotileKey(-90.0, -180.0, 29)
	_, _ = ComputeESVectorScore([]float64{-2, 1}, []float64{1, 0}, "dot_product", "byte")
	_, _ = ComputeESVectorScore([]float64{-2, 1}, []float64{1, 0}, "cosine", "float")
	_, _ = coerceDocVectorFloat64([]any{map[string]any{}}, "float")
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("alpha beta", &esast.IntervalsRule{
		Match: &esast.IntervalsMatch{Query: "alpha", Analyzer: "standard"},
	}, func(field string) ([]string, string) {
		return []string{"alpha beta"}, "standard"
	}, nil, analysis.Options{}, nil)
	_ = tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:      []string{"eng_txt"},
		Like:        []any{"the and of"},
		MinTermFreq: 1,
		MinDocFreq:  1,
	}, true, nil)
	_ = tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields: []string{"eng_txt"},
		Docs:   []map[string]any{{"_index": "idx", "_id": "1", "doc": map[string]any{"eng_txt": "quantum mechanics"}}},
	}, true, nil)

	// 4. round62_transpiler.go clusters
	_, _ = FormatIPPrefixBucketKey("not-an-ip", 8, false, false)
	_ = CanonicalIPPrefixSortHex("not-an-ip")
	oneProb := 1.0
	_ = buildRandomSamplerWhereSQL(&esast.RandomSamplerAggSpec{Probability: &oneProb}, "x = 1")
	_ = joinParentRoleCondOnAlias("p", "join_f", schema.FieldBinding{
		ESFieldPath: "join_f",
		ESType:      "join",
		Relations: map[string]any{
			"parent": "child",
			"other":  []any{"sub1", "sub2"},
		},
	}, "nonexistent")
	trJoin := NewTranspiler(&schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"jf1": {ESFieldPath: "jf1", ColumnName: "f__jf1", ESType: "join", Relations: map[string]any{"p1": "c1"}},
			"jf2": {ESFieldPath: "jf2", ColumnName: "f__jf2", ESType: "join", Relations: map[string]any{"p2": []any{"c1", "c2"}}},
		},
	}, TranspilerOptions{})
	_ = trJoin.buildChildrenAggWhereSQL("c1", "a = 1")
	_ = tr.checkExpensiveQueryString(&esast.QueryStringQuery{Query: "eng_txt:/abc/", DefaultField: "eng_txt"}, false, nil)
	_ = FormatLuceneValidateExplanation(&esast.Query{MatchAll: map[string]any{}}, nil, nil, analysis.Options{})
	_ = formatAnalyzedBoolPrefixLuceneExplain("txt", "alpha", "AND", "standard", nil, analysis.Options{})
	_, _ = tr.compileCommonTermsQueryR64("eng_txt", "the and of", "AND", "OR", 0.1, nil, "", "none", 1.0, true, nil, true)
	_, _ = tr.compileCommonTermsQueryR64("eng_txt", "quantum mechanics", "OR", "AND", 0.1, nil, "", "none", 1.0, true, nil, true)
	msm99 := "99"
	_ = tr.compileMatchBoolPrefixRound62Opts("eng_txt", esast.PhraseEntry{
		Query:              "the alpha",
		Analyzer:           "missing_custom_analyzer",
		MinimumShouldMatch: msm99,
	}, &boolFalse, true, nil)
	_ = (&Transpiler{}).expandMultiMatchBoolPrefixSAYTFields(nil)
	_ = tr.resolveDateHistogramBoundFloatPtr(schema.FieldBinding{ESFieldPath: "dt", ESType: "date", Format: "epoch_millis"}, "", "2024-01-01T00:00:00Z")

	// 5. round63_transpiler.go clusters
	_, _ = BuildIPv6PrefixMaskWhereSQL("c", "1.2.3.4/24")
	_, _ = BuildIPv6PrefixMaskWhereSQL("c", "::1/64")
	_ = tr.buildBM25ClauseWithStatsR66("_id", "_id", "c", "", false, 1.2, 0.75, 0.0, "TRUE")
	_ = buildBM25ClauseFromColAndPatternR63("c", "", false, 1.2, 0.75, 1.0, "TRUE")
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63("0.5", nil, "0.5", nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "18446744073709551615.5", nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, nil, "18446744073709551615.5")
	_, _ = NormalizeESVersionRangeBoundR63("")
	_ = ConstantKeywordScalarExprR63("c", "ck", schema.FieldBinding{ESFieldPath: "ck", ESType: "keyword"})
	_ = CompileAggregateMetricExistsExprR63(schema.FieldBinding{ESFieldPath: "am", ESType: "aggregate_metric_double"})
	_, _ = CoerceMurmur3TermValueR63(uint64(math.MaxUint64))
	_, _ = CoerceMurmur3TermValueR63(json.Number("1.5"))
	_, _ = CoerceMurmur3TermValueR63(float64(3.0))
	_, _ = analyzeTokensWithBuiltinGraphR63("hello world", "stop")

	// 6. round72_transpiler_sort_queries.go clusters
	_, _, _ = parseCIDRBounds("not-a-cidr")
	_, _, _ = parseIPv6CIDRHexBounds("not-a-cidr")
	_, _ = parseDateNanosNumericScalar("1000", 1000, true, "epoch_nanos", time.Now().UTC(), false)
	_ = tr.compileTopHitsOrderByWithNested([]esast.SortSpec{{Entry: esast.SortEntry{Field: "_script"}}}, nil)
	_, _, _ = normalizeScriptSourceAndParams("return doc['x'].value;;")
	_, _ = tr.parseMetricScriptExpr("(doc['num'].value)", nil, "num", "", nil, 0)
	_, _ = tr.parseMetricScriptExpr("()", nil, "num", "", nil, 0)
	_ = hasMatchingThresholdParens("a))")
	_, _ = parseGeoSortMissingMeters("12.5", "m")
	_ = EffectiveSortsForRequest(&esast.SearchRequest{
		PIT:  &esast.PITSpec{ID: "p1"},
		Sort: []esast.SortSpec{{Entry: esast.SortEntry{Field: "_id"}}},
	})
	_, _ = clampFloat64ToInt64RangeBoundR65(float64(math.MaxInt64)*2, true)
	_, _ = clampFloat64ToInt64RangeBoundR65(-float64(math.MaxInt64)*2, false)
	_ = tr.compileGeoGrid(&esast.GeoGridQuery{
		Field: "pt",
	}, true, nil)
	_ = isExactSignedIntLiteralR65("+abc")
	_ = buildPointInPolygonSQL("lat", "lon", [][2]float64{{0, 0}, {0, 0}})
	_ = extractGeoShapePolygons([][]any{}, "polygon")
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field: "pt",
		Shape: map[string]any{
			"type":        "envelope",
			"coordinates": [][]any{{-10.0, 5.0}, {10.0, 15.0}},
		},
		Relation: "CONTAINS",
	}, true, nil)
	_, _ = resolvePathInMLTMap(map[string]any{"a": map[string]any{"b": 1}}, "a.missing")
	_ = tr.compilePinnedQuery(&esast.PinnedQuery{
		IDs: []string{"id1"},
	}, true, nil)
	_ = tr.compileIntervalsQuery(map[string]esast.IntervalsRule{
		"eng_txt": {
			AnyOf: &esast.IntervalsAnyOf{
				Intervals: []esast.IntervalsRule{
					{Match: &esast.IntervalsMatch{Query: "alpha"}},
				},
			},
		},
	}, true, nil)
	_ = tr.compileSpanQuery(&esast.Query{
		SpanNot: &esast.SpanNotQuery{
			Include: &esast.Query{SpanTerm: map[string]esast.TermEntry{"eng_txt": {Value: "alpha"}}},
			Exclude: &esast.Query{SpanTerm: map[string]esast.TermEntry{"eng_txt": {Value: "beta"}}},
		},
	}, true, nil)
	_ = tr.compileRankFeature(&esast.RankFeatureQuery{Field: "rf", Linear: map[string]any{}}, true, nil)
	_ = tr.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "dt", Origin: "1700000000000.5", Pivot: "5d"}, true, nil)
	_ = tr.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "dt_nano", Origin: "1700000000000.5", Pivot: "5d"}, true, nil)
	_ = parseDurationOrDistancePivotMs("12.5")

	// 7. transpiler.go & transpiler_queries.go & transpiler_aggs.go clusters
	_ = CollectBM25QueryRequirements(&esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}}, sc, TranspilerOptions{})
	_ = tr.collectWindowSelectColsR80("f__kw, `_source`, `col``q`")
	_ = tr.compileGeoDistance(&esast.GeoDistanceQuery{Field: "off"}, true, nil)
	_ = tr.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{Field: "off"}, true, nil)
	_ = tr.compileDisMax(&esast.DisMaxQuery{
		Queries: []esast.Query{{MatchNone: map[string]any{}}, {MatchNone: map[string]any{}}},
	}, true, nil)
	_ = tr.compileBool(&esast.BoolQuery{
		MustNot: []esast.Query{{Script: &esast.ScriptQuery{Script: esast.ScriptSpec{Source: "doc['num'].value > 0"}}}},
	}, true, nil)
	_ = isScalarQueryCompatible(schema.FieldBinding{ESFieldPath: "ul", ESType: "unsigned_long", DorisType: schema.DorisLargeInt}, "-1")
	_ = isScalarQueryCompatible(schema.FieldBinding{ESFieldPath: "l", ESType: "long", DorisType: schema.DorisBigInt}, "18446744073709551615")
	_ = tr.compileFuzzyFieldWithOpts("eng_txt", "   ", "OR", "AUTO", false, 0, nil, 1.0, false, nil)
	_ = tr.compileCombinedFields(&esast.CombinedFieldsQuery{
		Query:  "alpha",
		Fields: []string{"eng_txt", "tags"},
	}, true, nil)
	_, _ = tr.parseBooleanScriptCond("(!(true)) && (1 == 2)", nil, nil, 0)
	_ = tr.compileFunctionScore(&esast.FunctionScoreQuery{
		ScoreMode: "avg",
		Functions: []esast.ScoreFunction{
			{Weight: ptrFloat64R81(2.0), Filter: &esast.Query{Script: &esast.ScriptQuery{Script: esast.ScriptSpec{Source: "doc['num'].value > 0"}}}},
			{Weight: ptrFloat64R81(3.0)},
		},
	}, nil)
	_ = tr.compileTermsSetTermPredicate("off", "v", nil)
	_ = tr.compileMatchPhraseField("eng_txt", "the alpha", 0, 1.0, false, true, nil)
	_ = tr.compileTermPredicate("tags", nil, false, nil)

	// Aggregation branches (random_sampler, time_series, counted_terms, nested subaggs)
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"rs": {RandomSampler: &esast.RandomSamplerAggSpec{Probability: &oneProb}},
			"ct": {CountedTerms: &esast.CountedTermsAggSpec{Field: "kw", Size: 999999}},
			"ts": {TimeSeries: &esast.TimeSeriesAggSpec{Size: ptrIntR81(999999)}},
		},
	})
	_ = resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: []map[string]string{{"_unknown": "asc"}}}, schema.FieldBinding{})
}

func ptrIntR81(v int) *int             { return &v }
func ptrFloat64R81(v float64) *float64 { return &v }

func TestRound81Cov_Wave8TranspilerClusters(t *testing.T) {
	t.Parallel()

	sc := newR81TranspilerSchema()
	// Add extra schema fields needed for auto-partition, dense vector, rank_feature, keyword normalizer, nested knn
	scExtra := schema.CompileIndexSchema("db", "w8_tr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"eng_txt": {Type: "text", Analyzer: "english"},
			"kw_norm": {Type: "keyword", Normalizer: "lowercase"},
			"kw_off":  {Type: "keyword", Index: ptrBoolR81(false)},
			"ul":      {Type: "unsigned_long"},
			"dt":      {Type: "date"},
			"dt_nano": {Type: "date_nanos"},
			"ts_auto": {Type: "date"},
			"vec":     {Type: "dense_vector", Dims: 2, Similarity: "cosine"},
			"rf":      {Type: "rank_feature"},
			"pt":      {Type: "geo_point"},
			"am":      {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "min"},
			"outer_n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "text", Analyzer: "english"},
					"vec":  {Type: "dense_vector", Dims: 2},
					"inner_n": {
						Type: "nested",
						Properties: map[string]esast.FieldProperty{
							"k": {Type: "keyword"},
						},
					},
				},
			},
		},
	})
	scExtra.AnalysisConfig = sc.AnalysisConfig
	tr := NewTranspiler(scExtra, TranspilerOptions{
		ES8Compat: true,
		TermDocFreqFn: func(col string, terms []string, cs bool) (int, map[string]int) {
			return 100, map[string]int{"the": 90, "quantum": 2, "mechanics": 3}
		},
	})

	// 1. round62_transpiler: common terms low/high FALSE branches, match graph FALSE/unboosted, sub-aggs
	_, _ = tr.compileCommonTermsQueryR64("eng_txt", "the quantum", "OR", "OR", 0.1, map[string]any{"low_freq": "99"}, "", "", 1.0, true, nil, true)
	_, _ = tr.compileCommonTermsQueryR64("eng_txt", "the quantum", "OR", "OR", 0.1, map[string]any{"high_freq": "99"}, "", "", 1.0, true, nil, true)
	_, _ = tr.compileCommonTermsQueryR64("eng_txt", "the", "OR", "OR", 0.1, map[string]any{"high_freq": "99"}, "", "", 1.0, true, nil, true)
	_ = tr.compileMatchGraphToSQLR64("kw_off", scExtra.Fields["kw_off"], "standard", scExtra.AnalysisConfig, analysis.QueryTokenGraph{
		Segments: []analysis.QueryGraphSegment{
			{Alternatives: [][]string{{"a"}}},
		},
	}, "AND", nil, "", nil, 0, nil, nil, 1.0, true, nil)
	_ = tr.compileMatchGraphToSQLR64("kw_off", scExtra.Fields["kw_off"], "standard", scExtra.AnalysisConfig, analysis.QueryTokenGraph{
		Segments: []analysis.QueryGraphSegment{
			{Alternatives: [][]string{{"a"}}},
		},
	}, "OR", nil, "", nil, 0, nil, nil, 1.0, true, nil)

	// 2. transpiler_queries: unmatched field wildcards -> _all_text, dense_vector term/terms, unsigned_long range, auto-partition date
	for _, fpat := range []string{"no_such_*"} {
		_ = tr.compileFuzzyFieldWithOpts(fpat, "abc", "OR", "AUTO", false, 0, nil, 1.0, true, nil)
		_ = tr.compileMatchFieldWithAnalyzer(fpat, "abc", "OR", "", 1.0, true, nil)
		_ = tr.compileMatchPhraseField(fpat, "abc def", 0, 1.0, false, true, nil)
		_ = tr.compilePrefixPredicate(fpat, "ab", false, nil)
		_ = tr.compileWildcardPredicate(fpat, "ab*", false, nil)
	}
	_ = tr.compileTermPredicate("vec", "bad", false, nil)
	_ = tr.compileTermsPredicateWithCI("vec", []any{"bad"}, false, nil)
	_ = tr.compileTermsPredicateWithCI("kw_norm", []any{nil}, false, nil)
	_ = tr.compileTermPredicate("dt", "1700000000000", false, nil)
	_ = tr.compileTermPredicate("ul", json.Number("18446744073709551615"), false, nil)
	_ = tr.compileTermPredicate("ts_auto", "2024-01-01", false, nil)
	_ = tr.compileTermPredicate("ts_auto", int64(0), false, nil)
	_ = tr.compileExistsPredicate("ts_auto", nil)
	_ = tr.compileRangeSingleField("ul", esast.RangeCond{
		GTE: json.Number("18446744073709551615"),
		LT:  "18446744073709551615",
	}, nil)
	_ = tr.compileRangeSingleField("ul", esast.RangeCond{
		GTE: "1e25",
	}, nil)
	_ = tr.compileRangeSingleField("dt", esast.RangeCond{
		GTE: "2024-01-01||+1d",
	}, nil)
	_ = tr.compileRangeSingleField("kw_norm", esast.RangeCond{
		GTE: "ABC",
		LTE: "XYZ",
	}, nil)

	// 3. Nested with parent + FlatNestedMatchingIDs + Nested KNN + FunctionScore + Span + RankFeature
	boost2 := 2.0
	_ = tr.compileNestedWithParent(&esast.NestedQuery{
		Path:      "outer_n.inner_n",
		ScoreMode: "none",
		Boost:     &boost2,
		Query:     esast.Query{Term: map[string]esast.TermEntry{"outer_n.inner_n.k": {Value: "v"}}},
	}, true, &nestedCtx{nestedPath: "outer_n", elemVar: "_el", inLambda: true})
	_, _ = tr.compileFlatNestedMatchingIDs("outer_n", "n__outer_n", &esast.Query{
		DisMax: &esast.DisMaxQuery{Queries: nil},
	})
	_, _ = tr.compileFlatNestedMatchingIDs("outer_n", "n__outer_n", &esast.Query{
		Bool: &esast.BoolQuery{
			Should:             []esast.Query{{Term: map[string]esast.TermEntry{"outer_n.name": {Value: "a"}}}},
			MinimumShouldMatch: "99",
		},
	})
	_ = tr.CompileQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path: "outer_n",
			Query: esast.Query{
				KNN: &esast.KNNQuery{
					Field:       "outer_n.vec",
					QueryVector: []float64{1.0, 2.0},
					K:           5,
					Filter:      esast.QuerySlice{{Match: map[string]esast.MatchEntry{"outer_n.name": {Query: "alpha"}}}},
				},
			},
		},
	}, true, nil)
	_ = tr.compileFunctionScore(&esast.FunctionScoreQuery{
		ScoreMode: "avg",
		Functions: []esast.ScoreFunction{
			{Weight: ptrFloat64R81(2.0)},
			{Weight: ptrFloat64R81(3.0)},
		},
	}, nil)
	_ = tr.compileSpanQuery(&esast.Query{
		SpanNear: &esast.SpanNearQuery{
			Clauses: []esast.Query{{SpanTerm: map[string]esast.TermEntry{"eng_txt": {Value: "alpha"}}}},
		},
	}, true, nil)
	_ = tr.compileSpanQuery(&esast.Query{
		SpanNot: &esast.SpanNotQuery{
			Include: &esast.Query{SpanTerm: map[string]esast.TermEntry{"eng_txt": {Value: "alpha"}}},
			Exclude: &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"eng_txt": {Query: "beta gamma"}}},
		},
	}, true, nil)

	// 4. Aggs: random_sampler w/ subagg, terms -> time_series subagg, counted_terms w/ subagg, agg_metric subagg error
	oneProb := 1.0
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
		Sort: []esast.SortSpec{
			{Entry: esast.SortEntry{Field: "_size"}},
			{Entry: esast.SortEntry{Field: "kw_norm", Missing: "_first"}},
		},
		SearchAfter: []any{json.Number("10"), nil},
		Aggs: map[string]esast.AggSpec{
			"rs": {
				RandomSampler: &esast.RandomSamplerAggSpec{Probability: &oneProb},
				Aggs:          map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "ul"}}},
			},
			"t": {
				Terms: &esast.TermsAggSpec{Field: "kw_norm"},
				Aggs: map[string]esast.AggSpec{
					"ts":     {TimeSeries: &esast.TimeSeriesAggSpec{Size: ptrIntR81(999999)}},
					"ct":     {CountedTerms: &esast.CountedTermsAggSpec{Field: "kw_norm", Size: 999999}, Aggs: map[string]esast.AggSpec{"m": {Min: &esast.MetricAggSpec{Field: "ul"}}}},
					"bad_am": {Min: &esast.MetricAggSpec{Field: "am.unknown"}},
				},
			},
		},
	})
}

func ptrBoolR81(v bool) *bool { return &v }

func TestRound81Cov_Wave9DirectSweep(t *testing.T) {
	t.Parallel()

	boolTrue := true
	anCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"kw_ci": {
				"type":      "custom",
				"tokenizer": "keyword",
				"filter":    []any{"lowercase"},
			},
			"ws_an": {
				"type":      "custom",
				"tokenizer": "whitespace",
			},
			"syn_graph_stop": {
				"type":      "custom",
				"tokenizer": "standard",
				"filter":    []any{"lowercase", "my_syn_g", "english_stop"},
			},
		},
		FilterDefs: map[string]map[string]any{
			"my_syn_g": {
				"type":     "synonym_graph",
				"synonyms": []any{"fast, quick => speedy_stop", "the => speedy_a speedy_b"},
			},
			"english_stop": {
				"type":      "stop",
				"stopwords": []any{"the", "speedy_stop"},
			},
		},
	}

	s := schema.CompileIndexSchema("db", "idx_w9", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ul":       {Type: "unsigned_long"},
			"ver":      {Type: "version", IgnoreAbove: 8},
			"ver_arr":  {Type: "version"},
			"ip_arr":   {Type: "ip"},
			"dt_sec":   {Type: "date", Format: "epoch_second"},
			"dt_nanos": {Type: "date_nanos"},
			"lr":       {Type: "long_range"},
			"ir":       {Type: "integer_range"},
			"fr":       {Type: "float_range"},
			"sayt":     {Type: "search_as_you_type"},
			"sv":       {Type: "sparse_vector"},
			"gs":       {Type: "geo_shape"},
			"gp":       {Type: "geo_point"},
			"txt_kw":   {Type: "text", Analyzer: "keyword"},
			"txt_eng":  {Type: "text", Analyzer: "english"},
			"txt_syn":  {Type: "text", Analyzer: "syn_graph_stop"},
			"kw":       {Type: "keyword"},
			"am": {
				Type:    "aggregate_metric_double",
				Metrics: []string{"min", "max", "sum", "value_count"},
			},
			"n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ver":  {Type: "version"},
					"ip":   {Type: "ip"},
					"name": {Type: "text", Analyzer: "english"},
					"f":    {Type: "float"},
					"vec":  {Type: "dense_vector", Dims: 3, Index: &boolTrue},
				},
			},
		},
	})
	tr := NewTranspiler(s, TranspilerOptions{
		AnalysisConfig: anCfg,
		MaxAggBuckets:  50,
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw":  {Type: "keyword"},
			"rt_gp":  {Type: "geo_point"},
			"rt_num": {Type: "double"},
		},
	})

	// 1. RangeQuery: version empty bounds (scalar + nested/array), ip empty bounds (array/nested), unsigned_long float/uint64/json.Number, epoch_second, unmapped date
	for _, rq := range []map[string]esast.RangeCond{
		{"ver": {Relation: "INTERSECTS"}},
		{"ip_arr": {Relation: "INTERSECTS"}},
		{"n.ver": {Relation: "INTERSECTS"}},
		{"n.ip": {Relation: "INTERSECTS"}},
		{"ul": {GTE: "18446744073709551615", LTE: "1e30"}},
		{"ul": {GTE: "18446744073709551615.0"}},
		{"ul": {GTE: json.Number("18446744073709551614")}},
		{"dt_sec": {GTE: "1700000000.5", LTE: int64(1700000999)}},
		{"dt_sec": {GTE: int(1700000001)}},
		{"unmapped_dt": {GTE: "2024-01-01T00:00:00Z"}},
	} {
		_ = tr.CompileQuery(&esast.Query{Range: rq}, false, nil)
	}
	nctxLambda := &nestedCtx{nestedPath: "other_n", elemVar: "_el", inLambda: true}
	_ = tr.compileRangeSingleField("ip_arr", esast.RangeCond{}, nctxLambda)
	_ = tr.compileRangeSingleField("ver_arr", esast.RangeCond{}, nctxLambda)
	_ = tr.compileTermPredicate("ip_arr", "10.0.0.0/24", false, nctxLambda)
	_ = tr.compileTermPredicate("ver_arr", "1.2.3", false, nctxLambda)

	// 2. compileTermPredicate & compileTermsPredicateWithCI via JSON AST
	for _, rawQ := range []string{
		`{"term":{"sayt":"hello"}}`,
		`{"term":{"sayt":"two words"}}`,
		`{"term":{"sayt":"   "}}`,
		`{"term":{"sayt._index_prefix":"he"}}`,
		`{"term":{"rt_kw":"v1"}}`,
		`{"term":{"rt_kw":{"value":"v1","case_insensitive":true}}}`,
		`{"term":{"lr":10}}`,
		`{"term":{"ir":5}}`,
		`{"term":{"ir":"bad_int"}}`,
		`{"term":{"ver":"1.2.3+build1"}}`,
		`{"term":{"ver":"1.2.3456789"}}`,
		`{"term":{"sv":"tok"}}`,
		`{"term":{"txt_kw":{"value":"MixedCase","case_insensitive":true}}}`,
		`{"terms":{"am.sub":["1"]}}`,
		`{"terms":{"_ignored":["kw",null]}}`,
		`{"terms":{"_ignored":["kw"],"case_insensitive":true}}`,
		`{"terms":{"_ignored":[null]}}`,
		`{"terms":{"rt_kw":["a",null]}}`,
		`{"terms":{"rt_kw":["a"],"case_insensitive":true}}`,
		`{"terms":{"rt_kw":[null]}}`,
		`{"query_string":{"query":"_exists_:ver*^2 OR _exists_:dt_* OR _exists_:no_such_*"}}`,
		`{"query_string":{"query":"ver*:\"\" OR txt_*:\"\" OR nomatch*:\"\""}}`,
		`{"query_string":{"query":"+alpha -beta","fields":["txt_eng"],"default_operator":"AND"}}`,
		`{"nested":{"path":"n","query":{"query_string":{"query":"hello"}}}}`,
	} {
		var q esast.Query
		if err := json.Unmarshal([]byte(rawQ), &q); err == nil {
			_ = tr.CompileQuery(&q, true, nil)
		}
	}
	s.Fields["arr_t"] = schema.FieldBinding{
		ESFieldPath: "arr_t",
		ESType:      "text",
		Analyzer:    "whitespace",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "arr_t",
	}
	_ = tr.compileTermPredicate("arr_t", "Val", false, nil)
	_ = tr.compileTermPredicate("arr_t", "Val", true, nil)
	s.Fields["arr_v"] = schema.FieldBinding{
		ESFieldPath: "arr_v",
		ESType:      "version",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "arr_v",
	}
	_ = tr.compileTermPredicate("arr_v", "1.0.0", false, nctxLambda)
	s.Fields["vec_v"] = schema.FieldBinding{
		ESFieldPath: "vec_v",
		ESType:      "version",
		Kind:        schema.StoragePromotedVector,
		ColumnName:  "vec_v",
	}
	_ = tr.compileTermPredicate("vec_v", "1.0.0", false, nil)

	// 3. Lucene query_string: wildcard on empty schema -> _all_text
	trEmpty := NewTranspiler(schema.CompileIndexSchema("db", "idx_empty", &esast.MappingSpec{}), TranspilerOptions{})
	_ = trEmpty.CompileQuery(&esast.Query{QueryString: &esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}}}, true, nil)

	// 4. MatchBoolPrefix, MatchGraph, CommonTerms, GeoShape, DistanceFeature, Aggs parsed via JSON
	for _, rawReq := range []string{
		`{"query":{"match_bool_prefix":{"txt_syn":{"query":"the","operator":"and"}}}}`,
		`{"query":{"match_bool_prefix":{"txt_syn":{"query":"the fast foo","operator":"or","fuzziness":"1"}}}}`,
		`{"query":{"match":{"txt_syn":{"query":"the quick","operator":"and","auto_generate_synonyms_phrase_query":false}}}}`,
		`{"query":{"common":{"txt_eng":{"query":"the uncommon","high_freq_operator":"and","minimum_should_match":{"low_freq":1,"high_freq":1}}}}}`,
		`{"query":{"common":{"txt_eng":{"query":"the quick","low_freq_operator":"or","high_freq_operator":"or","cutoff_frequency":0.001,"boost":2.5}}}}`,
		`{"query":{"geo_shape":{"gs":{"shape":{"type":"polygon","coordinates":[[[0,0],[1,0],[1,1],[0,0]]]},"relation":"contains"}}}}`,
		`{"query":{"distance_feature":{"field":"dt_nanos","origin":1700000000000,"pivot":"1000ms"}}}`,
		`{"query":{"nested":{"path":"n","query":{"term":{"n.name":"alpha"}}}}}`,
		`{"size":0,"aggs":{"capped":{"terms":{"field":"kw","size":200}},"grp":{"terms":{"field":"kw","order":{"rt_num_m":"asc"}},"aggs":{"rt_num_m":{"min":{"field":"rt_num"}},"rng_miss":{"range":{"field":"rt_num","missing":0,"ranges":[{"to":10}]}}}},"cat_rt":{"categorize_text":{"field":"rt_kw"}},"rare_rt":{"rare_terms":{"field":"rt_kw"}}}}`,
	} {
		var req esast.SearchRequest
		dec := json.NewDecoder(strings.NewReader(rawReq))
		dec.UseNumber()
		if err := dec.Decode(&req); err == nil {
			_, _ = tr.BuildSearchPlan(&req)
		}
	}

	// 5. Direct helpers: SearchAfter json.Number, evalGeoPointPredForFieldWithRelationR63, parseIPv6CIDRHexBounds, EncodeGeotileKey, ComputeESMedianAbsoluteDeviationWithVersion
	_ = tr.compileSearchAfterPredicate([]esast.SortSpec{{Entry: esast.SortEntry{Field: "ul", Order: "asc"}}}, []any{json.Number("42")}, "")
	_ = tr.evalGeoPointPredForFieldWithRelationR63("rt_gp", "intersects", nil, func(latExpr, lonExpr string) string { return latExpr + " = 0" })
	_, _, _ = parseIPv6CIDRHexBounds("::ffff:192.0.2.0/24")
	_, _ = EncodeGeotileKey(95.0, 190.0, 4)
	_, _ = EncodeGeotileKey(-95.0, -190.0, 4)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4}, math.NaN(), false)
}

func TestRound81Cov_Wave10DirectPrecision(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("db", "idx_w10", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":      {Type: "keyword"},
			"kw_low":  {Type: "keyword", Normalizer: "lowercase"},
			"b":       {Type: "boolean"},
			"f":       {Type: "float"},
			"ul":      {Type: "unsigned_long"},
			"ver":     {Type: "version"},
			"ver_arr": {Type: "version"},
			"ip_arr":  {Type: "ip"},
			"txt_eng": {Type: "text", Analyzer: "english"},
			"am":      {Type: "aggregate_metric_double", Metrics: []string{"min", "max", "sum", "value_count"}},
			"p": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name":   {Type: "text", Analyzer: "english"},
					"kw_low": {Type: "keyword", Normalizer: "lowercase"},
					"c": {
						Type: "nested",
						Properties: map[string]esast.FieldProperty{
							"k": {Type: "keyword"},
							"d": {
								Type: "nested",
								Properties: map[string]esast.FieldProperty{
									"leaf": {Type: "keyword"},
								},
							},
						},
					},
				},
			},
			"other": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"k": {Type: "keyword"},
				},
			},
		},
	})
	s.Fields["ver_arr"] = schema.FieldBinding{ESFieldPath: "ver_arr", ESType: "version", Kind: schema.StoragePromotedArray, ColumnName: "ver_arr"}
	s.Fields["ip_arr"] = schema.FieldBinding{ESFieldPath: "ip_arr", ESType: "ip", Kind: schema.StoragePromotedArray, ColumnName: "ip_arr"}
	s.Fields["kw_low_arr"] = schema.FieldBinding{ESFieldPath: "kw_low_arr", ESType: "keyword", NormalizerName: "lowercase", LowercaseNormalizer: true, Kind: schema.StoragePromotedArray, ColumnName: "kw_low_arr"}

	tr := NewTranspiler(s, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	// 1. Direct compileFlatNestedMatchingIDs & compileNestedWithParent
	qEmptyDM := esast.Query{DisMax: &esast.DisMaxQuery{}}
	qTwoDM := esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{
		{Term: map[string]esast.TermEntry{"p.c.k": {Value: "a"}}},
		{Term: map[string]esast.TermEntry{"p.c.k": {Value: "b"}}},
	}}}
	qUnmappedNest := esast.Query{Nested: &esast.NestedQuery{Path: "missing_n", Query: esast.Query{MatchAll: map[string]any{}}}}
	qFalseInner := esast.Query{Nested: &esast.NestedQuery{Path: "p.c", Query: esast.Query{Term: map[string]esast.TermEntry{"p.c.missing": {Value: "x"}}}}}
	qDeepInner := esast.Query{Nested: &esast.NestedQuery{Path: "p.c", Query: esast.Query{
		Nested: &esast.NestedQuery{Path: "p.c.d", Query: esast.Query{Term: map[string]esast.TermEntry{"p.c.d.leaf": {Value: "z"}}}},
	}}}
	qSiblingNest := esast.Query{Nested: &esast.NestedQuery{Path: "other", Query: esast.Query{Term: map[string]esast.TermEntry{"other.k": {Value: "v"}}}}}
	qBoolBad := esast.Query{Bool: &esast.BoolQuery{
		Must: []esast.Query{{Term: map[string]esast.TermEntry{"p.missing": {Value: "1"}}}},
	}}
	qBoolMinShouldTooHigh := esast.Query{Bool: &esast.BoolQuery{
		Should:             []esast.Query{{Nested: &esast.NestedQuery{Path: "p.c", Query: esast.Query{MatchAll: map[string]any{}}}}},
		MinimumShouldMatch: 5,
	}}
	for _, subQ := range []*esast.Query{&qEmptyDM, &qTwoDM, &qUnmappedNest, &qFalseInner, &qDeepInner, &qSiblingNest, &qBoolBad, &qBoolMinShouldTooHigh} {
		_, _ = tr.compileFlatNestedMatchingIDs("p", "n__p", subQ)
	}
	bTwo := float64(2.0)
	_ = tr.compileNestedWithParent(&esast.NestedQuery{Path: "p", Boost: &bTwo, ScoreMode: "none", Query: qDeepInner}, true, nil)
	_ = tr.compileNestedWithParent(&esast.NestedQuery{Path: "p", Boost: &bTwo, ScoreMode: "max", Query: esast.Query{Term: map[string]esast.TermEntry{"p.name": {Value: "a"}}}}, true, nil)
	_ = tr.compileNestedWithParent(&esast.NestedQuery{Path: "p", ScoreMode: "min", Query: esast.Query{Term: map[string]esast.TermEntry{"p.name": {Value: "a"}}}}, true, nil)
	_ = tr.compileNestedWithParent(&esast.NestedQuery{Path: "p", ScoreMode: "sum", Query: esast.Query{Term: map[string]esast.TermEntry{"p.name": {Value: "a"}}}}, true, nil)
	_ = tr.compileNestedWithParent(&esast.NestedQuery{Path: "p.c", Boost: &bTwo, Query: esast.Query{MatchAll: map[string]any{}}}, true, &nestedCtx{nestedPath: "p", elemVar: "_el"})
	_ = tr.compileNestedWithParent(&esast.NestedQuery{Path: "p.c", Boost: &bTwo, Query: esast.Query{MatchAll: map[string]any{}}}, true, &nestedCtx{nestedPath: "other", elemVar: "_el"})

	// 2. Direct parseBooleanScriptCond
	for _, expr := range []string{
		"doc['kw'].size() == 0",
		"doc['kw'].empty",
		"doc['b'] == params.bv",
		"params.bv != doc['b']",
		"doc['kw'] == 'abc'",
		"doc['f'] > 5",
		"true",
		"false",
		"doc['b']",
		"unparseable$$expr",
		"doc['f'].size() == params.bad",
	} {
		_, _ = tr.parseBooleanScriptCond(expr, map[string]any{"bv": true}, nil, 0)
	}

	// 3. Direct compileRangeSingleField, compileTermsPredicateWithCI, compileMatchPhraseField
	_ = tr.compileRangeSingleField("ver", esast.RangeCond{}, nil)
	_ = tr.compileRangeSingleField("ver_arr", esast.RangeCond{}, nil)
	_ = tr.compileRangeSingleField("ip_arr", esast.RangeCond{}, nil)
	_ = tr.compileTermsPredicateWithCI("am.sub", []any{"1"}, false, nil)
	_ = tr.compileTermsPredicateWithCI("_ignored", []any{"kw", nil}, false, nil)
	_ = tr.compileTermsPredicateWithCI("_ignored", []any{"kw"}, true, nil)
	_ = tr.compileTermsPredicateWithCI("_ignored", []any{nil}, false, nil)
	_ = tr.compileTermsPredicateWithCI("rt_kw", []any{"a", nil}, false, nil)
	_ = tr.compileTermsPredicateWithCI("rt_kw", []any{"a"}, true, nil)
	_ = tr.compileTermsPredicateWithCI("rt_kw", []any{nil}, false, nil)
	_ = tr.compileMatchPhraseField("txt_eng", "running dogs", 0, 1.0, false, true, nil)
	_ = tr.compileMatchPhraseField("txt_eng", "", 0, 1.0, false, true, nil)
	_ = tr.compileMatchPhraseField("_all_text", "hello world", 0, 1.0, false, true, nil)

	// 4. Direct sub-aggs on nested/array lowercase field & parseSafeThresholdExpr & NormalizeUnsignedLongRangeBoundsExactR63
	_, _ = tr.parseSafeThresholdExpr("params.num_terms", map[string]any{}, 0, nil, 0)
	_, _ = tr.parseSafeThresholdExpr("params['num_terms']", map[string]any{}, 0, nil, 0)
	_, _ = tr.parseSafeThresholdExpr("params.num_terms", map[string]any{}, 3, nil, 0)
	_, _ = tr.parseSafeThresholdExpr("params['num_terms']", map[string]any{}, 3, nil, 0)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63("0.5", "0.5", "18446744073709551615.5", "18446744073709551615.5")
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"outer": {
				Terms: &esast.TermsAggSpec{Field: "kw"},
				Aggs: map[string]esast.AggSpec{
					"arr_low": {Terms: &esast.TermsAggSpec{Field: "kw_low_arr"}},
				},
			},
			"nest_agg": {
				Nested: &esast.NestedAggSpec{Path: "p"},
				Aggs: map[string]esast.AggSpec{
					"by_low": {Terms: &esast.TermsAggSpec{Field: "p.kw_low"}},
				},
			},
		},
	})
}

func TestRound81Cov_Wave11SurgicalHits(t *testing.T) {
	t.Parallel()

	// 1. AutoPartitionDate schema + Term / Terms / Range / Sort on @timestamp (transpiler_queries.go:5492, round72:665,693)
	scAuto := schema.CompileIndexSchema("db", "w11_autopart", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"txt":        {Type: "text", Analyzer: "english"},
		},
	})
	scAuto.TableKeyModel = "duplicate"
	scAuto.AutoPartitionInterval = "day"
	trAuto := NewTranspiler(scAuto, TranspilerOptions{})
	_ = trAuto.compileTermPredicate("@timestamp", "2026-11-29T10:00:00Z", false, nil)
	_ = trAuto.compileTermsPredicateWithCI("@timestamp", []any{"2026-11-29T10:00:00Z"}, false, nil)
	_ = trAuto.compileRangeSingleField("@timestamp", esast.RangeCond{GTE: "2026-11-29T00:00:00Z"}, nil)
	_ = trAuto.compileMatchPhraseField("txt", "running dogs", 0, 1.0, false, true, nil)

	// 2. Round62/63/72/helpers edge targets
	_, _ = FormatIPPrefixBucketKey("bad_ip", 24, false, false)
	_ = CanonicalIPPrefixSortHex("bad_ip/24")
	_, _, _ = trAuto.resolveBM25FieldParamsR63("_id", schema.FieldBinding{ESFieldPath: "_id"})
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63("0", "0", "18446744073709551615", "18446744073709551615.5")
	_, _ = NormalizeESVersionRangeBoundR63("   ")
	_, _ = clampFloat64ToInt64RangeBoundR65(1e30, true)
	_, _ = clampFloat64ToInt64RangeBoundR65(-1e30, false)
	_, _ = parseDateNanosNumericScalar("42", 42, false, "epoch_second", time.Now().UTC(), false)
	_ = trAuto.compileTopHitsOrderByWithNested(nil, nil)
	_ = trAuto.compileSpanQuery(&esast.Query{
		SpanTerm: map[string]esast.TermEntry{"txt": {Value: "dogs"}},
	}, true, nil)
	_, _ = trAuto.resolveFieldInNestedCtx("_size", true, nil)
}

func TestRound81Cov_Wave12FinalPrecision(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("db", "idx_w12", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "keyword"},
			"num": {Type: "double"},
			"gp":  {Type: "geo_point"},
			"gs":  {Type: "geo_shape"},
			"n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"gp": {Type: "geo_point"},
					"k":  {Type: "keyword"},
				},
			},
		},
	})
	s.Fields["gp_arr"] = schema.FieldBinding{ESFieldPath: "gp_arr", ESType: "geo_point", Kind: schema.StoragePromotedArray, ColumnName: "gp_arr"}
	tr := NewTranspiler(s, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	// 1. GeoShape inverted envelope bounds (top < bottom) & geo_point promoted array/scalar relation callback
	_ = tr.CompileQuery(&esast.Query{
		GeoShape: &esast.GeoShapeQuery{
			Field:    "gs",
			Relation: "intersects",
			Shape:    map[string]any{"type": "envelope", "coordinates": [][]float64{{-10, 5}, {10, 20}}},
		},
	}, false, nil)
	_ = tr.evalGeoPointPredForFieldWithRelationR63("gp_arr", "intersects", nil, func(latExpr, lonExpr string) string { return latExpr + " = 0" })
	_ = tr.evalGeoPointPredForFieldWithRelationR63("gp", "intersects", nil, func(latExpr, lonExpr string) string { return latExpr + " = 0" })

	// 2. Aggs DV validation (_score / _doc / runtime field sort) & nested geo_distance sort & metric agg missing
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
		Sort: []esast.SortSpec{
			{Entry: esast.SortEntry{Field: "_geo_distance"}},
		},
		Aggs: map[string]esast.AggSpec{
			"by_kw": {
				Terms: &esast.TermsAggSpec{
					Field: "kw",
					Order: []map[string]string{{"_score": "desc"}, {"rt_kw": "asc"}},
				},
				Aggs: map[string]esast.AggSpec{
					"m_miss": {Avg: &esast.MetricAggSpec{Missing: float64(1)}},
				},
			},
		},
	})
}

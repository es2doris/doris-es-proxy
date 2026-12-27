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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound88_UseDorisScoreAndSchemaAwareGating(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "docs_r88", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":    {Type: "text"},
			"title":   {Type: "text"},
			"ws_text": {Type: "text", Analyzer: "whitespace"},
			"tags":    {Type: "keyword"},
			"arr_txt": {Type: "text", MultiValued: true},
		},
	})
	matchBody := esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}}
	termTag := esast.Query{Term: map[string]esast.TermEntry{"tags": {Value: "news"}}}
	tb := 0.3

	cases := []struct {
		name string
		req  *esast.SearchRequest
		want bool
	}{
		{
			name: "plain_promoted_text_match",
			req:  &esast.SearchRequest{Query: &matchBody},
			want: true,
		},
		{
			name: "filter_function_score_wrapping_match",
			req: &esast.SearchRequest{Query: &esast.Query{
				Bool: &esast.BoolQuery{
					Must:   []esast.Query{matchBody},
					Filter: []esast.Query{{FunctionScore: &esast.FunctionScoreQuery{Query: &matchBody}}},
				},
			}},
			want: false,
		},
		{
			name: "filter_script_score_wrapping_match",
			req: &esast.SearchRequest{Query: &esast.Query{
				Bool: &esast.BoolQuery{
					Must:   []esast.Query{matchBody},
					Filter: []esast.Query{{ScriptScore: &esast.ScriptScoreQuery{Query: &matchBody}}},
				},
			}},
			want: false,
		},
		{
			name: "post_filter_pinned_wrapping_match",
			req: &esast.SearchRequest{
				Query:      &matchBody,
				PostFilter: &esast.Query{Pinned: &esast.PinnedQuery{Organic: &matchBody}},
			},
			want: false,
		},
		{
			name: "multi_match_best_fields_multiple_fields",
			req: &esast.SearchRequest{Query: &esast.Query{
				MultiMatch: &esast.MultiMatchQuery{
					Query:  "doris",
					Fields: []string{"body", "title"},
					Type:   "best_fields",
				},
			}},
			want: false,
		},
		{
			name: "multi_match_tie_breaker",
			req: &esast.SearchRequest{Query: &esast.Query{
				MultiMatch: &esast.MultiMatchQuery{
					Query:      "doris",
					Fields:     []string{"body"},
					TieBreaker: &tb,
				},
			}},
			want: false,
		},
		{
			name: "query_string_tie_breaker",
			req: &esast.SearchRequest{Query: &esast.Query{
				QueryString: &esast.QueryStringQuery{
					Query:      "doris",
					Fields:     []string{"body"},
					TieBreaker: &tb,
				},
			}},
			want: false,
		},
		{
			name: "simple_query_string_tie_breaker",
			req: &esast.SearchRequest{Query: &esast.Query{
				SimpleQueryString: &esast.QueryStringQuery{
					Query:      "doris",
					Fields:     []string{"body"},
					TieBreaker: &tb,
				},
			}},
			want: false,
		},
		{
			name: "bool_should_mixed_fulltext_and_term",
			req: &esast.SearchRequest{Query: &esast.Query{
				Bool: &esast.BoolQuery{
					Should: []esast.Query{matchBody, termTag},
				},
			}},
			want: false,
		},
		{
			name: "whitespace_analyzer_field",
			req:  &esast.SearchRequest{Query: &esast.Query{Match: map[string]esast.MatchEntry{"ws_text": {Query: "doris"}}}},
			want: false,
		},
		{
			name: "fuzzy_match",
			req:  &esast.SearchRequest{Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "doris", Fuzziness: "AUTO"}}}},
			want: false,
		},
		{
			name: "dynamic_variant_field",
			req:  &esast.SearchRequest{Query: &esast.Query{Match: map[string]esast.MatchEntry{"unmapped_dyn": {Query: "doris"}}}},
			want: false,
		},
	}

	for _, tc := range cases {
		if got := QueryCanUseNativeDorisScoreForSchemaWithRTR93(tc.req, sc, nil); got != tc.want {
			t.Errorf("%s: QueryCanUseNativeDorisScoreForSchemaWithRTR93 got %v, want %v", tc.name, got, tc.want)
		}
	}
	if QueryCanUseNativeDorisScoreForSchemaWithRTR93(&esast.SearchRequest{Query: &matchBody}, nil, nil) {
		t.Fatal("expected nil schema to return false")
	}
}

func TestRound88_SubAggMultiTermsCompositeAndRareTerms(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "events_r88", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"host":       {Type: "keyword"},
			"env":        {Type: "keyword"},
			"status":     {Type: "long"},
			"@timestamp": {Type: "date"},
		},
	})
	_ = schema.GenerateCreateTableDDLWithOptions(sc, schema.DorisDDLOptions{
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
		TableKeyModel:         "unique",
	})
	trMulti := NewTranspiler(sc, TranspilerOptions{MultiIndex: true})

	// 1. Sub-agg multi_terms must use maxAggBuckets (not default 10) and skip HAVING on MultiIndex.
	minDC := 5
	mtPlan, err := trMulti.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"by_host": {
				Terms: &esast.TermsAggSpec{Field: "host"},
				Aggs: map[string]esast.AggSpec{
					"pairs": {
						MultiTerms: &esast.MultiTermsAggSpec{
							Terms:       []esast.MultiTermTermSpec{{Field: "env"}, {Field: "status"}},
							MinDocCount: &minDC,
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("multi_terms plan failed: %v", err)
	}
	if strings.Contains(mtPlan.AggsSQL, "HAVING COUNT(*) >= 5") {
		t.Fatalf("expected multi-index sub-agg multi_terms to omit HAVING, got:\n%s", mtPlan.AggsSQL)
	}
	if strings.Contains(mtPlan.AggsSQL, "LIMIT 10)") {
		t.Fatalf("expected sub-agg multi_terms to use maxAggBuckets, not LIMIT 10, got:\n%s", mtPlan.AggsSQL)
	}

	// 2. formatCompositeAfterNumericLiteralR79 & buildCompositeTypedTupleAfterSQLR79 guards.
	if lit, ok := formatCompositeAfterNumericLiteralR79(uint64(18446744073709551615)); !ok || lit != "18446744073709551615" {
		t.Fatalf("expected uint64 literal, got (%q, %v)", lit, ok)
	}
	if lit, ok := formatCompositeAfterNumericLiteralR79("0x1p4"); !ok || lit != "16" {
		t.Fatalf("expected canonical decimal for 0x1p4, got (%q, %v)", lit, ok)
	}
	if _, ok := buildCompositeTypedTupleAfterSQLR79(
		[]string{"env", "status"},
		[]string{"`f__env`", "`f__status`"},
		[]bool{false, true},
		[]bool{false, false},
		map[string]any{"env": nil, "status": 200},
	); ok {
		t.Fatal("expected buildCompositeTypedTupleAfterSQLR79 to reject nil after value")
	}

	// 3. Sub-agg composite & rare_terms on auto-partition date field must emit epoch millis expr,
	//    and partial-null `after` must be guarded (no '<nil>' literal).
	tr := NewTranspiler(sc, TranspilerOptions{})
	var subBranches []string
	subIdx := 0
	tr.appendGroupedBucketSubAggsWithNested(&subBranches, &subIdx, "by_host", "`f__host`", "`base_matched`", "`f__host` IS NOT NULL", nil, map[string]esast.AggSpec{
		"comp_ts": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"ts": {Terms: &esast.TermsAggSpec{Field: "@timestamp"}}},
				},
				After: map[string]any{"ts": nil},
			},
		},
		"rare_ts": {
			RareTerms: &esast.RareTermsAggSpec{Field: "@timestamp"},
		},
	})
	joinedSubSQL := strings.Join(subBranches, "\n")
	if !strings.Contains(joinedSubSQL, "1970-01-01 00:00:00.000") {
		t.Fatalf("expected auto-partition sentinel/epoch expr in sub-agg SQL, got:\n%s", joinedSubSQL)
	}
	if strings.Contains(joinedSubSQL, "<nil>") {
		t.Fatalf("unexpected '<nil>' literal in composite sub-agg SQL:\n%s", joinedSubSQL)
	}
}

func TestRound88_Doris4SearchParserGuardsAndQuantileCap(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "search_r88", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text"},
			"body":    {Type: "text"},
			"tag":     {Type: "keyword", IgnoreAbove: 5},
			"latency": {Type: "double"},
			"host":    {Type: "keyword"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	for _, bad := range []string{
		"()",
		"foo ()",
		"(foo",
		"foo )",
		`"unterminated`,
		"NOT tag:alpha",
	} {
		if _, ok := tr.rewriteDoris4SearchQuery(bad); ok {
			t.Errorf("expected rewriteDoris4SearchQuery(%q) to return false", bad)
		}
	}

	// Multi-field SEARCH() must honor IgnoreAbove on keyword fields.
	cq := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:  "superlongvalue",
		Fields: []string{"tag", "body"},
	}, false, nil, false)
	if strings.Contains(cq.WhereSQL, "SEARCH(") {
		t.Fatalf("expected multi-field SEARCH() to skip keyword field with IgnoreAbove < len(query), got: %s", cq.WhereSQL)
	}

	// Grouped quantile COLLECT_LIST cap must be 4096/4097.
	grpSQL := sqlCollectGroupedRawValuesBranch("by_host.p", "`f__host`", "`f__latency`", "`base_matched`", "1=1")
	if !strings.Contains(grpSQL, "COUNT(`f__latency`) <= 4096") || !strings.Contains(grpSQL, "4097") {
		t.Fatalf("expected grouped COLLECT_LIST cap 4096/4097, got: %s", grpSQL)
	}

	// High-precision percentile quantile must not round 0.99999 to 1.0000.
	pctPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"p": {Percentiles: &esast.PercentilesAggSpec{Field: "latency", Percents: []float64{99.999}}},
		},
	})
	if err != nil {
		t.Fatalf("percentiles plan failed: %v", err)
	}
	if !strings.Contains(pctPlan.AggsSQL, "PERCENTILE_APPROX(") || strings.Contains(pctPlan.AggsSQL, ", 1.0000)") || !strings.Contains(pctPlan.AggsSQL, "0.9999899999999999") {
		t.Fatalf("expected unrounded quantile in PERCENTILE_APPROX, got:\n%s", pctPlan.AggsSQL)
	}
}

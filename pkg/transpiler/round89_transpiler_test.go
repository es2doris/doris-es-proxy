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
	"strconv"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound89_NativeDorisScoreGates(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("db", "docs_r89", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text", Analyzer: "standard"},
			"tag":  {Type: "keyword"},
		},
	})

	cases := []struct {
		name string
		req  *esast.SearchRequest
		want bool
	}{
		{
			name: "keyword_field_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{Match: map[string]esast.MatchEntry{"tag": {Query: "alpha"}}}},
			want: false,
		},
		{
			name: "runtime_mapping_shadowing_disallowed",
			req: &esast.SearchRequest{
				RuntimeMappings: map[string]esast.FieldProperty{"body": {Type: "text"}},
				Query:           &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}},
			},
			want: false,
		},
		{
			name: "match_phrase_underscore_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"body": {Query: "foo_bar"}}}},
			want: false,
		},
		{
			name: "match_phrase_prefix_slop_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"body": {Query: "hello wor", Slop: 1}}}},
			want: false,
		},
		{
			name: "match_phrase_prefix_underscore_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"body": {Query: "foo_bar"}}}},
			want: false,
		},
		{
			name: "query_string_colon_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "body:hello", Fields: []string{"body"}}}},
			want: false,
		},
		{
			name: "query_string_wildcard_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "hel*", Fields: []string{"body"}}}},
			want: false,
		},
		{
			name: "query_string_question_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "he?lo", Fields: []string{"body"}}}},
			want: false,
		},
		{
			name: "query_string_regex_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "/hel/", Fields: []string{"body"}}}},
			want: false,
		},
		{
			name: "query_string_range_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "[a TO z]", Fields: []string{"body"}}}},
			want: false,
		},
		{
			name: "query_string_exclusive_range_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "{a TO z}", Fields: []string{"body"}}}},
			want: false,
		},
		{
			name: "query_string_underscore_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "foo_bar", Fields: []string{"body"}}}},
			want: false,
		},
		{
			name: "query_string_quote_analyzer_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "hello", Fields: []string{"body"}, QuoteAnalyzer: "keyword"}}},
			want: false,
		},
		{
			name: "query_string_phrase_slop_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "hello world", Fields: []string{"body"}, PhraseSlop: 2}}},
			want: false,
		},
		{
			name: "simple_query_string_underscore_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "foo_bar", Fields: []string{"body"}}}},
			want: false,
		},
		{
			name: "simple_query_string_quote_analyzer_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "hello", Fields: []string{"body"}, QuoteAnalyzer: "keyword"}}},
			want: false,
		},
		{
			name: "simple_query_string_phrase_slop_disallowed",
			req:  &esast.SearchRequest{Query: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "hello", Fields: []string{"body"}, PhraseSlop: 1}}},
			want: false,
		},
		{
			name: "plain_match_text_allowed",
			req:  &esast.SearchRequest{Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}}},
			want: true,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := QueryCanUseNativeDorisScoreForSchemaWithRTR93(tc.req, sc, nil); got != tc.want {
				t.Fatalf("QueryCanUseNativeDorisScoreForSchemaWithRTR93(%s) = %v, want %v", tc.name, got, tc.want)
			}
			localTr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
			plan, err := localTr.BuildSearchPlan(tc.req)
			if err != nil {
				t.Fatalf("BuildSearchPlan(%s) err: %v", tc.name, err)
			}
			usesScoreFunc := strings.Contains(plan.HitsSQL, "score() AS `_score`")
			if tc.want != usesScoreFunc {
				t.Fatalf("%s: hits SQL score()=%v, want %v\nSQL: %s", tc.name, usesScoreFunc, tc.want, plan.HitsSQL)
			}
		})
	}
}

func TestRound89_MatchPhraseFallbacks(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("db", "phrase_r89", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text", Analyzer: "standard"},
		},
	})

	cases := []struct {
		name string
		q    *esast.Query
	}{
		{
			name: "match_phrase_underscore_standard",
			q:    &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"body": {Query: "foo_bar"}}},
		},
		{
			name: "match_phrase_tilde_zero_slop",
			q:    &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"body": {Query: "foo~2", Slop: 0}}},
		},
		{
			name: "match_phrase_prefix_underscore_standard",
			q:    &esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"body": {Query: "foo_bar"}}},
		},
		{
			name: "match_phrase_prefix_tilde_zero_slop",
			q:    &esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"body": {Query: "foo~2", Slop: 0}}},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			localTr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
			cq := localTr.CompileQuery(tc.q, true, nil)
			if cq.UsesFulltextMatch {
				t.Fatalf("%s: expected UsesFulltextMatch=false, got true (WHERE=%s)", tc.name, cq.WhereSQL)
			}
		})
	}
}

func TestRound89_LuceneAndAggsCompositePercentiles(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("db", "agg_r89", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tag":    {Type: "keyword"},
			"ts":     {Type: "date"},
			"u_id":   {Type: "unsigned_long"},
			"nums":   {Type: "long", MultiValued: true},
			"amount": {Type: "double"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"val": {Type: "double"},
				},
			},
		},
	})
	t.Run("lucene_rejects_parens_in_field_value", func(t *testing.T) {
		t.Parallel()
		localTr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
		if _, ok := localTr.rewriteDoris4SearchQuery(`tag:"foo(bar)"`); ok {
			t.Fatal("expected rewriteDoris4SearchQuery to reject parentheses in quoted field value")
		}
		if _, ok := localTr.rewriteDoris4SearchQuery("tag:foo)bar"); ok {
			t.Fatal("expected rewriteDoris4SearchQuery to reject closing paren in field value")
		}
	})

	t.Run("nested_percentiles_full_precision_quantile", func(t *testing.T) {
		t.Parallel()
		localTr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
		req := &esast.SearchRequest{
			Size: intPtr(0),
			Aggs: map[string]esast.AggSpec{
				"by_item": {
					Nested: &esast.NestedAggSpec{Path: "items"},
					Aggs: map[string]esast.AggSpec{
						"p": {
							Percentiles: &esast.PercentilesAggSpec{
								Field:    "items.val",
								Percents: []float64{99.999},
							},
						},
					},
				},
			},
		}
		plan, err := localTr.BuildSearchPlan(req)
		if err != nil {
			t.Fatalf("BuildSearchPlan err: %v", err)
		}
		pct := 99.999
		wantQ := strconv.FormatFloat(pct/100.0, 'f', -1, 64)
		if !strings.Contains(plan.AggsSQL, "PERCENTILE_APPROX(") || !strings.Contains(plan.AggsSQL, wantQ+")") || strings.Contains(plan.AggsSQL, "1.0000)") {
			t.Fatalf("expected full-precision quantile %s in AggsSQL:\n%s", wantQ, plan.AggsSQL)
		}
	})

	t.Run("sub_composite_date_histogram_histogram_and_unsigned_long_after_gate", func(t *testing.T) {
		t.Parallel()
		localTr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
		var subBranches []string
		subIdx := 0
		localTr.appendGroupedBucketSubAggsWithNested(&subBranches, &subIdx, "top", "`f__tag`", "`base_matched`", "`f__tag` IS NOT NULL", nil, map[string]esast.AggSpec{
			"sub_dh": {
				Composite: &esast.CompositeAggSpec{
					Sources: []map[string]esast.AggSpec{
						{"d": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day"}}},
						{"h": {Histogram: &esast.HistogramAggSpec{Field: "amount", Interval: 10}}},
					},
					After: map[string]any{"d": 1700000000000, "h": 10},
				},
			},
			"sub_ul": {
				Composite: &esast.CompositeAggSpec{
					Sources: []map[string]esast.AggSpec{
						{"u": {Terms: &esast.TermsAggSpec{Field: "u_id"}}},
					},
					After: map[string]any{"u": 42},
				},
			},
			"sub_nums": {
				Composite: &esast.CompositeAggSpec{
					Sources: []map[string]esast.AggSpec{
						{"n": {Terms: &esast.TermsAggSpec{Field: "nums"}}},
					},
				},
			},
		})
		joined := strings.Join(subBranches, "\n")
		if !strings.Contains(joined, "AS BIGINT)") {
			t.Fatalf("expected BIGINT cast in sub-agg composite SQL:\n%s", joined)
		}
		if !strings.Contains(joined, "AS DOUBLE)") {
			t.Fatalf("expected DOUBLE cast in sub-agg composite histogram SQL:\n%s", joined)
		}
		if strings.Contains(joined, "> 42") {
			t.Fatalf("expected unsigned_long sub-agg composite after cursor NOT pushed down:\n%s", joined)
		}
	})
}

func intPtr(v int) *int { return &v }

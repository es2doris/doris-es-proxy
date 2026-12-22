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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound88CovTranspiler_HasNonZeroFuzziness(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   any
		want bool
	}{
		{name: "nil", in: nil, want: false},
		{name: "empty_str", in: "   ", want: false},
		{name: "zero_str", in: "0", want: false},
		{name: "auto_str", in: "AUTO", want: true},
		{name: "float_zero", in: float64(0), want: false},
		{name: "float_nonzero", in: float64(1.5), want: true},
		{name: "int_zero", in: int(0), want: false},
		{name: "int_nonzero", in: int(2), want: true},
		{name: "int64_zero", in: int64(0), want: false},
		{name: "int64_nonzero", in: int64(1), want: true},
		{name: "json_num_zero", in: json.Number("0"), want: false},
		{name: "json_num_empty", in: json.Number("  "), want: false},
		{name: "json_num_nonzero", in: json.Number("2"), want: true},
		{name: "default_bool", in: true, want: true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := hasNonZeroFuzzinessR88(tc.in); got != tc.want {
				t.Fatalf("hasNonZeroFuzzinessR88(%#v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestRound88CovTranspiler_IsDorisNativeAnalyzer(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "docs_r88_cov_an", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
		},
	})
	sc.AnalysisConfig = &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"MyCustom": {"type": "custom", "tokenizer": "standard"},
			"standard": {"type": "custom", "tokenizer": "whitespace"},
		},
	}

	cases := []struct {
		name     string
		sc       *schema.IndexSchema
		analyzer string
		want     bool
	}{
		{name: "empty", sc: sc, analyzer: "", want: true},
		{name: "custom_exact", sc: sc, analyzer: "MyCustom", want: false},
		{name: "custom_lower", sc: sc, analyzer: "STANDARD", want: false},
		{name: "builtin_standard", sc: nil, analyzer: "standard", want: true},
		{name: "builtin_simple", sc: nil, analyzer: "simple", want: true},
		{name: "builtin_english", sc: nil, analyzer: "english", want: true},
		{name: "builtin_stop", sc: nil, analyzer: "stop", want: true},
		{name: "builtin_whitespace", sc: nil, analyzer: "whitespace", want: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isDorisNativeAnalyzerR88(tc.sc, tc.analyzer); got != tc.want {
				t.Fatalf("isDorisNativeAnalyzerR88(%q) = %v, want %v", tc.analyzer, got, tc.want)
			}
		})
	}
}

func TestRound88CovTranspiler_IsDorisNativeScoreField(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "docs_r88_cov_field", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":     {Type: "text"},
			"title":    {Type: "text", Analyzer: "english"},
			"ws_text":  {Type: "text", Analyzer: "whitespace"},
			"tags":     {Type: "keyword"},
			"count":    {Type: "integer"},
			"disabled": {Type: "text", Index: boolPtr(false)},
		},
	})
	sc.Fields["kw_str"] = schema.FieldBinding{
		ColumnName: "f__kw_str",
		Kind:       schema.StoragePromotedScalar,
		ESType:     "keyword",
		DorisType:  schema.DorisString,
	}

	cases := []struct {
		name     string
		sc       *schema.IndexSchema
		rawField string
		analyzer string
		queryVal any
		want     bool
	}{
		{name: "empty_field", sc: sc, rawField: "  ", want: false},
		{name: "wildcard_field", sc: sc, rawField: "body*^2", want: false},
		{name: "all_text_native", sc: sc, rawField: "_all_text", analyzer: "standard", want: true},
		{name: "all_text_non_native", sc: sc, rawField: "_all_text", analyzer: "whitespace", want: false},
		{name: "nil_schema", sc: nil, rawField: "body", want: false},
		{name: "disabled_field", sc: sc, rawField: "disabled", want: false},
		{name: "numeric_field", sc: sc, rawField: "count", want: false},
		{name: "keyword_field", sc: sc, rawField: "tags", want: false},
		{name: "keyword_string_field", sc: sc, rawField: "kw_str", want: false},
		{name: "non_native_analyzer", sc: sc, rawField: "ws_text", want: false},
		{name: "underscore_token_standard", sc: sc, rawField: "body", analyzer: "standard", queryVal: "foo_bar", want: false},
		{name: "text_field_ok", sc: sc, rawField: "body^2", queryVal: "doris", want: true},
		{name: "english_field_ok", sc: sc, rawField: "title", queryVal: "foo_bar", want: true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isDorisNativeScoreFieldWithRTR89(tc.sc, nil, tc.rawField, tc.analyzer, tc.queryVal); got != tc.want {
				t.Fatalf("isDorisNativeScoreFieldWithRTR89(%q, %q, %v) = %v, want %v", tc.rawField, tc.analyzer, tc.queryVal, got, tc.want)
			}
		})
	}
}

func TestRound88CovTranspiler_QuerySupportsNativeDorisScoreForSchema(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "docs_r88_cov_qs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":    {Type: "text"},
			"title":   {Type: "text"},
			"ws_text": {Type: "text", Analyzer: "whitespace"},
			"tags":    {Type: "keyword"},
		},
	})

	cases := []struct {
		name string
		q    *esast.Query
		want bool
	}{
		{name: "nil_query", q: nil, want: true},
		{name: "match_ok", q: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}}, want: true},
		{name: "match_fuzzy", q: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "doris", Fuzziness: 1}}}, want: false},
		{name: "match_phrase_ok", q: &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"body": {Query: "a b"}}}, want: true},
		{name: "match_phrase_bad", q: &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"ws_text": {Query: "a b"}}}, want: false},
		{name: "match_phrase_prefix_ok", q: &esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"body": {Query: "a b"}}}, want: true},
		{name: "match_phrase_prefix_bad", q: &esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"tags": {Query: "a"}}}, want: false},
		{name: "match_bool_prefix_ok", q: &esast.Query{MatchBoolPrefix: map[string]esast.PhraseEntry{"body": {Query: "a b"}}}, want: true},
		{name: "match_bool_prefix_fuzzy", q: &esast.Query{MatchBoolPrefix: map[string]esast.PhraseEntry{"body": {Query: "a b", Fuzziness: 1}}}, want: false},
		{name: "common_ok", q: &esast.Query{Common: map[string]esast.CommonTermsEntry{"body": {Query: "a b"}}}, want: true},
		{name: "common_bad", q: &esast.Query{Common: map[string]esast.CommonTermsEntry{"ws_text": {Query: "a b"}}}, want: false},
		{name: "multi_match_ok", q: &esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "a", Fields: []string{"body", "title"}}}, want: true},
		{name: "multi_match_fuzzy", q: &esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "a", Fields: []string{"body"}, Fuzziness: "AUTO"}}, want: false},
		{name: "multi_match_empty", q: &esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "a"}}, want: false},
		{name: "multi_match_bad_field", q: &esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "a", Fields: []string{"body", "ws_text"}}}, want: false},
		{name: "combined_fields_ok", q: &esast.Query{CombinedFields: &esast.CombinedFieldsQuery{Query: "a", Fields: []string{"body", "title"}}}, want: true},
		{name: "combined_fields_empty", q: &esast.Query{CombinedFields: &esast.CombinedFieldsQuery{Query: "a"}}, want: false},
		{name: "combined_fields_bad", q: &esast.Query{CombinedFields: &esast.CombinedFieldsQuery{Query: "a", Fields: []string{"tags"}}}, want: false},
		{name: "qs_ok_fields", q: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "a", Fields: []string{"body"}}}, want: true},
		{name: "qs_ok_default_field", q: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "a", DefaultField: "body"}}, want: true},
		{name: "qs_tilde", q: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "a~1", Fields: []string{"body"}}}, want: false},
		{name: "qs_fuzzy", q: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "a", Fields: []string{"body"}, Fuzziness: 1}}, want: false},
		{name: "qs_empty_fields", q: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "a"}}, want: false},
		{name: "qs_bad_field", q: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "a", Fields: []string{"ws_text"}}}, want: false},
		{name: "sqs_ok_fields", q: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "a", Fields: []string{"body"}}}, want: true},
		{name: "sqs_ok_default_field", q: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "a", DefaultField: "body"}}, want: true},
		{name: "sqs_tilde", q: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "a~1", Fields: []string{"body"}}}, want: false},
		{name: "sqs_fuzzy", q: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "a", Fields: []string{"body"}, Fuzziness: 2}}, want: false},
		{name: "sqs_empty_fields", q: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "a"}}, want: false},
		{name: "sqs_bad_field", q: &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "a", Fields: []string{"tags"}}}, want: false},
		{name: "wrapper_ok", q: &esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}}}}, want: true},
		{name: "wrapper_bad", q: &esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{Match: map[string]esast.MatchEntry{"ws_text": {Query: "doris"}}}}}, want: false},
		{name: "bool_must_ok", q: &esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}}}}}, want: true},
		{name: "bool_must_bad", q: &esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{Match: map[string]esast.MatchEntry{"ws_text": {Query: "doris"}}}}}}, want: false},
		{name: "bool_should_ok", q: &esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}}}}}, want: true},
		{name: "bool_should_bad", q: &esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{{Match: map[string]esast.MatchEntry{"tags": {Query: "doris"}}}}}}, want: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := querySupportsNativeDorisScoreForSchemaWithRTR89(tc.q, sc, nil); got != tc.want {
				t.Fatalf("querySupportsNativeDorisScoreForSchemaWithRTR89(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestRound88CovTranspiler_MultiMatchWildcardCustomScoring(t *testing.T) {
	t.Parallel()

	qWildcard := &esast.Query{
		MultiMatch: &esast.MultiMatchQuery{
			Query:  "doris",
			Fields: []string{"body*"},
			Type:   "best_fields",
		},
	}
	if !queryHasCustomScoringWrapperR83(qWildcard) {
		t.Fatalf("expected single wildcard multi_match field to be treated as custom scoring wrapper")
	}

	qExact := &esast.Query{
		MultiMatch: &esast.MultiMatchQuery{
			Query:  "doris",
			Fields: []string{"body"},
			Type:   "best_fields",
		},
	}
	if queryHasCustomScoringWrapperR83(qExact) {
		t.Fatalf("expected single non-wildcard multi_match field not to be treated as custom scoring wrapper")
	}
}

func TestRound88CovTranspiler_LuceneRewriteAndWildcard(t *testing.T) {
	t.Parallel()

	t.Run("nested_parens_and_depth_empty", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "docs_r88_cov_luc", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body": {Type: "text"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
		if !hasBalancedSearchParensAndQuotes("((foo))") {
			t.Fatalf("expected nested parens to be balanced")
		}
		if _, ok := tr.rewriteDoris4SearchQueryDepth("   ", 1); ok {
			t.Fatalf("expected empty nested depth query to return false")
		}
		if got, ok := tr.rewriteDoris4SearchQueryDepth("   ", 0); !ok || got != "   " {
			t.Fatalf("expected empty root query to pass through, got (%q, %v)", got, ok)
		}
	})

	t.Run("wildcard_no_fields_and_boosted_wildcard", func(t *testing.T) {
		t.Parallel()
		emptySC := schema.CompileIndexSchema("es_db", "docs_r88_cov_empty", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{},
		})
		trEmpty := NewTranspiler(emptySC, TranspilerOptions{})
		_ = trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:  "doris",
			Fields: []string{"*"},
		}, false, nil, false)
		_ = trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:        "doris",
			DefaultField: "*",
		}, false, nil, false)

		sc := schema.CompileIndexSchema("es_db", "docs_r88_cov_nest", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"items": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"name": {Type: "text"},
						"desc": {Type: "text"},
					},
				},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{})
		nctx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
		_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:    "doris",
			Fields:   []string{"*^2"},
			Analyzer: "whitespace",
		}, false, nctx, false)
		_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:        "foo*",
			DefaultField: "_all_text",
		}, false, nil, false)
		_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:        "foo*",
			DefaultField: "items.name",
			Analyzer:     "whitespace",
		}, false, nctx, false)
		_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:        "name*^2:doris",
			DefaultField: "items.name",
		}, false, nctx, false)
		_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:        "alpha + beta",
			DefaultField: "items.name",
			Flags:        "ALL",
		}, false, nctx, true)
		_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:        "alpha + beta",
			DefaultField: "_all_text",
		}, false, nil, true)
	})
}

func TestRound88CovTranspiler_FormatCompositeAfterNumericLiteralUint64(t *testing.T) {
	t.Parallel()

	got, ok := formatCompositeAfterNumericLiteralR79("18446744073709551615")
	if !ok || got != "18446744073709551615" {
		t.Fatalf("formatCompositeAfterNumericLiteralR79(max uint64) = (%q, %v), want (\"18446744073709551615\", true)", got, ok)
	}
}

func TestRound88CovTranspiler_EnglishMatchPhrase(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "docs_r88_cov_eng", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text", Analyzer: "english"},
		},
	})
	sc.AnalysisConfig = &analysis.IndexAnalysisConfig{}
	tr := NewTranspiler(sc, TranspilerOptions{})
	cq := tr.CompileQuery(&esast.Query{
		MatchPhrase: map[string]esast.PhraseEntry{
			"body": {Query: "running the foxes"},
		},
	}, true, nil)
	if cq.WhereSQL == "" || cq.WhereSQL == "FALSE" {
		t.Fatalf("expected non-empty SQL for english match_phrase, got: %s", cq.WhereSQL)
	}
	if !strings.Contains(cq.WhereSQL, "REGEXP") && !strings.Contains(cq.WhereSQL, "MATCH") {
		t.Fatalf("expected regex or match predicate for english match_phrase, got: %s", cq.WhereSQL)
	}
}

func TestRound88CovTranspiler_TargetedHelpers(t *testing.T) {
	t.Parallel()

	t.Run("combine_match_predicates_impossible_msm", func(t *testing.T) {
		t.Parallel()
		w, sw, impossible := combineMatchPredicatesR65([]string{"a", "b"}, []string{"a", "b"}, false, 5)
		if !impossible || w != "FALSE" || sw != "FALSE" {
			t.Fatalf("expected impossible FALSE result, got (%q, %q, %v)", w, sw, impossible)
		}
	})

	t.Run("resolve_date_histogram_bound_numeric_string", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "docs_r88_cov_dh", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"ts": {Type: "date"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{})
		b := sc.ResolveField("ts")
		got, ok := tr.resolveDateHistogramBoundMs(b, "", "1700000000000")
		if !ok || got != 1700000000000 {
			t.Fatalf("resolveDateHistogramBoundMs(\"1700000000000\") = (%d, %v), want (1700000000000, true)", got, ok)
		}
	})

	t.Run("resolve_simple_terms_order_empty_pairs", func(t *testing.T) {
		t.Parallel()
		spec := &esast.TermsAggSpec{
			Order: []map[string]any{{}},
		}
		got := resolveSimpleTermsOrderSQLR79(spec, schema.FieldBinding{ESType: "keyword"})
		if !strings.Contains(got, "_doc_count") {
			t.Fatalf("expected default order SQL containing _doc_count, got %q", got)
		}
	})

	t.Run("encode_geotile_key_bounds", func(t *testing.T) {
		t.Parallel()
		if got, ok := EncodeGeotileKey(0, 0, -1); !ok || got == "" {
			t.Fatalf("expected default zoom tile key, got (%q, %v)", got, ok)
		}
		if got, ok := EncodeGeotileKey(0, 0, 0); !ok || got != "0/0/0" {
			t.Fatalf("expected 0/0/0, got (%q, %v)", got, ok)
		}
		if got, ok := EncodeGeotileKey(89.9, 179.9, 30); !ok || !strings.HasPrefix(got, "29/") {
			t.Fatalf("expected clamped zoom 29 tile key, got (%q, %v)", got, ok)
		}
		if _, ok := EncodeGeotileKey(91.0, 0, 2); ok {
			t.Fatalf("expected out-of-range latitude to return false")
		}
	})
}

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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound91_RegexpReplaceBackreferenceRE2(t *testing.T) {
	t.Parallel()

	for name, expr := range map[string]string{
		"millis": sqlRuntimeSourceDateMillisExpr("`s`"),
		"nanos":  sqlRuntimeSourceDateNanosExpr("`s`"),
	} {
		if strings.Contains(expr, "'$1'") {
			t.Fatalf("%s must not emit literal '$1' PCRE backreference: %s", name, expr)
		}
		if !strings.Contains(expr, `REGEXP_REPLACE(`+"`s`"+`, '(\\.[0-9]{6})[0-9]+', '\\1')`) {
			t.Fatalf("%s missing RE2 '\\\\1' backreference: %s", name, expr)
		}
	}
}

func TestRound91_CompositeDateNanosAndAfterBailing(t *testing.T) {
	t.Parallel()

	// Format helper with date_nanos + custom format + non-UTC tz
	if got, ok := formatCompositeAfterNumericLiteralR79("2026-03-09T00:00:00.123456789Z", compositeAfterSourceMetaR91{esType: "date_nanos"}); !ok || got != "1773014400123456789" {
		t.Fatalf("date_nanos after = (%q, %v), want (1773014400123456789, true)", got, ok)
	}
	if _, ok := formatCompositeAfterNumericLiteralR79("2026-03-09 00:00:00", compositeAfterSourceMetaR91{esType: "date", format: "yyyy-MM-dd HH:mm:ss", timeZone: "+05:30"}); ok {
		t.Fatal("expected non-UTC custom-format string after to bail out")
	}

	sc := schema.CompileIndexSchema("es_db", "r91_comp", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":   {Type: "keyword"},
			"ts_ns": {Type: "date_nanos"},
			"num":   {Type: "long"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	// ValueType set on composite terms source must bail to maxAggBuckets.
	var reqVT esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"c": {
				"composite": {
					"size": 2,
					"sources": [{"n": {"terms": {"field": "num", "value_type": "string"}}}],
					"after": {"n": "10"}
				}
			}
		}
	}`), &reqVT); err != nil {
		t.Fatalf("unmarshal reqVT: %v", err)
	}
	planVT, err := tr.BuildSearchPlan(&reqVT)
	if err != nil {
		t.Fatalf("BuildSearchPlan(reqVT): %v", err)
	}
	if strings.Contains(planVT.AggsSQL, "LIMIT 2)") {
		t.Fatalf("expected composite with value_type to bail out to maxAggBuckets, got:\n%s", planVT.AggsSQL)
	}

	// Sub-agg composite terms on date_nanos emits TRY_CAST(... AS BIGINT)
	var subBranches []string
	subIdx := 0
	tr.appendGroupedBucketSubAggsWithNested(&subBranches, &subIdx, "by_cat", "`f__cat`", "`base_matched`", "`f__cat` IS NOT NULL", nil, map[string]esast.AggSpec{
		"sub_c": {
			Composite: &esast.CompositeAggSpec{
				Size: 5,
				Sources: []map[string]esast.AggSpec{
					{"t": {Terms: &esast.TermsAggSpec{Field: "ts_ns"}}},
				},
			},
		},
	})
	joinedSub := strings.Join(subBranches, "\n")
	if !strings.Contains(joinedSub, "TRY_CAST(CAST(") || !strings.Contains(joinedSub, "AS BIGINT)") {
		t.Fatalf("expected TRY_CAST(expr AS BIGINT) in sub-agg composite terms, got:\n%s", joinedSub)
	}
}

func TestRound91_SortCursorEffectiveDorisScalarType(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_sort", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"u_arr": {Type: "unsigned_long"},
			"d_val": {Type: "double"},
		},
	})
	// Simulate StoragePromotedArray with DorisString/DorisLargeIntArray holding numeric type.
	ub := sc.Fields["u_arr"]
	ub.Kind = schema.StoragePromotedArray
	ub.DorisType = schema.DorisLargeIntArray
	sc.Fields["u_arr"] = ub

	db := sc.Fields["d_val"]
	db.DorisType = schema.DorisString
	sc.Fields["d_val"] = db

	tr := NewTranspiler(sc, TranspilerOptions{})
	sorts := []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "u_arr", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "d_val", Order: "desc"}},
	}
	ord := tr.compileOrderByWithAfter(sorts, []any{"18446744073709551615", "42.5"})
	if ord == "" {
		t.Fatal("expected non-empty ORDER BY SQL")
	}
	whereAfter := tr.compileSearchAfterPredicate(sorts, []any{"18446744073709551615", "42.5"}, "1.0")
	if !strings.Contains(whereAfter, "18446744073709551615") || !strings.Contains(whereAfter, "42.5") {
		t.Fatalf("expected coerced search_after bounds, got: %s", whereAfter)
	}
}

func TestRound91_RangeAggPromotedArrayTypedSQL(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_rng", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":   {Type: "keyword"},
			"u_arr": {Type: "unsigned_long"},
			"n_arr": {Type: "long"},
		},
	})
	ub := sc.Fields["u_arr"]
	ub.Kind = schema.StoragePromotedArray
	ub.DorisType = schema.DorisLargeIntArray
	sc.Fields["u_arr"] = ub

	nb := sc.Fields["n_arr"]
	nb.Kind = schema.StoragePromotedArray
	nb.DorisType = schema.DorisString
	sc.Fields["n_arr"] = nb

	tr := NewTranspiler(sc, TranspilerOptions{})
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"ur": {"range": {"field": "u_arr", "missing": 5, "ranges": [{"from": 1, "to": 10}]}},
			"nr": {"range": {"field": "n_arr", "missing": 5, "ranges": [{"from": 1, "to": 10}]}},
			"nr_nomiss": {"range": {"field": "n_arr", "ranges": [{"from": 1, "to": 10}]}}
		}
	}`), &req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan: %v", err)
	}
	if !strings.Contains(plan.AggsSQL, "TRY_CAST(`_elem` AS LARGEINT)") {
		t.Fatalf("expected TRY_CAST(`_elem` AS LARGEINT) for unsigned_long array range, got:\n%s", plan.AggsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "CAST(['5'] AS ARRAY<STRING>)") {
		t.Fatalf("expected CAST(['5'] AS ARRAY<STRING>) for ARRAY<STRING> missing, got:\n%s", plan.AggsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "IFNULL(`f__n_arr`, CAST([] AS ARRAY<STRING>))") {
		t.Fatalf("expected typed IFNULL empty array wrap, got:\n%s", plan.AggsSQL)
	}
}

func TestRound91_MultiTermsLimitTruncationGuard(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_mt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat": {Type: "keyword"},
			"sub": {Type: "keyword"},
			"num": {Type: "long"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{MaxAggBuckets: 500})

	// len(Terms) > 1 forces maxAggBuckets instead of LIMIT 2.
	var reqMulti esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"size":0,"aggs":{"mt":{"multi_terms":{"size":2,"terms":[{"field":"cat"},{"field":"sub"}]}}}}`), &reqMulti); err != nil {
		t.Fatal(err)
	}
	pMulti, err := tr.BuildSearchPlan(&reqMulti)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pMulti.AggsSQL, "LIMIT 500") {
		t.Fatalf("expected LIMIT 500 for multi-term multi_terms, got:\n%s", pMulti.AggsSQL)
	}

	// Single numeric term also forces maxAggBuckets.
	var reqNum esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"size":0,"aggs":{"mt":{"multi_terms":{"size":2,"terms":[{"field":"num"}]}}}}`), &reqNum); err != nil {
		t.Fatal(err)
	}
	pNum, err := tr.BuildSearchPlan(&reqNum)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pNum.AggsSQL, "LIMIT 500") {
		t.Fatalf("expected LIMIT 500 for numeric single-term multi_terms, got:\n%s", pNum.AggsSQL)
	}
}

func TestRound91_NestedIPCIDRPrefilterCanonicalHex(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_nip", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"events": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ip": {Type: "ip"},
				},
			},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	var qV4, qV6 esast.Query
	if err := json.Unmarshal([]byte(`{"term":{"events.ip":"10.0.0.0/8"}}`), &qV4); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"term":{"events.ip":"2001:db8::/32"}}`), &qV6); err != nil {
		t.Fatal(err)
	}
	prefV4 := tr.extractNestedPrefilterWithLambda("events", &qV4, false)
	prefV6 := tr.extractNestedPrefilterWithLambda("events", &qV6, false)
	if !strings.Contains(prefV4, "00000000000000000000FFFF0A000000") || !strings.Contains(prefV4, "IPV6_STRING_TO_NUM_OR_NULL(_x)") {
		t.Fatalf("expected canonical IPv4-mapped hex prefilter, got: %s", prefV4)
	}
	if !strings.Contains(prefV6, "20010DB8000000000000000000000000") || !strings.Contains(prefV6, "IPV4_STRING_TO_NUM_OR_NULL(_x)") {
		t.Fatalf("expected canonical IPv6 hex prefilter, got: %s", prefV6)
	}
}

func TestRound91_TermsSemiJoinMissingBucketAndNullsLast(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_mb", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat": {Type: "keyword"},
			"num": {Type: "long"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"c": {
				Terms: &esast.TermsAggSpec{Field: "cat", MissingBucket: true},
				Aggs:  map[string]esast.AggSpec{"sub": {Terms: &esast.TermsAggSpec{Field: "cat"}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plan.AggsSQL, "IN (SELECT `_bucket_key`") {
		t.Fatalf("expected semi-join disabled for missing_bucket=true, got:\n%s", plan.AggsSQL)
	}

	for _, et := range []string{"long", "unsigned_long", "double", "date", "date_nanos"} {
		ord, ok := resolveSimpleTermsOrderR90(&esast.TermsAggSpec{Order: map[string]any{"_key": "asc"}}, schema.FieldBinding{ESType: et})
		if !ok || !strings.Contains(ord, "NULLS LAST") {
			t.Fatalf("expected NULLS LAST for %s, got (%q, %v)", et, ord, ok)
		}
	}
}

func TestRound91_NativeDorisScoreGatingAlignment(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_score", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
			"eng":  {Type: "text", Analyzer: "english"},
			"sayt": {Type: "search_as_you_type"},
		},
	})

	cases := []struct {
		name string
		q    *esast.Query
		want bool
	}{
		{"phrase_tilde_with_slop", &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"body": {Query: "foo~bar baz", Slop: 2}}}, false},
		{"phrase_english_analyzer", &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"eng": {Query: "hello world"}}}, false},
		{"phrase_prefix_english_analyzer", &esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"eng": {Query: "hello w"}}}, false},
		{"phrase_prefix_sayt", &esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"sayt": {Query: "hello"}}}, false},
		{"multi_match_slop", &esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "hello world", Fields: []string{"body"}, Type: "phrase", Slop: 2}}, false},
		{"multi_match_tilde", &esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "foo~bar", Fields: []string{"body"}}}, false},
		{"phrase_standard_clean", &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"body": {Query: "hello world"}}}, true},
	}
	for _, tc := range cases {
		if got := querySupportsNativeDorisScoreForSchemaWithRTR89(tc.q, sc, nil); got != tc.want {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRound91_Doris41ScoreTopNSingleOrderExpr(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_topn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"price": {Type: "double"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{
		ES8Compat:           true,
		UseDoris4SearchFunc: true,
	})
	size := 5
	matchQ := &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}}

	// Default sort and explicit sole [{"_score":"desc"}] emit single-expression ORDER BY `_score` DESC.
	for _, tc := range []struct {
		name string
		sort esast.SortSlice
	}{
		{"default_sort", nil},
		{"sole_score_desc", esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}}}},
	} {
		p, err := tr.BuildSearchPlan(&esast.SearchRequest{Size: &size, Query: matchQ, Sort: tc.sort})
		if err != nil {
			t.Fatalf("%s: BuildSearchPlan failed: %v", tc.name, err)
		}
		if !strings.Contains(p.HitsSQL, "score() AS `_score`") {
			t.Fatalf("%s: expected score() AS `_score`, got:\n%s", tc.name, p.HitsSQL)
		}
		if !strings.Contains(p.HitsSQL, "ORDER BY `_score` DESC LIMIT 5") {
			t.Fatalf("%s: expected single-expression ORDER BY `_score` DESC LIMIT 5, got:\n%s", tc.name, p.HitsSQL)
		}
		if strings.Contains(p.HitsSQL, "ORDER BY `_score` DESC, `_id` ASC") {
			t.Fatalf("%s: unexpected tie-breaker with score(), got:\n%s", tc.name, p.HitsSQL)
		}
	}

	// Multi-sort falls back cleanly (no native score(), preserves multi-column ORDER BY).
	for _, tc := range []struct {
		name string
		sort esast.SortSlice
	}{
		{"score_and_id", esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}}, {Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}}},
		{"score_and_price", esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}}, {Entry: esast.SortFieldSpec{Field: "price", Order: "asc"}}}},
	} {
		p, err := tr.BuildSearchPlan(&esast.SearchRequest{Size: &size, Query: matchQ, Sort: tc.sort})
		if err != nil {
			t.Fatalf("%s: BuildSearchPlan failed: %v", tc.name, err)
		}
		if strings.Contains(p.HitsSQL, "score()") {
			t.Fatalf("%s: expected fallback without score(), got:\n%s", tc.name, p.HitsSQL)
		}
		if !strings.Contains(p.HitsSQL, ", ") {
			t.Fatalf("%s: expected multi-column ORDER BY preserved, got:\n%s", tc.name, p.HitsSQL)
		}
	}
}

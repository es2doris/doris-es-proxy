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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound79AggHelpersDirectCoverageR79(t *testing.T) {
	t.Parallel()

	// compositeSourceOrderIsDescR79
	if !compositeSourceOrderIsDescR79("desc") || !compositeSourceOrderIsDescR79(" DESC ") {
		t.Fatalf("expected true for string desc")
	}
	if compositeSourceOrderIsDescR79("asc") {
		t.Fatalf("expected false for string asc")
	}
	if !compositeSourceOrderIsDescR79(map[string]any{"order": "desc"}) {
		t.Fatalf("expected true for map desc")
	}
	if compositeSourceOrderIsDescR79(map[string]any{"order": "asc"}) {
		t.Fatalf("expected false for map asc")
	}
	if compositeSourceOrderIsDescR79(123) {
		t.Fatalf("expected false for non-string/map")
	}

	// formatCompositeAfterNumericLiteralR79
	numCases := []struct {
		in   any
		want string
		ok   bool
	}{
		{json.Number("42"), "42", true},
		{json.Number("not-a-num"), "", false},
		{float64(3.5), "3.5", true},
		{math.NaN(), "", false},
		{math.Inf(1), "", false},
		{int(7), "7", true},
		{int64(99), "99", true},
		{" 123.45 ", "123.45", true},
		{"2026-03-09T00:00:00Z", "1773014400000", true},
		{"not-a-number-or-date", "", false},
		{true, "", false},
	}
	for _, tc := range numCases {
		got, ok := formatCompositeAfterNumericLiteralR79(tc.in)
		if ok != tc.ok || (tc.ok && got != tc.want) {
			t.Fatalf("formatCompositeAfterNumericLiteralR79(%v) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	// formatCompositeAfterKeywordValR79
	if got := formatCompositeAfterKeywordValR79(json.Number("9007199254740993")); got != "9007199254740993" {
		t.Fatalf("unexpected json.Number keyword format: %q", got)
	}
	if got := formatCompositeAfterKeywordValR79(float64(1e19)); got != "10000000000000000000" {
		t.Fatalf("unexpected uint64-range float64 keyword format: %q", got)
	}
	if got := formatCompositeAfterKeywordValR79(float64(1e21)); got == "" {
		t.Fatalf("unexpected empty huge float64 keyword format")
	}
	if got := formatCompositeAfterKeywordValR79(float64(-42)); got != "-42" {
		t.Fatalf("unexpected negative int float64 keyword format: %q", got)
	}

	// resolveSimpleTermsOrderSQLR79
	kwB := schema.FieldBinding{ESType: "keyword"}
	numB := schema.FieldBinding{ESType: "long"}
	if got := resolveSimpleTermsOrderSQLR79(nil, kwB); got != "`_doc_count` DESC, `_bucket_key` ASC" {
		t.Fatalf("unexpected default order for nil spec: %q", got)
	}
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: map[string]any{"_key": "desc"}}, numB); !strings.Contains(got, "TRY_CAST(`_bucket_key` AS BIGINT) DESC") {
		t.Fatalf("expected numeric TRY_CAST BIGINT key order, got %q", got)
	}
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: map[string]any{"_key": "asc"}}, schema.FieldBinding{ESType: "unsigned_long"}); !strings.Contains(got, "TRY_CAST(`_bucket_key` AS LARGEINT) ASC") {
		t.Fatalf("expected unsigned_long TRY_CAST LARGEINT key order, got %q", got)
	}
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: []map[string]any{{"_count": "asc"}}}, kwB); got != "`_doc_count` ASC, `_bucket_key` ASC" {
		t.Fatalf("unexpected []map order: %q", got)
	}
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: []any{map[string]any{"_term": "desc"}}}, kwB); got != "`_bucket_key` DESC" {
		t.Fatalf("unexpected []any _term order: %q", got)
	}
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: []any{"bad"}}, kwB); got != "`_doc_count` DESC, `_bucket_key` ASC" {
		t.Fatalf("expected default order for malformed []any element, got %q", got)
	}
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: map[string]any{"_count": "sideways"}}, kwB); got != "`_doc_count` DESC, `_bucket_key` ASC" {
		t.Fatalf("expected default order for invalid direction, got %q", got)
	}
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: map[string]any{"subagg": "desc"}}, kwB); got != "`_doc_count` DESC, `_bucket_key` ASC" {
		t.Fatalf("expected default order for unknown key, got %q", got)
	}

	// extractSimpleTermsFilterValuesR79
	if vals, ok := extractSimpleTermsFilterValuesR79(nil, kwB, "tag"); ok || len(vals) != 0 {
		t.Fatalf("expected false for nil include/exclude")
	}
	if vals, ok := extractSimpleTermsFilterValuesR79(&esast.TermsIncludeExclude{Values: []any{"a"}}, numB, "num"); ok || len(vals) != 0 {
		t.Fatalf("expected false for non-string field type")
	}
	lowB := schema.FieldBinding{ESType: "keyword", LowercaseNormalizer: true}
	vals, ok := extractSimpleTermsFilterValuesR79(&esast.TermsIncludeExclude{Values: []any{nil, "Foo", "foo", "Bar"}}, lowB, "tag")
	if !ok || len(vals) != 2 {
		t.Fatalf("expected 2 deduplicated lowercased values, got ok=%v vals=%v", ok, vals)
	}

	// buildCompositeTypedTupleAfterSQLR79
	if sqlStr, ok := buildCompositeTypedTupleAfterSQLR79(nil, nil, nil, nil, nil); ok || sqlStr != "" {
		t.Fatalf("expected false for empty sources")
	}
	if sqlStr, ok := buildCompositeTypedTupleAfterSQLR79(
		[]string{"n"}, []string{"`f__n`"}, []bool{true}, []bool{false}, map[string]any{"n": "bad"},
	); ok || sqlStr != "" {
		t.Fatalf("expected false for unparseable numeric after value")
	}
	sqlStr, ok := buildCompositeTypedTupleAfterSQLR79(
		[]string{"k", "n"},
		[]string{"`f__k`", "`f__n`"},
		[]bool{false, true},
		[]bool{true, false},
		map[string]any{"k": "alpha", "n": 10},
	)
	if !ok || !strings.Contains(sqlStr, "`f__k` < 'alpha'") || !strings.Contains(sqlStr, "`f__n` > 10") {
		t.Fatalf("unexpected composite tuple after SQL: ok=%v sql=%q", ok, sqlStr)
	}
}

func TestTranspilerQueriesAndSortUncoveredBranchesR79(t *testing.T) {
	t.Parallel()

	// 1. match_phrase on english analyzer with stopword gaps (transpiler_queries.go:2532-2546)
	scEng := schema.CompileIndexSchema("es_db", "r79_eng", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":     {Type: "text", Analyzer: "english"},
			"std_body": {Type: "text", Analyzer: "standard"},
			"ts":       {Type: "date"},
			"unum":     {Type: "unsigned_long"},
			"dn":       {Type: "date_nanos"},
		},
	})
	scEng.AutoPartitionColumn = "ts"
	scEng.AutoPartitionInterval = "day"

	trEng := NewTranspiler(scEng, TranspilerOptions{ES8Compat: true})
	compileJSON := func(tr *Transpiler, raw string, scoring bool) CompiledQuery {
		t.Helper()
		var q esast.Query
		if err := json.Unmarshal([]byte(raw), &q); err != nil {
			t.Fatalf("unmarshal query %s failed: %v", raw, err)
		}
		return tr.CompileQuery(&q, scoring, nil)
	}

	cpPhrase := compileJSON(trEng, `{"match_phrase":{"body":{"query":"running and jumping quickly","slop":1}}}`, true)
	if cpPhrase.WhereSQL == "" || cpPhrase.WhereSQL == "FALSE" {
		t.Fatalf("expected english match_phrase SQL, got %+v", cpPhrase)
	}

	// 2. regexp with wildcard field on empty schema -> _all_text fallback (transpiler_queries.go:556-563)
	scEmpty := schema.CompileIndexSchema("es_db", "r79_empty", &esast.MappingSpec{})
	trEmpty := NewTranspiler(scEmpty, TranspilerOptions{})
	cpWildReg := compileJSON(trEmpty, `{"regexp":{"any_*":{"value":"foo.*bar","boost":1.5}}}`, true)
	if !strings.Contains(cpWildReg.WhereSQL, "_all_text") {
		t.Fatalf("expected _all_text fallback for empty schema wildcard regexp, got %+v", cpWildReg)
	}

	// 3. unsigned_long string range bounds in range query (transpiler_queries.go:6669-6683)
	cpUL := compileJSON(trEng, `{"range":{"unum":{"gte":"18446744073709551610","lte":"1e30"}}}`, false)
	if cpUL.WhereSQL == "" || cpUL.WhereSQL == "FALSE" {
		t.Fatalf("expected unsigned_long range SQL, got %+v", cpUL)
	}

	// 4. term query on auto-partition date field with epoch 0 and non-zero (transpiler_queries.go:5421-5429)
	cpZeroTS := compileJSON(trEng, `{"term":{"ts":0}}`, false)
	if !strings.Contains(cpZeroTS.WhereSQL, "f__ts") {
		t.Fatalf("expected auto-partition epoch 0 SQL, got %+v", cpZeroTS)
	}
	cpBadTS := compileJSON(trEng, `{"term":{"ts":"not-a-date"}}`, false)
	if cpBadTS.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for invalid auto-partition date term, got %+v", cpBadTS)
	}

	// 5. common_terms with impossible low/high MSM (round62_transpiler.go:2753-2769)
	trCommon := NewTranspiler(scEng, TranspilerOptions{
		ES8Compat: true,
		TermDocFreqFn: func(colExpr string, terms []string, caseSensitive bool) (int, map[string]int) {
			return 1000, map[string]int{"the": 900, "rare": 1}
		},
	})
	_ = compileJSON(trCommon, `{"common":{"std_body":{"query":"the rare","cutoff_frequency":0.1,"low_freq_operator":"or","high_freq_operator":"or","minimum_should_match":{"low_freq":5}}}}`, true)
	_ = compileJSON(trCommon, `{"common":{"std_body":{"query":"the rare","cutoff_frequency":0.1,"low_freq_operator":"or","high_freq_operator":"or","minimum_should_match":{"high_freq":5}}}}`, true)
	cpBoth := compileJSON(trCommon, `{"common":{"std_body":{"query":"the rare","cutoff_frequency":0.1,"low_freq_operator":"or","high_freq_operator":"or","minimum_should_match":{"low_freq":5,"high_freq":5}}}}`, false)
	if cpBoth.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE when both common_terms groups fail MSM, got %+v", cpBoth)
	}

	// 6. parseIPv6CIDRHexBounds with IPv4-mapped IPv6 CIDR (transpiler_sort_helpers.go:154-167)
	if s, e, ok := parseIPv6CIDRHexBounds("::ffff:192.0.2.0/120"); !ok || s == "" || e == "" {
		t.Fatalf("expected IPv4-mapped IPv6 CIDR bounds, got ok=%v s=%q e=%q", ok, s, e)
	}
	if _, _, ok := parseIPv6CIDRHexBounds("invalid"); ok {
		t.Fatalf("expected false for invalid IPv6 CIDR")
	}

	// 7. function_score decay on date_nanos with string numeric origin (round72_transpiler_sort_queries.go:3693-3699)
	cpDecay := compileJSON(trEng, `{"function_score":{"query":{"match_all":{}},"functions":[{"gauss":{"dn":{"origin":"1700000000000","scale":"10d"}}}]}}`, true)
	if cpDecay.ScoreSQL == "" || cpDecay.ScoreSQL == "0.0" {
		t.Fatalf("expected decay score SQL on date_nanos, got %+v", cpDecay)
	}

	// 8. ComputeESMedianAbsoluteDeviationWithVersion (round61_transpiler.go:266-284)
	if got := ComputeESMedianAbsoluteDeviationWithVersion([]float64{math.NaN()}, 100, false); got != nil {
		t.Fatalf("expected nil MAD for all-NaN input, got %v", *got)
	}
	if got := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4, 10}, 100, true); got == nil || *got < 0 {
		t.Fatalf("expected valid MAD, got %v", got)
	}
}

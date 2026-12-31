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

package proxy

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"testing"
)

func TestRound98CovCEvalTryCastBodyArraysAndJSON(t *testing.T) {
	memo := newMemExprEvalMemoR85()

	// Helper to invoke evalTryCastBodyR63MemMemoR85 concisely.
	call := func(row map[string]any, expr string) any {
		return evalTryCastBodyR63MemMemoR85(row, expr, 0, memo)
	}

	// v == nil fallback branches (JSON raw string, quoted literal, float literal, nil).
	_ = call(map[string]any{"_doc": map[string]any{"a": 1}}, "`_source` AS STRING")
	if got := call(map[string]any{}, "'42' AS BIGINT"); got != int64(42) {
		t.Fatalf("expected 42 from string literal, got %#v", got)
	}
	if got := call(map[string]any{}, "3.5 AS DOUBLE"); got != float64(3.5) {
		t.Fatalf("expected 3.5 from float literal, got %#v", got)
	}
	if got := call(map[string]any{}, "`missing` AS BIGINT"); got != nil {
		t.Fatalf("expected nil for missing col, got %#v", got)
	}

	// BIGINT / INT array and scalar edge cases.
	if got := call(map[string]any{"x": uint64(math.MaxUint64)}, "`x` AS BIGINT"); got != nil {
		t.Fatalf("expected nil for overflow uint64, got %#v", got)
	}
	if got := call(map[string]any{"x": math.NaN()}, "`x` AS BIGINT"); got != nil {
		t.Fatalf("expected nil for NaN, got %#v", got)
	}
	if got := call(map[string]any{"x": json.Number("12.5")}, "`x` AS BIGINT"); got != nil {
		t.Fatalf("expected nil for non-int json.Number, got %#v", got)
	}
	if got := call(map[string]any{"x": ""}, "`x` AS BIGINT"); got != nil {
		t.Fatalf("expected nil for empty string, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{"bad"}}, "`x` AS BIGINT"); got != nil {
		t.Fatalf("expected nil for invalid bigint slice, got %#v", got)
	}
	// DOUBLE / FLOAT array and scalar edge cases.
	if got := call(map[string]any{"x": ""}, "`x` AS DOUBLE"); got != nil {
		t.Fatalf("expected nil for empty string double, got %#v", got)
	}
	if got := call(map[string]any{"x": math.Inf(1)}, "`x` AS DOUBLE"); got != nil {
		t.Fatalf("expected nil for +Inf double, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{"bad"}}, "`x` AS DOUBLE"); got != nil {
		t.Fatalf("expected nil for invalid double slice, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{1.5, "2.5"}}, "`x` AS DOUBLE"); !reflect.DeepEqual(got, []any{1.5, 2.5}) {
		t.Fatalf("unexpected double slice: %#v", got)
	}

	// ARRAY<STRING>
	if got := call(map[string]any{"x": "not-json"}, "`x` AS ARRAY<STRING>"); got != nil {
		t.Fatalf("expected nil for invalid array<string> json, got %#v", got)
	}
	if got := call(map[string]any{"x": `["a", 1]`}, "`x` AS ARRAY<STRING>"); !reflect.DeepEqual(got, []string{"a", "1"}) {
		t.Fatalf("unexpected array<string> from json: %#v", got)
	}
	if got := call(map[string]any{"x": map[string]any{"k": "v"}}, "`x` AS ARRAY<STRING>"); got != nil {
		t.Fatalf("expected nil for map cast to array<string>, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{"p", 2}}, "`x` AS ARRAY<STRING>"); got == nil {
		t.Fatalf("expected non-nil for []any cast to array<string>")
	}

	// ARRAY<BIGINT> / ARRAY<INT> / ARRAY<LARGEINT>
	if got := call(map[string]any{"x": []int64{}}, "`x` AS ARRAY<BIGINT>"); got != nil {
		t.Fatalf("expected nil for empty []int64, got %#v", got)
	}
	if got := call(map[string]any{"x": []int64{1, 2}}, "`x` AS ARRAY<BIGINT>"); !reflect.DeepEqual(got, []int64{1, 2}) {
		t.Fatalf("unexpected []int64: %#v", got)
	}
	if got := call(map[string]any{"x": []string{}}, "`x` AS ARRAY<BIGINT>"); got != nil {
		t.Fatalf("expected nil for empty []string, got %#v", got)
	}
	if got := call(map[string]any{"x": []string{"10", "20.0"}}, "`x` AS ARRAY<BIGINT>"); !reflect.DeepEqual(got, []int64{10, 20}) {
		t.Fatalf("unexpected []string->bigint: %#v", got)
	}
	if got := call(map[string]any{"x": []string{"nope"}}, "`x` AS ARRAY<BIGINT>"); got != nil {
		t.Fatalf("expected nil for bad []string->bigint, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{}}, "`x` AS ARRAY<INT>"); got != nil {
		t.Fatalf("expected nil for empty []any->int, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{int(1), int64(2), uint64(3), float64(4.0), json.Number("5"), json.Number("6.0"), "7"}}, "`x` AS ARRAY<INT>"); !reflect.DeepEqual(got, []int64{1, 2, 3, 4, 5, 6, 7}) {
		t.Fatalf("unexpected []any->int: %#v", got)
	}
	if got := call(map[string]any{"x": []any{uint64(math.MaxUint64)}}, "`x` AS ARRAY<INT>"); got != nil {
		t.Fatalf("expected nil for overflow uint64 elem, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{math.NaN()}}, "`x` AS ARRAY<INT>"); got != nil {
		t.Fatalf("expected nil for NaN elem, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{json.Number("bad")}}, "`x` AS ARRAY<INT>"); got != nil {
		t.Fatalf("expected nil for bad json.Number elem, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{true}}, "`x` AS ARRAY<INT>"); got != nil {
		t.Fatalf("expected nil for bool elem, got %#v", got)
	}
	if got := call(map[string]any{"x": []float64{}}, "`x` AS ARRAY<LARGEINT>"); got != nil {
		t.Fatalf("expected nil for empty []float64->largeint, got %#v", got)
	}
	if got := call(map[string]any{"x": []float64{3.0, 4.0}}, "`x` AS ARRAY<LARGEINT>"); !reflect.DeepEqual(got, []int64{3, 4}) {
		t.Fatalf("unexpected []float64->largeint: %#v", got)
	}
	if got := call(map[string]any{"x": []float64{math.Inf(1)}}, "`x` AS ARRAY<LARGEINT>"); got != nil {
		t.Fatalf("expected nil for Inf []float64->largeint, got %#v", got)
	}
	if got := call(map[string]any{"x": "not-json"}, "`x` AS ARRAY<BIGINT>"); got != nil {
		t.Fatalf("expected nil for invalid json->array<bigint>, got %#v", got)
	}
	if got := call(map[string]any{"x": "[]"}, "`x` AS ARRAY<BIGINT>"); got != nil {
		t.Fatalf("expected nil for empty json->array<bigint>, got %#v", got)
	}
	if got := call(map[string]any{"x": `[1, 2, "3"]`}, "`x` AS ARRAY<BIGINT>"); !reflect.DeepEqual(got, []int64{1, 2, 3}) {
		t.Fatalf("unexpected json->array<bigint>: %#v", got)
	}
	if got := call(map[string]any{"x": `[1, "bad"]`}, "`x` AS ARRAY<BIGINT>"); got != nil {
		t.Fatalf("expected nil for bad elem json->array<bigint>, got %#v", got)
	}
	if got := call(map[string]any{"x": true}, "`x` AS ARRAY<BIGINT>"); got != nil {
		t.Fatalf("expected nil for bool->array<bigint>, got %#v", got)
	}

	// ARRAY<FLOAT> / ARRAY<DOUBLE>
	if got := call(map[string]any{"x": []float64{}}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for empty []float64->double, got %#v", got)
	}
	if got := call(map[string]any{"x": []float64{1.5, 2.5}}, "`x` AS ARRAY<DOUBLE>"); !reflect.DeepEqual(got, []float64{1.5, 2.5}) {
		t.Fatalf("unexpected []float64->double: %#v", got)
	}
	if got := call(map[string]any{"x": []string{}}, "`x` AS ARRAY<FLOAT>"); got != nil {
		t.Fatalf("expected nil for empty []string->float, got %#v", got)
	}
	if got := call(map[string]any{"x": []string{"1.5", "2.25"}}, "`x` AS ARRAY<FLOAT>"); !reflect.DeepEqual(got, []float64{1.5, 2.25}) {
		t.Fatalf("unexpected []string->float: %#v", got)
	}
	if got := call(map[string]any{"x": []string{"NaN"}}, "`x` AS ARRAY<FLOAT>"); got != nil {
		t.Fatalf("expected nil for NaN []string->float, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{}}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for empty []any->double, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{float64(1.25), int(2), int64(3), uint64(4), json.Number("5.5")}}, "`x` AS ARRAY<DOUBLE>"); !reflect.DeepEqual(got, []float64{1.25, 2, 3, 4, 5.5}) {
		t.Fatalf("unexpected []any->double: %#v", got)
	}
	if got := call(map[string]any{"x": []any{math.NaN()}}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for NaN []any->double, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{json.Number("bad")}}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for bad json.Number []any->double, got %#v", got)
	}
	if got := call(map[string]any{"x": []any{true}}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for bool []any->double, got %#v", got)
	}
	if got := call(map[string]any{"x": "not-json"}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for invalid json->array<double>, got %#v", got)
	}
	if got := call(map[string]any{"x": "[]"}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for empty json->array<double>, got %#v", got)
	}
	if got := call(map[string]any{"x": `[1.5, 2]`}, "`x` AS ARRAY<DOUBLE>"); !reflect.DeepEqual(got, []float64{1.5, 2}) {
		t.Fatalf("unexpected json->array<double>: %#v", got)
	}
	if got := call(map[string]any{"x": `[1.5, "bad"]`}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for bad elem json->array<double>, got %#v", got)
	}
	if got := call(map[string]any{"x": true}, "`x` AS ARRAY<DOUBLE>"); got != nil {
		t.Fatalf("expected nil for bool->array<double>, got %#v", got)
	}

	// JSON and default fallback.
	if got := call(map[string]any{"x": ""}, "`x` AS JSON"); got != nil {
		t.Fatalf("expected nil for empty json, got %#v", got)
	}
	if got := call(map[string]any{"x": "{bad"}, "`x` AS JSON"); got != nil {
		t.Fatalf("expected nil for invalid json, got %#v", got)
	}
	if got := call(map[string]any{"x": `{"k":1}`}, "`x` AS JSON"); got == nil {
		t.Fatalf("expected decoded json map, got nil")
	}
	if got := call(map[string]any{"x": int64(99)}, "`x` AS JSON"); got != int64(99) {
		t.Fatalf("expected 99 for non-string json cast, got %#v", got)
	}
	_ = call(map[string]any{"x": "1.23"}, "`x` AS DECIMAL(10,2)")
}

func TestRound98CovCHasUnboundNelLateralViewBeforeInnerJoin(t *testing.T) {
	// Unbound _nel_1 referenced before being produced.
	sqlUnbound := "SELECT * FROM t LATERAL VIEW EXPLODE_OUTER(`_nel_1`) `t1` AS `_nel_2` INNER JOIN t2 ON t.id = t2.id"
	if !hasUnboundNelLateralViewBeforeInnerJoinR96(sqlUnbound) {
		t.Fatalf("expected unbound _nel_1 to be detected")
	}
	// Backtick-quoted alias produced then consumed before INNER JOIN -> valid.
	sqlBound := "SELECT * FROM t LATERAL VIEW EXPLODE(`arr`) `t1` AS `_nel_1` LATERAL VIEW EXPLODE(`_nel_1`) t2 AS _nel INNER JOIN t3 ON t.id = t3.id"
	if hasUnboundNelLateralViewBeforeInnerJoinR96(sqlBound) {
		t.Fatalf("expected bound _nel_1 to pass")
	}
	// Non-explode LATERAL VIEW, missing open paren, and unclosed paren.
	sqlSkip := "SELECT * FROM t LATERAL VIEW FOO(a) t1 AS x LATERAL VIEW EXPLODE x t2 AS `_nel` LATERAL VIEW EXPLODE(`arr` INNER JOIN t3 ON t.id = t3.id"
	if hasUnboundNelLateralViewBeforeInnerJoinR96(sqlSkip) {
		t.Fatalf("expected malformed/non-explode lateral view to return false")
	}
	// isNelAliasR98 edge cases.
	if !isNelAliasR98("_nel") || !isNelAliasR98("_nel_12") {
		t.Fatalf("expected valid _nel aliases")
	}
	if isNelAliasR98("_nel_abc") || isNelAliasR98("_nel_") || isNelAliasR98("other") {
		t.Fatalf("expected invalid _nel aliases")
	}
}

func TestRound98CovCMiscRound63Membackend(t *testing.T) {
	// hasMatchInCastCoalesceR65Mem: unclosed paren and no match inside.
	if hasMatchInCastCoalesceR65Mem("SELECT `a` MATCH_ANY 'b', CAST(COALESCE(a, 1) AS INT) FROM t") {
		t.Fatalf("expected false when MATCH_ is outside CAST(COALESCE(...))")
	}
	if hasMatchInCastCoalesceR65Mem("SELECT `a` MATCH_ANY 'b', CAST(COALESCE(a, 1 FROM t") {
		t.Fatalf("expected false when CAST(COALESCE( paren is unclosed")
	}

	// evalStrictBitwiseOperandInt64R63Mem edge cases.
	row := map[string]any{
		"u":     uint64(math.MaxUint64),
		"f":     math.NaN(),
		"j":     json.Number("12"),
		"s":     json.Number("12.5"),
		"x_inf": math.Inf(1),
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, ""); ok {
		t.Fatalf("expected empty operand rejected")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`u`"); ok {
		t.Fatalf("expected overflow uint64 rejected")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`f`"); ok {
		t.Fatalf("expected NaN float64 rejected")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`j`"); !ok || v != 12 {
		t.Fatalf("expected 12, got %d ok=%v", v, ok)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`s`"); ok {
		t.Fatalf("expected fractional json.Number rejected")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`x_inf` + 1"); ok {
		t.Fatalf("expected Inf arithmetic rejected")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(map[string]any{}, "1 + 2"); !ok || v != 3 {
		t.Fatalf("expected 3 from 1+2, got %d ok=%v", v, ok)
	}

	// evalDorisJSONLengthR66Mem []string and []float64.
	if got := evalDorisJSONLengthR66Mem(map[string]any{"a": []string{"x", "y"}}, "`a`", ""); got != int64(2) {
		t.Fatalf("expected len 2 for []string, got %#v", got)
	}
	if got := evalDorisJSONLengthR66Mem(map[string]any{"a": []float64{1, 2, 3}}, "`a`", ""); got != int64(3) {
		t.Fatalf("expected len 3 for []float64, got %#v", got)
	}

	// hasNullArithmeticOperandR63Mem.
	if !hasNullArithmeticOperandR63Mem(map[string]any{}, "UNIX_TIMESTAMP(`missing`) + 1") {
		t.Fatalf("expected null propagation for UNIX_TIMESTAMP(missing) + 1")
	}
	if hasNullArithmeticOperandR63Mem(map[string]any{}, "CAST(COALESCE(`a`, FALSE) AS INT)") {
		t.Fatalf("expected false for CAST(COALESCE(a, FALSE) AS INT)")
	}
	if !hasNullArithmeticOperandR63Mem(map[string]any{}, "CAST(`missing` AS INT)") {
		t.Fatalf("expected null propagation for CAST(missing AS INT)")
	}

	// prepareScoreEvaluatorR63Mem / prepareScoreEvaluatorFromRowSliceR63Mem.
	bm25Clause := func(field, term, boost string) string {
		return "(CASE WHEN `" + field + "` MATCH_ANY '" + term + "' THEN " + boost +
			" * (((CHAR_LENGTH(REGEXP_REPLACE(LOWER(COALESCE(CAST(`" + field + "` AS STRING), '')), '[^[:alnum:]_\\']+', ' ')) - " +
			"CHAR_LENGTH(REPLACE(REGEXP_REPLACE(LOWER(COALESCE(CAST(`" + field + "` AS STRING), '')), '[^[:alnum:]_\\']+', ' '), '" + term + "', ''))) / " +
			"CHAR_LENGTH('" + term + "')) * 2.2) / (((CHAR_LENGTH(REGEXP_REPLACE(LOWER(COALESCE(CAST(`" + field + "` AS STRING), '')), '[^[:alnum:]_\\']+', ' ')) - " +
			"CHAR_LENGTH(REPLACE(REGEXP_REPLACE(LOWER(COALESCE(CAST(`" + field + "` AS STRING), '')), '[^[:alnum:]_\\']+', ' '), '" + term + "', ''))) / " +
			"CHAR_LENGTH('" + term + "')) + 1.2 * (1 - 0.75 + 0.75 * 1.0)) ELSE 0.0 END)"
	}
	// Multi-clause non-pure-sum expression + unparsed CASE WHEN skipped.
	multiScore := "(CASE WHEN 1 = 0 THEN 0 ELSE 1 END) + " + bm25Clause("body", "alpha", "2.0") + " * 1.0 + " + bm25Clause("body", "beta", "0.0")
	rows := []map[string]any{
		{"body": "alpha gamma"},
		{"_id": "2", "body": "delta"},
	}
	evalMulti := prepareScoreEvaluatorFromRowSliceR63Mem(rows, multiScore)
	_ = evalMulti(rows[0])
	// Single clause with zero matching docs (docCount == 0).
	evalZero := prepareScoreEvaluatorR63Mem(context.Background(), map[string]map[string]any{"1": {"body": ""}}, bm25Clause("body", "nomatch", "1.0"))
	if got := evalZero(map[string]any{"body": ""}); got != 0 {
		t.Fatalf("expected 0 score when docCount==0, got %v", got)
	}

	// evalRound63AggBranchR63Mem branches.
	noopHaving := func(r []AggRow) []AggRow { return r }
	subAvgBranch := "SELECT 'a1' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(COALESCE(SUM(`s`) / NULLIF(SUM(CAST(`c` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `c` >= 0 GROUP BY `_bucket_key`"
	if _, ok := evalRound63AggBranchR63Mem([]map[string]any{{"grp": "", "s": 1.0, "c": 1.0}, {"grp": "g1", "s": 1.0, "c": 0.0}}, subAvgBranch, noopHaving); !ok {
		t.Fatalf("expected sub avg branch to match")
	}
	topTermsBranch := "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 't1' AS `_agg_name`, CAST(UPPER(`_elem`) AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(SPLIT(`tags`, ',')) `_t` AS `_elem` WHERE `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5) `_agg_sub_1`"
	if _, ok := evalRound63AggBranchR63Mem([]map[string]any{{"tags": "a,b"}}, topTermsBranch, noopHaving); !ok {
		t.Fatalf("expected top terms branch to match")
	}
	subTermsBranch := "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 't2' AS `_agg_name`, CONCAT_WS('\\x1f', CAST(`grp` AS STRING), CAST(UPPER(`_sub_elem_1`) AS STRING)) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(SPLIT(`tags`, ',')) `_sub_t_1` AS `_sub_elem_1` WHERE (`grp` IS NOT NULL) AND `_sub_elem_1` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5) `_agg_sub_2`"
	if _, ok := evalRound63AggBranchR63Mem([]map[string]any{{"grp": "", "tags": "a"}, {"grp": "g1", "tags": "a,b"}}, subTermsBranch, noopHaving); !ok {
		t.Fatalf("expected sub terms branch to match")
	}

	// recordDDLStringColumnsR63Mem skips `_doc`.
	sc := map[string]map[string]bool{}
	recordDDLStringColumnsR63Mem(sc, "CREATE TABLE `db`.`idx_r98` (`_doc` STRING, `title` VARCHAR(64))")
	if sc["idx_r98"]["_doc"] || !sc["idx_r98"]["title"] {
		t.Fatalf("unexpected recorded string cols: %#v", sc["idx_r98"])
	}
	// evalCastDateTimeV2R63MemMemoR85 depth guard and empty string.
	if got := evalCastDateTimeV2R63MemMemoR85(map[string]any{"x": ""}, "`x`", "DATETIMEV2(3)", maxMemExprDepthR85+1, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil on max depth, got %#v", got)
	}
	if got := evalCastDateTimeV2R63MemMemoR85(map[string]any{"x": "   "}, "`x`", "DATETIMEV2(3)", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil on blank datetime string, got %#v", got)
	}
}

func TestRound98CovCSliceContainsNilAndDistinctCount(t *testing.T) {
	if sliceContainsNilR98("not-slice") {
		t.Fatalf("expected false for non-slice")
	}
	if sliceContainsNilR98([]any{1, "a"}) {
		t.Fatalf("expected false for slice without nil")
	}
	if !sliceContainsNilR98([]any{1, nil, "a"}) {
		t.Fatalf("expected true for slice with nil")
	}
	if got := extractDistinctCountExprR98("SELECT COUNT(*) FROM t"); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
	if got := extractDistinctCountExprR98("COUNT(DISTINCT COALESCE(a, 'it''s)', `col)`))"); got != "COALESCE(a, 'it''s)', `col)`)" {
		t.Fatalf("unexpected extracted expr: %q", got)
	}
	if got := extractDistinctCountExprR98("COUNT(DISTINCT (`a`"); got != "" {
		t.Fatalf("expected empty for unclosed paren, got %q", got)
	}
}

func TestRound98CovCArrayFlattenAndToStringSlice(t *testing.T) {
	memo := newMemExprEvalMemoR85()
	if got := resolveColumnValueMemoR85(map[string]any{}, "ARRAY_FLATTEN(`missing`)", 0, memo); got != nil {
		t.Fatalf("expected nil for missing ARRAY_FLATTEN, got %#v", got)
	}
	flatRow := map[string]any{
		"a": []any{
			nil,
			[]string{"s1", "s2"},
			[]float64{1.5},
			[]int64{2},
			`[3, 4]`,
			"plain",
			int(5),
		},
		"b": []string{"solo"},
	}
	gotFlat := resolveColumnValueMemoR85(flatRow, "ARRAY_FLATTEN(`a`)", 0, memo)
	if res, ok := gotFlat.([]any); !ok || len(res) != 8 {
		t.Fatalf("expected 8 flattened items, got %#v", gotFlat)
	}
	gotFlatNonAny := resolveColumnValueMemoR85(flatRow, "ARRAY_FLATTEN(`b`)", 0, memo)
	if res, ok := gotFlatNonAny.([]any); !ok || len(res) != 1 {
		t.Fatalf("expected 1 flattened item from []string, got %#v", gotFlatNonAny)
	}

	// toStringSlice exhaustive type switches.
	if got := toStringSlice(""); got != nil {
		t.Fatalf("expected nil for empty string, got %#v", got)
	}
	if got := toStringSlice("hi"); !reflect.DeepEqual(got, []string{"hi"}) {
		t.Fatalf("unexpected string slice: %#v", got)
	}
	if got := toStringSlice([]string{"a"}); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("unexpected []string: %#v", got)
	}
	if got := toStringSlice([]int64{1, 2}); !reflect.DeepEqual(got, []string{"1", "2"}) {
		t.Fatalf("unexpected []int64: %#v", got)
	}
	if got := toStringSlice([]int{3, 4}); !reflect.DeepEqual(got, []string{"3", "4"}) {
		t.Fatalf("unexpected []int: %#v", got)
	}
	if got := toStringSlice([]uint64{5, 6}); !reflect.DeepEqual(got, []string{"5", "6"}) {
		t.Fatalf("unexpected []uint64: %#v", got)
	}
	if got := toStringSlice([]float64{1.5}); !reflect.DeepEqual(got, []string{"1.5"}) {
		t.Fatalf("unexpected []float64: %#v", got)
	}
	if got := toStringSlice([]any{nil, map[string]any{"k": 1}, []any{2}, true}); len(got) != 3 {
		t.Fatalf("expected 3 items from []any, got %#v", got)
	}
	if got := toStringSlice(123); got != nil {
		t.Fatalf("expected nil for int default, got %#v", got)
	}

	// memArrayMapCastType edge cases.
	if ok, _ := memArrayMapCastType("ARRAY_REMOVE(ARRAY_MAP(x -> x, arr), NULL)"); ok {
		t.Fatalf("expected false for identity lambda")
	}
	if ok, _ := memArrayMapCastType("ARRAY_MAP()"); ok {
		t.Fatalf("expected false for empty ARRAY_MAP")
	}
	if ok, _ := memArrayMapCastType("ARRAY_MAP(noarrow)"); ok {
		t.Fatalf("expected false for missing arrow")
	}
}

func TestRound98CovCBucketKeyAndCoalesceAndDateFormat(t *testing.T) {
	memo := newMemExprEvalMemoR85()

	// evalBucketKeyExprs: CONCAT_WS skipping empty, CONCAT '\x1f' skipping empty, json_extract_string []any.
	if got := evalBucketKeyExprs(map[string]any{"a": []any{"", "x"}, "b": "y"}, "CONCAT_WS(',', `a`, `b`)"); !reflect.DeepEqual(got, []string{"x,y"}) {
		t.Fatalf("unexpected CONCAT_WS result: %#v", got)
	}
	if got := evalBucketKeyExprs(map[string]any{"a": []any{"", "x"}, "b": "y"}, "CONCAT(`a`, '\\x1f', `b`)"); !reflect.DeepEqual(got, []string{"x\x1fy"}) {
		t.Fatalf("unexpected CONCAT result: %#v", got)
	}
	jsonRow := map[string]any{"doc": `{"tags":["a","",null,"a","b"]}`}
	if got := evalBucketKeyExprs(jsonRow, "CAST(json_extract_string(`doc`, '$.tags') AS STRING)"); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("unexpected json_extract_string bucket keys: %#v", got)
	}
	if got := evalBucketKeyExprs(map[string]any{"arr": []any{nil, "z"}}, "`arr`"); !reflect.DeepEqual(got, []string{"z"}) {
		t.Fatalf("unexpected []any bucket keys: %#v", got)
	}

	// COALESCE edge cases.
	if got := resolveColumnValueMemoR85(map[string]any{}, "COALESCE(NULL, '')", 0, memo); got != "" {
		t.Fatalf("expected empty string last arg in COALESCE, got %#v", got)
	}
	if got := resolveColumnValueMemoR85(map[string]any{}, "COALESCE(NULL, 42)", 0, memo); got == nil {
		t.Fatalf("expected 42 from integer arg in COALESCE")
	}
	if got := resolveColumnValueMemoR85(map[string]any{}, "COALESCE(NULL, 3.14)", 0, memo); got == nil {
		t.Fatalf("expected 3.14 from float arg in COALESCE")
	}
	if got := resolveColumnValueMemoR85(map[string]any{}, "COALESCE(NULL, TRUE)", 0, memo); got != true {
		t.Fatalf("expected true last arg in COALESCE, got %#v", got)
	}
	if got := resolveColumnValueMemoR85(map[string]any{}, "COALESCE(NULL, 1 + 2)", 0, memo); got != float64(3) {
		t.Fatalf("expected 3 from arithmetic arg in COALESCE, got %#v", got)
	}

	// DATE_FORMAT with arithmetic expr, millisecond epoch, and format verbs.
	df := resolveColumnValueMemoR85(map[string]any{"t0": float64(1700000000000)}, "DATE_FORMAT(`t0` + 500, '%Y-%m-%d %H:%i:%s %T %F %f %% %z')", 0, memo)
	if df == nil {
		t.Fatalf("expected non-nil DATE_FORMAT output")
	}
	// CONCAT returning nil when an arg is nil.
	if got := resolveColumnValueMemoR85(map[string]any{"a": "hi"}, "CONCAT(`a`, `missing`)", 0, memo); got != nil {
		t.Fatalf("expected nil CONCAT with missing arg, got %#v", got)
	}
	// LENGTH / CHAR_LENGTH on []any containing nil.
	if got := resolveColumnValueMemoR85(map[string]any{"arr": []any{"ab", nil, "é"}}, "CHAR_LENGTH(`arr`)", 0, memo); !reflect.DeepEqual(got, []any{int64(2), int64(1)}) {
		t.Fatalf("unexpected CHAR_LENGTH slice: %#v", got)
	}
	if got := resolveColumnValueMemoR85(map[string]any{"arr": []any{"ab", nil, "é"}}, "LENGTH(`arr`)", 0, memo); !reflect.DeepEqual(got, []any{int64(2), int64(2)}) {
		t.Fatalf("unexpected LENGTH slice: %#v", got)
	}
	// ARRAY_MIN / ARRAY_MAX with mixed types including IPv4 fallback and numeric map.
	if got := resolveColumnValueMemoR85(map[string]any{"ips": []any{"10.0.0.2", "not-ip"}}, "ARRAY_MIN(`ips`)", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil ARRAY_MIN on mixed IPv4")
	}
	if got := resolveColumnValueMemoR85(map[string]any{"a": []any{"abc", 1.5}}, "ARRAY_MAX(ARRAY_MAP(x -> CAST(x AS DOUBLE), `a`))", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil from ARRAY_MAX mixed double map")
	}
	if got := resolveColumnValueMemoR85(map[string]any{"a": []any{1.5, "abc"}}, "ARRAY_MAX(ARRAY_MAP(x -> CAST(x AS DOUBLE), `a`))", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil from ARRAY_MAX mixed double map 2")
	}
	if got := resolveColumnValueMemoR85(map[string]any{"a": []any{1, 2}}, "ARRAY_MAX(ARRAY_MAP(x -> CAST(x AS DOUBLE), `a`))", 0, newMemExprEvalMemoR85()); got != float64(2) {
		t.Fatalf("expected 2.0 from ARRAY_MAX double map, got %#v", got)
	}
	// Fresh memo for COALESCE cases.
	if got := resolveColumnValueMemoR85(map[string]any{}, "COALESCE(NULL, 42)", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected 42 from integer arg in COALESCE")
	}
	if got := resolveColumnValueMemoR85(map[string]any{}, "COALESCE(NULL, 3.14)", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected 3.14 from float arg in COALESCE")
	}
}

func TestRound98CovCTimeHelpersAndSearchDSL(t *testing.T) {
	memo := newMemExprEvalMemoR85()

	// memEvalFromUnixtime: arithmetic expr, NaN/Inf, nsec boundary.
	if got := memEvalFromUnixtime(map[string]any{}, "100 + 0.0"); got == nil {
		t.Fatalf("expected non-nil from arithmetic unixtime")
	}
	if got := memEvalFromUnixtime(map[string]any{"x": math.Inf(1)}, "`x` + 1"); got != nil {
		t.Fatalf("expected nil for Inf unixtime, got %#v", got)
	}
	if got := memEvalFromUnixtime(map[string]any{"s": float64(-0.0000000001)}, "`s`"); got == nil {
		t.Fatalf("expected non-nil for tiny negative unixtime")
	}

	// memEvalDaysAddR79MemoR85: arithmetic dayExpr and missing dayExpr.
	if got := memEvalDaysAddR79MemoR85(map[string]any{"dt": "2025-01-01 00:00:00"}, "`dt`", "1 + 2", 0, memo); got == nil {
		t.Fatalf("expected non-nil from days_add arithmetic")
	}
	if got := memEvalDaysAddR79MemoR85(map[string]any{"dt": "2025-01-01 00:00:00", "d": math.Inf(1)}, "`dt`", "`d` + 1", 0, memo); got != nil {
		t.Fatalf("expected nil from days_add Inf, got %#v", got)
	}
	if got := memEvalDaysAddR79MemoR85(map[string]any{"dt": "2025-01-01 00:00:00", "d": "bad"}, "`dt`", "`d`", 0, memo); got != nil {
		t.Fatalf("expected nil from days_add bad str, got %#v", got)
	}

	// memEvalSecondsAddMemoR85: fast pair and standard path (fresh memo per row).
	fastDt := "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((`s` + 0) / 86400.0, 0) AS INT))"
	fastSec := "TRY_CAST((`s` + 0) % 86400 AS INT)"
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-01 00:00:00", "s": float64(60)}, fastDt, fastSec, 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil from fast seconds_add float")
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-01 00:00:00", "s": "bad"}, fastDt, fastSec, 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil from fast seconds_add coerced bad str")
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-01 00:00:00", "s": nil}, fastDt, fastSec, 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil from fast seconds_add nil s, got %#v", got)
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-01 00:00:00", "s": float64(90)}, "`dt`", "`s`", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil from standard seconds_add float")
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-01 00:00:00"}, "`dt`", "1 + 2", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil from standard seconds_add arithmetic")
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-01 00:00:00", "s": "bad"}, "`dt`", "`s`", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil from standard seconds_add bad str, got %#v", got)
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-01 00:00:00"}, "`dt`", "missing_col_xyz", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil from standard seconds_add missing col, got %#v", got)
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-01 00:00:00"}, fastDt, "TRY_CAST((`s` + 0) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil from fast seconds_add missing s, got %#v", got)
	}

	// evalDoris4SearchDSLR80Mem: NOT, hasReqPos, hasOpt, excluded-only.
	sRow := map[string]any{"msg": "alpha beta"}
	if !evalDoris4SearchDSLR80Mem(sRow, "NOT gamma", "msg", "OR") {
		t.Fatalf("expected NOT gamma to match")
	}
	if !evalDoris4SearchDSLR80Mem(sRow, "alpha NOT gamma", "msg", "OR") {
		t.Fatalf("expected alpha NOT gamma to match")
	}
	if evalDoris4SearchDSLR80Mem(sRow, "NOT alpha", "msg", "OR") {
		t.Fatalf("expected NOT alpha not to match")
	}
	if !evalDoris4SearchDSLR80Mem(sRow, "-gamma", "msg", "OR") {
		t.Fatalf("expected -gamma to match")
	}
	if !evalDoris4SearchDSLR80Mem(sRow, "+alpha beta", "msg", "OR") {
		t.Fatalf("expected +alpha beta to match")
	}
	if !evalDoris4SearchDSLR80Mem(sRow, "alpha gamma", "msg", "OR") {
		t.Fatalf("expected alpha gamma OR to match")
	}
	if evalDoris4SearchDSLR80Mem(sRow, "zeta gamma", "msg", "OR") {
		t.Fatalf("expected zeta gamma OR not to match")
	}
}

func TestRound98CovCSurgicalMembackend(t *testing.T) {
	// splitHitsWhereBody single predicate branch.
	m1, m2 := splitHitsWhereBody("`a` = 1")
	if m1 != "`a` = 1" || m2 != "TRUE" {
		t.Fatalf("unexpected splitHitsWhereBody: %q %q", m1, m2)
	}

	// evalNumericExpr TRUNCATE() with no args.
	if got := evalNumericExpr(map[string]any{}, "TRUNCATE()"); got != 0 {
		t.Fatalf("expected 0 from TRUNCATE(), got %v", got)
	}

	// resolveColumnValueMemoR85 surgical branches.
	if got := resolveColumnValueMemoR85(map[string]any{"_doc": `{"d":"2025-01-01T00:00:00Z"}`}, "CAST(json_extract_string(`_doc`, '$.d') AS BIGINT)", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected epoch millis from json_extract_string CAST AS BIGINT")
	}
	if got := resolveColumnValueMemoR85(map[string]any{}, "SUBSTRING(`missing`, 1, 2)", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil from SUBSTRING missing, got %#v", got)
	}
	if got := resolveColumnValueMemoR85(map[string]any{"ts": "2025-01-01 00:00:00.500"}, "CAST(UNIX_TIMESTAMP(`ts`) AS BIGINT)", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected rounded bigint from CAST(UNIX_TIMESTAMP AS BIGINT)")
	}
	if got := resolveColumnValueMemoR85(map[string]any{}, "CAST(CASE WHEN 1 = 1 THEN 7 ELSE 0 END AS INT)", 0, newMemExprEvalMemoR85()); got != int64(7) {
		t.Fatalf("expected 7 from CAST(CASE WHEN ... AS INT), got %#v", got)
	}

	// arrays_overlap fallback to compareAny.
	if !evalWhereExpr(map[string]any{"x": []any{"1.0"}}, "arrays_overlap(`x`, [1])") {
		t.Fatalf("expected arrays_overlap numeric string match")
	}

	// expandRound62LeadingJoinR62Mem default fallthrough.
	if _, _, ok := expandRound62LeadingJoinR62Mem(nil, nil, "`base_matched` INNER JOIN (SELECT 1) `_x` ON 1 = 1"); ok {
		t.Fatalf("expected unmatched join subquery to return false")
	}

	// finalizeMemTermsBucketsR79 incSet exclusion and non-numeric fallback compare.
	// Note: splitTopLevelLogicalOp requires " AND " to return non-empty parts.
	noop := func(r []AggRow) []AggRow { return r }
	gotRows := finalizeMemTermsBucketsR79(
		noop,
		"agg1",
		map[string]int64{"a": 2, "b": 2, "c": 2, "d": 2, "z": 2},
		"`_bucket_key` IN ('a', 'b', 'c', 'd') AND `_doc_count` >= 1",
		"TRY_CAST(`_bucket_key` AS DOUBLE) ASC",
		0,
	)
	if len(gotRows) != 4 || gotRows[0].BucketKey != "a" || gotRows[3].BucketKey != "d" {
		t.Fatalf("unexpected finalizeMemTermsBucketsR79 rows: %#v", gotRows)
	}

	// evalAggBranch: topFilteredBuckets limit truncation (reAggNestedTerms) and ascFilteredBuckets (reAggSubTerms).
	nestedBranch := "SELECT 'nt' AS `_agg_name`, json_extract_string(`_nel`, '$.k') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`items`) `_nt` AS `_nel` WHERE json_extract_string(`_nel`, '$.k') IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 1"
	ntRows := evalAggBranch([]map[string]any{
		{"items": []string{`{"k":"a"}`}},
		{"items": []string{`{"k":"b"}`}},
	}, nestedBranch)
	if len(ntRows) != 1 {
		t.Fatalf("expected 1 truncated nested terms row, got %#v", ntRows)
	}
	subTermsBranch := "SELECT 'st' AS `_agg_name`, CONCAT(CAST(`p` AS STRING), '\\x1f', CAST(`c` AS STRING)) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE TRUE GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC"
	stRows := evalAggBranch([]map[string]any{
		{"p": "g1", "c": "x"},
		{"p": "g1", "c": "x"},
		{"p": "g1", "c": "y"},
	}, subTermsBranch)
	if len(stRows) != 2 || stRows[0].DocCount != 1 {
		t.Fatalf("expected 2 asc sub terms rows with count 1 first, got %#v", stRows)
	}

	// evalAggBranch: reAggSubRawValues with empty parent bucket key skipped.
	rawValsBranch := "SELECT '__raw_vals__r1' AS `_agg_name`, CONCAT(CAST(`grp` AS STRING), '\\x1f', '_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(CAST(`v` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `grp`"
	_ = evalAggBranch([]map[string]any{
		{"grp": []any{"", "g1"}, "v": 1.5},
	}, rawValsBranch)

	// evalAggBranch: reAggSubTerms with COUNT(DISTINCT `non_id`)? Exercise CONCAT empty bucket key & nested metrics.
	subTermsEmptyKey := "SELECT 'st2' AS `_agg_name`, CONCAT(CAST(`p` AS STRING), '\\x1f', CAST(`c` AS STRING)) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE TRUE GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC"
	_ = evalAggBranch([]map[string]any{
		{"p": "", "c": "x"},
	}, subTermsEmptyKey)

	// evalBucketKeyExpr LARGEINT histogram with nil value (membackend.go:3815).
	if got := evalBucketKeyExpr(map[string]any{}, "CAST(CAST(FLOOR((`x` - 0) / 10) AS LARGEINT) * 10 + 0 AS STRING)"); got != "" {
		t.Fatalf("expected empty key for nil LARGEINT histogram, got %q", got)
	}

	// MemoryBackend.QueryHits with __tsid NULL vs non-NULL sort.
	mb := NewMemoryBackend(false)
	ctx := context.Background()
	payload := []byte("{\"_id\":\"1\",\"__tsid\":\"aaa\",\"__DORIS_DELETE_SIGN__\":0}\n{\"_id\":\"2\",\"__DORIS_DELETE_SIGN__\":0}\n")
	if err := mb.StreamLoad(ctx, "idx_r98_c", payload, false); err != nil {
		t.Fatalf("StreamLoad failed: %v", err)
	}
	hits, err := mb.QueryHits(ctx, "SELECT `_id`, `_version`, `_source`, score() AS `_score`, CAST(-1 AS BIGINT) AS `_total_hits` FROM `db`.`idx_r98_c` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `__tsid` ASC LIMIT 10 OFFSET 0")
	if err != nil {
		t.Fatalf("QueryHits failed: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 hits, got %d", len(hits))
	}

	// MemoryBackend collapse max score query with score() via QueryRows (membackend.go:839).
	if _, err := mb.QueryRows(ctx, "SELECT CAST(MAX(`_score`) AS DOUBLE) AS `_overall_max_score` FROM (SELECT score() AS `_score` FROM `db`.`idx_r98_c` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_scored`"); err != nil {
		t.Fatalf("QueryRows collapse max score failed: %v", err)
	}

	// evalAggBranch: reAggDateHist duplicate bucket in single row (membackend.go:1966).
	dhBranch := "SELECT 'dh' AS `_agg_name`, CAST(CAST(FLOOR(`ts` / 1000) * 1000 AS BIGINT) AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `ts` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS BIGINT) ASC"
	if got := evalAggBranch([]map[string]any{{"_id": "1", "ts": []any{int64(1000), int64(1500)}}}, dhBranch); len(got) != 1 || got[0].DocCount != 1 {
		t.Fatalf("expected 1 deduped date hist bucket, got %#v", got)
	}

	// evalAggBranch: reAggDateHistGeneric with shareOffMemo and missing _id (membackend.go:2021).
	dhGenBranch := "SELECT 'dhg' AS `_agg_name`, `ts` AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE([0]) `_rng_t` AS `_off` WHERE TRUE GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS BIGINT) ASC"
	if got := evalAggBranch([]map[string]any{{"ts": []any{"", "1000", "1000"}}}, dhGenBranch); len(got) != 1 || got[0].DocCount != 1 {
		t.Fatalf("expected 1 deduped generic date hist bucket, got %#v", got)
	}

	// evalAggBranch: reAggHist duplicate LARGEINT bucket and duplicate float bucket (membackend.go:2088, 2159).
	histLargeBranch := "SELECT 'hl' AS `_agg_name`, CAST(CAST(FLOOR((`x` - 0) / 10) AS LARGEINT) * 10 + 0 AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `x` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS DOUBLE) ASC"
	if got := evalAggBranch([]map[string]any{{"_id": "1", "x": []string{"11", "12"}}}, histLargeBranch); len(got) != 1 {
		t.Fatalf("expected 1 deduped LARGEINT hist bucket, got %#v", got)
	}
	histFloatBranch := "SELECT 'hf' AS `_agg_name`, CAST(FLOOR((`x` - 0) / 10) * 10 + 0 AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `x` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS DOUBLE) ASC"
	if got := evalAggBranch([]map[string]any{{"_id": "1", "x": []any{11.0, 12.0}}}, histFloatBranch); len(got) != 1 {
		t.Fatalf("expected 1 deduped float hist bucket, got %#v", got)
	}

	// evalAggBranch: reAggSubPercentileRank with HAVING COUNT(*) > 0 and missing v (membackend.go:1859).
	subPctRankHaving := "SELECT 'spr' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(COALESCE(AVG(CASE WHEN `v` <= 5.0 THEN 100.0 ELSE 0.0 END), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE TRUE GROUP BY `_bucket_key` HAVING COUNT(*) > 0"
	_ = evalAggBranch([]map[string]any{{"grp": "g1"}}, subPctRankHaving)

	// evalAggBranch: reAggSubPercentileWeighted with zero total weight (membackend.go:2465).
	subPctWBranch := "SELECT 'spw' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(`v`, `w`, 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE TRUE GROUP BY `_bucket_key`"
	_ = evalAggBranch([]map[string]any{{"grp": "g1", "v": 10.0, "w": 0.0}}, subPctWBranch)

	// evalAggBranch: reAggSubWeightedAvg with zero total weight.
	subWAvgBranch := "SELECT 'swa' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(COALESCE(SUM((`v`) * (`w`)) / NULLIF(SUM((`w`)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE TRUE GROUP BY `_bucket_key`"
	_ = evalAggBranch([]map[string]any{{"grp": "g1", "v": 10.0, "w": 0.0}}, subWAvgBranch)
}

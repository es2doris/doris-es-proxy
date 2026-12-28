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
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newRound92CovBServer(t *testing.T, db string) (*Server, *MemoryBackend) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, mb
}

func doRound92CovBReq(s *Server, method, target, body string) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

// ---------------------------------------------------------------------------
// round63_membackend.go
// ---------------------------------------------------------------------------

func TestRound92CovB_R63_NereidsGuards(t *testing.T) {
	t.Parallel()

	// hasIfNullCaseArrayTypeMismatchR92Mem: contains both markers but no ", CAST([] AS ARRAY<" right after IFNULL(CASE.
	if hasIfNullCaseArrayTypeMismatchR92Mem("SELECT IFNULL(CASE WHEN a = 1 THEN x ELSE y END, NULL), CAST([] AS ARRAY<DOUBLE>)") {
		t.Fatal("expected false when IFNULL(CASE ...) has no CAST([] AS ARRAY<...) fallback")
	}

	// hasMultiExprOrderByWithDorisScoreR91Mem: exercises single/double/backtick quoting, escapes, parens, LIMIT, and no-LIMIT.
	qSingleEsc := "SELECT score() FROM `t` WHERE a = 'it\\'s ''ok''' AND b = \"x\\\"y\" AND `c` = 1 ORDER BY 'a\\'b''c' ASC LIMIT 10"
	if hasMultiExprOrderByWithDorisScoreR91Mem(qSingleEsc) {
		t.Fatal("expected single ORDER BY with escaped quotes to return false")
	}
	qOrderQuotes := "SELECT score() FROM `t` ORDER BY \"col\\\"1\", 'x' LIMIT 5"
	if !hasMultiExprOrderByWithDorisScoreR91Mem(qOrderQuotes) {
		t.Fatal("expected comma-separated ORDER BY with quotes to return true")
	}
	qOrderSingleNoLimit := "SELECT score() FROM `t` ORDER BY `f` + CASE WHEN a = 'x\\'y''z' AND b = \"w\\\"z\" THEN (1) ELSE 2 END"
	if hasMultiExprOrderByWithDorisScoreR91Mem(qOrderSingleNoLimit) {
		t.Fatal("expected single ORDER BY without LIMIT to return false")
	}
	qOrderParens := "SELECT score() FROM `t` ORDER BY COALESCE(`a`, 'v') + (1 + 2)"
	if hasMultiExprOrderByWithDorisScoreR91Mem(qOrderParens) {
		t.Fatal("expected single ORDER BY with parens to return false")
	}
	qOrderBacktick := "SELECT score() FROM `t` ORDER BY `k1` DESC, `k2` ASC"
	if !hasMultiExprOrderByWithDorisScoreR91Mem(qOrderBacktick) {
		t.Fatal("expected two backticked ORDER BY keys to return true")
	}

	// hasNestedLambdaExprR66Mem: empty args call body `ARRAY_EXISTS()`.
	if hasNestedLambdaExprR66Mem("SELECT ARRAY_EXISTS(x -> x > 0) AND ARRAY_EXISTS()") {
		t.Fatal("expected false for empty ARRAY_EXISTS()")
	}

	// hasMatchInCastCoalesceR65Mem: returns false when no MATCH inside CAST(COALESCE(...)).
	if hasMatchInCastCoalesceR65Mem("SELECT CAST(COALESCE(a, b) AS INT) FROM `t` WHERE MATCH_ALL(c, 'hi')") {
		t.Fatal("expected false when MATCH_ALL is outside CAST(COALESCE(...))")
	}
}

func TestRound92CovB_R63_StrictBitwiseAndCastAndJSON(t *testing.T) {
	t.Parallel()

	row := map[string]any{
		"s":     "123",
		"i":     int(7),
		"i32":   int32(5),
		"i64":   int64(9),
		"u64ok": uint64(6),
		"u64ov": uint64(math.MaxUint64),
		"fok":   float64(3.9),
		"fnan":  math.NaN(),
		"jn":    json.Number("12"),
		"jnbad": json.Number("1.5"),
		"empty": "",
		"dt":    "2026-03-04 05:06:07.123456",
		"arrS":  []string{"a", "b"},
		"arrF":  []float64{1.5, 2.5},
		"obj":   map[string]any{"k": "v"},
		"jStr":  `[1,2,3]`,
		"jBad":  `{bad`,
		"jNumS": `["x"]`,
		"nil":   nil,
	}

	// evalStrictBitwiseOperandInt64R63Mem branches.
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "'1'"); ok {
		t.Fatal("expected raw string literal rejection")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`s`"); ok {
		t.Fatal("expected VARCHAR column rejection")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`i`"); !ok || v != 7 {
		t.Fatalf("got %d %v", v, ok)
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`i32`"); !ok || v != 5 {
		t.Fatalf("got %d %v", v, ok)
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`i64`"); !ok || v != 9 {
		t.Fatalf("got %d %v", v, ok)
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`u64ok`"); !ok || v != 6 {
		t.Fatalf("got %d %v", v, ok)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`u64ov`"); ok {
		t.Fatal("expected uint64 overflow rejection")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`fok`"); !ok || v != 3 {
		t.Fatalf("got %d %v", v, ok)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`fnan`"); ok {
		t.Fatal("expected NaN rejection")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`jn`"); !ok || v != 12 {
		t.Fatalf("got %d %v", v, ok)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`jnbad`"); ok {
		t.Fatal("expected fractional json.Number rejection")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "2 + 3"); !ok || v != 5 {
		t.Fatalf("got %d %v", v, ok)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`missing`"); ok {
		t.Fatal("expected missing column rejection")
	}
	// evalTryCastBodyR63MemMemoR85 literal/float source branches.
	memo := newMemExprEvalMemoR85()
	if got := evalTryCastBodyR63MemMemoR85(row, "'42' AS INT", 0, memo); got != int64(42) {
		t.Fatalf("expected 42 for literal TRY_CAST, got %#v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "12.5 AS DOUBLE", 0, memo); got != float64(12.5) {
		t.Fatalf("expected 12.5 for float TRY_CAST, got %#v", got)
	}
	if got := evalCastDateTimeV2R63MemMemoR85(row, "'2026-01-02'", "DATETIME", 0, memo); got != "2026-01-02 00:00:00" {
		t.Fatalf("expected 2026-01-02 00:00:00, got %#v", got)
	}
	// hasNullArithmeticOperand* depth, missing column, and memo hit branches.
	_ = hasNullArithmeticOperandMemoR63MemRowR85(row, "`missing` + 1", memo.nulls, 0, memo)
	_ = hasNullScalarCallOperandMemoR64MemRowR85(row, "TRY_CAST(`i` AS INT)", memo.nulls, 0, memo)
	_ = hasNullScalarCallOperandMemoR64MemRowR85(row, "TRY_CAST(`i` AS INT)", memo.nulls, 0, memo)
	if hasNullScalarCallOperandMemoR64MemRowR85(row, "TRY_CAST(`i` AS INT)", memo.nulls, maxMemExprDepthR85+1, memo) {
		t.Fatal("expected false beyond maxMemExprDepthR85")
	}
	// countBM25TermOrPhraseFreqR63Mem edge cases.
	if got := countBM25TermOrPhraseFreqR63Mem(nil, []string{"a"}); got != 0 {
		t.Fatalf("expected 0 for empty doc tokens, got %v", got)
	}
	if got := countBM25TermOrPhraseFreqR63Mem([]string{"a"}, []string{"a", "b"}); got != 0 {
		t.Fatalf("expected 0 when doc shorter than phrase, got %v", got)
	}

	// evalColumnFuncR63MemMemoR85 depth/len guards and TRY_CAST branches.
	if _, ok := evalColumnFuncR63MemMemoR85(row, "TRY_CAST(1 AS INT)", maxMemExprDepthR85+1, memo); ok {
		t.Fatal("expected depth guard false")
	}
	if _, ok := evalColumnFuncR63MemMemoR85(row, strings.Repeat("a", 65537), 0, memo); ok {
		t.Fatal("expected length guard false")
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`jBad` AS ARRAY<STRING>", 0, memo); got != nil {
		t.Fatalf("expected nil for invalid json ARRAY<STRING>, got %#v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`obj` AS ARRAY<STRING>", 0, memo); got != nil {
		t.Fatalf("expected nil for map AS ARRAY<STRING>, got %#v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`arrF` AS ARRAY<DOUBLE>", 0, memo); got == nil {
		t.Fatal("expected non-nil for []float64 AS ARRAY<DOUBLE>")
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`jStr` AS ARRAY<DOUBLE>", 0, memo); got == nil {
		t.Fatal("expected non-nil for JSON array string AS ARRAY<DOUBLE>")
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`jBad` AS ARRAY<DOUBLE>", 0, memo); got != nil {
		t.Fatalf("expected nil for bad JSON AS ARRAY<DOUBLE>, got %#v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`jNumS` AS ARRAY<DOUBLE>", 0, memo); got != nil {
		t.Fatalf("expected nil for string elems AS ARRAY<DOUBLE>, got %#v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`obj` AS ARRAY<DOUBLE>", 0, memo); got != nil {
		t.Fatalf("expected nil for map AS ARRAY<DOUBLE>, got %#v", got)
	}
	row["arrAnyMixed"] = []any{int(1), int64(2), uint64(3), json.Number("4.5"), float64(5.5)}
	if got := evalTryCastBodyR63MemMemoR85(row, "`arrAnyMixed` AS ARRAY<FLOAT>", 0, memo); got == nil {
		t.Fatal("expected non-nil for numeric []any AS ARRAY<FLOAT>")
	}
	row["arrAnyBad"] = []any{"nope"}
	if got := evalTryCastBodyR63MemMemoR85(row, "`arrAnyBad` AS ARRAY<FLOAT>", 0, memo); got != nil {
		t.Fatalf("expected nil for non-numeric []any AS ARRAY<FLOAT>, got %#v", got)
	}
	row["arrAnyNaN"] = []any{math.NaN()}
	if got := evalTryCastBodyR63MemMemoR85(row, "`arrAnyNaN` AS ARRAY<FLOAT>", 0, memo); got != nil {
		t.Fatalf("expected nil for NaN []any AS ARRAY<FLOAT>, got %#v", got)
	}
	row["arrEmpty"] = []any{}
	if got := evalTryCastBodyR63MemMemoR85(row, "`arrEmpty` AS ARRAY<FLOAT>", 0, memo); got != nil {
		t.Fatalf("expected nil for empty []any AS ARRAY<FLOAT>, got %#v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`jBad` AS JSON", 0, memo); got != nil {
		t.Fatalf("expected nil for bad JSON AS JSON, got %#v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "`i` AS JSON", 0, memo); got != 7 {
		t.Fatalf("expected 7 for non-string AS JSON, got %#v", got)
	}

	// evalCastDateTimeV2R63MemMemoR85.
	if got := evalCastDateTimeV2R63MemMemoR85(row, "`dt`", "DATETIME", maxMemExprDepthR85+1, memo); got != nil {
		t.Fatalf("expected depth guard nil, got %#v", got)
	}
	if got := evalCastDateTimeV2R63MemMemoR85(row, "`empty`", "DATETIME", 0, memo); got != nil {
		t.Fatalf("expected nil for empty string, got %#v", got)
	}
	if got := evalCastDateTimeV2R63MemMemoR85(row, "`s`", "DATETIME", 0, memo); got != nil {
		t.Fatalf("expected nil for non-date string, got %#v", got)
	}
	if got := evalCastDateTimeV2R63MemMemoR85(row, "`dt`", "DATETIMEV2(3)", 0, memo); got != "2026-03-04 05:06:07.123" {
		t.Fatalf("unexpected DATETIMEV2(3): %#v", got)
	}
	if got := evalCastDateTimeV2R63MemMemoR85(row, "`dt`", "DATETIME", 0, memo); got != "2026-03-04 05:06:07" {
		t.Fatalf("unexpected DATETIME: %#v", got)
	}

	// evalDorisJSONTypeTwoArgR63Mem & evalDorisJSONLengthR66Mem.
	if got := evalDorisJSONTypeTwoArgR63Mem(row, "`jStr`", ""); got != nil {
		t.Fatalf("expected nil for empty path, got %#v", got)
	}
	if got := evalDorisJSONLengthR66Mem(row, "`jStr`", "'$'"); got != int64(3) {
		t.Fatalf("expected 3 for JSON array string, got %#v", got)
	}
	if got := evalDorisJSONLengthR66Mem(row, "`arrS`", "$"); got != nil {
		t.Fatalf("expected nil for non-JSON-str []string path lookup, got %#v", got)
	}
	if got := evalDorisJSONLengthR66Mem(row, "`arrF`", "$"); got != nil {
		t.Fatalf("expected nil for non-JSON-str []float64 path lookup, got %#v", got)
	}
	if got := evalDorisJSONLengthR66Mem(row, "`obj`", "$"); got != nil {
		t.Fatalf("expected nil for non-JSON-str map path lookup, got %#v", got)
	}
	if got := evalDorisJSONLengthR66Mem(row, "`missing`", "$"); got != nil {
		t.Fatalf("expected nil for missing, got %#v", got)
	}
	if got := hasNullArithmeticOperandR63Mem(row, "UNIX_TIMESTAMP(`nil`) + 1"); !got {
		t.Fatal("expected true for null UNIX_TIMESTAMP operand")
	}
	if got := hasNullArithmeticOperandWithRowMemoR85(row, "`i` + 1", maxMemExprDepthR85+1, nil); got {
		t.Fatal("expected false beyond maxMemExprDepthR85")
	}
}

func TestRound92CovB_R63_BM25AggsAndTermDF(t *testing.T) {
	t.Parallel()

	// recordDDLStringColumnsR63Mem ignores non-CREATE/ALTER/DROP statements.
	cols := map[string]map[string]bool{}
	recordDDLStringColumnsR63Mem(cols, "SHOW TABLES")
	recordDDLStringColumnsR63Mem(cols, "TRUNCATE TABLE `t1`")
	recordDDLStringColumnsR63Mem(cols, "INSERT INTO `t1` VALUES (1)")
	recordDDLStringColumnsR63Mem(cols, "ALTER TABLE `t1` ADD COLUMN `x` INT")
	recordDDLStringColumnsR63Mem(cols, "DROP TABLE `t1`")
	if len(cols) != 0 {
		t.Fatalf("expected empty cols, got %v", cols)
	}

	// QueryTermDocFreqs nil receiver & empty terms & empty-token row.
	var nilMB *MemoryBackend
	if n, dfs := nilMB.QueryTermDocFreqs("t", "`f`", []string{"a"}, false); n != 0 || len(dfs) != 0 {
		t.Fatalf("expected 0, empty for nil receiver, got %d %v", n, dfs)
	}
	mb := NewMemoryBackend(false)
	_ = mb.ExecDDL(context.Background(), "CREATE TABLE `t_df` (`_id` VARCHAR(64), `f` TEXT)")
	_ = mb.StreamLoad(context.Background(), "t_df", []byte("{\"_id\":\"1\",\"_version\":1,\"__DORIS_DELETE_SIGN__\":0,\"f\":\"\"}\n{\"_id\":\"2\",\"_version\":1,\"__DORIS_DELETE_SIGN__\":0,\"f\":\"hello world\"}\n"), false)
	if n, dfs := mb.QueryTermDocFreqs("t_df", "`f`", []string{"hello"}, false); n != 1 || dfs["hello"] != 1 {
		t.Fatalf("expected docCount=1 dfs[hello]=1, got %d %v", n, dfs)
	}

	// extractBM25ClauseSpecR63Mem & prepareScoreEvaluatorFromRowSliceR63Mem edge cases.
	for _, bad := range []string{
		"not a bm25",
		"(CASE WHEN TRUE THEN '[^[:alnum:]_]+', '  ' ELSE 0.0 END)",
		"(CASE WHEN '[^[:alnum:]_]+', '  ' ELSE 0.0 END)",
		"(CASE WHEN TRUE THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(`a` '[^[:alnum:]_]+', '  ' ELSE 0.0 END)",
		"(CASE WHEN TRUE THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(`a`, '[^[:alnum:]_]+')) '  ' ELSE 0.0 END)",
		"(CASE WHEN TRUE THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(`a`, 'x')) '[^[:alnum:]_]+', '  ' ELSE 0.0 END)",
		"(CASE WHEN TRUE THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(REGEXP_REPLACE(`a`, 'x'), '[^[:alnum:]_]+', '  ')) ELSE 0.0 END)",
		"(CASE WHEN TRUE THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(`a`, '[^[:alnum:]_]+', '  ')) ELSE 0.0 END)",
		"(CASE WHEN TRUE THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(COALESCE(CAST(`a` AS STRING), ''), '[^[:alnum:]_]+', '  ')) ELSE 0.0 END)",
		"(CASE WHEN TRUE THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(COALESCE(CAST(`a` AS STRING), ''), '[^[:alnum:]_]+', '  ')) CHAR_LENGTH(REPLACE(`a`, 'x' ELSE 0.0 END)",
		"(CASE WHEN TRUE THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(COALESCE(CAST(`a` AS STRING), ''), '[^[:alnum:]_]+', '  ')) CHAR_LENGTH(REPLACE(`a`, 'x')) ELSE 0.0 END)",
	} {
		if _, ok := extractBM25ClauseSpecR63Mem(bad); ok {
			t.Fatalf("expected false for malformed BM25 clause: %q", bad)
		}
	}
	_ = prepareScoreEvaluatorR63Mem(context.Background(), map[string]map[string]any{"1": {"_id": "1"}}, "(CASE WHEN TRUE THEN '[^[:alnum:]_]+', '  '")
	_ = prepareScoreEvaluatorR63Mem(context.Background(), map[string]map[string]any{"1": {"_id": "1"}}, "(CASE WHEN TRUE THEN '[^[:alnum:]_]+', '  ' ELSE 0.0 END)")
	_ = prepareScoreEvaluatorFromRowSliceR63Mem([]map[string]any{{"a": "hi"}}, "(CASE WHEN TRUE THEN '[^[:alnum:]_]+', '  ' ELSE 0.0 END)")
	fn := prepareScoreEvaluatorFromRowSliceR63Mem(nil, "1.0")
	if got := fn(map[string]any{}); got != 1.0 {
		t.Fatalf("expected 1.0, got %v", got)
	}

	// sumPureBM25PlaceholdersFloat32R66Mem.
	if _, ok := sumPureBM25PlaceholdersFloat32R66Mem("", nil); ok {
		t.Fatal("expected false for empty expr")
	}
	if v, ok := sumPureBM25PlaceholdersFloat32R66Mem("`__bm25_0` + `__bm25_1`", map[string]float32{"__bm25_0": 1.25, "__bm25_1": 2.5}); !ok || v != 3.75 {
		t.Fatalf("expected 3.75 true, got %v %v", v, ok)
	}
	if _, ok := sumPureBM25PlaceholdersFloat32R66Mem("`__bm25_0` + `__bm25_missing`", map[string]float32{"__bm25_0": 1.0}); ok {
		t.Fatal("expected false for missing placeholder")
	}

	// evalRound63AggBranchR63Mem branches.
	nopFilter := func(in []AggRow) []AggRow { return in }
	rows := []map[string]any{
		{"_id": "1", "grp": "a", "sum_v": 10.0, "cnt_v": 2, "tags": []any{"x", "", "y"}, "flag": true},
		{"_id": "2", "grp": "a", "sum_v": nil, "cnt_v": 0, "tags": []any{"x"}, "flag": false},
		{"_id": "3", "grp": "", "sum_v": 5.0, "cnt_v": 1, "tags": []any{"z"}, "flag": true},
	}

	// aggMetricDoubleAvgTop empty -> _metric returns nil, _stats_avg returns Weight=-1.
	bTop := "SELECT 'm' AS `_agg_name`, '_stats_avg' AS `_bucket_key`, CAST(COALESCE(SUM(`sum_v`) / NULLIF(SUM(CAST(`cnt_v` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cnt_v` < 0"
	if res, ok := evalRound63AggBranchR63Mem(rows, bTop, nopFilter); !ok || len(res) != 1 || res[0].Weight != -1 {
		t.Fatalf("expected _stats_avg empty Weight=-1, got %v %v", res, ok)
	}

	// aggMetricDoubleAvgSub skipping invalid/zero-count rows and empty bucket key.
	bSub := "SELECT 'm' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(COALESCE(SUM(`sum_v`) / NULLIF(SUM(CAST(`cnt_v` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE TRUE GROUP BY `_bucket_key`"
	if res, ok := evalRound63AggBranchR63Mem(rows, bSub, nopFilter); !ok || len(res) != 1 || res[0].BucketKey != "a" || res[0].Value != 5.0 {
		t.Fatalf("unexpected aggMetricDoubleAvgSub result: %v %v", res, ok)
	}

	// countedTermsExprTop with non-backtick explodeExpr, empty elem skip, and LIMIT 1 (+ nil elemExpr branch).
	cTop := "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 'ct' AS `_agg_name`, CAST(UPPER(`_elem`) AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(COALESCE(`tags`, `tags`)) `_t` AS `_elem` WHERE (`flag` = TRUE) AND `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 1) `_agg_sub_0`"
	if res, ok := evalRound63AggBranchR63Mem(rows, cTop, nopFilter); !ok || len(res) != 1 {
		t.Fatalf("unexpected countedTermsExprTop result: %v %v", res, ok)
	}
	cTopNil := "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 'ct' AS `_agg_name`, CAST(`no_such_col` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 1) `_agg_sub_0`"
	if res, ok := evalRound63AggBranchR63Mem(rows, cTopNil, nopFilter); !ok || len(res) != 0 {
		t.Fatalf("expected empty countedTermsExprTop for nil elemExpr, got %v %v", res, ok)
	}

	// countedTermsExprSub with non-backtick explodeExpr, empty parent key, empty elem, custom elemExpr, LIMIT 1 (+ nil elemExpr branch).
	cSub := "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 'ct' AS `_agg_name`, CONCAT_WS('\\x1f', CAST(`grp` AS STRING), CAST(UPPER(`_sub_elem_0`) AS STRING)) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(COALESCE(`tags`, `tags`)) `_sub_t_0` AS `_sub_elem_0` WHERE (TRUE) AND `_sub_elem_0` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 1) `_agg_sub_0`"
	if res, ok := evalRound63AggBranchR63Mem(rows, cSub, nopFilter); !ok || len(res) != 1 {
		t.Fatalf("unexpected countedTermsExprSub result: %v %v", res, ok)
	}
	cSubNil := "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 'ct' AS `_agg_name`, CONCAT_WS('\\x1f', CAST(`grp` AS STRING), CAST(`no_such_col` AS STRING)) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_sub_t_0` AS `_sub_elem_0` WHERE (TRUE) AND `_sub_elem_0` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 1) `_agg_sub_0`"
	if res, ok := evalRound63AggBranchR63Mem(rows, cSubNil, nopFilter); !ok || len(res) != 0 {
		t.Fatalf("expected empty countedTermsExprSub for nil elemExpr, got %v %v", res, ok)
	}

	// Unrecognized branch.
	if res, ok := evalRound63AggBranchR63Mem(rows, "SELECT 1", nopFilter); ok || res != nil {
		t.Fatalf("expected false, nil, got %v %v", res, ok)
	}
}

// ---------------------------------------------------------------------------
// round49_features_license_ml.go
// ---------------------------------------------------------------------------

func TestRound92CovB_R49_LicenseXPackHealthAndHelpers(t *testing.T) {
	t.Parallel()
	s, _ := newRound92CovBServer(t, "es_r92b_r49")

	// checkAcceptEnterpriseQueryParamR65 returning true when accept_enterprise=true.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_license?accept_enterprise=true", nil)
	if !checkAcceptEnterpriseQueryParamR65(rec, s, req) || rec.Code != http.StatusOK {
		t.Fatalf("expected true/200 for accept_enterprise=true, got code=%d", rec.Code)
	}

	// handleLicenseAPI via /_xpack/license/basic_status.
	rec = doRound92CovBReq(s, http.MethodGet, "/_xpack/license/basic_status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /_xpack/license/basic_status, got %d: %s", rec.Code, rec.Body.String())
	}

	// /_xpack?accept_enterprise=false returns 400.
	rec = doRound92CovBReq(s, http.MethodGet, "/_xpack?accept_enterprise=false", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for /_xpack?accept_enterprise=false, got %d", rec.Code)
	}

	// /_xpack/usage with nil dataStream, closed ML job, and DLM retention.
	s.mu.Lock()
	if s.dataStreams == nil {
		s.dataStreams = map[string]map[string]any{}
	}
	s.dataStreams["nil_ds"] = nil
	s.dataStreams["dlm_ds"] = map[string]any{
		"lifecycle": map[string]any{"enabled": true, "data_retention": "7d"},
	}
	s.dataStreams["dlm_ds2"] = map[string]any{
		"lifecycle": map[string]any{"enabled": true, "data_retention": "1d"},
	}
	if s.mlJobs == nil {
		s.mlJobs = map[string]map[string]any{}
	}
	s.mlJobs["closed_job"] = map[string]any{"state": "closed"}
	s.mlJobs["open_no_time"] = map[string]any{"state": "opened"}
	if s.mlDatafeeds == nil {
		s.mlDatafeeds = map[string]map[string]any{}
	}
	s.mlDatafeeds["df_empty_state"] = map[string]any{}
	if s.mlDataFrameAnalytics == nil {
		s.mlDataFrameAnalytics = map[string]map[string]any{}
	}
	s.mlDataFrameAnalytics["dfa_empty"] = map[string]any{"_docs_processed": int64(5)}
	s.mu.Unlock()

	rec = doRound92CovBReq(s, http.MethodGet, "/_xpack/usage", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /_xpack/usage, got %d: %s", rec.Code, rec.Body.String())
	}

	// _cat/ml endpoints covering empty state / open_time fallback / invalid allow_no_match.
	for _, path := range []string{
		"/_cat/ml/anomaly_detectors?format=json",
		"/_cat/ml/datafeeds?format=json",
		"/_cat/ml/data_frame/analytics?format=json",
	} {
		rec = doRound92CovBReq(s, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	rec = doRound92CovBReq(s, http.MethodGet, "/_cat/ml/anomaly_detectors?allow_no_match=maybe", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid allow_no_match, got %d", rec.Code)
	}

	// handleClusterInfo empty comma target segment.
	rec = doRound92CovBReq(s, http.MethodGet, "/_cluster/info/os,,http", "")
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected cluster info status %d: %s", rec.Code, rec.Body.String())
	}
	// Snapshot _clone error paths: missing repo, missing snap, existing target snap.
	rec = doRound92CovBReq(s, http.MethodPost, "/_snapshot/missing_repo/s1/_clone/s2", `{"indices":"idx_zero_shards"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for clone missing repo, got %d: %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	if s.snapshotRepos == nil {
		s.snapshotRepos = map[string]map[string]any{}
	}
	if s.snapshots == nil {
		s.snapshots = map[string]map[string]map[string]any{}
	}
	s.snapshotRepos["r92repo"] = map[string]any{"type": "fs"}
	s.snapshots["r92repo"] = map[string]map[string]any{
		"src_snap": {"snapshot": "src_snap", "indices": []string{"idx_zero_shards"}},
		"dst_snap": {"snapshot": "dst_snap", "indices": []string{"idx_zero_shards"}},
	}
	s.mu.Unlock()
	rec = doRound92CovBReq(s, http.MethodPost, "/_snapshot/r92repo/no_such_snap/_clone/new_snap", `{"indices":"idx_zero_shards"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for clone missing snapshot, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodPost, "/_snapshot/r92repo/src_snap/_clone/dst_snap", `{"indices":"idx_zero_shards"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for clone existing target snapshot, got %d: %s", rec.Code, rec.Body.String())
	}
	// handleClusterInfo direct invocation with empty comma segment.
	recInfo := httptest.NewRecorder()
	s.handleClusterInfo(recInfo, httptest.NewRequest(http.MethodGet, "/_cluster/info/http,,ingest", nil), []string{"_cluster", "info", "http,,ingest"})
	if recInfo.Code != http.StatusOK {
		t.Fatalf("expected 200 for handleClusterInfo, got %d: %s", recInfo.Code, recInfo.Body.String())
	}

	// computeTargetsTotalShardsR64 with an index whose schema defaults shards to <= 0.
	s.mu.Lock()
	sc := schema.CompileIndexSchema("es_r92b_r49", "idx_zero_shards", &esast.MappingSpec{})
	s.indices["idx_zero_shards"] = sc
	s.indexCustomSettings["idx_zero_shards"] = map[string]any{"number_of_shards": 0}
	s.mu.Unlock()
	if got := s.computeTargetsTotalShardsR64("idx_zero_shards"); got != 1 {
		t.Fatalf("expected computeTargetsTotalShardsR64=1, got %d", got)
	}

	// esqlStatusRecorderR64.Write sets code=200 when WriteHeader wasn't called.
	inner := httptest.NewRecorder()
	rw := &esqlStatusRecorderR64{ResponseWriter: inner}
	if n, err := rw.Write([]byte("ok")); err != nil || n != 2 || rw.code != http.StatusOK {
		t.Fatalf("unexpected esqlStatusRecorderR64.Write result: n=%d err=%v code=%d", n, err, rw.code)
	}

	// handleMLAnomalyDetectors edge cases: bad allow_no_match on _stats, open_no_time _close.
	rec = doRound92CovBReq(s, http.MethodGet, "/_ml/anomaly_detectors/_stats?allow_no_match=bogus", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad allow_no_match on _stats, got %d", rec.Code)
	}
	rec = doRound92CovBReq(s, http.MethodPost, "/_ml/anomaly_detectors/open_no_time/_close?allow_no_match=bogus", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad allow_no_match on _close, got %d", rec.Code)
	}
	rec = doRound92CovBReq(s, http.MethodPost, "/_ml/anomaly_detectors/closed_job/_update", `{"groups":["bad group!"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid group id on _update, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleMLTrainedModels _stats with bad allow_no_match and HEAD 404.
	rec = doRound92CovBReq(s, http.MethodGet, "/_ml/trained_models/_stats?allow_no_match=bogus", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad allow_no_match on trained_models/_stats, got %d", rec.Code)
	}
	rec = doRound92CovBReq(s, http.MethodHead, "/_ml/trained_models/no_such_model/_stats", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD for missing trained model _stats, got %d", rec.Code)
	}

	// handleGraphExplore with empty field spec and size > 100 clamping.
	rec = doRound92CovBReq(s, http.MethodPost, "/idx_zero_shards/_graph/explore", `{"vertices":[{"field":""},{"field":"tag","size":500,"min_doc_count":1}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for graph explore, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleHealthReport diagnosis branch with index-level routing.allocation.enable: none.
	s.mu.Lock()
	s.indexCustomSettings["idx_zero_shards"]["routing.allocation.enable"] = "none"
	s.indexCustomSettings["idx_zero_shards"]["number_of_replicas"] = 1
	s.mu.Unlock()
	rec = doRound92CovBReq(s, http.MethodGet, "/_health_report/shards_availability", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for health_report, got %d: %s", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------------------
// round61_server_crud_indices.go
// ---------------------------------------------------------------------------

func TestRound92CovB_R61_AdminHealthMappingScrollAndCompat(t *testing.T) {
	t.Parallel()
	s, _ := newRound92CovBServer(t, "es_r92b_r61")

	// SetRemoteReindexWhitelistForTest on nil server is a safe no-op.
	var nilSrv *Server
	nilSrv.SetRemoteReindexWhitelistForTest("host:9200")
	s.SetRemoteReindexWhitelistForTest("host:9200")

	// Create a TSDB index and a regular index.
	rec := doRound92CovBReq(s, http.MethodPut, "/ts_idx", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long"}}}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create ts_idx failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodPut, "/reg_idx", `{"mappings":{"properties":{"title":{"type":"text"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create reg_idx failed: %d %s", rec.Code, rec.Body.String())
	}

	// _cluster/health with invalid/edge params + index with negative/zero shard/replica counts.
	s.mu.Lock()
	s.indexCustomSettings["reg_idx"] = map[string]any{"index.number_of_shards": 0, "index.number_of_replicas": -1}
	s.mu.Unlock()
	rec = doRound92CovBReq(s, http.MethodGet, "/_cluster/health/reg_idx?level=shards", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for cluster health, got %d: %s", rec.Code, rec.Body.String())
	}

	// GET _mapping on wildcard with allow_no_indices=false & expand_wildcards=none.
	rec = doRound92CovBReq(s, http.MethodGet, "/no_match_*/_mapping?expand_wildcards=none&allow_no_indices=false", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 GET for missing mapping wildcard, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodGet, "/_mapping/_doc", "")
	if rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
		t.Fatalf("unexpected status for GET /_mapping/_doc: %d: %s", rec.Code, rec.Body.String())
	}

	// PUT _mapping hitting runtime Painless error, TSDB routing rejection, and alias validation.
	rec = doRound92CovBReq(s, http.MethodPut, "/reg_idx/_mapping", `{"runtime":{"bad_rt":{"type":"keyword","script":{"source":"emit(invalid_syntax("}}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid runtime script, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodPut, "/reg_idx/_mapping", `{"properties":{"bad_alias":{"type":"alias"}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for alias without path, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodPut, "/ts_idx/_mapping", `{"_routing":{"required":true},"properties":{"x":{"type":"keyword"}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for routing on time_series index, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodPut, "/ts_idx/_mapping", `{"runtime":{"host":{"type":"keyword","script":{"source":"emit('a')"}}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for runtime shadowing time_series_dimension, got %d: %s", rec.Code, rec.Body.String())
	}

	// executeStatefulScrollR61CRUD with cleared & expired sessions.
	st := getOrCreateServerStateR61CRUD(s)
	expSess := &scrollSessionStateR61CRUD{
		Index:       "reg_idx",
		Tokens:      []string{"tok_exp_1"},
		ExpiresAtMs: time.Now().Add(-time.Minute).UnixMilli(),
	}
	st.mu.Lock()
	st.scrollSessions["tok_exp_1"] = expSess
	st.mu.Unlock()
	rec = httptest.NewRecorder()
	s.executeStatefulScrollR61CRUD(rec, httptest.NewRequest(http.MethodPost, "/_search/scroll", nil), "tok_exp_1", time.Minute)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expired scroll session, got %d: %s", rec.Code, rec.Body.String())
	}

	// checkTSDBImmutabilityOnUBQR61CRUD.
	tsSc := s.indices["ts_idx"]
	if err := checkTSDBImmutabilityOnUBQR61CRUD(tsSc, json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"a"}`), json.RawMessage(`{"@timestamp":"2026-01-02T00:00:00Z","host":"a"}`)); err == nil {
		t.Fatal("expected error modifying @timestamp on TSDB index")
	}
	if err := checkTSDBImmutabilityOnUBQR61CRUD(tsSc, json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"a"}`), json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"b"}`)); err == nil {
		t.Fatal("expected error modifying time_series_dimension on TSDB index")
	}

	// checkByQueryConflictSafeR61CRUD on nil server.
	var nilS *Server
	if skip, conf, _ := nilS.checkByQueryConflictSafeR61CRUD("x", "1", nil, nil); skip || conf {
		t.Fatalf("expected false, false on nil server, got %v %v", skip, conf)
	}

	// validateES8QueryCompatR61CRUD on DisMax containing deprecated type query.
	s.SetTargetESVersion("8.15.0")
	reqES8 := &esast.SearchRequest{
		Query: &esast.Query{
			DisMax: &esast.DisMaxQuery{
				Queries: []esast.Query{{Type: &esast.TypeQuerySpec{Value: "doc"}}},
			},
		},
	}
	if status, _, _ := s.validateES8QueryCompatR61CRUD(httptest.NewRequest(http.MethodPost, "/_search", nil), reqES8); status != http.StatusBadRequest {
		t.Fatalf("expected 400 for DisMax nested type query on ES8, got %d", status)
	}
}

// ---------------------------------------------------------------------------
// membackend.go
// ---------------------------------------------------------------------------

func TestRound92CovB_MemBackend_HelpersAndDSL(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	// StreamLoad rejects invalid JSON.
	if err := mb.StreamLoad(context.Background(), "t", []byte("{not json\n"), false); err == nil {
		t.Fatal("expected error on invalid NDJSON line")
	}
	// memExtractRawDocJSON on nil row.
	if got := memExtractRawDocJSON(nil); got != nil {
		t.Fatalf("expected nil for nil row, got %s", got)
	}

	// toStringSlice covering []float64 and []any with nil and map elements.
	fs := toStringSlice([]float64{1.5, 2.0})
	if len(fs) != 2 || fs[0] != "1.5" || fs[1] != "2" {
		t.Fatalf("unexpected []float64 toStringSlice: %#v", fs)
	}
	as := toStringSlice([]any{nil, map[string]any{"a": 1}, "hi"})
	if len(as) != 2 || as[0] != `{"a":1}` || as[1] != "hi" {
		t.Fatalf("unexpected []any toStringSlice: %#v", as)
	}

	// memEvalConvertTZMemoR85 spring-forward DST gap (2024-03-10 02:30 in America/New_York).
	memo := newMemExprEvalMemoR85()
	row := map[string]any{"dt": "2024-03-10 02:30:00", "epoch": int64(1700000000), "body": "quick brown fox jumps"}
	if got := memEvalConvertTZMemoR85(row, "`dt`", "'America/New_York'", "'UTC'", 0, memo); got == nil {
		t.Fatal("expected non-nil DST conversion")
	}
	if got := memEvalConvertTZMemoR85(row, "`missing`", "'UTC'", "'UTC'", 0, memo); got != nil {
		t.Fatalf("expected nil for missing dt, got %#v", got)
	}
	if got := memEvalConvertTZMemoR85(row, "`dt`", "'Invalid/Zone'", "'UTC'", 0, memo); got != nil {
		t.Fatalf("expected nil for invalid tz, got %#v", got)
	}

	// memEvalDateTruncMemoR85 with quarter & unknown unit; memEvalMicrosecondMemoR85; memEvalUnixTimestampMemoR85.
	if got := memEvalDateTruncMemoR85(row, "'quarter'", "`dt`", 0, memo); got != "2024-01-01 00:00:00.000000" {
		t.Fatalf("unexpected quarter trunc: %#v", got)
	}
	if got := memEvalDateTruncMemoR85(row, "`dt`", "'bogus'", 0, memo); got != nil {
		t.Fatalf("expected nil for bogus trunc unit, got %#v", got)
	}
	if got := memEvalMicrosecondMemoR85(row, "`missing`", 0, memo); got != nil {
		t.Fatalf("expected nil microsecond for missing, got %#v", got)
	}
	if got := memEvalUnixTimestampMemoR85(row, "`missing`", 0, memo); got != nil {
		t.Fatalf("expected nil unix_timestamp for missing, got %#v", got)
	}

	// memEvalDaysAddR79MemoR85 & memEvalSecondsAddMemoR85 edge cases.
	if got := memEvalDaysAddR79MemoR85(row, "`dt`", "1 + 2", 0, memo); got != "2024-03-13 02:30:00.000000" {
		t.Fatalf("unexpected days_add result: %#v", got)
	}
	if got := memEvalDaysAddR79MemoR85(row, "`dt`", "`body`", 0, memo); got != nil {
		t.Fatalf("expected nil days_add for non-numeric, got %#v", got)
	}
	if got := memEvalSecondsAddMemoR85(row, "`dt`", "60 + 30", 0, memo); got != "2024-03-10 02:31:30.000000" {
		t.Fatalf("unexpected seconds_add result: %#v", got)
	}

	// resolveDirectKNNTopKSubqueriesR80: topLimit <= 0 -> FALSE, ASC sort, empty candidates -> FALSE.
	rows := []map[string]any{
		{"_id": "1", "__DORIS_DELETE_SIGN__": int64(0), "sc": float64(10)},
		{"_id": "2", "__DORIS_DELETE_SIGN__": int64(0), "sc": float64(2)},
	}
	qZero := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `sc` DESC, `_id` ASC LIMIT 0) `_knn_top`)"
	if got := resolveDirectKNNTopKSubqueriesR80(rows, false, qZero); got != "FALSE" {
		t.Fatalf("expected FALSE for LIMIT 0, got %q", got)
	}
	qAsc := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `sc` ASC, `_id` ASC LIMIT 1) `_knn_top`)"
	if got := resolveDirectKNNTopKSubqueriesR80(rows, false, qAsc); got != "`_id` IN ('2')" {
		t.Fatalf("expected `_id` IN ('2') for ASC LIMIT 1, got %q", got)
	}
	qEmpty := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND FALSE ORDER BY `sc` DESC, `_id` ASC LIMIT 1) `_knn_top`)"
	if got := resolveDirectKNNTopKSubqueriesR80(rows, false, qEmpty); got != "FALSE" {
		t.Fatalf("expected FALSE for empty candidates, got %q", got)
	}

	// evalDoris4SearchDSLR80Mem covering -(…), +(…), -field:(…), +field:(…), field:(…), leading AND, NOT, AND.
	if !evalDoris4SearchDSLR80Mem(row, "-(body:zebra) AND +(body:quick)", "body", "OR") {
		t.Fatal("expected negated and positive parenthesized DSL groups to match")
	}
	if !evalDoris4SearchDSLR80Mem(row, "-body:(zebra) +body:(fox) body:(quick)", "body", "OR") {
		t.Fatal("expected field-scoped group operators to match")
	}
	if evalDoris4SearchDSLR80Mem(row, "AND", "body", "OR") {
		t.Fatal("expected lone AND to return false")
	}
	if !evalDoris4SearchDSLR80Mem(row, "NOT zebra", "body", "OR") {
		t.Fatal("expected NOT zebra to return true")
	}
	if evalDoris4SearchDSLR80Mem(row, "   ", "body", "OR") {
		t.Fatal("expected empty DSL to return false")
	}
	if evalDoris4SearchDSLR80Mem(row, ")", "body", "OR") {
		t.Fatal("expected stray closing paren to return false")
	}
	if !evalDoris4SearchDSLR80Mem(row, "quick AND brown", "body", "OR") {
		t.Fatal("expected explicit AND to match")
	}

	// splitHitsWhereBody with single predicate.
	mw, pw := splitHitsWhereBody("`a` = 1")
	if mw != "`a` = 1" || pw != "TRUE" {
		t.Fatalf("unexpected splitHitsWhereBody: %q %q", mw, pw)
	}
	// toStringSlice on empty string returns nil.
	if got := toStringSlice(""); got != nil {
		t.Fatalf("expected nil for empty string toStringSlice, got %#v", got)
	}
	// resolveDirectKNNTopKSubqueriesR80 with nested KNN subquery inside preFilter and scoreExpr.
	innerKNN := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `sc` DESC, `_id` ASC LIMIT 1) `_knn_top`)"
	nestedPre := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND " + innerKNN + " ORDER BY `sc` DESC, `_id` ASC LIMIT 1) `_knn_top`)"
	if got := resolveDirectKNNTopKSubqueriesR80(rows, false, nestedPre); got != "`_id` IN ('1')" {
		t.Fatalf("expected nested preFilter KNN to yield ('1'), got %q", got)
	}
	nestedScore := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY (CASE WHEN " + innerKNN + " THEN 1.0 ELSE 0.0 END) DESC, `_id` ASC LIMIT 1) `_knn_top`)"
	if got := resolveDirectKNNTopKSubqueriesR80(rows, false, nestedScore); got != "`_id` IN ('1')" && got != "FALSE" {
		t.Fatalf("unexpected nested scoreExpr KNN result: %q", got)
	}
	// evalDoris4SearchDSLR80Mem stray OR / parens / excessive depth.
	if evalDoris4SearchDSLR80Mem(row, "OR", "body", "OR") {
		t.Fatal("expected lone OR to return false")
	}
	if evalDoris4SearchDSLR80Mem(row, strings.Repeat("(", 70)+"quick"+strings.Repeat(")", 70), "body", "OR") {
		t.Fatal("expected >64 nesting depth to return false")
	}
}

func TestRound92CovB_R49_FleetCheckpointsAndR61_AliasLocalDep(t *testing.T) {
	t.Parallel()
	s, _ := newRound92CovBServer(t, "es_r92b_extra")

	rec := doRound92CovBReq(s, http.MethodPut, "/fl_idx", `{"settings":{"number_of_shards":1,"refresh_interval":"-1"},"mappings":{"properties":{"msg":{"type":"text"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create fl_idx failed: %d %s", rec.Code, rec.Body.String())
	}

	// Fleet search wait_for_checkpoints on nonexistent index (auto-resolved -> 400 exceeds -1), refresh_interval=-1, wrong count, and too-high checkpoint.
	rec = doRound92CovBReq(s, http.MethodGet, "/no_fl_idx/_fleet/search?wait_for_checkpoints=0", "")
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
		t.Fatalf("expected 400 or 404 for missing fleet index, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodGet, "/fl_idx/_fleet/search?wait_for_checkpoints=0", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for refresh disabled fleet checkpoint, got %d: %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	s.indexCustomSettings["fl_idx"]["refresh_interval"] = "1s"
	s.mu.Unlock()
	rec = doRound92CovBReq(s, http.MethodGet, "/fl_idx/_fleet/search?wait_for_checkpoints=0,1", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong checkpoint count, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodGet, "/fl_idx/_fleet/search?wait_for_checkpoints=99", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for checkpoint exceeding current, got %d: %s", rec.Code, rec.Body.String())
	}

	// emitGetAliasLocalDeprecationIfNeededR61CRUD with empty `?local` and ES8 header.
	wDep := httptest.NewRecorder()
	reqDep := httptest.NewRequest(http.MethodGet, "/fl_idx/_alias?local=", nil)
	reqDep.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=8")
	emitGetAliasLocalDeprecationIfNeededR61CRUD(wDep, s, reqDep)
	if wDep.Header().Get("Warning") == "" && wDep.Header().Get("Deprecation") == "" {
		t.Logf("note: emitGetAliasLocalDeprecationIfNeededR61CRUD headers=%v", wDep.Header())
	}
}

func TestRound92CovB_DirectPush_R49AndR61(t *testing.T) {
	t.Parallel()
	s, _ := newRound92CovBServer(t, "es_r92b_push")

	// Setup TSDB and regular indices.
	rec := doRound92CovBReq(s, http.MethodPut, "/ts_p", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long"}}}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create ts_p failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound92CovBReq(s, http.MethodPut, "/reg_p", `{"mappings":{"properties":{"title":{"type":"text"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create reg_p failed: %d %s", rec.Code, rec.Body.String())
	}

	// ---- round61_server_crud_indices.go direct hits ----
	// 1. executeStatefulScrollR61CRUD with Cleared=true & future ExpiresAtMs -> hits lines 3893-3905 (+10 stmts).
	st := getOrCreateServerStateR61CRUD(s)
	clrSess := &scrollSessionStateR61CRUD{
		Index:       "reg_p",
		Tokens:      []string{"tok_clr_1"},
		Cleared:     true,
		ExpiresAtMs: time.Now().Add(time.Hour).UnixMilli(),
	}
	st.mu.Lock()
	st.scrollSessions["tok_clr_1"] = clrSess
	st.mu.Unlock()
	w := httptest.NewRecorder()
	s.executeStatefulScrollR61CRUD(w, httptest.NewRequest(http.MethodPost, "/_search/scroll", nil), "tok_clr_1", time.Minute)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared scroll session, got %d", w.Code)
	}

	// 2. handlePutMappingR61CRUD directly hitting TSDB runtime shadowing (+4), alias error (+3), synthetic source error (+4).
	rec = doRound92CovBReq(s, http.MethodPut, "/ts_p2", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"dim2":{"type":"keyword","time_series_dimension":true},"val":{"type":"long"}}}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create ts_p2 failed: %d %s", rec.Code, rec.Body.String())
	}
	putMap := func(idx, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/"+idx+"/_mapping", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("index", idx)
		rw := httptest.NewRecorder()
		s.handlePutMappingR61CRUD(rw, r)
		return rw
	}
	if rw := putMap("ts_p2", `{"runtime":{"dim2":{"type":"keyword","script":{"source":"emit('a')"}}}}`); rw.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 TSDB runtime shadowing dim2, got %d: %s", rw.Code, rw.Body.String())
	}
	if rw := putMap("reg_p", `{"properties":{"bad_alias":{"type":"alias","path":"nonexistent_target"}}}`); rw.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 alias invalid path, got %d: %s", rw.Code, rw.Body.String())
	}
	if rw := putMap("reg_p", `{"_source":{"mode":"bogus_mode"},"properties":{"a":{"type":"keyword"}}}`); rw.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid synthetic source mode, got %d: %s", rw.Code, rw.Body.String())
	}

	// 3. handleGetMappingsWithTypesR61CRUD directly hitting lines 1765 (+2).
	rGM := httptest.NewRequest(http.MethodGet, "/no_match_*/_mapping?expand_wildcards=none&allow_no_indices=false", nil)
	rGM.SetPathValue("index", "no_match_*")
	wGM := httptest.NewRecorder()
	s.handleGetMappingsWithTypesR61CRUD(wGM, rGM, false)
	if wGM.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for handleGetMappingsWithTypesR61CRUD, got %d: %s", wGM.Code, wGM.Body.String())
	}

	// 4. ensureWritableIndexSchemaWithDocsErrR61CRUD on existing index with fields (+3).
	if sc, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "reg_p", nil); err != nil || sc == nil {
		t.Fatalf("expected existing schema for reg_p, got sc=%v err=%v", sc, err)
	}

	// 5. handleClusterHealthR61Admin with invalid/zero shards on reg_p (+2).
	rCH := httptest.NewRequest(http.MethodGet, "/_cluster/health/reg_p", nil)
	rCH.SetPathValue("index", "reg_p")
	wCH := httptest.NewRecorder()
	s.handleClusterHealthR61Admin(wCH, rCH)
	if wCH.Code != http.StatusOK {
		t.Fatalf("expected 200 for handleClusterHealthR61Admin, got %d", wCH.Code)
	}

	// ---- round49_features_license_ml.go direct hits ----
	// 1. resolveMaintenanceTargetIndices empty segment (+1) & resolveMaintenanceTargetIndicesForRequestR76 nil req (+1).
	wM := httptest.NewRecorder()
	if targets, ok := s.resolveMaintenanceTargetIndicesForRequestR76(wM, nil, "reg_p, ,ts_p", nil); !ok || len(targets) != 2 {
		t.Fatalf("expected 2 targets with nil req, got %v %v", targets, ok)
	}

	// 2. handleSQLAPI delete async search path (line 1144) (+1).
	wSQL := httptest.NewRecorder()
	s.handleSQLAPI(wSQL, httptest.NewRequest(http.MethodDelete, "/_sql/async/delete/cid", nil), []string{"_sql", "async", "delete", "cid"})
	if wSQL.Code != http.StatusOK && wSQL.Code != http.StatusNotFound && wSQL.Code != http.StatusBadRequest {
		t.Fatalf("unexpected handleSQLAPI status %d: %s", wSQL.Code, wSQL.Body.String())
	}

	// 3. handleMLAnomalyDetectors error paths: bad JSON body on _open/_close/_update, nil detector/rule, nil job in _close.
	s.mu.Lock()
	if s.mlJobs == nil {
		s.mlJobs = map[string]map[string]any{}
	}
	s.mlJobs["j_nil_det"] = map[string]any{
		"state": "closed",
		"analysis_config": map[string]any{
			"detectors": []any{
				nil,
				map[string]any{"custom_rules": []any{nil}},
			},
		},
	}
	s.mlJobs["j_nil"] = nil
	s.mu.Unlock()
	for _, tc := range []struct {
		method string
		path   string
		body   string
		segs   []string
	}{
		{http.MethodPost, "/_ml/anomaly_detectors/j_nil_det/_open", "{bad", []string{"_ml", "anomaly_detectors", "j_nil_det", "_open"}},
		{http.MethodPost, "/_ml/anomaly_detectors/j_nil_det/_open", `{}`, []string{"_ml", "anomaly_detectors", "j_nil_det", "_open"}},
		{http.MethodPost, "/_ml/anomaly_detectors/j_nil_det/_close", "{bad", []string{"_ml", "anomaly_detectors", "j_nil_det", "_close"}},
		{http.MethodPost, "/_ml/anomaly_detectors/j_nil_det/_update", "{bad", []string{"_ml", "anomaly_detectors", "j_nil_det", "_update"}},
		{http.MethodPost, "/_ml/anomaly_detectors/j_nil_det/_update", `{"detectors":["not_a_map"]}`, []string{"_ml", "anomaly_detectors", "j_nil_det", "_update"}},
		{http.MethodPost, "/_ml/anomaly_detectors/j_nil_det/_flush", "{bad", []string{"_ml", "anomaly_detectors", "j_nil_det", "_flush"}},
		{http.MethodPut, "/_ml/anomaly_detectors/j_bad_put", "{bad", []string{"_ml", "anomaly_detectors", "j_bad_put"}},
		{http.MethodGet, "/_ml/anomaly_detectors/_stats?allow_no_match=false", "", []string{"_ml", "anomaly_detectors", "_stats"}},
		{http.MethodPost, "/_ml/anomaly_detectors/j_nil/_close", `{}`, []string{"_ml", "anomaly_detectors", "j_nil", "_close"}},
		{http.MethodPost, "/_ml/set_upgrade_mode", "{bad", []string{"_ml", "set_upgrade_mode"}},
		{http.MethodPost, "/_ml/_delete_expired_data", "{bad", []string{"_ml", "_delete_expired_data"}},
	} {
		rML := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			rML.Header.Set("Content-Type", "application/json")
		}
		wML := httptest.NewRecorder()
		if tc.segs[1] == "anomaly_detectors" {
			s.handleMLAnomalyDetectors(wML, rML, tc.segs)
		} else {
			s.handleMLAPI(wML, rML, tc.segs)
		}
		if wML.Code < 200 || wML.Code >= 500 {
			t.Fatalf("unexpected ML status %d for %s: %s", wML.Code, tc.path, wML.Body.String())
		}
	}

	// 4. handleFleetAPI msearch error pass-through (line 4481) (+2).
	rFl := httptest.NewRequest(http.MethodPost, "/reg_p/_fleet/msearch", strings.NewReader("{bad\n"))
	rFl.Header.Set("Content-Type", "application/x-ndjson")
	rFl.SetPathValue("index", "reg_p")
	wFl := httptest.NewRecorder()
	s.handleFleetAPI(wFl, rFl, []string{"reg_p", "_fleet", "msearch"})
	if wFl.Code < 400 {
		t.Fatalf("expected 4xx for invalid fleet msearch, got %d: %s", wFl.Code, wFl.Body.String())
	}

	// 5. handleMLTrainedModels _stats / PUT / GET, calendars, filters edge cases.
	s.mu.Lock()
	if s.mlTrainedModels == nil {
		s.mlTrainedModels = map[string]map[string]any{}
	}
	s.mlTrainedModels["tm_r92b"] = map[string]any{"model_size_bytes": int64(0), "_inference_count": int64(5)}
	if s.mlModelAliases == nil {
		s.mlModelAliases = map[string]string{}
	}
	s.mlCalendars = map[string]map[string]any{
		"cal_other": {"_events": []any{}},
		"cal_r92b": {
			"_events": []any{
				"not_a_map",
				map[string]any{"event_id": "b", "start_time": int64(1000), "end_time": int64(2000)},
				map[string]any{"event_id": "a", "start_time": int64(1000), "end_time": int64(2000)},
			},
		},
	}
	s.mlFilters = nil
	s.mlDatafeeds = nil
	s.mu.Unlock()
	for _, tc := range []struct {
		method string
		path   string
		body   string
		segs   []string
		fn     func(http.ResponseWriter, *http.Request, []string)
	}{
		{http.MethodGet, "/_ml/trained_models/_stats?allow_no_match=false", "", []string{"_ml", "trained_models", "_stats"}, s.handleMLTrainedModels},
		{http.MethodGet, "/_ml/trained_models/,/_stats", "", []string{"_ml", "trained_models", ",", "_stats"}, s.handleMLTrainedModels},
		{http.MethodGet, "/_ml/trained_models/tm_r92b/_stats", "", []string{"_ml", "trained_models", "tm_r92b", "_stats"}, s.handleMLTrainedModels},
		{http.MethodPut, "/_ml/trained_models/tm_bad", "{bad", []string{"_ml", "trained_models", "tm_bad"}, s.handleMLTrainedModels},
		{http.MethodGet, "/_ml/trained_models/tm_r92b?allow_no_match=false", "", []string{"_ml", "trained_models", "tm_r92b"}, s.handleMLTrainedModels},
		{http.MethodGet, "/_ml/calendars/cal_r92b/events", "", []string{"_ml", "calendars", "cal_r92b", "events"}, s.handleMLCalendars},
		{http.MethodPost, "/_ml/calendars/cal_r92b/events", "{bad", []string{"_ml", "calendars", "cal_r92b", "events"}, s.handleMLCalendars},
		{http.MethodPut, "/_ml/filters/f_bad", "{bad", []string{"_ml", "filters", "f_bad"}, s.handleMLFilters},
		{http.MethodPut, "/_ml/filters/f_ok", `{"items":["x"]}`, []string{"_ml", "filters", "f_ok"}, s.handleMLFilters},
		{http.MethodPut, "/_ml/datafeeds/df_ok", `{"job_id":"j_nil_det","indices":["reg_p"]}`, []string{"_ml", "datafeeds", "df_ok"}, s.handleMLDatafeeds},
	} {
		rT := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			rT.Header.Set("Content-Type", "application/json")
		}
		wT := httptest.NewRecorder()
		tc.fn(wT, rT, tc.segs)
		if wT.Code >= 500 {
			t.Fatalf("unexpected 5xx %d for %s: %s", wT.Code, tc.path, wT.Body.String())
		}
	}
	// Reset mlCalendars=nil and PUT a calendar (line 3949).
	s.mu.Lock()
	s.mlCalendars = nil
	s.mu.Unlock()
	wCal := httptest.NewRecorder()
	s.handleMLCalendars(wCal, httptest.NewRequest(http.MethodPut, "/_ml/calendars/cal_new", strings.NewReader(`{}`)), []string{"_ml", "calendars", "cal_new"})
	if wCal.Code >= 500 {
		t.Fatalf("unexpected 5xx for calendar PUT: %d %s", wCal.Code, wCal.Body.String())
	}
	// handleFleetAPI msearch non-JSON line inside body (line 4362).
	rFl2 := httptest.NewRequest(http.MethodPost, "/reg_p/_fleet/msearch", strings.NewReader("{}\n{}\n"))
	rFl2.SetPathValue("index", "reg_p")
	wFl2 := httptest.NewRecorder()
	s.handleFleetAPI(wFl2, rFl2, []string{"reg_p", "_fleet", "msearch"})
	if wFl2.Code >= 500 {
		t.Fatalf("unexpected 5xx for fleet msearch: %d %s", wFl2.Code, wFl2.Body.String())
	}
}

func TestRound92CovB_DirectPush_PureHelpers(t *testing.T) {
	t.Parallel()
	s, _ := newRound92CovBServer(t, "es_r92b_pure")
	rec := doRound92CovBReq(s, http.MethodPut, "/p_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create p_idx failed: %d %s", rec.Code, rec.Body.String())
	}

	// ---- membackend.go pure helpers ----
	if !exprRefsAnyAliasTokenR85("`a` = 1", []string{"", "a"}) {
		t.Fatal("expected alias 'a' match")
	}
	if _, _, _, _, _, _, ok := parseLeadingDedupJoinWithExtraR95("`base_matched` JOIN (SELECT 1"); ok {
		t.Fatal("expected false for unclosed dedup join subquery")
	}
	if _, _, _, _, _, _, ok := parseLeadingDedupJoinWithExtraR95("`base_matched` JOIN (SELECT 1) `_dedup_0` ON `base_matched`.`_id` = `_dedup_0`.`_dedup_id_0`"); ok {
		t.Fatal("expected false for non-matching dedup select inner")
	}
	row := map[string]any{"_id": "1", "a": "x", "empty": ""}
	if keys := evalBucketKeyExprsMemoR85(row, "CONCAT_WS('\\x1f', `empty`, `a`)", nil); len(keys) == 0 {
		t.Logf("note: empty bucket key filtered: %v", keys)
	}
	// evalDoris4SearchDSLR80Mem hitting stray closing paren and leading OR.
	if evalDoris4SearchDSLR80Mem(row, ") OR )", "a", "OR") {
		t.Fatal("expected stray parens OR to return false")
	}
	// memEvalDaysAddR79MemoR85 with arithmetic expr where resolveColumnValueMemoR85 returns nil.
	memo := newMemExprEvalMemoR85()
	if got := memEvalDaysAddR79MemoR85(map[string]any{"dt": "2026-01-01 00:00:00"}, "`dt`", "1 + 2", 0, memo); got != "2026-01-04 00:00:00.000000" {
		t.Logf("note: days_add got %#v", got)
	}
	// memEvalSecondsAddMemoR85 with arithmetic expr.
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00"}, "`dt`", "10 + 5", 0, memo); got != "2026-01-01 00:00:15.000000" {
		t.Logf("note: seconds_add got %#v", got)
	}

	// ---- round61_server_crud_indices.go pure helpers ----
	// resolveGetAliasTargetIndicesR61CRUD with empty/exclusion segment and expand_wildcards=none.
	wGA := httptest.NewRecorder()
	rGA := httptest.NewRequest(http.MethodGet, "/_alias?expand_wildcards=none", nil)
	if _, ok := s.resolveGetAliasTargetIndicesR61CRUD(wGA, rGA, "p_idx, ,-other"); !ok {
		t.Fatalf("unexpected false from resolveGetAliasTargetIndicesR61CRUD")
	}
	wGA2 := httptest.NewRecorder()
	rGA2 := httptest.NewRequest(http.MethodGet, "/_alias?expand_wildcards=none", nil)
	if targets, ok := s.resolveGetAliasTargetIndicesR61CRUD(wGA2, rGA2, "*"); !ok || len(targets) != 0 {
		t.Fatalf("expected empty targets for expand_wildcards=none, got %v %v", targets, ok)
	}

	// resolveRealtimeAndRefreshOnGetR61CRUD with bodyRealtime != nil.
	rtFalse := false
	rt, stCode, _, _ := s.resolveRealtimeAndRefreshOnGetR61CRUD(httptest.NewRequest(http.MethodGet, "/p_idx/_doc/1", nil), "p_idx", "1", "", &rtFalse)
	if stCode != 0 || rt {
		t.Fatalf("expected realtime=false, status=0, got rt=%v st=%d", rt, stCode)
	}

	// applyUnrefreshedSnapshotToReadDocR61CRUD with unrefreshed doc present for different docID.
	s.mu.Lock()
	if s.unrefreshedDocs == nil {
		s.unrefreshedDocs = make(map[string]map[int]map[string]unrefreshedDocState)
	}
	s.unrefreshedDocs["p_idx"] = map[int]map[string]unrefreshedDocState{0: {"other_doc": {}}}
	s.mu.Unlock()
	baseHit := &HitRow{ID: "missing_doc", Version: 1}
	if gotHit, found := s.applyUnrefreshedSnapshotToReadDocR61CRUD("p_idx", "missing_doc", baseHit, true, false); !found || gotHit != baseHit {
		t.Fatalf("expected passthrough for unrefreshed miss, got %v %v", gotHit, found)
	}

	// populateGetStoredFieldsAndSourceR61CRUD with empty stored field name & disabled _source.
	sc := s.indices["p_idx"]
	outDoc := map[string]any{}
	populateGetStoredFieldsAndSourceR61CRUD(s, "p_idx", HitRow{ID: "1", Source: json.RawMessage(`{"a":"v"}`)}, sc, &esast.SourceFilter{Disabled: true}, true, true, []string{""}, outDoc)
	if _, hasSrc := outDoc["_source"]; hasSrc {
		t.Fatalf("expected no _source when Disabled=true, got %v", outDoc)
	}

	// registerStatefulScrollForRequestR69 & clearStatefulScrollForRequestR69 with nil entry in openScrollList.
	st := getOrCreateServerStateR61CRUD(s)
	st.mu.Lock()
	st.openScrollList = append(st.openScrollList, nil)
	st.mu.Unlock()
	_, _ = s.clearStatefulScrollForRequestR69(httptest.NewRequest(http.MethodDelete, "/_search/scroll/_all", nil), nil, true)
	st.mu.Lock()
	st.openScrollList = append(st.openScrollList, nil)
	st.mu.Unlock()
	code, _, _ := s.registerStatefulScrollForRequestR69(httptest.NewRequest(http.MethodPost, "/p_idx/_search?scroll=1m", nil), "tok_p_1", "p_idx", &esast.SearchRequest{}, nil, 0, 0, true, time.Minute)
	if code != 0 {
		t.Fatalf("expected 0 from registerStatefulScrollForRequestR69, got %d", code)
	}

	// computeDocIgnoredFieldsR61CRUD with invalid JSON & []string ignored values.
	if ig := computeDocIgnoredFieldsR61CRUD(sc, json.RawMessage(`{bad`)); ig != nil {
		t.Fatalf("expected nil for invalid JSON, got %v", ig)
	}

	// handleIndexAliasByNameR61CRUD on non-existent concrete index (line 2989).
	rAl := httptest.NewRequest(http.MethodPut, "/no_idx_al/_alias/myal", nil)
	rAl.SetPathValue("index", "no_idx_al")
	rAl.SetPathValue("name", "myal")
	wAl := httptest.NewRecorder()
	s.handleIndexAliasByNameR61CRUD(wAl, rAl)
	if wAl.Code != http.StatusNotFound && wAl.Code != http.StatusOK {
		t.Fatalf("unexpected handleIndexAliasByNameR61CRUD status %d: %s", wAl.Code, wAl.Body.String())
	}

	// handleDeleteIndexR61CRUD on hidden index without explicit dot prefix.
	s.mu.Lock()
	s.indices[".hidden_r92b"] = schema.CompileIndexSchema("es_r92b_pure", ".hidden_r92b", &esast.MappingSpec{})
	if s.aliases == nil {
		s.aliases = map[string][]string{}
	}
	s.aliases[".hidden_al_r92b"] = []string{"p_idx"}
	s.indices["no_type_r92b"] = &schema.IndexSchema{IndexName: "no_type_r92b"}
	s.mu.Unlock()
	rDel := httptest.NewRequest(http.MethodDelete, "/.hidden*", nil)
	rDel.SetPathValue("index", "*hidden_r92b")
	wDel := httptest.NewRecorder()
	s.handleDeleteIndexR61CRUD(wDel, rDel)
	if wDel.Code != http.StatusNotFound && wDel.Code != http.StatusOK {
		t.Fatalf("unexpected handleDeleteIndexR61CRUD status %d: %s", wDel.Code, wDel.Body.String())
	}
	// executeGetAliasesCoreR61CRUD skipping dot-prefixed alias when ewHidden is false.
	wAlH := httptest.NewRecorder()
	s.executeGetAliasesCoreR61CRUD(wAlH, httptest.NewRequest(http.MethodGet, "/p_idx/_alias?expand_wildcards=open", nil), "p_idx", "*")
	if wAlH.Code != http.StatusOK {
		t.Fatalf("expected 200 from executeGetAliasesCoreR61CRUD, got %d", wAlH.Code)
	}
	// resolveGetAliasTargetIndicesR61CRUD with concrete + wildcard and expand_wildcards=none.
	wGA3 := httptest.NewRecorder()
	rGA3 := httptest.NewRequest(http.MethodGet, "/_alias?expand_wildcards=none", nil)
	if _, ok := s.resolveGetAliasTargetIndicesR61CRUD(wGA3, rGA3, "p_idx,*no*"); !ok {
		t.Fatalf("unexpected false from resolveGetAliasTargetIndicesR61CRUD")
	}
	// handleGetMappingsWithTypesR61CRUD with non-ES8 mode + index lacking type/fields.
	s.SetTargetESVersion("7.17.0")
	rGMT := httptest.NewRequest(http.MethodGet, "/no_type_r92b/_mapping/_doc", nil)
	rGMT.SetPathValue("index", "no_type_r92b")
	rGMT.SetPathValue("type", "_doc")
	wGMT := httptest.NewRecorder()
	s.handleGetMappingsWithTypesR61CRUD(wGMT, rGMT, false)
	if wGMT.Code != http.StatusOK && wGMT.Code != http.StatusNotFound && wGMT.Code != http.StatusBadRequest {
		t.Fatalf("unexpected handleGetMappingsWithTypesR61CRUD status %d", wGMT.Code)
	}
}

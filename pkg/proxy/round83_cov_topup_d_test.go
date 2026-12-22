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
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

type r83tdFailDDLBackend struct {
	*MemoryBackend
	ddlErr error
}

func (b *r83tdFailDDLBackend) ExecDDL(_ context.Context, _ string) error {
	return b.ddlErr
}

func r83tdWithRoleDesc(r *http.Request, username string, roleDesc map[string]any) *http.Request {
	p := &securityPrincipalR67{
		username:           username,
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors:    roleDesc,
	}
	return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, p))
}

func r83tdNoPrivReq(method, target, body string) *http.Request {
	req := r83tdReq(method, target, body)
	return r83tdWithRoleDesc(req, "r83td_limited", map[string]any{
		"limited": map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"r83td_only_allowed"},
					"privileges": []any{"read"},
				},
			},
		},
	})
}

func r83tdWritePrivReq(method, target, idxName string) *http.Request {
	req := r83tdReq(method, target, "")
	return r83tdWithRoleDesc(req, "r83td_writer", map[string]any{
		"writer": map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{idxName},
					"privileges": []any{"write"},
				},
			},
		},
	})
}

func r83tdReq(method, target, body string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	return req
}

func r83tdParseEQL(q string) (*eqlQueryAST, error) {
	toks, err := tokenizeEQL(q)
	if err != nil {
		return nil, err
	}
	return (&eqlParser{toks: toks}).parseQuery()
}

// ============================================================================
// 1. pkg/proxy/round62_search_aggs_runtime.go
// ============================================================================

func TestRound83TopupD_R62SearchAggsRuntime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Nil-receiver and nil-error guards
	var nilSrv *Server
	nilSrv.cleanupGlobalServerRegistriesR62Search()
	nilSrv.clearUnmergedOverwrittenSourcesForTargetsR83([]string{"a"})
	if got := vectorOrShredErrorTypeR62Search(nil); got != "" {
		t.Fatalf("expected empty error type for nil err, got %q", got)
	}

	srv, mem := newTestServer()
	srv.clearUnmergedOverwrittenSourcesForTargetsR83(nil)

	// persistLegacyTypeCopyOnWriteR62Search when index is absent from s.indices
	sc := schema.CompileIndexSchema("db", "r83td_leg", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "keyword"},
		},
	})
	sc.DorisTable = "tbl_r83td_leg"
	if got := srv.persistLegacyTypeCopyOnWriteR62Search(ctx, "r83td_leg_missing", sc, "doc_v1"); got == nil || got.LegacyTypeName != "doc_v1" {
		t.Fatalf("expected legacy type updated on copy, got %#v", got)
	}

	// extractAndStripBulkExtendedMetaR62Search: string require_data_stream, non-bool/string require_data_stream, blank line before body
	rawBulk := []byte("{\"index\":{\"_index\":\"r83td_b\",\"require_data_stream\":\"true\"}}\n\n{\"a\":1}\n{\"index\":{\"_index\":\"r83td_b\",\"require_data_stream\":123}}\n{\"a\":2}\n")
	_, metas := extractAndStripBulkExtendedMetaR62Search(rawBulk)
	if len(metas) != 2 || !metas[0].requireDataStream || metas[1].badRequireDSRaw != "123" {
		t.Fatalf("unexpected bulk metas: %#v", metas)
	}

	// formatJavaMapPreviewR62Search with nested map
	preview := formatJavaMapPreviewR62Search(map[string]any{"nested": map[string]any{"k": "v"}, "x": 1})
	if !strings.Contains(preview, "nested={k=v}") {
		t.Fatalf("unexpected preview: %q", preview)
	}

	// lookupDocPathExpandedR62Search missing segment
	if _, ok := lookupDocPathExpandedR62Search(map[string]any{"a": map[string]any{"b": 1}}, "a.missing"); ok {
		t.Fatal("expected missing segment to return false")
	}

	// findNamedDynamicTemplatePropR62Search: non-map rule and invalid mapping JSON
	badTplSC := schema.CompileIndexSchema("db", "r83td_tpl", &esast.MappingSpec{
		DynamicTemplates: []map[string]any{
			{"not_a_map": "oops"},
			{"bad_mapping": map[string]any{"mapping": "not-an-object"}},
			{"good_tpl": map[string]any{"mapping": map[string]any{"type": "keyword"}}},
		},
	})
	if _, ok := findNamedDynamicTemplatePropR62Search(badTplSC, "not_a_map"); ok {
		t.Fatal("expected non-map rule skipped")
	}
	if _, ok := findNamedDynamicTemplatePropR62Search(badTplSC, "bad_mapping"); ok {
		t.Fatal("expected bad mapping rule skipped")
	}

	// applyBulkActionDynamicTemplatesR62Search: nil/empty, bad JSON, missing field, DDL error
	if _, st, _, _ := nilSrv.applyBulkActionDynamicTemplatesR62Search(ctx, "x", "1", badTplSC, map[string]string{"f": "good_tpl"}, []byte(`{"f":"v"}`)); st != 0 {
		t.Fatalf("expected status 0 on nil server, got %d", st)
	}
	if _, st, _, _ := srv.applyBulkActionDynamicTemplatesR62Search(ctx, "r83td_tpl", "1", badTplSC, map[string]string{"f": "good_tpl"}, []byte(`{bad`)); st != 0 {
		t.Fatalf("expected status 0 on invalid json, got %d", st)
	}
	if _, st, _, _ := srv.applyBulkActionDynamicTemplatesR62Search(ctx, "r83td_tpl", "1", badTplSC, map[string]string{"absent": "good_tpl"}, []byte(`{"other":"v"}`)); st != 0 {
		t.Fatalf("expected status 0 on absent field, got %d", st)
	}

	failSrv, _ := newTestServer()
	failSrv.backend = &r83tdFailDDLBackend{MemoryBackend: mem, ddlErr: errors.New("ddl boom")}
	failSrv.mu.Lock()
	failSrv.indices["r83td_tpl"] = badTplSC
	failSrv.mu.Unlock()
	if _, st, et, _ := failSrv.applyBulkActionDynamicTemplatesR62Search(ctx, "r83td_tpl", "1", badTplSC, map[string]string{"dyn_f": "good_tpl"}, []byte(`{"dyn_f":"hello"}`)); st != http.StatusInternalServerError || et != "doris_ddl_exception" {
		t.Fatalf("expected 500 doris_ddl_exception, got %d %s", st, et)
	}

	// Date-math edge branches
	if got := resolveESIndexDateMathR62Search("<logs-{now/d>"); got != "<logs-{now/d>" {
		t.Fatalf("expected unclosed brace unchanged, got %q", got)
	}
	if got := resolveESIndexDateMathR62Search("<logs-{not_a_date}>"); got != "<logs-{not_a_date}>" {
		t.Fatalf("expected unparseable expr unchanged, got %q", got)
	}
	if _, ok := parseESDateMathBaseAndOpsR62Search("now+9999999999999999999999999d", "yyyy.MM.dd", time.UTC); ok {
		t.Fatal("expected overflow error")
	}
	if _, ok := parseESDateMathBaseAndOpsR62Search("now+1z", "yyyy.MM.dd", time.UTC); ok {
		t.Fatal("expected unknown unit error")
	}
	if _, ok := parseESDateMathBaseAndOpsR62Search("now /d", "yyyy.MM.dd", time.UTC); !ok {
		t.Fatal("expected space skipped in ops")
	}
	sunday := time.Date(2026, 1, 4, 15, 30, 0, 0, time.UTC)
	if got := applyESDateMathRoundR62Search(sunday, 'w'); got.Weekday() != time.Monday || got.Day() != 29 {
		t.Fatalf("expected Sunday rounded to Monday 2025-12-29, got %s", got)
	}
	if got := applyESDateMathRoundR62Search(sunday, 'q'); !got.Equal(sunday) {
		t.Fatalf("expected unknown round unit unchanged, got %s", got)
	}
	negResolved := resolveCommaDateMathTokensR62Search("a,-<logs_{2026-01-01||/d{yyyy-MM-dd}}>")
	if negResolved != "a,-logs_2026-01-01" {
		t.Fatalf("unexpected negative date math result: %q", negResolved)
	}

	// validateIndexDeprecatedSettingsR62Search nil entry
	rec := httptest.NewRecorder()
	if st, _, _ := srv.validateIndexDeprecatedSettingsR62Search(rec, r83tdReq(http.MethodPut, "/r83td", ""), "r83td", map[string]any{"index.number_of_replicas": nil}); st != 0 {
		t.Fatalf("expected 0 for nil setting value, got %d", st)
	}

	// isIndexGetFeaturesSegmentR62Search & parseIndexGetFeaturesR62Search
	if isIndexGetFeaturesSegmentR62Search("_settings,_unknown") {
		t.Fatal("expected false for unknown feature segment")
	}
	wa, wm, ws, hf := parseIndexGetFeaturesR62Search(r83tdReq(http.MethodGet, "/r83td", ""), "_aliases")
	if !wa || wm || ws || !hf {
		t.Fatalf("unexpected parsed features: %v %v %v %v", wa, wm, ws, hf)
	}

	// handleGetIndexR62Search with data stream backing index + missing index + feature filter _aliases
	doJSON(t, srv, http.MethodPut, "/_index_template/r83td_ds_tpl", `{
		"index_patterns": ["r83td-ds*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`)
	if _, st, _, _ := srv.createOrAutoCreateDataStreamR62Search(ctx, "r83td-ds1", nil, nil, true, false); st != 0 {
		t.Fatalf("expected data stream created, got %d", st)
	}
	getIdxReq := r83tdReq(http.MethodGet, "/.ds-r83td-ds1-000001,r83td_missing_idx?ignore_unavailable=true", "")
	getIdxReq.SetPathValue("index", ".ds-r83td-ds1-000001,r83td_missing_idx")
	recGet := httptest.NewRecorder()
	srv.handleGetIndexR62Search(recGet, getIdxReq, "_aliases")
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Body.String(), `"data_stream":"r83td-ds1"`) {
		t.Fatalf("expected data_stream in get index response, got %d %s", recGet.Code, recGet.Body.String())
	}

	// handleRefreshFlushForceMergeR62Search: force flush with wait_if_ongoing=false
	recFlush := httptest.NewRecorder()
	srv.handleRefreshFlushForceMergeR62Search(recFlush, r83tdReq(http.MethodPost, "/_flush?force=true&wait_if_ongoing=false", ""))
	if recFlush.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for force flush without wait_if_ongoing, got %d", recFlush.Code)
	}

	// ES7 deprecation warning for forcemerge only_expunge_deletes + max_num_segments, and ES7 _flush/synced
	srv.SetTargetESVersion("7.17.0")
	fmIdxReq := r83tdReq(http.MethodPost, "/r83td_fm/_forcemerge?only_expunge_deletes=true&max_num_segments=1", "")
	fmIdxReq.SetPathValue("index", "r83td_fm")
	recFM := httptest.NewRecorder()
	srv.handleRefreshFlushForceMergeR62Search(recFM, fmIdxReq)
	if recFM.Header().Get("Warning") == "" {
		t.Fatal("expected deprecation warning header for ES7 forcemerge")
	}
	recFS := httptest.NewRecorder()
	srv.handleFlushSyncedR62Search(recFS, r83tdReq(http.MethodPost, "/_flush/synced", ""), "")
	if recFS.Header().Get("Warning") == "" {
		t.Fatal("expected deprecation warning header for ES7 _flush/synced")
	}

	// Async forcemerge with limited RBAC (unauthorized and authorized owner)
	srv.SetTargetESVersion("8.15.0")
	doJSON(t, srv, http.MethodPut, "/r83td_fm", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	fmUnauth := r83tdNoPrivReq(http.MethodPost, "/r83td_fm/_forcemerge?wait_for_completion=false", "")
	fmUnauth.SetPathValue("index", "r83td_fm")
	recFMUnauth := httptest.NewRecorder()
	srv.handleRefreshFlushForceMergeR62Search(recFMUnauth, fmUnauth)
	if recFMUnauth.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized async forcemerge, got %d", recFMUnauth.Code)
	}
	fmAuth := r83tdWritePrivReq(http.MethodPost, "/r83td_fm/_forcemerge?wait_for_completion=false", "r83td_fm")
	fmAuth.SetPathValue("index", "r83td_fm")
	recFMAuth := httptest.NewRecorder()
	srv.handleRefreshFlushForceMergeR62Search(recFMAuth, fmAuth)
	if recFMAuth.Code != http.StatusOK || !strings.Contains(recFMAuth.Body.String(), `"task"`) {
		t.Fatalf("expected 200 with task for authorized async forcemerge, got %d %s", recFMAuth.Code, recFMAuth.Body.String())
	}

	// handleClusterHealthR62Search wait_for_status=green with .ds- index having replicas > 0
	srv.mu.Lock()
	srv.indexCustomSettings[".ds-r83td-ds1-000001"] = map[string]any{"number_of_replicas": 1}
	srv.mu.Unlock()
	recCH := httptest.NewRecorder()
	srv.handleClusterHealthR62Search(recCH, r83tdReq(http.MethodGet, "/_cluster/health?wait_for_status=green", ""))
	if recCH.Code != http.StatusOK || !strings.Contains(recCH.Body.String(), `"status":"green"`) {
		t.Fatalf("expected green cluster health for ds backing index, got %d %s", recCH.Code, recCH.Body.String())
	}
}

// ============================================================================
// 2. pkg/proxy/round63_membackend.go
// ============================================================================

func TestRound83TopupD_R63MemBackend(t *testing.T) {
	t.Parallel()

	// hasNestedLambdaExprR66Mem empty arg list
	if hasNestedLambdaExprR66Mem("ARRAY_MAP() -> 1") {
		t.Fatal("expected false for empty ARRAY_MAP()")
	}

	// hasLateralViewAfterJoinR66Mem inside parenthesized subquery
	if !hasLateralViewAfterJoinR66Mem("SELECT * FROM (SELECT * FROM a JOIN b ON a.id = b.id LATERAL VIEW explode(a.x) t AS e)") {
		t.Fatal("expected true for nested JOIN ... LATERAL VIEW")
	}

	// hasMatchInCastCoalesceR65Mem unclosed paren & non-match cast
	if hasMatchInCastCoalesceR65Mem("SELECT CAST(COALESCE(a, b) FROM t WHERE MATCH_ALL(c, 'x')") {
		t.Fatal("expected false for unclosed cast coalesce")
	}
	if hasMatchInCastCoalesceR65Mem("SELECT CAST(COALESCE(a, b) AS INT) FROM t WHERE MATCH_ALL(c, 'x')") {
		t.Fatal("expected false when MATCH_ALL is outside CAST(COALESCE(...))")
	}

	// hasUnparenthesizedOrderByInUnionAllR65Mem empty branch & parenthesized branch with trailing non-ORDER
	if hasUnparenthesizedOrderByInUnionAllR65Mem("SELECT 1 UNION ALL  UNION ALL SELECT 2") {
		t.Fatal("expected false for empty branch")
	}
	if hasUnparenthesizedOrderByInUnionAllR65Mem("(SELECT 1) LIMIT 1 UNION ALL (SELECT 2) LIMIT 1") {
		t.Fatal("expected false when trailing clause is LIMIT, not ORDER BY")
	}

	// extractEnclosingArrayMapColForCastR65Mem wrong arity
	if _, _, ok := extractEnclosingArrayMapColForCastR65Mem("ARRAY_MAP(CAST(x AS INT))", 10); ok {
		t.Fatal("expected false for 1-arg ARRAY_MAP")
	}

	// checkStrictCastRowsR65Mem skipping tombstone row
	tbl := map[string]map[string]any{
		"dead": {"__DORIS_DELETE_SIGN__": int64(1), "v": "not-an-int"},
		"live": {"__DORIS_DELETE_SIGN__": int64(0), "v": "42"},
	}
	if err := checkStrictCastRowsR65Mem(tbl, "SELECT CAST(`v` AS INT) FROM t"); err != nil {
		t.Fatalf("expected tombstone skipped, got %v", err)
	}

	// countTopLevelSQLCallArgsR64Mem unclosed paren
	if got := countTopLevelSQLCallArgsR64Mem("FOO(a, b", 3); got != -1 {
		t.Fatalf("expected -1 for unclosed call, got %d", got)
	}

	// evalStrictBitwiseOperandInt64R63Mem: uint64 > MaxInt64, arithmetic expr, and non-finite arithmetic
	row := map[string]any{"x": int64(6)}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "9223372036854775808"); ok {
		t.Fatal("expected overflow uint64 rejected")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "1+6"); !ok || v != 7 {
		t.Fatalf("expected arithmetic operand 7, got %d %v", v, ok)
	}
	_, _ = evalStrictBitwiseOperandInt64R63Mem(row, "1/0")
	_, _ = evalStrictBitwiseOperandInt64R63Mem(row, "1.0/0.0")

	// parseDorisJSONPathSegmentsR63Mem trailing dot
	if segs := parseDorisJSONPathSegmentsR63Mem("$.a."); len(segs) != 1 || segs[0] != "a" {
		t.Fatalf("unexpected segs: %#v", segs)
	}

	// extractJSONTypedValueFromStrR63Mem invalid JSON
	if _, ok := extractJSONTypedValueFromStrR63Mem("{bad", []string{"a"}); ok {
		t.Fatal("expected false for invalid JSON")
	}

	// evalColumnFuncR63Mem: MICROSECOND invalid datetime, ARRAY_REMOVE nil elem, ARRAY_UNION wrong arity
	if v, ok := evalColumnFuncR63MemMemoR85(row, "MICROSECOND('not-a-date')", 0, newMemExprEvalMemoR85()); !ok || v != nil {
		t.Fatalf("expected nil for invalid MICROSECOND, got %#v %v", v, ok)
	}
	arrRow := map[string]any{"arr": []any{nil, "a", "b"}, "t": "a"}
	if v, ok := evalColumnFuncR63MemMemoR85(arrRow, "ARRAY_REMOVE(arr, t)", 0, newMemExprEvalMemoR85()); !ok {
		t.Fatalf("expected ARRAY_REMOVE handled, got %#v", v)
	} else if sl, okS := v.([]any); !okS || len(sl) != 2 || sl[0] != nil || sl[1] != "b" {
		t.Fatalf("unexpected ARRAY_REMOVE output: %#v", v)
	}
	if v, ok := evalColumnFuncR63MemMemoR85(arrRow, "ARRAY_UNION(arr)", 0, newMemExprEvalMemoR85()); !ok || v != nil {
		t.Fatalf("expected nil for 1-arg ARRAY_UNION, got %#v %v", v, ok)
	}

	// evalTryCastBodyR63Mem branches
	if v := evalTryCastBodyR63MemMemoR85(map[string]any{}, "'42' AS BIGINT", 0, newMemExprEvalMemoR85()); v != int64(42) {
		t.Fatalf("expected 42, got %#v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(map[string]any{}, "42 AS BIGINT", 0, newMemExprEvalMemoR85()); v != int64(42) {
		t.Fatalf("expected 42 from numeric literal, got %#v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(map[string]any{"a": []any{"x", "y"}}, "a AS ARRAY<STRING>", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatal("expected coerced ARRAY<STRING>")
	}
	if v := evalTryCastBodyR63MemMemoR85(map[string]any{"a": []any{json.Number("1e999")}}, "a AS ARRAY<FLOAT>", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil for overflowing json.Number, got %#v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(map[string]any{"s": "[1e999]"}, "s AS ARRAY<FLOAT>", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil for overflowing json string float, got %#v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(map[string]any{"s": "[1.5]"}, "s AS ARRAY<FLOAT>", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatal("expected valid json string float array")
	}
	if v := evalTryCastBodyR63MemMemoR85(map[string]any{"s": "[1.25]"}, "s AS ARRAY<DOUBLE>", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatal("expected valid json string double array")
	}
	if v := evalTryCastBodyR63MemMemoR85(map[string]any{}, "'2026-01-01' AS DATETIME", 0, newMemExprEvalMemoR85()); v != "2026-01-01 00:00:00" {
		t.Fatalf("unexpected cast datetime literal: %#v", v)
	}

	// resolveDorisJSONArgValueR66Mem unmarshalable value & evalDorisJSONLengthR66Mem []string/[]float64
	if _, ok := resolveDorisJSONArgValueR66Mem(map[string]any{"ch": make(chan int)}, "ch", "$.a"); ok {
		t.Fatal("expected false for unmarshalable chan")
	}
	if got := evalDorisJSONLengthR66Mem(map[string]any{"ss": []string{"a", "b"}}, "ss", ""); got != int64(2) {
		t.Fatalf("expected length 2 for []string, got %#v", got)
	}
	if got := evalDorisJSONLengthR66Mem(map[string]any{"fs": []float64{1, 2, 3}}, "fs", ""); got != int64(3) {
		t.Fatalf("expected length 3 for []float64, got %#v", got)
	}

	// hasNullArithmeticOperandR63Mem / hasNullScalarCallOperandMemoR64Mem
	if !hasNullArithmeticOperandR63Mem(row, "UNIX_TIMESTAMP('bad') + 1") {
		t.Fatal("expected null propagated for invalid UNIX_TIMESTAMP")
	}
	if hasNullArithmeticOperandR63Mem(row, "TRY_CAST( AS INT)") {
		t.Fatal("expected false for empty TRY_CAST inner")
	}
	if hasNullArithmeticOperandR63Mem(row, "TIMESTAMPDIFF(DAY, , 1)") {
		t.Fatal("expected false for empty/numeric TIMESTAMPDIFF args")
	}
	if hasNullArithmeticOperandR63Mem(row, "COALESCE(, 5)") {
		t.Fatal("expected false for COALESCE with numeric literal")
	}
	if hasNullArithmeticOperandR63Mem(row, "COALESCE(NULL, x)") {
		t.Fatal("expected false for COALESCE resolving non-null x")
	}
	if hasNullArithmeticOperandR63Mem(row, "FLOOR( , 2)") {
		t.Fatal("expected false for FLOOR with empty/numeric args")
	}
	if !hasNullArithmeticOperandR63Mem(row, "FLOOR(missing_col)") {
		t.Fatal("expected true for FLOOR with missing column")
	}

	// luceneSmallFloatLengthR63Mem >= 40 and tokenizeBM25FieldTokensR63Mem skipping nil/empty
	if got := luceneSmallFloatLengthR63Mem(42); got != 42 {
		t.Fatalf("expected 42, got %d", got)
	}
	if got := luceneSmallFloatLengthR63Mem(100); got <= 0 {
		t.Fatalf("expected positive quantized length, got %d", got)
	}
	toks := tokenizeBM25FieldTokensR63Mem(map[string]any{"t": []any{nil, "", "hello world"}}, "t", false)
	if len(toks) != 2 || toks[0] != "hello" || toks[1] != "world" {
		t.Fatalf("unexpected bm25 tokens: %#v", toks)
	}
}

// ============================================================================
// 3. pkg/proxy/round62_search_aggs_retrievers.go
// ============================================================================

func TestRound83TopupD_R62SearchAggsRetrievers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// normalizeJSONNumbersForAnalysisR65: float64 and non-numeric json.Number
	norm := normalizeJSONNumbersForAnalysisR65(map[string]any{
		"f": json.Number("3.5"),
		"s": json.Number("not_a_num"),
	})
	if norm["f"] != float64(3.5) || norm["s"] != "not_a_num" {
		t.Fatalf("unexpected normalized numbers: %#v", norm)
	}

	// evaluatePhraseSuggestR62Search with shingle (output_unigrams: true), filter as []any / string, empty text, suggest_mode: always
	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/r83td_ps", `{
		"settings": {
			"analysis": {
				"filter": {
					"shg": {"type": "shingle", "output_unigrams": true}
				},
				"analyzer": {
					"ps_an": {"tokenizer": "standard", "filter": ["lowercase", "shg"]},
					"ps_str": {"tokenizer": "standard", "filter": "shg"}
				}
			}
		},
		"mappings": {"properties": {"body": {"type": "text", "analyzer": "ps_an"}}}
	}`)
	psSC := srv.getOrCompileReadOnlySchema(ctx, "r83td_ps")
	tokFn := func(s string) []string { return strings.Fields(strings.ToLower(s)) }
	levFn := func(a, b string) int {
		if a == b {
			return 0
		}
		if len(a) == len(b) {
			diff := 0
			for i := range a {
				if a[i] != b[i] {
					diff++
				}
			}
			return diff
		}
		return 1
	}

	// Empty text returns empty options
	emptyRes, st, _, _ := srv.evaluatePhraseSuggestR62Search(
		[]string{"r83td_ps"}, psSC,
		&esast.PhraseSuggestSpec{Field: "body", Analyzer: "ps_an"},
		"   ", []string{"hello world"}, tokFn, levFn,
	)
	if st != 0 || len(emptyRes) != 1 {
		t.Fatalf("expected empty phrase suggest result, got st=%d res=%#v", st, emptyRes)
	}

	// Filter as string analyzer name + suggest_mode: always + >5 candidates + bigram boost
	psRes, st, _, _ := srv.evaluatePhraseSuggestR62Search(
		[]string{"r83td_ps"}, psSC,
		&esast.PhraseSuggestSpec{
			Field:    "body",
			Analyzer: "ps_an",
			Size:     3,
			DirectGenerator: []map[string]any{
				{"field": "body", "suggest_mode": "always"},
			},
		},
		"cat dog",
		[]string{"cat dog", "cab dog", "car dog", "cap dog", "can dog", "cam dog", "bat dog"},
		tokFn, levFn,
	)
	if st != 0 || len(psRes) != 1 {
		t.Fatalf("expected phrase suggest options, got st=%d res=%#v", st, psRes)
	}
	_, st2, _, _ := srv.evaluatePhraseSuggestR62Search(
		[]string{"r83td_ps"}, psSC,
		&esast.PhraseSuggestSpec{Field: "body", Analyzer: "ps_str"},
		"cat dog", []string{"cat dog", "car dog"}, tokFn, levFn,
	)
	if st2 != 0 {
		t.Fatalf("expected status 0 for string filter analyzer, got %d", st2)
	}

	// highlightSAYTBoolPrefixR62Search edge branches
	if _, ok := highlightSAYTBoolPrefixR62Search(nil, "title", []string{"hi"}, "<em>", "</em>", false, nil); ok {
		t.Fatal("expected false for nil schema")
	}
	saytSC := schema.CompileIndexSchema("db", "r83td_sayt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "search_as_you_type"},
		},
	})
	if _, ok := highlightSAYTBoolPrefixR62Search(&esast.Query{MatchAll: map[string]any{}}, "title", []string{"hi"}, "<em>", "</em>", false, saytSC); ok {
		t.Fatal("expected false for non-bool_prefix query")
	}
	mbpEmpty := &esast.Query{MatchBoolPrefix: map[string]esast.PhraseEntry{"title": {Query: "   "}}}
	if frags, ok := highlightSAYTBoolPrefixR62Search(mbpEmpty, "title", []string{"hi"}, "<em>", "</em>", false, saytSC); !ok || len(frags) != 0 {
		t.Fatalf("expected empty frags ok=true for blank query, got %#v %v", frags, ok)
	}
	mbp := &esast.Query{MatchBoolPrefix: map[string]esast.PhraseEntry{"title": {Query: "quick brown f"}}}
	if frags, ok := highlightSAYTBoolPrefixR62Search(mbp, "title._2gram", []string{"hi", "other words"}, "<em>", "</em>", false, saytSC); !ok || len(frags) != 0 {
		t.Fatalf("expected no match frags, got %#v %v", frags, ok)
	}

	// hasJoiningQueryInSearchRequestR62Search(nil) & searchReqHasInnerHitsR62Search with KNN inner_hits
	if hasJoiningQueryInSearchRequestR62Search(nil) {
		t.Fatal("expected false for nil req")
	}
	if !searchReqHasInnerHitsR62Search(&esast.SearchRequest{KNN: []esast.KNNQuery{{Field: "vec", InnerHits: &esast.InnerHitsSpec{}}}}) {
		t.Fatal("expected true for KNN inner_hits")
	}

	// replaceAutoDateAggRowsAcrossIndicesR62Search
	baseRows := []AggRow{{AggName: "other", BucketKey: "k", DocCount: 1}}
	if got := replaceAutoDateAggRowsAcrossIndicesR62Search(baseRows, map[string]esast.AggSpec{}, nil, nil, saytSC); len(got) != 1 {
		t.Fatalf("expected unchanged rows, got %#v", got)
	}
	autoAggs := map[string]esast.AggSpec{
		"hist": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Buckets: 4}},
	}
	autoHits := []HitRow{
		{Index: "idx_a", ID: "1", Source: json.RawMessage(`{"ts":"2026-01-01T00:00:00Z"}`), Schema: saytSC},
		{Index: "idx_b", ID: "2", Source: json.RawMessage(`{"ts":"2026-01-02T00:00:00Z"}`)},
	}
	if got := replaceAutoDateAggRowsAcrossIndicesR62Search(baseRows, autoAggs, autoHits, map[string]*schema.IndexSchema{}, saytSC); len(got) == 0 {
		t.Fatal("expected auto date histogram rows")
	}

	// enrichSearchProfilePayloadWithReqR62Search edge branches
	dfsReq := r83tdReq(http.MethodPost, "/_search?search_type=dfs_query_then_fetch", "")
	if out := enrichSearchProfilePayloadWithReqR62Search(srv, dfsReq, nil, map[string]any{"shards": []map[string]any{}}, saytSC, &esast.SearchRequest{}, nil, 0, nil); out == nil {
		t.Fatal("expected non-nil profile payload")
	}
	prof := map[string]any{
		"shards": []map[string]any{
			{"index": "r83td_prof", "dfs": map[string]any{"rewrite_time": int64(1)}},
		},
	}
	outProf := enrichSearchProfilePayloadWithReqR62Search(srv, dfsReq, nil, prof, saytSC, &esast.SearchRequest{}, nil, 0, nil)
	if outProf == nil {
		t.Fatal("expected enriched profile payload")
	}

	// unwrapRRFRetrieverR62Search with Rule wrapper
	innerRRF := &esast.RRFRetrieverSpec{}
	if got := unwrapRRFRetrieverR62Search(&esast.RetrieverSpec{Rule: &esast.RuleRetrieverSpec{Retriever: &esast.RetrieverSpec{RRF: innerRRF}}}); got != innerRRF {
		t.Fatal("expected unwrapped RRF retriever")
	}
}

// ============================================================================
// 4. pkg/proxy/round57_esql_eql.go
// ============================================================================

func TestRound83TopupD_R57ESQLEQL(t *testing.T) {
	t.Parallel()

	// evalESQLFuncRound57: TO_UNSIGNED_LONG string <= MaxInt64, MV_SLICE clamp < 0, ISNULL, ISNOTNULL
	if got, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{" 42 "}); !ok || got != int64(42) {
		t.Fatalf("expected int64(42), got %#v %v", got, ok)
	}
	if got, ok := evalESQLFuncRound57("MV_SLICE", []any{[]any{"a", "b", "c"}, int64(-10), int64(1)}); !ok {
		t.Fatalf("expected MV_SLICE handled, got %#v", got)
	} else if s, okS := got.(string); !okS || s != "a" {
		t.Fatalf("expected \"a\" under exclusive end [0, 1), got %#v", got)
	}
	if got, ok := evalESQLFuncRound57("ISNULL", []any{"not-null"}); !ok || got != false {
		t.Fatalf("expected false for ISNULL('not-null'), got %#v %v", got, ok)
	}
	if got, ok := evalESQLFuncRound57("ISNOTNULL", []any{nil}); !ok || got != false {
		t.Fatalf("expected false for ISNOTNULL(nil), got %#v %v", got, ok)
	}
	if got, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"5 minutes", "2026-01-01T12:07:30Z"}); !ok || got == nil {
		t.Fatalf("expected DATE_TRUNC handled, got %#v %v", got, ok)
	}
	if got, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"bogus_unit", "2026-01-01T12:07:30Z"}); !ok || got != nil {
		t.Fatalf("expected nil for bogus DATE_TRUNC unit, got %#v %v", got, ok)
	}

	// parseESQLDateTime: float64 and whitespace string
	if _, ok := parseESQLDateTime(float64(1700000000000)); !ok {
		t.Fatal("expected valid float64 epoch millis")
	}
	if _, ok := parseESQLDateTime("   "); ok {
		t.Fatal("expected false for whitespace datetime")
	}

	// computeESQLMedianOrPercentile MAD with odd count (lo == hi)
	madRows := []map[string]any{{"x": float64(1)}, {"x": float64(2)}, {"x": float64(3)}}
	if got, typ, ok := computeESQLMedianOrPercentile("MEDIAN_ABSOLUTE_DEVIATION", "x", madRows); !ok || typ != "double" || got != float64(1) {
		t.Fatalf("expected MAD 1.0, got %#v %s %v", got, typ, ok)
	}

	// parseESQLStageTokens: trailing whitespace, escaped quote, unclosed quote
	toks, err := parseESQLStageTokens(`a "hi \"there\""   `)
	if err != nil || len(toks) != 2 {
		t.Fatalf("unexpected tokens: %#v err=%v", toks, err)
	}
	if _, err := parseESQLStageTokens(`a "unclosed`); err == nil {
		t.Fatal("expected unclosed quote error")
	}

	// executeESQLExtraStageWithBody: ENRICH with cached _docs, r == nil, IP field, multi-match docs (scalar + nil + unmapped)
	srv, _ := newTestServer()
	srv.mu.Lock()
	srv.enrichPolicies["r83td_en"] = map[string]any{
		"match": map[string]any{
			"indices":       []any{"r83td_en_src"},
			"match_field":   "key",
			"enrich_fields": []any{"val"},
		},
		"_docs": []any{
			map[string]any{"key": "k1", "val": "v1"},
			map[string]any{"key": "k2", "val": "v2"},
			map[string]any{"key": "k3"},
		},
	}
	srv.mu.Unlock()
	rows := []map[string]any{
		{"key": []any{"k1", "k3"}},
		{"key": "k3"},
		{"key": "k_miss"},
	}
	recEn := httptest.NewRecorder()
	outRows, _, _, handled, okEn := srv.executeESQLExtraStageWithBody(
		recEn, httptest.NewRequest(http.MethodPost, "/_query", nil), nil,
		`ENRICH r83td_en WITH out_val = val`,
		`ENRICH R83TD_EN WITH OUT_VAL = VAL`,
		rows, []string{"key"}, map[string]string{"key": "keyword"},
	)
	if !handled || !okEn || len(outRows) != 3 {
		t.Fatalf("expected ENRICH handled=true ok=true, got handled=%v ok=%v code=%d body=%s", handled, okEn, recEn.Code, recEn.Body.String())
	}

	// EQL lexer error branches: unclosed block comment, unbalanced ']', unbalanced ')'
	for _, q := range []string{`any where /* unclosed`, `any where a == 1]`, `any where a == 1)`} {
		if _, err := tokenizeEQL(q); err == nil {
			t.Fatalf("expected lex error for %q", q)
		}
	}

	// EQL parser: cur() past EOF, sample missing ']', by comma key list
	pEOF := &eqlParser{toks: nil, pos: 5}
	if pEOF.cur().kind != eqlTokEOF {
		t.Fatal("expected EOF token past end")
	}
	if _, err := r83tdParseEQL(`sample [any where a == 1`); err == nil {
		t.Fatal("expected error for missing ']' in sample stage")
	}
	if ast, err := r83tdParseEQL(`sequence by host, user [any where a == 1] [any where b == 2]`); err != nil || len(ast.byKeys) != 2 {
		t.Fatalf("expected 2 by keys, got err=%v ast=%#v", err, ast)
	}

	// translateEQLExprToESDSLWithExactR81 with literal on left side of comparison
	lhsLit := &eqlBinExpr{
		op:    "==",
		left:  &eqlLitExpr{val: "ok"},
		right: &eqlFieldExpr{name: "status"},
	}
	if dsl, ok, _ := translateEQLExprToESDSLWithExactR81(lhsLit, map[string]string{"status": "keyword"}, 0); !ok || dsl == nil {
		t.Fatalf("expected translated DSL for literal == field, got %#v ok=%v", dsl, ok)
	}
}

// ============================================================================
// 5. pkg/proxy/round63_wave3_polish.go
// ============================================================================

func TestRound83TopupD_R63Wave3Polish(t *testing.T) {
	t.Parallel()

	// Nil-receiver guards
	var nilSrv *Server
	nilSrv.cleanupWave3PolishStateR63()
	nilSrv.clearWave3PolishIndexStateR63("idx")
	if nilSrv.schemaNeedsWave3TokenEnrichmentR63("idx", &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"a": {ESType: "text"}}}) {
		t.Fatal("expected false on nil server for non-annotated field")
	}

	srv, _ := newTestServer()

	// recordDynamicallyInferredFieldsWave3R63: empty doc, invalid JSON, float64, unmatch, path_unmatch, non-map rule
	prev := &esast.MappingSpec{
		DynamicTemplates: []map[string]any{
			{"bad": "not-a-map"},
			{"u": map[string]any{"unmatch": "skip_*", "mapping": map[string]any{"type": "keyword"}}},
			{"pu": map[string]any{"path_unmatch": "meta.*", "mapping": map[string]any{"type": "keyword"}}},
		},
	}
	inf := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"skip_me": {Type: "text"},
			"keep_me": {Type: "text"},
			"score":   {Type: "float"},
			"meta":    {Properties: map[string]esast.FieldProperty{"x": {Type: "text"}}},
		},
	}
	srv.recordDynamicallyInferredFieldsWave3R63("r83td_w3", prev, inf, []json.RawMessage{
		json.RawMessage("   "),
		json.RawMessage("{bad"),
		json.RawMessage(`{"skip_me":"a","keep_me":"b","score":1.5,"meta":{"x":"y"}}`),
	})

	// isCustomOrPluginIndexAnalyzerWave3R63 case-insensitive match
	cfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{"MyCustomAn": {"tokenizer": "standard"}},
	}
	if !isCustomOrPluginIndexAnalyzerWave3R63("mycustoman", cfg) {
		t.Fatal("expected case-insensitive custom analyzer match")
	}

	// parseAnnotatedTextSegmentsWave3R63 empty && annotation + expandAnnotatedTextForIndexWave3R63 no leading space
	segs := parseAnnotatedTextSegmentsWave3R63("foo[bar](a&&b)")
	if len(segs) != 2 || len(segs[1].decodedAnns) != 2 {
		t.Fatalf("unexpected annotated segments: %#v", segs)
	}
	if got := expandAnnotatedTextForIndexWave3R63("foo[bar](baz)"); got != "foo baz bar" {
		t.Fatalf("unexpected expanded annotated text: %q", got)
	}

	// postProcessShreddedRowWave3R63: empty shredded & StoragePromotedArray text field with unknown analyzer
	if got := srv.postProcessShreddedRowWave3R63("r83td_w3", nil, nil, "", nil); len(got) != 0 {
		t.Fatalf("expected empty shredded passthrough, got %q", got)
	}
	arrSC := schema.CompileIndexSchema("db", "r83td_w3_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tags": {Type: "text", Analyzer: "polish"},
		},
	})
	arrSC.Fields["tags"] = schema.FieldBinding{
		ESFieldPath: "tags",
		ESType:      "text",
		Analyzer:    "no_such_analyzer_r83td",
		ColumnName:  "c_tags",
		Kind:        schema.StoragePromotedArray,
	}
	srv.mu.Lock()
	srv.indexCustomSettings["r83td_w3_arr"] = map[string]any{
		"index.analysis.analyzer.no_such_analyzer_r83td.type": "nonexistent_type_r83td",
	}
	srv.mu.Unlock()
	if got := srv.postProcessShreddedRowWave3R63("r83td_w3_arr", arrSC, []byte(`{"tags":["alpha","beta"]}`), "", []byte(`{"c_tags":["alpha","beta"]}`)); len(got) == 0 {
		t.Fatal("expected postProcessed row bytes")
	}

	// collectQueryHighlightTermsWave3R63(nil), Bool.Filter, stringifyHighlightScalarWave3R63 unmarshalable
	if terms := collectQueryHighlightTermsWave3R63(nil); len(terms) != 0 {
		t.Fatalf("expected nil terms, got %#v", terms)
	}
	qFilter := &esast.Query{
		Bool: &esast.BoolQuery{
			Filter: esast.QuerySlice{{Term: map[string]esast.TermEntry{"body": {Value: "fox"}}}},
		},
	}
	if terms := collectQueryHighlightTermsWave3R63(qFilter); len(terms) != 1 || terms[0] != "fox" {
		t.Fatalf("unexpected filter terms: %#v", terms)
	}
	if got := stringifyHighlightScalarWave3R63(make(chan int)); got != "" {
		t.Fatalf("expected empty string for unmarshalable scalar, got %q", got)
	}

	// buildAnnotatedHighlightSnippetsWave3R63: no query terms & punctuation-only plain text
	if got := buildAnnotatedHighlightSnippetsWave3R63([]string{"hello"}, &esast.Query{}, -1); got != nil {
		t.Fatalf("expected nil snippets without query terms, got %#v", got)
	}
	if got := buildAnnotatedHighlightSnippetsWave3R63([]string{"... [fox](e1) !"}, qFilter, -1); len(got) != 1 {
		t.Fatalf("expected 1 annotated snippet, got %#v", got)
	}

	// buildCustomNGramAnalyzerHighlightSnippetsWave3R63 edge branches
	if _, ok := srv.buildCustomNGramAnalyzerHighlightSnippetsWave3R63("r83td_w3_arr", arrSC, "tags", []string{"hi"}, qFilter, "<em>", "</em>", false); ok {
		t.Fatal("expected false when no custom ngram analyzer defs exist")
	}
	doJSON(t, srv, http.MethodPut, "/r83td_ng", `{
		"settings": {
			"analysis": {
				"tokenizer": {"ng_tok": {"type": "ngram", "min_gram": 2, "max_gram": 3}},
				"analyzer": {
					"plain_custom": {"tokenizer": "standard"},
					"ng_an": {"tokenizer": "ng_tok"}
				}
			}
		},
		"mappings": {"properties": {
			"plain": {"type": "text", "analyzer": "plain_custom"},
			"ng": {"type": "text", "analyzer": "ng_an"}
		}}
	}`)
	ngSC := srv.getOrCompileReadOnlySchema(context.Background(), "r83td_ng")
	if _, ok := srv.buildCustomNGramAnalyzerHighlightSnippetsWave3R63("r83td_ng", ngSC, "plain", []string{"hi"}, qFilter, "<em>", "</em>", false); ok {
		t.Fatal("expected false for non-ngram custom analyzer")
	}
	if frags, ok := srv.buildCustomNGramAnalyzerHighlightSnippetsWave3R63("r83td_ng", ngSC, "ng", []string{"hi"}, &esast.Query{}, "<em>", "</em>", false); !ok || len(frags) != 0 {
		t.Fatalf("expected ok=true empty frags for empty query, got %#v %v", frags, ok)
	}
	if frags, ok := srv.buildCustomNGramAnalyzerHighlightSnippetsWave3R63("r83td_ng", ngSC, "ng", []string{"zzzz"}, qFilter, "<em>", "</em>", false); !ok || len(frags) != 0 {
		t.Fatalf("expected ok=true empty frags for non-matching doc, got %#v %v", frags, ok)
	}

	// MatrixStats helpers: dropMatrixStatsSubtreeRowsR66, recomputeMultiIndexMatrixStatsRowsWave3R63, parseJavaFloatSuffixR66, validateMatrixStatsCrossIndexFieldsR66
	msSpec := esast.AggSpec{
		Aggs: map[string]esast.AggSpec{
			"nested_terms": {Terms: &esast.TermsAggSpec{Field: "k"}},
		},
	}
	inAggRows := []AggRow{{AggName: "top.nested_terms", DocCount: 1}}
	if got := dropMatrixStatsSubtreeRowsR66(inAggRows, "top", msSpec); len(got) != 1 {
		t.Fatalf("expected unchanged rows when no matrix_stats subtree, got %#v", got)
	}
	if got := recomputeMultiIndexMatrixStatsRowsWave3R63(srv, nil, nil, nil, nil, inAggRows); len(got) != 1 {
		t.Fatalf("expected unchanged rows for nil aggs, got %#v", got)
	}
	recomputed := recomputeMultiIndexMatrixStatsRowsWave3R63(
		srv,
		map[string]esast.AggSpec{"ms": {MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"x"}}}},
		[]HitRow{{Index: "missing", ID: "1", Source: nil}},
		map[string]*schema.IndexSchema{},
		arrSC,
		nil,
	)
	if len(recomputed) == 0 {
		t.Fatal("expected recomputed matrix stats rows")
	}
	if _, ok := parseJavaFloatSuffixR66("1_000.0"); ok {
		t.Fatal("expected underscore literal rejected")
	}
	if _, ok := parseJavaFloatSuffixR66("NaN"); ok {
		t.Fatal("expected NaN rejected")
	}
	if got := validateMatrixStatsCrossIndexFieldsR66(srv, []string{"a", "b"}, map[string]*schema.IndexSchema{"a": nil, "b": nil}, nil, map[string]esast.AggSpec{"ms": {MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"x"}}}}); got != "" {
		t.Fatalf("expected empty error for nil schemas, got %q", got)
	}

	// extractLuceneClausesForMatchedFieldsR66 backslash escape & buildUnifiedMatchedFieldsHighlightSnippetsR66 htmlEscape
	var clauses []hlMatchedClauseSpecR66
	extractLuceneClausesForMatchedFieldsR66(`title:"foo\"bar"`, true, map[string]bool{"title": true}, 0, "", "", &clauses)
	if len(clauses) != 1 {
		t.Fatalf("expected 1 clause, got %#v", clauses)
	}
	if frags, _ := srv.buildUnifiedMatchedFieldsHighlightSnippetsR66(
		"r83td_ng", ngSC, "plain", []string{"ng"},
		[]string{"<b>fox</b>"}, qFilter, false, "<em>", "</em>", true, 0, 1, 0, -1,
	); len(frags) == 0 {
		t.Fatal("expected unified matched_fields snippet")
	}
}

// ============================================================================
// 6. pkg/proxy/round59_transpiler_hooks.go
// ============================================================================

func TestRound83TopupD_R59TranspilerHooks(t *testing.T) {
	t.Parallel()

	// extractFirstConstantKeywordScalarAtPathRound59: slice with non-matching element & default type
	if _, ok, err := extractFirstConstantKeywordScalarAtPathRound59([]any{map[string]any{"other": "x"}, map[string]any{"k": "v"}}, []string{"k"}); err != nil || !ok {
		t.Fatalf("expected ok=true skipping non-matching elem, got ok=%v err=%v", ok, err)
	}
	if _, ok, err := extractFirstConstantKeywordScalarAtPathRound59(12345, []string{"k"}); err != nil || ok {
		t.Fatalf("expected ok=false for scalar root, got ok=%v err=%v", ok, err)
	}

	// setConstantKeywordValueInPropsRound59: empty, non-constant leaf, missing nested
	if setConstantKeywordValueInPropsRound59(nil, []string{"a"}, "v") {
		t.Fatal("expected false for nil props")
	}
	props := map[string]esast.FieldProperty{"a": {Type: "keyword"}}
	if setConstantKeywordValueInPropsRound59(props, []string{"a"}, "v") {
		t.Fatal("expected false for non-constant_keyword")
	}
	if setConstantKeywordValueInPropsRound59(props, []string{"a", "b"}, "v") {
		t.Fatal("expected false for missing nested property")
	}

	// adoptConstantKeywordValuesFromDocsRound59: blank doc & all-blank docs
	ckSC := schema.CompileIndexSchema("db", "r83td_ck", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"env": {Type: "constant_keyword"},
		},
	})
	if updated, err := adoptConstantKeywordValuesFromDocsRound59(ckSC, []json.RawMessage{json.RawMessage("  ")}); err != nil || updated {
		t.Fatalf("expected false,nil for blank docs, got %v %v", updated, err)
	}
	fb := ckSC.Fields["env"]
	fb.SourceJSONPath = nil
	ckSC.Fields["env"] = fb
	if updated, err := adoptConstantKeywordValuesFromDocsRound59(ckSC, []json.RawMessage{json.RawMessage(`{"env":"prod"}`)}); err != nil || !updated {
		t.Fatalf("expected true,nil adopting env, got %v %v", updated, err)
	}

	// Date histogram helpers: nil specs, invalid timezone, default units, interval <= 0
	if loc, _, _ := resolveDateHistogramLocRound59(nil); loc != time.UTC {
		t.Fatal("expected UTC for nil spec")
	}
	if loc, _, _ := resolveDateHistogramLocRound59(&esast.DateHistogramAggSpec{TimeZone: "Invalid/Zone"}); loc != time.UTC {
		t.Fatal("expected UTC for invalid timezone")
	}
	if got := floorDateHistogramBucketMillisRound59(12345, nil); got != 12345 {
		t.Fatalf("expected 12345, got %d", got)
	}
	if got := floorDateHistogramBucketMillisRound59(86400001, &esast.DateHistogramAggSpec{CalendarInterval: "bogus"}); got != 86400000 {
		t.Fatalf("expected default day floor, got %d", got)
	}
	if got := floorDateHistogramBucketMillisRound59(86400001, &esast.DateHistogramAggSpec{}); got != 86400000 {
		t.Fatalf("expected default 86400000 interval floor, got %d", got)
	}
	if got := stepDateHistogramBucketMillisRound59(1000, nil); got != 86401000 {
		t.Fatalf("expected +86400000, got %d", got)
	}
	if got := stepDateHistogramBucketMillisRound59(0, &esast.DateHistogramAggSpec{CalendarInterval: "bogus"}); got != 86400000 {
		t.Fatalf("expected default +24h step, got %d", got)
	}
	if got := stepDateHistogramBucketMillisRound59(0, &esast.DateHistogramAggSpec{}); got != 86400000 {
		t.Fatalf("expected default +86400000 step, got %d", got)
	}
	if _, ok := parseDateHistogramBoundMsRound59(nil, nil, time.Now().UTC(), false); ok {
		t.Fatal("expected false for nil bound")
	}
	if got := floorDateHistogramExtendedBoundMillisRound66(12345, nil); got != 12345 {
		t.Fatalf("expected 12345, got %d", got)
	}
	if got := formatDateHistogramKeyAsStringRound59(0, nil); got == "" {
		t.Fatal("expected formatted key for nil spec")
	}
	if got := mappingOrShredErrorTypeRound59(errors.New("generic failure")); got == "" {
		t.Fatal("expected non-empty error type")
	}

	// validateCustomSearchScoresOnRuntimeHitsWithServerR77: nil Source and Score == 0
	fsQ := &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{MatchAll: map[string]any{}},
			Functions: []esast.ScoreFunctionSpec{
				{Weight: func() *float64 { f := 2.0; return &f }()},
			},
		},
	}
	if err := validateCustomSearchScoresOnRuntimeHitsWithServerR77(nil, ckSC, fsQ, []HitRow{{ID: "1", Score: 0}}); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

// ============================================================================
// 7. pkg/proxy/search_highlight.go & pkg/proxy/round61_painless_proxy.go
// ============================================================================

func TestRound83TopupD_HighlightAndPainless(t *testing.T) {
	t.Parallel()

	// search_highlight.go
	var hlTerms []string
	fmQ := &esast.Query{
		FieldMaskingSpan: &esast.FieldMaskingSpanQuery{
			Field: "other",
			Query: &esast.Query{Term: map[string]esast.TermEntry{"body": {Value: "alpha"}}},
		},
	}
	collectTermsFromQueryForFields(fmQ, map[string]bool{"body": true}, &hlTerms)
	if len(hlTerms) != 1 || hlTerms[0] != "alpha" {
		t.Fatalf("unexpected field_masking_span terms: %#v", hlTerms)
	}

	collectTermsFromIntervalsRule(nil, &hlTerms)
	collectTermsFromIntervalsRule(&esast.IntervalsRule{Fuzzy: &esast.IntervalsFuzzy{Term: "beta"}}, &hlTerms)
	if len(hlTerms) != 2 || hlTerms[1] != "beta" {
		t.Fatalf("unexpected interval fuzzy terms: %#v", hlTerms)
	}

	var scoped []string
	extractLuceneScopedTermsForHighlight(`foo~bar "a\"b"   `, true, map[string]bool{"body": true}, &scoped)
	if len(scoped) == 0 {
		t.Fatal("expected scoped highlight terms")
	}

	re := regexp.MustCompile(`(?i)fox`)
	if got := buildHighlightedFieldSnippetsWithMaxOffset([]string{"the fox <tail>"}, re, "<em>", "</em>", false, 0, 0, 0, 8); len(got) != 1 || !strings.HasSuffix(got[0], "<tail>") {
		t.Fatalf("unexpected unescaped suffix snippet: %#v", got)
	}
	if got := buildHighlightedFieldSnippetsWithMaxOffset([]string{"abcdefghij fox <end>"}, re, "<em>", "</em>", false, 6, 1, 0, 14); len(got) != 1 {
		t.Fatalf("expected fragmented snippet with unanalyzed suffix, got %#v", got)
	}
	if got := buildHighlightedFieldSnippetsWithMaxOffset([]string{"", "no match here"}, re, "<em>", "</em>", true, 10, 1, 5, -1); len(got) != 1 || got[0] != "no ma" {
		t.Fatalf("expected noMatchSize fallback skipping empty, got %#v", got)
	}
	if _, ok := highlightWithCombinedRegexAndEncoder("abc", nil, "<em>", "</em>", true); ok {
		t.Fatal("expected false for nil regex")
	}
	if _, ok := highlightWithCombinedRegexAndEncoder("abc", re, "<em>", "</em>", true); ok {
		t.Fatal("expected false for non-matching regex")
	}

	// round61_painless_proxy.go
	cands := map[string]bool{"a": true, "b": true, "c": true}
	deps := ExtractRuntimeScriptFieldDepsRound61(`doc["a"].value + field("b").value + doc[" "].value`, cands)
	if len(deps) != 2 || deps[0] != "a" || deps[1] != "b" {
		t.Fatalf("unexpected runtime deps: %#v", deps)
	}

	if order, err := TopoSortRuntimeMappingsRound61(nil); err != nil || len(order) != 0 {
		t.Fatalf("expected nil,nil for empty runtime mappings, got %#v %v", order, err)
	}
	order, err := TopoSortRuntimeMappingsRound61(map[string]esast.FieldProperty{
		"a": {Type: "long", Script: &esast.ScriptSpec{Source: "emit(1);"}},
		"b": {Type: "long", Script: &esast.ScriptSpec{Source: "emit(doc['a'].value + 1);"}},
		"c": {Type: "long", Script: &esast.ScriptSpec{Source: "emit(doc['b'].value + 1);"}},
	})
	if err != nil || len(order) != 3 || order[0] != "a" || order[2] != "c" {
		t.Fatalf("unexpected topo order: %#v err=%v", order, err)
	}

	if got := findDeterministicRuntimeCycleRound61([]string{"a"}, map[string]int{"a": 0}, nil); len(got) != 1 || got[0] != "cycle" {
		t.Fatalf("unexpected empty cycle fallback: %#v", got)
	}
	if got := findDeterministicRuntimeCycleRound61([]string{"a"}, map[string]int{"a": 1}, map[string][]string{}); len(got) < 2 {
		t.Fatalf("unexpected dead-end cycle fallback: %#v", got)
	}
	if got := findDeterministicRuntimeCycleRound61([]string{"a", "b"}, map[string]int{"a": 1, "b": 0}, map[string][]string{"a": {"b"}}); len(got) < 2 {
		t.Fatalf("unexpected non-inDegree dep fallback: %#v", got)
	}

	if IsRuntimeFieldScriptContextRound61("score") {
		t.Fatal("expected false for score context")
	}
}

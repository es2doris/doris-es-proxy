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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound88_Conformance_ESQL_SQL_EQL_MemBackend_And_Retrievers(t *testing.T) {
	t.Parallel()

	// P0-1: SUBSTRING / LOCATE / MV_SLICE overflow & 3rd-arg NULL propagation.
	if got, ok := evalESQLFuncRound57("SUBSTRING", []any{"hello", int64(2), int64(math.MaxInt64)}); !ok || got != "ello" {
		t.Fatalf("P0-1 ES|QL SUBSTRING overflow: got %v (%v)", got, ok)
	}
	if got, ok := evalESQLFuncRound57("SUBSTRING", []any{"hello", int64(2), nil}); !ok || got != nil {
		t.Fatalf("P0-1 ES|QL SUBSTRING null len: got %v (%v)", got, ok)
	}
	if got, ok := evalESQLFuncRound57("LOCATE", []any{"hello", "l", nil}); !ok || got != nil {
		t.Fatalf("P0-1 ES|QL LOCATE null start: got %v (%v)", got, ok)
	}
	if got := evalSQLScalarFunc("SUBSTRING", []any{"hello", int64(-2)}); got != "lo" {
		t.Fatalf("P0-1 SQL SUBSTRING negative start: got %v, want lo", got)
	}
	if got := evalSQLScalarFunc("SUBSTRING", []any{"hello", int64(2), int64(math.MaxInt64)}); got != "ello" {
		t.Fatalf("P0-1 SQL SUBSTRING overflow: got %v, want ello", got)
	}
	if got := evalSQLScalarFunc("SUBSTRING", []any{"hello", int64(2), nil}); got != nil {
		t.Fatalf("P0-1 SQL SUBSTRING null len: got %v, want nil", got)
	}

	// P0-3: Variadic CIDR_MATCH & exclusive-end MV_SLICE.
	if got, ok := evalESQLFuncRound57("CIDR_MATCH", []any{"192.168.1.5", "10.0.0.0/8", "192.168.0.0/16"}); !ok || got != true {
		t.Fatalf("P0-3 variadic CIDR_MATCH: got %v (%v)", got, ok)
	}
	if got, ok := evalESQLFuncRound57("CIDR_MATCH", []any{"192.168.1.5", nil, "192.168.0.0/16"}); !ok || got != true {
		t.Fatalf("P0-3 variadic CIDR_MATCH with nil arg1: got %v (%v)", got, ok)
	}
	if got, ok := evalESQLFuncRound57("MV_SLICE", []any{[]any{"a", "b", "c", "d"}, int64(1), int64(3)}); !ok {
		t.Fatalf("P0-3 MV_SLICE not handled")
	} else if arr, okA := got.([]any); !okA || len(arr) != 2 || arr[0] != "b" || arr[1] != "c" {
		t.Fatalf("P0-3 MV_SLICE exclusive end: got %#v, want [b c]", got)
	}
	if got, ok := evalESQLFuncRound57("MV_SLICE", []any{[]any{"a", "b"}, int64(1), nil}); !ok || got != nil {
		t.Fatalf("P0-3 MV_SLICE null end: got %v (%v)", got, ok)
	}

	// P1-1: EQL wildcard keeps % and _ literal.
	if matchEQLWildcard("svcXhost.exe", "svc_host.exe", true) {
		t.Fatalf("P1-1 EQL wildcard must treat _ as literal")
	}
	if !matchEQLWildcard("svc_host.exe", "svc_host.exe", true) {
		t.Fatalf("P1-1 EQL wildcard should match literal _")
	}
	if matchEQLWildcard("100abc", "100%", false) {
		t.Fatalf("P1-1 EQL wildcard must treat %% as literal")
	}
	if got := convertEQLWildcardToLuceneR88("svc_host_%*.exe"); got != "svc_host_%*.exe" {
		t.Fatalf("P1-1 convertEQLWildcardToLuceneR88 got %q", got)
	}

	// P1-2: exact int64 BUCKET & uint64 json.Number comparison.
	if got, ok := evalBucketOrHistogramR74([]any{int64(9007199254740995), int64(2)}); !ok || got != int64(9007199254740994) {
		t.Fatalf("P1-2 BUCKET int64 precision: got %T(%v), want int64(9007199254740994)", got, got)
	}
	if cmp := compareESQLValues(json.Number("18446744073709551615"), json.Number("18446744073709551614")); cmp <= 0 {
		t.Fatalf("P1-2 compareESQLValues uint64 json.Number got %d, want >0", cmp)
	}

	// P1-4: MemoryBackend % unary minus & escaped backslash pairs.
	if parts := splitTopLevelBinaryMath("10 % -3", '-'); len(parts) != 0 {
		t.Fatalf("P1-4 splitTopLevelBinaryMath must not split unary minus after %%: %#v", parts)
	}
	if ops, parts, ok := splitTopLevelMulDivModR86(`CASE WHEN x = 'a\\' THEN 2 ELSE 3 END * 4`); !ok || len(parts) != 2 || len(ops) != 1 || ops[0] != '*' {
		t.Fatalf("P1-4 splitTopLevelMulDivModR86 escaped backslash: parts=%#v ops=%#v ok=%v", parts, ops, ok)
	}

	// P2-2: OpenSearch PPL HEAD <n> FROM <offset> (executed in-pipeline via LIMIT n OFFSET off in Round 89).
	esql, off, err := translateOpenSearchPPLToESQLWithOffsetR88("source=logs | head 5 from 2")
	if err != nil || off != 0 || !strings.Contains(esql, "LIMIT 5 OFFSET 2") {
		t.Fatalf("P2-2 PPL HEAD FROM: esql=%q off=%d err=%v", esql, off, err)
	}

	// P0-2: ES|QL multivalue != parity end-to-end.
	srv := NewServer("es_r88_conf", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	_, _ = r88SecReq(t, h, http.MethodPut, "/mv-idx", `{"mappings":{"properties":{"tags":{"type":"keyword"}}}}`, "", "")
	_, _ = r88SecReq(t, h, http.MethodPost, "/mv-idx/_doc/1?refresh=true", `{"tags":["a","b"]}`, "", "")
	_, _ = r88SecReq(t, h, http.MethodPost, "/mv-idx/_doc/2?refresh=true", `{"tags":["a"]}`, "", "")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/_query", strings.NewReader(`{"query":"FROM mv-idx | WHERE tags != \"a\""}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("P0-2 ES|QL query failed: %d %s", rec.Code, rec.Body.String())
	}
	var qRes map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &qRes)
	if vals, _ := qRes["values"].([]any); len(vals) != 1 {
		t.Fatalf("P0-2 expected 1 row matching multivalue tags != 'a', got %d: %s", len(vals), rec.Body.String())
	}

	// P1-3: linear retriever rejects negative weight & invalid normalizer with 400.
	cNeg, bNeg := r88SecReq(t, h, http.MethodPost, "/mv-idx/_search",
		`{"retriever":{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"weight":-1}]}}}`, "", "")
	if cNeg != http.StatusBadRequest {
		t.Fatalf("P1-3 expected 400 for negative linear weight, got %d: %s", cNeg, bNeg)
	}
	cNorm, bNorm := r88SecReq(t, h, http.MethodPost, "/mv-idx/_search",
		`{"retriever":{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"normalizer":"bogus"}]}}}`, "", "")
	if cNorm != http.StatusBadRequest {
		t.Fatalf("P1-3 expected 400 for invalid linear normalizer, got %d: %s", cNorm, bNorm)
	}
}

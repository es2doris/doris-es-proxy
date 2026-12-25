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
	"compress/flate"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
	"github.com/klauspost/compress/zstd"
)

type r80TopF2MockBackend struct {
	*MemoryBackend
	getDocErr     error
	getDocsErr    error
	queryHitsErr  error
	streamLoadErr error
	execDDLErr    error
}

func (m *r80TopF2MockBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if m.getDocErr != nil {
		return nil, false, m.getDocErr
	}
	return m.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (m *r80TopF2MockBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if m.getDocsErr != nil {
		return nil, m.getDocsErr
	}
	return m.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func (m *r80TopF2MockBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	if m.queryHitsErr != nil {
		return nil, m.queryHitsErr
	}
	return m.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (m *r80TopF2MockBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, twoPhase bool) error {
	if m.streamLoadErr != nil {
		return m.streamLoadErr
	}
	return m.MemoryBackend.StreamLoad(ctx, table, ndjson, twoPhase)
}

func (m *r80TopF2MockBackend) ExecDDL(ctx context.Context, ddl string) error {
	if m.execDDLErr != nil {
		return m.execDDLErr
	}
	return m.MemoryBackend.ExecDDL(ctx, ddl)
}

func r80TopF2Req(t *testing.T, h http.Handler, method, path, body string, ctxP *securityPrincipalR67, hdrs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if ctxP != nil {
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, ctxP))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func r80TopF2ReqBytes(t *testing.T, h http.Handler, method, path string, body []byte, hdrs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRound80TopF2_BulkBranches(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	mock := &r80TopF2MockBackend{MemoryBackend: mb}
	s := NewServer("es_r80_f2_bulk", mock, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Standard, closed, write-blocked, multi-target alias, data stream, and TSDB indices.
	for _, spec := range []struct {
		path string
		body string
	}{
		{"/f2b_std", `{"mappings":{"properties":{"k":{"type":"keyword"},"tenant":{"type":"keyword"}}}}`},
		{"/f2b_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`},
		{"/f2b_ro", `{"settings":{"index.blocks.write":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`},
		{"/f2b_m1", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`},
		{"/f2b_m2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`},
		{"/f2b_ts", `{"settings":{"index":{"mode":"time_series","routing_path":["dim"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`},
	} {
		if rec := r80TopF2Req(t, h, http.MethodPut, spec.path, spec.body, nil, nil); rec.Code != 200 {
			t.Fatalf("PUT %s: %d %s", spec.path, rec.Code, rec.Body.String())
		}
	}
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2b_closed/_close", "", nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"f2b_m1","alias":"f2b_multi"}},{"add":{"index":"f2b_m2","alias":"f2b_multi"}}]}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_index_template/f2b_ds_tpl", `{"index_patterns":["f2b_ds_*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_data_stream/f2b_ds_1", "", nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_ingest/pipeline/f2b_fail_pipe", `{"processors":[{"fail":{"message":"f2b_pipe_boom"}}]}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2b_std/_doc/d_t2?refresh=true", `{"k":"v","tenant":"t2"}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2b_ts/_doc?refresh=true", `{"@timestamp":"2026-06-01T00:00:00Z","dim":"d1","val":10}`, nil, nil)

	// RBAC with DLS on f2b_std (tenant=t1) + write deny on f2b_m1.
	s.mu.Lock()
	s.securityRoles["f2b_dls_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"f2b_std"},
				"privileges": []any{"read", "write", "index", "create", "create_doc"},
				"query":      map[string]any{"term": map[string]any{"tenant": "t1"}},
			},
			map[string]any{
				"names":      []any{"f2b_closed", "f2b_ro", "f2b_ds_1", "f2b_ts"},
				"privileges": []any{"read", "write", "index", "create", "delete"},
			},
		},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	dlsP := &securityPrincipalR67{username: "f2b_u", roles: []string{"f2b_dls_role"}}

	// 1. Bulk hitting: closed index, write-blocked, RBAC forbidden (f2b_m1), pipeline error,
	// multi-target alias writeErr + parseErr, data stream explicit index error, TSDB delete validation error,
	// TSDB schema error, DLS existing-doc reject (d_t2) and DLS new-doc reject (d_t3).
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"f2b_closed","_id":"c1"}}`, `{"k":"a"}`,
		`{"index":{"_index":"f2b_ro","_id":"r1"}}`, `{"k":"a"}`,
		`{"index":{"_index":"f2b_m1","_id":"rb1"}}`, `{"k":"a"}`,
		`{"index":{"_index":"f2b_std","_id":"p1","pipeline":"f2b_fail_pipe"}}`, `{"k":"a","tenant":"t1"}`,
		`{"index":{"_index":"f2b_multi","_id":"m1"}}`, `{"k":"a"}`,
		`{"index":{"_index":"f2b_multi","_id":"m2"}}`, `{bad_json`,
		`{"index":{"_index":"f2b_ds_1","_id":"ds_explicit"}}`, `{"@timestamp":"2026-06-01T00:00:00Z"}`,
		`{"delete":{"_index":"f2b_ts","_id":"bad_ts_id"}}`,
		`{"create":{"_index":"f2b_ts"}}`, `{"@timestamp":"not-a-date","dim":"d1","val":1}`,
		`{"create":{"_index":"f2b_ts"}}`, `{"@timestamp":"2026-06-01T00:00:00Z","dim":"d1","val":10}`,
		`{"index":{"_index":"f2b_std","_id":"d_t2"}}`, `{"k":"x","tenant":"t1"}`,
		`{"index":{"_index":"f2b_std","_id":"d_t3"}}`, `{"k":"x","tenant":"t2"}`,
	}, "\n") + "\n"
	rec := r80TopF2Req(t, h, http.MethodPost, "/_bulk", bulkBody, dlsP, nil)
	if rec.Code != 200 {
		t.Fatalf("bulk mixed branches status=%d body=%s", rec.Code, rec.Body.String())
	}
	bodyStr := rec.Body.String()
	for _, wantSub := range []string{"index_closed_exception", "cluster_block_exception", "f2b_pipe_boom", "only write ops with an op_type of create are allowed in data streams", "security_exception"} {
		if !strings.Contains(bodyStr, wantSub) {
			t.Fatalf("expected %q in bulk response: %s", wantSub, bodyStr)
		}
	}

	// 2. Bulk TSDB doc existing fetch via GetDocsByIDs + batch schema evolution with ES7 legacy docType fallback.
	s7 := NewServer("es_r80_f2_bulk7", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
	t.Cleanup(func() { _ = s7.Close(context.Background()) })
	h7 := s7.Handler()
	_ = r80TopF2Req(t, h7, http.MethodPut, "/f2b7_ts", `{"settings":{"index":{"mode":"time_series","routing_path":["dim"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h7, http.MethodPost, "/f2b7_ts/_doc?refresh=true", `{"@timestamp":"2026-06-01T00:00:00Z","dim":"d1","val":1}`, nil, nil)
	bulk7 := strings.Join([]string{
		`{"create":{"_index":"f2b7_ts","_type":"_doc"}}`, `{"@timestamp":"2026-06-01T00:00:00Z","dim":"d1","val":2}`,
		`{"create":{"_index":"f2b7_ts","_type":"_doc"}}`, `{"@timestamp":"2026-06-02T00:00:00Z","dim":"d2","val":3}`,
	}, "\n") + "\n"
	if rec7 := r80TopF2Req(t, h7, http.MethodPost, "/_bulk?refresh=true", bulk7, nil, nil); rec7.Code != 200 {
		t.Fatalf("bulk7 TSDB failed: %d %s", rec7.Code, rec7.Body.String())
	}

	// 3. GetDocsByIDs backend error propagation in bulk prefetch.
	mock.getDocsErr = errors.New("forced bulk prefetch error")
	errBulk := "{\"update\":{\"_index\":\"f2b_std\",\"_id\":\"d_t2\"}}\n{\"doc\":{\"k\":\"y\"}}\n"
	if recErr := r80TopF2Req(t, h, http.MethodPost, "/_bulk", errBulk, nil, nil); recErr.Code != 200 || !strings.Contains(recErr.Body.String(), "forced bulk prefetch error") {
		t.Fatalf("expected bulk prefetch error item: %d %s", recErr.Code, recErr.Body.String())
	}
	mock.getDocsErr = nil
}

func TestRound80TopF2_UpdateDeleteByQueryAndPutUpdateDoc(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	mock := &r80TopF2MockBackend{MemoryBackend: mb}
	s := NewServer("es_r80_f2_ubq", mock, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	_ = r80TopF2Req(t, h, http.MethodPut, "/f2u_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"tenant":{"type":"keyword"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2u_dst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"tenant":{"type":"keyword"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2u_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2u_closed/_close", "", nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"f2u_idx","alias":"f2u_al","filter":{"term":{"tenant":"t1"}}}}]}`, nil, nil)

	_ = r80TopF2Req(t, h, http.MethodPut, "/f2u_idx/_doc/1?refresh=true", `{"k":"a","n":1,"tenant":"t1"}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2u_idx/_doc/2?refresh=true", `{"k":"b","n":2,"tenant":"t1"}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2u_idx/_doc/3?refresh=true", `{}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2u_idx/_doc/other_part?refresh=true", `{"k":"c","n":3,"tenant":"t2"}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2u_dst/_doc/dst_t2?refresh=true", `{"k":"z","n":9,"tenant":"t2"}`, nil, nil)

	_ = r80TopF2Req(t, h, http.MethodPut, "/_ingest/pipeline/f2u_fail", `{"processors":[{"fail":{"message":"ubq_pipe_err"}}]}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_ingest/pipeline/f2u_reroute_bad", `{"processors":[{"set":{"field":"_index","value":"f2u_m1,f2u_m2"}}]}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_ingest/pipeline/f2u_reroute_dst", `{"processors":[{"set":{"field":"_index","value":"f2u_dst"}},{"set":{"field":"_id","value":"moved_1"}}]}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_ingest/pipeline/f2u_drop", `{"processors":[{"drop":{}}]}`, nil, nil)

	// UBQ & DBQ validation error paths
	for _, tc := range []struct {
		p    string
		b    string
		want int
	}{
		{"/f2u_idx/_update_by_query", `{bad`, 400},
		{"/f2u_idx/_update_by_query", `{"slice":{"id":5,"max":2}}`, 400},
		{"/f2u_idx/_update_by_query?conflicts=bogus", `{}`, 400},
		{"/f2u_closed/_update_by_query", `{}`, 400},
		{"/f2u_idx/_update_by_query?slices=3&max_docs=2", `{}`, 400},
		{"/f2u_idx/_delete_by_query", `{bad`, 400},
		{"/f2u_idx/_delete_by_query", `{"slice":{"id":5,"max":2}}`, 400},
		{"/f2u_idx/_delete_by_query?conflicts=bogus", `{}`, 400},
		{"/f2u_closed/_delete_by_query", `{}`, 400},
		{"/f2u_idx/_delete_by_query?slices=3&max_docs=2", `{}`, 400},
	} {
		if rec := r80TopF2Req(t, h, http.MethodPost, tc.p, tc.b, nil, nil); rec.Code != tc.want {
			t.Fatalf("POST %s: got %d want %d (%s)", tc.p, rec.Code, tc.want, rec.Body.String())
		}
	}

	// UBQ with runtime script filter mismatch + empty doc {}, slices=2, scroll_size=1, max_docs=1
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?slices=2&scroll_size=1&max_docs=2&refresh=true",
		`{"query":{"script":{"script":{"source":"doc.containsKey('n') && doc['n'].value == 1"}}},"script":{"source":"ctx._source.n = 11"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("UBQ runtime script filter: %d %s", rec.Code, rec.Body.String())
	}

	// UBQ ctx.op = 'create' (disallowed 400) & 'noop'
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?conflicts=abort",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx.op = 'create'"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("UBQ create op disallowed: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?conflicts=proceed",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx.op = 'noop'"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("UBQ noop proceed: got %d %s", rec.Code, rec.Body.String())
	}

	// UBQ ctx._index changed in script to invalid target & valid target, plus pipeline error, reroute, and drop
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._index = 'bad,multi,idx'"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("UBQ ctx._index invalid: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?pipeline=f2u_fail",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._source.n = 12"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("UBQ pipeline fail: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?pipeline=f2u_reroute_bad",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._source.n = 13"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("UBQ pipeline reroute bad: got %d %s", rec.Code, rec.Body.String())
	}
	// UBQ alias filter mismatch on update (conflicts=proceed & abort)
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_al/_update_by_query?conflicts=abort",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._source.tenant = 't2'"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("UBQ alias filter abort: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_al/_update_by_query?conflicts=proceed",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._source.tenant = 't2'"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("UBQ alias filter proceed: got %d %s", rec.Code, rec.Body.String())
	}

	// UBQ pipeline reroute to forbidden destination
	s.mu.Lock()
	s.securityRoles["f2u_only_src"] = map[string]any{
		"indices": []any{map[string]any{
			"names":      []any{"f2u_idx"},
			"privileges": []any{"read", "write", "index"},
		}},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	onlySrcP := &securityPrincipalR67{username: "f2u_u", roles: []string{"f2u_only_src"}}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?pipeline=f2u_reroute_dst",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._source.n = 14"}}`, onlySrcP, nil); rec.Code != 403 {
		t.Fatalf("UBQ pipeline reroute 403: got %d %s", rec.Code, rec.Body.String())
	}

	// UBQ pipeline reroute moving doc ID + deleting old doc, then UBQ ctx._op = 'delete', and drop
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?pipeline=f2u_reroute_dst&refresh=true",
		`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._source.n = 15"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("UBQ pipeline reroute success: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?pipeline=f2u_drop",
		`{"query":{"term":{"k":"b"}},"script":{"source":"ctx._source.n = 16"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("UBQ pipeline drop: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query?refresh=true",
		`{"query":{"term":{"k":"b"}},"script":{"source":"ctx.op = 'delete'"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("UBQ ctx.op=delete: got %d %s", rec.Code, rec.Body.String())
	}

	// DBQ with runtime script filter mismatch & slice
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_delete_by_query?scroll_size=1&refresh=true",
		`{"slice":{"id":0,"max":2,"field":"k"},"query":{"script":{"script":{"source":"doc.containsKey('k') && doc['k'].value == 'no_match'"}}}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("DBQ runtime script no match: got %d %s", rec.Code, rec.Body.String())
	}

	// handlePutDoc & handleUpdateDoc error/DLS/pipeline/delete branches
	if rec := r80TopF2Req(t, h, http.MethodPut, "/f2u_idx/_doc/ext_del?version=5&version_type=external&refresh=true", `{"k":"e","tenant":"t1"}`, nil, nil); rec.Code != 201 {
		t.Fatalf("PUT external doc: %d %s", rec.Code, rec.Body.String())
	}
	_ = r80TopF2Req(t, h, http.MethodDelete, "/f2u_idx/_doc/ext_del?version=6&version_type=external&refresh=true", "", nil, nil)
	if rec := r80TopF2Req(t, h, http.MethodPut, "/f2u_idx/_doc/ext_del?version=7&version_type=external&refresh=true", `{"k":"e2","tenant":"t1"}`, nil, nil); rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("PUT after external tombstone: %d %s", rec.Code, rec.Body.String())
	}

	// handleUpdateDoc: ctx.op=delete on missing upsert -> noop, ctx.op=create on existing -> 409/400, pipeline drop, pipeline fail, pipeline reroute forbidden, ctx.op=delete on existing
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update/missing_del", `{"scripted_upsert":true,"script":{"source":"ctx.op = 'delete'"},"upsert":{"k":"u"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("POST _update missing_del: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update/ext_del", `{"script":{"source":"ctx.op = 'create'"}}`, nil, nil); rec.Code != 409 && rec.Code != 400 {
		t.Fatalf("POST _update existing create conflict: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update/ext_del?pipeline=f2u_drop", `{"doc":{"k":"e3"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("POST _update pipeline drop: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update/ext_del?pipeline=f2u_fail", `{"doc":{"k":"e3"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("POST _update pipeline fail: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update/ext_del?pipeline=f2u_reroute_dst", `{"doc":{"k":"e3"}}`, onlySrcP, nil); rec.Code != 403 {
		t.Fatalf("POST _update pipeline reroute 403: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update/ext_del?refresh=true", `{"script":{"source":"ctx.op = 'delete'"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("POST _update ctx.op=delete: %d %s", rec.Code, rec.Body.String())
	}

	// Mock backend error branches in GetDocByID / QueryHits
	mock.getDocErr = errors.New("forced getdoc error")
	if rec := r80TopF2Req(t, h, http.MethodPut, "/f2u_idx/_doc/err1", `{"k":"x"}`, nil, nil); rec.Code != 500 {
		t.Fatalf("PUT doc GetDocByID error: %d %s", rec.Code, rec.Body.String())
	}
	mock.getDocErr = nil
	mock.queryHitsErr = errors.New("forced queryhits error")
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_update_by_query", `{}`, nil, nil); rec.Code != 500 {
		t.Fatalf("UBQ QueryHits error: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2u_idx/_delete_by_query", `{"query":{"match_all":{}}}`, nil, nil); rec.Code != 500 {
		t.Fatalf("DBQ QueryHits error: %d %s", rec.Code, rec.Body.String())
	}
	mock.queryHitsErr = nil
}

func TestRound80TopF2_ReindexBranches(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	mock := &r80TopF2MockBackend{MemoryBackend: mb}
	s := NewServer("es_r80_f2_reidx", mock, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	_ = r80TopF2Req(t, h, http.MethodPut, "/f2r_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2r_ro_src", `{"settings":{"index.blocks.read":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2r_dst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_index_template/f2r_ds_tpl", `{"index_patterns":["f2r_ds_*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_data_stream/f2r_ds_1", "", nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2r_src/_doc/1?routing=r1&refresh=true", `{"k":"a","n":10}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2r_src/_doc/2?routing=r2&refresh=true", `{}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2r_src/_doc/3?routing=r1&refresh=true", `{"k":"c","n":30}`, nil, nil)

	// Reindex validation error branches (conflicts, op_type, version_type, routing, missing source/dest, read-blocked, max_docs<slices, DS without create)
	for _, tc := range []struct {
		p    string
		b    string
		want int
	}{
		{"/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_dst"},"conflicts":"bad"}`, 400},
		{"/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_dst","op_type":"update"}}`, 400},
		{"/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_dst","version_type":"bogus"}}`, 400},
		{"/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_dst","routing":"invalid_mode"}}`, 400},
		{"/_reindex", `{"source":{"index":""},"dest":{"index":"f2r_dst"}}`, 400},
		{"/_reindex", `{"source":{"index":"f2r_ro_src"},"dest":{"index":"f2r_dst"}}`, 403},
		{"/_reindex?slices=3&max_docs=2", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_dst"}}`, 400},
		{"/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_ds_1"}}`, 400},
		{"/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_ds_new"}}`, 400},
	} {
		if rec := r80TopF2Req(t, h, http.MethodPost, tc.p, tc.b, nil, nil); rec.Code != tc.want {
			t.Fatalf("POST %s (%s): got %d want %d (%s)", tc.p, tc.b, rec.Code, tc.want, rec.Body.String())
		}
	}

	// RBAC denied on dest index (both existing and non-existing)
	s.mu.Lock()
	s.securityRoles["f2r_src_only"] = map[string]any{
		"indices": []any{map[string]any{
			"names":      []any{"f2r_src"},
			"privileges": []any{"read"},
		}},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	srcOnlyP := &securityPrincipalR67{username: "f2r_u", roles: []string{"f2r_src_only"}}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_dst"}}`, srcOnlyP, nil); rec.Code != 403 {
		t.Fatalf("reindex existing dest 403: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_brand_new"}}`, srcOnlyP, nil); rec.Code != 403 {
		t.Fatalf("reindex new dest 403: got %d %s", rec.Code, rec.Body.String())
	}

	// Reindex with array source.index, array source.routing, global sort + runtime script_score (no inner query) + filter mismatch + unrefreshed skip + multi-batch pagination
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2r_src/_doc/unref_new", `{"k":"u","n":50}`, nil, nil)
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_reindex?refresh=true", `{
		"size": 1,
		"source": {
			"index": ["f2r_src"],
			"routing": ["r1", "r2"],
			"sort": [{"n": "desc"}],
			"query": {
				"script_score": {
					"query":  {"match_all": {}},
					"script": {"source": "doc.containsKey('n') ? doc['n'].value : 0.0"}
				}
			}
		},
		"dest": {"index": "f2r_dst", "routing": "=fixed_r"}
	}`, nil, nil); rec.Code != 200 {
		t.Fatalf("reindex global sort + script_score: %d %s", rec.Code, rec.Body.String())
	}

	// Reindex with non-sorted search_after pagination across 2 batches
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_reindex?refresh=true", `{
		"max_docs": 2,
		"source": {"index": "f2r_src", "size": 1},
		"dest": {"index": "f2r_dst2", "routing": "discard"}
	}`, nil, nil); rec.Code != 200 {
		t.Fatalf("reindex search_after pagination: %d %s", rec.Code, rec.Body.String())
	}

	// action.auto_create_index = false blocking new dest
	_ = r80TopF2Req(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"false"}}`, nil, nil)
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"f2r_src"},"dest":{"index":"f2r_blocked_auto"}}`, nil, nil); rec.Code != 404 && rec.Code != 400 {
		t.Fatalf("reindex auto_create_index blocked: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound80TopF2_FieldCapsMappingScrollAndTemplates(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_f2_fc", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetTargetESVersion("8.15.5")
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Create index with alias, composite runtime field, nested root, disabled keyword companion, search_as_you_type, and dynamic docs
	if rec := r80TopF2Req(t, h, http.MethodPut, "/f2_fc_idx", `{
		"mappings": {
			"runtime": {
				"comp_rt": {
					"type": "composite",
					"fields": {
						"sub_kw":    {"type": "keyword"},
						"sub_other": {"type": "keyword"}
					},
					"script": {"source": "emit('sub_kw', 'v');"}
				}
			},
			"properties": {
				"msg": {"type": "text", "fields": {"keyword": {"type": "keyword", "enabled": false}}},
				"msg_alias": {"type": "alias", "path": "msg"},
				"sayt": {"type": "search_as_you_type"},
				"items": {"type": "nested", "properties": {"name": {"type": "keyword"}}}
			}
		}
	}`, nil, nil); rec.Code != 200 {
		t.Fatalf("PUT f2_fc_idx: %d %s", rec.Code, rec.Body.String())
	}
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2_fc_idx/_doc/1?refresh=true", `{"msg":"hello","sayt":"abc","items":[{"name":"n1"}],"dyn_s":"textval","dyn_f":1.5,"dyn_i":42,"dyn_b":true}`, nil, nil)

	// Index a doc directly into a backing index name without s.indices entry to hit !ok branch in handleFieldCapsRound61
	_ = r80TopF2Req(t, h, http.MethodPut, "/_index_template/f2_fc_ds_tpl", `{"index_patterns":["f2_fc_ds_*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_data_stream/f2_fc_ds_1", "", nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2_fc_ds_1/_doc?refresh=true", `{"@timestamp":"2026-06-01T00:00:00Z","ds_str":"s","ds_num":2.5,"ds_int":7,"ds_bool":false}`, nil, nil)

	// Simulate unmapped backing index by temporarily hiding it from s.indices during _field_caps call
	dsBacking := ".ds-f2_fc_ds_1-000001"
	s.mu.Lock()
	savedIdx := s.indices[dsBacking]
	delete(s.indices, dsBacking)
	s.mu.Unlock()
	if rec := r80TopF2Req(t, h, http.MethodGet, "/f2_fc_ds_1/_field_caps?fields=*&include_empty_fields=false", "", nil, nil); rec.Code != 200 {
		t.Fatalf("field_caps unmapped backing index: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	s.indices[dsBacking] = savedIdx
	s.mu.Unlock()

	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2_fc_idx/_field_caps?include_empty_fields=false", `{
		"fields": ["*"],
		"runtime_mappings": {
			"items.rt_sub": {"type": "keyword", "script": {"source": "emit('x');"}}
		}
	}`, nil, nil); rec.Code != 200 {
		t.Fatalf("field_caps f2_fc_idx: %d %s", rec.Code, rec.Body.String())
	}

	// TSDB PUT /_mapping validation errors (round61_server_crud_indices.go:2130-2156)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2_ts_map", `{
		"settings":{"index":{"mode":"time_series","routing_path":["dim"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`, nil, nil)
	for _, mBody := range []string{
		`{"runtime":{"dim":{"type":"keyword","script":{"source":"emit('x');"}}}}`,
		`{"runtime":{"val":{"type":"long","script":{"source":"emit(1);"}}}}`,
		`{"properties":{"bad_alias":{"type":"alias","path":"missing_target"}}}`,
		`{"_source":{"enabled":false}}`,
	} {
		if rec := r80TopF2Req(t, h, http.MethodPut, "/f2_ts_map/_mapping", mBody, nil, nil); rec.Code != 400 {
			t.Fatalf("PUT _mapping %s: got %d want 400 (%s)", mBody, rec.Code, rec.Body.String())
		}
	}

	// HEAD /missing_*?expand_wildcards=closed&allow_no_indices=false -> 404 (L2643-2649)
	if rec := r80TopF2Req(t, h, http.MethodHead, "/f2_no_match_*?expand_wildcards=closed&allow_no_indices=false", "", nil, nil); rec.Code != 404 {
		t.Fatalf("HEAD missing wildcard: got %d want 404", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodGet, "/f2_no_match_*?expand_wildcards=closed&allow_no_indices=false", "", nil, nil); rec.Code != 404 {
		t.Fatalf("GET missing wildcard: got %d want 404", rec.Code)
	}

	// Alias errors: missing target 404 on PUT/DELETE, and alias name matching data stream (L3025-3069)
	if rec := r80TopF2Req(t, h, http.MethodPut, "/f2_missing_idx/_alias/f2_a1", `{}`, nil, nil); rec.Code != 404 {
		t.Fatalf("PUT missing _alias: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodDelete, "/f2_missing_idx/_alias/f2_a1", "", nil, nil); rec.Code != 404 {
		t.Fatalf("DELETE missing _alias: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPut, "/f2_fc_idx/_alias/f2_fc_ds_1", `{}`, nil, nil); rec.Code != 400 {
		t.Fatalf("PUT alias colliding with data stream: got %d %s", rec.Code, rec.Body.String())
	}

	// Scroll owner check (403 on scroll & clear scroll) + expired scroll cleanup
	ownerP := &securityPrincipalR67{username: "scr_owner", roles: []string{"superuser"}}
	otherP := &securityPrincipalR67{username: "scr_other", roles: []string{"read_only_u"}}
	s.mu.Lock()
	s.securityRoles["read_only_u"] = map[string]any{"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"read"}}}}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2_fc_idx/_doc/2?refresh=true", `{"msg":"world"}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2_fc_idx/_doc/3?refresh=true", `{"msg":"again"}`, nil, nil)
	scrRec := r80TopF2Req(t, h, http.MethodPost, "/f2_fc_idx/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, ownerP, nil)
	var scrJSON map[string]any
	_ = json.Unmarshal(scrRec.Body.Bytes(), &scrJSON)
	if sid, _ := scrJSON["_scroll_id"].(string); sid != "" {
		if rec := r80TopF2Req(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+sid+`"}`, otherP, nil); rec.Code != 403 {
			t.Fatalf("scroll non-owner: got %d %s", rec.Code, rec.Body.String())
		}
		if rec := r80TopF2Req(t, h, http.MethodDelete, "/_search/scroll", `{"scroll_id":["`+sid+`"]}`, otherP, nil); rec.Code != 403 && rec.Code != 404 {
			t.Fatalf("clear scroll non-owner: got %d %s", rec.Code, rec.Body.String())
		}
	}
	// Fresh scroll for expiry check under sess.mu
	scrRec2 := r80TopF2Req(t, h, http.MethodPost, "/f2_fc_idx/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, ownerP, nil)
	var scrJSON2 map[string]any
	_ = json.Unmarshal(scrRec2.Body.Bytes(), &scrJSON2)
	if sid2, _ := scrJSON2["_scroll_id"].(string); sid2 != "" {
		st := getOrCreateServerStateR61CRUD(s)
		st.mu.Lock()
		for _, sess := range st.scrollSessions {
			if sess != nil {
				sess.mu.Lock()
				sess.ExpiresAtMs = 1
				sess.mu.Unlock()
			}
		}
		st.mu.Unlock()
		if rec := r80TopF2Req(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+sid2+`"}`, ownerP, nil); rec.Code != 404 && rec.Code != 200 {
			t.Fatalf("expired scroll: got %d %s", rec.Code, rec.Body.String())
		}
	}

	// Alias pointing to existing empty schema + legacy _template GET error passthrough (L1290-1294, L4484-4491)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2_empty_idx", `{}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"f2_empty_idx","alias":"f2_empty_al"}}]}`, nil, nil)
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2_empty_al/_doc/1?refresh=true", `{"k":"v"}`, nil, nil); rec.Code != 201 {
		t.Fatalf("POST through alias to empty schema: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodGet, "/_template/f2_no_such_tpl", "", nil, nil); rec.Code != 404 {
		t.Fatalf("GET missing legacy _template: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound80TopF2_SecurityAPIAndEcosystemParity(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_f2_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAuth("admin", "adminpass", "")
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	adminP := &securityPrincipalR67{username: "admin", roles: []string{"superuser"}, isStaticAdmin: true}
	readerP := &securityPrincipalR67{username: "ruser", roles: []string{"f2_reader"}}
	apiKeyP := &securityPrincipalR67{username: "ruser", roles: []string{"f2_reader"}, authType: "api_key", apiKeyID: "ak_1"}

	// Create role and users
	_ = r80TopF2Req(t, h, http.MethodPut, "/_security/role/f2_reader", `{"cluster":["monitor"],"indices":[{"names":["f2s_*"],"privileges":["read"]}]}`, adminP, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/_security/user/ruser", `{"password":"ruserpass","roles":["f2_reader"]}`, adminP, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/_security/user/disabled_u", `{"password":"dpass","roles":["f2_reader"],"enabled":false}`, adminP, nil)

	// User password errors & elastic password set (L467-555)
	for _, tc := range []struct {
		p    string
		b    string
		ctxP *securityPrincipalR67
		want int
	}{
		{"/_security/user/ruser/_password", `{"password":"newpass"}`, apiKeyP, 403},
		{"/_security/user/elastic/_password", `{"password":"newpass"}`, readerP, 403},
		{"/_security/user/elastic/_password", `{bad`, adminP, 400},
		{"/_security/user/elastic/_password", `{}`, adminP, 400},
		{"/_security/user/elastic/_password", `{"password":"elasticnewpass"}`, adminP, 200},
	} {
		if rec := r80TopF2Req(t, h, http.MethodPost, tc.p, tc.b, tc.ctxP, nil); rec.Code != tc.want {
			t.Fatalf("POST %s: got %d want %d (%s)", tc.p, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Role _clear_cache / PUT / DELETE unauthorized (L999-1148)
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/role/f2_reader/_clear_cache", "", readerP, nil); rec.Code != 403 {
		t.Fatalf("role _clear_cache 403: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodPut, "/_security/role/f2_other", `{"cluster":["monitor"]}`, readerP, nil); rec.Code != 403 {
		t.Fatalf("role PUT 403: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodDelete, "/_security/role/f2_reader", "", readerP, nil); rec.Code != 403 {
		t.Fatalf("role DELETE 403: %d", rec.Code)
	}

	// Privileges partial delete leaving app non-empty, then deleting remaining (L1374-1380)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_security/privilege/app1/privA", `{"app1":{"privA":{"actions":["data:read/*"]}}}`, adminP, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_security/privilege/app1/privB", `{"app1":{"privB":{"actions":["data:write/*"]}}}`, adminP, nil)
	if rec := r80TopF2Req(t, h, http.MethodDelete, "/_security/privilege/app1/privA", "", adminP, nil); rec.Code != 200 {
		t.Fatalf("delete privA: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodDelete, "/_security/privilege/app1/privB", "", adminP, nil); rec.Code != 200 {
		t.Fatalf("delete privB: %d %s", rec.Code, rec.Body.String())
	}

	// OAuth2 tokens: missing grant_type, api_key client_credentials 403, password errors, client_credentials body cid+csec, refresh_token, DELETE
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/oauth2/token", `{}`, nil, nil); rec.Code != 400 {
		t.Fatalf("oauth2 missing grant_type: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, apiKeyP, nil); rec.Code != 403 {
		t.Fatalf("oauth2 api_key client_credentials: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, nil, map[string]string{"Authorization": "Basic YmFkOmJhZA=="}); rec.Code != 401 {
		t.Fatalf("oauth2 bad basic auth: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials","client_id":"ruser","client_secret":"ruserpass"}`, nil, nil); rec.Code != 200 {
		t.Fatalf("oauth2 client_credentials body: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"disabled_u","password":"dpass"}`, nil, nil); rec.Code != 401 {
		t.Fatalf("oauth2 disabled user: %d", rec.Code)
	}
	tokRec := r80TopF2Req(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"ruser","password":"ruserpass"}`, nil, nil)
	if tokRec.Code != 200 {
		t.Fatalf("oauth2 password grant: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)
	accTok, _ := tokResp["access_token"].(string)
	refTok, _ := tokResp["refresh_token"].(string)

	// Service token create + unauthorized create/delete + api_key grant via service token & oauth2 token
	svcRec := r80TopF2Req(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token/t1", `{}`, adminP, nil)
	if svcRec.Code != 200 {
		t.Fatalf("create service token: %d %s", svcRec.Code, svcRec.Body.String())
	}
	var svcResp map[string]any
	_ = json.Unmarshal(svcRec.Body.Bytes(), &svcResp)
	svcTok, _ := svcResp["token"].(map[string]any)["value"].(string)
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token/t2", `{}`, readerP, nil); rec.Code != 403 {
		t.Fatalf("service token create 403: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodDelete, "/_security/service/elastic/kibana/credential/token/t1", ``, readerP, nil); rec.Code != 403 {
		t.Fatalf("service token delete 403: %d", rec.Code)
	}

	// API key grant via access_token (OAuth2, service token, invalid, client_authentication) + unauthenticated create + GET with_limited_by as api_key
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"opaque","client_authentication":{},"api_key":{"name":"k0"}}`, nil, nil); rec.Code != 403 && rec.Code != 400 {
		t.Fatalf("api_key grant client_authentication: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"`+accTok+`","api_key":{"name":"k_oauth"}}`, adminP, nil); rec.Code != 200 {
		t.Fatalf("api_key grant oauth2 token: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"`+svcTok+`","api_key":{"name":"k_svc"}}`, adminP, nil); rec.Code != 200 {
		t.Fatalf("api_key grant svc token: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"bad_tok","api_key":{"name":"k_bad"}}`, nil, nil); rec.Code != 401 {
		t.Fatalf("api_key grant bad token: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/api_key", `{"name":"unauth_k"}`, nil, nil); rec.Code != 401 {
		t.Fatalf("api_key unauth create: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodGet, "/_security/api_key?with_limited_by=true", "", apiKeyP, nil); rec.Code != 403 {
		t.Fatalf("api_key GET with_limited_by as api_key: %d", rec.Code)
	}

	// Refresh token & DELETE /_security/oauth2/token
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"refresh_token","refresh_token":"`+refTok+`"}`, nil, nil); rec.Code != 200 {
		t.Fatalf("oauth2 refresh_token: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodDelete, "/_security/oauth2/token", `{bad`, adminP, nil); rec.Code != 400 {
		t.Fatalf("oauth2 delete bad json: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodDelete, "/_security/oauth2/token", `{"token":"not_found_tok"}`, adminP, nil); rec.Code != 404 {
		t.Fatalf("oauth2 delete not found: %d", rec.Code)
	}
	if rec := r80TopF2Req(t, h, http.MethodDelete, "/_security/oauth2/token", `{"username":"ruser"}`, adminP, nil); rec.Code != 200 {
		t.Fatalf("oauth2 delete by username: %d", rec.Code)
	}

	// round72_ecosystem_parity.go: OpenSearch security plugin POST + error, PPL, and linear retriever min_score
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_plugins/_security/api/account", "", nil, nil); rec.Code != 401 {
		t.Fatalf("_plugins/_security/api/account unauth: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_plugins/_security/api/account", "", adminP, nil); rec.Code != 200 {
		t.Fatalf("_plugins/_security/api/account auth: got %d %s", rec.Code, rec.Body.String())
	}

	_ = r80TopF2Req(t, h, http.MethodPut, "/f2s_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"txt":{"type":"text"},"v":{"type":"long"}}}}`, adminP, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2s_idx/_doc/1?refresh=true", `{"k":"a","txt":"alpha","v":10}`, adminP, nil)
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"search source=f2s_idx | fields k, v | head 5"}`, adminP, nil); rec.Code != 200 {
		t.Fatalf("_plugins/_ppl: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2s_idx/_search", `{
		"min_score": 0.01,
		"retriever": {
			"linear": {
				"retrievers": [
					{"retriever": {"standard": {"query": {"match": {"txt": "alpha"}}}}, "weight": 1.0}
				]
			}
		}
	}`, adminP, nil); rec.Code != 400 && rec.Code != 200 {
		t.Fatalf("linear retriever with min_score: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound80TopF2_IngestProcessorsEnrichAndRollover(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_f2_ing", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// 1. Direct executeSingleIngestProcessor uncovered error & feature branches
	docBase := func() map[string]any {
		return map[string]any{
			"msg":     "hello world",
			"jstr":    `{"a":1} trailing`,
			"jarr":    []any{`{"a":1} trailing`},
			"badtag":  "{{unclosed",
			"d":       "2026-06-07T10:00:00Z", // Sunday -> weekday rounding "w"
			"dot":     map[string]any{"x": map[string]any{"y": 1}},
			"dot.x.y": "leaf",
			"a":       map[string]any{"b.c": "nested"},
			"secret":  "user alice id 12345",
			"qstr":    `say "hi \"there\"" and 42 and 43`,
		}
	}

	procCases := []struct {
		pMap    map[string]any
		wantErr bool
	}{
		// remove template error in field & keep
		{map[string]any{"remove": map[string]any{"field": "{{bad"}}, true},
		{map[string]any{"remove": map[string]any{"field": "msg", "keep": []any{"{{bad"}}}, false},
		// gsub template error in field, replacement, target_field
		{map[string]any{"gsub": map[string]any{"field": "{{bad", "pattern": "x", "replacement": "y"}}, true},
		{map[string]any{"gsub": map[string]any{"field": "msg", "pattern": "x", "replacement": "{{bad"}}, false},
		{map[string]any{"gsub": map[string]any{"field": "msg", "pattern": "x", "replacement": "y", "target_field": "{{bad"}}, false},
		// json trailing token in string & array
		{map[string]any{"json": map[string]any{"field": "jstr"}}, true},
		{map[string]any{"json": map[string]any{"field": "jarr"}}, true},
		// dot_expander template errors, override=false leaf conflict, nested dotted key
		{map[string]any{"dot_expander": map[string]any{"field": "{{bad"}}, false},
		{map[string]any{"dot_expander": map[string]any{"field": "dot.x.y", "path": "{{bad"}}, false},
		{map[string]any{"dot_expander": map[string]any{"field": "dot.x.y", "override": false}}, false},
		{map[string]any{"dot_expander": map[string]any{"field": "a.b.c"}}, false},
		// date & date_index_name template errors + Sunday rounding "w"
		{map[string]any{"date": map[string]any{"field": "d", "formats": []any{"ISO8601"}, "timezone": "{{bad"}}, true},
		{map[string]any{"date": map[string]any{"field": "d", "formats": []any{"ISO8601"}, "locale": "{{bad"}}, true},
		{map[string]any{"date": map[string]any{"field": "d", "formats": []any{"ISO8601"}, "output_format": "{{bad"}}, true},
		{map[string]any{"date_index_name": map[string]any{"field": "d", "date_rounding": "w", "index_name_prefix": "logs-"}}, false},
		{map[string]any{"date_index_name": map[string]any{"field": "d", "date_rounding": "d", "index_name_prefix": "{{bad"}}, false},
		{map[string]any{"date_index_name": map[string]any{"field": "d", "date_rounding": "d", "index_name_format": "{{bad"}}, true},
		{map[string]any{"date_index_name": map[string]any{"field": "d", "date_rounding": "d", "timezone": "{{bad"}}, true},
		{map[string]any{"date_index_name": map[string]any{"field": "d", "date_rounding": "d", "locale": "{{bad"}}, true},
		{map[string]any{"date_index_name": map[string]any{"field": "{{bad", "date_rounding": "d"}}, true},
		// grok: invalid pattern_definitions, ecs_compatibility=v1 + bracket field + repeated capture, type conv error, oversized input
		{map[string]any{"grok": map[string]any{"field": "msg", "patterns": []any{"%{BAD:w}"}, "pattern_definitions": map[string]any{"BAD": "("}}}, true},
		{map[string]any{"grok": map[string]any{"field": "qstr", "ecs_compatibility": "v1", "trace_match": true, "patterns": []any{`say %{QS:[nested][q]} and %{INT:[nested][n]:int} and %{INT:[nested][n]:int}`}}}, false},
		{map[string]any{"grok": map[string]any{"field": "msg", "patterns": []any{`%{WORD:w:int}`}}}, true},
		{map[string]any{"grok": map[string]any{"field": "big", "patterns": []any{`%{DATA:d}`}}}, true},
		// redact: invalid pattern_definitions + nested group spans
		{map[string]any{"redact": map[string]any{"field": "secret", "patterns": []any{"%{BAD:w}"}, "pattern_definitions": map[string]any{"BAD": "("}}}, true},
		{map[string]any{"redact": map[string]any{"field": "secret", "patterns": []any{`user (?<WHO>%{WORD:NAME}) id %{INT:NUM}`}}}, false},
	}
	for i, tc := range procCases {
		d := docBase()
		d["big"] = strings.Repeat("a", maxIngestGrokDissectBytesRound63+16)
		_, _, _, _, _, err := executeSingleIngestProcessorBudgetedR81(s, d, tc.pMap, 0, nil, new(int))
		if tc.wantErr && err == nil {
			t.Fatalf("case %d (%v): expected error, got nil", i, tc.pMap)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("case %d (%v): unexpected error: %v", i, tc.pMap, err)
		}
	}

	// set_security_user with apiKey principal + unauthenticated when auth configured
	s.SetAuth("admin", "adminpass", "")
	docNoAuth := map[string]any{}
	if _, _, _, _, _, err := executeSingleIngestProcessorBudgetedR81(s, docNoAuth, map[string]any{"set_security_user": map[string]any{"field": "user"}}, 0, nil, new(int)); err == nil {
		t.Fatalf("expected error for set_security_user without principal")
	}
	s.mu.Lock()
	s.securityAPIKeys["ak_ing"] = map[string]any{"id": "ak_ing", "name": "ak_name", "metadata": map[string]any{"env": "prod"}}
	s.mu.Unlock()
	docAPIKey := map[string]any{
		"__internal_ingest_orig": map[string]any{
			"_security_principal": &securityPrincipalR67{
				username:   "u_ak",
				roles:      []string{"r1"},
				fullName:   "User AK",
				email:      "u@example.com",
				realm:      "_es_api_key",
				authType:   "api_key",
				apiKeyID:   "ak_ing",
				apiKeyName: "ak_name",
			},
		},
	}
	if _, _, _, _, _, err := executeSingleIngestProcessorBudgetedR81(s, docAPIKey, map[string]any{"set_security_user": map[string]any{"field": "user"}}, 0, nil, new(int)); err != nil {
		t.Fatalf("set_security_user api_key: %v", err)
	}
	s.SetAuth("", "", "")

	// 2. executeEnrichProcessor live-query branches (range & geo_match without _execute, plus RBAC denial)
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2_enr_range", `{"mappings":{"properties":{"rng":{"type":"integer_range"},"tier":{"type":"keyword"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2_enr_range/_doc/1?refresh=true", `{"rng":{"gte":1,"lte":100},"tier":"gold"}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2_enr_range/_doc/2?refresh=true", `{"rng":{"gte":1,"lte":200},"tier":"platinum"}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_enrich/policy/f2_range_pol", `{"range":{"indices":"f2_enr_range","match_field":"rng","enrich_fields":["tier"]}}`, nil, nil)

	_ = r80TopF2Req(t, h, http.MethodPut, "/f2_enr_geo", `{"mappings":{"properties":{"area":{"type":"geo_shape"},"zone":{"type":"keyword"}}}}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/f2_enr_geo/_doc/1?refresh=true", `{"area":{"type":"envelope","coordinates":[[-10,10],[10,-10]]},"zone":"z1"}`, nil, nil)
	_ = r80TopF2Req(t, h, http.MethodPut, "/_enrich/policy/f2_geo_pol", `{"geo_match":{"indices":"f2_enr_geo","match_field":"area","enrich_fields":["zone"]}}`, nil, nil)

	if mut, err := executeEnrichProcessor(s, map[string]any{"score": 50}, map[string]any{"policy_name": "f2_range_pol", "field": "score", "target_field": "out", "max_matches": 1}); err != nil || !mut {
		t.Fatalf("live range enrich failed: mut=%v err=%v", mut, err)
	}
	if mut, err := executeEnrichProcessor(s, map[string]any{"pt": map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}}}, map[string]any{"policy_name": "f2_geo_pol", "field": "pt", "target_field": "gout", "max_matches": 1}); err != nil || !mut {
		t.Fatalf("live geo_match enrich failed: mut=%v err=%v", mut, err)
	}
	// RBAC / auth error in executeEnrichProcessor on an unexecuted policy (features.go:5547-5555)
	s.SetAuth("admin", "adminpass", "")
	adminP := &securityPrincipalR67{username: "admin", isStaticAdmin: true}
	_ = r80TopF2Req(t, h, http.MethodPut, "/_enrich/policy/f2_range_pol_auth", `{"range":{"indices":"f2_enr_range","match_field":"rng","enrich_fields":["tier"]}}`, adminP, nil)
	if _, err := executeEnrichProcessor(s, map[string]any{"score": 50}, map[string]any{"policy_name": "f2_range_pol_auth", "field": "score", "target_field": "out"}); err == nil {
		t.Fatalf("expected unauthenticated RBAC error in executeEnrichProcessor")
	}
	s.mu.Lock()
	s.securityRoles["f2_no_enr"] = map[string]any{"indices": []any{map[string]any{"names": []any{"other_only"}, "privileges": []any{"read"}}}}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	noEnrDoc := map[string]any{
		"score": 50,
		"__internal_ingest_orig": map[string]any{
			"_security_principal": &securityPrincipalR67{username: "no_enr", roles: []string{"f2_no_enr"}},
		},
	}
	_, _ = executeEnrichProcessor(s, noEnrDoc, map[string]any{"policy_name": "f2_range_pol_auth", "field": "score", "target_field": "out"})

	// 3. handleRollover error & data stream rollover branches
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2_ro_concrete", `{}`, adminP, nil)
	_ = r80TopF2Req(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"f2_ro_concrete","alias":"f2_ro_al","is_write_index":false}}]}`, adminP, nil)
	for _, tc := range []struct {
		m, p, b string
		want    int
	}{
		{http.MethodGet, "/f2_ro_al/_rollover", "", 405},
		{http.MethodPost, "/f2_ro_concrete/_rollover", `{}`, 400},
		{http.MethodPost, "/f2_ro_missing/_rollover", `{}`, 404},
		{http.MethodPost, "/f2_ro_al/_rollover", `{}`, 400},
		{http.MethodPost, "/f2_ro_al/_rollover/f2_ro_concrete", `{}`, 400},
	} {
		if rec := r80TopF2Req(t, h, tc.m, tc.p, tc.b, adminP, nil); rec.Code != tc.want {
			t.Fatalf("rollover %s %s: got %d want %d (%s)", tc.m, tc.p, rec.Code, tc.want, rec.Body.String())
		}
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_rollover", `{}`, adminP, nil); rec.Code != 400 {
		// Check direct missing alias if router sends elsewhere
		req := httptest.NewRequest(http.MethodPost, "/_rollover", strings.NewReader(`{}`))
		rec2 := httptest.NewRecorder()
		s.handleRollover(rec2, req)
		if rec2.Code != 400 {
			t.Fatalf("direct handleRollover missing alias: got %d", rec2.Code)
		}
	}
}

func TestRound80TopF2_WireCompressionILMDownsampleAndOLE2(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_f2_wire", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// 1. Wire decompression: raw RFC 1951 deflate, invalid deflate, zstd valid + invalid
	var rawFlate bytes.Buffer
	fw, _ := flate.NewWriter(&rawFlate, flate.DefaultCompression)
	_, _ = fw.Write([]byte(`{"query":{"match_all":{}}}`))
	_ = fw.Close()
	if rec := r80TopF2ReqBytes(t, h, http.MethodPost, "/_search", rawFlate.Bytes(), map[string]string{
		"Content-Type":     "application/json",
		"Content-Encoding": "deflate",
	}); rec.Code != 200 {
		t.Fatalf("raw deflate _search: %d %s", rec.Code, rec.Body.String())
	}

	// Zlib header bytes (0x78 0x9c -> (0x78<<8|0x9c)%31 == 0) followed by invalid stream -> fallback to raw flate -> 400
	if rec := r80TopF2ReqBytes(t, h, http.MethodPost, "/_search", []byte{0x78, 0x9c, 0xff, 0xff, 0xff}, map[string]string{
		"Content-Type":     "application/json",
		"Content-Encoding": "deflate",
	}); rec.Code != 400 {
		t.Fatalf("invalid deflate fallback: got %d %s", rec.Code, rec.Body.String())
	}

	// Valid zlib deflate
	var zBuf bytes.Buffer
	zw := zlib.NewWriter(&zBuf)
	_, _ = zw.Write([]byte(`{"query":{"match_all":{}}}`))
	_ = zw.Close()
	if rec := r80TopF2ReqBytes(t, h, http.MethodPost, "/_search", zBuf.Bytes(), map[string]string{
		"Content-Type":     "application/json",
		"Content-Encoding": "deflate",
	}); rec.Code != 200 {
		t.Fatalf("zlib deflate _search: %d %s", rec.Code, rec.Body.String())
	}

	// Zstd valid
	var zstdBuf bytes.Buffer
	zsw, _ := zstd.NewWriter(&zstdBuf)
	_, _ = zsw.Write([]byte(`{"query":{"match_all":{}}}`))
	_ = zsw.Close()
	if rec := r80TopF2ReqBytes(t, h, http.MethodPost, "/_search", zstdBuf.Bytes(), map[string]string{
		"Content-Type":     "application/json",
		"Content-Encoding": "zstd",
	}); rec.Code != 200 {
		t.Fatalf("zstd _search: %d %s", rec.Code, rec.Body.String())
	}

	// extractStringSliceFieldR63 with []string
	if got, ok := extractStringSliceFieldR63(map[string]any{"k": []string{"a", "b"}}, "k"); !ok || len(got) != 2 {
		t.Fatalf("extractStringSliceFieldR63 []string: got %v ok=%v", got, ok)
	}

	// 2. ILM _ilm/move/{wildcard} when len(targets) == 0 (both explicitTargetESVersion=false and true) + nil customSettings
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2_ilm_nv", `{}`, nil, nil)
	s.mu.Lock()
	delete(s.indexCustomSettings, "f2_ilm_nv")
	s.mu.Unlock()
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_ilm/move/f2_ilm_missing_*", `{"next_step":{"phase":"warm"}}`, nil, nil); rec.Code != 404 {
		t.Fatalf("_ilm/move missing wildcard (!explicit): got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/_ilm/move/f2_ilm_nv", `{"next_step":{"phase":"warm","action":"complete","name":"complete"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("_ilm/move f2_ilm_nv: got %d %s", rec.Code, rec.Body.String())
	}
	s8 := NewServer("es_r80_f2_ilm8", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s8.SetTargetESVersion("8.15.5")
	t.Cleanup(func() { _ = s8.Close(context.Background()) })
	if rec := r80TopF2Req(t, s8.Handler(), http.MethodPost, "/_ilm/move/f2_ilm_missing_*", `{"next_step":{"phase":"warm"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("_ilm/move missing wildcard (explicit): got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Downsample with DLS forbidden + nested settings.index.mode
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2_ds_src", `{
		"settings":{"index":{"mode":"time_series","routing_path":["dim"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`, nil, nil)
	s.mu.Lock()
	s.securityRoles["f2_ds_dls"] = map[string]any{
		"indices": []any{map[string]any{
			"names":      []any{"f2_ds_src", "f2_ds_out"},
			"privileges": []any{"all"},
			"query":      map[string]any{"term": map[string]any{"dim": "d1"}},
		}},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	dsDLSP := &securityPrincipalR67{username: "f2_ds_u", roles: []string{"f2_ds_dls"}}
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2_ds_src/_downsample/f2_ds_out", `{"fixed_interval":"1h"}`, dsDLSP, nil); rec.Code != 403 {
		t.Fatalf("_downsample with DLS: got %d %s", rec.Code, rec.Body.String())
	}
	// Trigger nested index.mode + index.downsample.fixed_interval branches
	_ = r80TopF2Req(t, h, http.MethodPut, "/f2_ds_nested", `{
		"settings":{"index":{"mode":"time_series","routing_path":["dim"],"downsample":{"fixed_interval":"1h"}}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`, nil, nil)
	if rec := r80TopF2Req(t, h, http.MethodPost, "/f2_ds_nested/_downsample/f2_ds_nested_out", `{"fixed_interval":"1d"}`, nil, nil); rec.Code != 200 {
		t.Fatalf("_downsample nested: got %d %s", rec.Code, rec.Body.String())
	}

	// 4. parseOLE2StreamsRound63: synthetic OLE2 container exercising FAT cycle, MiniFAT, miniStream truncation, and zero-size stream
	const secSz = 512
	// Layout:
	// Header (512B), Sec 0: FAT, Sec 1: Directory (2 entries: Root Entry + WordDocument + 0Table),
	// Sec 2: MiniFAT, Sec 3: MiniStream, Sec 4: 0Table regular stream (with cycle back to 4).
	ole := make([]byte, 6*secSz)
	binary.LittleEndian.PutUint16(ole[30:32], 9)    // secShift = 9 (512B)
	binary.LittleEndian.PutUint16(ole[32:34], 6)    // miniShift = 6 (64B)
	binary.LittleEndian.PutUint32(ole[48:52], 1)    // firstDirSec = 1
	binary.LittleEndian.PutUint32(ole[56:60], 4096) // miniCutoff = 4096
	binary.LittleEndian.PutUint32(ole[60:64], 2)    // firstMiniFATSec = 2
	binary.LittleEndian.PutUint32(ole[76:80], 0)    // DIFAT[0] = sector 0 (FAT)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(ole[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	// Sec 0 (offset 512): FAT
	fatOff := secSz
	for i := 0; i < 128; i++ {
		binary.LittleEndian.PutUint32(ole[fatOff+i*4:fatOff+i*4+4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(ole[fatOff+4*4:fatOff+5*4], 4) // Sec 4 cycles to itself!

	// Sec 1 (offset 1024): Directory
	dirOff := 2 * secSz
	writeDirEntry := func(idx int, name string, objType byte, startSec uint32, sz uint32) {
		e := ole[dirOff+idx*128 : dirOff+(idx+1)*128]
		u16 := utf16.Encode([]rune(name))
		for k, v := range u16 {
			binary.LittleEndian.PutUint16(e[k*2:k*2+2], v)
		}
		binary.LittleEndian.PutUint16(e[64:66], uint16((len(u16)+1)*2))
		e[66] = objType
		binary.LittleEndian.PutUint32(e[116:120], startSec)
		binary.LittleEndian.PutUint32(e[120:124], sz)
	}
	writeDirEntry(0, "Root Entry", 5, 3, 256)
	writeDirEntry(1, "WordDocument", 2, 0, 80) // mini-stream (80 bytes -> 2 mini sectors, hits chunk truncation)
	writeDirEntry(2, "0Table", 2, 4, 0)        // zero-size stream (hits streamSz <= 0)
	writeDirEntry(3, "1Table", 2, 4, 4100)     // regular FAT chain with cycle

	// Sec 2 (offset 1536): MiniFAT
	mfOff := 3 * secSz
	binary.LittleEndian.PutUint32(ole[mfOff:mfOff+4], 1)            // mini 0 -> mini 1
	binary.LittleEndian.PutUint32(ole[mfOff+4:mfOff+8], 0xFFFFFFFE) // mini 1 -> end

	// Sec 3 (offset 2048): MiniStream data
	copy(ole[4*secSz:4*secSz+80], bytes.Repeat([]byte("W"), 80))
	copy(ole[5*secSz:5*secSz+secSz], bytes.Repeat([]byte("T"), secSz))

	streams := parseOLE2StreamsRound63(ole)
	if len(streams["WordDocument"]) != 80 || len(streams["1Table"]) == 0 {
		t.Fatalf("unexpected OLE2 streams: wd=%d t1=%d", len(streams["WordDocument"]), len(streams["1Table"]))
	}
	// Also test cyclic MiniFAT chain & out-of-bounds mini offset
	binary.LittleEndian.PutUint32(ole[mfOff+4:mfOff+8], 0) // mini 1 -> mini 0 (cycle!)
	_ = parseOLE2StreamsRound63(ole)
	binary.LittleEndian.PutUint32(ole[mfOff+4:mfOff+8], 99) // out of miniStream bounds
	_ = parseOLE2StreamsRound63(ole)
}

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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doReqR78H(t *testing.T, srv *Server, method, path, body string, p *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if p != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), p))
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func mustStatusR78H(t *testing.T, srv *Server, method, path, body string, wantStatus int, p *securityPrincipalR67) map[string]any {
	t.Helper()
	rec := doReqR78H(t, srv, method, path, body, p)
	if rec.Code != wantStatus {
		t.Fatalf("%s %s: status=%d, want=%d, body=%s", method, path, rec.Code, wantStatus, rec.Body.String())
	}
	if rec.Body.Len() == 0 {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: invalid JSON (%v): %s", method, path, err, rec.Body.String())
	}
	return out
}

type failingBackendR78H struct {
	*MemoryBackend
	getDocErr     error
	streamLoadErr error
}

func (b *failingBackendR78H) GetDocByID(ctx context.Context, db, table, docID string) (*HitRow, bool, error) {
	if b.getDocErr != nil {
		return nil, false, b.getDocErr
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, docID)
}

type nonPhysDeleteBackendR78H struct {
	mem           *MemoryBackend
	streamLoadErr error
}

func (b *nonPhysDeleteBackendR78H) Ping(ctx context.Context) error {
	return b.mem.Ping(ctx)
}
func (b *nonPhysDeleteBackendR78H) ExecDDL(ctx context.Context, ddl string) error {
	return b.mem.ExecDDL(ctx, ddl)
}
func (b *nonPhysDeleteBackendR78H) StreamLoad(ctx context.Context, table string, ndjson []byte, twoPhase bool) error {
	if b.streamLoadErr != nil {
		return b.streamLoadErr
	}
	return b.mem.StreamLoad(ctx, table, ndjson, twoPhase)
}
func (b *nonPhysDeleteBackendR78H) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	return b.mem.QueryHits(ctx, sqlStr)
}
func (b *nonPhysDeleteBackendR78H) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	return b.mem.QueryAggs(ctx, sqlStr)
}
func (b *nonPhysDeleteBackendR78H) GetDocByID(ctx context.Context, db, table, docID string) (*HitRow, bool, error) {
	return b.mem.GetDocByID(ctx, db, table, docID)
}
func (b *nonPhysDeleteBackendR78H) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.mem.GetDocsByIDs(ctx, db, table, ids)
}

func (b *failingBackendR78H) StreamLoad(ctx context.Context, table string, ndjson []byte, twoPhase bool) error {
	if b.streamLoadErr != nil {
		return b.streamLoadErr
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, twoPhase)
}

func TestRound78CovHandler_DocCrudBulk_TSDBPutAndGetSource(t *testing.T) {
	t.Parallel()
	srv, mem := newTestServer()

	// 1. TSDB index: handlePutDoc create conflict (469-477), overwrite (478-482), and backend error (465-468)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_tsdb_put", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {
			"@timestamp": {"type": "date"},
			"host": {"type": "keyword", "time_series_dimension": true},
			"cpu": {"type": "double", "time_series_metric": "gauge"}
		}}
	}`, http.StatusOK, nil)

	createRes := mustStatusR78H(t, srv, http.MethodPost, "/r78_tsdb_put/_doc?refresh=true",
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","cpu":1.5}`, http.StatusCreated, nil)
	tsID, _ := createRes["_id"].(string)
	if tsID == "" {
		t.Fatalf("expected non-empty TSDB _id, got %+v", createRes)
	}

	// Explicit _create on existing TSDB doc -> 409 Conflict (lines 469-477)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_tsdb_put/_create/"+tsID,
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","cpu":2.0}`, http.StatusConflict, nil)

	// Explicit _doc overwrite on existing TSDB doc -> 200 OK (lines 478-482)
	owRes := mustStatusR78H(t, srv, http.MethodPut, "/r78_tsdb_put/_doc/"+tsID+"?refresh=true",
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","cpu":2.5}`, http.StatusOK, nil)
	if owRes["result"] != "updated" {
		t.Fatalf("expected updated result on TSDB overwrite, got %+v", owRes)
	}

	// 2. handleGetSource on TSDB index with routing -> 400 GET and HEAD (lines 732-738)
	mustStatusR78H(t, srv, http.MethodGet, "/r78_tsdb_put/_source/"+tsID+"?routing=r1", "", http.StatusBadRequest, nil)
	recHead := doReqR78H(t, srv, http.MethodHead, "/r78_tsdb_put/_source/"+tsID+"?routing=r1", "", nil)
	if recHead.Code != http.StatusBadRequest {
		t.Fatalf("HEAD _source with routing on TSDB: status=%d, want 400", recHead.Code)
	}

	// 3. handlePutDoc external version tombstone + existingHit version check (lines 401-410)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ext_ver", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ext_ver/_doc/e1?version=5&version_type=external&refresh=true", `{"v":1}`, http.StatusCreated, nil)
	mustStatusR78H(t, srv, http.MethodDelete, "/r78_ext_ver/_doc/e1?version=6&version_type=external&refresh=true", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ext_ver/_doc/e1?version=6&version_type=external", `{"v":2}`, http.StatusConflict, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ext_ver/_doc/e1?version=7&version_type=external&refresh=true", `{"v":2}`, http.StatusCreated, nil)
	// Simulate existingHit with valid external version when wasExisting was false (e.g. direct backend row)
	mem.mu.Lock()
	for tbl, rows := range mem.tables {
		if strings.Contains(tbl, "r78_ext_ver") {
			rows["e_mem"] = map[string]any{"_id": "e_mem", "_version": int64(10), "_deleted": false, "_doc": `{"v":10}`}
		}
	}
	mem.mu.Unlock()
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ext_ver/_doc/e_mem?version=10&version_type=external", `{"v":11}`, http.StatusConflict, nil)

	// 4. Data stream failure store redirect on handlePutDoc (lines 438-443)
	mustStatusR78H(t, srv, http.MethodPut, "/_index_template/r78_ds_tpl", `{
		"index_patterns": ["r78_ds_fs*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "cnt": {"type": "long"}}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/_data_stream/r78_ds_fs", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/_data_stream/_modify",
		`{"actions":[{"data_stream_options":{"data_stream":"r78_ds_fs","failure_store":{"enabled":true}}}]}`, http.StatusOK, nil)
	// Trigger mErr via invalid long coercion failure on strict mapping or missing @timestamp/mapping limit
	mustStatusR78H(t, srv, http.MethodPut, "/_index_template/r78_ds_strict_tpl", `{
		"index_patterns": ["r78_ds_strict*"],
		"data_stream": {},
		"template": {"mappings": {"dynamic": "strict", "properties": {"@timestamp": {"type": "date"}, "cnt": {"type": "long"}}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/_data_stream/r78_ds_strict", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/_data_stream/_modify",
		`{"actions":[{"data_stream_options":{"data_stream":"r78_ds_strict","failure_store":{"enabled":true}}}]}`, http.StatusOK, nil)
	fsResp := mustStatusR78H(t, srv, http.MethodPost, "/r78_ds_strict/_doc?refresh=true",
		`{"cnt":"not_a_number"}`, http.StatusCreated, nil)
	if fsIdx, _ := fsResp["_index"].(string); !strings.Contains(fsIdx, "failure") {
		// Also trigger via missing @timestamp
		fsResp2 := mustStatusR78H(t, srv, http.MethodPost, "/r78_ds_fs/_doc?refresh=true", `{"cnt":1}`, http.StatusCreated, nil)
		if fsIdx2, _ := fsResp2["_index"].(string); fsIdx2 == "" {
			t.Fatalf("expected failure store response, got %+v", fsResp2)
		}
	}

	// 5. _mget edge branches: force_synthetic_source error (1383-1398), MetaRouting & _source filter merge (1421-1433)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_mget_idx", `{
		"mappings": {"_source": {"enabled": false}, "properties": {"a": {"type": "keyword"}, "b": {"type": "keyword"}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_mget_idx/_doc/m1?routing=rt1&refresh=true", `{"a":"v1","b":"v2"}`, http.StatusCreated, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_mget_plain", `{"mappings": {"properties": {"a": {"type": "keyword"}, "b": {"type": "keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_mget_plain/_doc/p1?refresh=true", `{"a":"v1","b":"v2"}`, http.StatusCreated, nil)

	mgetRes := mustStatusR78H(t, srv, http.MethodPost, "/_mget?_source_includes=a&_source_excludes=b", `{
		"docs": [
			{"_index": "r78_mget_idx", "_id": "m1", "force_synthetic_source": true},
			{"_index": "r78_mget_plain", "_id": "p1", "routing": "meta_rt", "_source": true}
		]
	}`, http.StatusOK, nil)
	docsArr, _ := mgetRes["docs"].([]any)
	if len(docsArr) != 2 {
		t.Fatalf("expected 2 mget docs, got %+v", mgetRes)
	}
	firstDoc, _ := docsArr[0].(map[string]any)
	if _, hasErr := firstDoc["error"]; !hasErr {
		t.Fatalf("expected error on force_synthetic_source with _source disabled, got %+v", firstDoc)
	}
	secondDoc, _ := docsArr[1].(map[string]any)
	if secondDoc["_routing"] != "meta_rt" {
		t.Fatalf("expected _routing=meta_rt, got %+v", secondDoc)
	}

	// 6. Backend GetDocByID error on TSDB PUT -> 500 (lines 465-468)
	failBE := &failingBackendR78H{MemoryBackend: NewMemoryBackend(false), getDocErr: errors.New("doris down")}
	srvFail := NewServer("es_compat", failBE, transpiler.TranspilerOptions{})
	mustStatusR78H(t, srvFail, http.MethodPut, "/r78_tsdb_err", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword", "time_series_dimension": true}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srvFail, http.MethodPost, "/r78_tsdb_err/_doc",
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1"}`, http.StatusInternalServerError, nil)
}

func TestRound78CovHandler_DocCrudBulk_BulkTSDBAndPreEvolve(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. Batch pre-evolution across multiple existing indices (lines 3959-3996)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_bulk_ev1", `{"mappings":{"properties":{"f1":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_bulk_ev2", `{"mappings":{"properties":{"f1":{"type":"keyword"}}}}`, http.StatusOK, nil)
	bulkEvBody := strings.Join([]string{
		`{"index":{"_index":"r78_bulk_ev1","_id":"1"}}`,
		`{"f1":"a","new_ev1":"val1","new_num":42}`,
		`{"create":{"_index":"r78_bulk_ev2","_id":"2"}}`,
		`{"f1":"b","new_ev2":"val2"}`,
		"",
	}, "\n")
	evRes := mustStatusR78H(t, srv, http.MethodPost, "/_bulk?refresh=true", bulkEvBody, http.StatusOK, nil)
	if evRes["errors"] != false {
		t.Fatalf("expected no bulk errors on batch pre-evolution, got %+v", evRes)
	}

	// 2. Unauthorized auto_put in bulk (lines 3953-3957)
	srv.mu.Lock()
	srv.securityRoles["r78_create_doc_only"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{"r78_bulk_ev1"}, "privileges": []string{"create_doc"}}},
	}
	srv.mu.Unlock()
	limitedP := &securityPrincipalR67{username: "r78_u", roles: []string{"r78_create_doc_only"}, authType: "basic"}
	unauthBulk := strings.Join([]string{
		`{"index":{"_index":"r78_bulk_ev1","_id":"u1"}}`,
		`{"f1":"ok","brand_new_unmapped_field":"blocked"}`,
		"",
	}, "\n")
	unauthRes := mustStatusR78H(t, srv, http.MethodPost, "/_bulk", unauthBulk, http.StatusOK, limitedP)
	if unauthRes["errors"] != true {
		t.Fatalf("expected bulk item 403 error for missing auto_put priv, got %+v", unauthRes)
	}

	// 3. TSDB bulk without explicit _id:
	// First, on an existing TSDB index (hits lines 4575-4588)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_tsdb_bulk", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {
			"@timestamp": {"type": "date"},
			"host": {"type": "keyword", "time_series_dimension": true},
			"cpu": {"type": "double", "time_series_metric": "gauge"}
		}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_tsdb_bulk/_doc?refresh=true",
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","cpu":1.0}`, http.StatusCreated, nil)
	tsBulkExisting := strings.Join([]string{
		`{"create":{"_index":"r78_tsdb_bulk"}}`,
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","cpu":2.0}`,
		`{"index":{"_index":"r78_tsdb_bulk"}}`,
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","cpu":3.0}`,
		"",
	}, "\n")
	tsRes1 := mustStatusR78H(t, srv, http.MethodPost, "/_bulk?refresh=true", tsBulkExisting, http.StatusOK, nil)
	if tsRes1["errors"] != true {
		t.Fatalf("expected create conflict error in TSDB bulk, got %+v", tsRes1)
	}

	// Second, on a NOT-YET-CREATED TSDB index matching template (hits lines 5198-5220!)
	mustStatusR78H(t, srv, http.MethodPut, "/_index_template/r78_tsdb_tpl", `{
		"index_patterns": ["r78_tsdb_auto_*"],
		"template": {
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}}
		}
	}`, http.StatusOK, nil)
	tsBulkAuto := strings.Join([]string{
		`{"index":{"_index":"r78_tsdb_auto_1"}}`,
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h2","cpu":4.0}`,
		`{"create":{"_index":"r78_tsdb_auto_1"}}`,
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h2","cpu":5.0}`,
		"",
	}, "\n")
	tsRes2 := mustStatusR78H(t, srv, http.MethodPost, "/_bulk?refresh=true", tsBulkAuto, http.StatusOK, nil)
	items2, _ := tsRes2["items"].([]any)
	if len(items2) != 2 {
		t.Fatalf("expected 2 bulk items for TSDB auto index, got %+v", tsRes2)
	}

	// 4. Bulk shred error (lines 5515-5522): invalid value for non-coerced numeric field
	mustStatusR78H(t, srv, http.MethodPut, "/r78_bulk_shred", `{
		"mappings": {"properties": {"num": {"type": "long", "coerce": false}}}
	}`, http.StatusOK, nil)
	shredBulk := strings.Join([]string{
		`{"index":{"_index":"r78_bulk_shred","_id":"s1"}}`,
		`{"num":"not_a_long"}`,
		"",
	}, "\n")
	shredRes := mustStatusR78H(t, srv, http.MethodPost, "/_bulk", shredBulk, http.StatusOK, nil)
	if shredRes["errors"] != true {
		t.Fatalf("expected shred error in bulk response, got %+v", shredRes)
	}
}

func TestRound78CovHandler_DocCrudBulk_UpdateDocUBQAndDBQ(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	mustStatusR78H(t, srv, http.MethodPut, "/r78_ubq_idx", `{"mappings":{"properties":{"tag":{"type":"keyword"},"cnt":{"type":"long"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ubq_idx/_doc/1?refresh=true", `{"tag":"a","cnt":1}`, http.StatusCreated, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ubq_idx/_doc/2?refresh=true", `{"tag":"b","cnt":2}`, http.StatusCreated, nil)

	// 1. handleUpdateByQuery invalid JSON, slice, q, conflicts (lines 2353-2383)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_update_by_query", `{bad_json`, http.StatusBadRequest, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_update_by_query?slices=bad", `{}`, http.StatusBadRequest, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_update_by_query?q=(unclosed", ``, http.StatusBadRequest, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_update_by_query?conflicts=invalid_val", `{}`, http.StatusBadRequest, nil)

	// 2. handleUpdateByQuery script setting ctx.op = "create" on existing doc is rejected as 400 in UBQ
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_update_by_query?refresh=true", `{
		"query": {"term": {"tag": "a"}},
		"script": {"source": "ctx.op = 'create'"}
	}`, http.StatusBadRequest, nil)
	// Valid script UBQ with conflicts=proceed
	proceedRes := mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_update_by_query?conflicts=proceed&refresh=true", `{
		"query": {"term": {"tag": "a"}},
		"script": {"source": "ctx._source.cnt += 1"}
	}`, http.StatusOK, nil)
	if updated, _ := toFloat64(proceedRes["updated"]); updated < 1 {
		t.Fatalf("expected updated >= 1, got %+v", proceedRes)
	}

	// 3. handleDeleteByQuery invalid JSON, slice, conflicts, closed index (lines 3202-3280)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_delete_by_query", `{bad_json`, http.StatusBadRequest, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_delete_by_query?slices=bad", `{}`, http.StatusBadRequest, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ubq_idx/_delete_by_query?conflicts=bogus", `{}`, http.StatusBadRequest, nil)

	mustStatusR78H(t, srv, http.MethodPut, "/r78_dbq_closed", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_dbq_closed/_close", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_dbq_closed/_delete_by_query", `{"query":{"match_all":{}}}`, http.StatusBadRequest, nil)

	// Cancelled context on handleDeleteByQuery (lines 3462-3466)
	ctxCanceled, cancel := context.WithCancel(context.Background())
	cancel()
	reqCancel := httptest.NewRequest(http.MethodPost, "/r78_ubq_idx/_delete_by_query", strings.NewReader(`{"query":{"match_all":{}}}`)).WithContext(ctxCanceled)
	reqCancel.Header.Set("Content-Type", "application/json")
	recCancel := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCancel, reqCancel)
	if recCancel.Code < 400 {
		t.Fatalf("expected error status on cancelled DBQ context, got %d: %s", recCancel.Code, recCancel.Body.String())
	}

	// 4. handleUpdateDoc edge branches: schema error (2068-2071), routing required missing (2072-2075), streamLoad failure on delete/reroute (2125-2152)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_upd_strict", `{
		"mappings": {"dynamic": "strict", "properties": {"v": {"type": "long"}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_upd_strict/_update/u1", `{"doc":{"unknown_f":1},"doc_as_upsert":true}`, http.StatusBadRequest, nil)

	mustStatusR78H(t, srv, http.MethodPut, "/r78_upd_rt", `{
		"mappings": {"_routing": {"required": true}, "properties": {"v": {"type": "long"}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_upd_rt/_update/u1", `{"doc":{"v":1},"doc_as_upsert":true}`, http.StatusBadRequest, nil)

	// StreamLoad error during handleUpdateDoc delete and reroute (non-physical-delete backend)
	failStreamBE := &nonPhysDeleteBackendR78H{mem: NewMemoryBackend(false)}
	srvStream := NewServer("es_compat", failStreamBE, transpiler.TranspilerOptions{})
	mustStatusR78H(t, srvStream, http.MethodPut, "/r78_upd_sl", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srvStream, http.MethodPut, "/r78_upd_sl/_doc/d1?refresh=true", `{"v":1}`, http.StatusCreated, nil)
	failStreamBE.streamLoadErr = errors.New("stream load failed")
	mustStatusR78H(t, srvStream, http.MethodPost, "/r78_upd_sl/_update/d1", `{"script":{"source":"ctx.op = 'delete'"}}`, http.StatusInternalServerError, nil)
	mustStatusR78H(t, srvStream, http.MethodPost, "/r78_upd_sl/_update/d1", `{"script":{"source":"ctx._index = 'r78_upd_sl_dest'; ctx._source.v = 2"}}`, http.StatusInternalServerError, nil)
}

func TestRound78CovHandler_MemBackend_QueryHitsAndExprEval(t *testing.T) {
	t.Parallel()

	// 1. evalColumnFuncR62Mem: LEFT(str, n) branches (lines 8144-8161)
	row := map[string]any{
		"s":    "abcdef",
		"nilv": nil,
	}
	if got, ok := evalColumnFuncR62Mem(row, "LEFT(`s`, 3)"); !ok || got != "abc" {
		t.Fatalf("LEFT(`s`, 3) = (%v, %v), want (abc, true)", got, ok)
	}
	if got, ok := evalColumnFuncR62Mem(row, "left(`s`, 20)"); !ok || got != "abcdef" {
		t.Fatalf("left(`s`, 20) = (%v, %v), want (abcdef, true)", got, ok)
	}
	if got, ok := evalColumnFuncR62Mem(row, "LEFT(`s`, 0)"); !ok || got != "" {
		t.Fatalf("LEFT(`s`, 0) = (%v, %v), want ('', true)", got, ok)
	}
	if got, ok := evalColumnFuncR62Mem(row, "LEFT(`nilv`, 2)"); !ok || got != nil {
		t.Fatalf("LEFT(`nilv`, 2) = (%v, %v), want (nil, true)", got, ok)
	}
	if got, ok := evalColumnFuncR62Mem(row, "LEFT(`s`)"); !ok || got != nil {
		t.Fatalf("LEFT(`s`) invalid arity = (%v, %v), want (nil, true)", got, ok)
	}

	// 2. evalBucketKeyExpr: COALESCE(expr, fallback) (lines 3386-3394)
	if got := evalBucketKeyExpr(map[string]any{"k": "val"}, "COALESCE(`k`, 'fb')"); got != "val" {
		t.Fatalf("COALESCE non-empty = %q, want val", got)
	}
	if got := evalBucketKeyExpr(map[string]any{}, "COALESCE(`k`, 'fb')"); got != "fb" {
		t.Fatalf("COALESCE empty = %q, want fb", got)
	}

	// 3. hasUnwrappedNullColumnRef: empty slices (lines 5867-5877)
	for _, emptyRow := range []map[string]any{
		{"c": []any{}},
		{"c": []string{}},
		{"c": []float64{}},
	} {
		if !hasUnwrappedNullColumnRef(emptyRow, "`c` = 'x'") {
			t.Fatalf("expected hasUnwrappedNullColumnRef=true for %+v", emptyRow)
		}
	}

	// 4. QueryHits: __tsid sort with nils + collapse on []any and []string (lines 687-745)
	mem := NewMemoryBackend(false)
	ctx := context.Background()
	mem.mu.Lock()
	mem.tables["t_tsid"] = map[string]map[string]any{
		"d1": {"_id": "d1", "_version": int64(1), "_deleted": false, "__tsid": nil, "grp_any": []any{nil, "z", "a"}},
		"d2": {"_id": "d2", "_version": int64(1), "_deleted": false, "__tsid": "0002", "grp_any": []any{"a", "m"}},
		"d3": {"_id": "d3", "_version": int64(1), "_deleted": false, "__tsid": "0001", "grp_any": []any{"b"}},
		"d4": {"_id": "d4", "_version": int64(1), "_deleted": false, "__tsid": nil, "grp_any": []any{"c"}},
	}
	mem.tables["t_coll_str"] = map[string]map[string]any{
		"s1": {"_id": "s1", "_version": int64(1), "_deleted": false, "tags": []string{"x", "a"}},
		"s2": {"_id": "s2", "_version": int64(1), "_deleted": false, "tags": []string{"a", "y"}},
	}
	mem.mu.Unlock()

	collapsedSQL1 := "SELECT `_id`, `_version`, `_source`, `_score`, `_total_hits` FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY `grp_any` ORDER BY `_id` ASC) AS `_collapse_rn` FROM (SELECT *, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`t_tsid` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_scored`) `_collapsed` WHERE `_collapse_rn` = 1 ORDER BY `__tsid` ASC LIMIT 10 OFFSET 0"
	hits1, err := mem.QueryHits(ctx, collapsedSQL1)
	if err != nil {
		t.Fatalf("QueryHits __tsid + collapse []any failed: %v", err)
	}
	if len(hits1) != 3 {
		t.Fatalf("expected 3 collapsed hits from t_tsid (d1 & d2 collapse on 'a'), got %d", len(hits1))
	}

	// Also test direct ORDER BY `__tsid` DESC and collapse with []string
	hitsSQL2 := "SELECT `_id`, `_version`, `_source`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`t_tsid` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `__tsid` DESC LIMIT 10 OFFSET 0"
	hits2, err := mem.QueryHits(ctx, hitsSQL2)
	if err != nil || len(hits2) != 4 {
		t.Fatalf("QueryHits __tsid DESC: err=%v len=%d", err, len(hits2))
	}
	collapsedSQL3 := "SELECT `_id`, `_version`, `_source`, `_score`, `_total_hits` FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY `tags` ORDER BY `_id` ASC) AS `_collapse_rn` FROM (SELECT *, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`t_coll_str` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_scored`) `_collapsed` WHERE `_collapse_rn` = 1 ORDER BY `_id` ASC LIMIT 10 OFFSET 0"
	hits3, err := mem.QueryHits(ctx, collapsedSQL3)
	if err != nil || len(hits3) != 1 {
		t.Fatalf("QueryHits collapse []string: err=%v len=%d", err, len(hits3))
	}
}

func TestRound78CovHandler_Round61CRUDIndices_HealthMappingDeleteScrollSubobjectsTSDB(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. handleClusterHealthR61Admin wildcard filtering (lines 700-709)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ch_open", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ch_closed", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ch_closed/_close", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/.r78_ch_hidden", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)

	mustStatusR78H(t, srv, http.MethodGet, "/_cluster/health/r78_ch_*?expand_wildcards=none", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodGet, "/_cluster/health/r78_ch_*?expand_wildcards=open", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodGet, "/_cluster/health/*r78_ch_*?expand_wildcards=all", "", http.StatusOK, nil)

	// 2. handleGetMappingsWithTypesR61CRUD expand_wildcards=none & allow_no_indices=false (lines 1747-1758)
	mustStatusR78H(t, srv, http.MethodGet, "/r78_ch_*/_mapping?expand_wildcards=none&allow_no_indices=false", "", http.StatusNotFound, nil)
	recHeadMap := httptest.NewRecorder()
	reqHeadMap := httptest.NewRequest(http.MethodHead, "/r78_ch_*/_mapping?expand_wildcards=none&allow_no_indices=false", nil)
	reqHeadMap.SetPathValue("index", "r78_ch_*")
	srv.handleGetMappingsWithTypesR61CRUD(recHeadMap, reqHeadMap, false)
	if recHeadMap.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD _mapping expand_wildcards=none, got %d", recHeadMap.Code)
	}
	recAllowNo := httptest.NewRecorder()
	reqAllowNo := httptest.NewRequest(http.MethodGet, "/r78_ch_*/_mapping?expand_wildcards=none&allow_no_indices=true", nil)
	reqAllowNo.SetPathValue("index", "r78_ch_*")
	srv.handleGetMappingsWithTypesR61CRUD(recAllowNo, reqAllowNo, false)
	if recAllowNo.Code != http.StatusOK {
		t.Fatalf("expected 200 on direct handleGetMappingsWithTypesR61CRUD expand_wildcards=none&allow_no_indices=true, got %d: %s", recAllowNo.Code, recAllowNo.Body.String())
	}

	// 3. handleDeleteIndexR61CRUD /*?allow_no_indices=false and matching * (lines 2388-2400)
	srvEmpty, _ := newTestServer()
	mustStatusR78H(t, srvEmpty, http.MethodDelete, "/*?allow_no_indices=false", "", http.StatusNotFound, nil)
	mustStatusR78H(t, srvEmpty, http.MethodPut, "/r78_del_one", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srvEmpty, http.MethodDelete, "/*?allow_no_indices=false", "", http.StatusOK, nil)

	// 4. executeStatefulScrollR61CRUD expired/cleared session (lines 3873-3885)
	st := getOrCreateServerStateR61CRUD(srv)
	expiredScrollID := "r78_expired_scroll_token"
	st.mu.Lock()
	st.scrollSessions[expiredScrollID] = &scrollSessionStateR61CRUD{
		Index:       "r78_ch_open",
		Tokens:      []string{expiredScrollID},
		ExpiresAtMs: time.Now().UnixMilli() - 5000,
	}
	st.mu.Unlock()
	mustStatusR78H(t, srv, http.MethodPost, "/_search/scroll",
		fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, expiredScrollID), http.StatusNotFound, nil)

	// 5. docObjHasUnmappedFieldR71 with subobjects: false (lines 4225-4236)
	subFalse := false
	idxSub := schema.CompileIndexSchema("db", "r78_sub_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Type:       "object",
				Subobjects: &subFalse,
			},
			"obj.known": {
				Type: "keyword",
			},
		},
	})
	if docObjHasUnmappedFieldR71(idxSub, "", map[string]any{"obj": map[string]any{"known": "ok"}}, 0) {
		t.Fatalf("expected mapped flatPath obj.known not to report unmapped")
	}
	if !docObjHasUnmappedFieldR71(idxSub, "", map[string]any{"obj": map[string]any{"unmapped_sub": "x"}}, 0) {
		t.Fatalf("expected unmapped flatPath obj.unmapped_sub to report unmapped")
	}

	// 6. ensureWritableIndexSchemaWithDocsErrR61CRUD TSDB + array promotion (lines 4600-4607)
	mustStatusR78H(t, srv, http.MethodPut, "/_index_template/r78_ts_arr_tpl", `{
		"index_patterns": ["r78_ts_arr_*"],
		"template": {
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"tags": {"type": "keyword"}
			}}
		}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_ts_arr_1/_doc?refresh=true",
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","tags":["a","b"]}`, http.StatusCreated, nil)

	// 7. handlePutMappingR61CRUD edge errors (runtime shadowing, alias validation, synthetic source, TSDB routing forbidden)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_pm_tsdb", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {
			"@timestamp": {"type": "date"},
			"host": {"type": "keyword", "time_series_dimension": true},
			"metric_val": {"type": "long", "time_series_metric": "gauge"}
		}}
	}`, http.StatusOK, nil)
	// Routing forbidden in PUT _mapping on TSDB
	mustStatusR78H(t, srv, http.MethodPut, "/r78_pm_tsdb/_mapping", `{"_routing":{"required":true}}`, http.StatusBadRequest, nil)
	// Runtime field shadowing TSDB field
	mustStatusR78H(t, srv, http.MethodPut, "/r78_pm_tsdb/_mapping", `{
		"runtime": {"host": {"type": "keyword", "script": {"source": "emit('x')"}}}
	}`, http.StatusBadRequest, nil)
	// Invalid alias target in PUT _mapping
	mustStatusR78H(t, srv, http.MethodPut, "/r78_pm_plain", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_pm_plain/_mapping", `{"properties":{"bad_alias":{"type":"alias","path":"nonexistent"}}}`, http.StatusBadRequest, nil)
	// Invalid synthetic source mapping
	mustStatusR78H(t, srv, http.MethodPut, "/r78_pm_plain/_mapping", `{"_source":{"mode":"invalid_mode"}}`, http.StatusBadRequest, nil)
}

func TestRound78CovHandler_FeaturesAndAdmin_SLMSnapshotRerouteTransformFieldCaps(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. handleSLMAction: _execute_retention, status, start, stop, stats, method errors (round49_features.go:3254-3320)
	mustStatusR78H(t, srv, http.MethodGet, "/_slm/_execute_retention", "", http.StatusMethodNotAllowed, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/_slm/_execute_retention", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/_slm/stop", "", http.StatusOK, nil)
	stRes := mustStatusR78H(t, srv, http.MethodGet, "/_slm/status", "", http.StatusOK, nil)
	if stRes["operation_mode"] != "STOPPED" {
		t.Fatalf("expected STOPPED after _slm/stop, got %+v", stRes)
	}
	mustStatusR78H(t, srv, http.MethodPost, "/_slm/start", "", http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/_slm/stats", "", http.StatusMethodNotAllowed, nil)
	statsRes := mustStatusR78H(t, srv, http.MethodGet, "/_slm/stats", "", http.StatusOK, nil)
	if rr, _ := toFloat64(statsRes["retention_runs"]); rr < 1 {
		t.Fatalf("expected retention_runs >= 1, got %+v", statsRes)
	}

	// 2. handleSnapshotRepo HEAD _all empty -> 404, non-empty -> 200 with Content-Length (round49_features.go:1240-1249)
	recSnapEmpty := doReqR78H(t, srv, http.MethodHead, "/_snapshot/_all", "", nil)
	if recSnapEmpty.Code != http.StatusNotFound {
		t.Fatalf("HEAD /_snapshot/_all empty: status=%d, want 404", recSnapEmpty.Code)
	}
	mustStatusR78H(t, srv, http.MethodPut, "/_snapshot/r78_repo", `{"type":"fs","settings":{"location":"/tmp/r78_repo"}}`, http.StatusOK, nil)
	recSnapOK := doReqR78H(t, srv, http.MethodHead, "/_snapshot/_all", "", nil)
	if recSnapOK.Code != http.StatusOK || recSnapOK.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD /_snapshot/_all non-empty: status=%d cl=%q", recSnapOK.Code, recSnapOK.Header().Get("Content-Length"))
	}

	// 3. executeRerouteProcessorRound58 missing default field with ignore_missing=false (round58_features.go:3523-3531)
	if _, err := executeRerouteProcessorRound58(map[string]any{"msg": "hi"}, map[string]any{"ignore_missing": false}); err == nil {
		t.Fatalf("expected error when ignore_missing=false and data_stream.dataset missing")
	}

	// 4. compareAnyDocValues & computeTransformMetricAgg (round58_features.go:3889-3920, 4240-4425)
	if cmp := compareAnyDocValues(10, 20); cmp >= 0 {
		t.Fatalf("compareAnyDocValues(10, 20) = %d, want < 0", cmp)
	}
	if cmp := compareAnyDocValues(20, 10); cmp <= 0 {
		t.Fatalf("compareAnyDocValues(20, 10) = %d, want > 0", cmp)
	}
	if cmp := compareAnyDocValues(10, 10); cmp != 0 {
		t.Fatalf("compareAnyDocValues(10, 10) = %d, want 0", cmp)
	}
	tDocs := []map[string]any{
		{"ts": "2026-06-02T00:00:00Z", "num": 10.0, "tag": "b"},
		{"ts": "2026-06-01T00:00:00Z", "num": 5.0, "tag": "a"},
		{"ts": nil, "num": 20.0, "tag": "c"},
	}
	if got := computeTransformMetricAgg(tDocs, map[string]any{"min": map[string]any{"field": "ts"}}, map[string]bool{"ts": true}); got != "2026-06-01T00:00:00.000Z" {
		t.Fatalf("min date = %v", got)
	}
	if got := computeTransformMetricAgg(tDocs, map[string]any{"min": map[string]any{"field": "num"}}); got != 5.0 {
		t.Fatalf("min num = %v", got)
	}
	if got := computeTransformMetricAgg(tDocs, map[string]any{"stats": map[string]any{"field": "num"}}); got == nil {
		t.Fatalf("expected stats map")
	}
	th := computeTransformMetricAgg(tDocs, map[string]any{"top_hits": map[string]any{"size": 10}})
	if arr, ok := th.([]any); !ok || len(arr) != 3 {
		t.Fatalf("top_hits size=10 clamped to 3 docs, got %+v", th)
	}

	// 5. collectSourceDocsWithRuntimeForJob (round58_features.go:3643-3665) via transform with runtime_mappings
	mustStatusR78H(t, srv, http.MethodPut, "/r78_xf_src", `{"mappings":{"properties":{"v":{"type":"long"},"k":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_xf_src/_doc/1?refresh=true", `{"k":"g1","v":10}`, http.StatusCreated, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_xf_src/_doc/2?refresh=true", `{"k":"g1","v":20}`, http.StatusCreated, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/_transform/r78_xf_rt", `{
		"source": {
			"index": ["r78_xf_src"],
			"runtime_mappings": {
				"v_double": {"type": "long", "script": {"source": "emit(doc['v'].value * 2)"}}
			}
		},
		"pivot": {
			"group_by": {"k": {"terms": {"field": "k"}}},
			"aggregations": {"sum_vd": {"sum": {"field": "v_double"}}}
		},
		"dest": {"index": "r78_xf_dest"}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/_transform/r78_xf_rt/_start", "", http.StatusOK, nil)

	// 6. buildNodesStatsIndicesSectionRound61 searchGroups["_all"] fallback (round61_admin_cat_stats.go:2508-2516)
	mustStatusR78H(t, srv, http.MethodPost, "/_search?stats=r78_all_grp", `{"query":{"match_all":{}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodGet, "/_nodes/stats/indices?groups=*", "", http.StatusOK, nil)

	// 7. handleFieldCapsRound61: alias field (3888-3894), non-indexed backing index / dynamic fields (3761-3775), FLS filter (3643-3645)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_fc_idx", `{
		"mappings": {
			"dynamic": true,
			"properties": {
				"base_kw": {"type": "keyword"},
				"alias_kw": {"type": "alias", "path": "base_kw"},
				"secret_f": {"type": "keyword"}
			}
		}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/_index_template/r78_fc_ds_tpl", `{
		"index_patterns": ["r78_fc_ds*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "text"}}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/_data_stream/r78_fc_ds", "", http.StatusOK, nil)
	srv.mu.Lock()
	srv.securityRoles["r78_fc_fls_role"] = map[string]any{
		"indices": []any{map[string]any{
			"names":      []string{"r78_fc_idx"},
			"privileges": []string{"read"},
			"field_security": map[string]any{
				"grant":  []string{"base_kw", "alias_kw"},
				"except": []string{"secret_f"},
			},
		}},
	}
	srv.mu.Unlock()
	fcPrincipal := &securityPrincipalR67{username: "r78_fc_u", roles: []string{"r78_fc_fls_role"}, authType: "basic"}
	fcRes := mustStatusR78H(t, srv, http.MethodGet, "/r78_fc_idx/_field_caps?fields=*", "", http.StatusOK, fcPrincipal)
	fcFields, _ := fcRes["fields"].(map[string]any)
	if _, ok := fcFields["alias_kw"]; !ok {
		t.Fatalf("expected alias_kw in _field_caps, got %+v", fcFields)
	}
	if _, ok := fcFields["secret_f"]; ok {
		t.Fatalf("expected secret_f excluded by FLS in _field_caps, got %+v", fcFields)
	}
	// Trigger !ok in s.indices[idxName] for a data stream backing index in handleFieldCapsRound61
	srv.mu.Lock()
	dsMeta := srv.dataStreams["r78_fc_ds"]
	if dsMeta != nil {
		if idxs, ok := dsMeta["indices"].([]map[string]any); ok && len(idxs) > 0 {
			if bn, _ := idxs[0]["index_name"].(string); bn != "" {
				delete(srv.indices, bn)
			}
		}
	}
	srv.mu.Unlock()
	mustStatusR78H(t, srv, http.MethodGet, "/r78_fc_ds/_field_caps?fields=*&include_unmapped=true", "", http.StatusOK, nil)
}

func TestRound78CovHandler_SearchAggsAndIndexResolution(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. handleDorisExplain error branches (search_exec.go:641-662)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_exp_idx", `{
		"mappings": {"properties": {"tag": {"type": "keyword"}, "sug": {"type": "completion"}, "query": {"type": "percolator"}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_exp_idx/_doris/explain",
		`{"collapse":{"field":"tag","inner_hits":{"name":"ih","collapse":{"field":"tag","inner_hits":{"name":"ih2"}}}}}`, http.StatusBadRequest, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_exp_idx/_doris/explain",
		`{"collapse":{"field":"tag","collapse":{"field":"tag"}}}`, http.StatusBadRequest, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_exp_idx/_doris/explain",
		`{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":2}},"size":10}`, http.StatusBadRequest, nil)
	mustStatusR78H(t, srv, http.MethodPost, "/r78_exp_idx/_doris/explain",
		`{"query":{"term":{"tag":123}},"unknown_bad":`, http.StatusBadRequest, nil)

	// 2. evaluateSearchSuggest with map{"input": string | []any} (search_exec.go:5133-5142)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_sug_idx", `{
		"mappings": {"properties": {"sug_s": {"type": "completion"}, "sug_a": {"type": "completion"}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_sug_idx/_doc/1?refresh=true",
		`{"sug_s":{"input":"alpha_one"},"sug_a":{"input":["alpha_two","beta_three"]}}`, http.StatusCreated, nil)
	sugRes := mustStatusR78H(t, srv, http.MethodPost, "/r78_sug_idx/_search", `{
		"suggest": {
			"s1": {"prefix": "alp", "completion": {"field": "sug_s"}},
			"s2": {"prefix": "alp", "completion": {"field": "sug_a"}}
		}
	}`, http.StatusOK, nil)
	if _, ok := sugRes["suggest"].(map[string]any); !ok {
		t.Fatalf("expected suggest block in response, got %+v", sugRes)
	}

	// 3. buildESResponseWithSchemasAndBudgetR67 single-doc percolate slot matched_queries (search_exec.go:5694-5705)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_perc_idx", `{
		"mappings": {"properties": {"query": {"type": "percolator"}, "tag": {"type": "keyword"}}}
	}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_perc_idx/_doc/p1?refresh=true", `{
		"query": {"bool": {"must": [{"term": {"tag": "hit", "_name": "r78_named"}}]}}
	}`, http.StatusCreated, nil)
	percRes := mustStatusR78H(t, srv, http.MethodPost, "/r78_perc_idx/_search", `{
		"query": {"percolate": {"field": "query", "document": {"tag": "hit"}}}
	}`, http.StatusOK, nil)
	hitsOuter, _ := percRes["hits"].(map[string]any)
	hitsArr, _ := hitsOuter["hits"].([]any)
	if len(hitsArr) != 1 {
		t.Fatalf("expected 1 percolate hit, got %+v", percRes)
	}
	hit0, _ := hitsArr[0].(map[string]any)
	fields0, _ := hit0["fields"].(map[string]any)
	if _, ok := fields0["_percolator_document_slot_0_matched_queries"]; !ok {
		t.Fatalf("expected _percolator_document_slot_0_matched_queries in fields, got %+v", hit0)
	}

	// 4. aggs_response.go: compareCompositeSourceValWithSchema (1341-1351) + attachSubAggsToBucketIndexedWithSchemaR72 (subIdx == nil fallback)
	if cmp := compareCompositeSourceValWithSchema("10.5", float64(20.5), esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil); cmp <= 0 {
		t.Fatalf("expected > 0 for desc 10.5 vs 20.5, got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(float64(20.5), "10.5", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}, nil); cmp <= 0 {
		t.Fatalf("expected > 0 for asc 20.5 vs 10.5, got %d", cmp)
	}
	keyedFalse := false
	subAggs := map[string]esast.AggSpec{
		"st":  {Stats: &esast.MetricAggSpec{Field: "v"}},
		"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "v", Percents: []float64{50}, Keyed: &keyedFalse}},
		"box": {Boxplot: &esast.MetricAggSpec{Field: "v"}},
		"pr":  {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "v", Values: []float64{10}, Keyed: &keyedFalse}},
		"ss":  {StringStats: &esast.MetricAggSpec{Field: "s"}},
	}
	bucketsByAgg := map[string][]AggRow{
		"p.st._stats_count":        {{BucketKey: "pk", DocCount: 2}},
		"p.st._stats_sum":          {{BucketKey: "pk", Value: 15}},
		"p.st._stats_min":          {{BucketKey: "pk", Value: 5}},
		"p.st._stats_max":          {{BucketKey: "pk", Value: 10}},
		"p.st._stats_avg":          {{BucketKey: "pk", Value: 7.5}},
		"p.pct.50.0":               {{BucketKey: "pk", Value: 7.5, Weight: 1}},
		"p.box.0.0":                {{BucketKey: "pk", Value: 5, Weight: 1}},
		"p.box.25.0":               {{BucketKey: "pk", Value: 6, Weight: 1}},
		"p.box.50.0":               {{BucketKey: "pk", Value: 7.5, Weight: 1}},
		"p.box.75.0":               {{BucketKey: "pk", Value: 9, Weight: 1}},
		"p.box.100.0":              {{BucketKey: "pk", Value: 10, Weight: 1}},
		"p.pr.10.0":                {{BucketKey: "pk", Value: 100, Weight: 1}},
		"p.ss._sstats_count":       {{BucketKey: "pk", DocCount: 2}},
		"p.ss._sstats_min":         {{BucketKey: "pk", Value: 3}},
		"p.ss._sstats_max":         {{BucketKey: "pk", Value: 5}},
		"p.ss._sstats_avg":         {{BucketKey: "pk", Value: 4}},
		"p.ss._sstats_entropy":     {{BucketKey: "pk", Value: 1.5}},
		"p.ss._sstats_total_chars": {{BucketKey: "pk", DocCount: 8}},
		"p.ss._sstats_dist:a":      {{BucketKey: "pk", DocCount: 3}},
	}
	bMap := map[string]any{"key": "pk", "doc_count": int64(2)}
	attachSubAggsToBucketIndexedWithSchemaR72("p", bMap, "p", "pk", subAggs, bucketsByAgg, nil, nil, nil)
	if _, ok := bMap["ss"].(map[string]any); !ok {
		t.Fatalf("expected string_stats attached, got %+v", bMap)
	}

	// 5. index_resolution.go: resolveTargetIndicesWithOptionsOnce (lines 283-296, 369-374)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ir_a", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustStatusR78H(t, srv, http.MethodPut, "/r78_ir_b", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)
	srv.mu.Lock()
	srv.dataStreams["r78_ir_ds"] = map[string]any{
		"name": "r78_ir_ds",
		"indices": []any{
			map[string]any{"index_name": ".ds-r78_ir_ds-000001"},
		},
	}
	srv.mu.Unlock()
	resIR := srv.resolveTargetIndices("r78_ir_a,r78_ir_b,-r78_ir_a")
	if len(resIR) != 1 || resIR[0] != "r78_ir_b" {
		t.Fatalf("expected [r78_ir_b], got %v", resIR)
	}
	resAll := srv.resolveTargetIndices("*,r78_ir_a")
	foundDSBacking := false
	for _, n := range resAll {
		if n == ".ds-r78_ir_ds-000001" {
			foundDSBacking = true
		}
	}
	if !foundDSBacking {
		t.Fatalf("expected .ds-r78_ir_ds-000001 from []any dataStreams.indices, got %v", resAll)
	}
}

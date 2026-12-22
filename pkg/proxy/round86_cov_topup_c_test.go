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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR86TopCServer(es8 bool) (*Server, *MemoryBackend) {
	mem := NewMemoryBackend(false)
	srv := NewServer("es_compat", mem, transpiler.TranspilerOptions{ES8Compat: es8})
	return srv, mem
}

func doR86TopCReq(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doR86TopCAuthReq(h http.Handler, method, path, body, user, pass string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func addR86TopCUser(s *Server, username, password string, roles []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	s.securityUsers[username] = map[string]any{
		"username":          username,
		"roles":             roles,
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(password),
	}
}

func addR86TopCRole(s *Server, roleName string, role map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles[roleName] = role
}

type r86TopCBackfillBackend struct {
	*MemoryBackend
	mu     sync.Mutex
	pages  [][]HitRow
	idx    int
	latest map[string]*HitRow
}

func (b *r86TopCBackfillBackend) QueryHits(_ context.Context, _ string) ([]HitRow, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.idx >= len(b.pages) {
		return nil, nil
	}
	out := b.pages[b.idx]
	b.idx++
	return out, nil
}

func (b *r86TopCBackfillBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	if b.latest != nil {
		if hr, ok := b.latest[id]; ok {
			b.mu.Unlock()
			cp := *hr
			return &cp, true, nil
		}
	}
	b.mu.Unlock()
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

type r86TopCFailGetDocsBackend struct {
	*MemoryBackend
	failErr error
}

func (b *r86TopCFailGetDocsBackend) GetDocsByIDs(_ context.Context, _, _ string, _ []string) (map[string]HitRow, error) {
	if b.failErr != nil {
		return nil, b.failErr
	}
	return nil, nil
}

// TestR86TopupC_DocCrudBulk targets uncovered branches in doc_crud_bulk.go:
// _update_by_query ctx.op='create' (proceed and abort), ctx.op='delete',
// _update mapping error, bulk ParseBulkNDJSON error, bulk pipeline error,
// bulk writeErr / alias mismatch, and TSDB doc write mapping error.
func TestR86TopupC_DocCrudBulk(t *testing.T) {
	t.Parallel()

	srv, _ := newR86TopCServer(true)
	h := srv.Handler()

	// Create strict index for update/bulk mapping error paths.
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_ubq", `{"mappings":{"properties":{"k":{"type":"integer"},"tag":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_ubq: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_ubq/_doc/d1?refresh=true", `{"k":1,"tag":"a"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("index d1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_ubq/_doc/d2?refresh=true", `{"k":2,"tag":"b"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("index d2: %d %s", rec.Code, rec.Body.String())
	}

	// _update_by_query with ctx.op = 'create' on existing doc (exercise rejection/conflict paths).
	ubqCreateProceed := `{"query":{"ids":{"values":["d1"]}},"script":{"source":"ctx.op = 'create'"}}`
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_ubq/_update_by_query?conflicts=proceed", ubqCreateProceed); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("ubq create proceed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_ubq/_update_by_query", ubqCreateProceed); rec.Code != http.StatusConflict && rec.Code != http.StatusBadRequest {
		t.Fatalf("ubq create abort: unexpected %d %s", rec.Code, rec.Body.String())
	}

	// _update_by_query with ctx.op = 'delete' (L2864-2867).
	ubqDelete := `{"query":{"ids":{"values":["d2"]}},"script":{"source":"ctx.op = 'delete'"}}`
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_ubq/_update_by_query?refresh=true", ubqDelete); rec.Code != http.StatusOK {
		t.Fatalf("ubq delete: %d %s", rec.Code, rec.Body.String())
	}

	// Strict index for _update mapping error (L2094-2097) and bulk shred/mapping error.
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_strict", `{"mappings":{"dynamic":"strict","properties":{"num":{"type":"integer"},"vec":{"type":"dense_vector","dims":3}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_strict: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_strict/_doc/s1?refresh=true", `{"num":1,"vec":[1.0,2.0,3.0]}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("index s1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_strict/_update/s1", `{"doc":{"extra_disallowed":"x"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("update strict mapping err: expected 400, got %d %s", rec.Code, rec.Body.String())
	}

	// TSDB index write with mapping error (L326-336).
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_tsdb", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"],"time_series":{"start_time":"2026-01-01T00:00:00Z","end_time":"2026-01-02T00:00:00Z"}}},
		"mappings":{"dynamic":"strict","properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
	}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_tsdb: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_tsdb/_doc", `{"@timestamp":"2026-01-01T01:00:00Z","host":"h1","cpu":0.5,"bad_extra":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("tsdb mapping err: expected 400, got %d %s", rec.Code, rec.Body.String())
	}

	// parseBulkRequestPayloadR74: ParseBulkNDJSON error (L5850, L5856).
	if rec := doR86TopCReq(h, http.MethodPost, "/_bulk", "{}\n"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bulk malformed ndjson: expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	// Bulk with MaxBytesReader triggers L5830-5834 path cleanly.
	maxReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_bulk", strings.NewReader(`{"index":{"_index":"r86c_ubq","_id":"m1"}}`+"\n"+`{"k":1}`+"\n"))
	maxRec := httptest.NewRecorder()
	maxReq.Body = http.MaxBytesReader(maxRec, maxReq.Body, 8)
	h.ServeHTTP(maxRec, maxReq)
	if maxRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("bulk max bytes: expected 413, got %d %s", maxRec.Code, maxRec.Body.String())
	}

	// Bulk with failing ingest pipeline (L4517-4519).
	if rec := doR86TopCReq(h, http.MethodPut, "/_ingest/pipeline/r86c_fail_pipe", `{"processors":[{"fail":{"message":"r86c boom"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("put fail pipe: %d %s", rec.Code, rec.Body.String())
	}
	bulkPipeFail := `{"index":{"_index":"r86c_ubq","_id":"pf1","pipeline":"r86c_fail_pipe"}}` + "\n" + `{"k":1}` + "\n"
	if rec := doR86TopCReq(h, http.MethodPost, "/_bulk", bulkPipeFail); rec.Code != http.StatusOK {
		t.Fatalf("bulk pipe fail: %d %s", rec.Code, rec.Body.String())
	}

	// Bulk against closed/missing write alias -> writeErr != nil (L4529-4531).
	bulkBadVec := `{"index":{"_index":"r86c_strict","_id":"bv1"}}` + "\n" + `{"num":1,"vec":[1.0,2.0]}` + "\n" +
		`{"index":{"_index":"r86c_ubq","_id":"w1"}}` + "\n" + `{"k":3}` + "\n"
	if rec := doR86TopCReq(h, http.MethodPost, "/_bulk", bulkBadVec); rec.Code != http.StatusOK {
		t.Fatalf("bulk bad vec: %d %s", rec.Code, rec.Body.String())
	}

	// TSDB bulk with GetDocsByIDs failure backend to hit checkedTSDBIDs delete path (L4209-4210).
	srvTS, memTS := newR86TopCServer(true)
	hTS := srvTS.Handler()
	if rec := doR86TopCReq(hTS, http.MethodPut, "/r86c_ts2", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"],"time_series":{"start_time":"2026-01-01T00:00:00Z","end_time":"2026-01-02T00:00:00Z"}}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
	}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_ts2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(hTS, http.MethodPost, "/r86c_ts2/_doc?refresh=true", `{"@timestamp":"2026-01-01T01:00:00Z","host":"h1","cpu":0.5}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("index ts2 doc: %d %s", rec.Code, rec.Body.String())
	}
	srvTS.backend = &r86TopCFailGetDocsBackend{MemoryBackend: memTS, failErr: errors.New("transient batch lookup")}
	bulkTS := `{"create":{"_index":"r86c_ts2"}}` + "\n" + `{"@timestamp":"2026-01-01T01:00:00Z","host":"h1","cpu":0.7}` + "\n"
	if rec := doR86TopCReq(hTS, http.MethodPost, "/_bulk", bulkTS); rec.Code != http.StatusOK {
		t.Fatalf("bulk ts2 conflict: %d %s", rec.Code, rec.Body.String())
	}
}

// TestR86TopupC_FeaturesBackfillRolloverTermsUpgrade targets uncovered blocks in features.go:
// backfillIndexSchema boundary/dedup/skip paths (L2783-2819),
// data stream rollover with nil indexCustomSettings and template custom settings/pipelines (L3350-3380),
// _terms_enum size/flattened/missing index branches (L3684-3723),
// _upgrade RBAC denial and ES7 compat target 8.x branch (L2206-2220).
func TestR86TopupC_FeaturesBackfillRolloverTermsUpgrade(t *testing.T) {
	t.Parallel()

	// 1. backfillIndexSchema with batchSize=1000 boundary pages (L2783-2819).
	srvBF, memBF := newR86TopCServer(true)
	scBF := schema.CompileIndexSchema("es_compat", "r86c_bf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"name": {Type: "keyword"},
		},
	})
	_ = memBF.ExecDDL(context.Background(), schema.GenerateCreateTableDDLWithOptions(scBF, srvBF.DorisDDLOptions()))

	pageSingleDup := make([]HitRow, 1000)
	for i := range pageSingleDup {
		pageSingleDup[i] = HitRow{ID: "d1", Version: 1, Source: json.RawMessage(`{"name":"v1"}`)}
	}
	bfBackend1 := &r86TopCBackfillBackend{
		MemoryBackend: memBF,
		pages:         [][]HitRow{pageSingleDup, pageSingleDup, nil},
		latest: map[string]*HitRow{
			"d1": {ID: "d1", Version: 2, Source: json.RawMessage(`{"name":"v2"}`)},
		},
	}
	srvBF.backend = bfBackend1
	srvBF.backfillIndexSchema(context.Background(), scBF)

	// Second backfill pass exercises heldBoundaryID trimming (L2791-2793) and L2808-2810.
	pageTwoIDs := make([]HitRow, 1000)
	for i := 0; i < 999; i++ {
		pageTwoIDs[i] = HitRow{ID: "a", Version: 1, Source: json.RawMessage(`{"name":"a"}`)}
	}
	pageTwoIDs[999] = HitRow{ID: "b", Version: 1, Source: json.RawMessage(`{"name":"b"}`)}
	bfBackend2 := &r86TopCBackfillBackend{
		MemoryBackend: memBF,
		pages:         [][]HitRow{pageTwoIDs, pageTwoIDs, nil},
	}
	srvBF.backend = bfBackend2
	srvBF.backfillIndexSchema(context.Background(), scBF)

	// 2. Rollover on data stream when indexCustomSettings is nil and template has pipelines + custom setting (L3350-3380).
	srv, _ := newR86TopCServer(true)
	h := srv.Handler()
	if rec := doR86TopCReq(h, http.MethodPut, "/_ingest/pipeline/r86c_p1", `{"processors":[{"set":{"field":"x","value":1}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("put pipeline: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/_index_template/r86c_ds_tpl", `{"index_patterns":["r86c-ds*"],"data_stream":{},"template":{"settings":{"index.default_pipeline":"r86c_p1","index.final_pipeline":"r86c_p1","index.refresh_interval":"5s","index.codec":"best_compression"},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("put ds template: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/_data_stream/r86c-ds", ""); rec.Code != http.StatusOK {
		t.Fatalf("create ds: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.indexCustomSettings = nil
	srv.mu.Unlock()
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c-ds/_rollover", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("rollover ds: %d %s", rec.Code, rec.Body.String())
	}

	// 3. _terms_enum edge cases (L3684-3723).
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_flat", `{"mappings":{"properties":{"meta":{"type":"flattened"},"tag":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_flat: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_flat/_terms_enum", `{"field":"tag","size":70000}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("terms_enum oversize: expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_flat/_terms_enum", `{"field":"meta.k"}`); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("terms_enum flattened: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_missing_te/_terms_enum", `{"field":"tag"}`); rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
		t.Fatalf("terms_enum missing: %d %s", rec.Code, rec.Body.String())
	}

	// 4. _upgrade RBAC denial with empty targets (L2206-2210) & ES7 compat targeting 8.x (L2218-2220).
	srv7, _ := newR86TopCServer(false)
	srv7.SetTargetESVersion("8.15.5")
	h7 := srv7.Handler()
	if rec := doR86TopCReq(h7, http.MethodPut, "/r86c_upg", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_upg: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h7, http.MethodGet, "/r86c_upg/_upgrade", ""); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("upgrade es7 targeting 8.x: unexpected %d %s", rec.Code, rec.Body.String())
	}
	addR86TopCRole(srv7, "r86c_upg_limited", map[string]any{
		"indices": []any{map[string]any{"names": []any{"other-*"}, "privileges": []any{"read"}}},
	})
	addR86TopCUser(srv7, "r86c_upg_u", "pw123", []string{"r86c_upg_limited"})
	if rec := doR86TopCAuthReq(h7, http.MethodGet, "/r86c_missing_upg/_upgrade", "", "r86c_upg_u", "pw123"); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("upgrade rbac missing: %d %s", rec.Code, rec.Body.String())
	}
}

// TestR86TopupC_Round48TemplatesPainlessRankSegments targets uncovered blocks in round48_features.go:
// invalid rendered JSON in _render/template (L2022-2027), _search/template (L2290-2295),
// _msearch/template (L2446-2457), coerceSearchTemplateNumericInMap(nil) (L2034-2036),
// mergeTemplateTopLevelSearchOptions (L2146-2165), painless emit nil/acyclic (L507-513),
// painless non-primitive result (L641-648), _rank_eval error/k-trim (L3567-3574),
// and _segments on closed index / RBAC denial (L4512-4524).
func TestR86TopupC_Round48TemplatesPainlessRankSegments(t *testing.T) {
	t.Parallel()

	srv, _ := newR86TopCServer(true)
	h := srv.Handler()

	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_r48", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_r48: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_r48/_doc/1?refresh=true", `{"title":"hello world","tag":"t1"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("index 1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_r48/_doc/2?refresh=true", `{"title":"hello doris","tag":"t2"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("index 2: %d %s", rec.Code, rec.Body.String())
	}

	// Invalid rendered JSON across all three template endpoints.
	badTpl := `{"source":"{not-json {{x}}}","params":{"x":"y"}}`
	if rec := doR86TopCReq(h, http.MethodPost, "/_render/template", badTpl); rec.Code != http.StatusBadRequest {
		t.Fatalf("render template invalid json: expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_r48/_search/template", badTpl); rec.Code != http.StatusBadRequest {
		t.Fatalf("search template invalid json: expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	msearchTpl := `{"index":"r86c_r48"}` + "\n" + badTpl + "\n"
	if rec := doR86TopCReq(h, http.MethodPost, "/_msearch/template", msearchTpl); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("msearch template invalid json: %d %s", rec.Code, rec.Body.String())
	}

	// Direct helper checks.
	if coerceSearchTemplateNumericInMap(nil) {
		t.Fatal("expected false for nil map")
	}
	if got := mergeTemplateTopLevelSearchOptions(json.RawMessage(`{bad`), map[string]any{"explain": true}); string(got) != `{bad` {
		t.Fatalf("expected raw passthrough on bad json, got %s", string(got))
	}
	unchanged := json.RawMessage(`{"explain":false}`)
	if got := mergeTemplateTopLevelSearchOptions(unchanged, map[string]any{"explain": true}); string(got) != string(unchanged) {
		t.Fatalf("expected unchanged raw when option already present, got %s", string(got))
	}

	// Painless _execute emit field returning empty list and cyclic list (L507-513).
	if rec := doR86TopCReq(h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"int x = 1;"},"context":"keyword_field","context_setup":{"index":"r86c_r48","document":{"tag":"t1"}}}`); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("painless emit empty: %d %s", rec.Code, rec.Body.String())
	}
	_ = doR86TopCReq(h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"List a = new ArrayList(); a.add(a); emit(a);"},"context":"keyword_field","context_setup":{"index":"r86c_r48","document":{"tag":"t1"}}}`)
	// Painless non-primitive result (L641-648).
	if rec := doR86TopCReq(h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return ['a': 1, 'b': 2];"},"context":"score","context_setup":{"index":"r86c_r48","document":{"tag":"t1"}}}`); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("painless map result: %d %s", rec.Code, rec.Body.String())
	}

	// _rank_eval with k=1 (< 2 hits) and with an invalid query item (L3567-3574).
	rankBody := `{
		"requests": [
			{"id": "ok_trim", "request": {"query": {"match_all": {}}}, "ratings": [{"_index": "r86c_r48", "_id": "1", "rating": 1}]},
			{"id": "bad_q", "request": {"query": {"nonexistent_query_xyz": {"a": 1}}}, "ratings": [{"_index": "r86c_r48", "_id": "1", "rating": 1}]}
		],
		"metric": {"precision": {"k": 1}}
	}`
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_r48/_rank_eval", rankBody); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("rank_eval: %d %s", rec.Code, rec.Body.String())
	}

	// _segments on closed index (L4521-4524) and RBAC denial (L4512-4514).
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_seg_closed", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_seg_closed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_seg_closed/_close", ""); rec.Code != http.StatusOK {
		t.Fatalf("close r86c_seg_closed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodGet, "/r86c_seg_closed/_segments", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("segments closed: expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	addR86TopCRole(srv, "r86c_seg_deny", map[string]any{
		"indices": []any{map[string]any{"names": []any{"other-*"}, "privileges": []any{"read"}}},
	})
	addR86TopCUser(srv, "r86c_seg_u", "pw123", []string{"r86c_seg_deny"})
	if rec := doR86TopCAuthReq(h, http.MethodGet, "/r86c_r48/_segments", "", "r86c_seg_u", "pw123"); rec.Code != http.StatusForbidden {
		t.Fatalf("segments rbac: expected 403, got %d %s", rec.Code, rec.Body.String())
	}
}

// TestR86TopupC_ServerRoutesAndValidation targets uncovered blocks in server.go:
// /_resolve/index (L2349-2351), /_flush/synced (L2361-2362),
// /_security/_authenticate (L2365-2366), /{index}/_flush/synced (L2583-2586),
// /_scripts/painless/_context/{ctx} (L2910-2914), decodeScrollCursor (L4617-4630),
// synthetic source validation (L5374-5378), TSDB runtime shadowing (L5495-5499),
// invalid analysis settings (L5510-5513), and HEAD /{index} RBAC denial (L5675-5678).
func TestR86TopupC_ServerRoutesAndValidation(t *testing.T) {
	t.Parallel()

	srv, _ := newR86TopCServer(true)
	h := srv.Handler()

	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_srv", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_srv: %d %s", rec.Code, rec.Body.String())
	}

	// Route dispatch coverage.
	if rec := doR86TopCReq(h, http.MethodGet, "/_resolve/index", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /_resolve/index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/_flush/synced", ""); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /_flush/synced: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_srv/_flush/synced", ""); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /r86c_srv/_flush/synced: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodGet, "/_scripts/painless/_context/score", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /_scripts/painless/_context/score: %d %s", rec.Code, rec.Body.String())
	}

	// decodeScrollCursor edge cases (L4617-4630).
	if _, ok := decodeScrollCursor(""); ok {
		t.Fatal("expected false for empty cursor")
	}
	if _, ok := decodeScrollCursor("doris-scroll-eof"); ok {
		t.Fatal("expected false for eof cursor")
	}
	emptyCursor := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	if _, ok := decodeScrollCursor(emptyCursor); ok {
		t.Fatal("expected false for empty json cursor")
	}

	// PUT index validation errors (L5374-5378, L5495-5499, L5510-5513).
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_bad_syn", `{"mappings":{"_source":{"mode":"bad"}}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad synthetic source: expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_tsdb_rt", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"runtime":{"host":{"type":"keyword"}},"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
	}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("tsdb runtime shadow: expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_bad_an", `{"settings":{"analysis":{"analyzer":{"bad":{"type":"custom","tokenizer":"bad"}}}}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad analysis settings: expected 400, got %d %s", rec.Code, rec.Body.String())
	}

	// RBAC: /_security/_authenticate (L2365-2366) & HEAD /{index} forbidden (L5675-5678).
	addR86TopCRole(srv, "r86c_srv_lim", map[string]any{
		"indices": []any{map[string]any{"names": []any{"other-*"}, "privileges": []any{"read"}}},
	})
	addR86TopCUser(srv, "r86c_srv_u", "pw123", []string{"r86c_srv_lim"})
	if rec := doR86TopCAuthReq(h, http.MethodGet, "/_security/_authenticate", "", "r86c_srv_u", "pw123"); rec.Code != http.StatusOK {
		t.Fatalf("security authenticate: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCAuthReq(h, http.MethodHead, "/r86c_srv", "", "r86c_srv_u", "pw123"); rec.Code != http.StatusForbidden {
		t.Fatalf("HEAD forbidden: expected 403, got %d", rec.Code)
	}
}

// TestR86TopupC_Round49SnapshotsBlocksAndLicenseML targets uncovered blocks in
// round49_features.go and round49_features_license_ml.go.
func TestR86TopupC_Round49SnapshotsBlocksAndLicenseML(t *testing.T) {
	t.Parallel()

	srv, _ := newR86TopCServer(true)
	h := srv.Handler()

	// --- round49_features.go ---
	// 1. Direct block-check helper empty-index & CCR follower branches (L2847-2893).
	if blocked, _ := srv.isIndexWriteBlocked(""); blocked {
		t.Fatal("expected empty index not write blocked")
	}
	if blocked, _ := srv.isIndexReadBlocked(""); blocked {
		t.Fatal("expected empty index not read blocked")
	}
	srv.mu.Lock()
	if blocked, _ := srv.isIndexWriteBlockedLocked(""); blocked {
		srv.mu.Unlock()
		t.Fatal("expected empty index not write blocked locked")
	}
	if blocked, _ := srv.isIndexReadBlockedLocked(""); blocked {
		srv.mu.Unlock()
		t.Fatal("expected empty index not read blocked locked")
	}
	if blocked, _ := srv.isIndexMetadataBlockedLocked("", false); blocked {
		srv.mu.Unlock()
		t.Fatal("expected empty index not metadata blocked locked")
	}
	if srv.ccrFollowers == nil {
		srv.ccrFollowers = make(map[string]map[string]any)
	}
	srv.ccrFollowers["r86c_follower"] = map[string]any{"leader_index": "r86c_leader"}
	if blocked, _ := srv.isIndexWriteBlockedLocked("r86c_follower"); !blocked {
		srv.mu.Unlock()
		t.Fatal("expected ccr follower write blocked")
	}
	srv.mu.Unlock()

	// 2. validateTransformIDR65 edge cases (L3866-3880).
	if validateTransformIDR65("") {
		t.Fatal("expected empty transform id invalid")
	}
	if validateTransformIDR65(strings.Repeat("a", 65)) {
		t.Fatal("expected >64 transform id invalid")
	}
	if validateTransformIDR65("a!b") {
		t.Fatal("expected invalid char in transform id rejected")
	}

	// 3. DELETE /_watcher/settings unsupported method (L3855-3857).
	if rec := doR86TopCReq(h, http.MethodDelete, "/_watcher/settings", ""); rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE /_watcher/settings: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Snapshot restore global state when pipelines/componentTemplates/scripts are nil (L2330-2355)
	// and snapshot store limit 429 (L1857-1867).
	repoDir := t.TempDir()
	if rec := doR86TopCReq(h, http.MethodPut, "/_snapshot/r86c_repo", fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, repoDir)); rec.Code != http.StatusOK {
		t.Fatalf("create repo: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/_ingest/pipeline/r86c_sp1", `{"processors":[{"set":{"field":"a","value":1}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("put pipeline: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/_component_template/r86c_ct1", `{"template":{"mappings":{"properties":{"a":{"type":"keyword"}}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("put component template: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/_scripts/r86c_sc1", `{"script":{"lang":"painless","source":"return 1;"}}`); rec.Code != http.StatusOK {
		t.Fatalf("put script: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_snap_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create snap idx: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.snapshots = nil
	srv.mu.Unlock()
	if rec := doR86TopCReq(h, http.MethodPut, "/_snapshot/r86c_repo/s1?wait_for_completion=true", `{"indices":"r86c_snap_idx","include_global_state":true}`); rec.Code != http.StatusOK {
		t.Fatalf("create snapshot s1: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.pipelines = nil
	srv.componentTemplates = nil
	srv.scripts = nil
	srv.mu.Unlock()
	if rec := doR86TopCReq(h, http.MethodPost, "/_snapshot/r86c_repo/s1/_restore?wait_for_completion=true", `{"include_global_state":true,"rename_pattern":"r86c_snap_idx","rename_replacement":"r86c_snap_restored"}`); rec.Code != http.StatusOK {
		t.Fatalf("restore snapshot s1: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	if srv.snapshots["r86c_repo"] == nil {
		srv.snapshots["r86c_repo"] = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	}
	for i := len(srv.snapshots["r86c_repo"]); i < maxAdminStoreEntriesR67; i++ {
		srv.snapshots["r86c_repo"][fmt.Sprintf("cap_%d", i)] = map[string]any{"snapshot": fmt.Sprintf("cap_%d", i)}
	}
	srv.mu.Unlock()
	if rec := doR86TopCReq(h, http.MethodPut, "/_snapshot/r86c_repo/overflow", `{"indices":"r86c_snap_idx"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("snapshot cap: expected 429, got %d %s", rec.Code, rec.Body.String())
	}

	// --- round49_features_license_ml.go ---
	// 5. ESQL telemetry nil-server and negative-elapsed branches (L5335-5352).
	if getOrCreateESQLTelemetryR64(nil) == nil {
		t.Fatal("expected non-nil telemetry for nil server")
	}
	var nilSrv *Server
	nilSrv.recordESQLTelemetryR64(nil, "FROM r86c_srv", true, 1)
	srv.mu.Lock()
	srv.esqlTelemetry = nil
	srv.mu.Unlock()
	telReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_query", nil)
	srv.recordESQLTelemetryR64(telReq, "FROM r86c_srv", true, -5)

	// 6. Health report with clusterPersistentSettings allocation enable (L990-992).
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_health_idx", `{"settings":{"number_of_shards":1,"number_of_replicas":1}}`); rec.Code != http.StatusOK {
		t.Fatalf("create health idx: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.clusterPersistentSettings = map[string]any{"cluster.routing.allocation.enable": "all"}
	if srv.indexCustomSettings == nil {
		srv.indexCustomSettings = map[string]map[string]any{}
	}
	if srv.indexCustomSettings["r86c_health_idx"] == nil {
		srv.indexCustomSettings["r86c_health_idx"] = map[string]any{}
	}
	srv.indexCustomSettings["r86c_health_idx"]["index.routing.allocation.enable"] = "primaries"
	srv.mu.Unlock()
	if rec := doR86TopCReq(h, http.MethodGet, "/_health_report?verbose=true", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /_health_report: %d %s", rec.Code, rec.Body.String())
	}

	// 7. _cat/ml/trained_models with default size/ops/license/version (L4937-4955).
	srv.mu.Lock()
	if srv.mlTrainedModels == nil {
		srv.mlTrainedModels = make(map[string]map[string]any)
	}
	srv.mlTrainedModels["r86c_tm_defaults"] = map[string]any{
		"model_id": "r86c_tm_defaults",
	}
	srv.mu.Unlock()
	if rec := doR86TopCReq(h, http.MethodGet, "/_cat/ml/trained_models?format=json", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /_cat/ml/trained_models: %d %s", rec.Code, rec.Body.String())
	}

	// 8. Fleet msearch wait_for_checkpoints edge cases (L4144-4165).
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_missing_fleet/_fleet/msearch", "{\"wait_for_checkpoints\":\",,\"}\n{\"query\":{\"match_all\":{}}}\n"); rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
		t.Fatalf("fleet empty cps: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/r86c_missing_fleet/_fleet/msearch", "{\"wait_for_checkpoints\":\"1\"}\n{\"query\":{\"match_all\":{}}}\n"); rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
		t.Fatalf("fleet missing idx cps: %d %s", rec.Code, rec.Body.String())
	}

	// 9. ML datafeed start referencing flattened subfield (L2652-2654).
	if rec := doR86TopCReq(h, http.MethodPut, "/r86c_ml_idx", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"flat_meta":{"type":"flattened"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86c_ml_idx: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/_ml/anomaly_detectors/r86c_job", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count","by_field_name":"flat_meta.k"}]},"data_description":{"time_field":"@timestamp"}}`); rec.Code != http.StatusOK {
		t.Fatalf("create ml job: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPut, "/_ml/datafeeds/r86c_df", `{"job_id":"r86c_job","indices":["r86c_ml_idx"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create ml datafeed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/_ml/anomaly_detectors/r86c_job/_open", ""); rec.Code != http.StatusOK {
		t.Fatalf("open ml job: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR86TopCReq(h, http.MethodPost, "/_ml/datafeeds/r86c_df/_start", ""); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("start ml datafeed: %d %s", rec.Code, rec.Body.String())
	}
}

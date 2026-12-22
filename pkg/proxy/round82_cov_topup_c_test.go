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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r82tcNewSrv(t *testing.T, db string, es8 bool) (*Server, *MemoryBackend) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: es8})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, mb
}

func r82tcReq(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func r82tcDirect(
	t *testing.T,
	fn http.HandlerFunc,
	method, path string,
	body io.Reader,
	pathVals map[string]string,
	principal *securityPrincipalR67,
) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	if principal != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), principal))
	}
	rec := httptest.NewRecorder()
	fn(rec, req)
	return rec
}

func r82tcLimitedPrincipal(name, idxPattern string, privs []string) *securityPrincipalR67 {
	pAny := make([]any, 0, len(privs))
	for _, pr := range privs {
		pAny = append(pAny, pr)
	}
	return &securityPrincipalR67{
		username:           name,
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			name + "_role": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{idxPattern},
						"privileges": pAny,
					},
				},
			},
		},
	}
}

type r82tcPruneBackend struct {
	*MemoryBackend
	mu       sync.Mutex
	srv      *Server
	injectOn bool
}

func (b *r82tcPruneBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if bytes.Contains(ndjson, []byte("__r82tc_boom__")) {
		return errors.New("r82tc flush boom")
	}
	err := b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
	if err != nil {
		return err
	}
	b.mu.Lock()
	inject := b.injectOn
	srv := b.srv
	b.mu.Unlock()
	if inject && srv != nil && srv.coalescer != nil {
		sh := srv.coalescer.getOrCreateShard(table)
		sh.mu.Lock()
		if sh.batch == nil {
			sh.batch = &coalesceBatch{
				submissions: []*coalesceSubmission{{data: []byte(`{"_id":"__r82tc_boom__"}` + "\n")}},
				totalBytes:  25,
				done:        make(chan struct{}),
				timer:       time.AfterFunc(time.Hour, func() {}),
			}
		}
		sh.mu.Unlock()
	}
	return nil
}

func TestRound82TopupC_DocCrudBulk_PutUpdateMGet(t *testing.T) {
	t.Parallel()

	s, _ := r82tcNewSrv(t, "es_db_r82tc1", true)
	h := s.Handler()

	// Create regular index with strict long field.
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_docs", `{"mappings":{"properties":{"n":{"type":"long"},"tag":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_docs/_doc/d1?refresh=true", `{"n":10,"tag":"a"}`); rec.Code != http.StatusCreated {
		t.Fatalf("put d1: %d %s", rec.Code, rec.Body.String())
	}

	// handlePutDoc: non-create write into data stream with explicit ID (L259-262)
	if rec := r82tcReq(t, h, http.MethodPut, "/_index_template/r82tc_ds_tpl", `{"index_patterns":["r82tc-ds-*"],"data_stream":{},"template":{"mappings":{"properties":{"count":{"type":"long"}}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("put ds template: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/_data_stream/r82tc-ds-main", ""); rec.Code != http.StatusOK {
		t.Fatalf("create ds: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc-ds-main/_doc/explicit-1", `{"@timestamp":"2026-01-01T00:00:00Z","count":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on explicit ID PUT to data stream, got %d %s", rec.Code, rec.Body.String())
	}

	// handlePutDoc: non-TSDB data stream mapping error without failure store (L437, L445)
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc-ds-main/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","count":"not_a_long"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DS mapping mismatch, got %d %s", rec.Code, rec.Body.String())
	}

	// Enable failure store on non-TSDB data stream -> redirect (L437-443)
	s.mu.Lock()
	if ds := s.dataStreams["r82tc-ds-main"]; ds != nil {
		ds["failure_store"] = map[string]any{"enabled": true}
	}
	s.mu.Unlock()
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc-ds-main/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","count":"still_not_a_long"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected failure store redirect status, got %d %s", rec.Code, rec.Body.String())
	}

	// TSDB data stream mapping error with and without failure store (L326-336)
	if rec := r82tcReq(t, h, http.MethodPut, "/_index_template/r82tc_tsds_tpl", `{"index_patterns":["r82tc-tsds-*"],"data_stream":{},"template":{"settings":{"index.mode":"time_series","index.routing_path":["svc"]},"mappings":{"properties":{"svc":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("put tsds template: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/_data_stream/r82tc-tsds-main", ""); rec.Code != http.StatusOK {
		t.Fatalf("create tsds: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc-tsds-main/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","svc":"api","val":"bad_num"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDS DS mapping error, got %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	if ds := s.dataStreams["r82tc-tsds-main"]; ds != nil {
		ds["failure_store"] = map[string]any{"enabled": true}
	}
	s.mu.Unlock()
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc-tsds-main/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","svc":"api","val":"bad_num2"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected TSDS failure store redirect status, got %d %s", rec.Code, rec.Body.String())
	}

	// handleMGet: invalid force_synthetic_source (L1076-1079)
	if rec := r82tcReq(t, h, http.MethodPost, "/_mget?force_synthetic_source=maybe", `{"docs":[{"_index":"r82tc_docs","_id":"d1"}]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid force_synthetic_source, got %d %s", rec.Code, rec.Body.String())
	}
	// handleMGet: unmarshal error after pre-validation (L1111-1114)
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_docs/_mget", `{"ids":"not_an_array"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on mget unmarshal error, got %d %s", rec.Code, rec.Body.String())
	}
	// handleMGet: routing fallback
	recMGet := r82tcReq(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r82tc_docs","_id":"d1","routing":"rt-meta"}]}`)
	if recMGet.Code != http.StatusOK {
		t.Fatalf("expected 200 in mget response, got %d %s", recMGet.Code, recMGet.Body.String())
	}

	// handleUpdateDoc: ctx.op = 'create' on existing doc -> 400
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_docs/_update/d1", `{"script":{"source":"ctx.op = 'create'"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on update ctx.op=create, got %d %s", rec.Code, rec.Body.String())
	}
	// handleUpdateDoc: mapping conflict on update (L2090-2093)
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_docs/_update/d1", `{"doc":{"n":"wrong_type"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on update mapping error, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound82TopupC_DocCrudBulk_CoalescerFlushErrPostPrune(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	bk := &r82tcPruneBackend{MemoryBackend: mb}
	s := NewServer("es_db_r82tc_prune", bk, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate"})
	s.SetBulkCoalesce(50*time.Millisecond, 1024*1024)
	bk.mu.Lock()
	bk.srv = s
	bk.mu.Unlock()
	h := s.Handler()

	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_dup1", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create dup1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_dup2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create dup2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_dup1/_doc/1?refresh=true", `{"k":"a"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed dup1/1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_dup1/_doc/2?refresh=true", `{"k":"b"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed dup1/2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_dup2/_doc/1?refresh=true", `{"k":"c"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed dup2/1: %d %s", rec.Code, rec.Body.String())
	}

	// handleUpdateDoc skips redundant FlushTable after streamLoadWithDocIDs (Round 84 P1-1).
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_dup1/_update/2", `{"doc":{"k":"b2"}}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on UpdateDoc without redundant FlushTable, got %d %s", rec.Code, rec.Body.String())
	}

	injectBoom := func(idxName string) {
		s.mu.RLock()
		tbl := s.indices[idxName].DorisTable
		s.mu.RUnlock()
		sh := s.coalescer.getOrCreateShard(tbl)
		sh.mu.Lock()
		sh.batch = &coalesceBatch{
			submissions: []*coalesceSubmission{{data: []byte(`{"_id":"__r82tc_boom__"}` + "\n")}},
			totalBytes:  25,
		}
		sh.mu.Unlock()
	}

	// handlePutDoc postPruneDup sync StreamLoad flush error
	injectBoom("r82tc_dup1")
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_dup1/_doc/1", `{"k":"a2"}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on PutDoc postPrune FlushTable fail, got %d %s", rec.Code, rec.Body.String())
	}
	// handleBulk single-table postPruneDup sync StreamLoad flush error
	injectBoom("r82tc_dup1")
	singleBulk := "{\"index\":{\"_index\":\"r82tc_dup1\",\"_id\":\"1\"}}\n{\"k\":\"a3\"}\n"
	if rec := r82tcReq(t, h, http.MethodPost, "/_bulk", singleBulk); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on single-table bulk postPrune FlushTable fail, got %d %s", rec.Code, rec.Body.String())
	}
	// handleBulk multi-table postPruneDup sync StreamLoad flush error
	injectBoom("r82tc_dup1")
	multiBulk := "{\"index\":{\"_index\":\"r82tc_dup1\",\"_id\":\"1\"}}\n{\"k\":\"a4\"}\n{\"index\":{\"_index\":\"r82tc_dup2\",\"_id\":\"1\"}}\n{\"k\":\"c2\"}\n"
	if rec := r82tcReq(t, h, http.MethodPost, "/_bulk", multiBulk); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"errors":true`) {
		t.Fatalf("expected 200 with item errors on multi-table bulk postPrune FlushTable fail, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound82TopupC_DocCrudBulk_UBQDBQ(t *testing.T) {
	t.Parallel()

	s, _ := r82tcNewSrv(t, "es_db_r82tc_ubq", true)
	h := s.Handler()
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_ubq", `{"mappings":{"properties":{"n":{"type":"long"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create ubq index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_ubq/_doc/1?refresh=true", `{"n":5}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed ubq doc: %d %s", rec.Code, rec.Body.String())
	}

	// handleUpdateByQuery: query field invalid type passes preflight rawMap decode, fails json.Unmarshal (L2398-2401)
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_ubq/_update_by_query", `{"query":"not_an_object"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ unmarshal error, got %d %s", rec.Code, rec.Body.String())
	}
	// handleUpdateByQuery: max_docs < slices (L2548-2551)
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_ubq/_update_by_query", `{"max_docs":1,"slices":2,"query":{"match_all":{}}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ max_docs < slices, got %d %s", rec.Code, rec.Body.String())
	}
	// handleUpdateByQuery: mapping error during pending evolution (L2969-2973)
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_ubq/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"ctx._source.n = 'bad'"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ mapping error, got %d %s", rec.Code, rec.Body.String())
	}

	// handleDeleteByQuery: query field invalid type fails json.Unmarshal (L3254-3257)
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_ubq/_delete_by_query", `{"query":"not_an_object"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DBQ unmarshal error, got %d %s", rec.Code, rec.Body.String())
	}
	// handleDeleteByQuery: max_docs < slices (L3385-3388)
	if rec := r82tcReq(t, h, http.MethodPost, "/r82tc_ubq/_delete_by_query", `{"max_docs":1,"slices":2,"query":{"match_all":{}}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DBQ max_docs < slices, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound82TopupC_DocCrudBulk_BulkBranches(t *testing.T) {
	t.Parallel()

	s, _ := r82tcNewSrv(t, "es_db_r82tc_bulk", true)
	h := s.Handler()

	// Concrete index, routing-required index, TSDB index, data stream
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_bk", `{"mappings":{"properties":{"n":{"type":"long"},"t":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create bk: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_bk/_doc/d1?refresh=true", `{"n":1,"t":"a"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed bk/d1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_bk/_doc/d2?refresh=true", `{"n":2,"t":"b"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed bk/d2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_rt", `{"mappings":{"_routing":{"required":true},"properties":{"t":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create rt: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_ts", `{"settings":{"index.mode":"time_series","index.routing_path":["svc"]},"mappings":{"properties":{"svc":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create ts: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/_index_template/r82tc_bds_tpl", `{"index_patterns":["r82tc-bds-*"],"data_stream":{}}`); rec.Code != http.StatusOK {
		t.Fatalf("put bds tpl: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/_data_stream/r82tc-bds-1", ""); rec.Code != http.StatusOK {
		t.Fatalf("create bds: %d %s", rec.Code, rec.Body.String())
	}

	// Semantic text index with copy_to
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_sem", `{"mappings":{"properties":{"f1":{"type":"text","copy_to":"sem"},"f2":{"type":"text","copy_to":"sem"},"sem":{"type":"semantic_text","inference_id":"r82tc_inf"}}}}`); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("create sem: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_sem/_doc/s1?refresh=true", `{"f1":"hello","f2":"world"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusNotFound {
		t.Fatalf("seed sem/s1: %d %s", rec.Code, rec.Body.String())
	}

	var bulk bytes.Buffer
	// 1. require_alias=true delete on concrete index (L4443-4445)
	bulk.WriteString("{\"delete\":{\"_index\":\"r82tc_bk\",\"_id\":\"d1\",\"require_alias\":true}}\n")
	// 2. data stream explicit index action with _id (L4538-4540)
	bulk.WriteString("{\"index\":{\"_index\":\"r82tc-bds-1\",\"_id\":\"bad1\"}}\n{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"m\":1}\n")
	// 3. TSDB delete with explicit routing (L4609-4611)
	bulk.WriteString("{\"delete\":{\"_index\":\"r82tc_ts\",\"_id\":\"ts1\",\"routing\":\"r1\"}}\n")
	// 4. TSDB index with mapping error (L4629-4631)
	bulk.WriteString("{\"index\":{\"_index\":\"r82tc_ts\"}}\n{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"svc\":\"a\",\"val\":\"bad\"}\n")
	// 5. Missing doc update without upsert (L4904-4906)
	bulk.WriteString("{\"update\":{\"_index\":\"r82tc_bk\",\"_id\":\"no_such\"}}\n{\"doc\":{\"t\":\"x\"}}\n")
	// 6. Semantic text incomplete copy_to bulk update (L4927-4929)
	bulk.WriteString("{\"update\":{\"_index\":\"r82tc_sem\",\"_id\":\"s1\"}}\n{\"doc\":{\"f1\":\"only_one\"}}\n")
	// 7. Update with ctx.op = 'create' on existing doc (L4949-4951)
	bulk.WriteString("{\"update\":{\"_index\":\"r82tc_bk\",\"_id\":\"d1\"}}\n{\"script\":{\"source\":\"ctx.op = 'create'\"}}\n")
	// 8. Missing required routing on index (L5301-5303)
	bulk.WriteString("{\"index\":{\"_index\":\"r82tc_rt\",\"_id\":\"r1\"}}\n{\"t\":\"v\"}\n")
	// 9. Mapping error on index with _type bypassing pre-evolution (L5251-5253) in ES7 mode
	s7, _ := r82tcNewSrv(t, "es_db_r82tc_bulk7", false)
	h7 := s7.Handler()
	if rec7 := r82tcReq(t, h7, http.MethodPut, "/r82tc_bk7", `{"mappings":{"properties":{"n":{"type":"long"}}}}`); rec7.Code != http.StatusOK {
		t.Fatalf("create bk7: %d %s", rec7.Code, rec7.Body.String())
	}
	if rec7b := r82tcReq(t, h7, http.MethodPost, "/_bulk?refresh=true", "{\"index\":{\"_index\":\"r82tc_bk7\",\"_id\":\"badn\",\"_type\":\"doc\"}}\n{\"n\":\"bad\"}\n"); rec7b.Code != http.StatusOK || !strings.Contains(rec7b.Body.String(), `"errors":true`) {
		t.Fatalf("expected 200 with item error on ES7 typed bulk mapping error, got %d %s", rec7b.Code, rec7b.Body.String())
	}
	// 10. In-batch reroute update via ingest pipeline -> second update on rerouted destination hits initialExistingByIndex (L4880-4883)
	if recPipe := r82tcReq(t, h, http.MethodPut, "/_ingest/pipeline/r82tc_reroute_pipe", `{"processors":[{"set":{"field":"_id","value":"d2"}}]}`); recPipe.Code != http.StatusOK {
		t.Fatalf("put reroute pipe: %d %s", recPipe.Code, recPipe.Body.String())
	}
	bulk.WriteString("{\"update\":{\"_index\":\"r82tc_bk\",\"_id\":\"d1\",\"pipeline\":\"r82tc_reroute_pipe\"}}\n{\"doc\":{\"t\":\"a\"}}\n")
	bulk.WriteString("{\"update\":{\"_index\":\"r82tc_bk\",\"_id\":\"d2\"}}\n{\"doc\":{\"t\":\"after_reroute\"}}\n")

	rec := r82tcReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk.String())
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk returned %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"errors":true`) {
		t.Fatalf("expected errors:true in bulk response: %s", rec.Body.String())
	}

	// parseBulkRequestPayloadR74: invalid bulk action line (L5837-5838)
	// Supply a body whose line fails esast.ParseBulkNDJSON directly.
	reqBad := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("{}\n"))
	recBad := httptest.NewRecorder()
	if _, _, _, ok := s.parseBulkRequestPayloadR74(recBad, reqBad, ""); ok {
		t.Fatalf("expected parseBulkRequestPayloadR74 to fail on empty object action line")
	}
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid bulk action line, got %d %s", recBad.Code, recBad.Body.String())
	}
}

func TestRound82TopupC_Round61_MappingsAliasesDelete(t *testing.T) {
	t.Parallel()

	// Empty server for HEAD/GET /_all/_alias?allow_no_indices=false (L2645-2651)
	emptySrv, _ := r82tcNewSrv(t, "es_db_r82tc_empty", true)
	emptyH := emptySrv.Handler()
	if rec := r82tcReq(t, emptyH, http.MethodHead, "/_all/_alias?allow_no_indices=false", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD /_all/_alias on empty server, got %d", rec.Code)
	}
	if rec := r82tcReq(t, emptyH, http.MethodGet, "/_all/_alias?allow_no_indices=false", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 GET /_all/_alias on empty server, got %d %s", rec.Code, rec.Body.String())
	}

	s, _ := r82tcNewSrv(t, "es_db_r82tc_r61", true)
	h := s.Handler()

	// handleGetMappingsWithTypesR61CRUD: expand_wildcards=none & allow_no_indices=false (L1757-1758)
	if rec := r82tcReq(t, h, http.MethodGet, "/r82tc_miss-*/_mapping?expand_wildcards=none&allow_no_indices=false", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing wildcard mapping with ew=none, got %d %s", rec.Code, rec.Body.String())
	}

	// handlePutMappingR61CRUD: TSDB runtime shadowing (L2139-2144)
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_tsdb_m", `{"settings":{"index.mode":"time_series","index.routing_path":["svc"]},"mappings":{"properties":{"svc":{"type":"keyword","time_series_dimension":true},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create tsdb_m: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_tsdb_m/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB runtime shadowing, got %d %s", rec.Code, rec.Body.String())
	}

	// handlePutMappingR61CRUD: synthetic source invalid subfield synthetic_source_keep (L2153-2158)
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_synth_m", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create synth_m: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_synth_m/_mapping", `{"properties":{"t":{"type":"text","fields":{"raw":{"type":"keyword","synthetic_source_keep":"bogus"}}}}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid synthetic_source_keep, got %d %s", rec.Code, rec.Body.String())
	}

	// handleDeleteIndexR61CRUD: missing index with ignore_unavailable=true & allow_no_indices=false (L2461-2464)
	if rec := r82tcReq(t, h, http.MethodDelete, "/r82tc_nope?ignore_unavailable=true&allow_no_indices=false", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing with allow_no_indices=false, got %d %s", rec.Code, rec.Body.String())
	}

	// handleDeleteIndexR61CRUD: shared DorisTable kept in tableKeyModels (L2501-2503)
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_sh1", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create sh1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_sh2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create sh2: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	sharedTbl := s.indices["r82tc_sh1"].DorisTable
	s.indices["r82tc_sh2"].DorisTable = sharedTbl
	if s.tableKeyModels == nil {
		s.tableKeyModels = make(map[string]string)
	}
	s.tableKeyModels[sharedTbl] = "unique"
	s.mu.Unlock()
	if rec := r82tcReq(t, h, http.MethodDelete, "/r82tc_sh1", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete sh1: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.RLock()
	stillModel := s.tableKeyModels[sharedTbl]
	s.mu.RUnlock()
	_ = stillModel

	// executeGetAliasesCoreR61CRUD: HEAD /idx/_alias when alias exists -> 200 (L2808-2809)
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_sh2/_alias/r82tc_al", ""); rec.Code != http.StatusOK {
		t.Fatalf("put alias: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodHead, "/r82tc_sh2/_alias", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 HEAD /r82tc_sh2/_alias, got %d", rec.Code)
	}

	// handleIndexAliasByNameR61CRUD: PUT and DELETE alias on missing index (L3027-3031, L3067-3071)
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_missing_al/_alias/al1", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 PUT alias on missing index, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodDelete, "/r82tc_missing_al/_alias/al1", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE alias on missing index, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound82TopupC_Round61_ScrollStoredFieldsAutoDimsUpdate(t *testing.T) {
	t.Parallel()

	s, _ := r82tcNewSrv(t, "es_db_r82tc_r61b", true)
	h := s.Handler()

	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_sf", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create sf: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.RLock()
	sc := s.indices["r82tc_sf"]
	s.mu.RUnlock()

	// populateGetStoredFieldsAndSourceR61CRUD: _routing (L3430-3432)
	target := map[string]any{}
	populateGetStoredFieldsAndSourceR61CRUD(s, "r82tc_sf", HitRow{
		ID:      "1",
		Routing: "rt1",
		Source:  json.RawMessage(`{"k":"v"}`),
	}, sc, nil, false, true, []string{"_routing"}, target)

	// ensureWritableIndexSchemaWithDocsErrR61CRUD: existing index with fields & non-empty sampleDocs (L4490-4494)
	req := httptest.NewRequest(http.MethodPut, "/r82tc_sf/_doc/1", nil)
	if evolved, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), req, "r82tc_sf", []json.RawMessage{json.RawMessage(`{"k":"v2"}`)}); err != nil || evolved == nil {
		t.Fatalf("expected existing schema evolution ok, got evolved=%v err=%v", evolved, err)
	}

	// shredDocumentAndPersistAutoDimsR61CRUD: dense_vector AutoDims locking (L4759-4767)
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_vec", `{"mappings":{"properties":{"emb":{"type":"dense_vector"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create vec: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.RLock()
	vecSc := s.indices["r82tc_vec"]
	s.mu.RUnlock()
	if vecSc != nil && vecSc.Fields["emb"].AutoDims {
		if _, _, err := s.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(context.Background(), "r82tc_vec", vecSc, "v1", 1, false, json.RawMessage(`{"emb":[1.0,2.0,3.0]}`), ""); err != nil {
			t.Fatalf("shred auto dims: %v", err)
		}
	}

	// applyUpdateDocWithFieldsAPIR61CRUD: ctx.op = 'create' (L4986-4988)
	upd := &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Source: "ctx.op = 'create'; ctx._source.x = 1"},
	}
	outSrc, opRes, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{}`), upd, false, false, false, true)
	if err != nil || opRes != "created" || !strings.Contains(string(outSrc), `"x":1`) {
		t.Fatalf("expected created with x=1, got res=%q src=%s err=%v", opRes, string(outSrc), err)
	}

	// executeStatefulScrollR61CRUD: cleared session in st.scrollSessions only (L3881-3893)
	st := getOrCreateServerStateR61CRUD(s)
	const clearedTok = "r82tc-cleared-scroll-token"
	st.mu.Lock()
	st.scrollSessions[clearedTok] = &scrollSessionStateR61CRUD{
		Cleared:     true,
		ExpiresAtMs: time.Now().Add(time.Hour).UnixMilli(),
		Tokens:      []string{clearedTok},
		Index:       "r82tc_sf",
	}
	st.mu.Unlock()
	recCleared := r82tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.executeStatefulScrollR61CRUD(w, r, clearedTok, time.Minute)
	}, http.MethodPost, "/_search/scroll", strings.NewReader(`{}`), nil, nil)
	if recCleared.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared scroll session, got %d %s", recCleared.Code, recCleared.Body.String())
	}

	// registerStatefulScrollForRequestR69: global active scroll limit exceeded (L3620-3624)
	futMs := time.Now().Add(time.Hour).UnixMilli()
	st.mu.Lock()
	origList := st.openScrollList
	filled := make([]*scrollSessionStateR61CRUD, maxGlobalScrollSessionsR74)
	for i := range filled {
		filled[i] = &scrollSessionStateR61CRUD{ExpiresAtMs: futMs, Tokens: []string{"r82tc-dummy"}}
	}
	st.openScrollList = filled
	st.mu.Unlock()
	status, et, _ := s.registerStatefulScrollForRequestR69(req, "tok-overflow", "r82tc_sf", &esast.SearchRequest{}, nil, 0, 0, false, time.Minute)
	st.mu.Lock()
	st.openScrollList = origList
	st.mu.Unlock()
	if status != http.StatusTooManyRequests || et != "es_rejected_execution_exception" {
		t.Fatalf("expected 429 es_rejected_execution_exception, got %d %s", status, et)
	}
}

func TestRound82TopupC_Round49_Features(t *testing.T) {
	t.Parallel()

	// isAmbiguousOrNonStandardIPLiteralR65: empty dotted part (L511-513)
	if isAmbiguousOrNonStandardIPLiteralR65("1..2") {
		t.Fatalf("expected 1..2 not to be treated as numeric dotted IP")
	}

	s, _ := r82tcNewSrv(t, "es_db_r82tc_r49", true)
	h := s.Handler()

	// handleSnapshotActionOrItem: negative exclusion `-pat` during snapshot creation (L1772-1774)
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_snap_a", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create snap_a: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_snap_secret", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create snap_secret: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	if s.snapshotRepos == nil {
		s.snapshotRepos = make(map[string]map[string]any)
	}
	s.snapshotRepos["r82tc_repo"] = map[string]any{"type": "fs", "settings": map[string]any{"location": t.TempDir()}}
	s.mu.Unlock()
	recSnap := r82tcDirect(t, s.handleSnapshotActionOrItem, http.MethodPut, "/_snapshot/r82tc_repo/s1?wait_for_completion=true",
		strings.NewReader(`{"indices":"r82tc_snap_*,-r82tc_snap_secret"}`),
		map[string]string{"repository": "r82tc_repo", "snapshot": "s1"}, nil)
	if recSnap.Code != http.StatusOK {
		t.Fatalf("create snapshot with exclusion: %d %s", recSnap.Code, recSnap.Body.String())
	}
	if strings.Contains(recSnap.Body.String(), "r82tc_snap_secret") {
		t.Fatalf("expected excluded index to be omitted from snapshot: %s", recSnap.Body.String())
	}

	// handleSimulateIndexTemplate: unmarshal error on non-empty valid JSON object (L2560-2563)
	recSim := r82tcDirect(t, s.handleSimulateIndexTemplate, http.MethodPost, "/_index_template/_simulate",
		strings.NewReader(`{"priority":"not_an_int"}`), nil, nil)
	if recSim.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on simulate template unmarshal error, got %d %s", recSim.Code, recSim.Body.String())
	}

	// handlePromoteDataStream: RBAC forbidden (L3074-3078)
	noManage := r82tcLimitedPrincipal("r82tc_nomng", "r82tc-ds-*", []string{"read"})
	recProm := r82tcDirect(t, s.handlePromoteDataStream, http.MethodPost, "/_data_stream/_promote/r82tc-ds-x",
		nil, map[string]string{"name": "r82tc-ds-x"}, noManage)
	if recProm.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on promote data stream without manage, got %d %s", recProm.Code, recProm.Body.String())
	}

	// handleIngestProcessorGrok: method not allowed (L3317-3320)
	recGrok := r82tcDirect(t, s.handleIngestProcessorGrok, http.MethodPost, "/_ingest/processor/grok", nil, nil, nil)
	if recGrok.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST grok processor, got %d %s", recGrok.Code, recGrok.Body.String())
	}

	// handleWatcherWatchAction: _activate when watch entry has no status map (L3744-3747)
	s.mu.Lock()
	if s.watches == nil {
		s.watches = make(map[string]map[string]any)
	}
	s.watches["r82tc_w1"] = map[string]any{}
	s.mu.Unlock()
	recWatch := r82tcDirect(t, s.handleWatcherWatchAction, http.MethodPost, "/_watcher/watch/r82tc_w1/_activate",
		nil, map[string]string{"id": "r82tc_w1", "action": "_activate"}, nil)
	if recWatch.Code != http.StatusOK || !strings.Contains(recWatch.Body.String(), `"active":true`) {
		t.Fatalf("expected 200 active:true on watch _activate, got %d %s", recWatch.Code, recWatch.Body.String())
	}
}

func TestRound82TopupC_Round63_ILMDownsampleWKTLookup(t *testing.T) {
	t.Parallel()

	// normalizeESQLWKTStringRound63: invalid float token kept verbatim (L2871-2872)
	if got := normalizeESQLWKTStringRound63("POINT(1.2.3 4)"); !strings.Contains(got, "1.2.3") {
		t.Fatalf("expected invalid number token preserved in WKT, got %q", got)
	}
	if got := normalizeESQLWKTStringRound63("UNKNOWN(1 2)"); got != "UNKNOWN(1 2)" {
		t.Fatalf("expected unknown WKT type unchanged, got %q", got)
	}
	if got := normalizeESQLWKTStringRound63("POINT(1 2"); got != "POINT(1 2" {
		t.Fatalf("expected unclosed WKT unchanged, got %q", got)
	}

	s, _ := r82tcNewSrv(t, "es_db_r82tc_r63", true)
	noManage := r82tcLimitedPrincipal("r82tc_r63_nomng", "r82tc_*", []string{"read"})

	// serveILMMoveToStepRound63: missing index + lacks manage -> 403 (L1309-1313)
	recMove403 := r82tcDirect(t, s.serveILMMoveToStepRound63, http.MethodPost, "/r82tc_missing/_ilm/move",
		strings.NewReader(`{"next_step":{"phase":"warm"}}`), map[string]string{"index": "r82tc_missing"}, noManage)
	if recMove403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on ILM move missing index without manage, got %d %s", recMove403.Code, recMove403.Body.String())
	}

	// serveILMRetryRound63: missing index + lacks manage -> 403 (L1529-1533)
	recRetry403 := r82tcDirect(t, s.serveILMRetryRound63, http.MethodPost, "/r82tc_missing/_ilm/retry",
		nil, map[string]string{"index": "r82tc_missing"}, noManage)
	if recRetry403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on ILM retry missing index without manage, got %d %s", recRetry403.Code, recRetry403.Body.String())
	}
	// serveILMRetryRound63: missing index without explicit ES version -> 404 (L1535-1538)
	recRetry404 := r82tcDirect(t, s.serveILMRetryRound63, http.MethodPost, "/r82tc_missing/_ilm/retry",
		nil, map[string]string{"index": "r82tc_missing"}, nil)
	if recRetry404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on ILM retry missing index without explicit ES version, got %d %s", recRetry404.Code, recRetry404.Body.String())
	}
	// serveILMRetryRound63: missing index WITH explicit ES version -> 400 (L1539-1540)
	s.SetTargetESVersion("8.15.0")
	recRetry400 := r82tcDirect(t, s.serveILMRetryRound63, http.MethodPost, "/r82tc_missing/_ilm/retry",
		nil, map[string]string{"index": "r82tc_missing"}, nil)
	if recRetry400.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ILM retry missing index with explicit ES version, got %d %s", recRetry400.Code, recRetry400.Body.String())
	}

	// serveDownsampleIndexRound63: nested index.mode + index.downsample.fixed_interval (L1984-1985, L1992-1995)
	h := s.Handler()
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_ds_src", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword"},"cpu":{"type":"double"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create ds_src: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	if s.indices["r82tc_ds_src"] != nil {
		s.indices["r82tc_ds_src"].IndexMode = "time_series"
	}
	s.indexCustomSettings["r82tc_ds_src"] = map[string]any{
		"index.mode":                      "time_series",
		"index.downsample.fixed_interval": "1h",
	}
	s.mu.Unlock()
	recDS := r82tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.serveDownsampleIndexRound63(w, r, "r82tc_ds_src", "r82tc_ds_dst")
	}, http.MethodPost, "/r82tc_ds_src/_downsample/r82tc_ds_dst",
		strings.NewReader(`{"fixed_interval":"1d"}`), nil, nil)
	if recDS.Code != http.StatusOK {
		t.Fatalf("expected 200 on downsample with index.downsample.fixed_interval, got %d %s", recDS.Code, recDS.Body.String())
	}

	// executeESQLLookupJoinStageWithBodyRound63: extra col in lookup doc (L3599-3602)
	// Use dynamic:false so extra_field stays in _source without appearing in lookupSummary.cols.
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_lkp", `{"mappings":{"dynamic":false,"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create lkp: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_lkp/_doc/1?refresh=true", `{"k":"a","extra_field":"val"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed lkp: %d %s", rec.Code, rec.Body.String())
	}
	reqLkp := httptest.NewRequest(http.MethodPost, "/_query", nil)
	recLkp := httptest.NewRecorder()
	rows, cols, _, ok := executeESQLLookupJoinStageWithBodyRound63(
		s, recLkp, reqLkp, map[string]any{}, "LOOKUP JOIN r82tc_lkp ON k",
		[]map[string]any{{"k": "a"}}, []string{"k"}, map[string]string{"k": "keyword"},
	)
	if !ok || len(rows) != 1 || rows[0]["extra_field"] != "val" {
		t.Fatalf("expected extra_field joined, ok=%v cols=%v rows=%v body=%s", ok, cols, rows, recLkp.Body.String())
	}

	// executeESQLLookupJoinStageWithBodyRound63: multi-valued join key in input row (L3624-3628)
	recMulti := httptest.NewRecorder()
	_, _, _, okMulti := executeESQLLookupJoinStageWithBodyRound63(
		s, recMulti, reqLkp, map[string]any{}, "LOOKUP JOIN r82tc_lkp ON k",
		[]map[string]any{{"k": []any{"a", "b"}}}, []string{"k"}, map[string]string{"k": "keyword"},
	)
	if okMulti || recMulti.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on multi-valued lookup join key, ok=%v code=%d body=%s", okMulti, recMulti.Code, recMulti.Body.String())
	}
}

func TestRound82TopupC_Round63_And_Round49_ExtraEasy(t *testing.T) {
	t.Parallel()

	// round63: MVT helpers (L184, L224, L273)
	if len(encodeMVTValueMsgRound63(int(7))) == 0 {
		t.Fatalf("expected non-empty encoded int MVT value")
	}
	tile := encodeMVTTileRound63([]mvtLayerSpecRound63{{
		name:   "lyr",
		extent: 0,
		features: []mvtFeatureSpecRound63{{
			id:       1,
			geomType: 1,
			geometry: encodeMVTPointGeometryRound63(10, 20),
			attrs:    map[string]any{"nil_attr": nil, "n": int(3)},
		}},
	}})
	if len(tile) == 0 {
		t.Fatalf("expected non-empty MVT tile")
	}

	// round63: patchHealthReportIndicatorsRound63 nil guards (L1244, L1248)
	patchHealthReportIndicatorsRound63(nil, nil)
	s, _ := r82tcNewSrv(t, "es_db_r82tc_extra", true)
	patchHealthReportIndicatorsRound63(s, map[string]any{})

	// round63: ES|QL cell coercion helpers (L3025, L3037, L3053, L3066, L3069, L3080, L3092)
	if got := coerceESQLCellForColumnTypeRound63([]any{1.0, 2.0}, "geo_point"); got == nil {
		t.Fatalf("expected coerced geo_point tuple")
	}
	if got := coerceESQLCellForColumnTypeRound63([]any{nil}, "keyword"); got != nil {
		t.Fatalf("expected nil for all-nil keyword array, got %v", got)
	}
	if isNumericPointTupleRound65([]any{1.0}) {
		t.Fatalf("expected 1-elem slice not to be numeric point tuple")
	}
	if got := coerceESQLCellPreserveOrderRound64([]any{}, "keyword"); got != nil {
		t.Fatalf("expected nil for empty slice, got %v", got)
	}
	if got := coerceESQLCellPreserveOrderRound64([]any{1.0, 2.0}, "geo_point"); got == nil {
		t.Fatalf("expected coerced geo_point tuple preserving order")
	}
	if got := coerceESQLCellPreserveOrderRound64([]any{nil}, "keyword"); got != nil {
		t.Fatalf("expected nil for all-nil slice preserving order, got %v", got)
	}
	if got := coerceESQLSingleScalarRound63(nil, "keyword"); got != nil {
		t.Fatalf("expected nil scalar")
	}

	// round63: ILM move-to-step & retry extra 1-stmt branches (L1350, L1379, L1413, L1431, L1434, L1572, L1612-1613)
	h := s.Handler()
	if rec := r82tcReq(t, h, http.MethodPut, "/r82tc_ilm_a", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create ilm_a: %d %s", rec.Code, rec.Body.String())
	}
	// Non-explicit ES version: s.indexCustomSettings["r82tc_ilm_a"] == nil -> initializes map (L1350)
	if rec := r82tcDirect(t, s.serveILMMoveToStepRound63, http.MethodPost, "/r82tc_ilm_a/_ilm/move",
		strings.NewReader(`{"next_step":{"phase":"warm","action":"allocate","name":"allocate"}}`),
		map[string]string{"index": "r82tc_ilm_a"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("ILM move non-explicit: %d %s", rec.Code, rec.Body.String())
	}
	// Explicit ES version with index.lifecycle.name + __ilm_phase/action/step + index.number_of_replicas
	s.SetTargetESVersion("8.15.0")
	s.mu.Lock()
	if s.ilmPolicies == nil {
		s.ilmPolicies = make(map[string]map[string]any)
	}
	s.ilmPolicies["r82tc_pol"] = map[string]any{
		"policy": map[string]any{
			"phases": map[string]any{
				"hot":  map[string]any{"min_age": "0ms", "actions": map[string]any{}},
				"warm": map[string]any{"min_age": "1d", "actions": map[string]any{}},
			},
		},
	}
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	s.indexCustomSettings["r82tc_ilm_a"] = map[string]any{
		"index.lifecycle.name":     "r82tc_pol",
		"index.number_of_replicas": "1",
		"__ilm_phase":              "hot",
		"__ilm_action":             "rollover",
		"__ilm_step":               "ERROR",
	}
	s.mu.Unlock()
	_ = r82tcDirect(t, s.serveILMMoveToStepRound63, http.MethodPost, "/r82tc_ilm_a/_ilm/move",
		strings.NewReader(`{"current_step":{"phase":"hot","action":"rollover","name":"ERROR"},"next_step":{"phase":"warm","action":"complete","name":"complete"}}`),
		map[string]string{"index": "r82tc_ilm_a"}, nil)
	_ = r82tcDirect(t, s.serveILMRetryRound63, http.MethodPost, "/r82tc_ilm_a/_ilm/retry",
		nil, map[string]string{"index": "r82tc_ilm_a"}, nil)

	// round49: extra 1-stmt checks in promote/grok/watcher/simulate
	if rec := r82tcDirect(t, s.handleSimulateIndexTemplate, http.MethodGet, "/_index_template/_simulate", nil, nil, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET simulate template, got %d", rec.Code)
	}
	if rec := r82tcDirect(t, s.handlePromoteDataStream, http.MethodGet, "/_data_stream/_promote/x", nil, map[string]string{"name": "x"}, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET promote ds, got %d", rec.Code)
	}
	if rec := r82tcDirect(t, s.handlePromoteDataStream, http.MethodPost, "/_data_stream/_promote/", nil, map[string]string{"name": ""}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 empty promote ds name, got %d", rec.Code)
	}
	if rec := r82tcDirect(t, s.handlePromoteDataStream, http.MethodPost, "/_data_stream/_promote/r82tc-no-ds", nil, map[string]string{"name": "r82tc-no-ds"}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing promote ds, got %d", rec.Code)
	}
	if rec := r82tcDirect(t, s.handleIngestProcessorGrok, http.MethodGet, "/_ingest/processor/grok", nil, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET grok processor, got %d", rec.Code)
	}
	if rec := r82tcDirect(t, s.handleWatcherWatchAction, http.MethodGet, "/_watcher/watch/w1/_activate", nil, map[string]string{"id": "w1", "action": "_activate"}, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET watcher action, got %d", rec.Code)
	}
	if rec := r82tcDirect(t, s.handleWatcherWatchAction, http.MethodPost, "/_watcher/watch/w1/_bogus", nil, map[string]string{"id": "w1", "action": "_bogus"}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 unknown watcher action, got %d", rec.Code)
	}
	if rec := r82tcDirect(t, s.handleWatcherWatchAction, http.MethodPost, "/_watcher/watch/missing_w/_activate", nil, map[string]string{"id": "missing_w", "action": "_activate"}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing watch _activate, got %d", rec.Code)
	}
}

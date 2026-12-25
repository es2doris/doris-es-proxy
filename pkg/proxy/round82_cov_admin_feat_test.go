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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newSrvR82AF(t *testing.T, db string, es8 bool) (*Server, *MemoryBackend) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: es8})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, mb
}

func doReqR82AF(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&doc)
	return rec.Code, doc, raw
}

func doDirectR82AF(
	t *testing.T,
	fn http.HandlerFunc,
	method, path string,
	body io.Reader,
	pathVals map[string]string,
	hdrs map[string]string,
	principal *securityPrincipalR67,
) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if principal != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), principal))
	}
	rec := httptest.NewRecorder()
	fn(rec, req)
	raw := rec.Body.String()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&doc)
	return rec.Code, doc, raw
}

func basicHdrR82AF(u, p string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)),
	}
}

func limitedPrincipalR82AF(name, idxPattern string, privs []string) *securityPrincipalR67 {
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

type maxBytesErrReaderR82AF struct{}

func (maxBytesErrReaderR82AF) Read(_ []byte) (int, error) {
	return 0, &http.MaxBytesError{Limit: 16}
}

func (maxBytesErrReaderR82AF) Close() error { return nil }

type mockErrBackendR82AF struct {
	*MemoryBackend
	queryHitsErr error
}

func (m *mockErrBackendR82AF) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	if m.queryHitsErr != nil {
		return nil, m.queryHitsErr
	}
	return m.MemoryBackend.QueryHits(ctx, sqlStr)
}

func TestRound82Cov_AdminFeat_DocCrudBulk(t *testing.T) {
	t.Parallel()

	s, _ := newSrvR82AF(t, "es_r82_crud", true)
	h := s.Handler()

	// Create normal index + index a doc so pre-evolution & OCC paths run.
	st, _, raw := doReqR82AF(t, h, http.MethodPut, "/items", `{"mappings":{"properties":{"title":{"type":"text"},"count":{"type":"long"},"ts":{"type":"date"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create items failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/items/_doc/1?refresh=true", `{"title":"alpha","count":10,"ts":"2026-01-01T00:00:00Z"}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("put doc 1 failed (%d): %s", st, raw)
	}

	// Bulk index into existing index covers batchSampleDocsByIndex pre-evolution (L4022-4030, L4052-4072).
	bulkBody := "{\"index\":{\"_index\":\"items\",\"_id\":\"2\"}}\n{\"title\":\"beta\",\"count\":20,\"extra\":\"hello\"}\n" +
		"{\"create\":{\"_index\":\"items\",\"_id\":\"3\"}}\n{\"title\":\"gamma\",\"count\":30}\n"
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/_bulk?refresh=true", bulkBody, nil)
	if st != http.StatusOK {
		t.Fatalf("bulk index failed (%d): %s", st, raw)
	}

	// Bulk update with ctx.op = 'create' on existing doc hits conflict (L4949-4951).
	bulkConflict := "{\"update\":{\"_index\":\"items\",\"_id\":\"1\"}}\n{\"script\":{\"source\":\"ctx.op = 'create';\"}}\n" +
		"{\"update\":{\"_index\":\"items\",\"_id\":\"missing-no-upsert\"}}\n{\"doc\":{\"title\":\"nope\"}}\n"
	st, doc, raw := doReqR82AF(t, h, http.MethodPost, "/_bulk", bulkConflict, nil)
	if st != http.StatusOK {
		t.Fatalf("bulk update conflict/missing failed (%d): %s", st, raw)
	}
	if doc["errors"] != true {
		t.Fatalf("expected errors=true in bulk response, got %s", raw)
	}

	// Bulk require_alias=true on concrete index (L4443-4445).
	st, doc, raw = doReqR82AF(t, h, http.MethodPost, "/_bulk?require_alias=true", "{\"index\":{\"_index\":\"items\",\"_id\":\"9\"}}\n{\"title\":\"x\"}\n", nil)
	if st != http.StatusOK || doc["errors"] != true {
		t.Fatalf("expected bulk require_alias item error, got %d %s", st, raw)
	}

	// Bulk limited principal lacking auto_put introducing unmapped field (L4016-4020).
	noMapP := limitedPrincipalR82AF("nomap", "items", []string{"create_doc"})
	s.mu.Lock()
	s.securityRoles["nomap_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"items"},
				"privileges": []any{"create_doc"},
			},
		},
	}
	s.mu.Unlock()
	st, doc, raw = doDirectR82AF(t, s.handleBulk, http.MethodPost, "/_bulk", strings.NewReader("{\"index\":{\"_index\":\"items\",\"_id\":\"4\"}}\n{\"brand_new_unmapped\":123}\n"), nil, nil, noMapP)
	if st != http.StatusOK || doc["errors"] != true {
		t.Fatalf("expected auto_put forbidden bulk item, got %d %s", st, raw)
	}

	// DELETE doc with read-only principal (L1520-1524).
	roP := limitedPrincipalR82AF("reader", "items", []string{"read"})
	st, _, raw = doDirectR82AF(t, s.handleDeleteDoc, http.MethodDelete, "/items/_doc/1", nil, map[string]string{"index": "items", "id": "1"}, nil, roP)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 delete doc, got %d %s", st, raw)
	}

	// _update with ctx.op = 'create' on existing doc (L1915-1918 & R61 L4986-4991).
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_update/1", `{"script":{"source":"ctx.op = 'create';"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 update invalid ctx.op=create, got %d %s", st, raw)
	}

	// Direct applyUpdateDocWithFieldsAPIR61CRUD create branch.
	outCreate, resOp, errCreate := applyUpdateDocWithFieldsAPIR61CRUD(
		json.RawMessage(`{"a":1}`),
		&painless.UpdateRequest{Script: &painless.ScriptSpec{Source: "ctx.op = 'create'; ctx._source.b = 2;"}},
		false, false, false, true,
	)
	if errCreate != nil || resOp != "created" || len(outCreate) == 0 {
		t.Fatalf("expected created from applyUpdateDocWithFieldsAPIR61CRUD, got op=%s err=%v out=%s", resOp, errCreate, string(outCreate))
	}

	// _mget invalid force_synthetic_source (L1076-1079).
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/_mget?force_synthetic_source=maybe", `{"ids":["1"]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 mget bad force_synthetic_source, got %d %s", st, raw)
	}

	// HEAD _source with invalid realtime param (L773-776).
	st, _, _ = doDirectR82AF(t, s.handleGetSource, http.MethodHead, "/items/_source/1?realtime=notabool", nil, map[string]string{"index": "items", "id": "1"}, nil, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 HEAD _source bad realtime, got %d", st)
	}

	// Data stream explicit doc ID write errors (L259-262, L4538-4540).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/_index_template/ds_r82_tpl", `{"index_patterns":["ds_r82*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"val":{"type":"long"}}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ds template failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/_data_stream/ds_r82", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("create ds_r82 failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/ds_r82/_doc/explicit1", `{"@timestamp":"2026-01-01T00:00:00Z","val":1}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 explicit PUT on data stream, got %d %s", st, raw)
	}
	st, doc, raw = doReqR82AF(t, h, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"ds_r82\",\"_id\":\"explicit2\"}}\n{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"val\":1}\n", nil)
	if st != http.StatusOK || doc["errors"] != true {
		t.Fatalf("expected bulk error for explicit index on data stream, got %d %s", st, raw)
	}

	// Routing-required index bulk missing routing (L5301-5303).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/rt_idx", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create rt_idx failed (%d): %s", st, raw)
	}
	st, doc, raw = doReqR82AF(t, h, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"rt_idx\",\"_id\":\"r1\"}}\n{\"k\":\"v\"}\n", nil)
	if st != http.StatusOK || doc["errors"] != true {
		t.Fatalf("expected bulk routing_missing_exception, got %d %s", st, raw)
	}

	// _update_by_query validation & conflict paths (L2398-2407, L2424-2428, L2477-2480, L2548-2551, L2793-2802).
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_update_by_query", `{bad json`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq bad json, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_update_by_query?slices=0", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq bad slices, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_update_by_query", `{"conflicts":"maybe","query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq bad conflicts, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_update_by_query?max_docs=1&slices=3", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq max_docs<slices, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_update_by_query?conflicts=abort", `{"query":{"term":{"_id":"1"}},"script":{"source":"ctx.op = 'create';"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq invalid ctx.op=create, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_update_by_query?conflicts=proceed", `{"query":{"term":{"_id":"1"}},"script":{"source":"ctx.op = 'create';"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq invalid ctx.op=create with proceed, got %d %s", st, raw)
	}

	// _delete_by_query validation paths (L3254-3263, L3280-3284, L3329-3332, L3385-3388).
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_delete_by_query", `{bad json`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq bad json, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_delete_by_query?slices=0", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq bad slices, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_delete_by_query", `{"conflicts":"maybe","query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq bad conflicts, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_delete_by_query?max_docs=1&slices=3", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq max_docs<slices, got %d %s", st, raw)
	}

	// Closed index UBQ & DBQ.
	s.mu.Lock()
	s.closedIndices["items"] = true
	s.mu.Unlock()
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_update_by_query", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq closed index, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/items/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq closed index, got %d %s", st, raw)
	}

	// parseBulkRequestPayloadR74 error paths (L5831-5838).
	rec := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("not valid ndjson\n"))
	if _, _, _, ok := s.parseBulkRequestPayloadR74(rec, reqBad, ""); ok || rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from parseBulkRequestPayloadR74 on bad ndjson, got ok=%v code=%d", ok, rec.Code)
	}
	rec2 := httptest.NewRecorder()
	reqMax := httptest.NewRequest(http.MethodPost, "/_bulk", maxBytesErrReaderR82AF{})
	if _, _, _, ok := s.parseBulkRequestPayloadR74(rec2, reqMax, ""); ok || rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 from parseBulkRequestPayloadR74 on MaxBytesError, got ok=%v code=%d", ok, rec2.Code)
	}
}

func TestRound82Cov_AdminFeat_R61CrudIndices(t *testing.T) {
	t.Parallel()

	s, _ := newSrvR82AF(t, "es_r82_r61", true)
	h := s.Handler()

	// Create TSDB index for _mapping validation branches (L2132-2158).
	st, _, raw := doReqR82AF(t, h, http.MethodPut, "/ts_idx", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"],"time_series":{"start_time":"2026-01-01T00:00:00Z","end_time":"2027-01-01T00:00:00Z"}}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ts_idx failed (%d): %s", st, raw)
	}

	// Runtime field matching routing_path (L2132-2137).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/ts_idx/_mapping", `{"runtime":{"host":{"type":"keyword","script":"emit('x');"}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 runtime matching routing_path, got %d %s", st, raw)
	}
	// Runtime field shadowing time_series_dimension (L2139-2144).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/ts_idx/_mapping", `{"runtime":{"cpu":{"type":"double","script":"emit(1.0);"}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 runtime shadowing ts metric, got %d %s", st, raw)
	}
	// Invalid synthetic_source_keep in _mapping (L2153-2158).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/ts_idx/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"msg":{"type":"text","fields":{"raw":{"type":"keyword","synthetic_source_keep":"bogus"}}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid synthetic_source_keep, got %d %s", st, raw)
	}
	// Invalid alias field in _mapping (L2148-2152).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/ts_idx/_mapping", `{"properties":{"bad_alias":{"type":"alias"}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid alias field, got %d %s", st, raw)
	}

	// Stateful scroll expired session cleanup (L3881-3893).
	stState := getOrCreateServerStateR61CRUD(s)
	expSess := &scrollSessionStateR61CRUD{
		SessionNonce: 42,
		Index:        "ts_idx",
		Tokens:       []string{"tok_exp_r82"},
		ExpiresAtMs:  time.Now().Add(-10 * time.Second).UnixMilli(),
	}
	stState.mu.Lock()
	stState.scrollSessions["tok_exp_r82"] = expSess
	stState.mu.Unlock()
	recScroll := httptest.NewRecorder()
	reqScroll := httptest.NewRequest(http.MethodPost, "/_search/scroll", nil)
	s.executeStatefulScrollR61CRUD(recScroll, reqScroll, "tok_exp_r82", time.Minute)
	if recScroll.Code != http.StatusNotFound {
		t.Fatalf("expected 404 expired scroll session, got %d %s", recScroll.Code, recScroll.Body.String())
	}

	// resolveGetAliasTargetIndicesR61CRUD GET & HEAD missing index with allow_no_indices=false (L2644-2651).
	recG := httptest.NewRecorder()
	reqG := httptest.NewRequest(http.MethodGet, "/missing_alias_idx/_alias?allow_no_indices=false", nil)
	if _, ok := s.resolveGetAliasTargetIndicesR61CRUD(recG, reqG, "missing_alias_idx"); ok || recG.Code != http.StatusNotFound {
		t.Fatalf("expected 404 GET resolveGetAliasTargetIndicesR61CRUD, got ok=%v code=%d", ok, recG.Code)
	}
	recH := httptest.NewRecorder()
	reqH := httptest.NewRequest(http.MethodHead, "/missing_alias_idx/_alias?allow_no_indices=false", nil)
	if _, ok := s.resolveGetAliasTargetIndicesR61CRUD(recH, reqH, "missing_alias_idx"); ok || recH.Code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD resolveGetAliasTargetIndicesR61CRUD, got ok=%v code=%d", ok, recH.Code)
	}

	// handleIndexAliasByNameR61CRUD PUT & DELETE on non-existent concrete index (L3027-3031, L3067-3071).
	st, _, raw = doDirectR82AF(t, s.handleIndexAliasByNameR61CRUD, http.MethodPut, "/no_such_idx/_alias/a1", nil, map[string]string{"index": "no_such_idx", "name": "a1"}, nil, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 PUT alias on missing index, got %d %s", st, raw)
	}
	st, _, raw = doDirectR82AF(t, s.handleIndexAliasByNameR61CRUD, http.MethodDelete, "/no_such_idx/_alias/a1", nil, map[string]string{"index": "no_such_idx", "name": "a1"}, nil, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE alias on missing index, got %d %s", st, raw)
	}

	// handleDeleteIndexR61CRUD expand_wildcards=none & allow_no_indices=false (L2355-2365, L2461-2464).
	st, _, raw = doReqR82AF(t, h, http.MethodDelete, "/ts_*?expand_wildcards=none&allow_no_indices=false", "", nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 delete index expand_wildcards=none, got %d %s", st, raw)
	}
	s.mu.Lock()
	s.dataStreams["r82_ds"] = map[string]any{"name": "r82_ds", "timestamp_field": map[string]any{"name": "@timestamp"}}
	s.indices["r82_ds"] = schema.CompileIndexSchema(s.dorisDB, "r82_ds", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}},
	})
	s.indices["empty_r82"] = schema.CompileIndexSchema(s.dorisDB, "empty_r82", &esast.MappingSpec{})
	s.aliases["ts_alias"] = []string{"ts_idx"}
	s.closedIndices["empty_r82"] = true
	s.mu.Unlock()

	// handleDeleteIndexR61CRUD closed & hidden filter check.
	st, _, raw = doReqR82AF(t, h, http.MethodDelete, "/empty_*?expand_wildcards=open&allow_no_indices=false", "", nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 delete closed index with expand_wildcards=open, got %d %s", st, raw)
	}

	// handleGetFieldMappingR61CRUD on data stream for @timestamp (L1620-1629).
	st, _, raw = doDirectR82AF(t, s.handleGetFieldMappingR61CRUD, http.MethodGet, "/r82_ds/_mapping/field/@timestamp", nil, map[string]string{"index": "r82_ds", "fields": "@timestamp"}, nil, nil)
	if st != http.StatusOK || !strings.Contains(raw, "@timestamp") {
		t.Fatalf("expected @timestamp in field mapping, got %d %s", st, raw)
	}

	// handleGetMappingsWithTypesR61CRUD on backing index .ds-r82_ds-000001 and missing index (L1757-1758, L1791-1795, L1825-1830).
	s7, _ := newSrvR82AF(t, "es_r82_r61_es7", false)
	s7.mu.Lock()
	s7.dataStreams["r82_ds7"] = map[string]any{"name": "r82_ds7"}
	s7.indices["r82_ds7"] = schema.CompileIndexSchema(s7.dorisDB, "r82_ds7", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	s7.indices["empty7"] = &schema.IndexSchema{IndexName: "empty7", DorisTable: "t_empty7"}
	s7.mu.Unlock()
	st, _, raw = doDirectR82AF(t, func(w http.ResponseWriter, r *http.Request) { s7.handleGetMappingsWithTypesR61CRUD(w, r, false) }, http.MethodGet, "/.ds-r82_ds7-000001/_mapping", nil, map[string]string{"index": ".ds-r82_ds7-000001"}, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 get mapping on backing ds index, got %d %s", st, raw)
	}
	st, _, raw = doDirectR82AF(t, func(w http.ResponseWriter, r *http.Request) { s7.handleGetMappingsWithTypesR61CRUD(w, r, false) }, http.MethodGet, "/missing7/_mapping?allow_no_indices=false", nil, map[string]string{"index": "missing7"}, nil, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 get mapping on missing index, got %d %s", st, raw)
	}
	st, _, raw = doDirectR82AF(t, func(w http.ResponseWriter, r *http.Request) { s7.handleGetMappingsWithTypesR61CRUD(w, r, false) }, http.MethodGet, "/empty7/_mapping", nil, map[string]string{"index": "empty7"}, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 get mapping on empty index, got %d %s", st, raw)
	}

	// interceptIndexTemplateTypesR61CRUD GET with include_type_name=true (L1275-1281, L1292-1296).
	recTplMiss := httptest.NewRecorder()
	reqTplMiss := httptest.NewRequest(http.MethodGet, "/_template/no_such_tpl?include_type_name=true", nil)
	if handled := s7.interceptIndexTemplateTypesR61CRUD(recTplMiss, reqTplMiss, "no_such_tpl"); !handled || recTplMiss.Code != http.StatusNotFound {
		t.Fatalf("expected handled 404 for missing legacy template, got handled=%v code=%d", handled, recTplMiss.Code)
	}
	s7.mu.Lock()
	s7.legacyTemplates["tpl_empty_r82"] = esast.IndexTemplateRequest{Patterns: []string{"emp*"}, Legacy: true}
	s7.mu.Unlock()
	recTpl := httptest.NewRecorder()
	reqTpl := httptest.NewRequest(http.MethodGet, "/_template/tpl_empty_r82?include_type_name=true", nil)
	if handled := s7.interceptIndexTemplateTypesR61CRUD(recTpl, reqTpl, "tpl_empty_r82"); !handled || recTpl.Code != http.StatusOK {
		t.Fatalf("expected handled 200 for legacy template, got handled=%v code=%d body=%s", handled, recTpl.Code, recTpl.Body.String())
	}

	// ensureWritableIndexSchemaWithDocsErrR61CRUD via alias (L4486-4494).
	sch, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), httptest.NewRequest(http.MethodPost, "/ts_alias/_doc", nil), "ts_alias", []json.RawMessage{json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.5}`)})
	if err != nil || sch == nil || sch.IndexName != "ts_idx" {
		t.Fatalf("expected resolved alias schema ts_idx, got sch=%v err=%v", sch, err)
	}

	// shredDocumentAndPersistAutoDimsR61CRUD auto-dims lock (L4759-4767).
	vecSchema := schema.CompileIndexSchema(s.dorisDB, "vec_r82", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"emb": {Type: "dense_vector"}},
	})
	if _, _, err := s.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(context.Background(), "vec_r82", vecSchema, "v1", 1, false, json.RawMessage(`{"emb":[0.1,0.2,0.3]}`), ""); err != nil {
		t.Fatalf("shredDocumentCopyOnWriteAutoDimsWithRoutingR71 failed: %v", err)
	}

	// checkIncludeTypeNameParamR61CRUD invalid bool (L918-921).
	recInc := httptest.NewRecorder()
	reqInc := httptest.NewRequest(http.MethodPut, "/x?include_type_name=maybe", nil)
	if _, _, ok := checkIncludeTypeNameParamR61CRUD(recInc, s7, reqInc, "test"); ok || recInc.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from checkIncludeTypeNameParamR61CRUD, got ok=%v code=%d", ok, recInc.Code)
	}

	// validateCreateIndexRootAndMappingsR61CRUD invalid typed mapping (L1062-1064).
	if _, _, _, errTp, _ := validateCreateIndexRootAndMappingsR61CRUD([]byte(`{"mappings":{"t1":{"properties":{}},"t2":{"properties":{}}}}`), true); errTp == "" {
		t.Fatalf("expected error from validateCreateIndexRootAndMappingsR61CRUD with multiple types")
	}

	// validateNonEmptyPropertyNamesR61CRUD empty nested & sub-field names (L1669-1676).
	if err := validateNonEmptyPropertyNamesR61CRUD(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{" ": {Type: "keyword"}}},
		},
	}); err == nil {
		t.Fatalf("expected error for empty nested property name")
	}
	if err := validateNonEmptyPropertyNamesR61CRUD(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text", Fields: map[string]esast.FieldProperty{" ": {Type: "keyword"}}},
		},
	}); err == nil {
		t.Fatalf("expected error for empty multi-field name")
	}

	// schemaHasAnyExplicitStoreConfigR61CRUD nested & multi-field (L3319-3324).
	trueVal := true
	if !schemaHasAnyExplicitStoreConfigR61CRUD(map[string]esast.FieldProperty{
		"a": {Type: "text", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword", Store: &trueVal}}},
	}) {
		t.Fatalf("expected true for explicit store on multi-field")
	}
	if !schemaHasAnyExplicitStoreConfigR61CRUD(map[string]esast.FieldProperty{
		"o": {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword", Store: &trueVal}}},
	}) {
		t.Fatalf("expected true for explicit store on nested property")
	}

	// handleClusterHealthR61Admin with expand_wildcards=none and zero-shard index (L699-704, L754-759).
	st, _, raw = doDirectR82AF(t, s.handleClusterHealthR61Admin, http.MethodGet, "/_cluster/health/ts_*?expand_wildcards=none", nil, map[string]string{"index": "ts_*"}, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 cluster health expand_wildcards=none, got %d %s", st, raw)
	}
	st, _, raw = doDirectR82AF(t, s.handleClusterHealthR61Admin, http.MethodGet, "/_cluster/health/empty_r82", nil, map[string]string{"index": "empty_r82"}, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 cluster health empty_r82, got %d %s", st, raw)
	}

	// executeGetAliasesCoreR61CRUD HEAD on alias (L2808-2809).
	recAH := httptest.NewRecorder()
	reqAH := httptest.NewRequest(http.MethodHead, "/_alias/ts_alias", nil)
	s.executeGetAliasesCoreR61CRUD(recAH, reqAH, "", "ts_alias")
	if recAH.Code != http.StatusOK {
		t.Fatalf("expected 200 HEAD _alias/ts_alias, got %d", recAH.Code)
	}

	// validateTypedDocWriteR61CRUD conflicting legacy template type (L3191-3195).
	s7.mu.Lock()
	s7.legacyTemplates["typed_tpl"] = esast.IndexTemplateRequest{Patterns: []string{"typed_*"}, Legacy: true}
	s7.mu.Unlock()
	st7 := getOrCreateServerStateR61CRUD(s7)
	st7.mu.Lock()
	st7.legacyTemplateTypes["typed_tpl"] = "type_a"
	st7.legacyTemplateHasMappings["typed_tpl"] = true
	st7.mu.Unlock()
	if _, code, _, _ := s7.validateTypedDocWriteR61CRUD(httptest.NewRequest(http.MethodPut, "/typed_1/type_b/1", nil), "typed_1", "type_b"); code != http.StatusBadRequest {
		t.Fatalf("expected 400 conflicting legacy template type, got %d", code)
	}
}

func TestRound82Cov_AdminFeat_Features(t *testing.T) {
	t.Parallel()

	s, mb := newSrvR82AF(t, "es_r82_feat", true)
	h := s.Handler()

	// Seed index and doc for explain, validate, enrich, rollover.
	st, _, raw := doReqR82AF(t, h, http.MethodPut, "/fidx", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"},"val":{"type":"long"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create fidx failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/fidx/_doc/1?refresh=true", `{"title":"hello world","tag":"a","val":5}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("put fidx doc 1 failed (%d): %s", st, raw)
	}

	// handleExplainDoc branches (L4101-4138).
	st, doc, raw := doReqR82AF(t, h, http.MethodPost, "/fidx/_explain/1", `{"query":{"term":{"tag":"nonexistent"}}}`, nil)
	if st != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected matched=false explain, got %d %s", st, raw)
	}
	st, doc, raw = doReqR82AF(t, h, http.MethodPost, "/fidx/_explain/1", `{"query":{"term":{"tag":"a"}}}`, nil)
	if st != http.StatusOK || doc["matched"] != true {
		t.Fatalf("expected matched=true term explain, got %d %s", st, raw)
	}
	st, doc, raw = doReqR82AF(t, h, http.MethodPost, "/fidx/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.5"},"min_score":10.0}}}`, nil)
	if st != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected matched=false script_score min_score explain, got %d %s", st, raw)
	}
	st, doc, raw = doReqR82AF(t, h, http.MethodPost, "/fidx/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"weight":1.0,"min_score":10.0}}}`, nil)
	if st != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected matched=false function_score min_score explain, got %d %s", st, raw)
	}

	// handleUpgrade & handleGetUpgrade unauthorized + closed index (L2155-2162, L2178-2184, L2219-2226).
	roP := limitedPrincipalR82AF("ro_up", "other", []string{"read"})
	st, _, raw = doDirectR82AF(t, s.handleUpgrade, http.MethodPost, "/fidx/_upgrade", nil, map[string]string{"index": "fidx"}, nil, roP)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 upgrade, got %d %s", st, raw)
	}
	st, _, raw = doDirectR82AF(t, s.handleGetUpgrade, http.MethodGet, "/fidx/_upgrade", nil, map[string]string{"index": "fidx"}, nil, roP)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 get upgrade, got %d %s", st, raw)
	}
	s.mu.Lock()
	s.closedIndices["fidx_closed"] = true
	s.indices["fidx_closed"] = schema.CompileIndexSchema(s.dorisDB, "fidx_closed", &esast.MappingSpec{})
	s.mu.Unlock()
	st, _, raw = doDirectR82AF(t, s.handleUpgrade, http.MethodPost, "/fidx_closed/_upgrade", nil, map[string]string{"index": "fidx_closed"}, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 upgrade skipping closed index, got %d %s", st, raw)
	}

	// handleRollover with template default_pipeline/final_pipeline/aliases/custom settings (L3247-3255, L3283-3291).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/_index_template/ro_ds_tpl", `{"index_patterns":["ro_ds*"],"data_stream":{},"template":{"settings":{"index.default_pipeline":"p1","index.final_pipeline":"p2","index.refresh_interval":"5s"},"aliases":{"ro_al":{}},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ro_ds_tpl failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/_data_stream/ro_ds", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("create ro_ds failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/ro_ds/_rollover", `{}`, nil)
	if st != http.StatusOK {
		t.Fatalf("rollover ro_ds failed (%d): %s", st, raw)
	}

	// handleEnrichAPI unauthorized & backend error (L4910-4919, L4928-4933).
	s.SetAuth("elastic", "pass123!", "")
	s.mu.Lock()
	s.enrichPolicies["r82_pol"] = map[string]any{
		"match": map[string]any{
			"indices":       []string{"fidx"},
			"match_field":   "tag",
			"enrich_fields": []string{"title"},
		},
	}
	s.mu.Unlock()
	st, _, raw = doDirectR82AF(t, s.handleEnrichAPI, http.MethodPost, "/_enrich/policy/r82_pol/_execute", nil, map[string]string{"name": "r82_pol", "action": "_execute"}, nil, roP)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 enrich execute unauthorized, got %d %s", st, raw)
	}
	adminP := &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}, isStaticAdmin: true}
	st, _, raw = doDirectR82AF(t, s.handleEnrichAPI, http.MethodPost, "/_enrich/policy/r82_pol/_execute", nil, map[string]string{"name": "r82_pol", "action": "_execute"}, nil, adminP)
	if st != http.StatusOK {
		t.Fatalf("expected 200 enrich execute authorized, got %d %s", st, raw)
	}

	// Backend QueryHits error path inside enrich execute.
	errMB := &mockErrBackendR82AF{MemoryBackend: mb, queryHitsErr: errors.New("forced query error")}
	sErr := NewServer("es_r82_feat_err", errMB, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = sErr.Close(context.Background()) })
	sErr.mu.Lock()
	sErr.indices["fidx"] = schema.CompileIndexSchema(sErr.dorisDB, "fidx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}, "title": {Type: "text"}},
	})
	sErr.enrichPolicies["r82_pol_err"] = map[string]any{
		"match": map[string]any{
			"indices":       []string{"fidx"},
			"match_field":   "tag",
			"enrich_fields": []string{"title"},
		},
	}
	sErr.mu.Unlock()
	st, _, raw = doDirectR82AF(t, sErr.handleEnrichAPI, http.MethodPost, "/_enrich/policy/r82_pol_err/_execute", nil, map[string]string{"name": "r82_pol_err", "action": "_execute"}, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 enrich execute continuing past backend err, got %d %s", st, raw)
	}

	// filterIncludeNode array leaf & non-match (L662-667).
	filtered, ok := filterIncludeNode([]any{"x", "y", "z"}, [][]string{{"1"}})
	if !ok {
		t.Fatalf("expected ok=true from filterIncludeNode on array index match")
	}
	arr, _ := filtered.([]any)
	if len(arr) != 1 || arr[0] != "y" {
		t.Fatalf("unexpected filterIncludeNode result: %#v", filtered)
	}

	// extractDataStreamBackingIndexNames with []map[string]any (L1245-1249).
	backing := extractDataStreamBackingIndexNames(map[string]any{
		"indices": []map[string]any{{"index_name": ".ds-a-000001"}, {"index_name": ".ds-a-000002"}},
	})
	if len(backing) != 2 || backing[0] != ".ds-a-000001" {
		t.Fatalf("unexpected backing indices: %#v", backing)
	}

	// handleTermsEnum unauthorized returning empty terms (L3676-3683).
	st, _, raw = doDirectR82AF(t, s.handleTermsEnum, http.MethodPost, "/fidx/_terms_enum", strings.NewReader(`{"field":"tag","size":5}`), map[string]string{"index": "fidx"}, nil, roP)
	if st != http.StatusOK && st != http.StatusForbidden {
		t.Fatalf("unexpected terms_enum unauthorized status %d: %s", st, raw)
	}

	// esFormatResponseWriter.Write for 204 and HEAD passThrough (L232-238).
	rec204 := httptest.NewRecorder()
	fw204 := &esFormatResponseWriter{ResponseWriter: rec204, statusCode: http.StatusNoContent, wroteHeader: false}
	fw204.WriteHeader(http.StatusNoContent)
	fw204.wroteHeader = false
	n, err := fw204.Write([]byte("ignored"))
	if err != nil || n != len("ignored") {
		t.Fatalf("unexpected esFormatResponseWriter 204 write: n=%d err=%v", n, err)
	}
	recHead := httptest.NewRecorder()
	fwHead := &esFormatResponseWriter{ResponseWriter: recHead, passThrough: true, isHead: true}
	n, err = fwHead.Write([]byte("ignored-head"))
	if err != nil || n != len("ignored-head") {
		t.Fatalf("unexpected esFormatResponseWriter HEAD write: n=%d err=%v", n, err)
	}

	// handleCatShards with hidden wildcard (L1946-1950).
	s.mu.Lock()
	s.indices[".hidden_r82"] = schema.CompileIndexSchema(s.dorisDB, ".hidden_r82", &esast.MappingSpec{})
	s.mu.Unlock()
	st, _, raw = doDirectR82AF(t, s.handleCatShards, http.MethodGet, "/_cat/shards/*?expand_wildcards=hidden", nil, map[string]string{"index": "*"}, nil, adminP)
	if st != http.StatusOK {
		t.Fatalf("expected 200 cat shards hidden, got %d %s", st, raw)
	}

	// handleCatCount method not allowed (L2033-2036).
	st, _, raw = doDirectR82AF(t, s.handleCatCount, http.MethodPost, "/_cat/count", nil, nil, nil, adminP)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 cat count POST, got %d %s", st, raw)
	}

	// scheduleAutoPromoteFieldR73 closed guard (L2541-2544).
	s.autoPromoteMu.Lock()
	prevClosed := s.autoPromoteClosed
	s.autoPromoteClosed = true
	s.autoPromoteMu.Unlock()
	s.scheduleAutoPromoteFieldR73("fidx", "dyn_field")
	s.autoPromoteMu.Lock()
	s.autoPromoteClosed = prevClosed
	s.autoPromoteMu.Unlock()

	// handleValidateQuery with FLS rules (L2982-2990).
	flsP := &securityPrincipalR67{
		username:           "fls_u",
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"fls_r": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{"fidx"},
						"privileges": []any{"read"},
						"field_security": map[string]any{
							"grant": []any{"title"},
						},
					},
				},
			},
		},
	}
	st, _, raw = doDirectR82AF(t, s.handleValidateQuery, http.MethodPost, "/fidx/_validate/query?explain=true", strings.NewReader(`{"query":{"term":{"tag":"a"}}}`), map[string]string{"index": "fidx"}, nil, flsP)
	if st != http.StatusOK {
		t.Fatalf("expected 200 validate query with FLS, got %d %s", st, raw)
	}
}

func TestRound82Cov_AdminFeat_R58Features(t *testing.T) {
	t.Parallel()

	s, _ := newSrvR82AF(t, "es_r82_r58", true)
	h := s.Handler()

	// compareAnyDocValues numeric <, >, == (L3903-3910).
	if compareAnyDocValues(1, 2) != -1 || compareAnyDocValues(3.5, 2.0) != 1 || compareAnyDocValues(4, 4.0) != 0 {
		t.Fatalf("compareAnyDocValues numeric comparisons failed")
	}

	// handlePITRound58 closed index & unauthorized (L554-562).
	s.mu.Lock()
	s.indices["r58_closed"] = schema.CompileIndexSchema(s.dorisDB, "r58_closed", &esast.MappingSpec{})
	s.closedIndices["r58_closed"] = true
	s.mu.Unlock()
	st, _, raw := doReqR82AF(t, h, http.MethodPost, "/r58_closed/_pit?keep_alive=1m", "", nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 PIT on closed index, got %d %s", st, raw)
	}
	s.mu.Lock()
	s.indices["r58_open"] = schema.CompileIndexSchema(s.dorisDB, "r58_open", &esast.MappingSpec{})
	s.mu.Unlock()
	roP := limitedPrincipalR82AF("r58_ro", "other", []string{"read"})
	s.SetAuth("elastic", "pass!", "")
	st, _, raw = doDirectR82AF(t, s.handlePITRound58, http.MethodPost, "/r58_open/_pit?keep_alive=1m", nil, map[string]string{"index": "r58_open"}, nil, roP)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 PIT unauthorized, got %d %s", st, raw)
	}

	// handleComposableOrLegacyTemplateRound58 builtin APM template & missing composed_of (L1402-1411, L1558-1561).
	adminHdr := basicHdrR82AF("elastic", "pass!")
	st, _, raw = doReqR82AF(t, h, http.MethodGet, "/_index_template/traces-apm@template", "", adminHdr)
	if st != http.StatusOK || !strings.Contains(raw, "traces-apm@template") {
		t.Fatalf("expected 200 builtin APM template, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/_index_template/bad_comp_tpl", `{"index_patterns":["bc*"],"composed_of":["does_not_exist"]}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing composed_of template, got %d %s", st, raw)
	}

	// handleResolveIndexRound58 data stream timestamp map (L2190-2193).
	s.mu.Lock()
	s.dataStreams["ds_r58"] = map[string]any{
		"name":      "ds_r58",
		"timestamp": map[string]any{"name": "@timestamp"},
	}
	s.mu.Unlock()
	st, _, raw = doReqR82AF(t, h, http.MethodGet, "/_resolve/index/ds_r58", "", adminHdr)
	if st != http.StatusOK || !strings.Contains(raw, "ds_r58") {
		t.Fatalf("expected 200 resolve index ds_r58, got %d %s", st, raw)
	}

	// writeCatResponseWithHelpCols with filter_path (L3196-3200).
	recCat := httptest.NewRecorder()
	fwCat := &esFormatResponseWriter{
		ResponseWriter: recCat,
		opts:           esResponseFormatOptions{filterPaths: []string{"name"}, pretty: true},
	}
	reqCat := httptest.NewRequest(http.MethodGet, "/_cat/indices?format=json&filter_path=name", nil)
	writeCatResponseWithHelpCols(fwCat, reqCat, []string{"name", "docs"}, []string{"name", "docs"}, []map[string]any{{"name": "i1", "docs": "1"}})
	if recCat.Code != http.StatusOK || !strings.Contains(recCat.Body.String(), "i1") {
		t.Fatalf("unexpected writeCatResponseWithHelpCols output: %d %s", recCat.Code, recCat.Body.String())
	}

	// handleCatTemplatesRound58 405 (L176-179).
	st, _, raw = doDirectR82AF(t, s.handleCatTemplatesRound58, http.MethodPost, "/_cat/templates", nil, nil, nil, &securityPrincipalR67{username: "elastic", isStaticAdmin: true})
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 cat templates POST, got %d %s", st, raw)
	}

	// ensureScrollStoreLocked & ensureTemplateStoresLocked on nil maps (L348-353, L923-928).
	bare := &Server{}
	bare.ensureScrollStoreLocked()
	bare.ensureTemplateStoresLocked()
	if bare.scrollContexts == nil || bare.invalidatedScrollSessions == nil || bare.templates == nil || bare.legacyTemplates == nil {
		t.Fatalf("expected initialized scroll and template stores")
	}

	// applyPITContextFilters missing pitID (L700-703).
	inFilters := map[string]*esast.Query{"a": {MatchAll: map[string]any{}}}
	if got := s.applyPITContextFilters("no_such_pit", []string{"a"}, inFilters); len(got) != 1 {
		t.Fatalf("expected unchanged aliasFilters for missing pitID")
	}

	// clearScrollTokens empty id (L893-895).
	allOK, _ := s.clearScrollTokens([]string{"  "}, false)
	if allOK {
		t.Fatalf("expected allSucceeded=false for blank scroll token")
	}

	// formatLegacyTemplateOutput Order & Priority (L1212-1216).
	ord := 7
	pri := 3
	outOrd := formatLegacyTemplateOutput(esast.IndexTemplateRequest{Order: &ord}, false)
	outPri := formatLegacyTemplateOutput(esast.IndexTemplateRequest{Priority: &pri}, false)
	if outOrd["order"] != 7 || outPri["order"] != 3 {
		t.Fatalf("unexpected formatLegacyTemplateOutput order values: %v %v", outOrd["order"], outPri["order"])
	}

	// isIndexExplicitlyHiddenLocked bool true (L1908-1911).
	s.mu.Lock()
	s.indexCustomSettings["hid_r58"] = map[string]any{"hidden": true}
	isHid := s.isIndexExplicitlyHiddenLocked("hid_r58")
	s.mu.Unlock()
	if !isHid {
		t.Fatalf("expected isIndexExplicitlyHiddenLocked=true")
	}

	// fieldCapsFilterFlags.allows noRuntime & noStandard (L2299-2304).
	if (fieldCapsFilterFlags{noRuntime: true}).allows(false, false, false, false, true, false) {
		t.Fatalf("expected noRuntime to reject runtime field")
	}
	if (fieldCapsFilterFlags{noStandard: true}).allows(false, false, false, false, false, true) {
		t.Fatalf("expected noStandard to reject standard field")
	}

	// expandNamesWithExclusions negatives only (L2421-2424).
	gotExp := expandNamesWithExclusions([]string{"-b"}, []string{"a", "b", "c"})
	if len(gotExp) != 2 {
		t.Fatalf("expected 2 entries from negative-only expansion, got %#v", gotExp)
	}

	// advanceArrayFilterPatterns empty pattern slice (L2533-2535).
	if _, matched := advanceArrayFilterPatterns([][]string{{}}, 0); !matched {
		t.Fatalf("expected matchedLeaf=true for empty pattern slice")
	}

	// stripDissectRightPadding heterogeneous multi-char delim (L3382-3384).
	_ = stripDissectRightPadding("abc: ", ":-", false)

	// extractTransformSourceIndices []string & unknown type (L3706-3709).
	if res := extractTransformSourceIndices(map[string]any{"index": []string{"i1", "i2"}}); len(res) != 2 {
		t.Fatalf("expected 2 transform source indices, got %#v", res)
	}
	if res := extractTransformSourceIndices(map[string]any{"index": 123}); res != nil {
		t.Fatalf("expected nil for invalid transform source index type, got %#v", res)
	}

	// collectRollupAggIntervalsAndFieldsR65 Terms & Histogram (L5186-5189).
	dims := make(map[string]bool)
	var ivs []int64
	collectRollupAggIntervalsAndFieldsR65(map[string]esast.AggSpec{
		"t": {Terms: &esast.TermsAggSpec{Field: "host.keyword"}},
		"h": {Histogram: &esast.HistogramAggSpec{Field: "latency", Interval: 10}},
	}, dims, &ivs)
	if !dims["host"] || !dims["latency"] {
		t.Fatalf("expected host & latency rollup dims, got %#v", dims)
	}

	// collectSourceDocsWithRuntimeForJob with runtime fields (L3629-3655, L3679-3683).
	s2, _ := newSrvR82AF(t, "es_r82_r58_rt", true)
	h2 := s2.Handler()
	st, _, raw = doReqR82AF(t, h2, http.MethodPut, "/rt_src", `{"mappings":{"properties":{"n":{"type":"long"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create rt_src failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h2, http.MethodPut, "/rt_src/_doc/1?refresh=true", `{"n":7}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("put rt_src doc failed (%d): %s", st, raw)
	}
	evalDocs, srcDocs, err := s2.collectSourceDocsWithRuntimeForJob(
		context.Background(),
		[]string{"rt_src"},
		map[string]any{"match_all": map[string]any{}},
		map[string]esast.FieldProperty{
			"doubled": {Type: "long", Script: map[string]any{"source": "emit(doc['n'].value * 2);"}},
		},
	)
	if err != nil || len(evalDocs) != 1 || len(srcDocs) != 1 {
		t.Fatalf("unexpected collectSourceDocsWithRuntimeForJob result: eval=%v src=%v err=%v", evalDocs, srcDocs, err)
	}
}

func TestRound82Cov_AdminFeat_Server(t *testing.T) {
	t.Parallel()

	s, _ := newSrvR82AF(t, "es_r82_srv", true)
	h := s.Handler()

	// Route dispatch branches (L2340-2342, L2352-2357, L2574-2577, L2901-2905).
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/_scripts/painless/_context/score", http.StatusOK},
		{http.MethodGet, "/_resolve/index", http.StatusOK},
		{http.MethodPost, "/_flush/synced", http.StatusOK},
		{http.MethodPost, "/nonexistent_fs/_flush/synced", http.StatusNotFound},
		{http.MethodGet, "/_security/_authenticate", http.StatusOK},
	} {
		st, _, raw := doReqR82AF(t, h, tc.method, tc.path, "", nil)
		if st != tc.want {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, st, raw)
		}
	}

	// handleCatRoot 405 (L4394-4397).
	st, _, raw := doDirectR82AF(t, s.handleCatRoot, http.MethodPost, "/_cat", nil, nil, nil, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 cat root POST, got %d %s", st, raw)
	}

	// findClosedTargetIndex with _all & expand_wildcards=closed (L5046-5050).
	s.mu.Lock()
	s.indices["srv_closed"] = schema.CompileIndexSchema(s.dorisDB, "srv_closed", &esast.MappingSpec{})
	s.closedIndices["srv_closed"] = true
	s.mu.Unlock()
	if got := s.findClosedTargetIndex(httptest.NewRequest(http.MethodGet, "/_all/_search?expand_wildcards=closed", nil), "_all"); got != "srv_closed" {
		t.Fatalf("expected srv_closed, got %q", got)
	}

	// handleCreateIndex validation errors (L5341-5345, L5462-5466, L5477-5480, L5487-5490).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/bad_synth", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"msg":{"type":"text","fields":{"raw":{"type":"keyword","synthetic_source_keep":"badval"}}}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad synthetic source, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/bad_ts_rt", `{"settings":{"index":{"mode":"time_series","routing_path":["host"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}},"runtime":{"host":{"type":"keyword","script":"emit('a');"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 tsdb runtime shadowing, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/bad_limits", `{"settings":{"index.mapping.total_fields.limit":1},"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 mapping limits exceeded, got %d %s", st, raw)
	}

	// handleIndexSettings TSDB preview (L3582-3591).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/ts_srv", `{"settings":{"index":{"mode":"time_series","routing_path":["host"],"time_series":{"start_time":"2026-01-01T00:00:00Z","end_time":"2027-01-01T00:00:00Z"}}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ts_srv failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodGet, "/ts_srv/_settings", "", nil)
	if st != http.StatusOK || !strings.Contains(raw, "time_series") {
		t.Fatalf("expected time_series settings, got %d %s", st, raw)
	}

	// Nil map guards on docRouting/docVersions/persistIndex/clusterSettings (L1151-1156, L1193-1200, L1249-1256, L1406-1413, L3211-3216).
	var nilSrv *Server
	nilSrv.persistIndex(context.Background(), "x", nil)
	bare := &Server{dorisDB: "db_bare", backend: NewMemoryBackend(false)}
	bare.mu.Lock()
	bare.setDocRoutingLockedR71("idx", "1", "r1")
	bare.mu.Unlock()
	if got := bare.getDocRouting("", "1"); got != "" {
		t.Fatalf("expected empty routing for empty index")
	}
	if got := (&Server{}).getDocRouting("idx", "1"); got != "" {
		t.Fatalf("expected empty routing on nil map")
	}
	if got := bare.getDocVersion("", "1"); got != 0 {
		t.Fatalf("expected 0 version for empty index")
	}
	if got := (&Server{}).getDocVersion("idx", "1"); got != 0 {
		t.Fatalf("expected 0 version on nil map")
	}
	bare.persistIndex(context.Background(), "i", &schema.IndexSchema{IndexName: "i", DorisTable: "t_i"})
	st, _, raw = doDirectR82AF(t, bare.handleClusterSettings, http.MethodPut, "/_cluster/settings", strings.NewReader(`{"persistent":{"search.max_buckets":100}}`), nil, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 bare handleClusterSettings, got %d %s", st, raw)
	}

	// resolveEffectiveReadRouting with SearchRouting and Routing (L1292-1297).
	s.mu.Lock()
	s.aliasMeta["al_sr"] = map[string]AliasMetadata{"ts_srv": {SearchRouting: "sr1"}}
	s.aliasMeta["al_r"] = map[string]AliasMetadata{"ts_srv": {Routing: "r1"}}
	s.mu.Unlock()
	if got := s.resolveEffectiveReadRouting("al_sr", "ts_srv", ""); got != "sr1" {
		t.Fatalf("expected sr1, got %q", got)
	}
	if got := s.resolveEffectiveReadRouting("al_r", "ts_srv", ""); got != "r1" {
		t.Fatalf("expected r1, got %q", got)
	}

	// parseAliasMetadata nil & unmarshalable (L5728-5734).
	if m := parseAliasMetadata(nil); m.Routing != "" {
		t.Fatalf("expected empty AliasMetadata for nil")
	}
	if m := parseAliasMetadata(make(chan int)); m.Routing != "" {
		t.Fatalf("expected empty AliasMetadata for unmarshalable value")
	}

	// prepareDocForRuntimeScript strict dynamic (L6534-6537).
	strictSch := &schema.IndexSchema{
		IndexName:  "strict_s",
		RawMapping: &esast.MappingSpec{Dynamic: "strict"},
	}
	outDoc := prepareDocForRuntimeScript(strictSch, map[string]any{"a": 1})
	if outDoc["__strict_doc_fields"] == nil {
		t.Fatalf("expected __strict_doc_fields marker on strict schema")
	}

	// extractHitSortValues numeric date string fallback (L6825-6827).
	dateSch := schema.CompileIndexSchema("es_db", "d_sort", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"ts": {Type: "date"}},
	})
	vals := extractHitSortValues(HitRow{ID: "1", Source: json.RawMessage(`{"ts":"1700000000000"}`)}, esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "ts", Order: "asc"}}}, dateSch)
	if len(vals) != 1 || vals[0] != int64(1700000000000) {
		t.Fatalf("expected parsed int64 date sort value, got %#v", vals)
	}

	// hasWildcardChildInclude prefix longer than include segments (L7140-7142).
	if hasWildcardChildInclude("a.b.c", []string{"a"}) {
		t.Fatalf("expected false when path is deeper than include")
	}

	// writeJSON encode error (L7512-7515).
	recWJ := httptest.NewRecorder()
	writeJSON(recWJ, http.StatusOK, make(chan int))
	if recWJ.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on writeJSON encode error, got %d", recWJ.Code)
	}
}

func TestRound82Cov_AdminFeat_SecurityRBAC(t *testing.T) {
	t.Parallel()

	s, _ := newSrvR82AF(t, "es_r82_sec", true)
	s.SetAuth("elastic", "AdminPass!", "")

	// pbkdf2HMACSHA256R67 invalid params (L140-146).
	if got := pbkdf2HMACSHA256R67([]byte("pw"), []byte("salt"), 0, 32); got != nil {
		t.Fatalf("expected nil for iter=0")
	}
	if got := pbkdf2HMACSHA256R67([]byte("pw"), []byte("salt"), 10, 2048); got != nil {
		t.Fatalf("expected nil for keyLen>1024")
	}

	// extractRolesListFromAnyR67 plain string (L255-258).
	if got := extractRolesListFromAnyR67(" admin_role "); len(got) != 1 || got[0] != "admin_role" {
		t.Fatalf("unexpected extractRolesListFromAnyR67 result: %#v", got)
	}

	// normalizeRoleDescriptorEntryR68 application missing resources/privileges (L897-903).
	norm := normalizeRoleDescriptorEntryR68(map[string]any{
		"applications": []any{map[string]any{"application": "kibana"}},
	})
	if apps, _ := norm["applications"].([]any); len(apps) != 1 {
		t.Fatalf("expected 1 normalized application entry, got %#v", norm["applications"])
	}

	// wildcardPatternSubsumesR69 empty & >256 len (L1228-1233).
	if !wildcardPatternSubsumesR69("", "") || wildcardPatternSubsumesR69("", "a") {
		t.Fatalf("empty wildcardPatternSubsumesR69 mismatch")
	}
	longPat := strings.Repeat("a", 260)
	if !wildcardPatternSubsumesR69(longPat, longPat) || wildcardPatternSubsumesR69(longPat, "b") {
		t.Fatalf("long wildcardPatternSubsumesR69 mismatch")
	}

	// mergeIntersectedFLSR68 only fsB has grant (L1391-1393).
	mergedFLS := mergeIntersectedFLSR68(map[string]any{}, map[string]any{"grant": []any{"f1"}})
	if m, ok := mergedFLS.(map[string]any); !ok || m["grant"] == nil {
		t.Fatalf("expected grant from fsB in mergeIntersectedFLSR68, got %#v", mergedFLS)
	}

	// roleHasAnyIndexRoleEntryLockedR69 nil, empty names, "all" (L2141-2151).
	if roleHasAnyIndexRoleEntryLockedR69(nil, []string{"read"}) {
		t.Fatalf("expected false for nil role")
	}
	if !roleHasAnyIndexRoleEntryLockedR69(map[string]any{
		"indices": []any{
			map[string]any{"names": []any{}, "privileges": []any{"read"}},
			map[string]any{"names": []any{"*"}, "privileges": []any{"all"}},
		},
	}, []string{"read"}) {
		t.Fatalf("expected true for role with all privilege")
	}

	// roleIndexEntriesMatchingTargetLockedR67 nil entry & allow_restricted_indices=false (L1846-1851).
	_, matched := roleIndexEntriesMatchingTargetLockedR67(map[string]any{
		"indices": []any{
			nil,
			map[string]any{"names": []any{"*"}, "privileges": []any{"read"}, "allow_restricted_indices": false},
		},
	}, ".security-7", nil, []string{"read"})
	if matched {
		t.Fatalf("expected restricted index denied when allow_restricted_indices=false")
	}

	// collectEffectiveRoleMapsLockedR67 service tokens (L1785-1790).
	s.mu.RLock()
	for _, svcName := range []string{"elastic/fleet-server-remote", "elastic/enterprise-search-server"} {
		rms, isSup := s.collectEffectiveRoleMapsLockedR67(&securityPrincipalR67{username: svcName, isServiceToken: true})
		if isSup || len(rms) != 1 {
			t.Fatalf("unexpected service token role maps for %s: %#v isSup=%v", svcName, rms, isSup)
		}
	}
	s.mu.RUnlock()

	// handleSecurityAuthenticateR67 missing creds -> 401 (L765-772).
	st, _, raw := doDirectR82AF(t, s.handleSecurityAuthenticateR67, http.MethodGet, "/_security/_authenticate", nil, nil, nil, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 authenticate without creds, got %d %s", st, raw)
	}

	// checkDynamicRBACR67 branches (L2419-2422, L2616-2619, L2625-2639, L2664-2668).
	superP := &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}, isStaticAdmin: true}
	dsMgrP := limitedPrincipalR82AF("ds_mgr", "ds_*", []string{"manage"})
	noDsP := limitedPrincipalR82AF("no_ds", "other_*", []string{"read"})
	dorisMonP := &securityPrincipalR67{
		username:           "mon",
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors:    map[string]any{"mon_r": map[string]any{"cluster": []any{"monitor"}}},
	}
	for _, tc := range []struct {
		method string
		path   string
		p      *securityPrincipalR67
		want   bool
	}{
		{http.MethodGet, "/_cluster/health", superP, true},
		{http.MethodPost, "/_data_stream/_modify", dsMgrP, true},
		{http.MethodPost, "/_data_stream/_migrate/ds_a", dsMgrP, true},
		{http.MethodPost, "/_data_stream/ds_a/_rollover", dsMgrP, true},
		{http.MethodPost, "/_data_stream/ds_a/_rollover", noDsP, false},
		{http.MethodGet, "/_doris/status", dorisMonP, true},
		{http.MethodPost, "/_doris/admin", dorisMonP, false},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		got := s.checkDynamicRBACR67(rec, req, tc.p)
		if got != tc.want {
			t.Fatalf("checkDynamicRBACR67(%s %s, %s) = %v, want %v (code=%d)", tc.method, tc.path, tc.p.username, got, tc.want, rec.Code)
		}
	}

	// isCallerUnauthorizedForSearchAppIndicesR81 uncreated index patterns (L5008-5014).
	readUncreatedReq := httptest.NewRequest(http.MethodPost, "/_application/search_application/app/_search", nil)
	readUncreatedReq = readUncreatedReq.WithContext(reqWithSecurityPrincipalR72(readUncreatedReq.Context(), dsMgrP))
	s.mu.RLock()
	unauth := s.isCallerUnauthorizedForSearchAppIndicesR81(readUncreatedReq, "app", []string{"uncreated_x"})
	authOK := s.isCallerUnauthorizedForSearchAppIndicesR81(readUncreatedReq, "app", []string{"ds_uncreated"})
	s.mu.RUnlock()
	if !unauth || authOK {
		t.Fatalf("unexpected isCallerUnauthorizedForSearchAppIndicesR81: unauth=%v authOK=%v", unauth, authOK)
	}

	// callerAuthorizedForTargetLockedR69 & callerHasDLSOrFLSOnIndexLockedR82 & checkItemRBACLockedR70 (L2220-2225, L2261-2267, L3553-3558, L3567-3572).
	supReq := httptest.NewRequest(http.MethodGet, "/idx", nil)
	supReq = supReq.WithContext(reqWithSecurityPrincipalR72(supReq.Context(), superP))
	monReq := httptest.NewRequest(http.MethodGet, "/idx", nil)
	monReq = monReq.WithContext(context.WithValue(monReq.Context(), monitoringBulkAuthorizedCtxKeyR68{}, true))
	var nilSrv *Server
	if !nilSrv.checkItemRBACLockedR70(supReq, "idx", []string{"read"}) {
		t.Fatalf("expected true for nil server checkItemRBACLockedR70")
	}
	s.mu.RLock()
	if ok, _ := s.callerAuthorizedForTargetLockedR69(supReq, "idx", []string{"read"}, false); !ok {
		t.Fatalf("expected superuser authorized")
	}
	if s.callerHasDLSOrFLSOnIndexLockedR82(supReq, "idx") {
		t.Fatalf("expected superuser no DLS/FLS")
	}
	if s.callerHasDLSOrFLSOnIndexLockedR82(readUncreatedReq, "nomatch_idx") {
		t.Fatalf("expected non-matching role no DLS/FLS")
	}
	if !s.checkItemRBACLockedR70(monReq, ".monitoring-es-7", []string{"write"}) || s.checkItemRBACLockedR70(monReq, "idx", []string{"write"}) || !s.checkItemRBACLockedR70(supReq, "idx", []string{"write"}) {
		t.Fatalf("expected true for monitoring (.monitoring-* only) & superuser checkItemRBACLockedR70")
	}
	s.mu.RUnlock()

	// applyFLSToRawDocBytesR68 superuser & invalid JSON (L3626-3629, L3639-3646).
	if got := string(s.applyFLSToRawDocBytesR68(supReq, "idx", []byte(`{"a":1}`))); got != `{"a":1}` {
		t.Fatalf("expected unchanged bytes for superuser FLS, got %s", got)
	}
	flsReq := httptest.NewRequest(http.MethodGet, "/ds_a", nil)
	flsReq = flsReq.WithContext(reqWithSecurityPrincipalR72(flsReq.Context(), &securityPrincipalR67{
		username:           "fls_r82",
		roles:              []string{"fls_r82_role"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"fls_r82_role": map[string]any{
				"indices": []any{map[string]any{"names": []any{"ds_*"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"a"}}}},
			},
		},
	}))
	if got := string(s.applyFLSToRawDocBytesR68(flsReq, "ds_a", []byte(`{bad json`))); got != `{bad json` {
		t.Fatalf("expected unchanged bytes on bad JSON FLS, got %s", got)
	}

	// applyDynamicFLSOnHitMapR68 superuser (L3952-3955).
	hm := map[string]any{"_index": "idx", "_source": map[string]any{"a": 1}}
	s.applyDynamicFLSOnHitMapR68(supReq, []string{"idx"}, hm)
	if hm["_source"] == nil {
		t.Fatalf("expected _source preserved for superuser")
	}
}

func TestRound82Cov_AdminFeat_R48Features(t *testing.T) {
	t.Parallel()

	s, _ := newSrvR82AF(t, "es_r82_r48", true)
	h := s.Handler()

	// Invalid rendered JSON in _render/template, _search/template, _msearch/template (L2021-2026, L2289-2294, L2445-2456).
	st, _, raw := doReqR82AF(t, h, http.MethodPost, "/_render/template", `{"source":"{bad json: {{v}}}","params":{"v":"oops"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 _render/template invalid json, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/_search/template", `{"source":"{bad json: {{v}}}","params":{"v":"oops"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 _search/template invalid json, got %d %s", st, raw)
	}
	msearchTplBody := "{\"index\":\"r48_idx\"}\n{\"source\":\"{bad json: {{v}}}\",\"params\":{\"v\":\"oops\"}}\n"
	st, doc, raw := doReqR82AF(t, h, http.MethodPost, "/_msearch/template", msearchTplBody, nil)
	if st != http.StatusOK || doc["responses"] == nil {
		t.Fatalf("expected 200 _msearch/template with per-item error, got %d %s", st, raw)
	}

	// handleIndexClose / handleIndexOpen unauthorized (L4732-4735, L4772-4783).
	roP := limitedPrincipalR82AF("r48_ro", "other", []string{"read"})
	st, _, raw = doDirectR82AF(t, s.handleIndexClose, http.MethodPost, "/_close", nil, nil, nil, roP)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 index close unauthorized, got %d %s", st, raw)
	}
	st, _, raw = doDirectR82AF(t, s.handleIndexOpen, http.MethodPost, "/_open", nil, nil, nil, roP)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 index open unauthorized, got %d %s", st, raw)
	}
	bare := &Server{dorisDB: "db_r48", backend: NewMemoryBackend(false), indices: map[string]*schema.IndexSchema{"r48_i": schema.CompileIndexSchema("db_r48", "r48_i", &esast.MappingSpec{})}}
	st, _, raw = doDirectR82AF(t, bare.handleIndexClose, http.MethodPost, "/r48_i/_close", nil, map[string]string{"index": "r48_i"}, nil, nil)
	if st != http.StatusOK || !bare.closedIndices["r48_i"] {
		t.Fatalf("expected 200 bare handleIndexClose, got %d %s", st, raw)
	}

	// handlePainlessExecute returning list & string (L506-512, L640-648).
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"emit(1); emit(2);"},"context":"field_map","context_setup":{"index":"missing","document":{}}}`, nil)
	if st != http.StatusOK && st != http.StatusBadRequest {
		t.Fatalf("unexpected painless execute status %d: %s", st, raw)
	}
	st, doc, raw = doReqR82AF(t, h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return 'hello';"}}`, nil)
	if st != http.StatusOK || doc["result"] != "hello" {
		t.Fatalf("expected result=hello from painless execute, got %d %s", st, raw)
	}

	// handleMTermVectors invalid version_type (L3214-3217).
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/_mtermvectors?version=1&version_type=bogus", `{"docs":[{"_index":"r48_idx","_id":"1"}]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 _mtermvectors invalid version_type, got %d %s", st, raw)
	}

	// handleRankEval failing sub-request (L3540-3547).
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/missing_rank_idx/_rank_eval", `{"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"missing_rank_idx","_id":"1","rating":1}]}],"metric":{"precision":{"k":1}}}`, nil)
	if st != http.StatusOK && st != http.StatusNotFound {
		t.Fatalf("unexpected rank_eval status %d: %s", st, raw)
	}

	// buildJoinInnerHitsEnvelope SeqNoPrimaryTerm with HasSeqNo=false (L5376-5381).
	env := buildJoinInnerHitsEnvelope([]HitRow{
		{ID: "1", Version: 3, HasSeqNo: false, Source: json.RawMessage(`{"a":1}`)},
		{ID: "2", Version: 0, HasSeqNo: false, Source: json.RawMessage(`{"a":2}`)},
	}, &esast.InnerHitsSpec{SeqNoPrimaryTerm: true}, nil)
	if hitsObj, ok := env["hits"].(map[string]any); !ok || hitsObj["total"] == nil {
		t.Fatalf("expected hits.total in buildJoinInnerHitsEnvelope output: %#v", env)
	}

	// isESVersionAtLeast77R48 empty, non-numeric, and 8.x (L6416-6426).
	if !isESVersionAtLeast77R48(&Server{}, nil) {
		t.Fatalf("expected true for empty ES version")
	}
	vNon := &Server{}
	vNon.SetTargetESVersion("abc.def")
	if !isESVersionAtLeast77R48(vNon, nil) {
		t.Fatalf("expected true for non-numeric ES version")
	}
	v8 := &Server{}
	v8.SetTargetESVersion("8.15.0")
	if !isESVersionAtLeast77R48(v8, nil) {
		t.Fatalf("expected true for 8.15.0")
	}

	// handleScriptsAPI HEAD empty id (L376-379).
	st, _, _ = doDirectR82AF(t, s.handleScriptsAPI, http.MethodHead, "/_scripts", nil, map[string]string{"id": ""}, nil, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 HEAD _scripts empty id, got %d", st)
	}

	// findMissingStoredScriptInRawBody empty & bad JSON (L968-974).
	if got := s.findMissingStoredScriptInRawBody(nil); got != "" {
		t.Fatalf("expected empty for nil body")
	}
	if got := s.findMissingStoredScriptInRawBody([]byte(`{bad`)); got != "" {
		t.Fatalf("expected empty for bad JSON body")
	}

	// handleTermVectors bad JSON (L3115-3118).
	st, _, raw = doReqR82AF(t, h, http.MethodPut, "/tv_idx", `{"mappings":{"properties":{"f":{"type":"text"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create tv_idx failed (%d): %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodPost, "/tv_idx/_termvectors/1", `{bad json`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 _termvectors bad json, got %d %s", st, raw)
	}

	// handleCatRecovery with bytes=kb and time=s (L3906-3912).
	st, _, raw = doReqR82AF(t, h, http.MethodGet, "/_cat/recovery/tv_idx?bytes=kb&time=s", "", nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 _cat/recovery, got %d %s", st, raw)
	}

	// 405 method guards on _cat/repositories, _cat/thread_pool, _cache/clear, _ilm/start (L3950-3953, L4150-4153, L4635-4638, L4670-4673).
	for _, tc := range []struct {
		fn     http.HandlerFunc
		method string
		path   string
	}{
		{s.handleCatRepositories, http.MethodPost, "/_cat/repositories"},
		{s.handleCatThreadPool, http.MethodPost, "/_cat/thread_pool"},
		{s.handleCacheClear, http.MethodDelete, "/_cache/clear"},
		{s.handleILMStart, http.MethodGet, "/_ilm/start"},
	} {
		st, _, raw = doDirectR82AF(t, tc.fn, tc.method, tc.path, nil, nil, nil, nil)
		if st != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for %s %s, got %d %s", tc.method, tc.path, st, raw)
		}
	}

	// handleCatSegments & handleIndexSegments on closed index without ignore_unavailable (L4025-4028, L4491-4494).
	s.mu.Lock()
	s.indices["r48_closed"] = schema.CompileIndexSchema(s.dorisDB, "r48_closed", &esast.MappingSpec{})
	s.closedIndices["r48_closed"] = true
	s.mu.Unlock()
	st, _, raw = doReqR82AF(t, h, http.MethodGet, "/_cat/segments/r48_closed", "", nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 _cat/segments closed, got %d %s", st, raw)
	}
	st, _, raw = doReqR82AF(t, h, http.MethodGet, "/r48_closed/_segments", "", nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 _segments closed, got %d %s", st, raw)
	}

	// queryHasNamedClauses Boosting & DisMax (L4843-4848).
	named := esast.Query{Term: map[string]esast.TermEntry{"a": {Value: "1", Name: "n1"}}}
	if !queryHasNamedClauses(&esast.Query{Boosting: &esast.BoostingQuery{Positive: named}}) {
		t.Fatalf("expected true for named boosting query")
	}
	if !queryHasNamedClauses(&esast.Query{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{named}}}) {
		t.Fatalf("expected true for named dis_max query")
	}
}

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
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newRound87CovCServer() (*Server, *MemoryBackend) {
	mem := NewMemoryBackend(false)
	srv := NewServer("es_compat", mem, transpiler.TranspilerOptions{ES8Compat: true})
	return srv, mem
}

func doRound87CovCReq(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doRound87CovCAuthReq(h http.Handler, method, path, body, user, pass string) *httptest.ResponseRecorder {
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

func addRound87CovCUser(s *Server, username, password string, roles []string) {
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

func addRound87CovCRole(s *Server, roleName string, role map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles[roleName] = role
}

type r87CovCFailBackend struct {
	*MemoryBackend
	failStreamLoad error
	failDeleteIDs  error
}

func (b *r87CovCFailBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, strict bool) error {
	if b.failStreamLoad != nil {
		return b.failStreamLoad
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, strict)
}

func (b *r87CovCFailBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	if b.failDeleteIDs != nil {
		return b.failDeleteIDs
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

type r87CovCRoundTripFunc func(*http.Request) (*http.Response, error)

func (f r87CovCRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func r87CovCJSONResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// ============================================================================
// 1. pkg/proxy/round61_server_crud_indices.go
// ============================================================================

func TestRound87CovC_R61CRUD_PutMappingAndApplyEdges(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	h := srv.Handler()
	ctx := context.Background()

	// TSDB index to trigger ValidateTSDBRuntimeShadowing (L2143-2148).
	rec := doRound87CovCReq(h, http.MethodPut, "/r87_tsdb_rt", `{
		"settings": {
			"index.mode": "time_series",
			"index.routing_path": ["host"]
		},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create tsdb failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound87CovCReq(h, http.MethodPut, "/r87_tsdb_rt/_mapping", `{
		"runtime": {
			"host": {"type": "keyword", "script": {"source": "emit('x')"}}
		}
	}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 shadowing dimension, got %d %s", rec.Code, rec.Body.String())
	}

	// Alias mapping validation failure (L2152-2156) and synthetic source failure (L2157-2162).
	rec = doRound87CovCReq(h, http.MethodPut, "/r87_map_edges", `{
		"mappings": {"properties": {"msg": {"type": "text"}}}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create map_edges failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound87CovCReq(h, http.MethodPut, "/r87_map_edges/_mapping", `{
		"properties": {
			"a1": {"type": "alias", "path": "a2"},
			"a2": {"type": "alias", "path": "a1"}
		}
	}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 cyclic alias, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound87CovCReq(h, http.MethodPut, "/r87_map_edges/_mapping", `{
		"_source": {"mode": "synthetic"},
		"properties": {
			"t1": {
				"type": "text",
				"fields": {
					"kw": {"type": "keyword", "synthetic_source_keep": "all"}
				}
			}
		}
	}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 synthetic_source_keep on keyword, got %d %s", rec.Code, rec.Body.String())
	}

	// applyPutMappingTargetR67: oldSchema==nil with custom settings (L2243-2246).
	srv.mu.Lock()
	srv.indexCustomSettings["r87_pm_custom"] = map[string]any{
		"index.mapping.total_fields.limit": 20,
		"number_of_shards":                 1,
	}
	srv.mu.Unlock()
	if st, _, _ := srv.applyPutMappingTargetR67(ctx, "r87_pm_custom", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"f1": {Type: "keyword"}},
	}, true, ""); st != 0 {
		t.Fatalf("applyPutMappingTargetR67 custom settings unexpected status %d", st)
	}

	// applyPutMappingTargetR67: ValidateMappingLimits failure (L2233-2235).
	srv.mu.Lock()
	if sch := srv.indices["r87_pm_custom"]; sch != nil {
		sch.MaxTotalFields = 2
	}
	srv.mu.Unlock()
	if st, _, _ := srv.applyPutMappingTargetR67(ctx, "r87_pm_custom", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"f2": {Type: "keyword"},
			"f3": {Type: "keyword"},
			"f4": {Type: "keyword"},
		},
	}, true, ""); st != http.StatusBadRequest {
		t.Fatalf("expected 400 mapping limit, got %d", st)
	}

	// applyPutMappingTargetR67: time_series with nil RawMapping / nil Source (L2250-2255).
	srv.mu.Lock()
	srv.indexCustomSettings["r87_pm_tsdb_nil"] = map[string]any{
		"index.mode":         "time_series",
		"index.routing_path": []any{"host"},
	}
	srv.mu.Unlock()
	_, _, _ = srv.applyPutMappingTargetR67(ctx, "r87_pm_tsdb_nil", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword"},
		},
	}, true, "")
}

func TestRound87CovC_R61CRUD_ScrollClearAndRegisterEdges(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	st := getOrCreateServerStateR61CRUD(srv)

	// Cleared session branch (L3885-3897).
	clearedSess := &scrollSessionStateR61CRUD{
		SessionNonce: 101,
		Index:        "r87_scr",
		Tokens:       []string{"r87_tok_cleared"},
		Cleared:      true,
	}
	st.mu.Lock()
	st.scrollSessions["r87_tok_cleared"] = clearedSess
	st.mu.Unlock()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_search/scroll", nil)
	rec := httptest.NewRecorder()
	srv.executeStatefulScrollR61CRUD(rec, req, "r87_tok_cleared", time.Minute)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared scroll, got %d", rec.Code)
	}

	// Expired session branch (L3885-3897).
	expiredSess := &scrollSessionStateR61CRUD{
		SessionNonce: 102,
		Index:        "r87_scr",
		Tokens:       []string{"r87_tok_expired"},
		ExpiresAtMs:  1,
	}
	st.mu.Lock()
	st.scrollSessions["r87_tok_expired"] = expiredSess
	st.mu.Unlock()
	rec = httptest.NewRecorder()
	srv.executeStatefulScrollR61CRUD(rec, req, "r87_tok_expired", time.Minute)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expired scroll, got %d", rec.Code)
	}

	// registerStatefulScrollForRequestR69: nil entry in openScrollList (L3632-3633)
	// and pendingScrollTokens init + >64 trim (L3663-3669).
	st.mu.Lock()
	st.openScrollList = append(st.openScrollList, nil)
	st.pendingScrollTokens = nil
	st.mu.Unlock()

	userReq := httptest.NewRequestWithContext(
		context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "scroll_reader",
			roles:    []string{"reader"},
		}),
		http.MethodPost,
		"/r87_scr/_search?scroll=1m",
		nil,
	)
	for i := 0; i < 66; i++ {
		code, _, _ := srv.registerStatefulScrollForRequestR69(
			userReq,
			"r87_init_tok",
			"r87_scr",
			&esast.SearchRequest{},
			nil,
			0,
			0,
			false,
			time.Minute,
		)
		if code != 0 {
			t.Fatalf("unexpected error registering scroll %d: %d", i, code)
		}
	}
}

func TestRound87CovC_R61CRUD_AliasesMappingsAndHealthEdges(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	h := srv.Handler()

	_ = doRound87CovCReq(h, http.MethodPut, "/r87_al_open", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_al_closed", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/.r87_hidden", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	srv.mu.Lock()
	srv.closedIndices["r87_al_closed"] = true
	srv.indices["r87_empty_map"] = &schema.IndexSchema{IndexName: "r87_empty_map", DorisDB: srv.dorisDB, DorisTable: "r87_empty_map"}
	srv.indexCustomSettings["r87_al_open"] = map[string]any{
		"number_of_shards":   0,
		"number_of_replicas": -1,
	}
	srv.mu.Unlock()

	// handleIndexAliasByNameR61CRUD: wildcard skipping closed (L2973-2974).
	rec := doRound87CovCReq(h, http.MethodPut, "/r87_al_*/_alias/r87_al_name?expand_wildcards=open", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("wildcard alias put failed: %d %s", rec.Code, rec.Body.String())
	}
	// PUT alias on missing concrete index (L2981-2983, L3031-3035).
	rec = doRound87CovCReq(h, http.MethodPut, "/r87_no_such_idx/_alias/r87_missing_al", `{}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 put alias missing index, got %d", rec.Code)
	}
	// DELETE alias on missing concrete index (L3071-3075).
	rec = doRound87CovCReq(h, http.MethodDelete, "/r87_no_such_idx/_alias/r87_missing_al", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 delete alias missing index, got %d", rec.Code)
	}
	// DELETE alias with empty CSV token (L3097-3098) and wildcard missing alias (L3127-3129).
	rec = doRound87CovCReq(h, http.MethodDelete, "/r87_al_open/_alias/r87_nope*,,r87_also_nope*", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 delete wildcard missing alias, got %d", rec.Code)
	}

	// handleGetMappingsWithTypesR61CRUD: allow_no_indices=false (L1757-1758),
	// nil/empty index with pathType (L1834-1839).
	rec = doRound87CovCReq(h, http.MethodGet, "/r87_absent_*/_mapping?allow_no_indices=false", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 get mapping missing wildcard, got %d", rec.Code)
	}
	reqMap := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/r87_empty_map,r87_absent_one/_mapping/_doc", nil)
	reqMap.SetPathValue("index", "r87_empty_map,r87_absent_one")
	reqMap.SetPathValue("type", "_doc")
	rec = httptest.NewRecorder()
	srv.handleGetMappingsWithTypesR61CRUD(rec, reqMap, false)

	// handleClusterHealthR61Admin: expand_wildcards=none (L703-704), hidden index (L710-711),
	// numShards<=0 & numReplicas<0 (L754-759).
	rec = doRound87CovCReq(h, http.MethodGet, "/_cluster/health/r87_al_*?expand_wildcards=none&level=indices", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("health expand_wildcards=none failed: %d", rec.Code)
	}
	rec = doRound87CovCReq(h, http.MethodGet, "/_cluster/health/.r87_*?expand_wildcards=open&level=indices", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("health hidden wildcard failed: %d", rec.Code)
	}
	rec = doRound87CovCReq(h, http.MethodGet, "/_cluster/health/r87_al_open?level=indices", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("health shards/replicas clamp failed: %d", rec.Code)
	}
}

func TestRound87CovC_R61CRUD_DeleteIndexAutoDimsAndHelpers(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	h := srv.Handler()
	ctx := context.Background()

	// Create two indices to attach to a data stream; delete the non-write backing index
	// with bm25Cache initialized and empty DorisDB (L2497-2499, L2541-2543, L2550-2552).
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_ds_old", `{"mappings":{"properties":{"m":{"type":"keyword"}}}}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_ds_cur", `{"mappings":{"properties":{"m":{"type":"keyword"}}}}`)
	srv.mu.Lock()
	srv.bm25Cache = newBM25CorpusCacheR67()
	if sch := srv.indices["r87_ds_old"]; sch != nil {
		sch.DorisDB = ""
	}
	srv.dataStreams["r87_ds"] = map[string]any{
		"name": "r87_ds",
		"indices": []any{
			map[string]any{"index_name": "r87_ds_old"},
			map[string]any{"index_name": "r87_ds_cur"},
		},
	}
	srv.mu.Unlock()
	rec := doRound87CovCReq(h, http.MethodDelete, "/r87_ds_old", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete backing index failed: %d %s", rec.Code, rec.Body.String())
	}

	// Delete denied via RBAC (L2472-2474).
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_del_sec", `{"mappings":{"properties":{"m":{"type":"keyword"}}}}`)
	addRound87CovCRole(srv, "r87_ro_role", map[string]any{
		"indices": []any{map[string]any{"names": []any{"r87_del_sec"}, "privileges": []any{"read"}}},
	})
	addRound87CovCUser(srv, "r87_del_user", "pass-one", []string{"r87_ro_role"})
	rec = doRound87CovCAuthReq(h, http.MethodDelete, "/r87_del_sec", "", "r87_del_user", "pass-one")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 delete denied, got %d %s", rec.Code, rec.Body.String())
	}

	// shredDocumentAndPersistAutoDimsR61CRUD (L4763-4771).
	vecSch := schema.CompileIndexSchema("es_compat", "r87_autodim", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector"},
		},
	})
	if _, _, err := srv.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(ctx, "r87_autodim", vecSch, "1", 1, false, json.RawMessage(`{"vec":[1.0,2.0,3.0]}`), ""); err != nil {
		t.Fatalf("shredDocumentCopyOnWriteAutoDimsWithRoutingR71 failed: %v", err)
	}

	// computeDocIgnoredFieldsR61CRUD (L3342-3358).
	igSch := schema.CompileIndexSchema("es_compat", "r87_ig", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"k1": {Type: "keyword", IgnoreAbove: 3},
			"k2": {Type: "keyword", IgnoreAbove: 3},
		},
	})
	_ = computeDocIgnoredFieldsR61CRUD(igSch, json.RawMessage(`{"k1":"abcdef","k2":"ghijkl"}`))

	// validateUpdateBodyFieldsR61CRUD malformed value after valid key (L5062-5063).
	_, _, _ = validateUpdateBodyFieldsR61CRUD([]byte(`{"doc": {invalid`))

	// checkTSDBImmutabilityOnUBQR61CRUD nested/non-map (L5151-5153, L5158-5160).
	tsSch := schema.CompileIndexSchema("es_compat", "r87_ts_ubq", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"a.b":        {Type: "keyword"},
		},
	})
	tsSch.IndexMode = "time_series"
	_ = checkTSDBImmutabilityOnUBQR61CRUD(tsSch, json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","a":"scalar"}`), json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","a":"scalar"}`))

	// validateAndEvolveExistingIndexR61CRUD dynamic:runtime exceeding limit (L4374-4376).
	rtSch := schema.CompileIndexSchema("es_compat", "r87_dyn_rt", &esast.MappingSpec{
		Dynamic: "runtime",
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "keyword"},
		},
	})
	rtSch.MaxTotalFields = 1
	srv.mu.Lock()
	srv.indices["r87_dyn_rt"] = rtSch
	srv.mu.Unlock()
	_, _ = srv.validateAndEvolveExistingIndexR61CRUD(ctx, true, "r87_dyn_rt", rtSch, []json.RawMessage{
		json.RawMessage(`{"a":"x","b":"y","c":"z"}`),
	})

	// ensureWritableIndexSchemaWithDocsErrR61CRUD: invalid TSDB settings in template (L4559-4561)
	// and nil indexCustomSettings init (L4681-4683).
	srv.mu.Lock()
	srv.templates["r87_bad_ts_tpl"] = esast.IndexTemplateRequest{
		IndexPatterns: []string{"r87_bad_ts_*"},
		Template: &esast.IndexCreateRequest{
			Settings: map[string]any{
				"index.mode":                   "time_series",
				"index.time_series.start_time": "not-a-date",
			},
			Mappings: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"@timestamp": {Type: "date"},
					"host":       {Type: "keyword"},
				},
			},
		},
	}
	srv.mu.Unlock()
	_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(ctx, nil, "r87_bad_ts_1", []json.RawMessage{json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1"}`)})

	srv2, _ := newRound87CovCServer()
	srv2.mu.Lock()
	srv2.indexCustomSettings = nil
	srv2.templates["r87_cs_tpl"] = esast.IndexTemplateRequest{
		IndexPatterns: []string{"r87_cs_*"},
		Template: &esast.IndexCreateRequest{
			Settings: map[string]any{
				"number_of_shards": 1,
			},
			Mappings: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"f": {Type: "keyword"},
				},
			},
		},
	}
	srv2.mu.Unlock()
	_, _ = srv2.ensureWritableIndexSchemaWithDocsErrR61CRUD(ctx, nil, "r87_cs_1", []json.RawMessage{json.RawMessage(`{"f":"v"}`)})
}

// ============================================================================
// 2. pkg/proxy/round48_features.go
// ============================================================================

func TestRound87CovC_R48_SearchTemplatesAndOverrides(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	h := srv.Handler()

	// handleRenderSearchTemplate invalid rendered JSON (L2022-2027).
	rec := doRound87CovCReq(h, http.MethodPost, "/_render/template", `{
		"source": "{\"query\": {{bad}}",
		"params": {"bad": "not-json"}
	}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 render invalid json, got %d %s", rec.Code, rec.Body.String())
	}

	// handleSearchTemplate invalid rendered JSON (L2290-2295).
	rec = doRound87CovCReq(h, http.MethodPost, "/_search/template", `{
		"source": "{\"query\": {{bad}}",
		"params": {"bad": "not-json"}
	}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 search template invalid json, got %d %s", rec.Code, rec.Body.String())
	}

	// handleMSearchTemplate invalid rendered JSON -> per-item error (L2446-2457).
	ndjson := "{}\n{\"source\":\"{\\\"query\\\": {{bad}}\",\"params\":{\"bad\":\"oops\"}}\n"
	rec = doRound87CovCReq(h, http.MethodPost, "/_msearch/template", ndjson)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 msearch template envelope, got %d %s", rec.Code, rec.Body.String())
	}

	// applyURLQueryOverridesToRenderedSearchJSON (L2217-2219, L2235-2237).
	raw := json.RawMessage(`{"query":{"match_all":{}}}`)
	_ = applyURLQueryOverridesToRenderedSearchJSON(raw, nil)
	badJSONReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_search?explain=true", nil)
	_ = applyURLQueryOverridesToRenderedSearchJSON(json.RawMessage(`{invalid`), badJSONReq)

	// coerceSearchTemplateNumericFields invalid JSON (L2117-2119).
	_ = coerceSearchTemplateNumericFields(json.RawMessage(`{invalid`))

	// mergeTemplateTopLevelSearchOptions (L2165) / bufferResponseWriter.Write (L2344-2346).
	bw := &bufferResponseWriter{}
	if _, err := bw.Write([]byte("ok")); err != nil {
		t.Fatalf("bufferResponseWriter.Write failed: %v", err)
	}
	if bw.status != http.StatusOK {
		t.Fatalf("expected status 200, got %d", bw.status)
	}
}

func TestRound87CovC_R48_SegmentsShardStoresAndSpecialQueries(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	h := srv.Handler()
	ctx := context.Background()

	// Closed index + handleIndexSegments (L4512-4514, L4521-4524).
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_seg_closed", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	srv.mu.Lock()
	srv.closedIndices["r87_seg_closed"] = true
	srv.mu.Unlock()
	rec := doRound87CovCReq(h, http.MethodGet, "/r87_seg_closed/_segments", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 closed index segments, got %d %s", rec.Code, rec.Body.String())
	}

	// RBAC denied on segments & shard_stores (L4512-4514, L4606-4608, L4619-4621).
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_seg_sec", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	addRound87CovCRole(srv, "r87_no_seg_role", map[string]any{
		"indices": []any{map[string]any{"names": []any{"other_idx"}, "privileges": []any{"read"}}},
	})
	addRound87CovCUser(srv, "r87_no_seg_user", "pass-two", []string{"r87_no_seg_role"})
	rec = doRound87CovCAuthReq(h, http.MethodGet, "/r87_seg_sec/_segments", "", "r87_no_seg_user", "pass-two")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 segments denied, got %d", rec.Code)
	}
	rec = doRound87CovCAuthReq(h, http.MethodGet, "/r87_seg_sec/_shard_stores", "", "r87_no_seg_user", "pass-two")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 shard_stores denied, got %d", rec.Code)
	}
	rec = doRound87CovCAuthReq(h, http.MethodGet, "/_shard_stores", "", "r87_no_seg_user", "pass-two")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 all shard_stores denied, got %d", rec.Code)
	}

	// hasSpecialLookupInQuery: Wrapper + ScriptScore + Bool.MustNot (L5182-5184, L5205-5207, L5226-5228).
	perc := &esast.PercolateQuery{Field: "query", Document: map[string]any{"x": 1}}
	if !hasSpecialLookupInQuery(&esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{Percolate: perc}}}) {
		t.Fatal("expected wrapper special lookup true")
	}
	if !hasSpecialLookupInQuery(&esast.Query{Bool: &esast.BoolQuery{MustNot: esast.QuerySlice{{Percolate: perc}}}}) {
		t.Fatal("expected must_not special lookup true")
	}
	if !hasSpecialLookupInQuery(&esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{Percolate: perc}}}) {
		t.Fatal("expected script_score special lookup true")
	}

	// preResolveSpecialQueriesInQuery: has_child (max & min score_mode + nil schema target)
	// and has_parent (nil schema target) (L5622-5623, L5698-5700, L5705-5707, L5780-5781, L5846-5847).
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_join", `{
		"mappings": {
			"properties": {
				"rel": {"type": "join", "relations": {"parent": "child"}},
				"tag": {"type": "keyword"}
			}
		}
	}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_join/_doc/p1?refresh=true", `{"rel":"parent","tag":"root"}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_join/_doc/c1?routing=p1&refresh=true", `{"rel":{"name":"child","parent":"p1"},"tag":"alpha"}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_join/_doc/c2?routing=p1&refresh=true", `{"rel":{"name":"child","parent":"p1"},"tag":"beta"}`)

	for _, sm := range []string{"max", "min"} {
		_, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"r87_join", "r87_missing_sch"}, &esast.Query{
			HasChild: &esast.HasChildQuery{
				Type:      "child",
				ScoreMode: sm,
				Query:     esast.Query{MatchAll: map[string]any{}},
			},
		})
		if err != nil {
			t.Fatalf("has_child score_mode=%s failed: %v", sm, err)
		}
	}
	_, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"r87_join", "r87_missing_sch"}, &esast.Query{
		HasParent: &esast.HasParentQuery{
			ParentType: "parent",
			Query:      esast.Query{MatchAll: map[string]any{}},
		},
	})
	if err != nil {
		t.Fatalf("has_parent failed: %v", err)
	}

	// isESVersionAtLeast77R48 (L6403-6405, L6411-6413).
	srv7 := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
	srv7.SetTargetESVersion("not-a-ver")
	_ = isESVersionAtLeast77R48(srv7, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
	srv7.SetTargetESVersion("8.0.0")
	_ = isESVersionAtLeast77R48(srv7, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))

	// extractJoinRelationAndParent nil/empty edges (L6025-6027).
	_, _ = extractJoinRelationAndParent(nil, "rel")

	// handlePainlessExecute emit context returning empty/nil (L511-513) & object default return (L646).
	srvNoAuth, _ := newRound87CovCServer()
	rec = doRound87CovCReq(srvNoAuth.Handler(), http.MethodPost, "/_scripts/painless/_execute", `{
		"script": {"source": "if (false) { emit('x'); }"},
		"context": "keyword_field",
		"context_setup": {"document": {"a": "b"}}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("painless emit empty failed: %d %s", rec.Code, rec.Body.String())
	}

	// handleRankEval with metricDet nil fallback / failing item search (L3567-3569, L3644-3646).
	_ = doRound87CovCReq(srvNoAuth.Handler(), http.MethodPut, "/r87_join", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`)
	rec = doRound87CovCReq(srvNoAuth.Handler(), http.MethodPost, "/r87_join/_rank_eval", `{
		"requests": [
			{
				"id": "q1",
				"request": {"query": {"match_all": {}}},
				"ratings": [{"_index": "r87_join", "_id": "p1", "rating": 1}]
			}
		],
		"metric": {"precision": {"k": 1, "relevant_rating_threshold": 1}}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("rank_eval failed: %d %s", rec.Code, rec.Body.String())
	}

	// handleCatAllocation / handleCatFielddata / handleCatRepositories / handleCatTemplates / handleILMStatus / handleIndexClose.
	rec = doRound87CovCAuthReq(h, http.MethodGet, "/_cat/allocation", "", "r87_no_seg_user", "pass-two")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cat allocation, got %d", rec.Code)
	}
	rec = doRound87CovCReq(h, http.MethodGet, "/_cat/fielddata/r87_missing_fd", "")
	_ = rec
	rec = doRound87CovCReq(h, http.MethodGet, "/_ilm/status", "")
	_ = rec
	rec = doRound87CovCReq(h, http.MethodPost, "/r87_seg_sec/_close", "")
	_ = rec
}

// ============================================================================
// 3. pkg/proxy/round63_modules_ingest.go
// ============================================================================

func TestRound87CovC_R63Ingest_OLE2AndHelpers(t *testing.T) {
	t.Parallel()

	// Build a minimal valid 512-byte-sector OLE2 file with FAT (sec 0), Directory (sec 1),
	// MiniFAT (sec 2), and MiniStream (sec 3) containing a "WordDocument" mini-stream.
	const secSize = 512
	raw := make([]byte, secSize*5)
	binary.LittleEndian.PutUint16(raw[30:32], 9)    // secShift = 9 (512B)
	binary.LittleEndian.PutUint16(raw[32:34], 6)    // miniShift = 6 (64B)
	binary.LittleEndian.PutUint32(raw[48:52], 1)    // firstDirSec = 1
	binary.LittleEndian.PutUint32(raw[56:60], 4096) // miniCutoff = 4096
	binary.LittleEndian.PutUint32(raw[60:64], 2)    // firstMiniFATSec = 2
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(raw[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(raw[76:80], 0) // FAT at sector 0

	// Sector 0: FAT
	fatOff := secSize * 1
	binary.LittleEndian.PutUint32(raw[fatOff+0:fatOff+4], 0xFFFFFFFD)   // FAT sect
	binary.LittleEndian.PutUint32(raw[fatOff+4:fatOff+8], 0xFFFFFFFE)   // Dir EOF
	binary.LittleEndian.PutUint32(raw[fatOff+8:fatOff+12], 0xFFFFFFFE)  // MiniFAT EOF
	binary.LittleEndian.PutUint32(raw[fatOff+12:fatOff+16], 0xFFFFFFFE) // MiniStream EOF

	// Sector 1: Directory (Root Entry + WordDocument stream)
	dirOff := secSize * 2
	rootName := utf16.Encode([]rune("Root Entry\x00"))
	for i, u := range rootName {
		binary.LittleEndian.PutUint16(raw[dirOff+i*2:dirOff+i*2+2], u)
	}
	binary.LittleEndian.PutUint16(raw[dirOff+64:dirOff+66], uint16(len(rootName)*2))
	raw[dirOff+66] = 5                                             // Root storage
	binary.LittleEndian.PutUint32(raw[dirOff+116:dirOff+120], 3)   // miniStream starts at sec 3
	binary.LittleEndian.PutUint32(raw[dirOff+120:dirOff+124], 128) // miniStream size

	eOff := dirOff + 128
	wdName := utf16.Encode([]rune("WordDocument\x00"))
	for i, u := range wdName {
		binary.LittleEndian.PutUint16(raw[eOff+i*2:eOff+i*2+2], u)
	}
	binary.LittleEndian.PutUint16(raw[eOff+64:eOff+66], uint16(len(wdName)*2))
	raw[eOff+66] = 2                                         // Stream
	binary.LittleEndian.PutUint32(raw[eOff+116:eOff+120], 0) // starts at mini-sector 0
	binary.LittleEndian.PutUint32(raw[eOff+120:eOff+124], 5) // 5 bytes (< miniCutoff)

	// Sector 2: MiniFAT
	mfOff := secSize * 3
	binary.LittleEndian.PutUint32(raw[mfOff:mfOff+4], 0xFFFFFFFE)

	// Sector 3: MiniStream data
	msOff := secSize * 4
	copy(raw[msOff:], "hello")

	streams := parseOLE2StreamsRound63(raw)
	if string(streams["WordDocument"]) != "hello" {
		t.Fatalf("expected WordDocument='hello', got %q", string(streams["WordDocument"]))
	}

	// ValidateGeoGridProcessorR64 (L3007-3009, L3023-3025).
	if err := ValidateGeoGridProcessorR64(nil); err == nil {
		t.Fatal("expected error for nil config")
	}
	if err := ValidateGeoGridProcessorR64(map[string]any{
		"field":         "loc",
		"tile_type":     "geotile",
		"target_format": "bogus",
	}); err == nil {
		t.Fatal("expected error for unsupported target_format")
	}

	// geotileYToLatJavaR66 large |x| and negative x (L3042-3047).
	_ = geotileYToLatJavaR66(1000, 1.0)
	_ = geotileYToLatJavaR66(-1000, 1.0)

	// verifySecurityAPIKeySecretAndExpiryR66 (L3836-3838, L3844-3846).
	if verifySecurityAPIKeySecretAndExpiryR66(nil, "s", time.Now()) {
		t.Fatal("expected false for nil api key object")
	}
	if verifySecurityAPIKeySecretAndExpiryR66(map[string]any{"expiration": int64(1)}, "s", time.Now()) {
		t.Fatal("expected false for expired api key")
	}

	// resolveRolesForSecurityUserR64 (L3852-3854, L3864-3866).
	if _, exists, _ := resolveRolesForSecurityUserR64("", nil, nil); exists {
		t.Fatal("expected not exists for empty username")
	}
	_, exists, _ := resolveRolesForSecurityUserR64("u1", map[string]map[string]any{
		"u1": {"enabled": true, "roles": 123},
	}, nil)
	if !exists {
		t.Fatal("expected exists=true for enabled user with invalid roles")
	}

	// esqlStripConversionWrappersR64 with quotes/backticks (L3986-3990).
	_ = esqlStripConversionWrappersR64("TO_STRING('a''b')")
	_ = esqlStripConversionWrappersR64("TO_STRING(`a.b`)")

	// readZipFileBoundedRemainingRound63 nil/zero remaining (L1483-1485).
	zeroRem := int64(0)
	if _, err := readZipFileBoundedRemainingRound63(nil, &zeroRem); err == nil {
		t.Fatal("expected error for zero remaining")
	}

	// decodeBase64FlexibleRound63 oversize cleaned string.
	if _, err := decodeBase64FlexibleRound63("not valid!@#"); err == nil {
		t.Fatal("expected invalid base64 error")
	}

	// truncateAttachmentTextRound63 (L2182-2184), NormalizeIngestUserAgentRound63 (L2197-2199),
	// ExtractGrokCheckedRound63 (L2228-2230), ExtractDissectCheckedRound63 (L2237-2239),
	// cloneAliasFiltersMapR66 (L3259-3261), lookupConstantKeywordValueR64 (L3665-3667).
	_ = truncateAttachmentTextRound63("hello", 2)
	NormalizeIngestUserAgentRound63(nil, "", nil)
	_, _ = ExtractGrokCheckedRound63("[", "abc")
	_, _ = ExtractDissectCheckedRound63("", "abc")
	_ = cloneAliasFiltersMapR66(map[string]*esast.Query{"a": {MatchAll: map[string]any{}}})
	_ = lookupConstantKeywordValueR64(nil, "env")
}

func TestRound87CovC_R63Ingest_MLTPercolateAndTermsEnumAuth(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	h := srv.Handler()
	ctx := context.Background()

	_ = doRound87CovCReq(h, http.MethodPut, "/r87_mlt_idx", `{"mappings":{"properties":{"body":{"type":"text"}}}}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_mlt_idx/_doc/1?refresh=true", `{"body":"hello world sample"}`)

	// preResolveMoreLikeThisQueryRound63: missing target/schema + auth blocked (L557-562, L573-575).
	_, _ = srv.preResolveMoreLikeThisQueryRound63(ctx, []string{"r87_no_such_mlt"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{map[string]any{"_index": "r87_no_such_mlt", "_id": "1"}},
	})
	_, _ = srv.preResolveMoreLikeThisQueryRound63(ctx, []string{"r87_mlt_idx"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{map[string]any{"_index": "r87_mlt_idx", "_id": "1"}},
	})

	// preResolveMultiTargetPercolateRound63: nil schema target + non-percolator + auth blocked (L1070-1071, L1094-1096).
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_perc", `{
		"mappings": {"properties": {"query": {"type": "percolator"}, "msg": {"type": "text"}}}
	}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_perc/_doc/pq1?refresh=true", `{"query":{"match":{"msg":"hello"}}}`)
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(ctx, []string{"r87_perc", "r87_mlt_idx", "r87_nil_sch"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello"},
	})

	// Auth-configured path without HTTP request (L1094-1096) and RBAC denied (L1102-1103).
	addRound87CovCRole(srv, "r87_te_role", map[string]any{
		"indices": []any{map[string]any{"names": []any{"r87_mlt_idx"}, "privileges": []any{"read"}}},
	})
	addRound87CovCUser(srv, "r87_te_user", "pass-three", []string{"r87_te_role"})
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(ctx, []string{"r87_perc", "r87_mlt_idx"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello"},
	})

	deniedReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r87_perc/_search", nil)
	deniedReq.SetBasicAuth("r87_te_user", "pass-three")
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(
		withSearchExecMetaR61Search(ctx, &searchExecMetaR61Search{httpReq: deniedReq, isES8: true}),
		[]string{"r87_perc", "r87_mlt_idx"},
		&esast.PercolateQuery{Field: "query", Document: map[string]any{"msg": "hello"}},
	)

	// resolveAuthorizedTermsEnumTargetsAndFiltersR66:
	// - superuser role map (L3310-3312)
	// - principal with roles and no securityRoles (L3313-3315)
	// - rawIndex="*" (len(inclPats)==0) (L3366-3368)
	// - exclusion pattern "-r87_*" (L3370-3372)
	// - direct auth with alias filter (L3395-3398)
	superReq := httptest.NewRequestWithContext(
		context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "r87_sup",
			roles:    []string{"r87_sup_role"},
		}),
		http.MethodPost,
		"/r87_mlt_idx/_terms_enum",
		nil,
	)
	addRound87CovCRole(srv, "r87_sup_role", map[string]any{
		"cluster": []any{"all"},
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
	})
	afMap := map[string]*esast.Query{"r87_mlt_idx": {MatchAll: map[string]any{}}}
	srv.mu.Lock()
	srv.aliases["r87_te_al"] = []string{"r87_mlt_idx"}
	srv.mu.Unlock()
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(superReq, "r87_te_al", []string{"r87_mlt_idx"}, afMap, "body")

	userReq := httptest.NewRequestWithContext(
		context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "r87_te_user",
			roles:    []string{"r87_te_role"},
		}),
		http.MethodPost,
		"/r87_mlt_idx,-r87_te_*/_terms_enum",
		nil,
	)
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(userReq, "r87_mlt_idx,-r87_te_*", []string{"r87_mlt_idx"}, afMap, "body")
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(userReq, "*", []string{"r87_perc"}, afMap, "msg")

	// finalizeReroutedDestinationWithPrincipalR71 with second reroute (L2562-2564).
	srv.mu.Lock()
	srv.pipelines["r87_hop_pipe"] = map[string]any{
		"processors": []any{
			map[string]any{
				"set": map[string]any{"field": "_index", "value": "r87_hop_final"},
			},
		},
	}
	srv.indexDefaultPipelines["r87_hop_mid"] = "r87_hop_pipe"
	srv.mu.Unlock()
	res := IngestWriteResultRound61{
		TargetIndex: "r87_hop_mid",
		DocID:       "1",
		Doc:         json.RawMessage(`{"a":"b"}`),
	}
	_, _, _ = srv.finalizeReroutedDestinationWithPrincipalR71("r87_src", &res, nil)
}

// ============================================================================
// 4. pkg/proxy/round61_tasks_ingest.go
// ============================================================================

func TestRound87CovC_R61Tasks_RemoteReindexEdges(t *testing.T) {
	t.Parallel()

	rawMem := NewMemoryBackend(false)
	failBE := &r87CovCFailBackend{MemoryBackend: rawMem}
	srv := NewServer("es_compat", failBE, transpiler.TranspilerOptions{ES8Compat: true})
	h := srv.Handler()
	srv.SetRemoteReindexWhitelistForTest("remote.example.test:9200")
	srv.SetRemoteReindexAllowPrivateIPs(true)
	srv.SetRemoteReindexTransport(r87CovCRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/_search") {
			return r87CovCJSONResp(http.StatusOK, `{
				"_scroll_id": "",
				"hits": {
					"total": {"value": 1, "relation": "eq"},
					"hits": [
						{"_index": "rsrc", "_id": "1", "_version": 1, "_source": {"tenant": "denied", "msg": "hi"}}
					]
				}
			}`), nil
		}
		return r87CovCJSONResp(http.StatusOK, `{}`), nil
	}))

	_ = doRound87CovCReq(h, http.MethodPut, "/r87_rem_dest", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"msg":{"type":"text"}}}}`)
	addRound87CovCRole(srv, "r87_rem_no_write", map[string]any{
		"indices": []any{map[string]any{"names": []any{"other"}, "privileges": []any{"read"}}},
	})
	addRound87CovCUser(srv, "r87_rem_denied_u", "pass-four", []string{"r87_rem_no_write"})

	remMap := map[string]any{"host": "http://remote.example.test:9200"}
	body := []byte(`{"source":{"remote":{"host":"http://remote.example.test:9200"},"index":"rsrc"},"dest":{"index":"r87_rem_dest"}}`)

	// RBAC denied on destination (L3387-3391).
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_reindex?wait_for_completion=true", bytes.NewReader(body))
	req.SetBasicAuth("r87_rem_denied_u", "pass-four")
	rec := httptest.NewRecorder()
	srv.executeRemoteReindexRound61(rec, req, time.Now(), body, remMap, -1, true, 0)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 remote reindex denied, got %d %s", rec.Code, rec.Body.String())
	}

	// Auto-create blocked on missing destination (L3401-3404).
	srvAuto, _ := newRound87CovCServer()
	srvAuto.SetRemoteReindexWhitelistForTest("remote.example.test:9200")
	srvAuto.SetRemoteReindexAllowPrivateIPs(true)
	srvAuto.mu.Lock()
	srvAuto.clusterPersistentSettings = map[string]any{"action.auto_create_index": "false"}
	srvAuto.mu.Unlock()
	missBody := []byte(`{"source":{"remote":{"host":"http://remote.example.test:9200"},"index":"rsrc"},"dest":{"index":"r87_rem_missing"}}`)
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_reindex?wait_for_completion=true", bytes.NewReader(missBody))
	rec = httptest.NewRecorder()
	srvAuto.executeRemoteReindexRound61(rec, req, time.Now(), missBody, remMap, -1, true, 0)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 auto_create disabled, got %d %s", rec.Code, rec.Body.String())
	}

	// Destination DLS violation with conflicts=proceed and abort (L3738-3757).
	srv.mu.Lock()
	srv.clusterPersistentSettings = nil
	srv.mu.Unlock()
	addRound87CovCRole(srv, "r87_rem_dls_role", map[string]any{
		"indices": []any{map[string]any{
			"names":      []any{"r87_rem_dest"},
			"privileges": []any{"all"},
			"query":      map[string]any{"term": map[string]any{"tenant": "allowed"}},
		}},
	})
	addRound87CovCUser(srv, "r87_rem_dls_u", "pass-five", []string{"r87_rem_dls_role"})

	dlsPrincipal := &securityPrincipalR67{username: "r87_rem_dls_u", roles: []string{"r87_rem_dls_role"}}
	req = httptest.NewRequestWithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, dlsPrincipal), http.MethodPost, "/_reindex?wait_for_completion=true", bytes.NewReader(body))
	req.SetBasicAuth("r87_rem_dls_u", "pass-five")
	rec = httptest.NewRecorder()
	srv.executeRemoteReindexRound61(rec, req, time.Now(), body, remMap, -1, true, 0)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 DLS abort, got %d %s", rec.Code, rec.Body.String())
	}

	proceedBody := []byte(`{"conflicts":"proceed","source":{"remote":{"host":"http://remote.example.test:9200"},"index":"rsrc"},"dest":{"index":"r87_rem_dest"}}`)
	req = httptest.NewRequestWithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, dlsPrincipal), http.MethodPost, "/_reindex?wait_for_completion=true", bytes.NewReader(proceedBody))
	req.SetBasicAuth("r87_rem_dls_u", "pass-five")
	rec = httptest.NewRecorder()
	srv.executeRemoteReindexRound61(rec, req, time.Now(), proceedBody, remMap, -1, true, 0)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 DLS proceed envelope, got %d %s", rec.Code, rec.Body.String())
	}

	// StreamLoad error (L3915-3918).
	supPrincipal := &securityPrincipalR67{username: "r87_rem_admin", roles: []string{"superuser"}}
	failBE.failStreamLoad = errors.New("stream load boom")
	req = httptest.NewRequestWithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, supPrincipal), http.MethodPost, "/_reindex?wait_for_completion=true", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	srv.executeRemoteReindexRound61(rec, req, time.Now(), body, remMap, -1, true, 0)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 stream load error, got %d %s", rec.Code, rec.Body.String())
	}
	failBE.failStreamLoad = nil

	// Cancelled context after batch (L3938-3941): cancel inside the fake search RoundTrip
	// so doRemoteJSON returns 200 and applyTaskThrottleAndProgressRound60 sees ctx.Done().
	cancCtx, cancel := context.WithCancel(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, supPrincipal))
	srv.SetRemoteReindexTransport(r87CovCRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		cancel()
		return r87CovCJSONResp(http.StatusOK, `{
			"_scroll_id": "scr1",
			"hits": {
				"total": {"value": 1, "relation": "eq"},
				"hits": [
					{"_index": "rsrc", "_id": "2", "_version": 1, "_source": {"tenant": "ok", "msg": "bye"}}
				]
			}
		}`), nil
	}))
	req = httptest.NewRequestWithContext(cancCtx, http.MethodPost, "/_reindex?wait_for_completion=true", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	srv.executeRemoteReindexRound61(rec, req, time.Now(), body, remMap, -1, true, 0)
}

func TestRound87CovC_R61Tasks_PreflightAndHelpers(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	h := srv.Handler()
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_task_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)

	// validateRemoteReindexHostSyntaxRound61 invalid/empty port (L2714-2719).
	if err := validateRemoteReindexHostSyntaxRound61("http://example.com:"); err == nil {
		t.Fatal("expected error for empty port")
	}
	if err := validateRemoteReindexHostSyntaxRound61("http://example.com:99999"); err == nil {
		t.Fatal("expected error for out-of-range port")
	}

	// checkDestAutoCreateIndexExactRound61 nil server & empty CSV token (L2727-2729, L2743-2744).
	var nilSrv *Server
	if st, _, _ := nilSrv.checkDestAutoCreateIndexExactRound61("x"); st != 0 {
		t.Fatalf("expected 0 for nil server, got %d", st)
	}
	srv.mu.Lock()
	srv.clusterPersistentSettings = map[string]any{"action.auto_create_index": ", -r87_deny_*"}
	srv.mu.Unlock()
	if st, _, _ := srv.checkDestAutoCreateIndexExactRound61("r87_deny_1"); st != http.StatusNotFound {
		t.Fatalf("expected 404 denied pattern, got %d", st)
	}

	// checkByQueryWaitForActiveShardsRound61: invalid value & slices>1 (L2801-2803, L2810-2819, L2854-2856).
	badWReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_update_by_query?wait_for_active_shards=bogus", nil)
	if st, _ := srv.checkByQueryWaitForActiveShardsRound61(badWReq, []string{"r87_task_idx"}, time.Now(), -1, 1); st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid wait_for_active_shards, got %d", st)
	}
	unavailReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_update_by_query?wait_for_active_shards=3", nil)
	if st, _ := srv.checkByQueryWaitForActiveShardsRound61(unavailReq, []string{"r87_task_idx"}, time.Now(), -1, 2); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 unavailable shards, got %d", st)
	}

	// checkByQueryPointInTimeConflictRound61 (L3081-3083, L3092-3094).
	if conflict, _ := nilSrv.checkByQueryPointInTimeConflictRound61("idx", "1", nil); conflict {
		t.Fatal("expected false for nil server")
	}
	srv.mu.Lock()
	srv.docVersions["r87_task_idx"] = map[string]int64{"d1": 2}
	srv.docSeqNos["r87_task_idx"] = map[string]int64{"d1": 2}
	srv.mu.Unlock()
	if conflict, _ := srv.checkByQueryPointInTimeConflictRound61("r87_task_idx", "d1", map[string]map[string]int64{"r87_task_idx": {}}); !conflict {
		t.Fatal("expected conflict=true")
	}

	// validateMaxDocsAndSizePreflightRound61 (L2226-2229, L2231-2233, L2263-2265).
	rec := httptest.NewRecorder()
	_, st, _, _ := validateMaxDocsAndSizePreflightRound61(rec, srv, nil, false, map[string]any{"size": "abc"}, 1, false, false)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad body size, got %d", st)
	}
	_, st, _, _ = validateMaxDocsAndSizePreflightRound61(rec, srv, nil, false, map[string]any{"size": -1}, 1, false, false)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 negative body size, got %d", st)
	}
	urlNegReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_reindex?size=-2", nil)
	_, st, _, _ = validateMaxDocsAndSizePreflightRound61(rec, srv, urlNegReq, false, map[string]any{}, 1, false, false)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 negative url size, got %d", st)
	}

	// Tiny helpers.
	_ = extractNestedJSONObjectKeysOrderedRound62([]byte(`{invalid`), "source", "remote")
	_ = extractNestedJSONObjectKeysOrderedRound62([]byte(`{"source":{"remote":`), "source", "remote")
	_ = isKnownPainlessContextRound61("score")
	_, _ = evalTransientDocQueryScoreRound61(map[string]any{"a": "b"}, "not-a-map")
	_ = isBuiltinNamedESDateFormatRound61("strict_date_optional_time")
	_ = existingSlicesCopyRound61([]any{1, 2})
	_ = extractJSONObjectKeysOrderedRound61([]byte(`{invalid`))
	_ = srv.hasPersistedTasksRecordsRound62()
	_ = srv.getOrCreateIngestStatsTrackerRound61()
	srv.SetStaticRemoteReindexWhitelist("example.test:9200")
	_, _ = srv.getStaticRemoteReindexWhitelistRound62()
	srv.SetRemoteReindexAllowPrivateIPs(false)
	_ = srv.getRemoteReindexTransportRound61()
}

// ============================================================================
// 5. pkg/proxy/round63_esql_mvt_modules.go
// ============================================================================

func TestRound87CovC_R63ESQLMVT_ILMAndMVTAndSQLFields(t *testing.T) {
	t.Parallel()

	srv, _ := newRound87CovCServer()
	h := srv.Handler()
	ctx := context.Background()

	_ = doRound87CovCReq(h, http.MethodPut, "/r87_mvt_idx", `{
		"mappings": {"properties": {"loc": {"type": "geo_point"}, "name": {"type": "keyword"}}}
	}`)
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_mvt_idx/_doc/1?refresh=true", `{"loc":{"lat":10.0,"lon":20.0},"name":"pt1"}`)

	addRound87CovCRole(srv, "r87_no_manage", map[string]any{
		"indices": []any{map[string]any{"names": []any{"other"}, "privileges": []any{"read"}}},
	})
	addRound87CovCUser(srv, "r87_nm_user", "pass-six", []string{"r87_no_manage"})

	// serveMVTRound63: RBAC denied on existing index (L508-510) and missing index (L511-515).
	rec := doRound87CovCAuthReq(h, http.MethodGet, "/r87_mvt_idx/_mvt/loc/0/0/0", "", "r87_nm_user", "pass-six")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 mvt denied, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound87CovCAuthReq(h, http.MethodGet, "/r87_mvt_missing/_mvt/loc/0/0/0", "", "r87_nm_user", "pass-six")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 mvt missing denied, got %d %s", rec.Code, rec.Body.String())
	}

	// serveILMRetryRound63: missing index denied (L1569-1573), not found (L1574-1578),
	// explicit target ES version 400 (L1579-1580).
	rec = doRound87CovCAuthReq(h, http.MethodPost, "/r87_ilm_missing/_ilm/retry", "", "r87_nm_user", "pass-six")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 ilm retry denied, got %d", rec.Code)
	}
	srvNoAuth2, _ := newRound87CovCServer()
	rec = doRound87CovCReq(srvNoAuth2.Handler(), http.MethodPost, "/r87_ilm_missing/_ilm/retry", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 ilm retry missing, got %d", rec.Code)
	}
	srvVer := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	srvVer.SetTargetESVersion("8.15.0")
	rec = doRound87CovCReq(srvVer.Handler(), http.MethodPost, "/r87_ilm_missing/_ilm/retry", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 ilm retry explicit ES ver, got %d", rec.Code)
	}

	// serveILMRemovePolicyRound63: RBAC denied existing & missing (L1512-1519).
	rec = doRound87CovCAuthReq(h, http.MethodPost, "/r87_mvt_idx/_ilm/remove", "", "r87_nm_user", "pass-six")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 ilm remove denied, got %d", rec.Code)
	}
	rec = doRound87CovCAuthReq(h, http.MethodPost, "/r87_ilm_missing/_ilm/remove", "", "r87_nm_user", "pass-six")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 ilm remove missing denied, got %d", rec.Code)
	}

	// serveILMMoveToStepRound63: RBAC denied missing (L1338-1342) and policy inner fallback (L1426-1428).
	rec = doRound87CovCAuthReq(h, http.MethodPost, "/_ilm/move/r87_ilm_missing", `{"next_step":{"phase":"warm"}}`, "r87_nm_user", "pass-six")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 ilm move denied, got %d", rec.Code)
	}
	_ = doRound87CovCReq(srvVer.Handler(), http.MethodPut, "/r87_ilm_mv", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	srvVer.mu.Lock()
	srvVer.indexCustomSettings["r87_ilm_mv"] = map[string]any{"lifecycle.name": "r87_pol"}
	srvVer.ilmPolicies["r87_pol"] = map[string]any{
		"phases": map[string]any{"warm": map[string]any{}},
	}
	srvVer.mu.Unlock()
	_ = doRound87CovCReq(srvVer.Handler(), http.MethodPost, "/_ilm/move/r87_ilm_mv", `{"current_step":{"phase":"hot"},"next_step":{"phase":"warm"}}`)

	// resolveSQLTableFieldsR74 (L828-830, L833-836).
	_ = resolveSQLTableFieldsR74(srv, ctx, "r87_mvt_missing", true)
	srv.mu.Lock()
	srv.dataStreams["r87_sql_ds"] = map[string]any{
		"indices": []any{map[string]any{"index_name": "r87_mvt_idx"}},
	}
	srv.mu.Unlock()
	_ = resolveSQLTableFieldsR74(srv, ctx, "r87_sql_ds*", false)

	// inspectESQLFromTargetSchemasForReqR73: nested index.mode=time_series + FLS alias & subfields
	// (L2632-2634, L2656-2665, L2703-2704, L2770-2771, L2790-2792).
	docValFalse := false
	idxFalse := false
	srv.mu.Lock()
	srv.indices["r87_esql_s"] = schema.CompileIndexSchema("es_compat", "r87_esql_s", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a_alias": {Type: "alias", Path: "msg"},
			"msg": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"raw": {Type: "keyword", DocValues: &docValFalse, Index: &idxFalse},
				},
			},
		},
	})
	srv.indexCustomSettings["r87_esql_s"] = map[string]any{
		"index": map[string]any{"mode": "time_series"},
	}
	srv.mu.Unlock()
	_ = inspectESQLFromTargetSchemasForReqR73(srv, ctx, nil, "r87_esql_missing")
	_ = inspectESQLFromTargetSchemasForReqR73(srv, ctx, nil, "r87_esql_s")

	// formatESQLCellWithSchemaRound63 (L3010, L3017-3019, L3050-3052).
	sum := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"tc": "long", "n": "long"},
		rawTypes: map[string]string{"tc": "token_count", "n": "long"},
	}
	_ = formatESQLCellWithSchemaRound63(nil, "tc", sum)
	_ = formatESQLCellWithSchemaRound63([]any{"not-a-num"}, "n", sum)

	// buildDownsampleTargetMappingRound63 (L1834-1843, L1848-1850).
	_ = buildDownsampleTargetMappingRound63(nil, "5m")
	_ = buildDownsampleTargetMappingRound63(&esast.MappingSpec{}, "5m")

	// rewriteESQLDoubleColonCastsRound63 (L3356-3358).
	_ = rewriteESQLDoubleColonCastsRound63("::long")

	// executeESQLLookupJoinStageWithBodyRound63 (L3579-3581).
	_ = doRound87CovCReq(h, http.MethodPut, "/r87_lkp", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"keyword"}}}}`)
	rec = httptest.NewRecorder()
	lkpReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/_query", nil)
	_, _, _, _ = executeESQLLookupJoinStageWithBodyRound63(
		srv,
		rec,
		lkpReq,
		nil,
		"LOOKUP JOIN r87_lkp ON k",
		[]map[string]any{{"k": "a"}},
		[]string{"k"},
		map[string]string{"k": "keyword"},
	)

	// allowsFieldR73 empty field with FLS (L2603-2605).
	flsSum := esqlIndexFieldSummaryRound63{
		hasFLS:   true,
		flsRules: map[string]flsRuleR68{"idx": {hasGrant: true, grants: []string{"a"}}},
	}
	if flsSum.allowsFieldR73("") {
		t.Fatal("expected empty field disallowed under FLS")
	}

	// normalizeDownsampleCounterValRound64 (L2374-2376), formatSQLTextTableRound63 (L704-706),
	// extractFloatSliceForDownsampleRound63 (L2498).
	_ = normalizeDownsampleCounterValRound64([]any{})
	_ = formatSQLTextTableRound63(nil, nil)
	_ = extractFloatSliceForDownsampleRound63([]any{"bad"})
}

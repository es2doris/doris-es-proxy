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
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newRound85CovBServer() *Server {
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	return s
}

func doRound85CovBReq(h http.Handler, method, path, body, user, pass string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, bytes.NewBufferString(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestRound85CovB_MappingAliasAndScrollErrors(t *testing.T) {
	t.Parallel()
	s := newRound85CovBServer()
	h := s.Handler()

	// Create normal index + TSDB index + data stream for alias/mapping guards.
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-idx", `{"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"long"}}}}`, "", ""); rr.Code >= 400 {
		t.Fatalf("PUT r85b-idx: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-other", `{}`, "", ""); rr.Code >= 400 {
		t.Fatalf("PUT r85b-other: %d %s", rr.Code, rr.Body.String())
	}
	// Alias on missing index (PUT & DELETE) -> 404.
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-missing/_alias/al1", `{}`, "", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on PUT missing alias, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := doRound85CovBReq(h, http.MethodDelete, "/r85b-missing/_alias/al1", `{}`, "", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on DELETE missing alias, got %d %s", rr.Code, rr.Body.String())
	}
	// Alias name colliding with existing index -> 400.
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-idx/_alias/r85b-other", `{}`, "", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on alias colliding with index, got %d %s", rr.Code, rr.Body.String())
	}
	// Alias name colliding with existing data stream -> 400.
	s.mu.Lock()
	s.dataStreams["r85b-ds"] = map[string]any{"name": "r85b-ds"}
	s.mu.Unlock()
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-idx/_alias/r85b-ds", `{}`, "", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on alias colliding with data stream, got %d %s", rr.Code, rr.Body.String())
	}

	// PUT mapping invalid alias field & synthetic _source error.
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-idx/_mapping", `{"properties":{"al":{"type":"alias","path":"nonexistent"}}}`, "", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid alias field, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-idx/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"bad":{"type":"object"}}}`, "", ""); rr.Code >= 500 {
		t.Fatalf("unexpected 5xx on synthetic source mapping: %d %s", rr.Code, rr.Body.String())
	}
	// Cyclic runtime mappings.
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-idx/_mapping", `{"runtime":{"x":{"type":"keyword","script":{"source":"emit(doc['y'].value)"}},"y":{"type":"keyword","script":{"source":"emit(doc['x'].value)"}}}}`, "", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on cyclic runtime mappings, got %d %s", rr.Code, rr.Body.String())
	}

	// TSDB index mapping rejections: routing spec & runtime shadowing.
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-tsdb", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`, "", ""); rr.Code >= 400 {
		t.Fatalf("PUT r85b-tsdb: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-tsdb/_mapping", `{"_routing":{"required":true}}`, "", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB _routing mapping, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-tsdb/_mapping", `{"runtime":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}`, "", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB runtime shadowing, got %d %s", rr.Code, rr.Body.String())
	}

	// Scroll: expired session & unauthorized owner principal.
	s.mu.Lock()
	s.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []string{"admin_all"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("TestPass1!"),
	}
	s.securityUsers["bob"] = map[string]any{
		"username":          "bob",
		"roles":             []string{"reader_idx"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("TestPass1!"),
	}
	s.securityRoles["reader_idx"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"r85b-idx"}, "privileges": []any{"read"}}},
	}
	s.securityRoles["admin_all"] = map[string]any{
		"cluster": []any{"monitor"},
		"indices": []any{map[string]any{"names": []any{"r85b-idx"}, "privileges": []any{"read"}}},
	}
	s.mu.Unlock()

	st := getOrCreateServerStateR61CRUD(s)
	st.mu.Lock()
	st.scrollSessions["r85-exp-tok"] = &scrollSessionStateR61CRUD{
		Tokens:         []string{"r85-exp-tok"},
		Index:          "r85b-idx",
		ExpiresAtMs:    time.Now().Add(-time.Minute).UnixMilli(),
		OwnerPrincipal: "alice",
	}
	st.scrollSessions["r85-own-tok"] = &scrollSessionStateR61CRUD{
		Tokens:         []string{"r85-own-tok"},
		Index:          "r85b-idx",
		ExpiresAtMs:    time.Now().Add(time.Minute).UnixMilli(),
		OwnerPrincipal: "alice",
	}
	st.mu.Unlock()

	if rr := doRound85CovBReq(h, http.MethodPost, "/_search/scroll", `{"scroll_id":"r85-exp-tok"}`, "alice", "TestPass1!"); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on expired scroll, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := doRound85CovBReq(h, http.MethodPost, "/_search/scroll", `{"scroll_id":"r85-own-tok"}`, "bob", "TestPass1!"); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized scroll owner, got %d %s", rr.Code, rr.Body.String())
	}
}

func TestRound85CovB_ExplainMinScorePostFilterAndEnrichRBAC(t *testing.T) {
	t.Parallel()
	s := newRound85CovBServer()
	h := s.Handler()

	if rr := doRound85CovBReq(h, http.MethodPut, "/r85b-exp", `{"mappings":{"properties":{"tag":{"type":"keyword"},"val":{"type":"double"},"body":{"type":"text"}}}}`, "", ""); rr.Code >= 400 {
		t.Fatalf("PUT r85b-exp: %d %s", rr.Code, rr.Body.String())
	}
	doRound85CovBReq(h, http.MethodPut, "/r85b-exp/_doc/1?refresh=true", `{"tag":"ok","val":1.0,"body":"hello world"}`, "", "")

	// post_filter mismatch.
	rr := doRound85CovBReq(h, http.MethodPost, "/r85b-exp/_explain/1", `{"query":{"match_all":{}},"post_filter":{"term":{"tag":"nope"}}}`, "", "")
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"matched":false`)) {
		t.Fatalf("expected matched=false on post_filter mismatch, got %d %s", rr.Code, rr.Body.String())
	}
	// top-level min_score mismatch.
	rr = doRound85CovBReq(h, http.MethodPost, "/r85b-exp/_explain/1", `{"query":{"match_all":{}},"min_score":10.0}`, "", "")
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"matched":false`)) {
		t.Fatalf("expected matched=false on min_score, got %d %s", rr.Code, rr.Body.String())
	}
	// script_score min_score mismatch.
	rr = doRound85CovBReq(h, http.MethodPost, "/r85b-exp/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":5.0}}}`, "", "")
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"matched":false`)) {
		t.Fatalf("expected matched=false on script_score min_score, got %d %s", rr.Code, rr.Body.String())
	}
	// function_score min_score mismatch.
	rr = doRound85CovBReq(h, http.MethodPost, "/r85b-exp/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"weight":1.0,"min_score":5.0}}}`, "", "")
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"matched":false`)) {
		t.Fatalf("expected matched=false on function_score min_score, got %d %s", rr.Code, rr.Body.String())
	}
	// non-matching query clause.
	rr = doRound85CovBReq(h, http.MethodPost, "/r85b-exp/_explain/1", `{"query":{"term":{"tag":"missing"}}}`, "", "")
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"matched":false`)) {
		t.Fatalf("expected matched=false on non-match, got %d %s", rr.Code, rr.Body.String())
	}
}

func TestRound85CovB_UBQReindexDLSAndCatalogPrivilegeSync(t *testing.T) {
	t.Parallel()
	s := newRound85CovBServer()
	h := s.Handler()

	doRound85CovBReq(h, http.MethodPut, "/r85b-src", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"n":{"type":"long"}}}}`, "", "")
	doRound85CovBReq(h, http.MethodPut, "/r85b-dst", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"n":{"type":"long"}}}}`, "", "")
	doRound85CovBReq(h, http.MethodPut, "/r85b-src/_doc/1?refresh=true", `{"tenant":"t1","n":1}`, "", "")
	doRound85CovBReq(h, http.MethodPut, "/r85b-src/_doc/2?refresh=true", `{"tenant":"t2","n":2}`, "", "")

	// UBQ script error path.
	if rr := doRound85CovBReq(h, http.MethodPost, "/r85b-src/_update_by_query", `{"script":{"source":"throw new IllegalArgumentException('boom')"}}`, "", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ script error, got %d %s", rr.Code, rr.Body.String())
	}
	// UBQ ctx.op = 'create' is rejected (only noop/index/delete allowed).
	if rr := doRound85CovBReq(h, http.MethodPost, "/r85b-src/_update_by_query", `{"script":{"source":"ctx.op = 'create'"}}`, "", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ ctx.op=create, got %d %s", rr.Code, rr.Body.String())
	}

	// Setup restricted user for UBQ reroute RBAC denial & reindex destination DLS filter.
	s.mu.Lock()
	s.securityUsers["r85user"] = map[string]any{
		"username":          "r85user",
		"roles":             []string{"r85role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("TestPass1!"),
	}
	s.securityRoles["r85role"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r85b-src"}, "privileges": []any{"read", "write", "index"}},
		},
	}
	s.securityUsers["r85dls"] = map[string]any{
		"username":          "r85dls",
		"roles":             []string{"r85dls_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("TestPass1!"),
	}
	s.securityRoles["r85dls_role"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r85b-src"}, "privileges": []any{"read"}},
			map[string]any{
				"names":      []any{"r85b-dst"},
				"privileges": []any{"read", "write", "index", "create_index"},
				"query":      map[string]any{"term": map[string]any{"tenant": "t1"}},
			},
		},
	}
	s.mu.Unlock()

	// UBQ reroute to unauthorized index -> 403.
	if rr := doRound85CovBReq(h, http.MethodPost, "/r85b-src/_update_by_query", `{"script":{"source":"ctx._index = 'r85b-dst'"}}`, "r85user", "TestPass1!"); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized UBQ reroute, got %d %s", rr.Code, rr.Body.String())
	}

	// Reindex destination DLS violation: abort (400 alias/DLS filter) and proceed (records failure).
	if rr := doRound85CovBReq(h, http.MethodPost, "/_reindex", `{"source":{"index":"r85b-src"},"dest":{"index":"r85b-dst"}}`, "r85dls", "TestPass1!"); rr.Code != http.StatusBadRequest && rr.Code != http.StatusForbidden {
		t.Fatalf("expected 400/403 on reindex dest DLS violation, got %d %s", rr.Code, rr.Body.String())
	}
	rr := doRound85CovBReq(h, http.MethodPost, "/_reindex?conflicts=proceed", `{"source":{"index":"r85b-src"},"dest":{"index":"r85b-dst"}}`, "r85dls", "TestPass1!")
	if rr.Code != http.StatusOK || (!bytes.Contains(rr.Body.Bytes(), []byte("violates destination DLS filter")) && !bytes.Contains(rr.Body.Bytes(), []byte("destination alias filter"))) {
		t.Fatalf("expected proceed failure on reindex dest DLS violation, got %d %s", rr.Code, rr.Body.String())
	}

	// StreamLoad pollLoadStateUntilVisible: context canceled during retry timer and all-FE 404.
	var hits atomic.Int32
	fe404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer fe404.Close()
	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: fe404.URL,
		Database:       "db",
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     time.Millisecond,
	})
	if got := sl.pollLoadStateUntilVisible(context.Background(), []string{fe404.URL}, "db", "lbl-404"); got != "" {
		t.Fatalf("expected empty on 404, got %q", got)
	}
	fe500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer fe500.Close()
	sl2 := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: fe500.URL,
		Database:       "db",
		BaseBackoff:    5 * time.Second,
		MaxBackoff:     5 * time.Second,
	})
	cancelCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if got := sl2.pollLoadStateUntilVisible(cancelCtx, []string{fe500.URL}, "db", "lbl-cancel"); got != "" {
		t.Fatalf("expected empty on canceled poll, got %q", got)
	}

	// CatalogSyncer security_privilege create & delete sync.
	cs := newCatalogSyncer(s)
	privPayload, _ := json.Marshal(map[string]map[string]any{"p1": {"actions": []string{"read"}}})
	cb := &r85CovCatalogBackend{entries: []CatalogEntry{{
		EntityType:     "security_privilege",
		EntityKey:      "app1",
		PayloadJSON:    string(privPayload),
		UpdatedEpochMs: time.Now().UnixMilli(),
	}}}
	if err := cs.syncOnce(context.Background(), cb); err != nil {
		t.Fatalf("syncOnce create: %v", err)
	}
	s.mu.RLock()
	hasApp := s.securityPrivileges["app1"] != nil
	s.mu.RUnlock()
	if !hasApp {
		t.Fatal("expected security_privilege app1 applied")
	}
	cb.entries = []CatalogEntry{{
		EntityType:     "security_privilege",
		EntityKey:      "app1",
		PayloadJSON:    "",
		UpdatedEpochMs: time.Now().UnixMilli() + 1,
	}}
	if err := cs.syncOnce(context.Background(), cb); err != nil {
		t.Fatalf("syncOnce delete: %v", err)
	}
}

type r85CovCatalogBackend struct {
	entries []CatalogEntry
}

func (b *r85CovCatalogBackend) InitCatalog(context.Context, string) error { return nil }
func (b *r85CovCatalogBackend) UpsertCatalogEntry(context.Context, string, CatalogEntry) error {
	return nil
}
func (b *r85CovCatalogBackend) DeleteCatalogEntry(context.Context, string, string, string) error {
	return nil
}
func (b *r85CovCatalogBackend) LoadCatalogEntries(context.Context, string) ([]CatalogEntry, error) {
	return b.entries, nil
}

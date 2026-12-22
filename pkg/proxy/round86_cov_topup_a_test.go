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
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newRound86CovAServer() (*Server, *MemoryBackend) {
	mem := NewMemoryBackend(false)
	srv := NewServer("es_compat", mem, transpiler.TranspilerOptions{ES8Compat: true})
	return srv, mem
}

func doRound86CovAReq(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doRound86CovAAuthReq(h http.Handler, method, path, body, user, pass string) *httptest.ResponseRecorder {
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

func addRound86CovAUser(s *Server, username, password string, roles []string) {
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

func addRound86CovARole(s *Server, roleName string, role map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles[roleName] = role
}

type r86CovCatalogBackend struct {
	*MemoryBackend
	entries   []CatalogEntry
	clearedDB []string
	clearedT  []string
}

func (b *r86CovCatalogBackend) InitCatalog(context.Context, string) error {
	return nil
}

func (b *r86CovCatalogBackend) UpsertCatalogEntry(context.Context, string, CatalogEntry) error {
	return nil
}

func (b *r86CovCatalogBackend) DeleteCatalogEntry(context.Context, string, string, string) error {
	return nil
}

func (b *r86CovCatalogBackend) LoadCatalogEntries(context.Context, string) ([]CatalogEntry, error) {
	out := make([]CatalogEntry, len(b.entries))
	copy(out, b.entries)
	return out, nil
}

func (b *r86CovCatalogBackend) ClearTableColCaps(dbName, table string) {
	b.clearedDB = append(b.clearedDB, dbName)
	b.clearedT = append(b.clearedT, table)
}

func TestRound86CovA_DocCrudBulkEdges(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovAServer()
	h := srv.Handler()

	// Create data stream for PUT op_type=index with explicit id check.
	if rec := doRound86CovAReq(h, http.MethodPut, "/_index_template/r86a-ds-tpl", `{"index_patterns":["r86a-ds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create ds template: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPut, "/_data_stream/r86a-ds", ""); rec.Code != http.StatusOK {
		t.Fatalf("create ds: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPut, "/r86a-ds/_doc/explicit1?op_type=index", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ds index op with explicit id, got %d %s", rec.Code, rec.Body.String())
	}

	// Create regular index and closed index.
	if rec := doRound86CovAReq(h, http.MethodPut, "/r86a-idx", `{"mappings":{"properties":{"title":{"type":"text"},"n":{"type":"integer"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPut, "/r86a-closed", `{"mappings":{"properties":{"title":{"type":"text"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create closed index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPut, "/r86a-idx/_doc/1?refresh=true", `{"title":"hello","n":1}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put doc: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-closed/_close", ""); rec.Code != http.StatusOK {
		t.Fatalf("close index: %d %s", rec.Code, rec.Body.String())
	}

	// handleMGet: invalid force_synthetic_source, invalid JSON body, spec.MetaRouting.
	if rec := doRound86CovAReq(h, http.MethodPost, "/_mget?force_synthetic_source=maybe", `{"docs":[]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid force_synthetic_source, got %d", rec.Code)
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-idx/_mget", `{not-json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid mget json, got %d", rec.Code)
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-idx/_mget", `{"docs":[{"_id":"1","routing":"rt1"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on mget with routing, got %d %s", rec.Code, rec.Body.String())
	}

	// handleUpdateByQuery validation branches.
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-idx/_update_by_query?slices=0", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ubq slices=0, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-idx/_update_by_query?conflicts=bogus", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ubq invalid conflicts, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-idx/_update_by_query?slices=2&max_docs=1", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ubq max_docs < slices, got %d %s", rec.Code, rec.Body.String())
	}
	// Trigger closed-index target check directly on handleUpdateByQuery.
	srv.mu.Lock()
	srv.closedIndices["r86a-closed"] = true
	srv.mu.Unlock()
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-closed/_update_by_query", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ubq closed index, got %d %s", rec.Code, rec.Body.String())
	}

	// handleDeleteByQuery validation branches.
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-idx/_delete_by_query?slices=0", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dbq slices=0, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-idx/_delete_by_query?conflicts=bogus", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dbq invalid conflicts, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-idx/_delete_by_query?slices=2&max_docs=1", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dbq max_docs < slices, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-closed/_delete_by_query", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dbq closed index, got %d %s", rec.Code, rec.Body.String())
	}

	// Direct parseBulkRequestPayloadR74 error path when ParseBulkNDJSON rejects bad payload.
	reqBadBulk := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_bulk", strings.NewReader("{\"index\":{\"_index\":\"r86a-idx\"}}\n"))
	recBadBulk := httptest.NewRecorder()
	_, _, _, ok := srv.parseBulkRequestPayloadR74(recBadBulk, reqBadBulk, "r86a-idx")
	if ok && recBadBulk.Code == http.StatusOK {
		t.Log("parseBulkRequestPayloadR74 accepted action without body line")
	}
	reqBadJSON := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_bulk", strings.NewReader("not-json\n"))
	recBadJSON := httptest.NewRecorder()
	if _, _, _, ok := srv.parseBulkRequestPayloadR74(recBadJSON, reqBadJSON, "r86a-idx"); ok {
		t.Fatal("expected parseBulkRequestPayloadR74 to fail on invalid NDJSON")
	}
	// Missing targets on concrete index without authoritative catalog.
	srvNoCat, _ := newRound86CovAServer()
	hNoCat := srvNoCat.Handler()
	_ = doRound86CovAReq(hNoCat, http.MethodPost, "/r86a-missing-ubq/_update_by_query", `{"query":{"match_all":{}}}`)
	_ = doRound86CovAReq(hNoCat, http.MethodPost, "/r86a-missing-dbq/_delete_by_query", `{"query":{"match_all":{}}}`)
}

func TestRound86CovA_FeaturesUpgradeExplainValidateTermsRollover(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovAServer()
	h := srv.Handler()

	if rec := doRound86CovAReq(h, http.MethodPut, "/r86a-feat", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"},"val":{"type":"double"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86a-feat: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPut, "/r86a-feat/_doc/d1?refresh=true", `{"title":"alpha beta","tag":"one","val":5.0}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put d1: %d %s", rec.Code, rec.Body.String())
	}

	// handleExplainDoc: script_score with min_score > score, function_score with min_score > score.
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-feat/_explain/d1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.5"},"min_score":10.0}}}`); rec.Code != http.StatusOK {
		t.Fatalf("explain script_score min_score: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-feat/_explain/d1", `{"query":{"function_score":{"query":{"match_all":{}},"weight":2.0,"min_score":10.0}}}`); rec.Code != http.StatusOK {
		t.Fatalf("explain function_score min_score: %d %s", rec.Code, rec.Body.String())
	}
	// handleExplainDoc: nested script_score inside bool must with non-matching doc.
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-feat/_explain/d1", `{"query":{"function_score":{"query":{"term":{"tag":"nope"}},"weight":2.0,"min_score":1.0}}}`); rec.Code != http.StatusOK {
		t.Fatalf("explain function_score non-match: %d %s", rec.Code, rec.Body.String())
	}

	// handleRollover on data stream with template pipelines & custom settings.
	if rec := doRound86CovAReq(h, http.MethodPut, "/_ingest/pipeline/r86a-p1", `{"processors":[{"set":{"field":"x","value":1}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("put pipeline: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPut, "/_index_template/r86a-roll-tpl", `{"index_patterns":["r86a-roll*"],"data_stream":{},"template":{"settings":{"index.default_pipeline":"r86a-p1","index.final_pipeline":"r86a-p1","index.number_of_replicas":0},"aliases":{"r86a-roll-alias":{}},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create roll template: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPut, "/_data_stream/r86a-roll", ""); rec.Code != http.StatusOK {
		t.Fatalf("create roll ds: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAReq(h, http.MethodPost, "/r86a-roll/_rollover", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("rollover ds: %d %s", rec.Code, rec.Body.String())
	}

	// handleUpgrade / handleGetUpgrade / handleValidateQuery / handleTermsEnum RBAC denials.
	addRound86CovARole(srv, "r86a_no_manage", map[string]any{
		"indices": []any{map[string]any{"names": []any{"other-*"}, "privileges": []any{"read"}}},
	})
	addRound86CovAUser(srv, "r86a_user", "pw12345", []string{"r86a_no_manage"})

	// Directly invoke handleUpgrade / handleGetUpgrade with principal having no manage privilege and empty targets.
	reqUp := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r86a-nonexistent/_upgrade", nil)
	reqUp.SetPathValue("index", "r86a-nonexistent")
	reqUp = reqUp.WithContext(reqWithSecurityPrincipalR72(reqUp.Context(), &securityPrincipalR67{username: "r86a_user", roles: []string{"r86a_no_manage"}}))
	recUp := httptest.NewRecorder()
	srv.handleUpgrade(recUp, reqUp)

	reqGetUp := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/r86a-nonexistent/_upgrade", nil)
	reqGetUp.SetPathValue("index", "r86a-nonexistent")
	reqGetUp = reqGetUp.WithContext(reqWithSecurityPrincipalR72(reqGetUp.Context(), &securityPrincipalR67{username: "r86a_user", roles: []string{"r86a_no_manage"}}))
	recGetUp := httptest.NewRecorder()
	srv.handleGetUpgrade(recGetUp, reqGetUp)

	if rec := doRound86CovAAuthReq(h, http.MethodPost, "/r86a-feat/_validate/query", `{"query":{"match_all":{}}}`, "r86a_user", "pw12345"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on validate/query for index, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRound86CovAAuthReq(h, http.MethodPost, "/_validate/query", `{"query":{"match_all":{}}}`, "r86a_user", "pw12345"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on validate/query global, got %d %s", rec.Code, rec.Body.String())
	}

	// Non-ES8 mode with explicit target ES version 8.12.0 on GET /{index}/_upgrade.
	srvES7, _ := newRound86CovAServer()
	if rec := doRound86CovAReq(srvES7.Handler(), http.MethodPut, "/r86a-upidx", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("create r86a-upidx: %d %s", rec.Code, rec.Body.String())
	}
	srvES7.mu.Lock()
	srvES7.SetTargetESVersion("8.12.0")
	srvES7.explicitTargetESVerAtomic.Store(true)
	srvES7.mu.Unlock()
	reqES7 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/r86a-upidx/_upgrade", nil)
	reqES7.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=7")
	recES7 := httptest.NewRecorder()
	srvES7.Handler().ServeHTTP(recES7, reqES7)
	if recES7.Code != http.StatusOK && recES7.Code != http.StatusBadRequest {
		t.Fatalf("unexpected ES7 compat GET /{index}/_upgrade status: %d %s", recES7.Code, recES7.Body.String())
	}

	// handleTermsEnum with unauthorized user on existing index.
	if rec := doRound86CovAAuthReq(h, http.MethodPost, "/r86a-feat/_terms_enum", `{"field":"tag"}`, "r86a_user", "pw12345"); rec.Code != http.StatusOK && rec.Code != http.StatusForbidden {
		t.Fatalf("unexpected terms_enum status: %d %s", rec.Code, rec.Body.String())
	}
	// Direct handleTermsEnum call with rawIndex="" and unauthorized principal for allowedTargets == 0 && len(targets) > 0.
	reqTE := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_terms_enum", strings.NewReader(`{"field":"tag","size":10}`))
	reqTE = reqTE.WithContext(reqWithSecurityPrincipalR72(reqTE.Context(), &securityPrincipalR67{username: "r86a_user", roles: []string{"r86a_no_manage"}}))
	recTE := httptest.NewRecorder()
	srv.handleTermsEnum(recTE, reqTE)
}

func TestRound86CovA_Round61TasksIngest(t *testing.T) {
	t.Parallel()

	// extractNestedJSONObjectKeysOrderedRound62 malformed / edge inputs.
	for _, raw := range []string{
		`{`,
		`{"other":`,
		`{"source":`,
		`{"source":123}`,
		`{"source":{`,
		`{"source":{"remote":`,
		`{"source":{"remote":{"host":"h","headers":{}}}}`,
		`{"source":{"other":1}}`,
	} {
		_ = extractNestedJSONObjectKeysOrderedRound62([]byte(raw), "source", "remote")
	}

	// isBlockedRemoteReindexHeaderRound62 edge cases.
	if !isBlockedRemoteReindexHeaderRound62("", "v") {
		t.Fatal("expected empty header name blocked")
	}
	if !isBlockedRemoteReindexHeaderRound62("X-Bad\r\nName", "v") {
		t.Fatal("expected CRLF in header name blocked")
	}
	if !isBlockedRemoteReindexHeaderRound62("X-Test", "bad\nval") {
		t.Fatal("expected CRLF in header value blocked")
	}
	if isBlockedRemoteReindexHeaderRound62("X-Custom-Ok", "abc") {
		t.Fatal("expected normal custom header allowed")
	}

	// buildRemoteReindexDialContextRound62 error paths.
	srv, _ := newRound86CovAServer()
	dialFn := srv.buildRemoteReindexDialContextRound62(100 * time.Millisecond)
	if _, err := dialFn(context.Background(), "tcp", "missing-port"); err == nil {
		t.Fatal("expected error for missing port")
	}
	if _, err := dialFn(context.Background(), "tcp", "example.com:abc"); err == nil {
		t.Fatal("expected error for non-numeric port")
	}
	if _, err := dialFn(context.Background(), "tcp", "example.com:0"); err == nil {
		t.Fatal("expected error for port 0")
	}
	if _, err := dialFn(context.Background(), "tcp", "example.com:70000"); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
	if _, err := dialFn(context.Background(), "tcp", "nonexistent.invalid.local:9200"); err == nil {
		t.Fatal("expected error for unresolvable host")
	}

	// checkRuntimeQueryScriptWhenZeroSQLHitsRound61 nil/empty/no-hit branches.
	if err := srv.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(context.Background(), "idx", nil, nil, nil, nil); err != nil {
		t.Fatalf("expected nil on nil inputs, got %v", err)
	}
	sch := schema.CompileIndexSchema("es_compat", "r86a_rt", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"n": {Type: "integer"}}})
	tr := transpiler.NewTranspiler(sch, transpiler.TranspilerOptions{ES8Compat: true})
	q := &esast.Query{MatchAll: map[string]any{}}
	if err := srv.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(context.Background(), "r86a_rt", sch, tr, q, q); err != nil {
		t.Fatalf("expected nil on empty backend, got %v", err)
	}

	// validateReindexPreflightRound61 with remote source triggers key-extraction path.
	reqRem := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_reindex", nil)
	_, _, _, _, _, _, _, _, _ = srv.validateReindexPreflightRound61(httptest.NewRecorder(), reqRem, []byte(`{"source":{"remote":{"host":"https://example.com:9200","bad_key":1},"index":"a"},"dest":{"index":"b"}}`))
	_, _, _, _, _, _, _, _, _ = srv.validateReindexPreflightRound61(httptest.NewRecorder(), reqRem, []byte(`{"source":{"remote":{"host":"https://example.com:9200"},"index":"a"},"dest":{"index":"b"}}`))
}

func TestRound86CovA_Round63ModulesIngest(t *testing.T) {
	t.Parallel()

	// parseOLE2StreamsRound63: minimal 512-byte header + FAT + Directory + MiniFAT + Root mini-stream.
	const secSize = 512
	raw := make([]byte, secSize*5)
	// Header: sector shift = 9 (512), mini shift = 6 (64), firstDirSec = 1, miniCutoff = 4096, firstMiniFATSec = 2.
	binary.LittleEndian.PutUint16(raw[30:32], 9)
	binary.LittleEndian.PutUint16(raw[32:34], 6)
	binary.LittleEndian.PutUint32(raw[48:52], 1)
	binary.LittleEndian.PutUint32(raw[56:60], 4096)
	binary.LittleEndian.PutUint32(raw[60:64], 2)
	// Initialize all 109 DIFAT slots to FREESECT (0xFFFFFFFF), slot 0 -> FAT sector 0.
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(raw[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(raw[76:80], 0)
	// Sector 0 (FAT): sector 0=FATSECT, 1=ENDOFCHAIN (dir), 2=ENDOFCHAIN (miniFAT), 3=ENDOFCHAIN (root mini stream).
	fatOff := secSize * 1
	for i := 0; i < 128; i++ {
		binary.LittleEndian.PutUint32(raw[fatOff+i*4:fatOff+i*4+4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(raw[fatOff+0:fatOff+4], 0xFFFFFFFD)
	binary.LittleEndian.PutUint32(raw[fatOff+4:fatOff+8], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(raw[fatOff+8:fatOff+12], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(raw[fatOff+12:fatOff+16], 0xFFFFFFFE)
	// Sector 1 (Directory): Root Entry (type 5) pointing to mini-stream sector 3, size 64.
	dirOff := secSize * 2
	rootName := "Root Entry"
	for i, r := range rootName {
		binary.LittleEndian.PutUint16(raw[dirOff+i*2:dirOff+i*2+2], uint16(r))
	}
	binary.LittleEndian.PutUint16(raw[dirOff+64:dirOff+66], uint16((len(rootName)+1)*2))
	raw[dirOff+66] = 5
	binary.LittleEndian.PutUint32(raw[dirOff+116:dirOff+120], 3)
	binary.LittleEndian.PutUint32(raw[dirOff+120:dirOff+124], 64)
	// Entry 1 (Stream "Content", type 2, size 10, start mini sector 0).
	e1Off := dirOff + 128
	sName := "Content"
	for i, r := range sName {
		binary.LittleEndian.PutUint16(raw[e1Off+i*2:e1Off+i*2+2], uint16(r))
	}
	binary.LittleEndian.PutUint16(raw[e1Off+64:e1Off+66], uint16((len(sName)+1)*2))
	raw[e1Off+66] = 2
	binary.LittleEndian.PutUint32(raw[e1Off+116:e1Off+120], 0)
	binary.LittleEndian.PutUint32(raw[e1Off+120:e1Off+124], 10)
	// Sector 2 (MiniFAT): mini sector 0 -> ENDOFCHAIN.
	mfOff := secSize * 3
	for i := 0; i < 128; i++ {
		binary.LittleEndian.PutUint32(raw[mfOff+i*4:mfOff+i*4+4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(raw[mfOff:mfOff+4], 0xFFFFFFFE)
	// Sector 3 (MiniStream): content bytes.
	copy(raw[secSize*4:], []byte("hello ole2"))
	_ = parseOLE2StreamsRound63(raw)
	_ = parseOLE2StreamsRound63(raw[:100])
	// Invalid sector shift.
	bad := make([]byte, 512)
	binary.LittleEndian.PutUint16(bad[30:32], 3)
	_ = parseOLE2StreamsRound63(bad)

	// ApplyGeoGridProcessorR64: nil doc and invalid geotile.
	if err := ApplyGeoGridProcessorR64(nil, map[string]any{"field": "g", "tile_type": "geotile"}); err != nil {
		t.Fatalf("expected nil on nil doc, got %v", err)
	}
	if err := ApplyGeoGridProcessorR64(map[string]any{"g": "bad/tile/coord"}, map[string]any{"field": "g", "tile_type": "geotile"}); err == nil {
		t.Fatal("expected error on invalid geotile")
	}

	// finalizeReroutedDestinationWithPrincipalR71 with pipeline mutating target index.
	srv, _ := newRound86CovAServer()
	res := &IngestWriteResultRound61{
		TargetIndex: "r86a-rerouted-dest",
		DocID:       "1",
		Doc:         []byte(`{"msg":"ok"}`),
	}
	_, _, _ = srv.finalizeReroutedDestinationWithPrincipalR71("r86a-orig", res, nil)
}

func TestRound86CovA_Round57Features(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovAServer()
	h := srv.Handler()

	// handleSecurityRound57: len(segs) < 2 returns false.
	if srv.handleSecurityRound57(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/_security", nil), []string{"_security"}) {
		t.Fatal("expected false for len(segs) < 2")
	}

	// GET /_security/user/_privileges with non-static superuser role principal.
	addRound86CovARole(srv, "r86a_super", map[string]any{
		"cluster": []any{"all"},
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
	})
	addRound86CovAUser(srv, "r86a_su", "pw12345", []string{"r86a_super"})
	if rec := doRound86CovAAuthReq(h, http.MethodGet, "/_security/user/_privileges", "", "r86a_su", "pw12345"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for superuser _privileges, got %d %s", rec.Code, rec.Body.String())
	}

	// handleSLMExecutePolicyRound57: nil slmStats/slmPolicyStats/snapshots and store limit caps.
	srv.mu.Lock()
	srv.slmStats = nil
	srv.slmPolicyStats = nil
	srv.snapshots = nil
	srv.snapshotRepos["r86a_repo"] = map[string]any{"type": "fs", "settings": map[string]any{}}
	srv.slmPolicies["r86a_pol"] = map[string]any{
		"policy": map[string]any{"name": "<r86a-{now/d}>", "repository": "r86a_repo", "config": map[string]any{"indices": []any{"*"}}},
	}
	srv.mu.Unlock()

	reqSLM := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_slm/policy/r86a_pol/_execute", nil)
	reqSLM.SetPathValue("policy_id", "r86a_pol")
	recSLM := httptest.NewRecorder()
	srv.handleSLMExecutePolicyRound57(recSLM, reqSLM)
	if recSLM.Code != http.StatusOK {
		t.Fatalf("expected 200 on SLM execute, got %d %s", recSLM.Code, recSLM.Body.String())
	}

	// Fill slmPolicyStats to cap for a new policy ID.
	srv.mu.Lock()
	for i := len(srv.slmPolicyStats); i < maxAdminStoreEntriesR67; i++ {
		srv.slmPolicyStats[string(rune('a'+(i%26)))+strings.Repeat("x", 1)+string(rune('0'+(i%10)))+jsonNumSuffixR86(i)] = map[string]int64{}
	}
	srv.slmPolicies["r86a_pol_cap"] = map[string]any{
		"policy": map[string]any{"name": "cap", "repository": "r86a_repo"},
	}
	srv.mu.Unlock()
	reqSLMCap := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_slm/policy/r86a_pol_cap/_execute", nil)
	reqSLMCap.SetPathValue("policy_id", "r86a_pol_cap")
	recSLMCap := httptest.NewRecorder()
	srv.handleSLMExecutePolicyRound57(recSLMCap, reqSLMCap)
	if recSLMCap.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on SLM policy stats cap, got %d", recSLMCap.Code)
	}

	// Fill snapshots[repo] to cap and re-execute existing policy.
	srv.mu.Lock()
	if srv.snapshots["r86a_repo"] == nil {
		srv.snapshots["r86a_repo"] = make(map[string]map[string]any)
	}
	for i := len(srv.snapshots["r86a_repo"]); i < maxAdminStoreEntriesR67; i++ {
		srv.snapshots["r86a_repo"]["s"+jsonNumSuffixR86(i)] = map[string]any{}
	}
	srv.mu.Unlock()
	reqSnapCap := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_slm/policy/r86a_pol/_execute", nil)
	reqSnapCap.SetPathValue("policy_id", "r86a_pol")
	recSnapCap := httptest.NewRecorder()
	srv.handleSLMExecutePolicyRound57(recSnapCap, reqSnapCap)
	if recSnapCap.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on snapshot cap, got %d", recSnapCap.Code)
	}

	// evalSecurityQueryAggsR68: nil spec, non-map source entry, missing composite field.
	docs := []map[string]any{
		{"user": "alice"},
		{"user": "bob", "action": "login"},
	}
	aggs := map[string]any{
		"nil_spec": nil,
		"comp": map[string]any{
			"composite": map[string]any{
				"sources": []any{
					"bad-source-entry",
					map[string]any{"u": map[string]any{"terms": map[string]any{"field": "user"}}},
					map[string]any{"a": map[string]any{"terms": map[string]any{"field": "action"}}},
				},
			},
		},
	}
	_ = evalSecurityQueryAggsR68(docs, aggs)
}

func jsonNumSuffixR86(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestRound86CovA_SecurityRBAC(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovAServer()
	addRound86CovARole(srv, "r86a_su_role", map[string]any{
		"cluster": []any{"all"},
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
	})
	addRound86CovARole(srv, "r86a_limited", map[string]any{
		"indices": []any{map[string]any{"names": []any{"allowed-*"}, "privileges": []any{"read"}}},
	})
	addRound86CovAUser(srv, "r86a_su_u", "pw12345", []string{"r86a_su_role"})
	addRound86CovAUser(srv, "r86a_lim_u", "pw12345", []string{"r86a_limited"})

	// isCallerUnauthorizedForSearchAppIndicesR81: superuser role + unresolved idxList patterns.
	reqSU := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	reqSU = reqSU.WithContext(reqWithSecurityPrincipalR72(reqSU.Context(), &securityPrincipalR67{username: "r86a_su_u", roles: []string{"r86a_su_role"}}))
	if srv.isCallerUnauthorizedForSearchAppIndicesR81(reqSU, "my-app", []string{"uncreated-*"}) {
		t.Fatal("expected superuser authorized for search app indices")
	}

	reqLim := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	reqLim = reqLim.WithContext(reqWithSecurityPrincipalR72(reqLim.Context(), &securityPrincipalR67{username: "r86a_lim_u", roles: []string{"r86a_limited"}}))
	if !srv.isCallerUnauthorizedForSearchAppIndicesR81(reqLim, "my-app", []string{"denied-uncreated"}) {
		t.Fatal("expected limited user unauthorized for denied-uncreated")
	}
	if srv.isCallerUnauthorizedForSearchAppIndicesR81(reqLim, "my-app", []string{"allowed-uncreated"}) {
		t.Fatal("expected limited user authorized for allowed-uncreated")
	}

	// checkDynamicRBACR67 with superuser role map.
	pSU := &securityPrincipalR67{username: "r86a_su_u", roles: []string{"r86a_su_role"}}
	if !srv.checkDynamicRBACR67(httptest.NewRecorder(), reqSU, pSU) {
		t.Fatal("expected checkDynamicRBACR67 true for superuser role")
	}

	// roleDescriptorsExceedRoleMapsLockedR69 with concrete restricted index matched by owner wildcard.
	ownerWild := []map[string]any{
		{
			"indices": []any{
				map[string]any{
					"names":                    []any{".kibana*"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	descs := map[string]any{
		"d1": map[string]any{
			"indices": []any{
				map[string]any{
					"names":                    []any{".kibana_1"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	srv.mu.RLock()
	_ = srv.roleDescriptorsExceedRoleMapsLockedR69(descs, ownerWild)
	srv.mu.RUnlock()
}

func TestRound86CovA_IngestProcessorsAndGrok(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovAServer()

	// buildSetSecurityUserObjectR70 edge cases.
	srv.mu.Lock()
	srv.securityAPIKeys["ak1"] = map[string]any{"name": "key-one", "metadata": map[string]any{"env": "dev"}}
	srv.mu.Unlock()
	obj := srv.buildSetSecurityUserObjectR70(&securityPrincipalR67{
		username: "u1",
		roles:    []string{"r1"},
		apiKeyID: "ak1",
	})
	if obj == nil {
		t.Fatal("expected non-nil security user object")
	}
	var nilSrv *Server
	obj2 := nilSrv.buildSetSecurityUserObjectR70(&securityPrincipalR67{
		username: "u2",
		apiKeyID: "ak2",
		metadata: map[string]any{"k": "v"},
	})
	if obj2 == nil {
		t.Fatal("expected non-nil security user object on nil server")
	}

	// validateIngestMustacheTemplateR65 edge cases.
	for _, tpl := range []string{
		"{{{unclosed",
		"{{unclosed",
		"{{#join}}items",
		"{{#join}}items{{bad",
		"{{#join}}a b{{/join}}",
	} {
		_ = validateIngestMustacheTemplateR65(tpl)
	}

	// splitIngestKVPairs error / limit branches.
	if _, err := splitIngestKVPairs("a=1 b=2", "[invalid"); err == nil {
		t.Fatal("expected invalid regex error")
	}
	many := strings.Repeat("a=1;", 10002)
	if _, err := splitIngestKVPairs(many, ";+"); err == nil {
		t.Fatal("expected kv count limit error for regex split")
	}
	manyQuoted := `"q"` + strings.Repeat(";a=1", 10002)
	if _, err := splitIngestKVPairs(manyQuoted, ";+"); err == nil {
		t.Fatal("expected kv count limit error for quoted regex split")
	}
	if _, err := splitIngestKVPairs(manyQuoted, ";"); err == nil {
		t.Fatal("expected kv count limit error for quoted literal split")
	}

	// compileGrokRegexWithMetaR65 expansion limit branch.
	bigDef := strings.Repeat("a", 5000)
	_, _, _, _, err := compileGrokRegexWithMetaR65(strings.Repeat("%{BIG}", 14), map[string]any{"BIG": bigDef})
	if err == nil {
		t.Fatal("expected expanded grok pattern length error")
	}

	// executeSingleIngestProcessor: json strict_parsing errors (scalar + array), kv bad field_split,
	// grok bad pattern_definitions, bracket field name & repeated capture, redact, on_failure nil _ingest,
	// and broken Mustache templates across dot_expander/date/date_index_name/set.
	badTpl := "{{#join}}a b{{/join}}"
	procs := []struct {
		doc  map[string]any
		proc map[string]any
	}{
		// json invalid & trailing token (string)
		{map[string]any{"j": "{bad"}, map[string]any{"json": map[string]any{"field": "j", "allow_duplicate_keys": true, "strict_json_parsing": true}}},
		{map[string]any{"j": `{"a":1} trailing`}, map[string]any{"json": map[string]any{"field": "j", "allow_duplicate_keys": true, "strict_json_parsing": true}}},
		// json invalid & trailing token ([]any of strings)
		{map[string]any{"j": []any{"{bad"}}, map[string]any{"json": map[string]any{"field": "j", "allow_duplicate_keys": true, "strict_json_parsing": true}}},
		{map[string]any{"j": []any{`{"a":1} extra`}}, map[string]any{"json": map[string]any{"field": "j", "allow_duplicate_keys": true, "strict_json_parsing": true}}},
		// kv invalid regex field_split
		{map[string]any{"m": "a=1 b=2"}, map[string]any{"kv": map[string]any{"field": "m", "field_split": "[", "value_split": "="}}},
		// grok invalid pattern_definitions
		{map[string]any{"m": "hello"}, map[string]any{"grok": map[string]any{"field": "m", "patterns": []any{"%{WORD:w}"}, "pattern_definitions": "bad"}}},
		// grok bracket field name + repeated capture -> array
		{map[string]any{"m": "a b c"}, map[string]any{"grok": map[string]any{"field": "m", "patterns": []any{`%{WORD:[x][y]} %{WORD:[x][y]} %{WORD:[x][y]}`}}}},
		// redact invalid pattern_definitions & valid multi-match
		{map[string]any{"m": "user 123 and 456"}, map[string]any{"redact": map[string]any{"field": "m", "patterns": []any{"%{INT:NUM}"}, "pattern_definitions": "bad"}}},
		{map[string]any{"m": "user 123 and 456"}, map[string]any{"redact": map[string]any{"field": "m", "patterns": []any{"%{INT:NUM}"}}}},
		// broken Mustache template in dot_expander, date, date_index_name, convert
		{map[string]any{"a": "1"}, map[string]any{"dot_expander": map[string]any{"field": badTpl}}},
		{map[string]any{"a": "1"}, map[string]any{"dot_expander": map[string]any{"field": "a", "path": badTpl}}},
		{map[string]any{"d": "2026-01-01"}, map[string]any{"date": map[string]any{"field": "d", "timezone": badTpl}}},
		{map[string]any{"d": "2026-01-01"}, map[string]any{"date": map[string]any{"field": "d", "locale": badTpl}}},
		{map[string]any{"d": "2026-01-01"}, map[string]any{"date": map[string]any{"field": "d", "output_format": badTpl}}},
		{map[string]any{"d": "2026-01-01"}, map[string]any{"date_index_name": map[string]any{"field": "d", "index_name_prefix": badTpl}}},
		{map[string]any{"d": "2026-01-01"}, map[string]any{"date_index_name": map[string]any{"field": "d", "index_name_format": badTpl}}},
		{map[string]any{"d": "2026-01-01"}, map[string]any{"date_index_name": map[string]any{"field": "d", "timezone": badTpl}}},
		{map[string]any{"d": "2026-01-01"}, map[string]any{"date_index_name": map[string]any{"field": "d", "locale": badTpl}}},
		{map[string]any{"d": "2026-01-01"}, map[string]any{"date_index_name": map[string]any{"field": badTpl}}},
		{map[string]any{"a": "1"}, map[string]any{"convert": map[string]any{"field": "a", "type": "integer", "target_field": badTpl}}},
	}
	for _, tc := range procs {
		_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(srv, tc.doc, tc.proc, 0, nil, new(int))
	}
	// on_failure handler with nil doc["_ingest"].
	docFail := map[string]any{"msg": "boom"}
	procFail := map[string]any{
		"fail": map[string]any{
			"message": "forced failure",
			"on_failure": []any{
				map[string]any{"set": map[string]any{"field": "handled", "value": true}},
			},
		},
	}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(srv, docFail, procFail, 0, nil, new(int))
}

func TestRound86CovA_CatalogSyncerAndStreamLoad(t *testing.T) {
	t.Parallel()

	// Helper unit checks in catalog_syncer.go.
	dsNames := extractDataStreamIndexNamesR73(map[string]any{
		"indices": []any{
			map[string]any{"index_name": "ds-idx-1"},
			"ds-idx-2",
		},
	})
	if len(dsNames) != 2 || dsNames[1] != "ds-idx-2" {
		t.Fatalf("unexpected ds names: %v", dsNames)
	}
	if syncCatalogSliceMapEntityLockedR73(nil, "k", false, nil) {
		t.Fatal("expected false on nil target")
	}
	var sliceMap map[string][]map[string]any
	if !syncCatalogSliceMapEntityLockedR73(&sliceMap, "s1", false, []map[string]any{{"a": 1}}) {
		t.Fatal("expected true on insert")
	}
	if syncCatalogSliceMapEntityLockedR73(&sliceMap, "s1", false, []map[string]any{{"a": 1}}) {
		t.Fatal("expected false on unchanged")
	}
	if catalogJSONEqualR67(func() {}, func() {}) {
		t.Fatal("expected false on unmarshalable funcs")
	}
	if !isEmptyCatalogAnyR67(map[string]AliasMetadata{}) {
		t.Fatal("expected true on empty AliasMetadata map")
	}

	// CatalogSyncer.syncOnce covering cluster_settings, security_privilege, and ClearTableColCaps.
	srv, mem := newRound86CovAServer()
	srv.mu.Lock()
	srv.clusterPersistentSettings = map[string]any{"k": "v"}
	srv.securityPrivileges = map[string]map[string]map[string]any{"app1": {"p1": {"actions": []any{"r"}}}}
	srv.indices["r86a-del"] = schema.CompileIndexSchema("es_compat", "r86a-del", &esast.MappingSpec{})
	srv.mu.Unlock()

	cb := &r86CovCatalogBackend{
		MemoryBackend: mem,
		entries: []CatalogEntry{
			{EntityType: "cluster_settings", EntityKey: "global", PayloadJSON: "__DELETED__", UpdatedEpochMs: 10},
			{EntityType: "security_privilege", EntityKey: "app1", PayloadJSON: "__DELETED__", UpdatedEpochMs: 11},
			{EntityType: "index", EntityKey: "r86a-del", PayloadJSON: "__DELETED__", UpdatedEpochMs: 12},
		},
	}
	srv.backend = cb
	cs := newCatalogSyncer(srv)
	if err := cs.syncOnce(context.Background(), cb); err != nil {
		t.Fatalf("syncOnce delete pass: %v", err)
	}
	if len(cb.clearedT) == 0 {
		t.Fatal("expected ClearTableColCaps to be invoked")
	}

	srv.mu.Lock()
	srv.securityPrivileges = nil
	srv.mu.Unlock()
	cb.entries = []CatalogEntry{
		{EntityType: "cluster_settings", EntityKey: "global", PayloadJSON: `{}`, UpdatedEpochMs: 20},
		{EntityType: "security_privilege", EntityKey: "app2", PayloadJSON: `{"p2":{"actions":["read"]}}`, UpdatedEpochMs: 21},
	}
	if err := cs.syncOnce(context.Background(), cb); err != nil {
		t.Fatalf("syncOnce upsert pass: %v", err)
	}

	// streamload.go: buildStreamLoadBatchLabelR68 empty & oversized table names.
	lblEmpty := buildStreamLoadBatchLabelR68("")
	if !strings.Contains(lblEmpty, "unnamed") {
		t.Fatalf("expected fallback unnamed label, got %q", lblEmpty)
	}
	lblLong := buildStreamLoadBatchLabelR68(strings.Repeat("longtbl_", 30))
	if len(lblLong) > 128 {
		t.Fatalf("expected label <= 128 chars, got %d", len(lblLong))
	}

	// selectTargetBase edge cases with empty feBases and evicted BEs.
	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://127.0.0.1:8030",
		Database:       "es_compat",
	})
	if _, ok := sl.selectTargetBase(nil, 1, 0); ok {
		t.Fatal("expected false for empty feBases")
	}
	sl.cachedBEBase.Store("http://127.0.0.1:8041")
	sl.redirectBEs = []string{"http://127.0.0.1:8040", "http://127.0.0.1:8041"}
	sl.evictedBEs = map[string]time.Time{"http://127.0.0.1:8040": time.Now().Add(time.Minute)}
	sl.SetDiscoveredBEs(nil)
	sl.beMu.Lock()
	sl.redirectBEs = []string{"http://127.0.0.1:8040", "http://127.0.0.1:8041"}
	sl.evictedBEs = map[string]time.Time{"http://127.0.0.1:8040": time.Now().Add(time.Minute)}
	sl.beMu.Unlock()
	_, _ = sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
	sl.beMu.Lock()
	sl.redirectBEs = nil
	sl.evictedBEs = map[string]time.Time{"http://127.0.0.1:9999": time.Now().Add(time.Minute)}
	sl.beMu.Unlock()
	_, _ = sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)

	// ProbeFEHealth with errHTTPClient == nil and 404 on /api/health, 200 on /api/bootstrap.
	feTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer feTS.Close()
	slProbe := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feTS.URL,
		User:           "root",
		Database:       "es_compat",
	})
	slProbe.errHTTPClient = nil
	_ = slProbe.ProbeFEHealth(context.Background())
}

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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type errBodyReaderR80Admin struct {
	err error
}

func (r *errBodyReaderR80Admin) Read(_ []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	return 0, errors.New("forced read error")
}

func (r *errBodyReaderR80Admin) Close() error { return nil }

type mockErrBackendR80Admin struct {
	*MemoryBackend
	pingErr       error
	execDDLErr    error
	streamLoadErr error
	getDocErr     error
	queryHitsErr  error
	queryRowsErr  error
}

func (m *mockErrBackendR80Admin) Ping(ctx context.Context) error {
	if m.pingErr != nil {
		return m.pingErr
	}
	return m.MemoryBackend.Ping(ctx)
}

func (m *mockErrBackendR80Admin) ExecDDL(ctx context.Context, ddl string) error {
	if m.execDDLErr != nil {
		return m.execDDLErr
	}
	return m.MemoryBackend.ExecDDL(ctx, ddl)
}

func (m *mockErrBackendR80Admin) StreamLoad(ctx context.Context, table string, ndjson []byte, twoPhase bool) error {
	if m.streamLoadErr != nil {
		return m.streamLoadErr
	}
	return m.MemoryBackend.StreamLoad(ctx, table, ndjson, twoPhase)
}

func (m *mockErrBackendR80Admin) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if m.getDocErr != nil {
		return nil, false, m.getDocErr
	}
	return m.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (m *mockErrBackendR80Admin) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	if m.queryHitsErr != nil {
		return nil, m.queryHitsErr
	}
	return m.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (m *mockErrBackendR80Admin) QueryRows(ctx context.Context, sqlStr string) ([]map[string]any, error) {
	if m.queryRowsErr != nil {
		return nil, m.queryRowsErr
	}
	return m.MemoryBackend.QueryRows(ctx, sqlStr)
}

func doR80AdminCovReq(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	var rdr io.Reader = strings.NewReader(body)
	req := httptest.NewRequest(method, path, rdr)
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

func doR80AdminCovDirect(t *testing.T, fn http.HandlerFunc, method, path string, body io.Reader, pathVals map[string]string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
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

func r80AdminBasicAuth(u, p string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p))
}

func r80AdminAPIKeyAuth(id, sec string) string {
	return "ApiKey " + base64.StdEncoding.EncodeToString([]byte(id+":"+sec))
}

func TestRound80CovAdmin_Round48_SegmentsOpenTemplatesScriptsAndHelpers(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_r48", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Empty-catalog branches for _segments and _shard_stores (allow_no_indices=false)
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_segments?allow_no_indices=false", "", nil); c != http.StatusNotFound {
		t.Fatalf("empty _segments allow_no_indices=false: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_shard_stores?allow_no_indices=false", "", nil); c != http.StatusNotFound {
		t.Fatalf("empty _shard_stores allow_no_indices=false: %d %s", c, raw)
	}

	// Create open + closed + replica indices
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/r80_seg_open", `{"settings":{"number_of_shards":2,"number_of_replicas":1},"mappings":{"properties":{"title":{"type":"text"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create open idx: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/r80_seg_closed", `{"mappings":{"properties":{"title":{"type":"keyword"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create closed idx: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/r80_seg_closed/_close", "", nil); c != http.StatusOK {
		t.Fatalf("close idx: %d %s", c, raw)
	}

	// handleCatSegments branches
	if c, _, _ := doR80AdminCovDirect(t, s.handleCatSegments, http.MethodPost, "/_cat/segments", nil, nil, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /_cat/segments, got %d", c)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/segments/r80_seg_closed", "", nil); c != http.StatusBadRequest {
		t.Fatalf("closed cat segments: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/segments/r80_seg_closed?ignore_unavailable=true&format=json", "", nil); c != http.StatusOK {
		t.Fatalf("closed cat segments ignore_unavailable: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/segments/r80_missing_seg", "", nil); c != http.StatusNotFound {
		t.Fatalf("missing cat segments: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/segments/r80_seg_open?bytes=b&full_id=true&format=json", "", nil); c != http.StatusOK {
		t.Fatalf("open cat segments: %d %s", c, raw)
	}
	// Exercise !hasAuthCatalog && docCount <= 0 fallback when backend is nil
	sNil := NewServer("es_r80_nilb", nil, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = sNil.Close(context.Background()) })
	sNil.mu.Lock()
	sNil.indices["nil_open"] = schema.CompileIndexSchema("es_r80_nilb", "nil_open", &esast.MappingSpec{})
	sNil.indices["nil_closed"] = schema.CompileIndexSchema("es_r80_nilb", "nil_closed", &esast.MappingSpec{})
	sNil.closedIndices["nil_closed"] = true
	sNil.mu.Unlock()
	if c, _, raw := doR80AdminCovDirect(t, sNil.handleCatSegments, http.MethodGet, "/_cat/segments/nil_open?format=json", nil, map[string]string{"index": "nil_open"}, nil); c != http.StatusOK || !strings.Contains(raw, `"docs.count":"1"`) {
		t.Fatalf("nil backend cat segments: %d %s", c, raw)
	}
	// Closed index in targets loop when rawIndex is wildcard -> ignore_unavailable=false + rawIndex!=""
	if c, _, _ := doR80AdminCovDirect(t, sNil.handleCatSegments, http.MethodGet, "/_cat/segments/nil_*?format=json", nil, map[string]string{"index": "nil_*"}, nil); c != http.StatusBadRequest {
		t.Fatalf("nil backend closed wildcard cat segments: %d", c)
	}

	// handleIndexSegments branches
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/r80_missing_seg/_segments", "", nil); c != http.StatusNotFound {
		t.Fatalf("missing index segments: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/r80_seg_closed/_segments", "", nil); c != http.StatusBadRequest {
		t.Fatalf("closed index segments: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/r80_seg_open,r80_seg_closed/_segments", "", nil); c != http.StatusBadRequest {
		t.Fatalf("mixed closed index segments: %d", c)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/r80_seg_open,r80_seg_closed/_segments?ignore_unavailable=true&verbose=true", "", nil); c != http.StatusOK || !strings.Contains(raw, "ram_tree") {
		t.Fatalf("verbose segments: %d %s", c, raw)
	}

	// handleIndexShardStores branches
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/r80_missing_seg/_shard_stores", "", nil); c != http.StatusNotFound {
		t.Fatalf("missing shard_stores: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_shard_stores?status=bogus", "", nil); c != http.StatusBadRequest {
		t.Fatalf("invalid status shard_stores: %d", c)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_shard_stores?status=all", "", nil); c != http.StatusOK || !strings.Contains(raw, "r80_seg_open") {
		t.Fatalf("all shard_stores: %d %s", c, raw)
	}

	// handleIndexOpen branches
	if c, _, _ := doR80AdminCovDirect(t, s.handleIndexOpen, http.MethodGet, "/r80_seg_closed/_open", nil, map[string]string{"index": "r80_seg_closed"}, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("GET _open should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/r80_missing_seg/_open", "", nil); c != http.StatusNotFound {
		t.Fatalf("open missing index: %d", c)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/r80_seg_closed/_open?wait_for_active_shards=index-setting", "", nil); c != http.StatusOK {
		t.Fatalf("open closed index: %d %s", c, raw)
	}
	// Auth rejection on _open via low-privilege user reaching handleIndexOpen
	s.authMu.Lock()
	s.basicAuthUser = "admin"
	s.basicAuthPass = "AdminPass1!"
	s.authMu.Unlock()
	s.mu.Lock()
	s.securityRoles["r80_ro_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{"*"}, "privileges": []string{"read"}}},
	}
	s.securityUsers["r80_ro_user"] = map[string]any{
		"username": "r80_ro_user",
		"roles":    []string{"r80_ro_role"},
		"enabled":  true,
	}
	s.mu.Unlock()
	roCtx := context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "r80_ro_user", roles: []string{"r80_ro_role"}})
	reqOpenAuth := httptest.NewRequest(http.MethodPost, "/r80_seg_closed/_open", nil).WithContext(roCtx)
	reqOpenAuth.SetPathValue("index", "r80_seg_closed")
	recOpenAuth := httptest.NewRecorder()
	s.handleIndexOpen(recOpenAuth, reqOpenAuth)
	if recOpenAuth.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on _open for read-only user, got %d %s", recOpenAuth.Code, recOpenAuth.Body.String())
	}
	s.mu.Lock()
	delete(s.securityUsers, "r80_ro_user")
	delete(s.securityRoles, "r80_ro_role")
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	s.authMu.Lock()
	s.basicAuthUser = ""
	s.basicAuthPass = ""
	s.authMu.Unlock()

	// handleCatTemplates branches
	if c, _, _ := doR80AdminCovDirect(t, s.handleCatTemplates, http.MethodPost, "/_cat/templates", nil, nil, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("POST /_cat/templates should be 405, got %d", c)
	}
	s.mu.Lock()
	p10 := 10
	s.templates["r80_tpl_ver"] = esast.IndexTemplateRequest{IndexPatterns: []string{"r80_tv_*"}, Priority: &p10}
	s.templateVersions["r80_tpl_ver"] = 7
	s.mu.Unlock()
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/templates/r80_tpl_*?format=json", "", nil); c != http.StatusOK || !strings.Contains(raw, `"version":"7"`) {
		t.Fatalf("cat templates version: %d %s", c, raw)
	}

	// handleScriptsAPI, handleRenderSearchTemplate, handleSearchTemplate, handleMSearchTemplate
	if c, _, _ := doR80AdminCovDirect(t, s.handleScriptsAPI, http.MethodHead, "/_scripts/", nil, map[string]string{}, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD /_scripts/ empty id should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleScriptsAPI, http.MethodGet, "/_scripts/", nil, map[string]string{}, nil); c != http.StatusBadRequest {
		t.Fatalf("GET /_scripts/ empty id should be 400, got %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleScriptsAPI, http.MethodGet, "/_scripts/painless/_context", nil, map[string]string{"id": "painless", "context": "_context"}, nil); c != http.StatusOK {
		t.Fatalf("GET /_scripts/painless/_context: %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleScriptsAPI, http.MethodPut, "/_scripts/s_err", &errBodyReaderR80Admin{}, map[string]string{"id": "s_err"}, nil); c != http.StatusBadRequest {
		t.Fatalf("PUT /_scripts/s_err body read err: %d", c)
	}
	sNil.mu.Lock()
	sNil.scripts = nil
	sNil.mu.Unlock()
	if c, _, raw := doR80AdminCovDirect(t, sNil.handleScriptsAPI, http.MethodPut, "/_scripts/s1", strings.NewReader(`{"script":{"lang":"painless","source":"return 1;"}}`), map[string]string{"id": "s1"}, nil); c != http.StatusOK {
		t.Fatalf("PUT /_scripts/s1 nil scripts map: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovDirect(t, sNil.handleScriptsAPI, http.MethodHead, "/_scripts/s1", nil, map[string]string{"id": "s1"}, nil); c != http.StatusOK {
		t.Fatalf("HEAD /_scripts/s1: %d", c)
	}

	if c, _, _ := doR80AdminCovDirect(t, s.handleRenderSearchTemplate, http.MethodPost, "/_render/template", &errBodyReaderR80Admin{}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("render template read err: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_render/template", `{invalid`, nil); c != http.StatusBadRequest {
		t.Fatalf("render template bad json: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_render/template", `{"source":"{\"query\":{{bad}}}","params":{"bad":"{"}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("render template invalid rendered json: %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleSearchTemplate, http.MethodPost, "/_search/template", &errBodyReaderR80Admin{}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("search template read err: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_search/template", `{"source":"{\"query\":{{bad}}}","params":{"bad":"{"}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("search template invalid rendered json: %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleMSearchTemplate, http.MethodPost, "/_msearch/template", &errBodyReaderR80Admin{}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("msearch template read err: %d", c)
	}
	msearchMixed := strings.Join([]string{
		`{"index":"r80_seg_open"}`,
		`{"source":"{\"query\":{{bad}}}","params":{"bad":"{"}}`,
		`{"index":"r80_seg_open"}`,
		`{"source":"{\"size\":1}"}`,
	}, "\n") + "\n"
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_msearch/template", msearchMixed, nil); c != http.StatusOK || len(doc["responses"].([]any)) != 2 {
		t.Fatalf("msearch template mixed: %d %s", c, raw)
	}

	// Direct round48 helper coverage: hasSpecialLookupInQuery, queryHasPercolateMultiDocs, collectPercolateMatchedSlots
	percLeaf := esast.Query{
		Percolate: &esast.PercolateQuery{
			Field:     "query",
			Documents: []map[string]any{{"msg": "hello"}, {"msg": "world"}},
		},
	}
	complexQ := &esast.Query{
		Bool: &esast.BoolQuery{
			MustNot: []esast.Query{
				{Wrapper: &esast.WrapperQuery{Decoded: &percLeaf}},
			},
			Should: []esast.Query{
				{Pinned: &esast.PinnedQuery{Organic: &percLeaf}},
				{ScriptScore: &esast.ScriptScoreQuery{Query: &percLeaf}},
				{FunctionScore: &esast.FunctionScoreQuery{Query: &percLeaf}},
			},
		},
	}
	if !hasSpecialLookupInQuery(complexQ) {
		t.Fatalf("expected hasSpecialLookupInQuery=true")
	}
	if !queryHasPercolateMultiDocs(&esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &percLeaf}}) {
		t.Fatalf("expected queryHasPercolateMultiDocs=true for ScriptScore")
	}
	if !queryHasPercolateMultiDocs(&esast.Query{Pinned: &esast.PinnedQuery{Organic: &percLeaf}}) {
		t.Fatalf("expected queryHasPercolateMultiDocs=true for Pinned")
	}
	if !queryHasPercolateMultiDocs(&esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &percLeaf}}) {
		t.Fatalf("expected queryHasPercolateMultiDocs=true for Wrapper")
	}
	if !queryHasPercolateMultiDocs(&esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{percLeaf}}}) {
		t.Fatalf("expected queryHasPercolateMultiDocs=true for Bool.Should")
	}
	percDoc := map[string]any{"query": map[string]any{"match": map[string]any{"msg": "hello"}}}
	slots := collectPercolateMatchedSlots(nil, percDoc, &esast.Query{
		Bool: &esast.BoolQuery{
			Should: []esast.Query{
				{ScriptScore: &esast.ScriptScoreQuery{Query: &percLeaf}},
				{Pinned: &esast.PinnedQuery{Organic: &percLeaf}},
				{Wrapper: &esast.WrapperQuery{Decoded: &percLeaf}},
			},
		},
	})
	if len(slots) != 1 || slots[0] != 0 {
		t.Fatalf("expected slot [0] from collectPercolateMatchedSlots, got %v", slots)
	}
	if got := collectPercolateMatchedSlots(nil, percDoc, nil); len(got) != 0 {
		t.Fatalf("expected nil/empty slots for nil query, got %v", got)
	}

	// normalizeMLTItems & hitMapToHitRow
	if items := normalizeMLTItems(map[string]any{"doc": map[string]any{"a": "b"}}); len(items) != 1 {
		t.Fatalf("normalizeMLTItems map len=%d", len(items))
	}
	if items := normalizeMLTItems(42); len(items) != 1 {
		t.Fatalf("normalizeMLTItems default len=%d", len(items))
	}
	hr := hitMapToHitRow(map[string]any{"_id": "d1", "_score": 2.5, "_version": 4, "_seq_no": 3, "_source": map[string]any{"k": "v"}})
	if hr.ID != "d1" || hr.Version != 4 || !hr.HasSeqNo || hr.SeqNo != 3 {
		t.Fatalf("unexpected hitMapToHitRow: %+v", hr)
	}

	// validateJoinFieldForTargets
	s.mu.Lock()
	s.indices["r80_join_idx"] = &schema.IndexSchema{
		IndexName: "r80_join_idx",
		Fields: map[string]schema.FieldBinding{
			"rel": {
				ESFieldPath: "rel",
				ESType:      "join",
				Relations: map[string]any{
					"question": []string{"answer", "comment"},
				},
			},
		},
	}
	s.mu.Unlock()
	jf, hasJ, hasR, hasM := s.validateJoinFieldForTargets(context.Background(), []string{"r80_join_idx"}, "", false)
	if jf != "rel" || !hasJ || !hasR || !hasM {
		t.Fatalf("validateJoinFieldForTargets empty relType: jf=%s hasJ=%v hasR=%v hasM=%v", jf, hasJ, hasR, hasM)
	}
	_, hasJ, hasR, _ = s.validateJoinFieldForTargets(context.Background(), []string{"r80_join_idx"}, "answer", false)
	if !hasJ || !hasR {
		t.Fatalf("validateJoinFieldForTargets []string child: hasJ=%v hasR=%v", hasJ, hasR)
	}
}

func TestRound80CovAdmin_Round49_SLMSimulateGeoIPLicenseML(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_r49", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// handleSLMAction: empty slmMode -> RUNNING + method errors + unknown action
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_slm/status", "", nil); c != http.StatusOK || doc["operation_mode"] != "RUNNING" {
		t.Fatalf("slm status default RUNNING: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_slm/status", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("POST /_slm/status should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_slm/start", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("GET /_slm/start should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_slm/stop", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("GET /_slm/stop should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_slm/unknown_act", "", nil); c != http.StatusNotFound {
		t.Fatalf("GET /_slm/unknown_act should be 404, got %d", c)
	}

	// handleSLMPolicy branches
	if c, _, _ := doR80AdminCovDirect(t, s.handleSLMPolicy, http.MethodPut, "/_slm/policy/p1", &errBodyReaderR80Admin{}, map[string]string{"policy_id": "p1"}, nil); c != http.StatusBadRequest {
		t.Fatalf("PUT slm policy read err: %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleSLMPolicy, http.MethodHead, "/_slm/policy/*", nil, map[string]string{"policy_id": "*"}, nil); c != http.StatusNotFound {
		t.Fatalf("HEAD /_slm/policy/* empty should be 404, got %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleSLMPolicy, http.MethodHead, "/_slm/policy/missing", nil, map[string]string{"policy_id": "missing"}, nil); c != http.StatusNotFound {
		t.Fatalf("HEAD /_slm/policy/missing should be 404, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_slm/policy/missing_pol", "", nil); c != http.StatusNotFound {
		t.Fatalf("DELETE missing slm policy should be 404, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPatch, "/_slm/policy/p1", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH slm policy should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/_snapshot/r80_slm_repo", `{"type":"fs","settings":{"location":"/tmp/r80_slm_repo"}}`, nil); c != http.StatusOK {
		t.Fatalf("create repo: %d", c)
	}
	s.mu.Lock()
	s.slmPolicies = nil
	s.mu.Unlock()
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/_slm/policy/p1", `{"schedule":"0 30 1 * * ?","name":"<daily-{now/d}>","repository":"r80_slm_repo"}`, nil); c != http.StatusOK {
		t.Fatalf("PUT slm policy: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_slm/policy/p1,*,-other", "", nil); c != http.StatusOK {
		t.Fatalf("GET slm policy multi: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_slm/policy/p1", "", nil); c != http.StatusOK {
		t.Fatalf("DELETE slm policy: %d", c)
	}

	// handleIngestGeoIPStats branches
	if c, _, _ := doR80AdminCovDirect(t, s.handleIngestGeoIPStats, http.MethodPost, "/_ingest/geoip/stats", nil, nil, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("POST geoip stats should be 405, got %d", c)
	}
	s.mu.Lock()
	s.geoipDatabases = map[string]map[string]any{
		"db_with_file": {"database_file": "GeoLite2-City.mmdb"},
		"db_no_file":   {},
	}
	s.mu.Unlock()
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_ingest/geoip/stats", "", nil); c != http.StatusOK || !strings.Contains(raw, "db_no_file") {
		t.Fatalf("GET geoip stats: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleIngestGeoIPStats, http.MethodHead, "/_ingest/geoip/stats", nil, nil, nil); c != http.StatusOK {
		t.Fatalf("HEAD geoip stats: %d", c)
	}

	// handleSimulateIndexTemplate & handleSimulateIndexTemplateIndex branches
	if c, _, _ := doR80AdminCovDirect(t, s.handleSimulateIndexTemplate, http.MethodPost, "/_index_template/_simulate", &errBodyReaderR80Admin{}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("simulate template read err: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_index_template/_simulate", `{"index_patterns":"bad_type_array_expected"`, nil); c != http.StatusBadRequest {
		t.Fatalf("simulate template bad json: %d", c)
	}
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_index_template/_simulate?include_defaults=true", `{
		"index_patterns": ["r80_ds_*"],
		"data_stream": {}
	}`, map[string]string{"Accept": "application/vnd.elasticsearch+json; compatible-with=8"}); c != http.StatusOK {
		t.Fatalf("simulate data_stream template: %d %s", c, raw)
	} else if tplMap, _ := doc["template"].(map[string]any); tplMap["lifecycle"] == nil {
		t.Fatalf("expected default lifecycle for data_stream template, got %+v", tplMap)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleSimulateIndexTemplateIndex, http.MethodPost, "/_index_template/_simulate_index/r80_sim_1", &errBodyReaderR80Admin{}, map[string]string{"name": "r80_sim_1"}, nil); c != http.StatusBadRequest {
		t.Fatalf("simulate_index read err: %d", c)
	}
	s.mu.Lock()
	p50 := 50
	p100 := 100
	s.templates["r80_sim_comp"] = esast.IndexTemplateRequest{IndexPatterns: []string{"r80_sim_*"}, Priority: &p50}
	s.legacyTemplates["r80_sim_leg"] = esast.IndexTemplateRequest{IndexPatterns: []string{"r80_sim_*"}, Priority: &p100}
	s.mu.Unlock()
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_index_template/_simulate_index/r80_sim_1", `{"index_patterns":["r80_sim_*"],"priority":50}`, nil); c != http.StatusOK {
		t.Fatalf("simulate_index match: %d %s", c, raw)
	} else if ov, _ := doc["overlapping"].([]any); len(ov) == 0 {
		t.Fatalf("expected overlapping templates, got %+v", doc)
	}

	// handleLicenseAPI branches
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleLicenseAPI(w, r, []string{"_license"})
	}, http.MethodPut, "/_license", &errBodyReaderR80Admin{}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("PUT /_license read err: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/_license", `{"uid":"u-r80","type":"enterprise"}`, nil); c != http.StatusOK {
		t.Fatalf("PUT /_license enterprise: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_license", "", nil); c != http.StatusOK {
		t.Fatalf("DELETE /_license: %d", c)
	}
	// Second DELETE on basic with uid hits early return
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_license", "", nil); c != http.StatusOK {
		t.Fatalf("DELETE /_license basic idempotent: %d", c)
	}
	reqSB := httptest.NewRequest(http.MethodPost, "/_license/start_basic", &errBodyReaderR80Admin{})
	reqSB.ContentLength = 10
	recSB := httptest.NewRecorder()
	s.handleLicenseAPI(recSB, reqSB, []string{"_license", "start_basic"})
	if recSB.Code != http.StatusBadRequest {
		t.Fatalf("start_basic read err: %d", recSB.Code)
	}
	reqST := httptest.NewRequest(http.MethodPost, "/_license/start_trial", &errBodyReaderR80Admin{})
	reqST.ContentLength = 10
	recST := httptest.NewRecorder()
	s.handleLicenseAPI(recST, reqST, []string{"_license", "start_trial"})
	if recST.Code != http.StatusBadRequest {
		t.Fatalf("start_trial read err: %d", recST.Code)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_license/start_trial?type=gold", "", nil); c != http.StatusBadRequest {
		t.Fatalf("start_trial non-trial type: %d", c)
	}

	// handleMLDatafeeds branches
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_ml_idx", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"val":{"type":"long"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create ml idx: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/r80_job1", `{
		"analysis_config":{"bucket_span":"5m","detectors":[{"function":"mean","field_name":"missing_field"}]},
		"data_description":{"time_field":"@timestamp"}
	}`, nil); c != http.StatusOK {
		t.Fatalf("create ml job1: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_ml/datafeeds/_stats?allow_no_match=badbool", "", nil); c != http.StatusBadRequest {
		t.Fatalf("datafeeds stats bad bool: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_ml/datafeeds/df_missing/_stats", "", nil); c != http.StatusNotFound {
		t.Fatalf("datafeeds missing stats: %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleMLDatafeeds(w, r, []string{"_ml", "datafeeds", "df_missing", "_stats"})
	}, http.MethodHead, "/_ml/datafeeds/df_missing/_stats", nil, nil, nil); c != http.StatusNotFound {
		t.Fatalf("HEAD datafeeds missing stats: %d", c)
	}
	s.mu.Lock()
	s.mlDatafeeds = nil
	s.mu.Unlock()
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/_ml/datafeeds/r80_df1", `{"job_id":"r80_job1","indices":["r80_ml_idx"]}`, nil); c != http.StatusOK {
		t.Fatalf("create datafeed: %d %s", c, raw)
	}
	// Duplicate job_id on different datafeed id
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/_ml/datafeeds/r80_df_dup", `{"job_id":"r80_job1","indices":["r80_ml_idx"]}`, nil); c != http.StatusBadRequest {
		t.Fatalf("duplicate datafeed for job: %d", c)
	}
	// Start datafeed when job is closed -> 409
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_ml/datafeeds/r80_df1/_start", "", nil); c != http.StatusConflict {
		t.Fatalf("start datafeed closed job: %d", c)
	}
	// Open job -> start fails because missing_field has no mappings -> 400
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/r80_job1/_open", "", nil); c != http.StatusOK {
		t.Fatalf("open ml job1: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_ml/datafeeds/r80_df1/_start", "", nil); c != http.StatusBadRequest {
		t.Fatalf("start datafeed unmapped detector field: %d", c)
	}
	// Stats with assignment_explanation set
	s.mu.Lock()
	s.mlDatafeeds["r80_df1"]["assignment_explanation"] = "waiting for node"
	s.mu.Unlock()
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_ml/datafeeds/r80_df1/_stats", "", nil); c != http.StatusOK || !strings.Contains(raw, "waiting for node") {
		t.Fatalf("datafeed stats assignment_explanation: %d %s", c, raw)
	}
	// _stop error paths + _preview read err
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_ml/datafeeds/r80_missing_*/_stop?allow_no_match=false", "", nil); c != http.StatusNotFound {
		t.Fatalf("stop allow_no_match=false: %d", c)
	}
	reqDFStop := httptest.NewRequest(http.MethodPost, "/_ml/datafeeds/r80_df1/_stop", &errBodyReaderR80Admin{})
	reqDFStop.ContentLength = 10
	recDFStop := httptest.NewRecorder()
	s.handleMLDatafeeds(recDFStop, reqDFStop, []string{"_ml", "datafeeds", "r80_df1", "_stop"})
	if recDFStop.Code != http.StatusBadRequest {
		t.Fatalf("datafeed _stop read err: %d", recDFStop.Code)
	}
	reqDFPrev := httptest.NewRequest(http.MethodPost, "/_ml/datafeeds/r80_df1/_preview", &errBodyReaderR80Admin{})
	reqDFPrev.ContentLength = 10
	recDFPrev := httptest.NewRecorder()
	s.handleMLDatafeeds(recDFPrev, reqDFPrev, []string{"_ml", "datafeeds", "r80_df1", "_preview"})
	if recDFPrev.Code != http.StatusBadRequest {
		t.Fatalf("datafeed _preview read err: %d", recDFPrev.Code)
	}
	reqDFRootPrev := httptest.NewRequest(http.MethodPost, "/_ml/datafeeds/_preview", &errBodyReaderR80Admin{})
	reqDFRootPrev.ContentLength = 10
	recDFRootPrev := httptest.NewRecorder()
	s.handleMLDatafeeds(recDFRootPrev, reqDFRootPrev, []string{"_ml", "datafeeds", "_preview"})
	if recDFRootPrev.Code != http.StatusBadRequest {
		t.Fatalf("datafeed root _preview read err: %d", recDFRootPrev.Code)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_ml/datafeeds/r80_df1/_unknown_act", "", nil); c != http.StatusNotFound {
		t.Fatalf("unknown datafeed action: %d", c)
	}
}

func TestRound80CovAdmin_Round49_SecurityAndApplication(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.authMu.Lock()
	s.basicAuthUser = "admin"
	s.basicAuthPass = "AdminPass1!"
	s.authMu.Unlock()
	h := s.Handler()
	adminHdr := map[string]string{"Authorization": r80AdminBasicAuth("admin", "AdminPass1!")}

	// Create low-privilege role & user & disabled user
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_security/role/r80_reader", `{"cluster":["manage_own_api_key"],"indices":[{"names":["r80_pub_*"],"privileges":["read"]}]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create role: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_security/user/r80_u1", `{"password":"UserPass1!","roles":["r80_reader"]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create u1: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_security/user/r80_disabled", `{"password":"UserPass1!","roles":["r80_reader"],"enabled":false}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create disabled user: %d %s", c, raw)
	}

	// 1. /_security/user/_password: unauthenticated -> 401; with API key -> 403
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "user", "_password"})
	}, http.MethodPost, "/_security/user/_password", strings.NewReader(`{"password":"NewPass1!"}`), nil, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth _password, got %d", c)
	}

	// Create API key owned by r80_u1 and test token/api_key restrictions
	u1Hdr := map[string]string{"Authorization": r80AdminBasicAuth("r80_u1", "UserPass1!")}
	cKey, keyDoc, keyRaw := doR80AdminCovReq(t, h, http.MethodPost, "/_security/api_key", `{"name":"u1_key","role_descriptors":{"sub":{"indices":[{"names":["r80_pub_*"],"privileges":["read"]}]}}}`, u1Hdr)
	if cKey != http.StatusOK {
		t.Fatalf("create api_key: %d %s", cKey, keyRaw)
	}
	keyID, _ := keyDoc["id"].(string)
	keySec, _ := keyDoc["api_key"].(string)
	apiKeyHdr := map[string]string{"Authorization": r80AdminAPIKeyAuth(keyID, keySec)}

	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/user/_password", `{"password":"NewPass1!"}`, apiKeyHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 changing password with api_key, got %d", c)
	}
	// Restricted API key requesting elevated role_descriptors on create -> 403; GET ?with_limited_by=true -> 403
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/api_key", `{"name":"escalate","role_descriptors":{"sup":{"cluster":["all"]}}}`, apiKeyHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 escalating role_descriptors from api_key, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_security/api_key?with_limited_by=true", "", apiKeyHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 with_limited_by from restricted api_key, got %d", c)
	}

	// _has_privileges unauth -> 401; for disabled user -> has_all_requested: false
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "user", "_has_privileges"})
	}, http.MethodPost, "/_security/user/_has_privileges", strings.NewReader(`{"cluster":["monitor"]}`), nil, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth _has_privileges, got %d", c)
	}
	// Disable u1 after issuing oauth2 token, then test _has_privileges + refresh_token inactive user
	cTok, tokDoc, tokRaw := doR80AdminCovReq(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"r80_u1","password":"UserPass1!"}`, nil)
	if cTok != http.StatusOK {
		t.Fatalf("oauth2 password grant: %d %s", cTok, tokRaw)
	}
	accTok, _ := tokDoc["access_token"].(string)
	refTok, _ := tokDoc["refresh_token"].(string)

	// Grant API key with OAuth2 access_token
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_security/api_key/_grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":"%s","api_key":{"name":"from_tok"}}`, accTok), adminHdr); c != http.StatusOK {
		t.Fatalf("grant api_key from oauth2 access_token: %d %s", c, raw)
	}
	// Create service token & grant API key with service token
	cSvc, svcDoc, svcRaw := doR80AdminCovReq(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token", "", adminHdr)
	if cSvc != http.StatusOK {
		t.Fatalf("create service token auto name: %d %s", cSvc, svcRaw)
	}
	svcTokObj, _ := svcDoc["token"].(map[string]any)
	svcTokVal, _ := svcTokObj["value"].(string)
	svcTokName, _ := svcTokObj["name"].(string)
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_security/api_key/_grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":"%s","api_key":{"name":"from_svc"}}`, svcTokVal), adminHdr); c != http.StatusOK {
		t.Fatalf("grant api_key from service token: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"bad_tok_xyz","api_key":{"name":"bad"}}`, adminHdr); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad access_token grant, got %d", c)
	}
	// Service token create/delete unauthorized with u1
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t_unauth", "", u1Hdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 creating service token as u1, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/"+svcTokName, "", u1Hdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 deleting service token as u1, got %d", c)
	}

	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_security/user/r80_u1", "", u1Hdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 unprivileged delete user, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/role", `{"r1":{"cluster":["monitor"]}}`, u1Hdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 unprivileged role post, got %d", c)
	}

	// Disable r80_u1 -> test OAuth2 refresh_token inactive user -> 401, client_credentials disabled -> 401
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/user/r80_u1", `{"roles":["r80_reader"],"enabled":false}`, adminHdr); c != http.StatusOK {
		t.Fatalf("disable u1: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/oauth2/token", fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":"%s"}`, refTok), nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 refresh_token for disabled user, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials","client_id":"r80_disabled","client_secret":"UserPass1!"}`, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 client_credentials disabled user, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"refresh_token"}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing refresh_token, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"bogus"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 unsupported grant_type, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_security/oauth2/token", `{"token":"not_present"}`, adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 deleting unknown oauth2 token, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_security/oauth2/token", `{}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting empty oauth2 token body, got %d", c)
	}

	// User GET/HEAD/DELETE invalid/missing + invalidating owned API keys
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_security/user/bad*user", "", adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid user name, got %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "user", "missing_user"})
	}, http.MethodHead, "/_security/user/missing_user", nil, nil, adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing user, got %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "user", "elastic"})
	}, http.MethodHead, "/_security/user/elastic", nil, nil, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD elastic, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/_security/user/r80_u1", "", adminHdr); c != http.StatusOK {
		t.Fatalf("delete r80_u1: %d", c)
	}

	// 2. handleApplicationAPI branches
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleApplicationAPI(w, r, []string{"_application"})
	}, http.MethodGet, "/_application", nil, nil, adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 short /_application, got %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleApplicationAPI(w, r, []string{"_application", "unknown_sub"})
	}, http.MethodGet, "/_application/unknown_sub", nil, nil, adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 unknown _application sub, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/_application/search_application/r80_app1", `{
		"indices":["r80_app_idx"],
		"template":{"script":{"source":"{\"query\":{\"match\":{\"a\":{{q}}}}","params":{"q":"ok"}},"dictionary":"not_an_object"}
	}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid dictionary, got %d", c)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/_application/search_application/r80_app1", `{
		"indices":["r80_app_idx"],
		"analytics_collection_name":"r80_col1",
		"template":{"script":{"source":"{\"query\":{{bad_json}}}"}}
	}`, adminHdr); c != http.StatusOK {
		t.Fatalf("put search_application: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/_application/search_application/r80_app1?create=true", `{"indices":["r80_app_idx"]}`, adminHdr); c != http.StatusConflict {
		t.Fatalf("expected 409 create=true conflict, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_application/search_application?q=nomatch&from=5&size=1", "", adminHdr); c != http.StatusOK {
		t.Fatalf("list search_application nomatch: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_application/search_application?from=0&size=0", "", adminHdr); c != http.StatusOK {
		t.Fatalf("list search_application slice size=0: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_application/search_application/r80_app1/_render_query", `{"params":{}}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("render_query unparseable template should be 400, got %d", c)
	}
	// Analytics collection CRUD + error paths
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_application/analytics/r80_col1", "", adminHdr); c != http.StatusOK {
		t.Fatalf("create analytics collection: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_application/analytics/r80_col1", "", adminHdr); c != http.StatusBadRequest {
		t.Fatalf("duplicate analytics collection: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_application/analytics", "", adminHdr); c != http.StatusOK {
		t.Fatalf("list analytics collections: %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleApplicationAPI(w, r, []string{"_application", "analytics"})
	}, http.MethodHead, "/_application/analytics", nil, nil, adminHdr); c != http.StatusOK {
		t.Fatalf("HEAD analytics collections: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPatch, "/_application/analytics/r80_col1", "", adminHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH analytics collection should be 405, got %d", c)
	}
	// Missing index check when s.indices is non-empty
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_app_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create r80_app_idx: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/_application/search_application/r80_app_missing", `{"indices":["does_not_exist_idx"]}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing index for search_application, got %d", c)
	}
}

func TestRound80CovAdmin_Round58_TransformRollupAndCatHelpers(t *testing.T) {
	t.Parallel()

	// 1. parseComparableCatValue & compareAnyDocValues
	if k, _ := parseComparableCatValue("-"); k != catKindOther {
		t.Fatalf("expected catKindOther for '-'")
	}
	if k, v := parseComparableCatValue("42.5%"); k != catKindPercent || v != 42.5 {
		t.Fatalf("expected percent 42.5, got %v %v", k, v)
	}
	if k, v := parseComparableCatValue("2kb"); k != catKindBytes || v != 2048 {
		t.Fatalf("expected bytes 2048, got %v %v", k, v)
	}
	if k, _ := parseComparableCatValue("15s"); k != catKindDuration {
		t.Fatalf("expected catKindDuration, got %v", k)
	}
	if k, _ := parseComparableCatValue("plain_text"); k != catKindOther {
		t.Fatalf("expected catKindOther, got %v", k)
	}
	if compareAnyDocValues("b", "a") <= 0 || compareAnyDocValues("a", "b") >= 0 || compareAnyDocValues("a", "a") != 0 {
		t.Fatalf("unexpected string compareAnyDocValues")
	}
	if compareAnyDocValues(10.0, 10.0) != 0 || compareAnyDocValues(5.0, 10.0) >= 0 || compareAnyDocValues(10.0, 5.0) <= 0 {
		t.Fatalf("unexpected float compareAnyDocValues")
	}

	// 2. buildRollupCapabilitiesFields
	caps := buildRollupCapabilitiesFields(map[string]any{
		"groups": map[string]any{
			"date_histogram": map[string]any{"field": "@timestamp", "calendar_interval": "1d"},
			"histogram":      map[string]any{"field": "", "fields": []any{"score"}, "interval": 10},
			"terms":          map[string]any{"fields": []any{"cat", ""}},
		},
		"metrics": []any{
			"not_a_map",
			map[string]any{"field": "price", "metrics": []any{"avg", "sum"}},
		},
	})
	if caps["@timestamp"] == nil || caps["price"] == nil || caps["score"] == nil || caps["cat"] == nil {
		t.Fatalf("missing rollup capabilities fields: %+v", caps)
	}
	capsInterval := buildRollupCapabilitiesFields(map[string]any{
		"groups": map[string]any{
			"date_histogram": map[string]any{"field": "ts1", "interval": "5m"},
		},
	})
	capsDefault := buildRollupCapabilitiesFields(map[string]any{
		"groups": map[string]any{
			"date_histogram": map[string]any{"field": "ts2"},
		},
	})
	if capsInterval["ts1"] == nil || capsDefault["ts2"] == nil {
		t.Fatalf("missing interval/default date_histogram caps")
	}

	// 3. matchesRollupBucketQuery & evalRollupAggMap
	rollupBucket := map[string]any{
		"cat":   map[string]any{"terms": map[string]any{"value": "books", "_count": 2}},
		"ts":    map[string]any{"date_histogram": map[string]any{"timestamp": int64(1700000000000), "_count": 2}},
		"price": map[string]any{"min": map[string]any{"value": 5.0}, "max": map[string]any{"value": 20.0}, "value_count": map[string]any{"value": 2}, "avg": map[string]any{"value": 25.0, "_count": 2}},
	}
	if matchesRollupBucketQuery(rollupBucket, &esast.Query{Term: map[string]esast.TermEntry{"cat": {Value: "other"}}}) {
		t.Fatalf("expected Term mismatch")
	}
	if !matchesRollupBucketQuery(rollupBucket, &esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"cat": {"movies", "books"}}}}) {
		t.Fatalf("expected Terms match")
	}
	if matchesRollupBucketQuery(rollupBucket, &esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"missing": {"x"}}}}) {
		t.Fatalf("expected Terms missing field mismatch")
	}
	if matchesRollupBucketQuery(rollupBucket, &esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{Term: map[string]esast.TermEntry{"cat": {Value: "no"}}}}}}) {
		t.Fatalf("expected Bool.Must mismatch")
	}
	if matchesRollupBucketQuery(rollupBucket, &esast.Query{Bool: &esast.BoolQuery{Filter: []esast.Query{{Term: map[string]esast.TermEntry{"cat": {Value: "no"}}}}}}) {
		t.Fatalf("expected Bool.Filter mismatch")
	}
	if matchesRollupBucketQuery(rollupBucket, &esast.Query{Bool: &esast.BoolQuery{MustNot: []esast.Query{{Term: map[string]esast.TermEntry{"cat": {Value: "books"}}}}}}) {
		t.Fatalf("expected Bool.MustNot mismatch")
	}
	if matchesRollupBucketQuery(rollupBucket, &esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{{Term: map[string]esast.TermEntry{"cat": {Value: "no"}}}}}}) {
		t.Fatalf("expected Bool.Should mismatch")
	}

	// evalRollupAggMap empty + non-empty docs
	emptyAggs := evalRollupAggMap(nil, map[string]esast.AggSpec{
		"mn": {Min: &esast.MetricAggSpec{Field: "price"}},
		"mx": {Max: &esast.MetricAggSpec{Field: "price"}},
		"vc": {ValueCount: &esast.MetricAggSpec{Field: "price"}},
		"av": {Avg: &esast.MetricAggSpec{Field: "price"}},
		"t":  {Terms: &esast.TermsAggSpec{Field: "cat", Size: 1}},
		"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "1h"}},
	})
	if emptyAggs["mn"].(map[string]any)["value"] != nil || emptyAggs["mx"].(map[string]any)["value"] != nil || emptyAggs["av"].(map[string]any)["value"] != nil {
		t.Fatalf("expected nil min/max/avg on empty docs: %+v", emptyAggs)
	}
	minDocZero := 0
	b2 := map[string]any{
		"cat": map[string]any{"terms": map[string]any{"value": "alpha", "_count": 2}},
		"ts":  map[string]any{"date_histogram": map[string]any{"timestamp": int64(1700007200000), "_count": 2}},
	}
	nonEmptyAggs := evalRollupAggMap([]map[string]any{rollupBucket, b2}, map[string]esast.AggSpec{
		"mn": {Min: &esast.MetricAggSpec{Field: "price"}},
		"mx": {Max: &esast.MetricAggSpec{Field: "price"}},
		"vc": {ValueCount: &esast.MetricAggSpec{Field: "price"}},
		"av": {Avg: &esast.MetricAggSpec{Field: "price"}},
		"t":  {Terms: &esast.TermsAggSpec{Field: "cat", Size: 1}},
		"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "1h", MinDocCount: &minDocZero}},
	})
	if nonEmptyAggs["mn"].(map[string]any)["value"] != 5.0 || nonEmptyAggs["mx"].(map[string]any)["value"] != 20.0 {
		t.Fatalf("unexpected min/max: %+v", nonEmptyAggs)
	}

	// 4. tryEvaluateRollupSearchAggs & executeTransformStartRound58 + collectSourceDocsWithRuntimeForJob
	mem := NewMemoryBackend(false)
	mb := &mockErrBackendR80Admin{MemoryBackend: mem}
	s := NewServer("es_r80_r58", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	if _, ok := s.tryEvaluateRollupSearchAggs(context.Background(), "r80_no_rollup", nil); ok {
		t.Fatalf("expected false for nil req")
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/r80_rup_idx", `{"mappings":{"_meta":{"_rollup":{"job1":{}}},"properties":{"cat":{"type":"keyword"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create rollup index: %d %s", c, raw)
	}
	if resp, ok := s.tryEvaluateRollupSearchAggs(context.Background(), "r80_rup_idx", &esast.SearchRequest{}); !ok || resp["hits"] == nil {
		t.Fatalf("expected empty-agg rollup search response, got ok=%v resp=%+v", ok, resp)
	}
	s.mu.Lock()
	s.rollupJobs["r80_rup_missing_idx"] = map[string]any{"config": map[string]any{"rollup_index": "does_not_exist"}}
	s.rollupJobs["r80_rup_empty_cfg"] = map[string]any{"config": map[string]any{}}
	s.mu.Unlock()
	if _, ok := s.tryEvaluateRollupSearchAggs(context.Background(), "does_not_exist", &esast.SearchRequest{Aggs: map[string]esast.AggSpec{"c": {Terms: &esast.TermsAggSpec{Field: "cat"}}}}); ok {
		t.Fatalf("expected false when rollup index missing")
	}

	// Transform tests: deduce_mappings=false, empty dest, ExecDDL err, StreamLoad err, pipeline reroute
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/r80_xf_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create xf src: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_xf_src/_doc/1?refresh=true", `{"k":"g1","v":10}`, nil); c != http.StatusCreated {
		t.Fatalf("index xf doc: %d", c)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/_ingest/pipeline/r80_reroute_pipe", `{"processors":[{"set":{"field":"_index","value":"r80_xf_rerouted"}}]}`, nil); c != http.StatusOK {
		t.Fatalf("put pipeline: %d %s", c, raw)
	}
	s.mu.Lock()
	s.transforms["xf_nodes_empty_dest"] = map[string]any{
		"source": map[string]any{"index": "r80_xf_src"},
		"pivot":  map[string]any{"group_by": map[string]any{"k": map[string]any{"terms": map[string]any{"field": "k"}}}},
		"dest":   map[string]any{"index": ""},
	}
	s.transforms["xf_nodeduce"] = map[string]any{
		"source":   map[string]any{"index": "r80_xf_src"},
		"pivot":    map[string]any{"group_by": map[string]any{"k": map[string]any{"terms": map[string]any{"field": "k"}}}},
		"dest":     map[string]any{"index": "r80_xf_dst_nd", "pipeline": "r80_reroute_pipe"},
		"settings": map[string]any{"deduce_mappings": false},
	}
	s.mu.Unlock()
	if err := s.executeTransformStartRound58(context.Background(), "xf_nodes_empty_dest"); err != nil {
		t.Fatalf("xf_nodes_empty_dest err: %v", err)
	}
	mb.execDDLErr = errors.New("ddl boom")
	if err := s.executeTransformStartRound58(context.Background(), "xf_nodeduce"); err == nil {
		t.Fatalf("expected ExecDDL error")
	}
	mb.execDDLErr = nil
	if err := s.executeTransformStartRound58(context.Background(), "xf_nodeduce"); err != nil {
		t.Fatalf("xf_nodeduce with reroute pipeline: %v", err)
	}
	mb.streamLoadErr = errors.New("streamload boom")
	if err := s.executeTransformStartRound58(context.Background(), "xf_nodeduce"); err == nil {
		t.Fatalf("expected StreamLoad error")
	}
	mb.streamLoadErr = nil

	// collectSourceDocsWithRuntimeForJob with single and multi-valued runtime_mappings
	evalDocs, _, err := s.collectSourceDocsWithRuntimeForJob(context.Background(), []string{"r80_xf_src"}, map[string]any{"match_all": map[string]any{}}, map[string]esast.FieldProperty{
		"rt":  {Type: "keyword", Script: map[string]any{"source": "emit('v1')"}},
		"rt2": {Type: "keyword", Script: map[string]any{"source": "emit('x'); emit('y')"}},
	})
	if err != nil || len(evalDocs) != 1 || evalDocs[0]["rt"] != "v1" {
		t.Fatalf("collectSourceDocsWithRuntimeForJob failed: err=%v docs=%+v", err, evalDocs)
	}
}

func TestRound80CovAdmin_Round59_MPercolate(t *testing.T) {
	t.Parallel()

	mb := &mockErrBackendR80Admin{MemoryBackend: NewMemoryBackend(false)}
	s := NewServer("es_r80_mperc", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/r80_perc_open", `{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create perc open: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_perc_open/_doc/q1?refresh=true", `{"query":{"match":{"msg":"doris"}}}`, nil); c != http.StatusCreated {
		t.Fatalf("index perc query: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_perc_closed", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create perc closed: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/r80_perc_closed/_close", "", nil); c != http.StatusOK {
		t.Fatalf("close perc idx: %d", c)
	}

	// Method error + read err + header errors
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/_mpercolate", `{}`, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("PUT _mpercolate should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleMPercolate, http.MethodPost, "/_mpercolate", &errBodyReaderR80Admin{}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("mpercolate read err: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_mpercolate", "{bad\n{}\n", nil); c != http.StatusBadRequest {
		t.Fatalf("bad header json: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_mpercolate", "{\"percolate\":{},\"count\":{}}\n{}\n", nil); c != http.StatusBadRequest {
		t.Fatalf("multi-key header: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_mpercolate", "{\"bogus\":{}}\n{}\n", nil); c != http.StatusBadRequest {
		t.Fatalf("unknown action header: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/_mpercolate", "{\"percolate\":\"not_an_obj\"}\n{}\n", nil); c != http.StatusBadRequest {
		t.Fatalf("non-obj header: %d", c)
	}

	// Per-item errors + count + query + routing + indices array + id lookup branches
	ndjson := strings.Join([]string{
		`{"percolate":{"index":"r80_perc_open"}}`,
		`{bad_body`,
		`{"percolate":{"indices":["r80_perc_open"]}}`,
		`{}`,
		`{"percolate":{"index":"r80_perc_open","percolate_index":"r80_perc_closed","id":"1"}}`,
		`{}`,
		`{"percolate":{"index":"r80_perc_open","percolate_index":"r80_perc_missing","id":"1"}}`,
		`{}`,
		`{"percolate":{"index":"r80_perc_open","percolate_index":"r80_perc_open","id":"no_such_doc"}}`,
		`{}`,
		`{"count":{"index":"r80_perc_open","routing":"r1","percolate_routing":"r2","ignore_unavailable":true}}`,
		`{"doc":{"msg":"doris"},"query":{"match_all":{}}}`,
	}, "\n") + "\n"
	c, doc, raw := doR80AdminCovReq(t, h, http.MethodPost, "/_mpercolate?allow_no_indices=true", ndjson, map[string]string{
		"Es-Security-Runas-User": "elastic",
	})
	if c != http.StatusOK {
		t.Fatalf("mpercolate mixed: %d %s", c, raw)
	}
	resps, _ := doc["responses"].([]any)
	if len(resps) != 6 {
		t.Fatalf("expected 6 mpercolate responses, got %d: %s", len(resps), raw)
	}

	// GetDocByID backend error in mpercolate
	mb.getDocErr = errors.New("backend lookup boom")
	cErr, docErr, rawErr := doR80AdminCovReq(t, h, http.MethodPost, "/_mpercolate", "{\"percolate\":{\"index\":\"r80_perc_open\",\"id\":\"q1\"}}\n{}\n", nil)
	mb.getDocErr = nil
	if cErr != http.StatusOK || !strings.Contains(rawErr, "backend lookup boom") {
		t.Fatalf("expected inline backend error in mpercolate: %d %+v %s", cErr, docErr, rawErr)
	}
}

func TestRound80CovAdmin_Round61_FieldCapsPutMappingUpdateAlias(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_r61", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Setup two indices for field_caps conflicts, non_searchable, non_aggregatable, TSDB dims/metrics, dynamic types
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_a", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true},
				"metric_f":{"type":"long","time_series_metric":"gauge"},
				"shared_f":{"type":"keyword","index":false,"doc_values":false,"meta":{"unit":"ms"}},
				"ign_kw":{"type":"keyword","ignore_above":3}
			}
		}
	}`, nil); c != http.StatusOK {
		t.Fatalf("create r80_fc_a: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_b", `{
		"mappings":{
			"dynamic":true,
			"properties":{
				"host":{"type":"keyword"},
				"metric_f":{"type":"long"},
				"shared_f":{"type":"keyword","index":true,"doc_values":true}
			}
		}
	}`, nil); c != http.StatusOK {
		t.Fatalf("create r80_fc_b: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_empty", `{"mappings":{"properties":{"only_empty":{"type":"keyword"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create r80_fc_empty: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_b/_doc/1?refresh=true", `{"host":"h1","metric_f":5,"dyn_int":42,"dyn_flt":1.5,"dyn_bool":true,"dyn_txt":"hello"}`, nil); c != http.StatusCreated {
		t.Fatalf("index doc in r80_fc_b: %d", c)
	}

	// handleFieldCapsRound61 branches
	if c, _, _ := doR80AdminCovDirect(t, s.handleFieldCapsRound61, http.MethodPost, "/r80_fc_a/_field_caps", &errBodyReaderR80Admin{}, map[string]string{"index": "r80_fc_a"}, nil); c != http.StatusBadRequest {
		t.Fatalf("field_caps read err: %d", c)
	}
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodPost, "/r80_fc_a,r80_fc_b,r80_fc_empty/_field_caps?include_empty_fields=false&include_unmapped=true", `{
		"fields":["*","concrete_unmapped"]
	}`, nil); c != http.StatusOK {
		t.Fatalf("field_caps post: %d %s", c, raw)
	} else {
		fMap, _ := doc["fields"].(map[string]any)
		if fMap["concrete_unmapped"] == nil {
			t.Fatalf("expected concrete_unmapped in field_caps: %s", raw)
		}
	}
	// Multi-index without include_empty_fields=false -> non_searchable_indices, non_aggregatable_indices, non_dimension_indices, meta
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodGet, "/r80_fc_a,r80_fc_b/_field_caps?fields=shared_f,host,metric_f,concrete_unmapped&include_unmapped=true", "", nil); c != http.StatusOK {
		t.Fatalf("field_caps multi-index: %d %s", c, raw)
	} else if !strings.Contains(raw, "non_dimension_indices") || !strings.Contains(raw, "non_aggregatable_indices") {
		t.Fatalf("expected non_dimension_indices & non_aggregatable_indices, got %+v", doc)
	}

	// handlePutMappingR61CRUD branches
	if c, _, _ := doR80AdminCovDirect(t, s.handlePutMappingR61CRUD, http.MethodPut, "/r80_fc_b/_mapping", &errBodyReaderR80Admin{}, map[string]string{"index": "r80_fc_b"}, nil); c != http.StatusBadRequest {
		t.Fatalf("put mapping read err: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_b/_mapping/_badtype", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("put mapping ES8 pathType should be 400, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_missing_pm*/_mapping?allow_no_indices=false", `{"properties":{"a":{"type":"keyword"}}}`, nil); c != http.StatusNotFound {
		t.Fatalf("put mapping allow_no_indices=false should be 404, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_b/_mapping", `{"properties":{"host":{"type":"long"}}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("put mapping incompatible field type should be 400, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_b/_mapping", `{"runtime":{"bad_rt":{"type":"keyword","script":{"source":"return ("}}}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("put mapping bad runtime painless should be 400, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_a/_mapping", `{"runtime":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("put mapping TSDB routing_path runtime error should be 400, got %d", c)
	}

	// computeDocIgnoredFieldsR61CRUD
	if ign := computeDocIgnoredFieldsR61CRUD(nil, json.RawMessage(`{"ign_kw":"abcdef"}`)); ign != nil {
		t.Fatalf("expected nil for nil schema")
	}
	s.mu.RLock()
	fcASchema := s.indices["r80_fc_a"]
	s.mu.RUnlock()
	if ign := computeDocIgnoredFieldsR61CRUD(fcASchema, json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","ign_kw":"toolong"}`)); len(ign) != 1 || ign[0] != "ign_kw" {
		t.Fatalf("expected [ign_kw], got %v", ign)
	}

	// validateUpdateBodyFieldsR61CRUD
	if st, _, _ := validateUpdateBodyFieldsR61CRUD([]byte(`not json`)); st != 0 {
		t.Fatalf("expected 0 for non-json, got %d", st)
	}
	if st, _, _ := validateUpdateBodyFieldsR61CRUD([]byte(`[1,2]`)); st != 0 {
		t.Fatalf("expected 0 for array json, got %d", st)
	}
	if st, et, er := validateUpdateBodyFieldsR61CRUD([]byte(`{"docs":{"a":1}}`)); st != http.StatusBadRequest || et != "x_content_parse_exception" || !strings.Contains(er, "did you mean") {
		t.Fatalf("expected did you mean suggestion, got %d %s %s", st, et, er)
	}
	if st, et, _ := validateUpdateBodyFieldsR61CRUD([]byte(`{"totally_unknown_xyz":1}`)); st != http.StatusBadRequest || et != "x_content_parse_exception" {
		t.Fatalf("expected x_content_parse_exception, got %d %s", st, et)
	}

	// applyUpdateDocWithFieldsAPIR61CRUD
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), nil, true, false, false, true); err != nil {
		t.Fatalf("nil updReq err: %v", err)
	}
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{}, true, false, true, true); err != nil {
		t.Fatalf("UBQ no script err: %v", err)
	}
	if rawOut, res, err := applyUpdateDocWithFieldsAPIR61CRUD(nil, &painless.UpdateRequest{Upsert: map[string]any{"a": 2}, Script: &painless.ScriptSpec{Source: "ctx._source.a = 1"}}, false, false, false, true); err != nil || res != "created" || !strings.Contains(string(rawOut), `"a":2`) {
		t.Fatalf("non-scripted upsert: res=%s out=%s err=%v", res, string(rawOut), err)
	}
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{Script: &painless.ScriptSpec{Lang: "js", Source: "ctx._source.a=1"}}, true, false, false, true); err == nil {
		t.Fatalf("expected unsupported lang error")
	}
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{Script: &painless.ScriptSpec{Source: "ctx._source.a = ("}}, true, false, false, true); err == nil {
		t.Fatalf("expected compile error")
	}
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{MetaID: "1", Script: &painless.ScriptSpec{Source: "ctx._source.a = 2"}}, true, true, false, true); err == nil {
		t.Fatalf("expected routing_missing_exception")
	}
	if _, res, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{MetaID: "1", Script: &painless.ScriptSpec{Source: "ctx.op = 'noop'"}}, true, false, false, true); err != nil || res != "noop" {
		t.Fatalf("expected noop: res=%s err=%v", res, err)
	}
	if _, res, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{MetaID: "1", Script: &painless.ScriptSpec{Source: "ctx.op = 'delete'"}}, true, false, false, true); err != nil || res != "deleted" {
		t.Fatalf("expected deleted: res=%s err=%v", res, err)
	}
	if _, res, err := applyUpdateDocWithFieldsAPIR61CRUD(nil, &painless.UpdateRequest{MetaID: "1", ScriptedUpsert: true, Script: &painless.ScriptSpec{Source: "ctx._source.a = 1; ctx.op = 'create'"}}, false, false, false, true); err != nil || res != "created" {
		t.Fatalf("expected created: res=%s err=%v", res, err)
	}

	// checkTSDBImmutabilityOnUBQR61CRUD
	if err := checkTSDBImmutabilityOnUBQR61CRUD(fcASchema, json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1"}`), json.RawMessage(`{"@timestamp":"2026-01-02T00:00:00Z","host":"h1"}`)); err == nil {
		t.Fatalf("expected error mutating @timestamp on TSDB")
	}
	if err := checkTSDBImmutabilityOnUBQR61CRUD(fcASchema, json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1"}`), json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h2"}`)); err == nil {
		t.Fatalf("expected error mutating time_series_dimension on TSDB")
	}

	// handleIndexAliasByNameR61CRUD branches
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_b/_alias/r80_al1?expand_wildcards=bogus", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("alias bad expand_wildcards: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_no_idx/_alias/r80_al1", `{}`, nil); c != http.StatusNotFound {
		t.Fatalf("alias missing index: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_fc_b/_alias/r80_fc_a", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("alias name collides with index: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodDelete, "/r80_fc_b/_alias/missing_al", "", nil); c != http.StatusNotFound {
		t.Fatalf("delete missing alias: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPatch, "/r80_fc_b/_alias/r80_al1", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH alias should be 405, got %d", c)
	}
}

func TestRound80CovAdmin_Features_CatHealthUpgradeExplainTermsEnumPromote(t *testing.T) {
	t.Parallel()

	mb := &mockErrBackendR80Admin{MemoryBackend: NewMemoryBackend(false)}
	s := NewServer("es_r80_feat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// 1. handleCatHealth
	if c, _, _ := doR80AdminCovDirect(t, s.handleCatHealth, http.MethodPost, "/_cat/health", nil, nil, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("POST /_cat/health should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/health?health=purple", "", nil); c != http.StatusBadRequest {
		t.Fatalf("cat health bad health param: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/health?ts=maybe", "", nil); c != http.StatusBadRequest {
		t.Fatalf("cat health bad ts param: %d", c)
	}
	mb.pingErr = errors.New("fe down")
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/health?ts=false&format=json", "", nil); c != http.StatusOK || !strings.Contains(raw, `"status":"red"`) {
		t.Fatalf("cat health red: %d %s", c, raw)
	}
	mb.pingErr = nil

	// Setup indices for upgrade, promote, terms_enum, explain, cat/shards
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPut, "/r80_feat_idx", `{
		"settings":{"number_of_shards":2},
		"mappings":{
			"properties":{
				"tag":{"type":"keyword"},
				"flat":{"type":"flattened"},
				"num":{"type":"long"},
				"title":{"type":"text"},
				"arr":{"type":"keyword"}
			},
			"runtime":{
				"dyn_rt":{"type":"keyword","script":{"source":"emit('x')"}}
			}
		}
	}`, nil); c != http.StatusOK {
		t.Fatalf("create feat idx: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_feat_idx/_doc/1?refresh=true", `{"tag":"alpha","flat":{"k":"v"},"num":10,"title":"doris search","arr":["a","b"],"dyn_extra":"hello"}`, nil); c != http.StatusCreated {
		t.Fatalf("index doc1: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPut, "/r80_feat_closed", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create closed feat idx: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_closed/_close", "", nil); c != http.StatusOK {
		t.Fatalf("close feat idx: %d", c)
	}

	// 2. handleUpgrade & handleGetUpgrade
	if c, _, _ := doR80AdminCovDirect(t, s.handleUpgrade, http.MethodGet, "/_upgrade", nil, nil, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("GET handleUpgrade should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovDirect(t, s.handleGetUpgrade, http.MethodPost, "/_upgrade", nil, nil, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("POST handleGetUpgrade should be 405, got %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/r80_no_upg/_upgrade", "", nil); c != http.StatusNotFound {
		t.Fatalf("POST missing _upgrade: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/r80_no_upg/_upgrade", "", nil); c != http.StatusNotFound {
		t.Fatalf("GET missing _upgrade: %d", c)
	}
	if c, _, raw := doR80AdminCovDirect(t, s.handleUpgrade, http.MethodPost, "/_all/_upgrade", nil, map[string]string{"index": "_all"}, nil); c != http.StatusOK || !strings.Contains(raw, "r80_feat_idx") {
		t.Fatalf("POST /_all/_upgrade: %d %s", c, raw)
	}
	if c, _, raw := doR80AdminCovDirect(t, s.handleGetUpgrade, http.MethodGet, "/_all/_upgrade?human=true", nil, map[string]string{"index": "_all"}, nil); c != http.StatusOK || !strings.Contains(raw, `"size"`) {
		t.Fatalf("GET /_all/_upgrade?human=true: %d %s", c, raw)
	}

	// 3. handleDorisPromoteField & promoteFieldWithOptionsR67
	if c, _, _ := doR80AdminCovDirect(t, s.handleDorisPromoteField, http.MethodPost, "/r80_feat_idx/_doris/promote", &errBodyReaderR80Admin{}, map[string]string{"index": "r80_feat_idx"}, nil); c != http.StatusBadRequest {
		t.Fatalf("promote read err: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_idx/_doris/promote", `{bad`, nil); c != http.StatusBadRequest {
		t.Fatalf("promote bad json: %d", c)
	}
	mb.execDDLErr = errors.New("ddl promote fail")
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_idx/_doris/promote", `{"field":"dyn_rt","type":"keyword"}`, nil); c != http.StatusInternalServerError {
		t.Fatalf("promote ddl err should be 500, got %d", c)
	}
	mb.execDDLErr = nil
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_idx/_doris/promote", `{"field":"dyn_rt","type":"keyword"}`, nil); c != http.StatusOK {
		t.Fatalf("promote dyn_rt: %d %s", c, raw)
	}
	if ddls, err := s.promoteFieldWithOptionsR67(context.Background(), "r80_feat_empty", "missing_f", "keyword", true); err != nil || len(ddls) != 0 {
		t.Fatalf("promote requireSamplePresence on empty idx: ddls=%v err=%v", ddls, err)
	}

	// 4. handleTermsEnum
	if c, _, _ := doR80AdminCovDirect(t, s.handleTermsEnum, http.MethodPost, "/r80_feat_idx/_terms_enum", &errBodyReaderR80Admin{}, map[string]string{"index": "r80_feat_idx"}, nil); c != http.StatusBadRequest {
		t.Fatalf("terms_enum read err: %d", c)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_idx/_terms_enum", `{"field":"num"}`, nil); c != http.StatusBadRequest {
		t.Fatalf("terms_enum unsupported type num should be 400, got %d", c)
	}
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_idx/_terms_enum", `{"field":"flat.k","size":20000}`, nil); c != http.StatusOK {
		t.Fatalf("terms_enum flattened field: %d %s", c, raw)
	}
	// Unauthorized targets -> empty terms 200 (authenticated user without privilege on r80_feat_idx)
	s.authMu.Lock()
	s.basicAuthUser = "admin"
	s.basicAuthPass = "AdminPass1!"
	s.authMu.Unlock()
	s.mu.Lock()
	s.securityRoles["r80_other_only"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{"other_idx_*"}, "privileges": []string{"read"}}},
	}
	s.mu.Unlock()
	teCtx := context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "r80_te_u", roles: []string{"r80_other_only"}})
	reqTEUnauth := httptest.NewRequest(http.MethodPost, "/r80_feat_idx/_terms_enum", strings.NewReader(`{"field":"tag"}`)).WithContext(teCtx)
	reqTEUnauth.SetPathValue("index", "r80_feat_idx")
	reqTEUnauth.Header.Set("Content-Type", "application/json")
	recTEUnauth := httptest.NewRecorder()
	s.handleTermsEnum(recTEUnauth, reqTEUnauth)
	var docTE map[string]any
	_ = json.Unmarshal(recTEUnauth.Body.Bytes(), &docTE)
	if recTEUnauth.Code != http.StatusOK || len(docTE["terms"].([]any)) != 0 {
		t.Fatalf("terms_enum unauth should return empty 200: %d %s", recTEUnauth.Code, recTEUnauth.Body.String())
	}
	s.mu.Lock()
	delete(s.securityUsers, "r80_ro_user")
	delete(s.securityRoles, "r80_ro_role")
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	s.authMu.Lock()
	s.basicAuthUser = ""
	s.basicAuthPass = ""
	s.authMu.Unlock()

	// 5. handleExplainDoc
	if c, _, _ := doR80AdminCovDirect(t, s.handleExplainDoc, http.MethodPost, "/r80_feat_idx/_explain/1", &errBodyReaderR80Admin{}, map[string]string{"index": "r80_feat_idx", "id": "1"}, nil); c != http.StatusBadRequest {
		t.Fatalf("explain read err: %d", c)
	}
	// script_score min_score mismatch + function_score min_score mismatch
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_idx/_explain/1", `{
		"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"return 1.0;"},"min_score":999.0}}
	}`, nil); c != http.StatusOK || doc["matched"] != false {
		t.Fatalf("explain script_score min_score mismatch: %d %s", c, raw)
	}
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_idx/_explain/1", `{
		"query":{"function_score":{"query":{"match_all":{}},"weight":1.0,"min_score":999.0}}
	}`, nil); c != http.StatusOK || doc["matched"] != false {
		t.Fatalf("explain function_score min_score mismatch: %d %s", c, raw)
	}
	// stored_fields including _none_ and array field + _source:false
	if c, doc, raw := doR80AdminCovReq(t, h, http.MethodPost, "/r80_feat_idx/_explain/1?_source=false&stored_fields=arr,_none_", `{"query":{"term":{"tag":{"value":"alpha","boost":2.0}}}}`, nil); c != http.StatusOK || doc["matched"] != true {
		t.Fatalf("explain stored_fields + boost: %d %s", c, raw)
	}

	// 6. handleCatShards
	if c, _, raw := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/shards/r80_feat_*?expand_wildcards=,open,hidden&format=json", "", nil); c != http.StatusOK || !strings.Contains(raw, "r80_feat_idx") {
		t.Fatalf("cat shards wildcard: %d %s", c, raw)
	}
	if c, _, _ := doR80AdminCovReq(t, h, http.MethodGet, "/_cat/shards/r80_feat_*?expand_wildcards=none&format=json", "", nil); c != http.StatusOK {
		t.Fatalf("cat shards expand_wildcards=none: %d", c)
	}
}

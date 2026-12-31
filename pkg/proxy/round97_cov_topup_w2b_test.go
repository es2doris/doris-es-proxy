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
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r97w2bNewServer(t *testing.T, db string) *Server {
	t.Helper()
	srv := NewServer(db, NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv
}

func r97w2bDo(srv *Server, method, target, body string, auth ...string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if len(auth) > 0 && auth[0] != "" {
		req.Header.Set("Authorization", auth[0])
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r97w2bWithPrincipal(r *http.Request, username string, roles ...string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: username,
		roles:    roles,
	}))
}

func r97w2bCallReindex(s *Server, target, body string, username string, roles ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if username != "" {
		req = r97w2bWithPrincipal(req, username, roles...)
	}
	rec := httptest.NewRecorder()
	s.handleReindex(rec, req)
	return rec
}

func r97w2bBasicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func r97w2bSeedUser(s *Server, username, pass string, roles ...string) {
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	rs := make([]any, 0, len(roles))
	for _, r := range roles {
		rs = append(rs, r)
	}
	s.securityUsers[username] = map[string]any{
		"username":          username,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(pass),
		"roles":             rs,
		"enabled":           true,
	}
}

type r97w2bPlainBackend struct {
	mb *MemoryBackend
}

func (p *r97w2bPlainBackend) Ping(ctx context.Context) error { return p.mb.Ping(ctx) }
func (p *r97w2bPlainBackend) ExecDDL(ctx context.Context, q string) error {
	return p.mb.ExecDDL(ctx, q)
}
func (p *r97w2bPlainBackend) QueryHits(ctx context.Context, q string) ([]HitRow, error) {
	return p.mb.QueryHits(ctx, q)
}
func (p *r97w2bPlainBackend) QueryAggs(ctx context.Context, q string) ([]AggRow, error) {
	return p.mb.QueryAggs(ctx, q)
}
func (p *r97w2bPlainBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return p.mb.GetDocByID(ctx, db, table, id)
}
func (p *r97w2bPlainBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return p.mb.GetDocsByIDs(ctx, db, table, ids)
}
func (p *r97w2bPlainBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return p.mb.StreamLoad(ctx, table, ndjson, syncRefresh)
}

type r97w2bErrCloser struct {
	io.Reader
	closeErr error
}

func (e *r97w2bErrCloser) Close() error { return e.closeErr }

func TestRound97CovTopupW2B_Round60Unrefreshed(t *testing.T) {
	// isRefreshDisabledSettingMapR96 branches (L1036-1037).
	if isRefreshDisabledSettingMapR96(nil) {
		t.Fatalf("expected nil map to be false")
	}
	if isRefreshDisabledSettingMapR96(map[string]any{"other": "1"}) {
		t.Fatalf("expected missing key to be false")
	}
	if !isRefreshDisabledSettingMapR96(map[string]any{"index.refresh_interval": "-1"}) {
		t.Fatalf("expected -1 to disable refresh")
	}
	if !isRefreshDisabledSettingMapR96(map[string]any{"index.refresh_interval": "-1s"}) {
		t.Fatalf("expected -1s to disable refresh")
	}
	if !isRefreshDisabledSettingMapR96(map[string]any{"index.refresh_interval": "-1ms"}) {
		t.Fatalf("expected -1ms to disable refresh")
	}
	if isRefreshDisabledSettingMapR96(map[string]any{"index.refresh_interval": "5s"}) {
		t.Fatalf("expected 5s not to disable refresh")
	}

	// nil server and empty batch guards (L969-971).
	var nilSrv *Server
	nilSrv.recordPreMutationUnrefreshedBatchR96(nil)
	s := r97w2bNewServer(t, "es_r97b_r60")
	s.recordPreMutationUnrefreshedBatchR96(nil)

	// Empty index/docID skipped (L976-977) and refreshedNow-only batch returns early (L998-1000).
	s.recordPreMutationUnrefreshedBatchR96([]unrefreshedDocBatchEntryR96{
		{indexName: "", docID: "1"},
		{indexName: "idx", docID: ""},
		{indexName: "idx", shard: 0, docID: "1", refreshedNow: true},
	})

	// Configure refresh_interval=-1 on idx_off only.
	s.mu.Lock()
	s.unrefreshedDocs = nil
	s.indexCustomSettings = map[string]map[string]any{
		"idx_off": {"index.refresh_interval": "-1"},
		"idx_on":  {"index.refresh_interval": "1s"},
	}
	s.mu.Unlock()

	// Unrefreshed batch: skip idx_on (L1006-1008), init maps (L1012-1014),
	// record existedBefore=true (L1018-1024), skip already-buffered duplicate (L1015-1016).
	s.recordPreMutationUnrefreshedBatchR96([]unrefreshedDocBatchEntryR96{
		{indexName: "idx_on", shard: 0, docID: "d0"},
		{indexName: "idx_off", shard: 0, docID: "d1", existedBefore: true, prevHit: HitRow{ID: "d1"}},
		{indexName: "idx_off", shard: 0, docID: "d1", existedBefore: false},
	})
	s.mu.RLock()
	st, ok := s.unrefreshedDocs["idx_off"][0]["d1"]
	s.mu.RUnlock()
	if !ok || !st.existedBefore || st.prevHit.Index != "idx_off" {
		t.Fatalf("unexpected buffered state: ok=%v st=%+v", ok, st)
	}

	// Overflow reset in recordPreMutationUnrefreshedBatchR96 (L1009-1011).
	overflow := make(map[string]unrefreshedDocState, maxUnrefreshedDocsTotalR62Admin)
	for i := 0; i < maxUnrefreshedDocsTotalR62Admin; i++ {
		overflow[fmt.Sprintf("k%d", i)] = unrefreshedDocState{}
	}
	s.mu.Lock()
	s.unrefreshedDocs = map[string]map[int]map[string]unrefreshedDocState{"ov": {0: overflow}}
	s.mu.Unlock()
	s.recordPreMutationUnrefreshedBatchR96([]unrefreshedDocBatchEntryR96{
		{indexName: "idx_off", shard: 0, docID: "d2", existedBefore: false},
	})
	s.mu.RLock()
	if _, stillOV := s.unrefreshedDocs["ov"]; stillOV {
		s.mu.RUnlock()
		t.Fatalf("expected overflow map to be reset in batch")
	}
	s.mu.RUnlock()

	// recordPreMutationUnrefreshedState nil init (L1053-1055) and overflow reset (L1056-1058).
	s.mu.Lock()
	s.unrefreshedDocs = nil
	s.mu.Unlock()
	s.recordPreMutationUnrefreshedState("idx_off", 0, "d3", false, nil, false)

	s.mu.Lock()
	s.unrefreshedDocs = map[string]map[int]map[string]unrefreshedDocState{"ov": {0: overflow}}
	s.mu.Unlock()
	s.recordPreMutationUnrefreshedState("idx_off", 0, "d4", false, nil, false)
	s.mu.RLock()
	if _, stillOV := s.unrefreshedDocs["ov"]; stillOV {
		s.mu.RUnlock()
		t.Fatalf("expected overflow map to be reset in single state record")
	}
	s.mu.RUnlock()
}

func TestRound97CovTopupW2B_Reindex(t *testing.T) {
	s := r97w2bNewServer(t, "es_r97b_reindex")

	// Seed source index and doc.
	if rec := r97w2bDo(s, http.MethodPut, "/r97b_src", `{"mappings":{"properties":{"n":{"type":"integer"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create src failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r97w2bDo(s, http.MethodPut, "/r97b_src/_doc/1?refresh=true", `{"n":1}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("seed doc failed: %d %s", rec.Code, rec.Body.String())
	}

	// L116-119: invalid conflicts mode.
	if rec := r97w2bCallReindex(s, "/_reindex", `{"conflicts":"invalid","source":{"index":"r97b_src"},"dest":{"index":"r97b_dst"}}`, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid conflicts, got %d: %s", rec.Code, rec.Body.String())
	}
	// L132-135: invalid dest.version_type.
	if rec := r97w2bCallReindex(s, "/_reindex", `{"source":{"index":"r97b_src"},"dest":{"index":"r97b_dst","version_type":"bogus"}}`, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid version_type, got %d: %s", rec.Code, rec.Body.String())
	}
	// L166-169: missing source.index / dest.index.
	if rec := r97w2bCallReindex(s, "/_reindex", `{"source":{},"dest":{"index":"r97b_dst"}}`, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing source.index, got %d: %s", rec.Code, rec.Body.String())
	}

	// L226-228: body max_docs.
	if rec := r97w2bCallReindex(s, "/_reindex", `{"max_docs":1,"source":{"index":"r97b_src"},"dest":{"index":"r97b_dst1"}}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 body max_docs, got %d: %s", rec.Code, rec.Body.String())
	}
	// L228-230: body size.
	if rec := r97w2bCallReindex(s, "/_reindex", `{"size":1,"source":{"index":"r97b_src"},"dest":{"index":"r97b_dst2"}}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 body size, got %d: %s", rec.Code, rec.Body.String())
	}
	// L231-234: query max_docs.
	if rec := r97w2bCallReindex(s, "/_reindex?max_docs=1", `{"source":{"index":"r97b_src"},"dest":{"index":"r97b_dst3"}}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 query max_docs, got %d: %s", rec.Code, rec.Body.String())
	}
	// L235-238: query size.
	if rec := r97w2bCallReindex(s, "/_reindex?size=1", `{"source":{"index":"r97b_src"},"dest":{"index":"r97b_dst4"}}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 query size, got %d: %s", rec.Code, rec.Body.String())
	}
	// L241-244: max_docs < slices.
	if rec := r97w2bCallReindex(s, "/_reindex?slices=2&max_docs=1", `{"source":{"index":"r97b_src"},"dest":{"index":"r97b_dst5"}}`, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 max_docs<slices, got %d: %s", rec.Code, rec.Body.String())
	}

	// L267-270: dest is data stream with op_type=index.
	s.mu.Lock()
	s.dataStreams["r97b-ds"] = map[string]any{
		"name":            "r97b-ds",
		"timestamp_field": map[string]any{"name": "@timestamp"},
		"indices":         []any{},
		"generation":      1,
		"status":          "GREEN",
	}
	s.mu.Unlock()
	if rec := r97w2bCallReindex(s, "/_reindex", `{"source":{"index":"r97b_src"},"dest":{"index":"r97b-ds","op_type":"index"}}`, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 reindex to data stream without create, got %d: %s", rec.Code, rec.Body.String())
	}

	// L315-318: non-existing dest with auto_create_index=false.
	if rec := r97w2bDo(s, http.MethodPut, "/_cluster/settings", `{"persistent":{"action.auto_create_index":"false"}}`); rec.Code != http.StatusOK {
		t.Fatalf("disable auto_create_index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r97w2bCallReindex(s, "/_reindex", `{"source":{"index":"r97b_src"},"dest":{"index":"r97b_no_autocreate"}}`, ""); rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
		t.Fatalf("expected auto_create_index rejection, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = r97w2bDo(s, http.MethodPut, "/_cluster/settings", `{"persistent":{"action.auto_create_index":null}}`)

	// L305-309: non-existing dest denied by RBAC; L750-753: script delete targeting secondary index denied by RBAC.
	if rec := r97w2bDo(s, http.MethodPut, "/r97b_other_dst", `{"mappings":{"properties":{"n":{"type":"integer"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create other_dst failed: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	s.securityRoles["r97b_reindex_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r97b_src"},
				"privileges": []any{"read"},
			},
			map[string]any{
				"names":      []any{"r97b_dst1"},
				"privileges": []any{"write", "index"},
			},
		},
	}
	r97w2bSeedUser(s, "r97b_reidx_u", "pass-1234", "r97b_reindex_role")
	s.mu.Unlock()
	auth := r97w2bBasicAuth("r97b_reidx_u", "pass-1234")
	if rec := r97w2bCallReindex(s, "/_reindex", `{"source":{"index":"r97b_src"},"dest":{"index":"r97b_forbidden_new"}}`, "r97b_reidx_u", "r97b_reindex_role"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 RBAC on new dest, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := r97w2bDo(s, http.MethodPost, "/_reindex", `{"source":{"index":"r97b_src"},"dest":{"index":"r97b_dst1"},"script":{"source":"ctx._index = 'r97b_other_dst'; ctx.op = 'delete';"}}`, auth); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 RBAC on script delete, got %d: %s", rec.Code, rec.Body.String())
	}

	// L188-190: non-authoritative catalog reindex on empty catalog.
	pb := &r97w2bPlainBackend{mb: NewMemoryBackend(false)}
	ps := NewServer("es_r97b_plain", pb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = ps.Close(context.Background()) })
	if rec := r97w2bCallReindex(ps, "/_reindex", `{"source":{"index":"plain_src"},"dest":{"index":"plain_dst"}}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 plain empty reindex, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRound97CovTopupW2B_Round63AdminWire(t *testing.T) {
	// L66-68: deflateReadCloserR63.Close surfaces body.Close error.
	wantErr := errors.New("body close boom")
	drc := &deflateReadCloserR63{
		r:    strings.NewReader(""),
		body: &r97w2bErrCloser{closeErr: wantErr},
	}
	if err := drc.Close(); !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}

	// L271-277: valid zlib header followed by >64 KiB of empty sync-flush stored blocks
	// forces errDeflateReplayTooLargeR74 before 64 decompressed bytes are produced.
	var payload bytes.Buffer
	payload.Write([]byte{0x78, 0x9c}) // valid zlib CMF/FLG (modulo 31 == 0)
	for i := 0; i < 15000; i++ {
		payload.Write([]byte{0x00, 0x00, 0x00, 0xff, 0xff}) // empty non-final stored DEFLATE block
	}
	reqDef := httptest.NewRequest(http.MethodPost, "/_search", bytes.NewReader(payload.Bytes()))
	reqDef.Header.Set("Content-Encoding", "deflate")
	recDef := httptest.NewRecorder()
	cleanup, ok := decompressRequestBodyR63Wire(recDef, reqDef, DefaultMaxRequestBodyBytes)
	if cleanup != nil {
		cleanup()
	}
	if ok || recDef.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deflate replay too large, got ok=%v code=%d body=%s", ok, recDef.Code, recDef.Body.String())
	}

	// L423-424 & L431-434: serveNodesUsageRound63 with empty, _none, and _all tokens.
	s := r97w2bNewServer(t, "es_r97b_r63")
	recNU := httptest.NewRecorder()
	reqNU := httptest.NewRequest(http.MethodGet, "/_nodes/usage/_none,,_all", nil)
	s.serveNodesUsageRound63(recNU, reqNU, "", "_none,,_all")
	if recNU.Code != http.StatusOK {
		t.Fatalf("expected 200 nodes usage, got %d: %s", recNU.Code, recNU.Body.String())
	}

	// L497-499: normalizeCanonicalESQueryNodeR63 non-map passthrough.
	if got := normalizeCanonicalESQueryNodeR63("scalar"); got != "scalar" {
		t.Fatalf("expected scalar passthrough, got %v", got)
	}

	// L695-697: isSystemIndexNameR63 prefix match.
	if !isSystemIndexNameR63(".ml-annotations") {
		t.Fatalf("expected .ml-annotations to be a system index")
	}
}

func TestRound97CovTopupW2B_Round62DataStreams(t *testing.T) {
	s := r97w2bNewServer(t, "es_r97b_r62")

	// L1068-1069: DELETE missing data stream -> 404.
	if rec := r97w2bDo(s, http.MethodDelete, "/_data_stream/r97b-missing-ds", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 delete missing ds, got %d: %s", rec.Code, rec.Body.String())
	}

	// Seed data streams directly for targeted branch coverage.
	s.mu.Lock()
	s.dataStreams["r97b-ds-a"] = map[string]any{
		"name":            "r97b-ds-a",
		"timestamp_field": map[string]any{"name": "@timestamp"},
		"indices":         []any{},
		"generation":      1,
		"status":          "GREEN",
	}
	s.dataStreams["r97b-ds-b"] = map[string]any{
		"name":            "r97b-ds-b",
		"timestamp_field": map[string]any{"name": "@timestamp"},
		"indices":         []any{},
		"generation":      1,
		"status":          "GREEN",
		"failure_store":   map[string]any{"enabled": false},
	}
	s.indexCustomSettings = nil
	s.mu.Unlock()

	// L1151-1152: GET data stream with expand_wildcards=none skips non-requested DS.
	if rec := r97w2bDo(s, http.MethodGet, "/_data_stream/r97b-ds-a?expand_wildcards=none", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 get ds with expand_wildcards=none, got %d: %s", rec.Code, rec.Body.String())
	}

	// L1636-1640: lazy failure_store rollover with conditions -> 400 (needs non-empty failure_store.indices).
	s.mu.Lock()
	s.dataStreams["r97b-ds-a"]["failure_store"] = map[string]any{
		"enabled": true,
		"indices": []any{map[string]any{"index_name": ".fs-r97b-ds-a-000001"}},
	}
	s.mu.Unlock()
	if rec := r97w2bDo(s, http.MethodPost, "/r97b-ds-a/_rollover?target_failure_store=true&lazy=true", `{"conditions":{"max_docs":10}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 lazy failure_store rollover with conditions, got %d: %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	delete(s.dataStreams["r97b-ds-a"], "failure_store")
	s.mu.Unlock()

	// L1433-1435 & L1460-1465: modify add_backing_index with failure_store=true when failure_store and indexCustomSettings are nil.
	if rec := r97w2bDo(s, http.MethodPut, "/r97b_fs_back", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create fs backing index failed: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	s.indexCustomSettings = nil
	s.mu.Unlock()
	if rec := r97w2bDo(s, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"add_backing_index":{"data_stream":"r97b-ds-a","index":"r97b_fs_back","failure_store":true}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 add_backing_index fs, got %d: %s", rec.Code, rec.Body.String())
	}

	// L1515-1517: data_stream_options when fsObj["indices"] is nil.
	if rec := r97w2bDo(s, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"data_stream_options":{"data_stream":"r97b-ds-b","failure_store":{"enabled":true}}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 data_stream_options, got %d: %s", rec.Code, rec.Body.String())
	}

	// L278-279: createPhysicalBackingIndexR62Search skips default_pipeline for failure store.
	if rec := r97w2bDo(s, http.MethodPut, "/_index_template/r97b_fs_tpl", `{"index_patterns":["r97b-tpl-ds*"],"data_stream":{},"template":{"settings":{"index.default_pipeline":"my_pipe","index.number_of_shards":1}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create template failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := s.createPhysicalBackingIndexR62Search(context.Background(), "r97b-tpl-ds", ".fs-r97b-tpl-ds-000001", true, map[string]any{"index.default_pipeline": "my_pipe"}, nil, true); err != nil {
		t.Fatalf("createPhysicalBackingIndexR62Search failure store failed: %v", err)
	}
}

func TestRound97CovTopupW2B_Round56ExplainRBAC(t *testing.T) {
	s := r97w2bNewServer(t, "es_r97b_r56")
	if rec := r97w2bDo(s, http.MethodPut, "/r97b-exp-secret", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	s.securityRoles["r97b_monitor_only"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r97b-exp-secret"},
				"privileges": []any{"monitor"},
			},
		},
	}
	r97w2bSeedUser(s, "r97b_exp_u", "pass-1234", "r97b_monitor_only")
	s.mu.Unlock()

	// L461-464: monitor satisfies L398 but is rejected by filterAuthorizedTargetsStatusR68 at L460.
	reqExp := httptest.NewRequest(http.MethodGet, "/r97b-exp-secret/_lifecycle/explain", nil)
	reqExp = r97w2bWithPrincipal(reqExp, "r97b_exp_u", "r97b_monitor_only")
	recExp := httptest.NewRecorder()
	s.handleExplainDataLifecycle(recExp, reqExp, "r97b-exp-secret")
	if recExp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 explain lifecycle monitor-only, got %d: %s", recExp.Code, recExp.Body.String())
	}
}

func TestRound97CovTopupW2B_Round71And49(t *testing.T) {
	s := r97w2bNewServer(t, "es_r97b_r71")

	// round71_ml_search_aggs.go L46-48, L52-53: missing index schema returns empty map.
	if dims := s.collectDenseVectorDimsByFieldR71("r97b_no_such_idx"); len(dims) != 0 {
		t.Fatalf("expected empty dense vector dims, got %v", dims)
	}

	// L99-100: punctuation-only token skipped.
	tm := map[string]any{"inference_config": map[string]any{"text_expansion": map[string]any{}}}
	emb := computeTrainedModelSparseEmbeddingR71(tm, "... hello")
	if emb["hello"] != 1.0 {
		t.Fatalf("expected hello weight 1.0, got %v", emb)
	}

	// L165-166: non-map sparse field value skipped.
	if w := extractDocSparseTokenWeightsR71(map[string]any{"s": "not-a-map"}, "s"); len(w) != 0 {
		t.Fatalf("expected empty weights for non-map value, got %v", w)
	}

	// L185-187: empty targets early return.
	s.populateSparseVectorPruningPartitionsR71(context.Background(), nil, nil, nil)

	// L340-342: empty query text and tokens returns false.
	if evalSparseVectorQueryMatchesDocR71(nil, map[string]any{}, &esast.SparseVectorQuerySpec{}) {
		t.Fatalf("expected empty sparse vector spec to return false")
	}

	// L408-410: empty aggs/out early return.
	stripFISProfileIfNotRequestedR71(nil, nil)

	// L492-494: nil request early return.
	if st, _, _ := s.validateTSDBAndLTRConstraintsR71(nil, "", nil); st != 0 {
		t.Fatalf("expected 0 status for nil req, got %d", st)
	}

	// L535-537: empty normalized segments.
	if msg := validateBucketsPathExistsR71(nil, " > "); msg == "" {
		t.Fatalf("expected error message for empty buckets_path segments")
	}

	// L927-929: empty aggs/out early return.
	if err := validateMLPipelineRuntimeErrorsR71(nil, nil); err != nil {
		t.Fatalf("expected nil error for empty pipeline runtime check, got %v", err)
	}

	// L988-990, L996-998, L1001-1003: clamped negative counts in p-value significance heuristic.
	_ = computePValueSignificanceScoreR71(10, 5, 2, 10, true)
	_ = computePValueSignificanceScoreR71(10, 5, 5, 1, false)

	// round49_features.go L560-562: wildcard IPv6 host in allowed URL pattern.
	if matched, explicit, _ := matchExplicitAllowedURLPatternR65("http://[fe80::*]/snap", "http://[fe80::1]/snap", "http", "fe80::1"); !matched || explicit {
		t.Fatalf("expected matched=true explicit=false, got %v %v", matched, explicit)
	}
	// round49_features.go L625-627: traversal detected via parsed.Path when raw URL is clean.
	if !hasPathTraversalSegmentR65("http://example.com/clean", &url.URL{Path: "/../secret"}) {
		t.Fatalf("expected path traversal from parsed.Path to be detected")
	}

	// round71_ml_search_aggs.go L1069-1071: nil CategorizeText early return.
	var rows []AggRow
	emitRuntimeCategorizeTextAggRowsR71("ct", "", esast.AggSpec{}, nil, &rows, nil)

	// round71_ml_search_aggs.go L1116-1117, L1121-1122, L1187-1189: nil rawVal, empty text, single-token maxMatch bump.
	ctDocs := []runtimeMatchedDoc{
		{doc: map[string]any{"msg": []any{nil, "   "}}},
		{doc: map[string]any{"msg": "solo"}},
	}
	emitRuntimeCategorizeTextAggRowsR71("ct", "", esast.AggSpec{
		CategorizeText: &esast.CategorizeTextAggSpec{Field: "msg"},
	}, ctDocs, &rows, nil)

	// round71_ml_search_aggs.go L1235-1237, L1249-1251: nil doc/empty field and nil nested value.
	if vals := extractPathValuesAnyR71(nil, ""); vals != nil {
		t.Fatalf("expected nil for empty path lookup, got %v", vals)
	}
	if vals := extractPathValuesAnyR71(map[string]any{"a": nil}, "a.b"); len(vals) != 0 {
		t.Fatalf("expected empty vals for nil nested path, got %v", vals)
	}

	// round71_ml_search_aggs.go L1304-1305, L1476-1478: FIS nil item value and zero frequent items.
	minSup := 0.9
	emitRuntimeFrequentItemSetsAggRowsR71("fis", "", esast.AggSpec{
		FrequentItemSets: &esast.FrequentItemSetsAggSpec{
			Fields:         []esast.FrequentItemSetsFieldSpec{{Field: "tag"}},
			MinimumSupport: &minSup,
		},
	}, []runtimeMatchedDoc{
		{doc: map[string]any{"tag": []any{nil}}},
		{doc: map[string]any{"tag": "only1"}},
	}, &rows, nil)

	// round71_ml_search_aggs.go L1669-1671: nil aggObj early return.
	attachFISProfileToAggObjectR71("fis", "", nil, nil)

	// round71_ml_search_aggs.go L1702-1704: nil LearningToRank early return.
	s.applyLTRRescoreWindowR71(esast.RescoreSpec{}, nil, 0, nil, nil)

	// round71_ml_search_aggs.go L1784-1786: missing tree returns 0.0.
	if sc := evaluateTrainedModelTreeOrEnsembleDepthR71(map[string]any{}, nil, 0); sc != 0.0 {
		t.Fatalf("expected 0.0 for missing tree, got %v", sc)
	}
	// round71_ml_search_aggs.go L1804-1806: missing node index returns 0.0.
	badTree := map[string]any{
		"tree": map[string]any{
			"feature_names":  []any{"f0"},
			"tree_structure": []any{},
		},
	}
	_ = evaluateTrainedModelTreeOrEnsembleDepthR71(badTree, map[string]float64{"f0": 0.0}, 0)
}

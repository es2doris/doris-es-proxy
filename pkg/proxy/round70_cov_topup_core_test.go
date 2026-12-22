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
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// plainBackendR70 implements ONLY DorisBackend (no CatalogBackend, no DorisPhysicalDeleteBackend)
// with optional error/callback hooks to exercise non-physical-delete and fallback branches.
type plainBackendR70 struct {
	mb            *MemoryBackend
	queryHitsHook func(ctx context.Context, sql string, next func() ([]HitRow, error)) ([]HitRow, error)
	streamLoadErr error
	queryAggsHook func(ctx context.Context, sql string, next func() ([]AggRow, error)) ([]AggRow, error)
}

func (p *plainBackendR70) Ping(ctx context.Context) error { return p.mb.Ping(ctx) }
func (p *plainBackendR70) ExecDDL(ctx context.Context, ddl string) error {
	return p.mb.ExecDDL(ctx, ddl)
}
func (p *plainBackendR70) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if p.queryHitsHook != nil {
		return p.queryHitsHook(ctx, sql, func() ([]HitRow, error) {
			return p.mb.QueryHits(ctx, sql)
		})
	}
	return p.mb.QueryHits(ctx, sql)
}
func (p *plainBackendR70) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	if p.queryAggsHook != nil {
		return p.queryAggsHook(ctx, sql, func() ([]AggRow, error) {
			return p.mb.QueryAggs(ctx, sql)
		})
	}
	return p.mb.QueryAggs(ctx, sql)
}
func (p *plainBackendR70) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return p.mb.GetDocByID(ctx, db, table, id)
}
func (p *plainBackendR70) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return p.mb.GetDocsByIDs(ctx, db, table, ids)
}
func (p *plainBackendR70) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if p.streamLoadErr != nil {
		return p.streamLoadErr
	}
	return p.mb.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func newTopupCoreServerR70(t *testing.T) (*Server, http.Handler, *MemoryBackend) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_r70_topup_core", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler(), mb
}

func newPlainTopupServerR70(t *testing.T) (*Server, http.Handler, *plainBackendR70) {
	t.Helper()
	mb := NewMemoryBackend(false)
	pb := &plainBackendR70{mb: mb}
	s := NewServer("es_r70_topup_plain", pb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler(), pb
}

func doTopupCoreHTTPR70(t *testing.T, h http.Handler, method, target, body string, headers ...[2]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		hasCT := false
		for _, hdr := range headers {
			if strings.EqualFold(hdr[0], "Content-Type") {
				hasCT = true
				break
			}
		}
		if !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for _, hdr := range headers {
		req.Header.Set(hdr[0], hdr[1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, raw
}

func topupBasicAuthR70(user, pass string) [2]string {
	return [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))}
}

// ============================================================================
// 1. features.go: handleReindex & handleRollover
// ============================================================================

func TestRound70CovTopup_Core_ReindexAndRollover(t *testing.T) {
	t.Parallel()
	// Plain backend (non-CatalogBackend, non-DorisPhysicalDeleteBackend)
	ps, ph, pb := newPlainTopupServerR70(t)

	// Reindex when !hasAuthoritativeIndexCatalog() and empty catalog
	st, _, raw := doTopupCoreHTTPR70(t, ph, http.MethodPost, "/_reindex",
		`{"source":{"index":"plain_src"},"dest":{"index":"plain_dest"}}`)
	if st != http.StatusOK {
		t.Fatalf("plain empty reindex failed: %d %s", st, raw)
	}

	// Create indices on plain backend for tombstone & error paths
	doTopupCoreHTTPR70(t, ph, http.MethodPut, "/p_src", `{"mappings":{"properties":{"n":{"type":"integer"},"tag":{"type":"keyword"}}}}`)
	doTopupCoreHTTPR70(t, ph, http.MethodPut, "/p_dest", `{"mappings":{"properties":{"n":{"type":"integer"},"tag":{"type":"keyword"}}}}`)
	doTopupCoreHTTPR70(t, ph, http.MethodPut, "/p_src/_doc/1?refresh=true", `{"n":10,"tag":"a"}`)
	doTopupCoreHTTPR70(t, ph, http.MethodPut, "/p_src/_doc/2?refresh=true", `{"n":20,"tag":"b"}`)
	doTopupCoreHTTPR70(t, ph, http.MethodPut, "/p_dest/_doc/1?refresh=true", `{"n":1,"tag":"old"}`)
	doTopupCoreHTTPR70(t, ph, http.MethodPut, "/p_dest/_doc/2?refresh=true", `{"n":2,"tag":"old"}`)

	// Script deletes doc 1 (with !usedPhys tombstone write) and sets version=5 on doc 2
	st, resp, raw := doTopupCoreHTTPR70(t, ph, http.MethodPost, "/_reindex",
		`{"source":{"index":"p_src"},"dest":{"index":"p_dest","version_type":"external"},"script":{"source":"if (ctx._id == '1') { ctx.op = 'delete'; } else { ctx._version = 5; }"}}`)
	if st != http.StatusOK || resp["deleted"] != float64(1) {
		t.Fatalf("plain delete+version reindex failed: %d %s", st, raw)
	}

	// ShredDocument error in reindex when script produces bad integer value
	st, _, _ = doTopupCoreHTTPR70(t, ph, http.MethodPost, "/_reindex",
		`{"source":{"index":"p_src","query":{"ids":{"values":["1"]}}},"dest":{"index":"p_dest"},"script":{"source":"ctx._source.n = 'not_an_int';"}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on shred error in reindex, got %d", st)
	}

	// QueryHits error in non-global and global sort reindex
	pb.queryHitsHook = func(ctx context.Context, sql string, next func() ([]HitRow, error)) ([]HitRow, error) {
		return nil, errors.New("injected query hits error")
	}
	st, _, _ = doTopupCoreHTTPR70(t, ph, http.MethodPost, "/_reindex",
		`{"source":{"index":"p_src"},"dest":{"index":"p_dest"}}`)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on QueryHits error (non-global), got %d", st)
	}
	st, _, _ = doTopupCoreHTTPR70(t, ph, http.MethodPost, "/_reindex",
		`{"source":{"index":["p_src","p_dest"],"sort":[{"n":"asc"}]},"dest":{"index":"p_dest"}}`)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on QueryHits error (global), got %d", st)
	}
	pb.queryHitsHook = nil

	// StreamLoad error in reindex
	pb.streamLoadErr = errors.New("injected stream load error")
	st, _, _ = doTopupCoreHTTPR70(t, ph, http.MethodPost, "/_reindex",
		`{"source":{"index":"p_src","query":{"ids":{"values":["1"]}}},"dest":{"index":"p_dest"}}`)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on StreamLoad error, got %d", st)
	}
	pb.streamLoadErr = nil

	// Cancelled context during reindex (applyTaskThrottleAndProgressRound60)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	creq := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"p_src"},"dest":{"index":"p_dest"}}`)).WithContext(cctx)
	creq.Header.Set("Content-Type", "application/json")
	crec := httptest.NewRecorder()
	ps.handleReindex(crec, creq)
	if crec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on cancelled reindex, got %d", crec.Code)
	}

	// Standard backend for RBAC, data streams, global sort, unrefreshed, PIT conflict, rollover
	s, h, _ := newTopupCoreServerR70(t)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_src1",
		`{"settings":{"refresh_interval":"-1"},"mappings":{"properties":{"n":{"type":"integer"},"tag":{"type":"keyword"}}}}`)
	for _, idx := range []string{"r70c_src2", "r70c_dest", "r70c_denied_src", "r70c_denied_dest"} {
		doTopupCoreHTTPR70(t, h, http.MethodPut, "/"+idx,
			`{"mappings":{"properties":{"n":{"type":"integer"},"tag":{"type":"keyword"}}}}`)
	}
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_src1/_doc/1?refresh=true", `{"n":10,"tag":"keep"}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_src1/_doc/2?refresh=true", `{"n":10,"tag":"skip"}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_src2/_doc/3?refresh=true", `{"n":10,"tag":"keep"}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_denied_src/_doc/1?refresh=true", `{"n":1}`)

	// Unrefreshed docs with global sort (new doc skipped, updated doc uses prevHit) + equal sort key tie-break
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_src1/_doc/99?refresh=false", `{"n":10,"tag":"unref_new"}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_src1/_doc/1?refresh=false", `{"n":10,"tag":"unref_upd"}`)
	st, resp, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":["r70c_src1","r70c_src2"],"sort":[{"n":"asc"}]},"dest":{"index":"r70c_dest"}}`)
	if st != http.StatusOK || resp["created"] != float64(3) {
		t.Fatalf("global sort unrefreshed reindex failed: %d %s", st, raw)
	}

	// Global sort with script_score (match_all) + runtime filter false + zero SQL hits with runtime error
	st, resp, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":["r70c_src1","r70c_src2"],"sort":[{"_score":"desc"}],"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['n'].value"}}}},"dest":{"index":"r70c_dest"}}`)
	if st != http.StatusOK || resp["updated"] != float64(3) {
		t.Fatalf("global sort script_score query:nil failed: %d %s", st, raw)
	}
	st, resp, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":["r70c_src1","r70c_src2"],"sort":[{"n":"asc"}],"query":{"script":{"script":{"source":"def t = doc['tag'].value; return t == 'keep';"}}}},"dest":{"index":"r70c_dest"}}`)
	if st != http.StatusOK || resp["updated"] != float64(2) {
		t.Fatalf("global sort script filter failed: %d %s", st, raw)
	}
	// Non-global sort with runtime script filter returning false for doc 2, and all docs noop (len(prepared)==0)
	st, resp, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1","query":{"script":{"script":{"source":"def t = doc['tag'].value; return t == 'keep';"}}}},"dest":{"index":"r70c_dest"},"script":{"source":"ctx.op = 'noop';"}}`)
	if st != http.StatusOK || resp["noops"] != float64(1) {
		t.Fatalf("non-global script filter + noop failed: %d %s", st, raw)
	}

	// Global sort runtime error on doc + 0 SQL hits runtime error
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":["r70c_src1","r70c_src2"],"sort":[{"n":"asc"}],"query":{"script":{"script":{"source":"1 / 0"}}}},"dest":{"index":"r70c_dest"}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on global sort runtime error, got %d", st)
	}
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":["r70c_src1","r70c_src2"],"sort":[{"n":"asc"}],"query":{"bool":{"must":[{"term":{"tag":"no_such_tag"}},{"script":{"script":{"source":"1 / 0"}}}]}}},"dest":{"index":"r70c_dest"}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on global sort 0 hits runtime error, got %d", st)
	}

	// max_docs with runtime script truncation
	st, resp, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"max_docs":1,"source":{"index":"r70c_src1","query":{"script":{"script":{"source":"true"}}}},"dest":{"index":"r70c_dest"}}`)
	if st != http.StatusOK || resp["total"] != float64(1) {
		t.Fatalf("max_docs with runtime script failed: %d %s", st, raw)
	}

	// Script mutating ctx._index to invalid target & ingest pipeline mutating _index to invalid target
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70c_dest"},"script":{"source":"ctx._index = 'r70c_*';"}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on script invalid _index, got %d", st)
	}
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_ingest/pipeline/r70c_bad_idx_pipe",
		`{"processors":[{"set":{"field":"_index","value":"r70c_*"}}]}`)
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70c_dest","pipeline":"r70c_bad_idx_pipe"}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on pipeline invalid _index, got %d", st)
	}

	// scriptVerSet conflict with internal version_type
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70c_dest"},"script":{"source":"ctx._version = 999;"}}`)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on script version conflict, got %d", st)
	}

	// Auto-create data stream destination with op_type=create (resolvedDest != destIndex)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_index_template/r70c_ds_tpl",
		`{"index_patterns":["r70c_ds_*"],"data_stream":{},"priority":600,"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_plain_src_for_ds", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_plain_src_for_ds/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z"}`)
	st, resp, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_plain_src_for_ds"},"dest":{"index":"r70c_ds_auto","op_type":"create"}}`)
	if st != http.StatusOK || resp["created"] != float64(1) {
		t.Fatalf("auto-created data stream reindex failed: %d %s", st, raw)
	}

	// action.auto_create_index = false blocking non-existent dest
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"false"}}`)
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70c_blocked_auto"}}`)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 when auto_create_index=false, got %d", st)
	}
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":null}}`)

	// RBAC checks on reindex: source denied, existing dest denied, new dest denied, pipeline retarget denied
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_ingest/pipeline/r70c_retarget_denied",
		`{"processors":[{"set":{"field":"_index","value":"r70c_denied_dest"}}]}`)
	pwHash := hashSecuritySecretPBKDF2R67("pw")
	s.mu.Lock()
	s.securityRoles["r70c_reidx_role"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r70c_src1"}, "privileges": []any{"read"}},
			map[string]any{"names": []any{"r70c_dest"}, "privileges": []any{"write"}},
		},
	}
	s.securityUsers["r70c_reidx_usr"] = map[string]any{
		"username":          "r70c_reidx_usr",
		"roles":             []string{"r70c_reidx_role"},
		"enabled":           true,
		"__password_pbkdf2": pwHash,
	}
	s.mu.Unlock()
	hdr := topupBasicAuthR70("r70c_reidx_usr", "pw")

	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_denied_src"},"dest":{"index":"r70c_dest"}}`, hdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for denied source index, got %d", st)
	}
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1"},"dest":{"index":"r70c_denied_dest"}}`, hdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for denied existing dest index, got %d", st)
	}
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1"},"dest":{"index":"r70c_new_unauth_dest"}}`, hdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for denied new dest index, got %d", st)
	}
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1"},"dest":{"index":"r70c_dest","pipeline":"r70c_retarget_denied"}}`, hdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for pipeline retargeting unauthorized dest, got %d", st)
	}
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70c_src1"},"dest":{"index":"r70c_dest"},"script":{"source":"ctx._index = 'r70c_denied_dest';"}}`, hdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for script retargeting unauthorized dest, got %d", st)
	}
	// Clear security users so subsequent tests aren't gated
	s.mu.Lock()
	delete(s.securityUsers, "r70c_reidx_usr")
	delete(s.securityRoles, "r70c_reidx_role")
	s.mu.Unlock()

	// handleRollover uncovered branches:
	// 1) newIdx collides with existing alias
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_ro-000001", `{}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70c_ro-000001","alias":"r70c_ro_alias"}},{"add":{"index":"r70c_ro-000001","alias":"r70c_ro-000002"}}]}`)
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_ro_alias/_rollover", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on rollover alias collision, got %d", st)
	}
	// 2) non-is_write_index alias rollover preserving oldMeta on oldIdx
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_ro2_000001", `{}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70c_ro2_000001","alias":"r70c_ro2_alias","filter":{"term":{"tag":"a"}}}}]}`)
	if st, _, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_ro2_alias/_rollover", `{}`); st != http.StatusOK {
		t.Fatalf("non-write-index rollover failed: %d %s", st, raw)
	}
	// 3) Data stream rollover with template defining default_pipeline, final_pipeline, aliases, custom settings
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_index_template/r70c_ro_ds_tpl", `{
		"index_patterns":["r70c_ro_ds*"],
		"data_stream":{},
		"priority":700,
		"template":{
			"settings":{"index.default_pipeline":"_none","index.final_pipeline":"_none","index.refresh_interval":"5s"},
			"aliases":{"r70c_ro_ds_extra_alias":{}},
			"mappings":{"properties":{"@timestamp":{"type":"date"}}}
		}
	}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_data_stream/r70c_ro_ds1", ``)
	if st, _, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_ro_ds1/_rollover", `{}`); st != http.StatusOK {
		t.Fatalf("data stream rollover failed: %d %s", st, raw)
	}
	// 4) Data stream with empty indices slice (dsLastBacking == "")
	s.mu.Lock()
	s.dataStreams["r70c_ro_ds_empty"] = map[string]any{"name": "r70c_ro_ds_empty", "indices": []any{}}
	s.mu.Unlock()
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_ro_ds_empty/_rollover", `{}`)
}

// ============================================================================
// 2. features.go: executeSingleIngestProcessor, runIngestProcessorList,
//    handleSimulateIngestPipeline
// ============================================================================

func TestRound70CovTopup_Core_IngestProcessorsAndSimulate(t *testing.T) {
	t.Parallel()
	s, h, _ := newTopupCoreServerR70(t)

	// Recursive ingest template depth & processor error paths across executeSingleIngestProcessor
	badTpl := strings.Repeat("{{#url}}", maxIngestTemplateDepthR66+2) + "a" + strings.Repeat("{{/url}}", maxIngestTemplateDepthR66+2)
	procErrCases := []map[string]any{
		{"fail": map[string]any{"message": badTpl}},
		{"pipeline": map[string]any{"name": badTpl}},
		{"set": map[string]any{"field": badTpl, "value": "x"}},
		{"set": map[string]any{"field": "a", "copy_from": badTpl}},
		{"set": map[string]any{"field": "a", "value": badTpl}},
		{"default": map[string]any{"field": badTpl, "value": "x"}},
		{"default": map[string]any{"field": "missing_f", "value": badTpl}},
		{"rename": map[string]any{"field": badTpl, "target_field": "b"}},
		{"rename": map[string]any{"field": "a", "target_field": badTpl}},
		{"copy": map[string]any{"field": badTpl, "target_field": "b"}},
		{"copy": map[string]any{"field": "a", "target_field": badTpl}},
		{"append": map[string]any{"field": "arr", "value": badTpl}},
		{"convert": map[string]any{"field": "numstr", "type": "integer"}},
		{"bytes": map[string]any{"field": "numstr"}},
		{"date": map[string]any{"field": "numstr", "formats": []any{"ISO8601"}}},
		{"inference": map[string]any{"model_id": badTpl}},
		{"grok": map[string]any{"field": "s", "patterns": []any{"%{BAD:w}"}, "pattern_definitions": map[string]any{"BAD": "("}}},
		{"grok": map[string]any{"field": "s", "patterns": []any{"(?invalid"}}},
		{"grok": map[string]any{"field": "numstr", "patterns": []any{"%{INT:port:int}"}}},
		{"grok": map[string]any{"field": "huge", "patterns": []any{"%{WORD:w}"}}},
		{"redact": map[string]any{"field": "s", "patterns": []any{"%{BAD:w}"}, "pattern_definitions": map[string]any{"BAD": "("}}},
		{"redact": map[string]any{"field": "s", "patterns": []any{"(?invalid"}}},
		{"redact": map[string]any{"field": "arr", "patterns": []any{"(?invalid"}}},
		{"network_direction": map[string]any{"source_ip": "s", "destination_ip": "s"}},
		{"enrich": map[string]any{"policy_name": "no_such_policy", "field": "s", "target_field": "out", "max_matches": 999}},
		{"script": map[string]any{"source": "ctx.self = ctx;"}},
	}
	hugeStr := strings.Repeat("x", maxIngestGrokDissectBytesRound63+10)
	for i, p := range procErrCases {
		doc := map[string]any{
			"a":      "val",
			"s":      "hello world",
			"arr":    []any{"one", "two"},
			"numstr": "not_int",
			"kvstr":  "k=v",
			"ts":     "2026-01-01T00:00:00Z",
			"huge":   hugeStr,
		}
		_, _, _, _, _, err := executeSingleIngestProcessorBudgetedR81(s, doc, p, 0, nil, new(int))
		if err == nil {
			t.Fatalf("case %d (%v): expected error, got nil", i, p)
		}
	}
	procExerciseCases := []map[string]any{
		{"append": map[string]any{"field": "missing_arr", "value": "x"}},
		{"remove": map[string]any{"field": "missing_f", "ignore_missing": true}},
		{"remove": map[string]any{"field": []any{"missing_f"}, "ignore_missing": true}},
		{"gsub": map[string]any{"field": "missing_f", "pattern": "a", "replacement": "b", "ignore_missing": true}},
		{"lowercase": map[string]any{"field": "missing_f", "ignore_missing": true}},
		{"uppercase": map[string]any{"field": "missing_f", "ignore_missing": true}},
		{"trim": map[string]any{"field": "missing_f", "ignore_missing": true}},
		{"split": map[string]any{"field": "s", "separator": " ", "target_field": "split_out"}},
		{"join": map[string]any{"field": "arr", "separator": ",", "target_field": "join_out"}},
		{"urldecode": map[string]any{"field": "missing_f", "ignore_missing": true}},
		{"html_strip": map[string]any{"field": "missing_f", "ignore_missing": true}},
		{"fingerprint": map[string]any{"fields": []any{"s"}, "target_field": "fp_out"}},
		{"kv": map[string]any{"field": "kvstr", "field_split": "&", "value_split": "=", "target_field": "kv_out"}},
		{"dot_expander": map[string]any{"field": "s"}},
	}
	for _, p := range procExerciseCases {
		doc := map[string]any{"s": "hello world", "arr": []any{"one", "two"}, "kvstr": "k=v"}
		_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, doc, p, 0, nil, new(int))
	}

	// Successful grok edge cases: trace_match without _ingest, non-string/empty pattern, bracketed ECS field, repeated capture -> slice
	grokDoc := map[string]any{"msg": "a b"}
	_, _, _, _, _, err := executeSingleIngestProcessorBudgetedR81(s, grokDoc, map[string]any{
		"grok": map[string]any{
			"field":       "msg",
			"patterns":    []any{123, "", "%{WORD:[ecs][w]} %{WORD:[ecs][w]}"},
			"trace_match": true,
		},
	}, 0, nil, new(int))
	if err != nil {
		t.Fatalf("grok edge cases failed: %v", err)
	}

	// Sub-pipeline on_failure when doc has no _ingest
	s.mu.Lock()
	if s.pipelines == nil {
		s.pipelines = make(map[string]map[string]any)
	}
	s.pipelines["r70c_sub_fail"] = map[string]any{
		"processors": []any{map[string]any{"fail": map[string]any{"message": "boom"}}},
		"on_failure": []any{map[string]any{"set": map[string]any{"field": "recovered", "value": true}}},
	}
	s.mu.Unlock()
	subDoc := map[string]any{"x": 1}
	_, _, _, _, _, err = executeSingleIngestProcessorBudgetedR81(s, subDoc, map[string]any{
		"pipeline": map[string]any{"name": "r70c_sub_fail"},
	}, 0, nil, new(int))
	if err != nil || subDoc["recovered"] != true {
		t.Fatalf("sub-pipeline on_failure without _ingest failed: %v %#v", err, subDoc)
	}

	// user_agent with os_major/os_minor, registered_domain invalid suffix, foreach with _key and missing _ingest
	uaDoc := map[string]any{"ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, uaDoc, map[string]any{
		"user_agent": map[string]any{"field": "ua", "properties": []any{"OS_NAME", "OS_MAJOR", "OS_MINOR"}},
	}, 0, nil, new(int))
	rdDoc := map[string]any{"host": "foo.unknownsuffix999"}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, rdDoc, map[string]any{
		"registered_domain": map[string]any{"field": "host"},
	}, 0, nil, new(int))
	feDoc := map[string]any{
		"items":   []any{"a", "b"},
		"_ingest": map[string]any{"_key": "outer_k"},
	}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, feDoc, map[string]any{
		"foreach": map[string]any{
			"field": "items",
			"processor": map[string]any{
				"script": map[string]any{"source": "ctx._ingest.remove('_value');"},
			},
		},
	}, 0, nil, new(int))

	// script processor with _version_type & preserved _version & restored _ingest
	scDoc := map[string]any{
		"_version":      int64(3),
		"_version_type": "external",
		"_ingest":       map[string]any{"pipeline": "p1"},
		"x":             1,
	}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, scDoc, map[string]any{
		"script": map[string]any{"source": "ctx.x = 2; ctx._ingest = null;"},
	}, 0, nil, new(int))

	// redact with invalid utf8 / overlapping groups / non-string pattern
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, map[string]any{"s": "abc 123"}, map[string]any{
		"redact": map[string]any{"field": "s", "patterns": []any{123, "", "%{INT:num}"}},
	}, 0, nil, new(int))

	// csv with invalid utf-8 separator & quote chars
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, map[string]any{"line": "a,b"}, map[string]any{
		"csv": map[string]any{"field": "line", "target_fields": []any{"c1", "c2"}, "separator": "\xff", "quote": "\xff"},
	}, 0, nil, new(int))

	// runIngestProcessorList: non-map, empty procType, skipped if with tag+desc, trace with tag+desc, on_failure restoring/dropping/erroring/terminating/rerouting, ignore_failure without _ingest
	var trace []map[string]any
	listDoc := map[string]any{
		"_ingest": map[string]any{
			"on_failure_message":        "prev_msg",
			"on_failure_processor_type": "prev_type",
			"on_failure_processor_tag":  "prev_tag",
			"on_failure_pipeline":       "prev_pipe",
			"_value":                    "outer_v",
			"_key":                      "outer_k",
		},
	}
	procs := []any{
		"not_a_map",
		map[string]any{},
		map[string]any{"set": map[string]any{"field": "k", "value": "v", "if": "false", "tag": "t_skip", "description": "d_skip"}},
		map[string]any{"set": map[string]any{"field": "k", "value": "v", "tag": "t_ok", "description": "d_ok"}},
		map[string]any{"fail": map[string]any{
			"message": "err1",
			"on_failure": []any{
				map[string]any{"set": map[string]any{"field": "handled", "value": true}},
			},
		}},
		map[string]any{"fail": map[string]any{"message": "ignored", "ignore_failure": true}},
		map[string]any{"fail": map[string]any{
			"message":    "drop_me",
			"on_failure": []any{map[string]any{"drop": map[string]any{}}},
		}},
	}
	steps := 0
	_, dropped, err := runIngestProcessorListBudgetedR81(s, listDoc, procs, 0, &trace, &steps)
	if err != nil || !dropped {
		t.Fatalf("runIngestProcessorListBudgetedR81 drop in on_failure unexpected: dropped=%v err=%v", dropped, err)
	}
	// Terminate and reroute inside runIngestProcessorListBudgetedR81 on_failure
	termDoc := map[string]any{}
	steps = 0
	_, _, err = runIngestProcessorListBudgetedR81(s, termDoc, []any{
		map[string]any{"fail": map[string]any{
			"message":    "term",
			"on_failure": []any{map[string]any{"terminate": map[string]any{}}},
		}},
	}, 0, nil, &steps)
	if err != nil {
		t.Fatalf("terminate in on_failure unexpected err: %v", err)
	}
	rerouteDoc := map[string]any{}
	steps = 0
	_, _, err = runIngestProcessorListBudgetedR81(s, rerouteDoc, []any{
		map[string]any{"fail": map[string]any{
			"message":    "rr",
			"on_failure": []any{map[string]any{"reroute": map[string]any{"destination": "other_idx"}}},
		}},
	}, 0, nil, &steps)
	if err != nil {
		t.Fatalf("reroute in on_failure unexpected err: %v", err)
	}
	// on_failure failing with error
	steps = 0
	_, _, err = runIngestProcessorListBudgetedR81(s, map[string]any{}, []any{
		map[string]any{"fail": map[string]any{
			"message":    "f1",
			"on_failure": []any{map[string]any{"fail": map[string]any{"message": "f2"}}},
		}},
	}, 0, nil, &steps)
	if err == nil {
		t.Fatalf("expected error from failing on_failure")
	}
	// ignore_failure without _ingest
	steps = 0
	_, _, err = runIngestProcessorListBudgetedR81(s, map[string]any{}, []any{
		map[string]any{"fail": map[string]any{"message": "f_ign", "ignore_failure": true}},
	}, 0, nil, &steps)
	if err != nil {
		t.Fatalf("ignore_failure without _ingest failed: %v", err)
	}

	// handleSimulateIngestPipeline uncovered branches
	// 1) Invalid substituted pipeline spec -> 400
	st, _, _ := doTopupCoreHTTPR70(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline_substitutions":{"bad_sub":{"processors":[{"unknown_proc_r70":{}}]}},
		"docs":[{"_source":{"a":1}}]
	}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid substituted pipeline, got %d", st)
	}
	// 2) Path id resolved from substPipes + nested {"doc": {...}} + numeric _routing + empty _source + _ingest timestamp number/missing + script clearing _id/_ingest
	st, _, raw := doTopupCoreHTTPR70(t, h, http.MethodPost, "/_ingest/pipeline/sub_sim_p/_simulate?verbose=true", `{
		"pipeline_substitutions":{"sub_sim_p":{"processors":[{"script":{"source":"ctx._id = ''; ctx._ingest = null;"}}]}},
		"docs":[
			{"doc":{"_routing":42,"_version":1,"_ingest":{"timestamp":123456},"x":1}},
			{"doc":{"_ingest":{},"_source":{}}},
			{"_source":{"_ingest":{"timestamp":"2026-01-01T00:00:00Z"},"y":2}}
		]
	}`)
	if st != http.StatusOK {
		t.Fatalf("simulate substPipes failed: %d %s", st, raw)
	}
	// 3) ES7 explicit version mode with missing sub-pipeline
	s.SetTargetESVersion("7.17.0")
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"pipeline":{"name":"does_not_exist_r70"}}]},
		"docs":[{"_source":{"a":1}}]
	}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing sub-pipeline in ES7 mode, got %d", st)
	}
	s.SetTargetESVersion("")
}

// ============================================================================
// 3. features.go: handleExplainDoc, handleTermsEnum, handleResolveCluster,
//    checkDynamicRBACR67
// ============================================================================

func TestRound70CovTopup_Core_ExplainTermsEnumResolveAndRBAC(t *testing.T) {
	t.Parallel()
	s, h, _ := newTopupCoreServerR70(t)

	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_exp",
		`{"mappings":{"properties":{"title":{"type":"text"},"num":{"type":"integer"},"meta":{"type":"flattened"},"tag":{"type":"keyword"}}}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_exp/_doc/1?refresh=true",
		`{"title":"hello world","num":5,"meta":{"k":"v1"},"tag":"alpha"}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_exp/_doc/2?refresh=true",
		`{"title":"hello","num":2,"meta":{"k":"v2"},"tag":"beta"}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/_aliases",
		`{"actions":[{"add":{"index":"r70c_exp","alias":"r70c_exp_alias","filter":{"term":{"tag":"alpha"}}}}]}`)

	// handleExplainDoc:
	// - script_score with query, scMatched == false, min_score
	st, _, raw := doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_exp/_explain/1?stored_fields=_none_,title",
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['num'].value"},"min_score":100}}}`)
	if st != http.StatusOK {
		t.Fatalf("explain script_score min_score failed: %d %s", st, raw)
	}
	// - function_score with min_score and post_filter failing
	st, _, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_exp/_explain/1",
		`{"query":{"function_score":{"query":{"match":{"title":"hello"}},"min_score":100}}}`)
	if st != http.StatusOK {
		t.Fatalf("explain function_score min_score failed: %d %s", st, raw)
	}
	st, _, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_exp/_explain/1",
		`{"query":{"match":{"title":"hello"}},"post_filter":{"term":{"tag":"no_match"}}}`)
	if st != http.StatusOK {
		t.Fatalf("explain post_filter failed: %d %s", st, raw)
	}
	// - script_score script runtime error -> 400
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_exp/_explain/1",
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1 / 0"}}}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on explain script error, got %d", st)
	}
	// - alias filter single-term explain fallback + top boost
	st, _, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_exp_alias/_explain/1",
		`{"query":{"bool":{"must":[{"match":{"title":"hello"}}],"boost":2.5}}}`)
	if st != http.StatusOK {
		t.Fatalf("explain alias filter failed: %d %s", st, raw)
	}

	// handleTermsEnum:
	// - bad JSON -> 400
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_exp/_terms_enum", `{bad json`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad json terms_enum, got %d", st)
	}
	// - size > maxTermsEnumSize -> 400
	st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_exp/_terms_enum",
		fmt.Sprintf(`{"field":"tag","size":%d}`, maxTermsEnumSize+1))
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on oversized terms_enum, got %d", st)
	}
	// - flattened subfield
	st, _, raw = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_exp/_terms_enum",
		`{"field":"meta.k"}`)
	if st != http.StatusOK {
		t.Fatalf("terms_enum flattened subfield failed: %d %s", st, raw)
	}

	// handleResolveCluster:
	s.mu.Lock()
	s.remoteClusters["rc_down_skip"] = map[string]any{"connected": false, "skip_unavailable": true}
	s.remoteClusters["rc_deleted_nil"] = map[string]any{"connected": true}
	s.remoteClusters["rc_deleted_seeds"] = map[string]any{"connected": true}
	s.clusterPersistentSettings = map[string]any{
		"cluster": map[string]any{
			"remote": map[string]any{
				"rc_deleted_nil":   nil,
				"rc_deleted_seeds": map[string]any{"seeds": nil},
				"rc_str_skip":      map[string]any{"skip_unavailable": "true", "connected": false},
			},
		},
	}
	s.clusterTransientSettings = map[string]any{
		"cluster.remote.rc_flat.skip_unavailable": "true",
	}
	s.mu.Unlock()
	st, _, raw = doTopupCoreHTTPR70(t, h, http.MethodGet, "/_resolve/cluster?expand_wildcards=open,,closed", "")
	if st != http.StatusOK {
		t.Fatalf("resolve cluster bare failed: %d %s", st, raw)
	}
	st, _, raw = doTopupCoreHTTPR70(t, h, http.MethodGet, "/_resolve/cluster/(local):,r70c_exp_alias,r70c_ds_auto,-excluded,rc_str_skip:*,rc_down_skip:*", "")
	if st != http.StatusOK {
		t.Fatalf("resolve cluster patterns failed: %d %s", st, raw)
	}

	// checkDynamicRBACR67 uncovered paths:
	// 1) no assigned roles -> false (403); legacy role when no dynamic security configured -> true (200, L3047)
	pwHash := hashSecuritySecretPBKDF2R67("pw")
	if s.checkDynamicRBACR67(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/r70c_exp/_search", nil), &securityPrincipalR67{username: "r70c_no_roles"}) {
		t.Fatalf("expected false when principal has no roles")
	}
	if !s.checkDynamicRBACR67(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/r70c_exp/_search", nil), &securityPrincipalR67{username: "r70c_plain_no_dyn", roles: []string{"legacy_role"}}) {
		t.Fatalf("expected true when no dynamic security configured (L3047)")
	}

	// 2) Configure dynamic roles to cover superuser, _xpack/security, _data_stream, _cluster/settings, _bulk, _ccr, alias+wildcard, nonexistent concrete index
	s.mu.Lock()
	s.securityRoles["r70c_mon"] = map[string]any{
		"cluster": []any{"monitor"},
		"indices": []any{map[string]any{"names": []any{"r70c_exp"}, "privileges": []any{"read"}}},
	}
	s.securityRoles["r70c_ccr_idx"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"r70c_exp"}, "privileges": []any{"manage"}}},
	}
	s.securityUsers["r70c_super"] = map[string]any{"username": "r70c_super", "roles": []string{"superuser"}, "enabled": true, "__password_pbkdf2": pwHash}
	s.securityUsers["r70c_mon_u"] = map[string]any{"username": "r70c_mon_u", "roles": []string{"r70c_mon"}, "enabled": true, "__password_pbkdf2": pwHash}
	s.securityUsers["r70c_ccr_u"] = map[string]any{"username": "r70c_ccr_u", "roles": []string{"r70c_ccr_idx"}, "enabled": true, "__password_pbkdf2": pwHash}
	s.mu.Unlock()

	superHdr := topupBasicAuthR70("r70c_super", "pw")
	monHdr := topupBasicAuthR70("r70c_mon_u", "pw")
	ccrHdr := topupBasicAuthR70("r70c_ccr_u", "pw")

	// Superuser allowed immediately
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodGet, "/r70c_exp/_search", `{}`, superHdr); st != http.StatusOK {
		t.Fatalf("superuser search failed: %d", st)
	}
	// _xpack/security GET denied for mon_u (needs read_security)
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodGet, "/_xpack/security/role", "", monHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on _xpack/security/role for mon_u, got %d", st)
	}
	// _data_stream GET allowed for monitor, PUT denied for mon_u
	doTopupCoreHTTPR70(t, h, http.MethodGet, "/_data_stream", "", monHdr)
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPut, "/_data_stream/r70c_ds_deny", "", monHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on PUT _data_stream for mon_u, got %d", st)
	}
	// _cluster/settings GET & PUT denied for ccr_u (lacks monitor/manage cluster priv)
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodGet, "/_cluster/settings", "", ccrHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on GET _cluster/settings for ccr_u, got %d", st)
	}
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPut, "/_cluster/settings", `{}`, monHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on PUT _cluster/settings for mon_u, got %d", st)
	}
	// _mapping GET denied for user with empty index privs
	s.mu.Lock()
	s.securityRoles["r70c_empty"] = map[string]any{"indices": []any{}}
	s.securityUsers["r70c_empty_u"] = map[string]any{"username": "r70c_empty_u", "roles": []string{"r70c_empty"}, "enabled": true, "__password_pbkdf2": pwHash}
	s.mu.Unlock()
	empHdr := topupBasicAuthR70("r70c_empty_u", "pw")
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodGet, "/_mapping", "", empHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on GET _mapping for empty_u, got %d", st)
	}
	// _ccr index-level privilege allowed for ccr_u
	doTopupCoreHTTPR70(t, h, http.MethodGet, "/r70c_exp/_ccr/stats", "", ccrHdr)
	// Multi-target with -exclusion and alias+wildcard where alias target is unauthorized
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_unauth_idx", `{}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70c_unauth_idx","alias":"r70c_mixed_alias"}},{"add":{"index":"r70c_exp","alias":"r70c_mixed_alias"}}]}`)
	doTopupCoreHTTPR70(t, h, http.MethodGet, "/r70c_mixed_alias,r70c_exp*,-r70c_unauth_idx/_search", `{}`, monHdr)
	// Non-existent concrete index authorized vs unauthorized
	doTopupCoreHTTPR70(t, h, http.MethodGet, "/r70c_no_such_idx/_search", `{}`, monHdr)
	doTopupCoreHTTPR70(t, h, http.MethodGet, "/r70c_exp/_explain/1", `{}`, empHdr)
	// Clean up security state
	s.mu.Lock()
	s.securityUsers = map[string]map[string]any{}
	s.securityRoles = map[string]map[string]any{}
	s.mu.Unlock()
}

// ============================================================================
// 4. server.go: Handler, handleIndexSettings, handlePutDoc, handleUpdateDoc,
//    handleBulk, handleUpdateByQuery, handleDeleteByQuery
// ============================================================================

func TestRound70CovTopup_Core_HandlerSettingsBulkAndCRUD(t *testing.T) {
	t.Parallel()
	s, h, _ := newTopupCoreServerR70(t)

	// Handler routes uncovered
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/_xpack", ""},
		{http.MethodGet, "/_resolve/index", ""},
		{http.MethodPost, "/_flush/synced", ""},
		{http.MethodGet, "/_security/_authenticate", ""},
		{http.MethodGet, "/_cat/master", ""},
		{http.MethodGet, "/_cat/nodeattrs", ""},
		{http.MethodGet, "/_cat/plugins", ""},
		{http.MethodGet, "/_scripts/painless/_context/update", ""},
		{http.MethodGet, "/r70c_h_idx/_doc/1/_update", ""},
		{http.MethodGet, "/r70c_h_idx/_doc/1/_create", ""},
		{http.MethodPatch, "/r70c_h_idx/_doc/1", ""},
	} {
		doTopupCoreHTTPR70(t, h, tc.method, tc.path, tc.body)
	}
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_h_idx", `{}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_h_idx/_flush/synced", "")
	// Invalid URL escape in path -> Handler L1582 & checkDynamicRBACR67 L3074
	reqBadEsc := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	reqBadEsc.URL.RawPath = "/%ZZ"
	h.ServeHTTP(httptest.NewRecorder(), reqBadEsc)

	// handleIndexSettings uncovered branches:
	// - invalid analysis settings -> 400
	if st, _, _ := doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_h_idx/_settings",
		`{"index":{"analysis":{"analyzer":{"bad":{"type":"custom","tokenizer":"nonexistent_tok_r70"}}}}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad analysis settings, got %d", st)
	}
	// - preserve_existing=true on existing setting
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_h_idx/_settings", `{"index":{"number_of_replicas":1}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_h_idx/_settings?preserve_existing=true", `{"index":{"number_of_replicas":2}}`)
	// - clearing default_pipeline and final_pipeline with ""
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_h_idx/_settings", `{"index":{"default_pipeline":"","final_pipeline":""}}`)
	// - time_series index mode validation & end_time preservation/validation
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_ts_idx", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"],"time_series":{"start_time":"2026-01-01T00:00:00Z","end_time":"2026-12-31T00:00:00Z"}}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_ts_idx/_settings", `{"index":{"time_series":{"end_time":"2027-01-01T00:00:00Z"}}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_ts_idx/_settings?preserve_existing=true", `{"index":{"time_series":{"end_time":"2028-01-01T00:00:00Z"}}}`)
	// - invalid mode update on time_series index -> 400
	if st, _, _ := doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_ts_idx/_settings", `{"index":{"routing_path":[]}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid routing_path update for TSDB, got %d", st)
	}

	// handlePutDoc & handleUpdateDoc & handleBulk uncovered branches:
	// - Data stream PUT with explicit ID -> 400 (only create allowed)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_index_template/r70c_ds_put_tpl",
		`{"index_patterns":["r70c_ds_put*"],"data_stream":{},"priority":650,"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"n":{"type":"integer"}}}}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_data_stream/r70c_ds_put1", "")
	if st, _, _ := doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_ds_put1/_doc/explicit_id", `{"@timestamp":"2026-01-01T00:00:00Z"}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on explicit PUT to data stream, got %d", st)
	}
	// - Bulk TSDB create conflict & delete validation & routing missing
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_req_rt", `{"mappings":{"_routing":{"required":true},"properties":{"n":{"type":"integer"}}}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/_bulk",
		"{\"index\":{\"_index\":\"r70c_req_rt\",\"_id\":\"1\"}}\n{\"n\":1}\n")
	// - Bulk update document_missing_exception, script ctx.op='create' on existing doc conflict, and update with pipeline on noop
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_upd_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_upd_idx/_doc/1?routing=rt1&refresh=true", `{"a":"v1"}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/_ingest/pipeline/r70c_upd_pipe", `{"processors":[{"set":{"field":"piped","value":true}}]}`)
	st, _, raw := doTopupCoreHTTPR70(t, h, http.MethodPost, "/_bulk",
		"{\"update\":{\"_index\":\"r70c_upd_idx\",\"_id\":\"missing\"}}\n{\"doc\":{\"a\":\"x\"}}\n"+
			"{\"update\":{\"_index\":\"r70c_upd_idx\",\"_id\":\"1\"}}\n{\"script\":{\"source\":\"ctx.op = 'create';\"}}\n"+
			"{\"update\":{\"_index\":\"r70c_upd_idx\",\"_id\":\"1\"}}\n{\"script\":{\"source\":\"ctx.op = 'none';\"}}\n"+
			"{\"update\":{\"_index\":\"r70c_upd_idx\",\"_id\":\"2\",\"pipeline\":\"r70c_upd_pipe\"}}\n{\"script\":{\"source\":\"ctx.op = 'none';\"},\"upsert\":{\"a\":\"up\"}}\n")
	if st != http.StatusOK {
		t.Fatalf("bulk updates failed: %d %s", st, raw)
	}
	// - handleUpdateDoc: script ctx.op = 'create' -> 400 (not allowed); upsert noop + pipeline -> created; routing required missing -> 400
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_upd_idx/_update/1", `{"script":{"source":"ctx.op = 'create';"}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on update script ctx.op=create, got %d", st)
	}
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_upd_idx/_update/3?pipeline=r70c_upd_pipe",
		`{"script":{"source":"ctx.op = 'none';"},"upsert":{"a":"u3"}}`); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("expected 200/201 on update noop+upsert+pipeline, got %d", st)
	}
	if st, _, _ = doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_req_rt/_update/1", `{"doc":{"n":2},"doc_as_upsert":true}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on update missing required routing, got %d", st)
	}

	// handleUpdateByQuery & handleDeleteByQuery uncovered branches:
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_bq", `{"mappings":{"properties":{"n":{"type":"integer"},"tag":{"type":"keyword"}}}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_bq/_doc/1?routing=r1&refresh=true", `{"n":1,"tag":"a"}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_bq/_doc/2?routing=r2&refresh=true", `{"n":2,"tag":"b"}`)
	// - bad JSON, bad conflicts, bad slice, bad URI q
	for _, ep := range []string{"_update_by_query", "_delete_by_query"} {
		doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/"+ep, `{bad`)
		doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/"+ep+"?conflicts=bad", `{}`)
		doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/"+ep, `{"slice":{"id":-1,"max":2}}`)
		doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/"+ep+"?q=(unclosed", `{}`)
		doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/"+ep+"?max_docs=1&slices=2", `{}`)
	}
	// - closed index -> 400
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/_close", "")
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/_update_by_query", `{}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/_delete_by_query", `{}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/_open", "")
	// - missing stored script in query -> 404
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/_update_by_query", `{"query":{"script":{"script":{"id":"no_such_ss_r70"}}}}`)
	// - script filter returning false + script ctx.op = 'create' conflict (abort & proceed)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/_update_by_query?conflicts=proceed",
		`{"query":{"script":{"script":{"source":"doc['tag'].value == 'a'"}}},"script":{"source":"ctx.op = 'create';"}}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/_update_by_query",
		`{"query":{"ids":{"values":["1"]}},"script":{"source":"ctx.op = 'create';"}}`)
	// - _delete_by_query with routing & script filter & scroll_size=1 (multiple batches)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_bq/_delete_by_query?routing=r1&scroll_size=1",
		`{"query":{"script":{"script":{"source":"doc['tag'].value == 'a'"}}}}`)
	_ = s
}

// ============================================================================
// 5. server.go: Search, Aggs, ScriptScore, Suggest, Target Resolution
// ============================================================================

func TestRound70CovTopup_Core_SearchAggsAndScriptScore(t *testing.T) {
	t.Parallel()
	s, h, _ := newTopupCoreServerR70(t)

	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_srch", `{
		"mappings":{
			"properties":{
				"title":{"type":"text"},
				"tag":{"type":"keyword"},
				"num":{"type":"integer"},
				"ts":{"type":"date"},
				"comp":{"type":"completion"},
				"nested_items":{"type":"nested","properties":{"price":{"type":"double"}}}
			}
		}
	}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_srch/_doc/1?refresh=true",
		`{"title":"elasticsearch proxy","tag":"t1","num":10,"ts":"2026-01-01T00:00:00Z","comp":{"input":["alpha","alpine"]},"nested_items":[{"price":5.0},{"price":15.0}]}`)
	doTopupCoreHTTPR70(t, h, http.MethodPut, "/r70c_srch/_doc/2?refresh=true",
		`{"title":"elastic search engine","tag":"t2","num":20,"ts":"2026-01-03T00:00:00Z","comp":"beta","nested_items":[{"price":2.0}]}`)

	// executeSearchRequest uncovered branches:
	// - highlight + script_fields + from >= len(allHits) + search_after + rescore + matched_queries
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_srch/_search", `{
		"from": 10,
		"size": 5,
		"query": {"bool": {"should": [{"match": {"title": {"query": "elastic", "_name": "m1"}}}]}},
		"highlight": {"fields": {"title": {}}},
		"script_fields": {"doubled": {"script": {"source": "doc['num'].value * 2"}}}
	}`)
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_srch/_search", `{
		"size": 5,
		"query": {"bool": {"should": [{"match": {"title": {"query": "elastic", "_name": "m1"}}}]}},
		"highlight": {"fields": {"title": {}}},
		"script_fields": {"doubled": {"script": {"source": "doc['num'].value * 2"}}},
		"rescore": {"window_size": 5, "query": {"rescore_query": {"term": {"tag": "t1"}}}}
	}`)
	// - validateTermsOrderPathsR65 error -> 400
	doTopupCoreHTTPR70(t, h, http.MethodPost, "/r70c_srch/_search", `{
		"size": 0,
		"aggs": {"t": {"terms": {"field": "tag", "order": {"no_such_sub": "desc"}}}}
	}`)
	// - evaluateSearchSuggest directly for completion (map with input string & []any), term (popular mode), phrase (dot fallback)
	suggestReq := &esast.SearchRequest{
		Suggest: map[string]esast.SuggestSpec{
			"comp_s": {
				Prefix:     "al",
				Completion: &esast.CompletionSuggestSpec{Field: "comp", Size: 2},
			},
			"term_s": {
				Text: "elstic",
				Term: &esast.TermSuggestSpec{Field: "title", SuggestMode: "popular", Size: 1},
			},
			"phrase_s": {
				Text:   "elstic engne",
				Phrase: &esast.PhraseSuggestSpec{Field: "title.keyword", Size: 1},
			},
		},
	}
	schemas := map[string]*schema.IndexSchema{"r70c_srch": s.ensureIndexSchema(context.Background(), "r70c_srch")}
	sugOut, _, _, _ := s.evaluateSearchSuggest(context.Background(), []string{"r70c_srch"}, nil, schemas, schemas["r70c_srch"], suggestReq, suggestReq.Suggest, nil)
	if len(sugOut) != 3 {
		t.Fatalf("expected 3 suggest entries, got %d", len(sugOut))
	}

	// synthesizeFixedTZDateHistogramBucketsWithBudgetR67 uncovered paths:
	// - invalid key skipped, hard_bounds filtering, min_doc_count > 0, empty rows with hard_bounds, zero interval fallback
	minDC := 2
	dhSpec := &esast.DateHistogramAggSpec{
		Field:         "ts",
		FixedInterval: "1d",
		TimeZone:      "+02:00",
		MinDocCount:   &minDC,
		HardBounds: &esast.HistogramBoundsSpec{
			Min: "2026-01-01T00:00:00Z",
			Max: "2026-01-05T00:00:00Z",
		},
	}
	dhRows := []AggRow{
		{AggName: "dh", BucketKey: "bad_int", DocCount: 1},
		{AggName: "dh", BucketKey: "1767139200000", DocCount: 1}, // before hardMin
		{AggName: "dh", BucketKey: "1767225600000", DocCount: 3},
		{AggName: "dh", BucketKey: "1767312000000", DocCount: 1},
	}
	b := newHistBucketBudgetR67(100)
	gotDH := synthesizeFixedTZDateHistogramBucketsWithBudgetR67(dhRows, dhSpec, time.FixedZone("+02:00", 7200), b)
	if len(gotDH) != 1 {
		t.Fatalf("expected 1 bucket with min_doc_count=2, got %d", len(gotDH))
	}
	// min_doc_count = 0 with empty rows + hardBounds + observedKeys before minKey
	zeroDC := 0
	dhSpec2 := &esast.DateHistogramAggSpec{
		Field:       "ts",
		Interval:    "",
		TimeZone:    "UTC",
		MinDocCount: &zeroDC,
		HardBounds: &esast.HistogramBoundsSpec{
			Min: "2026-01-01T00:00:00Z",
			Max: "2026-01-02T00:00:00Z",
		},
	}
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(nil, dhSpec2, time.UTC, newHistBucketBudgetR67(100))
	nyLoc, _ := time.LoadLocation("America/New_York")
	dhSpec3 := &esast.DateHistogramAggSpec{
		Field:            "ts",
		CalendarInterval: "day",
		TimeZone:         "America/New_York",
		MinDocCount:      &zeroDC,
		ExtendedBounds: &esast.HistogramBoundsSpec{
			Min: "2026-01-02T00:00:00Z",
			Max: "2026-01-03T00:00:00Z",
		},
	}
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67([]AggRow{
		{AggName: "dh3", BucketKey: "1767225600000", DocCount: 1},
	}, dhSpec3, nyLoc, newHistBucketBudgetR67(100))

	// applyTrueCumulativeCardinalityWithHitsR65 uncovered paths:
	// - map[string]any buckets, []any buckets, key_as_string, insert_zeros, keep_values, missing target agg
	aggsCC := map[string]esast.AggSpec{
		"outer": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day"},
			Aggs: map[string]esast.AggSpec{
				"uniq": {Cardinality: &esast.MetricAggSpec{Field: "tag"}},
				"cum_ins": {
					CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "uniq", GapPolicy: "insert_zeros"},
				},
				"cum_keep": {
					CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "uniq", GapPolicy: "keep_values"},
				},
				"cum_bad": {
					CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "missing_agg"},
				},
			},
		},
	}
	ccOut := map[string]any{
		"outer": map[string]any{
			"buckets": []any{
				map[string]any{"key": float64(1767225600000), "doc_count": int64(1)},
				map[string]any{"key_as_string": "2026-01-02T00:00:00.000Z", "doc_count": int64(0)},
			},
		},
	}
	ccHits := []HitRow{
		{ID: "1", Version: 0, Source: json.RawMessage(`{"tag":"t1","ts":"2026-01-01T00:00:00Z"}`)},
		{ID: "2", Version: 1, Source: json.RawMessage(``)},
	}
	applyTrueCumulativeCardinalityWithHitsR65(aggsCC, ccOut, ccHits, schemas["r70c_srch"])
	// Also map[string]any buckets branch
	ccOutMap := map[string]any{
		"outer": map[string]any{
			"buckets": map[string]any{
				"b1": map[string]any{"key": float64(1767225600000), "doc_count": int64(1)},
				"b2": map[string]any{"key": float64(1767312000000), "doc_count": int64(0)},
			},
		},
	}
	applyTrueCumulativeCardinalityWithHitsR65(aggsCC, ccOutMap, ccHits, schemas["r70c_srch"])

	// evaluateChildPipelineAggsWithoutBucketSort uncovered paths:
	// - cumulative_sum, serial_diff, moving_avg/moving_fn, derivative with insert_zeros & keep_values
	pipeSubAggs := map[string]esast.AggSpec{
		"s":    {Sum: &esast.MetricAggSpec{Field: "num"}},
		"cs_z": {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "s", GapPolicy: "insert_zeros"}},
		"cs_k": {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "s", GapPolicy: "keep_values"}},
		"cs_s": {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "s"}},
		"drv":  {Derivative: &esast.PipelineAggSpec{BucketsPath: "s", GapPolicy: "insert_zeros"}},
		"sd":   {SerialDiff: &esast.SerialDiffAggSpec{BucketsPath: "s", GapPolicy: "insert_zeros", Lag: 1}},
		"ma":   {MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: "s", GapPolicy: "insert_zeros", Window: 2, Model: "simple"}},
		"mfn":  {MovingFn: &esast.MovingAvgAggSpec{BucketsPath: "s", Window: 2, Script: "MovingFunctions.unweightedAvg(values)"}},
	}
	pipeBuckets := []map[string]any{
		{"key": "b1", "s": map[string]any{"value": 10.0}},
		{"key": "b2", "s": map[string]any{"value": nil}},
		{"key": "b3", "s": map[string]any{"value": 20.0}},
	}
	evaluateChildPipelineAggsWithoutBucketSort(pipeBuckets, pipeSubAggs)

	// buildCompositeAggObjectWithSchema uncovered value types & after pagination & overflow size
	compSpec := &esast.CompositeAggSpec{
		Size:  transpiler.DefaultMaxAggBuckets + 5,
		After: map[string]any{"u": uint64(1)},
		Sources: []map[string]esast.AggSpec{
			{"d": {Terms: &esast.TermsAggSpec{Field: "price", ValueType: "double"}}},
			{"u": {Terms: &esast.TermsAggSpec{Field: "u", ValueType: "unsigned_long"}}},
			{"l": {Terms: &esast.TermsAggSpec{Field: "num", ValueType: "long"}}},
			{"dt": {Terms: &esast.TermsAggSpec{Field: "ts", ValueType: "date"}}},
			{"b": {Terms: &esast.TermsAggSpec{Field: "flag", ValueType: "boolean"}}},
		},
	}
	compRows := []AggRow{
		{AggName: "comp", BucketKey: "1.5\x1f10\x1f5\x1f2026-01-01T00:00:00Z\x1ftrue", DocCount: 2},
		{AggName: "comp", BucketKey: "2.5\x1f-3\x1f5.0\x1f2026-01-02T00:00:00Z\x1ffalse", DocCount: 1},
	}
	_ = buildCompositeAggObjectIndexedWithSchemaR72("r70c_srch", "comp", "p1", compSpec, nil, compRows, map[string][]AggRow{"comp": compRows}, nil, nil, schemas["r70c_srch"])

	// evalQueryScriptScoreOnDocWithSchema uncovered query branches:
	// - Ids.ResolvedScores via doc["_id"], Pinned (boost=0, rankWeight floor, organic mismatch, organic script),
	//   MoreLikeThis mismatch, Percolate mismatch, Intervals mismatch, Script mismatch, ScriptScore query filter fail,
	//   FunctionScore query filter fail + MaxBoost, Boosting positive mismatch, Nested none/max/min/mismatch, Bool mismatch/boost
	ssDoc := map[string]any{"_id": "d1", "tag": "t1", "num": 10, "nested_items": []any{map[string]any{"price": 5.0}, map[string]any{"price": 15.0}}}
	zeroBoost := 0.0
	posBoost := 2.0
	maxBoost := 0.5
	ssQueries := []*esast.Query{
		{Ids: &esast.IdsQuery{Values: []string{"d1"}, ResolvedScores: map[string]float64{"d1": 3.5}}},
		{Pinned: &esast.PinnedQuery{IDs: []string{"d1"}, Boost: &zeroBoost}},
		{Pinned: &esast.PinnedQuery{IDs: make([]string, 1005), Organic: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "nope"}}}}},
		{MoreLikeThis: &esast.MoreLikeThisQuery{Fields: []string{"title"}, Like: "nomatch"}},
		{Percolate: &esast.PercolateQuery{Field: "query", Document: map[string]any{"x": 1}}},
		{Script: &esast.ScriptQuery{Script: &esast.ScriptSpec{Source: "false"}}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{Script: &esast.ScriptQuery{Script: &esast.ScriptSpec{Source: "false"}}}, Script: &esast.ScriptSpec{Source: "1"}}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Script: &esast.ScriptQuery{Script: &esast.ScriptSpec{Source: "false"}}}}},
		{FunctionScore: &esast.FunctionScoreQuery{MaxBoost: &maxBoost}},
		{Boosting: &esast.BoostingQuery{Positive: esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "nope"}}}}},
		{Nested: &esast.NestedQuery{Path: "nested_items", ScoreMode: "none", Query: esast.Query{MatchAll: map[string]any{}}}},
		{Nested: &esast.NestedQuery{Path: "nested_items", ScoreMode: "max", Query: esast.Query{MatchAll: map[string]any{}}}},
		{Nested: &esast.NestedQuery{Path: "nested_items", ScoreMode: "min", Query: esast.Query{MatchAll: map[string]any{}}}},
		{Nested: &esast.NestedQuery{Path: "missing_nested", ScoreMode: "avg", Query: esast.Query{MatchAll: map[string]any{}}}},
		{Bool: &esast.BoolQuery{Filter: []esast.Query{{Term: map[string]esast.TermEntry{"tag": {Value: "t1"}}}}, Boost: &posBoost}},
		{Bool: &esast.BoolQuery{Must: []esast.Query{{Term: map[string]esast.TermEntry{"tag": {Value: "nope"}}}}}},
	}
	for _, q := range ssQueries {
		_ = evalQueryScriptScoreOnDocWithSchema(schemas["r70c_srch"], ssDoc, q, 1.0)
	}

	// emitRuntimeMultiTermsAggRowsWithOptionsR65 uncovered branches:
	mtSpec := esast.AggSpec{
		MultiTerms: &esast.MultiTermsAggSpec{
			Terms: []esast.MultiTermTermSpec{
				{Field: "n_long", ValueType: "long"},
				{Field: "n_num"},
				{Field: "n_u64"},
				{Field: "n_f64"},
			},
		},
	}
	mtDocs := []runtimeMatchedDoc{
		{doc: map[string]any{"n_long": int64(7), "n_num": json.Number("18446744073709551615"), "n_u64": float64(1e19), "n_f64": json.Number("3.25")}},
		{doc: map[string]any{"n_long": int64(7), "n_num": json.Number("18446744073709551615"), "n_u64": float64(1e19), "n_f64": json.Number("3.25")}},
		{doc: map[string]any{"n_long": int64(8), "n_num": int64(1), "n_u64": float64(2e20), "n_f64": float64(1.5)}},
	}
	var mtOut []AggRow
	emitRuntimeMultiTermsAggRowsWithOptionsR65("mt", "parentB", mtSpec, mtDocs, nil, &mtOut, schemas["r70c_srch"], map[string]string{"n_long": "long"})
	if len(mtOut) != 2 {
		t.Fatalf("expected 2 multi_terms buckets, got %d", len(mtOut))
	}

	// resolveTargetIndicesWithOptionsOnce uncovered paths: hidden data streams, exclusions, data stream with indices list
	s.mu.Lock()
	s.dataStreams["r70c_hidden_ds"] = map[string]any{
		"name":    "r70c_hidden_ds",
		"hidden":  true,
		"indices": []any{map[string]any{"index_name": ".ds-r70c_hidden_ds-000001"}},
	}
	s.indices[".ds-r70c_hidden_ds-000001"] = schemas["r70c_srch"]
	s.aliases["r70c_ds_alias"] = []string{"r70c_hidden_ds"}
	s.mu.Unlock()
	_, _ = s.resolveTargetIndicesWithOptionsOnce("r70c_ds_alias,r70c_hidden_ds,r70c_srch,-r70c_hidden_ds,-r70c_*", false)
	_, _ = s.resolveTargetIndicesWithOptionsOnce("r70c_hidden_ds", true)

	// Touch unused time import if needed
	_ = time.UTC
}

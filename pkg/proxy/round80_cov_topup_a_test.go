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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r80TopAErrBodyReader struct {
	err error
}

func (r *r80TopAErrBodyReader) Read(_ []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	return 0, errors.New("forced read error")
}

func (r *r80TopAErrBodyReader) Close() error { return nil }

type r80TopAMockBackend struct {
	*MemoryBackend
	execDDLErr    error
	streamLoadErr error
	getDocErr     error
	queryHitsErr  error
	queryRowsErr  error
}

func (m *r80TopAMockBackend) ExecDDL(ctx context.Context, ddl string) error {
	if m.execDDLErr != nil {
		return m.execDDLErr
	}
	return m.MemoryBackend.ExecDDL(ctx, ddl)
}

func (m *r80TopAMockBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, twoPhase bool) error {
	if m.streamLoadErr != nil {
		return m.streamLoadErr
	}
	return m.MemoryBackend.StreamLoad(ctx, table, ndjson, twoPhase)
}

func (m *r80TopAMockBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if m.getDocErr != nil {
		return nil, false, m.getDocErr
	}
	return m.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (m *r80TopAMockBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	if m.queryHitsErr != nil {
		return nil, m.queryHitsErr
	}
	return m.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (m *r80TopAMockBackend) QueryRows(ctx context.Context, sqlStr string) ([]map[string]any, error) {
	if m.queryRowsErr != nil {
		return nil, m.queryRowsErr
	}
	return m.MemoryBackend.QueryRows(ctx, sqlStr)
}

func r80TopADoReq(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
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

func r80TopABasicAuthHdr(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func r80TopAEQLParse(t *testing.T, q string) *eqlQueryAST {
	t.Helper()
	toks, err := tokenizeEQL(q)
	if err != nil {
		t.Fatalf("tokenizeEQL(%q) failed: %v", q, err)
	}
	p := &eqlParser{toks: toks}
	ast, err := p.parseQuery()
	if err != nil {
		t.Fatalf("parseQuery(%q) failed: %v", q, err)
	}
	return ast
}

func TestRound80TopA_SnapshotsDiskURLAndSLM(t *testing.T) {
	t.Parallel()

	// 1. persistFSSnapshotsDiskPayloadR65 branches
	tmpRoot := t.TempDir()
	if ev, err := filepath.EvalSymlinks(tmpRoot); err == nil {
		tmpRoot = ev
	}
	persistFSSnapshotsDiskPayloadR65(nil, []byte(`{}`), []string{tmpRoot})
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "s3"}, []byte(`{}`), []string{tmpRoot})
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": "/nonexistent_r80_dir"}}, []byte(`{}`), []string{tmpRoot})

	// Symlink repo directory should be skipped
	realSub := filepath.Join(tmpRoot, "real_repo")
	if err := os.MkdirAll(realSub, 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	linkSub := filepath.Join(tmpRoot, "link_repo")
	_ = os.Symlink(realSub, linkSub)
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": linkSub}}, []byte(`{}`), []string{tmpRoot})

	// Valid fs repo directory writes catalog file
	repoDir := filepath.Join(tmpRoot, "fs_repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	payload := []byte(`{"snap1":{"snapshot":"snap1"}}`)
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": repoDir}}, payload, []string{tmpRoot})
	if got, err := os.ReadFile(filepath.Join(repoDir, proxySnapshotCatalogFileR64)); err != nil || string(got) != string(payload) {
		t.Fatalf("expected persisted catalog payload, got %q err=%v", string(got), err)
	}

	// Symlinked catalog file inside valid repo dir should not overwrite
	symlinkRepo := filepath.Join(tmpRoot, "sym_cat_repo")
	if err := os.MkdirAll(symlinkRepo, 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	_ = os.Symlink(filepath.Join(repoDir, proxySnapshotCatalogFileR64), filepath.Join(symlinkRepo, proxySnapshotCatalogFileR64))
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": symlinkRepo}}, []byte(`{"x":1}`), []string{tmpRoot})

	// 2. fetchURLSnapshotCatalogBytesR64 branches
	fileURL := "file://" + filepath.ToSlash(repoDir)
	allowedFile := []string{"file://*"}
	if b, ok := fetchURLSnapshotCatalogBytesR64(fileURL, []string{tmpRoot}, allowedFile); !ok || string(b) != string(payload) {
		t.Fatalf("expected file URL fetch to succeed, ok=%v len=%d", ok, len(b))
	}
	// Missing catalog file
	emptyDir := filepath.Join(tmpRoot, "empty_repo")
	_ = os.MkdirAll(emptyDir, 0o755)
	if _, ok := fetchURLSnapshotCatalogBytesR64("file://"+filepath.ToSlash(emptyDir), []string{tmpRoot}, allowedFile); ok {
		t.Fatalf("expected missing catalog file to fail")
	}
	// Symlink pointing outside path.repo
	outsideFile := filepath.Join(t.TempDir(), "outside.json")
	_ = os.WriteFile(outsideFile, []byte(`{}`), 0o600)
	escapeDir := filepath.Join(tmpRoot, "escape_repo")
	_ = os.MkdirAll(escapeDir, 0o755)
	_ = os.Symlink(outsideFile, filepath.Join(escapeDir, proxySnapshotCatalogFileR64))
	if _, ok := fetchURLSnapshotCatalogBytesR64("file://"+filepath.ToSlash(escapeDir), []string{tmpRoot}, allowedFile); ok {
		t.Fatalf("expected symlink escape catalog to fail")
	}
	// Oversized catalog file
	bigDir := filepath.Join(tmpRoot, "big_repo")
	_ = os.MkdirAll(bigDir, 0o755)
	_ = os.WriteFile(filepath.Join(bigDir, proxySnapshotCatalogFileR64), bytes.Repeat([]byte("a"), int(maxSnapshotURLCatalogBytesR65)+10), 0o600)
	if _, ok := fetchURLSnapshotCatalogBytesR64("file://"+filepath.ToSlash(bigDir), []string{tmpRoot}, allowedFile); ok {
		t.Fatalf("expected oversized catalog to fail")
	}
	// Unsupported scheme
	if _, ok := fetchURLSnapshotCatalogBytesR64("ftp://example.com/repo", []string{tmpRoot}, []string{"ftp://*"}); ok {
		t.Fatalf("expected unsupported scheme to fail")
	}
	// HTTP URL server (200 OK and 404 NotFound)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/ok/"+proxySnapshotCatalogFileR64) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"s1":{}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()
	if b, ok := fetchURLSnapshotCatalogBytesR64(ts.URL+"/ok", nil, []string{ts.URL + "/*"}); !ok || string(b) != `{"s1":{}}` {
		t.Fatalf("expected http catalog fetch to succeed, ok=%v b=%q", ok, string(b))
	}
	if _, ok := fetchURLSnapshotCatalogBytesR64(ts.URL+"/missing", nil, []string{ts.URL + "/*"}); ok {
		t.Fatalf("expected http 404 catalog fetch to fail")
	}

	// 3. handleSLMAction, handleSnapshotRepo, handleSnapshotActionOrItem
	srv, _ := newTestServer()
	h := srv.Handler()
	st, doc, _ := r80TopADoReq(t, h, http.MethodGet, "/_slm/status", "", nil)
	if st != http.StatusOK || doc["operation_mode"] != "RUNNING" {
		t.Fatalf("unexpected SLM status: %d %v", st, doc)
	}
	// Direct handleSLMAction branches (for coverage of fallback switch)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/_slm/_execute_retention", nil)
	req.SetPathValue("action", "_execute_retention")
	srv.handleSLMAction(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for _execute_retention, got %d", rec.Code)
	}

	// Snapshot repo validation errors
	srv.handleSnapshotRepo(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_snapshot/", strings.NewReader(`{"type":"fs"}`)))
	st, _, _ = r80TopADoReq(t, h, http.MethodHead, "/_snapshot/missing_repo", "", nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for HEAD missing repo, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_snapshot/r_fs", `{"type":"fs","settings":{}}`, nil)
	if st != http.StatusBadRequest && st != http.StatusOK {
		t.Fatalf("unexpected status for missing fs location: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_snapshot/r_url", `{"type":"url","settings":{}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing url, got %d", st)
	}
	// Read error body on handleSnapshotRepo
	errReq := httptest.NewRequest(http.MethodPut, "/_snapshot/r_err", &r80TopAErrBodyReader{})
	errReq.SetPathValue("repository", "r_err")
	errRec := httptest.NewRecorder()
	srv.handleSnapshotRepo(errRec, errReq)
	if errRec.Code == http.StatusOK {
		t.Fatalf("expected error on unreadable body")
	}

	// Snapshot create duplicate and delete _all
	srv.SetStaticPathRepo([]string{tmpRoot})
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_snapshot/r_ok", fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, repoDir), nil)
	if st != http.StatusOK {
		t.Fatalf("create repo failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_snapshot/r_ok/s1", `{}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create snap s1 failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_snapshot/r_ok/s1", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected duplicate snap 400, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_snapshot/r_ok/_all", "", nil)
	if st != http.StatusOK {
		t.Fatalf("delete _all snaps failed: %d", st)
	}
}

func TestRound80TopA_SQLTimeoutHintAndMustacheBudget(t *testing.T) {
	t.Parallel()

	// injectDorisQueryTimeoutHintR80
	if got := injectDorisQueryTimeoutHintR80(nil, "SELECT 1"); got != "SELECT 1" { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatalf("expected unchanged for nil ctx, got %q", got)
	}
	if got := injectDorisQueryTimeoutHintR80(context.Background(), "SELECT 1"); got != "SELECT 1" {
		t.Fatalf("expected unchanged without deadline, got %q", got)
	}
	ctxLong, cancelLong := context.WithTimeout(context.Background(), 3*time.Hour)
	defer cancelLong()
	if got := injectDorisQueryTimeoutHintR80(ctxLong, "SELECT a FROM t"); !strings.Contains(got, "SET_VAR(query_timeout=3600)") {
		t.Fatalf("expected clamped 3600s hint, got %q", got)
	}
	if got := injectDorisQueryTimeoutHintR80(ctxLong, "SELECT /*+ SET_VAR(x=1) */ a FROM t"); strings.Count(got, "SET_VAR(") != 1 {
		t.Fatalf("expected existing SET_VAR preserved, got %q", got)
	}
	cteSQL := "WITH cte AS (SELECT 'a\\'b''c' AS s, `col``1` FROM (SELECT 1) sub) SELECT * FROM cte"
	if got := injectDorisQueryTimeoutHintR80(ctxLong, cteSQL); !strings.Contains(got, ") SELECT /*+ SET_VAR(query_timeout=3600) */ * FROM cte") {
		t.Fatalf("expected hint on outer CTE SELECT, got %q", got)
	}
	if got := injectDorisQueryTimeoutHintR80(ctxLong, "SHOW TABLES"); got != "SHOW TABLES" {
		t.Fatalf("expected non-DML unchanged, got %q", got)
	}
	if got := injectDorisQueryTimeoutHintR80(ctxLong, "INSERT INTO t VALUES (1)"); !strings.Contains(got, "INSERT /*+ SET_VAR(query_timeout=3600) */") {
		t.Fatalf("expected INSERT to receive timeout hint, got %q", got)
	}

	// renderMustacheStringWithBudgetR70
	bSmall := &mustacheBudgetR70{maxDepth: 4, maxSteps: 50, maxOutBytes: 5}
	if got := renderMustacheStringWithBudgetR70("abcdefgh", bSmall, nil); got != "abcde" {
		t.Fatalf("expected truncated plain string, got %q", got)
	}
	bSmall.outBytes = 5
	if got := renderMustacheStringWithBudgetR70("abc", bSmall, nil); got != "" {
		t.Fatalf("expected empty when outBytes exhausted, got %q", got)
	}

	bArr := &mustacheBudgetR70{maxDepth: 4, maxSteps: 3, maxOutBytes: 100}
	_ = renderMustacheStringWithBudgetR70("{{#items}}{{.}}{{/items}}", bArr, map[string]any{"items": []any{"a", "b", "c", "d"}})

	bCap := &mustacheBudgetR70{maxDepth: 4, maxSteps: 50, maxOutBytes: 8}
	gotCap := renderMustacheStringWithBudgetR70("{{#ok}}1234567890{{/ok}}", bCap, map[string]any{"ok": true})
	if len(gotCap) > 8 {
		t.Fatalf("expected output capped at 8 bytes, got %q", gotCap)
	}

	bTag := &mustacheBudgetR70{maxDepth: 4, maxSteps: 50, maxOutBytes: 6}
	gotTag := renderMustacheStringWithBudgetR70("{{#toJson}}bad{{/toJson}} {{x}}", bTag, map[string]any{
		"bad": math.NaN(),
		"x":   "toolongvalue",
	})
	if !strings.Contains(gotTag, "null") {
		t.Fatalf("expected unmarshalable toJson fallback to null, got %q", gotTag)
	}

	bExhaustTag := &mustacheBudgetR70{maxDepth: 4, maxSteps: 1, maxOutBytes: 100}
	if got := renderMustacheStringWithBudgetR70("{{a}}{{b}}", bExhaustTag, map[string]any{"a": "1", "b": "2"}); got != "" {
		t.Fatalf("expected exhausted tag replacement to yield empty, got %q", got)
	}
}

func TestRound80TopA_TransformsPreviewNodesShutdownAndTasksCancel(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	h := srv.Handler()

	// Create source index & doc + failing/dropping pipelines for handleTransformPreview
	st, _, _ := r80TopADoReq(t, h, http.MethodPut, "/r80_tx_src", `{
		"mappings": {"properties": {"ts": {"type": "date"}, "cat": {"type": "keyword"}, "val": {"type": "long"}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create index failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/r80_tx_src/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z","cat":"a","val":10}`, nil)
	if st >= 300 {
		t.Fatalf("index doc failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_ingest/pipeline/r80_drop_pipe", `{"processors":[{"drop":{}}]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create drop pipe failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_ingest/pipeline/r80_fail_pipe", `{"processors":[{"fail":{"message":"boom"}}]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create fail pipe failed: %d", st)
	}

	// Method not allowed, bad JSON, missing pivot/latest, unreadable body
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_transform/_preview", "", nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_transform/_preview", `{bad`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 parse error, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_transform/_preview", `{"source":{"index":"r80_tx_src"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing pivot/latest, got %d", st)
	}
	errRec := httptest.NewRecorder()
	srv.handleTransformPreview(errRec, httptest.NewRequest(http.MethodPost, "/_transform/_preview", &r80TopAErrBodyReader{}))
	if errRec.Code == http.StatusOK {
		t.Fatalf("expected error on unreadable body")
	}

	// Preview with script runtime_mappings, group_by missing field branch, drop pipeline & fail pipeline
	previewDropBody := `{
		"source": {
			"index": "r80_tx_src",
			"runtime_mappings": {"rt_cat": {"type": "keyword", "script": {"source": "emit(doc['cat'].value)"}}}
		},
		"dest": {"index": "r80_tx_dst", "pipeline": "r80_drop_pipe"},
		"pivot": {
			"group_by": {"g1": {"terms": {"field": "rt_cat"}}, "g2": {"terms": {}}},
			"aggregations": {"s": {"sum": {"field": "val"}}}
		}
	}`
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_transform/_preview", previewDropBody, nil)
	if st != http.StatusBadRequest && st != http.StatusOK {
		t.Fatalf("unexpected status for preview with drop pipeline: %d", st)
	}

	previewFailPipe := `{
		"source": {"index": "r80_tx_src"},
		"dest": {"index": "r80_tx_dst", "pipeline": "r80_fail_pipe"},
		"pivot": {
			"group_by": {"g1": {"terms": {"field": "cat"}}},
			"aggregations": {"s": {"sum": {"field": "val"}}}
		}
	}`
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_transform/_preview", previewFailPipe, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 from failing dest pipeline, got %d", st)
	}

	// handleNodesShutdown branches
	recMissing := httptest.NewRecorder()
	srv.handleNodesShutdown(recMissing, httptest.NewRequest(http.MethodPut, "/_nodes/shutdown", strings.NewReader(`{"type":"restart"}`)), "")
	if recMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing nodeID on PUT, got %d", recMissing.Code)
	}
	recErr := httptest.NewRecorder()
	srv.handleNodesShutdown(recErr, httptest.NewRequest(http.MethodPut, "/_nodes/n1/shutdown", &r80TopAErrBodyReader{}), "n1")
	if recErr.Code == http.StatusOK {
		t.Fatalf("expected error on unreadable body")
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_nodes/n1/shutdown", `{bad`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 parse error on shutdown, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_nodes/n1/shutdown", `{"type":"restart","reason":"maint"}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on valid shutdown PUT, got %d", st)
	}
	recDelMissing := httptest.NewRecorder()
	srv.handleNodesShutdown(recDelMissing, httptest.NewRequest(http.MethodDelete, "/_nodes/shutdown", nil), "")
	if recDelMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing nodeID on DELETE, got %d", recDelMissing.Code)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPatch, "/_nodes/n1/shutdown", `{}`, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH shutdown, got %d", st)
	}

	// handleTasksCancel branches
	srvAuth, _ := newTestServer()
	srvAuth.SetAuth("admin", "secret", "")
	srvAuth.mu.Lock()
	srvAuth.securityUsers = map[string]map[string]any{
		"alice": {"username": "alice", "roles": []string{"reader"}, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("pw1")},
		"bob":   {"username": "bob", "roles": []string{"reader"}, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("pw2")},
	}
	srvAuth.securityRoles = map[string]map[string]any{
		"reader": {"cluster": []any{"monitor", "manage_own_api_key"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"read"}}}},
	}
	srvAuth.mu.Unlock()
	reg := srvAuth.getTaskRegistry()
	taskCtx, taskCancel := context.WithCancel(context.Background())
	defer taskCancel()
	entry := reg.registerWithOwner("indices:data/write/reindex", "alice task", -1, nil, taskCancel, "alice")
	_ = taskCtx

	// Unauthorized bob trying to cancel alice's task
	st, _, _ = r80TopADoReq(t, srvAuth.Handler(), http.MethodPost, "/_tasks/"+entry.fullID+"/_cancel", "", r80TopABasicAuthHdr("bob", "pw2"))
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for bob cancelling alice task, got %d", st)
	}
	// Cancel specific task with wait_for_completion=true and cancelled reqCtx
	reqCtx, cancelReq := context.WithCancel(context.Background())
	cancelReq()
	reqWait := httptest.NewRequest(http.MethodPost, "/_tasks/"+entry.fullID+"/_cancel?wait_for_completion=true", nil).WithContext(reqCtx)
	reqWait.SetPathValue("task_id", entry.fullID)
	reqWait.Header.Set("Authorization", r80TopABasicAuthHdr("admin", "secret")["Authorization"])
	recWait := httptest.NewRecorder()
	srvAuth.Handler().ServeHTTP(recWait, reqWait)

	// Cancel by action filter (skips non-matching action) & wait_for_completion with cancelled reqCtx
	entry2 := reg.registerWithOwner("indices:data/write/bulk", "bulk task", -1, nil, func() {}, "alice")
	_ = entry2
	st, _, _ = r80TopADoReq(t, srvAuth.Handler(), http.MethodPost, "/_tasks/_cancel?actions=other:action*", "", r80TopABasicAuthHdr("admin", "secret"))
	if st != http.StatusOK {
		t.Fatalf("expected 200 on filtered cancel, got %d", st)
	}
	reqWaitAll := httptest.NewRequest(http.MethodPost, "/_tasks/_cancel?wait_for_completion=true", nil).WithContext(reqCtx)
	reqWaitAll.Header.Set("Authorization", r80TopABasicAuthHdr("admin", "secret")["Authorization"])
	recWaitAll := httptest.NewRecorder()
	srvAuth.Handler().ServeHTTP(recWaitAll, reqWaitAll)
}

func TestRound80TopA_HealthReportSQLCursorAndMLDatafeeds(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	h := srv.Handler()

	// 1. handleHealthReport allocation_blocked_by_settings branch
	st, _, _ := r80TopADoReq(t, h, http.MethodPut, "/r80_health_idx", `{"settings":{"number_of_shards":1,"number_of_replicas":1}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create health idx failed: %d", st)
	}
	srv.mu.Lock()
	srv.clusterTransientSettings = map[string]any{"cluster.routing.allocation.enable": "all"}
	if srv.indexCustomSettings["r80_health_idx"] == nil {
		srv.indexCustomSettings["r80_health_idx"] = map[string]any{}
	}
	srv.indexCustomSettings["r80_health_idx"]["index.routing.allocation.enable"] = "primaries"
	srv.mu.Unlock()
	st, doc, _ := r80TopADoReq(t, h, http.MethodGet, "/_health_report?verbose=true", "", nil)
	if st != http.StatusOK || doc["status"] == nil {
		t.Fatalf("health report failed: %d %v", st, doc)
	}

	// 2. handleSQLCursorFetchR75 branches
	srv.mu.Lock()
	srv.sqlAsyncSearches = map[string]map[string]any{
		"nil_cur_cursor": nil,
		"exp_cur_cursor": {"__expiration_ms": int64(1)},
		"paged_zero_cursor": {
			"__all_rows":   []any{},
			"__offset":     0,
			"__fetch_size": 0,
			"__os_columns": []any{map[string]any{"name": "c1", "type": "keyword"}},
		},
		"direct_cur_cursor": {
			"rows":         []any{[]any{"v1"}},
			"__os_columns": []any{map[string]any{"name": "c1", "type": "keyword"}},
		},
	}
	srv.mu.Unlock()
	srv.handleSQLCursorFetchR75(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_sql", nil), "paged_zero", true)
	recDirect := httptest.NewRecorder()
	srv.handleSQLCursorFetchR75(recDirect, httptest.NewRequest(http.MethodPost, "/_sql", nil), "direct_cur", true)
	if recDirect.Code != http.StatusOK || !strings.Contains(recDirect.Body.String(), "columns") {
		t.Fatalf("expected direct cursor with columns, got %d %s", recDirect.Code, recDirect.Body.String())
	}

	// 3. handleMLDatafeeds branches
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/r80_df_idx", `{"mappings":{"properties":{"ts":{"type":"date"},"val":{"type":"double"},"sub":{"properties":{"tag":{"type":"keyword"}}}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create df index failed: %d", st)
	}
	srv.mu.Lock()
	srv.aliases["r80_df_alias"] = []string{"r80_df_idx"}
	srv.mlJobs = map[string]map[string]any{
		"j_ok": {
			"job_id": "j_ok",
			"state":  "opened",
			"analysis_config": map[string]any{
				"detectors": []any{
					map[string]any{"function": "mean", "field_name": "val", "by_field_name": "sub.tag"},
				},
			},
		},
	}
	srv.mlDatafeeds = map[string]map[string]any{
		"df_nostate":  {"datafeed_id": "df_nostate", "job_id": "j_ok", "indices": []string{"r80_df_alias"}},
		"df_missingj": {"datafeed_id": "df_missingj", "job_id": "no_such_job", "indices": []string{"r80_df_idx"}},
	}
	srv.mu.Unlock()
	st, _, _ = r80TopADoReq(t, h, http.MethodGet, "/_ml/datafeeds/_stats?allow_no_match=true", "", nil)
	if st != http.StatusOK {
		t.Fatalf("datafeed stats failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_ml/datafeeds/df_missingj/_start", `{}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing job on datafeed start, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_ml/datafeeds/df_nostate/_start", `{}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 starting datafeed via alias, got %d", st)
	}
	// Limit check on PUT datafeed
	srv.mu.Lock()
	srv.mlJobs["j_over"] = map[string]any{
		"job_id": "j_over",
		"state":  "opened",
		"analysis_config": map[string]any{
			"detectors": []any{map[string]any{"function": "mean", "field_name": "val"}},
		},
	}
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		k := fmt.Sprintf("fill_%d", i)
		if srv.mlDatafeeds[k] == nil {
			srv.mlDatafeeds[k] = map[string]any{"datafeed_id": k, "job_id": "j_other"}
		}
	}
	srv.mu.Unlock()
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_ml/datafeeds/df_over", `{"job_id":"j_over","indices":["r80_df_idx"]}`, nil)
	if st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on datafeed store limit, got %d", st)
	}
}

func TestRound80TopA_SecurityAPIAndRound56_57(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	srv.SetAuth("admin", "secret", "")
	srv.SetAllowTestFixtureAuth(true)
	h := srv.Handler()
	admHdr := r80TopABasicAuthHdr("admin", "secret")

	// Create user with password, then update without password (preserve prevHash), test disabled user _has_privileges, self _password denied for api_key
	st, _, _ := r80TopADoReq(t, h, http.MethodPut, "/_security/user/u1", `{"password":"pw1","roles":["superuser"],"full_name":"U1"}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create user failed: %d", st)
	}
	// Legacy __password_sha256 preservation when updating user without password
	srv.mu.Lock()
	delete(srv.securityUsers["u1"], "__password_pbkdf2")
	srv.securityUsers["u1"]["__password_sha256"] = sha256HexStrR67("pw1")
	srv.mu.Unlock()
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_security/user/u1", `{"roles":["superuser"],"enabled":false}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("update user failed: %d", st)
	}
	// Re-enable u1 with password, create role & bulk roles, test non-superuser forbidden paths
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_security/role/r_lim", `{"cluster":["monitor"],"indices":[{"names":["*"],"privileges":["read"]}]}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create role failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_security/user/u_lim", `{"password":"pw2","roles":["r_lim"]}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create u_lim failed: %d", st)
	}
	limHdr := r80TopABasicAuthHdr("u_lim", "pw2")

	// Unauthenticated / forbidden paths across user, role, role _clear_cache, api_key, service_account
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_security/user/u_lim/_password", `{"password":"pw3"}`, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth change password, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_security/user/u1/_password", `{"password":"pw3"}`, limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 non-self change password, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_security/user/u1", "", limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 delete user, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/role", `{"bad":"not_a_map"}`, admHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 non-map role body, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/role", `{"r1":{"cluster":["all"]}}`, limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 bulk role create, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/role/r_lim/_clear_cache", `{}`, limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 clear cache, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/role/bad*role/_clear_cache", `{}`, admHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid role name in clear cache, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodGet, "/_security/role/bad*role", "", admHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid role name in GET, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_security/role/r_lim", "", limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 delete role, got %d", st)
	}

	// API key creation, _has_privileges, password rejection with API key, GET/DELETE api_key unauth, service account + token
	st, akDoc, _ := r80TopADoReq(t, h, http.MethodPost, "/_security/api_key", `{"name":"k1"}`, admHdr)
	if st != http.StatusOK || akDoc["encoded"] == nil {
		t.Fatalf("create api_key failed: %d %v", st, akDoc)
	}
	akID, _ := akDoc["id"].(string)
	akEnc, _ := akDoc["encoded"].(string)
	akHdr := map[string]string{"Authorization": "ApiKey " + akEnc}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/user/_password", `{"password":"newpw"}`, akHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 api_key changing password, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodGet, "/_security/api_key", "", nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 GET api_key unauth, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_security/api_key", `{"id":"`+akID+`"}`, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 DELETE api_key unauth, got %d", st)
	}

	// Service account token create, grant API key via access_token, and OAuth2 token refresh
	st, tokDoc, _ := r80TopADoReq(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token/t1", `{}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create service token failed: %d %v", st, tokDoc)
	}
	tokVal := tokDoc["token"].(map[string]any)["value"].(string)
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/api_key/_grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"api_key":{"name":"svc_k"}}`, tokVal), admHdr)
	if st != http.StatusOK {
		t.Fatalf("grant api_key with service token failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"admin","password":"secret","run_as":"test_admin","api_key":{"name":"runas_k"}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("grant api_key with run_as test_admin failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"admin","password":"secret","run_as":"unknown_fixture_r80","api_key":{"name":"runas_bad"}}`, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown run_as fixture, got %d", st)
	}
	// Forbidden service token create/delete for u_lim
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token/t2", `{}`, limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 create service token, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_security/service/elastic/kibana/credential/token/t1", ``, limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 delete service token, got %d", st)
	}

	// OAuth2 token + refresh_token when user becomes disabled
	st, oaDoc, _ := r80TopADoReq(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, admHdr)
	if st != http.StatusOK || oaDoc["refresh_token"] == nil {
		t.Fatalf("oauth2 client_credentials failed: %d %v", st, oaDoc)
	}
	st, oaUserDoc, _ := r80TopADoReq(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"u_lim","password":"pw2"}`, nil)
	if st != http.StatusOK || oaUserDoc["refresh_token"] == nil {
		t.Fatalf("oauth2 password grant failed: %d %v", st, oaUserDoc)
	}
	srv.mu.Lock()
	srv.securityUsers["u_lim"]["enabled"] = false
	srv.mu.Unlock()
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/oauth2/token", fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":%q}`, oaUserDoc["refresh_token"]), nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 refreshing disabled user token, got %d", st)
	}
	srv.mu.Lock()
	srv.securityUsers["u_lim"]["enabled"] = true
	srv.mu.Unlock()
	// _authenticate and user _has_privileges for disabled user
	srv.mu.Lock()
	srv.securityUsers["u_dis"] = map[string]any{"username": "u_dis", "roles": []string{"r_lim"}, "enabled": false, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("pw")}
	srv.mu.Unlock()
	recHP := httptest.NewRecorder()
	reqHP := httptest.NewRequest(http.MethodPost, "/_security/user/_has_privileges", strings.NewReader(`{"cluster":["monitor"]}`))
	reqHP = reqHP.WithContext(context.WithValue(reqHP.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "u_dis", roles: []string{"r_lim"}}))
	srv.handleSecurityAPI(recHP, reqHP, []string{"_security", "user", "_has_privileges"})
	if recHP.Code != http.StatusOK {
		t.Fatalf("expected 200 on _has_privileges, got %d", recHP.Code)
	}

	// round56_features: handleSecurityRound56 profiles, settings, cross_cluster api_key
	st, profDoc, _ := r80TopADoReq(t, h, http.MethodPost, "/_security/profile/_activate", `{"username":"u_lim"}`, admHdr)
	if st != http.StatusOK || profDoc["uid"] == nil {
		t.Fatalf("profile activate failed: %d %v", st, profDoc)
	}
	profUID := profDoc["uid"].(string)
	srv.mu.Lock()
	delete(srv.securityProfiles[profUID], "_doc")
	delete(srv.securityProfiles[profUID], "labels")
	delete(srv.securityProfiles[profUID], "data")
	srv.mu.Unlock()
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/profile/_activate", `{"username":"u_lim"}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("profile re-activate failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/profile/"+profUID+"/_data", `{"labels":{"l1":"v1"},"data":{"k1":"v1"}}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("profile _data failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodGet, "/_security/profile/"+profUID+",?data=k1", "", admHdr)
	if st != http.StatusOK {
		t.Fatalf("profile GET failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_security/settings", `{"xpack":{"security":{"authc":"native"}}}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("security settings PUT failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{"search":[{"names":["*"]}]}}`, limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 cross_cluster api_key create, got %d", st)
	}
	st, ccDoc, _ := r80TopADoReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{"search":[{"names":["*"]}]}}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("cross_cluster api_key create failed: %d %v", st, ccDoc)
	}
	ccID := ccDoc["id"].(string)
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+ccID, `{"metadata":{"m":1}}`, limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 cross_cluster api_key update, got %d", st)
	}

	// round57_features: handleSecurityRound57 (_privileges for superuser, _bulk_update, api_key/{id}) & restoreSnapshotIndexArtifacts
	st, _, _ = r80TopADoReq(t, h, http.MethodGet, "/_security/user/_privileges", "", admHdr)
	if st != http.StatusOK {
		t.Fatalf("GET _privileges superuser failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/api_key/_bulk_update", fmt.Sprintf(`{"ids":[%q],"role_descriptors":{"r":{"cluster":["monitor"]}}}`, akID), admHdr)
	if st != http.StatusOK {
		t.Fatalf("bulk_update api_key failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_security/api_key/_query", `{"query":{"match_all":{}}}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("api_key _query failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_security/api_key/"+akID, ``, admHdr)
	if st != http.StatusOK {
		t.Fatalf("update single api_key with empty body failed: %d", st)
	}

	// restoreSnapshotIndexArtifacts
	srvRest, _ := newTestServer()
	restSchema := schema.CompileIndexSchema("es_compat", "restored_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "keyword"}},
	})
	_ = srvRest.backend.ExecDDL(context.Background(), schema.GenerateCreateTableDDL(restSchema))
	srvRest.mu.Lock()
	srvRest.indices["restored_idx"] = restSchema
	srvRest.mu.Unlock()
	rawSnap := map[string]any{
		"__settings":          map[string]any{"src_idx": map[string]any{"default_pipeline": "p_over"}},
		"__default_pipelines": map[string]string{"src_idx": "p1"},
		"__final_pipelines":   map[string]string{"src_idx": "fp1"},
		"__aliases": map[string]any{
			"src_idx": map[string]any{
				"al_rest": map[string]any{"routing": "r1", "is_write_index": true},
			},
		},
		"__docs": map[string]any{
			"src_idx": []any{
				"bad_item",
				map[string]any{"id": "", "source": `{}`},
				map[string]any{"id": "d1", "version": 0, "source": `{"title":"hello"}`, "routing": "r1"},
				map[string]any{"id": "d2", "version": 2, "source": `{badjson`},
			},
		},
	}
	srvRest.restoreSnapshotIndexArtifacts(context.Background(), rawSnap, "src_idx", "restored_idx", nil, map[string]any{}, false)
	srvRest.restoreSnapshotIndexArtifacts(context.Background(), nil, "src_idx", "restored_idx", nil, nil, false)
}

func TestRound80TopA_DataStreamsRuntimeAndIngestModules(t *testing.T) {
	t.Parallel()

	// 1. recordFailureStoreDocumentR62Search
	srv, _ := newTestServer()
	ctx := context.Background()
	if _, _, _, ok := srv.recordFailureStoreDocumentR62Search(ctx, "ds_not_enabled", "1", []byte(`{"a":1}`), "mapper_parsing_exception", "bad", nil, true, true, false); ok {
		t.Fatalf("expected false when failure store disabled")
	}
	// Create composable template with data_stream + failure_store enabled
	st, _, _ := r80TopADoReq(t, srv.Handler(), http.MethodPut, "/_index_template/r80_fs_tpl", `{
		"index_patterns": ["r80-fs-*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create fs template failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, srv.Handler(), http.MethodPut, "/_ingest/pipeline/r80_fail_tag", `{
		"processors": [{"fail": {"tag": "tag1", "message": "failed doc"}}]
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create pipeline failed: %d", st)
	}
	_, _, _, _ = srv.recordFailureStoreDocumentR62Search(ctx, "r80-fs-logs", "doc1", []byte(`{not-json`), "ingest_processor_exception", "bad doc", []string{"r80_fail_tag"}, true, true, true)

	// 2. evalIndexTimeFieldScriptWithSchemaR63Search
	idxSch := schema.CompileIndexSchema("es_compat", "r80_it_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a.b": {
				Type:   "keyword",
				Script: map[string]any{"source": "emit('v1')"},
			},
			"c_err": {
				Type:          "keyword",
				Script:        map[string]any{"source": "invalid_fn_call()"},
				OnScriptError: "continue",
			},
			"d_dep": {
				Type:   "keyword",
				Script: map[string]any{"source": "emit(doc['a.b'].value + '_x')"},
			},
		},
	})
	vals, err := evalIndexTimeFieldScriptWithSchemaR63Search(idxSch, "d_dep", "keyword", nil, "", map[string]any{})
	if err != nil || len(vals) == 0 {
		t.Fatalf("expected index-time dependent script to eval, vals=%v err=%v", vals, err)
	}
	if _, err := evalIndexTimeFieldScriptWithSchemaR63Search(idxSch, "direct_fail", "keyword", map[string]any{"source": "throw new Exception('boom')"}, "fail", nil); err == nil {
		t.Fatalf("expected script_exception error")
	}

	// 3. backfillIndexSchemaPreserveVersionR63
	mockBE := &r80TopAMockBackend{MemoryBackend: NewMemoryBackend(false)}
	srvBF := NewServer("es_compat", mockBE, transpiler.TranspilerOptions{})
	bfSchema := schema.CompileIndexSchema("es_compat", "r80_bf_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	_ = mockBE.ExecDDL(ctx, schema.GenerateCreateTableDDL(bfSchema))
	_ = srvBF.backend.StreamLoad(ctx, bfSchema.DorisTable, []byte(`{"_id":"1","_version":0,"_source":"{\"k\":\"v\"}"}`+"\n"), true)
	if err := srvBF.backfillIndexSchemaPreserveVersionR63(ctx, "r80_bf_idx", bfSchema); err != nil {
		t.Fatalf("backfillIndexSchemaPreserveVersionR63 failed: %v", err)
	}
	mockBE.queryHitsErr = errors.New("query boom")
	if err := srvBF.backfillIndexSchemaPreserveVersionR63(ctx, "r80_bf_idx", bfSchema); err == nil {
		t.Fatalf("expected error from QueryHits")
	}
	mockBE.queryHitsErr = nil

	// 4. validateAndApplyKeepValuesScriptPipelinesR63
	buckets := []map[string]any{
		{"key": "a", "doc_count": 1, "m1": map[string]any{"value": nil}},
		{"key": "b", "doc_count": 2, "m1": map[string]any{"value": 5.0}},
	}
	subAggs := map[string]esast.AggSpec{
		"bs": {
			BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"x": "m1"},
				Script:      map[string]any{"source": "params.x == null ? 0 : params.x + 1"},
				GapPolicy:   "keep_values",
			},
		},
		"bsel": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"x": "m1"},
				Script:      map[string]any{"source": "params.x != null && params.x > 1"},
				GapPolicy:   "keep_values",
			},
		},
	}
	kept, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, subAggs)
	if err != nil || len(kept) != 1 {
		t.Fatalf("expected 1 kept bucket, got %d err=%v", len(kept), err)
	}
	// Error branch when script fails on keep_values
	errAggs := map[string]esast.AggSpec{
		"bs_err": {
			BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"x": "m1"},
				Script:      map[string]any{"source": "throw new Exception('bad')"},
				GapPolicy:   "keep_values",
			},
		},
	}
	if _, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, errAggs); err == nil {
		t.Fatalf("expected script_exception from keep_values script")
	}

	// 5. preResolveMoreLikeThisQueryRound63 & preResolveMultiTargetPercolateRound63
	st, _, _ = r80TopADoReq(t, srv.Handler(), http.MethodPut, "/r80_mlt_idx", `{"mappings":{"properties":{"body":{"type":"text"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create mlt idx failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, srv.Handler(), http.MethodPut, "/r80_mlt_idx/_doc/1?refresh=true", `{"body":"alpha beta gamma"}`, nil)
	if st >= 300 {
		t.Fatalf("index mlt doc failed: %d", st)
	}
	mltQ, err := srv.preResolveMoreLikeThisQueryRound63(ctx, []string{"r80_mlt_idx"}, &esast.MoreLikeThisQuery{
		Like:               []any{map[string]any{"_index": "r80_mlt_idx", "_id": "1"}, map[string]any{"_id": "missing"}},
		Unlike:             []any{"gamma"},
		MinTermFreq:        1,
		MinDocFreq:         1,
		MinimumShouldMatch: "50%",
	})
	if err != nil || mltQ == nil {
		t.Fatalf("preResolveMoreLikeThisQueryRound63 failed: %v", err)
	}
	// Candidate terms empty after unlike
	mltNone, err := srv.preResolveMoreLikeThisQueryRound63(ctx, []string{"r80_mlt_idx"}, &esast.MoreLikeThisQuery{
		Like:   []any{"gamma"},
		Unlike: []any{"gamma"},
	})
	if err != nil || mltNone == nil || mltNone.MatchNone == nil {
		t.Fatalf("expected MatchNone when candidateTerms empty, got %+v err=%v", mltNone, err)
	}

	// Percolate multi-target
	st, _, _ = r80TopADoReq(t, srv.Handler(), http.MethodPut, "/r80_perc1", `{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create perc1 failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, srv.Handler(), http.MethodPut, "/r80_perc2", `{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create perc2 failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, srv.Handler(), http.MethodPut, "/r80_perc1/_doc/q1?refresh=true", `{"query":{"match":{"msg":"hello"}}}`, nil)
	if st >= 300 {
		t.Fatalf("index perc doc failed: %d", st)
	}
	pq, handled, err := srv.preResolveMultiTargetPercolateRound63(ctx, []string{"r80_perc1", "r80_perc2", "missing_idx"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello world"},
	})
	if err != nil || !handled || pq == nil {
		t.Fatalf("preResolveMultiTargetPercolateRound63 failed: handled=%v err=%v pq=%+v", handled, err, pq)
	}

	// 6. finalizeReroutedDestinationWithPrincipalR71
	st, _, _ = r80TopADoReq(t, srv.Handler(), http.MethodPut, "/_ingest/pipeline/r80_fin_pipe", `{"processors":[{"set":{"field":"fin","value":true}}]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create fin pipe failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, srv.Handler(), http.MethodPut, "/_index_template/r80_reroute_tpl", `{
		"index_patterns": ["r80_reroute_dest*"],
		"template": {"settings": {"index.default_pipeline": "r80_fin_pipe"}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create reroute tpl failed: %d", st)
	}
	res := &IngestWriteResultRound61{
		Doc:         json.RawMessage(`{"x":1}`),
		TargetIndex: "r80_reroute_dest_1",
		DocID:       "1",
	}
	code, _, reason := srv.finalizeReroutedDestinationWithPrincipalR71("r80_orig", res, nil)
	if code != 0 || !strings.Contains(string(res.Doc), `"fin":true`) {
		t.Fatalf("finalizeReroutedDestinationWithPrincipalR71 unexpected: code=%d reason=%s doc=%s", code, reason, string(res.Doc))
	}
}

func TestRound80TopA_EQLDownsampleILMTemplatesAndDataFrame(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	h := srv.Handler()
	ctx := context.Background()

	// 1. validateEQLQueryColumnsRound63
	st, _, _ := r80TopADoReq(t, h, http.MethodPut, "/r80_eql_idx", `{
		"mappings": {
			"properties": {
				"host": {"type": "keyword"},
				"user": {"properties": {"name": {"type": "keyword"}}}
			},
			"runtime": {"rt_f": {"type": "keyword"}}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create eql index failed: %d", st)
	}
	astPrefix := r80TopAEQLParse(t, `any where user != null`)
	if err := validateEQLQueryColumnsRound63(srv, ctx, nil, "r80_eql_idx", `any where user != null`, astPrefix, nil); err != nil {
		t.Fatalf("expected prefix subfield validation to pass, got %v", err)
	}
	astTypo := r80TopAEQLParse(t, `any where hostt == "a"`)
	if err := validateEQLQueryColumnsRound63(srv, ctx, nil, "r80_eql_idx", `any where hostt == "a"`, astTypo, nil); err == nil || !strings.Contains(err.Error(), "did you mean [host]") {
		t.Fatalf("expected suggestion error, got %v", err)
	}

	// 2. serveDownsampleIndexRound63 & serveILMMoveToStepRound63
	srv.SetTargetESVersion("8.15.5")
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/r80_ds_src", `{
		"settings": {
			"index.mode": "time_series",
			"index.routing_path": ["host"],
			"index.time_series.start_time": "2020-01-01T00:00:00Z",
			"index.time_series.end_time": "2030-01-01T00:00:00Z",
			"index.downsample.fixed_interval": "1m"
		},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"},
				"req_cnt": {"type": "long", "time_series_metric": "counter"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ds src failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/r80_ds_src/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5,"req_cnt":10}`, nil)
	if st >= 300 {
		t.Fatalf("index ds doc1 failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/r80_ds_src/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:01:00Z","host":"h2","cpu":2.0,"req_cnt":15}`, nil)
	if st >= 300 {
		t.Fatalf("index ds doc2 failed: %d", st)
	}
	// Non-multiple interval error, then valid 1h downsample
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/r80_ds_src/_downsample/r80_ds_bad", `{"fixed_interval":"90s"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 non-multiple interval, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/r80_ds_src/_downsample/r80_ds_out", `{"fixed_interval":"1h"}`, nil)
	if st != http.StatusOK {
		t.Fatalf("downsample failed: %d", st)
	}

	// serveILMMoveToStepRound63 with explicit target ES version
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_ilm/policy/r80_ilm_pol", `{"policy":{"phases":{"hot":{"min_age":"0ms","actions":{}},"warm":{"min_age":"1d","actions":{}}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ilm policy failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/r80_ilm_idx", `{"settings":{"index.lifecycle.name":"r80_ilm_pol"}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ilm index failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_ilm/move/r80_ilm_idx", `{"current_step":{"phase":"warm","action":"complete","name":"complete"},"next_step":{"phase":"warm"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 step mismatch, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_ilm/move/r80_ilm_idx", `{"current_step":{"phase":"hot","action":"complete","name":"complete"},"next_step":{"phase":"warm","action":"set_priority","name":"set_priority"}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 ILM move, got %d", st)
	}

	// 3. handleComposableOrLegacyTemplateRound58 & collectSourceDocsWithRuntimeForJob
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_index_template/r80_bad_comp", `{"index_patterns":["r80c-*"],"composed_of":["no_such_comp"]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing component template, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_template/r80_leg_typed", `{"index_patterns":["r80l-*"],"mappings":{"_doc":{"properties":{"a":{"type":"keyword"}}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 nested type without include_type_name, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodHead, "/_index_template/logs-otel", "", nil)
	if st != http.StatusOK && st != http.StatusNotFound {
		t.Fatalf("unexpected HEAD builtin template status: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodGet, "/_index_template/logs-apm*", "", nil)
	if st != http.StatusOK && st != http.StatusNotFound {
		t.Fatalf("unexpected GET apm template status: %d", st)
	}

	// collectSourceDocsWithRuntimeForJob
	evalDocs, srcDocs, err := srv.collectSourceDocsWithRuntimeForJob(ctx, []string{"r80_eql_idx"}, map[string]any{"match_all": map[string]any{}}, map[string]esast.FieldProperty{
		"rt_col": {Type: "keyword", Script: map[string]any{"source": "emit('val')"}},
	})
	if err != nil {
		t.Fatalf("collectSourceDocsWithRuntimeForJob failed: %v", err)
	}
	_ = evalDocs
	_ = srcDocs

	// 4. handleMLDataFrame (_explain & _start)
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/r80_dfa_src", `{
		"mappings": {"properties": {"f1": {"type": "double"}, "f2": {"type": "keyword"}, "cat": {"type": "keyword"}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create dfa src failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/r80_dfa_src/_doc/1?refresh=true", `{"f1":1.5,"f2":"x","cat":"c1"}`, nil)
	if st >= 300 {
		t.Fatalf("index dfa doc failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{
		"source": {"index": "r80_dfa_src"},
		"analyzed_fields": {"includes": ["f1"], "excludes": ["f2"]},
		"analysis": {"regression": {"dependent_variable": "cat"}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("dfa _explain failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_cls", `{
		"source": {"index": "r80_dfa_src"},
		"dest": {"index": "r80_dfa_dst"},
		"analysis": {"classification": {"dependent_variable": "cat"}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create dfa_cls failed: %d", st)
	}
	// Classification fails start when fewer than 2 distinct values
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_cls/_start", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for classification <2 distinct values, got %d", st)
	}

	// 5. handleConnectorSecretsR66 & handleInferenceAPI
	st, secDoc, _ := r80TopADoReq(t, h, http.MethodPost, "/_connector/_secret", `{"name":"s1","value":"v1"}`, nil)
	if (st != http.StatusOK && st != http.StatusCreated) || secDoc["id"] == nil {
		t.Fatalf("create connector secret failed: %d %v", st, secDoc)
	}
	secID := secDoc["id"].(string)
	st, _, _ = r80TopADoReq(t, h, http.MethodHead, "/_connector/_secret/no_such_secret", "", nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing connector secret, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_connector/_secret/"+secID, "", nil)
	if st != http.StatusOK {
		t.Fatalf("delete connector secret failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_connector/_secret/"+secID, "", nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already deleted connector secret, got %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPut, "/_inference/text_embedding/r80_inf", `{"service":"elasticsearch","service_settings":{"num_allocations":1,"num_threads":1}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create inference failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodPost, "/_inference/text_embedding/r80_inf", `{"input":"hello"}`, nil)
	if st != http.StatusOK {
		t.Fatalf("run inference failed: %d", st)
	}
	st, _, _ = r80TopADoReq(t, h, http.MethodDelete, "/_inference/text_embedding/r80_inf", "", nil)
	if st != http.StatusOK {
		t.Fatalf("delete inference failed: %d", st)
	}
}

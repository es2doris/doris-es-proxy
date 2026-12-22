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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r88SecReq(t *testing.T, h http.Handler, method, path, body, user, pass string) (int, string) {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if user != "" {
		r.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, rec.Body.String()
}

func TestRound88_Security_RestrictedAliasBypassAndWildcardMetadataMaintenance(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_r88_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// Create public, secret, closed, and restricted indices + alias pointing to .security-7.
	if c, b := r88SecReq(t, h, http.MethodPut, "/pub-idx", `{"mappings":{"properties":{"m":{"type":"keyword"}}}}`, "", ""); c != http.StatusOK {
		t.Fatalf("create pub-idx failed: %d %s", c, b)
	}
	if c, b := r88SecReq(t, h, http.MethodPut, "/secret-idx", `{"mappings":{"properties":{"m":{"type":"keyword"}}}}`, "", ""); c != http.StatusOK {
		t.Fatalf("create secret-idx failed: %d %s", c, b)
	}
	if c, b := r88SecReq(t, h, http.MethodPut, "/secret-closed", `{"mappings":{"properties":{"m":{"type":"keyword"}}}}`, "", ""); c != http.StatusOK {
		t.Fatalf("create secret-closed failed: %d %s", c, b)
	}
	_, _ = r88SecReq(t, h, http.MethodPost, "/secret-closed/_close", "", "", "")
	if c, b := r88SecReq(t, h, http.MethodPut, "/.security-7", `{"mappings":{"properties":{"u":{"type":"keyword"}}}}`, "", ""); c != http.StatusOK {
		t.Fatalf("create .security-7 failed: %d %s", c, b)
	}
	_, _ = r88SecReq(t, h, http.MethodPost, "/.security-7/_doc/1?refresh=true", `{"u":"admin"}`, "", "")
	if c, b := r88SecReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":".security-7","alias":"sec-alias"}}]}`, "", ""); c != http.StatusOK {
		t.Fatalf("alias sec-alias failed: %d %s", c, b)
	}
	if c, b := r88SecReq(t, h, http.MethodPut, "/_data_stream/secret-ds", "", "", ""); c != http.StatusOK {
		t.Fatalf("create secret-ds failed: %d %s", c, b)
	}

	// Provision superuser + limited reader (read on * WITHOUT allow_restricted_indices) + pub-only user.
	srv.mu.Lock()
	srv.securityUsers["admin"] = map[string]any{
		"username":          "admin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminR88Pass1!"),
	}
	srv.securityUsers["star_reader"] = map[string]any{
		"username":          "star_reader",
		"roles":             []string{"r_star"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("StarR88Pass1!"),
	}
	srv.securityRoles["r_star"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"*"}, "privileges": []any{"read"}},
		},
	}
	srv.securityUsers["pub_only"] = map[string]any{
		"username":          "pub_only",
		"roles":             []string{"r_pub"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("PubR88Pass1!"),
	}
	srv.securityRoles["r_pub"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"pub-idx"}, "privileges": []any{"read", "manage"}},
		},
	}
	srv.mu.Unlock()

	// P0-1: Alias pointing to .security-7 must be denied without allow_restricted_indices.
	if c, b := r88SecReq(t, h, http.MethodGet, "/sec-alias/_search", "", "star_reader", "StarR88Pass1!"); c != http.StatusForbidden {
		t.Fatalf("P0-1 expected 403 on alias to .security-7, got %d: %s", c, b)
	}

	// P0-4: _cat/data_streams must not deadlock under RLock and must deny unauthorized stream before 404.
	if c, b := r88SecReq(t, h, http.MethodGet, "/_cat/data_streams/no-such-secret-ds", "", "pub_only", "PubR88Pass1!"); c != http.StatusForbidden {
		t.Fatalf("P0-4 expected 403 pre-RBAC on unauthorized data_stream, got %d: %s", c, b)
	}
	if c, b := r88SecReq(t, h, http.MethodGet, "/_cat/data_streams", "", "admin", "AdminR88Pass1!"); c != http.StatusOK {
		t.Fatalf("P0-4 admin _cat/data_streams failed: %d: %s", c, b)
	}

	// P0-5: GET maintenance routes must return 403; wildcard metadata reads must leak zero secret data.
	for _, path := range []string{
		"/secret-*/_cache/clear",
		"/secret-*/_refresh",
		"/secret-*/_flush",
		"/secret-*/_forcemerge",
	} {
		c, b := r88SecReq(t, h, http.MethodGet, path, "", "pub_only", "PubR88Pass1!")
		if c != http.StatusForbidden {
			t.Fatalf("P0-5 expected 403 on GET %s for pub_only, got %d: %s", path, c, b)
		}
	}
	for _, path := range []string{
		"/secret-*/_mappings,_settings",
		"/secret-*/_ilm/explain",
		"/secret-*/_searchable_snapshots/stats",
		"/secret-*/_migration/deprecations?allow_no_indices=false",
	} {
		c, b := r88SecReq(t, h, http.MethodGet, path, "", "pub_only", "PubR88Pass1!")
		if c != http.StatusOK && c != http.StatusForbidden && c != http.StatusNotFound {
			t.Fatalf("P0-5 unexpected status on GET %s for pub_only: %d %s", path, c, b)
		}
		if strings.Contains(b, "secret-idx") || strings.Contains(b, ".security-7") {
			t.Fatalf("P0-5 leaked unauthorized index metadata on GET %s: %d %s", path, c, b)
		}
	}

	// P1-2: GET /_scripts/painless/_execute requires manage, and context_setup.index requires index RBAC.
	if c, b := r88SecReq(t, h, http.MethodGet, "/_scripts/painless/_execute", `{"script":{"source":"1+1"}}`, "pub_only", "PubR88Pass1!"); c != http.StatusForbidden {
		t.Fatalf("P1-2 expected 403 on GET _scripts/painless/_execute for non-manage user, got %d: %s", c, b)
	}
	if c, b := r88SecReq(t, h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"1+1"},"context_setup":{"index":"secret-idx","document":{}}}`, "pub_only", "PubR88Pass1!"); c != http.StatusForbidden {
		t.Fatalf("P1-2 expected 403 on context_setup.index=secret-idx, got %d: %s", c, b)
	}

	// P1-3: _downsample requires target index RBAC.
	if c, b := r88SecReq(t, h, http.MethodPost, "/pub-idx/_downsample/secret-idx", `{"fixed_interval":"1h"}`, "pub_only", "PubR88Pass1!"); c != http.StatusForbidden {
		t.Fatalf("P1-3 expected 403 on _downsample unauthorized target, got %d: %s", c, b)
	}

	// P1-4: findClosedTargetIndex must not leak unauthorized closed index name.
	if c, b := r88SecReq(t, h, http.MethodGet, "/secret-*/_search?expand_wildcards=all", "", "pub_only", "PubR88Pass1!"); c == http.StatusBadRequest && strings.Contains(b, "secret-closed") {
		t.Fatalf("P1-4 closed index oracle leaked secret-closed: %d %s", c, b)
	}
}

func TestRound88_Security_CyclicUpdateCtx_IngestOOM_PrivilegeCap_And_Epoch(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_r88_sec2", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// P0-3: cyclic ctx._routing / ctx._version must not stack-overflow.
	_, _ = r88SecReq(t, h, http.MethodPut, "/upd-cyc", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, "", "")
	_, _ = r88SecReq(t, h, http.MethodPost, "/upd-cyc/_doc/1?refresh=true", `{"a":"x"}`, "", "")
	c, _ := r88SecReq(t, h, http.MethodPost, "/upd-cyc/_update/1", `{"script":{"source":"def m = [:]; m.a = m; ctx._routing = m;"}}`, "", "")
	if c >= 500 {
		t.Fatalf("P0-3 unexpected 5xx on cyclic ctx._routing: %d", c)
	}

	// P1-1: script.params.__disallow_update_create_op and _ctx_routing injection are stripped.
	cExec, bExec := r88SecReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"params.containsKey('_ctx_routing')","params":{"_ctx_routing":"evil","__had_explicit_return":true}}}`, "", "")
	if cExec != http.StatusOK || !strings.Contains(bExec, "false") {
		t.Fatalf("P1-1 expected stripped internal params, got %d %s", cExec, bExec)
	}

	// P1-6: gsub array cumulative cap & attachment pre-check.
	bigItems := make([]any, 10)
	for i := range bigItems {
		bigItems[i] = strings.Repeat("a", 1000)
	}
	doc := map[string]any{"arr": bigItems}
	var trace []map[string]any
	_, _, _, _, _, gsubErr := executeSingleIngestProcessorBudgetedR81(srv, doc, map[string]any{
		"gsub": map[string]any{"field": "arr", "pattern": "a", "replacement": strings.Repeat("b", 500)},
	}, 0, &trace, new(int))
	if gsubErr == nil || !strings.Contains(gsubErr.Error(), "gsub array output exceeds") {
		t.Fatalf("P1-6 expected gsub array cap error, got %v", gsubErr)
	}
	attDoc := map[string]any{"data": strings.Repeat("A", maxIngestAttachmentBase64Bytes+64)}
	_, _, _, _, _, attErr := executeSingleIngestProcessorBudgetedR81(srv, attDoc, map[string]any{
		"attachment": map[string]any{"field": "data"},
	}, 0, &trace, new(int))
	if attErr == nil || !strings.Contains(attErr.Error(), "maximum base64 length") {
		t.Fatalf("P1-6 expected attachment base64 cap error, got %v", attErr)
	}

	// P2-1: computeAuthPrincipalDigestHexR80 must not regress queryAuthDigestEpoch backwards.
	srv.queryAuthDigestMu.Lock()
	srv.queryAuthDigestEpoch = srv.SecurityEpoch() + 10
	srv.queryAuthDigestMu.Unlock()
	_ = srv.computeAuthPrincipalDigestHexR80(httptest.NewRequest(http.MethodGet, "/_search", nil))
	srv.queryAuthDigestMu.RLock()
	gotEp := srv.queryAuthDigestEpoch
	srv.queryAuthDigestMu.RUnlock()
	if gotEp <= srv.SecurityEpoch() {
		t.Fatalf("P2-1 queryAuthDigestEpoch regressed to %d", gotEp)
	}

	// P2-2: empty-app PUT /_security/privilege must not allocate empty map entries.
	var emptyApps bytes.Buffer
	emptyApps.WriteString(`{"empty_r88_app":{}}`)
	if cP, bP := r88SecReq(t, h, http.MethodPut, "/_security/privilege", emptyApps.String(), "", ""); cP != http.StatusOK {
		t.Fatalf("P2-2 PUT empty privilege failed: %d %s", cP, bP)
	}
	srv.mu.RLock()
	_, leaked := srv.securityPrivileges["empty_r88_app"]
	srv.mu.RUnlock()
	if leaked {
		t.Fatalf("P2-2 empty app entry leaked into s.securityPrivileges")
	}

	// P2-3: missing SQL cursor returns 404 (matching unauthorized cursor).
	cCur, bCur := r88SecReq(t, h, http.MethodPost, "/_sql", `{"cursor":"does-not-exist-r88"}`, "", "")
	var curMap map[string]any
	_ = json.Unmarshal([]byte(bCur), &curMap)
	if cCur != http.StatusNotFound {
		t.Fatalf("P2-3 expected 404 for missing SQL cursor, got %d %s", cCur, bCur)
	}
}

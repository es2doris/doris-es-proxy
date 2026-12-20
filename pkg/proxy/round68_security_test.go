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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR68SecurityServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_r68_sec", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doR68HTTP(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, http.Header, map[string]any, string) {
	t.Helper()
	var rBody *bytes.Reader
	if body != "" {
		rBody = bytes.NewReader([]byte(body))
	} else {
		rBody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, rBody)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, rec.Header(), parsed, raw
}

func r68BasicHdr(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

func TestRound68_SecP0_1_RunAsAuthorization(t *testing.T) {
	t.Parallel()
	s, h := newR68SecurityServer(t)

	s.mu.Lock()
	s.securityRoles["reader_role"] = map[string]any{
		"cluster": []any{"monitor"},
		"indices": []any{map[string]any{"names": []any{"logs-*"}, "privileges": []any{"read"}}},
	}
	s.securityRoles["runner_role"] = map[string]any{
		"run_as":  []any{"svc_*"},
		"indices": []any{map[string]any{"names": []any{"logs-*"}, "privileges": []any{"read"}}},
	}
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []string{"reader_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AlicePass1!"),
	}
	s.securityUsers["svc_runner"] = map[string]any{
		"username":          "svc_runner",
		"roles":             []string{"runner_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("RunnerPass1!"),
	}
	s.securityUsers["svc_worker"] = map[string]any{
		"username":          "svc_worker",
		"roles":             []string{"reader_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("WorkerPass1!"),
	}
	s.mu.Unlock()

	// 1. Low-priv alice cannot run_as secadmin or nonexistent user -> 403 Forbidden.
	for _, target := range []string{"secadmin", "nonexistent_user"} {
		hdr := r68BasicHdr("alice", "AlicePass1!")
		hdr["es-security-runas-user"] = target
		code, _, res, raw := doR68HTTP(t, h, http.MethodGet, "/_security/_authenticate", "", hdr)
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 when alice sends run_as=%q, got %d (%s)", target, code, raw)
		}
		if errObj, _ := res["error"].(map[string]any); errObj["type"] != "security_exception" {
			t.Fatalf("expected security_exception, got %+v", res)
		}
	}

	// 2. Authorized runner targeting non-existent user must fail (401), not silently execute as svc_runner.
	hdrMissing := r68BasicHdr("svc_runner", "RunnerPass1!")
	hdrMissing["es-security-runas-user"] = "svc_missing"
	if code, _, _, raw := doR68HTTP(t, h, http.MethodGet, "/_security/_authenticate", "", hdrMissing); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-existent run_as target, got %d (%s)", code, raw)
	}

	// 3. Authorized runner targeting svc_worker succeeds and executes with svc_worker's identity/roles.
	hdrOK := r68BasicHdr("svc_runner", "RunnerPass1!")
	hdrOK["es-security-runas-user"] = "svc_worker"
	code, _, authRes, raw := doR68HTTP(t, h, http.MethodGet, "/_security/_authenticate", "", hdrOK)
	if code != http.StatusOK || authRes["username"] != "svc_worker" {
		t.Fatalf("expected 200 as svc_worker, got %d (%s)", code, raw)
	}

	// 4. Static admin run_as alice clears isStaticAdmin / roleDescriptors / isServiceToken.
	s.SetAuth("elastic", "StaticAdmin1!", "")
	defer s.SetAuth("", "", "")
	hdrStatic := r68BasicHdr("elastic", "StaticAdmin1!")
	hdrStatic["es-security-runas-user"] = "alice"
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPut, "/_security/role/should_fail", `{}`, hdrStatic); code != http.StatusForbidden {
		t.Fatalf("expected static admin run_as alice to be denied admin route (403), got %d (%s)", code, raw)
	}
}

func TestRound68_SecP0_2_PreventAPIKeyPrivilegeEscalation(t *testing.T) {
	t.Parallel()
	s, h := newR68SecurityServer(t)

	s.mu.Lock()
	s.securityRoles["logs_reader"] = map[string]any{
		"cluster": []any{"manage_own_api_key"},
		"indices": []any{map[string]any{"names": []any{"logs-*"}, "privileges": []any{"read"}}},
	}
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []string{"logs_reader"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AlicePass1!"),
	}
	s.mu.Unlock()

	if code, _, _, raw := doR68HTTP(t, h, http.MethodPut, "/logs-1", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, r68BasicHdr("secadmin", "AdminPass1!")); code != http.StatusOK {
		t.Fatalf("create logs-1 failed: %d %s", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPut, "/secrets-1", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, r68BasicHdr("secadmin", "AdminPass1!")); code != http.StatusOK {
		t.Fatalf("create secrets-1 failed: %d %s", code, raw)
	}

	// 1. Low-priv alice (holding manage_own_api_key) may supply broader role_descriptors per ES 8.15.5,
	//    but runtime evaluation MUST intersect with owner privileges so escalation fails with 403.
	escBody := `{"name":"esc","role_descriptors":{"superuser":{"cluster":["all"],"indices":[{"names":["*"],"privileges":["all"]}]}}}`
	escCode, _, escResp, escRaw := doR68HTTP(t, h, http.MethodPost, "/_security/api_key", escBody, r68BasicHdr("alice", "AlicePass1!"))
	if escCode != http.StatusOK || escResp["encoded"] == nil {
		t.Fatalf("expected 200 creating api_key with manage_own_api_key, got %d (%s)", escCode, escRaw)
	}
	escHdr := map[string]string{"Authorization": "ApiKey " + escResp["encoded"].(string)}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPut, "/_security/user/pwned_esc", `{"password":"pwn","roles":["superuser"]}`, escHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 when minted escalating API key attempts admin action, got %d (%s)", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/secrets-1/_search", `{}`, escHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 when minted escalating API key accesses secrets-1, got %d (%s)", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/logs-1/_search", `{}`, escHdr); code != http.StatusOK {
		t.Fatalf("expected 200 when minted escalating API key accesses intersected logs-1, got %d (%s)", code, raw)
	}

	// 2. Low-priv alice (holding manage_own_api_key) minting via POST /_security/api_key/grant also intersects runtime privileges.
	grantEsc := `{"grant_type":"password","username":"alice","password":"AlicePass1!","api_key":{"name":"esc-grant","role_descriptors":{"admin_rd":{"cluster":["manage_security"]}}}}`
	grantCode, _, grantResp, grantRaw := doR68HTTP(t, h, http.MethodPost, "/_security/api_key/grant", grantEsc, nil)
	if grantCode != http.StatusOK || grantResp["encoded"] == nil {
		t.Fatalf("expected 200 creating api_key via grant with manage_own_api_key, got %d (%s)", grantCode, grantRaw)
	}
	grantHdr := map[string]string{"Authorization": "ApiKey " + grantResp["encoded"].(string)}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPut, "/_security/user/pwned_grant", `{"password":"pwn","roles":["superuser"]}`, grantHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 when minted grant API key attempts manage_security action, got %d (%s)", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/secrets-1/_search", `{}`, grantHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 when minted grant API key accesses secrets-1, got %d (%s)", code, raw)
	}

	// 3. Sub-scoped API key within alice's privileges succeeds.
	subBody := `{"name":"sub-key","role_descriptors":{"sub":{"indices":[{"names":["logs-*"],"privileges":["read"]}]}}}`
	code, _, subResp, raw := doR68HTTP(t, h, http.MethodPost, "/_security/api_key", subBody, r68BasicHdr("alice", "AlicePass1!"))
	if code != http.StatusOK || subResp["encoded"] == nil {
		t.Fatalf("expected 200 creating sub-scoped API key, got %d (%s)", code, raw)
	}

	// 4. Even if an API key with escalating role_descriptors named "superuser" is directly stored in s.securityAPIKeys,
	// evaluation MUST intersect with alice's owner privileges and MUST NOT grant superuser!
	forgedSecret := "forged-secret-val"
	s.mu.Lock()
	s.securityAPIKeys["forged_k"] = map[string]any{
		"id":          "forged_k",
		"username":    "alice",
		"invalidated": false,
		"role_descriptors": map[string]any{
			"superuser": map[string]any{
				"cluster": []any{"all"},
				"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
			},
		},
		"__secret_pbkdf2": hashSecuritySecretPBKDF2R67(forgedSecret),
	}
	s.mu.Unlock()
	forgedHdr := map[string]string{
		"Authorization": "ApiKey " + base64.StdEncoding.EncodeToString([]byte("forged_k:"+forgedSecret)),
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPut, "/_security/user/pwned", `{"password":"pwn","roles":["superuser"]}`, forgedHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 when forged superuser-named role_descriptor attempts admin action, got %d (%s)", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/secrets-1/_search", `{}`, forgedHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 when forged API key attempts access to secrets-1 beyond owner alice, got %d (%s)", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/logs-1/_search", `{}`, forgedHdr); code != http.StatusOK {
		t.Fatalf("expected 200 when forged API key accesses intersected logs-1, got %d (%s)", code, raw)
	}

	// 5. Superuser creating an API key with restricted role_descriptors MUST be restricted (not superuser).
	restrBody := `{"name":"restricted-super","role_descriptors":{"only_logs":{"indices":[{"names":["logs-*"],"privileges":["read"]}]}}}`
	code, _, restrResp, raw := doR68HTTP(t, h, http.MethodPost, "/_security/api_key", restrBody, r68BasicHdr("secadmin", "AdminPass1!"))
	if code != http.StatusOK {
		t.Fatalf("expected 200 for superuser creating restricted API key, got %d (%s)", code, raw)
	}
	restrHdr := map[string]string{"Authorization": "ApiKey " + restrResp["encoded"].(string)}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPut, "/_security/user/pwned2", `{"password":"pwn","roles":["superuser"]}`, restrHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for restricted API key owned by superuser on admin route, got %d (%s)", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/secrets-1/_search", `{}`, restrHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for restricted API key owned by superuser on secrets-1, got %d (%s)", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/logs-1/_search", `{}`, restrHdr); code != http.StatusOK {
		t.Fatalf("expected 200 for restricted API key on logs-1, got %d (%s)", code, raw)
	}
}

func TestRound68_SecP0_3_DefaultDenyRBAC(t *testing.T) {
	t.Parallel()
	s, h := newR68SecurityServer(t)

	s.mu.Lock()
	s.securityRoles["logs_reader"] = map[string]any{
		"cluster": []any{"manage_own_api_key"},
		"indices": []any{map[string]any{"names": []any{"logs-*"}, "privileges": []any{"read"}}},
	}
	s.securityRoles["mon_only"] = map[string]any{
		"cluster": []any{"monitor"},
	}
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []string{"logs_reader"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AlicePass1!"),
	}
	s.securityUsers["unknown_role_user"] = map[string]any{
		"username":          "unknown_role_user",
		"roles":             []string{"does_not_exist"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("UnknownPass1!"),
	}
	s.securityUsers["monitor_user"] = map[string]any{
		"username":          "monitor_user",
		"roles":             []string{"mon_only"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("MonPass1!"),
	}
	s.mu.Unlock()

	if code, _, _, raw := doR68HTTP(t, h, http.MethodPut, "/logs-1", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, r68BasicHdr("secadmin", "AdminPass1!")); code != http.StatusOK {
		t.Fatalf("create logs-1 failed: %d %s", code, raw)
	}

	// 1. User whose assigned role resolves to nothing (len(roleMaps)==0) must get 403!
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/_search", `{}`},
		{http.MethodPost, "/logs-1/_search", `{}`},
		{http.MethodGet, "/_cat/indices", ``},
	} {
		if code, _, _, raw := doR68HTTP(t, h, tc.method, tc.path, tc.body, r68BasicHdr("unknown_role_user", "UnknownPass1!")); code != http.StatusForbidden {
			t.Fatalf("expected 403 for unknown_role_user on %s %s, got %d (%s)", tc.method, tc.path, code, raw)
		}
	}

	// 2. logs_reader denied on cluster/system/global-write/unknown routes (default-deny).
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/_security/user", ``},
		{http.MethodGet, "/_xpack/security/user", ``},
		{http.MethodPost, "/_cluster/reroute", `{}`},
		{http.MethodPut, "/_ingest/pipeline/p1", `{"processors":[]}`},
		{http.MethodPost, "/_bulk", `{"index":{"_index":"logs-1"}}` + "\n" + `{"msg":"x"}` + "\n"},
		{http.MethodPost, "/_reindex", `{"source":{"index":"logs-1"},"dest":{"index":"logs-2"}}`},
		{http.MethodPost, "/_update_by_query", `{}`},
		{http.MethodPost, "/_delete_by_query", `{}`},
		{http.MethodPost, "/_all/_refresh", ``},
		{http.MethodGet, "/_nonexistent_system_route", ``},
		{http.MethodPut, "/_snapshot/r1", `{"type":"fs","settings":{"location":"/tmp"}}`},
	} {
		if code, _, _, raw := doR68HTTP(t, h, tc.method, tc.path, tc.body, r68BasicHdr("alice", "AlicePass1!")); code != http.StatusForbidden {
			t.Fatalf("expected 403 for logs_reader on %s %s, got %d (%s)", tc.method, tc.path, code, raw)
		}
	}

	// 3. monitor_user denied on /_security/api_key, /_search, /_sql, allowed on /_cat/indices & /_cluster/settings.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/_security/api_key", ``},
		{http.MethodPost, "/_search", `{}`},
		{http.MethodPost, "/_sql", `{"query":"SELECT 1"}`},
	} {
		if code, _, _, raw := doR68HTTP(t, h, tc.method, tc.path, tc.body, r68BasicHdr("monitor_user", "MonPass1!")); code != http.StatusForbidden {
			t.Fatalf("expected 403 for monitor_user on %s %s, got %d (%s)", tc.method, tc.path, code, raw)
		}
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodGet, "/_cat/indices", ``, r68BasicHdr("monitor_user", "MonPass1!")); code != http.StatusOK {
		t.Fatalf("expected 200 for monitor_user on GET /_cat/indices, got %d (%s)", code, raw)
	}
	if code, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/logs-1/_search", `{}`, r68BasicHdr("alice", "AlicePass1!")); code != http.StatusOK {
		t.Fatalf("expected 200 for alice on POST /logs-1/_search, got %d (%s)", code, raw)
	}
}

func TestRound68_SecP0_4_RBACHelpersDLSFLSAndAsyncPrincipal(t *testing.T) {
	t.Parallel()
	s, h := newR68SecurityServer(t)

	s.mu.Lock()
	s.securityRoles["scoped"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []any{"logs-*"},
				"privileges":     []any{"read"},
				"query":          map[string]any{"term": map[string]any{"tenant": "acme"}},
				"field_security": map[string]any{"grant": []any{"public_*", "tenant"}, "except": []any{"secret_*"}},
			},
		},
	}
	s.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []string{"scoped"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AlicePass1!"),
	}
	s.mu.Unlock()

	aliceP := &securityPrincipalR67{username: "alice", roles: []string{"scoped"}}
	req := httptest.NewRequest(http.MethodPost, "/logs-*/_search", nil)
	req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, aliceP))

	// 1. filterAuthorizedTargetsForRequestR68: wildcard filters, explicit denies.
	recWild := httptest.NewRecorder()
	allowed, ok := s.filterAuthorizedTargetsForRequestR68(recWild, req, "logs-*,secrets-*", []string{"logs-1", "secrets-1"}, []string{"read"})
	if !ok || len(allowed) != 1 || allowed[0] != "logs-1" {
		t.Fatalf("expected wildcard filter to keep only [logs-1], got ok=%v allowed=%v", ok, allowed)
	}
	recExplicit := httptest.NewRecorder()
	_, okExp := s.filterAuthorizedTargetsForRequestR68(recExplicit, req, "secrets-1", []string{"secrets-1"}, []string{"read"})
	if okExp || recExplicit.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for explicit secrets-1 target, got ok=%v code=%d", okExp, recExplicit.Code)
	}

	// 2. checkItemRBACR68
	if !s.checkItemRBACR68(req, "logs-1", []string{"read"}) || s.checkItemRBACR68(req, "secrets-1", []string{"read"}) || s.checkItemRBACR68(req, "logs-1", []string{"write"}) {
		t.Fatalf("unexpected checkItemRBACR68 results")
	}

	// 3. redactDocumentByFLSR68
	redactedDoc := s.redactDocumentByFLSR68(req, "logs-1", map[string]any{
		"tenant":     "acme",
		"public_msg": "ok",
		"secret_ssn": "999",
	})
	if redactedDoc["public_msg"] != "ok" || redactedDoc["secret_ssn"] != nil {
		t.Fatalf("unexpected redactDocumentByFLSR68 result: %+v", redactedDoc)
	}

	// 5. applyDynamicFLSOnResponseWithSortAndAggsR69 redacts []any hits, highlight, fields, inner_hits, sort, and aggregations.top_hits!
	resp := map[string]any{
		"hits": map[string]any{
			"hits": []any{
				map[string]any{
					"_index":    "logs-1",
					"_source":   map[string]any{"tenant": "acme", "public_msg": "hello", "secret_ssn": "123-45"},
					"fields":    map[string]any{"public_msg": []any{"hello"}, "secret_ssn": []any{"123-45"}},
					"highlight": map[string][]string{"public_msg": {"<em>hello</em>"}, "secret_ssn": {"<em>123</em>"}},
					"sort":      []any{"123-45", "acme"},
					"inner_hits": map[string]any{
						"children": map[string]any{
							"hits": map[string]any{
								"hits": []map[string]any{
									{
										"_index":    "logs-1",
										"_source":   map[string]any{"public_msg": "inner", "secret_ssn": "inner-secret"},
										"highlight": map[string]any{"secret_ssn": []string{"x"}},
									},
								},
							},
						},
					},
				},
			},
		},
		"aggregations": map[string]any{
			"by_tenant": map[string]any{
				"buckets": []any{
					map[string]any{
						"key": "acme",
						"top": map[string]any{
							"hits": map[string]any{
								"hits": []any{
									map[string]any{
										"_index":  "logs-1",
										"_source": map[string]any{"public_msg": "agg-ok", "secret_ssn": "agg-secret"},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	s.applyDynamicFLSOnResponseWithSortAndAggsR69(req, []string{"logs-1"}, resp, []string{"secret_ssn", "tenant"}, nil)
	b, _ := json.Marshal(resp)
	sResp := string(b)
	for _, leaked := range []string{"123-45", "<em>123</em>", "inner-secret", "agg-secret"} {
		if strings.Contains(sResp, leaked) {
			t.Fatalf("FLS leaked %q in response: %s", leaked, sResp)
		}
	}
	if !strings.Contains(sResp, "hello") || !strings.Contains(sResp, "agg-ok") {
		t.Fatalf("FLS stripped allowed fields: %s", sResp)
	}

	// 6. launchAsyncTaskRound60 propagates securityPrincipalCtxKeyR67.
	doneCh := make(chan *securityPrincipalR67, 1)
	asyncReq := httptest.NewRequest(http.MethodPost, "/_reindex?wait_for_completion=false", strings.NewReader(`{}`))
	asyncReq = asyncReq.WithContext(context.WithValue(asyncReq.Context(), securityPrincipalCtxKeyR67{}, aliceP))
	asyncRec := httptest.NewRecorder()
	s.launchAsyncTaskRound60(asyncRec, asyncReq, []byte(`{}`), "indices:data/write/reindex", "reindex", 0, func(w http.ResponseWriter, r *http.Request) {
		doneCh <- securityPrincipalFromRequestR67(r)
		writeJSON(w, http.StatusOK, map[string]any{})
	})
	select {
	case gotP := <-doneCh:
		if gotP == nil || gotP.username != "alice" {
			t.Fatalf("expected propagated principal alice in async task, got %+v", gotP)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for async task principal test")
	}
	_ = h
}

func TestRound68_SecP1_PBKDF2UnlockedIndexAndDeepClone(t *testing.T) {
	t.Parallel()
	// 1. Verify stdlib crypto/pbkdf2 matches RFC 6070 HMAC-SHA256 vector (iter=2, "password", "salt", dkLen=32).
	dk := pbkdf2HMACSHA256R67([]byte("password"), []byte("salt"), 2, 32)
	const wantHex = "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
	if gotHex := hex.EncodeToString(dk); gotHex != wantHex {
		t.Fatalf("PBKDF2 vector mismatch: got %s, want %s", gotHex, wantHex)
	}

	// 2. SEC-P1-5: cloneStringAnyMapR67 performs recursive deep clone.
	orig := map[string]any{
		"nested": map[string]any{"k": "v"},
		"arr":    []any{"a", map[string]any{"x": 1}},
		"strs":   []string{"s1", "s2"},
		"maps":   []map[string]any{{"m": "orig"}},
	}
	cloned := cloneStringAnyMapR67(orig)
	cloned["nested"].(map[string]any)["k"] = "mutated"
	cloned["arr"].([]any)[1].(map[string]any)["x"] = 999
	cloned["strs"].([]string)[0] = "mutated"
	cloned["maps"].([]map[string]any)[0]["m"] = "mutated"
	if orig["nested"].(map[string]any)["k"] != "v" ||
		orig["arr"].([]any)[1].(map[string]any)["x"] != 1 ||
		orig["strs"].([]string)[0] != "s1" ||
		orig["maps"].([]map[string]any)[0]["m"] != "orig" {
		t.Fatalf("cloneStringAnyMapR67 leaked mutation back to original: %+v", orig)
	}

	// 3. SEC-P1-3: Service token index + concurrent auth while s.mu.Lock() runs.
	s, h := newR68SecurityServer(t)
	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()

	code, _, svcRes, raw := doR68HTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t1", ``, r68BasicHdr("secadmin", "AdminPass1!"))
	if code != http.StatusOK {
		t.Fatalf("create service token failed: %d %s", code, raw)
	}
	tokVal := svcRes["token"].(map[string]any)["value"].(string)
	sum := sha256.Sum256([]byte(tokVal))
	wantIdx := hex.EncodeToString(sum[:])

	s.mu.RLock()
	storedTok := s.securityServiceTokens["elastic/fleet-server/t1"]
	gotIdx, _ := storedTok["__token_sha256_idx"].(string)
	s.mu.RUnlock()
	if gotIdx != wantIdx {
		t.Fatalf("expected __token_sha256_idx=%q, got %q", wantIdx, gotIdx)
	}
	if code, _, _, getRaw := doR68HTTP(t, h, http.MethodGet, "/_security/service/elastic/fleet-server/credential", ``, r68BasicHdr("secadmin", "AdminPass1!")); code != http.StatusOK || strings.Contains(getRaw, wantIdx) || strings.Contains(getRaw, tokVal) {
		t.Fatalf("GET credential leaked index/token: %d %s", code, getRaw)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			s.mu.Lock()
			s.clusterTransientSettings["r68_probe"] = i
			s.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			c, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/_security/_authenticate", ``, map[string]string{"Authorization": "Bearer " + tokVal})
			if c != http.StatusOK {
				t.Errorf("concurrent Bearer auth failed: %d", c)
			}
		}
	}()
	wg.Wait()
}

func TestRound68_Compat9_AsyncAutoPromote_CapsAndSafeRegex(t *testing.T) {
	t.Parallel()
	// 1. Wire compatibility compatible-with=9
	s, h := newR68SecurityServer(t)
	code, hdr, _, raw := doR68HTTP(t, h, http.MethodGet, "/", "", map[string]string{
		"Accept":       "application/vnd.elasticsearch+json; compatible-with=9",
		"Content-Type": "application/vnd.elasticsearch+json; compatible-with=9",
	})
	if code != http.StatusOK || hdr.Get("Content-Type") != "application/vnd.elasticsearch+json; compatible-with=9" {
		t.Fatalf("expected 200 and compatible-with=9 echo, got code=%d ct=%q raw=%s", code, hdr.Get("Content-Type"), raw)
	}
	req9 := httptest.NewRequest(http.MethodGet, "/", nil)
	req9.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=9")
	if !s.isES8Mode(req9) {
		t.Fatalf("expected isES8Mode true for compatible-with=9")
	}
	if codeC, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/", "", map[string]string{
		"Accept":       "application/vnd.elasticsearch+json; compatible-with=9",
		"Content-Type": "application/vnd.elasticsearch+json; compatible-with=8",
	}); codeC != http.StatusNotAcceptable {
		t.Fatalf("expected 406 on conflicting compatible-with=9 vs 8, got %d", codeC)
	}

	// 2. internal_routes.go Versions cap at 256
	for v := int64(1); v <= 280; v++ {
		codeV, _, _, rawV := doR68HTTP(t, h, http.MethodPut, fmt.Sprintf("/_internal/desired_nodes/hist1/%d", v), `{"nodes":[{"settings":{"node.name":"n1"},"processors":8.5,"memory":"64gb","storage":"128gb"}]}`, nil)
		if codeV != http.StatusOK {
			t.Fatalf("desired_nodes v=%d failed: %d %s", v, codeV, rawV)
		}
	}
	s.internalClusterState.mu.RLock()
	verLen := len(s.internalClusterState.desiredNodes.Versions)
	_, hasLatest := s.internalClusterState.desiredNodes.Versions[280]
	_, hasOldest := s.internalClusterState.desiredNodes.Versions[1]
	s.internalClusterState.mu.RUnlock()
	if verLen > 256 || !hasLatest || hasOldest {
		t.Fatalf("expected Versions capped <=256 keeping 280 and evicting 1, got len=%d hasLatest=%v hasOldest=%v", verLen, hasLatest, hasOldest)
	}

	// 3. Completion suggest saferegex bounds (round61_server_search.go)
	if codeI, _, _, rawI := doR68HTTP(t, h, http.MethodPut, "/comp_idx", `{"mappings":{"properties":{"sug":{"type":"completion"}}}}`, nil); codeI != http.StatusOK {
		t.Fatalf("create comp_idx failed: %d %s", codeI, rawI)
	}
	hugeRegex := strings.Repeat("a", 5000)
	codeS, _, _, rawS := doR68HTTP(t, h, http.MethodPost, "/comp_idx/_search", fmt.Sprintf(`{"suggest":{"s1":{"regex":%q,"completion":{"field":"sug"}}}}`, hugeRegex), nil)
	if codeS != http.StatusBadRequest || !strings.Contains(rawS, "illegal_argument_exception") {
		t.Fatalf("expected 400 illegal_argument_exception for oversized completion regex, got %d (%s)", codeS, rawS)
	}

	// 4. Async --auto-promote backfill releases LockIndexDDL and registers async task.
	if codeP, _, _, rawP := doR68HTTP(t, h, http.MethodPut, "/async_promo", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, nil); codeP != http.StatusOK {
		t.Fatalf("create async_promo failed: %d %s", codeP, rawP)
	}
	s.mu.RLock()
	asyncPromoTbl := s.indices["async_promo"].DorisTable
	s.mu.RUnlock()
	if errD := s.backend.StreamLoad(context.Background(), asyncPromoTbl, []byte("{\"_id\":\"1\",\"_version\":1,\"__DORIS_DELETE_SIGN__\":0,\"_source\":\"{\\\"a\\\":\\\"v1\\\",\\\"dyn_f\\\":\\\"v2\\\"}\",\"_doc\":\"{\\\"dyn_f\\\":\\\"v2\\\"}\",\"f__a\":\"v1\"}\n"), true); errD != nil {
		t.Fatalf("streamload doc failed: %v", errD)
	}
	ddls, errP := s.promoteFieldInternal(context.Background(), "async_promo", "dyn_f", "keyword")
	if errP != nil || len(ddls) == 0 {
		t.Fatalf("promoteFieldInternal failed: ddls=%v err=%v", ddls, errP)
	}
	// Verify LockIndexDDL was released before returning!
	unlockCheck := s.LockIndexDDL("async_promo")
	unlockCheck()
	// Verify task registry recorded the backfill task and wait briefly for completion.
	waitUntilR69(t, 2*time.Second, "auto_promote_backfill task registered in taskRegistry", func() bool {
		foundTask := false
		for _, entry := range s.getTaskRegistry().activeEntries() {
			if entry.action == "indices:admin/mapping/auto_promote_backfill" {
				foundTask = true
			}
		}
		s.getTaskRegistry().mu.RLock()
		for _, entry := range s.getTaskRegistry().tasks {
			if entry.action == "indices:admin/mapping/auto_promote_backfill" {
				foundTask = true
				break
			}
		}
		s.getTaskRegistry().mu.RUnlock()
		return foundTask
	})
}

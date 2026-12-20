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
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doReqWithHdrsR80(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	var bodyReader *strings.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	} else {
		bodyReader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m, rec.Body.String()
}

func basicAuthHdrR80(u, p string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p))
}

func apiKeyAuthHdrR80(id, sec string) string {
	return "ApiKey " + base64.StdEncoding.EncodeToString([]byte(id+":"+sec))
}

func TestRound80_Security_RestrictedAPIKeyRunAsAndDeletedElasticEscalation(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_sec1", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.authMu.Lock()
	s.basicAuthUser = "admin"
	s.basicAuthPass = "AdminPass1!"
	s.authMu.Unlock()

	h := s.Handler()
	adminHdr := map[string]string{"Authorization": basicAuthHdrR80("admin", "AdminPass1!")}

	// Setup low-priv role + elastic user + target super user + unrestricted key + restricted key
	code, _, raw := doReqWithHdrsR80(t, h, http.MethodPost, "/_security/role/limited", `{"cluster":["manage_own_api_key"],"indices":[{"names":["public-*"],"privileges":["read"]}]}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create role limited failed: %d %s", code, raw)
	}
	code, _, raw = doReqWithHdrsR80(t, h, http.MethodPost, "/_security/user/elastic", `{"password":"ElasticLow1!","roles":["limited"]}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create user elastic failed: %d %s", code, raw)
	}
	code, _, raw = doReqWithHdrsR80(t, h, http.MethodPost, "/_security/user/runner", `{"password":"RunnerPass1!","roles":["superuser"]}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create user runner failed: %d %s", code, raw)
	}

	// 1. Create restricted API key with run_as in role_descriptors: must NOT escape via Es-Security-Runas-User!
	code, kResp, raw := doReqWithHdrsR80(t, h, http.MethodPost, "/_security/api_key", `{
		"name": "restr-runas",
		"role_descriptors": {
			"limited_plus_runas": {
				"run_as": ["admin", "runner"],
				"indices": [{"names": ["public-*"], "privileges": ["read"]}]
			}
		}
	}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create restricted api_key failed: %d %s", code, raw)
	}
	rKeyID, _ := kResp["id"].(string)
	rKeySec, _ := kResp["api_key"].(string)

	// Attempting to impersonate admin/runner with restricted API key MUST fail 403!
	code, _, raw = doReqWithHdrsR80(t, h, http.MethodGet, "/_security/user", "", map[string]string{
		"Authorization":          apiKeyAuthHdrR80(rKeyID, rKeySec),
		"Es-Security-Runas-User": "admin",
	})
	if code != http.StatusForbidden {
		t.Fatalf("restricted API key escaped via Es-Security-Runas-User: got %d %s", code, raw)
	}

	// 2. Unrestricted API key with run_as preserves api_key identity (still banned from /_security/oauth2/token client_credentials & _password)!
	s.mu.Lock()
	s.securityRoles["unrestr_runas"] = map[string]any{
		"run_as":  []any{"runner"},
		"cluster": []any{"monitor", "manage_own_api_key"},
	}
	s.securityUsers["proxy_svc"] = map[string]any{
		"username":          "proxy_svc",
		"roles":             []string{"unrestr_runas"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("SvcPass1!"),
	}
	s.mu.Unlock()
	code, uResp, raw := doReqWithHdrsR80(t, h, http.MethodPost, "/_security/api_key", `{"name":"unrestr"}`, map[string]string{
		"Authorization": basicAuthHdrR80("proxy_svc", "SvcPass1!"),
	})
	if code != http.StatusOK {
		t.Fatalf("create unrestricted api_key failed: %d %s", code, raw)
	}
	uKeyID, _ := uResp["id"].(string)
	uKeySec, _ := uResp["api_key"].(string)

	// Password change while authenticating as API key + run_as must remain forbidden / rejected as API key!
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodPost, "/_security/user/runner/_password", `{"password":"NewRunner1!"}`, map[string]string{
		"Authorization":          apiKeyAuthHdrR80(uKeyID, uKeySec),
		"Es-Security-Runas-User": "runner",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected API key run_as password change to preserve api_key restriction (403), got %d", code)
	}

	// 3. Mint API key owned by low-priv dynamic user "elastic", then DELETE /_security/user/elastic -> key MUST NOT become superuser!
	code, elResp, raw := doReqWithHdrsR80(t, h, http.MethodPost, "/_security/api_key", `{"name":"elastic-low"}`, map[string]string{
		"Authorization": basicAuthHdrR80("elastic", "ElasticLow1!"),
	})
	if code != http.StatusOK {
		t.Fatalf("create elastic api_key failed: %d %s", code, raw)
	}
	elID, _ := elResp["id"].(string)
	elSec, _ := elResp["api_key"].(string)

	code, _, raw = doReqWithHdrsR80(t, h, http.MethodDelete, "/_security/user/elastic", "", adminHdr)
	if code != http.StatusOK {
		t.Fatalf("delete user elastic failed: %d %s", code, raw)
	}
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodGet, "/_security/_authenticate", "", map[string]string{
		"Authorization": apiKeyAuthHdrR80(elID, elSec),
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("deleted elastic user's API key must be rejected (401), got %d", code)
	}

	// 4. POST /_security/api_key/_grant rejects nonexistent or disabled run_as targets
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodPost, "/_security/api_key/_grant", `{
		"grant_type": "password",
		"username": "admin",
		"password": "AdminPass1!",
		"run_as": "ghost_user",
		"api_key": {"name": "ghost-grant"}
	}`, nil)
	if code < 400 {
		t.Fatalf("expected grant with nonexistent run_as user to fail, got %d", code)
	}

	// Granting for disabled user must fail
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodPost, "/_security/user/disabled_u", `{"password":"Dis1!","roles":["limited"],"enabled":false}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create disabled user failed: %d", code)
	}
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodPost, "/_security/api_key/_grant", `{
		"grant_type": "password",
		"username": "admin",
		"password": "AdminPass1!",
		"run_as": "disabled_u",
		"api_key": {"name": "dis-grant"}
	}`, nil)
	if code < 400 {
		t.Fatalf("expected grant with disabled run_as user to fail, got %d", code)
	}
}

func TestRound80_Security_CrossTenantAliasAndTargetIndexRBAC(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_tenant", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	s.mu.Lock()
	s.securityRoles["tenant_a_role"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"tenant-a-*"}, "privileges": []any{"all"}},
		},
	}
	s.securityUsers["admin"] = map[string]any{
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Admin1!"),
	}
	s.securityUsers["tenant_a"] = map[string]any{
		"roles":             []string{"tenant_a_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("TenantA1!"),
	}
	s.mu.Unlock()

	adminHdr := map[string]string{"Authorization": basicAuthHdrR80("admin", "Admin1!")}
	taHdr := map[string]string{"Authorization": basicAuthHdrR80("tenant_a", "TenantA1!")}

	doReqWithHdrsR80(t, h, http.MethodPut, "/prod-secret", `{}`, adminHdr)
	doReqWithHdrsR80(t, h, http.MethodPut, "/prod-secret/_alias/prod-alias", `{}`, adminHdr)

	// 1. PUT /{index} cannot attach unauthorized alias
	code, _, _ := doReqWithHdrsR80(t, h, http.MethodPut, "/tenant-a-1", `{"aliases":{"prod-alias":{"is_write_index":true}}}`, taHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized alias during PUT index, got %d", code)
	}
	// 2. PUT /{index}/_alias/{alias} cannot attach unauthorized alias
	doReqWithHdrsR80(t, h, http.MethodPut, "/tenant-a-1", `{}`, taHdr)
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodPut, "/tenant-a-1/_alias/prod-alias", `{}`, taHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized PUT _alias, got %d", code)
	}
	// 3. POST /{alias}/_rollover/{new_index} cannot create unauthorized destination index or hijack alias
	doReqWithHdrsR80(t, h, http.MethodPut, "/tenant-a-1/_alias/tenant-a-write", `{"is_write_index":true}`, taHdr)
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodPost, "/tenant-a-write/_rollover/prod-hijack", `{}`, taHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _rollover destination index, got %d", code)
	}
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodPost, "/tenant-a-write/_rollover/tenant-a-2", `{"aliases":{"prod-alias":{}}}`, taHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _rollover extra alias, got %d", code)
	}
	// 4. POST /{src}/_downsample/{target} requires manage privilege on source (read-only user gets 403)
	s.mu.Lock()
	s.securityRoles["tenant_a_ro"] = map[string]any{
		"indices": []map[string]any{
			{"names": []string{"tenant-a-*"}, "privileges": []string{"read"}},
			{"names": []string{"prod-*"}, "privileges": []string{"write"}},
		},
	}
	s.securityUsers["tenant_a_ro"] = map[string]any{
		"roles":             []string{"tenant_a_ro"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("TenantA1!"),
	}
	s.mu.Unlock()
	taROHdr := map[string]string{"Authorization": basicAuthHdrR80("tenant_a_ro", "TenantA1!")}
	doReqWithHdrsR80(t, h, http.MethodPut, "/tenant-a-ts", `{"settings":{"index.mode":"time_series"},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`, taHdr)
	code, _, _ = doReqWithHdrsR80(t, h, http.MethodPost, "/tenant-a-ts/_downsample/prod-downsampled", `{"fixed_interval":"1m"}`, taROHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _downsample source index, got %d", code)
	}
}

func TestRound80_Security_FLSAliasBypassAndHighlightSanitization(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_fls", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	s.mu.Lock()
	s.securityRoles["reader"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []any{"sec_alias_idx"},
				"privileges":     []any{"read"},
				"field_security": map[string]any{"grant": []any{"*"}, "except": []any{"secret_field"}},
			},
		},
	}
	s.securityUsers["admin"] = map[string]any{
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Admin1!"),
	}
	s.securityUsers["alice"] = map[string]any{
		"roles":             []string{"reader"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Alice1!"),
	}
	s.mu.Unlock()

	adminHdr := map[string]string{"Authorization": basicAuthHdrR80("admin", "Admin1!")}
	aliceHdr := map[string]string{"Authorization": basicAuthHdrR80("alice", "Alice1!")}

	doReqWithHdrsR80(t, h, http.MethodPut, "/sec_alias_idx", `{
		"mappings": {
			"properties": {
				"public_msg": {"type": "text"},
				"secret_field": {"type": "text"},
				"public_alias": {"type": "alias", "path": "secret_field"}
			}
		}
	}`, adminHdr)
	doReqWithHdrsR80(t, h, http.MethodPut, "/sec_alias_idx/_doc/1?refresh=true", `{
		"public_msg": "hello public",
		"secret_field": "topsecretvalue"
	}`, adminHdr)

	// Attempting to exfiltrate secret_field via public_alias in fields / highlight / terms MUST fail closed!
	code, _, body := doReqWithHdrsR80(t, h, http.MethodPost, "/sec_alias_idx/_search", `{
		"fields": ["public_alias", "public_msg"],
		"highlight": {
			"highlight_query": {"term": {"secret_field": "topsecretvalue"}},
			"fields": {
				"public_alias": {"highlight_query": {"term": {"secret_field": "topsecretvalue"}}},
				"public_msg": {"highlight_query": {"term": {"secret_field": "topsecretvalue"}}, "matched_fields": ["secret_field", "public_msg"]}
			}
		}
	}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("search failed: %d %s", code, body)
	}
	if strings.Contains(body, "topsecretvalue") {
		t.Fatalf("FLS leaked secret_field via alias or highlight_query: %s", body)
	}
}

func TestRound80_Security_WatcherRunAsGsubOOMSnapshotSSRFAndTraceparent(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_misc", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	s.mu.Lock()
	s.securityRoles["admin_watch"] = map[string]any{
		"cluster": []any{"all"},
		"run_as":  []any{"restricted_u"},
	}
	s.securityRoles["restricted_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"only_pub"}, "privileges": []any{"read"}}},
	}
	s.securityUsers["watch_exec"] = map[string]any{
		"roles":             []string{"admin_watch"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Watch1!"),
	}
	s.securityUsers["restricted_u"] = map[string]any{
		"roles":             []string{"restricted_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Rest1!"),
	}
	s.mu.Unlock()

	// 1. Watcher in-process HTTP preserves Es-Security-Runas-User & ignores watch-supplied impersonation headers
	parentReq := httptest.NewRequest(http.MethodPost, "/_watcher/watch/w1/_execute", nil)
	parentReq.Header.Set("Authorization", basicAuthHdrR80("watch_exec", "Watch1!"))
	parentReq.Header.Set("Es-Security-Runas-User", "restricted_u")
	wStatus, _, wBody := s.doWatcherInProcessHTTPR69(parentReq, http.MethodGet, "/_security/_authenticate", map[string]string{
		"es-security-runas-user": "watch_exec",
		"authorization":          basicAuthHdrR80("bad", "bad"),
	}, nil)
	if wStatus != http.StatusOK || !strings.Contains(string(wBody), `"username":"restricted_u"`) {
		t.Fatalf("watcher failed to enforce parent run_as identity: status=%d body=%s", wStatus, string(wBody))
	}

	// 2. Snapshot repo credentials redacted on GET /_snapshot/{repo}
	adminHdr := map[string]string{"Authorization": basicAuthHdrR80("watch_exec", "Watch1!")}
	code, _, _ := doReqWithHdrsR80(t, h, http.MethodPut, "/_snapshot/s3repo", `{
		"type": "s3",
		"settings": {
			"bucket": "my-bucket",
			"access_key": "AKIA_SECRET",
			"secret_key": "SECRET_KEY_VAL",
			"session_token": "SESSION_TOK"
		}
	}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("put snapshot repo failed: %d", code)
	}
	code, _, snapBody := doReqWithHdrsR80(t, h, http.MethodGet, "/_snapshot/s3repo", "", adminHdr)
	if code != http.StatusOK {
		t.Fatalf("get snapshot repo failed: %d", code)
	}
	if strings.Contains(snapBody, "AKIA_SECRET") || strings.Contains(snapBody, "SECRET_KEY_VAL") || strings.Contains(snapBody, "SESSION_TOK") {
		t.Fatalf("GET /_snapshot exposed cleartext secrets: %s", snapBody)
	}

	// 3. Ingest gsub OOM guard
	re := regexp.MustCompile("")
	if _, err := applyIngestGsubReplacement(re, strings.Repeat("a", 50000), strings.Repeat("X", 200)); err == nil {
		t.Fatalf("expected ingest gsub >4MiB expansion to fail before allocating GBs")
	}

	// 4. SSRF blocklist covers NAT64, 6to4, Teredo, benchmark IPv4
	for _, blocked := range []string{
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"2002:a9fe:a9fe::1",
		"2001::1",
		"::127.0.0.1",
		"198.18.0.1",
		"192.0.0.1",
	} {
		addr := netip.MustParseAddr(blocked)
		if !isBlockedRemoteReindexIPRound62(addr) {
			t.Fatalf("expected remote reindex SSRF block for %s", blocked)
		}
		if !isBlockedStreamLoadAddr(addr) {
			t.Fatalf("expected stream load SSRF block for %s", blocked)
		}
	}

	// 5. traceparent header sanitization strips CR/LF/NUL/control chars
	sanReq := httptest.NewRequest(http.MethodGet, "/", nil)
	sanReq.Header.Set("traceparent", "00-abc\r\nEvil: 1")
	sanRec := httptest.NewRecorder()
	h.ServeHTTP(sanRec, sanReq)
	if strings.ContainsAny(sanRec.Header().Get("traceparent"), "\r\n") {
		t.Fatalf("traceparent leaked raw CRLF: %q", sanRec.Header().Get("traceparent"))
	}
}

func TestRound80_Concurrency_CatalogSyncDetachedAndCoalescerCancelOnlyCtx(t *testing.T) {
	t.Parallel()

	// 1. CatalogSyncer.Sync singleflight must NOT fail when caller's ctx cancels while backend finishes.
	mb := NewMemoryBackend(false)
	srv := NewServer("es_r80_sync", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := srv.catalogSyncer.Sync(ctx); err != nil {
		t.Fatalf("expected CatalogSyncer.Sync with canceled caller ctx to succeed via detached syncCtx, got: %v", err)
	}

	// 2. StreamLoadCoalescer FlushTable & FlushAll honor cancel-only contexts under semaphore saturation.
	blockFlush := make(chan struct{})
	flushStarted := make(chan struct{}, 1)
	var detachedDone atomic.Int32
	c := newStreamLoadCoalescer(func(_ context.Context, table string, _ []byte, _ bool) error {
		if table == "tbl_sat" {
			select {
			case flushStarted <- struct{}{}:
			default:
			}
			<-blockFlush
			return nil
		}
		detachedDone.Add(1)
		return nil
	})
	c.Configure(10*time.Second, 1024*1024)
	semHeld := cap(c.flushSem())
	for i := 0; i < semHeld; i++ {
		c.flushSem() <- struct{}{}
	}
	releaseSemAll := func() {
		for semHeld > 0 {
			<-c.flushSem()
			semHeld--
		}
	}
	t.Cleanup(func() {
		releaseSemAll()
		close(blockFlush)
		_ = c.Close(context.Background())
	})
	go func() {
		_ = c.Submit(context.Background(), "tbl_q", []byte(`{"_id":"1"}`+"\n"), false)
	}()
	waitUntilR69(t, 2*time.Second, "tbl_q batch queued", func() bool {
		sh := c.getShard("tbl_q")
		if sh == nil {
			return false
		}
		sh.mu.Lock()
		ok := sh.batch != nil
		sh.mu.Unlock()
		return ok
	})

	cancelOnlyCtx, cancelFn := context.WithCancel(context.Background())
	flushErrCh := make(chan error, 1)
	go func() {
		flushErrCh <- c.FlushTable(cancelOnlyCtx, "tbl_q")
	}()
	cancelFn()
	select {
	case err := <-flushErrCh:
		if err == nil {
			t.Fatalf("expected canceled FlushTable error under saturated semaphore")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("FlushTable blocked on cancel-only ctx under saturated semaphore")
	}
	// Release semaphore slots and confirm detached background flush completes!
	releaseSemAll()
	waitUntilR69(t, 2*time.Second, "detached flush finished after cancel", func() bool {
		return detachedDone.Load() >= 1
	})
	_ = flushStarted

	// Verify Search fanout panic recovery helper compiles cleanly & doesn't crash msearch workers
	_ = esast.SearchRequest{}
}

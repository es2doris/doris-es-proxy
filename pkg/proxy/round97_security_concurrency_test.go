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
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound97_SecP01_APIKeyAndBearerLiveOwnerMetadata(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetAllowTestFixtureAuth(false)

	srv.mu.Lock()
	srv.securityUsers["alice"] = map[string]any{
		"username":  "alice",
		"roles":     []any{"reader"},
		"full_name": "Alice Live",
		"email":     "alice.live@example.com",
		"metadata":  map[string]any{"dept": "live_eng"},
		"enabled":   true,
	}
	srv.securityAPIKeys["k1"] = map[string]any{
		"id":       "k1",
		"name":     "alice-key",
		"username": "alice",
		"api_key":  "secret1",
		"metadata": map[string]any{"dept": "spoofed_by_apikey"},
	}
	tok := "bearer-live-tok-r97"
	srv.securitySessions["s1"] = map[string]any{
		"type":        "oauth2_token",
		"access_hash": sha256HexStrR67(tok),
		"expires_at":  time.Now().Add(time.Hour).UnixMilli(),
		"username":    "alice",
		"roles":       []any{"reader"},
		"full_name":   "Alice Stale",
		"email":       "stale@example.com",
		"metadata":    map[string]any{"dept": "stale_session"},
	}
	srv.mu.Unlock()

	apiKeyHdr := base64.StdEncoding.EncodeToString([]byte("k1:secret1"))
	reqKey := httptest.NewRequest(http.MethodGet, "/_security/_authenticate", nil)
	reqKey.Header.Set("Authorization", "ApiKey "+apiKeyHdr)
	pKey, ok, code, msg := srv.resolveDynamicPrincipalUnlockedR68(reqKey, "", "", "")
	if !ok || pKey == nil {
		t.Fatalf("ApiKey auth failed: code=%d msg=%s", code, msg)
	}
	if pKey.metadata["dept"] != "live_eng" {
		t.Fatalf("expected live owner metadata dept=live_eng, got %#v", pKey.metadata)
	}
	if pKey.fullName != "Alice Live" || pKey.email != "alice.live@example.com" {
		t.Fatalf("expected live owner fullName/email, got %q / %q", pKey.fullName, pKey.email)
	}
	if pKey.apiKeyMetadata["dept"] != "spoofed_by_apikey" {
		t.Fatalf("expected api key metadata preserved separately, got %#v", pKey.apiKeyMetadata)
	}

	reqTok := httptest.NewRequest(http.MethodGet, "/_security/_authenticate", nil)
	reqTok.Header.Set("Authorization", "Bearer "+tok)
	pTok, ok, code, msg := srv.resolveDynamicPrincipalUnlockedR68(reqTok, "", "", "")
	if !ok || pTok == nil {
		t.Fatalf("Bearer auth failed: code=%d msg=%s", code, msg)
	}
	if pTok.metadata["dept"] != "live_eng" || pTok.fullName != "Alice Live" || pTok.email != "alice.live@example.com" {
		t.Fatalf("expected live bearer user fields, got fn=%q em=%q meta=%#v", pTok.fullName, pTok.email, pTok.metadata)
	}
}

func TestRound97_SecP03_ConcurrentScrollAndTemplateLockOrder(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	// Seed legacy template metadata and exercise concurrent create/mapping check.
	st := getOrCreateServerStateR61CRUD(srv)
	st.mu.Lock()
	st.legacyTemplateHasMappings["tpl_r97"] = true
	st.legacyTemplateTypes["tpl_r97"] = "doc"
	st.mu.Unlock()
	srv.mu.Lock()
	srv.legacyTemplates["tpl_r97"] = esast.IndexTemplateRequest{IndexPatterns: []string{"r97_tpl_*"}}
	srv.mu.Unlock()

	hasMapSnap, typesSnap := srv.snapshotLegacyTemplateMetaR97()
	srv.mu.RLock()
	tn, hm := srv.matchingLegacyTemplateTypeWithSnapLockedR97("r97_tpl_1", hasMapSnap, typesSnap)
	srv.mu.RUnlock()
	if !hm || tn != "doc" {
		t.Fatalf("expected legacy template match (doc, true), got (%q, %v)", tn, hm)
	}

	// Create index and run concurrent scroll fetches against the same scroll_id under -race.
	putReq := httptest.NewRequest(http.MethodPut, "/r97_scroll_idx", strings.NewReader(`{"mappings":{"properties":{"k":{"type":"keyword"}}}}`))
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("create idx: %d %s", putRec.Code, putRec.Body.String())
	}
	for _, doc := range []string{`{"k":"a"}`, `{"k":"b"}`, `{"k":"c"}`} {
		r := httptest.NewRequest(http.MethodPost, "/r97_scroll_idx/_doc?refresh=true", strings.NewReader(doc))
		rc := httptest.NewRecorder()
		h.ServeHTTP(rc, r)
		if rc.Code != http.StatusCreated {
			t.Fatalf("index doc: %d %s", rc.Code, rc.Body.String())
		}
	}
	sReq := httptest.NewRequest(http.MethodPost, "/r97_scroll_idx/_search?scroll=1m", strings.NewReader(`{"size":1,"query":{"match_all":{}}}`))
	sRec := httptest.NewRecorder()
	h.ServeHTTP(sRec, sReq)
	if sRec.Code != http.StatusOK {
		t.Fatalf("init scroll: %d %s", sRec.Code, sRec.Body.String())
	}
	var sResp map[string]any
	if err := json.Unmarshal(sRec.Body.Bytes(), &sResp); err != nil {
		t.Fatalf("decode scroll resp: %v", err)
	}
	scrollID, _ := sResp["_scroll_id"].(string)
	if scrollID == "" {
		t.Fatalf("missing _scroll_id")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, _ := json.Marshal(map[string]any{"scroll": "1m", "scroll_id": scrollID})
			r := httptest.NewRequest(http.MethodPost, "/_search/scroll", bytes.NewReader(body))
			rc := httptest.NewRecorder()
			h.ServeHTTP(rc, r)
			if rc.Code != http.StatusOK {
				t.Errorf("concurrent scroll fetch got %d: %s", rc.Code, rc.Body.String())
			}
		}()
	}
	wg.Wait()
}

func TestRound97_SecP1_QueryCacheEpoch_AliasFilter_PublishHost_RBAC403(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	// Arch-P1-1: queryCache securityEpochFn wired in NewServer.
	if srv.queryCache == nil {
		t.Fatal("expected queryCache initialized")
	}
	srv.queryCache.mu.Lock()
	wired := srv.queryCache.securityEpochFn != nil
	srv.queryCache.mu.Unlock()
	if !wired {
		t.Fatal("expected queryCache.securityEpochFn wired in NewServer")
	}

	// Sec-P1-2: applyIndexAliasFilter combines instead of overwriting existing AliasFilter.
	req := &esast.SearchRequest{
		AliasFilter: &esast.Query{Term: map[string]esast.TermEntry{"tenant": {Value: "t1"}}},
	}
	out := applyIndexAliasFilter(req, &esast.Query{Term: map[string]esast.TermEntry{"region": {Value: "us"}}})
	if out.AliasFilter == nil || out.AliasFilter.Bool == nil || len(out.AliasFilter.Bool.Must) != 1 || len(out.AliasFilter.Bool.Filter) != 1 {
		t.Fatalf("expected combined AliasFilter bool(must+filter), got %+v", out.AliasFilter)
	}

	// Sec-P1-4: isValidPublishHostR97 and X-Forwarded-Host ignored.
	for _, bad := range []string{"", "a/b", "a\\b", "u@h", "h?x", "h#f", "a b", "a\r\nb"} {
		if isValidPublishHostR97(bad) {
			t.Fatalf("expected invalid publish host %q rejected", bad)
		}
	}
	rSpoof := httptest.NewRequest(http.MethodGet, "/_cluster/info", nil)
	rSpoof.Host = "real.example.com"
	rSpoof.TLS = &tls.ConnectionState{}
	rSpoof.Header.Set("X-Forwarded-Host", "evil.attacker.tld")
	rSpoof.Header.Set("X-Forwarded-Port", "99999")
	if got := resolveClusterHTTPPublishAddressRound63(rSpoof); got != "real.example.com:443" {
		t.Fatalf("expected spoofed X-Forwarded-Host and out-of-range port ignored, got %s", got)
	}

	// Sec-P1-3: unauthorized search against non-existent index returns 403, not 404.
	srv.mu.Lock()
	srv.securityRoles["logs_reader"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"logs-*"}, "privileges": []any{"read"}},
		},
	}
	srv.mu.Unlock()
	limitedReq := httptest.NewRequest(http.MethodPost, "/secret_missing/_search", strings.NewReader(`{"query":{"match_all":{}}}`))
	limitedReq.SetPathValue("index", "secret_missing")
	limitedReq = limitedReq.WithContext(reqWithSecurityPrincipalR72(limitedReq.Context(), &securityPrincipalR67{
		username: "bob",
		roles:    []string{"logs_reader"},
	}))
	rec := httptest.NewRecorder()
	srv.handleSearch(rec, limitedReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized missing index, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRound97_SecP2_ConnectorRedactionAndAsyncTTLExpiry(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	// Sec-P2-1: redactConnectorCopyR97 masks sensitive fields and `sensitive: true` config entries.
	rawConn := map[string]any{
		"id": "c1",
		"configuration": map[string]any{
			"api_key": "super-secret",
			"token_cfg": map[string]any{
				"sensitive": true,
				"value":     "tok-value-123",
			},
			"host": "https://example.com",
		},
	}
	red := redactConnectorCopyR97(rawConn)
	cfg := red["configuration"].(map[string]any)
	if cfg["api_key"] != "****" {
		t.Fatalf("expected api_key redacted, got %#v", cfg["api_key"])
	}
	tokCfg := cfg["token_cfg"].(map[string]any)
	if tokCfg["value"] != "****" {
		t.Fatalf("expected sensitive:true value redacted, got %#v", tokCfg["value"])
	}
	if cfg["host"] != "https://example.com" {
		t.Fatalf("expected non-sensitive host preserved, got %#v", cfg["host"])
	}

	// Sec-P2-2: expired `/_sql/async/*` and `/_eql/search/*` entries return 404 and are deleted.
	past := time.Now().Add(-time.Minute).UnixMilli()
	srv.mu.Lock()
	srv.sqlAsyncSearches["sql_exp_1"] = map[string]any{"id": "sql_exp_1", "__expiration_ms": past}
	srv.eqlSearches["eql_exp_1"] = map[string]any{"id": "eql_exp_1", "__expiration_ms": past}
	srv.mu.Unlock()

	h := srv.Handler()
	for _, path := range []string{"/_sql/async/sql_exp_1", "/_sql/async/status/sql_exp_1", "/_eql/search/eql_exp_1", "/_eql/search/status/eql_exp_1"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s expected 404 for expired entry, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	srv.mu.RLock()
	_, sqlLeft := srv.sqlAsyncSearches["sql_exp_1"]
	_, eqlLeft := srv.eqlSearches["eql_exp_1"]
	srv.mu.RUnlock()
	if sqlLeft || eqlLeft {
		t.Fatalf("expected expired async entries deleted (sqlLeft=%v eqlLeft=%v)", sqlLeft, eqlLeft)
	}
}

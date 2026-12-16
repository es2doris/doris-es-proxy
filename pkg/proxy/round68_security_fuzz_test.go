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
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzDynamicAuthRBACDLSFLSAndPBKDF2(f *testing.F) {
	f.Add("Basic "+base64.StdEncoding.EncodeToString([]byte("alice:AlicePass1!")), "", "/logs-1/_search", `{"query":{"match_all":{}}}`, "$pbkdf2-sha256$2$c2FsdA$rk0Mlv9rRtMtCt/5KPBt0CowP47zwlHf1uLYWpVHTEM", "AlicePass1!")
	f.Add("Basic "+base64.StdEncoding.EncodeToString([]byte("alice:AlicePass1!")), "secadmin", "/_security/user", ``, "$pbkdf2-sha256$1000001$c2FsdA$AAAA", "bad")
	f.Add("ApiKey "+base64.StdEncoding.EncodeToString([]byte("k_esc:sec")), "", "/_cluster/reroute", `{}`, "", "")
	f.Add("Bearer forged-service-tok", "", "/_unknown_internal", ``, "$pbkdf2-sha256$1$invalid$hash", "pw")

	s := NewServer("es_r68_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = s.Close(context.Background()) }()
	h := s.Handler()
	_, _ = doR68FuzzHTTP(h, http.MethodPut, "/logs-1", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"secret_msg":{"type":"keyword"},"public_msg":{"type":"keyword"}}}}`, nil)
	_, _ = doR68FuzzHTTP(h, http.MethodPut, "/secrets-1", `{"mappings":{"properties":{"flag":{"type":"keyword"}}}}`, nil)
	_, _ = doR68FuzzHTTP(h, http.MethodPut, "/logs-1/_doc/1?refresh=true", `{"tenant":"acme","secret_msg":"topsecret","public_msg":"hi"}`, nil)

	s.mu.Lock()
	s.securityRoles["alice_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []any{"logs-*"},
				"privileges":     []any{"read"},
				"query":          map[string]any{"term": map[string]any{"tenant": "acme"}},
				"field_security": map[string]any{"grant": []any{"public_*", "tenant"}, "except": []any{"secret_*"}},
			},
		},
	}
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []string{"alice_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AlicePass1!"),
	}
	s.securityAPIKeys["k_esc"] = map[string]any{
		"id":          "k_esc",
		"username":    "alice",
		"invalidated": false,
		"role_descriptors": map[string]any{
			"superuser": map[string]any{
				"cluster": []any{"all"},
				"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
			},
		},
		"__secret_sha256": sha256HexStrR67("sec"),
	}
	s.mu.Unlock()

	f.Fuzz(func(t *testing.T, authHdr, runAsHdr, path, body, pbkdf2Encoded, candidate string) {
		if len(authHdr) > 512 || len(runAsHdr) > 128 || len(path) > 256 || len(body) > 2048 || len(pbkdf2Encoded) > 256 || len(candidate) > 256 || strings.ContainsAny(path, "\r\n\x00?# ") {
			return
		}
		for i := 0; i < len(path); i++ {
			if path[i] <= 0x20 || path[i] >= 0x7f {
				return
			}
		}
		// 1. PBKDF2 parser/verifier must never panic on arbitrary encoded hashes.
		_ = verifyPBKDF2SHA256R67(pbkdf2Encoded, candidate)

		// 2. Enforce run_as & RBAC fail-closed invariants for alice / forged key.
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		probeReq, reqErr := http.NewRequest(http.MethodPost, "http://example.com"+path, nil)
		if reqErr != nil {
			return
		}
		path = probeReq.URL.RequestURI()
		hdr := map[string]string{}
		if authHdr != "" {
			hdr["Authorization"] = authHdr
		}
		if runAsHdr != "" {
			hdr["es-security-runas-user"] = runAsHdr
		}
		code, respRaw := doR68FuzzHTTP(h, http.MethodPost, path, body, hdr)
		secadminTok := base64.StdEncoding.EncodeToString([]byte("secadmin:AdminPass1!"))
		isSecAdmin := strings.Contains(authHdr, secadminTok)
		if strings.Contains(authHdr, "Basic ") && strings.TrimSpace(runAsHdr) == "secadmin" && !isSecAdmin {
			if code == http.StatusOK {
				t.Fatalf("alice escalated via run_as=secadmin on %s: %s", path, respRaw)
			}
		}
		if code == http.StatusOK && strings.Contains(respRaw, "topsecret") && !isSecAdmin && !strings.Contains(path, "topsecret") {
			// Ensure unauthenticated or alice/k_esc requests never leak FLS-denied secret_msg.
			if strings.HasPrefix(path, "/logs-1") || strings.HasPrefix(path, "/_search") {
				t.Fatalf("FLS leaked secret_msg on %s: %s", path, respRaw)
			}
		}
		if code == http.StatusOK && strings.HasPrefix(path, "/_security/user") && !strings.Contains(path, "_has_privileges") && !strings.Contains(path, "_privileges") && !isSecAdmin {
			t.Fatalf("non-admin accessed %s with 200 OK: %s", path, respRaw)
		}
		_ = json.Valid([]byte(respRaw))
	})
}

func FuzzInternalClusterRoutesParsers(f *testing.F) {
	f.Add("POST", "/_internal/desired_balance", `{}`)
	f.Add("PUT", "/_internal/desired_nodes/h1/1", `{"nodes":[{"id":"n1","name":"n1","ephemeral_id":"e1","transport_address":"127.0.0.1:9300","roles":["data"]}]}`)
	f.Add("GET", "/_internal/desired_nodes/_latest", ``)
	f.Add("POST", "/_internal/prevalidate_node_removal", `{"node_ids":["n1"]}`)

	s := NewServer("es_r68_int_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = s.Close(context.Background()) }()
	f.Fuzz(func(t *testing.T, method, path, body string) {
		if len(path) > 256 || len(body) > 4096 || strings.ContainsAny(path, "\r\n\x00?# ") {
			return
		}
		for i := 0; i < len(path); i++ {
			if path[i] <= 0x20 || path[i] >= 0x7f {
				return
			}
		}
		switch strings.ToUpper(strings.TrimSpace(method)) {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead:
			method = strings.ToUpper(strings.TrimSpace(method))
		default:
			method = http.MethodGet
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		_ = s.effectiveClusterESVersionNumber(nil)
		_, _, _, _, _, _ = parseAndNormalizeDesiredNodesBodyR67([]byte(body), "8.15.5")
		trimmed := strings.Trim(path, "/")
		segs := strings.Split(trimmed, "/")
		httpReq, reqErr := http.NewRequest(method, "http://example.com"+path, bytes.NewBufferString(body))
		if reqErr != nil {
			return
		}
		req := httptest.NewRequest(method, httpReq.URL.RequestURI(), bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		s.handleInternalAPI(rec, req, segs)
		s.internalClusterState.mu.RLock()
		if dn := s.internalClusterState.desiredNodes; dn != nil && len(dn.Versions) > 256 {
			s.internalClusterState.mu.RUnlock()
			t.Fatalf("desiredNodes.Versions exceeded 256 cap: %d", len(dn.Versions))
		}
		s.internalClusterState.mu.RUnlock()
	})
}

func FuzzRemoteReindexSSRFDialerAndWhitelist(f *testing.F) {
	f.Add("http://127.0.0.1:9200", "127.0.0.1:9200", "127.0.0.1:9200")
	f.Add("http://169.254.169.254:80", "169.254.169.254:80", "*")
	f.Add("https://[::ffff:10.0.0.1]:9200", "evil.example:9200", "evil.example:9200")
	f.Add("ftp://remote.example:9200", "remote.example:9200", "remote.example:9200")

	s := NewServer("es_r68_ssrf_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = s.Close(context.Background()) }()
	f.Fuzz(func(t *testing.T, hostURL, dialAddr, whitelist string) {
		if len(hostURL) > 512 || len(dialAddr) > 256 || len(whitelist) > 512 {
			return
		}
		st := getOrCreateServerStateR61CRUD(s)
		st.mu.Lock()
		st.testRemoteWhitelist = whitelist
		st.mu.Unlock()

		_, _, _ = s.validateReindexRemoteWhitelistRound60(map[string]any{"host": hostURL})

		s.setRemoteReindexLookupNetIPForTestRound62(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("169.254.169.254"),
				netip.MustParseAddr("::ffff:10.0.0.1"),
			}, nil
		})
		dialFn := s.buildRemoteReindexDialContextRound62(50 * time.Millisecond)
		conn, err := dialFn(context.Background(), "tcp", dialAddr)
		if conn != nil {
			_ = conn.Close()
			t.Fatalf("SSRF dialer unexpectedly connected to blocked/private IP for %q", dialAddr)
		}
		if err == nil {
			t.Fatalf("SSRF dialer returned nil error with nil conn for %q", dialAddr)
		}
		_ = isBlockedRemoteReindexIPRound62(netip.Addr{})
	})
}

func doR68FuzzHTTP(h http.Handler, method, path, body string, headers map[string]string) (int, string) {
	var rBody *bytes.Reader
	if body != "" {
		rBody = bytes.NewReader([]byte(body))
	} else {
		rBody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

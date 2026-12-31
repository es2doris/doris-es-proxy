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
	"sync"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r98DoReq(t *testing.T, srv *Server, method, path, body string, hdrs map[string]string) (int, map[string]any) {
	t.Helper()
	var rdr *bytes.Reader
	if body != "" {
		rdr = bytes.NewReader([]byte(body))
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec.Code, out
}

func TestRound98_ExecuteSearchFailClosedWithoutRequestWhenAuthConfigured(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	srv.SetAuth("admin", "secret", "")
	if st, _ := r98DoReq(t, srv, http.MethodPut, "/r98_auth_idx", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`, map[string]string{"Authorization": "Basic YWRtaW46c2VjcmV0"}); st != http.StatusOK {
		t.Fatalf("create index failed: %d", st)
	}

	_, st, errType, _ := srv.executeSearchRequest(context.Background(), "r98_auth_idx", &esast.SearchRequest{})
	if st != http.StatusForbidden || errType != "security_exception" {
		t.Fatalf("expected 403 security_exception without httpReq when auth configured, got %d %s", st, errType)
	}
}

func TestRound98_RedactIgnoredFieldsWithFLS(t *testing.T) {
	hm := map[string]any{
		"_index":               "r98_fls",
		"_source":              map[string]any{"public": "ok", "secret": "hide"},
		"_ignored":             []string{"public", "secret"},
		"ignored_field_values": map[string]any{"public": []any{"a"}, "secret": []any{"b"}},
	}
	rules := map[string]flsRuleR68{
		"r98_fls": {hasGrant: true, grants: []string{"*"}, excepts: []string{"secret"}},
	}
	redactHitMapWithFLSRulesR68(hm, []string{"r98_fls"}, rules, nil)
	ig, ok := hm["_ignored"].([]string)
	if !ok || len(ig) != 1 || ig[0] != "public" {
		t.Fatalf("expected _ignored=[public], got %#v", hm["_ignored"])
	}
	igv, ok := hm["ignored_field_values"].(map[string]any)
	if !ok || len(igv) != 1 || igv["public"] == nil {
		t.Fatalf("expected ignored_field_values={public:...}, got %#v", hm["ignored_field_values"])
	}

	// All ignored fields denied -> keys removed completely.
	hm2 := map[string]any{
		"_index":               "r98_fls",
		"_ignored":             []any{"secret"},
		"ignored_field_values": map[string]any{"secret": []any{"b"}},
	}
	redactHitMapWithFLSRulesR68(hm2, []string{"r98_fls"}, rules, nil)
	if _, exists := hm2["_ignored"]; exists {
		t.Fatalf("expected _ignored deleted when empty, got %#v", hm2["_ignored"])
	}
	if _, exists := hm2["ignored_field_values"]; exists {
		t.Fatalf("expected ignored_field_values deleted when empty, got %#v", hm2["ignored_field_values"])
	}
}

func TestRound98_SuggestResponseFLSRedaction(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	srv.mu.Lock()
	srv.securityUsers = map[string]map[string]any{
		"reader": {"password_hash": "x", "roles": []string{"reader_role"}, "enabled": true},
	}
	srv.securityRoles = map[string]map[string]any{
		"reader_role": {
			"indices": []any{
				map[string]any{
					"names":      []any{"r98_sug"},
					"privileges": []any{"read"},
					"field_security": map[string]any{
						"except": []any{"secret"},
					},
				},
			},
		},
	}
	srv.mu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/r98_sug/_search", nil)
	req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), &securityPrincipalR67{
		username: "reader",
		roles:    []string{"reader_role"},
	}))
	resp := map[string]any{
		"suggest": map[string]any{
			"my_sug": []any{
				map[string]any{
					"options": []any{
						map[string]any{
							"_index":  "r98_sug",
							"_source": map[string]any{"title": "hello", "secret": "topsecret"},
						},
					},
				},
			},
		},
	}
	srv.applyDynamicFLSOnResponseWithSortAndAggsR69(req, []string{"r98_sug"}, resp, nil, nil)
	opt := resp["suggest"].(map[string]any)["my_sug"].([]any)[0].(map[string]any)["options"].([]any)[0].(map[string]any)
	src := opt["_source"].(map[string]any)
	if src["title"] != "hello" {
		t.Fatalf("expected title preserved, got %#v", src)
	}
	if _, leaked := src["secret"]; leaked {
		t.Fatalf("expected secret redacted from suggest option _source, got %#v", src)
	}
}

func TestRound98_ValidateReindexRemoteRejectsUserQueryPathFragment(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	st := getOrCreateServerStateR61CRUD(srv)
	st.mu.Lock()
	st.testRemoteWhitelist = "remote.example.com:9200"
	st.mu.Unlock()

	cases := []string{
		"http://user:pass@remote.example.com:9200",
		"http://remote.example.com:9200?foo=bar",
		"http://remote.example.com:9200#frag",
		"http://remote.example.com:9200/extra/path",
	}
	for _, rawHost := range cases {
		code, errType, _ := srv.validateReindexRemoteWhitelistRound60(map[string]any{"host": rawHost})
		if code != http.StatusBadRequest || errType != "illegal_argument_exception" {
			t.Fatalf("expected 400 illegal_argument_exception for %q, got %d %s", rawHost, code, errType)
		}
	}
	if code, _, _ := srv.validateReindexRemoteWhitelistRound60(map[string]any{"host": "http://remote.example.com:9200/"}); code != 0 {
		t.Fatalf("expected valid host with trailing slash accepted, got %d", code)
	}
}

func TestRound98_ShadowStatsNoRace(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/_doris/shadow/stats", nil)
				srv.handleDorisShadowStats(rec, req)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				srv.shadowVerifier.mu.Lock()
				srv.shadowVerifier.totalQueries++
				srv.shadowVerifier.recentDiffs = append(srv.shadowVerifier.recentDiffs, ShadowDiffEntry{Index: "idx"})
				if len(srv.shadowVerifier.recentDiffs) > 10 {
					srv.shadowVerifier.recentDiffs = srv.shadowVerifier.recentDiffs[len(srv.shadowVerifier.recentDiffs)-10:]
				}
				srv.shadowVerifier.mu.Unlock()
			}
		}()
	}
	wg.Wait()
}

func TestRound98_FilteredAliasResizeIsolation(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	if st, _ := r98DoReq(t, srv, http.MethodPut, "/r98_src", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"val":{"type":"keyword"}}}}`, nil); st != http.StatusOK {
		t.Fatalf("create src: %d", st)
	}
	_, _ = r98DoReq(t, srv, http.MethodPut, "/r98_src/_doc/1?refresh=true", `{"tenant":"a","val":"keep"}`, nil)
	_, _ = r98DoReq(t, srv, http.MethodPut, "/r98_src/_doc/2?refresh=true", `{"tenant":"b","val":"hide"}`, nil)
	if st, _ := r98DoReq(t, srv, http.MethodPut, "/r98_src/_alias/r98_alias_a", `{"filter":{"term":{"tenant":"a"}}}`, nil); st != http.StatusOK {
		t.Fatalf("create filtered alias: %d", st)
	}
	if st, resp := r98DoReq(t, srv, http.MethodPost, "/r98_alias_a/_clone/r98_dst", `{}`, nil); st != http.StatusOK {
		t.Fatalf("clone via filtered alias failed: %d %#v", st, resp)
	}
	_, _ = r98DoReq(t, srv, http.MethodPost, "/r98_dst/_refresh", "", nil)
	st, resp := r98DoReq(t, srv, http.MethodPost, "/r98_dst/_search", `{}`, nil)
	if st != http.StatusOK {
		t.Fatalf("search dst: %d %#v", st, resp)
	}
	raw, _ := json.Marshal(resp)
	if !strings.Contains(string(raw), `"keep"`) || strings.Contains(string(raw), `"hide"`) {
		t.Fatalf("filtered alias clone leaked non-matching docs: %s", string(raw))
	}
}

func TestRound98_GrantAPIKeyChecksGrantPrincipalBeforeRunAs(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetAuth("elastic", "adminpw", "")

	srv.mu.Lock()
	srv.securityUsers = map[string]map[string]any{
		"lowpriv": {
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("lowpw"),
			"roles":             []string{"reader_only"},
			"enabled":           true,
		},
	}
	srv.securityRoles = map[string]map[string]any{
		"reader_only": {
			"cluster": []any{},
			"run_as":  []any{"elastic"},
		},
	}
	srv.mu.Unlock()

	body := `{"grant_type":"password","username":"lowpriv","password":"lowpw","run_as":"elastic","api_key":{"name":"escalated"}}`
	st, resp := r98DoReq(t, srv, http.MethodPost, "/_security/api_key/grant", body, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when grant principal lacks grant_api_key even with run_as=elastic, got %d %#v", st, resp)
	}
}

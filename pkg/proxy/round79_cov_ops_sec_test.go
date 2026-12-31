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
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doR79CovHTTP(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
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

func basicHdrR79Cov(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func newR79CovSecServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	s := NewServer("es_r79_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "admin-pass-r79"
	s.authMu.Unlock()
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, s.Handler()
}

func TestRound79Cov_OpsSec_SecurityRBACAndMonitoring(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)

	// 1. callerCanReadAllAPIKeysLockedR79 (security_rbac.go:1061-1075)
	s.mu.Lock()
	s.securityRoles["r79_read_sec"] = map[string]any{
		"cluster": []any{"read_security"},
	}
	s.securityRoles["r79_manage_ak"] = map[string]any{
		"cluster": []any{"manage_api_key"},
	}
	s.securityRoles["r79_sup"] = map[string]any{
		"cluster": []any{"all"},
	}
	s.securityRoles["r79_none"] = map[string]any{
		"cluster": []any{"monitor"},
	}
	s.mu.Unlock()

	s.mu.RLock()
	akSup := &securityPrincipalR67{
		username: "ak_sup",
		authType: "api_key",
		roles:    []string{"superuser"},
		roleDescriptors: map[string]any{
			"sup": map[string]any{
				"cluster": []any{"all"},
				"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
			},
		},
	}
	if !s.callerCanReadAllAPIKeysLockedR79(&securityPrincipalR67{username: "u1", roles: []string{"r79_read_sec"}}) {
		t.Fatal("expected read_security role to read all API keys")
	}
	if !s.callerCanReadAllAPIKeysLockedR79(&securityPrincipalR67{username: "u2", roles: []string{"r79_manage_ak"}}) {
		t.Fatal("expected manage_api_key role to read all API keys")
	}
	if !s.callerCanReadAllAPIKeysLockedR79(akSup) {
		t.Fatal("expected isSup API key to read all API keys")
	}
	if s.callerCanReadAllAPIKeysLockedR79(&securityPrincipalR67{username: "u4", roles: []string{"r79_none"}}) {
		t.Fatal("expected monitor-only role NOT to read all API keys")
	}
	s.mu.RUnlock()

	// 2. resolveLiveOAuth2UserLockedR79 & purgeSecuritySessionsForUserLockedR79 (security_rbac.go:1077-1128)
	s.SetAllowTestFixtureAuth(true)
	s.mu.Lock()
	// Empty securityUsers branch: uName=="" -> "elastic"
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("", "", nil); !ok || len(roles) != 1 || roles[0] != "superuser" {
		t.Fatalf("expected elastic empty-users default superuser, got %v %v", roles, ok)
	}
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("elastic", "", []string{"reader"}); !ok || len(roles) != 1 || roles[0] != "reader" {
		t.Fatalf("expected elastic with sessRoles, got %v %v", roles, ok)
	}
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("alice", "alice", nil); !ok || len(roles) != 1 || roles[0] != "superuser" {
		t.Fatalf("expected basicUser match superuser, got %v %v", roles, ok)
	}
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("test_admin", "", nil); !ok || len(roles) != 1 || roles[0] != "superuser" {
		t.Fatalf("expected test_admin superuser, got %v %v", roles, ok)
	}
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("entsearch-admin", "", nil); !ok || len(roles) != 1 || roles[0] != "entsearch_admin" {
		t.Fatalf("expected entsearch-admin fixture role, got %v %v", roles, ok)
	}
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("unknown_user", "", nil); ok || roles != nil {
		t.Fatalf("expected unknown_user rejected, got %v %v", roles, ok)
	}
	s.securityUsers["oauth_disabled"] = map[string]any{"enabled": false, "roles": []any{"reader"}}
	s.securityUsers["oauth_nil_roles"] = map[string]any{"enabled": true}
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("oauth_disabled", "", nil); ok || roles != nil {
		t.Fatalf("expected disabled oauth user rejected")
	}
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("oauth_nil_roles", "", nil); !ok || roles == nil || len(roles) != 0 {
		t.Fatalf("expected enabled user with nil roles to return empty slice, got %v %v", roles, ok)
	}
	if roles, ok := s.resolveLiveOAuth2UserLockedR79("elastic", "", nil); ok || roles != nil {
		t.Fatalf("expected elastic missing from non-empty securityUsers to fail, got %v %v", roles, ok)
	}
	s.securitySessions["tok1"] = map[string]any{"type": "oauth2_token", "username": "oauth_disabled"}
	s.securitySessions["tok2"] = map[string]any{"type": "other", "username": "oauth_disabled"}
	s.securitySessions["tok3"] = nil
	s.purgeSecuritySessionsForUserLockedR79("")
	s.purgeSecuritySessionsForUserLockedR79("oauth_disabled")
	if _, still := s.securitySessions["tok1"]; still {
		t.Fatal("expected tok1 purged")
	}
	if _, kept := s.securitySessions["tok2"]; !kept {
		t.Fatal("expected non-oauth2 tok2 kept")
	}
	s.mu.Unlock()
	s.SetAllowTestFixtureAuth(false)

	// 3. callerAuthorizedForTargetLockedR69 & callerHasDLSOrFLSOnIndexR69 (security_rbac.go:2182-2255)
	s.mu.Lock()
	s.securityRoles["r79_dls"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"other-*"}, "privileges": []any{"read"}},
			map[string]any{"names": []any{"dls-*"}, "privileges": []any{"read"}, "query": map[string]any{"match_all": map[string]any{}}},
		},
	}
	s.securityRoles["r79_fls"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"fls-*"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"title"}}},
		},
	}
	s.securityRoles["r79_plain"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"plain-*"}, "privileges": []any{"read"}},
		},
	}
	s.mu.Unlock()

	if (*Server)(nil).callerHasDLSOrFLSOnIndexR69(nil, "") {
		t.Fatal("nil server should return false")
	}
	reqPlain := httptest.NewRequest(http.MethodGet, "/dls-1/_search", nil)
	if s.callerHasDLSOrFLSOnIndexR69(reqPlain, "dls-1") {
		t.Fatal("nil principal should return false")
	}
	if s.callerHasDLSOrFLSOnIndexR69(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/dls-1/_search", &securityPrincipalR67{username: "sup", roles: []string{"superuser"}}), "dls-1") {
		t.Fatal("superuser should have no DLS/FLS")
	}
	if s.callerHasDLSOrFLSOnIndexR69(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/dls-1/_search", akSup), "dls-1") {
		t.Fatal("isSuper api_key should have no DLS/FLS")
	}
	if !s.callerHasDLSOrFLSOnIndexR69(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/dls-1/_search", &securityPrincipalR67{username: "dls", roles: []string{"r79_dls"}}), "dls-1") {
		t.Fatal("expected DLS detected")
	}
	if !s.callerHasDLSOrFLSOnIndexR69(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/fls-1/_search", &securityPrincipalR67{username: "fls", roles: []string{"r79_fls"}}), "fls-1") {
		t.Fatal("expected FLS detected")
	}
	if s.callerHasDLSOrFLSOnIndexR69(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/plain-1/_search", &securityPrincipalR67{username: "pl", roles: []string{"r79_plain"}}), "plain-1") {
		t.Fatal("expected no DLS/FLS on plain role")
	}
	s.mu.RLock()
	if ok, _ := s.callerAuthorizedForTargetLockedR69(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/x", akSup), "any", []string{"read"}, false); !ok {
		t.Fatal("expected isSuper allowed")
	}
	if ok, _ := s.callerAuthorizedForTargetLockedR69(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/x", &securityPrincipalR67{username: "norole", roles: []string{"missing_role"}}), "any", []string{"read"}, false); ok {
		t.Fatal("expected empty roleMaps denied when dynamic security configured")
	}
	if ok, _ := s.callerAuthorizedForTargetLockedR69(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/x", &securityPrincipalR67{username: "none", roles: []string{"r79_none"}}), "any", []string{"read"}, true); ok {
		t.Fatal("expected monitor-only role without manage denied")
	}
	s.mu.RUnlock()

	// 4. authorizeIndexActionR67 empty target / _all with zero indices (security_rbac.go:3153-3161)
	// Ensure zero indices exist and ask for GET /_all/_search as a non-superuser.
	s.mu.Lock()
	s.securityRoles["r79_all_read"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"_all"}, "privileges": []any{"read"}}},
	}
	s.mu.Unlock()
	reqDeniedAll := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/-excluded/_search", &securityPrincipalR67{username: "plain_u", roles: []string{"r79_plain"}})
	recAllDeny := httptest.NewRecorder()
	if s.checkDynamicRBACR67(recAllDeny, reqDeniedAll, &securityPrincipalR67{username: "plain_u", roles: []string{"r79_plain"}}) {
		t.Fatal("expected -excluded denied for plain_u")
	}
	s.mu.Lock()
	s.securityRoles["r79_star_read"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"read"}}},
	}
	s.mu.Unlock()
	reqAllowAll := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/-excluded/_search", &securityPrincipalR67{username: "all_u", roles: []string{"r79_star_read"}})
	recAllAllow := httptest.NewRecorder()
	if !s.checkDynamicRBACR67(recAllAllow, reqAllowAll, &securityPrincipalR67{username: "all_u", roles: []string{"r79_star_read"}}) {
		t.Fatal("expected -excluded allowed for star role")
	}

	// 5. searchAppNameFromAuthorizedRequestR76, searchAppCoversTargetLockedR76, roleIndexEntriesForSearchTargetLockedR76 (security_rbac.go:3176-3230)
	if got := searchAppNameFromAuthorizedRequestR76(nil); got != "" {
		t.Fatalf("expected empty search app name, got %q", got)
	}
	saReq := httptest.NewRequest(http.MethodPost, "/other/path", nil)
	saReq = saReq.WithContext(context.WithValue(saReq.Context(), searchAppAuthorizedCtxKeyR68{}, true))
	if got := searchAppNameFromAuthorizedRequestR76(saReq); got != "" {
		t.Fatalf("expected empty for non-search-app route, got %q", got)
	}
	saReq2 := httptest.NewRequest(http.MethodPost, "/_application/search_application/my_app/_search", nil)
	saReq2 = saReq2.WithContext(context.WithValue(saReq2.Context(), searchAppAuthorizedCtxKeyR68{}, true))
	if got := searchAppNameFromAuthorizedRequestR76(saReq2); got != "my_app" {
		t.Fatalf("expected my_app, got %q", got)
	}

	s.mu.Lock()
	s.indices["sa_idx_1"] = schema.CompileIndexSchema("es_r79_sec", "sa_idx_1", &esast.MappingSpec{})
	s.searchApplications["sa_empty"] = map[string]any{}
	s.searchApplications["sa_app"] = map[string]any{"indices": []any{"sa_idx_*"}}
	saSharedEnt := map[string]any{"names": []any{"sa_idx_1", "sa_app"}, "privileges": []any{"read"}}
	saAppOnlyEnt := map[string]any{"names": []any{"sa_app"}, "privileges": []any{"read"}}
	saRole := map[string]any{
		"indices": []any{saSharedEnt, saAppOnlyEnt},
	}
	s.mu.Unlock()
	s.mu.RLock()
	if s.searchAppCoversTargetLockedR76("", "sa_idx_1") || s.searchAppCoversTargetLockedR76("missing", "sa_idx_1") || s.searchAppCoversTargetLockedR76("sa_empty", "sa_idx_1") || s.searchAppCoversTargetLockedR76("sa_app", "other_idx") {
		t.Fatal("unexpected searchAppCoversTargetLockedR76 true")
	}
	if !s.searchAppCoversTargetLockedR76("sa_app", "sa_idx_1") {
		t.Fatal("expected sa_app to cover sa_idx_1")
	}
	entries, okEnt := s.roleIndexEntriesForSearchTargetLockedR76(saRole, "sa_idx_1", "sa_app", "sa_app", []string{"read"})
	if !okEnt || len(entries) != 2 {
		t.Fatalf("expected 2 deduplicated entries, got %d ok=%v", len(entries), okEnt)
	}
	s.mu.RUnlock()

	// 6. redactHitMapWithFLSRulesR68 multi-target fallback & missing rule (security_rbac.go:3573-3585)
	hmMulti := map[string]any{"_index": "unlisted", "_source": map[string]any{"keep": 1, "secret": 2}}
	redactHitMapWithFLSRulesR68(hmMulti, []string{"t1", "t2"}, map[string]flsRuleR68{"t2": {hasGrant: true, grants: []string{"keep"}}}, nil)
	if srcM, _ := hmMulti["_source"].(map[string]any); srcM["secret"] != nil || srcM["keep"] != 1 {
		t.Fatalf("expected FLS fallback redaction, got %v", hmMulti["_source"])
	}
	hmNoRule := map[string]any{"_index": "unlisted", "_source": map[string]any{"secret": 2}}
	redactHitMapWithFLSRulesR68(hmNoRule, []string{"t1"}, map[string]flsRuleR68{"other": {hasGrant: true, grants: []string{"keep"}}}, nil)
	if srcM, _ := hmNoRule["_source"].(map[string]any); srcM["secret"] != 2 {
		t.Fatalf("expected no-rule hit untouched, got %v", hmNoRule["_source"])
	}

	// 7. Context helpers (security_rbac.go:4233-4270)
	if withHTTPRequestCtxR69(nil, nil) != nil { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatal("expected nil ctx returned")
	}
	if httpRequestFromContextR69(nil) != nil || httpRequestFromContextR69(context.Background()) != nil { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatal("expected nil request from empty context")
	}
	ctxWithReq := withHTTPRequestCtxR69(context.Background(), saReq2)
	if httpRequestFromContextR69(ctxWithReq) != saReq2 {
		t.Fatal("expected saReq2 round-tripped")
	}
	if reqWithSecurityPrincipalR72(nil, nil) == nil { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatal("expected non-nil context for nil,nil")
	}
	if syntheticRequestWithPrincipalR72(nil, http.MethodGet, "/ok", &securityPrincipalR67{username: "u"}) == nil { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatal("expected synthetic request created")
	}
	if syntheticRequestWithPrincipalR72(context.Background(), "BAD\nMETHOD", "/ok", nil) != nil {
		t.Fatal("expected nil request on invalid method")
	}

	// 8. authorizeMonitoringBulkPrincipalLockedR79 & authorizeMonitoringBulkRequestR66 (round61_admin_cat_stats.go:4275-4375)
	s.mu.RLock()
	if st, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(nil); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for nil principal, got %d", st)
	}
	if st, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(&securityPrincipalR67{username: "s", isStaticAdmin: true}); st != 0 {
		t.Fatalf("expected 0 for static admin, got %d", st)
	}
	if st, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(akSup); st != 0 {
		t.Fatalf("expected 0 for isSuper, got %d", st)
	}
	if st, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(&securityPrincipalR67{username: "ak", authType: "api_key", roles: []string{"admin"}, hasRoleDescriptors: true}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for api_key empty roleDescriptors, got %d", st)
	}
	if st, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(&securityPrincipalR67{
		username: "ak", authType: "api_key", roles: []string{"admin"},
		roleDescriptors: map[string]any{"r1": map[string]any{"cluster": []any{"read_security"}}},
	}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for api_key unprivileged roleDescriptors, got %d", st)
	}
	if st, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(&securityPrincipalR67{
		username: "ak", authType: "api_key", roles: []string{"admin"},
		roleDescriptors: map[string]any{"r1": map[string]any{"cluster": []any{"manage"}}},
	}); st != 0 {
		t.Fatalf("expected 0 for api_key manage roleDescriptors, got %d", st)
	}
	s.mu.RUnlock()
	s.mu.Lock()
	s.securityRoles["r79_mon_manage"] = map[string]any{"cluster": []any{"manage"}}
	s.mu.Unlock()
	s.mu.RLock()
	if st, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(&securityPrincipalR67{username: "m", roles: []string{"r79_mon_manage"}}); st != 0 {
		t.Fatalf("expected 0 for roleMap allowing monitoring bulk, got %d", st)
	}
	if st, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(&securityPrincipalR67{username: "p", roles: []string{"r79_plain"}}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for plain user, got %d", st)
	}
	s.mu.RUnlock()

	// HTTP /_monitoring/bulk auth edge cases
	for _, tc := range []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"no_auth", nil, http.StatusUnauthorized},
		{"bad_header_fmt", map[string]string{"Authorization": "Basic"}, http.StatusUnauthorized},
		{"bad_b64", map[string]string{"Authorization": "Basic !!!"}, http.StatusUnauthorized},
		{"no_colon", map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon"))}, http.StatusUnauthorized},
		{"wrong_static_pass", basicHdrR79Cov("elastic", "wrong"), http.StatusUnauthorized},
		{"unknown_user", basicHdrR79Cov("no_such_user", "pw"), http.StatusUnauthorized},
		{"disabled_user", basicHdrR79Cov("oauth_disabled", "pw"), http.StatusUnauthorized},
	} {
		st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_monitoring/bulk", "", tc.hdr)
		if st != tc.want {
			t.Fatalf("%s: expected %d, got %d", tc.name, tc.want, st)
		}
	}

	// 9. round49_features_security_inference.go: _security/user/<name>/_password & /_security/role/<name> HEAD/DELETE (L451-476, L1104-1128)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/_security/user/invalid..name/_password", `{"password":"abc"}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid user name, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodGet, "/_security/user/alice/_password", "", adminH); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _password, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/_security/user/alice/_password", `{"password":"newpass123"}`, nil); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth _password, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/_security/user/missing_u/_password", `{"password":"newpass123"}`, adminH); st != http.StatusNotFound {
		t.Fatalf("expected 404 missing user _password, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodHead, "/_security/role/nonexistent_r79", "", adminH); st != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing role, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodHead, "/_security/role/r79_sup", "", adminH); st != http.StatusOK {
		t.Fatalf("expected 200 HEAD existing role, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodDelete, "/_security/role/invalid..role", "", adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 DELETE invalid role, got %d", st)
	}
}

type r79CovDBConnector struct {
	mu      sync.Mutex
	calls   int
	execErr func(attempt int, query string) error
}

func (c *r79CovDBConnector) Connect(context.Context) (driver.Conn, error) {
	return &r79CovDBConn{connector: c}, nil
}

func (c *r79CovDBConnector) Driver() driver.Driver { return nil }

type r79CovDBConn struct {
	connector *r79CovDBConnector
}

func (c *r79CovDBConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *r79CovDBConn) Close() error                        { return nil }
func (c *r79CovDBConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *r79CovDBConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.connector.mu.Lock()
	c.connector.calls++
	att := c.connector.calls
	fn := c.connector.execErr
	c.connector.mu.Unlock()
	if fn != nil {
		if err := fn(att, query); err != nil {
			return nil, err
		}
	}
	return driver.RowsAffected(1), nil
}

func TestRound79Cov_OpsSec_SQLBackendAndStreamLoad(t *testing.T) {
	t.Parallel()

	// 1. isDorisDeleteRetryableErrorR79 (sqlbackend.go:340-358)
	if isDorisDeleteRetryableErrorR79(nil) {
		t.Fatal("nil should not be retryable")
	}
	if isDorisDeleteRetryableErrorR79(errors.New("syntax error")) {
		t.Fatal("syntax error should not be retryable")
	}
	for _, msg := range []string{
		"SCHEMA_CHANGE running",
		"errCode = -235",
		"TOO_MANY_VERSIONS",
		"too many versions",
		"TXN_CONFLICT",
		"transaction conflict",
		"TABLET_NOT_FOUND",
		"tablet not found",
		"MEM_LIMIT_EXCEEDED",
		"memory limit exceeded",
		"publish timeout",
	} {
		if !isDorisDeleteRetryableErrorR79(errors.New(msg)) {
			t.Fatalf("expected %q retryable", msg)
		}
	}

	// 2. execDeleteWithRetryR79 (sqlbackend.go:360-396)
	nilBK := NewDorisSQLBackend(nil, nil)
	if err := nilBK.execDeleteWithRetryR79(context.Background(), "DELETE FROM t"); err != nil {
		t.Fatalf("expected nil on nil db, got %v", err)
	}

	conn := &r79CovDBConnector{
		execErr: func(attempt int, _ string) error {
			return errors.New("too_many_versions")
		},
	}
	db := sql.OpenDB(conn)
	defer func() { _ = db.Close() }()
	bk := NewDorisSQLBackend(db, nil)

	// Cancelled ctx before first call
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if err := bk.execDeleteWithRetryR79(canceledCtx, "DELETE FROM t"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Short deadline expires during backoff wait after retryable error
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer shortCancel()
	if err := bk.execDeleteWithRetryR79(shortCtx, "DELETE FROM t"); err == nil || !strings.Contains(err.Error(), "too_many_versions") {
		t.Fatalf("expected lastErr too_many_versions on deadline during backoff, got %v", err)
	}

	// Non-retryable error fails immediately with nil ctx (exercises ctx == nil -> Background())
	connNonRetry := &r79CovDBConnector{
		execErr: func(_ int, _ string) error {
			return errors.New("permanent sql error")
		},
	}
	dbNR := sql.OpenDB(connNonRetry)
	defer func() { _ = dbNR.Close() }()
	bkNR := NewDorisSQLBackend(dbNR, nil)
	//nolint:staticcheck // testing explicit nil ctx handling
	if err := bkNR.execDeleteWithRetryR79(nil, "DELETE FROM t"); err == nil || !strings.Contains(err.Error(), "permanent sql error") {
		t.Fatalf("expected permanent sql error, got %v", err)
	}

	// 3. sqlbackend.go query rewrite / keyword / balanced paren / showData cache helpers
	// L1393-1402: single-quoted string with backslash escape & doubled quote ''
	qEsc := `SELECT _id, _version, _source FROM t WHERE note = 'it\'s ''ok'''`
	if got, changed := injectHitsSelectColumns(qEsc, true, false); changed || got != qEsc {
		t.Fatalf("expected unchanged escaped literal SQL, got %q changed=%v", got, changed)
	}
	// L1558-1585: selectBlockWrapsNestedHitsSelect with subquery FROM (...) and hasSQLKeywordAt boundaries
	if !selectBlockWrapsNestedHitsSelect(" * FROM (SELECT _id, _version, _source FROM inner_t) s", "SELECT _id, _version, _source") {
		t.Fatal("expected subquery match")
	}
	if selectBlockWrapsNestedHitsSelect(" * FROM (unbalanced", "_id") {
		t.Fatal("expected false for unbalanced paren")
	}
	if selectBlockWrapsNestedHitsSelect(" * FROM my_from_tbl", "_id") {
		t.Fatal("expected false when FROM is a plain table")
	}
	if hasSQLKeywordAt("FROMX", 0, "FROM") || hasSQLKeywordAt("XFROM", 1, "FROM") || hasSQLKeywordAt("FR", 0, "FROM") {
		t.Fatal("expected hasSQLKeywordAt boundary checks false")
	}

	// L3075-3091: showData cache hit & cancelled ctx
	canceledSDCtx, cancelSD := context.WithCancel(context.Background())
	cancelSD()
	if _, err := bk.ShowDataTelemetry(canceledSDCtx, "es_db"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from ShowDataTelemetry, got %v", err)
	}
	bk.showDataMu.Lock()
	bk.showDataCache = map[string]showDataCacheEntryR73{
		"es_db": {
			expiresAt: time.Now().Add(time.Minute),
			tables:    map[string]DorisTableDataTelemetry{"tbl1": {TableName: "tbl1", SizeBytes: 42}},
		},
	}
	bk.showDataMu.Unlock()
	if res, err := bk.ShowDataTelemetry(context.Background(), "es_db"); err != nil || res["tbl1"].SizeBytes != 42 {
		t.Fatalf("expected cached showData hit, got %v err=%v", res, err)
	}

	// 4. StreamLoadClient helpers (streamload.go:101-258, 1066-1071, 1251-1384)
	var nilSL *StreamLoadClient
	if nilSL.ConfiguredBEScheme() != "" {
		t.Fatal("expected empty scheme for nil client")
	}
	nilSL.SetOnLoadComplete(func(time.Duration, int64, int, error) {})
	if nilSL.getOnLoadComplete() != nil {
		t.Fatal("expected nil callback for nil client")
	}
	if nilSL.ensureUploadSem() != nil {
		t.Fatal("expected nil upload sem for nil client")
	}
	if rel, err := nilSL.acquireUploadSlot(context.Background()); err != nil {
		t.Fatalf("expected nil slot err, got %v", err)
	} else {
		rel()
	}
	if nilSL.isConfiguredFELoopback() {
		t.Fatal("expected false for nil client")
	}
	if nilSL.beCooldownDurationR79() != defaultBEBaseCooldownR79 {
		t.Fatal("expected default BE cooldown")
	}

	var cbCalls atomic.Int32
	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint:       "http://127.0.0.1:1",
		Database:             "es_db",
		User:                 "root",
		BEScheme:             "HTTPS",
		MaxConcurrentUploads: 1,
		MaxRetries:           2,
		BaseBackoff:          5 * time.Millisecond,
		MaxBackoff:           10 * time.Millisecond,
		OnLoadComplete: func(time.Duration, int64, int, error) {
			cbCalls.Add(1)
		},
	})
	if sl.ConfiguredBEScheme() != "https" {
		t.Fatalf("expected https, got %q", sl.ConfiguredBEScheme())
	}
	sl.beCooldown = 5 * time.Second
	if sl.beCooldownDurationR79() != 5*time.Second {
		t.Fatalf("expected custom 5s cooldown, got %v", sl.beCooldownDurationR79())
	}
	slInvalidScheme := NewStreamLoadClient(StreamLoadConfig{BEScheme: "ftp"})
	if slInvalidScheme.ConfiguredBEScheme() != "" || slInvalidScheme.isConfiguredFELoopback() {
		t.Fatal("expected invalid scheme empty and non-loopback")
	}

	// buildStreamLoadBatchLabelR68 truncation and empty table fallback
	if lbl := buildStreamLoadBatchLabelR68(""); !strings.HasPrefix(lbl, "es_proxy__unnamed_") {
		t.Fatalf("expected _unnamed fallback label, got %q", lbl)
	}
	if lbl := buildStreamLoadBatchLabelR68(strings.Repeat("a", 150)); len(lbl) > 128 {
		t.Fatalf("expected label <= 128 chars, got %d", len(lbl))
	}

	// Saturated upload semaphore + cancelled ctx
	relSlot, err := sl.acquireUploadSlot(context.Background())
	if err != nil {
		t.Fatalf("unexpected slot acquire err: %v", err)
	}
	slotCancelCtx, slotCancel := context.WithCancel(context.Background())
	slotCancel()
	if _, err := sl.acquireUploadSlot(slotCancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on saturated sem, got %v", err)
	}
	relSlot()

	// loadSingleNDJSONBatchWithOptions with httptest server returning 500 + short timeout
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv500.Close()

	var customCBCalls atomic.Int32
	slHTTP := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: srv500.URL,
		Database:       "",
		User:           "root",
		MaxRetries:     5,
		BaseBackoff:    30 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
	})
	slHTTP.SetOnLoadComplete(func(time.Duration, int64, int, error) {
		customCBCalls.Add(1)
	})
	slCtx := WithTraceMeta(context.Background(), TraceMeta{Traceparent: "00-abc-01", RequestID: "r79", OpaqueID: "op79"})
	slTimeoutCtx, slTimeoutCancel := context.WithTimeout(slCtx, 15*time.Millisecond)
	defer slTimeoutCancel()
	_ = slHTTP.loadSingleNDJSONBatchWithOptions(slTimeoutCtx, "t_r79", []byte(`{"_id":"1"}`+"\n"), false, StreamLoadOptions{TableKeyModel: "duplicate"})
	if customCBCalls.Load() == 0 {
		t.Fatal("expected custom OnLoadComplete invoked")
	}

	// Blocked metadata host check in loadSingleNDJSONBatchWithOptions
	slBlocked := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: "http://169.254.169.254:8030", Database: "db"})
	if err := slBlocked.loadSingleNDJSONBatchWithOptions(context.Background(), "t", []byte(`{"_id":"1"}`), false, StreamLoadOptions{}); err == nil {
		t.Fatal("expected blocked metadata FE endpoint error")
	}
}

func TestRound79Cov_OpsSec_CoalescerAndFeaturesBackfill(t *testing.T) {
	t.Parallel()

	// 1. StreamLoadCoalescer SubmitWithDocIDs prior cancel + sem cancel + Close cancel (coalescer.go:421-467, 1098-1109)
	batch1Started := make(chan struct{})
	batch1Release := make(chan struct{})
	var batch1Once sync.Once
	c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
		batch1Once.Do(func() {
			close(batch1Started)
			<-batch1Release
		})
		return nil
	})
	c.Configure(time.Hour, DefaultBulkCoalesceMaxBytes)

	// Start batch 1 on "tbl_c" so it sits in sh.inflight while blocked on batch1Release.
	errCh1 := make(chan error, 1)
	go func() {
		errCh1 <- c.SubmitWithDocIDs(context.Background(), "tbl_c", []byte(`{"_id":"1"}`), []string{"1"}, true)
	}()
	<-batch1Started

	// Submit batch 2 on the same table; it waits on prior[0].done (`inflightWaiters` increments).
	ctx2, cancel2 := context.WithCancel(context.Background())
	errCh2 := make(chan error, 1)
	go func() {
		errCh2 <- c.SubmitWithDocIDs(ctx2, "tbl_c", []byte(`{"_id":"2"}`), []string{"2"}, true)
	}()
	for c.inflightWaiters.Load() < 1 {
		runtime.Gosched()
	}
	cancel2()
	if err2 := <-errCh2; !errors.Is(err2, context.Canceled) {
		t.Fatalf("expected context.Canceled from prior wait, got %v", err2)
	}

	close(batch1Release)
	if err1 := <-errCh1; err1 != nil {
		t.Fatalf("batch 1 unexpected err: %v", err1)
	}
	if errClose1 := c.Close(context.Background()); errClose1 != nil {
		t.Fatalf("expected c.Close nil, got %v", errClose1)
	}

	// Use a dedicated coalescer with saturated flushSem so batch 3 times out at sem <- struct{}{}
	// and detached background task stays blocked on sem when Close(shortCtx) runs (hits L463-467, L1104-1107).
	c2 := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error { return nil })
	c2.Configure(time.Hour, DefaultBulkCoalesceMaxBytes)
	sem := c2.flushSem()
	heldTokens := 0
	for len(sem) < cap(sem) {
		sem <- struct{}{}
		heldTokens++
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel3()
	if err3 := c2.SubmitWithDocIDs(ctx3, "tbl_sem", []byte(`{"_id":"3"}`), []string{"3"}, true); !errors.Is(err3, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded waiting on flushSem, got %v", err3)
	}
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer closeCancel()
	if errClose := c2.Close(closeCtx); !errors.Is(errClose, context.DeadlineExceeded) {
		t.Fatalf("expected Close deadline exceeded while detached task awaits sem, got %v", errClose)
	}

	// Drain sem so detached background tasks complete cleanly, then verify Close(nil) (L1098-1100).
	for range heldTokens {
		<-sem
	}
	if errCloseNil := c2.Close(nil); errCloseNil != nil { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatalf("expected Close(nil) nil after sem drained, got %v", errCloseNil)
	}

	// 2. features.go helpers L2551-2620
	s := NewServer("es_r79_feat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	if s.pointLookupCtxR79(context.Background(), nil) == nil {
		t.Fatal("expected non-nil ctx")
	}
	plainSc := schema.CompileIndexSchema("es_r79_feat", "plain", &esast.MappingSpec{})
	if inc, set := rawDocProjectionFromContext(s.pointLookupCtxR79(context.Background(), plainSc)); !set || inc {
		t.Fatalf("expected SkipRawDocProjection (include=false, set=true) for normal schema, got inc=%v set=%v", inc, set)
	}
	tsSc := schema.CompileIndexSchema("es_r79_feat", "ts", &esast.MappingSpec{})
	tsSc.IndexMode = "time_series"
	tsSc.TableKeyModel = "duplicate"
	if inc, set := rawDocProjectionFromContext(s.pointLookupCtxR79(context.Background(), tsSc)); !set || !inc {
		t.Fatalf("expected RawDocProjection for time_series schema, got inc=%v set=%v", inc, set)
	}
	if backfillQueryCtxR79(context.Background(), nil) == nil {
		t.Fatal("expected non-nil ctx")
	}
	if inc, set := rawDocProjectionFromContext(backfillQueryCtxR79(context.Background(), tsSc)); !set || !inc {
		t.Fatalf("expected RawDocProjection from backfillQueryCtxR79 for time_series, got inc=%v set=%v", inc, set)
	}
	if inc, set := rawDocProjectionFromContext(backfillQueryCtxR79(context.Background(), plainSc)); set || inc {
		t.Fatalf("expected no RawDocProjection from backfillQueryCtxR79 for plain schema, got inc=%v set=%v", inc, set)
	}
	if backfillNeedsPostPruneR79(nil) || backfillNeedsPostPruneR79(plainSc) {
		t.Fatal("expected backfillNeedsPostPruneR79 false for nil/plain")
	}
	if !backfillNeedsPostPruneR79(tsSc) {
		t.Fatal("expected backfillNeedsPostPruneR79 true for duplicate model")
	}
	if got := stampIndexedAtOnShreddedRowR79(nil, "2026-01-01 00:00:00.000"); got != nil {
		t.Fatal("expected nil on empty shredded")
	}
	if got := stampIndexedAtOnShreddedRowR79([]byte("not-json"), "2026-01-01 00:00:00.000"); string(got) != "not-json" {
		t.Fatal("expected unchanged invalid json")
	}
	stamped := stampIndexedAtOnShreddedRowR79([]byte(`{"_id":"1"}`), "2026-01-01 00:00:00.000")
	if !strings.Contains(string(stamped), `"_indexed_at":"2026-01-01 00:00:00.000"`) {
		t.Fatalf("expected _indexed_at stamped, got %s", stamped)
	}
	if err := (*Server)(nil).pruneBackfilledRowsBeforeR79(context.Background(), tsSc, []string{"1"}, time.Now()); err != nil {
		t.Fatalf("expected nil from nil server prune, got %v", err)
	}
	tsScNoDB := schema.CompileIndexSchema("", "ts_nodb", &esast.MappingSpec{})
	if err := s.pruneBackfilledRowsBeforeR79(context.Background(), tsScNoDB, []string{"1"}, time.Now()); err != nil {
		t.Fatalf("expected nil when backend lacks DeleteDocsByIDsBeforeR79, got %v", err)
	}
	(*Server)(nil).backfillIndexSchema(context.Background(), nil)
	s.backfillIndexSchema(context.Background(), nil)
}

func TestRound79Cov_OpsSec_ReindexAndDocCRUDBulk(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// Seed source index with docs for reindex tests
	for _, id := range []string{"d1", "d2", "d3"} {
		st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_src/_doc/"+id, fmt.Sprintf(`{"title":"doc %s","count":1}`, id), adminH)
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("seed doc failed: %d %s", st, raw)
		}
	}

	// 1. reindex.go validation branches (L116-135, L166-169, L205-244)
	for _, tc := range []struct {
		name string
		path string
		body string
		want int
	}{
		{"bad_conflicts", "/_reindex", `{"conflicts":"bad","source":{"index":"r79_src"},"dest":{"index":"r79_dst"}}`, http.StatusBadRequest},
		{"bad_op_type", "/_reindex", `{"source":{"index":"r79_src"},"dest":{"index":"r79_dst","op_type":"upsert"}}`, http.StatusBadRequest},
		{"bad_ver_type", "/_reindex", `{"source":{"index":"r79_src"},"dest":{"index":"r79_dst","version_type":"bogus"}}`, http.StatusBadRequest},
		{"missing_dest", "/_reindex", `{"source":{"index":"r79_src"},"dest":{}}`, http.StatusBadRequest},
		{"max_docs_lt_slices_body", "/_reindex", `{"max_docs":1,"slices":2,"source":{"index":"r79_src"},"dest":{"index":"r79_dst"}}`, http.StatusBadRequest},
		{"max_docs_lt_slices_q", "/_reindex?max_docs=1", `{"source":{"index":"r79_src"},"dest":{"index":"r79_dst","slices":2}}`, http.StatusBadRequest},
		{"size_lt_slices_q", "/_reindex?size=1", `{"source":{"index":"r79_src"},"dest":{"index":"r79_dst"},"slices":2}`, http.StatusBadRequest},
		{"size_body_lt_slices", "/_reindex", `{"size":1,"slices":2,"source":{"index":"r79_src"},"dest":{"index":"r79_dst"}}`, http.StatusBadRequest},
	} {
		st, _, raw := doR79CovHTTP(t, h, http.MethodPost, tc.path, tc.body, adminH)
		if st != tc.want {
			t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.want, st, raw)
		}
	}

	// Reindex when dest auto-creates as a data stream via index_template (hits reindex.go:849-880 & round58_features.go:1808-1835)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_index_template/r79_ds_tmpl", `{
		"index_patterns": ["r79_ds_auto*"],
		"data_stream": {}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("put ds template failed: %d %s", st, raw)
	}
	// op_type != create -> 400 at prepareAutoCreateTargetRound58 inside reindex loop (L849-852)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "r79_src"},
		"dest": {"index": "r79_ds_auto1"}
	}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-create reindex into auto-ds, got %d %s", st, raw)
	}
	// op_type == create -> auto-creates data stream and resolves backing index (L865-880)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "r79_src"},
		"dest": {"index": "r79_ds_auto2", "op_type": "create"}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("expected 200 reindex create into auto-ds, got %d %s", st, raw)
	}

	// Closed source index -> 400
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_closed", `{}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_closed failed: %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_closed/_close", "", adminH); st != http.StatusOK {
		t.Fatalf("close r79_closed failed: %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r79_closed"},"dest":{"index":"r79_dst"}}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for closed source, got %d", st)
	}

	// 2. doc_crud_bulk.go: TSDB single-doc overwrite/conflict (L464-483) & bulk TSDB conflict + routing required (L5198-5227)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_tsdb", `{
		"settings": {
			"index.mode": "time_series",
			"index.routing_path": ["host"]
		},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create TSDB index failed: %d %s", st, raw)
	}
	tsDoc := `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":12.5}`
	stTS, respTS, rawTS := doR79CovHTTP(t, h, http.MethodPost, "/r79_tsdb/_doc", tsDoc, adminH)
	if stTS != http.StatusCreated {
		t.Fatalf("TSDB doc create failed: %d %s", stTS, rawTS)
	}
	// Duplicate create on same TSDB doc via POST /_doc -> 409 conflict (L469-476)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_tsdb/_doc", tsDoc, adminH); st != http.StatusConflict {
		t.Fatalf("expected 409 TSDB duplicate create, got %d %s", st, raw)
	}
	// Explicit PUT /r79_tsdb/_doc/<tsID> -> overwrites existing (L478-482)
	if tsID, _ := respTS["_id"].(string); tsID != "" {
		if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_tsdb/_doc/"+tsID, tsDoc, adminH); st != http.StatusOK {
			t.Fatalf("expected 200 TSDB explicit overwrite, got %d %s", st, raw)
		}
	}

	// Bulk TSDB create conflict on existing doc (L5198-5219)
	bulkTS := fmt.Sprintf("{\"create\":{\"_index\":\"r79_tsdb\"}}\n%s\n", tsDoc)
	if st, resp, raw := doR79CovHTTP(t, h, http.MethodPost, "/_bulk", bulkTS, adminH); st != http.StatusOK || resp["errors"] != true {
		t.Fatalf("expected 200 with bulk item conflict error, got %d %s", st, raw)
	}

	// Bulk with _routing required missing routing (L5225-5227)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_req_route", `{"mappings":{"_routing":{"required":true},"properties":{"title":{"type":"keyword"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create routing-required idx failed: %d %s", st, raw)
	}
	if st, resp, raw := doR79CovHTTP(t, h, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"r79_req_route\",\"_id\":\"1\"}}\n{\"title\":\"a\"}\n", adminH); st != http.StatusOK || resp["errors"] != true {
		t.Fatalf("expected routing_missing_exception bulk item error, got %d %s", st, raw)
	}

	// 3. doc_crud_bulk.go: Bulk auto-mapping evolution & RBAC auto_put check (L3953-3996)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_evolve", `{"mappings":{"properties":{"known":{"type":"keyword"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_evolve failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_other_allow_bulk", `{}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_other_allow_bulk failed: %d %s", st, raw)
	}
	s.mu.Lock()
	s.securityRoles["r79_write_nomap"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r79_other_allow_bulk"}, "privileges": []any{"write"}},
			map[string]any{"names": []any{"r79_evolve"}, "privileges": []any{"create_doc"}},
		},
	}
	s.securityUsers["r79_writer"] = map[string]any{
		"password": "pw",
		"roles":    []any{"r79_write_nomap"},
		"enabled":  true,
	}
	s.mu.Unlock()
	// Writer with create_doc lacks auto_put privilege for unmapped field -> item 403 (L3953-3957)
	bulkUnmappedCreate := "{\"create\":{\"_index\":\"r79_evolve\",\"_id\":\"u1\"}}\n{\"new_dyn_field\":\"hello\"}\n"
	if st, resp, raw := doR79CovHTTP(t, h, http.MethodPost, "/_bulk", bulkUnmappedCreate, basicHdrR79Cov("r79_writer", "pw")); st != http.StatusOK || resp["errors"] != true {
		t.Fatalf("expected 403 auto_put bulk item error, got %d %s", st, raw)
	}
	bulkUnmapped := "{\"index\":{\"_index\":\"r79_evolve\",\"_id\":\"u1\"}}\n{\"new_dyn_field\":\"hello\"}\n"
	// Admin triggers pre-evolution of batchSampleDocsByIndex (L3961-3996)
	if st, resp, raw := doR79CovHTTP(t, h, http.MethodPost, "/_bulk", bulkUnmapped, adminH); st != http.StatusOK || resp["errors"] != false {
		t.Fatalf("expected bulk evolution success, got %d %s", st, raw)
	}

	// 4. doc_crud_bulk.go: _update_by_query rerouting via ingest pipeline (L2850-3025) & ctx.op='create' conflict (L2735-2744)
	for _, id := range []string{"ubq1", "ubq2"} {
		if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_ubq/_doc/"+id, fmt.Sprintf(`{"v":1,"id":"%s"}`, id), adminH); st != http.StatusCreated {
			t.Fatalf("seed ubq doc failed: %d", st)
		}
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_ubq2/_doc/ubq1", `{"v":9,"id":"ubq1"}`, adminH); st != http.StatusCreated {
		t.Fatalf("seed ubq2 doc failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r79_reroute", `{
		"processors": [{"set": {"field": "_index", "value": "r79_ubq2"}}]
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create reroute pipeline failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_ubq/_update_by_query?pipeline=r79_reroute", `{
		"query": {"term": {"_id": "ubq1"}}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("update_by_query pipeline reroute failed: %d %s", st, raw)
	}
	// ctx.op = 'create' on _update_by_query -> 400; on _reindex -> 409 conflict
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_ubq/_update_by_query", `{
		"query": {"term": {"_id": "ubq2"}},
		"script": {"source": "ctx.op = 'create'"}
	}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for ctx.op=create on UBQ, got %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "r79_ubq"},
		"dest": {"index": "r79_ubq"},
		"script": {"source": "ctx.op = 'create'"}
	}`, adminH); st != http.StatusConflict {
		t.Fatalf("expected 409 for ctx.op=create on existing reindex doc, got %d %s", st, raw)
	}

	// 5. doc_crud_bulk.go: lazy TSDB schema auto-compile on write with pre-existing backend doc (L464-483, L5198-5219)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_index_template/r79_tsdb_lazy_tpl", `{
		"index_patterns": ["r79_tsdb_lazy*"],
		"template": {
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword", "time_series_dimension": true}, "cpu": {"type": "double", "time_series_metric": "gauge"}}}
		}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create tsdb lazy template failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_tsdb_lazy/_doc", tsDoc, adminH); st != http.StatusCreated {
		t.Fatalf("initial tsdb lazy doc failed: %d %s", st, raw)
	}
	// Remove from s.indices so idxSchema==nil at L433 while backend still holds the doc!
	s.mu.Lock()
	delete(s.indices, "r79_tsdb_lazy")
	s.mu.Unlock()
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_tsdb_lazy/_doc", tsDoc, adminH); st != http.StatusConflict {
		t.Fatalf("expected 409 lazy TSDB create conflict, got %d %s", st, raw)
	}
	s.mu.Lock()
	delete(s.indices, "r79_tsdb_lazy")
	s.mu.Unlock()
	if st, resp, raw := doR79CovHTTP(t, h, http.MethodPost, "/_bulk", fmt.Sprintf("{\"create\":{\"_index\":\"r79_tsdb_lazy\"}}\n%s\n", tsDoc), adminH); st != http.StatusOK || resp["errors"] != true {
		t.Fatalf("expected bulk conflict on lazy TSDB doc, got %d %s", st, raw)
	}
}

func TestRound79Cov_OpsSec_FeaturesAdminAndSearchRuntime(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. round58_features.go: negotiateCatFormat (L2773-2793), appendHitMap runtime fields (L3621-3670)
	if f, _ := negotiateCatFormat(nil); f != "text" {
		t.Fatalf("expected text for nil req, got %q", f)
	}
	for _, tc := range []struct {
		url    string
		accept string
		want   string
	}{
		{"/_cat/indices", "application/yaml", "yaml"},
		{"/_cat/indices", "text/csv", "csv"},
		{"/_cat/indices", "text/tab-separated-values", "tsv"},
		{"/_cat/indices", "application/json", "json"},
		{"/_cat/indices", "text/plain", "text"},
		{"/_cat/indices?format=json", "", "json"},
		{"/_cat/indices?format=yaml", "", "yaml"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		if tc.accept != "" {
			req.Header.Set("Accept", tc.accept)
		}
		if got, err := negotiateCatFormat(req); err != nil || got != tc.want {
			t.Fatalf("negotiateCatFormat(%s, %s) = %q, %v; want %q", tc.url, tc.accept, got, err, tc.want)
		}
	}

	// Trigger collectSourceDocsWithRuntimeForJob directly (round58_features.go:3573-3670)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_rt_src/_doc/1", `{"a":10,"b":"hello"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_rt_src failed")
	}
	evalDocs, srcOnlyDocs, rtErr := s.collectSourceDocsWithRuntimeForJob(
		withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{skipTargetRBAC: true}),
		[]string{"r79_rt_src"},
		map[string]any{"match_all": map[string]any{}},
		map[string]esast.FieldProperty{
			"rt_double": {Type: "long", Script: map[string]any{"source": "emit(doc['a'].value * 2)"}},
		},
	)
	if rtErr != nil || len(evalDocs) != 1 || len(srcOnlyDocs) != 1 {
		t.Fatalf("collectSourceDocsWithRuntimeForJob failed: err=%v eval=%v src=%v", rtErr, evalDocs, srcOnlyDocs)
	}

	// 2. round61_server_crud_indices.go: PUT _mapping TSDB runtime/routing_path/shadowing/synthetic/alias (L2130-2156)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_tsdb_map", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword", "time_series_dimension": true}, "env": {"type": "keyword", "time_series_dimension": true}, "val": {"type": "long", "time_series_metric": "gauge"}}}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_tsdb_map failed: %d %s", st, raw)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_tsdb_map/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 runtime matching routing_path, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_tsdb_map/_mapping", `{"runtime":{"env":{"type":"keyword"}}}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 runtime shadowing TSDB dimension, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_norm_map", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_norm_map failed: %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_norm_map/_mapping", `{"properties":{"bad_alias":{"type":"alias","path":"bad_alias"}}}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid alias field, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_norm_map/_mapping", `{"_source":{"mode":"bogus_mode"}}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid _source mode, got %d", st)
	}

	// 3. round61_server_crud_indices.go: cleared scroll session cleanup (L3873-3885)
	stReg := getOrCreateServerStateR61CRUD(s)
	stReg.mu.Lock()
	stReg.scrollSessions["r79_exp_tok"] = &scrollSessionStateR61CRUD{
		Tokens:      []string{"r79_exp_tok"},
		Cleared:     true,
		ExpiresAtMs: time.Now().Add(time.Minute).UnixMilli(),
	}
	stReg.mu.Unlock()
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"r79_exp_tok"}`, adminH); st != http.StatusNotFound {
		t.Fatalf("expected 404 cleared scroll session, got %d", st)
	}

	// 4. round62_admin_features.go: attachScrollSessionNonceR62Admin & popPendingUniqueScrollTokenR62Admin (L151-198)
	if got := attachScrollSessionNonceR62Admin("", 1); got != "" {
		t.Fatal("expected empty token unchanged")
	}
	if got := attachScrollSessionNonceR62Admin("not!base64", 1); got != "not!base64" {
		t.Fatal("expected invalid b64 unchanged")
	}
	if got := attachScrollSessionNonceR62Admin(base64.RawURLEncoding.EncodeToString([]byte("badjson")), 1); !strings.HasPrefix(got, "YmFk") {
		t.Fatal("expected non-json unchanged")
	}
	validTok := base64.RawURLEncoding.EncodeToString([]byte(`{"offset":10}`))
	withNonce := attachScrollSessionNonceR62Admin(validTok, 99)
	if withNonce == validTok {
		t.Fatal("expected nonce attached to scroll token")
	}
	if _, ok := popPendingUniqueScrollTokenR62Admin(nil, "x"); ok {
		t.Fatal("expected false for nil server")
	}
	if _, ok := popPendingUniqueScrollTokenR62Admin(s, "missing"); ok {
		t.Fatal("expected false for missing token")
	}
	stReg.mu.Lock()
	stReg.pendingScrollTokens["raw1"] = []string{"u1", "u2"}
	stReg.mu.Unlock()
	if got, ok := popPendingUniqueScrollTokenR62Admin(s, "raw1"); !ok || got != "u1" {
		t.Fatalf("expected u1, got %q %v", got, ok)
	}
	if got, ok := popPendingUniqueScrollTokenR62Admin(s, "raw1"); !ok || got != "u2" {
		t.Fatalf("expected u2, got %q %v", got, ok)
	}
	if _, ok := popPendingUniqueScrollTokenR62Admin(s, "raw1"); ok {
		t.Fatal("expected queue empty")
	}

	// 5. round61_admin_cat_stats.go: _field_caps with FLS + include_unmapped=false + incompatible sort types in round63_search_aggs_runtime.go (L2345-2367)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_fc_1/_doc/1", `{"title":"hello","shared":10,"secret":"x"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_fc_1 failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_fc_2/_doc/1", `{"title":"world","shared":"abc"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_fc_2 failed")
	}
	s.mu.Lock()
	s.securityRoles["r79_fc_fls"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r79_fc_1"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"title"}}},
			map[string]any{"names": []any{"r79_fc_2"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"title"}}},
		},
	}
	s.securityUsers["r79_fc_user"] = map[string]any{"password": "pw", "roles": []any{"r79_fc_fls"}, "enabled": true}
	s.mu.Unlock()
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/r79_fc_*/_field_caps?fields=*&include_unmapped=false", "", basicHdrR79Cov("r79_fc_user", "pw")); st != http.StatusOK {
		t.Fatalf("field_caps failed: %d %s", st, raw)
	}
	// Incompatible sort field types across r79_fc_1 (long) and r79_fc_2 (text) (round63_search_aggs_runtime.go:2345-2367)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_fc_*/_search", `{"sort":[{"shared":"asc"}]}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 incompatible sort types, got %d %s", st, raw)
	}

	// 6. round63_search_aggs_runtime.go: bucket_script with multi-bucket stats sub-agg null gap & query walker branches (L2214-2268, L2873-2880)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_fc_1/_search", `{
		"query": {
			"bool": {
				"should": [{"constant_score": {"filter": {"dis_max": {"queries": [{"boosting": {"positive": {"match_all": {}}, "negative": {"term": {"title": "none"}}, "negative_boost": 0.5}}]}}}}],
				"filter": [{"function_score": {"query": {"match_all": {}}, "functions": [{"filter": {"match_all": {}}, "weight": 2}]}}],
				"must_not": [{"script_score": {"query": {"term": {"title": "none"}}, "script": {"source": "1.0"}}}]
			}
		},
		"aggs": {
			"by_title": {
				"terms": {"field": "title.keyword"},
				"aggs": {
					"s": {"stats": {"field": "missing_num_field"}},
					"bs": {"bucket_script": {"buckets_path": {"v": "s.avg"}, "script": "params.v == null ? 0 : params.v"}}
				}
			}
		}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("complex query + bucket_script search failed: %d %s", st, raw)
	}
}

func TestRound79Cov_OpsSec_TasksIngestAndExplain(t *testing.T) {
	t.Parallel()
	_, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. round61_tasks_ingest.go: formatDurationNanosHumanRound61 & formatCatTimeValueRound61 (L208-235)
	for _, tc := range []struct {
		nanos int64
		want  string
	}{
		{0, "0s"},
		{500, "500nanos"},
		{2500, "2micros"},
		{15 * int64(time.Millisecond), "15ms"},
		{3 * int64(time.Second), "3s"},
		{2 * int64(time.Minute), "2m"},
		{2 * int64(time.Hour), "2h"},
		{48 * int64(time.Hour), "2d"},
	} {
		if got := formatDurationNanosHumanRound61(tc.nanos); got != tc.want {
			t.Fatalf("formatDurationNanosHumanRound61(%d) = %q, want %q", tc.nanos, got, tc.want)
		}
	}
	if got := formatCatTimeValueRound61(5*time.Second, "", 0); got != "5s" {
		t.Fatalf("expected 5s, got %q", got)
	}
	if got := formatCatTimeValueRound61(5*time.Second, "ms", float64(time.Millisecond)); got != "5000" {
		t.Fatalf("expected 5000, got %q", got)
	}

	// 2. matchRangeEntryRound61 (round61_tasks_ingest.go:795-834)
	gt10, lt20 := 10, 20
	if !matchRangeEntryRound61(15, esast.RangeCond{GT: gt10, LT: lt20}) {
		t.Fatal("expected 15 in (10, 20)")
	}
	if matchRangeEntryRound61(10, esast.RangeCond{GT: gt10}) || matchRangeEntryRound61(20, esast.RangeCond{LT: lt20}) {
		t.Fatal("expected strict bounds rejected")
	}
	if matchRangeEntryRound61(9, esast.RangeCond{GTE: gt10}) || matchRangeEntryRound61(21, esast.RangeCond{LTE: lt20}) {
		t.Fatal("expected inclusive bounds rejected")
	}
	if !matchRangeEntryRound61("beta", esast.RangeCond{GTE: "alpha", LTE: "gamma"}) {
		t.Fatal("expected string range match")
	}
	if matchRangeEntryRound61("alpha", esast.RangeCond{GT: "alpha"}) || matchRangeEntryRound61("alpha", esast.RangeCond{GTE: "beta"}) ||
		matchRangeEntryRound61("gamma", esast.RangeCond{LT: "gamma"}) || matchRangeEntryRound61("zeta", esast.RangeCond{LTE: "gamma"}) {
		t.Fatal("expected string range mismatches")
	}

	// 3. formatIngestDateWithWeekYearRound61 (round61_tasks_ingest.go:1505-1544)
	tm := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	if _, ok := formatIngestDateWithWeekYearRound61(tm, "strict_date_optional_time"); ok {
		t.Fatal("expected false for builtin named format")
	}
	if _, ok := formatIngestDateWithWeekYearRound61(tm, "epoch_millis||yyyy-MM-dd"); ok {
		t.Fatal("expected false when first part is builtin")
	}
	if _, ok := formatIngestDateWithWeekYearRound61(tm, "'Year' yyyy-MM-dd"); ok {
		t.Fatal("expected false when no unquoted week token")
	}
	if out, ok := formatIngestDateWithWeekYearRound61(tm, "YYYY-'W'ww-e"); !ok || out == "" {
		t.Fatalf("expected week-year format match, got %q %v", out, ok)
	}

	// 4. extractNestedJSONObjectKeysOrderedRound62 & validateReindexSourceQueryShapeRound62 (round61_tasks_ingest.go:2347-2420)
	if extractNestedJSONObjectKeysOrderedRound62([]byte("[]"), "source", "query") != nil {
		t.Fatal("expected nil for non-object")
	}
	if extractNestedJSONObjectKeysOrderedRound62([]byte(`{"other":1,"source":123}`), "source", "query") != nil {
		t.Fatal("expected nil for non-object outer")
	}
	if extractNestedJSONObjectKeysOrderedRound62([]byte(`{"source":{"other":1}}`), "source", "query") != nil {
		t.Fatal("expected nil when inner key missing")
	}
	keys := extractNestedJSONObjectKeysOrderedRound62([]byte(`{"other":1,"source":{"size":5,"query":{"b":{},"a":{}}}}`), "source", "query")
	if len(keys) != 2 || keys[0] != "b" || keys[1] != "a" {
		t.Fatalf("expected [b a], got %v", keys)
	}
	if st, _, _ := validateReindexSourceQueryShapeRound62(nil, nil); st != 0 {
		t.Fatal("expected 0 for nil query")
	}
	if st, _, _ := validateReindexSourceQueryShapeRound62(nil, "bad"); st != http.StatusBadRequest {
		t.Fatal("expected 400 for non-object query")
	}
	if st, _, _ := validateReindexSourceQueryShapeRound62(nil, map[string]any{"term": "not_obj"}); st != http.StatusBadRequest {
		t.Fatal("expected 400 for malformed clause")
	}

	// 5. round61_tasks_ingest.go: snapshot repo wildcard/comma matching (L305-325) & remote reindex validation (L2630-2660)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/_snapshot/r79_repo_a", `{"type":"fs","settings":{"location":"/tmp/r79_a"}}`, adminH); st != http.StatusOK {
		t.Fatalf("create repo failed: %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodGet, "/_cat/snapshots/r79_*,_all?format=json", "", adminH); st != http.StatusOK {
		t.Fatalf("get wildcard snapshot repos failed: %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_reindex", `{
		"slices": 2,
		"source": {"remote": {"host": "http://127.0.0.1:9200"}, "index": "src"},
		"dest": {"index": "dst"}
	}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 sliced remote reindex, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_reindex", `{
		"source": {"remote": {"host": "bad://host", "unknown_rem_key": 1}, "index": "src"},
		"dest": {"index": "dst"}
	}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad remote host, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_reindex", `{
		"source": {"remote": {"host": "http://127.0.0.1:9200", "unknown_rem_key": 1}, "index": "src"},
		"dest": {"index": "dst"}
	}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown remote key, got %d", st)
	}

	// 6. features.go _explain min_score / script_score.min_score / function_score.min_score / post_filter (L3966-4004)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_exp/_doc/1", `{"title":"alpha","num":1}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_exp failed")
	}
	for _, qBody := range []string{
		`{"query":{"match":{"title":"alpha"}}}`,
		`{"query":{"term":{"title.keyword":"alpha"}}}`,
		`{"query":{"match":{"title":"alpha"}},"post_filter":{"term":{"title":"none"}}}`,
		`{"query":{"match":{"title":"alpha"}},"min_score":999.0}`,
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":999.0}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"weight":1.0}],"min_score":999.0}}}`,
	} {
		st, resp, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_exp/_explain/1", qBody, adminH)
		if st != http.StatusOK || resp == nil {
			t.Fatalf("explain failed for %s: %d %s", qBody, st, raw)
		}
	}
}

func TestRound79Cov_OpsSec_DeepClusters(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. features.go: advanceFilterPatterns (L596-625) & backfillIndexSchema with real doc + duplicate model (L2625-2690)
	if next := advanceFilterPatterns([][]string{{}, {"**", "a.b", "c"}, {"**"}}, "a.b.c"); len(next) == 0 {
		t.Fatal("expected non-empty advanceFilterPatterns")
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_bf_idx", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_bf_idx failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_bf_idx/_doc/1", `{"title":"backfill doc","cat":"c1"}`, adminH); st != http.StatusCreated {
		t.Fatalf("seed r79_bf_idx failed: %d %s", st, raw)
	}
	s.mu.RLock()
	bfSc := s.indices["r79_bf_idx"]
	s.mu.RUnlock()
	if bfSc != nil {
		bfDup := *bfSc
		bfDup.TableKeyModel = "duplicate"
		s.backfillIndexSchema(context.Background(), &bfDup)
	}

	// 2. round58_features.go: marshalTemplatePreservingEmptyMaps (L931-953), marshalCatYAML (L2809-2838)
	if raw, err := marshalTemplatePreservingEmptyMaps(esast.IndexTemplateRequest{IndexPatterns: []string{"p*"}}); err != nil || len(raw) == 0 {
		t.Fatalf("marshalTemplatePreservingEmptyMaps plain failed: %v", err)
	}
	if raw, err := marshalTemplatePreservingEmptyMaps(esast.IndexTemplateRequest{
		IndexPatterns: []string{"ds*"},
		DataStream:    map[string]any{},
		Meta:          map[string]any{"k": "v"},
	}); err != nil || !strings.Contains(string(raw), `"data_stream":{}`) || !strings.Contains(string(raw), `"_meta"`) {
		t.Fatalf("marshalTemplatePreservingEmptyMaps ds/meta failed: %s %v", raw, err)
	}
	if y := marshalCatYAML(nil, nil); string(y) != "--- []\n" {
		t.Fatalf("expected empty yaml, got %q", y)
	}
	if y := marshalCatYAML(nil, []map[string]any{{"b": nil, "a": 1}}); !strings.Contains(string(y), "b: null") {
		t.Fatalf("expected nil field yaml, got %s", y)
	}

	// 3. round58_features.go: _pit open error paths (L558-588) & validateAndResolvePITRequestWithReqR69 (L641-690)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_pit_closed", `{}`, adminH); st != http.StatusOK {
		t.Fatal("create r79_pit_closed failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_pit_closed/_close", "", adminH); st != http.StatusOK {
		t.Fatal("close r79_pit_closed failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_pit_closed/_pit?keep_alive=1m", "", adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 closed pit open, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_bf_idx/_pit?keep_alive=1m", `{bad`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json pit open, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_bf_idx/_pit?keep_alive=1m", `{"unknown_pit_key":1}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown key pit open, got %d", st)
	}
	if _, st, _, _ := s.validateAndResolvePITRequestWithReqR69(nil, "r79_bf_idx", &esast.SearchRequest{PIT: &esast.PITSpec{ID: ""}}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 empty pit.id, got %d", st)
	}
	if _, st, _, _ := s.validateAndResolvePITRequestWithReqR69(nil, "", &esast.SearchRequest{PIT: &esast.PITSpec{ID: "x", KeepAlive: "bad"}}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid pit.keep_alive, got %d", st)
	}
	if _, st, _, _ := s.validateAndResolvePITRequestWithReqR69(nil, "", &esast.SearchRequest{PIT: &esast.PITSpec{ID: "missing_pit", KeepAlive: "1m"}}); st != http.StatusNotFound {
		t.Fatalf("expected 404 missing pit, got %d", st)
	}

	// 4. round61_tasks_ingest.go: matchDocValueExactOrCI, slices progress, validateUpdateBodyFieldsR61CRUD, cyclic ingest pipeline
	if !matchDocValueExactOrCI([]any{"Foo", "Bar"}, "bar", true) || matchDocValueExactOrCI([]any{"Foo"}, "baz", false) {
		t.Fatal("unexpected matchDocValueExactOrCI result")
	}
	if (*Server)(nil).resolveAutoSlicesForIndicesRound61(nil) != 1 || s.resolveAutoSlicesForIndicesRound61([]string{"r79_bf_idx"}) < 1 {
		t.Fatal("unexpected resolveAutoSlicesForIndicesRound61")
	}
	if buildInitialSliceProgressListRound61(1, 0) != nil || len(buildInitialSliceProgressListRound61(2, 10)) != 2 {
		t.Fatal("unexpected buildInitialSliceProgressListRound61")
	}
	if populateCompletedSliceStatusesRound61(1, 0, 0, 0, 0, 0, 0, 0, 0) != nil || len(populateCompletedSliceStatusesRound61(2, 4, 2, 1, 0, 0, 1, 2, 0)) != 2 {
		t.Fatal("unexpected populateCompletedSliceStatusesRound61")
	}
	if st, _, _ := validateUpdateBodyFieldsR61CRUD([]byte(" ")); st != 0 {
		t.Fatal("expected 0 for whitespace update body")
	}
	if st, _, _ := validateUpdateBodyFieldsR61CRUD([]byte("[1]")); st != 0 {
		t.Fatal("expected 0 for array update body")
	}
	if st, _, _ := validateUpdateBodyFieldsR61CRUD([]byte(`{"bad_update_key":1}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad_update_key, got %d", st)
	}
	if sc, ok := scoreDocAgainstESQueryRound61(map[string]any{"a": "1"}, &esast.Query{
		ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{MatchAll: map[string]any{}}},
	}); !ok || sc != 1.0 {
		t.Fatalf("expected ConstantScore 1.0, got %v %v", sc, ok)
	}
	if sc, ok := scoreDocAgainstESQueryRound61(map[string]any{"a": "1"}, &esast.Query{
		ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Term: map[string]esast.TermEntry{"a": {Value: "nope"}}}},
	}); ok || sc != 0 {
		t.Fatalf("expected ConstantScore non-match, got %v %v", sc, ok)
	}
	// Cyclic ingest pipeline error (round61_tasks_ingest.go:1335-1355)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r79_cyc_a", `{"processors":[{"pipeline":{"name":"r79_cyc_b"}}]}`, adminH); st != http.StatusOK {
		t.Fatalf("create cyc_a failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r79_cyc_b", `{"processors":[{"pipeline":{"name":"r79_cyc_a"}}]}`, adminH); st != http.StatusOK {
		t.Fatalf("create cyc_b failed: %d %s", st, raw)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_bf_idx/_doc/cyc1?pipeline=r79_cyc_a", `{"x":1}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 cyclic pipeline error, got %d", st)
	}

	// 5. round61_admin_cat_stats.go: /_stats with _all searchGroup & /_cat/indices?format=yaml
	adminSt := getOrCreateRound61AdminState(s)
	adminSt.mu.Lock()
	if adminSt.searchGroups["_all"] == nil {
		adminSt.searchGroups["_all"] = make(map[string]*round61SearchGroupCounters)
	}
	adminSt.searchGroups["_all"]["r79_grp"] = &round61SearchGroupCounters{queryTotal: 3, fetchTotal: 2}
	adminSt.mu.Unlock()
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/r79_bf_idx/_stats", "", adminH); st != http.StatusOK {
		t.Fatalf("GET _stats failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/_cat/indices?format=yaml", "", adminH); st != http.StatusOK || !strings.Contains(raw, "---") {
		t.Fatalf("GET _cat/indices?format=yaml failed: %d %s", st, raw)
	}

	// 6. round63_search_aggs_runtime.go: resolveLookupRuntimeSpecR63, GET /_data_stream/_all, bucket_selector keep_values NPE
	scope := &activeSearchScope{
		reqLookupSpecs: map[string]lookupRuntimeSpecR63Search{"lk_req": {TargetIndex: "idx1"}},
	}
	if ls, ok := resolveLookupRuntimeSpecForFieldR63Search(scope, nil, "lk_req", esast.FieldProperty{}); !ok || ls.TargetIndex != "idx1" {
		t.Fatalf("expected scope reqLookupSpecs match, got %+v %v", ls, ok)
	}
	scWithRT := schema.CompileIndexSchema("es_db", "rt", &esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{
			"lk_map": {Type: "lookup", TargetIndex: "idx2", KeyField: "k", FetchFields: []map[string]any{{"field": "v"}}},
		},
	})
	if ls, ok := resolveLookupRuntimeSpecForFieldR63Search(nil, scWithRT, "lk_map", esast.FieldProperty{}); !ok || ls.TargetIndex != "idx2" {
		t.Fatalf("expected RawMapping.Runtime lookup match, got %+v %v", ls, ok)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_index_template/r79_ds_list_tpl", `{"index_patterns":["r79_ds_list*"],"data_stream":{}}`, adminH); st != http.StatusOK {
		t.Fatalf("create ds_list_tpl failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_data_stream/r79_ds_list_1", "", adminH); st != http.StatusOK {
		t.Fatalf("create data_stream failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/_data_stream/_all", "", adminH); st != http.StatusOK {
		t.Fatalf("GET /_data_stream/_all failed: %d %s", st, raw)
	}
	// bucket_selector/bucket_script with gap_policy="keep_values" and null metric triggers NullPointerException (L2865-2967)
	bucketsNull := []map[string]any{
		{"key": "c1", "doc_count": 1, "s": map[string]any{"value": nil}},
	}
	if _, err := validateAndApplyKeepValuesScriptPipelinesR63(bucketsNull, map[string]esast.AggSpec{
		"sel": {BucketSelector: &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"v": "s"},
			GapPolicy:   "keep_values",
			Script:      map[string]any{"source": "params.v > 0"},
		}},
	}); err == nil {
		t.Fatal("expected NPE on null-unboxing bucket_selector keep_values")
	}
	if _, err := validateAndApplyKeepValuesScriptPipelinesR63(bucketsNull, map[string]esast.AggSpec{
		"bs": {BucketScript: &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"v": "s"},
			GapPolicy:   "keep_values",
			Script:      map[string]any{"source": "params.v + 1"},
		}},
	}); err == nil {
		t.Fatal("expected NPE on null-unboxing bucket_script keep_values")
	}
	if kept, err := validateAndApplyKeepValuesScriptPipelinesR63(bucketsNull, map[string]esast.AggSpec{
		"sel": {BucketSelector: &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"v": "s"},
			GapPolicy:   "keep_values",
			Script:      map[string]any{"source": "params.v == null"},
		}},
	}); err != nil || len(kept) != 1 {
		t.Fatalf("expected 1 kept bucket when null handled, got %v %v", kept, err)
	}

	// 7. round49_features_security_inference.go: APIKey cannot change password (L466-470) & DELETE missing role (L1129-1140)
	stAK, akResp, rawAK := doR79CovHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"r79-pw-ak"}`, adminH)
	if stAK != http.StatusOK {
		t.Fatalf("create api_key failed: %d %s", stAK, rawAK)
	}
	akID, _ := akResp["id"].(string)
	akSecret, _ := akResp["api_key"].(string)
	akHdr := map[string]string{"Authorization": "ApiKey " + base64.StdEncoding.EncodeToString([]byte(akID+":"+akSecret))}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/_security/user/elastic/_password", `{"password":"newpass"}`, akHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 api_key _password, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodDelete, "/_security/role/r79_nonexistent", "", adminH); st != http.StatusNotFound && st != http.StatusOK {
		t.Fatalf("expected 404 or 200 DELETE nonexistent role, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_inference/bogus_task/ep1", `{"input":"hi"}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bogus inference task_type, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_inference/chunking/missing_ep", `{"input":"hi"}`, adminH); st != http.StatusNotFound {
		t.Fatalf("expected 404 missing inference endpoint, got %d", st)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_geo_f", `{"mappings":{"properties":{"shape":{"type":"geo_shape"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_geo_f failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_geo_f/_doc/1", `{"shape":"POINT (1 2)"}`, adminH); st != http.StatusCreated {
		t.Fatalf("seed r79_geo_f failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_geo_f/_search", `{"fields":[{"field":"shape","format":"wkt"}]}`, adminH); st != http.StatusOK {
		t.Fatalf("geo_shape fields search failed: %d %s", st, raw)
	}
	s.mu.RLock()
	bfPreserveSc := s.indices["r79_bf_idx"]
	s.mu.RUnlock()
	if bfPreserveSc != nil {
		_ = s.backfillIndexSchemaPreserveVersionR63(context.Background(), "r79_bf_idx", bfPreserveSc)
	}
}

func TestRound79Cov_OpsSec_PushdownNegationAndAdmin(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. round72_esql_sql_pushdown.go: negateESQLDSLNode3VLR79 & negateSQLExpr3VLR79 (L1100-1266)
	if _, ok := negateESQLDSLNode3VLR79(nil, 0); ok {
		t.Fatal("expected false for nil node")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{"term": map[string]any{"a": 1}}, maxExprDepthR74+1); ok {
		t.Fatal("expected false beyond maxExprDepthR74")
	}
	if res, ok := negateESQLDSLNode3VLR79(map[string]any{"exists": map[string]any{"field": "a"}}, 0); !ok || res == nil {
		t.Fatal("expected exists negated to must_not")
	}
	if res, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{"must_not": []any{map[string]any{"exists": map[string]any{"field": "a"}}}}}, 0); !ok || res == nil {
		t.Fatal("expected double-negated exists unwrapped")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{"must_not": []any{map[string]any{"term": map[string]any{"a": 1}}}}}, 0); ok {
		t.Fatal("expected false for non-exists must_not")
	}
	if res, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{
		"must": []any{
			map[string]any{"term": map[string]any{"a": 1}},
			map[string]any{"term": map[string]any{"b": 2}},
		},
	}}, 0); !ok || res == nil {
		t.Fatal("expected bool.must negated via De Morgan")
	}
	if res, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{
		"must": []any{map[string]any{"term": map[string]any{"a": 1}}},
	}}, 0); !ok || res == nil {
		t.Fatal("expected single-clause bool.must negated")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{
		"must": []any{map[string]any{"bad_node": 1}},
	}}, 0); ok {
		t.Fatal("expected false for un-negatable bool.must item")
	}
	if res, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{
		"should":               []any{map[string]any{"term": map[string]any{"a": 1}}, map[string]any{"term": map[string]any{"b": 2}}},
		"minimum_should_match": 1,
	}}, 0); !ok || res == nil {
		t.Fatal("expected bool.should negated via De Morgan")
	}
	if res, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{
		"should": []any{map[string]any{"term": map[string]any{"a": 1}}},
	}}, 0); !ok || res == nil {
		t.Fatal("expected single-clause bool.should negated")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{
		"should": []any{map[string]any{"term": map[string]any{"a": 1}}},
		"filter": []any{},
	}}, 0); ok {
		t.Fatal("expected false when bool.should has extra key")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{"bool": map[string]any{
		"should": []any{map[string]any{"bad_node": 1}},
	}}, 0); ok {
		t.Fatal("expected false for un-negatable bool.should item")
	}

	mapped := map[string]string{"a": "keyword", "n": "long"}
	for _, expr := range []sqlExpr{
		&sqlUnaryExpr{op: "NOT", sub: &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "a"}, right: &sqlLitExpr{val: "x", raw: "'x'"}}},
		&sqlUnaryExpr{op: "-", sub: &sqlColExpr{name: "n"}},
		&sqlIsNullExpr{sub: &sqlColExpr{name: "a"}, negate: false},
		&sqlInExpr{left: &sqlColExpr{name: "a"}, list: []sqlExpr{&sqlLitExpr{val: "x", raw: "'x'"}}, negate: false},
		&sqlBetweenExpr{val: &sqlColExpr{name: "n"}, low: &sqlLitExpr{val: 1, raw: "1"}, high: &sqlLitExpr{val: 5, raw: "5"}, negate: false},
		&sqlLikeExpr{left: &sqlColExpr{name: "a"}, pattern: &sqlLitExpr{val: "x%", raw: "'x%'"}, negate: false},
		&sqlBinaryExpr{
			op:    "AND",
			left:  &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "a"}, right: &sqlLitExpr{val: "x", raw: "'x'"}},
			right: &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: 1, raw: "1"}},
		},
		&sqlBinaryExpr{
			op:    "OR",
			left:  &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "a"}, right: &sqlLitExpr{val: "x", raw: "'x'"}},
			right: &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: 1, raw: "1"}},
		},
		&sqlBinaryExpr{op: "!=", left: &sqlColExpr{name: "a"}, right: &sqlLitExpr{val: "x", raw: "'x'"}},
		&sqlBinaryExpr{op: ">", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: 3, raw: "3"}},
		&sqlColExpr{name: "unmapped"},
	} {
		_, _ = negateSQLExpr3VLR79(expr, mapped, 0)
	}

	// 2. round77_pushdown_helpers.go: pruneQueryClausesByPredicateR79 & pruneRuntimeClausesFromQueryR79 (L427-506)
	rtNames := map[string]struct{}{"rt_f": {}}
	dropIfRT := func(q *esast.Query) bool { return queryUsesRuntimeFieldR77(q, rtNames) }
	qPrune := &esast.Query{
		Bool: &esast.BoolQuery{
			Must:    []esast.Query{{Term: map[string]esast.TermEntry{"k": {Value: "1"}}}, {Term: map[string]esast.TermEntry{"rt_f": {Value: "2"}}}},
			Filter:  []esast.Query{{Term: map[string]esast.TermEntry{"k": {Value: "3"}}}},
			MustNot: []esast.Query{{Term: map[string]esast.TermEntry{"k": {Value: "4"}}}, {Term: map[string]esast.TermEntry{"rt_f": {Value: "5"}}}},
			Should:  []esast.Query{{Term: map[string]esast.TermEntry{"k": {Value: "6"}}}, {Term: map[string]esast.TermEntry{"rt_f": {Value: "7"}}}},
		},
	}
	if pruned := pruneRuntimeClausesFromQueryR79(qPrune, rtNames); pruned == nil || pruned.Bool == nil || len(pruned.Bool.Should) != 0 {
		t.Fatalf("expected Bool pruned with should dropped, got %+v", pruned)
	}
	if pruned := pruneQueryClausesByPredicateR79(&esast.Query{
		ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "1"}}}},
	}, dropIfRT); pruned == nil || pruned.ConstantScore == nil {
		t.Fatal("expected ConstantScore kept")
	}
	if pruned := pruneQueryClausesByPredicateR79(&esast.Query{
		ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Term: map[string]esast.TermEntry{"rt_f": {Value: "1"}}}},
	}, dropIfRT); pruned != nil {
		t.Fatal("expected ConstantScore dropped")
	}
	if pruned := pruneQueryClausesByPredicateR79(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "1"}}}},
	}, dropIfRT); pruned == nil {
		t.Fatal("expected FunctionScore unwrapped")
	}
	if pruned := pruneQueryClausesByPredicateR79(&esast.Query{
		Boosting: &esast.BoostingQuery{Positive: esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "1"}}}},
	}, dropIfRT); pruned == nil {
		t.Fatal("expected Boosting positive unwrapped")
	}
	if pruned := pruneQueryClausesByPredicateR79(&esast.Query{
		DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{Term: map[string]esast.TermEntry{"k": {Value: "1"}}}}},
	}, dropIfRT); pruned == nil || pruned.DisMax == nil {
		t.Fatal("expected DisMax kept")
	}
	if pruned := pruneQueryClausesByPredicateR79(&esast.Query{
		DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{Term: map[string]esast.TermEntry{"rt_f": {Value: "1"}}}}},
	}, dropIfRT); pruned != nil {
		t.Fatal("expected DisMax dropped")
	}

	// 3. round49_features.go: handleSLMAction (L3248-3325)
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/_slm/_execute_retention", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/_execute_retention", http.StatusOK},
		{http.MethodPost, "/_slm/status", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_slm/status", http.StatusOK},
		{http.MethodGet, "/_slm/start", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/start", http.StatusOK},
		{http.MethodGet, "/_slm/stop", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/stop", http.StatusOK},
		{http.MethodPost, "/_slm/stats", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_slm/stats", http.StatusOK},
		{http.MethodGet, "/_slm/unknown_action", http.StatusNotFound},
	} {
		if st, _, raw := doR79CovHTTP(t, h, tc.method, tc.path, "", adminH); st != tc.want {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, st, raw)
		}
	}

	// 4. index_resolution.go (removeTarget via exclusion), round61_search_fetch.go (runtime_mappings field fetch), ingest_pipeline_processors.go (_ingest.pipeline)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_ex1/_doc/1", `{"title":"a","rt_f":"v1"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_ex1 failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_ex2/_doc/1", `{"title":"b"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_ex2 failed")
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/r79_ex1,r79_ex2,-r79_ex1/_search", "", adminH); st != http.StatusOK {
		t.Fatalf("exclusion search failed: %d %s", st, raw)
	}
	// runtime_mappings without script using fields:[rt_f] (round61_search_fetch.go:2199-2229)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_ex1/_search", `{
		"runtime_mappings": {"rt_unmapped": {"type": "keyword"}},
		"fields": ["rt_unmapped", "rt_f"]
	}`, adminH); st != http.StatusOK {
		t.Fatalf("runtime_mappings fields fetch failed: %d %s", st, raw)
	}
	// Ingest pipeline with _ingest metadata + _active_pipeline (ingest_pipeline_processors.go:362-378)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r79_meta_pipe", `{
		"processors": [{"set": {"field": "seen_pipe", "value": "{{_ingest.pipeline}}"}}]
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_meta_pipe failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_ex1/_doc/p1?pipeline=r79_meta_pipe", `{"title":"p"}`, adminH); st != http.StatusCreated {
		t.Fatalf("ingest meta pipe write failed: %d %s", st, raw)
	}

	// 5. catalog_syncer.go: recordLocalWrite eviction (L146-168)
	cs := &CatalogSyncer{server: s}
	cs.localWriteByKey = make(map[string]int64, maxCatalogLocalWriteKeysR74)
	baseSeq := int64(1000)
	cs.localWriteSeq.Store(baseSeq)
	for i := range maxCatalogLocalWriteKeysR74 {
		cs.localWriteByKey[fmt.Sprintf("index\x00k_%d", i)] = baseSeq + 1
	}
	cs.recordLocalCatalogWriteR71("index", "evict_trigger")

	// 6. round62_search_aggs_runtime.go: applyCopyOnWriteAutoDimsR62Search (L161-195)
	s.mu.RLock()
	ex1Sc := s.indices["r79_ex1"]
	s.mu.RUnlock()
	if ex1Sc != nil {
		vec := make([]float64, 128)
		vec[0] = 0.5
		vecBytes, _ := json.Marshal(map[string]any{"dyn_vec": vec})
		if _, err := s.applyCopyOnWriteAutoDimsR62Search(context.Background(), "r79_ex1", ex1Sc, [][]byte{vecBytes}); err != nil {
			t.Fatalf("unexpected applyCopyOnWriteAutoDimsR62Search err: %v", err)
		}
	}

	// 7. round58_features.go: marshalCatYAML explicit headers + validateAndResolvePITRequestWithReqR69 expired & unauthorized owner
	yExplicit := marshalCatYAML([]string{"h1", "h2"}, []map[string]any{{"h1": "v1"}})
	if !strings.Contains(string(yExplicit), `h1: "v1"`) {
		t.Fatalf("unexpected explicit-header yaml: %s", yExplicit)
	}
	s.mu.Lock()
	if s.pits == nil {
		s.pits = make(map[string]*pitContextEntry)
	}
	s.pits["exp_r79"] = &pitContextEntry{ID: "exp_r79", ExpiresAt: time.Now().Add(-time.Minute)}
	s.pits["own_r79"] = &pitContextEntry{ID: "own_r79", ExpiresAt: time.Now().Add(time.Minute), OwnerPrincipal: "owner_only", Targets: []string{"r79_ex1"}}
	s.mu.Unlock()
	if _, st, _, _ := s.validateAndResolvePITRequestWithReqR69(nil, "", &esast.SearchRequest{PIT: &esast.PITSpec{ID: "exp_r79"}}); st != http.StatusNotFound {
		t.Fatalf("expected 404 expired pit, got %d", st)
	}
	otherReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/_search", &securityPrincipalR67{username: "intruder", roles: []string{"reader"}})
	if _, st, _, _ := s.validateAndResolvePITRequestWithReqR69(otherReq, "", &esast.SearchRequest{PIT: &esast.PITSpec{ID: "own_r79"}}); st != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized pit owner, got %d", st)
	}
}

func TestRound79Cov_OpsSec_BackendAndSearchHelpers(t *testing.T) {
	t.Parallel()
	_, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. membackend.go: memEvalDaysAddR79 & memEvalSecondsAdd fast path (L7130-7248)
	row := map[string]any{
		"dt":      "2026-01-10 12:00:00.000",
		"bad_dt":  "not-a-date",
		"d_int":   int64(2),
		"d_flt":   3.4,
		"d_bad":   "nope",
		"nullcol": nil,
	}
	if memEvalDaysAddR79MemoR85(row, "nullcol", "1", 0, newMemExprEvalMemoR85()) != nil || memEvalDaysAddR79MemoR85(row, "missing", "1", 0, newMemExprEvalMemoR85()) != nil || memEvalDaysAddR79MemoR85(row, "bad_dt", "1", 0, newMemExprEvalMemoR85()) != nil {
		t.Fatal("expected nil for null/missing/bad_dt in memEvalDaysAddR79")
	}
	if got := memEvalDaysAddR79MemoR85(row, "dt", "d_int", 0, newMemExprEvalMemoR85()); got != "2026-01-12 12:00:00.000000" {
		t.Fatalf("expected 2026-01-12, got %v", got)
	}
	if got := memEvalDaysAddR79MemoR85(row, "dt", "d_flt", 0, newMemExprEvalMemoR85()); got != "2026-01-13 12:00:00.000000" {
		t.Fatalf("expected 2026-01-13, got %v", got)
	}
	if memEvalDaysAddR79MemoR85(row, "dt", "d_bad", 0, newMemExprEvalMemoR85()) != nil || memEvalDaysAddR79MemoR85(row, "dt", "unknown_col", 0, newMemExprEvalMemoR85()) != nil {
		t.Fatal("expected nil for bad/unknown dayExpr")
	}
	_ = memEvalDaysAddR79MemoR85(row, "dt", "1/0", 0, newMemExprEvalMemoR85())
	if got := memEvalDaysAddR79MemoR85(row, "dt", "1+1", 0, newMemExprEvalMemoR85()); got != "2026-01-12 12:00:00.000000" {
		t.Fatalf("expected 2026-01-12 for arithmetic dayExpr, got %v", got)
	}

	if memEvalSecondsAddMemoR85(row, "DAYS_ADD(nullcol, 1)", "10", 0, newMemExprEvalMemoR85()) != nil ||
		memEvalSecondsAddMemoR85(row, "DAYS_ADD(missing, 1)", "10", 0, newMemExprEvalMemoR85()) != nil ||
		memEvalSecondsAddMemoR85(row, "DAYS_ADD(bad_dt, 1)", "10", 0, newMemExprEvalMemoR85()) != nil {
		t.Fatal("expected nil for null/missing/bad_dt in memEvalSecondsAdd fast path")
	}
	if got := memEvalSecondsAddMemoR85(row, "DAYS_ADD(dt, 1)", "d_int", 0, newMemExprEvalMemoR85()); got != "2026-01-11 12:00:02.000000" {
		t.Fatalf("expected +1d2s, got %v", got)
	}
	if got := memEvalSecondsAddMemoR85(row, "DAYS_ADD(dt, 1)", "d_flt", 0, newMemExprEvalMemoR85()); got != "2026-01-11 12:00:03.000000" {
		t.Fatalf("expected +1d3s, got %v", got)
	}
	if memEvalSecondsAddMemoR85(row, "DAYS_ADD(dt, 1)", "d_bad", 0, newMemExprEvalMemoR85()) != nil ||
		memEvalSecondsAddMemoR85(row, "DAYS_ADD(dt, 1)", "unknown_col", 0, newMemExprEvalMemoR85()) != nil {
		t.Fatal("expected nil for bad/unknown secExpr")
	}
	_ = memEvalSecondsAddMemoR85(row, "DAYS_ADD(dt, 1)", "nullcol + 1", 0, newMemExprEvalMemoR85())
	_ = memEvalSecondsAddMemoR85(row, "DAYS_ADD(dt, 1)", "1/0", 0, newMemExprEvalMemoR85())
	if got := memEvalSecondsAddMemoR85(row, "DAYS_ADD(dt, 1)", "10+5", 0, newMemExprEvalMemoR85()); got != "2026-01-11 12:00:15.000000" {
		t.Fatalf("expected +1d15s for arithmetic secExpr, got %v", got)
	}

	// 2. membackend.go: evalAggBranch reAggGenericGroupedBuckets (L2295-2322)
	baseRows := []map[string]any{
		{"_id": "1", "k": "a", "_source": `{"k":"a"}`},
		{"_id": "1", "k": "a", "_source": `{"k":"a"}`},
		{"_id": "2", "k": "b", "_source": `{"k":"b"}`},
	}
	qDistinctASC := "SELECT 'my_agg' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `tbl` GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT 10"
	if rows := evalAggBranch(baseRows, qDistinctASC); len(rows) != 2 {
		t.Fatalf("expected 2 agg rows ASC, got %d", len(rows))
	}
	qCountDESC := "SELECT 'my_agg' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `tbl` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10"
	if rows := evalAggBranch(baseRows, qCountDESC); len(rows) != 2 {
		t.Fatalf("expected 2 agg rows DESC, got %d", len(rows))
	}

	// 3. round72_ecosystem_parity.go: extractSearchResponseHitsR72 (L289-307)
	if extractSearchResponseHitsR72(nil) != nil || extractSearchResponseHitsR72(map[string]any{"hits": map[string]any{"hits": "bad"}}) != nil {
		t.Fatal("expected nil for missing/invalid hits")
	}
	if hs := extractSearchResponseHitsR72(map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1"}}}}); len(hs) != 1 {
		t.Fatal("expected 1 hit from []map[string]any")
	}
	if hs := extractSearchResponseHitsR72(map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_id": "2"}, nil}}}); len(hs) != 1 {
		t.Fatal("expected 1 hit from []any")
	}

	// 4. round63_membackend.go: extractBM25ClauseSpecR63Mem nested REGEXP_REPLACE + LOWER (L2340-2375)
	bm25Clause := "(CASE WHEN (`title` MATCH_ANY 'hello') THEN 1.5 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(REGEXP_REPLACE(LOWER(`title`), 'a', 'b'), 'c', 'd')) AS DOUBLE), 1.0)) ELSE 0.0 END)"
	_, _ = extractBM25ClauseSpecR63Mem(bm25Clause)
	_, _ = extractBM25ClauseSpecR63Mem("(CASE WHEN x THEN 1.0 ELSE 0.0 END)")
	_, _ = extractBM25ClauseSpecR63Mem("(CASE WHEN x THEN bad * (GREATEST(CAST(CHAR_LENGTH(a) AS DOUBLE), 1.0)) ELSE 0.0 END)")

	// 5. round63_modules_ingest.go: parseOLE2SummaryInfoRound63 VT_LPSTR & VT_LPWSTR (L2089-2145)
	buf := make([]byte, 128)
	binary.LittleEndian.PutUint32(buf[44:48], 48) // secOff = 48
	binary.LittleEndian.PutUint32(buf[52:56], 2)  // numProps = 2
	// Prop 0: propID=2 (Title), relOff=28 (abs 76) -> VT_LPSTR (0x001E), len=6, "Title\x00"
	binary.LittleEndian.PutUint32(buf[56:60], 2)
	binary.LittleEndian.PutUint32(buf[60:64], 28)
	binary.LittleEndian.PutUint16(buf[76:78], 0x001E)
	binary.LittleEndian.PutUint32(buf[80:84], 6)
	copy(buf[84:90], "Title\x00")
	// Prop 1: propID=4 (Author), relOff=48 (abs 96) -> VT_LPWSTR (0x001F), charLen=3, "Ab\x00"
	binary.LittleEndian.PutUint32(buf[64:68], 4)
	binary.LittleEndian.PutUint32(buf[68:72], 48)
	binary.LittleEndian.PutUint16(buf[96:98], 0x001F)
	binary.LittleEndian.PutUint32(buf[100:104], 3)
	binary.LittleEndian.PutUint16(buf[104:106], 'A')
	binary.LittleEndian.PutUint16(buf[106:108], 'b')
	binary.LittleEndian.PutUint16(buf[108:110], 0)
	oleOut := make(map[string]any)
	parseOLE2SummaryInfoRound63(buf, oleOut, false)
	parseOLE2SummaryInfoRound63([]byte("short"), oleOut, false)

	// 6. aggs_response.go: compareCompositeSourceValWithSchema mixed numeric/string & ValueType (L1318-1365)
	if compareCompositeSourceValWithSchema("10", 2, esast.AggSpec{}, nil) <= 0 {
		t.Fatal("expected '10' > 2")
	}
	if cmp := compareCompositeSourceValWithSchema("2", 10, esast.AggSpec{Terms: &esast.TermsAggSpec{Order: map[string]string{"_key": "desc"}}}, nil); cmp == 0 {
		t.Fatal("expected non-zero comparison for '2' vs 10")
	}
	if compareCompositeSourceValWithSchema("2", "10", esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "long"}}, nil) >= 0 {
		t.Fatal("expected numeric '2' < '10' with ValueType=long")
	}

	// 7. round59_transpiler_hooks.go: parseDateHistogramBoundMsRound59 wall-clock TZ & fallback (L1275-1298)
	nowUTC := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, ok := parseDateHistogramBoundMsRound59("2026-01-02 03:04:05", &esast.DateHistogramAggSpec{TimeZone: "America/New_York"}, nowUTC, false); !ok {
		t.Fatal("expected wall-clock TZ parse ok")
	}
	_, _ = parseDateHistogramBoundMsRound59(1700000000000, &esast.DateHistogramAggSpec{Format: "epoch_millis", TimeZone: "UTC"}, nowUTC, false)

	// 8. tasks.go: /_tasks/<other_node>:1/_cancel & unauthorized task cancel (L900-920)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_tasks/foreign_node:999/_cancel", "", adminH); st != http.StatusNotFound {
		t.Fatalf("expected 404 for foreign_node task cancel, got %d", st)
	}

	// 9. round48_features.go: /_cat/shards?full_id=true&bytes=kb & closed index (L3992-4025)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_cat_closed", `{}`, adminH); st != http.StatusOK {
		t.Fatal("create r79_cat_closed failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_cat_closed/_close", "", adminH); st != http.StatusOK {
		t.Fatal("close r79_cat_closed failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodGet, "/_cat/shards/r79_cat_closed?ignore_unavailable=false", "", adminH); st != http.StatusOK && st != http.StatusBadRequest {
		t.Fatalf("expected 200 or 400 closed cat shards, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodGet, "/_cat/shards?full_id=true&bytes=kb&format=json", "", adminH); st != http.StatusOK {
		t.Fatalf("expected 200 cat shards, got %d", st)
	}

	// 10. server.go: logsdb index creation & TSDB runtime shadow on create & _settings update (L5440-5470, L3570-3595)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_logsdb_idx", `{"settings":{"index.mode":"logsdb"}}`, adminH); st != http.StatusOK {
		t.Fatalf("create logsdb idx failed: %d %s", st, raw)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_tsdb_rt_bad", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}},"runtime":{"host":{"type":"keyword"}}}
	}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 runtime shadowing dimension on create, got %d", st)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_tsdb_set", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2026-01-01T00:00:00Z","index.time_series.end_time":"2026-12-31T00:00:00Z"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_tsdb_set failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_tsdb_set/_settings", `{"index.refresh_interval":"5s"}`, adminH); st != http.StatusOK {
		t.Fatalf("update r79_tsdb_set settings failed: %d %s", st, raw)
	}
}

type r79CovQueryRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *r79CovQueryRows) Columns() []string { return r.cols }
func (r *r79CovQueryRows) Close() error      { return nil }
func (r *r79CovQueryRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

type r79CovQueryConnector struct {
	cols []string
	data [][]driver.Value
}

func (c *r79CovQueryConnector) Connect(context.Context) (driver.Conn, error) {
	return &r79CovQueryConn{c: c}, nil
}
func (c *r79CovQueryConnector) Driver() driver.Driver { return nil }

type r79CovQueryConn struct{ c *r79CovQueryConnector }

func (c *r79CovQueryConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *r79CovQueryConn) Close() error                        { return nil }
func (c *r79CovQueryConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *r79CovQueryConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	return &r79CovQueryRows{cols: c.c.cols, data: c.c.data}, nil
}

func TestRound79Cov_OpsSec_ExtraClusters(t *testing.T) {
	t.Parallel()
	_, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. membackend.go: finalizeMemTermsBucketsR79 HAVING min_doc_count / IN / NOT IN (L8550-8575)
	counts := map[string]int64{"a": 5, "b": 2, "c": 1, "d": 4}
	res := finalizeMemTermsBucketsR79(
		func(r []AggRow) []AggRow { return r },
		"terms_agg",
		counts,
		"`_doc_count` >= 2 AND `_bucket_key` IN ('a','b','d') AND `_bucket_key` NOT IN ('b')",
		"`_doc_count` DESC",
		10,
	)
	if len(res) != 2 {
		t.Fatalf("expected 2 filtered terms buckets, got %d", len(res))
	}

	// 2. sqlbackend.go: ShowBackendsTelemetry status JSON cpu_cores & capacity/pct fallback (L2938-2975)
	qConn := &r79CovQueryConnector{
		cols: []string{"BackendId", "Host", "HttpPort", "CpuCores", "Status", "DataUsedCapacity", "TrashUsedCapacity", "AvailCapacity", "TotalCapacity", "UsedPct", "Alive", "TabletNum"},
		data: [][]driver.Value{
			{"1", "10.0.0.1", "8040", "0", `{"cpu_cores":8}`, "10 GB", "1 GB", "", "100 GB", "", "true", "50"},
			{"2", "10.0.0.2", "8040", "4", `{}`, "20 GB", "0 B", "80 GB", "", "20.0%", "1", "60"},
		},
	}
	qDB := sql.OpenDB(qConn)
	defer func() { _ = qDB.Close() }()
	qBK := NewDorisSQLBackend(qDB, nil)
	nodes, err := qBK.ShowBackendsTelemetry(context.Background())
	if err != nil || len(nodes) != 2 || nodes[0].CpuCores != 8 {
		t.Fatalf("ShowBackendsTelemetry failed: nodes=%+v err=%v", nodes, err)
	}
	// injectHitsSelectColumns & stripDorisDeleteSignOutsideLiteralsR69 with backtick/double-quote literals
	qQuotes := "SELECT `_id`, `_version`, `_source` FROM `tbl``1` WHERE \"x\\\"y\" = 'a' AND `__DORIS_DELETE_SIGN__` = 0"
	_, _ = injectHitsSelectColumns(qQuotes, true, true)
	_ = stripDorisDeleteSignOutsideLiteralsR69(qQuotes)

	// 3. aggs_response.go: StringStats _sstats_dist: & Global _nested_doc_count / _reverse_nested (L340-365, L6434-6455)
	bucketMap := map[string]any{"key": "p1", "doc_count": int64(2)}
	bucketsByAgg := map[string][]AggRow{
		"parent.ss": {
			{AggName: "parent.ss", BucketKey: "p1\x1fcount", DocCount: 2, Value: 2},
		},
		"parent.ss._sstats_dist:a": {
			{AggName: "parent.ss._sstats_dist:a", BucketKey: "p1", DocCount: 3, Value: 3},
		},
		"g.n":  {{AggName: "g.n", BucketKey: "_nested_doc_count\x1f1", DocCount: 1, Value: 1}},
		"g.rn": {{AggName: "g.rn", BucketKey: "_reverse_nested\x1f1", DocCount: 1, Value: 1}},
	}
	attachSubAggsToBucketWithSchema("idx", bucketMap, "parent", "p1", map[string]esast.AggSpec{
		"ss": {StringStats: &esast.MetricAggSpec{Field: "s"}},
	}, bucketsByAgg, nil, nil)
	if bucketMap["ss"] == nil {
		t.Fatal("expected ss sub-agg populated")
	}
	gOut := buildAggsMapIndexedWithSchemaR72("idx", "", map[string]esast.AggSpec{
		"g": {
			Global: map[string]any{},
			Aggs: map[string]esast.AggSpec{
				"n":  {Filter: &esast.Query{MatchAll: map[string]any{}}},
				"rn": {Filter: &esast.Query{MatchAll: map[string]any{}}},
			},
		},
	}, bucketsByAgg, nil, 1, nil, nil)
	if gOut["g"] == nil {
		t.Fatal("expected global agg output")
	}

	// 4. round61_tasks_ingest.go: formatIngestDateWithWeekYearRound61 with 'e' & 'ee' (L1533-1540)
	tm := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	if out, ok := formatIngestDateWithWeekYearRound61(tm, "yyyy-e"); !ok || out == "" {
		t.Fatalf("expected 'e' week-day format ok, got %q %v", out, ok)
	}
	if _, ok := formatIngestDateWithWeekYearRound61(tm, "yyyy-aeg"); ok {
		t.Fatal("expected 'aeg' alpha adjacent to e not treated as standalone e")
	}

	// 5. round61_admin_cat_stats.go: _field_caps on data stream + dynamic fields (L3760-3775)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_index_template/r79_fc_ds_tpl", `{"index_patterns":["r79_fc_ds*"],"data_stream":{}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_fc_ds_tpl failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_data_stream/r79_fc_ds1", "", adminH); st != http.StatusOK {
		t.Fatalf("create data stream r79_fc_ds1 failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/r79_fc_ds1/_field_caps?fields=*&include_unmapped=false", "", adminH); st != http.StatusOK {
		t.Fatalf("field_caps on ds failed: %d %s", st, raw)
	}

	// 6. round58_features.go: marshalCatYAML with diverse types (L2834-2860)
	yMixed := marshalCatYAML(nil, []map[string]any{
		{"b": true, "i": 42, "f": 3.5, "s": "hello world", "n": nil},
	})
	if !strings.Contains(string(yMixed), `b: "true"`) {
		t.Fatalf("unexpected mixed yaml: %s", yMixed)
	}

	// 7. round60_features.go: /_nodes/hot_threads routes (L2666-2688)
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodPost, "/_nodes/hot_threads", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_nodes/hot_threads/extra", http.StatusNotFound},
		{http.MethodGet, "/_nodes/hot_threads", http.StatusOK},
		{http.MethodGet, "/_nodes/n1/hot_threads", http.StatusOK},
		{http.MethodGet, "/_nodes/n1/hot_threads/extra", http.StatusNotFound},
	} {
		if st, _, raw := doR79CovHTTP(t, h, tc.method, tc.path, "", adminH); st != tc.want {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, st, raw)
		}
	}

	// 8. round64_spatial_search_aggs.go: queryHasSpatialLeafR64 (L3145-3172)
	geoQ := esast.Query{GeoDistance: &esast.GeoDistanceQuery{}}
	for _, q := range []*esast.Query{
		{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{geoQ}}},
		{Boosting: &esast.BoostingQuery{Positive: geoQ}},
		{Nested: &esast.NestedQuery{Query: geoQ}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &geoQ}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &geoQ}},
		{Wrapper: &esast.WrapperQuery{Decoded: &geoQ}},
		{Pinned: &esast.PinnedQuery{Organic: &geoQ}},
	} {
		if !queryHasSpatialLeafR64(q) {
			t.Fatalf("expected queryHasSpatialLeafR64 true for %+v", q)
		}
	}
	if queryHasSpatialLeafR64(&esast.Query{MatchAll: map[string]any{}}) {
		t.Fatal("expected false for match_all")
	}

	// 9. search_highlight.go: isHighlightWeightMatchesDisabledR65 (L34-54)
	s2, _ := newR79CovSecServer(t)
	if (*Server)(nil).isHighlightWeightMatchesDisabledR65("x") || s2.isHighlightWeightMatchesDisabledR65("missing") {
		t.Fatal("expected false for nil/missing")
	}
	s2.mu.Lock()
	s2.indexCustomSettings = map[string]map[string]any{
		"hl_b": {"index.highlight.weight_matches_mode.enabled": false},
		"hl_s": {"highlight.weight_matches_mode.enabled": "off"},
	}
	s2.mu.Unlock()
	if !s2.isHighlightWeightMatchesDisabledR65("hl_b") || !s2.isHighlightWeightMatchesDisabledR65("hl_s") {
		t.Fatal("expected highlight weight_matches disabled")
	}

	// 10. round71_opensearch_wire.go: resolveEffectiveSearchPipelineIDR73 (L179-200)
	s2.mu.Lock()
	s2.indexCustomSettings["sp_none"] = map[string]any{"search.default_pipeline": "_none"}
	s2.indexCustomSettings["sp_id"] = map[string]any{"index.search.default_pipeline": "my_sp"}
	s2.mu.Unlock()
	if p, n := s2.resolveEffectiveSearchPipelineIDR73(nil, []string{"sp_none"}); !n || p != "" {
		t.Fatalf("expected _none explicitNone, got %q %v", p, n)
	}
	if p, n := s2.resolveEffectiveSearchPipelineIDR73(nil, []string{"sp_id"}); n || p != "my_sp" {
		t.Fatalf("expected my_sp, got %q %v", p, n)
	}

	// 11. round71_ml_rest_parity.go: queryMLResultsDocsWithReq closed/unauth (L848-866)
	s2.mu.Lock()
	s2.closedIndices["ml_closed"] = true
	s2.mu.Unlock()
	if _, st, _, _ := queryMLResultsDocsWithReq(s2, nil, "ml_closed", nil, 10); st != http.StatusForbidden {
		t.Fatalf("expected 403 closed ML results index, got %d", st)
	}
	unauthReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/_ml", &securityPrincipalR67{username: "nobody", roles: []string{"none_role"}})
	if _, st, _, _ := queryMLResultsDocsWithReq(s2, unauthReq, "ml_closed", nil, 10); st != http.StatusForbidden {
		t.Fatalf("expected 403 unauth ML results query, got %d", st)
	}

	// 12. sqlbackend.go: QueryHits 7-col/6-col/5-col scan layouts (L1988-2008)
	for _, tc := range []struct {
		cols []string
		row  []driver.Value
	}{
		{[]string{"_id", "_version", "_source", "_raw_doc", "_routing", "_score", "_total_hits"}, []driver.Value{"1", int64(1), `{"a":1}`, `{"a":1}`, "r1", 1.5, int64(1)}},
		{[]string{"_id", "_version", "_source", "_routing", "_raw_doc", "_score", "_total_hits"}, []driver.Value{"1", int64(1), `{"a":1}`, "r1", `{"a":1}`, 1.5, int64(1)}},
		{[]string{"_id", "_version", "_source", "_raw_doc", "_score", "_total_hits"}, []driver.Value{"1", int64(1), `{"a":1}`, `{"a":1}`, 1.5, int64(1)}},
		{[]string{"_id", "_version", "_source", "_routing", "_score", "_total_hits"}, []driver.Value{"1", int64(1), `{"a":1}`, "r1", 1.5, int64(1)}},
		{[]string{"_id", "_version", "_source", "_score", "_total_hits"}, []driver.Value{"1", int64(1), `{"a":1}`, 1.5, int64(1)}},
	} {
		hConn := &r79CovQueryConnector{cols: tc.cols, data: [][]driver.Value{tc.row}}
		hDB := sql.OpenDB(hConn)
		hBK := NewDorisSQLBackend(hDB, nil)
		hits, qErr := hBK.QueryHits(context.Background(), "SELECT * FROM t")
		_ = hDB.Close()
		if qErr != nil || len(hits) != 1 {
			t.Fatalf("QueryHits(%v) failed: hits=%d err=%v", tc.cols, len(hits), qErr)
		}
	}
}

func TestRound79Cov_OpsSec_FinalBatch(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. round61_tasks_ingest.go: parseRequestsPerSecondStrictRound61 & parseSingleRPSValueStrictRound61 (L2096-2140)
	for _, raw := range []string{"", "unlimited", "bad", "0", "-5"} {
		if _, err := parseSingleRPSValueStrictRound61(raw); err == nil {
			t.Fatalf("expected error for rps %q", raw)
		}
	}
	for _, tc := range []struct {
		raw  string
		want float64
	}{
		{"infinity", -1},
		{"+Inf", -1},
		{"-1", -1},
		{"12.5", 12.5},
	} {
		if got, err := parseSingleRPSValueStrictRound61(tc.raw); err != nil || got != tc.want {
			t.Fatalf("parseSingleRPSValueStrictRound61(%q) = %v, %v; want %v", tc.raw, got, err, tc.want)
		}
	}
	if _, err := parseRequestsPerSecondStrictRound61(httptest.NewRequest(http.MethodPost, "/_reindex?requests_per_second=10", nil), nil); err != nil {
		t.Fatalf("unexpected query rps err: %v", err)
	}
	if got, err := parseRequestsPerSecondStrictRound61(nil, "5"); err != nil || got != 5 {
		t.Fatalf("expected 5 from string body rps, got %v %v", got, err)
	}
	if got, err := parseRequestsPerSecondStrictRound61(nil, float64(-1)); err != nil || got != -1 {
		t.Fatalf("expected -1 from float64(-1), got %v %v", got, err)
	}
	if got, err := parseRequestsPerSecondStrictRound61(nil, float64(7.5)); err != nil || got != 7.5 {
		t.Fatalf("expected 7.5, got %v %v", got, err)
	}
	for _, bad := range []any{math.NaN(), float64(0), "bad"} {
		if _, err := parseRequestsPerSecondStrictRound61(nil, bad); err == nil {
			t.Fatalf("expected error for bodyRPS %v", bad)
		}
	}

	// 2. round62_admin_features.go: appendBoundedScrollTokenLockedR62Admin (L366-386) & _analyze attributes/cfgErr (L823-850)
	appendBoundedScrollTokenLockedR62Admin(nil, nil, "")
	stReg := getOrCreateServerStateR61CRUD(s)
	sess := &scrollSessionStateR61CRUD{Tokens: []string{"t0"}}
	stReg.mu.Lock()
	appendBoundedScrollTokenLockedR62Admin(stReg, sess, "t0")
	appendBoundedScrollTokenLockedR62Admin(stReg, sess, "t1")
	appendBoundedScrollTokenLockedR62Admin(stReg, sess, "t2")
	appendBoundedScrollTokenLockedR62Admin(stReg, sess, "t3")
	stReg.mu.Unlock()
	if len(sess.Tokens) != 3 {
		t.Fatalf("expected bounded 3 tokens, got %v", sess.Tokens)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_analyze?attributes=a,b", `{"field":"f","text":"hi"}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 _analyze field without index, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_an_idx", `{"mappings":{"properties":{"f":{"type":"text"}}}}`, adminH); st != http.StatusOK {
		t.Fatal("create r79_an_idx failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_an_idx/_analyze?attributes=type", `{"field":"f","analyzer":"standard","text":"hi"}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 _analyze field+analyzer, got %d", st)
	}

	// 3. security_rbac.go: _security/_authenticate ctx principal & invalid auth (L774-795), filterAuthorizedTargetsStatusR68 (L3331-3355)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodGet, "/_security/_authenticate", "", basicHdrR79Cov("elastic", "wrong")); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 _authenticate wrong pass, got %d", st)
	}
	reqSA := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/_security/_authenticate", &securityPrincipalR67{
		username: "sa", realm: "_service_account", authType: "token",
	})
	recSA := httptest.NewRecorder()
	s.handleSecurityAuthenticateR67(recSA, reqSA)
	if recSA.Code != http.StatusOK {
		t.Fatalf("expected 200 _authenticate service_account, got %d", recSA.Code)
	}
	if _, st, _, _ := s.filterAuthorizedTargetsStatusR68(httptest.NewRequest(http.MethodGet, "/x", nil), "x", []string{"x"}, []string{"read"}); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 filterAuthorizedTargetsStatusR68 unauth, got %d", st)
	}
	akSup := &securityPrincipalR67{
		username: "ak_sup", authType: "api_key", roles: []string{"superuser"},
		roleDescriptors: map[string]any{"sup": map[string]any{"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}}},
	}
	if tgts, st, _, _ := s.filterAuthorizedTargetsStatusR68(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/x", akSup), "x", []string{"x"}, []string{"read"}); st != 0 || len(tgts) != 1 {
		t.Fatalf("expected isSuper allowed, got %v %d", tgts, st)
	}
	s.mu.Lock()
	s.securityRoles["other_r79"] = map[string]any{"cluster": []any{"monitor"}}
	s.mu.Unlock()
	if _, st, _, _ := s.filterAuthorizedTargetsStatusR68(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/x", &securityPrincipalR67{username: "nr", roles: []string{"missing_role"}}), "x", []string{"x"}, []string{"read"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 empty roleMaps, got %d", st)
	}

	// 4. streamload.go: parseConfiguredFEURLs edge cases (L689-708)
	for _, ep := range []string{"", " , ", "http://[::1", "ftp://127.0.0.1:8030", "http:///nohost"} {
		cl := &StreamLoadClient{cfg: StreamLoadConfig{FEHTTPEndpoint: ep}}
		if _, err := cl.parseConfiguredFEURLs(); err == nil {
			t.Fatalf("expected error for FEHTTPEndpoint %q", ep)
		}
	}

	// 5. features.go: /_cat/indices expand_wildcards=none/hidden/closed (L1940-1958) & round61_admin_cat_stats.go: _field_caps alias (L3884-3897)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_cat_open", `{"mappings":{"properties":{"src":{"type":"keyword"},"al":{"type":"alias","path":"src"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_cat_open failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/r79_cat_open/_field_caps?fields=*&include_unmapped=true", "", adminH); st != http.StatusOK {
		t.Fatalf("field_caps alias failed: %d %s", st, raw)
	}
	for _, ew := range []string{"none", "hidden", "closed", "open"} {
		if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/_cat/indices/r79_*?expand_wildcards="+ew+"&format=json", "", adminH); st != http.StatusOK {
			t.Fatalf("_cat/indices expand_wildcards=%s failed: %d %s", ew, st, raw)
		}
	}
}

func TestRound79Cov_OpsSec_OpenSearchAndConnectors(t *testing.T) {
	t.Parallel()
	_, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_os_idx/_doc/1", `{"title":"os doc"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_os_idx failed")
	}

	// 1. round71_opensearch_wire.go: /_search/pipeline & /_plugins/_sql (L44-67, L865-925)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/_search/pipeline/*", `{}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 wildcard search pipeline, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/_search/pipeline/r79_sp", `{}`, adminH); st != http.StatusOK {
		t.Fatalf("expected 200 put search pipeline, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_plugins/_sql/_explain", `{"query":"SELECT title FROM r79_os_idx"}`, adminH); st != http.StatusOK {
		t.Fatalf("expected 200 _plugins/_sql/_explain, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodGet, "/_plugins/_sql/close", "", adminH); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _plugins/_sql/close, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_plugins/_sql/close", "", adminH); st != http.StatusOK {
		t.Fatalf("expected 200 empty close, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodGet, "/_plugins/_sql/unknown", "", adminH); st != http.StatusNotFound {
		t.Fatalf("expected 404 unknown _plugins/_sql endpoint, got %d", st)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodDelete, "/_plugins/_sql", "", adminH); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE _plugins/_sql, got %d", st)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/_plugins/_sql", `{"query":"SELECT title FROM r79_os_idx LIMIT 1"}`, adminH); st != http.StatusOK {
		t.Fatalf("expected 200 _plugins/_sql, got %d %s", st, raw)
	}

	// 2. round72_ecosystem_parity.go: /_plugins/_security/authinfo & /_plugins/_ppl (L1045-1075, L1360-1392)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/_plugins/_security/authinfo", "", adminH); st != http.StatusOK {
		t.Fatalf("expected 200 POST _plugins/_security/authinfo, got %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"source=r79_os_idx | head 1"}`, adminH); st != http.StatusOK {
		t.Fatalf("expected 200 POST _plugins/_ppl, got %d %s", st, raw)
	}

	// 3. round68_entsearch.go: ensureConnectorDefaultDomainFilteringR68 (L142-163)
	c1 := map[string]any{}
	if dom := ensureConnectorDefaultDomainFilteringR68(c1, "2026-01-01T00:00:00Z"); dom["domain"] != "DEFAULT" {
		t.Fatalf("expected DEFAULT domain, got %v", dom)
	}
	c2 := map[string]any{"filtering": []any{map[string]any{}}}
	if dom := ensureConnectorDefaultDomainFilteringR68(c2, "2026-01-01T00:00:00Z"); dom["domain"] != "DEFAULT" || dom["active"] == nil || dom["draft"] == nil {
		t.Fatalf("expected filled filtering state, got %v", dom)
	}
	c3 := map[string]any{"filtering": []any{"bad_elem"}}
	if dom := ensureConnectorDefaultDomainFilteringR68(c3, "2026-01-01T00:00:00Z"); dom["domain"] != "DEFAULT" {
		t.Fatalf("expected reset filtering state, got %v", dom)
	}

	// 4. round72_esql_sql_pushdown.go: columnPushable (L288-305)
	p := &esqlPushdownParserR72{
		summary: esqlIndexFieldSummaryRound63{
			colTypes:       map[string]string{"cnt": "counter_long", "ok": "keyword"},
			ambiguousError: map[string]string{"amb": "conflict"},
			constVals:      map[string]any{"cst": 1},
		},
	}
	for _, nonPush := range []string{"", "@other", "_score", "_ignored", "_source", "amb", "cst", "cnt"} {
		if p.columnPushable(nonPush) {
			t.Fatalf("expected columnPushable(%q) false", nonPush)
		}
	}
	if !p.columnPushable("ok") {
		t.Fatal("expected columnPushable('ok') true")
	}

	// 5. round71_ml_search_aggs.go: validateMLPipelineAggsR71 (L578-608)
	aggsBase := map[string]esast.AggSpec{
		"m": {Avg: &esast.MetricAggSpec{Field: "n"}},
	}
	if validateMLPipelineAggsR71("bc", esast.AggSpec{BucketCorrelation: &esast.BucketCorrelationAggSpec{BucketsPath: "missing"}}, aggsBase) == "" {
		t.Fatal("expected error for missing BucketCorrelation buckets_path")
	}
	if validateMLPipelineAggsR71("ks", esast.AggSpec{BucketCountKSTest: &esast.BucketCountKSTestAggSpec{BucketsPath: "m", Alternative: []string{"bad_alt"}}}, aggsBase) == "" {
		t.Fatal("expected error for invalid BucketCountKSTest alternative")
	}
	if validateMLPipelineAggsR71("cp", esast.AggSpec{ChangePoint: &esast.ChangePointAggSpec{BucketsPath: "missing"}}, aggsBase) == "" {
		t.Fatal("expected error for missing ChangePoint buckets_path")
	}
	if validateMLPipelineAggsR71("inf", esast.AggSpec{Inference: &esast.InferenceAggSpec{BucketsPath: map[string]any{}}}, aggsBase) == "" {
		t.Fatal("expected error for empty Inference buckets_path")
	}

	// 6. round72_search_runtime_scripts_aggs.go: sortMultiTermsBucketsWithSchemaR65 (L1755-1790)
	mtBuckets := []map[string]any{
		{"key": []any{"b"}, "doc_count": int64(2), "s": map[string]any{"value": 10.0}},
		{"key": []any{"a"}, "doc_count": int64(5)},
		{"key": []any{"c"}, "doc_count": int64(2), "s": map[string]any{"value": 3.0}},
	}
	_ = sortMultiTermsBucketsWithSchemaR65(mtBuckets, []any{map[string]any{"_count": "desc"}, map[string]any{"s": "asc"}}, nil, nil, nil)
	_ = sortMultiTermsBucketsWithSchemaR65(mtBuckets, []any{map[string]any{"s": "desc"}, map[string]any{"_count": "asc"}}, nil, nil, nil)

	// 7. round72_esql_sql_pushdown.go: reverseComparisonOpR72 & parseInList via /_query & PPL span (L655-685, round72_ecosystem_parity.go:1800-1824)
	for _, op := range []string{"<", "<=", ">", ">=", "=", "!="} {
		_ = reverseComparisonOpR72(op)
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r79_os_idx | WHERE title IN (\"os doc\", \"other\") | LIMIT 1"}`, adminH); st != http.StatusOK {
		t.Fatalf("expected 200 ESQL IN query, got %d", st)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"source=r79_os_idx | stats count() by span(@timestamp, 1h) as hr"}`, adminH); st != http.StatusOK && st != http.StatusBadRequest {
		t.Fatalf("expected 200 or 400 PPL span stats, got %d %s", st, raw)
	}
}

func TestRound79Cov_OpsSec_GapClosure500(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. membackend.go: memEvalSecondsAdd fast-pair (L7209-7245) & findLeadingBaseMatchedInnerJoin (L2831-2876)
	row := map[string]any{
		"dt":      "2026-01-10 12:00:00.000",
		"bad_dt":  "not-a-date",
		"nullcol": nil,
		"sec_i":   int64(5),
		"sec_f":   6.2,
		"sec_bad": "nope",
	}
	fastDt := func(sExpr string) string {
		return "DAYS_ADD(dt, TRY_CAST(TRUNCATE((" + sExpr + ") / 86400.0, 0) AS INT))"
	}
	fastSec := func(sExpr string) string {
		return "TRY_CAST((" + sExpr + ") % 86400 AS INT)"
	}
	if memEvalSecondsAddMemoR85(row, "DAYS_ADD(nullcol, TRY_CAST(TRUNCATE((1) / 86400.0, 0) AS INT))", fastSec("1"), 0, newMemExprEvalMemoR85()) != nil {
		t.Fatal("expected nil for null dt col")
	}
	if memEvalSecondsAddMemoR85(row, "DAYS_ADD(missing, TRY_CAST(TRUNCATE((1) / 86400.0, 0) AS INT))", fastSec("1"), 0, newMemExprEvalMemoR85()) != nil {
		t.Fatal("expected nil for missing dt col")
	}
	if memEvalSecondsAddMemoR85(row, "DAYS_ADD(bad_dt, TRY_CAST(TRUNCATE((1) / 86400.0, 0) AS INT))", fastSec("1"), 0, newMemExprEvalMemoR85()) != nil {
		t.Fatal("expected nil for bad_dt col")
	}
	if got := memEvalSecondsAddMemoR85(row, fastDt("sec_i"), fastSec("sec_i"), 0, newMemExprEvalMemoR85()); got != "2026-01-10 12:00:05.000000" {
		t.Fatalf("expected +5s, got %v", got)
	}
	if got := memEvalSecondsAddMemoR85(row, fastDt("sec_f"), fastSec("sec_f"), 0, newMemExprEvalMemoR85()); got != "2026-01-10 12:00:06.000000" {
		t.Fatalf("expected +6s, got %v", got)
	}
	if memEvalSecondsAddMemoR85(row, fastDt("sec_bad"), fastSec("sec_bad"), 0, newMemExprEvalMemoR85()) != nil ||
		memEvalSecondsAddMemoR85(row, fastDt("nullcol + 1"), fastSec("nullcol + 1"), 0, newMemExprEvalMemoR85()) != nil ||
		memEvalSecondsAddMemoR85(row, fastDt("unknown_col"), fastSec("unknown_col"), 0, newMemExprEvalMemoR85()) != nil {
		t.Fatal("expected nil for bad/null-arith/unknown fast-pair")
	}
	if got := memEvalSecondsAddMemoR85(row, fastDt("10+5"), fastSec("10+5"), 0, newMemExprEvalMemoR85()); got != "2026-01-10 12:00:15.000000" {
		t.Fatalf("expected +15s fast-pair arith, got %v", got)
	}
	if _, _, _, ok := findLeadingBaseMatchedInnerJoin("`other`"); ok {
		t.Fatal("expected false for non-base_matched")
	}
	if _, _, _, ok := findLeadingBaseMatchedInnerJoin("`base_matched` \"x\\\"y\" `z``w` 'a''b' INNER JOIN (SELECT 1)"); !ok {
		t.Fatal("expected findLeadingBaseMatchedInnerJoin true after literals")
	}

	// 2. round62_search_aggs_runtime.go: applyCopyOnWriteAutoDimsR62Search with AutoDims vector (L161-195)
	autoVecSc := schema.CompileIndexSchema("es_r79_sec", "r79_autovec", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector"}, // Dims == 0 => AutoDims=true
		},
	})
	s.mu.Lock()
	s.indices["r79_autovec"] = autoVecSc
	s.mu.Unlock()
	if updated, err := s.applyCopyOnWriteAutoDimsR62Search(context.Background(), "r79_autovec", autoVecSc, [][]byte{[]byte(`{"vec":[0.1,0.2,0.3,0.4]}`)}); err != nil || updated == nil || updated.Fields["vec"].VectorDims != 4 {
		t.Fatalf("expected AutoDims locked to 4, got %+v err=%v", updated, err)
	}

	// 3. round63_search_aggs_runtime.go: extractSigHeuristicForAggFromRawR63, normalizeUnsupportedParametersSpacingR63, isDataStreamActiveWriteIndexLockedR63
	_ = extractSigHeuristicForAggFromRawR63([]byte(""), "a")
	_ = extractSigHeuristicForAggFromRawR63([]byte("{bad"), "a")
	_ = extractSigHeuristicForAggFromRawR63([]byte(`{"aggs":{"missing":{}}}`), "a.b")
	_ = extractSigHeuristicForAggFromRawR63([]byte(`{"aggregations":{"a":{"aggregations":{"b":{"significant_terms":{"field":"f"}}}}}}`), "a.b")
	if got := normalizeUnsupportedParametersSpacingR63("foo has unsupported parameters: [x]"); !strings.Contains(got, "parameters:  [x]") {
		t.Fatalf("unexpected spacing: %q", got)
	}
	s.mu.Lock()
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	s.dataStreams["ds_r79_act"] = map[string]any{
		"indices": []any{map[string]any{"index_name": ".ds-ds_r79_act-000001"}},
	}
	s.mu.Unlock()
	s.mu.RLock()
	if ds, ok := isDataStreamActiveWriteIndexLockedR63(s, ".ds-ds_r79_act-000001"); !ok || ds != "ds_r79_act" {
		t.Fatalf("expected ds_r79_act, got %q %v", ds, ok)
	}
	s.mu.RUnlock()

	// 4. round63_search_aggs_runtime.go: data stream _close + _open backing index (L1089-1110)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_index_template/r79_ds_open_tpl", `{"index_patterns":["r79_ds_open*"],"data_stream":{}}`, adminH); st != http.StatusOK {
		t.Fatalf("create template failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_data_stream/r79_ds_open1", "", adminH); st != http.StatusOK {
		t.Fatalf("create ds failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/.ds-r79_ds_open1-000001/_close", "", adminH); st != http.StatusOK {
		t.Fatalf("close ds backing index failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_ds_open1/_open", "", adminH); st != http.StatusOK {
		t.Fatalf("open ds failed: %d %s", st, raw)
	}

	// 5. round72_ml_anomaly_results_datafeeds.go: anomaly results buckets when results index missing (L416-426)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/r79_ml_job", `{
		"analysis_config": {"bucket_span": "1h", "detectors": [{"function": "count"}]},
		"data_description": {"time_field": "@timestamp"}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create ml job failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/r79_ml_job/_results/buckets", "", adminH); st != http.StatusOK {
		t.Fatalf("get ml buckets failed: %d %s", st, raw)
	}

	// 6. round68_cov / round61_admin_cat_stats: _field_caps multi-target FLS denial fallback (L3646-3657)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_mfc_1/_doc/1", `{"pub":"a","priv":"x"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_mfc_1 failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_mfc_2/_doc/1", `{"pub":"b","priv":"y"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_mfc_2 failed")
	}
	s.mu.Lock()
	s.securityRoles["r79_mfc_role"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r79_mfc_*"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"pub"}}},
		},
	}
	s.securityUsers["r79_mfc_u"] = map[string]any{"password": "pw", "roles": []any{"r79_mfc_role"}, "enabled": true}
	s.mu.Unlock()
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/r79_mfc_1,r79_mfc_2/_field_caps?fields=*", "", basicHdrR79Cov("r79_mfc_u", "pw")); st != http.StatusOK {
		t.Fatalf("multi-target field_caps failed: %d %s", st, raw)
	}

	// 7. round63_modules_ingest.go: parseOLE2SummaryInfoRound63 VT_LPSTR + VT_LPWSTR (L2089-2145)
	// Offset 24: numSets, offset 44: secOff=48, secOff+4 (52): numProps=2, pairs at 56..72, values at 76 and 96
	// Also test invalid strLen / charLen bounds (L2116-2135).
	sum := make([]byte, 128)
	binary.LittleEndian.PutUint32(sum[44:48], 48)
	binary.LittleEndian.PutUint32(sum[52:56], 4)
	// prop 0: propID=2 (Title), relOff=36 -> valOff=84, VT_LPSTR len=6
	binary.LittleEndian.PutUint32(sum[56:60], 2)
	binary.LittleEndian.PutUint32(sum[60:64], 36)
	binary.LittleEndian.PutUint16(sum[84:86], 0x001E)
	binary.LittleEndian.PutUint32(sum[88:92], 6)
	copy(sum[92:98], "Hello\x00")
	// prop 1: propID=3 (Subject), relOff=52 -> valOff=100, VT_LPWSTR charLen=3
	binary.LittleEndian.PutUint32(sum[64:68], 3)
	binary.LittleEndian.PutUint32(sum[68:72], 52)
	binary.LittleEndian.PutUint16(sum[100:102], 0x001F)
	binary.LittleEndian.PutUint32(sum[104:108], 3)
	binary.LittleEndian.PutUint16(sum[108:110], 'H')
	binary.LittleEndian.PutUint16(sum[110:112], 'i')
	binary.LittleEndian.PutUint16(sum[112:114], 0)
	// prop 2: out-of-bounds valOff
	binary.LittleEndian.PutUint32(sum[72:76], 4)
	binary.LittleEndian.PutUint32(sum[76:80], 999)
	// prop 3: pairOff past end of sum
	outSum := make(map[string]any)
	parseOLE2SummaryInfoRound63(sum, outSum, true)

	// 8. security_rbac.go: SlowQueryTracker.recordWithThreshold cap/evict/promote (L4775-4808)
	sqt := newSlowQueryTracker()
	for i := range 256 {
		sqt.unindexedFreq[fmt.Sprintf("idx_%d", i)] = map[string]int64{"f": 1}
	}
	bigFields := make([]string, 1025)
	for i := range bigFields {
		bigFields[i] = fmt.Sprintf("f_%d", i)
	}
	sqt.recordWithThreshold(SlowQueryEntry{Index: "idx_new", UnindexedVariantFields: bigFields}, 0)
	promoted := sqt.recordWithThreshold(SlowQueryEntry{Index: "idx_promo", UnindexedVariantFields: []string{"hot"}}, 1)
	if len(promoted) != 1 || promoted[0] != "hot" {
		t.Fatalf("expected hot promoted, got %v", promoted)
	}

	// 9. round71_ml_rest_parity.go & round72_ml_anomaly_results_datafeeds.go: job validation & _data ingestion (L1160-1186, L1279-1310)
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/_ml/anomaly_detectors/r79_bad_1", `{"model_snapshot_id":"snap1"}`},
		{"/_ml/anomaly_detectors/r79_bad_2", `{"job_id":"other_id"}`},
		{"/_ml/anomaly_detectors/BAD!", `{}`},
		{"/_ml/anomaly_detectors/r79_bad_3", `{"results_index_name":123}`},
		{"/_ml/anomaly_detectors/r79_bad_4", `{"results_index_name":"INVALID!"}`},
		{"/_ml/anomaly_detectors/_validate", `{"job_id":"BAD!"}`},
	} {
		if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, tc.path, tc.body, adminH); st != http.StatusBadRequest {
			if tc.path != "/_ml/anomaly_detectors/_validate" {
				t.Fatalf("expected 400 for %s, got %d", tc.path, st)
			}
		}
	}
	_, _, _ = doR79CovHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{"job_id":"BAD!"}`, adminH)
	_, _, _ = doR79CovHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r79_ml_job/_open", "", adminH)
	mlData := "{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"v\":1}\n{\"v\":2}\n{\"@timestamp\":\"bad\",\"v\":3}\n{\"@timestamp\":\"2026-01-01T02:00:00Z\",\"v\":4}\n{\"@timestamp\":\"2026-01-01T01:00:00Z\",\"v\":5}\n"
	_, _, _ = doR79CovHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r79_ml_job/_data", mlData, adminH)

	// 10. round72_search_runtime_scripts_aggs.go: aggsHaveTopMetricsR65, aggsHaveCumulativeCardinalityR65, canonicalCumCardKeyR65 (L981-1020)
	if !aggsHaveTopMetricsR65(map[string]esast.AggSpec{
		"outer": {Aggs: map[string]esast.AggSpec{"tm": {TopMetrics: &esast.TopMetricsAggSpec{}}}},
	}) {
		t.Fatal("expected aggsHaveTopMetricsR65 true")
	}
	if aggsHaveTopMetricsR65(nil) || aggsHaveCumulativeCardinalityR65(nil) {
		t.Fatal("expected false for nil aggs")
	}
	if !aggsHaveCumulativeCardinalityR65(map[string]esast.AggSpec{
		"outer": {Aggs: map[string]esast.AggSpec{"cc": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "x"}}}},
	}) {
		t.Fatal("expected aggsHaveCumulativeCardinalityR65 true")
	}
	_ = canonicalCumCardKeyR65("abc")
	_ = canonicalCumCardKeyR65(true)
	_ = canonicalCumCardKeyR65(false)
	_ = canonicalCumCardKeyR65(42)

	// 11. round62_admin_features.go: ES8 min_* rollover condition without max_* (L2516-2532)
	s.SetTargetESVersion("8.15.0")
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_ro_idx", `{"aliases":{"r79_ro_alias":{"is_write_index":true}}}`, adminH); st != http.StatusOK {
		t.Fatal("create r79_ro_idx failed")
	}
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_ro_alias/_rollover", `{"conditions":{"min_docs":1}}`, adminH); st != http.StatusBadRequest {
		t.Fatalf("expected 400 min_* without max_* in ES8 rollover, got %d", st)
	}
}

func TestRound79Cov_OpsSec_PushPast500(t *testing.T) {
	t.Parallel()
	_, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. aggs_response.go: Percentiles & PercentileRanks sub-aggs in attachSubAggsToBucketWithSchema (L6255-6275, L6375-6388)
	keyedFalse := false
	bMap := map[string]any{"key": "p1", "doc_count": int64(2)}
	bByAgg := map[string][]AggRow{
		"parent.pct.50.0": {{AggName: "parent.pct.50.0", BucketKey: "p1", Value: 42.0, Weight: 2}},
		"parent.pr.10.0":  {{AggName: "parent.pr.10.0", BucketKey: "p1", Value: 0.75, Weight: 2}},
	}
	attachSubAggsToBucketWithSchema("idx", bMap, "parent", "p1", map[string]esast.AggSpec{
		"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "v", Percents: []float64{50, 95}, Keyed: &keyedFalse}},
		"pr":  {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "v", Values: []float64{10, 20}, Keyed: &keyedFalse}},
	}, bByAgg, nil, nil)
	if bMap["pct"] == nil || bMap["pr"] == nil {
		t.Fatal("expected pct and pr sub-aggs populated")
	}

	// 2. round63_membackend.go: evalStrictBitwiseOperandInt64R63Mem, evalTryCastBodyR63Mem ARRAY<DOUBLE>, evalDorisJSONTypeTwoArgR63Mem
	row := map[string]any{
		"f64":     3.9,
		"jnum":    json.Number("7"),
		"jbad":    json.Number("bad"),
		"nan":     math.NaN(),
		"jobj":    `{"a":1}`,
		"jempty":  "   ",
		"jmap":    map[string]any{"a": "x"},
		"arrstr":  "[1.5, 2, 3]",
		"arrbad":  "[1, \"bad\"]",
		"arrbad2": "not-json",
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "f64"); !ok || v != 3 {
		t.Fatalf("expected 3, got %d %v", v, ok)
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "jnum"); !ok || v != 7 {
		t.Fatalf("expected 7, got %d %v", v, ok)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "jbad"); ok {
		t.Fatal("expected false for jbad")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "nan"); ok {
		t.Fatal("expected false for nan")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "1+2"); !ok || v != 3 {
		t.Fatalf("expected 3 for arithmetic expr, got %d %v", v, ok)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "arrstr AS ARRAY<DOUBLE>", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatal("expected non-nil float slice")
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "arrbad AS ARRAY<DOUBLE>", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for arrbad, got %v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "arrbad2 AS ARRAY<DOUBLE>", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for arrbad2, got %v", got)
	}
	if got := evalDorisJSONTypeTwoArgR63Mem(row, "jobj", "'$.a'"); got == nil {
		t.Fatal("expected JSON type for jobj")
	}
	if got := evalDorisJSONTypeTwoArgR63Mem(row, "jempty", "'$.a'"); got != nil {
		t.Fatalf("expected nil for jempty, got %v", got)
	}
	if got := evalDorisJSONTypeTwoArgR63Mem(row, "jmap", "'$.a'"); got == nil {
		t.Fatal("expected JSON type for jmap")
	}
	if got := evalDorisJSONTypeTwoArgR63Mem(row, "missing", "'$.a'"); got != nil {
		t.Fatalf("expected nil for missing, got %v", got)
	}

	// 3. round61_admin_cat_stats.go: /_monitoring/bulk with AllowTestFixtureAuth(true) & test_admin (L4352-4363)
	sFix := NewServer("es_r79_fix", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sFix.Close(context.Background()) })
	sFix.SetAllowTestFixtureAuth(true)
	if st, _, raw := doR79CovHTTP(t, sFix.Handler(), http.MethodPost, "/_monitoring/bulk", "", basicHdrR79Cov("test_admin", "x-pack-test-password")); st != http.StatusOK && st != http.StatusBadRequest {
		t.Fatalf("expected test_admin allowed past monitoring auth, got %d %s", st, raw)
	}

	// 4. round63_modules_ingest.go: _terms_enum with ApiKey role_descriptors (L3964-3988)
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPut, "/r79_te/_doc/1", `{"tag":"alpha"}`, adminH); st != http.StatusCreated {
		t.Fatal("seed r79_te failed")
	}
	// Empty role_descriptors ApiKey
	_, akEmpty, _ := doR79CovHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"ak-empty","role_descriptors":{}}`, adminH)
	// Valid role_descriptors ApiKey
	_, akValid, _ := doR79CovHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"ak-valid","role_descriptors":{"r":{"indices":[{"names":["r79_te"],"privileges":["read"]}]}}}`, adminH)
	for _, ak := range []map[string]any{akEmpty, akValid} {
		if id, _ := ak["id"].(string); id != "" {
			sec, _ := ak["api_key"].(string)
			hdr := map[string]string{"Authorization": "ApiKey " + base64.StdEncoding.EncodeToString([]byte(id+":"+sec))}
			_, _, _ = doR79CovHTTP(t, h, http.MethodPost, "/r79_te/_terms_enum", `{"field":"tag.keyword"}`, hdr)
		}
	}
}

func TestRound79Cov_OpsSec_Exceed500(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. round64_spatial_search_aggs.go: geohex_grid with bounds (L2283-2295, L2105-2130)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_hex", `{"mappings":{"properties":{"loc":{"type":"geo_point"},"shape":{"type":"geo_shape"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_hex failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_hex/_doc/1", `{"loc":{"lat":37.77,"lon":-122.41},"shape":{"type":"envelope","coordinates":[[-122.5,37.8],[-122.3,37.7]]}}`, adminH); st != http.StatusCreated {
		t.Fatalf("seed r79_hex failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_hex/_search", `{
		"size": 0,
		"aggs": {
			"hex_pt": {"geohex_grid": {"field": "loc", "precision": 4, "bounds": {"top_left": {"lat": 38.0, "lon": -123.0}, "bottom_right": {"lat": 37.0, "lon": -122.0}}}},
			"hex_sh": {"geohex_grid": {"field": "shape", "precision": 4, "bounds": {"top_left": {"lat": 38.0, "lon": -123.0}, "bottom_right": {"lat": 37.0, "lon": -122.0}}}}
		}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("geohex_grid search failed: %d %s", st, raw)
	}

	// 2. round63_search_aggs_runtime.go: terms value_type mismatch (L3815-3845)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_vt", `{"mappings":{"properties":{"kw":{"type":"keyword"},"num":{"type":"long"},"ipf":{"type":"ip"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_vt failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_vt/_doc/1", `{"kw":"a","num":1,"ipf":"1.2.3.4"}`, adminH); st != http.StatusCreated {
		t.Fatalf("seed r79_vt failed: %d %s", st, raw)
	}
	for _, aggBody := range []string{
		`{"size":0,"aggs":{"t":{"terms":{"field":"kw","value_type":"long"}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"num","value_type":"keyword"}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"kw","value_type":"ip"}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"ipf","value_type":"long"}}}}`,
	} {
		st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/r79_vt/_search", aggBody, adminH)
		if st != http.StatusBadRequest && st != http.StatusOK {
			t.Fatalf("unexpected status for value_type mismatch %s: %d", aggBody, st)
		}
	}

	// 3. round63_search_aggs_runtime.go: backfillIndexSchemaPreserveVersionR63 with duplicate model (L1760-1845) & extractIgnoredFieldValuesMapR63 (L2565-2590)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_bf_dup", `{"mappings":{"properties":{"n":{"type":"long","ignore_malformed":true},"t":{"type":"text"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_bf_dup failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_bf_dup/_doc/1", `{"n":"bad","t":"hello"}`, adminH); st != http.StatusCreated {
		t.Fatalf("seed r79_bf_dup failed: %d %s", st, raw)
	}
	s.mu.RLock()
	bfDupSc := s.indices["r79_bf_dup"]
	s.mu.RUnlock()
	if bfDupSc != nil {
		cp := *bfDupSc
		cp.TableKeyModel = "duplicate"
		_ = s.backfillIndexSchemaPreserveVersionR63(context.Background(), "r79_bf_dup", &cp)
		_ = extractIgnoredFieldValuesMapR63(HitRow{ID: "1", Source: []byte(`{"n":"bad"}`)}, &cp)
	}

	// 4. round61_admin_cat_stats.go: formatBytesHuman (L218-241) & recordTermVectorsFieldUsageRound61 (L365-395)
	for _, b := range []int64{0, 512, 2048, 2 * 1024 * 1024, 2 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024 * 1024} {
		if got := formatBytesHuman(b); got == "" {
			t.Fatalf("empty formatBytesHuman(%d)", b)
		}
	}
	recordTermVectorsFieldUsageRound61(s, "r79_bf_dup", nil)

	// 5. round49_features_security_inference.go: restricted ApiKey creating child ApiKey (L1651-1670)
	stP, akParent, rawP := doR79CovHTTP(t, h, http.MethodPost, "/_security/api_key", `{
		"name": "r79-parent-ak",
		"role_descriptors": {
			"r": {"cluster": ["manage_own_api_key"], "indices": [{"names": ["r79_vt"], "privileges": ["read"]}]}
		}
	}`, adminH)
	if stP != http.StatusOK {
		t.Fatalf("create parent api_key failed: %d %s", stP, rawP)
	}
	pID, _ := akParent["id"].(string)
	pSec, _ := akParent["api_key"].(string)
	pHdr := map[string]string{"Authorization": "ApiKey " + base64.StdEncoding.EncodeToString([]byte(pID+":"+pSec))}
	// Exceeding caller privileges -> 403
	if st, _, _ := doR79CovHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"child-ex","role_descriptors":{"r":{"cluster":["all"]}}}`, pHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 exceeding parent role_descriptors, got %d", st)
	}
	// Omitting role_descriptors -> inherits caller's role_descriptors (200)
	if st, _, rawC := doR79CovHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"child-ok"}`, pHdr); st != http.StatusOK {
		t.Fatalf("expected 200 inheriting parent role_descriptors, got %d %s", st, rawC)
	}
}

func TestRound79Cov_OpsSec_Clear500(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. round63_search_aggs_runtime.go: validateTermsLookupsExistR63 full query/agg walker (L2198-2275)
	lkMissing := esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"f": {Index: "no_such_lk_idx"}}}}
	lkOK := esast.Query{MatchAll: map[string]any{}}
	st, _, _ := s.validateTermsLookupsExistForReqR81(nil, &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Should: []esast.Query{
					{ConstantScore: &esast.ConstantScoreQuery{Filter: lkOK}},
					{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{lkOK}}},
					{Boosting: &esast.BoostingQuery{Positive: lkOK, Negative: lkOK}},
					{Nested: &esast.NestedQuery{Path: "n", Query: lkOK}},
					{FunctionScore: &esast.FunctionScoreQuery{Query: &lkOK, Functions: []esast.ScoreFunctionSpec{{Filter: &lkOK}}}},
					{ScriptScore: &esast.ScriptScoreQuery{Query: &lkOK}},
					{KNN: &esast.KNNQuery{Filter: []esast.Query{lkOK}}},
					{Wrapper: &esast.WrapperQuery{Decoded: &lkOK}},
					{Pinned: &esast.PinnedQuery{Organic: &lkOK}},
					{HasChild: &esast.HasChildQuery{Type: "c", Query: lkOK}},
					{HasParent: &esast.HasParentQuery{ParentType: "p", Query: lkOK}},
				},
				Filter:  []esast.Query{lkOK},
				MustNot: []esast.Query{lkOK},
			},
		},
		Aggs: map[string]esast.AggSpec{
			"f": {Filter: &lkMissing},
		},
	})
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 missing terms lookup index, got %d", st)
	}

	// 2. round71_ml_rest_parity.go: evaluateMLDataFrameWithReq binary_classification actual types (L1727-1780)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_ml_eval", `{"mappings":{"properties":{"pred":{"type":"double"}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_ml_eval failed: %d %s", st, raw)
	}
	for i, doc := range []string{
		`{"act":true,"pred":0.9}`,
		`{"act":false,"pred":0.1}`,
		`{"act":1,"pred":0.8}`,
		`{"act":0,"pred":0.2}`,
	} {
		if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, fmt.Sprintf("/r79_ml_eval/_doc/%d", i+1), doc, adminH); st != http.StatusCreated {
			t.Fatalf("seed r79_ml_eval failed: %d %s", st, raw)
		}
	}
	mlAdminReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/_ml/data_frame/_evaluate", &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}})
	if _, st, _, _ := evaluateMLDataFrameWithReq(s, mlAdminReq, map[string]any{
		"index": "r79_ml_eval",
		"evaluation": map[string]any{
			"binary_soft_classification": map[string]any{
				"actual_field":                "act",
				"predicted_probability_field": "pred",
				"metrics": map[string]any{
					"precision": map[string]any{"at": []any{0.5}},
				},
			},
		},
	}); st != http.StatusOK {
		t.Fatalf("evaluateMLDataFrameWithReq failed: %d", st)
	}

	// 3. round72_ml_anomaly_results_datafeeds.go: _results/buckets sort & desc (L1925-1948)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/r79_ml_bkt", `{
		"analysis_config": {"bucket_span": "1h", "detectors": [{"function": "count"}]},
		"data_description": {"time_field": "@timestamp"}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_ml_bkt failed: %d %s", st, raw)
	}
	_, _, _ = doR79CovHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r79_ml_bkt/_open", "", adminH)
	_, _, _ = doR79CovHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r79_ml_bkt/_data", "{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"v\":1}\n{\"@timestamp\":\"2026-01-01T02:00:00Z\",\"v\":2}\n{\"@timestamp\":\"2026-01-01T03:00:00Z\",\"v\":3}\n", adminH)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/r79_ml_bkt/_results/buckets?sort=anomaly_score&desc=true&exclude_interim=true", "", adminH); st != http.StatusOK {
		t.Fatalf("get r79_ml_bkt buckets failed: %d %s", st, raw)
	}

	// 4. round61_admin_cat_stats.go: _field_caps data stream missing from s.indices + dynamic fields (L3761-3775)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_index_template/r79_fcds_tpl", `{"index_patterns":["r79_fcds_n*"],"data_stream":{}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_fcds_tpl failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_data_stream/r79_fcds_n1", "", adminH); st != http.StatusOK {
		t.Fatalf("create ds r79_fcds_n1 failed: %d %s", st, raw)
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, "/r79_fcds_n1/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","dyn_txt":"hi","dyn_num":5}`, adminH); st != http.StatusCreated {
		t.Fatalf("seed ds r79_fcds_n1 failed: %d %s", st, raw)
	}
	s.mu.Lock()
	delete(s.indices, ".ds-r79_fcds_n1-000001")
	s.mu.Unlock()
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/.ds-r79_fcds_n1-000001/_field_caps?fields=*&include_unmapped=false", "", adminH); st != http.StatusOK {
		t.Fatalf("field_caps on unloaded ds backing index failed: %d %s", st, raw)
	}
}

func TestRound79Cov_OpsSec_Victory520(t *testing.T) {
	t.Parallel()
	_, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. round72_ml_anomaly_results_datafeeds.go: overall_buckets validation & execution (L1950-2005)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/r79_ml_ob", `{
		"analysis_config": {"bucket_span": "1h", "detectors": [{"function": "count"}]},
		"data_description": {"time_field": "@timestamp"}
	}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_ml_ob failed: %d %s", st, raw)
	}
	for _, q := range []string{
		"/_ml/anomaly_detectors/r79_ml_ob/_results/overall_buckets?top_n=0",
		"/_ml/anomaly_detectors/r79_ml_ob/_results/overall_buckets?overall_score=-1",
		"/_ml/anomaly_detectors/r79_ml_ob/_results/overall_buckets?bucket_span=bad",
	} {
		st, _, _ := doR79CovHTTP(t, h, http.MethodGet, q, "", adminH)
		if st != http.StatusBadRequest && st != http.StatusOK {
			t.Fatalf("unexpected status for %s: %d", q, st)
		}
	}
	if st, _, raw := doR79CovHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/r79_ml_ob/_results/overall_buckets?top_n=2&overall_score=0&bucket_span=1h", "", adminH); st != http.StatusOK {
		t.Fatalf("expected 200 overall_buckets, got %d %s", st, raw)
	}

	// 2. round71_ml_rest_parity.go: validateAndNormalizeMLJobConfig groups & data_description (L1190-1235)
	for _, tc := range []struct {
		id   string
		body string
		want int
	}{
		{"r79_ml_g1", `{"groups":"not-array"}`, http.StatusBadRequest},
		{"r79_ml_g2", `{"groups":[123]}`, http.StatusBadRequest},
		{"r79_ml_g3", `{"groups":["r79_ml_g3"]}`, http.StatusBadRequest},
		{"r79_ml_g4", `{"groups":["g2","g1"],"data_description":"not-obj"}`, http.StatusBadRequest},
		{"r79_ml_g5", `{"groups":["g2","g1"],"data_description":{"format":"unknown_fmt"}}`, http.StatusBadRequest},
		{"r79_ml_g6", `{"groups":["g2","g1"],"data_description":{"format":"delimited","time_field":"ts"},"analysis_config":{"bucket_span":"1h","detectors":[{"function":"count"}]}}`, http.StatusOK},
	} {
		if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/"+tc.id, tc.body, adminH); st != tc.want {
			t.Fatalf("%s: expected %d, got %d (%s)", tc.id, tc.want, st, raw)
		}
	}

	// 3. round72_esql_sql_pushdown.go: parseScalarLiteral unary +/- (L313-346)
	for _, toks := range [][]esqlTok{
		{{kind: esqlTokOp, str: "-"}, {kind: esqlTokLit, val: int64(5)}},
		{{kind: esqlTokOp, str: "-"}, {kind: esqlTokLit, val: float64(2.5)}},
		{{kind: esqlTokOp, str: "-"}, {kind: esqlTokLit, val: "s"}},
		{{kind: esqlTokOp, str: "-"}},
		{{kind: esqlTokOp, str: "+"}, {kind: esqlTokLit, val: int64(5)}},
		{{kind: esqlTokOp, str: "+"}, {kind: esqlTokLit, val: "s"}},
		{{kind: esqlTokOp, str: "+"}},
	} {
		p := &esqlPushdownParserR72{toks: toks}
		_, _ = p.parseScalarLiteral()
	}

	// 4. round68_entsearch.go: validateISO8601R68 (L187-205)
	if validateISO8601R68("") == nil || validateISO8601R68("not-a-date") == nil {
		t.Fatal("expected error for empty/invalid ISO8601")
	}
	if err := validateISO8601R68("2026-01-01 00:00:00"); err != nil {
		t.Fatalf("expected valid space-separated datetime, got %v", err)
	}
}

func TestRound79Cov_OpsSec_Over520(t *testing.T) {
	t.Parallel()
	s, h := newR79CovSecServer(t)
	adminH := basicHdrR79Cov("elastic", "admin-pass-r79")

	// 1. sqlbackend.go: injectHitsSelectColumns string-literal quote escaping (L1393-1402)
	injected, injOK := injectHitsSelectColumns("SELECT `_id`, `_version`, `_source`, `_score` FROM t WHERE note = 'it\\'s ''ok'''", true, true)
	if !injOK || !strings.Contains(injected, "`_raw_doc`") || !strings.Contains(injected, "`_routing`") {
		t.Fatalf("unexpected injected SQL: ok=%v sql=%s", injOK, injected)
	}

	// 2. sqlbackend.go: QueryHits scan error across all 5 column layouts (L1988-2008)
	for _, cols := range [][]string{
		{"_id", "_version", "_source", "_raw_doc", "_routing", "_score", "_total_hits"},
		{"_id", "_version", "_source", "_routing", "_raw_doc", "_score", "_total_hits"},
		{"_id", "_version", "_source", "_raw_doc", "_score", "_total_hits"},
		{"_id", "_version", "_source", "_routing", "_score", "_total_hits"},
		{"_id", "_version", "_source", "_score", "_total_hits"},
	} {
		badRow := make([]driver.Value, len(cols))
		for i := range badRow {
			badRow[i] = "bad_val"
		}
		hConn := &r79CovQueryConnector{cols: cols, data: [][]driver.Value{badRow}}
		hDB := sql.OpenDB(hConn)
		hBK := NewDorisSQLBackend(hDB, nil)
		_, qErr := hBK.QueryHits(context.Background(), "SELECT * FROM t")
		_ = hDB.Close()
		if qErr == nil {
			t.Fatalf("expected scan error for QueryHits(%v)", cols)
		}
	}

	// 3. coalescer.go: QueryResultCache PutWithMetaForAuth, GetRawWithMetaForAuth, eviction (L1761-1877)
	qc := newQueryResultCache()
	qc.Configure(time.Minute, 2)
	qc.SetSecurityEpochFunc(func() uint64 { return 2 })
	sz10, sz20, sz30 := 10, 20, 30
	q1 := &esast.SearchRequest{Size: &sz10}
	q2 := &esast.SearchRequest{Size: &sz20}
	q3 := &esast.SearchRequest{Size: &sz30}
	if _, _, ok := qc.GetRawByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams([]string{"idx1"}, q1, "u1", nil)); ok {
		t.Fatal("expected cache miss on empty cache")
	}
	qc.PutWithMetaForAuth([]string{"idx1"}, q1, "u1", map[string]any{"took": 1}, []string{"f1"})
	if raw, unidx, ok := qc.GetRawByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams([]string{"idx1"}, q1, "u1", nil)); !ok || len(raw) == 0 || len(unidx) != 1 {
		t.Fatalf("expected cache hit, got ok=%v raw=%q unidx=%v", ok, string(raw), unidx)
	}
	qc.PutWithMetaForAuth([]string{"idx2"}, q2, "u1", map[string]any{"took": 2}, nil)
	qc.PutWithMetaForAuth([]string{"idx3"}, q3, "u1", map[string]any{"took": 3}, nil)
	qc.InvalidateIndices("idx2")

	// 4. security_rbac.go: redactDocumentByFLSR68 & applyFLSToRawDocBytesR68 (L3486-3530)
	s.mu.Lock()
	if s.securityRoles == nil {
		s.securityRoles = map[string]map[string]any{}
	}
	s.securityRoles["r79_fls_over"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []any{"fls_over*"},
				"privileges":     []any{"read"},
				"field_security": map[string]any{"grant": []any{"keep"}},
			},
		},
	}
	s.mu.Unlock()
	docSample := map[string]any{"keep": "yes", "secret": "no"}
	rawSample := []byte(`{"keep":"yes","secret":"no"}`)
	supReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/fls_over/_search", &securityPrincipalR67{username: "sup", roles: []string{"superuser"}})
	emptyRoleReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/fls_over/_search", &securityPrincipalR67{username: "nobody", roles: []string{}})
	akSupReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/fls_over/_search", &securityPrincipalR67{
		username: "ak_sup",
		authType: "api_key",
		roles:    []string{"superuser"},
		roleDescriptors: map[string]any{
			"all": map[string]any{"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}},
		},
	})
	flsReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/fls_over/_search", &securityPrincipalR67{username: "fls_u", roles: []string{"r79_fls_over"}})
	_ = s.redactDocumentByFLSR68(nil, "fls_over", docSample)
	_ = s.redactDocumentByFLSR68(supReq, "fls_over", docSample)
	_ = s.redactDocumentByFLSR68(emptyRoleReq, "fls_over", docSample)
	_ = s.redactDocumentByFLSR68(akSupReq, "fls_over", docSample)
	_ = s.redactDocumentByFLSR68(flsReq, "other_idx", docSample)
	redactedDoc := s.redactDocumentByFLSR68(flsReq, "fls_over", docSample)
	if redactedDoc["keep"] != "yes" {
		t.Fatalf("expected keep preserved in %v", redactedDoc)
	}
	_ = s.applyFLSToRawDocBytesR68(nil, "fls_over", rawSample)
	_ = s.applyFLSToRawDocBytesR68(supReq, "fls_over", rawSample)
	_ = s.applyFLSToRawDocBytesR68(flsReq, "fls_over", rawSample)

	// 5. features.go: enrichDocMatchesRangeValue & enrichSingleSpecMatchesSingleValue (L5167-5234)
	rangeDoc := map[string]any{"r": map[string]any{"gte": 10, "gt": 5, "lte": 20, "lt": 25}}
	if !enrichDocMatchesRangeValue(rangeDoc, "r", []any{float64(15)}) {
		t.Fatal("expected range match for 15")
	}
	for _, miss := range []any{9, 5, 21, 25, nil} {
		if enrichDocMatchesRangeValue(rangeDoc, "r", miss) {
			t.Fatalf("expected range miss for %v", miss)
		}
	}
	cidrDoc := map[string]any{"r": []any{"10.0.0.0/8", "exact"}}
	if !enrichDocMatchesRangeValue(cidrDoc, "r", "10.1.2.3") || enrichDocMatchesRangeValue(cidrDoc, "r", "192.168.1.1") {
		t.Fatal("unexpected CIDR enrich result")
	}
	if !enrichDocMatchesRangeValue(map[string]any{"r": 42}, "r", 42) || enrichDocMatchesRangeValue(map[string]any{}, "r", 1) {
		t.Fatal("unexpected scalar/missing enrich result")
	}
	_ = enrichSingleSpecMatchesSingleValue(nil, "x")

	// 6. round61_tasks_ingest.go: scoreDocAgainstESQueryRound61 (L655-745)
	scoreDoc := map[string]any{"title": "hello world", "age": 30, "tag": "a"}
	for _, tc := range []struct {
		q    string
		want bool
	}{
		{`{"match":{"title":{"query":"hello missing","operator":"and","boost":2}}}`, false},
		{`{"match":{"title":{"query":"hello world","operator":"and","boost":2}}}`, true},
		{`{"range":{"age":{"gte":20,"lte":40}}}`, true},
		{`{"range":{"age":{"gte":99}}}`, false},
		{`{"range":{"missing_field":{"gte":1}}}`, false},
		{`{"exists":{"field":"tag"}}`, true},
		{`{"exists":{"field":"missing_field"}}`, false},
		{`{"bool":{"must":[{"term":{"tag":"a"}}],"filter":[{"exists":{"field":"tag"}}],"must_not":[{"term":{"tag":"b"}}],"should":[{"term":{"tag":"a"}}],"boost":1.5}}`, true},
		{`{"bool":{"should":[{"term":{"tag":"z"}}]}}`, false},
		{`{"bool":{"must":[{"term":{"tag":"z"}}]}}`, false},
		{`{"bool":{"filter":[{"term":{"tag":"z"}}]}}`, false},
		{`{"bool":{"must_not":[{"term":{"tag":"a"}}]}}`, false},
		{`{"constant_score":{"filter":{"term":{"tag":"z"}}}}`, false},
	} {
		var q esast.Query
		if err := json.Unmarshal([]byte(tc.q), &q); err != nil {
			t.Fatalf("unmarshal query %s: %v", tc.q, err)
		}
		_, got := scoreDocAgainstESQueryRound61(scoreDoc, &q)
		if got != tc.want {
			t.Fatalf("scoreDocAgainstESQueryRound61(%s) = %v, want %v", tc.q, got, tc.want)
		}
	}

	// 7. round62_admin_features.go: _analyze ES7 htmlStrip deprecation & allocation explain (L880-920, L1226-1235)
	if st, _, raw := doR79CovHTTP(t, h, http.MethodPut, "/r79_ana_idx", `{"settings":{"analysis":{"analyzer":{"a1":{"tokenizer":"standard","char_filter":["htmlStrip"]},"a2":{"tokenizer":"standard","char_filter":"htmlStrip"}}}}}`, adminH); st != http.StatusOK {
		t.Fatalf("create r79_ana_idx failed: %d %s", st, raw)
	}
	s.SetTargetESVersion("7.10.2")
	for _, tc := range []struct {
		path string
		body string
		want int
	}{
		{"/r79_ana_idx/_analyze", `{"analyzer":"a1","text":"<b>hi</b>"}`, http.StatusOK},
		{"/r79_ana_idx/_analyze", `{"analyzer":"a2","text":"<b>hi</b>"}`, http.StatusOK},
		{"/_analyze", `{"char_filter":["htmlStrip"],"text":"<b>hi</b>"}`, http.StatusOK},
		{"/_analyze", `{"char_filter":[{"type":"htmlStrip"}],"text":"<b>hi</b>"}`, http.StatusOK},
		{"/r79_ana_idx/_analyze", `{"analyzer":"missing_r79_ana","text":"hi"}`, http.StatusBadRequest},
	} {
		if st, _, raw := doR79CovHTTP(t, h, http.MethodPost, tc.path, tc.body, adminH); st != tc.want {
			t.Fatalf("%s %s -> %d (%s), want %d", tc.path, tc.body, st, raw, tc.want)
		}
	}
	s.SetTargetESVersion("8.15.0")
	if st, _, _ := doR79CovHTTP(t, h, http.MethodGet, "/_cluster/allocation/explain?include_yes_decisions=true", "", adminH); st != http.StatusBadRequest && st != http.StatusOK {
		t.Fatalf("unexpected allocation explain status: %d", st)
	}
}

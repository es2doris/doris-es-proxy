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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r89fReq(t *testing.T, h http.Handler, method, target, body, user, pass string) (int, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestRound89CovF_SecurityStoresRBACAndStreamLoad(t *testing.T) {
	t.Parallel()

	t.Run("node_shutdown_and_privilege_store_caps_and_service_creds_403", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89f_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		srv.mu.Lock()
		srv.securityUsers["elastic"] = map[string]any{
			"username":          "elastic",
			"roles":             []string{"superuser"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
		}
		srv.securityRoles["r89f_lim"] = map[string]any{
			"indices": []any{map[string]any{"names": []any{"pub"}, "privileges": []any{"read"}}},
		}
		srv.securityUsers["lim"] = map[string]any{
			"username":          "lim",
			"roles":             []string{"r89f_lim"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("UserPass1!"),
		}
		srv.securityRoles["r89f_super_role"] = map[string]any{
			"cluster": []any{"all"},
			"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
		}
		srv.securityUsers["super2"] = map[string]any{
			"username":          "super2",
			"roles":             []string{"r89f_super_role"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("SuperPass1!"),
		}
		srv.securityRoles["r89f_mgr"] = map[string]any{
			"cluster": []any{"manage"},
			"indices": []any{map[string]any{"names": []any{"pub"}, "privileges": []any{"all"}}},
		}
		srv.securityUsers["mgr"] = map[string]any{
			"username":          "mgr",
			"roles":             []string{"r89f_mgr"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("MgrPass1!"),
		}
		srv.securityRoles["r89f_wild_ok"] = map[string]any{
			"indices": []any{map[string]any{"names": []any{"allowed_w*"}, "privileges": []any{"all"}}},
		}
		srv.securityUsers["wildok"] = map[string]any{
			"username":          "wildok",
			"roles":             []string{"r89f_wild_ok"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("WildPass1!"),
		}
		srv.mu.Unlock()
		h := srv.Handler()

		// Service credential token GET 403 (2433-2437) and credential GET 403 (2490-2494).
		if code, body := r89fReq(t, h, http.MethodGet, "/_security/service/elastic/fleet/credential/token", "", "lim", "UserPass1!"); code != http.StatusForbidden {
			t.Fatalf("expected 403 on service credential token get, got %d %s", code, body)
		}
		if code, body := r89fReq(t, h, http.MethodGet, "/_security/service/elastic/fleet/credential", "", "lim", "UserPass1!"); code != http.StatusForbidden {
			t.Fatalf("expected 403 on service credential get, got %d %s", code, body)
		}

		// User privileges for role-based superuser (round57_features.go:2170-2188).
		if code, body := r89fReq(t, h, http.MethodGet, "/_security/user/_privileges", "", "super2", "SuperPass1!"); code != http.StatusOK || !strings.Contains(body, `"cluster":["all"]`) {
			t.Fatalf("expected 200 role-based superuser privileges, got %d %s", code, body)
		}

		// Unmatched wildcard non-read RBAC denied (3375-3380) and allowed (3382-3383).
		if code, body := r89fReq(t, h, http.MethodPost, "/unauth_w*/_refresh", "", "lim", "UserPass1!"); code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized unmatched wildcard _refresh, got %d %s", code, body)
		}
		if code, _ := r89fReq(t, h, http.MethodPost, "/allowed_w*/_refresh", "", "wildok", "WildPass1!"); code == http.StatusForbidden {
			t.Fatalf("expected authorized unmatched wildcard _refresh not to be 403")
		}

		// Manage-only cluster privilege on _mapping / _refresh (security_rbac.go:3089-3092).
		if code, _ := r89fReq(t, h, http.MethodPost, "/_refresh", "", "mgr", "MgrPass1!"); code == http.StatusForbidden {
			t.Fatalf("expected manage role not to be 403 on /_refresh")
		}

		// Transform _update on missing transform ID (round49_features_transforms_rules.go:453-458).
		if code, body := r89fReq(t, h, http.MethodPost, "/_transform/r89f_missing_tr/_update", `{"description":"x"}`, "elastic", "AdminPass1!"); code != http.StatusNotFound {
			t.Fatalf("expected 404 on missing transform _update, got %d %s", code, body)
		}

		// Role-based superuser direct helper paths (security_rbac.go:3617-3620, 4128-4131, 4848-4851).
		reqSuper := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/pub/_search", nil)
		pSuper := &securityPrincipalR67{username: "super2", roles: []string{"r89f_super_role"}}
		reqSuper = reqSuper.WithContext(context.WithValue(reqSuper.Context(), securityPrincipalCtxKeyR67{}, pSuper))
		gotTgts, st, _, _ := srv.filterAuthorizedTargetsStatusR68(reqSuper, "pub", []string{"pub"}, []string{"read"})
		if st != 0 || len(gotTgts) != 1 {
			t.Fatalf("expected superuser role to pass filterAuthorizedTargetsStatusR68, got %v st=%d", gotTgts, st)
		}
		srv.applyDynamicFLSOnHitMapR68(reqSuper, []string{"pub"}, map[string]any{"_source": map[string]any{"a": 1}})
		srv.applyDynamicFLSOnResponseWithSortAndAggsR69(reqSuper, []string{"pub"}, map[string]any{"aggregations": map[string]any{}}, nil, nil)

		// Node shutdown store cap (round49_features_transforms_rules.go:2816-2820).
		srv.mu.Lock()
		if srv.nodeShutdowns == nil {
			srv.nodeShutdowns = make(map[string]map[string]any, maxAdminStoreEntriesR67)
		}
		for i := 0; i < maxAdminStoreEntriesR67; i++ {
			srv.nodeShutdowns[fmt.Sprintf("n_%d", i)] = map[string]any{"type": "remove"}
		}
		srv.mu.Unlock()
		if code, body := r89fReq(t, h, http.MethodPut, "/_nodes/n_over/shutdown", `{"type":"remove"}`, "elastic", "AdminPass1!"); code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on node shutdown store limit, got %d %s", code, body)
		}

		// Security privilege application store cap (round49_features_security_inference.go:1256-1260).
		srv.mu.Lock()
		if srv.securityPrivileges == nil {
			srv.securityPrivileges = make(map[string]map[string]map[string]any, maxAdminStoreEntriesR67)
		}
		for i := 0; i < maxAdminStoreEntriesR67; i++ {
			srv.securityPrivileges[fmt.Sprintf("app_%d", i)] = map[string]map[string]any{}
		}
		srv.mu.Unlock()
		if code, body := r89fReq(t, h, http.MethodPut, "/_security/privilege", `{"app_over":{"read":{"actions":["data:read/*"]}}}`, "elastic", "AdminPass1!"); code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on privilege app store limit, got %d %s", code, body)
		}
	})

	t.Run("streamload_explicit_be_fast_pick", func(t *testing.T) {
		t.Parallel()
		sl := NewStreamLoadClient(StreamLoadConfig{
			FEHTTPEndpoint: "http://127.0.0.1:8030",
			User:           "root",
			Database:       "es_compat",
		})
		sl.beMu.Lock()
		sl.explicitBEs = []string{"http://127.0.0.1:8040", "http://127.0.0.1:8041"}
		sl.evictedBEs = map[string]time.Time{"http://127.0.0.1:8040": time.Now().Add(time.Minute)}
		sl.beMu.Unlock()
		base1, ok1 := sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
		base2, ok2 := sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
		if !ok1 || !ok2 || base1 != "http://127.0.0.1:8041" || base2 != "http://127.0.0.1:8041" {
			t.Fatalf("expected explicit healthy BE target, got (%q,%v) (%q,%v)", base1, ok1, base2, ok2)
		}
	})
}

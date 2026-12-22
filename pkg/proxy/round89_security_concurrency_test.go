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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r89Req(t *testing.T, h http.Handler, method, target, body, user, pass string, hdrs map[string]string) (int, string) {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequestWithContext(context.Background(), method, target, nil)
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func r89NewAuthServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	srv := NewServer("es_r89_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.mu.Lock()
	srv.securityUsers["elastic"] = map[string]any{
		"username":          "elastic",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	srv.mu.Unlock()
	return srv, srv.Handler()
}

func TestRound89Security_WatcherCycleAndDeepCloneBounds(t *testing.T) {
	t.Parallel()

	// deepCloneAnyR68 must terminate cleanly on cyclic maps/slices.
	cyclic := map[string]any{"k": "v"}
	cyclic["self"] = cyclic
	cloned := deepCloneAnyR68(cyclic).(map[string]any)
	if cloned["k"] != "v" {
		t.Fatalf("expected cloned k=v, got %#v", cloned)
	}
	// Watcher script mutating ctx into a cycle must return an error instead of crashing.
	srv, _ := r89NewAuthServer(t)
	ctx := map[string]any{"payload": map[string]any{"a": 1}}
	_, err := srv.evalWatcherScriptR69(map[string]any{"source": "ctx.payload.self = ctx.payload; return true;"}, ctx)
	if err == nil {
		t.Fatal("expected cycle error from Watcher script mutating ctx into a cycle")
	}
}

func TestRound89Security_AllRestrictedAndAPIKeyIntersection(t *testing.T) {
	t.Parallel()

	// _all without allow_restricted_indices must NOT match .security-7.
	roleAll := map[string]any{
		"indices": []any{map[string]any{"names": []any{"_all"}, "privileges": []any{"all"}}},
	}
	if _, ok := roleIndexEntriesMatchingTargetLockedR67(roleAll, ".security-7", nil, []string{"read"}); ok {
		t.Fatal("expected _all without allow_restricted_indices to deny .security-7")
	}
	roleAllAllow := map[string]any{
		"indices": []any{map[string]any{"names": []any{"_all"}, "privileges": []any{"read"}, "allow_restricted_indices": true}},
	}
	if _, ok := roleIndexEntriesMatchingTargetLockedR67(roleAllAllow, ".security-7", nil, []string{"read"}); !ok {
		t.Fatal("expected _all with allow_restricted_indices=true to allow .security-7")
	}

	// API key intersection: owner has literal .security-7, requested has wildcard "*" without allow_restricted_indices.
	srv, _ := r89NewAuthServer(t)
	srv.mu.Lock()
	ownerRole := map[string]any{
		"indices": []any{map[string]any{"names": []any{".security-7"}, "privileges": []any{"read"}}},
	}
	srv.securityRoles["owner_sec"] = ownerRole
	reqDesc := map[string]any{
		"limited": map[string]any{
			"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"read"}}},
		},
	}
	eff := srv.intersectRoleDescriptorsWithOwnerLockedR68(reqDesc, []map[string]any{ownerRole})
	srv.mu.Unlock()
	for _, ent := range eff {
		if idxs, okI := ent["indices"].([]map[string]any); okI && len(idxs) > 0 {
			t.Fatalf("expected wildcard request without allow_restricted_indices not to inherit .security-7, got %#v", idxs)
		}
	}
}

func TestRound89Security_SnapshotSLMTransformRunAsAndOracles(t *testing.T) {
	t.Parallel()

	srv, h := r89NewAuthServer(t)
	_, _ = r89Req(t, h, http.MethodPut, "/r89_pub", `{"mappings":{"properties":{"msg":{"type":"text"},"loc":{"type":"geo_point"}}}}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPut, "/r89_sec", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/r89_pub/_doc/1?refresh=true", `{"msg":"hello","loc":{"lat":1,"lon":2}}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/r89_sec/_doc/1?refresh=true", `{"msg":"secret"}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPut, "/_snapshot/r89_repo", `{"type":"fs","settings":{"location":"/tmp/r89_repo"}}`, "elastic", "AdminPass1!", nil)

	// Role with manage_snapshot + manage_transform + read/write/delete_index only on r89_pub and r89_pub_dst.
	_, _ = r89Req(t, h, http.MethodPut, "/_security/role/r89_snap_tr", `{
		"cluster":["manage_snapshot","manage_slm","manage_transform"],
		"indices":[{"names":["r89_pub","r89_pub_dst"],"privileges":["all"]}]
	}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/_security/user/r89_u", `{"password":"UserPass1!","roles":["r89_snap_tr"]}`, "elastic", "AdminPass1!", nil)

	// Snapshot create targeting unauthorized r89_sec must return 403.
	if code, body := r89Req(t, h, http.MethodPut, "/_snapshot/r89_repo/snap_unauth?wait_for_completion=true", `{"indices":"r89_sec"}`, "r89_u", "UserPass1!", nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized snapshot create, got %d %s", code, body)
	}
	// Admin snapshots r89_sec, then unauthorized user cannot mount or restore it.
	if code, body := r89Req(t, h, http.MethodPut, "/_snapshot/r89_repo/snap_admin?wait_for_completion=true", `{"indices":"r89_sec"}`, "elastic", "AdminPass1!", nil); code != http.StatusOK {
		t.Fatalf("admin snapshot failed: %d %s", code, body)
	}
	if code, body := r89Req(t, h, http.MethodPost, "/_snapshot/r89_repo/snap_admin/_restore", `{"indices":"r89_sec","rename_pattern":"r89_sec","rename_replacement":"r89_pub_exfil"}`, "r89_u", "UserPass1!", nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized snapshot restore, got %d %s", code, body)
	}

	// Transform _update to unauthorized dest index and _reset must return 403.
	if code, body := r89Req(t, h, http.MethodPut, "/_transform/r89_t1", `{"source":{"index":"r89_pub"},"dest":{"index":"r89_pub_dst"},"pivot":{"group_by":{"msg":{"terms":{"field":"msg.keyword"}}},"aggregations":{"c":{"value_count":{"field":"msg.keyword"}}}}}`, "r89_u", "UserPass1!", nil); code != http.StatusOK {
		t.Fatalf("expected 200 creating transform on r89_pub, got %d %s", code, body)
	}
	if code, body := r89Req(t, h, http.MethodPost, "/_transform/r89_t1/_update", `{"dest":{"index":"r89_sec"}}`, "r89_u", "UserPass1!", nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for transform _update to unauthorized dest, got %d %s", code, body)
	}

	// Wildcard pre-RBAC oracle: existing-unauthorized and nonexistent wildcards must both return 200 (0 hits).
	cExist, bExist := r89Req(t, h, http.MethodGet, "/r89_sec*/_search", "", "r89_u", "UserPass1!", nil)
	cMiss, bMiss := r89Req(t, h, http.MethodGet, "/r89_zzz_none*/_search", "", "r89_u", "UserPass1!", nil)
	if cExist != http.StatusOK || cMiss != http.StatusOK {
		t.Fatalf("wildcard oracle mismatch: exist=%d (%s) miss=%d (%s)", cExist, bExist, cMiss, bMiss)
	}

	// Read-only user must be allowed on GET /r89_pub/_mvt/... (not gated on manage).
	_, _ = r89Req(t, h, http.MethodPut, "/_security/role/r89_ro", `{"indices":[{"names":["r89_pub"],"privileges":["read"]}]}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/_security/user/r89_reader", `{"password":"UserPass1!","roles":["r89_ro"]}`, "elastic", "AdminPass1!", nil)
	if code, body := r89Req(t, h, http.MethodGet, "/r89_pub/_mvt/loc/0/0/0", "", "r89_reader", "UserPass1!", nil); code != http.StatusOK {
		t.Fatalf("expected 200 for read-only user on _mvt, got %d %s", code, body)
	}

	// /{index}/_ingest/_simulate requires manage_ingest_pipelines/manage cluster privilege.
	if code, body := r89Req(t, h, http.MethodPost, "/r89_pub/_ingest/_simulate", `{"pipeline":{"processors":[{"set":{"field":"x","value":1}}]},"docs":[{"_source":{"msg":"hi"}}]}`, "r89_reader", "UserPass1!", nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only user on /{index}/_ingest/_simulate, got %d %s", code, body)
	}

	// run_as must NOT permit password change via self-service _password.
	_, _ = r89Req(t, h, http.MethodPut, "/_security/role/r89_runas", `{"run_as":["r89_reader"]}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/_security/user/r89_impersonator", `{"password":"UserPass1!","roles":["r89_runas"]}`, "elastic", "AdminPass1!", nil)
	if code, body := r89Req(t, h, http.MethodPost, "/_security/user/_password", `{"password":"NewPassword1!"}`, "r89_impersonator", "UserPass1!", map[string]string{"Es-Security-Runas-User": "r89_reader"}); code != http.StatusForbidden {
		t.Fatalf("expected 403 for run_as self-service _password, got %d %s", code, body)
	}

	// Search app eviction cleans up orphaned s.aliases entry.
	srv.mu.Lock()
	origApps := srv.searchApplications
	srv.searchApplications = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		nm := fmt.Sprintf("r89_app_%d", i)
		srv.searchApplications[nm] = map[string]any{"name": nm}
		srv.aliases[nm] = []string{"r89_pub"}
	}
	srv.mu.Unlock()
	if code, body := r89Req(t, h, http.MethodPut, "/_application/search_application/r89_app_new", `{"indices":["r89_pub"]}`, "elastic", "AdminPass1!", nil); code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("expected 200/201 creating search app, got %d %s", code, body)
	}
	srv.mu.Lock()
	appLen := len(srv.searchApplications)
	orphans := 0
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		nm := fmt.Sprintf("r89_app_%d", i)
		if _, inApp := srv.searchApplications[nm]; !inApp {
			if _, inAl := srv.aliases[nm]; inAl {
				orphans++
			}
		}
	}
	srv.searchApplications = origApps
	srv.mu.Unlock()
	if appLen > maxAdminStoreEntriesR67 || orphans > 0 {
		t.Fatalf("expected capped apps (%d) and 0 orphaned aliases (got %d)", appLen, orphans)
	}

	// boundedJSONWriterR89 aborts cleanly over limit.
	bw := &boundedJSONWriterR89{limit: 16}
	if _, err := bw.Write([]byte(strings.Repeat("a", 32))); err == nil {
		t.Fatal("expected error from boundedJSONWriterR89 over limit")
	}

	// Ensure JSON marshal of deepCloneAnyR68 on acyclic doc works.
	if b, err := json.Marshal(deepCloneAnyR68(map[string]any{"a": []any{1, "x"}})); err != nil || len(b) == 0 {
		t.Fatalf("unexpected marshal error: %v", err)
	}
}

func TestRound89Security_RuntimeFieldCaretNameMatched(t *testing.T) {
	t.Parallel()

	rtNames := map[string]struct{}{
		"secret^field": {},
		"^lead":        {},
	}
	for _, field := range []string{"secret^field", "^lead", "secret^field.keyword", "secret^field^2.5"} {
		q := &esast.Query{Term: map[string]esast.TermEntry{field: {Value: "v"}}}
		if !queryUsesRuntimeFieldR77(q, rtNames) {
			t.Fatalf("expected queryUsesRuntimeFieldR77=true for field %q", field)
		}
	}
	unrelated := &esast.Query{Term: map[string]esast.TermEntry{"^other": {Value: "v"}}}
	if queryUsesRuntimeFieldR77(unrelated, rtNames) {
		t.Fatalf("expected queryUsesRuntimeFieldR77=false for unrelated field ^other")
	}
}

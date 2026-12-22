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
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR70TopFeatServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_r70_top_feat", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doR70TopFeatHTTP(t *testing.T, h http.Handler, method, target, body string, headers ...[2]string) (int, map[string]any, http.Header, string) {
	t.Helper()
	var br io.Reader = bytes.NewReader(nil)
	if body != "" {
		br = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, br)
	if body != "" {
		hasCT := false
		for _, hdr := range headers {
			if strings.EqualFold(hdr[0], "Content-Type") {
				hasCT = true
				break
			}
		}
		if !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for _, hdr := range headers {
		req.Header.Set(hdr[0], hdr[1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, rec.Header(), raw
}

func r70TopBasic(u, p string) [2]string {
	return [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p))}
}

type r70TopErrReader struct{}

func (r70TopErrReader) Read([]byte) (int, error) { return 0, errors.New("forced read error") }
func (r70TopErrReader) Close() error             { return nil }

type r70TopErrQueryBackend struct {
	*MemoryBackend
}

func (b *r70TopErrQueryBackend) QueryHits(context.Context, string) ([]HitRow, error) {
	return nil, errors.New("forced query error")
}

// 1. handleSecurityAPI & handleSecurityRound56
func TestRound70CovTopup_Features_SecurityAPIAndRound56(t *testing.T) {
	t.Parallel()
	s, h := newR70TopFeatServer(t)

	// Unauthenticated requests when auth configured
	s.SetAuth("admin_u", "admin_p", "")

	// /_security/user/_password unauthenticated -> 401
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/user/_password", `{"password":"newpass123"}`); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated _password, got %d", st)
	}
	// /_security/user/_password as elastic when s.securityUsers is empty/nil
	s.mu.Lock()
	s.securityUsers = nil
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/user/_password", `{"password":"elastic_pw1"}`, r70TopBasic("admin_u", "admin_p")); st != http.StatusOK {
		t.Fatalf("expected 200 on _password with empty securityUsers, got %d %s", st, raw)
	}
	// Create elastic entry when caller is "elastic" via securityUsers=nil
	s2, h2 := newR70TopFeatServer(t)
	s2.mu.Lock()
	s2.securityUsers = nil
	s2.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h2, http.MethodPut, "/_security/user/_password", `{"password":"elastic_pw2"}`); st != http.StatusOK {
		t.Fatalf("expected 200 creating elastic on _password, got %d %s", st, raw)
	}

	// /_security/user/_has_privileges unauthenticated -> 401
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/user/_has_privileges", `{"cluster":["all"]}`); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on _has_privileges, got %d", st)
	}
	// /_security/user/elastic/_has_privileges -> 200
	if st, parsed, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/user/elastic/_has_privileges", `{"cluster":["monitor"]}`, r70TopBasic("admin_u", "admin_p")); st != http.StatusOK || parsed["has_all_requested"] != true {
		t.Fatalf("expected 200 true on elastic _has_privileges, got %d %s", st, raw)
	}

	// Create viewer and disabled user, test disabled caller on _has_privileges
	adminHdr := r70TopBasic("admin_u", "admin_p")
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/role/r70_viewer", `{"cluster":["monitor","manage_own_api_key"],"indices":[{"names":["*"],"privileges":["read"]}]}`, adminHdr); st != http.StatusOK {
		t.Fatalf("create role failed: %d %s", st, raw)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/user/r70_u1", `{"password":"pw_u1_123","roles":["r70_viewer"]}`, adminHdr); st != http.StatusOK {
		t.Fatalf("create user r70_u1 failed: %d %s", st, raw)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/user/r70_u2", `{"password":"pw_u2_123","roles":["r70_viewer"]}`, adminHdr); st != http.StatusOK {
		t.Fatalf("create user r70_u2 failed: %d %s", st, raw)
	}

	// API keys: create as u1 and u2, test GET ?active_only=true, _query/api_key, DELETE cross-owner 403
	st, k1Resp, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"u1_key"}`, r70TopBasic("r70_u1", "pw_u1_123"))
	if st != http.StatusOK {
		t.Fatalf("create api_key u1 failed: %d %s", st, raw)
	}
	k1ID, _ := k1Resp["id"].(string)
	_, k2Resp, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"u2_key"}`, r70TopBasic("r70_u2", "pw_u2_123"))
	k2ID, _ := k2Resp["id"].(string)
	// Add an expired & invalidated key + missing role_descriptors key directly
	s.mu.Lock()
	s.securityAPIKeys["expired_k"] = map[string]any{"id": "expired_k", "name": "exp", "username": "r70_u1", "invalidated": false, "expiration": int64(1)}
	s.securityAPIKeys["inv_k"] = map[string]any{"id": "inv_k", "name": "inv", "username": "r70_u1", "invalidated": true}
	delete(s.securityAPIKeys[k1ID], "role_descriptors")
	s.mu.Unlock()

	if st, parsed, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/_security/api_key?active_only=true", ``, r70TopBasic("r70_u1", "pw_u1_123")); st != http.StatusOK || parsed["api_keys"] == nil {
		t.Fatalf("GET active_only api_key failed: %d %s", st, raw)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodGet, "/_security/api_key", ``); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth GET /_security/api_key, got %d", st)
	}
	// /_security/_query/api_key as non-admin and as admin
	if st, parsed, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/_query/api_key", `{}`, r70TopBasic("r70_u1", "pw_u1_123")); st != http.StatusOK || parsed["api_keys"] == nil {
		t.Fatalf("_query/api_key u1 failed: %d %s", st, raw)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/_query/api_key", `{}`, adminHdr); st != http.StatusOK {
		t.Fatalf("_query/api_key admin failed: %d %s", st, raw)
	}
	// DELETE /_security/api_key unauth -> 401, cross-owner -> 403
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_security/api_key", fmt.Sprintf(`{"ids":[%q]}`, k1ID)); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth DELETE api_key, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_security/api_key", fmt.Sprintf(`{"ids":[%q]}`, k2ID), r70TopBasic("r70_u1", "pw_u1_123")); st != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-owner DELETE api_key, got %d", st)
	}

	// OAuth2 token: client_credentials grant, refresh_token skipping non-oauth2, DELETE skipping non-oauth2
	st, tokResp, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, adminHdr)
	if st != http.StatusOK || tokResp["access_token"] == nil {
		t.Fatalf("client_credentials oauth2 failed: %d %s", st, raw)
	}
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	// Bad auth on client_credentials -> 401
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, r70TopBasic("admin_u", "wrong_pw")); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad client_credentials, got %d", st)
	}
	s.mu.Lock()
	s.securitySessions["non_oauth"] = map[string]any{"type": "other"}
	s.mu.Unlock()
	if st, refResp, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/oauth2/token", fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":%q}`, refreshTok), adminHdr); st != http.StatusOK {
		t.Fatalf("refresh_token failed: %d %s", st, raw)
	} else if newAT, _ := refResp["access_token"].(string); newAT != "" {
		accessTok = newAT
	}

	// Grant API key with access_token and service token
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"api_key":{"name":"granted_k"}}`, accessTok), adminHdr); st != http.StatusOK {
		t.Fatalf("api_key _grant access_token failed: %d %s", st, raw)
	}
	// Grant via service token
	if st, svcResp, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t1", ``, adminHdr); st != http.StatusOK || svcResp["token"] == nil {
		t.Fatalf("create service token failed: %d %s", st, raw)
	} else {
		svcVal := svcResp["token"].(map[string]any)["value"].(string)
		if stG, _, _, rawG := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"api_key":{"name":"svc_granted"}}`, svcVal), adminHdr); stG != http.StatusOK {
			t.Fatalf("api_key _grant service token failed: %d %s", stG, rawG)
		}
	}
	// Delete oauth2 token
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", fmt.Sprintf(`{"token":%q}`, accessTok), adminHdr); st != http.StatusOK {
		t.Fatalf("delete oauth2 token failed: %d %s", st, raw)
	}

	// Service token unauthorized & unauthenticated
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t2", ``); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth service token, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t2", ``, r70TopBasic("r70_u1", "pw_u1_123")); st != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized service token create, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/t1", ``, r70TopBasic("r70_u1", "pw_u1_123")); st != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized service token delete, got %d", st)
	}

	// Bulk roles with non-map value -> single/bulk parse fallback
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/role", `{"bad_entry":"not_a_map"}`, adminHdr)
	// Role missing fields on GET
	s.mu.Lock()
	s.securityRoles["bare_role"] = map[string]any{}
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/_security/role/bare_role", ``, adminHdr); st != http.StatusOK {
		t.Fatalf("GET bare_role failed: %d %s", st, raw)
	}

	// Nil stores coverage on fresh server
	sNil, hNil := newR70TopFeatServer(t)
	sNil.mu.Lock()
	sNil.securityUsers = nil
	sNil.securityRoles = nil
	sNil.securityPrivileges = nil
	sNil.securityAPIKeys = nil
	sNil.securitySessions = nil
	sNil.securityServiceTokens = nil
	sNil.securityRoleMappings = nil
	sNil.securityProfiles = nil
	sNil.securitySettings = nil
	sNil.mu.Unlock()
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPut, "/_security/user/u_nil", `{"password":"pw1"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPut, "/_security/role/r_nil", `{}`)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPut, "/_security/privilege/app1/priv1", `{"app1":{"priv1":{"actions":["read"]}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPost, "/_security/api_key", `{"name":"k_nil"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPost, "/_security/service/ns/svc/credential/token/tn", ``)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPut, "/_security/role_mapping/rm1", `{"roles":["r_nil"],"enabled":true,"rules":{"all":[]}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPost, "/_security/profile/_activate", `{"labels":{"a":"b"}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPut, "/_security/settings", `{"a":{"b":null}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, hNil, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cck_nil"}`)

	// handleSecurityRound56 remaining branches: profile without _doc/labels/data, disabled user, cross_cluster auth
	if st, profResp, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{}`, adminHdr); st != http.StatusOK {
		t.Fatalf("profile activate admin_u failed: %d %s", st, raw)
	} else if uid, _ := profResp["uid"].(string); uid != "" {
		s.mu.Lock()
		delete(s.securityProfiles[uid], "_doc")
		delete(s.securityProfiles[uid], "labels")
		delete(s.securityProfiles[uid], "data")
		s.securityUsers["admin_u"] = map[string]any{"username": "admin_u", "enabled": false, "roles": []string{"superuser"}}
		s.mu.Unlock()
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/profile/"+uid+"/_data", `{"data":{"k":"v"},"labels":{"l":"1"}}`, adminHdr)
		// Reactivate profile when existing lacks _doc
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{}`, adminHdr)
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/profile/"+uid+"/_has_privileges", `{"cluster":["monitor"]}`, adminHdr)
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/profile/u_dis1,,u_dis2/_disable", ``, adminHdr)
		s.mu.Lock()
		delete(s.securityUsers, "admin_u")
		s.mu.Unlock()
	}
	// cross_cluster/api_key unauth / unauthorized
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1"}`); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on cross_cluster/api_key, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1"}`, r70TopBasic("r70_u2", "pw_u2_123")); st != http.StatusForbidden {
		t.Fatalf("expected 403 on cross_cluster/api_key create, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/cross_cluster/api_key/k1", `{"name":"cc1"}`, r70TopBasic("r70_u2", "pw_u2_123")); st != http.StatusForbidden {
		t.Fatalf("expected 403 on cross_cluster/api_key update, got %d", st)
	}

	// Store-limit 429 branches on dedicated server
	sLim, hLim := newR70TopFeatServer(t)
	sLim.SetAuth("lim_admin", "lim_pw", "")
	limHdr := r70TopBasic("lim_admin", "lim_pw")
	sLim.mu.Lock()
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		k := fmt.Sprintf("lim_%d", i)
		sLim.securityUsers[k] = map[string]any{"username": k}
		sLim.securityRoles[k] = map[string]any{}
		sLim.securityAPIKeys[k] = map[string]any{"id": k}
		sLim.securityServiceTokens[k] = map[string]any{"name": k}
		sLim.securityRoleMappings[k] = map[string]any{}
		sLim.securityProfiles[k] = map[string]any{"uid": k}
	}
	sLim.mu.Unlock()
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/_security/user/over_u", `{"password":"pw1","roles":["superuser"]}`},
		{http.MethodPut, "/_security/role/over_r", `{}`},
		{http.MethodPost, "/_security/role", `{"over_r2":{}}`},
		{http.MethodPost, "/_security/api_key", `{"name":"over_k"}`},
		{http.MethodPost, "/_security/service/ns/svc/credential/token/over_t", ``},
		{http.MethodPut, "/_security/role_mapping/over_rm", `{"roles":["r"]}`},
		{http.MethodPost, "/_security/profile/_activate", `{}`},
		{http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"over_cck","access":{"search":[{"names":["*"]}]}}`},
	} {
		if st, _, _, raw := doR70TopFeatHTTP(t, hLim, tc.method, tc.path, tc.body, limHdr); st != http.StatusTooManyRequests {
			t.Fatalf("expected 429 for %s %s, got %d %s", tc.method, tc.path, st, raw)
		}
	}
	// handleSecurityRound56 len(segs) < 2 direct call
	rec := httptest.NewRecorder()
	if s.handleSecurityRound56(rec, httptest.NewRequest(http.MethodGet, "/_security", nil), []string{"_security"}) {
		t.Fatalf("expected false for len(segs) < 2")
	}
}

// 2. Snapshot, Rollup, Connector, ML Anomaly/TrainedModels/DataFrame
func TestRound70CovTopup_Features_AdminMLSnapshotRollupConnector(t *testing.T) {
	t.Parallel()
	s, h := newR70TopFeatServer(t)

	// --- Snapshot _restore & _status ---
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_snapshot/repo1", `{"type":"fs","settings":{"location":"/tmp/r70"}}`); st != http.StatusOK {
		t.Fatalf("create repo failed: %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_snap_src", `{"mappings":{"properties":{"title":{"type":"text"}}}}`); st != http.StatusOK {
		t.Fatalf("create snap src failed: %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_snapshot/repo1/snap1?wait_for_completion=true", `{"indices":"r70_snap_src"}`); st != http.StatusOK {
		t.Fatalf("create snap1 failed: %d", st)
	}
	// _status GET -> 200, POST -> 405
	if st, parsed, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/_snapshot/repo1/snap1/_status", ``); st != http.StatusOK || parsed["snapshots"] == nil {
		t.Fatalf("snapshot _status failed: %d %s", st, raw)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_snapshot/repo1/snap1/_status", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST _status, got %d", st)
	}
	// Empty snap _mount with missing index -> 400
	s.mu.Lock()
	s.snapshots["repo1"]["snap_empty"] = map[string]any{"snapshot": "snap_empty", "indices": []any{}}
	s.mu.Unlock()
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_snapshot/repo1/snap_empty/_mount", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on mount with no indices, got %d", st)
	}
	// Restore and _mount with indices array in snap + nil maps on s
	s.mu.Lock()
	s.snapshots["repo1"]["snap_arr"] = map[string]any{
		"snapshot": "snap_arr",
		"indices":  []any{"unmapped_idx"},
		"__pipelines": map[string]any{
			"p_snap": map[string]any{"processors": []any{}},
		},
		"__component_templates": map[string]any{
			"ct_snap": map[string]any{"template": map[string]any{}},
		},
		"__scripts": map[string]any{
			"sc_snap": map[string]any{"script": map[string]any{"lang": "painless", "source": "1"}},
		},
	}
	s.catalogSyncer = nil
	s.indices = nil
	s.indexCustomSettings = nil
	s.pipelines = nil
	s.componentTemplates = nil
	s.scripts = nil
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_snapshot/repo1/snap_arr/_restore", `{"include_global_state":true,"rename_pattern":"(.+)","rename_replacement":"restored_$1"}`); st != http.StatusOK {
		t.Fatalf("restore snap_arr failed: %d %s", st, raw)
	}
	// _mount unmapped index on nil indices/indexCustomSettings
	s.mu.Lock()
	s.indices = nil
	s.indexCustomSettings = nil
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_snapshot/repo1/snap_arr/_mount", `{"renamed_index":"mounted_single"}`); st != http.StatusOK {
		t.Fatalf("mount snap_arr failed: %d %s", st, raw)
	}

	// --- Rollup ---
	s.mu.Lock()
	s.rollupJobs = nil
	s.dataStreams["ds_empty_rollup"] = map[string]any{"name": "ds_empty_rollup", "indices": []any{}}
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/_rollup/job/ds_empty_rollup", ``); st != http.StatusOK {
		t.Fatalf("GET rollup ds_empty_rollup failed: %d %s", st, raw)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/_rollup/job/no_such_rollup", ``); st != http.StatusOK {
		t.Fatalf("GET rollup no_such_rollup failed: %d %s", st, raw)
	}
	// Put rollup job with non-map metrics entry
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_rollup_src", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"val":{"type":"long"}}}}`)
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPut, "/_rollup/job/rj1", `{
		"index_pattern":"r70_rollup_src",
		"rollup_index":"r70_rollup_dest",
		"cron":"0 * * * * ?",
		"page_size":10,
		"groups":{"date_histogram":{"field":"@timestamp","fixed_interval":"1h"}},
		"metrics":["bad_metric",{"field":"val","metrics":["avg"]}]
	}`); st != http.StatusOK {
		t.Fatalf("PUT rollup rj1 failed: %d %s", st, raw)
	}
	// Rollup start failure via backend QueryHits error -> 400
	origBE := s.backend
	s.backend = &r70TopErrQueryBackend{MemoryBackend: origBE.(*MemoryBackend)}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_rollup/job/rj1/_start", ``); st != http.StatusBadRequest {
		s.backend = origBE
		t.Fatalf("expected 400 on rollup _start backend error, got %d", st)
	}
	s.backend = origBE
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_rollup/job/", ``); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE rollup without id, got %d", st)
	}

	// --- Connector API ---
	s.mu.Lock()
	s.connectorSyncJobs = nil
	s.connectors = nil
	s.mu.Unlock()
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_connector/"+connectorSecretsStoreKeyR66, `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved connector id, got %d", st)
	}
	if st, cResp, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_connector", ``); st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("POST /_connector empty body failed: %d %s", st, raw)
	} else {
		cid, _ := cResp["id"].(string)
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_connector/"+cid+"/_scheduling", `{"scheduling":{"enabled":true,"interval":"0 0 * * * ?"}}`)
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_connector/c2", `{"name":"c2_name","service_type":"mysql","index_name":"r70_conn_idx"}`)
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"id":"c2","job_type":"full"}`)
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"id":"c2","job_type":"incremental"}`)
		s.mu.Lock()
		if s.connectorSyncJobs == nil {
			s.connectorSyncJobs = make(map[string]map[string]any)
		}
		s.connectorSyncJobs["nil_job"] = nil
		s.mu.Unlock()
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"no_match","status":"pending"}`)
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_connector/_sync_job?from=0&size=1", `{}`)
		// _list with name & service_type filters and pagination
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_connector/_list?from=0&size=1", `{"name":["c2_name"],"service_type":["other"]}`)
		_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_connector/_list?from=0&size=1", `{}`)
	}

	// --- ML Anomaly Detectors & SubRoutes ---
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_stats", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST anomaly_detectors/_stats, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodHead, "/_ml/anomaly_detectors/nonexistent/_stats", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD nonexistent anomaly_detectors/_stats, got %d", st)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/_stats", ``); st != http.StatusOK {
		t.Fatalf("GET empty anomaly_detectors/_stats failed: %d %s", st, raw)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on PUT anomaly_detectors missing id, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/j1", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on PUT anomaly_detectors missing analysis_config, got %d", st)
	}
	s.mu.Lock()
	s.mlJobs = nil
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/j1", `{"analysis_config":{"bucket_span":"5m","detectors":[{"function":"count"}]}}`); st != http.StatusOK {
		t.Fatalf("PUT anomaly_detectors/j1 failed: %d %s", st, raw)
	}
	s.mu.Lock()
	s.mlJobs["j1"]["state"] = ""
	s.mu.Unlock()
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/j1/_stats", ``)
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/j1/_unknown_action", `{}`); st != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown ml action, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/", ``); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE anomaly_detectors missing id, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPatch, "/_ml/anomaly_detectors/j1", `{}`); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH anomaly_detectors, got %d", st)
	}
	// SubRoutes
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/j1/_forecast/,fc_missing", ``)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/no_job/_close", ``)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/j1/_estimate_model_memory", `{}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/no_job/_model_snapshots/s1/_revert", `{}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/no_job/_model_snapshots/s1", ``)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPatch, "/_ml/anomaly_detectors/j1/_model_snapshots/s1", ``)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/no_job/_model_snapshots", `{}`)

	// --- ML Trained Models ---
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/trained_models/_stats", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST trained_models/_stats, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/trained_models", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on empty GET trained_models, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/trained_models/_stats", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on empty GET trained_models/_stats, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodHead, "/_ml/trained_models/no_tm/_stats", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD trained_models/no_tm/_stats, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_ml/trained_models/", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on PUT trained_models missing id, got %d", st)
	}
	s.mu.Lock()
	s.mlTrainedModels = nil
	s.mu.Unlock()
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1", `{"input":{"field_names":["a"]}}`); st != http.StatusOK {
		t.Fatalf("PUT trained_models/tm1 failed: %d", st)
	}
	s.mu.Lock()
	if s.mlModelAliases == nil {
		s.mlModelAliases = make(map[string]string)
	}
	s.mlModelAliases["tm_alias"] = "tm1"
	s.mu.Unlock()
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm_alias/_stats", ``)
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_ml/trained_models/tm1", ``); st != http.StatusConflict {
		t.Fatalf("expected 409 deleting aliased trained model, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_ml/trained_models/", ``); st != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting trained_models missing id, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPatch, "/_ml/trained_models/tm1", `{}`); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH trained_models, got %d", st)
	}

	// --- ML Data Frame Analytics ---
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPut, "/_ml/data_frame/analytics/", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 PUT data_frame missing id, got %d", st)
	}
	s.mu.Lock()
	s.mlDataFrameAnalytics = nil
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_rollup_src/_doc/dfa_seed?refresh=true", `{"v":1,"val":2}`); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("seed r70_rollup_src failed: %d %s", st, raw)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPut, "/_ml/data_frame/analytics/df1", `{"source":{"index":["r70_rollup_src"]},"dest":{"index":"df1_dest","results_field":"custom_ml"},"analysis":{"outlier_detection":{}}}`); st != http.StatusOK {
		t.Fatalf("PUT data_frame/df1 failed: %d %s", st, raw)
	}
	s.mu.Lock()
	s.mlDataFrameAnalytics["df1"]["_state"] = ""
	s.mu.Unlock()
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/df1/_stats", ``)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/,_all/_stats", ``)
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/df1/_start", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _start, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/missing_df/_start", `{}`); st != http.StatusNotFound {
		t.Fatalf("expected 404 _start missing_df, got %d", st)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/df1/_start", `{}`); st != http.StatusOK {
		t.Fatalf("POST _start df1 failed: %d %s", st, raw)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/df1/_stop", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _stop, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/df1/_bogus", `{}`); st != http.StatusNotFound {
		t.Fatalf("expected 404 _bogus, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodHead, "/_ml/data_frame/analytics/no_df", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD no_df, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_ml/data_frame/analytics/", ``); st != http.StatusBadRequest {
		t.Fatalf("expected 400 DELETE missing id, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPatch, "/_ml/data_frame/analytics/df1", `{}`); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH data_frame, got %d", st)
	}

	// Store limits for rollup, connector, mlJobs, mlTrainedModels
	sLim, hLim := newR70TopFeatServer(t)
	sLim.mu.Lock()
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		k := fmt.Sprintf("lim_%d", i)
		sLim.rollupJobs[k] = map[string]any{}
		sLim.connectors[k] = map[string]any{}
		sLim.mlJobs[k] = map[string]any{}
		sLim.mlTrainedModels[k] = map[string]any{}
	}
	sLim.mu.Unlock()
	if st, _, _, _ := doR70TopFeatHTTP(t, hLim, http.MethodPut, "/_rollup/job/over_rj", `{"index_pattern":"x","rollup_index":"y","cron":"0 * * * * ?","page_size":1,"groups":{"date_histogram":{"field":"@timestamp","fixed_interval":"1h"}}}`); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rollup limit, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, hLim, http.MethodPost, "/_connector", `{}`); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 connector limit, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, hLim, http.MethodPut, "/_ml/anomaly_detectors/over_j", `{"analysis_config":{"bucket_span":"5m","detectors":[{"function":"count"}]}}`); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 mlJob limit, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, hLim, http.MethodPut, "/_ml/trained_models/over_tm", `{}`); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 mlTrainedModels limit, got %d", st)
	}
}

// 3. FieldCaps, IndexStats, ClusterState, PIT, Wire Decompression
func TestRound70CovTopup_Features_FieldCapsStatsClusterPITWire(t *testing.T) {
	t.Parallel()
	s, h := newR70TopFeatServer(t)

	// --- FieldCaps ---
	if stFC, _, _, rawFC := doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_fc_idx", `{
		"settings":{"index.mode":"time_series","index.routing_path":["real_kw"]},
		"mappings":{"runtime":{"comp":{"type":"composite","fields":{"c_sub":{"type":"keyword"}}}},"properties":{
			"@timestamp":{"type":"date"},
			"al_field":{"type":"alias","path":"real_kw"},
			"real_kw":{"type":"keyword","time_series_dimension":true},
			"txt_disabled_kw":{"type":"text","fields":{"keyword":{"type":"keyword","enabled":false}}}
		}}
	}`); stFC != http.StatusOK {
		t.Fatalf("create r70_fc_idx failed: %d %s", stFC, rawFC)
	}
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_fc_idx/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","real_kw":"v","txt_disabled_kw":"hello"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_fc_nest", `{"mappings":{"properties":{"nest":{"type":"nested","properties":{"sub":{"type":"keyword"}}}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_fc_nest/_doc/1?refresh=true", `{"nest":{"sub":"s"}}`)
	// Data stream backing index without @timestamp in schema + unmapped index with dynamic float64 fields
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_index_template/r70_ds_fc_tpl", `{"index_patterns":["r70_ds_fc*"],"data_stream":{},"template":{"mappings":{"properties":{"msg":{"type":"text"}}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_ds_fc/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi","dyn_int":42,"dyn_flt":3.14}`)
	// Unmapped backing entry in s.dataStreams without schema in s.indices
	s.mu.Lock()
	s.dataStreams["r70_ds_ghost"] = map[string]any{"name": "r70_ds_ghost", "indices": []any{map[string]any{"index_name": ".ds-r70_ds_ghost-000001"}}}
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/r70_fc_idx,r70_fc_nest,r70_ds_fc/_field_caps?fields=*&include_unmapped=true", ``); st != http.StatusOK {
		t.Fatalf("GET _field_caps failed: %d %s", st, raw)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_fc_idx/_field_caps?fields=*&include_empty_fields=false", `{"index_filter":{"term":{"real_kw":"v"}}}`); st != http.StatusOK {
		t.Fatalf("POST _field_caps with index_filter failed: %d %s", st, raw)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/.ds-r70_ds_ghost-000001/_field_caps?fields=*&ignore_unavailable=true&allow_no_indices=true", ``); st != http.StatusOK {
		t.Fatalf("GET ghost ds _field_caps failed: %d %s", st, raw)
	}

	// --- IndexStats ---
	for _, q := range []string{"include_unloaded_segments=bad", "forbid_closed_indices=bad", "expand_wildcards_open=bad"} {
		if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodGet, "/r70_fc_idx/_stats?"+q, ``); st != http.StatusBadRequest {
			t.Fatalf("expected 400 on _stats?%s, got %d", q, st)
		}
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodHead, "/_all/_stats", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD /_all/_stats, got %d", st)
	}
	// Closed index with soft_deletes disabled + replicas + sync_id
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_stats_closed", `{"settings":{"number_of_replicas":1,"index.soft_deletes.enabled":false},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_stats_closed/_doc/1?refresh=true", `{"k":"a"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_stats_closed/_close", ``)
	getOrCreateRound61AdminState(s).mu.Lock()
	getOrCreateRound61AdminState(s).syncedFlushIDs["r70_stats_closed"] = "sync-123"
	getOrCreateRound61AdminState(s).syncedFlushIDs["r70_fc_idx"] = "sync-fc"
	getOrCreateRound61AdminState(s).mu.Unlock()
	s.mu.Lock()
	s.indexCustomSettings["r70_fc_idx"]["index.number_of_replicas"] = 1
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/r70_stats_closed,r70_fc_idx/_stats?forbid_closed_indices=false&expand_wildcards=all&level=shards", ``); st != http.StatusOK {
		t.Fatalf("GET _stats closed+shards failed: %d %s", st, raw)
	}

	// --- ClusterState ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/.r70_hidden_cs", `{"settings":{"index.hidden":true}}`)
	for _, target := range []string{
		"/_cluster/state/metadata/r70_stats_closed?expand_wildcards=open",
		"/_cluster/state/metadata/r70_fc_idx?expand_wildcards=closed",
		"/_cluster/state/metadata/.r70_hidden_cs?expand_wildcards=open",
		"/_cluster/state/metadata/r70_*?expand_wildcards=closed",
		"/_cluster/state/metadata?expand_wildcards=closed",
	} {
		if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, target, ``); st != http.StatusOK && st != http.StatusNotFound {
			t.Fatalf("GET %s unexpected status: %d %s", target, st, raw)
		}
	}

	// --- PIT ---
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodGet, "/_pit", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /_pit, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_pit", `{bad`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE /_pit bad json, got %d", st)
	}
	for _, body := range []string{`{"id":""}`, `{"id":[123]}`, `{}`} {
		if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodDelete, "/_pit", body); st != http.StatusBadRequest {
			t.Fatalf("expected 400 on DELETE /_pit %s, got %d", body, st)
		}
	}
	// Create PIT owned by another user and attempt delete by non-admin
	s.SetAuth("pit_admin", "pit_pw", "")
	adminHdr := r70TopBasic("pit_admin", "pit_pw")
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/role/r70_pit_r", `{"cluster":["monitor"],"indices":[{"names":["*"],"privileges":["read"]}]}`, adminHdr)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/user/pit_u1", `{"password":"pw1","roles":["r70_pit_r"]}`, adminHdr)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_security/user/pit_u2", `{"password":"pw2","roles":["r70_pit_r"]}`, adminHdr)
	st, pitRes, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_fc_idx/_pit?keep_alive=1m", ``, r70TopBasic("pit_u1", "pw1"))
	if st != http.StatusOK {
		t.Fatalf("create pit failed: %d %s", st, raw)
	}
	pitID, _ := pitRes["id"].(string)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodDelete, "/_pit", fmt.Sprintf(`{"id":%q}`, pitID), r70TopBasic("pit_u2", "pw2"))
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodDelete, "/_pit", `{"id":["_all"]}`, adminHdr)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodDelete, "/_pit?id=_all", ``, adminHdr)
	// Read-blocked index on PIT -> 403
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_fc_idx/_settings", `{"index.blocks.read":true}`, adminHdr)
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_fc_idx/_pit?keep_alive=1m", ``, adminHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on blocked PIT, got %d", st)
	}

	// --- decompressRequestBodyR63Wire ---
	// 1) nil / NoBody
	rec := httptest.NewRecorder()
	reqNoBody := httptest.NewRequest(http.MethodPost, "/", nil)
	reqNoBody.Body = http.NoBody
	reqNoBody.Header.Set("Content-Encoding", "gzip")
	if _, ok := decompressRequestBodyR63Wire(rec, reqNoBody, 1024); !ok {
		t.Fatalf("expected ok on NoBody")
	}
	// 2) valid gzip to populate pool, then corrupt gzip to hit Reset error
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(`{"ok":true}`))
	_ = gw.Close()
	reqValidGZ := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(gzBuf.Bytes()))
	reqValidGZ.Header.Set("Content-Encoding", "gzip")
	if cl, ok := decompressRequestBodyR63Wire(httptest.NewRecorder(), reqValidGZ, 1024); !ok {
		t.Fatalf("expected ok on valid gzip")
	} else if cl != nil {
		cl()
	}
	reqBadGZ := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte{0x1f, 0x8b, 0x00, 0x00}))
	reqBadGZ.Header.Set("Content-Encoding", "gzip")
	if _, ok := decompressRequestBodyR63Wire(httptest.NewRecorder(), reqBadGZ, 1024); ok {
		t.Fatalf("expected failure on corrupt gzip")
	}
	// 3) MaxBytesError on header read, gzip stream, deflate stream, and read error
	reqErrHdr := httptest.NewRequest(http.MethodPost, "/", r70TopErrReader{})
	reqErrHdr.Header.Set("Content-Encoding", "gzip")
	if _, ok := decompressRequestBodyR63Wire(httptest.NewRecorder(), reqErrHdr, 1024); ok {
		t.Fatalf("expected failure on header read error")
	}
	recMaxHdr := httptest.NewRecorder()
	reqMaxHdr := httptest.NewRequest(http.MethodPost, "/", http.MaxBytesReader(recMaxHdr, io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), 64))), 1))
	reqMaxHdr.Header.Set("Content-Encoding", "gzip")
	if _, ok := decompressRequestBodyR63Wire(recMaxHdr, reqMaxHdr, 1); ok {
		t.Fatalf("expected failure on MaxBytes header")
	}
	incomp := make([]byte, 512)
	for i := range incomp {
		incomp[i] = byte((i*37 + 13) ^ (i >> 2))
	}
	var bigGZ bytes.Buffer
	gw2 := gzip.NewWriter(&bigGZ)
	_, _ = gw2.Write(incomp)
	_ = gw2.Close()
	recMaxGZ := httptest.NewRecorder()
	reqMaxGZ := httptest.NewRequest(http.MethodPost, "/", http.MaxBytesReader(recMaxGZ, io.NopCloser(bytes.NewReader(bigGZ.Bytes())), 16))
	reqMaxGZ.Header.Set("Content-Encoding", "gzip")
	if cl, ok := decompressRequestBodyR63Wire(recMaxGZ, reqMaxGZ, 16); ok {
		_, err := io.ReadAll(reqMaxGZ.Body)
		if cl != nil {
			cl()
		}
		if err == nil {
			t.Fatalf("expected MaxBytes error reading oversized gzip body")
		}
	}
	var bigFlate bytes.Buffer
	fw, _ := flate.NewWriter(&bigFlate, flate.DefaultCompression)
	_, _ = fw.Write(incomp)
	_ = fw.Close()
	recMaxFlate := httptest.NewRecorder()
	reqMaxFlate := httptest.NewRequest(http.MethodPost, "/", http.MaxBytesReader(recMaxFlate, io.NopCloser(bytes.NewReader(bigFlate.Bytes())), 16))
	reqMaxFlate.Header.Set("Content-Encoding", "deflate")
	if _, ok := decompressRequestBodyR63Wire(recMaxFlate, reqMaxFlate, 16); ok {
		t.Fatalf("expected failure on MaxBytes deflate")
	}
	var bigZlib bytes.Buffer
	zw := zlib.NewWriter(&bigZlib)
	_, _ = zw.Write(incomp)
	_ = zw.Close()
	recMaxZlib := httptest.NewRecorder()
	reqMaxZlib := httptest.NewRequest(http.MethodPost, "/", http.MaxBytesReader(recMaxZlib, io.NopCloser(bytes.NewReader(bigZlib.Bytes())), 16))
	reqMaxZlib.Header.Set("Content-Encoding", "deflate")
	if _, ok := decompressRequestBodyR63Wire(recMaxZlib, reqMaxZlib, 16); ok {
		t.Fatalf("expected failure on MaxBytes zlib deflate")
	}
}

// 4. ESQL, EQL, RankEval, Special Queries, RRF, SearchLimits, DataStreamsStats, SigText
func TestRound70CovTopup_Features_QuerySearchAndAggs(t *testing.T) {
	t.Parallel()
	s, h := newR70TopFeatServer(t)

	// Setup index with docs
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_q_idx", `{
		"settings":{"index.max_docvalue_fields_search":1,"index.max_script_fields":1},
		"mappings":{"properties":{
			"@timestamp":{"type":"date","format":"strict_date_optional_time||epoch_millis"},
			"title":{"type":"text"},
			"tag":{"type":"keyword"},
			"host":{"type":"keyword"},
			"category":{"type":"keyword"},
			"num":{"type":"long"},
			"ctr":{"type":"long","time_series_metric":"counter"},
			"vec":{"type":"dense_vector","dims":2,"index":true,"similarity":"cosine"}
		}}
	}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_q_idx/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:01Z","title":"alpha beta gamma delta","tag":"t1","host":"h1","category":"a","num":10,"ctr":5,"vec":[1,0]}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_q_idx/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:00:02Z","title":"alpha omega epsilon","tag":"t2","host":"h1","category":"b","num":20,"ctr":3,"vec":[0.8,0.2]}`)

	// --- executeESQLQueryEngine ---
	s.mu.Lock()
	s.esqlAsyncQueries = nil
	s.mu.Unlock()
	for _, q := range []string{
		`FROM r70_q_idx | EVAL arr1 = SPLIT(tag, ",") | EVAL n1 = num + 1 | SORT n1 ASC | RENAME n1 AS n2`,
		`FROM r70_q_idx | STATS c = COUNT(*) BY , tag`,
		`FROM r70_q_idx | RENAME  AS x`,
		`FROM r70_q_idx | SORT num ASC, `,
		`FROM r70_q_idx | EVAL miss = NULL | SORT miss ASC`,
	} {
		if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_query", fmt.Sprintf(`{"query":%q}`, q)); st != http.StatusOK {
			t.Fatalf("ESQL query failed (%s): %d %s", q, st, raw)
		}
	}
	// Bare counter in STATS on TSDB index -> 400
	if stC, _, _, rawC := doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_tsdb_esql", `{"settings":{"index":{"mode":"time_series","routing_path":["dim"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"ctr":{"type":"long","time_series_metric":"counter"}}}}`); stC != http.StatusOK {
		t.Fatalf("create tsdb esql index failed: %d %s", stC, rawC)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r70_tsdb_esql | STATS m = MAX(ctr)"}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bare counter in STATS MAX, got %d %s", st, raw)
	}
	// Async ESQL with wait_for_completion_timeout=0ms
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_query?wait_for_completion_timeout=0ms", `{"query":"FROM r70_q_idx | LIMIT 1"}`)

	// --- handleEQLSearchAPIRound57 ---
	s.mu.Lock()
	s.eqlSearches = nil
	s.mu.Unlock()
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_eql/search", `{bad`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on EQL bad json, got %d", st)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_eql/search?wait_for_completion_timeout=0ms", `{
		"query":"sequence by host with maxspan=1m [a where num > 0] by host ! [b where num == 999] until [c where num == 888]",
		"event_category_field":"category"
	}`); st != http.StatusOK {
		t.Fatalf("EQL sequence failed: %d %s", st, raw)
	}

	// --- handleRankEval ---
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_rank_eval", `{bad`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _rank_eval bad json, got %d", st)
	}
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_rank_eval", `{"requests":[{"id":"q1","request":{},"ratings":[{"_index":"r70_q_idx","_id":"1","rating":1}]}],"metric":{"precision":{"k":0}}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid metric config, got %d", st)
	}
	if st, parsed, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_rank_eval", `{
		"templates":[{"id":"t_ok","template":{"inline":"{\"query\":{\"term\":{\"tag\":\"{{v}}\"}}}"}}],
		"requests":[
			{"id":"r_ok","request":{"query":{"match_all":{}}},"ratings":[{"_id":"1","rating":1}]},
			{"id":"r_tpl","template_id":"t_ok","params":{"v":"t1"},"ratings":[{"_index":"r70_q_idx","_id":"1","rating":1}]},
			{"id":"r_empty","ratings":[{"_index":"r70_q_idx","_id":"1","rating":1}]},
			{"id":"r_missing_idx","index":"no_such_idx_r70","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r70_q_idx","_id":"1","rating":1}]}
		],
		"metric":{"expected_reciprocal_rank":{"k":1,"maximum_relevance":1}}
	}`); st != http.StatusOK || parsed["failures"] == nil {
		t.Fatalf("_rank_eval mixed requests failed: %d %s", st, raw)
	}

	// --- preResolveSpecialQueriesInQuery & _termvectors ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_p_idx", `{"mappings":{"properties":{"q":{"type":"percolator"},"j":{"type":"join","relations":{"parent":"child"}},"body":{"type":"text"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_p_idx/_doc/p1?refresh=true", `{"q":{"match":{"body":"hello"}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_p_idx/_doc/par1?refresh=true", `{"j":"parent"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_p_idx/_doc/ch1?routing=par1&refresh=true", `{"j":{"name":"child","parent":"par1"},"body":"hello"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_p_idx/_doc/ch2?routing=par1&refresh=true", `{"j":{"name":"child","parent":"par1"},"body":"hello"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_p_idx/_search", `{"query":{"percolate":{"field":"q","document":{"body":"hello"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_p_idx/_search", `{"query":{"has_child":{"type":"child","min_children":1,"max_children":3,"score_mode":"max","query":{"match":{"body":"hello"}}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_p_idx/_search", `{"query":{"has_child":{"type":"child","min_children":3,"score_mode":"min","query":{"match":{"body":"hello"}}}}}`)

	// _termvectors: _id in body, invalid version, unrefreshed doc, min/max term/doc freq
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_termvectors", `{"_id":"1","fields":["title","missing_f"],"filter":{"max_term_freq":0,"min_doc_freq":2,"max_doc_freq":0}}`)
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodGet, "/r70_q_idx/_termvectors/1?version=-5", ``); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid version, got %d", st)
	}
	s.mu.Lock()
	s.unrefreshedDocs["r70_q_idx"] = map[int]map[string]unrefreshedDocState{
		0: {"unref1": {existedBefore: true, prevHit: HitRow{ID: "unref1", Version: 1, Source: []byte(`{"title":"unrefreshed doc text"}`)}}},
	}
	s.mu.Unlock()
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodGet, "/r70_q_idx/_termvectors/unref1?fields=title", ``)

	// --- validateSearchLimitsAndParamsR62Search ---
	for _, qp := range []string{
		"batched_reduce_size=abc",
		"pre_filter_shard_size=abc",
		"pre_filter_shard_size=0",
		"max_concurrent_shard_requests=abc",
	} {
		if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_search?"+qp, `{}`); st != http.StatusBadRequest {
			t.Fatalf("expected 400 on /_search?%s, got %d", qp, st)
		}
	}
	// Direct calls for remaining branches of validateSearchLimitsAndParamsR62Search
	schQ := s.indices["r70_q_idx"]
	csMap := map[string]map[string]any{"r70_q_idx": {"index.max_docvalue_fields_search": 1, "index.max_script_fields": 1}}
	if st, _, _ := s.validateSearchLimitsAndParamsR62Search(context.Background(), nil, nil, nil, nil, false); st != 0 {
		t.Fatalf("expected 0 for nil req, got %d", st)
	}
	neg := -1
	if st, _, _ := s.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{Size: &neg}, nil, nil, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative size, got %d", st)
	}
	if st, _, _ := s.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{
		DocvalueFields: []esast.FieldRequestSpec{{Field: "a"}, {Field: "b"}},
	}, []*schema.IndexSchema{schQ}, csMap, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for too many docvalue_fields, got %d", st)
	}
	if st, _, _ := s.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{
		ScriptFields: map[string]any{"s1": map[string]any{}, "s2": map[string]any{}},
	}, []*schema.IndexSchema{schQ}, csMap, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for too many script_fields, got %d", st)
	}
	if st, _, _ := s.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{
		Sort:        esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "@timestamp", Order: "asc", Format: "strict_date_optional_time"}}},
		SearchAfter: []any{"not-a-date"},
	}, []*schema.IndexSchema{schQ}, csMap, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad search_after date, got %d", st)
	}
	if st, _, _ := s.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{
		IndicesBoost: map[string]float64{"missing_boost_idx": 2.0},
	}, []*schema.IndexSchema{schQ}, csMap, false); st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing indices_boost index, got %d", st)
	}

	// --- executeRRFSearchR62Search ---
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_search", `{
		"explain":true,
		"retriever":{"rrf":{"retrievers":[
			{"standard":{"query":{"match":{"title":"alpha"}}}},
			{"knn":{"field":"vec","query_vector":[1,0],"k":2,"num_candidates":5}},
			{"standard":{"query":{"knn":{"field":"vec","query_vector":[1,0],"k":2,"num_candidates":4}}}}
		],"rank_window_size":10,"rank_constant":60}},
		"aggs":{"tags":{"terms":{"field":"tag"}}}
	}`); st != http.StatusOK {
		t.Fatalf("RRF search failed: %d %s", st, raw)
	}

	// --- handleDataStreamsStatsR62Search ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_index_template/r70_ds_stat_tpl", `{"index_patterns":["r70_ds_stat*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_ds_stat_a/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:01Z"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_ds_stat_b/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:02Z"}`)
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodGet, "/_data_stream/*/_stats?human=true", ``); st != http.StatusOK {
		t.Fatalf("GET data_stream stats human=true failed: %d %s", st, raw)
	}

	// --- emitRuntimeSignificantTextAggRowsR62Search ---
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_q_idx/_search", `{
		"size":0,
		"query":{"term":{"tag":"t1"}},
		"aggs":{
			"sig_t":{"significant_terms":{"field":"title","size":5,"min_doc_count":1,"include":"alp.*","exclude":"zzz"}},
			"sig_txt":{"significant_text":{"field":"title","size":5,"min_doc_count":1,"background_filter":{"term":{"tag":"missing_bg"}}}}
		}
	}`); st != http.StatusOK {
		t.Fatalf("significant_terms/text search failed: %d %s", st, raw)
	}
}

// 5. Transpiler score, MemBackend, OLE2, Downsample, MLT, Reroute, RemoteReindex, SearchFields
func TestRound70CovTopup_Features_RuntimeHelpersAndEdgePaths(t *testing.T) {
	t.Parallel()
	s, h := newR70TopFeatServer(t)
	sch := schema.CompileIndexSchema(s.dorisDB, "r70_rt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"num":   {Type: "long"},
			"flt":   {Type: "float"},
			"hf":    {Type: "half_float"},
			"ul":    {Type: "unsigned_long"},
			"m3":    {Type: "murmur3"},
			"dt":    {Type: "date", Format: "strict_date_optional_time"},
			"ipf":   {Type: "ip"},
		},
	})

	// --- evalRuntimeSearchScoreWithErrorRound59 ---
	doc := map[string]any{"num": float64(4), "title": "hello"}
	badScript := &esast.ScriptSpec{Source: "unknown_fn()"}
	strScript := &esast.ScriptSpec{Source: "'not_a_num'"}
	negScript := &esast.ScriptSpec{Source: "-5.0"}
	goodScript := &esast.ScriptSpec{Source: "params.x + _score", Params: map[string]any{"x": float64(2)}}
	badFVF := &esast.FieldValueFactorSpec{Field: "num", Modifier: "log"} // log(0) or negative
	docZero := map[string]any{"num": float64(0)}
	nopeTerm := map[string]esast.TermEntry{"title": {Value: "nope"}}

	for _, tc := range []struct {
		q       *esast.Query
		d       map[string]any
		wantErr bool
	}{
		{&esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{Term: nopeTerm}, Script: goodScript}}, doc, false},
		{&esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: badScript}}, Script: goodScript}}, doc, true},
		{&esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: strScript}}, doc, true},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Term: nopeTerm}}}, doc, false},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{FunctionScore: &esast.FunctionScoreQuery{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: badScript}}}}}, doc, true},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: strScript}}}, doc, true},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: negScript}}}, doc, true},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{FieldValueFactor: badFVF}}, docZero, true},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: badScript}}}}}, doc, true},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: strScript}}}}}, doc, true},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: negScript}}}}}, doc, true},
		{&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{FieldValueFactor: badFVF}}}}, docZero, true},
		{&esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{Term: nopeTerm}}}}, doc, false},
		{&esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{ScriptScore: &esast.ScriptScoreQuery{Script: badScript}}}}}, doc, true},
		{&esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{{ScriptScore: &esast.ScriptScoreQuery{Script: badScript}}}}}, doc, true},
		{&esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{ScriptScore: &esast.ScriptScoreQuery{Script: badScript}}}}}, doc, true},
		{&esast.Query{Boosting: &esast.BoostingQuery{Positive: esast.Query{Term: nopeTerm}}}, doc, false},
		{&esast.Query{Boosting: &esast.BoostingQuery{Positive: esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: badScript}}}}, doc, true},
	} {
		_, err := evalRuntimeSearchScoreWithErrorWithServerR77(nil, sch, tc.d, tc.q, 1.0)
		if tc.wantErr && err == nil {
			t.Fatalf("expected error for query %+v", tc.q)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("unexpected error for query %+v: %v", tc.q, err)
		}
	}

	// --- evalAggBranch & QueryHits & evalColumnFuncR63Mem ---
	baseRows := []map[string]any{
		{"_id": "1", "tags": []any{"a", "b", ""}, "val": float64(10)},
		{"_id": "2", "tags": []any{"b", "c"}, "val": float64(5)},
	}
	cardBranch := "SELECT 'c_arr' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`val` > 0) AND `_elem` IS NOT NULL"
	if rows := evalAggBranch(baseRows, cardBranch); len(rows) != 1 {
		t.Fatalf("expected 1 card array row, got %+v", rows)
	}
	vcBranch := "SELECT 'vc_arr' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`val` > 0) AND `_elem` IS NOT NULL"
	if rows := evalAggBranch(baseRows, vcBranch); len(rows) != 1 {
		t.Fatalf("expected 1 vc array row, got %+v", rows)
	}
	// evalColumnFuncR63Mem edge cases
	rowR63 := map[string]any{"s": nil, "n": nil, "arr": []any{nil, "x"}}
	for _, expr := range []string{
		"FROM_BASE64_BINARY(s)",
		"REGEXP_EXTRACT(s, 'a', 0)",
		"JSON_TYPE(s)",
		"JSON_LENGTH(s)",
		"MICROSECOND(s)",
		"ROUND(n, 2)",
		"ROUND((1 + 2), 1)",
		"TRANSLATE(s, 'a', 'b')",
		"SPLIT_PART(s, ',', 1)",
		"ARRAY_CONTAINS(arr, s)",
		"ARRAY_APPLY(arr, x -> x)",
		"REPEAT('a', 200000)",
	} {
		_, _ = evalColumnFuncR63MemMemoR85(rowR63, expr, 0, newMemExprEvalMemoR85())
	}
	// Collapse on array field via HTTP search
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_coll_idx", `{"mappings":{"properties":{"arr_f":{"type":"keyword"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_coll_idx/_doc/1?refresh=true", `{"arr_f":["z","a"]}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_coll_idx/_doc/2?refresh=true", `{"arr_f":["a","y"]}`)
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_coll_idx/_search", `{"collapse":{"field":"arr_f"}}`); st != http.StatusOK {
		t.Fatalf("collapse search failed: %d %s", st, raw)
	}

	// --- parseOLE2StreamsRound63 ---
	ole2Buf := make([]byte, 6*512)
	// Header: sector shift 9 (512), mini shift 6 (64), firstDirSec=1, miniCutoff=4096, firstMiniFATSec=2, DIFAT[0]=0
	binary.LittleEndian.PutUint16(ole2Buf[30:32], 9)
	binary.LittleEndian.PutUint16(ole2Buf[32:34], 6)
	binary.LittleEndian.PutUint32(ole2Buf[48:52], 1)
	binary.LittleEndian.PutUint32(ole2Buf[56:60], 4096)
	binary.LittleEndian.PutUint32(ole2Buf[60:64], 2)
	binary.LittleEndian.PutUint32(ole2Buf[76:80], 0)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(ole2Buf[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	// Sector 0 (FAT at offset 512): 0=FAT, 1=END(dir), 2=END(miniFAT), 3=END(rootMini), 4=END(0Table)
	fatOff := 512
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+0:fatOff+4], 0xFFFFFFFD)
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+4:fatOff+8], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+8:fatOff+12], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+12:fatOff+16], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+16:fatOff+20], 0xFFFFFFFE)
	// Sector 1 (Dir at offset 1024): Entry 0 = Root (type=5, start=3, size=64); Entry 1 = WordDocument (type=2, start=0, size=10 -> miniStream); Entry 2 = 0Table (type=2, start=4, size=5000 -> regularFAT)
	dirOff := 1024
	ole2Buf[dirOff+66] = 5
	binary.LittleEndian.PutUint32(ole2Buf[dirOff+116:dirOff+120], 3)
	binary.LittleEndian.PutUint32(ole2Buf[dirOff+120:dirOff+124], 64)
	writeDirName := func(entryOff int, name string, objType byte, startSec uint32, sz uint32) {
		u := utf16.Encode([]rune(name))
		for i, c := range u {
			binary.LittleEndian.PutUint16(ole2Buf[entryOff+i*2:entryOff+i*2+2], c)
		}
		binary.LittleEndian.PutUint16(ole2Buf[entryOff+64:entryOff+66], uint16((len(u)+1)*2))
		ole2Buf[entryOff+66] = objType
		binary.LittleEndian.PutUint32(ole2Buf[entryOff+116:entryOff+120], startSec)
		binary.LittleEndian.PutUint32(ole2Buf[entryOff+120:entryOff+124], sz)
	}
	writeDirName(dirOff+128, "WordDocument", 2, 0, 10)
	writeDirName(dirOff+256, "0Table", 2, 4, 4200)
	writeDirName(dirOff+384, "WordDocument", 2, 0, 10) // duplicate skipped
	// Sector 2 (MiniFAT at offset 1536): 0 -> END
	binary.LittleEndian.PutUint32(ole2Buf[1536:1540], 0xFFFFFFFE)
	// Sector 3 (Root MiniStream at offset 2048): "hello ole2"
	copy(ole2Buf[2048:], "hello ole2")
	// Sector 4 (0Table at offset 2560)
	copy(ole2Buf[2560:], "tablebytes")
	streams := parseOLE2StreamsRound63(ole2Buf)
	if string(streams["WordDocument"]) != "hello ole2" {
		t.Fatalf("unexpected parsed WordDocument stream: %q", string(streams["WordDocument"]))
	}

	// --- finalizeReroutedDestinationRound63 ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_ingest/pipeline/p_mut_r70", `{"processors":[{"set":{"field":"extra","value":"v"}}]}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_ingest/pipeline/p_fail_r70", `{"processors":[{"fail":{"message":"boom"}}]}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_ingest/pipeline/p_reroute2", `{"processors":[{"set":{"field":"_index","value":"r70_reroute_3"}}]}`)
	s.mu.Lock()
	s.indexDefaultPipelines["r70_reroute_2"] = "p_reroute2"
	s.indexFinalPipelines["r70_reroute_2"] = "p_mut_r70"
	s.mu.Unlock()
	resRR := &IngestWriteResultRound61{
		TargetIndex: "r70_reroute_2",
		DocID:       "1",
		Doc:         json.RawMessage(`{"a":1}`),
	}
	if st, _, _ := s.finalizeReroutedDestinationWithPrincipalR71("r70_reroute_1", resRR, nil); st != 0 || resRR.TargetIndex != "r70_reroute_3" {
		t.Fatalf("expected double reroute to r70_reroute_3, got st=%d target=%s", st, resRR.TargetIndex)
	}
	s.mu.Lock()
	s.indexDefaultPipelines["r70_reroute_fail"] = "p_fail_r70"
	s.mu.Unlock()
	if st, _, _ := s.finalizeReroutedDestinationWithPrincipalR71("r70_reroute_1", &IngestWriteResultRound61{TargetIndex: "r70_reroute_fail", DocID: "1", Doc: json.RawMessage(`{}`)}, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on reroute pipeline fail, got %d", st)
	}

	// --- serveDownsampleIndexRound63 ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_ds_src", `{
		"settings":{"index":{"mode":"time_series"}},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"dim":{"type":"keyword","time_series_dimension":true},
			"g":{"type":"long","time_series_metric":"gauge"},
			"c":{"type":"long","time_series_metric":"counter"},
			"agg_m":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"avg"}
		}}
	}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_ds_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:01Z","dim":"d1","g":10,"c":2,"agg_m":{"min":1,"max":3,"sum":4,"value_count":2}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_ds_src/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:00:05Z","dim":"d1","g":20,"c":3,"agg_m":{"min":2,"max":5,"sum":7,"value_count":2}}`)
	s.mu.Lock()
	s.indexCustomSettings = nil
	s.mu.Unlock()
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_ds_src/_downsample/r70_ds_out", `{"fixed_interval":"1m"}`); st != http.StatusOK {
		t.Fatalf("downsample failed: %d %s", st, raw)
	}

	// --- preResolveMoreLikeThisQueryRound63 ---
	if q, err := s.preResolveMoreLikeThisQueryRound63(context.Background(), nil, nil); err != nil || q != nil {
		t.Fatalf("expected nil on nil mlt, got %v %v", q, err)
	}
	mltEmpty, err := s.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r70_ds_src"}, &esast.MoreLikeThisQuery{
		Like:        []any{map[string]any{"_index": "no_such", "_id": "1"}},
		MaxDocFreq:  1,
		MinDocFreq:  1,
		MinTermFreq: 1,
	})
	if err != nil || mltEmpty == nil || mltEmpty.MatchNone == nil {
		t.Fatalf("expected MatchNone for empty MLT, got %+v err=%v", mltEmpty, err)
	}

	// --- executeRemoteReindexRound61 with duplicate key physical delete, pipeline drop, script error ---
	var remMode atomic.Int32
	remSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/_search/scroll":
			_, _ = w.Write([]byte(`{"succeeded":true}`))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			if remMode.Load() == 1 {
				_, _ = w.Write([]byte(`{"_scroll_id":"s1","hits":{"hits":[{"_id":"dup1","_version":2,"fields":{"_parent":"p1"},"_source":{"msg":"ok"}}]}}`))
			} else {
				_, _ = w.Write([]byte(`{"_scroll_id":"s1","hits":{"hits":[{"_id":"dup1","_version":3,"_source":{"msg":"del"}},{"_id":"dup2","_version":1}]}}`))
			}
		default:
			_, _ = w.Write([]byte(`{"_scroll_id":"s1","hits":{"hits":[]}}`))
		}
	}))
	defer remSrv.Close()
	s.SetStaticRemoteReindexWhitelist("127.0.0.1:*")
	s.SetRemoteReindexAllowPrivateIPs(true)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_dup_dest", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`)
	s.indices["r70_dup_dest"].TableKeyModel = "duplicate"
	remMode.Store(1)
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_dup_dest"}}`, remSrv.URL)); st != http.StatusOK {
		t.Fatalf("remote reindex seed dup1 failed: %d %s", st, raw)
	}
	// Overwrite & delete on duplicate key table
	remMode.Store(2)
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_dup_dest"},"script":{"source":"if (ctx._source.msg == 'del') { ctx.op = 'delete'; }"}}`, remSrv.URL)); st != http.StatusOK {
		t.Fatalf("remote reindex delete/overwrite dup failed: %d %s", st, raw)
	}
	// Pipeline drop on remote reindex
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_ingest/pipeline/p_drop_r70", `{"processors":[{"drop":{}}]}`)
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_dup_dest","pipeline":"p_drop_r70"}}`, remSrv.URL)); st != http.StatusOK {
		t.Fatalf("remote reindex pipeline drop failed: %d %s", st, raw)
	}
	// Script error -> 400
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_dup_dest"},"script":{"source":"throw new IllegalArgumentException('boom')"}}`, remSrv.URL)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on remote reindex script error, got %d", st)
	}

	// --- round61_server_search.go helpers ---
	if out, st, _, _ := extractUnifiedFieldsR61Search(HitRow{}, "", nil, sch, nil); st != 0 || out != nil {
		t.Fatalf("expected nil on nil req, got %v %d", out, st)
	}
	// formatUnifiedFieldSliceR61Search edge cases
	_, _, _, _ = formatUnifiedFieldSliceR61Search("flt", "flt", []any{math.NaN(), "bad"}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("hf", "hf", []any{math.Inf(1)}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("ul", "ul", []any{"18446744073709551615"}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("m3", "m3", []any{"hello"}, "0.0", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("dt", "dt", []any{"bad_date"}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("ipf", "ipf", []any{"bad_ip"}, "", false, sch)

	// evaluateCompletionSuggestSpecWithAliasesR61Search edge cases
	if opts, st, _, _ := evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"r70_rt"}, nil, "", esast.SuggestSpec{}); st != 0 || opts != nil {
		t.Fatalf("expected nil on nil Completion, got %v %d", opts, st)
	}
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_comp_idx", `{"mappings":{"properties":{"sug":{"type":"completion","analyzer":"simple","search_analyzer":"simple"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_comp_idx/_doc/1?refresh=true", `{"sug":"apple"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_comp_idx/_doc/2?refresh=true", `{"sug":"apricot"}`)
	// Missing context mapping -> 400
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_comp_idx/_search", `{"suggest":{"s1":{"prefix":"ap","completion":{"field":"sug","size":1,"contexts":{"cat":["x"]}}}}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on completion missing context mapping, got %d", st)
	}
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_comp_idx/_search", `{"suggest":{"s1":{"text":"ap","completion":{"field":"sug","size":1}}}}`); st != http.StatusOK {
		t.Fatalf("completion suggest failed: %d %s", st, raw)
	}
}

// 6. Deep uncovered branches across SecurityAPI, FieldCaps, SigText, MLT, SearchFields, Downsample
func TestRound70CovTopup_Features_DeepBranches(t *testing.T) {
	t.Parallel()
	s, h := newR70TopFeatServer(t)

	// --- Direct handleSecurityAPI: client_credentials ---
	s.SetAuth("sec_adm", "sec_pw", "")
	admHdr := r70TopBasic("sec_adm", "sec_pw")
	reqCC := httptest.NewRequest(http.MethodPost, "/_security/oauth2/token", strings.NewReader(`{"grant_type":"client_credentials"}`))
	reqCC.Header.Set("Authorization", admHdr[1])
	recCC := httptest.NewRecorder()
	s.handleSecurityAPI(recCC, reqCC, []string{"_security", "oauth2", "token"})
	if recCC.Code != http.StatusOK {
		t.Fatalf("direct handleSecurityAPI client_credentials failed: %d %s", recCC.Code, recCC.Body.String())
	}
	reqCCBad := httptest.NewRequest(http.MethodPost, "/_security/oauth2/token", strings.NewReader(`{"grant_type":"client_credentials"}`))
	reqCCBad.Header.Set("Authorization", r70TopBasic("sec_adm", "wrong")[1])
	recCCBad := httptest.NewRecorder()
	s.handleSecurityAPI(recCCBad, reqCCBad, []string{"_security", "oauth2", "token"})
	if recCCBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on direct bad client_credentials, got %d", recCCBad.Code)
	}
	s.SetAuth("", "", "")

	// --- handleFieldCapsRound61: unmapped data stream backing index + float64 dynamic fields ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_index_template/r70_deep_ds_tpl", `{"index_patterns":["r70_deep_ds*"],"data_stream":{},"template":{"mappings":{"properties":{"msg":{"type":"text"}}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_deep_ds/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hello","dyn_int":7,"dyn_flt":1.5}`)
	dsBacking := ""
	s.mu.Lock()
	for k := range s.indices {
		if strings.HasPrefix(k, ".ds-r70_deep_ds-") {
			dsBacking = k
			delete(s.indices, k)
		}
	}
	s.mu.Unlock()
	if dsBacking != "" {
		reqFC := httptest.NewRequest(http.MethodGet, "/r70_deep_ds/_field_caps?fields=*&include_empty_fields=false", nil)
		reqFC.SetPathValue("index", "r70_deep_ds")
		recFC := httptest.NewRecorder()
		s.handleFieldCapsRound61(recFC, reqFC)
		if recFC.Code != http.StatusOK {
			t.Fatalf("unmapped backing index _field_caps failed: %d %s", recFC.Code, recFC.Body.String())
		}
	}
	// Extra FieldCaps: customSettings time_series + non-matching pattern + types=unmapped + runtime composite
	if stFC, _, _, rawFC := doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_fc_extra", `{"mappings":{"properties":{"kw":{"type":"keyword"},"al":{"type":"alias","path":"kw"},"nest":{"type":"nested","properties":{"sub":{"type":"keyword"}}},"txt":{"type":"text","fields":{"keyword":{"type":"keyword","enabled":false}}}}}}`); stFC != http.StatusOK {
		t.Fatalf("create r70_fc_extra failed: %d %s", stFC, rawFC)
	}
	s.mu.Lock()
	if s.indexCustomSettings["r70_fc_extra"] == nil {
		s.indexCustomSettings["r70_fc_extra"] = map[string]any{}
	}
	s.indexCustomSettings["r70_fc_extra"]["index.mode"] = "time_series"
	s.mu.Unlock()
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_fc_extra/_field_caps?fields=kw,al,nest.sub,txt,no_match&types=unmapped", `{"runtime_mappings":{"rc":{"type":"composite","fields":{"sub":{"type":"keyword"}}}}}`)

	// --- emitRuntimeSignificantTextAggRowsR62Search ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_sig_rt", `{"mappings":{"properties":{"cat":{"type":"keyword"},"body":{"type":"text","fielddata":true},"ann":{"type":"annotated_text"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_sig_rt/_doc/1?refresh=true", `{"cat":"a","body":"alpha beta gamma delta epsilon zeta eta theta","ann":"[hello](url) plain"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_sig_rt/_doc/2?refresh=true", `{"cat":"a","body":"alpha beta gamma delta epsilon zeta eta theta","ann":"plain text"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_sig_rt/_doc/3?refresh=true", `{"cat":"b","body":"unrelated words here","ann":"other"}`)
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_sig_rt/_search", `{
		"size":0,
		"runtime_mappings":{"rt_txt":{"type":"text","script":{"source":"emit(doc['body'].value)"}}},
		"aggs":{"by_cat":{"terms":{"field":"cat"},"aggs":{
			"st_rt":{"significant_text":{"field":"rt_txt","min_doc_count":1,"filter_duplicate_text":true,"include":"alp.*","exclude":"zzz","background_filter":{"term":{"cat":"missing"}}}},
			"sg_tm":{"significant_terms":{"field":"rt_txt","size":5,"min_doc_count":1}}
		}}}
	}`); st != http.StatusOK {
		t.Fatalf("runtime significant_text/terms failed: %d %s", st, raw)
	}
	// Direct call covering annotated_text + empty bgDocs + significant_terms
	var outSig []AggRow
	sigSch := s.indices["r70_sig_rt"]
	minDC := 1
	emitRuntimeSignificantTextAggRowsR62Search("k1", "a", esast.AggSpec{
		SignificantTerms: &esast.TermsAggSpec{Field: "ann", Size: 5, MinDocCount: &minDC},
	}, []runtimeMatchedDoc{
		{hit: HitRow{ID: "1"}, doc: map[string]any{"ann": "[hello](u) world"}},
		{hit: HitRow{ID: "2"}, doc: nil},
	}, nil, &outSig, sigSch)

	// --- preResolveMoreLikeThisQueryRound63 with real docs & empty fields ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_mlt_real", `{"mappings":{"properties":{"body":{"type":"text"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_mlt_real/_doc/1?refresh=true", `{"body":"quick brown fox jumps over lazy dog"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_mlt_real/_doc/2?refresh=true", `{"body":"quick brown fox runs fast"}`)
	if q, err := s.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r70_mlt_real", "nonexistent_mlt_idx"}, &esast.MoreLikeThisQuery{
		Like:               []any{map[string]any{"_id": "1"}, map[string]any{"_id": ""}},
		MinTermFreq:        1,
		MinDocFreq:         1,
		MaxDocFreq:         1,
		MinimumShouldMatch: "1",
	}); err != nil || q == nil {
		t.Fatalf("preResolveMoreLikeThisQueryRound63 real doc failed: %+v err=%v", q, err)
	}

	// --- round61_server_search.go: extractUnifiedFieldsR61Search & emitSingleMatchedFieldIntoOutR61Search ---
	schSrcDis := schema.CompileIndexSchema(s.dorisDB, "r70_src_dis", &esast.MappingSpec{
		Source:  map[string]any{"enabled": false},
		Dynamic: "false",
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "keyword"},
			"obj": {Type: "object", Enabled: func() *bool { b := false; return &b }()},
		},
	})
	hr := HitRow{
		ID:            "1",
		Source:        []byte(`{"kw":"v1","unmapped":"u","obj":{"a":1}}`),
		RuntimeFields: map[string]any{"rt_no_script": "rv", "rt_nested": map[string]any{"sub": "nv"}},
		SearchScope:   &activeSearchScope{srv: s, rawBody: []byte(`{"fields":[{"field":"obj","include_unmapped":true}]}`)},
	}
	if _, st, _, _ := extractUnifiedFieldsR61Search(hr, "", &esast.SearchRequest{StoredFields: []string{"_none_"}}, schSrcDis, nil); st != 0 {
		t.Fatalf("expected 0 for stored_fields=_none_, got %d", st)
	}
	if _, st, _, _ := extractUnifiedFieldsR61Search(hr, "", &esast.SearchRequest{Fields: []esast.FieldRequestSpec{{Field: "kw"}}}, schSrcDis, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for fields when _source disabled in ES7 mode, got %d", st)
	}
	schDynFalse := schema.CompileIndexSchema(s.dorisDB, "r70_dyn_f", &esast.MappingSpec{
		Dynamic: "false",
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "keyword"},
			"obj": {Type: "object", Enabled: func() *bool { b := false; return &b }()},
		},
	})
	_, _, _, _ = extractUnifiedFieldsR61Search(hr, "", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "*"}, {Field: "obj"}},
	}, schDynFalse, nil)
	outRT := map[string][]any{}
	rtDefs := map[string]esast.FieldProperty{
		"rt_no_script": {Type: "keyword"},
		"rt_nested":    {Type: "keyword"},
	}
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "r70_dyn_f", map[string]any{"rt_no_script": "dv"}, hr.RuntimeFields, rtDefs, "rt_no_script", "rt_no_script", "", false, schDynFalse, outRT)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "r70_dyn_f", map[string]any{}, hr.RuntimeFields, rtDefs, "rt_nested.sub", "rt_nested.sub", "", false, schDynFalse, outRT)

	// --- preResolveSpecialQueriesInQuery: has_child max_children + handleRankEval template error ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_hc_idx", `{"mappings":{"properties":{"j":{"type":"join","relations":{"p":"c"}},"v":{"type":"keyword"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_hc_idx/_doc/p1?refresh=true", `{"j":"p"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_hc_idx/_doc/c1?routing=p1&refresh=true", `{"j":{"name":"c","parent":"p1"},"v":"x"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_hc_idx/_doc/c2?routing=p1&refresh=true", `{"j":{"name":"c","parent":"p1"},"v":"x"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_hc_idx/_search", `{"query":{"has_child":{"type":"c","min_children":1,"max_children":1,"query":{"term":{"v":"x"}}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_hc_idx/_rank_eval", `{"templates":[{"id":"bad_t","template":{"inline":"{{#bad"}}],"requests":[{"id":"r1","template_id":"bad_t","ratings":[]}]}`)

	// --- serveDownsampleIndexRound63: empty slice/map & existing aggregate_metric_double ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_ds_deep", `{
		"settings":{"index":{"mode":"time_series","routing_path":["dim"]}},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"dim":{"type":"keyword","time_series_dimension":true},
			"arr":{"type":"keyword"},
			"obj":{"type":"object"},
			"agg_m":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"avg"}
		}}
	}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_ds_deep/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:01Z","dim":"d1","arr":[],"obj":{},"agg_m":{"min":1,"max":3,"sum":4,"value_count":2}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_ds_deep/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:00:02Z","dim":"d1","arr":["x"],"obj":{"k":"v"},"agg_m":{"min":0,"max":5,"sum":5,"value_count":1}}`)
	if st, _, _, raw := doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_ds_deep/_downsample/r70_ds_deep_out", `{"fixed_interval":"1m"}`); st != http.StatusOK {
		t.Fatalf("deep downsample failed: %d %s", st, raw)
	}

	// --- evalColumnFuncR63Mem remaining branches ---
	rowMem := map[string]any{
		"s":     nil,
		"n":     nil,
		"nan_v": math.NaN(),
		"arr":   []any{nil, "x", "y"},
		"sarr":  []string{"a", "b"},
		"sc":    "single",
	}
	for _, expr := range []string{
		"REGEXP_EXTRACT(s)",
		"REGEXP_REPLACE(s, 'a', 'b')",
		"REGEXP_REPLACE(s)",
		"ARRAY_JOIN(s)",
		"SPLIT_BY_STRING(s)",
		"TRUNCATE(n, 1)",
		"TRUNCATE((n + 1), 1)",
		"TRUNCATE(nan_v, 1)",
		"TRUNCATE(n)",
		"IFNULL(s)",
		"ARRAY_REMOVE(arr, s)",
		"ARRAY_REMOVE(sarr, 'a')",
		"ARRAY_REMOVE(sc, 'z')",
		"ARRAY_REMOVE(s)",
		"ARRAY_INTERSECT(arr)",
		"ARRAY_EXCEPT(arr)",
		"ARRAY_REPEAT('a', 200000)",
		"ARRAY_REPEAT('a')",
		"INSTR(s)",
	} {
		_, _ = evalColumnFuncR63MemMemoR85(rowMem, expr, 0, newMemExprEvalMemoR85())
	}

	// --- ESQL ambiguous columns & dynamic fields ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_esql_a", `{"mappings":{"properties":{"shared":{"type":"long"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_esql_b", `{"mappings":{"properties":{"shared":{"type":"keyword"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_esql_dyn", `{"mappings":{"dynamic":true,"properties":{"k":{"type":"keyword"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_esql_dyn/_doc/1?refresh=true", `{"k":"v","dyn_arr":["one"],"dyn_s":"hello"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r70_esql_a,r70_esql_b | STATS c = COUNT(shared)"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r70_esql_a,r70_esql_b | STATS c = COUNT(*) BY shared"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r70_esql_a,r70_esql_b | RENAME shared AS shared2"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r70_esql_dyn | EVAL , x = 1"}`)

	// --- preResolveSpecialQueriesInQuery: has_child score_mode max/min diff scores, has_parent, parent_id, missing target ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_sp_idx", `{"mappings":{"properties":{"j":{"type":"join","relations":{"p":"c"}},"txt":{"type":"text"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_sp_idx/_doc/p1?refresh=true", `{"j":"p"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_sp_idx/_doc/c1?routing=p1&refresh=true", `{"j":{"name":"c","parent":"p1"},"txt":"hello"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_sp_idx/_doc/c2?routing=p1&refresh=true", `{"j":{"name":"c","parent":"p1"},"txt":"hello hello hello"}`)
	_, _ = s.preResolveSpecialQueriesInQuery(context.Background(), []string{"missing_sp_idx", "r70_sp_idx"}, &esast.Query{
		HasChild: &esast.HasChildQuery{Type: "c", ScoreMode: "max", Query: esast.Query{Match: map[string]esast.MatchEntry{"txt": {Query: "hello"}}}},
	})
	_, _ = s.preResolveSpecialQueriesInQuery(context.Background(), []string{"r70_sp_idx"}, &esast.Query{
		HasChild: &esast.HasChildQuery{Type: "c", ScoreMode: "min", Query: esast.Query{Match: map[string]esast.MatchEntry{"txt": {Query: "hello"}}}},
	})
	_, _ = s.preResolveSpecialQueriesInQuery(context.Background(), []string{"missing_sp_idx"}, &esast.Query{
		HasParent: &esast.HasParentQuery{ParentType: "p", Query: esast.Query{MatchAll: map[string]any{}}},
	})
	_, _ = s.preResolveSpecialQueriesInQuery(context.Background(), []string{"missing_sp_idx"}, &esast.Query{
		ParentID: &esast.ParentIDQuery{Type: "c", ID: "p1"},
	})
}

// 7. Additional high-ROI uncovered branches: remote reindex errors, EQL maxspan/errors, completion, field formatting, security readRequestBody errors
func TestRound70CovTopup_Features_MoreEdgeCases(t *testing.T) {
	t.Parallel()
	s, h := newR70TopFeatServer(t)

	// --- SecurityAPI readRequestBody errors + role metadata nil + expired oauth2 grant ---
	for _, tc := range []struct {
		method, path string
		segs         []string
	}{
		{http.MethodPut, "/_security/user/_password", []string{"_security", "user", "_password"}},
		{http.MethodPost, "/_security/user/_has_privileges", []string{"_security", "user", "_has_privileges"}},
		{http.MethodPut, "/_security/user/u_err/_password", []string{"_security", "user", "u_err", "_password"}},
		{http.MethodPut, "/_security/user/u_err", []string{"_security", "user", "u_err"}},
		{http.MethodPost, "/_security/role", []string{"_security", "role"}},
		{http.MethodPut, "/_security/role/r_err", []string{"_security", "role", "r_err"}},
		{http.MethodPut, "/_security/privilege/app/p", []string{"_security", "privilege", "app", "p"}},
		{http.MethodPost, "/_security/api_key", []string{"_security", "api_key"}},
		{http.MethodDelete, "/_security/api_key", []string{"_security", "api_key"}},
		{http.MethodPost, "/_security/oauth2/token", []string{"_security", "oauth2", "token"}},
		{http.MethodDelete, "/_security/oauth2/token", []string{"_security", "oauth2", "token"}},
	} {
		req := httptest.NewRequest(tc.method, tc.path, r70TopErrReader{})
		rec := httptest.NewRecorder()
		s.handleSecurityAPI(rec, req, tc.segs)
	}

	// Expired oauth2 grant on _grant
	s.mu.Lock()
	s.securitySessions["exp_oa"] = map[string]any{
		"type":        "oauth2_token",
		"access_hash": sha256HexStrR67("exp_tok_r70"),
		"expires_at":  int64(1),
	}
	s.mu.Unlock()
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"exp_tok_r70","api_key":{"name":"g_exp"}}`)

	// --- executeRemoteReindexRound61 remaining branches ---
	remSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_search") {
			_, _ = w.Write([]byte(`{"_scroll_id":"s1","hits":{"hits":[{"_id":"1","_source":{"num":"not_a_long"}}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"_scroll_id":"s1","hits":{"hits":[]}}`))
	}))
	defer remSrv.Close()
	s.SetStaticRemoteReindexWhitelist("127.0.0.1:*")
	s.SetRemoteReindexAllowPrivateIPs(true)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_ingest/pipeline/p_fail_rem", `{"processors":[{"fail":{"message":"rem pipe fail"}}]}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_rem_shred", `{"mappings":{"properties":{"num":{"type":"long"}}}}`)

	// Direct malformed JSON -> 400
	recRemBad := httptest.NewRecorder()
	s.executeRemoteReindexRound61(recRemBad, httptest.NewRequest(http.MethodPost, "/_reindex", nil), time.Time{}, []byte("{bad"), map[string]any{"host": remSrv.URL}, 0, true, 0)
	if recRemBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad remote reindex json, got %d", recRemBad.Code)
	}
	// Pipeline error -> 400
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_rem_shred","pipeline":"p_fail_rem","routing":"plain_r"}}`, remSrv.URL)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on remote pipeline fail, got %d", st)
	}
	// Shred error -> 400
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_rem_shred","routing":"plain_r"}}`, remSrv.URL)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on remote shred error, got %d", st)
	}
	// Auto-create denied -> 400
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"false"}}`)
	if st, _, _, _ := doR70TopFeatHTTP(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_no_autocreate"}}`, remSrv.URL)); st != http.StatusBadRequest && st != http.StatusNotFound {
		t.Fatalf("expected 400/404 on remote autocreate denied, got %d", st)
	}
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"true"}}`)

	// --- EQL search error & maxspan expiry ---
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_eql_extra", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword"},"category":{"type":"keyword"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_eql_extra/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","category":"a"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_eql_extra/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:05:00Z","host":"h1","category":"a"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_eql_extra/_doc/3?refresh=true", `{"@timestamp":"2026-01-01T00:05:10Z","host":"h1","category":"b"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_eql_extra/_eql/search", `{"query":"sequence by host with maxspan=10s [a] [b]"}`)
	// Invalid filter causing handleSearch >= 400
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPost, "/r70_eql_extra/_eql/search", `{"query":"any where true","filter":{"unknown_bad_q":{}}}`)

	// --- round61_server_search.go: formatUnifiedFieldSliceR61Search & evaluateCompletionSuggestSpecWithAliasesR61Search ---
	schFmt := schema.CompileIndexSchema(s.dorisDB, "r70_fmt_sch", &esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Properties: map[string]esast.FieldProperty{
			"b":   {Type: "boolean", IgnoreMalformed: func() *bool { v := true; return &v }()},
			"l":   {Type: "long", IgnoreMalformed: func() *bool { v := true; return &v }()},
			"d":   {Type: "date", Format: "strict_date_optional_time", IgnoreMalformed: func() *bool { v := true; return &v }()},
			"i":   {Type: "ip", IgnoreMalformed: func() *bool { v := true; return &v }()},
			"sug": {Type: "completion", Analyzer: "simple"},
		},
	})
	_, _, _, _ = formatUnifiedFieldSliceR61Search("b", "b", []any{"not_bool"}, "", false, schFmt)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("l", "l", []any{"not_long"}, "", false, schFmt)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("d", "d", []any{"not_date"}, "", false, schFmt)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("i", "i", []any{"not_ip"}, "", false, schFmt)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("no_such_f", "no_such_f", []any{"raw"}, "", false, &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"no_such_f": {Type: "keyword"}}},
	})
	// Completion suggest: nil server, missing index, alias filter, skip_duplicates, synthetic source
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(nil, context.Background(), []string{"x"}, nil, "", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{Field: "sug", Prefix: "a"},
	})
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_comp_syn", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"sug":{"type":"completion","analyzer":"simple"}}}}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_comp_syn/_doc/1?refresh=true", `{"sug":"alpha"}`)
	_, _, _, _ = doR70TopFeatHTTP(t, h, http.MethodPut, "/r70_comp_syn/_doc/2?refresh=true", `{"sug":"alpha"}`)
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"missing_comp", "r70_comp_syn"}, map[string]*esast.Query{
		"r70_comp_syn": {MatchAll: map[string]any{}},
	}, "", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{Field: "sug", Prefix: "al", SkipDuplicates: true, Size: 1},
	})
}

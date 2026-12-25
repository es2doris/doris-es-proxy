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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR68TopAPIServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_r68_topup_api", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv, srv.Handler()
}

func doR68TopAPIHTTP(t *testing.T, h http.Handler, method, target, body string, headers ...[2]string) (int, http.Header, map[string]any, string) {
	t.Helper()
	var bodyReader *bytes.Reader
	if body != "" {
		bodyReader = bytes.NewReader([]byte(body))
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, bodyReader)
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
	return rec.Code, rec.Header(), parsed, raw
}

func r68TopAPIBasicHeader(user, pass string) [2]string {
	return [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))}
}

func r68TopAPIBearerHeader(tok string) [2]string {
	return [2]string{"Authorization", "Bearer " + tok}
}

func r68TopAPIKeyHeader(encoded string) [2]string {
	return [2]string{"Authorization", "ApiKey " + encoded}
}

func TestRound68TopAPI_SecurityAPIUncoveredBranches(t *testing.T) {
	t.Parallel()
	s, h := newR68TopAPIServer(t)

	// Open-mode checks before any user is created (oauth2 DELETE before init, _has_privileges open default, /_security 404).
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 for /_security, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/unknown_sub", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 for /_security/unknown_sub, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{"token":"not_ready"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 for oauth2 delete before tokens initialized, got %d", c)
	}
	if c, _, hpOpen, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/_has_privileges", `{"cluster":["monitor"]}`); c != http.StatusOK || hpOpen["has_all_requested"] != true {
		t.Fatalf("expected open default _has_privileges=true, got %d %+v", c, hpOpen)
	}
	// Open-mode api_key/_grant password + oauth2 client_credentials without security configured.
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_grant",
		`{"grant_type":"password","username":"anyone","password":"pw","api_key":{"name":"open-k"}}`); c != http.StatusOK {
		t.Fatalf("expected 200 open-mode api_key grant, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"client_credentials"}`); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated oauth2 client_credentials, got %d", c)
	}

	// Configure static basicAuth as well so staticAdmin branches are exercised.
	s.authMu.Lock()
	s.basicAuthUser = "staticadmin"
	s.basicAuthPass = "StaticPass1!"
	s.authMu.Unlock()
	staticHdr := r68TopAPIBasicHeader("staticadmin", "StaticPass1!")

	// Test /_security/user/_password & user endpoints
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user", ``, staticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST /_security/user, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/user/_password", ``, staticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET /_security/user/_password, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/_password", `{"password":"x"}`); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth /_security/user/_password, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/_password", `{bad`, staticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON /_security/user/_password, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/_password", `{"password_hash":"bad"}`, staticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad hash /_security/user/_password, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/_password", `{}`, staticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing password /_security/user/_password, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/_password", `{"password":"NewStaticPass1!"}`, staticHdr); c != http.StatusOK {
		t.Fatalf("expected 200 self password change, got %d", c)
	}
	// Static admin with elastic password change via /_security/user/elastic/_password (creates elastic in securityUsers)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/elastic/_password", `{"password":"ElasticPass1!"}`, staticHdr); c != http.StatusOK {
		t.Fatalf("expected 200 elastic password change, got %d", c)
	}
	elasticHdr := r68TopAPIBasicHeader("elastic", "ElasticPass1!")

	// Create superuser & limited user & disabled user
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/u_bad", `{bad`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON user create, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/u_lim", `{"roles":["r_lim"],"password":"LimPass1!"}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("create u_lim failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/u_dis", `{"roles":["r_lim"],"password":"DisPass1!","enabled":false}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("create u_dis failed: %d", c)
	}
	// Update u_lim with self /_security/user/_password
	limHdr := r68TopAPIBasicHeader("u_lim", "LimPass1!")
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/_password", `{"password":"LimPass2!"}`, limHdr); c != http.StatusOK {
		t.Fatalf("self password update for u_lim failed: %d", c)
	}
	limHdr = r68TopAPIBasicHeader("u_lim", "LimPass2!")

	// _has_privileges error & edge paths
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/_has_privileges", `{bad`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json _has_privileges, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/_has_privileges", `{}`); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth _has_privileges, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/elastic/_has_privileges", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("expected 200 empty body elastic _has_privileges, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/u_dis/_has_privileges", `{"cluster":["monitor"]}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("expected 200 disabled target _has_privileges, got %d", c)
	}

	// /_security/user/{u}/{action}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/user/u_lim/_enable", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _enable, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/no_such_user/_enable", ``, elasticHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing user _enable, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/u_lim/_password", `{bad`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON _password, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/u_lim/_password", `{"password_hash":"invalid"}`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad hash _password, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/u_lim/_password", `{}`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing pw _password, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/u_lim/_bogus", ``, elasticHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 unknown user action, got %d", c)
	}

	// GET/HEAD/DELETE/405 /_security/user/{target}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/user/no_such_user", ``, elasticHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing user, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/user/no1,no2", ``, elasticHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 GET missing multi-users, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/user/no1,no2", ``, elasticHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing multi-users, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/user/u_lim", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD existing user, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_security/user/u_lim", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH user, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/u_tmp", `{"roles":["r_lim"],"password":"Tmp"}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("create u_tmp failed: %d", c)
	}
	if c, _, dRes, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/user/u_tmp", ``, elasticHdr); c != http.StatusOK || dRes["found"] != true {
		t.Fatalf("delete u_tmp failed: %d %+v", c, dRes)
	}
	if c, _, dRes, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/user/u_tmp", ``, elasticHdr); c != http.StatusOK || dRes["found"] != false {
		t.Fatalf("delete missing u_tmp failed: %d %+v", c, dRes)
	}

	// Roles endpoints: HEAD, bulk POST (top-level map, noop, errors), DELETE body/errors, PUT/GET/DELETE/405
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/role", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("HEAD /_security/role failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_security/role", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH /_security/role, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/role", `{bad`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON POST role, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/role", `{"roles":"not_obj"}`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 roles not object, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/role", `{}`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty roles, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/role",
		`{"roles":{"r_bad":{"indices":[{"names":["*"],"privileges":["read"],"query":{"terms":{"k":{"index":"x","id":"1","path":"p"}}}}]}}}`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid role descriptor in bulk POST, got %d", c)
	}
	// Top-level role map without "roles" key, plus noop on second identical call
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/role", `{"r_bulk1":{"cluster":["monitor"]}}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("bulk POST top-level roles failed: %d", c)
	}
	if c, _, br2, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/role", `{"r_bulk1":{"cluster":["monitor"]}}`, elasticHdr); c != http.StatusOK || len(br2["noop"].([]any)) != 1 {
		t.Fatalf("expected noop in bulk POST role, got %d %+v", c, br2)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/role", `{bad`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json DELETE /_security/role, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/role", `{}`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing names DELETE /_security/role, got %d", c)
	}
	if c, _, dr, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/role", `{"names":["r_bulk1","missing_role"]}`, elasticHdr); c != http.StatusOK || len(dr["deleted"].([]any)) != 1 {
		t.Fatalf("DELETE /_security/role with body names failed: %d %+v", c, dr)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/role/r_lim/_clear_cache", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _clear_cache, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/role/r_lim", `{bad`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON PUT role, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/role/r_lim", ``, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty body PUT role, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/role/no_such_role", ``, elasticHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing role, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_security/role/r_lim", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH role, got %d", c)
	}
	// Create rich non-superuser roles to exercise Round 57 GET /_security/user/_privileges branches!
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/role/r_lim", `{
		"cluster": ["monitor", "manage_own_api_key"],
		"global": {"application": {"manage": ["*"]}},
		"run_as": ["u_runas"],
		"indices": [
			{"names": ["idx-*"], "privileges": ["read"], "field_security": {"grant": ["a"]}, "query": {"match_all": {}}},
			{"names": ["idx-*"], "privileges": ["read"], "field_security": [{"grant": ["b"]}], "query": ["{\"term\":{\"x\":1}}"]},
			{"names": ["idx2-*"], "privileges": ["write"], "query": "{\"match_all\":{}}"}
		],
		"applications": [
			{"application": "kibana", "privileges": ["read"], "resources": ["space1"]},
			{"application": "kibana", "privileges": ["write"], "resources": ["space1"]},
			{"application": "kibana", "privileges": ["read","write"], "resources": ["space2"]},
			"not_an_object"
		],
		"remote_indices": [{"names": ["r*"], "privileges": ["read"]}],
		"remote_cluster": [{"clusters": ["c1"], "privileges": ["monitor"]}]
	}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("create rich r_lim failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/role/r_lim", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("GET r_lim failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/role/r_tmp_del", `{"cluster":["monitor"]}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("create r_tmp_del failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/role/r_tmp_del", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("DELETE r_tmp_del failed: %d", c)
	}

	// Round 57 GET/HEAD/405 /_security/user/_privileges
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/_privileges", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST _privileges, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/user/_privileges", ``, limHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 non-superuser POST _privileges, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/user/_privileges", ``); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth _privileges, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/user/_privileges", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD _privileges, got %d", c)
	}
	if c, _, privOut, raw := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/user/_privileges", ``, limHdr); c != http.StatusOK || privOut["cluster"] == nil {
		t.Fatalf("GET _privileges for u_lim failed: %d %s", c, raw)
	}
	// Role with superuser in collectEffectiveRoleMapsLockedR67 (isSuper branch)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/role/r_sup_alias", `{"cluster":["all"]}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("create r_sup_alias failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/role/r_extra", `{"cluster":["monitor"]}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("create r_extra failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/u_sup2", `{"roles":["superuser"],"password":"Sup2Pass1!"}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("create u_sup2 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/user/_privileges", ``, r68TopAPIBasicHeader("u_sup2", "Sup2Pass1!")); c != http.StatusOK {
		t.Fatalf("GET _privileges for u_sup2 failed: %d", c)
	}

	// Privileges API branches
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/privilege/_builtin", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST _builtin, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/privilege/_builtin", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD _builtin, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/privilege", `{bad`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON PUT privilege, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/privilege", `{"app1":{"p1":{"actions":["read"]}},"bad_app":"str"}`, elasticHdr); c != http.StatusOK {
		t.Fatalf("PUT privilege failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/privilege", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("GET all privileges failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/privilege/app1", ``, elasticHdr); c != http.StatusOK {
		t.Fatalf("GET app1 privileges failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/privilege/missing_app", ``, elasticHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing app privilege, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/privilege/app1/missing_p", ``, elasticHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing priv name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/privilege/app1", ``, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 DELETE privilege without name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_security/privilege", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH privilege, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/privilege/app1/_clear_cache", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET privilege/_clear_cache, got %d", c)
	}

	// API Key branches: create, grant (password, access_token via oauth2 & service token, run_as), get, bulk_update, delete
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/api_key/k1/_clear_cache", ``, elasticHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET api_key/_clear_cache, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key", `{bad`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON api_key, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key", `{}`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing name api_key, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"k","expiration":"bad"}`, elasticHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad expiration api_key, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"k"}`, r68TopAPIBasicHeader("elastic", "WrongPass")); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 bad auth api_key, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"k"}`); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth api_key, got %d", c)
	}
	// Exceed caller privileges in role_descriptors: minted key under manage_own_api_key must still be denied cluster:all at runtime.
	if c, _, escKeyRes, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key",
		`{"name":"k-esc","role_descriptors":{"esc":{"cluster":["all"]}}}`, limHdr); c != http.StatusOK || escKeyRes["encoded"] == nil {
		t.Fatalf("expected 200 creating api_key under manage_own_api_key, got %d %s", c, raw)
	} else {
		escHdr := [2]string{"Authorization", "ApiKey " + escKeyRes["encoded"].(string)}
		if ec, _, _, eraw := doR68TopAPIHTTP(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{}}`, escHdr); ec != http.StatusForbidden {
			t.Fatalf("expected 403 when minted k-esc attempts cluster:all action, got %d %s", ec, eraw)
		}
	}
	// Create a valid api_key for u_lim
	c, _, limKeyRes, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"lim-key"}`, limHdr)
	if c != http.StatusOK || limKeyRes["encoded"] == nil {
		t.Fatalf("create lim-key failed: %d %s", c, raw)
	}
	limKeyID := limKeyRes["id"].(string)
	limKeyEncoded := limKeyRes["encoded"].(string)

	// Grant error paths
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"grant_type":"bogus"}`, http.StatusBadRequest},
		{`{"grant_type":"password","username":""}`, http.StatusBadRequest},
		{`{"grant_type":"access_token"}`, http.StatusBadRequest},
		{`{"grant_type":"access_token","access_token":"opaque_tok","client_authentication":{}}`, http.StatusBadRequest},
		{`{"grant_type":"password","username":"u_lim","password":"LimPass2!"}`, http.StatusBadRequest}, // missing api_key obj
		{`{"grant_type":"password","username":"staticadmin","password":"wrong","api_key":{"name":"g1"}}`, http.StatusUnauthorized},
		{`{"grant_type":"password","username":"no_such_u","password":"pw","api_key":{"name":"g1"}}`, http.StatusUnauthorized},
		{`{"grant_type":"password","username":"u_dis","password":"DisPass1!","api_key":{"name":"g1"}}`, http.StatusUnauthorized},
		{`{"grant_type":"password","username":"u_lim","password":"Wrong","api_key":{"name":"g1"}}`, http.StatusUnauthorized},
		{`{"grant_type":"access_token","access_token":"bogus_tok","api_key":{"name":"g1"}}`, http.StatusUnauthorized},
		{`{"grant_type":"password","username":"u_lim","password":"LimPass2!","run_as":"forbidden_user","api_key":{"name":"g1"}}`, http.StatusForbidden},
	} {
		if code, _, _, rBody := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", tc.body); code != tc.want {
			t.Fatalf("grant body=%s: expected %d, got %d (%s)", tc.body, tc.want, code, rBody)
		}
	}
	// Static admin password grant + run_as staticadmin + run_as u_lim
	if code, _, _, rBody := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_grant",
		`{"grant_type":"password","username":"staticadmin","password":"StaticPass1!","run_as":"u_lim","api_key":{"name":"g-static"}}`); code != http.StatusOK {
		t.Fatalf("staticadmin grant failed: %d %s", code, rBody)
	}
	if code, _, _, rBody := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_grant",
		`{"grant_type":"password","username":"elastic","password":"ElasticPass1!","run_as":"staticadmin","api_key":{"name":"g-runas-static"}}`); code != http.StatusOK {
		t.Fatalf("elastic run_as staticadmin grant failed: %d %s", code, rBody)
	}

	// Service token + OAuth2 token -> use both in api_key/_grant access_token
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token", ``, limHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 create service token as u_lim, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token", ``); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth service token, got %d", code)
	}
	code, _, svcTokRes, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token", ``, elasticHdr)
	if code != http.StatusOK {
		t.Fatalf("auto-named service token failed: %d %s", code, raw)
	}
	svcTokObj := svcTokRes["token"].(map[string]any)
	svcTokName := svcTokObj["name"].(string)
	svcTokVal := svcTokObj["value"].(string)
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_grant",
		fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"api_key":{"name":"g-svc"}}`, svcTokVal), elasticHdr); code != http.StatusOK {
		t.Fatalf("api_key grant with service token failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/service/elastic", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET /_security/service/elastic failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/service/other_ns", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET /_security/service/other_ns failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST credential, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/service/elastic/fleet-server/credential", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("HEAD credential failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/service/elastic/fleet-server/credential", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET credential failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/service/elastic/fleet-server/extra", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET service extra failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/service/elastic/fleet-server/_clear_cache", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET service/_clear_cache, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/_clear_cache", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("POST service/_clear_cache failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/"+svcTokName, ``, limHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 delete service token as u_lim, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_security/service/elastic/fleet-server/credential/token/"+svcTokName, ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH service token, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/"+svcTokName, ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("DELETE service token failed: %d", code)
	}

	// OAuth2 token error paths & staticadmin & access_token grant
	badBasicHdr := r68TopAPIBasicHeader("elastic", "wrong")
	for _, tc := range []struct {
		body string
		hdr  *[2]string
		want int
	}{
		{`{bad`, nil, http.StatusBadRequest},
		{`{}`, nil, http.StatusBadRequest},
		{`{"grant_type":"unknown"}`, nil, http.StatusBadRequest},
		{`{"grant_type":"password","username":"u_lim"}`, nil, http.StatusBadRequest},
		{`{"grant_type":"password","username":"staticadmin","password":"bad"}`, nil, http.StatusUnauthorized},
		{`{"grant_type":"password","username":"no_user","password":"bad"}`, nil, http.StatusUnauthorized},
		{`{"grant_type":"password","username":"u_dis","password":"DisPass1!"}`, nil, http.StatusUnauthorized},
		{`{"grant_type":"password","username":"u_lim","password":"bad"}`, nil, http.StatusUnauthorized},
		{`{"grant_type":"password","username":"staticadmin","password":"StaticPass1!"}`, nil, http.StatusOK},
		{`{"grant_type":"client_credentials"}`, &badBasicHdr, http.StatusUnauthorized},
		{`{"grant_type":"client_credentials","client_id":"u_lim","client_secret":"bad"}`, nil, http.StatusUnauthorized},
		{`{"grant_type":"client_credentials","client_id":"staticadmin","client_secret":"StaticPass1!"}`, nil, http.StatusOK},
		{`{"grant_type":"refresh_token"}`, nil, http.StatusBadRequest},
		{`{"grant_type":"refresh_token","refresh_token":"bogus"}`, nil, http.StatusUnauthorized},
	} {
		var hdrs [][2]string
		if tc.hdr != nil {
			hdrs = append(hdrs, *tc.hdr)
		}
		if code, _, _, rBody := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/oauth2/token", tc.body, hdrs...); code != tc.want {
			t.Fatalf("oauth2 body=%s: expected %d, got %d (%s)", tc.body, tc.want, code, rBody)
		}
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/oauth2/token", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET oauth2/token, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/oauth2/other", ``, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 GET oauth2/other, got %d", code)
	}
	code, _, oaRes, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"password","username":"u_lim","password":"LimPass2!"}`)
	if code != http.StatusOK {
		t.Fatalf("oauth2 password grant failed: %d", code)
	}
	oaAcc := oaRes["access_token"].(string)
	oaRef := oaRes["refresh_token"].(string)
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/_authenticate", ``, r68TopAPIBearerHeader(oaAcc)); code != http.StatusOK {
		t.Fatalf("bearer _authenticate failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_grant",
		fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"api_key":{"name":"g-oauth"}}`, oaAcc)); code != http.StatusOK {
		t.Fatalf("api_key grant with oauth2 token failed: %d", code)
	}
	// DELETE oauth2/token error & refresh_token & realm_name & not-found branches
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON delete oauth2, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{}`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 empty delete oauth2, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", fmt.Sprintf(`{"refresh_token":%q}`, oaRef), elasticHdr); code != http.StatusOK {
		t.Fatalf("delete oauth2 by refresh_token failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", fmt.Sprintf(`{"token":%q}`, oaAcc), elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 already-deleted oauth2 token, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{"realm_name":"default_native"}`, elasticHdr); code != http.StatusOK {
		t.Fatalf("delete oauth2 by realm_name failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_security/oauth2/token", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH oauth2/token, got %d", code)
	}

	// API key GET filters, limited-by query param 403 for ApiKey auth, DELETE filters, _bulk_update, PUT /{id}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/api_key", ``); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth GET api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/api_key?with_limited_by=true", ``, r68TopAPIKeyHeader(limKeyEncoded)); code != http.StatusForbidden {
		t.Fatalf("expected 403 GET api_key with_limited_by via non-admin apiKey, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet,
		fmt.Sprintf("/_security/api_key?id=%s&name=lim-key&username=u_lim&owner=true&active_only=true", limKeyID), ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET api_key filtered failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/_clear_api_key_cache", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("POST _clear_api_key_cache failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/_query/bogus", ``, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 /_security/_query/bogus, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/_query/api_key", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET /_security/_query/api_key failed: %d", code)
	}

	// Round 57 api_key/_bulk_update & PUT /_security/api_key/{id}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/api_key/_bulk_update", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _bulk_update, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_bulk_update", `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json _bulk_update, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_bulk_update", `{"ids":[]}`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 empty ids _bulk_update, got %d", code)
	}
	if code, _, bRes, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_bulk_update", fmt.Sprintf(`{"ids":[%q,""]}`, limKeyID), elasticHdr); code != http.StatusOK || len(bRes["noops"].([]any)) != 1 {
		t.Fatalf("expected noop on unchanged _bulk_update, got %d %+v", code, bRes)
	}
	// Mutate u_lim role so ownerRolesSnap changes, triggering rolesChanged branch in _bulk_update and PUT /{id}
	_, _, _, _ = doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/user/u_lim", `{"roles":["r_lim","r_extra"]}`, elasticHdr)
	if code, _, uRes, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/api_key/"+limKeyID, `{}`, elasticHdr); code != http.StatusOK || uRes["updated"] != true {
		t.Fatalf("expected updated=true on owner role change, got %d %+v", code, uRes)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/api_key/"+limKeyID, ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE /_security/api_key/{id}, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/api_key/"+limKeyID, `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON PUT /_security/api_key/{id}, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/api_key/no_such_key", `{}`, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 missing key PUT /_security/api_key/{id}, got %d", code)
	}
	// Create another key owned by staticadmin for DELETE permission & filter checks
	_, _, admKeyRes, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"adm-key-del"}`, elasticHdr)
	admKeyID := admKeyRes["id"].(string)
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/api_key", `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON DELETE api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/api_key", `{}`); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth DELETE api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"username":"elastic"}`, limHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 DELETE other username as u_lim, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"realm_name":"default_native"}`, limHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 DELETE realm without owner:true as u_lim, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/api_key", fmt.Sprintf(`{"ids":[%q]}`, admKeyID), limHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 DELETE other user's key id as u_lim, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"name":"adm-key-del"}`, elasticHdr); code != http.StatusOK {
		t.Fatalf("DELETE api_key by name failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"username":"u_lim","realm_name":"default_native"}`, elasticHdr); code != http.StatusOK {
		t.Fatalf("DELETE api_key by username+realm failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/api_key/_bulk_update", fmt.Sprintf(`{"ids":[%q]}`, admKeyID), elasticHdr); code != http.StatusOK {
		t.Fatalf("bulk_update invalidated key should return 200 with error_details, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_security/api_key", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH api_key, got %d", code)
	}

	// Role mapping uncovered branches
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/role_mapping", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST /_security/role_mapping, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/role_mapping", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("HEAD /_security/role_mapping failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/role_mapping", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET /_security/role_mapping failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/role_mapping/rm_bad", `{}`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing roles role_mapping, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/role_mapping/rm_ok", `{"roles":["r_lim"]}`, elasticHdr); code != http.StatusOK {
		t.Fatalf("PUT role_mapping failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/role_mapping/_all", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET /_security/role_mapping/_all failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/role_mapping/rm_ok", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("HEAD /_security/role_mapping/rm_ok failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/role_mapping/missing_rm", ``, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing role_mapping, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/role_mapping/missing_rm", ``, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 GET missing role_mapping, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_security/role_mapping/rm_ok", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH role_mapping, got %d", code)
	}

	// Enroll & Realm
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/enroll/kibana", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE enroll/kibana, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/enroll/kibana", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("HEAD enroll/kibana failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/enroll/other", ``, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 enroll/other, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/realm/native/_clear_cache", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET realm/_clear_cache, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/realm/native", ``, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 GET /_security/realm/native, got %d", code)
	}

	// Round 56 Profiles, Settings, Cross-Cluster API keys uncovered branches
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/profile/_activate", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET profile/_activate, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON profile/_activate, got %d", code)
	}
	// Activate with grant.user, then re-activate same user, then top-level username
	code, _, p1Res, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/_activate",
		`{"grant":{"user":{"username":"unknown_prof_user","roles":["r_lim"],"email":"p@x.com","full_name":"Prof User"}}}`, elasticHdr)
	if code != http.StatusOK || p1Res["was_activated"] != true {
		t.Fatalf("activate profile grant.user failed: %d %+v", code, p1Res)
	}
	uid1 := p1Res["uid"].(string)
	if code, _, p2Res, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{"username":"unknown_prof_user"}`, elasticHdr); code != http.StatusOK || p2Res["was_activated"] != false {
		t.Fatalf("re-activate profile failed: %d %+v", code, p2Res)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{"username":"u_lim"}`, elasticHdr); code != http.StatusOK {
		t.Fatalf("activate profile u_lim failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/"+uid1, ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST profile/{uid}, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/profile/"+uid1, ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("HEAD existing profile failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/profile/missing_uid", ``, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("HEAD missing profile expected 404, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/profile/"+uid1+"/_data", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _data, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/"+uid1+"/_data", `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON _data, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/missing_uid/_data", `{"labels":{"a":"b"}}`, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 missing uid _data, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/"+uid1+"/_data", `{"labels":{"a":null},"data":{"k":null}}`, elasticHdr); code != http.StatusOK {
		t.Fatalf("delete null label/data failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/profile/"+uid1+"/_enable", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _enable, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/profile/missing_uid/_enable", ``, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 missing uid _enable, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/profile/"+uid1+"/_has_privileges", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE profile _has_privileges, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/"+uid1+"/_has_privileges", `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json profile _has_privileges, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/profile/missing_uid/_has_privileges", `{}`, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 missing uid profile _has_privileges, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/_suggest_profiles", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET /_security/_suggest_profiles failed: %d", code)
	}

	// Settings
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_security/settings", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("HEAD /_security/settings failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/settings", `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON settings, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/settings", `{"custom_k":"v"}`, elasticHdr); code != http.StatusOK {
		t.Fatalf("PUT settings custom_k failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/settings", ``, elasticHdr); code != http.StatusOK {
		t.Fatalf("GET settings failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/settings", `{"custom_k":null}`, elasticHdr); code != http.StatusOK {
		t.Fatalf("PUT settings delete custom_k failed: %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_security/settings", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE settings, got %d", code)
	}

	// Cross-cluster API keys
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc"}`); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{}`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing name cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc"}`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing access cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc","access":{},"expiration":"bad"}`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad expiration cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc","access":{}}`, limHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 non-admin cross_cluster api_key, got %d", code)
	}
	_, _, cck, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc-ok","access":{"search":[{"names":["*"]}]}}`, elasticHdr)
	cckID := cck["id"].(string)
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+cckID, `{bad`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON update cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+cckID, `{}`, limHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 non-admin update cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/cross_cluster/api_key/missing_cck", `{}`, elasticHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 missing cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+cckID, `{"expiration":"bad"}`, elasticHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad expiration update cross_cluster api_key, got %d", code)
	}
	if code, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_security/cross_cluster/api_key", ``, elasticHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET cross_cluster api_key, got %d", code)
	}
}

func TestRound68TopAPI_ConnectorAPIUncoveredBranches(t *testing.T) {
	t.Parallel()
	_, h := newR68TopAPIServer(t)

	// 1. Connector CRUD & validation error branches
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector", `{"index_name":"_secrets"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 reserved _secrets index_name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON create connector, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector", `{"index_name":123}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-string index_name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector", `{"index_name":"BadUpper"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 uppercase index_name, got %d", c)
	}
	// Create native connector c_nat + connector c1 (with pipeline, name, language) + connector c_no_idx + connector c_no_svc
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c_nat", `{"is_native":true,"name":"Native","service_type":"s3","index_name":"idx_nat"}`); c != http.StatusCreated {
		t.Fatalf("create c_nat failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1", `{"name":"Conn1","description":"Desc1","service_type":"mysql","index_name":"idx_c1","language":"en","pipeline":{"name":"ent_p","extract_binary_content":true,"reduce_whitespace":true,"run_ml_inference":false}}`); c != http.StatusCreated {
		t.Fatalf("create c1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1", `{"name":"Conn1","service_type":"mysql","index_name":"idx_c1"}`); c != http.StatusOK {
		t.Fatalf("update existing c1 expected 200, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector", `{"index_name":"idx_c1","service_type":"mysql"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate index_name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c_no_idx", `{"service_type":"mysql"}`); c != http.StatusCreated {
		t.Fatalf("create c_no_idx failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c_no_svc", `{"index_name":"idx_nosvc"}`); c != http.StatusCreated {
		t.Fatalf("create c_no_svc failed: %d", c)
	}

	// GET/HEAD list filters & pagination
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector?index_name=BadUpper", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid index_name filter, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector?index_name=idx_c1,&name=Conn1&service_type=mysql&query=conn1&from=0&size=1", ``); c != http.StatusOK {
		t.Fatalf("GET /_connector filtered failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector?from=99&size=1&query=no_match_zzz", ``); c != http.StatusOK {
		t.Fatalf("GET /_connector empty page failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_connector", ``); c != http.StatusOK {
		t.Fatalf("HEAD /_connector failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_connector/c1", ``); c != http.StatusOK {
		t.Fatalf("HEAD /_connector/c1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector/missing_conn", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing connector, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_connector/missing_conn", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing connector, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_connector/c1", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH /_connector/c1, got %d", c)
	}

	// 2. Connector sub-actions
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/c1/_name", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON sub-action, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/missing_conn/_name", `{"name":"x"}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing conn sub-action, got %d", c)
	}
	// _filtering/_validation, active, custom state
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering/_validation", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing validation, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering/_validation", `{"validation":{"state":""}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid validation state/errors, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering/edited", `{"error":"draft edited"}`); c != http.StatusOK {
		t.Fatalf("set filtering state edited failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering/active", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 activate non-valid draft, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering/_validation", `{"validation":{"state":"valid","errors":[]}}`); c != http.StatusOK {
		t.Fatalf("set valid filtering failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering/active", `{}`); c != http.StatusOK {
		t.Fatalf("activate filtering failed: %d", c)
	}
	// _name
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_name", `{"name":123}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-string name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_name", `{"description":123}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-string desc, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_name", `{"name":"Conn1New","description":"DescNew"}`); c != http.StatusOK {
		t.Fatalf("update _name failed: %d", c)
	}
	// _index_name
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_index_name", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing index_name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_index_name", `{"index_name":123}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-string index_name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_index_name", `{"index_name":"Bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid index_name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_index_name", `{"index_name":"idx_c1"}`); c != http.StatusOK {
		t.Fatalf("expected 200 noop same index_name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_index_name", `{"index_name":"idx_nat"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 already used index_name, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_index_name", `{"index_name":null}`); c != http.StatusOK {
		t.Fatalf("clear index_name failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_index_name", `{"index_name":null}`); c != http.StatusOK {
		t.Fatalf("noop clear index_name failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_index_name", `{"index_name":"idx_c1"}`); c != http.StatusOK {
		t.Fatalf("restore index_name failed: %d", c)
	}
	// _scheduling, _custom_scheduling, _api_key_id, _native, _service_type, _status, _error
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_scheduling", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty scheduling, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_scheduling", `{"scheduling":{"full":{"interval":"bad"}}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad cron, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_scheduling", `{"scheduling":{"full":{"enabled":true,"interval":"0 0 * * * ?"}}}`); c != http.StatusOK {
		t.Fatalf("valid scheduling failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_custom_scheduling", `{"custom_scheduling":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad custom_scheduling, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_custom_scheduling", `{"custom_scheduling":{"enabled":true}}`); c != http.StatusOK {
		t.Fatalf("valid custom_scheduling failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_api_key_id", `{"api_key_id":123}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-string api_key_id, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_api_key_id", `{"api_key_secret_id":123}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-string api_key_secret_id, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_api_key_id", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 both null api_key_id, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_api_key_id", `{"api_key_id":"ak1","api_key_secret_id":"sec1"}`); c != http.StatusOK {
		t.Fatalf("valid _api_key_id failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_native", `{"is_native":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-bool _native, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_native", `{"is_native":false}`); c != http.StatusOK {
		t.Fatalf("valid _native failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_service_type", `{"service_type":""}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty _service_type, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_service_type", `{"service_type":"postgresql"}`); c != http.StatusOK {
		t.Fatalf("valid _service_type failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_status", `{"status":"bogus"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bogus _status, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c_no_idx/_status", `{"status":"connected"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 created->connected _status, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_status", `{"status":"connected"}`); c != http.StatusOK {
		t.Fatalf("valid _status failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_error", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing _error, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_error", `{"error":123}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-string _error, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_error", `{"error":"boom"}`); c != http.StatusOK {
		t.Fatalf("valid _error failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_error", `{"error":null}`); c != http.StatusOK {
		t.Fatalf("clear _error failed: %d", c)
	}
	// _filtering
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{"filtering":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-array filtering, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{"filtering":["bad"]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-obj filtering item, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{"filtering":[{"active":{},"draft":{}}]}`); c != http.StatusOK {
		t.Fatalf("valid full filtering failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing rules/advanced_snippet, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{"advanced_snippet":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-obj advanced_snippet, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{"advanced_snippet":{"value":"bad"}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad advanced_snippet.value, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{"advanced_snippet":{"value":{},"created_at":"not-iso"}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad advanced_snippet timestamp, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{"rules":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-array rules, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_filtering", `{"rules":["bad"]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad rule item, got %d", c)
	}
	// _configuration
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_configuration", `{"configuration":{},"values":{}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 both configuration and values, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_configuration", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 neither configuration nor values, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_configuration", `{"configuration":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-obj configuration, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_configuration", `{"configuration":{"f1":{"label":"F1"}}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 incomplete configuration field, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_configuration",
		`{"configuration":{"host":{"label":"Host","type":"str","sensitive":false,"required":true,"display":"text"}}}`); c != http.StatusOK {
		t.Fatalf("valid configuration failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_configuration", `{"values":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-obj values, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_configuration", `{"values":{"unknown_f":"v"}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown values field, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_configuration", `{"values":{"host":"localhost"}}`); c != http.StatusOK {
		t.Fatalf("valid values update failed: %d", c)
	}
	// _pipeline, _last_sync, _check_in, _features, unknown
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_pipeline", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing pipeline, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_pipeline", `{"pipeline":{"name":""}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 incomplete pipeline, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_pipeline", `{"pipeline":{"name":"p1","extract_binary_content":false,"reduce_whitespace":true,"run_ml_inference":false}}`); c != http.StatusOK {
		t.Fatalf("valid _pipeline failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_last_sync", `{"last_synced":"not-iso"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid datetime _last_sync, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_last_sync", `{"last_sync_status":"bogus"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid last_sync_status, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_last_sync", `{"last_synced":"2026-01-01T00:00:00Z","last_sync_status":"completed","sync_cursor":{"page":1}}`); c != http.StatusOK {
		t.Fatalf("valid _last_sync failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_check_in", `{}`); c != http.StatusOK {
		t.Fatalf("valid _check_in failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_features", `{"extra":1}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown field in _features, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_features", `{"features":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-obj _features, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_features", `{"features":{"incremental_sync":{"enabled":true}}}`); c != http.StatusOK {
		t.Fatalf("valid _features failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_connector/c1/_bogus_action", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 unknown connector action, got %d", c)
	}

	// 3. Sync job sub-API uncovered branches
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON sync_job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing connector_id, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c1","job_type":"bogus"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid job_type, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c1","trigger_method":"bogus"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid trigger_method, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"missing_c"}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing connector for sync_job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c_no_idx"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 connector without index, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c_no_svc"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 connector without service_type, got %d", c)
	}
	// Create sync jobs (explicit id + access_control, and auto-id)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"id":"sj_acl","connector_id":"c1","job_type":"access_control","trigger_method":"scheduled"}`); c != http.StatusCreated {
		t.Fatalf("create sj_acl failed: %d", c)
	}
	c, _, sj2Res, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c1"}`)
	if c != http.StatusCreated {
		t.Fatalf("create auto sync_job failed: %d", c)
	}
	sj2ID := sj2Res["id"].(string)

	// List/GET/HEAD/DELETE sync_job & invalid filters
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector/_sync_job?job_type=bogus", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid job_type filter, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector/_sync_job?status=bogus", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid status filter, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector/_sync_job?connector_id=c1&job_type=full,&status=pending,&from=0&size=1", ``); c != http.StatusOK {
		t.Fatalf("GET sync_job filtered failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector/_sync_job?from=99&size=1", ``); c != http.StatusOK {
		t.Fatalf("GET sync_job out of range from failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_connector/_sync_job", ``); c != http.StatusOK {
		t.Fatalf("HEAD sync_job list failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_connector/_sync_job/sj_acl", ``); c != http.StatusOK {
		t.Fatalf("HEAD sync_job item failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_connector/_sync_job/missing_sj", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing sync_job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_connector/_sync_job", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH sync_job, got %d", c)
	}
	// Sync job actions: _cancel, _check_in, _error, _stats, unknown
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_stats", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON sync_job _stats, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/missing_sj/_check_in", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing sync_job action, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_error", `{"error":"fail"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 pending->error sync_job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_check_in", `{}`); c != http.StatusOK {
		t.Fatalf("sync_job _check_in failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_stats", `{"indexed_document_count":-1}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 negative stats count, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_stats", `{"metadata":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-obj metadata in _stats, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_stats", `{"last_seen":"not-iso"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid last_seen in _stats, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_stats", `{"indexed_document_count":5,"last_seen":"2026-01-01T00:00:00Z","metadata":{"k":"v"}}`); c != http.StatusOK {
		t.Fatalf("valid sync_job _stats failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_error", `{"error":"err"}`); c != http.StatusOK {
		t.Fatalf("sync_job _error failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_cancel", `{}`); c != http.StatusOK {
		t.Fatalf("sync_job _cancel failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_cancel", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 cancel already canceled sync_job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_connector/_sync_job/sj_acl/_bogus", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 unknown sync_job action, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_connector/_sync_job/missing_sj", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing sync_job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_connector/_sync_job/"+sj2ID, ``); c != http.StatusOK {
		t.Fatalf("DELETE sync_job failed: %d", c)
	}
	// Delete connector cleans up sync jobs
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_connector/c1", ``); c != http.StatusOK {
		t.Fatalf("DELETE connector c1 failed: %d", c)
	}
}

func TestRound68TopAPI_QueryRulesSynonymsTransformSnapshot(t *testing.T) {
	t.Parallel()
	s, h := newR68TopAPIServer(t)

	// 1. Query Rules (handleQueryRules)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_query_rules", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST /_query_rules, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_query_rules", ``); c != http.StatusOK {
		t.Fatalf("HEAD /_query_rules failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON PUT ruleset, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1", `{"rules":[]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty rules, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1",
		`{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["shoes"]}],"actions":{"ids":["1"]}},{"rule_id":"r1","type":"pinned","criteria":[{"type":"always"}],"actions":{"ids":["2"]}}]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate rule_id, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1",
		`{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["shoes"]}],"actions":{"ids":["1"]}}]}`); c != http.StatusCreated {
		t.Fatalf("create rs1 expected 201, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1",
		`{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"always"}],"actions":{"ids":["1"]}}]}`); c != http.StatusOK {
		t.Fatalf("update rs1 expected 200, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_query_rules?from=0&size=10", ``); c != http.StatusOK {
		t.Fatalf("list rulesets failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_query_rules/rs1", ``); c != http.StatusOK {
		t.Fatalf("HEAD /_query_rules/rs1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_query_rules/missing_rs", ``); c != http.StatusNotFound {
		t.Fatalf("HEAD missing ruleset expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_query_rules/rs1", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH ruleset, got %d", c)
	}
	// _test endpoint
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_query_rules/rs1/_bogus", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 unknown action, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_query_rules/rs1/_test", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE _test, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_query_rules/rs1/_test", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON _test, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_query_rules/rs1/_test", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing match_criteria, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_query_rules/missing_rs/_test", `{"match_criteria":{"q":"shoes"}}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing ruleset _test, got %d", c)
	}
	if c, _, tr, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_query_rules/rs1/_test", `{"match_criteria":{"q":"shoes"}}`); c != http.StatusOK || len(tr["matched_rules"].([]any)) != 1 {
		t.Fatalf("_test failed: %d %+v", c, tr)
	}
	// Single rule /_query_rules/{rs}/_rule/{rule_id}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_query_rules/rs1/_bad/r1", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 wrong segment, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1/_rule/r2", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON rule PUT, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1/_rule/r2", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty body rule PUT, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1/_rule/r2", `{"rule_id":"other"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 mismatched rule_id, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1/_rule/r2", `{"type":"bogus"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid rule body, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1/_rule/r2",
		`{"type":"exclude","criteria":[{"type":"always"}],"actions":{"ids":["99"]}}`); c != http.StatusCreated {
		t.Fatalf("create rule r2 expected 201, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_query_rules/rs1/_rule/r2",
		`{"type":"exclude","criteria":[{"type":"always"}],"actions":{"ids":["100"]}}`); c != http.StatusOK {
		t.Fatalf("update rule r2 expected 200, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_query_rules/rs1/_rule/r2", ``); c != http.StatusOK {
		t.Fatalf("HEAD rule r2 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_query_rules/rs1/_rule/r2", ``); c != http.StatusOK {
		t.Fatalf("GET rule r2 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_query_rules/rs1/_rule/missing_rule", ``); c != http.StatusNotFound {
		t.Fatalf("HEAD missing rule expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_query_rules/rs1/_rule/missing_rule", ``); c != http.StatusNotFound {
		t.Fatalf("GET missing rule expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_query_rules/missing_rs/_rule/r2", ``); c != http.StatusNotFound {
		t.Fatalf("DELETE rule missing ruleset expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_query_rules/rs1/_rule/missing_rule", ``); c != http.StatusNotFound {
		t.Fatalf("DELETE missing rule expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_query_rules/rs1/_rule/r2", ``); c != http.StatusOK {
		t.Fatalf("DELETE rule r2 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_query_rules/rs1/_rule/r1", ``); c != http.StatusOK {
		t.Fatalf("DELETE last rule r1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPatch, "/_query_rules/rs1/_rule/r1", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH rule, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_query_rules/rs1/a/b/c", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 5-segment query_rules, got %d", c)
	}

	// 2. Synonyms (handleSynonyms)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_synonyms", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST /_synonyms, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_synonyms", ``); c != http.StatusOK {
		t.Fatalf("HEAD /_synonyms failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_synonyms?from=bad", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad from /_synonyms, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_synonyms/syn1", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON synonyms, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_synonyms/syn1", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing synonyms_set, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-array synonyms_set, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":["bad"]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-obj synonym rule, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":[{"extra":1}]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown field in synonym rule, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":[{"synonyms":""}]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty synonyms, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":[{"id":"a","synonyms":"car, auto"},{"id":"a","synonyms":"bus, coach"}]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate synonym id, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":[{"synonyms":"car, auto"}]}`); c != http.StatusOK {
		t.Fatalf("PUT /_synonyms/syn1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_synonyms?from=0&size=10", ``); c != http.StatusOK {
		t.Fatalf("GET /_synonyms failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_synonyms/syn1", ``); c != http.StatusOK {
		t.Fatalf("HEAD /_synonyms/syn1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_synonyms/syn1?from=0&size=10", ``); c != http.StatusOK {
		t.Fatalf("GET /_synonyms/syn1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_synonyms/missing_syn", ``); c != http.StatusNotFound {
		t.Fatalf("HEAD missing synonym expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_synonyms/missing_syn", ``); c != http.StatusNotFound {
		t.Fatalf("GET missing synonym expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_synonyms/syn1/_reload", ``); c != http.StatusOK {
		t.Fatalf("POST _reload synonym failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_synonyms/syn1", ``); c != http.StatusOK {
		t.Fatalf("DELETE /_synonyms/syn1 failed: %d", c)
	}

	// 3. Transform validation (validateTransformConfigBodyR65) + handleTransform + handleTransformAction
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/xf_src", `{
		"mappings": {
			"properties": {
				"cat": {"type": "keyword"},
				"val": {"type": "integer"},
				"ts": {"type": "date"},
				"metric": {"type": "aggregate_metric_double", "metrics": ["min","max","sum","value_count"], "default_metric": "min"}
			}
		}
	}`); c != http.StatusOK {
		t.Fatalf("create xf_src failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/xf_src/_doc/1?refresh=true", `{"cat":"a","val":10,"ts":"2026-01-01T00:00:00Z"}`); c != http.StatusCreated {
		t.Fatalf("index xf_src doc failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"xf_src","alias":"xf_ro_alias"}}]}`); c != http.StatusOK {
		t.Fatalf("add alias xf_ro_alias failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ingest/pipeline/xf_pipe", `{"processors":[{"set":{"field":"p","value":1}}]}`); c != http.StatusOK {
		t.Fatalf("create xf_pipe failed: %d", c)
	}

	invalidTransforms := []string{
		`{"create_time":1,"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"pivot":{"group_by":{"c":{"terms":{"field":"cat"}}},"aggregations":{"s":{"sum":{"field":"val"}}}}}`,
		`{"version":"8.0.0","source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"pivot":{"group_by":{"c":{"terms":{"field":"cat"}}},"aggregations":{"s":{"sum":{"field":"val"}}}}}`,
		`{"dest":{"index":"xf_dst"}}`,
		`{"source":{"index":"xf_src"}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"XF_UPPER"},"pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"bad*idx"},"pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"_badlead"},"pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"settings":{"num_failure_retries":200},"pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"frequency":"bogus","pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"frequency":"100ms","pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"frequency":"2h","pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src","runtime_mappings":{"f":{"type":"bogus_type"}}},"dest":{"index":"xf_dst"},"pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"pivot":{"max_page_search_size":5,"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"pivot":{"group_by":{"c":{"terms":{"field":"cat","bad_opt":1}}},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"pivot":{"group_by":{"c":{"terms":{"field":"cat"}}},"aggregations":{"c":{"sum":{"field":"val"}}}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"pivot":{"group_by":{"obj":{"terms":{"field":"cat"}}},"aggregations":{"obj.sub":{"sum":{"field":"val"}}}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"pivot":{"group_by":{},"aggregations":{"bad":{"bogus_agg":{"field":"val"}}}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"latest":{"unique_key":["cat",""],"sort":"ts"}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"latest":{"unique_key":[],"sort":"ts"}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"latest":{"unique_key":["cat","cat"],"sort":"ts"}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"latest":{"unique_key":["cat"],"sort":""}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"latest":{"unique_key":["metric"],"sort":"ts"}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst","pipeline":"no_such_pipe"},"pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":["xf_src","xf_dst"]},"dest":{"index":"xf_dst"},"pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_ro_alias"},"pivot":{"group_by":{},"aggregations":{}}}`,
		`{"source":{"index":"xf_src"},"dest":{"index":"xf_dst"},"pivot":{"group_by":{"c":{"terms":{"script":{"source":"1 +"}}}}},"aggregations":{}}`,
		`{"source":{"index":"no_such_src"},"dest":{"index":"xf_dst"},"pivot":{"group_by":{},"aggregations":{}}}`,
	}
	for i, body := range invalidTransforms {
		if c, _, _, raw := doR68TopAPIHTTP(t, h, http.MethodPut, fmt.Sprintf("/_transform/xf_bad_%d", i), body); c != http.StatusBadRequest {
			t.Fatalf("case %d expected 400, got %d (%s) for %s", i, c, raw, body)
		}
	}
	// Direct calls to validateTransformConfigBodyR65 for Go []string branches (L4326-L4330, L4435-L4447)
	if _, ok := s.validateTransformConfigBodyR65(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_transform/t", nil), map[string]any{
		"source": map[string]any{"index": []string{"xf_src"}},
		"dest":   map[string]any{"index": "xf_dst"},
		"latest": map[string]any{"unique_key": []string{"cat", ""}, "sort": "ts"},
	}, false, false); ok {
		t.Fatal("expected false for empty element in []string unique_key")
	}
	if _, ok := s.validateTransformConfigBodyR65(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_transform/t", nil), map[string]any{
		"source": map[string]any{"index": []string{"xf_src"}},
		"dest":   map[string]any{"index": "xf_dst"},
		"latest": map[string]any{"unique_key": "cat", "sort": "ts"},
	}, false, false); !ok {
		t.Fatal("expected true for []string source.index and string latest.unique_key")
	}

	// Valid transform lifecycle: PUT, _preview, _update, _start, _stats, _stop, _reset, DELETE
	if c, _, _, raw := doR68TopAPIHTTP(t, h, http.MethodPut, "/_transform/xf_ok", `{
		"source": {"index": "xf_src"},
		"dest": {"index": "xf_dst", "pipeline": "xf_pipe"},
		"frequency": "1m",
		"pivot": {"group_by": {"cat": {"terms": {"field": "cat"}}}, "aggregations": {"sum_v": {"sum": {"field": "val"}}}}
	}`); c != http.StatusOK {
		t.Fatalf("PUT /_transform/xf_ok failed: %d %s", c, raw)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_transform/xf_ok/_preview", `{}`); c != http.StatusOK {
		t.Fatalf("POST /_transform/xf_ok/_preview failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_transform/xf_ok/_update", `{"frequency":"2m"}`); c != http.StatusOK {
		t.Fatalf("POST /_transform/xf_ok/_update failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_transform/xf_ok/_start", `{}`); c != http.StatusOK {
		t.Fatalf("POST /_transform/xf_ok/_start failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_transform/xf_ok/_stats", ``); c != http.StatusOK {
		t.Fatalf("GET /_transform/xf_ok/_stats failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_transform/xf_ok/_stop", `{}`); c != http.StatusOK {
		t.Fatalf("POST /_transform/xf_ok/_stop failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_transform/xf_ok/_reset", `{}`); c != http.StatusOK {
		t.Fatalf("POST /_transform/xf_ok/_reset failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_transform/xf_ok", ``); c != http.StatusOK {
		t.Fatalf("DELETE /_transform/xf_ok failed: %d", c)
	}

	// 4. Snapshots (handleSnapshotActionOrItem, handleSnapshotItemAction, handleSnapshotRepoAnalyzeRound57)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_fs", `{"type":"fs","settings":{"location":"repo_fs"}}`); c != http.StatusOK {
		t.Fatalf("PUT repo_fs failed: %d", c)
	}
	s.SetStaticRepositoriesURLAllowedURLs([]string{"http://127.0.0.1:*"})
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_url", `{"type":"url","settings":{"url":"http://127.0.0.1:9999/r"}}`); c != http.StatusOK {
		t.Fatalf("PUT repo_url failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_ro", `{"type":"fs","settings":{"location":"repo_ro","readonly":true}}`); c != http.StatusOK {
		t.Fatalf("PUT repo_ro failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_src", `{"type":"source","settings":{"location":"repo_src"}}`); c != http.StatusOK {
		t.Fatalf("PUT repo_src failed: %d", c)
	}
	// _cleanup
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_snapshot/repo_fs/_cleanup", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _cleanup, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_snapshot/missing_repo/_cleanup", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing repo _cleanup, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_snapshot/repo_fs/_cleanup", ``); c != http.StatusOK {
		t.Fatalf("POST _cleanup failed: %d", c)
	}
	// _analyze
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_snapshot/repo_fs/_analyze", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE _analyze, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_snapshot/repo_fs/_analyze?blob_count=-1", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 negative blob_count, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_snapshot/repo_ro/_analyze", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 readonly _analyze, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_snapshot/repo_fs/_analyze?detailed=true&human=true&concurrency=2", ``); c != http.StatusOK {
		t.Fatalf("POST _analyze failed: %d", c)
	}
	// Snapshot creation & errors
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_url/s1", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 snapshot in url repo, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_fs/s1?wait_for_completion=bad", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad wait_for_completion, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_fs/s1", `{"indices":"no_such_idx"}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing index in snapshot, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_fs/s1?wait_for_completion=true", `{"indices":["xf_ro_alias","-nope*"],"metadata":{"env":"test"}}`); c != http.StatusOK {
		t.Fatalf("PUT snapshot s1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_fs/s1", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate snapshot s1, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_snapshot/repo_src/s_src?wait_for_completion=true", `{"indices":"xf_src"}`); c != http.StatusOK {
		t.Fatalf("PUT source repo snapshot failed: %d", c)
	}
	// _status, GET/HEAD, _verify
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_snapshot/missing_repo/_status", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing repo _status, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_snapshot/_all/_status", ``); c != http.StatusOK {
		t.Fatalf("HEAD /_snapshot/_all/_status failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_snapshot/repo_fs/s1?verbose=bad", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad verbose, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_snapshot/repo_fs/s1?index_names=bad", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad index_names, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_snapshot/repo_fs/s1?include_repository=bad", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad include_repository, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_snapshot/missing_repo/s1", ``); c != http.StatusNotFound {
		t.Fatalf("HEAD missing repo expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_snapshot/repo_fs/missing_snap", ``); c != http.StatusNotFound {
		t.Fatalf("HEAD missing snap expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_snapshot/repo_fs/nomatch*", ``); c != http.StatusNotFound {
		t.Fatalf("HEAD empty wildcard snap expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_snapshot/_all/_all", ``); c != http.StatusOK {
		t.Fatalf("GET /_snapshot/_all/_all failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_snapshot/repo_fs/_verify", ``); c != http.StatusOK {
		t.Fatalf("POST _verify failed: %d", c)
	}
	// Item actions: _status, _mount, _restore, DELETE
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_snapshot/repo_fs/s1/_status", ``); c != http.StatusOK {
		t.Fatalf("GET snapshot item _status failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_mount", `{"index":"xf_src","renamed_index":"xf_mounted","storage":"shared_cache"}`); c != http.StatusOK {
		t.Fatalf("POST _mount failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_restore", `{"indices":"xf_src","rename_pattern":"xf_(.+)","rename_replacement":"xf_restored_$1"}`); c != http.StatusOK {
		t.Fatalf("POST _restore failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_snapshot/repo_fs/s1?wait_for_completion=bad", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad wait_for_completion DELETE snap, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_snapshot/repo_fs/missing_snap", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing snap, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_snapshot/repo_url/s1?ignore_unavailable=true", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 DELETE from url repo, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_snapshot/repo_fs/s1", ``); c != http.StatusOK {
		t.Fatalf("DELETE snapshot s1 failed: %d", c)
	}
}

func TestRound68TopAPI_ESQLAndSQLAndEQLRound56Round57(t *testing.T) {
	t.Parallel()
	_, h := newR68TopAPIServer(t)

	// Seed indices & enrich policy
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/esql_idx", `{
		"mappings": {
			"properties": {
				"msg": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"raw": {"type": "keyword"},
				"num": {"type": "integer"},
				"tags": {"type": "keyword"},
				"ip": {"type": "ip"},
				"loc": {"type": "geo_point"},
				"@timestamp": {"type": "date"},
				"event": {"properties": {"category": {"type": "keyword"}}}
			}
		}
	}`); c != http.StatusOK {
		t.Fatalf("create esql_idx failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/esql_idx/_doc/1?refresh=true", `{"msg":"alpha 10","raw":"r1","num":10,"tags":["t1","t2"],"ip":"10.0.0.1","loc":"37.7,-122.4","@timestamp":"2026-01-01T00:00:00Z","event":{"category":"process"}}`); c != http.StatusCreated {
		t.Fatalf("index esql_idx doc 1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/esql_idx/_doc/2?refresh=true", `{"msg":"beta 20","raw":"r2","num":20,"tags":["t3"],"ip":"10.0.0.2","loc":"37.8,-122.5","@timestamp":"2026-01-01T00:01:00Z","event":{"category":"process"}}`); c != http.StatusCreated {
		t.Fatalf("index esql_idx doc 2 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/esql_enrich_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"tag":{"type":"keyword"}}}}`); c != http.StatusOK {
		t.Fatalf("create esql_enrich_idx failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/esql_enrich_idx/_doc/1?refresh=true", `{"k":"r1","tag":"vip"}`); c != http.StatusCreated {
		t.Fatalf("index esql_enrich_idx doc failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_enrich/policy/ep1", `{"match":{"indices":"esql_enrich_idx","match_field":"k","enrich_fields":["tag"]}}`); c != http.StatusOK {
		t.Fatalf("create enrich policy failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_enrich/policy/ep1/_execute", ``); c != http.StatusOK {
		t.Fatalf("execute enrich policy failed: %d", c)
	}

	// 1. ES|QL (executeESQLQueryEngine + executeESQLExtraStageWithBody)
	for _, q := range []struct {
		target string
		body   string
		want   int
	}{
		{"/_query", `{"query":"SHOW INFO"}`, http.StatusOK},
		{"/_query", `{"query":"SHOW BOGUS"}`, http.StatusBadRequest},
		{"/_query", `{"query":"ROW a = 1, b = 2 + 3, 42"}`, http.StatusOK},
		{"/_query", `{"query":"BOGUS_CMD x"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | BOGUS_STAGE"}`, http.StatusBadRequest},
		{"/_query?columnar=true&drop_null_columns=true&profile=true&keep_on_completion=false", `{"query":"FROM esql_idx METADATA _id, _version, _source, _ignored | WHERE num >= ? | EVAL doubled = num * 2, null_col = null | KEEP doubled, msg*, num, raw, null_col | DROP doubled | RENAME num AS n | SORT n DESC NULLS FIRST, raw ASC NULLS LAST | LIMIT 5","params":[10],"locale":"en-US"}`, http.StatusOK},
		{"/_query?format=csv", `{"query":"FROM esql_idx | KEEP raw, num | SORT raw ASC","delimiter":";"}`, http.StatusOK},
		{"/_query?format=tsv", `{"query":"FROM esql_idx | KEEP raw, num"}`, http.StatusOK},
		{"/_query?format=txt", `{"query":"FROM esql_idx | KEEP raw, num"}`, http.StatusOK},
		{"/_query", `{"query":"FROM esql_idx | STATS c = COUNT(*), s = SUM(num), cd = COUNT_DISTINCT(raw) BY grp = raw"}`, http.StatusOK},
		{"/_query", `{"query":"FROM esql_idx | STATS COUNT_DISTINCT(_source)"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | STATS VALUES(_source)"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | STATS COUNT(no_such_col)"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | STATS COUNT(*) BY no_such_col"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | SORT loc"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | SORT @no_such_at"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | DISSECT msg \"%{w} %{v}\""}`, http.StatusOK},
		{"/_query", `{"query":"FROM esql_idx | GROK msg \"%{WORD:gw} %{INT:gn:int}\""}`, http.StatusOK},
		{"/_query", `{"query":"FROM esql_idx | ENRICH ep1 ON raw WITH tag"}`, http.StatusOK},
		{"/_query", `{"query":"FROM esql_idx | MV_EXPAND tags"}`, http.StatusOK},
		{"/_query", `{"query":"FROM esql_idx | DISSECT bad"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | GROK bad"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | ENRICH missing_pol"}`, http.StatusBadRequest},
		{"/_query", `{"query":"FROM esql_idx | MV_EXPAND"}`, http.StatusBadRequest},
	} {
		if c, _, _, raw := doR68TopAPIHTTP(t, h, http.MethodPost, q.target, q.body); c != q.want {
			t.Fatalf("ESQL %s (%s): expected %d, got %d (%s)", q.target, q.body, q.want, c, raw)
		}
	}

	// 2. SQL (handleSQLQueryRound57 + evalSQLExprOnRow)
	for _, sq := range []struct {
		target string
		body   string
		want   int
	}{
		{"/_sql", `{"query":""}`, http.StatusBadRequest},
		{"/_sql", `{"query":"SELECT 'unterminated"}`, http.StatusBadRequest},
		{"/_sql", `{"query":"NOT A VALID SQL"}`, http.StatusBadRequest},
		{"/_sql", `{"query":"SHOW TABLES"}`, http.StatusOK},
		{"/_sql", `{"query":"SHOW TABLES LIKE 'esql%'"}`, http.StatusOK},
		{"/_sql", `{"query":"SHOW TABLES 'esql%'"}`, http.StatusOK},
		{"/_sql", `{"query":"SHOW TABLES EXTRA"}`, http.StatusBadRequest},
		{"/_sql", `{"query":"SHOW FUNCTIONS"}`, http.StatusOK},
		{"/_sql", `{"query":"SHOW FUNCTIONS LIKE 'COUNT%'"}`, http.StatusOK},
		{"/_sql", `{"query":"SHOW FUNCTIONS EXTRA"}`, http.StatusBadRequest},
		{"/_sql", `{"query":"DESCRIBE esql_idx"}`, http.StatusOK},
		{"/_sql", `{"query":"SHOW COLUMNS FROM esql_idx"}`, http.StatusOK},
		{"/_sql", `{"query":"DESCRIBE missing_sql_idx"}`, http.StatusBadRequest},
		{"/_sql", `{"query":"SHOW COLUMNS esql_idx"}`, http.StatusBadRequest},
		{"/_sql", `{"query":"SELECT 1 + 2 AS s"}`, http.StatusOK},
		{"/_sql", `{"query":"SELECT DISTINCT raw, COUNT(*) AS cnt FROM esql_idx WHERE num >= ? GROUP BY raw HAVING COUNT(*) >= 1 ORDER BY cnt DESC NULLS LAST LIMIT 5","params":[10]}`, http.StatusOK},
		{"/_sql?format=txt", `{"query":"SELECT raw, num FROM esql_idx ORDER BY num ASC"}`, http.StatusOK},
		{"/_sql?format=csv", `{"query":"SELECT raw, num FROM esql_idx"}`, http.StatusOK},
		{"/_sql?format=tsv", `{"query":"SELECT raw, num FROM esql_idx"}`, http.StatusOK},
	} {
		if c, _, _, raw := doR68TopAPIHTTP(t, h, http.MethodPost, sq.target, sq.body); c != sq.want {
			t.Fatalf("SQL %s (%s): expected %d, got %d (%s)", sq.target, sq.body, sq.want, c, raw)
		}
	}
	// SQL cursor pagination with columnar=true & fetch_size=1
	c, _, sqlCurRes, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/_sql?columnar=true", `{"query":"SELECT * FROM esql_idx ORDER BY num ASC","fetch_size":1}`)
	if c != http.StatusOK || sqlCurRes["cursor"] == nil {
		t.Fatalf("expected SQL cursor, got %d %s", c, raw)
	}
	if c, _, _, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/_sql", fmt.Sprintf(`{"cursor":%q}`, sqlCurRes["cursor"])); c != http.StatusOK {
		t.Fatalf("SQL cursor fetch failed: %d %s", c, raw)
	}

	// 3. EQL (handleEQLSearchAPIRound57)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/esql_idx/_eql/search", `{}`); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PUT _eql/search, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/esql_idx/_eql/search", `{"query":""}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty EQL query, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/esql_idx/_eql/search", `{"query":"invalid ==="}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid EQL syntax, got %d", c)
	}
	c, _, eqlRes, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/esql_idx/_eql/search?keep_on_completion=true", `{
		"query": "process where num >= 10",
		"timestamp_field": "@timestamp",
		"event_category_field": "event.category",
		"fields": ["raw", "num"],
		"filter": {"match_all": {}},
		"size": 5
	}`)
	if c != http.StatusOK || eqlRes["id"] == nil {
		t.Fatalf("EQL single search failed: %d %s", c, raw)
	}
	eqlID := eqlRes["id"].(string)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_eql/search/status/"+eqlID, ``); c != http.StatusOK {
		t.Fatalf("HEAD EQL status failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_eql/search/status/"+eqlID, ``); c != http.StatusOK {
		t.Fatalf("GET EQL status failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_eql/search/status/"+eqlID, ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST EQL status, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_eql/search/status/missing_eql", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing EQL status, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_eql/search/"+eqlID, ``); c != http.StatusOK {
		t.Fatalf("HEAD EQL search failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_eql/search/"+eqlID, ``); c != http.StatusOK {
		t.Fatalf("GET EQL search failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_eql/search/"+eqlID, ``); c != http.StatusOK {
		t.Fatalf("expected 200 DELETE EQL search, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_eql/search/"+eqlID, ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing EQL search, got %d", c)
	}
	// EQL sequence & sample & trailing absent & until
	c, _, seqRes, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/esql_idx/_eql/search", `{
		"query": "sequence by event.category with maxspan=1h [any where num == 10] [any where num == 20] ![any where num == 999] until [any where num == 888]"
	}`)
	if c != http.StatusOK || seqRes["id"] == nil {
		t.Fatalf("EQL sequence failed: %d %s", c, raw)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_eql/search/"+seqRes["id"].(string), ``); c != http.StatusOK {
		t.Fatalf("DELETE EQL search failed: %d", c)
	}
	if c, _, _, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/esql_idx/_eql/search", `{
		"query": "sample by event.category [any where num == 10] [any where num == 20]"
	}`); c != http.StatusOK {
		t.Fatalf("EQL sample failed: %d %s", c, raw)
	}
}

func TestRound68TopAPI_MLRound56AndPainlessRound48(t *testing.T) {
	t.Parallel()
	_, h := newR68TopAPIServer(t)

	// 1. ML Anomaly Detectors & SubRoutes (handleMLAnomalySubRoutes)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/_validate", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _validate, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{"analysis_config":{"detectors":[]}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty detectors, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{"analysis_config":{"detectors":[{"function":"count"}]}}`); c != http.StatusOK {
		t.Fatalf("POST _validate failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/_validate/detector", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _validate/detector, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate/detector", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing function, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate/detector", `{"function":"count"}`); c != http.StatusOK {
		t.Fatalf("POST _validate/detector failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/_estimate_model_memory", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _estimate_model_memory, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_estimate_model_memory", `{}`); c != http.StatusOK {
		t.Fatalf("POST _estimate_model_memory failed: %d", c)
	}

	// Create & open job1
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/job1", `{"analysis_config":{"detectors":[{"function":"count"}]}}`); c != http.StatusOK {
		t.Fatalf("PUT job1 failed: %d", c)
	}
	// _data while closed -> 409
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_data", `[{"@timestamp":1700000000000,"v":1}]`); c != http.StatusConflict {
		t.Fatalf("expected 409 _data on closed job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_open", `{}`); c != http.StatusOK {
		t.Fatalf("open job1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/job1/_data", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _data, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_data", `{bad`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad data JSON, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/missing_job/_data", `[]`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing job _data, got %d", c)
	}
	// Post JSON array and NDJSON to _data (creates bucket 1700000000000 & snapshot 1)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_data", `[{"@timestamp":1700000000000,"v":1}]`); c != http.StatusOK {
		t.Fatalf("POST array _data failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_data", "{\"@timestamp\":1700000000000,\"v\":2}\n"); c != http.StatusOK {
		t.Fatalf("POST ndjson _data failed: %d", c)
	}

	// _forecast & DELETE _forecast
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/missing_job/_forecast", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing job _forecast, got %d", c)
	}
	c, _, fcRes, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_forecast", `{}`)
	if c != http.StatusOK || fcRes["forecast_id"] == nil {
		t.Fatalf("POST _forecast failed: %d", c)
	}
	fid := fcRes["forecast_id"].(string)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/missing_job/_forecast/"+fid, ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE forecast missing job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/job1/_forecast/missing_fc", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing forecast, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/job1/_forecast/"+fid, ``); c != http.StatusOK {
		t.Fatalf("DELETE forecast failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/job1/_forecast/_all", ``); c != http.StatusOK {
		t.Fatalf("DELETE _all forecasts failed: %d", c)
	}

	// results/*
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/job1/results/buckets", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE results/buckets, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/missing_job/results/buckets", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing job results, got %d", c)
	}
	for _, rk := range []string{"buckets", "buckets/1700000000000", "overall_buckets", "records", "categories", "influencers"} {
		if c, _, _, raw := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/results/"+rk, `{}`); c != http.StatusOK {
			t.Fatalf("POST results/%s failed: %d %s", rk, c, raw)
		}
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/job1/results/buckets/999", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing bucket, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/job1/results/categories/1", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing category, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/job1/results/bogus", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 bogus results kind, got %d", c)
	}

	// model_snapshots/*
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/job1/model_snapshots", ``); c != http.StatusOK {
		t.Fatalf("GET model_snapshots failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/model_snapshots/1/_update", `{"description":"upd","retain":true}`); c != http.StatusOK {
		t.Fatalf("POST model_snapshots/1/_update failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/model_snapshots/1/_revert", `{}`); c != http.StatusOK {
		t.Fatalf("POST model_snapshots/1/_revert failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/model_snapshots/1/_upgrade", `{}`); c != http.StatusOK {
		t.Fatalf("POST model_snapshots/1/_upgrade failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/job1/model_snapshots/1/_upgrade/_stats", ``); c != http.StatusOK {
		t.Fatalf("GET model_snapshots/1/_upgrade/_stats failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_ml/anomaly_detectors/job1/model_snapshots/1/_upgrade/_stats", ``); c != http.StatusOK {
		t.Fatalf("HEAD model_snapshots/1/_upgrade/_stats failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/job1/model_snapshots/1", ``); c != http.StatusOK {
		t.Fatalf("DELETE model_snapshots/1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/job1/model_snapshots/1", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing model_snapshot, got %d", c)
	}

	// _reset & _delete_expired_data
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_reset", `{}`); c != http.StatusConflict {
		t.Fatalf("expected 409 _reset opened job without force, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_reset?force=true", `{}`); c != http.StatusOK {
		t.Fatalf("POST _reset?force=true failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/missing_job/_delete_expired_data", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 _delete_expired_data missing job, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/job1/_delete_expired_data", `{}`); c != http.StatusOK {
		t.Fatalf("DELETE _delete_expired_data failed: %d", c)
	}

	// Datafeeds (handleMLDatafeeds)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/_open", ``); c != http.StatusOK {
		t.Fatalf("reopen job1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/datafeeds/df1", `{"job_id":"job1","indices":["*"],"indices_options":{"allow_no_indices":true}}`); c != http.StatusOK {
		t.Fatalf("PUT datafeed failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/datafeeds/_stats", ``); c != http.StatusOK {
		t.Fatalf("GET datafeeds/_stats failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/datafeeds/df1/_start", `{}`); c != http.StatusOK {
		t.Fatalf("POST datafeeds/df1/_start failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/datafeeds/df1/_update", `{"scroll_size":500}`); c != http.StatusOK {
		t.Fatalf("POST datafeeds/df1/_update failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/datafeeds/df1/_preview", ``); c != http.StatusOK {
		t.Fatalf("GET datafeeds/df1/_preview failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/datafeeds/df1/_stop", `{}`); c != http.StatusOK {
		t.Fatalf("POST datafeeds/df1/_stop failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/datafeeds/df1", ``); c != http.StatusOK {
		t.Fatalf("DELETE datafeeds/df1 failed: %d", c)
	}

	// 2. ML DataFrame Analytics & Evaluate (handleMLDataFrame)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/dfa_src", `{"mappings":{"properties":{"f1":{"type":"double"},"actual":{"type":"keyword"},"predicted":{"type":"keyword"}}}}`); c != http.StatusOK {
		t.Fatalf("create dfa_src failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/dfa_src/_doc/1?refresh=true", `{"f1":1.5,"actual":"yes","predicted":"yes"}`); c != http.StatusCreated {
		t.Fatalf("index dfa_src doc failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/data_frame", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 /_ml/data_frame, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/data_frame/bogus", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 /_ml/data_frame/bogus, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa1", `{"source":{"index":"dfa_src"},"dest":{"index":"dfa_dst"},"analysis":{"outlier_detection":{}}}`); c != http.StatusOK {
		t.Fatalf("PUT dfa1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa1", `{"source":{"index":"dfa_src"},"dest":{"index":"dfa_dst"},"analysis":{"outlier_detection":{}}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate dfa1, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/_stats", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST dfa _stats, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_ml/data_frame/analytics/missing/_stats", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing dfa _stats, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_ml/data_frame/analytics/_stats", ``); c != http.StatusOK {
		t.Fatalf("HEAD dfa _stats failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/dfa1/_stats", ``); c != http.StatusOK {
		t.Fatalf("GET dfa1 _stats failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/data_frame/analytics/_preview", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE dfa _preview, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/missing/_preview", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing dfa _preview, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa1/_preview", `{}`); c != http.StatusOK {
		t.Fatalf("POST dfa1 _preview failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"config":{"source":{"index":"dfa_src"},"analysis":{"outlier_detection":{}}}}`); c != http.StatusOK {
		t.Fatalf("POST dfa _preview failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/data_frame/analytics/_explain", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE dfa _explain, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/missing/_explain", `{}`); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing dfa _explain, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa1/_explain", `{}`); c != http.StatusOK {
		t.Fatalf("POST dfa1 _explain failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty POST dfa _explain, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"dfa_src"},"analysis":{"outlier_detection":{}}}`); c != http.StatusOK {
		t.Fatalf("POST dfa _explain failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa1/_update", `{"description":"upd"}`); c != http.StatusOK {
		t.Fatalf("POST dfa1 _update failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa1/_start", `{}`); c != http.StatusOK {
		t.Fatalf("POST dfa1 _start failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/data_frame/analytics/dfa1", ``); c != http.StatusConflict {
		t.Fatalf("expected 409 DELETE started dfa1, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa1/_stop", `{}`); c != http.StatusOK {
		t.Fatalf("POST dfa1 _stop failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_ml/data_frame/analytics/dfa1", ``); c != http.StatusOK {
		t.Fatalf("HEAD dfa1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/data_frame/analytics/dfa1", ``); c != http.StatusOK {
		t.Fatalf("DELETE dfa1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/_evaluate", `{"index":"dfa_src","evaluation":{"classification":{"actual_field":"actual","predicted_field":"predicted"}}}`); c != http.StatusOK {
		t.Fatalf("POST _evaluate classification failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/_evaluate", `{"index":"dfa_src","evaluation":{"regression":{"actual_field":"f1","predicted_field":"f1"}}}`); c != http.StatusOK {
		t.Fatalf("POST _evaluate regression failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/data_frame/_evaluate", `{"index":"dfa_src","evaluation":{"outlier_detection":{"actual_field":"f1","predicted_probability_field":"f1"}}}`); c != http.StatusOK {
		t.Fatalf("POST _evaluate outlier_detection failed: %d", c)
	}

	// 3. ML Trained Models SubRoutes (handleMLTrainedModelSubRoute)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1", `{"inference_config":{"regression":{}}}`); c != http.StatusOK {
		t.Fatalf("PUT tm1 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm2", `{"inference_config":{"text_embedding":{}}}`); c != http.StatusOK {
		t.Fatalf("PUT tm2 failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/model_aliases/a_one", ``); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET model_aliases, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/trained_models/missing_tm/model_aliases/a_one", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing model alias, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/model_aliases/a_one", ``); c != http.StatusOK {
		t.Fatalf("PUT model_alias failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm2/model_aliases/a_one", ``); c != http.StatusBadRequest {
		t.Fatalf("expected 400 alias conflict without reassign=true, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/definition/0", `{"nodes":[]}`); c != http.StatusOK {
		t.Fatalf("PUT definition part failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/vocabulary", `{"vocabulary":["hello","world"]}`); c != http.StatusOK {
		t.Fatalf("PUT vocabulary failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_ml/trained_models/tm1/vocabulary", ``); c != http.StatusOK {
		t.Fatalf("HEAD vocabulary failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/vocabulary", ``); c != http.StatusOK {
		t.Fatalf("GET vocabulary failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodHead, "/_ml/trained_models/missing_tm/vocabulary", ``); c != http.StatusNotFound {
		t.Fatalf("HEAD missing model vocabulary expected 404, got %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_start", `{"number_of_allocations":2,"threads_per_allocation":2,"queue_capacity":512,"priority":"high"}`); c != http.StatusOK {
		t.Fatalf("POST deployment/_start failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_update", `{"number_of_allocations":3,"priority":"low"}`); c != http.StatusOK {
		t.Fatalf("POST deployment/_update failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_cache/_clear", `{}`); c != http.StatusOK {
		t.Fatalf("POST deployment/_cache/_clear failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_infer", `{"docs":[{"text_field":"hi"}]}`); c != http.StatusOK {
		t.Fatalf("POST deployment/_infer failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/_infer", `{"docs":[{"text_field":"hi"}]}`); c != http.StatusOK {
		t.Fatalf("POST tm1/_infer failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/_stats", ``); c != http.StatusOK {
		t.Fatalf("GET tm1/_stats failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_stop", `{}`); c != http.StatusOK {
		t.Fatalf("POST deployment/_stop failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodDelete, "/_ml/trained_models/tm1/model_aliases/a_one", ``); c != http.StatusOK {
		t.Fatalf("DELETE model_alias failed: %d", c)
	}
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/bogus_sub", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 bogus trained model subroute, got %d", c)
	}

	// 4. Painless Execute (handlePainlessExecute in round48_features.go)
	if c, _, _, _ := doR68TopAPIHTTP(t, h, http.MethodPut, "/_scripts/s_stored", `{"script":{"lang":"painless","source":"return params.x + 1;"}}`); c != http.StatusOK {
		t.Fatalf("put stored script failed: %d", c)
	}
	for _, tc := range []struct {
		method string
		body   string
		want   int
	}{
		{http.MethodDelete, ``, http.StatusMethodNotAllowed},
		{http.MethodPost, `{bad`, http.StatusBadRequest},
		{http.MethodPost, `{}`, http.StatusBadRequest},
		{http.MethodPost, `{"script":{"id":"no_such_stored_script"}}`, http.StatusNotFound},
		{http.MethodPost, `{"script":{"source":"   "}}`, http.StatusBadRequest},
		{http.MethodPost, `{"context":"boolean_field","script":{"id":"s_stored"}}`, http.StatusBadRequest},
		{http.MethodPost, `{"script":{"source":"1 +"}}`, http.StatusBadRequest},
		{http.MethodPost, `{"context":"boolean_field","script":{"source":"emit(true);"},"context_setup":{"index":"dfa_src","document":{"f1":1.5}}}`, http.StatusOK},
		{http.MethodPost, `{"context":"boolean_field","script":{"source":"doc['missing_f'].badCall();"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"score","script":{"source":"return _score * 2;"},"context_setup":{"document":{"actual":"yes"},"query":{"term":{"actual":"yes"}}}}`, http.StatusOK},
		{http.MethodPost, `{"context":"score","script":{"source":"return _score;"},"context_setup":{"document":{"actual":"yes"},"query":"not-an-object"}}`, http.StatusBadRequest},
		{http.MethodPost, `{"context":"score","script":{"source":"return 'not_a_number';"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"score","script":{"source":"throw new IllegalArgumentException('boom');"}}`, http.StatusBadRequest},
		{http.MethodPost, `{"context":"filter","script":{"source":"return doc['f1'].value > 1.0;"},"context_setup":{"index":"dfa_src","document":{"f1":2.0}}}`, http.StatusOK},
		{http.MethodPost, `{"context":"filter","script":{"source":"throw new IllegalArgumentException('boom');"}}`, http.StatusBadRequest},
		{http.MethodPost, `{"context":"ingest","script":{"source":"ctx.added = 'ok';"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"ingest","script":{"source":"return ['k': 1];"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"ingest","script":{"source":"throw new IllegalArgumentException('boom');"}}`, http.StatusBadRequest},
		{http.MethodPost, `{"context":"update","script":{"source":"return 42;"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"painless_test","script":{"source":"return null;"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"painless_test","script":{"source":"return 'hello';"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"painless_test","script":{"source":"return 123;"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"painless_test","script":{"source":"return [1, 2, 3];"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"aggs_combine","script":{"source":"return 99;"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"aggs_combine","script":{"source":"return ['a': 1, 'b': 2];"}}`, http.StatusOK},
		{http.MethodPost, `{"context":"aggs_combine","script":{"source":"throw new IllegalArgumentException('boom');"}}`, http.StatusBadRequest},
	} {
		if c, _, _, raw := doR68TopAPIHTTP(t, h, tc.method, "/_scripts/painless/_execute", tc.body); c != tc.want {
			t.Fatalf("painless %s (%s): expected %d, got %d (%s)", tc.method, tc.body, tc.want, c, raw)
		}
	}
}

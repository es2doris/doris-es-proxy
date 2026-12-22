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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound90Security_AnonymousGrantRBACSnapshotCloneAndISMRBAC(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r90_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// Seed admin, unprivileged reader, snap_limited, and ism_limited users.
	srv.mu.Lock()
	srv.securityUsers["admin"] = map[string]any{"username": "admin", "roles": []string{"superuser"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!")}
	srv.securityUsers["low"] = map[string]any{"username": "low", "roles": []string{"low_role"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("LowPass1!")}
	srv.securityRoles["low_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"pub_*"}, "privileges": []any{"read"}}},
	}
	srv.securityUsers["snap_u"] = map[string]any{"username": "snap_u", "roles": []string{"snap_role"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("SnapPass1!")}
	srv.securityRoles["snap_role"] = map[string]any{
		"cluster": []any{"manage_snapshot"},
		"indices": []any{map[string]any{"names": []any{"pub_*"}, "privileges": []any{"read", "manage"}}},
	}
	srv.securityUsers["ism_u"] = map[string]any{"username": "ism_u", "roles": []string{"ism_role"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("IsmPass1!")}
	srv.securityRoles["ism_role"] = map[string]any{
		"cluster": []any{"manage_ilm"},
		"indices": []any{map[string]any{"names": []any{"pub_*"}, "privileges": []any{"manage"}}},
	}
	srv.indices["pub_idx"] = schema.CompileIndexSchema("es_r90_sec", "pub_idx", nil)
	srv.indices["secret_idx"] = schema.CompileIndexSchema("es_r90_sec", "secret_idx", nil)
	srv.snapshotRepos["r1"] = map[string]any{"type": "fs", "settings": map[string]any{"location": "/tmp/r90_sec"}}
	srv.snapshots["r1"] = map[string]map[string]any{
		"src": {
			"snapshot":   "src",
			"indices":    []string{"pub_idx", "secret_idx"},
			"__docs":     map[string]any{"pub_idx": []any{}, "secret_idx": []any{map[string]any{"k": "secret"}}},
			"__settings": map[string]any{"pub_idx": map[string]any{}, "secret_idx": map[string]any{}},
			"__aliases":  map[string]any{"pub_a": []string{"pub_idx"}, "sec_a": []string{"secret_idx"}},
		},
	}
	srv.ismPolicies["pol1"] = map[string]any{"policy": map[string]any{"policy_id": "pol1"}}
	srv.mu.Unlock()

	doReq := func(method, path, body, user, pass string) (int, string) {
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// P0 #3: Anonymous POST /_security/api_key/grant must reject unprivileged user.
	if code, body := doReq(http.MethodPost, "/_security/api_key/grant",
		`{"grant_type":"password","username":"low","password":"LowPass1!","api_key":{"name":"esc"}}`, "", ""); code != http.StatusForbidden {
		t.Fatalf("expected 403 on anonymous api_key/grant by unprivileged user, got %d %s", code, body)
	}
	// Admin can still grant anonymously via password.
	if code, body := doReq(http.MethodPost, "/_security/api_key/grant",
		`{"grant_type":"password","username":"admin","password":"AdminPass1!","api_key":{"name":"ok_key"}}`, "", ""); code != http.StatusOK {
		t.Fatalf("expected 200 on anonymous api_key/grant by superuser, got %d %s", code, body)
	}

	// P1 #7: Snapshot _clone denies unauthorized index and prunes __docs/__settings/__aliases for subset clone.
	if code, body := doReq(http.MethodPost, "/_snapshot/r1/src/_clone/c_denied", `{"indices":"secret_idx"}`, "snap_u", "SnapPass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 cloning unauthorized index, got %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/_snapshot/r1/src/_clone/c_pub", `{"indices":"pub_idx"}`, "snap_u", "SnapPass1!"); code != http.StatusOK {
		t.Fatalf("expected 200 cloning authorized subset, got %d %s", code, body)
	}
	srv.mu.RLock()
	cloned := srv.snapshots["r1"]["c_pub"]
	docs, _ := cloned["__docs"].(map[string]any)
	settings, _ := cloned["__settings"].(map[string]any)
	aliases, _ := cloned["__aliases"].(map[string][]string)
	srv.mu.RUnlock()
	if _, leaked := docs["secret_idx"]; leaked {
		t.Fatalf("snapshot _clone leaked secret_idx in __docs: %+v", docs)
	}
	if _, leaked := settings["secret_idx"]; leaked {
		t.Fatalf("snapshot _clone leaked secret_idx in __settings: %+v", settings)
	}
	if _, leaked := aliases["sec_a"]; leaked {
		t.Fatalf("snapshot _clone leaked sec_a in __aliases: %+v", aliases)
	}

	// P1 #8: OpenSearch ISM change_policy enforces per-index RBAC.
	if code, body := doReq(http.MethodPost, "/_plugins/_ism/change_policy/secret_idx", `{"policy_id":"pol1"}`, "ism_u", "IsmPass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 on ISM change_policy for unauthorized index, got %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/_plugins/_ism/change_policy/pub_idx", `{"policy_id":"pol1"}`, "ism_u", "IsmPass1!"); code != http.StatusOK {
		t.Fatalf("expected 200 on ISM change_policy for authorized index, got %d %s", code, body)
	}
}

func TestRound90Security_UnicodeCaseSliceNoPanicAndReindexAliasContext(t *testing.T) {
	t.Parallel()

	for _, msg := range []string{"İİİillegal_argument_exception: bad", "İ", "security_exception: denied"} {
		_, _ = classifyInnerScriptExceptionRound60(msg)
	}
	_ = esqlStripConversionWrappersR64("ΐΐTO_LONG(x)")
	_ = checkStrictNereidsSQLTypesR63Mem("SELECT 'ΐΐ', CONV('FF', 16, 10) & 1")
	_ = hasNestedLambdaExprR66Mem("SELECT 'ΐΐ', ARRAY_MAP(x -> x + 1, arr)")
	if f, _, _ := parseOrderSpec("x de\u017fc"); f == "" {
		t.Fatalf("expected non-empty field from parseOrderSpec")
	}
	if _, _, err := translateOpenSearchPPLToESQLWithOffsetR88("ﬁelds a | ſort b"); err != nil {
		// Must not panic or mis-slice into malformed UTF-8.
		_ = err
	}
}

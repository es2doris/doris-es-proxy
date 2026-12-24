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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound91Security_SnapshotRestoreMountDLSFLSAndAliasRBAC(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r91_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	srv.mu.Lock()
	srv.securityUsers["bob"] = map[string]any{"username": "bob", "roles": []string{"bob_role"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("BobPass1!")}
	srv.securityRoles["bob_role"] = map[string]any{
		"cluster": []any{"manage_snapshot"},
		"indices": []any{
			map[string]any{"names": []any{"hr_secret"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"*"}, "except": []any{"salary"}}},
			map[string]any{"names": []any{"bob_out*"}, "privileges": []any{"create_index", "manage", "read"}},
		},
	}
	srv.indices["hr_secret"] = schema.CompileIndexSchema("es_r91_sec", "hr_secret", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"salary": {Type: "long"}},
	})
	srv.snapshotRepos["r1"] = map[string]any{"type": "fs", "settings": map[string]any{"location": "/tmp/r91_sec"}}
	srv.snapshots["r1"] = map[string]map[string]any{
		"s1": {
			"snapshot":  "s1",
			"indices":   []string{"hr_secret"},
			"__aliases": map[string]any{"hr_secret": map[string]any{"forbidden_alias": map[string]any{}}},
		},
	}
	srv.mu.Unlock()

	doReq := func(method, path, body, user, pass string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	if code, body := doReq(http.MethodPost, "/_snapshot/r1/s1/_mount", `{"index":"hr_secret","renamed_index":"bob_out1"}`, "bob", "BobPass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 mounting DLS/FLS source index, got %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/_snapshot/r1/s1/_restore", `{"indices":"hr_secret","rename_pattern":"hr_secret","rename_replacement":"bob_out2"}`, "bob", "BobPass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 restoring DLS/FLS source index, got %d %s", code, body)
	}
}

func TestRound91Security_ISMDataStreamSQLTranslateClusterStateHealthAndOracles(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r91_rbac", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	srv.mu.Lock()
	srv.securityUsers["u1"] = map[string]any{"username": "u1", "roles": []string{"u1_role"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("UserPass1!")}
	srv.securityRoles["u1_role"] = map[string]any{
		"cluster": []any{"monitor", "manage_ilm"},
		"indices": []any{map[string]any{"names": []any{"pub_*"}, "privileges": []any{"read", "manage"}}},
	}
	srv.indices["pub_idx"] = schema.CompileIndexSchema("es_r91_rbac", "pub_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"pub_f": {Type: "keyword"}},
	})
	srv.indices["secret_idx"] = schema.CompileIndexSchema("es_r91_rbac", "secret_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"secret_field_r91": {Type: "keyword"}},
	})
	srv.dataStreams["secret_ds"] = map[string]any{"name": "secret_ds", "indices": []any{}}
	srv.ismPolicies["pol1"] = map[string]any{"policy": map[string]any{"policy_id": "pol1"}}
	srv.mu.Unlock()

	doReq := func(method, path, body string) (int, string) {
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.SetBasicAuth("u1", "UserPass1!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// P1-1: ISM add/remove denies unauthorized concrete index
	if code, body := doReq(http.MethodPost, "/_plugins/_ism/add/secret_idx", `{"policy_id":"pol1"}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 on ISM add secret_idx, got %d %s", code, body)
	}
	// P1-2: _data_stream/_modify data_stream_options denies unauthorized data stream (no 404 oracle)
	if code, body := doReq(http.MethodPost, "/_data_stream/_modify", `{"actions":[{"data_stream_options":{"data_stream":"missing_ds","failure_store":{"enabled":true}}}]}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 on data_stream_options missing_ds, got %d %s", code, body)
	}
	// P1-3: _sql/translate wildcard must not leak secret_field_r91
	if code, body := doReq(http.MethodPost, "/_sql/translate", `{"query":"SELECT * FROM \"secret_*\""}`); code == http.StatusOK && strings.Contains(body, "secret_field_r91") {
		t.Fatalf("_sql/translate leaked unauthorized schema field: %s", body)
	}
	// P1-4: _cluster/state & _cluster/health?level=indices hide secret_idx
	if code, body := doReq(http.MethodGet, "/_cluster/state/metadata", ""); code != http.StatusOK || strings.Contains(body, "secret_idx") {
		t.Fatalf("_cluster/state leaked secret_idx: %d %s", code, body)
	}
	if code, body := doReq(http.MethodGet, "/_cluster/health?level=indices", ""); code != http.StatusOK || strings.Contains(body, "secret_idx") {
		t.Fatalf("_cluster/health leaked secret_idx: %d %s", code, body)
	}
	// P2-2: _rollup/data & _cat/segments return 403 (not 404) for unauthorized missing index
	if code, body := doReq(http.MethodGet, "/_rollup/data/missing_secret", ""); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _rollup/data/missing_secret, got %d %s", code, body)
	}
	if code, body := doReq(http.MethodGet, "/_cat/segments/missing_secret", ""); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _cat/segments/missing_secret, got %d %s", code, body)
	}
}

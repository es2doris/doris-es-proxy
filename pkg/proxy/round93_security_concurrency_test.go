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

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newRound93AuthServer(t *testing.T) *Server {
	t.Helper()
	srv := NewServer("es_r93_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.mu.Lock()
	srv.securityUsers["admin"] = map[string]any{
		"username":          "admin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	srv.securityUsers["low"] = map[string]any{
		"username":          "low",
		"roles":             []string{"low_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("LowPass1!"),
	}
	srv.securityRoles["low_role"] = map[string]any{
		"cluster": []any{"monitor", "manage_ccr", "read_ccr", "manage_rollup"},
		"indices": []any{
			map[string]any{
				"names":      []any{"pub"},
				"privileges": []any{"read", "manage"},
			},
		},
	}
	srv.securityUsers["wild"] = map[string]any{
		"username":          "wild",
		"roles":             []string{"wild_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("WildPass1!"),
	}
	srv.securityRoles["wild_role"] = map[string]any{
		"cluster": []any{"monitor"},
		"indices": []any{
			map[string]any{
				"names":      []any{"*"},
				"privileges": []any{"read", "manage"},
			},
		},
	}
	srv.mu.Unlock()
	return srv
}

func doR93Req(t *testing.T, srv *Server, user, pass, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestRound93Sec_Wildcard403NoLeak_ResolveAlias_EnrichSnapshot_And_FLSAggRedaction(t *testing.T) {
	t.Parallel()
	srv := newRound93AuthServer(t)

	if code, body := doR93Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/pub/_doc/1?refresh=true", `{"id":"k1","val":"public"}`); code != http.StatusCreated {
		t.Fatalf("seed pub failed: %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/.security-7/_doc/s1?refresh=true", `{"id":"k2","val":"topsecret"}`); code != http.StatusCreated {
		t.Fatalf("seed .security-7 failed: %d %s", code, body)
	}

	// P0-2: wildcard 403 must NOT echo expanded restricted index [.security-7].
	if code, body := doR93Req(t, srv, "low", "LowPass1!", http.MethodPost, "/.s*/_refresh", ``); code != http.StatusForbidden || strings.Contains(body, ".security-7") {
		t.Fatalf("wildcard 403 leaked [.security-7]: %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "low", "LowPass1!", http.MethodGet, "/.s*/_mapping", ``); strings.Contains(body, ".security-7") || (code != http.StatusForbidden && code != http.StatusOK) {
		t.Fatalf("wildcard _mapping leaked [.security-7]: %d %s", code, body)
	}

	// P1-1: /_resolve/index must not leak restricted [.security-7] through alias.
	srv.mu.Lock()
	srv.aliases["pub_alias"] = []string{".security-7"}
	srv.mu.Unlock()
	if code, body := doR93Req(t, srv, "wild", "WildPass1!", http.MethodGet, "/_resolve/index/pub_alias", ``); code != http.StatusOK || strings.Contains(body, ".security-7") {
		t.Fatalf("/_resolve/index leaked [.security-7]: %d %s", code, body)
	}

	// P0-3: ingest enrich policy with wildcard ["*"] snapshot must not leak .security-7 docs on partial auth.
	if code, body := doR93Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/_enrich/policy/p93", `{"match":{"indices":["*"],"match_field":"id","enrich_fields":["val"]}}`); code != http.StatusOK {
		t.Fatalf("create enrich policy failed: %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "admin", "AdminPass1!", http.MethodPost, "/_enrich/policy/p93/_execute", `{}`); code != http.StatusOK {
		t.Fatalf("execute enrich policy failed: %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/_ingest/pipeline/p93_pipe", `{"processors":[{"enrich":{"policy_name":"p93","field":"id","target_field":"out"}}]}`); code != http.StatusOK {
		t.Fatalf("create enrich pipeline failed: %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "wild", "WildPass1!", http.MethodPost, "/_ingest/pipeline/p93_pipe/_simulate", `{"docs":[{"_source":{"id":"k2"}}]}`); code == http.StatusOK && strings.Contains(body, "topsecret") {
		t.Fatalf("enrich snapshot cache leaked .security-7 secret: %s", body)
	}

	// P1-2: zeroOutFLSDeniedAggNodeR69 clears boxplot/string_stats/extended_stats/matrix_stats/geo_line/doc_count.
	aggNode := map[string]any{
		"q1": 1.0, "q2": 2.0, "q3": 3.0, "lower": 0.0, "upper": 5.0,
		"min_length": 1, "max_length": 9, "avg_length": 4.0, "entropy": 2.5,
		"distribution":   map[string]any{"a": 0.5},
		"sum_of_squares": 10.0, "variance": 2.0, "variance_population": 2.0, "variance_sampling": 3.0,
		"std_deviation": 1.4, "std_deviation_population": 1.4, "std_deviation_sampling": 1.7,
		"std_deviation_bounds": map[string]any{"upper": 5.0},
		"fields":               []any{map[string]any{"name": "secret"}},
		"geometry":             map[string]any{"coordinates": []any{1, 2}},
		"properties":           map[string]any{"p": 1},
		"type":                 "Feature",
		"doc_count":            7,
	}
	zeroOutFLSDeniedAggNodeR69(aggNode)
	for _, k := range []string{"q1", "q2", "q3", "entropy", "variance", "std_deviation"} {
		if aggNode[k] != nil {
			t.Fatalf("expected %s to be nil after FLS redaction, got %v", k, aggNode[k])
		}
	}
	if aggNode["doc_count"] != 0 || len(aggNode["distribution"].(map[string]any)) != 0 || len(aggNode["fields"].(map[string]any)) != 0 {
		t.Fatalf("expected doc_count/distribution/fields cleared, got %+v", aggNode)
	}
	for _, delKey := range []string{"std_deviation_bounds", "geometry", "properties", "type"} {
		if _, ok := aggNode[delKey]; ok {
			t.Fatalf("expected %s deleted after FLS redaction", delKey)
		}
	}
}

func TestRound93Sec_CCR_PreRBACOracles_CatCount_ExplainCtx_And_SearchableSnapshots(t *testing.T) {
	t.Parallel()
	srv := newRound93AuthServer(t)
	if code, body := doR93Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/pub/_doc/1?refresh=true", `{"ts":"2024-01-01T00:00:00Z","v":1}`); code != http.StatusCreated {
		t.Fatalf("seed pub failed: %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/secret/_doc/1?refresh=true", `{"ts":"2024-01-01T00:00:00Z","secret_num":1}`); code != http.StatusCreated {
		t.Fatalf("seed secret failed: %d %s", code, body)
	}

	// P1-3: CCR follow on restricted index & stats/pause/resume/unfollow on unauthorized index.
	if code, body := doR93Req(t, srv, "low", "LowPass1!", http.MethodPut, "/.security-evil/_ccr/follow", `{"remote_cluster":"r","leader_index":"l"}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 CCR follow on .security-evil, got %d %s", code, body)
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/secret/_ccr/stats", ""},
		{http.MethodPost, "/secret/_ccr/pause_follow", "{}"},
		{http.MethodPost, "/secret/_ccr/resume_follow", "{}"},
		{http.MethodPost, "/secret/_ccr/unfollow", "{}"},
	} {
		if code, body := doR93Req(t, srv, "low", "LowPass1!", tc.method, tc.path, tc.body); code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s %s, got %d %s", tc.method, tc.path, code, body)
		}
	}

	// P1-4: _cluster/state, _rollover, _application/search_application, _cat/count.
	if code, body := doR93Req(t, srv, "low", "LowPass1!", http.MethodGet, "/_cluster/state/metadata/secret", ``); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _cluster/state/metadata/secret, got %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "low", "LowPass1!", http.MethodPost, "/pub/_rollover/secret", `{}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _rollover/secret oracle, got %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "low", "LowPass1!", http.MethodPut, "/_application/search_application/.security-7", `{"indices":["pub"]}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 on search_application/.security-7, got %d %s", code, body)
	}
	if code, body := doR93Req(t, srv, "low", "LowPass1!", http.MethodGet, "/_cat/count/secret?format=json", ``); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _cat/count/secret, got %d %s", code, body)
	}

	// P2-4: _searchable_snapshots/cache/clear denies unauthorized index.
	if code, body := doR93Req(t, srv, "low", "LowPass1!", http.MethodPost, "/secret/_searchable_snapshots/cache/clear", `{}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 on searchable_snapshots cache/clear secret, got %d %s", code, body)
	}
}

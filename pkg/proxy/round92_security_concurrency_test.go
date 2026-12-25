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

func newRound92AuthServer(t *testing.T) *Server {
	t.Helper()
	srv := NewServer("es_r92_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.mu.Lock()
	srv.securityUsers["admin"] = map[string]any{
		"username":          "admin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	srv.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []string{"alice_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AlicePass1!"),
	}
	srv.securityRoles["alice_role"] = map[string]any{
		"cluster": []any{"manage_ml", "monitor"},
		"indices": []any{
			map[string]any{
				"names":      []any{"pub"},
				"privileges": []any{"read"},
				"field_security": map[string]any{
					"except": []any{"secret_notes", "salary", "secret_loc"},
				},
			},
			map[string]any{
				"names":      []any{"meta_only"},
				"privileges": []any{"view_index_metadata"},
			},
		},
	}
	srv.securityUsers["mon"] = map[string]any{
		"username":          "mon",
		"roles":             []string{"mon_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("MonPass1!"),
	}
	srv.securityRoles["mon_role"] = map[string]any{
		"cluster": []any{"manage_monitoring"},
	}
	srv.mu.Unlock()
	return srv
}

func doR92Req(t *testing.T, srv *Server, user, pass, method, path, body string) (int, string) {
	t.Helper()
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rdr)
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

func TestRound92_FLSSignificantTextAndTopMetricsSortBlocked(t *testing.T) {
	t.Parallel()
	srv := newRound92AuthServer(t)

	if code, body := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/pub/_doc/1?refresh=true", `{"public_title":"hello","secret_notes":"topsecret_token","salary":999999,"name":"bob","secret_loc":{"lat":1,"lon":2}}`); code != http.StatusCreated {
		t.Fatalf("seed pub failed: %d %s", code, body)
	}

	// significant_text.source_fields FLS bypass must be blocked.
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodPost, "/pub/_search", `{"size":0,"aggs":{"leak":{"significant_text":{"field":"public_title","source_fields":["secret_notes"]}}}}`); code != http.StatusOK || strings.Contains(body, "topsecret_token") {
		t.Fatalf("significant_text.source_fields leaked secret: %d %s", code, body)
	}

	// top_metrics.sort _script FLS bypass must be blocked.
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodPost, "/pub/_search", `{"size":0,"aggs":{"leak":{"top_metrics":{"metrics":{"field":"name"},"sort":[{"_script":{"type":"number","script":{"source":"doc['salary'].value"}}}]}}}}`); code != http.StatusOK || strings.Contains(body, "999999") {
		t.Fatalf("top_metrics.sort _script leaked salary: %d %s", code, body)
	}

	// top_metrics.sort _geo_distance FLS bypass must be blocked.
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodPost, "/pub/_search", `{"size":0,"aggs":{"leak":{"top_metrics":{"metrics":{"field":"name"},"sort":[{"_geo_distance":{"secret_loc":[0,0]}}]}}}}`); code != http.StatusOK || strings.Contains(body, `"bob"`) {
		t.Fatalf("top_metrics.sort _geo_distance leaked doc order: %d %s", code, body)
	}
}

func TestRound92_MonitoringBulkPipelineRerouteAndCatAliasesRestricted(t *testing.T) {
	t.Parallel()
	srv := newRound92AuthServer(t)

	// Setup ingest pipeline attempting to reroute _monitoring/bulk to victim index.
	if code, body := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/_ingest/pipeline/reroute_evil", `{"processors":[{"set":{"field":"_index","value":"victim"}}]}`); code != http.StatusOK {
		t.Fatalf("create pipeline failed: %d %s", code, body)
	}
	monBody := `{"index":{"_type":"cluster_stats"}}` + "\n" + `{"cluster_name":"c"}` + "\n"
	_, _ = doR92Req(t, srv, "mon", "MonPass1!", http.MethodPost, "/_monitoring/bulk?system_id=es&system_api_version=7&interval=10s&pipeline=reroute_evil", monBody)
	if code, body := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodGet, "/victim/_doc/_search", `{}`); code == http.StatusOK && strings.Contains(body, `"cluster_name"`) {
		t.Fatalf("monitoring bulk pipeline reroute wrote to victim index: %s", body)
	}

	// Alias pointing to .security-7 must not leak .security-7 in /_cat/aliases.
	srv.mu.Lock()
	srv.aliases["my_alias"] = []string{".security-7"}
	srv.mu.Unlock()
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodGet, "/_cat/aliases?format=json", ``); code != http.StatusOK || strings.Contains(body, ".security-7") {
		t.Fatalf("_cat/aliases leaked restricted .security-7: %d %s", code, body)
	}
}

func TestRound92_PreRBACOraclesAndMLDatafeedAndProfiling(t *testing.T) {
	t.Parallel()
	srv := newRound92AuthServer(t)

	if code, body := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/secret/_doc/1?refresh=true", `{"a":1}`); code != http.StatusCreated {
		t.Fatalf("seed secret failed: %d %s", code, body)
	}
	if code, body := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/meta_only/_doc/1?refresh=true", `{"a":1}`); code != http.StatusCreated {
		t.Fatalf("seed meta_only failed: %d %s", code, body)
	}

	// All 4 pre-RBAC existence oracle endpoints must return 403 for both existing and nonexistent unauthorized indices.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/_cat/recovery/secret", ""},
		{http.MethodGet, "/_cat/recovery/secret-missing", ""},
		{http.MethodGet, "/_cat/shards/secret", ""},
		{http.MethodGet, "/_cat/shards/secret-missing", ""},
		{http.MethodPost, "/_plugins/_ism/retry/secret", "{}"},
		{http.MethodPost, "/_plugins/_ism/retry/secret-missing", "{}"},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":["secret"]},"analysis":{"regression":{"dependent_variable":"a"}}}`},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":["secret-missing"]},"analysis":{"regression":{"dependent_variable":"a"}}}`},
		{http.MethodPost, "/_transform/_preview", `{"source":{"index":["secret"]},"pivot":{"group_by":{"a":{"terms":{"field":"a"}}},"aggregations":{"c":{"value_count":{"field":"a"}}}}}`},
		{http.MethodPost, "/_transform/_preview", `{"source":{"index":["secret-missing"]},"pivot":{"group_by":{"a":{"terms":{"field":"a"}}},"aggregations":{"c":{"value_count":{"field":"a"}}}}}`},
	} {
		code, body := doR92Req(t, srv, "alice", "AlicePass1!", tc.method, tc.path, tc.body)
		if code != http.StatusForbidden {
			t.Fatalf("%s %s expected 403, got %d %s", tc.method, tc.path, code, body)
		}
	}

	// ML datafeed _update must enforce RBAC on updated indices and ignore internal _ keys.
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodPut, "/_ml/anomaly_detectors/j92", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]}}`); code != http.StatusOK {
		t.Fatalf("create ml job failed: %d %s", code, body)
	}
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodPut, "/_ml/datafeeds/df92", `{"job_id":"j92","indices":["pub"]}`); code != http.StatusOK {
		t.Fatalf("create datafeed failed: %d %s", code, body)
	}
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodPost, "/_ml/datafeeds/df92/_update", `{"indices":[".security-7"]}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 updating datafeed to .security-7, got %d %s", code, body)
	}
	// _start must deny view_index_metadata-only index.
	if code, body := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/_ml/anomaly_detectors/j92m", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]}}`); code != http.StatusOK {
		t.Fatalf("create ml job2 failed: %d %s", code, body)
	}
	if code, body := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodPut, "/_ml/datafeeds/df92m", `{"job_id":"j92m","indices":["meta_only"]}`); code != http.StatusOK {
		t.Fatalf("create datafeed2 failed: %d %s", code, body)
	}
	if code, body := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodPost, "/_ml/anomaly_detectors/j92m/_open", `{}`); code != http.StatusOK {
		t.Fatalf("open ml job2 failed: %d %s", code, body)
	}
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodPost, "/_ml/datafeeds/df92m/_start", `{}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 starting datafeed on view_index_metadata-only index, got %d %s", code, body)
	}

	// GET /_profiling/status?wait_for_resources_created=true must not mutate s.templates for monitor-only user.
	if code, body := doR92Req(t, srv, "alice", "AlicePass1!", http.MethodGet, "/_profiling/status?wait_for_resources_created=true", ``); code != http.StatusOK {
		t.Fatalf("profiling status failed: %d %s", code, body)
	}
	srv.mu.RLock()
	_, tplCreated := srv.templates["profiling-events"]
	srv.mu.RUnlock()
	if tplCreated {
		t.Fatal("monitor-only user mutated s.templates[profiling-events]")
	}

	// Anonymous POST /_security/api_key/_grant with elastic/kibana service token must be rejected (403).
	codeTok, bodyTok := doR92Req(t, srv, "admin", "AdminPass1!", http.MethodPost, "/_security/service/elastic/kibana/credential/token/r92_svc", `{}`)
	if codeTok != http.StatusOK {
		t.Fatalf("create elastic/kibana service token failed: %d %s", codeTok, bodyTok)
	}
	const tokMarker = `"value":"`
	tokStart := strings.Index(bodyTok, tokMarker)
	if tokStart < 0 {
		t.Fatalf("missing token value in response: %s", bodyTok)
	}
	tokVal := bodyTok[tokStart+len(tokMarker):]
	tokVal = tokVal[:strings.IndexByte(tokVal, '"')]
	if codeGrant, bodyGrant := doR92Req(t, srv, "", "", http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"`+tokVal+`","api_key":{"name":"r92_anon_svc_key"}}`); codeGrant != http.StatusForbidden {
		t.Fatalf("expected 403 for anonymous api_key/_grant with elastic/kibana service token, got %d %s", codeGrant, bodyGrant)
	}
}

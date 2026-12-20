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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func doReqAsUserR84(t *testing.T, srv *Server, user, pass, method, path, body string) *httptest.ResponseRecorder {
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
	return rec
}

func TestRound84_Security_RuntimeMappingsDLSAndExplain(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	srv.SetAuth("elastic", "admin-pass-r84", "")

	// Index with tenant field + two docs: alpha (allowed) and beta (forbidden).
	for _, tc := range []struct{ m, p, b string }{
		{http.MethodPut, "/r84_sec_rt", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"msg":{"type":"text"}}}}`},
		{http.MethodPut, "/r84_sec_rt/_doc/1?refresh=true", `{"tenant":"alpha","msg":"public info"}`},
		{http.MethodPut, "/r84_sec_rt/_doc/2?refresh=true", `{"tenant":"beta","msg":"restricted info"}`},
	} {
		if rSetup := doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", tc.m, tc.p, tc.b); rSetup.Code >= 300 {
			t.Fatalf("%s %s: %d %s", tc.m, tc.p, rSetup.Code, rSetup.Body.String())
		}
	}

	// Create role restricted by DLS to tenant=alpha, plus user alice.
	rec := doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", http.MethodPut, "/_security/role/r84_alpha_role",
		`{"indices":[{"names":["r84_sec_rt"],"privileges":["read","view_index_metadata","write","delete"],"query":{"term":{"tenant":"alpha"}}}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put role: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", http.MethodPut, "/_security/user/alice_r84",
		`{"password":"alice-pass-r84","roles":["r84_alpha_role"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put user: %d %s", rec.Code, rec.Body.String())
	}

	// P0-1: Request runtime_mappings attempting to shadow tenant="alpha" must NOT leak doc 2 (tenant=beta).
	searchBody := `{
		"runtime_mappings": {
			"tenant": {
				"type": "keyword",
				"script": {"source": "emit('alpha')"}
			}
		},
		"query": {"match_all": {}}
	}`
	sRec := doReqAsUserR84(t, srv, "alice_r84", "alice-pass-r84", http.MethodPost, "/r84_sec_rt/_search", searchBody)
	if sRec.Code != http.StatusOK {
		t.Fatalf("search with runtime shadow: %d %s", sRec.Code, sRec.Body.String())
	}
	if strings.Contains(sRec.Body.String(), "restricted info") || strings.Contains(sRec.Body.String(), `"_id":"2"`) {
		t.Fatalf("DLS bypass via runtime_mappings shadowing in _search: %s", sRec.Body.String())
	}

	// P0-2: handleExplainDoc must reject doc 2 even when runtime_mappings shadows tenant="alpha".
	eRec := doReqAsUserR84(t, srv, "alice_r84", "alice-pass-r84", http.MethodPost, "/r84_sec_rt/_explain/2", searchBody)
	if eRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on _explain/2 for unauthorized DLS doc with runtime shadow, got %d: %s", eRec.Code, eRec.Body.String())
	}

	// P1-1: intervals use_field & filter.script FLS checks.
	flsRule := flsRuleR68{hasGrant: true, grants: []string{"public_text"}}
	var irUseField esast.IntervalsRule
	if err := json.Unmarshal([]byte(`{"match":{"query":"hi","use_field":"restricted_text"}}`), &irUseField); err != nil {
		t.Fatalf("unmarshal intervals rule: %v", err)
	}
	if flsRuleAllowsIntervalsRuleR84(&irUseField, flsRule) {
		t.Fatal("expected FLS to deny intervals use_field pointing to restricted_text")
	}
	var irScript esast.IntervalsRule
	if err := json.Unmarshal([]byte(`{"match":{"query":"hi","filter":{"script":{"source":"doc['restricted_text'].value != ''"}}}}`), &irScript); err != nil {
		t.Fatalf("unmarshal intervals script rule: %v", err)
	}
	if flsRuleAllowsIntervalsRuleR84(&irScript, flsRule) {
		t.Fatal("expected FLS to deny intervals filter.script referencing doc[...]")
	}
	var irAllowed esast.IntervalsRule
	if err := json.Unmarshal([]byte(`{"match":{"query":"hi","use_field":"public_text"}}`), &irAllowed); err != nil {
		t.Fatalf("unmarshal intervals allowed rule: %v", err)
	}
	if !flsRuleAllowsIntervalsRuleR84(&irAllowed, flsRule) {
		t.Fatal("expected FLS to allow intervals use_field pointing to public_text")
	}
}

func TestRound84_Security_UBQAPIKeyCatAndRBAC(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	srv.SetAuth("elastic", "admin-pass-r84", "")

	// Setup indices & docs.
	for _, tc := range []struct{ m, p, b string }{
		{http.MethodPut, "/r84_src", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"val":{"type":"integer"},"secret_col":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r84_dst_denied", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"val":{"type":"integer"}}}}`},
		{http.MethodPut, "/r84_src/_doc/1?refresh=true", `{"tenant":"alpha","val":1,"secret_col":"hidden"}`},
	} {
		if rSetup := doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", tc.m, tc.p, tc.b); rSetup.Code >= 300 {
			t.Fatalf("%s %s: %d %s", tc.m, tc.p, rSetup.Code, rSetup.Body.String())
		}
	}

	// Role with read/write/delete on r84_src ONLY, FLS excluding secret_col, NO cluster privileges.
	rec := doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", http.MethodPut, "/_security/role/r84_limited",
		`{"indices":[{"names":["r84_src"],"privileges":["read","write","delete","view_index_metadata"],"field_security":{"except":["secret_col"]}}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put limited role: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", http.MethodPut, "/_security/user/bob_r84",
		`{"password":"bob-pass-r84","roles":["r84_limited"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put bob: %d %s", rec.Code, rec.Body.String())
	}

	// P0-3: _update_by_query script rerouting ctx._index to unauthorized r84_dst_denied must return 403.
	ubqRec := doReqAsUserR84(t, srv, "bob_r84", "bob-pass-r84", http.MethodPost, "/r84_src/_update_by_query",
		`{"script":{"source":"ctx._index = 'r84_dst_denied'; ctx._source.val = 99;"}}`)
	if ubqRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized ctx._index reroute in _update_by_query, got %d: %s", ubqRec.Code, ubqRec.Body.String())
	}

	// P1-2: HEAD unauthorized index returns 403, wildcard HEAD only counts authorized indices.
	headRec := doReqAsUserR84(t, srv, "bob_r84", "bob-pass-r84", http.MethodHead, "/r84_dst_denied", "")
	if headRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on HEAD unauthorized index, got %d", headRec.Code)
	}
	headWild := doReqAsUserR84(t, srv, "bob_r84", "bob-pass-r84", http.MethodHead, "/r84_dst_*", "")
	if headWild.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on wildcard HEAD matching only unauthorized indices, got %d", headWild.Code)
	}

	// P1-5: bob without manage_api_key/manage_own_api_key must be denied POST /_security/api_key.
	akDeny := doReqAsUserR84(t, srv, "bob_r84", "bob-pass-r84", http.MethodPost, "/_security/api_key", `{"name":"bob_k1"}`)
	if akDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized POST /_security/api_key, got %d: %s", akDeny.Code, akDeny.Body.String())
	}

	// Grant manage_own_api_key and verify parent API key TTL capping.
	rec = doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", http.MethodPut, "/_security/role/r84_ak_role",
		`{"cluster":["manage_own_api_key"],"indices":[{"names":["r84_src"],"privileges":["read"]}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put ak role: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", http.MethodPut, "/_security/user/carol_r84",
		`{"password":"carol-pass-r84","roles":["r84_ak_role"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put carol: %d %s", rec.Code, rec.Body.String())
	}
	parentRec := doReqAsUserR84(t, srv, "carol_r84", "carol-pass-r84", http.MethodPost, "/_security/api_key", `{"name":"parent_k","expiration":"10m"}`)
	if parentRec.Code != http.StatusOK {
		t.Fatalf("create parent api key: %d %s", parentRec.Code, parentRec.Body.String())
	}
	var parentResp map[string]any
	_ = json.Unmarshal(parentRec.Body.Bytes(), &parentResp)
	parentExp, _ := toInt64(parentResp["expiration"])
	parentEnc, _ := parentResp["encoded"].(string)

	childReq := httptest.NewRequest(http.MethodPost, "/_security/api_key", bytes.NewBufferString(`{"name":"child_k","expiration":"30d"}`))
	childReq.Header.Set("Content-Type", "application/json")
	childReq.Header.Set("Authorization", "ApiKey "+parentEnc)
	childRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(childRec, childReq)
	if childRec.Code != http.StatusOK {
		t.Fatalf("create child api key: %d %s", childRec.Code, childRec.Body.String())
	}
	var childResp map[string]any
	_ = json.Unmarshal(childRec.Body.Bytes(), &childResp)
	childExp, _ := toInt64(childResp["expiration"])
	if childExp <= 0 || childExp > parentExp {
		t.Fatalf("expected child API key expiration (%d) capped to parent (%d)", childExp, parentExp)
	}

	// P1-6: cluster _cat/allocation must require cluster monitor/manage privilege (deny bob).
	catDeny := doReqAsUserR84(t, srv, "bob_r84", "bob-pass-r84", http.MethodGet, "/_cat/allocation", "")
	if catDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cluster _cat/allocation for index-only user, got %d: %s", catDeny.Code, catDeny.Body.String())
	}

	// P1-7: _doris/explain create_table_ddl must NOT leak FLS-excluded secret_col.
	expRec := doReqAsUserR84(t, srv, "bob_r84", "bob-pass-r84", http.MethodPost, "/r84_src/_doris/explain", `{"query":{"match_all":{}}}`)
	if expRec.Code != http.StatusOK {
		t.Fatalf("doris explain: %d %s", expRec.Code, expRec.Body.String())
	}
	if strings.Contains(expRec.Body.String(), "secret_col") {
		t.Fatalf("expected FLS-excluded field secret_col redacted from _doris/_explain DDL: %s", expRec.Body.String())
	}

	// P2-4: voting_exclusions dedup & cap; nodeShutdowns cap.
	for i := 0; i < 3; i++ {
		rVE := doReqAsUserR84(t, srv, "elastic", "admin-pass-r84", http.MethodPost, "/_cluster/voting_config_exclusions?node_ids=dup_node_1", "")
		if rVE.Code != http.StatusOK {
			t.Fatalf("voting exclusion %d: %d %s", i, rVE.Code, rVE.Body.String())
		}
	}
	srv.mu.RLock()
	veCount := 0
	for _, ex := range srv.votingExclusions {
		if ex["node_id"] == "dup_node_1" {
			veCount++
		}
	}
	srv.mu.RUnlock()
	if veCount != 1 {
		t.Fatalf("expected duplicate voting exclusion deduped to 1, got %d", veCount)
	}

	// Verify HTTP _disk_usage respects FLS.
	duRec := doReqAsUserR84(t, srv, "bob_r84", "bob-pass-r84", http.MethodPost, "/r84_src/_disk_usage?run_expensive_tasks=true", "")
	if duRec.Code != http.StatusOK {
		t.Fatalf("disk usage: %d %s", duRec.Code, duRec.Body.String())
	}
	if strings.Contains(duRec.Body.String(), "secret_col") {
		t.Fatalf("expected disk usage to exclude FLS field secret_col: %s", duRec.Body.String())
	}
}

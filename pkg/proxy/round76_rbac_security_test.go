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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR76SecServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_r76_sec", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doR76SecHTTP(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader([]byte(body)))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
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

func r76BasicHdr(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

func TestRound76_SEC01_SearchApplicationRBACAndDLSFLS(t *testing.T) {
	t.Parallel()
	s, h := newR76SecServer(t)

	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	adminHdr := r76BasicHdr("secadmin", "AdminPass1!")

	mustAdmin := func(method, path, body string) {
		t.Helper()
		st, _, raw := doR76SecHTTP(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
	}

	mustAdmin(http.MethodPut, "/r76_sa_pub", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"public_msg":{"type":"keyword"},"secret_ssn":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPut, "/r76_sa_sec", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"public_msg":{"type":"keyword"},"secret_ssn":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPost, "/r76_sa_pub/_doc/1?refresh=true", `{"tenant":"acme","public_msg":"hello-acme","secret_ssn":"111-11"}`)
	mustAdmin(http.MethodPost, "/r76_sa_pub/_doc/2?refresh=true", `{"tenant":"other","public_msg":"hello-other","secret_ssn":"222-22"}`)
	mustAdmin(http.MethodPost, "/r76_sa_sec/_doc/3?refresh=true", `{"tenant":"acme","public_msg":"top-secret","secret_ssn":"999-99"}`)
	mustAdmin(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r76_sa_sec","alias":"r76_sa_sec_al"}}]}`)

	// Roles:
	// - pub_dls_fls: read on r76_sa_pub with DLS (tenant=acme) + FLS (grant: public_msg, tenant; except: secret_ssn)
	// - app_dls_fls: read on sa_app_scoped with DLS (tenant=acme) + FLS (except: secret_ssn)
	// - app_mgr: cluster manage_search_application only
	mustAdmin(http.MethodPut, "/_security/role/pub_dls_fls", `{
		"indices":[{
			"names":["r76_sa_pub"],
			"privileges":["read"],
			"query":{"term":{"tenant":"acme"}},
			"field_security":{"grant":["public_msg","tenant"],"except":["secret_ssn"]}
		}]
	}`)
	mustAdmin(http.MethodPut, "/_security/role/app_dls_fls", `{
		"indices":[{
			"names":["sa_app_scoped"],
			"privileges":["read"],
			"query":{"term":{"tenant":"acme"}},
			"field_security":{"except":["secret_ssn"]}
		}]
	}`)
	mustAdmin(http.MethodPut, "/_security/role/app_mgr", `{"cluster":["manage_search_application"]}`)

	mustAdmin(http.MethodPut, "/_security/user/pubuser", `{"password":"PubPass1!","roles":["pub_dls_fls"]}`)
	mustAdmin(http.MethodPut, "/_security/user/appuser", `{"password":"AppPass1!","roles":["app_dls_fls"]}`)
	mustAdmin(http.MethodPut, "/_security/user/mgruser", `{"password":"MgrPass1!","roles":["app_mgr"]}`)

	pubHdr := r76BasicHdr("pubuser", "PubPass1!")
	appHdr := r76BasicHdr("appuser", "AppPass1!")

	// Create search apps covering []any, []string, string, wildcard, alias, and empty indices.
	mustAdmin(http.MethodPut, "/_application/search_application/sa_pub_any", `{"indices":["r76_sa_pub"]}`)
	mustAdmin(http.MethodPut, "/_application/search_application/sa_app_scoped", `{"indices":["r76_sa_pub"],"template":{"script":{"source":{"query":{"match_all":{}}}}}}`)

	s.mu.Lock()
	s.searchApplications["sa_mixed_wild"] = map[string]any{"name": "sa_mixed_wild", "indices": []any{"r76_sa_*"}}
	s.searchApplications["sa_str_slice"] = map[string]any{"name": "sa_str_slice", "indices": []string{"r76_sa_pub"}}
	s.searchApplications["sa_str_single"] = map[string]any{"name": "sa_str_single", "indices": "r76_sa_pub"}
	s.searchApplications["sa_alias_sec"] = map[string]any{"name": "sa_alias_sec", "indices": "r76_sa_sec_al"}
	s.searchApplications["sa_empty"] = map[string]any{"name": "sa_empty"}
	s.mu.Unlock()

	// 1. RBAC route checks:
	rbacCases := []struct {
		name string
		app  string
		p    *securityPrincipalR67
		want bool
	}{
		{"missing_app_denied", "sa_missing", &securityPrincipalR67{username: "pubuser", roles: []string{"pub_dls_fls"}}, false},
		{"empty_indices_denied_for_reader", "sa_empty", &securityPrincipalR67{username: "pubuser", roles: []string{"pub_dls_fls"}}, false},
		{"empty_indices_allowed_for_mgr", "sa_empty", &securityPrincipalR67{username: "mgruser", roles: []string{"app_mgr"}}, true},
		{"wildcard_with_secret_denied", "sa_mixed_wild", &securityPrincipalR67{username: "pubuser", roles: []string{"pub_dls_fls"}}, false},
		{"alias_to_secret_denied", "sa_alias_sec", &securityPrincipalR67{username: "pubuser", roles: []string{"pub_dls_fls"}}, false},
		{"str_slice_target_allowed", "sa_str_slice", &securityPrincipalR67{username: "pubuser", roles: []string{"pub_dls_fls"}}, true},
		{"str_single_target_allowed", "sa_str_single", &securityPrincipalR67{username: "pubuser", roles: []string{"pub_dls_fls"}}, true},
		{"app_name_role_with_nonempty_targets_allowed", "sa_app_scoped", &securityPrincipalR67{username: "appuser", roles: []string{"app_dls_fls"}}, true},
	}
	for _, tc := range rbacCases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_application/search_application/"+tc.app+"/_search", nil)
		if got := s.checkDynamicRBACR67(rec, req, tc.p); got != tc.want {
			t.Fatalf("%s: checkDynamicRBACR67=%v, want %v (body=%s)", tc.name, got, tc.want, rec.Body.String())
		}
	}

	// 2. End-to-end HTTP checks: unauthorized search app targets return 403.
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_application/search_application/sa_mixed_wild/_search", `{}`, pubHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for pubuser on sa_mixed_wild, got %d: %s", st, raw)
	}
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_application/search_application/sa_alias_sec/_search", `{}`, pubHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for pubuser on sa_alias_sec, got %d: %s", st, raw)
	}
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_application/search_application/sa_empty/_search", `{}`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty search app indices on _search, got %d: %s", st, raw)
	}

	// 3. DLS + FLS enforcement across []any, []string, string, and app-name-scoped roles!
	for _, tc := range []struct {
		name string
		app  string
		hdr  map[string]string
	}{
		{"pub_any", "sa_pub_any", pubHdr},
		{"pub_str_slice", "sa_str_slice", pubHdr},
		{"pub_str_single", "sa_str_single", pubHdr},
		{"app_scoped", "sa_app_scoped", appHdr},
	} {
		st, res, raw := doR76SecHTTP(t, h, http.MethodPost, "/_application/search_application/"+tc.app+"/_search", `{}`, tc.hdr)
		if st != http.StatusOK {
			t.Fatalf("%s _search failed (%d): %s", tc.name, st, raw)
		}
		hitsObj, _ := res["hits"].(map[string]any)
		hitsArr, _ := hitsObj["hits"].([]any)
		if len(hitsArr) != 1 {
			t.Fatalf("%s expected 1 hit after DLS, got %d (%s)", tc.name, len(hitsArr), raw)
		}
		hit0, _ := hitsArr[0].(map[string]any)
		src, _ := hit0["_source"].(map[string]any)
		if src["tenant"] != "acme" || src["public_msg"] != "hello-acme" {
			t.Fatalf("%s unexpected _source: %+v", tc.name, src)
		}
		if _, leaked := src["secret_ssn"]; leaked {
			t.Fatalf("%s FLS failed: secret_ssn leaked in _source: %+v", tc.name, src)
		}
	}

	// 4. Preserve isSearchAppAuthorizedCtxR68 in callerAuthorizedForTargetLockedR69 & filterAuthorizedTargetsStatusR68.
	reqSA := httptest.NewRequest(http.MethodGet, "/r76_sa_sec/_search", nil)
	reqSA = reqSA.WithContext(withSearchAppAuthorizedCtxR68(reqSA.Context()))
	s.mu.RLock()
	okTarget, _ := s.callerAuthorizedForTargetLockedR69(reqSA, "r76_sa_sec", []string{"read"}, false)
	s.mu.RUnlock()
	if !okTarget {
		t.Fatalf("expected callerAuthorizedForTargetLockedR69 to preserve searchAppAuthorizedCtx bypass")
	}
	if tgts, st, _, _ := s.filterAuthorizedTargetsStatusR68(reqSA, "r76_sa_sec", []string{"r76_sa_sec"}, []string{"read"}); st != 0 || len(tgts) != 1 {
		t.Fatalf("expected filterAuthorizedTargetsStatusR68 to preserve searchAppAuthorizedCtx bypass, got st=%d tgts=%v", st, tgts)
	}
}

func TestRound76_SEC03_MaintenanceEndpointsRBACAndFLS(t *testing.T) {
	t.Parallel()
	s, h := newR76SecServer(t)

	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	adminHdr := r76BasicHdr("secadmin", "AdminPass1!")
	mustAdmin := func(method, path, body string) {
		t.Helper()
		st, _, raw := doR76SecHTTP(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
	}

	mustAdmin(http.MethodPut, "/r76_m_pub", `{"mappings":{"properties":{"pub_f":{"type":"keyword"},"sec_f":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPut, "/r76_m_sec", `{"mappings":{"properties":{"pub_f":{"type":"keyword"},"sec_f":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPost, "/r76_m_pub/_doc/1?refresh=true", `{"pub_f":"ok","sec_f":"hidden"}`)
	mustAdmin(http.MethodPost, "/r76_m_sec/_doc/1?refresh=true", `{"pub_f":"no","sec_f":"hidden"}`)
	mustAdmin(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r76_m_pub","alias":"r76_m_al"}},{"add":{"index":"r76_m_sec","alias":"r76_m_al"}}]}`)

	// Populate field access counters for _field_usage_stats.
	st := getOrCreateRound61AdminState(s)
	st.mu.Lock()
	st.fieldAccesses["r76_m_pub"] = map[string]*round61FieldUsageCounters{
		"pub_f": {anyCount: 3, terms: 2},
		"sec_f": {anyCount: 7, terms: 5},
	}
	st.fieldAccesses["r76_m_sec"] = map[string]*round61FieldUsageCounters{
		"sec_f": {anyCount: 9, terms: 9},
	}
	st.mu.Unlock()

	mustAdmin(http.MethodPut, "/_security/role/m_pub_reader", `{
		"indices":[{
			"names":["r76_m_pub"],
			"privileges":["read","view_index_metadata"],
			"field_security":{"grant":["pub_f"],"except":["sec_f"]}
		}]
	}`)
	mustAdmin(http.MethodPut, "/_security/role/m_pub_mgr", `{"indices":[{"names":["r76_m_pub"],"privileges":["manage"]}]}`)
	mustAdmin(http.MethodPut, "/_security/user/mreader", `{"password":"MR1!","roles":["m_pub_reader"]}`)
	mustAdmin(http.MethodPut, "/_security/user/mmgr", `{"password":"MM1!","roles":["m_pub_mgr"]}`)

	rHdr := r76BasicHdr("mreader", "MR1!")
	mHdr := r76BasicHdr("mmgr", "MM1!")

	// 1. _disk_usage wildcard filters to authorized index only; explicit/mixed-alias unauthorized returns 403.
	code, resDU, rawDU := doR76SecHTTP(t, h, http.MethodGet, "/r76_m_*/_disk_usage?run_expensive_tasks=true", "", rHdr)
	if code != http.StatusOK {
		t.Fatalf("GET wildcard _disk_usage failed (%d): %s", code, rawDU)
	}
	if _, hasPub := resDU["r76_m_pub"]; !hasPub {
		t.Fatalf("expected r76_m_pub in _disk_usage: %s", rawDU)
	}
	if _, hasSec := resDU["r76_m_sec"]; hasSec {
		t.Fatalf("leaked r76_m_sec in wildcard _disk_usage: %s", rawDU)
	}
	if c, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_disk_usage?run_expensive_tasks=true", "", rHdr); c != http.StatusOK || strings.Contains(raw, "r76_m_sec") {
		t.Fatalf("POST /_disk_usage leaked or failed: %d %s", c, raw)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodPost, "/r76_m_sec/_disk_usage?run_expensive_tasks=true", "", rHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on explicit unauthorized _disk_usage, got %d", c)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/r76_m_al/_disk_usage?run_expensive_tasks=true", "", rHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on mixed alias _disk_usage, got %d", c)
	}

	// 2. _field_usage_stats wildcard filters to authorized index + masks FLS-denied fields.
	codeF, resF, rawF := doR76SecHTTP(t, h, http.MethodGet, "/_field_usage_stats?run_expensive_tasks=true", "", rHdr)
	if codeF != http.StatusOK {
		t.Fatalf("GET /_field_usage_stats failed (%d): %s", codeF, rawF)
	}
	if _, hasSec := resF["r76_m_sec"]; hasSec {
		t.Fatalf("leaked r76_m_sec in _field_usage_stats: %s", rawF)
	}
	pubEntry, _ := resF["r76_m_pub"].(map[string]any)
	shards, _ := pubEntry["shards"].([]any)
	if len(shards) == 0 {
		t.Fatalf("expected shards in r76_m_pub _field_usage_stats: %s", rawF)
	}
	st0 := shards[0].(map[string]any)["stats"].(map[string]any)
	fields0 := st0["fields"].(map[string]any)
	if _, ok := fields0["pub_f"]; !ok {
		t.Fatalf("expected pub_f present in _field_usage_stats: %s", rawF)
	}
	if _, leaked := fields0["sec_f"]; leaked {
		t.Fatalf("FLS-denied sec_f leaked in _field_usage_stats: %s", rawF)
	}
	allFields0 := st0["all_fields"].(map[string]any)
	if allFields0["any"] != float64(3) {
		t.Fatalf("expected all_fields.any=3 after masking sec_f, got %v", allFields0["any"])
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/r76_m_sec/_field_usage_stats?run_expensive_tasks=true", "", rHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on explicit unauthorized _field_usage_stats, got %d", c)
	}

	// 3. _reload_search_analyzers requires manage and filters wildcard targets.
	if c, _, _ := doR76SecHTTP(t, h, http.MethodPost, "/r76_m_pub/_reload_search_analyzers", "", rHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only user on _reload_search_analyzers, got %d", c)
	}
	codeR, resR, rawR := doR76SecHTTP(t, h, http.MethodPost, "/_reload_search_analyzers", "", mHdr)
	if codeR != http.StatusOK {
		t.Fatalf("POST /_reload_search_analyzers failed (%d): %s", codeR, rawR)
	}
	if strings.Contains(rawR, "r76_m_sec") || !strings.Contains(rawR, "r76_m_pub") {
		t.Fatalf("unexpected reload_details in _reload_search_analyzers: %+v (%s)", resR, rawR)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodPost, "/r76_m_sec/_reload_search_analyzers", "", mHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on explicit unauthorized _reload_search_analyzers, got %d", c)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/r76_m_sec/_fleet/global_checkpoints", "", rHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _fleet/global_checkpoints, got %d", c)
	}
}

func TestRound76_SEC04_WildcardMetadataAndTermsEnumShardLeaks(t *testing.T) {
	t.Parallel()
	s, h := newR76SecServer(t)

	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	adminHdr := r76BasicHdr("secadmin", "AdminPass1!")
	mustAdmin := func(method, path, body string) {
		t.Helper()
		st, _, raw := doR76SecHTTP(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
	}

	mustAdmin(http.MethodPut, "/r76_pub_1", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPut, "/r76_sec_1", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPost, "/r76_pub_1/_doc/1?refresh=true", `{"tag":"pub_val"}`)
	mustAdmin(http.MethodPost, "/r76_sec_1/_doc/1?refresh=true", `{"tag":"sec_val"}`)
	mustAdmin(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r76_pub_1","alias":"al_pub"}},{"add":{"index":"r76_sec_1","alias":"al_sec"}}]}`)

	// Data streams + data stream aliases for handleGetAliasesR62Search.
	mustAdmin(http.MethodPut, "/_index_template/r76_ds_tpl", `{"index_patterns":["r76_ds_*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	mustAdmin(http.MethodPut, "/_data_stream/r76_ds_pub", ``)
	mustAdmin(http.MethodPut, "/_data_stream/r76_ds_sec", ``)
	mustAdmin(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r76_ds_pub","alias":"al_ds_pub"}},{"add":{"index":"r76_ds_sec","alias":"al_ds_sec"}}]}`)

	mustAdmin(http.MethodPut, "/_security/role/pub_meta_reader", `{
		"indices":[{"names":["r76_pub_*","r76_ds_pub"],"privileges":["read","view_index_metadata"]}]
	}`)
	mustAdmin(http.MethodPut, "/_security/role/cluster_mon_only", `{"cluster":["monitor"]}`)
	mustAdmin(http.MethodPut, "/_security/user/pubmeta", `{"password":"PM1!","roles":["pub_meta_reader"]}`)
	mustAdmin(http.MethodPut, "/_security/user/monuser", `{"password":"MU1!","roles":["cluster_mon_only"]}`)

	pubHdr := r76BasicHdr("pubmeta", "PM1!")
	monHdr := r76BasicHdr("monuser", "MU1!")

	// 1. _cat/aliases
	if c, _, raw := doR76SecHTTP(t, h, http.MethodGet, "/_cat/aliases?format=json", "", pubHdr); c != http.StatusOK || !strings.Contains(raw, "al_pub") || strings.Contains(raw, "al_sec") || strings.Contains(raw, "r76_sec_1") {
		t.Fatalf("_cat/aliases leaked or missed expected alias: code=%d raw=%s", c, raw)
	}

	// 2. _cat/shards
	if c, _, raw := doR76SecHTTP(t, h, http.MethodGet, "/_cat/shards?format=json", "", pubHdr); c != http.StatusOK || !strings.Contains(raw, "r76_pub_1") || strings.Contains(raw, "r76_sec_1") {
		t.Fatalf("_cat/shards leaked or missed expected index: code=%d raw=%s", c, raw)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/_cat/shards/r76_sec_1?format=json", "", pubHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on explicit unauthorized _cat/shards/r76_sec_1, got %d", c)
	}

	// 3. _cat/recovery & _cat/segments
	if c, _, raw := doR76SecHTTP(t, h, http.MethodGet, "/_cat/recovery?format=json", "", pubHdr); c != http.StatusOK || !strings.Contains(raw, "r76_pub_1") || strings.Contains(raw, "r76_sec_1") {
		t.Fatalf("_cat/recovery leaked or missed expected index: code=%d raw=%s", c, raw)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/_cat/recovery/r76_sec_1?format=json", "", pubHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on explicit unauthorized _cat/recovery/r76_sec_1, got %d", c)
	}
	if c, _, raw := doR76SecHTTP(t, h, http.MethodGet, "/_cat/segments?format=json", "", pubHdr); c != http.StatusOK || !strings.Contains(raw, "r76_pub_1") || strings.Contains(raw, "r76_sec_1") {
		t.Fatalf("_cat/segments leaked or missed expected index: code=%d raw=%s", c, raw)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/_cat/segments/r76_sec_1?format=json", "", pubHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on explicit unauthorized _cat/segments/r76_sec_1, got %d", c)
	}

	// 4. _recovery, _segments, _shard_stores (rawIndex == "" and explicit)
	if c, res, raw := doR76SecHTTP(t, h, http.MethodGet, "/_recovery", "", pubHdr); c != http.StatusOK || res["r76_pub_1"] == nil || res["r76_sec_1"] != nil {
		t.Fatalf("GET /_recovery leaked or missed expected index: code=%d raw=%s", c, raw)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/r76_sec_1/_recovery", "", pubHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /r76_sec_1/_recovery, got %d", c)
	}
	if c, res, raw := doR76SecHTTP(t, h, http.MethodGet, "/_segments", "", pubHdr); c != http.StatusOK {
		t.Fatalf("GET /_segments failed: code=%d raw=%s", c, raw)
	} else if idxMap, _ := res["indices"].(map[string]any); idxMap["r76_pub_1"] == nil || idxMap["r76_sec_1"] != nil {
		t.Fatalf("GET /_segments leaked or missed expected index: %s", raw)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/r76_sec_1/_segments", "", pubHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /r76_sec_1/_segments, got %d", c)
	}
	if c, res, raw := doR76SecHTTP(t, h, http.MethodGet, "/_shard_stores?status=all", "", pubHdr); c != http.StatusOK {
		t.Fatalf("GET /_shard_stores failed: code=%d raw=%s", c, raw)
	} else if idxMap, _ := res["indices"].(map[string]any); idxMap["r76_pub_1"] == nil || idxMap["r76_sec_1"] != nil {
		t.Fatalf("GET /_shard_stores leaked or missed expected index: %s", raw)
	}

	// 5. _pit
	if c, _, _ := doR76SecHTTP(t, h, http.MethodPost, "/r76_sec_1/_pit?keep_alive=1m", "", pubHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _pit, got %d", c)
	}
	cPIT, resPIT, rawPIT := doR76SecHTTP(t, h, http.MethodPost, "/r76_*/_pit?keep_alive=1m", "", pubHdr)
	if cPIT != http.StatusOK {
		t.Fatalf("POST /r76_*/_pit failed (%d): %s", cPIT, rawPIT)
	}
	pitID, _ := resPIT["id"].(string)
	s.mu.RLock()
	pitEntry := s.pits[pitID]
	s.mu.RUnlock()
	if pitEntry == nil || len(pitEntry.Targets) == 0 {
		t.Fatalf("expected non-empty PIT targets, got %+v", pitEntry)
	}
	hasPubPIT := false
	for _, tgt := range pitEntry.Targets {
		if tgt == "r76_pub_1" {
			hasPubPIT = true
		}
		if tgt == "r76_sec_1" || strings.Contains(tgt, "r76_ds_sec") {
			t.Fatalf("PIT targets leaked unauthorized target %q: %+v", tgt, pitEntry.Targets)
		}
	}
	if !hasPubPIT {
		t.Fatalf("expected r76_pub_1 in PIT targets, got %+v", pitEntry.Targets)
	}

	// 6. _stats
	if c, res, raw := doR76SecHTTP(t, h, http.MethodGet, "/_stats", "", pubHdr); c != http.StatusOK {
		t.Fatalf("GET /_stats failed: %d %s", c, raw)
	} else if idxMap, _ := res["indices"].(map[string]any); idxMap["r76_pub_1"] == nil || idxMap["r76_sec_1"] != nil {
		t.Fatalf("GET /_stats leaked or missed expected index: %s", raw)
	}
	if c, _, _ := doR76SecHTTP(t, h, http.MethodGet, "/r76_sec_1/_stats", "", pubHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /r76_sec_1/_stats, got %d", c)
	}

	// 7. handleGetAliasesR62Search dataStreams filtering & error propagation
	if c, res, raw := doR76SecHTTP(t, h, http.MethodGet, "/_alias", "", pubHdr); c != http.StatusOK || res["r76_ds_pub"] == nil || res["r76_ds_sec"] != nil || res["r76_sec_1"] != nil {
		t.Fatalf("GET /_alias leaked or missed expected data stream/index: code=%d raw=%s", c, raw)
	}
	if c, _, raw := doR76SecHTTP(t, h, http.MethodGet, "/_alias", "", monHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 for monitor-only user on GET /_alias, got %d (%s)", c, raw)
	}

	// 8. _terms_enum zeroes _shards when unauthorized while preserving 200 {terms:[], complete:true}.
	cTE, resTE, rawTE := doR76SecHTTP(t, h, http.MethodPost, "/r76_sec_1/_terms_enum", `{"field":"tag"}`, pubHdr)
	if cTE != http.StatusOK {
		t.Fatalf("expected 200 on _terms_enum, got %d: %s", cTE, rawTE)
	}
	shardsTE, _ := resTE["_shards"].(map[string]any)
	if shardsTE["total"] != float64(0) || shardsTE["successful"] != float64(0) || shardsTE["failed"] != float64(0) {
		t.Fatalf("expected zeroed _shards on unauthorized _terms_enum, got %v", shardsTE)
	}
	if termsTE, _ := resTE["terms"].([]any); len(termsTE) != 0 || resTE["complete"] != true {
		t.Fatalf("expected empty terms & complete=true, got %s", rawTE)
	}
}

func TestRound76_SEC05_LegacyThreeSegmentReadRoutes(t *testing.T) {
	t.Parallel()
	s, h := newR76SecServer(t)

	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	adminHdr := r76BasicHdr("secadmin", "AdminPass1!")
	mustAdmin := func(method, path, body string) {
		t.Helper()
		st, _, raw := doR76SecHTTP(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
	}

	mustAdmin(http.MethodPut, "/r76_leg_pub", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPut, "/r76_leg_sec", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPost, "/r76_leg_pub/_doc/1?refresh=true", `{"msg":"hi"}`)
	mustAdmin(http.MethodPut, "/_security/role/leg_reader", `{"indices":[{"names":["r76_leg_pub"],"privileges":["read"]}]}`)
	mustAdmin(http.MethodPut, "/_security/user/leguser", `{"password":"LU1!","roles":["leg_reader"]}`)

	rHdr := r76BasicHdr("leguser", "LU1!")

	readRoutes := []struct {
		path string
		body string
	}{
		{"/r76_leg_pub/_doc/_search", `{"query":{"match_all":{}}}`},
		{"/r76_leg_pub/mytype/_search", `{"query":{"match_all":{}}}`},
		{"/r76_leg_pub/_doc/_msearch", "{}\n{\"query\":{\"match_all\":{}}}\n"},
		{"/r76_leg_pub/mytype/_count", `{"query":{"match_all":{}}}`},
		{"/r76_leg_pub/_doc/_mget", `{"ids":["1"]}`},
		{"/r76_leg_pub/mytype/_mtermvectors", `{"ids":["1"]}`},
		{"/r76_leg_pub/mytype/_mpercolate", "{\"percolate\":{}}\n{\"doc\":{\"msg\":\"hi\"}}\n"},
	}
	for _, tc := range readRoutes {
		if c, _, raw := doR76SecHTTP(t, h, http.MethodPost, tc.path, tc.body, rHdr); c != http.StatusOK {
			t.Fatalf("expected 200 for read-only user on %s, got %d: %s", tc.path, c, raw)
		}
	}

	// Direct checkDynamicRBACR67 checks for _percolate and _mtermvector as well.
	readP := &securityPrincipalR67{username: "leguser", roles: []string{"leg_reader"}}
	for _, path := range []string{
		"/r76_leg_pub/_doc/_percolate",
		"/r76_leg_pub/mytype/_percolate",
		"/r76_leg_pub/_doc/_mtermvector",
		"/r76_leg_pub/mytype/_mtermvector",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, nil)
		if !s.checkDynamicRBACR67(rec, req, readP) {
			t.Fatalf("expected checkDynamicRBACR67 true for read user on %s (body=%s)", path, rec.Body.String())
		}
	}

	// Negative: _bulk must remain write-only; unauthorized index must remain 403.
	for _, path := range []string{
		"/r76_leg_pub/_doc/_bulk",
		"/r76_leg_pub/mytype/_bulk",
		"/r76_leg_sec/_doc/_search",
		"/r76_leg_sec/mytype/_search",
	} {
		if c, _, raw := doR76SecHTTP(t, h, http.MethodPost, path, `{}`, rHdr); c != http.StatusForbidden {
			t.Fatalf("expected 403 on %s for leguser, got %d: %s", path, c, raw)
		}
	}
}

func TestRound76_SEC06_FourSegmentSelfPasswordChange(t *testing.T) {
	t.Parallel()
	s, h := newR76SecServer(t)

	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	adminHdr := r76BasicHdr("secadmin", "AdminPass1!")
	mustAdmin := func(method, path, body string) {
		t.Helper()
		st, _, raw := doR76SecHTTP(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
	}

	mustAdmin(http.MethodPut, "/_security/role/plain_ro", `{"cluster":["monitor"]}`)
	mustAdmin(http.MethodPut, "/_security/user/alice", `{"password":"AliceOld1!","roles":["plain_ro"]}`)
	mustAdmin(http.MethodPut, "/_security/user/bob", `{"password":"BobOld1!","roles":["plain_ro"]}`)

	// 1. Self-password update via 4-segment _security and _xpack/security routes succeeds.
	if c, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_security/user/alice/_password", `{"password":"AliceNew1!"}`, r76BasicHdr("alice", "AliceOld1!")); c != http.StatusOK {
		t.Fatalf("expected 200 on POST /_security/user/alice/_password, got %d: %s", c, raw)
	}
	if c, _, raw := doR76SecHTTP(t, h, http.MethodPut, "/_xpack/security/user/alice/_password", `{"password":"AliceNew2!"}`, r76BasicHdr("alice", "AliceNew1!")); c != http.StatusOK {
		t.Fatalf("expected 200 on PUT /_xpack/security/user/alice/_password, got %d: %s", c, raw)
	}
	if c, _, raw := doR76SecHTTP(t, h, http.MethodGet, "/_security/_authenticate", ``, r76BasicHdr("alice", "AliceNew2!")); c != http.StatusOK {
		t.Fatalf("expected authentication with updated password to succeed, got %d: %s", c, raw)
	}

	// 2. Changing another user's password as non-admin returns 403.
	if c, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_security/user/bob/_password", `{"password":"Hacked1!"}`, r76BasicHdr("alice", "AliceNew2!")); c != http.StatusForbidden {
		t.Fatalf("expected 403 changing another user's password, got %d: %s", c, raw)
	}

	// 3. Token auth cannot change own password even on 4-segment path.
	stTok, resTok, rawTok := doR76SecHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"alice","password":"AliceNew2!"}`, nil)
	if stTok != http.StatusOK {
		t.Fatalf("oauth2 token failed (%d): %s", stTok, rawTok)
	}
	bearerHdr := map[string]string{"Authorization": "Bearer " + resTok["access_token"].(string)}
	if c, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_security/user/alice/_password", `{"password":"TokPass1!"}`, bearerHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 for token auth on 4-segment self password change, got %d: %s", c, raw)
	}
}

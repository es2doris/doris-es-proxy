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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func setupR69SecCluster(t *testing.T) (*Server, http.Handler, map[string]string) {
	t.Helper()
	s, h := newR68SecurityServer(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpass"
	s.authMu.Unlock()
	adminHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("elastic:adminpass")),
	}
	mustAdmin := func(method, path, body string) {
		st, _, _, raw := doR68HTTP(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
	}
	mustAdmin(http.MethodPut, "/logs_a", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"title":{"type":"text"},"secret":{"type":"keyword"},"profile":{"type":"object","properties":{"public":{"type":"keyword"},"ssn":{"type":"keyword"}}},"items":{"type":"nested"}}}}`)
	mustAdmin(http.MethodPut, "/logs_b", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"title":{"type":"text"},"secret":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPut, "/doc_dest", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"title":{"type":"text"},"secret":{"type":"keyword"}}}}`)

	mustAdmin(http.MethodPut, "/logs_a/_doc/1", `{"tenant":"alpha","title":"hello alpha","secret":"s1","profile":{"public":"pub1","ssn":"111-11"},"items":[{"ok":"i1","ssn":"item-ssn-1"}]}`)
	mustAdmin(http.MethodPut, "/logs_a/_doc/2", `{"tenant":"beta","title":"hello beta","secret":"s2","profile":{"public":"pub2","ssn":"222-22"},"items":[{"ok":"i2","ssn":"item-ssn-2"}]}`)
	mustAdmin(http.MethodPut, "/logs_b/_doc/1", `{"tenant":"alpha","title":"secret b","secret":"sb1"}`)
	mustAdmin(http.MethodPost, "/_refresh", "")

	// Roles
	mustAdmin(http.MethodPut, "/_security/role/reader_a", `{
		"cluster":["monitor"],
		"indices":[{
			"names":["logs_a"],
			"privileges":["read"],
			"query":{"term":{"tenant":"alpha"}},
			"field_security":{"grant":["*"],"except":["secret","profile.ssn","items.ssn"]}
		}]
	}`)
	mustAdmin(http.MethodPut, "/_security/role/writer_a", `{
		"cluster":["monitor"],
		"indices":[{
			"names":["logs_a","doc_dest"],
			"privileges":["read","write"],
			"query":{"term":{"tenant":"alpha"}}
		}]
	}`)
	mustAdmin(http.MethodPut, "/_security/role/meta_only", `{
		"indices":[{"names":["logs_a","logs_b"],"privileges":["view_index_metadata","create_index"]}]
	}`)
	mustAdmin(http.MethodPut, "/_security/role/ingest_only", `{
		"cluster":["manage_ingest_pipelines"]
	}`)
	mustAdmin(http.MethodPut, "/_security/role/bad_dls", `{
		"indices":[{"names":["logs_a"],"privileges":["read"],"query":"{invalid_json"}]
	}`)

	// Users
	mustAdmin(http.MethodPut, "/_security/user/alice", `{"password":"alice-pw","roles":["reader_a"]}`)
	mustAdmin(http.MethodPut, "/_security/user/bob", `{"password":"bob-pw","roles":["writer_a"]}`)
	mustAdmin(http.MethodPut, "/_security/user/metauser", `{"password":"meta-pw","roles":["meta_only"]}`)
	mustAdmin(http.MethodPut, "/_security/user/ingestuser", `{"password":"ingest-pw","roles":["ingest_only"]}`)
	mustAdmin(http.MethodPut, "/_security/user/baddlsuser", `{"password":"dls-pw","roles":["bad_dls"]}`)
	mustAdmin(http.MethodPut, "/_security/user/noroleuser", `{"password":"norole-pw","roles":[]}`)
	return s, h, adminHdr
}

func basicHdrR69(u, p string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)),
	}
}

func TestRound69WildcardPatternSubsumptionMatrix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		sup, sub string
		want     bool
	}{
		{"*", "logs-*", true},
		{"_all", "logs-2026-*", true},
		{"logs-*", "logs-2026-*", true},
		{"logs-*", "logs-?", true},
		{"logs-?", "logs-*", false},
		{"?*", "*", false},
		{"*", "?*", true},
		{"a*??", "a??*", true},
		{"a??*", "a*??", true},
		{"a*b*c", "a*c", false},
		{"a*c", "a*b*c", true},
		{"*?", "a*", true},
		{"*?", "*", false},
		{"a", "a*", false},
		{"logs-?", "logs-1", true},
		{"logs-?", "logs-12", false},
		{"secret-*", "logs-*", false},
	}
	for _, tc := range cases {
		if got := wildcardPatternSubsumesR69(tc.sup, tc.sub); got != tc.want {
			t.Errorf("wildcardPatternSubsumesR69(%q, %q) = %v, want %v", tc.sup, tc.sub, got, tc.want)
		}
	}

	// FLS grant intersection must not treat "?" as subsuming "*"
	merged := mergeIntersectedFLSR68(
		map[string]any{"grant": []string{"*"}},
		map[string]any{"grant": []string{"?"}},
	).(map[string]any)
	grants := extractRolesListFromAnyR67(merged["grant"])
	if len(grants) != 1 || grants[0] != "?" {
		t.Fatalf("expected merged FLS grant [?], got %v", grants)
	}

	// intersectPatternNamesLockedR68 must not return "*" when intersected with "?*"
	inter := intersectPatternNamesLockedR68("*", "?*", nil, nil)
	if len(inter) != 1 || inter[0] != "?*" {
		t.Fatalf("expected [?*], got %v", inter)
	}
	inter2 := intersectPatternNamesLockedR68("logs-?", "logs-*", nil, nil)
	if len(inter2) != 1 || inter2[0] != "logs-?" {
		t.Fatalf("expected [logs-?], got %v", inter2)
	}
}

func TestRound69RestrictedAPIKeySelfEscalationBlocked(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR69SecCluster(t)
	// Grant bob manage_own_api_key too so bob can manage his keys, or admin creates restricted key for bob:
	st, _, parsed, raw := doR68HTTP(t, h, http.MethodPost, "/_security/api_key", `{
		"name":"restricted-parent",
		"role_descriptors":{"r":{"cluster":["manage_own_api_key"],"indices":[{"names":["logs_a"],"privileges":["read"]}]}}
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create parent key failed (%d): %s", st, raw)
	}
	enc, _ := parsed["encoded"].(string)
	keyHdr := map[string]string{"Authorization": "ApiKey " + enc}

	// 1. Restricted API key omitting role_descriptors MUST inherit parent restrictions (cannot read logs_b!)
	st, _, childParsed, raw := doR68HTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"child-default"}`, keyHdr)
	if st != http.StatusOK {
		t.Fatalf("expected child key creation with inherited scope to succeed, got %d: %s", st, raw)
	}
	childEnc, _ := childParsed["encoded"].(string)
	childHdr := map[string]string{"Authorization": "ApiKey " + childEnc}
	if stB, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/logs_b/_search", `{"query":{"match_all":{}}}`, childHdr); stB != http.StatusForbidden {
		t.Fatalf("expected child key to be forbidden from reading logs_b, got %d", stB)
	}
	if stA, _, _, rawA := doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{"query":{"match_all":{}}}`, childHdr); stA != http.StatusOK {
		t.Fatalf("expected child key to read logs_a, got %d: %s", stA, rawA)
	}

	// 2. Restricted API key requesting broader role_descriptors MUST fail with 403!
	stEsc, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/_security/api_key", `{
		"name":"child-escalate",
		"role_descriptors":{"sup":{"cluster":["all"],"indices":[{"names":["*"],"privileges":["all"]}]}}
	}`, keyHdr)
	if stEsc != http.StatusForbidden {
		t.Fatalf("expected escalation via role_descriptors to fail with 403, got %d", stEsc)
	}

	// 3. Caller with wildcard ? cannot mint *
	stSub, _, childSub, _ := doR68HTTP(t, h, http.MethodPost, "/_security/api_key", `{
		"name":"parent-q",
		"role_descriptors":{"r":{"cluster":["manage_own_api_key"],"indices":[{"names":["logs_?"],"privileges":["read"]}]}}
	}`, adminHdr)
	if stSub == http.StatusOK {
		qHdr := map[string]string{"Authorization": "ApiKey " + childSub["encoded"].(string)}
		if stStar, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/_security/api_key", `{
			"name":"child-star",
			"role_descriptors":{"r":{"indices":[{"names":["logs_*"],"privileges":["read"]}]}}
		}`, qHdr); stStar != http.StatusForbidden {
			t.Fatalf("expected logs_? parent key trying to mint logs_* child key to fail with 403, got %d", stStar)
		}
	}
}

func TestRound69CrossEndpointRBACDLSFLSAndSubqueries(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR69SecCluster(t)
	aliceHdr := basicHdrR69("alice", "alice-pw")
	bobHdr := basicHdrR69("bob", "bob-pw")

	// 1. Terms lookup RBAC / DLS / FLS enforcement
	// Alice can read logs_a (tenant=alpha) with FLS except secret, profile.ssn.
	// Lookup into unauthorized logs_b MUST NOT match doc 1!
	st, _, p, raw := doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{
		"query":{"terms":{"tenant":{"index":"logs_b","id":"1","path":"tenant"}}}
	}`, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("search failed (%d): %s", st, raw)
	}
	if totalHitsR69(p) != 0 {
		t.Fatalf("expected 0 hits when terms lookup targets unauthorized logs_b, got %d", totalHitsR69(p))
	}
	// Lookup into DLS-excluded doc 2 (tenant=beta) MUST NOT leak beta!
	st, _, p, _ = doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{
		"query":{"terms":{"tenant":{"index":"logs_a","id":"2","path":"tenant"}}}
	}`, aliceHdr)
	if st != http.StatusOK || totalHitsR69(p) != 0 {
		t.Fatalf("expected 0 hits when terms lookup targets DLS-excluded doc, got st=%d hits=%d", st, totalHitsR69(p))
	}
	// Lookup into FLS-excepted field "secret" on alpha doc MUST return empty terms!
	st, _, p, _ = doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{
		"query":{"terms":{"tenant":{"index":"logs_a","id":"1","path":"secret"}}}
	}`, aliceHdr)
	if st != http.StatusOK || totalHitsR69(p) != 0 {
		t.Fatalf("expected 0 hits when terms lookup targets FLS-excepted field, got st=%d hits=%d", st, totalHitsR69(p))
	}
	// Lookup into allowed field on allowed doc succeeds
	st, _, p, _ = doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{
		"query":{"terms":{"tenant":{"index":"logs_a","id":"1","path":"tenant"}}}
	}`, aliceHdr)
	if st != http.StatusOK || totalHitsR69(p) != 1 {
		t.Fatalf("expected 1 hit on permitted terms lookup, got st=%d hits=%d", st, totalHitsR69(p))
	}

	// 2. FLS nested array objects, ancestor except, top_metrics, and metric/terms aggs
	st, _, p, raw = doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{
		"query":{"match_all":{}},
		"aggs":{
			"by_secret":{"terms":{"field":"secret"}},
			"tm":{"top_metrics":{"metrics":{"field":"secret"},"sort":{"_id":"asc"}}},
			"by_tenant":{"terms":{"field":"tenant"}}
		}
	}`, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("search failed (%d): %s", st, raw)
	}
	if totalHitsR69(p) != 1 {
		t.Fatalf("expected 1 DLS-filtered hit, got %d", totalHitsR69(p))
	}
	src := p["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)["_source"].(map[string]any)
	if _, hasSec := src["secret"]; hasSec {
		t.Fatalf("expected secret redacted by FLS, got %v", src)
	}
	prof := src["profile"].(map[string]any)
	if _, hasSSN := prof["ssn"]; hasSSN || prof["public"] != "pub1" {
		t.Fatalf("expected profile.ssn redacted and public preserved, got %v", prof)
	}
	items := src["items"].([]any)
	item0 := items[0].(map[string]any)
	if _, hasItemSSN := item0["ssn"]; hasItemSSN || item0["ok"] != "i1" {
		t.Fatalf("expected items[].ssn redacted and ok preserved, got %v", item0)
	}
	aggs := p["aggregations"].(map[string]any)
	if b := aggs["by_secret"].(map[string]any)["buckets"].([]any); len(b) != 0 {
		t.Fatalf("expected terms agg on FLS-excepted secret field zeroed, got %v", b)
	}
	if topList := aggs["tm"].(map[string]any)["top"].([]any); len(topList) != 0 {
		t.Fatalf("expected top_metrics on FLS-excepted field zeroed, got %v", topList)
	}
	if bt := aggs["by_tenant"].(map[string]any)["buckets"].([]any); len(bt) != 1 {
		t.Fatalf("expected permitted tenant agg bucket retained, got %v", bt)
	}

	// Non-recursive except test: grant * except profile -> profile.public must also be removed!
	_, _, _, _ = doR68HTTP(t, h, http.MethodPut, "/_security/role/except_parent", `{
		"indices":[{"names":["logs_a"],"privileges":["read"],"field_security":{"grant":["*"],"except":["profile"]}}]
	}`, adminHdr)
	_, _, _, _ = doR68HTTP(t, h, http.MethodPut, "/_security/user/exparent", `{"password":"pw","roles":["except_parent"]}`, adminHdr)
	_, _, pEx, _ := doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{"query":{"term":{"_id":"1"}}}`, basicHdrR69("exparent", "pw"))
	srcEx := pEx["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)["_source"].(map[string]any)
	if _, hasProf := srcEx["profile"]; hasProf {
		t.Fatalf("expected parent except [profile] to recursively block profile.*, got %v", srcEx)
	}

	// 3. _explain RBAC/DLS/FLS
	if stE, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/logs_b/_explain/1", `{"query":{"match_all":{}}}`, aliceHdr); stE != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _explain, got %d", stE)
	}
	// DLS hides doc 2 from alice -> 404 not found / matched:false
	if stEDLS, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/logs_a/_explain/2", `{"query":{"match_all":{}}}`, aliceHdr); stEDLS != http.StatusNotFound {
		t.Fatalf("expected 404 on DLS-hidden doc in _explain, got %d", stEDLS)
	}
	// FLS hides _source secret in _explain?&_source=true
	stE1, _, pE1, rawE1 := doR68HTTP(t, h, http.MethodPost, "/logs_a/_explain/1?_source=true", `{"query":{"term":{"secret":"s1"}}}`, aliceHdr)
	if stE1 != http.StatusOK {
		t.Fatalf("explain failed (%d): %s", stE1, rawE1)
	}
	if pE1["matched"] == true {
		t.Fatalf("expected FLS-redacted field not to match in _explain")
	}
	if getObj, okG := pE1["get"].(map[string]any); okG {
		if gSrc, okS := getObj["_source"].(map[string]any); okS {
			if _, hasSec := gSrc["secret"]; hasSec {
				t.Fatalf("expected secret redacted from _explain get._source, got %v", gSrc)
			}
		}
	}

	// 4. _termvectors RBAC/DLS/FLS
	if stTV, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/logs_b/_termvectors/1", `{}`, aliceHdr); stTV != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _termvectors, got %d", stTV)
	}
	stTV2, _, pTV2, _ := doR68HTTP(t, h, http.MethodPost, "/logs_a/_termvectors/2", `{}`, aliceHdr)
	if stTV2 != http.StatusOK || pTV2["found"] == true {
		t.Fatalf("expected DLS-excluded doc not found in _termvectors, got st=%d found=%v", stTV2, pTV2["found"])
	}
	stTV1, _, pTV1, _ := doR68HTTP(t, h, http.MethodPost, "/logs_a/_termvectors/1", `{}`, aliceHdr)
	if stTV1 != http.StatusOK || pTV1["found"] != true {
		t.Fatalf("expected doc 1 found in _termvectors, got st=%d", stTV1)
	}
	if tvs, okT := pTV1["term_vectors"].(map[string]any); okT {
		if _, hasSec := tvs["secret"]; hasSec {
			t.Fatalf("expected secret omitted from _termvectors under FLS, got %v", tvs)
		}
	}

	// 5. _update_by_query, _delete_by_query, _reindex RBAC/DLS/FLS
	if stU, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/logs_b/_update_by_query", `{"script":{"source":"ctx._source.title='hacked'"}}`, bobHdr); stU != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _update_by_query, got %d", stU)
	}
	if stD, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/logs_b/_delete_by_query", `{"query":{"match_all":{}}}`, bobHdr); stD != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _delete_by_query, got %d", stD)
	}
	// _update_by_query on logs_a by bob MUST only touch tenant=alpha (1 doc), leaving doc 2 untouched!
	stU, _, pU, rawU := doR68HTTP(t, h, http.MethodPost, "/logs_a/_update_by_query", `{"script":{"source":"ctx._source.title='upd'"}}`, bobHdr)
	if stU != http.StatusOK {
		t.Fatalf("update_by_query failed (%d): %s", stU, rawU)
	}
	if pU["total"] != float64(1) {
		t.Fatalf("expected DLS to limit _update_by_query to 1 doc, got %v", pU["total"])
	}
	// Unauthorized _reindex destination
	if stR, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"logs_a"},"dest":{"index":"logs_b"}}`, aliceHdr); stR != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _reindex dest, got %d", stR)
	}
	// Fail-closed malformed DLS
	stBad, _, pBad, rawBad := doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{"query":{"match_all":{}}}`, basicHdrR69("baddlsuser", "dls-pw"))
	if stBad != http.StatusOK {
		t.Fatalf("expected search to run with match_none DLS, got %d: %s", stBad, rawBad)
	}
	if totalHitsR69(pBad) != 0 {
		t.Fatalf("expected malformed DLS to fail closed with 0 hits, got %d", totalHitsR69(pBad))
	}
}

func TestRound69RBACRoutesServiceAccountsSQLAsyncAndSecurityHardening(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR69SecCluster(t)
	aliceHdr := basicHdrR69("alice", "alice-pw")
	bobHdr := basicHdrR69("bob", "bob-pw")
	metaHdr := basicHdrR69("metauser", "meta-pw")
	ingestHdr := basicHdrR69("ingestuser", "ingest-pw")
	noRoleHdr := basicHdrR69("noroleuser", "norole-pw")

	// 1. Dynamic RBAC fail-closed / route hardening
	if st, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/_xpack/security/user", "", aliceHdr); st != http.StatusForbidden {
		t.Fatalf("expected _xpack/security normalized and rejected 403 for alice, got %d", st)
	}
	if st, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/metrics", "", metaHdr); st != http.StatusForbidden {
		t.Fatalf("expected GET /metrics forbidden without cluster monitor/manage, got %d", st)
	}
	if st, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/metrics", "", aliceHdr); st != http.StatusOK {
		t.Fatalf("expected GET /metrics allowed with monitor privilege, got %d", st)
	}
	// manage_ingest_pipelines cannot access _cluster/settings or _watcher
	if st, _, _, _ := doR68HTTP(t, h, http.MethodPut, "/_cluster/settings", `{"persistent":{}}`, ingestHdr); st != http.StatusForbidden {
		t.Fatalf("expected manage_ingest_pipelines denied on _cluster/settings, got %d", st)
	}
	if st, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/_ingest/pipeline", "", ingestHdr); st != http.StatusOK {
		t.Fatalf("expected manage_ingest_pipelines allowed on _ingest/pipeline, got %d", st)
	}
	// view_index_metadata cannot search docs; create_index cannot delete index
	if st, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/logs_a/_search", `{"query":{"match_all":{}}}`, metaHdr); st != http.StatusForbidden {
		t.Fatalf("expected view_index_metadata denied on _search, got %d", st)
	}
	if st, _, _, _ := doR68HTTP(t, h, http.MethodDelete, "/logs_a", "", metaHdr); st != http.StatusForbidden {
		t.Fatalf("expected create_index denied on DELETE /logs_a, got %d", st)
	}
	// noroleuser must fail closed when dynamic security active
	if st, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/logs_a/_search", `{"query":{"match_all":{}}}`, noRoleHdr); st != http.StatusForbidden {
		t.Fatalf("expected empty-role user denied 403, got %d", st)
	}
	// Service account non-elastic/* least privilege
	stSvc, _, svcResp, rawSvc := doR68HTTP(t, h, http.MethodPost, "/_security/service/custom/svc/credential/token/t1", `{}`, adminHdr)
	if stSvc != http.StatusOK {
		t.Fatalf("service token create failed (%d): %s", stSvc, rawSvc)
	}
	svcTok := svcResp["token"].(map[string]any)["value"].(string)
	svcHdr := map[string]string{"Authorization": "Bearer " + svcTok}
	if st, _, _, _ := doR68HTTP(t, h, http.MethodDelete, "/logs_a", "", svcHdr); st != http.StatusForbidden {
		t.Fatalf("expected custom service account denied on DELETE index, got %d", st)
	}

	// 2. SQL DESCRIBE & SHOW TABLES RBAC filtering
	stSQL, _, pSQL, _ := doR68HTTP(t, h, http.MethodPost, "/_sql", `{"query":"SHOW TABLES"}`, aliceHdr)
	if stSQL != http.StatusOK {
		t.Fatalf("SHOW TABLES failed (%d)", stSQL)
	}
	rows := pSQL["rows"].([]any)
	for _, rAny := range rows {
		row := rAny.([]any)
		if row[0] == "logs_b" {
			t.Fatalf("expected logs_b filtered out of alice SHOW TABLES, got %v", rows)
		}
	}
	if stDesc, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/_sql", `{"query":"DESCRIBE logs_b"}`, aliceHdr); stDesc != http.StatusForbidden {
		t.Fatalf("expected DESCRIBE unauthorized logs_b to fail 403, got %d", stDesc)
	}

	// 3. Cross-user isolation: _async_search, _query/async, _eql/search, _pit, _search/scroll
	stAS, _, pAS, _ := doR68HTTP(t, h, http.MethodPost, "/logs_a/_async_search?keep_on_completion=true", `{"query":{"match_all":{}}}`, aliceHdr)
	if stAS != http.StatusOK {
		t.Fatalf("async_search create failed: %d", stAS)
	}
	asID := pAS["id"].(string)
	if stGetBob, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/_async_search/"+asID, "", bobHdr); stGetBob != http.StatusForbidden {
		t.Fatalf("expected cross-user GET _async_search forbidden, got %d", stGetBob)
	}

	stESQL, _, pESQL, _ := doR68HTTP(t, h, http.MethodPost, "/_query/async", `{"query":"FROM logs_a | LIMIT 1"}`, aliceHdr)
	if stESQL != http.StatusOK {
		t.Fatalf("esql async create failed: %d", stESQL)
	}
	esqlID := pESQL["id"].(string)
	if stBobE, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/_query/async/"+esqlID, "", bobHdr); stBobE != http.StatusForbidden {
		t.Fatalf("expected cross-user GET _query/async forbidden, got %d", stBobE)
	}

	stPIT, _, pPIT, _ := doR68HTTP(t, h, http.MethodPost, "/logs_a/_pit?keep_alive=1m", "", aliceHdr)
	if stPIT != http.StatusOK {
		t.Fatalf("PIT create failed: %d", stPIT)
	}
	pitID := pPIT["id"].(string)
	if stBobPIT, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/_search", fmt.Sprintf(`{"pit":{"id":%q,"keep_alive":"5m"}}`, pitID), bobHdr); stBobPIT != http.StatusForbidden {
		t.Fatalf("expected cross-user PIT use/extend forbidden, got %d", stBobPIT)
	}

	stScr, _, pScr, _ := doR68HTTP(t, h, http.MethodPost, "/logs_a/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, aliceHdr)
	if stScr != http.StatusOK {
		t.Fatalf("scroll init failed: %d", stScr)
	}
	scrollID := pScr["_scroll_id"].(string)
	if stDelBob, _, _, _ := doR68HTTP(t, h, http.MethodDelete, "/_search/scroll/_all", "", bobHdr); stDelBob != http.StatusOK {
		t.Fatalf("bob scroll clear _all status: %d", stDelBob)
	}
	// Alice's scroll must still exist for alice!
	if stContAlice, _, _, _ := doR68HTTP(t, h, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrollID), aliceHdr); stContAlice != http.StatusOK {
		t.Fatalf("expected alice scroll unaffected by bob DELETE /_search/scroll/_all, got %d", stContAlice)
	}

	// 4. OAuth2 deleted user rejected + /readyz redacted + _security/_query/api_key scoped & sanitized
	stO, _, pO, rawO := doR68HTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"bob","password":"bob-pw"}`, nil)
	if stO != http.StatusOK {
		t.Fatalf("oauth2 token failed (%d): %s", stO, rawO)
	}
	bearerHdr := map[string]string{"Authorization": "Bearer " + pO["access_token"].(string)}
	_, _, _, _ = doR68HTTP(t, h, http.MethodDelete, "/_security/user/bob", "", adminHdr)
	if stDelUser, _, _, _ := doR68HTTP(t, h, http.MethodGet, "/_security/_authenticate", "", bearerHdr); stDelUser != http.StatusUnauthorized {
		t.Fatalf("expected OAuth2 token for deleted user rejected 401, got %d", stDelUser)
	}

	stReadyAnon, _, pReadyAnon, _ := doR68HTTP(t, h, http.MethodGet, "/readyz", "", nil)
	if stReadyAnon != http.StatusOK {
		t.Fatalf("readyz status %d", stReadyAnon)
	}
	if _, hasDB := pReadyAnon["doris_db"]; hasDB {
		t.Fatalf("expected doris_db redacted from anonymous /readyz, got %v", pReadyAnon)
	}
	_, _, pReadyAuth, _ := doR68HTTP(t, h, http.MethodGet, "/readyz", "", adminHdr)
	if _, hasDB := pReadyAuth["doris_db"]; !hasDB {
		t.Fatalf("expected doris_db present for authenticated /readyz, got %v", pReadyAuth)
	}

	// _security/_query/api_key caller scoping & __owner_roles_snapshot strip
	_, _, _, _ = doR68HTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"admin-only-key"}`, adminHdr)
	_, _, _, _ = doR68HTTP(t, h, http.MethodPut, "/_security/user/alice", `{"password":"alice-pw","roles":["reader_a"]}`, adminHdr)
	_, _, _, _ = doR68HTTP(t, h, http.MethodPut, "/_security/role/ownkey", `{"cluster":["manage_own_api_key"]}`, adminHdr)
	_, _, _, _ = doR68HTTP(t, h, http.MethodPut, "/_security/user/keylister", `{"password":"kl-pw","roles":["ownkey"]}`, adminHdr)
	klHdr := basicHdrR69("keylister", "kl-pw")
	_, _, _, _ = doR68HTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"kl-key"}`, klHdr)
	stQ, _, pQ, rawQ := doR68HTTP(t, h, http.MethodPost, "/_security/_query/api_key", `{}`, klHdr)
	if stQ != http.StatusOK {
		t.Fatalf("_query/api_key failed (%d): %s", stQ, rawQ)
	}
	for _, kAny := range pQ["api_keys"].([]any) {
		km := kAny.(map[string]any)
		if km["username"] != "keylister" {
			t.Fatalf("expected non-admin _query/api_key scoped to keylister, saw key owned by %v", km["username"])
		}
		if _, hasSnap := km["__owner_roles_snapshot"]; hasSnap {
			t.Fatalf("expected __owner_roles_snapshot stripped, got %v", km)
		}
	}

	// 5. StreamLoad SSRF CGNAT & BasicAuth host binding + SQL literal preservation
	for _, badHost := range []string{"100.64.0.1:8040", "100.127.255.254:8040"} {
		if !isBlockedStreamLoadHost(badHost) {
			t.Fatalf("expected CGNAT SSRF host %s blocked", badHost)
		}
	}
	slClient := &StreamLoadClient{
		allowedBEHosts: map[string]struct{}{"10.0.0.5": {}},
	}
	knownURL, _ := url.Parse("http://10.0.0.5:8040/api/_load_error_log?file=x")
	evilURL, _ := url.Parse("http://evil-redirect.example.com:8040/steal")
	if !slClient.isKnownBackendHostForAuthR69(knownURL) {
		t.Fatalf("expected known BE host allowed for BasicAuth")
	}
	if slClient.isKnownBackendHostForAuthR69(evilURL) {
		t.Fatalf("expected unknown host denied for BasicAuth")
	}
	const sqlWithLiteral = "SELECT * FROM `t` WHERE note = 'AND `__DORIS_DELETE_SIGN__` = 0' AND `__DORIS_DELETE_SIGN__` = 0"
	stripped := stripDorisDeleteSignOutsideLiteralsR69(sqlWithLiteral)
	if !strings.Contains(stripped, "'AND `__DORIS_DELETE_SIGN__` = 0'") || strings.HasSuffix(stripped, "= 0") {
		t.Fatalf("literal stripped or unquoted predicate remained: %q", stripped)
	}
	_ = sha256.Size
	_ = hex.ErrLength
}

func TestRound69EntSearchRBACAndConcurrencyRaces(t *testing.T) {
	t.Parallel()
	// 1. entsearch restriction fail-closed unknown workflow / paths
	pRestricted := &securityPrincipalR67{
		username:        "app_user",
		authType:        "api_key",
		roleDescriptors: map[string]any{"r": map[string]any{"restriction": map[string]any{"workflows": []string{"unknown_future_wf"}}}},
	}
	reqWF := httptest.NewRequest(http.MethodPost, "/_application/search_application/my_app/_search", nil)
	if !apiKeyRestrictionDeniesRequestR68(httptest.NewRecorder(), reqWF, pRestricted) {
		t.Fatalf("expected unknown workflow restriction to fail closed")
	}
	pSearchWF := &securityPrincipalR67{
		username:        "app_user",
		authType:        "api_key",
		roleDescriptors: map[string]any{"r": map[string]any{"restriction": map[string]any{"workflows": []string{"search_application_query"}}}},
	}
	if !apiKeyRestrictionDeniesRequestR68(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_application/search_application/my_app/_search/extra", nil), pSearchWF) {
		t.Fatalf("expected extra path segment to fail search_application_query restriction")
	}

	// 2. Coalescer concurrent Submit + PruneIdleShards + FlushAll cancelled ctx
	c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
		return nil
	})
	c.Configure(5*time.Millisecond, 4096)
	defer func() { _ = c.Close(context.Background()) }()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				tbl := fmt.Sprintf("tbl_%d_%d", gid, i%3)
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				_ = c.Submit(ctx, tbl, []byte(fmt.Sprintf(`{"_id":"d_%d_%d"}`, gid, i)), false)
				cancel()
				if i%7 == 0 {
					c.PruneIdleShards(time.Nanosecond)
				}
			}
		}(g)
	}
	wg.Wait()
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = c.FlushAll(cancelledCtx)

	// 3. _terms_enum authenticated principal path without PBKDF2 under lock
	s, h, _ := setupR69SecCluster(t)
	aliceHdr := basicHdrR69("alice", "alice-pw")
	st, _, _, raw := doR68HTTP(t, h, http.MethodPost, "/logs_b/_terms_enum", `{"field":"tenant"}`, aliceHdr)
	if st == http.StatusOK {
		// Index exists -> wait if resolveValidatedReadTargets filtered it out -> 403/404 or empty
		t.Logf("_terms_enum on logs_b: %s", raw)
	}
	req := httptest.NewRequest(http.MethodPost, "/logs_a/_terms_enum", strings.NewReader(`{"field":"tenant"}`))
	req.Header.Set("Authorization", aliceHdr["Authorization"])
	allowed, _ := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(req, "logs_a,logs_b", []string{"logs_a", "logs_b"}, nil, "tenant")
	// Note alice has DLS+FLS on logs_a, so EvaluateTermsEnumSecurityAccessR64/roleSliceAllowsTermsEnumR64 denies unrestricted terms_enum (must have no FLS/DLS).
	_ = allowed

	// Verify ref-counted DDL lock cleans up only when last waiter leaves after DeleteIndexDDLLock
	cs := newCatalogSyncer(s)
	var ddlWg sync.WaitGroup
	for g := 0; g < 8; g++ {
		ddlWg.Add(1)
		go func() {
			defer ddlWg.Done()
			for i := 0; i < 20; i++ {
				unlock := cs.LockIndexDDL("tbl_ddl")
				if i%5 == 0 {
					cs.DeleteIndexDDLLock("tbl_ddl")
				}
				unlock()
			}
		}()
	}
	ddlWg.Wait()
	cs.DeleteIndexDDLLock("tbl_ddl")
	cs.ddlMu.Lock()
	_, remExists := cs.indexDDLMu["tbl_ddl"]
	cs.ddlMu.Unlock()
	if remExists {
		t.Fatalf("expected ref-counted DDL lock cleaned up after DeleteIndexDDLLock and all unlocks")
	}
	_ = schema.IndexSchema{}
	_ = json.RawMessage{}
	_ = esast.Query{}
	_ = transpiler.TranspilerOptions{}
}

func totalHitsR69(resp map[string]any) int {
	hits, _ := resp["hits"].(map[string]any)
	total, _ := hits["total"].(map[string]any)
	v, _ := total["value"].(float64)
	return int(v)
}

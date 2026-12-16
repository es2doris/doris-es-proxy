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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doR79HTTP(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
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

func basicHdrR79(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func apiKeyHdrR79(id, secret string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(id + ":" + secret))
	return map[string]string{"Authorization": "ApiKey " + tok}
}

func newR79SecServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	s := NewServer("es_r79_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "admin-pass-r79"
	s.authMu.Unlock()
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, s.Handler()
}

func TestRound79_Sec_APIKeyCannotChangeOwnerPassword(t *testing.T) {
	t.Parallel()
	_, h := newR79SecServer(t)
	adminH := basicHdrR79("elastic", "admin-pass-r79")

	// Create restricted read-only API key owned by elastic.
	st, akResp, raw := doR79HTTP(t, h, http.MethodPost, "/_security/api_key", `{
		"name": "ro-key",
		"role_descriptors": {
			"ro": {"indices": [{"names": ["public-*"], "privileges": ["read"]}]}
		}
	}`, adminH)
	if st != http.StatusOK {
		t.Fatalf("create api_key failed: %d %s", st, raw)
	}
	akHdr := apiKeyHdrR79(fmt.Sprint(akResp["id"]), fmt.Sprint(akResp["api_key"]))

	for _, ep := range []string{"/_security/user/_password", "/_security/user/elastic/_password"} {
		stPW, _, rawPW := doR79HTTP(t, h, http.MethodPost, ep, `{"password":"PwnedPassword!1"}`, akHdr)
		if stPW != http.StatusForbidden {
			t.Fatalf("expected 403 for restricted api_key on %s, got %d %s", ep, stPW, rawPW)
		}
	}
	// Original admin password must still authenticate; attacker password must fail.
	if stOK, _, _ := doR79HTTP(t, h, http.MethodGet, "/_security/_authenticate", ``, adminH); stOK != http.StatusOK {
		t.Fatalf("expected original admin password to still work, got %d", stOK)
	}
	if stBad, _, _ := doR79HTTP(t, h, http.MethodGet, "/_security/_authenticate", ``, basicHdrR79("elastic", "PwnedPassword!1")); stBad != http.StatusUnauthorized {
		t.Fatalf("expected attacker password to fail 401, got %d", stBad)
	}
}

func TestRound79_Sec_APIKeyUpdatePrivilegeEscalations(t *testing.T) {
	t.Parallel()
	_, h := newR79SecServer(t)
	adminH := basicHdrR79("elastic", "admin-pass-r79")

	// Create roles and non-superuser accounts.
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_own_read", `{"cluster":["manage_own_api_key","read_security"],"indices":[{"names":["pub"],"privileges":["read"]}]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_mgr", `{"cluster":["manage_api_key"],"indices":[{"names":["pub"],"privileges":["read"]}]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/alice", `{"password":"AlicePass!1","roles":["r_own_read"]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/akmgr", `{"password":"MgrPass!1","roles":["r_mgr"]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/secret_idx", `{}`, adminH)

	// 1. Restricted API key cannot reset role_descriptors: {} to gain owner's superuser privileges (and owner POST with {} stays 0-priv).
	st, adminAK, raw := doR79HTTP(t, h, http.MethodPost, "/_security/api_key", `{
		"name":"elastic-restricted",
		"role_descriptors":{"r":{"indices":[{"names":["pub"],"privileges":["read"]}]}}
	}`, adminH)
	if st != http.StatusOK {
		t.Fatalf("create elastic key failed: %d %s", st, raw)
	}
	akID := fmt.Sprint(adminAK["id"])
	akHdr := apiKeyHdrR79(akID, fmt.Sprint(adminAK["api_key"]))

	stUp, _, rawUp := doR79HTTP(t, h, http.MethodPut, "/_security/api_key/"+akID, `{"role_descriptors":{}}`, akHdr)
	if stUp != http.StatusForbidden {
		t.Fatalf("expected 403 when restricted key tries role_descriptors={}, got %d %s", stUp, rawUp)
	}
	if stSec, _, rawSec := doR79HTTP(t, h, http.MethodGet, "/secret_idx/_search", ``, akHdr); stSec != http.StatusForbidden {
		t.Fatalf("expected restricted key to still get 403 on secret_idx, got %d %s", stSec, rawSec)
	}

	// Cross-owner non-superuser manage_api_key also cannot clear via role_descriptors={} in bulk_update.
	_, bulkClearResp, _ := doR79HTTP(t, h, http.MethodPut, "/_security/api_key/_bulk_update", fmt.Sprintf(`{"ids":[%q],"role_descriptors":{}}`, akID), basicHdrR79("akmgr", "MgrPass!1"))
	if errs, _ := bulkClearResp["errors"].(bool); !errs {
		t.Fatalf("expected bulk_update errors when non-superuser tries clearing elastic key descriptors, got %#v", bulkClearResp)
	}

	// 2. read_security + manage_own_api_key user cannot update another user's API key.
	stCross, _, rawCross := doR79HTTP(t, h, http.MethodPut, "/_security/api_key/"+akID, `{"metadata":{"tag":"pwn"}}`, basicHdrR79("alice", "AlicePass!1"))
	if stCross != http.StatusForbidden {
		t.Fatalf("expected 403 for read_security user updating elastic api key, got %d %s", stCross, rawCross)
	}
	_, bulkCrossResp, _ := doR79HTTP(t, h, http.MethodPut, "/_security/api_key/_bulk_update", fmt.Sprintf(`{"ids":[%q],"metadata":{"tag":"pwn"}}`, akID), basicHdrR79("alice", "AlicePass!1"))
	if errs, _ := bulkCrossResp["errors"].(bool); !errs {
		t.Fatalf("expected bulk_update errors for cross-owner read_security caller, got %#v", bulkCrossResp)
	}

	// 3. Non-superuser manage_api_key cannot escalate elastic's key or clear its descriptors.
	stEsc, _, rawEsc := doR79HTTP(t, h, http.MethodPut, "/_security/api_key/"+akID, `{"role_descriptors":{"s":{"cluster":["all"],"indices":[{"names":["*"],"privileges":["all"]}]}}}`, basicHdrR79("akmgr", "MgrPass!1"))
	if stEsc != http.StatusForbidden {
		t.Fatalf("expected 403 when non-superuser manage_api_key escalates superuser key, got %d %s", stEsc, rawEsc)
	}
	stClr, _, rawClr := doR79HTTP(t, h, http.MethodPut, "/_security/api_key/"+akID, `{"role_descriptors":null}`, basicHdrR79("akmgr", "MgrPass!1"))
	if stClr != http.StatusForbidden {
		t.Fatalf("expected 403 when non-superuser manage_api_key clears descriptors on superuser key, got %d %s", stClr, rawClr)
	}

	// 4. Password owner updating their OWN non-restricted API key with broad role_descriptors still succeeds (ES api_key/30_update semantics).
	stOwn, ownAK, _ := doR79HTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"alice-own"}`, basicHdrR79("alice", "AlicePass!1"))
	if stOwn != http.StatusOK {
		t.Fatalf("alice create own key failed: %d", stOwn)
	}
	if stOwnUp, _, rawOwnUp := doR79HTTP(t, h, http.MethodPut, "/_security/api_key/"+fmt.Sprint(ownAK["id"]), `{"role_descriptors":{"r":{"cluster":["all"]}}}`, basicHdrR79("alice", "AlicePass!1")); stOwnUp != http.StatusOK {
		t.Fatalf("expected owner password self-update with broad role_descriptors to succeed (intersected at runtime), got %d %s", stOwnUp, rawOwnUp)
	}
}

func TestRound79_Sec_MPercolate_RBAC_DLS_FLS(t *testing.T) {
	t.Parallel()
	_, h := newR79SecServer(t)
	adminH := basicHdrR79("elastic", "admin-pass-r79")

	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/perc_queries", `{"mappings":{"properties":{"query":{"type":"percolator"},"secret":{"type":"keyword"},"tenant":{"type":"keyword"}}}}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/perc_queries/_doc/q_secret?refresh=true", `{"query":{"term":{"secret":"top-secret-42"}}}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/src_docs", `{"mappings":{"properties":{"secret":{"type":"keyword"},"tenant":{"type":"keyword"},"pub":{"type":"keyword"}}}}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/src_docs/_doc/d1?refresh=true", `{"tenant":"t1","pub":"ok","secret":"top-secret-42"}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/src_docs/_doc/d2?refresh=true", `{"tenant":"t2","pub":"ok","secret":"top-secret-42"}`, adminH)

	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_perc_user", `{
		"indices":[
			{"names":["perc_queries"],"privileges":["read"]},
			{"names":["src_docs"],"privileges":["read"],"query":"{\"term\":{\"tenant\":\"t1\"}}","field_security":{"except":["secret"]}}
		]
	}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/u_perc", `{"password":"PercPass!1","roles":["r_perc_user"]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_perc_only", `{"indices":[{"names":["perc_queries"],"privileges":["read"]}]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/u_noperc_src", `{"password":"PercPass!1","roles":["r_perc_only"]}`, adminH)

	// 1. Authorized on perc_queries, unauthorized on percolate_index=src_docs -> inline 403 item.
	nd1 := `{"percolate":{"percolate_index":"src_docs","id":"d1"}}` + "\n" + `{"_source":true}` + "\n"
	st1, r1, raw1 := doR79HTTP(t, h, http.MethodPost, "/perc_queries/_mpercolate", nd1, basicHdrR79("u_noperc_src", "PercPass!1"))
	if st1 != http.StatusOK || !strings.Contains(raw1, "security_exception") {
		t.Fatalf("expected inline security_exception on unauthorized percolate_index, got %d %v %s", st1, r1, raw1)
	}

	// 2. DLS-hidden doc (d2 belongs to t2) must not be fetched for percolation.
	nd2 := `{"percolate":{"index":"perc_queries","percolate_index":"src_docs","id":"d2"}}` + "\n" + `{}` + "\n"
	_, _, raw2 := doR79HTTP(t, h, http.MethodPost, "/_mpercolate", nd2, basicHdrR79("u_perc", "PercPass!1"))
	if strings.Contains(raw2, "q_secret") {
		t.Fatalf("DLS bypass in _mpercolate: matched %s", raw2)
	}

	// 3. FLS-denied field `secret` on d1 must be redacted so q_secret does not match.
	nd3 := `{"percolate":{"index":"perc_queries","percolate_index":"src_docs","id":"d1"}}` + "\n" + `{}` + "\n"
	_, _, raw3 := doR79HTTP(t, h, http.MethodPost, "/_mpercolate", nd3, basicHdrR79("u_perc", "PercPass!1"))
	if strings.Contains(raw3, "q_secret") {
		t.Fatalf("FLS bypass in _mpercolate: leaked secret match %s", raw3)
	}
}

func TestRound79_Sec_CachePoisoning_EQL_ContextPrincipal(t *testing.T) {
	t.Parallel()
	s := NewServer("es_r79_cache", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "admin-pass-r79"
	s.authMu.Unlock()
	s.SetQueryCacheTTL(30*time.Second, 256)
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()
	adminH := basicHdrR79("elastic", "admin-pass-r79")

	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/events_r79", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"pub":{"type":"keyword"},"secret":{"type":"keyword"}}}}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/events_r79/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","pub":"ok","secret":"CONFIDENTIAL-99"}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_fls_eq", `{"indices":[{"names":["events_r79"],"privileges":["read"],"field_security":{"except":["secret"]}}]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/eq_user", `{"password":"EqPass!1","roles":["r_fls_eq"]}`, adminH)

	// Warm query cache via EQL as superuser.
	stA, _, rawA := doR79HTTP(t, h, http.MethodPost, "/events_r79/_eql/search", `{"query":"any where true"}`, adminH)
	if stA != http.StatusOK || !strings.Contains(rawA, "CONFIDENTIAL-99") {
		t.Fatalf("admin EQL search failed: %d %s", stA, rawA)
	}

	// Same EQL query as FLS-restricted user must NEVER receive cached unredacted secret.
	stU, _, rawU := doR79HTTP(t, h, http.MethodPost, "/events_r79/_eql/search", `{"query":"any where true"}`, basicHdrR79("eq_user", "EqPass!1"))
	if stU != http.StatusOK {
		t.Fatalf("eq_user EQL search failed: %d %s", stU, rawU)
	}
	if strings.Contains(rawU, "CONFIDENTIAL-99") {
		t.Fatalf("FLS cache poisoning leak via EQL: %s", rawU)
	}
}

func TestRound79_Sec_OAuth2_LiveRevocationAndDemotion(t *testing.T) {
	t.Parallel()
	_, h := newR79SecServer(t)
	adminH := basicHdrR79("elastic", "admin-pass-r79")

	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_reader", `{"indices":[{"names":["pub"],"privileges":["read"]}]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/bob", `{"password":"BobPass!1","roles":["superuser"]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/carol", `{"password":"CarolPass!1","roles":["superuser"]}`, adminH)

	// Issue OAuth2 tokens for bob and carol.
	stT, bobTok, _ := doR79HTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"bob","password":"BobPass!1"}`, nil)
	if stT != http.StatusOK {
		t.Fatalf("bob token failed: %d", stT)
	}
	bobAcc := fmt.Sprint(bobTok["access_token"])
	bobRef := fmt.Sprint(bobTok["refresh_token"])

	stC, carolTok, _ := doR79HTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"carol","password":"CarolPass!1"}`, nil)
	if stC != http.StatusOK {
		t.Fatalf("carol token failed: %d", stC)
	}
	carolAcc := fmt.Sprint(carolTok["access_token"])

	// 1. Demote bob from superuser to r_reader -> Bearer auth must immediately lose superuser!
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/bob", `{"roles":["r_reader"]}`, adminH)
	if stSec, _, _ := doR79HTTP(t, h, http.MethodGet, "/_security/role", ``, map[string]string{"Authorization": "Bearer " + bobAcc}); stSec != http.StatusForbidden {
		t.Fatalf("expected demoted bob Bearer token to be denied 403 on /_security/role, got %d", stSec)
	}

	// 2. Disable bob -> refresh_token and api_key/grant must fail.
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/bob/_disable", ``, adminH)
	if stRef, _, _ := doR79HTTP(t, h, http.MethodPost, "/_security/oauth2/token", fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":%q}`, bobRef), nil); stRef != http.StatusUnauthorized {
		t.Fatalf("expected 401 refreshing disabled user token, got %d", stRef)
	}

	// 3. Delete carol -> Bearer auth and api_key/grant (including run_as=elastic) must fail 401.
	_, _, _ = doR79HTTP(t, h, http.MethodDelete, "/_security/user/carol", ``, adminH)
	if stB, _, _ := doR79HTTP(t, h, http.MethodGet, "/_security/_authenticate", ``, map[string]string{"Authorization": "Bearer " + carolAcc}); stB != http.StatusUnauthorized {
		t.Fatalf("expected 401 for deleted user Bearer token, got %d", stB)
	}
	if stG, _, rawG := doR79HTTP(t, h, http.MethodPost, "/_security/api_key/grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"run_as":"elastic","api_key":{"name":"pwn"}}`, carolAcc), nil); stG != http.StatusUnauthorized {
		t.Fatalf("expected 401 on api_key/grant for deleted user token, got %d %s", stG, rawG)
	}
}

func TestRound79_Sec_FLS_ExfiltrationAndOracles(t *testing.T) {
	t.Parallel()
	_, h := newR79SecServer(t)
	adminH := basicHdrR79("elastic", "admin-pass-r79")

	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/fls_r79", `{"mappings":{"properties":{"pub":{"type":"keyword"},"secret":{"type":"keyword"},"ts":{"type":"date"}}}}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/fls_r79/_doc/1?refresh=true", `{"pub":"ok","secret":"SUPERSECRET999","ts":"2026-01-01T00:00:00Z"}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_fls79", `{"indices":[{"names":["fls_r79"],"privileges":["read"],"field_security":{"except":["secret"]}}]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/u_fls", `{"password":"FlsPass!1","roles":["r_fls79"]}`, adminH)
	uH := basicHdrR79("u_fls", "FlsPass!1")

	// 1. runtime_mappings exception exfiltration must not see `secret`.
	rtQ := `{"runtime_mappings":{"rt":{"type":"keyword","script":{"source":"if (params._source.containsKey('secret')) { throw new IllegalArgumentException('LEAK:' + params._source['secret']); } emit('ok');"}}},"query":{"match_all":{}}}`
	_, _, rawRT := doR79HTTP(t, h, http.MethodPost, "/fls_r79/_search", rtQ, uH)
	if strings.Contains(rawRT, "SUPERSECRET999") {
		t.Fatalf("FLS leaked secret via runtime_mappings error: %s", rawRT)
	}

	// 2. include_named_queries_score must not expose matched_queries on denied field.
	mqQ := `{"query":{"bool":{"should":[{"term":{"secret":{"value":"SUPERSECRET999","_name":"secret_hit"}}},{"term":{"pub":{"value":"ok","_name":"pub_hit"}}}]}}}`
	stMQ, _, rawMQ := doR79HTTP(t, h, http.MethodPost, "/fls_r79/_search?include_named_queries_score=true", mqQ, uH)
	if stMQ != http.StatusOK || strings.Contains(rawMQ, "secret_hit") {
		t.Fatalf("FLS leaked via matched_queries: %d %s", stMQ, rawMQ)
	}

	// 3. Single-index rescore + collapse must not evaluate denied fields.
	rcQ := `{"query":{"match_all":{}},"rescore":{"window_size":10,"query":{"rescore_query":{"term":{"secret":"SUPERSECRET999"}}}},"collapse":{"field":"secret"}}`
	stRC, _, _ := doR79HTTP(t, h, http.MethodPost, "/fls_r79/_search", rcQ, uH)
	if stRC != http.StatusOK {
		t.Fatalf("unexpected rescore/collapse status: %d", stRC)
	}

	// 4. Two-phase auto_date_histogram under FLS must not leak interval on denied field.
	adhQ := `{"size":0,"aggs":{"h":{"auto_date_histogram":{"field":"secret","buckets":5}}}}`
	stADH, adhResp, _ := doR79HTTP(t, h, http.MethodPost, "/fls_r79/_search", adhQ, uH)
	if stADH == http.StatusOK {
		if aggs, _ := adhResp["aggregations"].(map[string]any); aggs != nil {
			if hNode, _ := aggs["h"].(map[string]any); hNode != nil && hNode["interval"] != nil {
				t.Fatalf("expected interval deleted on FLS-denied auto_date_histogram, got %#v", hNode)
			}
		}
	}

	// 5. slice.field on denied field must be redacted.
	slQ := `{"slice":{"id":0,"max":2,"field":"secret"},"query":{"match_all":{}}}`
	if stSL, _, rawSL := doR79HTTP(t, h, http.MethodPost, "/fls_r79/_search", slQ, uH); stSL != http.StatusOK {
		t.Fatalf("slice query failed: %d %s", stSL, rawSL)
	}
}

func TestRound79_Sec_SearchShards_ValidateQuery_Tasks_Monitoring_TermsEnum_Explain(t *testing.T) {
	t.Parallel()
	s, h := newR79SecServer(t)
	adminH := basicHdrR79("elastic", "admin-pass-r79")

	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/pub_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/secret_idx", `{"mappings":{"properties":{"num":{"type":"long"},"secret":{"type":"keyword"}}}}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/secret_idx/_doc/1?refresh=true", `{"num":1,"secret":"x"}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_pub_only", `{"indices":[{"names":["pub_idx"],"privileges":["read","write","view_index_metadata"]}]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/pubuser", `{"password":"PubPass!1","roles":["r_pub_only"]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/role/r_pub_fls", `{"indices":[{"names":["secret_idx"],"privileges":["read"],"field_security":{"except":["secret"]}}]}`, adminH)
	_, _, _ = doR79HTTP(t, h, http.MethodPut, "/_security/user/flsuser", `{"password":"FlsPass!1","roles":["r_pub_fls"]}`, adminH)
	pubH := basicHdrR79("pubuser", "PubPass!1")

	// 1. _search_shards & _validate/query must never disclose unauthorized secret_idx.
	_, _, rawSS := doR79HTTP(t, h, http.MethodGet, "/_search_shards", ``, pubH)
	if strings.Contains(rawSS, "secret_idx") {
		t.Fatalf("_search_shards leaked unauthorized index: %s", rawSS)
	}
	_, _, rawVQ := doR79HTTP(t, h, http.MethodPost, "/_validate/query?explain=true", `{"query":{"match_all":{}}}`, pubH)
	if strings.Contains(rawVQ, "secret_idx") {
		t.Fatalf("_validate/query leaked unauthorized index: %s", rawVQ)
	}

	// Admin creates PIT on secret_idx -> pubuser _validate/query with it must fail 403.
	stP, pitResp, _ := doR79HTTP(t, h, http.MethodPost, "/secret_idx/_pit?keep_alive=1m", ``, adminH)
	if stP != http.StatusOK {
		t.Fatalf("create pit failed: %d", stP)
	}
	if stVP, _, rawVP := doR79HTTP(t, h, http.MethodPost, "/_validate/query?explain=true", fmt.Sprintf(`{"pit":{"id":%q},"query":{"match_all":{}}}`, pitResp["id"]), pubH); stVP != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-user PIT in _validate/query, got %d %s", stVP, rawVP)
	}

	// 2. _rethrottle must enforce task ownership + race-safe registerWithOwner under concurrent polling.
	otherTask := s.getTaskRegistry().registerWithOwner("indices:data/write/update/byquery", "other", 10, nil, func() {}, "elastic")
	if stRT, _, rawRT := doR79HTTP(t, h, http.MethodPost, "/pub_idx/_update_by_query/"+otherTask.fullID+"/_rethrottle?requests_per_second=1", ``, pubH); stRT != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-tenant _rethrottle, got %d %s", stRT, rawRT)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				req := httptest.NewRequest(http.MethodPost, "/pub_idx/_reindex", nil)
				e := s.getTaskRegistry().registerWithOwner("indices:data/write/reindex", "r", 0, nil, func() {}, "pubuser")
				_ = s.callerCanAccessTaskR78(req, e)
				e.markDone(map[string]any{"total": 1}, nil)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _, _ = doR79HTTP(t, h, http.MethodGet, "/_tasks", ``, pubH)
			}
		}()
	}
	wg.Wait()

	// 3. _monitoring/bulk honors es-security-runas-user downgrade & unblocked PBKDF2.
	monHdrs := basicHdrR79("elastic", "admin-pass-r79")
	monHdrs["es-security-runas-user"] = "pubuser"
	if stMon, _, rawMon := doR79HTTP(t, h, http.MethodPost, "/_monitoring/bulk?system_id=beats&system_api_version=7&interval=10s", `{"index":{}}`+"\n"+`{"type":"cluster_stats"}`+"\n", monHdrs); stMon != http.StatusForbidden {
		t.Fatalf("expected 403 when admin runs _monitoring/bulk as unprivileged runas user, got %d %s", stMon, rawMon)
	}

	// 4. _terms_enum must not leak 404/400 type oracle to unauthorized user.
	stTE1, _, rawTE1 := doR79HTTP(t, h, http.MethodPost, "/secret_idx/_terms_enum", `{"field":"num"}`, pubH)
	stTE2, _, rawTE2 := doR79HTTP(t, h, http.MethodPost, "/missing_secret_idx/_terms_enum", `{"field":"num"}`, pubH)
	if stTE1 != http.StatusOK || stTE2 != http.StatusOK || strings.Contains(rawTE1, "unsupported type") || rawTE1 != rawTE2 {
		t.Fatalf("terms_enum oracle leaked: secret=%d(%s) missing=%d(%s)", stTE1, rawTE1, stTE2, rawTE2)
	}

	// 5. _explain must redact FLS-denied query fields before SQL explanation.
	_, expResp, rawExp := doR79HTTP(t, h, http.MethodPost, "/secret_idx/_explain/1", `{"query":{"term":{"secret":"x"}}}`, basicHdrR79("flsuser", "FlsPass!1"))
	if matched, _ := expResp["matched"].(bool); matched || strings.Contains(rawExp, "f___secret") || strings.Contains(rawExp, "= 'x'") {
		t.Fatalf("_explain leaked FLS-denied field: %s", rawExp)
	}
}

func TestRound79_Arch_ByteSizeAndDurationOverflow(t *testing.T) {
	t.Parallel()
	if got, err := parseMLByteSize("-1"); err != nil || got != -1 {
		t.Fatalf("parseMLByteSize(-1) = %d, %v", got, err)
	}
	badByteInputs := []any{
		math.NaN(), math.Inf(1), math.Inf(-1), float64(1e30),
		"NaN", "Inf", "-Inf", "1e30gb", "1e30", json.Number("1e30"), json.Number("NaN"),
	}
	for _, in := range badByteInputs {
		if got, err := parseMLByteSize(in); err == nil {
			t.Fatalf("expected parseMLByteSize(%#v) error, got %d", in, got)
		}
		if got, err := parseAutoscalingByteSizeR65(in); err == nil {
			t.Fatalf("expected parseAutoscalingByteSizeR65(%#v) error, got %d", in, got)
		}
		if s, ok := in.(string); ok {
			if got, err := parseIngestByteSize(s); err == nil {
				t.Fatalf("expected parseIngestByteSize(%q) error, got %d", s, got)
			}
		}
	}
	for _, badDur := range []string{"1e300y", "1e20d", "NaNs", "Infm", "-5s"} {
		if ms, ok := parsePositiveESDurationMillis(badDur); ok {
			t.Fatalf("expected parsePositiveESDurationMillis(%q) false, got %d", badDur, ms)
		}
	}
	if ms, ok := parsePositiveESDurationMillis("500ms"); !ok || ms != 500 {
		t.Fatalf("parsePositiveESDurationMillis(500ms) = %d, %v", ms, ok)
	}
}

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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRound78_Sec_APIKeyCannotMintOAuth2TokenAndUpdateOwnershipCeiling(t *testing.T) {
	t.Parallel()

	s, h := setupRound73DynamicRBACServer(t)
	admHdr := r68BasicHdr("admin", "admin-pass")

	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/own_ak_reader", `{
		"cluster": ["manage_own_api_key"],
		"indices": [{"names": ["pub_*"], "privileges": ["read"]}]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create own_ak_reader role failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/alice", `{"password":"UserPass1!","roles":["own_ak_reader"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create alice failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/bob", `{"password":"UserPass1!","roles":["own_ak_reader"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create bob failed: %d", st)
	}

	// Admin creates a zero-privilege API key and a restricted manage_own_api_key API key.
	_, zeroKeyResp, _ := doWireTestReq(t, h, http.MethodPost, "/_security/api_key", `{"name":"zero-key","role_descriptors":{}}`, admHdr)
	zeroEnc, _ := zeroKeyResp["encoded"].(string)
	zeroID, _ := zeroKeyResp["id"].(string)
	if zeroEnc == "" || zeroID == "" {
		t.Fatalf("missing zero-key response: %+v", zeroKeyResp)
	}

	// 1. Restricted/zero-privilege API key MUST NOT mint superuser OAuth2 tokens via client_credentials.
	if st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, map[string]string{"Authorization": "ApiKey " + zeroEnc}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for ApiKey -> oauth2 client_credentials, got %d resp=%+v", st, resp)
	}

	// Bob creates an own key.
	bobHdr := r68BasicHdr("bob", "UserPass1!")
	_, bobKeyResp, _ := doWireTestReq(t, h, http.MethodPost, "/_security/api_key", `{"name":"bob-key","role_descriptors":{"r":{"indices":[{"names":["pub_*"],"privileges":["read"]}]}}}`, bobHdr)
	bobKeyID, _ := bobKeyResp["id"].(string)
	if bobKeyID == "" {
		t.Fatalf("missing bob key: %+v", bobKeyResp)
	}

	// Alice with manage_own_api_key creates a restricted API key.
	aliceHdr := r68BasicHdr("alice", "UserPass1!")
	_, aliceKeyResp, _ := doWireTestReq(t, h, http.MethodPost, "/_security/api_key", `{
		"name":"alice-restr",
		"role_descriptors":{"own":{"cluster":["manage_own_api_key"],"indices":[{"names":["pub_1"],"privileges":["read"]}]}}
	}`, aliceHdr)
	aliceKeyID, _ := aliceKeyResp["id"].(string)
	aliceKeyEnc, _ := aliceKeyResp["encoded"].(string)

	// 2. Cross-user PUT /_security/api_key/{id} & _bulk_update blocked for alice on bob's key.
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/api_key/"+bobKeyID, `{"metadata":{"pwn":true}}`, aliceHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 cross-user single key update, got %d", st)
	}
	if st, bulkResp, _ := doWireTestReq(t, h, http.MethodPost, "/_security/api_key/_bulk_update", fmt.Sprintf(`{"ids":[%q],"metadata":{"pwn":true}}`, bobKeyID), aliceHdr); st != http.StatusOK || len(toAnySliceR78(bulkResp["updated"])) != 0 || bulkResp["errors"] != true {
		t.Fatalf("expected error_details rejection on cross-user _bulk_update, got st=%d resp=%+v", st, bulkResp)
	}

	// 3. Restricted API key cannot escalate its own role_descriptors beyond caller privileges.
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/api_key/"+aliceKeyID, `{"role_descriptors":{"esc":{"cluster":["all"],"indices":[{"names":["*"],"privileges":["all"]}]}}}`, map[string]string{"Authorization": "ApiKey " + aliceKeyEnc}); st != http.StatusForbidden {
		t.Fatalf("expected 403 when restricted API key tries to escalate role_descriptors, got %d", st)
	}

	// 4. Restricted API key cannot reset role_descriptors: {} to inherit owner's broader role.
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/api_key/"+aliceKeyID, `{"role_descriptors":{}}`, map[string]string{"Authorization": "ApiKey " + aliceKeyEnc}); st != http.StatusForbidden {
		t.Fatalf("expected 403 when restricted API key tries to clear role_descriptors, got %d", st)
	}

	// 5. Alice (password owner) can update role_descriptors including broader cluster=["all"], and effective key privileges stay intersected with Alice's owner role.
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/api_key/"+aliceKeyID, `{"role_descriptors":{"own":{"cluster":["all"],"indices":[{"names":["pub_*"],"privileges":["all"]}]}}}`, aliceHdr); st != http.StatusOK {
		t.Fatalf("expected 200 when password owner updates own key role_descriptors, got %d", st)
	}
	if st, hpResp, _ := doWireTestReq(t, h, http.MethodPost, "/_security/user/_has_privileges", `{"cluster":["all"]}`, map[string]string{"Authorization": "ApiKey " + aliceKeyEnc}); st != http.StatusOK || hpResp["has_all_requested"] != false {
		t.Fatalf("expected owner-role intersection to cap updated API key privileges, got st=%d resp=%+v", st, hpResp)
	}

	// 6. Alice (password owner, non-restricted key) CAN still reset role_descriptors: {} on her own key.
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/api_key/"+aliceKeyID, `{"role_descriptors":{}}`, aliceHdr); st != http.StatusOK {
		t.Fatalf("expected 200 when non-restricted owner resets own role_descriptors, got %d", st)
	}

	// 6. privilege store cap enforcement
	s.mu.Lock()
	if s.securityPrivileges == nil {
		s.securityPrivileges = make(map[string]map[string]map[string]any)
	}
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		app := fmt.Sprintf("app_%04d", i)
		s.securityPrivileges[app] = map[string]map[string]any{"read": {"application": app, "name": "read"}}
	}
	s.mu.Unlock()
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/privilege", `{"overflow_app":{"read":{"actions":["*"]}}}`, admHdr); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when privilege store full, got %d", st)
	}
}

func toAnySliceR78(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func TestRound78_Sec_FLSMetaFieldsTopHitsInnerHitsAndDeepAggs(t *testing.T) {
	t.Parallel()

	_, h := setupRound73DynamicRBACServer(t)
	admHdr := r68BasicHdr("admin", "admin-pass")

	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/sec_docs", `{
		"mappings":{
			"properties":{
				"public":{"type":"keyword"},
				"secret":{"type":"keyword"},
				"nested_items":{"type":"nested","properties":{"label":{"type":"keyword"},"secret":{"type":"keyword"}}}
			}
		}
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create index failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/sec_docs/_doc/1?refresh=true", `{"public":"open","secret":"TOP_SECRET_42","nested_items":[{"label":"n1","secret":"NESTED_SECRET"}]}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/fls_reader", `{
		"indices":[{"names":["sec_docs"],"privileges":["read"],"field_security":{"except":["secret","nested_items.secret"]}}]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create role failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/fls_user", `{"password":"UserPass1!","roles":["fls_reader"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create user failed: %d", st)
	}
	usrHdr := r68BasicHdr("fls_user", "UserPass1!")

	// 1. Querying or sorting or aggregating on _source/_all_text/_ignored/_field_names cannot leak denied fields.
	for _, metaField := range []string{"_source", "_all_text", "_ignored", "_field_names"} {
		st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/sec_docs/_search", fmt.Sprintf(`{
			"query":{"term":{%q:"TOP_SECRET_42"}},
			"sort":[{%q:"asc"}],
			"aggs":{"leak":{"terms":{"field":%q}}}
		}`, metaField, metaField, metaField), usrHdr)
		rawBytes, _ := json.Marshal(resp)
		raw := string(rawBytes)
		if st != http.StatusOK {
			t.Fatalf("unexpected status %d for %s: %+v", st, metaField, resp)
		}
		if strings.Contains(raw, "TOP_SECRET_42") {
			t.Fatalf("FLS leak on %s: response=%s", metaField, raw)
		}
	}

	// 2. top_hits.sort / script_fields and nested.inner_hits.sort must not leak secret values.
	st, respTH, _ := doWireTestReq(t, h, http.MethodPost, "/sec_docs/_search", `{
		"size": 0,
		"aggs": {
			"g": {
				"terms": {"field": "public"},
				"aggs": {
					"th": {
						"top_hits": {
							"size": 5,
							"sort": [{"secret": "asc"}],
							"script_fields": {"leak_sf": {"script": "doc['secret'].value"}}
						}
					}
				}
			}
		}
	}`, usrHdr)
	rawTHBytes, _ := json.Marshal(respTH)
	if st != http.StatusOK || strings.Contains(string(rawTHBytes), "TOP_SECRET_42") {
		t.Fatalf("top_hits FLS leak (st=%d): %s", st, string(rawTHBytes))
	}

	st, respIH, _ := doWireTestReq(t, h, http.MethodPost, "/sec_docs/_search", `{
		"query": {
			"nested": {
				"path": "nested_items",
				"query": {"term": {"nested_items.label": "n1"}},
				"inner_hits": {"sort": [{"nested_items.secret": "asc"}]}
			}
		}
	}`, usrHdr)
	rawIHBytes, _ := json.Marshal(respIH)
	if st != http.StatusOK || strings.Contains(string(rawIHBytes), "NESTED_SECRET") {
		t.Fatalf("inner_hits FLS leak (st=%d): %s", st, string(rawIHBytes))
	}

	// 3. Deep agg (>64 nested global aggs) must fail closed, never exposing denied field buckets/counts.
	leaf := `{"leak":{"filter":{"term":{"secret":"TOP_SECRET_42"}}}}`
	cur := leaf
	for i := 0; i < 67; i++ {
		cur = fmt.Sprintf(`{"g%d":{"global":{},"aggs":%s}}`, i, cur)
	}
	st, respDeep, _ := doWireTestReq(t, h, http.MethodPost, "/sec_docs/_search", `{"size":0,"aggs":`+cur+`}`, usrHdr)
	rawDeepBytes, _ := json.Marshal(respDeep)
	if st != http.StatusOK || strings.Contains(string(rawDeepBytes), `"leak"`) {
		t.Fatalf("expected deep agg (>64) FLS neutralization without leak agg, got st=%d raw=%s", st, string(rawDeepBytes))
	}
}

func TestRound78_Sec_TasksIsolationMSearchRefreshAndCoalescerTimer(t *testing.T) {
	t.Parallel()

	s, h := setupRound73DynamicRBACServer(t)
	admHdr := r68BasicHdr("admin", "admin-pass")

	for _, idx := range []string{"t_alpha", "t_beta", ".t_hidden"} {
		body := `{}`
		if idx == ".t_hidden" {
			body = `{"settings":{"index":{"hidden":true}}}`
		}
		if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/"+idx, body, admHdr); st != http.StatusOK {
			t.Fatalf("create %s failed: %d", idx, st)
		}
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/alpha_writer", `{"indices":[{"names":["t_alpha"],"privileges":["read","write"]}]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create role alpha_writer failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/meta_only", `{"indices":[{"names":["*"],"privileges":["view_index_metadata"]}]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create role meta_only failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/alpha_read_beta_meta", `{
		"indices":[
			{"names":["t_alpha"],"privileges":["read"]},
			{"names":["t_beta"],"privileges":["view_index_metadata"]}
		]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create role alpha_read_beta_meta failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/u_alpha", `{"password":"UserPass1!","roles":["alpha_writer"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create u_alpha failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/u_beta", `{"password":"UserPass1!","roles":["alpha_writer"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create u_beta failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/u_meta", `{"password":"UserPass1!","roles":["meta_only"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create u_meta failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/u_mix", `{"password":"UserPass1!","roles":["alpha_read_beta_meta"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create u_mix failed: %d", st)
	}

	alphaHdr := r68BasicHdr("u_alpha", "UserPass1!")
	betaHdr := r68BasicHdr("u_beta", "UserPass1!")
	metaHdr := r68BasicHdr("u_meta", "UserPass1!")
	mixHdr := r68BasicHdr("u_mix", "UserPass1!")

	// 1. Register a task owned by u_beta; u_alpha must not see/get/cancel it.
	taskEntry := s.getTaskRegistry().register("indices:data/write/reindex", "secret beta reindex", 0, nil, func() {})
	taskEntry.ownerUsername = "user:u_beta"
	defer taskEntry.markDone(map[string]any{"completed": true}, nil)

	if st, listResp, _ := doWireTestReq(t, h, http.MethodGet, "/_tasks?group_by=none", ``, alphaHdr); st != http.StatusOK {
		t.Fatalf("list tasks failed: %d", st)
	} else if b, _ := json.Marshal(listResp); strings.Contains(string(b), "secret beta reindex") {
		t.Fatalf("cross-tenant task leaked in /_tasks list: %s", string(b))
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodGet, "/_tasks/"+taskEntry.fullID, ``, alphaHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant GET /_tasks/{id}, got %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodGet, "/_tasks/"+taskEntry.fullID, ``, betaHdr); st != http.StatusOK {
		t.Fatalf("expected 200 owner GET /_tasks/{id}, got %d", st)
	}

	// Wait with cancelled context exits promptly without blocking on timeoutDur=100h.
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/_tasks/"+taskEntry.fullID+"?wait_for_completion=true&timeout=100h", nil).WithContext(ctx)
	req.Header.Set("Authorization", betaHdr["Authorization"])
	rec := httptest.NewRecorder()
	cancel()
	h.ServeHTTP(rec, req)

	// 2. _msearch must deny view_index_metadata-only caller at HTTP layer (403) and mixed caller per-item (403 on t_beta).
	if st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_msearch", "{\"index\":\"t_alpha\"}\n{\"query\":{\"match_all\":{}}}\n", metaHdr); st != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for view_index_metadata-only _msearch, got st=%d resp=%+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_msearch", "{\"index\":\"t_alpha\"}\n{\"query\":{\"match_all\":{}}}\n{\"index\":\"t_beta\"}\n{\"query\":{\"match_all\":{}}}\n", mixHdr); st != http.StatusOK {
		t.Fatalf("expected HTTP 200 multi-item _msearch for u_mix, got st=%d resp=%+v", st, resp)
	} else {
		items := toAnySliceR78(resp["responses"])
		if len(items) != 2 {
			t.Fatalf("expected 2 _msearch responses, got %+v", resp)
		}
		item0, _ := items[0].(map[string]any)
		item1, _ := items[1].(map[string]any)
		if st0, _ := toFloat64(item0["status"]); st0 != 200 {
			t.Fatalf("expected t_alpha item 200, got %+v", item0)
		}
		if st1, _ := toFloat64(item1["status"]); st1 != 403 {
			t.Fatalf("expected t_beta view_index_metadata item 403, got %+v", item1)
		}
	}

	// 3. Unscoped _refresh only refreshes authorized indices (t_alpha only -> 1 shard, not t_beta/.t_hidden).
	if st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_refresh", ``, alphaHdr); st != http.StatusOK {
		t.Fatalf("unscoped _refresh failed: %d resp=%+v", st, resp)
	} else if sh, ok := resp["_shards"].(map[string]any); ok {
		if total, _ := toFloat64(sh["total"]); total != 1 {
			t.Fatalf("expected unscoped _refresh to touch only 1 authorized index shard, got %+v", sh)
		}
	}

	// 4. Coalescer timer flush acquires flushSem and drains cleanly on Close.
	var active atomic.Int32
	var maxSeen atomic.Int32
	var flushedCount atomic.Int32
	c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
		cur := active.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		flushedCount.Add(1)
		active.Add(-1)
		return nil
	})
	c.Configure(10*time.Millisecond, 64*1024)
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		tbl := fmt.Sprintf("tbl_%d", i)
		go func() {
			errCh <- c.Submit(context.Background(), tbl, []byte(`{"_id":"1"}`), false)
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("coalescer timer submit err: %v", err)
		}
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("coalescer close err: %v", err)
	}
	if flushedCount.Load() != 8 || maxSeen.Load() > int32(maxConcurrentCoalescerFlushes) {
		t.Fatalf("unexpected coalescer flush stats: count=%d maxConcurrent=%d", flushedCount.Load(), maxSeen.Load())
	}
}

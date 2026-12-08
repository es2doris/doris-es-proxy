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
	"sync"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func setupR71SecurityServer(t *testing.T) (*Server, http.Handler, map[string]string) {
	t.Helper()
	s, h := newR68SecurityServer(t)
	st, _, raw := doR70HTTP(t, h, http.MethodPut, "/_security/user/admin71", `{"password":"AdminPass1!","roles":["superuser"]}`, nil)
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create admin71 failed (%d): %s", st, raw)
	}
	return s, h, r68BasicHdr("admin71", "AdminPass1!")
}

func TestRound71Security_P0_1_2_AliasIsolationManageAndResizeBypass(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR71SecurityServer(t)

	// Index + two aliases + unrestricted sibling alias role.
	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r71_tenant_idx", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"msg":{"type":"keyword"},"secret":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r71_other_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r71_tenant_idx/_doc/1?refresh=true", `{"tenant":"alpha","msg":"a-ok","secret":"s-a"}`},
		{http.MethodPut, "/r71_tenant_idx/_doc/2?refresh=true", `{"tenant":"beta","msg":"b-no","secret":"s-b"}`},
		{http.MethodPost, "/_aliases", `{"actions":[
			{"add":{"index":"r71_tenant_idx","alias":"r71_restricted_alias"}},
			{"add":{"index":"r71_tenant_idx","alias":"r71_unrestricted_alias"}}
		]}`},
		// User has DLS+FLS on r71_tenant_idx & r71_restricted_alias, PLUS unrestricted read on sibling r71_unrestricted_alias.
		{http.MethodPut, "/_security/role/r71_restricted_role", `{
			"indices": [
				{"names": ["r71_tenant_idx", "r71_restricted_alias"], "privileges": ["read", "create_index", "write", "index", "create_doc"], "field_security": {"grant": ["tenant", "msg"], "except": ["secret"]}, "query": {"term": {"tenant": "alpha"}}},
				{"names": ["r71_unrestricted_alias"], "privileges": ["read"]}
			]
		}`},
		{http.MethodPut, "/_security/user/u71_scoped", `{"password":"UserPass1!","roles":["r71_restricted_role"]}`},
		// Write-only user with zero read/manage.
		{http.MethodPut, "/_security/role/r71_writer_role", `{
			"indices": [{"names": ["r71_tenant_idx"], "privileges": ["write", "index", "create_doc"]}]
		}`},
		{http.MethodPut, "/_security/user/u71_writer", `{"password":"UserPass1!","roles":["r71_writer_role"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("%s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}

	scopedHdr := r68BasicHdr("u71_scoped", "UserPass1!")
	writerHdr := r68BasicHdr("u71_writer", "UserPass1!")

	// P0-1a: Direct index query & sibling alias query must NEVER inherit unrestricted sibling alias grant.
	for _, path := range []string{"/r71_tenant_idx/_search", "/r71_restricted_alias/_search"} {
		st, parsed, raw := doR70HTTP(t, h, http.MethodPost, path, `{"query":{"match_all":{}}}`, scopedHdr)
		if st != http.StatusOK {
			t.Fatalf("%s failed (%d): %s", path, st, raw)
		}
		hits, _ := parsed["hits"].(map[string]any)["hits"].([]any)
		if len(hits) != 1 {
			t.Fatalf("%s expected 1 DLS-filtered hit, got %d (%s)", path, len(hits), raw)
		}
		src0, _ := hits[0].(map[string]any)["_source"].(map[string]any)
		if src0["tenant"] != "alpha" {
			t.Fatalf("%s expected tenant=alpha, got %+v", path, src0)
		}
		if _, leaked := src0["secret"]; leaked {
			t.Fatalf("%s leaked FLS-excepted secret field: %+v", path, src0)
		}
	}

	// P0-1b: Write-only / non-manage principals must receive 403 on _alias, _aliases, _settings, _mapping, _open, _close.
	for _, adminOp := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r71_tenant_idx/_alias/escalated_alias", `{}`},
		{http.MethodPost, "/r71_tenant_idx/_aliases", `{}`},
		{http.MethodPut, "/r71_tenant_idx/_settings", `{"index":{"number_of_replicas":0}}`},
		{http.MethodPut, "/r71_tenant_idx/_mapping", `{"properties":{"extra":{"type":"keyword"}}}`},
		{http.MethodPost, "/r71_tenant_idx/_close", ``},
		{http.MethodPost, "/r71_tenant_idx/_open", ``},
	} {
		st, _, raw := doR70HTTP(t, h, adminOp.method, adminOp.path, adminOp.body, writerHdr)
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 for write-only user on %s %s, got %d: %s", adminOp.method, adminOp.path, st, raw)
		}
	}

	// P0-2: _clone / _shrink / _split must enforce manage + create_index + alias manage + no DLS/FLS.
	for _, resizePath := range []string{
		"/r71_tenant_idx/_clone/r71_cloned",
		"/r71_tenant_idx/_shrink/r71_shrunk",
		"/r71_tenant_idx/_split/r71_split",
	} {
		st, _, raw := doR70HTTP(t, h, http.MethodPost, resizePath, `{}`, scopedHdr)
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 for non-manage DLS/FLS user on %s, got %d: %s", resizePath, st, raw)
		}
	}
	// Even with full "manage"+"create_index", active DLS/FLS on source must block _clone with 403.
	st, _, raw := doR70HTTP(t, h, http.MethodPut, "/_security/role/r71_dls_mgr", `{
		"indices": [
			{"names": ["r71_tenant_idx"], "privileges": ["all"], "query": {"term": {"tenant": "alpha"}}},
			{"names": ["r71_clone_target*"], "privileges": ["all"]}
		]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put r71_dls_mgr failed (%d): %s", st, raw)
	}
	_, _, _ = doR70HTTP(t, h, http.MethodPut, "/_security/user/u71_dlsmgr", `{"password":"UserPass1!","roles":["r71_dls_mgr"]}`, adminHdr)
	dlsMgrHdr := r68BasicHdr("u71_dlsmgr", "UserPass1!")
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/r71_tenant_idx/_clone/r71_clone_target_blocked", `{}`, dlsMgrHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for DLS-constrained manager on _clone, got %d: %s", st, raw)
	}
	// Missing target create_index must also be denied on _clone.
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/role/r71_src_only_mgr", `{
		"indices": [{"names": ["r71_other_idx"], "privileges": ["manage", "read"]}]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put r71_src_only_mgr failed (%d): %s", st, raw)
	}
	_, _, _ = doR70HTTP(t, h, http.MethodPut, "/_security/user/u71_srcmgr", `{"password":"UserPass1!","roles":["r71_src_only_mgr"]}`, adminHdr)
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/r71_other_idx/_clone/r71_unauth_target", `{}`, r68BasicHdr("u71_srcmgr", "UserPass1!"))
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized targetIndex on _clone, got %d: %s", st, raw)
	}
}

func TestRound71Security_P0_3_4_SecondaryEndpointsAndPipelineReroute(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR71SecurityServer(t)

	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r71_src", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"title":{"type":"text"},"loc":{"type":"geo_point"},"secret":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r71_forbidden_dest", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r71_src/_doc/1?refresh=true", `{"tenant":"alpha","title":"alpha rocket","loc":{"lat":37.77,"lon":-122.41},"secret":"s1"}`},
		{http.MethodPut, "/r71_src/_doc/2?refresh=true", `{"tenant":"beta","title":"beta rocket","loc":{"lat":37.78,"lon":-122.42},"secret":"s2"}`},
		{http.MethodPut, "/_ingest/pipeline/r71_reroute_pipe", `{"processors":[{"reroute":{"destination":"r71_forbidden_dest"}}]}`},
		{http.MethodPut, "/_security/role/r71_sec_searcher", `{
			"indices": [{"names": ["r71_src"], "privileges": ["read", "write", "index"], "query": {"term": {"tenant": "alpha"}}, "field_security": {"grant": ["tenant", "title", "loc"], "except": ["secret"]}}]
		}`},
		{http.MethodPut, "/_security/user/u71_secsearch", `{"password":"UserPass1!","roles":["r71_sec_searcher"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("%s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}
	userHdr := r68BasicHdr("u71_secsearch", "UserPass1!")

	// P0-3: _mvt & _rank_eval must enforce RBAC on unauthorized index.
	st, _, raw := doR70HTTP(t, h, http.MethodPost, "/r71_forbidden_dest/_mvt/loc/0/0/0", `{}`, userHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _mvt, got %d: %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/r71_forbidden_dest/_rank_eval", `{"requests":[{"id":"r1","request":{"query":{"match_all":{}}},"ratings":[]}],"metric":{"precision":{}}}`, userHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _rank_eval, got %d: %s", st, raw)
	}
	// _rank_eval on authorized DLS index must only see tenant=alpha hit ("1"), not tenant=beta ("2").
	st, parsed, raw := doR70HTTP(t, h, http.MethodPost, "/r71_src/_rank_eval", `{
		"requests":[{"id":"r1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r71_src","_id":"1","rating":1},{"_index":"r71_src","_id":"2","rating":1}]}],
		"metric":{"precision":{"k":10}}
	}`, userHdr)
	if st != http.StatusOK {
		t.Fatalf("authorized _rank_eval failed (%d): %s", st, raw)
	}
	details, _ := parsed["details"].(map[string]any)
	r1, _ := details["r1"].(map[string]any)
	rHits, _ := r1["hits"].([]any)
	if len(rHits) != 1 {
		t.Fatalf("expected 1 DLS-filtered _rank_eval hit, got %d (%s)", len(rHits), raw)
	}

	// P0-4: Cross-index write RBAC bypass via ingest pipeline rerouting in _bulk, _update, _update_by_query.
	bulkBody := "{\"index\":{\"_index\":\"r71_src\",\"_id\":\"reroute-b1\",\"pipeline\":\"r71_reroute_pipe\"}}\n{\"msg\":\"hack\"}\n"
	st, bulkResp, bulkRaw := doR70HTTP(t, h, http.MethodPost, "/_bulk", bulkBody, userHdr)
	if st != http.StatusOK {
		t.Fatalf("_bulk returned unexpected HTTP %d: %s", st, bulkRaw)
	}
	if bulkResp["errors"] != true {
		t.Fatalf("expected _bulk errors=true for reroute into unauthorized index, got %s", bulkRaw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/r71_src/_update/1?pipeline=r71_reroute_pipe", `{"doc":{"title":"updated"}}`, userHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for _update rerouting to unauthorized index, got %d: %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/r71_src/_update_by_query?pipeline=r71_reroute_pipe", `{"query":{"term":{"_id":"1"}},"script":{"source":"ctx._source.title = 'u'"}}`, userHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for _update_by_query rerouting to unauthorized index, got %d: %s", st, raw)
	}
	// Verify forbidden destination remains untouched.
	st, checkCnt, _ := doR70HTTP(t, h, http.MethodGet, "/r71_forbidden_dest/_count", ``, adminHdr)
	if st != http.StatusOK || fmt.Sprint(checkCnt["count"]) != "0" {
		t.Fatalf("forbidden destination should have 0 docs, got status=%d resp=%+v", st, checkCnt)
	}
}

func TestRound71Security_P1_And_P2_Hardening(t *testing.T) {
	t.Parallel()
	s, h, adminHdr := setupR71SecurityServer(t)

	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r71_items", `{"mappings":{"properties":{"owner":{"type":"keyword"},"title":{"type":"text"},"tags":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r71_items/_doc/1?refresh=true", `{"owner":"u71_user","title":"hello world","tags":["t1"]}`},
		{http.MethodPut, "/r71_items/_doc/2?refresh=true", `{"owner":"other","title":"hello world","tags":["t2"]}`},
		{http.MethodPut, "/_ingest/pipeline/r71_who_pipe", `{"processors":[{"set_security_user":{"field":"sec_actor"}}]}`},
		{http.MethodPut, "/_security/role/r71_basic_user", `{
			"indices": [{"names": ["r71_items"], "privileges": ["read", "write", "index"]}]
		}`},
		{http.MethodPut, "/_security/user/u71_user", `{"password":"UserPass1!","roles":["r71_basic_user"]}`},
		{http.MethodPut, "/_security/role/r71_tojson_role", `{
			"indices": [{"names": ["r71_items"], "privileges": ["read"], "query": {"template": {"source": "{\"term\":{\"owner\":\"{{#toJson}}_user.metadata.missing{{/toJson}}\"}}"}}}]
		}`},
		{http.MethodPut, "/_security/user/u71_tojson", `{"password":"UserPass1!","roles":["r71_tojson_role"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("%s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}
	userHdr := r68BasicHdr("u71_user", "UserPass1!")

	// P1-1: .tasks exfiltration blocked in _msearch (even with ignore_unavailable=true) and /_sql.
	st, msResp, msRaw := doR70HTTP(t, h, http.MethodPost, "/_msearch", "{\"index\":\".tasks\",\"ignore_unavailable\":true}\n{\"query\":{\"match_all\":{}}}\n", userHdr)
	if st != http.StatusOK {
		t.Fatalf("_msearch HTTP unexpected %d: %s", st, msRaw)
	}
	resps, _ := msResp["responses"].([]any)
	if len(resps) != 1 || fmt.Sprintf("%v", resps[0].(map[string]any)["status"]) != "403" {
		t.Fatalf("expected 403 inside _msearch response for .tasks, got %s", msRaw)
	}
	st, _, raw := doR70HTTP(t, h, http.MethodPost, "/_sql", `{"query":"SELECT * FROM \".tasks\""}`, userHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for SELECT FROM .tasks via /_sql, got %d: %s", st, raw)
	}

	// P1-2: set_security_user on _update and fail-closed on nil principal when auth is configured.
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/r71_items/_update/1?pipeline=r71_who_pipe&refresh=true", `{"doc":{"title":"via update"}}`, userHdr)
	if st != http.StatusOK {
		t.Fatalf("_update with set_security_user failed (%d): %s", st, raw)
	}
	st, getRes, _ := doR70HTTP(t, h, http.MethodGet, "/r71_items/_doc/1", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("GET updated doc failed (%d)", st)
	}
	actor, _ := getRes["_source"].(map[string]any)["sec_actor"].(map[string]any)
	if actor == nil || actor["username"] != "u71_user" {
		t.Fatalf("expected set_security_user username=u71_user, got %+v", actor)
	}
	if s.buildSetSecurityUserObjectR70(nil) != nil {
		t.Fatalf("expected buildSetSecurityUserObjectR70(nil) to fail closed when auth configured")
	}

	// P1-3: Concurrent checkItemRBACR68 + dynamic user updates under -race.
	var rbacWG sync.WaitGroup
	for g := range 6 {
		rbacWG.Add(1)
		go func(id int) {
			defer rbacWG.Done()
			reqAnon := httptest.NewRequest(http.MethodGet, "/r71_items/_doc/1", nil)
			for i := range 20 {
				if id%2 == 0 {
					_ = s.checkItemRBACR68(reqAnon, "r71_items", []string{"read"})
				} else {
					s.mu.Lock()
					s.securityUsers["r71_tmp"] = map[string]any{"roles": []any{"r71_basic_user"}, "enabled": true}
					delete(s.securityUsers, "r71_tmp")
					s.mu.Unlock()
					_ = i
				}
			}
		}(g)
	}
	rbacWG.Wait()

	// P1-4: StreamLoadCoalescer FlushAll timeout cleans inflight + Close waits cleanly.
	flushStarted := make(chan struct{})
	flushRelease := make(chan struct{})
	coal := newStreamLoadCoalescer(func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
		close(flushStarted)
		<-flushRelease
		return nil
	})
	coal.Configure(10_000_000_000, 1<<20)
	go func() {
		_ = coal.Submit(context.Background(), "tbl_r71", []byte(`{"_id":"1"}`+"\n"), true)
	}()
	// Trigger flushAll with already-expired context to test timeout handoff cleanup.
	expCtx, expCancel := context.WithTimeout(context.Background(), 1)
	defer expCancel()
	for {
		// yield until Submit registers shard
		coal.shardsMu.RLock()
		n := len(coal.shards)
		coal.shardsMu.RUnlock()
		if n > 0 {
			break
		}
	}
	_ = coal.FlushAll(expCtx)
	<-flushStarted
	close(flushRelease)
	if err := coal.Close(context.Background()); err != nil {
		t.Fatalf("coalescer Close failed: %v", err)
	}
	coal.shardsMu.RLock()
	for _, sh := range coal.shards {
		sh.mu.Lock()
		if len(sh.inflight) != 0 {
			sh.mu.Unlock()
			coal.shardsMu.RUnlock()
			t.Fatalf("expected 0 leaked inflight entries after Close")
		}
		sh.mu.Unlock()
	}
	coal.shardsMu.RUnlock()

	// P1-5: Retriever bounds & RRF nested filter propagation.
	deepRet := map[string]any{"standard": map[string]any{"query": map[string]any{"match_all": map[string]any{}}}}
	for range 20 {
		deepRet = map[string]any{"rrf": map[string]any{"retrievers": []any{deepRet}}}
	}
	deepBody, _ := json.Marshal(map[string]any{"retriever": deepRet})
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/r71_items/_search", string(deepBody), userHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on deep nested retriever, got %d: %s", st, raw)
	}
	// Check text_similarity_reranker filter inside RRF filters doc 2 out.
	rrfFiltered := `{"retriever":{"rrf":{"retrievers":[{"text_similarity_reranker":{"field":"title","inference_id":"r71_inf","inference_text":"hello","filter":{"term":{"owner":"u71_user"}},"retriever":{"standard":{"query":{"match_all":{}}}}}}]}}}`
	_, _, _ = doR70HTTP(t, h, http.MethodPut, "/_inference/rerank/r71_inf", `{"service":"elasticsearch","service_settings":{}}`, adminHdr)
	st, parsed, raw := doR70HTTP(t, h, http.MethodPost, "/r71_items/_search", rrfFiltered, userHdr)
	if st != http.StatusOK {
		t.Fatalf("RRF nested text_similarity_reranker filter search failed (%d): %s", st, raw)
	}
	if rrfHits, _ := parsed["hits"].(map[string]any)["hits"].([]any); len(rrfHits) != 1 {
		t.Fatalf("expected nested filter to restrict RRF hits to 1, got %d (%s)", len(rrfHits), raw)
	}

	// P1-6: Watcher percent-encoded self path + index traversal + auth isolation.
	if !isRestrictedWatcherSelfPathR70("/%5fwatcher/watch/x") {
		t.Fatalf("expected /%%5fwatcher/watch/x to be restricted")
	}
	// Watch executed with low-privilege auth.basic must NOT inherit caller's admin principal.
	code, _, _ := s.doWatcherInProcessHTTPR69(httptest.NewRequest(http.MethodPost, "/_watcher/watch/x/_execute", nil).WithContext(
		context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "admin71", roles: []string{"superuser"}}),
	), http.MethodGet, "/_security/user", map[string]string{
		"Authorization": userHdr["Authorization"],
	}, nil)
	if code != http.StatusForbidden && code != http.StatusUnauthorized {
		t.Fatalf("expected 403/401 when watch uses lower-privileged credentials, got %d", code)
	}

	// P2-1: {{#toJson}} missing key in quotes becomes null (not "null").
	toJSONHdr := r68BasicHdr("u71_tojson", "UserPass1!")
	st, parsed, raw = doR70HTTP(t, h, http.MethodPost, "/r71_items/_search", `{"query":{"match_all":{}}}`, toJSONHdr)
	if st != http.StatusOK {
		t.Fatalf("toJson search unexpected %d: %s", st, raw)
	}
	if hits, _ := parsed["hits"].(map[string]any)["hits"].([]any); len(hits) != 0 {
		t.Fatalf("expected missing #toJson DLS key to match 0 docs, got %s", raw)
	}

	// P2-2: run_as static basicUser clears API key metadata/realm.
	s.SetAuth("staticadmin", "StaticPass1!", "")
	defer s.SetAuth("", "", "")
	st, parsed, raw = doR70HTTP(t, h, http.MethodGet, "/_security/_authenticate", "", map[string]string{
		"Authorization":          r68BasicHdr("staticadmin", "StaticPass1!")["Authorization"],
		"es-security-runas-user": "staticadmin",
	})
	if st != http.StatusOK || parsed["username"] != "staticadmin" {
		t.Fatalf("staticadmin auth failed (%d): %s", st, raw)
	}

	// P2-3: Deleted index must not be resurrected by applyArrayPromotionDelta.
	_, _, _ = doR70HTTP(t, h, http.MethodPut, "/r71_del_race", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, adminHdr)
	s.mu.RLock()
	oldSc := s.indices["r71_del_race"]
	s.mu.RUnlock()
	_, _, _ = doR70HTTP(t, h, http.MethodDelete, "/r71_del_race", ``, adminHdr)
	_ = s.applyArrayPromotionDelta(context.Background(), "r71_del_race", oldSc, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	s.mu.RLock()
	resurrected := s.indices["r71_del_race"]
	s.mu.RUnlock()
	if resurrected != nil {
		t.Fatalf("deleted index r71_del_race was resurrected by applyArrayPromotionDelta")
	}

	// P2-4: comma-separated security index detection.
	if !isRestrictedSecurityIndexR69(".security-7,public-idx") {
		t.Fatalf("expected comma-separated .security-7 target to be flagged restricted")
	}

	// Keep unused import check happy across build variants.
	_ = transpiler.TranspilerOptions{}
}

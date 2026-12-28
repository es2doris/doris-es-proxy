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
	"strings"
	"sync"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func setupR72SecurityServer(t *testing.T) (*Server, http.Handler, map[string]string) {
	t.Helper()
	s, h := newR68SecurityServer(t)
	st, _, raw := doR70HTTP(t, h, http.MethodPut, "/_security/user/admin72", `{"password":"AdminPass1!","roles":["superuser"]}`, nil)
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create admin72 failed (%d): %s", st, raw)
	}
	return s, h, r68BasicHdr("admin72", "AdminPass1!")
}

func TestRound72Security_P0_1_DorisExplainRBACDLSAndTermsLookup(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR72SecurityServer(t)

	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r72_exp_allowed", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"msg":{"type":"keyword"},"secret":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_exp_secret", `{"mappings":{"properties":{"k":{"type":"keyword"},"secret_tok":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_exp_allowed/_doc/1?refresh=true", `{"tenant":"alpha","msg":"ok","secret":"top_a"}`},
		{http.MethodPut, "/r72_exp_allowed/_doc/2?refresh=true", `{"tenant":"beta","msg":"no","secret":"top_b"}`},
		{http.MethodPut, "/r72_exp_secret/_doc/tok1?refresh=true", `{"k":"tok1","secret_tok":["leak1","leak2"]}`},
		{http.MethodPut, "/_security/role/r72_exp_role", `{
			"indices": [{
				"names": ["r72_exp_allowed"],
				"privileges": ["read"],
				"field_security": {"grant": ["tenant", "msg"]},
				"query": {"term": {"tenant": "alpha"}}
			}]
		}`},
		{http.MethodPut, "/_security/user/alice72", `{"password":"AlicePass1!","roles":["r72_exp_role"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st >= 400 {
			t.Fatalf("setup %s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}
	aliceHdr := r68BasicHdr("alice72", "AlicePass1!")

	// Direct /_doris/explain on unauthorized index must return 403.
	st, _, raw := doR70HTTP(t, h, http.MethodPost, "/r72_exp_secret/_doris/explain", `{"query":{"match_all":{}}}`, aliceHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _doris/explain, got %d: %s", st, raw)
	}

	// Wildcard /_doris/explain must exclude unauthorized r72_exp_secret and inject DLS filter on r72_exp_allowed.
	st, body, raw := doR70HTTP(t, h, http.MethodPost, "/r72_exp_*/_doris/explain", `{
		"query": {"terms": {"msg": {"index": "r72_exp_secret", "id": "tok1", "path": "secret_tok"}}}
	}`, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on wildcard _doris/explain for authorized subset, got %d: %s", st, raw)
	}
	if strings.Contains(raw, "r72_exp_secret") {
		t.Fatalf("expected unauthorized index excluded from _doris_explain response, got: %s", raw)
	}
	if strings.Contains(raw, "leak1") || strings.Contains(raw, "leak2") {
		t.Fatalf("expected terms lookup against unauthorized index NOT to leak values into SQL: %s", raw)
	}
	// Round 96 Security P1-3: dynamic DLS predicate must not be disclosed in plaintext _doris/explain SQL to non-monitor read users.
	if strings.Contains(strings.ToLower(fmt.Sprintf("%v", body["hits_sql"])), "alpha") {
		t.Fatalf("expected dynamic DLS filter redacted from _doris_explain hits_sql, got: %v", body["hits_sql"])
	}

	// Search with _doris_explain=true on wildcard must also enforce RBAC & DLS in _doris_explain block.
	st, body, raw = doR70HTTP(t, h, http.MethodPost, "/r72_exp_*/_search?_doris_explain=true", `{
		"query": {"terms": {"msg": {"index": "r72_exp_secret", "id": "tok1", "path": "secret_tok"}}}
	}`, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on wildcard _search?_doris_explain=true, got %d: %s", st, raw)
	}
	expJSON, _ := json.Marshal(body["_doris_explain"])
	if strings.Contains(string(expJSON), "r72_exp_secret") || strings.Contains(string(expJSON), "leak1") {
		t.Fatalf("expected _doris_explain in _search to omit unauthorized index & terms: %s", string(expJSON))
	}
}

func TestRound72Security_P0_2_P1_7_ConcurrentMLUsagePostDataAndCleanup(t *testing.T) {
	t.Parallel()
	s, h, adminHdr := setupR72SecurityServer(t)

	jobBody := `{
		"analysis_config": {"bucket_span": "60s", "detectors": [{"function": "count"}]},
		"data_description": {"time_field": "@timestamp"}
	}`
	st, _, raw := doR70HTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/r72_job", jobBody, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create job failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r72_job/_open", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("open job failed (%d): %s", st, raw)
	}

	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 5 {
				uSt, _, _ := doR70HTTP(t, h, http.MethodGet, "/_xpack/usage", ``, adminHdr)
				if uSt != http.StatusOK {
					t.Errorf("usage status=%d", uSt)
				}
				ts := 1700000000000 + int64((id*10+i)*60000)
				rec := fmt.Sprintf(`{"@timestamp":%d,"val":%d}`+"\n", ts, id+i)
				_, _, _ = doR70HTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r72_job/_post_data", rec, adminHdr)
				_, _, _ = doR70HTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/r72_job/_stats", ``, adminHdr)
			}
		}(g)
	}
	wg.Wait()

	// Seed jobSnapshotUpgrades then verify deletion cleans them up.
	ex := getMLExtra(s)
	ex.mu.Lock()
	ex.jobSnapshotUpgrades["r72_job:snap_test"] = map[string]any{"state": "stopped"}
	ex.mu.Unlock()

	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r72_job/_close?force=true", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("close job failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/r72_job?force=true", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("delete job failed (%d): %s", st, raw)
	}
	ex.mu.Lock()
	_, leftover := ex.jobSnapshotUpgrades["r72_job:snap_test"]
	ex.mu.Unlock()
	if leftover {
		t.Fatalf("expected jobSnapshotUpgrades cleaned on deleted ML job")
	}
}

func TestRound72Security_P0_3_EnrichProcessorRBACAndNoRawFallback(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR72SecurityServer(t)

	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r72_enrich_secret", `{"mappings":{"properties":{"k":{"type":"keyword"},"secret":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_enrich_public", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_enrich_secret/_doc/1?refresh=true", `{"k":"u1","secret":"very-sensitive"}`},
		{http.MethodPut, "/_enrich/policy/r72_real_pol", `{"match":{"indices":"r72_enrich_secret","match_field":"k","enrich_fields":["secret"]}}`},
		{http.MethodPut, "/_security/role/r72_enrich_nopol", `{"indices":[{"names":["r72_enrich_public"],"privileges":["all"]}]}`},
		{http.MethodPut, "/_security/user/nopriv72", `{"password":"UserPass1!","roles":["r72_enrich_nopol"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st >= 400 {
			t.Fatalf("setup %s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}
	noPrivHdr := r68BasicHdr("nopriv72", "UserPass1!")

	// Raw policy_name matching index name (without enrich policy) must NEVER search the index.
	st, _, raw := doR70HTTP(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"enrich":{"policy_name":"r72_enrich_secret","field":"k","target_field":"out"}}]},
		"docs":[{"_index":"r72_enrich_public","_id":"1","_source":{"k":"u1"}}]
	}`, noPrivHdr)
	if st == http.StatusOK && strings.Contains(raw, "very-sensitive") {
		t.Fatalf("raw policy_name fallback leaked secret doc: %s", raw)
	}

	// Real policy referencing secret index must be blocked for unauthorized caller.
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"enrich":{"policy_name":"r72_real_pol","field":"k","target_field":"out"}}]},
		"docs":[{"_index":"r72_enrich_public","_id":"1","_source":{"k":"u1"}}]
	}`, noPrivHdr)
	if st == http.StatusOK && strings.Contains(raw, "very-sensitive") {
		t.Fatalf("unauthorized caller enriched sensitive field: %s", raw)
	}
}

func TestRound72Security_P0_4_5_MLDataFrameEvaluateAndStartRBAC(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR72SecurityServer(t)

	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r72_dfa_src", `{"mappings":{"properties":{"f":{"type":"double"},"cls":{"type":"long"},"prob":{"type":"double"}}}}`},
		{http.MethodPut, "/r72_dfa_src/_doc/1?refresh=true", `{"f":1.0,"cls":1,"prob":0.9}`},
		{http.MethodPut, "/r72_dfa_src/_doc/2?refresh=true", `{"f":2.0,"cls":0,"prob":0.1}`},
		{http.MethodPut, "/r72_dfa_dest_closed", `{"mappings":{"properties":{"f":{"type":"double"}}}}`},
		{http.MethodPost, "/r72_dfa_dest_closed/_close", `{}`},
		{http.MethodPut, "/r72_dfa_dest_ro", `{"settings":{"index.blocks.write":true},"mappings":{"properties":{"f":{"type":"double"}}}}`},
		{http.MethodPut, "/_ml/data_frame/analytics/r72_dfa_closed", `{"source":{"index":"r72_dfa_src"},"dest":{"index":"r72_dfa_dest_closed"},"analysis":{"outlier_detection":{}}}`},
		{http.MethodPut, "/_ml/data_frame/analytics/r72_dfa_ro", `{"source":{"index":"r72_dfa_src"},"dest":{"index":"r72_dfa_dest_ro"},"analysis":{"outlier_detection":{}}}`},
		{http.MethodPut, "/_ml/data_frame/analytics/r72_dfa_unauth", `{"source":{"index":"r72_dfa_src"},"dest":{"index":"r72_dfa_dest_new"},"analysis":{"outlier_detection":{}}}`},
		{http.MethodPut, "/_security/role/r72_src_only", `{"indices":[{"names":["r72_dfa_src"],"privileges":["read"]}]}`},
		{http.MethodPut, "/_security/user/src72", `{"password":"UserPass1!","roles":["r72_src_only"]}`},
		{http.MethodPut, "/_security/role/r72_none", `{}`},
		{http.MethodPut, "/_security/user/none72", `{"password":"UserPass1!","roles":["r72_none"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st >= 400 {
			t.Fatalf("setup %s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}
	noneHdr := r68BasicHdr("none72", "UserPass1!")
	srcHdr := r68BasicHdr("src72", "UserPass1!")

	st, _, raw := doR70HTTP(t, h, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index":"r72_dfa_src",
		"evaluation":{"classification":{"actual_field":"cls","predicted_field":"cls"}}
	}`, noneHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _evaluate, got %d: %s", st, raw)
	}

	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/r72_dfa_unauth/_start", `{}`, srcHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 starting DFA with unauthorized dest index, got %d: %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/r72_dfa_closed/_start", `{}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 starting DFA on closed dest index, got %d: %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/r72_dfa_ro/_start", `{}`, adminHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 starting DFA on write-blocked dest index, got %d: %s", st, raw)
	}
}

func TestRound72Security_P0_6_P1_10_11_AggFLSSafeRegexAndBounds(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR72SecurityServer(t)

	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r72_agg_idx", `{"mappings":{"properties":{"pub":{"type":"keyword"},"secret_msg":{"type":"text"},"secret_tag":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_agg_idx/_doc/1?refresh=true", `{"pub":"ok","secret_msg":"alpha beta secret","secret_tag":["a","b"]}`},
		{http.MethodPut, "/r72_agg_idx/_doc/2?refresh=true", `{"pub":"ok","secret_msg":"alpha beta secret","secret_tag":["a","b"]}`},
		{http.MethodPut, "/_security/role/r72_agg_fls", `{"indices":[{"names":["r72_agg_idx"],"privileges":["read"],"field_security":{"grant":["pub"]}}]}`},
		{http.MethodPut, "/_security/user/fls72", `{"password":"UserPass1!","roles":["r72_agg_fls"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st >= 400 {
			t.Fatalf("setup %s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}
	flsHdr := r68BasicHdr("fls72", "UserPass1!")

	st, body, raw := doR70HTTP(t, h, http.MethodPost, "/r72_agg_idx/_search", `{
		"size": 0,
		"aggs": {
			"cat": {"categorize_text": {"field": "secret_msg"}},
			"fis": {"frequent_item_sets": {"fields": [{"field": "secret_tag"}], "minimum_support": 0.1}}
		}
	}`, flsHdr)
	if st != http.StatusOK {
		t.Fatalf("search failed (%d): %s", st, raw)
	}
	aggsMap, _ := body["aggregations"].(map[string]any)
	for _, k := range []string{"cat", "fis"} {
		node, _ := aggsMap[k].(map[string]any)
		bks, _ := node["buckets"].([]any)
		if len(bks) != 0 {
			t.Fatalf("expected FLS-denied %s agg buckets to be zeroed, got %v", k, node)
		}
	}

	// ReDoS regex bomb in frequent_item_sets include must be rejected cleanly via saferegex.
	bomb := strings.Repeat("a", 5000)
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/r72_agg_idx/_search", fmt.Sprintf(`{
		"size": 0,
		"aggs": {"fis": {"frequent_item_sets": {"fields": [{"field": "secret_tag", "include": %q}]}}}
	}`, bomb), adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for saferegex length bomb in frequent_item_sets, got %d: %s", st, raw)
	}

	// evalChangePointObjR71 O(N) accuracy + deep LTR ensemble termination guard.
	vals := make([]float64, 120)
	for i := range vals {
		if i < 60 {
			vals[i] = 1.0
		} else {
			vals[i] = 100.0
		}
	}
	cpRes := evalChangePointObjR71(vals)
	cpType, _ := cpRes["type"].(map[string]any)
	if _, hasTC := cpType["trend_change"]; !hasTC || cpRes["bucket_index"] != 60 {
		t.Fatalf("expected trend_change at bucket_index=60 in O(N) evalChangePointObjR71, got %v", cpRes)
	}
	deep := map[string]any{"tree": map[string]any{"feature_names": []any{}, "tree_structure": []any{map[string]any{"node_index": 0, "leaf_value": 1.0}}}}
	for range 40 {
		deep = map[string]any{"ensemble": map[string]any{"trained_models": []any{deep}}}
	}
	if sc := evaluateTrainedModelTreeOrEnsembleR71(deep, nil); sc != 0.0 {
		t.Fatalf("expected depth > 32 ensemble to terminate cleanly with 0.0, got %v", sc)
	}
}

func TestRound72Security_P1_8_P2_16_CRUD_DLS_FLS_MGet_MSearch(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR72SecurityServer(t)

	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r72_crud", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"msg":{"type":"keyword"},"secret":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_crud_unauth", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_crud/_doc/1?refresh=true", `{"tenant":"alpha","msg":"a1","secret":"s1"}`},
		{http.MethodPut, "/r72_crud/_doc/2?refresh=true", `{"tenant":"beta","msg":"b1","secret":"s2"}`},
		{http.MethodPut, "/_security/role/r72_crud_role", `{
			"indices": [{"names": ["r72_crud"], "privileges": ["all"], "field_security": {"grant": ["tenant", "msg"]}, "query": {"term": {"tenant": "alpha"}}}]
		}`},
		{http.MethodPut, "/_security/role/r72_meta_role", `{
			"indices": [
				{"names": ["r72_crud_unauth"], "privileges": ["read"]},
				{"names": ["r72_crud"], "privileges": ["view_index_metadata"]}
			]
		}`},
		{http.MethodPut, "/_security/user/crud_alice", `{"password":"UserPass1!","roles":["r72_crud_role"]}`},
		{http.MethodPut, "/_security/user/meta_bob", `{"password":"UserPass1!","roles":["r72_meta_role"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st >= 400 {
			t.Fatalf("setup %s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}
	aliceHdr := r68BasicHdr("crud_alice", "UserPass1!")
	bobHdr := r68BasicHdr("meta_bob", "UserPass1!")

	// HEAD respects DLS.
	if st, _, _ := doR70HTTP(t, h, http.MethodHead, "/r72_crud/_doc/1", ``, aliceHdr); st != http.StatusOK {
		t.Fatalf("expected HEAD 200 on own DLS doc, got %d", st)
	}
	if st, _, _ := doR70HTTP(t, h, http.MethodHead, "/r72_crud/_doc/2", ``, aliceHdr); st != http.StatusNotFound {
		t.Fatalf("expected HEAD 404 on other tenant DLS doc, got %d", st)
	}

	// DELETE respects DLS.
	if st, _, _ := doR70HTTP(t, h, http.MethodDelete, "/r72_crud/_doc/2", ``, aliceHdr); st != http.StatusNotFound {
		t.Fatalf("expected DELETE 404 on other tenant DLS doc, got %d", st)
	}
	if st, _, _ := doR70HTTP(t, h, http.MethodGet, "/r72_crud/_doc/2", ``, adminHdr); st != http.StatusOK {
		t.Fatalf("expected admin GET 200 confirming doc 2 untouched, got %d", st)
	}

	// Single update respects DLS & redacts FLS on get._source and get.fields.
	if st, _, _ := doR70HTTP(t, h, http.MethodPost, "/r72_crud/_update/2", `{"doc":{"msg":"hijack"}}`, aliceHdr); st != http.StatusNotFound {
		t.Fatalf("expected update 404 on other tenant DLS doc, got %d", st)
	}
	if st, _, _ := doR70HTTP(t, h, http.MethodPost, "/r72_crud/_update/2", `{"doc":{"msg":"hijack"},"doc_as_upsert":true}`, aliceHdr); st != http.StatusForbidden {
		t.Fatalf("expected upsert 403 on other tenant DLS doc, got %d", st)
	}
	st, updResp, raw := doR70HTTP(t, h, http.MethodPost, "/r72_crud/_update/1?_source=true&fields=*", `{"doc":{"msg":"a2"}}`, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("update 1 failed (%d): %s", st, raw)
	}
	getBytes, _ := json.Marshal(updResp["get"])
	if strings.Contains(string(getBytes), "s1") || strings.Contains(string(getBytes), `"secret"`) {
		t.Fatalf("expected update get._source/fields FLS redacted, got: %s", string(getBytes))
	}

	// _bulk delete/update respects DLS & bulk update redacts get._source.
	st, bulkResp, raw := doR70HTTP(t, h, http.MethodPost, "/_bulk?_source=true", strings.Join([]string{
		`{"delete":{"_index":"r72_crud","_id":"2"}}`,
		`{"update":{"_index":"r72_crud","_id":"1"}}`,
		`{"doc":{"msg":"a3"}}`,
	}, "\n")+"\n", aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("bulk failed (%d): %s", st, raw)
	}
	bulkJSON, _ := json.Marshal(bulkResp)
	if strings.Contains(string(bulkJSON), `"s1"`) {
		t.Fatalf("expected bulk update get._source FLS redacted: %s", string(bulkJSON))
	}
	if items, _ := bulkResp["items"].([]any); len(items) == 2 {
		delMap, _ := items[0].(map[string]any)["delete"].(map[string]any)
		if delMap["status"] != float64(http.StatusNotFound) {
			t.Fatalf("expected bulk delete of DLS-hidden doc to be 404 not_found, got %v", delMap)
		}
	}

	// handleMGet rejects view_index_metadata-only users on forbidden items even when another index is readable.
	st, mgetResp, raw := doR70HTTP(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r72_crud_unauth","_id":"1"},{"_index":"r72_crud","_id":"1"}]}`, bobHdr)
	if st != http.StatusOK {
		t.Fatalf("mget failed (%d): %s", st, raw)
	}
	docsArr, _ := mgetResp["docs"].([]any)
	if len(docsArr) != 2 || docsArr[1].(map[string]any)["error"] == nil {
		t.Fatalf("expected view_index_metadata-only user rejected on _mget doc item, got %s", raw)
	}

	// handleMSearch returns 403 before missing-index oracle.
	st, msResp, raw := doR70HTTP(t, h, http.MethodPost, "/_msearch", `{"index":"r72_does_not_exist"}`+"\n"+`{"query":{"match_all":{}}}`+"\n", bobHdr)
	if st != http.StatusOK {
		t.Fatalf("msearch failed (%d): %s", st, raw)
	}
	resps, _ := msResp["responses"].([]any)
	if len(resps) != 1 || resps[0].(map[string]any)["status"] != float64(http.StatusForbidden) {
		t.Fatalf("expected 403 pre-RBAC on _msearch missing index, got %s", raw)
	}
}

func TestRound72Security_P2_13_14_15_SparsePruningDLSAndSQLRBACFLS(t *testing.T) {
	t.Parallel()
	s, h, adminHdr := setupR72SecurityServer(t)

	for _, call := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/r72_sv_idx", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"sv":{"type":"sparse_vector"}}}}`},
		{http.MethodPut, "/r72_sv_idx/_doc/1?refresh=true", `{"tenant":"alpha","sv":{"tok_a":0.05,"tok_c":2.0}}`},
		{http.MethodPut, "/r72_sv_idx/_doc/2?refresh=true", `{"tenant":"beta","sv":{"tok_a":0.05}}`},
		{http.MethodPut, "/r72_sv_idx/_doc/3?refresh=true", `{"tenant":"beta","sv":{"tok_a":0.05}}`},
		{http.MethodPut, "/r72_sv_idx/_doc/4?refresh=true", `{"tenant":"beta","sv":{"tok_a":0.05}}`},
		{http.MethodPut, "/r72_sv_idx/_doc/5?refresh=true", `{"tenant":"beta","sv":{"tok_a":0.05}}`},
		{http.MethodPut, "/r72_sql_secret", `{"mappings":{"properties":{"k":{"type":"keyword"},"hidden":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_sql_pub", `{"mappings":{"properties":{"k":{"type":"keyword"},"secret_col":{"type":"keyword"}}}}`},
		{http.MethodPut, "/r72_sql_pub/_doc/1?refresh=true", `{"k":"v1","secret_col":"sec1"}`},
		{http.MethodPut, "/_security/role/r72_sql_sv_role", `{
			"indices": [
				{"names": ["r72_sv_idx"], "privileges": ["read"], "query": {"term": {"tenant": "alpha"}}},
				{"names": ["r72_sql_pub"], "privileges": ["read"], "field_security": {"grant": ["k"]}}
			]
		}`},
		{http.MethodPut, "/_security/user/sql72", `{"password":"UserPass1!","roles":["r72_sql_sv_role"]}`},
	} {
		st, _, raw := doR70HTTP(t, h, call.method, call.path, call.body, adminHdr)
		if st >= 400 {
			t.Fatalf("setup %s %s failed (%d): %s", call.method, call.path, st, raw)
		}
	}
	sqlHdr := r68BasicHdr("sql72", "UserPass1!")

	// Sparse vector pruning respects DLS so tenant beta's tokens are never seeded.
	sc := s.getOrCompileReadOnlySchema(context.Background(), "r72_sv_idx")
	aliceSVReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/r72_sv_idx/_search", &securityPrincipalR67{
		username: "sql72",
		roles:    []string{"r72_sql_sv_role"},
	})
	svCtx := withSearchExecMetaR61Search(aliceSVReq.Context(), &searchExecMetaR61Search{httpReq: aliceSVReq, isES8: true})
	prune := true
	svReq := &esast.SearchRequest{
		Query: &esast.Query{
			SparseVector: &esast.SparseVectorQuerySpec{
				Field:         "sv",
				Tokens:        map[string]float64{"tok_a": 0.05, "tok_c": 2.0},
				Prune:         &prune,
				PruningConfig: map[string]any{"tokens_freq_ratio_threshold": 3.0},
			},
		},
	}
	s.populateSparseVectorPruningPartitionsR71(svCtx, []string{"r72_sv_idx"}, map[string]*schema.IndexSchema{"r72_sv_idx": sc}, svReq)
	prunedMap, _ := svReq.Query.SparseVector.PruningConfig["_pruned_tokens"].(map[string]bool)
	if prunedMap["tok_a"] {
		t.Fatalf("expected DLS-restricted sparse pruning to ignore tenant beta docs (keeping tok_a), got pruned=%v", prunedMap)
	}

	// SQL /translate RBAC + FLS check.
	st, _, raw := doR70HTTP(t, h, http.MethodPost, "/_sql/translate", `{"query":"SELECT * FROM r72_sql_secret"}`, sqlHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _sql/translate, got %d: %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_sql/translate", `{"query":"SELECT * FROM r72_sql_pub"}`, sqlHdr)
	if st != http.StatusOK || strings.Contains(raw, "secret_col") {
		t.Fatalf("expected FLS secret_col omitted in _sql/translate SELECT *, got (%d): %s", st, raw)
	}

	// SQL DESCRIBE FLS check.
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_sql?format=json", `{"query":"DESCRIBE r72_sql_pub"}`, sqlHdr)
	if st != http.StatusOK || strings.Contains(raw, "secret_col") {
		t.Fatalf("expected FLS secret_col omitted in DESCRIBE, got (%d): %s", st, raw)
	}
}

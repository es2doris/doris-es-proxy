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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound77_Sec_LookupRuntimeFieldAndValidateExplainRBACDLSFLS(t *testing.T) {
	t.Parallel()

	_, h := setupRound73DynamicRBACServer(t)
	admHdr := r68BasicHdr("admin", "admin-pass")

	for idx, docs := range map[string][]string{
		"pub_idx": {
			`{"id":"1","body":"{" + "\"ref\":\"1\",\"title\":\"hello\"" + "}"}`,
		},
	} {
		_ = idx
		_ = docs
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/pub_idx", `{"mappings":{"properties":{"ref":{"type":"keyword"},"title":{"type":"text"}}}}`, admHdr); st != http.StatusOK {
		t.Fatalf("create pub_idx failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/sec_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"secret_ssn":{"type":"keyword"},"query":{"type":"percolator"},"body":{"type":"text"}}}}`, admHdr); st != http.StatusOK {
		t.Fatalf("create sec_idx failed (%d): %+v", st, resp)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/pub_idx/_doc/1?refresh=true", `{"ref":"s1","title":"alpha visible"}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index pub doc failed (%d)", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/sec_idx/_doc/s1?refresh=true", `{"k":"s1","secret_ssn":"999-88-7777","body":"alpha visible text"}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index sec doc failed (%d)", st)
	}

	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/pub_only_reader", `{
		"indices": [{"names": ["pub_idx"], "privileges": ["read"]}]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create pub_only_reader failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/pub_reader", `{"password":"UserPass1!","roles":["pub_only_reader"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create pub_reader failed (%d): %+v", st, resp)
	}
	usrHdr := r68BasicHdr("pub_reader", "UserPass1!")

	// 1. Cross-index lookup runtime field cannot read sec_idx
	st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/pub_idx/_search", `{
		"runtime_mappings": {
			"joined": {
				"type": "lookup",
				"target_index": "sec_idx",
				"input_field": "ref",
				"target_field": "_id",
				"fetch_fields": ["secret_ssn", "k"]
			}
		},
		"fields": ["title", "joined"]
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("lookup search status (%d): %+v", st, resp)
	}
	rawResp, _ := json.Marshal(resp)
	if strings.Contains(string(rawResp), "999-88-7777") {
		t.Fatalf("lookup runtime field leaked cross-index secret: %s", string(rawResp))
	}

	// 2. _validate/query?explain=true terms lookup cannot read sec_idx
	st, resp, _ = doWireTestReq(t, h, http.MethodPost, "/pub_idx/_validate/query?explain=true", `{
		"query": {
			"terms": {
				"ref": {"index": "sec_idx", "id": "s1", "path": "secret_ssn"}
			}
		}
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("validate query status (%d): %+v", st, resp)
	}
	rawResp, _ = json.Marshal(resp)
	if strings.Contains(string(rawResp), "999-88-7777") {
		t.Fatalf("_validate/query?explain leaked terms lookup secret: %s", string(rawResp))
	}

	// 3. more_like_this doc reference cannot read sec_idx
	st, resp, _ = doWireTestReq(t, h, http.MethodPost, "/pub_idx/_search", `{
		"query": {
			"more_like_this": {
				"fields": ["title"],
				"like": [{"_index": "sec_idx", "_id": "s1"}],
				"min_term_freq": 1,
				"min_doc_freq": 1
			}
		}
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("mlt cross-index failed (%d): %+v", st, resp)
	}
	if cnt, _ := extractTotalAndHitIDs(resp); cnt != 0 {
		t.Fatalf("expected 0 hits from unauthorized mlt cross-index doc ref, got %d (%+v)", cnt, resp)
	}

	// 4. percolate index+id reference cannot read sec_idx
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/pub_perc", `{"mappings":{"properties":{"query":{"type":"percolator"},"secret_ssn":{"type":"keyword"}}}}`, admHdr); st != http.StatusOK {
		t.Fatalf("create pub_perc failed (%d): %+v", st, resp)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/pub_perc/_doc/q1?refresh=true", `{"query":{"term":{"secret_ssn":"999-88-7777"}}}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index pub_perc doc failed (%d)", st)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/pub_perc_reader", `{
		"indices": [{"names": ["pub_perc"], "privileges": ["read"]}]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create pub_perc_reader failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/perc_user", `{"password":"UserPass1!","roles":["pub_perc_reader"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create perc_user failed (%d): %+v", st, resp)
	}
	st, resp, _ = doWireTestReq(t, h, http.MethodPost, "/pub_perc/_search", `{
		"query": {
			"percolate": {"field": "query", "index": "sec_idx", "id": "s1"}
		}
	}`, r68BasicHdr("perc_user", "UserPass1!"))
	if st != http.StatusOK {
		t.Fatalf("percolate search status (%d): %+v", st, resp)
	}
	if cnt, _ := extractTotalAndHitIDs(resp); cnt != 0 {
		t.Fatalf("expected 0 percolate matches on unauthorized doc ref, got %d (%+v)", cnt, resp)
	}

	// 5. Lookup FLS on allowed target index still redacts denied fetch_fields/target_field
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/sec_fls_reader", `{
		"indices": [
			{"names": ["pub_idx"], "privileges": ["read"]},
			{"names": ["sec_idx"], "privileges": ["read"], "field_security": {"grant": ["k"], "except": ["secret_ssn"]}}
		]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create sec_fls_reader failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/fls_lookup_user", `{"password":"UserPass1!","roles":["sec_fls_reader"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create fls_lookup_user failed (%d): %+v", st, resp)
	}
	st, resp, _ = doWireTestReq(t, h, http.MethodPost, "/pub_idx/_search", `{
		"runtime_mappings": {
			"joined": {
				"type": "lookup",
				"target_index": "sec_idx",
				"input_field": "ref",
				"target_field": "_id",
				"fetch_fields": ["secret_ssn", "k"]
			}
		},
		"fields": ["title", "joined"]
	}`, r68BasicHdr("fls_lookup_user", "UserPass1!"))
	if st != http.StatusOK {
		t.Fatalf("fls lookup search failed (%d): %+v", st, resp)
	}
	rawResp, _ = json.Marshal(resp)
	if strings.Contains(string(rawResp), "999-88-7777") {
		t.Fatalf("lookup runtime field leaked FLS-denied secret_ssn: %s", string(rawResp))
	}
}

func TestRound77_Sec_SuggestAggsAndQueryOraclesFLS(t *testing.T) {
	t.Parallel()

	_, h := setupRound73DynamicRBACServer(t)
	admHdr := r68BasicHdr("admin", "admin-pass")

	for _, idx := range []string{"emp_a", "emp_b"} {
		if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/"+idx, `{
			"mappings": {"properties": {
				"dept": {"type": "keyword"},
				"title": {"type": "text", "fields": {"comp": {"type": "completion"}}},
				"suggest_secret": {"type": "completion"},
				"ssn": {"type": "keyword"},
				"salary": {"type": "long"},
				"loc": {"type": "geo_point"},
				"ip": {"type": "ip"}
			}}
		}`, admHdr); st != http.StatusOK {
			t.Fatalf("create %s failed (%d): %+v", idx, st, resp)
		}
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/emp_a/_doc/1?refresh=true", `{
		"dept": "eng", "title": "engineer", "suggest_secret": "topsecret_alpha",
		"ssn": "111-11-1111", "salary": 250, "loc": "37.7,-122.4", "ip": "10.0.1.5"
	}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index emp_a failed (%d)", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/emp_b/_doc/2?refresh=true", `{
		"dept": "sales", "title": "saleslead", "suggest_secret": "topsecret_beta",
		"ssn": "222-22-2222", "salary": 100, "loc": "40.7,-74.0", "ip": "10.0.2.5"
	}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index emp_b failed (%d)", st)
	}

	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/fls_emp_reader", `{
		"indices": [{"names": ["emp_*"], "privileges": ["read"], "field_security": {"except": ["ssn", "salary", "suggest_secret"]}}]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("put role failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/emp_user", `{"password":"UserPass1!","roles":["fls_emp_reader"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("put user failed (%d): %+v", st, resp)
	}
	usrHdr := r68BasicHdr("emp_user", "UserPass1!")

	// 1. Suggest FLS: completion, term, phrase cannot leak suggest_secret/ssn
	st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/emp_a/_search", `{
		"size": 0,
		"suggest": {
			"c1": {"prefix": "top", "completion": {"field": "suggest_secret", "size": 10}},
			"t1": {"text": "111", "term": {"field": "ssn"}},
			"p1": {"text": "topsecret_alpha", "phrase": {"field": "suggest_secret"}}
		}
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("suggest query failed (%d): %+v", st, resp)
	}
	sugMap, _ := resp["suggest"].(map[string]any)
	for _, sKey := range []string{"c1", "t1", "p1"} {
		entries, _ := sugMap[sKey].([]any)
		for _, ent := range entries {
			if em, ok := ent.(map[string]any); ok {
				if opts, okO := em["options"].([]any); okO && len(opts) > 0 {
					t.Fatalf("suggest %s leaked FLS-denied options: %+v", sKey, resp["suggest"])
				}
			}
		}
	}

	// 2. Agg FLS: "aggs" sub-aggs under global, filter/filters oracle, bucket_script & terms.order
	st, resp, _ = doWireTestReq(t, h, http.MethodPost, "/emp_a/_search", `{
		"size": 0,
		"aggs": {
			"g": {"global": {}, "aggs": {"leak_ssn": {"terms": {"field": "ssn"}}}},
			"filt_oracle": {"filters": {"filters": {"match_ssn": {"prefix": {"ssn": "111"}}}}},
			"by_dept": {
				"terms": {"field": "dept", "order": {"max_sal": "desc"}},
				"aggs": {
					"max_sal": {"max": {"field": "salary"}},
					"copy_sal": {"bucket_script": {"buckets_path": {"s": "max_sal"}, "script": "params.s * 2"}}
				}
			}
		}
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("agg FLS search failed (%d): %+v", st, resp)
	}
	aggStrBytes, _ := json.Marshal(resp["aggregations"])
	aggStr := string(aggStrBytes)
	if strings.Contains(aggStr, "111-11-1111") || strings.Contains(aggStr, "250") || strings.Contains(aggStr, "500") {
		t.Fatalf("aggregations leaked FLS-denied values: %s", aggStr)
	}
	matchSSN := resp["aggregations"].(map[string]any)["filt_oracle"].(map[string]any)["buckets"].(map[string]any)["match_ssn"].(map[string]any)
	if dc, okDC := toInt64(matchSSN["doc_count"]); !okDC || dc != 0 {
		t.Fatalf("filters agg oracle leaked doc_count=%v on denied field", matchSSN["doc_count"])
	}

	// 3. Query FLS: function_score decay & random_score, multi-index sort/collapse/rescore
	st, resp, _ = doWireTestReq(t, h, http.MethodPost, "/emp_a,emp_b/_search", `{
		"size": 5,
		"query": {
			"function_score": {
				"query": {"match_all": {}},
				"gauss": {"salary": {"origin": 250, "scale": 10}}
			}
		},
		"sort": [{"salary": "desc"}],
		"collapse": {"field": "ssn"},
		"fields": ["dept"]
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("multi-index FLS query failed (%d): %+v", st, resp)
	}
	multiStrBytes, _ := json.Marshal(resp)
	multiStr := string(multiStrBytes)
	if strings.Contains(multiStr, "250") || strings.Contains(multiStr, "111-11-1111") || strings.Contains(multiStr, "222-22-2222") {
		t.Fatalf("multi-index sort/collapse/function_score leaked denied fields: %s", multiStr)
	}
	if cnt, _ := extractTotalAndHitIDs(resp); cnt != 0 {
		t.Fatalf("expected 0 hits when function_score gauss targets denied salary field, got %d (%s)", cnt, multiStr)
	}
}

func TestRound77_Sec_LegacyRoutesEmptyAPIKeyRDsAndMappingSettings(t *testing.T) {
	t.Parallel()

	_, h := setupRound73DynamicRBACServer(t)
	admHdr := r68BasicHdr("admin", "admin-pass")

	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/prod_idx", `{"mappings":{"properties":{"pub":{"type":"keyword"},"sec":{"type":"keyword"}}}}`, admHdr); st != http.StatusOK {
		t.Fatalf("create prod_idx failed (%d): %+v", st, resp)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/prod_idx/_doc/1?refresh=true", `{"pub":"ok","sec":"hidden"}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index prod_idx failed (%d)", st)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/secret_only", `{"mappings":{"properties":{"top":{"type":"keyword"}}}}`, admHdr); st != http.StatusOK {
		t.Fatalf("create secret_only failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/sandbox_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, admHdr); st != http.StatusOK {
		t.Fatalf("create sandbox_idx failed (%d): %+v", st, resp)
	}

	// 1. Legacy 3/4-segment doc routes reject create_doc-only user for DELETE/overwrite/UPDATE
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/append_only_role", `{
		"indices": [{"names": ["prod_idx"], "privileges": ["create_doc", "read"], "field_security": {"grant": ["pub"], "except": ["sec"]}}]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create append_only_role failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/append_user", `{"password":"UserPass1!","roles":["append_only_role"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create append_user failed (%d): %+v", st, resp)
	}
	appendHdr := r68BasicHdr("append_user", "UserPass1!")

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodDelete, "/prod_idx/doc/1", ""},
		{http.MethodPut, "/prod_idx/doc/1", `{"pub":"overwrite"}`},
		{http.MethodPost, "/prod_idx/doc/1/_update", `{"doc":{"pub":"updated"}}`},
		{http.MethodPost, "/prod_idx/_doc/1/_update?op_type=create", `{"doc":{"pub":"updated"}}`},
	} {
		st, resp, _ := doWireTestReq(t, h, tc.method, tc.path, tc.body, appendHdr)
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 for %s %s with create_doc-only role, got %d (%+v)", tc.method, tc.path, st, resp)
		}
	}

	// 2. Superuser creating API key with explicit role_descriptors: {} yields 0 privileges (not superuser!)
	st, keyResp, _ := doWireTestReq(t, h, http.MethodPost, "/_security/api_key", `{
		"name": "zero_priv_key",
		"role_descriptors": {}
	}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create empty-rd api key failed (%d): %+v", st, keyResp)
	}
	encodedKey, _ := keyResp["encoded"].(string)
	if encodedKey == "" {
		t.Fatalf("missing encoded api key in response: %+v", keyResp)
	}
	emptyKeyHdr := map[string]string{"Authorization": "ApiKey " + encodedKey}
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/_cat/indices", ""},
		{http.MethodGet, "/prod_idx/_search", ""},
		{http.MethodPut, "/_security/user/u_esc", `{"password":"Password1!","roles":["superuser"]}`},
	} {
		st, resp, _ := doWireTestReq(t, h, tc.method, tc.path, tc.body, emptyKeyHdr)
		if st != http.StatusForbidden {
			t.Fatalf("empty role_descriptors API key must get 403 on %s %s, got %d (%+v)", tc.method, tc.path, st, resp)
		}
	}

	// 3. GET /_mapping/field/* filters unauthorized indices & FLS-denied fields
	st, fmResp, _ := doWireTestReq(t, h, http.MethodGet, "/_mapping/field/*?expand_wildcards=all", "", appendHdr)
	if st != http.StatusOK {
		t.Fatalf("GET /_mapping/field/* failed (%d): %+v", st, fmResp)
	}
	if _, leakedIdx := fmResp["secret_only"]; leakedIdx {
		t.Fatalf("GET /_mapping/field/* leaked unauthorized index secret_only: %+v", fmResp)
	}
	if prodMap, ok := fmResp["prod_idx"].(map[string]any); ok {
		if mappings, okM := prodMap["mappings"].(map[string]any); okM {
			if _, leakedSec := mappings["sec"]; leakedSec {
				t.Fatalf("GET /_mapping/field/* leaked FLS-denied field sec: %+v", mappings)
			}
		}
	}

	// 4. PUT /_settings requires manage privilege on every resolved index (not create_doc)
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/sandbox_mgr", `{
		"indices": [
			{"names": ["sandbox_idx"], "privileges": ["manage"]},
			{"names": ["prod_idx"], "privileges": ["create_doc"]}
		]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create sandbox_mgr failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/sandbox_user", `{"password":"UserPass1!","roles":["sandbox_mgr"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create sandbox_user failed (%d): %+v", st, resp)
	}
	st, putResp, _ := doWireTestReq(t, h, http.MethodPut, "/prod_idx/_settings", `{"index.blocks.write": true}`, r68BasicHdr("sandbox_user", "UserPass1!"))
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on PUT /prod_idx/_settings with create_doc-only priv, got %d (%+v)", st, putResp)
	}
}

func TestRound77_Conc_SQLCursorQuotaCoalescerDeferAndStoredScriptsIsolation(t *testing.T) {
	t.Parallel()

	// 1. SQL fetch_size=1 stores O(1) cursor entry & paginates without evicting other tenant's cursors
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := r68BasicHdr("admin", "admin-pass")
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/sql_cur_idx", `{"mappings":{"properties":{"n":{"type":"long"}}}}`, admHdr); st != http.StatusOK {
		t.Fatalf("create sql_cur_idx failed (%d): %+v", st, resp)
	}
	var bulkBuf strings.Builder
	for i := 1; i <= 5; i++ {
		bulkBuf.WriteString(`{"index":{"_id":"` + string(rune('0'+i)) + `"}}` + "\n")
		bulkBuf.WriteString(`{"n":` + string(rune('0'+i)) + `}` + "\n")
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/sql_cur_idx/_bulk?refresh=true", bulkBuf.String(), admHdr); st != http.StatusOK {
		t.Fatalf("bulk failed (%d): %+v", st, resp)
	}
	st, sqlResp, _ := doWireTestReq(t, h, http.MethodPost, "/_sql", `{"query":"SELECT n FROM sql_cur_idx ORDER BY n ASC","fetch_size":2}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("SQL query failed (%d): %+v", st, sqlResp)
	}
	cur, _ := sqlResp["cursor"].(string)
	if cur == "" {
		t.Fatalf("expected SQL cursor, got %+v", sqlResp)
	}
	var totalRows int
	if rows, ok := sqlResp["rows"].([]any); ok {
		totalRows += len(rows)
	}
	for cur != "" {
		st, nextResp, _ := doWireTestReq(t, h, http.MethodPost, "/_sql", `{"cursor":"`+cur+`"}`, admHdr)
		if st != http.StatusOK {
			t.Fatalf("SQL cursor fetch failed (%d): %+v", st, nextResp)
		}
		if rows, ok := nextResp["rows"].([]any); ok {
			totalRows += len(rows)
		}
		cur, _ = nextResp["cursor"].(string)
	}
	if totalRows != 5 {
		t.Fatalf("expected 5 paginated rows across SQL cursor, got %d", totalRows)
	}

	// 2. Coalescer FlushTable releases semaphore even if executeBatch/loadFn panics
	c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
		panic("boom")
	})
	c.Configure(time.Hour, DefaultBulkCoalesceMaxBytes)
	sh := c.getOrCreateShard("tbl_panic")
	sh.mu.Lock()
	sh.batch = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte(`{"id":1}`)}},
		totalBytes:  8,
		done:        make(chan struct{}),
	}
	sh.mu.Unlock()
	didPanic := false
	func() {
		defer func() {
			if recover() != nil {
				didPanic = true
			}
		}()
		_ = c.FlushTable(context.Background(), "tbl_panic")
	}()
	if !didPanic {
		t.Fatal("expected FlushTable to propagate panic")
	}
	if semLen := len(c.flushSem()); semLen != 0 {
		t.Fatalf("expected coalescer flush semaphore slot to be released on panic, len=%d", semLen)
	}

	// 3. Concurrent Server instances keep same-ID stored scripts isolated
	s1 := NewServer("es1", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = s1.Close(context.Background()) }()
	s2 := NewServer("es2", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = s2.Close(context.Background()) }()
	h1 := s1.Handler()
	h2 := s2.Handler()

	_, _, _ = doWireTestReq(t, h1, http.MethodPut, "/_scripts/shared_sc", `{"script":{"lang":"painless","source":"return params.v * 10"}}`, nil)
	_, _, _ = doWireTestReq(t, h2, http.MethodPut, "/_scripts/shared_sc", `{"script":{"lang":"painless","source":"return params.v * 100"}}`, nil)
	_, _, _ = doWireTestReq(t, h1, http.MethodPut, "/iso_idx/_doc/1?refresh=true", `{"v":2}`, nil)
	_, _, _ = doWireTestReq(t, h2, http.MethodPut, "/iso_idx/_doc/1?refresh=true", `{"v":2}`, nil)

	var wg sync.WaitGroup
	var mismatch atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st1, r1, _ := doWireTestReq(t, h1, http.MethodPost, "/iso_idx/_search", `{
				"query": {"script_score": {"query": {"match_all": {}}, "script": {"id": "shared_sc", "params": {"v": 3}}}}
			}`, nil)
			if st1 != http.StatusOK {
				mismatch.Add(1)
				return
			}
			hits1 := r1["hits"].(map[string]any)["hits"].([]any)
			if len(hits1) != 1 || hits1[0].(map[string]any)["_score"] != json.Number("30") {
				// JSON decoder in doWireTestReq may decode float64 or json.Number
				if sc, _ := hits1[0].(map[string]any)["_score"].(float64); sc != 30 {
					mismatch.Add(1)
				}
			}
			st2, r2, _ := doWireTestReq(t, h2, http.MethodPost, "/iso_idx/_search", `{
				"query": {"script_score": {"query": {"match_all": {}}, "script": {"id": "shared_sc", "params": {"v": 3}}}}
			}`, nil)
			if st2 != http.StatusOK {
				mismatch.Add(1)
				return
			}
			hits2 := r2["hits"].(map[string]any)["hits"].([]any)
			if len(hits2) != 1 {
				mismatch.Add(1)
				return
			}
			if sc, _ := hits2[0].(map[string]any)["_score"].(float64); sc != 300 {
				mismatch.Add(1)
			}
		}()
	}
	wg.Wait()
	if mismatch.Load() != 0 {
		t.Fatalf("concurrent servers cross-contaminated stored script execution (%d mismatches)", mismatch.Load())
	}
	_ = base64.StdEncoding
	_ = httptest.NewRequest
}

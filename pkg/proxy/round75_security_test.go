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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound75_Sec_Percent2FRBACAndEntityValidation(t *testing.T) {
	t.Parallel()
	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	mustJSON := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	doWireTestReq(t, h, http.MethodPut, "/public_r75/_doc/a%2Fb?refresh=true", `{"msg":"hello"}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/secret_r75/_doc/1?refresh=true", `{"msg":"topsecret"}`, admHdr)

	doWireTestReq(t, h, http.MethodPut, "/_security/role/r75_pub_reader", `{
		"indices":[{"names":["public_r75"],"privileges":["read"]}]
	}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/_security/user/pub_reader", `{
		"password":"reader-password-123","roles":["r75_pub_reader"]
	}`, admHdr)
	readerHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("pub_reader:reader-password-123")),
	}

	// 1. %2F encoded path segment RBAC bypass attempts must be denied
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/%2F_terms_enum", `{"index":"secret_r75","field":"msg"}`},
		{http.MethodPost, "/%2F_search", `{"query":{"match_all":{}}}`},
		{http.MethodGet, "/%2F_security%2Fuser", ``},
		{http.MethodGet, "/%2F_cat%2Findices", ``},
		{http.MethodGet, "/_cluster%2Fhealth", ``},
		{http.MethodPost, "/secret_r75%2F_search", `{"query":{"match_all":{}}}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", readerHdr["Authorization"])
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unexpectedly returned %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Unauthenticated spoofed health probe via %2F must be rejected (401)
	for _, p := range []string{"/%2F", "/_cluster/health%2F"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s, got %d: %s", p, rec.Code, rec.Body.String())
		}
	}

	// 3. Legitimate encoded document ID on authorized index still works
	reqDoc := httptest.NewRequest(http.MethodGet, "/public_r75/_doc/a%2Fb", nil)
	reqDoc.Header.Set("Authorization", readerHdr["Authorization"])
	recDoc := httptest.NewRecorder()
	h.ServeHTTP(recDoc, reqDoc)
	if recDoc.Code != http.StatusOK {
		t.Fatalf("expected encoded doc id read 200, got %d: %s", recDoc.Code, recDoc.Body.String())
	}

	// 4. Invalid security entity names are rejected
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/_security/user/..%2Fbad", `{"password":"Password123!","roles":["r75_pub_reader"]}`},
		{http.MethodPut, "/_security/user/_reserved", `{"password":"Password123!","roles":["r75_pub_reader"]}`},
		{http.MethodPut, "/_security/role/bad*role", `{"indices":[]}`},
	} {
		code, resp, _ := doWireTestReq(t, h, tc.method, tc.path, tc.body, admHdr)
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on %s %s, got %d: %s", tc.method, tc.path, code, mustJSON(resp))
		}
	}
	if _, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_security/role", `{"roles":{"bad..role":{"cluster":[]}}}`, admHdr); resp["errors"] == nil {
		t.Fatalf("expected bulk role errors for invalid role name, got %+v", resp)
	} else if errMap, ok := resp["errors"].(map[string]any); !ok || errMap["count"] != float64(1) {
		t.Fatalf("expected bulk role error count=1 for invalid role name, got %+v", resp)
	}

	// 5. Direct handleSecurityAPI blocks non-manage_security caller mutations
	directReq := httptest.NewRequest(http.MethodPut, "/_security/user/pwned", strings.NewReader(`{"password":"Password123!","roles":["superuser"]}`))
	directReq.Header.Set("Authorization", readerHdr["Authorization"])
	directRec := httptest.NewRecorder()
	s.handleSecurityAPI(directRec, directReq, []string{"_security", "user", "pwned"})
	if directRec.Code != http.StatusForbidden {
		t.Fatalf("expected direct handleSecurityAPI 403 for non-admin, got %d: %s", directRec.Code, directRec.Body.String())
	}
}

func TestRound75_Sec_UnscopedJobEndpointsRBACDLSFLS(t *testing.T) {
	t.Parallel()
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	doWireTestReq(t, h, http.MethodPut, "/r75_job_pub/_doc/1?refresh=true", `{"tenant":"a","pub":"alpha","secret":"leakA"}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/r75_job_pub/_doc/2?refresh=true", `{"tenant":"b","pub":"beta","secret":"leakB"}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/r75_job_sec/_doc/1?refresh=true", `{"tenant":"x","secret":"secretIndex"}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/profiling-stackframes/_doc/1?refresh=true", `{"tenant":"a","Stackframe":{"function":{"name":"pubFn"}},"secret_trace":"secretFn"}`, admHdr)

	doWireTestReq(t, h, http.MethodPut, "/_security/role/r75_job_role", `{
		"indices":[{"names":["r75_job_pub"],"privileges":["read"],"query":{"term":{"tenant":"a"}},"field_security":{"grant":["tenant","pub"]}}]
	}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/_security/user/job_user", `{
		"password":"job-password-123","roles":["r75_job_role"]
	}`, admHdr)
	usrHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("job_user:job-password-123")),
	}

	// _transform/_preview denies secret index & filters DLS/FLS on allowed index
	if code, _, _ := doWireTestReq(t, h, http.MethodPost, "/_transform/_preview", `{
		"source":{"index":["r75_job_sec"]},
		"dest":{"index":"out_idx"},
		"pivot":{"group_by":{"tenant":{"terms":{"field":"tenant"}}},"aggregations":{"c":{"value_count":{"field":"tenant"}}}}
	}`, usrHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 transform preview on secret index, got %d", code)
	}
	if code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_transform/_preview", `{
		"source":{"index":["r75_job_pub"]},
		"dest":{"index":"out_idx"},
		"pivot":{"group_by":{"tenant":{"terms":{"field":"tenant"}}},"aggregations":{"c":{"value_count":{"field":"tenant"}}}}
	}`, usrHdr); code != http.StatusOK || strings.Contains(string(mustMarshalR75(resp)), `"b"`) || strings.Contains(string(mustMarshalR75(resp)), `"leakA"`) {
		t.Fatalf("expected 200 filtered transform preview without tenant b or secret, got %d (%+v)", code, resp)
	}

	// _rollup_search denies secret index on root and path
	if code, _, _ := doWireTestReq(t, h, http.MethodPost, "/r75_job_sec/_rollup_search", `{"size":0,"aggs":{"t":{"terms":{"field":"tenant"}}}}`, usrHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 rollup_search on secret index, got %d", code)
	}

	// _text_structure/find_field_structure denies secret index and respects FLS
	if code, _, _ := doWireTestReq(t, h, http.MethodPost, "/_text_structure/find_field_structure?index=r75_job_sec&field=secret", ``, usrHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 find_field_structure on secret index, got %d", code)
	}
	if code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_text_structure/find_field_structure?index=r75_job_pub&field=secret", ``, usrHdr); code != http.StatusOK || strings.Contains(string(mustMarshalR75(resp)), "leakA") {
		t.Fatalf("expected find_field_structure FLS redaction of secret field, got %d: %+v", code, resp)
	}

	// _profiling/* denies caller without read on profiling-stackframes
	for _, p := range []string{"/_profiling/flamegraph", "/_profiling/stacktraces", "/_profiling/topn_functions"} {
		if code, _, _ := doWireTestReq(t, h, http.MethodGet, p, ``, usrHdr); code != http.StatusForbidden {
			t.Fatalf("expected 403 on %s for unprivileged user, got %d", p, code)
		}
	}

	// _graph/explore denies secret index and respects DLS
	if code, _, _ := doWireTestReq(t, h, http.MethodPost, "/r75_job_sec/_graph/explore", `{"vertices":[{"field":"tenant"}]}`, usrHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 graph explore on secret index, got %d", code)
	}
	if code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r75_job_pub/_graph/explore", `{"vertices":[{"field":"tenant"}]}`, usrHdr); code != http.StatusOK || strings.Contains(string(mustMarshalR75(resp)), `"b"`) {
		t.Fatalf("expected graph explore DLS filter excluding tenant b, got %d: %+v", code, resp)
	}
}

func TestRound75_Sec_FLSOraclesAndSecondaryLeaks(t *testing.T) {
	t.Parallel()
	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	doWireTestReq(t, h, http.MethodPut, "/r75_fls", `{
		"mappings":{"properties":{
			"tenant":{"type":"keyword"},
			"pub":{"type":"keyword"},
			"secret":{"type":"keyword"},
			"created":{"type":"date"}
		}}
	}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/r75_fls/_doc/1?refresh=true", `{"tenant":"a","pub":"ok","secret":"topsecret","created":"2026-01-01T12:00:00Z"}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/r75_fls/_doc/2?refresh=true", `{"tenant":"b","pub":"hidden","secret":"hidden","only_b":"leak_cap","created":"2026-01-02T12:00:00Z"}`, admHdr)

	doWireTestReq(t, h, http.MethodPut, "/_security/role/r75_fls_role", `{
		"indices":[{
			"names":["r75_fls","r75_fls_dest"],
			"privileges":["all"],
			"query":{"term":{"tenant":"a"}},
			"field_security":{"grant":["tenant","pub","created"]}
		}]
	}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/_security/user/fls_user", `{
		"password":"fls-password-123","roles":["r75_fls_role"]
	}`, admHdr)
	flsHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("fls_user:fls-password-123")),
	}

	// 1. Wrapper, Script, ScriptScore, FunctionScore, Pinned, Span*, QueryString FLS oracle queries must return 0 hits
	wrapperB64 := base64.StdEncoding.EncodeToString([]byte(`{"term":{"secret":"topsecret"}}`))
	oracleQueries := []string{
		`{"query":{"wrapper":{"query":"` + wrapperB64 + `"}}}`,
		`{"query":{"script":{"script":{"source":"doc['secret'].value == 'topsecret'"}}}}`,
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['secret'].value == 'topsecret' ? 10 : 1"}}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"field_value_factor":{"field":"secret"}}]}}}`,
		`{"query":{"pinned":{"ids":["missing"],"organic":{"term":{"secret":"topsecret"}}}}}`,
		`{"query":{"span_term":{"secret":"topsecret"}}}`,
		`{"query":{"span_near":{"clauses":[{"span_term":{"secret":"topsecret"}}],"slop":0}}}`,
		`{"query":{"query_string":{"query":"secret:topsecret"}}}`,
		`{"query":{"simple_query_string":{"query":"secret:topsecret"}}}`,
		`{"query":{"field_masking_span":{"query":{"span_term":{"secret":"topsecret"}},"field":"secret"}}}`,
	}
	for _, q := range oracleQueries {
		code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r75_fls/_search", q, flsHdr)
		if code != http.StatusOK {
			t.Fatalf("unexpected search status %d for %s: %+v", code, q, resp)
		}
		cnt, _ := extractTotalAndHitIDs(resp)
		if cnt != 0 {
			t.Fatalf("FLS oracle leaked %d hit(s) for query %s: %+v", cnt, q, resp)
		}
	}

	// 2. ISO-8601 timestamp value colon inside query_string on allowed field still matches
	codeQS, respQS, _ := doWireTestReq(t, h, http.MethodPost, "/r75_fls/_search", `{"query":{"query_string":{"query":"created:2026-01-01T12:00:00Z"}}}`, flsHdr)
	if codeQS != http.StatusOK {
		t.Fatalf("expected 200 on allowed created timestamp query_string, got %d: %+v", codeQS, respQS)
	}
	if cnt, _ := extractTotalAndHitIDs(respQS); cnt != 1 {
		t.Fatalf("expected 1 hit on allowed ISO timestamp query_string, got %d: %+v", cnt, respQS)
	}

	// 2b. Collapse search query targeting secret field redacted under FLS
	if codeCol, respCol, _ := doWireTestReq(t, h, http.MethodPost, "/r75_fls/_search", `{"query":{"term":{"secret":"topsecret"}},"collapse":{"field":"tenant"}}`, flsHdr); codeCol == http.StatusOK {
		if cnt, _ := extractTotalAndHitIDs(respCol); cnt != 0 {
			t.Fatalf("expected 0 hits for collapsed FLS-denied query, got %d: %+v", cnt, respCol)
		}
	}

	// 3. Scripted _update, _update_by_query, _bulk update blocked (403) under active FLS
	if code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r75_fls/_update/1", `{"script":{"source":"ctx._source.pub = 'hacked'"}}`, flsHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 scripted _update under FLS, got %d: %+v", code, resp)
	}
	if code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r75_fls/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"ctx._source.pub = 'hacked'"}}`, flsHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 scripted _update_by_query under FLS, got %d: %+v", code, resp)
	}
	if code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_bulk", "{\"update\":{\"_index\":\"r75_fls\",\"_id\":\"1\"}}\n{\"script\":{\"source\":\"ctx._source.pub='x'\"}}\n", flsHdr); code == http.StatusOK {
		items, _ := resp["items"].([]any)
		upd, _ := items[0].(map[string]any)["update"].(map[string]any)
		if st, _ := toInt64(upd["status"]); st != http.StatusForbidden {
			t.Fatalf("expected 403 bulk update item under FLS, got %+v", upd)
		}
	}

	// 4. DBQ and Reindex redact FLS query terms on secret field (0 matched/deleted/created)
	if code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r75_fls/_delete_by_query", `{"query":{"term":{"secret":"topsecret"}}}`, flsHdr); code != http.StatusOK || resp["deleted"] != float64(0) {
		t.Fatalf("expected 0 deleted for FLS-denied query in DBQ, got %d %+v", code, resp)
	}
	if code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r75_fls","query":{"term":{"secret":"topsecret"}}},"dest":{"index":"r75_fls_dest"}}`, flsHdr); code != http.StatusOK || resp["created"] != float64(0) {
		t.Fatalf("expected 0 created for FLS-denied query in reindex, got %d %+v", code, resp)
	}

	// 5. _field_caps excludes FLS-denied fields and fields only in DLS-hidden docs
	if code, resp, _ := doWireTestReq(t, h, http.MethodGet, "/r75_fls/_field_caps?fields=*&include_empty_fields=false", ``, flsHdr); code != http.StatusOK || strings.Contains(string(mustMarshalR75(resp)), `"secret"`) || strings.Contains(string(mustMarshalR75(resp)), `"only_b"`) {
		t.Fatalf("expected _field_caps to hide FLS/DLS fields, got %d: %+v", code, resp)
	}

	// 6. Index-scoped _fleet/secrets rejected 403
	if code, _, _ := doWireTestReq(t, h, http.MethodGet, "/r75_fls/_fleet/secrets", ``, admHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 index-scoped _fleet/secrets, got %d", code)
	}

	// 7. EscapeDorisBacktickIdent in DROP TABLE DDL + async task drain + fetchErrorURLDetail transport reuse
	if got := schema.EscapeDorisBacktickIdent("a`b"); got != "a``b" {
		t.Fatalf("expected backtick escape a``b, got %q", got)
	}
	reg := newTaskRegistry()
	ctx, cancel := context.WithCancel(context.Background())
	_ = reg.register("t1", "test", 0, nil, cancel)
	reg.cancelAllActiveR75()
	if ctx.Err() == nil {
		t.Fatal("expected cancelAllActiveR75 to cancel tracked task")
	}

	s.MarkReadyzDraining()
	if !s.IsReadyzDraining() {
		t.Fatal("expected IsReadyzDraining true")
	}
	drainReq := httptest.NewRequest(http.MethodPost, "/r75_fls/_delete_by_query?wait_for_completion=false", strings.NewReader(`{"query":{"match_all":{}}}`))
	drainRec := httptest.NewRecorder()
	s.launchAsyncTaskRound60(drainRec, drainReq, []byte(`{"query":{"match_all":{}}}`), "indices:data/write/delete/byquery", "local", 0, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{})
	})
	if drainRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 during drain for launchAsyncTaskRound60, got %d: %s", drainRec.Code, drainRec.Body.String())
	}

	// Ensure StreamLoadClient errHTTPClient transport fallback reuses httpClient.Transport safely
	customCli := &http.Client{Transport: &http.Transport{MaxIdleConns: 7}}
	slc := NewStreamLoadClient(StreamLoadConfig{})
	slc.httpClient = customCli
	if got := slc.fetchErrorURLDetail(context.Background(), "invalid://\x7f"); got != "" {
		t.Fatalf("expected empty on invalid error url, got %q", got)
	}
	// Verify Rescore & Sort FLS redaction leaves req safely redacted
	redReq := redactSearchRequestForFLSR74(&esast.SearchRequest{
		Rescore: []esast.RescoreSpec{{Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{Term: map[string]esast.TermEntry{"secret": {Value: "x"}}}}}},
		Sort:    esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "secret"}}, {Entry: esast.SortFieldSpec{Field: "_script"}}, {Entry: esast.SortFieldSpec{Field: "pub"}}},
	}, "r75_fls", map[string]flsRuleR68{"r75_fls": {grants: []string{"pub"}}}, []string{"r75_fls"})
	if len(redReq.Sort) != 1 || redReq.Sort[0].Entry.Field != "pub" || redReq.Rescore[0].Query.RescoreQuery.MatchNone == nil {
		t.Fatalf("expected Rescore match_none & Sort stripped to pub, got %+v", redReq)
	}
	_ = bytes.TrimSpace
}

func mustMarshalR75(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newServerCovCoreR69(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_cov_core_r69", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doHTTPCovCoreR69(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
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

func basicHdrCovCoreR69(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

func TestRound69CovCore_BulkTSDBSemanticRBACAndUpdateConflicts(t *testing.T) {
	t.Parallel()
	s, h := newServerCovCoreR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpass"
	s.authMu.Unlock()
	adminHdr := basicHdrCovCoreR69("elastic", "adminpass")
	mustAdmin := func(method, path, body string) map[string]any {
		st, parsed, raw := doHTTPCovCoreR69(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
		return parsed
	}

	// TSDB index single-doc conflict & update + bulk TSDB paths
	mustAdmin(http.MethodPut, "/tsdb_cov", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"type":"keyword","time_series_dimension":true},
			"cpu":{"type":"double","time_series_metric":"gauge"}
		}}
	}`)
	tsCreated := mustAdmin(http.MethodPost, "/tsdb_cov/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`)
	tsID, _ := tsCreated["_id"].(string)
	// Single-doc create conflict on existing TSDB doc -> 409
	st, _, raw := doHTTPCovCoreR69(t, h, http.MethodPut, "/tsdb_cov/_create/"+tsID, `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.6}`, adminHdr)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 TSDB create conflict, got %d: %s", st, raw)
	}
	// Single-doc overwrite on existing TSDB doc -> 200
	mustAdmin(http.MethodPut, "/tsdb_cov/_doc/"+tsID, `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.7}`)

	// Bulk TSDB: missing @timestamp error (explicit ID & auto ID), existing create conflict, existing index update
	bulkTSDB := strings.Join([]string{
		`{"index":{"_index":"tsdb_cov","_id":"ts_bad_id"}}`,
		`{"host":"h1","cpu":1.0}`,
		`{"index":{"_index":"tsdb_cov"}}`,
		`{"host":"h1","cpu":1.0}`,
		`{"create":{"_index":"tsdb_cov","_id":"` + tsID + `"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.8}`,
		`{"index":{"_index":"tsdb_cov","_id":"` + tsID + `"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.9}`,
	}, "\n") + "\n"
	bulkRes := mustAdmin(http.MethodPost, "/_bulk", bulkTSDB)
	if bulkRes["errors"] != true {
		t.Fatalf("expected bulk errors=true for TSDB validation/conflict, got %v", bulkRes)
	}

	// Semantic text index for bulk error + bulk update recompute + _update_by_query create conflict & semantic error
	mustAdmin(http.MethodPut, "/_inference/sparse_embedding/cov_bad_inf", `{"service":"elser","service_settings":{"adaptive_allocations":{"enabled":false}}}`)
	mustAdmin(http.MethodPut, "/sem_cov", `{
		"mappings":{"properties":{
			"title":{"type":"keyword"},
			"body_sem":{"type":"semantic_text","inference_id":"missing_inf_id"}
		}}
	}`)
	mustAdmin(http.MethodPut, "/sem_cov/_doc/s1", `{"title":"hello"}`)
	mustAdmin(http.MethodPost, "/_refresh", "")

	// Bulk index & update with semantic_text error
	bulkSem := strings.Join([]string{
		`{"index":{"_index":"sem_cov","_id":"s_err"}}`,
		`{"title":"t","body_sem":"trigger missing inference"}`,
		`{"index":{"_index":"sem_cov"}}`,
		`{"title":"t2","body_sem":"trigger missing inference auto id"}`,
		`{"update":{"_index":"sem_cov","_id":"s1"}}`,
		`{"script":{"source":"ctx.op = 'create';"}}`,
		`{"update":{"_index":"sem_cov","_id":"s1"}}`,
		`{"doc":{"body_sem":"trigger missing inference on update"}}`,
	}, "\n") + "\n"
	bulkSemRes := mustAdmin(http.MethodPost, "/_bulk", bulkSem)
	if bulkSemRes["errors"] != true {
		t.Fatalf("expected bulk errors=true for semantic/create conflict, got %v", bulkSemRes)
	}

	// _update_by_query ctx.op='create' rejection and semantic_text error + working test_service semantic_text recompute
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/sem_cov/_update_by_query", `{"script":{"source":"ctx.op = 'create';"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _update_by_query create op, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/sem_cov/_update_by_query", `{"script":{"source":"ctx._source.body_sem = 'fail inference';"}}`, adminHdr)
	if st < 400 {
		t.Fatalf("expected error on _update_by_query semantic_text failure, got %d", st)
	}

	mustAdmin(http.MethodPut, "/_inference/sparse_embedding/cov_ok_inf", `{"service":"test_service","service_settings":{}}`)
	mustAdmin(http.MethodPut, "/sem_ok_cov", `{
		"mappings":{"properties":{
			"title":{"type":"keyword"},
			"body_sem":{"type":"semantic_text","inference_id":"cov_ok_inf"}
		}}
	}`)
	mustAdmin(http.MethodPut, "/sem_ok_cov/_doc/ok1", `{"title":"v1","body_sem":"hello world"}`)
	mustAdmin(http.MethodPost, "/_refresh", "")
	// Bulk update with semantic_text recompute on upsert & existing doc
	bulkSemOK := strings.Join([]string{
		`{"update":{"_index":"sem_ok_cov","_id":"ok1"}}`,
		`{"doc":{"body_sem":"updated semantic text"}}`,
		`{"update":{"_index":"sem_ok_cov","_id":"ok_new"}}`,
		`{"upsert":{"title":"new","body_sem":"upsert semantic text"}}`,
	}, "\n") + "\n"
	mustAdmin(http.MethodPost, "/_bulk", bulkSemOK)
	mustAdmin(http.MethodPost, "/sem_ok_cov/_update_by_query", `{"script":{"source":"ctx._source.body_sem = 'ubq semantic text';"}}`)

	// Bulk RBAC: create_index-only user cannot index explicit ID, alias denied batch, unmapped field denied
	mustAdmin(http.MethodPut, "/cov_b1", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPut, "/cov_b2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"cov_b1","alias":"cov_ambig"}},{"add":{"index":"cov_b2","alias":"cov_ambig"}},{"add":{"index":"cov_b1","alias":"cov_single_al"}}]}`)

	mustAdmin(http.MethodPut, "/_security/role/create_only_cov", `{
		"indices":[{"names":["cov_b1","cov_single_al"],"privileges":["create_index","create"]}]
	}`)
	mustAdmin(http.MethodPut, "/_security/user/createuser", `{"password":"cpw","roles":["create_only_cov"]}`)
	createHdr := basicHdrCovCoreR69("createuser", "cpw")

	bulkRBAC := strings.Join([]string{
		`{"index":{"_index":"cov_b1","_id":"explicit1"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"cov_b1"}}`,
		`{"k":"v","unmapped_new":"fail_auto_put"}`,
		`{"index":{"_index":"cov_b2","_id":"denied_b2"}}`,
		`{"k":"v"}`,
	}, "\n") + "\n"
	st, rBody, _ := doHTTPCovCoreR69(t, h, http.MethodPost, "/_bulk", bulkRBAC, createHdr)
	if st != http.StatusOK || rBody["errors"] != true {
		t.Fatalf("expected 200 with item errors=true for RBAC denials, got %d %v", st, rBody)
	}
	// Ambiguous alias write error in bulk
	bulkAmbig := `{"index":{"_index":"cov_ambig","_id":"1"}}` + "\n" + `{"k":"v"}` + "\n"
	ambigRes := mustAdmin(http.MethodPost, "/_bulk", bulkAmbig)
	if ambigRes["errors"] != true {
		t.Fatalf("expected errors=true for ambiguous alias bulk write, got %v", ambigRes)
	}
}

func TestRound69CovCore_SearchScriptsInnerHitsDataStreamAndResolve(t *testing.T) {
	t.Parallel()
	s, h := newServerCovCoreR69(t)

	// Index with nested, token_count, constant_keyword, alias, runtime fields
	_, _, raw := doHTTPCovCoreR69(t, h, http.MethodPut, "/srch_cov", `{
		"mappings":{
			"runtime":{"rt_comp":{"type":"composite","fields":{"sub":{"type":"keyword"}}}},
			"properties":{
				"title":{"type":"text","fields":{"tc":{"type":"token_count","analyzer":"standard"}}},
				"ck":{"type":"constant_keyword","value":"const_v"},
				"al":{"type":"alias","path":"num"},
				"num":{"type":"long"},
				"grp":{"type":"keyword"},
				"items":{
					"type":"nested",
					"properties":{
						"name":{"type":"text","fields":{"tc":{"type":"token_count"}}},
						"ck_in":{"type":"constant_keyword","value":"nested_const"},
						"v":{"type":"long"}
					}
				}
			}
		}
	}`, nil)
	if !strings.Contains(raw, "acknowledged") {
		t.Fatalf("create srch_cov failed: %s", raw)
	}
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/srch_cov/_doc/1?routing=rt1", `{"title":"one two three","num":10,"grp":"g1","items":[{"name":"alpha beta","v":5}]}`, nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/srch_cov/_doc/2?routing=rt2", `{"title":"four five","num":20,"grp":"g1","items":[{"name":"gamma","v":7}]}`, nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_refresh", ``, nil)

	// script_fields runtime error, script_score size=0 and size>0 validation errors
	st, _, _ := doHTTPCovCoreR69(t, h, http.MethodPost, "/srch_cov/_search", `{"script_fields":{"bad":{"script":{"source":"1 / 0"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on script_fields runtime error, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/srch_cov/_search", `{"size":0,"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"return -1.0;"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative script_score size=0, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/srch_cov/_search", `{"size":5,"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"return -1.0;"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative script_score size=5, got %d", st)
	}

	// nested inner_hits with token_count + constant_keyword + top_hits (routing, version, seq_no_primary_term) + runtime field not in schema + significant_terms under parent agg
	st, parsed, raw := doHTTPCovCoreR69(t, h, http.MethodPost, "/srch_cov/_search", `{
		"runtime_mappings":{"rt_dyn":{"type":"long","script":{"source":"emit(doc['num'].value * 2)"}}},
		"fields":["rt_dyn"],
		"query":{
			"nested":{
				"path":"items",
				"query":{"match_all":{}},
				"inner_hits":{
					"version":true,
					"seq_no_primary_term":true,
					"fields":["items.name.tc","items.ck_in"]
				}
			}
		},
		"aggs":{
			"by_grp":{
				"terms":{"field":"grp"},
				"aggs":{
					"sig":{"significant_terms":{"field":"title"}},
					"nst":{
						"nested":{"path":"items"},
						"aggs":{"th":{"top_hits":{"size":1,"version":true,"seq_no_primary_term":true}}}
					}
				}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("complex search failed (%d): %s", st, raw)
	}
	if parsed["hits"] == nil {
		t.Fatalf("expected hits in response")
	}

	// _field_caps with composite runtime field, alias field, bad alias field, and unmapped data stream
	s.mu.Lock()
	if scCov := s.indices["srch_cov"]; scCov != nil {
		scCov.Fields["bad_al_empty"] = schema.FieldBinding{ESFieldPath: "bad_al_empty", ESType: "alias", AliasTarget: ""}
		scCov.Fields["bad_al_missing"] = schema.FieldBinding{ESFieldPath: "bad_al_missing", ESType: "alias", AliasTarget: "nonexistent"}
	}
	s.mu.Unlock()
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/srch_cov/_field_caps?fields=*", ``, nil)
	callResolveR69 := func(method, target, pathName string, p *securityPrincipalR67) int {
		req := httptest.NewRequest(method, target, nil)
		if pathName != "" {
			req.SetPathValue("name", pathName)
		}
		if p != nil {
			req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, p))
		}
		rec := httptest.NewRecorder()
		s.handleResolveIndexR62Search(rec, req)
		return rec.Code
	}
	if code := callResolveR69(http.MethodPost, "/_resolve/index/srch_cov", "srch_cov", nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", code)
	}
	if code := callResolveR69(http.MethodGet, "/_resolve/index/", "", nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty name, got %d", code)
	}
	if code := callResolveR69(http.MethodGet, "/_resolve/index/srch_*?expand_wildcards=bad", "srch_*", nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid expand_wildcards, got %d", code)
	}
	_ = callResolveR69(http.MethodGet, "/_resolve/index/remote:srch_cov", "remote:srch_cov", nil)
	_ = callResolveR69(http.MethodGet, "/_resolve/index/srch_*,-srch_none?expand_wildcards=all", "srch_*,-srch_none", nil)
	_ = callResolveR69(http.MethodGet, "/_resolve/index/srch_cov?expand_wildcards=none", "srch_cov", nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/srch_cov/_close", ``, nil)
	_ = callResolveR69(http.MethodGet, "/_resolve/index/srch_*?expand_wildcards=closed", "srch_*", nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/srch_cov/_open", ``, nil)

	// _data_stream GET/DELETE edge cases (hidden, failure_store, aliases, ignore_unavailable, missing)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_index_template/ds_cov_tpl", `{"index_patterns":["ds_cov*",".ds_hidden*"],"data_stream":{"hidden":true},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_data_stream/ds_cov1", ``, nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_data_stream/.ds_hidden1", ``, nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"ds_cov1","alias":"ds_cov_al","is_hidden":true}}]}`, nil)
	_ = callResolveR69(http.MethodGet, "/_resolve/index/ds_cov*,ds_cov_al,.ds_*?expand_wildcards=open,hidden", "ds_cov*,ds_cov_al,.ds_*", nil)
	_ = callResolveR69(http.MethodGet, "/_resolve/index/*?expand_wildcards=open,hidden", "*", nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_data_stream/*?expand_wildcards=none", ``, nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_data_stream/.ds_*", ``, nil)
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_data_stream/ds_cov*", ``, nil)
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodDelete, "/_data_stream/missing_ds", ``, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing data stream, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodDelete, "/_data_stream/missing_ds?ignore_unavailable=true", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 deleting missing data stream with ignore_unavailable=true, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodDelete, "/_data_stream/ds_cov1", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 deleting ds_cov1, got %d", st)
	}
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodDelete, "/_data_stream/*?expand_wildcards=open,hidden", ``, nil)

	// Direct unit calls for preserveEmptyFilterMapsRound64 and lookupFieldESTypeRound61
	srcQ := esast.Query{
		ConstantScore: &esast.ConstantScoreQuery{},
		Boosting:      &esast.BoostingQuery{},
		DisMax:        &esast.DisMaxQuery{Queries: []esast.Query{{}}},
	}
	dstQ := srcQ
	preserveEmptyFilterMapsRound64(&dstQ, &srcQ)

	testSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"f_big":  {DorisType: schema.DorisBigInt},
			"f_dbl":  {DorisType: schema.DorisDouble},
			"f_bool": {DorisType: schema.DorisBoolean},
			"f_var":  {DorisType: schema.DorisVarchar},
			"f_str":  {DorisType: schema.DorisString},
			"f_dt":   {DorisType: schema.DorisDateTimeV2},
		},
	}
	for f, want := range map[string]string{
		"f_big": "long", "f_dbl": "double", "f_bool": "boolean",
		"f_var": "keyword", "f_str": "text", "f_dt": "date",
	} {
		if got := lookupFieldESTypeRound61(testSch, f); got != want {
			t.Fatalf("lookupFieldESTypeRound61(%s)=%s, want %s", f, got, want)
		}
	}
	// _field_caps on a data stream backing index not in s.indices (line 3977-3990)
	s.mu.Lock()
	s.dataStreams[".ds-ghost-000001"] = map[string]any{"name": ".ds-ghost-000001"}
	s.mu.Unlock()
	_, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/.ds-ghost-000001/_field_caps?fields=*", ``, nil)
}

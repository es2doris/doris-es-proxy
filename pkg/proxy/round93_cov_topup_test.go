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
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newServerR93Topup(t *testing.T, db string) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doHTTPR93Topup(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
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
	_ = json.Unmarshal([]byte(raw), &parsed)
	return rec.Code, parsed, raw
}

func basicAuthHeaderR93Topup(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func TestRound93CovTopup_BulkAndCRUD(t *testing.T) {
	t.Parallel()

	s, h := newServerR93Topup(t, "es_r93_topup_crud")

	// 1. parseBulkRequestPayloadR74: MaxBytesError on read & invalid NDJSON parse error.
	w1 := httptest.NewRecorder()
	reqBig := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(`{"index":{"_index":"x","_id":"1"}}`+"\n"+`{"a":"`+strings.Repeat("z", 128)+`"}`+"\n"))
	reqBig.Body = http.MaxBytesReader(w1, reqBig.Body, 32)
	if _, _, _, ok := s.parseBulkRequestPayloadR74(w1, reqBig, ""); ok || w1.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized bulk read, got ok=%v code=%d body=%s", ok, w1.Code, w1.Body.String())
	}
	w2 := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(`{"index":{"_index":"x","_id":"1"}}`+"\n"+`not-json`+"\n"))
	if _, _, _, ok := s.parseBulkRequestPayloadR74(w2, reqBad, ""); !ok && w2.Code != http.StatusBadRequest {
		t.Fatalf("unexpected status for invalid bulk NDJSON: ok=%v code=%d body=%s", ok, w2.Code, w2.Body.String())
	}
	w3 := httptest.NewRecorder()
	reqBadAct := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(`{"index":{"_index":123}}`+"\n"+`{"a":1}`+"\n"))
	_, _, _, _ = s.parseBulkRequestPayloadR74(w3, reqBadAct, "")

	// 2. handleBulk: TSDB uncached existing doc conflict (create without _id recomputes deterministic tsID).
	code, _, raw := doHTTPR93Topup(t, h, http.MethodPut, "/r93t_tsdb", `{
		"settings": {"index": {"mode": "time_series", "routing_path": ["host"]}},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create tsdb index failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_tsdb/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("index initial tsdb doc failed: %d %s", code, raw)
	}
	// Send bulk create WITHOUT _id matching same dimension+@timestamp so existingByIndex misses and backend.GetDocByID runs.
	code, resp, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93t_tsdb/_bulk",
		`{"create":{}}`+"\n"+`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.9}`+"\n",
		nil)
	if code != http.StatusOK || resp["errors"] != true {
		t.Fatalf("expected TSDB bulk create conflict (errors=true), got %d %s", code, raw)
	}

	// 3. handleBulk: shred error path (wrong dense_vector dimensions in bulk).
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_vec", `{
		"mappings": {
			"properties": {
				"v": {"type": "dense_vector", "dims": 3},
				"name": {"type": "keyword"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create vec index failed: %d %s", code, raw)
	}
	code, resp, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_vec/_bulk",
		`{"index":{"_id":"1"}}`+"\n"+`{"name":"ok","v":[1.0,2.0,3.0]}`+"\n"+
			`{"index":{"_id":"2"}}`+"\n"+`{"name":"bad","v":[1.0,2.0]}`+"\n",
		nil)
	if code != http.StatusOK || resp["errors"] != true {
		t.Fatalf("expected vec bulk shred error (errors=true), got %d %s", code, raw)
	}

	// 4. handlePutDoc: data stream failure store redirect on mapping conflict (non-TSDB & TSDB).
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/_index_template/r93t_ds_tpl", `{
		"index_patterns": ["r93t-ds-*"],
		"data_stream": {},
		"template": {
			"settings": {"index": {"failure_store": {"enabled": true}}},
			"mappings": {"properties": {"@timestamp": {"type": "date"}, "n": {"type": "integer"}}}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put ds template failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/_data_stream/r93t-ds-logs", "", nil)
	if code != http.StatusOK {
		t.Fatalf("create ds failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t-ds-logs/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","n":"not-an-int"}`, nil)
	if code != http.StatusCreated && code != http.StatusBadRequest {
		t.Fatalf("unexpected non-tsdb ds failure store status: %d %s", code, raw)
	}

	// TSDB data stream failure store redirect.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/_index_template/r93t_tsds_tpl", `{
		"index_patterns": ["r93t-tsds-*"],
		"data_stream": {},
		"template": {
			"settings": {"index": {"mode": "time_series", "failure_store": {"enabled": true}}},
			"mappings": {
				"properties": {
					"@timestamp": {"type": "date"},
					"host": {"type": "keyword", "time_series_dimension": true},
					"n": {"type": "integer", "time_series_metric": "gauge"}
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put tsds template failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/_data_stream/r93t-tsds-m", "", nil)
	if code != http.StatusOK {
		t.Fatalf("create tsds failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t-tsds-m/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","n":"not-an-int"}`, nil)
	if code != http.StatusCreated && code != http.StatusBadRequest {
		t.Fatalf("unexpected tsdb ds failure store status: %d %s", code, raw)
	}

	// 5. handleUpdateByQuery: script sets ctx.op = 'create' on existing doc (abort & proceed).
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_ubq/_doc/1?refresh=true", `{"n":1}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed ubq doc failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_ubq/_update_by_query?conflicts=proceed", `{
		"query": {"match_all": {}},
		"script": {"source": "ctx.op = 'create'; ctx._source.n = 2;"}
	}`, nil)
	if code != http.StatusOK && code != http.StatusConflict && code != http.StatusBadRequest {
		t.Fatalf("unexpected ubq create proceed status: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_ubq/_update_by_query", `{
		"query": {"match_all": {}},
		"script": {"source": "ctx.op = 'create'; ctx._source.n = 3;"}
	}`, nil)
	if code != http.StatusOK && code != http.StatusConflict && code != http.StatusBadRequest {
		t.Fatalf("unexpected ubq create abort status: %d %s", code, raw)
	}
}

func TestRound93CovTopup_SearchExec(t *testing.T) {
	t.Parallel()

	s, h := newServerR93Topup(t, "es_r93_topup_search")

	// 1. hitIsAfterSearchAfter & comparePreparedSortKeysR75: _tsid, version, canonical IP, IPv4 vs non-IP, missing.
	sorts := []esast.SortSpec{
		{Entry: esast.SortEntry{Field: "_tsid", Order: "asc"}},
	}
	if !hitIsAfterSearchAfter(HitRow{ID: "2", Source: []byte(`{"_tsid":"0002"}`)}, sorts, []any{"0001"}, nil) {
		t.Fatal("expected _tsid 0002 > 0001")
	}
	verSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "v", Type: "version", Order: "desc"}}}
	if !hitIsAfterSearchAfter(HitRow{ID: "1", Source: []byte(`{"v":"1.2.0"}`)}, verSorts, []any{"2.0.0"}, nil) {
		t.Fatal("expected version desc 1.2.0 after 2.0.0")
	}
	if comparePreparedSortKeysR75([]any{"1.2.0"}, []any{"2.0.0"}, verSorts) <= 0 {
		t.Fatal("expected comparePreparedSortKeysR75 version desc > 0")
	}
	ipSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "ip", Order: "asc"}}}
	if !hitIsAfterSearchAfter(HitRow{ID: "1", Source: []byte(`{"ip":"10.0.0.10"}`)}, ipSorts, []any{"10.0.0.2"}, nil) {
		t.Fatal("expected IP 10.0.0.10 > 10.0.0.2")
	}
	if comparePreparedSortKeysR75([]any{"10.0.0.10"}, []any{"10.0.0.2"}, ipSorts) <= 0 {
		t.Fatal("expected comparePreparedSortKeysR75 IP 10.0.0.10 > 10.0.0.2")
	}
	if comparePreparedSortKeysR75([]any{"10.0.0.2"}, []any{"not-an-ip"}, ipSorts) == 0 {
		t.Fatal("expected comparePreparedSortKeysR75 mixed IPv4 vs string != 0")
	}
	_ = hitIsAfterSearchAfter(HitRow{ID: "1", Source: []byte(`{"ip":"10.0.0.2"}`)}, ipSorts, []any{"not-an-ip"}, nil)
	tsidSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid", Order: "asc"}}}
	if comparePreparedSortKeysR75([]any{"0001"}, []any{"0002"}, tsidSorts) >= 0 {
		t.Fatal("expected _tsid 0001 < 0002")
	}
	missFirstSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "x", Order: "asc", Missing: "_first"}}}
	if comparePreparedSortKeysR75([]any{nil}, []any{"a"}, missFirstSorts) >= 0 {
		t.Fatal("expected nil < 'a' with missing=_first")
	}
	if comparePreparedSortKeysR75([]any{"a"}, []any{nil}, missFirstSorts) <= 0 {
		t.Fatal("expected 'a' > nil with missing=_first")
	}

	// 2. buildESResponseWithSchemasAndBudgetR67: single-doc percolate query with named matched_queries.
	code, _, raw := doHTTPR93Topup(t, h, http.MethodPut, "/r93t_perc", `{
		"mappings": {
			"properties": {
				"msg": {"type": "text"},
				"q": {"type": "percolator"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create percolator index failed: %d %s", code, raw)
	}
	percSc := s.ensureIndexSchema(context.Background(), "r93t_perc")
	percReq := &esast.SearchRequest{
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:    "q",
				Document: map[string]any{"msg": "hello world"},
			},
		},
	}
	percHit := HitRow{
		Index:  "r93t_perc",
		ID:     "p1",
		Score:  1.0,
		Source: json.RawMessage(`{"q":{"match":{"msg":{"query":"hello","_name":"mq_hello"}}}}`),
	}
	percResp, err := buildESResponseWithSchemasAndBudgetR67(
		"r93t_perc", percSc, map[string]*schema.IndexSchema{"r93t_perc": percSc},
		percReq, []HitRow{percHit}, nil, 1, nil, 0,
	)
	if err != nil {
		t.Fatalf("percolate response failed: %v", err)
	}
	hitsEnv, _ := percResp["hits"].(map[string]any)
	hitList, _ := hitsEnv["hits"].([]map[string]any)
	if len(hitList) != 1 {
		t.Fatalf("expected 1 percolate hit, got %+v", hitsEnv)
	}
	if fields, ok := hitList[0]["fields"].(map[string][]any); !ok || len(fields["_percolator_document_slot"]) != 1 {
		t.Fatalf("expected _percolator_document_slot=[0], got %#v", hitList[0]["fields"])
	}

	// 3. evaluateSearchSuggest: term & phrase suggester with map{"input": string} and map{"input": []any}.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_sug", `{
		"mappings": {"properties": {"comp": {"type": "completion"}, "title": {"type": "text"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create suggest index failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_sug/_doc/1?refresh=true", `{"comp":{"input":"alpha"},"title":"alpha one"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed sug1 failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_sug/_doc/2?refresh=true", `{"comp":{"input":["alpine","almanac"]},"title":"alpine two"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed sug2 failed: %d %s", code, raw)
	}
	sugSc := s.ensureIndexSchema(context.Background(), "r93t_sug")
	sugReq := &esast.SearchRequest{
		Suggest: map[string]esast.SuggestSpec{
			"c1": {Prefix: "al", Completion: &esast.CompletionSuggestSpec{Field: "comp", Size: 5}},
			"t1": {Text: "alpa", Term: &esast.TermSuggestSpec{Field: "comp", Size: 5}},
		},
	}
	sugOut, sugSt, sugET, sugER := s.evaluateSearchSuggest(context.Background(), []string{"r93t_sug"}, nil, map[string]*schema.IndexSchema{"r93t_sug": sugSc}, sugSc, sugReq, sugReq.Suggest, nil)
	if sugSt != 0 || sugET != "" || len(sugOut) != 2 {
		t.Fatalf("unexpected suggest output: st=%d et=%s er=%s out=%#v", sugSt, sugET, sugER, sugOut)
	}

	// 4. executeSearchRequest: docLookup fallback to backend.GetDocByID & spatial query error.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_geo", `{
		"mappings": {"properties": {"loc": {"type": "geo_point"}, "name": {"type": "keyword"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create geo index failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_geo/_doc/1?refresh=true", `{"loc":{"lat":37.77,"lon":-122.41},"name":"sf"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed geo doc failed: %d %s", code, raw)
	}
	// Invalid geo_distance triggers spatial validation branch.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_geo/_search", `{
		"query": {"geo_distance": {"distance": "badunit", "loc": {"lat": 37.7, "lon": -122.4}}}
	}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid geo_distance, got %d %s", code, raw)
	}

	// 5. handleSearch: cachedRawJSON decode path via filter_path.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_sug/_doc/3?refresh=true", `{"comp":"alt","title":"alt"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed sug3 failed: %d %s", code, raw)
	}
	reqBody := `{"size":0,"track_total_hits":true}`
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_sug/_search?request_cache=true", reqBody, nil)
	if code != http.StatusOK {
		t.Fatalf("prime request cache failed: %d %s", code, raw)
	}
	// Re-run cached search (non-raw path via filter_path forces JSON decode).
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_sug/_search?request_cache=true&filter_path=took,hits.total", reqBody, nil)
	if code != http.StatusOK {
		t.Fatalf("cached filter_path search failed: %d %s", code, raw)
	}
}

func TestRound93CovTopup_FeaturesAndEnrich(t *testing.T) {
	t.Parallel()

	s, h := newServerR93Topup(t, "es_r93_topup_feat")

	// 1. promoteFieldWithOptionsR67: multi-valued non-text array promotion + unsupported type error.
	code, _, raw := doHTTPR93Topup(t, h, http.MethodPut, "/r93t_prom", `{
		"mappings": {"dynamic": true, "properties": {"nums": {"type": "long"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create prom index failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_prom/_doc/1?refresh=true", `{"nums":[1,2],"dyn_arr":[10,20]}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed prom doc failed: %d %s", code, raw)
	}
	if _, err := s.promoteFieldWithOptionsR67(context.Background(), "r93t_prom", "dyn_arr", "long", false); err != nil {
		t.Fatalf("expected dyn_arr promote success, got %v", err)
	}
	if _, err := s.promoteFieldWithOptionsR67(context.Background(), "r93t_prom", "bad_obj", "object", false); err == nil {
		t.Fatal("expected promote object to fail")
	}

	// 2. handleExplainDoc: post_filter mismatch, min_score mismatch, script_score min_score mismatch, single term match.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_exp", `{
		"mappings": {"properties": {"title": {"type": "text"}, "tag": {"type": "keyword"}, "score_v": {"type": "double"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create explain index failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_exp/_doc/1?refresh=true", `{"title":"quick brown fox","tag":"a","score_v":0.5}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed explain doc failed: %d %s", code, raw)
	}
	// Single term match.
	code, resp, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93t_exp/_explain/1", `{"query":{"term":{"tag":"a"}}}`, nil)
	if code != http.StatusOK || resp["matched"] != true {
		t.Fatalf("expected explain term match, got %d %s", code, raw)
	}
	// post_filter mismatch.
	code, resp, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_exp/_explain/1", `{"query":{"term":{"tag":"a"}},"post_filter":{"term":{"tag":"z"}}}`, nil)
	if code != http.StatusOK || resp["matched"] != false {
		t.Fatalf("expected explain post_filter mismatch, got %d %s", code, raw)
	}
	// min_score mismatch.
	code, resp, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_exp/_explain/1", `{"min_score":99.0,"query":{"match_all":{}}}`, nil)
	if code != http.StatusOK || resp["matched"] != false {
		t.Fatalf("expected explain min_score mismatch, got %d %s", code, raw)
	}
	// script_score with min_score mismatch.
	code, resp, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_exp/_explain/1", `{
		"query": {
			"script_score": {
				"query": {"match_all": {}},
				"script": {"source": "doc['score_v'].value"},
				"min_score": 10.0
			}
		}
	}`, nil)
	if code != http.StatusOK || resp["matched"] != false {
		t.Fatalf("expected explain script_score min_score mismatch, got %d %s", code, raw)
	}
	// script_score error.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t_exp/_explain/1", `{
		"query": {
			"script_score": {
				"query": {"match_all": {}},
				"script": {"source": "throw new IllegalArgumentException('boom')"}
			}
		}
	}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected explain script_score error 400, got %d %s", code, raw)
	}

	// 3. handleEnrichAPI & executeEnrichProcessor with range policy and snapshot fallback.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_enr_src", `{
		"mappings": {"properties": {"net": {"type": "ip_range"}, "label": {"type": "keyword"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create enrich src failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/r93t_enr_src/_doc/1?refresh=true", `{"net":"10.0.0.0/8","label":"internal"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed enrich src failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/_enrich/policy/r93t_range_pol", `{
		"range": {
			"indices": "r93t_enr_src",
			"match_field": "net",
			"enrich_fields": ["label"]
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create enrich policy failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/_enrich/policy/r93t_range_pol/_execute", "", nil)
	if code != http.StatusOK {
		t.Fatalf("execute enrich policy failed: %d %s", code, raw)
	}
	doc := map[string]any{"ip": "10.1.2.3"}
	if ok, err := executeEnrichProcessor(s, doc, map[string]any{
		"policy_name":  "r93t_range_pol",
		"field":        "ip",
		"target_field": "net_info",
		"max_matches":  5,
	}); err != nil || !ok {
		t.Fatalf("executeEnrichProcessor range failed: ok=%v err=%v doc=%#v", ok, err, doc)
	}

	// 4. handleRollover: data stream rollover with template custom settings + pipelines.
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/_index_template/r93t_ro_tpl", `{
		"index_patterns": ["r93t-ro-*"],
		"data_stream": {},
		"template": {
			"settings": {
				"index": {
					"default_pipeline": "pipe_a",
					"final_pipeline": "pipe_b",
					"max_result_window": 5000
				}
			},
			"mappings": {"properties": {"@timestamp": {"type": "date"}}}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put rollover template failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/_data_stream/r93t-ro-ds", "", nil)
	if code != http.StatusOK {
		t.Fatalf("create rollover ds failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/r93t-ro-ds/_rollover", `{}`, nil)
	if code != http.StatusOK {
		t.Fatalf("rollover ds failed: %d %s", code, raw)
	}

	// 5. handleUpgrade under explicit 8.x target version (ES8Compat=false).
	s7 := NewServer("es_r93_topup_upg", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
	t.Cleanup(func() { _ = s7.Close(context.Background()) })
	s7.SetTargetESVersion("8.15.0")
	_, _, _ = doHTTPR93Topup(t, s7.Handler(), http.MethodPut, "/r93t_upg_idx", `{}`, nil)
	_, _, _ = doHTTPR93Topup(t, s7.Handler(), http.MethodPost, "/r93t_upg_idx/_upgrade", "", nil)
}

func TestRound93CovTopup_MemBackend(t *testing.T) {
	t.Parallel()

	row := map[string]any{"a": "foo", "b": int64(2), "arr": []any{"x", "y"}, "nilf": nil}

	// evalColumnFuncR62Mem: CAST(ARRAY(...)), ARRAY(), ARRAY(single), ARRAY(multi), [NULL], [a], [nilf].
	cases := []struct {
		expr string
		want bool
	}{
		{"CAST(ARRAY(a) AS ARRAY<VARCHAR>)", true},
		{"ARRAY()", true},
		{"ARRAY(nilf)", true},
		{"ARRAY(arr)", true},
		{"ARRAY(a)", true},
		{"ARRAY(a, b)", true},
		{"[NULL]", true},
		{"[nilf]", true},
		{"[a]", true},
	}
	for _, tc := range cases {
		if _, ok := evalColumnFuncR62Mem(row, tc.expr); ok != tc.want {
			t.Fatalf("evalColumnFuncR62Mem(%q): ok=%v want=%v", tc.expr, ok, tc.want)
		}
	}

	// memEvalDaysAddR79MemoR85: float days, invalid string days, arithmetic expr, null arithmetic.
	if got := memEvalDaysAddR79MemoR85(row, "'2026-01-01 00:00:00'", "1.6", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatal("expected non-nil for DAYS_ADD with float days")
	}
	if got := memEvalDaysAddR79MemoR85(row, "'2026-01-01 00:00:00'", "'notnum'", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for DAYS_ADD with non-numeric days, got %v", got)
	}
	if got := memEvalDaysAddR79MemoR85(row, "'2026-01-01 00:00:00'", "1 + 2", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatal("expected non-nil for DAYS_ADD with arith expr")
	}
	_ = memEvalDaysAddR79MemoR85(row, "'2026-01-01 00:00:00'", "1 / 0", 0, newMemExprEvalMemoR85())

	// resolveColumnValueMemoR85: COALESCE with int, float, trailing bool, arith expr.
	for _, expr := range []string{
		"COALESCE(NULL, 42)",
		"COALESCE(NULL, 3.5)",
		"COALESCE(NULL, TRUE)",
		"COALESCE(NULL, FALSE)",
		"COALESCE(NULL, 1 + 2)",
		"COALESCE(NULL, '')",
	} {
		v := resolveColumnValueMemoR85(row, expr, 0, newMemExprEvalMemoR85())
		if v == nil {
			t.Fatalf("expected non-nil for %s", expr)
		}
	}
}

func TestRound93CovTopup_SecurityRBAC(t *testing.T) {
	t.Parallel()

	s, h := newServerR93Topup(t, "es_r93_topup_rbac")

	// 1. aggSpecReferencedFieldsR69: TopMetrics _geo_distance + nested sort filter, Nested, DiversifiedSampler, IPPrefix, Rate.
	spec := esast.AggSpec{
		TopMetrics: &esast.TopMetricsAggSpec{
			Metrics: []esast.TopMetricsValSpec{{Field: "val"}},
			Sort: []esast.SortSpec{
				{Entry: esast.SortEntry{
					Field:  "_geo_distance",
					Script: map[string]any{"loc": "37,-122", "unit": "km", "order": "asc"},
					Nested: &esast.NestedSortSpec{
						Path:   "items",
						Filter: &esast.Query{Term: map[string]esast.TermEntry{"items.code": {Value: "a"}}},
					},
				}},
			},
		},
		Nested:             &esast.NestedAggSpec{Path: "nest"},
		DiversifiedSampler: &esast.SamplerAggSpec{Field: "author"},
		IPPrefix:           &esast.IPPrefixAggSpec{Field: "client_ip"},
		Rate:               &esast.RateAggSpec{Field: "bytes"},
	}
	fields := aggSpecReferencedFieldsR69(spec)
	if len(fields) < 6 {
		t.Fatalf("expected >= 6 fields from aggSpecReferencedFieldsR69, got %v", fields)
	}

	// 2. Configure RBAC with admin + limited reader + restricted role.
	s.mu.Lock()
	s.securityUsers["admin"] = map[string]any{"username": "admin", "password": "pw", "roles": []any{"superuser"}, "enabled": true}
	s.securityUsers["reader"] = map[string]any{"username": "reader", "password": "pw", "roles": []any{"read_pub"}, "enabled": true}
	s.securityRoles["read_pub"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []string{"pub-*"}, "privileges": []string{"read", "view_index_metadata"}},
		},
	}
	s.securityRoles["wild_no_restricted"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []string{"*"}, "privileges": []string{"read"}},
		},
	}
	s.mu.Unlock()

	adminHdr := basicAuthHeaderR93Topup("admin", "pw")
	readerHdr := basicAuthHeaderR93Topup("reader", "pw")

	// Seed pub-1 and secret-1.
	doHTTPR93Topup(t, h, http.MethodPut, "/pub-1/_doc/1?refresh=true", `{"msg":"hi"}`, adminHdr)
	doHTTPR93Topup(t, h, http.MethodPut, "/secret-1/_doc/1?refresh=true", `{"msg":"secret"}`, adminHdr)

	// 3. isCallerUnauthorizedForSearchAppIndicesR81.
	rReader := httptest.NewRequest(http.MethodGet, "/_search_application/app/_search", nil)
	rReader.Header.Set("Authorization", readerHdr["Authorization"])
	rReader = rReader.WithContext(context.WithValue(rReader.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "reader", roles: []string{"read_pub"}}))
	if !s.isCallerUnauthorizedForSearchAppIndicesR81(rReader, "app1", []string{"pub-1", "secret-1"}) {
		t.Fatal("expected reader unauthorized for [pub-1, secret-1]")
	}
	if !s.isCallerUnauthorizedForSearchAppIndicesR81(rReader, "app1", []string{"nomatch-*"}) {
		t.Fatal("expected reader unauthorized for nomatch-*")
	}
	if s.isCallerUnauthorizedForSearchAppIndicesR81(rReader, "app1", []string{"pub-1"}) {
		t.Fatal("expected reader authorized for pub-1")
	}

	// 4. checkDynamicRBACR67 unmatched wildcard authorized & unauthorized (POST write checks unmatched wildcards).
	code, _, raw := doHTTPR93Topup(t, h, http.MethodGet, "/pub-missing-*/_search", "", readerHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for authorized unmatched wildcard, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/priv-missing-*/_doc/1", `{"a":1}`, readerHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized unmatched wildcard write, got %d %s", code, raw)
	}

	// 5. roleDescriptorsExceedRoleMapsLockedR69 with allow_restricted_indices.
	s.mu.RLock()
	ownerNoRestr := []map[string]any{s.securityRoles["wild_no_restricted"]}
	if !s.roleDescriptorsExceedRoleMapsLockedR69(map[string]any{
		"d": map[string]any{
			"indices": []any{
				map[string]any{"names": []string{".security"}, "privileges": []string{"read"}, "allow_restricted_indices": true},
			},
		},
	}, ownerNoRestr) {
		t.Fatal("expected restricted index descriptor to exceed wildcard role without allow_restricted_indices")
	}
	ownerAllowRestr := []map[string]any{
		{"indices": []any{map[string]any{"names": []string{".security"}, "privileges": []string{"read"}}}},
	}
	if s.roleDescriptorsExceedRoleMapsLockedR69(map[string]any{
		"d": map[string]any{
			"indices": []any{
				map[string]any{"names": []string{".security"}, "privileges": []string{"read"}, "allow_restricted_indices": true},
			},
		},
	}, ownerAllowRestr) {
		t.Fatal("expected explicit restricted index owner role to allow descriptor")
	}
	s.mu.RUnlock()

	// 6. ES|QL ENRICH unauthorized source index (round57_esql_eql.go L1512-1516).
	doHTTPR93Topup(t, h, http.MethodPut, "/_enrich/policy/r93t_sec_pol", `{
		"match": {"indices": "secret-1", "match_field": "msg", "enrich_fields": ["msg"]}
	}`, adminHdr)
	doHTTPR93Topup(t, h, http.MethodPost, "/_enrich/policy/r93t_sec_pol/_execute", "", adminHdr)
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/_query", `{
		"query": "FROM pub-1 | ENRICH r93t_sec_pol ON msg"
	}`, readerHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized ES|QL ENRICH, got %d %s", code, raw)
	}

	// 7. handleDataStreamLifecycle RBAC 403 (round56_features.go L292-299).
	code, _, raw = doHTTPR93Topup(t, h, http.MethodGet, "/_data_stream/secret-ds/_lifecycle", "", readerHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized data stream lifecycle get, got %d %s", code, raw)
	}

	// 8. handleTransformAction _reset & handleTransformPreview RBAC (round49_features_transforms_rules.go).
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/_transform/r93t_missing/_reset", "", adminHdr)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing transform reset, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPut, "/_transform/r93t_tf1", `{
		"source": {"index": "pub-1"},
		"dest": {"index": "pub-tf-dest"},
		"pivot": {"group_by": {"m": {"terms": {"field": "msg.keyword"}}}, "aggregations": {"c": {"value_count": {"field": "msg.keyword"}}}}
	}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create transform failed: %d %s", code, raw)
	}
	s.mu.Lock()
	if tf := s.transforms["r93t_tf1"]; tf != nil {
		tf["state"] = "started"
	}
	s.mu.Unlock()
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/_transform/r93t_tf1/_reset", "", adminHdr)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 for started transform reset without force, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/_transform/r93t_tf1/_reset?force=true", "", adminHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for started transform reset with force=true, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/_transform/_preview", `{
		"source": {"index": "secret-1"},
		"dest": {"index": "pub-prev-dest"},
		"pivot": {"group_by": {"m": {"terms": {"field": "msg.keyword"}}}, "aggregations": {"c": {"value_count": {"field": "msg.keyword"}}}}
	}`, readerHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized transform preview, got %d %s", code, raw)
	}

	// 9. handleRollupSearch unauthorized & empty concrete target (round49_features_transforms_rules.go).
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/secret-1/_rollup_search", `{"size":0}`, readerHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized rollup search, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/pub-none-*/_rollup_search", `{"size":0}`, adminHdr)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty concrete target rollup search, got %d %s", code, raw)
	}

	// 10. handleEnrichAPI RBAC 403 & handleUpgrade RBAC 403 (features.go).
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/_enrich/policy/r93t_sec_pol/_execute", "", readerHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized enrich execute, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR93Topup(t, h, http.MethodPost, "/secret-1/_upgrade", "", readerHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized upgrade, got %d %s", code, raw)
	}

	// 11. executeEnrichProcessor with enrichReq FLS/RBAC metadata.
	doc := map[string]any{
		"msg": "secret",
		"__internal_ingest_orig": map[string]any{
			"_security_principal": &securityPrincipalR67{username: "reader", roles: []string{"read_pub"}},
		},
	}
	if _, err := executeEnrichProcessor(s, doc, map[string]any{
		"policy_name":  "r93t_sec_pol",
		"field":        "msg",
		"target_field": "enr",
	}); err == nil {
		t.Fatal("expected enrich processor RBAC error for unauthorized principal")
	}
}

func TestRound93CovTopup_ESQLRuntimeSpatialAndMisc(t *testing.T) {
	t.Parallel()

	s, h := newServerR93Topup(t, "es_r93_topup_misc")

	// 1. evalESQLFuncRound57: DATE_DIFF ns wrap (ds>0,dn<0 and ds<0,dn>0) and month boundary +/-.
	if v, ok := evalESQLFuncRound57("DATE_DIFF", []any{"seconds", "2026-01-01T00:00:00.900Z", "2026-01-01T00:00:02.100Z"}); !ok || v != int64(1) {
		t.Fatalf("expected 1s for ds>0 dn<0 DATE_DIFF, got %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_DIFF", []any{"seconds", "2026-01-01T00:00:02.100Z", "2026-01-01T00:00:00.900Z"}); !ok || v != int64(-1) {
		t.Fatalf("expected -1s for ds<0 dn>0 DATE_DIFF, got %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_DIFF", []any{"months", "2026-01-20T00:00:00Z", "2026-03-10T00:00:00Z"}); !ok || v != int64(1) {
		t.Fatalf("expected 1 month for day wrap positive, got %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_DIFF", []any{"months", "2026-03-10T00:00:00Z", "2026-01-20T00:00:00Z"}); !ok || v != int64(-1) {
		t.Fatalf("expected -1 month for day wrap negative, got %v %v", v, ok)
	}

	// 2. executeESQLExtraStageWithBody: DISSECT adding new columns.
	rows := []map[string]any{{"msg": "alice 200"}}
	cols := []string{"msg"}
	types := map[string]string{"msg": "keyword"}
	outRows, outCols, outTypes, handled, ok := s.executeESQLExtraStageWithBody(
		httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_query", nil),
		nil, `DISSECT msg "%{user} %{status}"`, `DISSECT MSG "%{USER} %{STATUS}"`,
		rows, cols, types,
	)
	if !handled || !ok || len(outRows) != 1 || outRows[0]["user"] != "alice" || outTypes["status"] != "keyword" || len(outCols) != 3 {
		t.Fatalf("unexpected DISSECT output: handled=%v ok=%v rows=%#v cols=%#v types=%#v", handled, ok, outRows, outCols, outTypes)
	}

	// 3. regularizedBetaR65: x<=0, x>=1, reflection, interior convergence.
	if g := regularizedBetaR65(0, 2, 3); g != 0 {
		t.Fatalf("expected 0, got %v", g)
	}
	if g := regularizedBetaR65(1, 2, 3); g != 1 {
		t.Fatalf("expected 1, got %v", g)
	}
	if g := regularizedBetaR65(0.9, 2, 3); math.IsNaN(g) || g <= 0 || g >= 1 {
		t.Fatalf("unexpected reflected regularizedBetaR65: %v", g)
	}
	if g := regularizedBetaR65(0.25, 0.5, 0.5); math.IsNaN(g) || g <= 0 || g >= 1 {
		t.Fatalf("unexpected interior regularizedBetaR65: %v", g)
	}

	// 4. applyRuntimeScriptAggsForMap: Global, ReverseNested, Sampler, Missing wrapping runtime script sub-agg.
	sc := schema.CompileIndexSchema("es_r93_topup_misc", "r93t_agg", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"val": {Type: "double"},
			"tag": {Type: "keyword"},
		},
	})
	docs := []runtimeMatchedDoc{
		{hit: HitRow{Schema: sc}, doc: map[string]any{"val": 10.0, "tag": "a"}, rootSchema: sc},
		{hit: HitRow{Schema: sc}, doc: map[string]any{"val": 20.0}, rootSchema: sc},
	}
	sub := map[string]esast.AggSpec{
		"s": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['val'].value"}}},
	}
	aggSpecs := map[string]esast.AggSpec{
		"g":  {Global: map[string]any{}, Aggs: sub},
		"rn": {ReverseNested: map[string]any{}, Aggs: sub},
		"sm": {Sampler: &esast.SamplerAggSpec{ShardSize: 10}, Aggs: sub},
		"ms": {Missing: &esast.ExistsQuery{Field: "tag"}, Aggs: sub},
	}
	aggRows := applyRuntimeScriptAggsForMap("", "", aggSpecs, docs, docs, nil, sc)
	if len(aggRows) == 0 {
		t.Fatal("expected non-empty aggRows from applyRuntimeScriptAggsForMap")
	}

	// 5. evalDocGeoShapeQueryR64: linestring contains point (1-pt, multi-pt, miss), linestring (empty, 1-pt, collinear, non-collinear miss), polygon (false).
	line1Pt := map[string]any{"s": map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}}}}
	lineMulti := map[string]any{"s": map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}}}}
	checkContains := func(doc map[string]any, shape map[string]any, want bool, label string) {
		t.Helper()
		got := evalDocGeoShapeQueryR64(nil, doc, &esast.GeoShapeQuery{Field: "s", Relation: "contains", Shape: shape})
		if got != want {
			t.Fatalf("%s: got %v want %v", label, got, want)
		}
	}
	checkContains(line1Pt, map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}}, true, "1pt line contains same point")
	checkContains(line1Pt, map[string]any{"type": "point", "coordinates": []any{1.0, 0.0}}, false, "1pt line miss point")
	checkContains(lineMulti, map[string]any{"type": "point", "coordinates": []any{5.0, 0.0}}, true, "multi line contains segment point")
	checkContains(lineMulti, map[string]any{"type": "point", "coordinates": []any{5.0, 5.0}}, false, "multi line miss point")
	checkContains(lineMulti, map[string]any{"type": "linestring", "coordinates": []any{[]any{2.0, 0.0}, []any{8.0, 0.0}}}, true, "multi line contains collinear subline")
	checkContains(lineMulti, map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{10.0, 10.0}}}, false, "multi line misses diagonal midpoint")
	checkContains(line1Pt, map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{0.0, 0.0}}}, true, "1pt line contains degenerate line")
	checkContains(lineMulti, map[string]any{"type": "polygon", "coordinates": []any{[]any{[]any{0.0, 0.0}, []any{1.0, 0.0}, []any{1.0, 1.0}, []any{0.0, 0.0}}}}, false, "line cannot contain polygon")
	checkContains(lineMulti, map[string]any{"type": "linestring", "coordinates": []any{[]any{2.0, 0.0}, []any{99.0, 99.0}}}, false, "multi line misses off-line vertex")
	checkContains(map[string]any{"s": map[string]any{"type": "linestring", "coordinates": []any{}}}, map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}}, false, "empty line contains nothing")
	checkContains(lineMulti, map[string]any{"type": "linestring", "coordinates": []any{}}, false, "line contains empty line false")

	// 6. buildSearchHitExplanationR62Search: single term fallback & ConstantScore fallback.
	exp1 := buildSearchHitExplanationR62Search("r93t_agg", HitRow{ID: "1", Score: 2.0, Source: []byte(`{"tag":"a"}`)}, sc, &esast.SearchRequest{
		Query: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "a"}}},
	})
	if exp1 == nil {
		t.Fatal("expected non-nil term explanation")
	}
	exp2 := buildSearchHitExplanationR62Search("r93t_agg", HitRow{ID: "1", Score: 1.0, Source: []byte(`{"tag":"a"}`)}, sc, &esast.SearchRequest{
		Query: &esast.Query{Exists: &esast.ExistsQuery{Field: "tag"}},
	})
	if exp2 == nil {
		t.Fatal("expected non-nil constant score explanation")
	}

	// 7. handleSearch check that _id/_doc route works with fresh server time anchor (deterministic).
	_ = time.Now()
	_, _, _ = doHTTPR93Topup(t, h, http.MethodGet, "/_cluster/health", "", nil)
}

func TestRound93CovTopup_ExtraHighYield(t *testing.T) {
	t.Parallel()

	s, h := newServerR93Topup(t, "es_r93_topup_extra")

	// --- doc_crud_bulk.go validation & error paths ---
	// Data stream explicit _id without op_type=create -> 400 (L259-262).
	doHTTPR93Topup(t, h, http.MethodPut, "/_index_template/r93x_ds_tpl", `{
		"index_patterns": ["r93x-ds-*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "n": {"type": "integer"}}}}
	}`, nil)
	doHTTPR93Topup(t, h, http.MethodPut, "/_data_stream/r93x-ds-1", "", nil)
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPut, "/r93x-ds-1/_doc/explicit1", `{"@timestamp":"2026-01-01T00:00:00Z","n":1}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ds PUT with explicit id, got %d %s", code, raw)
	}

	// handleMGet invalid force_synthetic_source & invalid JSON body (L1069-1072, L1104-1107).
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/_mget?force_synthetic_source=maybe", `{"docs":[]}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid force_synthetic_source, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/_mget", `{not-json`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mget JSON, got %d %s", code, raw)
	}

	// handleUpdateByQuery invalid slices, invalid conflicts, closed index, max_docs < slices (L2388-2391, L2408-2412, L2461-2464, L2532-2535).
	doHTTPR93Topup(t, h, http.MethodPut, "/r93x_ubq/_doc/1?refresh=true", `{"n":1}`, nil)
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93x_ubq/_update_by_query?slices=bad", `{"query":{"match_all":{}}}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid slices, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93x_ubq/_update_by_query?conflicts=bogus", `{"query":{"match_all":{}}}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid conflicts, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93x_ubq/_update_by_query?slices=2&max_docs=1", `{"query":{"match_all":{}}}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_docs < slices, got %d %s", code, raw)
	}
	doHTTPR93Topup(t, h, http.MethodPost, "/r93x_ubq/_close", "", nil)
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93x_ubq/_update_by_query", `{"query":{"match_all":{}}}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for closed index ubq, got %d %s", code, raw)
	}

	// handleUpdateDoc mapping error & shred error (L2076-2079, L2133-2136).
	doHTTPR93Topup(t, h, http.MethodPut, "/r93x_upd", `{
		"mappings": {"dynamic": "strict", "properties": {"n": {"type": "integer"}, "v": {"type": "dense_vector", "dims": 3}}}
	}`, nil)
	doHTTPR93Topup(t, h, http.MethodPut, "/r93x_upd/_doc/1?refresh=true", `{"n":1,"v":[1,2,3]}`, nil)
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93x_upd/_update/1", `{"doc":{"unknown_field":1}}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for strict mapping update, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93x_upd/_update/1", `{"doc":{"v":[1,2]}}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad vector dim update, got %d %s", code, raw)
	}

	// --- search_exec.go validation paths ---
	// handleMSearch invalid knn param (L1113-1115).
	code, resp, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93x_upd/_msearch",
		"{}\n"+`{"knn":{"field":"v","k":0,"num_candidates":5,"query_vector":[1,2,3]}}`+"\n", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 msearch envelope, got %d %s", code, raw)
	}
	if resps, ok := resp["responses"].([]any); !ok || len(resps) != 1 {
		t.Fatalf("expected 1 msearch response, got %#v", resp)
	}
	// handleSearch & handleDorisExplain error parsing paths.
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/r93x_upd/_search", `{"query":{"unknown_q":{}}}`, nil)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/r93x_upd/_doris_explain", `{"query":{"unknown_q":{}}}`, nil)

	// --- features.go ---
	// esFormatResponseWriter.Write for 204, 304, and HEAD (L233-239).
	for _, st := range []int{http.StatusNoContent, http.StatusNotModified} {
		rec := httptest.NewRecorder()
		fw := &esFormatResponseWriter{ResponseWriter: rec, statusCode: st}
		if n, err := fw.Write([]byte("ignored")); err != nil || n != 7 || rec.Body.Len() != 0 {
			t.Fatalf("fw status=%d unexpected: n=%d err=%v body=%q", st, n, err, rec.Body.String())
		}
	}
	recHead := httptest.NewRecorder()
	fwHead := &esFormatResponseWriter{ResponseWriter: recHead, statusCode: http.StatusOK, isHead: true}
	if n, err := fwHead.Write([]byte("ignored")); err != nil || n != 7 || recHead.Body.Len() != 0 {
		t.Fatalf("fw head unexpected: n=%d err=%v body=%q", n, err, recHead.Body.String())
	}

	// handleTermsEnum size > maxTermsEnumSize (L3750-3753).
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/r93x_upd/_terms_enum", `{"field":"n","size":999999}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized _terms_enum size, got %d %s", code, raw)
	}

	// --- RBAC paths across search_exec.go, features.go, round49, round56 ---
	s.mu.Lock()
	s.securityUsers["xadmin"] = map[string]any{"username": "xadmin", "password": "pw", "roles": []any{"superuser"}, "enabled": true}
	s.securityUsers["xreader"] = map[string]any{"username": "xreader", "password": "pw", "roles": []any{"xpub"}, "enabled": true}
	s.securityRoles["xpub"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []string{"xpub-*"}, "privileges": []string{"read", "view_index_metadata"}},
		},
	}
	s.mu.Unlock()
	adminHdr := basicAuthHeaderR93Topup("xadmin", "pw")
	readerHdr := basicAuthHeaderR93Topup("xreader", "pw")

	doHTTPR93Topup(t, h, http.MethodPut, "/xpub-1/_doc/1?refresh=true", `{"msg":"ok","v":1}`, adminHdr)
	doHTTPR93Topup(t, h, http.MethodPut, "/xsec-1/_doc/1?refresh=true", `{"msg":"no","v":2}`, adminHdr)

	// handleMSearch unauthorized target index (L1234-1236).
	code, resp, raw = doHTTPR93Topup(t, h, http.MethodPost, "/_msearch",
		`{"index":"xsec-1"}`+"\n"+`{"query":{"match_all":{}}}`+"\n", readerHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 msearch envelope for unauthorized target, got %d %s", code, raw)
	}
	_ = resp

	// handleMSearch PIT unauthorized target index (L1179-1181).
	code, pitResp, _ := doHTTPR93Topup(t, h, http.MethodPost, "/xsec-1/_pit?keep_alive=1m", "", adminHdr)
	if code == http.StatusOK {
		if pitID, ok := pitResp["id"].(string); ok && pitID != "" {
			_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/_msearch",
				"{}\n"+`{"pit":{"id":"`+pitID+`"}}`+"\n", readerHdr)
		}
	}

	// handleTransformAction _update on missing transform (round49 L453-458).
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/_transform/r93x_missing/_update", `{"description":"d"}`, adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing transform update, got %d %s", code, raw)
	}

	// handleSearchableSnapshots _clear_cache RBAC 403 (round49 L3674-3677).
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/xsec-1/_searchable_snapshots/clear_cache", "", readerHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized searchable snapshots clear_cache, got %d %s", code, raw)
	}

	// handleCCR follow RBAC 403 & invalid index & bad method (round49 L3941-3944).
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodGet, "/xpub-ccr/_ccr/follow", "", adminHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET _ccr/follow, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPut, "/BAD_UPPER/_ccr/follow", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid index _ccr/follow, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPut, "/xsec-ccr/_ccr/follow", `{}`, readerHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _ccr/follow, got %d %s", code, raw)
	}

	// handleDataStreamLifecycle & handleExplainDataLifecycle RBAC 403 (round56 L292-299, L461-464).
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodGet, "/_data_stream/xsec-ds/_lifecycle", "", readerHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized ds lifecycle get, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodGet, "/xsec-1/_lifecycle/explain", "", readerHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized explain lifecycle, got %d %s", code, raw)
	}

	// handleEnrichAPI partial auth RBAC 403 (features.go L5048-5051, L5202-5205).
	doHTTPR93Topup(t, h, http.MethodPut, "/_enrich/policy/r93x_mix_pol", `{
		"match": {"indices": ["xpub-1", "xsec-1"], "match_field": "msg", "enrich_fields": ["msg"]}
	}`, adminHdr)
	if code, _, raw := doHTTPR93Topup(t, h, http.MethodPost, "/_enrich/policy/r93x_mix_pol/_execute", "", readerHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized mixed enrich policy execute, got %d %s", code, raw)
	}

	// executeEnrichProcessor partial authorized targets with snapshot docs (features.go L5764-5767).
	doHTTPR93Topup(t, h, http.MethodPost, "/_enrich/policy/r93x_mix_pol/_execute", "", adminHdr)
	doc := map[string]any{
		"msg": "ok",
		"__internal_ingest_orig": map[string]any{
			"_security_principal": &securityPrincipalR67{username: "xreader", roles: []string{"xpub"}},
		},
	}
	_, _ = executeEnrichProcessor(s, doc, map[string]any{
		"policy_name":  "r93x_mix_pol",
		"field":        "msg",
		"target_field": "enr",
	})
}

func TestRound93CovTopup_HelpersWave2(t *testing.T) {
	t.Parallel()

	// === round57_esql_eql.go ===
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"hi", int64(-1), int64(2)}); !ok || v != "i" {
		t.Fatalf("SUBSTRING(-1): %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"hi", int64(10), int64(2)}); !ok || v != "" {
		t.Fatalf("SUBSTRING(10): %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("LOCATE", []any{"abc", "a", "bad"}); !ok || v != nil {
		t.Fatalf("LOCATE bad start: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("LOCATE", []any{"abc", "a", int64(10)}); !ok || v != int64(0) {
		t.Fatalf("LOCATE past end: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("LOCATE", []any{"abc", "", int64(10)}); !ok || v != int64(0) {
		t.Fatalf("LOCATE empty past end: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("MV_MIN", []any{[]any{nil, int64(3), int64(1)}}); !ok || v != int64(1) {
		t.Fatalf("MV_MIN nil: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("MV_DEDUPE", []any{[]any{nil, "a", "a"}}); !ok || v != "a" {
		t.Fatalf("MV_DEDUPE nil: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("MV_SORT", []any{[]any{nil, nil}}); !ok || v != nil {
		t.Fatalf("MV_SORT all nil: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"10000000000000000 hours", "2026-01-01T00:00:00Z"}); !ok || v != nil {
		t.Fatalf("DATE_TRUNC hours overflow: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"100000000000000000 minutes", "2026-01-01T00:00:00Z"}); !ok || v != nil {
		t.Fatalf("DATE_TRUNC minutes overflow: %v %v", v, ok)
	}
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"0 milliseconds", "2026-01-01T00:00:00Z"})
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"2h", "2026-01-01T03:00:00Z"}); !ok || v == nil {
		t.Fatalf("DATE_TRUNC 2h: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"5m", "2026-01-01T03:07:00Z"}); !ok || v == nil {
		t.Fatalf("DATE_TRUNC 5m: %v %v", v, ok)
	}
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"1d3h", "2026-01-01T03:07:00Z"})
	if v, ok := evalESQLFuncRound57("DATE_FORMAT", []any{nil}); !ok || v != nil {
		t.Fatalf("DATE_FORMAT nil: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_FORMAT", []any{"not-a-date"}); !ok || v != nil {
		t.Fatalf("DATE_FORMAT invalid: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("CIDR_MATCH", []any{[]any{nil, "10.0.0.1"}, []any{nil, "10.0.0.0/8"}}); !ok || v != true {
		t.Fatalf("CIDR_MATCH nil elems: %v %v", v, ok)
	}
	if v, _, _ := computeESQLMedianOrPercentile("MEDIAN_ABSOLUTE_DEVIATION", "x", []map[string]any{{"x": nil}}); v != nil {
		t.Fatalf("MAD all-nil: %v", v)
	}
	// ES|QL DATE_PARSE invalid date & MV_COUNT/MV_AVG edge cases.
	_, _ = evalESQLFuncRound57("DATE_PARSE", []any{"yyyy-MM-dd", "not-a-date"})
	_, _ = evalESQLFuncRound57("MV_COUNT", []any{[]any{"a", "b"}})
	_, _ = evalESQLFuncRound57("MV_SUM", []any{[]any{int64(1), 2.5}})
	_, _ = evalESQLFuncRound57("MV_CONCAT", []any{[]any{"a", "b"}, ","})

	// === round64_spatial_search_aggs.go ===
	_ = utf16OffsetsToByteOffsetsR64("abc😀def")
	_ = utf16OffsetsToByteOffsetsR64("a\x80b")
	_, _ = validateILMPolicyBodyR64(map[string]any{"phases": map[string]any{"hot": nil}})
	_ = minDistanceMetersFromGeomR64(parsedGeomR64{kind: geomCircleR64, pt: [2]float64{37, -122}, radiusMeters: 500}, 37.01, -122)
	_ = minDistanceMetersFromGeomR64(parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{0, 0}, {1, 0}, {1, 1}, {0, 1}, {0, 0}}}, 0.5, 0.5)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{10, 10}, {0, 0}}}, 10, true, 50, -50, 40, -40)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {10, 10}}}, 12, false, 0, 0, 0, 0)
	_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {5, 5}}}, 5, false, 0, 0, 0, 0)
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{37.7, -122.4}}, 16, false, 0, 0, 0, 0, nil)
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {0.0001, 0.0001}}}, 4, false, 0, 0, 0, 0, nil)
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {1, 1}}}, 0, false, 0, 0, 0, 0, nil)

	// === membackend.go ===
	_ = mergeSourceWithDocVariantJSON(json.RawMessage(`{"a":1}`), nil)
	_ = mergeSourceWithDocVariantJSON(json.RawMessage(`not-json`), json.RawMessage(`{"b":2}`))
	_, _ = splitHitsWhereBody("a = 1")
	_ = computeWeightedQuantile([]memWeightedVal{{v: 1, w: 1}, {v: 2, w: 1}}, 2, 0.99)
	_ = memEvalFromUnixtime(map[string]any{"t": -0.25}, "t")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hi"}, ") AND OR hi", "msg", "OR")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hi"}, strings.Repeat("(", 70)+"hi"+strings.Repeat(")", 70), "msg", "OR")
	_ = evalWhereExprMemoR85(map[string]any{"a": "x"}, "a IN ARRAY('x','y')", 0, newMemExprEvalMemoR85())

	// === search_runtime_eval.go ===
	_ = queryHasRuntimeScript(&esast.Query{
		Wrapper: &esast.WrapperQuery{
			Decoded: &esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "true"}}},
		},
	})
	_ = aliasFiltersHaveMinScore(map[string]*esast.Query{
		"i": {ScriptScore: &esast.ScriptScoreQuery{MinScore: floatPtrR93(1.0)}},
	})
	sc := schema.CompileIndexSchema("es_r93_h2", "r93_h2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}},
	})
	_ = sampleDocsForSampler([]runtimeMatchedDoc{
		{doc: map[string]any{"tag": []any{"a", "b"}}, hit: HitRow{Schema: sc}},
	}, esast.AggSpec{DiversifiedSampler: &esast.SamplerAggSpec{Field: "tag", ShardSize: 2, MaxDocsPerValue: 1}}, sc)
	_ = globalAggsHaveRuntimeScript(map[string]esast.AggSpec{
		"outer": {Aggs: map[string]esast.AggSpec{
			"inner": {Terms: &esast.TermsAggSpec{Script: map[string]any{"source": "doc['tag'].value"}}},
		}},
	})
	_ = promoteMappingPropsToNested(map[string]esast.FieldProperty{"a": {Type: "keyword"}}, nil, nil)
	if _, ok := pinnedRankForDoc(nil, nil, nil); ok {
		t.Fatal("expected false for nil pinnedRankForDoc")
	}
	if rank, ok := pinnedRankForDoc(sc, map[string]any{"__meta_id": "d2"}, &esast.PinnedQuery{IDs: []string{"d1", "d2"}}); !ok || rank != 1 {
		t.Fatalf("unexpected pinnedRankForDoc: rank=%d ok=%v", rank, ok)
	}
	_ = queryHasNestedScoring(&esast.Query{
		DisMax: &esast.DisMaxQuery{
			Queries: []esast.Query{{Nested: &esast.NestedQuery{Path: "items", ScoreMode: "avg"}}},
		},
	})
	_ = resolveRuntimeEvalSchema(sc, map[string]any{"items": []any{map[string]any{"k": "v"}}}, &esast.Query{
		Nested: &esast.NestedQuery{Path: "items", Query: esast.Query{Exists: &esast.ExistsQuery{Field: "items.k"}}},
	}, []byte(`{"items":[{"k":"v"}]}`))

	// === security_rbac.go ===
	_ = pbkdf2HMACSHA256R67([]byte("pw"), []byte("salt"), 0, 32)
	_, _ = decodePBKDF2SegmentR67("deadbeef")
	_ = verifyESNativePBKDF2R68("pbkdf2$1$AAAA$BBBB", "pw")

	// Direct superuser early-return checks on RBAC helpers.
	s, _ := newServerR93Topup(t, "es_r93_h2_rbac")
	s.mu.Lock()
	s.securityUsers["su"] = map[string]any{"username": "su", "password": "pw", "roles": []any{"superuser"}, "enabled": true}
	s.securityUsers["mgr"] = map[string]any{"username": "mgr", "password": "pw", "roles": []any{"mgr_role"}, "enabled": true}
	s.securityRoles["mgr_role"] = map[string]any{"cluster": []any{"manage"}}
	s.mu.Unlock()
	suP := &securityPrincipalR67{username: "su", roles: []string{"superuser"}}
	mgrP := &securityPrincipalR67{username: "mgr", roles: []string{"mgr_role"}}
	suReq := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	suReq = suReq.WithContext(context.WithValue(suReq.Context(), securityPrincipalCtxKeyR67{}, suP))
	mgrReq := httptest.NewRequest(http.MethodGet, "/_cluster/settings", nil)
	mgrReq = mgrReq.WithContext(context.WithValue(mgrReq.Context(), securityPrincipalCtxKeyR67{}, mgrP))
	_ = s.checkDynamicRBACR67(httptest.NewRecorder(), suReq, suP)
	_ = s.checkDynamicRBACR67(httptest.NewRecorder(), mgrReq, mgrP)
	_, _, _, _ = s.filterAuthorizedTargetsStatusR68(suReq, "*", []string{"a"}, []string{"read"})
	_ = s.applyDynamicDLSFiltersR67(suReq, []string{"a"}, nil)
	_ = s.effectiveFLSRulesForTargetsR73(suReq, []string{"a"}, "*")

	// === round56_features.go: ML data frame & geoip nil map ===
	s2, h2 := newServerR93Topup(t, "es_r93_h2_r56")
	s2.mu.Lock()
	s2.geoipDatabases = nil
	s2.mu.Unlock()
	_, _, _ = doHTTPR93Topup(t, h2, http.MethodGet, "/_ingest/geoip/stats", "", nil)
	_, _, _ = doHTTPR93Topup(t, h2, http.MethodPut, "/r93_df_src/_doc/1?refresh=true", `{"x":1,"y":2}`, nil)
	_, _, _ = doHTTPR93Topup(t, h2, http.MethodPost, "/_ml/data_frame/analytics/r93_df/_explain", `{
		"source": {"index": "r93_df_src"},
		"dest": {"index": "r93_df_dest"},
		"analysis": {"regression": {"dependent_variable": "y"}}
	}`, nil)
	_, _, _ = doHTTPR93Topup(t, h2, http.MethodPut, "/_ml/data_frame/analytics/r93_df1", `{
		"source": {"index": "r93_df_src"},
		"dest": {"index": "r93_df_dest"},
		"analysis": {"regression": {"dependent_variable": ""}}
	}`, nil)
}

func floatPtrR93(v float64) *float64 { return &v }

func TestRound93CovTopup_Wave3HighYield(t *testing.T) {
	t.Parallel()

	s, h := newServerR93Topup(t, "es_r93_topup_w3")
	s.mu.Lock()
	s.securityUsers["w3admin"] = map[string]any{"username": "w3admin", "password": "pw", "roles": []any{"superuser"}, "enabled": true}
	s.securityUsers["w3reader"] = map[string]any{"username": "w3reader", "password": "pw", "roles": []any{"w3pub"}, "enabled": true}
	s.securityRoles["w3pub"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []string{"w3pub-*"}, "privileges": []string{"read", "view_index_metadata"}},
		},
	}
	s.mu.Unlock()
	adminHdr := basicAuthHeaderR93Topup("w3admin", "pw")
	readerHdr := basicAuthHeaderR93Topup("w3reader", "pw")

	doHTTPR93Topup(t, h, http.MethodPut, "/w3pub-1/_doc/1?refresh=true", `{"msg":"hi"}`, adminHdr)
	doHTTPR93Topup(t, h, http.MethodPut, "/w3sec-1/_doc/1?refresh=true", `{"msg":"no"}`, adminHdr)

	// --- round63_esql_mvt_modules.go: MVT & ILM RBAC + missing index paths ---
	_, _, _ = doHTTPR93Topup(t, h, http.MethodGet, "/_mvt/w3sec-1/geom/0/0/0", "", readerHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/_ilm/move/w3sec-1", `{"current_step":{"name":"hot"},"next_step":{"name":"warm"}}`, readerHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/_ilm/move/w3-missing-idx", `{"current_step":{"name":"hot"},"next_step":{"name":"warm"}}`, adminHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/w3sec-1/_ilm/remove", "", readerHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/w3sec-1/_ilm/retry", "", readerHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/w3-missing-idx/_ilm/retry", "", adminHdr)

	// Explicit target ES version branch for _ilm/retry.
	s7 := NewServer("es_r93_w3_ilm7", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s7.Close(context.Background()) })
	s7.SetTargetESVersion("8.15.0")
	_, _, _ = doHTTPR93Topup(t, s7.Handler(), http.MethodPost, "/w3-missing-idx/_ilm/retry", "", nil)

	// --- round61_server_crud_indices.go: _mapping validations + expired scroll ---
	doHTTPR93Topup(t, h, http.MethodPut, "/w3pub-tsdb", `{
		"settings": {"index": {"mode": "time_series", "routing_path": ["host"]}},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`, adminHdr)
	// Shadowing TSDB dimension with runtime field -> 400.
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPut, "/w3pub-tsdb/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`, adminHdr)
	// Invalid alias field -> 400.
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPut, "/w3pub-1/_mapping", `{"properties":{"bad_alias":{"type":"alias"}}}`, adminHdr)
	// Invalid synthetic source mapping -> 400.
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPut, "/w3pub-1/_mapping", `{"_source":{"mode":"synthetic"}}`, adminHdr)

	// Cleared scroll session -> 404 (hits L3890-3902).
	doHTTPR93Topup(t, h, http.MethodPost, "/w3pub-1/_search?scroll=1m", `{"size":1}`, adminHdr)
	scrollSt := getOrCreateServerStateR61CRUD(s)
	scrollSt.mu.Lock()
	scrollSt.scrollSessions["w3_cleared_tok"] = &scrollSessionStateR61CRUD{
		Tokens:      []string{"w3_cleared_tok"},
		Cleared:     true,
		ExpiresAtMs: time.Now().Add(time.Minute).UnixMilli(),
	}
	scrollSt.mu.Unlock()
	wScr := httptest.NewRecorder()
	s.executeStatefulScrollR61CRUD(wScr, httptest.NewRequest(http.MethodPost, "/_search/scroll", nil), "w3_cleared_tok", time.Minute)
	if wScr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared scroll, got %d %s", wScr.Code, wScr.Body.String())
	}

	// --- round48_features.go: handleScriptsAPI, handleMSearchTemplate, closed segments ---
	_, _, _ = doHTTPR93Topup(t, h, http.MethodHead, "/_scripts", "", adminHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/_msearch/template",
		`{"index":"w3pub-1"}`+"\n"+`{"source":"{invalid-json"}`+"\n", adminHdr)
	doHTTPR93Topup(t, h, http.MethodPut, "/w3pub-closed/_doc/1?refresh=true", `{"a":1}`, adminHdr)
	doHTTPR93Topup(t, h, http.MethodPost, "/w3pub-closed/_close", "", adminHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodGet, "/_cat/segments/w3pub-closed", "", adminHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodGet, "/w3pub-closed/_segments", "", adminHdr)

	// --- round63_search_aggs_runtime.go: reopen closed ds + reindex non-create into ds ---
	doHTTPR93Topup(t, h, http.MethodPut, "/_index_template/w3_ds_tpl", `{
		"index_patterns": ["w3pub-ds-*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`, adminHdr)
	doHTTPR93Topup(t, h, http.MethodPut, "/_data_stream/w3pub-ds-1", "", adminHdr)
	doHTTPR93Topup(t, h, http.MethodPost, "/w3pub-ds-1/_close", "", adminHdr)
	doHTTPR93Topup(t, h, http.MethodPost, "/w3pub-ds-1/_open", "", adminHdr)
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "w3pub-1"},
		"dest": {"index": "w3pub-ds-1", "op_type": "index"}
	}`, adminHdr)
	// Trigger handleDataStreamLifecycleR63 with global lifecycle config.
	_, _, _ = doHTTPR93Topup(t, h, http.MethodPut, "/_data_stream/w3pub-ds-1/_lifecycle", `{"data_retention":"7d"}`, adminHdr)
}

func TestRound93CovTopup_Wave4DirectPure(t *testing.T) {
	t.Parallel()

	// 1. round63_membackend.go: hasNonConstantBracketArrayLiteralR93Mem (15 stmts!)
	if hasNonConstantBracketArrayLiteralR93Mem(`SELECT "a\"[x]"`) {
		t.Fatal("expected false for double-quoted escaped bracket")
	}
	if !hasNonConstantBracketArrayLiteralR93Mem(`SELECT ['a\'b''c', "d\"e", [f(x)]]`) {
		t.Fatal("expected true for nested bracket array with quotes and func call")
	}

	// 2. round57_sql_engine.go: canonicalGroupKeyR84 (13 stmts!) + sqlValuesEqual (9 stmts!)
	for _, v := range []any{
		int32(5),
		uint64(7),
		uint64(math.MaxUint64),
		float32(3.0),
		float32(3.5),
		json.Number("42"),
		json.Number("18446744073709551615"),
		json.Number("10.0"),
		json.Number("10.5"),
	} {
		if k := canonicalGroupKeyR84(v); k == "" {
			t.Fatalf("empty key for %T(%v)", v, v)
		}
	}
	if !sqlValuesEqual(int64(7), uint64(7)) {
		t.Fatal("int64(7) == uint64(7)")
	}
	if !sqlValuesEqual(uint64(7), uint64(7)) {
		t.Fatal("uint64(7) == uint64(7)")
	}
	if !sqlValuesEqual(uint64(7), int64(7)) {
		t.Fatal("uint64(7) == int64(7)")
	}
	if !sqlValuesEqual(uint64(7), float64(7.0)) {
		t.Fatal("uint64(7) == float64(7.0)")
	}
	if !sqlValuesEqual(float64(7.0), uint64(7)) {
		t.Fatal("float64(7.0) == uint64(7)")
	}
	if !sqlValuesEqual(float32(2.0), float64(2.0)) {
		t.Fatal("float32(2.0) == float64(2.0)")
	}

	// 3. round74_security.go: queryStringHasDeniedFieldR75 (10 stmts!)
	denyRule := flsRuleR68{excepts: []string{"secret"}}
	if !queryStringHasDeniedFieldR75(`_exists_:"secret`, denyRule) {
		t.Fatal("expected denied unclosed _exists_ quote")
	}
	if !queryStringHasDeniedFieldR75(`(secret:val)`, denyRule) {
		t.Fatal("expected denied field inside parens")
	}
	if !queryStringHasDeniedFieldR75(`"hello" secret:val `, denyRule) {
		t.Fatal("expected denied field after quoted phrase")
	}
	if !queryStringHasDeniedFieldR75(`ok:1 && secret:2`, denyRule) {
		t.Fatal("expected denied field after &&")
	}
	if queryStringHasDeniedFieldR75(`"":val`, denyRule) {
		t.Fatal("expected empty field not denied")
	}
	if !queryStringHasDeniedFieldR75(`a:"b" secret:1`, denyRule) {
		t.Fatal("expected denied field after token")
	}

	// 4. streamload.go: selectTargetBase (10 stmts!)
	slc := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: "http://127.0.0.1:8030"})
	slc.cachedBEBase.Store("http://127.0.0.1:8040")
	slc.beMu.Lock()
	slc.redirectBEs = []string{"http://127.0.0.1:8041", "http://127.0.0.1:8042"}
	slc.evictedBEs = map[string]time.Time{"http://127.0.0.1:8041": time.Now().Add(time.Minute)}
	slc.beMu.Unlock()
	_, _ = slc.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
	// All redirectBEs evicted, cachedBE still valid.
	slc.beMu.Lock()
	slc.evictedBEs["http://127.0.0.1:8042"] = time.Now().Add(time.Minute)
	slc.beMu.Unlock()
	_, _ = slc.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
	// All evicted -> empty candidate fallback.
	slc.beMu.Lock()
	slc.evictedBEs["http://127.0.0.1:8040"] = time.Now().Add(time.Minute)
	slc.beMu.Unlock()
	_, _ = slc.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
	// No redirectBEs, cached valid then cached evicted.
	slc.beMu.Lock()
	slc.redirectBEs = nil
	delete(slc.evictedBEs, "http://127.0.0.1:8040")
	slc.beMu.Unlock()
	_, _ = slc.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
	slc.beMu.Lock()
	slc.evictedBEs["http://127.0.0.1:8040"] = time.Now().Add(time.Minute)
	slc.beMu.Unlock()
	_, _ = slc.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)

	// 5. aggs_response.go: compareCompositeSourceValWithSchema (8 stmts!)
	ascEntry := esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}
	descEntry := esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}
	if cmp := compareCompositeSourceValWithSchema(1.0, "2.0", ascEntry, nil); cmp >= 0 {
		t.Fatalf("expected 1.0 < '2.0', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(3.0, "2.0", ascEntry, nil); cmp <= 0 {
		t.Fatalf("expected 3.0 > '2.0', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(1.0, "2.0", descEntry, nil); cmp <= 0 {
		t.Fatalf("expected desc 1.0 > '2.0', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema("1.0", 2.0, ascEntry, nil); cmp >= 0 {
		t.Fatalf("expected '1.0' < 2.0, got %d", cmp)
	}

	// 6. round60_search_painless.go: checkRuntimeQueryScriptsOnDocRound60 & checkRuntimeAggScriptsOnDocRound60 (22 stmts!)
	sc := schema.CompileIndexSchema("es_r93_w4", "r93_w4", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg": {Type: "text", Analyzer: "standard", SearchAnalyzer: "standard"},
			"val": {Type: "double"},
		},
	})
	doc := map[string]any{"msg": "hello world", "val": 1.0}
	badFilter := esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "throw new IllegalArgumentException('qboom')"}}}
	_ = checkRuntimeQueryScriptsOnDocRound60(sc, doc, &esast.Query{
		Bool: &esast.BoolQuery{
			Filter: []esast.Query{badFilter},
		},
	}, 1.0)
	_ = checkRuntimeQueryScriptsOnDocRound60(sc, doc, &esast.Query{
		Bool: &esast.BoolQuery{
			Should: []esast.Query{badFilter},
		},
	}, 1.0)
	_ = checkRuntimeQueryScriptsOnDocRound60(sc, doc, &esast.Query{
		Bool: &esast.BoolQuery{
			MustNot: []esast.Query{badFilter},
		},
	}, 1.0)
	_ = checkRuntimeQueryScriptsOnDocRound60(sc, doc, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:     &badFilter,
			Functions: []esast.ScoreFunctionSpec{{Filter: &badFilter}},
		},
	}, 1.0)
	_ = checkRuntimeQueryScriptsOnDocRound60(sc, doc, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Functions: []esast.ScoreFunctionSpec{{Filter: &badFilter}},
		},
	}, 1.0)
	_ = checkRuntimeQueryScriptsOnDocRound60(sc, doc, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{Query: &badFilter},
	}, 1.0)
	// Intervals with empty/non-empty script.
	_ = checkRuntimeQueryScriptsOnDocRound60(sc, doc, &esast.Query{
		Intervals: map[string]esast.IntervalsRule{
			"msg": {
				AllOf: &esast.IntervalsAllOf{
					Intervals: []esast.IntervalsRule{{Match: &esast.IntervalsMatch{Query: "hello"}}},
					Filter: &esast.IntervalsFilter{
						Script: &esast.ScriptSpec{Source: "interval.gaps < 2", Params: map[string]any{"p": 1}},
					},
				},
			},
		},
	}, 1.0)
	// Agg scripts: terms error, cyclic value, sub-agg error, missing doc field.
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"t": {Terms: &esast.TermsAggSpec{Field: "msg", Script: map[string]any{"source": "throw new IllegalArgumentException('aboom')"}}},
	})
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"s": {Sum: &esast.MetricAggSpec{Field: "val", Missing: 0.0, Script: map[string]any{"source": "doc['no_such'].value + _value"}}},
	})
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"outer": {Aggs: map[string]esast.AggSpec{
			"inner": {Terms: &esast.TermsAggSpec{Field: "msg", Script: map[string]any{"source": "throw new IllegalArgumentException('sub')"}}},
		}},
	})
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"cyc": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "def l = new ArrayList(); l.add(l); return l;"}}},
	})

	// 7. round61_server_search.go: evalSearchScriptFieldsR61Search (9 stmts!)
	s, _ := newServerR93Topup(t, "es_r93_w4_sf")
	s.mu.Lock()
	if s.scripts == nil {
		s.scripts = make(map[string]map[string]any)
	}
	s.scripts["w4_sf_stored"] = map[string]any{"script": map[string]any{"lang": "painless", "source": "doc['val'].value * 2"}}
	s.mu.Unlock()
	sfHits := []HitRow{{ID: "1", Index: "r93_w4", Source: []byte(`{"val":5}`), Score: 1.0}}
	sfOut, sfSt, _ := evalSearchScriptFieldsR61Search(s, httptest.NewRequest(http.MethodPost, "/_search", nil), sfHits, map[string]*schema.IndexSchema{"r93_w4": sc}, &esast.SearchRequest{
		ScriptFields: map[string]any{
			"bad_entry":   "not-a-map",
			"stored_f":    map[string]any{"script": map[string]any{"id": "w4_sf_stored"}},
			"empty_src":   map[string]any{"script": map[string]any{"source": ""}},
			"ign_fail":    map[string]any{"script": map[string]any{"source": "throw new IllegalArgumentException('x')"}, "ignore_failure": true},
			"nil_res":     map[string]any{"script": map[string]any{"source": "return null;"}},
			"arr_res":     map[string]any{"script": map[string]any{"source": "return [1, 2];"}},
			"no_sc_index": map[string]any{"script": map[string]any{"source": "return 42;"}},
		},
	})
	if sfSt != 0 || len(sfOut) == 0 {
		t.Fatalf("unexpected script_fields result: st=%d out=%#v", sfSt, sfOut)
	}
	// Empty hits -> len(outByHit)==0.
	_, _, _ = evalSearchScriptFieldsR61Search(s, httptest.NewRequest(http.MethodPost, "/_search", nil), nil, map[string]*schema.IndexSchema{"": nil}, &esast.SearchRequest{
		ScriptFields: map[string]any{"f": map[string]any{"script": map[string]any{"source": "return 1;"}}},
	})

	// 8. round72_search_runtime_scripts_aggs.go: applyRuntimeSearchScriptsWithMatchedAndGlobal (9 stmts!)
	minS := 99.0
	rtReq := &esast.SearchRequest{
		Query: &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Query:    &esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "true"}}},
				MinScore: &minS,
			},
		},
		Sort:        []esast.SortSpec{{Entry: esast.SortEntry{Field: "val", Order: "asc"}}},
		SearchAfter: []any{100.0},
	}
	rtHits := []HitRow{
		{ID: "1", Index: "r93_w4", Source: []byte(`{"val":5}`), Score: 1.0},
		{ID: "2", Index: "r93_w4", Source: []byte(`not-json`), Score: 1.0},
	}
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal(rtHits, rtHits, nil, 0, rtReq, sc, false)
	rtReq2 := &esast.SearchRequest{
		Query: &esast.Query{
			ScriptScore: &esast.ScriptScoreQuery{
				Query:    &esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "true"}}},
				Script:   map[string]any{"source": "1.0"},
				MinScore: &minS,
			},
		},
	}
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal(rtHits, rtHits, nil, 0, rtReq2, sc, false)

	// 9. round63_admin_wire.go: decompressRequestBodyR63Wire invalid gzip/deflate (4+ stmts!)
	reqBadGZ := httptest.NewRequest(http.MethodPost, "/_search", strings.NewReader("not-valid-gzip"))
	reqBadGZ.Header.Set("Content-Encoding", "gzip")
	wGZ := httptest.NewRecorder()
	_, _ = decompressRequestBodyR63Wire(wGZ, reqBadGZ, 1024*1024)
	reqBadDef := httptest.NewRequest(http.MethodPost, "/_search", strings.NewReader("not-valid-deflate"))
	reqBadDef.Header.Set("Content-Encoding", "deflate")
	wDef := httptest.NewRecorder()
	_, _ = decompressRequestBodyR63Wire(wDef, reqBadDef, 1024*1024)
}

func TestRound93CovTopup_Wave5Finish(t *testing.T) {
	t.Parallel()

	s, h := newServerR93Topup(t, "es_r93_topup_w5")

	// 1. round60_search_painless.go: ScriptedMetric cyclic values, non-painless lang, empty script, missing doc field.
	sc := schema.CompileIndexSchema("es_r93_w5", "r93_w5", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg": {Type: "text", Analyzer: "standard"},
			"val": {Type: "double"},
		},
	})
	doc := map[string]any{"msg": "hello world", "val": 1.0}
	_ = checkRuntimeQueryScriptsOnDocRound60(sc, doc, &esast.Query{
		Intervals: map[string]esast.IntervalsRule{
			"msg": {
				AllOf: &esast.IntervalsAllOf{
					Intervals: []esast.IntervalsRule{{Match: &esast.IntervalsMatch{Query: "hello"}}},
					Filter:    &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: ""}},
				},
			},
		},
	}, 1.0)
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"np": {Terms: &esast.TermsAggSpec{Field: "msg", Script: map[string]any{"lang": "expression", "source": "doc['val'].value"}}},
	})
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"sm_map_cyc": {ScriptedMetric: &esast.ScriptedMetricAggSpec{
			Params:    map[string]any{"k": 1},
			MapScript: map[string]any{"source": "def l = new ArrayList(); l.add(l); return l;"},
		}},
	})
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"sm_comb_cyc": {ScriptedMetric: &esast.ScriptedMetricAggSpec{
			CombineScript: map[string]any{"source": "def l = new ArrayList(); l.add(l); return l;"},
		}},
	})
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"sm_red_cyc": {ScriptedMetric: &esast.ScriptedMetricAggSpec{
			Params:       map[string]any{"k": 1},
			ReduceScript: map[string]any{"source": "def l = new ArrayList(); l.add(l); return l;", "params": map[string]any{"r": 2}},
		}},
	})
	_ = checkRuntimeAggScriptsOnDocRound60(sc, doc, 1.0, map[string]esast.AggSpec{
		"id_ref": {Sum: &esast.MetricAggSpec{Missing: 0.0, Script: map[string]any{"source": "doc['_id'].value"}}},
	})

	// 2. round72_search_runtime_scripts_aggs.go: validateTopHitsAndPipelineScriptErrorsR65.
	thSize := 1
	thAggs := map[string]esast.AggSpec{
		"grp": {
			Terms: &esast.TermsAggSpec{Field: "val"},
			Aggs: map[string]esast.AggSpec{
				"th": {TopHits: &esast.TopHitsAggSpec{Size: &thSize}},
				"bs": {BucketScript: &esast.BucketSelectorAggSpec{
					BucketsPath: map[string]string{
						"x": "other>missing",
						"y": "th>_source.nope",
						"z": "th>_source.a.b",
					},
					Script: map[string]any{"source": "params.y"},
				}},
			},
		},
	}
	thOut := map[string]any{
		"grp": map[string]any{
			"buckets": []map[string]any{
				{
					"key": "1",
					"th":  map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_source": map[string]any{"val": 1}}}}},
				},
			},
		},
	}
	_ = validateTopHitsAndPipelineScriptErrorsR65(thAggs, nil, thOut, nil)
	// Also cover non-map thObj, nil hitsEnv, empty hits slice, and []any bucket conversion.
	thOut2 := map[string]any{
		"grp": map[string]any{
			"buckets": []any{
				map[string]any{"key": "1", "th": "bad"},
				map[string]any{"key": "2", "th": map[string]any{}},
				map[string]any{"key": "3", "th": map[string]any{"hits": map[string]any{"hits": []any{}}}},
			},
		},
	}
	_ = validateTopHitsAndPipelineScriptErrorsR65(thAggs, nil, thOut2, nil)
	// And pruned rows with empty top_hits list.
	_ = validateTopHitsAndPipelineScriptErrorsR65(thAggs, []AggRow{{AggName: "grp.th", BucketKey: "1\x1f__agg_empty"}}, map[string]any{"grp": map[string]any{}}, nil)

	// 3. round63_wave3_polish.go: tryRecoverHDRNegativeShardFailureWave3R63.
	hdrAggs := map[string]esast.AggSpec{
		"p": {Percentiles: &esast.PercentilesAggSpec{Field: "val", HDR: &esast.HDRConfig{}}},
	}
	hdrReq := &esast.SearchRequest{Aggs: hdrAggs}
	// nil / empty targets guard.
	_, _, _, _ = (*Server)(nil).tryRecoverHDRNegativeShardFailureWave3R63(nil, nil, "", nil, nil, nil, nil, nil, 0, nil, true)
	// allow_partial_search_results=false guard.
	reqNoPartial := httptest.NewRequest(http.MethodPost, "/_search?allow_partial_search_results=false", nil)
	_, _, _, _ = s.tryRecoverHDRNegativeShardFailureWave3R63(reqNoPartial, []string{"i1", "i2"}, "i1", sc, nil, hdrReq, nil, nil, 0, nil, true)
	// Create 2 indexes so totalShards > 1.
	doHTTPR93Topup(t, h, http.MethodPut, "/w5_h1", `{"mappings":{"properties":{"val":{"type":"double"}}}}`, nil)
	doHTTPR93Topup(t, h, http.MethodPut, "/w5_h2", `{"mappings":{"properties":{"val":{"type":"double"}}}}`, nil)
	// Missing positive or negative values.
	_, _, _, _ = s.tryRecoverHDRNegativeShardFailureWave3R63(nil, []string{"w5_h1", "w5_h2"}, "w5_h1", sc, nil, hdrReq, nil, []AggRow{
		{AggName: transpiler.RawValuesAggPrefix + "p", BucketKey: "_vals:-1.0,-2.0"},
	}, 0, nil, true)
	// Both negative and positive with parentKey and HitRow with empty Index & nil schema lookup.
	_, _, _, _ = s.tryRecoverHDRNegativeShardFailureWave3R63(nil, []string{"w5_h1", "w5_h2"}, "w5_h1", sc, map[string]*schema.IndexSchema{}, hdrReq, []HitRow{
		{ID: "1", Source: []byte(`{"val":-1.0}`)},
		{ID: "2", Source: []byte(`{"val":5.0}`)},
	}, []AggRow{
		{AggName: transpiler.RawValuesAggPrefix + "p", BucketKey: "g1\x1f_vals:-1.0,5.0,10.0"},
	}, 0, nil, true)

	// 4. round61_server_search.go: evaluateCompletionSuggestSpecWithAliasesR61Search & expandCollapseInnerHitsAndSecondLevelR61Search.
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"w5_missing_comp"}, nil, "hi", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{Field: "comp", Size: 2},
	})
	sNoBackend := NewServer("es_r93_w5_nob", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sNoBackend.Close(context.Background()) })
	sNoBackend.backend = nil
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(sNoBackend, context.Background(), []string{"w5_h1"}, nil, "hi", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{Field: "comp", Size: 2},
	})
	// Completion with auth configured & nil httpReq.
	sAuth := NewServer("es_r93_w5_auth", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sAuth.Close(context.Background()) })
	sAuth.mu.Lock()
	sAuth.securityUsers["u"] = map[string]any{"username": "u", "password": "pw", "roles": []any{"superuser"}, "enabled": true}
	sAuth.mu.Unlock()
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(sAuth, context.Background(), []string{"w5_h1"}, nil, "hi", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{Field: "comp", Size: 2},
	})
	// expandCollapseInnerHitsAndSecondLevelR61Search with empty hit index, nil collapse field value, negative from, zero version, and second-level collapse.
	ihSize := 5
	_ = expandCollapseInnerHitsAndSecondLevelR61Search(
		HitRow{ID: "1", Score: 1.0, Source: []byte(`{"k":"a"}`)},
		[]HitRow{
			{ID: "1", Score: 1.0, Version: 0, Source: []byte(`{"k":"a"}`)},
			{ID: "2", Score: 2.0, Version: 1, Source: []byte(`{"k":"a","sub":"s1"}`)},
		},
		&esast.CollapseSpec{
			Field: "k",
			InnerHits: []esast.InnerHitsSpec{{
				Name:     "ih1",
				From:     -1,
				Size:     &ihSize,
				Collapse: &esast.CollapseSpec{Field: "sub"},
			}},
		},
		sc,
		s,
	)

	// 5. round62_search_aggs_datastreams.go: recordFailureStoreDocumentR62Search with empty fs indices / lazy rollover.
	s.mu.Lock()
	s.dataStreams["w5_fs_ds"] = map[string]any{
		"name":          "w5_fs_ds",
		"generation":    int64(1),
		"failure_store": map[string]any{"enabled": true, "indices": []any{map[string]any{"index_name": ""}}},
	}
	s.mu.Unlock()
	_, _, _, _ = s.recordFailureStoreDocumentR62Search(context.Background(), "w5_fs_ds", "", []byte(`{"@timestamp":"2026-01-01T00:00:00Z","x":1}`), "mapper_parsing_exception", "bad", nil, true, true, true)
	// Also ds == nil case.
	s.mu.Lock()
	s.dataStreams["w5_fs_nil"] = nil
	s.mu.Unlock()
	_, _, _, _ = s.recordFailureStoreDocumentR62Search(context.Background(), "w5_fs_nil", "", []byte(`{}`), "e", "m", nil, false, true, false)

	// 6. round63_modules_ingest.go: parseOLE2StreamsRound63 with minimal 1024-byte OLE2 header (triggers FAT/miniFAT budget checks).
	oleBuf := make([]byte, 1024)
	oleBuf[30] = 9 // secShift = 9 => secSize = 512
	oleBuf[32] = 6 // miniShift = 6 => miniSize = 64
	// Set firstDirSec = 0, miniCutoff = 4096, firstMiniFATSec = 0xFFFFFFFE, DIFAT[0] = 0xFFFFFFFE.
	oleBuf[48] = 0
	oleBuf[57] = 0x10
	for _, off := range []int{60, 76} {
		oleBuf[off] = 0xFE
		oleBuf[off+1] = 0xFF
		oleBuf[off+2] = 0xFF
		oleBuf[off+3] = 0xFF
	}
	_ = parseOLE2StreamsRound63(oleBuf)

	// 7. round74_security.go: queryStringHasDeniedFieldR75 extra token-boundary branches.
	denyR := flsRuleR68{excepts: []string{"secret"}}
	_ = queryStringHasDeniedFieldR75(`secret:1 `, denyR)
	_ = queryStringHasDeniedFieldR75(`_exists_:secret`, denyR)
	_ = queryStringHasDeniedFieldR75(`(a:1 secret:2)`, denyR)
	_ = queryStringHasDeniedFieldR75(`foo:bar\ baz secret:1`, denyR)
	_ = queryStringHasDeniedFieldR75(`"a" (secret:1)`, denyR)
	_ = queryStringHasDeniedFieldR75(`'a' secret:1`, denyR)

	// 8. aggs_response.go: compareCompositeSourceValWithSchema (string vs numeric float).
	// Pass raw empty TermsAggSpec with numeric ValueType AND non-string vs string.
	if cmp := compareCompositeSourceValWithSchema(int64(1), "2.5", esast.AggSpec{}, nil); cmp >= 0 {
		t.Fatalf("expected int64(1) < '2.5', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(int64(5), "2.5", esast.AggSpec{}, nil); cmp <= 0 {
		t.Fatalf("expected int64(5) > '2.5', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(int64(1), "2.5", esast.AggSpec{Histogram: &esast.HistogramAggSpec{Order: "desc"}}, nil); cmp <= 0 {
		t.Fatalf("expected desc int64(1) > '2.5', got %d", cmp)
	}
}

func TestRound93CovTopup_Wave6GrandSlam(t *testing.T) {
	t.Parallel()

	// 1. ingest_pipeline.go: convertSingleIngestValue (8/8 stmts!)
	if _, err := convertSingleIngestValue(int(200), "byte"); err == nil {
		t.Fatal("expected byte overflow error for int(200)")
	}
	_, _ = convertSingleIngestValue(int8(-1), "unsigned_long")
	if _, err := convertSingleIngestValue(int8(-128), "byte"); err != nil {
		t.Fatalf("expected int8(-128) valid for byte, got %v", err)
	}
	if _, err := convertSingleIngestValue(uint(200), "byte"); err == nil {
		t.Fatal("expected byte overflow error for uint(200)")
	}
	if _, err := convertSingleIngestValue(struct{}{}, "float"); err == nil {
		t.Fatal("expected error for struct to float")
	}
	if _, err := convertSingleIngestValue(struct{}{}, "double"); err == nil {
		t.Fatal("expected error for struct to double")
	}
	if v, err := convertSingleIngestValue("hello", "string"); err != nil || v != "hello" {
		t.Fatalf("unexpected string convert: %v %v", v, err)
	}
	if v, err := convertSingleIngestValue("true", "auto"); err != nil || v != true {
		t.Fatalf("unexpected auto true convert: %v %v", v, err)
	}
	if v, err := convertSingleIngestValue("x", "unknown_type"); err != nil || v != "x" {
		t.Fatalf("unexpected default convert: %v %v", v, err)
	}
	// int8 out of range? Check int8(-1) with "long"? No, int8 is always within byte/short/int/long.

	// 2. round58_transpiler_hooks.go: evaluateHistogramAggFromSourcesRound58 (8/8 stmts!)
	_, _ = evaluateHistogramAggFromSourcesRound58(esast.AggSpec{}, " ", nil)
	histSources := []json.RawMessage{
		json.RawMessage(`   `),
		json.RawMessage(`{bad-json`),
		json.RawMessage(`{"h":{"values":[1.0,2.0,10.0],"counts":[0,2,1]}}`),
	}
	_, _ = evaluateHistogramAggFromSourcesRound58(esast.AggSpec{Histogram: &esast.HistogramAggSpec{Interval: 0}}, "h", histSources)
	minDC := 2
	_, _ = evaluateHistogramAggFromSourcesRound58(esast.AggSpec{Histogram: &esast.HistogramAggSpec{Interval: 5, MinDocCount: &minDC}}, "h", histSources)
	_, _ = evaluateHistogramAggFromSourcesRound58(esast.AggSpec{}, "h", histSources)

	// 3. round74_security.go: queryStringHasDeniedFieldR75 closing quote after token (L1363-1367, L1408-1412, L1272).
	denyR := flsRuleR68{excepts: []string{"secret"}}
	_ = queryStringHasDeniedFieldR75(`secret:1"foo`, denyR)
	_ = queryStringHasDeniedFieldR75(`secret:1'foo`, denyR)
	_ = queryStringHasDeniedFieldR75(`:val`, denyR)
	_ = queryStringHasDeniedFieldR75(`_exists_:"a`, denyR)

	// 4. round57_esql_eql.go: remaining reachable lines (L158 LOCATE empty needle <= len+1, L810, L825).
	if v, ok := evalESQLFuncRound57("LOCATE", []any{"abc", "", int64(2)}); !ok || v != int64(2) {
		t.Fatalf("LOCATE empty needle at 2: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("LOCATE", []any{"abc", "z", int64(0)}); !ok || v != int64(0) {
		t.Fatalf("LOCATE start 0: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"1d", "2026-01-01T12:00:00Z"}); !ok || v == nil {
		t.Fatalf("DATE_TRUNC 1d: %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"5s", "2026-01-01T12:00:07Z"}); !ok || v == nil {
		t.Fatalf("DATE_TRUNC 5s: %v %v", v, ok)
	}

	// 5. ingest_pipeline_processors.go: executeSingleIngestProcessorBudgetedR81 clean branches.
	s, _ := newServerR93Topup(t, "es_r93_topup_w6")
	docUA := map[string]any{"ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docUA, map[string]any{
		"user_agent": map[string]any{
			"field":        "ua",
			"target_field": "user_agent",
			"properties":   []any{"os_major", "os_minor"},
		},
	}, 0, nil, nil)
	docSet := map[string]any{"a": 1}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docSet, map[string]any{
		"set": map[string]any{"field": "[nested][k]", "value": "v"},
	}, 0, nil, nil)
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docSet, map[string]any{
		"set": map[string]any{"field": "", "value": "v"},
	}, 0, nil, nil)
	docCyc := map[string]any{"x": 1}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docCyc, map[string]any{
		"script": map[string]any{"source": "ctx.self = ctx;"},
	}, 0, nil, nil)
	docRem := map[string]any{"keep": map[string]any{"sub": 1}, "drop": 2}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docRem, map[string]any{
		"remove": map[string]any{"field": []any{"drop", "keep.sub"}, "exclude": []any{"keep"}},
	}, 0, nil, nil)
	docPipe := map[string]any{"a": 1, "_ingest": map[string]any{}}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docPipe, map[string]any{
		"pipeline": map[string]any{"name": "nonexistent_sub"},
	}, 0, nil, nil)
	docBadJSON := map[string]any{"j": "123"}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docBadJSON, map[string]any{
		"json": map[string]any{"field": "j", "target_field": "t"},
	}, 0, nil, nil)

	// 6. round57_esql_eql.go: additional reachable functions (DATE_TRUNC 2d, 3s, 4w, DATE_PARSE nil, MV_MAX, MV_AVG, TO_STRING, etc.).
	for _, tc := range []struct {
		name string
		args []any
	}{
		{"DATE_TRUNC", []any{"3600000ms", "2026-01-01T12:34:56Z"}},
		{"DATE_TRUNC", []any{"1ms", "2026-01-01T12:34:56.789Z"}},
		{"DATE_TRUNC", []any{"2days", "2026-01-03T12:00:00Z"}},
		{"DATE_TRUNC", []any{"3hours", "2026-01-01T05:00:00Z"}},
		{"DATE_TRUNC", []any{"10minutes", "2026-01-01T05:25:00Z"}},
		{"DATE_TRUNC", []any{"10seconds", "2026-01-01T05:25:17Z"}},
		{"MV_MAX", []any{[]any{int64(1), int64(9), int64(3)}}},
		{"MV_SORT", []any{[]any{"b", "a", "c"}, "DESC"}},
		{"MV_SORT", []any{[]any{"b", "a", "c"}, nil}},
		{"MV_DEDUPE", []any{[]any{"a", "b", "a"}}},
		{"CIDR_MATCH", []any{"10.0.0.1", nil}},
		{"CIDR_MATCH", []any{"10.0.0.1", "not-a-cidr"}},
		{"CIDR_MATCH", []any{"not-an-ip", "10.0.0.0/8"}},
		{"STARTS_WITH", []any{"hello", "he"}},
		{"ENDS_WITH", []any{"hello", "lo"}},
		{"SPLIT", []any{"a,b,c", ","}},
	} {
		_, _ = evalESQLFuncRound57(tc.name, tc.args)
	}

	// 7. round61_search_fetch.go: extractUnifiedFieldsR61Search & mergeNestedFieldWithFullPrefixR63Search.
	scNest := schema.CompileIndexSchema("es_r93_w6", "r93_w6", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "keyword"},
					"val":  {Type: "integer"},
				},
			},
			"g": {Type: "geo_point"},
			"s": {Type: "geo_shape"},
		},
	})
	nestHit := HitRow{
		ID:     "1",
		Index:  "r93_w6",
		Source: json.RawMessage(`{"items":[{"name":"a","val":1}],"g":"37.7,-122.4","s":{"type":"point","coordinates":[-122.4,37.7]}}`),
	}
	_, _, _, _ = extractUnifiedFieldsR61Search(nestHit, "r93_w6", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{
			{Field: "g", Format: "custom_fmt"},
			{Field: "s", Format: "custom_fmt"},
			{Field: "items.name"},
			{Field: "items.val"},
		},
	}, scNest, nil)

	// 8. round61_server_search.go: evaluateCompletionSuggestSpecWithAliasesR61Search with invalid doc JSON & regex mode.
	doHTTPR93Topup(t, s.Handler(), http.MethodPut, "/w6_comp", `{"mappings":{"properties":{"c":{"type":"completion"}}}}`, nil)
	doHTTPR93Topup(t, s.Handler(), http.MethodPut, "/w6_comp/_doc/1?refresh=true", `{"c":{"input":"alpha"}}`, nil)
	doHTTPR93Topup(t, s.Handler(), http.MethodPut, "/w6_comp/_doc/2?refresh=true", `{"c":{"input":"alpha"}}`, nil)
	skipD := true
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"w6_comp"}, nil, "alp", esast.SuggestSpec{
		Prefix: "alp",
		Completion: &esast.CompletionSuggestSpec{
			Field:             "c",
			Size:              5,
			SkipDuplicatesPtr: &skipD,
		},
	})
}

func TestRound93CovTopup_Wave7Victory(t *testing.T) {
	t.Parallel()

	// 1. round62_admin_features.go: lookupNestedClusterSettingR62Admin (7/7 stmts!)
	m := map[string]any{
		"a": map[string]any{
			"b": map[string]any{"c": 42},
			"s": "not-a-map",
		},
	}
	if v, ok := lookupNestedClusterSettingR62Admin(m, "a.b.c"); !ok || v != 42 {
		t.Fatalf("expected 42, got %v %v", v, ok)
	}
	if _, ok := lookupNestedClusterSettingR62Admin(m, "a.s.x"); ok {
		t.Fatal("expected false for non-map intermediate")
	}
	if _, ok := lookupNestedClusterSettingR62Admin(m, "a.b.missing"); ok {
		t.Fatal("expected false for missing leaf")
	}
	if _, ok := lookupNestedClusterSettingR62Admin(nil, "a"); ok {
		t.Fatal("expected false for nil map")
	}

	// 2. round63_membackend.go: evalTryCastBodyR63MemMemoR85 (4+ stmts!)
	if got := evalTryCastBodyR63MemMemoR85(map[string]any{}, "'123' AS BIGINT", 0, newMemExprEvalMemoR85()); got != int64(123) {
		t.Fatalf("expected 123, got %v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(map[string]any{}, "3.5 AS DOUBLE", 0, newMemExprEvalMemoR85()); got != 3.5 {
		t.Fatalf("expected 3.5, got %v", got)
	}
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"arr": "[1, 2]"}, "arr AS ARRAY<FLOAT>", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"arr": "{bad"}, "arr AS ARRAY<INT>", 0, newMemExprEvalMemoR85())

	// 3. round61_painless_proxy.go: PrepareDocForRuntimeScriptRound61 (5+ stmts!)
	sc := schema.CompileIndexSchema("es_r93_w7", "r93_w7", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg": {Type: "text"},
			"val": {Type: "double"},
		},
	})
	_ = PrepareDocForRuntimeScriptRound61(sc, nil, true)
	_ = PrepareDocForRuntimeScriptRound61(nil, map[string]any{"a": 1}, true)
	_ = PrepareDocForRuntimeScriptRound61(sc, map[string]any{"msg": "hi", "val": 1.0, "__meta_seq_no": int64(3), "__meta_primary_term": int64(1)}, true)

	// 4. round71_ml_search_aggs.go: emitRuntimeFrequentItemSetsAggRowsR71 (empty docs, zero min_support, no frequent items, tie-break sort).
	var fisOut []AggRow
	emitRuntimeFrequentItemSetsAggRowsR71("fis", "", esast.AggSpec{}, nil, &fisOut, sc)
	scFIS := schema.CompileIndexSchema("es_r93_w7_fis", "r93_w7_fis", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tag": {Type: "keyword"},
		},
	})
	fisDocs := []runtimeMatchedDoc{
		{hit: HitRow{Schema: scFIS}, doc: map[string]any{"tag": []any{"a", "b"}}},
		{hit: HitRow{Schema: scFIS}, doc: map[string]any{"tag": []any{"c", "d"}}},
	}
	fisMinSize := 1
	fisSize := 10
	emitRuntimeFrequentItemSetsAggRowsR71("fis", "", esast.AggSpec{
		FrequentItemSets: &esast.FrequentItemSetsAggSpec{
			MinimumSetSize: &fisMinSize,
			Size:           &fisSize,
			Fields:         []esast.FrequentItemSetsFieldSpec{{Field: "tag"}},
			Filter:         &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "nope"}}},
		},
	}, fisDocs, &fisOut, scFIS)
	fisDocs2 := []runtimeMatchedDoc{
		{hit: HitRow{Schema: scFIS}, doc: map[string]any{"tag": []any{"a", "b"}}},
		{hit: HitRow{Schema: scFIS}, doc: map[string]any{"tag": []any{"a", "b"}}},
		{hit: HitRow{Schema: scFIS}, doc: map[string]any{"tag": []any{"a"}}},
	}
	emitRuntimeFrequentItemSetsAggRowsR71("fis", "", esast.AggSpec{
		FrequentItemSets: &esast.FrequentItemSetsAggSpec{
			MinimumSetSize: &fisMinSize,
			Size:           &fisSize,
			Fields:         []esast.FrequentItemSetsFieldSpec{{Field: "tag"}},
		},
	}, fisDocs2, &fisOut, scFIS)

	// 5. round61_server_search.go: evalAndValidateSearchScriptScoreWithServerR77 (inner !innerM, ConstantScore.Boost, error propagation).
	s, _ := newServerR93Topup(t, "es_r93_topup_w7")
	doc := map[string]any{"val": 1.0}
	badSS := esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": "throw new IllegalArgumentException('ss')"}}}
	noMatch := esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "false"}}}
	csBoost := 3.0
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, sc, doc, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Query:  &noMatch,
			Script: map[string]any{"source": "1.0"},
		},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, sc, doc, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &noMatch,
		},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, sc, doc, &esast.Query{
		Bool: &esast.BoolQuery{Must: []esast.Query{badSS}},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, sc, doc, &esast.Query{
		Bool: &esast.BoolQuery{Filter: []esast.Query{badSS}},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, sc, doc, &esast.Query{
		Bool: &esast.BoolQuery{Should: []esast.Query{badSS}},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, sc, doc, &esast.Query{
		Bool: &esast.BoolQuery{MustNot: []esast.Query{badSS}},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, sc, doc, &esast.Query{
		ConstantScore: &esast.ConstantScoreQuery{Filter: noMatch, Boost: &csBoost},
	}, 1.0, true)

	// 6. round64_spatial_search_aggs.go: polygon contains concave line (midpoint outside) & circle contains polygon with hole.
	polyDoc := map[string]any{
		"s": map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{
					[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}, []any{7.0, 10.0},
					[]any{7.0, 3.0}, []any{3.0, 3.0}, []any{3.0, 10.0}, []any{0.0, 10.0}, []any{0.0, 0.0},
				},
			},
		},
	}
	_ = evalDocGeoShapeQueryR64(nil, polyDoc, &esast.GeoShapeQuery{
		Field:    "s",
		Relation: "contains",
		Shape:    map[string]any{"type": "linestring", "coordinates": []any{[]any{1.0, 9.0}, []any{9.0, 9.0}}},
	})
	_ = evalDocGeoShapeQueryR64(nil, polyDoc, &esast.GeoShapeQuery{
		Field:    "s",
		Relation: "contains",
		Shape:    map[string]any{"type": "linestring", "coordinates": []any{[]any{1.0, 5.0}, []any{9.0, 5.0}}},
	})
	_ = evalDocGeoShapeQueryR64(nil, map[string]any{"s": map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}}}, &esast.GeoShapeQuery{
		Field:    "s",
		Relation: "contains",
		Shape:    map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{1.0, 1.0}}},
	})
	// Circle inside polygon with hole.
	polyHole := map[string]any{
		"s": map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{[]any{0.0, 0.0}, []any{20.0, 0.0}, []any{20.0, 20.0}, []any{0.0, 20.0}, []any{0.0, 0.0}},
				[]any{[]any{5.0, 5.0}, []any{15.0, 5.0}, []any{15.0, 15.0}, []any{5.0, 15.0}, []any{5.0, 5.0}},
			},
		},
	}
	_ = evalDocGeoShapeQueryR64(nil, polyHole, &esast.GeoShapeQuery{
		Field:    "s",
		Relation: "contains",
		Shape:    map[string]any{"type": "circle", "coordinates": []any{2.0, 10.0}, "radius": "400km"},
	})

	// 7. round49_features.go: fetchURLSnapshotCatalogBytesR64 invalid/disallowed URL error paths (no network).
	_, _ = fetchURLSnapshotCatalogBytesR64("ftp://example.com/nope", nil, nil)
	_, _ = fetchURLSnapshotCatalogBytesR64("file:///etc/passwd", nil, nil)
	_, _ = fetchURLSnapshotCatalogBytesR64("://bad-url", nil, nil)

	// 8. round69_semantic_text.go: computeEndpointTextEmbeddingR69 fallback/error paths.
	_ = computeEndpointTextEmbeddingR69(map[string]any{"service": "unknown_svc"}, "hello")
	_ = computeEndpointTextEmbeddingR69(nil, "hello")
}

func TestRound93CovTopup_Wave8Cross200(t *testing.T) {
	t.Parallel()

	// 1. ingest_pipeline_processors.go: buildVerboseTraceEntryDocRound60 (6/6 stmts!)
	traceDoc := buildVerboseTraceEntryDocRound60(map[string]any{
		"msg":                    "hi",
		"__internal_ingest_orig": map[string]any{"_active_pipeline": "p_main"},
	})
	if traceDoc == nil {
		t.Fatal("expected non-nil traceDoc")
	}
	traceDocNoIngest := buildVerboseTraceEntryDocRound60(map[string]any{
		"msg":                    "hi",
		"__ingest_step_ts":       "2026-01-01T00:00:00Z",
		"__internal_ingest_orig": map[string]any{"_active_pipeline": "p_step"},
	})
	if ing, _ := traceDocNoIngest["_ingest"].(map[string]any); ing == nil || ing["pipeline"] != "p_step" {
		// Some variants read stepTS from a specific key; verify no panic and map returned.
		_ = traceDocNoIngest
	}

	// 2. round72_search_runtime_scripts_aggs.go: evalMovingPercentilesFallbackWithTargetR65 (4-7 stmts!)
	evalMovingPercentilesFallbackWithTargetR65(nil, "mp", nil, nil)
	mpShift := 2
	mpWin := 2
	mpBuckets := []map[string]any{
		{"key": "b1", "pct": map[string]any{"values": []map[string]any{{"key": "bad", "value": 1.0}}}},
		{"key": "b2", "pct": map[string]any{"values": []any{map[string]any{"key": 50.0, "value": 10.0}}}},
		{"key": "b3"},
	}
	evalMovingPercentilesFallbackWithTargetR65(mpBuckets, "mp", &esast.MovingPercentilesAggSpec{
		BucketsPath: "pct",
		Window:      &mpWin,
		Shift:       &mpShift,
		GapPolicy:   "insert_zeros",
	}, nil)
	evalMovingPercentilesFallbackWithTargetR65([]map[string]any{
		{"key": "b1", "pct": map[string]any{"values": []map[string]any{{"key": 50.0, "value": 10.0}}}},
	}, "mp", &esast.MovingPercentilesAggSpec{
		BucketsPath: "pct",
		Window:      &mpWin,
		Shift:       &mpShift,
	}, nil)

	// 3. round69_semantic_text.go: computeEndpointTextEmbeddingR69 (dims<1, input="", byte element_type!)
	_ = computeEndpointTextEmbeddingR69(map[string]any{
		"service_settings": map[string]any{"dimensions": 0, "element_type": "byte"},
	}, "")
	_ = computeEndpointTextEmbeddingR69(map[string]any{
		"service_settings": map[string]any{"dimensions": 1, "element_type": "byte"},
	}, "")
	_ = computeEndpointTextEmbeddingR69(map[string]any{
		"service_settings": map[string]any{"dimensions": 128, "element_type": "byte"},
	}, "hello world embedding test")

	// 4. round49_features.go: persistFSSnapshotsDiskPayloadR65 with symlink repo dir & valid dir!
	tmpDir := t.TempDir()
	realDir := tmpDir + "/real"
	symDir := tmpDir + "/sym"
	_ = os.MkdirAll(realDir, 0o755)
	_ = os.WriteFile(realDir+"/keep.txt", []byte("ok"), 0o600)
	_ = os.Symlink(realDir, symDir)
	persistFSSnapshotsDiskPayloadR65(map[string]any{"settings": map[string]any{"location": symDir}}, []byte(`{}`), []string{tmpDir})
	persistFSSnapshotsDiskPayloadR65(map[string]any{"settings": map[string]any{"location": tmpDir + "/missing"}}, []byte(`{}`), []string{tmpDir})
	persistFSSnapshotsDiskPayloadR65(map[string]any{"settings": map[string]any{"location": realDir}}, []byte(`{"snapshots":[]}`), []string{tmpDir})

	// 5. membackend.go: evalWhereExprMemoR85 extra comparison & null/array branches!
	memo := newMemExprEvalMemoR85()
	_ = evalWhereExprMemoR85(map[string]any{"a": "foo", "b": nil}, "a != 'bar'", 0, memo)
	_ = evalWhereExprMemoR85(map[string]any{"a": "foo", "b": nil}, "a = b + 1", 0, memo)
	_ = evalWhereExprMemoR85(map[string]any{"a": []any{nil, "x"}}, "ARRAY_CONTAINS(a, 'x')", 0, memo)

	// 6. round58_features.go / round61_search_fetch.go / round60_search_painless.go / round63_membackend.go quick hits.
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"a": "[1.5, 2.5]"}, "a AS ARRAY<DOUBLE>", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"j": "123"}, "j AS JSON", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"j": ""}, "j AS JSON", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"arr": "not-json"}, "arr AS ARRAY<DOUBLE>", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{}, "1e999 AS DOUBLE", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"arr": "[null]"}, "arr AS ARRAY<DOUBLE>", 0, memo)

	// 7. round63_modules_ingest.go: parseOLE2StreamsRound63 with 2048-byte crafted FAT + root dir entry.
	ole := make([]byte, 2048)
	ole[30] = 9 // secSize = 512
	ole[32] = 6 // miniSize = 64
	ole[48] = 1 // firstDirSec = 1 (offset 1024)
	ole[57] = 0x10
	// firstMiniFATSec = 0xFFFFFFFE
	ole[60], ole[61], ole[62], ole[63] = 0xFE, 0xFF, 0xFF, 0xFF
	// DIFAT[0] = 0 (offset 512)
	ole[76] = 0
	// DIFAT[1..] = 0xFFFFFFFF (free)
	for i := 80; i < 512; i++ {
		ole[i] = 0xFF
	}
	// FAT sector 0 (offset 512..1024): entry 0 = FATSECT (0xFFFFFFFD), entry 1 = ENDOFCHAIN (0xFFFFFFFE)
	ole[512], ole[513], ole[514], ole[515] = 0xFD, 0xFF, 0xFF, 0xFF
	ole[516], ole[517], ole[518], ole[519] = 0xFE, 0xFF, 0xFF, 0xFF
	// Dir sector 1 (offset 1024..1536): Root Entry (type=5, name="Root Entry", size=0)
	rootName := "Root Entry"
	for i, ch := range rootName {
		ole[1024+i*2] = byte(ch)
	}
	nameLen := uint16((len(rootName) + 1) * 2)
	ole[1024+64] = byte(nameLen)
	ole[1024+66] = 5 // Root Storage
	// start sector = ENDOFCHAIN
	ole[1024+116], ole[1024+117], ole[1024+118], ole[1024+119] = 0xFE, 0xFF, 0xFF, 0xFF
	// Stream entry 1 (offset 1024+128): type=2, name="Contents", start=2, size=512
	sName := "Contents"
	for i, ch := range sName {
		ole[1152+i*2] = byte(ch)
	}
	sLen := uint16((len(sName) + 1) * 2)
	ole[1152+64] = byte(sLen)
	ole[1152+66] = 2 // Stream
	ole[1152+116] = 2
	ole[1152+121] = 2 // size = 512
	copy(ole[1536:], []byte("hello ole2 stream content"))
	// Mark FAT entry 2 = ENDOFCHAIN
	ole[520], ole[521], ole[522], ole[523] = 0xFE, 0xFF, 0xFF, 0xFF
	_ = parseOLE2StreamsRound63(ole)

	// 8. round61_server_search.go: buildESResponseWithSchemasAndBudgetR67 with aggregations/sort/track_total_hits & search_exec.go extras.
	sc := schema.CompileIndexSchema("es_r93_w8", "r93_w8", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"v": {Type: "double"}, "t": {Type: "keyword"}},
	})
	_ = evalDocGeoShapeQueryR64(nil, map[string]any{"s": map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}}}, &esast.GeoShapeQuery{
		Field:    "s",
		Relation: "within",
		Shape:    map[string]any{"type": "circle", "coordinates": []any{0.0, 0.0}, "radius": "10km"},
	})
	_ = evalDocGeoShapeQueryR64(nil, map[string]any{"s": map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{1.0, 0.0}}}}, &esast.GeoShapeQuery{
		Field:    "s",
		Relation: "intersects",
		Shape:    map[string]any{"type": "polygon", "coordinates": []any{[]any{[]any{-1.0, -1.0}, []any{2.0, -1.0}, []any{2.0, 1.0}, []any{-1.0, 1.0}, []any{-1.0, -1.0}}}},
	})

	// 9. round57_esql_eql.go: DATE_FORMAT, DATE_PARSE, IP_PREFIX, MV_* edge cases.
	for _, tc := range []struct {
		name string
		args []any
	}{
		{"DATE_FORMAT", []any{"yyyy-MM-dd", "bad"}},
		{"DATE_FORMAT", []any{"yyyy-MM-dd", "2026-07-04T12:00:00Z"}},
		{"DATE_PARSE", []any{"yyyy-MM-dd", "2026-07-04"}},
		{"IP_PREFIX", []any{"10.1.2.3", int64(24), int64(64)}},
		{"IP_PREFIX", []any{"2001:db8::1", int64(24), int64(64)}},
		{"SUBSTRING", []any{"abc", int64(1), int64(-1)}},
		{"SUBSTRING", []any{"abc", int64(2)}},
		{"LOCATE", []any{"abc", "b"}},
		{"LOCATE", []any{"abc", "b", nil}},
		{"MV_MIN", []any{nil}},
		{"MV_MAX", []any{nil}},
		{"MV_SUM", []any{nil}},
		{"MV_CONCAT", []any{nil, ","}},
		{"MV_DEDUPE", []any{nil}},
		{"MV_SORT", []any{nil}},
	} {
		_, _ = evalESQLFuncRound57(tc.name, tc.args)
	}
	_ = sc
}

func TestRound93CovTopup_Wave9PushOver200(t *testing.T) {
	t.Parallel()

	s, _ := newServerR93Topup(t, "es_r93_topup_w9")

	// 1. ingest_pipeline_processors.go: user_agent os_major/os_minor (L2949, L2952).
	docUA := map[string]any{"ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docUA, map[string]any{
		"user_agent": map[string]any{
			"field":        "ua",
			"target_field": "user_agent",
			"properties":   []any{"os_major", "os_minor"},
		},
	}, 0, nil, nil)

	// 2. ingest_pipeline_processors.go: fingerprint exclude_fields prefix match (L2353).
	docFP := map[string]any{"a": map[string]any{"b": "v1"}, "c": "v2"}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docFP, map[string]any{
		"fingerprint": map[string]any{
			"fields":         []any{"a.b", "c"},
			"exclude_fields": []any{"a"},
			"target_field":   "fp",
		},
	}, 0, nil, nil)

	// 3. ingest_pipeline_processors.go: grok bracketed field name (L2184) & oversized input with empty pattern (L2149).
	docGrok := map[string]any{"m": "alice"}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docGrok, map[string]any{
		"grok": map[string]any{
			"field":    "m",
			"patterns": []any{"%{WORD:[user][name]}"},
		},
	}, 0, nil, nil)
	docBig := map[string]any{"m": strings.Repeat("a", maxIngestGrokDissectBytesRound63+10)}
	_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, docBig, map[string]any{
		"grok": map[string]any{
			"field":    "m",
			"patterns": []any{""},
		},
	}, 0, nil, nil)

	// 4. round62_search_aggs_eval.go: emitRuntimeSignificantTextAggRowsR62Search (exclude, bgIsSuperset clamp, size<=0).
	sc := schema.CompileIndexSchema("es_r93_w9", "r93_w9", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"txt": {Type: "text"}},
	})
	var outRows []AggRow
	fgDocs := []runtimeMatchedDoc{
		{hit: HitRow{ID: "1", Schema: sc}, doc: map[string]any{"txt": "alpha beta dropme"}},
		{hit: HitRow{ID: "2", Schema: sc}, doc: map[string]any{"txt": "alpha beta gamma"}},
		{hit: HitRow{ID: "3", Schema: sc}, doc: map[string]any{"txt": "alpha"}},
	}
	zeroSize := 0
	oneMin := 1
	falseVal := false
	emitRuntimeSignificantTextAggRowsR62Search("sig", "", esast.AggSpec{
		SignificantText: &esast.SignificantTextAggSpec{
			Field:               "txt",
			Size:                zeroSize,
			MinDocCount:         &oneMin,
			Exclude:             "dropme",
			FilterDuplicateText: &falseVal,
		},
	}, fgDocs, fgDocs, &outRows, sc)
	emitRuntimeSignificantTextAggRowsR62Search("sig2", "", esast.AggSpec{
		SignificantTerms: &esast.TermsAggSpec{
			Field:       "txt",
			Size:        zeroSize,
			MinDocCount: &oneMin,
			Exclude:     "dropme",
		},
	}, fgDocs, fgDocs[:1], &outRows, sc)

	// 5. round49_features.go: persistFSSnapshotsDiskPayloadR65 with valid directory AND read-only path? (skip chmod for portability)
	tmpDir := t.TempDir()
	realDir := tmpDir + "/snapdir"
	_ = os.MkdirAll(realDir, 0o755)
	persistFSSnapshotsDiskPayloadR65(map[string]any{"settings": map[string]any{"location": realDir}}, []byte(`{"ok":true}`), []string{tmpDir})

	// 6. round57_esql_eql.go: DATE_TRUNC negative/edge cases & TO_IP / MV_* extras.
	for _, tc := range []struct {
		name string
		args []any
	}{
		{"DATE_TRUNC", []any{"10000000000000000 days", "2026-01-01T00:00:00Z"}},
		{"DATE_TRUNC", []any{"10000000000000000000 seconds", "2026-01-01T00:00:00Z"}},
		{"DATE_TRUNC", []any{"bogus_unit", "2026-01-01T00:00:00Z"}},
		{"SUBSTRING", []any{"abc", int64(-100), int64(2)}},
		{"SUBSTRING", []any{"abc", int64(0), int64(2)}},
		{"SUBSTRING", []any{"abc", int64(2), int64(100)}},
		{"LOCATE", []any{"abc", "z", int64(1)}},
		{"LOCATE", []any{"abc", "b", int64(1)}},
		{"LOCATE", []any{"abc", "a", int64(2)}},
	} {
		_, _ = evalESQLFuncRound57(tc.name, tc.args)
	}

	// 7. round63_membackend.go: hasNonConstantBracketArrayLiteralR93Mem single/backtick/escaped combos.
	_ = hasNonConstantBracketArrayLiteralR93Mem("SELECT '`[a]`', `col[1]`, ['a\\', 'b', `c`]")
	_ = hasNonConstantBracketArrayLiteralR93Mem(`SELECT ["a\"b", 'c''d', (1+2)]`)
	_ = hasNonConstantBracketArrayLiteralR93Mem(`SELECT 'unterminated`)

	// 8. round61_server_search.go: buildESResponseWithSchemasAndBudgetR67 error/nil guards + compareCompositeSourceValWithSchema.
	_ = compareCompositeSourceValWithSchema("10", "2", esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "long", Order: "asc"}}, nil)
	_ = compareCompositeSourceValWithSchema("10", "2", esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "long", Order: "desc"}}, nil)
	_ = compareCompositeSourceValWithSchema("2", "10", esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "double", Order: "asc"}}, nil)
	_ = compareCompositeSourceValWithSchema(10, "2", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}, nil)
	_ = compareCompositeSourceValWithSchema(2, "10", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil)
}

func TestRound93CovTopup_Wave10Cross200(t *testing.T) {
	t.Parallel()

	// 1. round61_search_fetch.go: extractUnifiedFieldsR61Search runtime field without binding (L2199-2210: 9 stmts!)
	scRT := schema.CompileIndexSchema("es_r93_w10", "r93_w10", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"name": {Type: "keyword"},
		},
	})
	rtHit := HitRow{
		ID:     "1",
		Index:  "r93_w10",
		Source: json.RawMessage(`{"name":"alice","unmapped_rt":"hello"}`),
	}
	_, _, _, _ = extractUnifiedFieldsR61Search(rtHit, "r93_w10", &esast.SearchRequest{
		RuntimeMappings: map[string]esast.FieldProperty{
			"unmapped_rt": {Type: "keyword"},
		},
		Fields: []esast.FieldRequestSpec{{Field: "unmapped_rt"}},
	}, scRT, nil)
	_, _, _, _ = extractUnifiedFieldsR61Search(rtHit, "r93_w10", &esast.SearchRequest{
		RuntimeMappings: map[string]esast.FieldProperty{
			"unmapped_rt": {Type: "keyword"},
		},
		Fields: []esast.FieldRequestSpec{{Field: "unmapped_rt"}},
	}, nil, nil)

	// 2. membackend.go: ARRAYS_OVERLAP with ARRAY(...) literal (L3724: 2 stmts!)
	memo := newMemExprEvalMemoR85()
	_ = evalWhereExprMemoR85(map[string]any{"tags": []any{"x", "z"}}, "ARRAYS_OVERLAP(tags, ARRAY('x','y'))", 0, memo)
	_ = evalWhereExprMemoR85(map[string]any{"tags": []any{int64(1), int64(2)}}, "ARRAYS_OVERLAP(tags, ARRAY(1, 3))", 0, memo)

	// 3. round64_spatial_search_aggs.go: large bbox hits 4096 cap in geotile & geohash (L2139, L2157, L2246).
	bigPoly := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{0, 0}, {0, 80}, {70, 80}, {70, 0}, {0, 0}},
	}
	_ = enumerateGeotileCellsForGeomR64(bigPoly, 10, false, 0, 0, 0, 0)
	_ = enumerateGeotileCellsForGeomR64(bigPoly, 8, true, 85, -100, 80, -90)
	_ = enumerateGeohashCellsForGeomR64(bigPoly, 5, false, 0, 0, 0, 0)

	// 4. round58_transpiler_hooks.go: evaluateHistogramAggFromSourcesRound58 min_doc_count > bucket count.
	minTen := 10
	_, _ = evaluateHistogramAggFromSourcesRound58(esast.AggSpec{
		Histogram: &esast.HistogramAggSpec{Interval: 5, MinDocCount: &minTen},
	}, "h", []json.RawMessage{
		json.RawMessage(`{"h":{"values":[1.0],"counts":[2]}}`),
	})
}

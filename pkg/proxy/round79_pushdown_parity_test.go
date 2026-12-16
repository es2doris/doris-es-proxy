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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound79_TermsOrderHaving_CompositeDescNumericAfter_PartialSQLPruning(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	s := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	if code, _, raw := doR79HTTP(t, h, http.MethodPut, "/r79_par", `{
		"mappings": {
			"properties": {
				"cat":   {"type": "keyword"},
				"num":   {"type": "long"},
				"title": {"type": "text"},
				"loc":   {"type": "geo_point"},
				"score": {"type": "double"}
			}
		}
	}`, nil); code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", code, raw)
	}

	bulk := strings.Join([]string{
		`{"index":{"_id":"1"}}`, `{"cat":"b","num":10,"title":"alpha doris","loc":[10.0,10.0],"score":10}`,
		`{"index":{"_id":"2"}}`, `{"cat":"b","num":2,"title":"beta doris","loc":[10.0,10.0],"score":20}`,
		`{"index":{"_id":"3"}}`, `{"cat":"b","num":10,"title":"gamma doris","loc":[50.0,50.0],"score":30}`,
		`{"index":{"_id":"4"}}`, `{"cat":"a","num":2,"title":"delta doris","loc":[10.0,10.0],"score":40}`,
		`{"index":{"_id":"5"}}`, `{"cat":"c","num":5,"title":"epsilon doris","loc":[10.0,10.0],"score":50}`,
		``,
	}, "\n")
	if code, _, raw := doR79HTTP(t, h, http.MethodPost, "/r79_par/_bulk?refresh=true", bulk, map[string]string{"Content-Type": "application/x-ndjson"}); code != http.StatusOK {
		t.Fatalf("bulk failed: %d %s", code, raw)
	}

	// 1. Terms order (_key desc, _count asc) + min_doc_count + include/exclude end-to-end.
	code, doc, raw := doR79HTTP(t, h, http.MethodPost, "/r79_par/_search", `{
		"size": 0,
		"aggs": {
			"cats": {
				"terms": {
					"field": "cat",
					"min_doc_count": 1,
					"include": ["a", "b", "c"],
					"exclude": ["c"],
					"order": {"_key": "desc"}
				}
			},
			"nums_min2": {
				"terms": {
					"field": "num",
					"min_doc_count": 2,
					"order": {"_key": "desc"}
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("terms search failed: %d %s", code, raw)
	}
	aggs := doc["aggregations"].(map[string]any)
	catBuckets := aggs["cats"].(map[string]any)["buckets"].([]any)
	if len(catBuckets) != 2 || catBuckets[0].(map[string]any)["key"] != "b" || catBuckets[1].(map[string]any)["key"] != "a" {
		t.Fatalf("expected [b, a] desc buckets, got %v", catBuckets)
	}
	numBuckets := aggs["nums_min2"].(map[string]any)["buckets"].([]any)
	if len(numBuckets) != 2 || numBuckets[0].(map[string]any)["key"] != float64(10) || numBuckets[1].(map[string]any)["key"] != float64(2) {
		t.Fatalf("expected numeric keys [10, 2] desc with min_doc_count=2, got %v", numBuckets)
	}

	// 2. Composite desc + numeric after pagination.
	code, page1, raw := doR79HTTP(t, h, http.MethodPost, "/r79_par/_search", `{
		"size": 0,
		"aggs": {
			"c": {
				"composite": {
					"size": 2,
					"sources": [
						{"cat": {"terms": {"field": "cat", "order": "desc"}}},
						{"num": {"terms": {"field": "num", "order": "asc"}}}
					]
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("composite page 1 failed: %d %s", code, raw)
	}
	c1 := page1["aggregations"].(map[string]any)["c"].(map[string]any)
	b1 := c1["buckets"].([]any)
	if len(b1) != 2 {
		t.Fatalf("expected 2 composite buckets on page 1, got %v", b1)
	}
	afterJSON, _ := json.Marshal(c1["after_key"])
	code, page2, raw := doR79HTTP(t, h, http.MethodPost, "/r79_par/_search", `{
		"size": 0,
		"aggs": {
			"c": {
				"composite": {
					"size": 2,
					"sources": [
						{"cat": {"terms": {"field": "cat", "order": "desc"}}},
						{"num": {"terms": {"field": "num", "order": "asc"}}}
					],
					"after": `+string(afterJSON)+`
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("composite page 2 failed: %d %s", code, raw)
	}
	b2 := page2["aggregations"].(map[string]any)["c"].(map[string]any)["buckets"].([]any)
	if len(b2) != 2 {
		t.Fatalf("expected 2 remaining composite buckets on page 2, got %v (page1=%v after=%s)", b2, b1, afterJSON)
	}

	// 3. Partial SQL filter preservation when query mixes pushable term/range + runtime_mappings / geo_distance.
	mb.histMu.Lock()
	beforeLen := len(mb.hitsSQLs)
	mb.histMu.Unlock()

	code, rtDoc, raw := doR79HTTP(t, h, http.MethodPost, "/r79_par/_search", `{
		"runtime_mappings": {
			"doubled": {
				"type": "double",
				"script": {"source": "emit(doc['num'].value * 2)"}
			}
		},
		"query": {
			"bool": {
				"must": [
					{"term": {"cat": "b"}},
					{"range": {"doubled": {"gte": 15}}},
					{"geo_distance": {"distance": "50km", "loc": [10.0, 10.0]}}
				]
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("runtime+spatial mixed search failed: %d %s", code, raw)
	}
	rtHits := rtDoc["hits"].(map[string]any)["hits"].([]any)
	if len(rtHits) != 1 || rtHits[0].(map[string]any)["_id"] != "1" {
		t.Fatalf("expected only doc 1 matching cat=b + doubled>=15 + geo_distance, got %v", rtHits)
	}
	mb.histMu.Lock()
	var pushedSQL string
	if len(mb.hitsSQLs) > beforeLen {
		pushedSQL = mb.hitsSQLs[beforeLen]
	}
	mb.histMu.Unlock()
	if !strings.Contains(pushedSQL, "`f__cat` = 'b'") {
		t.Fatalf("expected pushable cat='b' predicate preserved in initial Doris HitsSQL, got:\n%s", pushedSQL)
	}
}

func TestRound79_RRFFusedPostProcessing_LinearMinScore_MSearchConcurrency_EQLPushdown_XOpaqueID(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	s := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	if code, _, raw := doR79HTTP(t, h, http.MethodPut, "/r79_ret", `{
		"mappings": {
			"properties": {
				"grp":     {"type": "keyword"},
				"title":   {"type": "text"},
				"prio":    {"type": "long"},
				"@timestamp": {"type": "date"},
				"event":   {"properties": {"action": {"type": "keyword"}}}
			}
		}
	}`, nil); code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", code, raw)
	}
	bulk := strings.Join([]string{
		`{"index":{"_id":"d1"}}`, `{"grp":"g1","title":"apache doris sql","prio":10,"@timestamp":"2026-03-09T10:00:00Z","event":{"action":"login"}}`,
		`{"index":{"_id":"d2"}}`, `{"grp":"g1","title":"apache doris vector","prio":20,"@timestamp":"2026-03-09T10:01:00Z","event":{"action":"logout"}}`,
		`{"index":{"_id":"d3"}}`, `{"grp":"g2","title":"doris search guide","prio":30,"@timestamp":"2026-03-09T10:02:00Z","event":{"action":"login"}}`,
		``,
	}, "\n")
	if code, _, raw := doR79HTTP(t, h, http.MethodPost, "/r79_ret/_bulk?refresh=true", bulk, map[string]string{"Content-Type": "application/x-ndjson"}); code != http.StatusOK {
		t.Fatalf("bulk failed: %d %s", code, raw)
	}

	// 1. RRF post_filter + collapse + highlight + _score: nil + X-Opaque-Id echo & control-char sanitization.
	req := httptest.NewRequest(http.MethodPost, "/r79_ret/_search", strings.NewReader(`{
		"sub_searches": [
			{"query": {"match": {"title": "doris"}}},
			{"query": {"range": {"prio": {"gte": 10}}}}
		],
		"rank": {
			"rrf": {
				"rank_window_size": 10
			}
		},
		"post_filter": {"term": {"grp": "g1"}},
		"collapse": {"field": "grp"},
		"highlight": {"fields": {"title": {}}},
		"size": 5
	}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Opaque-Id", "trace-79\r\nEvil: 1\x00ok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("RRF post_filter+collapse+highlight failed: %d %s", rec.Code, rec.Body.String())
	}
	if gotOpaque := rec.Header().Get("X-Opaque-Id"); gotOpaque != "trace-79Evil: 1ok" || strings.ContainsAny(gotOpaque, "\r\n\x00") {
		t.Fatalf("expected sanitized echoed X-Opaque-Id, got %q", gotOpaque)
	}
	var rrfDoc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rrfDoc); err != nil {
		t.Fatalf("unmarshal RRF response: %v", err)
	}
	rrfHits := rrfDoc["hits"].(map[string]any)["hits"].([]any)
	if len(rrfHits) != 1 {
		t.Fatalf("expected 1 collapsed post-filtered RRF hit, got %v", rrfHits)
	}
	hit0 := rrfHits[0].(map[string]any)
	if hit0["_score"] != nil {
		t.Fatalf("expected RRF hit _score == nil, got %v", hit0["_score"])
	}
	if _, hasHL := hit0["highlight"]; !hasHL {
		t.Fatalf("expected RRF highlight on post-processed hit, got %v", hit0)
	}

	// 2. Linear retriever min_score is isolated from aggs (HTTP), while top-level req.MinScore filters aggs.
	code, linIsoDoc, raw := doR79HTTP(t, h, http.MethodPost, "/r79_ret/_search", `{
		"retriever": {
			"linear": {
				"retrievers": [
					{"retriever": {"standard": {"query": {"match": {"title": "doris"}}}}}
				],
				"min_score": 100.0
			}
		},
		"aggs": {"by_grp": {"terms": {"field": "grp"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("linear retriever min_score failed: %d %s", code, raw)
	}
	if linHits := linIsoDoc["hits"].(map[string]any)["hits"].([]any); len(linHits) != 0 {
		t.Fatalf("expected 0 hits for linear.min_score=100, got %v", linHits)
	}
	if isoBuckets := linIsoDoc["aggregations"].(map[string]any)["by_grp"].(map[string]any)["buckets"].([]any); len(isoBuckets) == 0 {
		t.Fatalf("expected linear.min_score to remain isolated from aggs, got %v", isoBuckets)
	}
	var topMinReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"retriever": {
			"linear": {
				"retrievers": [{"retriever": {"standard": {"query": {"match": {"title": "doris"}}}}}]
			}
		},
		"min_score": 100.0,
		"aggs": {"by_grp": {"terms": {"field": "grp"}}}
	}`), &topMinReq); err != nil {
		t.Fatalf("unmarshal linear req: %v", err)
	}
	linDoc, linSt, linET, linER := s.executeLinearRetrieverSearchR72(context.Background(), nil, "r79_ret", []string{"r79_ret"}, &topMinReq, time.Now())
	if linSt != http.StatusOK {
		t.Fatalf("executeLinearRetrieverSearchR72 top-level min_score failed: %d %s %s", linSt, linET, linER)
	}
	if linHits := linDoc["hits"].(map[string]any)["hits"].([]map[string]any); len(linHits) != 0 {
		t.Fatalf("expected 0 hits for top-level req.MinScore=100, got %v", linHits)
	}
	if buckets := linDoc["aggregations"].(map[string]any)["by_grp"].(map[string]any)["buckets"].([]map[string]any); len(buckets) != 0 {
		t.Fatalf("expected top-level req.MinScore=100 to filter linear retriever aggs too, got %v", buckets)
	}

	// 3. Concurrent _msearch ordering + max_concurrent_searches validation.
	if badCode, _, badRaw := doR79HTTP(t, h, http.MethodPost, "/r79_ret/_msearch?max_concurrent_searches=0", "{}\n{\"query\":{\"match_all\":{}}}\n", map[string]string{"Content-Type": "application/x-ndjson"}); badCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_concurrent_searches=0, got %d %s", badCode, badRaw)
	}
	msBody := strings.Join([]string{
		`{}`, `{"query":{"term":{"_id":"d3"}}}`,
		`{}`, `{"query":{"term":{"_id":"d1"}}}`,
		`{}`, `{"query":{"term":{"_id":"d2"}}}`,
		``,
	}, "\n")
	code, msDoc, raw := doR79HTTP(t, h, http.MethodPost, "/r79_ret/_msearch?max_concurrent_searches=2", msBody, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("concurrent _msearch failed: %d %s", code, raw)
	}
	resps := msDoc["responses"].([]any)
	wantIDs := []string{"d3", "d1", "d2"}
	if len(resps) != len(wantIDs) {
		t.Fatalf("expected %d responses, got %d", len(wantIDs), len(resps))
	}
	for i, wID := range wantIDs {
		gotHits := resps[i].(map[string]any)["hits"].(map[string]any)["hits"].([]any)
		if len(gotHits) != 1 || gotHits[0].(map[string]any)["_id"] != wID {
			t.Fatalf("msearch response[%d] want _id=%s, got %v", i, wID, gotHits)
		}
	}

	// 4. EQL predicate pushdown carries query filter to backend HitsSQL & preserves parity.
	mb.histMu.Lock()
	eqlBefore := len(mb.hitsSQLs)
	mb.histMu.Unlock()
	code, eqlDoc, raw := doR79HTTP(t, h, http.MethodPost, "/r79_ret/_eql/search", `{
		"query": "any where event.action == \"login\""
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("EQL search failed: %d %s", code, raw)
	}
	events := eqlDoc["hits"].(map[string]any)["events"].([]any)
	if len(events) != 2 {
		t.Fatalf("expected 2 EQL login events, got %v", events)
	}
	mb.histMu.Lock()
	var eqlSQL string
	if len(mb.hitsSQLs) > eqlBefore {
		eqlSQL = mb.hitsSQLs[eqlBefore]
	}
	mb.histMu.Unlock()
	if !strings.Contains(eqlSQL, "'login'") {
		t.Fatalf("expected EQL predicate 'login' pushed into Doris HitsSQL, got:\n%s", eqlSQL)
	}
	_ = esast.SearchRequest{}
}

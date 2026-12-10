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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newRound77PushdownTestServer(t *testing.T) (*Server, *MemoryBackend) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{
		AllowANNPushdown: true,
		VectorANNMode:    "hnsw",
		ES8Compat:        true,
	})
	return s, mb
}

func snapshotRound77HitsSQL(mb *MemoryBackend) []string {
	mb.histMu.Lock()
	defer mb.histMu.Unlock()
	return append([]string(nil), mb.hitsSQLs...)
}

func TestRound77_DormantRuntimeAndSingleIdxOffsetPushdown(t *testing.T) {
	t.Parallel()

	s, mb := newRound77PushdownTestServer(t)
	h := s.Handler()

	// Create index with a dormant mappings.runtime field and 4 docs.
	code, _, _ := doWireTestReq(t, h, http.MethodPut, "/r77_rt_idx", `{
		"mappings": {
			"runtime": {
				"rt_label": {"type": "keyword", "script": {"source": "emit(doc['cat'].value + '_rt')"}}
			},
			"properties": {
				"cat": {"type": "keyword"},
				"seq": {"type": "integer"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create index failed: %d", code)
	}
	for _, doc := range []struct {
		id, body string
	}{
		{"1", `{"cat":"a","seq":1}`},
		{"2", `{"cat":"a","seq":2}`},
		{"3", `{"cat":"a","seq":3}`},
		{"4", `{"cat":"b","seq":4}`},
	} {
		if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/r77_rt_idx/_doc/"+doc.id, doc.body, nil); c >= 300 {
			t.Fatalf("index doc %s failed: %d", doc.id, c)
		}
	}

	// 1. Search touching ONLY mapped fields pushes LIMIT 1 OFFSET 1 to SQL (does NOT fetch 10000 docs).
	before := len(snapshotRound77HitsSQL(mb))
	code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r77_rt_idx/_search", `{
		"from": 1,
		"size": 1,
		"query": {"term": {"cat": "a"}},
		"sort": [{"seq": "asc"}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("search failed: %d %v", code, resp)
	}
	hitsSQLs := snapshotRound77HitsSQL(mb)
	if len(hitsSQLs) <= before {
		t.Fatalf("expected recorded HitsSQL")
	}
	lastSQL := hitsSQLs[len(hitsSQLs)-1]
	if !strings.Contains(lastSQL, "LIMIT 1 OFFSET 1") {
		t.Fatalf("expected pushed single-index OFFSET with dormant runtime_mappings, got SQL:\n%s", lastSQL)
	}
	hitsArr := resp["hits"].(map[string]any)["hits"].([]any)
	if len(hitsArr) != 1 || hitsArr[0].(map[string]any)["_id"] != "2" {
		t.Fatalf("expected single doc _id=2 at offset 1, got %v", hitsArr)
	}

	// 2. Search referencing rt_label via fields triggers runtime evaluation cleanly.
	code, resp2, _ := doWireTestReq(t, h, http.MethodPost, "/r77_rt_idx/_search", `{
		"size": 1,
		"fields": ["rt_label"],
		"sort": [{"seq": "asc"}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("runtime search failed: %d %v", code, resp2)
	}
	h0 := resp2["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)
	flds := h0["fields"].(map[string]any)
	if flds["rt_label"].([]any)[0] != "a_rt" {
		t.Fatalf("expected evaluated rt_label=a_rt, got %v", flds)
	}
}

func TestRound77_RetrieverHybridMSearchPPLSQLPushdown(t *testing.T) {
	t.Parallel()

	// Verify RetrieverKNN lowers MinScore and MaxDistance.
	var retSearch esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"retriever": {
			"knn": {
				"field": "vec",
				"query_vector": [1, 2],
				"k": 3,
				"num_candidates": 10,
				"min_score": 0.5,
				"max_distance": 1.25
			}
		}
	}`), &retSearch); err != nil {
		t.Fatalf("unmarshal retriever: %v", err)
	}
	if len(retSearch.KNN) != 1 || retSearch.KNN[0].MinScore == nil || *retSearch.KNN[0].MinScore != 0.5 ||
		retSearch.KNN[0].MaxDistance == nil || *retSearch.KNN[0].MaxDistance != 1.25 {
		t.Fatalf("expected MinScore=0.5 & MaxDistance=1.25 preserved on lowered KNN, got %+v", retSearch.KNN)
	}

	s, _ := newRound77PushdownTestServer(t)
	h := s.Handler()

	if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/r77-idx-a", `{
		"mappings": {"properties": {
			"cat": {"type": "keyword"},
			"env": {"type": "keyword"},
			"a": {"type": "integer"},
			"b": {"type": "integer"},
			"vec": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "l2_norm"}
		}}
	}`, nil); c != http.StatusOK {
		t.Fatalf("create r77-idx-a failed: %d", c)
	}
	if sc := s.getOrCompileReadOnlySchema(context.Background(), "r77-idx-a"); sc != nil {
		sc.VectorANNActive = true
		sc.TableKeyModel = "duplicate"
	}
	docs := []string{
		`{"cat":"books","env":"prod-1","a":10,"b":3,"vec":[1.0,0.0]}`,
		`{"cat":"books","env":"prod-2","a":20,"b":5,"vec":[0.9,0.1]}`,
		`{"cat":"music","env":"dev-1","a":20,"b":2,"vec":[0.0,1.0]}`,
		`{"cat":"music","env":"","a":40,"b":1,"vec":[0.1,0.9]}`,
	}
	for i, body := range docs {
		id := string(rune('1' + i))
		if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/r77-idx-a/_doc/"+id, body, nil); c >= 300 {
			t.Fatalf("index %s failed: %d", id, c)
		}
	}

	// 1. OpenSearch hybrid with post_filter / sort / l2_norm & retriever.linear l2_norm
	code, respHyb, _ := doWireTestReq(t, h, http.MethodPost, "/r77-idx-a/_search", `{
		"size": 2,
		"post_filter": {"term": {"cat": "books"}},
		"sort": [{"a": "desc"}],
		"query": {
			"hybrid": {
				"queries": [
					{"match_all": {}},
					{"knn": {"vec": {"vector": [1.0, 0.0], "k": 4}}}
				]
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("hybrid query failed: %d %v", code, respHyb)
	}
	hybHits := respHyb["hits"].(map[string]any)["hits"].([]any)
	if len(hybHits) != 2 || hybHits[0].(map[string]any)["_id"] != "2" {
		t.Fatalf("expected 2 filtered/sorted hybrid hits starting with _id=2, got %v", hybHits)
	}

	code, respLin, _ := doWireTestReq(t, h, http.MethodPost, "/r77-idx-a/_search", `{
		"size": 2,
		"retriever": {
			"linear": {
				"retrievers": [
					{"retriever": {"standard": {"query": {"match_all": {}}}}, "weight": 0.6, "normalizer": "l2_norm"},
					{"retriever": {"knn": {"field": "vec", "query_vector": [1.0, 0.0], "k": 4, "num_candidates": 4}}, "weight": 0.4, "normalizer": "min_max"}
				]
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("linear retriever failed: %d %v", code, respLin)
	}
	linHits := respLin["hits"].(map[string]any)["hits"].([]any)
	if len(linHits) != 2 {
		t.Fatalf("expected 2 linear hits, got %v", linHits)
	}

	// neural_query_enricher walks retriever and sub_searches
	bm := map[string]any{
		"retriever": map[string]any{
			"standard": map[string]any{"query": map[string]any{"neural": map[string]any{"vec": map[string]any{"query_text": "hi"}}}},
		},
		"sub_searches": []any{
			map[string]any{"query": map[string]any{"neural_sparse": map[string]any{"sp": map[string]any{"query_text": "hi"}}}},
		},
	}
	enrichNeuralQueriesWithDefaultModelsR75(bm, map[string]any{"default_model_id": "m-default"})
	retMID := bm["retriever"].(map[string]any)["standard"].(map[string]any)["query"].(map[string]any)["neural"].(map[string]any)["vec"].(map[string]any)["model_id"]
	subMID := bm["sub_searches"].([]any)[0].(map[string]any)["query"].(map[string]any)["neural_sparse"].(map[string]any)["sp"].(map[string]any)["model_id"]
	if retMID != "m-default" || subMID != "m-default" {
		t.Fatalf("expected retriever & sub_searches model_id enriched, got ret=%v sub=%v", retMID, subMID)
	}

	// 2. _msearch header ignore_unavailable & expand_wildcards=none & allow_no_indices=false
	msearchBody := strings.Join([]string{
		`{"index":"missing-r77","ignore_unavailable":true}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r77-idx-*","expand_wildcards":"none","allow_no_indices":false}`,
		`{"query":{"match_all":{}}}`,
		"",
	}, "\n")
	code, msResp, _ := doWireTestReq(t, h, http.MethodPost, "/_msearch", msearchBody, nil)
	if code != http.StatusOK {
		t.Fatalf("_msearch failed: %d %v", code, msResp)
	}
	msItems := msResp["responses"].([]any)
	if len(msItems) != 2 {
		t.Fatalf("expected 2 _msearch responses, got %d", len(msItems))
	}
	if int(msItems[0].(map[string]any)["status"].(float64)) != http.StatusOK {
		t.Fatalf("expected ignore_unavailable:true item status 200, got %v", msItems[0])
	}
	if int(msItems[1].(map[string]any)["status"].(float64)) != http.StatusNotFound {
		t.Fatalf("expected expand_wildcards:none allow_no_indices:false item status 404, got %v", msItems[1])
	}

	// 3. SQL DISTINCT, STDDEV_POP, VAR_POP, PERCENTILE, RLIKE, subtraction a-b, hyphenated table
	for _, sqlQ := range []string{
		"SELECT DISTINCT cat FROM r77-idx-a ORDER BY cat ASC",
		"SELECT STDDEV_POP(a) AS s, VAR_POP(a) AS v, PERCENTILE(a, 50) AS p50 FROM r77-idx-a",
		"SELECT a-b AS diff FROM r77-idx-a WHERE env RLIKE '^prod.*' ORDER BY diff ASC",
	} {
		c, doc, raw := doWireTestReq(t, h, http.MethodPost, "/_sql?format=json", `{"query":`+mustJSONStrR77(t, sqlQ)+`}`, nil)
		if c != http.StatusOK {
			t.Fatalf("SQL %q failed (%d): %s", sqlQ, c, raw)
		}
		if len(doc["rows"].([]any)) == 0 {
			t.Fatalf("expected rows for SQL %q, got %v", sqlQ, doc)
		}
	}

	// 4. ES|QL KEEP/DROP before STATS & RLIKE; PPL DEDUP CONSECUTIVE/KEEPEMPTY + DESCRIBE/PARSE
	c, doc, raw := doWireTestReq(t, h, http.MethodPost, "/_query?format=json", `{
		"query": "FROM r77-idx-a | WHERE env RLIKE \"^prod.*\" | KEEP cat, a | DROP unknown_col | STATS tot = SUM(a) BY cat"
	}`, nil)
	if c != http.StatusOK || len(doc["values"].([]any)) != 1 {
		t.Fatalf("ES|QL KEEP/DROP before STATS failed (%d): %s", c, raw)
	}

	c, doc, raw = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{
		"query": "source=r77-idx-a | sort + a | dedup 1 env CONSECUTIVE=true KEEPEMPTY=true"
	}`, nil)
	if c != http.StatusOK || len(doc["datarows"].([]any)) == 0 {
		t.Fatalf("PPL DEDUP CONSECUTIVE/KEEPEMPTY failed (%d): %s", c, raw)
	}
	c, doc, raw = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{
		"query": "describe r77-idx-a"
	}`, nil)
	if c != http.StatusOK || len(doc["datarows"].([]any)) == 0 {
		t.Fatalf("PPL DESCRIBE failed (%d): %s", c, raw)
	}
	c, doc, raw = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{
		"query": "source=r77-idx-a | parse env \"(?<tier>[a-z]+)-(?<num>[0-9]+)\""
	}`, nil)
	if c != http.StatusOK || len(doc["datarows"].([]any)) == 0 {
		t.Fatalf("PPL PARSE failed (%d): %s", c, raw)
	}
}

func mustJSONStrR77(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(%q): %v", s, err)
	}
	return string(b)
}

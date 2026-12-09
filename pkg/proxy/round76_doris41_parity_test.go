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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func seedRound76ParityIndex(t *testing.T, h http.Handler, idx string) {
	t.Helper()
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/"+idx, `{
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"title":      {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"body":       {"type": "text"},
				"secret":     {"type": "keyword"},
				"env":        {"type": "keyword"},
				"note":       {"type": "keyword"},
				"score":      {"type": "integer"},
				"active":     {"type": "boolean"},
				"vec":        {"type": "dense_vector", "dims": 2, "similarity": "l2_norm"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create %s failed: %d %v", idx, code, doc)
	}
	bulk := strings.Join([]string{
		`{"index":{"_index":"` + idx + `","_id":"1"}}`,
		`{"@timestamp":"2026-02-01T08:15:00Z","title":"Apache Doris Hybrid Search","body":"vector rerank pipeline doris search","secret":"s1","env":"prod","note":"n1","score":100,"active":true,"vec":[1.0,0.0]}`,
		`{"index":{"_index":"` + idx + `","_id":"2"}}`,
		`{"@timestamp":"2026-02-01T08:45:00Z","title":"Apache Doris SQL Pushdown","body":"esql pushdown query engine doris","secret":"s2","env":"prod","note":"n2","score":80,"active":true,"vec":[0.9,0.2]}`,
		`{"index":{"_index":"` + idx + `","_id":"3"}}`,
		`{"@timestamp":"2026-02-01T09:10:00Z","title":"Excluded Staging Doc","body":"unrelated staging note","secret":"s3","env":"stage","score":40,"active":false,"vec":[0.0,1.0]}`,
		`{"index":{"_index":"` + idx + `","_id":"4"}}`,
		`{"@timestamp":"2026-02-01T09:40:00Z","title":"Pinned Catalog Item","body":"pinned promotional item","secret":"s4","env":"stage","note":"n4","score":20,"active":true,"vec":[0.2,0.9]}`,
	}, "\n") + "\n"
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("bulk %s failed: %d %v", idx, code, doc)
	}
}

func TestRound76_Parity_ESQLAndSQLPushdownEdgeCases(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound76ParityIndex(t, h, "r76_push")

	// 1. ES|QL pushdown planner unit edge cases: KEEP/DROP sort guard, NOT IN, IS NULL, _score blocking STATS pushdown.
	summary := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{
			"@timestamp":    "date",
			"title":         "text",
			"title.keyword": "keyword",
			"env":           "keyword",
			"note":          "keyword",
			"score":         "integer",
			"active":        "boolean",
		},
	}

	dropSortPlan := buildESQLSearchPushdownR72(
		[]string{"FROM r76_push", "DROP score", "SORT score DESC"},
		map[string]any{},
		0,
		summary,
		nil,
	)
	if len(dropSortPlan.sort) != 0 {
		t.Fatalf("expected DROP score before SORT score to block sort pushdown, got %#v", dropSortPlan.sort)
	}

	keepSortPlan := buildESQLSearchPushdownR72(
		[]string{"FROM r76_push", "KEEP env, score", "SORT score DESC", "LIMIT 3"},
		map[string]any{},
		0,
		summary,
		nil,
	)
	if len(keepSortPlan.sort) != 1 || keepSortPlan.size != 3 {
		t.Fatalf("expected KEEP preserving score to allow SORT+LIMIT pushdown, got sort=%#v size=%d", keepSortPlan.sort, keepSortPlan.size)
	}

	notInPlan := buildESQLSearchPushdownR72(
		[]string{"FROM r76_push", `WHERE NOT (env IN ("stage")) AND note IS NOT NULL AND env LIKE "pr%"`},
		map[string]any{},
		0,
		summary,
		nil,
	)
	if !notInPlan.pushedWhereStages[1] {
		t.Fatalf("expected NOT IN + IS NOT NULL + LIKE on keyword to push down: %#v", notInPlan)
	}

	statsScorePlan := buildESQLStatsPushdownR73(
		[]string{"FROM r76_push METADATA _score", "STATS avg_sc = AVG(_score) BY env"},
		map[string]any{},
		0,
		summary,
		[]string{"_score"},
	)
	if statsScorePlan.ok {
		t.Fatalf("expected STATS referencing _score not to push down")
	}

	// 2. End-to-end ES|QL NOT IN + IS NOT NULL + SORT + LIMIT.
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r76_push | WHERE NOT (env IN (\"stage\")) AND note IS NOT NULL | SORT score DESC | KEEP env, score | LIMIT 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL NOT IN + IS NOT NULL failed: %d %v", code, doc)
	}
	vals, _ := doc["values"].([]any)
	if len(vals) != 2 || int(vals[0].([]any)[1].(float64)) != 100 || int(vals[1].([]any)[1].(float64)) != 80 {
		t.Fatalf("unexpected ES|QL rows: %v", vals)
	}

	// 3. SQL BETWEEN + IS NOT NULL + GROUP BY DATE_TRUNC + /_sql/translate + params.
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT DATE_TRUNC('hour', @timestamp) AS hr, COUNT(*) AS cnt, MAX(score) AS mx FROM r76_push WHERE score BETWEEN ? AND ? AND note IS NOT NULL GROUP BY DATE_TRUNC('hour', @timestamp) ORDER BY hr ASC",
		"params": [20, 100]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL BETWEEN + GROUP BY DATE_TRUNC failed: %d %v", code, doc)
	}
	rows, _ := doc["rows"].([]any)
	if len(rows) != 2 || int(rows[0].([]any)[1].(float64)) != 2 || int(rows[0].([]any)[2].(float64)) != 100 {
		t.Fatalf("unexpected SQL DATE_TRUNC grouped rows: %v", rows)
	}

	code, trDoc, _ := doWireTestReq(t, h, http.MethodPost, "/_sql/translate", `{
		"query": "SELECT _id, score FROM r76_push WHERE env = 'prod' AND note IS NOT NULL AND MATCH(title, 'Hybrid') ORDER BY score DESC LIMIT 5"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("/_sql/translate failed: %d %v", code, trDoc)
	}
	trJSON, _ := json.Marshal(trDoc)
	if !strings.Contains(string(trJSON), `"match"`) || !strings.Contains(string(trJSON), `"exists"`) {
		t.Fatalf("expected match and exists in /_sql/translate DSL: %s", trJSON)
	}
}

func TestRound76_Parity_TextSimilarityReranker_SourceRefilterAndMinScore(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound76ParityIndex(t, h, "r76_rerank")

	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_inference/rerank/r76-rerank", `{
		"service": "test_reranking_service",
		"service_settings": {}
	}`, nil); code != http.StatusOK {
		t.Fatalf("create rerank inference endpoint failed: %d %v", code, doc)
	}
	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_inference/text_embedding/r76-emb-only", `{
		"service": "test_service",
		"service_settings": {"dimensions": 2}
	}`, nil); code != http.StatusOK {
		t.Fatalf("create text_embedding inference endpoint failed: %d %v", code, doc)
	}

	// 1. _source filtering strips internal rerank field (body) and excluded field (secret) while preserving title.
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/r76_rerank/_search", `{
		"_source": {"includes": ["title", "env"], "excludes": ["secret"]},
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "body",
				"inference_id": "r76-rerank",
				"inference_text": "vector rerank pipeline doris search",
				"rank_window_size": 10
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("text_similarity_reranker _source filter failed: %d %v", code, doc)
	}
	hitsEnv := doc["hits"].(map[string]any)
	hits := hitsEnv["hits"].([]any)
	if len(hits) != 4 || hits[0].(map[string]any)["_id"] != "1" {
		t.Fatalf("expected doc 1 ranked top across 4 hits, got %v", hits)
	}
	topSrc := hits[0].(map[string]any)["_source"].(map[string]any)
	if _, hasBody := topSrc["body"]; hasBody {
		t.Fatalf("expected rerank field body stripped by _source.includes filter, got %v", topSrc)
	}
	if _, hasSecret := topSrc["secret"]; hasSecret {
		t.Fatalf("expected secret excluded from _source, got %v", topSrc)
	}
	if topSrc["title"] == nil || topSrc["env"] != "prod" {
		t.Fatalf("expected title and env preserved in _source, got %v", topSrc)
	}

	// 2. _source: false suppresses _source on returned hits.
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r76_rerank/_search", `{
		"_source": false,
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "body",
				"inference_id": "r76-rerank",
				"inference_text": "vector rerank doris"
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("text_similarity_reranker _source=false failed: %d %v", code, doc)
	}
	for _, hAny := range doc["hits"].(map[string]any)["hits"].([]any) {
		if _, hasSrc := hAny.(map[string]any)["_source"]; hasSrc {
			t.Fatalf("expected no _source when _source=false, got %v", hAny)
		}
	}

	// 3. min_score recalculation updates hits.total.value and max_score; high min_score yields max_score=null.
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r76_rerank/_search", `{
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "body",
				"inference_id": "r76-rerank",
				"inference_text": "vector rerank pipeline",
				"min_score": 0.5
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("text_similarity_reranker min_score=0.5 failed: %d %v", code, doc)
	}
	msHitsEnv := doc["hits"].(map[string]any)
	msHits := msHitsEnv["hits"].([]any)
	totVal := int(msHitsEnv["total"].(map[string]any)["value"].(float64))
	if len(msHits) != 1 || totVal != 1 || msHitsEnv["max_score"] == nil {
		t.Fatalf("expected min_score=0.5 to leave 1 hit and update total.value=1, got total=%d hits=%v max_score=%v", totVal, msHits, msHitsEnv["max_score"])
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r76_rerank/_search", `{
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "body",
				"inference_id": "r76-rerank",
				"inference_text": "vector rerank pipeline",
				"min_score": 1.5
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("text_similarity_reranker high min_score failed: %d %v", code, doc)
	}
	emptyEnv := doc["hits"].(map[string]any)
	if int(emptyEnv["total"].(map[string]any)["value"].(float64)) != 0 || emptyEnv["max_score"] != nil {
		t.Fatalf("expected 0 hits and nil max_score for min_score=1.5, got %v", emptyEnv)
	}

	// 4. Error contracts: rank_window_size > 10000 -> 400, non-rerank endpoint -> 400, missing endpoint -> 404.
	if c, _, _ := doWireTestReq(t, h, http.MethodPost, "/r76_rerank/_search", `{
		"retriever": {"text_similarity_reranker": {"retriever": {"standard": {"query": {"match_all": {}}}}, "field": "body", "inference_id": "r76-rerank", "inference_text": "doris", "rank_window_size": 10001}}
	}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 for rank_window_size > 10000, got %d", c)
	}
	if c, _, _ := doWireTestReq(t, h, http.MethodPost, "/r76_rerank/_search", `{
		"retriever": {"text_similarity_reranker": {"retriever": {"standard": {"query": {"match_all": {}}}}, "field": "body", "inference_id": "r76-emb-only", "inference_text": "doris"}}
	}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-rerank endpoint, got %d", c)
	}
	if c, _, _ := doWireTestReq(t, h, http.MethodPost, "/r76_rerank/_search", `{
		"retriever": {"text_similarity_reranker": {"retriever": {"standard": {"query": {"match_all": {}}}}, "field": "body", "inference_id": "missing-ep", "inference_text": "doris"}}
	}`, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 for missing rerank endpoint, got %d", c)
	}
}

func TestRound76_Parity_RRF_Linear_And_Rule_Retrievers(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound76ParityIndex(t, h, "r76_ret")

	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_query_rules/r76_rules", `{
		"rules": [
			{"rule_id": "pin_promo", "type": "pinned", "criteria": [{"type": "exact", "metadata": "q", "values": ["doris"]}], "actions": {"ids": ["4"]}},
			{"rule_id": "excl_stage", "type": "exclude", "criteria": [{"type": "exact", "metadata": "q", "values": ["doris"]}], "actions": {"ids": ["3"]}}
		]
	}`, nil)
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("create query ruleset failed: %d %v", code, doc)
	}

	// 1. Direct Rule retriever: pins doc 4 at position 0 and excludes doc 3.
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r76_ret/_search", `{
		"retriever": {
			"rule": {
				"ruleset_ids": ["r76_rules"],
				"match_criteria": {"q": "doris"},
				"retriever": {"standard": {"query": {"match_all": {}}}}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("rule retriever failed: %d %v", code, doc)
	}
	ruleHits := doc["hits"].(map[string]any)["hits"].([]any)
	if len(ruleHits) != 3 || ruleHits[0].(map[string]any)["_id"] != "4" {
		t.Fatalf("expected doc 4 pinned first and doc 3 excluded (3 total hits), got %v", ruleHits)
	}
	for _, hAny := range ruleHits {
		if hAny.(map[string]any)["_id"] == "3" {
			t.Fatalf("doc 3 should have been excluded by rule retriever: %v", ruleHits)
		}
	}

	// 2. Linear retriever with min_max normalizer, weights, and min_score threshold.
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r76_ret/_search", `{
		"retriever": {
			"linear": {
				"retrievers": [
					{"retriever": {"standard": {"query": {"term": {"_id": "1"}}}}, "weight": 2.0, "normalizer": "min_max"},
					{"retriever": {"standard": {"query": {"match": {"body": "doris"}}}}, "weight": 1.0, "normalizer": "min_max"}
				],
				"rank_window_size": 10,
				"min_score": 0.5
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("linear retriever failed: %d %v", code, doc)
	}
	linHits := doc["hits"].(map[string]any)["hits"].([]any)
	if len(linHits) == 0 || linHits[0].(map[string]any)["_id"] != "1" {
		t.Fatalf("expected doc 1 top in linear retriever, got %v", linHits)
	}

	// 3. RRF retriever with rank_constant, explain=true, and nested Rule+Linear sub-retrievers: _rank set & _score=null.
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r76_ret/_search", `{
		"explain": true,
		"size": 3,
		"retriever": {
			"rrf": {
				"retrievers": [
					{"rule": {"ruleset_id": "r76_rules", "match_criteria": {"q": "doris"}, "retriever": {"standard": {"query": {"match_all": {}}}}}},
					{"linear": {"retrievers": [{"retriever": {"standard": {"query": {"match": {"body": "doris"}}}}, "weight": 1.0}]}}
				],
				"rank_window_size": 10,
				"rank_constant": 60
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("rrf retriever failed: %d %v", code, doc)
	}
	rrfHits := doc["hits"].(map[string]any)["hits"].([]any)
	if len(rrfHits) == 0 {
		t.Fatalf("expected non-empty RRF hits")
	}
	firstRRF := rrfHits[0].(map[string]any)
	if firstRRF["_rank"] == nil || firstRRF["_score"] != nil || firstRRF["_explanation"] == nil {
		t.Fatalf("expected _rank & _explanation set and _score=null on RRF explain hit, got %v", firstRRF)
	}

	// rank_window_size < size must return 400.
	if c, _, _ := doWireTestReq(t, h, http.MethodPost, "/r76_ret/_search", `{
		"size": 10,
		"retriever": {
			"rrf": {
				"retrievers": [{"standard": {"query": {"match_all": {}}}}],
				"rank_window_size": 5
			}
		}
	}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 when rrf rank_window_size < size, got %d", c)
	}
}

func TestRound76_Parity_SemanticText_IndexingAndQueryRewriting(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()

	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_inference/text_embedding/r76-sem-dense", `{
		"service": "test_service",
		"service_settings": {"dimensions": 2}
	}`, nil); code != http.StatusOK {
		t.Fatalf("create text_embedding endpoint failed: %d %v", code, doc)
	}
	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_inference/sparse_embedding/r76-sem-sparse", `{
		"service": "test_service",
		"service_settings": {}
	}`, nil); code != http.StatusOK {
		t.Fatalf("create sparse_embedding endpoint failed: %d %v", code, doc)
	}

	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/r76_sem", `{
		"mappings": {
			"properties": {
				"title":      {"type": "text"},
				"sem_dense":  {"type": "semantic_text", "inference_id": "r76-sem-dense"},
				"sem_sparse": {"type": "semantic_text", "inference_id": "r76-sem-sparse"}
			}
		}
	}`, nil); code != http.StatusOK {
		t.Fatalf("create semantic index failed: %d %v", code, doc)
	}

	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/r76_sem/_doc/1?refresh=true", `{
		"title": "Doris Semantic",
		"sem_dense": "Apache Doris supports dense vector ANN search",
		"sem_sparse": "Apache Doris supports sparse vector retrieval"
	}`, nil); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index semantic doc failed: %d %v", code, doc)
	}

	// 1. Verify model_settings locked in mapping and embeddings generated in stored _source.
	code, mapDoc, _ := doWireTestReq(t, h, http.MethodGet, "/r76_sem/_mapping", ``, nil)
	if code != http.StatusOK {
		t.Fatalf("get mapping failed: %d %v", code, mapDoc)
	}
	mapJSON, _ := json.Marshal(mapDoc)
	if !strings.Contains(string(mapJSON), `"model_settings"`) {
		t.Fatalf("expected locked model_settings in semantic_text mapping, got %s", mapJSON)
	}

	code, getDoc, _ := doWireTestReq(t, h, http.MethodGet, "/r76_sem/_doc/1", ``, nil)
	if code != http.StatusOK {
		t.Fatalf("get doc failed: %d %v", code, getDoc)
	}
	srcStr, _ := json.Marshal(getDoc["_source"])
	if !strings.Contains(string(srcStr), `"chunks"`) || !strings.Contains(string(srcStr), `"embeddings"`) {
		t.Fatalf("expected semantic_text inference chunks/embeddings in _source, got %s", srcStr)
	}

	// 2. Direct rewrite checks via preprocessSemanticQueriesR69:
	// dense -> nested + knn preserving boost & _name; sparse -> nested + sparse_vector; unknown -> match_none.
	denseReq := httptest.NewRequest(http.MethodPost, "/r76_sem/_search", nil)
	denseRec := httptest.NewRecorder()
	denseOut, okDense := s.preprocessSemanticQueriesR69(denseRec, denseReq, "r76_sem", []byte(`{
		"query": {"semantic": {"field": "sem_dense", "query": "vector search", "boost": 2.5, "_name": "sem_q"}}
	}`))
	if !okDense {
		t.Fatalf("expected ok on dense semantic rewrite, status=%d body=%s", denseRec.Code, denseRec.Body.String())
	}
	if !strings.Contains(string(denseOut), `"nested"`) || !strings.Contains(string(denseOut), `"knn"`) ||
		!strings.Contains(string(denseOut), `"_name":"sem_q"`) || !strings.Contains(string(denseOut), `"boost":2.5`) {
		t.Fatalf("expected nested+knn+boost+_name in rewritten dense semantic query: %s", denseOut)
	}

	sparseReq := httptest.NewRequest(http.MethodPost, "/r76_sem/_search", nil)
	sparseRec := httptest.NewRecorder()
	sparseOut, okSparse := s.preprocessSemanticQueriesR69(sparseRec, sparseReq, "r76_sem", []byte(`{
		"query": {"semantic": {"field": "sem_sparse", "query": "sparse retrieval", "boost": 1.5, "_name": "sp_q"}}
	}`))
	if !okSparse {
		t.Fatalf("expected ok on sparse semantic rewrite, status=%d body=%s", sparseRec.Code, sparseRec.Body.String())
	}
	if !strings.Contains(string(sparseOut), `"nested"`) || !strings.Contains(string(sparseOut), `"sparse_vector"`) ||
		!strings.Contains(string(sparseOut), `"_name":"sp_q"`) {
		t.Fatalf("expected nested+sparse_vector+_name in rewritten sparse semantic query: %s", sparseOut)
	}

	unknownReq := httptest.NewRequest(http.MethodPost, "/r76_sem/_search", nil)
	unknownRec := httptest.NewRecorder()
	unknownOut, okUnknown := s.preprocessSemanticQueriesR69(unknownRec, unknownReq, "r76_sem", []byte(`{
		"query": {"semantic": {"field": "unknown_sem", "query": "anything"}}
	}`))
	if !okUnknown || !strings.Contains(string(unknownOut), `"match_none"`) {
		t.Fatalf("expected unknown semantic field to rewrite to match_none, ok=%v out=%s", okUnknown, unknownOut)
	}

	// 3. End-to-end HTTP /_search on dense & sparse semantic_text + 400 on non-semantic field.
	if c, res, _ := doWireTestReq(t, h, http.MethodPost, "/r76_sem/_search", `{
		"query": {"semantic": {"field": "sem_dense", "query": "vector ANN search"}}
	}`, nil); c != http.StatusOK || len(res["hits"].(map[string]any)["hits"].([]any)) != 1 {
		t.Fatalf("expected 200 with 1 hit for dense semantic search, got %d %v", c, res)
	}
	if c, res, _ := doWireTestReq(t, h, http.MethodPost, "/r76_sem/_search", `{
		"query": {"semantic": {"field": "sem_sparse", "query": "sparse vector retrieval"}}
	}`, nil); c != http.StatusOK || len(res["hits"].(map[string]any)["hits"].([]any)) != 1 {
		t.Fatalf("expected 200 with 1 hit for sparse semantic search, got %d %v", c, res)
	}
	if c, _, _ := doWireTestReq(t, h, http.MethodPost, "/r76_sem/_search", `{
		"query": {"semantic": {"field": "title", "query": "doris"}}
	}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 for semantic query on non-semantic field, got %d", c)
	}
}

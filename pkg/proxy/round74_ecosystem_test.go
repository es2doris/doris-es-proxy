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
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doWireRawReqR74(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func seedRound74EcosystemIndex(t *testing.T, h http.Handler, idx string) {
	t.Helper()
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/"+idx, `{
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"title":      {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"category":   {"type": "keyword"},
				"note":       {"type": "keyword"},
				"price":      {"type": "integer"},
				"vec":        {"type": "dense_vector", "dims": 2},
				"sparse_vec": {"type": "sparse_vector"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create %s failed: %d %v", idx, code, doc)
	}
	bulk := strings.Join([]string{
		`{"index":{"_index":"` + idx + `","_id":"1"}}`,
		`{"@timestamp":"2026-01-15T10:05:00Z","title":"alpha search","category":"books","note":"quote \"hi\", comma","price":12,"vec":[1.0,0.0],"sparse_vec":{"doris":2.5,"search":1.2}}`,
		`{"index":{"_index":"` + idx + `","_id":"2"}}`,
		`{"@timestamp":"2026-01-15T10:45:00Z","title":"beta analytics","category":"books","note":"plain","price":18,"vec":[0.9,0.2],"sparse_vec":{"doris":1.8,"analytics":2.0}}`,
		`{"index":{"_index":"` + idx + `","_id":"3"}}`,
		`{"@timestamp":"2026-02-01T11:10:00Z","title":"gamma storage","category":"hardware","note":"edge","price":25,"vec":[0.0,1.0],"sparse_vec":{"storage":2.1}}`,
		`{"index":{"_index":"` + idx + `","_id":"4"}}`,
		`{"@timestamp":"2026-02-01T12:15:00Z","title":"delta cloud","category":"hardware","note":"fast","price":29,"vec":[0.1,0.9],"sparse_vec":{"cloud":1.9}}`,
		"",
	}, "\n")
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("seed %s bulk failed: %d %v", idx, code, doc)
	}
}

func TestRound74_ClusterA_Neural_Sparse_And_MSearch(t *testing.T) {
	t.Parallel()
	srv, h := newRound61AdminTestServer(t, "8.15.5")
	srv.SetESDistribution("opensearch")
	srv.SetTargetESVersion("2.15.0")

	seedRound74EcosystemIndex(t, h, "r74_neural_idx")

	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_inference/text_embedding/r74-dense",
		`{"service":"test_service","service_settings":{"dimensions":2}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT dense inference failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_inference/sparse_embedding/r74-sparse",
		`{"service":"elser","service_settings":{"num_allocations":1}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT sparse inference failed: %d %v", code, doc)
	}

	// 1. OpenSearch neural query with query_text + model_id -> executes dense vector similarity instead of empty query
	code, res, _ := doWireTestReq(t, h, http.MethodPost, "/r74_neural_idx/_search", `{
		"query": {
			"neural": {
				"vec": {
					"query_text": "apache doris search",
					"model_id": "r74-dense",
					"k": 2
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("neural search failed: %d %v", code, res)
	}
	hitsObj, _ := res["hits"].(map[string]any)
	hitsArr, _ := hitsObj["hits"].([]any)
	if len(hitsArr) == 0 {
		t.Fatalf("expected non-empty neural hits, got %v", res)
	}

	// 2. OpenSearch neural_sparse query unwrapping single field
	code, res, _ = doWireTestReq(t, h, http.MethodPost, "/r74_neural_idx/_search", `{
		"query": {
			"neural_sparse": {
				"sparse_vec": {
					"query_text": "doris search",
					"model_id": "r74-sparse"
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("neural_sparse search failed: %d %v", code, res)
	}
	hitsObj, _ = res["hits"].(map[string]any)
	hitsArr, _ = hitsObj["hits"].([]any)
	if len(hitsArr) == 0 {
		t.Fatalf("expected non-empty neural_sparse hits, got %v", res)
	}

	// 3. _msearch applies neural preprocessing and search pipeline request/response processors
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/r74-pipe", `{
		"request_processors": [{"filter_query": {"tag": "r74", "query": {"term": {"category": "books"}}}}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT search pipeline failed: %d %v", code, doc)
	}
	msearchBody := strings.Join([]string{
		`{"index":"r74_neural_idx","search_pipeline":"r74-pipe"}`,
		`{"query":{"neural":{"vec":{"query_text":"search engine","model_id":"r74-dense","k":4}}}}`,
		`{"index":"r74_neural_idx"}`,
		`{"query":{"neural_sparse":{"sparse_vec":{"query_text":"doris search","model_id":"r74-sparse"}}}}`,
		"",
	}, "\n")
	code, res, _ = doWireTestReq(t, h, http.MethodPost, "/_msearch", msearchBody, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("_msearch failed: %d %v", code, res)
	}
	resps, _ := res["responses"].([]any)
	if len(resps) != 2 {
		t.Fatalf("expected 2 _msearch responses, got %v", res)
	}
	item0, _ := resps[0].(map[string]any)
	h0, _ := item0["hits"].(map[string]any)
	l0, _ := h0["hits"].([]any)
	if len(l0) == 0 || len(l0) > 2 {
		t.Fatalf("expected filtered pipeline books subset (1..2 hits), got %d (%v)", len(l0), item0)
	}
}

func TestRound74_ClusterB_Retrievers_Hybrid_And_Rankers(t *testing.T) {
	t.Parallel()
	srv, h := newRound61AdminTestServer(t, "8.15.5")
	seedRound74EcosystemIndex(t, h, "r74_ret_idx")

	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_query_rules/r74-rules", `{
		"rules": [
			{"rule_id": "pin-4", "type": "pinned", "criteria": [{"type": "exact", "metadata": "q", "values": ["cloud"]}], "actions": {"ids": ["4"]}}
		]
	}`, nil)
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("PUT query rules failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_inference/rerank/r74-rerank",
		`{"service":"test_reranking_service","service_settings":{}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT rerank inference failed: %d %v", code, doc)
	}

	// 1. retriever.rule wrapping linear (preserves inner linear & matches rule pin)
	code, res, _ := doWireTestReq(t, h, http.MethodPost, "/r74_ret_idx/_search", `{
		"retriever": {
			"rule": {
				"ruleset_ids": ["r74-rules"],
				"match_criteria": {"q": "cloud"},
				"retriever": {
					"linear": {
						"retrievers": [
							{"retriever": {"standard": {"query": {"term": {"category": "books"}}}}, "weight": 0.4, "normalizer": "minmax"},
							{"retriever": {"knn": {"field": "vec", "query_vector": [1.0, 0.0], "k": 2}}, "weight": 0.6}
						]
					}
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("rule wrapping linear failed: %d %v", code, res)
	}
	hitsArr, _ := res["hits"].(map[string]any)["hits"].([]any)
	if len(hitsArr) < 2 || hitsArr[0].(map[string]any)["_id"] != "4" {
		t.Fatalf("expected doc 4 pinned first + linear results, got %v", hitsArr)
	}

	// 2. nested linear inside rrf & text_similarity_reranker wrapping linear with rank_window_size < 100
	code, res, _ = doWireTestReq(t, h, http.MethodPost, "/r74_ret_idx/_search", `{
		"retriever": {
			"text_similarity_reranker": {
				"inference_id": "r74-rerank",
				"field": "title",
				"inference_text": "alpha",
				"rank_window_size": 3,
				"retriever": {
					"rrf": {
						"rank_window_size": 10,
						"retrievers": [
							{
								"linear": {
									"retrievers": [
										{"retriever": {"standard": {"query": {"term": {"category": "books"}}}}, "weight": 0.7, "normalizer": "none"},
										{"retriever": {"knn": {"field": "vec", "query_vector": [1.0, 0.0], "k": 2}}, "weight": 0.3, "normalizer": "none"}
									]
								}
							}
						]
					}
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("tsr wrapping rrf(linear) with rank_window_size=3 failed: %d %v", code, res)
	}
	hitsArr, _ = res["hits"].(map[string]any)["hits"].([]any)
	if len(hitsArr) == 0 {
		t.Fatalf("expected non-empty tsr(rrf(linear)) hits, got %v", res)
	}

	// 3. hybrid query bool.should + min_score agg isolation + score-ranker-processor direct weights/rank_constant
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/r74-rrf", `{
		"phase_results_processors": [{
			"score-ranker-processor": {
				"combination": {"technique": "rrf", "rank_constant": 42, "weights": [0.8, 0.2]}
			}
		}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT score-ranker-processor pipeline failed: %d %v", code, doc)
	}
	code, res, _ = doWireTestReq(t, h, http.MethodPost, "/r74_ret_idx/_search?search_pipeline=r74-rrf", `{
		"min_score": 0.001,
		"query": {
			"bool": {
				"should": [
					{
						"hybrid": {
							"queries": [
								{"term": {"category": "books"}},
								{"range": {"price": {"gte": 25}}}
							]
						}
					}
				],
				"minimum_should_match": 1
			}
		},
		"aggs": {"total_docs": {"value_count": {"field": "category"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("hybrid bool.should + pipeline failed: %d %v", code, res)
	}
	hitsArr, _ = res["hits"].(map[string]any)["hits"].([]any)
	if len(hitsArr) == 0 {
		t.Fatalf("expected hybrid hits, got %v", res)
	}

	// 4. Transpiler non-extracted hybrid compiles OR instead of blind match_all
	var reqAst esast.SearchRequest
	pErr := json.Unmarshal([]byte(`{
		"query": {
			"hybrid": {
				"queries": [
					{"term": {"category": "books"}},
					{"range": {"price": {"gte": 25}}}
				]
			}
		}
	}`), &reqAst)
	if pErr != nil || reqAst.Query == nil {
		t.Fatalf("ParseSearchRequest failed: %v", pErr)
	}
	srv.mu.RLock()
	retSch := srv.indices["r74_ret_idx"]
	srv.mu.RUnlock()
	tr := transpiler.NewTranspiler(retSch, transpiler.TranspilerOptions{})
	cq := tr.CompileQuery(reqAst.Query, false, nil)
	if cq.WhereSQL == "" || cq.WhereSQL == "1=1" || !strings.Contains(cq.WhereSQL, "OR") {
		t.Fatalf("expected hybrid fallback SQL OR predicate without 1=1 match_all, got %q", cq.WhereSQL)
	}
}

func TestRound74_ClusterC_PPL_And_OpenSearch_Plugins(t *testing.T) {
	t.Parallel()
	srv, h := newRound61AdminTestServer(t, "8.15.5")
	srv.SetESDistribution("opensearch")
	srv.SetTargetESVersion("2.15.0")
	seedRound74EcosystemIndex(t, h, "r74_os_idx")
	code, _ := doWireRawReqR74(t, h, http.MethodPost, "/r74_os_idx/_doc/5?refresh=true", `{"category":"books","price":15}`, nil)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("seed tie-breaker failed: %d", code)
	}

	// 1. dashboardsinfo, _cat/plugins, _nodes/plugins
	code, res, _ := doWireTestReq(t, h, http.MethodGet, "/_plugins/_security/dashboardsinfo", "", nil)
	if code != http.StatusOK || res["multitenancy_enabled"] == nil {
		t.Fatalf("GET dashboardsinfo failed: %d %v", code, res)
	}
	code, rawCat := doWireRawReqR74(t, h, http.MethodGet, "/_cat/plugins?format=json", "", nil)
	if code != http.StatusOK || !strings.Contains(rawCat, "opensearch-security") {
		t.Fatalf("GET _cat/plugins failed: %d %s", code, rawCat)
	}
	code, nodesRes, _ := doWireTestReq(t, h, http.MethodGet, "/_nodes/plugins", "", nil)
	nodesMap, _ := nodesRes["nodes"].(map[string]any)
	if code != http.StatusOK || len(nodesMap) == 0 {
		t.Fatalf("GET _nodes/plugins failed: %d %v", code, nodesRes)
	}

	// 2. PPL stats ... as alias, dc(), dedup, top, rare
	for _, tc := range []struct {
		name string
		ppl  string
		want string
	}{
		{"stats_as_dc", `search source=r74_os_idx | stats dc(category) as cats, count() as total`, `"cats"`},
		{"dedup", `search source=r74_os_idx | dedup category`, `"books"`},
		{"top", `search source=r74_os_idx | top 1 category`, `"books"`},
		{"rare", `search source=r74_os_idx | rare 1 category`, `"hardware"`},
	} {
		code, raw := doWireRawReqR74(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":`+mustMarshalJSONR74(tc.ppl)+`}`, nil)
		if code != http.StatusOK || !strings.Contains(raw, tc.want) {
			t.Fatalf("PPL %s failed: %d %s", tc.name, code, raw)
		}
	}

	// 3. GET pipeline / ISM syncs catalog
	code, raw := doWireRawReqR74(t, h, http.MethodGet, "/_search/pipeline", "", nil)
	if code != http.StatusOK || !strings.Contains(raw, "{") {
		t.Fatalf("GET _search/pipeline failed: %d %s", code, raw)
	}
	code, raw = doWireRawReqR74(t, h, http.MethodGet, "/_plugins/_ism/policies", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET _plugins/_ism/policies failed: %d %s", code, raw)
	}
}

func TestRound74_ClusterD_SQL_ESQL_Pushdown_And_CSV(t *testing.T) {
	t.Parallel()
	srv, h := newRound61AdminTestServer(t, "8.15.5")
	seedRound74EcosystemIndex(t, h, "r74_sql_idx")

	// Seed a data stream entry for SHOW TABLES / DESCRIBE / SHOW COLUMNS LIKE
	srv.mu.Lock()
	srv.dataStreams["r74-logs-ds"] = map[string]any{
		"name":    "r74-logs-ds",
		"indices": []any{map[string]any{"index_name": "r74_sql_idx"}},
	}
	srv.mu.Unlock()

	// 1. DATE_TRUNC('1M') vs ('1m') and DATE_DIFF('M') case preservation
	vMonth, _ := evalESQLFuncRound57("DATE_TRUNC", []any{"1M", "2026-01-15T10:35:00.000Z"})
	vMin, _ := evalESQLFuncRound57("DATE_TRUNC", []any{"1m", "2026-01-15T10:35:45.000Z"})
	vDiffM, _ := evalESQLFuncRound57("DATE_DIFF", []any{"M", "2026-01-15T00:00:00Z", "2026-03-15T00:00:00Z"})
	if vMonth != "2026-01-01T00:00:00.000Z" || vMin != "2026-01-15T10:35:00.000Z" || vDiffM != int64(2) {
		t.Fatalf("DATE_TRUNC/DATE_DIFF case sensitivity mismatch: 1M=%v 1m=%v diffM=%v", vMonth, vMin, vDiffM)
	}

	// 2. .keyword pushdownFieldTypes on /_sql/translate & SQL OFFSET / HISTOGRAM / GROUP BY alias
	code, rawTr := doWireRawReqR74(t, h, http.MethodPost, "/_sql/translate", `{
		"query": "SELECT title, price FROM r74_sql_idx WHERE title = 'alpha search' ORDER BY title ASC LIMIT 2 OFFSET 1"
	}`, nil)
	var trRes map[string]any
	_ = json.Unmarshal([]byte(rawTr), &trRes)
	if code != http.StatusOK || !strings.Contains(rawTr, `"title.keyword"`) || trRes["from"] != float64(1) {
		t.Fatalf("_sql/translate .keyword / offset mismatch: %d %s", code, rawTr)
	}

	// 3. SQL HISTOGRAM + GROUP BY alias + OFFSET + FETCH FIRST
	code, rawSQL := doWireRawReqR74(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT HISTOGRAM(price, 10) AS pbucket, COUNT(*) AS cnt FROM r74_sql_idx GROUP BY pbucket ORDER BY pbucket ASC"
	}`, nil)
	if code != http.StatusOK || !strings.Contains(rawSQL, `"pbucket"`) || !strings.Contains(rawSQL, `10`) || !strings.Contains(rawSQL, `20`) {
		t.Fatalf("SQL HISTOGRAM + GROUP BY alias failed: %d %s", code, rawSQL)
	}
	code, rawOff := doWireRawReqR74(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT category, price FROM r74_sql_idx ORDER BY price ASC OFFSET 1 ROWS FETCH FIRST 2 ROWS ONLY"
	}`, nil)
	if code != http.StatusOK || (!strings.Contains(rawOff, `[ "books", 18 ]`) && !strings.Contains(rawOff, `["books",18]`)) {
		t.Fatalf("SQL OFFSET + FETCH FIRST failed: %d %s", code, rawOff)
	}

	// 4. ES|QL BUCKET pushdown (hourly date -> ISO-8601 + numeric)
	code, rawEsql := doWireRawReqR74(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r74_sql_idx | STATS cnt = COUNT(*) BY h = BUCKET(@timestamp, 1 hour) | SORT h ASC"
	}`, nil)
	if code != http.StatusOK || !strings.Contains(rawEsql, "2026-01-15T10:00:00.000Z") {
		t.Fatalf("ESQL BUCKET date ISO-8601 failed: %d %s", code, rawEsql)
	}
	code, rawEsqlNum := doWireRawReqR74(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r74_sql_idx | STATS cnt = COUNT(*) BY b = BUCKET(price, 10) | SORT b ASC"
	}`, nil)
	if code != http.StatusOK || !strings.Contains(rawEsqlNum, "10") || !strings.Contains(rawEsqlNum, "20") {
		t.Fatalf("ESQL BUCKET numeric failed: %d %s", code, rawEsqlNum)
	}

	// 5. DESCRIBE / SHOW COLUMNS LIKE / SHOW TABLES for data streams
	code, rawDesc := doWireRawReqR74(t, h, http.MethodPost, "/_sql", `{"query":"SHOW COLUMNS FROM \"r74-logs-ds\" LIKE 'cat%'"}`, nil)
	if code != http.StatusOK || !strings.Contains(rawDesc, `"category"`) || strings.Contains(rawDesc, `"price"`) {
		t.Fatalf("SHOW COLUMNS FROM data stream LIKE failed: %d %s", code, rawDesc)
	}
	code, rawTables := doWireRawReqR74(t, h, http.MethodPost, "/_sql", `{"query":"SHOW TABLES LIKE 'r74-logs%'"}`, nil)
	if code != http.StatusOK || !strings.Contains(rawTables, `"r74-logs-ds"`) {
		t.Fatalf("SHOW TABLES data stream failed: %d %s", code, rawTables)
	}

	// 6. RFC-4180 CSV escaping for commas & quotes
	code, rawCSV := doWireRawReqR74(t, h, http.MethodPost, "/_sql?format=csv", `{
		"query": "SELECT note FROM r74_sql_idx WHERE category = 'books' ORDER BY price ASC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL CSV failed: %d %s", code, rawCSV)
	}
	csvRows, csvErr := csv.NewReader(strings.NewReader(rawCSV)).ReadAll()
	if csvErr != nil || len(csvRows) != 3 || csvRows[1][0] != `quote "hi", comma` {
		t.Fatalf("expected RFC-4180 CSV roundtrip, err=%v rows=%#v raw=%q", csvErr, csvRows, rawCSV)
	}
}

func mustMarshalJSONR74(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

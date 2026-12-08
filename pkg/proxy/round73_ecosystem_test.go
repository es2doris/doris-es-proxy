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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
	"github.com/klauspost/compress/zstd"
)

func seedRound73EcosystemIndex(t *testing.T, h http.Handler, idx string) {
	t.Helper()
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/"+idx, `{
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"title":      {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"env":        {"type": "keyword"},
				"score":      {"type": "integer"},
				"active":     {"type": "boolean"},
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
		`{"@timestamp":"2026-12-01T10:00:00Z","title":"apache doris search engine","env":"prod","score":95,"active":true,"vec":[1.0,0.0],"sparse_vec":{"doris":2.5,"search":1.2}}`,
		`{"index":{"_index":"` + idx + `","_id":"2"}}`,
		`{"@timestamp":"2026-12-01T11:00:00Z","title":"doris fast analytics","env":"prod","score":80,"active":true,"vec":[0.8,0.6],"sparse_vec":{"doris":1.8,"analytics":2.0}}`,
		`{"index":{"_index":"` + idx + `","_id":"3"}}`,
		`{"@timestamp":"2026-12-01T12:00:00Z","title":"staging cluster notes","env":"stage","score":40,"active":false,"vec":[0.0,1.0],"sparse_vec":{"staging":1.5}}`,
		`{"index":{"_index":"` + idx + `","_id":"4"}}`,
		`{"@timestamp":"2026-12-01T13:00:00Z","title":"dev sandbox","env":"stage","score":10,"active":true,"vec":[0.1,0.9],"sparse_vec":{"sandbox":1.0}}`,
	}, "\n") + "\n"
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("bulk %s failed: %d %v", idx, code, doc)
	}
}

func TestRound73_ESQLStatsKeepTimestampDescribeShowFunctions(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound73EcosystemIndex(t, h, "r73_esql")

	// 1. @timestamp + KEEP before SORT/LIMIT pushdown
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r73_esql | KEEP title, @timestamp, env | SORT @timestamp DESC | LIMIT 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL KEEP+@timestamp SORT failed: %d %v", code, doc)
	}
	rows, _ := doc["values"].([]any)
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows from SORT @timestamp DESC | LIMIT 2, got %d (%v)", len(rows), doc)
	}

	// 2. STATS ... BY ... pushdown
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r73_esql | STATS cnt = COUNT(*), total_score = SUM(score), avg_score = AVG(score) BY env | SORT cnt DESC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL STATS BY failed: %d %v", code, doc)
	}
	cols, _ := doc["columns"].([]any)
	vals, _ := doc["values"].([]any)
	if len(cols) != 4 || len(vals) != 2 {
		t.Fatalf("unexpected ES|QL STATS result: cols=%v vals=%v", cols, vals)
	}

	// 3. TAB-separated METADATA and _score typed as double
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r73_esql\tMETADATA\t_id, _index, _score | WHERE env == \"prod\" | LIMIT 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL METADATA failed: %d %v", code, doc)
	}
	metaCols, _ := doc["columns"].([]any)
	foundDoubleScore := false
	for _, c := range metaCols {
		cm, _ := c.(map[string]any)
		if cm["name"] == "_score" && cm["type"] == "double" {
			foundDoubleScore = true
		}
	}
	if !foundDoubleScore {
		t.Fatalf("expected _score column typed as double in METADATA result: %v", metaCols)
	}

	// 4. SHOW FUNCTIONS & DESCRIBE
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{"query":"SHOW FUNCTIONS"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL SHOW FUNCTIONS failed: %d %v", code, doc)
	}
	if fnRows, _ := doc["values"].([]any); len(fnRows) == 0 {
		t.Fatalf("expected non-empty SHOW FUNCTIONS rows: %v", doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{"query":"DESCRIBE r73_esql"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL DESCRIBE failed: %d %v", code, doc)
	}
	if descRows, _ := doc["values"].([]any); len(descRows) < 4 {
		t.Fatalf("expected mapped columns from DESCRIBE r73_esql, got %v", descRows)
	}
}

func TestRound73_SQLGroupByPushdown(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound73EcosystemIndex(t, h, "r73_sql")

	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT env, COUNT(*) AS cnt, SUM(score) AS sum_score, AVG(score) AS avg_score FROM r73_sql GROUP BY env HAVING COUNT(*) >= 2 ORDER BY sum_score DESC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL GROUP BY failed: %d %v", code, doc)
	}
	rows, _ := doc["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("expected 2 grouped SQL rows, got %v", doc)
	}
	first, _ := rows[0].([]any)
	if len(first) < 4 || first[0] != "prod" {
		t.Fatalf("expected prod first when ordered by sum_score DESC, got %v", rows)
	}
}

func TestRound73_HybridLinearPipelineAndBoolHybrid(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound73EcosystemIndex(t, h, "r73_hyb")

	// Register search pipeline with normalization + score-ranker-processor RRF
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/hyb_harm", `{
		"phase_results_processors": [{
			"normalization-processor": {
				"normalization": {"technique": "min_max"},
				"combination": {"technique": "harmonic_mean", "parameters": {"weights": [0.7, 0.3]}}
			}
		}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT pipeline hyb_harm failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/hyb_rrf", `{
		"phase_results_processors": [{
			"score-ranker-processor": {
				"combination": {"technique": "rrf", "rank_constant": 40}
			}
		}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT pipeline hyb_rrf failed: %d %v", code, doc)
	}

	// Set index.search.default_pipeline and verify _none overrides it
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/r73_hyb/_settings", `{
		"index.search.default_pipeline": "hyb_harm"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT _settings default_pipeline failed: %d %v", code, doc)
	}

	// bool.must wrapping hybrid merges bool.filter onto hybrid subqueries & respects default pipeline
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_hyb/_search", `{
		"size": 5,
		"min_score": 0.01,
		"query": {
			"bool": {
				"must": [{
					"hybrid": {
						"pagination_depth": 10,
						"queries": [
							{"match": {"title": "doris"}},
							{"term": {"env": "prod"}}
						]
					}
				}],
				"filter": [{"term": {"active": true}}]
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("bool wrapping hybrid failed: %d %v", code, doc)
	}
	hitsObj, _ := doc["hits"].(map[string]any)
	hits, _ := hitsObj["hits"].([]any)
	if len(hits) != 2 {
		t.Fatalf("expected 2 prod/active hybrid hits, got %d (%v)", len(hits), doc)
	}

	// score-ranker-processor RRF + ?search_pipeline=hyb_rrf
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_hyb/_search?search_pipeline=hyb_rrf", `{
		"query": {
			"hybrid": {
				"queries": [
					{"match": {"title": "doris"}},
					{"knn": {"vec": {"vector": [1.0, 0.0], "k": 3}}}
				]
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("hybrid RRF search failed: %d %v", code, doc)
	}

	// ?search_pipeline=_none bypasses index.search.default_pipeline safely
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_hyb/_search?search_pipeline=_none", `{
		"query": {
			"hybrid": {
				"queries": [
					{"match": {"title": "doris"}},
					{"term": {"env": "prod"}}
				]
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("hybrid with ?search_pipeline=_none failed: %d %v", code, doc)
	}

	// pagination_depth violation -> 400
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_hyb/_search", `{
		"from": 4,
		"size": 5,
		"query": {
			"hybrid": {
				"pagination_depth": 6,
				"queries": [{"match": {"title": "doris"}}, {"term": {"env": "prod"}}]
			}
		}
	}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on hybrid pagination_depth violation, got %d %v", code, doc)
	}

	// normalizeSubScoresR72 zero/negative scores -> all zero without division blowup
	normZero := normalizeSubScoresR72([]float64{0, 0, 0}, "min_max")
	for i, v := range normZero {
		if v != 0 {
			t.Fatalf("expected zero norm for all-zero scores, idx=%d val=%v", i, v)
		}
	}
	for i, v := range normalizeSubScoresR72([]float64{-2, -2}, "min_max") {
		if v != 0 {
			t.Fatalf("expected zero norm for negative equal scores, idx=%d val=%v", i, v)
		}
	}

	// harmonic_mean / geometric_mean ignore absent sub-query clauses by renormalizing present weights
	hScore := combineHybridDocScoresWithPresenceR73([]float64{0.8, 0}, []bool{true, false}, []float64{0.5, 0.5}, "harmonic_mean", 60, []int{1, 0})
	gScore := combineHybridDocScoresWithPresenceR73([]float64{0.8, 0}, []bool{true, false}, []float64{0.5, 0.5}, "geometric_mean", 60, []int{1, 0})
	if hScore <= 0.79 || gScore <= 0.79 {
		t.Fatalf("expected renormalized present-only harmonic (%v) & geometric (%v) scores ~= 0.8", hScore, gScore)
	}

	// retriever.linear & retriever.rrf nesting retriever.linear
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_hyb/_search", `{
		"size": 2,
		"retriever": {
			"rrf": {
				"rank_window_size": 10,
				"retrievers": [
					{
						"linear": {
							"rank_window_size": 10,
							"retrievers": [
								{"retriever": {"standard": {"query": {"match": {"title": "doris"}}}}, "weight": 0.6, "normalizer": "minmax"},
								{"retriever": {"knn": {"field": "vec", "query_vector": [1.0, 0.0], "k": 3, "num_candidates": 4}}, "weight": 0.4, "normalizer": "none"}
							]
						}
					},
					{"standard": {"query": {"term": {"env": "prod"}}}}
				]
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("nested linear inside rrf failed: %d %v", code, doc)
	}
}

func TestRound73_NeuralKNN_PPL_Security_FilterPath_And_Zstd(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	seedRound73EcosystemIndex(t, s.Handler(), "r73_vec")

	// 1. OpenSearch knn keys + neural + neural_sparse
	h := s.Handler()
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/r73_vec/_search", `{
		"query": {
			"knn": {
				"vec": {
					"vector": [1.0, 0.0],
					"k": 2,
					"min_score": 0.1,
					"rescore": {"oversample_factor": 2.0},
					"method_parameters": {"ef_search": 16},
					"expand_nested_docs": false
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("OpenSearch knn extensions search failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_vec/_search", `{
		"query": {
			"neural_sparse": {
				"sparse_vec": {
					"query_tokens": {"doris": 2.0, "search": 1.0},
					"max_token_score": 1.5
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("neural_sparse search failed: %d %v", code, doc)
	}

	// 2. Token-aware PPL + explain endpoints + OpenSearch PIT delete & ?pit_id=
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("3.0.0")
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{
		"query": "search source=r73_vec env=\"prod\" | stats count() as cnt, avg(score) as avg_score by env | head 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PPL search+stats failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl/_explain", `{
		"query": "source=r73_vec | where score >= 40 | head 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PPL _explain failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_vec/_search/point_in_time?keep_alive=1m", "", nil)
	if code != http.StatusOK {
		t.Fatalf("OpenSearch PIT create failed: %d %v", code, doc)
	}
	pitID, _ := doc["pit_id"].(string)
	if pitID == "" {
		t.Fatalf("expected non-empty pit_id: %v", doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodDelete, "/_search/point_in_time", `{"pit_id":["`+pitID+`"]}`, nil)
	if code != http.StatusOK {
		t.Fatalf("OpenSearch PIT delete failed: %d %v", code, doc)
	}

	// 3. GET /?filter_path=
	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/?filter_path=cluster_name,version.number", "", nil)
	if code != http.StatusOK || doc["cluster_name"] == nil || doc["tagline"] != nil {
		t.Fatalf("GET /?filter_path= did not filter root handshake: %d %v", code, doc)
	}

	// 4. Content-Encoding: zstd decompression (valid + corrupt rejection)
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	defer func() { _ = enc.Close() }()
	zBody := enc.EncodeAll([]byte(`{"query":{"term":{"env":"prod"}}}`), nil)
	req := httptest.NewRequest(http.MethodPost, "/r73_vec/_search", bytes.NewReader(zBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "zstd")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("zstd _search failed: %d %s", rr.Code, rr.Body.String())
	}
	var zResp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &zResp); err != nil {
		t.Fatalf("decode zstd _search response: %v", err)
	}

	badReq := httptest.NewRequest(http.MethodPost, "/r73_vec/_search", strings.NewReader("not-valid-zstd"))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("Content-Encoding", "zstd")
	badRR := httptest.NewRecorder()
	h.ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for corrupt zstd body, got %d", badRR.Code)
	}

	// 5. Authenticated non-admin caller allowed on _opendistro/_plugins security auth/account/tenantinfo
	_, hSec := setupRound73DynamicRBACServer(t)
	for _, ep := range []string{
		"/_plugins/_security/authinfo",
		"/_plugins/_security/api/account",
		"/_plugins/_security/account",
		"/_plugins/_security/tenantinfo",
		"/_opendistro/_security/authinfo",
		"/_opendistro/_security/api/account",
	} {
		reqAuth := httptest.NewRequest(http.MethodGet, ep, nil)
		reqAuth.SetBasicAuth("nobody_priv", "nobody-password-123")
		rrAuth := httptest.NewRecorder()
		hSec.ServeHTTP(rrAuth, reqAuth)
		if rrAuth.Code != http.StatusOK {
			t.Fatalf("authenticated non-admin %s expected 200, got %d %s", ep, rrAuth.Code, rrAuth.Body.String())
		}
	}
}

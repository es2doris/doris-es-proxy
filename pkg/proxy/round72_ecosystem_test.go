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
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func seedRound72EcosystemIndex(t *testing.T, h http.Handler, idx string) {
	t.Helper()
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/"+idx, `{
		"mappings": {
			"properties": {
				"title":  {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"env":    {"type": "keyword"},
				"score":  {"type": "integer"},
				"active": {"type": "boolean"},
				"vec":    {"type": "dense_vector", "dims": 2}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create %s failed: %d %v", idx, code, doc)
	}
	bulk := strings.Join([]string{
		`{"index":{"_index":"` + idx + `","_id":"1"}}`,
		`{"title":"apache doris search engine","env":"prod","score":95,"active":true,"vec":[1.0,0.0]}`,
		`{"index":{"_index":"` + idx + `","_id":"2"}}`,
		`{"title":"doris fast analytics","env":"prod","score":80,"active":true,"vec":[0.8,0.6]}`,
		`{"index":{"_index":"` + idx + `","_id":"3"}}`,
		`{"title":"staging cluster notes","env":"stage","score":40,"active":false,"vec":[0.0,1.0]}`,
		`{"index":{"_index":"` + idx + `","_id":"4"}}`,
		`{"title":"dev sandbox","score":10,"active":true,"vec":[0.1,0.9]}`,
	}, "\n") + "\n"
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("bulk %s failed: %d %v", idx, code, doc)
	}
}

func TestRound72_OpenSearch30CompatCORSAndCapabilities(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()

	// CORS exposes osd-xsrf alongside kbn-xsrf
	code, _, hdr := doWireTestReq(t, h, http.MethodOptions, "/", "", map[string]string{
		"Origin": "http://localhost:5601",
	})
	if code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("OPTIONS / status=%d", code)
	}
	if allowHdrs := hdr.Get("Access-Control-Allow-Headers"); !strings.Contains(allowHdrs, "osd-xsrf") {
		t.Fatalf("expected Access-Control-Allow-Headers to contain osd-xsrf, got %q", allowHdrs)
	}

	// OpenSearch 2.x -> 7.0.0 minimum_index_compatibility_version; 3.x -> 2.0.0
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("2.15.0")
	code, doc, _ := doWireTestReq(t, h, http.MethodGet, "/", "", nil)
	ver, _ := doc["version"].(map[string]any)
	if code != http.StatusOK || ver["minimum_index_compatibility_version"] != "7.0.0" {
		t.Fatalf("OpenSearch 2.x min index compat mismatch: code=%d ver=%#v", code, ver)
	}
	s.SetTargetESVersion("3.0.0")
	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/", "", nil)
	ver, _ = doc["version"].(map[string]any)
	if code != http.StatusOK || ver["minimum_index_compatibility_version"] != "2.0.0" {
		t.Fatalf("OpenSearch 3.x min index compat mismatch: code=%d ver=%#v", code, ver)
	}

	// _capabilities marks esql_lookup_join & retriever_text_similarity as supported
	s.SetESDistribution("elasticsearch")
	s.SetTargetESVersion("8.15.5")
	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/_capabilities?method=POST&path=/_query&capabilities=esql_lookup_join,retriever_text_similarity", "", nil)
	if code != http.StatusOK || doc["supported"] != true {
		t.Fatalf("expected esql_lookup_join and retriever_text_similarity supported, got code=%d doc=%#v", code, doc)
	}
	if !s.probeEndpointCapabilityR61Admin("POST", "/_query", nil, []string{"esql_lookup_join"}) {
		t.Fatal("expected esql_lookup_join to probe true")
	}

	// /_xpack continues serving basic license via active router
	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/_xpack", "", nil)
	if code != http.StatusOK || doc == nil {
		t.Fatalf("expected 200 on /_xpack, got %d %#v", code, doc)
	}
}

func TestRound72_ESQLAndSQLPushdown(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound72EcosystemIndex(t, h, "r72_push")

	// Direct unit tests on pushdown builder + KQL/LIKE conversion
	summary := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{
			"env":           "keyword",
			"title":         "text",
			"title.keyword": "keyword",
			"score":         "integer",
			"active":        "boolean",
		},
	}
	plan := buildESQLSearchPushdownR72(
		[]string{
			"FROM r72_push METADATA _score",
			`WHERE (env == "prod" OR score >= 80) AND active IS NOT NULL AND env LIKE "pr%" AND MATCH(title, "doris") AND KQL("env: prod and score >= 50")`,
			"SORT _score DESC, score ASC NULLS FIRST",
			"LIMIT 2",
		},
		map[string]any{},
		0,
		summary,
		[]string{"_score"},
	)
	if !plan.pushedWhereStages[1] || !plan.hasSize || plan.size != 2 || len(plan.sort) != 2 {
		t.Fatalf("unexpected ES|QL pushdown plan: %#v", plan)
	}
	planNotEq := buildESQLSearchPushdownR72(
		[]string{"FROM r72_push", `WHERE env != "temp"`},
		map[string]any{},
		0,
		summary,
		nil,
	)
	if planNotEq.pushedWhereStages[1] {
		t.Fatalf("expected != predicate to bail out to runtime for multivalue parity: %#v", planNotEq)
	}
	if got := convertKQLToLuceneQueryR72(`status >= 200 and env: "a and b" or not active: false`); !strings.Contains(got, "status:[200 TO *] AND env: \"a and b\" OR NOT active: false") {
		t.Fatalf("unexpected KQL conversion: %q", got)
	}
	if wc := convertLikeToLuceneWildcardR72(`ab_cd\%e*f?g`, false); wc != `ab?cd%e\*f\?g` {
		t.Fatalf("unexpected LIKE->wildcard conversion: %q", wc)
	}

	// Text field without .keyword MUST NOT push exact string equality into term query
	textOnlySummary := esqlIndexFieldSummaryRound63{colTypes: map[string]string{"body": "text"}}
	textPlan := buildESQLSearchPushdownR72([]string{"FROM t", `WHERE body == "hello world"`}, map[string]any{}, 0, textOnlySummary, nil)
	if textPlan.pushedWhereStages[1] {
		t.Fatal("expected bare text == literal not to be marked pushed")
	}

	// End-to-end ES|QL with METADATA _score, MATCH, KQL, QSTR, SORT, LIMIT
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r72_push METADATA _id, _score | WHERE env == \"prod\" AND MATCH(title, \"doris search\") AND score >= 70 | SORT _score DESC | KEEP _id, title, score | LIMIT 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL MATCH pushdown failed: %d %v", code, doc)
	}
	vals, _ := doc["values"].([]any)
	if len(vals) != 2 {
		t.Fatalf("expected 2 ES|QL MATCH pushdown rows, got %#v", doc)
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r72_push | WHERE KQL(\"env: prod and score >= 90\") OR QSTR(\"env:stage\") | KEEP env, score | SORT score DESC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL KQL/QSTR pushdown failed: %d %v", code, doc)
	}
	vals, _ = doc["values"].([]any)
	if len(vals) != 2 {
		t.Fatalf("expected 2 KQL/QSTR rows (doc 1 and doc 3), got %#v", vals)
	}

	// End-to-end ES|QL IS NULL, NOT IN, LIKE
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r72_push | WHERE env IS NULL OR (env NOT IN (\"stage\") AND title LIKE \"%analytics%\") | KEEP env | SORT env ASC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL IS NULL / NOT IN / LIKE failed: %d %v", code, doc)
	}
	vals, _ = doc["values"].([]any)
	if len(vals) != 2 {
		t.Fatalf("expected 2 rows (id 4 nil env + id 2 analytics), got %#v", vals)
	}

	// SQL pushdown: WHERE, BETWEEN, IN, ORDER BY, LIMIT
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT env, score FROM r72_push WHERE env IN ('prod', 'stage') AND score BETWEEN 40 AND 95 AND env IS NOT NULL ORDER BY score DESC LIMIT 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL pushdown failed: %d %v", code, doc)
	}
	rows, _ := doc["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("expected 2 pushed SQL rows, got %#v", doc)
	}
}

func TestRound72_OpenSearchHybridQueryAndNormalization(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("2.15.0")
	h := s.Handler()
	seedRound72EcosystemIndex(t, h, "r72_hyb")

	// Create search_pipeline with l2 normalization + weighted arithmetic_mean
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/hyb_l2", `{
		"phase_results_processors": [
			{
				"normalization-processor": {
					"normalization": {"technique": "l2"},
					"combination": {
						"technique": "arithmetic_mean",
						"parameters": {"weights": [0.3, 0.7]}
					}
				}
			}
		]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create pipeline failed: %d %v", code, doc)
	}

	// Execute hybrid search with pipeline + aggs + filter
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r72_hyb/_search?search_pipeline=hyb_l2", `{
		"size": 3,
		"query": {
			"hybrid": {
				"queries": [
					{"match": {"title": "doris search"}},
					{"knn": {"field": "vec", "query_vector": [1.0, 0.0], "k": 3}}
				],
				"filter": {"term": {"active": true}},
				"pagination_depth": 10
			}
		},
		"aggs": {
			"envs": {"terms": {"field": "env"}}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("hybrid search failed: %d %v", code, doc)
	}
	hitsObj, _ := doc["hits"].(map[string]any)
	hits, _ := hitsObj["hits"].([]any)
	if len(hits) == 0 {
		t.Fatalf("expected hybrid hits, got %#v", doc)
	}
	topHit, _ := hits[0].(map[string]any)
	if topHit["_id"] != "1" {
		t.Fatalf("expected doc 1 first for hybrid query, got %#v", topHit)
	}
	if _, hasAggs := doc["aggregations"]; !hasAggs {
		t.Fatalf("expected aggregations preserved on hybrid search, got %#v", doc)
	}

	// Exercise harmonic_mean and geometric_mean combiners directly & via min_max default
	hm := combineHybridDocScoresWithPresenceR73([]float64{0.8, 0.2}, []bool{true, true}, []float64{0.5, 0.5}, "harmonic_mean", 60, nil)
	gm := combineHybridDocScoresWithPresenceR73([]float64{0.8, 0.2}, []bool{true, true}, []float64{0.5, 0.5}, "geometric_mean", 60, nil)
	if hm <= 0 || gm <= hm {
		t.Fatalf("unexpected harmonic (%v) / geometric (%v) mean ordering", hm, gm)
	}

	// Hybrid without search_pipeline falls back to min_max + arithmetic_mean
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r72_hyb/_search", `{
		"query": {
			"hybrid": {
				"queries": [
					{"term": {"env": "prod"}},
					{"term": {"env": "stage"}}
				]
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("default hybrid search failed: %d %v", code, doc)
	}
}

func TestRound72_LinearRetrieverExecution(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound72EcosystemIndex(t, h, "r72_lin")

	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/r72_lin/_search", `{
		"size": 2,
		"explain": true,
		"retriever": {
			"linear": {
				"retrievers": [
					{
						"retriever": {"standard": {"query": {"match": {"title": "doris search"}}}},
						"weight": 0.4,
						"normalizer": "minmax"
					},
					{
						"retriever": {"knn": {"field": "vec", "query_vector": [1.0, 0.0], "k": 3, "num_candidates": 5}},
						"weight": 0.6,
						"normalizer": "l2"
					}
				],
				"rank_window_size": 10,
				"min_score": 0.05,
				"filter": {"term": {"active": true}}
			}
		},
		"aggs": {
			"by_env": {"terms": {"field": "env"}}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("linear retriever failed: %d %v", code, doc)
	}
	hitsObj, _ := doc["hits"].(map[string]any)
	hits, _ := hitsObj["hits"].([]any)
	if len(hits) != 2 {
		t.Fatalf("expected 2 linear retriever hits, got %#v", doc)
	}
	first, _ := hits[0].(map[string]any)
	if first["_id"] != "1" || first["_rank"] != float64(1) || first["_explanation"] == nil {
		t.Fatalf("unexpected linear first hit: %#v", first)
	}

	// rank_window_size < size must return 400 illegal_argument_exception
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r72_lin/_search", `{
		"size": 10,
		"retriever": {
			"linear": {
				"retrievers": [{"retriever": {"standard": {"query": {"match_all": {}}}}}],
				"rank_window_size": 5
			}
		}
	}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for linear rank_window_size < size, got %d %v", code, doc)
	}
}

func TestRound72_OpenSearchPITPluginsAndAsyncTTL(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("2.15.0")
	h := s.Handler()
	seedRound72EcosystemIndex(t, h, "r72_os")

	// 1. OpenSearch PIT lifecycle: POST, GET _all, DELETE by pit_id, DELETE _all
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/r72_os/_search/point_in_time?keep_alive=5m", "", nil)
	if code != http.StatusOK || strVal(doc["pit_id"]) == "" {
		t.Fatalf("OpenSearch POST PIT failed: %d %#v", code, doc)
	}
	pitID := strVal(doc["pit_id"])

	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/_search/point_in_time/_all", "", nil)
	if code != http.StatusOK {
		t.Fatalf("OpenSearch GET PIT _all failed: %d %#v", code, doc)
	}
	pits, _ := doc["pits"].([]any)
	if len(pits) == 0 {
		t.Fatalf("expected active OpenSearch PIT in _all, got %#v", doc)
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodDelete, "/_search/point_in_time", fmt.Sprintf(`{"pit_id":%q}`, pitID), nil)
	if code != http.StatusOK {
		t.Fatalf("OpenSearch DELETE PIT failed: %d %#v", code, doc)
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodDelete, "/_search/point_in_time/_all", "", nil)
	if code != http.StatusOK || doc["succeeded"] != true {
		t.Fatalf("OpenSearch DELETE PIT _all failed: %d %#v", code, doc)
	}

	// 2. OpenSearch Security / PPL / SQL close / Async Search plugins
	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/_plugins/_security/authinfo", "", nil)
	if code != http.StatusOK || doc["user_name"] == nil {
		t.Fatalf("_plugins/_security/authinfo failed: %d %#v", code, doc)
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"search source=r72_os | where score >= 80 | fields env, score | sort -score | head 2"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("_plugins/_ppl failed: %d %#v", code, doc)
	}
	datarows, _ := doc["datarows"].([]any)
	if len(datarows) != 2 {
		t.Fatalf("expected 2 PPL datarows, got %#v", doc)
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_sql/close", `{"cursor":"abc"}`, nil)
	if code != http.StatusOK || doc["succeeded"] != true {
		t.Fatalf("_plugins/_sql/close failed: %d %#v", code, doc)
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_asynchronous_search?keep_on_completion=true&keep_alive=10m", `{
		"query": {"term": {"env": "prod"}}
	}`, nil)
	if code != http.StatusOK || strVal(doc["id"]) == "" {
		t.Fatalf("_plugins/_asynchronous_search submit failed: %d %#v", code, doc)
	}
	asyncID := strVal(doc["id"])

	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/_plugins/_asynchronous_search/stats/"+asyncID, "", nil)
	if code != http.StatusOK || doc["id"] != asyncID {
		t.Fatalf("_plugins/_asynchronous_search/stats failed: %d %#v", code, doc)
	}

	// Invalid keep_alive rejected cleanly
	code, _, _ = doWireTestReq(t, h, http.MethodPost, "/_async_search?keep_alive=-5s", `{"query":{"match_all":{}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid keep_alive, got %d", code)
	}

	// Deterministic expiry test without time.Sleep: backdate expiration_time_in_millis and verify 404 pruning
	s.mu.Lock()
	if stored := s.asyncSearches[asyncID]; stored != nil {
		stored["expiration_time_in_millis"] = time.Now().UnixMilli() - 10
	}
	s.mu.Unlock()
	code, _, _ = doWireTestReq(t, h, http.MethodGet, "/_async_search/"+asyncID, "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 after async_search TTL expiration, got %d", code)
	}

	// 3. OpenSearch ISM change_policy & retry
	code, _, _ = doWireTestReq(t, h, http.MethodPut, "/_plugins/_ism/policies/pol_a", `{"policy":{"description":"a","default_state":"hot","states":[{"name":"hot","actions":[]}]}}`, nil)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("create pol_a failed: %d", code)
	}
	code, _, _ = doWireTestReq(t, h, http.MethodPut, "/_plugins/_ism/policies/pol_b", `{"policy":{"description":"b","default_state":"warm","states":[{"name":"warm","actions":[]}]}}`, nil)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("create pol_b failed: %d", code)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ism/change_policy/r72_os", `{"policy_id":"pol_b","state":"warm"}`, nil)
	if code != http.StatusOK || doc["updated_indices"] != float64(1) {
		t.Fatalf("_plugins/_ism/change_policy failed: %d %#v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ism/retry/r72_os", `{"state":"hot"}`, nil)
	if code != http.StatusOK || doc["updated_indices"] != float64(1) {
		t.Fatalf("_plugins/_ism/retry failed: %d %#v", code, doc)
	}
}

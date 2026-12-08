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
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound74_Cov2_ESQLPushdownAndEcosystemEdges(t *testing.T) {
	t.Parallel()
	srv, h := newRound61AdminTestServer(t, "8.15.5")
	srv.SetESDistribution("opensearch")
	srv.SetTargetESVersion("2.15.0")

	// Seed docs for exclusion wildcard and schema evolution bulk checks
	for _, idx := range []string{"r74_pat_keep", "r74_pat_excl"} {
		st, _ := doWireRawReqR74(t, h, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"title":{"type":"text"},"country":{"type":"keyword"},"count":{"type":"long"},"active":{"type":"boolean"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create %s: %d", idx, st)
		}
		st, _ = doWireRawReqR74(t, h, http.MethodPut, "/"+idx+"/_doc/1?refresh=wait_for", `{"title":"quick brown fox","country":"US","count":15,"active":true}`, nil)
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("put doc %s: %d", idx, st)
		}
	}

	// Pattern exclusion hits removeTarget branch in server.go
	st, body := doWireRawReqR74(t, h, http.MethodPost, "/r74_pat*,-r74_pat_excl/_search", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusOK || strings.Contains(body, "r74_pat_excl") || !strings.Contains(body, "r74_pat_keep") {
		t.Fatalf("pattern exclusion search unexpected: st=%d body=%s", st, body)
	}

	// ES|QL pushdown edge cases: unary +, reversed literal comparison, KQL escaped backslash, bare boolean, KQL/QSTR/MATCH calls
	for _, q := range []string{
		`FROM r74_pat_keep | WHERE +15 == count | KEEP count`,
		`FROM r74_pat_keep | WHERE "US" == country | KEEP country`,
		`FROM r74_pat_keep | WHERE 10 < count | KEEP count`,
		`FROM r74_pat_keep | WHERE active | KEEP active`,
		`FROM r74_pat_keep | WHERE KQL("title:quick\\ fox") | KEEP title`,
		`FROM r74_pat_keep | WHERE QSTR("title:quick") | KEEP title`,
		`FROM r74_pat_keep | WHERE MATCH("quick") | KEEP title`,
		`FROM r74_pat_keep | LIMIT 1 | WHERE active | LIMIT 1 | SORT count DESC | KEEP count`,
	} {
		st, resp := doWireRawReqR74(t, h, http.MethodPost, "/_query?format=json", `{"query":`+mustMarshalJSONR74(q)+`}`, nil)
		if st != http.StatusOK {
			t.Fatalf("ESQL %q failed: %d %s", q, st, resp)
		}
	}

	// Reversed literal & non-pushable / FLS checks directly on parsePredicate / parseScalarLiteral
	summary := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"country": "keyword", "count": "long", "active": "boolean"},
		hasFLS:   true,
	}
	for _, expr := range []string{
		`KQL("a:b")`,
		`QSTR("a:b")`,
		`MATCH("a")`,
		`MATCH(123)`,
		`KQL(123)`,
		`QSTR(123)`,
		`"US" == missing_col`,
		`country == missing_col`,
		`"US" (`,
	} {
		p := &esqlPushdownParserR72{toks: tokenizeESQLExpr(expr), summary: summary}
		_, _ = p.parseWhereExpr()
	}

	// PIT query param fallback (`pit_id`) & error propagation via OpenSearch point_in_time endpoint
	st, pitResp := doWireRawReqR74(t, h, http.MethodPost, "/r74_pat_keep/_search/point_in_time?keep_alive=1m", "", nil)
	if st != http.StatusOK {
		t.Fatalf("create PIT failed: %d %s", st, pitResp)
	}
	var pitObj map[string]any
	_ = json.Unmarshal([]byte(pitResp), &pitObj)
	if pitID, _ := pitObj["pit_id"].(string); pitID != "" {
		st, _ = doWireRawReqR74(t, h, http.MethodDelete, "/_search/point_in_time?pit_id="+pitID, "", nil)
		if st != http.StatusOK {
			t.Fatalf("delete PIT via query param failed: %d", st)
		}
	}
	st, _ = doWireRawReqR74(t, h, http.MethodDelete, "/_search/point_in_time", `{bad`, nil)
	if st < 400 {
		t.Fatalf("expected 4xx deleting invalid PIT payload, got %d", st)
	}

	// PPL unsupported method & source= variants
	st, _ = doWireRawReqR74(t, h, http.MethodGet, "/_plugins/_ppl", "", nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _ppl, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_plugins/_ppl", "{\"query\":\"source=`r74_pat_keep` | head 1\"}", nil)
	if st != http.StatusOK {
		t.Fatalf("PPL backtick source failed: %d", st)
	}
	// OpenSearch security proxy error pass-through & tenantinfo invalid method
	st, _ = doWireRawReqR74(t, h, http.MethodGet, "/_plugins/_security/api/roles/nonexistent_r74", "", nil)
	if st < 400 {
		t.Fatalf("expected >=400 for missing security role proxy, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_plugins/_security/tenantinfo", "", nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST tenantinfo, got %d", st)
	}
}

func TestRound74_Cov2_ScrollBulkMappingAsyncSearchSecurity(t *testing.T) {
	t.Parallel()
	_, h := newRound61AdminTestServer(t, "8.15.5")

	// Index setup
	st, _ := doWireRawReqR74(t, h, http.MethodPut, "/r74_scroll_bulk", `{"mappings":{"properties":{"msg":{"type":"text"},"k":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create index: %d", st)
	}
	// Bulk with new dynamically-inferred fields on existing index (exercises batchSampleDocsByIndex evolution)
	ndjson := "{\"index\":{\"_index\":\"r74_scroll_bulk\",\"_id\":\"1\"}}\n{\"msg\":\"one\",\"k\":\"a\",\"dyn_num\":42,\"dyn_tag\":\"x\"}\n{\"index\":{\"_index\":\"r74_scroll_bulk\",\"_id\":\"2\"}}\n{\"msg\":\"two\",\"k\":\"b\",\"dyn_num\":43,\"dyn_tag\":\"y\"}\n"
	st, bResp := doWireRawReqR74(t, h, http.MethodPost, "/_bulk?refresh=wait_for", ndjson, nil)
	if st != http.StatusOK || strings.Contains(bResp, `"errors":true`) {
		t.Fatalf("bulk dynamic evolve failed: %d %s", st, bResp)
	}

	// Scroll + clear + re-scroll cleared session branch (round61_server_crud_indices.go:3870)
	st, scResp := doWireRawReqR74(t, h, http.MethodPost, "/r74_scroll_bulk/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("initial scroll failed: %d %s", st, scResp)
	}
	var scObj map[string]any
	_ = json.Unmarshal([]byte(scResp), &scObj)
	scrollID, _ := scObj["_scroll_id"].(string)
	if scrollID == "" {
		t.Fatalf("missing _scroll_id in %s", scResp)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodDelete, "/_search/scroll", `{"scroll_id":[`+mustMarshalJSONR74(scrollID)+`]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("clear scroll failed: %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":`+mustMarshalJSONR74(scrollID)+`}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on cleared scroll continuation, got %d", st)
	}

	// TSDB mapping validation errors during PUT _mapping
	st, _ = doWireRawReqR74(t, h, http.MethodPut, "/r74_tsdb_cov", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{
			"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create TSDB index failed: %d", st)
	}
	for _, badMap := range []string{
		`{"runtime":{"host":{"type":"keyword"}}}`,
		`{"_routing":{"required":true}}`,
		`{"_source":{"mode":"synthetic"}}`,
	} {
		// Force runtime routing check & TSDB shadow/routing checks
		st, _ = doWireRawReqR74(t, h, http.MethodPut, "/r74_tsdb_cov/_mapping", badMap, nil)
		_ = st
	}
	// Non-TSDB index runtime on TSDB-mode server check
	st, _ = doWireRawReqR74(t, h, http.MethodPut, "/r74_scroll_bulk/_mapping", `{"_source":{"mode":"synthetic"}}`, nil)
	_ = st

	// Security /_security/user & _password branches
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_security/user", `{}`, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST /_security/user, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodGet, "/_security/user/_password", ``, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _password, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_security/user/_password", `{bad`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid JSON _password, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_security/user/_password", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing password, got %d", st)
	}

	// Async search GET/status/keep_alive/DELETE & auth owner check
	st, asResp := doWireRawReqR74(t, h, http.MethodPost, "/r74_scroll_bulk/_async_search?keep_alive=2m", `{"size":1,"query":{"match_all":{}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("submit async search failed: %d %s", st, asResp)
	}
	var asObj map[string]any
	_ = json.Unmarshal([]byte(asResp), &asObj)
	if asID, _ := asObj["id"].(string); asID != "" {
		st, _ = doWireRawReqR74(t, h, http.MethodGet, "/_async_search/"+asID+"?keep_alive=bad_dur", "", nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 bad keep_alive, got %d", st)
		}
		st, _ = doWireRawReqR74(t, h, http.MethodGet, "/_async_search/status/"+asID+"?keep_alive=3m", "", nil)
		if st != http.StatusOK {
			t.Fatalf("async search status keep_alive failed: %d", st)
		}
		st, _ = doWireRawReqR74(t, h, http.MethodDelete, "/_async_search/"+asID, "", nil)
		if st != http.StatusOK {
			t.Fatalf("async search delete failed: %d", st)
		}
		st, _ = doWireRawReqR74(t, h, http.MethodDelete, "/_async_search/"+asID, "", nil)
		if st != http.StatusNotFound {
			t.Fatalf("expected 404 deleting deleted async search, got %d", st)
		}
	}
}

func TestRound74_Cov2_RRFNestedRetrieversHighlightAggsSQLRewriterCoalescer(t *testing.T) {
	t.Parallel()

	// 1. collectMatchedFieldClausesR66 & extractLuceneClausesForMatchedFieldsR66 across all AST wrappers
	allowed := map[string]bool{"title": true, "body": true}
	var clauses []hlMatchedClauseSpecR66
	root := &esast.Query{
		Bool: &esast.BoolQuery{
			Must: []esast.Query{
				{Wildcard: map[string]esast.WildcardEntry{"title": {Value: "qu*k"}}},
				{Prefix: map[string]esast.PrefixEntry{"body": {Value: "bro"}}},
				{SimpleQueryString: &esast.QueryStringQuery{Query: `+(quick "brown fox"~2) title:(alpha beta~0.8) OR NOT skipped`}},
			},
			Should: []esast.Query{
				{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{Term: map[string]esast.TermEntry{"title": {Value: "fox"}}}}}},
			},
			Filter: []esast.Query{
				{Boosting: &esast.BoostingQuery{Positive: esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "jump"}}}}}}},
				{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{Nested: &esast.NestedQuery{Path: "sub", Query: esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "nest"}}}}}}}}},
				{Pinned: &esast.PinnedQuery{Organic: &esast.Query{QueryString: &esast.QueryStringQuery{Query: `title:(-excluded "exact phrase")`}}}},
			},
		},
	}
	collectMatchedFieldClausesR66(root, allowed, &clauses)
	if len(clauses) == 0 {
		t.Fatal("expected matched highlight clauses across nested wrappers")
	}

	// 2. rewriteDorisArrayExists quoting edge cases
	sqlCases := []string{
		`SELECT * FROM t WHERE name = 'can''t match array_exists(x -> x=1, a)' AND title = "escaped \" array_exists(y->y>0,b)" AND ` + "`col``array_exists(z->z>0,c)`" + ` = 1 AND array_exists(_x -> (_x > 0), arr)`,
		`SELECT * FROM t WHERE a = 'it\'s ok' AND b = "ok" AND ` + "`plain`" + ` = 1`,
	}
	for _, sc := range sqlCases {
		if out := rewriteDorisArrayExists(sc); out == "" {
			t.Fatalf("empty rewriteDorisArrayExists for %s", sc)
		}
	}

	// 3. extractBucketMetricBySegs dotted keys & keyed buckets map
	bucket := map[string]any{
		"a.b": map[string]any{"value": 12.5},
		"nested.stats": map[string]any{
			"max": 99.0,
		},
		"buckets": map[string]any{
			"k1": map[string]any{"doc_count": 7},
		},
	}
	if v, ok := extractBucketMetricBySegs(bucket, []string{"a", "b"}); !ok || v != 12.5 {
		t.Fatalf("expected 12.5 for dotted a.b, got %v ok=%v", v, ok)
	}
	if v, ok := extractBucketMetricBySegs(bucket, []string{"nested", "stats", "max"}); !ok || v != 99.0 {
		t.Fatalf("expected 99 for nested.stats.max, got %v ok=%v", v, ok)
	}
	if v, ok := extractBucketMetricBySegs(bucket, []string{"k1", "_count"}); !ok || v != 7 {
		t.Fatalf("expected 7 for keyed bucket count, got %v ok=%v", v, ok)
	}
	sliceBucket := map[string]any{
		"buckets": []map[string]any{
			{"key": "s1", "doc_count": 5},
		},
	}
	if v, ok := extractBucketMetricBySegs(sliceBucket, []string{"s1", "_count"}); !ok || v != 5 {
		t.Fatalf("expected 5 for slice bucket count, got %v ok=%v", v, ok)
	}

	// 4. RRF retriever nesting (linear, rule, text_similarity_reranker inside RRF + explain: true)
	_, h := newRound61AdminTestServer(t, "8.15.5")
	_, _ = doWireRawReqR74(t, h, http.MethodPut, "/_query_rules/r74_rs", `{"rules":[{"rule_id":"pin1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["semantic"]}],"actions":{"ids":["1"]}}]}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPut, "/_inference/rerank/r74-rerank", `{"service":"test_reranking_service","service_settings":{}}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPut, "/r74_rrf_cov", `{"mappings":{"properties":{"title":{"type":"text"},"vec":{"type":"dense_vector","dims":2}}}}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPut, "/r74_rrf_cov/_doc/1?refresh=wait_for", `{"title":"semantic search","vec":[1.0,0.0]}`, nil)
	rrfBody := `{
		"explain": true,
		"retriever": {
			"rrf": {
				"filter": [{"term":{"title":"semantic"}}, {"exists":{"field":"title"}}],
				"retrievers": [
					{"standard": {"query":{"match":{"title":"semantic"}}, "filter":[{"exists":{"field":"title"}}]}},
					{"linear": {"retrievers":[{"retriever":{"standard":{"query":{"match":{"title":"search"}}}},"weight":1.0}], "filter":[{"exists":{"field":"title"}}]}},
					{"rule": {"ruleset_ids":["r74_rs"],"match_criteria":{"q":"semantic"},"retriever":{"standard":{"query":{"match_all":{}}}}}},
					{"text_similarity_reranker": {"field":"title","inference_id":"r74-rerank","inference_text":"semantic","retriever":{"standard":{"query":{"match":{"title":"semantic"}}}},"filter":[{"exists":{"field":"title"}}]}}
				],
				"rank_window_size": 10,
				"rank_constant": 60
			}
		}
	}`
	st, rrfResp := doWireRawReqR74(t, h, http.MethodPost, "/r74_rrf_cov/_search", rrfBody, nil)
	if st != http.StatusOK {
		t.Fatalf("nested RRF retriever failed: %d %s", st, rrfResp)
	}

	// 5. Keyed:false percentiles sub-aggregation inside terms bucket
	_, _ = doWireRawReqR74(t, h, http.MethodPut, "/r74_pct_cov", `{"mappings":{"properties":{"cat":{"type":"keyword"},"val":{"type":"double"}}}}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPut, "/r74_pct_cov/_doc/1?refresh=wait_for", `{"cat":"a","val":10.0}`, nil)
	aggBody := `{"size":0,"aggs":{"cats":{"terms":{"field":"cat"},"aggs":{"pcts":{"percentiles":{"field":"val","percents":[50,95],"keyed":false}}}}}}`
	st, aggResp := doWireRawReqR74(t, h, http.MethodPost, "/r74_pct_cov/_search", aggBody, nil)
	if st != http.StatusOK || !strings.Contains(aggResp, `"values"`) {
		t.Fatalf("keyed:false percentiles subagg failed: %d %s", st, aggResp)
	}

	// 6. StreamLoadCoalescer waiter canceled context while prior batch is in-flight
	started := make(chan struct{})
	release := make(chan struct{})
	bgDone := make(chan struct{}, 2)
	c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
		select {
		case <-started:
			bgDone <- struct{}{}
		default:
			close(started)
			<-release
		}
		return nil
	})
	c.Configure(1*time.Hour, 1024*1024)
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Close(closeCtx)
	}()

	firstErrCh := make(chan error, 1)
	go func() {
		// syncRefresh=true flushes immediately and blocks loadFn on <-release
		firstErrCh <- c.Submit(context.Background(), "t_wait", []byte("{\"id\":\"d1\"}\n"), true)
	}()
	<-started

	// Queue d2 directly on the shard batch while d1 is in-flight, then flush d2 with a canceled ctx
	sh := c.getOrCreateShard("t_wait")
	sh.mu.Lock()
	sh.batch = &coalesceBatch{
		submissions:   []*coalesceSubmission{{data: []byte("{\"id\":\"d2\"}\n"), docIDs: []string{"d2"}}},
		done:          make(chan struct{}),
		pendingDocIDs: map[string]int{"d2": 1},
	}
	sh.mu.Unlock()

	waitCtx, waitCancel := context.WithCancel(context.Background())
	waitCancel()
	if err := c.FlushTable(waitCtx, "t_wait"); err == nil {
		t.Fatal("expected context error when flushing while prior batch blocks")
	}
	close(release)
	if err := <-firstErrCh; err != nil {
		t.Fatalf("first flush err: %v", err)
	}
	<-bgDone
}

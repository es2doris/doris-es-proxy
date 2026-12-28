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
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func setupRound73DynamicRBACServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAllowTestFixtureAuth(true)
	s.SetAuth("admin", "admin-pass", "")
	h := s.Handler()
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}

	// Role with read + FLS except secret_* on r73_tenant_a only
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/r73_fls_reader", `{
		"indices": [
			{
				"names": ["r73_tenant_a"],
				"privileges": ["read"],
				"field_security": {
					"except": ["secret_*", "secret_tag"]
				}
			}
		]
	}`, admHdr)
	if code != http.StatusOK {
		t.Fatalf("create role failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_security/user/alice", `{
		"password": "alice-password-123",
		"roles": ["r73_fls_reader"]
	}`, admHdr)
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("create user alice failed: %d %v", code, doc)
	}

	// User with zero privileges
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_security/role/r73_empty_role", `{}`, admHdr)
	if code != http.StatusOK {
		t.Fatalf("create empty role failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_security/user/nobody_priv", `{
		"password": "nobody-password-123",
		"roles": ["r73_empty_role"]
	}`, admHdr)
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("create user nobody_priv failed: %d %v", code, doc)
	}

	return s, h
}

func TestRound73_Security_ESQL_SQL_FLSAndCrossTenantSchemaLeak(t *testing.T) {
	t.Parallel()
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	aliceHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:alice-password-123")),
	}

	// Seed tenant A and tenant B indices with constant_keyword and secret fields
	for _, tc := range []struct {
		idx string
		val string
		num int
	}{
		{"r73_tenant_a", "secret-alpha", 99},
		{"r73_tenant_b", "secret-beta", 77},
	} {
		code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/"+tc.idx, fmt.Sprintf(`{
			"mappings": {
				"properties": {
					"public_name": {"type": "keyword"},
					"secret_code": {"type": "keyword"},
					"secret_num":  {"type": "integer"},
					"secret_tag":  {"type": "constant_keyword", "value": %q}
				}
			}
		}`, tc.val), admHdr)
		if code != http.StatusOK {
			t.Fatalf("create %s failed: %d %v", tc.idx, code, doc)
		}
		code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/"+tc.idx+"/_doc/1?refresh=true", fmt.Sprintf(`{
			"public_name": "visible-%s",
			"secret_code": "topsecret-%s",
			"secret_num":  %d
		}`, tc.idx, tc.idx, tc.num), admHdr)
		if code != http.StatusOK && code != http.StatusCreated {
			t.Fatalf("index %s failed: %d %v", tc.idx, code, doc)
		}
	}

	// 1. Cross-tenant wildcard ES|QL must only inspect authorized r73_tenant_a and hide FLS columns/const_keyword
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_query", `{"query":"FROM r73_tenant_* | SORT public_name"}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("alice ESQL wildcard failed: %d %v", code, doc)
	}
	rawJSON, _ := json.Marshal(doc)
	rawStr := string(rawJSON)
	if strings.Contains(rawStr, "secret-beta") || strings.Contains(rawStr, "secret-alpha") || strings.Contains(rawStr, "secret_tag") || strings.Contains(rawStr, "secret_code") || strings.Contains(rawStr, "secret_num") {
		t.Fatalf("cross-tenant/FLS metadata leaked in ES|QL response: %s", rawStr)
	}
	if !strings.Contains(rawStr, "visible-r73_tenant_a") || strings.Contains(rawStr, "visible-r73_tenant_b") {
		t.Fatalf("expected only tenant_a visible rows, got: %s", rawStr)
	}

	// 2. FLS boolean oracle prevention in ES|QL WHERE pushdown
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{"query":"FROM r73_tenant_a | WHERE secret_code == \"topsecret-r73_tenant_a\""}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 (0 rows) on FLS WHERE query, got %d %v", code, doc)
	}
	if vals, _ := doc["values"].([]any); len(vals) != 0 {
		t.Fatalf("FLS pushdown boolean oracle leaked matching row count for secret_code: %#v", vals)
	}

	// 3. FLS boolean oracle prevention in SQL WHERE pushdown
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_sql", `{"query":"SELECT public_name FROM r73_tenant_a WHERE secret_code = 'topsecret-r73_tenant_a'"}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 (0 rows) on SQL FLS query, got %d %v", code, doc)
	}
	if rows, _ := doc["rows"].([]any); len(rows) != 0 {
		t.Fatalf("SQL FLS pushdown oracle leaked row count for secret_code: %#v", rows)
	}

	// 4. ENRICH policy referencing unauthorized tenant B fails 403
	code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/_enrich/policy/r73_b_pol", `{
		"match": {"indices": "r73_tenant_b", "match_field": "public_name", "enrich_fields": ["secret_code"]}
	}`, admHdr)
	if code != http.StatusOK {
		t.Fatalf("create enrich policy failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{"query":"FROM r73_tenant_a | ENRICH r73_b_pol ON public_name"}`, aliceHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized ENRICH source index, got %d %v", code, doc)
	}

	// 5. LOOKUP JOIN on unauthorized tenant B must fail 403 (clones auth headers instead of dropping creds)
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{"query":"FROM r73_tenant_a | LOOKUP JOIN r73_tenant_b ON public_name"}`, aliceHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized LOOKUP JOIN index, got %d %v", code, doc)
	}
}

func TestRound73_Security_ESQL_ParamsAndParserDepthCaps(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()

	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/r73_params", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/r73_params/_doc/1?refresh=true", `{"k":"hello"}`, nil)

	// Non-scalar params rejected
	for _, body := range []string{
		`{"query":"FROM r73_params | WHERE k == ?","params":[["a","b"]]}`,
		`{"query":"FROM r73_params | WHERE k == ?","params":[{"a":"1","b":"2"}]}`,
		`{"query":"FROM r73_params | WHERE k == ?","params":[{"nested":{"bad":1}}]}`,
	} {
		code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_query", body, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for non-scalar ES|QL param %s, got %d %v", body, code, doc)
		}
	}

	// Stage count cap > 128 rejected
	deepStages := "FROM r73_params" + strings.Repeat(" | EVAL x = 1", 140)
	b, _ := json.Marshal(map[string]any{"query": deepStages})
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_query", string(b), nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for > 128 ES|QL stages, got %d %v", code, doc)
	}

	// Parser recursion cap in esqlPushdownParserR72 skips pushdown cleanly without stack overflow
	deepExpr := strings.Repeat("(", 90) + `k == "hello"` + strings.Repeat(")", 90)
	p := &esqlPushdownParserR72{
		toks: tokenizeESQLExpr(deepExpr),
		summary: esqlIndexFieldSummaryRound63{
			colTypes: map[string]string{"k": "keyword"},
		},
	}
	if _, ok := p.parseWhereExpr(); ok {
		t.Fatalf("expected deeply nested (>64) expression to stop pushdown gracefully")
	}
}

func TestRound73_Security_HybridLinearBoundsAndShardCacheIsolation(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound72EcosystemIndex(t, h, "r73_cache_hyb")

	// 1. Unbounded hybrid fanout (>64 clauses) rejected
	manyClauses := make([]map[string]any, 65)
	for i := range manyClauses {
		manyClauses[i] = map[string]any{"match": map[string]any{"title": "doris"}}
	}
	hybTooWide, _ := json.Marshal(map[string]any{"query": map[string]any{"hybrid": map[string]any{"queries": manyClauses}}})
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/r73_cache_hyb/_search", string(hybTooWide), nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >64 hybrid clauses, got %d %v", code, doc)
	}

	// 2. Linear retriever rank_window_size > 10000 rejected
	linBody := `{"retriever":{"linear":{"rank_window_size":10001,"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"weight":1.0}]}}}`
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_cache_hyb/_search", linBody, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for linear rank_window_size > 10000, got %d %v", code, doc)
	}

	// 3. cloneRetrieverWithFilterR70 propagates filters into Linear retriever
	cloned := cloneRetrieverWithFilterR70(&esast.RetrieverSpec{
		Linear: &esast.LinearRetrieverSpec{
			Retrievers: []esast.LinearSubRetrieverSpec{{Retriever: &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}}},
		},
	}, esast.QuerySlice{{Term: map[string]esast.TermEntry{"env": {Value: "prod"}}}})
	if cloned == nil || cloned.Linear == nil || len(cloned.Linear.Filter) != 1 {
		t.Fatalf("expected cloneRetrieverWithFilterR70 to clone Filter into Linear, got %#v", cloned)
	}

	// 4. Total retriever node budget <= 256
	wideRRF := make([]esast.RetrieverSpec, 17)
	for i := range wideRRF {
		children := make([]esast.RetrieverSpec, 16)
		for j := range children {
			children[j] = esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}
		}
		wideRRF[i] = esast.RetrieverSpec{RRF: &esast.RRFRetrieverSpec{Retrievers: children}}
	}
	if err := validateRetrieverDepthAndFanoutR71(&esast.RetrieverSpec{RRF: &esast.RRFRetrieverSpec{Retrievers: wideRRF}}, 1); err == nil {
		t.Fatalf("expected total node budget > 256 in retriever tree to be rejected")
	}

	// 5. Sub-search shard request cache must NOT corrupt outer linear/rrf/hybrid response
	// Warm shard request cache via raw size=100 match_all query first
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_cache_hyb/_search?request_cache=true", `{"from":0,"size":100,"query":{"match":{"title":"doris"}}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("warm shard cache failed: %d %v", code, doc)
	}
	// Now execute linear + rrf queries using request_cache=true whose sub-query hits cached size=100
	linCached := `{"size":2,"retriever":{"linear":{"rank_window_size":100,"retrievers":[{"retriever":{"standard":{"query":{"match":{"title":"doris"}}}},"weight":0.7,"normalizer":"min_max"},{"retriever":{"standard":{"query":{"term":{"env":"prod"}}}},"weight":0.3,"normalizer":"min_max"}]}}}`
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_cache_hyb/_search?request_cache=true", linCached, nil)
	if code != http.StatusOK {
		t.Fatalf("linear request_cache=true search failed: %d %v", code, doc)
	}
	hitsMap, _ := doc["hits"].(map[string]any)
	hitsList, _ := hitsMap["hits"].([]any)
	if len(hitsList) != 2 {
		t.Fatalf("expected 2 fused linear hits (not raw cached sub-search size=100), got %d: %v", len(hitsList), doc)
	}
	firstHit, _ := hitsList[0].(map[string]any)
	if firstHit["_rank"] == nil {
		t.Fatalf("expected _rank on fused linear hit (proving outer response was not replaced by cached raw sub-search): %#v", firstHit)
	}
}

func TestRound73_Security_PluginsRBACAndPPLPassthrough(t *testing.T) {
	t.Parallel()
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	aliceHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:alice-password-123")),
	}
	nobodyHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("nobody_priv:nobody-password-123")),
	}

	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a", `{"mappings":{"properties":{"ok":{"type":"keyword"}}}}`, admHdr)
	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a/_doc/1?refresh=true", `{"ok":"yes"}`, admHdr)

	// Non-admin read user allowed on both GET & POST /_plugins/_security/authinfo
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		code, doc, _ := doWireTestReq(t, h, method, "/_plugins/_security/authinfo", ``, aliceHdr)
		if code != http.StatusOK || doc["user_name"] != "alice" {
			t.Fatalf("%s /_plugins/_security/authinfo expected 200 alice, got %d %v", method, code, doc)
		}
	}

	// Read user allowed on /_plugins/_ppl and /_plugins/_asynchronous_search; empty role user denied 403
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"search source=r73_tenant_a | head 1"}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("expected alice _plugins/_ppl 200, got %d %v", code, doc)
	}
	code, _, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"search source=r73_tenant_a | head 1"}`, nobodyHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected nobody_priv _plugins/_ppl 403, got %d", code)
	}
	code, _, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_asynchronous_search?index=r73_tenant_a", `{"query":{"match_all":{}}}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("expected alice _plugins/_asynchronous_search 200, got %d", code)
	}
	code, _, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_asynchronous_search", `{"query":{"match_all":{}}}`, nobodyHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected nobody_priv _plugins/_asynchronous_search 403, got %d", code)
	}

	// PPL must reject non-PPL passthrough commands like ENRICH or LOOKUP
	if _, _, err := translateOpenSearchPPLToESQLWithOffsetR88("search source=r73_tenant_a | ENRICH secret_pol ON ok"); err == nil {
		t.Fatalf("expected PPL translator to reject non-PPL ENRICH stage")
	}
	if _, _, err := translateOpenSearchPPLToESQLWithOffsetR88("search source=r73_tenant_a | LOOKUP JOIN secret_idx ON ok"); err == nil {
		t.Fatalf("expected PPL translator to reject non-PPL LOOKUP stage")
	}
}

func TestRound73_Security_CryptoIDsQuotasAndKeepAliveLimits(t *testing.T) {
	t.Parallel()
	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	aliceHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:alice-password-123")),
	}
	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, admHdr)

	// Non-sequential crypto IDs
	id1 := nextAsyncSearchIDR62Admin()
	id2 := nextAsyncSearchIDR62Admin()
	if id1 == id2 || strings.HasSuffix(id1, "-1") || len(id1) < 24 {
		t.Fatalf("expected crypto-random async search ID, got %q vs %q", id1, id2)
	}
	eid1 := nextEQLSearchIDR62Admin()
	if strings.HasSuffix(eid1, "_1") || len(eid1) < 16 {
		t.Fatalf("expected crypto-random EQL search ID, got %q", eid1)
	}

	// Enforce cluster search.max_keep_alive across PIT, Async Search, and EQL
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"search.max_keep_alive":"1h"}}`, admHdr)
	if code != http.StatusOK {
		t.Fatalf("set search.max_keep_alive failed: %d %v", code, doc)
	}
	if code, _, _ = doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_pit?keep_alive=2h", ``, admHdr); code != http.StatusBadRequest {
		t.Fatalf("expected PIT keep_alive > search.max_keep_alive to return 400, got %d", code)
	}
	if code, _, _ = doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_async_search?keep_alive=2h&wait_for_completion_timeout=0s", `{"query":{"match_all":{}}}`, admHdr); code != http.StatusBadRequest {
		t.Fatalf("expected async_search keep_alive > search.max_keep_alive to return 400, got %d", code)
	}
	if code, _, _ = doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_eql/search?keep_alive=2h", `{"query":"any where true"}`, admHdr); code != http.StatusBadRequest {
		t.Fatalf("expected EQL keep_alive > search.max_keep_alive to return 400, got %d", code)
	}

	// Per-principal session quota (429 when principal reaches maxActiveSessionsPerPrincipalR73)
	s.mu.Lock()
	s.ensurePITStoreLocked()
	for i := 0; i < maxActiveSessionsPerPrincipalR73; i++ {
		pid := fmt.Sprintf("quota_pit_%d", i)
		s.pits[pid] = &pitContextEntry{
			ID:             pid,
			OwnerPrincipal: "user:alice",
			ExpiresAt:      time.Now().Add(time.Minute),
		}
	}
	s.mu.Unlock()
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_pit?keep_alive=1m", ``, aliceHdr)
	if code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on PIT per-principal quota overflow, got %d %v", code, doc)
	}
}

func TestRound73_Security_MLHardeningAndBM25DLSFailClosed(t *testing.T) {
	t.Parallel()
	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	aliceHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:alice-password-123")),
	}

	// 1. Malicious results_index_name values rejected
	for _, badName := range []string{"../escape", "bad*", "UPPER", ".secret_idx", "a/b"} {
		body := fmt.Sprintf(`{
			"analysis_config":{"bucket_span":"1h","detectors":[{"function":"count"}]},
			"data_description":{"time_field":"timestamp"},
			"results_index_name":%q
		}`, badName)
		code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/r73_bad_res", body, admHdr)
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for results_index_name %q, got %d %v", badName, code, doc)
		}
	}

	// 2. Datafeed preview must NOT leak index existence oracle (both existing & missing unauthorized index -> 403)
	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/r73_secret_exists", `{"mappings":{"properties":{"timestamp":{"type":"date"}}}}`, admHdr)
	for _, idx := range []string{"r73_secret_exists", "r73_secret_does_not_exist"} {
		body := fmt.Sprintf(`{"datafeed_config":{"indices":[%q],"job_id":"dummy"}}`, idx)
		code, _, _ := doWireTestReq(t, h, http.MethodPost, "/_ml/datafeeds/_preview", body, aliceHdr)
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 existence-oracle prevention on _preview for %s, got %d", idx, code)
		}
	}

	// 3. bm25_cache.go fails closed (skips unfiltered scan) when AliasFilter cannot translate to SQL
	var bm25SQLQueries atomic.Int64
	db := openRound68MockDB(t, func(_ bool, _ string, _ []driver.NamedValue) round68SQLSpec {
		bm25SQLQueries.Add(1)
		return round68SQLSpec{
			cols: []string{"__bm25_total_rows"},
			rows: [][]driver.Value{{int64(10)}},
		}
	})
	idxSch := schema.CompileIndexSchema("es_compat", "doris_r73_bm25_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text"}},
	})
	s2 := NewServer("es_compat", NewDorisSQLBackend(db, nil), transpiler.TranspilerOptions{})
	defer func() { _ = s2.Close(context.Background()) }()
	s2.mu.Lock()
	s2.indices["doris_r73_bm25_idx"] = idxSch
	s2.mu.Unlock()
	opts := transpiler.TranspilerOptions{}
	reqWithUntranslatableDLS := &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hello"}}},
		AliasFilter: &esast.Query{
			Script: &esast.ScriptQuery{Script: esast.ScriptSpec{Source: "int x = 0; for (int i = 0; i < 3; i++) { x += i; } return x > 1;"}},
		},
	}
	s2.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSch, reqWithUntranslatableDLS, &opts)
	if bm25SQLQueries.Load() != 0 || opts.CorpusBM25Stats != nil {
		t.Fatalf("expected BM25 stats pre-scan to abort when alias/DLS filter cannot translate cleanly, queries=%d stats=%#v", bm25SQLQueries.Load(), opts.CorpusBM25Stats)
	}

	// Verify wire sanity on healthcheck
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rw := httptest.NewRecorder()
	s.Handler().ServeHTTP(rw, req)
	if rw.Code == 0 {
		t.Fatalf("unexpected status 0")
	}
	_ = bytes.NewReader
}

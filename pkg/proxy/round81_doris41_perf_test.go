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
	"encoding/json"
	"errors"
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

func TestRound81_Doris41_EmptyIndexEvolutionAndScopedCacheInvalidation(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_db", mb, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{
		AutoPartitionInterval: "day",
		VectorANNMode:         "hnsw",
	})
	srv.queryCache.mu.Lock()
	srv.queryCache.ttl = time.Minute
	srv.queryCache.mu.Unlock()
	h := srv.Handler()

	// Create an empty index (no @timestamp, no dense_vector) and another index whose cache must stay warm.
	reqEmpty := httptest.NewRequest(http.MethodPut, "/r81_empty_evolve", strings.NewReader(`{}`))
	recEmpty := httptest.NewRecorder()
	h.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusOK {
		t.Fatalf("expected 200 creating empty index, got %d: %s", recEmpty.Code, recEmpty.Body.String())
	}

	reqOther := httptest.NewRequest(http.MethodPut, "/r81_other_cached", strings.NewReader(`{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`))
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("expected 200 creating other index, got %d: %s", recOther.Code, recOther.Body.String())
	}

	// Warm query cache entry for r81_other_cached.
	cachedReq := &esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}}
	srv.queryCache.Put([]string{"r81_other_cached"}, cachedReq, map[string]any{"ok": true})

	// Index first doc with @timestamp and dense_vector into previously empty index.
	docReq := httptest.NewRequest(http.MethodPut, "/r81_empty_evolve/_doc/1?refresh=true", strings.NewReader(`{"@timestamp":"2026-12-17T00:00:00Z","vec":[1.0,0.0],"msg":"hello"}`))
	docRec := httptest.NewRecorder()
	h.ServeHTTP(docRec, docReq)
	if docRec.Code != http.StatusCreated && docRec.Code != http.StatusOK {
		t.Fatalf("expected 201/200 indexing into evolved empty index, got %d: %s", docRec.Code, docRec.Body.String())
	}

	srv.mu.RLock()
	evolved := srv.indices["r81_empty_evolve"]
	srv.mu.RUnlock()
	if evolved == nil {
		t.Fatalf("expected evolved schema for r81_empty_evolve")
	}
	if evolved.AutoPartitionColumn == "@timestamp" {
		t.Fatalf("empty index dynamic evolution must not poison AutoPartitionColumn to @timestamp")
	}
	if evolved.VectorANNColumns["f__vec"] {
		t.Fatalf("empty index dynamic evolution must not mark dynamically ALTERed vec column as USING ANN")
	}

	// Evolving an existing index dynamically must NOT wipe unrelated index caches.
	docOther := httptest.NewRequest(http.MethodPut, "/r81_other_cached/_doc/1?refresh=true", strings.NewReader(`{"msg":"v","extra":42}`))
	recDocOther := httptest.NewRecorder()
	h.ServeHTTP(recDocOther, docOther)
	if recDocOther.Code != http.StatusCreated && recDocOther.Code != http.StatusOK {
		t.Fatalf("unexpected status on other index doc write: %d: %s", recDocOther.Code, recDocOther.Body.String())
	}

	// Re-warm other index, evolve r81_empty_evolve again with a new dynamic field, verify other cache survives.
	srv.queryCache.Put([]string{"r81_other_cached"}, cachedReq, map[string]any{"still": "warm"})
	docReq2 := httptest.NewRequest(http.MethodPut, "/r81_empty_evolve/_doc/2?refresh=true", strings.NewReader(`{"msg":"two","dyn_num":9}`))
	recDoc2 := httptest.NewRecorder()
	h.ServeHTTP(recDoc2, docReq2)
	if recDoc2.Code != http.StatusCreated && recDoc2.Code != http.StatusOK {
		t.Fatalf("unexpected status on second evolve: %d: %s", recDoc2.Code, recDoc2.Body.String())
	}
	if entry, hit := srv.queryCache.Get([]string{"r81_other_cached"}, cachedReq); !hit || entry == nil {
		t.Fatalf("expected queryCache for unrelated index r81_other_cached to remain intact")
	}
}

func TestRound81_Doris41_HitsSelectProjectionDedupAndTimeoutHintCTEUnion(t *testing.T) {
	t.Parallel()

	// 1. injectHitsSelectColumns must not duplicate `_routing` when already projected (collapse/sort).
	collapseSQL := "SELECT `_id`, `_version`, `_source`, `_score`, `_total_hits` FROM (SELECT `_id`, `_version`, `_source`, `_routing`, `_score`, `_total_hits`, ROW_NUMBER() OVER (PARTITION BY `_routing` ORDER BY `_score` DESC) AS `_collapse_rn` FROM (SELECT `_id`, `_version`, `_source`, `_routing`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0) `_scored`) `_collapsed` WHERE `_collapse_rn` = 1 ORDER BY `_score` DESC LIMIT 10 OFFSET 0"
	injected, changed := injectHitsSelectColumns(collapseSQL, true, true)
	if !changed {
		t.Fatalf("expected raw_doc/routing injection to change SQL")
	}
	if strings.Contains(injected, "`_routing`, `_routing`") {
		t.Fatalf("duplicate `_routing` injected into collapse SQL:\n%s", injected)
	}
	if !strings.Contains(injected, "CAST(`_doc` AS STRING) AS `_raw_doc`") {
		t.Fatalf("expected _raw_doc leaf projection in:\n%s", injected)
	}

	// 2. injectHitsSelectColumns must match SkipSourceColumn ('' AS `_source`) so _routing is not dropped.
	skipSrcSQL := "SELECT `_id`, `_version`, '' AS `_source`, CAST(1.0 AS DOUBLE) AS `_score`, CAST(-1 AS BIGINT) AS `_total_hits` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 ORDER BY `_score` DESC LIMIT 5 OFFSET 0"
	injSkip, okSkip := injectHitsSelectColumns(skipSrcSQL, false, true)
	if !okSkip || !strings.Contains(injSkip, "'' AS `_source`, `_routing`, ") {
		t.Fatalf("expected `_routing` injected with SkipSourceColumn, got changed=%v sql:\n%s", okSkip, injSkip)
	}

	// 3. injectDorisQueryTimeoutHintR80 on CTE followed by parenthesized UNION ALL.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cteUnionSQL := "WITH `cte` AS (SELECT `_id` FROM `db`.`t`) (SELECT `_id` FROM `cte` WHERE `a` = 1) UNION ALL (SELECT `_id` FROM `cte` WHERE `b` = 2)"
	hinted := injectDorisQueryTimeoutHintR80(ctx, cteUnionSQL)
	if strings.Count(hinted, "SET_VAR(") != 1 {
		t.Fatalf("expected exactly 1 SET_VAR hint, got: %s", hinted)
	}
	if !strings.Contains(hinted, ") (SELECT /*+ SET_VAR(") {
		t.Fatalf("expected SET_VAR hint in first outer parenthesized SELECT, got: %s", hinted)
	}
}

func TestRound81_Doris41_PointCapMetaVariantAndLockFastPath(t *testing.T) {
	t.Parallel()

	// 1. E-7412 VARIANT error in GetDocByID/GetDocsByIDs must NOT poison tableColCapSkipRawDoc or set tableColCapSkipDeleteSign on candidate 1.
	var sawDeleteSignQuery atomic.Bool
	db := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if strings.Contains(query, "CAST(`_doc` AS STRING)") {
			return r65SQLMockSpec{queryEr: errors.New("Error 1105 (HY000): [E-7412] Invalid type for variant column")}
		}
		if strings.Contains(query, "`__DORIS_DELETE_SIGN__`") {
			sawDeleteSignQuery.Store(true)
			return r65SQLMockSpec{queryEr: errors.New("Unknown column '__DORIS_DELETE_SIGN__'")}
		}
		return r65SQLMockSpec{
			cols: []string{"_id", "_version", "_source", "_routing"},
			rows: [][]driver.Value{{"doc-1", int64(2), `{"k":"v"}`, "r1"}},
		}
	})
	be := NewDorisSQLBackend(db, nil)

	hit, found, err := be.GetDocByID(context.Background(), "es_db", "r81_pt", "doc-1")
	if err != nil || !found || hit == nil {
		t.Fatalf("GetDocByID failed: found=%v err=%v", found, err)
	}
	if sawDeleteSignQuery.Load() {
		t.Fatalf("did not expect __DORIS_DELETE_SIGN__ candidate to be needed")
	}
	be.tableColCapsMu.RLock()
	mask := be.tableColCaps["es_db\x00r81_pt"]
	be.tableColCapsMu.RUnlock()
	if mask&tableColCapSkipRawDoc != 0 {
		t.Fatalf("transient VARIANT error in GetDocByID poisoned tableColCapSkipRawDoc: mask=%d", mask)
	}
	if mask&tableColCapSkipDeleteSign != 0 {
		t.Fatalf("successful non-delete-sign query must not set tableColCapSkipDeleteSign: mask=%d", mask)
	}

	batch, err := be.GetDocsByIDs(context.Background(), "es_db", "r81_pt", []string{"doc-1"})
	if err != nil || len(batch) != 1 {
		t.Fatalf("GetDocsByIDs failed: len=%d err=%v", len(batch), err)
	}
	be.tableColCapsMu.RLock()
	maskAfterBatch := be.tableColCaps["es_db\x00r81_pt"]
	be.tableColCapsMu.RUnlock()
	if maskAfterBatch&tableColCapSkipRawDoc != 0 {
		t.Fatalf("transient VARIANT error in GetDocsByIDs poisoned tableColCapSkipRawDoc: mask=%d", maskAfterBatch)
	}

	// 2. When __DORIS_DELETE_SIGN__ was actually queried and missing, record tableColCapSkipDeleteSign.
	be.recordPointTableColCapsWithMetaR81(context.Background(), "es_db", "r81_nods", []string{"_id", "_version", "_source"}, false, true)
	be.tableColCapsMu.RLock()
	dsMask := be.tableColCaps["es_db\x00r81_nods"]
	be.tableColCapsMu.RUnlock()
	if dsMask&tableColCapSkipDeleteSign == 0 {
		t.Fatalf("expected tableColCapSkipDeleteSign when __DORIS_DELETE_SIGN__ failed, got mask=%d", dsMask)
	}
}

type failLoadOnceDupBackendR81 struct {
	*MemoryBackend
	failStreamLoad atomic.Bool
}

func (b *failLoadOnceDupBackendR81) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if b.failStreamLoad.Load() {
		return errors.New("injected transient -235 BE overload")
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func TestRound81_Doris41_DuplicateKeyWriteBeforePruneAndReindexRouting(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	bk := &failLoadOnceDupBackendR81{MemoryBackend: mb}
	srv := NewServer("es_db", bk, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate"})
	h := srv.Handler()

	recIdx := httptest.NewRecorder()
	h.ServeHTTP(recIdx, httptest.NewRequest(http.MethodPut, "/r81_dup", strings.NewReader(`{"mappings":{"properties":{"title":{"type":"keyword"}}}}`)))
	if recIdx.Code != http.StatusOK {
		t.Fatalf("create duplicate-key index failed: %d: %s", recIdx.Code, recIdx.Body.String())
	}

	// Seed docs d1, d2, d3.
	for _, id := range []string{"d1", "d2", "d3"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r81_dup/_doc/"+id+"?refresh=true", strings.NewReader(`{"title":"orig-`+id+`"}`)))
		if rec.Code != http.StatusCreated {
			t.Fatalf("seed put %s failed: %d: %s", id, rec.Code, rec.Body.String())
		}
	}

	// Inject transient Stream Load failure and attempt overwrite via single-doc PUT, _update, and _bulk.
	bk.failStreamLoad.Store(true)
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/r81_dup/_doc/d1?refresh=true", `{"title":"new-d1"}`},
		{http.MethodPost, "/r81_dup/_update/d2?refresh=true", `{"doc":{"title":"new-d2"}}`},
		{http.MethodPost, "/r81_dup/_bulk?refresh=true", "{\"index\":{\"_index\":\"r81_dup\",\"_id\":\"d3\"}}\n{\"title\":\"new-d3\"}\n"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
			t.Fatalf("%s %s unexpectedly succeeded under injected Stream Load failure", tc.method, tc.path)
		}
	}
	bk.failStreamLoad.Store(false)

	// Verify none of the original documents were deleted when Stream Load failed!
	for _, id := range []string{"d1", "d2", "d3"} {
		getRec := httptest.NewRecorder()
		h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/r81_dup/_doc/"+id, nil))
		if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "orig-"+id) {
			t.Fatalf("expected original %s preserved after transient Stream Load failure, got code=%d body=%s", id, getRec.Code, getRec.Body.String())
		}
	}

	// Now succeed with overwrite and verify clean replacement (single row per ID with new content).
	recBulk := httptest.NewRecorder()
	h.ServeHTTP(recBulk, httptest.NewRequest(http.MethodPost, "/r81_dup/_bulk?refresh=true",
		strings.NewReader("{\"index\":{\"_index\":\"r81_dup\",\"_id\":\"d1\"}}\n{\"title\":\"v2-d1\"}\n{\"index\":{\"_index\":\"r81_dup\",\"_id\":\"d2\"}}\n{\"title\":\"v2-d2\"}\n")))
	if recBulk.Code != http.StatusOK {
		t.Fatalf("overwrite bulk failed: %d: %s", recBulk.Code, recBulk.Body.String())
	}
	searchRec := httptest.NewRecorder()
	h.ServeHTTP(searchRec, httptest.NewRequest(http.MethodPost, "/r81_dup/_search", strings.NewReader(`{"query":{"match_all":{}}}`)))
	if searchRec.Code != http.StatusOK || !strings.Contains(searchRec.Body.String(), "v2-d1") || strings.Contains(searchRec.Body.String(), "orig-d1") {
		t.Fatalf("expected stale orig-d1 pruned after v2-d1 overwrite, got: %s", searchRec.Body.String())
	}

	// Verify _reindex writes _routing into physical shredded document too.
	recSrc := httptest.NewRecorder()
	h.ServeHTTP(recSrc, httptest.NewRequest(http.MethodPut, "/r81_rt_src/_doc/1?routing=tenant_a&refresh=true", strings.NewReader(`{"k":"v"}`)))
	if recSrc.Code != http.StatusCreated {
		t.Fatalf("seed routed src doc failed: %d", recSrc.Code)
	}
	recReindex := httptest.NewRecorder()
	h.ServeHTTP(recReindex, httptest.NewRequest(http.MethodPost, "/_reindex?refresh=true",
		strings.NewReader(`{"source":{"index":"r81_rt_src"},"dest":{"index":"r81_rt_dest"}}`)))
	if recReindex.Code != http.StatusOK {
		t.Fatalf("_reindex failed: %d: %s", recReindex.Code, recReindex.Body.String())
	}
	mb.mu.RLock()
	destTbl := srv.indices["r81_rt_dest"].DorisTable
	destRow := mb.tables[destTbl]["1"]
	mb.mu.RUnlock()
	if gotRt, _ := destRow["_routing"].(string); gotRt != "tenant_a" {
		t.Fatalf("expected _reindex to persist _routing=\"tenant_a\" into physical row, got %q", gotRt)
	}
}

func TestRound81_Doris41_EvictedBEsPreservedAndBM25SkipAndParallelCount(t *testing.T) {
	t.Parallel()

	// 1. SetDiscoveredBEs preserves unexpired eviction cooldown for active BEs and drops expired/removed ones.
	sl := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: "http://127.0.0.1:8030", Database: "es_db"})
	sl.AllowBEHosts([]string{"10.0.0.1", "10.0.0.2", "10.0.0.3"})
	sl.beMu.Lock()
	sl.evictedBEs = map[string]time.Time{
		"http://10.0.0.1:8040": time.Now().Add(20 * time.Second), // active + unexpired -> KEEP
		"http://10.0.0.2:8040": time.Now().Add(-5 * time.Second), // expired -> DROP
		"http://10.0.0.3:8040": time.Now().Add(20 * time.Second), // removed from list -> DROP
	}
	sl.beMu.Unlock()
	sl.SetDiscoveredBEs([]string{"http://10.0.0.1:8040", "http://10.0.0.2:8040"})
	sl.beMu.RLock()
	_, keep1 := sl.evictedBEs["http://10.0.0.1:8040"]
	_, drop2 := sl.evictedBEs["http://10.0.0.2:8040"]
	_, drop3 := sl.evictedBEs["http://10.0.0.3:8040"]
	sl.beMu.RUnlock()
	if !keep1 || drop2 || drop3 {
		t.Fatalf("unexpected evictedBEs preservation: keep1=%v drop2=%v drop3=%v", keep1, drop2, drop3)
	}

	// 2. BM25 cache: over-row-cap skips cleanly even when totalRows > 0, and non-score/size=0 queries skip scan.
	var bm25SQLCount atomic.Int32
	db := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		bm25SQLCount.Add(1)
		return r65SQLMockSpec{cols: []string{"total_docs"}, rows: [][]driver.Value{{int64(100)}}}
	})
	be := NewDorisSQLBackend(db, nil)
	srv := NewServer("es_db", be, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	sc := schema.CompileIndexSchema("es_db", "r81_bm25_skip", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":      {Type: "text"},
			"@timestamp": {Type: "date"},
		},
	})
	srv.bm25Cache.markOverRowCapWithGen(bm25TablePrefixR67("es_db", sc.DorisTable), 250000, time.Now(), 0, false)
	opts := transpiler.TranspilerOptions{ES8Compat: true}
	zero := 0
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}},
	}, &opts)
	srv.metrics.bm25Mu.Lock()
	overCapMetric := srv.metrics.bm25Outcomes["skipped_over_row_cap"]
	srv.metrics.bm25Mu.Unlock()
	if bm25SQLCount.Load() != 0 || overCapMetric != 1 {
		t.Fatalf("expected immediate skipped_over_row_cap without SQL, sqlCount=%d metric=%d", bm25SQLCount.Load(), overCapMetric)
	}

	// Clear over-row-cap and test size=0 + non-score sort skipping BM25 scans.
	srv.invalidateBM25ForIndexFullR68(sc.IndexName)
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, &esast.SearchRequest{
		Size:  &zero,
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}},
	}, &opts)
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, &esast.SearchRequest{
		Sort:  esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "@timestamp", Order: "desc"}}},
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}},
	}, &opts)
	if bm25SQLCount.Load() != 0 {
		t.Fatalf("expected 0 BM25 SQL scans when score is discarded (size=0 / non-score sort), got %d", bm25SQLCount.Load())
	}

	// 3. Proxy parallel count fires when transpiler emits score() + CAST(-1 AS BIGINT) AS `_total_hits`.
	srvSearch := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{
		ES8Compat:           true,
		UseDoris4SearchFunc: true,
	})
	defer func() { _ = srvSearch.Close(context.Background()) }()
	srvSearch.SetBM25Mode(BM25ModeDorisScore)
	hs := srvSearch.Handler()
	_ = doMockHTTP(t, hs, http.MethodPut, "/r81_score_cnt", `{"mappings":{"properties":{"title":{"type":"text"}}}}`)
	_ = doMockHTTP(t, hs, http.MethodPut, "/r81_score_cnt/_doc/1?refresh=true", `{"title":"doris search engine"}`)
	_ = doMockHTTP(t, hs, http.MethodPut, "/r81_score_cnt/_doc/2?refresh=true", `{"title":"doris analytics"}`)
	recS := doMockHTTP(t, hs, http.MethodPost, "/r81_score_cnt/_search", `{"size":1,"query":{"match":{"title":"doris"}}}`)
	if recS.Code != http.StatusOK {
		t.Fatalf("search under doris-score failed: %d: %s", recS.Code, recS.Body.String())
	}
	var sr struct {
		Hits struct {
			Total struct {
				Value int64 `json:"value"`
			} `json:"total"`
			Hits []json.RawMessage `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(recS.Body.Bytes(), &sr); err != nil {
		t.Fatalf("decode search resp failed: %v", err)
	}
	if len(sr.Hits.Hits) != 1 || sr.Hits.Total.Value != 2 {
		t.Fatalf("expected 1 hit and exact total=2 (not -1) under doris-score parallel count, got hits=%d total=%d body=%s", len(sr.Hits.Hits), sr.Hits.Total.Value, recS.Body.String())
	}
}

func doMockHTTP(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Reader
	if body != "" {
		buf = bytes.NewReader([]byte(body))
	} else {
		buf = bytes.NewReader(nil)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, buf))
	return rec
}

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
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func mustParseURLR72(tb testing.TB, raw string) *url.URL {
	tb.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		tb.Fatalf("parse url %q: %v", raw, err)
	}
	return u
}

func TestRound72_IsDorisMissingTableErrorR72_Doris41(t *testing.T) {
	t.Parallel()

	if !isDorisMissingTableErrorR72(errors.New("Error 1105 (HY000): errCode = 2, detailMessage = Table [test_1] does not exist in database [es_yaml_e2e_1796422974].(line 1, pos 91)")) {
		t.Fatal("expected Doris 4.1 Error 1105 Table does not exist to be classified as missing table")
	}
	if !isDorisMissingTableErrorR72(errors.New("Error 1049: Unknown database 'es_yaml_e2e'")) {
		t.Fatal("expected Unknown database to be classified as missing table")
	}
	if !isDorisMissingTableErrorR72(errors.New("Database [es_db] does not exist")) {
		t.Fatal("expected Database does not exist to be classified as missing table")
	}
	if isDorisMissingTableErrorR72(errors.New("dial tcp 127.0.0.1:9030: connect: connection refused")) {
		t.Fatal("expected connection refused not to be classified as missing table")
	}
	if isDorisMissingTableErrorR72(context.DeadlineExceeded) {
		t.Fatal("expected context deadline exceeded not to be classified as missing table")
	}
}

func TestRound72_RewriteDorisArrayExists_LargeIntAndFloat(t *testing.T) {
	t.Parallel()

	raw := "WHERE array_exists(x -> x > 10, CAST(`arr_u64` AS ARRAY<LARGEINT>))"
	rewritten := rewriteDorisArrayExists(raw)
	if !strings.Contains(rewritten, "array_contains(array_exists(x -> x > 10,") {
		t.Fatalf("expected bare array_exists wrapped with array_contains(..., true), got: %s", rewritten)
	}

	alreadyWrapped := "WHERE array_contains(array_exists(x -> x > 1.5, `arr_f`), true)"
	rewrittenWrapped := rewriteDorisArrayExists(alreadyWrapped)
	if strings.Count(rewrittenWrapped, "array_contains(") != 1 {
		t.Fatalf("expected already wrapped array_exists not to double-wrap array_contains, got: %s", rewrittenWrapped)
	}
}

func TestRound72_TableColCapsIsolation_And_SourceFalseLiveDoc(t *testing.T) {
	t.Parallel()

	var selectMu sync.Mutex
	var queries []string
	var mode atomic.Int32 // 0: live _source:false with null delsign; 1: tombstone delsign=1

	db := openRound68MockDB(t, func(_ bool, query string, _ []driver.NamedValue) round68SQLSpec {
		selectMu.Lock()
		queries = append(queries, query)
		selectMu.Unlock()
		switch mode.Load() {
		case 1:
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_source", "_raw_doc", "__DORIS_DELETE_SIGN__"},
				rows: [][]driver.Value{{"doc-1", int64(2), nil, nil, int64(1)}},
			}
		default:
			if !strings.Contains(query, "_raw_doc") {
				return round68SQLSpec{
					cols: []string{"_id", "_version", "_source", "__DORIS_DELETE_SIGN__"},
					rows: [][]driver.Value{{"doc-1", int64(1), nil, int64(0)}},
				}
			}
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_source", "_raw_doc", "__DORIS_DELETE_SIGN__"},
				rows: [][]driver.Value{{"doc-1", int64(1), nil, nil, int64(0)}},
			}
		}
	})

	be := NewDorisSQLBackend(db, nil)
	ctx := context.Background()

	// Calling GetDocByID with WithSkipRawDocProjection(ctx, true) must NOT poison tableColCaps.
	skipCtx := WithSkipRawDocProjection(ctx, true)
	hit1, found1, err1 := be.GetDocByID(skipCtx, "es_db", "no_src_tbl", "doc-1")
	if err1 != nil || !found1 || hit1 == nil {
		t.Fatalf("expected live _source:false doc found with skipRawDoc, got hit=%v found=%v err=%v", hit1, found1, err1)
	}

	// Subsequent normal GetDocByID MUST still project _raw_doc.
	hit2, found2, err2 := be.GetDocByID(ctx, "es_db", "no_src_tbl", "doc-1")
	if err2 != nil || !found2 || hit2 == nil {
		t.Fatalf("expected live _source:false doc found on normal lookup, got hit=%v found=%v err=%v", hit2, found2, err2)
	}

	selectMu.Lock()
	if len(queries) < 2 {
		selectMu.Unlock()
		t.Fatalf("expected 2 SQL queries, got %d", len(queries))
	}
	if strings.Contains(queries[0], "_raw_doc") {
		selectMu.Unlock()
		t.Fatalf("expected first query with skipRawDoc=true to omit _raw_doc, got: %s", queries[0])
	}
	if !strings.Contains(queries[1], "_raw_doc") {
		selectMu.Unlock()
		t.Fatalf("expected second query without skipRawDoc NOT to be poisoned by tableColCaps, got: %s", queries[1])
	}
	selectMu.Unlock()

	// Real tombstone (__DORIS_DELETE_SIGN__ = 1) must still report found=false.
	mode.Store(1)
	_, foundDeleted, errDeleted := be.GetDocByID(ctx, "es_db", "no_src_tbl", "doc-1")
	if errDeleted != nil || foundDeleted {
		t.Fatalf("expected delSign=1 row to report found=false, got found=%v err=%v", foundDeleted, errDeleted)
	}
}

func TestRound72_PointReadErrorPropagation_And_AutoGenSkip(t *testing.T) {
	t.Parallel()

	var getDocCalls atomic.Int64
	var failPointLookup atomic.Bool
	failPointLookup.Store(true)

	db := openRound68MockDB(t, func(isExec bool, query string, _ []driver.NamedValue) round68SQLSpec {
		if !isExec && strings.Contains(query, "WHERE `_id` = ?") {
			getDocCalls.Add(1)
			if failPointLookup.Load() {
				return round68SQLSpec{err: errors.New("Error 2013: lost connection to MySQL server")}
			}
		}
		if !isExec && strings.Contains(query, "WHERE `_id` IN (") && failPointLookup.Load() {
			return round68SQLSpec{err: errors.New("Error 2013: lost connection to MySQL server")}
		}
		return round68SQLSpec{}
	})

	sqlBE := NewDorisSQLBackend(db, nil)
	srv := NewServer("es_db", sqlBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	idxSchema := schema.CompileIndexSchema("es_db", "items", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text"}},
	})
	srv.mu.Lock()
	srv.indices["items"] = idxSchema
	srv.mu.Unlock()

	handler := srv.Handler()

	// 1. PUT /items/_doc/1 with transient GetDocByID failure must return 5xx, not silently create.
	reqPut := httptest.NewRequest(http.MethodPut, "/items/_doc/1", strings.NewReader(`{"title":"hello"}`))
	wPut := httptest.NewRecorder()
	handler.ServeHTTP(wPut, reqPut)
	if wPut.Code < 500 {
		t.Fatalf("expected 5xx on PutDoc when GetDocByID fails transiently, got %d body=%s", wPut.Code, wPut.Body.String())
	}

	// 2. POST /items/_mget with transient GetDocsByIDs failure must propagate error per item.
	reqMGet := httptest.NewRequest(http.MethodPost, "/items/_mget", strings.NewReader(`{"ids":["1","2"]}`))
	wMGet := httptest.NewRecorder()
	handler.ServeHTTP(wMGet, reqMGet)
	if wMGet.Code == http.StatusOK {
		var mgetResp map[string]any
		if err := json.Unmarshal(wMGet.Body.Bytes(), &mgetResp); err == nil {
			docs, _ := mgetResp["docs"].([]any)
			if len(docs) == 0 {
				t.Fatalf("expected mget error items, got %s", wMGet.Body.String())
			}
			first, _ := docs[0].(map[string]any)
			if first["error"] == nil {
				t.Fatalf("expected mget item error on transient GetDocsByIDs failure, got %v", first)
			}
		}
	}

	// 3. POST /items/_bulk update/delete with transient failure must report item error (not silent not_found).
	bulkBody := `{"delete":{"_index":"items","_id":"1"}}` + "\n"
	reqBulk := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(bulkBody))
	wBulk := httptest.NewRecorder()
	handler.ServeHTTP(wBulk, reqBulk)
	var bulkResp map[string]any
	if err := json.Unmarshal(wBulk.Body.Bytes(), &bulkResp); err != nil {
		t.Fatalf("decode bulk resp: %v", err)
	}
	if errorsFlag, _ := bulkResp["errors"].(bool); !errorsFlag {
		t.Fatalf("expected bulk errors=true on transient GetDocsByIDs failure, got %s", wBulk.Body.String())
	}

	// 4. POST /items/_doc (auto-generated ID without OCC) skips GetDocByID lookup even when GetDocByID would fail.
	beforeAuto := getDocCalls.Load()
	reqAuto := httptest.NewRequest(http.MethodPost, "/items/_doc", strings.NewReader(`{"title":"auto"}`))
	wAuto := httptest.NewRecorder()
	handler.ServeHTTP(wAuto, reqAuto)
	if wAuto.Code != http.StatusCreated {
		t.Fatalf("expected auto-ID POST to succeed (201) without point read, got %d body=%s", wAuto.Code, wAuto.Body.String())
	}
	if getDocCalls.Load() != beforeAuto {
		t.Fatalf("expected auto-ID POST not to call GetDocByID, calls grew %d -> %d", beforeAuto, getDocCalls.Load())
	}
}

func TestRound72_UpdateByQueryBatchedDeletes_And_PerIndexCacheInvalidation(t *testing.T) {
	t.Parallel()

	var deleteQueriesMu sync.Mutex
	var deleteQueries []string

	db := openRound68MockDB(t, func(isExec bool, query string, args []driver.NamedValue) round68SQLSpec {
		if isExec && strings.Contains(strings.ToUpper(query), "DELETE FROM") {
			deleteQueriesMu.Lock()
			deleteQueries = append(deleteQueries, fmt.Sprintf("%s args=%d", query, len(args)))
			deleteQueriesMu.Unlock()
			return round68SQLSpec{}
		}
		if !isExec && strings.Contains(query, "COUNT(*)") {
			return round68SQLSpec{cols: []string{"cnt"}, rows: [][]driver.Value{{int64(3)}}}
		}
		if !isExec && strings.Contains(query, "FROM `es_db`.`idx_a`") {
			if strings.Contains(query, "`_id` IN (") {
				return round68SQLSpec{
					cols: []string{"_id", "_version", "_source", "_raw_doc", "__DORIS_DELETE_SIGN__"},
					rows: [][]driver.Value{
						{"d1", int64(1), `{"tag":"old"}`, `{"tag":"old"}`, int64(0)},
						{"d2", int64(1), `{"tag":"old"}`, `{"tag":"old"}`, int64(0)},
						{"d3", int64(1), `{"tag":"old"}`, `{"tag":"old"}`, int64(0)},
					},
				}
			}
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_source", "_raw_doc", "_score", "__total_hits"},
				rows: [][]driver.Value{
					{"d1", int64(1), `{"tag":"old"}`, `{"tag":"old"}`, float64(1.0), int64(3)},
					{"d2", int64(1), `{"tag":"old"}`, `{"tag":"old"}`, float64(1.0), int64(3)},
					{"d3", int64(1), `{"tag":"old"}`, `{"tag":"old"}`, float64(1.0), int64(3)},
				},
			}
		}
		return round68SQLSpec{}
	})

	sqlBE := NewDorisSQLBackend(db, nil)
	srv := NewServer("es_db", sqlBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	for _, name := range []string{"idx_a", "idx_b"} {
		sc := schema.CompileIndexSchema("es_db", name, &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}},
		})
		srv.mu.Lock()
		srv.indices[name] = sc
		srv.mu.Unlock()
	}

	// Seed per-index query cache entries for idx_a and idx_b.
	srv.queryCache.Configure(time.Minute, 100)
	srv.queryCache.Put([]string{"idx_a"}, &esast.SearchRequest{}, map[string]any{"hits": 1})
	srv.queryCache.Put([]string{"idx_b"}, &esast.SearchRequest{}, map[string]any{"hits": 2})

	req := httptest.NewRequest(http.MethodPost, "/idx_a/_update_by_query", strings.NewReader(`{
		"query": {"match_all": {}},
		"script": {"source": "ctx.op = 'delete'", "lang": "painless"}
	}`))
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on _update_by_query delete, got %d body=%s", w.Code, w.Body.String())
	}

	deleteQueriesMu.Lock()
	if len(deleteQueries) != 1 || !strings.Contains(deleteQueries[0], "args=3") {
		deleteQueriesMu.Unlock()
		t.Fatalf("expected 1 batched DELETE covering 3 doc IDs, got %v", deleteQueries)
	}
	deleteQueriesMu.Unlock()

	if _, okA := srv.queryCache.Get([]string{"idx_a"}, &esast.SearchRequest{}); okA {
		t.Fatalf("expected idx_a query cache to be invalidated")
	}
	if _, okB := srv.queryCache.Get([]string{"idx_b"}, &esast.SearchRequest{}); !okB {
		t.Fatalf("expected idx_b query cache to stay warm when only idx_a mutated")
	}
}

func TestRound72_StreamLoad_UnknownFastFail_Scheme_DBEscape_ZeroCopy(t *testing.T) {
	t.Parallel()

	var seenPath string
	var uploadCalls atomic.Int64
	var pollCount atomic.Int64
	var receivedChunks [][]byte
	var chunkMu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/_stream_load"):
			seenPath = r.URL.Path
			body, _ := io.ReadAll(r.Body)
			chunkMu.Lock()
			receivedChunks = append(receivedChunks, body)
			chunkMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if uploadCalls.Add(1) <= 2 {
				_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"PREPARE","Message":"in prepare"}`))
				return
			}
			_, _ = w.Write([]byte(`{"Status":"Success"}`))
		case strings.Contains(r.URL.Path, "/get_load_state"):
			n := pollCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"state":"UNKNOWN"}`))
				return
			}
			_, _ = w.Write([]byte(`{"state":"VISIBLE"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: srv.URL,
		User:           "root",
		Database:       "My-Es_DB",
		MaxBatchBytes:  25,
		MaxRetries:     1,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     time.Millisecond,
	})

	payload := []byte("{\"id\":1}\n\n{\"id\":2}\n{\"id\":3}\n")
	if err := cli.LoadNDJSON(context.Background(), "orders", payload, true); err != nil {
		t.Fatalf("expected StreamLoad recovery after UNKNOWN fast-fail, got: %v", err)
	}
	if seenPath != "/api/My-Es_DB/orders/_stream_load" {
		t.Fatalf("expected DB name case/hyphen preserved in path, got %q", seenPath)
	}
	if pollCount.Load() > 3 {
		t.Fatalf("expected fast-fail on UNKNOWN without 20 polls, got pollCount=%d", pollCount.Load())
	}
	chunkMu.Lock()
	if len(receivedChunks) < 3 {
		chunkMu.Unlock()
		t.Fatalf("expected multiple zero-copy NDJSON chunks for small MaxBatchBytes, got %d", len(receivedChunks))
	}
	chunkMu.Unlock()

	// ConfiguredBEScheme override must apply to ErrorURL validation too.
	beHTTPS := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "https://fe.example.com:8030",
		BEScheme:       "http",
		Database:       "es_db",
	})
	beHTTPS.AllowBEHosts([]string{"be.example.com"})
	if _, ok := beHTTPS.validateErrorDetailURL(mustParseURLR72(t, "http://be.example.com:8040/api/_load_error/1")); !ok {
		t.Fatalf("expected validateErrorDetailURL to honor ConfiguredBEScheme=http")
	}
	if _, ok := beHTTPS.validateErrorDetailURL(mustParseURLR72(t, "https://be.example.com:8040/api/_load_error/1")); ok {
		t.Fatalf("expected validateErrorDetailURL to reject https when ConfiguredBEScheme=http")
	}
}

func TestRound72_CatalogPersistence_RoundTrip_FiveEntities(t *testing.T) {
	t.Parallel()

	sharedMB := NewMemoryBackend(false)
	srv1 := NewServer("es_db", sharedMB, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv1.Close(context.Background()) })

	// Create backing index and snapshot repo for ISM & SLM.
	srv1.mu.Lock()
	srv1.indices["logs-01"] = schema.CompileIndexSchema("es_db", "logs-01", &esast.MappingSpec{})
	srv1.snapshotRepos["my_repo"] = map[string]any{"type": "fs"}
	srv1.mu.Unlock()

	h1 := srv1.Handler()
	doReq := func(h http.Handler, method, path, body string, want int) {
		var rBody io.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rBody)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s -> status %d (want %d): %s", method, path, w.Code, want, w.Body.String())
		}
	}

	doReq(h1, http.MethodPut, "/_search/pipeline/sp1", `{"request_processors":[]}`, http.StatusOK)
	doReq(h1, http.MethodPut, "/_plugins/_ism/policies/pol1", `{"policy":{"description":"p","default_state":"hot","states":[{"name":"hot","actions":[],"transitions":[]}]}}`, http.StatusCreated)
	doReq(h1, http.MethodPost, "/_plugins/_ism/add/logs-01", `{"policy_id":"pol1"}`, http.StatusOK)
	doReq(h1, http.MethodPut, "/_slm/policy/nightly", `{"schedule":"0 30 1 * * ?","name":"<nightly-{now/d}>","repository":"my_repo"}`, http.StatusOK)
	doReq(h1, http.MethodPut, "/_inference/text_embedding/emb1", `{"service":"elser","service_settings":{"num_allocations":1}}`, http.StatusOK)

	// Fresh server reading from shared catalog backend must hydrate all 5 entity types.
	srv2 := NewServer("es_db", sharedMB, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv2.Close(context.Background()) })
	if err := srv2.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("syncCatalogFromBackend failed: %v", err)
	}
	srv2.mu.RLock()
	if srv2.searchPipelines["sp1"] == nil ||
		srv2.ismPolicies["pol1"] == nil ||
		srv2.ismManagedIndices["logs-01"] == nil ||
		srv2.slmPolicies["nightly"] == nil ||
		srv2.inferenceEndpoints["emb1"] == nil {
		srv2.mu.RUnlock()
		t.Fatalf("expected all 5 entities hydrated after sync: sp=%v ismPol=%v ismIdx=%v slm=%v inf=%v",
			srv2.searchPipelines["sp1"] != nil,
			srv2.ismPolicies["pol1"] != nil,
			srv2.ismManagedIndices["logs-01"] != nil,
			srv2.slmPolicies["nightly"] != nil,
			srv2.inferenceEndpoints["emb1"] != nil)
	}
	srv2.mu.RUnlock()

	// Deletes on srv1 must propagate tombstones cleanly to srv2.
	doReq(h1, http.MethodDelete, "/_search/pipeline/sp1", "", http.StatusOK)
	doReq(h1, http.MethodPost, "/_plugins/_ism/remove/logs-01", "", http.StatusOK)
	doReq(h1, http.MethodDelete, "/_plugins/_ism/policies/pol1", "", http.StatusOK)
	doReq(h1, http.MethodDelete, "/_slm/policy/nightly", "", http.StatusOK)
	doReq(h1, http.MethodDelete, "/_inference/text_embedding/emb1", "", http.StatusOK)

	if err := srv2.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("second syncCatalogFromBackend failed: %v", err)
	}
	srv2.mu.RLock()
	stillPresent := srv2.searchPipelines["sp1"] != nil ||
		srv2.ismPolicies["pol1"] != nil ||
		srv2.ismManagedIndices["logs-01"] != nil ||
		srv2.slmPolicies["nightly"] != nil ||
		srv2.inferenceEndpoints["emb1"] != nil
	srv2.mu.RUnlock()
	if stillPresent {
		t.Fatalf("expected tombstoned entities removed from srv2 after sync")
	}
}

func TestRound72_BM25_UnderCapCache_And_DerivedTableFactoring(t *testing.T) {
	t.Parallel()

	var precountCount atomic.Int64
	var statsSQLSeen []string
	var sqlMu sync.Mutex

	db := openRound68MockDB(t, func(_ bool, query string, _ []driver.NamedValue) round68SQLSpec {
		if strings.Contains(query, "REGEXP_REPLACE") {
			sqlMu.Lock()
			statsSQLSeen = append(statsSQLSeen, query)
			sqlMu.Unlock()
			return round68SQLSpec{
				cols: []string{"__bm25_total_rows", "__bm25_n_0", "__bm25_avgdl_0", "__bm25_df_0_0", "__bm25_df_0_1", "__bm25_df_0_2"},
				rows: [][]driver.Value{{int64(25), int64(25), float64(4.0), int64(5), int64(6), int64(7)}},
			}
		}
		precountCount.Add(1)
		return round68SQLSpec{
			cols: []string{"__bm25_total_rows"},
			rows: [][]driver.Value{{int64(25)}},
		}
	})

	sqlBE := NewDorisSQLBackend(db, nil)
	srv := NewServer("es_db", sqlBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.SetBM25Mode(BM25ModeAuto)
	srv.SetBM25MaxRows(100)

	idxSchema := schema.CompileIndexSchema("es_db", "articles", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text"}},
	})
	srv.mu.Lock()
	srv.indices["articles"] = idxSchema
	srv.mu.Unlock()

	opts1 := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSchema, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "alpha beta gamma"}}},
	}, &opts1)
	if precountCount.Load() != 1 {
		t.Fatalf("expected 1 COUNT(*) precount on cold cache, got %d", precountCount.Load())
	}

	sqlMu.Lock()
	if len(statsSQLSeen) != 1 || !strings.Contains(statsSQLSeen[0], "AS `__bm25_base`") {
		sqlMu.Unlock()
		t.Fatalf("expected factored derived table `__bm25_base` in BM25 stats SQL, got: %v", statsSQLSeen)
	}
	if regexCnt := strings.Count(statsSQLSeen[0], "REGEXP_REPLACE"); regexCnt != 2 {
		sqlMu.Unlock()
		t.Fatalf("expected exactly 2 REGEXP_REPLACE calls for 1 field with 3 terms via derived table factoring, got %d in %s", regexCnt, statsSQLSeen[0])
	}
	sqlMu.Unlock()

	// Different term set on the same under-cap table must reuse underCap cache and skip COUNT(*).
	opts2 := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSchema, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "delta epsilon"}}},
	}, &opts2)
	if precountCount.Load() != 1 {
		t.Fatalf("expected cached under-cap COUNT(*) to be reused without second precount, got %d", precountCount.Load())
	}

	// Table invalidation must clear under-cap cache so next distinct query re-checks COUNT(*).
	srv.invalidateBM25ForIndexR67("articles")
	opts3 := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSchema, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "zeta"}}},
	}, &opts3)
	if precountCount.Load() != 2 {
		t.Fatalf("expected COUNT(*) re-run after invalidation, got %d", precountCount.Load())
	}
}

func BenchmarkSubAggAttachmentR72(b *testing.B) {
	const numBuckets = 500
	parentRows := make([]AggRow, 0, numBuckets)
	sumRows := make([]AggRow, 0, numBuckets)
	pctRows := make([]AggRow, 0, numBuckets)
	distRows := make([]AggRow, 0, numBuckets)
	for i := 0; i < numBuckets; i++ {
		bk := fmt.Sprintf("tenant_%04d", i)
		parentRows = append(parentRows, AggRow{BucketKey: bk, DocCount: 10})
		sumRows = append(sumRows, AggRow{BucketKey: bk, DocCount: 10, Value: float64(i * 2), Weight: 1})
		pctRows = append(pctRows, AggRow{BucketKey: bk + "\x1f50.0", DocCount: 10, Value: float64(i), Weight: 1})
		distRows = append(distRows, AggRow{BucketKey: bk, DocCount: 5})
	}
	bucketsByAgg := map[string][]AggRow{
		"tenants":                      parentRows,
		"tenants.total":                sumRows,
		"tenants.pct":                  pctRows,
		"tenants.str_s":                distRows,
		"tenants.str_s._sstats_count":  sumRows,
		"tenants.str_s._sstats_dist:a": distRows,
	}
	aggs := map[string]esast.AggSpec{
		"tenants": {
			Terms: &esast.TermsAggSpec{Field: "tenant", Size: numBuckets},
			Aggs: map[string]esast.AggSpec{
				"total": {Sum: &esast.MetricAggSpec{Field: "amount"}},
				"pct":   {Percentiles: &esast.PercentilesAggSpec{Field: "amount", Percents: []float64{50.0}}},
				"str_s": {StringStats: &esast.MetricAggSpec{Field: "tenant"}},
			},
		},
	}
	idxSchema := schema.CompileIndexSchema("es_db", "bench", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tenant": {Type: "keyword"},
			"amount": {Type: "double"},
		},
	})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := buildAggsMapWithSchema("bench", "", aggs, bucketsByAgg, 5000, nil, idxSchema)
		if len(out) == 0 {
			b.Fatal("empty aggs output")
		}
	}
}

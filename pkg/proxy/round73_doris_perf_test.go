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
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r73ContainsFieldName(fields map[string]schema.FieldBinding, target string) bool {
	_, ok := fields[target]
	return ok
}

type r73CountingBatchBackend struct {
	*MemoryBackend
	mu             sync.Mutex
	getDocCalls    int
	getDocsCalls   int
	failUpsertErr  error
	failDeleteErr  error
	armAlterGate   atomic.Bool
	promoteStarted chan struct{}
	promoteRelease chan struct{}
}

func (b *r73CountingBatchBackend) GetDocByID(ctx context.Context, db, table, docID string) (*HitRow, bool, error) {
	b.mu.Lock()
	b.getDocCalls++
	b.mu.Unlock()
	return b.MemoryBackend.GetDocByID(ctx, db, table, docID)
}

func (b *r73CountingBatchBackend) GetDocsByIDs(ctx context.Context, db, table string, docIDs []string) (map[string]HitRow, error) {
	b.mu.Lock()
	b.getDocsCalls++
	b.mu.Unlock()
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, docIDs)
}

func (b *r73CountingBatchBackend) UpsertCatalogEntry(ctx context.Context, db string, entry CatalogEntry) error {
	if b.failUpsertErr != nil {
		return b.failUpsertErr
	}
	return b.MemoryBackend.UpsertCatalogEntry(ctx, db, entry)
}

func (b *r73CountingBatchBackend) DeleteCatalogEntry(ctx context.Context, db, entityType, entityKey string) error {
	if b.failDeleteErr != nil {
		return b.failDeleteErr
	}
	return b.MemoryBackend.DeleteCatalogEntry(ctx, db, entityType, entityKey)
}

func (b *r73CountingBatchBackend) ExecDDL(ctx context.Context, ddl string) error {
	if b.armAlterGate.Load() && b.promoteStarted != nil && strings.Contains(strings.ToUpper(ddl), "ALTER TABLE") {
		select {
		case b.promoteStarted <- struct{}{}:
		default:
		}
		if b.promoteRelease != nil {
			select {
			case <-b.promoteRelease:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func TestRound73_ShowDataTelemetryCacheAndDoris41Fallback(t *testing.T) {
	t.Parallel()
	var useSeen atomic.Bool
	var showDataQueries atomic.Int64
	db := openR65MockDB(t, func(kind, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if kind == "exec" && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "USE ") {
			useSeen.Store(true)
			return r65SQLMockSpec{}
		}
		showDataQueries.Add(1)
		switch {
		case strings.Contains(query, "SHOW DATA FROM"):
			return r65SQLMockSpec{queryEr: errors.New("Error 1064 (HY000): syntax error near FROM")}
		case strings.TrimSpace(query) == "SHOW DATA" || strings.Contains(query, "*/ SHOW DATA"):
			if useSeen.Load() {
				return r65SQLMockSpec{
					cols: []string{"TableName", "Size", "ReplicaCount", "RowCount", "RemoteSize"},
					rows: [][]driver.Value{
						{"orders", "4.00 MB", "1", "250", "0.00 B"},
						{"Total", "4.00 MB", "1", "250", "0.00 B"},
					},
				}
			}
			return r65SQLMockSpec{queryEr: errors.New("Error 1046 (3D000): No database selected")}
		default:
			return r65SQLMockSpec{}
		}
	})
	be := NewDorisSQLBackend(db, nil)

	m1, err := be.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil {
		t.Fatalf("ShowDataTelemetry USE+SHOW DATA fallback failed: %v", err)
	}
	if m1["orders"].RowCount != 250 || m1["orders"].SizeBytes <= 0 {
		t.Fatalf("unexpected ShowDataTelemetry orders row: %+v", m1["orders"])
	}
	countAfterFirst := showDataQueries.Load()

	// Second call within 2s TTL must hit cache without firing SQL queries.
	m2, err := be.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil {
		t.Fatalf("cached ShowDataTelemetry failed: %v", err)
	}
	if m2["orders"].RowCount != 250 || showDataQueries.Load() != countAfterFirst {
		t.Fatalf("expected cached hit with zero extra queries (got %d vs %d)", showDataQueries.Load(), countAfterFirst)
	}

	// Case 2: information_schema.tables fallback when SHOW DATA paths fail.
	db2 := openR65MockDB(t, func(kind, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if strings.Contains(strings.ToLower(query), "information_schema.tables") {
			return r65SQLMockSpec{
				cols: []string{"tablename", "size", "rowcount"},
				rows: [][]driver.Value{{"events", int64(8192), int64(77)}},
			}
		}
		if kind == "exec" {
			return r65SQLMockSpec{execEr: errors.New("use denied")}
		}
		return r65SQLMockSpec{queryEr: errors.New("No database selected")}
	})
	be2 := NewDorisSQLBackend(db2, nil)
	m3, err := be2.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil {
		t.Fatalf("information_schema.tables fallback failed: %v", err)
	}
	if m3["events"].RowCount != 77 || m3["events"].SizeBytes != 8192 {
		t.Fatalf("unexpected information_schema fallback row: %+v", m3["events"])
	}
}

func TestRound73_GetDocByIDSourceFalseAndTableColCaps(t *testing.T) {
	t.Parallel()
	// 1. _source: false (empty _source) + valid _raw_doc without delete column is NOT a tombstone.
	db1 := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if strings.Contains(query, "__DORIS_DELETE_SIGN__") {
			return r65SQLMockSpec{queryEr: errors.New("Unknown column '__DORIS_DELETE_SIGN__'")}
		}
		return r65SQLMockSpec{
			cols: []string{"_id", "_version", "_source", "_raw_doc", "_routing"},
			rows: [][]driver.Value{{"doc-1", int64(3), "", `{"title":"kept"}`, ""}},
		}
	})
	be1 := NewDorisSQLBackend(db1, nil)
	hit, found, err := be1.GetDocByID(context.Background(), "es_db", "t_src_false", "doc-1")
	if err != nil || !found || hit == nil {
		t.Fatalf("expected _source:false doc with _raw_doc to be found, got found=%v err=%v", found, err)
	}

	// 2. NULL _source without delete column still behaves as fallback_deleted; non-NULL "" _source without _raw_doc is kept (Round 78 Wave 2).
	db2 := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if strings.Contains(query, "__DORIS_DELETE_SIGN__") || strings.Contains(query, "CAST(`_doc`") {
			return r65SQLMockSpec{queryEr: errors.New("Unknown column")}
		}
		return r65SQLMockSpec{
			cols: []string{"_id", "_version", "_source"},
			rows: [][]driver.Value{{"doc-del", int64(4), nil}},
		}
	})
	be2 := NewDorisSQLBackend(db2, nil)
	_, foundDel, err := be2.GetDocByID(context.Background(), "es_db", "t_fallback_del", "doc-del")
	if err != nil || foundDel {
		t.Fatalf("expected fallback_deleted to report found=false, got found=%v err=%v", foundDel, err)
	}

	// 3. QueryHits learns missing _doc / _routing in tableColCaps and skips projecting them on next call.
	var seenQueries []string
	var mu sync.Mutex
	db3 := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		mu.Lock()
		seenQueries = append(seenQueries, query)
		mu.Unlock()
		if strings.Contains(query, "CAST(`_doc`") {
			return r65SQLMockSpec{queryEr: errors.New("Unknown column '_doc'")}
		}
		return r65SQLMockSpec{
			cols: []string{"_id", "_version", "_source", "_score", "_total_hits"},
			rows: [][]driver.Value{{"h1", int64(1), `{"k":"v"}`, float64(1), int64(1)}},
		}
	})
	be3 := NewDorisSQLBackend(db3, nil)
	qSQL := "SELECT `_id`, `_version`, `_source` FROM `es_db`.`t_caps` LIMIT 10"
	hits1, err := be3.QueryHits(context.Background(), qSQL)
	if err != nil || len(hits1) != 1 {
		t.Fatalf("first QueryHits failed: len=%d err=%v", len(hits1), err)
	}
	countBeforeSecond := len(seenQueries)
	hits2, err := be3.QueryHits(context.Background(), qSQL)
	if err != nil || len(hits2) != 1 {
		t.Fatalf("second QueryHits failed: len=%d err=%v", len(hits2), err)
	}
	if len(seenQueries)-countBeforeSecond != 1 {
		t.Fatalf("expected cached tableColCaps to avoid extra fallback query, queries added=%d", len(seenQueries)-countBeforeSecond)
	}
}

func TestRound73_StreamLoadSaltErrorsIsAndFilteredRows(t *testing.T) {
	t.Parallel()
	// 1. Unique crypto/rand process salt suffix included in batch labels.
	lbl1 := buildStreamLoadBatchLabelR68("tbl_a")
	if len(streamLoadInstanceSaltR73) < 6 || !strings.Contains(lbl1, "_"+streamLoadInstanceSaltR73+"_") {
		t.Fatalf("expected stream load label %q to embed instance salt %q", lbl1, streamLoadInstanceSaltR73)
	}

	// 2. errors.Is detects wrapped non-retryable Stream Load errors.
	wrapped := fmt.Errorf("batch failed: %w", context.Canceled)
	if !isNonRetryableStreamLoadErr(wrapped) {
		t.Fatalf("expected wrapped context.Canceled to be detected as non-retryable via errors.Is")
	}
	if !isNonRetryableStreamLoadErr(fmt.Errorf("wrapped: %w", context.DeadlineExceeded)) {
		t.Fatalf("expected wrapped context.DeadlineExceeded to be detected as non-retryable via errors.Is")
	}

	// 3. Publish Timeout + sync_refresh + poll VISIBLE with NumberFilteredRows > 0 must return error.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/es_db/t_filt/_stream_load" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Status":"Publish Timeout","Message":"filtered bad rows","NumberTotalRows":2,"NumberLoadedRows":1,"NumberFilteredRows":1,"ErrorURL":"http://` + r.Host + `/err"}`))
			return
		}
		if r.URL.Path == "/api/es_db/get_load_state" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"state":"VISIBLE","status":"Success"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	cl := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: ts.URL, User: "root", Database: "es_db"})
	cl.httpClient = ts.Client()
	err := cl.LoadNDJSON(context.Background(), "t_filt", []byte(`{"_id":"1"}`), true)
	if err == nil || !strings.Contains(err.Error(), "filtered 1/2 rows") {
		t.Fatalf("expected filtered rows error on VISIBLE Publish Timeout, got %v", err)
	}
}

func TestRound73_ESQLLimitOrderAndObservabilityImplicit200(t *testing.T) {
	t.Parallel()
	// 1. ES|QL LIMIT before WHERE/SORT must not be reordered past LIMIT.
	summary := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{
			"env":   "keyword",
			"score": "integer",
		},
	}
	plan := buildESQLSearchPushdownR72(
		[]string{"FROM logs_r73", "LIMIT 5", `WHERE env == "prod"`, "SORT score DESC"},
		map[string]any{},
		0,
		summary,
		nil,
	)
	if plan.pushedWhereStages[2] || len(plan.sort) != 0 || !plan.hasSize || plan.size != 5 {
		t.Fatalf("expected WHERE/SORT after LIMIT not to be pushed ahead of LIMIT, got %+v", plan)
	}

	// 2. Underscore allowlist + implicit 200 WriteHeader stripping X-Elastic-Product.
	for _, p := range []string{"/_plugins/_ppl", "/_ml/anomaly_detectors/_search", "/_query", "/_eql/search", "/_async_search", "/_opendistro/_security/authinfo", "/_search/pipeline"} {
		if got := normalizePromRouteLabelR67(p); got == "/_other" {
			t.Fatalf("expected underscore route %s not to collapse to /_other, got %q", p, got)
		}
	}
	rawRec := httptest.NewRecorder()
	scw := &statusCaptureWriterR67{
		ResponseWriter:         rawRec,
		suppressElasticProduct: true,
	}
	rawRec.Header().Set("X-Elastic-Product", "Elasticsearch")
	_, _ = scw.Write([]byte(`{"ok":true}`))
	if rawRec.Header().Get("X-Elastic-Product") != "" {
		t.Fatalf("expected implicit 200 Write to trigger stripElasticProductHeader and remove X-Elastic-Product")
	}
}

func TestRound73_QueryCachePrefixInvalidationAndRawFastPath(t *testing.T) {
	t.Parallel()
	qc := newQueryResultCache()
	qc.Configure(10*time.Second, 64)
	req := &esast.SearchRequest{}
	qc.PutWithMetaForAuth([]string{"idx_a\x00af:{\"term\":{\"k\":1}}"}, req, "scope", map[string]any{"took": 1}, nil)
	qc.PutWithMetaForAuth([]string{"idx_b"}, req, "scope", map[string]any{"took": 2}, nil)

	qc.InvalidateIndices("idx_a")
	if _, _, hit := qc.GetRawByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams([]string{"idx_a\x00af:{\"term\":{\"k\":1}}"}, req, "scope", nil)); hit {
		t.Fatalf("expected idx_a alias-filtered entry to be invalidated")
	}
	if rawB, _, hitB := qc.GetRawByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams([]string{"idx_b"}, req, "scope", nil)); !hitB || len(rawB) == 0 {
		t.Fatalf("expected idx_b cached raw JSON to remain warm")
	}

	srv := newR71PerfServer(t, NewMemoryBackend(false))
	h := srv.Handler()
	w := doR71HTTP(t, h, http.MethodPut, "/raw_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", w.Code, w.Body.String())
	}
	w = doR71HTTP(t, h, http.MethodPost, "/raw_idx/_doc/1?refresh=true", `{"k":"hello"}`)
	if w.Code != http.StatusCreated && w.Code != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", w.Code, w.Body.String())
	}
	w1 := doR71HTTP(t, h, http.MethodPost, "/raw_idx/_search", `{"query":{"term":{"k":"hello"}}}`)
	w2 := doR71HTTP(t, h, http.MethodPost, "/raw_idx/_search", `{"query":{"term":{"k":"hello"}}}`)
	if w1.Code != http.StatusOK || w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), `"hello"`) {
		t.Fatalf("expected raw cache fast path to serve valid JSON, got %d %s", w2.Code, w2.Body.String())
	}
}

func TestRound73_AsyncAutoPromoteDrainBackfillVersionAndBatching(t *testing.T) {
	t.Parallel()
	be := &r73CountingBatchBackend{
		MemoryBackend:  NewMemoryBackend(false),
		promoteStarted: make(chan struct{}, 1),
		promoteRelease: make(chan struct{}, 1),
	}
	srv := NewServer("es_r73", be, transpiler.TranspilerOptions{})
	srv.autoPromoteThreshold = 1
	closeOnce := sync.Once{}
	t.Cleanup(func() {
		closeOnce.Do(func() { _ = srv.Close(context.Background()) })
	})

	h := srv.Handler()
	w := doR71HTTP(t, h, http.MethodPut, "/batch_idx", `{"mappings":{"properties":{"cat":{"type":"keyword"}}}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", w.Code, w.Body.String())
	}
	for _, doc := range []struct {
		id, cat string
	}{
		{"d1", "books"},
		{"d2", "books"},
	} {
		w = doR71HTTP(t, h, http.MethodPost, "/batch_idx/_doc/"+doc.id+"?refresh=true",
			fmt.Sprintf(`{"cat":%q}`, doc.cat))
		if w.Code != http.StatusCreated && w.Code != http.StatusOK {
			t.Fatalf("index %s failed: %d", doc.id, w.Code)
		}
	}

	// Verify top_hits on size:0 search uses batched GetDocsByIDs rather than N+1 GetDocByID.
	be.mu.Lock()
	be.getDocCalls = 0
	be.getDocsCalls = 0
	be.mu.Unlock()
	w = doR71HTTP(t, h, http.MethodPost, "/batch_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_cat": {
				"terms": {"field": "cat"},
				"aggs": {"top": {"top_hits": {"size": 2}}}
			}
		}
	}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"d1"`) || !strings.Contains(w.Body.String(), `"d2"`) {
		t.Fatalf("top_hits search failed: %d %s", w.Code, w.Body.String())
	}
	be.mu.Lock()
	if be.getDocCalls != 0 || be.getDocsCalls == 0 {
		t.Fatalf("expected batched GetDocsByIDs (>0) and 0 GetDocByID calls in top_hits, got getDoc=%d getDocs=%d", be.getDocCalls, be.getDocsCalls)
	}
	be.mu.Unlock()

	// Seed a document with an unpromoted field ("extra") directly into storage, then verify
	// scheduleAutoPromoteFieldR73 runs asynchronously off the caller path and Close drains it.
	batchSc := srv.getOrCompileReadOnlySchema(context.Background(), "batch_idx")
	shreddedExtra, err := schema.ShredDocument(batchSc, "d3", 1, false, []byte(`{"cat":"books","extra":"dyn3"}`))
	if err != nil {
		t.Fatalf("ShredDocument d3 failed: %v", err)
	}
	if err := be.StreamLoad(context.Background(), batchSc.DorisTable, shreddedExtra, true); err != nil {
		t.Fatalf("StreamLoad d3 failed: %v", err)
	}
	be.armAlterGate.Store(true)
	srv.scheduleAutoPromoteFieldR73("batch_idx", "extra")
	<-be.promoteStarted
	close(be.promoteRelease)
	closeOnce.Do(func() {
		if err := srv.Close(context.Background()); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
	})
	if !r73ContainsFieldName(srv.getOrCompileReadOnlySchema(context.Background(), "batch_idx").Fields, "extra") {
		t.Fatalf("expected async auto-promote to complete before Close returned")
	}

	// Verify backfillIndexSchema preserves existing document version instead of incrementing h.Version+1.
	mem := NewMemoryBackend(false)
	srvV := newR71PerfServer(t, mem)
	hV := srvV.Handler()
	if wCreate := doR71HTTP(t, hV, http.MethodPut, "/ver_idx", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`); wCreate.Code != http.StatusOK {
		t.Fatalf("create ver_idx failed: %d %s", wCreate.Code, wCreate.Body.String())
	}
	sc := srvV.getOrCompileReadOnlySchema(context.Background(), "ver_idx")
	shredded, err := schema.ShredDocument(sc, "doc-v7", 7, false, []byte(`{"tag":"a"}`))
	if err != nil {
		t.Fatalf("ShredDocument failed: %v", err)
	}
	_ = mem.StreamLoad(context.Background(), sc.DorisTable, shredded, true)
	srvV.backfillIndexSchema(context.Background(), sc)
	got, found, _ := mem.GetDocByID(context.Background(), "es_r71", sc.DorisTable, "doc-v7")
	if !found || got.Version != 7 {
		t.Fatalf("expected backfillIndexSchema to preserve version 7, got found=%v version=%d", found, got.Version)
	}
}

func TestRound73_CatalogPersistenceSyncAndTargetedInvalidation(t *testing.T) {
	t.Parallel()
	sharedBE := &r73CountingBatchBackend{MemoryBackend: NewMemoryBackend(false)}
	var logBuf bytes.Buffer
	logHandler := slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})

	srv1 := NewServer("es_cat", sharedBE, transpiler.TranspilerOptions{})
	srv1.loggerMu.Lock()
	srv1.logger = slog.New(logHandler)
	srv1.loggerMu.Unlock()
	t.Cleanup(func() { _ = srv1.Close(context.Background()) })

	h1 := srv1.Handler()
	// Create all 5 newly persisted entities via HTTP handlers on srv1.
	reqs := [][3]string{
		{http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":[{"id":"r1","synonyms":"couch, sofa"}]}`},
		{http.MethodPut, "/_query_rules/qr1", `{"rules":[{"rule_id":"rule1","type":"pinned","criteria":[{"type":"exact","metadata":"promo","values":["x"]}],"actions":{"ids":["1"]}}]}`},
		{http.MethodPut, "/_security/role_mapping/rm1", `{"enabled":true,"roles":["admin"],"rules":{"field":{"username":"alice"}}}`},
		{http.MethodPut, "/_security/privilege", `{"app1":{"read":{"actions":["data:read/*"]}}}`},
		{http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/tok1", `{}`},
	}
	for _, rq := range reqs {
		w := doR71HTTP(t, h1, rq[0], rq[1], rq[2])
		if w.Code >= 300 {
			t.Fatalf("request %s %s failed: %d %s", rq[0], rq[1], w.Code, w.Body.String())
		}
	}

	// Sync into peer srv2 and verify all 5 entities exist in memory.
	srv2 := NewServer("es_cat", sharedBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv2.Close(context.Background()) })
	if err := srv2.catalogSyncer.Sync(context.Background()); err != nil {
		t.Fatalf("srv2 CatalogSyncer.Sync failed: %v", err)
	}
	srv2.mu.RLock()
	hasSyn := len(srv2.synonymSets["syn1"]) == 1
	hasQR := len(srv2.queryRulesets["qr1"]) == 1
	hasRM := srv2.securityRoleMappings["rm1"] != nil
	hasPriv := srv2.securityPrivileges["app1"]["read"] != nil
	hasTok := srv2.securityServiceTokens["elastic/fleet-server/tok1"] != nil
	srv2.mu.RUnlock()
	if !hasSyn || !hasQR || !hasRM || !hasPriv || !hasTok {
		t.Fatalf("expected all 5 entities synced (syn=%v qr=%v rm=%v priv=%v tok=%v)", hasSyn, hasQR, hasRM, hasPriv, hasTok)
	}

	// Targeted invalidation on index_seq_state must preserve unrelated idx_b query & shard caches.
	srv2.queryCache.Configure(10*time.Second, 64)
	searchReq := &esast.SearchRequest{Size: new(int)}
	srv2.queryCache.PutWithMetaForAuth([]string{"idx_a"}, searchReq, "s", map[string]any{"idx": "a"}, nil)
	srv2.queryCache.PutWithMetaForAuth([]string{"idx_b"}, searchReq, "s", map[string]any{"idx": "b"}, nil)
	rawA, _ := json.Marshal(map[string]any{"idx": "a"})
	rawB, _ := json.Marshal(map[string]any{"idx": "b"})
	srv2.storeRawAndRecordShardRequestCacheMissWithGenR84("k_a", []string{"idx_a"}, rawA, nil, srv2.shardRequestCacheGenR84())
	srv2.storeRawAndRecordShardRequestCacheMissWithGenR84("k_b", []string{"idx_b"}, rawB, nil, srv2.shardRequestCacheGenR84())

	_ = sharedBE.UpsertCatalogEntry(context.Background(), "es_cat", CatalogEntry{
		EntityType:     "index_seq_state",
		EntityKey:      "idx_a",
		PayloadJSON:    `{"next_seq_no":99}`,
		UpdatedEpochMs: 999999999,
	})
	if err := srv2.catalogSyncer.Sync(context.Background()); err != nil {
		t.Fatalf("incremental Sync failed: %v", err)
	}
	if _, _, hitA := srv2.queryCache.GetRawByDigestWithMeta(srv2.queryCache.BuildKeyDigestForAuthWithParams([]string{"idx_a"}, searchReq, "s", nil)); hitA {
		t.Fatalf("expected idx_a queryCache entry invalidated on index_seq_state update")
	}
	if _, _, hitB := srv2.queryCache.GetRawByDigestWithMeta(srv2.queryCache.BuildKeyDigestForAuthWithParams([]string{"idx_b"}, searchReq, "s", nil)); !hitB {
		t.Fatalf("expected unrelated idx_b queryCache entry preserved on idx_a seq_state update")
	}
	if _, _, sHitA := srv2.lookupAndRecordShardRequestCacheRawR77("k_a", nil); sHitA {
		t.Fatalf("expected idx_a shard cache entry invalidated")
	}
	if _, _, sHitB := srv2.lookupAndRecordShardRequestCacheRawR77("k_b", nil); !sHitB {
		t.Fatalf("expected unrelated idx_b shard cache entry preserved")
	}

	// Catalog persistence errors must log warnings rather than being silently ignored.
	sharedBE.failUpsertErr = errors.New("simulated catalog write failure")
	srv1.persistSynonymSetCatalogR73(context.Background(), "syn_err", []map[string]any{{"id": "1", "synonyms": "a,b"}})
	if !strings.Contains(logBuf.String(), "catalog persistence operation failed") {
		t.Fatalf("expected warning log on failed catalog upsert, got %q", logBuf.String())
	}
	sharedBE.failUpsertErr = nil
}

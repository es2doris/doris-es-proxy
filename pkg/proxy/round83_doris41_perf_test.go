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
	"errors"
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

type r83CutoffMockBackend struct {
	*MemoryBackend
	mu        sync.Mutex
	lastQuery string
	retTime   time.Time
}

func (m *r83CutoffMockBackend) QueryRows(_ context.Context, sqlStr string) ([]map[string]any, error) {
	m.mu.Lock()
	m.lastQuery = sqlStr
	ts := m.retTime
	m.mu.Unlock()
	return []map[string]any{{"cutoff": ts}}, nil
}

func TestRound83_Doris41_CutoffSQL_And_MonotonicCAS(t *testing.T) {
	t.Parallel()

	fixed := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	be := &r83CutoffMockBackend{MemoryBackend: NewMemoryBackend(false), retTime: fixed}
	srv := NewServer("es_db", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	sc := schema.CompileIndexSchema("es_db", "events", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	t1, _ := srv.nextBackfillCutoffR80(context.Background(), sc)
	t2, _ := srv.nextBackfillCutoffR80(context.Background(), sc)

	be.mu.Lock()
	q := be.lastQuery
	be.mu.Unlock()
	if !strings.Contains(q, "MILLISECONDS_ADD(") || strings.Contains(q, "INTERVAL 1 MILLISECOND") {
		t.Fatalf("unexpected Doris 4.1 cutoff SQL: %s", q)
	}
	if !t2.After(t1) {
		t.Fatalf("expected strictly monotonic cutoff timestamps when DB returns identical value, t1=%v t2=%v", t1, t2)
	}
}

func TestRound83_Doris41_StreamLoadTimezone_And_RunningAbortedRetry(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var sawTZ []string
	var labels []string
	putCount := 0
	beSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sawTZ = append(sawTZ, r.Header.Get("timezone"))
		labels = append(labels, r.Header.Get("label"))
		putCount++
		n := putCount
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("busy"))
			return
		}
		if n == 2 {
			_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"RUNNING","Message":"in flight"}`))
			return
		}
		_, _ = w.Write([]byte(`{"Status":"Success","NumberLoadedRows":1,"NumberFilteredRows":0}`))
	}))
	defer beSrv.Close()

	feSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/get_load_state") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"state":"ABORTED","status":"Success"}`))
			return
		}
		mu.Lock()
		sawTZ = append(sawTZ, r.Header.Get("timezone"))
		mu.Unlock()
		http.Redirect(w, r, beSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer feSrv.Close()

	client := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feSrv.URL,
		User:           "root",
		Database:       "es_db",
		Timeout:        5 * time.Second,
	})
	if err := client.LoadNDJSON(context.Background(), "tbl", []byte(`{"_id":"1"}`+"\n"), false); err != nil {
		t.Fatalf("expected RUNNING->ABORTED label rotation retry to succeed, got: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if putCount != 3 {
		t.Fatalf("expected 3 BE PUT attempts, got %d", putCount)
	}
	if labels[1] == labels[2] {
		t.Fatalf("expected rotated label after RUNNING->ABORTED, got same label %q", labels[1])
	}
	for i, tz := range sawTZ {
		if tz != "+00:00" {
			t.Fatalf("request %d missing timezone=+00:00 header, got %q", i, tz)
		}
	}
}

func TestRound83_Doris41_PointLookupDedup_TraceTimeout_And_WriteBeforePrune(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var queries []string
	db := openR65MockDB(t, func(kind, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if kind == "query" {
			mu.Lock()
			queries = append(queries, query)
			mu.Unlock()
			return r65SQLMockSpec{
				cols: []string{"_id", "_version", "_source"},
				rows: [][]driver.Value{{"1", int64(2), `{"k":"v"}`}},
			}
		}
		return r65SQLMockSpec{}
	})
	be := NewDorisSQLBackend(db, nil)
	ctx := WithTraceMeta(context.Background(), TraceMeta{Traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"})
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// Fast path: unpartitioned UNIQUE KEY omits ORDER BY _version.
	_, _, err := be.GetDocByID(ctx, "es_db", "plain_tbl", "1")
	if err != nil {
		t.Fatalf("plain GetDocByID failed: %v", err)
	}
	// Multi-row dedup path (AUTO PARTITION UNIQUE KEY or per-index DUPLICATE KEY) emits ORDER BY _version.
	_, _, err = be.GetDocByID(WithPointLookupMultiRowDedup(ctx, true), "es_db", "part_tbl", "1")
	if err != nil {
		t.Fatalf("dedup GetDocByID failed: %v", err)
	}
	_, err = be.GetDocsByIDs(WithPointLookupMultiRowDedup(ctx, true), "es_db", "part_tbl", []string{"1"})
	if err != nil {
		t.Fatalf("dedup GetDocsByIDs failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(queries) < 3 {
		t.Fatalf("expected 3 queries, got %d", len(queries))
	}
	if strings.Contains(queries[0], "ORDER BY `_version`") {
		t.Fatalf("expected plain UNIQUE KEY lookup without ORDER BY _version, got: %s", queries[0])
	}
	if !strings.Contains(queries[1], "ORDER BY `_version` DESC, `_indexed_at` DESC LIMIT 1") {
		t.Fatalf("expected dedup GetDocByID ORDER BY _version DESC, _indexed_at DESC, got: %s", queries[1])
	}
	if !strings.Contains(queries[2], "ORDER BY `_version` ASC, `_indexed_at` ASC") {
		t.Fatalf("expected dedup GetDocsByIDs ORDER BY _version ASC, _indexed_at ASC, got: %s", queries[2])
	}
	for i, q := range queries {
		if !strings.Contains(q, "SET_VAR(query_timeout=") || !strings.Contains(q, "traceparent=") {
			t.Fatalf("query %d missing timeout hint or trace comment: %s", i, q)
		}
	}

	// canUseWriteBeforePruneR81 returns true for @timestamp-partitioned UNIQUE KEY tables.
	srv := NewServer("es_db", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	partSchema := schema.CompileIndexSchema("es_db", "logs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}},
	})
	partSchema.TableKeyModel = "unique"
	partSchema.AutoPartitionColumn = "@timestamp"
	partSchema.AutoPartitionInterval = "day"
	if !srv.canUseWriteBeforePruneR81(partSchema) {
		t.Fatalf("expected canUseWriteBeforePruneR81=true for @timestamp auto-partitioned UNIQUE KEY table")
	}
}

func TestRound83_Doris41_CacheGen_CatalogSync_Retries_ShowDataRestore_And_BM25Zero(t *testing.T) {
	t.Parallel()

	// 1. QueryResultCache invalidationGen blocks stale store.
	qc := newQueryResultCache()
	qc.Configure(time.Minute, 16)
	req := &esast.SearchRequest{Size: new(int)}
	dk := qc.BuildKeyDigestForAuthWithParams([]string{"idx"}, req, "", nil)
	qc.InvalidateIndices("idx")
	qc.PutWithMetaByDigest(dk, []string{"idx"}, map[string]any{"hits": map[string]any{}}, nil)
	if _, _, hit := qc.GetRawByDigestWithMeta(dk); hit {
		t.Fatalf("expected stale PutWithMetaByDigest after InvalidateIndices to be rejected")
	}

	// 2. CatalogSyncer seeds seenDigests on local upsert so remote delete+purge evicts zombie entity.
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	sc := schema.CompileIndexSchema("es_db", "zombie_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	srv.mu.Lock()
	srv.indices["zombie_idx"] = sc
	srv.mu.Unlock()
	srv.persistIndex(context.Background(), "zombie_idx", sc)
	// Simulate remote delete + tombstone purge by removing the catalog entry directly.
	mem.mu.Lock()
	delete(mem.catalog, "index:zombie_idx")
	mem.mu.Unlock()
	if err := srv.catalogSyncer.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	srv.mu.RLock()
	_, stillExists := srv.indices["zombie_idx"]
	srv.mu.RUnlock()
	if stillExists {
		t.Fatalf("expected locally created and remotely purged index to be evicted")
	}

	// 3. _es_catalog mutations retry transient -235 TOO_MANY_VERSIONS.
	var upsertAttempts, deleteAttempts, purgeAttempts atomic.Int32
	catDB := openR65MockDB(t, func(kind, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if kind == "exec" && strings.Contains(query, "INSERT INTO") {
			if upsertAttempts.Add(1) <= 2 {
				return r65SQLMockSpec{execEr: errors.New("-235 TOO_MANY_VERSIONS")}
			}
			return r65SQLMockSpec{}
		}
		if kind == "exec" && strings.Contains(query, "payload_json") {
			if purgeAttempts.Add(1) <= 1 {
				return r65SQLMockSpec{execEr: errors.New("-235 TOO_MANY_VERSIONS")}
			}
			return r65SQLMockSpec{}
		}
		if kind == "exec" && strings.Contains(query, "DELETE FROM") {
			if deleteAttempts.Add(1) <= 1 {
				return r65SQLMockSpec{execEr: errors.New("-235 TOO_MANY_VERSIONS")}
			}
			return r65SQLMockSpec{}
		}
		return r65SQLMockSpec{}
	})
	catBE := NewDorisSQLBackend(catDB, nil)
	if err := catBE.UpsertCatalogEntry(context.Background(), "es_db", CatalogEntry{EntityType: "index", EntityKey: "i", PayloadJSON: "{}", UpdatedEpochMs: 1}); err != nil {
		t.Fatalf("UpsertCatalogEntry retry failed: %v", err)
	}
	if err := catBE.DeleteCatalogEntry(context.Background(), "es_db", "index", "i"); err != nil {
		t.Fatalf("DeleteCatalogEntry retry failed: %v", err)
	}
	if _, err := catBE.PurgeCatalogTombstones(context.Background(), "es_db", 10); err != nil {
		t.Fatalf("PurgeCatalogTombstones retry failed: err=%v", err)
	}
	if upsertAttempts.Load() != 3 || deleteAttempts.Load() != 2 || purgeAttempts.Load() != 2 {
		t.Fatalf("unexpected retry counts: upsert=%d delete=%d purge=%d", upsertAttempts.Load(), deleteAttempts.Load(), purgeAttempts.Load())
	}

	// 4. ShowDataTelemetry restores USE <defaultDB> when trimmedDB != defaultDB.
	var mu sync.Mutex
	var useStmts []string
	sdDB := openR65MockDB(t, func(kind, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if kind == "exec" && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "USE ") {
			mu.Lock()
			useStmts = append(useStmts, query)
			mu.Unlock()
			return r65SQLMockSpec{}
		}
		if kind == "query" && strings.Contains(query, "SHOW DATA") {
			return r65SQLMockSpec{
				cols: []string{"TableName", "Size", "ReplicaCount", "RowCount", "RemoteSize"},
				rows: [][]driver.Value{{"orders", "1.00 MB", "1", "10", "0.00 B"}},
			}
		}
		return r65SQLMockSpec{}
	})
	sdBE := NewDorisSQLBackend(sdDB, nil)
	sdBE.SetDefaultDB("es_default")
	if _, err := sdBE.ShowDataTelemetry(context.Background(), "es_other"); err != nil {
		t.Fatalf("ShowDataTelemetry failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(useStmts) != 2 || !strings.Contains(useStmts[0], "`es_other`") || !strings.Contains(useStmts[1], "`es_default`") {
		t.Fatalf("expected USE es_other then restore USE es_default, got: %v", useStmts)
	}

	// 5. bm25_cache short-circuits when precount returns 0 rows.
	var bmCalls atomic.Int32
	bmDB := openR65MockDB(t, func(kind, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if kind == "query" {
			bmCalls.Add(1)
			return r65SQLMockSpec{
				cols: []string{"__bm25_total_rows"},
				rows: [][]driver.Value{{int64(0)}},
			}
		}
		return r65SQLMockSpec{}
	})
	bmSrv := NewServer("es_db", NewDorisSQLBackend(bmDB, nil), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = bmSrv.Close(context.Background()) })
	bmSc := schema.CompileIndexSchema("es_db", "empty_bm", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"body": {Type: "text"}},
	})
	bmOpts := transpiler.TranspilerOptions{}
	bmSrv.populateCorpusBM25StatsWithCacheR67(context.Background(), bmSc, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}},
	}, &bmOpts)
	if len(bmOpts.CorpusBM25Stats) != 0 || bmCalls.Load() != 1 {
		t.Fatalf("expected 1 SQL call and empty stats on zero rows, got calls=%d stats=%+v", bmCalls.Load(), bmOpts.CorpusBM25Stats)
	}
}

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
	"github.com/go-sql-driver/mysql"
)

func TestRound69_SQLBackend_CatalogBucketsAndColCaps(t *testing.T) {
	t.Parallel()

	var ddlQueries []string
	var delSignProbes atomic.Int64
	var routingProbes atomic.Int64
	var plainQueries atomic.Int64
	db := openRound68MockDB(t, func(isExec bool, query string, _ []driver.NamedValue) round68SQLSpec {
		if isExec {
			ddlQueries = append(ddlQueries, query)
			return round68SQLSpec{}
		}
		if strings.Contains(query, "`__DORIS_DELETE_SIGN__`") {
			delSignProbes.Add(1)
			return round68SQLSpec{err: &mysql.MySQLError{Number: 1054, Message: "Unknown column '__DORIS_DELETE_SIGN__' in 'field list'"}}
		}
		if strings.Contains(query, "`_routing`") {
			routingProbes.Add(1)
			return round68SQLSpec{err: &mysql.MySQLError{Number: 1054, Message: "Unknown column '_routing' in 'field list'"}}
		}
		if strings.Contains(query, "FROM `es_db`.`dup_docs`") || strings.Contains(query, "FROM `es_db`.`other_docs`") {
			plainQueries.Add(1)
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_source"},
				rows: [][]driver.Value{{"doc-1", int64(2), `{"msg":"hello"}`}},
			}
		}
		return round68SQLSpec{}
	})

	sqlBE := NewDorisSQLBackend(db, nil)
	if err := sqlBE.InitCatalog(context.Background(), "es_db"); err != nil {
		t.Fatalf("InitCatalog failed: %v", err)
	}
	if len(ddlQueries) == 0 || !strings.Contains(ddlQueries[0], "BUCKETS 4") {
		t.Fatalf("expected _es_catalog DDL with BUCKETS 4, got: %v", ddlQueries)
	}

	// First GetDocByID uses non-hidden-column candidates first (0 __DORIS_DELETE_SIGN__ probes)
	// and probes/caches missing optional columns (_routing) per table.
	hit, found, err := sqlBE.GetDocByID(context.Background(), "es_db", "dup_docs", "doc-1")
	if err != nil || !found || hit == nil || hit.ID != "doc-1" {
		t.Fatalf("first GetDocByID failed: hit=%+v found=%v err=%v", hit, found, err)
	}
	if delSignProbes.Load() != 0 {
		t.Fatalf("expected 0 __DORIS_DELETE_SIGN__ probes when non-hidden candidates run first, got %d", delSignProbes.Load())
	}
	firstRoutingProbes := routingProbes.Load()
	if firstRoutingProbes == 0 {
		t.Fatalf("expected initial GetDocByID to probe _routing before caching caps")
	}

	// Seed a second table in cache to verify table-scoped DDL invalidation.
	if _, _, err := sqlBE.GetDocByID(context.Background(), "es_db", "other_docs", "doc-1"); err != nil {
		t.Fatalf("other_docs GetDocByID failed: %v", err)
	}
	probesAfterOther := routingProbes.Load()

	// Second GetDocByID and GetDocsByIDs skip _routing entirely using cached table caps.
	if _, _, err := sqlBE.GetDocByID(context.Background(), "es_db", "dup_docs", "doc-1"); err != nil {
		t.Fatalf("second GetDocByID failed: %v", err)
	}
	m, err := sqlBE.GetDocsByIDs(context.Background(), "es_db", "dup_docs", []string{"doc-1"})
	if err != nil || len(m) != 1 {
		t.Fatalf("GetDocsByIDs failed: %v %+v", err, m)
	}
	if routingProbes.Load() != probesAfterOther {
		t.Fatalf("expected cached column caps to eliminate extra _routing probes: want=%d got=%d", probesAfterOther, routingProbes.Load())
	}

	// ExecDDL invalidates ONLY the altered table's column capability cache.
	if err := sqlBE.ExecDDL(context.Background(), "ALTER TABLE `es_db`.`dup_docs` ADD COLUMN `extra` INT"); err != nil {
		t.Fatalf("ExecDDL failed: %v", err)
	}
	if _, _, err := sqlBE.GetDocByID(context.Background(), "es_db", "other_docs", "doc-1"); err != nil {
		t.Fatalf("other_docs GetDocByID post-DDL failed: %v", err)
	}
	if routingProbes.Load() != probesAfterOther {
		t.Fatalf("expected other_docs tableColCaps to survive dup_docs DDL: want=%d got=%d", probesAfterOther, routingProbes.Load())
	}
	if _, _, err := sqlBE.GetDocByID(context.Background(), "es_db", "dup_docs", "doc-1"); err != nil {
		t.Fatalf("post-DDL GetDocByID failed: %v", err)
	}
	if routingProbes.Load() <= probesAfterOther {
		t.Fatalf("expected ExecDDL on dup_docs to clear dup_docs tableColCaps cache and re-probe")
	}
}

type spyPhysicalDeleteBackendR69 struct {
	*MemoryBackend
	mu                sync.Mutex
	deleteIDsCalls    [][]string
	deleteBeforeCalls [][]string
	getDocsCalls      atomic.Int64
	streamLoadOpts    []StreamLoadOptions
	failStreamLoad    bool
	failDelete        bool
}

func (b *spyPhysicalDeleteBackendR69) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	b.getDocsCalls.Add(1)
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func (b *spyPhysicalDeleteBackendR69) DeleteDocsByIDs(ctx context.Context, db string, table string, ids []string) error {
	b.mu.Lock()
	b.deleteIDsCalls = append(b.deleteIDsCalls, append([]string(nil), ids...))
	fail := b.failDelete
	b.mu.Unlock()
	if fail {
		return errors.New("injected delete error")
	}
	// Remove physical rows from MemoryBackend store (tables + dupRows) so DUPLICATE KEY overwrites stay single-row.
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

func (b *spyPhysicalDeleteBackendR69) DeleteDocsByIDsBeforeR79(ctx context.Context, db string, table string, ids []string, cutoff time.Time) error {
	b.mu.Lock()
	b.deleteBeforeCalls = append(b.deleteBeforeCalls, append([]string(nil), ids...))
	fail := b.failDelete
	b.mu.Unlock()
	if fail {
		return errors.New("injected delete error")
	}
	return b.MemoryBackend.DeleteDocsByIDsBeforeR79(ctx, db, table, ids, cutoff)
}

func (b *spyPhysicalDeleteBackendR69) StreamLoadWithOptions(ctx context.Context, table string, ndjson []byte, syncRefresh bool, opts StreamLoadOptions) error {
	b.mu.Lock()
	b.streamLoadOpts = append(b.streamLoadOpts, opts)
	fail := b.failStreamLoad
	b.mu.Unlock()
	if fail {
		return errors.New("injected stream load failure")
	}
	return b.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func TestRound69_DebouncedSeqStateFlushAndLifecycle(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	srv.SetSeqStateFlushInterval(time.Hour) // prevent timer ticks; test deterministic flush triggers
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	h := srv.Handler()
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/seq_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil); st != http.StatusOK {
		t.Fatalf("create index failed: %d %s", st, body)
	}

	for _, id := range []string{"1", "2", "3"} {
		if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/seq_idx/_doc/"+id, `{"msg":"v1"}`, nil); st != http.StatusCreated {
			t.Fatalf("index doc %s failed: %d %s", id, st, body)
		}
	}

	// Buffered dirty seq state must not hit _es_catalog until flushed.
	entries, err := mb.LoadCatalogEntries(context.Background(), "es_db")
	if err != nil {
		t.Fatalf("LoadCatalogEntries failed: %v", err)
	}
	for _, e := range entries {
		if e.EntityType == "index_seq_state" && e.EntityKey == "seq_idx" {
			t.Fatalf("expected debounced seq state not yet flushed, got %+v", e)
		}
	}

	srv.FlushPendingIndexSeqStates(context.Background())
	readSeq := func() int64 {
		all, loadErr := mb.LoadCatalogEntries(context.Background(), "es_db")
		if loadErr != nil {
			t.Fatalf("LoadCatalogEntries: %v", loadErr)
		}
		for _, e := range all {
			if e.EntityType == "index_seq_state" && e.EntityKey == "seq_idx" {
				var st persistedIndexSeqState
				if err := json.Unmarshal([]byte(e.PayloadJSON), &st); err != nil {
					t.Fatalf("unmarshal seq state: %v", err)
				}
				return st.NextSeqNo
			}
		}
		return -1
	}
	if got := readSeq(); got != 3 {
		t.Fatalf("expected flushed NextSeqNo=3, got %d", got)
	}

	// Explicit _refresh flushes buffered seq state.
	for _, id := range []string{"4", "5"} {
		if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/seq_idx/_doc/"+id, `{"msg":"v2"}`, nil); st != http.StatusCreated {
			t.Fatalf("index doc %s failed: %d %s", id, st, body)
		}
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/seq_idx/_refresh", "", nil); st != http.StatusOK {
		t.Fatalf("_refresh failed: %d %s", st, body)
	}
	if got := readSeq(); got != 5 {
		t.Fatalf("expected NextSeqNo=5 after _refresh, got %d", got)
	}

	// Close() drains and flushes final dirty seq state.
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/seq_idx/_doc/6", `{"msg":"v3"}`, nil); st != http.StatusCreated {
		t.Fatalf("index doc 6 failed: %d %s", st, body)
	}
	if err := srv.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if got := readSeq(); got != 6 {
		t.Fatalf("expected NextSeqNo=6 after Close(), got %d", got)
	}
}

func TestRound69_InsertSkipsPhysicalDeleteAndDupKeyPreDeletes(t *testing.T) {
	t.Parallel()

	spy := &spyPhysicalDeleteBackendR69{MemoryBackend: NewMemoryBackend(false)}
	srv := NewServer("es_db", spy, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// 1. Unique Key brand-new insert must NOT trigger physicalDeleteDocs.
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/uniq_r69/_doc/d1", `{"title":"fresh"}`, nil); st != http.StatusCreated {
		t.Fatalf("unique insert failed: %d %s", st, body)
	}
	spy.mu.Lock()
	if len(spy.deleteIDsCalls) != 0 {
		spy.mu.Unlock()
		t.Fatalf("expected 0 physical delete calls on brand-new unique insert, got %+v", spy.deleteIDsCalls)
	}
	spy.mu.Unlock()

	// Delete + re-insert DOES reset MOW tombstone floor via DeleteDocsByIDs.
	if st, _, body := doR68ServerReq(t, h, http.MethodDelete, "/uniq_r69/_doc/d1", "", nil); st != http.StatusOK {
		t.Fatalf("delete d1 failed: %d %s", st, body)
	}
	spy.mu.Lock()
	afterDelCalls := len(spy.deleteIDsCalls)
	spy.mu.Unlock()
	if afterDelCalls != 1 {
		t.Fatalf("expected 1 physical delete call on delete, got %d", afterDelCalls)
	}

	// 2. Duplicate Key updates & partial updates prune prior duplicate rows via DeleteDocsByIDsBeforeR79 after StreamLoad.
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate", ReplicationNum: 1})
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/dup_r69/_doc/k1", `{"count":1}`, nil); st != http.StatusCreated {
		t.Fatalf("dup insert failed: %d %s", st, body)
	}
	spy.mu.Lock()
	beforeOverwrite := len(spy.deleteBeforeCalls)
	spy.mu.Unlock()
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/dup_r69/_doc/k1", `{"count":2}`, nil); st != http.StatusOK {
		t.Fatalf("dup overwrite failed: %d %s", st, body)
	}
	spy.mu.Lock()
	afterOverwrite := len(spy.deleteBeforeCalls)
	spy.mu.Unlock()
	if afterOverwrite != beforeOverwrite+1 {
		t.Fatalf("expected DUPLICATE KEY overwrite to call DeleteDocsByIDsBeforeR79 (%d -> %d)", beforeOverwrite, afterOverwrite)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/dup_r69/_update/k1", `{"doc":{"count":3}}`, nil); st != http.StatusOK {
		t.Fatalf("dup _update failed: %d %s", st, body)
	}
	spy.mu.Lock()
	afterUpdate := len(spy.deleteBeforeCalls)
	spy.mu.Unlock()
	if afterUpdate != afterOverwrite+1 {
		t.Fatalf("expected DUPLICATE KEY _update to call DeleteDocsByIDsBeforeR79 (%d -> %d)", afterOverwrite, afterUpdate)
	}

	// 3. Coalesced DUPLICATE KEY _bulk auto-ID index ops skip GetDocsByIDs pre-fetch, while explicit _id
	// prefetches & prunes prior duplicate rows after StreamLoad so duplicate rows are never left behind.
	srv.SetBulkCoalesce(5*time.Millisecond, DefaultBulkCoalesceMaxBytes)
	beforeAutoBulkGetDocs := spy.getDocsCalls.Load()
	autoBulkBody := "{\"index\":{\"_index\":\"dup_r69\"}}\n{\"count\":10}\n"
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/_bulk", autoBulkBody, nil); st != http.StatusOK {
		t.Fatalf("coalesced auto-ID dup bulk failed: %d %s", st, body)
	}
	if afterAutoBulkGetDocs := spy.getDocsCalls.Load(); afterAutoBulkGetDocs != beforeAutoBulkGetDocs {
		t.Fatalf("expected coalesced DUPLICATE KEY auto-ID _bulk index op to skip GetDocsByIDs pre-fetch (%d -> %d)", beforeAutoBulkGetDocs, afterAutoBulkGetDocs)
	}
	explicitBulk1 := "{\"index\":{\"_index\":\"dup_r69\",\"_id\":\"bulk-1\"}}\n{\"count\":10}\n"
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/_bulk?refresh=true", explicitBulk1, nil); st != http.StatusOK {
		t.Fatalf("coalesced explicit-ID dup bulk create failed: %d %s", st, body)
	}
	spy.mu.Lock()
	beforeBulkOverwrite := len(spy.deleteBeforeCalls)
	spy.mu.Unlock()
	explicitBulk2 := "{\"index\":{\"_index\":\"dup_r69\",\"_id\":\"bulk-1\"}}\n{\"count\":20}\n"
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/_bulk?refresh=true", explicitBulk2, nil); st != http.StatusOK {
		t.Fatalf("coalesced explicit-ID dup bulk overwrite failed: %d %s", st, body)
	}
	spy.mu.Lock()
	afterBulkOverwrite := len(spy.deleteBeforeCalls)
	spy.mu.Unlock()
	if afterBulkOverwrite != beforeBulkOverwrite+1 {
		t.Fatalf("expected coalesced explicit-ID DUPLICATE KEY _bulk overwrite to call DeleteDocsByIDsBeforeR79 (%d -> %d)", beforeBulkOverwrite, afterBulkOverwrite)
	}
}

func TestRound69_BackfillPreserveVersion_AndArrayPromotion(t *testing.T) {
	t.Parallel()

	spy := &spyPhysicalDeleteBackendR69{MemoryBackend: NewMemoryBackend(false)}
	srv := NewServer("es_db", spy, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// UNIQUE KEY backfill must NOT pre-delete live rows.
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/bf_uniq", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`, nil); st != http.StatusOK {
		t.Fatalf("create bf_uniq failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/bf_uniq/_doc/u1", `{"tag":"a"}`, nil); st != http.StatusCreated {
		t.Fatalf("index u1 failed: %d %s", st, body)
	}
	srv.mu.RLock()
	uniqSc := srv.indices["bf_uniq"]
	srv.mu.RUnlock()
	spy.mu.Lock()
	spy.deleteIDsCalls = nil
	spy.mu.Unlock()
	if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "bf_uniq", uniqSc); err != nil {
		t.Fatalf("backfill uniq failed: %v", err)
	}
	spy.mu.Lock()
	if len(spy.deleteIDsCalls) != 0 {
		spy.mu.Unlock()
		t.Fatalf("expected UNIQUE KEY backfill NOT to pre-delete rows, got %+v", spy.deleteIDsCalls)
	}
	spy.failStreamLoad = true
	spy.mu.Unlock()
	if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "bf_uniq", uniqSc); err == nil {
		t.Fatalf("expected backfillIndexSchemaPreserveVersionR63 to propagate StreamLoad error")
	}

	// DUPLICATE KEY backfill no longer pre-deletes rows before StreamLoadWithOptions (Round 78 Wave 2 preserves existing data until atomic overwrite) and passes TableKeyModel="duplicate".
	spy.mu.Lock()
	spy.failStreamLoad = false
	spy.streamLoadOpts = nil
	spy.mu.Unlock()
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate", ReplicationNum: 1})
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/bf_dup", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`, nil); st != http.StatusOK {
		t.Fatalf("create bf_dup failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/bf_dup/_doc/d1", `{"tag":"b"}`, nil); st != http.StatusCreated {
		t.Fatalf("index d1 failed: %d %s", st, body)
	}
	srv.mu.RLock()
	dupSc := srv.indices["bf_dup"]
	srv.mu.RUnlock()
	if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "bf_dup", dupSc); err != nil {
		t.Fatalf("backfill dup failed: %v", err)
	}
	spy.mu.Lock()
	delCount := len(spy.deleteIDsCalls)
	var lastOpts StreamLoadOptions
	if n := len(spy.streamLoadOpts); n > 0 {
		lastOpts = spy.streamLoadOpts[n-1]
	}
	spy.mu.Unlock()
	if delCount != 0 || lastOpts.TableKeyModel != "duplicate" {
		t.Fatalf("expected DUPLICATE KEY backfill without pre-delete + TableKeyModel=duplicate, delCount=%d opts=%+v", delCount, lastOpts)
	}
}

func TestRound69_CatalogSyncer_PropsLookbackAndShardCacheTTL(t *testing.T) {
	t.Parallel()

	mb := newMockProdExtBackendR67()
	srvA := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srvA.Close(context.Background()) })
	srvA.SetDorisDDLOptions(schema.DorisDDLOptions{
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
		VectorANNMode:         "hnsw",
		AllowUniqueKeyANN:     true,
		ReplicationNum:        1,
	})
	hA := srvA.Handler()
	if st, _, body := doR68ServerReq(t, hA, http.MethodPut, "/synced_props", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"vec":{"type":"dense_vector","dims":4,"similarity":"cosine"}}}}`, nil); st != http.StatusOK {
		t.Fatalf("create synced_props failed: %d %s", st, body)
	}

	// Replica B syncs from catalog and inherits persisted Doris physical properties.
	srvB := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srvB.Close(context.Background()) })
	if err := srvB.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("Replica B cold sync failed: %v", err)
	}
	srvB.mu.RLock()
	scB := srvB.indices["synced_props"]
	srvB.mu.RUnlock()
	if scB == nil || scB.TableKeyModel != "duplicate" || scB.AutoPartitionInterval != "day" || scB.AutoPartitionColumn != "@timestamp" || !scB.VectorANNActive || !scB.VectorNormalizeCosine {
		t.Fatalf("Replica B did not restore persisted Doris properties: %+v", scB)
	}

	// Peer index_seq_state advance invalidates BM25 cache and query cache.
	bm25Key := bm25TablePrefixR67("es_db", scB.DorisTable) + "key"
	srvB.bm25Cache.putWithGen(bm25Key, map[string]*transpiler.BM25FieldTermStats{
		"f": {TotalDocs: 1, AvgDL: 1, TermDocFreq: map[string]int64{"a": 1}},
	}, time.Now(), 0, false)
	srvB.queryCache.Put([]string{"synced_props"}, &esast.SearchRequest{}, map[string]any{"took": 1})
	_ = mb.UpsertCatalogEntry(context.Background(), "es_db", CatalogEntry{
		EntityType:     "index_seq_state",
		EntityKey:      "synced_props",
		PayloadJSON:    `{"next_seq_no":9}`,
		UpdatedEpochMs: srvB.catalogSyncer.LastEpochMs() + 5000,
	})
	if err := srvB.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("Replica B seq sync failed: %v", err)
	}
	if _, ok := srvB.bm25Cache.get(bm25Key, time.Now()); ok {
		t.Fatalf("expected index_seq_state sync to invalidate bm25Cache")
	}

	// Shard request cache TTL expiration check (without sleep).
	storeShardRequestCacheMapForTest(srvB, "ttl-k1", []string{"synced_props"}, map[string]any{"hits": 1}, nil)
	if _, _, ok := srvB.lookupAndRecordShardRequestCacheRawR77("ttl-k1", nil); !ok {
		t.Fatalf("expected fresh shardRequestCache hit")
	}
	st := srvB.getOrCreateShardRequestCacheR63()
	st.mu.Lock()
	entry := st.entries["ttl-k1"]
	entry.expiresAtNs = time.Now().Add(-time.Second).UnixNano()
	st.entries["ttl-k1"] = entry
	st.mu.Unlock()
	if _, _, ok := srvB.lookupAndRecordShardRequestCacheRawR77("ttl-k1", nil); ok {
		t.Fatalf("expected expired shardRequestCache entry to miss and be evicted")
	}
}

type cancelSpySearchBackendR69 struct {
	*DorisSQLBackend
	enteredSlow  chan struct{}
	enteredOnce  sync.Once
	gateSlow     chan struct{}
	slowCanceled atomic.Bool
}

func (b *cancelSpySearchBackendR69) QueryHits(ctx context.Context, querySQL string) ([]HitRow, error) {
	if strings.Contains(querySQL, "es_idx_fail") {
		select {
		case <-b.enteredSlow:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return nil, errors.New("backend boom")
	}
	if strings.Contains(querySQL, "es_idx_slow") {
		b.enteredOnce.Do(func() { close(b.enteredSlow) })
		select {
		case <-ctx.Done():
			b.slowCanceled.Store(true)
			return nil, ctx.Err()
		case <-b.gateSlow:
			return nil, nil
		}
	}
	return b.DorisSQLBackend.QueryHits(ctx, querySQL)
}

func TestRound69_DerivedDocFieldsAndParallelSearchFailFast(t *testing.T) {
	t.Parallel()

	// 1. Standard dynamic .keyword subfield (IgnoreAbove: 256) must NOT force _raw_doc projection.
	scPlain := schema.CompileIndexSchema("es_db", "plain", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"keyword": {Type: "keyword", IgnoreAbove: 256},
				},
			},
		},
	})
	if schemaHasDerivedDocFieldsR68(scPlain) {
		t.Fatalf("expected standard text+.keyword(ignore_above:256) NOT to force derived doc projection")
	}
	trueBool := true
	scPlain.DefaultIgnoreMalformed = &trueBool
	if !schemaHasDerivedDocFieldsR68(scPlain) {
		t.Fatalf("expected DefaultIgnoreMalformed=true to trigger derived doc projection")
	}

	// 2. Fail-fast parallel search cancellation across targets when one shard returns an error.
	db := openRound68MockDB(t, func(isExec bool, query string, _ []driver.NamedValue) round68SQLSpec {
		return round68SQLSpec{cols: []string{"_id", "_version", "_source"}}
	})
	spy := &cancelSpySearchBackendR69{
		DorisSQLBackend: NewDorisSQLBackend(db, nil),
		enteredSlow:     make(chan struct{}),
		gateSlow:        make(chan struct{}),
	}

	srv := NewServer("es_db", spy, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.mu.Lock()
	srv.indices["idx_fail"] = schema.CompileIndexSchema("es_db", "idx_fail", nil)
	srv.indices["idx_slow"] = schema.CompileIndexSchema("es_db", "idx_slow", nil)
	srv.indices["idx_fail"].DorisTable = "es_idx_fail"
	srv.indices["idx_slow"].DorisTable = "es_idx_slow"
	srv.mu.Unlock()

	h := srv.Handler()
	if st, _, _ := doR68ServerReq(t, h, http.MethodPost, "/idx_fail,idx_slow/_search", `{"query":{"match_all":{}}}`, nil); st != http.StatusInternalServerError {
		t.Fatalf("expected 500 when idx_fail errors, got %d", st)
	}
	if !spy.slowCanceled.Load() {
		t.Fatalf("expected fail-fast parallel search to cancel slow sibling target context")
	}
}

func TestRound69_StreamLoad_BESchemePublishTimeoutAndLabelRegen(t *testing.T) {
	t.Parallel()

	// 1. Decoupled BE scheme: HTTPS FE + BEScheme="http" allows http BE URLs.
	slScheme := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "https://fe1.internal:8443",
		BEScheme:       "http",
		User:           "root",
		Database:       "es_db",
	})
	slScheme.SetDiscoveredBEs([]string{"http://10.0.0.10:8040", "https://10.0.0.11:8440"})
	slScheme.beMu.RLock()
	bes := append([]string(nil), slScheme.explicitBEs...)
	slScheme.beMu.RUnlock()
	if len(bes) != 1 || bes[0] != "http://10.0.0.10:8040" {
		t.Fatalf("expected BEScheme=http to keep only http BEs, got %v", bes)
	}

	// 2. Transient retry regenerates label on Fail + handles SCHEMA_CHANGE/IS NOT NORMAL/TXN_CONFLICT/TABLET_NOT_FOUND + Publish Timeout get_load_state -> VISIBLE without re-upload.
	var labels []string
	var uploadCount atomic.Int64
	var loadStatePolls atomic.Int64
	feSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/get_load_state") {
			loadStatePolls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"state":"VISIBLE"}`))
			return
		}
		n := uploadCount.Add(1)
		labels = append(labels, r.Header.Get("label"))
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_, _ = w.Write([]byte(`{"Status":"Fail","Message":"TXN_CONFLICT table doing SCHEMA_CHANGE"}`))
		case 2:
			_, _ = w.Write([]byte(`{"Status":"Fail","Message":"tablet IS NOT NORMAL (TABLET_NOT_FOUND)"}`))
		default:
			_, _ = w.Write([]byte(`{"Status":"Publish Timeout","Message":"publish timed out"}`))
		}
	}))
	defer feSrv.Close()

	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feSrv.URL,
		User:           "root",
		Database:       "es_db",
		MaxRetries:     4,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
	})
	if err := sl.LoadNDJSON(context.Background(), "t_r69", []byte(`{"_id":"1"}`+"\n"), true); err != nil {
		t.Fatalf("expected Publish Timeout resolved via get_load_state VISIBLE to succeed, got: %v", err)
	}
	if uploadCount.Load() != 3 || loadStatePolls.Load() != 1 {
		t.Fatalf("expected 3 uploads + 1 get_load_state poll without 4th re-upload, got uploads=%d polls=%d", uploadCount.Load(), loadStatePolls.Load())
	}
	if len(labels) != 3 || labels[0] == labels[1] || labels[1] == labels[2] {
		t.Fatalf("expected fresh batchLabel regenerated on transient Fail retries, got %v", labels)
	}
}

func TestRound69_MetricsOutcomesAndBM25NoDoubleCount(t *testing.T) {
	t.Parallel()

	sqlDB := openRound68MockDB(t, func(isExec bool, query string, _ []driver.NamedValue) round68SQLSpec {
		if !isExec && strings.Contains(query, "__bm25_total_rows") && !strings.Contains(query, "__bm25_n_0") {
			return round68SQLSpec{
				cols: []string{"__bm25_total_rows"},
				rows: [][]driver.Value{{int64(2)}},
			}
		}
		if !isExec && strings.Contains(query, "__bm25_n_0") {
			return round68SQLSpec{
				cols: []string{"__bm25_total_rows", "__bm25_n_0", "__bm25_avgdl_0", "__bm25_df_0_0"},
				rows: [][]driver.Value{{int64(2), int64(2), float64(4.0), int64(1)}},
			}
		}
		return round68SQLSpec{}
	})
	sqlBE := NewDorisSQLBackend(sqlDB, nil)
	srv := NewServer("es_db", sqlBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.SetBM25Mode(BM25ModeAuto)
	srv.SetBM25MaxRows(100)

	// Fresh /metrics must expose pre-initialized outcome="error" counters at 0.
	_, _, promText := doR68ServerReq(t, srv.Handler(), http.MethodGet, "/metrics", "", nil)
	for _, want := range []string{
		`doris_es_proxy_bm25_corpus_scans_total{outcome="error"} 0`,
		`doris_es_proxy_catalog_syncs_total{outcome="error"} 0`,
	} {
		if !strings.Contains(promText, want) {
			t.Fatalf("expected %q in initial prometheus metrics:\n%s", want, promText)
		}
	}

	// BM25 fetch through *DorisSQLBackend must record SQL queries once per QueryRows call (2 total, not 4).
	scBM25 := schema.CompileIndexSchema("es_db", "bm25_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "text"}},
	})
	scBM25.DorisTable = "es_bm25"
	var bm25Req esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"match":{"msg":"alpha"}}}`), &bm25Req)
	var trOpts transpiler.TranspilerOptions
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), scBM25, &bm25Req, &trOpts)
	if got := srv.metrics.sqlDuration.count.Load(); got != 2 {
		t.Fatalf("expected exactly 2 recorded SQL queries (no double-count), got %d", got)
	}
}

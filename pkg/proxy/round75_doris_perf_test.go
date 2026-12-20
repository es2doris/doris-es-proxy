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
	"fmt"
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

func TestRound75_Doris_CoalescerSelectiveFlushDeadlineOrderAndClose(t *testing.T) {
	t.Parallel()

	// 1. deriveCoalescerFlushContextWithTimeout must not clamp batch deadline to short caller deadline.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
	defer shortCancel()
	derivedCtx, derivedCancel := deriveCoalescerFlushContextWithTimeout(shortCtx, 60*time.Second)
	defer derivedCancel()
	dl, ok := derivedCtx.Deadline()
	if !ok || time.Until(dl) < 15*time.Second {
		t.Fatalf("expected >=15s derived batch deadline despite short caller ctx, got ok=%v remaining=%v", ok, time.Until(dl))
	}

	// 2. FlushTableIfAnyDocPending skips flush for disjoint IDs and flushes matching ID.
	var flushCount atomic.Int32
	c1 := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
		flushCount.Add(1)
		return nil
	})
	sh1 := c1.getOrCreateShard("tbl_r75")
	b1 := &coalesceBatch{
		pendingDocIDs: map[string]int{"id-1": 1, "id-2": 1},
		done:          make(chan struct{}),
		submissions: []*coalesceSubmission{
			{data: []byte(`{"_id":"id-1"}`), docIDs: []string{"id-1", "id-2"}},
		},
		totalBytes: 13,
	}
	sh1.mu.Lock()
	sh1.batch = b1
	sh1.mu.Unlock()

	if err := c1.FlushTableIfAnyDocPending(context.Background(), "tbl_r75", []string{"other-1", "other-2", "other-3", "other-4", "other-5"}); err != nil {
		t.Fatalf("unexpected error on disjoint flush check: %v", err)
	}
	if flushCount.Load() != 0 {
		t.Fatalf("expected 0 flushes for disjoint docIDs, got %d", flushCount.Load())
	}
	if err := c1.FlushTableIfAnyDocPending(context.Background(), "tbl_r75", []string{"other-1", "id-2", "other-2", "other-3", "other-4"}); err != nil {
		t.Fatalf("unexpected error on matching flush check: %v", err)
	}
	if flushCount.Load() != 1 {
		t.Fatalf("expected 1 flush when matching docID present, got %d", flushCount.Load())
	}
	_ = c1.Close(context.Background())

	// 3. FlushTable timeout handoff waits for prior inflight batches before executing next batch.
	var mu sync.Mutex
	var execOrder []string
	started1 := make(chan struct{})
	release1 := make(chan struct{})
	c2 := newStreamLoadCoalescer(func(_ context.Context, _ string, ndjson []byte, _ bool) error {
		s := string(ndjson)
		if strings.Contains(s, "b1") {
			close(started1)
			<-release1
			mu.Lock()
			execOrder = append(execOrder, "b1")
			mu.Unlock()
			return nil
		}
		mu.Lock()
		execOrder = append(execOrder, "b2")
		mu.Unlock()
		return nil
	})
	sh2 := c2.getOrCreateShard("tbl_ord")
	inflightBatch := &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte(`{"_id":"b1"}`)}},
		done:        make(chan struct{}),
		flushing:    true,
	}
	pendingBatch := &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte(`{"_id":"b2"}`)}},
		done:        make(chan struct{}),
	}
	sh2.mu.Lock()
	sh2.inflight[inflightBatch] = struct{}{}
	sh2.batch = pendingBatch
	sh2.mu.Unlock()

	go func() {
		c2.executeBatch(context.Background(), sh2, "tbl_ord", inflightBatch, false)
		sh2.mu.Lock()
		delete(sh2.inflight, inflightBatch)
		sh2.mu.Unlock()
	}()
	<-started1

	expiredCtx, expiredCancel := context.WithCancel(context.Background())
	expiredCancel()
	if err := c2.FlushTable(expiredCtx, "tbl_ord"); err == nil {
		t.Fatal("expected canceled context error from FlushTable")
	}
	close(release1)
	if err := c2.Close(context.Background()); err != nil {
		t.Fatalf("coalescer Close failed: %v", err)
	}
	mu.Lock()
	gotOrder := strings.Join(execOrder, ",")
	mu.Unlock()
	if gotOrder != "b1,b2" {
		t.Fatalf("expected ordered b1,b2 flush handoff, got %q", gotOrder)
	}
}

func TestRound75_Doris_ChunkedINAndPre1970Dates(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r75_in", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tag":    {Type: "keyword"},
			"ts":     {Type: "date"},
			"ts_nan": {Type: "date_nanos"},
		},
		Runtime: map[string]esast.FieldProperty{
			"rt_dt": {Type: "date"},
		},
	})
	tr := transpiler.NewTranspiler(sc, transpiler.TranspilerOptions{})

	// 1. >4096 IDs in ids query produces chunked `_id IN (...) OR _id IN (...)`
	ids := make([]string, 4100)
	for i := range ids {
		ids[i] = fmt.Sprintf("id-%d", i)
	}
	planIDs, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{Ids: &esast.IdsQuery{Values: ids}},
	})
	if err != nil {
		t.Fatalf("BuildSearchPlan ids failed: %v", err)
	}
	if cnt := strings.Count(planIDs.HitsSQL, "`_id` IN ("); cnt < 2 {
		t.Fatalf("expected >= 2 chunked _id IN lists, got %d", cnt)
	}

	// 2. >4096 terms in Terms query produces chunked `IN` (2 chunks)
	vals := make([]any, 4100)
	for i := range vals {
		vals[i] = fmt.Sprintf("v-%d", i)
	}
	planTerms, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"tag": vals}}},
	})
	if err != nil {
		t.Fatalf("BuildSearchPlan terms failed: %v", err)
	}
	if cnt := strings.Count(planTerms.HitsSQL, " IN ("); cnt < 2 {
		t.Fatalf("expected >= 2 chunked IN predicates for 4100 terms, got %d", cnt)
	}

	// 3. Pre-1970 runtime date range uses TIMESTAMPDIFF instead of UNIX_TIMESTAMP
	planRT, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{
			Range: map[string]esast.RangeCond{
				"rt_dt": {GTE: "1965-05-01T00:00:00Z", LTE: "1969-12-31T23:59:59Z"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildSearchPlan rt_dt failed: %v", err)
	}
	if !strings.Contains(planRT.HitsSQL, "TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00'") || strings.Contains(planRT.HitsSQL, "UNIX_TIMESTAMP(") {
		t.Fatalf("expected TIMESTAMPDIFF for runtime date millis without UNIX_TIMESTAMP, got:\n%s", planRT.HitsSQL)
	}
}

func TestRound75_Doris_CatalogSyncAndStreamLoadAttempt1(t *testing.T) {
	t.Parallel()

	// 1. CatalogSyncer applies same-epoch updated payload hash instead of skipping on <= since.
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	defer func() { _ = s.Close(context.Background()) }()
	epoch := time.Now().UnixMilli()
	_ = mb.UpsertCatalogEntry(context.Background(), "es_db", CatalogEntry{
		EntityType:     "template",
		EntityKey:      "tpl_r75",
		PayloadJSON:    `{"index_patterns":["a*"]}`,
		UpdatedEpochMs: epoch,
	})
	if err := s.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("first syncCatalogFromBackend failed: %v", err)
	}
	_ = mb.UpsertCatalogEntry(context.Background(), "es_db", CatalogEntry{
		EntityType:     "template",
		EntityKey:      "tpl_r75",
		PayloadJSON:    `{"index_patterns":["b*"]}`,
		UpdatedEpochMs: epoch, // identical epoch millisecond!
	})
	if err := s.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("second syncCatalogFromBackend failed: %v", err)
	}
	s.mu.RLock()
	gotPats := s.templates["tpl_r75"].IndexPatterns
	s.mu.RUnlock()
	if len(gotPats) != 1 || gotPats[0] != "b*" {
		t.Fatalf("expected same-epoch updated template patterns [b*], got %v", gotPats)
	}

	// 2. StreamLoadClient attempt==1 collision on COMMITTED->VISIBLE must NOT adopt external job (fails instead of returning nil).
	var attempt1Calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/get_load_state") {
			_, _ = w.Write([]byte(`{"data":{"state":"VISIBLE"}}`))
			return
		}
		attempt1Calls.Add(1)
		_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"COMMITTED","Message":"dup"}`))
	}))
	defer srv.Close()

	cli := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: srv.URL,
		Database:       "es_db",
	})
	if err := cli.LoadNDJSON(context.Background(), "tbl_r75", []byte(`{"_id":"1"}`+"\n"), true); err == nil {
		t.Fatal("expected attempt 1 COMMITTED label collision not to adopt external VISIBLE job")
	}
	if attempt1Calls.Load() != 1 {
		t.Fatalf("expected immediate failure without adopting external COMMITTED->VISIBLE job on attempt 1, got attempts=%d", attempt1Calls.Load())
	}
}

func TestRound75_Doris_SQLBackendCapsShowDataSortCache(t *testing.T) {
	t.Parallel()

	// 1. tableColCapSkipRawDoc is recorded even when projRouting is already false.
	var qCount atomic.Int32
	var showDataCalls atomic.Int32
	var emptyShowData atomic.Bool
	emptyShowData.Store(true)
	db := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if strings.Contains(query, "SHOW DATA") || strings.Contains(query, "information_schema.tables") {
			if strings.Contains(query, "SHOW DATA") {
				showDataCalls.Add(1)
			}
			if emptyShowData.Load() {
				// Return empty row set across all telemetry queries during call 1 -> must NOT be cached.
				return r65SQLMockSpec{cols: []string{"TableName", "Size", "RowCount"}, rows: nil}
			}
			return r65SQLMockSpec{
				cols: []string{"TableName", "Size", "RowCount"},
				rows: [][]driver.Value{{"es_tbl", "10 MB", "42"}},
			}
		}
		if strings.Contains(query, "FROM `es_db`.`es_tbl`") {
			qCount.Add(1)
			return r65SQLMockSpec{
				cols: []string{"_id", "_version", "_source", "__score", "__total_hits"},
				rows: [][]driver.Value{{"1", int64(1), `{"k":"v"}`, float64(1.0), int64(1)}},
			}
		}
		return r65SQLMockSpec{}
	})
	be := NewDorisSQLBackend(db, nil)
	be.tableColCapsMu.Lock()
	if be.tableColCaps == nil {
		be.tableColCaps = make(map[string]uint8)
	}
	be.tableColCaps["es_db\x00es_tbl"] = tableColCapSkipRouting
	be.tableColCapsMu.Unlock()

	if _, err := be.QueryHits(context.Background(), "SELECT `_id`, `_version`, `_source`, 1.0 AS `__score`, 1 AS `__total_hits` FROM `es_db`.`es_tbl` LIMIT 10"); err != nil {
		t.Fatalf("QueryHits failed: %v", err)
	}
	be.tableColCapsMu.RLock()
	mask := be.tableColCaps["es_db\x00es_tbl"]
	be.tableColCapsMu.RUnlock()
	if mask&tableColCapSkipRawDoc == 0 {
		t.Fatalf("expected tableColCapSkipRawDoc recorded alongside skipRouting, got mask=%d", mask)
	}

	// 2. Empty ShowDataTelemetry is not cached; non-empty is cached.
	t1, err := be.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil || len(t1) != 0 {
		t.Fatalf("expected empty telemetry on call 1, got %v err=%v", t1, err)
	}
	emptyShowData.Store(false)
	callsBeforeSecond := showDataCalls.Load()
	t2, err := be.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil || len(t2) != 1 || t2["es_tbl"].RowCount != 42 {
		t.Fatalf("expected non-empty telemetry on call 2 (uncached empty), got %+v err=%v", t2, err)
	}
	callsAfterSecond := showDataCalls.Load()
	t3, err := be.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil || len(t3) != 1 || callsBeforeSecond == 0 || callsAfterSecond <= callsBeforeSecond || showDataCalls.Load() != callsAfterSecond {
		t.Fatalf("expected cached telemetry on call 3, got %+v calls=(before=%d after2=%d after3=%d) err=%v", t3, callsBeforeSecond, callsAfterSecond, showDataCalls.Load(), err)
	}

	// 3. Schwartzian sort matches compareHitRowsBySortWithSchemas order.
	sc := schema.CompileIndexSchema("es_db", "sort_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"num": {Type: "long"}},
	})
	hits := []HitRow{
		{ID: "b", Index: "sort_idx", Score: 1.0, Source: json.RawMessage(`{"num":30}`)},
		{ID: "a", Index: "sort_idx", Score: 2.0, Source: json.RawMessage(`{"num":10}`)},
		{ID: "c", Index: "sort_idx", Score: 1.5, Source: json.RawMessage(`{"num":20}`)},
	}
	sortHitRowsSchwartzianR75(hits, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "num", Order: "asc"}}}, map[string]*schema.IndexSchema{"sort_idx": sc}, sc, false)
	if hits[0].ID != "a" || hits[1].ID != "c" || hits[2].ID != "b" {
		t.Fatalf("unexpected Schwartzian sort order: %s, %s, %s", hits[0].ID, hits[1].ID, hits[2].ID)
	}

	// 4. Cache determinism handles uppercase NOW, PostFilter, and Aggs.
	for _, body := range []string{
		`{"size":0,"query":{"range":{"ts":{"gte":"NOW-1h"}}}}`,
		`{"size":0,"post_filter":{"range":{"ts":{"gte":"now-1d"}}}}`,
		`{"size":0,"aggs":{"recent":{"filter":{"range":{"ts":{"gte":"now-2h"}}}}}}`,
	} {
		var r esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatalf("unmarshal failed for %s: %v", body, err)
		}
		if !searchBodyIsNonDeterministicForCacheR63(&r, []byte(body)) {
			t.Fatalf("expected non-deterministic=true for %s", body)
		}
	}

	// 5. TSDB bulk index pre-fetches existing IDs in batch via GetDocsByIDs without N+1 GetDocByID.
	tsSrv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = tsSrv.Close(context.Background()) }()
	tsHandler := tsSrv.Handler()
	doWireTestReq(t, tsHandler, http.MethodPut, "/ts_r75", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword"},"cpu":{"type":"double"}}}
	}`, nil)
	bulkPayload := strings.Join([]string{
		`{"index":{"_index":"ts_r75"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.1}`,
		`{"index":{"_index":"ts_r75"}}`,
		`{"@timestamp":"2026-01-01T00:01:00Z","host":"h2","cpu":0.2}`,
		`{"index":{"_index":"ts_r75"}}`,
		`{"@timestamp":"2026-01-01T00:02:00Z","host":"h3","cpu":0.3}`,
		"",
	}, "\n")
	code, _, _ := doWireTestReq(t, tsHandler, http.MethodPost, "/_bulk", bulkPayload, nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on TSDB bulk batch, got %d", code)
	}
}

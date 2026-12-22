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
	"io"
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

func TestRound74_GetDocsByIDs_SourceDisabledAndTombstone(t *testing.T) {
	t.Parallel()

	var mode atomic.Int32
	db := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if !strings.Contains(query, "WHERE `_id` IN") {
			return r65SQLMockSpec{}
		}
		if mode.Load() == 0 {
			// Active _source:false rows without delete-sign column (nil _source, non-nil _id).
			// If _source is NULL without delSign column: treated as tombstone; live _source:false must use empty JSON "{}" or delSign=0.
			return r65SQLMockSpec{
				cols: []string{"_id", "_version", "_source", "_raw_doc", "__DORIS_DELETE_SIGN__"},
				rows: [][]driver.Value{
					{"live-nosrc", int64(1), nil, nil, int64(0)},
					{"dead-delsign", int64(2), `{"a":1}`, nil, int64(1)},
				},
			}
		}
		// Without delete sign col: non-null empty _source + nil _raw_doc is LIVE; null _source is DELETED.
		return r65SQLMockSpec{
			cols: []string{"_id", "_version", "_source", "_raw_doc", "_routing"},
			rows: [][]driver.Value{
				{"live-empty-src", int64(1), "", nil, ""},
				{"dead-null-src", int64(2), nil, `{"a":1}`, ""},
			},
		}
	})

	be := NewDorisSQLBackend(db, nil)
	ctx := context.Background()

	got, err := be.GetDocsByIDs(ctx, "es_db", "t_mget", []string{"live-nosrc", "dead-delsign"})
	if err != nil {
		t.Fatalf("GetDocsByIDs delSign failed: %v", err)
	}
	if _, ok := got["live-nosrc"]; !ok {
		t.Fatalf("expected live-nosrc (delSign=0) to be present")
	}
	if _, ok := got["dead-delsign"]; ok {
		t.Fatalf("expected dead-delsign (delSign=1) to be excluded")
	}

	mode.Store(1)
	got2, err := be.GetDocsByIDs(ctx, "es_db", "t_mget", []string{"live-empty-src", "dead-null-src"})
	if err != nil {
		t.Fatalf("GetDocsByIDs no-delSign failed: %v", err)
	}
	if _, ok := got2["live-empty-src"]; !ok {
		t.Fatalf("expected empty non-null _source to be live when delSign absent")
	}
	if _, ok := got2["dead-null-src"]; ok {
		t.Fatalf("expected null _source without delSign to be deleted")
	}
}

func TestRound74_ShowDataTelemetry_Doris41UsesSessionUseWithoutInvalidShowDataFrom(t *testing.T) {
	t.Parallel()

	var showDataFromCalled atomic.Bool
	var useSeen atomic.Bool
	db := openR65MockDB(t, func(kind, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if strings.Contains(query, "SHOW DATA FROM") {
			showDataFromCalled.Store(true)
			return r65SQLMockSpec{queryEr: errors.New("Error 1064: SHOW DATA FROM must not be sent first")}
		}
		if kind == "exec" && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "USE ") {
			useSeen.Store(true)
			return r65SQLMockSpec{}
		}
		if strings.TrimSpace(query) == "SHOW DATA" || strings.Contains(query, "*/ SHOW DATA") {
			if !useSeen.Load() {
				return r65SQLMockSpec{queryEr: errors.New("No database selected")}
			}
			return r65SQLMockSpec{
				cols: []string{"TableName", "Size", "ReplicaCount", "RowCount", "RemoteSize"},
				rows: [][]driver.Value{
					{"orders", "8.00 MB", "1", "400", "0.00 B"},
					{"Total", "8.00 MB", "1", "400", "0.00 B"},
				},
			}
		}
		return r65SQLMockSpec{}
	})

	be := NewDorisSQLBackend(db, nil)
	res, err := be.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil {
		t.Fatalf("ShowDataTelemetry failed: %v", err)
	}
	if res["orders"].RowCount != 400 {
		t.Fatalf("unexpected orders RowCount: %+v", res["orders"])
	}
	if showDataFromCalled.Load() {
		t.Fatalf("expected SHOW DATA FROM <db> NOT to be sent when USE <db> + SHOW DATA succeeds")
	}
}

func TestRound74_QueryHits_RoutingOnlyFallbackCandidate(t *testing.T) {
	t.Parallel()

	var seenQueries []string
	var mu sync.Mutex
	db := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		mu.Lock()
		seenQueries = append(seenQueries, query)
		mu.Unlock()
		if strings.Contains(query, "`_raw_doc`") {
			return r65SQLMockSpec{queryEr: errors.New("Error 1054 (42S22): Unknown column '_raw_doc' in 'field list'")}
		}
		return r65SQLMockSpec{
			cols: []string{"_id", "_version", "_source", "_routing", "_score", "_total_hits"},
			rows: [][]driver.Value{
				{"d1", int64(1), `{"k":"v"}`, "tenant-a", float64(1.0), int64(1)},
			},
		}
	})

	be := NewDorisSQLBackend(db, nil)
	hits, err := be.QueryHits(context.Background(), "SELECT `_id`, `_version`, `_source`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `es_db`.`r74_qhits`")
	if err != nil || len(hits) != 1 || hits[0].Routing != "tenant-a" {
		t.Fatalf("expected routing preserved via routing-only fallback candidate, hits=%+v err=%v", hits, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenQueries) != 3 || !strings.Contains(seenQueries[2], "`_routing`") || strings.Contains(seenQueries[2], "`_raw_doc`") {
		t.Fatalf("expected 3rd candidate to project _routing without _raw_doc, got %+v", seenQueries)
	}
}

func TestRound74_StreamLoad_TimeoutRetry_HTTP408_500_And_ErrorURLRedaction(t *testing.T) {
	t.Parallel()

	var slowCalls, fastCalls atomic.Int32
	unblockSlow := make(chan struct{})

	slowBE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := slowCalls.Add(1)
		if n == 1 {
			<-unblockSlow
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "boom-500")
	}))
	defer slowBE.Close()
	defer close(unblockSlow)

	fastBE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_stream_load") {
			n := fastCalls.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusRequestTimeout)
				_, _ = io.WriteString(w, "408 timeout")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Status":"Success","NumberLoadedRows":1}`)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer fastBE.Close()

	var feCalls atomic.Int32
	fe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := feCalls.Add(1)
		target := fastBE.URL
		if c == 1 {
			target = slowBE.URL
		}
		w.Header().Set("Location", target+r.URL.Path)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer fe.Close()

	cli := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: fe.URL,
		User:           "root",
		Database:       "es_db",
		Timeout:        250 * time.Millisecond,
		MaxRetries:     3,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     time.Millisecond,
	})
	if err := cli.LoadNDJSON(context.Background(), "orders", []byte(`{"_id":"1"}`+"\n"), false); err != nil {
		t.Fatalf("expected timeout + 408 retry failover to succeed, got %v", err)
	}
	if slowCalls.Load() < 1 || fastCalls.Load() < 2 {
		t.Fatalf("expected slow timeout + 408 retry sequence, slow=%d fast=%d", slowCalls.Load(), fastCalls.Load())
	}

	// Verify 500 triggers retry + BE eviction and ErrorURL userinfo is redacted.
	var err500Attempts atomic.Int32
	be500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err500Attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "transient 500")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Status":"Fail","Message":"bad data","ErrorURL":"http://admin:supersecret@127.0.0.1:8040/api/_load_error_log?file=1"}`)
	}))
	defer be500.Close()

	cli2 := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: be500.URL,
		User:           "root",
		Database:       "es_db",
		MaxRetries:     2,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     time.Millisecond,
	})
	err2 := cli2.LoadNDJSON(context.Background(), "orders", []byte(`{"_id":"1"}`+"\n"), false)
	if err2 == nil {
		t.Fatalf("expected Fail response error")
	}
	if err500Attempts.Load() < 2 {
		t.Fatalf("expected retry after HTTP 500, got %d attempts", err500Attempts.Load())
	}
	if strings.Contains(err2.Error(), "supersecret") || strings.Contains(err2.Error(), "admin:") {
		t.Fatalf("expected ErrorURL credentials redacted, got: %v", err2)
	}
}

func TestRound74_Coalescer_StrictPerShardFIFO_And_MemoryRelease(t *testing.T) {
	t.Parallel()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var mu sync.Mutex
	var order []string

	c := newStreamLoadCoalescer(func(_ context.Context, _ string, ndjson []byte, _ bool) error {
		s := strings.TrimSpace(string(ndjson))
		mu.Lock()
		order = append(order, s)
		idx := len(order)
		mu.Unlock()
		if idx == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		return nil
	})
	c.Configure(100*time.Millisecond, 1024*1024)
	defer func() { _ = c.Close(context.Background()) }()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := c.Submit(context.Background(), "t_fifo", []byte(`{"seq":1}`+"\n"), true); err != nil {
			t.Errorf("first Submit failed: %v", err)
		}
	}()
	<-firstStarted

	// Enqueue second batch while first is in-flight, then trigger FlushAll.
	sh := c.getOrCreateShard("t_fifo")
	sh.mu.Lock()
	b2 := &coalesceBatch{
		submissions:   []*coalesceSubmission{{data: []byte(`{"seq":2}` + "\n"), docIDs: []string{"2"}}},
		pendingDocIDs: map[string]int{"2": 1},
		totalBytes:    10,
		done:          make(chan struct{}),
	}
	sh.batch = b2
	sh.mu.Unlock()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := c.FlushAll(context.Background()); err != nil {
			t.Errorf("FlushAll failed: %v", err)
		}
	}()

	// Release first batch; second batch must only execute AFTER first completes.
	close(releaseFirst)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(order) != 2 || order[0] != `{"seq":1}` || order[1] != `{"seq":2}` {
		t.Fatalf("expected strict FIFO batch execution order, got %+v", order)
	}
	sh.mu.Lock()
	if b2.submissions != nil || b2.pendingDocIDs != nil {
		sh.mu.Unlock()
		t.Fatalf("expected executeBatch to release b2.submissions and b2.pendingDocIDs")
	}
	sh.mu.Unlock()
}

type r74RecordingBackend struct {
	*MemoryBackend
	mu          sync.Mutex
	deleteCalls []string
	streamLoads []string
	failTable   string
}

func (b *r74RecordingBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	b.mu.Lock()
	b.deleteCalls = append(b.deleteCalls, table+":"+strings.Join(ids, ","))
	b.mu.Unlock()
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

func (b *r74RecordingBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	b.mu.Lock()
	b.streamLoads = append(b.streamLoads, table+":"+string(ndjson))
	fail := b.failTable == table
	b.mu.Unlock()
	if fail {
		return errors.New("simulated stream load failure on " + table)
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func TestRound74_BackfillIndexSchema_PreservesRouting_SkipsDupKeyDelete_ChecksStreamLoad(t *testing.T) {
	t.Parallel()

	be := &r74RecordingBackend{MemoryBackend: NewMemoryBackend(false)}
	be.failTable = "t_fail_backfill"
	srv := NewServer("es_db", be, transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()

	h := srv.Handler()
	if st, _, _ := doRound74PerfReq(h, http.MethodPut, "/idx_r74_bf", `{"settings":{"index":{"doris":{"table_key_model":"duplicate"}}}}`); st != http.StatusOK {
		t.Fatalf("create idx failed: %d", st)
	}
	// Put doc with explicit _routing and verify backfill preserves it via postProcessShreddedRowWave3R63.
	if st, _, raw := doRound74PerfReq(h, http.MethodPut, "/idx_r74_bf/_doc/d1?routing=shard-r1&refresh=true", `{"msg":"hello"}`); st != http.StatusCreated {
		t.Fatalf("index doc failed: %d %s", st, raw)
	}

	srv.mu.RLock()
	sc := srv.indices["idx_r74_bf"]
	srv.mu.RUnlock()
	if sc == nil {
		t.Fatalf("missing schema idx_r74_bf")
	}
	be.mu.Lock()
	be.deleteCalls = nil
	be.streamLoads = nil
	be.mu.Unlock()

	srv.backfillIndexSchema(context.Background(), sc)

	be.mu.Lock()
	dels := append([]string(nil), be.deleteCalls...)
	loads := append([]string(nil), be.streamLoads...)
	be.mu.Unlock()
	if len(dels) != 0 {
		t.Fatalf("expected DUPLICATE KEY backfill to skip destructive physicalDeleteDocs, got %+v", dels)
	}
	if len(loads) == 0 || !strings.Contains(loads[0], `"_routing":"shard-r1"`) {
		t.Fatalf("expected backfill NDJSON to preserve _routing, got %+v", loads)
	}

	// Verify AUTO PARTITION also skips destructive physicalDeleteDocs and failed streamLoad aborts early.
	if st, _, raw := doRound74PerfReq(h, http.MethodPut, "/idx_r74_fail", `{"settings":{"index":{"doris":{"auto_partition_interval":"day","auto_partition_column":"ts"}}},"mappings":{"properties":{"ts":{"type":"date"}}}}`); st != http.StatusOK {
		t.Fatalf("create idx_r74_fail failed: %d %s", st, raw)
	}
	if st, _, raw := doRound74PerfReq(h, http.MethodPut, "/idx_r74_fail/_doc/x1?refresh=true", `{"ts":"2026-01-01T00:00:00Z"}`); st != http.StatusCreated {
		t.Fatalf("index x1 failed: %d %s", st, raw)
	}
	srv.mu.RLock()
	scFail := srv.indices["idx_r74_fail"]
	srv.mu.RUnlock()
	be.mu.Lock()
	be.failTable = scFail.DorisTable
	be.deleteCalls = nil
	be.streamLoads = nil
	be.mu.Unlock()
	srv.backfillIndexSchema(context.Background(), scFail)
	be.mu.Lock()
	delsFail := append([]string(nil), be.deleteCalls...)
	loadsFail := append([]string(nil), be.streamLoads...)
	be.mu.Unlock()
	if len(delsFail) != 0 || len(loadsFail) != 1 {
		t.Fatalf("expected AUTO PARTITION skip delete & 1 aborted streamLoad, dels=%+v loads=%+v", delsFail, loadsFail)
	}
}

func TestRound74_HandleBulk_MultiTablePartialFailure_Routing_And_SearchPerHitRouting(t *testing.T) {
	t.Parallel()

	be := &r74RecordingBackend{MemoryBackend: NewMemoryBackend(false)}
	srv := NewServer("es_db", be, transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	for _, idx := range []string{"bulk_ok", "bulk_bad"} {
		if st, _, raw := doRound74PerfReq(h, http.MethodPut, "/"+idx, `{}`); st != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, st, raw)
		}
	}

	srv.mu.RLock()
	badTable := srv.indices["bulk_bad"].DorisTable
	srv.mu.RUnlock()
	be.mu.Lock()
	be.failTable = badTable
	be.mu.Unlock()

	bulkBody := `{"index":{"_index":"bulk_ok","_id":"ok1","routing":"r-ok"}}` + "\n" + `{"k":"v1"}` + "\n" +
		`{"index":{"_index":"bulk_bad","_id":"bad1"}}` + "\n" + `{"k":"v2"}` + "\n"
	st, _, raw := doRound74PerfReq(h, http.MethodPost, "/_bulk?refresh=true", bulkBody)
	if st != http.StatusOK {
		t.Fatalf("expected 200 partial-failure multi-table _bulk, got %d %s", st, raw)
	}
	var resp struct {
		Errors bool             `json:"errors"`
		Items  []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil || !resp.Errors || len(resp.Items) != 2 {
		t.Fatalf("expected errors=true and 2 items, got %s", raw)
	}
	badItem, _ := resp.Items[1]["index"].(map[string]any)
	if statusF, _ := badItem["status"].(float64); int(statusF) != http.StatusInternalServerError || badItem["error"] == nil {
		t.Fatalf("expected failed table item status=500 with error, got %+v", badItem)
	}
	if rt := srv.getDocRouting("bulk_bad", "bad1"); rt != "" {
		t.Fatalf("expected no routing metadata committed for failed table doc, got %q", rt)
	}

	// Verify search resolves _routing cleanly without upfront full-map snapshot copy.
	stS, _, rawS := doRound74PerfReq(h, http.MethodPost, "/bulk_ok/_search", `{"query":{"match_all":{}}}`)
	if stS != http.StatusOK || !strings.Contains(rawS, `"_routing":"r-ok"`) {
		t.Fatalf("expected search hit to preserve per-hit _routing=r-ok, got %d %s", stS, rawS)
	}

	// Verify CatalogSyncer script change invalidates both query & shard request caches, and invalidateQueryCacheForTableR72 clears shardReqCache.
	srv.storeRawAndRecordShardRequestCacheMissWithGenR84("k-r74", []string{"bulk_ok"}, []byte(`{"hits":{"hits":[]}}`), nil, srv.shardRequestCacheGenR84())
	if _, _, hit := srv.lookupAndRecordShardRequestCacheRawR77("k-r74", nil); !hit {
		t.Fatalf("expected shardReqCache hit before invalidation")
	}
	srv.invalidateQueryCacheForTableR72(srv.indices["bulk_ok"].DorisTable)
	if _, _, hit := srv.lookupAndRecordShardRequestCacheRawR77("k-r74", nil); hit {
		t.Fatalf("expected invalidateQueryCacheForTableR72 to clear shardReqCache entry")
	}

	srv.storeRawAndRecordShardRequestCacheMissWithGenR84("k-r74-script", []string{"bulk_ok"}, []byte(`{"hits":{"hits":[]}}`), nil, srv.shardRequestCacheGenR84())
	if err := be.UpsertCatalogEntry(context.Background(), "es_db", CatalogEntry{
		EntityType:     "script",
		EntityKey:      "s1",
		PayloadJSON:    `{"script":{"lang":"painless","source":"1"}}`,
		UpdatedEpochMs: time.Now().UnixMilli() + 1000,
	}); err != nil {
		t.Fatalf("UpsertCatalogEntry script failed: %v", err)
	}
	if err := srv.catalogSyncer.Sync(context.Background()); err != nil {
		t.Fatalf("catalogSyncer.Sync failed: %v", err)
	}
	if _, _, hit := srv.lookupAndRecordShardRequestCacheRawR77("k-r74-script", nil); hit {
		t.Fatalf("expected script delta sync to invalidate global shardReqCache entry")
	}
}

func TestRound74_Transpiler_JoinVariantTryCast(t *testing.T) {
	t.Parallel()

	s := &schema.IndexSchema{
		IndexName:  "j_idx",
		DorisDB:    "es_db",
		DorisTable: "j_idx",
		Fields: map[string]schema.FieldBinding{
			"rel": {
				ESFieldPath: "rel",
				ESType:      "join",
				ColumnName:  "f__rel",
				Kind:        schema.StorageDynamicVariant,
				Relations:   map[string]any{"question": "answer"},
			},
		},
	}
	tr := transpiler.NewTranspiler(s, transpiler.TranspilerOptions{})
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"query":{"has_parent":{"parent_type":"question","query":{"match_all":{}}}}}`), &req); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(plan.HitsSQL, "TRY_CAST(") {
		t.Fatalf("expected TRY_CAST for VARIANT join extraction, got: %s", plan.HitsSQL)
	}
}

func doRound74PerfReq(h http.Handler, method, target, body string) (int, http.Header, string) {
	var r io.Reader
	if body != "" {
		r = bytes.NewBufferString(body)
	}
	req := httptest.NewRequest(method, target, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.String()
}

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
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type blockingQueryHitsBackendR70 struct {
	*MemoryBackend
	startedOnce sync.Once
	startedCh   chan struct{}
	unblockCh   chan struct{}
}

func (b *blockingQueryHitsBackendR70) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	if strings.Contains(sqlStr, "trigger_block") {
		b.startedOnce.Do(func() { close(b.startedCh) })
		select {
		case <-b.unblockCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return b.MemoryBackend.QueryHits(ctx, sqlStr)
}

func TestRound70_DupKey_AutoPart_Mutations_And_CloseDrain(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	spy := &spyPhysicalDeleteBackendR69{MemoryBackend: mb}
	srv := NewServer("es_db", spy, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	srv.SetDorisDDLOptions(schema.DorisDDLOptions{
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
		VectorANNMode:         "hnsw",
		ReplicationNum:        1,
	})
	h := srv.Handler()

	// 1. P0-4: Failed ShredDocument on PUT /_doc or POST /_update MUST NOT delete existing doc on DUPLICATE KEY.
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/r70_dup", `{
		"mappings":{"dynamic":"strict","properties":{"@timestamp":{"type":"date"},"n":{"type":"integer"}}}
	}`, nil); st != http.StatusOK {
		t.Fatalf("create r70_dup failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/r70_dup/_doc/k1?refresh=true", `{"@timestamp":"2026-11-27T00:00:00Z","n":10}`, nil); st != http.StatusCreated {
		t.Fatalf("index k1 failed: %d %s", st, body)
	}
	if st, _, _ := doR68ServerReq(t, h, http.MethodPut, "/r70_dup/_doc/k1?refresh=true", `{"@timestamp":"2026-11-27T00:00:00Z","n":"not_an_int"}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid integer PUT, got %d", st)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodGet, "/r70_dup/_count", "", nil); st != http.StatusOK || !strings.Contains(body, `"count":1`) {
		t.Fatalf("expected k1 preserved after failed PUT shred, got %d %s", st, body)
	}
	if st, _, _ := doR68ServerReq(t, h, http.MethodPost, "/r70_dup/_update/k1?refresh=true", `{"doc":{"n":"bad_int"}}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid _update, got %d", st)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodGet, "/r70_dup/_count", "", nil); st != http.StatusOK || !strings.Contains(body, `"count":1`) {
		t.Fatalf("expected k1 preserved after failed _update shred, got %d %s", st, body)
	}

	// 2. P0-2 / P0-3: _update_by_query, _reindex, and backfill on DUPLICATE KEY leave exact count=1 (no duplicate rows).
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/r70_dup/_update_by_query?refresh=true", `{
		"script":{"source":"ctx._source.n = 42"}
	}`, nil); st != http.StatusOK {
		t.Fatalf("_update_by_query failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodGet, "/r70_dup/_count", "", nil); st != http.StatusOK || !strings.Contains(body, `"count":1`) {
		t.Fatalf("expected exact count=1 on DUPLICATE KEY after _update_by_query, got %d %s", st, body)
	}
	// Trigger backfillIndexSchemaPreserveVersionR63 directly and confirm still count=1.
	srv.mu.RLock()
	dupSc := srv.indices["r70_dup"]
	srv.mu.RUnlock()
	if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "r70_dup", dupSc); err != nil {
		t.Fatalf("backfillIndexSchemaPreserveVersionR63 failed: %v", err)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodGet, "/r70_dup/_count", "", nil); st != http.StatusOK || !strings.Contains(body, `"count":1`) {
		t.Fatalf("expected exact count=1 after backfillIndexSchemaPreserveVersionR63 on DUPLICATE KEY, got %d %s", st, body)
	}

	// Reindex overwrite test (source -> r70_dup updating existing k1).
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/r70_src", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"n":{"type":"integer"}}}}`, nil); st != http.StatusOK {
		t.Fatalf("create r70_src failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/r70_src/_doc/k1?refresh=true", `{"@timestamp":"2026-11-28T00:00:00Z","n":99}`, nil); st != http.StatusCreated {
		t.Fatalf("index r70_src k1 failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/_reindex?refresh=true", `{"source":{"index":"r70_src"},"dest":{"index":"r70_dup"}}`, nil); st != http.StatusOK {
		t.Fatalf("local _reindex failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodGet, "/r70_dup/_count", "", nil); st != http.StatusOK || !strings.Contains(body, `"count":1`) {
		t.Fatalf("expected exact count=1 after local _reindex overwrite on DUPLICATE KEY, got %d %s", st, body)
	}

	// Remote _reindex overwrite test via mock HTTP transport.
	remoteTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"_scroll_id":"s1",
			"hits":{"hits":[{"_index":"remote_src","_id":"k1","_version":2,"_source":{"@timestamp":"2026-11-29T00:00:00Z","n":101}}]}
		}`))
	}))
	defer remoteTS.Close()
	srv.SetRemoteReindexAllowPrivateIPs(true)
	srv.SetStaticRemoteReindexWhitelist(strings.TrimPrefix(remoteTS.URL, "http://"))
	defer srv.SetRemoteReindexAllowPrivateIPs(false)
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/_reindex?refresh=true", `{
		"source":{"remote":{"host":"`+remoteTS.URL+`"},"index":"remote_src"},
		"dest":{"index":"r70_dup"}
	}`, nil); st != http.StatusOK {
		t.Fatalf("remote _reindex failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodGet, "/r70_dup/_count", "", nil); st != http.StatusOK || !strings.Contains(body, `"count":1`) {
		t.Fatalf("expected exact count=1 after remote _reindex overwrite on DUPLICATE KEY, got %d %s", st, body)
	}

	// 3. Auto-partition range & search fidelity via MemoryBackend.
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/r70_dup/_doc/k_nodate?refresh=true", `{"n":7}`, nil); st != http.StatusCreated {
		t.Fatalf("index k_nodate failed: %d %s", st, body)
	}
	if st, _, body := doR68ServerReq(t, h, http.MethodPost, "/r70_dup/_search", `{
		"query":{"range":{"@timestamp":{"lte":"2026-12-01T00:00:00Z"}}}
	}`, nil); st != http.StatusOK || strings.Contains(body, `"k_nodate"`) || !strings.Contains(body, `"k1"`) {
		t.Fatalf("expected auto-partition open range to match k1 and exclude omitted k_nodate, got %d %s", st, body)
	}

	// 4. P1-2: Finalized schema layout is immune to server option changes across PUT _mapping and CatalogSyncer.
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{
		TableKeyModel:  "unique",
		VectorANNMode:  "off",
		ReplicationNum: 1,
	})
	if st, _, body := doR68ServerReq(t, h, http.MethodPut, "/r70_dup/_mapping", `{"properties":{"tag":{"type":"keyword"}}}`, nil); st != http.StatusOK {
		t.Fatalf("put _mapping failed: %d %s", st, body)
	}
	srv.mu.RLock()
	afterMapSc := srv.indices["r70_dup"]
	srv.mu.RUnlock()
	if afterMapSc.TableKeyModel != "duplicate" || afterMapSc.AutoPartitionInterval != "day" {
		t.Fatalf("expected finalized layout preserved across _mapping update, got %+v", afterMapSc)
	}

	// Replica B with different global DDL options syncs r70_dup from catalog and preserves layout + VectorANNColumns.
	srvB := NewServer("es_db", spy, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srvB.Close(context.Background()) })
	srvB.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "unique", VectorANNMode: "off", ReplicationNum: 1})
	if err := srvB.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("Replica B sync failed: %v", err)
	}
	srvB.mu.RLock()
	syncedDup := srvB.indices["r70_dup"]
	srvB.mu.RUnlock()
	if syncedDup == nil || syncedDup.TableKeyModel != "duplicate" || !syncedDup.LayoutFinalized {
		t.Fatalf("expected Replica B to preserve finalized DUPLICATE KEY layout, got %+v", syncedDup)
	}

	// 5. P1-5: Server.Close flushes coalescer + seq state even if async task drain consumes its budget.
	blockMB := NewMemoryBackend(false)
	blkBackend := &blockingQueryHitsBackendR70{
		MemoryBackend: blockMB,
		startedCh:     make(chan struct{}),
		unblockCh:     make(chan struct{}),
	}
	t.Cleanup(func() { close(blkBackend.unblockCh) })
	srvClose := NewServer("es_db", blkBackend, transpiler.TranspilerOptions{})
	srvClose.SetBulkCoalesce(5*time.Second, DefaultBulkCoalesceMaxBytes)
	hClose := srvClose.Handler()
	if st, _, _ := doR68ServerReq(t, hClose, http.MethodPut, "/close_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil); st != http.StatusOK {
		t.Fatalf("create close_idx failed")
	}
	// Enqueue an un-flushed write via coalescer + start a blocked async task.
	_ = srvClose.coalescer.Submit(context.Background(), "es_db__close_idx", []byte(`{"_id":"c1","_version":1,"__DORIS_DELETE_SIGN__":0,"_source":"{\"msg\":\"coalesced\"}","_doc":{},"f__msg":"coalesced"}`+"\n"), false)
	if st, _, _ := doR68ServerReq(t, hClose, http.MethodPost, "/close_idx/_update_by_query?wait_for_completion=false", `{"query":{"term":{"msg":"trigger_block"}},"script":{"source":"ctx.op='noop'"}}`, nil); st != http.StatusOK {
		t.Fatalf("expected 200 task launch for blocking _update_by_query, got %d", st)
	}
	waitUntilR69(t, 2*time.Second, "blocking async task started", func() bool {
		select {
		case <-blkBackend.startedCh:
			return true
		default:
			return false
		}
	})
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer closeCancel()
	if err := srvClose.Close(closeCtx); err != nil {
		t.Fatalf("expected Server.Close to flush coalescer despite blocked async task, got err=%v", err)
	}
	if _, found, _ := blockMB.GetDocByID(context.Background(), "es_db", "es_db__close_idx", "c1"); !found {
		t.Fatalf("expected Server.Close to flush buffered coalescer doc c1")
	}
}

func TestRound70_ApplyDSNAuth_InterpolateAndDefaultTimeouts(t *testing.T) {
	t.Parallel()

	dsn := ApplyDSNAuth("root@tcp(doris-fe:9030)/es_db", "u1", "p1")
	for _, want := range []string{"u1:p1@tcp(doris-fe:9030)/es_db", "interpolateParams=true", "timeout=5s", "readTimeout=2m0s", "writeTimeout=2m0s", "time_zone="} {
		if !strings.Contains(dsn, want) {
			t.Fatalf("expected %q in ApplyDSNAuth result %q", want, dsn)
		}
	}
	// Explicit caller timeouts must be preserved.
	custom := ApplyDSNAuth("root@tcp(doris-fe:9030)/es_db?timeout=12s&readTimeout=45s&writeTimeout=90s", "u1", "p1")
	for _, want := range []string{"timeout=12s", "readTimeout=45s", "writeTimeout=1m30s", "interpolateParams=true"} {
		if !strings.Contains(custom, want) {
			t.Fatalf("expected caller timeout %q preserved in %q", want, custom)
		}
	}
	var raw map[string]any
	_ = json.Unmarshal([]byte(`{"ok":true}`), &raw)
}

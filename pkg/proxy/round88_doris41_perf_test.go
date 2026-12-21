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

type r88FailFlushPhysDelBackend struct {
	*MemoryBackend
	deleteCalls atomic.Int32
}

func (b *r88FailFlushPhysDelBackend) DeleteDocsByIDs(_ context.Context, _, _ string, _ []string) error {
	b.deleteCalls.Add(1)
	return nil
}

func TestRound88_Doris41_PhysicalDeleteAndStreamLoadRunningRetry(t *testing.T) {
	t.Parallel()

	// P1-4: RUNNING label-already-exists retries on attempt 2 and succeeds on attempt 3.
	var slCalls atomic.Int32
	feSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "get_load_state") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"state":"OK","data":{"status":"RUNNING"}}`))
			return
		}
		n := slCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"Status":"Fail","Message":"transient"}`))
		case 2:
			_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"RUNNING","Message":"still running"}`))
		default:
			_, _ = w.Write([]byte(`{"Status":"Success","NumberLoadedRows":1}`))
		}
	}))
	t.Cleanup(feSrv.Close)

	slc := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feSrv.URL,
		Database:       "es_db",
		User:           "root",
		Timeout:        2 * time.Second,
	})
	if err := slc.LoadNDJSON(context.Background(), "tbl", []byte(`{"_id":"1"}`+"\n"), true); err != nil {
		t.Fatalf("P1-4 expected RUNNING retry to eventually succeed, got %v (calls=%d)", err, slCalls.Load())
	}
	if slCalls.Load() < 3 {
		t.Fatalf("P1-4 expected >=3 stream load calls, got %d", slCalls.Load())
	}

	// P0-3(a): physicalDeleteDocs propagates FlushTableIfAnyDocPending errors.
	be := &r88FailFlushPhysDelBackend{MemoryBackend: NewMemoryBackend(false)}
	srv := NewServer("es_r88_pd", be, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sc := &schema.IndexSchema{IndexName: "pd", DorisDB: "es_r88_pd", DorisTable: "pd"}
	sh := srv.coalescer.getOrCreateShard("pd")
	inflightBatch := &coalesceBatch{
		pendingDocIDs: map[string]int{"1": 1},
		done:          make(chan struct{}),
	}
	sh.mu.Lock()
	sh.inflight[inflightBatch] = struct{}{}
	sh.mu.Unlock()
	t.Cleanup(func() { close(inflightBatch.done) })
	used, err := srv.physicalDeleteDocs(ctx, sc, []string{"1"})
	if !used || !errors.Is(err, context.Canceled) {
		t.Fatalf("P0-3 expected context.Canceled from physicalDeleteDocs flush failure, got used=%v err=%v", used, err)
	}
	if be.deleteCalls.Load() != 0 {
		t.Fatalf("P0-3 DeleteDocsByIDs must not run after flush error, got %d calls", be.deleteCalls.Load())
	}

	// P1-5: aggsNeedBM25ScoreR81 returns true for TopMetrics sorting by _score (or default).
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{
		"tm": {TopMetrics: &esast.TopMetricsAggSpec{}},
	}) {
		t.Fatalf("P1-5 expected aggsNeedBM25ScoreR81=true for TopMetrics default sort")
	}

	// P2-9(2): clearShardRequestCacheEntriesR63 must not allocate bytesByIdx entries for untouched indices.
	srv.clearShardRequestCacheEntriesR63([]string{"never-cached-idx"})
	st := srv.getOrCreateShardRequestCacheR63()
	st.mu.RLock()
	_, exists := st.bytesByIdx["never-cached-idx"]
	st.mu.RUnlock()
	if exists {
		t.Fatalf("P2-9 expected bytesByIdx not to allocate entry for uncached index")
	}
}

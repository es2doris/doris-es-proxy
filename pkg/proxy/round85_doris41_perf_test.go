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
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound85_Doris41_CacheGenFencingAndStreamLoadFinished(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	st := srv.getOrCreateShardRequestCacheR63()
	g0 := st.invalidationGen.Load()
	srv.invalidateShardRequestCacheR63()
	if st.invalidationGen.Load() <= g0 {
		t.Fatal("expected invalidateShardRequestCacheR63 to bump invalidationGen")
	}
	g1 := st.invalidationGen.Load()
	srv.cleanupShardRequestCacheR63()
	if st.invalidationGen.Load() <= g1 {
		t.Fatal("expected cleanupShardRequestCacheR63 to bump invalidationGen")
	}

	// BM25 cache invalidationGen fencing.
	bc := newBM25CorpusCacheR67()
	bStart := bc.invalidationGen.Load()
	bc.invalidateTable("db", "tbl")
	if bc.invalidationGen.Load() <= bStart {
		t.Fatal("expected bm25 invalidateTable to bump invalidationGen")
	}
	bc.markUnderRowCapWithGen("db\x00tbl\x00", 5, time.Now(), bStart, true)
	if _, ok := bc.getUnderRowCap("db\x00tbl\x00", time.Now()); ok {
		t.Fatal("expected stale markUnderRowCapWithGen ignored after invalidation")
	}
	bc.markOverRowCapWithGen("db\x00tbl\x00", 999999, time.Now(), bStart, true)
	if _, ok := bc.getOverRowCap("db\x00tbl\x00", time.Now()); ok {
		t.Fatal("expected stale markOverRowCapWithGen ignored after invalidation")
	}

	// pollLoadStateUntilVisible: FE1 returns 404, FE2 returns FINISHED -> mapped to VISIBLE.
	var fe1Hits atomic.Int32
	fe1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fe1Hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer fe1.Close()
	fe2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"FINISHED"}`))
	}))
	defer fe2.Close()

	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: fe1.URL + "," + fe2.URL,
		Database:       "db",
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     time.Millisecond,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := sl.pollLoadStateUntilVisible(ctx, []string{fe1.URL, fe2.URL}, "db", "lbl_r85")
	if got != "VISIBLE" {
		t.Fatalf("expected VISIBLE via FE2 FINISHED after FE1 404, got %q", got)
	}
	if fe1Hits.Load() == 0 {
		t.Fatal("expected FE1 polled first")
	}
}

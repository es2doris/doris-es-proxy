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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRound84_Doris41_CacheBM25SyncerAndHints(t *testing.T) {
	t.Parallel()

	// P0-4: BM25 cache underCap with 0 rows must short-circuit as 0.
	c := newBM25CorpusCacheR67()
	now := time.Now()
	c.markUnderRowCapWithGen("db_a\x00tbl_1\x00all", 0, now, 0, false)
	c.markUnderRowCapWithGen("db_b\x00tbl_1\x00all", 10, now, 0, false)
	if rows, ok := c.getUnderRowCap("db_a\x00tbl_1\x00all", now); !ok || rows != 0 {
		t.Fatalf("expected 0 cached under-cap rows, got ok=%v rows=%d", ok, rows)
	}

	// P2-2: DB-scoped invalidation must NOT evict db_b's same-named tbl_1.
	c.invalidateTable("db_a", "tbl_1")
	if _, ok := c.getUnderRowCap("db_a\x00tbl_1\x00all", now); ok {
		t.Fatal("expected db_a tbl_1 evicted")
	}
	if rows, ok := c.getUnderRowCap("db_b\x00tbl_1\x00all", now); !ok || rows != 10 {
		t.Fatalf("expected db_b tbl_1 preserved after db_a invalidation, got ok=%v rows=%d", ok, rows)
	}

	// P1-2: injectDorisQueryTimeoutHintR80 handles INSERT and DELETE.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	insSQL := injectDorisQueryTimeoutHintR80(ctx, "INSERT INTO t VALUES (1)")
	if !strings.Contains(insSQL, "INSERT /*+ SET_VAR(query_timeout=") {
		t.Fatalf("expected timeout hint on INSERT, got: %s", insSQL)
	}
	delSQL := injectDorisQueryTimeoutHintR80(ctx, "DELETE FROM t WHERE _id = '1'")
	if !strings.Contains(delSQL, "DELETE /*+ SET_VAR(query_timeout=") {
		t.Fatalf("expected timeout hint on DELETE, got: %s", delSQL)
	}

	// P1-4: pollLoadStateUntilVisible fails over on HTTP 500 or non-JSON to next FE.
	var fe1Hits, fe2Hits atomic.Int32
	fe1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fe1Hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal error"))
	}))
	defer fe1.Close()
	fe2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fe2Hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"VISIBLE"}`))
	}))
	defer fe2.Close()
	slClient := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: fe1.URL + "," + fe2.URL,
		Database:       "es_db",
		User:           "root",
	})
	state := slClient.pollLoadStateUntilVisible(context.Background(), []string{fe1.URL, fe2.URL}, "es_db", "lbl_r84")
	if state != "VISIBLE" || fe1Hits.Load() < 1 || fe2Hits.Load() < 1 {
		t.Fatalf("expected FE failover to VISIBLE, state=%q fe1=%d fe2=%d", state, fe1Hits.Load(), fe2Hits.Load())
	}

	// P1-5: invalidationGen fences stale shard request cache writes.
	srv, _ := newTestServer()
	startGen := srv.shardRequestCacheGenR84()
	srv.clearShardRequestCacheEntriesR63([]string{"idx_gen"})
	srv.storeRawAndRecordShardRequestCacheMissWithGenR84("stale_k", []string{"idx_gen"}, []byte(`{"hits":[]}`), nil, startGen)
	if _, _, hit := srv.lookupAndRecordShardRequestCacheRawR77("stale_k", nil); hit {
		t.Fatal("expected stale pre-invalidation write rejected by invalidationGen fence")
	}

	// P1-6: seedSeenDigestR83 must not regress epochMs.
	cs := &CatalogSyncer{}
	cs.seedSeenDigestR83("index", "i1", `{"v":2}`, 200)
	cs.seedSeenDigestR83("index", "i1", `{"v":1}`, 100)
	cs.stateMu.Lock()
	gotEpoch := cs.seenDigests["index\x00i1"].epochMs
	cs.stateMu.Unlock()
	if gotEpoch != 200 {
		t.Fatalf("expected epochMs=200 preserved against older seed, got %d", gotEpoch)
	}

	// P2-2: ASCII fold check for random_score without bytes.ToLower allocation.
	if !bytesContainsFoldASCII([]byte(`{"QUERY":{"Random_Score":{}}}`), "random_score") {
		t.Fatal("expected case-insensitive match for random_score")
	}
	if bytesContainsFoldASCII([]byte(`{"query":{"match_all":{}}}`), "random_score") {
		t.Fatal("unexpected match for random_score")
	}
}

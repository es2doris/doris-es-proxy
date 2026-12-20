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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRound77_Doris41_StreamLoadAttempt1PrepareFailsClosed(t *testing.T) {
	t.Parallel()

	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_stream_load"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Status":"Label Already Exists","ExistingJobStatus":"PREPARE","Message":"foreign txn in prepare"}`)
		case strings.Contains(r.URL.Path, "/get_load_state"):
			polls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"state":"VISIBLE"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: srv.URL,
		User:           "root",
		Database:       "es_r77",
		MaxRetries:     2,
		Timeout:        2 * time.Second,
	})
	err := cli.LoadNDJSON(context.Background(), "orders", []byte(`{"_id":"1"}`+"\n"), true)
	if err == nil {
		t.Fatal("expected attempt 1 Label Already Exists (PREPARE -> VISIBLE) to fail rather than silently succeeding")
	}
	if polls.Load() == 0 {
		t.Fatal("expected get_load_state poll to run during PREPARE check")
	}
}

func TestRound77_Doris41_CoalescerConfigurableFlushTimeout(t *testing.T) {
	t.Parallel()

	var deadlineDiff atomic.Int64
	c := newStreamLoadCoalescer(func(ctx context.Context, _ string, _ []byte, _ bool) error {
		if dl, ok := ctx.Deadline(); ok {
			deadlineDiff.Store(int64(time.Until(dl)))
		}
		return nil
	})
	c.SetFlushTimeout(95 * time.Second)
	if got := c.effectiveFlushTimeout(); got != 95*time.Second {
		t.Fatalf("expected effectiveFlushTimeout=95s, got %v", got)
	}
	sh := c.getOrCreateShard("tbl_timeout")
	sh.mu.Lock()
	sh.batch = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte(`{"id":1}`)}},
		totalBytes:  8,
		done:        make(chan struct{}),
	}
	sh.mu.Unlock()
	if err := c.FlushTable(context.Background(), "tbl_timeout"); err != nil {
		t.Fatalf("FlushTable failed: %v", err)
	}
	if d := time.Duration(deadlineDiff.Load()); d < 60*time.Second {
		t.Fatalf("expected coalesced flush deadline > 60s (configured 95s), got %v", d)
	}
}

func TestRound77_Doris41_TableColCapsMixedCaseDBAndMultiTable(t *testing.T) {
	t.Parallel()

	db, tbl, ok := extractDorisFromDBAndTableR73("SELECT `_id` FROM `ProdES`.`Orders` WHERE `a` = 1 LIMIT 10 OFFSET 0")
	if !ok || db != "ProdES" || tbl != "Orders" {
		t.Fatalf("expected ProdES.Orders (case-preserving DB & table), got ok=%v db=%q tbl=%q", ok, db, tbl)
	}
	if db2, tbl2, ok2 := extractDorisFromDBAndTableR73("SELECT a._id FROM `ProdES`.`t1` a JOIN `ProdES`.`t2` b ON a._id = b._id"); ok2 {
		t.Fatalf("expected multi-table JOIN query not to poison tableColCaps, got db=%q tbl=%q", db2, tbl2)
	}

	b := NewDorisSQLBackend(nil, nil)
	b.recordPointTableColCapsWithMetaR81(context.Background(), "ProdES", "Orders", []string{"_id", "_version", "_source"}, false, false)
	if got := b.tableColCaps["ProdES\x00Orders"]; got&tableColCapSkipRawDoc == 0 {
		t.Fatalf("expected cap bit to be stored under exact mixed-case DB key, got %v", got)
	}
	b.clearTableColCapsForDDL("ALTER TABLE `ProdES`.`Orders` ADD COLUMN `c` STRING")
	if got := b.tableColCaps["ProdES\x00Orders"]; got != 0 {
		t.Fatalf("expected DDL on ProdES.Orders to invalidate mixed-case tableColCaps, got %v", got)
	}
}

func TestRound77_Doris41_MemoryBackendConcurrentReadsAndRawValuesRegex(t *testing.T) {
	t.Parallel()

	if !reAggRawValues.MatchString("SELECT '__raw_vals__p99' AS `_agg_name`, CONCAT('_vals:', IF(COUNT(`val`) <= 50000, COALESCE(ARRAY_JOIN(COLLECT_LIST(TRY_CAST(`val` AS DOUBLE), 50001), ','), ''), ':OVERFLOW:')) AS `_bucket_key`, CAST(COUNT(`val`) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `val` IS NOT NULL") {
		t.Fatal("reAggRawValues failed to match bounded COLLECT_LIST(..., 50001)")
	}
	if !reAggSubRawValues.MatchString("SELECT '__raw_vals__g.mad' AS `_agg_name`, CONCAT(CAST(`dept` AS STRING), '\\x1f', '_vals:', IF(COUNT(`val`) <= 50000, COALESCE(ARRAY_JOIN(COLLECT_LIST(TRY_CAST(`val` AS DOUBLE), 50001), ','), ''), ':OVERFLOW:')) AS `_bucket_key`, CAST(COUNT(`val`) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `val` IS NOT NULL GROUP BY `_bucket_key`") {
		t.Fatal("reAggSubRawValues failed to match bounded COLLECT_LIST(..., 50001)")
	}

	mb := NewMemoryBackend(false)
	_ = mb.ExecDDL(context.Background(), "CREATE TABLE `r77_perf_tbl` (`_id` VARCHAR(256), `_version` BIGINT, `_source` STRING)")
	_ = mb.StreamLoad(context.Background(), "r77_perf_tbl", []byte(`{"_id":"1","_version":1,"_source":"{\"k\":\"v\"}"}`+"\n"), true)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hits, err := mb.QueryHits(context.Background(), "SELECT `_id`, `_version`, `_source`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`r77_perf_tbl` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `_id` ASC LIMIT 10 OFFSET 0")
			if err != nil || len(hits) != 1 {
				t.Errorf("concurrent QueryHits failed: hits=%d err=%v", len(hits), err)
			}
		}()
	}
	wg.Wait()
}

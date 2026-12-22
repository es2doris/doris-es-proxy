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
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound89Doris41_TransientErrorsAndPerTableCutoff(t *testing.T) {
	t.Parallel()

	for _, msg := range []string{
		"MEMORY LIMIT EXCEEDED",
		"UNDER SCHEMA CHANGE",
		"BACKEND IS NOT ALIVE",
		"NO AVAILABLE BACKEND",
		"NOT MASTER",
		"E1008",
		"LOAD CHANNEL closed",
	} {
		if !isTransientStreamLoadError("Fail", msg) {
			t.Fatalf("expected %q to be classified as transient stream load error", msg)
		}
	}

	srv := NewServer("es_r89_d41", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	scA := schema.CompileIndexSchema("es_r89_d41", "tbl_a", nil)
	scB := schema.CompileIndexSchema("es_r89_d41", "tbl_b", nil)
	// Seed tbl_a well ahead of wall clock so the independence assertion cannot
	// flake if the scheduler pauses between tbl_a and tbl_b calls.
	var futureA atomic.Int64
	futureA.Store(time.Now().Add(10 * time.Second).UnixMilli())
	srv.lastBackfillCutoffByTbl.Store(scA.DorisDB+"\x00"+scA.DorisTable, &futureA)
	var lastA int64
	for i := 0; i < 5; i++ {
		ts, _ := srv.nextBackfillCutoffForIDsR84(context.Background(), scA, []string{"1"})
		if ts.UnixMilli() <= lastA {
			t.Fatalf("expected monotonic cutoff for tbl_a, got %d <= %d", ts.UnixMilli(), lastA)
		}
		lastA = ts.UnixMilli()
	}
	// tbl_b must track its own independent cutoff sequence (not coupled to tbl_a).
	tsB, _ := srv.nextBackfillCutoffForIDsR84(context.Background(), scB, []string{"1"})
	if tsB.UnixMilli() >= lastA {
		t.Fatalf("expected independent cutoff for tbl_b, got %d >= %d", tsB.UnixMilli(), lastA)
	}
}

func TestRound89Doris41_BM25ExplainAndScoreScriptGating(t *testing.T) {
	t.Parallel()

	aggsWithScore := map[string]esast.AggSpec{
		"s": {
			Terms: &esast.TermsAggSpec{
				Field:  "tag",
				Script: map[string]any{"source": "_score * 2"},
			},
		},
	}
	if !aggsNeedBM25ScoreR81(aggsWithScore) {
		t.Fatal("expected aggsNeedBM25ScoreR81 to return true for _score script")
	}
	aggsNoScore := map[string]esast.AggSpec{
		"t": {Terms: &esast.TermsAggSpec{Field: "tag"}},
	}
	if aggsNeedBM25ScoreR81(aggsNoScore) {
		t.Fatal("expected aggsNeedBM25ScoreR81 to return false for plain terms agg")
	}
}

func TestRound89Doris41_SQLBackendUnicodeUpperNoPanic(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	inputs := []struct {
		sql    string
		wantDB string
		wantT  string
		wantOK bool
	}{
		{"ﬀFROM `a`", "", "", false},
		{"ſFROM `db`.`tbl`", "db", "tbl", true},
		{"ⱥFROM `es_db`.`tbl`", "es_db", "tbl", true},
		{"WITH `c` AS (SELECT 'ﬀ') SELECT `_id` FROM `es_db`.`tbl`", "es_db", "tbl", true},
		{"ſelect 1", "", "", false},
	}
	for _, tc := range inputs {
		db, tbl, ok := extractDorisFromDBAndTableR73(tc.sql)
		if ok != tc.wantOK || db != tc.wantDB || tbl != tc.wantT {
			t.Fatalf("extractDorisFromDBAndTableR73(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.sql, db, tbl, ok, tc.wantDB, tc.wantT, tc.wantOK)
		}
		_ = injectDorisQueryTimeoutHintR80(ctx, tc.sql)
	}
}

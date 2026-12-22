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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound90Doris41_CatalogSyncerPreservesAutoPartitionDorisCol(t *testing.T) {
	t.Parallel()

	payload, err := json.Marshal(map[string]any{
		"properties":                         map[string]any{"@timestamp": map[string]any{"type": "date"}},
		"_doris_auto_partition_interval":     "day",
		"_doris_auto_partition_column":       "@timestamp",
		"_doris_auto_partition_doris_column": "f__ts_v2",
	})
	if err != nil {
		t.Fatal(err)
	}
	delta := compileCatalogIndexDeltaR67("es_r90", CatalogEntry{
		EntityType:     "index",
		EntityKey:      "logs-r90",
		PayloadJSON:    string(payload),
		UpdatedEpochMs: 12345,
	})
	if delta == nil || delta.dorisAutoPartitionDorisCol != "f__ts_v2" {
		t.Fatalf("expected delta.dorisAutoPartitionDorisCol = %q, got %+v", "f__ts_v2", delta)
	}
}

func TestRound90Doris41_AggsNeedBM25ScoreTypedWalk(t *testing.T) {
	t.Parallel()

	plain := map[string]esast.AggSpec{
		"by_tag": {Terms: &esast.TermsAggSpec{Field: "tag"}},
	}
	if aggsNeedBM25ScoreR81(plain) {
		t.Fatal("expected plain terms agg not to require BM25 score")
	}
	withScoreScript := map[string]esast.AggSpec{
		"by_tag": {
			Terms: &esast.TermsAggSpec{
				Field:  "tag",
				Script: map[string]any{"source": "_score * 2"},
			},
		},
	}
	if !aggsNeedBM25ScoreR81(withScoreScript) {
		t.Fatal("expected _score script terms agg to require BM25 score")
	}
}

func TestRound90Doris41_TargetESVersionLockFree(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r90_ver", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	srv.SetTargetESVersion("8.15.5")
	// Must never deadlock even when called while holding s.mu.RLock().
	srv.mu.RLock()
	got := srv.getTargetESVersion()
	srv.mu.RUnlock()
	if got != "8.15.5" {
		t.Fatalf("getTargetESVersion() = %q, want 8.15.5", got)
	}
}

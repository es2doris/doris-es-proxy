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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound97_Doris41_UnmergedBatchClearAndLimitsSnapshot(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	// Batch record + clear subtracts unmergedDeletedBytes from unmergedTotalBytes and compacts order.
	srv.recordUnmergedOverwrittenSourcesBatchR97([]unmergedOverwrittenItemR97{
		{indexName: "idx_a", rawSrc: []byte(`{"x":"123456"}`)},
		{indexName: "idx_a", rawSrc: []byte(`{"x":"abcdef"}`)},
		{indexName: "idx_b", rawSrc: []byte(`{"y":"zzz"}`)},
	})
	srv.mu.Lock()
	if srv.unmergedTotalBytes <= 0 || srv.unmergedDeletedBytes["idx_a"] <= 0 {
		srv.mu.Unlock()
		t.Fatalf("expected non-zero unmerged byte tracking")
	}
	bBefore := srv.unmergedDeletedBytes["idx_b"]
	srv.clearUnmergedOverwrittenSourcesLockedR97("idx_a")
	afterTotal := srv.unmergedTotalBytes
	_, aPresent := srv.unmergedDeletedBytes["idx_a"]
	srv.mu.Unlock()
	if aPresent || afterTotal != bBefore {
		t.Fatalf("expected idx_a cleared and total=%d, got aPresent=%v total=%d", bBefore, aPresent, afterTotal)
	}

	// Zero-copy search limits snapshot extracts flat ints without deep cloning.
	snap := extractIndexSearchLimitsSnapshotR97(map[string]any{
		"index": map[string]any{
			"max_docvalue_fields_search": "42",
			"max_script_fields":          8,
			"max_regex_length":           512,
			"max_slices_per_scroll":      16,
			"max_result_window":          2000,
			"highlight":                  map[string]any{"max_analyzed_offset": 50000},
		},
	})
	if snap.isEmpty() || snap.maxDocvalueFieldsSearch != 42 || snap.maxScriptFields != 8 ||
		snap.maxRegexLength != 512 || snap.maxSlicesPerScroll != 16 ||
		snap.maxResultWindow != 2000 || snap.highlightMaxAnalyzedOffset != 50000 {
		t.Fatalf("unexpected limits snapshot: %+v", snap)
	}
	if !extractIndexSearchLimitsSnapshotR97(map[string]any{"number_of_shards": 1}).isEmpty() {
		t.Fatal("expected empty snapshot when no limit keys present")
	}
}

func TestRound97_Doris41_BulkFastPathsAndGrokCacheAndStrictNereids(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	// Bulk zero-copy fast paths.
	simpleBulk := []byte("{\"index\":{\"_index\":\"logs\",\"_id\":\"1\"}}\n{\"msg\":\"ok\"}\n")
	if bytesHasDeprecatedBulkParamR97(simpleBulk, true) {
		t.Fatal("expected simple bulk to take zero-copy deprecated check fast path")
	}
	if bytesNeedBulkPreprocessR97(simpleBulk) {
		t.Fatal("expected simple bulk to take zero-copy preprocess fast path")
	}
	if !bytesHasDeprecatedBulkParamR97([]byte("{\"index\":{\"_index\":\"logs\",\"_type\":\"_doc\",\"_id\":\"1\"}}\n{\"msg\":\"ok\"}\n"), true) {
		t.Fatal("expected _type to trigger deprecated param check in ES8")
	}
	if !bytesNeedBulkPreprocessR97([]byte("{\"index\":{\"_index\":\"logs\",\"op_type\":\"create\"}}\n{\"msg\":\"ok\"}\n")) {
		t.Fatal("expected op_type to trigger bulk preprocess")
	}
	outBuf, metas := extractAndStripBulkExtendedMetaR62Search(simpleBulk)
	if len(metas) != 0 || string(outBuf) != string(simpleBulk) {
		t.Fatal("expected extractAndStripBulkExtendedMetaR62Search fast path to return raw slice")
	}

	// Bounded Grok compile cache returns identical compiled regex and cloned metadata maps.
	re1, gk1, gt1, gp1, err1 := compileGrokRegexWithMetaR65(`%{WORD:verb} %{INT:code:int}`, map[string]any{"EXTRA": "foo"})
	if err1 != nil || re1 == nil {
		t.Fatalf("grok compile 1 failed: %v", err1)
	}
	gk1["mutated"] = "yes"
	re2, gk2, gt2, gp2, err2 := compileGrokRegexWithMetaR65(`%{WORD:verb} %{INT:code:int}`, map[string]any{"EXTRA": "foo"})
	if err2 != nil || re2 != re1 {
		t.Fatalf("expected cached *regexp.Regexp pointer reuse, got err=%v", err2)
	}
	if _, leaked := gk2["mutated"]; leaked || len(gt2) != len(gt1) || len(gp2) != len(gp1) {
		t.Fatalf("expected cloned metadata maps from grok cache, got gk2=%v", gk2)
	}

	// Strict Nereids checks reject FROM_BASE64_BINARY and score() + COUNT(*) OVER() in same SELECT block.
	if err := checkStrictNereidsSQLTypesR63Mem("SELECT FROM_BASE64_BINARY(`b64`) FROM t"); err == nil || !strings.Contains(err.Error(), "from_base64_binary") {
		t.Fatalf("expected FROM_BASE64_BINARY rejection, got %v", err)
	}
	if err := checkStrictNereidsSQLTypesR63Mem("SELECT `id`, score() AS `_score`, COUNT(*) OVER() AS `_total` FROM t"); err == nil || !strings.Contains(err.Error(), "COUNT(*) OVER()") {
		t.Fatalf("expected score()+COUNT(*) OVER() rejection, got %v", err)
	}
	if err := checkStrictNereidsSQLTypesR63Mem("SELECT `id`, FROM_BASE64(`b64`) FROM t"); err != nil {
		t.Fatalf("expected valid FROM_BASE64 query accepted, got %v", err)
	}

	// parseStrictIndexAnalysisConfigR62Admin skips deepClone when no "analysis" key exists.
	srv.mu.Lock()
	srv.indexCustomSettings["no_an_idx"] = map[string]any{"number_of_shards": 1}
	srv.mu.Unlock()
	cfg, _, err := srv.parseStrictIndexAnalysisConfigR62Admin("no_an_idx")
	if err != nil || cfg == nil {
		t.Fatalf("expected default analysis config without error, got %v", err)
	}
}

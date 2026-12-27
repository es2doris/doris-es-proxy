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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound94_Doris41_CTELambdaInliningAndStrictGuard(t *testing.T) {
	t.Parallel()
	q := "WITH `base_matched` AS (SELECT `_id`, `tags` FROM `es_db`.`tbl` WHERE `tag` = 'alpha')\n(SELECT `_id` FROM `base_matched` WHERE array_exists(_x -> _x = 'a', `tags`)) UNION ALL (SELECT `_id` FROM `base_matched`)"
	if !hasLambdaArrowOutsideLiteralsR94(q) {
		t.Fatalf("expected lambda arrow detected outside literals")
	}
	inlined := inlineBaseMatchedCTEIfLambdaR94(q)
	if strings.Contains(inlined, "WITH `base_matched` AS (") {
		t.Fatalf("expected WITH base_matched inlined when lambda present, got %s", inlined)
	}
	if err := CheckStrictNereidsNormalizedSQLR94("WITH `base_matched` AS (SELECT 1)\nSELECT array_exists(_x -> _x = 1, `a`) FROM `base_matched`"); err == nil {
		t.Fatalf("expected strict Nereids guard to reject CTE + lambda combination")
	}
	literalOnly := "WITH `base_matched` AS (SELECT `_id` FROM `es_db`.`tbl`)\n(SELECT `_id` FROM `base_matched` WHERE `msg` = 'a -> b') UNION ALL (SELECT `_id` FROM `base_matched`)"
	if hasLambdaArrowOutsideLiteralsR94(literalOnly) {
		t.Fatalf("expected string literal 'a -> b' not treated as lambda arrow")
	}
	if got := inlineBaseMatchedCTEIfLambdaR94(literalOnly); got != literalOnly {
		t.Fatalf("expected non-lambda CTE unchanged, got %s", got)
	}
	if err := CheckStrictNereidsNormalizedSQLR94(literalOnly); err != nil {
		t.Fatalf("expected literal-only CTE accepted by strict guard, got %v", err)
	}
}

func TestRound94_Doris41_Wave3CopyToCacheAndCleanup(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	sc := schema.CompileIndexSchema("es_db", "r94_ct", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text", CopyTo: "all_text"},
			"summary": {Type: "text", CopyTo: []any{"all_text", "search_blob.keyword"}},
			"all_text": {
				Type: "text",
			},
			"search_blob": {
				Type: "text",
			},
		},
	})

	paths1 := srv.getCachedCopyToSourcePathsR94(sc, "all_text")
	paths2 := srv.getCachedCopyToSourcePathsR94(sc, "all_text")
	if len(paths1) != 2 || len(paths2) != 2 {
		t.Fatalf("expected 2 copy_to source paths for all_text, got %v / %v", paths1, paths2)
	}
	blobPaths := srv.getCachedCopyToSourcePathsR94(sc, "search_blob")
	if len(blobPaths) != 1 || blobPaths[0] != "summary" {
		t.Fatalf("expected [summary] for search_blob, got %v", blobPaths)
	}
	srv.cleanupWave3PolishStateR63()
}

func TestRound94_Doris41_ReachableUnreachableCleanupHelpers(t *testing.T) {
	t.Parallel()
	// Verify IPAddrTo16Bytes handles IPv4, IPv6, and invalid strings cleanly.
	if _, ok := ipAddrTo16BytesR62Search("10.0.0.1"); !ok {
		t.Fatalf("expected valid IPv4")
	}
	if _, ok := ipAddrTo16BytesR62Search("2001:db8::1"); !ok {
		t.Fatalf("expected valid IPv6")
	}
	if _, ok := ipAddrTo16BytesR62Search("not-an-ip"); ok {
		t.Fatalf("expected invalid IP rejected")
	}
	// Verify batchContainsDocID legacy fallback path when pendingDocIDs is nil.
	b := &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte("{\"_id\":\"doc-42\",\"v\":1}\n")}},
	}
	if !batchContainsDocID(b, "doc-42") {
		t.Fatalf("expected doc-42 found in legacy fallback")
	}
	if batchContainsDocID(b, "doc-99") {
		t.Fatalf("expected doc-99 not found in legacy fallback")
	}
}

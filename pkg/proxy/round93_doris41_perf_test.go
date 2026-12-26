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
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound93Doris41_ArrayFuncEval_StrictBracketGuard_And_BM25LambdaFilter(t *testing.T) {
	t.Parallel()

	// Strict Nereids guard catches non-constant bracket array literals while allowing constants & subscripts.
	for _, bad := range []string{
		"SELECT * FROM `db`.`t` WHERE arrays_overlap(`a`, [TRY_CAST(42 AS LARGEINT)])",
		"SELECT * FROM `db`.`t` WHERE CASE WHEN `x` IS NOT NULL THEN [`x`] ELSE NULL END IS NOT NULL",
		"SELECT * FROM `db`.`t` WHERE CASE WHEN `x` IS NOT NULL THEN [CAST(`x` AS STRING)] ELSE NULL END IS NOT NULL",
	} {
		if err := checkStrictNereidsSQLTypesR63Mem(bad); err == nil || !strings.Contains(err.Error(), "non-constant expression in array literal") {
			t.Fatalf("expected Nereids bracket-array error for %q, got %v", bad, err)
		}
	}
	for _, good := range []string{
		"SELECT * FROM `db`.`t` WHERE arrays_overlap(`a`, ARRAY(TRY_CAST(42 AS LARGEINT)))",
		"SELECT * FROM `db`.`t` WHERE arrays_overlap(`a`, ['foo', 'bar'])",
		"SELECT * FROM `db`.`t` WHERE `_doc`['field'] = 'x'",
	} {
		if err := checkStrictNereidsSQLTypesR63Mem(good); err != nil {
			t.Fatalf("expected valid SQL %q to pass strict Nereids guard, got %v", good, err)
		}
	}

	// MemoryBackend resolveColumnValue handles ARRAY(...) and CAST(ARRAY(...) AS ARRAY<...>).
	row := map[string]any{"x": "hello", "y": "world"}
	if got := resolveColumnValue(row, "ARRAY(`x`)"); got == nil {
		t.Fatalf("expected ARRAY(`x`) resolved, got %v", got)
	}
	if got := resolveColumnValue(row, "CAST(ARRAY(CAST(`x` AS STRING)) AS ARRAY<STRING>)"); got == nil {
		t.Fatalf("expected CAST(ARRAY(...)) resolved, got %v", got)
	}

	// dedupAndCapBM25ReqsR67 drops lambda-scoped _el/_nel expressions.
	reqs := []transpiler.BM25QueryRequirement{
		{Field: "comments.body", ColExpr: "json_extract_string(_el, '$.\"body\"')", Terms: []string{"boom"}},
		{Field: "title", ColExpr: "`f__title`", Terms: []string{"ok"}},
	}
	filtered := dedupAndCapBM25ReqsR67(reqs, 256)
	if len(filtered) != 1 || filtered[0].Field != "title" {
		t.Fatalf("expected lambda _el requirement filtered out, got %+v", filtered)
	}
}

func TestRound93Perf_StreamingDigest_And_ReadyzCancel(t *testing.T) {
	t.Parallel()

	qc := newQueryResultCache()
	qc.Configure(time.Minute, 10)
	req := &esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}}
	d1 := qc.BuildKeyDigestForAuthWithParams([]string{"idx1", "idx2"}, req, "scopeA", nil)
	d2 := qc.BuildKeyDigestForAuthWithParams([]string{"idx1", "idx2"}, req, "scopeA", nil)
	d3 := qc.BuildKeyDigestForAuthWithParams([]string{"idx1", "idx2"}, req, "scopeB", nil)
	if !d1.Valid || d1.Digest != d2.Digest || d1.Digest == d3.Digest {
		t.Fatalf("unexpected streaming cache digest behavior: d1=%v d2=%v d3=%v", d1, d2, d3)
	}

	// Pre-canceled context returns quickly from showData/catalog sync DoCtx paths.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var s Server
	if err := s.syncCatalogFromBackend(ctx); err != nil {
		t.Fatalf("expected nil on non-catalog backend, got %v", err)
	}
}

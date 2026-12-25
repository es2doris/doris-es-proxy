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
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound92Doris41_ArrayFallbackCaseWhenAndNereidsGuard(t *testing.T) {
	t.Parallel()

	caseExpr := "CASE WHEN TRY_CAST(x AS ARRAY<DOUBLE>) IS NULL THEN TRY_CAST(x AS ARRAY<STRING>) ELSE x END"
	if got := detectDorisArrayFallbackType("array_exists(_e -> _e = '1', "+caseExpr+")", caseExpr); got != "ARRAY<STRING>" {
		t.Fatalf("expected ARRAY<STRING> for CASE THEN ARRAY<STRING>, got %q", got)
	}

	badSQL := "SELECT * FROM `db`.`t` WHERE array_exists(_x -> _x = 'a', IFNULL(CASE WHEN TRY_CAST(x AS ARRAY<DOUBLE>) IS NULL THEN TRY_CAST(x AS ARRAY<STRING>) ELSE x END, CAST([] AS ARRAY<DOUBLE>)))"
	if err := checkStrictNereidsSQLTypesR63Mem(badSQL); err == nil || !strings.Contains(err.Error(), "IFNULL array element type mismatch") {
		t.Fatalf("expected Nereids IFNULL array mismatch error, got %v", err)
	}

	goodSQL := "SELECT * FROM `db`.`t` WHERE array_exists(_x -> _x = 'a', IFNULL(CASE WHEN TRY_CAST(x AS ARRAY<DOUBLE>) IS NULL THEN TRY_CAST(x AS ARRAY<STRING>) ELSE x END, CAST([] AS ARRAY<STRING>)))"
	if err := checkStrictNereidsSQLTypesR63Mem(goodSQL); err != nil {
		t.Fatalf("expected matching ARRAY<STRING> IFNULL to pass, got %v", err)
	}
}

func TestRound92Perf_Wave3ConfigReuseAndSFDoCtxAndScriptSortScore(t *testing.T) {
	t.Parallel()

	// sortSpecsUseScore catches _script sorts referencing _score.
	if !sortSpecsUseScore([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_script", Script: map[string]any{"source": "_score * 2"}}}}) {
		t.Fatal("expected sortSpecsUseScore to detect _score in _script sort")
	}

	// sfGroupR67.DoCtx unblocks immediately on canceled context.
	var sf sfGroupR67
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		_, _, _ = sf.Do("k", func() (any, error) {
			close(started)
			<-release
			return "ok", nil
		})
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err, _ := sf.DoCtx(ctx, "k", func() (any, error) { return "never", nil })
	if err != context.DeadlineExceeded {
		t.Fatalf("expected DeadlineExceeded from DoCtx, got %v", err)
	}

	// resolveWave3TokenConfigR92 short-circuits when schema has no text/annotated_text fields.
	srv := NewServer("es_r92_perf", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	kwSc := schema.CompileIndexSchema("es_r92_perf", "kw_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}, "n": {Type: "long"}},
	})
	if needs, _, _ := srv.resolveWave3TokenConfigR92("kw_idx", kwSc); needs {
		t.Fatal("expected keyword-only schema to short-circuit token enrichment")
	}

	// indexLowerFoldByteOffsetR92 does not drift on expanding Turkish İ (U+0130).
	pos := indexLowerFoldByteOffsetR92("İ foo bar", 0, "bar")
	if pos != len("İ foo ") {
		t.Fatalf("expected byte offset %d for 'bar' after 'İ ', got %d", len("İ foo "), pos)
	}
}

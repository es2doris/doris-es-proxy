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
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound89Conformance_UTF8LikeAndWildcard(t *testing.T) {
	t.Parallel()

	if !matchSQLLikeWithCaseR75("München", "M%n", false) {
		t.Fatal("expected UTF-8 SQL LIKE match for München")
	}
	if !matchSQLLikeWithCaseR75("café", "CAF_", true) {
		t.Fatal("expected UTF-8 SQL ILIKE match for café")
	}
	if !matchEQLWildcard("München", "Mün*n", false) {
		t.Fatal("expected UTF-8 EQL wildcard match")
	}
	if !matchESQLLike("東京タワー", "東京*") {
		t.Fatal("expected UTF-8 ES|QL LIKE match")
	}
}

func TestRound89Conformance_ESQLUnsignedLongEmptyArrayAndEQLRuns(t *testing.T) {
	t.Parallel()

	// TO_UNSIGNED_LONG returns uint64 for > MaxInt64 and preserves numeric ordering.
	bigA, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{"18446744073709551615"})
	if !ok {
		t.Fatal("TO_UNSIGNED_LONG did not handle MaxUint64")
	}
	uA, isU := bigA.(uint64)
	if !isU || uA != math.MaxUint64 {
		t.Fatalf("expected uint64(MaxUint64), got %T(%v)", bigA, bigA)
	}
	bigB, _ := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{"9223372036854775808"})
	if compareESQLValues(bigA, bigB) <= 0 {
		t.Fatalf("expected MaxUint64 > 2^63, got %v vs %v", bigA, bigB)
	}

	// ISNULL([]), ISNOTNULL([]), CIDR_MATCH([], ...)
	if v, _ := evalESQLFuncRound57("ISNULL", []any{[]any{}}); v != true {
		t.Fatalf("expected ISNULL([]) == true, got %#v", v)
	}
	if v, _ := evalESQLFuncRound57("ISNOTNULL", []any{[]any{}}); v != false {
		t.Fatalf("expected ISNOTNULL([]) == false, got %#v", v)
	}
	if v, _ := evalESQLFuncRound57("CIDR_MATCH", []any{[]any{}, "10.0.0.0/8"}); v != nil {
		t.Fatalf("expected CIDR_MATCH([], ...) == nil, got %#v", v)
	}

	// FLOOR/CEIL overflow safety
	if v, _ := evalESQLFuncRound57("FLOOR", []any{1e20}); v != 1e20 {
		t.Fatalf("expected FLOOR(1e20) == float64(1e20), got %T(%v)", v, v)
	}
	if v, _ := evalESQLFuncRound57("CEIL", []any{math.NaN()}); v != nil {
		t.Fatalf("expected CEIL(NaN) == nil, got %#v", v)
	}

	// EQL sequence with runs=3
	toks, err := tokenizeEQL(`sequence by host [process where name == "cmd.exe"] with runs=3`)
	if err != nil {
		t.Fatalf("tokenizeEQL failed: %v", err)
	}
	ast, err := (&eqlParser{toks: toks}).parseQuery()
	if err != nil || len(ast.stages) != 3 {
		t.Fatalf("expected 3 expanded stages for EQL with runs=3, got len=%d err=%v", len(ast.stages), err)
	}
	toksBad, err := tokenizeEQL(`sequence by host [process where name == "cmd.exe"] with bogus=1 [file where name == "a"]`)
	if err != nil {
		t.Fatalf("tokenizeEQL bad failed: %v", err)
	}
	if _, err := (&eqlParser{toks: toksBad}).parseQuery(); err == nil {
		t.Fatal("expected error for unknown EQL sequence with option")
	}
}

func TestRound89Conformance_PPLHeadOffsetFillNullDedupAndRuleSort(t *testing.T) {
	t.Parallel()

	esql, err := translatePPLFillNullStageR75("with -1 in price")
	if err != nil || !strings.Contains(esql, "COALESCE(price, -1)") {
		t.Fatalf("expected numeric -1 in fillnull, got %q err=%v", esql, err)
	}
	esql2, err := translatePPLFillNullStageR75("value = 0 price")
	if err != nil || !strings.Contains(esql2, "COALESCE(price, 0)") {
		t.Fatalf("expected value = 0 fillnull, got %q err=%v", esql2, err)
	}

	// compareRuleSortAfterR84 honors missing: "_first"
	sorts := esast.SortSlice{{Entry: esast.SortEntry{Field: "n", Order: "asc", Missing: "_first"}}}
	if cmp := compareRuleSortAfterR84([]any{nil}, []any{int64(1)}, sorts); cmp >= 0 {
		t.Fatalf("expected nil < 1 with missing:_first, got %d", cmp)
	}

	srv := NewServer("es_r89_conf", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	_, _ = r89Req(t, h, http.MethodPut, "/r89_ppl", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, "", "", nil)
	for _, doc := range []struct {
		id   string
		body string
	}{
		{"1", `{"k":"a","n":1}`},
		{"2", `{"k":"b","n":2}`},
		{"3", `{"k":"c","n":3}`},
		{"4", `{"k":"d","n":4}`},
		{"5", `{"n":5}`},
	} {
		_, _ = r89Req(t, h, http.MethodPost, "/r89_ppl/_doc/"+doc.id+"?refresh=true", doc.body, "", "", nil)
	}
	// HEAD 2 FROM 2 | STATS count = COUNT(*) must return 2 (not sliced to 0).
	code, body := r89Req(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"source=r89_ppl | sort n | head 2 from 2 | stats count()"}`, "", "", nil)
	if code != http.StatusOK || !strings.Contains(body, "[[2]]") {
		t.Fatalf("expected 200 [[2]] for PPL head 2 from 2 | stats count(), got %d %s", code, body)
	}
	// DEDUP default keepempty=false must drop doc 5 (null k).
	code, body = r89Req(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"source=r89_ppl | dedup k"}`, "", "", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for PPL dedup k, got %d %s", code, body)
	}
	var pplResp map[string]any
	_ = json.Unmarshal([]byte(body), &pplResp)
	if tot, _ := pplResp["total"].(float64); int(tot) != 4 {
		t.Fatalf("expected 4 rows from dedup k (dropping null k), got %v: %s", tot, body)
	}
}

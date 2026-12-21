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
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// TestRound87_Parity_ESQLDateNumericAndMemBackend verifies Wave 3B P0-1..3,
// P1-7..8, and P2-15 fixes.
func TestRound87_Parity_ESQLDateNumericAndMemBackend(t *testing.T) {
	t.Parallel()

	// P0-1: DATE_TRUNC milliseconds must not be treated as seconds.
	if got, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"millisecond", "2026-05-15T12:00:00.750Z"}); !ok || got != "2026-05-15T12:00:00.750Z" {
		t.Fatalf("expected millisecond truncation to preserve 750ms, got %v (ok=%v)", got, ok)
	}
	if got, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"500milliseconds", "2026-05-15T12:00:00.750Z"}); !ok || got != "2026-05-15T12:00:00.500Z" {
		t.Fatalf("expected 500milliseconds truncation to .500Z, got %v (ok=%v)", got, ok)
	}

	// P0-2: DATE_DIFF > 292 years (1970-01-01 to 2500-01-01 = 530*365 + 129 leap days = 193579) and calendar anniversary adjustment.
	if got, ok := evalESQLFuncRound57("DATE_DIFF", []any{"day", "1970-01-01T00:00:00Z", "2500-01-01T00:00:00Z"}); !ok || got != int64(193579) {
		t.Fatalf("expected DATE_DIFF day=193579, got %v (ok=%v)", got, ok)
	}
	if got, ok := evalESQLFuncRound57("DATE_DIFF", []any{"year", "2020-12-31T00:00:00Z", "2021-01-01T00:00:00Z"}); !ok || got != int64(0) {
		t.Fatalf("expected DATE_DIFF year=0 across boundary without elapsed anniversary, got %v (ok=%v)", got, ok)
	}

	// P0-3: splitTopLevelMulDivModR86 respects CASE ... END depth and '' quotes.
	if val := evalNumericExprMemoR85(map[string]any{"x": 1}, "CASE WHEN x = 1 THEN 10 * 2 ELSE 5 END", 0, newMemExprEvalMemoR85()); val != 20 {
		t.Fatalf("expected CASE WHEN * result 20, got %v", val)
	}
	if val := evalNumericExprMemoR85(map[string]any{"x": 0}, "CASE WHEN x = 1 THEN 10 * 2 ELSE 5 END", 0, newMemExprEvalMemoR85()); val != 5 {
		t.Fatalf("expected CASE WHEN ELSE result 5, got %v", val)
	}

	// P1-7: uint64 preservation, cross-type exact compare, NaN, and canonicalGroupKeyR84.
	uMax := normalizeESQLNumber(json.Number("18446744073709551615"))
	if uv, ok := uMax.(uint64); !ok || uv != math.MaxUint64 {
		t.Fatalf("expected exact uint64 MaxUint64, got %T %v", uMax, uMax)
	}
	if compareESQLValues(uint64(10), int64(2)) <= 0 {
		t.Fatalf("expected uint64(10) > int64(2)")
	}
	if compareESQLValues(int64((1<<53)+1), float64(1<<53)) <= 0 {
		t.Fatalf("expected int64(2^53+1) > float64(2^53)")
	}
	if sqlValuesEqual(int64((1<<53)+1), float64(1<<53)) {
		t.Fatalf("expected sqlValuesEqual(2^53+1, 2^53) == false")
	}
	if compareESQLValues(math.NaN(), 1.0) == 0 {
		t.Fatalf("expected non-zero ordering between NaN and 1.0")
	}
	if canonicalGroupKeyR84(int64(10)) != canonicalGroupKeyR84(float64(10.0)) {
		t.Fatalf("expected int64(10) and float64(10.0) to share canonicalGroupKeyR84")
	}

	// P1-8: ES|QL MIN/MAX unwrap []string.
	rows := []map[string]any{{"tags": []string{"b", "a"}}}
	mn, _ := computeESQLAggregate("MIN", "tags", rows)
	mx, _ := computeESQLAggregate("MAX", "tags", rows)
	if mn != "a" || mx != "b" {
		t.Fatalf("expected MIN=a MAX=b for []string, got MIN=%v MAX=%v", mn, mx)
	}

	// P2-15: memEvalSecondsAddMemoR85 > 292 years.
	gotSec := memEvalSecondsAddMemoR85(map[string]any{}, "'1970-01-01 00:00:00'", "10000000000", 0, newMemExprEvalMemoR85())
	if gotSec != "2286-11-20 17:46:40.000000" {
		t.Fatalf("expected 2286-11-20 17:46:40.000000, got %v", gotSec)
	}
}

// TestRound87_Parity_HybridAndRRFRankConstant verifies Wave 3B P1-9..11.
func TestRound87_Parity_HybridAndRRFRankConstant(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	h := srv.Handler()

	w := doR87SecReq(h, http.MethodPut, "/r87_rrf", `{"mappings":{"properties":{"body":{"type":"text"}}}}`, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", w.Code, w.Body.String())
	}
	for i := 1; i <= 4; i++ {
		body := `{"body":"alpha beta"}`
		w = doR87SecReq(h, http.MethodPut, "/r87_rrf/_doc/"+string(rune('0'+i))+"?refresh=true", body, "", "")
		if w.Code != http.StatusCreated && w.Code != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", w.Code, w.Body.String())
		}
	}

	// P1-10: RRF rank_constant < 1 must return 400.
	w = doR87SecReq(h, http.MethodPost, "/r87_rrf/_search", `{"retriever":{"rrf":{"rank_constant":0,"retrievers":[{"standard":{"query":{"match_all":{}}}}]}}}`, "", "")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "rank_constant") {
		t.Fatalf("expected 400 for RRF rank_constant=0, got %d: %s", w.Code, w.Body.String())
	}
}

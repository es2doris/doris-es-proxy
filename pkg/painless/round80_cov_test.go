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

package painless

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRound80Cov_PainlessFmtBigDecimalAndIPHelpers(t *testing.T) {
	t.Parallel()

	// coercePainlessFmtArgR80 across types and verbs
	if got := coercePainlessFmtArgR80(nil, 's'); got != "null" {
		t.Fatalf("expected null for nil %%s, got %v", got)
	}
	if got := coercePainlessFmtArgR80("abc", 'S'); got != "ABC" {
		t.Fatalf("expected ABC for %%S, got %v", got)
	}
	if got := coercePainlessFmtArgR80(123, 'S'); got != "123" {
		t.Fatalf("expected 123 for %%S, got %v", got)
	}
	if got := coercePainlessFmtArgR80(nil, 'b'); got != "false" {
		t.Fatalf("expected false, got %v", got)
	}
	if got := coercePainlessFmtArgR80(false, 'B'); got != "FALSE" {
		t.Fatalf("expected FALSE, got %v", got)
	}
	if got := coercePainlessFmtArgR80(true, 'B'); got != "TRUE" {
		t.Fatalf("expected TRUE, got %v", got)
	}
	if got := coercePainlessFmtArgR80("x", 'b'); got != "true" {
		t.Fatalf("expected true, got %v", got)
	}
	for _, nv := range []any{int(3), int64(4), int32(5), uint(6), uint64(7), json.Number("8.5")} {
		if f, ok := coercePainlessFmtArgR80(nv, 'f').(float64); !ok || f <= 0 {
			t.Fatalf("expected float64 for %T, got %T (%v)", nv, coercePainlessFmtArgR80(nv, 'f'), coercePainlessFmtArgR80(nv, 'f'))
		}
	}
	if got := coercePainlessFmtArgR80(float64(42), 'd'); got != int64(42) {
		t.Fatalf("expected int64(42), got %T (%v)", got, got)
	}
	if got := coercePainlessFmtArgR80(json.Number("99"), 'x'); got != int64(99) {
		t.Fatalf("expected int64(99), got %T (%v)", got, got)
	}
	if got := coercePainlessFmtArgR80(rune('a'), 'C'); got != 'A' {
		t.Fatalf("expected 'A', got %v", got)
	}
	if got := coercePainlessFmtArgR80(int64('z'), 'C'); got != 'Z' {
		t.Fatalf("expected 'Z', got %v", got)
	}

	// estimatePainlessFmtArgLenR80
	if estimatePainlessFmtArgLenR80(nil) != 4 || estimatePainlessFmtArgLenR80([]byte("ab")) != 2 || estimatePainlessFmtArgLenR80(true) != 5 || estimatePainlessFmtArgLenR80("xyz") != 3 || estimatePainlessFmtArgLenR80(42) != 64 {
		t.Fatalf("unexpected estimatePainlessFmtArgLenR80 result")
	}

	// safePainlessSprintfR77 positional, grouping flag ',', '[n]' Go positional, width error, bad verb
	out, err := safePainlessSprintfR77("%2$s %,[1]d %+05.2f %b %B %S %C %% %", []any{1234, "hi", 3.5, true, false, "ok", rune('q')})
	if err != nil || !strings.Contains(out, "hi") || !strings.Contains(out, "1234") {
		t.Fatalf("unexpected safePainlessSprintfR77 output: %q err=%v", out, err)
	}
	if _, err := safePainlessSprintfR77("%99999s", []any{"a"}); err == nil {
		t.Fatalf("expected width error on oversized format width")
	}
	tooMany := strings.Repeat("%s", 4100)
	if _, err := safePainlessSprintfR77(tooMany, []any{"a"}); err == nil {
		t.Fatalf("expected spec count error")
	}

	// Eval multi-dim arrays, brace initializers, and BigDecimal scale/div/divideAndRemainder
	res, err := Eval(map[string]any{}, `
		int[][] m = new int[2][3];
		m[1][2] = 7;
		int[] arr = new int[] {10, 20, 30};
		return m[1][2] + arr[1];
	`, nil)
	if err != nil || res != int64(27) {
		t.Fatalf("unexpected multi-dim / brace initializer eval: %v err=%v", res, err)
	}

	bd1, err := parsePainlessBigDecimalStringChecked("100.50")
	if err != nil || bd1 == nil {
		t.Fatalf("parsePainlessBigDecimalStringChecked failed: %v", err)
	}
	bd2, _ := parsePainlessBigDecimalStringChecked("3")
	if _, err := bd1.setScale(5, "HALF_UP"); err != nil {
		t.Fatalf("setScale expand failed: %v", err)
	}
	if _, err := bd1.setScale(1, "HALF_UP"); err != nil {
		t.Fatalf("setScale shrink failed: %v", err)
	}
	if _, _, err := bd1.divideAndRemainder(bd2); err != nil {
		t.Fatalf("divideAndRemainder failed: %v", err)
	}
	if _, _, err := bd1.divideAndRemainder(newPainlessBigDecimal(bigTenPowPainless(0), 0)); err != nil {
		t.Fatalf("divideAndRemainder 1 failed: %v", err)
	}
}

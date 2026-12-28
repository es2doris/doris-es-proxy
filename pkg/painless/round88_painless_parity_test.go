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
	"math"
	"strings"
	"testing"
)

func TestRound88Parity_MathFloat32OverloadsAndAbsIntMin(t *testing.T) {
	t.Parallel()

	ulp, err := Eval(map[string]any{}, `return Math.ulp(1.0f);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.ulp(1.0f) failed: %v", err)
	}
	f32Ulp, ok := ulp.(float32)
	if !ok || f32Ulp < 1e-8 || f32Ulp > 1e-6 {
		t.Fatalf("Math.ulp(1.0f) = %T(%v), want float32(~1.1920929e-7)", ulp, ulp)
	}

	nextUp, err := Eval(map[string]any{}, `return Math.nextUp(0.0f);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.nextUp(0.0f) failed: %v", err)
	}
	if got, ok := nextUp.(float32); !ok || got != math.SmallestNonzeroFloat32 {
		t.Fatalf("Math.nextUp(0.0f) = %T(%v), want float32(%v)", nextUp, nextUp, math.SmallestNonzeroFloat32)
	}

	nextDown, err := Eval(map[string]any{}, `return Math.nextDown(0.0f);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.nextDown(0.0f) failed: %v", err)
	}
	if got, ok := nextDown.(float32); !ok || got != -math.SmallestNonzeroFloat32 {
		t.Fatalf("Math.nextDown(0.0f) = %T(%v), want float32(%v)", nextDown, nextDown, -math.SmallestNonzeroFloat32)
	}

	nextAfter, err := Eval(map[string]any{}, `return Math.nextAfter(1.0f, 2.0);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.nextAfter(1.0f, 2.0) failed: %v", err)
	}
	wantNA := math.Nextafter32(1.0, 2.0)
	if got, ok := nextAfter.(float32); !ok || got != wantNA {
		t.Fatalf("Math.nextAfter(1.0f, 2.0) = %T(%v), want float32(%v)", nextAfter, nextAfter, wantNA)
	}

	scalb, err := Eval(map[string]any{}, `return Math.scalb(1.0f, 128);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.scalb(1.0f, 128) failed: %v", err)
	}
	if got, ok := scalb.(float32); !ok || !math.IsInf(float64(got), 1) {
		t.Fatalf("Math.scalb(1.0f, 128) = %T(%v), want float32(+Inf)", scalb, scalb)
	}

	signum, err := Eval(map[string]any{}, `return Math.signum(-2.0f);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.signum(-2.0f) failed: %v", err)
	}
	if got, ok := signum.(float32); !ok || got != -1.0 {
		t.Fatalf("Math.signum(-2.0f) = %T(%v), want float32(-1)", signum, signum)
	}

	copySign, err := Eval(map[string]any{}, `return Math.copySign(1.0f, -2.0f);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.copySign(1.0f, -2.0f) failed: %v", err)
	}
	if got, ok := copySign.(float32); !ok || got != -1.0 {
		t.Fatalf("Math.copySign(1.0f, -2.0f) = %T(%v), want float32(-1)", copySign, copySign)
	}

	clamped, err := Eval(map[string]any{}, `return Math.clamp(5.0f, 1.0f, 3.0f);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.clamp(5.0f, 1.0f, 3.0f) failed: %v", err)
	}
	if got, ok := clamped.(float32); !ok || got != 3.0 {
		t.Fatalf("Math.clamp(5.0f, 1.0f, 3.0f) = %T(%v), want float32(3)", clamped, clamped)
	}

	absIntMin, err := Eval(map[string]any{}, `return Math.abs(Integer.MIN_VALUE);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.abs(Integer.MIN_VALUE) failed: %v", err)
	}
	if absIntMin != int64(math.MinInt32) {
		t.Fatalf("Math.abs(Integer.MIN_VALUE) = %v, want %d", absIntMin, math.MinInt32)
	}

	absLong, err := Eval(map[string]any{}, `return Math.abs(-2147483648L);`, map[string]any{})
	if err != nil {
		t.Fatalf("Math.abs(-2147483648L) failed: %v", err)
	}
	if absLong != int64(2147483648) {
		t.Fatalf("Math.abs(-2147483648L) = %v, want 2147483648", absLong)
	}
}

func TestRound88Parity_DurationParseAndDateTimeFormatter(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"P1DT", "P1DT1HT2M", "P999999999D", "PT9999999999999H"} {
		if _, ok := parseISO8601DurationPainless(bad); ok {
			t.Fatalf("expected parseISO8601DurationPainless(%q) to fail", bad)
		}
	}
	if d, ok := parseISO8601DurationPainless("P1DT2H30M"); !ok || d.Hours() != 26.5 {
		t.Fatalf("parseISO8601DurationPainless(P1DT2H30M) = (%v, %v), want 26h30m", d, ok)
	}

	doy, err := Eval(map[string]any{}, `return DateTimeFormatter.ofPattern("yyyy-DDD").format(LocalDate.of(2025, 2, 1));`, map[string]any{})
	if err != nil {
		t.Fatalf("DateTimeFormatter yyyy-DDD failed: %v", err)
	}
	if doy != "2025-032" {
		t.Fatalf("DateTimeFormatter yyyy-DDD = %v, want 2025-032", doy)
	}

	standaloneMonth := translateJavaDateTimePatternToGo("LLLL LLL LL L")
	if standaloneMonth != "January Jan 01 1" {
		t.Fatalf("standalone month pattern = %q, want %q", standaloneMonth, "January Jan 01 1")
	}
	if got := translateJavaDateTimePatternToGo("XXXXX"); got != "Z07:00:00" {
		t.Fatalf("XXXXX pattern = %q, want Z07:00:00", got)
	}
	if got := translateJavaDateTimePatternToGo("ZZZZ"); got != "GMT-07:00" {
		t.Fatalf("ZZZZ pattern = %q, want GMT-07:00", got)
	}
	if got := translateJavaDateTimePatternToGo("n"); got != painlessFracSecTokenR94(9) {
		t.Fatalf("n pattern = %q, want %q", got, painlessFracSecTokenR94(9))
	}
}

func TestRound88Parity_CollectorsAndSummaryStatistics(t *testing.T) {
	t.Parallel()

	if _, err := Eval(map[string]any{}, `return ["a", "b"].stream().collect(Collectors.joining(null));`, map[string]any{}); err == nil || !strings.Contains(err.Error(), "NullPointerException") {
		t.Fatalf("expected NullPointerException for Collectors.joining(null), got %v", err)
	}
	if _, err := Eval(map[string]any{}, `return ["a", "b"].stream().collect(Collectors.joining(",", null, "]"));`, map[string]any{}); err == nil || !strings.Contains(err.Error(), "NullPointerException") {
		t.Fatalf("expected NullPointerException for Collectors.joining null prefix, got %v", err)
	}
	if _, err := Eval(map[string]any{}, `return ["a", "b"].stream().collect(Collectors.joining(1 / 0));`, map[string]any{}); err == nil {
		t.Fatal("expected division error propagated from Collectors.joining delimiter")
	}

	flatRes, err := evalStreamCollectorPainless(
		`Collectors.flatMapping(x -> x, Collectors.toList())`,
		[]any{[]string{"a", "b"}, []int64{1, 2}, []float64{1.5}},
		map[string]any{},
		map[string]any{},
		0,
	)
	if err != nil {
		t.Fatalf("Collectors.flatMapping failed: %v", err)
	}
	flatSlice, ok := flatRes.([]any)
	if !ok || len(flatSlice) != 5 {
		t.Fatalf("expected 5 flattened items, got %#v", flatRes)
	}

	minOpt, err := evalStreamCollectorPainless(
		`Collectors.minBy(Comparator.naturalOrder())`,
		[]any{nil},
		map[string]any{},
		map[string]any{},
		0,
	)
	if err != nil {
		t.Fatalf("Collectors.minBy failed: %v", err)
	}
	if opt, ok := minOpt.(*painlessOptional); !ok || opt.present {
		t.Fatalf("expected empty Optional for minBy([nil]), got %#v", minOpt)
	}

	if _, err := Eval(map[string]any{}, `def s = new IntSummaryStatistics(); s.combine(new HashMap()); return s;`, map[string]any{}); err == nil || !strings.Contains(err.Error(), "ClassCastException") {
		t.Fatalf("expected ClassCastException combining IntSummaryStatistics with HashMap, got %v", err)
	}
	if _, err := Eval(map[string]any{}, `def s1 = new IntSummaryStatistics(); def s2 = new LongSummaryStatistics(); s1.combine(s2); return s1;`, map[string]any{}); err == nil || !strings.Contains(err.Error(), "ClassCastException") {
		t.Fatalf("expected ClassCastException combining IntSummaryStatistics with LongSummaryStatistics, got %v", err)
	}
}

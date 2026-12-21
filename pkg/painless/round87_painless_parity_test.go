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
	"errors"
	"math"
	"testing"
	"time"
)

func TestRound87_MathPowAndNextAfterParity(t *testing.T) {
	t.Parallel()

	// Java Math.pow spec: NaN exponent or (±1)^(±Inf) returns NaN.
	powNaNCases := []struct {
		name   string
		f1, f2 float64
	}{
		{"one_nan", 1.0, math.NaN()},
		{"neg_one_nan", -1.0, math.NaN()},
		{"two_nan", 2.0, math.NaN()},
		{"one_pos_inf", 1.0, math.Inf(1)},
		{"one_neg_inf", 1.0, math.Inf(-1)},
		{"neg_one_pos_inf", -1.0, math.Inf(1)},
		{"neg_one_neg_inf", -1.0, math.Inf(-1)},
	}
	for _, tc := range powNaNCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := applyBinaryMathDoubleRound58("Math.pow", tc.f1, tc.f2)
			if !math.IsNaN(got) {
				t.Fatalf("Math.pow(%v, %v) = %v, want NaN", tc.f1, tc.f2, got)
			}
		})
	}

	if got := applyBinaryMathDoubleRound58("Math.pow", 2.0, 3.0); got != 8.0 {
		t.Fatalf("Math.pow(2.0, 3.0) = %v, want 8.0", got)
	}

	// Java Math.nextAfter spec: equal values return the second argument (preserving signed zero).
	posZero := 0.0
	negZero := math.Copysign(0.0, -1.0)
	if got := applyBinaryMathDoubleRound58("Math.nextAfter", posZero, negZero); !math.Signbit(got) || got != 0 {
		t.Fatalf("Math.nextAfter(+0.0, -0.0) = %v (signbit=%v), want -0.0", got, math.Signbit(got))
	}
	if got := applyBinaryMathDoubleRound58("Math.nextAfter", negZero, posZero); math.Signbit(got) || got != 0 {
		t.Fatalf("Math.nextAfter(-0.0, +0.0) = %v (signbit=%v), want +0.0", got, math.Signbit(got))
	}
	if got := applyBinaryMathDoubleRound58("Math.nextAfter", math.NaN(), 1.0); !math.IsNaN(got) {
		t.Fatalf("Math.nextAfter(NaN, 1.0) = %v, want NaN", got)
	}
	if got := applyBinaryMathDoubleRound58("Math.nextAfter", 1.0, math.NaN()); !math.IsNaN(got) {
		t.Fatalf("Math.nextAfter(1.0, NaN) = %v, want NaN", got)
	}
}

func TestRound87_BigDecimalValueOfAndParseChecked(t *testing.T) {
	t.Parallel()

	nfeInputs := []any{
		math.NaN(),
		math.Inf(1),
		math.Inf(-1),
		float32(math.NaN()),
		float32(math.Inf(1)),
		float32(math.Inf(-1)),
	}
	for _, in := range nfeInputs {
		_, err := parsePainlessBigDecimalChecked(in)
		var pe *painlessExceptionError
		if !errors.As(err, &pe) || pe.exType != "NumberFormatException" {
			t.Fatalf("parsePainlessBigDecimalChecked(%#v) err = %v, want NumberFormatException", in, err)
		}
	}

	bd32, err := parsePainlessBigDecimalChecked(float32(1.5))
	if err != nil || bd32 == nil || bd32.String() != "1.5" {
		t.Fatalf("parsePainlessBigDecimalChecked(float32(1.5)) = (%v, %v), want 1.5", bd32, err)
	}
	bdI32, err := parsePainlessBigDecimalChecked(int32(42))
	if err != nil || bdI32 == nil || bdI32.String() != "42" {
		t.Fatalf("parsePainlessBigDecimalChecked(int32(42)) = (%v, %v), want 42", bdI32, err)
	}

	// BigDecimal.valueOf with non-numeric/null/NaN/Inf args throws NumberFormatException.
	errExprs := []string{
		`BigDecimal.valueOf(Double.NaN)`,
		`BigDecimal.valueOf(Double.POSITIVE_INFINITY)`,
		`BigDecimal.valueOf(Double.NEGATIVE_INFINITY)`,
		`BigDecimal.valueOf(null)`,
		`BigDecimal.valueOf('not-a-number')`,
	}
	for _, expr := range errExprs {
		_, err := Eval(nil, expr, nil)
		var pe *painlessExceptionError
		if !errors.As(err, &pe) || pe.exType != "NumberFormatException" {
			t.Fatalf("%s err = %v, want NumberFormatException", expr, err)
		}
	}

	// 0-arg fallback remains intact.
	got, err := Eval(nil, `BigDecimal.valueOf().toString()`, nil)
	if err != nil || got != "0" {
		t.Fatalf("BigDecimal.valueOf().toString() = (%#v, %v), want \"0\"", got, err)
	}
}

func TestRound87_AddChronoUnitOverflowFree(t *testing.T) {
	t.Parallel()

	base := time.Date(2000, 1, 1, 0, 0, 0, 123456789, time.UTC)
	const days300Years = 300 * 365
	want := time.Unix(base.Unix()+days300Years*86400, int64(base.Nanosecond())).In(time.UTC)

	cases := []struct {
		unit   string
		amount int64
	}{
		{"MINUTES", days300Years * 24 * 60},
		{"HOURS", days300Years * 24},
		{"HALF_DAYS", days300Years * 2},
	}
	for _, tc := range cases {
		got, err := addChronoUnitToTimeRound62(base, tc.amount, tc.unit)
		if err != nil {
			t.Fatalf("addChronoUnitToTimeRound62(%s, %d) failed: %v", tc.unit, tc.amount, err)
		}
		if !got.Equal(want) {
			t.Fatalf("addChronoUnitToTimeRound62(%s, %d) = %s, want %s", tc.unit, tc.amount, got.Format(time.RFC3339Nano), want.Format(time.RFC3339Nano))
		}
		if got.Year() != 2299 {
			t.Fatalf("addChronoUnitToTimeRound62(%s, %d) year = %d, want 2299 (no Duration overflow)", tc.unit, tc.amount, got.Year())
		}
	}
}

func TestRound87_CollectionsMinMaxFirstTie(t *testing.T) {
	t.Parallel()

	// Comparator compares by string length; ties must return the FIRST element.
	minExpr := `Collections.min(['aa', 'b', 'c', 'dd'], (a, b) -> a.length() - b.length())`
	gotMin, err := Eval(nil, minExpr, nil)
	if err != nil {
		t.Fatalf("%s failed: %v", minExpr, err)
	}
	if gotMin != "b" {
		t.Fatalf("%s = %#v, want \"b\"", minExpr, gotMin)
	}

	maxExpr := `Collections.max(['b', 'aa', 'dd', 'c'], (a, b) -> a.length() - b.length())`
	gotMax, err := Eval(nil, maxExpr, nil)
	if err != nil {
		t.Fatalf("%s failed: %v", maxExpr, err)
	}
	if gotMax != "aa" {
		t.Fatalf("%s = %#v, want \"aa\"", maxExpr, gotMax)
	}
}

func TestRound87_ParseZoneLocationExtendedFormats(t *testing.T) {
	t.Parallel()

	ref := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		input      string
		wantOffset int
	}{
		{"+05:30:15", 5*3600 + 30*60 + 15},
		{"-02:15:45", -(2*3600 + 15*60 + 45)},
		{"+053015", 5*3600 + 30*60 + 15},
		{"-021545", -(2*3600 + 15*60 + 45)},
		{"UT+03:30:00", 3*3600 + 30*60},
		{"UT-04:00:30", -(4*3600 + 30)},
		{"UT+0530", 5*3600 + 30*60},
		{"UT-02", -2 * 3600},
	}
	for _, tc := range cases {
		loc := parseZoneLocationPainless(tc.input)
		_, got := ref.In(loc).Zone()
		if got != tc.wantOffset {
			t.Fatalf("parseZoneLocationPainless(%q) offset = %d, want %d", tc.input, got, tc.wantOffset)
		}
	}
}

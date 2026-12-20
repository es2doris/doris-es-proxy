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
	"math/big"
	"testing"
	"time"
)

func TestRound86_BigDecimalDoubleValueAndEngineeringZero(t *testing.T) {
	t.Parallel()

	posOverflow := newPainlessBigDecimal(big.NewInt(1), -400)
	if got := posOverflow.float64Value(); !math.IsInf(got, 1) {
		t.Fatalf("BigDecimal(1e400).float64Value() = %v, want +Inf", got)
	}
	negOverflow := newPainlessBigDecimal(big.NewInt(-1), -400)
	if got := negOverflow.float64Value(); !math.IsInf(got, -1) {
		t.Fatalf("BigDecimal(-1e400).float64Value() = %v, want -Inf", got)
	}
	hugeOverflow := newPainlessBigDecimal(big.NewInt(1), -(maxBigDecimalScale + 10))
	if got := hugeOverflow.float64Value(); !math.IsInf(got, 1) {
		t.Fatalf("BigDecimal(1e%d).float64Value() = %v, want +Inf", maxBigDecimalScale+10, got)
	}
	underflow := newPainlessBigDecimal(big.NewInt(1), 400)
	if got := underflow.float64Value(); got != 0 || math.Signbit(got) {
		t.Fatalf("BigDecimal(1e-400).float64Value() = %v, want +0", got)
	}
	negUnderflow := newPainlessBigDecimal(big.NewInt(-1), 400)
	if got := negUnderflow.float64Value(); got != 0 || !math.Signbit(got) {
		t.Fatalf("BigDecimal(-1e-400).float64Value() = %v, want -0", got)
	}

	engCases := []struct {
		scale int
		want  string
	}{
		{0, "0"},
		{1, "0.0"},
		{6, "0.000000"},
		{7, "0.0E-6"},
		{8, "0.00E-6"},
		{9, "0E-9"},
		{10, "0.0E-9"},
		{20, "0.00E-18"},
		{-1, "0.00E+3"},
		{-2, "0.0E+3"},
		{-3, "0E+3"},
		{-4, "0.00E+6"},
	}
	for _, tc := range engCases {
		got := newPainlessBigDecimal(big.NewInt(0), tc.scale).toEngineeringString()
		if got != tc.want {
			t.Errorf("BigDecimal(0, scale=%d).toEngineeringString() = %q, want %q", tc.scale, got, tc.want)
		}
	}
}

func TestRound86_MathUlpGetExponentScalb(t *testing.T) {
	t.Parallel()

	// Math.ulp symmetry and boundary values
	if neg, pos := applyUnaryMathDoubleRound58("Math.ulp", -1.0), applyUnaryMathDoubleRound58("Math.ulp", 1.0); neg != pos {
		t.Fatalf("Math.ulp(-1.0) = %g, want %g (same as Math.ulp(1.0))", neg, pos)
	}
	if neg, pos := applyUnaryMathDoubleRound58("Math.ulp", -0.5), applyUnaryMathDoubleRound58("Math.ulp", 0.5); neg != pos {
		t.Fatalf("Math.ulp(-0.5) = %g, want %g", neg, pos)
	}
	if got := applyUnaryMathDoubleRound58("Math.ulp", math.Copysign(0, -1)); got != math.SmallestNonzeroFloat64 {
		t.Fatalf("Math.ulp(-0.0) = %g, want %g", got, math.SmallestNonzeroFloat64)
	}
	if got := applyUnaryMathDoubleRound58("Math.ulp", -math.MaxFloat64); got != math.Pow(2, 971) {
		t.Fatalf("Math.ulp(-MaxFloat64) = %g, want 2^971", got)
	}

	// Math.ulp through Eval
	res, err := Eval(map[string]any{}, `return Math.ulp(-1.0) == Math.ulp(1.0);`, map[string]any{})
	if err != nil || res != true {
		t.Fatalf("Eval Math.ulp(-1.0) == Math.ulp(1.0) got (%v, %v), want (true, nil)", res, err)
	}

	// Math.getExponent IEEE-754 biased exponent extraction (double & float)
	expCases := []struct {
		name string
		arg  any
		want int64
	}{
		{"double zero", float64(0), -1023},
		{"double neg zero", math.Copysign(0, -1), -1023},
		{"double MIN_VALUE", math.SmallestNonzeroFloat64, -1023},
		{"double subnormal", math.SmallestNonzeroFloat64 * 16, -1023},
		{"double 1.0", float64(1.0), 0},
		{"double 8.0", float64(8.0), 3},
		{"double MAX_VALUE", math.MaxFloat64, 1023},
		{"double NaN", math.NaN(), 1024},
		{"double +Inf", math.Inf(1), 1024},
		{"double -Inf", math.Inf(-1), 1024},
		{"float zero", float32(0), -127},
		{"float MIN_VALUE", float32(math.SmallestNonzeroFloat32), -127},
		{"float 1.0", float32(1.0), 0},
		{"float MAX_VALUE", float32(math.MaxFloat32), 127},
		{"float NaN", float32(math.NaN()), 128},
		{"float +Inf", float32(math.Inf(1)), 128},
		{"float -Inf", float32(math.Inf(-1)), 128},
	}
	for _, tc := range expCases {
		got, err := Eval(map[string]any{}, `return Math.getExponent(params.x);`, map[string]any{"x": tc.arg})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: Math.getExponent(%v) = %v (%T), want %d", tc.name, tc.arg, got, got, tc.want)
		}
	}

	// Math.scalb amd64/arm64 safe clamping
	if got := applyBinaryMathDoubleRound58("Math.scalb", 1.0, 1e20); !math.IsInf(got, 1) {
		t.Fatalf("Math.scalb(1.0, 1e20) = %v, want +Inf", got)
	}
	if got := applyBinaryMathDoubleRound58("Math.scalb", 1.0, -1e20); got != 0 {
		t.Fatalf("Math.scalb(1.0, -1e20) = %v, want 0", got)
	}
	if got := applyBinaryMathDoubleRound58("Math.scalb", math.SmallestNonzeroFloat64, math.Inf(1)); !math.IsInf(got, 1) {
		t.Fatalf("Math.scalb(MIN_VALUE, +Inf) = %v, want +Inf", got)
	}
	if got := applyBinaryMathDoubleRound58("Math.scalb", math.MaxFloat64, math.Inf(-1)); got != 0 {
		t.Fatalf("Math.scalb(MAX_VALUE, -Inf) = %v, want 0", got)
	}
	if got := applyBinaryMathDoubleRound58("Math.scalb", 2.5, math.NaN()); got != 2.5 {
		t.Fatalf("Math.scalb(2.5, NaN) = %v, want 2.5", got)
	}
}

func TestRound86_DoubleStreamMinMaxNaN(t *testing.T) {
	t.Parallel()

	scripts := []struct {
		name   string
		script string
	}{
		{"min with middle NaN", `return DoubleStream.of(1.0, Double.NaN, 2.0).min().getAsDouble();`},
		{"min with leading NaN", `return DoubleStream.of(Double.NaN, 1.0, 2.0).min().getAsDouble();`},
		{"max with middle NaN", `return DoubleStream.of(1.0, Double.NaN, 2.0).max().getAsDouble();`},
		{"max with leading NaN", `return DoubleStream.of(Double.NaN, 1.0, 2.0).max().getAsDouble();`},
		{"min single NaN", `return DoubleStream.of(Double.NaN).min().getAsDouble();`},
	}
	for _, tc := range scripts {
		got, err := Eval(map[string]any{}, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		f, ok := got.(float64)
		if !ok || !math.IsNaN(f) {
			t.Errorf("%s: got %v (%T), want NaN", tc.name, got, got)
		}
	}

	minNegZero, err := Eval(map[string]any{}, `return DoubleStream.of(0.0, -0.0).min().getAsDouble();`, map[string]any{})
	if err != nil {
		t.Fatalf("min signed zero error: %v", err)
	}
	if f, ok := minNegZero.(float64); !ok || f != 0 || !math.Signbit(f) {
		t.Fatalf("DoubleStream.of(0.0, -0.0).min() = %v, want -0.0", minNegZero)
	}

	maxPosZero, err := Eval(map[string]any{}, `return DoubleStream.of(-0.0, 0.0).max().getAsDouble();`, map[string]any{})
	if err != nil {
		t.Fatalf("max signed zero error: %v", err)
	}
	if f, ok := maxPosZero.(float64); !ok || f != 0 || math.Signbit(f) {
		t.Fatalf("DoubleStream.of(-0.0, 0.0).max() = %v, want +0.0", maxPosZero)
	}
}

func TestRound86_DurationParseExactNanos(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want time.Duration
	}{
		{"PT1.000000001S", time.Second + time.Nanosecond},
		{"PT1234567.891234567S", 1234567*time.Second + 891234567*time.Nanosecond},
		{"PT0,000000003S", 3 * time.Nanosecond},
		{"-PT1.000000005S", -(time.Second + 5*time.Nanosecond)},
		{"PT-1.000000005S", -(time.Second + 5*time.Nanosecond)},
		{"PT1.5S", 1500 * time.Millisecond},
	}
	for _, tc := range cases {
		got, ok := parseISO8601DurationPainless(tc.in)
		if !ok {
			t.Fatalf("parseISO8601DurationPainless(%q) returned !ok", tc.in)
		}
		if got != tc.want {
			t.Errorf("parseISO8601DurationPainless(%q) = %d ns, want %d ns", tc.in, got.Nanoseconds(), tc.want.Nanoseconds())
		}
	}

	for _, bad := range []string{"PT1.5H", "P1.5D", "PT.5S", "PT1.1234567890S", "PT1.2.3S"} {
		if _, ok := parseISO8601DurationPainless(bad); ok {
			t.Errorf("parseISO8601DurationPainless(%q) succeeded, want false", bad)
		}
	}
}

func TestRound86_AddChronoUnitLargeAmounts(t *testing.T) {
	t.Parallel()

	base := time.Date(2000, 1, 1, 0, 0, 0, 500, time.UTC)

	// >292 years (~316.9 years) in seconds, millis, and micros
	secs := int64(10_000_000_000)
	gotSec, err := addChronoUnitToTimeRound62(base, secs, "SECONDS")
	if err != nil {
		t.Fatalf("addChronoUnitToTimeRound62 SECONDS err: %v", err)
	}
	wantSec := time.Unix(base.Unix()+secs, 500).UTC()
	if !gotSec.Equal(wantSec) {
		t.Errorf("SECONDS(+%d): got %v, want %v", secs, gotSec, wantSec)
	}

	millis := secs*1_000 + 250
	gotMs, err := addChronoUnitToTimeRound62(base, millis, "MILLIS")
	if err != nil {
		t.Fatalf("addChronoUnitToTimeRound62 MILLIS err: %v", err)
	}
	wantMs := time.Unix(base.Unix()+secs, 250_000_500).UTC()
	if !gotMs.Equal(wantMs) {
		t.Errorf("MILLIS(+%d): got %v, want %v", millis, gotMs, wantMs)
	}

	micros := secs*1_000_000 + 345
	gotUs, err := addChronoUnitToTimeRound62(base, micros, "MICROS")
	if err != nil {
		t.Fatalf("addChronoUnitToTimeRound62 MICROS err: %v", err)
	}
	wantUs := time.Unix(base.Unix()+secs, 345_500).UTC()
	if !gotUs.Equal(wantUs) {
		t.Errorf("MICROS(+%d): got %v, want %v", micros, gotUs, wantUs)
	}

	// Negative >292 years
	gotNegUs, err := addChronoUnitToTimeRound62(base, -micros, "MICROS")
	if err != nil {
		t.Fatalf("addChronoUnitToTimeRound62 negative MICROS err: %v", err)
	}
	wantNegUs := time.Unix(base.Unix()-secs, 500-345_000).UTC()
	if !gotNegUs.Equal(wantNegUs) {
		t.Errorf("MICROS(-%d): got %v, want %v", micros, gotNegUs, wantNegUs)
	}
}

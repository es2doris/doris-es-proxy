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
	"math"
	"math/big"
	"testing"
	"time"
)

func TestRound84BigDecimalMathContextCarryAndSingleRounding(t *testing.T) {
	t.Parallel()
	t.Run("applyMathContextCarryNormalization", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name     string
			unscaled int64
			scale    int
			prec     int
			mode     string
			wantU    string
			wantS    int
			wantStr  string
		}{
			{"9.999_p3_HALF_UP", 9999, 3, 3, "HALF_UP", "100", 1, "10.0"},
			{"-9.999_p3_HALF_UP", -9999, 3, 3, "HALF_UP", "-100", 1, "-10.0"},
			{"99.99_p3_HALF_UP", 9999, 2, 3, "HALF_UP", "100", 0, "100"},
			{"0.009999_p3_HALF_UP", 9999, 6, 3, "HALF_UP", "100", 4, "0.0100"},
			{"9.99_p2_UP", 999, 2, 2, "UP", "10", 0, "10"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				bd := newPainlessBigDecimal(big.NewInt(tc.unscaled), tc.scale)
				got, err := applyMathContextPainless(bd, painlessMathContext{
					precision:    tc.prec,
					roundingMode: tc.mode,
				})
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got.unscaled.String() != tc.wantU || got.scale != tc.wantS {
					t.Fatalf("got unscaled=%s scale=%d (str=%s), want unscaled=%s scale=%d (str=%s)",
						got.unscaled.String(), got.scale, got.String(), tc.wantU, tc.wantS, tc.wantStr)
				}
				if got.String() != tc.wantStr {
					t.Fatalf("got toString=%q, want %q", got.String(), tc.wantStr)
				}
			})
		}
	})

	t.Run("divideSingleRoundingNoDoubleRound", func(t *testing.T) {
		t.Parallel()
		// 1003999 / 800000 = 1.25499875.
		// Rounding once to 3 sig figs gives 1.25 (NOT 1.2550 -> 1.26).
		a := newPainlessBigDecimal(big.NewInt(1003999), 0)
		b := newPainlessBigDecimal(big.NewInt(800000), 0)
		for _, mode := range []string{"HALF_UP", "HALF_EVEN", "HALF_DOWN"} {
			got, err := divideBigDecimalWithMathContextPainless(a, b, painlessMathContext{
				precision:    3,
				roundingMode: mode,
			})
			if err != nil {
				t.Fatalf("mode %s unexpected error: %v", mode, err)
			}
			if got.String() != "1.25" {
				t.Fatalf("mode %s: got %s (u=%s, s=%d), want 1.25", mode, got.String(), got.unscaled.String(), got.scale)
			}
		}

		// Carry during divide: 9.999 / 1 at precision 3 HALF_UP -> 10.0 (scale 1, prec 3).
		gotCarry, err := divideBigDecimalWithMathContextPainless(
			newPainlessBigDecimal(big.NewInt(9999), 3),
			newPainlessBigDecimal(big.NewInt(1), 0),
			painlessMathContext{precision: 3, roundingMode: "HALF_UP"},
		)
		if err != nil {
			t.Fatalf("carry divide error: %v", err)
		}
		if gotCarry.unscaled.String() != "100" || gotCarry.scale != 1 || gotCarry.String() != "10.0" {
			t.Fatalf("carry divide got %s (u=%s, s=%d), want 10.0 (u=100, s=1)",
				gotCarry.String(), gotCarry.unscaled.String(), gotCarry.scale)
		}

		// Carry with trailing zero stripping down to preferred scale (0 - 0 = 0): 9999 / 1000 -> 10.
		gotStrip, err := divideBigDecimalWithMathContextPainless(
			newPainlessBigDecimal(big.NewInt(9999), 0),
			newPainlessBigDecimal(big.NewInt(1000), 0),
			painlessMathContext{precision: 3, roundingMode: "HALF_UP"},
		)
		if err != nil {
			t.Fatalf("strip divide error: %v", err)
		}
		if gotStrip.unscaled.String() != "10" || gotStrip.scale != 0 {
			t.Fatalf("strip divide got u=%s s=%d, want u=10 s=0", gotStrip.unscaled.String(), gotStrip.scale)
		}

		// UNNECESSARY rounding checks.
		gotExact, err := divideBigDecimalWithMathContextPainless(
			newPainlessBigDecimal(big.NewInt(1), 0),
			newPainlessBigDecimal(big.NewInt(2), 0),
			painlessMathContext{precision: 1, roundingMode: "UNNECESSARY"},
		)
		if err != nil || gotExact.String() != "0.5" {
			t.Fatalf("1/2 UNNECESSARY p=1 got (%v, %v), want 0.5", gotExact, err)
		}
		if _, err := divideBigDecimalWithMathContextPainless(
			newPainlessBigDecimal(big.NewInt(1), 0),
			newPainlessBigDecimal(big.NewInt(4), 0),
			painlessMathContext{precision: 1, roundingMode: "UNNECESSARY"},
		); err == nil {
			t.Fatalf("1/4 UNNECESSARY p=1 expected ArithmeticException, got nil")
		}
		gotExact2, err := divideBigDecimalWithMathContextPainless(
			newPainlessBigDecimal(big.NewInt(1), 0),
			newPainlessBigDecimal(big.NewInt(4), 0),
			painlessMathContext{precision: 2, roundingMode: "UNNECESSARY"},
		)
		if err != nil || gotExact2.String() != "0.25" {
			t.Fatalf("1/4 UNNECESSARY p=2 got (%v, %v), want 0.25", gotExact2, err)
		}
	})
}

func TestRound84ComparePainlessValuesExactInt64(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		a, b any
		want int
	}{
		{"int64_above_2p53_lt", int64(9007199254740992), int64(9007199254740993), -1},
		{"int64_above_2p53_gt", int64(9007199254740993), int64(9007199254740992), 1},
		{"int64_above_2p53_eq", int64(9007199254740993), int64(9007199254740993), 0},
		{"int_and_int64_lt", int(9007199254740992), int64(9007199254740993), -1},
		{"max_int64_lt", int64(math.MaxInt64 - 1), int64(math.MaxInt64), -1},
		{"min_int64_lt", int64(math.MinInt64), int64(math.MinInt64 + 1), -1},
		{"json_number_and_int64_lt", json.Number("9007199254740992"), int64(9007199254740993), -1},
		{"uint64_and_int64_lt", uint64(9007199254740992), int64(9007199254740993), -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := comparePainlessValues(tc.a, tc.b); got != tc.want {
				t.Fatalf("comparePainlessValues(%v, %v) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestRound84ChronoUnitBetweenAndLocalDateUntilPeriod(t *testing.T) {
	t.Parallel()
	minus5 := time.FixedZone("UTC-5", -5*3600)
	betweenCases := []struct {
		name string
		unit string
		v1   any
		v2   any
		want int64
	}{
		{
			name: "months_incomplete_time_of_day",
			unit: "MONTHS",
			v1:   time.Date(2024, 1, 15, 12, 0, 0, 0, time.UTC),
			v2:   time.Date(2024, 2, 15, 11, 59, 59, 0, time.UTC),
			want: 0,
		},
		{
			name: "months_exact_time_of_day",
			unit: "MONTHS",
			v1:   time.Date(2024, 1, 15, 12, 0, 0, 0, time.UTC),
			v2:   time.Date(2024, 2, 15, 12, 0, 0, 0, time.UTC),
			want: 1,
		},
		{
			name: "months_negative_incomplete_time_of_day",
			unit: "MONTHS",
			v1:   time.Date(2024, 2, 15, 12, 0, 0, 0, time.UTC),
			v2:   time.Date(2024, 1, 15, 13, 0, 0, 0, time.UTC),
			want: 0,
		},
		{
			name: "months_negative_exact_time_of_day",
			unit: "MONTHS",
			v1:   time.Date(2024, 2, 15, 12, 0, 0, 0, time.UTC),
			v2:   time.Date(2024, 1, 15, 12, 0, 0, 0, time.UTC),
			want: -1,
		},
		{
			name: "months_timezone_aware",
			unit: "MONTHS",
			// 2024-01-31T23:00-05:00 (= 2024-02-01T04:00Z) to 2024-03-01T04:00Z (= 2024-02-29T23:00-05:00)
			// In UTC this is Feb 1 -> Mar 1 (1 month), but in -05:00 it is Jan 31 -> Feb 29 (0 months).
			v1:   time.Date(2024, 1, 31, 23, 0, 0, 0, minus5),
			v2:   time.Date(2024, 3, 1, 4, 0, 0, 0, time.UTC),
			want: 0,
		},
		{
			name: "years_incomplete_time_of_day",
			unit: "YEARS",
			v1:   time.Date(2024, 1, 15, 15, 0, 0, 0, time.UTC),
			v2:   time.Date(2025, 1, 15, 14, 0, 0, 0, time.UTC),
			want: 0,
		},
		{
			name: "years_exact_time_of_day",
			unit: "YEARS",
			v1:   time.Date(2024, 1, 15, 15, 0, 0, 0, time.UTC),
			v2:   time.Date(2025, 1, 15, 15, 0, 0, 0, time.UTC),
			want: 1,
		},
		{
			name: "decades_incomplete_time_of_day",
			unit: "DECADES",
			v1:   time.Date(2010, 5, 10, 10, 0, 0, 0, time.UTC),
			v2:   time.Date(2020, 5, 10, 9, 0, 0, 0, time.UTC),
			want: 0,
		},
		{
			name: "decades_exact_time_of_day",
			unit: "DECADES",
			v1:   time.Date(2010, 5, 10, 10, 0, 0, 0, time.UTC),
			v2:   time.Date(2020, 5, 10, 10, 0, 0, 0, time.UTC),
			want: 1,
		},
	}
	for _, tc := range betweenCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := evalTemporalBetweenUnitPainless(tc.unit, tc.v1, tc.v2)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("ChronoUnit.%s.between(%v, %v) = %d, want %d", tc.unit, tc.v1, tc.v2, got, tc.want)
			}
		})
	}

	t.Run("localDateUntilPeriod_calendarDays", func(t *testing.T) {
		t.Parallel()
		p1 := evalLocalDateUntilPeriodPainless(
			time.Date(2024, 1, 31, 12, 0, 0, 0, time.UTC),
			time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC),
		)
		if p1.years != 0 || p1.months != 1 || p1.days != 1 {
			t.Fatalf("2024-01-31T12Z -> 2024-03-01T10Z got %+v, want {years:0 months:1 days:1}", p1)
		}

		p2 := evalLocalDateUntilPeriodPainless("2024-03-01", "2024-01-31")
		if p2.years != 0 || p2.months != -1 || p2.days != -1 {
			t.Fatalf("2024-03-01 -> 2024-01-31 got %+v, want {years:0 months:-1 days:-1}", p2)
		}

		p3 := evalLocalDateUntilPeriodPainless("2024-01-31", "2024-02-29")
		if p3.years != 0 || p3.months != 0 || p3.days != 29 {
			t.Fatalf("2024-01-31 -> 2024-02-29 got %+v, want {years:0 months:0 days:29}", p3)
		}

		if ny, err := time.LoadLocation("America/New_York"); err == nil {
			// Crosses US spring-forward DST (2024-03-10 has only 23 hours).
			pDST := evalLocalDateUntilPeriodPainless(
				time.Date(2024, 1, 31, 0, 0, 0, 0, ny),
				time.Date(2024, 3, 11, 0, 0, 0, 0, ny),
			)
			if pDST.years != 0 || pDST.months != 1 || pDST.days != 11 {
				t.Fatalf("DST period got %+v, want {years:0 months:1 days:11}", pDST)
			}
		}
	})
}

func TestRound84StreamMaxTieBreakAndAveragingLong(t *testing.T) {
	t.Parallel()
	t.Run("streamMaxNaturalTieKeepsFirst", func(t *testing.T) {
		t.Parallel()
		params := map[string]any{
			"vals": []any{int64(5), float64(5.0)},
		}
		got, err := Eval(nil, "params.vals.stream().max().get()", params)
		if err != nil {
			t.Fatalf("stream().max() failed: %v", err)
		}
		iv, ok := got.(int64)
		if !ok || iv != 5 {
			t.Fatalf("stream().max() got %T(%v), want int64(5) (first maximal element)", got, got)
		}
	})

	t.Run("streamMaxComparatorTieKeepsFirst", func(t *testing.T) {
		t.Parallel()
		gotMax, err := Eval(nil, `["aa", "bb", "c"].stream().max((a, b) -> a.length() - b.length()).get()`, map[string]any{})
		if err != nil {
			t.Fatalf("stream().max(cmp) failed: %v", err)
		}
		if gotMax != "aa" {
			t.Fatalf("stream().max(cmp) got %q, want %q", gotMax, "aa")
		}

		gotMin, err := Eval(nil, `["aa", "b", "c"].stream().min((a, b) -> a.length() - b.length()).get()`, map[string]any{})
		if err != nil {
			t.Fatalf("stream().min(cmp) failed: %v", err)
		}
		if gotMin != "b" {
			t.Fatalf("stream().min(cmp) got %q, want %q", gotMin, "b")
		}
	})

	t.Run("collectorsAveragingLongExactAndOverflow", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			vals []any
			want float64
		}{
			{
				name: "precision_cancellation_above_2p53",
				vals: []any{int64(9007199254740992), int64(1), int64(1), int64(-9007199254740992)},
				want: 0.5,
			},
			{
				name: "int64_overflow_big_int_promotion",
				vals: []any{int64(math.MaxInt64), int64(1), int64(1), int64(-math.MaxInt64)},
				want: 0.5,
			},
			{
				name: "int64_overflow_fraction",
				vals: []any{int64(math.MaxInt64), int64(10), int64(-math.MaxInt64)},
				want: 10.0 / 3.0,
			},
			{
				name: "empty",
				vals: []any{},
				want: 0.0,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				params := map[string]any{"vals": tc.vals}
				got, err := Eval(nil, "params.vals.stream().collect(Collectors.averagingLong(x -> x))", params)
				if err != nil {
					t.Fatalf("averagingLong failed: %v", err)
				}
				f, ok := got.(float64)
				if !ok {
					t.Fatalf("averagingLong returned %T(%v), want float64", got, got)
				}
				if f != tc.want {
					t.Fatalf("averagingLong got %.17g, want %.17g", f, tc.want)
				}
			})
		}
	})
}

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
)

func TestRound85_P1_5_ExactIntegerAverages(t *testing.T) {
	t.Parallel()

	// (2^53 + 1) / 2 = 2^52 + 0.5 = 4503599627370496.5 (exact in float64).
	// Casting sum to float64 before dividing would lose +1 and return 4503599627370496.0.
	const highPrecSum int64 = (1 << 53) + 1
	const wantAvg = 4503599627370496.5

	t.Run("LongSummaryStatistics_accept_and_combine", func(t *testing.T) {
		t.Parallel()
		s, err := newSummaryStatisticsMapPainless("LongSummaryStatistics", false, 0, 0, 0, 0)
		if err != nil {
			t.Fatalf("newSummaryStatisticsMapPainless: %v", err)
		}
		if err := summaryStatisticsAcceptPainless(s, highPrecSum); err != nil {
			t.Fatalf("accept highPrecSum: %v", err)
		}
		if err := summaryStatisticsAcceptPainless(s, int64(0)); err != nil {
			t.Fatalf("accept 0: %v", err)
		}
		if got := s["average"].(float64); got != wantAvg {
			t.Fatalf("accept average = %.17g, want %.17g", got, wantAvg)
		}

		s1, _ := newSummaryStatisticsMapPainless("LongSummaryStatistics", false, 0, 0, 0, 0)
		s2, _ := newSummaryStatisticsMapPainless("LongSummaryStatistics", false, 0, 0, 0, 0)
		_ = summaryStatisticsAcceptPainless(s1, highPrecSum)
		_ = summaryStatisticsAcceptPainless(s2, int64(0))
		if err := summaryStatisticsCombinePainless(s1, s2); err != nil {
			t.Fatalf("combine: %v", err)
		}
		if got := s1["average"].(float64); got != wantAvg {
			t.Fatalf("combine average = %.17g, want %.17g", got, wantAvg)
		}
	})

	t.Run("LongSummaryStatistics_constructor_preserves_int64", func(t *testing.T) {
		t.Parallel()
		res, err := Eval(nil, `
			LongSummaryStatistics s = new LongSummaryStatistics(2L, 0L, 9007199254740993L, 9007199254740993L);
			return s.getAverage();
		`, nil)
		if err != nil {
			t.Fatalf("Eval failed: %v", err)
		}
		if got, ok := res.(float64); !ok || got != wantAvg {
			t.Fatalf("constructor getAverage() = %v (%T), want %.17g", res, res, wantAvg)
		}
	})

	t.Run("IntSummaryStatistics_exact_rat_average", func(t *testing.T) {
		t.Parallel()
		s, err := newIntLongSummaryStatisticsMapPainless("IntSummaryStatistics", 3, 0, math.MaxInt32, highPrecSum)
		if err != nil {
			t.Fatalf("newIntLongSummaryStatisticsMapPainless: %v", err)
		}
		wantRat, _ := new(big.Rat).SetFrac(big.NewInt(highPrecSum), big.NewInt(3)).Float64()
		if got := s["average"].(float64); got != wantRat {
			t.Fatalf("IntSummaryStatistics average = %.17g, want %.17g", got, wantRat)
		}
	})

	t.Run("IntSummaryStatistics_constructor_validation", func(t *testing.T) {
		t.Parallel()
		if _, err := newIntLongSummaryStatisticsMapPainless("IntSummaryStatistics", -1, 0, 0, 0); err == nil {
			t.Fatal("expected error for negative count")
		}
		if _, err := newIntLongSummaryStatisticsMapPainless("IntSummaryStatistics", 2, 10, 5, 15); err == nil {
			t.Fatal("expected error for min > max")
		}
		empty, err := newIntLongSummaryStatisticsMapPainless("IntSummaryStatistics", 0, 10, 5, 15)
		if err != nil || empty["count"].(int64) != 0 {
			t.Fatalf("expected empty stats for count=0, got %v err=%v", empty, err)
		}
	})

	t.Run("LongStream_and_IntStream_average", func(t *testing.T) {
		t.Parallel()
		res, err := Eval(nil, `return [9007199254740993L, 0L].stream().mapToLong(x -> x).average().getAsDouble();`, nil)
		if err != nil {
			t.Fatalf("LongStream.average() failed: %v", err)
		}
		if got, ok := res.(float64); !ok || got != wantAvg {
			t.Fatalf("LongStream.average() = %v (%T), want %.17g", res, res, wantAvg)
		}

		// Sum exceeds math.MaxInt64: big.Int accumulation avoids int64 overflow.
		resOverflow, err := Eval(nil, `return [9223372036854775807L, 9223372036854775807L, 1L].stream().mapToLong(x -> x).average().getAsDouble();`, nil)
		if err != nil {
			t.Fatalf("LongStream overflow average() failed: %v", err)
		}
		bigWant := new(big.Int).Add(big.NewInt(math.MaxInt64), big.NewInt(math.MaxInt64))
		bigWant.Add(bigWant, big.NewInt(1))
		wantOverflow, _ := new(big.Rat).SetFrac(bigWant, big.NewInt(3)).Float64()
		if got, ok := resOverflow.(float64); !ok || got != wantOverflow {
			t.Fatalf("LongStream overflow average() = %v (%T), want %.17g", resOverflow, resOverflow, wantOverflow)
		}

		resInt, err := Eval(nil, `return [2147483647, 2147483647, 1].stream().mapToInt(x -> x).average().getAsDouble();`, nil)
		if err != nil {
			t.Fatalf("IntStream.average() failed: %v", err)
		}
		bigIntWant := new(big.Int).SetInt64(int64(math.MaxInt32) + int64(math.MaxInt32) + 1)
		wantIntAvg, _ := new(big.Rat).SetFrac(bigIntWant, big.NewInt(3)).Float64()
		if got, ok := resInt.(float64); !ok || got != wantIntAvg {
			t.Fatalf("IntStream.average() = %v (%T), want %.17g", resInt, resInt, wantIntAvg)
		}

		resMixed, err := Eval(nil, `return [1, 2.5].stream().average().getAsDouble();`, nil)
		if err != nil {
			t.Fatalf("mixed Stream.average() failed: %v", err)
		}
		if got, ok := resMixed.(float64); !ok || got != 1.75 {
			t.Fatalf("mixed Stream.average() = %v (%T), want 1.75", resMixed, resMixed)
		}
	})
}

func TestRound85_P1_5_DoubleSummaryStatisticsInfBounds(t *testing.T) {
	t.Parallel()

	checkInfCancel := func(t *testing.T, label string, m map[string]any, wantCount int64) {
		t.Helper()
		if got := m["count"].(int64); got != wantCount {
			t.Fatalf("%s count = %d, want %d", label, got, wantCount)
		}
		if got := m["min"].(float64); !math.IsInf(got, -1) {
			t.Fatalf("%s min = %v, want -Inf", label, got)
		}
		if got := m["max"].(float64); !math.IsInf(got, 1) {
			t.Fatalf("%s max = %v, want +Inf", label, got)
		}
		if got := m["sum"].(float64); !math.IsNaN(got) {
			t.Fatalf("%s sum = %v, want NaN", label, got)
		}
		if got := m["average"].(float64); !math.IsNaN(got) {
			t.Fatalf("%s average = %v, want NaN", label, got)
		}
	}

	checkAllNaN := func(t *testing.T, label string, m map[string]any) {
		t.Helper()
		for _, k := range []string{"min", "max", "sum", "average"} {
			if got := m[k].(float64); !math.IsNaN(got) {
				t.Fatalf("%s %s = %v, want NaN", label, k, got)
			}
		}
	}

	// accept(+Inf) then accept(-Inf), then finite value, then NaN
	s1, _ := newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 0, 0, 0, 0)
	_ = summaryStatisticsAcceptPainless(s1, math.Inf(1))
	_ = summaryStatisticsAcceptPainless(s1, math.Inf(-1))
	checkInfCancel(t, "posInf_then_negInf", s1, 2)
	_ = summaryStatisticsAcceptPainless(s1, 42.0)
	checkInfCancel(t, "posInf_negInf_then_finite", s1, 3)
	_ = summaryStatisticsAcceptPainless(s1, math.NaN())
	checkAllNaN(t, "posInf_negInf_then_NaN", s1)

	// accept(-Inf) then accept(+Inf)
	s2, _ := newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 0, 0, 0, 0)
	_ = summaryStatisticsAcceptPainless(s2, math.Inf(-1))
	_ = summaryStatisticsAcceptPainless(s2, math.Inf(1))
	checkInfCancel(t, "negInf_then_posInf", s2, 2)

	// combine(+Inf) with (-Inf)
	cPos, _ := newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 0, 0, 0, 0)
	cNeg, _ := newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 0, 0, 0, 0)
	_ = summaryStatisticsAcceptPainless(cPos, math.Inf(1))
	_ = summaryStatisticsAcceptPainless(cNeg, math.Inf(-1))
	if err := summaryStatisticsCombinePainless(cPos, cNeg); err != nil {
		t.Fatalf("combine(+Inf, -Inf): %v", err)
	}
	checkInfCancel(t, "combine_posInf_negInf", cPos, 2)

	// combine(empty) with (+Inf, -Inf)
	cEmpty, _ := newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 0, 0, 0, 0)
	if err := summaryStatisticsCombinePainless(cEmpty, cPos); err != nil {
		t.Fatalf("combine(empty, cPos): %v", err)
	}
	checkInfCancel(t, "combine_empty_with_infCancel", cEmpty, 2)

	// combine(finite) with (+Inf, -Inf)
	cFinite, _ := newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 0, 0, 0, 0)
	_ = summaryStatisticsAcceptPainless(cFinite, 5.0)
	if err := summaryStatisticsCombinePainless(cFinite, cPos); err != nil {
		t.Fatalf("combine(finite, cPos): %v", err)
	}
	checkInfCancel(t, "combine_finite_with_infCancel", cFinite, 3)

	// combine(+Inf, -Inf) with (NaN) -> all NaN
	cNaN, _ := newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 0, 0, 0, 0)
	_ = summaryStatisticsAcceptPainless(cNaN, math.NaN())
	if err := summaryStatisticsCombinePainless(cPos, cNaN); err != nil {
		t.Fatalf("combine(cPos, cNaN): %v", err)
	}
	checkAllNaN(t, "combine_infCancel_with_NaN", cPos)
}

func TestRound85_P2_1_CompareBigDecimalOverflow(t *testing.T) {
	t.Parallel()

	bd := func(unscaled string, scale int) *painlessBigDecimal {
		bi, ok := new(big.Int).SetString(unscaled, 10)
		if !ok {
			t.Fatalf("bad unscaled int %q", unscaled)
		}
		return &painlessBigDecimal{unscaled: bi, scale: scale}
	}

	tests := []struct {
		name string
		a, b *painlessBigDecimal
		want int
	}{
		{"1e400_lt_1e500", bd("1", -400), bd("1", -500), -1},
		{"1e500_gt_1e400", bd("1", -500), bd("1", -400), 1},
		{"1e400_lt_1e25000_misaligned", bd("1", -400), bd("1", -25000), -1},
		{"1e25000_gt_1e400_misaligned", bd("1", -25000), bd("1", -400), 1},
		{"1e_neg400_gt_1e_neg500", bd("1", 400), bd("1", 500), 1},
		{"1e_neg25000_lt_1e_neg400", bd("1", 25000), bd("1", 400), -1},
		{"neg1e400_gt_neg1e500", bd("-1", -400), bd("-1", -500), 1},
		{"neg1e25000_lt_neg1e400", bd("-1", -25000), bd("-1", -400), -1},
		{"neg1e25000_lt_pos1e25000", bd("-1", -25000), bd("1", -25000), -1},
		{"same_value_different_scale_huge", bd("1", -25000), bd("100", -24998), 0},
		{"mantissa_lt_huge_exp", bd("15", -24999), bd("151", -24998), -1},
		{"mantissa_eq_trailing_zeros", bd("150", -24998), bd("15", -24999), 0},
		{"zeros_different_extreme_scales", bd("0", -25000), bd("0", 25000), 0},
		{"zero_lt_tiny_pos", bd("0", 0), bd("1", 25000), -1},
		{"tiny_neg_lt_zero", bd("-1", 25000), bd("0", 0), -1},
		{"nil_eq_zero", nil, bd("0", -25000), 0},
		{"nil_lt_huge_pos", nil, bd("1", -25000), -1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := compareBigDecimalPainless(tc.a, tc.b); got != tc.want {
				t.Fatalf("compareBigDecimalPainless(%s) = %d, want %d", tc.name, got, tc.want)
			}
			// Also assert the direct sci-notation helper directly so every case tests the fallback path.
			if got := compareBigDecimalSciPainless(tc.a, tc.b); got != tc.want {
				t.Fatalf("compareBigDecimalSciPainless(%s) = %d, want %d", tc.name, got, tc.want)
			}
		})
	}

	// End-to-end via Painless Eval for float64-overflowing BigDecimals.
	res, err := Eval(nil, `return [
		new BigDecimal("1e400").compareTo(new BigDecimal("1e500")),
		new BigDecimal("1e500").compareTo(new BigDecimal("1e400")),
		new BigDecimal("-1e400").compareTo(new BigDecimal("-1e500")),
		new BigDecimal("1e400").compareTo(new BigDecimal("100e398"))
	];`, nil)
	if err != nil {
		t.Fatalf("Eval BigDecimal compareTo failed: %v", err)
	}
	gotList, ok := res.([]any)
	if !ok || len(gotList) != 4 {
		t.Fatalf("unexpected Eval result: %v (%T)", res, res)
	}
	wants := []int64{-1, 1, 1, 0}
	for i, w := range wants {
		if got, _ := toInt64Painless(gotList[i]); got != w {
			t.Fatalf("compareTo[%d] = %v, want %d", i, gotList[i], w)
		}
	}
}

func TestRound85_P2_3_ResolveDateTimeFormatterQuotedLiterals(t *testing.T) {
	t.Parallel()

	stripTests := []struct {
		in   string
		want string
	}{
		{"'Jan' yyyy-MM-dd", "  yyyy-MM-dd"},
		{"yyyy-MM-dd'T'HH:mm:ss'MST'", "yyyy-MM-dd HH:mm:ss "},
		{"'yyyy-MM-dd''Mon'''HH:mm:ss", " HH:mm:ss"},
		{"yyyy-MM-dd''Mon''HH:mm:ss", "yyyy-MM-dd Mon HH:mm:ss"},
		{"Ja'x'n", "Ja n"},
		{"2006-01-02 15:04:05", "2006-01-02 15:04:05"},
	}
	for _, tc := range stripTests {
		if got := stripSingleQuotedLiteralsPainless(tc.in); got != tc.want {
			t.Fatalf("stripSingleQuotedLiteralsPainless(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	layoutTests := []struct {
		pattern string
		want    string
	}{
		{"'Jan' yyyy-MM-dd", "Jan 2006-01-02"},
		{"'Mon' yyyy-MM-dd'T'HH:mm:ss", "Mon 2006-01-02T15:04:05"},
		{"yyyy-MM-dd'T'HH:mm:ss'MST'", "2006-01-02T15:04:05MST"},
		{"'2006'-MM-dd", "2006-01-02"},
		{"yyyy-MM-dd'Z07'", "2006-01-02Z07"},
		{"'Mon''s' yyyy-MM-dd", "Mon's 2006-01-02"},
		{"yyyy-MM-dd'at'HH:mm:ss", "2006-01-02at15:04:05"},
		{"2006-01-02 15:04:05", "2006-01-02 15:04:05"},
		{"Mon Jan 2 15:04:05 MST 2006", "Mon Jan 2 15:04:05 MST 2006"},
	}
	for _, tc := range layoutTests {
		if got := resolveDateTimeFormatterLayoutPainless(tc.pattern); got != tc.want {
			t.Fatalf("resolveDateTimeFormatterLayoutPainless(%q) = %q, want %q", tc.pattern, got, tc.want)
		}
	}

	res, err := Eval(nil, `return [
		LocalDateTime.of(2024, 3, 5, 14, 30, 0).format(DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss")),
		LocalDateTime.of(2024, 3, 5, 14, 30, 0).format(DateTimeFormatter.ofPattern("yyyy-MM-dd 'at' HH:mm:ss"))
	];`, nil)
	if err != nil {
		t.Fatalf("Eval DateTimeFormatter quoted literals failed: %v", err)
	}
	gotList, ok := res.([]any)
	if !ok || len(gotList) != 2 {
		t.Fatalf("unexpected Eval result: %v (%T)", res, res)
	}
	if gotList[0] != "2024-03-05T14:30:00" || gotList[1] != "2024-03-05 at 14:30:00" {
		t.Fatalf("unexpected formatted dates: %v", gotList)
	}
}

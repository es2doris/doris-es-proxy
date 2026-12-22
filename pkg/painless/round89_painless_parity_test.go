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
	"testing"
)

func TestRound89_BigDecimalMovePointNegativeScale(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		script    string
		wantScale int64
		wantStr   string
	}{
		{"movePointRight_neg_scale", `def bd = new BigDecimal("1.5").movePointRight(3); return [bd.scale(), bd.toPlainString()];`, 0, "1500"},
		{"movePointLeft_neg_scale", `def bd = new BigDecimal("1.5").movePointLeft(-3); return [bd.scale(), bd.toPlainString()];`, 0, "1500"},
		{"movePointRight_pos_scale", `def bd = new BigDecimal("1.50").movePointRight(1); return [bd.scale(), bd.toPlainString()];`, 1, "15.0"},
		{"movePointLeft_pos_scale", `def bd = new BigDecimal("1.5").movePointLeft(2); return [bd.scale(), bd.toPlainString()];`, 3, "0.015"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Eval(map[string]any{}, tc.script, map[string]any{})
			if err != nil {
				t.Fatalf("Eval(%q) failed: %v", tc.script, err)
			}
			pair, ok := got.([]any)
			if !ok || len(pair) != 2 {
				t.Fatalf("unexpected result: %#v", got)
			}
			if pair[0] != tc.wantScale || pair[1] != tc.wantStr {
				t.Fatalf("got (%#v, %#v), want (%d, %q)", pair[0], pair[1], tc.wantScale, tc.wantStr)
			}
		})
	}
}

func TestRound89_Float32ConstantsAndNarrowing(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		script string
		check  func(t *testing.T, got any)
	}{
		{
			name:   "Double_MIN_NORMAL",
			script: `Double.MIN_NORMAL`,
			check: func(t *testing.T, got any) {
				if got != math.Ldexp(1, -1022) {
					t.Fatalf("got %#v", got)
				}
			},
		},
		{
			name:   "Float_MIN_NORMAL",
			script: `Float.MIN_NORMAL`,
			check: func(t *testing.T, got any) {
				if got != float64(math.Float32frombits(0x00800000)) {
					t.Fatalf("got %#v", got)
				}
			},
		},
		{
			name:   "exponents",
			script: `[Float.MAX_EXPONENT, Float.MIN_EXPONENT, Double.MAX_EXPONENT, Double.MIN_EXPONENT]`,
			check: func(t *testing.T, got any) {
				sl := got.([]any)
				if sl[0] != int64(127) || sl[1] != int64(-126) || sl[2] != int64(1023) || sl[3] != int64(-1022) {
					t.Fatalf("got %#v", sl)
				}
			},
		},
		{
			name:   "Math_getExponent_Float_constants",
			script: `[Math.getExponent(Float.MAX_VALUE), Math.getExponent(Float.MIN_NORMAL), Math.getExponent(Float.NaN), Math.getExponent(Float.POSITIVE_INFINITY)]`,
			check: func(t *testing.T, got any) {
				sl := got.([]any)
				if sl[0] != int64(127) || sl[1] != int64(-126) || sl[2] != int64(128) || sl[3] != int64(128) {
					t.Fatalf("got %#v", sl)
				}
			},
		},
		{
			name:   "Math_round_float32",
			script: `[Math.round(Float.POSITIVE_INFINITY), Math.round(Float.NEGATIVE_INFINITY), Math.round(0.49999997f)]`,
			check: func(t *testing.T, got any) {
				sl := got.([]any)
				if sl[0] != int64(math.MaxInt32) || sl[1] != int64(math.MinInt32) || sl[2] != int64(0) {
					t.Fatalf("got %#v", sl)
				}
			},
		},
		{
			name:   "Math_abs_float32",
			script: `Math.abs(Float.NEGATIVE_INFINITY)`,
			check: func(t *testing.T, got any) {
				f32, ok := got.(float32)
				if !ok || !math.IsInf(float64(f32), 1) {
					t.Fatalf("got %#v (%T), want float32(+Inf)", got, got)
				}
			},
		},
		{
			name:   "Math_fma_float32",
			script: `Math.fma(1.5f, 2.0f, 0.5f)`,
			check: func(t *testing.T, got any) {
				f32, ok := got.(float32)
				if !ok || f32 != float32(3.5) {
					t.Fatalf("got %#v (%T), want float32(3.5)", got, got)
				}
			},
		},
		{
			name:   "Float_compare_narrows",
			script: `Float.compare(1.00000001, 1.0)`,
			check: func(t *testing.T, got any) {
				if got != int64(0) {
					t.Fatalf("got %#v, want 0", got)
				}
			},
		},
		{
			name:   "Float_sum_overflows_float32",
			script: `Float.sum(Float.MAX_VALUE, Float.MAX_VALUE)`,
			check: func(t *testing.T, got any) {
				f, ok := got.(float64)
				if !ok || !math.IsInf(f, 1) {
					t.Fatalf("got %#v (%T), want +Inf", got, got)
				}
			},
		},
		{
			name:   "Float_max_min_narrow",
			script: `[Float.max(1.00000001, 1.0), Float.min(1.00000001, 1.0)]`,
			check: func(t *testing.T, got any) {
				sl := got.([]any)
				if sl[0] != float64(1.0) || sl[1] != float64(1.0) {
					t.Fatalf("got %#v, want [1.0, 1.0]", sl)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Eval(map[string]any{}, tc.script, map[string]any{})
			if err != nil {
				t.Fatalf("Eval(%q) failed: %v", tc.script, err)
			}
			tc.check(t, got)
		})
	}
}

func TestRound89_ISO8601DurationAndPeriodOrder(t *testing.T) {
	t.Parallel()

	badDurations := []string{"PT1H2H", "P1D2D", "PT5S1H", "PT1M2H"}
	for _, s := range badDurations {
		if _, ok := parseISO8601DurationPainless(s); ok {
			t.Fatalf("expected invalid duration %q to be rejected", s)
		}
	}
	if _, ok := parseISO8601DurationPainless("P1DT2H3M4.5S"); !ok {
		t.Fatalf("expected valid duration P1DT2H3M4.5S to parse")
	}

	badPeriods := []string{"P2M1Y", "P1D2D", "P1W2M", "P2147483648Y", "P400000000W"}
	for _, s := range badPeriods {
		if _, ok := parseISO8601PeriodPainless(s); ok {
			t.Fatalf("expected invalid period %q to be rejected", s)
		}
	}
	p, ok := parseISO8601PeriodPainless("P1Y2M3W4D")
	if !ok || p.years != 1 || p.months != 2 || p.days != 25 {
		t.Fatalf("parseISO8601PeriodPainless(P1Y2M3W4D) = (%+v, %v), want ({1 2 25}, true)", p, ok)
	}
}

func TestRound89_DateTimeFormatterPatterns(t *testing.T) {
	t.Parallel()

	if got := translateJavaDateTimePatternToGo("XXXX"); got != "Z0700" {
		t.Fatalf("translateJavaDateTimePatternToGo(XXXX) = %q, want Z0700", got)
	}
	if got := translateJavaDateTimePatternToGo("xxxxx"); got != "-07:00:00" {
		t.Fatalf("translateJavaDateTimePatternToGo(xxxxx) = %q, want -07:00:00", got)
	}

	fmt1, err := Eval(map[string]any{}, `LocalDate.parse('2024-01-05').format(DateTimeFormatter.ofPattern('yyyy-D'))`, map[string]any{})
	if err != nil || fmt1 != "2024-5" {
		t.Fatalf("yyyy-D format = (%#v, %v), want 2024-5", fmt1, err)
	}
	fmt2, err := Eval(map[string]any{}, `LocalDate.parse('2024-01-05').format(DateTimeFormatter.ofPattern('yyyy-DD'))`, map[string]any{})
	if err != nil || fmt2 != "2024-05" {
		t.Fatalf("yyyy-DD format = (%#v, %v), want 2024-05", fmt2, err)
	}
	parsed1, err := Eval(map[string]any{}, `LocalDate.parse('2024-5', DateTimeFormatter.ofPattern('yyyy-D')).toString()`, map[string]any{})
	if err != nil || parsed1 != "2024-01-05" {
		t.Fatalf("yyyy-D parse = (%#v, %v), want 2024-01-05", parsed1, err)
	}
	parsed2, err := Eval(map[string]any{}, `LocalDate.parse('2024-05', DateTimeFormatter.ofPattern('yyyy-DD')).toString()`, map[string]any{})
	if err != nil || parsed2 != "2024-01-05" {
		t.Fatalf("yyyy-DD parse = (%#v, %v), want 2024-01-05", parsed2, err)
	}
}

func TestRound89_ConformanceP2Items(t *testing.T) {
	t.Parallel()

	t.Run("qualified_Collectors", func(t *testing.T) {
		t.Parallel()
		got, err := Eval(map[string]any{}, `[1, 2, 2].stream().collect(java.util.stream.Collectors.toSet()).size()`, map[string]any{})
		if err != nil || got != int64(2) {
			t.Fatalf("qualified Collectors.toSet() = (%#v, %v), want 2", got, err)
		}
		if !isOptionalCollectorExprPainless("java.util.stream.Collectors.minBy(Comparator.naturalOrder())") {
			t.Fatalf("expected qualified minBy to be recognized as optional collector")
		}
	})

	t.Run("Collections_swap_oob", func(t *testing.T) {
		t.Parallel()
		_, err := Eval(map[string]any{}, `def l = [1, 2]; Collections.swap(l, 0, 5); return l;`, map[string]any{})
		if err == nil || !isPainlessExceptionType(err, "IndexOutOfBoundsException") {
			t.Fatalf("expected IndexOutOfBoundsException, got %v", err)
		}
	})

	t.Run("HexFormat_range_checks", func(t *testing.T) {
		t.Parallel()
		got, err := Eval(map[string]any{}, `[HexFormat.of().isHexDigit(-1), HexFormat.of().isHexDigit(1114112)]`, map[string]any{})
		if err != nil {
			t.Fatalf("isHexDigit failed: %v", err)
		}
		sl := got.([]any)
		if sl[0] != false || sl[1] != false {
			t.Fatalf("got %#v, want [false, false]", sl)
		}
		_, err = Eval(map[string]any{}, `HexFormat.of().fromHexDigit(1114112)`, map[string]any{})
		if err == nil || !isPainlessExceptionType(err, "NumberFormatException") {
			t.Fatalf("expected NumberFormatException, got %v", err)
		}
	})

	t.Run("RoundingMode_valueOf_validation", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{`RoundingMode.valueOf("INVALID")`, `RoundingMode.valueOf(99)`, `RoundingMode.valueOf(-1)`} {
			if _, err := Eval(map[string]any{}, bad, map[string]any{}); err == nil || !isPainlessExceptionType(err, "IllegalArgumentException") {
				t.Fatalf("expected IllegalArgumentException for %s, got %v", bad, err)
			}
		}
		if got, err := Eval(map[string]any{}, `RoundingMode.valueOf("HALF_UP")`, map[string]any{}); err != nil || got != "HALF_UP" {
			t.Fatalf("RoundingMode.valueOf(HALF_UP) = (%#v, %v)", got, err)
		}
	})

	t.Run("ZonedDateTime_compareTo_tiebreakers", func(t *testing.T) {
		t.Parallel()
		// Same instant, different local datetimes: UTC (12:00) vs +02:00 (14:00) -> UTC < +02:00
		got, err := Eval(map[string]any{}, `ZonedDateTime.parse('2024-06-01T12:00:00Z[UTC]').compareTo(ZonedDateTime.parse('2024-06-01T14:00:00+02:00[Europe/Berlin]'))`, map[string]any{})
		if err != nil || got != int64(-1) {
			t.Fatalf("ZonedDateTime.compareTo local datetime tiebreak = (%#v, %v), want -1", got, err)
		}
		// Same instant & local datetime, different zone IDs: UTC vs Z -> "UTC" < "Z"
		got2, err2 := Eval(map[string]any{}, `ZonedDateTime.parse('2024-06-01T12:00:00Z[UTC]').compareTo(ZonedDateTime.parse('2024-06-01T12:00:00Z[Z]'))`, map[string]any{})
		if err2 != nil || got2 != int64(-1) {
			t.Fatalf("ZonedDateTime.compareTo zone ID tiebreak = (%#v, %v), want -1", got2, err2)
		}
	})
}

func isPainlessExceptionType(err error, want string) bool {
	if err == nil {
		return false
	}
	if pe, ok := err.(*painlessExceptionError); ok {
		return pe.exType == want
	}
	return false
}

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
	"strings"
	"testing"
)

func TestRound93_StringValueOfSignedOverflow(t *testing.T) {
	t.Parallel()

	cases := []string{
		`return String.valueOf(['a', 'b', 'c'], Long.MAX_VALUE, 1);`,
		`return String.valueOf(['a', 'b', 'c'], 2, Long.MAX_VALUE);`,
		`return String.copyValueOf(['a', 'b', 'c'], Long.MAX_VALUE, 1);`,
		`return String.copyValueOf(['a', 'b', 'c'], 2, Long.MAX_VALUE);`,
		`return String.valueOf(['a', 'b', 'c'], -1, 1);`,
		`return String.valueOf(['a', 'b', 'c'], 1, -1);`,
	}
	for _, src := range cases {
		if _, err := Eval(map[string]any{}, src, map[string]any{}); err == nil || !strings.Contains(err.Error(), "IndexOutOfBoundsException") {
			t.Fatalf("%s: expected IndexOutOfBoundsException, got %v", src, err)
		}
	}

	got, err := Eval(map[string]any{}, `return String.valueOf(['a', 'b', 'c', 'd'], 1, 2);`, map[string]any{})
	if err != nil || got != "bc" {
		t.Fatalf("String.valueOf valid slice: got %#v, err=%v", got, err)
	}
}

func TestRound93_DateTimeFormatterNoDoubleTranslation(t *testing.T) {
	t.Parallel()

	// Verify typed formatter preserves already-translated Go layout without re-translation.
	got1, err := Eval(map[string]any{}, `return LocalTime.of(14, 30, 5).format(DateTimeFormatter.ofPattern("hh:mm a"));`, map[string]any{})
	if err != nil || got1 != "02:30 PM" {
		t.Fatalf("hh:mm a format: got %#v, err=%v", got1, err)
	}
	got2, err := Eval(map[string]any{}, `return LocalTime.of(14, 30, 5).format(DateTimeFormatter.ofPattern("HH:mm 'at' ss"));`, map[string]any{})
	if err != nil || got2 != "14:30 at 05" {
		t.Fatalf("HH:mm 'at' ss format: got %#v, err=%v", got2, err)
	}
	got3, err := Eval(map[string]any{}, `return LocalTime.of(14, 30, 5).format(DateTimeFormatter.ofPattern("HH:mm:ss 'GMT'"));`, map[string]any{})
	if err != nil || got3 != "14:30:05 GMT" {
		t.Fatalf("HH:mm:ss 'GMT' format: got %#v, err=%v", got3, err)
	}
	got4, err := Eval(map[string]any{}, `return LocalDateTime.of(2024, 3, 5, 14, 30, 0).format(DateTimeFormatter.ofPattern("yy 'at' HH"));`, map[string]any{})
	if err != nil || got4 != "24 at 14" {
		t.Fatalf("yy 'at' HH format: got %#v, err=%v", got4, err)
	}

	// Verify LocalTime.parse with DateTimeFormatter.ofPattern("hh:mm a") succeeds.
	parsed, err := Eval(map[string]any{}, `return LocalTime.parse("02:30 PM", DateTimeFormatter.ofPattern("hh:mm a")).toString();`, map[string]any{})
	if err != nil || parsed != "14:30" {
		t.Fatalf("LocalTime.parse hh:mm a: got %#v, err=%v", parsed, err)
	}

	// Verify withZone + withLocale keep typed formatter without double-translation.
	zFmt, err := Eval(map[string]any{}, `return DateTimeFormatter.ofPattern("hh:mm a").withZone(ZoneId.of("UTC")).withLocale(Locale.US).format("2024-06-15T14:30:00Z");`, map[string]any{})
	if err != nil || zFmt != "02:30 PM" {
		t.Fatalf("withZone+withLocale format: got %#v, err=%v", zFmt, err)
	}

	// Verify string conversion / concat via String() returns the layout string.
	sFmt, err := Eval(map[string]any{}, `return "" + DateTimeFormatter.ofPattern("hh:mm a");`, map[string]any{})
	if err != nil || sFmt != "03:04 PM" {
		t.Fatalf("formatter string concat: got %#v, err=%v", sFmt, err)
	}

	// Verify helper functions short-circuit on painlessDateTimeFormatter.
	dtf := painlessDateTimeFormatter{layout: "03:04 PM"}
	if !isGoDateTimeLayoutPainless(dtf, "f") {
		t.Fatal("expected isGoDateTimeLayoutPainless to return true for painlessDateTimeFormatter")
	}
	if resolveDateTimeFormatterLayoutPainless(dtf) != "03:04 PM" {
		t.Fatalf("resolveDateTimeFormatterLayoutPainless(dtf) = %q, want 03:04 PM", resolveDateTimeFormatterLayoutPainless(dtf))
	}
	layout, loc := splitFormatterAndZonePainless(dtf)
	if layout != "03:04 PM" || loc != nil {
		t.Fatalf("splitFormatterAndZonePainless(dtf) = (%q, %v), want (03:04 PM, nil)", layout, loc)
	}
}

func TestRound93_StringIndexOfAndLastIndexOfParity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		src  string
		want int64
	}{
		{`return "abc".indexOf("", 100);`, 3},
		{`return "abc".indexOf("", 2);`, 2},
		{`return "abc".indexOf("", -5);`, 0},
		{`return "abc".indexOf("a", 100);`, -1},
		{`return "abc".lastIndexOf("a", Long.MAX_VALUE);`, 0},
		{`return "abc".lastIndexOf("bc", Long.MAX_VALUE);`, 1},
		{`return "abc".lastIndexOf("", Long.MAX_VALUE);`, 3},
		{`return "abc".lastIndexOf("a", -1);`, -1},
	}
	for _, tc := range tests {
		got, err := Eval(map[string]any{}, tc.src, map[string]any{"max": int64(math.MaxInt64)})
		if err != nil || got != tc.want {
			t.Fatalf("%s: got %#v (err=%v), want %d", tc.src, got, err, tc.want)
		}
	}
}

func TestRound93_BigDecimalDivideNegativePreferredScale(t *testing.T) {
	t.Parallel()

	bd1200 := newPainlessBigDecimal(big.NewInt(12), -2)
	bd1 := newPainlessBigDecimal(big.NewInt(1), 0)
	q, r, err := bd1200.divideAndRemainder(bd1)
	if err != nil {
		t.Fatalf("divideAndRemainder failed: %v", err)
	}
	if q.scale != -2 || q.unscaled.Int64() != 12 {
		t.Fatalf("12E+2 / 1: got unscaled=%s scale=%d, want 12, -2", q.unscaled.String(), q.scale)
	}
	if r.unscaled.Sign() != 0 {
		t.Fatalf("expected zero remainder, got %s", r.unscaled.String())
	}

	bd1230 := newPainlessBigDecimal(big.NewInt(123), -1)
	bd10 := newPainlessBigDecimal(big.NewInt(1), 1)
	q2, _, err := bd1230.divideAndRemainder(bd10)
	if err != nil {
		t.Fatalf("divideAndRemainder 123E+1 / 0.1 failed: %v", err)
	}
	// prefScale = -1 - 1 = -2, qInt = 12300 -> strip 2 trailing zeros -> unscaled=123, scale=-2.
	if q2.scale != -2 || q2.unscaled.Int64() != 123 {
		t.Fatalf("123E+1 / 0.1: got unscaled=%s scale=%d, want 123, -2", q2.unscaled.String(), q2.scale)
	}

	bd1234 := newPainlessBigDecimal(big.NewInt(1234), 0)
	bd100 := newPainlessBigDecimal(big.NewInt(1), 2)
	q3, _, err := bd1234.divideAndRemainder(bd100)
	if err != nil {
		t.Fatalf("divideAndRemainder 1234 / 0.01 failed: %v", err)
	}
	// prefScale = 0 - 2 = -2, qInt = 123400 -> strip 2 zeros -> unscaled=1234, scale=-2.
	if q3.scale != -2 || q3.unscaled.Int64() != 1234 {
		t.Fatalf("1234 / 0.01: got unscaled=%s scale=%d, want 1234, -2", q3.unscaled.String(), q3.scale)
	}

	// Partial strip: 1230 / 1 with prefScale -2 -> strips 1 zero -> unscaled=123, scale=-1.
	bd1230s0 := newPainlessBigDecimal(big.NewInt(1230), 0)
	q4, _, err := bd1230s0.divideAndRemainder(newPainlessBigDecimal(big.NewInt(1), 2))
	if err != nil {
		t.Fatalf("divideAndRemainder partial strip failed: %v", err)
	}
	if q4.scale != -2 || q4.unscaled.Int64() != 1230 {
		t.Fatalf("1230 / 0.01: got unscaled=%s scale=%d, want 1230, -2", q4.unscaled.String(), q4.scale)
	}

	// Via Eval divideToIntegralValue.
	gotScale, err := Eval(map[string]any{}, `return new BigDecimal("1200").setScale(-2).divideToIntegralValue(new BigDecimal("1")).scale();`, map[string]any{})
	if err != nil || gotScale != int64(-2) {
		t.Fatalf("Eval divideToIntegralValue scale: got %#v, err=%v", gotScale, err)
	}
}

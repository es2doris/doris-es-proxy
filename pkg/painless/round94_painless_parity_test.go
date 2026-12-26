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
	"time"
)

func TestRound94Parity_TemporalStaticValidation(t *testing.T) {
	t.Parallel()

	t.Run("ZoneId_of_validation", func(t *testing.T) {
		t.Parallel()
		if _, err := Eval(map[string]any{}, `return ZoneId.of("No/SuchZone");`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "DateTimeException") {
			t.Fatalf("expected DateTimeException for invalid ZoneId.of, got %v", err)
		}
		if _, err := Eval(map[string]any{}, `return ZoneId.of(null);`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NullPointerException") {
			t.Fatalf("expected NullPointerException for ZoneId.of(null), got %v", err)
		}
		if _, err := Eval(map[string]any{}, `return ZoneId.of(1 / 0);`, map[string]any{}); err == nil {
			t.Fatal("expected arg error propagated in ZoneId.of")
		}
		got, err := Eval(map[string]any{}, `return ZoneId.of("America/New_York");`, map[string]any{})
		if err != nil || got != "America/New_York" {
			t.Fatalf("ZoneId.of(America/New_York) = (%#v, %v)", got, err)
		}
	})

	t.Run("ZoneOffset_of_validation", func(t *testing.T) {
		t.Parallel()
		if _, err := Eval(map[string]any{}, `return ZoneOffset.of("+19:00");`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "DateTimeException") {
			t.Fatalf("expected DateTimeException for ZoneOffset.of(+19:00), got %v", err)
		}
		if _, err := Eval(map[string]any{}, `return ZoneOffset.of("invalid");`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "DateTimeException") {
			t.Fatalf("expected DateTimeException for ZoneOffset.of(invalid), got %v", err)
		}
		if _, err := Eval(map[string]any{}, `return ZoneOffset.of(null);`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NullPointerException") {
			t.Fatalf("expected NullPointerException for ZoneOffset.of(null), got %v", err)
		}
		got, err := Eval(map[string]any{}, `return ZoneOffset.of("+05:30");`, map[string]any{})
		if err != nil || got != "+05:30" {
			t.Fatalf("ZoneOffset.of(+05:30) = (%#v, %v)", got, err)
		}
	})

	t.Run("DayOfWeek_and_Month_valueOf_strict", func(t *testing.T) {
		t.Parallel()
		for _, expr := range []string{`DayOfWeek.valueOf(null)`, `Month.valueOf(null)`} {
			if _, err := Eval(map[string]any{}, `return `+expr+`;`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NullPointerException") {
				t.Fatalf("%s: expected NullPointerException, got %v", expr, err)
			}
		}
		for _, expr := range []string{
			`DayOfWeek.valueOf("monday")`,
			`DayOfWeek.valueOf(" MONDAY ")`,
			`DayOfWeek.valueOf(1)`,
			`DayOfWeek.valueOf("BAD")`,
			`Month.valueOf("january")`,
			`Month.valueOf(" MAY ")`,
			`Month.valueOf(1)`,
			`Month.valueOf("BAD")`,
		} {
			if _, err := Eval(map[string]any{}, `return `+expr+`;`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "IllegalArgumentException") {
				t.Fatalf("%s: expected IllegalArgumentException, got %v", expr, err)
			}
		}
		if got, err := Eval(map[string]any{}, `return DayOfWeek.valueOf("FRIDAY");`, map[string]any{}); err != nil || got != "FRIDAY" {
			t.Fatalf("DayOfWeek.valueOf(FRIDAY) = (%#v, %v)", got, err)
		}
		if got, err := Eval(map[string]any{}, `return Month.valueOf("OCTOBER");`, map[string]any{}); err != nil || got != "OCTOBER" {
			t.Fatalf("Month.valueOf(OCTOBER) = (%#v, %v)", got, err)
		}
	})
}

func TestRound94Parity_StringFormatJoinAndCollectionsMinMax(t *testing.T) {
	t.Parallel()

	t.Run("String_format_errors_and_null", func(t *testing.T) {
		t.Parallel()
		if _, err := Eval(map[string]any{}, `return String.format(null, "x");`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NullPointerException") {
			t.Fatalf("expected NullPointerException for String.format(null, ...), got %v", err)
		}
		if _, err := Eval(map[string]any{}, `return String.format("%s", 1 / 0);`, map[string]any{}); err == nil {
			t.Fatal("expected arg error propagated in String.format")
		}
		if _, err := Eval(map[string]any{}, `return String.format(Locale.US, null);`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NullPointerException") {
			t.Fatalf("expected NullPointerException for String.format(Locale.US, null), got %v", err)
		}
		if got, err := Eval(map[string]any{}, `return String.format("%s=%d", "n", 7);`, map[string]any{}); err != nil || got != "n=7" {
			t.Fatalf("String.format = (%#v, %v)", got, err)
		}
	})

	t.Run("String_join_errors_and_null", func(t *testing.T) {
		t.Parallel()
		if _, err := Eval(map[string]any{}, `return String.join(null, ["a", "b"]);`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NullPointerException") {
			t.Fatalf("expected NullPointerException for null delimiter, got %v", err)
		}
		if _, err := Eval(map[string]any{}, `return String.join(",", null);`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NullPointerException") {
			t.Fatalf("expected NullPointerException for null iterable, got %v", err)
		}
		if _, err := Eval(map[string]any{}, `return String.join(",", 1 / 0, "b");`, map[string]any{}); err == nil {
			t.Fatal("expected arg error propagated in String.join varargs")
		}
		if _, err := Eval(map[string]any{}, `return String.join(1 / 0, ["a"]);`, map[string]any{}); err == nil {
			t.Fatal("expected delimiter error propagated in String.join")
		}
		if got, err := Eval(map[string]any{}, `return String.join("-", ["a", "b", "c"]);`, map[string]any{}); err != nil || got != "a-b-c" {
			t.Fatalf("String.join = (%#v, %v)", got, err)
		}
	})

	t.Run("Collections_min_max_null_and_empty", func(t *testing.T) {
		t.Parallel()
		for _, fn := range []string{"Collections.min", "Collections.max"} {
			if _, err := Eval(map[string]any{}, `return `+fn+`(null);`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NullPointerException") {
				t.Fatalf("%s(null): expected NullPointerException, got %v", fn, err)
			}
			if _, err := Eval(map[string]any{}, `return `+fn+`([]);`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "NoSuchElementException") {
				t.Fatalf("%s([]): expected NoSuchElementException, got %v", fn, err)
			}
		}
		if got, err := Eval(map[string]any{}, `return Collections.min([3, 1, 2]);`, map[string]any{}); err != nil || got != int64(1) {
			t.Fatalf("Collections.min = (%#v, %v)", got, err)
		}
		if got, err := Eval(map[string]any{}, `return Collections.max([3, 1, 2]);`, map[string]any{}); err != nil || got != int64(3) {
			t.Fatalf("Collections.max = (%#v, %v)", got, err)
		}
	})
}

func TestRound94Parity_CharsVsCodePointsAndFlatMappingStreams(t *testing.T) {
	t.Parallel()

	t.Run("chars_utf16_vs_codePoints_scalar", func(t *testing.T) {
		t.Parallel()
		// U+1F600 (😀) encodes to 2 UTF-16 code units (0xD83D, 0xDE00) and 1 scalar code point (0x1F600).
		gotCharsCnt, err := Eval(map[string]any{}, `return params.s.chars().count();`, map[string]any{"s": "a😀b"})
		if err != nil || gotCharsCnt != int64(4) {
			t.Fatalf(".chars().count() for 'a😀b' = (%#v, %v), want 4", gotCharsCnt, err)
		}
		gotCPCnt, err := Eval(map[string]any{}, `return params.s.codePoints().count();`, map[string]any{"s": "a😀b"})
		if err != nil || gotCPCnt != int64(3) {
			t.Fatalf(".codePoints().count() for 'a😀b' = (%#v, %v), want 3", gotCPCnt, err)
		}
		gotChars, err := Eval(map[string]any{}, `return params.s.chars().boxed().collect(Collectors.toList());`, map[string]any{"s": "😀"})
		if err != nil {
			t.Fatalf(".chars() list error: %v", err)
		}
		arr, ok := gotChars.([]any)
		if !ok || len(arr) != 2 || arr[0] != int64(0xD83D) || arr[1] != int64(0xDE00) {
			t.Fatalf(".chars() for 😀 = %#v, want [55357, 56832]", gotChars)
		}
	})

	t.Run("Collectors_flatMapping_range_and_concat_streams", func(t *testing.T) {
		t.Parallel()
		gotRange, err := Eval(map[string]any{}, `return [1, 2].stream().collect(Collectors.flatMapping(x -> IntStream.range(0, x).boxed(), Collectors.toList()));`, map[string]any{})
		if err != nil {
			t.Fatalf("flatMapping range stream failed: %v", err)
		}
		rArr, ok := gotRange.([]any)
		if !ok || len(rArr) != 3 || rArr[0] != int64(0) || rArr[1] != int64(0) || rArr[2] != int64(1) {
			t.Fatalf("flatMapping range = %#v, want [0, 0, 1]", gotRange)
		}
		gotConcat, err := Eval(map[string]any{}, `return [1].stream().collect(Collectors.flatMapping(x -> Stream.concat([x].stream(), [x + 10].stream()), Collectors.toList()));`, map[string]any{})
		if err != nil {
			t.Fatalf("flatMapping concat stream failed: %v", err)
		}
		cArr, ok := gotConcat.([]any)
		if !ok || len(cArr) != 2 || cArr[0] != int64(1) || cArr[1] != int64(11) {
			t.Fatalf("flatMapping concat = %#v, want [1, 11]", gotConcat)
		}
	})
}

func TestRound94Parity_DateTimeFormatterSentinelsAndOverflow(t *testing.T) {
	t.Parallel()

	t.Run("ZZZZZ_undotted_S_and_single_H", func(t *testing.T) {
		t.Parallel()
		if got := translateJavaDateTimePatternToGo("ZZZZZ"); got != "Z07:00:00" {
			t.Fatalf("translate(ZZZZZ) = %q, want Z07:00:00", got)
		}
		// Un-dotted yyyyMMddHHmmssSSS format & parse round-trip.
		fmtRes, err := Eval(map[string]any{}, `return Instant.parse("2025-03-15T09:05:07.123Z").format(DateTimeFormatter.ofPattern("yyyyMMddHHmmssSSS").withZone(ZoneId.of("UTC")));`, map[string]any{})
		if err != nil || fmtRes != "20250315090507123" {
			t.Fatalf("yyyyMMddHHmmssSSS format = (%#v, %v), want 20250315090507123", fmtRes, err)
		}
		parsed, err := Eval(map[string]any{}, `return LocalDateTime.parse("20250315090507123", DateTimeFormatter.ofPattern("yyyyMMddHHmmssSSS")).getNano();`, map[string]any{})
		if err != nil || parsed != int64(123_000_000) {
			t.Fatalf("yyyyMMddHHmmssSSS parse getNano = (%#v, %v), want 123000000", parsed, err)
		}
		// Single H format & parse (unpadded 0..23).
		fmtH, err := Eval(map[string]any{}, `return LocalTime.of(9, 5, 0).format(DateTimeFormatter.ofPattern("H:mm"));`, map[string]any{})
		if err != nil || fmtH != "9:05" {
			t.Fatalf("H:mm format = (%#v, %v), want 9:05", fmtH, err)
		}
		parsedH, err := Eval(map[string]any{}, `return LocalTime.parse("9:05", DateTimeFormatter.ofPattern("H:mm")).getHour();`, map[string]any{})
		if err != nil || parsedH != int64(9) {
			t.Fatalf("H:mm parse getHour = (%#v, %v), want 9", parsedH, err)
		}
		parsedH2, err := Eval(map[string]any{}, `return LocalTime.parse("23:15", DateTimeFormatter.ofPattern("H:mm")).getHour();`, map[string]any{})
		if err != nil || parsedH2 != int64(23) {
			t.Fatalf("H:mm parse 23:15 getHour = (%#v, %v), want 23", parsedH2, err)
		}
		if _, err := parseTimeWithPainlessLayoutBudgetedR90(translateJavaDateTimePatternToGo("H:mm"), "25:00", time.UTC, nil); err == nil {
			t.Fatal("expected error for hour 25 in H:mm")
		}
	})

	t.Run("exact_int64_temporal_factories_and_between_overflow", func(t *testing.T) {
		t.Parallel()
		// Exact int64 nanoseconds/millis that float64 would round.
		exactMs := int64(9007199254740) // fits within Go time.Duration (~285 years)
		gotDur, err := Eval(map[string]any{}, `return Duration.ofMillis(params.ms).toMillis();`, map[string]any{"ms": exactMs})
		if err != nil || gotDur != exactMs {
			t.Fatalf("Duration.ofMillis exact int64 = (%#v, %v), want %d", gotDur, err, exactMs)
		}
		exactEpochMs := int64(9007199254740993) // 2^53 + 1 (float64 rounds to ...992)
		gotEpoch, err := Eval(map[string]any{}, `return Instant.ofEpochMilli(params.ms);`, map[string]any{"ms": exactEpochMs})
		if err != nil || !strings.HasSuffix(gotEpoch.(string), ".993Z") {
			t.Fatalf("Instant.ofEpochMilli exact int64 = (%#v, %v), want suffix .993Z", gotEpoch, err)
		}
		exactNs := int64(9007199254740993) // 2^53 + 1 (loses precision in float64)
		gotNs, err := Eval(map[string]any{}, `return Duration.ofNanos(params.ns).toNanos();`, map[string]any{"ns": exactNs})
		if err != nil || gotNs != exactNs {
			t.Fatalf("Duration.ofNanos exact int64 = (%#v, %v), want %d", gotNs, err, exactNs)
		}
		// ChronoUnit.NANOS.between overflow must throw ArithmeticException.
		t1 := time.Date(1500, 1, 1, 0, 0, 0, 0, time.UTC)
		t2 := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
		if _, err := evalTemporalBetweenUnitPainless("NANOS", t1, t2); err == nil || !isPainlessExceptionType(err, "ArithmeticException") {
			t.Fatalf("expected ArithmeticException for 1000-year NANOS between, got %v", err)
		}
		// Reachable round59/eval sites covered by direct unit tests.
		t.Run("reachable_sites_unit_tests", func(t *testing.T) {
			t.Parallel()
			// 1. eval.go:10908-10915 — String.lastIndexOf(sub, from) string-float fallback via toFloat64.
			for _, tc := range []struct {
				from any
				want int64
			}{
				{"-1.5", -1},
				{"1.5", -1},
				{"100.5", 2},
				{float64(1.5), -1},
			} {
				got, err := Eval(map[string]any{}, `return "abcab".lastIndexOf("c", params.f);`, map[string]any{"f": tc.from})
				if err != nil || got != tc.want {
					t.Fatalf("lastIndexOf(c, %v) = (%#v, %v), want %d", tc.from, got, err, tc.want)
				}
			}
			// 2. round59.go:3077 — coerceStreamIntegralPainlessR85 with normal float and non-finite float (rejected by toFloat64).
			if v, ok := coerceStreamIntegralPainlessR85(float64(42.9)); !ok || v != 42 {
				t.Fatalf("coerceStreamIntegralPainlessR85(42.9) = (%d, %v), want (42, true)", v, ok)
			}
			if _, ok := coerceStreamIntegralPainlessR85(math.NaN()); ok {
				t.Fatal("coerceStreamIntegralPainlessR85(NaN) unexpectedly succeeded")
			}
			if _, ok := coerceStreamIntegralPainlessR85(math.Inf(1)); ok {
				t.Fatal("coerceStreamIntegralPainlessR85(+Inf) unexpectedly succeeded")
			}
			if _, ok := coerceStreamIntegralPainlessR85(math.Inf(-1)); ok {
				t.Fatal("coerceStreamIntegralPainlessR85(-Inf) unexpectedly succeeded")
			}
			// 3. round59.go:1832 — user function modifying ctx._id meta key propagates back unless shadowed by parameter name.
			gotMeta, err := Eval(map[string]any{}, `
void setOp() { ctx.op = 'delete'; }
setOp();
return ctx.op;
`, map[string]any{"__allow_create_op": true})
			if err != nil || gotMeta != "delete" {
				t.Fatalf("user func ctx.op propagation = (%#v, %v), want delete", gotMeta, err)
			}
			// Binding _ctx_op as a parameter name is rejected by R87 guard.
			if _, err := Eval(map[string]any{}, `
int f(String _ctx_op) { return _ctx_op.length(); }
return f("hello");
`, map[string]any{"_ctx_op": "index"}); err == nil || !strings.Contains(err.Error(), "_ctx_op") {
				t.Fatalf("expected _ctx_op param bind rejection, got %v", err)
			}
		})
	})
}

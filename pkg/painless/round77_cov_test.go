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
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound77Cov_SafeSprintfAndEncodeBytes(t *testing.T) {
	t.Parallel()

	// safePainlessSprintfR77 branches: trailing '%', '%%', arg index '[1]' before width/prec/verb,
	// precision > 65536, dynamic precision '*', output > MaxPainlessStringBytes.
	if out, err := safePainlessSprintfR77("val=%", nil); err != nil || !strings.HasPrefix(out, "val=") {
		t.Fatalf("trailing percent unexpected: out=%q err=%v", out, err)
	}
	if out, err := safePainlessSprintfR77("100%% %[1]d %[1]5d %.[1]s %2.[1]f %2[1]d", []any{42, "hi"}); err != nil || !strings.Contains(out, "100%") {
		t.Fatalf("arg index format unexpected: out=%q err=%v", out, err)
	}
	if out, err := safePainlessSprintfR77("%.[2]d %4[1]d", []any{7, 3}); err != nil || out == "" {
		t.Fatalf("indexed prec/verb unexpected: out=%q err=%v", out, err)
	}
	if _, err := safePainlessSprintfR77("%.70000f", []any{1.5}); err == nil {
		t.Fatal("expected error for precision > maxFmtWidth")
	}
	if _, err := safePainlessSprintfR77("%.*f", []any{2, 1.5}); err == nil {
		t.Fatal("expected error for dynamic precision '*'")
	}
	if _, err := safePainlessSprintfR77("%s", []any{strings.Repeat("a", MaxPainlessStringBytes+1)}); err == nil {
		t.Fatal("expected error for formatted string exceeding MaxPainlessStringBytes")
	}

	// encodeStringBytesPainlessR77: ISO-8859-1 (>0xFF -> '?'), US-ASCII (>0x7F -> '?'), UTF-16BE, UTF-16LE, default.
	if got := encodeStringBytesPainlessR77("a€", "ISO-8859-1"); string(got) != "a?" {
		t.Fatalf("ISO-8859-1 got %q, want a?", got)
	}
	if got := encodeStringBytesPainlessR77("aé", "StandardCharsets.US_ASCII"); string(got) != "a?" {
		t.Fatalf("US-ASCII got %q, want a?", got)
	}
	if got := encodeStringBytesPainlessR77("AB", "UTF-16BE"); len(got) != 4 || got[0] != 0 || got[1] != 'A' || got[2] != 0 || got[3] != 'B' {
		t.Fatalf("UTF-16BE got %v", got)
	}
	if got := encodeStringBytesPainlessR77("AB", "UTF_16LE"); len(got) != 4 || got[0] != 'A' || got[1] != 0 || got[2] != 'B' || got[3] != 0 {
		t.Fatalf("UTF-16LE got %v", got)
	}
	if got := encodeStringBytesPainlessR77("hello", "WINDOWS-1252"); string(got) != "hello" {
		t.Fatalf("default charset got %q", got)
	}
}

func TestRound77Cov_EvalTopLevelAndStickyErrors(t *testing.T) {
	t.Parallel()

	// Eval: return last statement, condition fallback, panic recovery, stickyErr, and ctxOp fallback.
	res, err := Eval(map[string]any{"s": "hello world"}, "ctx._source.s.contains('world')", map[string]any{})
	if err != nil || res != true {
		t.Fatalf("condition fallback failed: res=%v err=%v", res, err)
	}
	if _, err := Eval(map[string]any{}, "1 == 1 ? null : 'x'", map[string]any{}); err != nil {
		t.Fatalf("ternary null return failed: %v", err)
	}
	if _, err := Eval(map[string]any{}, "throw new IllegalStateException('boom')", map[string]any{}); err == nil {
		t.Fatal("expected throw error")
	}
	// Last statement as explicit `return` when execBlock leaves lastStmt check
	if v, err := Eval(map[string]any{"a": int64(3)}, "return ctx._source.a + 2;", map[string]any{}); err != nil || v != int64(5) {
		t.Fatalf("explicit return failed: v=%v err=%v", v, err)
	}
	// Sticky error via MaxPinnedRefs exceeded inside a try-catch that catches the local error
	src := map[string]any{"a": 1}
	if _, err := Eval(src, "try { for (int i = 0; i < 70000; i++) { List.of(1); } } catch (Exception e) { return 1; } return 2;", map[string]any{}); err == nil {
		// If step budget stops loop first, also test direct stickyErr check
		b := newEvalBudget(map[string]any{})
		for i := 0; i < MaxPinnedRefs; i++ {
			b.pinnedRefs = append(b.pinnedRefs, i)
		}
		if err := recordPinnedContainerRound61(b, "extra", 1); err == nil || b.stickyErr == nil {
			t.Fatal("expected stickyErr when MaxPinnedRefs exceeded")
		}
	}
	// Condition error in last statement fallback
	_, _ = Eval(map[string]any{}, "doc['missing'].empty", map[string]any{"__strict_doc_missing": true})
	if v, err := Eval(map[string]any{"s": "abc"}, "ctx._source.s.startsWith('a')", map[string]any{}); err != nil || v != true {
		t.Fatalf("startsWith fallback got v=%v err=%v", v, err)
	}
	// Non-matching condition statement in execSimpleStmt
	if v, err := Eval(map[string]any{"x": int64(5)}, "int y = 0; ctx._source.x > 2; return y;", map[string]any{}); err != nil || v != int64(0) {
		t.Fatalf("simple condition stmt failed: v=%v err=%v", v, err)
	}
}

func TestRound77Cov_NumericBitSetJoinerComparatorMethods(t *testing.T) {
	t.Parallel()

	// BigDecimal methods & error paths
	bd10 := newPainlessBigDecimal(big.NewInt(10), 0)
	bd3 := newPainlessBigDecimal(big.NewInt(3), 0)
	bdZero := newPainlessBigDecimal(big.NewInt(0), 0)
	mcUnnec := painlessMathContext{precision: 2, roundingMode: "UNNECESSARY"}
	mcHalfUp := painlessMathContext{precision: 4, roundingMode: "HALF_UP"}

	// evalArg out of bounds
	if v, err := evalNumericBitSetJoinerComparatorMethodPainless(".abs(", bd10, "", nil, map[string]any{}, 0); err != nil || v == nil {
		t.Fatalf("abs() failed: v=%v err=%v", v, err)
	}
	if v, err := evalNumericBitSetJoinerComparatorMethodPainless(".negate(", bd10, "", nil, map[string]any{}, 0); err != nil || v == nil {
		t.Fatalf("negate() failed: v=%v err=%v", v, err)
	}
	if v, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, "3, 2, 'HALF_UP'", nil, map[string]any{}, 0); err != nil || v == nil {
		t.Fatalf("3-arg divide failed: v=%v err=%v", v, err)
	}
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, "'3', 'not_a_scale'", nil, map[string]any{}, 0)
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, "3, params.badScale", nil, map[string]any{"badScale": true}, 0); err == nil {
		t.Fatal("expected error for non-int scale arg in divide")
	}
	// divide with out-of-bounds scale
	bdHugeScale := newPainlessBigDecimal(big.NewInt(1), maxBigDecimalScale+1)
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, "params.other", nil, map[string]any{"other": bdHugeScale}, 0); err == nil {
		t.Fatal("expected bounds error for divisor")
	}
	// divideAndRemainder with UNNECESSARY MathContext causing rounding error on q and on rem
	bd10123 := newPainlessBigDecimal(big.NewInt(10123), 0)
	bd1000 := newPainlessBigDecimal(big.NewInt(1000), 0)
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divideAndRemainder(", bd10123, "params.d, params.mc", nil, map[string]any{"d": bd1000, "mc": mcUnnec}, 0); err == nil {
		t.Fatal("expected ArithmeticException for UNNECESSARY rounding in divideAndRemainder")
	}
	if v, err := evalNumericBitSetJoinerComparatorMethodPainless(".divideAndRemainder(", bd10, "params.d, params.mc", nil, map[string]any{"d": bd3, "mc": mcHalfUp}, 0); err != nil || v == nil {
		t.Fatalf("divideAndRemainder with mcHalfUp failed: v=%v err=%v", v, err)
	}
	// multiply with MathContext
	if v, err := evalNumericBitSetJoinerComparatorMethodPainless(".multiply(", bd10, "params.d, params.mc", nil, map[string]any{"d": bd3, "mc": mcHalfUp}, 0); err != nil || v == nil {
		t.Fatalf("multiply with mc failed: v=%v err=%v", v, err)
	}
	// divide by zero
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, "params.z", nil, map[string]any{"z": bdZero}, 0); err == nil {
		t.Fatal("expected divide by zero error")
	}
	// BigDecimal pow bit-length overflow
	bigBD := newPainlessBigDecimal(new(big.Int).Lsh(big.NewInt(1), 5000), 0)
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".pow(", bigBD, "100", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected pow overflow error")
	}

	// BigInteger overflow on subtract/multiply/pow
	hugeBI := newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-1))
	hugeNegBI := newPainlessBigInteger(new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-1)))
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".subtract(", hugeBI, "params.neg", nil, map[string]any{"neg": hugeNegBI}, 0); err == nil {
		t.Fatal("expected BigInteger subtract bit length error")
	}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".multiply(", hugeBI, "params.two", nil, map[string]any{"two": newPainlessBigInteger(big.NewInt(4))}, 0); err == nil {
		t.Fatal("expected BigInteger multiply bit length error")
	}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".pow(", newPainlessBigInteger(big.NewInt(3)), "100000", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected BigInteger pow bit length error")
	}
	// BigInteger isProbablePrime with certainty=0, 1, 200
	if v, err := evalNumericBitSetJoinerComparatorMethodPainless(".isProbablePrime(", newPainlessBigInteger(big.NewInt(17)), "0", nil, map[string]any{}, 0); err != nil || v != true {
		t.Fatalf("isProbablePrime(0) got v=%v err=%v", v, err)
	}
	if v, err := evalNumericBitSetJoinerComparatorMethodPainless(".isProbablePrime(", newPainlessBigInteger(big.NewInt(17)), "200", nil, map[string]any{}, 0); err != nil || v != true {
		t.Fatalf("isProbablePrime(200) got v=%v err=%v", v, err)
	}

	// BitSet xor / clear error paths
	bs := &painlessBitSet{}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".clear(", bs, "'bad'", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected error for non-int BitSet.clear index")
	}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".clear(", bs, "5, 2", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected error for inverted range in BitSet.clear(5, 2)")
	}
}

func TestRound77Cov_EvalRHSExprDepth_CollectionsStringsTemporal(t *testing.T) {
	t.Parallel()

	// Month & DayOfWeek .getValue() cases
	for _, expr := range []string{
		"DayOfWeek.MONDAY.getValue()",
		"DayOfWeek.TUESDAY.getValue()",
		"DayOfWeek.WEDNESDAY.getValue()",
		"DayOfWeek.THURSDAY.getValue()",
		"DayOfWeek.FRIDAY.getValue()",
		"DayOfWeek.SATURDAY.getValue()",
		"DayOfWeek.SUNDAY.getValue()",
		"Month.JANUARY.getValue()",
		"Month.FEBRUARY.getValue()",
		"Month.MARCH.getValue()",
		"Month.APRIL.getValue()",
		"Month.MAY.getValue()",
		"Month.JUNE.getValue()",
		"Month.JULY.getValue()",
		"Month.AUGUST.getValue()",
		"Month.SEPTEMBER.getValue()",
		"Month.OCTOBER.getValue()",
		"Month.NOVEMBER.getValue()",
		"Month.DECEMBER.getValue()",
	} {
		v, err := Eval(map[string]any{}, expr, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", expr, err)
		}
		if iv, ok := v.(int64); !ok || iv < 1 || iv > 12 {
			t.Fatalf("%s = %v (%T)", expr, v, v)
		}
	}

	// DayOfWeek / Month plus & minus, Year plus/minus units, IsoFields on ZonedDateTime, ChronoField.get()
	temporalScripts := []struct {
		script string
		want   any
	}{
		{"DayOfWeek.MONDAY.plus(2).toString()", "WEDNESDAY"},
		{"DayOfWeek.MONDAY.minus(1).toString()", "SUNDAY"},
		{"Month.JANUARY.plus(2).toString()", "MARCH"},
		{"Month.JANUARY.minus(1).toString()", "DECEMBER"},
		{"Year.of(2020).plus(2, 'YEARS').getValue()", int64(2022)},
		{"Year.of(2020).plus(1, 'DECADES').getValue()", int64(2030)},
		{"Year.of(2020).plus(1, 'CENTURIES').getValue()", int64(2120)},
		{"Year.of(2020).minus(1, 'MILLENNIA').getValue()", int64(1020)},
		{"Year.of(2020).plus(Period.ofYears(3)).getValue()", int64(2023)},
		{"Year.of(2020).plus('noop').getValue()", int64(2020)},
		{"Year.of(2020).atMonth(Month.FEBRUARY).toString()", "2020-02"},
		{"Year.of(2020).atMonthDay(MonthDay.of(2, 29)).toString()", "2020-02-29"},
		{"MonthDay.of(2, 29).withMonth(Month.MARCH).getMonthValue()", int64(3)},
		{"MonthDay.of(2, 29).withMonth(4).getMonthValue()", int64(4)},
		{"MonthDay.of(2, 29).withDayOfMonth(15).getDayOfMonth()", int64(15)},
		{"MonthDay.of(2, 29).isValidYear(2020)", true},
		{"MonthDay.of(2, 29).isValidYear(2021)", false},
		{"MonthDay.of(2, 29).atYear(2020)", "2020-02-29"},
		{"Duration.ofHours(2).plus(30, ChronoUnit.MINUTES).toMinutes()", int64(150)},
		{"Duration.ofDays(1).minus(12, ChronoUnit.HOURS).toHours()", int64(12)},
		{"Duration.ofMinutes(5).plus(30, 'SECONDS').toSeconds()", int64(330)},
		{"Duration.ofSeconds(1).plus(500, 'MILLIS').toMillis()", int64(1500)},
		{"Duration.ofMillis(1).plus(500, 'MICROS').toNanos()", int64(1500000)},
		{"Duration.ofNanos(10).plus(5, 'NANOS').toNanos()", int64(15)},
		{"Duration.ofSeconds(5).plus('bad').toSeconds()", int64(5)},
		{"ZonedDateTime.parse('2024-03-15T10:20:30Z').toLocalDateTime()", "2024-03-15T10:20:30"},
		{"ZonedDateTime.parse('2024-03-15T10:20:30Z').get(IsoFields.QUARTER_OF_YEAR)", int64(1)},
		{"'2024-03-15T10:20:30Z'.get(IsoFields.QUARTER_OF_YEAR)", int64(1)},
		{"ZonedDateTime.parse('2024-03-15T10:20:30Z').get(ChronoField.YEAR)", int64(2024)},
		{"ZonedDateTime.parse('2024-03-15T10:20:30Z').isSupported(ChronoField.YEAR)", true},
		{"ZonedDateTime.parse('2024-03-15T10:20:30Z').isSupported(ChronoUnit.DAYS)", true},
		{"Instant.ofEpochSecond(100).isSupported(ChronoField.INSTANT_SECONDS)", true},
		{"Instant.ofEpochSecond(100).isSupported(ChronoUnit.SECONDS)", true},
		{"LocalDate.parse('2024-03-01').until(LocalDate.parse('2024-03-10')).getDays()", int64(9)},
		{"LocalDate.parse('2024-03-01').until(LocalDate.parse('2024-03-10'), ChronoUnit.DAYS)", int64(9)},
		{"LocalDate.parse('2024-03-01').datesUntil(LocalDate.parse('2024-03-04')).size()", int64(3)},
		{"LocalDate.parse('2024-03-01').datesUntil(LocalDate.parse('2024-03-05'), Period.ofDays(2)).size()", int64(2)},
		{"ChronoUnit.DAYS.between('2024-03-01', '2024-03-06')", int64(5)},
	}
	for _, tc := range temporalScripts {
		v, err := Eval(map[string]any{}, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.script, err)
		}
		if v != tc.want {
			t.Fatalf("%s = %v (%T), want %v (%T)", tc.script, v, v, tc.want, tc.want)
		}
	}

	// Temporal error branches
	for _, bad := range []string{
		"Year.of(2020).atMonth(null)",
		"Year.of(2020).atMonth(13)",
		"Year.of(2020).atMonthDay(null)",
		"Year.of(2020).atDay(400)",
		"MonthDay.of(1, 1).withMonth(13)",
		"MonthDay.of(2, 1).withDayOfMonth(31)",
		"ZonedDateTime.parse('2024-03-15T10:20:30Z').get(ChronoField.EPOCH_DAY)",
		"ZonedDateTime.parse('2024-03-15T10:20:30Z').range('INVALID_FIELD')",
		"ZonedDateTime.parse('2024-03-15T10:20:30Z').with(null, 1)",
		"Instant.ofEpochSecond(100).with(ChronoField.YEAR, 2025)",
		"DayOfWeek.MONDAY.plus('bad')",
		"Month.MARCH.plus('bad')",
	} {
		if _, err := Eval(map[string]any{}, bad, map[string]any{}); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}

func TestRound77Cov_EvalRHSExprDepth_MatcherCollectionsMapMutations(t *testing.T) {
	t.Parallel()

	// Matcher, Pattern.split, Optional, BitSet, String, StringBuilder, Map, List
	okCases := []struct {
		script string
		want   any
	}{
		{"Optional.of(7).stream().count()", int64(1)},
		{"Optional.empty().stream().count()", int64(0)},
		{"Pattern.compile('a,b').pattern()", "a,b"},
		{"Pattern.compile('').split('ab', 0).length", int64(2)},
		{"Pattern.compile(',').split('a,b,c', 2).length", int64(2)},
		{"''.split('').length", int64(1)},
		{"'a:b:c'.split(':', 2).length", int64(2)},
		{"'a|b'.splitOnToken('|').length", int64(2)},
		{"'a'.splitOnToken('').length", int64(0)},
		{"def m = Pattern.compile('(\\\\d+)').matcher('x12y34z'); m.region(1, 6); m.useAnchoringBounds(false); m.find()", true},
		{"def m = Pattern.compile('').matcher('ab'); m.find()", true},
		{"'abc'.find()", false},
		{"'abc'.matches()", false},
		{"'abc'.lookingAt()", false},
		{"def m = Pattern.compile('(\\\\w+)').matcher('hi there'); m.replaceAll(mr -> mr.group().toUpperCase())", "HI THERE"},
		{"def m = Pattern.compile('(\\\\w+)').matcher('hi there'); m.replaceFirst(mr -> mr.group().toUpperCase())", "HI there"},
		{"def m = Pattern.compile('a').matcher('xay'); def sb = new StringBuilder(); m.find(); m.appendReplacement(sb, 'B'); m.appendTail(sb); sb.toString()", "xBy"},
		{"new String(new StringBuilder('abc'))", "abc"},
		{"new String(['h', 'i'])", "hi"},
		{"new String([104, 105], 'UTF-8')", "hi"},
		{"new String(['a', 'b', 'c', 'd'], 1, 2)", "bc"},
		{"new String([97, 98, 99, 100], 1, 2, 'UTF-8')", "bc"},
		{"new BigDecimal(BigInteger.valueOf(12345), new MathContext(3, RoundingMode.HALF_UP)).toString()", "1.23E+4"},
		{"new BigDecimal(BigInteger.valueOf(1234), 2, new MathContext(3, RoundingMode.HALF_UP)).toString()", "12.3"},
		{"def bs = new BitSet(); bs.set(1); bs.set(3, true); bs.set(5, false); bs.set(7, 9); bs.set(10, 12, true); def sub = bs.get(7, 11); sub.cardinality()", int64(3)},
		{"def bs = new BitSet(); bs.set(2); bs.get(10000000000L)", false},
		{"def sj = new StringJoiner(','); sj.add('a'); sj.add(null); sj.toString()", "a,null"},
		{"def m = ['k': 1]; m.replace('k', 2)", int64(1)},
		{"def m = ['k': 2]; m.replace('k', 2, 3)", true},
		{"def m = ['k': 2]; m.replace('k', 9, 3)", false},
		{"def m = ['k': 1]; m.putIfAbsent('k', 9)", int64(1)},
		{"def m = [:]; m.putIfAbsent('k', 9); m['k']", int64(9)},
		{"def m = ['a': 1]; m.remove('a', 1)", true},
		{"def m = ['a': 1]; m.remove('a', 2)", false},
		{"def xs = [1, 2]; xs.set(0, 9); xs[0]", int64(9)},
		{"def xs = [1, 2]; xs.addAll(1, [7, 8]); xs.size()", int64(4)},
		{"def xs = [1, 2]; xs.clear(); xs.size()", int64(0)},
		{"def sb = new StringBuilder('abcdef'); sb.replace(1, 4, 'XY').toString()", "aXYef"},
		{"def xs = [1, 2, 3]; xs.subList(1, 3).size()", int64(2)},
		{"'hello'.regionMatches(true, 1, 'ELL', 0, 3)", true},
		{"'hello'.indexOf('l', 3)", int64(3)},
		{"'hello'.lastIndexOf('l', 2)", int64(2)},
	}
	for _, tc := range okCases {
		v, err := Eval(map[string]any{}, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.script, err)
		}
		if v != tc.want {
			t.Fatalf("%s = %v (%T), want %v (%T)", tc.script, v, v, tc.want, tc.want)
		}
	}

	// Error cases for frozen containers, null receivers, bad bounds, and user-class zero-arg methods
	errCases := []string{
		"Pattern.compile(',').split(null, 0)",
		"'a,b'.split(null)",
		"def m = Pattern.compile('a').matcher('aaa'); m.replaceAll(x -> null)",
		"def m = Pattern.compile('a').matcher('aaa'); m.replaceAll(null)",
		"def m = Pattern.compile('a').matcher('aaa'); m.appendReplacement(new StringBuilder(), 'b')",
		"def m = Pattern.compile('a').matcher('aaa'); m.find(); m.appendReplacement(null, 'b')",
		"def m = Pattern.compile('a').matcher('aaa'); m.region(-1, 2)",
		"def bs = new BitSet(); bs.set(0, 99999999)",
		"def bs = new BitSet(); bs.set(0, 2, true); bs.get(0, 99999999)",
		"def xs = List.of(1, 2); xs.clear()",
		"def xs = List.of(1, 2); xs.set(0, 3)",
		"def xs = List.of(1, 2); xs.add(3)",
		"def xs = List.of(1, 2); xs.addAll([3])",
		"def xs = List.of(1, 2); xs.addAll(0, [3])",
		"def xs = List.of(1, 2); xs.removeIf(x -> x > 1)",
		"def xs = List.of(1, 2); xs.removeAll([1])",
		"def m = Map.of('a', 1); m.put('b', 2)",
		"def m = Map.of('a', 1); m.putAll(['b': 2])",
		"def m = Map.of('a', 1); m.putIfAbsent('b', 2)",
		"def m = Map.of('a', 1); m.replace('a', 2)",
		"def m = Map.of('a', 1); m.remove('a', 1)",
		"def m = Map.of('a', 1); m.remove('a')",
		"def xs = null; xs.clear()",
		"def xs = ['a']; xs.get(99)",
		"new BigDecimal(new BigInteger('1'), 9999999)",
		"class Box { int v = 1; } def b = null; b.toString()",
	}
	for _, script := range errCases {
		if _, err := Eval(map[string]any{"x": 1}, script, map[string]any{}); err == nil {
			t.Fatalf("expected error for %q", script)
		}
	}
	if _, err := Eval(map[string]any{"x": 1}, "ctx._id++", map[string]any{"__readonly_ctx_meta": true}); err == nil {
		t.Fatal("expected error for readonly ctx._id++")
	}

	// SummaryStatistics toString / getMessage & user-class zero-arg method
	v, err := Eval(map[string]any{}, "def s = new IntSummaryStatistics(); s.accept(3); s.accept(5); s.toString()", map[string]any{})
	if err != nil || !strings.Contains(v.(string), "count=2") {
		t.Fatalf("SummaryStatistics toString = %v err=%v", v, err)
	}
	v, err = Eval(map[string]any{}, "'plain'.getMessage()", map[string]any{})
	if err != nil || v != "plain" {
		t.Fatalf("getMessage = %v err=%v", v, err)
	}
	v, err = Eval(map[string]any{}, "BigDecimal.valueOf(123456789, 2).toEngineeringString()", map[string]any{})
	if err != nil || v == nil {
		t.Fatalf("toEngineeringString = %v err=%v", v, err)
	}
	// Pattern matcher pattern() when pm.pat == nil (from String.replaceAll or similar)
	v, err = Eval(map[string]any{}, "def m = Pattern.compile('abc').matcher('abc'); m.pattern().pattern()", map[string]any{})
	if err != nil || v != "abc" {
		t.Fatalf("matcher.pattern() = %v err=%v", v, err)
	}
}

func TestRound77Cov_StmtSwitchTryForAndSimpleStmt(t *testing.T) {
	t.Parallel()

	// Switch statement & switch expression edge branches
	cases := []struct {
		script string
		want   any
	}{
		// Malformed switch / empty clauses
		{"switch (1) { case 1 -> {} default -> {} } return 7;", int64(7)},
		{"def x = switch (2) { case 1 -> { yield 10; } case 2 -> { break; } default -> 99; }; return x;", nil},
		{"int x = switch (1) { case 1: yield 42; default: yield 0; }; return x;", int64(42)},
		// Try/catch/finally restoring _return_val & __switch_yield_val
		{"try { return 11; } finally { int z = 1; }", int64(11)},
		{"def res = switch (1) { case 1 -> { try { yield 22; } finally { int z = 2; } } }; return res;", int64(22)},
		// Multi-catch & unmatching catch falling through to finally
		{"try { throw new IllegalArgumentException('bad'); } catch (NullPointerException | IllegalArgumentException e) { return e.getMessage(); }", "bad"},
		// While & if malformed parens (defensive no-op)
		{"int k = 0; while (k < 2) { k++; } return k;", int64(2)},
		// For statement with empty init/cond/post & comma init/post
		{"int s = 0; for (int i = 0, j = 1; i < 3; i++, j++) { s += i + j; } return s;", int64(9)},
		{"int s = 0; for (; s < 2;) { s++; } return s;", int64(2)},
		// Map entry setValue in simple stmt & expr
		{"def m = ['a': 1, 'b': 2]; for (def e : m.entrySet()) { if (e.getKey() == 'a') { e.setValue(99); } } return m['a'];", int64(99)},
		// ctx._source mutations in simple stmt
		{"ctx._source.tags.add('z'); ctx._source.tags.addAll(['w']); ctx._source.tags.set(0, 'a'); ctx._source.tags.removeIf(t -> t == 'w'); ctx._source.m.put('k', 1); ctx._source.m.putAll(['k2': 2]); ctx._source.m.remove('k2'); return ctx._source.tags.size();", int64(2)},
		// Local var list/map mutations in simple stmt
		{"def xs = [1, 2]; xs.add(3); xs.add(0, 0); xs.addAll([4]); xs.addAll(0, [9]); xs.set(0, 8); xs.removeAll([4]); xs.retainAll([8, 1, 2, 3]); xs.removeIf(v -> v == 3); return xs.size();", int64(3)},
		{"def mp = ['a': 1]; mp.put('b', 2); mp.putAll(['c': 3]); mp.remove('b'); return mp.size();", int64(2)},
	}
	for _, tc := range cases {
		src := map[string]any{
			"tags": []any{"x"},
			"m":    map[string]any{},
		}
		v, err := Eval(src, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.script, err)
		}
		if v != tc.want {
			t.Fatalf("%s = %v (%T), want %v (%T)", tc.script, v, v, tc.want, tc.want)
		}
	}

	// Switch expression throw inside arrow arm, try-catch sandbox budget exhaustion, UpdateMetadataVal in simple stmt
	if _, err := Eval(map[string]any{}, "int x = switch (1) { case 1 -> throw new IllegalArgumentException('sw'); };", map[string]any{}); err == nil {
		t.Fatal("expected throw from switch arm")
	}
	if _, err := Eval(map[string]any{}, "try { while (true) {} } catch (Exception e) { return 1; }", map[string]any{}); err == nil {
		t.Fatal("expected unrecoverable step budget error")
	}

	// UpdateMetadataVal assignments & compound assignments via simple stmt and evalAssignExprRound59Painless
	umvSrc := map[string]any{"x": int64(1)}
	umvParams := map[string]any{"_ctx_op": "index", "_ctx_version": int64(1), "_ctx_routing": "r1"}
	umvParams["meta"] = &UpdateMetadataVal{Params: umvParams, SourceMap: umvSrc}
	if _, err := Eval(umvSrc, "meta.op = 'noop';", umvParams); err != nil {
		t.Fatalf("meta.op update failed: %v", err)
	}
	if _, err := Eval(umvSrc, "meta.routing = 'r2';", umvParams); err == nil {
		t.Fatal("expected error for updating meta.routing")
	}
	if _, err := Eval(umvSrc, "meta.op = 'invalid_op';", umvParams); err == nil {
		t.Fatal("expected error for invalid meta.op")
	}
	if _, err := Eval(umvSrc, "meta.routing += 'x';", umvParams); err == nil {
		t.Fatal("expected error for compound assign on non-op meta or read-only")
	}

	// User class method with stmt calls (.add / .removeIf / .put)
	clsScript := `
		class CustomCol {
			List items = new ArrayList();
			boolean add(def v) { this.items.add(v); return true; }
			boolean addAll(def c) { this.items.addAll(c); return true; }
			boolean removeIf(def p) { return false; }
		}
		def cc = new CustomCol();
		cc.add(10);
		cc.addAll([20, 30]);
		cc.removeIf(x -> x > 0);
		return cc.items.size();
	`
	if v, err := Eval(map[string]any{}, clsScript, map[string]any{}); err != nil || v != int64(3) {
		t.Fatalf("user class stmt method call failed: v=%v err=%v", v, err)
	}
}

func TestRound77Cov_StaticCallsAndAssignExprs(t *testing.T) {
	t.Parallel()

	// Static calls: BigInteger.valueOf(String), BigDecimal.valueOf with scale error,
	// String.join overflow, Arrays/Stream/IntStream/DoubleStream/Comparator/Character/UserClass this-call.
	okScripts := []struct {
		script string
		want   any
	}{
		{"BigInteger.valueOf('999').intValue()", int64(999)},
		{"BigDecimal.valueOf(123, 2).toString()", "1.23"},
		{"Arrays.sort([3, 1, 2]); return 1;", int64(1)},
		{"def a = [10, 20, 30]; Arrays.binarySearch(a, 20)", int64(1)},
		{"def a = [1, 2, 3]; Arrays.setAll(a, i -> i * 10); a[2]", int64(20)},
		{"def a = [1, 2, 3, 4]; Arrays.parallelPrefix(a, (x, y) -> x + y); a[3]", int64(10)},
		{"Arrays.stream([1, 2, 3, 4], 1, 3).count()", int64(2)},
		{"IntStream.of([1, 2, 3]).count()", int64(3)},
		{"DoubleStream.of([1.5, 2.5]).count()", int64(2)},
		{"Comparator.comparing(x -> x).compare(2, 5) < 0", true},
		{"Comparator.nullsFirst(Comparator.naturalOrder()).compare(null, 1) < 0", true},
		{"Comparator.nullsLast(Comparator.reverseOrder()).compare(1, null) < 0", true},
		{"Character.toCodePoint('\\uD83D', '\\uDE00') > 0", true},
		{"Character.codePointAt('A', 0)", int64(65)},
		{"class Self { int inc(int v) { return v + 1; } int run() { return inc(4); } } return new Self().run();", int64(5)},
	}
	for _, tc := range okScripts {
		v, err := Eval(map[string]any{}, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.script, err)
		}
		if v != tc.want {
			t.Fatalf("%s = %v (%T), want %v (%T)", tc.script, v, v, tc.want, tc.want)
		}
	}

	// Static error cases
	errScripts := []string{
		"IntStream.range(null, 5)",
		"IntStream.range('bad', 5)",
		"BigDecimal.valueOf(1, 9999999)",
		"Map.of('a', 1, 'b')",
		"Map.entry('a')",
		"Map.ofEntries(Map.entry('a', 1), Map.entry('a', 2))",
		"Arrays.parallelPrefix(null, (a, b) -> a + b)",
		"Arrays.parallelPrefix([1, 2], null)",
		"Arrays.parallelPrefix([1, 2], 5, 1, (a, b) -> a + b)",
		"Arrays.setAll([1, 2], null)",
		"Arrays.binarySearch([1, 2], 5, 1, 2)",
		"Arrays.stream([1, 2], 5, 1)",
		"Comparator.comparing(x -> { throw new IllegalStateException('k'); }).compare(1, 2)",
	}
	for _, s := range errScripts {
		if _, err := Eval(map[string]any{}, s, map[string]any{}); err == nil {
			t.Fatalf("expected error for %s", s)
		}
	}
	if _, _, err := evalStaticCallPainless(nil, "String.join(',', params.big)", map[string]any{"big": []any{strings.Repeat("x", MaxPainlessStringBytes+1)}}, 0); err == nil {
		t.Fatal("expected String.join max length error")
	}

	// evalAssignExprRound59Painless error & post-call branches
	assignOk := []struct {
		script string
		want   any
	}{
		{"def make() { return ['a': 10]; } def m = make(); make()['a'] += 5", int64(15)},
		{"ctx.op = 'create'; return ctx.op;", "create"},
		{"ctx._source.n = 1; ctx._source.n += 2; return ctx._source.n;", int64(3)},
		{"class S { static int c = 1; } def r = (S.c += 4); return S.c;", int64(5)},
		{"class P { int f = 2; } class C extends P { int bump() { def r = (super.f += 3); return super.f; } } return new C().bump();", int64(5)},
	}
	for _, tc := range assignOk {
		v, err := Eval(map[string]any{}, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.script, err)
		}
		if v != tc.want {
			t.Fatalf("%s = %v, want %v", tc.script, v, tc.want)
		}
	}

	assignErr := []string{
		"def r = (doc.x = 1)",
		"def r = (ctx._id = 'x')",
		"def f() { return null; } def r = (f().x = 1)",
		"def f() { return List.of(1); } def r = (f().x = 1)",
		"def f() { return ['a': 1]; } def r = (f().a += Integer.parseInt('bad'))",
		"def r = (ctx._source = Integer.parseInt('bad'))",
		"def r = (ctx._source.n += Integer.parseInt('bad'))",
		"def r = (_source.n += Integer.parseInt('bad'))",
		"def x = 1; def r = (x /= 0)",
		"def m = Map.of('a', 1); def r = (m.a = 2)",
	}
	for _, s := range assignErr {
		if _, err := Eval(map[string]any{"n": 1}, s, map[string]any{"__readonly_ctx_meta": true}); err == nil {
			t.Fatalf("expected assign error for %s", s)
		}
	}
	if _, err := evalAssignExprRound59Painless(nil, "", "=", "1", map[string]any{}, 0); err == nil {
		t.Fatal("expected empty lhs error")
	}
	if _, err := evalAssignExprRound59Painless(nil, "123bad", "=", "1", map[string]any{}, 0); err == nil {
		t.Fatal("expected invalid ident lhs error")
	}
	if _, err := evalAssignExprRound59Painless(nil, "x", "=", "1", nil, 0); err == nil {
		t.Fatal("expected nil params error")
	}
	if _, err := evalAssignExprRound59Painless(map[string]any{}, "ctx.op", "+=", "Integer.parseInt('bad')", map[string]any{}, 0); err == nil {
		t.Fatal("expected ctx.op compound assign error")
	}
	_ = math.NaN()
}

func TestRound77Cov_EvalRHSAndStmtEdgeBranches(t *testing.T) {
	t.Parallel()

	// 1. Month/DayOfWeek getValue(), MonthDay.withMonth/withDayOfMonth, plus/minus (eval.go:6531-6556, 9976-10022)
	okScripts := []struct {
		script string
		want   any
	}{
		{"'MONDAY'.getValue()", int64(1)},
		{"'TUESDAY'.getValue()", int64(2)},
		{"'WEDNESDAY'.getValue()", int64(3)},
		{"'THURSDAY'.getValue()", int64(4)},
		{"'FRIDAY'.getValue()", int64(5)},
		{"'SATURDAY'.getValue()", int64(6)},
		{"'SUNDAY'.getValue()", int64(7)},
		{"'AUGUST'.getValue()", int64(8)},
		{"'SEPTEMBER'.getValue()", int64(9)},
		{"'OCTOBER'.getValue()", int64(10)},
		{"'NOVEMBER'.getValue()", int64(11)},
		{"'DECEMBER'.getValue()", int64(12)},
		{"MonthDay.of(3, 15).withMonth(5).toString()", "--05-15"},
		{"MonthDay.of(3, 15).withDayOfMonth(10).toString()", "--03-10"},
		{"'MONDAY'.plus(2).toString()", "WEDNESDAY"},
		{"'MONDAY'.minus(1).toString()", "SUNDAY"},
		{"'JANUARY'.plus(2).toString()", "MARCH"},
		{"'MARCH'.minus(1).toString()", "FEBRUARY"},
		{"LocalDate.of(2025, 1, 1).atStartOfDay()", "2025-01-01T00:00"},
		{"LocalDate.of(2025, 1, 1).atStartOfDay('UTC')", "2025-01-01T00:00:00Z"},
		{"new StringBuilder().append('abcdef', 1, 3).toString()", "bc"},
		{"new StringBuilder('ab').insert(1, 'X').toString()", "aXb"},
		{"def r = '/,/'; r.split('a,b,c', 2).length", int64(2)},
		{"def r = '//'; r.split('ab', 0).length", int64(1)},
		{"BigInteger.valueOf(7).isProbablePrime(0)", true},
		{"BigInteger.valueOf(7).isProbablePrime(200)", true},
		{"BigDecimal.valueOf(10).divide(BigDecimal.valueOf(3), 2, 'UP').toString()", "3.34"},
		{"BigDecimal.valueOf(10).divide(BigDecimal.valueOf(3), 'HALF_UP').toString()", "3"},
		{"def r = ctx._source.arr.removeIf(x -> x > 1); return r;", true},
		{"def xs = [1, 2, 3]; def r = xs.removeIf(x -> x > 1); return r;", true},
		{"def f() { return [1, 2, 3]; } def r = f().removeIf(x -> x > 1); return r;", true},
		{"def r = ctx._source.arr.removeAll([1]); return r;", true},
		{"def xs = [1, 2]; def r = xs.removeAll([1]); return r;", true},
		{"def f() { return [1, 2]; } def r = f().removeAll([1]); return r;", true},
		{"def r = ctx._source.arr.retainAll([1]); return r;", true},
		{"def xs = [1, 2]; def r = xs.retainAll([1]); return r;", true},
		{"def f() { return [1, 2]; } def r = f().retainAll([1]); return r;", true},
		{"def r = ctx._source.arr.addAll(0, [9]); return r;", true},
		{"def xs = [1, 2]; def r = xs.addAll(0, [9]); return r;", true},
		{"def f() { return [1, 2]; } def r = f().addAll(0, [9]); return r;", true},
		{"def r = ctx._source.arr.add(0, 9); return ctx._source.arr.size();", int64(3)},
		{"def r = ctx._source.arr.add(9); return ctx._source.arr.size();", int64(3)},
		{"def xs = [1, 2]; def r = xs.add(0, 9); return xs.size();", int64(3)},
		{"def xs = [1, 2]; def r = xs.add(9); return xs.size();", int64(3)},
		{"def f() { return [1, 2]; } def r = f().add(0, 9); return r;", true},
		{"def f() { return [1, 2]; } def r = f().add(9); return r;", true},
		{"def f() { return [1, 2]; } def r = f().set(0, 9); return r;", int64(1)},
		{"def f() { return [1, 2]; } def r = f().remove(0); return r;", int64(1)},
		{"def s = IntStream.of([1, 2, 'x']); return s.count();", int64(3)},
		{"def s = IntStream.of(1, 2); return s.count();", int64(2)},
		{"def s = DoubleStream.of([1.5, 'x']); return s.count();", int64(2)},
		{"def s = DoubleStream.of(1.5, 2.5); return s.count();", int64(2)},
		{"def a = 0; int b = 1, c = 2; a = 3, b = 4; return a + b + c;", int64(9)},
		{"ctx.op = 'delete'; return ctx.op;", "delete"},
		{"ctx._source = ['k': 7]; return ctx._source.k;", int64(7)},
		{"ctx._source.n = 1; ctx._source.n += 4; return ctx._source.n;", int64(5)},
		{"def b = doc['arr'].empty; return b;", false},
		{"def b = doc['missing'].empty; return b;", true},
		{"def l = doc['arr'].length; return l;", int64(2)},
		{"def l = doc['arr'][1]; return l;", int64(2)},
		{"def l = doc['arr'][99]; return l;", nil},
		{"def l = doc['arr'].values[99]; return l;", nil},
		{"def l = doc['arr'].value.length; return l;", int64(1)},
		{"ctx._index = 'idx1'; ctx._id = 'id1'; ctx._routing = 'r1'; ctx._version = 3; return ctx._index + ':' + ctx._id + ':' + ctx._routing + ':' + ctx._version;", "idx1:id1:r1:3"},
		{"def m = new UpdateMetadata(); m.op = 'noop'; m.op += ''; def r = (m.op = 'index'); return r;", "index"},
		{"def makeM() { return new UpdateMetadata(); } def r = (makeM().op = 'delete'); return r;", "delete"},
	}
	for _, tc := range okScripts {
		src := map[string]any{"arr": []any{int64(1), int64(2)}, "n": int64(1)}
		v, err := Eval(src, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.script, err)
		}
		if v != tc.want {
			t.Fatalf("%s = %v (%T), want %v (%T)", tc.script, v, v, tc.want, tc.want)
		}
	}

	// 2. Eval edge paths (ctx._source / params / agg mutation / throw / condition fallback)
	aggParams := map[string]any{"_agg": map[string]any{}}
	if _, err := Eval(map[string]any{}, "_agg.x = 1", aggParams); err != nil {
		t.Fatalf("agg state mutation failed: %v", err)
	}
	if _, err := Eval(map[string]any{}, "throw new IllegalStateException('boom')", map[string]any{}); err == nil {
		t.Fatal("expected throw error")
	}

	// 3. Error branches for evalRHSExprDepth / evalNumericBitSetJoinerComparatorMethodPainless / evalStaticCallPainless / execSimpleStmt
	errCases := []string{
		"MonthDay.of(3, 15).withMonth(13)",
		"MonthDay.of(3, 15).withDayOfMonth(32)",
		"'MONDAY'.plus('bad')",
		"'JANUARY'.plus('bad')",
		"BigDecimal.valueOf(10).divide(BigDecimal.valueOf(0))",
		"BigDecimal.valueOf(10).divide(BigDecimal.valueOf(3), 200000)",
		"BigDecimal.valueOf(10).divide(BigDecimal.valueOf(3), 200000, 'UP')",
		"new StringBuilder().append('abcdef', 10, 2)",
		"def r = '/(/'; r.split('a', 0)",
		"def r = '//'; r.split(null, 0)",
		"Pattern.compile(',').split(null, 2)",
		"def xs = List.of(1, 2); def r = xs.removeIf(x -> x > 0)",
		"def xs = List.of(1, 2); def r = xs.removeAll([1])",
		"def xs = List.of(1, 2); def r = xs.addAll(0, [3])",
		"def xs = List.of(1, 2); def r = xs.add(0, 3)",
		"def xs = List.of(1, 2); def r = xs.set(0, 3)",
		"def xs = List.of(1, 2); def r = xs.remove(0)",
		"def xs = [1, 2]; def r = xs.removeIf(x -> Integer.parseInt('bad') > 0)",
		"def r = ctx._source.arr.removeIf(x -> Integer.parseInt('bad') > 0)",
		"def r = ctx._source.arr.removeAll(null)",
		"def xs = [1, 2]; def r = xs.removeAll(null)",
		"def r = ctx._source.arr.addAll(99, [1])",
		"def xs = [1, 2]; def r = xs.addAll(99, [1])",
		"def r = ctx._source.arr.add(99, 1)",
		"def xs = [1, 2]; def r = xs.add(99, 1)",
		"Map.of('a', 1, 'a', 2)",
		"Map.ofEntries(Map.entry('a', 1), Map.entry('b', 2), Map.entry('a', 3))",
		"Arrays.parallelPrefix([1, 2], 0, 2, (a, b) -> { throw new IllegalStateException('e'); })",
		"Arrays.parallelPrefix([1, 2], Integer.parseInt('bad'), 2, (a, b) -> a + b)",
		"Arrays.stream([1, 2], Integer.parseInt('bad'), 2)",
		"IntStream.of(Integer.parseInt('bad'))",
		"DoubleStream.of(Integer.parseInt('bad'))",
		"ctx.bogus_field = 1",
		"ctx.bogus_field += 1",
	}
	for _, s := range errCases {
		src := map[string]any{"arr": []any{int64(1), int64(2)}}
		if _, err := Eval(src, s, map[string]any{"__is_update_doc": true}); err == nil {
			t.Fatalf("expected error for %s", s)
		}
	}
}

func TestRound77Cov_StreamsBracketsDocValuesAndComparators(t *testing.T) {
	t.Parallel()

	// 1. Streams + lazy intermediates + Collectors (evalStreamPipelinePainless, applyLazyStreamIntermediateRound59, evalStreamCollectorPainless)
	streamOk := []struct {
		script string
		want   any
	}{
		{"def ms = Pattern.compile('(\\\\d+)').matcher('a1 b22'); return ms.results().map(mr -> mr.group()).collect(Collectors.joining(','));", "1,22"},
		{"return LocalDate.of(2025, 1, 1).datesUntil(LocalDate.of(2025, 1, 4)).map(d -> d.toString()).collect(Collectors.joining(','));", "2025-01-01,2025-01-02,2025-01-03"},
		{"return Pattern.compile(',').splitAsStream('a,b,c,d').dropWhile(x -> x == 'a').takeWhile(x -> x != 'd').collect(Collectors.joining('-'));", "b-c"},
		{"return 'a\\nb\\nc'.lines().mapToDouble(s -> 1.5).sum();", 4.5},
		{"return 'abcd'.chars().skip(1).limit(2).sum();", int64('b' + 'c')},
		{"return Optional.of(5).stream().mapToLong(x -> x * 2).sum();", int64(10)},
		{"return OptionalInt.of(7).stream().mapToInt(x -> x + 1).sum();", int64(8)},
		{"return [1, 2, 3].stream().collect(Collectors.summarizingInt(x -> x)).getSum();", int64(6)},
		{"return [1, 2, 3, 4].stream().collect(Collectors.groupingBy(x -> x % 2 == 0)).size();", int64(2)},
		{"def sj = new StringJoiner(','); sj.setEmptyValue('EMPTY'); return sj.toString();", "EMPTY"},
		{"def c = Comparator.comparingInt(x -> x).thenComparingInt(x -> -x).thenComparingLong(x -> x).thenComparingDouble(x -> x).reversed(); return c.compare(1, 2) > 0;", true},
	}
	for _, tc := range streamOk {
		v, err := Eval(map[string]any{}, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.script, err)
		}
		if v != tc.want {
			t.Fatalf("%s = %v (%T), want %v (%T)", tc.script, v, v, tc.want, tc.want)
		}
	}

	// Stream predicate error propagation (filter / takeWhile / dropWhile)
	for _, s := range []string{
		"[1, 2].stream().filter(x -> Integer.parseInt('bad') > 0).count()",
		"[1, 2].stream().takeWhile(x -> Integer.parseInt('bad') > 0).count()",
		"[1, 2].stream().dropWhile(x -> Integer.parseInt('bad') > 0).count()",
	} {
		if _, err := Eval(map[string]any{}, s, map[string]any{}); err == nil {
			t.Fatalf("expected stream error for %s", s)
		}
	}

	// 2. expandDynamicBrackets (ctx.get(_index/_source/key), BigInteger/empty key)
	bracketSrc := map[string]any{"_index": "myidx", "_id": "doc1", "arr": []any{int64(10), int64(20)}, "k": "val"}
	if v, err := Eval(bracketSrc, "return ctx.get('_index').length() + ctx.get('_source').arr.size() + ctx.get('k').length();", map[string]any{}); err != nil || v != int64(10) {
		t.Fatalf("ctx.get dynamic brackets failed: v=%v err=%v", v, err)
	}
	if _, err := Eval(bracketSrc, "def m = ['': 1]; return m.get('') + m.get(null);", map[string]any{}); err != nil {
		t.Fatalf("empty/null get failed: %v", err)
	}
	if v, err := Eval(bracketSrc, "def m = [:]; m.put(BigInteger.valueOf(5), 'hi'); return m.get(BigInteger.valueOf(5)).toString();", map[string]any{}); err != nil || v != "hi" {
		t.Fatalf("BigInteger key bracket failed: v=%v err=%v", v, err)
	}

	// 3. resolveDocValuesSliceWithParamsRound60 branches
	fdParams := map[string]any{
		"__fielddata_tokens":        map[string][]string{"txt": {"a", "b"}},
		"__field_types":             map[string]any{"m3": "murmur3", "flat": "flattened", "ck": "constant_keyword"},
		"__constant_keyword_values": map[string]any{"ck": "cval"},
	}
	fdSrc := map[string]any{
		"_version": int64(4),
		"m3":       map[string]any{"sub": "val"},
		"flat":     map[string]any{"k": "v"},
		"location": []any{float64(10.0), float64(20.0)},
	}
	if v, err := resolveDocValuesSliceWithParamsRound60(fdSrc, fdParams, "txt"); err != nil || len(v) != 2 {
		t.Fatalf("fielddata tokens failed: v=%v err=%v", v, err)
	}
	if v, err := resolveDocValuesSliceWithParamsRound60(fdSrc, fdParams, "_version"); err != nil || len(v) != 1 || v[0] != int64(4) {
		t.Fatalf("_version doc values failed: v=%v err=%v", v, err)
	}
	if v, err := resolveDocValuesSliceWithParamsRound60(fdSrc, fdParams, "m3.sub"); err != nil || len(v) == 0 {
		t.Fatalf("murmur3 doc values failed: v=%v err=%v", v, err)
	}
	if v, err := resolveDocValuesSliceWithParamsRound60(fdSrc, fdParams, "ck"); err != nil || len(v) != 1 || v[0] != "cval" {
		t.Fatalf("constant_keyword doc values failed: v=%v err=%v", v, err)
	}
	if v, err := resolveDocValuesSliceWithParamsRound60(fdSrc, map[string]any{}, "location"); err != nil || len(v) != 1 {
		t.Fatalf("geo_point heuristic doc values failed: v=%v err=%v", v, err)
	}
}

func TestRound77Cov_ZonedDateTimeVectorsRegexAndCompileHelpers(t *testing.T) {
	t.Parallel()

	// 1. unescapeCompileStringTokenRound62 & evalCompileConstantStringTokensRound62
	if s, ok := unescapeCompileStringTokenRound62("\"\"\"\r\nhi\\n\"\"\""); !ok || !strings.HasPrefix(s, "hi") {
		t.Fatalf("unescape text block unexpected: s=%q ok=%v", s, ok)
	}
	if _, ok := unescapeCompileStringTokenRound62("bad"); ok {
		t.Fatal("expected false for unquoted literal")
	}
	toks := []compileTokRound60{
		{kind: ctkOpenDelimRound60, lit: "("},
		{kind: ctkStringRound60, lit: `'a'`},
		{kind: ctkOpRound60, lit: "+"},
		{kind: ctkStringRound60, lit: `"b"`},
		{kind: ctkCloseDelimRound60, lit: ")"},
	}
	if s, ok := evalCompileConstantStringTokensRound62(toks); !ok || s != "ab" {
		t.Fatalf("evalCompileConstantStringTokensRound62 = %q ok=%v", s, ok)
	}
	for _, bad := range [][]compileTokRound60{
		nil,
		{{kind: ctkOpenDelimRound60, lit: "("}, {kind: ctkCloseDelimRound60, lit: ")"}},
		{{kind: ctkIdentRound60, lit: "x"}},
		{{kind: ctkStringRound60, lit: "'a'"}, {kind: ctkOpRound60, lit: "-"}, {kind: ctkStringRound60, lit: "'b'"}},
		{{kind: ctkStringRound60, lit: "'a'"}, {kind: ctkOpRound60, lit: "+"}},
	} {
		if _, ok := evalCompileConstantStringTokensRound62(bad); ok {
			t.Fatalf("expected false for %#v", bad)
		}
	}

	// 2. evalZonedDateTimeMethodRound62 (plusDays/minusHours, withYear, with(TemporalAdjuster), with(ChronoField, val), withZoneSameInstant/Local)
	zdtOk := []struct {
		script string
		want   any
	}{
		{"def z = ZonedDateTime.parse('2025-01-15T10:00:00Z'); return z.plusDays(2).minusHours(1).getDayOfMonth();", int64(17)},
		{"def z = ZonedDateTime.parse('2025-01-15T10:00:00Z'); return z.withYear(2030).getYear();", int64(2030)},
		{"def z = ZonedDateTime.parse('2025-01-15T10:00:00Z'); return z.with(TemporalAdjusters.firstDayOfMonth()).getDayOfMonth();", int64(1)},
		{"def z = ZonedDateTime.parse('2025-01-15T10:00:00Z'); return z.with(DayOfWeek.MONDAY).getDayOfWeek();", int64(1)},
		{"def z = ZonedDateTime.parse('2025-01-15T10:00:00Z'); return z.with(ChronoField.YEAR, 2028).getYear();", int64(2028)},
		{"def z = ZonedDateTime.parse('2025-01-15T10:00:00Z'); return z.withZoneSameInstant('America/New_York').getHour();", int64(5)},
		{"def z = ZonedDateTime.parse('2025-01-15T10:00:00Z'); return z.withZoneSameLocal('America/New_York').getHour();", int64(10)},
	}
	for _, tc := range zdtOk {
		v, err := Eval(map[string]any{}, tc.script, map[string]any{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.script, err)
		}
		if v != tc.want {
			t.Fatalf("%s = %v (%T), want %v (%T)", tc.script, v, v, tc.want, tc.want)
		}
	}
	zdtParams := map[string]any{"__field_types": map[string]any{"dt": "date"}}
	zdtDoc := map[string]any{"dt": "2025-01-15T10:00:00Z"}
	for _, badZDT := range []string{
		"def z = doc['dt'].value; return z.plusDays('bad');",
		"def z = doc['dt'].value; return z.withYear('bad');",
		"def z = doc['dt'].value; return z.with(null);",
		"def z = doc['dt'].value; return z.with(null, 1);",
		"def z = doc['dt'].value; return z.with(ChronoField.YEAR, 'bad');",
		"def z = doc['dt'].value; return z.with('NO_SUCH_FIELD', 1);",
		"def z = doc['dt'].value; return z.withZoneSameInstant(null);",
	} {
		if _, err := Eval(zdtDoc, badZDT, zdtParams); err == nil {
			t.Fatalf("expected ZonedDateTime error for %s", badZDT)
		}
	}

	// 3. extractDocVectorRound61 & resolveDenseVectorFieldValRound61
	vecSrc := map[string]any{
		"v_hex":   "01020304",
		"v_empty": []any{},
		"v_bad":   "not_hex!",
		"v_ok":    []any{float64(1.0), float64(2.0)},
	}
	vecParams := map[string]any{
		"__vector_element_types": map[string]any{
			"v_hex":     "byte",
			"v_empty":   "float",
			"v_bad":     "byte",
			"v_missing": "float",
			"v_ok":      "float",
		},
	}
	if f32, _, _, ok, err := extractDocVectorRound61(vecSrc, vecParams, "v_hex"); err != nil || !ok || len(f32) == 0 {
		t.Fatalf("extractDocVectorRound61 hex failed: ok=%v len=%d err=%v", ok, len(f32), err)
	}
	if _, _, _, ok, err := extractDocVectorRound61(vecSrc, vecParams, "v_empty"); err != nil || ok {
		t.Fatalf("expected empty vector ok=false, got ok=%v err=%v", ok, err)
	}
	if _, _, _, _, err := extractDocVectorRound61(vecSrc, vecParams, "v_bad"); err == nil {
		t.Fatal("expected error for invalid vector")
	}
	if dv, handled, err := resolveDenseVectorFieldValRound61("v_missing", vecSrc, vecParams); err != nil || !handled || dv.Present {
		t.Fatalf("expected missing dense_vector Present=false, got %+v handled=%v err=%v", dv, handled, err)
	}
	if _, _, err := resolveDenseVectorFieldValRound61("v_bad", vecSrc, vecParams); err == nil {
		t.Fatal("expected error in resolveDenseVectorFieldValRound61 for v_bad")
	}
	if _, handled, err := resolveDenseVectorFieldValRound61("unmapped_nonvec", vecSrc, vecParams); err != nil || handled {
		t.Fatalf("expected unhandled for non-vector, got handled=%v err=%v", handled, err)
	}

	// 4. evalRegexMatchPainlessErr & setValueAtPath
	if _, err := evalRegexMatchPainlessErr(nil, "a", false, false); err == nil {
		t.Fatal("expected NPE on nil lhs regex")
	}
	if ok, err := evalRegexMatchPainlessErr("ABC", "/[a-z]+/i", true, true); err != nil || !ok {
		t.Fatalf("expected raw case-insensitive regex match, got ok=%v err=%v", ok, err)
	}
	if _, err := evalRegexMatchPainlessErr("a", "/(/", true, false); err == nil {
		t.Fatal("expected bad raw regex syntax error")
	}
	if _, err := evalRegexMatchPainlessErr("a", strings.Repeat("a", MaxRegexPatternLen+1), false, false); err == nil {
		t.Fatal("expected max regex length error")
	}
	arrRoot := map[string]any{"items": []any{nil, map[string]any{"k": 1}}}
	setValueAtPath(arrRoot, []string{"items", "0", "k"}, int64(99))
	if arrRoot["items"].([]any)[0].(map[string]any)["k"] != int64(99) {
		t.Fatalf("setValueAtPath slice nil elem failed: %v", arrRoot)
	}
	setValueAtPath(arrRoot, []string{"items", "badidx", "k"}, int64(1))
	uo := &painlessUserObject{fields: map[string]any{"x": int64(1)}}
	uoRoot := map[string]any{"obj": uo, "this": uo, "x": int64(1)}
	setValueAtPath(uoRoot, []string{"obj", "x"}, int64(42))
	setValueAtPath(uoRoot, []string{"x"}, int64(77))
	if uo.fields["x"] != int64(77) {
		t.Fatalf("expected setValueAtPath this-field update to 77, got %v", uo.fields["x"])
	}
}

func TestRound77Cov_DivideBigDecimalGrokCtorChainCondAndCoerceBigInt(t *testing.T) {
	t.Parallel()

	// 1. divideBigDecimalWithMathContextPainless edge & error paths
	bdZero := newPainlessBigDecimal(big.NewInt(0), 0)
	bdOne := newPainlessBigDecimal(big.NewInt(1), 0)
	bdBigScale := newPainlessBigDecimal(big.NewInt(1), maxBigDecimalScale)
	bdNegScale := newPainlessBigDecimal(big.NewInt(1), -maxBigDecimalScale)
	if _, err := divideBigDecimalWithMathContextPainless(bdOne, bdZero, painlessMathContext{precision: 5}); err == nil {
		t.Fatal("expected division by zero")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdOne, bdOne, painlessMathContext{precision: maxBigDecimalScale + 1}); err == nil {
		t.Fatal("expected precision exceeds max error")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdBigScale, bdNegScale, painlessMathContext{precision: 0}); err == nil {
		t.Fatal("expected prefScale exceeds bounds error")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdZero, bdNegScale, painlessMathContext{precision: 5}); err != nil {
		t.Fatalf("unexpected zero dividend divide error: %v", err)
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdBigScale, bdNegScale, painlessMathContext{precision: 5}); err == nil {
		t.Fatal("expected targetScale exceeds bounds error")
	}
	bdTen := newPainlessBigDecimal(big.NewInt(100), 1)
	bdTwo := newPainlessBigDecimal(big.NewInt(2), 0)
	if res, err := divideBigDecimalWithMathContextPainless(bdTen, bdTwo, painlessMathContext{precision: 5, roundingMode: "HALF_UP"}); err != nil || formatValueForStringPainless(res) != "5.0" {
		t.Fatalf("divide trailing zero strip unexpected: res=%v err=%v", res, err)
	}

	// 2. expandGrokPatternRecursiveRound62 (depth >32, escaped \%, unclosed %{, bad conversion type, undefined pattern)
	var caps []grokCaptureSpec
	if _, err := expandGrokPatternRecursiveRound62("p", "%{INT:n:int}", &caps, 33); err == nil {
		t.Fatal("expected grok recursion depth exceeded error")
	}
	if res, err := expandGrokPatternRecursiveRound62("p", `prefix \%{ESCAPED} %{INT:a:}`, &caps, 0); err != nil || res == "" {
		t.Fatalf("escaped grok unexpected: res=%q err=%v", res, err)
	}
	for _, badPat := range []string{
		"%{UNCLOSED",
		"%{INT:n:badconv}",
		"%{NO_SUCH_GROK_PAT_R77:x}",
	} {
		if _, err := expandGrokPatternRecursiveRound62(badPat, badPat, &caps, 0); err == nil {
			t.Fatalf("expected grok error for %q", badPat)
		}
	}

	// 3. runUserClassConstructorChainPainless (`this(...)`, `super(...)`, implicit `super()`, errors)
	ctorScript := `
		class Base {
			int b;
			Base(int v) { this.b = v; }
		}
		class Mid extends Base {
			int m;
			Mid(int x) { super(x * 2); this.m = x; }
		}
		class Leaf extends Mid {
			int l;
			Leaf() { this(5); }
			Leaf(int z) { super(z); this.l = z + 1; }
		}
		Leaf obj = new Leaf();
		return obj.b + obj.m + obj.l;
	`
	if v, err := Eval(map[string]any{}, ctorScript, map[string]any{}); err != nil || v != int64(21) {
		t.Fatalf("ctor chain script = %v err=%v, want 21", v, err)
	}
	for _, badCtor := range []string{
		"class B {\n int x;\n B(int v) { this.x = v; }\n}\nclass C extends B {\n C() { this(Integer.parseInt('bad')); }\n C(int v) { super(v); }\n}\nC obj = new C();",
		"class B {\n int x;\n B(int v) { this.x = v; }\n}\nclass C extends B {\n C() { super(Integer.parseInt('bad')); }\n}\nC obj = new C();",
		"class B {\n int x;\n B() { throw new IllegalStateException('b'); }\n}\nclass C extends B {\n C() {}\n}\nC obj = new C();",
	} {
		if _, err := Eval(map[string]any{}, badCtor, map[string]any{}); err == nil {
			t.Fatalf("expected error propagating from super/this constructor: %s", badCtor)
		}
	}

	// 4. evalConditionDepthErr (depth>64, assignment cond, ternary, elvis, bitwise boolean ops)
	if _, err := evalConditionDepthErr(nil, "true", map[string]any{}, 65); err == nil {
		t.Fatal("expected depth exceeded error")
	}
	for _, tc := range []struct {
		cond string
		want bool
	}{
		{"(x = 1) ? true : false", true},
		{"(y = null)", false},
		{"(z = 2.5)", true},
		{"(true ? false : true)", false},
		{"(null ?: true)", true},
		{"(true | false) ^ (false & true)", true},
	} {
		got, err := evalConditionDepthErr(nil, tc.cond, map[string]any{}, 0)
		if err != nil || got != tc.want {
			t.Fatalf("cond %q = %v err=%v, want %v", tc.cond, got, err, tc.want)
		}
	}
	if _, err := evalConditionDepthErr(nil, "(x = Integer.parseInt('bad'))", map[string]any{}, 0); err == nil {
		t.Fatal("expected cond assign error")
	}
	if _, err := evalConditionDepthErr(nil, "(Integer.parseInt('bad') > 0) | true", map[string]any{}, 0); err == nil {
		t.Fatal("expected cond bitwise error")
	}

	// 5. painlessValuesEqual & coerceToBigIntegerRound63 & ParseIPAddressVal
	m1 := map[string]any{"xs": []any{int64(1), BigInteger("2")}, "sub": map[string]any{"k": BigDecimal("1.50")}}
	m2 := map[string]any{"xs": []any{int64(1), int64(2)}, "sub": map[string]any{"k": BigDecimal("1.5")}}
	if !painlessValuesEqual(m1, m2) || painlessValuesEqual(m1, map[string]any{"xs": []any{int64(1)}}) {
		t.Fatal("unexpected painlessValuesEqual result on nested map/BigInt/BigDecimal")
	}
	for _, okIn := range []any{uint64(7), uint(8), uint32(9), int32(10), float64(12.9), float32(13.9), "12345"} {
		if bi, err := coerceToBigIntegerRound63(okIn, "f"); err != nil || bi == nil {
			t.Fatalf("coerceToBigIntegerRound63(%T) failed: %v", okIn, err)
		}
	}
	for _, badIn := range []any{math.NaN(), float32(math.NaN()), strings.Repeat("9", 20005)} {
		if _, err := coerceToBigIntegerRound63(badIn, "f"); err == nil {
			t.Fatalf("expected error for coerceToBigIntegerRound63(%T)", badIn)
		}
	}
	if ip, err := ParseIPAddressVal("::ffff:192.0.2.1"); err != nil || ip == nil {
		t.Fatalf("ParseIPAddressVal ipv4-mapped failed: %v", err)
	}
	if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
		t.Fatal("expected invalid IP error")
	}
}

func BigInteger(s string) *painlessBigInteger {
	v, _ := new(big.Int).SetString(s, 10)
	return newPainlessBigInteger(v)
}

func BigDecimal(s string) *painlessBigDecimal {
	bd, _ := parsePainlessBigDecimal(s)
	return bd
}

func TestRound77Cov_BigDecimalBoundsFieldValSortStrictDurationAndBrackets(t *testing.T) {
	t.Parallel()

	// 1. painlessBigDecimal.setScale & divideAndRemainder edge/error cases
	bdOne := BigDecimal("1.00")
	bdZero := BigDecimal("0")
	bdNil := &painlessBigDecimal{}
	if res, err := bdNil.setScale(2, "HALF_UP"); err != nil || res.scale != 2 {
		t.Fatalf("nil unscaled setScale failed: %v %v", res, err)
	}
	if res, err := bdOne.setScale(2, "HALF_UP"); err != nil || res.scale != 2 {
		t.Fatalf("same scale setScale failed: %v %v", res, err)
	}
	if _, err := bdOne.setScale(maxBigDecimalScale+1, "HALF_UP"); err == nil {
		t.Fatal("expected setScale out of bounds")
	}
	if _, err := bdOne.setScale(90000, "HALF_UP"); err == nil {
		t.Fatal("expected setScale bit length error")
	}
	if res, err := BigDecimal("1.2345").setScale(2, "HALF_UP"); err != nil || formatValueForStringPainless(res) != "1.23" {
		t.Fatalf("setScale shrink failed: %v %v", res, err)
	}
	if _, _, err := bdOne.divideAndRemainder(bdZero); err == nil {
		t.Fatal("expected div by zero in divideAndRemainder")
	}
	if _, _, err := BigDecimal("1e-60000").divideAndRemainder(BigDecimal("1e60000")); err == nil {
		t.Fatal("expected prefScale out of bounds in divideAndRemainder")
	}

	// 2. parseDateTimeWithFormatterStrictBudgetedR90 & parseISO8601DurationStrictPainless
	if _, ok, _ := parseDateTimeWithFormatterStrictBudgetedR90("", "2006-01-02", nil); ok {
		t.Fatal("expected false for empty date")
	}
	if _, ok, _ := parseDateTimeWithFormatterStrictBudgetedR90("2025-01-02T03:04:05", "yyyy-MM-dd'T'HH:mm:ss@@UTC", nil); !ok {
		t.Fatal("expected true with timezone formatter")
	}
	for _, badDur := range []string{"PT1TT2S", "P+-1D", "P1.5D", "PT1H2", "PT"} {
		if _, ok := parseISO8601DurationStrictPainless(badDur); ok {
			t.Fatalf("expected false duration for %q", badDur)
		}
	}
	if d, ok := parseISO8601DurationStrictPainless("P-1DT+2H"); !ok || d == 0 {
		t.Fatalf("signed ISO duration failed: d=%v ok=%v", d, ok)
	}

	// 3. coerceFieldValDefaultRound62 & FieldVal.GetDefault
	for _, fv := range []*FieldVal{
		{FieldType: "float"},
		{FieldType: "half_float"},
		{FieldType: "double"},
		{FieldType: "date"},
	} {
		_ = coerceFieldValDefaultRound62(fv, float64(1.5))
		_ = coerceFieldValDefaultRound62(fv, float32(1.5))
		_ = coerceFieldValDefaultRound62(fv, "2025-01-01T00:00:00Z")
		_ = coerceFieldValDefaultRound62(fv, nil)
	}
	root := map[string]any{"xs": []any{int64(1)}, "mp": map[string]any{"a": 1}, "nilf": nil}
	fvSlice := &FieldVal{Name: "xs", WriteMode: true, Root: root}
	if got := fvSlice.GetDefault([]any{}); len(got.([]any)) != 1 {
		t.Fatalf("GetDefault slice unexpected: %v", got)
	}
	fvMap := &FieldVal{Name: "mp", WriteMode: true, Root: root}
	if got := fvMap.GetDefault(map[string]any{}); len(got.(map[string]any)) != 1 {
		t.Fatalf("GetDefault map unexpected: %v", got)
	}
	fvNil := &FieldVal{Name: "nilf", WriteMode: true, Root: root}
	if got := fvNil.GetDefault("fb"); got != "fb" {
		t.Fatalf("GetDefault nil path unexpected: %v", got)
	}

	// 4. isBracketReceiverAt & sortPainlessSliceInPlace
	if ok, _ := isBracketReceiverAt("[0]", 0, 2); ok {
		t.Fatal("expected false at idx 0")
	}
	if ok, _ := isBracketReceiverAt("x?[0] : [1]", 2, 4); ok {
		t.Fatal("expected false for ternary ?[...] : ...")
	}
	if ok, _ := isBracketReceiverAt("x ?[0] : [1]", 3, 5); ok {
		t.Fatal("expected false for space before ?[...]")
	}
	if ok, _ := isBracketReceiverAt("return [1]", 7, 9); ok {
		t.Fatal("expected false after return")
	}
	arr := []any{int64(3), int64(1), int64(2)}
	if err := sortPainlessSliceInPlace(arr, "(a, b) -> a > b", nil, map[string]any{}, 0); err != nil {
		t.Fatalf("bool lambda sort failed: %v", err)
	}
	if err := sortPainlessSliceInPlace(arr, "(a, b) -> null", nil, map[string]any{}, 0); err != nil {
		t.Fatalf("nil lambda sort failed: %v", err)
	}
	if err := sortPainlessSliceInPlace(arr, "Collections.reverseOrder()", nil, map[string]any{}, 0); err != nil || arr[0] != int64(3) {
		t.Fatalf("reverseOrder sort failed: %v err=%v", arr, err)
	}
	if err := sortPainlessSliceInPlace(arr[:1], "", nil, map[string]any{}, 0); err != nil {
		t.Fatalf("len 1 sort failed: %v", err)
	}
}

func TestRound77Cov_Wave7HelpersExpressionsAndDissect(t *testing.T) {
	t.Parallel()

	// 1. tryBuildLambdaPredicateArgPainless & findLastTopLevelOpPainless
	if _, ok := tryBuildLambdaPredicateArgPainless("", nil); ok {
		t.Fatal("expected empty false")
	}
	if _, ok := tryBuildLambdaPredicateArgPainless("(a, b) -> a > b", nil); ok {
		t.Fatal("expected 2-arg false")
	}
	if _, ok := tryBuildLambdaPredicateArgPainless("x ->   ", nil); ok {
		t.Fatal("expected empty body false")
	}
	pred, ok := tryBuildLambdaPredicateArgPainless("String::isEmpty", map[string]any{"k": 1})
	if !ok || pred == nil {
		t.Fatal("expected method ref predicate")
	}
	if matched, err := pred.fn("", nil, nil, 0); err != nil || !matched {
		t.Fatalf("unexpected String::isEmpty result: %v %v", matched, err)
	}
	if idx, op := findLastTopLevelOpPainless("a || b |= c && d &= e ^= f >>>= g >> h << i | j & k", "|", "&", "^", ">>", "<<", ">>>"); idx < 0 || op != "&" {
		t.Fatalf("unexpected findLastTopLevelOpPainless: idx=%d op=%q", idx, op)
	}

	// 2. extractInt64BoundArgPainless & divideExactBigDecimalPainless & BigDecimal.div
	for _, arg := range []any{
		int32(3), int16(2), int8(1), uint(4), uint32(5), uint64(6),
		&painlessBigInteger{val: big.NewInt(7)},
		json.Number("8"), float64(9.0), float32(10.0),
	} {
		if _, err := extractInt64BoundArgPainless(arg); err != nil {
			t.Fatalf("unexpected extractInt64BoundArgPainless err for %T: %v", arg, err)
		}
	}
	for _, bad := range []any{
		uint(math.MaxUint64), uint64(math.MaxUint64),
		(*painlessBigInteger)(nil),
		&painlessBigInteger{val: new(big.Int).Exp(big.NewInt(2), big.NewInt(80), nil)},
		json.Number("bad"), math.NaN(), float32(math.Inf(1)), "notnum",
	} {
		if _, err := extractInt64BoundArgPainless(bad); err == nil {
			t.Fatalf("expected error for bad %T(%v)", bad, bad)
		}
	}
	bd1 := newPainlessBigDecimal(big.NewInt(1), 0)
	bd3 := newPainlessBigDecimal(big.NewInt(3), 0)
	bd8 := newPainlessBigDecimal(big.NewInt(8), 0)
	bd10 := newPainlessBigDecimal(big.NewInt(10), 0)
	bd0 := newPainlessBigDecimal(big.NewInt(0), 0)
	if _, err := divideExactBigDecimalPainless(bd1, bd0); err == nil {
		t.Fatal("expected div by 0")
	}
	if _, err := divideExactBigDecimalPainless(bd1, bd3); err == nil {
		t.Fatal("expected non-terminating decimal err")
	}
	if got, err := divideExactBigDecimalPainless(bd1, bd8); err != nil || got == nil {
		t.Fatalf("1/8 exact failed: %v", err)
	}
	if got, err := divideExactBigDecimalPainless(bd10, bd10); err != nil || got == nil {
		t.Fatalf("10/10 exact failed: %v", err)
	}
	if _, err := divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(1), math.MaxInt32), newPainlessBigDecimal(big.NewInt(1), math.MinInt32)); err == nil {
		t.Fatal("expected scale overflow")
	}
	if got, err := bd1.div(bd8, 3, "HALF_UP"); err != nil || got.scale != 3 {
		t.Fatalf("bd1.div failed: %v", err)
	}
	if got, err := newPainlessBigDecimal(big.NewInt(100), 3).div(bd8, 0, "HALF_UP"); err != nil || got.scale != 0 {
		t.Fatalf("negative shift bd.div failed: %v", err)
	}

	// 3. allocMultiDimArrayPainless & evalOptionalOrElseThrowSupplierPainless & canStartTypeDeclAtRound60
	if _, err := allocMultiDimArrayPainless(nil, false, "int", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := allocMultiDimArrayPainless([]int{-1}, false, "int", nil); err == nil {
		t.Fatal("expected NegativeArraySizeException")
	}
	if _, err := allocMultiDimArrayPainless([]int{2, 2}, false, "int", &evalBudget{}); err != nil {
		t.Fatalf("unexpected multiDim err: %v", err)
	}
	if _, err := allocMultiDimArrayPainless([]int{MaxPainlessSliceItems + 1}, false, "int", nil); err == nil {
		t.Fatal("expected max items exceeded")
	}
	if _, err := evalOptionalOrElseThrowSupplierPainless("", nil, nil, 0); err == nil {
		t.Fatal("expected empty optional err")
	}
	if _, err := evalOptionalOrElseThrowSupplierPainless("java.lang.IllegalStateException::new", nil, nil, 0); err == nil {
		t.Fatal("expected method ref exception")
	}
	if _, err := evalOptionalOrElseThrowSupplierPainless("() -> { throw new IllegalArgumentException(\"boom\"); }", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected new IllegalArgumentException")
	}
	if _, err := evalOptionalOrElseThrowSupplierPainless("() -> { return ['__exc_type': 'CustomEx', 'message': 'm']; }", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected map exc exception")
	}
	if !canStartTypeDeclAtRound60([]compileTokRound60{{lit: "catch"}, {lit: "("}, {lit: "ExA"}, {lit: "|"}, {lit: "ExB"}}, 4) {
		t.Fatal("expected true for multi-catch")
	}
	if canStartTypeDeclAtRound60([]compileTokRound60{{lit: "x"}, {lit: "|"}, {lit: "y"}}, 2) {
		t.Fatal("expected false for bitwise or")
	}

	// 4. evalRandomScoreRound60 & evalVectorSimilarityRound60 & resolveFieldValRound60 & execRound60StatementCall
	if sc, err := evalRandomScoreRound60(42, "_seq_no", true, map[string]any{"_id": "doc1"}, nil); err != nil || sc < 0 || sc >= 1 {
		t.Fatalf("unexpected randomScore: %v %v", sc, err)
	}
	if _, err := evalRandomScoreRound60(42, "", true, nil, nil); err == nil {
		t.Fatal("expected empty field err")
	}
	if sc, err := evalRandomScoreRound60(42, "", false, nil, map[string]any{"_ctx_id": "c1"}); err != nil || sc < 0 || sc >= 1 {
		t.Fatalf("unexpected params ctx_id randomScore: %v %v", sc, err)
	}
	if sc, err := evalRandomScoreRound60(42, "", false, map[string]any{"a": 1}, nil); err != nil || sc < 0 || sc >= 1 {
		t.Fatalf("unexpected fallback marshal randomScore: %v %v", sc, err)
	}
	dvByte := &DenseVectorVal{ElemType: "byte", Bytes: []int8{1, 2}, Floats: []float32{1, 2}}
	dvByte2 := &DenseVectorVal{ElemType: "byte", Bytes: []int8{1, 2}, Floats: []float32{1, 2}}
	if sim, err := evalVectorSimilarityRound60("dotProduct", dvByte, dvByte2, nil, nil); err != nil || sim == 0 {
		t.Fatalf("unexpected byte dotProduct: %v err=%v", sim, err)
	}
	if _, err := evalVectorSimilarityRound60("cosine", []float64{1, 2}, []float64{1}, nil, nil); err == nil {
		t.Fatal("expected dimension mismatch error")
	}
	if fv, err := resolveFieldValRound60("_version", map[string]any{"__meta_version": int64(3)}, nil); err != nil || len(fv.Values) != 1 {
		t.Fatalf("resolve _version failed: %v %v", fv, err)
	}
	if fv, err := resolveFieldValRound60("m3.hash", map[string]any{"m3": "abc", "__field_types": map[string]any{"m3.hash": "murmur3"}}, nil); err != nil || len(fv.Values) == 0 {
		t.Fatalf("resolve murmur3 parent failed: %v %v", fv, err)
	}
	if fv, err := resolveFieldValRound60("raw_binary", map[string]any{"raw_binary": "YWJj"}, nil); err != nil || len(fv.Values) == 0 {
		t.Fatalf("resolve binary implicit failed: %v %v", fv, err)
	}
	stParams := map[string]any{
		"f":    &FieldVal{Name: "a", WriteMode: true, Root: map[string]any{}},
		"fNil": (*FieldVal)(nil),
	}
	if handled, err := execRound60StatementCall(map[string]any{"_source": map[string]any{}}, "field('a').set('b')", stParams); err != nil || !handled {
		t.Fatalf("field('a').set('b') failed: handled=%v err=%v", handled, err)
	}
	if _, err := execRound60StatementCall(nil, "fNil?.set('c')", stParams); err != nil {
		t.Fatalf("fNil?.set('c') failed: err=%v", err)
	}
	if _, err := execRound60StatementCall(nil, "f.set('c')", stParams); err != nil {
		t.Fatalf("f.set('c') failed: err=%v", err)
	}

	// 5. evalWithChronoFieldPainless (Year, MonthDay, OffsetTime, ZonedDateTime ERA/YEAR_OF_ERA)
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2024}, "ERA", 0); err != nil {
		t.Fatalf("Year.with(ERA, 0) failed: %v", err)
	}
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2024}, "BAD", 0); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException")
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 2, day: 10}, "DAY_OF_MONTH", 29); err != nil {
		t.Fatalf("MonthDay leap day failed: %v", err)
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 2, day: 10}, "DAY_OF_MONTH", 30); err == nil {
		t.Fatal("expected Invalid DayOfMonth 30 in Feb")
	}
	if _, err := evalWithChronoFieldPainless("2024-01-15T10:00:00Z[America/New_York]", "OFFSET_SECONDS", -18000); err != nil {
		t.Fatalf("named region OFFSET_SECONDS failed: %v", err)
	}
	if _, err := evalWithChronoFieldPainless("2024-01-15T10:00:00Z", "ERA", 0); err != nil {
		t.Fatalf("date ERA 0 failed: %v", err)
	}
	if _, err := evalWithChronoFieldPainless("2024-01-15T10:00:00Z", "PROLEPTIC_MONTH", 24289); err != nil {
		t.Fatalf("PROLEPTIC_MONTH failed: %v", err)
	}

	// 6. DissectExtractor.Extract, switch expr, try/catch, resolveMutableReceiverPainless, stream forEach
	dSkip := &DissectExtractor{prefixDelim: "pre:", fields: nil}
	if dSkip.Extract("pre:") == nil || dSkip.Extract("other") != nil {
		t.Fatal("unexpected empty fields DissectExtractor")
	}
	dOrd := &DissectExtractor{
		fields: []dissectFieldSpec{
			{kind: dissectFieldSkip, delimAfter: " "},
			{kind: dissectFieldSaveKey, name: "dynk", delimAfter: "="},
			{kind: dissectFieldUseKey, name: "dynk", delimAfter: ","},
			{kind: dissectFieldAppend, name: "out", hasOrder: true, order: 2, joinSep: "-", delimAfter: ","},
			{kind: dissectFieldAppend, name: "out", hasOrder: true, order: 1, joinSep: "-", delimAfter: "!", rightPad: true},
			{kind: dissectFieldNormal, name: "tail", delimAfter: ""},
		},
	}
	resD := dOrd.Extract("skip key1=val1,b,a!!end")
	if resD == nil || resD["key1"] != "val1" || resD["out"] != "a-b" || resD["tail"] != "end" {
		t.Fatalf("unexpected dissect extract: %+v", resD)
	}

	// switch expression & restoreSwitchScopeRound59 via Eval
	swScript := `
		int y = 0;
		def out = switch (params.k) {
			case 1 -> { int loc = 9; yield loc + 1; }
			case 2: y = 20; break;
			default -> 99;
		};
		return out + y;
	`
	if got, err := Eval(nil, swScript, map[string]any{"k": 1}); err != nil {
		t.Fatalf("switch expr arrow block failed: %v", err)
	} else if got != int64(10) {
		t.Fatalf("expected 10, got %v", got)
	}
	if got, err := Eval(nil, swScript, map[string]any{"k": 2}); err != nil || (got != float64(20) && got != int64(20)) {
		t.Fatalf("switch expr fallthrough failed: %v (%T) err=%v", got, got, err)
	}

	// try/catch shadowing var + finally
	tryScript := `
		String e = 'outer';
		try { throw new IllegalArgumentException('oops'); }
		catch (IllegalArgumentException e) { e.getMessage(); }
		finally { e = e + '_fin'; }
		return e;
	`
	if got, err := Eval(nil, tryScript, map[string]any{}); err != nil || got != "outer_fin" {
		t.Fatalf("try/catch/finally failed: %v err=%v", got, err)
	}

	// resolveMutableReceiverPainless + execStreamIterForEachRound59
	mutScript := `
		ctx._source.m = ['k': 10];
		ctx._source.m.get('k');
		List xs = [1, 2, 3];
		int sum = 0;
		xs.stream().forEach(x -> { if (x == 2) return; sum += x; });
		return sum;
	`
	sm := map[string]any{"_source": map[string]any{}}
	if got, err := Eval(sm, mutScript, map[string]any{}); err != nil || got != int64(4) {
		t.Fatalf("stream forEach return continue failed: %v err=%v", got, err)
	}
	if _, _, err := resolveMutableReceiverPainless(sm, "ctx._source.m.get('k')", map[string]any{}, 0); err != nil {
		t.Fatalf("resolveMutableReceiverPainless err: %v", err)
	}
}

func TestRound77Cov_Wave8BigDecVectorSliceSubstrAndValidateUBQ(t *testing.T) {
	t.Parallel()

	// 1. ParseIPAddressVal
	for _, s := range []string{"192.168.1.1", "2001:db8::1", "10.0.0.1/24", "::ffff:192.0.2.1", "invalid_ip", ""} {
		_, _ = ParseIPAddressVal(s)
	}

	// 2. toBigIntChecked, bigIntExact, setScale, alignBigDecimalsPainlessChecked, divideAndRemainder
	bdScaleNeg := newPainlessBigDecimal(big.NewInt(5), -2)
	if bi, err := bdScaleNeg.toBigIntChecked(); err != nil || bi.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("expected 500, got %v err=%v", bi, err)
	}
	if bi, err := bdScaleNeg.bigIntExact(); err != nil || bi.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("expected exact 500, got %v err=%v", bi, err)
	}
	if _, err := newPainlessBigDecimal(big.NewInt(123), 2).bigIntExact(); err == nil {
		t.Fatal("expected Rounding necessary err")
	}
	bdBig := newPainlessBigDecimal(big.NewInt(1), -10000)
	_, _ = bdBig.toBigIntChecked()
	_, _ = bdBig.bigIntExact()
	_, _ = bdScaleNeg.setScale(2, "HALF_UP")
	_, _ = newPainlessBigDecimal(big.NewInt(1234), 2).setScale(-1, "HALF_UP")
	_, _, _, _ = alignBigDecimalsPainlessChecked(newPainlessBigDecimal(big.NewInt(5), 1), newPainlessBigDecimal(big.NewInt(5), 3))
	_, _, _, _ = alignBigDecimalsPainlessChecked(newPainlessBigDecimal(big.NewInt(5), 3), newPainlessBigDecimal(big.NewInt(5), 1))
	_, _, _, _ = alignBigDecimalsPainlessChecked(newPainlessBigDecimal(big.NewInt(5), 10000), newPainlessBigDecimal(big.NewInt(5), 0))
	_, _, _, _ = alignBigDecimalsPainlessChecked(newPainlessBigDecimal(big.NewInt(5), 0), newPainlessBigDecimal(big.NewInt(5), 10000))
	if q, r, err := newPainlessBigDecimal(big.NewInt(7), 0).divideAndRemainder(newPainlessBigDecimal(big.NewInt(2), 0)); err != nil || q == nil || r == nil {
		t.Fatalf("divideAndRemainder err=%v", err)
	}
	if _, _, err := newPainlessBigDecimal(big.NewInt(7), 0).divideAndRemainder(newPainlessBigDecimal(big.NewInt(0), 0)); err == nil {
		t.Fatal("expected divideAndRemainder div by 0")
	}

	// 3. coerceOptionalPrimitivePainless, isIntegerValuePainless, evalBuiltinDateParseRound62
	for _, kind := range []string{"OptionalInt", "OptionalLong", "OptionalDouble", "Optional"} {
		_, _ = coerceOptionalPrimitivePainless(kind, float64(4.5))
		_, _ = coerceOptionalPrimitivePainless(kind, "notnum")
	}
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", &painlessOptional{present: false})
	for _, iv := range []any{
		int(1), int8(2), int16(3), int32(4), int64(5),
		uint(6), uint(math.MaxUint64), uint8(7), uint16(8), uint32(9), uint64(10), uint64(math.MaxUint64),
		json.Number("11"), json.Number("1.5"),
		&painlessBigInteger{val: big.NewInt(12)}, &painlessBigInteger{val: new(big.Int).Exp(big.NewInt(2), big.NewInt(70), nil)},
		big.NewInt(13), new(big.Int).Exp(big.NewInt(2), big.NewInt(70), nil), "str",
	} {
		_, _ = isIntegerValuePainless(iv)
	}
	for _, arg := range [][]any{
		{},
		{nil},
		{int64(100)},
		{float32(101.0)},
		{float64(102.0)},
		{&InstantVal{Time: time.Unix(1, 0)}},
		{"bad-date-r77"},
		{map[string]any{"x": 1}},
	} {
		_, _ = evalBuiltinDateParseRound62(arg, map[string]any{}, map[string]any{"__runtime_date_format": "yyyy-MM-dd"})
	}

	// 4. evalArrayBraceInitializerPainless, evalListSubListRound58, evalStringSubstringRound58, applyJavaMatcherReplacement
	if got, err := evalArrayBraceInitializerPainless(nil, "notbraces", "int", 1, map[string]any{}, 0); err != nil || len(got) != 0 {
		t.Fatalf("unexpected non-brace slice: %v %v", got, err)
	}
	if got, err := evalArrayBraceInitializerPainless(nil, "{1, 2,}", "int", 1, map[string]any{}, 0); err != nil || len(got) != 2 {
		t.Fatalf("unexpected trailing comma int slice: %v %v", got, err)
	}
	if got, err := evalArrayBraceInitializerPainless(nil, "{{1.5, 2.5}}", "double", 2, map[string]any{}, 0); err != nil || len(got) != 1 {
		t.Fatalf("unexpected 2D double slice: %v %v", got, err)
	}
	tv := []any{int64(1), int64(2), int64(3)}
	_, _ = evalListSubListRound58(tv, []string{"1.0", "2.0"}, nil, map[string]any{}, 0)
	_, _ = evalListSubListRound58(tv, []string{"2", "1"}, nil, map[string]any{}, 0)
	_, _ = evalListSubListRound58(tv, []string{"0", "9"}, nil, map[string]any{}, 0)
	_, _ = evalListSubListRound58(tv, []string{"'x'", "'y'"}, nil, map[string]any{}, 0)
	if sub, err := evalStringSubstringRound58("abcdef", []string{"1.0", "4.0"}, nil, map[string]any{}, 0); err != nil || sub != "bcd" {
		t.Fatalf("unexpected substring float bounds: %v err=%v", sub, err)
	}
	_, _ = evalStringSubstringRound58("abc", []string{"2", "1"}, nil, map[string]any{}, 0)
	_, _ = evalStringSubstringRound58("abc", []string{"9"}, nil, map[string]any{}, 0)
	reRep := regexp.MustCompile(`([a-z]+)`)
	if got, err := applyJavaMatcherReplacementBudgeted(nil, "hi", "x", true, nil); err != nil || got != "hi" {
		t.Fatalf("nil regexp failed: %v %v", got, err)
	}
	if got, err := applyJavaMatcherReplacementBudgeted(reRep, "123", "x", true, nil); err != nil || got != "123" {
		t.Fatalf("no-match firstOnly failed: %v %v", got, err)
	}
	if got, err := applyJavaMatcherReplacementBudgeted(reRep, "123", "x", false, nil); err != nil || got != "123" {
		t.Fatalf("no-match replaceAll failed: %v %v", got, err)
	}
	if _, err := applyJavaMatcherReplacementBudgeted(reRep, "abc", "$99", true, nil); err == nil {
		t.Fatal("expected invalid group ref error")
	}

	// 5. extractDocVectorRound61, resolveDenseVectorFieldValRound61, ValidateUBQAndUpdateCtx
	smVec := map[string]any{
		"vec":                    []any{1.0, 2.0},
		"__vector_element_types": map[string]any{"vec": "float"},
	}
	if f32, _, et, present, err := extractDocVectorRound61(smVec, map[string]any{}, "vec"); err != nil || !present || et != "float" || len(f32) != 2 {
		t.Fatalf("unexpected extractDocVectorRound61: %v %q %v %v", f32, et, present, err)
	}
	_, _, _, _, _ = extractDocVectorRound61(nil, nil, "missing")
	if dv, ok, err := resolveDenseVectorFieldValRound61("vec", smVec, map[string]any{}); err != nil || !ok || dv == nil {
		t.Fatalf("resolveDenseVectorFieldValRound61 failed: ok=%v dv=%v err=%v", ok, dv, err)
	}
	_, _, _ = resolveDenseVectorFieldValRound61("vec_b", map[string]any{"vec_b": []any{int64(1)}, "__field_types": map[string]string{"vec_b": "dense_vector"}, "__vector_element_types": map[string]string{"vec_b": "byte"}}, map[string]any{})
	if _, _, err := resolveDenseVectorFieldValRound61("vec", nil, map[string]any{"__strict_doc_fields": map[string]bool{"other": true}, "__vector_element_types": map[string]any{"vec": "float"}}); err == nil {
		t.Fatal("expected strict doc mapping err")
	}
	_ = ValidateUBQAndUpdateCtx(nil, "1", true, true, false)
	_ = ValidateUBQAndUpdateCtx(map[string]any{"bad_key": 1}, "1", true, true, false)
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_id": "2"}, "1", true, false, false)
	_ = ValidateUBQAndUpdateCtx(map[string]any{"op": "badop"}, "1", true, true, false)
	_ = ValidateUBQAndUpdateCtx(map[string]any{"op": "badop"}, "1", false, false, false)
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(5)}, "1", false, true, true)
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_source": map[string]any{"a": 1}}, "1", false, true, false)
}

func TestRound77Cov_Wave9EvalAssignStreamsAndReceivers(t *testing.T) {
	t.Parallel()

	// 1. Eval metadata sync, emit multiple, lastStmt return/condition/aggState
	smMeta := map[string]any{"_source": map[string]any{}}
	pMeta := map[string]any{"_ctx_op": "index"}
	if got, err := Eval(smMeta, "ctx._index = 'idx'; ctx._routing = 'r1'; ctx._version = 3; return 7;", pMeta); err != nil || got != int64(7) {
		t.Fatalf("Eval meta failed: got=%v err=%v", got, err)
	}
	if pMeta["_ctx_index"] != "idx" || pMeta["_ctx_routing"] != "r1" || pMeta["_ctx_version"] != int64(3) {
		t.Fatalf("expected synced metadata: %+v", pMeta)
	}
	if got, err := Eval(nil, "emit(1); emit(2);", map[string]any{"__emit_context": "composite"}); err != nil {
		t.Fatalf("multi emit failed: %v got=%v", err, got)
	}
	if got, err := Eval(nil, "def s = 'hello'; s.startsWith('he')", map[string]any{}); err != nil || got != true {
		t.Fatalf("lastStmt bool cond failed: %v err=%v", got, err)
	}
	if got, err := Eval(nil, "def state = [:]; state.a = 1;", map[string]any{}); err != nil {
		t.Fatalf("lastStmt state assign failed: %v err=%v", err, got)
	}

	// 2. evalAssignExprRound59Painless branches (ctx.op +=, params._source.x, _source.x, ctx._source =, doc.*, ctx._id error, super.f +=, user object prop assign)
	pAssign := map[string]any{}
	smAssign := map[string]any{"a": int64(1)}
	if _, err := evalAssignExprRound59Painless(smAssign, "ctx.op", "+=", "'_x'", map[string]any{"_ctx_op": "index"}, 0); err != nil {
		t.Fatalf("ctx.op += failed: %v", err)
	}
	if v, err := evalAssignExprRound59Painless(smAssign, "params._source.a", "=", "9", pAssign, 0); err != nil || v != int64(9) {
		t.Fatalf("params._source.a assign failed: %v err=%v", v, err)
	}
	if v, err := evalAssignExprRound59Painless(smAssign, "_source.a", "+=", "1", pAssign, 0); err != nil || v != int64(10) {
		t.Fatalf("_source.a += failed: %v err=%v", v, err)
	}
	if _, err := evalAssignExprRound59Painless(smAssign, "ctx._source", "=", "['k': 1]", pAssign, 0); err != nil {
		t.Fatalf("ctx._source = failed: %v", err)
	}
	if _, err := evalAssignExprRound59Painless(smAssign, "doc.f", "=", "1", pAssign, 0); err == nil {
		t.Fatal("expected doc.f read-only error")
	}
	if _, err := evalAssignExprRound59Painless(smAssign, "ctx._id", "=", "'x'", map[string]any{"__readonly_ctx_meta": true}, 0); err == nil {
		t.Fatal("expected ctx._id readonly error")
	}
	clsScript := `
		class Base77 {
			int f = 3;
		}
		class Sub77 extends Base77 {
			int inc() {
				def r = (super.f += 4);
				return r;
			}
		}
		return new Sub77().inc();
	`
	if got, err := Eval(nil, clsScript, map[string]any{}); err != nil || got != int64(7) {
		t.Fatalf("super.f += failed: %v err=%v", got, err)
	}

	// 3. evalRound60ReceiverMethod (VersionVal, ByteBufferVal, BytesRefVal, geo_point slice)
	v1 := NewVersionVal("1.2.3")
	v2 := NewVersionVal("2.0.0")
	pRec := map[string]any{
		"v1":  v1,
		"v2":  v2,
		"bb":  newByteBufferValRound60([]byte{65, 66}),
		"br":  newBytesRefValRound60([]byte{10, 20}),
		"gps": []any{map[string]any{"lat": 40.0, "lon": -70.0}},
		"emp": []any{},
	}
	if res, ok, err := evalRound60ReceiverMethod(v1, "compareTo", "v2", nil, pRec, 0); !ok || err != nil || res != int64(-1) {
		t.Fatalf("Version.compareTo failed: res=%v ok=%v err=%v", res, ok, err)
	}
	if _, ok, err := evalRound60ReceiverMethod(v1, "compareTo", "null", nil, pRec, 0); !ok || err == nil {
		t.Fatal("expected Version.compareTo(null) error")
	}
	if res, ok, err := evalRound60ReceiverMethod(v1, "equals", "v1", nil, pRec, 0); !ok || err != nil || res != true {
		t.Fatalf("Version.equals failed: %v %v %v", res, ok, err)
	}
	if res, ok, err := evalRound60ReceiverMethod(v1, "toString", "", nil, pRec, 0); !ok || err != nil || res != "1.2.3" {
		t.Fatalf("Version.toString failed: %v %v %v", res, ok, err)
	}
	_, _, _ = evalRound60ReceiverMethod(pRec["bb"], "get", "", nil, pRec, 0)
	_, _, _ = evalRound60ReceiverMethod(pRec["bb"], "get", "0", nil, pRec, 0)
	if b, ok, err := evalRound60ReceiverMethod(pRec["br"], "get", "0", nil, pRec, 0); !ok || err != nil || b != int64(10) {
		t.Fatalf("BytesRef.get(0) failed: %v %v %v", b, ok, err)
	}
	if _, ok, err := evalRound60ReceiverMethod(pRec["br"], "get", "-1", nil, pRec, 0); !ok || err == nil {
		t.Fatal("expected BytesRef.get(-1) IndexOutOfBoundsException")
	}
	if _, ok, err := evalRound60ReceiverMethod(pRec["emp"], "arcDistance", "40.0, -70.0", nil, pRec, 0); !ok || err == nil {
		t.Fatal("expected empty geo_point slice error")
	}
	if _, ok, err := evalRound60ReceiverMethod(pRec["gps"], "arcDistance", "41.0, -71.0", nil, pRec, 0); !ok || err != nil {
		t.Fatalf("geo_point slice arcDistance failed: ok=%v err=%v", ok, err)
	}

	// 4. evalStreamPipelinePainless & applyLazyStreamIntermediateRound59 (summaryStatistics, flatMapToInt/Double, peek, isPresent/isEmpty)
	streamScript := `
		List xs = [[1, 2], [3]];
		def st = xs.stream().flatMapToInt(a -> a).peek(x -> x).summaryStatistics();
		def b1 = xs.stream().flatMapToDouble(a -> a).findFirst().isPresent();
		def b2 = [].stream().findFirst().isEmpty();
		return [st.getSum(), b1, b2];
	`
	if got, err := Eval(nil, streamScript, map[string]any{}); err != nil {
		t.Fatalf("stream pipeline Wave9 failed: %v", err)
	} else if s, ok := got.([]any); !ok || len(s) != 3 || s[1] != true || s[2] != true {
		t.Fatalf("unexpected stream pipeline Wave9 result: %v", got)
	}
}

func TestRound77Cov_Wave10MutableArrTemporalStreamsAndForLoops(t *testing.T) {
	t.Parallel()

	// 1. eval.go:7377-7396, 7528-7564, 7809-7840 (resolveMutableReceiverPainless .set(i,v), .add(v), .add(i,v), .addAll(i,list), .remove(i))
	mutArrScript := `
		ctx._source.box.get('arr').set(0, 99);
		ctx._source.box.get('arr').add(10);
		ctx._source.box.get('arr').add(0, 5);
		ctx._source.box.get('arr').addAll(0, [1, 2]);
		ctx._source.box.get('arr').remove(0);
		ctx._source.box.get('sub').remove('k');
		return ctx._source.box.get('arr').size();
	`
	smArr := map[string]any{
		"_source": map[string]any{
			"box": map[string]any{
				"arr": []any{int64(7)},
				"sub": map[string]any{"k": 1},
			},
		},
	}
	if got, err := Eval(smArr, mutArrScript, map[string]any{}); err != nil || got == nil {
		t.Fatalf("mutArrScript failed: got=%v err=%v", got, err)
	}

	// 2. eval.go:10000-10035 (DayOfWeek/Month string plus/minus & Period.plus invalid)
	if v, err := evalRHSExprDepth(nil, "d.plus(2)", map[string]any{"d": "MONDAY"}, 0); err != nil || v == nil {
		t.Fatalf("d.plus(2) failed: v=%v err=%v", v, err)
	}
	if v, err := evalRHSExprDepth(nil, "d.minus(2)", map[string]any{"d": "MONDAY"}, 0); err != nil || v == nil {
		t.Fatalf("d.minus(2) failed: v=%v err=%v", v, err)
	}
	if v, err := evalRHSExprDepth(nil, "m.plus(13)", map[string]any{"m": "JANUARY"}, 0); err != nil || v == nil {
		t.Fatalf("m.plus(13) failed: v=%v err=%v", v, err)
	}
	if v, err := evalRHSExprDepth(nil, "m.minus(1)", map[string]any{"m": "JANUARY"}, 0); err != nil || v == nil {
		t.Fatalf("m.minus(1) failed: v=%v err=%v", v, err)
	}
	p1 := painlessPeriod{years: 1, months: 2, days: 3}
	if v, err := evalRHSExprDepth(nil, "p.plus('bad')", map[string]any{"p": p1}, 0); err != nil || v != p1 {
		t.Fatalf("Period.plus('bad') failed: v=%v err=%v", v, err)
	}

	// 3. eval.go:9569-9595 (.get(IsoFields...) + .get(NANO_OF_DAY) UnsupportedTemporalTypeException + DateTimeException)
	zdt, _ := parseZonedDateTimeValRound60("2025-03-15T10:00:00Z", false)
	pTemp := map[string]any{"z": zdt, "sz": "2025-03-15T10:00:00Z"}
	if q, err := evalRHSExprDepth(nil, "z.get('IsoFields.QUARTER_OF_YEAR')", pTemp, 0); err != nil || q == nil {
		t.Fatalf("z.get IsoFields failed: q=%v err=%v", q, err)
	}
	if q, err := evalRHSExprDepth(nil, "sz.get('IsoFields.QUARTER_OF_YEAR')", pTemp, 0); err != nil || q == nil {
		t.Fatalf("sz.get IsoFields failed: q=%v err=%v", q, err)
	}
	if _, err := evalRHSExprDepth(nil, "z.get(ChronoField.NANO_OF_DAY)", pTemp, 0); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for NANO_OF_DAY in .get()")
	}

	// 4. eval.go:6012-6038 (.stream() on BitSet, present/empty Optional, scalar + .toArray() + .isPresent())
	bs := newPainlessBitSet()
	if err := bs.setBit(2, true); err != nil {
		t.Fatalf("setBit failed: %v", err)
	}
	pSt := map[string]any{
		"bs":   bs,
		"optP": &painlessOptional{kind: "Optional", present: true, val: int64(5)},
		"optE": &painlessOptional{kind: "Optional", present: false},
		"sc":   int64(9),
	}
	if got, err := evalRHSExprDepth(nil, "bs.stream().toArray()", pSt, 0); err != nil || len(got.([]any)) != 1 {
		t.Fatalf("bs.stream().toArray() failed: %v err=%v", got, err)
	}
	if got, err := evalRHSExprDepth(nil, "optP.stream()", pSt, 0); err != nil || len(got.([]any)) != 1 {
		t.Fatalf("optP.stream() failed: %v err=%v", got, err)
	}
	if got, err := evalRHSExprDepth(nil, "optE.stream()", pSt, 0); err != nil || len(got.([]any)) != 0 {
		t.Fatalf("optE.stream() failed: %v err=%v", got, err)
	}
	if got, err := evalRHSExprDepth(nil, "sc.stream()", pSt, 0); err != nil || len(got.([]any)) != 1 {
		t.Fatalf("sc.stream() failed: %v err=%v", got, err)
	}
	if got, err := evalRHSExprDepth(nil, "optP.isPresent()", pSt, 0); err != nil || got != true {
		t.Fatalf("optP.isPresent() failed: %v err=%v", got, err)
	}

	// 5. eval_stmt.go:875-888 (for-loop multi-init + null var decl)
	forScript := `
		int sum = 0;
		for (int a = 1, b = 2; a < 3; a++) {
			for (def c; false; ) { sum += 100; }
			sum += a + b;
		}
		return sum;
	`
	if got, err := Eval(nil, forScript, map[string]any{}); err != nil || got != int64(7) {
		t.Fatalf("for-loop multi/null decl failed: got=%v err=%v", got, err)
	}
}

func TestRound77Cov_Wave11GrokTemporalRangeIfLambdaAndLoopScope(t *testing.T) {
	t.Parallel()

	// 1. validateGrokAndDissectCallsRound62
	toksFn, _ := lexPainlessCompileRound60("def grok(String p) { return p; } grok('%{INT:x}');")
	if err := validateGrokAndDissectCallsRound62("def grok(String p) { return p; } grok('%{INT:x}');", toksFn, map[string]bool{"grok/1": true}); err != nil {
		t.Fatalf("unexpected userFunc grok error: %v", err)
	}
	for _, badSrc := range []string{
		"grok('a', 'b')",
		"grok(x)",
		"dissect(x)",
	} {
		toksBad, _ := lexPainlessCompileRound60(badSrc)
		if err := validateGrokAndDissectCallsRound62(badSrc, toksBad, nil); err == nil {
			t.Fatalf("expected validation error for %q", badSrc)
		}
	}
	toksSkip, _ := lexPainlessCompileRound60("x.grok(); grok;")
	_ = validateGrokAndDissectCallsRound62("x.grok(); grok;", toksSkip, nil)

	// 2. evalTemporalRangePainless
	_, _ = evalTemporalRangePainless(painlessMonthDay{month: 2, day: 1}, painlessChronoField("DAY_OF_MONTH"))
	_, _ = evalTemporalRangePainless(painlessMonthDay{month: 4, day: 1}, painlessChronoField("DAY_OF_MONTH"))
	_, _ = evalTemporalRangePainless("2024-02-10T00:00:00Z", painlessChronoField("DAY_OF_MONTH"))
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless("2024-02-10T00:00:00Z", painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless("2023-02-10T00:00:00Z", painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless("2023-02-10T00:00:00Z", painlessChronoField("ALIGNED_WEEK_OF_MONTH"))
	_, _ = evalTemporalRangePainless("2023-03-10T00:00:00Z", painlessChronoField("ALIGNED_WEEK_OF_MONTH"))
	if _, err := evalTemporalRangePainless(painlessYear{year: 2023}, painlessChronoField("HOUR_OF_DAY")); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException")
	}

	// 3. evalPainlessLambdaBody & syncLoopScopeBack & parseIfBlocks
	if v, err := evalPainlessLambdaBody("{ int a = 2; a + 3; }", nil, map[string]any{}, 0); err != nil || v != int64(5) {
		t.Fatalf("lambda block implicit return failed: %v %v", v, err)
	}
	if v, err := evalPainlessLambdaBody("return 9;", nil, map[string]any{}, 0); err != nil || v != int64(9) {
		t.Fatalf("lambda expr return prefix failed: %v %v", v, err)
	}
	pScope := map[string]any{"x": int64(1), "__alias_x": "a", "__var_type_x": "int", "__user_var_class_x": "C", "del": 1, "__alias_del": "a", "__var_type_del": "int", "__user_var_class_del": "C"}
	preK := map[string]bool{"x": true, "__alias_x": true, "__var_type_x": true, "__user_var_class_x": true, "del": true, "__alias_del": true, "__var_type_del": true, "__user_var_class_del": true}
	lpScope := map[string]any{"x": int64(2), "__alias_x": "a2", "__var_type_x": "long", "__user_var_class_x": "C2", "__loop_declared": map[string]bool{}}
	syncLoopScopeBack(pScope, lpScope, preK, map[string]bool{}, map[string]bool{})
	if _, still := pScope["del"]; still {
		t.Fatal("expected deleted var removed by syncLoopScopeBack")
	}

	if _, _, _, ok := parseIfBlocks("if x > 0 { }"); ok {
		t.Fatal("expected false for missing parens")
	}
	if _, _, _, ok := parseIfBlocks("if (x > 0) { x = 1;"); ok {
		t.Fatal("expected false for unclosed brace")
	}
	if c, th, el, ok := parseIfBlocks("if (x > 0) f(1, (2)); else { a = 3; }"); !ok || c == "" || th == "" || el == "" {
		t.Fatalf("unexpected parseIfBlocks braceless+else: c=%q th=%q el=%q ok=%v", c, th, el, ok)
	}
}

func TestRound77Cov_Wave12LowPctPainlessHelpersAndGuards(t *testing.T) {
	t.Parallel()

	// 1. shouldPropagateReceiverEvalErrorRound57, evalSigmoidRound60, isBinaryOnlyOpRound60, DenseVectorFieldVal.String
	if shouldPropagateReceiverEvalErrorRound57(nil) {
		t.Fatal("expected false for nil err")
	}
	if !shouldPropagateReceiverEvalErrorRound57(errPainlessReturn) || !shouldPropagateReceiverEvalErrorRound57(&painlessExceptionError{exType: "Ex", message: "m"}) {
		t.Fatal("expected true for abrupt/exception error")
	}
	if _, err := evalSigmoidRound60(1.0, 0, 1.0); err == nil {
		t.Fatal("expected k<=0 err")
	}
	if _, err := evalSigmoidRound60(1.0, 1.0, 0); err == nil {
		t.Fatal("expected a<=0 err")
	}
	if _, err := evalSigmoidRound60(-1.0, 1.0, 1.0); err == nil {
		t.Fatal("expected val<0 err")
	}
	if sc, err := evalSigmoidRound60(2.0, 1.0, 2.0); err != nil || sc <= 0 {
		t.Fatalf("unexpected evalSigmoidRound60: %v %v", sc, err)
	}
	if !isBinaryOnlyOpRound60("==") || isBinaryOnlyOpRound60("+") {
		t.Fatal("unexpected isBinaryOnlyOpRound60")
	}
	if (&DenseVectorFieldVal{}).String() != "[]" || (&DenseVectorFieldVal{Present: true, Vec: &DenseVectorVal{ElemType: "float", Floats: []float32{1}}}).String() == "[]" {
		t.Fatal("unexpected DenseVectorFieldVal.String")
	}

	// 2. ParseIPAddressVal fallback + IPv4/IPv6 + errors
	for _, raw := range []string{"127.0.0.1", "::1", "::ffff:192.0.2.1", "0001:0db8::1", "bad-ip"} {
		_, _ = ParseIPAddressVal(raw)
	}

	// 3. evalRegexMatchPainlessErr, coerceToBigIntegerRound63, evalOptionalOrElseThrowSupplierPainless
	if _, err := evalRegexMatchPainlessErr(nil, "a", false, false); err == nil {
		t.Fatal("expected NPE on nil regex target")
	}
	pp := &painlessPattern{re: regexp.MustCompile(`^ab$`)}
	if ok, err := evalRegexMatchPainlessErr("ab", pp, false, true); err != nil || !ok {
		t.Fatalf("fullMatch painlessPattern failed: %v %v", ok, err)
	}
	if ok, err := evalRegexMatchPainlessErr("ab", "/ab/", true, false); err != nil || !ok {
		t.Fatalf("raw regex literal failed: %v %v", ok, err)
	}
	_, _ = evalRegexMatchPainlessErr("a", strings.Repeat("a", MaxRegexPatternLen+5), false, false)

	for _, rawBI := range []any{
		&painlessBigInteger{val: big.NewInt(5)},
		big.NewInt(6),
		newPainlessBigDecimal(big.NewInt(7), 0),
		float32(8.0),
		float64(math.NaN()),
		json.Number("9"),
		"0x10",
		"not_int",
		true,
	} {
		_, _ = coerceToBigIntegerRound63(rawBI, "long")
	}

	// 4. eval.go:1577-1655 toBigIntChecked & bigIntExact overflow paths + div / setScale negative scale
	hugeScaleBD := newPainlessBigDecimal(big.NewInt(1), -5000)
	_, _ = hugeScaleBD.toBigIntChecked()
	_, _ = hugeScaleBD.bigIntExact()
	tooBigInt := new(big.Int).Exp(big.NewInt(2), big.NewInt(10000), nil)
	tooBigBD := newPainlessBigDecimal(tooBigInt, 0)
	_, _ = tooBigBD.toBigIntChecked()
	_, _ = tooBigBD.bigIntExact()
	_, _ = newPainlessBigDecimal(big.NewInt(1), 0).div(newPainlessBigDecimal(big.NewInt(2), 0), math.MaxInt32, "HALF_UP")
	_, _ = newPainlessBigDecimal(big.NewInt(1), 0).setScale(100000, "HALF_UP")
}

func TestRound77Cov_Wave13Tiny2StmtPainlessHelpers(t *testing.T) {
	t.Parallel()

	// 1. painlessOptional.String, extractStrictRadixArgPainless, extractTrailingCallArgsFromStmtPainless
	optD := &painlessOptional{kind: "OptionalDouble", present: true, val: int64(3)}
	if !strings.HasPrefix(optD.String(), "OptionalDouble[") {
		t.Fatalf("unexpected OptionalDouble.String: %q", optD.String())
	}
	if _, err := extractStrictRadixArgPainless(float64(16.0)); err != nil {
		t.Fatalf("unexpected float radix err: %v", err)
	}
	if _, err := extractStrictRadixArgPainless(1); err == nil {
		t.Fatal("expected out of bounds radix err")
	}
	if args, ok := extractTrailingCallArgsFromStmtPainless(`foo("a(b)", c)`); !ok || args == "" {
		t.Fatalf("unexpected extractTrailingCallArgsFromStmtPainless: %q %v", args, ok)
	}
	if _, ok := extractTrailingCallArgsFromStmtPainless("unbalanced(x"); ok {
		t.Fatal("expected false for unbalanced")
	}

	// 2. Helper coverage: user method receiver, big decimal mul overflow, comparator lambda extraction, vector similarity.
	bUser := &evalBudget{userClasses: map[string]*painlessUserClass{"MyC": {name: "MyC"}}}
	if !isNullUserMethodReceiverRound57("u", "m", map[string]any{"__user_var_class_u": "MyC"}, bUser) {
		t.Fatal("expected user var receiver true")
	}
	_ = isNullUserMethodReceiverRound57("(MyC) x", "m", nil, bUser)
	if isNullUserMethodReceiverRound57("ctx.a", "m", nil, bUser) {
		t.Fatal("expected ctx prefix false")
	}
	hugeInt := new(big.Int).Exp(big.NewInt(2), big.NewInt(maxBigIntBits), nil)
	_, _ = newPainlessBigDecimal(hugeInt, 0).mulChecked(newPainlessBigDecimal(big.NewInt(4), 0))
	_, _ = newPainlessBigDecimal(big.NewInt(1), math.MaxInt32).mulChecked(newPainlessBigDecimal(big.NewInt(1), math.MaxInt32))
	if kv, err := evalComparatorKeyExtractPainless("x -> x + 1", int64(5), nil, map[string]any{"x": int64(99)}, 0); err != nil || kv != int64(6) {
		t.Fatalf("unexpected comparator key extract: %v %v", kv, err)
	}
	if kv, err := evalComparatorKeyExtractPainless("notALambda", int64(5), nil, map[string]any{}, 0); err != nil || kv != int64(5) {
		t.Fatalf("unexpected fallback key extract: %v %v", kv, err)
	}
	if _, err := evalVectorSimilarityRound61("cosine", "0102", "missing", nil, map[string]any{}); err == nil {
		t.Fatal("expected missing vector field err")
	}
	if _, err := evalVectorSimilarityRound61("cosine", "bad_hex", "v", map[string]any{"v": []any{1.0, 2.0}}, map[string]any{}); err == nil {
		t.Fatal("expected bad hex query vector err")
	}
}

func TestRound77Cov_Wave14ZonesAngleMapDeleteUserStmtAndMutableCtx(t *testing.T) {
	t.Parallel()

	// 1. loadStrictZoneLocationPainless & isInstantReceiverExprPainless
	for _, z := range []string{"", "Z", "UTC+02:00", "UTC+invalid", "America/New_York", "Invalid/Zone"} {
		_, _ = loadStrictZoneLocationPainless(z)
	}
	pInst := map[string]any{"__temporal_kind_inst": "Instant"}
	if !isInstantReceiverExprPainless("inst.sub", pInst) || isInstantReceiverExprPainless("inst.atZone('UTC')", pInst) || isInstantReceiverExprPainless("", pInst) {
		t.Fatal("unexpected isInstantReceiverExprPainless")
	}

	// 2. skipAngleTypeArgsRound60 & deletePathInMapRound60 & isMutableFieldsContextRound61
	toksAngle, _ := lexPainlessCompileRound60("Map<String, List<Integer>> x;")
	if idx := skipAngleTypeArgsRound60(toksAngle, 1); idx <= 1 {
		t.Fatalf("expected skipAngleTypeArgsRound60 > 1, got %d", idx)
	}
	toksSemi, _ := lexPainlessCompileRound60("a < b;")
	_ = skipAngleTypeArgsRound60(toksSemi, 1)

	mDel := map[string]any{"a": map[string]any{"b": 1}, "x.y": 2}
	if !deletePathInMapRound60(mDel, []string{"a", "b"}) || !deletePathInMapRound60(mDel, []string{"x", "y"}) || deletePathInMapRound60(nil, nil) {
		t.Fatal("unexpected deletePathInMapRound60")
	}
	if isMutableFieldsContextRound61(nil) || !isMutableFieldsContextRound61(map[string]any{"_ctx_op": "index"}) || !isMutableFieldsContextRound61(map[string]any{"_ingest": map[string]any{}}) || isMutableFieldsContextRound61(map[string]any{"__strict_doc_mapping": true}) {
		t.Fatal("unexpected isMutableFieldsContextRound61")
	}

	// 3. tryExecUserObjectStmtMethodPainless
	clsUser := &painlessUserClass{
		name: "C14",
		methods: map[string][]*painlessUserFunc{
			"ping": {{name: "ping", body: "return 42;"}},
		},
	}
	uo := &painlessUserObject{class: clsUser, fields: map[string]any{}}
	pStmt := map[string]any{}
	if ok, err := tryExecUserObjectStmtMethodPainless(uo, "ping", "u.ping()", nil, pStmt); !ok || err != nil || pStmt["_last_expr_val"] != int64(42) {
		t.Fatalf("tryExecUserObjectStmtMethodPainless failed: ok=%v err=%v val=%v", ok, err, pStmt["_last_expr_val"])
	}
	if ok, _ := tryExecUserObjectStmtMethodPainless("notUO", "ping", "x.ping()", nil, pStmt); ok {
		t.Fatal("expected false for non-userObject")
	}
}

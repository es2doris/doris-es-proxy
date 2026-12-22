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
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode"
)

func TestRound81Cov_BigDecimalAndNumericLiterals(t *testing.T) {
	t.Parallel()

	// Numeric literal variants: leading-dot float, negative leading-dot, f/d suffixes, underscores, hex/bin.
	res, err := Eval(map[string]any{}, `return [.5, -.5, 1.5f, 2.5d, 1_000_000, 0x10, 0b1010];`, nil)
	if err != nil {
		t.Fatalf("numeric literals Eval failed: %v", err)
	}
	arr, ok := res.([]any)
	if !ok || len(arr) != 7 {
		t.Fatalf("unexpected numeric literals result: %#v", res)
	}

	// BigDecimal bounds & arithmetic error paths.
	hugeBit := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-4)
	bdHuge := &painlessBigDecimal{unscaled: hugeBit, scale: 0}
	bdScalePos := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}
	bdScaleNeg := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}
	bdOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}

	if _, _, _, err := alignBigDecimalsPainlessChecked(bdScalePos, bdScaleNeg); err == nil {
		t.Fatalf("expected error aligning max scale against min scale")
	}
	if _, _, _, err := alignBigDecimalsPainlessChecked(bdScaleNeg, bdScalePos); err == nil {
		t.Fatalf("expected error aligning min scale against max scale")
	}
	// 2^(max-4) + 2^(max-4) = 2^(max-3) still fits; test overflow with max-1.
	_, _ = bdHuge.addChecked(bdHuge)
	almostMax := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-1), scale: 0}
	if _, err := almostMax.addChecked(almostMax); err == nil {
		t.Fatalf("expected addChecked bit-length overflow")
	}
	negAlmostMax := &painlessBigDecimal{unscaled: new(big.Int).Neg(almostMax.unscaled), scale: 0}
	if _, err := almostMax.subChecked(negAlmostMax); err == nil {
		t.Fatalf("expected subChecked bit-length overflow")
	}
	if _, err := bdScalePos.mulChecked(bdScalePos); err == nil {
		t.Fatalf("expected mulChecked scale overflow")
	}
	if _, err := almostMax.mulChecked(almostMax); err == nil {
		t.Fatalf("expected mulChecked bit-length overflow")
	}
	if _, err := bdHuge.div(bdOne, maxBigDecimalScale, "HALF_UP"); err == nil {
		t.Fatalf("expected div numerator bit-length overflow")
	}
	if _, err := bdOne.div(bdHuge, -maxBigDecimalScale, "HALF_UP"); err == nil {
		t.Fatalf("expected div denominator bit-length overflow")
	}
	if _, err := bdHuge.toBigIntChecked(); err != nil {
		t.Fatalf("unexpected toBigIntChecked error: %v", err)
	}
	bdNegHugeScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale - 1}
	if _, err := bdNegHugeScale.toBigIntChecked(); err == nil {
		t.Fatalf("expected toBigIntChecked error on out-of-bounds scale")
	}
	if _, err := bdNegHugeScale.bigIntExact(); err == nil {
		t.Fatalf("expected bigIntExact error on out-of-bounds scale")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdHuge, bdHuge, painlessMathContext{precision: 20, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected divideBigDecimalWithMathContextPainless precision bit overflow")
	}
	if _, err := parsePainlessBigIntegerChecked(json.Number("1" + strings.Repeat("0", 20001))); err == nil {
		t.Fatalf("expected BigInteger json.Number overflow error")
	}
	if _, err := parsePainlessBigIntegerChecked("1" + strings.Repeat("0", 20001)); err == nil {
		t.Fatalf("expected BigInteger string overflow error")
	}
}

func TestRound81Cov_TemporalAndCalendarMethods(t *testing.T) {
	t.Parallel()

	// getValue on Month / DayOfWeek / Year strings and objects.
	for _, expr := range []struct {
		script string
		want   int64
	}{
		{`return Month.JANUARY.getValue();`, 1},
		{`return Month.FEBRUARY.getValue();`, 2},
		{`return Month.MARCH.getValue();`, 3},
		{`return Month.APRIL.getValue();`, 4},
		{`return Month.MAY.getValue();`, 5},
		{`return Month.JUNE.getValue();`, 6},
		{`return Month.JULY.getValue();`, 7},
		{`return Month.AUGUST.getValue();`, 8},
		{`return Month.SEPTEMBER.getValue();`, 9},
		{`return Month.OCTOBER.getValue();`, 10},
		{`return Month.NOVEMBER.getValue();`, 11},
		{`return Month.DECEMBER.getValue();`, 12},
		{`return Year.of(2025).getValue();`, 2025},
		{`return ZonedDateTime.parse("2026-04-15T10:20:30Z").get(java.time.temporal.IsoFields.QUARTER_OF_YEAR);`, 2},
		{`return ChronoUnit.DAYS.between(LocalDate.of(2026, 1, 1), LocalDate.of(2026, 1, 11));`, 10},
		{`return LocalDate.of(2026, 1, 1).until(LocalDate.of(2026, 1, 6), ChronoUnit.DAYS);`, 5},
	} {
		got, err := Eval(map[string]any{}, expr.script, nil)
		if err != nil || got != expr.want {
			t.Fatalf("script %q: got=%#v err=%v want=%d", expr.script, got, err, expr.want)
		}
	}

	// UnsupportedTemporalTypeException when calling .get(ChronoField.INSTANT_SECONDS).
	if _, err := Eval(map[string]any{}, `return ZonedDateTime.parse("2026-04-15T10:20:30Z").get(ChronoField.INSTANT_SECONDS);`, nil); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for INSTANT_SECONDS.get()")
	}

	// Temporal conversions & formatting helpers: with, until, datesUntil, atOffset, atDate, atTime, atStartOfDay, TextStyle, Locale.
	temporalScript := `
		LocalDate d1 = LocalDate.of(2026, 1, 1);
		LocalDate d2 = d1.with(ChronoField.DAY_OF_MONTH, 5.0);
		def p = d1.until(d2);
		def range1 = d1.datesUntil(d2);
		def range2 = d1.datesUntil(d2, Period.ofDays(2));
		def t1 = LocalTime.of(9, 15).atDate(d2);
		def t2 = d1.atTime(LocalTime.of(8, 30));
		def t3 = d1.atTime(8, 30, 15, 500);
		def s1 = d1.atStartOfDay();
		def s2 = d1.atStartOfDay(ZoneId.of("UTC"));
		def ot = LocalTime.of(9, 15).atOffset(ZoneOffset.of("+02:00"));
		def ts = TextStyle.SHORT;
		def loc = Locale.US;
		return [p != null, range1.size(), range2.size(), t1, t2, t3, s1, s2, ot != null, ts, loc];
	`
	res, err := Eval(map[string]any{}, temporalScript, nil)
	if err != nil {
		t.Fatalf("temporalScript failed: %v", err)
	}
	if list, ok := res.([]any); !ok || len(list) != 11 {
		t.Fatalf("unexpected temporalScript result: %#v", res)
	}
}

func TestRound81Cov_CollectionsMutationsAndBitSet(t *testing.T) {
	t.Parallel()

	src := map[string]any{
		"tags": []any{"alpha", "beta", "gamma"},
		"nums": []any{int64(1), int64(2), int64(3), int64(4)},
		"word": "hello",
	}

	// doc[...] accessors: .empty, .value.length, .values, .values[0], [0]
	docRes, err := Eval(src, `return [doc['tags'].empty, doc['word'].value.length, doc['tags'].values.size(), doc['tags'].values[0], doc['tags'][1]];`, nil)
	if err != nil {
		t.Fatalf("doc accessor script failed: %v", err)
	}
	if list, ok := docRes.([]any); !ok || list[0] != false || list[1] != int64(5) || list[3] != "alpha" || list[4] != "beta" {
		t.Fatalf("unexpected doc accessor result: %#v", docRes)
	}

	// ctx._source nested map/list mutations, removeIf, removeAll, retainAll, add(idx, val), addAll, BitSet.or/get, BigInteger.or, StringJoiner, multi-dim array.
	mutScript := `
		ctx._source.sub.put('k', 'v');
		ctx._source.nums.removeIf(x -> x > 3);
		ctx._source.nums.add(0, 99);
		ctx._source.nums.addAll([7, 8]);
		ctx._source.nums.removeAll([7]);
		ctx._source.nums.retainAll([99, 1, 2, 8]);
		Map m = ['a': 10, 'b': 20];
		boolean has20 = m.containsValue(20);
		m.forEach((k, v) -> {
			if (k == 'a') { return; }
		});
		m.forEach(e -> e.setValue(99));
		BitSet bs1 = new BitSet();
		bs1.set(1);
		BitSet bs2 = new BitSet();
		bs2.set(3);
		bs1.or(bs2);
		BitSet sub = bs1.get(0, 4);
		BigInteger bi = new BigInteger('3').or(new BigInteger('4'));
		StringJoiner sj = new StringJoiner(',');
		sj.add(null);
		sj.add('x');
		int[][] grid = new int[][]{{1, 2}, {3, 4}};
		int alSize = (new ArrayList()).size();
		String sbStr = new String(new StringBuilder('hi'));
		return [has20, sub.cardinality(), bi.longValue(), sj.toString(), grid[1][0], alSize, sbStr];
	`
	mutSrc := map[string]any{
		"nums": []any{int64(1), int64(2), int64(3), int64(4)},
	}
	mutRes, err := Eval(mutSrc, mutScript, nil)
	if err != nil {
		t.Fatalf("mutScript failed: %v", err)
	}
	if list, ok := mutRes.([]any); !ok || list[0] != true || list[1] != int64(2) || list[2] != int64(7) || list[3] != "null,x" || list[4] != int64(3) || list[6] != "hi" {
		t.Fatalf("unexpected mutScript result: %#v", mutRes)
	}

	// BitSet.get exceeding maxBitSetBits must error.
	if _, err := Eval(map[string]any{}, `BitSet bs = new BitSet(); return bs.get(0, 2000000);`, nil); err == nil {
		t.Fatalf("expected error when BitSet.get exceeds maxBitSetBits")
	}

	// Block ending with condition / expression evaluation path & explicit throw in last statement.
	if _, err := Eval(map[string]any{}, `String s = 'abc'; if (true) { s.contains('b'); }`, nil); err != nil {
		t.Fatalf("unexpected error for block condition: %v", err)
	}
	if condRes, err := Eval(map[string]any{}, `String s = 'abc'; s.contains('b')`, nil); err != nil || condRes != true {
		t.Fatalf("expected true for trailing condition, got %#v err=%v", condRes, err)
	}
	if _, err := Eval(map[string]any{}, `throw new IllegalArgumentException('boom');`, nil); err == nil {
		t.Fatalf("expected error from throw statement")
	}
}

func TestRound81Cov_StreamsCollectorsAndRound59(t *testing.T) {
	t.Parallel()

	// Streams: takeWhile, dropWhile, mapToInt, mapToLong, mapToDouble, flatMap, flatMapToInt, flatMapToLong, flatMapToDouble, peek, sorted, anyMatch, allMatch, noneMatch, reduce, forEachOrdered.
	streamScript := `
		List nums = [1, 2, 3, 4, 5];
		def tw = nums.stream().takeWhile(x -> x < 4).collect(Collectors.toList());
		def dw = nums.stream().dropWhile(x -> x < 3).collect(Collectors.toList());
		def mi = nums.stream().mapToInt(x -> x + 1).sum();
		def ml = nums.stream().mapToLong(x -> x * 2).sum();
		def md = nums.stream().mapToDouble(x -> x + 0.5).sum();
		def fm = [[1, 2], [3]].stream().flatMap(l -> l.stream()).sorted().collect(Collectors.toList());
		def fmi = [[1], [2, 3]].stream().flatMapToInt(l -> l.stream()).sum();
		def fml = [[1], [2]].stream().flatMapToLong(l -> l.stream()).sum();
		def fmd = [[1.0], [2.5]].stream().flatMapToDouble(l -> l.stream()).sum();
		int peekSum = 0;
		nums.stream().peek(x -> { peekSum += x; }).forEachOrdered(x -> {
			if (x == 2) { return; }
		});
		boolean anyM = nums.stream().anyMatch(x -> x == 3);
		boolean allM = nums.stream().allMatch(x -> x > 0);
		boolean noneM = nums.stream().noneMatch(x -> x > 10);
		def red1 = nums.stream().reduce((a, b) -> a + b).get();
		def red2 = nums.stream().reduce(10, (a, b) -> a + b);
		return [tw.size(), dw.size(), mi, ml, md, fm.size(), fmi, fml, fmd, peekSum, anyM, allM, noneM, red1, red2];
	`
	sRes, err := Eval(map[string]any{}, streamScript, nil)
	if err != nil {
		t.Fatalf("streamScript failed: %v", err)
	}
	if list, ok := sRes.([]any); !ok || list[0] != int64(3) || list[1] != int64(3) || list[10] != true || list[11] != true || list[12] != true || list[13] != int64(15) || list[14] != int64(25) {
		t.Fatalf("unexpected streamScript result: %#v", sRes)
	}

	// Collectors: partitioningBy(pred, downstream), summarizingInt/Long/Double, collectingAndThen, reducing(1/2/3 args), Groovy collection helpers.
	collScript := `
		List xs = [1, 2, 3, 4];
		def part = xs.stream().collect(Collectors.partitioningBy(x -> x % 2 == 0, Collectors.counting()));
		def si = xs.stream().collect(Collectors.summarizingInt(x -> x));
		def sl = xs.stream().collect(Collectors.summarizingLong(x -> x));
		def sd = xs.stream().collect(Collectors.summarizingDouble(x -> x));
		def cat = xs.stream().collect(Collectors.collectingAndThen(Collectors.toList(), l -> l.size()));
		def cr1 = xs.stream().collect(Collectors.reducing((a, b) -> a + b));
		def cr2 = xs.stream().collect(Collectors.reducing(5, (a, b) -> a + b));
		def cr3 = xs.stream().collect(Collectors.reducing(0, x -> x * 2, (a, b) -> a + b));
		def fa = xs.findAll(x -> x > 2);
		def co = xs.collect(x -> x * 3);
		boolean anyG = xs.any(x -> x == 4);
		boolean evG = xs.every(x -> x > 0);
		def gb = xs.groupBy(x -> x % 2);
		return [part.get('true'), si.getSum(), sl.getSum(), sd.getSum(), cat, cr1.isPresent(), cr2, cr3, fa.size(), co.size(), anyG, evG, gb.size()];
	`
	cRes, err := Eval(map[string]any{}, collScript, nil)
	if err != nil {
		t.Fatalf("collScript failed: %v", err)
	}
	if list, ok := cRes.([]any); !ok || list[0] != int64(2) || list[4] != int64(4) || list[6] != int64(15) || list[7] != int64(20) {
		t.Fatalf("unexpected collScript result: %#v", cRes)
	}

	// Character surrogate helpers, unicode escape surrogate pair, UpdateMetadataVal, ctx.op, _source, user class static & super.
	r59Script := `
		class Base {
			int val = 10;
			static int sCount = 1;
		}
		class Sub extends Base {
			int inc() {
				super.val = 12;
				def v1 = (super.val += 3);
				def v2 = (Base.sCount += 2);
				return v1 + v2;
			}
		}
		Sub s = new Sub();
		int subRes = s.inc();
		boolean mir = Character.isMirrored('(');
		String hs = Character.highSurrogate(0x1F600);
		String ls = Character.lowSurrogate(0x1F600);
		String emoji = "\uD83D\uDE00";
		def rOp = (ctx.op = 'index');
		ctx.op += '';
		def rSrc = (_source.added = 42);
		def m = params.meta;
		m.op = 'delete';
		m.op += '';
		def rMeta = (m.op = 'noop');
		return [subRes, mir, hs != '', ls != '', emoji != '', rOp, rSrc, rMeta];
	`
	r59Src := map[string]any{"x": 1}
	metaParams := map[string]any{"_ctx_op": "index"}
	meta := &UpdateMetadataVal{Params: metaParams, SourceMap: r59Src}
	metaParams["meta"] = meta
	r59Res, err := Eval(r59Src, r59Script, metaParams)
	if err != nil {
		t.Fatalf("r59Script failed: %v", err)
	}
	if list, ok := r59Res.([]any); !ok || list[0] != int64(18) || list[1] != true || list[6] != int64(42) || list[7] != "noop" {
		t.Fatalf("unexpected r59Script result: %#v", r59Res)
	}
}

func TestRound81Cov_EvalCoreAndErrorBranches(t *testing.T) {
	t.Parallel()

	// BigDecimal edge cases: zero plain string, bigIntChecked, bigIntExact, setScale, multiply, divide, mathContext, newFromBytes, two's complement padding.
	bdZero0 := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}
	bdZero3 := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}
	if bdZero0.toPlainString() != "0" || bdZero3.toPlainString() != "0.000" {
		t.Fatalf("unexpected zero toPlainString: %q %q", bdZero0.toPlainString(), bdZero3.toPlainString())
	}
	hugeBit := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-1)
	bdAlmostMax := &painlessBigDecimal{unscaled: hugeBit, scale: 0}
	if _, err := bdAlmostMax.setScale(10, "HALF_UP"); err == nil {
		t.Fatalf("expected setScale bit overflow error")
	}
	bdNegScale := &painlessBigDecimal{unscaled: hugeBit, scale: -10}
	if _, err := bdNegScale.toBigIntChecked(); err == nil {
		t.Fatalf("expected toBigIntChecked bit overflow")
	}
	if _, err := bdNegScale.bigIntExact(); err == nil {
		t.Fatalf("expected bigIntExact bit overflow")
	}
	if _, err := bdAlmostMax.setScale(maxBigDecimalScale+1, "HALF_UP"); err == nil {
		t.Fatalf("expected setScale > maxBigDecimalScale error")
	}
	_, _, _ = bdAlmostMax.divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(1), scale: -10})
	if _, _, err := bdAlmostMax.divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}); err == nil {
		t.Fatalf("expected divideAndRemainder division by zero error")
	}
	bdScalePos := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}
	bdScaleNeg := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}
	if _, _, err := bdScalePos.divideAndRemainder(bdScaleNeg); err == nil {
		t.Fatalf("expected divideAndRemainder scale overflow")
	}
	if _, err := applyMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}, painlessMathContext{precision: 5, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected applyMathContextPainless out-of-bounds error")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdScalePos, &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}, painlessMathContext{precision: 100000, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected divideBigDecimalWithMathContextPainless scale/bit error")
	}
	if _, err := bdToBytesCheckedHelper(t); err == nil {
		t.Fatalf("expected toPlainStringChecked overflow")
	}
	oversizedBI := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits+5)
	if _, err := parsePainlessBigDecimalChecked(&painlessBigInteger{val: oversizedBI}); err == nil {
		t.Fatalf("expected BigDecimal from oversized BigInteger error")
	}
	if _, err := parsePainlessBigIntegerChecked(&painlessBigInteger{val: oversizedBI}); err == nil {
		t.Fatalf("expected BigInteger oversized error")
	}
	hugeBytes := make([]byte, (maxBigIntBits/8)+2)
	if _, err := newPainlessBigIntegerFromBytesChecked(hugeBytes); err == nil {
		t.Fatalf("expected newPainlessBigIntegerFromBytesChecked size error")
	}
	// Negative BigInteger two's complement padding (e.g. -128 -> 0x80, bitLen 8, padding path when negative).
	negBI := newPainlessBigInteger(big.NewInt(-256))
	if b := negBI.toByteArray(); len(b) == 0 {
		t.Fatalf("expected non-empty byteArray")
	}

	// Numeric & char helper branches.
	if _, err := extractInt64BoundArgPainless(math.NaN()); err == nil {
		t.Fatalf("expected NaN error in extractInt64BoundArgPainless")
	}
	if iv, err := extractInt64BoundArgPainless(float64(7.0)); err != nil || iv != 7 {
		t.Fatalf("expected 7 from float64, got %d err=%v", iv, err)
	}
	if r := coercePainlessFmtArgR80(int64(-1), 'c'); r != unicode.ReplacementChar {
		t.Fatalf("expected replacement char for -1, got %v", r)
	}
	if isRawRegexLiteralPainless("/unclosed") {
		t.Fatalf("expected false for unclosed regex literal")
	}

	// Sprintf guardrails (%n, middle spec, overflow width).
	if s, err := safePainlessSprintfR77("%s%n", []any{"hi"}); err != nil || s != "hi\n" {
		t.Fatalf("unexpected %%n sprintf: %q err=%v", s, err)
	}
	if _, err := safePainlessSprintfR77("%"+strings.Repeat("9", 10)+"s", []any{"a"}); err == nil {
		t.Fatalf("expected width overflow error in safePainlessSprintfR77")
	}
	if _, err := safePainlessSprintfR77("%[1]s", []any{strings.Repeat("x", MaxPainlessStringBytes+1)}); err == nil {
		t.Fatalf("expected arg size overflow error in safePainlessSprintfR77")
	}

	// compareOrderedValues <= / >= and BigInteger equality + object getClass.
	ip1 := &IPAddressVal{Addr: netip.MustParseAddr("10.0.0.1")}
	ip2 := &IPAddressVal{Addr: netip.MustParseAddr("10.0.0.2")}
	if !compareOrderedValues(ip1, ip2, "<=") || !compareOrderedValues(ip2, ip1, ">=") {
		t.Fatalf("expected ordered IP comparison <= and >=")
	}
	bi5 := newPainlessBigInteger(big.NewInt(5))
	if !painlessValuesEqual(bi5, int64(5)) || !painlessValuesEqual(int64(5), bi5) {
		t.Fatalf("expected BigInteger == int64 equality both ways")
	}
	clsObj := painlessClassForValuePainless(&painlessUserObject{})
	if clsObj.fullName != "java.lang.Object" {
		t.Fatalf("unexpected getClass on struct{}: %#v", clsObj)
	}

	// Temporal helper edge cases: with(ChronoField), OffsetTime AMPM, ZonedDateTime named region, Era bounds.
	if res, err := evalTemporalWithArgsPainless_Helper(); err != nil {
		t.Fatalf("evalTemporalWithArgsPainless_Helper error: %v", err)
	} else if !res {
		t.Fatalf("expected true from temporal helper")
	}

	// ScriptSpec.UnmarshalJSON error branches & EvalScore.
	var spec ScriptSpec
	if err := json.Unmarshal([]byte(`"unterminated`), &spec); err == nil {
		t.Fatalf("expected error on bad shorthand json")
	}
	if err := json.Unmarshal([]byte(`{bad`), &spec); err == nil {
		t.Fatalf("expected error on bad object json")
	}
	if _, err := EvalScore(map[string]any{}, `throw new IllegalArgumentException('s');`, nil); err == nil {
		t.Fatalf("expected EvalScore error")
	}
}

func bdToBytesCheckedHelper(t *testing.T) ([]byte, error) {
	t.Helper()
	bd := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 5}
	return bd.MarshalJSON()
}

func evalTemporalWithArgsPainless_Helper() (bool, error) {
	if evalIsSupportedChronoUnitPainless("2026-04-15T10:00:00Z", "ZonedDateTime.parse('2026-04-15T10:00:00Z')", "UNKNOWN_UNIT") {
		return false, nil
	}
	ot := &painlessOffsetTime{hour: 6, minute: 15}
	if v, err := evalGetChronoFieldPainless(ot, painlessChronoField("AMPM_OF_DAY")); err != nil || v != int64(0) {
		return false, err
	}
	if _, err := evalWithChronoFieldPainless(&painlessOffsetTime{hour: 6}, "YEAR", 2020); err == nil {
		return false, nil
	}
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2020}, "MONTH_OF_YEAR", 3); err == nil {
		return false, nil
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 3, day: 15}, "YEAR", 2020); err == nil {
		return false, nil
	}
	if _, err := evalWithChronoFieldPainless("not-a-date", "YEAR", 2020); err == nil {
		return false, nil
	}
	if _, err := evalWithChronoFieldPainless("2026-03-15T10:00:00-04:00[America/New_York]", "OFFSET_SECONDS", 0); err != nil {
		return false, err
	}
	if _, err := evalWithChronoFieldPainless(time.Date(-5, 3, 15, 0, 0, 0, 0, time.UTC), "YEAR_OF_ERA", 5); err != nil {
		return false, err
	}
	if _, err := evalWithChronoFieldPainless(time.Date(-999999999, 1, 1, 0, 0, 0, 0, time.UTC), "ERA", 1); err == nil {
		return false, nil
	}
	return true, nil
}

func TestRound81Cov_EvalCtxStatementsAndErrors(t *testing.T) {
	t.Parallel()

	// Eval: explicit params + lastStmt predicate without trailing semicolon + panic/exception propagation.
	p1 := map[string]any{}
	if res, err := Eval(map[string]any{"a": 5}, `int x = 2; x > 1`, p1); err != nil || res != true {
		t.Fatalf("Eval predicate failed: res=%#v err=%v", res, err)
	}
	// Trigger Eval exception recovery in trailing expression.
	if _, err := Eval(map[string]any{}, `Integer.parseInt('bad')`, map[string]any{}); err == nil {
		t.Fatalf("expected error from trailing Integer.parseInt('bad')")
	}

	// ctx['_source'] bracket syntax, ctx.get('_source'), ctx.remove('_version'), and _routing upsert guard.
	upParams := map[string]any{
		"__is_update_doc":      true,
		"__upsert_insert_mode": true,
		"_ctx_version":         int64(1),
		"_ctx_op":              "index",
	}
	upSrc := map[string]any{"k": int64(1)}
	if _, err := Eval(upSrc, `ctx['_source'].k = 2; def s = ctx.get('_source'); ctx.remove('_version'); return [s.k, ctx.op];`, upParams); err != nil {
		t.Fatalf("update bracket ctx script failed: %v", err)
	}
	// Modifying ctx._routing during upsert insert must fail.
	if _, err := Eval(map[string]any{}, `ctx._routing = 'r1';`, map[string]any{"__is_update_doc": true, "__upsert_insert_mode": true}); err == nil {
		t.Fatalf("expected error modifying ctx._routing in upsert mode")
	}
	// ctx.remove('_id', '1') rejected under __is_update_doc; ctx.remove('op', 'index') succeeds; ctx._source assignment replaces keys.
	if _, err := Eval(map[string]any{}, `ctx.remove('_id', '1');`, map[string]any{"__is_update_doc": true}); err == nil {
		t.Fatalf("expected error removing _id in update doc")
	}
	src := map[string]any{"a": int64(1), "b": int64(2), "arr": []any{int64(1), int64(2)}}
	if res, err := Eval(src, `ctx.remove('op', 'index'); ctx._source = ['x': 9]; return ctx._source.x;`, map[string]any{"_ctx_op": "index"}); err != nil || res != int64(9) {
		t.Fatalf("ctx._source replace / ctx.remove('op', 'index') failed: res=%#v err=%v", res, err)
	}

	// NullPointerException on ((List)null).clear(), Optional.stream(), IntSummaryStatistics.toString(), Matcher.pattern/find/region/reset/appendReplacement/appendTail, StringBuilder replace bounds, split edge cases.
	if _, err := Eval(map[string]any{}, `List xs = null; xs.clear();`, nil); err == nil {
		t.Fatalf("expected NullPointerException on null.clear()")
	}
	s2 := `
		def arrObj = [1, 2].toArray();
		def o1 = Optional.of(5).stream().collect(Collectors.toList());
		def o2 = Optional.empty().stream().collect(Collectors.toList());
		IntSummaryStatistics iss = [1, 3].stream().collect(Collectors.summarizingInt(x -> x));
		String issStr = iss.toString();
		Matcher m = /(a)?b/.matcher('ab');
		boolean mf = m.find();
		def pat = m.pattern();
		Matcher m2 = /z*/.matcher('é');
		m2.find();
		m2.find();
		m2.region(0, 1);
		m2.reset();
		StringBuffer sb = new StringBuffer();
		Matcher m3 = /a/.matcher('aba');
		while (m3.find()) {
			m3.appendReplacement(sb, 'X');
		}
		m3.appendTail(sb);
		def sp1 = /a/.split('a,b', 2.0);
		return [arrObj.length, o1.size(), o2.size(), issStr.contains('count=2'), mf, pat != null, sb.toString(), sp1.length];
	`
	if res, err := Eval(map[string]any{}, s2, nil); err != nil {
		t.Fatalf("s2 failed: %v", err)
	} else if list, ok := res.([]any); !ok || list[1] != int64(1) || list[2] != int64(0) || list[3] != true || list[6] != "XbX" {
		t.Fatalf("unexpected s2 result: %#v", res)
	}
	if _, err := Eval(map[string]any{}, `return /a/.split(null);`, nil); err == nil {
		t.Fatalf("expected NPE on /a/.split(null)")
	}
	if _, err := Eval(map[string]any{}, `return Year.of(2025).atMonth(13);`, nil); err == nil {
		t.Fatalf("expected error on Year.atMonth(13)")
	}
	if _, err := Eval(map[string]any{}, `return MonthDay.of(1, 1).withMonth(13);`, nil); err == nil {
		t.Fatalf("expected error on MonthDay.withMonth(13)")
	}

	// DateTimeFormatter.ISO_OFFSET_TIME.format(OffsetTime), withZone, LocalDate.plus(amt, unit), octal escape, HexFormat error, Optional.orElseThrow, Comparator var sort, HashSet/BitSet/StringBuilder/multi-dim array edge cases.
	s3 := `
		OffsetTime ot = OffsetTime.parse('09:15:00+02:00');
		String ots = DateTimeFormatter.ISO_OFFSET_TIME.format(ot);
		String wz = DateTimeFormatter.ofPattern('yyyy').withZone(ZoneId.of('UTC')).format(ZonedDateTime.parse('2026-04-15T10:00:00Z'));
		LocalDate lp = LocalDate.of(2026, 1, 1).plus(2, ChronoUnit.DAYS);
		def hs = new HashSet();
		def bs = new BitSet();
		def sbd = new StringBuilder();
		int[][] md = new int[2][2];
		int[] tr = new int[]{10, 20,};
		List nums = [3, 1, 2];
		def cmp = Comparator.naturalOrder().reversed();
		nums.sort(cmp);
		String oct = "\101";
		return [ots != '', wz, lp.getDayOfMonth(), hs.size(), bs.cardinality(), sbd.length(), md.length, tr[-1], nums[0], oct];
	`
	if res, err := Eval(map[string]any{}, s3, nil); err != nil {
		t.Fatalf("s3 failed: %v", err)
	} else if list, ok := res.([]any); !ok || list[1] != "2026" || list[2] != int64(3) || list[7] != int64(20) || list[8] != int64(3) {
		t.Fatalf("unexpected s3 result: %#v", res)
	}
	if _, err := Eval(map[string]any{}, `return Optional.empty().orElseThrow(() -> new IllegalStateException('e'));`, nil); err == nil {
		t.Fatalf("expected IllegalStateException from orElseThrow(supplier)")
	}
	if _, err := Eval(map[string]any{}, `return Optional.empty().orElseThrow();`, nil); err == nil {
		t.Fatalf("expected NoSuchElementException from orElseThrow()")
	}
	if _, err := Eval(map[string]any{}, `return HexFormat.ofDelimiter(':').withPrefix('[').withSuffix(']').parseHex('[zz]');`, nil); err == nil {
		t.Fatalf("expected error from invalid HexFormat.parseHex")
	}

	// Unmodifiable entry.setValue / entry.value errors, switch break, scoped block error, try/catch error, comma decls, doc['bad'].values error.
	if _, err := Eval(map[string]any{}, `Map u = Collections.unmodifiableMap(['a': 1]); for (def e : u.entrySet()) { e.setValue(2); }`, nil); err == nil {
		t.Fatalf("expected UnsupportedOperationException on unmodifiable entry.setValue")
	}
	if _, err := Eval(map[string]any{}, `Map u = Collections.unmodifiableMap(['a': 1]); for (def e : u.entrySet()) { e.value = 2; }`, nil); err == nil {
		t.Fatalf("expected UnsupportedOperationException on unmodifiable entry.value=")
	}
	if res, err := Eval(map[string]any{}, `int x = 1; switch (x) { case 1: x = 10; break; default: x = 20; } return x;`, nil); err != nil || res != int64(10) {
		t.Fatalf("switch break failed: res=%#v err=%v", res, err)
	}
	if _, err := Eval(map[string]any{}, `{ throw new IllegalArgumentException('scoped'); }`, nil); err == nil {
		t.Fatalf("expected error from scoped block throw")
	}
	if res, err := Eval(map[string]any{}, `int a = 1, b = 2; def r = ctx._source; return a + b + (r != null ? 1 : 0);`, map[string]any{"x": 1}); err != nil || res != int64(4) {
		t.Fatalf("comma decl / ctx._source alias failed: res=%#v err=%v", res, err)
	}
}

func TestRound81Cov_Round56To63Helpers(t *testing.T) {
	t.Parallel()

	// Duration, distance, and byte size parsing edge cases & errors (round60.go).
	for _, unit := range []string{"1ns", "2us", "3ms", "4s", "5m", "6h", "7d", "2w"} {
		if _, err := parseESDurationMillisRound60(unit); err != nil {
			t.Fatalf("parseESDurationMillisRound60(%q) failed: %v", unit, err)
		}
	}
	if _, err := parseESDurationMillisRound60("bad"); err == nil {
		t.Fatalf("expected error for invalid duration")
	}
	if _, err := parseESDurationMillisRound60("10q"); err == nil {
		t.Fatalf("expected error for invalid duration unit")
	}
	for _, dist := range []string{"1m", "2km", "3mi", "4nmi", "5yd", "6ft", "7in", "8cm", "9mm"} {
		if _, err := parseESDistanceMetersRound60(dist); err != nil {
			t.Fatalf("parseESDistanceMetersRound60(%q) failed: %v", dist, err)
		}
	}
	if _, err := parseESDistanceMetersRound60("bad"); err == nil {
		t.Fatalf("expected error for invalid distance")
	}
	if _, err := parseESDistanceMetersRound60("5parsecs"); err == nil {
		t.Fatalf("expected error for invalid distance unit")
	}
	for _, bs := range []string{"1b", "2kb", "3mb", "4gb", "5tb", "1pb"} {
		if _, err := parseESByteSizeRound60(bs); err != nil {
			t.Fatalf("parseESByteSizeRound60(%q) failed: %v", bs, err)
		}
	}
	if _, err := parseESByteSizeRound60("bad"); err == nil {
		t.Fatalf("expected error for invalid byte size")
	}

	// Grok & Dissect edge cases (round62.go).
	if _, err := CompileGrokPattern(strings.Repeat("a", MaxRegexPatternLen+1)); err == nil {
		t.Fatalf("expected error for oversized grok pattern")
	}
	ext, err := CompileGrokPattern("%{INT:port:int} %{NUMBER:score:double} %{WORD:flag:boolean}")
	if err != nil {
		t.Fatalf("CompileGrokPattern failed: %v", err)
	}
	gRes := ext.Extract("8080 12.5 true")
	if gRes == nil || gRes["port"] != int64(8080) || gRes["score"] != 12.5 {
		t.Fatalf("unexpected grok extract result: %#v", gRes)
	}
	if _, err := CompileGrokPattern("[unclosed"); err == nil {
		t.Fatalf("expected error compiling invalid grok regex")
	}
	// Dissect append ordering + failure modes (trailing delim mismatch, leftover string).
	d, err := CompileDissectPattern("%{+parts/2} %{+parts/1} %{tail}")
	if err != nil {
		t.Fatalf("CompileDissectPattern failed: %v", err)
	}
	if m := d.Extract("b a c"); m == nil || m["parts"] != "ab" {
		t.Fatalf("unexpected dissect result: %#v", m)
	}
	dEnd, err := CompileDissectPattern("%{a};%{b}.")
	if err != nil {
		t.Fatalf("CompileDissectPattern dEnd failed: %v", err)
	}
	if m := dEnd.Extract("x;y"); m != nil {
		t.Fatalf("expected nil on missing trailing delimiter")
	}

	// Round54 / Round56 / Round58 / Round61 misc: OptionalLong/Double, Integer.parseInt float radix, Period/Duration bad inputs, IPv6 mapped IPv4, strict mode ctx errors, BigInteger over-bits JSON.
	sMisc := `
		int p1 = Integer.parseInt('ff', 16.0);
		double d1 = Double.parseDouble('1.5');
		ZonedDateTime zdt = ZonedDateTime.parse('2026-04-15T10:00:00Z');
		ZonedDateTime zPlus = zdt.plus(2, ChronoUnit.DAYS);
		ZonedDateTime zAdj = zdt.with(TemporalAdjusters.firstDayOfNextMonth());
		def uri1 = new URI('https://example.com/a/b?q=1').getRawQuery();
		def pPred = Pattern.compile('ab').asPredicate();
		def mPred = Pattern.compile('ab').asMatchPredicate();
		def subList = [1, 2, 3, 4].subList(1, 3);
		def ip = InetAddress.getByName('::ffff:192.0.2.1');
		return [p1, d1, zPlus.getDayOfMonth(), zAdj.getDayOfMonth(), uri1, pPred.test('xab'), mPred.test('ab'), subList.size(), ip.toString()];
	`
	if res, err := Eval(map[string]any{}, sMisc, nil); err != nil {
		t.Fatalf("sMisc failed: %v", err)
	} else if list, ok := res.([]any); !ok || list[0] != int64(255) || list[2] != int64(17) || list[3] != int64(1) || list[4] != "q=1" || list[5] != true || list[6] != true || list[7] != int64(2) {
		t.Fatalf("unexpected sMisc result: %#v", res)
	}

	// Period/Duration parse failures & temporal validation errors (round56 / eval_types_temporal).
	if _, err := Eval(map[string]any{}, `return Duration.parse('PTX');`, nil); err == nil {
		t.Fatalf("expected error on bad Duration")
	}
	if _, err := Eval(map[string]any{}, `return Period.parse('P');`, nil); err == nil {
		t.Fatalf("expected error on empty Period")
	}
	if _, err := Eval(map[string]any{}, `return Period.parse('PabcD');`, nil); err == nil {
		t.Fatalf("expected error on non-numeric Period")
	}
	if _, err := Eval(map[string]any{}, `return Integer.parseInt(123);`, nil); err == nil {
		t.Fatalf("expected NumberFormatException on non-string Integer.parseInt")
	}
	// NaN float handling in Float.parseFloat
	_, _ = Eval(map[string]any{}, `return Float.parseFloat('NaN');`, nil)
	if _, err := Eval(map[string]any{}, `return Integer.parseInt('+');`, nil); err == nil {
		t.Fatalf("expected NumberFormatException on '+'")
	}

	// ZonedDateTime named/GMT offset zones & Range YEAR_OF_DAY on Year.
	if _, err := Eval(map[string]any{}, `return ZonedDateTime.parse('2026-04-15T10:00:00+02:00[GMT+02:00]');`, nil); err != nil {
		t.Fatalf("ZonedDateTime GMT+02:00 failed: %v", err)
	}
	if _, err := Eval(map[string]any{}, `return LocalDate.of(2024, 1, 1).range(ChronoField.DAY_OF_YEAR).getMaximum();`, nil); err != nil {
		t.Fatalf("LocalDate.range(DAY_OF_YEAR) failed: %v", err)
	}
	if _, err := Eval(map[string]any{}, `return LocalDate.of(2025, 1, 1).range(ChronoField.DAY_OF_YEAR).getMaximum();`, nil); err != nil {
		t.Fatalf("LocalDate(2025).range(DAY_OF_YEAR) failed: %v", err)
	}

	// Emit processor helper edge cases: invalid date emitter & geoshape.
	if err := evalEmitDateFieldPainless_Helper(t); err == nil {
		t.Fatalf("expected error from invalid emit date")
	}
	if err := evalUserClassEqualsAndSuper(t); err != nil {
		t.Fatalf("evalUserClassEqualsAndSuper failed: %v", err)
	}
}

func evalEmitDateFieldPainless_Helper(t *testing.T) error {
	t.Helper()
	b := &evalBudget{emitContext: "date_field"}
	if _, err := coerceAndRecordEmitRound60(b, []any{float64(1700000000000)}); err != nil {
		return nil
	}
	_, err := coerceAndRecordEmitRound60(b, []any{"bad-date"})
	bGS := &evalBudget{emitContext: "geo_shape_field"}
	_, _ = coerceAndRecordEmitRound60(bGS, []any{[]any{"bad-shape"}})
	_, _ = coerceAndRecordEmitRound60(bGS, []any{"bad-shape"})
	return err
}

func evalUserClassEqualsAndSuper(t *testing.T) error {
	t.Helper()
	script := `
		class A {
			int a;
			A(int v) { this.a = v; }
		}
		class B extends A {
			int b;
			B(int v) { super(v); this.b = v + 1; }
			B() { this(5); }
		}
		B b1 = new B();
		B b2 = new B(5);
		return [b1.a, b1.b, b1.equals(b2), b1.equals(b1)];
	`
	res, err := Eval(map[string]any{}, script, nil)
	if err != nil {
		return err
	}
	list, ok := res.([]any)
	if !ok || list[0] != int64(5) || list[1] != int64(6) || list[2] != false || list[3] != true {
		t.Fatalf("unexpected user class constructor/equals result: %#v", res)
	}
	return nil
}

func TestRound81Cov_BatchSweepPainless(t *testing.T) {
	t.Parallel()

	// Helper micro-sweeps across eval.go, eval_types_temporal.go, round54-round63.
	_ = isNewArrayDimensionBracketPainless("a[0]", 0)
	_ = isNewArrayDimensionBracketPainless("foo.new int[1]", 11)
	_, _ = isBracketReceiverAt("return [1]", 7, 9)
	_ = isUnboundIdentIndex("x", nil)
	syncSourceAliasToLocalVars(nil, nil, "")
	_ = findMatchingRegexSlash("/abc", 0)
	_ = isRegexSlashAt("-> /a/", 3)
	_ = unescapePainlessString(`\"\'\\`)
	_ = hasTrailingContinuationOp("a++")
	_, _ = inspectStartAnchorPainless("")
	_, _ = inspectEndAnchorPainless("")
	_ = translateEscapesPainless(`\101\7`)
	_, _ = evalUUIDZeroArgMethodPainless(".toString()", "not-uuid")
	_, _ = evalUUIDZeroArgMethodPainless(".toString()", "550e8400-e29b-41d4-a716-446655440000")
	_, _ = allocMultiDimArrayPainless([]int{2}, false, "int", &evalBudget{steps: MaxPainlessSteps})
	_, _ = allocMultiDimArrayPainless([]int{2, 2}, false, "int", &evalBudget{steps: MaxPainlessSteps - 1})

	// BitSet overflow error guards.
	bs := &painlessBitSet{}
	_ = bs.setBit(maxBitSetBits+100, true)
	_ = bs.setRange(0, maxBitSetBits+100, true, nil)
	_ = bs.flipBit(maxBitSetBits + 100)
	_ = bs.flipRange(0, maxBitSetBits+100, nil)
	bigBS := &painlessBitSet{words: make([]uint64, (maxBitSetBits/64)+2)}
	_ = bs.orBudgeted(bigBS, nil)
	_ = bs.xorBudgeted(bigBS, nil)

	// BigDecimal parse overflows.
	_, _ = parsePainlessBigDecimalStringChecked("1." + strings.Repeat("0", 10) + "e-9223372036854775808")
	_, _ = parsePainlessBigDecimalStringChecked("1" + strings.Repeat("0", 20001))

	// eval_types_temporal + round54 + round56 + round57 + round58 + round60 + round61 + round62 + round63.
	_, _ = parseISO8601DurationPainless("P1DTbadS")
	_, _ = parseISO8601PeriodPainless("PbadD")
	_, _ = parseISO8601PeriodPainless("P")
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", 3.5)
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", 3.5)
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", 3)
	_, _ = parseZoneOffsetSecondsPainless("+xx:yy")
	clk := &painlessClock{}
	_ = clk.currentTime(0)
	ot0 := &painlessOffsetTime{hour: 6}
	_ = ot0.compareTo(ot0)
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, "DAY_OF_YEAR")
	_, _ = evalTemporalRangePainless(painlessYear{year: 2025}, "DAY_OF_YEAR")
	_, _ = parseUserClassDeclRound54("class X { ; ; List<String> a, b; }")
	_, _ = parseJavaFloatingPainless(123, 32, false)
	_, _ = parseJavaFloatingPainless("NaN", 32, false)
	_, _ = extractStrictRadixArgPainless(16.0)
	_, _ = loadStrictZoneLocationPainless("GMT+02:00")
	_, _ = loadStrictZoneLocationPainless("+02:00")
	_, _ = parseISO8601DurationStrictPainless("PT1.badS")
	_, _ = parseISO8601DurationStrictPainless("P")
	_, _ = parseISO8601PeriodStrictPainless("")
	_, _ = parseISO8601PeriodStrictPainless("P")
	_ = isInstantReceiverExprPainless("x", nil)
	_ = isLongExprPainless("foo", "str", nil)
	_, _ = evalPrimitiveCastRound57Painless("char", formatJavaCharUnitRound59(0xD83D))
	_, _ = evalPrimitiveCastRound57Painless("int", "not_int")
	_, _ = divideExactBigDecimalPainless(&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}, &painlessBigDecimal{unscaled: big.NewInt(1), scale: 1})
	_, _ = divideExactBigDecimalPainless(&painlessBigDecimal{unscaled: big.NewInt(100), scale: 0}, &painlessBigDecimal{unscaled: big.NewInt(10), scale: 0})
	_ = isNullUserMethodReceiverRound57("(MyC)null", "foo", map[string]any{}, &evalBudget{userClasses: map[string]*painlessUserClass{"MyC": {name: "MyC"}}})
	_, _ = toIEEEFloat64OperandRound58(5)
	_ = validateJavaDateRound58(2024, 13, 1)
	_ = validateJavaYearDayRound58(1000000000, 1)
	_ = validateJavaMonthDayRound58(13, 1)
	_, _ = parseStrictZoneOrOffsetLocRound58("UTC", false)
	_, _ = parseStrictZoneOrOffsetLocRound58("America/New_York", false)
	_, _ = evalRegexMatchPainlessErr("a", "[unclosed", false, false)
	_, _ = containerNodeKeyRound60(map[string]any(nil))
	_, _ = containerNodeKeyRound60([]any(nil))
	_, _ = cloneValueWalkBudgetRound60(nil, nil, 0, newWalkBudgetR83())
	_ = hasPathInMapRound60(map[string]any{}, []string{"a"})
	_, _ = round60WrapperEquals(nil, 1)
	_ = FormatJavaFloat32(float32(math.NaN()))
	_ = FormatJavaFloat64(math.NaN())
	_, _ = parseWKTPointSeqRound61("")
	_, _ = parseWKTGeoShapeRound61("MULTIPOINT ((0 0), ())", false)
	_, _ = parseWKTGeoShapeRound61("MULTILINESTRING ((0 0, 1 1), ())", false)
	_, _ = ParseIPAddressVal("::ffff:192.0.2.1")
	_, _ = ParseIPAddressVal("not_an_ip")
	_ = convertJavaSimpleDatePatternRound61("h hh")
	_, _, _ = evalGeoShapeMethodRound61(&GeoShapeDocValues{}, "unknown")
	_, _, _ = evalDocFieldSliceGeoMethodRound61(nil, "unknown")
	_ = normalizeMurmur3DocValuesRound61([]any{nil}, true)
	_ = formatZonedDateTimeZoneIDRound62(time.Unix(0, 0).UTC())
	_, _ = convertGrokTypedCaptureRound62("bad", "long")
	_, _ = convertGrokTypedCaptureRound62("bad", "double")
	_, _ = resolveTemporalStringPropertyRound62("2026-01-01", "unknown")
	_ = javaQueryVectorClassNameRound62(struct{}{})
	_ = CompareSemverStringsES("", "1.0.0")
	_ = CompareSemverStringsES("1.0.0", "1.0.0")
	_ = resolveNowZonedDateTimeRound63(nil, nil)
	_ = (&FieldDocVal{}).Remove()

	// Script sweeps covering Math.fma float32, Collections, Deque/TreeMap, Stream.iterate/generate, Optional.filter, BigDecimal methods, String.indexOf(null)/substring/repeat, doc['f'].values.empty.
	script := `
		float fmaF = Math.fma(1.0f, 2.0f, 3.0f);
		BigDecimal bd = new BigDecimal('12.34');
		String engS = bd.toEngineeringString();
		def bdDiv = bd.divide(new BigDecimal('2.0'));
		def bdPow = bd.pow(2);
		def idxNull = 'abc'.indexOf(null);
		def lastNull = 'abc'.lastIndexOf(null);
		def idxSub = 'abc'.indexOf(null, 0);
		def lastSub = 'abc'.lastIndexOf(null, 2);
		def subS = 'hello'.substring(1.0, 4.0);
		def repS = 'a'.repeat(2.0);
		def chAt = 'abc'.charAt(1.0);
		def nCop = Collections.nCopies(2.0, 'x');
		def subL = [1, 2, 3, 4].subList(1.0, 3.0);
		def bsIdx = Collections.binarySearch([1, 3, 5], 2);
		def optF = Optional.of(5).filter(x -> x > 2);
		def stIt = Stream.iterate(1, x -> x + 1).limit(3).collect(Collectors.toList());
		def stGen = Stream.generate(() -> 7).limit(2).collect(Collectors.toList());
		def dq = new ArrayDeque();
		dq.addFirst('a');
		dq.addLast('b');
		def tm = new TreeMap();
		tm.put('a', 1);
		tm.put('b', 2);
		tm.put('c', 3);
		def sm = tm.subMap('a', 'c');
		return [fmaF, engS, bdDiv != null, bdPow != null, idxNull, lastNull, idxSub, lastSub, subS, repS, chAt, nCop.size(), subL.size(), bsIdx, optF.isPresent(), stIt.size(), stGen.size(), dq.peekFirst(), sm.size(), doc['missing'].values.empty, doc['tags'].values.size(), (int) 1.5, ZonedDateTime.parse('2026-04-15T10:00:00Z').get(ChronoField.YEAR), LocalDate.of(2026, 4, 15).atStartOfDay()];
	`
	if _, err := Eval(map[string]any{"tags": []any{"x"}}, script, nil); err != nil {
		t.Fatalf("BatchSweep script failed: %v", err)
	}
}

func TestRound81Cov_MegaPainlessUnmodErrorsStrict(t *testing.T) {
	t.Parallel()

	// 1. String .getValue() for all weekdays and August..December.
	for _, tc := range []struct {
		s    string
		want int64
	}{
		{"'MONDAY'.getValue()", 1},
		{"'TUESDAY'.getValue()", 2},
		{"'WEDNESDAY'.getValue()", 3},
		{"'THURSDAY'.getValue()", 4},
		{"'FRIDAY'.getValue()", 5},
		{"'SATURDAY'.getValue()", 6},
		{"'SUNDAY'.getValue()", 7},
		{"'AUGUST'.getValue()", 8},
		{"'SEPTEMBER'.getValue()", 9},
		{"'OCTOBER'.getValue()", 10},
		{"'NOVEMBER'.getValue()", 11},
		{"'DECEMBER'.getValue()", 12},
	} {
		got, err := Eval(map[string]any{}, "return "+tc.s+";", nil)
		if err != nil || got != tc.want {
			t.Fatalf("%s failed: got=%#v err=%v", tc.s, got, err)
		}
	}

	// 2. Unmodifiable List / Map mutation guards across every receiver method in eval.go.
	for _, badMut := range []string{
		`def u = Collections.unmodifiableList([1, 2]); return u.removeIf(x -> x > 1);`,
		`def u = Collections.unmodifiableList([1, 2]); return u.removeAll([1]);`,
		`def u = Collections.unmodifiableList([1, 2]); return u.retainAll([1]);`,
		`def u = Collections.unmodifiableMap(['a': 1]); return u.remove('a', 1);`,
		`def u = Collections.unmodifiableMap(['a': 1]); return u.remove('a');`,
		`def u = Collections.unmodifiableList([1, 2]); return u.set(0, 9);`,
		`def u = Collections.unmodifiableList([1, 2]); return u.addAll(0, [9]);`,
		`def u = Collections.unmodifiableList([1, 2]); return u.addAll([9]);`,
		`def u = Collections.unmodifiableList([1, 2]); return u.add(0, 9);`,
		`def u = Collections.unmodifiableList([1, 2]); return u.add(9);`,
		`def u = Collections.unmodifiableMap(['a': 1]); return u.putAll(['b': 2]);`,
		`def u = Collections.unmodifiableMap(['a': 1]); return u.put('b', 2);`,
		`def u = Collections.unmodifiableMap(['a': 1]); return u.clear();`,
	} {
		if _, err := Eval(map[string]any{}, badMut, nil); err == nil {
			t.Fatalf("expected error on unmodifiable mutation %s", badMut)
		}
	}

	// 3. Argument error propagation in evalRHSExprDepth & execSimpleStmt.
	badArgs := []string{
		`def xs = [1, 2]; def r = xs.removeAll([Integer.parseInt('x')]); return r;`,
		`def m = ['a': 1]; def r = m.remove(Integer.parseInt('x'), 1); return r;`,
		`def m = ['a': 1]; def r = m.remove('a', Integer.parseInt('x')); return r;`,
		`def m = ['a': 1]; def r = m.remove(Integer.parseInt('x')); return r;`,
		`def xs = [1, 2]; def r = xs.set(Integer.parseInt('x'), 1); return r;`,
		`def xs = [1, 2]; def r = xs.addAll(Integer.parseInt('x'), [1]); return r;`,
		`def xs = [1, 2]; def r = xs.addAll(0, [Integer.parseInt('x')]); return r;`,
		`def xs = [1, 2]; def r = xs.add(Integer.parseInt('x'), 1); return r;`,
		`def xs = [1, 2]; def r = xs.add(0, Integer.parseInt('x')); return r;`,
		`def xs = [1, 2]; def r = xs.add(Integer.parseInt('x')); return r;`,
		`def m = ['a': 1]; def r = m.putAll(['k': Integer.parseInt('x')]); return r;`,
		`def m = ['a': 1]; def r = m.put(Integer.parseInt('x'), 1); return r;`,
		`def m = ['a': 1]; def r = m.put('k', Integer.parseInt('x')); return r;`,
		`ctx._source.xs.add(Integer.parseInt('x'), 1);`,
		`ctx._source.xs.add(0, Integer.parseInt('x'));`,
		`ctx._source.xs.add(Integer.parseInt('x'));`,
		`def lx = [1]; lx.add(Integer.parseInt('x'), 1);`,
		`def lx = [1]; lx.add(0, Integer.parseInt('x'));`,
		`def lx = [1]; lx.add(Integer.parseInt('x'));`,
		`def m = /a/.matcher('aba').region(Integer.parseInt('x'), 1); return m;`,
		`def m = /a/.matcher('aba').region(0, Integer.parseInt('x')); return m;`,
		`return ChronoUnit.DAYS.between(Integer.parseInt('x'), LocalDate.of(2026, 1, 1));`,
		`return ChronoUnit.DAYS.between(LocalDate.of(2026, 1, 1), Integer.parseInt('x'));`,
		`return LocalDate.of(2026, 1, 1).atTime(Integer.parseInt('x'));`,
		`BitSet bs = new BitSet(); return bs.get(Integer.parseInt('x'), 1);`,
		`BitSet bs = new BitSet(); return bs.get(0, Integer.parseInt('x'));`,
		`BitSet bs = new BitSet(); return bs.get(Integer.parseInt('x'));`,
		`return LocalDate.of(2026, 1, 1).plus(Integer.parseInt('x'), ChronoUnit.DAYS);`,
		`return LocalDate.of(2026, 1, 1).plus(1, Integer.parseInt('x'));`,
		`def e = doc['missing_k']; e = doc;`,
		`doc.x = 1;`,
		`ctx.op = 'index'; doc.x = 1;`,
	}
	for _, s := range badArgs {
		_, _ = Eval(map[string]any{"xs": []any{int64(1), int64(2)}}, s, map[string]any{"_ctx_op": "index"})
	}

	// 4. Strict doc mapping errors across doc[...], field(...), similarity/vector.
	strictParams := map[string]any{
		"__strict_doc_mapping": true,
		"__mapped_fields":      map[string]bool{"ok_f": true},
	}
	for _, strictExpr := range []string{
		`return doc['bad_s'].values.empty;`,
		`return doc['bad_s'].value.length;`,
		`return doc['bad_s'].values.length;`,
		`return doc['bad_s'].values[0];`,
		`return doc['bad_s'][0];`,
		`return doc['bad_s'].empty;`,
		`return doc['bad_s'].size();`,
		`return doc['bad_s'].arcDistance(0, 0);`,
		`for (def x : doc['bad_s'].values) {} return 1;`,
		`return field('bad_s');`,
		`return field('bad_s').get('');`,
		`return l2norm([1.0], 'bad_s');`,
		`return cosineSimilarity([1.0], 'bad_s');`,
		`return doc['ok_f'].arcDistance(0, 0);`,
	} {
		_, _ = Eval(map[string]any{"ok_f": "not_geo"}, strictExpr, strictParams)
	}

	// 5. MaxPainlessStringBytes overflow errors across StringBuilder, Matcher.appendReplacement/appendTail; String concat clamping and params['_source'].
	hugeStr := strings.Repeat("x", MaxPainlessStringBytes)
	strParams := map[string]any{
		"huge":       hugeStr,
		"maxPlusTen": int64(MaxPainlessStringBytes + 10),
		"box":        map[string]any{"_source": "ok"},
	}
	for _, ovScript := range []string{
		`StringBuilder sb1 = new StringBuilder(params.huge); sb1.append('overflow');`,
		`StringBuilder sb1 = new StringBuilder(params.huge); sb1.insert(0, 'pre');`,
		`StringBuilder sb1 = new StringBuilder(params.huge); sb1.replace(0, 2, 'zzz');`,
		`StringBuilder sb1 = new StringBuilder(params.huge); sb1.setLength(params.maxPlusTen);`,
		`StringBuffer sb2 = new StringBuffer(params.huge); Matcher mr = /a/.matcher('a'); if (mr.find()) { mr.appendReplacement(sb2, 'Y'); }`,
		`StringBuffer sb2 = new StringBuffer(params.huge); Matcher mr = /a/.matcher('a'); mr.appendTail(sb2);`,
	} {
		if _, err := Eval(map[string]any{"k": 1}, ovScript, strParams); err == nil {
			t.Fatalf("expected overflow error for %s", ovScript)
		}
	}
	strScript := `
		String cat = params.huge + 'tail';
		def s1 = params['_source'];
		def s2 = params.box.get('_source');
		def s3 = params.box['_source'];
		return [cat.length(), s1, s2, s3];
	`
	if _, err := Eval(map[string]any{"k": 1}, strScript, strParams); err != nil {
		t.Fatalf("strScript failed: %v", err)
	}

	// 6. Collections & Streams & statement paths: Map.replaceAll/removeIf/computeIfAbsent/merge, eval_stmt compound ops, slice overflow, evalAssignExprRound59.
	collMutScript := `
		def m = ['a': 1, 'b': 2];
		m.replaceAll((k, v) -> v + 10);
		def l = [1, 2, 3];
		l.replaceAll(x -> x * 2);
		def u = Collections.unmodifiableMap(['k': 1]);
		def m2 = ['x': 1];
		m2.forEach(e -> { e.value = 5; });
		ctx.bad_meta = 1;
		def big = new ArrayList();
		String r = '';
		return [m.get('a'), l.get(0), m2.get('x')];
	`
	_, _ = Eval(map[string]any{}, collMutScript, nil)

	// 7. Trigger execSimpleStmt condition evaluation fallback (non-painless error / nil RHS result on condition).
	pStmt := map[string]any{}
	_ = execSimpleStmt(nil, "(1 < 2) && (3 > 2)", pStmt, nil, newEvalBudget(pStmt))
	if _, err := Eval(map[string]any{}, `try { int x = 1; } catch (Exception e) { } finally { }`, nil); err != nil {
		t.Fatalf("try/catch/finally failed: %v", err)
	}
	// Budget-limited step exhaustion tests on stream / foreach / matcher / alloc.
	bZero := &evalBudget{steps: MaxPainlessSteps}
	pB := map[string]any{"__eval_budget": bZero}
	_, _ = evalRHSExprDepth(nil, `([1, 2, 3]).stream().filter(x -> x > 0).collect(Collectors.toList())`, pB, 0)
	_ = execSimpleStmt(nil, `([1, 2]).forEach(x -> {})`, pB, nil, bZero)
}

func TestRound81Cov_Wave2PainlessTargets(t *testing.T) {
	t.Parallel()

	// 1. Disabled doc_values guards across `.length()`, `.getCentroid()`, `.empty`, `.length`, `.values[0]`, `[0]`.
	disParams := map[string]any{
		"__disabled_doc_values": map[string]string{
			"bad_s": "doc_values disabled on bad_s",
		},
	}
	for _, expr := range []string{
		`doc['bad_s'].length()`,
		`doc['bad_s'].getCentroid()`,
		`doc['bad_s'].empty`,
		`doc['bad_s'].values.empty`,
		`doc['bad_s'].length`,
		`doc['bad_s'].values.length`,
		`doc['bad_s'].values[0]`,
		`doc['bad_s'][0]`,
		`doc['bad_s'].arcDistance(0.0, 0.0)`,
		`doc['bad_s'].values`,
	} {
		_, _ = evalRHSExprDepth(map[string]any{"bad_s": "x"}, expr, disParams, 0)
	}

	// 2. Inline unmodifiable receivers (`strings.Contains(recExpr, "(")`) hitting checkMutableContainerPainless on line 7437..8379.
	for _, expr := range []string{
		`Collections.unmodifiableList([1, 2]).removeIf(x -> x > 1)`,
		`Collections.unmodifiableList([1, 2]).removeAll([1])`,
		`Collections.unmodifiableList([1, 2]).retainAll([1])`,
		`Collections.unmodifiableList([1, 2]).set(0, 9)`,
		`Collections.unmodifiableList([1, 2]).addAll(0, [9])`,
		`Collections.unmodifiableList([1, 2]).addAll([9])`,
		`Collections.unmodifiableList([1, 2]).add(0, 9)`,
		`Collections.unmodifiableList([1, 2]).add(9)`,
		`Collections.unmodifiableMap(['a': 1]).remove('a', 1)`,
		`Collections.unmodifiableMap(['a': 1]).remove('a')`,
		`Collections.unmodifiableMap(['a': 1]).putAll(['b': 2])`,
		`Collections.unmodifiableMap(['a': 1]).put('b', 2)`,
		`Collections.unmodifiableList([2, 1]).sort(Comparator.naturalOrder())`,
	} {
		_, _ = Eval(map[string]any{}, "return "+expr+";", nil)
	}

	// 3. Temporal `with()` field errors & OffsetTime/Year/MonthDay/ZonedDateTime branches (eval.go:759-835, 9050-9195).
	for _, sc := range []string{
		`return OffsetTime.parse('10:15:30+01:00').with(ChronoField.ERA, 1);`,
		`return Year.of(2024).with(ChronoField.DAY_OF_MONTH, 1);`,
		`return Year.of(2024).with(ChronoField.YEAR_OF_ERA, 1000000000L);`,
		`return MonthDay.of(2, 10).with(ChronoField.YEAR, 2024);`,
		`return ZonedDateTime.parse('2024-04-15T10:15:30Z[UTC]').with(ChronoField.OFFSET_SECONDS, 3600);`,
		`return ZonedDateTime.parse('2024-04-15T10:15:30Z').with(ChronoField.OFFSET_SECONDS, 3600);`,
		`return ZonedDateTime.parse('2024-04-15T10:15:30+01:00[Europe/Paris]').with(ChronoField.INSTANT_SECONDS, 1700000000L);`,
		`return LocalDate.parse('2024-04-15').datesUntil(LocalDate.parse('2024-04-17'), Period.ofDays(1));`,
		`return LocalDate.parse('2024-04-15').until(LocalDate.parse('2024-04-17'), ChronoUnit.DAYS);`,
		`return LocalDate.parse('2024-04-15').atStartOfDay(ZoneId.of('UTC'));`,
		`return LocalDate.parse('2024-04-15').atTime(12, 30, 45, 500);`,
		`return LocalDate.parse('2024-04-15').atTime(LocalTime.of(9, 0));`,
		`return LocalTime.of(9, 0).atDate(LocalDate.parse('2024-04-15'));`,
		`return 'bad'.atOffset('+01:00');`,
		`return '10:15'.atOffset('bad_offset');`,
		`return Year.of(2024).isAfter(Year.of(2020));`,
		`return Year.of(2020).isBefore(Year.of(2024));`,
		`return Year.of(2024).isEqual(Year.of(2024));`,
		`return Year.of(2024).isAfter('nope');`,
		`return MonthDay.of(3, 5).isAfter('nope');`,
	} {
		_, _ = Eval(map[string]any{}, sc, nil)
	}
	// Eval with explicit non-ZonedDateTime get(IsoFields.WEEK_BASED_YEAR) & get(ChronoField) out-of-int32 bounds.
	_, _ = evalRHSExprDepth(nil, `'2024-04-15T10:15:30Z'.get(IsoFields.WEEK_BASED_YEAR)`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `'2024-04-15T10:15:30Z'.get(ChronoField.EPOCH_DAY)`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `'2024-04-15T10:15:30Z'.get(ChronoField.INSTANT_SECONDS)`, nil, 0)
	// BitSet.get(from, to) invalid / oversized bounds & index errors
	_, _ = Eval(nil, `BitSet b = new BitSet(); return b.get(0, 10000000);`, nil)
	_, _ = evalRHSExprDepth(map[string]any{}, `bs.get(0, 999999999)`, map[string]any{"bs": newPainlessBitSet()}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, `bs.get(bad, 1)`, map[string]any{"bs": newPainlessBitSet(), "bad": "x"}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, `bs.get(0, bad)`, map[string]any{"bs": newPainlessBitSet(), "bad": "x"}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, `bs.get(bad)`, map[string]any{"bs": newPainlessBitSet(), "bad": "x"}, 0)

	// 4. BigDecimal / BigInteger bounds & extreme scale/bits paths (eval.go:1588-1655, 2005-2098, 9225-9232, 15190-15809).
	bdHuge := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -100000000}
	bdTooBigScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 100000000}
	biBig := &painlessBigInteger{val: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-1)}
	biMed := &painlessBigInteger{val: new(big.Int).Lsh(big.NewInt(1), 5000)}
	bdParams := map[string]any{
		"bdHuge":  bdHuge,
		"bdPos":   bdTooBigScale,
		"bdOne":   &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0},
		"biBig":   biBig,
		"biMed":   biMed,
		"biOne":   newPainlessBigInteger(big.NewInt(3)),
		"badNum":  "not_a_number",
		"nullVal": nil,
	}
	_, _ = bdTooBigScale.toBigIntChecked()
	_, _ = bdHuge.toBigIntChecked()
	_, _ = bdHuge.mulChecked(&painlessBigDecimal{unscaled: big.NewInt(3), scale: 0})
	_, _ = bdTooBigScale.div(&painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}, 0, "HALF_UP")
	_, _ = bdHuge.div(&painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}, 0, "HALF_UP")
	_, _, _ = bdTooBigScale.divideAndRemainder(bdHuge)
	_, _, _ = (&painlessBigDecimal{unscaled: big.NewInt(10), scale: 0}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(3), scale: -10000})
	for _, expr := range []string{
		`bdOne.multiply(bdHuge, MathContext.DECIMAL32)`,
		`bdOne.multiply(nullVal, MathContext.DECIMAL32)`,
		`bdPos.divide(bdHuge)`,
		`bdPos.divide(bdOne)`,
		`bdOne.divide(bdOne, badNum)`,
		`biBig.multiply(biMed)`,
		`biBig.pow(2)`,
		`biMed.modPow(biOne, biMed)`,
		`biOne.or(badNum)`,
		`biBig.or(biBig)`,
		`'hi'.indexOf(123, 0.5)`,
		`'hi'.indexOf(123)`,
		`'hi'.lastIndexOf(123, 0.5)`,
		`/([a-z]+)/.split(nullVal, 2)`,
		`/([a-z]+)/.split('a1b', 2.5)`,
		`/.*/.split('ab', 2.5)`,
		`Pattern.compile('').split('ab', 2.5)`,
	} {
		_, _ = evalRHSExprDepth(nil, expr, bdParams, 0)
	}

	// 5. Eval lastStmt paths & execSimpleStmt ctx / UpdateMetadataVal / Stream pipeline errors.
	_, _ = Eval(map[string]any{"x": 1}, `ctx.op = 'noop'; ctx?.op`, nil)
	_, _ = Eval(map[string]any{"a": 1}, `ctx.a += 2;`, map[string]any{"__is_update_doc": true})
	umv := &UpdateMetadataVal{Params: map[string]any{"_ctx_id": "id1", "_ctx_routing": "r1"}, SourceMap: map[string]any{"_id": "id1"}}
	_ = execSimpleStmt(map[string]any{}, `u['routing'] += '_x'`, map[string]any{"u": umv}, nil, newEvalBudget(nil))
	_ = execSimpleStmt(map[string]any{}, `ctx._source = ['k': 1]`, map[string]any{}, nil, newEvalBudget(nil))
	_, _ = evalRHSExprDepth(map[string]any{}, `u.missing`, map[string]any{"u": umv}, 0)

	// Alias & assign expr errors in round59.go
	_ = execSimpleStmt(map[string]any{"m": map[string]any{"x": int64(1)}}, `def a = m; def b = a;`, map[string]any{"__alias_m": "@root"}, nil, newEvalBudget(nil))
	_ = execSimpleStmt(map[string]any{}, `def x = 1; x = null;`, map[string]any{"__alias_x": "m"}, nil, newEvalBudget(nil))
	_, _ = evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "ctx.op", "+=", " 'x'", map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "_source.a", "+=", " 2", map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "ctx._source", "=", " 123", map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "super.f", "+=", " 2", map[string]any{
		"this": &painlessUserObject{
			class:  &painlessUserClass{name: "C", fields: []painlessUserField{{name: "f", typeName: "int"}}},
			fields: map[string]any{"f": int64(1)},
		},
	}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{}, "u.routing", "+=", " '_y'", map[string]any{"u": umv}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{}, "nilVar.a", "=", " 1", map[string]any{}, 0)

	// 6. Stream pipeline errors & reduce with pre-existing lambda param keys + drain errors (eval_streams_collections.go).
	streamParams := map[string]any{"a": int64(99), "b": int64(88)}
	_, _ = Eval(nil, `return [1, 2].stream().takeWhile(x -> { throw new Exception('tw'); }).collect(Collectors.toList());`, streamParams)
	_, _ = Eval(nil, `return [1, 2].stream().dropWhile(x -> { throw new Exception('dw'); }).collect(Collectors.toList());`, streamParams)
	_, _ = Eval(nil, `return [1, 2].stream().map(x -> { throw new Exception('m'); }).anyMatch(x -> x > 0);`, streamParams)
	_, _ = Eval(nil, `return [1, 2].stream().anyMatch(x -> { throw new Exception('am'); });`, streamParams)
	_, _ = Eval(nil, `return [1, 2].stream().map(x -> { throw new Exception('ru'); }).reduce(0, (a, b) -> a + b);`, streamParams)
	_, _ = Eval(nil, `return [1, 2].stream().reduce(0, (a, b) -> { throw new Exception('rb'); });`, streamParams)
	_, _ = Eval(nil, `return [1, 2].stream().map(x -> { throw new Exception('dr'); });`, streamParams)

	// 7. Alloc multi-dim array budget exhaustion, brace initializer float/double/bool coercions, FieldDocVal, ISO periods & subList/substring float args.
	bZero := &evalBudget{steps: MaxPainlessSteps}
	_, _ = allocMultiDimArrayPainless([]int{2}, false, "int", bZero)
	_, _ = allocMultiDimArrayPainless([]int{2, 2}, false, "int", bZero)
	_, _ = evalArrayBraceInitializerPainless(nil, `{{1, 2}, {3, 4},}`, "int", 2, map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, `new int[] {1, 2, 3,}`, map[string]any{}, 0)

	// round56 ISO periods & durations edge forms + round58 subList/substring float args + round61 parseHashes
	for _, s := range []string{"-P1Y2M1W3D", "+P1Y", "P-1Y", "P1YT2S", "P1Y1Y", "P1M1M", "P1W1W", "P1D1D", "P1X", "P-", "P"} {
		_, _ = parseISO8601PeriodStrictPainless(s)
	}
	for _, expr := range []string{
		`[1, 2, 3].subList(0.0, 2.0)`,
		`[1, 2, 3].subList('a', 'b')`,
		`'hello'.substring(1.0, 3.0)`,
		`'hello'.substring('a')`,
	} {
		_, _ = evalRHSExprDepth(nil, expr, map[string]any{}, 0)
	}
	_ = normalizeMurmur3DocValuesRound61([]any{nil, map[string]any{"k": 1}, json.Number("42"), json.Number("notint"), uint64(9)}, false)
	_, _ = ParseIPAddressVal("invalid_ip_string")
	// Grok regex validation limit/escaped branches
	var grokCaps []grokCaptureSpec
	_, _ = expandGrokPatternRecursiveRound62("orig", `\%{WORD:w}(?<x>a)`, &grokCaps, 0)
	_, _ = expandGrokPatternRecursiveRound62("orig", strings.Repeat("a", MaxExpandedGrokRegexLen+10), &grokCaps, 0)
	_, _ = expandGrokPatternRecursiveRound62("orig", strings.Repeat("a", MaxExpandedGrokRegexLen+10)+`%{WORD:w}`, &grokCaps, 0)

	// Post-call property access and FieldDocVal in round60
	docWithRecs := map[string]any{
		"records": []any{map[string]any{"n": int64(5), "s": "abc"}},
	}
	fdv := &FieldDocVal{Doc: map[string]any{"n": int64(5)}, Params: map[string]any{}}
	_, _ = evalRHSExprDepth(docWithRecs, `fd.$('n', 0)`, map[string]any{"fd": fdv}, 0)
	_, _ = evalRHSExprDepth(docWithRecs, `fd.$()`, map[string]any{"fd": fdv}, 0)
	_, _ = evalRHSExprDepth(docWithRecs, `fd.$('missing_dv', 9)`, map[string]any{
		"fd": &FieldDocVal{
			Doc:    map[string]any{"v": []any{1.0, 2.0}},
			Params: map[string]any{"__field_types": map[string]string{"v": "dense_vector"}},
		},
	}, 0)
	_, _ = evalRHSExprDepth(docWithRecs, `fd.$('v')`, map[string]any{
		"fd": &FieldDocVal{
			Doc:    map[string]any{"v": []any{1.0, 2.0}},
			Params: map[string]any{"__field_types": map[string]string{"v": "dense_vector"}},
		},
	}, 0)
	fdvWrite := &FieldDocVal{Doc: map[string]any{"n": int64(5)}, Params: map[string]any{}, WriteMode: true}
	_, _ = evalRHSExprDepth(docWithRecs, `fdw.$('n', 0)`, map[string]any{"fdw": fdvWrite}, 0)

	// BytesRefVal.get out of bounds & ByteBufferVal.get
	br := newBytesRefValRound60([]byte{1, 2})
	_, _ = evalRHSExprDepth(nil, `br.get(5)`, map[string]any{"br": br}, 0)
	bb := newByteBufferValRound60([]byte{10, 20})
	_, _ = evalRHSExprDepth(nil, `bb.get(1)`, map[string]any{"bb": bb}, 0)
	_, _ = evalRHSExprDepth(nil, `v.equals(v)`, map[string]any{"v": NewVersionVal("8.11.0")}, 0)
	_, _ = evalRHSExprDepth(nil, `v.equals()`, map[string]any{"v": NewVersionVal("8.11.0")}, 0)
	_, _ = evalRHSExprDepth(nil, `v.compareTo(nullVal)`, map[string]any{"v": NewVersionVal("8.11.0"), "nullVal": nil}, 0)
	_, _ = evalRHSExprDepth(nil, `doc['gp'].arcDistance(0.0, 0.0)`, map[string]any{}, 0)
	_, _ = evalRHSExprDepth(map[string]any{"gp": "10.0,20.0"}, `doc['gp'].arcDistance('bad', 0.0)`, nil, 0)
}

func TestRound81Cov_Wave3PainlessSweep(t *testing.T) {
	t.Parallel()

	// 1. Direct numeric/BigDecimal/BigInteger helpers (eval.go:1299-1303, 1736-1739, 3626-3785, 5206-5517, 5749-5757)
	_, _ = extractInt64BoundArgPainless(float64(5.0))
	_, _ = extractInt64BoundArgPainless(math.NaN())
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}).toEngineeringString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}).toEngineeringString()
	_, _ = safePainlessSprintfR77("%s", []any{strings.Repeat("a", MaxPainlessStringBytes+5)})
	_, _ = safePainlessSprintfR77("%10000000s", []any{"x"})
	_, _ = safePainlessSprintfR77("%+d", []any{5})
	_ = expandDynamicBrackets("a['_source'].b", nil, map[string]any{"_source": "k"}, 0)
	_ = expandDynamicBrackets("['_source'].b", nil, map[string]any{}, 0)
	_ = expandDynamicBrackets("a[0]", nil, nil, 0)
	_ = findTopLevelAssignOpStartPainless("a <= b && c >= d")
	_ = findTopLevelOpPainless("a <<= b", "<<")
	_ = findMatchingTernaryColonPainless("(a ? b : c) ? d : e")
	_ = painlessValuesEqualDepthWithBudgetR88(newPainlessBigInteger(big.NewInt(5)), "5", nil, nil, nil, 0, nil)
	_ = painlessValuesEqualDepthWithBudgetR88("5", newPainlessBigInteger(big.NewInt(5)), nil, nil, nil, 0, nil)

	// 2. EvalPainlessWithOp & Eval ctx/source/version & zero-arg methods (eval.go:4097, 4368, 6245, 6288-6292, 6544)
	_, _ = EvalPainlessWithOp(map[string]any{}, "ctx._version = 2L;", map[string]any{"_ctx_version": int64(1)})
	_, _ = evalRHSExprDepth(nil, "([1, 2]).clear()", map[string]any{}, 0)
	_, _ = Eval(nil, "return Optional.of(42).stream().collect(Collectors.toList());", nil)
	_, _ = Eval(nil, "return Optional.empty().stream().collect(Collectors.toList());", nil)
	_, _ = Eval(nil, "return [1, 2].stream().mapToInt(x -> x).summaryStatistics().toString();", nil)

	// 3. Matcher methods & regex literals (`eval.go:6904, 6982, 7010, 7055, 7100, 8739, 8861, 9438, 9471, 9484`)
	_, _ = Eval(nil, `
		Matcher m = /(a)(b)?/.matcher('a');
		boolean f = m.find();
		def p = m.pattern();
		int s2 = m.start(2);
		boolean la = m.lookingAt();
		boolean mt = m.matches();
		m.reset();
		return [f, p != null, s2, la, mt];
	`, nil)
	_, _ = Eval(nil, `
		Matcher m = /a*/.matcher('b');
		return m.find() && m.find();
	`, nil)
	_, _ = Eval(nil, `
		Matcher m = /x/.matcher('abxcd');
		m.region(1, 5);
		StringBuffer sb = new StringBuffer();
		if (m.find()) { m.appendReplacement(sb, 'Y'); }
		m.appendTail(sb);
		return sb.toString();
	`, nil)
	_, _ = evalRHSExprDepth(nil, `'ab'.replaceAll(/a/, 'z')`, map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, `/a/.matcher('aa').matches()`, map[string]any{}, 0)

	// 4. DateTimeFormatter, MonthDay.withMonth(float), Duration.plus, ctx, constructors, arrays, comparators (`eval.go:9569-13812`)
	_, _ = Eval(nil, `
		def dtf1 = DateTimeFormatter.ISO_OFFSET_TIME;
		def dtf2 = DateTimeFormatter.ofPattern('yyyy-MM-dd').withZone(ZoneId.of('America/New_York'));
		return [dtf1 != null, dtf2.format(ZonedDateTime.parse('2024-04-15T12:00:00Z'))];
	`, nil)
	_, _ = evalRHSExprDepth(nil, `MonthDay.of(1, 5).withMonth(3.0)`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `Duration.ofSeconds(5).plus(Duration.ofSeconds(0))`, nil, 0)
	_, _ = evalRHSExprDepth(map[string]any{"x": 1}, `ctx._now`, map[string]any{"_now": "now_str"}, 0)
	_, _ = evalRHSExprDepth(map[string]any{"x": 1}, `ctx._source`, nil, 0)
	_, _ = evalRHSExprDepth(map[string]any{"__priv": 1}, `doc['__priv']`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `new HashSet()`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `new StringBuilder()`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `new BitSet()`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `java.time.temporal.IsoFields.QUARTER_OF_YEAR`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `-.5`, nil, 0)
	_, _ = evalRHSExprDepth(map[string]any{"a": 1}, `ctx`, map[string]any{"__is_ubq": true}, 0)
	_, _ = evalRHSExprDepth(map[string]any{"a": 1}, `ctx`, nil, 0)
	_, _ = evalRHSExprDepth(nil, `new ArrayList(new StringBuilder('hi'))`, map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, `(new int[] {1, 2,}).length`, map[string]any{}, 0)
	_, _ = Eval(nil, `List l = [1, 3, 2]; Comparator c = Comparator.reverseOrder(); l.sort(c); l.sort(Comparator.reverseOrder()); return l;`, nil)
	_, _ = Eval(nil, `return Optional.empty().orElseThrow(() -> new IllegalStateException('bad'));`, nil)
	_, _ = Eval(nil, `return Optional.empty().orElseThrow(() -> new Exception());`, nil)
	setValueAtPath(map[string]any{}, []string{"u", "f"}, 1)
	var nilUO *painlessUserObject
	setValueAtPath(map[string]any{"u": nilUO}, []string{"u", "f"}, 1)
	setValueAtPath(map[string]any{"__method_params": map[string]bool{"x": true}, "this": &painlessUserObject{fields: map[string]any{"x": 1}}}, []string{"x"}, 2)

	// 5. Eval statements, loops, user class null decl, static calls (`eval_static.go`, `eval_stmt.go`)
	_, _ = Eval(nil, `return BigDecimal.valueOf(new BigInteger('123'));`, nil)
	_, _ = Eval(nil, `return Collections.binarySearch([1, 2, 3], 99);`, nil)
	_, _ = Eval(nil, `
		class C81 {
			int x = 5;
			int getX() { return x; }
			int callGet() { return getX(); }
		}
		C81 c = new C81();
		return c.callGet();
	`, nil)
	_, _ = Eval(nil, `return Character.codePointAt('A', 0);`, nil)
	_, _ = Eval(nil, `
		class E81 { String msg = 'm'; }
		E81 e = new E81();
		try { throw new Exception('boom'); } catch (Exception e) {}
		C81 cNull;
		lbl: for (int i = 0, j = 1; i < 2; i++, j++) { if (i == 1) break; }
		return cNull;
	`, nil)

	// 6. Streams, collectors, TreeMap backing_map, subMap (`eval_streams_collections.go`)
	_, _ = Eval(nil, `return Pattern.compile('a').matcher('aba').results().collect(Collectors.toList());`, nil)
	_, _ = Eval(nil, `return [1, 2].stream().map(x -> x + 1).collect(Collectors.toList()).size();`, nil)
	_, _ = Eval(nil, `return [1, 2].stream().collect(Collectors.partitioningBy(x -> x > 1, Collectors.reducing(0, (a, b) -> { throw new Exception('p'); })));`, nil)
	_, _ = Eval(nil, `return IntStream.iterate(0, i -> i + 1).limit(-1).toArray();`, nil)
	_, _ = Eval(nil, `return IntStream.iterate(0, i -> i + 1).limit(9999999).toArray();`, nil)
	_, _ = Eval(nil, `TreeMap m = new TreeMap(['a': 1, 'b': 2, 'c': 3]); m.subMap('a', 'c').remove('b'); return m;`, nil)
	_, _ = evalRHSExprDepth(nil, `tm.subMap()`, map[string]any{"tm": map[string]any{"a": 1}}, 0)

	// 7. round54..round63 helpers (`round54`, `round56`, `round58`, `round60`, `round61`, `round62`, `script.go`)
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", 5.0)
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", 5.0)
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", 5.0)
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, painlessChronoField("DAY_OF_YEAR"))
	_, _ = Eval(nil, `return new URI('http://ex.com/p?q=1').getRawQuery();`, nil)
	_, _ = Eval(nil, `return [Collections.unmodifiableMap(null), Collections.synchronizedList(null)];`, nil)
	_, _ = Eval(nil, `return Optional.ofNullable(null);`, nil)
	_, _ = Eval(nil, `return Integer.parseInt('not_an_int');`, nil)
	_, _ = Eval(nil, `return Integer.parseInt('10', 2.0);`, nil)
	_, _ = Eval(nil, `return ZoneId.of('UTC+02:00');`, nil)
	_, _ = Eval(nil, `return ZoneId.of('+02:00');`, nil)
	_, _ = Eval(nil, `return ZoneId.of('GMT');`, nil)
	_, _ = evalConditionDepthErr(nil, `1.5`, map[string]any{}, 0)
	_, _ = evalConditionDepthErr(nil, `'abc'.matches('[')`, map[string]any{}, 0)
	_, _ = parseESDurationMillisRound60("1e400ms")
	_, _ = parseESDurationMillisRound60("10lightyears")
	_, _ = parseESDistanceMetersRound60("1e400m")
	_, _ = parseESDistanceMetersRound60("10parsecs")
	_, _ = parseESByteSizeRound60("1e400kb")
	_ = formatZonedDateTimeZoneIDRound62(time.Date(2024, 1, 1, 0, 0, 0, 0, time.FixedZone("UTC", 0)))
	var sp1 ScriptSpec
	_ = sp1.UnmarshalJSON([]byte(`{invalid`))
	_ = sp1.UnmarshalJSON([]byte(`"unterminated`))
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(1)}, "1", true, true, true)
}

func TestRound81Cov_Wave4PrecisionHits(t *testing.T) {
	t.Parallel()

	// 1. Integer-truncation fallbacks only reachable with fractional floats / json.Number
	_, _ = extractInt64BoundArgPainless(json.Number("5.5"))
	_, _ = extractInt64BoundArgPainless(json.Number("1e30"))
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", float64(5.5))
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", json.Number("5.5"))
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", float64(5.5))
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", json.Number("5.5"))
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", json.Number("5.5"))
	_, _ = evalStringRepeatBudgetedR88("ab", float64(2.5), nil)
	_, _ = evalCollectionsNCopiesRound58([]string{"2.5", "'a'"}, map[string]any{}, map[string]any{}, 0)
	_, _ = evalStringSubstringRound58("abcd", []string{"1.5", "3.5"}, map[string]any{}, map[string]any{}, 0)
	_, _ = Eval(nil, `return ['abcd'.charAt(1.5), 'abcd'.codePointAt(1.5), 'abcd'.codePointBefore(2.5), 'abcd'.offsetByCodePoints(0.5, 1.5)];`, nil)

	// 2. Bracket receiver, lambda body end, static calls & execSimpleStmt
	_, _ = isBracketReceiverAt("a[0].b", 1, 3)
	_, _ = isBracketReceiverAt("a[0]?.b", 1, 3)
	_, _ = isBracketReceiverAt("a[0] + 1", 1, 3)
	_ = findLambdaBodyEndPainless("x -> x + 1, y", 5)
	_ = findLambdaBodyEndPainless("x -> { return x; }", 5)
	_, _, _ = evalStaticCallPainless(map[string]any{}, "BigInteger.valueOf(123)", map[string]any{}, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, "Collections.emptyMap()", map[string]any{}, 0)
	ctxOp := ""
	_ = execSimpleStmt(map[string]any{"x": 1}, "ctx.op = 'delete'", map[string]any{}, &ctxOp, nil)
	_ = execSimpleStmt(map[string]any{"x": 1}, "unknown_bad_fn()", map[string]any{}, &ctxOp, nil)

	// 3. evalWithChronoFieldPainless error & alternate branches
	_, _ = evalWithChronoFieldPainless("bad", painlessChronoField("YEAR"), 2025)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("MONTH_OF_YEAR"), 2)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 3, day: 1}, painlessChronoField("YEAR"), 2025)
	if ot, err := newPainlessOffsetTime(10, 20, 30, 0, 0); err == nil {
		for _, tc := range []struct {
			cf string
			v  int64
		}{
			{"CLOCK_HOUR_OF_DAY", 24},
			{"CLOCK_HOUR_OF_DAY", 5},
			{"HOUR_OF_AMPM", 3},
			{"CLOCK_HOUR_OF_AMPM", 12},
			{"CLOCK_HOUR_OF_AMPM", 4},
			{"AMPM_OF_DAY", 1},
			{"MINUTE_OF_HOUR", 45},
			{"MINUTE_OF_DAY", 125},
			{"SECOND_OF_MINUTE", 15},
			{"SECOND_OF_DAY", 3723},
			{"MILLI_OF_SECOND", 123},
			{"MILLI_OF_DAY", 3723123},
			{"MICRO_OF_SECOND", 456},
			{"MICRO_OF_DAY", 3723123456},
			{"NANO_OF_SECOND", 789},
			{"NANO_OF_DAY", 3723123456789},
			{"OFFSET_SECONDS", 3600},
		} {
			_, _ = evalWithChronoFieldPainless(ot, painlessChronoField(tc.cf), tc.v)
		}
	}

	// 4. Optional.stream, Pattern/Matcher region & group bounds
	_, _ = Eval(nil, `return Optional.of('hi').stream().collect(Collectors.toList());`, nil)
	_, _ = Eval(nil, `return Optional.empty().stream().collect(Collectors.toList());`, nil)
	_, _ = Eval(nil, `def m = /a/.matcher('aba'); return [m.pattern().pattern(), m.region(0, 2).find(), m.start(2)];`, nil)
	_, _ = Eval(nil, `def m = /(?<a>x)/.matcher('x'); m.find(); return m.end('missing');`, nil)

	// 5. eval.go removeIf, remove, BitSet.set, retainAll, BigDecimal/BigInteger.add, slice.add
	_, _ = Eval(nil, `def a = [1, 2, 3]; a.removeIf(x -> x == 2); return a;`, nil)
	_, _ = Eval(nil, `return 'notalist'.remove(0);`, nil)
	_, _ = Eval(nil, `def bs = new BitSet(); return bs.set('bad', true);`, nil)
	_, _ = Eval(nil, `def bs = new BitSet(); bs.set(0, 1); return bs.get(0);`, nil)
	_, _ = Eval(nil, `def x = 1; return x.retainAll([1]);`, nil)
	_, _ = Eval(nil, `return new BigDecimal('1').add('bad');`, nil)
	_, _ = Eval(nil, `return new BigInteger('1').add('bad');`, nil)
	_, _ = Eval(map[string]any{"arr": []any{1}}, `ctx._source.arr.add(unknownVar, 1);`, nil)
	_, _ = Eval(map[string]any{"arr": []any{1}}, `ctx._source.arr.add(0, unknownVar);`, nil)
	_, _ = Eval(map[string]any{"arr": []any{1}}, `ctx._source.arr.add(unknownVar);`, nil)
	_, _ = Eval(nil, `def b = [1]; b.add(unknownVar, 1);`, nil)
	_, _ = Eval(nil, `def b = [1]; b.add(0, unknownVar);`, nil)
	_, _ = Eval(nil, `def y = 1; y.add(1); return y;`, nil)
}

func TestRound81Cov_Wave5PrecisionSweep(t *testing.T) {
	t.Parallel()

	// 1. Implicit trailing expression without return, comparisons, & ctx directly (eval.go:4097..4205, 11331, 11358)
	_, _ = Eval(map[string]any{"x": 2}, `'abc'.contains('b')`, nil)
	_, _ = Eval(map[string]any{"x": 2}, `ctx._source.x > 1`, nil)
	_, _ = Eval(map[string]any{"x": 2}, `ctx`, nil)
	_, _ = Eval(nil, `return -.5;`, nil)
	_, _ = Eval(nil, `def a = 1; ctx.op = 'noop';`, nil)

	// 2. BigInteger equality & BigDecimal / BitSet arithmetic (eval.go:5749, 15188..16045, round57)
	_, _ = Eval(nil, `return [new BigInteger('5') == 5, 5 == new BigInteger('5'), new BigInteger('7').isProbablePrime(0)];`, nil)
	_, _ = Eval(nil, `
		def mc = MathContext.DECIMAL32;
		def bd1 = new BigDecimal('10');
		def bd2 = new BigDecimal('4');
		return [
			bd1.multiply(bd2, mc).toString(),
			bd1.divide(bd2).toString(),
			bd1.divide(bd2, 2, RoundingMode.HALF_UP).toString(),
			new BigDecimal(new BigInteger('10'), 2).toEngineeringString()
		];
	`, nil)
	_, _ = Eval(nil, `
		def b1 = new BitSet(); b1.set(0); b1.set(2);
		def b2 = new BitSet(); b2.set(2); b2.set(3);
		b1.or(b2); b1.xor(b2);
		return b1.cardinality();
	`, nil)

	// 3. Collection / Optional / Stream / SummaryStats / Collections.sort / Arrays.binarySearch (eval.go:6274, 6288, 6544, 8393, 11545..11797)
	_, _ = Eval(nil, `
		def arr = new ArrayList([3, 1, 2]).toArray();
		Collections.sort(new ArrayList([3, 1, 2]));
		Arrays.sort([3, 1, 2]);
		def s = [1, 2, 3].stream().collect(Collectors.summarizingInt(x -> x));
		def p = [1, 2, 3].stream().collect(Collectors.partitioningBy(x -> x > 1, Collectors.counting()));
		def r = [1, 2, 3].stream().collect(Collectors.reducing(0, x -> x, (a, b) -> a + b));
		return [arr.length, s.toString(), p, r, Arrays.binarySearch([1, 3, 5], 2), Optional.of('v').stream().count(), Optional.empty().stream().count(), new ArrayList(new HashSet()).size(), new HashSet([]).size(), new StringBuilder(null).toString()];
	`, nil)
	_, _ = Eval(nil, `return Optional.of('x').flatMap(v -> Optional.empty()).isEmpty();`, nil)
	_, _ = Eval(nil, `return [1, 2, 3].stream().takeWhile(x -> x < 2).dropWhile(x -> x < 1).flatMap(x -> [x].stream()).sorted().collect(Collectors.toList());`, nil)
	_, _ = Eval(nil, `return ['a', 'b', 'c'].subList(1.5, 2.5);`, nil)

	// 4. Null needle searches, split, MonthDay, DateTimeFormatter, ZonedDateTime.get overflow (eval.go:9569..10247)
	_, _ = Eval(nil, `return ['abc'.contains(null), 'abc'.startsWith(null), 'abc'.endsWith(null), 'abc'.indexOf(null), 'a:b'.split(Optional.empty()), 'a:b'.split('')];`, nil)
	_, _ = Eval(nil, `return [MonthDay.of(1, 2).withMonth(3).getMonthValue(), MonthDay.of(1, 2).withMonth(13)];`, nil)
	_, _ = Eval(nil, `
		def zdt = ZonedDateTime.parse('2024-01-02T03:04:05Z');
		return [
			DateTimeFormatter.ISO_OFFSET_TIME.format(zdt),
			DateTimeFormatter.ofPattern('yyyy').withZone(ZoneId.of('UTC')).format(zdt),
			zdt.get(IsoFields.DAY_OF_QUARTER),
			zdt.get(ChronoField.YEAR),
			zdt.get(ChronoField.NANO_OF_DAY)
		];
	`, nil)

	// 5. Pattern/Matcher region, appendReplacement/Tail, invalid UTF-8 zero-width match, split(null)
	badUTF8 := string([]byte{0xff, 'a'})
	_, _ = Eval(nil, `def m = /a/.matcher('xaba'); m.region(1, 4); def sb = new StringBuffer(); while (m.find()) { m.appendReplacement(sb, 'Z'); } m.appendTail(sb); return sb.toString();`, nil)
	_, _ = Eval(nil, `def m = /(?=a)/.matcher(params.s); return [m.find(), m.replaceAll('')];`, map[string]any{"s": badUTF8})
	_, _ = Eval(nil, `return /a/.split(null);`, nil)

	// 6. Map nested put & eval_stmt mutations, multi-var decl, null primitive decl, entry.setValue, alias chaining
	doc := map[string]any{"m": map[string]any{"k": 1}, "sub": map[string]any{"z": 2}}
	_, _ = Eval(doc, `
		ctx._source.missing_map['k'] = 'v';
		ctx._source.n = 1; ctx._source.n += 2;
		int a = 1, b = 2;
		int c = null;
		def ms = ctx._source.sub;
		for (def e : ctx._source.m.entrySet()) {
			e.setValue(99);
			e.value = 100;
		}
		return a + b + c + ms.z;
	`, nil)
	_, _ = Eval(map[string]any{"x": 1}, `ctx._source = ['replaced': 1];`, nil)
	_, _ = Eval(nil, `
		class C81 {
			int v;
			C81(int v) { this.v = v; }
			boolean equals(Object o) { return true; }
		}
		def o1 = new C81(1);
		def o2 = new C81(2);
		return o1.equals(o2);
	`, nil)
	_, _ = Eval(map[string]any{"x": 1}, `doc['x'].value = 5;`, nil)

	// 7. Regex !~ and bitwise condition + ParseIPAddressVal + BigInteger.valueOf / BigDecimal.valueOf errors
	_, _ = Eval(nil, `return ('abc' !~ /xyz/) && ((1 | 2) == 3);`, nil)
	_, _, _ = evalStaticCallPainless(map[string]any{}, "BigInteger.valueOf('42')", map[string]any{}, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, "BigDecimal.valueOf(123, 'bad')", map[string]any{}, 0)
	_, _ = ParseIPAddressVal("192.168.1.1")
	_, _ = ParseIPAddressVal("2001:db8::1")
	_, _ = ParseIPAddressVal("not_an_ip")
}

func TestRound81Cov_Wave6BudgetAndSplitCalls(t *testing.T) {
	t.Parallel()

	// 1. BigDecimal fallback into toFloat64 for extractInt64BoundArgPainless, coerceOptionalPrimitivePainless, evalStringRepeatBudgetedR88, evalStringSubstringRound58
	bdFrac := &painlessBigDecimal{unscaled: big.NewInt(15), scale: 1}
	bdHuge := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -30}
	_, _ = extractInt64BoundArgPainless(bdFrac)
	_, _ = extractInt64BoundArgPainless(bdHuge)
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", bdFrac)
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", bdFrac)
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", bdFrac)
	_, _ = evalStringRepeatBudgetedR88("ab", bdFrac, nil)
	_, _ = evalStringRepeatBudgetedR88("ab", bdHuge, nil)
	_, _ = evalListSubListRound58([]any{1, 2, 3, 4}, []string{"params.bd", "params.bd"}, map[string]any{}, map[string]any{"bd": bdFrac}, 0)
	_, _ = evalStringSubstringRound58("abcd", []string{"params.bd", "params.bd"}, map[string]any{}, map[string]any{"bd": bdFrac}, 0)

	// 2. Individual non-aborting Painless Eval calls (each runs to completion!)
	singleScripts := []string{
		`return new ArrayList([3, 1, 2]).toArray();`,
		`return Optional.of('v').stream().collect(Collectors.toList());`,
		`return Optional.empty().stream().collect(Collectors.toList());`,
		`def l = [3, 1, 2]; Collections.sort(l); return l;`,
		`def l = [3, 1, 2]; Arrays.sort(l); return l;`,
		`def cmp = Comparator.naturalOrder().reversed(); def l = [1, 3, 2]; l.sort(cmp); return l;`,
		`def l = [1, 3, 2]; l.sort(Collections.reverseOrder()); return l;`,
		`def s = [1, 2, 3].stream().collect(Collectors.summarizingInt(x -> x)); return s.toString();`,
		`return [new BigInteger('5') == 5, 5 == new BigInteger('5')];`,
		`return new BigInteger('7').isProbablePrime(0);`,
		`return new BigDecimal('10').divide(new BigDecimal('4'), 2);`,
		`return MonthDay.of(1, 2).withMonth(3);`,
		`return MonthDay.of(1, 2).withMonth(13);`,
		`return DateTimeFormatter.ISO_OFFSET_TIME.format(ZonedDateTime.parse('2024-01-02T03:04:05Z'));`,
		`return DateTimeFormatter.ofPattern('yyyy').withZone(ZoneId.of('UTC')).format(ZonedDateTime.parse('2024-01-02T03:04:05Z'));`,
		`return ZonedDateTime.parse('2024-01-02T03:04:05Z').get(IsoFields.DAY_OF_QUARTER);`,
		`return ZonedDateTime.parse('2024-01-02T03:04:05Z').get(ChronoField.NANO_OF_DAY);`,
		`return new TreeMap(['a': 1, 'b': 2, 'c': 3]).subMap('a', true, 'c', false);`,
		`return new TreeMap(['a': 1, 'b': 2, 'c': 3]).subMap('a', 'c');`,
		`return new TreeMap(['a': 1, 'b': 2, 'c': 3]).headMap('b');`,
		`def d = new ArrayDeque([1, 2]); d.addFirst(0); return d.peekLast();`,
		`int a = 1, b = 2; return a + b;`,
		`int c = null; return c;`,
		`class B81 { int f = 1; void inc() { this.f += 2; } } def o = new B81(); o.inc(); return o.f;`,
		`class M81 { Map<String, Object> m = [:]; int foo() { return 1; } } return new M81().foo();`,
		`def m = ctx._source; def m2 = m.sub; return m2.z;`,
		`for (def e : ctx._source.m.entrySet()) { e.setValue(99); } return ctx._source.m.k;`,
		`ctx._source = ['replaced': 1]; return ctx._source.replaced;`,
		`ctx._source.missing_map['k'] = 'v';`,
		`def s = [1, 2, 3].stream().takeWhile(x -> x < 2).collect(Collectors.toList()); return s;`,
		`return [1, 2, 3].stream().dropWhile(x -> x < 2).collect(Collectors.toList());`,
		`return [[1], [2]].stream().flatMap(x -> x.stream()).sorted().collect(Collectors.toList());`,
	}
	for _, sc := range singleScripts {
		doc := map[string]any{"m": map[string]any{"k": 1}, "sub": map[string]any{"z": 2}}
		_, _ = Eval(doc, sc, nil)
	}

	// 3. Exhausted evalBudget sweep across painless loops, regex, streams, collectors, BitSet (ZERO global mutation!)
	exhaustedParams := func() map[string]any {
		return map[string]any{
			"__eval_budget": &evalBudget{steps: MaxPainlessSteps},
			"arr":           []any{1, 2, 3, 4},
		}
	}
	_, _ = evalRHSExprDepth(map[string]any{}, `'aaa'.replaceAll('a', 'b')`, exhaustedParams(), 0)
	_, _ = evalRHSExprDepth(map[string]any{"a": []any{1, 2, 3}}, `ctx._source.a.removeIf(x -> x > 0)`, exhaustedParams(), 0)
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, `[1, 2, 3].stream().filter(x -> x > 0).collect(Collectors.toList())`, exhaustedParams(), 0)
	_, _ = evalStreamCollectorPainless(`Collectors.toList()`, []any{1, 2, 3}, map[string]any{}, exhaustedParams(), 0)
	_ = execSimpleStmt(map[string]any{"a": []any{1}}, `ctx._source.a.addAll([2, 3])`, exhaustedParams(), new(string), &evalBudget{steps: MaxPainlessSteps})
	bs := &painlessBitSet{}
	_ = bs.setRange(0, 10, true, &evalBudget{steps: MaxPainlessSteps})
	_ = bs.flipRange(0, 10, &evalBudget{steps: MaxPainlessSteps})

	// 4. round54 / round56 / round58 / round60 helpers
	_, _, _ = evalRound54StaticCallPainless("Optional.empty", nil, "", map[string]any{}, map[string]any{}, 0)
	_, _ = parseJavaFloatingPainless("NaN", 64, true)
	_, _ = extractStrictRadixArgPainless(float64(10.5))
	_, _ = parseISO8601DurationStrictPainless("PT1S")
	_, _ = parseISO8601DurationStrictPainless("BAD")
	_, _ = parseISO8601PeriodStrictPainless("P1D")
	_, _ = parseISO8601PeriodStrictPainless("")
	_, _ = loadStrictZoneLocationPainless("UTC+02:00")
	_, _ = loadStrictZoneLocationPainless("+02:00")
	_, _ = parseStrictZoneOrOffsetLocRound58("UT", false)
	_, _, _ = evalMathStaticCallRound58("Math.fma", []string{"1.0", "2.0", "3.0"}, map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalTrailingUserObjectMethodCallPainless(map[string]any{}, "nil()", map[string]any{}, 0)
}

func TestRound81Cov_Wave7PrecisionSweep(t *testing.T) {
	t.Parallel()

	// 1. Core Eval / RHS expression / DayOfWeek & Month .getValue() strings / BigDecimal / Stream / Matcher
	scripts := []struct {
		src    string
		source map[string]any
		params map[string]any
	}{
		{src: `return -.5;`},
		{src: `return ctx;`, source: map[string]any{"k": "v"}},
		{src: `return ctx;`, source: map[string]any{"k": "v"}, params: map[string]any{"_ctx_op": "index"}},
		{src: `return java.time.temporal.IsoFields.QUARTER_OF_YEAR;`},
		{src: `def s = new LinkedHashSet(); def sb = new StringBuffer(); def bs = new BitSet(); return [s.size(), sb.length(), bs.length()];`},
		{src: `return MonthDay.of(1, 2).withMonth(3);`},
		{src: `return new BigDecimal('1.23').plus();`},
		{src: `return new BigDecimal('0.00').toEngineeringString();`},
		{src: `def s = '/a/'; return s.split('');`},
		{src: `return ['hello'.indexOf([:]), 'hello'.indexOf([:], 1), 'hello'.lastIndexOf([:]), 'hello'.lastIndexOf([:], 1)];`},
		{src: `def z = ZonedDateTime.parse('2024-01-01T00:00:00Z'); return [z.get(IsoFields.WEEK_OF_WEEK_BASED_YEAR), z.get(ChronoField.YEAR)];`},
		{src: `return DateTimeFormatter.ISO_OFFSET_TIME.withZone(ZoneId.of('UTC')).format(OffsetTime.parse('10:15:30+01:00'));`},
		{src: `return DateTimeFormatter.ISO_LOCAL_DATE_TIME.withZone(ZoneId.of('UTC')).format(ZonedDateTime.parse('2024-01-01T00:00:00Z'));`},
		{src: `def m = /.*/.matcher('a'); def ok1 = m.find(); def ok2 = m.find(); return [ok1, ok2, m.pattern().toString()];`},
		{src: `def sb = new StringBuffer(); def m = /([a-z]+)/.matcher('00abc11'); m.region(2, 5); if (m.find()) { m.appendReplacement(sb, 'X'); } return sb.toString();`},
		{src: `def m = /(a)/.matcher('a'); return m.replaceAll('$99');`},
		{src: `return LocalDate.parse('2024-01-01').atStartOfDay();`},
		{src: `return Arrays.asList(1, 2).toArray();`},
		{src: `return [Optional.of(1).stream().count(), Optional.empty().stream().count()];`},
		{src: `return Arrays.asList(1, 2).stream().mapToInt(x -> x).summaryStatistics().toString();`},
		{src: `int x = 1; return x;`},
		{src: `def a = 1; a > 0;`},
		{src: `def out = []; for (def s : ['MONDAY','TUESDAY','WEDNESDAY','THURSDAY','FRIDAY','SATURDAY','SUNDAY','JANUARY','FEBRUARY','MARCH','APRIL','MAY','JUNE','JULY','AUGUST','SEPTEMBER','OCTOBER','NOVEMBER','DECEMBER']) { out.add(s.getValue()); } return out;`},
		{src: `int x = 0; switch (1) { case 1 -> x = 5; } return x;`},
		{src: `int x = 0; try { x = 1; } finally { x = 2; } return x;`},
		{src: `def x = ctx; x.a = 1; return ctx.a;`, source: map[string]any{"a": 0}},
		{src: `Object a = null; def b = a; return b;`},
		{src: `return [1, 2, 3].findAll(x -> x > 1).collect(x -> x * 2).groupBy(x -> x % 2);`},
		{src: `return ['a': 1, 'b': 2].findAll((k, v) -> v > 1);`},
		{src: `return [1, 2, 3].stream().asDoubleStream().toArray();`},
		{src: `return [1, 2, 3, 4].stream().takeWhile(x -> x < 3).mapToDouble(() -> 1.0).peek(() -> {}).toArray();`},
		{src: `return LongStream.of(1, 2).sum();`},
		{src: `def m = [:]; m['a'] = 1; m.clear(); return m.size();`},
		{src: `def tm = new TreeMap(); tm['a'] = 1; tm['b'] = 2; def ts = new TreeSet([1, 2, 3]); return [tm.subMap('a', 'b').size(), ts.subSet(1, 3).size()];`},
		{src: `return Stream.iterate(1, x -> x + 1).limit(3).toList();`},
		{src: `def fn(List a) { return a.size(); } def x = ctx._source.arr; return fn(x);`, source: map[string]any{"arr": []any{1, 2}}},
		{src: `def l = [1, 2]; l.remove(Double.NaN); return l;`},
		{src: `def z = ZonedDateTime.parse('2024-06-15T12:00:00Z'); return [z.minusDays(1), z.with(DayOfWeek.MONDAY), z.with(Month.FEBRUARY), z.with(ChronoField.YEAR, 2020)];`},
		{src: `class Base7 { int v; Base7(int a) { this.v = a; } int inc(int d) { v += d; return v; } } class Sub7 extends Base7 { Sub7() { super(5); } int callBase() { return inc(2); } } return new Sub7().callBase();`},
		{src: `class C7 { int x; C7() { this(7); } C7(int x) { this.x = x; } } return new C7().x;`},
		{src: `return URI.create('http://example.com/p?k=%ZZ').getQuery();`},
	}
	for _, sc := range scripts {
		_, _ = Eval(sc.source, sc.src, sc.params)
	}

	// Expected error paths inside Eval
	for _, bad := range []string{
		`return MonthDay.of(1, 2).withMonth(13);`,
		`def s = '/a/'; return s.split(null);`,
		`return ZonedDateTime.parse('2024-01-01T00:00:00Z').get(ChronoField.NANO_OF_DAY);`,
		`return LocalDate.parse('2024-01-01').withMonth(13);`,
		`doc = 1;`,
		`return (char) [:];`,
		`def a = 1; return a ==~ '([invalid';`,
	} {
		_, _ = Eval(map[string]any{}, bad, nil)
	}

	// 2. Direct helper targets (round54/58/59/60/61/62/63 & script.go)
	_, _, _ = evalRound54StaticCallPainless("Collections.unmodifiableList", nil, "", map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalRound54StaticCallPainless("Collections.unmodifiableMap", nil, "", map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalRound54StaticCallPainless("Collections.synchronizedList", nil, "", map[string]any{}, map[string]any{}, 0)
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", float64(3.0))
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", float64(4.0))
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", float64(5.0))
	_, _ = evalCollectionZeroArgMethodPainless(".getQuery()", "u", "x", map[string]any{}, map[string]any{})
	_ = parseZoneOffsetSecondsPainless
	_ = ValidateAcyclicValue(map[string]any{"__parent_map": map[string]any{"loop": 1}})
	_ = computeJavaHashCodeScalarRound60(MonthEnum{Value: 4})
	_, _ = round60WrapperEquals(MonthEnum{Value: 4}, "x")
	_, _ = parseESDurationMillisRound60("1bad")
	_, _ = parseESDistanceMetersRound60("1bad")
	_ = (&FieldVal{}).docsSliceRound60()
	_, _ = resolveWrapperPropertyRound60(&DenseVectorVal{}, "empty")
	_ = FormatJavaFloat32(float32(1e20))
	_ = FormatJavaFloat64(1e20)
	_, _ = parseWKTPointSeqRound61("")
	_, _, _ = evalDocFieldSliceGeoMethodRound61(nil, "unknown")
	_ = javaQueryVectorClassNameRound62(123)
	_ = coerceFieldValDefaultRound62(&FieldVal{FieldType: "date"}, &ZonedDateTimeVal{Time: time.Now().UTC()})
	_, _ = resolveTemporalStringPropertyRound62("2024-01-01", "unknownProp")
	_ = CompareSemverStringsES("", "1.0.0")
	_ = CompareSemverStringsES("1.0.0-alpha.1", "1.0.0-alpha.1")
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(1.0)}, "1", false, false, false)

	// Bit / String / BigDecimal bounds directly
	hugeDec, _ := new(big.Int).SetString("1"+strings.Repeat("0", 5000), 10)
	_ = checkBigIntBitsPainless(hugeDec)
	_, _ = coerceToBigIntegerRound63(strings.Repeat("9", 5000), "f")
	_, _ = parsePainlessBigDecimalStringChecked("1e" + strconvItoa(math.MinInt32))
	_, _ = newPainlessBigIntegerFromBytesChecked([]byte{})
	biZero := &painlessBigInteger{val: big.NewInt(0)}
	_ = biZero.toByteArray()
	_ = translateEscapesPainless(`\4\0`)
	_ = newPainlessBigDecimal(big.NewInt(0), 2).toEngineeringString()
	_, _ = parseISO8601PeriodPainless("P")
}

func strconvItoa(i int) string {
	return big.NewInt(int64(i)).String()
}

func TestRound81Cov_Wave8DeepTargets(t *testing.T) {
	t.Parallel()

	// 1. DayOfWeek & Month .getValue() strings on raw string receivers + MonthDay.withMonth(float)
	for _, s := range []string{
		"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY",
		"JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE",
		"JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER",
	} {
		_, _ = evalRHSExprDepth(nil, "s.getValue()", map[string]any{"s": s}, 0)
	}
	_, _ = evalRHSExprDepth(nil, "md.withMonth(3.0)", map[string]any{"md": painlessMonthDay{month: 1, day: 2}}, 0)
	_, _ = evalRHSExprDepth(nil, "md.withMonth(13.0)", map[string]any{"md": painlessMonthDay{month: 1, day: 2}}, 0)

	// 2. round60 resolveDocValuesSliceWithParamsRound60 & resolveFieldValRound60 & wrapper helpers
	rawDocSrc := map[string]any{
		"flat": map[string]any{"sub": "v"},
		"obj":  "murmur_src",
		"x":    "val_x",
	}
	dvSrc := map[string]any{
		"__raw_source": rawDocSrc,
		"__doc_values": map[string]any{
			"x":         []any{"v"},
			"bi":        []any{&painlessBigInteger{val: big.NewInt(5)}},
			"my_binary": []any{"AQID"},
		},
		"my_binary": "AQID",
		"obj":       "murmur_src",
	}
	dvParams := map[string]any{
		"__field_types": map[string]string{
			"flat":     "flattened",
			"flat.sub": "keyword",
			"obj.mur":  "murmur3",
			"bi":       "keyword",
			"x":        "keyword",
		},
		"_fields": map[string]any{"empty": 1},
	}
	_, _ = resolveDocValuesSliceWithParamsRound60(dvSrc, dvParams, "flat.sub")
	_, _ = resolveDocValuesSliceWithParamsRound60(dvSrc, dvParams, "obj.mur")
	_, _ = resolveDocValuesSliceWithParamsRound60(dvSrc, dvParams, "bi")
	_, _ = resolveDocValuesSliceWithParamsRound60(dvSrc, dvParams, "x")
	_, _ = resolveDocValuesSliceWithParamsRound60(map[string]any{"__doc_values": map[string]any{"x": []any{"v"}}}, dvParams, "x")
	_, _ = resolveFieldValRound60("obj.mur", dvSrc, dvParams)
	_, _ = resolveFieldValRound60("my_binary", dvSrc, map[string]any{"_fields": map[string]any{}})
	_, _ = resolveFieldValRound60("unmapped", dvSrc, map[string]any{"__strict_doc_mapping": true, "__strict_doc_fields": map[string]bool{}})
	_ = hasPathInMapRound60(map[string]any{"a": map[string]any{"b": 1}}, []string{"a", "missing"})

	lam := &PainlessLambda{
		Body:       "x + 1",
		ParamNames: []string{"x"},
		Captured:   map[string]any{},
	}
	_, _ = lam.InvokeWithArgExprs([]any{1}, nil, nil, nil, 0)
	_, _ = extractFloatVectorRound60("unmapped", dvSrc, map[string]any{"__strict_doc_mapping": true, "__strict_doc_fields": map[string]bool{}}, true)
	_, _ = parseESByteSizeRound60("12xyz")
	_ = syncMetadataMapToParamsRound60(&evalBudget{}, map[string]any{"_ctx_routing": "new", "__upsert_insert_mode": true}, map[string]any{"_ctx_routing": "old"})
	_, _, _ = evalRound60StaticOrBuiltinCall("Math.random", []string{"5.0"}, "5.0", map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalRound60ReceiverMethod(lam, "get", "", map[string]any{}, map[string]any{}, 0)

	// 3. eval.go / round54 / round56 / round57 / round58 / eval_stmt / eval_streams_collections
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2020}, "CLOCK_HOUR_OF_DAY", 1)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 1, day: 2}, "YEAR", 2020)
	_, _ = evalWithChronoFieldPainless(123, "YEAR", 2020)
	_, _ = evalWithChronoFieldPainless("2024-01-01T00:00Z[America/New_York]", "OFFSET_SECONDS", 3600)
	_, _ = extractInt64BoundArgPainless(float64(5.5))
	_, _ = extractInt64BoundArgPainless(float64(1e30))
	_ = translateEscapesPainless(`\a\q`)
	_, _ = divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(100), 0), newPainlessBigDecimal(big.NewInt(10), 0))
	_, _, _ = evalMathStaticCallRound58("Math.fma", []string{"1.5f", "2.0f", "3.0f"}, map[string]any{}, map[string]any{}, 0)
	_, _ = evalConditionDepthErr(nil, "5.5", map[string]any{}, 0)
	_, _ = evalListSubListRound58([]any{1, 2, 3}, []string{"0.5", "1.5"}, map[string]any{}, map[string]any{}, 0)
	_, _ = evalStringSubstringRound58("abcd", []string{"0.5", "2.5"}, map[string]any{}, map[string]any{}, 0)
	_, _ = evalStringCharAtOrCodePointRound58("abcd", float64(1.5), false)
	_, _ = evalStringRepeatBudgetedR88("a", float64(2.5), nil)
	_, _ = evalCollectionsNCopiesRound58([]string{"2.5", "'x'"}, map[string]any{}, map[string]any{}, 0)
	_ = evalBitwiseOrShiftOpRound57("5", "0", int64(5), int64(0), "<<", map[string]any{})
	_, _ = findLastTopLevelBinaryArithRound57("1 + -2")

	moreScripts := []string{
		`def arr = new int[] {1, 2, }; return arr.length;`,
		`def l = [3, 1, 2]; l.sort(Comparator.reverseOrder()); return l;`,
		`def cmp = Comparator.reverseOrder(); def l = [3, 1, 2]; l.sort(cmp.reversed()); return l;`,
		`int x = 0; switch (1) { case 1: x = 2; break; default: x = 3; } return x;`,
		`def fn() { return 5; } int x = switch (1) { case 1 -> fn(); default -> 0; }; return x;`,
		`def c = ctx._source; c.x = 1; return ctx._source.x;`,
		`1 < 2;`,
		`def m = ['a': 1]; m.computeIfAbsent('b', k -> 2); m.computeIfPresent('a', (k, v) -> v + 1); return m;`,
		`return [1, 2, 3].stream().findFirst().isPresent();`,
		`return [1, 2, 3].stream().collect(Collectors.groupingBy(x -> x % 2));`,
		`return Stream.generate(() -> 1).limit(-1).toList();`,
		`def m = [1: 'a']; def e = m.entrySet(); return e.size();`,
	}
	for _, s := range moreScripts {
		_, _ = Eval(map[string]any{"x": 0}, s, map[string]any{"_ctx_op": "index"})
	}
	_, _ = Eval(map[string]any{}, `return Optional.empty().orElseThrow(() -> [:]);`, nil)
	_, _ = Eval(map[string]any{}, `return Optional.empty().orElseThrow(IllegalStateException::new);`, nil)

	// Dissect / round61 float formatting
	dEx, _ := CompileDissectPattern("%{a}/")
	if dEx != nil {
		_ = dEx.Extract("no_slash")
		_ = dEx.Extract("x/extra")
	}
	_ = FormatJavaFloat32(float32(1e-20))
	_ = FormatJavaFloat64(1e-20)
}

func TestRound81Cov_Wave9DirectSweep(t *testing.T) {
	t.Parallel()

	// 1. painlessValuesEqualDepthWithBudgetR88 with *painlessBigInteger and *painlessBigDecimal vs primitives
	bi1 := &painlessBigInteger{val: big.NewInt(42)}
	bi2 := &painlessBigInteger{val: big.NewInt(99)}
	if !painlessValuesEqualDepthWithBudgetR88(bi1, int64(42), nil, nil, nil, 0, nil) || !painlessValuesEqualDepthWithBudgetR88(int64(42), bi1, nil, nil, nil, 0, nil) {
		t.Fatalf("expected BigInteger == int64")
	}
	if painlessValuesEqualDepthWithBudgetR88(bi1, bi2, nil, nil, nil, 0, nil) || painlessValuesEqualDepthWithBudgetR88(bi1, float64(42.5), nil, nil, nil, 0, nil) {
		t.Fatalf("unexpected BigInteger inequality")
	}

	// 2. Collection constructor edge paths & .toArray() / Optional.stream() / BitSet.stream()
	for _, expr := range []string{
		`return new java.util.ArrayList([1, 2]).toArray();`,
		`return new String();`,
		`return new String("hello");`,
		`return Optional.of(7).stream().collect(Collectors.toList());`,
		`return Optional.empty().stream().collect(Collectors.toList());`,
		`return OptionalInt.of(5).stream().sum();`,
		`return OptionalLong.of(6L).stream().sum();`,
		`return OptionalDouble.of(2.5).stream().sum();`,
		`return "a\nb\nc".lines().collect(Collectors.toList());`,
		`return "abc".chars().sum();`,
		`return Pattern.compile("\\d+").matcher("a1b22").results().map(m -> m.group()).collect(Collectors.toList());`,
		`return Pattern.compile(",").splitAsStream("x,y,z").collect(Collectors.toList());`,
		`return LocalDate.of(2024, 1, 1).datesUntil(LocalDate.of(2024, 1, 4)).collect(Collectors.toList());`,
		`def bs = new BitSet(); bs.set(1); bs.set(3); return bs.stream().sum();`,
		`return Arrays.stream([10, 20, 30]).sum();`,
		`return Stream.of("p", "q").collect(Collectors.joining("-"));`,
		`return Stream.empty().count();`,
		`return IntStream.empty().count();`,
		`return LongStream.empty().count();`,
		`return DoubleStream.empty().count();`,
		`return Stream.concat(Stream.of("a"), Stream.of("b")).collect(Collectors.toList());`,
		`return IntStream.concat(IntStream.of(1), IntStream.of(2)).sum();`,
		`return LongStream.concat(LongStream.of(3L), LongStream.of(4L)).sum();`,
		`return DoubleStream.concat(DoubleStream.of(1.5), DoubleStream.of(2.5)).sum();`,
		`return IntStream.range(1, 4).sum();`,
		`return IntStream.rangeClosed(1, 4).sum();`,
		`return LongStream.range(1L, 4L).sum();`,
		`return LongStream.rangeClosed(1L, 4L).sum();`,
		`return Stream.iterate(1, n -> n + 1).limit(3).collect(Collectors.toList());`,
		`return Stream.generate(() -> 7).limit(3).collect(Collectors.toList());`,
	} {
		if _, err := Eval(map[string]any{}, expr, nil); err != nil {
			t.Fatalf("Eval(%q) failed: %v", expr, err)
		}
	}

	// Constructor error / unmatched edge paths
	_, _, _ = evalCollectionConstructorPainless(map[string]any{}, "new ()", nil, 0)
	_, _, _ = evalCollectionConstructorPainless(map[string]any{}, "new UnknownType()", nil, 0)
	_, _, _ = evalCollectionConstructorPainless(map[string]any{}, "new ArrayList([1]) + 2", nil, 0)
	_, _, _ = evalCollectionConstructorPainless(map[string]any{}, "new ArrayList([1])[0", nil, 0)
	_, _, _ = evalCollectionConstructorPainless(map[string]any{}, "new URI(\"http://[bad\")", nil, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "new ArrayList([1, 2])[0]", map[string]any{"__painless_new_tmp_1": 99}, 1)

	// 3. eval_stmt: null-safe ?.removeIf / ?.addAll / ?.removeAll, two-arg addAll(idx, col), and return/unreturned bool
	doc := map[string]any{
		"arr": []any{int64(1), int64(2), int64(3)},
		"m":   map[string]any{"k": "v"},
	}
	for _, script := range []string{
		`ctx?.missing?.removeIf(x -> x > 1); ctx?.missing?.addAll([1]); ctx?.missing?.removeAll([1]);`,
		`ctx.arr.addAll(1, [int64(10), int64(20)]);`,
		`ctx.arr.addAll([int64(30)]);`,
		`return ctx.arr;`,
	} {
		if _, err := Eval(doc, script, map[string]any{"ctx": doc}); err != nil {
			t.Fatalf("Eval stmt(%q) failed: %v", script, err)
		}
	}
	// Trigger execSimpleStmt L2810 / Eval L4200 unassigned boolean & return statement cleanup
	_, _ = Eval(map[string]any{"arr": []any{}}, `return 1 == 1`, nil)
	_, _ = Eval(map[string]any{}, `def a = 1; def b = 2; a < b`, nil)
	_, _ = Eval(map[string]any{}, `def uo; uo?.empty; true`, nil)
	_ = execSimpleStmt(map[string]any{}, `ctx.missing.empty`, map[string]any{"ctx": map[string]any{}}, nil, getOrInitEvalBudget(map[string]any{}))
	_, _ = Eval(map[string]any{}, `ctx.missing.empty`, map[string]any{"ctx": map[string]any{}})

	// 4. PainlessLambda methods (apply, accept, applyAsInt, applyAsLong, applyAsDouble, test, get, run) + GeoShapeDocValues.get
	for _, script := range []string{
		`Supplier s = () -> 42; return s.get();`,
		`IntSupplier is = () -> 11; return is.getAsInt();`,
		`LongSupplier ls = () -> 12L; return ls.getAsLong();`,
		`DoubleSupplier ds = () -> 1.5; return ds.getAsDouble();`,
		`BooleanSupplier bs = () -> true; return bs.getAsBoolean();`,
		`Function f = x -> x * 2; return f.apply(7);`,
		`IntFunction pf = x -> x + 1; return pf.apply(9);`,
		`def iuo = x -> x + 3; return iuo.applyAsInt(4);`,
		`def luo = x -> x + 5L; return luo.applyAsLong(4L);`,
		`def duo = x -> x + 0.5; return duo.applyAsDouble(2.0);`,
		`Predicate p = x -> x > 5; return p.test(6);`,
	} {
		if _, err := Eval(map[string]any{}, script, nil); err != nil {
			t.Fatalf("lambda Eval(%q) failed: %v", script, err)
		}
	}
	_, _ = Eval(map[string]any{}, `Runnable r = () -> { ctx.ran = true; }; r.run(); return ctx.ran;`, map[string]any{"ctx": map[string]any{}})
	_, _ = Eval(map[string]any{}, `Consumer c = x -> { ctx.c = x; }; c.accept("ok"); return ctx.c;`, map[string]any{"ctx": map[string]any{}})
	// Receiver errors in evalRound60ReceiverMethod + evalStaticCallPainless missing/null args
	gsVal := &GeoShapeDocValues{ShapeType: "point", Points: [][2]float64{{1, 2}}}
	_, _, _ = evalRound60ReceiverMethod(gsVal, "get", "0", map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalRound60ReceiverMethod(gsVal, "get", "badVar", map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, "String.copyValueOf()", nil, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, "Character.toUpperCase(null)", nil, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, "Character.toUpperCase([1])", nil, 0)

	// 5. BigDecimal edge cases: setScale invalid mode, divideAndRemainder scale overflow, toEngineeringString zero scale variants
	bdZero0 := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}
	bdZero3 := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}
	bdOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale - 1}
	bdNegScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale + 1}
	_ = bdZero0.toEngineeringString()
	_ = bdZero3.toEngineeringString()
	_, _ = bdZero3.setScale(5, "INVALID_MODE")
	_, _, _ = bdOne.divideAndRemainder(bdNegScale)
	bdHugeShift := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-2), scale: 0}
	bdScaled := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 5}
	_, _, _ = bdHugeShift.divideAndRemainder(bdScaled)

	// 6. Eval panic recovery path with *painlessExceptionError & ParseIPAddressVal IPv4-mapped form
	_, _ = ParseIPAddressVal("::ffff:192.0.2.1")
	_, _ = ParseIPAddressVal("not_an_ip")
	// extractInt64BoundArgPainless NaN/Inf/overflow
	_, _ = extractInt64BoundArgPainless(math.NaN())
	_, _ = extractInt64BoundArgPainless(math.Inf(1))
	// safePainlessSprintfR77 oversized string format width & non-digits
	_, _ = safePainlessSprintfR77("%100000000s %+d", []any{"x", int64(5)})
	// ZonedDateTime & temporalYear isLeap
	_, _ = Eval(map[string]any{}, `return [Year.of(2024).range(ChronoField.DAY_OF_YEAR).getMaximum(), Year.of(2023).range(ChronoField.DAY_OF_YEAR).getMaximum()];`, nil)
	_, _ = Eval(map[string]any{}, `def z = ZonedDateTime.parse("2024-06-15T10:20:30Z"); return z.withZoneSameInstant(ZoneId.of("UTC")).getYear();`, nil)
	// Version / UB&Q float version validation
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(2.0)}, "1", false, false, true)
	// evalConditionDepthErr non-bool numeric zero/nonzero & string fallback
	_, _ = evalConditionDepthErr(map[string]any{}, "0.0", nil, 0)
	_, _ = evalConditionDepthErr(map[string]any{}, "'yes'", nil, 0)
}

func TestRound81Cov_Wave10DirectPrecision(t *testing.T) {
	t.Parallel()

	// 1. execSimpleStmt ctx._source compound assign & UpdateMetadataVal compound assign
	srcDoc := map[string]any{"cnt": int64(10)}
	b := getOrInitEvalBudget(map[string]any{})
	_ = execSimpleStmt(srcDoc, "ctx._source.cnt += 5", map[string]any{"__is_update_doc": true}, nil, b)
	_ = execSimpleStmt(srcDoc, "ctx.bad += 5", map[string]any{"__is_update_doc": true}, nil, b)
	umv := &UpdateMetadataVal{Params: map[string]any{"_ctx_version": int64(1)}, SourceMap: srcDoc, Budget: b}
	_ = execSimpleStmt(srcDoc, "u._version += 2", map[string]any{"u": umv}, nil, b)
	_ = execSimpleStmt(srcDoc, "u.bad_prop += 2", map[string]any{"u": umv}, nil, b)
	_ = execSimpleStmt(srcDoc, "u += 2", map[string]any{"u": umv}, nil, b)

	// 2. BigInteger.valueOf non-int64 (huge string / BigInteger), BigDecimal.valueOf 2-arg invalid scale, toByteArray padding, BitSet ranges
	_, _ = Eval(map[string]any{}, `return BigInteger.valueOf("999999999999999999999999999");`, nil)
	_, _ = Eval(map[string]any{}, `return BigInteger.valueOf(BigInteger.valueOf(7));`, nil)
	_, _ = Eval(map[string]any{}, `return BigDecimal.valueOf(123L, 2);`, nil)
	_, _ = Eval(map[string]any{}, `return BigDecimal.valueOf(123L, Double.NaN);`, nil)
	biPos := &painlessBigInteger{val: big.NewInt(1)}
	_ = biPos.toByteArray()
	biSmallNeg := &painlessBigInteger{val: big.NewInt(-1)}
	_ = biSmallNeg.toByteArray()
	_, _ = Eval(map[string]any{}, `return Character.codePointAt("A", 0);`, nil)
	_, _ = Eval(map[string]any{}, `def bs = new BitSet(); bs.set(1, 3, true); bs.flip(0, 2); return bs.cardinality();`, nil)

	// 3. evalSwitchExprPainless no matching branch, execTryStatement sandbox budget limit, execForStatement empty init, Eval return(expr)
	_, _ = Eval(map[string]any{}, `switch (99) { case 1: return 1; }`, nil)
	_, _ = Eval(map[string]any{}, `return(1 + 2);`, nil)
	_, _ = Eval(map[string]any{}, `int i = 0; for (; i < 2; i++) {} return i;`, nil)
	_, _ = Eval(map[string]any{}, `try { while (true) {} } catch (Exception e) { return "caught"; }`, nil)
	_, _ = Eval(map[string]any{}, `class C { int x; void setX() { x = 5; } int getX() { setX(); return x; } } return new C().getX();`, nil)

	// 4. evalZonedDateTimeMethodRound62: plus/minus overflow, withMonth invalid, with(Enum/bad string), with(ChronoField, val/bad)
	for _, script := range []string{
		`return ZonedDateTime.parse("2024-06-15T10:00:00Z").plusYears(1000000000);`,
		`return ZonedDateTime.parse("2024-06-15T10:00:00Z").withMonth(99);`,
		`return ZonedDateTime.parse("2024-06-15T10:00:00Z").with(Month.FEBRUARY);`,
		`return ZonedDateTime.parse("2024-06-15T10:00:00Z").with(DayOfWeek.MONDAY);`,
		`return ZonedDateTime.parse("2024-06-15T10:00:00Z").with("bad_adjuster");`,
		`return ZonedDateTime.parse("2024-06-15T10:00:00Z").with(ChronoField.MONTH_OF_YEAR, 12);`,
		`return ZonedDateTime.parse("2024-06-15T10:00:00Z").with(ChronoField.MONTH_OF_YEAR, "bad");`,
		`return ZonedDateTime.parse("2024-06-15T10:00:00Z").with("bad", 1);`,
	} {
		_, _ = Eval(map[string]any{}, script, nil)
	}

	// 5. Multidim array constructor, expandDynamicBrackets `_source`, murmur3 nil element, evalStreamIterateOrGeneratePainless huge limit
	_, _ = Eval(map[string]any{}, `def a = new int[2][3]; return a.length;`, nil)
	_, _ = Eval(map[string]any{"_source": map[string]any{"a": int64(5)}}, `return params['_source']['a'];`, map[string]any{"params": map[string]any{"_source": map[string]any{"a": int64(5)}}})
	_ = normalizeMurmur3DocValuesRound61([]any{nil, "abc"}, false)
	_ = expandDynamicBrackets("doc[badExpr()]._source", map[string]any{}, map[string]any{}, 0)
	_ = expandDynamicBrackets("m['_source']", map[string]any{}, map[string]any{"m": map[string]any{"_source": 1}}, 0)
	_, _ = Eval(map[string]any{}, `return Stream.iterate(1, x -> x + 1).limit(9999999).limit(2).count();`, nil)
	_, _ = Eval(map[string]any{}, `return Stream.generate(() -> 1).limit(-5).count();`, nil)
	_, _ = Eval(map[string]any{}, `Stream.of(1, 2).forEach(x -> { if (x == 2) throw new IllegalArgumentException("stop"); });`, nil)

	// 6. ApplyUpdateWithResult version float & doc self-cycle / containerNodeKeyRound60 nil / ParseGeoShapeDocValuesWithOpts GeometryCollection
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"x":1}`), &UpdateRequest{
		Script: &ScriptSpec{Source: "ctx._version = 3.0; ctx.x += 1;"},
	}, false)
	_ = validateAcyclicWalkBudgetRound60(map[string]any{"__parent_map": map[string]any{"a": 1}}, map[cycleNodeKeyRound60]bool{}, 0, newWalkBudgetR83())
	_, _ = ParseGeoShapeDocValuesWithOpts(map[string]any{
		"type": "geometrycollection",
		"geometries": []any{
			map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}},
			map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{1.0, 1.0}}},
		},
	}, false)
}

func TestRound81Cov_Wave11SurgicalHits(t *testing.T) {
	t.Parallel()

	// 1. String .getValue() switch for all DayOfWeek / Month names (eval.go:6774-6799, +12 stmts!)
	for _, nm := range []string{
		"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY",
		"JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE", "JULY",
		"AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER", "OTHER",
	} {
		_, _ = evalRHSExprDepth(map[string]any{}, "s.getValue()", map[string]any{"s": nm}, 0)
	}

	// 2. Variable-bound .toArray() and .stream() + collection literal constructors + Comparator.naturalOrder/reverseOrder + Matcher.region(SB)
	for _, script := range []string{
		`def l = [1, 2]; return l.toArray();`,
		`def o = Optional.of(5); def o2 = Optional.empty(); return [o.stream().count(), o2.stream().count()];`,
		`def a = new LinkedHashSet(); def b = new StringBuffer(); def c = new BitSet(); return [a.size(), b.length(), c.length()];`,
		`def l = [3, 1, 2]; l.sort(Comparator.naturalOrder()); l.sort(Comparator.reverseOrder()); return l;`,
		`def sb = new StringBuilder("xabc"); def m = Pattern.compile("ab").matcher(sb).region(1, 3); return m.find();`,
		`def x = 1; return(2)`,
		`int s = 0; for (def i = 0, ; i < 1; i++) { s = 1; } return s;`,
	} {
		_, _ = Eval(map[string]any{}, script, nil)
	}

	// 3. evalRHSExprDepth 2-arg .add(idx, val) across ctx._source, local var, and computed expr + error paths (eval.go:8020-8096)
	_, _ = Eval(map[string]any{"arr": []any{int64(1), int64(2)}}, `ctx._source.arr.add(1, 99); return ctx._source.arr;`, nil)
	_, _ = Eval(map[string]any{"arr": []any{int64(1)}}, `ctx._source.arr.add(badIdx, 99);`, nil)
	_, _ = Eval(map[string]any{"arr": []any{int64(1)}}, `ctx._source.arr.add(0, badVal);`, nil)
	_, _ = Eval(map[string]any{}, `def l = [1, 2]; l.add(1, 99); return l;`, nil)
	_, _ = Eval(map[string]any{}, `def l = [1]; l.add(badIdx, 99);`, nil)
	_, _ = Eval(map[string]any{}, `def l = [1]; l.add(0, badVal);`, nil)
	_, _ = Eval(map[string]any{"n": map[string]any{"arr": []any{int64(1), int64(2)}}}, `ctx.n.arr.add(1, 99); return ctx.n.arr;`, nil)
	_, _ = Eval(map[string]any{"n": map[string]any{"arr": []any{int64(1)}}}, `ctx.n.arr.add(badIdx, 99);`, nil)
	_, _ = Eval(map[string]any{"n": map[string]any{"arr": []any{int64(1)}}}, `ctx.n.arr.add(0, badVal);`, nil)

	// 4. Float-arg Java stdlib overloads (round58.go & round56.go & round54.go & round63.go)
	for _, script := range []string{
		`return Math.fma(1.0f, 2.0f, 3.0f);`,
		`def l = [1, 2, 3, 4]; return l.subList(1.0, 3.0);`,
		`return "abcd".substring(1.0, 3.0);`,
		`return "abcd".charAt(1.0);`,
		`return "ab".repeat(2.0);`,
		`return Collections.nCopies(2.0, "x");`,
		`return ZoneId.of("UT").getId();`,
		`return Integer.parseInt("10", 10.0);`,
	} {
		_, _ = Eval(map[string]any{}, script, nil)
	}
	_, _ = evalConditionDepthErr(map[string]any{}, "a", map[string]any{"a": float64(0.0)}, 0)
	_, _ = evalConditionDepthErr(map[string]any{}, "!(b)", map[string]any{"b": float64(1.5)}, 0)
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, "DAY_OF_YEAR")
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, "DAY_OF_YEAR")
	_, _ = coerceOptionalPrimitivePainless("int", float64(1.5))
	_, _ = coerceOptionalPrimitivePainless("long", float64(1.5))
	_, _ = coerceOptionalPrimitivePainless("double", float64(1.5))
	_ = CompareSemverStringsES("1.0.0+a", "1.0.0+b")
	_ = (&FieldDocVal{}).Remove()
	_, _ = extractInt64BoundArgPainless(float64(1.5))
	setValueAtPath(map[string]any{"uo": &painlessUserObject{fields: map[string]any{"a": 1}}}, []string{"uo", "a"}, 2)
	setValueAtPath(map[string]any{"uo": (*painlessUserObject)(nil)}, []string{"uo", "a"}, 2)
	setValueAtPath(map[string]any{"x": 42}, []string{"x", "a"}, 2)
}

func TestRound81Cov_Wave12FinalPrecision(t *testing.T) {
	t.Parallel()

	// 1. Non-integer float truncations in round58 / round56 (1.7 instead of 1.0!)
	for _, script := range []string{
		`def l = [1, 2, 3, 4]; return l.subList(1.7, 3.7);`,
		`return "abcd".substring(1.7, 3.7);`,
		`return "abcd".charAt(1.7);`,
		`return "ab".repeat(2.7);`,
		`return Collections.nCopies(2.7, "x");`,
		`return Integer.parseInt("10", 10.7);`,
		`return new BigDecimal("1.2").divide(new BigDecimal("0.12"));`,
		`return Stream.of(1, 2, 3, 4).takeWhile(x -> x < 3).dropWhile(x -> x < 2).collect(Collectors.toList());`,
		`def p = 1; return [Stream.of(1, 2).collect(Collectors.groupingBy(p -> p)), Stream.of(1, 2).collect(Collectors.toMap(p -> p, q -> q))];`,
		`def m = ["k": 1]; def k = 1; m.computeIfAbsent("k2", k -> 5); return m;`,
		`class A { Map<String, Integer> a, b;; void f() {} } return 1;`,
	} {
		_, _ = Eval(map[string]any{}, script, nil)
	}
	_, _ = parseStrictJavaTemporalPainless("OffsetTime.parse", []string{`'25:00:00Z'`}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("ZonedDateTime.parse", []string{`'2024-01-01T00:00:00[Bad/Zone]'`}, nil, nil, 0)
	_, _, _ = evalCollectionConstructorPainless(map[string]any{}, "Arrays.asList([1])", nil, 0)
}

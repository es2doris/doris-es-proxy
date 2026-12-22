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
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestRound80CovExtra_SprintfAndEvalPaths(t *testing.T) {
	t.Parallel()

	// safePainlessSprintfR77: valid edge cases
	if got, err := safePainlessSprintfR77("hi %[1]s %1$d %n%% %2[1]d %", []any{"x", 7}); err != nil || !strings.Contains(got, "hi x") {
		t.Fatalf("unexpected sprintf result: %q err=%v", got, err)
	}
	if got, err := safePainlessSprintfR77("%2[1]d", []any{42}); err != nil || !strings.Contains(got, "42") {
		t.Fatalf("unexpected mid-spec sprintf result: %q err=%v", got, err)
	}
	if got, err := safePainlessSprintfR77("%+", []any{1}); err != nil || !strings.Contains(got, "%") {
		t.Fatalf("expected %q to contain %%, err=%v", got, err)
	}

	// safePainlessSprintfR77: error guards
	for _, badFmt := range []string{"%99999s", "%*s", "%.99999f", "%.*f", "%p", "%#v"} {
		if _, err := safePainlessSprintfR77(badFmt, []any{1}); err == nil {
			t.Fatalf("expected error for %q", badFmt)
		}
	}

	// Eval: metadata syncing, _source mutation, emit(), empty script, and return
	if got, err := Eval(nil, "  // comment only\n", nil); err != nil || got != nil {
		t.Fatalf("expected nil for empty script, got %v err=%v", got, err)
	}
	paramsMeta := map[string]any{"_ctx_op": "index"}
	srcMeta := map[string]any{"count": 1}
	_, err := Eval(srcMeta, `
		ctx._id = 'doc1';
		ctx._index = 'idx1';
		ctx._routing = 'r1';
		ctx._version = 5;
		ctx._source.count += 2;
		ctx.op = 'index';
	`, paramsMeta)
	if err != nil {
		t.Fatalf("Eval metadata script failed: %v", err)
	}
	if paramsMeta["_ctx_id"] != "doc1" || paramsMeta["_ctx_index"] != "idx1" || paramsMeta["_ctx_routing"] != "r1" {
		t.Fatalf("expected synced ctx metadata, got %+v", paramsMeta)
	}

	// emit() single and multi-emit
	if got, err := Eval(map[string]any{"x": 10}, "emit(doc['x'].value);", nil); err != nil || got == nil {
		t.Fatalf("expected single emit result, got %v err=%v", got, err)
	}
	if got, err := Eval(nil, "emit(1); emit(2);", nil); err != nil {
		t.Fatalf("multi emit failed: %v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 2 {
		t.Fatalf("expected 2 emitted items, got %#v", got)
	}

	// EvalPainlessWithOp
	op, err := EvalPainlessWithOp(map[string]any{"a": 1}, "ctx.op = 'delete';", nil)
	if err != nil || op != "delete" {
		t.Fatalf("expected op=delete, got %q err=%v", op, err)
	}

	// evalAssignExprRound59Painless error & edge cases
	if _, err := evalAssignExprRound59Painless(nil, "", "=", "1", nil, 0); err == nil {
		t.Fatalf("expected error for empty lhs")
	}
	if _, err := evalAssignExprRound59Painless(nil, "doc.x", "=", "1", nil, 0); err == nil {
		t.Fatalf("expected error for read-only doc assignment")
	}
	if _, err := Eval(map[string]any{"x": 1}, "_source.x = 9;", nil); err != nil {
		t.Fatalf("_source assignment failed: %v", err)
	}
	if got, err := Eval(nil, "def m = ['a': 1]; m.a += 4; return m.a;", nil); err != nil || got != int64(5) {
		t.Fatalf("expected m.a == 5, got %v err=%v", got, err)
	}
	if _, err := evalAssignExprRound59Painless(nil, "m.get('k').x", "=", "1", map[string]any{"m": map[string]any{}}, 0); err == nil {
		t.Fatalf("expected NPE on null post-call assignment")
	}
	if _, err := evalAssignExprRound59Painless(nil, "m.get('k').x", "+=", "2", map[string]any{"m": map[string]any{"k": map[string]any{"x": int64(1)}}}, 0); err != nil {
		t.Fatalf("expected post-call += success, got %v", err)
	}
}

func TestRound80CovExtra_BigDecimalAndBigInteger(t *testing.T) {
	t.Parallel()

	bdTen := newPainlessBigDecimal(big.NewInt(10), 0)
	bdThree := newPainlessBigDecimal(big.NewInt(3), 0)
	bdZero := newPainlessBigDecimal(big.NewInt(0), 0)
	bdFrac := newPainlessBigDecimal(big.NewInt(125), 2) // 1.25

	// div & divideAndRemainder error and success paths
	if _, err := bdTen.div(bdZero, 2, "HALF_UP"); err == nil {
		t.Fatalf("expected division by zero error")
	}
	if _, err := bdTen.div(bdThree, maxBigDecimalScale+1, "HALF_UP"); err == nil {
		t.Fatalf("expected scale bounds error")
	}
	if res, err := bdTen.div(bdThree, 2, "HALF_UP"); err != nil || res.String() != "3.33" {
		t.Fatalf("expected 3.33, got %v err=%v", res, err)
	}
	if _, _, err := bdTen.divideAndRemainder(bdZero); err == nil {
		t.Fatalf("expected divideAndRemainder div-by-zero error")
	}
	if q, r, err := bdFrac.divideAndRemainder(newPainlessBigDecimal(big.NewInt(1), 0)); err != nil || q == nil || r == nil {
		t.Fatalf("divideAndRemainder failed: q=%v r=%v err=%v", q, r, err)
	}

	// divideBigDecimalWithMathContextPainless
	if _, err := divideBigDecimalWithMathContextPainless(bdTen, bdZero, painlessMathContext{precision: 4}); err == nil {
		t.Fatalf("expected div-by-zero error")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdTen, bdThree, painlessMathContext{precision: maxBigDecimalScale + 1}); err == nil {
		t.Fatalf("expected precision bounds error")
	}
	if res, err := divideBigDecimalWithMathContextPainless(bdZero, bdThree, painlessMathContext{precision: 4}); err != nil || res.unscaled.Sign() != 0 {
		t.Fatalf("expected 0 for zero numerator, got %v err=%v", res, err)
	}
	if res, err := divideBigDecimalWithMathContextPainless(newPainlessBigDecimal(big.NewInt(12), 0), newPainlessBigDecimal(big.NewInt(3), 0), painlessMathContext{precision: 0}); err != nil || res.String() != "4" {
		t.Fatalf("expected 4 for precision=0 exact divide, got %v err=%v", res, err)
	}
	if res, err := divideBigDecimalWithMathContextPainless(newPainlessBigDecimal(big.NewInt(100), 2), newPainlessBigDecimal(big.NewInt(2), 0), painlessMathContext{precision: 5, roundingMode: "HALF_UP"}); err != nil || res == nil {
		t.Fatalf("expected MathContext divide success, got %v err=%v", res, err)
	}

	// toBigIntChecked & bigIntExact
	if bi, err := bdTen.toBigIntChecked(); err != nil || bi.Int64() != 10 {
		t.Fatalf("expected 10, got %v err=%v", bi, err)
	}
	if bi, err := bdTen.bigIntExact(); err != nil || bi.Int64() != 10 {
		t.Fatalf("expected exact 10, got %v err=%v", bi, err)
	}
	if _, err := bdFrac.bigIntExact(); err == nil {
		t.Fatalf("expected ArithmeticException for fractional bigIntExact")
	}

	// coerceToBigIntegerRound63
	for _, good := range []any{int64(7), int(8), uint64(12), json.Number("123456"), "99", newPainlessBigInteger(big.NewInt(5))} {
		if bi, err := coerceToBigIntegerRound63(good, "x"); err != nil || bi == nil {
			t.Fatalf("coerceToBigIntegerRound63(%T) failed: %v", good, err)
		}
	}
	if _, err := coerceToBigIntegerRound63("not-a-bigint", "x"); err == nil {
		t.Fatalf("expected error for invalid BigInteger string")
	}

	// BigDecimal methods via Painless Eval (subtract, multiply, divide with MathContext)
	got, err := Eval(nil, `
		def a = new BigDecimal('10.00');
		def b = new BigDecimal('2.50');
		def mc = new MathContext(4);
		return a.subtract(b, mc).multiply(b, mc).divide(new BigDecimal('5'), mc).toString();
	`, nil)
	if err != nil || got == "" {
		t.Fatalf("BigDecimal Eval failed: got=%v err=%v", got, err)
	}
}

func TestRound80CovExtra_TemporalIPStreamsAndVectors(t *testing.T) {
	t.Parallel()

	// ParseIPAddressVal
	for _, goodIP := range []string{"192.168.1.1", "2001:db8::1", "::ffff:10.0.0.1"} {
		if v, err := ParseIPAddressVal(goodIP); err != nil || v == nil {
			t.Fatalf("ParseIPAddressVal(%q) failed: %v", goodIP, err)
		}
	}
	if _, err := ParseIPAddressVal("999.999.999.999"); err == nil {
		t.Fatalf("expected error for invalid IP")
	}

	// parseISO8601DurationStrictPainless
	if d, ok := parseISO8601DurationStrictPainless("+P1DT2H3M4.5S"); !ok || d <= 0 {
		t.Fatalf("expected valid positive ISO duration, got %v %v", d, ok)
	}
	if d, ok := parseISO8601DurationStrictPainless("-PT1.25S"); !ok || d >= 0 {
		t.Fatalf("expected valid negative ISO duration, got %v %v", d, ok)
	}
	for _, badDur := range []string{"P", "PT", "P1DT", "PT1TT1S", "P1.5D", "P1DT1H1H", "P1DT1.1234567890S", "P1DT1X", "P1D-"} {
		if _, ok := parseISO8601DurationStrictPainless(badDur); ok {
			t.Fatalf("expected false for bad ISO duration %q", badDur)
		}
	}

	// evalZonedDateTimeMethodRound62
	zdt := &ZonedDateTimeVal{Time: time.Date(2025, 3, 15, 10, 20, 30, 0, time.UTC)}
	if res, handled, err := evalZonedDateTimeMethodRound62(zdt, "plusDays", []string{"2"}, func() ([]any, error) { return []any{int64(2)}, nil }, nil, nil, 0); !handled || err != nil || res == nil {
		t.Fatalf("plusDays failed: %v %v", handled, err)
	}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "withMonth", []string{"13"}, func() ([]any, error) { return []any{int64(13)}, nil }, nil, nil, 0); !handled || err == nil {
		t.Fatalf("expected error for withMonth(13)")
	}
	if res, handled, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"Month.APRIL"}, func() ([]any, error) { return []any{MonthEnum{Value: 4, NameStr: "APRIL"}}, nil }, nil, nil, 0); !handled || err != nil || res == nil {
		t.Fatalf("with(Month.APRIL) failed: %v %v", handled, err)
	}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"bad"}, func() ([]any, error) { return []any{"BOGUS_FIELD", int64(1)}, nil }, nil, nil, 0); !handled || err == nil {
		t.Fatalf("expected error for unsupported ChronoField")
	}
	if res, handled, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"ChronoField.YEAR", "2026"}, func() ([]any, error) { return []any{"ChronoField.YEAR", int64(2026)}, nil }, nil, nil, 0); !handled || err != nil || res == nil {
		t.Fatalf("with(ChronoField.YEAR, 2026) failed: %v %v", handled, err)
	}

	// evalStreamPipelinePainless & evalStreamIterateOrGeneratePainless
	for _, script := range []string{
		`"a\nb\nc".lines().count()`,
		`"abc".chars().sum()`,
		`Optional.of(5).stream().sum()`,
		`Optional.empty().stream().count()`,
		`Stream.generate(() -> 1).skip(1).limit(3).count()`,
		`Stream.iterate(0, n -> n < 4, n -> n + 1).collect(Collectors.toList())`,
	} {
		if got, err := Eval(nil, script, nil); err != nil || got == nil {
			t.Fatalf("stream script %s failed: got=%v err=%v", script, got, err)
		}
	}

	// evalVectorSimilarityRound60: DenseVectorFieldVal, byte DenseVectorVal, mismatch error
	srcVec := map[string]any{
		"vec_byte": []any{int64(1), int64(2), int64(3)},
	}
	dvf := &DenseVectorFieldVal{Name: "vec_byte"}
	if sim, err := evalVectorSimilarityRound60("cosineSimilarity", []any{1.0, 2.0, 3.0}, dvf, srcVec, nil); err != nil || sim <= 0 {
		t.Fatalf("evalVectorSimilarityRound60(DenseVectorFieldVal) failed: %v %v", sim, err)
	}
	dvByte := &DenseVectorVal{ElemType: "byte", Floats: []float32{1, 2, 3}, Bytes: []int8{1, 2, 3}, Present: true}
	if sim, err := evalVectorSimilarityRound60("dotProduct", []any{1, 2, 3}, dvByte, nil, nil); err != nil || sim <= 0 {
		t.Fatalf("evalVectorSimilarityRound60(byte DenseVectorVal) failed: %v %v", sim, err)
	}
	if _, err := evalVectorSimilarityRound60("cosineSimilarity", []any{1.0, 2.0}, []any{1.0, 2.0, 3.0}, nil, nil); err == nil {
		t.Fatalf("expected dimension mismatch error")
	}
}

func TestRound80CovExtra_DeepPainlessCoverage(t *testing.T) {
	t.Parallel()

	// 1. getValue() on month/day strings (eval.go:6783-6806)
	for i, name := range []string{
		"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY",
		"JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE", "JULY",
		"AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER",
	} {
		v, err := Eval(nil, "params.s.getValue()", map[string]any{"s": name})
		if err != nil || v == nil {
			t.Fatalf("getValue(%s) [%d] failed: %v %v", name, i, v, err)
		}
	}

	// 2. compareOrderedValues, painlessValuesEqualDepthWithBudgetR88, toEngineeringString, extractInt64BoundArgPainless, painlessClassForValuePainless
	if !compareOrderedValues(int64(5), int64(3), ">=") || !compareOrderedValues(int64(3), int64(5), "<=") {
		t.Fatalf("compareOrderedValues >=/<= failed")
	}
	bi5 := newPainlessBigInteger(big.NewInt(5))
	if !painlessValuesEqualDepthWithBudgetR88(bi5, int64(5), nil, nil, nil, 0, nil) || !painlessValuesEqualDepthWithBudgetR88(int64(5), bi5, nil, nil, nil, 0, nil) {
		t.Fatalf("painlessValuesEqualDepthWithBudgetR88 BigInteger equality failed")
	}
	if s := newPainlessBigDecimal(big.NewInt(0), 0).toEngineeringString(); s != "0" {
		t.Fatalf("expected 0, got %s", s)
	}
	if s := newPainlessBigDecimal(big.NewInt(0), 3).toEngineeringString(); s != "0.000" {
		t.Fatalf("expected 0.000, got %s", s)
	}
	if iv, err := extractInt64BoundArgPainless(float64(7)); err != nil || iv != 7 {
		t.Fatalf("expected 7, got %d %v", iv, err)
	}
	if _, err := extractInt64BoundArgPainless(1e30); err == nil {
		t.Fatalf("expected overflow error")
	}
	if cls := painlessClassForValuePainless(struct{}{}); cls.simpleName != "Object" {
		t.Fatalf("expected Object, got %+v", cls)
	}

	// 3. evalWithChronoFieldPainless edge cases
	if _, err := evalWithChronoFieldPainless(&painlessOffsetTime{hour: 10}, "YEAR", 2020); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException on OffsetTime")
	}
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2020}, "MONTH_OF_YEAR", 5); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException on Year")
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 5, day: 10}, "YEAR", 2020); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException on MonthDay")
	}
	if _, err := evalWithChronoFieldPainless("not-a-date", "YEAR", 2020); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for non-date")
	}
	if got, err := evalWithChronoFieldPainless("2025-01-01T00:00:00Z[America/New_York]", "INSTANT_SECONDS", 1735689600); err != nil || got == nil {
		t.Fatalf("expected named zone INSTANT_SECONDS update, got %v %v", got, err)
	}
	if got, err := evalWithChronoFieldPainless("2025-01-01T00:00:00Z", "YEAR_OF_ERA", 2020); err != nil || got == nil {
		t.Fatalf("expected YEAR_OF_ERA update, got %v %v", got, err)
	}
	if _, err := evalWithChronoFieldPainless("2025-01-01T00:00:00Z", "ERA", 0); err != nil {
		t.Fatalf("expected ERA update, got %v", err)
	}

	// 4. Optional, HexFormat, BitSet.or, BigInteger.or, subList, substring, charAt, repeat, nCopies
	optPresent := &painlessOptional{kind: "Optional", present: true, val: int64(42)}
	optEmpty := &painlessOptional{kind: "OptionalInt", present: false}
	if v, err := Eval(nil, "params.o.stream()", map[string]any{"o": optPresent}); err != nil || v == nil {
		t.Fatalf("Optional.stream() failed: %v %v", v, err)
	}
	if _, err := Eval(nil, "params.o.orElseThrow()", map[string]any{"o": optEmpty}); err == nil {
		t.Fatalf("expected NoSuchElementException on empty Optional.orElseThrow()")
	}
	if _, err := Eval(nil, "params.o.getAsInt()", map[string]any{"o": optEmpty}); err == nil {
		t.Fatalf("expected NoSuchElementException on empty OptionalInt.getAsInt()")
	}
	if v, err := Eval(nil, "HexFormat.of().withUpperCase().withLowerCase().formatHex(new byte[]{(byte)10})", nil); err != nil || v != "0a" {
		t.Fatalf("HexFormat withUpperCase/withLowerCase failed: %v %v", v, err)
	}
	if _, err := Eval(nil, "def a = new BitSet(); a.set(1); def b = new BitSet(); b.set(2); a.or(b); return a.get(2);", nil); err != nil {
		t.Fatalf("BitSet.or failed: %v", err)
	}
	if v, err := Eval(nil, "params.a.or(params.b)", map[string]any{"a": newPainlessBigInteger(big.NewInt(1)), "b": newPainlessBigInteger(big.NewInt(2))}); err != nil || v == nil {
		t.Fatalf("BigInteger.or failed: %v %v", v, err)
	}

	// subList / substring / charAt / repeat / nCopies with float indices and bounds errors
	for _, script := range []string{
		"[1, 2, 3].subList(0.0, 2.0)",
		"[1, 2, 3].subList(1, 1)",
		"Collections.unmodifiableList([1, 2, 3]).subList(0, 2)",
		"'hello'.substring(1.0, 3.0)",
		"'hello'.charAt(1.0)",
		"'ab'.repeat(2.0)",
		"'ab'.repeat(0)",
		"Collections.nCopies(2.0, 'x')",
	} {
		if _, err := Eval(nil, script, nil); err != nil {
			t.Fatalf("script %q failed: %v", script, err)
		}
	}
	for _, errScript := range []string{
		"[1, 2].subList(-1, 1)",
		"[1, 2].subList(2, 1)",
		"'hello'.substring(3, 1)",
		"'hello'.substring(10)",
		"'hello'.charAt(-1)",
		"'ab'.repeat(-1)",
		"Collections.nCopies(-1, 'x')",
	} {
		if _, err := Eval(nil, errScript, nil); err == nil {
			t.Fatalf("expected error for %q", errScript)
		}
	}

	// 5. get(IsoFields...), get(ChronoField.EPOCH_DAY), ctx.get(...)
	zdt := &ZonedDateTimeVal{Time: time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)}
	if v, err := Eval(nil, "params.z.get(IsoFields.QUARTER_OF_YEAR)", map[string]any{"z": zdt}); err != nil || v != int64(2) {
		t.Fatalf("ZonedDateTime.get(IsoFields.QUARTER_OF_YEAR) = %v err=%v", v, err)
	}
	if v, err := Eval(nil, "params.d.get(IsoFields.QUARTER_OF_YEAR)", map[string]any{"d": "2025-06-15T10:00:00"}); err != nil || v != int64(2) {
		t.Fatalf("LocalDateTime.get(IsoFields.QUARTER_OF_YEAR) = %v err=%v", v, err)
	}
	if _, err := Eval(nil, "params.z.get(ChronoField.EPOCH_DAY)", map[string]any{"z": zdt}); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for get(EPOCH_DAY)")
	}
	if v, err := Eval(map[string]any{"k": "val"}, "ctx.get('k')", nil); err != nil || v != "val" {
		t.Fatalf("ctx.get('k') = %v err=%v", v, err)
	}

	// 6. Eval last-statement condition fallback, return without semicolon, and ctx mutations
	if v, err := Eval(nil, "return 1 + 2", nil); err != nil || v != int64(3) {
		t.Fatalf("expected 3 for return without semicolon, got %v err=%v", v, err)
	}
	if v, err := Eval(nil, "def x = 1; x == 1;", nil); err != nil || v != true {
		t.Fatalf("expected true for trailing condition, got %v err=%v", v, err)
	}
	if _, err := Eval(map[string]any{"a": int64(1)}, "ctx._version = null; ctx.putIfAbsent('_id', 'x');", map[string]any{"_ctx_op": "index"}); err != nil {
		t.Fatalf("ctx._version=null / putIfAbsent failed: %v", err)
	}

	// 7. eval_stmt.go: __is_update_doc ctx.extra += 1, ctx.a.b += 1, UpdateMetadataVal compound assign, switch expr
	srcNested := map[string]any{"a": map[string]any{"b": int64(2)}}
	if _, err := Eval(srcNested, "ctx.a.b += 3;", nil); err != nil {
		t.Fatalf("ctx.a.b += 3 failed: %v", err)
	}
	if _, err := Eval(srcNested, "ctx.extra += 1;", map[string]any{"__is_update_doc": true}); err == nil {
		t.Fatalf("expected error for ctx.extra += 1 in update_doc")
	}
	if v, err := Eval(nil, `
		def r = switch (1) {
			case 1 -> {
				def inner = switch (2) {
					case 2 -> { yield 20; }
					default -> 0;
				};
				yield inner + 1;
			}
			default -> 0;
		};
		return r;
	`, nil); err != nil || v != int64(21) {
		t.Fatalf("nested switch yield failed: %v err=%v", v, err)
	}
	if v, err := Eval(nil, `
		def r = switch (1) {
			case 1:
				yield 99;
			default:
				yield 0;
		};
		return r;
	`, nil); err != nil || v != int64(99) {
		t.Fatalf("colon switch yield failed: %v err=%v", v, err)
	}

	// 8. Map.of / Map.ofEntries duplicate encoded key
	if _, err := Eval(nil, "Map.of(1, 'a', '1', 'b')", nil); err == nil {
		t.Fatalf("expected duplicate key error in Map.of")
	}
	if _, err := Eval(nil, "Map.ofEntries(Map.entry(1, 'a'), Map.entry('1', 'b'))", nil); err == nil {
		t.Fatalf("expected duplicate key error in Map.ofEntries")
	}
}

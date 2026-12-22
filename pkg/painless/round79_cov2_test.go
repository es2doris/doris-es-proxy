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
)

func TestEvalDayMonthNumericPlusMinusAndDateTimeFormatR79Cov2(t *testing.T) {
	t.Parallel()

	// eval.go:L10005-10025: numeric DayOfWeek (1..7) and Month (8..12) .plus()/.minus()
	// bypass round62 enum receiver interception and exercise parseDayOfWeekIndexPainless / parseMonthIndexPainless.
	cases := []struct {
		src  string
		want string
	}{
		{`(1).plus(2)`, "WEDNESDAY"},
		{`(1).minus(2)`, "SATURDAY"},
		{`(8).plus(2)`, "OCTOBER"},
		{`(8).minus(9)`, "NOVEMBER"},
	}
	for _, tc := range cases {
		got, err := Eval(nil, tc.src, nil)
		if err != nil {
			t.Fatalf("Eval(%s) error: %v", tc.src, err)
		}
		if got != tc.want {
			t.Fatalf("Eval(%s) = %#v, want %q", tc.src, got, tc.want)
		}
	}
	// Non-numeric arg returns receiver unchanged (L10014, L10025)
	if got, err := Eval(nil, `(1).plus("bad")`, nil); err != nil || got != int64(1) {
		t.Fatalf("(1).plus('bad') = %#v, err=%v", got, err)
	}
	if got, err := Eval(nil, `(8).plus("bad")`, nil); err != nil || got != int64(8) {
		t.Fatalf("(8).plus('bad') = %#v, err=%v", got, err)
	}

	// eval.go:L9341-9346: store formatter in local var so recExpr doesn't contain .ofPattern(/.withZone(
	fmtGot, err := Eval(nil, `def fmt = DateTimeFormatter.ofPattern('MM-dd'); return fmt.format(ZonedDateTime.parse('2024-07-15T10:15:30Z'));`, nil)
	if err != nil || fmtGot != "07-15" {
		t.Fatalf("MM-dd format = %#v, err=%v", fmtGot, err)
	}
}

func TestEvalNestedEqualsAddExprAndContextPathsR79Cov2(t *testing.T) {
	t.Parallel()

	// eval.go:L5495-5503: painlessValuesEqualDepthWithBudgetR88 with *painlessBigInteger on left and right
	if !painlessValuesEqualDepthWithBudgetR88(newPainlessBigInteger(big.NewInt(5)), int64(5), nil, nil, nil, 0, nil) {
		t.Fatalf("expected painlessValuesEqualDepthWithBudgetR88(BigInteger(5), 5) = true")
	}
	if !painlessValuesEqualDepthWithBudgetR88(int64(5), newPainlessBigInteger(big.NewInt(5)), nil, nil, nil, 0, nil) {
		t.Fatalf("expected painlessValuesEqualDepthWithBudgetR88(5, BigInteger(5)) = true")
	}

	// eval.go:L7833-7842: expression receiver .add(idx, val) inside return/assignment (not top-level stmt)
	if _, err := Eval(nil, `def m = ['arr': ['b']]; return m.get('arr').add(1/0, 'a');`, nil); err == nil {
		t.Fatalf("expected error for 1/0 idx in expr receiver add")
	}
	if _, err := Eval(nil, `def m = ['arr': ['b']]; return m.get('arr').add(0, 1/0);`, nil); err == nil {
		t.Fatalf("expected error for 1/0 val in expr receiver add")
	}
	if _, err := Eval(nil, `def m = ['arr': ['b']]; return m.get('arr').add(-1, 'a');`, nil); err == nil {
		t.Fatalf("expected IndexOutOfBoundsException for negative idx in expr receiver add")
	}

	// eval.go:L11104-11114: direct evalRHSExpr for ctx and _source when params doesn't pre-populate _source
	src := map[string]any{"x": int64(42)}
	gotCtxGuard, err := evalRHSExpr(src, "ctx", map[string]any{"__is_update_doc": true})
	if err != nil {
		t.Fatalf("evalRHSExpr(ctx, update guard) error: %v", err)
	}
	if m, ok := gotCtxGuard.(map[string]any); !ok || m["_source"] == nil {
		t.Fatalf("expected _source wrapper map, got %#v", gotCtxGuard)
	}
	gotCtxDirect, err := evalRHSExpr(src, "ctx", map[string]any{})
	if err != nil || gotCtxDirect == nil {
		t.Fatalf("evalRHSExpr(ctx) = %#v, err=%v", gotCtxDirect, err)
	}
	gotRawSrc, err := evalRHSExpr(map[string]any{"__raw_source": map[string]any{"raw": 1}}, "_source", nil)
	if err != nil || gotRawSrc.(map[string]any)["raw"] != 1 {
		t.Fatalf("evalRHSExpr(_source raw) = %#v, err=%v", gotRawSrc, err)
	}
	gotSrcFallback, err := evalRHSExpr(src, "_source", nil)
	if err != nil || gotSrcFallback.(map[string]any)["x"] != int64(42) {
		t.Fatalf("evalRHSExpr(_source fallback) = %#v, err=%v", gotSrcFallback, err)
	}
}

func TestBigDecimalBoundsAndRound545658596062R79Cov2(t *testing.T) {
	t.Parallel()

	// eval.go:L1736-1739: toEngineeringString for zero with scale 0 and scale 1..6
	if s0, err := Eval(nil, `new BigDecimal("0").toEngineeringString()`, nil); err != nil || s0 != "0" {
		t.Fatalf("BigDecimal('0').toEngineeringString() = %v, err=%v", s0, err)
	}
	if s2, err := Eval(nil, `new BigDecimal("0.00").toEngineeringString()`, nil); err != nil || s2 != "0.00" {
		t.Fatalf("BigDecimal('0.00').toEngineeringString() = %v, err=%v", s2, err)
	}

	// eval.go:L1648-1655: toBigIntegerExact with negative scale exceeding pow bounds
	bdNegScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -(maxBigDecimalPow + 1)}
	if _, err := bdNegScale.bigIntExact(); err == nil {
		t.Fatalf("expected error from bigIntExact exceeding pow bounds")
	}

	// eval.go:L2039-2045, L2088-2098, L2246-2256: BigDecimal bit-length / tenPow bounds
	bdHuge := &painlessBigDecimal{unscaled: new(big.Int).Exp(big.NewInt(2), big.NewInt(maxBigIntBits-10), nil), scale: 0}
	bdOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	if _, err := bdHuge.div(bdOne, 5, "HALF_UP"); err == nil {
		t.Fatalf("expected div checkBigIntBitsPainless overflow error")
	}
	bdModScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 5000}
	bdNeg3k := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -3000}
	if _, _, err := bdModScale.divideAndRemainder(bdNeg3k); err != nil {
		t.Fatalf("divideAndRemainder 5000/-3000 failed: %v", err)
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdHuge, bdOne, painlessMathContext{precision: 10, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected divideBigDecimalWithMathContextPainless bit-length error")
	}

	// eval.go:L1299-1303: extractInt64BoundArgPainless string float fallback
	if v, err := extractInt64BoundArgPainless("2.5"); err != nil || v != 2 {
		t.Fatalf("extractInt64BoundArgPainless('2.5') = %d, err=%v", v, err)
	}
	if got, err := Eval(nil, `def bs = new BitSet(); bs.set(2); return bs.get(2.0);`, nil); err != nil || got != true {
		t.Fatalf("BitSet.get(2.0) = %v, err=%v", got, err)
	}

	// eval.go:L8854-8863: ChronoUnit.between error paths & fallback
	if _, err := Eval(nil, `ChronoUnit.DAYS.between(1/0, LocalDate.of(2024, 1, 2))`, nil); err == nil {
		t.Fatalf("expected error for 1/0 first arg in between()")
	}
	if _, err := Eval(nil, `ChronoUnit.DAYS.between(LocalDate.of(2024, 1, 1), 1/0)`, nil); err == nil {
		t.Fatalf("expected error for 1/0 second arg in between()")
	}
	if got, err := Eval(nil, `ChronoUnit.DAYS.between(LocalDate.of(2024, 1, 1))`, nil); err != nil || got != int64(0) {
		t.Fatalf("single-arg between() = %v, err=%v", got, err)
	}

	// round54.go:L1096-1108: DAY_OF_YEAR range on LocalDate and painlessYear directly
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_YEAR"))
	if rLeap, err := Eval(nil, `LocalDate.of(2024, 2, 1).range(ChronoField.DAY_OF_YEAR).getMaximum()`, nil); err != nil || rLeap != int64(366) {
		t.Fatalf("LocalDate(2024).range(DAY_OF_YEAR).getMaximum() = %v, err=%v", rLeap, err)
	}
	if rNorm, err := Eval(nil, `LocalDate.of(2023, 2, 1).range(ChronoField.DAY_OF_YEAR).getMaximum()`, nil); err != nil || rNorm != int64(365) {
		t.Fatalf("LocalDate(2023).range(DAY_OF_YEAR).getMaximum() = %v, err=%v", rNorm, err)
	}

	// round56.go:L1093-1100: Duration.parse invalid T errors
	for _, bad := range []string{`Duration.parse("PTT1S")`, `Duration.parse("PT")`} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}

	// round56.go:L1328-1334: user object method statement returning error
	if _, err := Eval(nil, `class Boom { int run() { return 1/0; } } Boom b = new Boom(); b.run();`, nil); err == nil {
		t.Fatalf("expected error from Boom.run()")
	}

	// round58.go:L824-827: evalConditionDepthErr fallback non-raw float/string truthiness
	if b, err := evalConditionErr(nil, "x", map[string]any{"x": float32(1.5)}); err != nil || !b {
		t.Fatalf("evalConditionErr(float32(1.5)) = %v, err=%v", b, err)
	}
	if b, err := evalConditionErr(nil, "x", map[string]any{"x": "nonempty"}); err != nil || !b {
		t.Fatalf("evalConditionErr('nonempty') = %v, err=%v", b, err)
	}

	// round58.go:L1351-1355: evalRegexMatchPainlessErr compile error with huge fullMatch pattern
	overMaxRe := regexp.MustCompile(strings.Repeat("a", MaxRegexPatternLen+1))
	if _, err := evalRegexMatchPainlessErr("a", &painlessPattern{raw: overMaxRe.String(), re: overMaxRe}, false, true); err == nil {
		t.Fatalf("expected length error when wrapping over-max Pattern with ^(?:...)$")
	}
	if _, err := evalRegexMatchPainlessErr("a", &painlessPattern{raw: "a"}, false, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = math.NaN()

	// round59.go:L2453-2460: takeWhile when upstream exhausts before predicate turns false
	if tw, err := Eval(nil, `[1, 2].stream().takeWhile(x -> x < 10).collect(Collectors.toList())`, nil); err != nil || len(tw.([]any)) != 2 {
		t.Fatalf("takeWhile all matching = %v, err=%v", tw, err)
	}

	// round62.go:L1847-1852: Dissect same-order append + existing field
	dx, err := CompileDissectPattern(`%{f} %{+f/1} %{+f/1}`)
	if err != nil {
		t.Fatalf("CompileDissectPattern failed: %v", err)
	}
	if dm := dx.Extract("a b c"); dm["f"] != "a b c" {
		t.Fatalf("Dissect same-order append = %#v", dm)
	}

	// round60.go:L7338-7346: execRound60StatementCall not starting with field(
	if handled, err := execRound60StatementCall(map[string]any{"a": "hi"}, `(false ? field('a') : null)?.set('x')`, map[string]any{}); !handled || err != nil {
		t.Fatalf("null-safe ternary field?.set failed: handled=%v err=%v", handled, err)
	}
	if handled, err := execRound60StatementCall(map[string]any{"a": "hi"}, `(false ? field('a') : null).set('x')`, map[string]any{}); !handled || err != nil {
		t.Fatalf("null ternary field.set failed: handled=%v err=%v", handled, err)
	}
	if handled, err := execRound60StatementCall(map[string]any{"a": "hi"}, `(true ? field(1/0) : null).set('x')`, map[string]any{}); !handled || err == nil {
		t.Fatalf("expected error for (true ? field(1/0) : null).set('x')")
	}
}

func TestEvalStaticStmtAndStreamsCoverageR79Cov2(t *testing.T) {
	t.Parallel()

	// eval_static.go:L2580-2583: evalRHSExpr with this object
	cls := &painlessUserClass{
		name: "HelperBox",
		methods: map[string][]*painlessUserFunc{
			"getV": {{name: "getV", body: "return 77;"}},
		},
	}
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	if gv, err := evalRHSExpr(nil, "getV()", map[string]any{"this": uo}); err != nil || gv != int64(77) {
		t.Fatalf("this implicit getV() = %v, err=%v", gv, err)
	}

	// eval_static.go:L1527-1534: Collections.sort restoring outer variables a, b
	sortGot, err := Eval(nil, `int a = 10; int b = 20; def arr = [3, 1, 2]; Collections.sort(arr, (a, b) -> a - b); return a + b + arr.get(0);`, nil)
	if err != nil || sortGot != int64(31) {
		t.Fatalf("Collections.sort restore = %v, err=%v", sortGot, err)
	}

	// eval_static.go:L2580-2583: implicit this method call inside user class method
	clsGot, err := Eval(nil, `class Box { int v = 7; int getV() { return this.v; } int doubled() { return getV() * 2; } } return new Box().doubled();`, nil)
	if err != nil || clsGot != int64(14) {
		t.Fatalf("implicit this method call = %v, err=%v", clsGot, err)
	}

	// eval_streams_collections.go:L608-615, L763-770, L1587-1594, L1944-1951
	// Typed outer variables shadowed by lambda parameters in computeIfAbsent, merge, reduce, groupingBy
	streamScript := `
		class Tag { int id = 1; }
		int k = 99;
		Tag t = new Tag();
		def m = ['a': 1];
		m.computeIfAbsent('b', k -> 42);
		m.merge('a', 5, (k, t) -> k + t);
		def g = [1, 2, 1].stream().collect(Collectors.groupingBy(k -> k));
		return m.get('b') + m.get('a') + g.size() + k;
	`
	if sg, err := Eval(nil, streamScript, nil); err != nil || sg != int64(149) {
		t.Fatalf("stream/map typed var shadow script = %v, err=%v", sg, err)
	}
	if _, err := Eval(nil, `int a = 1; int b = 2; return [1, 2].stream().map(x -> x / 0).reduce((a, b) -> a + b);`, nil); err == nil {
		t.Fatalf("expected error from failing upstream in 2-arg reduce with outer vars")
	}

	// eval_stmt.go:L434-437: switch falling off end and returning from case
	if sw1, err := Eval(nil, `def x = 1; def y = 0; switch (x) { case 1: y = 11; } return y;`, nil); err != nil || sw1 != int64(11) {
		t.Fatalf("switch fallthrough end = %v, err=%v", sw1, err)
	}
	if sw2, err := Eval(nil, `def x = 1; switch (x) { case 1: return 22; }`, nil); err != nil || sw2 != int64(22) {
		t.Fatalf("switch return = %v, err=%v", sw2, err)
	}

	// eval_stmt.go:L879-882: for-loop init without type prefix for undeclared var
	if fg, err := Eval(nil, `int sum = 0; for (idx = 0; idx < 3; idx++) { sum += idx; } return sum;`, nil); err != nil || fg != int64(3) {
		t.Fatalf("for loop undeclared init = %v, err=%v", fg, err)
	}

	// eval_stmt.go:L2915-2920: if without outer brace containing brace literal before else
	if ig, err := Eval(nil, `def res = 0; if (true) { def f = () -> { return 5; }; res = f.get(); } else { res = 9; } return res;`, nil); err != nil || ig != int64(5) {
		t.Fatalf("if brace literal = %v, err=%v", ig, err)
	}
	if ig2, err := Eval(nil, "def fn;\nif (false) fn = () -> { return 1; }\nelse fn = () -> { return 2; };\nreturn fn.get();", nil); err != nil || ig2 != int64(2) {
		t.Fatalf("if unbraced lambda before else = %v, err=%v", ig2, err)
	}

	// round59.go:L411-418: compound assignment error on user object field
	if _, err := Eval(nil, `class U { int x = 1; } U u = new U(); u.x += 1/0;`, nil); err == nil {
		t.Fatalf("expected error on u.x += 1/0")
	}

	// round59.go:L1410-1413: switch cleaning up out-of-scope variable re-declared inside switch
	if swOOS, err := Eval(nil, `{ int z = 1; } switch (2) { case 2: int z = 5; } return 1;`, nil); err != nil || swOOS != int64(1) {
		t.Fatalf("switch OOS cleanup failed: %v, err=%v", swOOS, err)
	}

	// round60.go:L5873-5879: decayGeoGauss error cases
	if _, err := Eval(nil, `decayGeoGauss('0,0', '10km', 'bad-offset', 0.5, '0,0')`, nil); err == nil {
		t.Fatalf("expected error for bad offset in decayGeoGauss")
	}
	if _, err := Eval(nil, `decayGeoGauss('0,0', '10km', '1km', 'bad-decay', '0,0')`, nil); err == nil {
		t.Fatalf("expected error for bad decay in decayGeoGauss")
	}

	// round60.go:L6409-6415: PainlessLambda .get() and .apply(err)
	if lg, err := Eval(nil, `Supplier s = () -> 33; return s.get();`, nil); err != nil || lg != int64(33) {
		t.Fatalf("Supplier.get() = %v, err=%v", lg, err)
	}
	if _, err := Eval(nil, `Function f = x -> x; return f.apply(1/0);`, nil); err == nil {
		t.Fatalf("expected error from f.apply(1/0)")
	}

	// script.go:L298-301: ValidateUBQAndUpdateCtx with float64 _version
	if err := ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(2)}, "id1", false, false, true); err != nil {
		t.Fatalf("ValidateUBQAndUpdateCtx float64 version failed: %v", err)
	}
	if err := ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(-1)}, "id1", false, false, true); err == nil {
		t.Fatalf("expected error for negative _version with versionMutated=true")
	}

	// round54.go:L211-213 & L2314-2320: OptionalDouble.String fallback & asMatchPredicate errors
	optD := &painlessOptional{kind: "OptionalDouble", present: true, val: "2.5"}
	if s := optD.String(); s != "OptionalDouble[2.5]" {
		t.Fatalf("OptionalDouble.String() = %q", s)
	}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".asMatchPredicate()", "bad", int64(1), nil, nil, 0); !handled || err == nil {
		t.Fatalf("expected error for int.asMatchPredicate()")
	}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".asMatchPredicate()", "huge", &painlessPattern{raw: strings.Repeat("a", MaxRegexPatternLen+1)}, nil, nil, 0); !handled || err == nil {
		t.Fatalf("expected error for huge pattern asMatchPredicate()")
	}

	// round57.go:L1991-1994: null cast receiver ((MyBox) null).run()
	if _, err := Eval(nil, `class MyBox { int run() { return 1; } } return ((MyBox) null).run();`, nil); err == nil {
		t.Fatalf("expected NullPointerException on ((MyBox) null).run()")
	}

	// round58.go:L2129-2132: substring with float64 / json.Number end arg
	if sub, err := evalRHSExprDepth(nil, "s.substring(1, end)", map[string]any{"s": "hello", "end": json.Number("4.0")}, 0); err != nil || sub != "ell" {
		t.Fatalf("s.substring(1, 4.0) = %v, err=%v", sub, err)
	}

	// round60.go:L1538, L1591-1593: compile token validation unexpected token after cast/ident
	_ = validateTokenSequenceRound60("(int) x y", []compileTokRound60{
		{kind: ctkOpenDelimRound60, lit: "("},
		{kind: ctkIdentRound60, lit: "int"},
		{kind: ctkCloseDelimRound60, lit: ")"},
		{kind: ctkIdentRound60, lit: "x"},
		{kind: ctkIdentRound60, lit: "y"},
	}, nil)
	_ = validateTokenSequenceRound60("x y z", []compileTokRound60{
		{kind: ctkIdentRound60, lit: "x"},
		{kind: ctkIdentRound60, lit: "y"},
		{kind: ctkIdentRound60, lit: "z"},
	}, nil)
	_ = validateTokenSequenceRound60("foo bar baz", []compileTokRound60{
		{kind: ctkIdentRound60, lit: "foo"},
		{kind: ctkOpRound60, lit: "+"},
		{kind: ctkIdentRound60, lit: "bar"},
		{kind: ctkIdentRound60, lit: "baz"},
	}, nil)

	// round59.go:L1595, L1641-1648: user function signature coercion for JDK Pattern & error paths
	if castRes, err := Eval(nil, `Pattern fn(Pattern p) { return p; } return fn(Pattern.compile("ab")).pattern();`, nil); err != nil || castRes != "ab" {
		t.Fatalf("Pattern signature coercion = %v, err=%v", castRes, err)
	}
	if _, err := Eval(nil, `int fn(int x) { return x; } return fn(1/0);`, nil); err == nil {
		t.Fatalf("expected arg eval error in user func")
	}
	if _, err := Eval(nil, `int fn(int x) { return x; } return fn("not-int");`, nil); err == nil {
		t.Fatalf("expected type mismatch error in user func")
	}
}

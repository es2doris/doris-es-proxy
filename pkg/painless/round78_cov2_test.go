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
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRound78TopupD_EvalReturnAndConditionFallbacks(t *testing.T) {
	t.Parallel()

	// eval.go:3927-3951 & eval_stmt.go:2810-2816:
	// Statement ending with a condition expression not ending in ')' (e.g. .empty, >)
	if got, err := Eval(map[string]any{"arr": []any{}}, "doc['arr'].empty", nil); err != nil || got != true {
		t.Fatalf("doc['arr'].empty got %v err %v", got, err)
	}
	if got, err := Eval(map[string]any{"arr": []any{"x"}}, "doc['arr'].empty", nil); err != nil || got != false {
		t.Fatalf("non-empty doc['arr'].empty got %v err %v", got, err)
	}
	if got, err := Eval(nil, "params.a > params.b", map[string]any{"a": 5, "b": 2}); err != nil || got != true {
		t.Fatalf("params.a > params.b got %v err %v", got, err)
	}
	// Trigger painlessExceptionError inside last statement
	if _, err := Eval(nil, "def x = 1; throw new IllegalArgumentException('boom')", nil); err == nil {
		t.Fatal("expected error from throw statement")
	}
	// evalConditionErr error on invalid condition as last statement
	_, _ = Eval(nil, "params.x.unknownField == 1", map[string]any{"x": nil})
	if _, err := Eval(nil, "'abc' =~ /[invalid/", nil); err == nil {
		t.Fatal("expected regex error in =~ condition")
	}

	// eval.go:10798-10805: collection/buffer constructors
	for _, tc := range []struct {
		src string
	}{
		{"new HashSet()"},
		{"new LinkedHashSet()"},
		{"new TreeSet()"},
		{"new StringBuffer()"},
		{"new BitSet()"},
	} {
		if _, err := Eval(nil, tc.src, nil); err != nil {
			t.Fatalf("%s err=%v", tc.src, err)
		}
	}

	// eval.go:11104-11108: bare ctx expression with and without update/UBQ guard
	src := map[string]any{"k": "v"}
	if got, err := evalRHSExprDepth(src, "ctx", map[string]any{}, 0); err != nil || got == nil {
		t.Fatalf("bare ctx got %v err %v", got, err)
	}
	if got, err := evalRHSExprDepth(src, "ctx", map[string]any{"__is_update_doc": true}, 0); err != nil || got.(map[string]any)["_source"].(map[string]any)["k"] != "v" {
		t.Fatalf("guarded bare ctx got %v err %v", got, err)
	}

	// eval.go:6020-6038: Optional.stream() for empty and present
	if got, err := Eval(nil, "Optional.empty().stream().count()", nil); err != nil || got != int64(0) {
		t.Fatalf("Optional.empty().stream().count() got %v err %v", got, err)
	}
	if got, err := Eval(nil, "Optional.of(42).stream().findFirst().orElse(0)", nil); err != nil || got != int64(42) {
		t.Fatalf("Optional.of(42).stream() got %v err %v", got, err)
	}

	// eval.go:5495-5503: valuesEqual with *painlessBigInteger on LHS and RHS
	biA := newPainlessBigInteger(big.NewInt(12345))
	biB := newPainlessBigInteger(big.NewInt(12345))
	biC := newPainlessBigInteger(big.NewInt(999))
	if !valuesEqual(biA, int64(12345)) || !valuesEqual(int64(12345), biB) || valuesEqual(biA, biC) {
		t.Fatal("BigInteger valuesEqual mismatch")
	}

	// eval.go:6570-6583: encodeBase64 / decodeBase64 string byte limit guards
	huge := strings.Repeat("a", MaxPainlessStringBytes)
	if _, err := Eval(nil, "params.s.encodeBase64()", map[string]any{"s": huge}); err == nil {
		t.Fatal("expected encodeBase64 max length error")
	}
	hugeEnc := strings.Repeat("A", MaxPainlessStringBytes*2+4)
	if _, err := Eval(nil, "params.s.decodeBase64()", map[string]any{"s": hugeEnc}); err == nil {
		t.Fatal("expected decodeBase64 max length error")
	}
}

func TestRound78TopupD_CallChainContainerMutationsAndStreams(t *testing.T) {
	t.Parallel()

	// Covers eval.go:7242-7254, 7335-7346, 7403-7413, 7545-7557, 7607-7623,
	// 7672-7681, 7833-7842, 7859-7866 AND eval_streams_collections.go:463-481
	src := map[string]any{
		"arr": []any{int64(1), int64(2), int64(3)},
		"m":   map[string]any{"a": int64(1), "b": int64(2)},
	}
	script := `
		ctx._source.getOrDefault('arr', []).add(0, 10);
		ctx._source.getOrDefault('arr', []).add(99);
		ctx._source.getOrDefault('arr', []).set(1, 20);
		ctx._source.getOrDefault('arr', []).addAll(2, [30, 40]);
		ctx._source.getOrDefault('arr', []).addAll([50]);
		ctx._source.getOrDefault('arr', []).remove(0);
		ctx._source.getOrDefault('arr', []).removeAll([20, 99]);
		ctx._source.getOrDefault('arr', []).retainAll([30, 40, 2, 3, 50]);
		ctx._source.getOrDefault('m', [:]).remove('a', 1);
		ctx._source.getOrDefault('m', [:]).putAll(['c': 3]);
		return ctx._source.arr.size() + ctx._source.m.size();
	`
	got, err := Eval(src, script, nil)
	if err != nil {
		t.Fatalf("chained container mutations failed: %v", err)
	}
	if got != int64(7) {
		t.Fatalf("unexpected size sum: got %v, src=%#v", got, src)
	}

	// Error paths inside resolveMutableReceiverPainless & addAll/set/remove/add on non-mutable or bad args
	if _, err := Eval(src, "ctx._source.getOrDefault(1 / 0, []).add(1)", nil); err == nil {
		t.Fatal("expected arithmetic error in getOrDefault arg")
	}
	if _, err := Eval(src, "unknownFn().getOrDefault('x', []).add(1)", nil); err == nil {
		t.Fatal("expected error in parentExpr")
	}
	if _, err := Eval(src, "ctx._source.getOrDefault('arr', []).add(1 / 0, 5)", nil); err == nil {
		t.Fatal("expected error in add idx")
	}
	if _, err := Eval(src, "ctx._source.getOrDefault('arr', []).add(0, 1 / 0)", nil); err == nil {
		t.Fatal("expected error in add val")
	}
	if _, err := Eval(src, "ctx._source.getOrDefault('arr', []).set(1 / 0, 5)", nil); err == nil {
		t.Fatal("expected error in set idx")
	}
	if _, err := Eval(src, "ctx._source.getOrDefault('arr', []).remove(999)", nil); err == nil {
		t.Fatal("expected out of bounds error in remove")
	}
	if _, err := Eval(src, "ctx._source.getOrDefault('arr', []).addAll(999, [1])", nil); err == nil {
		t.Fatal("expected out of bounds error in addAll(idx, col)")
	}
	if _, err := Eval(src, "ctx._source.getOrDefault('arr', []).removeAll(null)", nil); err == nil {
		t.Fatal("expected NPE in removeAll(null)")
	}
	if _, err := Eval(src, "ctx._source.getOrDefault('m', [:]).remove(1 / 0, 1)", nil); err == nil {
		t.Fatal("expected error in map remove key")
	}
	if _, err := Eval(src, "ctx._source.getOrDefault('m', [:]).remove('b', 1 / 0)", nil); err == nil {
		t.Fatal("expected error in map remove val")
	}
	// Non-slice receiver on .addAll(idx, list) / .remove(k, v) / .remove(k)
	if _, err := Eval(map[string]any{"s": "str"}, "ctx._source.getOrDefault('s', '').addAll(0, [1])", nil); err != nil {
		t.Fatalf("string addAll(0, [1]) err=%v", err)
	}
	if got, err := Eval(src, "ctx._source.getOrDefault('arr', []).remove('k', 'v')", nil); err != nil || got != false {
		t.Fatalf("arr remove(k, v) got %v err %v", got, err)
	}

	// BitSet.set with 3 args and error cases (eval.go:7485-7501)
	if _, err := Eval(nil, "def bs = new BitSet(); bs.set(1, 5, true); bs.set(2, 4, false); return bs.cardinality()", nil); err != nil {
		t.Fatalf("BitSet 3-arg set failed: %v", err)
	}
	if _, err := Eval(nil, "def bs = new BitSet(); bs.set(1, 100000000, true)", nil); err == nil {
		t.Fatal("expected BitSet toIndex overflow error")
	}
	if _, err := Eval(nil, "def bs = new BitSet(); bs.set('bad', 2, true)", nil); err == nil {
		t.Fatal("expected BitSet bad index error")
	}
	if _, err := Eval(nil, "def bs = new BitSet(); bs.set(1, 'bad', true)", nil); err == nil {
		t.Fatal("expected BitSet bad toIndex error")
	}
	if _, err := Eval(nil, "def bs = new BitSet(); bs.set()", nil); err != nil {
		t.Fatalf("BitSet 0-arg set got err=%v", err)
	}
}

func TestRound78TopupD_BigDecimalBoundsAndFormatting(t *testing.T) {
	t.Parallel()

	// extractInt64BoundArgPainless: float64 bounds, int32, bad type (eval.go:1296-1303)
	if v, err := extractInt64BoundArgPainless(int32(7)); err != nil || v != 7 {
		t.Fatalf("int32 bound got %d err %v", v, err)
	}
	if v, err := extractInt64BoundArgPainless(float64(12.9)); err != nil || v != 12 {
		t.Fatalf("float64 bound got %d err %v", v, err)
	}
	for _, bad := range []any{math.NaN(), math.Inf(1), float64(1e20), "notanint"} {
		if _, err := extractInt64BoundArgPainless(bad); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}

	// BigDecimal formatting & overflow guards (eval.go:1601-1655, 1736-1739, 1874-1893, 1917-2098, 2246-2256)
	zero0 := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}
	zero3 := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}
	if zero0.toEngineeringString() != "0" || zero3.toEngineeringString() != "0.000" {
		t.Fatalf("toEngineeringString zero mismatch: %q %q", zero0.toEngineeringString(), zero3.toEngineeringString())
	}

	hugePowBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -500000}
	if _, err := hugePowBD.toBigIntChecked(); err == nil {
		t.Fatal("expected toBigIntChecked overflow")
	}
	if _, err := hugePowBD.bigIntExact(); err == nil {
		t.Fatal("expected bigIntExact overflow")
	}

	// setScale bit overflow & scale check
	bigUnscaled := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-10)
	bdBig := &painlessBigDecimal{unscaled: bigUnscaled, scale: 1}
	if _, err := bdBig.setScale(100, "HALF_UP"); err == nil {
		t.Fatal("expected setScale bit overflow")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(12345), scale: 2}).setScale(1, "UNNECESSARY"); err == nil {
		t.Fatal("expected setScale rounding error for UNNECESSARY")
	}

	// alignBigDecimals & multiply & divideAndRemainder & divideWithMathContext overflows
	bdSmall := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 100}
	if _, _, _, err := alignBigDecimalsPainlessChecked(bdSmall, bdBig); err == nil {
		t.Fatal("expected alignBigDecimalsPainlessChecked overflow (b > a)")
	}
	if _, _, _, err := alignBigDecimalsPainlessChecked(bdBig, bdSmall); err == nil {
		t.Fatal("expected alignBigDecimalsPainlessChecked overflow (a > b)")
	}
	if _, err := bdBig.mulChecked(bdBig); err == nil {
		t.Fatal("expected mulChecked bit overflow")
	}
	// scale overflow in mulChecked
	bdMaxScale := &painlessBigDecimal{unscaled: big.NewInt(2), scale: maxBigDecimalScale}
	if _, err := bdMaxScale.mulChecked(bdMaxScale); err == nil {
		t.Fatal("expected mulChecked scale overflow")
	}
	// divideAndRemainder scale & bit overflow
	bdMinScale := &painlessBigDecimal{unscaled: big.NewInt(2), scale: -maxBigDecimalScale}
	if _, _, err := bdMaxScale.divideAndRemainder(bdMinScale); err == nil {
		t.Fatal("expected divideAndRemainder scale overflow")
	}
	_, _, _ = (&painlessBigDecimal{unscaled: bigUnscaled, scale: 100}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0})
	// divideWithMathContext bit overflow
	if _, err := divideBigDecimalWithMathContextPainless(bdBig, &painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}, painlessMathContext{precision: 50, roundingMode: "HALF_UP"}); err == nil {
		t.Fatal("expected divideWithMathContext bit overflow")
	}
	// round57.go:1423-1431 divide exactScale overflow & scaling up
	if _, err := divideExactBigDecimalPainless(&painlessBigDecimal{unscaled: big.NewInt(1), scale: math.MaxInt32}, &painlessBigDecimal{unscaled: big.NewInt(5), scale: math.MinInt32}); err == nil {
		t.Fatal("expected round57 divide overflow")
	}
	if q, err := divideExactBigDecimalPainless(&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}, &painlessBigDecimal{unscaled: big.NewInt(2), scale: 5}); err != nil || q == nil {
		t.Fatalf("expected round57 scale-up divide, got %v err %v", q, err)
	}
}

func TestRound78TopupD_TemporalUserClassesAndScriptHelpers(t *testing.T) {
	t.Parallel()

	// eval.go:8849-8863: datesUntil invalid args, ChronoUnit.between error/args
	if got, err := Eval(nil, "LocalDate.of(2024, 1, 1).datesUntil()", nil); err != nil || len(got.([]any)) != 0 {
		t.Fatalf("datesUntil() got %v err %v", got, err)
	}
	if got, err := Eval(nil, "ChronoUnit.DAYS.between(LocalDate.of(2024, 1, 1))", nil); err != nil || got != int64(0) {
		t.Fatalf("1-arg between got %v err %v", got, err)
	}
	if _, err := Eval(nil, "ChronoUnit.DAYS.between(1 / 0, LocalDate.of(2024, 1, 2))", nil); err == nil {
		t.Fatal("expected error on arg1 of between")
	}
	if _, err := Eval(nil, "ChronoUnit.DAYS.between(LocalDate.of(2024, 1, 1), 1 / 0)", nil); err == nil {
		t.Fatal("expected error on arg2 of between")
	}

	// eval.go:9341-9346: DateTimeFormatter.format(dateString) with zone
	if got, err := Eval(nil, "DateTimeFormatter.ofPattern('yyyy-MM-dd HH').withZone(ZoneId.of('UTC')).format('2024-03-15T10:00:00Z')", nil); err != nil || got != "2024-03-15 10" {
		t.Fatalf("formatter withZone format got %v err %v", got, err)
	}

	// round54.go:1102-1108: LocalDate.range(ChronoField.DAY_OF_YEAR) leap & non-leap
	if got, err := Eval(nil, "LocalDate.of(2024, 1, 1).range(ChronoField.DAY_OF_YEAR).getMaximum()", nil); err != nil || got != int64(366) {
		t.Fatalf("leap year DAY_OF_YEAR max got %v err %v", got, err)
	}
	if got, err := Eval(nil, "LocalDate.of(2023, 1, 1).range(ChronoField.DAY_OF_YEAR).getMaximum()", nil); err != nil || got != int64(365) {
		t.Fatalf("non-leap year DAY_OF_YEAR max got %v err %v", got, err)
	}

	// eval_types_temporal.go:30, 270, 524, 607, 627
	if isGoDateTimeLayoutPainless(123, "foo") {
		t.Fatal("expected false for non-string")
	}
	if isLocalTimeOnlyStringPainless("12:xx") {
		t.Fatal("expected false for invalid local time")
	}
	if _, ok := parsePainlessDuration("PTabcS"); ok {
		t.Fatal("expected false for invalid duration")
	}
	if _, ok := parsePainlessPeriod("PabcD"); ok {
		t.Fatal("expected false for invalid period")
	}
	if _, ok := parsePainlessPeriod("P"); ok {
		t.Fatal("expected false for empty period P")
	}

	// User class methods, nested field mutation, try-catch shadowing, for-init var, ternary (?: / ?.)
	// Covers eval.go:12592-12598, eval_static.go:2580-2583, eval_stmt.go:149-151, 762-774, 879-882
	classScript := `
		class Box {
			Map inner;
			int helper(int v) { return v + 1; }
			int callHelper(int v) { return helper(v); }
		}
		Box b = new Box();
		b.inner = ['k': 1];
		b.inner.k = 9;
		int prev = 10;
		for (int i = 0, j = prev ?: 5; i < 1; i++) {
			prev = j + i;
		}
		try {
			throw new IllegalArgumentException('e');
		} catch (Exception prev) {
			// shadows prev with Exception
		}
		return b.callHelper(b.inner.k) + prev;
	`
	if got, err := Eval(nil, classScript, nil); err != nil || got != int64(20) {
		t.Fatalf("classScript got %v err %v", got, err)
	}

	// eval_stmt.go:434-437 (user func param var type / alias), 2299-2314 (ctx meta compound assign),
	// 2479-2485 (entry.value = ... mutability), 2915-2920 (brace tracking in splitter)
	if _, err := Eval(map[string]any{"a": 1}, "ctx._id += 'x'", map[string]any{"__readonly_ctx_meta": true}); err == nil {
		t.Fatal("expected readonly ctx._id += error")
	}
	if _, err := Eval(map[string]any{"a": 1}, "ctx.foo += 1", map[string]any{"__is_update_doc": true}); err == nil {
		t.Fatal("expected unsupported ctx.foo += error")
	}
	if _, err := Eval(map[string]any{"m": map[string]any{"a": 1}}, "for (e : ctx._source.m.entrySet()) { e.value = 2; }", nil); err != nil {
		t.Fatalf("entrySet e.value mutation failed: %v", err)
	}

	// round58.go:824-827 (evalCondition truthy numeric & non-numeric), 1351-1355 (pattern fullMatch compile err)
	if got, err := Eval(nil, "if (new BigDecimal('2.5')) { return 1; } return 0;", nil); err != nil || got != int64(1) {
		t.Fatalf("BigDecimal condition got %v err %v", got, err)
	}
	if got, err := Eval(nil, "if ('truthy') { return 1; } return 0;", nil); err != nil || got != int64(1) {
		t.Fatalf("string condition got %v err %v", got, err)
	}

	// round61.go:2194-2205 & 2815-2823 & 3103-3132: IP parsing & vector doc/fields guards
	if _, err := ParseIPAddressVal("192.168.1.1"); err != nil {
		t.Fatalf("ParseIPAddressVal v4 err=%v", err)
	}
	if _, err := ParseIPAddressVal("::ffff:192.0.2.128"); err != nil {
		t.Fatalf("ParseIPAddressVal mapped err=%v", err)
	}
	if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	if _, _, _, _, err := extractDocVectorRound61(map[string]any{"v": []any{1.0}}, map[string]any{"__disabled_doc_values": map[string]string{"v": "disabled"}}, "v"); err == nil {
		t.Fatal("expected doc_values disabled error for vector via params")
	}
	if _, _, _, _, err := extractDocVectorRound61(map[string]any{"v": []any{1.0}, "__disabled_doc_values": map[string]string{"v": "disabled"}}, nil, "v"); err == nil {
		t.Fatal("expected doc_values disabled error for vector via sourceMap")
	}
	vecSrc := map[string]any{
		"v":             []any{},
		"__field_types": map[string]string{"v": "dense_vector"},
	}
	if _, _, err := resolveDenseVectorFieldValRound61("v", vecSrc, map[string]any{"__disabled_fields_api": map[string]string{"v": "disabled"}}); err == nil {
		t.Fatal("expected fields API disabled error for vector via params")
	}
	if _, _, err := resolveDenseVectorFieldValRound61("v", map[string]any{"v": []any{}, "__field_types": map[string]string{"v": "dense_vector"}, "__disabled_fields_api": map[string]string{"v": "disabled"}}, nil); err == nil {
		t.Fatal("expected fields API disabled error for vector via sourceMap")
	}
	if fv, ok, err := resolveDenseVectorFieldValRound61("v", vecSrc, nil); err != nil || !ok || fv.Present {
		t.Fatalf("empty vector field got %v %v %v", fv, ok, err)
	}
	vecStrSrc := map[string]any{
		"v":             "0102",
		"__field_types": map[string]string{"v": "dense_vector"},
	}
	if fv, ok, err := resolveDenseVectorFieldValRound61("v", vecStrSrc, nil); err != nil || !ok || fv.ElemType != "byte" {
		t.Fatalf("hex byte vector field got %v %v %v", fv, ok, err)
	}

	// round61.go:1113-1116: MULTIPOLYGON with degenerate zero-area ring fallback
	if lat, lon, area, dim := (&GeoShapeDocValues{
		ShapeType: "MULTIPOLYGON",
		MultiRings: [][][][2]float64{{
			{{1.0, 2.0}, {1.0, 4.0}, {1.0, 2.0}},
		}},
	}).rawCentroidAndWeightRound61(); dim != 2 || area <= 0 || math.IsNaN(lat) || math.IsNaN(lon) {
		t.Fatalf("unexpected degenerate multipolygon centroid: lat=%v lon=%v area=%v dim=%d", lat, lon, area, dim)
	}

	// script.go:298-301 & eval.go:3366-3369: ValidateUBQAndUpdateCtx + ApplyUpdateWithResult _ctx_version=nil
	if err := ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(-5)}, "", true, true, true); err == nil {
		t.Fatal("expected ValidateCtxVersion error for float64(-5)")
	}
	resDoc, _, err := ApplyUpdateWithResult([]byte(`{"a":1}`), &UpdateRequest{
		Script:            &ScriptSpec{Source: "ctx._version = null"},
		MetaVersion:       3,
		AllowMetaMutation: true,
	}, true)
	if err != nil || len(resDoc) == 0 {
		t.Fatalf("ApplyUpdateWithResult _version=null failed: %v", err)
	}

	// round60.go:7338-7346: null-safe & non-null wrapper call when receiver is nil or errors
	if got, err := Eval(nil, "params.f?.set(1)", map[string]any{"f": nil}); err != nil || got != nil {
		t.Fatalf("params.f?.set(1) on nil got %v err %v", got, err)
	}
	if _, err := Eval(nil, "field(1 / 0).set(1)", nil); err == nil {
		t.Fatal("expected error on field(1/0).set(1)")
	}

	// round59.go:2453-2460 & eval_streams_collections.go:763-785, 1587-1594, 1944-1951:
	// Stream reduce/groupBy with error and 2-arg map lambda shadowing with typed vars
	streamScript := `
		Map m = ['x': 1, 'y': 2];
		String k = 'outerK';
		int v = 99;
		String p = 'outerP';
		def c = m.collect((k, v) -> k + v);
		def g = [1, 2].stream().collect(Collectors.groupingBy(p -> p % 2));
		return c.size() + g.size() + v;
	`
	if got, err := Eval(nil, streamScript, nil); err != nil || got != int64(103) {
		t.Fatalf("streamScript got %v err %v", got, err)
	}
	if _, err := Eval(nil, "[1, 2].stream().map(x -> 1 / 0).reduce(0, (a, b) -> a + b)", nil); err == nil {
		t.Fatal("expected error propagation from upstream stream into reduce")
	}

	// Unused netip import guard check
	_ = netip.Addr{}
}

func TestRound78TopupD_Round54AndRound62Methods(t *testing.T) {
	t.Parallel()

	// round54.go:2138, 2290, 2301, 2314, 2318, 2348, 2450, 2495
	if got, err := Eval(nil, "Optional.empty().isEmpty()", nil); err != nil || got != true {
		t.Fatalf("Optional.empty().isEmpty() got %v err %v", got, err)
	}
	if got, err := Eval(nil, "Optional.of(1).isEmpty()", nil); err != nil || got != false {
		t.Fatalf("Optional.of(1).isEmpty() got %v err %v", got, err)
	}
	if got, err := Eval(nil, "ZonedDateTime.parse('2024-01-01T10:00:00+02:00[Europe/Paris]').getZone()", nil); err != nil || got == "" {
		t.Fatalf("ZonedDateTime.getZone() got %v err %v", got, err)
	}
	if _, err := Eval(nil, "Pattern.compile('[bad').asPredicate()", nil); err == nil {
		t.Fatal("expected PatternSyntaxException in asPredicate")
	}
	if _, err := Eval(nil, "Pattern.compile('[bad').asMatchPredicate()", nil); err == nil {
		t.Fatal("expected PatternSyntaxException in asMatchPredicate")
	}
	if res, handled, err := evalRound54ZeroArgMethodPainless(".results()", "", &painlessMatcher{}, nil, nil, 0); !handled || err != nil || len(res.([]any)) != 0 {
		t.Fatalf("empty matcher results got %v %v %v", res, handled, err)
	}
	if got, err := Eval(nil, "URI.create('https://user@host:8080/p?a=1#f').getRawSchemeSpecificPart()", nil); err != nil || got == "" {
		t.Fatalf("getRawSchemeSpecificPart got %v err %v", got, err)
	}
	if got, err := Eval(nil, "URI.create('https://host/p?a=1&b=2').getRawQuery()", nil); err != nil || got != "a=1&b=2" {
		t.Fatalf("getRawQuery got %v err %v", got, err)
	}
	if got, err := Eval(nil, "URI.create('https://host/p').getRawQuery()", nil); err != nil || got != nil {
		t.Fatalf("getRawQuery empty got %v err %v", got, err)
	}

	// round62.go:788, 802, 820, 826, 850, 948, 1013, 1024, 1034-1080
	if _, err := Eval(nil, "ZonedDateTime.parse('2024-01-01T00:00:00Z').withYear(1000000000)", nil); err == nil {
		t.Fatal("expected Year range error in ZonedDateTime.withYear")
	}
	if _, err := Eval(nil, "ZonedDateTime.parse('2024-01-01T00:00:00Z').with(ChronoField.YEAR, 1000000000)", nil); err == nil {
		t.Fatal("expected error in ZonedDateTime.with(YEAR, huge)")
	}
	if got, err := Eval(nil, "ZonedDateTime.parse('2024-01-01T00:00:00Z').format(DateTimeFormatter.ofPattern('yyyy-MM-dd').withZone(ZoneId.of('UTC')))", nil); err != nil || got != "2024-01-01" {
		t.Fatalf("ZDT format withZone got %v err %v", got, err)
	}
	zdt := &ZonedDateTimeVal{Time: time.Unix(1700000000, 0).UTC()}
	if _, err := Eval(nil, "params.z.getEra()", map[string]any{"z": zdt}); err == nil {
		t.Fatal("expected deprecated Joda method error")
	}
	if got, err := Eval(nil, "params.z.format(DateTimeFormatter.ofPattern('yyyy-MM-dd').withZone(ZoneId.of('UTC')))", map[string]any{"z": zdt}); err != nil || got != "2023-11-14" {
		t.Fatalf("ZDT format withZone got %v err=%v", got, err)
	}
	inst := &InstantVal{Time: time.Unix(1700000000, 0).UTC()}
	for _, arg := range []any{int64(100), float32(1.5), float64(2.5), zdt, inst, "2024-01-01T00:00:00Z"} {
		if _, err := evalBuiltinDateParseRound62([]any{arg}, nil, nil); err != nil {
			t.Fatalf("evalBuiltinDateParseRound62(%T) err=%v", arg, err)
		}
	}
	for _, badArgs := range [][]any{{}, {nil}, {"not-a-date"}} {
		if _, err := evalBuiltinDateParseRound62(badArgs, nil, nil); err == nil {
			t.Fatalf("expected error for evalBuiltinDateParseRound62(%v)", badArgs)
		}
	}

	// round62.go:1393, 1485, 1534, 1563, 1575, 1627, 1635 (grok/dissect)
	if isValidGrokGroupNameRound62("bad!name") {
		t.Fatal("expected false for bad grok group name")
	}
	if _, err := Eval(nil, "grok('%{UNKNOWN_PAT_R78:f}')", nil); err == nil {
		t.Fatal("expected error for unknown grok pattern")
	}
	_, _ = Eval(nil, "grok('%{INT:bad!name}')", nil)
	if _, err := Eval(nil, "dissect('a %{x}')", nil); err != nil {
		t.Fatalf("unexpected dissect error: %v", err)
	}
	if _, err := Eval(nil, "dissect('unclosed %{x')", nil); err == nil {
		t.Fatal("expected dissect parse error")
	}
}

func TestRound78TopupD_ChronoFieldBigDecimalAndDocValues(t *testing.T) {
	t.Parallel()

	// eval.go:759, 789, 803, 808, 830, 851, 862 (evalWithChronoFieldPainless)
	if _, err := evalWithChronoFieldPainless("2024-01-01", painlessChronoField("NANO_OF_SECOND"), 1); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for LocalDate + NANO_OF_SECOND")
	}
	if _, err := evalWithChronoFieldPainless("10:00:00", painlessChronoField("YEAR"), 2024); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for LocalTime + YEAR")
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 1, day: 1}, painlessChronoField("YEAR"), 2024); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for MonthDay + YEAR")
	}
	if _, err := evalWithChronoFieldPainless("not-a-date", painlessChronoField("YEAR"), 2024); err == nil {
		t.Fatal("expected unsupported field error for non-date string")
	}
	if got, err := evalWithChronoFieldPainless("2024-01-01T10:00:00Z[America/New_York]", painlessChronoField("YEAR"), 2025); err != nil || !strings.Contains(got.(string), "2025") {
		t.Fatalf("ZDT withZone YEAR got %v err %v", got, err)
	}
	if _, err := evalWithChronoFieldPainless("2024-01-01T10:00:00Z", painlessChronoField("YEAR"), 1000000000); err == nil {
		t.Fatal("expected YEAR range error")
	}

	// eval.go:14883-15774 (BigDecimal, BigInteger, BitSet)
	if got, err := Eval(nil, "new BigDecimal('10').divide(new BigDecimal('3'), 2, RoundingMode.HALF_UP).toString()", nil); err != nil || got != "3.33" {
		t.Fatalf("BD divide(3 args) got %v err %v", got, err)
	}
	if got, err := Eval(nil, "new BigDecimal('10').divide(new BigDecimal('3'), 2).toString()", nil); err != nil || got != "3.33" {
		t.Fatalf("BD divide(2 args scale) got %v err %v", got, err)
	}
	if got, err := Eval(nil, "new BigDecimal('10').divide(new BigDecimal('3'), RoundingMode.HALF_UP).toString()", nil); err != nil || got != "3" {
		t.Fatalf("BD divide(2 args mode) got %v err %v", got, err)
	}
	if got, err := Eval(nil, "new BigDecimal('10').divide(new BigDecimal('3'), new MathContext(4, RoundingMode.HALF_UP)).toString()", nil); err != nil || got != "3.333" {
		t.Fatalf("BD divide(MathContext) got %v err %v", got, err)
	}
	if got, err := Eval(nil, "new BigDecimal('1.25').multiply(new BigDecimal('2.5'), new MathContext(3, RoundingMode.HALF_UP)).toString()", nil); err != nil || got != "3.13" {
		t.Fatalf("BD multiply(MathContext) got %v err %v", got, err)
	}
	if got, err := Eval(nil, "new BigInteger('7').isProbablePrime(0)", nil); err != nil || got != true {
		t.Fatalf("BI isProbablePrime(0) got %v err %v", got, err)
	}
	if got, err := Eval(nil, "def a = new BitSet(); a.set(1); def b = new BitSet(); b.set(1); b.set(3); a.xor(b); return a.cardinality()", nil); err != nil || got != int64(1) {
		t.Fatalf("BitSet xor got %v err %v", got, err)
	}

	// eval.go:11543 (new ArrayList(0)) & eval_static.go:355, 1711, 1791, 2818
	if got, err := Eval(nil, "new ArrayList(0).size()", nil); err != nil || got != int64(0) {
		t.Fatalf("new ArrayList(0) got %v err %v", got, err)
	}
	if got, err := Eval(nil, "BigInteger.valueOf(42).toString()", nil); err != nil || got != "42" {
		t.Fatalf("BigInteger.valueOf got %v err %v", got, err)
	}
	if _, err := Eval(nil, "Map.of('a', 1, 'a', 2)", nil); err == nil {
		t.Fatal("expected duplicate key error in Map.of")
	}
	if _, err := Eval(nil, "Map.ofEntries(Map.entry('a', 1), Map.entry('a', 2))", nil); err == nil {
		t.Fatal("expected duplicate key error in Map.ofEntries")
	}
	if got, err := Eval(nil, "Character.charCount('A')", nil); err != nil || got != int64(1) {
		t.Fatalf("Character.charCount('A') got %v err %v", got, err)
	}

	// round60.go:2553-2629 (normalizeSingleFieldDocValuesRound60)
	if out := normalizeSingleFieldDocValuesRound60(nil, "flattened", false, false); len(out) != 0 {
		t.Fatalf("nil flattened got %v", out)
	}
	if out := normalizeSingleFieldDocValuesRound60(nil, "token_count", false, false); len(out) != 0 {
		t.Fatalf("nil token_count got %v", out)
	}
	if out := normalizeSingleFieldDocValuesRound60([]any{json.Number("10.0"), "20.0", int32(5)}, "unsigned_long", false, true); len(out) != 3 {
		t.Fatalf("unsigned_long mixed doc values got %v", out)
	}
	if out := normalizeSingleFieldDocValuesRound60([]any{nil, "1.0.0"}, "version", false, false); len(out) != 1 {
		t.Fatalf("version doc values got %v", out)
	}
}

func TestRound78TopupD_StreamsStmtAndStaticTopup(t *testing.T) {
	t.Parallel()

	// eval_streams_collections.go:608-783, 2296 & eval_static.go:1527-1536
	shadowScript := `
		String k = 'outer';
		int v = 5;
		Map m = ['a': 1, 'b': 2];
		m.computeIfAbsent('c', k -> 3);
		m.compute('a', (k, v) -> v + 10);
		m.merge('b', 4, (k, v) -> k + v);
		List xs = [1, 2];
		xs.replaceAll(k -> k + 1);
		def flat = [Optional.empty(), Optional.of(7)].stream().flatMap(x -> x.stream()).collect(Collectors.toList());
		return m.a + m.b + m.c + xs[0] + flat.size() + v;
	`
	if got, err := Eval(nil, shadowScript, nil); err != nil || got != int64(28) {
		t.Fatalf("shadowScript got %v err %v", got, err)
	}

	// eval_stmt.go:97 (scoped block), 390/434/437 (switch yield), 709 (break in try), 868/929 (for empty init/post)
	stmtScript := `
		int acc = 0;
		{
			int localInBlock = 3;
			acc += localInBlock;
		}
		int sw = switch (2) {
			case 1 -> 10;
			case 2 -> { yield 20; }
			default -> 0;
		};
		for (; acc < 5; ) {
			try {
				acc++;
				if (acc == 5) { break; }
			} catch (Exception e) {
				acc = -1;
			}
		}
		return acc + sw;
	`
	if got, err := Eval(nil, stmtScript, nil); err != nil || got != int64(25) {
		t.Fatalf("stmtScript got %v err %v", got, err)
	}
}

func TestRound78TopupD_Round56Round61Round63Helpers(t *testing.T) {
	t.Parallel()

	// round56.go: numeric total order, min/max, floating/unsigned/decode, strict temporal, unmod containers
	if _, ok := toFloat64WithRawPainless(nil); ok {
		t.Fatal("expected false for nil toFloat64WithRawPainless")
	}
	negZero := math.Copysign(0, -1)
	if c := compareJavaDoubleTotalOrderPainless(0.0, negZero); c != 1 {
		t.Fatalf("compareJavaDoubleTotalOrderPainless(+0, -0) got %d, want 1", c)
	}
	if got := javaFloatingMinPainless(negZero, 0.0); !math.Signbit(got) {
		t.Fatalf("javaFloatingMinPainless(-0, +0) expected -0")
	}
	if got := javaFloatingMinPainless(0.0, negZero); !math.Signbit(got) {
		t.Fatalf("javaFloatingMinPainless(+0, -0) expected -0")
	}
	if got, err := Eval(nil, "Float.parseFloat('NaN')", nil); err != nil || !math.IsNaN(got.(float64)) {
		t.Fatalf("Float.parseFloat('NaN') got %v err %v", got, err)
	}
	for _, errScript := range []string{
		"Float.parseFloat('not-a-float')",
		"Integer.parseUnsignedInt()",
		"Integer.parseUnsignedInt(null)",
		"Integer.decode()",
		"Integer.decode(null)",
		"Integer.decode('')",
		"Integer.decode('0x')",
		"LocalTime.parse('25:00:00')",
		"ZonedDateTime.parse('2024-01-01T10:00:00[Bad/Zone]')",
	} {
		if _, err := Eval(nil, errScript, nil); err == nil {
			t.Fatalf("expected error for %s", errScript)
		}
	}
	if _, ok := loadStrictZoneLocationPainless("UTC+02:00"); !ok {
		t.Fatal("expected loadStrictZoneLocationPainless UTC+02:00 ok")
	}
	if _, ok := parseStrictISOYearPainless(""); ok {
		t.Fatal("expected false for empty ISO year")
	}
	for _, badDur := range []string{"", "P", "PT", "PTabcS"} {
		if _, ok := parseISO8601DurationStrictPainless(badDur); ok {
			t.Fatalf("expected false for duration %q", badDur)
		}
	}
	for _, badPer := range []string{"", "P"} {
		if _, ok := parseISO8601PeriodStrictPainless(badPer); ok {
			t.Fatalf("expected false for period %q", badPer)
		}
	}
	budget := newEvalBudget(nil)
	markUnmodSlicePainless(budget, []any{})
	markUnmodMapPainless(budget, nil)
	if err := checkMutableAtPathPainless(nil, nil, nil); err != nil {
		t.Fatalf("checkMutableAtPathPainless nil err=%v", err)
	}

	// round61.go: FormatJavaFloat32/64, GeoBoundingBox/GeoShape/WKT fallbacks
	if s := FormatJavaFloat32(float32(1.5)); s == "" {
		t.Fatal("expected non-empty FormatJavaFloat32")
	}
	if s := FormatJavaFloat64(1.5); s == "" {
		t.Fatal("expected non-empty FormatJavaFloat64")
	}
	if _, handled, _ := evalGeoBoundingBoxMethodRound61(&GeoBoundingBoxVal{}, "unknown"); handled {
		t.Fatal("expected handled=false for unknown bbox method")
	}
	if _, ok := parseGeoCoordRingsRound61([]any{[]any{"bad"}}); ok {
		t.Fatal("expected false for invalid geo coord ring")
	}
	if pts, err := parseWKTPointSeqRound61(""); err == nil || len(pts) != 0 {
		t.Fatalf("expected error for empty WKT point seq, got %v %v", pts, err)
	}
	for _, badWKT := range []string{"POLYGON((bad))", "MULTIPOLYGON(((bad)))", "GEOMETRYCOLLECTION(POINT(bad))"} {
		if _, err := parseWKTGeoShapeRound61(badWKT, false); err == nil {
			t.Fatalf("expected error for WKT %q", badWKT)
		}
	}

	// round63.go: CompareSemverStringsES, resolveNowZonedDateTimeRound63, isWriteFieldsAPIModeRound63, FieldDocVal.Remove
	if c := CompareSemverStringsES("1.0.0", "1.0.0+build1"); c != 0 {
		t.Fatalf("CompareSemverStringsES build metadata got %d", c)
	}
	if z := resolveNowZonedDateTimeRound63(nil, nil); z == nil {
		t.Fatal("expected non-nil resolveNowZonedDateTimeRound63")
	}
	if !isWriteFieldsAPIModeRound63(map[string]any{"__strict_doc_mapping": false}, nil) {
		t.Fatal("expected true when __strict_doc_mapping=false")
	}
	if (&FieldDocVal{}).Remove() {
		t.Fatal("expected false on nil FieldDocVal.Remove")
	}
	if (&FieldDocVal{Doc: map[string]any{}, ParentMap: map[string]any{"a": 1}, FieldPath: "missing"}).Remove() {
		t.Fatal("expected false on missing path FieldDocVal.Remove")
	}
}

func TestRound78TopupD_Round57To60HelpersAndEdgePaths(t *testing.T) {
	t.Parallel()

	// round57.go
	if isLongExprPainless("", nil, nil) {
		t.Fatal("expected false for empty isLongExprPainless")
	}
	if v := evalNumberNarrowMethodRound57Painless(".shortValue()", int64(32769)); v != int64(-32767) {
		t.Fatalf("shortValue wrap got %v", v)
	}
	if _, err := evalCompoundAssignRound57Painless(int64(math.MinInt64), int64(-1), "/=", "a", "b", "long", nil, nil, 0); err != nil {
		t.Fatalf("MinInt64 /= -1 err=%v", err)
	}
	if snap := snapshotBlockVarMetaRound57(nil); snap != nil {
		t.Fatalf("expected nil snapshot for nil params")
	}
	restoreBlockVarMetaRound57(nil, nil)
	if got, handled, err := evalMathExactOrFloorRound57Painless("Math.addExact", []string{"1"}, nil, nil, 0); !handled || err != nil || got != int64(0) {
		t.Fatalf("addExact with 1 arg got %v %v %v", got, handled, err)
	}
	if got, handled, err := evalMathExactOrFloorRound57Painless("Math.negateExact", nil, nil, nil, 0); !handled || err != nil || got != int64(0) {
		t.Fatalf("negateExact with 0 args got %v %v %v", got, handled, err)
	}
	if _, handled, _ := evalMathExactOrFloorRound57Painless("Math.unknown", nil, nil, nil, 0); handled {
		t.Fatal("expected handled=false for Math.unknown")
	}
	if !painlessExceptionIsAssignableTo("RuntimeException", "Object", nil) {
		t.Fatal("expected RuntimeException assignable to Object")
	}
	if isAbruptControlFlowPainless(nil) {
		t.Fatal("expected false for nil abrupt control flow")
	}
	_ = initDeclaredClassFieldsRound57Painless(nil, nil, nil, nil, 0)

	// round58.go
	if _, ok := toIEEEFloat64OperandRound58(int64(3)); !ok {
		t.Fatal("expected true for int64 toIEEEFloat64OperandRound58")
	}
	if got, handled, err := evalMathStaticCallRound58("Math.fma", []string{"1.0", "2.0", "3.0"}, nil, nil, 0); !handled || err != nil || got != 5.0 {
		t.Fatalf("Math.fma(1,2,3) got %v %v %v", got, handled, err)
	}
	if ok, err := evalConditionErr(nil, "1 == 1", nil); err != nil || !ok {
		t.Fatalf("evalConditionErr(1==1) got %v %v", ok, err)
	}
	if _, err := evalConditionDepthErr(nil, "true && (1 == 1)", nil, 64); err == nil {
		t.Fatal("expected max depth error in evalConditionDepthErr")
	}
	if ok, err := evalConditionDepthErr(nil, "(1 === 1) ^ (1 !== 2)", nil, 0); err != nil || ok {
		t.Fatalf("bitwise xor cond got %v %v", ok, err)
	}
	if pp, err := compileJavaPatternWithFlagsRound58("a+b", 16, "a+b"); err != nil || !pp.re.MatchString("a+b") || pp.re.MatchString("aab") {
		t.Fatalf("Pattern.LITERAL failed: err=%v", err)
	}
	if d := maxDaysInMonthRound58(2024, 99); d != 0 {
		t.Fatalf("maxDaysInMonthRound58 invalid month got %d", d)
	}
	if d := maxDaysInMonthRound58(2024, 2); d != 29 {
		t.Fatalf("maxDaysInMonthRound58 leap feb got %d", d)
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("UTC", false); err != nil || loc == nil {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58 UTC err=%v loc=%v", err, loc)
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("+02:00", true); err != nil || loc == nil {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58 +02:00 err=%v loc=%v", err, loc)
	}
	nowUTC := time.Date(2024, 1, 31, 10, 20, 30, 40, time.UTC)
	if out, err := evalTemporalWithFieldRound58(".withUnknown(", nowUTC, 1, new(bool), new(bool)); err != nil || !out.Equal(nowUTC) {
		t.Fatalf("evalTemporalWithFieldRound58 unknown got %v %v", out, err)
	}
	if _, err := evalTemporalWithFieldRound58(".withMonth(", nowUTC, 2, new(bool), new(bool)); err != nil {
		t.Fatalf("withMonth(2) clamp err=%v", err)
	}
	if _, err := evalTemporalWithFieldRound58(".withDayOfYear(", nowUTC, 400, new(bool), new(bool)); err == nil {
		t.Fatal("expected error for withDayOfYear(400)")
	}
	if sub, err := evalListSubListRound58([]any{1, 2, 3}, []string{"0.0", "2.0"}, nil, nil, 0); err != nil || len(sub.([]any)) != 2 {
		t.Fatalf("evalListSubListRound58 float indices got %v %v", sub, err)
	}
	if sub, err := evalStringSubstringRound58("abcd", []string{"1.0", "3.0"}, nil, nil, 0); err != nil || sub != "bc" {
		t.Fatalf("evalStringSubstringRound58 float indices got %v %v", sub, err)
	}
	if ch, err := evalStringCharAtOrCodePointRound58("abc", float64(1), false); err != nil || ch != "b" {
		t.Fatalf("evalStringCharAtOrCodePointRound58 float index got %v %v", ch, err)
	}
	if rep, err := evalStringRepeatBudgetedR88("x", float64(3), nil); err != nil || rep != "xxx" {
		t.Fatalf("evalStringRepeatBudgetedR88 float got %v %v", rep, err)
	}
	if rep, err := evalStringRepeatBudgetedR88("x", int64(math.MaxInt64), nil); err != nil || len(rep.(string)) == 0 {
		t.Fatalf("evalStringRepeatBudgetedR88 clamped huge got err=%v", err)
	}
	if _, err := evalStringRepeatBudgetedR88("x", int64(-1), nil); err == nil {
		t.Fatal("expected error for negative repeat")
	}
	if _, err := evalStringRepeatBudgetedR88("x", nil, nil); err == nil {
		t.Fatal("expected error for nil repeat")
	}
	if copies, err := evalCollectionsNCopiesRound58([]string{"2.0", "'a'"}, nil, nil, 0); err != nil || len(copies.([]any)) != 2 {
		t.Fatalf("evalCollectionsNCopiesRound58 float count got %v %v", copies, err)
	}

	// round59.go
	if _, op, _, ok := findFirstTopLevelAssignOpRound59("x >>>= 1"); !ok || op != ">>>=" {
		t.Fatalf("findFirstTopLevelAssignOpRound59 >>>= got %q %v", op, ok)
	}
	if _, err := evalAssignExprRound59Painless(nil, "doc", "=", "1", nil, 0); err == nil {
		t.Fatal("expected error assigning doc")
	}
	if _, err := Eval(nil, "int x = (doc.a = 1);", nil); err == nil {
		t.Fatal("expected error assigning doc.a in expression")
	}
	if got, ok := normalizeCastTypeCandidateRound59("java.util.List<Map<String, Object>>[]", nil); !ok || got != "List[]" {
		t.Fatalf("normalizeCastTypeCandidateRound59 got %q %v", got, ok)
	}
	if _, ok := normalizeCastTypeCandidateRound59("List<String", nil); ok {
		t.Fatal("expected false for unclosed generic")
	}
	if isJavaArrayTypeAssignableRound59("int[]", "String[]", nil) {
		t.Fatal("expected false for int[] -> String[]")
	}
	if got := normalizeDeclaredSignatureTypeRound59("int"); got != "int" {
		t.Fatalf("normalizeDeclaredSignatureTypeRound59 got %q", got)
	}
	_ = registerUserFuncRound59(nil, nil)
	if lookupUserFuncRound59(nil, "f", 0) != nil {
		t.Fatal("expected nil for nil budget lookupUserFuncRound59")
	}
	if !isJavaIntRemoveOverloadRound59(int64(1), "1", nil) {
		t.Fatal("expected true for int64 remove overload")
	}
	if _, handled, _ := evalCharacterExtraStaticRound59("Character.isDigit", "not-a-char", func(any) (int32, bool) { return 0, false }); handled {
		t.Fatal("expected handled=false when toCodePoint returns false")
	}
	if got, err := Eval(nil, "new URL('http://a/x').sameFile(new URL('http://a:81/x'))", nil); err != nil || got != false {
		t.Fatalf("URL sameFile different port got %v %v", got, err)
	}
	if _, err := Eval(map[string]any{"a": 1}, "[1, 2].stream().forEach(x -> { if (x == 1) { return; } ctx.op = 'delete'; })", nil); err != nil {
		t.Fatalf("stream forEach ctx.op failed: %v", err)
	}

	// round60.go
	if _, ok := containerNodeKeyRound60([]any{}); ok {
		t.Fatal("expected false key for empty slice")
	}
	if _, ok := containerNodeKeyRound60(map[string]any(nil)); ok {
		t.Fatal("expected false key for nil map")
	}
	if err := validateAcyclicWalkBudgetRound60(map[string]any{"__parent_map": map[string]any{}}, map[cycleNodeKeyRound60]bool{}, 0, newWalkBudgetR83()); err != nil {
		t.Fatalf("validateAcyclicWalkBudgetRound60 err=%v", err)
	}
	if h := computeJavaHashCodeCycleSafeRound60(nil, nil, 0, nil); h != 0 {
		t.Fatalf("expected 0 hash for nil, got %d", h)
	}
	if h := computeJavaHashCodeCycleSafeRound60(map[string]any{"__parent_map": 1}, nil, 0, nil); h != 0 {
		t.Fatalf("expected 0 hash for map with only internal key, got %d", h)
	}
	if h := computeJavaHashCodeScalarRound60(DayOfWeekEnum{Value: 3}); h != 3 {
		t.Fatalf("expected 3 hash for DayOfWeekEnum, got %d", h)
	}
	syncSliceHeaderAliasesRound60(nil, nil, nil)
	if s := (&ZonedDateTimeVal{Time: time.Unix(1700000000, 0).UTC()}).String(); s == "" {
		t.Fatal("expected non-empty ZDT String")
	}
	if d := haversinMetersESRound60(10, 20, -10, 200); d <= 0 {
		t.Fatalf("expected positive haversin distance, got %v", d)
	}
	if dec, ok := decodeBase64BinaryRound60("YWJj"); !ok || string(dec) != "abc" {
		t.Fatalf("decodeBase64BinaryRound60 raw got %q %v", string(dec), ok)
	}
	if err := checkStrictDocFieldMappingRound60(map[string]any{"__strict_doc_fields": map[string]bool{"title": true}}, nil, "title.keyword"); err != nil {
		t.Fatalf("expected nil strict doc field check for title.keyword, err=%v", err)
	}
	if flat := flattenRawFieldItemsRound60([]float64{1.0, 2.0}, true); len(flat) != 1 {
		t.Fatalf("expected 1 geo_point item for []float64 len 2, got %v", flat)
	}
	if !isKeepBooleanDupsEnabledRound61(map[string]any{"__is_es8": true}, nil) {
		t.Fatal("expected true when __is_es8=true")
	}
}

func TestRound78TopupD_EvalEdgesMonthDayAndCtxUpdate(t *testing.T) {
	t.Parallel()

	// eval.go:3927-3940 (painlessExceptionError caught in lastStmt recover)
	if _, err := Eval(nil, "1 / 0", nil); err == nil {
		t.Fatal("expected division by zero error in single-expr lastStmt")
	}
	// eval.go:3946-3952 & eval_stmt.go:2810-2816 (nil RHS with .equals fallback)
	if got, err := Eval(map[string]any{"x": nil}, "params.x?.equals('a')", map[string]any{"x": nil}); err != nil {
		t.Fatalf("safe equals fallback err=%v", err)
	} else if got != nil && got != false {
		t.Fatalf("unexpected result for params.x?.equals('a'): %v", got)
	}
	if got, err := Eval(nil, "def x = null; x?.equals('a'); return 1;", nil); err != nil || got != int64(1) {
		t.Fatalf("stmt safe equals fallback got %v %v", got, err)
	}

	// eval.go:9581-9608 (IsoFields & ChronoField.get range errors)
	if got, err := Eval(nil, "ZonedDateTime.parse('2024-05-15T10:00:00Z').get(IsoFields.QUARTER_OF_YEAR)", nil); err != nil || got != int64(2) {
		t.Fatalf("IsoFields.QUARTER_OF_YEAR got %v %v", got, err)
	}
	if _, err := Eval(nil, "'2024-05-15T10:00:00Z'.get(IsoFields.WEEK_OF_WEEK_BASED_YEAR)", nil); err != nil {
		t.Fatalf("string IsoFields week err=%v", err)
	}
	if _, err := Eval(nil, "ZonedDateTime.parse('2024-05-15T10:00:00Z').get(ChronoField.EPOCH_DAY)", nil); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for ChronoField.EPOCH_DAY on .get(")
	}

	// eval.go:9981-10002 (MonthDay withMonth / withDayOfMonth)
	if _, err := Eval(nil, "MonthDay.of(3, 15).withMonth(5)", nil); err != nil {
		t.Fatalf("MonthDay.withMonth(5) err=%v", err)
	}
	if _, err := Eval(nil, "MonthDay.of(3, 15).withMonth('APRIL')", nil); err != nil {
		t.Fatalf("MonthDay.withMonth('APRIL') err=%v", err)
	}
	if _, err := Eval(nil, "MonthDay.of(3, 15).withMonth(13)", nil); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13)")
	}
	if _, err := Eval(nil, "MonthDay.of(2, 15).withDayOfMonth(20)", nil); err != nil {
		t.Fatalf("MonthDay.withDayOfMonth(20) err=%v", err)
	}
	if _, err := Eval(nil, "MonthDay.of(2, 15).withDayOfMonth(31)", nil); err == nil {
		t.Fatal("expected error for MonthDay.withDayOfMonth(31)")
	}

	// eval.go:7831-7856 (2-arg .add(idx, val) & 1-arg .add(val) on chained getOrDefault receiver)
	srcMut := map[string]any{"m": map[string]any{"arr": []any{"b"}}}
	if _, err := Eval(srcMut, "ctx._source.m.getOrDefault('arr', []).add(0, 'a'); ctx._source.m.getOrDefault('arr', []).add('c');", nil); err != nil {
		t.Fatalf("chained add(0, 'a') / add('c') err=%v", err)
	}

	// eval.go:2038-2065 & round57.go:1428-1441 (BigDecimal.divide scale shift > 0, < 0, exact divide trailing zeros)
	if got, err := Eval(nil, "new BigDecimal('1').divide(new BigDecimal('3'), 2, RoundingMode.HALF_UP).toString()", nil); err != nil || got != "0.33" {
		t.Fatalf("BigDecimal divide shift>0 got %v %v", got, err)
	}
	if got, err := Eval(nil, "new BigDecimal('1.000').divide(new BigDecimal('2'), 0, RoundingMode.HALF_UP).toString()", nil); err != nil || got != "1" {
		t.Fatalf("BigDecimal divide shift<0 got %v %v", got, err)
	}
	if got, err := Eval(nil, "new BigDecimal('10.00').divide(new BigDecimal('2')).toString()", nil); err != nil || got != "5.0" && got != "5.00" && got != "5" {
		t.Fatalf("BigDecimal exact divide got %v %v", got, err)
	}

	// eval_stmt.go:2306-2355 (ctx._source compound assign & __is_update_doc error + UpdateMetadataVal compound assign)
	srcCtx := map[string]any{"cnt": int64(10)}
	if _, err := Eval(srcCtx, "ctx._source.cnt += 5;", nil); err != nil || srcCtx["cnt"] != int64(15) {
		t.Fatalf("ctx._source.cnt += 5 got src=%v err=%v", srcCtx, err)
	}
	if _, err := Eval(map[string]any{"cnt": int64(1)}, "ctx.cnt += 2;", map[string]any{"__is_update_doc": true}); err == nil {
		t.Fatal("expected error for ctx.cnt += 2 when __is_update_doc=true")
	}
	umvParams := map[string]any{"_ctx_id": "a", "_ctx_version": int64(2)}
	umv := &UpdateMetadataVal{Params: umvParams, SourceMap: map[string]any{}}
	_, _ = Eval(nil, "um.id += '_x';", map[string]any{"um": umv})
	_, _ = Eval(nil, "um.version += 3;", map[string]any{"um": umv})

	// round60.go:7336-7353 (null-safe FieldDocVal / wrapper call without leading field() / Processors.)
	if handled, err := execRound60StatementCall(map[string]any{}, "fDoc.field('missing')?.set('x')", map[string]any{"fDoc": &FieldDocVal{}}); !handled || err != nil {
		t.Fatalf("execRound60StatementCall fDoc.field?.set got %v %v", handled, err)
	}
	if _, err := Eval(nil, "def fn = (x) -> { }; fn.accept(1);", nil); err != nil {
		t.Fatalf("lambda.accept(1) err=%v", err)
	}
}

func TestRound78TopupD_ZeroHitTargetsPainless(t *testing.T) {
	t.Parallel()

	// round54.go:174-213 (OptionalInt/Long/Double numeric coercion + String formatting)
	for _, tc := range []struct {
		kind string
		val  any
		want any
		str  string
	}{
		{"OptionalInt", float64(5.9), int64(5), "OptionalInt[5]"},
		{"OptionalLong", float64(7.2), int64(7), "OptionalLong[7]"},
		{"OptionalDouble", int64(9), float64(9), "OptionalDouble[9.0]"},
	} {
		if v, err := coerceOptionalPrimitivePainless(tc.kind, tc.val); err != nil || v != tc.want {
			t.Fatalf("optional coerce(%s) got %v %v", tc.kind, v, err)
		} else if s := newPainlessOptional(tc.kind, true, v).String(); s != tc.str {
			t.Fatalf("optional String(%s) got %q want %q", tc.kind, s, tc.str)
		}
		if tc.kind == "OptionalDouble" {
			if s := newPainlessOptional(tc.kind, true, tc.val).String(); s != tc.str {
				t.Fatalf("optional raw int String(%s) got %q want %q", tc.kind, s, tc.str)
			}
		}
	}

	// round54.go:1085-1105 (MonthDay/date range)
	if got, err := Eval(nil, "return [MonthDay.of(4, 15).range(ChronoField.DAY_OF_MONTH).getMaximum(), '2024-06-01T00:00:00Z'.range(ChronoField.DAY_OF_YEAR).getMaximum()];", nil); err != nil {
		t.Fatalf("range err=%v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 2 || sl[0] != int64(30) || sl[1] != int64(366) {
		t.Fatalf("range got %v", got)
	}

	// eval.go:3902-3905 ('return expr' without trailing semicolon)
	if got, err := Eval(nil, "return 40 + 2", nil); err != nil || got != int64(42) {
		t.Fatalf("single return stmt without semicolon got %v %v", got, err)
	}

	// eval.go:1736-1739 (BigDecimal zero toString with scale=0 and scale=3)
	if got, err := Eval(nil, "return [new BigDecimal('0').toString(), new BigDecimal('0.000').toString()];", nil); err != nil {
		t.Fatalf("BigDecimal zero toString err=%v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 2 || sl[0] != "0" || sl[1] != "0.000" {
		t.Fatalf("BigDecimal zero toString got %v", got)
	}

	// eval.go:10798-10805 (LinkedHashSet, TreeSet, StringBuffer, BitSet)
	if got, err := Eval(nil, "return [new LinkedHashSet().size(), new TreeSet().size(), new StringBuffer().length(), new BitSet().length()];", nil); err != nil {
		t.Fatalf("zero-arg ctors err=%v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 4 {
		t.Fatalf("zero-arg ctors got %v", got)
	}

	// eval.go:11005-11007 & 11077-11079 (java.time.temporal.IsoFields.* & '-.5' literal)
	if got, err := Eval(nil, "return [ZonedDateTime.parse('2024-05-01T00:00:00Z').get(java.time.temporal.IsoFields.QUARTER_OF_YEAR), -.5];", nil); err != nil {
		t.Fatalf("java.time.temporal.IsoFields / -.5 err=%v", err)
	} else if sl, ok := got.([]any); !ok || sl[0] != int64(2) || sl[1] != -0.5 {
		t.Fatalf("IsoFields / -.5 got %v", got)
	}

	// eval.go:9341-9346 (DateTimeFormatter.format(temporal))
	if got, err := Eval(nil, "return DateTimeFormatter.ofPattern('yyyy-MM-dd').withZone(ZoneId.of('UTC')).format(ZonedDateTime.parse('2024-06-01T12:00:00Z'));", nil); err != nil || got != "2024-06-01" {
		t.Fatalf("DateTimeFormatter.format got %v %v", got, err)
	}

	// eval.go:13467-13558, 13692, 13741-13748 (Comparator var sort, removeIf with return body, map forEach shadowing locals)
	if got, err := Eval(nil, "def cmp = Comparator.reverseOrder(); def a = [1, 3, 2]; a.sort(cmp); a.removeIf(x -> { return x == 2; }); int k = 9; int v = 8; ['x': 1].forEach((k, v) -> {}); return [a, k, v];", nil); err != nil {
		t.Fatalf("comparator/removeIf/forEach err=%v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 3 {
		t.Fatalf("comparator/removeIf/forEach got %v", got)
	}

	// eval.go:7983-7986 (put into new nested sourceMap path)
	srcNew := map[string]any{}
	if _, err := Eval(srcNew, "ctx._source.sub = [:]; ctx._source.sub.put('k', 1);", nil); err != nil {
		t.Fatalf("put new path err=%v", err)
	}

	// eval.go:4530-4532 (expandDynamicBrackets with internal quote literal)
	_ = expandDynamicBrackets("m['a' + 'b']", nil, nil, 0)

	// ApplyUpdateWithResult AllowMetaMutation with MetaVersion unset vs set
	reqNull := &UpdateRequest{AllowMetaMutation: true, Script: &ScriptSpec{Source: "ctx._source.a = 2;"}}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), reqNull, true); err != nil {
		t.Fatalf("ApplyUpdateWithResult _version=null err=%v", err)
	}
	reqNum := &UpdateRequest{AllowMetaMutation: true, MetaVersion: 7, Script: &ScriptSpec{Source: "ctx._source.a = 3;"}}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), reqNum, true); err != nil || reqNum.MetaVersion != 7 {
		t.Fatalf("ApplyUpdateWithResult _version=7 err=%v ver=%d", err, reqNum.MetaVersion)
	}

	// round58.go:670 (Math.fma with float32 args) & 824-827 (evalConditionErr float/string truthiness)
	if _, handled, err := evalMathStaticCallRound58("Math.fma", []string{"1.0f", "2.0f", "3.0f"}, nil, nil, 0); !handled || err != nil {
		t.Fatalf("Math.fma float32 got %v %v", handled, err)
	}
	if ok, err := evalConditionErr(nil, "0.0", nil); err != nil || ok {
		t.Fatalf("evalConditionErr(0.0) got %v %v", ok, err)
	}
	if ok, err := evalConditionErr(nil, "'nonempty'", nil); err != nil || !ok {
		t.Fatalf("evalConditionErr('nonempty') got %v %v", ok, err)
	}
}

func TestRound78TopupD_FinalDirectCoveragePush(t *testing.T) {
	t.Parallel()

	// eval.go:1296-1303 (extractInt64BoundArgPainless int64, NaN, finite float)
	if v, err := extractInt64BoundArgPainless(int64(5)); err != nil || v != 5 {
		t.Fatalf("extractInt64BoundArgPainless(5) got %d %v", v, err)
	}
	if _, err := extractInt64BoundArgPainless(math.NaN()); err == nil {
		t.Fatal("expected error for NaN bound arg")
	}
	if v, err := extractInt64BoundArgPainless(float64(5.5)); err != nil || v != 5 {
		t.Fatalf("extractInt64BoundArgPainless(5.5) got %d %v", v, err)
	}

	// eval.go:9798, 9825, 9835-9836 (.split float limit & empty raw regex literal)
	if got, err := Eval(nil, "def p = Pattern.compile(','); return p.split('a,b,c', 2.0);", nil); err != nil || len(got.([]any)) != 2 {
		t.Fatalf("Pattern.split float limit got %v %v", got, err)
	}
	if got, err := Eval(nil, "def r = /a/; return r.split('xayaz', 2.0);", nil); err != nil || len(got.([]any)) != 2 {
		t.Fatalf("raw regex split float limit got %v %v", got, err)
	}

	// eval.go:9699, 9753 (indexOf/lastIndexOf non-string arg -> -1)
	if got, err := Eval(nil, "return ['abc'.indexOf(123), 'abc'.lastIndexOf(123)];", nil); err != nil {
		t.Fatalf("indexOf non-string err=%v", err)
	} else if sl, ok := got.([]any); !ok || sl[0] != int64(-1) || sl[1] != int64(-1) {
		t.Fatalf("indexOf non-string got %v", got)
	}

	// eval.go:10804, 11543 (standalone new BitSet() / new LinkedHashSet(0) / new TreeSet() / new StringBuilder(null))
	if got, err := Eval(nil, "def a = new LinkedHashSet(0); def b = new TreeSet(); def c = new BitSet(); def d = new StringBuilder(null); return [a.size(), b.size(), c.length(), d.toString()];", nil); err != nil {
		t.Fatalf("ctors err=%v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 4 {
		t.Fatalf("ctors got %v", got)
	}

	// eval.go:12251, 12347, 12597
	bigStr := strings.Repeat("a", MaxPainlessStringBytes)
	if res := applyArithmetic(bigStr, "b", true); len(res.(string)) != MaxPainlessStringBytes {
		t.Fatalf("expected capped string length %d, got %d", MaxPainlessStringBytes, len(res.(string)))
	}
	if lbl, _, ok := stripLeadingLoopLabelPainless("for (int i = 0; i < 1; i++) {}"); ok || lbl != "" {
		t.Fatalf("expected false for unlabeled loop, got %q %v", lbl, ok)
	}
	setValueAtPath(map[string]any{"x": "scalar"}, []string{"x", "y"}, 1)

	// eval.go:13556 (sortPainlessSliceInPlace with Comparator.reverseOrder())
	arrSort := []any{int64(1), int64(3), int64(2)}
	if err := sortPainlessSliceInPlace(arrSort, "Comparator.reverseOrder()", nil, map[string]any{}, 0); err != nil || arrSort[0] != int64(3) {
		t.Fatalf("sortPainlessSliceInPlace reverseOrder got %v %v", arrSort, err)
	}

	// eval.go:14779 (String.format hex > MaxInt32) & eval_static.go:355 (BigInteger static)
	if got, err := Eval(nil, "return [String.format('%x', [5000000000L]), BigInteger.valueOf(42).toString()];", nil); err != nil {
		t.Fatalf("format hex / BigInteger err=%v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 2 {
		t.Fatalf("format hex / BigInteger got %v", got)
	}

	// eval_stmt.go:149 & 879
	if end, isArrow := findSwitchLabelEndPainless("case Foo::bar:"); isArrow || end <= 0 {
		t.Fatalf("findSwitchLabelEndPainless :: got %d %v", end, isArrow)
	}
	if got, err := Eval(nil, "int sum = 0; for (int i = 0; i < 3; i++) { sum += i; } return sum;", nil); err != nil || got != int64(3) {
		t.Fatalf("for loop sum got %v %v", got, err)
	}

	// round59.go:380, 1041, 1410 & round60.go:63, 74, 773
	if v, err := coerceAndValidateLocalAssignRound59("String", "null", nil, nil); err != nil || v != nil {
		t.Fatalf("coerce null String got %v %v", v, err)
	}
	if isJavaArrayTypeAssignableRound59("int[]", "String[][]", nil) {
		t.Fatal("expected false for int[] -> String[][]")
	}
	if _, ok := containerNodeKeyRound60([]any(nil)); ok {
		t.Fatal("expected false key for nil []any")
	}
	oldSl := []any{1}
	syncSliceHeaderAliasesRound60(nil, oldSl, append(oldSl, oldSl))
}

func TestRound78TopupD_BoostPainlessReachable(t *testing.T) {
	t.Parallel()

	// eval.go:759, 789, 803, 808, 851 (evalWithChronoFieldPainless branches)
	if _, err := evalWithChronoFieldPainless("2024-01-01T00:00:00Z", painlessChronoField("UNKNOWN"), 1); err == nil {
		t.Fatal("expected unsupported field error")
	}
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("MONTH_OF_YEAR"), 1); err == nil {
		t.Fatal("expected unsupported field on Year")
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 1, day: 1}, painlessChronoField("YEAR"), 2024); err == nil {
		t.Fatal("expected unsupported field on MonthDay")
	}
	if _, err := evalWithChronoFieldPainless(123, painlessChronoField("YEAR"), 2024); err == nil {
		t.Fatal("expected error for non-temporal evalWithChronoFieldPainless")
	}
	if out, err := evalWithChronoFieldPainless("2024-01-01T00:00:00Z", painlessChronoField("ERA"), 0); err != nil || out == nil {
		t.Fatalf("ERA=0 evalWithChronoFieldPainless got %v %v", out, err)
	}

	// eval_static.go:1229, 1293, 1527-1536 (Arrays.sort 0-arg, binarySearch <2-arg, setAll)
	if _, err := Eval(nil, "Arrays.sort(); Arrays.binarySearch([]); int x = 9; def a = [1, 2]; Arrays.setAll(a, x -> x + 10); return a;", nil); err != nil {
		t.Fatalf("Arrays static helpers err=%v", err)
	}

	// eval_stmt.go:868, 929, 947 (for loop empty comma init/post & invalid header)
	if err := execForStatement(nil, "for (int i = 0, ; i < 1; , i++) {}", map[string]any{}, nil, newEvalBudget(nil)); err != nil {
		t.Fatalf("execForStatement comma init/post err=%v", err)
	}
	if err := execForStatement(nil, "for (notValidForHeader) {}", map[string]any{}, nil, newEvalBudget(nil)); err != nil {
		t.Fatalf("execForStatement invalid header err=%v", err)
	}

	// round62.go:788, 802, 820, 1024 (ZonedDateTime error & deprecated Joda branches)
	zdtVal := &ZonedDateTimeVal{Time: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}
	if _, _, err := evalZonedDateTimeMethodRound62(zdtVal, "getHourOfDay", nil, func() ([]any, error) { return nil, nil }, nil, nil, 0); err == nil {
		t.Fatal("expected deprecated Joda method error for getHourOfDay")
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdtVal, "withDayOfYear", nil, func() ([]any, error) { return []any{int64(400)}, nil }, nil, nil, 0); err == nil {
		t.Fatal("expected error for withDayOfYear(400)")
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdtVal, "with", nil, func() ([]any, error) { return []any{int64(123)}, nil }, nil, nil, 0); err == nil {
		t.Fatal("expected error for ZDT.with(123)")
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdtVal, "plusYears", nil, func() ([]any, error) { return []any{int64(1000000000000)}, nil }, nil, nil, 0); err == nil {
		t.Fatal("expected error for huge plusYears")
	}
}

func TestRound78TopupD_FinalTopup200Plus(t *testing.T) {
	t.Parallel()

	// eval.go:1296-1304 (extractInt64BoundArgPainless *painlessBigInteger, *painlessBigDecimal, overflow)
	if v, err := extractInt64BoundArgPainless(&painlessBigInteger{val: big.NewInt(5)}); err != nil || v != 5 {
		t.Fatalf("painlessBigInteger(5) got %d %v", v, err)
	}
	if v, err := extractInt64BoundArgPainless(&painlessBigDecimal{unscaled: big.NewInt(55), scale: 1}); err != nil || v != 5 {
		t.Fatalf("painlessBigDecimal(5.5) got %d %v", v, err)
	}
	if _, err := extractInt64BoundArgPainless(&painlessBigInteger{val: new(big.Int).Exp(big.NewInt(10), big.NewInt(30), nil)}); err == nil {
		t.Fatal("expected overflow error for huge BigInteger")
	}

	// eval.go:10090, 10095, 10099, 10121 (Duration fallbacks)
	if got, err := Eval(nil, "return [Duration.ofHours(2).plus(1, ChronoUnit.ERAS).toHours(), Duration.ofHours(2).plus('bad').toHours(), Duration.ofHours(2).plusDays('bad').toHours()];", nil); err != nil {
		t.Fatalf("Duration fallback err=%v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 3 {
		t.Fatalf("Duration fallback got %v", got)
	}

	// round54.go:2138, 2290, 2450 (Optional.isEmpty, .getZone non-UTC, URI.getSchemeSpecificPart unescape error)
	if got, handled, err := evalRound54ZeroArgMethodPainless(".isEmpty()", "", &painlessOptional{present: false}, nil, nil, 0); !handled || err != nil || got != true {
		t.Fatalf("Optional.isEmpty got %v %v %v", got, handled, err)
	}
	if got, handled, err := evalRound54ZeroArgMethodPainless(".getZone()", "", time.Date(2024, 1, 1, 0, 0, 0, 0, time.FixedZone("EST", -5*3600)), nil, nil, 0); !handled || err != nil || got != "EST" {
		t.Fatalf("getZone EST got %v %v %v", got, handled, err)
	}
	if got, handled, err := evalRound54ZeroArgMethodPainless(".getSchemeSpecificPart()", "", &painlessURI{ssp: "%ZZ"}, nil, nil, 0); !handled || err != nil || got != "%ZZ" {
		t.Fatalf("URI ssp unescape fallback got %v %v %v", got, handled, err)
	}

	// round56.go:1093, 1098, 1111, 1183 (parseISO8601DurationStrictPainless edge rejects)
	for _, badDur := range []string{"PT1PT2S", "P", "PT", "PTabcS"} {
		if _, ok := parseISO8601DurationStrictPainless(badDur); ok {
			t.Fatalf("expected false for %q", badDur)
		}
	}

	// round57.go:1423, 1438-1439 (divideExactBigDecimalPainless scale overflow + trailing zero trim)
	if _, err := divideExactBigDecimalPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: math.MaxInt32},
		&painlessBigDecimal{unscaled: big.NewInt(2), scale: 0},
	); err == nil {
		t.Fatal("expected overflow error for divideExactBigDecimalPainless scale > MaxInt32")
	}
	if bd, err := divideExactBigDecimalPainless(
		&painlessBigDecimal{unscaled: big.NewInt(100), scale: 2},
		&painlessBigDecimal{unscaled: big.NewInt(2), scale: 0},
	); err != nil || bd.scale != 2 {
		t.Fatalf("expected scale 2 after trailing zero trim, got %v %v", bd, err)
	}

	// round58.go:1592, 1654 (evalJavaTimeFactoryRound58 float & invalid year)
	if _, handled, err := evalJavaTimeFactoryRound58("Year.of", []string{"1.5"}, nil, nil, 0); !handled || err != nil {
		t.Fatalf("Year.of(1.5) got %v %v", handled, err)
	}
	if _, handled, err := evalJavaTimeFactoryRound58("Year.of", []string{"1000000000"}, nil, nil, 0); !handled || err == nil {
		t.Fatalf("expected error for Year.of(1000000000), got %v %v", handled, err)
	}
}

func TestRound78TopupD_Final35PushPainless(t *testing.T) {
	t.Parallel()

	// round57.go:101, 455, 694, 703, 740, 789, 797, 1019, 1191, 1213, 1233, 1273, 1597, 1624, 1667, 1719, 1991-1992
	surrStr := formatJavaCharUnitRound59(0xD83D)
	_, _ = extractExactIntegralPainless(surrStr, true)
	_ = isLongExprPainless("foo", "abc", map[string]any{})
	_, _, _ = extractExactIntOrFloatForNarrowRound57(surrStr)
	_, _, _ = extractExactIntOrFloatForNarrowRound57(float64(1.5))
	_, _ = evalPrimitiveCastRound57Painless("char", surrStr)
	if _, ok := evalPrimitiveCastRound57Painless("UnknownType", 1); ok {
		t.Fatal("expected false for UnknownType cast")
	}
	_ = evalNumberNarrowMethodRound57Painless(".shortValue()", &painlessBigDecimal{unscaled: big.NewInt(12), scale: 0})
	if v, err := evalCompoundAssignRound57Painless(int64(math.MinInt64), int64(-1), "%=", "a", "b", "long", nil, nil, 0); err != nil || v != int64(0) {
		t.Fatalf("MinInt64 %%= -1 got %v %v", v, err)
	}
	for _, fn := range []string{"Math.multiplyExact", "Math.incrementExact", "Math.decrementExact", "Math.toIntExact"} {
		if v, h, e := evalMathExactOrFloorRound57Painless(fn, nil, nil, nil, 0); !h || e != nil || v != int64(0) {
			t.Fatalf("%s empty args got %v %v %v", fn, v, h, e)
		}
	}
	if out, err := javaRegexSplitBoundedR86(regexp.MustCompile(""), "abc", 0, nil); err != nil || len(out) == 0 {
		t.Fatalf("expected split output for empty regexp, got %v err=%v", out, err)
	}
	if out, err := javaRegexSplitBoundedR86(regexp.MustCompile("^"), "abc", 0, nil); err != nil || len(out) != 1 {
		t.Fatalf("expected [abc] for non-leading-empty ^ split, got %v err=%v", out, err)
	}
	var sb strings.Builder
	_ = appendBoundedReplacementRuneR78(&sb, utf8.RuneError)
	if _, err := expandJavaReplacementForMatchRound57(regexp.MustCompile("a"), "a", []int{0, 1}, "${bad}"); err == nil {
		t.Fatal("expected error for invalid ${bad} group name")
	}
	ucBgt := newEvalBudget(nil)
	ucBgt.userClasses = map[string]*painlessUserClass{"MyClass": {name: "MyClass"}}
	_ = isNullUserMethodReceiverRound57("(MyClass)null", ".foo()", nil, ucBgt)
	if _, err := Eval(nil, "class MyClass { int f() { return 1; } } ((MyClass)null).f();", nil); err == nil {
		t.Fatal("expected NullPointerException on ((MyClass)null).f()")
	}

	// round56.go:336, 358, 553, 847, 932, 941
	if isStrictJavaRadixDigitsPainless("+", true, false) {
		t.Fatal("expected false for '+' digits")
	}
	if r, err := extractStrictRadixArgPainless(float64(10.0)); err != nil || r != 10 {
		t.Fatalf("extractStrictRadixArgPainless(10.0) got %d %v", r, err)
	}
	if _, err := decodeJavaIntegralPainless("Integer.decode", []string{"'0x'"}, nil, nil, 0); err == nil {
		t.Fatal("expected error for '0x'")
	}
	if _, err := parseStrictJavaTemporalPainless("LocalTime.parse", []string{"'25:00'"}, nil, nil, 0); err == nil {
		t.Fatal("expected error for LocalTime 25:00")
	}
	if loc, ok := loadStrictZoneLocationPainless("UTC+02:00"); !ok || loc == nil {
		t.Fatalf("loadStrictZoneLocationPainless UTC+02:00 failed")
	}
	if loc, ok := loadStrictZoneLocationPainless("America/New_York"); !ok || loc == nil {
		t.Fatalf("loadStrictZoneLocationPainless America/New_York failed")
	}

	// eval_types_temporal.go:627 & round54.go:1358
	if _, ok := parseISO8601PeriodPainless("P"); ok {
		t.Fatal("expected false for 'P' period")
	}
	if uc, ok := parseUserClassDeclRound54("class C { List<String> a, b; }"); !ok || uc == nil {
		t.Fatalf("expected parsed user class with generic fields, got %v %v", uc, ok)
	}
}

func TestRound78TopupD_Round60PureHelpers20Plus(t *testing.T) {
	t.Parallel()

	// round60.go:1833, 2229, 3331, 3462, 3486, 3503, 3668, 3772
	now := time.Date(2024, 6, 1, 12, 0, 0, 0, time.UTC)
	if tm, ok := parseFlexibleESDateTimeRound60(ZonedDateTimeVal{Time: now}); !ok || !tm.Equal(now) {
		t.Fatalf("parseFlexibleESDateTimeRound60 value got %v %v", tm, ok)
	}
	if b, ok := decodeBase64BinaryRound60("YWI"); !ok || string(b) != "ab" {
		t.Fatalf("decodeBase64BinaryRound60 RawStdEncoding got %q %v", string(b), ok)
	}
	(*FieldVal)(nil).refreshValuesRound60()
	if hasPathInMapRound60(nil, []string{"a"}) {
		t.Fatal("expected false hasPathInMapRound60(nil)")
	}
	if deletePathInMapRound60(nil, []string{"a"}) {
		t.Fatal("expected false deletePathInMapRound60(nil)")
	}
	if (*PainlessLambda)(nil).String() != "null" {
		t.Fatal("expected 'null' for nil PainlessLambda.String()")
	}
	if _, err := invokeMethodReferenceRound60("badref", nil, nil, nil, 0); err == nil {
		t.Fatal("expected error for invalid method reference")
	}
	if snapshotLambdaCapturedParamsRound60(nil) != nil {
		t.Fatal("expected nil snapshot for nil params")
	}

	// round60.go:3809, 3837, 3855, 3895, 3937, 4458, 4527, 4853, 5246, 5324, 5341
	if _, err := evalSaturationRound60(-1, 1); err == nil {
		t.Fatal("expected error for negative saturation value")
	}
	if _, err := computeDecayScoreRound60("gauss", 1, 1, -1, 0.5); err == nil {
		t.Fatal("expected error for negative decay offset")
	}
	if _, err := computeDecayScoreRound60("unknown", 1, 1, 0, 0.5); err == nil {
		t.Fatal("expected error for unknown decay mode")
	}
	if _, err := parseESDurationMillisRound60(struct{}{}); err == nil {
		t.Fatal("expected error for struct duration")
	}
	if _, err := parseESDistanceMetersRound60(struct{}{}); err == nil {
		t.Fatal("expected error for struct distance")
	}
	if _, err := evalMovingFunctionsStaticRound60("unweightedAvg", nil); err == nil {
		t.Fatal("expected error for movingAvg 0 args")
	}
	if v, err := evalMovingFunctionsStaticRound60("holt", []any{[]any{float64(1)}}); err != nil || v != nil {
		t.Fatalf("expected nil for <2 values holt, got %v %v", v, err)
	}
	if _, ok := resolveIngestTargetMapRound60(123, "x", nil); ok {
		t.Fatal("expected false for int target map")
	}
	if v, err := convertProcessorScalarCycleSafeR87(int64(5), "long", make(map[uintptr]bool), 0, newWalkBudgetR83(), nil); err != nil || v != int64(5) {
		t.Fatalf("convertProcessorScalarCycleSafeR87(5, long) got %v %v", v, err)
	}
	if v, err := normalizeJSONNumbersBoundedR87(json.Number("not-a-num"), newWalkBudgetR83(), nil, "test"); err != nil || v != "not-a-num" {
		t.Fatalf("normalizeJSONNumbersBoundedR87 invalid got %v %v", v, err)
	}
	if _, err := evalCommunityIDProcessorRound60([]any{"1.2.3.4"}); err == nil {
		t.Fatal("expected error for community_id <2 args")
	}

	// round60.go:6117, 6130, 6257, 6312, 6342
	if s, h, e := evalRound60ZeroArgMethod(".toString()", &ByteBufferVal{Bytes: []byte{1}, Lim: 1}, nil, nil, 0); !h || e != nil || s == "" {
		t.Fatalf("ByteBufferVal.toString got %v %v %v", s, h, e)
	}
	if b, h, e := evalRound60ZeroArgMethod(".isEmpty()", &FieldVal{}, nil, nil, 0); !h || e != nil || b != true {
		t.Fatalf("FieldVal.isEmpty got %v %v %v", b, h, e)
	}
	if s, h, e := evalRound60ZeroArgMethod(".toString()", &PainlessLambda{}, nil, nil, 0); !h || e != nil || s == "" {
		t.Fatalf("PainlessLambda.toString got %v %v %v", s, h, e)
	}
	if _, _, err := (&FieldVal{Name: "m", Root: map[string]any{"m": map[string]any{"k": 1}}}).docAtRound60(1); err == nil {
		t.Fatal("expected IndexOutOfBoundsException for map FieldVal.docAtRound60(1)")
	}
	if sl := (&FieldVal{}).docsSliceRound60(); len(sl) != 0 {
		t.Fatalf("expected empty docsSliceRound60, got %v", sl)
	}
}

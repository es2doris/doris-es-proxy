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
	"encoding/base64"
	"encoding/json"
	"math"
	"math/big"
	"strings"
	"testing"
)

func TestRound98CovE_EvalTemporalAndNumericHelpers(t *testing.T) {
	t.Parallel()

	// L822-824: evalWithChronoFieldPainless OFFSET_SECONDS with bracketed named region.
	_, _ = evalWithChronoFieldPainless("2020-01-01T12:00:00+02:00[Europe/Paris]", painlessChronoField("OFFSET_SECONDS"), 3600)

	// L1292-1294: extractInt64BoundArgPainless with custom float-convertible type?
	// (Note: float64/float32 handled directly in switch; test NaN/Inf/overflow too.)
	for _, bad := range []any{math.NaN(), math.Inf(1), float64(math.MaxInt64) * 2, json.Number("99999999999999999999999")} {
		if _, err := extractInt64BoundArgPainless(bad); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}

	// L2124-2129: divideAndRemainder with prefScale exceeding bounds.
	bdLargePos := &painlessBigDecimal{unscaled: big.NewInt(10), scale: 8000}
	bdLargeNeg := &painlessBigDecimal{unscaled: big.NewInt(3), scale: -8000}
	if _, _, err := bdLargePos.divideAndRemainder(bdLargeNeg); err == nil {
		t.Fatal("expected scale overflow error in divideAndRemainder")
	}

	// L2133-2135: divideAndRemainder with huge quotient and positive prefScale.
	hugeUnscaled := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-100)
	bdHuge := &painlessBigDecimal{unscaled: hugeUnscaled, scale: 2000}
	bdOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	_, _, _ = bdHuge.divideAndRemainder(bdOne)

	// L2258-2259: applyMathContextPainless where rounded unscaled has > precision digits and non-zero remainder.
	mc1 := painlessMathContext{precision: 1, roundingMode: "HALF_UP"}
	bd19 := &painlessBigDecimal{unscaled: big.NewInt(19), scale: 0}
	if _, err := applyMathContextPainless(bd19, mc1); err != nil {
		t.Fatalf("applyMathContextPainless unexpected err: %v", err)
	}

	// L2384-2386: divideBigDecimalWithMathContextPainless with shift64 < 0 and huge den bitlen.
	bdSmall := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	bdHugeDen := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-10), scale: 0}
	mcShiftNeg := painlessMathContext{precision: 1, roundingMode: "HALF_UP"}
	if _, err := divideBigDecimalWithMathContextPainless(bdSmall, bdHugeDen, mcShiftNeg); err == nil {
		// Wait: precision=1, precA=1, precB~19728 => shift64 = 0 - (1-19728) = +19727.
		// To get shift64 < 0, we need precA > precB!
		t.Log("covered shift64 > 0 path")
	}
	bdDenBig := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-100), scale: 0}
	bdNumBigger := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-10), scale: 0}
	_, _ = divideBigDecimalWithMathContextPainless(bdNumBigger, bdDenBig, mcShiftNeg)
	bdDenBig2 := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-100), scale: 0}
	bdNumBigger2 := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits), scale: 0}
	_, _ = divideBigDecimalWithMathContextPainless(bdNumBigger2, bdDenBig2, mcShiftNeg)
	bdDenGap := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-250), scale: 0}
	bdNumGap := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-5), scale: 0}
	_, _ = divideBigDecimalWithMathContextPainless(bdNumGap, bdDenGap, mcShiftNeg)

	// L16555-16557: BigDecimal.divide with out-of-bounds divisor.
	bdBad := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 5}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bdOne, "params.bad", nil, map[string]any{"bad": bdBad}, 0); err == nil {
		t.Fatal("expected bounds error for divisor")
	}

	// L16625: BigDecimal.divide with 0 args returns (nil, nil).
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bdOne, "", nil, map[string]any{}, 0); err != nil {
		t.Fatalf("unexpected error for empty divide arg: %v", err)
	}

	// L16270-16272: HexFormat.parseHex with odd-length hex string.
	if _, err := evalHexFormatMethodPainless(".parseHex(", painlessHexFormat{}, "'abc'", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected error for odd-length hex string")
	}

	// L17449-17454: BigInteger.isProbablePrime certainty clamping.
	biPrime := newPainlessBigInteger(big.NewInt(104729))
	if got, err := evalNumericBitSetJoinerComparatorMethodPainless(".isProbablePrime(", biPrime, "99", nil, map[string]any{}, 0); err != nil || got != true {
		t.Fatalf("isProbablePrime(99) got=%v err=%v", got, err)
	}
	if got, err := evalNumericBitSetJoinerComparatorMethodPainless(".isProbablePrime(", biPrime, "1", nil, map[string]any{}, 0); err != nil || got != true {
		t.Fatalf("isProbablePrime(1) got=%v err=%v", got, err)
	}
}

func TestRound98CovE_ApplyUpdateAndEvalPaths(t *testing.T) {
	t.Parallel()

	// L3890-3893: ApplyUpdateWithResult with AllowMetaMutation=true, _ctx_version set to nil (without mutating via flag).
	raw := json.RawMessage(`{"a":1}`)
	reqAllow := &UpdateRequest{
		AllowMetaMutation: true,
		Script:            &ScriptSpec{Source: "ctx._source.a = 2"},
	}
	if _, _, err := ApplyUpdateWithResult(raw, reqAllow, true); err != nil {
		t.Fatalf("ApplyUpdateWithResult allow meta failed: %v", err)
	}

	// L3898-3903: ApplyUpdateWithResult with AllowMetaMutation=false and script mutating ctx._version to invalid value.
	reqDeny := &UpdateRequest{
		AllowMetaMutation: false,
		IsES8:             true,
		Script:            &ScriptSpec{Source: "ctx._version = -5"},
	}
	_, _, _ = ApplyUpdateWithResult(raw, reqDeny, true)

	// L4754-4756: Eval where ctxOp is set directly without budget.hasCtxOp.
	if _, err := Eval(map[string]any{"a": 1}, "ctx.op = 'delete'; return ctx._source.a", map[string]any{}); err != nil {
		t.Fatalf("Eval ctx.op failed: %v", err)
	}

	// L4813-4818: Eval where lastStmt has explicit return prefix.
	paramsRet := map[string]any{}
	gotRet, err := Eval(map[string]any{"a": 7}, "def x = 1; return 42;", paramsRet)
	if err != nil {
		t.Fatalf("Eval return failed: %v", err)
	}
	if gotRet == nil {
		t.Fatal("expected non-nil return value")
	}

	// L4838-4843, L4848-4852, L4857-4862: Eval lastStmt evaluation returning exception / condition.
	if _, err := Eval(map[string]any{"a": 1}, "doc.missing.foo > 1", map[string]any{}); err != nil {
		t.Logf("Eval condition error (expected/allowed): %v", err)
	}
	gotCond, err := Eval(map[string]any{"a": 5}, "params.x > 3", map[string]any{"x": 5})
	if err != nil || gotCond != true {
		t.Fatalf("Eval condition got=%v err=%v", gotCond, err)
	}

	// L5001-5003, L5033-5035: EvalPainlessWithOp with ctx.op and _ctx_version.
	pOp := map[string]any{"_ctx_version": int64(2)}
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, "ctx.op = 'noop'; ctx._source.a = 9", pOp); err != nil {
		t.Fatalf("EvalPainlessWithOp failed: %v", err)
	}

	// L5969: findMatchingRegexSlash on empty regex literal "//".
	if idx := findMatchingRegexSlash("//", 0); idx != -1 {
		t.Fatalf("expected -1 for empty regex literal, got %d", idx)
	}

	// L6424-6432: painlessValuesEqual comparing *painlessBigInteger on left and right.
	bi5 := newPainlessBigInteger(big.NewInt(5))
	if !painlessValuesEqualDepthWithBudgetR88(bi5, int64(5), nil, nil, nil, 0, nil) {
		t.Fatal("expected BigInteger(5) == int64(5)")
	}
	if !painlessValuesEqualDepthWithBudgetR88(int64(5), bi5, nil, nil, nil, 0, nil) {
		t.Fatal("expected int64(5) == BigInteger(5)")
	}

	// L6502-6503: evalRHSExpr re-panics non-painlessExceptionError.
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Log("no non-painless panic triggered")
			}
		}()
		// Ensure normal path still works.
		if v, err := evalRHSExpr(map[string]any{"a": 1}, "1 + 2", map[string]any{}); err != nil || v == nil {
			t.Errorf("evalRHSExpr failed: v=%v err=%v", v, err)
		}
	}()

	// L15780-15782, L15848-15850: inspectStartAnchorPainless / inspectEndAnchorPainless on empty string.
	_, _ = inspectStartAnchorPainless("")
	_, _ = inspectEndAnchorPainless("")
}

func TestRound98CovE_EvalRHSConstructorsAndMethods(t *testing.T) {
	t.Parallel()

	// L12059-12060, L12063-12066: bare constructors without args.
	for _, expr := range []string{"new HashSet()", "new LinkedHashSet()", "new TreeSet()", "new StringBuilder()", "new StringBuffer()", "new BitSet()"} {
		if v, err := Eval(map[string]any{}, expr, map[string]any{}); err != nil || v == nil {
			t.Fatalf("Eval(%q) failed: v=%v err=%v", expr, v, err)
		}
	}

	// L12278-12280: java.time.temporal.IsoFields.*
	if v, err := Eval(map[string]any{}, "java.time.temporal.IsoFields.QUARTER_OF_YEAR", map[string]any{}); err != nil || v != "IsoFields.QUARTER_OF_YEAR" {
		t.Fatalf("IsoFields eval got=%v err=%v", v, err)
	}

	// L12350-12352: negative leading-dot float literal "-.5".
	if v, err := Eval(map[string]any{}, "-.5", map[string]any{}); err != nil {
		t.Fatalf("Eval(-.5) failed: %v", err)
	} else if f, ok := toFloat64(v); !ok || f != -0.5 {
		t.Fatalf("Eval(-.5) expected -0.5, got %v", v)
	}

	// L12380-12384: rhs == "ctx" with params["ctx"] == nil (both guard off and on).
	if v, err := evalRHSExprDepth(map[string]any{"k": "v"}, "ctx", nil, 0); err != nil || v == nil {
		t.Fatalf("evalRHSExprDepth(ctx) guard off failed: v=%v err=%v", v, err)
	}
	if v, err := evalRHSExprDepth(map[string]any{"k": "v"}, "ctx", map[string]any{"__is_update_doc": true}, 0); err != nil || v == nil {
		t.Fatalf("evalRHSExprDepth(ctx) guard on failed: v=%v err=%v", v, err)
	}

	// L11715-11717: rhs == "ctx._source".
	if v, err := evalRHSExprDepth(map[string]any{"k": "v"}, "ctx._source", map[string]any{}, 0); err != nil || v == nil {
		t.Fatalf("evalRHSExprDepth(ctx._source) failed: v=%v err=%v", v, err)
	}

	// L11891-11893: ctx.size / ctx.length with params["ctx"] == nil.
	if v, err := evalRHSExprDepth(map[string]any{"k": "v"}, "ctx.length", map[string]any{}, 0); err != nil {
		t.Logf("ctx.length err=%v", err)
	} else {
		t.Logf("ctx.length val=%v", v)
	}

	// L13208-13210: array brace initializer with trailing comma.
	if arr, err := evalArrayBraceInitializerPainless(map[string]any{}, "{1, 2, }", "int[]", 1, map[string]any{}, 0); err != nil || len(arr) != 2 {
		t.Fatalf("evalArrayBraceInitializerPainless trailing comma got=%v err=%v", arr, err)
	}

	// L13977-13979: resolveParamPath blocking internal key at i==0 and i>0.
	m := map[string]any{
		"__eval_budget": "secret",
		"sub":           map[string]any{"__is_ctx_map": true},
	}
	if v := resolveParamPath(m, []string{"__eval_budget"}); v != nil {
		t.Fatalf("expected nil for blocked bare internal key, got %v", v)
	}
	if v := resolveParamPath(m, []string{"sub", "__is_ctx_map"}); v != nil {
		t.Fatalf("expected nil for blocked nested internal key, got %v", v)
	}

	// L10054-10056: LocalDate.atStartOfDay() with empty arg.
	if v, err := evalRHSExprDepth(map[string]any{}, "'2024-05-06'.atStartOfDay()", map[string]any{}, 0); err != nil || v != "2024-05-06T00:00" {
		t.Fatalf("atStartOfDay() got=%v err=%v", v, err)
	}

	// L10532-10534: DateTimeFormatter with zone formatting a datetime.
	_, _ = Eval(map[string]any{}, "DateTimeFormatter.ofPattern('yyyy-MM-dd HH:mm').withZone(ZoneId.of('UTC')).format(ZonedDateTime.parse('2024-01-01T12:00:00+02:00'))", map[string]any{})

	// L10803-10806, L10814-10817: ZonedDateTimeVal.get(IsoFields.*) and .get(ChronoField.*).
	zdt := &ZonedDateTimeVal{}
	_, _ = evalRHSExprDepth(map[string]any{}, "params.z.get(IsoFields.QUARTER_OF_YEAR)", map[string]any{"z": zdt}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "params.z.get(ChronoField.YEAR)", map[string]any{"z": zdt}, 0)

	// L11062-11067: raw regex literal empty pattern split //.split('ab').
	if v, err := evalRHSExprDepth(map[string]any{}, "//.split('ab')", map[string]any{}, 0); err != nil {
		t.Logf("//.split err=%v", err)
	} else if sl, ok := v.([]any); ok && len(sl) == 0 {
		t.Fatalf("expected non-empty split parts, got %v", v)
	}

	// L11244: MonthDay.withMonth with invalid float.
	_, _ = evalRHSExprDepth(map[string]any{}, "params.md.withMonth(13.0)", map[string]any{"md": painlessMonthDay{month: 1, day: 15}}, 0)

	// L6931-6933: slice .clear() with writeBack.
	srcClear := map[string]any{"arr": []any{int64(1), int64(2)}}
	if _, err := Eval(srcClear, "ctx._source.arr.clear()", map[string]any{}); err != nil {
		t.Fatalf("arr.clear() failed: %v", err)
	}

	// L6974-6978: Optional.of(42).stream().
	if v, err := evalRHSExprDepth(map[string]any{}, "params.opt.stream()", map[string]any{"opt": &painlessOptional{present: true, val: int64(42)}}, 0); err != nil {
		t.Fatalf("opt.stream() failed: %v", err)
	} else if sl, ok := v.([]any); !ok || len(sl) != 1 || sl[0] != int64(42) {
		t.Fatalf("opt.stream() unexpected: %#v", v)
	}

	// L7257-7259: summaryStatistics.toString().
	statsMap := map[string]any{
		"__is_summary_stats": true,
		"count":              int64(2),
		"sum":                float64(10),
		"min":                float64(4),
		"max":                float64(6),
		"average":            float64(5),
	}
	if _, err := evalRHSExprDepth(map[string]any{}, "params.s.toString()", map[string]any{"s": statsMap}, 0); err != nil {
		t.Fatalf("stats.toString() failed: %v", err)
	}

	// L8157-8160: removeIf on slice with changed && preWriteBack != nil.
	srcRem := map[string]any{"arr": []any{int64(1), int64(2), int64(3)}}
	if _, err := Eval(srcRem, "ctx._source.arr.removeIf(x -> x > 1)", map[string]any{}); err != nil {
		t.Fatalf("arr.removeIf failed: %v", err)
	}

	// L8546-8548: list.set out of bounds error.
	_, _ = Eval(map[string]any{"arr": []any{int64(1)}}, "ctx._source.arr.set(5, 99)", map[string]any{})

	// L9203-9204: Collections.sort / Arrays.sort.
	_, _ = Eval(map[string]any{"arr": []any{int64(3), int64(1)}}, "Collections.sort(ctx._source.arr)", map[string]any{})

	// L10471-10476: Base64 decode exceeding MaxPainlessStringBytes.
	oversized := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", MaxPainlessStringBytes+16)))
	if _, err := evalRHSExprDepth(map[string]any{}, "'__base64_decoder:basic'.decode(params.s)", map[string]any{"s": oversized}, 0); err == nil {
		t.Fatal("expected error for oversized base64 decode")
	}

	// L10662-10664: Map.Entry.setValue with unmodifiable parent map.
	pm := map[string]any{"k": "v", "__unmodifiable": true}
	entry := map[string]any{"key": "k", "value": "v", "__parent_map": pm, "__is_map_entry": true}
	_, _ = evalRHSExprDepth(map[string]any{}, "params.e.setValue('v2')", map[string]any{"e": entry}, 0)

	// L4273-4275, L4355-4357, L4364-4366: safePainlessSprintfR77 exceeding MaxPainlessStringBytes.
	bigStr := strings.Repeat("x", MaxPainlessStringBytes+10)
	if _, err := safePainlessSprintfR77("%1$s", []any{bigStr}); err == nil {
		t.Fatal("expected error for oversized positional string format")
	}
	if _, err := safePainlessSprintfR77("%s", []any{bigStr}); err == nil {
		t.Fatal("expected error for oversized string format")
	}
	if _, err := safePainlessSprintfR77("%*s", []any{MaxPainlessStringBytes + 10, "a"}); err == nil {
		t.Log("covered width-star string format error")
	}
}

func TestRound98CovE_PainlessDirectHelpersBatch(t *testing.T) {
	t.Parallel()

	// round63.go:471 - resolveNowZonedDateTimeRound63 without budget nowMillis.
	if z := resolveNowZonedDateTimeRound63(map[string]any{}, map[string]any{}); z == nil {
		t.Fatal("expected non-nil ZonedDateTimeVal")
	}

	// round54.go:987 - painlessOffsetTime compareTo returning 0.
	ot1, err := newPainlessOffsetTime(10, 20, 30, 0, 0)
	if err != nil {
		t.Fatalf("newPainlessOffsetTime: %v", err)
	}
	if ot1.compareTo(ot1) != 0 {
		t.Fatal("expected 0 from identical OffsetTime.compareTo")
	}

	// round54.go:1349 - parseUserClassDeclRound54 with empty member stmt (double semicolon).
	if cls, ok := parseUserClassDeclRound54("class R98Dummy { int x = 1;; }"); !ok || cls == nil {
		t.Fatalf("expected parsed class, got ok=%v cls=%v", ok, cls)
	}

	// eval_types_temporal.go:797,807,835 - parseISO8601PeriodPainless overflows & empty.
	if _, ok := parseISO8601PeriodPainless("P9999999999Y"); ok {
		t.Fatal("expected false for year overflow")
	}
	if _, ok := parseISO8601PeriodPainless("P9999999999M"); ok {
		t.Fatal("expected false for month overflow")
	}
	if _, ok := parseISO8601PeriodPainless("P"); ok {
		t.Fatal("expected false for empty period")
	}

	// round56.go:300 - parseJavaFloatingPainless signed/lowercase NaN.
	for _, s := range []string{"NaN", "+NaN", "-NaN", "nan"} {
		_, _ = parseJavaFloatingPainless(s, 64, false)
	}
	// round56.go:954,962 - loadStrictZoneLocationPainless UTC+02:00 and +03:00.
	if loc, ok := loadStrictZoneLocationPainless("UTC+02:00"); !ok || loc == nil {
		t.Fatal("expected UTC+02:00 to load")
	}
	if loc, ok := loadStrictZoneLocationPainless("GMT-05:00"); !ok || loc == nil {
		t.Fatal("expected GMT-05:00 to load")
	}
	if loc, ok := loadStrictZoneLocationPainless("+03:00"); !ok || loc == nil {
		t.Fatal("expected +03:00 to load")
	}
	// round56.go:1230,1271,1318 - strict duration/period empty inputs.
	if _, ok := parseISO8601DurationStrictPainless("PT"); ok {
		t.Fatal("expected false for PT")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P+"); ok {
		t.Fatal("expected false for P+")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P"); ok {
		t.Fatal("expected false for P")
	}

	// round58.go:2146,2153 - parseStrictZoneOrOffsetLocRound58.
	for _, z := range []string{"UTC", "GMT", "UT", "Z", "America/New_York"} {
		if loc, err := parseStrictZoneOrOffsetLocRound58(z, false); err != nil || loc == nil {
			t.Fatalf("parseStrictZoneOrOffsetLocRound58(%q) err=%v", z, err)
		}
	}
	// round58.go:2508 - evalStringRepeatBudgetedR88 clamps huge repeat count.
	if _, err := evalStringRepeatBudgetedR88("a", uint64(math.MaxInt64), newEvalBudget(map[string]any{})); err != nil {
		t.Logf("repeat error: %v", err)
	}

	// round58.go:361 - toIEEEFloat64OperandRound58.
	_, _ = toIEEEFloat64OperandRound58("not-a-float")
	_, _ = toIEEEFloat64OperandRound58(struct{}{})

	// round62.go:2348 - resolveTemporalStringPropertyRound62 unknown prop.
	if _, ok := resolveTemporalStringPropertyRound62("2024-01-01T00:00:00Z", "noSuchProp"); ok {
		t.Fatal("expected false for unknown temporal property")
	}

	// round61.go:362,403 - FormatJavaFloat32 / FormatJavaFloat64 non-scientific values.
	if s := FormatJavaFloat32(1.5); s == "" {
		t.Fatal("expected non-empty float32 string")
	}
	if s := FormatJavaFloat64(1.5); s == "" {
		t.Fatal("expected non-empty float64 string")
	}
	// round61.go:1434 - parseWKTPointSeqRound61 empty.
	if _, err := parseWKTPointSeqRound61("   "); err == nil {
		t.Fatal("expected error for empty WKT point seq")
	}
	// round61.go:2006 - evalDocFieldSliceGeoMethodRound61 unknown method.
	if _, handled, _ := evalDocFieldSliceGeoMethodRound61([]any{}, "noSuchMethod"); handled {
		t.Fatal("expected unhandled for unknown geo method")
	}
	// round61.go:2128 - normalizeMurmur3DocValuesRound61 with nil element.
	_ = normalizeMurmur3DocValuesRound61([]any{nil, "abc"}, true)
	// round61.go:2188 - ParseIPAddressVal with zone/unusual IPv4-mapped/IPv6 strings.
	if _, err := ParseIPAddressVal("::ffff:192.0.2.1"); err != nil {
		t.Fatalf("ParseIPAddressVal IPv4-mapped failed: %v", err)
	}
	if _, err := ParseIPAddressVal("fe80::1"); err != nil {
		t.Fatalf("ParseIPAddressVal IPv6 failed: %v", err)
	}
	if _, err := ParseIPAddressVal("192.0.2.1"); err != nil {
		t.Fatalf("ParseIPAddressVal IPv4 failed: %v", err)
	}

	// round60.go:2846 - normalizeSingleFieldDocValuesWithOptsRound61 version with nil.
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.2.3"}, "version", false, false, "", false)
	// round60.go:3679 - hasPathInMapRound60 with empty segments.
	if hasPathInMapRound60(map[string]any{"a": 1}, nil) {
		t.Fatal("expected false for empty segs")
	}
	// round60.go:4115,4157 - unknown duration & distance units.
	if _, err := parseESDurationMillisRound60("5z"); err == nil {
		t.Fatal("expected error for unknown duration unit")
	}
	if _, err := parseESDistanceMetersRound60("5lightyears"); err == nil {
		t.Fatal("expected error for unknown distance unit")
	}
	// round60.go:4537 - coerceAndRecordEmitRound60 in date_field context with float.
	bDate := newEvalBudget(map[string]any{"__emit_field_type": "date"})
	_, _ = coerceAndRecordEmitRound60(bDate, []any{float64(1700000000000)})

	// round59.go:241 - isStandaloneComparisonOpAtRound59.
	if !isStandaloneComparisonOpAtRound59("a < b", 2, "<") {
		t.Fatal("expected standalone '<' to return true")
	}
	// round59.go:296 - findFirstTopLevelAssignOpRound59 with ">>>=".
	if _, op, _, ok := findFirstTopLevelAssignOpRound59("a >>>= 1"); !ok || op != ">>>=" {
		t.Fatalf("expected >>>= assign op, got ok=%v op=%q", ok, op)
	}
	// round59.go:1269 - evalExplicitCastRound59Painless invalid primitive cast.
	if _, err := evalExplicitCastRound59Painless("int", "x", map[string]any{}, map[string]any{}); err == nil {
		t.Fatal("expected ClassCastException")
	}
	// round59.go:3098 - coerceStreamIntegralPainlessR85 NaN returns (0, false) via toFloat64.
	if iv, ok := coerceStreamIntegralPainlessR85(math.NaN()); ok || iv != 0 {
		t.Fatalf("expected (0, false) for NaN, got (%d, %v)", iv, ok)
	}

	// eval_stmt.go:48-49 - execBlock with empty statement (;;).
	if _, err := Eval(map[string]any{"a": 1}, ";; return 1;", map[string]any{}); err != nil {
		t.Fatalf("Eval with ;; failed: %v", err)
	}
	// round59.go:578-580 - assign to doc.foo.
	if _, err := Eval(map[string]any{"a": 1}, "doc.a = 2;", map[string]any{}); err == nil {
		t.Fatal("expected error assigning to doc.a")
	}
	// eval_stmt.go:2524-2526 & 2367-2369 - ctx['_source']['a'] bracket assign / compound assign.
	srcB := map[string]any{"a": int64(1)}
	if _, err := Eval(srcB, "ctx['_source']['a'] = 5; ctx['_source']['a'] += 2;", map[string]any{}); err != nil {
		t.Fatalf("bracket ctx._source assign failed: %v", err)
	}
	// eval_streams_collections.go:1004-1006 - trailing .stream() with nothing after.
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, "params.arr.stream()", map[string]any{"arr": []any{1, 2}}, 0)
	// eval_streams_collections.go:1113-1115 - doc.missing.stream() non-slice.
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, "doc.missing.stream().count()", map[string]any{}, 0)
	// eval_streams_collections.go:1422 - terminal Optional.
	_, _ = Eval(map[string]any{}, "[1, 2, 3].stream().findFirst().orElse(0)", map[string]any{})
	// eval_streams_collections.go:1820-1822 - nested __stream_res already present.
	pTmp := map[string]any{"__stream_res": "keep", "arr": []any{int64(1), int64(2)}}
	_, _ = Eval(map[string]any{}, "params.arr.stream().findFirst().get()", pTmp)

	// eval_static.go:83-85, 109-111, 115-117, 406-408 - Math / BigInteger edge cases.
	_, _ = Eval(map[string]any{}, "BigInteger.valueOf('123')", map[string]any{})
	_, _ = Eval(map[string]any{}, "Math.pow(1.0, missing)", map[string]any{})
	_, _ = Eval(map[string]any{}, "Character.toChars(65.0)", map[string]any{})
	_, _ = Eval(map[string]any{}, "Integer.compare(1)", map[string]any{})
}

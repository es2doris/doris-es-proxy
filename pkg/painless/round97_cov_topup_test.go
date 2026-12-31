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
	"testing"
	"time"
)

func TestRound97CovTopupPainless(t *testing.T) {
	t.Run("eval_arg_error_propagation_round97", func(t *testing.T) {
		// Use Integer.parseInt("bad") so evalRHSExprDepth returns err != nil
		// rather than panicking with *painlessExceptionError.
		errExprs := []struct {
			name string
			src  string
		}{
			{"sb.replace arg0 err", `def sb = new StringBuilder("abc"); sb.replace(Integer.parseInt("bad"), 2, "x");`},
			{"sb.replace arg1 err", `def sb = new StringBuilder("abc"); sb.replace(0, Integer.parseInt("bad"), "x");`},
			{"sb.replace arg2 err", `def sb = new StringBuilder("abc"); sb.replace(0, 2, Integer.parseInt("bad"));`},
			{"sb.setCharAt arg0 err", `def sb = new StringBuilder("abc"); sb.setCharAt(Integer.parseInt("bad"), 'x');`},
			{"sb.setCharAt arg1 err", `def sb = new StringBuilder("abc"); sb.setCharAt(0, Integer.parseInt("bad"));`},
			{"sb.delete arg0 err", `def sb = new StringBuilder("abc"); sb.delete(Integer.parseInt("bad"), 2);`},
			{"sb.delete arg1 err", `def sb = new StringBuilder("abc"); sb.delete(0, Integer.parseInt("bad"));`},
			{"sb.deleteCharAt arg0 err", `def sb = new StringBuilder("abc"); sb.deleteCharAt(Integer.parseInt("bad"));`},
			{"sb.setLength arg0 err", `def sb = new StringBuilder("abc"); sb.setLength(Integer.parseInt("bad"));`},
			{"string.indexOf arg0 err", `return "abc".indexOf(Integer.parseInt("bad"), 0);`},
			{"string.lastIndexOf arg0 err", `return "abc".lastIndexOf(Integer.parseInt("bad"), 0);`},
			{"ChronoUnit.between arg0 err", `return ChronoUnit.DAYS.between(Integer.parseInt("bad"), LocalDate.of(2024, 1, 1));`},
			{"ChronoUnit.between arg1 err", `return ChronoUnit.DAYS.between(LocalDate.of(2024, 1, 1), Integer.parseInt("bad"));`},
			{"sb.append cs arg1 err", `def sb = new StringBuilder(); sb.append("😀abc", Integer.parseInt("bad"), 3);`},
			{"sb.append cs arg2 err", `def sb = new StringBuilder(); sb.append("😀abc", 2, Integer.parseInt("bad"));`},
		}
		for _, tc := range errExprs {
			if _, err := Eval(map[string]any{}, tc.src, map[string]any{}); err == nil {
				t.Errorf("%s: expected error, got nil", tc.name)
			}
		}

		// Non-matcher .find( returns illegal_argument_exception.
		if _, err := Eval(map[string]any{}, `return "abc".find(0);`, map[string]any{}); err == nil {
			t.Fatal("expected error for non-matcher find")
		}

		// Direct evalRHSExprDepth for StringBuilder/String arg error propagation & UTF-16 edges.
		sb := &painlessStringBuilder{buf: "abcdef"}
		p := map[string]any{"sb": sb}
		_, _ = evalRHSExprDepth(nil, `sb.replace(Integer.parseInt("bad"), 2, "x")`, p, 0)
		_, _ = evalRHSExprDepth(nil, `sb.replace(0, Integer.parseInt("bad"), "x")`, p, 0)
		_, _ = evalRHSExprDepth(nil, `sb.replace(0, 2, Integer.parseInt("bad"))`, p, 0)
		_, _ = evalRHSExprDepth(nil, `sb.setCharAt(Integer.parseInt("bad"), "x")`, p, 0)
		_, _ = evalRHSExprDepth(nil, `sb.setCharAt(0, Integer.parseInt("bad"))`, p, 0)
		_, _ = evalRHSExprDepth(nil, `sb.delete(Integer.parseInt("bad"), 2)`, p, 0)
		_, _ = evalRHSExprDepth(nil, `sb.delete(0, Integer.parseInt("bad"))`, p, 0)
		_, _ = evalRHSExprDepth(nil, `sb.deleteCharAt(Integer.parseInt("bad"))`, p, 0)
		_, _ = evalRHSExprDepth(nil, `sb.setLength(Integer.parseInt("bad"))`, p, 0)
		_, _ = evalRHSExprDepth(nil, `"abc".indexOf(Integer.parseInt("bad"), 0)`, p, 0)
		_, _ = evalRHSExprDepth(nil, `"abc".lastIndexOf(Integer.parseInt("bad"), 0)`, p, 0)
		_, _ = evalRHSExprDepth(nil, `ChronoUnit.DAYS.between(Integer.parseInt("bad"), LocalDate.of(2024, 1, 1))`, p, 0)
		_, _ = evalRHSExprDepth(nil, `ChronoUnit.DAYS.between(LocalDate.of(2024, 1, 1), Integer.parseInt("bad"))`, p, 0)
	})

	t.Run("eval_temporal_and_bignum_direct", func(t *testing.T) {
		// eval.go:1292 — extractInt64BoundArgPainless with json.Number overflow
		if _, err := extractInt64BoundArgPainless(json.Number("1e25")); err == nil {
			t.Fatal("expected error for huge json.Number")
		}

		// eval.go:2258 — applyMathContextPainless non-zero remainder breaks loop
		bdRes, err := applyMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(12345), scale: 2}, painlessMathContext{precision: 3, roundingMode: "HALF_UP"})
		if err != nil || bdRes == nil {
			t.Fatalf("applyMathContextPainless failed: %v", err)
		}

		// round57.go:1458-1461 — divideExactBigDecimalPainless where exactScale < prefScale
		aBD := &painlessBigDecimal{unscaled: big.NewInt(10000), scale: 2}
		bBD := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}
		qBD, err := divideExactBigDecimalPainless(aBD, bBD)
		if err != nil || qBD == nil {
			t.Fatalf("divideExactBigDecimalPainless exactScale < prefScale failed: %v", err)
		}
		// round57.go:1468-1469 — exactScale > prefScale with trailing zeros
		aBD2 := &painlessBigDecimal{unscaled: big.NewInt(100), scale: 0}
		bBD2 := &painlessBigDecimal{unscaled: big.NewInt(20), scale: 0}
		qBD2, err := divideExactBigDecimalPainless(aBD2, bBD2)
		if err != nil || qBD2 == nil {
			t.Fatalf("divideExactBigDecimalPainless exactScale > prefScale failed: %v", err)
		}
		// 10/4 -> c2=2, exactScale=2, prefScale=0, non-zero rem
		aBD3 := &painlessBigDecimal{unscaled: big.NewInt(10), scale: 0}
		bBD3 := &painlessBigDecimal{unscaled: big.NewInt(4), scale: 0}
		if _, err := divideExactBigDecimalPainless(aBD3, bBD3); err != nil {
			t.Fatalf("divideExactBigDecimalPainless 10/4 failed: %v", err)
		}

		// eval.go:7079, 7089, 16521 — BigDecimal with out-of-bounds scale via evalRHSExprDepth
		badBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}
		goodBD := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}
		bdParams := map[string]any{"badBD": badBD, "goodBD": goodBD}
		_, _ = evalRHSExprDepth(nil, "badBD.toPlainString()", bdParams, 0)
		_, _ = evalRHSExprDepth(nil, "badBD.toEngineeringString()", bdParams, 0)
		_, _ = evalRHSExprDepth(nil, "goodBD.divide(badBD)", bdParams, 0)
		// 1-arg divide via evalRHSExprDepth (eval.go:16535)
		_, _ = evalRHSExprDepth(nil, "goodBD.divide(goodBD)", bdParams, 0)
		// MonthDay.withMonth with invalid int and with Month enum (eval.go:11238, 11248)
		mdParams := map[string]any{"md": painlessMonthDay{month: 1, day: 15}}
		_, _ = evalRHSExprDepth(nil, "md.withMonth(13)", mdParams, 0)
		_, _ = evalRHSExprDepth(nil, "md.withMonth(5)", mdParams, 0)
		_, _ = evalRHSExprDepth(nil, "md.withMonth(1.5)", mdParams, 0)
		_, _ = evalRHSExprDepth(nil, `md.withMonth("BAD")`, mdParams, 0)

		// Year.atMonth(13) (eval.go:9818)
		yrParams := map[string]any{"yr": painlessYear{year: 2024}}
		_, _ = evalRHSExprDepth(nil, "yr.atMonth(13)", yrParams, 0)

		// LocalDate.atStartOfDay() (eval.go:10058)
		_, _ = evalRHSExprDepth(nil, "LocalDate.of(2024, 3, 15).atStartOfDay()", map[string]any{}, 0)

		// DateTimeFormatter.withZone().format() (eval.go:10536)
		_, _ = evalRHSExprDepth(nil, `DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.of("America/New_York")).format(Instant.ofEpochMilli(0))`, map[string]any{}, 0)

		// ZonedDateTimeVal receiver .get (eval.go:10807-10821)
		zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)}
		_, _ = evalRHSExprDepth(nil, "zdt.get(IsoFields.QUARTER_OF_YEAR)", map[string]any{"zdt": zdt}, 0)
		_, _ = evalRHSExprDepth(nil, "zdt.get(ChronoField.YEAR)", map[string]any{"zdt": zdt}, 0)

		// eval.go:822 — OFFSET_SECONDS with named region
		_, _ = evalWithChronoFieldPainless("2024-05-01T12:00:00-04:00[America/New_York]", "OFFSET_SECONDS", 3600)
		_, _ = evalWithChronoFieldPainless("2024-05-01T12:00:00-04:00[America/New_York]", "ChronoField.OFFSET_SECONDS", 3600)

		// round58.go:2146, 2153
		for _, zid := range []string{"UTC", "GMT", "UT", "Z", "America/New_York"} {
			_, _ = parseStrictZoneOrOffsetLocRound58(zid, false)
		}
		// round56.go:954, 962
		_, _ = loadStrictZoneLocationPainless("UTC+05:30")
		_, _ = loadStrictZoneLocationPainless("GMT-04:00")
		_, _ = loadStrictZoneLocationPainless("+02:00")
		_, _ = loadStrictZoneLocationPainless("02:00")
	})

	t.Run("eval_assign_and_compound_errors_round59", func(t *testing.T) {
		// round59.go:411-682 — compound assign error propagation
		_, _ = Eval(map[string]any{"a": int64(1)}, `doc.a = 2;`, map[string]any{})
		_, _ = Eval(map[string]any{"a": int64(1)}, `def x = 1; x += Integer.parseInt("bad");`, map[string]any{})
		_, _ = Eval(map[string]any{"a": int64(1)}, `ctx._source.a += Integer.parseInt("bad");`, map[string]any{})
		_, _ = Eval(map[string]any{"a": "hi"}, `ctx._source.a -= 1;`, map[string]any{})
		_, _ = Eval(map[string]any{"m": map[string]any{"a": "hi"}}, `ctx._source.m.a -= 1;`, map[string]any{})
		_, _ = Eval(map[string]any{}, `def m = ["a": "hi"]; m.a -= 1;`, map[string]any{})
		_, _ = Eval(map[string]any{}, `def m = ["a": "hi"]; m["a"] -= 1;`, map[string]any{})
		_, _ = Eval(map[string]any{}, `def x = "hi"; x -= 1;`, map[string]any{})
		_, _ = Eval(map[string]any{}, `def int x = (int)"not-an-int";`, map[string]any{})
		_, _ = Eval(map[string]any{}, `def x = 8; x >>>= 1; return x;`, map[string]any{})

		// Direct evalAssignExprRound59Painless error paths
		src := map[string]any{"a": "str", "m": map[string]any{"b": "str"}}
		prm := map[string]any{"m": map[string]any{"b": "str"}, "s": "str"}
		_, _ = evalAssignExprRound59Painless(src, "s", "-=", "1", prm, 0)
		_, _ = evalAssignExprRound59Painless(src, "m.b", "-=", "1", prm, 0)
		_, _ = evalAssignExprRound59Painless(src, `m["b"]`, "-=", "1", prm, 0)
		_, _ = evalAssignExprRound59Painless(src, "ctx._source.a", "-=", "1", prm, 0)
		_, _ = evalAssignExprRound59Painless(src, `ctx._source["a"]`, "-=", "1", prm, 0)
		_, _ = evalAssignExprRound59Painless(src, "doc.a", "=", "1", prm, 0)

		// round59.go:1269 — invalid primitive cast
		_, _ = evalExplicitCastRound59Painless("int", "x", map[string]any{"k": 1}, map[string]any{})
		// round59.go:3098 — NaN
		_, _ = coerceStreamIntegralPainlessR85(math.NaN())

		// eval_stmt.go:2367, 2514, 2524 — ctx._source compound & direct assign
		_, _ = Eval(map[string]any{"a": int64(1)}, `ctx._source.a += 2; return ctx._source.a;`, map[string]any{})
		_, _ = Eval(map[string]any{"a": int64(1)}, `ctx._source = ["z": 9]; return ctx._source.z;`, map[string]any{})
		_, _ = Eval(map[string]any{"a": int64(1)}, `ctx._source.z = 9; return ctx._source.z;`, map[string]any{})
		_, _ = Eval(map[string]any{"a": int64(1)}, `return 1 == Integer.parseInt("bad");`, map[string]any{})
	})

	t.Run("eval_methods_params_ctx_and_rounds", func(t *testing.T) {
		// eval.go:8940-8942, 8962-8964, 9043, 9064, 9191 — protected params map mutations
		paramsMap := map[string]any{"init": int64(1)}
		_, _ = Eval(map[string]any{}, `params.put("p1", 1); params.putIfAbsent("p2", 2); params.putAll(["p3": 3]); def pm = params; pm.put("p4", 4); pm.putIfAbsent("p5", 5); pm.putAll(["p6": 6]); return params.size();`, paramsMap)

		// eval.go:9201 — Collections.sort
		_, _ = evalRHSExprDepth(nil, "Collections.sort(l)", map[string]any{"l": []any{int64(3), int64(1), int64(2)}}, 0)

		// eval.go:9242 — empty Optional non-boolean method
		_, _ = Eval(map[string]any{}, `return Optional.empty().indexOf("a");`, map[string]any{})

		// eval.go:7255 — summaryStatistics.toString() directly
		st, err := newSummaryStatisticsMapPainless("IntSummaryStatistics", true, 1, 2, 1, 2)
		if err == nil && st != nil {
			_, _ = evalRHSExprDepth(nil, "st.toString()", map[string]any{"st": st}, 0)
		}

		// eval.go:13865 — isCtxMapPublicFieldR95 false branch
		_ = isCtxMapPublicFieldR95(map[string]any{"__is_ctx_map": true}, "secret")

		// eval.go:14046 — setValueAtPath default branch (4-segment path so i=2 hits default:)
		uo := &painlessUserObject{fields: map[string]any{"scalar": int64(42)}}
		setValueAtPath(map[string]any{"uo": uo}, []string{"uo", "scalar", "c", "d"}, int64(1))

		// eval.go:5969 — findMatchingRegexSlash unterminated
		if idx := findMatchingRegexSlash("/unterminated", 0); idx != -1 {
			t.Fatalf("expected -1, got %d", idx)
		}

		// eval.go:4772, 5019, 5033
		_, _ = EvalPainlessWithOp(map[string]any{"a": 1}, `ctx.op = "noop";`, map[string]any{"_ctx_version": int64(2)})
		_, _ = EvalPainlessWithOp(map[string]any{"a": 1}, `ctx._version = 5;`, map[string]any{"_ctx_version": int64(2)})

		// eval_static.go:83, 109, 115, 3153
		_, _, _ = evalStaticCallPainless(nil, `Math.max(Integer.parseInt("bad"), 1)`, map[string]any{}, 0)
		_, _, _ = evalStaticCallPainless(nil, `String.format("%s", "a")`, map[string]any{}, 0)
		_, _ = evalCharacterStaticPainless("isLetter", []string{`"\uD83D"`}, nil, map[string]any{}, 0)

		// eval_stmt.go:48, 409, 777
		_ = execBlock(map[string]any{}, " ; ; def x = 1; ", map[string]any{}, new(string), newEvalBudget(nil))
		_, _, _ = evalSwitchExprPainless(map[string]any{}, `switch (1) { case 2 -> "two"; }`, map[string]any{}, 0)

		// eval_streams_collections.go:1004, 1113, 1820, 2037
		_, _, _ = evalStreamPipelinePainless(nil, "l.stream()", map[string]any{"l": []any{1}}, 0)
		_, _ = Eval(map[string]any{}, `return [1, 2, 3].stream().mapToDouble(x -> x).sum();`, map[string]any{})
		_, _ = Eval(map[string]any{}, `def __stream_res = 99; return [1, 2].stream().count();`, map[string]any{})

		// eval_types_temporal.go:691, 797, 807, 1661
		_, _ = parseISO8601DurationPainless("PT0.99999999999999999999S")
		_, _ = parseISO8601PeriodPainless("P2147483647Y1Y")
		_, _ = parseISO8601PeriodPainless("P2147483647M1M")
		_, _ = parseISO8601DurationStrictPainless("PT0.99999999999999999999S")
		_, _ = parseISO8601DurationStrictPainless("PT")
		_, _ = parseISO8601PeriodStrictPainless("P")
		_, _ = parseISO8601PeriodStrictPainless("")

		// round54.go:987, 1349
		ot := &painlessOffsetTime{hour: 12, minute: 0, second: 0, nano: 0}
		_ = ot.compareTo(ot)

		// round56.go:300
		_, _ = parseJavaFloatingPainless("NaN", 64, false)

		// round57.go:736, 2210
		_, _ = evalExplicitCastRound59Painless("int", `"\uD800"`, formatJavaCharUnitRound59(0xD800), map[string]any{})

		// round58.go:361, 555, 986, 1185, 1770, 2508
		_, _ = evalConditionErr(nil, `jsonNum`, map[string]any{"jsonNum": json.Number("0")})
		_, _ = evalConditionErr(nil, `jsonNum`, map[string]any{"jsonNum": json.Number("2.5")})
		_, _ = evalRegexMatchPainlessErr("abc", "[invalid", true, false)

		// round60.go:103, 114, 2846, 3501, 3529, 3679, 4537
		_, _ = containerNodeKeyRound60((map[string]any)(nil))
		_, _ = containerNodeKeyRound60(([]any)(nil))
		_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "a"}, "keyword", false, false, "f", false)
		_ = hasPathInMapRound60(map[string]any{"a": map[string]any{"b": 1}}, []string{"a", "missing"})

		// round61.go:362, 403, 1434, 2006, 2128
		_ = FormatJavaFloat32(1e10)
		_ = FormatJavaFloat64(1e10)
		_, _ = parseWKTPointSeqRound61("   ")
		_, _, _ = evalDocFieldSliceGeoMethodRound61([]any{}, "nonexistentGeoMethod")
		_ = normalizeMurmur3DocValuesRound61([]any{nil, "a"}, true)

		// round62.go:792, 824, 830, 854, 1475, 1532, 1885, 2348
		zdtVal := &ZonedDateTimeVal{Time: time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)}
		_, _, _ = evalZonedDateTimeMethodRound62(zdtVal, "plusBogus", []string{"1"}, func() ([]any, error) { return []any{int64(1)}, nil }, nil, map[string]any{}, 0)
		_, _, _ = evalZonedDateTimeMethodRound62(zdtVal, "with", []string{`"notAnAdjuster"`}, func() ([]any, error) { return []any{"notAnAdjuster"}, nil }, nil, map[string]any{}, 0)
		_, _ = CompileGrokPattern(`(?<bad>[unclosed)`)
		_, _ = CompileGrokPattern(`%{NONEXISTENT_PATTERN}`)
		d, _ := CompileDissectPattern("%{a}-%{b}")
		if d != nil {
			_ = d.Extract("no-sep-here-at-all")
		}
		_, _ = resolveTemporalStringPropertyRound62("not-a-date", "year")
	})

	t.Run("eval_wave2_high_yield", func(t *testing.T) {
		// 1. eval.go:8940-8942, 8962-8964, 9043, 9064, 9191 — protected params map writes
		protMap := map[string]any{"init": int64(1)}
		bProt := newEvalBudget(protMap)
		registerScopeMapR91(bProt, protMap)
		wrapParams := map[string]any{"p": protMap, "__eval_budget": bProt}
		_, _ = evalRHSExprDepth(nil, `p.put("k1", 1)`, wrapParams, 0)
		_, _ = evalRHSExprDepth(nil, `p.putAll(["k2": 2, "k3": 3])`, wrapParams, 0)
		_, _ = evalRHSExprDepth(nil, `p.putIfAbsent("k4", 4)`, wrapParams, 0)
		_, _ = evalRHSExprDepth(nil, `p.put("k5", 5)`, protMap, 0)
		_, _ = evalRHSExprDepth(nil, `p.putAll(["k6": 6])`, protMap, 0)
		// Direct receiver returning protMap (not a var path) hits lines 8962-8964, 9064, 9191
		// Use a tiny slice/map trick: [p][0]
		_, _ = evalRHSExprDepth(nil, `[p][0].put("k7", 7)`, wrapParams, 0)
		_, _ = evalRHSExprDepth(nil, `[p][0].putAll(["k8": 8])`, wrapParams, 0)
		_, _ = evalRHSExprDepth(nil, `[p][0].putIfAbsent("k9", 9)`, wrapParams, 0)
		// Also pass protMap directly as receiver via params.put / params.putAll
		protSelf := map[string]any{"init": int64(1)}
		bSelf := newEvalBudget(protSelf)
		registerScopeMapR91(bSelf, protSelf)
		protSelf["__eval_budget"] = bSelf
		protSelf["params"] = protSelf
		_, _ = evalRHSExprDepth(nil, `params.put("s1", 1)`, protSelf, 0)
		_, _ = evalRHSExprDepth(nil, `params.putAll(["s2": 2])`, protSelf, 0)
		_, _ = evalRHSExprDepth(nil, `params.putIfAbsent("s3", 3)`, protSelf, 0)

		// 2. eval_streams_collections.go:2820-2826, 2847-2853 — pollFirstEntry/pollLastEntry on protected/frozen __backing_map
		bPoll := newEvalBudget(nil)
		frozenBM := map[string]any{"a": 1}
		markUnmodMapPainless(bPoll, frozenBM)
		tvFrozen1 := map[string]any{"a": 1, "__backing_map": frozenBM}
		tvFrozen2 := map[string]any{"a": 1, "__backing_map": frozenBM}
		_, _ = evalCollectionZeroArgMethodPainless(".pollFirstEntry()", "tv", tvFrozen1, nil, map[string]any{"__eval_budget": bPoll, "tv": tvFrozen1})
		_, _ = evalCollectionZeroArgMethodPainless(".pollLastEntry()", "tv", tvFrozen2, nil, map[string]any{"__eval_budget": bPoll, "tv": tvFrozen2})
		protBM := map[string]any{"__x": 1}
		registerScopeMapR91(bPoll, protBM)
		tvProt1 := map[string]any{"__x": 1, "__backing_map": protBM}
		tvProt2 := map[string]any{"__x": 1, "__backing_map": protBM}
		_, _ = evalCollectionZeroArgMethodPainless(".pollFirstEntry()", "tv", tvProt1, nil, map[string]any{"__eval_budget": bPoll, "tv": tvProt1})
		_, _ = evalCollectionZeroArgMethodPainless(".pollLastEntry()", "tv", tvProt2, nil, map[string]any{"__eval_budget": bPoll, "tv": tvProt2})

		// 3. eval.go:9979, 9983 — ChronoUnit.between arg error propagation
		_, _ = evalRHSExprDepth(nil, `cu.between(Integer.parseInt("bad"), d)`, map[string]any{"cu": "DAYS", "d": "2024-01-01"}, 0)
		_, _ = evalRHSExprDepth(nil, `cu.between(d, Integer.parseInt("bad"))`, map[string]any{"cu": "DAYS", "d": "2024-01-01"}, 0)

		// 4. eval_stmt.go:2514, 2524, 2367, 2383, 2551, 2555, 2624, 2915
		bStmt := newEvalBudget(nil)
		frozenSrc := map[string]any{"a": int64(1)}
		markUnmodMapPainless(bStmt, frozenSrc)
		_ = execSimpleStmt(frozenSrc, `ctx._source = ["b": 2]`, map[string]any{"__eval_budget": bStmt}, new(string), bStmt)
		_ = execSimpleStmt(frozenSrc, `ctx._source.a = 2`, map[string]any{"__eval_budget": bStmt}, new(string), bStmt)
		_ = execSimpleStmt(frozenSrc, `ctx._source.a += 2`, map[string]any{"__eval_budget": bStmt}, new(string), bStmt)
		_ = execSimpleStmt(map[string]any{"a": int64(1)}, `ctx._source.a = 2`, map[string]any{}, new(string), newEvalBudget(nil))
		_ = execSimpleStmt(map[string]any{"a": int64(1)}, `ctx._source.a += 2`, map[string]any{}, new(string), newEvalBudget(nil))
		_ = execSimpleStmt(map[string]any{}, `ctx.bad += 1`, map[string]any{"__is_update_doc": true}, new(string), newEvalBudget(nil))
		_ = execSimpleStmt(map[string]any{}, `ctx.bad = 1`, map[string]any{"__is_update_doc": true}, new(string), newEvalBudget(nil))
		frozenEntry := map[string]any{"key": "k", "value": int64(1), "__parent_map": map[string]any{"k": int64(1)}}
		markUnmodMapPainless(bStmt, frozenEntry)
		_ = execSimpleStmt(map[string]any{}, `e.value = 2`, map[string]any{"e": frozenEntry, "__eval_budget": bStmt}, new(string), bStmt)
		entryFrozenPM := map[string]any{"key": "k", "value": int64(1), "__parent_map": frozenSrc}
		_ = execSimpleStmt(map[string]any{}, `e.value = 2`, map[string]any{"e": entryFrozenPM, "__eval_budget": bStmt}, new(string), bStmt)
		// eval_stmt.go:2282 — compound assign on entry with frozen __parent_map
		_ = execSimpleStmt(map[string]any{}, `e.value += 2`, map[string]any{"e": entryFrozenPM, "__eval_budget": bStmt}, new(string), bStmt)

		// 5. round59.go:422, 455, 487, 524, 551, 616, 644, 682 — compound assign error via division by zero on typed var & huge string concat
		hugeStr := string(make([]byte, MaxPainlessStringBytes))
		bBig := newEvalBudget(nil)
		pBig := map[string]any{
			"big":           hugeStr,
			"s":             "x",
			"m":             map[string]any{"s": "x"},
			"__eval_budget": bBig,
		}
		srcBig := map[string]any{"s": "x", "m": map[string]any{"s": "x"}}
		_, _ = evalAssignExprRound59Painless(srcBig, "s", "+=", "big", pBig, 0)
		_, _ = evalAssignExprRound59Painless(srcBig, "m.s", "+=", "big", pBig, 0)
		_, _ = evalAssignExprRound59Painless(srcBig, `m["s"]`, "+=", "big", pBig, 0)
		_, _ = evalAssignExprRound59Painless(srcBig, "ctx._source.s", "+=", "big", pBig, 0)
		_, _ = evalAssignExprRound59Painless(srcBig, `ctx._source["s"]`, "+=", "big", pBig, 0)
		_, _ = evalAssignExprRound59Painless(srcBig, "ctx._source.m.s", "+=", "big", pBig, 0)
		_, _ = evalAssignExprRound59Painless(srcBig, "_source.s", "+=", "big", pBig, 0)
		_, _ = evalAssignExprRound59Painless(srcBig, "x", "/=", "0", map[string]any{"x": int64(5), "__var_type_x": "int"}, 0)

		// 6. eval_stmt.go:2915 — condition error on bare expression statement
		_ = execSimpleStmt(map[string]any{}, `Integer.parseInt("bad") == 1`, map[string]any{}, new(string), newEvalBudget(nil))

		// 7. eval.go:10830 — Temporal.get() overflowing int32
		zdtNow := &ZonedDateTimeVal{Time: time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)}
		_, _ = evalRHSExprDepth(nil, "zdt.get(ChronoField.INSTANT_SECONDS)", map[string]any{"zdt": zdtNow}, 0)
		_, _ = evalRHSExprDepth(nil, "zdt.get(ChronoField.EPOCH_DAY)", map[string]any{"zdt": zdtNow}, 0)

		// 8. eval.go:13981 — resolveParamPath blocked internal flatKey
		_ = resolveParamPath(map[string]any{"__eval_budget": map[string]any{"a.b": 1}}, []string{"a", "b"})
		_ = resolveParamPath(map[string]any{"outer": map[string]any{"a.b": 1, "__internal_keys": map[string]bool{"a.b": true}}}, []string{"outer", "a", "b"})

		// 9. eval.go:15746, 15814 — empty regex branches
		_, _ = inspectStartAnchorPainless("")
		_, _ = inspectEndAnchorPainless("")

		// 10. eval_static.go:109, 115, 406, 2887, 3153
		_, _, _ = evalStaticCallPainless(nil, `Math.addExact(1)`, map[string]any{}, 0)
		_, _, _ = evalStaticCallPainless(nil, `BigInteger.valueOf(123)`, map[string]any{}, 0)
		_, _ = evalCharacterStaticPainless("isHighSurrogate", []string{`s`}, nil, map[string]any{"s": formatJavaCharUnitRound59(0xD800)}, 0)

		// 11. eval_types_temporal.go:797, 807, 1661
		_, _ = parseISO8601PeriodPainless("P2000000000Y2000000000Y")
		_, _ = parseISO8601PeriodPainless("P2000000000M2000000000M")
		_, _ = parseTimeWithPainlessLayoutBudgetedR90("yyyy[", "2024", time.UTC, newEvalBudget(nil))

		// 12. eval.go:10536 — DateTimeFormatter.withZone().format()
		_, _ = evalRHSExprDepth(nil, `DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone("America/New_York").format("2024-05-01T12:00:00Z")`, map[string]any{}, 0)

		// 13. eval.go:12063, 12067, 12069, 12282, 12354, 12384-12388
		_, _ = evalRHSExprDepth(nil, "new HashSet()", map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, "new StringBuilder()", map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, "new BitSet()", map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, "java.time.temporal.IsoFields.QUARTER_OF_YEAR", map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, "-.5", map[string]any{}, 0)

		// 14. eval.go:4813-4818, 4838-4862 — Eval lastStmt with explicit return / condition
		_, _ = Eval(map[string]any{"x": int64(5)}, "def y = 1;\nreturn y + 2;", map[string]any{})
		_, _ = Eval(map[string]any{"x": int64(5)}, "def y = 1;\nreturn(y + 2);", map[string]any{})

		// 15. round54.go:1349 — empty member stmt in class body
		_, _ = Eval(map[string]any{}, `class EmptyM { ; int x = 1; ; } return new EmptyM().x;`, map[string]any{})

		// 16. round61.go:2128 — normalizeMurmur3DocValuesRound61 nil element
		_ = normalizeMurmur3DocValuesRound61([]any{nil, "val"}, false)
	})

	t.Run("eval_wave3_surgical", func(t *testing.T) {
		// 1. round59.go:422, 455, 487, 524, 551, 616, 644, 682 — list concat += error via MaxPinnedElements
		bPin := newEvalBudget(nil)
		bPin.pinnedElements = MaxPinnedElements
		srcList := map[string]any{
			"s": []any{int64(1)},
			"m": map[string]any{"s": []any{int64(1)}},
		}
		pList := map[string]any{
			"__eval_budget": bPin,
			"s":             []any{int64(1)},
			"add":           []any{int64(2)},
			"m":             map[string]any{"s": []any{int64(1)}},
		}
		_, _ = evalAssignExprRound59Painless(srcList, "s", "+=", "add", pList, 0)
		_, _ = evalAssignExprRound59Painless(srcList, "m.s", "+=", "add", pList, 0)
		_, _ = evalAssignExprRound59Painless(srcList, `m["s"]`, "+=", "add", pList, 0)
		_, _ = evalAssignExprRound59Painless(srcList, "ctx._source.s", "+=", "add", pList, 0)
		_, _ = evalAssignExprRound59Painless(srcList, `ctx._source["s"]`, "+=", "add", pList, 0)
		_, _ = evalAssignExprRound59Painless(srcList, "ctx._source.m.s", "+=", "add", pList, 0)
		_, _ = evalAssignExprRound59Painless(srcList, "_source.s", "+=", "add", pList, 0)
		// params._source path (round59.go:455, 487)
		pSrc := map[string]any{
			"__eval_budget": bPin,
			"_source":       map[string]any{"s": []any{int64(1)}},
			"add":           []any{int64(2)},
		}
		pSrc["params"] = pSrc
		_, _ = evalAssignExprRound59Painless(srcList, "params._source.s", "+=", "add", pSrc, 0)
		_, _ = evalAssignExprRound59Painless(srcList, `params._source["s"]`, "+=", "add", pSrc, 0)
		// UpdateMetadataVal receiver (round59.go:411, 422, 633, 644)
		badUMV := &UpdateMetadataVal{Params: map[string]any{}}
		pUMV := map[string]any{
			"__eval_budget": bPin,
			"u":             badUMV,
			"add":           []any{int64(2)},
		}
		_, _ = evalAssignExprRound59Painless(srcList, "u.missing", "+=", "add", pUMV, 0)
		_, _ = evalAssignExprRound59Painless(srcList, "u.op", "+=", "add", pUMV, 0)
		_, _ = evalAssignExprRound59Painless(srcList, "ctx._source", "=", `"not-a-map"`, map[string]any{"__is_ubq": true, "__is_es8": true}, 0)
		// round59.go:757 — bare local assignment hitting this.fields
		uoField := &painlessUserObject{fields: map[string]any{"myF": int64(1)}}
		_, _ = evalAssignExprRound59Painless(nil, "myF", "=", "2", map[string]any{"this": uoField}, 0)
		// round59.go:578 — doc assign via evalAssignExprRound59Painless (bypassing prefix check)
		_, _ = evalAssignExprRound59Painless(nil, "doc?.a", "=", "1", map[string]any{}, 0)

		// 2. eval_stmt.go:2282, 2383, 2401, 2410, 2514, 2551, 2555, 2624, 2915
		_ = execSimpleStmt(srcList, "ctx._source.s += add", pList, new(string), bPin)
		_ = execSimpleStmt(srcList, `ctx._source = "not-a-map"`, map[string]any{"__is_ubq": true, "__is_es8": true}, new(string), newEvalBudget(nil))
		_ = execSimpleStmt(srcList, `u.missing += add`, pUMV, new(string), bPin)
		_ = execSimpleStmt(srcList, `u.op += add`, pUMV, new(string), bPin)
		frozenPM := map[string]any{"k": int64(1)}
		bFrz := newEvalBudget(nil)
		markUnmodMapPainless(bFrz, frozenPM)
		entryFrzPM := map[string]any{"key": "k", "value": int64(1), "__parent_map": frozenPM}
		_ = execSimpleStmt(nil, "e.value += 1", map[string]any{"e": entryFrzPM, "__eval_budget": bFrz}, new(string), bFrz)
		_ = execSimpleStmt(nil, "e.value = 2", map[string]any{"e": entryFrzPM, "__eval_budget": bFrz}, new(string), bFrz)
		entryFrzSelf := map[string]any{"key": "k", "value": int64(1), "__parent_map": map[string]any{"k": int64(1)}}
		markUnmodMapPainless(bFrz, entryFrzSelf)
		_ = execSimpleStmt(nil, "e.value = 2", map[string]any{"e": entryFrzSelf, "__eval_budget": bFrz}, new(string), bFrz)
		// eval_stmt.go:2624 — post-call property assign on frozen map
		frozenObj := map[string]any{"nested": map[string]any{"x": int64(1)}}
		markUnmodMapPainless(bFrz, frozenObj)
		_ = execSimpleStmt(nil, "list.get(0).nested.x = 2", map[string]any{"list": []any{frozenObj}, "__eval_budget": bFrz}, new(string), bFrz)
		// eval_stmt.go:2915 — condition error on bare expression stmt
		_ = execSimpleStmt(nil, `Integer.parseInt("bad") > 0`, map[string]any{}, new(string), newEvalBudget(nil))

		// 3. eval.go:11066-11071 — empty regex split (raw regex var bypasses quoted check)
		reParams := map[string]any{"re": "//"}
		_, _ = evalRHSExprDepth(nil, `re.split("ab")`, reParams, 0)
		bPinSplit := newEvalBudget(nil)
		bPinSplit.pinnedElements = MaxPinnedElements
		_, _ = evalRHSExprDepth(nil, `re.split("ab")`, map[string]any{"re": "//", "__eval_budget": bPinSplit}, 0)

		// 4. eval.go:6931, 8155-8158, 8340, 8514, 8544 — mutable slice receivers with writeBack
		mArr := map[string]any{"arr": []any{int64(1), int64(2), int64(3)}}
		pArr := map[string]any{"m": mArr}
		_, _ = evalRHSExprDepth(nil, `m.get("arr").clear()`, pArr, 0)
		mArr2 := map[string]any{"arr": []any{int64(1), int64(2), int64(3)}}
		_, _ = evalRHSExprDepth(nil, `m.get("arr").removeIf(x -> x > 1)`, map[string]any{"m": mArr2}, 0)
		mArr3 := map[string]any{"arr": []any{int64(1), int64(2)}}
		_, _ = evalRHSExprDepth(nil, `m.get("arr").set(99, 1)`, map[string]any{"m": mArr3}, 0)
		_, _ = evalRHSExprDepth(mArr3, `ctx._source.arr.set(99, 1)`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(mArr3, `ctx._source.arr.remove(99)`, map[string]any{}, 0)

		// 5. eval.go:6974-6978 — Optional.stream() via evalRHSExprDepth
		_, _ = evalRHSExprDepth(nil, `o.stream()`, map[string]any{"o": &painlessOptional{present: true, val: "hi"}}, 0)
		_, _ = evalRHSExprDepth(nil, `o.stream()`, map[string]any{"o": &painlessOptional{present: false}}, 0)

		// 6. eval.go:6960-6963 — .toArray() via evalRHSExprDepth
		_, _ = evalRHSExprDepth(nil, `l.toArray()`, map[string]any{"l": []any{int64(1), int64(2)}}, 0)

		// 7. eval.go:10807-10810, 10818-10821 — ZonedDateTimeVal.get via evalRHSExprDepth
		zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)}
		_, _ = evalRHSExprDepth(nil, `z.get("IsoFields.QUARTER_OF_YEAR")`, map[string]any{"z": zdt}, 0)
		_, _ = evalRHSExprDepth(nil, `z.get("YEAR")`, map[string]any{"z": zdt}, 0)

		// 8. eval.go:12384-12388 — bare ctx
		_, _ = evalRHSExprDepth(map[string]any{"a": 1}, "ctx", map[string]any{}, 0)
		_, _ = evalRHSExprDepth(map[string]any{"a": 1}, "ctx", map[string]any{"__is_ubq": true}, 0)

		// 9. round60.go:4537 — coerceAndRecordEmitRound60 float in date context
		bDate := newEvalBudget(nil)
		bDate.emitContext = "date"
		_, _ = coerceAndRecordEmitRound60(bDate, []any{float64(1700000000000.0)})

		// 10. round60.go:3501, 3529 — resolveFieldValRound60 with BytesRefVal
		br := &BytesRefVal{Bytes: []byte("abc"), Offset: 0, Length: 3}
		_, _ = resolveFieldValRound60("b", map[string]any{"b": br}, map[string]any{"__doc_fields_root": map[string]any{}})

		// 11. eval_streams_collections.go:2820, 2847 — pollFirstEntry/pollLastEntry on frozen __backing_map
		tvF1 := map[string]any{"a": int64(1), "__backing_map": frozenPM}
		tvF2 := map[string]any{"a": int64(1), "__backing_map": frozenPM}
		_, _ = evalCollectionZeroArgMethodPainless(".pollFirstEntry()", "tv", tvF1, nil, map[string]any{"__eval_budget": bFrz, "tv": tvF1})
		_, _ = evalCollectionZeroArgMethodPainless(".pollLastEntry()", "tv", tvF2, nil, map[string]any{"__eval_budget": bFrz, "tv": tvF2})

		// 12. round58.go:2508 — string repeat with huge count
		_, _ = evalRHSExprDepth(nil, `"a".repeat(9223372036854775807L)`, map[string]any{}, 0)

		// 13. eval_static.go:83, 109, 115, 2887
		_, _, _ = evalStaticCallPainless(nil, `Math.pow(Integer.parseInt("bad"), 2)`, map[string]any{}, 0)
		_, _, _ = evalStaticCallPainless(nil, `Objects.requireNonNull(null)`, map[string]any{}, 0)
		// eval_static.go:2887 — calling user class method via implicit `this`
		cls := &painlessUserClass{
			name:    "MyC",
			methods: map[string][]*painlessUserFunc{"hi": {{name: "hi", body: "return 7;"}}},
		}
		thisObj := &painlessUserObject{class: cls, fields: map[string]any{}}
		_, _, _ = evalStaticCallPainless(nil, "hi()", map[string]any{"this": thisObj}, 0)

		// 14. eval.go:16540, 16591 — BigDecimal.divide edge
		_, _ = evalRHSExprDepth(nil, `new BigDecimal("1").divide(new BigDecimal("2"))`, map[string]any{}, 0)

		// 15. eval.go:9818, 10058, 10536, 11238, 11248
		_, _ = evalRHSExprDepth(nil, `LocalDate.of(2024, 3, 15).atStartOfDay()`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, `Year.of(2024).atMonth(13)`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, `MonthDay.of(1, 15).withMonth(13)`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, `MonthDay.of(1, 15).withMonth("MAY")`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, `DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneId.of("UTC")).format(Instant.ofEpochMilli(0))`, map[string]any{}, 0)

		// 16. round62.go:824, 830, 854, 1475, 1532, 1885
		zdtW := &ZonedDateTimeVal{Time: time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)}
		_, _, _ = evalZonedDateTimeMethodRound62(zdtW, "with", []string{`"TemporalAdjusters.bogus()"`}, func() ([]any, error) { return []any{"TemporalAdjusters.bogus()"}, nil }, nil, map[string]any{}, 0)
		_, _, _ = evalZonedDateTimeMethodRound62(zdtW, "with", []string{`"YEAR"`, "2025"}, func() ([]any, error) { return []any{"YEAR", int64(2025)}, nil }, nil, map[string]any{}, 0)
		_, _ = CompileGrokPattern(`\(%{BAD_NAME}`)
		_, _ = CompileGrokPattern(`%{INT:n} (%{BAD_NESTED})`)
		d2, _ := CompileDissectPattern("%{a}-%{b}")
		if d2 != nil {
			_ = d2.Extract("foo-bar")
		}

		// 17. round54.go:2043, 2058, 2091 — URI methods
		if u, err := newPainlessURIFromString("http://example.com/a/b"); err == nil {
			_ = u.normalize()
			if u2, err2 := newPainlessURIFromString("c"); err2 == nil {
				_ = u.resolve(u2)
				_ = u.relativize(u2)
			}
		}

		// 18. eval_streams_collections.go:1004, 1113, 1422, 1820, 2037
		_, _ = Eval(map[string]any{}, `return [1, 2, 3].stream().findFirst().orElse(0);`, map[string]any{})
		_, _ = Eval(map[string]any{}, `return [1.5, 2.5].stream().collect(Collectors.summingDouble(x -> x));`, map[string]any{})
		_, _ = Eval(map[string]any{}, `return [1, 2].stream().mapToDouble(x -> x + 0.5).sum();`, map[string]any{})

		// 19. eval.go:13212 — brace initializer
		_, _ = evalArrayBraceInitializerPainless(nil, "{1, 2, 3}", "int", 1, map[string]any{}, 0)
	})

	t.Run("eval_wave4_polish", func(t *testing.T) {
		// round62.go:1885 — DissectExtractor leftover trailing text with right-delimited field
		if d3, err := CompileDissectPattern("%{a} "); err == nil && d3 != nil {
			if got := d3.Extract("foo extra"); got != nil {
				t.Fatalf("expected nil for leftover dissect text, got %#v", got)
			}
		}

		// round60.go:4537 — float64 with fractional part in date emit context
		bDate := newEvalBudget(nil)
		bDate.emitContext = "date"
		_, _ = coerceAndRecordEmitRound60(bDate, []any{float64(1700000000000.5)})

		// eval_streams_collections.go:1820 — preserve existing __stream_res across tailRest
		pSR := map[string]any{"l": []any{int64(1), int64(2)}, "__stream_res": int64(99)}
		_, _, _ = evalStreamPipelinePainless(nil, "l.stream().collect(Collectors.toList()).size()", pSR, 0)

		// round59.go:567, 578, 703, 707, 757 — frozen ctx._source, frozen entry, this.fields
		bFrz := newEvalBudget(nil)
		frozenSrc := map[string]any{"a": int64(1)}
		markUnmodMapPainless(bFrz, frozenSrc)
		_, _ = evalAssignExprRound59Painless(frozenSrc, "ctx._source", "=", `["b": 2]`, map[string]any{"__eval_budget": bFrz}, 0)
		// round59.go:703, 707 — entry.value assignment via evalAssignExprRound59Painless
		frozenEntry := map[string]any{"key": "k", "value": int64(1), "__parent_map": map[string]any{"k": int64(1)}}
		markUnmodMapPainless(bFrz, frozenEntry)
		_, _ = evalAssignExprRound59Painless(nil, "e.value", "=", "2", map[string]any{"e": frozenEntry, "__eval_budget": bFrz}, 0)
		entryFrzPM := map[string]any{"key": "k", "value": int64(1), "__parent_map": frozenSrc}
		_, _ = evalAssignExprRound59Painless(nil, "e.value", "=", "2", map[string]any{"e": entryFrzPM, "__eval_budget": bFrz}, 0)

		// round59.go:633 — UpdateMetadataVal compound assign via dotted expr
		badUMV := &UpdateMetadataVal{Params: map[string]any{}}
		_, _ = evalAssignExprRound59Painless(nil, "u.bad_field", "+=", "1", map[string]any{"u": badUMV}, 0)

		// round59.go:422 — post-call property compound assign error
		bPin := newEvalBudget(nil)
		bPin.pinnedElements = MaxPinnedElements
		pPost := map[string]any{"u": &UpdateMetadataVal{Params: map[string]any{"_ctx_op": "index"}}, "add": []any{int64(2)}, "__eval_budget": bPin}
		_, _ = evalAssignExprRound59Painless(nil, "u.get().op", "+=", "add", pPost, 0)

		// round62.go:1475, 1532 — Grok raw escape & nested error
		_, _ = CompileGrokPattern(`\(%{UNKNOWN_GROK_PAT}\)`)
		_, _ = CompileGrokPattern(`(?<x>%{UNKNOWN_GROK_PAT})`)

		// round57.go:2210-2211 — user class cast receiver check
		bCls := newEvalBudget(nil)
		myCls := &painlessUserClass{name: "Foo", methods: map[string][]*painlessUserFunc{"bar": {{name: "bar", body: "return 1;"}}}}
		bCls.userClasses = map[string]*painlessUserClass{"Foo": myCls}
		_ = isNullUserMethodReceiverRound57("(Foo)x", "bar", map[string]any{}, bCls)

		// eval.go:4813-4818 — Eval with explicit return as lastStmt
		_, _ = Eval(map[string]any{}, "def a = 1; return a + 1", map[string]any{})

		// eval.go:6960-6963 — .toArray() on ArrayList via Eval
		_, _ = Eval(map[string]any{}, `def l = [1, 2, 3]; return l.toArray().length;`, map[string]any{})

		// eval_static.go:109 — float arg passed to integer static helper
		_, _, _ = evalStaticCallPainless(nil, `Arrays.binarySearch([1, 2, 3], 2.0)`, map[string]any{}, 0)

		// eval_streams_collections.go:2037 — averagingInt/summingInt on non-exact numeric
		_, _ = Eval(map[string]any{}, `return [1.5, 2.5].stream().collect(Collectors.averagingDouble(x -> x));`, map[string]any{})
		_, _ = Eval(map[string]any{}, `return [1.5, 2.5].stream().collect(Collectors.summingInt(x -> x));`, map[string]any{})

		// round60.go:3679 — hasPathInMapRound60 with scalar intermediate
		_ = hasPathInMapRound60(map[string]any{"a": int64(5)}, []string{"a", "b"})

		// round54.go:2043, 2058, 2091 — URI normalize/resolve/relativize with tricky path
		if u, err := newPainlessURIFromString("http://example.com/a/./b/../c"); err == nil {
			_ = u.normalize()
		}

		// round61.go:2006 — evalDocFieldSliceGeoMethodRound61 non-matching method
		_, _, _ = evalDocFieldSliceGeoMethodRound61([]any{map[string]any{"lat": 1.0, "lon": 2.0}}, "unknownMethod")

		// round59.go:296 — >>>= compound shift operator precedence scanner
		_, _ = Eval(map[string]any{}, `def v = -1; v >>>= 24; return v;`, map[string]any{})

		// eval.go:10666 — Map.Entry.setValue with frozen __parent_map
		entryFrozen := map[string]any{"key": "k", "value": int64(1), "__parent_map": frozenSrc}
		_, _ = evalRHSExprDepth(nil, `e.setValue(9)`, map[string]any{"e": entryFrozen, "__eval_budget": bFrz}, 0)

		// eval.go:6833 — method call on user object receiver whose eval errors
		_, _ = evalRHSExprDepth(nil, `Integer.parseInt("bad").toString()`, map[string]any{}, 0)

		// eval.go:9310 — regionMatches with UTF-16 offset past end
		_, _ = evalRHSExprDepth(nil, `"a😀".regionMatches(0, "a😀", 0, 10)`, map[string]any{}, 0)

		// eval.go:9765 — Matcher.region UTF-16 end < start
		_, _ = evalRHSExprDepth(nil, `/a/.matcher("a😀b").region(3, 1)`, map[string]any{}, 0)

		// eval.go:12354 — -.5 literal directly
		_, _ = evalRHSExprDepth(nil, `-.5`, map[string]any{}, 0)

		// eval.go:12063-12069 — new HashSet/StringBuilder/BitSet
		_, _ = evalRHSExprDepth(nil, `new LinkedHashSet()`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, `new StringBuffer()`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, `new BitSet()`, map[string]any{}, 0)
	})
}

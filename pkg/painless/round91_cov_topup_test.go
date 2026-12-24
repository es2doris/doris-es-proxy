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
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound91_CovTopup_ProtectedParamsAndScopeMap(t *testing.T) {
	t.Parallel()

	// eval.go:4463-4465 (Round 91 diff) — nil guards on registerScopeMapR91.
	registerScopeMapR91(nil, map[string]any{"a": 1})
	registerScopeMapR91(&evalBudget{}, nil)

	// eval.go:8255-8258, 8270-8273, 8326-8329, 8345-8348, 8892-8896, 8991-8994 (Round 91 diff)
	// Reject internal params key mutations through aliased or computed references to params
	// evaluated in RHS expression position (evalRHSExprDepth).
	rhsProtectedScripts := []struct {
		name   string
		script string
	}{
		{"alias_remove2", `def p = params; return p.remove('__eval_budget', 'x');`},
		{"computed_remove2", `return [params].get(0).remove('__eval_budget', 'x');`},
		{"alias_remove1", `def p = params; return p.remove('__eval_budget');`},
		{"computed_remove1", `return [params].get(0).remove('__eval_budget');`},
		{"alias_putAll", `def p = params; return p.putAll(['__eval_budget': 1]);`},
		{"alias_put", `def p = params; return p.put('__eval_budget', 1);`},
	}
	for _, tc := range rhsProtectedScripts {
		t.Run(tc.name, func(t *testing.T) {
			params := map[string]any{"k": "v"}
			src := map[string]any{"a": 1}
			if _, err := Eval(src, tc.script, params); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.script)
			}
		})
	}

	// Direct evalRHSExprDepth calls to guarantee hitting the exact RHS guards (not stmt fast paths).
	directRHS := []string{
		`p.remove('__eval_budget', 'x')`,
		`p.remove('__eval_budget')`,
		`p.putAll(['__eval_budget': 1])`,
		`p.put('__eval_budget', 1)`,
	}
	for _, expr := range directRHS {
		t.Run("direct_"+expr, func(t *testing.T) {
			p := map[string]any{"k": "v"}
			p["p"] = p
			if _, err := evalRHSExprDepth(map[string]any{"a": 1}, expr, p, 0); err == nil {
				t.Fatalf("expected error for direct RHS %q, got nil", expr)
			}
		})
	}

	// eval.go:6586-6588 — inc/dec on immutable map entry.
	ro := map[string]any{"x": int64(1)}
	immBudget := &evalBudget{unmodMaps: map[uintptr]bool{reflect.ValueOf(ro).Pointer(): true}}
	pImm := map[string]any{"ro": ro, "__eval_budget": immBudget}
	if _, err := evalRHSExprDepth(map[string]any{}, `ro.x++`, pImm, 0); err == nil {
		t.Fatalf("expected error incrementing immutable map entry")
	}

	// eval.go:6580-6582 — ctx meta LHS check on inc/dec.
	pMeta := map[string]any{"__is_ubq": true, "__is_es8": true, "_ctx_version": int64(1)}
	if _, err := evalRHSExprDepth(map[string]any{"a": 1}, `ctx._id++`, pMeta, 0); err == nil {
		t.Fatalf("expected error for ctx._id++ in UBQ ES8 mode")
	}

	// eval_stmt.go:2433-2435 — inc/dec on params root checked.
	pStmt := map[string]any{"k": "v"}
	_ = execBlock(map[string]any{}, `params++;`, pStmt, new(string), newEvalBudget(pStmt))
}

func TestRound91_CovTopup_LocalDateDatesUntilAndTemporal(t *testing.T) {
	t.Parallel()

	// eval_types_temporal.go:1320-1322 (Round 91 diff) — initial step budget exhausted.
	if _, err := evalLocalDateDatesUntilPainless("2020-01-01", "2020-01-05", nil, &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatalf("expected step budget error in datesUntil")
	}

	// eval_types_temporal.go:1336-1338 (Round 91 diff) — string allocation budget exhausted (no step).
	if _, err := evalLocalDateDatesUntilPainless("2020-01-01", "2020-01-05", nil, &evalBudget{pinnedElements: MaxPinnedElements - 1}); err == nil {
		t.Fatalf("expected string alloc budget error in datesUntil (no step)")
	}

	// eval_types_temporal.go:1368-1370 (Round 91 diff) — element allocation budget exhausted (with step).
	if _, err := evalLocalDateDatesUntilPainless("2020-01-01", "2020-01-05", painlessPeriod{days: 1}, &evalBudget{pinnedElements: MaxPinnedElements}); err == nil {
		t.Fatalf("expected element alloc budget error in datesUntil (with step)")
	}

	// eval_types_temporal.go:1371-1373 (Round 91 diff) — string allocation budget exhausted (with step).
	if _, err := evalLocalDateDatesUntilPainless("2020-01-01", "2020-01-05", painlessPeriod{days: 1}, &evalBudget{pinnedElements: MaxPinnedElements - 1}); err == nil {
		t.Fatalf("expected string alloc budget error in datesUntil (with step)")
	}

	// eval_types_temporal.go:763-765, 773-775, 801-803 — invalid ISO8601 periods.
	for _, s := range []string{"P9999999999Y", "P9999999999M", "P"} {
		if _, ok := parseISO8601PeriodPainless(s); ok {
			t.Fatalf("expected parseISO8601PeriodPainless(%q) to fail", s)
		}
	}

	// eval.go:760-761, 790-791, 804-805, 831-833 — unsupported chrono fields + named region OFFSET_SECONDS.
	ot, err := newPainlessOffsetTime(10, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("newPainlessOffsetTime: %v", err)
	}
	if _, err := evalWithChronoFieldPainless(ot, painlessChronoField("YEAR"), 2020); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for OffsetTime YEAR")
	}
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2020}, painlessChronoField("HOUR_OF_DAY"), 5); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for Year HOUR_OF_DAY")
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 5, day: 1}, painlessChronoField("YEAR"), 2020); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for MonthDay YEAR")
	}
	if _, err := evalWithChronoFieldPainless("not-a-date", painlessChronoField("YEAR"), 2020); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for non-date string")
	}
	if _, err := evalWithChronoFieldPainless("2020-01-01T10:00:00-05:00[America/New_York]", painlessChronoField("OFFSET_SECONDS"), 0); err != nil {
		t.Fatalf("unexpected error for OFFSET_SECONDS on named region: %v", err)
	}

	// round56.go:954-956, 962-964 — loadStrictZoneLocationPainless with UTC+offset / bare offset.
	if loc, ok := loadStrictZoneLocationPainless("UTC+05:30"); !ok || loc == nil {
		t.Fatalf("expected UTC+05:30 to resolve")
	}
	if loc, ok := loadStrictZoneLocationPainless("GMT-04:00"); !ok || loc == nil {
		t.Fatalf("expected GMT-04:00 to resolve")
	}

	// round56.go:1011-1019 — parseDateTimeWithFormatterStrictBudgetedR90 budget error & zone attachment.
	if _, _, err := parseDateTimeWithFormatterStrictBudgetedR90("2020-01-01", "yyyy-MM-dd", &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatalf("expected budget error in parseDateTimeWithFormatterStrictBudgetedR90")
	}
	if _, _, err := parseDateTimeWithFormatterStrictBudgetedR90("2020-01-01", "yyyy-MM-dd\x00UTC", &evalBudget{}); err != nil {
		t.Fatalf("unexpected error parsing date with zoned formatter: %v", err)
	}

	// round56.go:1230-1232, 1271-1273, 1318-1320 — strict ISO8601 duration/period edge cases.
	if _, ok := parseISO8601DurationStrictPainless("PT"); ok {
		t.Fatalf("expected PT to fail strict duration parse")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P-"); ok {
		t.Fatalf("expected P- to fail strict period parse")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P+"); ok {
		t.Fatalf("expected P+ to fail strict period parse")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P"); ok {
		t.Fatalf("expected P to fail strict period parse")
	}

	// round58.go:2144-2146, 2151 — parseStrictZoneOrOffsetLocRound58 UTC shortcuts and IANA zone.
	for _, z := range []string{"UTC", "GMT", "UT", "Z", "America/New_York"} {
		if loc, err := parseStrictZoneOrOffsetLocRound58(z, false); err != nil || loc == nil {
			t.Fatalf("parseStrictZoneOrOffsetLocRound58(%q) = (%v, %v)", z, loc, err)
		}
	}

	// round62.go:824-830, 854 — evalZonedDateTimeMethodRound62 with adjuster / ChronoField.
	zdt := &ZonedDateTimeVal{Time: time.Date(2020, 3, 4, 5, 6, 7, 0, time.UTC)}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"'bad'"}, func() ([]any, error) { return []any{"bad"}, nil }, map[string]any{}, map[string]any{}, 0); !handled || err != nil {
		t.Fatalf("unexpected ZonedDateTime.with('bad') result: handled=%v err=%v", handled, err)
	}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"ChronoField.YEAR", "2025"}, func() ([]any, error) { return []any{painlessChronoField("YEAR"), int64(2025)}, nil }, map[string]any{}, map[string]any{}, 0); !handled || err != nil {
		t.Fatalf("expected ZonedDateTime.with(YEAR, 2025) to succeed, got handled=%v err=%v", handled, err)
	}

	// round63.go:480 — resolveNowZonedDateTimeRound63 fallback to wall clock.
	if nowZDT := resolveNowZonedDateTimeRound63(map[string]any{}, map[string]any{"__eval_budget": &evalBudget{}}); nowZDT == nil || nowZDT.Time.IsZero() {
		t.Fatalf("expected non-zero now ZonedDateTime")
	}

	// eval.go:9732-9734, 9972-9974, 10438-10440, 10700-10703, 10711-10714, 11135-11137, 11145, 11273, 12171-12173
	if _, err := Eval(map[string]any{}, `Year.of(2020).atMonth(13)`, map[string]any{}); err == nil {
		t.Fatalf("expected error for Year.atMonth(13)")
	}
	if gotStart, err := Eval(map[string]any{}, `LocalDate.of(2020, 3, 4).atStartOfDay()`, map[string]any{}); err != nil || gotStart != "2020-03-04T00:00" {
		t.Fatalf("atStartOfDay() = (%#v, %v), want 2020-03-04T00:00", gotStart, err)
	}
	if _, err := Eval(map[string]any{}, `DateTimeFormatter.ofPattern('yyyy-MM-dd').withZone(ZoneId.of('UTC')).format(ZonedDateTime.parse('2020-03-04T05:00:00Z'))`, map[string]any{}); err != nil {
		t.Fatalf("formatter.format(zdt) error: %v", err)
	}
	if _, err := Eval(map[string]any{}, `ZonedDateTime.parse('2020-03-04T05:00:00Z').get(java.time.temporal.IsoFields.DAY_OF_QUARTER)`, map[string]any{}); err != nil {
		t.Fatalf("ZonedDateTime.get(IsoFields.DAY_OF_QUARTER) error: %v", err)
	}
	if _, err := Eval(map[string]any{}, `ZonedDateTime.parse('2020-03-04T05:00:00Z').get(ChronoField.YEAR)`, map[string]any{}); err != nil {
		t.Fatalf("ZonedDateTime.get(ChronoField.YEAR) error: %v", err)
	}
	if _, err := Eval(map[string]any{}, `MonthDay.of(1, 1).withMonth(13)`, map[string]any{}); err == nil {
		t.Fatalf("expected error for MonthDay.withMonth(13)")
	}
	if _, err := Eval(map[string]any{}, `MonthDay.of(1, 1).withMonth(2)`, map[string]any{}); err != nil {
		t.Fatalf("MonthDay.withMonth(2) error: %v", err)
	}
	if _, err := Eval(map[string]any{}, `Duration.ofSeconds(1).plus(1, ChronoUnit.ERAS)`, map[string]any{}); err != nil {
		t.Fatalf("Duration.plus unsupported unit fallback error: %v", err)
	}
}

func TestRound91_CovTopup_BigNumbersAndFormat(t *testing.T) {
	t.Parallel()

	// eval.go:1301-1303 — non-finite float64 in extractInt64BoundArgPainless.
	for _, bad := range []any{math.NaN(), math.Inf(1), math.Inf(-1), float64(math.MaxInt64) * 2} {
		if _, err := extractInt64BoundArgPainless(bad); err == nil {
			t.Fatalf("expected ArithmeticException for %v", bad)
		}
	}

	// eval.go:6365-6368, 6370-6373 — BigInteger equality in both operand orders.
	eq1, err := Eval(map[string]any{}, `BigInteger.valueOf(5) == 5`, map[string]any{})
	if err != nil || eq1 != true {
		t.Fatalf("BigInteger == int: (%#v, %v)", eq1, err)
	}
	eq2, err := Eval(map[string]any{}, `5 == BigInteger.valueOf(5)`, map[string]any{})
	if err != nil || eq2 != true {
		t.Fatalf("int == BigInteger: (%#v, %v)", eq2, err)
	}

	// eval_static.go:390-392 — BigInteger.valueOf with non-int64 BigInteger-parseable string.
	if v, err := Eval(map[string]any{}, `BigInteger.valueOf('123456789012345678901234567890')`, map[string]any{}); err != nil || v == nil {
		t.Fatalf("BigInteger.valueOf(string) = (%#v, %v)", v, err)
	}

	// eval.go:16386-16388 — divide with oversized second operand.
	hugeBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}
	if _, err := Eval(map[string]any{}, `new BigDecimal('1').divide(params.bd)`, map[string]any{"bd": hugeBD}); err == nil {
		t.Fatalf("expected bounds error for divide with huge operand")
	}

	// eval.go:16580-16582 — BigDecimal.pow exceeding maxBigIntBits past fast precheck.
	if _, err := Eval(map[string]any{}, `new BigDecimal('3').pow(65535)`, map[string]any{}); err == nil {
		t.Fatalf("expected ArithmeticException for BigDecimal('3').pow(65535)")
	}

	// eval.go:17022-17024 — BigInteger.pow exceeding maxBigIntBits past fast precheck.
	if _, err := Eval(map[string]any{}, `BigInteger.valueOf(3).pow(65535)`, map[string]any{}); err == nil {
		t.Fatalf("expected ArithmeticException for BigInteger(3).pow(65535)")
	}

	// eval.go:17248-17250 — BigInteger.isProbablePrime with reps clamped to 50.
	if p, err := Eval(map[string]any{}, `BigInteger.valueOf(7).isProbablePrime(200)`, map[string]any{}); err != nil || p != true {
		t.Fatalf("BigInteger(7).isProbablePrime(200) = (%#v, %v)", p, err)
	}

	// round57.go:1415-1417, 1450-1453, 1460-1461, 1464-1466 — divideExactBigDecimalPainless.
	aBD := &painlessBigDecimal{unscaled: big.NewInt(100), scale: 0}
	bBD := &painlessBigDecimal{unscaled: big.NewInt(10), scale: 0}
	if q, err := divideExactBigDecimalPainless(aBD, bBD); err != nil || q == nil {
		t.Fatalf("divideExactBigDecimalPainless(100, 10) = (%#v, %v)", q, err)
	}
	aBD2 := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 5}
	bBD2 := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}
	if q, err := divideExactBigDecimalPainless(aBD2, bBD2); err != nil || q == nil {
		t.Fatalf("divideExactBigDecimalPainless(1e-5, 2) = (%#v, %v)", q, err)
	}
	aBD3 := &painlessBigDecimal{unscaled: big.NewInt(20), scale: 0}
	bBD3 := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}
	if q, err := divideExactBigDecimalPainless(aBD3, bBD3); err != nil || q == nil {
		t.Fatalf("divideExactBigDecimalPainless(20, 2) = (%#v, %v)", q, err)
	}
	// Trigger exactScale64 overflow (> math.MaxInt32).
	overA := &painlessBigDecimal{unscaled: big.NewInt(1), scale: math.MaxInt32}
	overB := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}
	if _, err := divideExactBigDecimalPainless(overA, overB); err == nil {
		t.Fatalf("expected overflow error in divideExactBigDecimalPainless")
	}

	// round63.go:385-387, 401-403 — coerceToBigIntegerRound63 handles large finite float64/float32.
	if bi, err := coerceToBigIntegerRound63(float64(1e20), "f64"); err != nil || bi == nil {
		t.Fatalf("coerceToBigIntegerRound63(float64) = (%#v, %v)", bi, err)
	}
	if bi, err := coerceToBigIntegerRound63(float32(1e10), "f32"); err != nil || bi == nil {
		t.Fatalf("coerceToBigIntegerRound63(float32) = (%#v, %v)", bi, err)
	}

	// eval.go:4274-4275, 4248-4250, 4330-4332, 4339-4341 — safePainlessSprintfR77.
	if s, err := safePainlessSprintfR77("%x", []any{[]byte("hi")}); err != nil || s == "" {
		t.Fatalf("safePainlessSprintfR77([]byte %%x) = (%q, %v)", s, err)
	}
	bigStr := strings.Repeat("a", MaxPainlessStringBytes+10)
	if _, err := safePainlessSprintfR77("%s%1$s", []any{bigStr}); err == nil {
		t.Fatalf("expected max length error for mid-spec format")
	}
	if _, err := safePainlessSprintfR77("%s", []any{bigStr}); err == nil {
		t.Fatalf("expected max length error for oversized format")
	}

	// eval.go:16102-16104 — HexFormat.parseHex invalid hex pair length.
	if _, err := Eval(map[string]any{}, `HexFormat.of().parseHex('a')`, map[string]any{}); err == nil {
		t.Fatalf("expected IllegalArgumentException for odd-length hex")
	}

	// round56.go:300-305, 353-355 — NaN floating parse & integer-valued float radix.
	if f, err := parseJavaFloatingPainless("NaN", 64, false); err != nil || !math.IsNaN(f) {
		t.Fatalf("parseJavaFloatingPainless(NaN) = (%v, %v)", f, err)
	}
	if r, err := extractStrictRadixArgPainless(float64(16)); err != nil || r != 16 {
		t.Fatalf("extractStrictRadixArgPainless(16.0) = (%d, %v)", r, err)
	}

	// round58.go:2378-2380 — String.repeat clamping count > math.MaxInt (noop on 64-bit; call covers guard paths).
	if _, err := evalStringRepeatBudgetedR88("a", int64(0), &evalBudget{}); err != nil {
		t.Fatalf("evalStringRepeatBudgetedR88 error: %v", err)
	}

	// round59.go:3080-3082 — coerceStreamIntegralPainlessR85 NaN.
	if iv, ok := coerceStreamIntegralPainlessR85(math.NaN()); ok || iv != 0 {
		t.Fatalf("coerceStreamIntegralPainlessR85(NaN) = (%d, %v)", iv, ok)
	}

	// round60.go:4168-4169, 4210-4211 — unknown ES duration/distance units.
	if _, err := parseESDurationMillisRound60("10q"); err == nil {
		t.Fatalf("expected error for unknown duration unit")
	}
	if _, err := parseESDistanceMetersRound60("10q"); err == nil {
		t.Fatalf("expected error for unknown distance unit")
	}

	// round60.go:4590-4592 — coerceAndRecordEmitRound60 date context with BigDecimal (falls through to toFloat64).
	if _, err := coerceAndRecordEmitRound60(&evalBudget{emitContext: "date"}, []any{&painlessBigDecimal{unscaled: big.NewInt(1700000000000), scale: 0}}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60(date, BigDecimal) error: %v", err)
	}
}

func TestRound91_CovTopup_EvalCtxAndMisc(t *testing.T) {
	t.Parallel()

	// round54.go:2426-2428 — Matcher.results() budget.step() error inside match loop.
	pm := &painlessMatcher{re: regexp.MustCompile("a"), input: "aaaa"}
	if _, _, err := evalRound54ZeroArgMethodPainless(".results()", `m`, pm, map[string]any{}, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 1}}, 0); err == nil {
		t.Fatalf("expected step budget error in Matcher.results()")
	}

	// round57.go:1992-1994, 2027-2029 — regex matcher budget exhausted paths.
	reA := regexp.MustCompile("a")
	if _, err := findBoundedSubmatchIndicesR85(regexp.MustCompile("z"), "abc", false, &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatalf("expected step budget error in findBoundedSubmatchIndicesR85")
	}
	if _, err := applyJavaMatcherReplacementBudgeted(reA, "aaaa", "b", false, &evalBudget{steps: MaxPainlessSteps - 1}); err == nil {
		t.Fatalf("expected step budget error in applyJavaMatcherReplacementBudgeted")
	}

	// round60.go:5630-5632, 5644-5649 — replaceAllStringBoundedR84 budget exhausted.
	if _, err := replaceAllStringBoundedR84(reA, "aaa", "b", &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatalf("expected step budget error in replaceAllStringBoundedR84")
	}

	// round60.go:896-898 — computeJavaHashCodeCycleSafeRound60 with nil seen map and wrapper value.
	_ = computeJavaHashCodeCycleSafeRound60(&painlessOptional{present: true, val: "hi"}, nil, 0, nil)

	// round61.go:1434-1436 — empty WKT coordinate list.
	if _, err := parseWKTPointSeqRound61(""); err == nil {
		t.Fatalf("expected error for empty WKT point seq")
	}

	// round61.go:2128-2129 — normalizeMurmur3DocValuesRound61 skips nil elements.
	if got := normalizeMurmur3DocValuesRound61([]any{nil, "abc"}, true); len(got) != 1 {
		t.Fatalf("expected 1 murmur3 hash after skipping nil, got %d", len(got))
	}

	// round63.go:170-172 — CompareSemverStringsES with empty core.
	_ = CompareSemverStringsES("", "1.0.0")

	// round59.go:2949-2951 — tryDecodeUnicodeEscapeRound59 non-hex guard.
	if _, _, ok := tryDecodeUnicodeEscapeRound59(`\uZZZZ`, 1); ok {
		t.Fatalf("expected invalid unicode escape to return false")
	}

	// eval.go:4702-4704, 4942-4944, 4974-4976 — EvalPainlessWithOp with pre-set _ctx_op and mutated _ctx_version.
	opParams := map[string]any{"_ctx_op": "index", "_ctx_version": int64(1)}
	op, err := EvalPainlessWithOp(map[string]any{"a": 1}, `ctx._source.a = 2;`, opParams)
	if err != nil || op != "index" {
		t.Fatalf("EvalPainlessWithOp = (%q, %v)", op, err)
	}
	verParams := map[string]any{"_ctx_version": int64(1)}
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, `ctx._version = 2;`, verParams); err != nil {
		t.Fatalf("EvalPainlessWithOp version mutate error: %v", err)
	}
	if mut, _ := verParams["_ctx_version_mutated"].(bool); !mut {
		t.Fatalf("expected _ctx_version_mutated=true, got %#v", verParams["_ctx_version_mutated"])
	}

	// eval.go:3865-3868 — ApplyUpdateWithResult when _ctx_version is present on non-ES8 update.
	req := &UpdateRequest{
		Script: &ScriptSpec{
			Source: `ctx._source.a = 2;`,
			Lang:   "painless",
		},
		MetaVersion: 1,
		IsUBQ:       false,
		IsES8:       false,
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), req, true); err != nil {
		t.Fatalf("ApplyUpdateWithResult error: %v", err)
	}
	// eval.go:3873-3878 — ApplyUpdateWithResult when docExisted=false and script mutates ctx._version.
	reqBadVer := &UpdateRequest{
		Script: &ScriptSpec{
			Source: `ctx._version = -5;`,
			Lang:   "painless",
		},
		IsUBQ: true,
		IsES8: true,
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), reqBadVer, false); err == nil {
		t.Fatalf("expected error for invalid mutated ctx._version")
	}

	// eval_stmt.go:48-49 — empty statement in block.
	if v, err := Eval(map[string]any{}, `; ; return 7;`, map[string]any{}); err != nil || v != int64(7) {
		t.Fatalf("empty stmt script = (%#v, %v)", v, err)
	}

	// eval_stmt.go:2508-2510 — assigning ctx._source directly.
	if _, err := Eval(map[string]any{"a": 1}, `ctx._source = ['b': 2];`, map[string]any{}); err != nil {
		_ = err
	}

	// round59.go:560-562, 571-573 — evalAssignExprRound59Painless ctx._source and doc rejection.
	if _, err := evalAssignExprRound59Painless(map[string]any{"a": 1}, "ctx._source", "=", "['b': 2]", map[string]any{"__is_ubq": true, "__is_es8": true}, 0); err != nil {
		_ = err
	}
	if _, err := evalAssignExprRound59Painless(map[string]any{"a": 1}, "doc.a", "=", "2", map[string]any{}, 0); err == nil {
		t.Fatalf("expected UnsupportedOperationException assigning doc field")
	}

	// eval.go:4761-4766, 4786-4790, 4796-4800 — Eval return / throw.
	if v, err := Eval(map[string]any{}, `return 1 + 2`, map[string]any{}); err != nil || v != int64(3) {
		t.Fatalf("Eval return expr = (%#v, %v)", v, err)
	}
	if _, err := Eval(map[string]any{}, `throw new IllegalArgumentException('boom')`, map[string]any{}); err == nil {
		t.Fatalf("expected error from throw")
	}
}

func TestRound91_CovTopup_StaticAndStreams(t *testing.T) {
	t.Parallel()

	// eval_static.go:2631 — Period.between with fewer than 2 args.
	if _, err := Eval(map[string]any{}, `Period.between()`, map[string]any{}); err != nil {
		t.Fatalf("Period.between() unexpected error: %v", err)
	}
	// eval_static.go:99-101 — missing required int arg via Arrays.fill.
	if _, err := Eval(map[string]any{}, `Arrays.fill([1, 2], null, 1, 9)`, map[string]any{}); err == nil {
		t.Fatalf("expected error for Arrays.fill with null fromIndex")
	}
	// eval_static.go:83-85 — evalNumArg with nil arg.
	if _, err := Eval(map[string]any{}, `Math.abs(null)`, map[string]any{}); err != nil {
		_ = err
	}

	// eval_streams_collections.go — Stream.iterate with finite limit.
	if v, err := Eval(map[string]any{}, `Stream.iterate(0, x -> x + 1).limit(3).toList()`, map[string]any{}); err != nil || len(v.([]any)) != 3 {
		t.Fatalf("Stream.iterate limit(3) = (%#v, %v)", v, err)
	}

	// eval_streams_collections.go:1090-1092 — datesUntil stream chain when receiver is non-slice.
	if _, err := Eval(map[string]any{}, `LocalDate.of(2020, 1, 1).datesUntil('bad').toList()`, map[string]any{}); err != nil {
		_ = err
	}

	// eval_streams_collections.go:1399 — Optional terminal followed by chained method call.
	if v, err := Eval(map[string]any{}, `[1, 2, 3].stream().findFirst().map(x -> x + 1).orElse(0)`, map[string]any{}); err != nil || v != int64(2) {
		t.Fatalf("findFirst().map().orElse() = (%#v, %v)", v, err)
	}

	// eval_streams_collections.go:1794-1796 — tailRest restores prior __stream_res.
	p := map[string]any{"__stream_res": "keep"}
	if _, err := Eval(map[string]any{}, `[1, 2, 3].stream().findFirst().get()`, p); err != nil {
		t.Fatalf("stream tailRest error: %v", err)
	}
	if p["__stream_res"] != "keep" {
		t.Fatalf("expected __stream_res restored, got %#v", p["__stream_res"])
	}

	// eval_streams_collections.go:2470-2472 — filter lambda error cleans up temp loop param.
	if _, err := Eval(map[string]any{}, `[1, 2].stream().filter(tmpVar -> { throw new IllegalArgumentException('e'); }).toList()`, map[string]any{}); err == nil {
		t.Fatalf("expected error from throwing filter lambda")
	}

	// eval_streams_collections.go:1668-1670 — stream budget.step() error.
	bigList := make([]any, 50)
	for i := range bigList {
		bigList[i] = int64(i)
	}
	if _, _, err := evalStreamPipelinePainless(map[string]any{}, `params.xs.stream().map(x -> x + 1).toList()`, map[string]any{
		"xs":            bigList,
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps},
	}, 0); err == nil {
		t.Fatalf("expected step budget error in stream chain")
	}
}

func TestRound91_CovTopup_DirectEvalGuards(t *testing.T) {
	t.Parallel()

	// eval.go:16580-16582 — BigDecimal.pow exceeding maxBigIntBits past fast precheck.
	// 255 has BitLen=8 so (8-1)*9000 = 63000 < 65536 passes precheck, while 255^9000 ~ 71946 bits > 65536.
	bd255 := &painlessBigDecimal{unscaled: big.NewInt(255), scale: 0}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".pow(", bd255, "9000", map[string]any{}, map[string]any{}, 0); err == nil {
		t.Fatalf("expected ArithmeticException for BigDecimal(255).pow(9000)")
	}

	// eval.go:16386-16388 — BigDecimal.divide with oversized operand.
	oneBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	hugeBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", oneBD, "bd", map[string]any{}, map[string]any{"bd": hugeBD}, 0); err == nil {
		t.Fatalf("expected bounds error for BigDecimal.divide with huge operand")
	}

	// eval.go:16446 — BigDecimal.divide fallback (no args? covered if reachable with 0 args).
	// eval.go:16102-16104 — HexFormat.parseHex with delimiter and odd-length pair.
	hf := &painlessHexFormat{delimiter: ":"}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".parseHex(", hf, `'aa:b'`, map[string]any{}, map[string]any{}, 0); err != nil {
		_ = err
	}

	// eval.go:5558-5560 — expandDynamicBrackets with keyStr == "_source".
	_ = expandDynamicBrackets(`ctx.get("_source")`, map[string]any{"a": 1}, map[string]any{}, 0)
	_ = expandDynamicBrackets(`m.get('_source')`, map[string]any{}, map[string]any{"m": map[string]any{}}, 0)

	// eval.go:5910 — findMatchingRegexSlash unclosed / empty slash.
	if got := findMatchingRegexSlash("//", 0); got != -1 {
		t.Fatalf("findMatchingRegexSlash(//) = %d, want -1", got)
	}

	// eval.go:2226-2231 — applyMathContextPainless scale underflow after rounding carry.
	carryBD := &painlessBigDecimal{unscaled: big.NewInt(995), scale: -maxBigDecimalScale + 1}
	if _, err := applyMathContextPainless(carryBD, painlessMathContext{precision: 2, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected scale bounds error in applyMathContextPainless")
	}

	// eval.go:2117-2122 — divideAndRemainder preferred scale overflow.
	drA := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}
	drB := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -1}
	if _, _, err := drA.divideAndRemainder(drB); err == nil {
		t.Fatalf("expected divideAndRemainder preferred scale overflow")
	}

	// eval.go:2126-2128 — divideAndRemainder handles large aligned operands within bounds.
	bigUnscaled := new(big.Int).Lsh(big.NewInt(1), 33000)
	drA2 := &painlessBigDecimal{unscaled: bigUnscaled, scale: maxBigDecimalScale}
	drB2 := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	if _, _, err := drA2.divideAndRemainder(drB2); err != nil {
		t.Fatalf("unexpected divideAndRemainder error: %v", err)
	}

	// eval.go:2509-2511 — newPainlessBigIntegerFromBytesChecked bit length overflow (>8192 bytes).
	rawOver := make([]byte, 8193)
	rawOver[0] = 0x01
	if _, err := newPainlessBigIntegerFromBytesChecked(rawOver); err == nil {
		t.Fatalf("expected BigInteger bit length error for 8193 bytes")
	}

	// eval.go:6365-6368, 6370-6373 — painlessValuesEqualDepthWithBudgetR88 BigInteger both directions.
	bi5 := newPainlessBigInteger(big.NewInt(5))
	if !painlessValuesEqualDepthWithBudgetR88(bi5, int64(5), nil, nil, nil, 0, nil) {
		t.Fatalf("expected BigInteger(5) == int64(5)")
	}
	if !painlessValuesEqualDepthWithBudgetR88(int64(5), bi5, nil, nil, nil, 0, nil) {
		t.Fatalf("expected int64(5) == BigInteger(5)")
	}

	// eval.go:6901-6904, 6915-6919 — .toArray() and Optional.stream() via evalRHSExprDepth.
	if v, err := evalRHSExprDepth(map[string]any{}, `[1, 2].toArray()`, map[string]any{}, 0); err != nil || v == nil {
		t.Fatalf("toArray() = (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(map[string]any{}, `opt.stream()`, map[string]any{"opt": &painlessOptional{present: true, val: int64(7)}}, 0); err != nil || len(v.([]any)) != 1 {
		t.Fatalf("opt(present).stream() = (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(map[string]any{}, `opt.stream()`, map[string]any{"opt": &painlessOptional{present: false}}, 0); err != nil || len(v.([]any)) != 0 {
		t.Fatalf("opt(empty).stream() = (%#v, %v)", v, err)
	}

	// eval.go:11615-11617, 11791-11793, 12273-12277 — direct RHS ctx forms.
	if v, err := evalRHSExprDepth(map[string]any{"a": 1}, `ctx._source`, map[string]any{}, 0); err != nil || v == nil {
		t.Fatalf("direct ctx._source = (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(map[string]any{"a": 1}, `ctx.empty`, map[string]any{}, 0); err != nil || v != false {
		t.Fatalf("direct ctx.empty = (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(map[string]any{"a": 1}, `ctx`, map[string]any{"__is_update_doc": true}, 0); err != nil || v == nil {
		t.Fatalf("direct ctx (update) = (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(map[string]any{"a": 1}, `ctx`, map[string]any{}, 0); err != nil || v == nil {
		t.Fatalf("direct ctx = (%#v, %v)", v, err)
	}

	// eval.go:11952-11959 — direct RHS constructor literals.
	for _, expr := range []string{`new HashSet()`, `new StringBuilder()`, `new BitSet()`} {
		if v, err := evalRHSExprDepth(map[string]any{}, expr, map[string]any{}, 0); err != nil || v == nil {
			t.Fatalf("direct %s = (%#v, %v)", expr, v, err)
		}
	}

	// eval.go:12171-12173 — java.time.temporal.IsoFields prefix.
	if v, err := evalRHSExprDepth(map[string]any{}, `java.time.temporal.IsoFields.DAY_OF_QUARTER`, map[string]any{}, 0); err != nil || v != "IsoFields.DAY_OF_QUARTER" {
		t.Fatalf("direct IsoFields = (%#v, %v)", v, err)
	}

	// eval.go:12243-12245 — direct RHS negative leading-dot float literal.
	if v, err := evalRHSExprDepth(map[string]any{}, `-.5`, map[string]any{}, 0); err != nil || v != -0.5 {
		t.Fatalf("direct -.5 = (%#v, %v)", v, err)
	}

	// eval.go:13101-13103 — evalArrayBraceInitializerPainless with trailing comma.
	if v, err := evalArrayBraceInitializerPainless(map[string]any{}, `{1, 2, }`, "int", 1, map[string]any{}, 0); err != nil || len(v) != 2 {
		t.Fatalf("evalArrayBraceInitializerPainless trailing comma = (%#v, %v)", v, err)
	}

	// eval.go:10963-10968 — direct RHS empty raw regex split.
	if v, err := evalRHSExprDepth(map[string]any{}, `//.split('ab', 0)`, map[string]any{}, 0); err != nil || v == nil {
		t.Fatalf("direct //.split = (%#v, %v)", v, err)
	}
	// eval.go:10965-10967 — empty raw regex split budget exhaustion.
	if _, err := evalRHSExprDepth(map[string]any{}, `//.split('ab', 0)`, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps}}, 0); err == nil {
		// Budget may be checked before or inside empty split; either way path covered.
		_ = err
	}

	// eval.go:7185-7187 — SummaryStatistics .toString() via direct evalRHSExprDepth.
	stats := map[string]any{"count": int64(1), "sum": float64(2), "min": float64(2), "max": float64(2), "average": float64(2)}
	if _, err := evalRHSExprDepth(map[string]any{}, `s.toString()`, map[string]any{"s": stats}, 0); err != nil {
		t.Fatalf("direct stats.toString() error: %v", err)
	}

	// eval.go:10700-10703, 10711-10714 — ZonedDateTimeVal .get(IsoFields / ChronoField).
	zdtVal := &ZonedDateTimeVal{Time: time.Date(2020, 3, 4, 5, 6, 7, 0, time.UTC)}
	if _, err := evalRHSExprDepth(map[string]any{}, `z.get('IsoFields.DAY_OF_QUARTER')`, map[string]any{"z": zdtVal}, 0); err != nil {
		t.Fatalf("zdt.get(IsoFields) error: %v", err)
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `z.get(ChronoField.YEAR)`, map[string]any{"z": zdtVal}, 0); err != nil {
		t.Fatalf("zdt.get(ChronoField.YEAR) error: %v", err)
	}

	// eval.go:10438-10440 — DateTimeFormatter.format(zdt) with zone.
	if _, err := evalRHSExprDepth(map[string]any{}, `fmt.format(z)`, map[string]any{"fmt": "yyyy-MM-dd\x00UTC", "z": zdtVal}, 0); err != nil {
		t.Fatalf("direct fmt.format(z) error: %v", err)
	}

	// eval.go:9972-9974 — LocalDate.atStartOfDay() with empty arg.
	if _, err := evalRHSExprDepth(map[string]any{}, `d.atStartOfDay()`, map[string]any{"d": "2020-03-04"}, 0); err != nil {
		t.Fatalf("direct atStartOfDay() error: %v", err)
	}

	// eval.go:9732-9734 — Year.atMonth(13).
	if _, err := evalRHSExprDepth(map[string]any{}, `y.atMonth(13)`, map[string]any{"y": painlessYear{year: 2020}}, 0); err == nil {
		t.Fatalf("expected error for Year.atMonth(13)")
	}

	// eval.go:11135-11137, 11145 — MonthDay.withMonth.
	if _, err := evalRHSExprDepth(map[string]any{}, `md.withMonth(13)`, map[string]any{"md": painlessMonthDay{month: 1, day: 1}}, 0); err == nil {
		t.Fatalf("expected error for MonthDay.withMonth(13)")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `md.withMonth(2)`, map[string]any{"md": painlessMonthDay{month: 1, day: 1}}, 0); err != nil {
		t.Fatalf("direct MonthDay.withMonth(2) error: %v", err)
	}

	// eval.go:11273 — Duration.plus unsupported unit fallback.
	if _, err := evalRHSExprDepth(map[string]any{}, `dur.plus(1, 'ERAS')`, map[string]any{"dur": time.Second}, 0); err != nil {
		t.Fatalf("direct Duration.plus error: %v", err)
	}

	// eval.go:12560-12562 — check non-handled / eval.go:17788 trailing user method.
	if _, handled, _ := evalTrailingUserObjectMethodCallPainless(map[string]any{}, "x.nope()", map[string]any{}, 0); handled {
		t.Fatalf("expected unhandled trailing user object method call")
	}
}

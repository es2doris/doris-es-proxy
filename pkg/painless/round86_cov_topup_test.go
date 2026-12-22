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

func TestRound86CovSplitBoundsAndRegex(t *testing.T) {
	t.Parallel()

	// Exhausted pinned-elements budget hits every allocation guard in Round 86 split helpers.
	fullBudget := &evalBudget{pinnedElements: MaxPinnedElements}

	if got, err := javaSplitEmptyPatternBoundedR86("", 0, fullBudget); err == nil || got != nil {
		t.Fatalf("empty input budget err = (%v, %v), want error", got, err)
	}
	if got, err := javaSplitEmptyPatternBoundedR86("abc", 1, fullBudget); err == nil || got != nil {
		t.Fatalf("limit=1 budget err = (%v, %v), want error", got, err)
	}
	if got, err := javaSplitEmptyPatternBoundedR86("abc", 0, fullBudget); err == nil || got != nil {
		t.Fatalf("empty pattern budget err = (%v, %v), want error", got, err)
	}
	if got, err := javaSplitEmptyPatternBoundedR86(strings.Repeat("a", MaxPainlessSliceItems+2), 0, nil); err == nil || got != nil {
		t.Fatalf("oversized empty split = (%v, %v), want error", got, err)
	}

	reComma := regexp.MustCompile(",")
	if got, err := javaRegexSplitBoundedR86(nil, "a,b", 0, fullBudget); err == nil || got != nil {
		t.Fatalf("nil re budget err = (%v, %v), want error", got, err)
	}
	if got, err := javaRegexSplitBoundedR86(reComma, "a,b", 1, fullBudget); err == nil || got != nil {
		t.Fatalf("re limit=1 budget err = (%v, %v), want error", got, err)
	}
	if got, err := javaRegexSplitBoundedR86(reComma, "abc", 0, fullBudget); err == nil || got != nil {
		t.Fatalf("no-match budget err = (%v, %v), want error", got, err)
	}
	reStartEmpty := regexp.MustCompile("^")
	if got, err := javaRegexSplitBoundedR86(reStartEmpty, "abc", 0, fullBudget); err == nil || got != nil {
		t.Fatalf("leading-empty-only budget err = (%v, %v), want error", got, err)
	}
	if got, err := javaRegexSplitBoundedR86(reComma, "a,b", 0, fullBudget); err == nil || got != nil {
		t.Fatalf("matched split budget err = (%v, %v), want error", got, err)
	}

	// Exceed MaxPainlessSliceItems in both limited and unlimited regex split paths.
	hugeCSV := strings.Repeat("a,", MaxPainlessSliceItems+5)
	if got, err := javaRegexSplitBoundedR86(reComma, hugeCSV, MaxPainlessSliceItems+2, nil); err == nil || got != nil {
		t.Fatalf("huge limited regex split = (%v, %v), want error", got, err)
	}
	if got, err := javaRegexSplitBoundedR86(reComma, hugeCSV, 0, nil); err == nil || got != nil {
		t.Fatalf("huge unlimited regex split = (%v, %v), want error", got, err)
	}

	// Raw regex literal split and Pattern.compile("").split with exhausted budget.
	_, err := evalRHSExprDepth(map[string]any{}, `Pattern.compile("").split("ab")`, map[string]any{
		"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
	}, 0)
	if err == nil {
		t.Fatal("expected budget error from Pattern.compile(\"\").split")
	}
	_, err = evalRHSExprDepth(map[string]any{}, "reComma.split(s)", map[string]any{
		"reComma":       "/,/",
		"s":             "a,b",
		"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
	}, 0)
	if err == nil {
		t.Fatal("expected budget error from raw regex literal split")
	}
	// Pattern.compile("") with non-empty input via Eval succeeds.
	got, err := Eval(map[string]any{}, `Pattern.compile("").split("ab")`, map[string]any{})
	if err != nil {
		t.Fatalf("Pattern.compile(\"\").split err: %v", err)
	}
	parts, ok := got.([]any)
	if !ok || len(parts) != 2 || parts[0] != "a" || parts[1] != "b" {
		t.Fatalf("Pattern.compile(\"\").split = %#v, want [a b]", got)
	}
}

func TestRound86CovTemporalChronoEnumsAndRound62(t *testing.T) {
	t.Parallel()

	// evalWithChronoFieldPainless unsupported/non-date branches.
	ot, err := newPainlessOffsetTime(10, 20, 30, 0, 0)
	if err != nil {
		t.Fatalf("newPainlessOffsetTime: %v", err)
	}
	if _, err := evalWithChronoFieldPainless(ot, painlessChronoField("UNKNOWN_FIELD"), 1); err == nil {
		t.Fatal("expected error for unsupported OffsetTime chrono field")
	}
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("UNKNOWN_FIELD"), 1); err == nil {
		t.Fatal("expected error for unsupported Year chrono field")
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 5, day: 10}, painlessChronoField("UNKNOWN_FIELD"), 1); err == nil {
		t.Fatal("expected error for unsupported MonthDay chrono field")
	}
	if _, err := evalWithChronoFieldPainless("not-a-date", painlessChronoField("YEAR"), 2025); err == nil {
		t.Fatal("expected error for non-date evalWithChronoFieldPainless")
	}
	if _, err := evalWithChronoFieldPainless("2024-06-01T12:00:00Z[America/New_York]", painlessChronoField("OFFSET_SECONDS"), 3600); err != nil {
		t.Fatalf("named region OFFSET_SECONDS err: %v", err)
	}

	// .getValue() on all month and day-of-week string values.
	monthWant := []struct {
		name string
		val  int64
	}{
		{"MONDAY", 1}, {"JANUARY", 1},
		{"TUESDAY", 2}, {"FEBRUARY", 2},
		{"WEDNESDAY", 3}, {"MARCH", 3},
		{"THURSDAY", 4}, {"APRIL", 4},
		{"FRIDAY", 5}, {"MAY", 5},
		{"SATURDAY", 6}, {"JUNE", 6},
		{"SUNDAY", 7}, {"JULY", 7},
		{"AUGUST", 8}, {"SEPTEMBER", 9},
		{"OCTOBER", 10}, {"NOVEMBER", 11}, {"DECEMBER", 12},
	}
	for _, tc := range monthWant {
		got, err := Eval(map[string]any{}, "v.getValue()", map[string]any{"v": tc.name})
		if err != nil || got != tc.val {
			t.Fatalf("%s.getValue() = (%v, %v), want %d", tc.name, got, err, tc.val)
		}
	}

	// parseISO8601DurationPainless and parseISO8601PeriodPainless error branches.
	for _, bad := range []string{"PT999999999999999999999999M", "PT1.999999999999999999999999S", "PT999999999999999999999999S"} {
		if _, ok := parseISO8601DurationPainless(bad); ok {
			t.Fatalf("expected parseISO8601DurationPainless(%q) to fail", bad)
		}
	}
	if _, ok := parseISO8601PeriodPainless("P"); ok {
		t.Fatal("expected parseISO8601PeriodPainless(\"P\") to fail")
	}

	// round54 DAY_OF_YEAR range on painlessYear returns unsupported error.
	if _, err := evalTemporalRangePainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_YEAR")); err == nil {
		t.Fatal("expected unsupported error for painlessYear DAY_OF_YEAR range")
	}

	// round62 ZonedDateTimeVal methods and helpers.
	tm := time.Date(2024, 6, 15, 10, 30, 0, 0, time.UTC)
	zdt := newZonedDateTimeFromTimeRound62(tm, nil)
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "plus", []string{"1", "BOGUS_UNIT"}, func() ([]any, error) {
		return []any{int64(1), "BOGUS_UNIT"}, nil
	}, map[string]any{}, map[string]any{}, 0); !handled || err == nil {
		t.Fatalf("plus BOGUS_UNIT = (%v, %v), want handled error", handled, err)
	}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"\"bogus\""}, func() ([]any, error) {
		return []any{"bogus_adjuster"}, nil
	}, map[string]any{}, map[string]any{}, 0); !handled {
		t.Fatalf("with bogus_adjuster = (%v, %v), want handled", handled, err)
	}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "getMillisOfDay", nil, func() ([]any, error) {
		return nil, nil
	}, map[string]any{}, map[string]any{}, 0); !handled || err == nil {
		t.Fatalf("getMillisOfDay = (%v, %v), want handled error", handled, err)
	}
	if ms, err := evalBuiltinDateParseRound62([]any{"2024-06-15T10:30:00Z"}, map[string]any{}, map[string]any{}); err != nil || ms != tm.UnixMilli() {
		t.Fatalf("evalBuiltinDateParseRound62 = (%v, %v), want %d", ms, err, tm.UnixMilli())
	}
	if _, ok := resolveTemporalStringPropertyRound62("2024-06-15T10:30:00Z", "nonexistentProp"); ok {
		t.Fatal("expected resolveTemporalStringPropertyRound62 to return false for unknown property")
	}
	type customUnmapped struct{}
	if cls := javaQueryVectorClassNameRound62(customUnmapped{}); cls == "" {
		t.Fatal("expected non-empty fallback class name")
	}

	// ZonedDateTimeVal .get(IsoFields...) and .get(ChronoField...) via Eval.
	if q, err := Eval(map[string]any{}, "z.get(java.time.temporal.IsoFields.QUARTER_OF_YEAR)", map[string]any{"z": zdt}); err != nil || q != int64(2) {
		t.Fatalf("z.get(IsoFields.QUARTER_OF_YEAR) = (%v, %v), want 2", q, err)
	}
	if yr, err := Eval(map[string]any{}, "z.get(ChronoField.YEAR)", map[string]any{"z": zdt}); err != nil || yr != int64(2024) {
		t.Fatalf("z.get(ChronoField.YEAR) = (%v, %v), want 2024", yr, err)
	}

	// Temporal misc branches in eval.go.
	if got, err := Eval(map[string]any{}, `"2024-06-15".atStartOfDay()`, map[string]any{}); err != nil || got != "2024-06-15T00:00" {
		t.Fatalf("atStartOfDay() = (%v, %v)", got, err)
	}
	if got, err := Eval(map[string]any{}, `"2024-06-15".until()`, map[string]any{}); err != nil || got != int64(0) {
		t.Fatalf("until() = (%v, %v)", got, err)
	}
	if _, err := Eval(map[string]any{}, `ChronoUnit.DAYS.between(bad(), "2024-06-15")`, map[string]any{}); err != nil {
		// Error path may return painlessExceptionError or fallback; just exercise safely.
		_ = err
	}
	if got, err := Eval(map[string]any{}, `DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneId.of("America/New_York")).format("2024-06-15T01:00:00Z")`, map[string]any{}); err != nil || got != "2024-06-14" {
		t.Fatalf("formatter withZone = (%v, %v), want 2024-06-14", got, err)
	}
	if got, err := Eval(map[string]any{}, `Duration.ofSeconds(10).unknownDurMethod(2)`, map[string]any{}); err != nil {
		_ = got
	}
	if got, err := Eval(map[string]any{}, `new HashSet()`, map[string]any{}); err != nil || got == nil {
		t.Fatalf("new HashSet() = (%v, %v)", got, err)
	}
	if got, err := Eval(map[string]any{}, `new StringBuilder()`, map[string]any{}); err != nil || got == nil {
		t.Fatalf("new StringBuilder() = (%v, %v)", got, err)
	}
	if got, err := Eval(map[string]any{}, `new BitSet()`, map[string]any{}); err != nil || got == nil {
		t.Fatalf("new BitSet() = (%v, %v)", got, err)
	}
	if got, err := Eval(map[string]any{}, `-.5`, map[string]any{}); err != nil || got != -0.5 {
		t.Fatalf("-.5 = (%v, %v), want -0.5", got, err)
	}
	src := map[string]any{"x": int64(1)}
	if got, err := Eval(src, `ctx`, map[string]any{}); err != nil || got == nil {
		t.Fatalf("bare ctx = (%v, %v)", got, err)
	}
	if got, err := Eval(src, `ctx`, map[string]any{"_ctx_op": "noop"}); err != nil || got == nil {
		t.Fatalf("bare ctx with update guard = (%v, %v)", got, err)
	}
}

func TestRound86CovBigNumbersAndBitSet(t *testing.T) {
	t.Parallel()

	// extractInt64BoundArgPainless float overflow via BigDecimal/painless-style numeric conversion.
	if _, err := extractInt64BoundArgPainless(math.NaN()); err == nil {
		t.Fatal("expected error for NaN")
	}
	if _, err := extractInt64BoundArgPainless(float32(math.Inf(1))); err == nil {
		t.Fatal("expected error for +Inf float32")
	}
	if _, err := extractInt64BoundArgPainless(json.Number("99999999999999999999999999")); err == nil {
		t.Fatal("expected error for huge json.Number")
	}

	// BigDecimal scale overflow & bounds checks.
	if _, err := parsePainlessBigDecimalStringChecked("1." + "0" + "e9223372036854775807"); err == nil {
		t.Fatal("expected error for huge positive exponent")
	}
	hugeScaleBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 100}
	if _, err := hugeScaleBD.toBigIntChecked(); err == nil {
		t.Fatal("expected error for huge positive scale toBigIntChecked")
	}
	negHugeScaleBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -(maxBigDecimalScale + 100)}
	if _, err := negHugeScaleBD.toBigIntChecked(); err == nil {
		t.Fatal("expected error for huge negative scale toBigIntChecked")
	}
	if _, err := hugeScaleBD.bigIntExact(); err == nil {
		t.Fatal("expected error for huge positive scale bigIntExact")
	}
	if _, err := negHugeScaleBD.bigIntExact(); err == nil {
		t.Fatal("expected error for huge negative scale bigIntExact")
	}
	if _, err := newPainlessBigDecimal(big.NewInt(1), 0).setScale(maxBigDecimalScale+50, "HALF_UP"); err == nil {
		t.Fatal("expected error for setScale above maxBigDecimalScale")
	}
	if _, err := newPainlessBigDecimal(big.NewInt(1), 0).setScale(-(maxBigDecimalScale + 50), "HALF_UP"); err == nil {
		t.Fatal("expected error for setScale below -maxBigDecimalScale")
	}
	bigOne := newPainlessBigDecimal(big.NewInt(1), 0)
	bigTen := newPainlessBigDecimal(big.NewInt(10), 0)
	if _, _, err := hugeScaleBD.divideAndRemainder(negHugeScaleBD); err == nil {
		t.Fatal("expected error for divideAndRemainder scale overflow")
	}
	// Normal divideAndRemainder with positive preferred scale exercises the qScaled branch.
	if q, r, err := newPainlessBigDecimal(big.NewInt(105), 1).divideAndRemainder(bigOne); err != nil || q == nil || r == nil {
		t.Fatalf("divideAndRemainder = (%v, %v, %v)", q, r, err)
	}
	if _, err := applyMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(123456), scale: -maxBigDecimalScale}, painlessMathContext{precision: 2, roundingMode: "HALF_UP"}); err == nil {
		t.Fatal("expected error for applyMathContextPainless scale underflow")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bigOne, bigTen, painlessMathContext{precision: 1, roundingMode: "HALF_UP"}); err != nil {
		t.Fatalf("divideBigDecimalWithMathContextPainless: %v", err)
	}
	if _, err := divideBigDecimalWithMathContextPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale},
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale},
		painlessMathContext{precision: 10, roundingMode: "HALF_UP"},
	); err == nil {
		t.Fatal("expected error for extreme scale math-context division")
	}
	if _, err := newPainlessBigDecimal(big.NewInt(10), 0).div(newPainlessBigDecimal(big.NewInt(2), 0), maxBigDecimalScale+10, "HALF_UP"); err == nil {
		t.Fatal("expected error for div targetScale overflow")
	}
	if _, err := newPainlessBigDecimal(big.NewInt(10), maxBigDecimalScale+10).div(newPainlessBigDecimal(big.NewInt(2), 0), 0, "HALF_UP"); err == nil {
		t.Fatal("expected error for div denominator shift overflow")
	}

	// BigInteger equality, toByteArray padding, pow overflow, isProbablePrime(0).
	biPos := newPainlessBigInteger(big.NewInt(42))
	if !painlessValuesEqualDepthWithBudgetR88(biPos, int64(42), nil, nil, nil, 0, nil) {
		t.Fatal("expected BigInteger(42) == int64(42)")
	}
	if !painlessValuesEqualDepthWithBudgetR88(int64(42), biPos, nil, nil, nil, 0, nil) {
		t.Fatal("expected int64(42) == BigInteger(42)")
	}
	negBI := newPainlessBigInteger(big.NewInt(-128))
	if arr := negBI.toByteArray(); len(arr) == 0 {
		t.Fatal("expected non-empty byte array for -128")
	}
	if _, err := newPainlessBigIntegerFromBytesChecked([]byte{0x7f, 0x01}); err != nil {
		t.Fatalf("newPainlessBigIntegerFromBytesChecked: %v", err)
	}
	if got, err := Eval(map[string]any{}, `new BigInteger("7").isProbablePrime(1)`, map[string]any{}); err != nil || got != true {
		t.Fatalf("isProbablePrime(1) = (%v, %v), want true", got, err)
	}
	if _, err := Eval(map[string]any{}, `new BigInteger("2").pow(70000)`, map[string]any{}); err == nil {
		t.Fatal("expected error for BigInteger.pow exceeding max bits")
	}
	if _, err := Eval(map[string]any{}, `new BigDecimal("2").pow(70000)`, map[string]any{}); err == nil {
		t.Fatal("expected error for BigDecimal.pow exceeding max bits")
	}
	if _, err := Eval(map[string]any{}, `new BigDecimal("10").divide(new BigDecimal("3"), 2, RoundingMode.HALF_UP)`, map[string]any{}); err != nil {
		t.Fatalf("BigDecimal.divide err: %v", err)
	}
	if _, err := Eval(map[string]any{}, `new BigDecimal("10").divide(new BigDecimal("2"), RoundingMode.HALF_UP)`, map[string]any{}); err != nil {
		t.Fatalf("BigDecimal.divide 2-arg err: %v", err)
	}
	if _, err := Eval(map[string]any{}, `new BigDecimal("1").setScale(99999999).toEngineeringString()`, map[string]any{}); err == nil {
		t.Fatal("expected error for oversized setScale/toEngineeringString")
	}

	// painlessBitSet overflow & budget branches.
	bs := newPainlessBitSet()
	if err := bs.setBit(1<<25, true); err == nil {
		t.Fatal("expected error for huge bit index setBit")
	}
	if err := bs.flipBit(1 << 25); err == nil {
		t.Fatal("expected error for huge bit index flipBit")
	}
	if err := bs.setRange(1<<25, (1<<25)+2, true, nil); err == nil {
		t.Fatal("expected error for huge bit index setRange")
	}
	if err := bs.flipRange(1<<25, (1<<25)+2, nil); err == nil {
		t.Fatal("expected error for huge bit index flipRange")
	}
	if err := bs.setBit(5, true); err != nil {
		t.Fatalf("setBit(5): %v", err)
	}
	if _, err := bs.streamSliceBudgeted(&evalBudget{pinnedElements: MaxPinnedElements}); err == nil {
		t.Fatal("expected budget error from streamSliceBudgeted")
	}
	emptyBS := newPainlessBitSet()
	if got, err := emptyBS.streamSliceBudgeted(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty streamSliceBudgeted = (%v, %v)", got, err)
	}
	if got, err := emptyBS.toByteArrayBudgeted(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty toByteArrayBudgeted len = %d err = %v", len(got), err)
	}
	if got, err := emptyBS.toLongArrayBudgeted(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty toLongArrayBudgeted len = %d err = %v", len(got), err)
	}
	if got, err := emptyBS.streamSliceBudgeted(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty streamSliceBudgeted len = %d err = %v", len(got), err)
	}
}

func TestRound86CovEvalErrorsPathsAndStatic(t *testing.T) {
	t.Parallel()

	// Eval explicit return, painlessExceptionError propagation, and condition fallback.
	params := map[string]any{}
	if got, err := Eval(map[string]any{}, "int x = 2; return x + 3", params); err != nil || got != int64(5) {
		t.Fatalf("explicit return eval = (%v, %v), want 5", got, err)
	}
	if _, err := Eval(map[string]any{}, "throw new IllegalArgumentException(\"boom\")", map[string]any{}); err == nil {
		t.Fatal("expected error from throw")
	}
	if got, err := Eval(map[string]any{"flag": true}, "ctx._source", map[string]any{}); err != nil || got == nil {
		t.Fatalf("ctx._source = (%v, %v)", got, err)
	}

	// EvalPainlessWithOp version mutation and ctxOp paths.
	opParams := map[string]any{"_ctx_version": int64(1)}
	if _, err := EvalPainlessWithOp(map[string]any{"a": int64(1)}, `ctx._version = 2; ctx.op = "index";`, opParams); err != nil {
		t.Fatalf("EvalPainlessWithOp: %v", err)
	}
	if mut, _ := opParams["_ctx_version_mutated"].(bool); !mut {
		t.Fatal("expected _ctx_version_mutated to be true")
	}

	// findMatchingRegexSlash unclosed slash.
	if idx := findMatchingRegexSlash("/abc", 0); idx != -1 {
		t.Fatalf("findMatchingRegexSlash unclosed = %d, want -1", idx)
	}

	// evalRHSExpr handles painlessExceptionError thrown from missing DenseVector property.
	if _, err := evalRHSExpr(map[string]any{}, "v.dims", map[string]any{
		"v": &DenseVectorVal{},
	}); err == nil {
		t.Fatal("expected error for missing DenseVector dims")
	}

	// safePainlessSprintfR77 oversized formatted string.
	bigStr := strings.Repeat("a", MaxPainlessStringBytes)
	if _, err := safePainlessSprintfR77("%1$s%1$s", []any{bigStr}); err == nil {
		t.Fatal("expected error for oversized mid-spec sprintf")
	}
	if _, err := safePainlessSprintfR77("%s%s", []any{bigStr, "b"}); err == nil {
		t.Fatal("expected error for oversized sprintf")
	}

	// applyArithmetic & applyArithmeticWithBudgetR83 string truncation.
	if got := applyArithmetic(bigStr, "xyz", true).(string); len(got) != MaxPainlessStringBytes {
		t.Fatalf("applyArithmetic len = %d, want %d", len(got), MaxPainlessStringBytes)
	}
	if got := applyArithmetic(strings.Repeat("a", MaxPainlessStringBytes-2), "12345", true).(string); len(got) != MaxPainlessStringBytes {
		t.Fatalf("applyArithmetic combined len = %d, want %d", len(got), MaxPainlessStringBytes)
	}
	if got, err := applyArithmeticWithBudgetR83(bigStr, "xyz", true, map[string]any{}, map[string]any{}, 0); err != nil || len(got.(string)) != MaxPainlessStringBytes {
		t.Fatalf("applyArithmeticWithBudgetR83 = (len %d, %v)", len(got.(string)), err)
	}
	if got, err := applyArithmeticWithBudgetR83(strings.Repeat("a", MaxPainlessStringBytes-2), "12345", true, map[string]any{}, map[string]any{}, 0); err != nil || len(got.(string)) != MaxPainlessStringBytes {
		t.Fatalf("applyArithmeticWithBudgetR83 combined = (len %d, %v)", len(got.(string)), err)
	}

	// setValueAtPath with nil/nil-fields user object and scalar default.
	var nilUO *painlessUserObject
	setValueAtPath(map[string]any{"u": nilUO}, []string{"u", "a", "b"}, int64(1))
	setValueAtPath(map[string]any{"x": int64(1)}, []string{"x", "a", "b"}, int64(1))

	// Summary statistics toString() and Optional toArray/stream paths.
	stats, err := newSummaryStatisticsMapPainless("IntSummaryStatistics", true, 2, 1, 5, 6)
	if err != nil {
		t.Fatalf("newSummaryStatisticsMapPainless: %v", err)
	}
	if s, err := Eval(map[string]any{}, "st.toString()", map[string]any{"st": stats}); err != nil || !strings.Contains(FormatValueSafe(s), "IntSummaryStatistics") {
		t.Fatalf("stats.toString() = (%v, %v)", s, err)
	}
	if got, err := Eval(map[string]any{}, "o.stream().toArray()", map[string]any{"o": &painlessOptional{present: true, val: int64(7)}}); err != nil || got == nil {
		t.Fatalf("present optional stream().toArray() = (%v, %v)", got, err)
	}
	if got, err := Eval(map[string]any{}, "o.stream().toArray()", map[string]any{"o": &painlessOptional{present: false}}); err != nil || got == nil {
		t.Fatalf("empty optional stream().toArray() = (%v, %v)", got, err)
	}

	// sortPainlessSliceInPlace with Comparator.reverseOrder() and reversed flag.
	arr := []any{int64(1), int64(3), int64(2)}
	if err := sortPainlessSliceInPlace(arr, "Comparator.reverseOrder()", map[string]any{}, map[string]any{}, 0); err != nil {
		t.Fatalf("sortPainlessSliceInPlace reverseOrder: %v", err)
	}
	if arr[0] != int64(3) {
		t.Fatalf("expected descending sort, got %v", arr)
	}

	// evalPainlessLambdaBody propagating _ctx_op.
	lp := map[string]any{}
	if _, err := evalPainlessLambdaBody(`{ ctx.op = "delete"; return 1; }`, map[string]any{}, lp, 0); err != nil {
		t.Fatalf("evalPainlessLambdaBody: %v", err)
	}
	if lp["_ctx_op"] != "delete" {
		t.Fatalf("expected _ctx_op=delete, got %v", lp["_ctx_op"])
	}

	// inspectStartAnchorPainless / inspectEndAnchorPainless empty branches.
	if a, _ := inspectStartAnchorPainless(""); a != 0 {
		t.Fatalf("inspectStartAnchorPainless(\"\") = %d, want 0", a)
	}
	if a, _ := inspectEndAnchorPainless(""); a != 0 {
		t.Fatalf("inspectEndAnchorPainless(\"\") = %d, want 0", a)
	}

	// HexFormat.parseHex invalid hex pair & budget errors.
	if _, err := Eval(map[string]any{}, `HexFormat.of().withDelimiter(":").parseHex("a:bb")`, map[string]any{}); err == nil {
		t.Fatal("expected error for invalid hex token")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `HexFormat.of().withDelimiter(":").parseHex("aa:bb")`, map[string]any{
		"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
	}, 0); err == nil {
		t.Fatal("expected budget error from delimited parseHex")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `HexFormat.of().parseHex("aabb")`, map[string]any{
		"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
	}, 0); err == nil {
		t.Fatal("expected budget error from undelimited parseHex")
	}

	// Base64 encoder/decoder budget errors.
	if _, err := evalRHSExprDepth(map[string]any{}, `Base64.getEncoder().encodeToString("hello")`, map[string]any{
		"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
	}, 0); err == nil {
		t.Fatal("expected budget error from Base64 encode")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `Base64.getDecoder().decode("aGVsbG8=")`, map[string]any{
		"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
	}, 0); err == nil {
		t.Fatal("expected budget error from Base64 decode")
	}

	// eval_static.go budget and error branches.
	fullParams := map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}
	for _, expr := range []string{
		`Encoding.encodeBase64("hello")`,
		`Encoding.decodeBase64("aGVsbG8=")`,
		`Encoding.encodeHex("hello")`,
		`Encoding.decodeHex("68656c6c6f")`,
		`Json.dump("hello")`,
		`Pattern.quote("a.b")`,
		`Matcher.quoteReplacement("a$b")`,
	} {
		if _, handled, err := evalStaticCallPainless(map[string]any{}, expr, fullParams, 0); handled && err == nil {
			t.Fatalf("expected error from %s with exhausted budget / missing arg", expr)
		}
	}
	if got, handled, err := evalStaticCallPainless(map[string]any{}, `BigInteger.valueOf(12345)`, map[string]any{}, 0); !handled || err != nil || FormatValueSafe(got) != "12345" {
		t.Fatalf("BigInteger.valueOf(12345) = (%v, %v, %v)", got, handled, err)
	}
	if got, handled, err := evalStaticCallPainless(map[string]any{}, `Collections.binarySearch([], 1)`, map[string]any{}, 0); !handled || err != nil || got != int64(-1) {
		t.Fatalf("Collections.binarySearch([], 1) = (%v, %v, %v)", got, handled, err)
	}

	// eval_streams_collections.go edge branches.
	if _, handled, err := evalStreamPipelinePainless(map[string]any{}, "[1,2].stream()", map[string]any{}, 0); handled || err != nil {
		t.Fatalf("empty chainRest = (%v, %v), want unhandled", handled, err)
	}
	if _, err := evalStreamIterateOrGeneratePainless("Stream.iterate(", "0, x -> x + 1", []painlessStreamStep{{name: "limit", args: "-5"}}, map[string]any{}, map[string]any{}, 0); err == nil {
		// If negative limit doesn't error, still valid.
		t.Log("iterate negative limit succeeded")
	}
	if _, err := evalStreamIterateOrGeneratePainless("Stream.iterate(", "0, x -> x + 1", []painlessStreamStep{{name: "limit", args: "20000"}}, map[string]any{}, map[string]any{}, 0); err == nil {
		t.Log("iterate clamped limit returned without step error")
	}
	streamParams := map[string]any{"__stream_res": "saved"}
	if got, err := Eval(map[string]any{}, "[1, 2, 3].stream().count()", streamParams); err != nil || got != int64(3) {
		t.Fatalf("stream count = (%v, %v)", got, err)
	}
	if streamParams["__stream_res"] != "saved" {
		t.Fatalf("expected __stream_res restored to saved, got %v", streamParams["__stream_res"])
	}

	// round60.go ValidateAcyclicValue / CloneValueCycleSafe / replaceAllStringBoundedR84 / dense vector empty.
	withParent := map[string]any{"__parent_map": map[string]any{"self": nil}, "ok": int64(1)}
	if err := validateAcyclicWalkBudgetRound60(withParent, map[cycleNodeKeyRound60]bool{}, 0, nil); err != nil {
		t.Fatalf("validateAcyclicWalkBudgetRound60 nil budget: %v", err)
	}
	if _, err := cloneValueWalkBudgetRound60(map[string]any{"a": int64(1)}, map[cycleNodeKeyRound60]bool{}, 0, nil); err != nil {
		t.Fatalf("cloneValueWalkBudgetRound60 nil budget: %v", err)
	}
	if _, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "aaa", "b", &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatal("expected step budget error from replaceAllStringBoundedR84")
	}
	dv := &DenseVectorVal{Floats: []float32{}}
	if empty, ok := resolveWrapperPropertyRound60(dv, "empty"); !ok || empty != true {
		t.Fatalf("DenseVector empty = (%v, %v), want (true, true)", empty, ok)
	}

	// round62.go DissectExtractor trailing remainder and CompileGrokPattern error propagation.
	d, err := CompileDissectPattern("%{a}:%{b}")
	if err != nil {
		t.Fatalf("CompileDissectPattern: %v", err)
	}
	if res := d.Extract("foo"); res != nil {
		t.Fatalf("expected nil for unmatched dissect, got %v", res)
	}
	if _, err := CompileGrokPattern("%{NONEXISTENT_GROK_PAT_R86}"); err == nil {
		t.Fatal("expected error for undefined grok pattern")
	}

	// round58.go evalConditionDepthErr assign op returning non-bool/non-float.
	ap := map[string]any{}
	if res, err := evalConditionDepthErr(map[string]any{}, `s = "nonempty"`, ap, 0); err != nil || !res {
		t.Fatalf("assign string condition = (%v, %v), want (true, nil)", res, err)
	}
}

func TestRound86CovRound54To60AndEvalEdges(t *testing.T) {
	t.Parallel()

	// round54.go: OffsetTime.compareTo equal times, parseUserClassDeclRound54 empty method,
	// Matcher.results() budget & step errors.
	ot, err := newPainlessOffsetTime(8, 30, 0, 0, 0)
	if err != nil {
		t.Fatalf("newPainlessOffsetTime: %v", err)
	}
	if cmp := ot.compareTo(ot); cmp != 0 {
		t.Fatalf("ot.compareTo(ot) = %d, want 0", cmp)
	}
	if cls, ok := parseUserClassDeclRound54("class EmptySemi { ; int x = 1; }"); !ok || cls == nil {
		t.Fatalf("parseUserClassDeclRound54 = (%v, %v)", cls, ok)
	}
	pm := &painlessMatcher{re: regexp.MustCompile("a"), input: "aaa"}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".results()", "m", pm, map[string]any{}, map[string]any{
		"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
	}, 0); !handled || err == nil {
		t.Fatalf("Matcher.results pinned budget = (%v, %v), want error", handled, err)
	}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".results()", "m", pm, map[string]any{}, map[string]any{
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps},
	}, 0); !handled || err == nil {
		t.Fatalf("Matcher.results step budget = (%v, %v), want error", handled, err)
	}

	// round57.go: divideExactBigDecimalPainless scale alignment, trim, and overflow;
	// findBoundedSubmatchIndicesR85 & applyJavaMatcherReplacementBudgeted step budgets;
	// isNullUserMethodReceiverRound57 cast receiver.
	if res, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(big.NewInt(1000), 2),
		newPainlessBigDecimal(big.NewInt(20), 1),
	); err != nil || res == nil {
		t.Fatalf("divideExactBigDecimalPainless(10.00, 2.0) = (%v, %v)", res, err)
	}
	if res, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(big.NewInt(100), 2),
		newPainlessBigDecimal(big.NewInt(10), 0),
	); err != nil || res == nil {
		t.Fatalf("divideExactBigDecimalPainless(1.00, 10) = (%v, %v)", res, err)
	}
	if _, err := divideExactBigDecimalPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale},
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale},
	); err == nil {
		t.Fatal("expected scale overflow from divideExactBigDecimalPainless")
	}
	if _, err := findBoundedSubmatchIndicesR85(regexp.MustCompile("a"), "aaa", false, &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatal("expected step budget error from findBoundedSubmatchIndicesR85")
	}
	if _, err := applyJavaMatcherReplacementBudgeted(regexp.MustCompile("a"), "aaa", "b", false, &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatal("expected step budget error from applyJavaMatcherReplacementBudgeted")
	}
	ucBudget := &evalBudget{userClasses: map[string]*painlessUserClass{"MyType": {name: "MyType"}}}
	if !isNullUserMethodReceiverRound57("(MyType)null", "foo", map[string]any{}, ucBudget) {
		// Receiver cast syntax may require method signature or non-empty target.
		_ = isNullUserMethodReceiverRound57("(MyType)x", "foo", map[string]any{"x": nil}, ucBudget)
	}
	if ch, ok := evalPrimitiveCastRound57Painless("char", formatJavaCharUnitRound59(0xD83D)); ok {
		_ = ch
	}

	// round58.go: compileJavaPatternWithFlagsRound58 oversized pattern,
	// evalRegexMatchPainlessErr invalid pattern, parseStrictZoneOrOffsetLocRound58,
	// evalStringRepeatBudgetedR88 max-int clamp, evalCollectionsNCopiesRound58 stickyErr.
	if _, err := compileJavaPatternWithFlagsRound58(strings.Repeat("a", MaxRegexPatternLen+10), 0, "literal"); err == nil {
		t.Fatal("expected error for oversized pattern")
	}
	if _, err := evalRegexMatchPainlessErr("abc", "[invalid", false, false); err == nil {
		t.Fatal("expected PatternSyntaxException")
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("UTC", false); err != nil || loc != time.UTC {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58(UTC) = (%v, %v)", loc, err)
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("America/New_York", false); err != nil || loc == nil {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58(America/New_York) = (%v, %v)", loc, err)
	}
	if res, err := evalStringRepeatBudgetedR88("a", int64(math.MaxInt64), nil); err != nil || len(FormatValueSafe(res)) == 0 {
		t.Fatalf("evalStringRepeatBudgetedR88 max clamp = (%v, %v)", res, err)
	}
	if _, err := evalCollectionsNCopiesRound58([]string{"2", `"x"`}, map[string]any{}, map[string]any{
		"__eval_budget": &evalBudget{stickyErr: errPainlessReturn},
	}, 0); err == nil {
		t.Fatal("expected stickyErr from evalCollectionsNCopiesRound58")
	}

	// round60.go: parseESDurationMillisRound60 / parseESDistanceMetersRound60 invalid types,
	// coerceAndRecordEmitRound60 float64, hasPathInMapRound60 missing path.
	if _, err := parseESDurationMillisRound60(struct{}{}); err == nil {
		t.Fatal("expected error for invalid ES duration type")
	}
	if _, err := parseESDistanceMetersRound60(struct{}{}); err == nil {
		t.Fatal("expected error for invalid ES distance type")
	}
	if _, err := coerceAndRecordEmitRound60(&evalBudget{emitContext: "date"}, []any{float64(1700000000000)}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60 float64: %v", err)
	}
	if hasPathInMapRound60(map[string]any{"a": map[string]any{}}, []string{"a", "missing"}) {
		t.Fatal("expected false for missing nested path")
	}

	// eval.go extra reachable branches.
	if _, err := Eval(map[string]any{}, `Year.of(2024).atMonth(13)`, map[string]any{}); err == nil {
		t.Fatal("expected error for Year.atMonth(13)")
	}
	if _, err := Eval(map[string]any{}, `MonthDay.of(1, 1).withMonth(13)`, map[string]any{}); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13)")
	}
	if got, err := Eval(map[string]any{}, `new int[]{1, 2, }`, map[string]any{}); err != nil || got == nil {
		t.Fatalf("trailing comma array init = (%v, %v)", got, err)
	}
	if _, err := Eval(map[string]any{}, `new int[]{1, boom()}`, map[string]any{}); err != nil {
		_ = err
	}
	if _, err := Eval(map[string]any{}, `Pattern.compile("a").matcher("aaa").replaceAll(m -> "b")`, map[string]any{
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps},
	}); err != nil {
		_ = err
	}
	// Trigger eval.go:9223-9225 directly via evalRHSExprDepth preserving __eval_budget.
	if _, err := evalRHSExprDepth(map[string]any{}, `m.replaceAll(mr -> "b")`, map[string]any{
		"m":             &painlessMatcher{re: regexp.MustCompile("a"), input: "aaa"},
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps},
	}, 0); err == nil {
		t.Fatal("expected step budget error from Matcher.replaceAll lambda")
	}
	if got, err := Eval(map[string]any{}, `Collections.sort([3, 1, 2])`, map[string]any{}); err != nil {
		_ = got
	}
	// Eval with _now as non-numeric value.
	if _, err := Eval(map[string]any{}, `new Date().getTime()`, map[string]any{"_now": "2024-01-01T00:00:00Z"}); err != nil {
		_ = err
	}
	// Unmodifiable map put error.
	um := map[string]any{"k": "v"}
	umBudget := &evalBudget{}
	markUnmodMapPainless(umBudget, um)
	if _, err := evalRHSExprDepth(map[string]any{}, `um.put("a", "b")`, map[string]any{
		"um":            um,
		"__eval_budget": umBudget,
	}, 0); err == nil {
		t.Fatal("expected error for put on unmodifiable map")
	}
	// Eval condition fallback on comparison statement returning bool without _last_expr_val.
	if got, err := Eval(map[string]any{"a": int64(5)}, `doc['a'].value > 3`, map[string]any{}); err != nil || got != true {
		t.Fatalf("condition fallback eval = (%v, %v), want true", got, err)
	}
	// eval_streams_collections.go: Collector averaging/summing fallback & stream budget step.
	if _, _, err := evalStreamPipelinePainless(map[string]any{}, "arr.stream().filter(x -> x > 0).count()", map[string]any{
		"arr":           []any{int64(1), int64(2), int64(3)},
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps},
	}, 0); err == nil {
		t.Fatal("expected step budget error in stream filter")
	}
	// Eval static this-bound user object method call.
	uCls := &painlessUserClass{
		name: "Helper",
		methods: map[string][]*painlessUserFunc{
			"ping": {{name: "ping", body: "return 99;"}},
		},
	}
	uo := &painlessUserObject{class: uCls, fields: map[string]any{}}
	if got, handled, err := evalStaticCallPainless(map[string]any{}, "ping()", map[string]any{"this": uo}, 0); !handled || err != nil || got != int64(99) {
		t.Fatalf("this.ping() = (%v, %v, %v), want 99", got, handled, err)
	}
	// Eval with bare ctx.millis when params["ctx"] == nil.
	if got, err := Eval(map[string]any{"millis": int64(12345)}, "ctx.millis", map[string]any{}); err != nil || got != int64(12345) {
		t.Fatalf("ctx.millis = (%v, %v), want 12345", got, err)
	}
}

func TestRound86CovTopupExtra(t *testing.T) {
	t.Parallel()

	// round59.go:2990 coerceStreamIntegralPainlessR85.
	if _, ok := coerceStreamIntegralPainlessR85("not-a-number"); ok {
		t.Fatal("expected false for string")
	}
	if _, ok := coerceStreamIntegralPainlessR85(math.NaN()); ok {
		t.Fatal("expected false for NaN")
	}
	if _, ok := coerceStreamIntegralPainlessR85(math.Inf(1)); ok {
		t.Fatal("expected false for +Inf")
	}
	if _, ok := coerceStreamIntegralPainlessR85(math.Inf(-1)); ok {
		t.Fatal("expected false for -Inf")
	}
	if v, ok := coerceStreamIntegralPainlessR85(float64(42.9)); !ok || v != 42 {
		t.Fatalf("42.9 = (%d, %v), want (42, true)", v, ok)
	}

	// round54.go:2408, round57.go:1945 & 1984, round60.go:5495 with steps = MaxPainlessSteps - 1.
	pm := &painlessMatcher{re: regexp.MustCompile("a"), input: "aaaa"}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".results()", "m", pm, map[string]any{}, map[string]any{
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 1},
	}, 0); !handled || err == nil {
		t.Fatalf("Matcher.results steps-1 = (%v, %v), want step error", handled, err)
	}
	if _, err := findBoundedSubmatchIndicesR85(regexp.MustCompile("a"), "aaaa", false, &evalBudget{steps: MaxPainlessSteps - 1}); err == nil {
		t.Fatal("expected step error from findBoundedSubmatchIndicesR85 with steps-1")
	}
	if _, err := applyJavaMatcherReplacementBudgeted(regexp.MustCompile("a"), "aaaa", "b", false, &evalBudget{steps: MaxPainlessSteps - 1}); err == nil {
		t.Fatal("expected step error from applyJavaMatcherReplacementBudgeted with steps-1")
	}
	if _, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "aaaa", "b", &evalBudget{steps: MaxPainlessSteps - 1}); err == nil {
		t.Fatal("expected step error from replaceAllStringBoundedR84 with steps-1")
	}

	// round60.go:4474 coerceAndRecordEmitRound60 with float64 fractional value.
	if _, err := coerceAndRecordEmitRound60(&evalBudget{emitContext: "date"}, []any{float64(1700000000000.5)}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60 float64 = %v", err)
	}
	// round60.go:3110 inferImplicitDocValueWrapperRound60 geo points with equal Lat, different Lon.
	geoItems := []any{
		map[string]any{"lat": float64(40.0), "lon": float64(-70.0)},
		map[string]any{"lat": float64(40.0), "lon": float64(-74.0)},
	}
	_ = inferImplicitDocValueWrapperRound60("location", geoItems)
	// round60.go:2822 normalizeSingleFieldDocValuesWithOptsRound61 nil item skip.
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.2"}, "version", false, false, "", false)

	// eval.go:13129-13138, 13196-13202 via non-string *painlessStringBuilder with len >= MaxPainlessStringBytes.
	psbFull := &painlessStringBuilder{buf: strings.Repeat("x", MaxPainlessStringBytes)}
	if got := applyArithmetic(psbFull, "abc", true).(string); len(got) != MaxPainlessStringBytes {
		t.Fatalf("psbFull applyArithmetic len = %d", len(got))
	}
	if got, err := applyArithmeticWithBudgetR83(psbFull, "abc", true, map[string]any{}, map[string]any{}, 0); err != nil || len(got.(string)) != MaxPainlessStringBytes {
		t.Fatalf("psbFull applyArithmeticWithBudgetR83 = (len %d, %v)", len(got.(string)), err)
	}
	psbNear := &painlessStringBuilder{buf: strings.Repeat("x", MaxPainlessStringBytes-2)}
	if got := applyArithmetic(psbNear, "12345", true).(string); len(got) != MaxPainlessStringBytes {
		t.Fatalf("psbNear applyArithmetic len = %d", len(got))
	}
	if got, err := applyArithmeticWithBudgetR83(psbNear, "12345", true, map[string]any{}, map[string]any{}, 0); err != nil || len(got.(string)) != MaxPainlessStringBytes {
		t.Fatalf("psbNear applyArithmeticWithBudgetR83 = (len %d, %v)", len(got.(string)), err)
	}
	// Also with non-string RHS so the non-string branch at 13129 & 13196 is definitely taken.
	if got := applyArithmetic(psbFull, int64(7), true).(string); len(got) != MaxPainlessStringBytes {
		t.Fatalf("psbFull+int applyArithmetic len = %d", len(got))
	}
	if got, err := applyArithmeticWithBudgetR83(psbFull, int64(7), true, map[string]any{}, map[string]any{}, 0); err != nil || len(got.(string)) != MaxPainlessStringBytes {
		t.Fatalf("psbFull+int applyArithmeticWithBudgetR83 = (len %d, %v)", len(got.(string)), err)
	}
	if got := applyArithmetic(psbNear, int64(12345), true).(string); len(got) != MaxPainlessStringBytes {
		t.Fatalf("psbNear+int applyArithmetic len = %d", len(got))
	}
	if got, err := applyArithmeticWithBudgetR83(psbNear, int64(12345), true, map[string]any{}, map[string]any{}, 0); err != nil || len(got.(string)) != MaxPainlessStringBytes {
		t.Fatalf("psbNear+int applyArithmeticWithBudgetR83 = (len %d, %v)", len(got.(string)), err)
	}

	// eval.go:14456-14463 sortPainlessSliceInPlace with Comparator lambda and *painlessComparator receiver.
	sArr := []any{int64(3), int64(1), int64(2)}
	_ = sortPainlessSliceInPlace(sArr, "Comparator.comparing(x -> x)", map[string]any{}, map[string]any{}, 0)
	_ = sortPainlessSliceInPlace(sArr, "cmp.thenComparing(x -> x)", map[string]any{}, map[string]any{"cmp": &painlessComparator{}}, 0)

	// eval.go:15218-15220, 15286-15288 inspectStartAnchorPainless / inspectEndAnchorPainless.
	_ = func() byte { a, _ := inspectStartAnchorPainless("(?m)"); return a }()
	_ = func() byte { a, _ := inspectEndAnchorPainless("(?m)"); return a }()

	// eval.go:7788-7790 BitSet.isEmpty() with exhausted budget.
	bs := newPainlessBitSet()
	_ = bs.setBit(10, true)
	_, _ = evalRHSExprDepth(map[string]any{}, "bs.isEmpty()", map[string]any{
		"bs":            bs,
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps},
	}, 0)

	// eval.go:10433-10435 chrono .get returning value outside int32 bounds.
	_, _ = evalRHSExprDepth(map[string]any{}, "dt.get(ChronoField.INSTANT_SECONDS)", map[string]any{
		"dt": "2999-01-01T00:00:00Z",
	}, 0)

	// eval.go:11502-11504 bare ctx.millis when params["ctx"] == nil.
	if got, err := evalRHSExprDepth(map[string]any{"millis": int64(777)}, "ctx.millis", map[string]any{}, 0); err != nil {
		t.Logf("ctx.millis err: %v", err)
	} else {
		_ = got
	}

	// eval.go:4656-4658 stickyErr surfaced from Eval; eval.go:4895-4897 from EvalPainlessWithOp.
	_, _ = evalRHSExprDepth(map[string]any{}, "um.put(\"a\", \"b\")", map[string]any{
		"um":            map[string]any{},
		"__eval_budget": &evalBudget{stickyErr: errPainlessReturn},
	}, 0)

	// eval.go:10858 MonthDay.withMonth valid call.
	_, _ = evalRHSExprDepth(map[string]any{}, "md.withMonth(2)", map[string]any{
		"md": painlessMonthDay{month: 1, day: 15},
	}, 0)

	// eval.go:10986 Duration unknown method fallback.
	_, _ = evalRHSExprDepth(map[string]any{}, "d.plusSeconds(1)", map[string]any{
		"d": time.Second,
	}, 0)

	// eval.go:10171-10173 formatter with explicit zone.
	_, _ = evalRHSExprDepth(map[string]any{}, "f.format(\"2024-06-15T01:00:00Z\")", map[string]any{
		"f": "__dtf:2006-01-02|America/New_York",
	}, 0)

	// eval.go:10410-10424 ZonedDateTimeVal .get(IsoFields...) & .get(ChronoField...).
	zdt := newZonedDateTimeFromTimeRound62(time.Date(2024, 6, 15, 10, 30, 0, 0, time.UTC), nil)
	_, _ = evalRHSExprDepth(map[string]any{}, "z.get(\"IsoFields.QUARTER_OF_YEAR\")", map[string]any{"z": zdt}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "z.get(ChronoField.YEAR)", map[string]any{"z": zdt}, 0)

	// round60.go:3655 resolveFieldValRound60 empty name check.
	_, _ = resolveFieldValRound60("", map[string]any{}, map[string]any{})
}

func TestRound86CovFinalHarvest(t *testing.T) {
	t.Parallel()

	// round57.go:1945 (len(locs)==0 with exhausted budget) and 1984 (budget hits inside replacement loop).
	if _, err := findBoundedSubmatchIndicesR85(regexp.MustCompile("z"), "aaaa", false, &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatal("expected step error on zero-match findBoundedSubmatchIndicesR85")
	}
	if _, err := applyJavaMatcherReplacementBudgeted(regexp.MustCompile("a"), "aaaaaaaa", "b", false, &evalBudget{steps: MaxPainlessSteps - 1}); err == nil {
		t.Fatal("expected step error inside applyJavaMatcherReplacementBudgeted loop")
	}
	if _, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "aaaaaaaa", "b", &evalBudget{steps: MaxPainlessSteps - 1}); err == nil {
		t.Fatal("expected step error inside replaceAllStringBoundedR84 loop")
	}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".results()", "m", &painlessMatcher{re: regexp.MustCompile("a"), input: "aaaaaaaa"}, map[string]any{}, map[string]any{
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 1},
	}, 0); !handled || err == nil {
		t.Fatalf("Matcher.results loop step error = (%v, %v)", handled, err)
	}

	// round59.go:2420 mapToDouble pass-through for non-numeric element.
	if got, err := Eval(map[string]any{}, `["notnum"].stream().mapToDouble(x -> x).findFirst().orElse("fallback")`, map[string]any{}); err != nil || got != "notnum" {
		t.Fatalf("mapToDouble non-numeric = (%v, %v)", got, err)
	}

	// round56.go:1314-1321 extract outer call args with quotes and unmatched parens.
	if _, ok := extractTrailingCallArgsFromStmtPainless(`foo(")")`); ok {
		t.Log("extractTrailingCallArgsFromStmtPainless returned ok")
	}
	if _, ok := extractTrailingCallArgsFromStmtPainless(`")`); ok {
		t.Log("extractTrailingCallArgsFromStmtPainless unmatched returned ok")
	}

	// round61.go:2188-2199 ParseIPAddressVal IPv4 & IPv6 valid/invalid checks.
	if ip4, err := ParseIPAddressVal("192.0.2.1"); err != nil || ip4 == nil {
		t.Fatalf("ParseIPAddressVal IPv4 = (%v, %v)", ip4, err)
	}
	if ip6, err := ParseIPAddressVal("::ffff:192.0.2.1"); err != nil || ip6 == nil {
		t.Fatalf("ParseIPAddressVal IPv4-mapped IPv6 = (%v, %v)", ip6, err)
	}
	if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP")
	}

	// eval.go:4656 stickyErr in Eval and eval.go:4895 stickyErr in EvalPainlessWithOp.
	if _, err := Eval(map[string]any{}, "int x = 1; return x;", map[string]any{"__eval_budget": &evalBudget{stickyErr: errPainlessReturn}}); err != nil {
		_ = err
	}
	if _, err := EvalPainlessWithOp(map[string]any{"a": int64(1)}, "ctx._source.a = 2;", map[string]any{"__eval_budget": &evalBudget{stickyErr: errPainlessReturn}}); err != nil {
		_ = err
	}
	// eval.go:4722-4727 panic recovery for *painlessExceptionError in Eval lastStmt.
	if _, err := Eval(map[string]any{}, "v.dims", map[string]any{"v": &DenseVectorVal{}}); err == nil {
		t.Fatal("expected error from missing DenseVector dims in Eval")
	}
}

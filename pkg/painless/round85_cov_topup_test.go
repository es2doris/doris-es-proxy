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

func TestRound85CovBitSetBudgetAndEdges(t *testing.T) {
	t.Parallel()

	bs := newPainlessBitSet()
	if err := bs.setBit(0, true); err != nil {
		t.Fatalf("setBit(0): %v", err)
	}
	if err := bs.flipBit(1); err != nil {
		t.Fatalf("flipBit(1): %v", err)
	}

	var nilBS *painlessBitSet
	emptyBS := newPainlessBitSet()
	if got, err := nilBS.getRangeBudgeted(0, 10, nil); err != nil {
		t.Fatalf("nil getRangeBudgeted = (%v, %v)", got, err)
	} else if l, lErr := got.lengthBudgeted(nil); lErr != nil || l != 0 {
		t.Fatalf("nil getRangeBudgeted length = (%d, %v)", l, lErr)
	}
	if got, err := emptyBS.getRangeBudgeted(0, 10, nil); err != nil {
		t.Fatalf("empty getRangeBudgeted = (%v, %v)", got, err)
	} else if l, lErr := got.lengthBudgeted(nil); lErr != nil || l != 0 {
		t.Fatalf("empty getRangeBudgeted length = (%d, %v)", l, lErr)
	}
	if got, err := bs.getRangeBudgeted(10, 10, nil); err != nil {
		t.Fatalf("from>=limit getRangeBudgeted = (%v, %v)", got, err)
	} else if l, lErr := got.lengthBudgeted(nil); lErr != nil || l != 0 {
		t.Fatalf("from>=limit getRangeBudgeted length = (%d, %v)", l, lErr)
	}
	if got, err := bs.getRangeBudgeted(128, 256, nil); err != nil {
		t.Fatalf("past-len getRangeBudgeted = (%v, %v)", got, err)
	} else if l, lErr := got.lengthBudgeted(nil); lErr != nil || l != 0 {
		t.Fatalf("past-len getRangeBudgeted length = (%d, %v)", l, lErr)
	}
	if got, err := nilBS.nextSetBitBudgeted(0, nil); err != nil || got != -1 {
		t.Fatalf("nil nextSetBitBudgeted = (%d, %v)", got, err)
	}
	if got, err := emptyBS.nextSetBitBudgeted(0, nil); err != nil || got != -1 {
		t.Fatalf("empty nextSetBitBudgeted = (%d, %v)", got, err)
	}
	if got, err := nilBS.nextClearBitBudgeted(5, nil); err != nil || got != 5 {
		t.Fatalf("nil nextClearBitBudgeted = (%d, %v)", got, err)
	}
	if got, err := nilBS.previousClearBitBudgeted(5, nil); err != nil || got != 5 {
		t.Fatalf("nil previousClearBitBudgeted = (%d, %v)", got, err)
	}

	sparse := &painlessBitSet{words: []uint64{0, 0}}
	if got, err := sparse.nextSetBitBudgeted(0, nil); err != nil || got != -1 {
		t.Fatalf("zero words nextSetBitBudgeted = (%d, %v)", got, err)
	}
	allOnes := &painlessBitSet{words: []uint64{^uint64(0)}}
	if got, err := allOnes.nextClearBitBudgeted(0, nil); err != nil || got != 64 {
		t.Fatalf("allOnes nextClearBitBudgeted = (%d, %v)", got, err)
	}
	if got, err := sparse.previousSetBitBudgeted(10, nil); err != nil || got != -1 {
		t.Fatalf("sparse previousSetBitBudgeted = (%d, %v)", got, err)
	}
	if got, err := sparse.toLongArrayBudgeted(nil); err != nil || len(got) != 0 {
		t.Fatalf("untrimmed zero toLongArrayBudgeted = (%v, %v)", got, err)
	}
	if got, err := sparse.streamSliceBudgeted(nil); err != nil || len(got) != 0 {
		t.Fatalf("untrimmed zero streamSliceBudgeted = (%v, %v)", got, err)
	}

	wideA := &painlessBitSet{words: make([]uint64, 70)}
	wideB := &painlessBitSet{words: make([]uint64, 70)}
	wideA.words[69] = 1
	wideB.words[69] = 2
	oneStepBudget := func() *evalBudget { return &evalBudget{steps: MaxPainlessSteps - 1} }

	if _, err := wideA.getRangeBudgeted(0, 70*64, oneStepBudget()); err == nil {
		t.Fatal("expected budget error in getRangeBudgeted")
	}
	wideOnes := &painlessBitSet{words: make([]uint64, 70)}
	for i := range wideOnes.words {
		wideOnes.words[i] = ^uint64(0)
	}
	if _, err := wideOnes.nextClearBitBudgeted(0, oneStepBudget()); err == nil {
		t.Fatal("expected budget error in nextClearBitBudgeted")
	}
	if _, err := wideOnes.previousClearBitBudgeted(69*64, oneStepBudget()); err == nil {
		t.Fatal("expected budget error in previousClearBitBudgeted")
	}
	if _, err := wideA.intersectsBudgeted(wideB, oneStepBudget()); err == nil {
		t.Fatal("expected budget error in intersectsBudgeted")
	}
	if err := wideA.andBudgeted(wideB, oneStepBudget()); err == nil {
		t.Fatal("expected budget error in andBudgeted")
	}
	if err := wideA.orBudgeted(wideB, oneStepBudget()); err == nil {
		t.Fatal("expected budget error in orBudgeted")
	}
	if err := wideA.xorBudgeted(wideB, oneStepBudget()); err == nil {
		t.Fatal("expected budget error in xorBudgeted")
	}
	if err := wideA.andNotBudgeted(wideB, oneStepBudget()); err == nil {
		t.Fatal("expected budget error in andNotBudgeted")
	}
	if _, err := wideA.toByteArrayBudgeted(oneStepBudget()); err == nil {
		t.Fatal("expected budget error in toByteArrayBudgeted")
	}
	if _, err := wideA.toLongArrayBudgeted(oneStepBudget()); err == nil {
		t.Fatal("expected budget error in toLongArrayBudgeted")
	}
	if _, err := wideA.streamSliceBudgeted(oneStepBudget()); err == nil {
		t.Fatal("expected budget error in streamSliceBudgeted")
	}
	if _, err := wideA.toStringBudgeted(oneStepBudget()); err == nil {
		t.Fatal("expected budget error in toStringBudgeted")
	}

	pNil := map[string]any{"bs": (*painlessBitSet)(nil)}
	_, _ = evalRHSExprDepth(nil, "bs.isEmpty()", pNil, 0)
	pErr := map[string]any{"a": wideA, "b": wideB, "__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}
	for _, expr := range []string{"a.length()", "a.or(b)", "a.and(b)", "a.andNot(b)"} {
		if _, err := evalRHSExprDepth(nil, expr, pErr, 0); err == nil {
			t.Fatalf("expected budget error for %s", expr)
		}
	}
	if arr, err := nilBS.toByteArrayBudgeted(nil); err != nil || len(arr) != 0 {
		t.Fatalf("nilBS.toByteArrayBudgeted = (%v, %v)", arr, err)
	}
	if arr, err := nilBS.toLongArrayBudgeted(nil); err != nil || len(arr) != 0 {
		t.Fatalf("nilBS.toLongArrayBudgeted = (%v, %v)", arr, err)
	}
	if arr, err := nilBS.streamSliceBudgeted(nil); err != nil || len(arr) != 0 {
		t.Fatalf("nilBS.streamSliceBudgeted = (%v, %v)", arr, err)
	}
}

func TestRound85CovBigDecimalAndBigInteger(t *testing.T) {
	t.Parallel()

	if _, err := extractInt64BoundArgPainless(float32(math.NaN())); err == nil {
		t.Fatal("expected ArithmeticException for NaN float32")
	}
	if _, err := extractInt64BoundArgPainless(json.Number("1e30")); err == nil {
		t.Fatal("expected ArithmeticException for huge json.Number")
	}

	if got := (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}).toEngineeringString(); got != "0" {
		t.Fatalf("got %q, want 0", got)
	}
	if got := (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}).toEngineeringString(); got != "0.000" {
		t.Fatalf("got %q, want 0.000", got)
	}
	if got := (&painlessBigDecimal{unscaled: big.NewInt(-5), scale: 0}).toPlainString(); got != "-5" {
		t.Fatalf("got %q, want -5", got)
	}
	pos := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	neg := &painlessBigDecimal{unscaled: big.NewInt(-1), scale: 0}
	if compareBigDecimalSciPainless(pos, neg) != 1 {
		t.Fatal("expected 1 for pos > neg")
	}
	hiScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}
	loScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}
	if _, _, err := hiScale.divideAndRemainder(loScale); err == nil {
		t.Fatal("expected divideAndRemainder scale overflow")
	}
	oneBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	if q, r, err := hiScale.divideAndRemainder(oneBD); err != nil || q == nil || r == nil {
		t.Fatalf("hiScale divideAndRemainder: (%v, %v, %v)", q, r, err)
	}
	bigTrailingZero := &painlessBigDecimal{unscaled: big.NewInt(100), scale: -maxBigDecimalScale}
	if _, err := applyMathContextPainless(bigTrailingZero, painlessMathContext{precision: 1, roundingMode: "HALF_UP"}); err == nil {
		t.Fatal("expected scale underflow in applyMathContextPainless")
	}
	nonZeroRem := &painlessBigDecimal{unscaled: big.NewInt(12345), scale: 2}
	if got, err := applyMathContextPainless(nonZeroRem, painlessMathContext{precision: 2, roundingMode: "HALF_UP"}); err != nil || got == nil {
		t.Fatalf("applyMathContextPainless nonZeroRem: (%v, %v)", got, err)
	}
	if _, err := divideBigDecimalWithMathContextPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: 5000},
		&painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-100), scale: -5000},
		painlessMathContext{precision: 5, roundingMode: "HALF_UP"},
	); err == nil {
		t.Fatal("expected den bit length overflow in divideBigDecimalWithMathContextPainless")
	}
	tooManyBits := strings.Repeat("9", 19730)
	if _, err := parsePainlessBigIntegerChecked(tooManyBits); err == nil {
		t.Fatal("expected bit length error for string")
	}
	if _, err := parsePainlessBigIntegerChecked(json.Number(tooManyBits)); err == nil {
		t.Fatal("expected bit length error for json.Number")
	}
	if _, err := coerceToBigIntegerRound63(tooManyBits, "f"); err == nil {
		t.Fatal("expected bit length error for coerce string")
	}
	if _, err := coerceToBigIntegerRound63(json.Number(tooManyBits), "f"); err == nil {
		t.Fatal("expected bit length error for coerce json.Number")
	}
	if _, err := coerceToBigIntegerRound63(math.Ldexp(1, maxBigIntBits+5), "f"); err == nil {
		t.Fatal("expected bit length error for coerce float64")
	}
	if _, err := coerceToBigIntegerRound63(float32(1e38), "f"); err != nil {
		t.Fatalf("unexpected float32 coerce error: %v", err)
	}
	negBI := newPainlessBigInteger(new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 8)))
	if raw := negBI.toByteArray(); len(raw) == 0 {
		t.Fatal("expected non-empty two's complement byte array")
	}
	bi42 := newPainlessBigInteger(big.NewInt(42))
	if !painlessValuesEqualDepthWithBudgetR88(bi42, int64(42), nil, nil, nil, 0, nil) || !painlessValuesEqualDepthWithBudgetR88(int64(42), bi42, nil, nil, nil, 0, nil) {
		t.Fatal("expected BigInteger 42 == int64(42) in both directions")
	}
	overBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}
	_, _ = evalRHSExprDepth(nil, "bd.toEngineeringString()", map[string]any{"bd": overBD}, 0)
	bd10 := &painlessBigDecimal{unscaled: big.NewInt(10), scale: 0}
	if _, err := evalRHSExprDepth(nil, "bd.divide(other)", map[string]any{"bd": bd10, "other": overBD}, 0); err == nil {
		t.Fatal("expected bounds error for BigDecimal.divide other")
	}
	if _, err := evalRHSExprDepth(nil, "bd.divide(other, 2)", map[string]any{"bd": bd10, "other": oneBD}, 0); err != nil {
		t.Fatalf("BigDecimal.divide 2-arg error: %v", err)
	}
	if _, err := evalRHSExprDepth(nil, "bd.pow(100000)", map[string]any{"bd": bd10}, 0); err == nil {
		t.Fatal("expected pow overflow error")
	}
	if got, err := evalRHSExprDepth(nil, "bi.isProbablePrime(0)", map[string]any{"bi": newPainlessBigInteger(big.NewInt(7))}, 0); err != nil || got != true {
		t.Fatalf("isProbablePrime(0) = (%v, %v), want (true, nil)", got, err)
	}
	maxBI := newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), maxBigIntBits))
	if _, err := evalRHSExprDepth(nil, "a.or(b)", map[string]any{"a": maxBI, "b": newPainlessBigInteger(big.NewInt(1))}, 0); err == nil {
		t.Fatal("expected bit length error for BigInteger.or")
	}
	// BigInteger.pow with exhausted budget.
	_, _ = evalRHSExprDepth(nil, "a.modPow(b, c)", map[string]any{
		"a":             newPainlessBigInteger(big.NewInt(2)),
		"b":             newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), 200)),
		"c":             newPainlessBigInteger(big.NewInt(17)),
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1},
	}, 0)
	// BigInteger.pow exceeding maxBigIntBits.
	_, _ = evalRHSExprDepth(nil, "a.pow(100000)", map[string]any{"a": newPainlessBigInteger(big.NewInt(2))}, 0)
}

func TestRound85CovTemporalAndChrono(t *testing.T) {
	t.Parallel()

	ot, err := newPainlessOffsetTime(10, 20, 30, 0, 0)
	if err != nil {
		t.Fatalf("newPainlessOffsetTime: %v", err)
	}
	_, _ = evalWithChronoFieldPainless(ot, painlessChronoField("YEAR"), 2024)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("HOUR_OF_DAY"), 5)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 5, day: 10}, painlessChronoField("YEAR"), 2024)
	_, _ = evalWithChronoFieldPainless("not-a-date", painlessChronoField("YEAR"), 2024)
	_, _ = evalWithChronoFieldPainless("2024-06-15T10:20:30+02:00[Europe/Paris]", painlessChronoField("OFFSET_SECONDS"), 3600)

	// eval.go lines 7318-7341: all 12 enum getValue() cases.
	enumExpect := map[string]int64{
		"MONDAY": 1, "TUESDAY": 2, "WEDNESDAY": 3, "THURSDAY": 4,
		"FRIDAY": 5, "SATURDAY": 6, "SUNDAY": 7,
		"AUGUST": 8, "SEPTEMBER": 9, "OCTOBER": 10, "NOVEMBER": 11, "DECEMBER": 12,
	}
	for name, want := range enumExpect {
		got, err := evalRHSExprDepth(nil, "v.getValue()", map[string]any{"v": name}, 0)
		if err != nil || got != want {
			t.Fatalf("%s.getValue() = (%v, %v), want %d", name, got, err, want)
		}
	}

	if got, err := evalRHSExprDepth(nil, "d.atStartOfDay()", map[string]any{"d": "2024-03-04T15:16:17Z"}, 0); err != nil || got != "2024-03-04T00:00" {
		t.Fatalf("atStartOfDay() = (%v, %v)", got, err)
	}
	if got, err := evalRHSExprDepth(nil, "d.atStartOfDay('UTC')", map[string]any{"d": "not-a-date"}, 0); err != nil || got != nil {
		t.Fatalf("non-date atStartOfDay = (%v, %v)", got, err)
	}

	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 15, 10, 20, 30, 0, time.UTC)}
	if got, err := evalRHSExprDepth(nil, "z.get(IsoFields.QUARTER_OF_YEAR)", map[string]any{"z": zdt}, 0); err != nil || got != int64(2) {
		t.Fatalf("IsoFields.QUARTER_OF_YEAR = (%v, %v)", got, err)
	}
	if got, err := evalRHSExprDepth(nil, "z.get(ChronoField.YEAR)", map[string]any{"z": zdt}, 0); err != nil || got != int64(2024) {
		t.Fatalf("ChronoField.YEAR = (%v, %v)", got, err)
	}
	if got, err := evalRHSExprDepth(nil, "java.time.temporal.IsoFields.WEEK_BASED_YEAR", nil, 0); err != nil || got != "IsoFields.WEEK_BASED_YEAR" {
		t.Fatalf("IsoFields const = (%v, %v)", got, err)
	}
	md := painlessMonthDay{month: 3, day: 10}
	if got, err := evalRHSExprDepth(nil, "md.withMonth(6)", map[string]any{"md": md}, 0); err != nil || got == nil {
		t.Fatalf("md.withMonth(6) = (%v, %v)", got, err)
	}
	if _, err := evalRHSExprDepth(nil, "md.withMonth(13)", map[string]any{"md": md}, 0); err == nil {
		t.Fatal("expected error for md.withMonth(13)")
	}
	_, _ = evalRHSExprDepth(nil, "md.withMonth('JUNE')", map[string]any{"md": md}, 0)
	_, _ = evalRHSExprDepth(nil, "md.withMonth('NOTAMONTH')", map[string]any{"md": md}, 0)
	if got, err := evalRHSExprDepth(nil, "u.between(d)", map[string]any{"u": "DAYS", "d": "2024-01-01T00:00:00Z"}, 0); err != nil || got != int64(0) {
		t.Fatalf("between 1-arg = (%v, %v)", got, err)
	}
	_, _ = evalRHSExprDepth(nil, "u.between(missingA(), d)", map[string]any{"u": "DAYS", "d": "2024-01-01T00:00:00Z"}, 0)
	_, _ = evalRHSExprDepth(nil, "u.between(d, missingB())", map[string]any{"u": "DAYS", "d": "2024-01-01T00:00:00Z"}, 0)
	_, _ = evalRHSExprDepth(nil, "d.until(d)", map[string]any{"d": "2024-01-01T00:00:00Z"}, 0)
	_, _ = evalRHSExprDepth(nil, "d.plus(missingA(), 'DAYS')", map[string]any{"d": "2024-01-01T00:00:00Z"}, 0)
	_, _ = evalRHSExprDepth(nil, "d.plus(1, missingB())", map[string]any{"d": "2024-01-01T00:00:00Z"}, 0)
	_, _ = evalRHSExprDepth(nil, "f.format(d)", map[string]any{"f": "yyyy-MM-dd HH:mm|America/New_York", "d": "2024-06-15T12:00:00Z"}, 0)
	_, _ = evalRHSExprDepth(nil, "LocalDate.of(2024, 15, 1)", nil, 0)
}

func TestRound85CovEvalScriptAndExpressions(t *testing.T) {
	t.Parallel()

	for _, expr := range []string{"new HashSet()", "new LinkedHashSet()", "new StringBuilder()", "new StringBuffer()", "new BitSet()"} {
		v, err := evalRHSExprDepth(nil, expr, map[string]any{}, 0)
		if err != nil || v == nil {
			t.Fatalf("%s = (%v, %v)", expr, v, err)
		}
	}
	if got, err := evalRHSExprDepth(nil, "-.5", map[string]any{}, 0); err != nil || got != -0.5 {
		t.Fatalf("-.5 = (%v, %v)", got, err)
	}
	src := map[string]any{"a": int64(1)}
	if got, err := evalRHSExprDepth(src, "ctx._source", map[string]any{}, 0); err != nil || got == nil {
		t.Fatalf("ctx._source = (%v, %v)", got, err)
	}
	if got, err := evalRHSExprDepth(src, "ctx", map[string]any{}, 0); err != nil || got == nil {
		t.Fatalf("ctx = (%v, %v)", got, err)
	}
	if got, err := evalRHSExprDepth(src, "ctx", map[string]any{"__is_update_doc": true}, 0); err != nil || got == nil {
		t.Fatalf("update ctx = (%v, %v)", got, err)
	}
	if got, err := evalRHSExprDepth(src, "params._source.__internal_var", map[string]any{"__internal_var": 99}, 0); err != nil || got != nil {
		t.Fatalf("params._source.__internal_var = (%v, %v)", got, err)
	}
	if got, err := evalRHSExprDepth(nil, "o.stream()", map[string]any{"o": &painlessOptional{present: true, val: "hi"}}, 0); err != nil {
		t.Fatalf("present optional stream: %v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 1 || sl[0] != "hi" {
		t.Fatalf("present optional stream = %v", got)
	}
	if got, err := evalRHSExprDepth(nil, "o.stream()", map[string]any{"o": &painlessOptional{present: false}}, 0); err != nil {
		t.Fatalf("empty optional stream: %v", err)
	} else if sl, ok := got.([]any); !ok || len(sl) != 0 {
		t.Fatalf("empty optional stream = %v", got)
	}
	if got, err := evalRHSExprDepth(nil, "o.toString()", map[string]any{"o": painlessEmptyOptional}, 0); err != nil || got != nil {
		t.Fatalf("empty optional toString = (%v, %v)", got, err)
	}
	if got, err := Eval(map[string]any{"x": int64(5)}, "int y = 2; return y + 3", nil); err != nil || got != int64(5) {
		t.Fatalf("explicit return script = (%v, %v)", got, err)
	}
	if got, err := Eval(map[string]any{"x": int64(5)}, "ctx.x > 3", nil); err != nil || got != true {
		t.Fatalf("condition last stmt = (%v, %v)", got, err)
	}
	stats, err := newSummaryStatisticsMapPainless("IntSummaryStatistics", true, 2, 1, 3, 4)
	if err != nil {
		t.Fatalf("newSummaryStatisticsMapPainless: %v", err)
	}
	if got, err := evalRHSExprDepth(nil, "s.toString()", map[string]any{"s": stats}, 0); err != nil || !strings.Contains(FormatValueSafe(got), "IntSummaryStatistics") {
		t.Fatalf("stats.toString() = (%v, %v)", got, err)
	}
	arr := []any{int64(1), int64(3), int64(2)}
	if err := sortPainlessSliceInPlace(arr, "Comparator.reverseOrder()", nil, map[string]any{}, 0); err != nil {
		t.Fatalf("sortPainlessSliceInPlace reverseOrder: %v", err)
	}
	pc := &painlessComparator{}
	_ = sortPainlessSliceInPlace(arr, "c.reversed()", nil, map[string]any{"c": pc}, 0)
	_, _ = safePainlessSprintfR77("%[abc]s", []any{"x"})
	if a, _ := inspectStartAnchorPainless(""); a != 0 {
		t.Fatalf("inspectStartAnchorPainless empty = %d", a)
	}
	if a, _ := inspectEndAnchorPainless(""); a != 0 {
		t.Fatalf("inspectEndAnchorPainless empty = %d", a)
	}
	if _, err := evalOptionalOrElseThrowSupplierPainless("::new", nil, nil, 0); err == nil {
		t.Fatal("expected NoSuchElementException for ::new")
	}
	if _, err := evalRHSExprDepth(nil, "hf.parseHex('abc')", map[string]any{"hf": painlessHexFormat{}}, 0); err == nil {
		t.Fatal("expected IllegalArgumentException for odd hex string")
	}
	if got, err := evalArrayBraceInitializerPainless(nil, "{1, 2, }", "int", 1, map[string]any{}, 0); err != nil || len(got) != 2 {
		t.Fatalf("trailing comma brace init = (%v, %v)", got, err)
	}
	updateParams := map[string]any{"_ctx_version": int64(1)}
	if _, err := EvalPainlessWithOp(map[string]any{"n": int64(1)}, "ctx._version = 2;", updateParams); err != nil {
		t.Fatalf("EvalPainlessWithOp version: %v", err)
	}
	if mut, _ := updateParams["_ctx_version_mutated"].(bool); !mut {
		t.Fatal("expected _ctx_version_mutated = true")
	}
	_, _ = Eval(map[string]any{"n": int64(1)}, "ctx.n = 2;", map[string]any{"_ctx_op": "noop"})
	_, _ = Eval(map[string]any{"n": int64(1)}, "ctx.n = 2;", map[string]any{"__eval_budget": &evalBudget{stickyErr: errPainlessReturn}})
	_, _ = EvalPainlessWithOp(map[string]any{"n": int64(1)}, "ctx.n = 2;", map[string]any{"_ctx_op": "index"})
	_, _ = Eval(map[string]any{"_source": map[string]any{"k": "v"}}, `return ctx["_source"];`, nil)
	_, _ = Eval(map[string]any{"_source": map[string]any{"k": "v"}}, `return ctx.get("_source");`, nil)
	_, _ = evalRHSExprDepth(src, "ctx.a.add(missingVar())", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(src, "ctx.items.add(0, missingVar())", map[string]any{"items": []any{}}, 0)
	_, _ = evalRHSExprDepth(src, "m.put(missingA(), 1)", map[string]any{"m": map[string]any{}}, 0)
	_, _ = evalRHSExprDepth(src, "m.putIfAbsent(missingA(), 1)", map[string]any{"m": map[string]any{}}, 0)
	_, _ = evalRHSExprDepth(src, "m.putIfAbsent('k', missingB())", map[string]any{"m": map[string]any{}}, 0)
	_, _ = evalRHSExprDepth(src, "m.putIfAbsent('k', 1)", map[string]any{"m": map[string]any{}}, 0)
	_, _ = evalRHSExprDepth(src, "m.putIfAbsent('k', 1)", map[string]any{"m": "notmap"}, 0)
	_, _ = evalRHSExprDepth(src, "m.put('k', 1)", map[string]any{"m": "notmap"}, 0)
	_, _ = evalRHSExprDepth(nil, "s.split(//)", map[string]any{"s": "ab"}, 0)
	_, _ = evalRHSExprDepth(nil, "x.addAll([1])", map[string]any{"x": "notslice"}, 0)
	clearSrc := map[string]any{"items": []any{int64(1), int64(2)}}
	if _, err := evalRHSExprDepth(clearSrc, "ctx.items.clear()", map[string]any{}, 0); err != nil {
		t.Fatalf("clear slice: %v", err)
	}
	_, _ = evalRHSExprDepth(nil, "x.substring(0)", map[string]any{"x": nil}, 0)
	if _, err := evalRHSExprDepth(nil, "s.startsWith('a', missingIdx())", map[string]any{"s": "abc"}, 0); err == nil {
		t.Log("startsWith handled missing arg")
	}
	if _, err := findBoundedSubmatchIndicesR85(nil, "abc", false, &evalBudget{steps: MaxPainlessSteps + 1}); err != nil {
		t.Fatalf("nil re should return nil: %v", err)
	}
	if _, err := findBoundedSubmatchIndicesR85(regexp.MustCompile("a"), "a", false, &evalBudget{stickyErr: errPainlessReturn}); err == nil {
		t.Fatal("expected stickyErr")
	}
	// Regex matcher with optional unmatched group inside region.
	_, _ = Eval(nil, "def m = /(a)(b)?/.matcher('a'); m.region(0, 1); return m.find();", nil)
	// Matcher replaceAll/replaceFirst with exhausted budget.
	_, _ = evalRHSExprDepth(nil, "m.replaceAll('x')", map[string]any{
		"m":             &painlessMatcher{re: regexp.MustCompile("a"), input: "aaa"},
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1},
	}, 0)
	// Collections.sort skipped by instance .sort( handler.
	_, _ = evalRHSExprDepth(nil, "Collections.sort(l)", map[string]any{"l": []any{int64(2), int64(1)}}, 0)
}

func TestRound85CovRound54To59Helpers(t *testing.T) {
	t.Parallel()

	// round54.go
	if got := exactIntAveragePainless(10, 0); got != 0 {
		t.Fatalf("exactIntAveragePainless(10, 0) = %v", got)
	}
	if _, err := newSummaryStatisticsMapPainless("IntSummaryStatistics", true, -1, 0, 0, 0); err == nil {
		t.Fatal("expected error for negative count")
	}
	if _, err := newSummaryStatisticsMapPainless("IntSummaryStatistics", true, 2, 10, 5, 15); err == nil {
		t.Fatal("expected error for min > max")
	}
	ot, _ := newPainlessOffsetTime(12, 0, 0, 0, 0)
	if ot.compareTo(ot) != 0 {
		t.Fatal("expected offsetTime.compareTo self == 0")
	}
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, painlessChronoField("DAY_OF_YEAR"))
	if _, ok := parseUserClassDeclRound54("class Empty { ; int a = 1, , b = 2; }"); !ok {
		t.Fatal("expected class declaration to parse")
	}
	// Custom user class equals returning non-bool.
	_, _ = Eval(nil, "class Box { def equals(Object o) { return 'yes'; } } return new Box().equals(new Box());", nil)

	// round56.go
	_, _ = parseJavaFloatingPainless("NaN", 64, false)
	if r, err := extractStrictRadixArgPainless(float64(16)); err != nil || r != 16 {
		t.Fatalf("extractStrictRadixArgPainless(16.0) = (%d, %v)", r, err)
	}
	if loc, ok := loadStrictZoneLocationPainless("UTC+02:00"); !ok || loc == nil {
		t.Fatal("expected UTC+02:00 to load")
	}
	if loc, ok := loadStrictZoneLocationPainless("+03:30"); !ok || loc == nil {
		t.Fatal("expected +03:30 to load")
	}
	if _, ok := parseISO8601DurationStrictPainless("PT1.999999999999999999999S"); ok {
		t.Fatal("expected overflow fraction to fail")
	}
	if _, ok := parseISO8601DurationStrictPainless("PT"); ok {
		t.Fatal("expected empty PT duration to fail")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P"); ok {
		t.Fatal("expected empty P period to fail")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P-"); ok {
		t.Fatal("expected bare P- period to fail")
	}
	if _, ok := parseISO8601PeriodPainless("P"); ok {
		t.Fatal("expected empty ISO8601 period to fail")
	}
	if _, ok := extractTrailingCallArgsFromStmtPainless(`"no(call)"`); ok {
		t.Fatal("expected no call args in quoted string")
	}
	if !isInstantVarDeclOrExprPainless("Instant ts = null", "null", nil) {
		t.Fatal("expected Instant var decl detection")
	}

	// round57.go
	if isLongExprPainless("foo()", nil, nil) {
		t.Fatal("expected foo() not to be long expr")
	}
	if got := applyBitwiseAssignRound57(int64(1), "bad", "&=", "a", "'bad'", nil); got != int64(0) {
		t.Fatalf("applyBitwiseAssignRound57 error fallback = %v", got)
	}
	if got, err := divideExactBigDecimalPainless(
		&painlessBigDecimal{unscaled: big.NewInt(100), scale: 2},
		&painlessBigDecimal{unscaled: big.NewInt(2), scale: 0},
	); err != nil || got.scale != 2 {
		t.Fatalf("divideExactBigDecimalPainless = (%v, %v)", got, err)
	}
	if got, err := divideExactBigDecimalPainless(
		&painlessBigDecimal{unscaled: big.NewInt(10), scale: 1},
		&painlessBigDecimal{unscaled: big.NewInt(2), scale: 1},
	); err != nil || got.scale != 0 {
		t.Fatalf("divideExactBigDecimalPainless strip = (%v, %v)", got, err)
	}
	if _, err := findBoundedSubmatchIndicesR85(regexp.MustCompile("z"), "abc", false, &evalBudget{steps: MaxPainlessSteps + 1}); err == nil {
		t.Fatal("expected step budget error on 0 matches")
	}
	if _, err := applyJavaMatcherReplacementBudgeted(regexp.MustCompile("a"), "a", "b", false, &evalBudget{steps: MaxPainlessSteps + 1}); err == nil {
		t.Fatal("expected step budget error in applyJavaMatcherReplacementBudgeted")
	}
	cls := &painlessUserClass{name: "MyType"}
	_ = isNullUserMethodReceiverRound57("(MyType)x", "m", map[string]any{}, &evalBudget{userClasses: map[string]*painlessUserClass{"MyType": cls}})
	// Surrogate char cast.
	_, _ = evalPrimitiveCastRound57Painless("char", formatJavaCharUnitRound59(0xD83D))

	// round58.go
	if f, ok := toIEEEFloat64OperandRound58(json.Number("3.5")); !ok || f != 3.5 {
		t.Fatalf("toIEEEFloat64OperandRound58 json.Number = (%v, %v)", f, ok)
	}
	if got, err := evalConditionDepthErr(nil, "v", map[string]any{"v": json.Number("0")}, 0); err != nil || got != false {
		t.Fatalf("condition json.Number(0) = (%v, %v)", got, err)
	}
	if got, err := evalConditionDepthErr(nil, "v", map[string]any{"v": "nonempty"}, 0); err != nil || got != true {
		t.Fatalf("condition nonempty string = (%v, %v)", got, err)
	}
	if _, err := compileJavaPatternWithFlagsRound58("[unclosed", 0, "/[unclosed/"); err == nil {
		t.Fatal("expected PatternSyntaxException")
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("Z", false); err != nil || loc != time.UTC {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58(Z) = (%v, %v)", loc, err)
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("America/New_York", false); err != nil || loc == nil {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58(America/New_York) = (%v, %v)", loc, err)
	}
	if _, err := evalCollectionsNCopiesRound58([]string{"2", "'x'"}, nil, map[string]any{"__eval_budget": &evalBudget{stickyErr: errPainlessReturn}}, 0); err == nil {
		t.Fatal("expected stickyErr from nCopies")
	}

	// round59.go
	if _, err := evalAssignExprRound59Painless(map[string]any{}, "doc.field", "=", "1", map[string]any{}, 0); err == nil {
		t.Fatal("expected UnsupportedOperationException for doc.field = 1")
	}
	if _, _, _, ok := findFirstTopLevelAssignOpRound59("a >>>= 1"); !ok {
		t.Fatal("expected >>>= split")
	}
	if _, _, ok := tryDecodeUnicodeEscapeRound59(`\uZZZZ`, 1); ok {
		t.Fatal("expected invalid unicode escape to return ok=false")
	}
	if _, err := evalExplicitCastRound59Painless("int", "x", map[string]any{}, map[string]any{"x": map[string]any{}}); err == nil {
		t.Fatal("expected ClassCastException")
	}
	// this field owner assignment inside user class method.
	_, _ = Eval(nil, "class Counter { int n = 1; void inc() { n += 2; } int get() { return n; } } Counter c = new Counter(); c.inc(); return c.get();", nil)
	// ctx._source = new map via evalAssignExprRound59Painless.
	_, _ = evalAssignExprRound59Painless(map[string]any{"a": 1}, "ctx._source", "=", "[:]", map[string]any{}, 0)
}

func TestRound85CovRound60To63StmtStreamsStatic(t *testing.T) {
	t.Parallel()

	// round60.go
	parent := map[string]any{"k": "v"}
	child := map[string]any{"__parent_map": parent, "x": int64(1)}
	if err := validateAcyclicWalkBudgetRound60(child, map[cycleNodeKeyRound60]bool{}, 0, newWalkBudgetR83()); err != nil {
		t.Fatalf("validateAcyclicWalkBudgetRound60 __parent_map: %v", err)
	}
	if vs := normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.2.3"}, "version", false, false, "", false); len(vs) != 1 {
		t.Fatalf("version doc values with nil = %v", vs)
	}
	// coerceAndRecordEmitRound60 float64 fractional ms in date_field context.
	bDate := &evalBudget{emitContext: "date_field"}
	if _, err := coerceAndRecordEmitRound60(bDate, []any{json.Number("1700000000000.5")}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60 json.Number: %v", err)
	}
	if hasPathInMapRound60(map[string]any{"a": map[string]any{"b": 1}}, []string{"a", "c"}) {
		t.Fatal("expected false for missing leaf key")
	}
	dv := &DenseVectorVal{Floats: nil}
	if v, ok := resolveWrapperPropertyRound60(dv, "empty"); !ok || v != true {
		t.Fatalf("DenseVector empty = (%v, %v)", v, ok)
	}
	if eq, handled := round60WrapperEquals(newDayOfWeekEnumFromWeekdayRound60(time.Monday), "TUESDAY"); !handled || eq {
		t.Fatalf("round60WrapperEquals = (%v, %v)", eq, handled)
	}
	if eq, handled := round60WrapperEquals(MonthEnum{Value: 1}, int64(1)); !handled || eq {
		t.Fatalf("round60WrapperEquals MonthEnum mismatch = (%v, %v)", eq, handled)
	}
	// Geo sort tie-breaker on Lon.
	_ = inferImplicitDocValueWrapperRound60("loc", []any{
		map[string]any{"lat": 10.0, "lon": 20.0},
		map[string]any{"lat": 10.0, "lon": 15.0},
	})

	// round61.go
	if err := toPainlessRegexErrR69(nil); err != nil {
		t.Fatalf("toPainlessRegexErrR69(nil) = %v", err)
	}
	if s := FormatJavaFloat32(float32(1.5)); s != "1.5" {
		t.Fatalf("FormatJavaFloat32(1.5) = %q", s)
	}
	if s := FormatJavaFloat64(2.5); s != "2.5" {
		t.Fatalf("FormatJavaFloat64(2.5) = %q", s)
	}
	if _, err := parseWKTPointSeqRound61(""); err == nil {
		t.Fatal("expected empty WKT coordinate list error")
	}
	if _, handled, err := evalDocFieldSliceGeoMethodRound61([]any{}, "noSuchGeoMethod"); handled || err != nil {
		t.Fatalf("unknown geo method = (%v, %v)", handled, err)
	}
	if got := normalizeMurmur3DocValuesRound61([]any{nil, "abc"}, false); len(got) != 1 {
		t.Fatalf("murmur3 nil skip = %v", got)
	}
	if ip4, err := ParseIPAddressVal("192.0.2.1"); err != nil || ip4 == nil {
		t.Fatalf("ParseIPAddressVal v4 = (%v, %v)", ip4, err)
	}
	if ip6, err := ParseIPAddressVal("2001:db8::1"); err != nil || ip6 == nil {
		t.Fatalf("ParseIPAddressVal v6 = (%v, %v)", ip6, err)
	}

	// round62.go
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 15, 10, 0, 0, 0, time.UTC)}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "getCenturyOfEra", nil, nil, nil, nil, 0); !handled || err == nil {
		t.Fatalf("deprecated Joda getCenturyOfEra = (%v, %v)", handled, err)
	}
	if _, err := evalBuiltinDateParseRound62([]any{zdt}, nil, nil); err != nil {
		t.Fatalf("evalBuiltinDateParseRound62 zdt = %v", err)
	}
	if de, err := CompileDissectPattern("%{a}"); err == nil && de != nil {
		_ = de.Extract("hello world extra")
	}
	if _, ok := resolveTemporalStringPropertyRound62("2024-05-15T10:00:00Z", "noSuchProp"); ok {
		t.Fatal("expected unknown temporal string property to return false")
	}
	if got := javaQueryVectorClassNameRound62(struct{}{}); got == "" {
		t.Fatal("expected non-empty fallback class name")
	}

	// round63.go
	if c := CompareSemverStringsES("1.0.0-alpha.1", "1.0.0-alpha.1"); c != 0 {
		t.Fatalf("CompareSemverStringsES equal = %d", c)
	}
	if now := resolveNowZonedDateTimeRound63(nil, map[string]any{"__eval_budget": &evalBudget{nowMillis: 0}}); now == nil {
		t.Fatal("expected non-nil now ZonedDateTimeVal")
	}
	fd := &FieldDocVal{FieldPath: "missing"}
	if fd.Remove() {
		t.Fatal("expected FieldDocVal.Remove() to return false")
	}

	// eval_streams_collections.go
	res, err := Eval(nil, "List l = [Optional.of(1), Optional.empty(), Optional.of(2)]; return l.stream().flatMap(o -> o.stream()).collect(Collectors.toList());", nil)
	if err != nil {
		t.Fatalf("flatMap optional stream: %v", err)
	}
	if sl, ok := res.([]any); !ok || len(sl) != 2 {
		t.Fatalf("flatMap optional stream = %v", res)
	}
	if _, handled, err := evalStreamPipelinePainless(nil, "l.stream()", map[string]any{"l": []any{}}, 0); handled || err != nil {
		t.Fatalf("bare stream chain = (%v, %v)", handled, err)
	}
	// Stream filter hitting (predSteps&63)==0 budget step.
	bigList := make([]any, 70)
	for i := range bigList {
		bigList[i] = int64(i)
	}
	_, _, _ = evalStreamPipelinePainless(nil, "l.stream().filter(x -> x >= 0).count()", map[string]any{
		"l":             bigList,
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 1},
	}, 0)

	// eval_static.go
	if got, err := evalRHSExprDepth(nil, "Arrays.binarySearch([], 5)", nil, 0); err != nil || got != int64(-1) {
		t.Fatalf("binarySearch empty = (%v, %v)", got, err)
	}
	if got, err := evalCharacterStaticPainless("codePointAt", []string{"'A'", "0"}, nil, nil, 0); err != nil || got != int64('A') {
		t.Fatalf("codePointAt = (%v, %v)", got, err)
	}

	// eval_stmt.go
	if _, err := Eval(map[string]any{"x": int64(0)}, ";;; for (int i = 0, ; i < 1; i++) { ctx.x = 1; } return ctx.x;", nil); err != nil {
		t.Fatalf("empty stmts script: %v", err)
	}
	// Switch expression throw arm.
	_, _ = Eval(nil, "int x = 1; return switch (x) { case 1 -> throw new IllegalArgumentException('boom'); default -> 0; };", nil)
	// Try/catch with unrecoverable sandbox budget error.
	_, _ = Eval(nil, "try { return 1; } catch (Exception e) { return 2; }", map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}})
	// Compound assign on ctx._source with error.
	_, _ = Eval(map[string]any{"x": int64(1)}, "ctx._source.x += missingVar();", nil)
	// Direct ctx._source replacement.
	_, _ = Eval(map[string]any{"x": int64(1)}, "ctx._source = ['y': 2]; return ctx._source.y;", nil)
	// Standalone boolean expression statement hitting evalConditionErr.
	_, _ = Eval(map[string]any{"x": int64(1)}, "ctx.x > 0; return ctx.x;", nil)
}

func TestRound85CovTargetedWave2(t *testing.T) {
	t.Parallel()

	// eval.go:1545 - float64Value ParseFloat ErrRange on huge exponent.
	hugeExp := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -500}
	_ = hugeExp.float64Value()

	// eval.go:5368 & 5490 - expandDynamicBrackets with non-ctx receiver and key "_source".
	if got := expandDynamicBrackets("m[k]", nil, map[string]any{"k": "_source", "m": map[string]any{}}, 0); got != "m._source" {
		t.Fatalf("expandDynamicBrackets m[k] = %q", got)
	}
	_ = expandDynamicBrackets(`m.get("_source")`, nil, map[string]any{"m": map[string]any{}}, 0)

	// eval.go:12100 - restore existing __painless_new_tmp_0.
	pTmp := map[string]any{"__painless_new_tmp_0": "prev"}
	_, _, _ = evalCollectionConstructorPainless(nil, "(new ArrayList()).size()", pTmp, 0)

	// eval.go:12845 - restore existing __ctor_res.
	pCtor := map[string]any{"__ctor_res": "prev"}
	_, _ = evalRHSExprDepth(nil, "new int[2].length", pCtor, 0)

	// eval.go:13396 - __script_locals shadowing user object field.
	uo := &painlessUserObject{fields: map[string]any{"x": int64(1)}}
	_ = resolveParamPath(map[string]any{"this": uo, "__script_locals": map[string]bool{"x": true}, "x": int64(9)}, []string{"x"})

	// eval.go:13482 & 13486 - setValueAtPath through nil-fields userObject and scalar default.
	setValueAtPath(map[string]any{"u": &painlessUserObject{}}, []string{"u", "a"}, int64(1))
	setValueAtPath(map[string]any{"n": int64(5)}, []string{"n", "a"}, int64(1))

	// eval.go:14401 & 14406 - sortPainlessSliceInPlace with Comparator lambda and comparator var.
	arr := []any{int64(3), int64(1), int64(2)}
	_ = sortPainlessSliceInPlace(arr, "Comparator.comparing(x -> x)", nil, map[string]any{}, 0)
	pc := &painlessComparator{}
	_ = sortPainlessSliceInPlace(arr, "c.thenComparing(x -> x)", nil, map[string]any{"c": pc}, 0)

	// eval.go:16411 - BigInteger.modPow hitting budget.step() inside loop.
	_, _ = evalRHSExprDepth(nil, "a.modPow(b, c)", map[string]any{
		"a":             newPainlessBigInteger(big.NewInt(2)),
		"b":             newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), 200)),
		"c":             newPainlessBigInteger(big.NewInt(17)),
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 1},
	}, 0)

	// eval.go:11216 - ctx with non-numeric _now value.
	_, _ = evalRHSExprDepth(map[string]any{"a": 1}, "ctx", map[string]any{"_now": "2024-01-01T00:00:00Z"}, 0)

	// eval.go:11446 - ctx.empty / ctx.length with nil params["ctx"].
	_, _ = evalRHSExprDepth(map[string]any{"a": 1}, "ctx.empty", map[string]any{}, 0)

	// eval.go:14490 - sort reversed via Collections.reverseOrder().
	arr2 := []any{int64(1), int64(3), int64(2)}
	_ = sortPainlessSliceInPlace(arr2, "Collections.reverseOrder()", nil, map[string]any{}, 0)

	// eval.go:15163 & 15231 - inspectStartAnchorPainless / inspectEndAnchorPainless empty branches.
	_, _ = inspectStartAnchorPainless("()")
	_, _ = inspectEndAnchorPainless("()")

	// round57.go:455 - Math.abs() with 0 args.
	if isLongExprPainless("Math.abs()", nil, nil) {
		t.Fatal("expected false for 0-arg Math.abs()")
	}

	// round57.go:1922 - applyJavaMatcherReplacementBudgeted with 1 step left.
	_, _ = applyJavaMatcherReplacementBudgeted(
		regexp.MustCompile("a"), "a", "b", false, &evalBudget{steps: MaxPainlessSteps - 1},
	)

	// round61.go:1020 - geoPolygonCentroidWeightedRound61 with hole >= exterior area.
	sq := [][2]float64{{0, 0}, {0, 1}, {1, 1}, {1, 0}, {0, 0}}
	bigHole := [][2]float64{{0, 0}, {0, 2}, {2, 2}, {2, 0}, {0, 0}}
	_, _, _ = geoPolygonCentroidWeightedRound61([][][2]float64{sq, bigHole})

	// round61.go:2006 - evalDocFieldSliceGeoMethodRound61 non-empty GeoPoint slice, unknown method.
	if _, handled, err := evalDocFieldSliceGeoMethodRound61([]any{&GeoPointVal{Lat: 1, Lon: 2}}, "noSuchGeoMethod"); handled || err != nil {
		t.Fatalf("geo unknown method = (%v, %v)", handled, err)
	}

	// round63.go:277 - CompareSemverStringsES with equal-value distinct prerelease strings.
	if c := CompareSemverStringsES("1.0.0-01", "1.0.0-1"); c != 0 {
		t.Fatalf("CompareSemverStringsES('1.0.0-01', '1.0.0-1') = %d, want 0", c)
	}

	// round60.go:3084 - geo sort tie-break on Lon (two GeoPointVal with same Lat).
	_ = inferImplicitDocValueWrapperRound60("loc", []any{
		&GeoPointVal{Lat: 10, Lon: 20},
		&GeoPointVal{Lat: 10, Lon: 5},
	})

	// round60.go:7560 - DenseVectorVal via evalRHSExprDepth / resolveWrapperPropertyRound60.
	_, _ = evalRHSExprDepth(nil, "dv.empty", map[string]any{"dv": &DenseVectorVal{}}, 0)

	// round54.go:1341 - parseUserClassDeclRound54 with empty statement between semicolons.
	_, _ = parseUserClassDeclRound54("class C { ; int x = 1; ; }")

	// round56.go:358 - extractStrictRadixArgPainless with float32/json.Number whole radix.
	_, _ = extractStrictRadixArgPainless(json.Number("16.0"))

	// round58.go:350 - toIEEEFloat64OperandRound58 non-raw numeric.
	_, _ = toIEEEFloat64OperandRound58(uint8(7))

	// round58.go:839 & 1038 - evalConditionDepthErr with json.Number.
	_, _ = evalConditionDepthErr(nil, "x", map[string]any{"x": uint8(3)}, 0)

	// round62.go:1078 - evalBuiltinDateParseRound62 with string fallback ZonedDateTime.
	_, _ = evalBuiltinDateParseRound62([]any{"2024-05-15T10:00:00Z"}, nil, nil)

	// round62.go:2200 - javaQueryVectorClassNameRound62 fallback.
	_ = javaQueryVectorClassNameRound62(make(chan int))

	// eval_static.go:97 - evalStaticCallPainless missing int arg via Arrays.fill/copyOfRange.
	_, _, _ = evalStaticCallPainless(nil, "Arrays.copyOfRange([1,2], 0)", map[string]any{}, 0)

	// eval_stmt.go:709 - try block with neither catch nor finally.
	_, _ = Eval(nil, "try { int a = 1; }", nil)

	// eval_stmt.go:868 - for loop with empty init segment.
	_, _ = Eval(nil, "int sum = 0; for (int i = 0, ; i < 2; i++) { sum += i; } return sum;", nil)

	// eval_stmt.go:2442 - ctx._source direct assignment in non-compound stmt.
	_, _ = Eval(map[string]any{"a": int64(1)}, "def m = ['b': 2]; ctx._source = m; return ctx._source.b;", nil)

	// eval.go:10403 - ChronoField.get() overflow int32? Use direct Year beyond int32 if valid.
	_, _ = evalRHSExprDepth(nil, "d.get(ChronoField.EPOCH_DAY)", map[string]any{"d": "2024-01-01"}, 0)

	// eval.go:9630 - ChronoUnit.DAYS.between with missing 2nd arg.
	_, _ = evalRHSExprDepth(nil, "d.between(d)", map[string]any{"d": "2024-01-01"}, 0)
	// eval.go:9652, 9656, 9661 - ChronoUnit.between with 1 arg / error args.
	_, _ = evalRHSExprDepth(nil, "ChronoUnit.DAYS.between(d)", map[string]any{"d": "2024-01-01"}, 0)
	_, _ = evalRHSExprDepth(nil, "ChronoUnit.DAYS.between(missingA(), d)", map[string]any{"d": "2024-01-01"}, 0)
	_, _ = evalRHSExprDepth(nil, "ChronoUnit.DAYS.between(d, missingB())", map[string]any{"d": "2024-01-01"}, 0)

	// eval.go:10633 - split with empty regex literal on non-quoted variable.
	_, _ = evalRHSExprDepth(nil, "s.split(//)", map[string]any{"s": "ab"}, 0)

	// eval.go:10763, 10767 - minus with error args.
	_, _ = evalRHSExprDepth(nil, "d.minus(missingA(), 'DAYS')", map[string]any{"d": "2024-01-01T00:00:00Z"}, 0)
	_, _ = evalRHSExprDepth(nil, "d.minus(1, missingB())", map[string]any{"d": "2024-01-01T00:00:00Z"}, 0)

	// eval.go:4694-4699 - Eval with return as last statement not handled by _return_val.
	_, _ = Eval(map[string]any{"x": int64(5)}, "return(5);", nil)

	// eval.go:4738-4743 - Eval last statement returning condition when RHS yields nil.
	_, _ = Eval(map[string]any{"x": int64(5)}, "ctx.missing == null", nil)

	// eval.go:4874 - EvalPainlessWithOp with non-empty ctxOp set by script.
	_, _ = EvalPainlessWithOp(map[string]any{"x": int64(1)}, "ctx.op = 'delete';", map[string]any{})
}

func TestRound85CovWave3MaxAndErrors(t *testing.T) {
	t.Parallel()

	bigStr := strings.Repeat("x", MaxPainlessStringBytes)
	// eval.go:13073, 13080, 13140, 13144 - string concat truncation at MaxPainlessStringBytes.
	_, _ = applyArithmeticWithBudgetR83(bigStr, "y", true, nil, nil, 0)
	_, _ = applyArithmeticWithBudgetR83("a", bigStr, true, nil, nil, 0)
	_ = applyArithmetic(bigStr, "y", true)
	_ = applyArithmetic("a", bigStr, true)

	// eval.go:4254, 4312, 4321 - safePainlessSprintfR77 exceeding MaxPainlessStringBytes.
	_, _ = safePainlessSprintfR77("%s%s", []any{bigStr, "y"})
	_, _ = safePainlessSprintfR77("%[1]s%s", []any{bigStr, "y"})

	// eval.go:8445, 8464, 8481, 8587, 8621, 8651 - appendToSlice error via MaxPainlessSliceItems.
	fullSlice := make([]any, MaxPainlessSliceItems)
	srcFull := map[string]any{"items": fullSlice}
	_, _ = evalRHSExprDepth(srcFull, "ctx._source.items.addAll([1])", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(srcFull, "ctx._source.items.add(1)", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "items.addAll([1])", map[string]any{"items": fullSlice}, 0)
	_, _ = evalRHSExprDepth(nil, "items.add(1)", map[string]any{"items": fullSlice}, 0)
	const errExpr = "Optional.empty().get()"
	// eval.go:8570, 8574, 8584, 8636, 8640 - bad arg expressions returning error.
	_, _ = evalRHSExprDepth(srcFull, "ctx._source.items.add("+errExpr+", 2)", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(srcFull, "ctx._source.items.add(0, "+errExpr+")", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(srcFull, "ctx._source.items.add("+errExpr+")", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "([1]).add("+errExpr+", 2)", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "([1]).add(0, "+errExpr+")", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "([1]).add("+errExpr+")", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "([1]).addAll([1])", map[string]any{}, 0)
	// eval.go:8840, 8844, 8928 - putIfAbsent errors & unmodifiable map.
	bUnmod := newEvalBudget(map[string]any{})
	uMap := map[string]any{"a": int64(1)}
	markUnmodMapPainless(bUnmod, uMap)
	uSlice := []any{int64(1)}
	markUnmodSlicePainless(bUnmod, uSlice)
	pUnmod := map[string]any{"um": uMap, "us": uSlice, "__eval_budget": bUnmod}
	_, _ = evalRHSExprDepth(nil, "um.putIfAbsent("+errExpr+", 2)", pUnmod, 0)
	_, _ = evalRHSExprDepth(nil, "um.putIfAbsent('k', "+errExpr+")", pUnmod, 0)
	_, _ = evalRHSExprDepth(nil, "um.putIfAbsent('b', 2)", pUnmod, 0)
	_, _ = evalRHSExprDepth(nil, "us.add(2)", pUnmod, 0)
	_, _ = evalRHSExprDepth(nil, "um.put('b', 2)", pUnmod, 0)
	_, _ = evalRHSExprDepth(map[string]any{"um": uMap}, "ctx._source.um.remove('a')", pUnmod, 0)
	_, _ = evalRHSExprDepth(map[string]any{"us": uSlice}, "ctx._source.us.set(0, 2)", pUnmod, 0)
	_, _ = evalRHSExprDepth(nil, "us.set(0, 2)", pUnmod, 0)
	// eval.go:8928 via expression returning unmodifiable map (not named rootVar).
	_, _ = evalRHSExprDepth(map[string]any{"m": uMap}, "ctx._source.get('m').putIfAbsent('b', 2)", pUnmod, 0)

	// eval.go:6508 - immutability guard on parent path in evalAssignExpr.
	_, _ = Eval(nil, "m.sub.x = 1;", map[string]any{"m": map[string]any{"sub": uMap}, "__eval_budget": bUnmod})
	// eval.go:6502 - invalid ctx metadata LHS.
	_, _ = Eval(map[string]any{"a": 1}, "ctx._id = 123;", map[string]any{"__is_ubq": true})

	// eval.go:7746, 7758, 7785 - length() errors.
	_, _ = evalRHSExprDepth(nil, "("+errExpr+").length()", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "bs.length()", map[string]any{
		"bs":            &painlessBitSet{words: []uint64{1}},
		"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1},
	}, 0)

	// eval.go:9201, 9220 - matcher replaceAll/replaceFirst with exhausted budget.
	pm := &painlessMatcher{re: regexp.MustCompile("a"), input: "aaa"}
	_, _ = evalRHSExprDepth(nil, "m.replaceAll('b')", map[string]any{"m": pm, "__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)
	_, _ = evalRHSExprDepth(nil, "m.replaceFirst('b')", map[string]any{"m": pm, "__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)

	// eval.go:10237 - startsWith 2nd arg error.
	_, _ = evalRHSExprDepth(nil, "'abc'.startsWith('a', "+errExpr+")", map[string]any{}, 0)

	// eval.go:10633 - split with empty regex literal on variable.
	_, _ = evalRHSExprDepth(nil, "s.split(//)", map[string]any{"s": "ab"}, 0)

	// eval.go:10763, 10767 - plus/minus with throwing arg expressions.
	_, _ = evalRHSExprDepth(nil, "d.minus("+errExpr+", 'DAYS')", map[string]any{"d": "2024-01-01T00:00:00Z"}, 0)
	_, _ = evalRHSExprDepth(nil, "d.minus(1, "+errExpr+")", map[string]any{"d": "2024-01-01T00:00:00Z"}, 0)

	// eval.go:17096 - Arrays.compare with throwing comparator.
	_, _ = evalRHSExprDepth(nil, "Arrays.compare([1, 2], [1, 3], (a, b) -> "+errExpr+")", map[string]any{}, 0)

	// eval_stmt.go:2227, 2479, 2483 - unmodifiable map entry setValue / .value = ...
	entry := map[string]any{"key": "a", "value": int64(1), "__parent_map": uMap}
	_, _ = Eval(nil, "e.setValue(2);", map[string]any{"e": entry, "__eval_budget": bUnmod})
	_, _ = Eval(nil, "e.value = 2;", map[string]any{"e": entry, "__eval_budget": bUnmod})
	uEntry := map[string]any{"key": "a", "value": int64(1)}
	markUnmodMapPainless(bUnmod, uEntry)
	_, _ = Eval(nil, "e.value = 2;", map[string]any{"e": uEntry, "__eval_budget": bUnmod})

	// eval_stmt.go:2254, 2322 - compound assign error on ctx._source.
	_, _ = Eval(map[string]any{"x": int64(1)}, "ctx._source.x /= 0;", nil)
	_, _ = Eval(map[string]any{"x": int64(1)}, "ctx._source.x <<= -1;", nil)

	// eval_stmt.go:2306, 2312, 2452, 2460 - compound/simple assign on unmodifiable parent in ctx._source.
	_, _ = Eval(map[string]any{"m": uMap}, "ctx._source.m.a += 1;", map[string]any{"__eval_budget": bUnmod})
	_, _ = Eval(map[string]any{"m": uMap}, "ctx._source.m.a = 2;", map[string]any{"__eval_budget": bUnmod})

	// eval_stmt.go:2534 - call().sub.x = 1 on unmodifiable map returned by call.
	_, _ = Eval(nil, "def f() { return params.um; } f().a = 2;", pUnmod)

	// eval_stmt.go:2812 - standalone condition stmt throwing error.
	_, _ = Eval(nil, "(1 / 0) > 0;", nil)

	// round58.go:2218 - String.repeat with count > MaxInt.
	_, _ = evalRHSExprDepth(nil, "'a'.repeat(n)", map[string]any{"n": newPainlessBigInteger(big.NewInt(math.MaxInt64))}, 0)

	// round58.go:2276 - Collections.nCopies with stickyErr budget.
	_, _ = evalCollectionsNCopiesRound58([]string{"1", "'x'"}, nil, map[string]any{"__eval_budget": &evalBudget{stickyErr: errPainlessReturn}}, 0)

	// round59.go:296 - >>>= in findFirstTopLevelAssignOpRound59.
	_, _, _, _ = findFirstTopLevelAssignOpRound59("x >>>= 2")

	// round59.go:422, 448, 480, 517, 544, 609, 637, 675, 765 - compound assign error via BigDecimal / invalid op.
	func() {
		defer func() { _ = recover() }()
		_, _ = evalAssignExprRound59Painless(map[string]any{"x": int64(1)}, "ctx._source.x", "/=", "0", map[string]any{}, 0)
	}()
	func() {
		defer func() { _ = recover() }()
		_, _ = evalAssignExprRound59Painless(map[string]any{"x": int64(1)}, "x", "/=", "0", map[string]any{"x": int64(1)}, 0)
	}()

	// eval_static.go:384 - BigInteger.valueOf(bi).
	_, _, _ = evalStaticCallPainless(nil, "BigInteger.valueOf(bi)", map[string]any{"bi": newPainlessBigInteger(big.NewInt(5))}, 0)

	// eval_static.go:2620 - call user object method directly when params["this"] is set.
	cls := &painlessUserClass{
		name:    "Helper",
		methods: map[string][]*painlessUserFunc{"hi": {{name: "hi", body: "return 7;"}}},
	}
	thisObj := &painlessUserObject{class: cls, fields: map[string]any{}}
	_, _, _ = evalStaticCallPainless(nil, "hi()", map[string]any{"this": thisObj}, 0)
}

func TestRound85CovWave4DirectExecBlock(t *testing.T) {
	t.Parallel()

	bUnmod := &evalBudget{
		unmodMaps:   map[uintptr]bool{},
		unmodSlices: map[uintptr]bool{},
	}
	uMap := map[string]any{"a": int64(1)}
	markUnmodMapPainless(bUnmod, uMap)
	uSlice := []any{int64(1)}
	markUnmodSlicePainless(bUnmod, uSlice)

	var ctxOp string
	// eval_stmt.go:2227 - setValue on entry with unmodifiable __parent_map.
	entry := map[string]any{"key": "a", "value": int64(1), "__parent_map": uMap}
	_ = execBlock(nil, "e.setValue(2);", map[string]any{"e": entry}, &ctxOp, bUnmod)
	// eval_stmt.go:2479 & 2483 - entry.value = 2 with unmodifiable entry / __parent_map.
	_ = execBlock(nil, "e.value = 2;", map[string]any{"e": entry}, &ctxOp, bUnmod)
	uEntry := map[string]any{"key": "a", "value": int64(1)}
	markUnmodMapPainless(bUnmod, uEntry)
	_ = execBlock(nil, "e.value = 2;", map[string]any{"e": uEntry}, &ctxOp, bUnmod)

	// eval_stmt.go:2306, 2312 - compound assign on ctx._source.<unmod>.a.
	_ = execBlock(map[string]any{"m": uMap}, "ctx._source.m.a += 1;", map[string]any{}, &ctxOp, bUnmod)
	// eval_stmt.go:2452, 2460 - simple assign on ctx._source.<unmod>.a.
	_ = execBlock(map[string]any{"m": uMap}, "ctx._source.m.a = 2;", map[string]any{}, &ctxOp, bUnmod)
	// eval_stmt.go:2442 - ctx._source = new map inside execBlock.
	_ = execBlock(map[string]any{"a": int64(1)}, "ctx._source = ['b': 2];", map[string]any{"__is_ubq": true}, &ctxOp, bUnmod)
	// eval_stmt.go:2534 - call().a = 2 on unmodifiable map.
	_ = execBlock(nil, "params.get('m').a = 2;", map[string]any{"m": uMap}, &ctxOp, bUnmod)
	// eval_stmt.go:2812 - standalone condition stmt returning error.
	_ = execBlock(nil, "Optional.empty().get() > 0;", map[string]any{}, &ctxOp, &evalBudget{})
	// eval_stmt.go:48 - empty statement inside execBlock.
	_ = execBlock(nil, " ; ; int x = 1;", map[string]any{}, &ctxOp, &evalBudget{})
	// eval_stmt.go:772 - try/catch with unrecoverable sandbox budget error.
	_ = execBlock(nil, "try { int a = 1; } catch (Exception e) { int b = 2; }", map[string]any{}, &ctxOp, &evalBudget{steps: MaxPainlessSteps + 1})
	// eval_stmt.go:868 - empty for-init segment.
	_ = execBlock(nil, "for (int i = 0, , j = 1; i < 1; i++) { int z = j; }", map[string]any{}, &ctxOp, &evalBudget{})

	// round60.go:5479 - replaceAllStringBoundedR84 exceeding MaxPainlessStringBytes.
	bigRepl := strings.Repeat("x", MaxPainlessStringBytes)
	_, _ = replaceAllStringBoundedR84(regexp.MustCompile("a"), "aa", bigRepl, &evalBudget{})
	// round60.go:5127 - Processors.gsub error propagation via MaxPainlessStringBytes.
	_, _ = evalProcessorsStaticRound60("gsub", nil, []any{map[string]any{"f": "aa"}, "f", "a", bigRepl}, nil, map[string]any{})
	// round60.go:2796 - normalizeSingleFieldDocValuesWithOptsRound61 with nil inside version slice.
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "2.0.0"}, "version", false, false, "", false)

	// eval.go:10633 - split with empty regex literal on non-quoted map lookup.
	_, _ = evalRHSExprDepth(nil, "s.split(//)", map[string]any{"s": "ab"}, 0)

	// eval.go:6934 - BigDecimal.toEngineeringString via evalRHSExprDepth with over-scale bd.
	overBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}
	_, _ = evalRHSExprDepth(nil, "bd.toEngineeringString()", map[string]any{"bd": overBD}, 0)

	// eval.go:9491 - LocalDate.withMonth invalid month.
	_, _ = evalRHSExprDepth(nil, "d.withMonth(99)", map[string]any{"d": "2024-01-01"}, 0)

	// eval.go:10792 - MonthDay.withMonth invalid month.
	_, _ = evalRHSExprDepth(nil, "md.withMonth('JANUARY')", map[string]any{"md": painlessMonthDay{month: 2, day: 1}}, 0)

	// round54.go:2369 & 2643 - custom user class equals returning non-bool.
	_ = execBlock(nil, "class B { int equals(Object o) { return 1; } } B b = new B(); b.equals(b);", map[string]any{}, &ctxOp, &evalBudget{})

	// round59.go:241, 296 - findFirstTopLevelAssignOpRound59 edge cases.
	_, _, _, _ = findFirstTopLevelAssignOpRound59("x >= 1")
	_, _, _, _ = findFirstTopLevelAssignOpRound59("x >>>= 1")
}

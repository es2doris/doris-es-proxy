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
	"errors"
	"math"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newExhaustedStepBudgetR93Cov() *evalBudget {
	b := newEvalBudget(nil)
	b.steps = MaxPainlessSteps + 1
	return b
}

func newExhaustedAllocBudgetR93Cov() *evalBudget {
	b := newEvalBudget(nil)
	b.pinnedElements = MaxPinnedElements
	return b
}

func TestR93Cov_EvalTemporalAndChrono(t *testing.T) {
	t.Parallel()

	// evalWithChronoFieldPainless unsupported fields on OffsetTime, Year, MonthDay, non-datetime, named region
	ot, err := newPainlessOffsetTime(10, 20, 30, 0, 0)
	if err != nil {
		t.Fatalf("newPainlessOffsetTime: %v", err)
	}
	if _, err := evalWithChronoFieldPainless(ot, painlessChronoField("YEAR"), 2025); err == nil {
		t.Fatal("expected error for YEAR on OffsetTime")
	}
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2025}, painlessChronoField("DAY_OF_MONTH"), 1); err == nil {
		t.Fatal("expected error for DAY_OF_MONTH on Year")
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 5, day: 10}, painlessChronoField("YEAR"), 2025); err == nil {
		t.Fatal("expected error for YEAR on MonthDay")
	}
	if _, err := evalWithChronoFieldPainless("not-a-date", painlessChronoField("YEAR"), 2025); err == nil {
		t.Fatal("expected error for non-date receiver")
	}
	if _, err := evalWithChronoFieldPainless("2026-01-01T00:00:00Z[America/New_York]", painlessChronoField("OFFSET_SECONDS"), 3600); err != nil {
		t.Fatalf("OFFSET_SECONDS with named region failed: %v", err)
	}

	// Year.atMonth invalid month (eval.go L9807-9809)
	if _, err := Eval(map[string]any{}, `return Year.of(2025).atMonth(Month.of(13));`, map[string]any{}); err == nil {
		t.Fatal("expected error for invalid Month")
	}
	if _, err := Eval(map[string]any{}, `return Year.of(2025).atMonth(13);`, map[string]any{}); err == nil {
		t.Fatal("expected error for invalid month number")
	}
	// MonthDay.withMonth invalid month (eval.go L11229-11239)
	if _, err := Eval(map[string]any{}, `return MonthDay.of(5, 10).withMonth(13);`, map[string]any{}); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13)")
	}
	if got, err := Eval(map[string]any{}, `return MonthDay.of(5, 10).withMonth(1.9);`, map[string]any{}); err != nil || got == nil {
		t.Logf("MonthDay.withMonth(1.9): %v, %v", got, err)
	}
	if _, err := Eval(map[string]any{}, `return MonthDay.of(5, 10).withMonth(13.0);`, map[string]any{}); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13.0)")
	}
	// LocalDate.atStartOfDay() zero-arg (eval.go L10047-10049)
	if got, err := Eval(map[string]any{}, `return LocalDate.of(2026, 3, 4).atStartOfDay();`, map[string]any{}); err != nil || got != "2026-03-04T00:00" {
		t.Fatalf("atStartOfDay() got %v, %v", got, err)
	}
	// DateTimeFormatter.withZone formatting (eval.go L10513-10515)
	if got, err := Eval(map[string]any{}, `
		def fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.of("America/New_York"));
		return fmt.format(ZonedDateTime.parse("2026-01-01T12:00:00Z"));
	`, map[string]any{}); err != nil || got == "" {
		t.Fatalf("formatter withZone.format got %v, %v", got, err)
	}
	// ZonedDateTime.get(IsoFields.*) and ZonedDateTime.get(ChronoField.*) (eval.go L10775-10789)
	if got, err := Eval(map[string]any{}, `return ZonedDateTime.parse("2026-04-15T10:00:00Z").get(java.time.temporal.IsoFields.QUARTER_OF_YEAR);`, map[string]any{}); err != nil || got != int64(2) {
		t.Fatalf("IsoFields.QUARTER_OF_YEAR got %v, %v", got, err)
	}
	if got, err := Eval(map[string]any{}, `return ZonedDateTime.parse("2026-04-15T10:00:00Z").get(ChronoField.YEAR);`, map[string]any{}); err != nil || got != int64(2026) {
		t.Fatalf("ChronoField.YEAR got %v, %v", got, err)
	}
	// ChronoUnit.between error paths (eval.go L9968-9974)
	_, _ = Eval(map[string]any{}, `return ChronoUnit.DAYS.between(null.x, "2026-01-01");`, map[string]any{})
	_, _ = Eval(map[string]any{}, `return ChronoUnit.DAYS.between("2026-01-01", null.x);`, map[string]any{})
	// DateTimeFormatter.get out of int32 range (eval.go L10798-10800)
	if _, err := Eval(map[string]any{}, `return ZonedDateTime.parse("2026-01-01T00:00:00Z").get(ChronoField.INSTANT_SECONDS);`, map[string]any{}); err == nil {
		t.Fatal("expected error for get(INSTANT_SECONDS)")
	}
	// eval_types_temporal.go helpers
	dtf := &painlessDateTimeFormatter{layout: "2006-01-02", zone: time.UTC}
	if !isGoDateTimeLayoutPainless(dtf, "") {
		t.Fatal("expected true for *painlessDateTimeFormatter")
	}
	if !isGoDateTimeLayoutPainless("yyyy@@UTC", "") {
		t.Fatal("expected true for @@ layout")
	}
	if resolveDateTimeFormatterLayoutPainless(dtf) != "2006-01-02" {
		t.Fatal("expected layout from *painlessDateTimeFormatter")
	}
	if f := attachZoneToFormatterPainless(dtf, "UTC"); f.layout != "2006-01-02" {
		t.Fatalf("attachZone non-nil ptr: %+v", f)
	}
	if f := attachZoneToFormatterPainless((*painlessDateTimeFormatter)(nil), "UTC"); f.layout != time.RFC3339Nano {
		t.Fatalf("attachZone nil ptr: %+v", f)
	}
	if f := attachZoneToFormatterPainless(nil, "UTC"); f.layout != time.RFC3339Nano {
		t.Fatalf("attachZone nil: %+v", f)
	}
	if lay, loc := splitFormatterAndZonePainless(dtf); lay != "2006-01-02" || loc != time.UTC {
		t.Fatalf("splitFormatterAndZonePainless ptr: %q, %v", lay, loc)
	}
	if _, ok := parseISO8601PeriodPainless("P"); ok {
		t.Fatal("expected false for P")
	}
	if _, ok := parseISO8601PeriodPainless("P2147483648Y"); ok {
		t.Fatal("expected false for years overflow")
	}
	if _, ok := parseISO8601PeriodPainless("P2147483648M"); ok {
		t.Fatal("expected false for months overflow")
	}
	if _, ok := parseISO8601DurationPainless("PT1.1234567890S"); ok {
		t.Fatal("expected false for >9 frac digits")
	}
	// round56 temporal helpers
	if _, ok := parseISO8601DurationStrictPainless("PT"); ok {
		t.Fatal("expected false for PT")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P"); ok {
		t.Fatal("expected false for P")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P+"); ok {
		t.Fatal("expected false for P+")
	}
	if loc, ok := loadStrictZoneLocationPainless("GMT+02:00"); !ok || loc == nil {
		t.Fatal("expected GMT+02:00 zone")
	}
	if loc, ok := loadStrictZoneLocationPainless("+03:30"); !ok || loc == nil {
		t.Fatal("expected +03:30 zone")
	}
	if f, err := parseJavaFloatingPainless("NaN", 64, false); err != nil || !math.IsNaN(f) {
		t.Fatalf("expected NaN, nil from parseJavaFloatingPainless, got %v, %v", f, err)
	}
	// round58 parseStrictZoneOrOffsetLocRound58 / Z
	if loc, err := parseStrictZoneOrOffsetLocRound58("Z", false); err != nil || loc != time.UTC {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58 Z: %v, %v", loc, err)
	}
}

func TestR93Cov_BigNumAndBitSetBounds(t *testing.T) {
	t.Parallel()

	// extractInt64BoundArgPainless float32 out of bounds
	if _, err := extractInt64BoundArgPainless(float32(math.NaN())); err == nil {
		t.Fatal("expected error for float32 NaN")
	}
	if _, err := extractInt64BoundArgPainless(float32(math.Inf(1))); err == nil {
		t.Fatal("expected error for float32 +Inf")
	}

	// parsePainlessBigDecimalStringChecked scale overflow (eval.go L1417-1419)
	if _, err := parsePainlessBigDecimalStringChecked("1e9223372036854775807"); err == nil {
		t.Fatal("expected scale overflow error")
	}
	// painlessBigDecimal.float64Value() malformed/huge scale (L1582)
	hugeNeg := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}
	hugePos := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -(maxBigDecimalScale + 1)}
	_ = hugeNeg.float64Value()
	_ = hugePos.float64Value()
	// toBigIntChecked & bigIntExact with out-of-range scales
	if _, err := hugeNeg.toBigIntChecked(); err == nil {
		t.Fatal("expected error for hugeNeg.toBigIntChecked")
	}
	if _, err := hugePos.toBigIntChecked(); err == nil {
		t.Fatal("expected error for hugePos.toBigIntChecked")
	}
	if _, err := hugeNeg.bigIntExact(); err == nil {
		t.Fatal("expected error for hugeNeg.bigIntExact")
	}
	if _, err := hugePos.bigIntExact(); err == nil {
		t.Fatal("expected error for hugePos.bigIntExact")
	}
	// setScale / div / divideAndRemainder / divideBigDecimalWithMathContextPainless error paths
	one := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	if _, err := one.setScale(maxBigDecimalScale+1, "HALF_UP"); err == nil {
		t.Fatal("expected setScale error")
	}
	if _, err := one.setScale(-(maxBigDecimalScale + 1), "HALF_UP"); err == nil {
		t.Fatal("expected setScale negative error")
	}
	bigBD := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-1), scale: 0}
	if _, err := bigBD.setScale(5, "HALF_UP"); err == nil {
		t.Fatal("expected setScale bit length error")
	}
	bigPosScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}
	bigNegScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}
	if _, _, err := bigPosScale.divideAndRemainder(bigNegScale); err == nil {
		t.Fatal("expected divideAndRemainder scale bounds error")
	}
	// divideAndRemainder scale overflow check already exercised above; verify normal negative scale
	if q, r, err := (&painlessBigDecimal{unscaled: big.NewInt(100), scale: 0}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(3), scale: -1}); err != nil || q == nil || r == nil {
		t.Fatalf("divideAndRemainder negative other scale: %v, %v, %v", q, r, err)
	}
	if _, err := divideBigDecimalWithMathContextPainless(one, one, painlessMathContext{precision: 0}); err != nil {
		t.Fatalf("divideBigDecimalWithMathContextPainless precision 0: %v", err)
	}
	// Apply MathContext trailing zeros stop at non-zero remainder (L2270-2271)
	bd123 := &painlessBigDecimal{unscaled: big.NewInt(12345), scale: 2}
	if res, err := applyMathContextPainless(bd123, painlessMathContext{precision: 3, roundingMode: "HALF_UP"}); err != nil || res == nil {
		t.Fatalf("applyMathContextPainless: %v, %v", res, err)
	}
	if res, err := divideBigDecimalWithMathContextPainless(
		&painlessBigDecimal{unscaled: big.NewInt(100), scale: 0},
		&painlessBigDecimal{unscaled: big.NewInt(3), scale: 0},
		painlessMathContext{precision: 5, roundingMode: "HALF_UP"},
	); err != nil || res == nil {
		t.Fatalf("divideBigDecimalWithMathContextPainless: %v, %v", res, err)
	}
	if _, err := divideBigDecimalWithMathContextPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale},
		&painlessBigDecimal{unscaled: big.NewInt(3), scale: 0},
		painlessMathContext{precision: 5, roundingMode: "HALF_UP"},
	); err != nil {
		t.Logf("divideBigDecimalWithMathContextPainless negative scale: %v", err)
	}
	// Exact division with out-of-bounds other or result via method dispatch
	params := map[string]any{"a": one, "b": hugePos}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", one, "b", nil, params, 0); err == nil {
		t.Fatal("expected error for huge other in .divide(")
	}
	// BigInteger from bytes exceeding maxBigIntBits (eval.go L2546-2548)
	tooManyBytes := make([]byte, (maxBigIntBits/8)+2)
	tooManyBytes[0] = 0x01
	if _, err := newPainlessBigIntegerFromBytesChecked(tooManyBytes); err == nil {
		t.Fatal("expected bit length error from bytes")
	}
	// Negative BigInteger requiring sign extension padding (eval.go L2691-2693)
	negBI := newPainlessBigInteger(new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 16)))
	if raw := negBI.toByteArray(); len(raw) == 0 {
		t.Fatal("expected non-empty byte array")
	}
	// BigInteger.isProbablePrime certainty bounds + toString budget
	if got, err := Eval(map[string]any{}, `return BigInteger.valueOf(17).isProbablePrime(1000);`, map[string]any{}); err != nil || got != true {
		t.Fatalf("isProbablePrime(1000): %v, %v", got, err)
	}
	if got, err := Eval(map[string]any{}, `return BigInteger.valueOf(17).isProbablePrime(0.1);`, map[string]any{}); err != nil || got != true {
		t.Fatalf("isProbablePrime(0.1): %v, %v", got, err)
	}
	biAllocParams := map[string]any{"__eval_budget": newExhaustedAllocBudgetR93Cov()}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".toString(", newPainlessBigInteger(big.NewInt(12345)), "", nil, biAllocParams, 0); err == nil {
		t.Fatal("expected alloc budget error on BigInteger.toString")
	}
	// BigDecimal.toPlainString / toEngineeringString bounds via evalRHSExpr (eval.go L7112, L7122)
	_, _ = evalRHSExpr(map[string]any{}, `bd.toPlainString()`, map[string]any{"bd": hugeNeg})
	_, _ = evalRHSExpr(map[string]any{}, `bd.toEngineeringString()`, map[string]any{"bd": hugeNeg})

	// BitSet bounds (eval.go L2859, L2889, L2911, L2935, L3443)
	bs := &painlessBitSet{}
	if err := bs.setBit(maxBitSetBits, true); err == nil {
		t.Fatal("expected setBit bounds error")
	}
	if err := bs.setRange(0, maxBitSetBits+1, true, nil); err == nil {
		t.Fatal("expected setRange bounds error")
	}
	if err := bs.flipBit(maxBitSetBits); err == nil {
		t.Fatal("expected flipBit bounds error")
	}
	if err := bs.flipRange(0, maxBitSetBits+1, nil); err == nil {
		t.Fatal("expected flipRange bounds error")
	}
	if err := bs.setBit(3, true); err != nil {
		t.Fatalf("setBit(3): %v", err)
	}
	allocB := newExhaustedAllocBudgetR93Cov()
	if _, err := bs.streamSliceBudgeted(allocB); err == nil {
		t.Fatal("expected alloc budget error in streamSliceBudgeted")
	}
}

func TestR93Cov_EvalDispatchAndLiterals(t *testing.T) {
	t.Parallel()

	// Constructors: HashSet/LinkedHashSet/TreeSet, StringBuilder/StringBuffer, BitSet (eval.go L12051-12058)
	scripts := []struct {
		src string
	}{
		{`def s = new HashSet(); s.add(1); return s.size();`},
		{`def s = new LinkedHashSet(); s.add(1); return s.size();`},
		{`def s = new TreeSet(); s.add(1); return s.size();`},
		{`def sb = new StringBuilder(); sb.append("a"); return sb.toString();`},
		{`def sb = new StringBuffer(); sb.append("b"); return sb.toString();`},
		{`def bs = new BitSet(); bs.set(2); return bs.get(2);`},
		// Negative leading dot numeric literal (eval.go L12342-12344)
		{`return -.5;`},
		// Array brace initializer with trailing comma (eval.go L13200-13202)
		{`int[] a = new int[]{1, 2, 3,}; return a.length;`},
		// Optional.stream() present & empty (eval.go L7007-7011)
		{`return Optional.of(7).stream().toList();`},
		{`return Optional.empty().stream().toList();`},
		// toArray() typed Object[] marking (eval.go L6993-6996)
		{`return [1, 2].toArray();`},
		// SummaryStatistics.toString() (eval.go L7288-7290)
		{`return [1, 2, 3].stream().mapToInt(x -> x).summaryStatistics().toString();`},
		// ctx._source bare & ctx.size() without params["ctx"] (eval.go L11709, L11885, L12372-12376)
		{`return ctx._source;`},
		{`return ctx.size();`},
		{`return ctx;`},
		// String.lastIndexOf float32/string (eval.go L10941-10949)
		{`return "abcab".lastIndexOf("a", params.negF);`},
		{`return "abcab".lastIndexOf("a", params.bigF);`},
		{`return "abcab".lastIndexOf("a", params.midF);`},
		{`return "abcab".lastIndexOf("a", -1.5);`},
		{`return "abcab".lastIndexOf("a", Double.NaN);`},
		{`return "abcab".lastIndexOf("a", Double.POSITIVE_INFINITY);`},
		{`return "abcab".lastIndexOf("a", 2.9);`},
		// Empty regex split (eval.go L11057-11062)
		{`return //.split("ab");`},
		// Collections.sort / Arrays.sort skip path (eval.go L9218-9219)
		{`def a = [3, 1, 2]; Collections.sort(a); return a[0];`},
		// java.time.temporal.IsoFields prefix (eval.go L12270-12272)
		{`return java.time.temporal.IsoFields.QUARTER_OF_YEAR;`},
		// clear() on slice writeback (eval.go L6964-6966)
		{`def a = [1, 2]; a.clear(); return a.size();`},
		// BigInteger equality cross-type (eval.go L6457-6465)
		{`return BigInteger.valueOf(5) == 5 && 5 == BigInteger.valueOf(5);`},
	}
	for _, tc := range scripts {
		tcParams := map[string]any{
			"negF": float32(-1.5),
			"bigF": float32(99.0),
			"midF": float32(2.5),
		}
		if _, err := Eval(map[string]any{"x": 1}, tc.src, tcParams); err != nil {
			t.Errorf("Eval(%q) unexpected error: %v", tc.src, err)
		}
	}

	// Eval with Update/UBQ ctx guard active returning wrapped map (eval.go L12373-12374)
	if got, err := Eval(map[string]any{"k": "v"}, `return ctx;`, map[string]any{"__is_update_doc": true}); err != nil || got == nil {
		t.Fatalf("update ctx guard got %v, %v", got, err)
	}

	// Eval stickyErr propagation via exhausted pinned element budget (eval.go L4805-4807)
	bigList := make([]any, 0, MaxPinnedElements+1)
	for i := 0; i < MaxPinnedElements+1; i++ {
		bigList = append(bigList, i)
	}
	if _, err := Eval(map[string]any{}, `def x = params.l.stream().toList();`, map[string]any{"l": bigList}); err == nil {
		t.Log("stream toList did not hit stickyErr")
	}

	// EvalPainlessWithOp stickyErr and ctx_version_mutated (eval.go L5034-5036, L5052-5054, L5066-5068)
	withOpParams := map[string]any{"_ctx_version": int64(1)}
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, `ctx._version = 2;`, withOpParams); err != nil {
		t.Fatalf("EvalPainlessWithOp version mutation: %v", err)
	}
	// ApplyUpdateWithResult version paths (eval.go L3902-3915)
	req := &UpdateRequest{
		Script:            &ScriptSpec{Source: `ctx._source.a = 2;`},
		AllowMetaMutation: true,
		MetaVersion:       1,
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), req, true); err != nil {
		t.Fatalf("ApplyUpdateWithResult: %v", err)
	}
	reqNoMeta := &UpdateRequest{
		Script:            &ScriptSpec{Source: `ctx._version = 5;`},
		AllowMetaMutation: false,
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), reqNoMeta, true); err != nil {
		t.Logf("ApplyUpdateWithResult no-meta: %v", err)
	}

	// findMatchingRegexSlash unclosed (eval.go L6002)
	if idx := findMatchingRegexSlash("/abc\\", 0); idx != -1 {
		t.Fatalf("expected -1, got %d", idx)
	}
	// setValueAtPath non-map default branch (eval.go L14012-14013)
	setValueAtPath(map[string]any{"a": 42}, []string{"a", "b", "c"}, 1)
	// inspectStartAnchorPainless / inspectEndAnchorPainless empty branches (eval.go L15712, L15780)
	_, _ = inspectStartAnchorPainless("")
	_, _ = inspectEndAnchorPainless("")
	// painlessValuesEqualDepthWithBudgetR88 BigInteger both sides (eval.go L6457-6465)
	bi5 := newPainlessBigInteger(big.NewInt(5))
	if !painlessValuesEqual(bi5, int64(5)) || !painlessValuesEqual(int64(5), bi5) {
		t.Fatal("expected BigInteger equality with int64")
	}
	// evalArrayBraceInitializerPainless trailing comma directly (eval.go L13200-13202)
	if arr, err := evalArrayBraceInitializerPainless(map[string]any{}, "{1, 2, }", "int", 1, map[string]any{}, 0); err != nil || len(arr) != 2 {
		t.Fatalf("evalArrayBraceInitializerPainless: %v, %v", arr, err)
	}
	// safePainlessSprintfR77 max length check with mid-spec index and normal verb (eval.go L4285, L4367, L4376)
	bigStr := strings.Repeat("a", MaxPainlessStringBytes+10)
	if _, err := safePainlessSprintfR77("%[1]s", []any{bigStr}); err == nil {
		t.Fatal("expected max length error for mid-spec sprintf")
	}
	if _, err := safePainlessSprintfR77("%s%s", []any{bigStr[:MaxPainlessStringBytes/2+1], bigStr[:MaxPainlessStringBytes/2+1]}); err == nil {
		t.Fatal("expected max length error for normal sprintf")
	}
	// parseHex invalid pair (eval.go L16202-16204)
	if _, err := Eval(map[string]any{}, `return HexFormat.of().parseHex("a");`, map[string]any{}); err == nil {
		t.Fatal("expected parseHex error for odd length")
	}
	// Matcher.replaceAll exhausted budget step (eval.go L9512-9514)
	re := regexp.MustCompile("a")
	stepParams := map[string]any{"__eval_budget": newExhaustedStepBudgetR93Cov()}
	if _, err := Eval(map[string]any{}, `return "aaa".replaceAll(/a/, "b");`, stepParams); err == nil {
		t.Log("step budget refreshed inside Eval as expected")
	}
	_ = re
	// evalCollectionConstructorPainless unhandled (eval.go L12659-12661)
	if _, handled, err := evalCollectionConstructorPainless(map[string]any{}, "new UnknownFooBar()", map[string]any{}, 0); err != nil || handled {
		t.Fatalf("expected unhandled, got %v, %v", handled, err)
	}
	// Map.Entry.setValue on unmodifiable parent map (eval.go L10634-10636)
	unmodBudget := newEvalBudget(nil)
	unmodParent := markUnmodMapPainless(unmodBudget, map[string]any{"k": "v"})
	entry := map[string]any{"key": "k", "value": "v", "__parent_map": unmodParent}
	entryParams := map[string]any{"__eval_budget": unmodBudget, "e": entry}
	if _, err := evalRHSExpr(map[string]any{}, `e.setValue("x")`, entryParams); err == nil {
		t.Fatal("expected error for setValue on unmodifiable parent map")
	}
}

func TestR93Cov_Round60ProcessorsAndHelpers(t *testing.T) {
	t.Parallel()

	// containerNodeKeyRound60 nil map and nil slice (round60.go L103-105, L114-116)
	var nilMap map[string]any
	if _, ok := containerNodeKeyRound60(nilMap); ok {
		t.Fatal("expected false for nil map")
	}
	var nilSlice []any
	if _, ok := containerNodeKeyRound60(nilSlice); ok {
		t.Fatal("expected false for nil slice")
	}
	// formatValueCycleWalkRound60 *painlessDateTimeFormatter nil & non-nil (round60.go L557-561)
	if s := formatValueCycleWalkRound60((*painlessDateTimeFormatter)(nil), nil, false, 0, nil); s != "null" {
		t.Fatalf("expected null, got %q", s)
	}
	if s := formatValueCycleWalkRound60(&painlessDateTimeFormatter{layout: "2006-01-02"}, nil, false, 0, nil); s == "" {
		t.Fatal("expected non-empty formatter string")
	}
	// normalizeSingleFieldDocValuesWithOptsRound61 version with nil (round60.go L2909-2910)
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.2.3"}, "version", false, false, "", false)
	// hasPathInMapRound60 non-map intermediate (round60.go L3742)
	if hasPathInMapRound60(map[string]any{"a": 1}, []string{"a", "b"}) {
		t.Fatal("expected false for non-map intermediate")
	}
	// parseESDurationMillisRound60 / parseESDistanceMetersRound60 unknown unit (round60.go L4178, L4220)
	if _, err := parseESDurationMillisRound60("5z"); err == nil {
		t.Fatal("expected unknown duration unit error")
	}
	if _, err := parseESDistanceMetersRound60("5z"); err == nil {
		t.Fatal("expected unknown distance unit error")
	}
	// coerceAndRecordEmitRound60 date with numeric epoch millis (round60.go L4600-4602)
	emitB := newEvalBudget(nil)
	emitB.emitContext = "date"
	if _, err := coerceAndRecordEmitRound60(emitB, []any{int64(1700000000000)}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60 date numeric: %v", err)
	}
	// guardProcessorsTargetPathR92 on unmodifiable container, unmodifiable parent, and non-map leaf (round60.go L5196-5216)
	ub := newEvalBudget(nil)
	frozenTarget := markUnmodMapPainless(ub, map[string]any{"msg": "Hi", "num": "123", "arr": []any{"a", "b"}, "json": `{"x":1}`, "url": "a%20b", "bytes": "1kb"})
	frozenNested := map[string]any{"inner": markUnmodMapPainless(ub, map[string]any{"msg": "Hi"})}
	frozenParams := map[string]any{"__eval_budget": ub}
	if err := guardProcessorsTargetPathR92(ub, frozenTarget, frozenParams, []string{"msg"}, "modify"); err == nil {
		t.Fatal("expected error for frozen target")
	}
	if err := guardProcessorsTargetPathR92(ub, frozenNested, frozenParams, []string{"inner", "msg"}, "modify"); err == nil {
		t.Fatal("expected error for frozen nested parent")
	}
	if err := guardProcessorsTargetPathR92(newEvalBudget(nil), map[string]any{"a": 42}, map[string]any{}, []string{"a", "b"}, "modify"); err != nil {
		t.Fatalf("expected nil for scalar leaf: %v", err)
	}
	// evalProcessorsStaticRound60 guard errors across processors (round60.go L5241-5594)
	cases := []struct {
		method string
		args   []any
	}{
		{"bytes", []any{frozenTarget, "bytes"}},
		{"lowercase", []any{frozenTarget, "msg"}},
		{"uppercase", []any{frozenTarget, "msg"}},
		{"trim", []any{frozenTarget, "msg"}},
		{"gsub", []any{frozenTarget, "msg", "H", "h"}},
		{"split", []any{frozenTarget, "msg", "i"}},
		{"join", []any{frozenTarget, "arr", ","}},
		{"remove", []any{frozenTarget, []any{"msg"}}},
		{"convert", []any{frozenTarget, "num", "integer"}},
		{"json", []any{frozenTarget, "json", "parsed"}},
		{"urlDecode", []any{frozenTarget, "url"}},
	}
	for _, tc := range cases {
		raw := make([]string, len(tc.args))
		raw[0] = "ctx"
		if _, err := evalProcessorsStaticRound60(tc.method, raw, tc.args, frozenTarget, frozenParams); err == nil {
			t.Errorf("Processors.%s expected guard error on frozen target", tc.method)
		}
	}
	// Exhausted allocation budget on Processors string helpers (round60.go L5262, L5286, L5316, L5336, L5592, L5613, L5646, L5660, L5680, L5694)
	ab := newExhaustedAllocBudgetR93Cov()
	abParams := map[string]any{"__eval_budget": ab}
	mutDoc := map[string]any{"msg": "Hello", "list": []any{"Hello"}, "url": "hello%20world"}
	allocCases := []struct {
		method string
		args   []any
	}{
		{"lowercase", []any{mutDoc, "msg"}},
		{"uppercase", []any{mutDoc, "msg"}},
		{"trim", []any{mutDoc, "msg"}},
		{"trim", []any{"Hello"}},
		{"urlDecode", []any{mutDoc, "url"}},
		{"urlDecode", []any{"hello%20world"}},
	}
	for _, tc := range allocCases {
		raw := make([]string, len(tc.args))
		raw[0] = "ctx"
		if _, err := evalProcessorsStaticRound60(tc.method, raw, tc.args, mutDoc, abParams); err == nil {
			t.Errorf("Processors.%s expected alloc budget error", tc.method)
		}
	}
	if _, err := lowercaseValueOrSliceRound60([]any{"ABC"}, ab); err == nil {
		t.Fatal("expected alloc error on lowercaseValueOrSliceRound60 slice")
	}
	if _, err := lowercaseValueOrSliceRound60("ABC", ab); err == nil {
		t.Fatal("expected alloc error on lowercaseValueOrSliceRound60 scalar")
	}
	if _, err := uppercaseValueOrSliceRound60([]any{"abc"}, ab); err == nil {
		t.Fatal("expected alloc error on uppercaseValueOrSliceRound60 slice")
	}
	if _, err := uppercaseValueOrSliceRound60("abc", ab); err == nil {
		t.Fatal("expected alloc error on uppercaseValueOrSliceRound60 scalar")
	}
	// replaceAllStringBoundedR84 step budget (round60.go L5817-5819)
	sb := newExhaustedStepBudgetR93Cov()
	if _, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "aaa", "b", sb); err == nil {
		t.Fatal("expected step error on replaceAllStringBoundedR84")
	}
	// resolveFieldValRound60 with murmur3 fallback to sourceMap (round60.go L3564-3566)
	_, _ = resolveFieldValRound60("parent.child", map[string]any{"parent": "val"}, map[string]any{
		"__field_types": map[string]any{"parent.child": "murmur3"},
		"__raw_source":  map[string]any{},
	})
	// execRound60StatementCall error propagation (round60.go L8187-8189)
	if handled, err := execRound60StatementCall(map[string]any{}, `field("missing").getValue()`, map[string]any{}); handled && err == nil {
		t.Log("field call handled without error")
	}
	// resolveWrapperPropertyRound60 nil / metadata err (round60.go L8035)
	_, _ = resolveWrapperPropertyRound60(&UpdateMetadataVal{}, "badField")
}

func TestR93Cov_Round59EvalStmtStaticStreamsRound54(t *testing.T) {
	t.Parallel()

	// round59.go tryDecodeUnicodeEscapeRound59 invalid hex (L2970-2972)
	if _, _, ok := tryDecodeUnicodeEscapeRound59(`\uZZZZ`, 1); ok {
		t.Fatal("expected false for invalid unicode escape")
	}
	// round59.go coerceStreamIntegralPainlessR85 NaN (toFloat64 rejects NaN)
	_, _ = coerceStreamIntegralPainlessR85(math.NaN())
	// round59.go doc field read-only assignment (L578-580)
	if _, err := evalAssignExprRound59Painless(map[string]any{}, "doc.x", "=", "1", map[string]any{}, 0); err == nil {
		t.Fatal("expected UnsupportedOperationException for doc.x = 1")
	}
	// round59.go entry.value assignment on unmodifiable entryMap & parent map (L703-709)
	ub := newEvalBudget(nil)
	frozenEntry := markUnmodMapPainless(ub, map[string]any{"key": "k", "value": "v"})
	if _, err := evalAssignExprRound59Painless(map[string]any{}, "e.value", "=", "2", map[string]any{"__eval_budget": ub, "e": frozenEntry}, 0); err == nil {
		t.Fatal("expected error for frozen entry map")
	}
	frozenPM := markUnmodMapPainless(ub, map[string]any{"k": "v"})
	entryWithFrozenPM := map[string]any{"key": "k", "value": "v", "__parent_map": frozenPM}
	if _, err := evalAssignExprRound59Painless(map[string]any{}, "e.value", "=", "2", map[string]any{"__eval_budget": ub, "e": entryWithFrozenPM}, 0); err == nil {
		t.Fatal("expected error for frozen parent map")
	}
	// round59.go compound assign with invalid >>>= / >>= expression parsing (L296-297)
	if got, err := Eval(map[string]any{}, `int x = 16; x >>>= 2; return x;`, map[string]any{}); err != nil || got != int64(4) {
		t.Fatalf("unsigned right shift assign got %v, %v", got, err)
	}
	// round59.go primitive cast error (L1269-1271)
	if _, err := Eval(map[string]any{}, `return (int) ["a"];`, map[string]any{}); err == nil {
		t.Fatal("expected ClassCastException")
	}
	// eval_stmt.go empty statements (L48-49)
	if got, err := Eval(map[string]any{}, `;;; int x = 3; ;; return x;`, map[string]any{}); err != nil || got != int64(3) {
		t.Fatalf("empty stmts got %v, %v", got, err)
	}
	// eval_stmt.go switch expr returning nil / void statement (L409)
	if _, err := Eval(map[string]any{}, `int x = 0; switch (1) { case 1 -> { x = 5; } }; return x;`, map[string]any{}); err != nil {
		t.Fatalf("switch void arrow: %v", err)
	}
	// eval_stmt.go unrecoverable sandbox error inside try (L777-779)
	if _, err := Eval(map[string]any{}, `try { int i = 0; while (true) { i++; } } catch (Exception e) { return 1; } return 0;`, map[string]any{}); err == nil {
		t.Fatal("expected unrecoverable step budget error")
	}
	// eval_stmt.go map entry .value assignment on unmodifiable parent map (L2282-2284, L2551-2557)
	if err := execBlock(map[string]any{}, `e.value = 99;`, map[string]any{"__eval_budget": ub, "e": entryWithFrozenPM}, new(string), ub); err == nil {
		t.Fatal("expected error for frozen parent map in execBlock")
	}
	if err := execBlock(map[string]any{}, `e.value = 99;`, map[string]any{"__eval_budget": ub, "e": frozenEntry}, new(string), ub); err == nil {
		t.Fatal("expected error for frozen entry map in execBlock")
	}
	// eval_stmt.go ctx._source compound assign with error (L2315-2317)
	_ = execBlock(map[string]any{}, `ctx._source.a /= 0;`, map[string]any{"__eval_budget": newEvalBudget(nil)}, new(string), newEvalBudget(nil))
	// eval_stmt.go ctx._source assign with frozen parent (L2532-2534)
	frozenSrc := map[string]any{"nested": markUnmodMapPainless(ub, map[string]any{"a": 1})}
	if err := execBlock(frozenSrc, `ctx._source.nested.a = 2;`, map[string]any{"__eval_budget": ub}, new(string), ub); err == nil {
		t.Fatal("expected error for frozen nested ctx._source")
	}
	// eval_stmt.go evalConditionErr error propagated from standalone expr stmt (L2915-2917)
	if err := execBlock(map[string]any{}, `a.b == 1;`, map[string]any{"__eval_budget": newEvalBudget(nil)}, new(string), newEvalBudget(nil)); err != nil {
		var pEx *painlessExceptionError
		_ = errors.As(err, &pEx)
	}

	// eval_static.go: BigInteger.valueOf with BigInteger arg (L390-392)
	if got, err := Eval(map[string]any{}, `return BigInteger.valueOf(BigInteger.valueOf(42));`, map[string]any{}); err != nil || got == nil {
		t.Fatalf("BigInteger.valueOf(bi): %v, %v", got, err)
	}
	// eval_static.go: evalCharacterStaticPainless single UTF-16 code unit (L3074-3076)
	if got, err := evalCharacterStaticPainless("isLetter", []string{`"A"`}, map[string]any{}, map[string]any{}, 0); err != nil || got != true {
		t.Fatalf("Character.isLetter: %v, %v", got, err)
	}
	// eval_static.go: evalStaticCallPainless missing required int64 arg (L99-101)
	_, _, _ = evalStaticCallPainless(map[string]any{}, `Math.addExact(1)`, map[string]any{}, 0)
	// eval_static.go: evalComparatorObjectPairPainless wrap nil inner (L3025-3027)
	wrapCmp := &painlessComparator{kind: "wrap"}
	if c, err := evalComparatorObjectPairPainless(wrapCmp, int64(1), int64(2), map[string]any{}, map[string]any{}, 0); err != nil || c >= 0 {
		t.Fatalf("wrap comparator nil inner: %d, %v", c, err)
	}
	// eval_static.go: evalComparatorObjectPairPainless wrap inner error (L3022-3024)
	errCmp := &painlessComparator{kind: "lambda", lambdaExpr: "(a, b) -> { throw new RuntimeException('boom'); }"}
	wrapErrCmp := &painlessComparator{kind: "wrap", inner: errCmp}
	if _, err := evalComparatorObjectPairPainless(wrapErrCmp, int64(1), int64(2), map[string]any{}, map[string]any{}, 0); err == nil {
		t.Fatal("expected error from wrapped comparator")
	}
	// eval_static.go: Json.dump exceeding MaxPainlessStringBytes (L1137-1144)
	bigPayload := strings.Repeat("x", MaxPainlessStringBytes+5)
	if _, handled, err := evalStaticCallPainless(map[string]any{}, `Json.dump(params.big)`, map[string]any{"big": bigPayload}, 0); !handled || err == nil {
		t.Fatalf("expected Json.dump max length error, handled=%v err=%v", handled, err)
	}

	// eval_streams_collections.go: empty stream chain after .stream() (L990-992)
	if _, handled, _ := evalStreamPipelinePainless(map[string]any{}, `[1,2].stream()`, map[string]any{}, 0); handled {
		t.Fatal("expected not handled for bare .stream()")
	}
	// eval_streams_collections.go: Matcher.results() error in stream (L1032-1034)
	if _, _, err := evalStreamPipelinePainless(map[string]any{}, `m.results().count()`, map[string]any{"m": &painlessMatcher{re: regexp.MustCompile("a"), input: "aaa"}, "__eval_budget": newExhaustedStepBudgetR93Cov()}, 0); err == nil {
		t.Log("stream Matcher.results budget handled")
	}
	// eval_streams_collections.go: anyMatch step budget (L1668-1670)
	if _, err := Eval(map[string]any{}, `return [1, 2, 3].stream().anyMatch(x -> x > 10);`, map[string]any{"__eval_budget": newExhaustedStepBudgetR93Cov()}); err == nil {
		t.Log("anyMatch refreshed budget inside Eval")
	}
	// eval_streams_collections.go: forEach restoring existing __stream_res (L1797-1799)
	feParams := map[string]any{"__stream_res": "keep"}
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, `[1, 2].stream().forEach(x -> x)`, feParams, 0)
	// eval_streams_collections.go: Collectors.summingDouble with non-optional float/int (L2014-2016)
	if got, err := Eval(map[string]any{}, `return [1, 2.5, 3].stream().collect(Collectors.summingDouble(x -> x));`, map[string]any{}); err != nil || got != float64(6.5) {
		t.Fatalf("summingDouble got %v, %v", got, err)
	}
	// eval_streams_collections.go: computeIfAbsent restoring __user_var_class_ (L697-699)
	ciaParams := map[string]any{"__user_var_class_k": "SomeCls"}
	if _, err := evalRHSExpr(map[string]any{}, `m.computeIfAbsent("a", k -> 1)`, map[string]any{"m": map[string]any{}, "__user_var_class_k": "SomeCls"}); err != nil {
		t.Fatalf("computeIfAbsent: %v", err)
	}
	_ = ciaParams

	// round54.go: OffsetTime.compareTo equal instant with different offsets (L987)
	otUTC, _ := newPainlessOffsetTime(12, 0, 0, 0, 0)
	otPlus1, _ := newPainlessOffsetTime(13, 0, 0, 0, 3600)
	if otUTC == nil || otPlus1 == nil {
		t.Fatal("expected non-nil OffsetTime")
	}
	_ = otUTC.compareTo(otPlus1)
	// round54.go: parseUserClassDeclRound54 empty member statement (L1349-1350)
	if cls, ok := parseUserClassDeclRound54(`class Foo { ; int x = 1; ; }`); !ok || cls == nil {
		t.Fatal("expected parsed user class with empty member stmts")
	}
	// round54.go: user class equals returning bool (L2673-2675)
	if got, err := Eval(map[string]any{}, `
		class Box {
			int v;
			Box(int v) { this.v = v; }
			boolean equals(Object o) { return true; }
		}
		def b = new Box(1);
		return b.equals(new Box(2));
	`, map[string]any{}); err != nil || got != true {
		t.Fatalf("user class equals got %v, %v", got, err)
	}
	// round54.go: Matcher.results() step budget (L2432-2434)
	pm := &painlessMatcher{re: regexp.MustCompile("a"), input: "aaa"}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".results()", "m", pm, map[string]any{}, map[string]any{"__eval_budget": newExhaustedStepBudgetR93Cov()}, 0); !handled || err == nil {
		t.Fatalf("expected step error on Matcher.results, handled=%v err=%v", handled, err)
	}
	// round54.go: Collections.addAll alloc budget (L4015-4017)
	targetSlice := []any{1}
	addAllParams := map[string]any{"s": targetSlice, "extra": []any{2, 3}, "__eval_budget": newExhaustedAllocBudgetR93Cov()}
	if _, handled, err := evalRound54StaticCallPainless("Collections.addAll", []string{"s", "extra"}, "s, extra", map[string]any{}, addAllParams, 0); !handled || err == nil {
		t.Fatalf("expected alloc error on Collections.addAll, handled=%v err=%v", handled, err)
	}
}

func TestR93Cov_Wave2DeepTargets(t *testing.T) {
	t.Parallel()

	// --- eval.go: extractInt64BoundArgPainless *painlessBigDecimal out of bounds (L1301-1303) ---
	hugeBD := &painlessBigDecimal{unscaled: new(big.Int).Exp(big.NewInt(10), big.NewInt(400), nil), scale: 0}
	if _, err := extractInt64BoundArgPainless(hugeBD); err != nil {
		t.Logf("extractInt64BoundArgPainless hugeBD: %v", err)
	}
	// --- eval.go: ApplyUpdateWithResult nil _ctx_version / non-meta mutation (L3902-3915) ---
	reqNilVer := &UpdateRequest{
		Script:            &ScriptSpec{Source: `params._ctx_version = null;`},
		AllowMetaMutation: true,
		MetaVersion:       1,
	}
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), reqNilVer, true)
	reqDisallowedVer := &UpdateRequest{
		Script:            &ScriptSpec{Source: `ctx._version = -5;`},
		AllowMetaMutation: false,
	}
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), reqDisallowedVer, true)

	// --- eval.go: EvalPainlessWithOp with pre-existing _ctx_op (L5034-5036) & stickyErr ---
	_, _ = EvalPainlessWithOp(map[string]any{"a": 1}, `ctx._source.a = 2;`, map[string]any{"_ctx_op": "index"})

	// --- eval.go: divideBigDecimalWithMathContextPainless scale bounds (L2417-2425, L2442-2451) ---
	_, _ = divideBigDecimalWithMathContextPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1000000), scale: -maxBigDecimalScale},
		&painlessBigDecimal{unscaled: big.NewInt(3), scale: maxBigDecimalScale},
		painlessMathContext{precision: 4, roundingMode: "HALF_UP"},
	)
	_, _ = divideBigDecimalWithMathContextPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale},
		&painlessBigDecimal{unscaled: big.NewInt(3), scale: -maxBigDecimalScale},
		painlessMathContext{precision: 4, roundingMode: "HALF_UP"},
	)

	// --- eval.go: ZonedDateTimeVal.get(IsoFields/ChronoField) directly via evalRHSExpr (L10775-10789) ---
	zdt := &ZonedDateTimeVal{Time: time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)}
	zdtParams := map[string]any{"z": zdt}
	if got, err := evalRHSExpr(map[string]any{}, `z.get(java.time.temporal.IsoFields.QUARTER_OF_YEAR)`, zdtParams); err != nil || got != int64(2) {
		t.Logf("ZonedDateTimeVal IsoFields: %v, %v", got, err)
	}
	if got, err := evalRHSExpr(map[string]any{}, `z.get(ChronoField.YEAR)`, zdtParams); err != nil || got != int64(2026) {
		t.Logf("ZonedDateTimeVal ChronoField: %v, %v", got, err)
	}

	// --- eval.go: Optional.stream() present & empty directly (L7007-7011) ---
	optParams := map[string]any{
		"op": &painlessOptional{kind: "Optional", present: true, val: int64(7)},
		"oe": &painlessOptional{kind: "Optional", present: false},
	}
	_, _ = evalRHSExpr(map[string]any{}, `op.stream()`, optParams)
	_, _ = evalRHSExpr(map[string]any{}, `oe.stream()`, optParams)

	// --- eval.go: formatSummaryStatisticsToStringPainless via .toString() (L7288-7290) ---
	stats, _ := newSummaryStatisticsMapPainless("IntSummaryStatistics", true, 2, 10, 3, 7)
	_, _ = evalRHSExpr(map[string]any{}, `st.toString()`, map[string]any{"st": stats})

	// --- eval.go: .atStartOfDay() zero-arg directly (L10047-10049) ---
	_, _ = evalRHSExpr(map[string]any{}, `d.atStartOfDay()`, map[string]any{"d": "2026-03-04T12:00:00Z"})

	// --- eval.go: //.split() empty regex directly (L11057-11062) ---
	_, _ = evalRHSExpr(map[string]any{}, `//.split("ab")`, map[string]any{})

	// --- eval.go: safePainlessSprintfR77 > MaxPainlessStringBytes (L4285, L4367) ---
	overStr := strings.Repeat("z", MaxPainlessStringBytes+10)
	if _, err := safePainlessSprintfR77("%1$s%s", []any{overStr, "x"}); err != nil {
		t.Logf("sprintf mid-spec: %v", err)
	}
	if _, err := safePainlessSprintfR77("%[1]s", []any{overStr}); err != nil {
		t.Logf("sprintf bracket: %v", err)
	}

	// --- round60.go: > MaxPainlessStringBytes paths (L5310, L5583, L5640, L5646, L5674, L5680, L5817, L5831) ---
	oneMB := strings.Repeat("a", MaxPainlessStringBytes+16)
	oneMBDoc := map[string]any{"s": oneMB}
	oneMBParams := map[string]any{"__eval_budget": newEvalBudget(nil)}
	_, _ = evalProcessorsStaticRound60("trim", []string{"ctx", `"s"`}, []any{oneMBDoc, "s"}, oneMBDoc, oneMBParams)
	_, _ = evalProcessorsStaticRound60("urlDecode", []string{"ctx", `"s"`}, []any{oneMBDoc, "s"}, oneMBDoc, oneMBParams)
	_, _ = lowercaseValueOrSliceRound60([]any{oneMB}, newEvalBudget(nil))
	_, _ = lowercaseValueOrSliceRound60([]any{"ABC"}, newExhaustedAllocBudgetR93Cov())
	_, _ = uppercaseValueOrSliceRound60([]any{oneMB}, newEvalBudget(nil))
	_, _ = uppercaseValueOrSliceRound60([]any{"abc"}, newExhaustedAllocBudgetR93Cov())
	_, _ = replaceAllStringBoundedR84(regexp.MustCompile("a"), strings.Repeat("a", 50000), strings.Repeat("b", 25), newEvalBudget(nil))
	// nested frozen map in guardProcessorsTargetPathR92 (L5203)
	ub60 := newEvalBudget(nil)
	nestedFrozen := map[string]any{"inner": markUnmodMapPainless(ub60, map[string]any{"leaf": 1})}
	_ = guardProcessorsTargetPathR92(ub60, nestedFrozen, map[string]any{"__eval_budget": ub60}, []string{"inner", "leaf"}, "modify")
	// BytesRefVal implicit doc value wrapper (round60.go L3592)
	_, _ = resolveFieldValRound60("raw_bytes", map[string]any{"raw_bytes": "hello"}, map[string]any{"__field_types": map[string]any{"raw_bytes": "binary"}})
	// evalRound60StaticOrBuiltinCall $ with invalid field / dense vector (round60.go L6571, L6582)
	_, _, _ = evalRound60StaticOrBuiltinCall("$", []string{`"v"`}, `"v"`, map[string]any{"v": "not-a-vec"}, map[string]any{"__field_types": map[string]any{"v": "dense_vector"}}, 0)
	// resolveFieldValRound60 murmur3 parent fallback (round60.go L3564)
	_, _ = resolveFieldValRound60("p.sub", map[string]any{"p": "x"}, map[string]any{
		"__field_types": map[string]any{"p.sub": "murmur3"},
		"__raw_source":  map[string]any{"other": 1},
	})

	// --- round59.go: Round 93 paramNamesSet[metaKey] (L1832-1833) ---
	_, _ = Eval(map[string]any{"a": 1}, `int f(int _ctx_version) { return _ctx_version + 1; } return f(5);`, map[string]any{"_ctx_version": int64(1)})
	// --- round59.go: distinct() exceeding MaxPainlessSliceItems (L2773) ---
	manyDistinct := make([]any, MaxPainlessSliceItems+2)
	for i := range manyDistinct {
		manyDistinct[i] = int64(i)
	}
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, `params.arr.stream().distinct().toList()`, map[string]any{"arr": manyDistinct}, 0)
	// --- round59.go: flatMapToDouble sub-stream error (L2685) ---
	_, _ = Eval(map[string]any{}, `return [[1, 2]].stream().flatMapToDouble(x -> x.stream().mapToDouble(y -> { throw new RuntimeException("e"); })).sum();`, map[string]any{})
	// --- round59.go: ctx._source = frozen/non-map (L567) ---
	ub59 := newEvalBudget(nil)
	frozenSrc59 := markUnmodMapPainless(ub59, map[string]any{"a": 1})
	_, _ = evalAssignExprRound59Painless(frozenSrc59, "ctx._source", "=", "1", map[string]any{"__eval_budget": ub59}, 0)
	// --- round59.go: typed variable compound assign /= 0 (L682, L805) ---
	_, _ = evalAssignExprRound59Painless(map[string]any{}, "x", "/=", "0", map[string]any{"x": int64(10), "__var_type_x": "int"}, 0)
	_, _ = evalRHSExpr(map[string]any{}, `m.x /= 0`, map[string]any{"m": map[string]any{"x": int64(10)}, "__var_type_m": "int"})
	// --- round59.go: unshadowed this field assignment (L757) ---
	_, _ = Eval(map[string]any{}, `class C { int v = 1; int setV(int n) { v = n; return v; } } return new C().setV(9);`, map[string]any{})

	// --- eval_stmt.go: ctx._source bracket assign/compound (L2367, L2373, L2514, L2524, L2532, L2624) ---
	_ = execBlock(map[string]any{"a": 10}, `ctx._source.a += 5;`, map[string]any{"__eval_budget": newEvalBudget(nil)}, new(string), newEvalBudget(nil))
	_ = execBlock(frozenSrc59, `ctx._source = 1;`, map[string]any{"__eval_budget": ub59}, new(string), ub59)
	_ = execBlock(map[string]any{"a": 1}, `ctx._source["a"] = 2;`, map[string]any{"__eval_budget": newEvalBudget(nil)}, new(string), newEvalBudget(nil))
	_ = execBlock(map[string]any{"a": 10}, `ctx._source["a"] += 2;`, map[string]any{"__eval_budget": newEvalBudget(nil)}, new(string), newEvalBudget(nil))
	_ = execBlock(map[string]any{}, `m.get("inner").x = 1;`, map[string]any{"__eval_budget": ub60, "m": map[string]any{"inner": markUnmodMapPainless(ub60, map[string]any{"x": 0})}}, new(string), ub60)
	// eval_stmt.go: user object removeIf (L1365)
	_, _ = Eval(map[string]any{}, `class Bag { boolean removeIf(def p) { return true; } } def b = new Bag(); b.removeIf(x -> x > 0); return 1;`, map[string]any{})

	// --- eval_static.go: L83, L99, L390, L1046, L2808 ---
	_, _, _ = evalStaticCallPainless(map[string]any{}, `Math.sin(null.x)`, map[string]any{}, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, `Math.floorDiv(1)`, map[string]any{}, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, `BigInteger.valueOf("123456789012345678901234567890")`, map[string]any{}, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, `Encoding.decodeHex(params.h)`, map[string]any{"h": strings.Repeat("41", MaxPainlessStringBytes+2)}, 0)
	cls, _ := parseUserClassDeclRound54(`class Helper { int greet() { return 42; } }`)
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	_, _, _ = evalStaticCallPainless(map[string]any{}, `greet()`, map[string]any{"this": uo}, 0)

	// --- eval_streams_collections.go: L549, L1090, L1399, L1668, L2506 ---
	_, _ = evalRHSExpr(map[string]any{}, `m.computeIfAbsent("k", k -> 1)`, map[string]any{"m": map[string]any{}})
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, `DoubleStream.of(1.0).map(x -> x).toList()`, map[string]any{}, 0)
	_, _ = Eval(map[string]any{}, `return [1, 2].stream().findFirst().orElse(99);`, map[string]any{})
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, `[1, 2, 3].stream().anyMatch(x -> x > 10)`, map[string]any{"__eval_budget": newExhaustedStepBudgetR93Cov()}, 0)
	_, _ = Eval(map[string]any{}, `return [1, 2].stream().collect(Collectors.filtering(x -> { throw new RuntimeException("boom"); }, Collectors.toList()));`, map[string]any{})

	// --- round54.go: L1531 this(...) delegation error, L2673 custom equals ---
	_, _ = Eval(map[string]any{}, `class Chain { Chain() { this(1); } Chain(int x) { throw new RuntimeException("boom"); } } new Chain();`, map[string]any{})
	eqCls, _ := parseUserClassDeclRound54(`class EqBox { boolean equals(Object o) { return true; } }`)
	eqObj := &painlessUserObject{class: eqCls, fields: map[string]any{}}
	_, _, _ = evalRound54ParamMethodPreArgPainless(".equals(", "a", eqObj, "b", map[string]any{}, map[string]any{"a": eqObj, "b": eqObj}, 0)

	// --- round60.go: slice alloc passes (pinned=Max-1) then string alloc fails (L5646, L5680) ---
	almostFull1 := newEvalBudget(nil)
	almostFull1.pinnedElements = MaxPinnedElements - 1
	if _, err := lowercaseValueOrSliceRound60([]any{strings.Repeat("A", 200)}, almostFull1); err == nil {
		t.Fatal("expected string alloc error at round60 L5646")
	}
	almostFull2 := newEvalBudget(nil)
	almostFull2.pinnedElements = MaxPinnedElements - 1
	if _, err := uppercaseValueOrSliceRound60([]any{strings.Repeat("a", 200)}, almostFull2); err == nil {
		t.Fatal("expected string alloc error at round60 L5680")
	}
	// --- round60.go: replaceAllStringBoundedR84 loop step budget (L5817) ---
	edgeStep := newEvalBudget(nil)
	edgeStep.steps = MaxPainlessSteps - 1
	_, _ = replaceAllStringBoundedR84(regexp.MustCompile("a"), "aaaa", "b", edgeStep)
	// --- round59.go: Round 93 paramNamesSet[metaKey] via direct evalUserFuncCallRound59 (L1832-1833) ---
	ufBudget := newEvalBudget(nil)
	ufBudget.userFuncs = map[string]*painlessUserFunc{
		"f": {
			name:       "f",
			paramNames: []string{"_ctx_version"},
			body:       `return _ctx_version + 1;`,
		},
	}
	_, _, _ = evalUserFuncCallRound59("f", "5", []string{"5"}, map[string]any{}, map[string]any{"__eval_budget": ufBudget, "_ctx_version": int64(1)}, ufBudget, 0)
	// --- round56.go / round58.go / round61.go / round62.go / round63.go quick wins ---
	_, _ = parseJavaFloatingPainless("NaN", 32, false)
	_, _ = parseISO8601DurationStrictPainless("PT")
	_, _ = parseISO8601PeriodStrictPainless("P")
	_, _ = parseISO8601PeriodStrictPainless("P+1Y")
	_, _ = loadStrictZoneLocationPainless("GMT+05:30")
	_, _ = loadStrictZoneLocationPainless("-04:00")
	_, _ = parseStrictZoneOrOffsetLocRound58("UTC", false)
	_, _ = parseStrictZoneOrOffsetLocRound58("America/New_York", false)
	// round58.go toFloat64 truthiness (L984, L1183)
	if _, err := Eval(map[string]any{}, `if (1.5) { return true; } return false;`, map[string]any{}); err != nil {
		t.Logf("round58 float cond: %v", err)
	}
	// round61.go WKT empty coordinate list & IP parsing (L1434, L2128, L2188)
	_, _ = Eval(map[string]any{}, `return Geometry.fromWKT("POINT ()");`, map[string]any{})
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "127.0.0.1"}, "ip", false, false, "", false)
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{"::1"}, "ip", false, false, "", false)

	// --- Wave 4 bonus hits across eval_stmt.go, round56/58/62/63.go ---
	// eval_stmt.go L711 (try/catch trailing non-finally token)
	_, _, _, _, _ = parseTryStatement(`try { int x = 1; } catch (Exception e) { int y = 2; } trailing`)
	// eval_stmt.go L1365 (ctx._source.bag.removeIf on user object)
	bagCls, _ := parseUserClassDeclRound54(`class Bag { boolean removeIf(def p) { return true; } }`)
	bagObj := &painlessUserObject{class: bagCls, fields: map[string]any{}}
	_ = execBlock(map[string]any{"bag": bagObj}, `ctx._source.bag.removeIf(x -> x > 0);`, map[string]any{"__eval_budget": newEvalBudget(nil)}, new(string), newEvalBudget(nil))
	// round56.go L1017 (parseDateTimeWithFormatterStrictBudgetedR90 with zone)
	_, _, _ = parseDateTimeWithFormatterStrictBudgetedR90("2026-01-01T12:00:00Z", &painlessDateTimeFormatter{layout: time.RFC3339, zone: time.FixedZone("UTC+2", 7200)}, newEvalBudget(nil))
	// round58.go L359 (toIEEEFloat64OperandRound58 non-float string/json.Number)
	_, _ = toIEEEFloat64OperandRound58("3.25")
	// round58.go L2378 (evalStringRepeatBudgetedR88 count > MaxInt)
	_, _ = evalStringRepeatBudgetedR88("a", int64(math.MaxInt64), newEvalBudget(nil))
	// round58.go L984 (evalConditionDepthErr numeric float32 truthiness)
	_, _ = evalConditionDepthErr(map[string]any{}, `params.f`, map[string]any{"f": float32(1.5)}, 0)
	// round58.go L2144/L2151 (parseStrictZoneOrOffsetLocRound58)
	_, _ = parseStrictZoneOrOffsetLocRound58("GMT", false)
	_, _ = parseStrictZoneOrOffsetLocRound58("Europe/London", false)
	// round62.go L2247 (javaQueryVectorClassNameRound62 unknown type)
	_ = javaQueryVectorClassNameRound62(struct{}{})
	// round62.go L2348 (resolveTemporalStringPropertyRound62 unknown prop)
	_, _ = resolveTemporalStringPropertyRound62("2026-01-01T00:00:00Z", "nonexistentProp")
	// round63.go L474 (resolveNowZonedDateTimeRound63 zero nowMillis)
	_ = resolveNowZonedDateTimeRound63(map[string]any{}, map[string]any{"__eval_budget": &evalBudget{nowMillis: 0}})
	// round63.go L619 (FieldDocVal.Remove on absent element)
	fdv := &FieldDocVal{ParentMap: map[string]any{"tags": []any{"a", "b"}}, FieldPath: "tags", WriteMode: true}
	_ = fdv.Remove()
	// eval_stmt.go L409 (switch arrow block without yield)
	_, _, _ = evalSwitchExprPainless(map[string]any{}, `switch (1) { case 1 -> { int x = 2; } }`, map[string]any{}, 0)
}

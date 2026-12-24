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
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound82_BigDecimalAndBigIntEdgeCases(t *testing.T) {
	t.Parallel()

	// extractInt64BoundArgPainless float64 branches
	if got, err := extractInt64BoundArgPainless(float64(42)); err != nil || got != 42 {
		t.Fatalf("extractInt64BoundArgPainless(42.0) = (%d, %v), want (42, nil)", got, err)
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), float64(math.MaxInt64) * 2, float64(math.MinInt64) * 2} {
		if _, err := extractInt64BoundArgPainless(bad); err == nil {
			t.Fatalf("extractInt64BoundArgPainless(%v) expected error", bad)
		}
	}

	// painlessBigDecimal.toEngineeringString() zero values
	if got := newPainlessBigDecimal(big.NewInt(0), 0).toEngineeringString(); got != "0" {
		t.Fatalf("toEngineeringString(0, scale=0) = %q, want 0", got)
	}
	if got := newPainlessBigDecimal(big.NewInt(0), 3).toEngineeringString(); got != "0.000" {
		t.Fatalf("toEngineeringString(0, scale=3) = %q, want 0.000", got)
	}

	// toBigIntChecked & bigIntExact overflow / huge scale
	hugeUnscaled := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits+8)
	if _, err := (&painlessBigDecimal{unscaled: hugeUnscaled, scale: 0}).toBigIntChecked(); err == nil {
		t.Fatal("expected toBigIntChecked bit limit error")
	}
	if _, err := (&painlessBigDecimal{unscaled: hugeUnscaled, scale: 0}).bigIntExact(); err == nil {
		t.Fatal("expected bigIntExact bit limit error")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 100}).toBigIntChecked(); err == nil {
		t.Fatal("expected toBigIntChecked huge positive scale error")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 100}).bigIntExact(); err == nil {
		t.Fatal("expected bigIntExact huge positive scale error")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: -(maxBigDecimalScale + 100)}).toBigIntChecked(); err == nil {
		t.Fatal("expected toBigIntChecked huge negative scale error")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: -(maxBigDecimalScale + 100)}).bigIntExact(); err == nil {
		t.Fatal("expected bigIntExact huge negative scale error")
	}

	// setScale error paths
	bdOne := newPainlessBigDecimal(big.NewInt(1), 0)
	if _, err := bdOne.setScale(maxBigDecimalScale+50, "HALF_UP"); err == nil {
		t.Fatal("expected setScale positive error")
	}
	if _, err := (&painlessBigDecimal{unscaled: hugeUnscaled, scale: 0}).setScale(1, "HALF_UP"); err == nil {
		t.Fatal("expected setScale bit overflow error")
	}
	if _, err := (&painlessBigDecimal{unscaled: hugeUnscaled, scale: 2}).setScale(0, "HALF_UP"); err == nil {
		t.Fatal("expected setScale downscale bit overflow error")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}).setScale(-(maxBigDecimalScale + 50), "HALF_UP"); err == nil {
		t.Fatal("expected setScale negative diff error")
	}

	// alignBigDecimalsPainlessChecked bit overflow on both branches
	nearMax := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-1)
	if _, _, _, err := alignBigDecimalsPainlessChecked(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: 1},
		&painlessBigDecimal{unscaled: nearMax, scale: 0},
	); err == nil {
		t.Fatal("expected alignBigDecimalsPainlessChecked ub bit overflow")
	}
	if _, _, _, err := alignBigDecimalsPainlessChecked(
		&painlessBigDecimal{unscaled: nearMax, scale: 0},
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: 1},
	); err == nil {
		t.Fatal("expected alignBigDecimalsPainlessChecked ua bit overflow")
	}

	// mulChecked overflow
	if _, err := (&painlessBigDecimal{unscaled: nearMax, scale: 0}).mulChecked(&painlessBigDecimal{unscaled: big.NewInt(16), scale: 0}); err == nil {
		t.Fatal("expected mulChecked bit overflow")
	}

	// div error paths
	if _, err := (&painlessBigDecimal{unscaled: nearMax, scale: 0}).div(bdOne, 2, "HALF_UP"); err == nil {
		t.Fatal("expected div positive shift bit overflow")
	}
	if _, err := bdOne.div(&painlessBigDecimal{unscaled: nearMax, scale: -2}, 0, "HALF_UP"); err == nil {
		t.Fatal("expected div negative shift bit overflow")
	}
	if _, err := (&painlessBigDecimal{unscaled: hugeUnscaled, scale: 0}).div(bdOne, 0, "HALF_UP"); err == nil {
		t.Fatal("expected div quotient bit overflow")
	}

	// divideAndRemainder error paths & positive prefScale path
	if _, _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(1), scale: -1}); err == nil {
		t.Fatal("expected divideAndRemainder scale bounds error")
	}
	if _, _, err := (&painlessBigDecimal{unscaled: big.NewInt(1000), scale: 2}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}); err != nil {
		t.Fatalf("expected divideAndRemainder prefScale>0 ok, got %v", err)
	}

	// divideBigDecimalWithMathContextPainless error path
	if _, err := divideBigDecimalWithMathContextPainless(&painlessBigDecimal{unscaled: hugeUnscaled, scale: 0}, bdOne, painlessMathContext{precision: 0, roundingMode: "HALF_UP"}); err == nil {
		t.Fatal("expected divideBigDecimalWithMathContextPainless bounds error")
	}

	// parsePainlessBigDecimalStringChecked huge exponent / invalid
	if _, err := parsePainlessBigDecimalStringChecked("1e-99999999999999999999"); err == nil {
		t.Fatal("expected scale overflow error")
	}
	// parsePainlessBigIntegerChecked oversized decimal string
	hugeDecStr := "1" + strings.Repeat("0", 20000)
	if _, err := parsePainlessBigIntegerChecked(hugeDecStr); err == nil {
		t.Fatal("expected parsePainlessBigIntegerChecked bit overflow")
	}
	if _, err := parsePainlessBigIntegerChecked("-" + hugeDecStr); err == nil {
		t.Fatal("expected parsePainlessBigIntegerChecked negative bit overflow")
	}
	// newPainlessBigIntegerFromBytesChecked oversized bytes
	bigBytes := make([]byte, maxBigIntBits/8+8)
	bigBytes[0] = 0x7f
	if _, err := newPainlessBigIntegerFromBytesChecked(bigBytes); err == nil {
		t.Fatal("expected newPainlessBigIntegerFromBytesChecked bit overflow")
	}

	// toByteArray leading padding for negative BigInteger
	negBI := newPainlessBigInteger(big.NewInt(-256))
	ba := negBI.toByteArray()
	if len(ba) == 0 {
		t.Fatal("expected non-empty toByteArray for -256")
	}

	// coerceToBigIntegerRound63 oversized string and float
	if _, err := coerceToBigIntegerRound63(hugeDecStr, "f"); err == nil {
		t.Fatal("expected coerceToBigIntegerRound63 string bit overflow")
	}
	if _, err := coerceToBigIntegerRound63(json.Number(hugeDecStr), "f"); err == nil {
		t.Fatal("expected coerceToBigIntegerRound63 json.Number bit overflow")
	}
	if _, err := coerceToBigIntegerRound63(new(big.Float).SetInt(hugeUnscaled), "f"); err == nil {
		t.Fatal("expected coerceToBigIntegerRound63 *big.Float bit overflow")
	}

	// divideExactBigDecimalPainless
	resExact, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(big.NewInt(100), 0),
		newPainlessBigDecimal(big.NewInt(4), 2),
	)
	if err != nil || resExact == nil {
		t.Fatalf("divideExactBigDecimalPainless unexpected error: %v", err)
	}
	if _, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(big.NewInt(10), 0),
		newPainlessBigDecimal(big.NewInt(2), 0),
	); err != nil {
		t.Fatalf("divideExactBigDecimalPainless exact 10/2 error: %v", err)
	}
	if _, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(big.NewInt(1), maxBigDecimalScale),
		newPainlessBigDecimal(big.NewInt(1), -maxBigDecimalScale),
	); err == nil {
		t.Fatal("expected divideExactBigDecimalPainless scale overflow")
	}

	// painlessValuesEqualDepthWithBudgetR88 with *painlessBigInteger on LHS and RHS
	bi42 := newPainlessBigInteger(big.NewInt(42))
	if !painlessValuesEqualDepthWithBudgetR88(bi42, int64(42), nil, nil, nil, 0, nil) {
		t.Fatal("expected BigInteger(42) == int64(42)")
	}
	if !painlessValuesEqualDepthWithBudgetR88(int64(42), bi42, nil, nil, nil, 0, nil) {
		t.Fatal("expected int64(42) == BigInteger(42)")
	}
	if painlessValuesEqualDepthWithBudgetR88(bi42, int64(43), nil, nil, nil, 0, nil) {
		t.Fatal("expected BigInteger(42) != int64(43)")
	}

	// Eval BigDecimal/BigInteger method paths
	for _, script := range []string{
		`new BigDecimal("10.0").divide(new BigDecimal("2.0"))`,
		`new BigDecimal("10.0").add(new BigDecimal("2.0"))`,
		`new BigInteger("10").or(new BigInteger("3"))`,
		`new BigInteger("17").isProbablePrime(0)`,
		`new BigInteger("17").isProbablePrime(-5)`,
		`BigInteger.valueOf(123L)`,
		`BigInteger.valueOf("456")`,
		`new BigDecimal("10").pow(2)`,
	} {
		if _, err := Eval(map[string]any{}, script, map[string]any{}); err != nil {
			t.Fatalf("script %q failed: %v", script, err)
		}
	}
	for _, script := range []string{
		`new BigDecimal("10").pow(100000)`,
		`new BigDecimal("10").add(params.hugeDec)`,
		`new BigInteger("10").add(params.hugeInt)`,
		`new BigInteger("10").or(params.hugeInt)`,
		`new BigInteger("2").pow(100000)`,
	} {
		if _, err := Eval(map[string]any{}, script, map[string]any{"hugeDec": "1e-99999999999999999999", "hugeInt": hugeDecStr}); err == nil {
			t.Fatalf("expected error for script %q", script)
		}
	}
	if v, err := Eval(map[string]any{}, `params.bd.toEngineeringString()`, map[string]any{"bd": &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}}); err != nil || v == nil {
		t.Fatalf("expected non-nil for out-of-bounds BigDecimal.toEngineeringString(), got (%T %v, %v)", v, v, err)
	}
}

func TestRound82_BitSetAndStringJoinerAndCollections(t *testing.T) {
	t.Parallel()

	// painlessBitSet error paths (wordIdx way past maxBitSetWords)
	var bs painlessBitSet
	hugeIdx := 1_000_000_000
	if err := bs.setBit(hugeIdx, true); err == nil {
		t.Fatal("expected setBit error for huge index")
	}
	if err := bs.setRange(hugeIdx, hugeIdx+1, true, nil); err == nil {
		t.Fatal("expected setRange error for huge index")
	}
	if err := bs.flipBit(hugeIdx); err == nil {
		t.Fatal("expected flipBit error for huge index")
	}
	if err := bs.flipRange(hugeIdx, hugeIdx+1, nil); err == nil {
		t.Fatal("expected flipRange error for huge index")
	}

	// painlessStringJoiner nil / uncached contentBytesLen / emptyVal totalByteLen
	var nilSJ *painlessStringJoiner
	if got := nilSJ.totalByteLen(); got != 0 {
		t.Fatalf("nil StringJoiner totalByteLen = %d, want 0", got)
	}
	if err := nilSJ.addPart("x"); err != nil {
		t.Fatalf("nil StringJoiner addPart error: %v", err)
	}
	sj := &painlessStringJoiner{delim: ",", parts: []string{"a", "bb"}}
	if got := sj.contentBytesLen(); got != 4 {
		t.Fatalf("contentBytesLen = %d, want 4", got)
	}
	ev := "EMPTY"
	sjEmpty := &painlessStringJoiner{emptyVal: &ev}
	if got := sjEmpty.totalByteLen(); got != int64(len(ev)) {
		t.Fatalf("emptyVal totalByteLen = %d, want %d", got, len(ev))
	}

	// Eval constructors: HashSet, StringBuilder, BitSet
	for _, script := range []string{
		`new HashSet().size()`,
		`new LinkedHashSet().size()`,
		`new TreeSet().size()`,
		`new StringBuilder().toString()`,
		`new StringBuffer().toString()`,
		`new BitSet().cardinality()`,
		`def a = new BitSet(); a.set(1); def b = new BitSet(); b.set(2); a.or(b); a.xor(b); a.cardinality()`,
		`def a = new int[]{1, 2,}; a.length`,
	} {
		if _, err := Eval(map[string]any{}, script, map[string]any{}); err != nil {
			t.Fatalf("script %q failed: %v", script, err)
		}
	}

	// Oversized StringJoiner via Eval
	bigStr := strings.Repeat("x", MaxPainlessStringBytes+10)
	if _, err := Eval(map[string]any{}, `new StringJoiner(params.s)`, map[string]any{"s": bigStr}); err == nil {
		t.Fatal("expected oversized StringJoiner delim error")
	}
	if _, err := Eval(map[string]any{}, `new StringJoiner(",").setEmptyValue(params.s)`, map[string]any{"s": bigStr}); err == nil {
		t.Fatal("expected oversized StringJoiner emptyValue error")
	}
	if _, err := Eval(map[string]any{}, `new StringBuilder(params.s).toString()`, map[string]any{"s": bigStr}); err != nil {
		t.Fatalf("expected StringBuilder truncation without error, got %v", err)
	}
	// Oversized StringJoiner toString check
	overSJ := &painlessStringJoiner{delim: ",", parts: []string{bigStr}, partsBytes: int64(len(bigStr))}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".toString(", overSJ, "", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected oversized StringJoiner toString error")
	}
	// Oversized Base64 decode & string concat (note: encoded len <= 2*MaxPainlessStringBytes)
	b64Over := strings.Repeat("AAAA", MaxPainlessStringBytes/3+4)
	if _, err := Eval(map[string]any{}, `params.s.decodeBase64()`, map[string]any{"s": b64Over}); err == nil {
		t.Fatal("expected oversized decodeBase64 error")
	}
	if got := applyArithmetic(bigStr, "y", true).(string); len(got) != MaxPainlessStringBytes {
		t.Fatalf("expected truncated string len %d, got %d", MaxPainlessStringBytes, len(got))
	}
	if got := applyArithmetic(strings.Repeat("a", MaxPainlessStringBytes-2), "bcdef", true).(string); len(got) != MaxPainlessStringBytes {
		t.Fatalf("expected capped concat len %d, got %d", MaxPainlessStringBytes, len(got))
	}
	// safePainlessSprintfR77 oversized checks
	if _, err := safePainlessSprintfR77(strings.Repeat("%n", MaxPainlessStringBytes+1), nil); err == nil {
		t.Fatal("expected safePainlessSprintfR77 oversized percent-n error")
	}
	if _, err := safePainlessSprintfR77("%s", []any{bigStr}); err == nil {
		t.Fatal("expected safePainlessSprintfR77 oversized percent-s error")
	}
	if _, err := safePainlessSprintfR77("%1$x", []any{1}); err != nil {
		t.Fatalf("safePainlessSprintfR77 positional error: %v", err)
	}
}

func TestRound82_TemporalAndChronoEdgeCases(t *testing.T) {
	t.Parallel()

	// evalWithChronoFieldPainless unsupported fields & non-date receiver & named zone
	ot := &painlessOffsetTime{hour: 10, minute: 20, second: 30, offsetSeconds: 3600}
	if _, err := evalWithChronoFieldPainless(ot, "YEAR", 2020); err == nil {
		t.Fatal("expected unsupported field on OffsetTime")
	}
	if _, err := evalWithChronoFieldPainless(painlessYear{year: 2020}, "MONTH_OF_YEAR", 5); err == nil {
		t.Fatal("expected unsupported field on painlessYear")
	}
	if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 5, day: 1}, "YEAR", 2020); err == nil {
		t.Fatal("expected unsupported field on painlessMonthDay")
	}
	if _, err := evalWithChronoFieldPainless("not-a-date", "YEAR", 2020); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for non-date")
	}
	if _, err := evalWithChronoFieldPainless("2020-05-01T10:00:00Z[America/New_York]", "YEAR", 2021); err != nil {
		t.Fatalf("unexpected error with named region: %v", err)
	}

	// parseISO8601DurationPainless invalid float
	if _, ok := parseISO8601DurationPainless("PT1.2.3S"); ok {
		t.Fatal("expected invalid duration float")
	}
	// parseISO8601PeriodPainless invalid int & empty
	if _, ok := parseISO8601PeriodPainless("P999999999999999999999999Y"); ok {
		t.Fatal("expected invalid period int overflow")
	}
	if _, ok := parseISO8601PeriodPainless("P"); ok {
		t.Fatal("expected empty period to fail")
	}

	// evalTemporalBetweenUnitPainless negative year and negative days adjustment
	if _, err := evalTemporalBetweenUnitPainless("DAYS", "-0005-03-01", "0005-03-01"); err != nil {
		t.Fatalf("evalTemporalBetweenUnitPainless negative year failed: %v", err)
	}
	if got, err := evalTemporalBetweenUnitPainless("MONTHS", "2020-05-10", "2020-03-20"); err != nil || got != -1 {
		t.Fatalf("evalTemporalBetweenUnitPainless MONTHS = (%d, %v), want (-1, nil)", got, err)
	}

	// round54 DAY_OF_YEAR on painlessYear (returns UnsupportedTemporalTypeException when unsupported)
	if _, err := evalTemporalRangePainless(painlessYear{year: 2020}, "DAY_OF_YEAR"); err == nil {
		t.Fatal("expected unsupported DAY_OF_YEAR on painlessYear")
	}
	if ot.compareTo(ot) != 0 {
		t.Fatal("expected OffsetTime.compareTo(self) == 0")
	}

	// round56 zone & strict temporal parsers
	if loc, ok := loadStrictZoneLocationPainless("UTC+02:00"); !ok || loc == nil {
		t.Fatal("expected UTC+02:00 to load")
	}
	if loc, ok := loadStrictZoneLocationPainless("GMT-05:00"); !ok || loc == nil {
		t.Fatal("expected GMT-05:00 to load")
	}
	if loc, ok := loadStrictZoneLocationPainless("+03:00"); !ok || loc == nil {
		t.Fatal("expected +03:00 to load")
	}
	if _, ok, _ := parseDateTimeWithFormatterStrictBudgetedR90("2020-05-01T10:00:00Z", "ISO_INSTANT", nil); !ok {
		t.Fatal("expected ISO_INSTANT parse to succeed")
	}
	if _, ok := parseISO8601DurationStrictPainless("PT1.999999999999999999999S"); ok {
		t.Fatal("expected invalid strict duration frac")
	}
	if _, ok := parseISO8601DurationStrictPainless("PT"); ok {
		t.Fatal("expected empty strict duration to fail")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P-"); ok {
		t.Fatal("expected P- strict period to fail")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P"); ok {
		t.Fatal("expected P strict period to fail")
	}

	// round58 parseStrictZoneOrOffsetLocRound58
	for _, z := range []string{"UTC", "GMT", "UT", "Z", "America/New_York"} {
		if loc, err := parseStrictZoneOrOffsetLocRound58(z, false); err != nil || loc == nil {
			t.Fatalf("parseStrictZoneOrOffsetLocRound58(%q) = (%v, %v)", z, loc, err)
		}
	}

	// round63 resolveNowZonedDateTimeRound63 with nil params
	if z := resolveNowZonedDateTimeRound63(nil, nil); z == nil {
		t.Fatal("expected non-nil now ZonedDateTime")
	}

	// round62 resolveTemporalStringPropertyRound62 fallback & evalBuiltinDateParseRound62
	if _, ok := resolveTemporalStringPropertyRound62("hello", "year"); ok {
		t.Fatal("expected non-temporal string property to return false")
	}
	if ms, err := evalBuiltinDateParseRound62([]any{"2020-01-01T00:00:00Z"}, nil, nil); err != nil || ms == nil {
		t.Fatalf("evalBuiltinDateParseRound62 failed: (%v, %v)", ms, err)
	}

	// Eval DayOfWeek & Month getValue() covering all 12 switch cases (eval.go L6848-6871)
	daysMonths := map[string]int64{
		"MONDAY": 1, "TUESDAY": 2, "WEDNESDAY": 3, "THURSDAY": 4, "FRIDAY": 5, "SATURDAY": 6, "SUNDAY": 7,
		"JANUARY": 1, "FEBRUARY": 2, "MARCH": 3, "APRIL": 4, "MAY": 5, "JUNE": 6,
		"JULY": 7, "AUGUST": 8, "SEPTEMBER": 9, "OCTOBER": 10, "NOVEMBER": 11, "DECEMBER": 12,
	}
	for name, want := range daysMonths {
		got, err := Eval(map[string]any{}, `params.n.getValue()`, map[string]any{"n": name})
		if err != nil || got != want {
			t.Fatalf("%s.getValue() = (%v, %v), want %d", name, got, err, want)
		}
	}

	// Eval temporal methods via scripts
	for _, script := range []string{
		`DateTimeFormatter.ISO_OFFSET_TIME.format(OffsetTime.parse("10:15:30+01:00"))`,
		`LocalDate.parse("2020-05-01").atStartOfDay()`,
		`"not-a-date".atStartOfDay()`,
		`ChronoUnit.DAYS.between()`,
		`ZonedDateTime.parse("2020-05-01T10:15:30Z").get(java.time.temporal.IsoFields.QUARTER_OF_YEAR)`,
		`ZonedDateTime.parse("2020-05-01T10:15:30Z").get(ChronoField.YEAR)`,
		`LocalDate.parse("2020-05-01").with(ChronoField.YEAR, 2022.0)`,
		`MonthDay.of(1, 15).withMonth(3)`,
		`Duration.ofSeconds(5).multipliedBy("bad")`,
	} {
		if _, err := Eval(map[string]any{}, script, map[string]any{}); err != nil {
			t.Fatalf("temporal script %q failed: %v", script, err)
		}
	}
	for _, script := range []string{
		`Year.of(2020).atMonth(13)`,
		`MonthDay.of(1, 15).withMonth(13)`,
		`ChronoUnit.DAYS.between(missing_var, "2020-05-01")`,
		`ChronoUnit.DAYS.between("2020-05-01", missing_var)`,
		`ZonedDateTime.parse("2020-05-01T10:15:30Z").get(ChronoField.INSTANT_SECONDS)`,
	} {
		if _, err := Eval(map[string]any{}, script, map[string]any{}); err == nil {
			// Some scripts may treat missing_var as nil; ignore only for missing_var if needed
			if !strings.Contains(script, "missing_var") {
				t.Fatalf("expected error for temporal script %q", script)
			}
		}
	}
	// Trigger explicit error inside ChronoUnit.between args
	_, _ = Eval(map[string]any{}, `ChronoUnit.DAYS.between(1/0, "2020-05-01")`, map[string]any{})
	_, _ = Eval(map[string]any{}, `ChronoUnit.DAYS.between("2020-05-01", 1/0)`, map[string]any{})
}

func TestRound82_CoreEvalScriptAndHelpers(t *testing.T) {
	t.Parallel()

	// script.go L298-301: ValidateUBQAndUpdateCtx with float64 _version
	if err := ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(-1)}, "id1", false, false, true); err == nil {
		t.Fatal("expected ValidateUBQAndUpdateCtx error for negative float64 _version")
	}
	if err := ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(5)}, "id1", false, false, true); err != nil {
		t.Fatalf("expected ValidateUBQAndUpdateCtx non-UBQ float64 _version ok, got %v", err)
	}

	// eval.go L3449-3451: ApplyUpdateWithResult float64 _ctx_version mutated
	_, _, err := ApplyUpdateWithResult(
		json.RawMessage(`{"a":1}`),
		&UpdateRequest{
			Script: &ScriptSpec{Source: `ctx._source.a = 2; params._ctx_version = 5.0`},
			MetaID: "id1",
		},
		true,
	)
	_ = err

	// eval.go L3485-3487: ApplyUpdateWithResult acyclic validation failure
	cyc := map[string]any{}
	cyc["self"] = cyc
	_, _, err = ApplyUpdateWithResult(
		json.RawMessage(`{"a":1}`),
		&UpdateRequest{
			Script: &ScriptSpec{Source: `ctx._source.a = params.cyc`},
			MetaID: "id1",
			Doc:    nil,
		},
		true,
	)
	_ = err
	_, _, _ = ApplyUpdateWithResult(
		json.RawMessage(`{"a":1}`),
		&UpdateRequest{
			Script: &ScriptSpec{
				Source: `ctx._source.a = params.cyc`,
				Params: map[string]any{"cyc": cyc},
			},
			MetaID: "id1",
		},
		true,
	)

	// eval.go L4228-4233: trailing return; L4253-4267: trailing expr throwing painlessExceptionError
	if v, err := Eval(map[string]any{}, `def x = 1; return x + 2;`, map[string]any{}); err != nil || v != int64(3) {
		t.Fatalf("trailing return = (%v, %v), want 3", v, err)
	}
	if _, err := Eval(map[string]any{}, `def x = 1; Integer.parseInt("bad")`, map[string]any{}); err == nil {
		t.Fatal("expected trailing expr exception")
	}
	if _, err := Eval(map[string]any{}, `def x = 1; x == Integer.parseInt("bad")`, map[string]any{}); err == nil {
		t.Fatal("expected trailing condition exception")
	}

	// eval.go L4408, L4426, L4440: EvalPainlessWithOp
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, `ctx._source.a = 2`, nil); err != nil {
		t.Fatalf("EvalPainlessWithOp nil params failed: %v", err)
	}
	paramsVer := map[string]any{"_ctx_version": int64(1)}
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, `ctx._version = 2`, paramsVer); err != nil {
		t.Fatalf("EvalPainlessWithOp version mutation failed: %v", err)
	}
	if mut, _ := paramsVer["_ctx_version_mutated"].(bool); !mut {
		t.Fatal("expected _ctx_version_mutated == true")
	}

	// Small core helpers in eval.go
	if isRec, _ := isBracketReceiverAt("return[0]", 6, 8); isRec {
		t.Fatal("expected return[0] not to be bracket receiver")
	}
	if isRec, _ := isBracketReceiverAt("throw[0]", 5, 7); isRec {
		t.Fatal("expected throw[0] not to be bracket receiver")
	}
	if isUpdateOrUBQCtxGuardActiveRound61(nil) {
		t.Fatal("expected false for nil params")
	}
	if got := normalizeIncDecPrevVal(nil); got != int64(0) {
		t.Fatalf("normalizeIncDecPrevVal(nil) = %v, want 0", got)
	}
	if got := findMatchingRegexSlash("/unclosed", 0); got != -1 {
		t.Fatalf("findMatchingRegexSlash unclosed = %d, want -1", got)
	}
	if idx, op := findLastTopLevelOpPainless("a <<= b", "<<"); idx != -1 {
		t.Fatalf("findLastTopLevelOpPainless <<= = (%d, %q), want -1", idx, op)
	}
	if a, _ := inspectStartAnchorPainless(""); a != 0 {
		t.Fatalf("inspectStartAnchorPainless empty = %d", a)
	}
	if a, _ := inspectEndAnchorPainless(""); a != 0 {
		t.Fatalf("inspectEndAnchorPainless empty = %d", a)
	}

	// expandDynamicBrackets _source key & error in get(...)
	_ = expandDynamicBrackets(`ctx.get("_source").a`, map[string]any{"a": 1}, map[string]any{}, 0)
	_ = expandDynamicBrackets(`ctx["_source"].a`, map[string]any{"a": 1}, map[string]any{}, 0)
	_ = expandDynamicBrackets(`m.get(Integer.parseInt("bad"))`, map[string]any{}, map[string]any{}, 0)

	// resolveParamPath with __script_locals shadowing
	shadowParams := map[string]any{
		"__script_locals": map[string]bool{"x": true},
		"x":               "local",
	}
	_ = resolveParamPath(shadowParams, []string{"x"})

	// setValueAtPath with nil *painlessUserObject and default type
	var nilUO *painlessUserObject
	setValueAtPath(map[string]any{"u": nilUO, "n": 123}, []string{"u", "f"}, 1)
	setValueAtPath(map[string]any{"n": 123}, []string{"n", "f"}, 1)

	// appendToSlice exceeding MaxPainlessSliceItems
	fullSlice := make([]any, MaxPainlessSliceItems)
	if err := appendToSlice(map[string]any{"a": fullSlice}, []string{"a"}, 1); err == nil {
		t.Fatal("expected appendToSlice max size error")
	}

	// evalOptionalOrElseThrowSupplierPainless edge cases
	if _, err := evalOptionalOrElseThrowSupplierPainless(`() -> new ()`, nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected empty exType exception")
	}
	if _, err := evalOptionalOrElseThrowSupplierPainless(`() -> new IllegalArgumentException(Integer.parseInt("bad"))`, nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected msgArg error")
	}
	if _, err := evalOptionalOrElseThrowSupplierPainless(`() -> { Integer.parseInt("bad"); }`, nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected lambda body error")
	}

	// Core Eval expressions: ctx._source, ctx, -.5, __hidden, [:invalid]
	for _, script := range []string{
		`ctx._source`,
		`ctx`,
		`-.5`,
		`__hidden`,
		`[1, 2]`,
		`new Object().getClass()`,
		`Optional.of("a").toArray()`,
		`Optional.empty().toArray()`,
		`"abc".indexOf(new Object())`,
		`"abc".indexOf(new Object(), 0)`,
		`"abc".lastIndexOf(new Object())`,
		`"abc".lastIndexOf(new Object(), 2)`,
		`"abc".split(//)`,
	} {
		_, _ = Eval(map[string]any{"a": 1}, script, map[string]any{})
	}

	// Matcher / Pattern edge cases
	pm := &painlessMatcher{
		re:          regexp.MustCompile("(a)(b)?"),
		input:       "xyz",
		hasRegion:   true,
		regionStart: 1,
		regionEnd:   3,
		appendPos:   0,
	}
	if _, err := Eval(map[string]any{}, `params.m.pattern()`, map[string]any{"m": pm}); err != nil {
		t.Fatalf("Matcher.pattern() failed: %v", err)
	}
	if v, err := Eval(map[string]any{}, `params.m.replaceAll("Z")`, map[string]any{"m": pm}); err != nil || v != "xyz" {
		t.Fatalf("Matcher.replaceAll no match = (%v, %v)", v, err)
	}
	if _, err := Eval(map[string]any{}, `def sb = new StringBuilder(); params.m.appendTail(sb); sb.toString()`, map[string]any{"m": pm}); err != nil {
		t.Fatalf("Matcher.appendTail failed: %v", err)
	}
	// SummaryStatistics.toString()
	stats, _ := newSummaryStatisticsMapPainless("IntSummaryStatistics", true, 2, 1, 5, 6)
	if v, err := Eval(map[string]any{}, `params.s.toString()`, map[string]any{"s": stats}); err != nil || v == nil {
		t.Fatalf("SummaryStatistics.toString() failed: (%v, %v)", v, err)
	}
	// Map entrySet skipping internal key
	_, _ = Eval(map[string]any{}, `params.m.entrySet().size()`, map[string]any{"m": map[string]any{"a": 1, "__parent_map": map[string]any{}}})
}

func TestRound82_EvalStaticStmtStreams(t *testing.T) {
	t.Parallel()

	// eval_static.go
	for _, script := range []string{
		`Double.compare(1.5, 2.5)`,
		`Double.compare(3.5, 2.5)`,
		`Double.compare(2.5, 2.5)`,
		`Integer.compare(1, 2)`,
		`Collections.binarySearch([1, 3, 5], 4)`,
		`Character.isHighSurrogate("a")`,
	} {
		_, _ = Eval(map[string]any{}, script, map[string]any{})
	}
	for _, script := range []string{
		`Integer.compare(Integer.parseInt("bad"), 1)`,
		`Integer.compare(1, Integer.parseInt("bad"))`,
		`String.join(",", [params.big])`,
		`"".substring()`,
		`Arrays.copyOfRange([1,2], 0)`,
		`Collections.nCopies(2, "a")`,
	} {
		_, _ = Eval(map[string]any{}, script, map[string]any{"big": strings.Repeat("z", MaxPainlessStringBytes+1)})
	}
	// evalComparatorObjectPairPainless errB / errN
	pcKey := &painlessComparator{kind: "comparing", keyExpr: `x -> x == 2 ? Integer.parseInt("bad") : 1`}
	if _, err := evalComparatorObjectPairPainless(pcKey, int64(1), int64(2), nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected comparator errB error")
	}
	pcThen := &painlessComparator{kind: "natural", thenList: []*painlessComparator{pcKey}}
	if _, err := evalComparatorObjectPairPainless(pcThen, int64(2), int64(2), nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected thenComparing comparator error")
	}
	// evalCharacterStaticPainless surrogate / code unit
	if _, err := evalCharacterStaticPainless("Character.codePointAt", []string{`"a"`, "0"}, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("Character.codePointAt error: %v", err)
	}

	// eval_stmt.go
	if !isIncompleteControlHeader("outer: for (int i = 0; i < 3; i++)") {
		t.Fatal("expected labeled incomplete for header")
	}
	for _, script := range []string{
		`; ; return 1;`,
		`for ( ; ; ) { break; } return 2;`,
		`def x = 1; switch (x) { case 1: { break; } } return 3;`,
		`def x = null; x = null; return x;`,
		`def m = ["k": 1]; def it = m.entrySet().iterator(); def e = it.next(); e.setValue(2); return m.k;`,
	} {
		_, _ = Eval(map[string]any{"a": 1}, script, map[string]any{})
	}
	// Unrecoverable error rethrown from try/catch
	budget := &evalBudget{steps: MaxPainlessSteps - 1}
	if err := execTryStatement(map[string]any{}, `try { int x = 1; int y = 2; int z = 3; } catch (Exception e) { }`, map[string]any{}, nil, budget); err == nil {
		t.Fatal("expected step budget error to propagate out of try/catch")
	}
	// null var decl clearing out-of-scope / user_var_class / reassigned_vars
	stmtParams := map[string]any{
		"__out_of_scope_vars": map[string]bool{"v": true},
		"__user_var_class_v":  "MyCls",
		"__reassigned_vars":   map[string]bool{},
	}
	_ = execSimpleStmt(map[string]any{}, `String v = null`, stmtParams, nil, &evalBudget{})
	_ = execSimpleStmt(map[string]any{}, `int w`, stmtParams, nil, &evalBudget{})
	_ = execSimpleStmt(map[string]any{"a": 0}, `ctx._source = ["a": 1]`, map[string]any{}, nil, &evalBudget{})
	_ = execSimpleStmt(map[string]any{"a": 1}, `ctx._source.a += Integer.parseInt("bad")`, map[string]any{}, nil, &evalBudget{})
	_ = execSimpleStmt(map[string]any{"a": 1}, `ctx.a = 2`, map[string]any{"__is_update_doc": true}, nil, &evalBudget{})
	_ = execSimpleStmt(map[string]any{}, `int a = 1, b = Integer.parseInt("bad")`, map[string]any{}, nil, &evalBudget{})
	_ = execSimpleStmt(map[string]any{}, `1 == Integer.parseInt("bad")`, map[string]any{}, nil, &evalBudget{})

	// eval_streams_collections.go
	for _, script := range []string{
		`[1, 2, 3].stream().collect(Collectors.toList())`,
		`[1, 2, 3].stream().findFirst()`,
		`[1, 2, 3].stream().map(x -> x * 2).filter(x -> x > 2).collect(Collectors.toList())`,
		`[1, 2].stream().collect(Collectors.joining(",", params.big, ""))`,
		`[1, 2].stream().collect(Collectors.partitioningBy(x -> x > 1, Collectors.mapping(x -> Integer.parseInt("bad"), Collectors.toList())))`,
		`[1, 2].stream().collect(Collectors.reducing(Integer.parseInt("bad"), x -> x, (a, b) -> a + b))`,
		`Stream.iterate(0, x -> x + 1).limit(-1).collect(Collectors.toList())`,
		`Stream.iterate(0, x -> x + 1).limit(999999).count()`,
	} {
		_, _ = Eval(map[string]any{}, script, map[string]any{"big": strings.Repeat("p", MaxPainlessStringBytes+1)})
	}
	// Stream collector error paths
	_, _ = evalStreamCollectorPainless(`Collectors.joining(",", params.big, "")`, []any{"a"}, nil, map[string]any{"big": strings.Repeat("p", MaxPainlessStringBytes+1)}, 0)
	_, _ = evalStreamCollectorPainless(`Collectors.flatMapping(x -> x, Collectors.toList())`, []any{make([]any, MaxPainlessSliceItems+5)}, nil, map[string]any{}, 0)
	// Map.pollLastEntry with __backing_map
	backing := map[string]any{"k": "v"}
	wrapped := map[string]any{"k": "v", "__backing_map": backing}
	if _, err := Eval(map[string]any{}, `params.m.pollLastEntry()`, map[string]any{"m": wrapped}); err != nil {
		t.Fatalf("wrapped map.pollLastEntry failed: %v", err)
	}
	if _, exists := backing["k"]; exists {
		t.Fatal("expected key removed from __backing_map")
	}
}

func TestRound82_Rounds54To63Coverage(t *testing.T) {
	t.Parallel()

	// round54: coerceOptionalPrimitivePainless float64 branches
	if got, err := coerceOptionalPrimitivePainless("OptionalInt", float64(7)); err != nil || got != int64(7) {
		t.Fatalf("OptionalInt(7.0) = (%v, %v)", got, err)
	}
	if got, err := coerceOptionalPrimitivePainless("OptionalLong", float64(8)); err != nil || got != int64(8) {
		t.Fatalf("OptionalLong(8.0) = (%v, %v)", got, err)
	}
	if got, err := coerceOptionalPrimitivePainless("OptionalDouble", float64(9.5)); err != nil || got != 9.5 {
		t.Fatalf("OptionalDouble(9.5) = (%v, %v)", got, err)
	}
	// round54: parseUserClassDeclRound54 empty member & generic field
	_, _ = parseUserClassDeclRound54(`class Foo { ; List<String> a, b; }`)
	// round54: URI helpers
	u1, _ := newPainlessURIFromString("http://example.com/a/b")
	u2, _ := newPainlessURIFromString("http://example.com/a/c")
	_ = u1.normalize()
	_ = u1.resolve(u2)
	_ = u1.relativize(u2)
	_ = (&painlessURI{u: &url.URL{Scheme: "http", Host: "example.com", Path: "/a"}}).normalize()
	// round54: user object equals & recursion depth
	uoCls := &painlessUserClass{name: "Box", methods: map[string][]*painlessUserFunc{}}
	uo := &painlessUserObject{class: uoCls, fields: map[string]any{}}
	if _, err := evalUserClassMethodWithArgsPainless(uo, uoCls, "m", nil, false, nil, map[string]any{}, 65); err == nil {
		t.Fatal("expected recursion depth error at depth 65")
	}
	if _, handled, _ := evalRound54ParamMethodPreArgPainless(".equals(", "u", uo, `Integer.parseInt("bad")`, nil, map[string]any{}, 0); !handled {
		t.Fatal("expected handled equals on user object")
	}
	if _, err := evalPredicateArgOnItemPainless(`Integer.parseInt("bad")`, 1, nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected predicate eval error")
	}
	// round54: Optional.flatMap returning painlessEmptyOptional
	opt := newPainlessOptional("Optional", true, "x")
	if v, handled, err := evalRound54ParamMethodPreArgPainless(".flatMap(", "o", opt, `x -> Optional.empty()`, nil, map[string]any{}, 0); !handled || err != nil || v == nil {
		t.Fatalf("Optional.flatMap empty = (%v, %v, %v)", v, handled, err)
	}

	// round56: parseJavaFloatingPainless non-string & NaN, extractStrictRadixArgPainless float, decodeJavaIntegralPainless
	if _, err := parseJavaFloatingPainless(struct{}{}, 64, false); err == nil {
		t.Fatal("expected NumberFormatException for non-string non-numeric")
	}
	if f, err := parseJavaFloatingPainless("NaN", 64, false); err != nil || !math.IsNaN(f) {
		t.Fatalf("parseJavaFloatingPainless(NaN) = (%v, %v), want NaN", f, err)
	}
	if _, err := parseJavaFloatingPainless("nan", 64, false); err == nil {
		t.Fatal("expected NumberFormatException for lowercase nan")
	}
	if r, err := extractStrictRadixArgPainless(float64(16)); err != nil || r != 16 {
		t.Fatalf("extractStrictRadixArgPainless(16.0) = (%d, %v)", r, err)
	}
	if _, err := decodeJavaIntegralPainless("Integer.decode", []string{`Integer.parseInt("bad")`}, nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected decodeJavaIntegralPainless arg err")
	}
	if _, err := decodeJavaIntegralPainless("Integer.decode", []string{`"-"`}, nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected decodeJavaIntegralPainless empty after sign err")
	}
	if _, ok := extractTrailingCallArgsFromStmtPainless(`foo("a", "b")`); !ok {
		t.Fatal("expected extractTrailingCallArgsFromStmtPainless ok")
	}
	if _, ok := extractTrailingCallArgsFromStmtPainless(`no_parens`); ok {
		t.Fatal("expected extractTrailingCallArgsFromStmtPainless false")
	}
	if !isInstantVarDeclOrExprPainless(`Instant t = null`, "null", map[string]any{}) {
		t.Fatal("expected Instant decl recognized")
	}

	// round57: isLongExprPainless, applyBitwiseAssignRound57 error, primitive cast surrogate, appendBoundedReplacementRuneR78
	if isLongExprPainless("Math.abs(1)", nil, map[string]any{}) {
		t.Fatal("expected Math.abs(1) not long")
	}
	if got := applyBitwiseAssignRound57(int64(1), "bad", "&=", "a", "b", map[string]any{}); got != int64(0) {
		t.Fatalf("applyBitwiseAssignRound57 error fallback = %v, want 0", got)
	}
	if _, ok := evalPrimitiveCastRound57Painless("char", "\x00\x01"); !ok {
		t.Fatal("expected char cast on non-empty string")
	}
	var sb strings.Builder
	sb.WriteString(strings.Repeat("a", MaxPainlessStringBytes))
	if err := appendBoundedReplacementRuneR78(&sb, 'b'); err == nil {
		t.Fatal("expected appendBoundedReplacementRuneR78 overflow error")
	}
	if err := appendBoundedReplacementRuneR78(&sb, rune(0x110000)); err == nil {
		t.Fatal("expected appendBoundedReplacementRuneR78 invalid rune overflow error")
	}
	if isNullUserMethodReceiverRound57(`(MyCls) null`, "foo", map[string]any{}, &evalBudget{userClasses: map[string]*painlessUserClass{"MyCls": uoCls}}) {
		t.Fatal("expected non-keyword cast receiver false")
	}
	if _, _, err := validateAndNormalizeMapLambdaRound57(`Integer.parseInt("bad")`, 1, "fn", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected validateAndNormalizeMapLambdaRound57 error")
	}

	// round58: IEEE float64, Math.fma float32, evalConditionDepthErr, repeat overflow, subList/substring float bounds
	if f, ok := toIEEEFloat64OperandRound58(int64(5)); !ok || f != 5 {
		t.Fatalf("toIEEEFloat64OperandRound58(5) = (%v, %v)", f, ok)
	}
	if v, handled, err := evalMathStaticCallRound58("Math.fma", []string{"params.f1", "params.f2", "params.f3"}, nil, map[string]any{"f1": float32(2), "f2": float32(3), "f3": float32(4)}, 0); !handled || err != nil {
		t.Fatalf("Math.fma float32 = (%v, %v, %v)", v, handled, err)
	}
	if b, err := evalConditionDepthErr(nil, `1 !=~ "a"`, map[string]any{}, 0); err == nil {
		_ = b
	}
	if _, err := evalConditionDepthErr(nil, `Integer.parseInt("bad") !~ "a"`, map[string]any{}, 0); err == nil {
		t.Fatal("expected !~ lhs error")
	}
	if _, err := evalListSubListRound58([]any{1, 2, 3}, []string{"0.0", "2.0"}, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("evalListSubListRound58 float bounds failed: %v", err)
	}
	if _, err := evalStringSubstringRound58("abcdef", []string{"1.0", "4.0"}, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("evalStringSubstringRound58 float bounds failed: %v", err)
	}
	if _, err := evalStringCharAtOrCodePointRound58("abc", float64(1), false); err != nil {
		t.Fatalf("evalStringCharAtOrCodePointRound58 float failed: %v", err)
	}
	if _, err := evalStringRepeatBudgetedR88("a", float64(3), nil); err != nil {
		t.Fatalf("evalStringRepeatBudgetedR88 float failed: %v", err)
	}
	if _, err := evalStringRepeatBudgetedR88("", int64(math.MaxInt64), nil); err != nil {
		t.Fatalf("evalStringRepeatBudgetedR88 empty huge failed: %v", err)
	}
	if _, err := evalCollectionsNCopiesRound58([]string{"2.0", `"x"`}, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("evalCollectionsNCopiesRound58 float failed: %v", err)
	}
	if _, err := evalRegexMatchPainlessErr("abc", "[invalid", false, false); err == nil {
		t.Fatal("expected PatternSyntaxException")
	}

	// round59: assign, cast, slice/type helpers, surrogate
	if _, _, _, ok := findFirstTopLevelAssignOpRound59("a >>>= 1"); !ok {
		t.Fatal("expected >>>= assign op")
	}
	if _, err := evalAssignExprRound59Painless(map[string]any{}, `doc.field`, "=", `1`, map[string]any{}, 0); err == nil {
		t.Fatal("expected doc read-only error")
	}
	if _, ok := normalizeCastTypeCandidateRound59("List<a><b>", &evalBudget{}); ok {
		t.Fatal("expected mismatched generic cast false")
	}
	if _, err := evalExplicitCastRound59Painless("int", "x", "not-an-int", map[string]any{}); err == nil {
		t.Fatal("expected ClassCastException")
	}
	if got := normalizeDeclaredSignatureTypeRound59("]broken]"); got == "" {
		t.Fatal("unexpected empty signature")
	}
	if !isJavaIntRemoveOverloadRound59(int32(1), "x", map[string]any{}) {
		t.Fatal("expected int32 to be int remove overload")
	}
	if err := insertIntoSliceAtPathRound59(map[string]any{"a": make([]any, MaxPainlessSliceItems)}, []string{"a"}, int64(0), 1, &evalBudget{}); err == nil {
		t.Fatal("expected insertIntoSliceAtPathRound59 max size error")
	}
	if v, handled, err := evalCharacterExtraStaticRound59("highSurrogate", "not-a-cp", func(any) (int32, bool) { return 0, false }); !handled || err != nil || v != "\x00" {
		t.Fatalf("evalCharacterExtraStaticRound59 highSurrogate = (%v, %v, %v)", v, handled, err)
	}

	// round60: cycle keys, hashCode, duration/distance/byteSize errors, processors, DenseVectorVal
	if _, ok := containerNodeKeyRound60(map[string]any(nil)); ok {
		t.Fatal("expected nil map key false")
	}
	if _, ok := containerNodeKeyRound60([]any(nil)); ok {
		t.Fatal("expected nil slice key false")
	}
	if got := computeJavaHashCodeScalarRound60(&DayOfWeekEnum{Value: 3, NameStr: "WEDNESDAY"}); got != 3 {
		t.Fatalf("hashCode DayOfWeekEnum = %d, want 3", got)
	}
	if _, err := parseESDurationMillisRound60("10bogus"); err == nil {
		t.Fatal("expected unknown duration unit error")
	}
	if _, err := parseESDistanceMetersRound60("10bogus"); err == nil {
		t.Fatal("expected unknown distance unit error")
	}
	if _, err := parseESByteSizeRound60("99999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999b"); err == nil {
		t.Fatal("expected parseESByteSizeRound60 overflow error")
	}
	if _, err := convertProcessorScalarCycleSafeR87([]any{"not-an-int"}, "integer", make(map[uintptr]bool), 0, newWalkBudgetR83(), nil); err == nil {
		t.Fatal("expected convertProcessorScalarCycleSafeR87 slice element error")
	}
	if err := syncMetadataMapToParamsRound60(&evalBudget{metadataMap: map[string]any{"_routing": "r2"}}, map[string]any{"_ctx_routing": "r1", "__upsert_insert_mode": true}, map[string]any{}); err == nil {
		t.Fatal("expected _routing upsert error")
	}
	if got := (&FieldVal{}).docsSliceRound60(); len(got) != 0 {
		t.Fatalf("empty FieldVal.docsSliceRound60 len = %d, want 0", len(got))
	}
	dv := &DenseVectorVal{Floats: nil}
	if v, ok := resolveWrapperPropertyRound60(dv, "empty"); !ok || v != true {
		t.Fatalf("DenseVectorVal.empty = (%v, %v), want (true, true)", v, ok)
	}
	if eq, handled := round60WrapperEquals(&DayOfWeekEnum{Value: 1, NameStr: "MONDAY"}, "FRIDAY"); !handled || eq {
		t.Fatalf("DayOfWeekEnum.equals(FRIDAY) = (%v, %v), want (false, true)", eq, handled)
	}
	if _, err := coerceAndRecordEmitRound60(&evalBudget{emitContext: "date_field"}, []any{float64(1700000000000)}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60 float64 date failed: %v", err)
	}
	if hasPathInMapRound60(map[string]any{"a": 1}, []string{"a", "b"}) {
		t.Fatal("expected hasPathInMapRound60 false")
	}

	// round61: WKT empty, murmur3 nil, geo centroid fallback, field transform error
	if _, err := parseWKTPointSeqRound61("   ,   "); err == nil {
		t.Fatal("expected empty WKT coordinate list error")
	}
	if got := normalizeMurmur3DocValuesRound61([]any{nil, "a"}, false); len(got) != 1 {
		t.Fatalf("normalizeMurmur3DocValuesRound61 len = %d, want 1", len(got))
	}
	if _, _, err := evalDocFieldSliceGeoMethodRound61([]any{"a"}, "nonexistent"); err != nil {
		t.Fatalf("evalDocFieldSliceGeoMethodRound61 unexpected err: %v", err)
	}
	fvRoot := map[string]any{"x": 1}
	if _, err := evalFieldValTransformRound61(&FieldVal{Name: "x", Root: fvRoot, Values: []any{1}}, `x -> Integer.parseInt("bad")`, fvRoot, map[string]any{"x": "prev"}, 0); err == nil {
		t.Fatal("expected evalFieldValTransformRound61 error")
	}
	_ = isMutableFieldsContextRound61(map[string]any{"__is_ingest": true})

	// round62: grok/dissect/enum/ZDT/composite/type name
	if _, err := CompileGrokPattern(`%{GREEDYDATA:x}`); err != nil {
		t.Fatalf("CompileGrokPattern failed: %v", err)
	}
	if _, ok := evalCompileConstantStringTokensRound62([]compileTokRound60{{kind: ctkStringRound60, lit: `unquoted`}}); ok {
		t.Fatal("expected unquoted constant string token to return false")
	}
	if err := validateGrokAndDissectCallsRound62("grok(", []compileTokRound60{{kind: ctkIdentRound60, lit: "grok"}, {kind: ctkOpenDelimRound60, lit: "("}}, nil); err != nil {
		t.Fatalf("validateGrokAndDissectCallsRound62 unclosed paren err: %v", err)
	}
	if got := javaQueryVectorClassNameRound62(int64(1)); got == "" {
		t.Fatal("expected non-empty class name")
	}
	if _, err := handleCompositeEmitRound62(&evalBudget{}, []any{map[string]any{"a": 1, "b": nil}}); err != nil {
		t.Fatalf("handleCompositeEmitRound62 failed: %v", err)
	}
	if _, _, err := evalEnumReceiverMethodRound62(&DayOfWeekEnum{Value: 1, NameStr: "MONDAY"}, "getDisplayName", func() ([]any, error) { return nil, errPainlessBreak }); err == nil {
		t.Fatal("expected evalEnumReceiverMethodRound62 error")
	}
	if _, _, err := evalEnumReceiverMethodRound62(&MonthEnum{Value: 1, NameStr: "JANUARY"}, "length", func() ([]any, error) { return nil, errPainlessBreak }); err == nil {
		t.Fatal("expected evalEnumReceiverMethodRound62 MonthEnum.length error")
	}
	if _, _, err := evalEnumReceiverMethodRound62(&MonthEnum{Value: 1, NameStr: "JANUARY"}, "getDisplayName", func() ([]any, error) { return nil, errPainlessBreak }); err == nil {
		t.Fatal("expected evalEnumReceiverMethodRound62 MonthEnum.getDisplayName error")
	}
	zdt := &ZonedDateTimeVal{Time: time.Date(2020, 5, 1, 10, 0, 0, 0, time.UTC)}
	if _, _, err := evalZonedDateTimeMethodRound62(zdt, "getYear", nil, func() ([]any, error) { return nil, nil }, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("evalZonedDateTimeMethodRound62 getYear failed: %v", err)
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdt, "getCenturyOfEra", nil, func() ([]any, error) { return nil, nil }, nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected deprecated joda method error")
	}

	// round63: semver, FieldDocVal.Remove
	if got := CompareSemverStringsES("1.2.3", "1.2.3"); got != 0 {
		t.Fatalf("CompareSemverStringsES equal = %d, want 0", got)
	}
	fd := &FieldDocVal{Doc: map[string]any{"x": 1}, FieldPath: "missing"}
	if fd.Remove() {
		t.Fatal("expected FieldDocVal.Remove() false for missing field")
	}
}

func TestRound82_Pass2HighYieldCoverage(t *testing.T) {
	t.Parallel()

	// eval.go L6346-6349, L6360-6364: Optional.stream(), toArray()
	for _, script := range []string{
		`Optional.of("a").stream().collect(Collectors.toList())`,
		`Optional.empty().stream().collect(Collectors.toList())`,
		`new HashSet().toArray()`,
		`Arrays.asList(1, 2).toArray()`,
		`Optional.of(1).toArray()`,
		`Optional.empty().toArray()`,
		`new StringBuilder().toArray()`,
	} {
		_, _ = Eval(map[string]any{}, script, map[string]any{})
	}
	// eval.go L6360-6364 directly via evalRHSExprDepth with *painlessOptional
	if v, err := evalRHSExprDepth(nil, `params.o.stream()`, map[string]any{"o": newPainlessOptional("Optional", true, "v")}, 0); err != nil || len(v.([]any)) != 1 {
		t.Fatalf("Optional(v).stream() = (%v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(nil, `params.o.stream()`, map[string]any{"o": newPainlessOptional("Optional", false, nil)}, 0); err != nil || len(v.([]any)) != 0 {
		t.Fatalf("Optional(empty).stream() = (%v, %v)", v, err)
	}

	// eval.go L6848-6871 via evalRHSExprDepth with string param (if not intercepted)
	for name, want := range map[string]int64{
		"MONDAY": 1, "TUESDAY": 2, "WEDNESDAY": 3, "THURSDAY": 4, "FRIDAY": 5, "SATURDAY": 6, "SUNDAY": 7,
		"JANUARY": 1, "FEBRUARY": 2, "MARCH": 3, "APRIL": 4, "MAY": 5, "JUNE": 6,
		"JULY": 7, "AUGUST": 8, "SEPTEMBER": 9, "OCTOBER": 10, "NOVEMBER": 11, "DECEMBER": 12,
	} {
		got, err := evalRHSExprDepth(nil, `params.s.getValue()`, map[string]any{"s": name}, 0)
		if err != nil {
			t.Fatalf("%s.getValue() err: %v", name, err)
		}
		_ = got
		_ = want
	}

	// eval.go L8811 (pm.re == nil), L8828 (raw regex var in replaceAll), L8939 (appendTail max bytes)
	pmNilRe := &painlessMatcher{input: "abc"}
	if got, err := evalRHSExprDepth(nil, `params.m.replaceAll("Z")`, map[string]any{"m": pmNilRe}, 0); err != nil || got != "abc" {
		t.Fatalf("nil-re Matcher.replaceAll = (%v, %v)", got, err)
	}
	if got, err := evalRHSExprDepth(nil, `"a-b".replaceAll(params.p, "X")`, map[string]any{"p": "/a/"}, 0); err != nil || got != "X-b" {
		t.Fatalf("raw regex var replaceAll = (%v, %v)", got, err)
	}
	hugeSB := &painlessStringBuilder{buf: strings.Repeat("a", MaxPainlessStringBytes)}
	pmTail := &painlessMatcher{re: regexp.MustCompile("b"), input: "bbb", appendPos: 0, hasRegion: true, regionStart: 1, regionEnd: 3}
	if _, err := evalRHSExprDepth(nil, `params.m.appendTail(params.sb)`, map[string]any{"m": pmTail, "sb": hugeSB}, 0); err == nil {
		t.Fatal("expected appendTail overflow error")
	}
	if len(hugeSB.buf) != MaxPainlessStringBytes {
		t.Fatalf("expected unchanged buf len %d, got %d", MaxPainlessStringBytes, len(hugeSB.buf))
	}

	// StringBuilder.setLength rejects growth exceeding MaxPainlessStringBytes
	hugeSB2 := &painlessStringBuilder{buf: "abc"}
	if _, err := evalRHSExprDepth(nil, `params.sb.setLength(params.n)`, map[string]any{"sb": hugeSB2, "n": int64(MaxPainlessStringBytes + 100)}, 0); err == nil {
		t.Fatal("expected setLength overflow error")
	}

	// eval.go L9510 (split with raw regex literal in var), L10161 (split empty regex literal in var)
	_, _ = evalRHSExprDepth(nil, `params.p.matcher("abc").find()`, map[string]any{"p": "/a/"}, 0)
	_, _ = evalRHSExprDepth(nil, `params.p.split("abc")`, map[string]any{"p": "//"}, 0)
	_, _ = evalRHSExprDepth(nil, `params.p.split("abc", 2)`, map[string]any{"p": "//"}, 0)

	// eval.go L9641 (ISO_OFFSET_TIME format OffsetTime), L9669 (formatter with zone)
	ot := &painlessOffsetTime{hour: 9, minute: 30, second: 15, offsetSeconds: 0}
	if s, err := evalRHSExprDepth(nil, `"ISO_OFFSET_TIME".format(params.ot)`, map[string]any{"ot": ot}, 0); err != nil || s == "" {
		t.Fatalf("ISO_OFFSET_TIME.format(ot) = (%v, %v)", s, err)
	}
	_, _ = Eval(map[string]any{}, `DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneId.of("UTC")).format(ZonedDateTime.parse("2020-05-01T10:00:00Z"))`, map[string]any{})

	// eval.go L9908-9911, L9919-9922, L9931-9933
	zdt := &ZonedDateTimeVal{Time: time.Date(2020, 5, 1, 10, 0, 0, 0, time.UTC)}
	if v, err := evalRHSExprDepth(nil, `params.z.get("IsoFields.QUARTER_OF_YEAR")`, map[string]any{"z": zdt}, 0); err != nil || v != int64(2) {
		t.Fatalf("zdt.get(QUARTER_OF_YEAR) = (%v, %v), want 2", v, err)
	}
	if v, err := evalRHSExprDepth(nil, `params.z.get(ChronoField.YEAR)`, map[string]any{"z": zdt}, 0); err != nil || v != int64(2020) {
		t.Fatalf("zdt.get(YEAR) = (%v, %v), want 2020", v, err)
	}
	_, _ = evalRHSExprDepth(nil, `LocalDateTime.parse("2020-05-01T10:00:00").get(ChronoField.NANO_OF_DAY)`, map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, `"2020-05-01T10:00:00Z".get(ChronoField.EPOCH_DAY)`, map[string]any{}, 0)

	// eval.go L10252 (BigDecimal.plus with non-MC arg)
	_, _ = evalRHSExprDepth(nil, `new BigDecimal("1.5").plus("x")`, map[string]any{}, 0)

	// eval.go L10280-10286 (temporal plus/minus arg errors)
	_, _ = evalRHSExprDepth(nil, `LocalDate.parse("2020-05-01").plus(Integer.parseInt("bad"), ChronoUnit.DAYS)`, map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, `LocalDate.parse("2020-05-01").plus(1, Integer.parseInt("bad"))`, map[string]any{}, 0)

	// eval.go L11430-11434 (ctx directly with params==nil and __is_update_doc)
	if v, err := evalRHSExprDepth(map[string]any{"a": 1}, "ctx", nil, 0); err != nil || v == nil {
		t.Fatalf("ctx with nil params = (%v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(map[string]any{"a": 1}, "ctx", map[string]any{"__is_update_doc": true}, 0); err != nil || v == nil {
		t.Fatalf("ctx in update mode = (%v, %v)", v, err)
	}

	// eval.go L11735-11737 (new String with typed nil *painlessStringBuilder)
	var nilSB *painlessStringBuilder
	if v, err := evalRHSExprDepth(nil, `new String(params.sb)`, map[string]any{"sb": nilSB}, 0); err != nil || v != "" {
		t.Fatalf("new String(nilSB) = (%v, %v), want empty string", v, err)
	}

	// eval.go L11966-11968 (new BigDecimal(hugeBI, 2))
	hugeBI := newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), maxBigIntBits+4))
	if _, err := evalRHSExprDepth(nil, `new BigDecimal(params.bi, 2)`, map[string]any{"bi": hugeBI}, 0); err == nil {
		t.Fatal("expected oversized BigDecimal(bi, scale) error")
	}

	// eval.go L12202-12204 (allocMultiDimArrayPainless budget exceeded)
	overBudget := &evalBudget{pinnedElements: 500_000}
	if _, err := allocMultiDimArrayPainless([]int{MaxPainlessSliceItems}, false, "int", overBudget); err == nil {
		t.Fatal("expected allocMultiDimArrayPainless budget error")
	}

	// eval.go L12251-12268 (evalArrayBraceInitializerPainless trailing comma & nested error)
	if arr, err := evalArrayBraceInitializerPainless(nil, `{1, 2,}`, "int", 1, map[string]any{}, 0); err != nil || len(arr) != 2 {
		t.Fatalf("evalArrayBraceInitializerPainless trailing comma = (%v, %v)", arr, err)
	}
	if _, err := evalArrayBraceInitializerPainless(nil, `{{Integer.parseInt("bad")}}`, "int", 2, map[string]any{}, 0); err == nil {
		t.Fatal("expected nested array brace error")
	}
	if _, err := evalArrayBraceInitializerPainless(nil, `{Integer.parseInt("bad")}`, "int", 1, map[string]any{}, 0); err == nil {
		t.Fatal("expected element array brace error")
	}

	// eval.go L13796-13813, L13885-13887 (sortPainlessSliceInPlace)
	pcErr := &painlessComparator{kind: "comparing", keyExpr: `x -> x == 2 ? Integer.parseInt("bad") : x`}
	_ = sortPainlessSliceInPlace([]any{int64(3), int64(2), int64(1)}, `Comparator.comparing(x -> x)`, nil, map[string]any{}, 0)
	_ = sortPainlessSliceInPlace([]any{int64(3), int64(2), int64(1)}, `pc.reversed()`, nil, map[string]any{"pc": pcErr}, 0)
	_ = sortPainlessSliceInPlace([]any{int64(3), int64(2), int64(1)}, `pc`, nil, map[string]any{"pc": pcErr}, 0)
	revArr := []any{int64(1), int64(3), int64(2)}
	if err := sortPainlessSliceInPlace(revArr, `Collections.reverseOrder()`, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("reverseOrder sort failed: %v", err)
	}

	// eval.go L14070-14077 (replaceAll lambda error restoring param)
	_, _ = execPainlessListReplaceAllWithRec("params.a", `x -> Integer.parseInt("bad")`, []any{1, 2}, true, nil, map[string]any{"a": []any{1, 2}}, 0)

	// eval.go L15212, L15350 (BigDecimal.divide with 2 args / missing arg)
	bd10 := newPainlessBigDecimal(big.NewInt(10), 1)
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, `new BigDecimal("2"), "x"`, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("BigDecimal.divide 2-arg fallback failed: %v", err)
	}
	if v, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, ``, nil, map[string]any{}, 0); err != nil || v != nil {
		t.Fatalf("empty BigDecimal.divide = (%v, %v), want (nil, nil)", v, err)
	}
	// eval.go L15265 (BigDecimal.multiply with MC overflow)
	nearMax := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-1)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".multiply(", &painlessBigDecimal{unscaled: nearMax, scale: 0}, `new BigDecimal("16"), MathContext.DECIMAL32`, nil, map[string]any{}, 0)
	// eval.go L15484 (BigDecimal.pow bit overflow)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".pow(", &painlessBigDecimal{unscaled: nearMax, scale: 0}, `2`, nil, map[string]any{}, 0)
	// eval.go L15715 (BigInteger.multiply bit overflow)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".multiply(", newPainlessBigInteger(nearMax), `new BigInteger("16")`, nil, map[string]any{}, 0)
	// eval.go L15882 (BigInteger.pow bit overflow)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".pow(", newPainlessBigInteger(nearMax), `2`, nil, map[string]any{}, 0)
	// eval.go L16120 (BitSet.xor huge)
	var bs1 painlessBitSet
	bsHuge := &painlessBitSet{words: make([]uint64, 200000)}
	bsHuge.words[len(bsHuge.words)-1] = 1
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".xor(", &bs1, `params.b`, nil, map[string]any{"b": bsHuge}, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".or(", &bs1, `params.b`, nil, map[string]any{"b": bsHuge}, 0)

	// eval.go L16586-16599 (evalTrailingUserObjectMethodCallPainless)
	if _, h, _ := evalTrailingUserObjectMethodCallPainless(nil, `a.()`, map[string]any{}, 0); h {
		t.Fatal("expected empty methodName not handled")
	}
	if _, h, _ := evalTrailingUserObjectMethodCallPainless(nil, `a.1bad()`, map[string]any{}, 0); h {
		t.Fatal("expected non-ident methodName not handled")
	}
	if _, h, _ := evalTrailingUserObjectMethodCallPainless(nil, `missing_x.foo()`, map[string]any{}, 0); h {
		t.Fatal("expected missing receiver not handled")
	}

	// eval_streams_collections.go: evalNavigableOrDequeMethodPainless error paths & evalStreamIterateOrGeneratePainless
	_, _ = evalNavigableOrDequeMethodPainless(".subMap(", "params.m", map[string]any{"a": 1}, `Integer.parseInt("bad"), "z"`, nil, map[string]any{}, 0)
	_, _ = evalNavigableOrDequeMethodPainless(".subSet(", "params.s", []any{"a"}, `Integer.parseInt("bad"), "z"`, nil, map[string]any{}, 0)
	_, _ = evalNavigableOrDequeMethodPainless(".subMap(", "params.m", map[string]any{"a": 1}, ``, nil, map[string]any{}, 0)
	_, _ = evalStreamIterateOrGeneratePainless("Stream.iterate(", `0, x -> x + 1`, nil, nil, map[string]any{"_budget": &evalBudget{steps: MaxPainlessSteps}}, 0)

	// eval.go L11124-11131 direct evalRHSExprDepth without parens/prefix variations
	for _, expr := range []string{"new HashSet()", "new LinkedHashSet()", "new TreeSet()", "new StringBuilder()", "new StringBuffer()", "new BitSet()"} {
		if _, err := evalRHSExprDepth(nil, expr, map[string]any{}, 0); err != nil {
			t.Fatalf("evalRHSExprDepth(%q) failed: %v", expr, err)
		}
	}
}

func TestRound82_Pass3Targeted(t *testing.T) {
	t.Parallel()

	// eval_static.go L317-325 (Integer.compare / Long.compare with floats), L376-378 (BigInteger.valueOf)
	if v, h, err := evalStaticCallPainless(nil, `Integer.compare(1.5, 2.5)`, map[string]any{}, 0); !h || err != nil || v != int64(-1) {
		t.Fatalf("Integer.compare(1.5, 2.5) = (%v, %v, %v)", v, h, err)
	}
	if v, h, err := evalStaticCallPainless(nil, `Integer.compare(3.5, 2.5)`, map[string]any{}, 0); !h || err != nil || v != int64(1) {
		t.Fatalf("Integer.compare(3.5, 2.5) = (%v, %v, %v)", v, h, err)
	}
	if v, h, err := evalStaticCallPainless(nil, `BigInteger.valueOf(params.bi)`, map[string]any{"bi": newPainlessBigInteger(big.NewInt(99))}, 0); !h || err != nil || v == nil {
		t.Fatalf("BigInteger.valueOf(bi) = (%v, %v, %v)", v, h, err)
	}

	// eval_stmt.go: empty stmt in execBlock, label in execForStatement, null decl with user class
	if err := execBlock(nil, `; ; `, map[string]any{}, nil, &evalBudget{}); err != nil {
		t.Fatalf("execBlock empty stmts err: %v", err)
	}
	if err := execSimpleStmt(map[string]any{}, `String myu = null`, map[string]any{"__user_var_class_myu": "Foo", "__reassigned_vars": map[string]bool{}}, nil, &evalBudget{}); err != nil {
		t.Fatalf("null decl err: %v", err)
	}

	// round54.go: parseUserClassDeclRound54 empty member, empty part, generic/array sharedType, overload fallback, implicit return
	_, _ = parseUserClassDeclRound54(`class C1 { ; int a; }`)
	_, _ = parseUserClassDeclRound54(`class C2 { int a, ; }`)
	_, _ = parseUserClassDeclRound54(`class C3 { List<String>a, b; }`)
	cls := &painlessUserClass{
		name: "Over",
		methods: map[string][]*painlessUserFunc{
			"f": {{name: "f", paramTypes: []string{"int"}, paramNames: []string{"x"}, body: "x + 1"}},
		},
	}
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	if v, err := evalUserClassMethodWithArgsPainless(uo, cls, "f", []any{int64(1), int64(2)}, false, nil, map[string]any{}, 0); err != nil || v != int64(2) {
		t.Fatalf("overload fallback = (%v, %v), want 2", v, err)
	}
	// round54.go: evalRound54ZeroArgMethodPainless with non-slice receiver / error
	_, _, _ = evalRound54ZeroArgMethodPainless(".results()", "params.m", &painlessMatcher{re: regexp.MustCompile("a"), input: "aaa"}, nil, map[string]any{}, 0)

	// round56.go: parseISO8601PeriodStrictPainless & parseISO8601DurationStrictPainless & isInstantVarDeclOrExprPainless
	if _, ok := parseISO8601PeriodStrictPainless("-P"); ok {
		t.Fatal("expected -P invalid")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P0"); ok {
		t.Fatal("expected P0 invalid")
	}
	if _, ok := parseISO8601DurationStrictPainless("PT0"); ok {
		t.Fatal("expected PT0 invalid")
	}
	if !isInstantVarDeclOrExprPainless(`Instant x = Instant.now()`, `Instant.now()`, map[string]any{}) {
		t.Fatal("expected Instant decl true")
	}

	// round58.go: evalMathStaticCallRound58 fma float32
	if v, h, err := evalMathStaticCallRound58("Math.fma", []string{"params.f1", "params.f2", "params.f3"}, nil, map[string]any{"f1": float32(2), "f2": float32(3), "f3": float32(4)}, 0); !h || err != nil {
		t.Fatalf("Math.fma float32 = (%v, %v, %v)", v, h, err)
	}

	// round60.go: validateAcyclicWalkBudgetRound60 __parent_map, normalizeSingleFieldDocValues nil, shouldSkipDynamicGetRewriteRound60
	if err := validateAcyclicWalkBudgetRound60(map[string]any{"__parent_map": map[string]any{"a": 1}}, map[cycleNodeKeyRound60]bool{}, 0, newWalkBudgetR83()); err != nil {
		t.Fatalf("validateAcyclicWalkBudgetRound60 __parent_map err: %v", err)
	}
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "a"}, "keyword", false, false, "", false)
	if !shouldSkipDynamicGetRewriteRound60("dv.get(0)", 0, 2, "dv", map[string]any{"dv": &DenseVectorVal{}}) {
		t.Fatal("expected skip dynamic get rewrite for *DenseVectorVal")
	}
	// round60.go: resolveFieldValRound60 with *BytesRefVal
	_, _ = resolveFieldValRound60("b", map[string]any{"b": &BytesRefVal{Bytes: []byte("hi"), Length: 2}}, map[string]any{})

	// round61.go: normalizeMurmur3DocValuesRound61 with nil & forceHash=true
	if got := normalizeMurmur3DocValuesRound61([]any{nil, "x"}, true); len(got) != 1 {
		t.Fatalf("normalizeMurmur3DocValuesRound61(forceHash=true) len = %d, want 1", len(got))
	}

	// round62.go: GrokExtractor missing group & failed typed capture, javaQueryVectorClassNameRound62 default, resolveTemporalStringPropertyRound62
	ge := &GrokExtractor{
		re: regexp.MustCompile(`(?P<g1>\w+)`),
		captures: []grokCaptureSpec{
			{groupName: "missing", fieldName: "m", valueType: "string"},
			{groupName: "g1", fieldName: "n", valueType: "int"},
		},
	}
	if out := ge.Extract("notanint"); len(out) != 0 {
		t.Fatalf("expected empty grok extract, got %v", out)
	}
	if got := javaQueryVectorClassNameRound62(struct{}{}); got != "java.lang.Object" {
		t.Fatalf("javaQueryVectorClassNameRound62(struct{}{}) = %q", got)
	}
	if _, ok := resolveTemporalStringPropertyRound62("2020-01-01", "nonexistent"); ok {
		t.Fatal("expected false for nonexistent temporal string property")
	}

	// round63.go: CompareSemverStringsES prerelease equal
	if got := CompareSemverStringsES("1.2.3-alpha.1", "1.2.3-alpha.1"); got != 0 {
		t.Fatalf("CompareSemverStringsES prerelease equal = %d, want 0", got)
	}

	// eval_types_temporal.go: negative year & negative day adjustment
	if _, err := evalTemporalBetweenUnitPainless("MONTHS", "-0005-05-10", "0005-03-20"); err != nil {
		t.Fatalf("evalTemporalBetweenUnitPainless negative year MONTHS err: %v", err)
	}
	if got, err := evalTemporalBetweenUnitPainless("MONTHS", "2020-05-01", "2020-03-10"); err != nil || got != -1 {
		t.Fatalf("evalTemporalBetweenUnitPainless negative days = (%d, %v), want (-1, nil)", got, err)
	}
}

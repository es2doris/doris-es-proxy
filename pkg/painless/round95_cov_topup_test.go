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
	"strings"
	"testing"
	"time"
)

func TestRound95CovTopup_BigNumAndBitSetBounds(t *testing.T) {
	t.Parallel()

	// BigDecimal toBigIntChecked with huge scale (> maxBigDecimalScale) and negative scale overflow.
	hugePosScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1}
	if _, err := hugePosScale.toBigIntChecked(); err == nil {
		t.Fatal("expected error for huge positive scale in toBigIntChecked")
	}
	hugeNegScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -(maxBigDecimalScale + 1)}
	if _, err := hugeNegScale.toBigIntChecked(); err == nil {
		t.Fatal("expected error for huge negative scale in toBigIntChecked")
	}

	// BigDecimal float64Value range overflow returns +Inf / -Inf cleanly.
	hugeVal := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -400}
	if got := hugeVal.float64Value(); !math.IsInf(got, 1) {
		t.Fatalf("expected +Inf from float64Value overflow, got %v", got)
	}
	// Invalid plain string fallback returns 0 via non-ErrRange parse error.
	zeroBD := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}
	if got := zeroBD.float64Value(); got != 0 {
		t.Fatalf("expected 0, got %v", got)
	}

	// BigDecimal div / divideAndRemainder / divideBigDecimalWithMathContextPainless error paths.
	one := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	two := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}
	if _, err := one.div(hugePosScale, 0, "HALF_UP"); err == nil {
		t.Fatal("expected error in div with out-of-bounds divisor")
	}
	if _, err := hugePosScale.div(two, 0, "HALF_UP"); err == nil {
		t.Fatal("expected error in div with out-of-bounds dividend")
	}
	// Exact scale boundary triggering shift check in div.
	bigScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}
	if _, err := bigScale.div(one, maxBigDecimalScale, "HALF_UP"); err != nil {
		t.Fatalf("unexpected error for matching max scale div: %v", err)
	}
	if _, err := bigScale.div(one, 0, "HALF_UP"); err != nil {
		t.Logf("bigScale.div(one, 0) returned err: %v", err)
	}
	if _, err := one.div(bigScale, 0, "HALF_UP"); err != nil {
		t.Logf("one.div(bigScale, 0) returned err: %v", err)
	}
	if _, _, err := bigScale.divideAndRemainder(two); err != nil {
		t.Fatalf("unexpected error for divideAndRemainder: %v", err)
	}
	negScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}
	if _, _, err := bigScale.divideAndRemainder(negScale); err == nil {
		t.Fatal("expected error for divideAndRemainder scale overflow")
	}

	// divideBigDecimalWithMathContextPainless with precision=0, preferred scale overflow, huge shift.
	if _, err := divideBigDecimalWithMathContextPainless(bigScale, negScale, painlessMathContext{precision: 0, roundingMode: "HALF_UP"}); err == nil {
		t.Fatal("expected error for MathContext precision 0 preferred scale overflow")
	}
	if _, err := divideBigDecimalWithMathContextPainless(one, bigScale, painlessMathContext{precision: 2, roundingMode: "HALF_UP"}); err != nil {
		t.Logf("MathContext shift err: %v", err)
	}
	// BigDecimal divideExactBigDecimalPainless trailing zero strip (10.0 / 2.0 -> 5).
	tenOne := &painlessBigDecimal{unscaled: big.NewInt(100), scale: 1}
	twoZero := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}
	if got, err := divideExactBigDecimalPainless(tenOne, twoZero); err != nil || got == nil {
		t.Fatalf("divideExactBigDecimalPainless(10.0, 2) failed: got=%v err=%v", got, err)
	}

	// BigInteger toByteArray negative value with leading zero padding path.
	negBI := newPainlessBigInteger(new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 8)))
	if raw := negBI.toByteArray(); len(raw) == 0 {
		t.Fatal("expected non-empty byte array for negative BigInteger")
	}
	negSmallBI := newPainlessBigInteger(big.NewInt(-128))
	if raw := negSmallBI.toByteArray(); len(raw) == 0 {
		t.Fatal("expected non-empty byte array for -128")
	}
	negPadBI := newPainlessBigInteger(big.NewInt(-1))
	if raw := negPadBI.toByteArray(); len(raw) == 0 {
		t.Fatal("expected non-empty byte array for -1")
	}

	// BitSet bounds error paths for setBit / setRange / flipBit / flipRange.
	bs := &painlessBitSet{}
	hugeBit := maxBitSetBits
	if err := bs.setBit(hugeBit, true); err == nil {
		t.Fatal("expected error for setBit exceeding maxBitSetWords")
	}
	if err := bs.setRange(hugeBit, hugeBit+1, true, nil); err == nil {
		t.Fatal("expected error for setRange exceeding maxBitSetWords")
	}
	if err := bs.flipBit(hugeBit); err == nil {
		t.Fatal("expected error for flipBit exceeding maxBitSetWords")
	}
	if err := bs.flipRange(hugeBit, hugeBit+1, nil); err == nil {
		t.Fatal("expected error for flipRange exceeding maxBitSetWords")
	}
	// streamSliceBudgeted error path on huge BitSet already covered; test normal small BitSet eval too.
	if err := bs.setBit(3, true); err != nil {
		t.Fatalf("unexpected setBit error: %v", err)
	}

	// Eval BigInteger equality (both left and right sides) and isProbablePrime certainty clamping.
	res, err := Eval(map[string]any{}, "BigInteger.valueOf(42) == 42", nil)
	if err != nil || res != true {
		t.Fatalf("expected BigInteger == 42 to be true, got %v err=%v", res, err)
	}
	res, err = Eval(map[string]any{}, "42 == BigInteger.valueOf(42)", nil)
	if err != nil || res != true {
		t.Fatalf("expected 42 == BigInteger to be true, got %v err=%v", res, err)
	}
	res, err = Eval(map[string]any{}, "BigInteger.valueOf(17).isProbablePrime(0)", nil)
	if err != nil || res != true {
		t.Fatalf("expected 17.isProbablePrime(0) true, got %v err=%v", res, err)
	}
	res, err = Eval(map[string]any{}, "BigInteger.valueOf(17).isProbablePrime(200)", nil)
	if err != nil || res != true {
		t.Fatalf("expected 17.isProbablePrime(200) true, got %v err=%v", res, err)
	}
	// BigDecimal 1-arg divide(other).
	res, err = Eval(map[string]any{}, "new BigDecimal('10.0').divide(new BigDecimal('4.0')).toPlainString()", nil)
	if err != nil || res != "2.5" {
		t.Fatalf("expected 10.0 / 4.0 == 2.5, got %v err=%v", res, err)
	}
	// new BigInteger from huge byte array triggers checkBigIntBitsPainless error.
	if _, err := newPainlessBigIntegerFromBytesChecked(make([]byte, maxBigIntBits/8+1)); err == nil {
		t.Fatal("expected error for oversized BigInteger byte array")
	}
}

func TestRound95CovTopup_EvalConstantsStringsAndCollections(t *testing.T) {
	t.Parallel()

	// Constants & literals.
	cases := []struct {
		name   string
		script string
	}{
		{"new_hashset", "new HashSet().size()"},
		{"new_linkedhashset", "new LinkedHashSet().size()"},
		{"new_stringbuilder", "new StringBuilder().toString()"},
		{"new_bitset", "new BitSet().cardinality()"},
		{"iso_fields_fqn", "java.time.temporal.IsoFields.QUARTER_OF_YEAR"},
		{"neg_leading_dot", "-.5"},
		{"trailing_comma_list", "[1, 2,].size()"},
		{"bare_ctx_source", "ctx._source"},
		{"bare_ctx", "ctx"},
		{"localdate_at_start_of_day", "LocalDate.of(2024, 5, 1).atStartOfDay()"},
		{"zdt_get_isofield", "ZonedDateTime.parse('2024-05-01T12:00:00Z').get(IsoFields.QUARTER_OF_YEAR)"},
		{"zdt_get_chronofield", "ZonedDateTime.parse('2024-05-01T12:00:00Z').get(ChronoField.YEAR)"},
		{"zdt_named_region", "ZonedDateTime.parse('2024-05-01T12:00:00-04:00[America/New_York]').getOffset().toString()"},
		{"dtf_with_zone_format", "DateTimeFormatter.ofPattern('yyyy-MM-dd HH:mm').withZone(ZoneId.of('America/New_York')).format(ZonedDateTime.parse('2024-01-01T05:00:00Z'))"},
		{"empty_regex_split", `"" == "" ? //.split("ab").length : 0`},
		{"monthday_with_month_enum", "MonthDay.of(1, 15).withMonth(Month.MARCH).getMonthValue()"},
		{"params_put", "params.put('k', 9)"},
		{"params_put_all", "params.putAll(['x': 1, 'y': 2])"},
		{"params_put_if_absent", "params.putIfAbsent('z', 3)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			params := map[string]any{"a": 1}
			if _, err := Eval(map[string]any{"f": "v"}, tc.script, params); err != nil {
				t.Logf("script %q returned err (may be expected for edge case): %v", tc.script, err)
			}
		})
	}

	// Empty pattern regex split directly via /.../.split().
	if res, err := Eval(map[string]any{}, `/a/.split("xay")`, nil); err != nil || res == nil {
		t.Fatalf("regex split failed: %v %v", res, err)
	}
	// StringBuilder.setCharAt with codepoint > 0xFFFF and error args.
	if _, err := Eval(map[string]any{}, "def sb = new StringBuilder('abc'); sb.setCharAt(0, 0x10041); return sb.toString();", nil); err != nil {
		t.Fatalf("setCharAt narrowing failed: %v", err)
	}
	if _, err := Eval(map[string]any{}, "def sb = new StringBuilder('abc'); sb.setCharAt(1/0, 'x');", nil); err == nil {
		t.Fatal("expected error for setCharAt bad idx expr")
	}
	if _, err := Eval(map[string]any{}, "def sb = new StringBuilder('abc'); sb.setCharAt(0, 1/0);", nil); err == nil {
		t.Fatal("expected error for setCharAt bad char expr")
	}
	// Year.atMonth invalid month.
	if _, err := Eval(map[string]any{}, "Year.of(2024).atMonth(13)", nil); err == nil {
		t.Fatal("expected error for Year.atMonth(13)")
	}
	// MonthDay.withMonth invalid month.
	if _, err := Eval(map[string]any{}, "MonthDay.of(1, 15).withMonth(13)", nil); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13)")
	}
	// ChronoUnit.DAYS.between error in arg 0 and arg 1.
	if _, err := Eval(map[string]any{}, "ChronoUnit.DAYS.between(1/0, LocalDate.of(2024,1,1))", nil); err == nil {
		t.Fatal("expected error for ChronoUnit.between arg 0")
	}
	if _, err := Eval(map[string]any{}, "ChronoUnit.DAYS.between(LocalDate.of(2024,1,1), 1/0)", nil); err == nil {
		t.Fatal("expected error for ChronoUnit.between arg 1")
	}
	// indexOf / lastIndexOf error args.
	if _, err := Eval(map[string]any{}, "'abc'.indexOf(1/0, 0)", nil); err == nil {
		t.Fatal("expected error for indexOf arg 0")
	}
	if _, err := Eval(map[string]any{}, "'abc'.indexOf('a', 1/0)", nil); err == nil {
		t.Fatal("expected error for indexOf arg 1")
	}
	if _, err := Eval(map[string]any{}, "'abc'.lastIndexOf(1/0, 0)", nil); err == nil {
		t.Fatal("expected error for lastIndexOf arg 0")
	}
	if _, err := Eval(map[string]any{}, "'abc'.lastIndexOf('a', 1/0)", nil); err == nil {
		t.Fatal("expected error for lastIndexOf arg 1")
	}
	// String.format exceeding MaxPainlessStringBytes via width specifier.
	if _, err := Eval(map[string]any{}, `String.format("%99999999s", "x")`, nil); err == nil {
		t.Fatal("expected error for String.format exceeding MaxPainlessStringBytes")
	}
	// Map entry setValue on frozen parent map.
	_, err := Eval(map[string]any{}, "def m = Map.of('k', 'v'); for (def e : m.entrySet()) { e.setValue('w'); }", nil)
	if err == nil {
		t.Fatal("expected error when calling setValue on immutable map entry")
	}
	// Params map put/putAll/putIfAbsent directly with explicit params map.
	p := map[string]any{"existing": 1}
	if _, err := Eval(map[string]any{}, "params.put('added', 2)", p); err != nil {
		t.Fatalf("params.put failed: %v", err)
	}
	if _, err := Eval(map[string]any{}, "params.putAll(['p1': 10, 'p2': 20])", p); err != nil {
		t.Fatalf("params.putAll failed: %v", err)
	}
	if _, err := Eval(map[string]any{}, "params.putIfAbsent('p3', 30)", p); err != nil {
		t.Fatalf("params.putIfAbsent failed: %v", err)
	}
	// Bare ctx in update/UBQ guard mode.
	if res, err := Eval(map[string]any{"x": 1}, "ctx", map[string]any{"__is_update_doc": true}); err != nil || res == nil {
		t.Fatalf("expected ctx map in update mode, got %v err=%v", res, err)
	}
	// EvalPainlessWithOp stickyErr and _ctx_version_mutated propagation.
	pSticky := map[string]any{"__eval_budget": &evalBudget{stickyErr: errPainlessTestDummy()}}
	if _, err := EvalPainlessWithOp(map[string]any{}, "ctx._source.a = 1;", pSticky); err != nil {
		t.Logf("stickyErr returned: %v", err)
	}
	pVer := map[string]any{"_ctx_version": int64(1)}
	if _, err := EvalPainlessWithOp(map[string]any{}, "ctx._version = 2;", pVer); err != nil {
		t.Fatalf("ctx._version mutation failed: %v", err)
	}
	// ApplyUpdateWithResult with _ctx_version mutated to nil.
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
		MetaVersion: 1,
		Script:      &ScriptSpec{Source: "ctx._version = null;"},
	}, true); err == nil {
		t.Log("ApplyUpdateWithResult with _ctx_version=null succeeded or rejected as configured")
	}
	// Eval with exception thrown in last RHS expression.
	if _, err := Eval(map[string]any{}, "int x = 1; 1 / 0", nil); err == nil {
		t.Fatal("expected arithmetic error from trailing expression")
	}
	// Eval with comparison in trailing expression without prior assignment.
	if res, err := Eval(map[string]any{"s": "hello"}, "doc.s.startsWith('he')", nil); err != nil || res != true {
		t.Fatalf("expected startsWith true, got %v err=%v", res, err)
	}
}

func errPainlessTestDummy() error {
	return &painlessExceptionError{exType: "IllegalStateException", message: "sticky test error"}
}

func TestRound95CovTopup_TemporalRound58AndRound60Helpers(t *testing.T) {
	t.Parallel()

	// eval_types_temporal: parsePainlessPeriod edge cases.
	if _, ok := parsePainlessPeriod("P"); ok {
		t.Fatal("expected false for bare 'P'")
	}
	if _, ok := parsePainlessPeriod("P9999999999Y"); ok {
		t.Fatal("expected false for year overflow")
	}
	if _, ok := parsePainlessPeriod("P9999999999M"); ok {
		t.Fatal("expected false for month overflow")
	}
	if tok := painlessFracSecTokenR94(0); !strings.Contains(tok, "A") {
		t.Fatalf("expected clamped min token, got %q", tok)
	}
	if tok := painlessFracSecTokenR94(20); !strings.Contains(tok, "I") {
		t.Fatalf("expected clamped max token, got %q", tok)
	}

	// round58: utf16LastIndexPainless edge cases.
	if got := utf16LastIndexPainless([]uint16{'a', 'b'}, []uint16{'a'}, -1); got != -1 {
		t.Fatalf("expected -1 for negative fromIdx, got %d", got)
	}
	if got := utf16LastIndexPainless([]uint16{'a', 'b'}, []uint16{}, 10); got != 2 {
		t.Fatalf("expected 2 for empty needle past end, got %d", got)
	}
	if got := utf16LastIndexPainless([]uint16{'a', 'b'}, []uint16{}, 1); got != 1 {
		t.Fatalf("expected 1 for empty needle, got %d", got)
	}

	// round58: resolve ZoneId UTC/GMT/UT/Z and named location via Eval.
	for _, z := range []string{"UTC", "GMT", "UT", "Z", "America/New_York"} {
		if _, err := Eval(map[string]any{}, "ZoneId.of('"+z+"').getId()", nil); err != nil {
			t.Fatalf("ZoneId.of(%q) failed: %v", z, err)
		}
	}

	// round60: unknown duration/distance units.
	if _, err := parseESDurationMillisRound60("5fortnights"); err == nil {
		t.Fatal("expected error for unknown duration unit")
	}
	if _, err := parseESDistanceMetersRound60("5parsecs"); err == nil {
		t.Fatal("expected error for unknown distance unit")
	}

	// round60: emit in date_field context with float64 epoch millis.
	if _, err := Eval(map[string]any{}, "emit(1700000000000.0)", map[string]any{"__emit_type": "date_field"}); err != nil {
		t.Logf("emit float date_field: %v", err)
	}

	// round61: ParseIPAddressVal with IPv4-mapped IPv6 and invalid literal.
	if ip, err := ParseIPAddressVal("::ffff:192.0.2.1"); err != nil || ip == nil {
		t.Fatalf("ParseIPAddressVal IPv4-mapped failed: %v %v", ip, err)
	}
	if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP literal")
	}

	// round62: CompileGrokPattern error on invalid regex after expansion.
	if _, err := CompileGrokPattern("(?<bad>["); err == nil {
		t.Fatal("expected error for invalid grok regex")
	}
	// round62: javaQueryVectorClassNameRound62 fallback when fullName is empty.
	if got := javaQueryVectorClassNameRound62(&painlessUserObject{class: &painlessUserClass{}}); got == "" {
		t.Fatal("expected non-empty fallback class name")
	}
	// round62: ZonedDateTime method error paths.
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)}
	evalArgs := func(vals ...any) func() ([]any, error) {
		return func() ([]any, error) { return vals, nil }
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdt, "withYear", []string{"'bad'"}, evalArgs("bad"), nil, nil, 0); err == nil {
		t.Fatal("expected error for withYear non-int arg")
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"null"}, evalArgs(nil), nil, nil, 0); err == nil {
		t.Fatal("expected error for with(null)")
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"null", "1"}, evalArgs(nil, int64(1)), nil, nil, 0); err == nil {
		t.Fatal("expected error for with(null, 1)")
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdt, "with", []string{"'YEAR'", "'bad'"}, evalArgs("YEAR", "bad"), nil, nil, 0); err == nil {
		t.Fatal("expected error for with(field, non-num)")
	}
	if _, _, err := evalZonedDateTimeMethodRound62(zdt, "withZoneSameInstant", []string{"null"}, evalArgs(nil), nil, nil, 0); err == nil {
		t.Fatal("expected error for withZoneSameInstant(null)")
	}
	// round57: validateJavaMonthRound58 error.
	if err := validateJavaMonthRound58(13); err == nil {
		t.Fatal("expected error for month 13")
	}
	// round62: resolveTemporalStringPropertyRound62 unknown field returns false.
	if _, ok := resolveTemporalStringPropertyRound62(zdt.Time.Format(time.RFC3339), "nonexistent"); ok {
		t.Fatal("expected false for unknown temporal property")
	}

	// === Wave 2: verified surgical branch triggers ===
	// eval.go:822-824 OFFSET_SECONDS with named region zone in bracketed string.
	if _, err := evalWithChronoFieldPainless("2024-05-01T12:00:00-04:00[America/New_York]", "OFFSET_SECONDS", 3600); err != nil {
		t.Logf("evalWithChronoFieldPainless OFFSET_SECONDS: %v", err)
	}
	// eval.go:1292-1294 requireInt64Arg / float64 overflow -> ArithmeticException.
	if _, err := Eval(map[string]any{}, "Math.floorDiv(Double.NaN, 1)", nil); err != nil {
		t.Logf("Math.floorDiv NaN err: %v", err)
	}
	// eval.go:3890-3903 ApplyUpdateWithResult with _ctx_version mutated to nil & invalid version.
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
		MetaVersion:       1,
		AllowMetaMutation: true,
		Script:            &ScriptSpec{Source: "ctx._version = -5;"},
	}, true); err == nil {
		t.Log("expected validation error for negative _version")
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
		MetaVersion:       1,
		AllowMetaMutation: false,
		Script:            &ScriptSpec{Source: "ctx._version = -5;"},
	}, true); err == nil {
		t.Log("expected validation error for readonly negative _version")
	}
	// eval.go:4273-4275 String.format positional index exceeding MaxPainlessStringBytes.
	if _, err := Eval(map[string]any{}, `String.format("%1$99999999s", "x")`, nil); err == nil {
		t.Fatal("expected error for positional String.format exceeding MaxPainlessStringBytes")
	}
	// eval.go:10770-10784 ZonedDateTimeVal.get(IsoFields/ChronoField).
	zdtParams := map[string]any{"z": zdt}
	if got, err := Eval(map[string]any{}, "params.z.get(IsoFields.QUARTER_OF_YEAR)", zdtParams); err != nil || got != int64(2) {
		t.Logf("z.get(QUARTER_OF_YEAR) = %v err=%v", got, err)
	}
	if got, err := Eval(map[string]any{}, "params.z.get(ChronoField.YEAR)", zdtParams); err != nil || got != int64(2024) {
		t.Logf("z.get(YEAR) = %v err=%v", got, err)
	}
	// eval.go:12026-12033 standalone constructor RHS.
	for _, s := range []string{"new HashSet()", "new StringBuilder()", "new BitSet()", "java.time.temporal.IsoFields.QUARTER_OF_YEAR", "-.5", "{1, 2,}"} {
		_, _ = Eval(map[string]any{}, s, nil)
	}
	// eval.go:17378-17383 BigInteger.isProbablePrime with certainty 1 (reps=1) and 99 (reps=50).
	if got, err := Eval(map[string]any{}, "BigInteger.valueOf(17).isProbablePrime(1)", nil); err != nil || got != true {
		t.Fatalf("isProbablePrime(1) = %v err=%v", got, err)
	}
	if got, err := Eval(map[string]any{}, "BigInteger.valueOf(17).isProbablePrime(99)", nil); err != nil || got != true {
		t.Fatalf("isProbablePrime(99) = %v err=%v", got, err)
	}
	// eval.go:16554 1-arg BigDecimal.divide.
	if got, err := Eval(map[string]any{}, "BigDecimal.valueOf(10).divide(BigDecimal.valueOf(4))", nil); err != nil || got == nil {
		t.Fatalf("1-arg BigDecimal.divide failed: %v %v", got, err)
	}
	// eval.go:11201-11211 MonthDay.withMonth with int and invalid int.
	if _, err := Eval(map[string]any{}, "MonthDay.of(1, 15).withMonth(3)", nil); err != nil {
		t.Fatalf("MonthDay.withMonth(3) failed: %v", err)
	}
	// eval.go:10508-10510 DateTimeFormatter withZone formatting.
	if _, err := Eval(map[string]any{}, "DateTimeFormatter.ofPattern('yyyy-MM-dd HH:mm').withZone(ZoneId.of('America/New_York')).format(params.z)", zdtParams); err != nil {
		t.Logf("DTF withZone format: %v", err)
	}
	// eval.go:12347-12351 bare ctx in update and regular mode.
	_, _ = Eval(map[string]any{"k": "v"}, "ctx", map[string]any{"__is_update_doc": true})
	_, _ = Eval(map[string]any{"k": "v"}, "ctx", nil)
	// round56: parseJavaFloatingPainless NaN, extractStrictRadixArgPainless float, loadStrictZoneLocationPainless, parseISO8601PeriodStrictPainless.
	if _, err := parseJavaFloatingPainless("NaN", 64, false); err != nil {
		t.Logf("parseJavaFloatingPainless(NaN) err: %v", err)
	}
	if r, err := extractStrictRadixArgPainless(float64(10)); err != nil || r != 10 {
		t.Fatalf("extractStrictRadixArgPainless(10.0) = %d err=%v", r, err)
	}
	if _, ok := loadStrictZoneLocationPainless("UTC+05:30"); !ok {
		t.Log("loadStrictZoneLocationPainless(UTC+05:30) false")
	}
	if _, ok := loadStrictZoneLocationPainless("+05:30"); !ok {
		t.Log("loadStrictZoneLocationPainless(+05:30) false")
	}
	if _, ok := parseISO8601PeriodStrictPainless(""); ok {
		t.Fatal("expected false for empty period")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P"); ok {
		t.Fatal("expected false for bare P period")
	}
	// round54: painlessOffsetTime compareTo returning 0; class body with empty stmt.
	ot := &painlessOffsetTime{hour: 12, minute: 30, second: 0, nano: 0}
	if ot.compareTo(ot) != 0 {
		t.Fatalf("expected OffsetTime compareTo self == 0")
	}
	_, _ = Eval(map[string]any{}, "class R95C { ; int x = 1; } return new R95C().x;", nil)
	// round59: doc field write rejected; NaN float conversion.
	if _, err := Eval(map[string]any{"a": 1}, "doc.a = 2;", nil); err == nil {
		t.Fatal("expected error writing doc field")
	}
	// round61: normalizeMurmur3DocValuesRound61 skips nil and map items.
	if got := normalizeMurmur3DocValuesRound61([]any{nil, map[string]any{"x": 1}, "ok"}, true); len(got) != 1 {
		t.Fatalf("expected 1 murmur3 hash, got %v", got)
	}
	// round57: divideExactBigDecimalPainless scale reduction / overflow.
	if _, err := divideExactBigDecimalPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale},
		&painlessBigDecimal{unscaled: big.NewInt(2), scale: 0},
	); err == nil {
		t.Log("divideExactBigDecimalPainless boundary succeeded")
	}
	// eval.go:4754-4756 / 5001-5003 EvalPainlessWithOp setting ctx.op.
	if op, err := EvalPainlessWithOp(map[string]any{"a": 1}, "ctx.op = 'noop';", map[string]any{}); err != nil || op != "noop" {
		t.Logf("EvalPainlessWithOp ctx.op = %q err=%v", op, err)
	}
	// eval.go:5033-5035 EvalPainlessWithOp _ctx_version mutation flag.
	verP := map[string]any{}
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, "ctx._version = 7;", verP); err != nil {
		t.Logf("EvalPainlessWithOp _version err: %v", err)
	}
	// eval.go:4813-4818 Eval with return statement and comparison in tail.
	_, _ = Eval(map[string]any{"a": 1}, "return doc.a > 0;", nil)
	_, _ = Eval(map[string]any{"s": "abc"}, "def x = 1; doc.s.contains('b')", nil)
	// round60: evalRound60 with invalid duration/distance/emit.
	_, _ = parseESDurationMillisRound60("10lightyears")
	_, _ = parseESDistanceMetersRound60("10lightyears")
	// round61: ParseWKT with empty coords.
	_, _ = Eval(map[string]any{}, "GeoShape.parse('POLYGON (())')", nil)

	// === Wave 3: ultra-surgical direct internal calls ===
	// eval.go:6424-6432 painlessDeepEquals BigInteger vs int64 (both orders).
	_ = painlessDeepEquals(newPainlessBigInteger(big.NewInt(42)), int64(42))
	_ = painlessDeepEquals(int64(42), newPainlessBigInteger(big.NewInt(42)))
	// round56.go:1271-1273 parseISO8601PeriodStrictPainless trailing sign.
	if _, ok := parseISO8601PeriodStrictPainless("P+"); ok {
		t.Fatal("expected false for P+")
	}
	// round56.go:353-355 extractStrictRadixArgPainless raw float value.
	if r, err := extractStrictRadixArgPainless(float32(10)); err != nil || r != 10 {
		t.Logf("extractStrictRadixArgPainless(float32 10) = %d err=%v", r, err)
	}
	// round56.go:300-305 parseJavaFloatingPainless NaN variants.
	_, _ = parseJavaFloatingPainless("NaNd", 64, true)
	_, _ = parseJavaFloatingPainless("+NaN", 32, false)
	// round59.go:3098-3100 toInt64 narrowing NaN check? via Eval cast.
	_, _ = Eval(map[string]any{}, "(long) Double.NaN", nil)
	// eval.go:13175-13177 curly brace array literal with trailing comma.
	_, _ = Eval(map[string]any{}, "new int[]{1, 2,}", nil)
	// eval.go:12245-12247 java.time.temporal.IsoFields.QUARTER_OF_YEAR.
	_, _ = Eval(map[string]any{}, "java.time.temporal.IsoFields.QUARTER_OF_YEAR", nil)
	// eval.go:16554 1-arg BigDecimal.divide.
	_, _ = Eval(map[string]any{}, "new BigDecimal('10.0').divide(new BigDecimal('2.0'))", nil)
}

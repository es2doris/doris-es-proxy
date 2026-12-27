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
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound90CovTopup_EvalChronoAndNumericHelpers(t *testing.T) {
	t.Parallel()

	// evalWithChronoFieldPainless branches: unsupported fields & named region OFFSET_SECONDS.
	if _, err := evalWithChronoFieldPainless("not-a-date", painlessChronoField("YEAR"), 2025); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for non-date receiver")
	}
	if _, err := evalWithChronoFieldPainless("2024-05-10T12:00:00+02:00[America/New_York]", painlessChronoField("OFFSET_SECONDS"), 3600); err != nil {
		t.Fatalf("unexpected error updating OFFSET_SECONDS on named region: %v", err)
	}

	// safePainlessSprintfR77: []byte and default arg branches, plus max length guards.
	if _, err := safePainlessSprintfR77("%s", []any{[]byte("bytes")}); err != nil {
		t.Fatalf("safePainlessSprintfR77 []byte failed: %v", err)
	}
	if got, err := safePainlessSprintfR77("%d", []any{int16(7)}); err != nil || got != "7" {
		t.Fatalf("safePainlessSprintfR77 int16 -> (%q, %v)", got, err)
	}
	bigStr := strings.Repeat("x", MaxPainlessStringBytes/2+10)
	if _, err := safePainlessSprintfR77("%1$s%1$s", []any{bigStr}); err == nil {
		t.Fatal("expected max length error for mid-spec repeated arg")
	}
	if _, err := safePainlessSprintfR77("%s%s", []any{bigStr, bigStr}); err == nil {
		t.Fatal("expected max length error for estimatedBytes overflow")
	}

	// inspectStartAnchorPainless / inspectEndAnchorPainless empty pattern branches.
	if a, ml := inspectStartAnchorPainless(""); a != 0 || ml {
		t.Fatalf("inspectStartAnchorPainless empty -> (%q, %v)", a, ml)
	}
	if a, ml := inspectEndAnchorPainless(""); a != 0 || ml {
		t.Fatalf("inspectEndAnchorPainless empty -> (%q, %v)", a, ml)
	}

	// expandDynamicBrackets with ".get(\"_source\")".
	if got := expandDynamicBrackets(`ctx.get("_source").a`, nil, nil, 0); !strings.Contains(got, "._source") {
		t.Fatalf("expandDynamicBrackets _source -> %q", got)
	}
}

func TestRound90CovTopup_EvalGetValueMonthAndDayNames(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		want int64
	}{
		{"MONDAY", 1}, {"TUESDAY", 2}, {"WEDNESDAY", 3}, {"THURSDAY", 4},
		{"FRIDAY", 5}, {"SATURDAY", 6}, {"SUNDAY", 7},
		{"JANUARY", 1}, {"FEBRUARY", 2}, {"MARCH", 3}, {"APRIL", 4},
		{"MAY", 5}, {"JUNE", 6}, {"JULY", 7}, {"AUGUST", 8},
		{"SEPTEMBER", 9}, {"OCTOBER", 10}, {"NOVEMBER", 11}, {"DECEMBER", 12},
	}
	for _, tc := range cases {
		got, err := Eval(nil, `return params.v.getValue();`, map[string]any{"v": tc.name})
		if err != nil || got != tc.want {
			t.Fatalf("%s.getValue() -> (%#v, %v), want %d", tc.name, got, err, tc.want)
		}
	}
}

func TestRound90CovTopup_EvalBigIntAndBigDecimalPaths(t *testing.T) {
	t.Parallel()

	// isProbablePrime with float32 certainty.
	got, err := Eval(nil, `return BigInteger.valueOf(7).isProbablePrime(params.c);`, map[string]any{"c": float32(5)})
	if err != nil || got != true {
		t.Fatalf("isProbablePrime(float32(5)) -> (%#v, %v)", got, err)
	}

	// BigDecimal 1-arg divide without rounding mode.
	got, err = Eval(nil, `return new BigDecimal("10.00").divide(new BigDecimal("2")).toPlainString();`, nil)
	if err != nil || got != "5.00" {
		t.Fatalf("BigDecimal.divide -> (%#v, %v)", got, err)
	}

	// Leading negative decimal literal -.5.
	got, err = Eval(nil, `return -.5;`, nil)
	if err != nil {
		t.Fatalf("-.5 failed: %v", err)
	}
	if fv, ok := toFloat64(got); !ok || math.Abs(fv+0.5) > 1e-9 {
		t.Fatalf("-.5 -> (%#v, %v)", got, err)
	}

	// Trailing comma in array brace initializer.
	got, err = Eval(nil, `def a = new int[] {1, 2,}; return a.length;`, nil)
	if err != nil || got != int64(2) {
		t.Fatalf("array brace init trailing comma -> (%#v, %v)", got, err)
	}
}

func TestRound90CovTopup_EvalContainersOptionalAndTemporal(t *testing.T) {
	t.Parallel()

	// round54.go: evalTemporalRangePainless DAY_OF_YEAR on leap & non-leap painlessYear.
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, painlessChronoField("DAY_OF_YEAR"))

	// Direct constructor constants: new HashSet(), new StringBuilder(), new BitSet().
	for _, script := range []string{
		`def s = new HashSet(); s.add(1); return s.size();`,
		`def sb = new StringBuilder(); sb.append("a"); return sb.toString();`,
		`def bs = new BitSet(); bs.set(2); return bs.cardinality();`,
	} {
		if _, err := Eval(nil, script, nil); err != nil {
			t.Fatalf("script %q failed: %v", script, err)
		}
	}

	// Summary statistics toString().
	statsScript := `return [1, 2, 3].stream().mapToInt(x -> x).summaryStatistics().toString();`
	if s, err := Eval(nil, statsScript, nil); err != nil || !strings.Contains(FormatValueSafe(s), "count=3") {
		t.Fatalf("summaryStatistics.toString() -> (%#v, %v)", s, err)
	}

	// DateTimeFormatter.withZone().format() with string date arg.
	fmtScript := `return DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.of("UTC")).format("2024-05-10T12:30:00Z");`
	if s, err := Eval(nil, fmtScript, nil); err != nil || s != "2024-05-10 12:30" {
		t.Fatalf("DateTimeFormatter.withZone.format -> (%#v, %v)", s, err)
	}

	// ZonedDateTimeVal .get(IsoFields.*) and .get(ChronoField.*).
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}
	if q, err := Eval(nil, `return params.z.get(IsoFields.QUARTER_OF_YEAR);`, map[string]any{"z": zdt}); err != nil || q != int64(2) {
		t.Fatalf("ZonedDateTimeVal.get(QUARTER_OF_YEAR) -> (%#v, %v)", q, err)
	}
	if y, err := Eval(nil, `return params.z.get(ChronoField.YEAR);`, map[string]any{"z": zdt}); err != nil || y != int64(2024) {
		t.Fatalf("ZonedDateTimeVal.get(YEAR) -> (%#v, %v)", y, err)
	}

	// LocalDate.atStartOfDay() with no args.
	if s, err := Eval(nil, `return LocalDate.of(2024, 5, 10).atStartOfDay();`, nil); err != nil || s != "2024-05-10T00:00" {
		t.Fatalf("atStartOfDay() -> (%#v, %v)", s, err)
	}

	// Invalid Year.atMonth(13) and MonthDay.withMonth(13) / withMonth(float).
	if _, err := Eval(nil, `return Year.of(2024).atMonth(13);`, nil); err == nil {
		t.Fatal("expected error for Year.atMonth(13)")
	}
	if _, err := Eval(nil, `return MonthDay.of(1, 1).withMonth(13);`, nil); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13)")
	}
	if _, err := Eval(nil, `return MonthDay.of(1, 1).withMonth(params.m);`, map[string]any{"m": float64(2.0)}); err != nil {
		t.Fatalf("MonthDay.withMonth(2.0) failed: %v", err)
	}

	// ChronoUnit.DAYS.between argument error paths.
	if _, err := Eval(nil, `return ChronoUnit.DAYS.between(1/0, LocalDate.of(2024, 5, 10));`, nil); err == nil {
		t.Fatal("expected error for bad first arg in between()")
	}
	if _, err := Eval(nil, `return ChronoUnit.DAYS.between(LocalDate.of(2024, 5, 10), 1/0);`, nil); err == nil {
		t.Fatal("expected error for bad second arg in between()")
	}

	// Empty regex literal split: //.split("ab").
	_, _ = Eval(nil, `return //.split("ab");`, nil)
}

func TestRound90CovTopup_EvalCtxParamsAndApplyUpdate(t *testing.T) {
	t.Parallel()

	// ctx._source and bare ctx (with and without update/UBQ guard).
	src := map[string]any{"a": int64(1)}
	if got, err := Eval(src, `return ctx._source;`, nil); err != nil || got == nil {
		t.Fatalf("ctx._source -> (%#v, %v)", got, err)
	}
	if got, err := Eval(src, `return ctx;`, nil); err != nil || got == nil {
		t.Fatalf("bare ctx -> (%#v, %v)", got, err)
	}
	if got, err := Eval(src, `return ctx;`, map[string]any{"__is_update_doc": true}); err != nil || got == nil {
		t.Fatalf("bare ctx update guard -> (%#v, %v)", got, err)
	}
	if got, err := Eval(src, `return ctx;`, map[string]any{"_now": "custom"}); err != nil || got == nil {
		t.Fatalf("ctx with string _now -> (%#v, %v)", got, err)
	}
	if got, err := Eval(src, `return ctx.size();`, nil); err != nil || got == nil {
		t.Fatalf("ctx.size() -> (%#v, %v)", got, err)
	}

	// Direct ctx._source assignment and empty statements in eval_stmt.go.
	src2 := map[string]any{"a": int64(2)}
	if err := execBlock(src2, `ctx._source.a = 3;`, map[string]any{}, new(string), newEvalBudget(nil)); err != nil {
		t.Fatalf("ctx._source.a = 3 failed: %v", err)
	}
	if err := execBlock(src2, `ctx._source = ['b': 4];`, map[string]any{}, new(string), newEvalBudget(nil)); err != nil {
		t.Fatalf("ctx._source = map failed: %v", err)
	}
	if err := execBlock(src2, `; ; def x = 1;`, map[string]any{}, new(string), newEvalBudget(nil)); err != nil {
		t.Fatalf("empty stmts in execBlock failed: %v", err)
	}

	// Internal params key protection on put/remove/putAll/assignment.
	for _, script := range []string{
		`params.remove("__eval_budget");`,
		`params.remove("__eval_budget", 1);`,
		`params.put("__eval_budget", 1);`,
		`params.putAll(["__eval_budget": 1]);`,
		`params["__eval_budget"] = 1;`,
	} {
		if _, err := Eval(map[string]any{}, script, map[string]any{}); err == nil {
			t.Fatalf("expected error for internal params mutation: %s", script)
		}
	}

	// EvalPainlessWithOp.
	if op, err := EvalPainlessWithOp(map[string]any{"a": int64(1)}, `ctx._source.a = 2;`, map[string]any{}); err != nil || op != "" {
		t.Fatalf("EvalPainlessWithOp -> (%q, %v)", op, err)
	}

	// ApplyUpdateWithResult nil _ctx_version and mutated invalid _ctx_version without AllowMetaMutation.
	raw := json.RawMessage(`{"a":1}`)
	req := &UpdateRequest{
		Script:            &ScriptSpec{Source: `ctx._source.a = 2;`, Params: map[string]any{"_ctx_version": nil}},
		AllowMetaMutation: true,
	}
	if _, _, err := ApplyUpdateWithResult(raw, req, true); err != nil {
		t.Fatalf("ApplyUpdateWithResult nil version -> %v", err)
	}
	req2 := &UpdateRequest{
		Script:            &ScriptSpec{Source: `ctx._version = -1;`},
		AllowMetaMutation: false,
	}
	if _, _, err := ApplyUpdateWithResult(raw, req2, true); err == nil {
		t.Fatal("expected error for invalid mutated ctx._version without AllowMetaMutation")
	}
}

func TestRound90CovTopup_Round56AndTemporalParsing(t *testing.T) {
	t.Parallel()

	if r, err := extractStrictRadixArgPainless(float64(16)); err != nil || r != 16 {
		t.Fatalf("extractStrictRadixArgPainless(16.0) -> (%d, %v)", r, err)
	}
	for _, zid := range []string{"UTC+02:00", "GMT-05:00", "+03:30"} {
		if loc, ok := loadStrictZoneLocationPainless(zid); !ok || loc == nil {
			t.Fatalf("loadStrictZoneLocationPainless(%q) -> (%v, %v)", zid, loc, ok)
		}
	}
	if _, ok := parseISO8601DurationStrictPainless("PT"); ok {
		t.Fatal("expected PT to fail strict duration parse")
	}
	if _, ok := parseISO8601PeriodStrictPainless("P+"); ok {
		t.Fatal("expected P+ to fail strict period parse")
	}
	if _, ok := parseISO8601PeriodStrictPainless("+P"); ok {
		t.Fatal("expected +P to fail strict period parse")
	}
	if !isInstantVarDeclOrExprPainless("Instant\tx = foo;", "foo", nil) {
		t.Fatal("expected tab-separated Instant decl to be detected")
	}

	// Exhausted budget triggers bErr != nil in all strict temporal parse cases in round56.go.
	exhausted := &evalBudget{steps: MaxPainlessSteps + 1}
	exhaustedParams := map[string]any{"__eval_budget": exhausted}
	for _, fn := range []string{
		"Year.parse",
		"YearMonth.parse",
		"MonthDay.parse",
		"LocalDate.parse",
		"LocalTime.parse",
		"LocalDateTime.parse",
		"OffsetDateTime.parse",
		"ZonedDateTime.parse",
	} {
		args := []string{`"2024-05-10"`, `"yyyy-MM-dd"`}
		if _, err := parseStrictJavaTemporalPainless(fn, args, nil, exhaustedParams, 0); err == nil {
			t.Fatalf("expected budget error for %s", fn)
		}
	}

	// eval_types_temporal.go: period overflow & empty period & DOY Monday / budget step.
	if _, ok := parseISO8601PeriodPainless("P9999999999Y"); ok {
		t.Fatal("expected year overflow period to fail")
	}
	if _, ok := parseISO8601PeriodPainless("P9999999999M"); ok {
		t.Fatal("expected month overflow period to fail")
	}
	if _, ok := parseISO8601PeriodPainless("P"); ok {
		t.Fatal("expected bare P period to fail")
	}
	if pat, _, kind, _, ok := buildPainlessSentinelRegexR94("Monday " + painlessDayOfYear1TokenR89); !ok || kind != "doy1" || !strings.Contains(pat, `[A-Za-z]+`) {
		t.Fatalf("buildPainlessSentinelRegexR94 Monday -> (%q, %q, %v)", pat, kind, ok)
	}
	twoDOY := "2006-" + painlessDayOfYear1TokenR89 + "-" + painlessDayOfYear1TokenR89
	almostExhausted := &evalBudget{steps: MaxPainlessSteps - 1}
	if _, err := parseTimeWithPainlessLayoutBudgetedR90(twoDOY, "2024-10-10", nil, almostExhausted); err == nil {
		t.Fatal("expected budget error on second DOY iteration")
	}
}

func TestRound90CovTopup_Round58Helpers(t *testing.T) {
	t.Parallel()

	if fv, ok := toIEEEFloat64OperandRound58(int64(5)); !ok || fv != 5 {
		t.Fatalf("toIEEEFloat64OperandRound58(int64(5)) -> (%v, %v)", fv, ok)
	}
	bd := newPainlessBigDecimal(big.NewInt(9), 0)
	if v, handled, err := evalMathStaticCallRound58("Math.sqrt", []string{"params.bd"}, nil, map[string]any{"bd": bd}, 0); !handled || err != nil {
		t.Fatalf("Math.sqrt(BigDecimal) -> (%#v, %v, %v)", v, handled, err)
	}
	if b, err := evalConditionDepthErr(nil, "params.bd", map[string]any{"bd": bd}, 0); err != nil || !b {
		t.Fatalf("evalConditionDepthErr(BigDecimal(9)) -> (%v, %v)", b, err)
	}
	if _, err := compileJavaPatternWithFlagsRound58(strings.Repeat("a", MaxRegexPatternLen+1), 0, ""); err == nil {
		t.Fatal("expected error for oversized regex pattern")
	}
	if _, err := evalRegexMatchPainlessErr("abc", "[", false, true); err == nil {
		t.Fatal("expected PatternSyntaxException for invalid regex")
	}
	if v, handled, err := evalJavaTimeFactoryRound58("Year.of", []string{"params.bd"}, nil, map[string]any{"bd": newPainlessBigDecimal(big.NewInt(2024), 0)}, 0); !handled || err != nil || v == nil {
		t.Fatalf("Year.of(BigDecimal(2024)) -> (%#v, %v, %v)", v, handled, err)
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("UTC", false); err != nil || loc != time.UTC {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58(UTC) -> (%v, %v)", loc, err)
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("America/New_York", false); err != nil || loc == nil {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58(America/New_York) -> (%v, %v)", loc, err)
	}
	sticky := &evalBudget{stickyErr: &painlessExceptionError{exType: "IllegalStateException", message: "sticky"}}
	if _, err := evalCollectionsNCopiesRound58([]string{"0", `"x"`}, nil, map[string]any{"__eval_budget": sticky}, 0); err == nil {
		t.Fatal("expected stickyErr from evalCollectionsNCopiesRound58")
	}
}

func TestRound90CovTopup_EvalStaticRound62AndRound63(t *testing.T) {
	t.Parallel()

	// eval_static.go: Encoding.decodeBase64 exceeding MaxPainlessStringBytes (encoded < 2*max, decoded > max).
	oversizedB64 := base64.StdEncoding.EncodeToString(make([]byte, MaxPainlessStringBytes+1))
	if _, handled, err := evalStaticCallPainless(nil, `Encoding.decodeBase64(params.b)`, map[string]any{"b": oversizedB64}, 0); !handled || err == nil {
		t.Fatalf("expected max-length error for Encoding.decodeBase64, got (%v, %v)", handled, err)
	}
	// eval_static.go: Json.dump exceeding MaxPainlessStringBytes.
	oversizedStr := strings.Repeat("a", MaxPainlessStringBytes+5)
	if _, handled, err := evalStaticCallPainless(nil, `Json.dump(params.s)`, map[string]any{"s": oversizedStr}, 0); !handled || err == nil {
		t.Fatalf("expected max-length error for Json.dump, got (%v, %v)", handled, err)
	}
	// eval_static.go: Collections.binarySearch missing args -> -1.
	if v, handled, err := evalStaticCallPainless(nil, `Collections.binarySearch([1])`, nil, 0); !handled || err != nil || v != int64(-1) {
		t.Fatalf("Collections.binarySearch 1-arg -> (%#v, %v, %v)", v, handled, err)
	}
	// eval_static.go: BigInteger.valueOf with *painlessBigInteger arg.
	bi := newPainlessBigInteger(big.NewInt(123))
	if v, handled, err := evalStaticCallPainless(nil, `BigInteger.valueOf(params.bi)`, map[string]any{"bi": bi}, 0); !handled || err != nil || v == nil {
		t.Fatalf("BigInteger.valueOf(BigInteger) -> (%#v, %v, %v)", v, handled, err)
	}
	// eval_static.go: Character.codePointAt with BMP string/char.
	if _, err := evalCharacterStaticPainless("Character.codePointAt", []string{`"A"`, `0`}, nil, nil, 0); err != nil {
		t.Fatalf("Character.codePointAt failed: %v", err)
	}

	// round63.go: resolveNowZonedDateTimeRound63 with empty params, FieldDocVal.Remove empty.
	if z := resolveNowZonedDateTimeRound63(nil, nil); z == nil || z.Time.IsZero() {
		t.Fatalf("resolveNowZonedDateTimeRound63 -> %#v", z)
	}
	if (&FieldDocVal{}).Remove() {
		t.Fatal("expected empty FieldDocVal.Remove() to return false")
	}

	// round62.go: deprecated Joda method on ZonedDateTimeVal.
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "getHourOfDay", []string{"1"}, func() ([]any, error) { return []any{int64(1)}, nil }, nil, nil, 0); !handled || err == nil {
		t.Fatalf("expected UnsupportedOperationException for getHourOfDay, got (%v, %v)", handled, err)
	}
	// round62.go: resolveTemporalStringPropertyRound62 unknown property.
	if _, ok := resolveTemporalStringPropertyRound62("2024-05-10T12:00:00Z", "nonexistentProp"); ok {
		t.Fatal("expected unknown temporal string property to return false")
	}
	// round62.go: DissectExtractor.Extract with unmatched trailing text.
	if dx, err := CompileDissectPattern("%{a} %{b}"); err != nil {
		t.Fatalf("CompileDissectPattern failed: %v", err)
	} else {
		_ = dx.Extract("foo bar extra")
	}
	// round62.go: javaQueryVectorClassNameRound62 with unnamed value.
	if name := javaQueryVectorClassNameRound62(struct{}{}); name == "" {
		t.Fatal("expected non-empty class name")
	}
}

func TestRound90CovTopup_Round60Round59AndStreams(t *testing.T) {
	t.Parallel()

	// round60.go: nil map/slice in containerNodeKeyRound60.
	if _, ok := containerNodeKeyRound60((map[string]any)(nil)); ok {
		t.Fatal("expected nil map to return false")
	}
	if _, ok := containerNodeKeyRound60(([]any)(nil)); ok {
		t.Fatal("expected nil slice to return false")
	}
	// round60.go: computeJavaHashCodeCycleSafeRound60 with nil seen map.
	_ = computeJavaHashCodeCycleSafeRound60(map[string]any{"k": int64(1)}, nil, 0, nil)
	// round60.go: normalizeSingleFieldDocValuesWithOptsRound61 version with nil item.
	if vals := normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.2.3"}, "version", false, false, "", false); len(vals) != 1 {
		t.Fatalf("expected 1 version value, got %#v", vals)
	}
	// round60.go: resolveFieldValRound60 with *BytesRefVal.
	br := &BytesRefVal{Bytes: []byte("hi"), Offset: 0, Length: 2}
	if fv, err := resolveFieldValRound60("f", map[string]any{"f": br}, nil); err != nil || fv == nil {
		t.Fatalf("resolveFieldValRound60 BytesRef -> (%#v, %v)", fv, err)
	}
	// round60.go: unknown duration/distance units.
	if _, err := parseESDurationMillisRound60("5q"); err == nil {
		t.Fatal("expected error for unknown duration unit")
	}
	if _, err := parseESDistanceMetersRound60("5furlongs"); err == nil {
		t.Fatal("expected error for unknown distance unit")
	}
	// round60.go: coerceAndRecordEmitRound60 date_field with *painlessBigDecimal.
	emitBudget := &evalBudget{emitContext: "date_field"}
	if _, err := coerceAndRecordEmitRound60(emitBudget, []any{newPainlessBigDecimal(big.NewInt(1000), 0)}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60 BigDecimal -> %v", err)
	}
	// round60.go: replaceAllStringBoundedR84 budget exhaustion and output overflow.
	reA := regexp.MustCompile("a")
	if _, err := replaceAllStringBoundedR84(reA, "a", "b", &evalBudget{steps: MaxPainlessSteps + 1}); err == nil {
		t.Fatal("expected budget error from replaceAllStringBoundedR84")
	}
	halfBig := strings.Repeat("x", MaxPainlessStringBytes/2+10)
	if _, err := replaceAllStringBoundedR84(reA, "aa", halfBig, nil); err == nil {
		t.Fatal("expected maxBytes error from replaceAllStringBoundedR84")
	}
	// round60.go: DenseVectorVal.empty property.
	if v, ok := resolveWrapperPropertyRound60(&DenseVectorVal{Floats: []float32{1, 2}}, "empty"); !ok || v != false {
		t.Fatalf("DenseVectorVal.empty -> (%#v, %v)", v, ok)
	}
	// round60.go: execRound60StatementCall with failing receiver expression.
	_, _ = execRound60StatementCall(nil, `field("f").get()`, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}})

	// round59.go: coerceStreamIntegralPainlessR85 with NaN.
	_, _ = coerceStreamIntegralPainlessR85(math.NaN())

	// eval_streams_collections.go: empty chainRest after ".stream()".
	if _, handled, err := evalStreamPipelinePainless(nil, "[1].stream()", nil, 0); handled || err != nil {
		t.Fatalf("expected empty stream chain unhandled, got (%v, %v)", handled, err)
	}
	// eval_streams_collections.go: budget exhausted in stream pipeline.
	bigItems := make([]any, 70)
	for i := range bigItems {
		bigItems[i] = int64(i)
	}
	exhaustedParams := map[string]any{"items": bigItems, "__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}
	if _, _, err := evalStreamPipelinePainless(nil, "params.items.stream().filter(x -> x > 0).toList()", exhaustedParams, 0); err == nil {
		t.Fatal("expected budget error in stream pipeline")
	}
	// eval_streams_collections.go: summingDouble with *painlessBigDecimal.
	bdItems := []any{newPainlessBigDecimal(big.NewInt(3), 0), newPainlessBigDecimal(big.NewInt(4), 0)}
	if sum, err := evalStreamCollectorPainless("Collectors.summingDouble(x -> x)", bdItems, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("summingDouble BigDecimal failed: %v", err)
	} else if fv, ok := toFloat64(sum); !ok || math.Abs(fv-7) > 1e-9 {
		t.Fatalf("summingDouble BigDecimal -> %#v", sum)
	}
	// eval_streams_collections.go: evalStreamIterateOrGeneratePainless oversized limit & limit(-5) ignored.
	negLimit := []painlessStreamStep{{name: "limit", args: "-5"}}
	_, _ = evalStreamIterateOrGeneratePainless("Stream.generate(", `() -> 1`, negLimit, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)
	hugeLimit := []painlessStreamStep{{name: "limit", args: "9999999"}}
	_, _ = evalStreamIterateOrGeneratePainless("Stream.generate(", `() -> 1`, hugeLimit, nil, nil, 0)
	// eval_streams_collections.go: reduce & collector lambda error cleanup when param absent.
	_, _, _ = evalStreamPipelinePainless(nil, "[1, 2].stream().reduce(0, (acc, x) -> acc + x)", map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)
	_, _ = evalStreamCollectorPainless("Collectors.mapping(x -> x, Collectors.toList())", []any{int64(1)}, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)
}

func TestRound90CovTopup_Round59Direct(t *testing.T) {
	t.Parallel()

	// findFirstTopLevelAssignOpRound59: >>>= must not split on >>=.
	_, _, _, _ = findFirstTopLevelAssignOpRound59("a >>>= 1")

	// evalAssignExprRound59Painless: doc read-only, unmod entry/parent map, this field owner.
	if _, err := evalAssignExprRound59Painless(nil, "doc.x", "=", "1", map[string]any{}, 0); err == nil {
		t.Fatal("expected UnsupportedOperationException for doc.x = 1")
	}
	_, _ = evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "ctx._source", "=", "123", map[string]any{"__is_update_doc": true}, 0)

	parentMap := map[string]any{"k": int64(1)}
	entryMap := map[string]any{"key": "k", "value": int64(1), "__parent_map": parentMap}
	unmodEntryBudget := newEvalBudget(nil)
	markUnmodMapPainless(unmodEntryBudget, entryMap)
	if _, err := evalAssignExprRound59Painless(nil, "e.value", "=", "2", map[string]any{"e": entryMap, "__eval_budget": unmodEntryBudget}, 0); err == nil {
		t.Fatal("expected error assigning to unmodifiable entry map")
	}

	parentMap2 := map[string]any{"k": int64(1)}
	entryMap2 := map[string]any{"key": "k", "value": int64(1), "__parent_map": parentMap2}
	unmodParentBudget := newEvalBudget(nil)
	markUnmodMapPainless(unmodParentBudget, parentMap2)
	if _, err := evalAssignExprRound59Painless(nil, "e.value", "=", "2", map[string]any{"e": entryMap2, "__eval_budget": unmodParentBudget}, 0); err == nil {
		t.Fatal("expected error assigning to entry with unmodifiable parent map")
	}

	uo := &painlessUserObject{class: &painlessUserClass{name: "Box"}, fields: map[string]any{"x": int64(1)}}
	if _, err := evalAssignExprRound59Painless(nil, "x", "=", "9", map[string]any{"this": uo}, 0); err != nil {
		t.Fatalf("expected user object field assignment to succeed, got %v", err)
	}

	// evalExplicitCastRound59Painless ClassCastException.
	if _, err := evalExplicitCastRound59Painless("int", "params.o", struct{}{}, nil); err == nil {
		t.Fatal("expected ClassCastException casting struct to int")
	}

	// tryDecodeUnicodeEscapeRound59 invalid hex.
	if _, _, ok := tryDecodeUnicodeEscapeRound59(`\uZZZZ`, 1); ok {
		t.Fatal("expected invalid unicode escape to return ok=false")
	}

	// evalAssignExprRound59Painless compound error propagation (use type error / recover panic).
	callSafe := func(fn func()) {
		defer func() { _ = recover() }()
		fn()
	}
	for _, lhs := range []string{"ctx._source.a", "m.a", "x"} {
		p := map[string]any{"m": map[string]any{"a": int64(1)}, "x": int64(1)}
		callSafe(func() { _, _ = evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, lhs, "/=", "0", p, 0) })
	}
	callSafe(func() {
		_, _ = evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "ctx._source['a']", "/=", "0", map[string]any{}, 0)
	})

	// evalAssignExprRound59Painless with failing umv.getField.
	badUMV := &painlessUserObject{class: &painlessUserClass{name: "Bad"}, fields: map[string]any{}}
	_, _ = evalAssignExprRound59Painless(nil, "u.missing", "+=", "1", map[string]any{"u": badUMV}, 0)
}

func TestRound90CovTopup_EvalStmtDirect(t *testing.T) {
	t.Parallel()

	// Unrecoverable sandbox error inside try/catch propagates instead of being swallowed.
	exhausted := &evalBudget{steps: MaxPainlessSteps + 1}
	if err := execTryStatement(nil, `try { def x = 1; } catch (Exception e) { def y = 2; }`, map[string]any{"__eval_budget": exhausted}, new(string), exhausted); err == nil {
		t.Fatal("expected budget error to escape try/catch")
	}

	// ctx._source.a compound assign & simple assign & unmod parent map.
	src := map[string]any{"nested": map[string]any{"a": int64(1)}}
	unmodBudget := newEvalBudget(nil)
	markUnmodMapPainless(unmodBudget, src["nested"].(map[string]any))
	if err := execSimpleStmt(src, `ctx._source.nested.a += 1`, map[string]any{"__eval_budget": unmodBudget}, new(string), unmodBudget); err == nil {
		t.Fatal("expected error compound-assigning into unmod parent map")
	}
	if err := execSimpleStmt(src, `ctx._source.nested.a = 5`, map[string]any{"__eval_budget": unmodBudget}, new(string), unmodBudget); err == nil {
		t.Fatal("expected error assigning into unmod parent map")
	}

	// entry.value = 2 and entry.value += 1 with unmod entry & unmod parent map.
	pm := map[string]any{"k": int64(1)}
	em := map[string]any{"key": "k", "value": int64(1), "__parent_map": pm}
	bUnmodE := newEvalBudget(nil)
	markUnmodMapPainless(bUnmodE, em)
	if err := execSimpleStmt(nil, `e.value = 2`, map[string]any{"e": em, "__eval_budget": bUnmodE}, new(string), bUnmodE); err == nil {
		t.Fatal("expected error assigning unmod entry map")
	}
	bUnmodPM := newEvalBudget(nil)
	markUnmodMapPainless(bUnmodPM, pm)
	if err := execSimpleStmt(nil, `e.value = 2`, map[string]any{"e": em, "__eval_budget": bUnmodPM}, new(string), bUnmodPM); err == nil {
		t.Fatal("expected error assigning entry with unmod parent map")
	}
	if err := execSimpleStmt(nil, `e.value += 2`, map[string]any{"e": em, "__eval_budget": bUnmodPM}, new(string), bUnmodPM); err == nil {
		t.Fatal("expected error compound-assigning entry with unmod parent map")
	}

	// ctx._source = 123 error branch.
	_ = execSimpleStmt(map[string]any{"a": int64(1)}, `ctx._source = 123`, map[string]any{"__is_update_doc": true}, new(string), newEvalBudget(nil))

	// ctx._source.a /= 0 compound assign error branch (via execBlock to recover painlessExceptionError).
	_ = execBlock(map[string]any{"a": int64(1)}, `ctx._source.a /= 0;`, map[string]any{}, new(string), newEvalBudget(nil))
	_ = execBlock(map[string]any{"a": int64(1)}, `ctx._source['a'] /= 0;`, map[string]any{}, new(string), newEvalBudget(nil))

	// Statement-level condition error propagation.
	if err := execSimpleStmt(nil, `(1 / 0) == 1`, map[string]any{}, new(string), newEvalBudget(nil)); err == nil {
		t.Fatal("expected error from failing condition statement")
	}
}

func TestRound90CovTopup_Round54And57Direct(t *testing.T) {
	t.Parallel()

	// round54.go: Collections.addAll exceeding MaxPainlessSliceItems.
	bigSlice := make([]any, MaxPainlessSliceItems)
	pBig := map[string]any{"s": bigSlice}
	_, _ = evalRHSExprDepth(nil, `Collections.addAll(params.s, 1, 2)`, pBig, 0)

	// round54.go: URI resolve/relativize/parse invalid paths (errors swallowed gracefully).
	_, _ = evalRHSExprDepth(nil, `URI.create("http://example.com/a").resolve("://bad")`, nil, 0)

	// round57.go: budget exhausted inside regex replace loops and leading user class cast.
	exhausted := &evalBudget{steps: MaxPainlessSteps + 1}
	_, _ = evalRHSExprDepth(nil, `"aaa".replaceAll("a", "b")`, map[string]any{"__eval_budget": exhausted}, 0)
	_, _ = evalRHSExprDepth(nil, `"aaa".replaceFirst("a", "b")`, map[string]any{"__eval_budget": exhausted}, 0)

	// round57.go: leading type cast to user class.
	clsBudget := newEvalBudget(nil)
	clsBudget.userClasses = map[string]*painlessUserClass{"MyBox": {name: "MyBox"}}
	_, _ = evalRHSExprDepth(nil, `(MyBox) params.x`, map[string]any{"x": nil, "__eval_budget": clsBudget}, 0)

	// round54.go: regex replaceAll/findAll with exhausted budget.
	_, _ = evalRHSExprDepth(nil, `/a/.matcher("aaa").replaceAll("b")`, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)
	_, _ = evalRHSExprDepth(nil, `/a/.matcher("aaa").results()`, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)
}

func TestRound90CovTopup_EvalStickyAndVersionPaths(t *testing.T) {
	t.Parallel()

	// Direct evalRHSExprDepth calls so __eval_budget is preserved (Eval creates a fresh budget).
	sticky := &evalBudget{stickyErr: &painlessExceptionError{exType: "IllegalStateException", message: "sticky"}}
	_, _ = evalRHSExprDepth(nil, `Collections.nCopies(0, "x")`, map[string]any{"__eval_budget": sticky}, 0)

	// eval.go:10927 //.split with exhausted budget.
	exhausted := &evalBudget{steps: MaxPainlessSteps + 1}
	_, _ = evalRHSExprDepth(nil, `//.split("abc")`, map[string]any{"__eval_budget": exhausted}, 0)
	_, _ = evalRHSExprDepth(nil, `//.split("abc", 2)`, map[string]any{"__eval_budget": exhausted}, 0)
	_, _ = evalRHSExprDepth(nil, `"".split("")`, map[string]any{"__eval_budget": exhausted}, 0)

	// eval.go:10523 Map.Entry.setValue on unmodifiable parent map.
	pm := map[string]any{"k": int64(1)}
	em := map[string]any{"key": "k", "value": int64(1), "__parent_map": pm}
	bUnmodPM := newEvalBudget(nil)
	markUnmodMapPainless(bUnmodPM, pm)
	_, _ = evalRHSExprDepth(nil, `params.e.setValue(2)`, map[string]any{"e": em, "__eval_budget": bUnmodPM}, 0)
	_, _ = evalRHSExprDepth(nil, `e.setValue(2)`, map[string]any{"e": em, "__eval_budget": bUnmodPM}, 0)

	// eval.go:9583 / 9615 Matcher.appendReplacement & appendTail with oversized output.
	bigVal := strings.Repeat("x", MaxPainlessStringBytes/2+10)
	bStr := newEvalBudget(nil)
	sb := &painlessStringBuilder{}
	mVal, _ := evalRHSExprDepth(nil, `/a/.matcher("aa")`, map[string]any{"__eval_budget": bStr}, 0)
	pM := map[string]any{"m": mVal, "sb": sb, "v": bigVal, "__eval_budget": bStr}
	_, _ = evalRHSExprDepth(nil, `m.find()`, pM, 0)
	_, _ = evalRHSExprDepth(nil, `m.appendReplacement(sb, v)`, pM, 0)
	_, _ = evalRHSExprDepth(nil, `m.find()`, pM, 0)
	_, _ = evalRHSExprDepth(nil, `m.appendReplacement(sb, v)`, pM, 0)
	_, _ = evalRHSExprDepth(nil, `m.appendTail(sb)`, pM, 0)

	// eval.go:10029 String.format exceeding string allocation budget.
	_, _ = evalRHSExprDepth(nil, `String.format("%s", params.v)`, map[string]any{"v": bigVal, "__eval_budget": &evalBudget{stickyErr: &painlessExceptionError{exType: "IllegalArgumentException", message: "cap"}}}, 0)
	_, _ = evalRHSExprDepth(nil, `String.format("%s", v)`, map[string]any{"v": bigVal, "__eval_budget": &evalBudget{stickyErr: &painlessExceptionError{exType: "IllegalArgumentException", message: "cap"}}}, 0)

	// eval.go:16063 HexFormat.parseHex with bad hex pair length.
	_, _ = evalRHSExprDepth(nil, `HexFormat.of().parseHex("a")`, map[string]any{}, 0)

	// eval.go:9107 Collections.sort / Arrays.sort inside evalRHSExprDepth.
	_, _ = evalRHSExprDepth(nil, `Collections.sort(a)`, map[string]any{"a": []any{int64(3), int64(1)}}, 0)
	_, _ = evalRHSExprDepth(nil, `Arrays.sort(a)`, map[string]any{"a": []any{int64(3), int64(1)}}, 0)

	// eval.go:6550 unmod parent map on assignment expression.
	inner := map[string]any{"x": int64(1)}
	bUnmodInner := newEvalBudget(nil)
	markUnmodMapPainless(bUnmodInner, inner)
	_, _ = evalRHSExprDepth(nil, `m.x = 2`, map[string]any{"m": inner, "__eval_budget": bUnmodInner}, 0)
	_, _ = evalRHSExprDepth(nil, `params.m.x = 2`, map[string]any{"m": inner, "__eval_budget": bUnmodInner}, 0)

	// eval_stmt.go:2353, 2359, 2500, 2510, 2518 via bracketed ctx["_source"] forms.
	srcB := map[string]any{"nested": map[string]any{"a": int64(1)}}
	bSrcUnmod := newEvalBudget(nil)
	markUnmodMapPainless(bSrcUnmod, srcB["nested"].(map[string]any))
	_ = execSimpleStmt(srcB, `ctx["_source"].nested.a += 1`, map[string]any{"__eval_budget": bSrcUnmod}, new(string), bSrcUnmod)
	_ = execSimpleStmt(srcB, `ctx["_source"].nested.a = 5`, map[string]any{"__eval_budget": bSrcUnmod}, new(string), bSrcUnmod)
	_ = execSimpleStmt(srcB, `ctx["_source"] = 123`, map[string]any{"__is_update_doc": true}, new(string), newEvalBudget(nil))

	// eval_stmt.go:2610 call chain assignment into unmod container.
	_, _ = execBlock, execSimpleStmt
	uMap := map[string]any{"sub": map[string]any{"k": int64(1)}}
	bCall := newEvalBudget(nil)
	markUnmodMapPainless(bCall, uMap["sub"].(map[string]any))
	_ = execSimpleStmt(nil, `params.get("u").sub.k = 2`, map[string]any{"u": uMap, "__eval_budget": bCall}, new(string), bCall)

	// eval.go:9401 regex replaceAll with exhausted budget inside loop.
	_, _ = evalRHSExprDepth(nil, `"aaa".replaceAll(/a/, "b")`, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)

	// eval.go:8190 remove(k, v) on unmod ctx._source nested map.
	srcR := map[string]any{"m": map[string]any{"k": int64(1)}}
	bR := newEvalBudget(nil)
	markUnmodMapPainless(bR, srcR["m"].(map[string]any))
	_, _ = evalRHSExprDepth(srcR, `ctx._source.m.remove("k", 1)`, map[string]any{"__eval_budget": bR}, 0)

	// eval.go:8220/8235/8291/8310/8858/8956 params internal key protection via direct evalRHSExprDepth.
	pInt := map[string]any{"__eval_budget": newEvalBudget(nil)}
	for _, expr := range []string{
		`params.remove("__eval_budget", 1)`,
		`params.remove("__eval_budget")`,
		`params.putAll(["__eval_budget": 1])`,
		`params.put("__eval_budget", 1)`,
		`params["__eval_budget"] = 1`,
	} {
		_, _ = evalRHSExprDepth(nil, expr, pInt, 0)
	}

	// eval.go:9088 sort on unmod slice.
	uSlice := []any{int64(3), int64(1), int64(2)}
	bS := newEvalBudget(nil)
	markUnmodSlicePainless(bS, uSlice)
	_, _ = evalRHSExprDepth(nil, `s.sort(null)`, map[string]any{"s": uSlice, "__eval_budget": bS}, 0)

	// eval.go:3406 bitset stream exceeding element allocation budget.
	bs := &painlessBitSet{}
	_ = bs.setBit(1, true)
	_, _ = evalRHSExprDepth(nil, `bs.stream().toList()`, map[string]any{"bs": bs, "__eval_budget": &evalBudget{pinnedElements: 1 << 30, stickyErr: &painlessExceptionError{exType: "IllegalArgumentException", message: "cap"}}}, 0)
}

func TestRound90CovTopup_GoldmineBatch(t *testing.T) {
	t.Parallel()

	// round54.go:1355 empty statement in user class declaration.
	if cls, ok := parseUserClassDeclRound54("class EmptyStmt { ; ; int x = 1; }"); !ok || cls == nil {
		t.Fatal("expected class with empty statements to parse")
	}

	// round54.go:2422 Matcher.results with budget hitting on first match (steps == MaxPainlessSteps).
	_, _ = evalRHSExprDepth(nil, `/a/.matcher("aa").results()`, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps}}, 0)

	// round54.go:4360 OffsetTime.parse with exhausted budget.
	_, _, _ = evalRound54StaticCallPainless("OffsetTime.parse", []string{`"12:00:00Z"`, `"HH:mm:ssX"`}, `"12:00:00Z", "HH:mm:ssX"`, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)

	// round54.go:2379 Pattern.asMatchPredicate on oversized pattern.
	oversizedPat := &painlessPattern{raw: strings.Repeat("a", MaxRegexPatternLen+1)}
	_, _, _ = evalRound54ZeroArgMethodPainless(".asMatchPredicate()", "p", oversizedPat, nil, map[string]any{}, 0)

	// round57.go:1992 findBoundedSubmatchIndicesR85 with 0 matches & exhausted budget.
	if _, err := findBoundedSubmatchIndicesR85(regexp.MustCompile("z"), "aaa", false, &evalBudget{steps: MaxPainlessSteps + 1}); err == nil {
		t.Fatal("expected budget error from findBoundedSubmatchIndicesR85")
	}

	// round57.go:2027 applyJavaMatcherReplacementBudgeted hitting budget inside match loop.
	if _, err := applyJavaMatcherReplacementBudgeted(regexp.MustCompile("a"), "aaa", "b", false, &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatal("expected budget error from applyJavaMatcherReplacementBudgeted")
	}

	// round57.go:2202-2203 isNullUserMethodReceiverRound57 with leading cast to user class.
	clsBudget := &evalBudget{userClasses: map[string]*painlessUserClass{"MyBox": {name: "MyBox"}}}
	_ = isNullUserMethodReceiverRound57("(MyBox) null", "foo", map[string]any{}, clsBudget)
	_ = isNullUserMethodReceiverRound57("(MyBox)null", "foo", map[string]any{}, clsBudget)

	// round57.go:1450-1461 divideExactBigDecimalPainless scaling up & stripping trailing zeros.
	_, _ = divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(1000), 2), newPainlessBigDecimal(big.NewInt(2), 0))
	_, _ = divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(10), 0), newPainlessBigDecimal(big.NewInt(20), 1))
	_, _ = divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(10), 1), newPainlessBigDecimal(big.NewInt(2), 0))

	// round57.go:598 evalBitwiseOrShiftOpRound57 fallback op.
	_ = evalBitwiseOrShiftOpRound57("1", "1", int64(1), int64(1), "?", nil)

	// round60.go:5629 replaceAllStringBoundedR84 hitting budget on match 0.
	if _, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "aa", "b", &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatal("expected budget error from replaceAllStringBoundedR84")
	}

	// round62.go:792 ZonedDateTime.plusUNKNOWN error.
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "plusUNKNOWN", []string{"1"}, func() ([]any, error) { return []any{int64(1)}, nil }, nil, nil, 0); !handled || err == nil {
		t.Fatalf("expected error for plusUNKNOWN, got (%v, %v)", handled, err)
	}
	// round62.go:824 ZonedDateTime.with invalid temporal adjuster.
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "with", []string{"x"}, func() ([]any, error) { return []any{"BAD_ADJUSTER"}, nil }, nil, nil, 0)

	// eval_static.go:2822 user object method invoked as bare static call via params["this"].
	cls := &painlessUserClass{
		name:    "Helper",
		methods: map[string][]*painlessUserFunc{"ping": {{name: "ping", body: "return 7;"}}},
	}
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	if v, handled, err := evalStaticCallPainless(nil, `ping()`, map[string]any{"this": uo}, 0); !handled || err != nil || v != int64(7) {
		t.Fatalf("this.ping() via evalStaticCallPainless -> (%#v, %v, %v)", v, handled, err)
	}

	// eval_streams_collections.go:2469 Collectors.filtering lambda error cleanup when param absent.
	_, _ = evalStreamCollectorPainless("Collectors.filtering(x -> x > 0, Collectors.toList())", []any{int64(1)}, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps + 1}}, 0)

	// eval.go:9088 putIfAbsent on unmodifiable map.
	um := map[string]any{"k": int64(1)}
	bUM := newEvalBudget(nil)
	markUnmodMapPainless(bUM, um)
	_, _ = evalRHSExprDepth(nil, `m.putIfAbsent("k", 2)`, map[string]any{"m": um, "__eval_budget": bUM}, 0)

	// eval.go:9401 Matcher.replaceAll(lambda) with budget hitting inside loop.
	bM := &evalBudget{steps: MaxPainlessSteps}
	_, _ = evalRHSExprDepth(nil, `/a/.matcher("aa").replaceAll(mr -> "b")`, map[string]any{"__eval_budget": bM}, 0)

	// eval.go:10029 String.formatted with stickyErr.
	sticky := &evalBudget{stickyErr: &painlessExceptionError{exType: "IllegalArgumentException", message: "cap"}}
	_, _ = evalRHSExprDepth(nil, `"%s".formatted("hi")`, map[string]any{"__eval_budget": sticky}, 0)

	// eval.go:10523 Map.Entry.setValue with mutable entry and unmod parent map.
	pm := map[string]any{"k": int64(1)}
	em := map[string]any{"key": "k", "value": int64(1), "__parent_map": pm}
	bPM := newEvalBudget(nil)
	markUnmodMapPainless(bPM, pm)
	_, _ = evalRHSExprDepth(nil, `e.setValue(2)`, map[string]any{"e": em, "__eval_budget": bPM}, 0)
}

func TestRound90CovTopup_StickyBudgetSweep(t *testing.T) {
	t.Parallel()

	newSticky := func() *evalBudget {
		return &evalBudget{stickyErr: &painlessExceptionError{exType: "IllegalStateException", message: "sticky"}}
	}

	// round57.go:1992 findBoundedSubmatchIndicesR85 with 0 matches & stickyErr (bypasses remaining<=0).
	if _, err := findBoundedSubmatchIndicesR85(regexp.MustCompile("z"), "aaa", false, newSticky()); err == nil {
		t.Fatal("expected stickyErr from findBoundedSubmatchIndicesR85")
	}

	// round57.go:2027 applyJavaMatcherReplacementBudgeted hitting stickyErr inside match loop.
	if _, err := applyJavaMatcherReplacementBudgeted(regexp.MustCompile("a"), "aaa", "b", false, newSticky()); err == nil {
		t.Fatal("expected stickyErr from applyJavaMatcherReplacementBudgeted")
	}

	// round60.go:5629 replaceAllStringBoundedR84 hitting stickyErr inside match loop.
	if _, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "aa", "b", newSticky()); err == nil {
		t.Fatal("expected stickyErr from replaceAllStringBoundedR84")
	}

	// round54.go:2422 Matcher.results hitting stickyErr inside match loop.
	_, _, _ = evalRound54ZeroArgMethodPainless(".results()", "m", &painlessMatcher{re: regexp.MustCompile("a"), input: "aa"}, nil, map[string]any{"__eval_budget": newSticky()}, 0)

	// eval.go:9401 Matcher.replaceAll(lambda) hitting stickyErr inside match loop.
	_, _ = evalRHSExprDepth(nil, `/a/.matcher("aa").replaceAll(mr -> "b")`, map[string]any{"__eval_budget": newSticky()}, 0)

	// eval_streams_collections.go:1667 stream.filter hitting stickyErr at predSteps&63==0.
	items70 := make([]any, 70)
	for i := range items70 {
		items70[i] = int64(i)
	}
	_, _, _ = evalStreamPipelinePainless(nil, `params.items.stream().filter(x -> x >= 0).toList()`, map[string]any{"items": items70, "__eval_budget": newSticky()}, 0)

	// eval.go:9088 putIfAbsent on unmodifiable map returned via method call (bypasses direct-root branch).
	um := map[string]any{"k": int64(1)}
	bUM := newEvalBudget(nil)
	markUnmodMapPainless(bUM, um)
	_, _ = evalRHSExprDepth(nil, `params.get("m").putIfAbsent("k", 2)`, map[string]any{"m": um, "__eval_budget": bUM}, 0)

	// eval.go:10523 Map.Entry.setValue directly on unmod parent map via params.get.
	pm := map[string]any{"k": int64(1)}
	em := map[string]any{"key": "k", "value": int64(1), "__parent_map": pm}
	bPM := newEvalBudget(nil)
	markUnmodMapPainless(bPM, pm)
	_, _ = evalRHSExprDepth(nil, `params.get("e").setValue(2)`, map[string]any{"e": em, "__eval_budget": bPM}, 0)

	// round54.go:2379 Pattern.asMatchPredicate where wrapped pattern exceeds MaxRegexPatternLen.
	wrapEdge := &painlessPattern{raw: strings.Repeat("a", MaxRegexPatternLen-2), re: regexp.MustCompile("a")}
	_, _, _ = evalRound54ZeroArgMethodPainless(".asMatchPredicate()", "p", wrapEdge, nil, map[string]any{}, 0)

	// eval.go:10402 DateTimeFormatter.withZone().format() with non-string temporal arg.
	_, _ = evalRHSExprDepth(nil, `DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.of("UTC")).format(params.z)`, map[string]any{"z": &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 30, 0, 0, time.UTC)}}, 0)
	_, _ = evalRHSExprDepth(nil, `DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.of("UTC")).format(LocalDateTime.of(2024, 5, 10, 12, 30))`, map[string]any{}, 0)

	// eval.go:10664 & 10675 ZonedDateTimeVal.get(IsoFields/ChronoField) directly.
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}
	_, _ = evalRHSExprDepth(nil, `params.z.get(IsoFields.QUARTER_OF_YEAR)`, map[string]any{"z": zdt}, 0)
	_, _ = evalRHSExprDepth(nil, `params.z.get(ChronoField.YEAR)`, map[string]any{"z": zdt}, 0)

	// eval.go:10927 //.split with stickyErr.
	_, _ = evalRHSExprDepth(nil, `//.split("abc")`, map[string]any{"__eval_budget": newSticky()}, 0)

	// eval.go:9696 Year.atMonth invalid & eval.go:11099 MonthDay.withMonth invalid via evalRHSExprDepth.
	_, _ = evalRHSExprDepth(nil, `Year.of(2024).atMonth(13)`, map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, `MonthDay.of(1, 1).withMonth(13)`, map[string]any{}, 0)
}

func TestRound90CovTopup_StickyErrFromEquals(t *testing.T) {
	t.Parallel()

	script := `class Boom { boolean equals(Object o) { throw new IllegalStateException("boom"); } }
def a = new Boom();
def b = new Boom();
def eq = (a == b);`
	if _, err := Eval(map[string]any{}, script, map[string]any{}); err == nil {
		t.Fatal("expected stickyErr from Boom.equals in Eval")
	}
	if _, err := EvalPainlessWithOp(map[string]any{}, script, map[string]any{}); err == nil {
		t.Fatal("expected stickyErr from Boom.equals in EvalPainlessWithOp")
	}
}

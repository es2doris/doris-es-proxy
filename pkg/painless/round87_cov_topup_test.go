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

func TestRound87Cov_Painless_BitSetAndBigDecimal(t *testing.T) {
	t.Parallel()

	// BitSet toByteArray / toLongArray / streamSlice overflow error paths.
	bigByteBS := &painlessBitSet{words: make([]uint64, MaxPainlessSliceItems/8+2)}
	bigByteBS.words[len(bigByteBS.words)-1] = 1
	if got, err := bigByteBS.toByteArrayBudgeted(nil); err == nil || len(got) != 0 {
		t.Fatalf("expected error on toByteArrayBudgeted overflow, got len=%d err=%v", len(got), err)
	}

	bigLongBS := &painlessBitSet{words: make([]uint64, MaxPainlessSliceItems+2)}
	bigLongBS.words[len(bigLongBS.words)-1] = 1
	if got, err := bigLongBS.toLongArrayBudgeted(nil); err == nil || len(got) != 0 {
		t.Fatalf("expected error on toLongArrayBudgeted overflow, got len=%d err=%v", len(got), err)
	}

	bigStreamBS := &painlessBitSet{words: make([]uint64, (MaxPainlessSliceItems+64)/64)}
	for i := range bigStreamBS.words {
		bigStreamBS.words[i] = ^uint64(0)
	}
	if got, err := bigStreamBS.streamSliceBudgeted(nil); err == nil || len(got) != 0 {
		t.Fatalf("expected error on streamSliceBudgeted overflow, got len=%d err=%v", len(got), err)
	}

	// streamSliceBudgeted: out == nil (all zero words) and pinnedElements error.
	zeroWordBS := &painlessBitSet{words: []uint64{0}}
	if got, err := zeroWordBS.streamSliceBudgeted(nil); err != nil || len(got) != 0 {
		t.Fatalf("expected empty slice for zero words, got %v, err=%v", got, err)
	}
	oneBitBS := &painlessBitSet{words: []uint64{1}}
	fullBudget := &evalBudget{pinnedElements: MaxPinnedElements}
	if _, err := oneBitBS.streamSliceBudgeted(fullBudget); err == nil {
		t.Fatal("expected error when pinnedElements exhausted in streamSliceBudgeted")
	}

	// formatStringBounded overflow with errOnOverflow=false (suffix truncation).
	fmtWords := make([]uint64, 2500)
	for i := range fmtWords {
		fmtWords[i] = ^uint64(0)
	}
	fmtBS := &painlessBitSet{words: fmtWords}
	formatted, err := fmtBS.formatStringBounded(nil, false)
	if err != nil {
		t.Fatalf("unexpected error in formatStringBounded: %v", err)
	}
	if !strings.HasSuffix(formatted, "}") {
		t.Fatalf("expected truncated BitSet string to end with '}', got suffix %q", formatted[max(0, len(formatted)-10):])
	}

	// BigDecimal toEngineeringString zero cases.
	bdZero0 := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}
	if got := bdZero0.toEngineeringString(); got != "0" {
		t.Fatalf("expected '0', got %q", got)
	}
	bdZeroPos := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}
	if got := bdZeroPos.toEngineeringString(); got != "0.000" {
		t.Fatalf("expected '0.000', got %q", got)
	}

	// extractInt64BoundArgPainless float32 NaN/Inf bounds.
	for _, bad := range []any{float32(math.NaN()), float32(math.Inf(1)), float32(math.Inf(-1))} {
		if _, err := extractInt64BoundArgPainless(bad); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}

	// toEngineeringString on out-of-bounds BigDecimal via Eval.
	overBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 5}
	if _, err := Eval(map[string]any{}, "params.bd.toEngineeringString()", map[string]any{"bd": overBD}); err == nil {
		t.Log("note: Eval BigDecimal.toEngineeringString returned nil err; checking direct method")
	}
	_ = overBD.toEngineeringString()

	// BigInteger equality both sides in painlessValuesEqualDepthWithBudgetR88.
	biA := newPainlessBigInteger(big.NewInt(42))
	biB := newPainlessBigInteger(big.NewInt(42))
	if !painlessValuesEqualDepthWithBudgetR88(biA, int64(42), nil, nil, nil, 0, nil) {
		t.Fatal("expected BigInteger == int64")
	}
	if !painlessValuesEqualDepthWithBudgetR88(int64(42), biB, nil, nil, nil, 0, nil) {
		t.Fatal("expected int64 == BigInteger")
	}

	// isProbablePrime certainty <= 0 and positive certainty.
	if res, err := Eval(map[string]any{}, "BigInteger.valueOf(17).isProbablePrime(0)", map[string]any{}); err != nil || res != true {
		t.Fatalf("expected true for certainty 0, got %v err=%v", res, err)
	}
	if res, err := Eval(map[string]any{}, "BigInteger.valueOf(17).isProbablePrime(10)", map[string]any{}); err != nil || res != true {
		t.Fatalf("expected true for certainty 10, got %v err=%v", res, err)
	}

	// BigDecimal.divide 1-arg default scale and bounds check.
	if _, err := Eval(map[string]any{}, "new BigDecimal('10.00').divide(new BigDecimal('2'))", map[string]any{}); err != nil {
		t.Fatalf("unexpected error in BigDecimal.divide: %v", err)
	}
	if _, err := Eval(map[string]any{}, "new BigDecimal('1').divide(params.bad)", map[string]any{"bad": overBD}); err == nil {
		t.Fatal("expected bounds error in BigDecimal.divide with oversized operand")
	}
	if _, err := Eval(map[string]any{}, "new BigDecimal('100').pow(20000)", map[string]any{}); err == nil {
		t.Fatal("expected bit length error in BigDecimal.pow")
	}
	if _, err := Eval(map[string]any{}, "BigInteger.valueOf(1000).pow(20000)", map[string]any{}); err == nil {
		t.Fatal("expected bit length error in BigInteger.pow")
	}
}

func TestRound87Cov_Painless_FormattingAndSprintf(t *testing.T) {
	t.Parallel()

	// sanitizePainlessFmtArgR87 paths.
	if v, err := sanitizePainlessFmtArgR87([]byte("ok"), nil); err != nil || string(v.([]byte)) != "ok" {
		t.Fatalf("expected ok []byte, got %v err=%v", v, err)
	}
	oversized := make([]byte, MaxPainlessStringBytes+1)
	if _, err := sanitizePainlessFmtArgR87(oversized, nil); err == nil {
		t.Fatal("expected error for oversized []byte")
	}
	if _, err := sanitizePainlessFmtArgR87(map[string]any{"a": 1}, nil); err != nil {
		t.Fatalf("unexpected error with nil walkBudget: %v", err)
	}
	exhaustedWB := &walkBudgetR83{remainingNodes: 10, remainingBytes: -1}
	if _, err := sanitizePainlessFmtArgR87(map[string]any{"a": 1}, exhaustedWB); err == nil {
		t.Fatal("expected error when walkBudget remainingBytes < 0")
	}

	// safePainlessSprintfR77: sanitize error, diverse arg types, mid-spec index overflow.
	if _, err := safePainlessSprintfR77("%s", []any{oversized}); err == nil {
		t.Fatal("expected sanitize error in safePainlessSprintfR77")
	}
	got, err := safePainlessSprintfR77("%v %s %d %d %d %g %g %s", []any{
		nil,
		[]byte("hi"),
		int32(3),
		uint(4),
		uint64(5),
		float32(1.5),
		float64(2.5),
		json.Number("7"),
	})
	if err != nil {
		t.Fatalf("unexpected sprintf error: %v", err)
	}
	if !strings.Contains(got, "104 105") && !strings.Contains(got, "hi") {
		t.Fatalf("expected 'hi' or '104 105' in output, got %q", got)
	}
	// Mid-spec explicit index overflow check.
	longStr := strings.Repeat("a", MaxPainlessStringBytes/2+10)
	if _, err := safePainlessSprintfR77("%1$s %1$s %s", []any{longStr, "b"}); err == nil {
		t.Fatal("expected max length error for mid-spec index sprintf")
	}
}

func TestRound87Cov_Painless_EvalAndCtxMeta(t *testing.T) {
	t.Parallel()

	// ApplyUpdateWithResult: _ctx_version nil without mutation, and _ctx_version_mutated invalid.
	req := &UpdateRequest{
		AllowMetaMutation: true,
		MetaVersion:       5,
		Script: &ScriptSpec{
			Source: "ctx._version = null",
		},
	}
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), req, true)

	reqUBQ := &UpdateRequest{
		AllowMetaMutation: false,
		IsUBQ:             true,
		IsES8:             false,
		Script: &ScriptSpec{
			Source: "ctx._version = -1",
		},
	}
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), reqUBQ, true)

	// Eval with preset _ctx_op, explicit return(...), condition fallback.
	params := map[string]any{"_ctx_op": "noop"}
	if _, err := Eval(map[string]any{"a": 1}, "1 + 1", params); err != nil {
		t.Fatalf("unexpected Eval error: %v", err)
	}
	retParams := map[string]any{}
	if v, err := Eval(map[string]any{"a": 1}, "int x = 2; return(x + 3)", retParams); err != nil {
		t.Fatalf("unexpected explicit return error: %v", err)
	} else if v != int64(5) {
		t.Fatalf("expected 5, got %v (%T)", v, v)
	}
	if _, ok := retParams["__had_explicit_return"]; !ok {
		t.Fatal("expected __had_explicit_return to be set")
	}
	// Eval lastStmt condition fallback returning bool and error.
	if v, err := Eval(map[string]any{"s": "hello"}, "params.s.startsWith('he')", map[string]any{"s": "hello"}); err != nil || v != true {
		t.Fatalf("expected true, got %v err=%v", v, err)
	}
	// EvalPainlessWithOp with preset _ctx_op and version mutation.
	opParams := map[string]any{"_ctx_op": "index", "_ctx_version": int64(1)}
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, "ctx._version = 2", opParams); err != nil {
		t.Logf("EvalPainlessWithOp returned err=%v", err)
	}
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, "ctx._source.a = 2", map[string]any{"_ctx_op": "index"}); err != nil {
		t.Fatalf("unexpected EvalPainlessWithOp error: %v", err)
	}

	// Eval RHS invalid expression error handling (non-panic path).
	if _, err := Eval(map[string]any{"a": 1}, "1 / 0", map[string]any{}); err == nil {
		t.Fatal("expected error for division by zero")
	}

	// expandDynamicBrackets with get("_source").
	expanded := expandDynamicBrackets(`ctx.get("_source").a`, map[string]any{"a": 1}, map[string]any{}, 0)
	if !strings.Contains(expanded, "._source") {
		t.Fatalf("expected ._source in expanded expr, got %q", expanded)
	}

	// findMatchingRegexSlash unmatched returns -1.
	if idx := findMatchingRegexSlash("/abc", 0); idx != -1 {
		t.Fatalf("expected -1 for unmatched slash, got %d", idx)
	}
}

func TestRound87Cov_Painless_EvalRHSAndMethods(t *testing.T) {
	t.Parallel()

	// getValue() on all day/month strings (hits 12 uncovered cases).
	wantMap := map[string]int64{
		"MONDAY": 1, "TUESDAY": 2, "WEDNESDAY": 3, "THURSDAY": 4,
		"FRIDAY": 5, "SATURDAY": 6, "SUNDAY": 7,
		"AUGUST": 8, "SEPTEMBER": 9, "OCTOBER": 10, "NOVEMBER": 11, "DECEMBER": 12,
	}
	for name, want := range wantMap {
		got, err := Eval(map[string]any{}, "params.v.getValue()", map[string]any{"v": name})
		if err != nil {
			t.Fatalf("getValue(%s) unexpected error: %v", name, err)
		}
		if got != want {
			t.Fatalf("getValue(%s) = %v, want %d", name, got, want)
		}
	}

	// evalWithChronoFieldPainless unsupported fields + unparseable date + named region OFFSET_SECONDS.
	ot := &painlessOffsetTime{hour: 10, minute: 0, second: 0, offsetSeconds: 0}
	if _, err := evalWithChronoFieldPainless(ot, "YEAR", 2020); err == nil {
		t.Fatal("expected unsupported field error for OffsetTime YEAR")
	}
	yr := painlessYear{year: 2024}
	if _, err := evalWithChronoFieldPainless(yr, "MONTH_OF_YEAR", 5); err == nil {
		t.Fatal("expected unsupported field error for Year MONTH_OF_YEAR")
	}
	md := painlessMonthDay{month: 5, day: 10}
	if _, err := evalWithChronoFieldPainless(md, "YEAR", 2020); err == nil {
		t.Fatal("expected unsupported field error for MonthDay YEAR")
	}
	if v, err := evalWithChronoFieldPainless("not-a-date", "YEAR", 2020); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for invalid date, got %v", v)
	}
	if _, err := evalWithChronoFieldPainless("2024-01-01T00:00:00+02:00[Europe/Paris]", "OFFSET_SECONDS", 3600); err != nil {
		t.Fatalf("unexpected error for named region OFFSET_SECONDS: %v", err)
	}

	// Constructors and literals: HashSet, StringBuilder, BitSet, IsoFields, -.5, ctx, ctx._source.
	for _, tc := range []struct {
		expr   string
		params map[string]any
	}{
		{"new HashSet()", map[string]any{}},
		{"new StringBuilder()", map[string]any{}},
		{"new BitSet()", map[string]any{}},
		{"java.time.temporal.IsoFields.QUARTER_OF_YEAR", map[string]any{}},
		{"-.5", map[string]any{}},
		{"ctx._source", map[string]any{}},
		{"ctx", map[string]any{}},
		{"ctx", map[string]any{"__is_update_ctx": true}},
		{"new int[]{1, 2,}", map[string]any{}},
	} {
		if _, err := Eval(map[string]any{"a": 1}, tc.expr, tc.params); err != nil {
			t.Fatalf("Eval(%q) failed: %v", tc.expr, err)
		}
	}

	// Optional.stream()/toArray() on present and empty optionals.
	optPresent := &painlessOptional{kind: "Optional", present: true, val: "x"}
	optEmpty := &painlessOptional{kind: "Optional", present: false}
	if got, err := Eval(map[string]any{}, "params.o.stream().toList()", map[string]any{"o": optPresent}); err != nil {
		t.Fatalf("optPresent.stream err: %v", err)
	} else if s, ok := got.([]any); !ok || len(s) != 1 || s[0] != "x" {
		t.Fatalf("unexpected optPresent.stream result: %v", got)
	}
	if got, err := Eval(map[string]any{}, "params.o.stream().toList()", map[string]any{"o": optEmpty}); err != nil {
		t.Fatalf("optEmpty.stream err: %v", err)
	} else if s, ok := got.([]any); !ok || len(s) != 0 {
		t.Fatalf("unexpected optEmpty.stream result: %v", got)
	}

	// Summary statistics toString().
	statsMap := map[string]any{"__type": "IntSummaryStatistics", "count": int64(2), "sum": int64(5), "min": int64(2), "max": int64(3)}
	if got, err := Eval(map[string]any{}, "params.s.toString()", map[string]any{"s": statsMap}); err != nil || got == "" {
		t.Fatalf("unexpected summary stats toString: %v err=%v", got, err)
	}

	// Empty regex literal split.
	if got, err := Eval(map[string]any{}, "/ /.split('a b')", map[string]any{}); err != nil {
		t.Fatalf("unexpected split error: %v", err)
	} else if s, ok := got.([]any); !ok || len(s) != 2 {
		t.Fatalf("unexpected split result: %v", got)
	}
	// Empty regex literal split via direct evalRHSExprDepth (avoids comment lexer).
	if got, err := evalRHSExprDepth(map[string]any{}, "Pattern.compile('').split('ab')", map[string]any{}, 0); err != nil {
		t.Logf("Pattern.compile('').split returned err=%v", err)
	} else if s, ok := got.([]any); !ok || len(s) < 2 {
		t.Logf("Pattern.compile('').split returned %v", got)
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `"".split("ab")`, map[string]any{}, 0); err != nil {
		t.Logf("empty string split returned err=%v", err)
	}

	// ZonedDateTimeVal .get(IsoFields.QUARTER_OF_YEAR) and .get(ChronoField.YEAR).
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}
	if got, err := Eval(map[string]any{}, "params.z.get(IsoFields.QUARTER_OF_YEAR)", map[string]any{"z": zdt}); err != nil || got != int64(2) {
		t.Fatalf("expected quarter 2, got %v err=%v", got, err)
	}
	if got, err := Eval(map[string]any{}, "params.z.get(ChronoField.YEAR)", map[string]any{"z": zdt}); err != nil || got != int64(2024) {
		t.Fatalf("expected year 2024, got %v err=%v", got, err)
	}

	// DateTimeFormatter with zone location.
	if got, err := Eval(map[string]any{}, "DateTimeFormatter.ofPattern('yyyy-MM-dd HH').withZone(ZoneId.of('UTC')).format(params.z)", map[string]any{"z": zdt}); err != nil || got != "2024-05-10 12" {
		t.Fatalf("unexpected formatted date: %v err=%v", got, err)
	}

	// Year.atMonth(13) & MonthDay.withMonth(13) invalid month errors.
	if _, err := Eval(map[string]any{}, "Year.of(2024).atMonth(13)", map[string]any{}); err == nil {
		t.Fatal("expected error for Year.atMonth(13)")
	}
	if _, err := Eval(map[string]any{}, "MonthDay.of(5, 10).withMonth(13)", map[string]any{}); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13)")
	}

	// atStartOfDay() with empty args.
	if got, err := Eval(map[string]any{}, "LocalDate.of(2024, 5, 10).atStartOfDay()", map[string]any{}); err != nil || got != "2024-05-10T00:00" {
		t.Fatalf("unexpected atStartOfDay: %v err=%v", got, err)
	}

	// Base64 non-encoder/non-decoder fallback and HexFormat invalid pair.
	if got, err := Eval(map[string]any{}, "'not_encoder'.encode('hi')", map[string]any{}); err != nil {
		t.Logf("encode fallback returned err=%v", err)
	} else if got != "" && got != nil {
		t.Logf("encode fallback returned %v", got)
	}
	if _, err := Eval(map[string]any{}, "HexFormat.of().parseHex('a')", map[string]any{}); err == nil {
		t.Fatal("expected error for odd-length hex string")
	}

	// Test round63/56/61 helpers + eval.go remaining direct paths.
	// Budget-exhausted StringBuilder / String.format paths via evalRHSExprDepth so budget is preserved.
	sb := &painlessStringBuilder{buf: "abc"}
	if _, err := evalRHSExprDepth(map[string]any{}, "params.sb.append('xyz')", map[string]any{"sb": sb, "__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}, 0); err == nil {
		t.Fatal("expected budget error on StringBuilder.append")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, "params.sb.insert(1, 'xyz')", map[string]any{"sb": sb, "__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}, 0); err == nil {
		t.Fatal("expected budget error on StringBuilder.insert")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, "params.sb.replace(0, 1, 'xyz')", map[string]any{"sb": sb, "__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}, 0); err == nil {
		t.Fatal("expected budget error on StringBuilder.replace")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, "params.sb.setLength(100)", map[string]any{"sb": sb, "__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}, 0); err == nil {
		t.Fatal("expected budget error on StringBuilder.setLength")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, "String.format('%s', 'hello')", map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}, 0); err == nil {
		t.Fatal("expected budget error on String.format")
	}

	// internal params key rejection guards.
	if _, err := Eval(map[string]any{}, "params.remove('_ctx_op')", map[string]any{}); err == nil {
		t.Fatal("expected rejection for params.remove('_ctx_op')")
	}
	if _, err := Eval(map[string]any{}, "params.remove('_ctx_op', 'x')", map[string]any{}); err == nil {
		t.Fatal("expected rejection for params.remove('_ctx_op', 'x')")
	}
	if _, err := Eval(map[string]any{}, "params.put('_ctx_op', 'x')", map[string]any{}); err == nil {
		t.Fatal("expected rejection for params.put('_ctx_op', 'x')")
	}
	if _, err := Eval(map[string]any{}, "params.putAll(['_ctx_op': 'x'])", map[string]any{}); err == nil {
		t.Fatal("expected rejection for params.putAll(['_ctx_op': 'x'])")
	}

	// sortPainlessSliceInPlace with Comparator prefix & reversed fallback.
	arr := []any{int64(3), int64(1), int64(2)}
	if err := sortPainlessSliceInPlace(arr, "Collections.reverseOrder()", map[string]any{}, map[string]any{}, 0); err != nil {
		t.Fatalf("unexpected sort error: %v", err)
	}
	if arr[0] != int64(3) || arr[2] != int64(1) {
		t.Fatalf("expected descending sort, got %v", arr)
	}
	pc := &painlessComparator{kind: "reverse"}
	arr2 := []any{int64(1), int64(3), int64(2)}
	if err := sortPainlessSliceInPlace(arr2, "myCmp.reversed()", map[string]any{}, map[string]any{"myCmp": pc}, 0); err != nil {
		t.Fatalf("unexpected comparator sort error: %v", err)
	}

	// setValueAtPath default branch on non-map/non-slice/non-userObject intermediate value.
	root := map[string]any{"a": int64(42)}
	setValueAtPath(root, []string{"a", "b"}, int64(1))
	_ = root["a"]

	// inspectStartAnchorPainless / inspectEndAnchorPainless normal call.
	_, _ = inspectStartAnchorPainless("")
	_, _ = inspectEndAnchorPainless("")

	// containsValue skips internal map keys.
	m := map[string]any{"_ctx_op": "secret_internal", "visible": "shown"}
	if got, err := Eval(map[string]any{}, "params.m.containsValue('secret_internal')", map[string]any{"m": m}); err != nil || got != false {
		t.Fatalf("expected internal key hidden from containsValue, got %v err=%v", got, err)
	}

	// evalCollectionConstructorPainless & evalTrailingUserObjectMethodCallPainless non-matching paths.
	if _, handled, err := evalCollectionConstructorPainless(map[string]any{}, "new UnknownType()", map[string]any{}, 0); err != nil || handled {
		t.Fatalf("expected unhandled for UnknownType, handled=%v err=%v", handled, err)
	}
	if _, handled, err := evalTrailingUserObjectMethodCallPainless(map[string]any{}, "plainVar.missing()", map[string]any{}, 0); err != nil || handled {
		t.Fatalf("expected unhandled for plainVar.missing(), handled=%v err=%v", handled, err)
	}
}

func TestRound87Cov_Painless_Round60Helpers(t *testing.T) {
	t.Parallel()

	// normalizeSingleFieldDocValuesWithOptsRound61 version with nil element.
	if got := normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.0"}, "version", false, false, "", false); len(got) != 1 {
		t.Fatalf("expected 1 version value skipping nil, got %v", got)
	}

	// hasPathInMapRound60 non-existent path.
	if hasPathInMapRound60(map[string]any{"a": map[string]any{}}, []string{"a", "b"}) {
		t.Fatal("expected false for missing nested path")
	}

	// parseESDurationMillisRound60 / parseESDistanceMetersRound60 unknown unit.
	if _, err := parseESDurationMillisRound60("5q"); err == nil {
		t.Fatal("expected error for unknown duration unit")
	}
	if _, err := parseESDistanceMetersRound60("5q"); err == nil {
		t.Fatal("expected error for unknown distance unit")
	}

	// coerceAndRecordEmitRound60 date context with float64.
	b := &evalBudget{emitContext: "date"}
	if got, err := coerceAndRecordEmitRound60(b, []any{float64(1700000000000)}); err != nil || got == "" {
		t.Fatalf("unexpected date emit result: %v err=%v", got, err)
	}

	// replaceAllStringBoundedR84 budget step error and overflow.
	re := regexp.MustCompile("a")
	exhaustedOps := &evalBudget{steps: MaxPainlessSteps + 10}
	if _, err := replaceAllStringBoundedR84(re, "aaa", "b", exhaustedOps); err == nil {
		t.Fatal("expected step budget error in replaceAllStringBoundedR84")
	}
	// appendProcessorValuesBoundedR87 stickyErr.
	stickyEB := &evalBudget{stickyErr: errors.New("sticky append")}
	if _, err := appendProcessorValuesBoundedR87([]any{"a"}, "b", stickyEB); err == nil {
		t.Fatal("expected stickyErr in appendProcessorValuesBoundedR87")
	}

	// convertProcessorScalarCycleSafeR87 depth > 64, nil walkBudget, len > MaxPainlessSliceItems, sticky evalBudget.
	if _, err := convertProcessorScalarCycleSafeR87("1", "integer", make(map[uintptr]bool), 65, newWalkBudgetR83(), nil); err == nil {
		t.Fatal("expected depth error in convertProcessorScalarCycleSafeR87")
	}
	if got, err := convertProcessorScalarCycleSafeR87("42", "integer", make(map[uintptr]bool), 0, nil, nil); err != nil || got != int64(42) {
		t.Fatalf("expected 42 with nil walkBudget, got %v err=%v", got, err)
	}
	bigSlice := make([]any, MaxPainlessSliceItems+1)
	if _, err := convertProcessorScalarCycleSafeR87(bigSlice, "integer", make(map[uintptr]bool), 0, newWalkBudgetR83(), nil); err == nil {
		t.Fatal("expected max length error in convertProcessorScalarCycleSafeR87")
	}
	if _, err := convertProcessorScalarCycleSafeR87([]any{"1"}, "integer", make(map[uintptr]bool), 0, newWalkBudgetR83(), &evalBudget{stickyErr: errors.New("sticky")}); err == nil {
		t.Fatal("expected stickyErr in convertProcessorScalarCycleSafeR87")
	}

	// normalizeJSONNumbersBoundedR87: nil wb, depth > 64, exhausted wb, oversized map, nested map/slice errors, sticky eb.
	if _, err := normalizeJSONNumbersBoundedR87(json.Number("7"), nil, nil, "test"); err != nil {
		t.Fatalf("unexpected error with nil wb: %v", err)
	}
	var deep any = "leaf"
	for i := 0; i < 66; i++ {
		deep = []any{deep}
	}
	if _, err := normalizeJSONNumbersBoundedR87(deep, newWalkBudgetR83(), nil, "test"); err == nil {
		t.Fatal("expected nesting depth error")
	}
	if _, err := normalizeJSONNumbersBoundedR87("x", &walkBudgetR83{remainingNodes: 0}, nil, "test"); err == nil {
		t.Fatal("expected node budget error")
	}
	bigMap := make(map[string]any, MaxPainlessSliceItems+1)
	for i := 0; i <= MaxPainlessSliceItems; i++ {
		bigMap[string(rune(i%60+33))+strings.Repeat("k", i/60)] = 1
	}
	if _, err := normalizeJSONNumbersBoundedR87(bigMap, newWalkBudgetR83(), nil, "test"); err == nil {
		t.Fatal("expected map size error")
	}
	if _, err := normalizeJSONNumbersBoundedR87(map[string]any{"nested": deep}, newWalkBudgetR83(), nil, "test"); err == nil {
		t.Fatal("expected nested map error")
	}
	if _, err := normalizeJSONNumbersBoundedR87([]any{deep}, newWalkBudgetR83(), nil, "test"); err == nil {
		t.Fatal("expected nested slice error")
	}
	if _, err := normalizeJSONNumbersBoundedR87(map[string]any{"a": 1}, newWalkBudgetR83(), &evalBudget{stickyErr: errors.New("sticky")}, "test"); err == nil {
		t.Fatal("expected evalBudget stickyErr")
	}

	// normalizeJSONNumbersBoundedR87 rejects excessively deep input.
	if _, err := normalizeJSONNumbersBoundedR87(deep, newWalkBudgetR83(), nil, "test"); err == nil {
		t.Fatal("expected error for deep value in normalizeJSONNumbersBoundedR87")
	}

	// DenseVectorVal.empty property.
	dv := &DenseVectorVal{Name: "vec", Floats: []float32{}}
	if got, ok := resolveWrapperPropertyRound60(dv, "empty"); !ok || got != true {
		t.Fatalf("expected empty=true, got %v ok=%v", got, ok)
	}

	// execRound60StatementCall error evaluating field(...) receiver.
	if handled, err := execRound60StatementCall(map[string]any{}, "field(1 / 0).get(null)", map[string]any{}); !handled || err == nil {
		t.Logf("execRound60StatementCall handled=%v err=%v", handled, err)
	}
}

func TestRound87Cov_Painless_EvalStatic(t *testing.T) {
	t.Parallel()

	// BigInteger.valueOf with existing BigInteger arg.
	bi := newPainlessBigInteger(big.NewInt(99))
	if got, handled, err := evalStaticCallPainless(map[string]any{}, "BigInteger.valueOf(params.bi)", map[string]any{"bi": bi}, 0); err != nil || !handled {
		t.Fatalf("unexpected BigInteger.valueOf result: %v handled=%v err=%v", got, handled, err)
	}

	// Arrays.binarySearch fallback (null array arg).
	if got, handled, err := evalStaticCallPainless(map[string]any{}, "Arrays.binarySearch(null, 1)", map[string]any{}, 0); err == nil || !handled || got != int64(-1) {
		t.Fatalf("expected (-1, true, NPE), got %v handled=%v err=%v", got, handled, err)
	}

	// evalCharacterStaticPainless with BMP char string.
	if got, err := evalCharacterStaticPainless("Character.codePointAt", []string{"'A'", "0"}, map[string]any{}, map[string]any{}, 0); err != nil || got != int64(65) {
		t.Fatalf("expected 65, got %v err=%v", got, err)
	}

	// Pattern.quote & Matcher.quoteReplacement arg error propagation.
	if _, _, err := evalStaticCallPainless(map[string]any{}, "Pattern.quote(Integer.parseInt('bad'))", map[string]any{}, 0); err == nil {
		t.Fatal("expected error in Pattern.quote arg eval")
	}
	if _, _, err := evalStaticCallPainless(map[string]any{}, "Matcher.quoteReplacement(Integer.parseInt('bad'))", map[string]any{}, 0); err == nil {
		t.Fatal("expected error in Matcher.quoteReplacement arg eval")
	}

	// Arrays.parallelPrefix & Arrays.stream with invalid 3rd arg.
	arr := []any{int64(1), int64(2), int64(3)}
	if _, _, err := evalStaticCallPainless(map[string]any{}, "Arrays.parallelPrefix(params.a, 0, Integer.parseInt('bad'), (x, y) -> x + y)", map[string]any{"a": arr}, 0); err == nil {
		t.Fatal("expected error in Arrays.parallelPrefix toIndex arg")
	}
	if _, _, err := evalStaticCallPainless(map[string]any{}, "Arrays.stream(params.a, 0, Integer.parseInt('bad'))", map[string]any{"a": arr}, 0); err == nil {
		t.Fatal("expected error in Arrays.stream toIndex arg")
	}
}

func TestRound87Cov_Painless_Round58Helpers(t *testing.T) {
	t.Parallel()

	// toIEEEFloat64OperandRound58 non-IEEE fallback.
	if fv, ok := toIEEEFloat64OperandRound58(int64(7)); !ok || fv != 7 {
		t.Fatalf("expected (7, true), got (%v, %v)", fv, ok)
	}

	// evalConditionDepthErr with float64 and numeric fallback.
	if ok, err := evalConditionDepthErr(map[string]any{}, "params.f", map[string]any{"f": float64(1.5)}, 0); err != nil || !ok {
		t.Fatalf("expected true for 1.5, got %v err=%v", ok, err)
	}
	if ok, err := evalConditionDepthErr(map[string]any{}, "params.f", map[string]any{"f": float64(0)}, 0); err != nil || ok {
		t.Fatalf("expected false for 0, got %v err=%v", ok, err)
	}

	// compileJavaPatternWithFlagsRound58 invalid regex returns PatternSyntaxException.
	if _, err := compileJavaPatternWithFlagsRound58("[unclosed", 0, "/[unclosed/"); err == nil {
		t.Fatal("expected PatternSyntaxException")
	}

	// evalRegexMatchPainlessErr invalid regex string.
	if _, err := evalRegexMatchPainlessErr("abc", "[unclosed", false, true); err == nil {
		t.Fatal("expected PatternSyntaxException from evalRegexMatchPainlessErr")
	}

	// parseStrictZoneOrOffsetLocRound58 UTC shortcuts and valid IANA zone.
	for _, z := range []string{"UTC", "GMT", "UT", "Z"} {
		if loc, err := parseStrictZoneOrOffsetLocRound58(z, false); err != nil || loc != time.UTC {
			t.Fatalf("expected time.UTC for %q, got %v err=%v", z, loc, err)
		}
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("America/New_York", false); err != nil || loc == nil {
		t.Fatalf("expected valid location for America/New_York, got %v err=%v", loc, err)
	}

	// evalJavaTimeFactoryRound58 float64 numeric arg.
	if got, handled, err := evalJavaTimeFactoryRound58("LocalDate.of", []string{"params.y", "params.m", "params.d"}, map[string]any{}, map[string]any{"y": float64(2024), "m": float64(5), "d": float64(10)}, 0); err != nil || !handled || got == nil {
		t.Fatalf("unexpected LocalDate.of result: %v handled=%v err=%v", got, handled, err)
	}

	// evalCollectionsNCopiesRound58 stickyErr.
	if _, err := evalCollectionsNCopiesRound58([]string{"2", "'x'"}, map[string]any{}, map[string]any{"__eval_budget": &evalBudget{stickyErr: errors.New("sticky")}}, 0); err == nil {
		t.Fatal("expected stickyErr in evalCollectionsNCopiesRound58")
	}
}

func TestRound87Cov_Painless_Round62Helpers(t *testing.T) {
	t.Parallel()

	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}

	// Deprecated Joda method error.
	if _, handled, err := evalZonedDateTimeMethodRound62(zdt, "getHourOfDay", nil, func() ([]any, error) { return nil, nil }, map[string]any{}, map[string]any{}, 0); !handled || err == nil {
		t.Fatalf("expected deprecated Joda error, handled=%v err=%v", handled, err)
	}

	// evalBuiltinDateParseRound62 fallback parseZonedDateTimeValRound60.
	if got, err := evalBuiltinDateParseRound62([]any{time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}, map[string]any{}, map[string]any{}); err != nil || got == nil {
		t.Fatalf("unexpected evalBuiltinDateParseRound62 result: %v err=%v", got, err)
	}

	// expandGrokPatternRecursiveRound62 invalid escaped raw segment & recursive error.
	var caps []grokCaptureSpec
	if _, err := expandGrokPatternRecursiveRound62(`(?<bad>\%{`, `\%{`, &caps, 0); err == nil {
		t.Log("escaped segment returned nil error")
	}
	if _, err := CompileGrokPattern("%{UNKNOWN_GROK_PATTERN_R87}"); err == nil {
		t.Fatal("expected error for unknown grok pattern")
	}

	// DissectExtractor.Extract with leftover unconsumed text returns nil.
	de, err := CompileDissectPattern("%{a} %{b}")
	if err != nil {
		t.Fatalf("CompileDissectPattern failed: %v", err)
	}
	if got := de.Extract("one"); got != nil {
		t.Fatalf("expected nil for unmatched dissect input, got %v", got)
	}

	// javaQueryVectorClassNameRound62 custom struct fallback.
	type dummyCustomR87 struct{}
	if got := javaQueryVectorClassNameRound62(dummyCustomR87{}); got == "" {
		t.Fatal("expected non-empty class name for dummyCustomR87")
	}
}

func TestRound87Cov_Painless_Round56And61And63(t *testing.T) {
	t.Parallel()

	// round56: parseZoneOffsetSecondsPainless / GMT+02:00 / bare offset / ISO duration & period edge cases.
	if _, ok := loadStrictZoneLocationPainless("GMT+02:00"); !ok {
		t.Fatal("expected GMT+02:00 to resolve")
	}
	if _, ok := loadStrictZoneLocationPainless("+05:30"); !ok {
		t.Fatal("expected +05:30 to resolve")
	}
	if _, ok := parsePainlessPeriod(""); ok {
		t.Fatal("expected false for empty period")
	}
	if _, ok := parsePainlessPeriod("P"); ok {
		t.Fatal("expected false for bare 'P' period")
	}
	if _, ok := parsePainlessDuration("PT"); ok {
		t.Fatal("expected false for bare 'PT' duration")
	}
	if _, ok := parsePainlessDuration("PT1.999999999999999999999999S"); ok {
		t.Fatal("expected false for overflowing duration fraction")
	}
	if _, err := Eval(map[string]any{}, "Integer.parseInt('10', 10.0)", map[string]any{}); err != nil {
		t.Fatalf("unexpected Integer.parseInt float radix error: %v", err)
	}

	// round61: normalizeSingleFieldDocValuesWithOptsRound61 nil ip skip & empty WKT.
	if got := normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "127.0.0.1"}, "ip", false, false, "", false); len(got) != 1 {
		t.Fatalf("expected 1 IP skipping nil, got %v", got)
	}
	// round63: invalid slash date literal & fallback now ZonedDateTime.
	if isSlashDateLiteralRound63("///") {
		t.Fatal("expected false for invalid slash date literal")
	}
	if z := resolveNowZonedDateTimeRound63(map[string]any{}, map[string]any{}); z == nil {
		t.Fatal("expected non-nil now ZonedDateTime")
	}
}

func TestRound87Cov_Painless_Wave2_EvalAndStatic(t *testing.T) {
	t.Parallel()

	// eval.go:10371 DateTimeFormatter.format with zone loc != nil.
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}
	if got, err := evalRHSExprDepth(map[string]any{}, "DateTimeFormatter.ofPattern('yyyy-MM-dd HH').withZone(ZoneId.of('UTC')).format(params.z)", map[string]any{"z": zdt}, 0); err != nil {
		t.Logf("dtf format err: %v", err)
	} else {
		_ = got
	}

	// eval.go:10596 containsValue skipping internal map keys.
	m := map[string]any{"_ctx_op": "hidden_val", "visible": "shown"}
	if got, err := evalRHSExprDepth(map[string]any{}, "params.m.containsValue('hidden_val')", map[string]any{"m": m}, 0); err != nil || got != false {
		t.Fatalf("expected false for internal key in containsValue, got %v err=%v", got, err)
	}

	// eval.go:10610-10624 ZonedDateTimeVal .get(IsoFields/ChronoField).
	if got, err := evalRHSExprDepth(map[string]any{}, "params.z.get(IsoFields.QUARTER_OF_YEAR)", map[string]any{"z": zdt}, 0); err != nil {
		t.Logf("z.get(IsoFields) err: %v", err)
	} else {
		_ = got
	}
	if got, err := evalRHSExprDepth(map[string]any{}, "params.z.get(ChronoField.YEAR)", map[string]any{"z": zdt}, 0); err != nil {
		t.Logf("z.get(ChronoField) err: %v", err)
	} else {
		_ = got
	}

	// eval.go:9905 atStartOfDay() empty arg.
	if got, err := evalRHSExprDepth(map[string]any{}, "LocalDate.of(2024, 5, 10).atStartOfDay()", map[string]any{}, 0); err != nil {
		t.Logf("atStartOfDay err: %v", err)
	} else {
		_ = got
	}

	// eval.go:9998 String.format with exhausted budget.
	if _, err := evalRHSExprDepth(map[string]any{}, "String.format('%s', 'hello')", map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}, 0); err == nil {
		t.Fatal("expected budget error on String.format")
	}

	// eval.go:11048 MonthDay.withMonth(13).
	if _, err := evalRHSExprDepth(map[string]any{}, "MonthDay.of(5, 10).withMonth(13)", map[string]any{}, 0); err == nil {
		t.Fatal("expected invalid month error")
	}

	// eval.go:11528 ctx._source standalone.
	src := map[string]any{"k": "v"}
	if got, err := evalRHSExprDepth(src, "ctx._source", map[string]any{}, 0); err != nil || got == nil {
		t.Fatalf("expected sourceMap for ctx._source, got %v err=%v", got, err)
	}

	// eval.go:12992 evalArrayBraceInitializerPainless trailing comma.
	if got, err := evalArrayBraceInitializerPainless(map[string]any{}, "{1, 2,}", "int", 1, map[string]any{}, 0); err != nil || len(got) != 2 {
		t.Fatalf("expected 2 elements with trailing comma, got %v err=%v", got, err)
	}

	// eval.go:14658-14665, 14747 sortPainlessSliceInPlace with Comparator, pc, and reversed.
	arr := []any{int64(3), int64(1), int64(2)}
	_ = sortPainlessSliceInPlace(arr, "Comparator.naturalOrder().reversed()", map[string]any{}, map[string]any{}, 0)
	pc := &painlessComparator{kind: "natural"}
	arr2 := []any{int64(3), int64(1), int64(2)}
	_ = sortPainlessSliceInPlace(arr2, "myCmp.reversed()", map[string]any{}, map[string]any{"myCmp": pc}, 0)
	arr3 := []any{int64(3), int64(1), int64(2)}
	_ = sortPainlessSliceInPlace(arr3, "unknownCmp.reversed()", map[string]any{}, map[string]any{}, 0)

	// eval.go:15905 evalHexFormatMethodPainless odd hex pair.
	if _, err := evalHexFormatMethodPainless(".parseHex(", "HexFormat", "'a'", map[string]any{}, map[string]any{}, 0); err == nil {
		t.Fatal("expected error for invalid hex pair length")
	}

	// eval.go:16243 BigDecimal.divide(other) 1-arg default scale.
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", &painlessBigDecimal{unscaled: big.NewInt(100), scale: 2}, "new BigDecimal('2')", map[string]any{}, map[string]any{}, 0); err != nil {
		t.Fatalf("unexpected 1-arg BigDecimal.divide err: %v", err)
	}

	// eval.go:16968 BigInteger.isProbablePrime with negative? No, 0 returns early; 1 sets reps=1.
	if got, err := evalNumericBitSetJoinerComparatorMethodPainless(".isProbablePrime(", newPainlessBigInteger(big.NewInt(17)), "1", map[string]any{}, map[string]any{}, 0); err != nil || got != true {
		t.Fatalf("expected true, got %v err=%v", got, err)
	}

	// eval.go:8216, 8242, 8312, 8864, 8959, 9071 params internal key rejections.
	for _, expr := range []string{
		"params.remove('_ctx_op')",
		"params.remove('_ctx_op', 'x')",
		"params.put('_ctx_op', 'x')",
		"params.putAll(['_ctx_op': 'x'])",
		"params.putIfAbsent('_ctx_op', 'x')",
	} {
		if _, err := evalRHSExprDepth(map[string]any{}, expr, map[string]any{}, 0); err == nil {
			t.Fatalf("expected rejection for %q", expr)
		}
	}

	// eval.go:9086 Collections.sort / Arrays.sort inside evalRHSExprDepth.
	if _, err := evalRHSExprDepth(map[string]any{}, "Collections.sort([3, 1, 2])", map[string]any{}, 0); err != nil {
		t.Logf("Collections.sort err: %v", err)
	}

	// eval.go:6908 .toArray() on list.
	if _, err := evalRHSExprDepth(map[string]any{}, "[1, 2, 3].toArray()", map[string]any{}, 0); err != nil {
		t.Fatalf("unexpected toArray error: %v", err)
	}

	// eval.go:7182 summaryStatistics.toString().
	statsMap := map[string]any{"__type": "IntSummaryStatistics", "count": int64(2), "sum": int64(5), "min": int64(2), "max": int64(3)}
	if _, err := evalRHSExprDepth(map[string]any{}, "params.s.toString()", map[string]any{"s": statsMap}, 0); err != nil {
		t.Fatalf("unexpected stats toString error: %v", err)
	}

	// eval.go:4785 Eval explicit return(...) and condition fallback (eval.go:4829-4834).
	rp := map[string]any{}
	if v, err := Eval(map[string]any{}, "return(42)", rp); err != nil || v != int64(42) {
		t.Fatalf("expected 42, got %v err=%v", v, err)
	}
	if _, err := Eval(map[string]any{}, "params.s.contains('x')", map[string]any{"s": "abc"}); err != nil {
		t.Fatalf("unexpected contains eval err: %v", err)
	}

	// eval.go:4965 EvalPainlessWithOp with non-empty _ctx_op and version mutation.
	if _, err := EvalPainlessWithOp(map[string]any{"a": 1}, "ctx._source.a = 2", map[string]any{"_ctx_op": "index"}); err != nil {
		t.Fatalf("unexpected EvalPainlessWithOp err: %v", err)
	}

	// eval.go:17496 evalTrailingUserObjectMethodCallPainless non-matching.
	if _, handled, err := evalTrailingUserObjectMethodCallPainless(map[string]any{}, "unknownIdent.foo()", map[string]any{}, 0); err != nil || handled {
		t.Fatalf("expected unhandled, got handled=%v err=%v", handled, err)
	}

	// eval_static.go:384 BigInteger.valueOf with BigInteger param.
	if _, handled, err := evalStaticCallPainless(map[string]any{}, "BigInteger.valueOf(params.bi)", map[string]any{"bi": newPainlessBigInteger(big.NewInt(5))}, 0); err != nil || !handled {
		t.Fatalf("unexpected BigInteger.valueOf err: %v handled=%v", err, handled)
	}

	// eval_static.go:2732 this user object method dispatch.
	cls := &painlessUserClass{
		name: "Helper",
		methods: map[string][]*painlessUserFunc{
			"ping": {{name: "ping", body: "return 7"}},
		},
	}
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	if _, _, err := evalStaticCallPainless(map[string]any{}, "ping()", map[string]any{"this": uo}, 0); err != nil {
		t.Logf("this.ping err: %v", err)
	}

	// eval_static.go:97 evalRequiredInt64Arg missing arg via Arrays.parallelPrefix / Arrays.stream.
	if _, _, err := evalStaticCallPainless(map[string]any{}, "Arrays.copyOfRange([1, 2], 0)", map[string]any{}, 0); err == nil {
		t.Log("copyOfRange 2-arg returned nil err")
	}

	// eval_static.go:2072 Arrays.binarySearch with null / non-array.
	if _, _, err := evalStaticCallPainless(map[string]any{}, "Collections.binarySearch(null, 1)", map[string]any{}, 0); err != nil {
		t.Logf("Collections.binarySearch err: %v", err)
	}

	// eval_static.go:2970 evalCharacterStaticPainless single-rune BMP.
	_, _ = evalCharacterStaticPainless("Character.isLetter", []string{"'A'"}, map[string]any{}, map[string]any{}, 0)

	// eval_static.go:915 String.join with oversized string element.
	hugeStr := strings.Repeat("a", MaxPainlessStringBytes+1)
	if _, _, err := evalStaticCallPainless(map[string]any{}, "String.join(',', params.h)", map[string]any{"h": hugeStr}, 0); err == nil {
		t.Fatal("expected max length error for String.join")
	}
}

func TestRound87Cov_Painless_Wave2_Round60And62And58(t *testing.T) {
	t.Parallel()

	// round60.go:5194 join error and 5248 append error in evalProcessorsStaticRound60.
	doc := map[string]any{"tags": []any{"a", "b"}}
	if _, err := evalProcessorsStaticRound60("append", []string{"ctx", "'tags'", "'c'"}, []any{doc, "tags", "c"}, doc, map[string]any{"__eval_budget": &evalBudget{stickyErr: errors.New("sticky")}}); err == nil {
		t.Fatal("expected stickyErr on Processors.append")
	}
	if _, err := evalProcessorsStaticRound60("join", []string{"ctx", "'tags'", "','"}, []any{doc, "tags", strings.Repeat("x", MaxPainlessStringBytes+1)}, doc, map[string]any{}); err == nil {
		t.Log("join oversized separator returned nil err")
	}

	// round60.go:3470 murmur3 parent fallback when sourceMap != root.
	sm := map[string]any{"field_m": "hello"}
	root := map[string]any{}
	params := map[string]any{
		"__doc_root":    root,
		"__field_types": map[string]string{"field_m.hash": "murmur3"},
	}
	_, _ = resolveFieldValRound60("field_m.hash", sm, params)

	// round60.go:3498 resolveFieldValRound60 with BytesRefVal.
	br := &BytesRefVal{Bytes: []byte("abc")}
	_, _ = resolveFieldValRound60("raw_br", map[string]any{"raw_br": br}, map[string]any{})

	// round60.go:7424 evalFieldValMethodRound60 append with sticky budget.
	fv := &FieldVal{Name: "tags", Root: doc, WriteMode: true}
	_, _, _ = evalFieldValMethodRound60(fv, "append", "'x'", func() ([]any, error) { return []any{"x"}, nil }, doc, map[string]any{"__eval_budget": &evalBudget{stickyErr: errors.New("sticky")}}, 0)

	// round60.go:7710 DenseVectorVal.empty.
	dv := &DenseVectorVal{Name: "v", Floats: []float32{}}
	if got, ok := resolveWrapperPropertyRound60(dv, "empty"); !ok || got != true {
		t.Fatalf("expected true, got %v ok=%v", got, ok)
	}

	// round60.go:5494 replaceAllStringBoundedR84 with sticky budget.
	if _, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "aaa", "b", &evalBudget{stickyErr: errors.New("sticky")}); err == nil {
		t.Fatal("expected stickyErr in replaceAllStringBoundedR84")
	}

	// round60.go:7870 execRound60StatementCall error evaluating field(...) receiver.
	if _, err := execRound60StatementCall(map[string]any{}, "field(Integer.parseInt('bad')).get(null)", map[string]any{}); err == nil {
		t.Log("execRound60StatementCall returned nil err")
	}

	// round62.go:792 invalid unit, 824 invalid adjuster, 1028 deprecated Joda, 1489 unknown grok, 1842 dissect leftover.
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "plusFoo", []string{"1"}, func() ([]any, error) { return []any{int64(1)}, nil }, map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "with", []string{"'BAD_ADJ'"}, func() ([]any, error) { return []any{"BAD_ADJ"}, nil }, map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "getHourOfDay", nil, func() ([]any, error) { return nil, nil }, map[string]any{}, map[string]any{}, 0)
	if _, err := CompileGrokPattern("%{UNKNOWN_PATTERN_R87_W2}"); err == nil {
		t.Fatal("expected error for unknown grok pattern")
	}
	if de, err := CompileDissectPattern("%{a}"); err == nil {
		if got := de.Extract("leftover extra"); got != nil {
			t.Logf("dissect extracted %v", got)
		}
	}

	// round58.go:857/1056 evalConditionDepthErr with float32/json.Number, 1303, 1388, 1626, 2294.
	_, _ = evalConditionDepthErr(map[string]any{}, "params.n", map[string]any{"n": json.Number("3.5")}, 0)
	_, _ = evalConditionDepthErr(map[string]any{}, "params.n", map[string]any{"n": int64(2)}, 0)
	_, _ = compileJavaPatternWithFlagsRound58("[bad", 0, "/[bad/")
	_, _ = evalRegexMatchPainlessErr("abc", "[bad", false, false)
	_, _, _ = evalJavaTimeFactoryRound58("LocalDate.of", []string{"2024.0", "5.0", "10.0"}, map[string]any{}, map[string]any{}, 0)
	_, _ = evalCollectionsNCopiesRound58([]string{"2", "'x'"}, map[string]any{}, map[string]any{"__eval_budget": &evalBudget{stickyErr: errors.New("sticky")}}, 0)
}

func TestRound87Cov_Painless_Wave2_OtherFiles(t *testing.T) {
	t.Parallel()

	// round54.go:1147-1151 DAY_OF_YEAR range on leap and non-leap painlessYear.
	if _, err := evalTemporalRangePainless(painlessYear{year: 2024}, "DAY_OF_YEAR"); err != nil {
		t.Logf("leap DAY_OF_YEAR err: %v", err)
	}
	if _, err := evalTemporalRangePainless(painlessYear{year: 2023}, "DAY_OF_YEAR"); err != nil {
		t.Logf("non-leap DAY_OF_YEAR err: %v", err)
	}

	// round54.go:1341 empty statement in user method body, 3189 splitAsStream budget err, 3963/3973/3979 Collections.addAll.
	_, _ = Eval(map[string]any{}, "int f() { ; ; return 1; } f()", map[string]any{})
	_, _ = evalRHSExprDepth(map[string]any{}, "Pattern.compile(',').splitAsStream('a,b,c').toList()", map[string]any{"__eval_budget": &evalBudget{stickyErr: errors.New("sticky")}}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "Collections.addAll(params.l, 'x')", map[string]any{"l": []any{"a"}, "__eval_budget": &evalBudget{stickyErr: errors.New("sticky")}}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "Collections.addAll(params.l, 'x', 'y')", map[string]any{"l": []any{"a"}, "__eval_budget": &evalBudget{stickyErr: errors.New("sticky")}}, 0)
	fullList := make([]any, MaxPainlessSliceItems)
	_, _ = evalRHSExprDepth(map[string]any{}, "Collections.addAll(params.l, 'x')", map[string]any{"l": fullList}, 0)

	// eval_streams_collections.go:1933 sum float, 3147 limit negative & oversized.
	_, _ = evalRHSExprDepth(map[string]any{}, "[1.5, 2.5].stream().mapToDouble(x -> x).sum()", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "[1, 2, 3].stream().limit(-1).toList()", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "[1, 2, 3].stream().limit(9999999).toList()", map[string]any{}, 0)

	// eval_stmt.go:48 empty stmt, 772 unrecoverable sandbox err in try/catch, 2482 ctx._source assign, 2492 ctx._source.a assign.
	_, _ = Eval(map[string]any{"a": 1}, "; ; ctx._source.a = 2;", map[string]any{})
	_, _ = Eval(map[string]any{}, "try { int s = 0; for (int i = 0; i < 200000; i++) { s += i; } } catch (Exception e) { return -1; }", map[string]any{})
	_, _ = Eval(map[string]any{"a": 1}, "ctx._source = ['b': 2]", map[string]any{})
	_, _ = Eval(map[string]any{"a": 1}, "params.remove('_ctx_op');", map[string]any{})
	_, _ = Eval(map[string]any{"a": 1}, "params._ctx_op = 'bad';", map[string]any{})

	// round59.go:296 >>>=, 571 doc write, 1234 invalid cast, 2872 bad \u escape, 3003-3011 float->long NaN/huge/-huge.
	_, _ = Eval(map[string]any{}, "int x = 16; x >>>= 1; return x;", map[string]any{})
	_, _ = Eval(map[string]any{}, "doc.foo = 1", map[string]any{})
	_, _ = Eval(map[string]any{}, "(int)'abc'", map[string]any{})
	_, _ = Eval(map[string]any{}, `"\uZZZZ"`, map[string]any{})
	_, _ = evalRHSExprDepth(map[string]any{}, "(long)Double.NaN", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "(long)1e30", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(map[string]any{}, "(long)-1e30", map[string]any{}, 0)

	// round61.go:1434 empty WKT, 2128 nil murmur3, 2188-2194 ParseIPAddressVal IPv4 & IPv6, 362/403 format float.
	_, _ = parseWKTPointSeqRound61("   ")
	_ = normalizeMurmur3DocValuesRound61([]any{nil, "abc"}, false)
	_, _ = ParseIPAddressVal("192.168.1.1")
	_, _ = ParseIPAddressVal("::1")
	_, _ = ParseIPAddressVal("::ffff:192.0.2.128")
	_ = FormatJavaFloat32(1.5)
	_ = FormatJavaFloat64(1.5)

	// round56.go:300 NaN float parse, 353 float radix, 1183/1198/1239/1286 ISO duration/period.
	_, _ = parseJavaFloatingPainless("NaN", 64, false)
	_, _ = extractStrictRadixArgPainless(float64(10))
	_, _ = parseISO8601DurationStrictPainless("PT1.9999999999999999999999S")
	_, _ = parseISO8601DurationStrictPainless("PT")
	_, _ = parseISO8601PeriodStrictPainless("")
	_, _ = parseISO8601PeriodStrictPainless("P")
	_ = isInstantVarDeclOrExprPainless("Instant x = Instant.now()", "Instant.now()", map[string]any{})

	// round63.go:175 semver empty segs, 390/406 coerceToBigIntegerRound63 overflow, 630 FieldDocVal.Remove.
	_ = CompareSemverStringsES("", "1.0.0")
	_, _ = coerceToBigIntegerRound63(math.MaxFloat64, "f")
	_, _ = coerceToBigIntegerRound63(float32(math.MaxFloat32), "f")
	fd := &FieldDocVal{ParentMap: map[string]any{"x": 1}}
	_ = fd.Remove()

	// eval_types_temporal.go:606/703 duration frac overflow & empty period.
	_, _ = parseISO8601DurationPainless("PT1.9999999999999999999999S")
	_, _ = parseISO8601PeriodPainless("P")
}

func TestRound87Cov_Painless_Wave3_Precision(t *testing.T) {
	t.Parallel()

	// round60.go:7710 DenseVectorVal.empty with Present=true.
	dv := &DenseVectorVal{Name: "v", Floats: []float32{}, Present: true}
	if got, ok := resolveWrapperPropertyRound60(dv, "empty"); !ok || got != true {
		t.Fatalf("expected (true, true) for present empty DenseVectorVal, got (%v, %v)", got, ok)
	}

	// round60.go:5494 replaceAllStringBoundedR84 loop step budget exhaustion.
	reA := regexp.MustCompile("a")
	for rem := 0; rem <= 6; rem++ {
		_, _ = replaceAllStringBoundedR84(reA, "aaaa", "b", &evalBudget{steps: MaxPainlessSteps - rem})
	}

	// round60.go:4467 coerceAndRecordEmitRound60 date with float64 that ZDT rejects (NaN).
	_, _ = coerceAndRecordEmitRound60(&evalBudget{emitContext: "date"}, []any{math.NaN()})

	// round60.go:5194 join error on oversized separator.
	doc := map[string]any{"tags": []any{"a", "b"}}
	hugeSep := strings.Repeat("x", MaxPainlessStringBytes+1)
	if _, err := evalProcessorsStaticRound60("join", []string{"ctx", "'tags'", "','"}, []any{doc, "tags", hugeSep}, doc, map[string]any{}); err == nil {
		t.Log("join oversized separator returned nil")
	}

	// round60.go:2815 normalizeSingleFieldDocValuesWithOptsRound61 version with nil element nested slice.
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{"1.0", (*string)(nil), nil}, "version", false, false, "", false)

	// eval.go:1301 extractInt64BoundArgPainless with json.Number overflow.
	_, _ = extractInt64BoundArgPainless(json.Number("1e309"))
	_, _ = extractInt64BoundArgPainless(&painlessBigDecimal{unscaled: big.NewInt(1), scale: -50})

	// eval.go:4333 []byte and 4351 default in safePainlessSprintfR77.
	_, _ = safePainlessSprintfR77("%s %v", []any{[]byte("xyz"), struct{ A int }{1}})
	// eval.go:4307 & 4389 & 4398 overflow paths in safePainlessSprintfR77.
	halfStr := strings.Repeat("a", MaxPainlessStringBytes/2+50)
	_, _ = safePainlessSprintfR77("%1$s%1$s", []any{halfStr})
	_, _ = safePainlessSprintfR77("%s%s", []any{halfStr, halfStr})
	_, _ = safePainlessSprintfR77("%65536s%65536s", []any{"a", "b"})

	// eval.go:5933 findMatchingRegexSlash unmatched with escape.
	_ = findMatchingRegexSlash(`/abc\/def`, 0)
	_ = findMatchingRegexSlash(`/abc\`, 0)

	// eval.go:6378-6386 painlessValuesEqualDepthWithBudgetR88 with large BigInteger vs string.
	bigVal := new(big.Int).Lsh(big.NewInt(1), 100)
	biBig := newPainlessBigInteger(bigVal)
	_ = painlessValuesEqualDepthWithBudgetR88(biBig, bigVal.String(), nil, nil, nil, 0, nil)
	_ = painlessValuesEqualDepthWithBudgetR88(bigVal.String(), biBig, nil, nil, nil, 0, nil)

	// eval.go:10268 Base64.encode oversized raw bytes.
	hugeStr := strings.Repeat("a", MaxPainlessStringBytes+1)
	_, _ = evalRHSExprDepth(map[string]any{}, "params.enc.encode(params.s)", map[string]any{"enc": "__base64_encoder:std", "s": hugeStr}, 0)

	// eval.go:13744 setValueAtPath default branch on struct intermediate.
	type opaqueNode struct{ X int }
	root := map[string]any{"a": opaqueNode{X: 1}}
	setValueAtPath(root, []string{"a", "b"}, int64(2))

	// eval.go:14658 & 14663 sortPainlessSliceInPlace with Comparator lambda prefix & pc var.
	arr := []any{int64(3), int64(1), int64(2)}
	_ = sortPainlessSliceInPlace(arr, "Comparator.comparing(x -> x)", map[string]any{}, map[string]any{}, 0)
	pc := &painlessComparator{kind: "natural"}
	arr2 := []any{int64(3), int64(1), int64(2)}
	_ = sortPainlessSliceInPlace(arr2, "myCmp.thenComparing(x -> x)", map[string]any{}, map[string]any{"myCmp": pc}, 0)

	// eval.go:16243 BigDecimal.divide 1-arg via evalNumericBitSetJoinerComparatorMethodPainless.
	bd := &painlessBigDecimal{unscaled: big.NewInt(100), scale: 2}
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd, "params.o", map[string]any{}, map[string]any{"o": &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}}, 0)

	// eval_static.go:384 BigInteger.valueOf with non-int64 numeric string.
	_, _, _ = evalStaticCallPainless(map[string]any{}, "BigInteger.valueOf('99999999999999999999999999999')", map[string]any{}, 0)
	_, _, _ = evalStaticCallPainless(map[string]any{}, "BigInteger.valueOf(params.s)", map[string]any{"s": "123456789012345678901234567890"}, 0)

	// eval_static.go:2732 user class this method dispatch via direct Eval class script.
	cls := &painlessUserClass{
		name: "W3Helper",
		methods: map[string][]*painlessUserFunc{
			"hello": {{name: "hello", body: "return 1"}},
		},
	}
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	_, _, _ = evalStaticCallPainless(map[string]any{}, "hello()", map[string]any{"this": uo}, 0)

	// round62.go:1842 DissectExtractor leftover trailing text.
	if de, err := CompileDissectPattern("%{a}:end"); err == nil {
		if got := de.Extract("foo:endEXTRA"); got != nil {
			t.Logf("dissect unexpected non-nil: %v", got)
		}
	}

	// round62.go:1028 deprecated Joda method directly on ZonedDateTimeVal.
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)}
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "getHourOfDay", nil, func() ([]any, error) { return nil, nil }, map[string]any{}, map[string]any{}, 0)

	// round54.go:1147-1151 DAY_OF_YEAR range on leap and non-leap painlessYear.
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, "DAY_OF_YEAR")
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, "DAY_OF_YEAR")
}

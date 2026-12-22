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
)

func TestRound88CovPainless_EvalBudgetsAndArithmetic(t *testing.T) {
	t.Parallel()

	t.Run("StringJoiner_toString_max_and_budget", func(t *testing.T) {
		t.Parallel()
		oversizeSJ := &painlessStringJoiner{
			parts:      []string{"a"},
			partsBytes: int64(MaxPainlessStringBytes) + 1,
			hasValue:   true,
		}
		if _, err := evalRHSExprDepth(nil, "params.sj.toString()", map[string]any{"sj": oversizeSJ}, 0); err == nil {
			t.Fatal("expected StringJoiner.toString() oversize error")
		}

		normalSJ := &painlessStringJoiner{
			parts:      []string{"hello"},
			partsBytes: 5,
			hasValue:   true,
		}
		exhausted := map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}
		if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".toString(", normalSJ, "", nil, exhausted, 0); err == nil {
			t.Fatal("expected StringJoiner.toString() budget error")
		}
	})

	t.Run("StringJoiner_merge_budget", func(t *testing.T) {
		t.Parallel()
		sj1 := &painlessStringJoiner{delim: ",", parts: []string{"a"}, partsBytes: 1, hasValue: true}
		sj2 := &painlessStringJoiner{delim: ",", parts: []string{"hello"}, partsBytes: 5, hasValue: true}
		params := map[string]any{
			"sj":            sj1,
			"other":         sj2,
			"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
		}
		if _, err := evalRHSExprDepth(nil, "params.sj.merge(params.other)", params, 0); err == nil {
			t.Fatal("expected StringJoiner.merge budget error")
		}
	})

	t.Run("Matcher_replaceAll_lambda_and_oversize", func(t *testing.T) {
		t.Parallel()
		re := regexp.MustCompile("a")
		pat := &painlessPattern{raw: "a", re: re}
		pmLambda := &painlessMatcher{re: re, pat: pat, input: "ab"}
		lambdaParams := map[string]any{
			"m":             pmLambda,
			"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements},
		}
		if _, err := evalRHSExprDepth(nil, "params.m.replaceAll(r -> 'X')", lambdaParams, 0); err == nil {
			t.Fatal("expected Matcher.replaceAll lambda budget error")
		}

		pmRegion := &painlessMatcher{
			re:          re,
			pat:         pat,
			input:       strings.Repeat("z", 10) + "a",
			hasRegion:   true,
			regionStart: 10,
			regionEnd:   11,
		}
		regParams := map[string]any{
			"m":    pmRegion,
			"repl": strings.Repeat("b", MaxPainlessStringBytes),
		}
		if _, err := evalRHSExprDepth(nil, "params.m.replaceAll(params.repl)", regParams, 0); err == nil {
			t.Fatal("expected Matcher.replaceAll oversize error")
		}
	})

	t.Run("applyArithmeticWithBudgetR83_and_applyArithmetic", func(t *testing.T) {
		t.Parallel()
		exhausted := func() map[string]any {
			return map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}
		}

		// List concat budget error (eval.go:13358-13360)
		if _, err := applyArithmeticWithBudgetR83([]any{1}, []any{2}, true, nil, exhausted(), 0); err == nil {
			t.Fatal("expected list concat budget error")
		}

		// Map concat item limit error (eval.go:13371-13376) and applyArithmetic internal/cap branches (eval.go:13478-13491)
		bigMap := make(map[string]any, MaxPainlessSliceItems+4)
		bigMap["__internal_a"] = true
		buf := make([]byte, 8)
		for i := 0; i <= MaxPainlessSliceItems; i++ {
			buf[0] = 'k'
			buf[1] = byte('a' + (i % 26))
			buf[2] = byte('a' + ((i / 26) % 26))
			buf[3] = byte('a' + ((i / 676) % 26))
			buf[4] = byte('a' + ((i / 17576) % 26))
			bigMap[string(buf[:5])] = i
		}
		if _, err := applyArithmeticWithBudgetR83(bigMap, map[string]any{}, true, nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected map concat max items error")
		}
		bMap := map[string]any{"__internal_b": true, "znew": 1}
		merged := applyArithmetic(bigMap, bMap, true)
		if m, ok := merged.(map[string]any); !ok || len(m) != MaxPainlessSliceItems {
			t.Fatalf("expected capped map len %d, got %T (%v)", MaxPainlessSliceItems, merged, len(m))
		}

		// Map concat budget error (eval.go:13391-13393)
		if _, err := applyArithmeticWithBudgetR83(map[string]any{"a": 1}, map[string]any{"b": 2}, true, nil, exhausted(), 0); err == nil {
			t.Fatal("expected map concat budget error")
		}

		// String concat len(as) >= MaxPainlessStringBytes budget error (eval.go:13405-13407)
		bigStr := strings.Repeat("a", MaxPainlessStringBytes)
		if _, err := applyArithmeticWithBudgetR83(bigStr, "b", true, nil, exhausted(), 0); err == nil {
			t.Fatal("expected string concat oversize budget error")
		}

		// Non-string fallback concat len(as) >= MaxPainlessStringBytes budget error (eval.go:13433-13435)
		bigSJ := &painlessStringJoiner{parts: []string{bigStr}, partsBytes: int64(MaxPainlessStringBytes), hasValue: true}
		if _, err := applyArithmeticWithBudgetR83(bigSJ, true, true, nil, exhausted(), 0); err == nil {
			t.Fatal("expected non-string fallback oversize concat budget error")
		}

		// Non-string fallback concat normal len budget error (eval.go:13445-13447)
		if _, err := applyArithmeticWithBudgetR83(true, false, true, nil, exhausted(), 0); err == nil {
			t.Fatal("expected non-string fallback concat budget error")
		}
	})
}

func TestRound88CovPainless_StaticStreamsTemporal(t *testing.T) {
	t.Parallel()

	t.Run("String_join_single_nonlist_budget", func(t *testing.T) {
		t.Parallel()
		params := map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}
		if _, err := evalRHSExprDepth(nil, "String.join(',', 'hello')", params, 0); err == nil {
			t.Fatal("expected String.join budget error")
		}
	})

	t.Run("Collectors_joining_errors", func(t *testing.T) {
		t.Parallel()
		items := []any{"a", "b"}
		cases := []string{
			"Collectors.joining(Integer.parseInt('bad'))",
			"Collectors.joining(',', Integer.parseInt('bad'), ']')",
			"Collectors.joining(',', '[', Integer.parseInt('bad'))",
			"Collectors.joining(',', '[', null)",
		}
		for _, expr := range cases {
			if _, err := evalStreamCollectorPainless(expr, items, nil, map[string]any{}, 0); err == nil {
				t.Fatalf("expected error for %s", expr)
			}
		}
	})

	t.Run("Collectors_flatMapping_typed_slice_caps", func(t *testing.T) {
		t.Parallel()
		items := []any{1, 2}
		ss := make([]string, MaxPainlessSliceItems+1)
		is := make([]int64, MaxPainlessSliceItems+1)
		fs := make([]float64, MaxPainlessSliceItems+1)
		params := map[string]any{"ss": ss, "is": is, "fs": fs}
		for _, field := range []string{"ss", "is", "fs"} {
			expr := "Collectors.flatMapping(x -> params." + field + ", Collectors.toList())"
			res, err := evalStreamCollectorPainless(expr, items, nil, params, 0)
			if err != nil {
				t.Fatalf("flatMapping %s failed: %v", field, err)
			}
			got, ok := res.([]any)
			if !ok || len(got) != MaxPainlessSliceItems {
				t.Fatalf("flatMapping %s expected capped len %d, got %T (%d)", field, MaxPainlessSliceItems, res, len(got))
			}
		}
	})

	t.Run("translateJavaDateTimePatternToGo_D", func(t *testing.T) {
		t.Parallel()
		if got := translateJavaDateTimePatternToGo("D"); got != painlessDayOfYear1TokenR89 {
			t.Fatalf("expected %q for D, got %q", painlessDayOfYear1TokenR89, got)
		}
	})
}

func TestRound88CovPainless_Round57OptionalEquality(t *testing.T) {
	t.Parallel()

	alwaysFalse := func(x, y any, seen map[cyclePairKeyRound60]bool, d int, budget *walkBudgetR83) bool {
		return false
	}

	// nil *painlessOptional (round57.go:1496-1498)
	if eq, handled := optionalsEqualCycleSafeR88((*painlessOptional)(nil), nil, nil, 0, nil, alwaysFalse); !handled || !eq {
		t.Fatalf("expected nil==nil handled=true, eq=true; got %v, %v", eq, handled)
	}
	if eq, handled := optionalsEqualCycleSafeR88((*painlessOptional)(nil), "x", nil, 0, nil, alwaysFalse); !handled || eq {
		t.Fatalf("expected nil!='x' handled=true, eq=false; got %v, %v", eq, handled)
	}

	// empty optional vs painlessEmptyOptional sentinel (round57.go:1500-1502)
	emptyOpt := newPainlessOptional("Optional", false, nil)
	if eq, handled := optionalsEqualCycleSafeR88(emptyOpt, painlessEmptyOptional, nil, 0, nil, alwaysFalse); !handled || !eq {
		t.Fatalf("expected emptyOpt==painlessEmptyOptional; got %v, %v", eq, handled)
	}
	if eq, handled := optionalsEqualCycleSafeR88(emptyOpt, "x", nil, 0, nil, alwaysFalse); !handled || eq {
		t.Fatalf("expected emptyOpt!='x'; got %v, %v", eq, handled)
	}

	o1 := newPainlessOptional("Optional", true, "v1")
	o2 := newPainlessOptional("Optional", true, "v2")

	// depth > 64 (round57.go:1511-1513)
	if eq, handled := optionalsEqualCycleSafeR88(o1, o2, nil, 65, nil, alwaysFalse); !handled || eq {
		t.Fatalf("expected depth>64 false for distinct optionals; got %v, %v", eq, handled)
	}

	// exhausted walkBudget (round57.go:1517-1519)
	if eq, handled := optionalsEqualCycleSafeR88(o1, o2, nil, 0, &walkBudgetR83{remainingNodes: 0}, alwaysFalse); !handled || eq {
		t.Fatalf("expected exhausted budget false; got %v, %v", eq, handled)
	}

	// same pointer ka == kb (round57.go:1523-1525)
	if eq, handled := optionalsEqualCycleSafeR88(o1, o1, nil, 0, nil, alwaysFalse); !handled || !eq {
		t.Fatalf("expected same pointer true; got %v, %v", eq, handled)
	}

	// already in seen map (round57.go:1530-1532)
	ka, _ := containerNodeKeyRound60(o1)
	kb, _ := containerNodeKeyRound60(o2)
	seen := map[cyclePairKeyRound60]bool{{a: ka, b: kb}: true}
	if eq, handled := optionalsEqualCycleSafeR88(o1, o2, seen, 0, nil, alwaysFalse); !handled || !eq {
		t.Fatalf("expected seen cycle pair true; got %v, %v", eq, handled)
	}
}

func TestRound88CovPainless_Round58Float32Math(t *testing.T) {
	t.Parallel()

	t.Run("asFloat32MathArgR88", func(t *testing.T) {
		t.Parallel()
		if v, ok := asFloat32MathArgR88("x", float32(1.5)); !ok || v != 1.5 {
			t.Fatalf("expected float32(1.5), true; got %v, %v", v, ok)
		}
		if v, ok := asFloat32MathArgR88("((1.5f))", float64(1.5)); !ok || v != 1.5 {
			t.Fatalf("expected unwrapped ((1.5f)) -> 1.5, true; got %v, %v", v, ok)
		}
		if _, ok := asFloat32MathArgR88("(1.0f)+(2.0f)", float64(3.0)); ok {
			t.Fatal("expected non-wrapped parens expression to return false")
		}
		if _, ok := asFloat32MathArgR88("((1.0f)", float64(1.0)); ok {
			t.Fatal("expected unbalanced parens expression to return false")
		}
		if v, ok := asFloat32MathArgR88("(float)2.5", float64(2.5)); !ok || v != 2.5 {
			t.Fatalf("expected (float)2.5 -> 2.5, true; got %v, %v", v, ok)
		}
		if v, ok := asFloat32MathArgR88("(Float)3.5", float64(3.5)); !ok || v != 3.5 {
			t.Fatalf("expected (Float)3.5 -> 3.5, true; got %v, %v", v, ok)
		}
	})

	t.Run("Math_unary_binary_float32", func(t *testing.T) {
		t.Parallel()
		call := func(fn string, args []string, params map[string]any) any {
			t.Helper()
			res, handled, err := evalMathStaticCallRound58(fn, args, nil, params, 0)
			if !handled || err != nil {
				t.Fatalf("%s(%v) failed: handled=%v err=%v", fn, args, handled, err)
			}
			return res
		}

		// Math.ulp (round58.go:718-730)
		if r := call("Math.ulp", []string{"params.x"}, map[string]any{"x": float32(math.NaN())}); !math.IsNaN(float64(r.(float32))) {
			t.Fatalf("expected NaN float32, got %v", r)
		}
		if r := call("Math.ulp", []string{"params.x"}, map[string]any{"x": float32(math.Inf(1))}); !math.IsInf(float64(r.(float32)), 1) {
			t.Fatalf("expected +Inf float32, got %v", r)
		}
		if r := call("Math.ulp", []string{"params.x"}, map[string]any{"x": float32(math.MaxFloat32)}); r.(float32) != float32(math.Pow(2, 104)) {
			t.Fatalf("expected 2^104 float32, got %v", r)
		}
		if r := call("Math.ulp", []string{"params.x"}, map[string]any{"x": float32(0)}); r.(float32) != float32(math.SmallestNonzeroFloat32) {
			t.Fatalf("expected SmallestNonzeroFloat32, got %v", r)
		}

		// Math.signum (round58.go:737-742)
		if r := call("Math.signum", []string{"params.x"}, map[string]any{"x": float32(0)}); r.(float32) != 0 {
			t.Fatalf("expected 0, got %v", r)
		}
		if r := call("Math.signum", []string{"params.x"}, map[string]any{"x": float32(2.5)}); r.(float32) != 1 {
			t.Fatalf("expected 1, got %v", r)
		}
		if r := call("Math.signum", []string{"params.x"}, map[string]any{"x": float32(-2.5)}); r.(float32) != -1 {
			t.Fatalf("expected -1, got %v", r)
		}

		// Math.nextAfter (round58.go:760-769)
		if r := call("Math.nextAfter", []string{"params.x", "params.y"}, map[string]any{"x": float32(1), "y": math.NaN()}); !math.IsNaN(float64(r.(float32))) {
			t.Fatalf("expected NaN, got %v", r)
		}
		if r := call("Math.nextAfter", []string{"params.x", "params.y"}, map[string]any{"x": float32(1), "y": float64(1)}); r.(float32) != 1 {
			t.Fatalf("expected 1, got %v", r)
		}
		if r := call("Math.nextAfter", []string{"params.x", "params.y"}, map[string]any{"x": float32(1), "y": float64(0)}); r.(float32) >= 1 {
			t.Fatalf("expected < 1, got %v", r)
		}

		// Math.scalb (round58.go:775-783)
		if r := call("Math.scalb", []string{"params.x", "params.y"}, map[string]any{"x": float32(1), "y": math.NaN()}); r.(float32) != 1 {
			t.Fatalf("expected 1, got %v", r)
		}
		if r := call("Math.scalb", []string{"params.x", "params.y"}, map[string]any{"x": float32(1), "y": float64(500)}); !math.IsInf(float64(r.(float32)), 1) {
			t.Fatalf("expected +Inf, got %v", r)
		}
		if r := call("Math.scalb", []string{"params.x", "params.y"}, map[string]any{"x": float32(1), "y": float64(-500)}); r.(float32) != 0 {
			t.Fatalf("expected 0, got %v", r)
		}
	})
}

func TestRound88CovPainless_Round60OptionalEmitAndJoin(t *testing.T) {
	t.Parallel()

	t.Run("optional_cycle_and_hash", func(t *testing.T) {
		t.Parallel()
		// round60.go:79-81
		if _, ok := containerNodeKeyRound60((*painlessOptional)(nil)); ok {
			t.Fatal("expected ok=false for nil *painlessOptional")
		}
		// round60.go:822-824
		if h := computeJavaHashCodeCycleSafeRound60((*painlessOptional)(nil), nil, 0, newWalkBudgetR83()); h != 0 {
			t.Fatalf("expected 0, got %d", h)
		}
		if h := computeJavaHashCodeCycleSafeRound60(newPainlessOptional("Optional", false, nil), nil, 0, newWalkBudgetR83()); h != 0 {
			t.Fatalf("expected 0, got %d", h)
		}
		// round60.go:830-832
		if h := computeJavaHashCodeCycleSafeRound60(newPainlessOptional("Optional", true, "abc"), nil, 0, newWalkBudgetR83()); h == 0 {
			t.Fatal("expected non-zero hash for Optional.of('abc')")
		}
	})

	t.Run("emit_budget_errors_all_contexts", func(t *testing.T) {
		t.Parallel()
		// round60.go:4407-4409
		if err := appendEmittedValBoundedR88(nil, "x"); err != nil {
			t.Fatalf("expected nil error for nil budget, got %v", err)
		}
		// round60.go:4421-4423
		if err := appendEmittedValBoundedR88(&evalBudget{pinnedElements: MaxPinnedElements}, int64(42)); err == nil {
			t.Fatal("expected budget error for non-string emit")
		}

		ipVal, err := ParseIPAddressVal("127.0.0.1")
		if err != nil {
			t.Fatalf("ParseIPAddressVal failed: %v", err)
		}
		pointMap := map[string]any{"type": "Point", "coordinates": []any{1.0, 2.0}}

		cases := []struct {
			name string
			ctx  string
			args []any
		}{
			{"geo_point_2arg", "geo_point", []any{10.0, 20.0}},
			{"default_2arg", "", []any{10.0, 20.0}},
			{"boolean", "boolean", []any{true}},
			{"long", "long", []any{int64(7)}},
			{"double", "double", []any{1.5}},
			{"date", "date", []any{int64(1000)}},
			{"ip_val", "ip", []any{ipVal}},
			{"ip_str", "ip", []any{"127.0.0.1"}},
			{"geo_point_1arg", "geo_point", []any{"10.0,20.0"}},
			{"geo_shape_slice", "geo_shape", []any{[]any{pointMap}}},
			{"geo_shape_single", "geo_shape", []any{pointMap}},
			{"default_1arg", "other", []any{int64(1)}},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				b := &evalBudget{emitContext: tc.ctx, pinnedElements: MaxPinnedElements}
				if _, err := coerceAndRecordEmitRound60(b, tc.args); err == nil {
					t.Fatalf("expected budget error for ctx=%q args=%v", tc.ctx, tc.args)
				}
			})
		}
	})

	t.Run("joinProcessorSliceBudgetedR88_scalar_budget", func(t *testing.T) {
		t.Parallel()
		b := &evalBudget{pinnedElements: MaxPinnedElements}
		if _, err := joinProcessorSliceBudgetedR88("hello", ",", b); err == nil {
			t.Fatal("expected budget error for scalar joinProcessorSliceBudgetedR88")
		}
	})
}

func TestRound88CovPainless_EvalBonusBlocks(t *testing.T) {
	t.Parallel()

	t.Run("safePainlessSprintfR77_edges", func(t *testing.T) {
		t.Parallel()
		// eval.go:4311-4313 (%v overflow)
		if _, err := safePainlessSprintfR77(strings.Repeat("x", MaxPainlessStringBytes)+"%v", []any{"y"}); err == nil {
			t.Fatal("expected formatted string max length error for percent-v")
		}
		// eval.go:4337-4338 ([]byte case)
		if got, err := safePainlessSprintfR77("%s", []any{[]byte("hi")}); err != nil || got != "[104 105]" {
			t.Fatalf("expected '[104 105]', got %q (%v)", got, err)
		}
		// eval.go:4355-4356 (default case)
		if got, err := safePainlessSprintfR77("%s", []any{struct{ A int }{1}}); err != nil || got == "" {
			t.Fatalf("expected formatted struct, got %q (%v)", got, err)
		}
		// eval.go:4393-4395 / 4402-4404 (mid-spec positional overflow)
		half := strings.Repeat("a", MaxPainlessStringBytes/2+1)
		if _, err := safePainlessSprintfR77("%[1]s%[1]s", []any{half}); err == nil {
			t.Fatal("expected formatted string max length error for repeated positional arg")
		}
	})

	t.Run("BitSet_stream_and_formatString_edges", func(t *testing.T) {
		t.Parallel()
		// eval.go:3469-3471 (stickyErr on recordAllocatedElementsRound61)
		bs := &painlessBitSet{words: []uint64{1}}
		if _, err := bs.streamSliceBudgeted(&evalBudget{stickyErr: errors.New("boom")}); err == nil {
			t.Fatal("expected stickyErr from streamSliceBudgeted")
		}
		// eval.go:3538-3540 (formatStringBounded overflow leaving < len(", ...}") bytes)
		// Construct a large bitset with sequential bits so formatted string exceeds MaxPainlessStringBytes.
		bigBS := &painlessBitSet{}
		// Each 6-digit number + ", " is 8 bytes; 130_000 bits starting at 100_000 is ~1.04MB.
		const startBit = 100_000
		const numBits = 130_000
		bigBS.words = make([]uint64, (startBit+numBits)/64+1)
		for i := 0; i < numBits; i++ {
			b := startBit + i
			bigBS.words[b/64] |= uint64(1) << uint(b%64)
		}
		if s, err := bigBS.formatStringBounded(nil, false); err != nil || !strings.HasSuffix(s, "}") {
			t.Fatalf("expected truncated bitset string ending with }, got len=%d err=%v", len(s), err)
		}
	})

	t.Run("BigDecimal_divideAndRemainder_and_MathContext", func(t *testing.T) {
		t.Parallel()
		// eval.go:2117-2122 (prefScale out of bounds)
		bd1 := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}
		bd2 := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}
		if _, _, err := bd1.divideAndRemainder(bd2); err == nil {
			t.Fatal("expected scale bounds error for divideAndRemainder")
		}
		// eval.go:2117-2128 (quotient stays within bounds here or returns error for extreme scale)
		bdBig := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), 50000), scale: maxBigDecimalScale}
		bdOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 1}
		if _, _, err := bdBig.divideAndRemainder(bdOne); err != nil {
			t.Fatalf("unexpected error for divideAndRemainder: %v", err)
		}
		// eval.go:2226-2231 (applyMathContextPainless scale underflow)
		bdMin := &painlessBigDecimal{unscaled: big.NewInt(100000), scale: -maxBigDecimalScale}
		_, _ = applyMathContextPainless(bdMin, painlessMathContext{precision: 2, roundingMode: "HALF_UP"})
		// eval.go:16306-16308 (.divide(badBD))
		badBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 10}
		if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bdOne, "params.bad", nil, map[string]any{"bad": badBD}, 0); err == nil {
			t.Fatal("expected bounds error for BigDecimal.divide(badBD)")
		}
	})

	t.Run("array_sort_path_anchor_and_update_helpers", func(t *testing.T) {
		t.Parallel()
		// eval.go:13051-13053 (trailing comma in array initializer)
		gotArr, err := evalArrayBraceInitializerPainless(nil, "{1, 2, }", "int", 1, map[string]any{}, 0)
		if err != nil || len(gotArr) != 2 {
			t.Fatalf("expected 2 elements from trailing-comma array init, got %v (%v)", gotArr, err)
		}
		// eval.go:13126-13128 (error in array brace initializer)
		if _, handled, err := evalNewArrayConstructorPainless(nil, "int", "[]{Integer.parseInt('bad')}", map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected handled error from evalNewArrayConstructorPainless, got handled=%v err=%v", handled, err)
		}
		// eval.go:13863-13864 (setValueAtPath default non-container node)
		setValueAtPath(map[string]any{"a": "scalar"}, []string{"a", "b", "c"}, 1)
		// eval.go:14777-14779 (Comparator.* with top-level lambda marker)
		arr := []any{int64(2), int64(1)}
		_ = sortPainlessSliceInPlace(arr, "Comparator.comparing(x) -> x", nil, map[string]any{}, 0)
		// eval.go:14782-14784 (params cmp var holding *painlessComparator with top-level ->)
		pc := &painlessComparator{kind: "natural"}
		_ = sortPainlessSliceInPlace(arr, "cmp.x -> x", nil, map[string]any{"cmp": pc}, 0)
		// eval.go:15539-15541 & 15607-15609 (empty regex anchor inspection)
		if a, _ := inspectStartAnchorPainless(""); a != 0 {
			t.Fatalf("expected 0 start anchor for empty regex, got %v", a)
		}
		if a, _ := inspectEndAnchorPainless(""); a != 0 {
			t.Fatalf("expected 0 end anchor for empty regex, got %v", a)
		}
		// eval.go:831-833 (named region zoned OFFSET_SECONDS)
		if _, err := evalWithChronoFieldPainless("2024-01-01T00:00:00Z[America/New_York]", "OFFSET_SECONDS", 0); err != nil {
			t.Fatalf("unexpected error for zoned OFFSET_SECONDS: %v", err)
		}
		// eval.go:3936-3941 (ApplyUpdateWithResult _ctx_version_mutated check)
		_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
			AllowMetaMutation: false,
			MetaVersion:       1,
			IsES8:             true,
			IsUBQ:             true,
			Script:            &ScriptSpec{Source: "ctx._version = -5"},
		}, true)
		// eval.go:16028-16030 (hex format odd length pair)
		_, _ = evalHexFormatMethodPainless(".parseHex(", "abc", "'abc'", nil, map[string]any{}, 0)
		// eval.go:4730-4732 (Eval with ctx._op set)
		_, _ = Eval(map[string]any{"a": 1}, "ctx.op = 'noop'", nil)
		// eval.go:17623 (non-propagatable receiver error)
		_, _, _ = evalTrailingUserObjectMethodCallPainless(nil, "params.missing.foo()", map[string]any{}, 0)
	})
}

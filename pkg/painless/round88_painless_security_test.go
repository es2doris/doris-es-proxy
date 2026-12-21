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
	"strings"
	"testing"
)

func TestRound88Security_CyclicOptionalHashEqualsAndString(t *testing.T) {
	t.Parallel()

	t.Run("hashCode", func(t *testing.T) {
		t.Parallel()
		m := map[string]any{}
		opt := newPainlessOptional("Optional", true, m)
		m["x"] = opt
		_ = opt.hashCode()
		_ = computeJavaHashCodeCycleSafeRound60(opt, nil, 0, newWalkBudgetR83())
	})

	t.Run("equals_and_eval", func(t *testing.T) {
		t.Parallel()
		m1 := map[string]any{}
		m2 := map[string]any{}
		o1 := newPainlessOptional("Optional", true, m1)
		o2 := newPainlessOptional("Optional", true, m2)
		m1["x"] = o1
		m2["x"] = o2
		if !painlessJavaObjectEquals(m1, m2) {
			t.Fatal("expected cyclic Optional maps to compare equal under painlessJavaObjectEquals")
		}
		if !painlessValuesEqual(m1, m2) {
			t.Fatal("expected cyclic Optional maps to compare equal under painlessValuesEqual")
		}
		if !valuesEqualRound58(m1, m2) {
			t.Fatal("expected cyclic Optional maps to compare equal under valuesEqualRound58")
		}
		res, err := Eval(map[string]any{}, `def m = [:]; def o = Optional.of(m); m.x = o; return o.hashCode();`, map[string]any{})
		if err != nil {
			t.Fatalf("cyclic Optional.hashCode() failed: %v", err)
		}
		if _, ok := res.(int64); !ok {
			t.Fatalf("expected int64 hashCode, got %T", res)
		}
		eqRes, err := Eval(map[string]any{}, `def m1 = [:]; def m2 = [:]; m1.x = Optional.of(m1); m2.x = Optional.of(m2); return m1.equals(m2) && (m1 == m2);`, map[string]any{})
		if err != nil {
			t.Fatalf("cyclic Optional equality failed: %v", err)
		}
		if eqRes != true {
			t.Fatalf("expected true, got %v", eqRes)
		}
	})

	t.Run("String_safe", func(t *testing.T) {
		t.Parallel()
		m := map[string]any{}
		opt := newPainlessOptional("Optional", true, m)
		m["self"] = opt
		s := opt.String()
		if !strings.Contains(s, "Optional[") {
			t.Fatalf("expected Optional[...] string, got %q", s)
		}
	})
}

func TestRound88Security_BigDecimalValueOfCyclicNoCrash(t *testing.T) {
	t.Parallel()
	_, err := Eval(map[string]any{}, `def m = [:]; m.a = m; return BigDecimal.valueOf(m);`, map[string]any{})
	if err == nil {
		t.Fatal("expected NumberFormatException for cyclic map in BigDecimal.valueOf")
	}
	if !strings.Contains(err.Error(), "NumberFormatException") {
		t.Fatalf("expected NumberFormatException, got %v", err)
	}
}

func TestRound88Security_StripInternalUserParamsAndDisallowCreateOp(t *testing.T) {
	t.Parallel()

	if got := StripInternalUserParams(nil); got != nil {
		t.Fatalf("expected nil for nil input, got %#v", got)
	}
	cleaned := StripInternalUserParams(map[string]any{
		"ok":                          "v",
		"__disallow_update_create_op": true,
		"__upsert_insert_mode":        true,
		"_ctx_routing":                "evil",
		"_source":                     map[string]any{"x": 1},
		"__had_explicit_return":       true,
	})
	if len(cleaned) != 1 || cleaned["ok"] != "v" {
		t.Fatalf("unexpected cleaned params: %#v", cleaned)
	}

	// User-supplied __disallow_update_create_op in Script.Params must be stripped.
	_, opRes, err := ApplyUpdateWithResult(json.RawMessage(`{"x":1}`), &UpdateRequest{
		MetaID: "1",
		Script: &ScriptSpec{
			Source: "ctx.op = 'create';",
			Params: map[string]any{"__disallow_update_create_op": true},
		},
	}, true)
	if err != nil {
		t.Fatalf("expected user-supplied __disallow_update_create_op to be stripped, got err=%v", err)
	}
	if opRes != "created" {
		t.Fatalf("expected opRes=created when DisallowUpdateCreateOp is false, got %q", opRes)
	}

	// Struct field DisallowUpdateCreateOp must reject create op on existing doc.
	_, _, err = ApplyUpdateWithResult(json.RawMessage(`{"x":1}`), &UpdateRequest{
		MetaID:                 "1",
		DisallowUpdateCreateOp: true,
		Script: &ScriptSpec{
			Source: "ctx.op = 'create';",
		},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "Operation [create] is not supported") {
		t.Fatalf("expected create op rejection with DisallowUpdateCreateOp=true, got %v", err)
	}
}

func TestRound88Security_CumulativeAllocationBudget(t *testing.T) {
	t.Parallel()

	t.Run("String_repeat", func(t *testing.T) {
		t.Parallel()
		_, err := Eval(map[string]any{}, `
			String base = "x".repeat(50000);
			int i = 0;
			while (i < 600) {
				String s = base.repeat(1);
				i++;
			}
			return i;
		`, map[string]any{})
		if err == nil {
			t.Fatal("expected evalBudget error from cumulative String.repeat allocations")
		}
	})

	t.Run("String_concat_loop", func(t *testing.T) {
		t.Parallel()
		_, err := Eval(map[string]any{}, `
			String base = "a".repeat(200000);
			def out = [];
			for (int i = 0; i < 200; i++) {
				out.add(base + "b");
			}
			return out.size();
		`, map[string]any{})
		if err == nil {
			t.Fatal("expected evalBudget error from cumulative string concat")
		}
	})

	t.Run("String_encodeBase64_and_decodeBase64", func(t *testing.T) {
		t.Parallel()
		full := func() map[string]any {
			return map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}
		}
		if _, err := evalRHSExprDepth(map[string]any{}, `"abcd".encodeBase64()`, full(), 0); err == nil {
			t.Fatal("expected evalBudget error from encodeBase64 when pinnedElements full")
		}
		if _, err := evalRHSExprDepth(map[string]any{}, `"YWJjZA==".decodeBase64()`, full(), 0); err == nil {
			t.Fatal("expected evalBudget error from decodeBase64 when pinnedElements full")
		}
	})

	t.Run("String_join_List_join_Collectors_joining_Processors_join", func(t *testing.T) {
		t.Parallel()
		full := func() map[string]any {
			return map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}
		}
		if _, err := evalRHSExprDepth(map[string]any{}, `String.join(",", ["a", "b", "c"])`, full(), 0); err == nil {
			t.Fatal("expected evalBudget error from String.join")
		}
		if _, err := evalRHSExprDepth(map[string]any{}, `["a", "b", "c"].join(",")`, full(), 0); err == nil {
			t.Fatal("expected evalBudget error from List.join")
		}
		if _, err := evalRHSExprDepth(map[string]any{}, `["a", "b"].stream().collect(Collectors.joining(","))`, full(), 0); err == nil {
			t.Fatal("expected evalBudget error from Collectors.joining")
		}
		if _, err := evalRHSExprDepth(map[string]any{}, `Processors.join(["a", "b"], ",")`, full(), 0); err == nil {
			t.Fatal("expected evalBudget error from Processors.join")
		}
	})

	t.Run("StringJoiner_HexFormat_Matcher_BitSet", func(t *testing.T) {
		t.Parallel()
		full := func() map[string]any {
			return map[string]any{"__eval_budget": &evalBudget{pinnedElements: MaxPinnedElements}}
		}
		sj1 := &painlessStringJoiner{delim: ","}
		p1 := full()
		p1["sj"] = sj1
		if _, err := evalRHSExprDepth(map[string]any{}, `sj.add("abc")`, p1, 0); err == nil {
			t.Fatal("expected evalBudget error from StringJoiner.add")
		}
		sj2 := &painlessStringJoiner{delim: ",", prefix: "[", suffix: "]"}
		p2 := full()
		p2["sj"] = sj2
		if _, err := evalRHSExprDepth(map[string]any{}, `sj.toString()`, p2, 0); err == nil {
			t.Fatal("expected evalBudget error from StringJoiner.toString")
		}
		if _, err := evalRHSExprDepth(map[string]any{}, `HexFormat.of().formatHex([1, 2, 3])`, full(), 0); err == nil {
			t.Fatal("expected evalBudget error from HexFormat.formatHex")
		}
		if _, err := evalRHSExprDepth(map[string]any{}, `Pattern.compile("a").matcher("aba").replaceAll("x")`, full(), 0); err == nil {
			t.Fatal("expected evalBudget error from Matcher.replaceAll")
		}
		bs := &painlessBitSet{}
		_ = bs.setBit(1, true)
		p5 := full()
		p5["bs"] = bs
		if _, err := evalRHSExprDepth(map[string]any{}, `bs.toString()`, p5, 0); err == nil {
			t.Fatal("expected evalBudget error from BitSet.toString")
		}
	})

	t.Run("map_plus_map_cap_and_skip_internal", func(t *testing.T) {
		t.Parallel()
		a := map[string]any{"k1": int64(1), "__secret": "drop"}
		b := map[string]any{"k2": int64(2), "_source": "drop"}
		res, err := applyArithmeticWithBudgetR83(a, b, true, nil, map[string]any{}, 0)
		if err != nil {
			t.Fatalf("unexpected map concat error: %v", err)
		}
		out := res.(map[string]any)
		if _, bad := out["__secret"]; bad {
			t.Fatal("expected internal __secret key stripped from map + map")
		}
		if _, bad := out["_source"]; bad {
			t.Fatal("expected internal _source key stripped from map + map")
		}
		if len(out) != 2 {
			t.Fatalf("expected 2 keys, got %#v", out)
		}

		bigA := make(map[string]any, MaxPainlessSliceItems)
		for i := 0; i < MaxPainlessSliceItems; i++ {
			bigA[string(rune('a'+i%26))+string(rune(i))] = int64(i)
		}
		bigB := map[string]any{"overflow_key": int64(1)}
		if _, err := applyArithmeticWithBudgetR83(bigA, bigB, true, nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected error when map + map exceeds MaxPainlessSliceItems")
		}
	})

	t.Run("emit_cap_and_budget", func(t *testing.T) {
		t.Parallel()
		b := &evalBudget{emitContext: "keyword", emittedVals: make([]any, MaxPainlessSliceItems)}
		if _, err := coerceAndRecordEmitRound60(b, []any{"x"}); err == nil {
			t.Fatal("expected emit count cap error")
		}
		b2 := &evalBudget{emitContext: "keyword", pinnedElements: MaxPinnedElements}
		if _, err := coerceAndRecordEmitRound60(b2, []any{"hello"}); err == nil {
			t.Fatal("expected emit pinnedElements budget error")
		}
	})
}

func TestRound88Security_DetachedUserClassEqualsBudget(t *testing.T) {
	t.Parallel()
	cls := &painlessUserClass{
		name:    "Boom",
		methods: map[string][]*painlessUserFunc{},
	}
	cls.methods["equals"] = []*painlessUserFunc{{
		name:       "equals",
		paramTypes: []string{"Object"},
		paramNames: []string{"o"},
		body:       `def out = []; for (int i = 0; i < 10; i++) { out.add("abcdefghij"); } return true;`,
	}}
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	b := &evalBudget{steps: MaxPainlessSteps}
	params := map[string]any{"__eval_budget": b}
	_ = painlessValuesEqualDepthWithBudgetR88(uo, uo, nil, params, nil, 0, nil)
	if b.stickyErr == nil {
		t.Fatal("expected caller evalBudget stickyErr to be populated from user-class equals")
	}
}

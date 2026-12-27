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
	"math/big"
	"strings"
	"testing"
)

func TestRound92ProcessorsSandboxGuardsAndBudgets(t *testing.T) {
	t.Run("rejects internal key writes via Processors", func(t *testing.T) {
		budget := newEvalBudget(nil)
		params := map[string]any{"__eval_budget": budget, "safe": "HELLO", "raw": "a"}
		cases := []struct {
			method string
			args   []any
		}{
			{"bytes", []any{params, "__eval_budget"}},
			{"lowercase", []any{params, "safe"}},
			{"uppercase", []any{params, "safe"}},
			{"trim", []any{params, "safe"}},
			{"remove", []any{params, "__eval_budget"}},
			{"rename", []any{params, "safe", "__eval_budget"}},
			{"rename", []any{params, "__eval_budget", "safe"}},
			{"append", []any{params, "__eval_budget", "x"}},
			{"convert", []any{params, "safe", "string", "__eval_budget"}},
			{"json", []any{params, "json_in"}},
		}
		params["json_in"] = `{"__eval_budget":"pwn","ok":1}`
		for _, tc := range cases {
			if tc.method == "lowercase" || tc.method == "uppercase" || tc.method == "trim" {
				// Non-internal key on protected map should succeed.
				if _, err := evalProcessorsStaticRound60(tc.method, []string{"params"}, tc.args, nil, params); err != nil {
					t.Errorf("Processors.%s on safe key unexpectedly failed: %v", tc.method, err)
				}
				continue
			}
			if _, err := evalProcessorsStaticRound60(tc.method, []string{"params"}, tc.args, nil, params); err == nil {
				t.Errorf("Processors.%s unexpectedly succeeded on internal key", tc.method)
			}
		}
		// Ensure atomic rejection on Processors.json did not write "ok".
		if _, leaked := params["ok"]; leaked {
			t.Fatalf("Processors.json partially mutated protected params map before rejecting internal key")
		}
		// Direct internal key checks for lowercase/uppercase/trim/urlDecode.
		params["__script_locals"] = "  ABC  "
		for _, m := range []string{"lowercase", "uppercase", "trim", "urlDecode"} {
			if _, err := evalProcessorsStaticRound60(m, []string{"params"}, []any{params, "__script_locals"}, nil, params); err == nil {
				t.Errorf("Processors.%s unexpectedly modified __script_locals", m)
			}
		}
	})

	t.Run("rejects nested protected params map traversal", func(t *testing.T) {
		budget := newEvalBudget(nil)
		params := map[string]any{"__eval_budget": budget}
		holder := map[string]any{"nested": params}
		if _, err := evalProcessorsStaticRound60("remove", []string{"h"}, []any{holder, "nested.__eval_budget"}, holder, params); err == nil {
			t.Fatalf("expected error removing nested protected internal key")
		}
		if _, err := evalProcessorsStaticRound60("rename", []string{"h"}, []any{holder, "nested.safe", "nested.__eval_budget"}, holder, params); err == nil {
			t.Fatalf("expected error renaming into nested protected internal key")
		}
	})

	t.Run("rejects unmodifiable target map", func(t *testing.T) {
		budget := newEvalBudget(nil)
		unmod := map[string]any{"k": "  Hi  ", "j": `{"a":1}`, "u": "a%20b"}
		markUnmodMapPainless(budget, unmod)
		params := map[string]any{"__eval_budget": budget}
		if _, err := evalProcessorsStaticRound60("trim", []string{"m"}, []any{unmod, "k"}, nil, params); err == nil {
			t.Fatalf("expected UnsupportedOperationException on unmodifiable trim")
		}
		if _, err := evalProcessorsStaticRound60("json", []string{"m"}, []any{unmod, "j"}, nil, params); err == nil {
			t.Fatalf("expected UnsupportedOperationException on unmodifiable json")
		}
		if _, err := evalProcessorsStaticRound60("urlDecode", []string{"m"}, []any{unmod, "u"}, nil, params); err == nil {
			t.Fatalf("expected UnsupportedOperationException on unmodifiable urlDecode")
		}
	})

	t.Run("charges allocation budget on lowercase/uppercase/trim/urlDecode", func(t *testing.T) {
		oversized := strings.Repeat("A", MaxPainlessStringBytes+1)
		for _, m := range []string{"lowercase", "uppercase", "trim", "urlDecode"} {
			if _, err := evalProcessorsStaticRound60(m, []string{"x"}, []any{oversized}, nil, map[string]any{}); err == nil {
				t.Errorf("Processors.%s allowed oversized string (> MaxPainlessStringBytes)", m)
			}
		}
		bigSlice := make([]any, MaxPainlessSliceItems+1)
		for _, m := range []string{"lowercase", "uppercase"} {
			if _, err := evalProcessorsStaticRound60(m, []string{"x"}, []any{bigSlice}, nil, map[string]any{}); err == nil {
				t.Errorf("Processors.%s allowed oversized slice (> MaxPainlessSliceItems)", m)
			}
		}
	})
}

func TestRound92PostCallAndBareInternalKeyGuards(t *testing.T) {
	t.Run("post-call assignment rejects protected params internal key", func(t *testing.T) {
		budget := newEvalBudget(nil)
		params := map[string]any{"__eval_budget": budget, "m": map[string]any{"ok": 1}}
		// Normal helper returning params
		_, err := Eval(map[string]any{}, `Map f() { return params; } f().__eval_budget = null; return 1;`, params)
		if err == nil {
			t.Fatalf("expected post-call assignment to f().__eval_budget to be rejected")
		}
		_, err = Eval(map[string]any{}, `Map f() { return params; } f().__eval_budget += 1; return 1;`, params)
		if err == nil {
			t.Fatalf("expected post-call compound assignment to f().__eval_budget to be rejected")
		}
		// Nested parent protected map
		_, err = Eval(map[string]any{}, `Map f() { return params; } f().__eval_budget.steps = 0; return 1;`, params)
		if err == nil {
			t.Fatalf("expected nested post-call assignment to f().__eval_budget.steps to be rejected")
		}
		// Non-internal key on normal map still works
		got, err := Eval(map[string]any{}, `Map f() { return params.m; } f().ok = 42; return params.m.ok;`, params)
		if err != nil || got != int64(42) {
			t.Fatalf("expected normal post-call assignment to succeed with 42, got %v, err=%v", got, err)
		}
	})

	t.Run("bare internal key inc/dec and compound assign rejected", func(t *testing.T) {
		for _, script := range []string{
			`__eval_budget++;`,
			`++__eval_budget;`,
			`__eval_budget += 1;`,
			`__script_locals += "x";`,
		} {
			if _, err := Eval(map[string]any{}, script, map[string]any{}); err == nil {
				t.Errorf("expected script %q to reject bare internal key mutation", script)
			}
		}
	})

	t.Run("bare internal key reads blocked without breaking safe internal vars", func(t *testing.T) {
		for _, k := range []string{
			"__eval_budget", "__script_locals", "__loop_declared", "__explicit_params_keys",
			"__user_funcs", "__reassigned_vars", "__out_of_scope_vars", "__emitted_vals",
			"__readonly_ctx_meta", "__disallow_update_create_op", "__forbid_metadata_routing",
			"__allow_create_op", "__internal_ingest_orig", "__internal_ingest_rerouted",
			"__internal_ingest_terminated", "__strict_doc_fields", "__strict_doc_mapping",
			"__disabled_doc_values", "__disabled_fields_api", "__mutable_fields_api",
			"__field_types", "__field_formats", "__fielddata_tokens", "__flattened_fields",
			"__constant_keyword_values", "__vector_element_types", "__doc_values",
			"__fields", "__parent_map", "__backing_map", "__switch_yield_val",
		} {
			if !isBlockedBareInternalReadKeyR92(k) {
				t.Errorf("expected %q to be blocked by isBlockedBareInternalReadKeyR92", k)
			}
			got, err := Eval(map[string]any{}, `return `+k+`;`, map[string]any{k: "SECRET"})
			if err == nil && got != nil {
				t.Errorf("bare read of %q leaked value %v", k, got)
			}
			gotNested, errNested := Eval(map[string]any{}, `return `+k+`.sub;`, map[string]any{k: map[string]any{"sub": "SECRET"}})
			if errNested == nil && gotNested != nil {
				t.Errorf("dotted bare read of %q.sub leaked value %v", k, gotNested)
			}
		}
		// Non-sensitive engine temps and normal locals must NOT be blocked.
		for _, allowed := range []string{
			"x", "count", "__mr0", "__mr1", "__MOVING_FN_NAN__", "__MOVING_FN_DEFERRED_ERR__",
			"__painless_new_tmp_0", "__mref_arg_0", "__ctor_res", "__stream_res",
		} {
			if isBlockedBareInternalReadKeyR92(allowed) {
				t.Errorf("expected %q NOT to be blocked by isBlockedBareInternalReadKeyR92", allowed)
			}
		}
	})
}

func TestRound92BigNumBudgetCharging(t *testing.T) {
	bigA := newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), 4096))
	bigB := newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), 2048))
	decA := newPainlessBigDecimal(big.NewInt(123), 0)

	scripts := []struct {
		name string
		expr string
	}{
		{"BigDecimal.setScale", `params.dec.setScale(4000, RoundingMode.HALF_UP)`},
		{"BigDecimal.pow", `params.dec.pow(100)`},
		{"BigDecimal.divide", `new BigDecimal(params.a.toString()).divide(new BigDecimal(params.b.toString()), 2000, RoundingMode.HALF_UP)`},
		{"BigInteger.multiply", `params.a.multiply(params.b)`},
		{"BigInteger.divide", `params.a.divide(params.b)`},
		{"BigInteger.remainder", `params.a.remainder(params.b)`},
		{"BigInteger.divideAndRemainder", `params.a.divideAndRemainder(params.b)`},
		{"BigInteger.mod", `params.a.mod(params.b)`},
		{"BigInteger.pow", `new BigInteger("3").pow(1000)`},
		{"BigDecimal.toPlainString", `params.dec.setScale(4000, RoundingMode.HALF_UP).toPlainString()`},
		{"BigDecimal.toEngineeringString", `params.dec.setScale(4000, RoundingMode.HALF_UP).toEngineeringString()`},
		{"BigInteger.toString", `params.a.toString(10)`},
	}

	for _, tc := range scripts {
		t.Run(tc.name, func(t *testing.T) {
			budget := newEvalBudget(nil)
			startSteps := budget.steps
			startAlloc := budget.pinnedElements
			_, err := evalRHSExpr(map[string]any{}, tc.expr, map[string]any{
				"__eval_budget": budget,
				"a":             bigA,
				"b":             bigB,
				"dec":           decA,
			})
			if err != nil {
				t.Fatalf("%s failed unexpectedly: %v", tc.name, err)
			}
			if budget.steps == startSteps && budget.pinnedElements == startAlloc {
				t.Fatalf("%s did not charge evalBudget steps or allocations", tc.name)
			}
		})
	}
}

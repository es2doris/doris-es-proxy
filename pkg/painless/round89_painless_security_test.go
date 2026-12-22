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
	"strings"
	"testing"
)

func TestRound89_ValidateAcyclicWalksArbitraryDoubleUnderscoreKeys(t *testing.T) {
	t.Parallel()

	cyc := map[string]any{}
	cyc["self"] = cyc
	root := map[string]any{"__user_data": cyc}
	err := ValidateAcyclicValue(root)
	if !errors.Is(err, ErrSelfReferencingIterable) {
		t.Fatalf("expected ErrSelfReferencingIterable for cyclic __user_data, got %v", err)
	}

	// Engine-owned metadata keys remain skipped so legitimate internal cycles do not false-positive.
	parent := map[string]any{}
	parent["__parent_map"] = parent
	if err := ValidateAcyclicValue(parent); err != nil {
		t.Fatalf("expected __parent_map to stay skipped, got %v", err)
	}
	budgetRoot := map[string]any{"__eval_budget": newEvalBudget(nil), "x": int64(1)}
	if err := ValidateAcyclicValue(budgetRoot); err != nil {
		t.Fatalf("expected __eval_budget to stay skipped, got %v", err)
	}
}

func TestRound89_SandboxEscapeBlocked(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		script string
	}{
		{"compute_internal", `params.compute('__eval_budget', (k, v) -> null)`},
		{"computeIfAbsent_internal", `params.computeIfAbsent('__eval_budget', k -> 1)`},
		{"computeIfPresent_internal", `params.computeIfPresent('__eval_budget', (k, v) -> null)`},
		{"merge_internal", `params.merge('__eval_budget', 1, (a, b) -> b)`},
		{"aliased_params_bracket_assign", `def p = params; p['__eval_budget'] = null; return 1;`},
		{"aliased_params_compute", `def p = params; p.compute('__eval_budget', (k, v) -> null); return 1;`},
		{"local_decl_assign", `def __eval_budget = 1; return 1;`},
		{"local_null_decl", `def __eval_budget; return 1;`},
		{"simple_assign_internal", `__eval_budget = 1; return 1;`},
		{"lambda_param_map", `[1].stream().map(__eval_budget -> 1).toList()`},
		{"lambda_param_forEach", `[1].forEach(__eval_budget -> {}); return 1;`},
		{"lambda_param_removeIf", `def l = [1]; l.removeIf(__eval_budget -> true); return 1;`},
		{"spoofed_parent_map_assign", `def e = ['key': '__eval_budget', 'value': 1, '__parent_map': params]; e.value = 2; return 1;`},
		{"spoofed_parent_map_setValue", `def e = ['key': '__eval_budget', 'value': 1, '__parent_map': params]; e.setValue(2); return 1;`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			params := map[string]any{"ok": int64(1)}
			_, err := Eval(map[string]any{}, tc.script, params)
			if err == nil {
				t.Fatalf("expected sandbox escape %s (%q) to fail, got nil error", tc.name, tc.script)
			}
			if _, ok := params["__eval_budget"].(int64); ok {
				t.Fatalf("sandbox escape mutated params.__eval_budget")
			}
		})
	}
}

func TestRound89_CloneValueWalkBytesBudget(t *testing.T) {
	t.Parallel()

	t.Run("string", func(t *testing.T) {
		t.Parallel()
		b := &walkBudgetR83{remainingNodes: 100, remainingBytes: 4}
		if _, err := cloneValueWalkBudgetRound60("12345", map[cycleNodeKeyRound60]bool{}, 0, b); err == nil {
			t.Fatalf("expected error cloning string exceeding byte budget")
		}
	})
	t.Run("float64_slice", func(t *testing.T) {
		t.Parallel()
		b := &walkBudgetR83{remainingNodes: 100, remainingBytes: 15}
		if _, err := cloneValueWalkBudgetRound60([]float64{1, 2}, map[cycleNodeKeyRound60]bool{}, 0, b); err == nil {
			t.Fatalf("expected error cloning []float64 exceeding byte budget")
		}
	})
	t.Run("bytes_ref", func(t *testing.T) {
		t.Parallel()
		b := &walkBudgetR83{remainingNodes: 100, remainingBytes: 3}
		br := &BytesRefVal{Bytes: []byte("abcd"), Offset: 0, Length: 4}
		if _, err := cloneValueWalkBudgetRound60(br, map[cycleNodeKeyRound60]bool{}, 0, b); err == nil {
			t.Fatalf("expected error cloning *BytesRefVal exceeding byte budget")
		}
	})
	t.Run("byte_buffer", func(t *testing.T) {
		t.Parallel()
		b := &walkBudgetR83{remainingNodes: 100, remainingBytes: 3}
		bb := &ByteBufferVal{Bytes: []byte("abcd"), Pos: 0, Lim: 4, Cap: 4}
		if _, err := cloneValueWalkBudgetRound60(bb, map[cycleNodeKeyRound60]bool{}, 0, b); err == nil {
			t.Fatalf("expected error cloning *ByteBufferVal exceeding byte budget")
		}
	})
}

func TestRound89_JsonDumpBoundedAndRandomScoreCycleSafe(t *testing.T) {
	t.Parallel()

	t.Run("Json_dump_aborts_and_charges_budget", func(t *testing.T) {
		t.Parallel()
		// Exact MaxPainlessStringBytes string passes CloneValueCycleSafe, then exceeds
		// MaxPainlessStringBytes once wrapped in JSON {"a":"..."} inside boundedJSONWriterR89.
		bigStr := strings.Repeat("a", MaxPainlessStringBytes)
		budget := newEvalBudget(nil)
		params := map[string]any{"s": bigStr, "__eval_budget": budget}
		_, err := evalRHSExprDepth(map[string]any{}, `Json.dump(['a': params.s])`, params, 0)
		if err == nil {
			t.Fatalf("expected Json.dump overflow error")
		}
		if budget.pinnedElements <= 0 {
			t.Fatalf("expected Json.dump to charge evalBudget before returning error, got pinnedElements=%d", budget.pinnedElements)
		}
	})

	t.Run("randomScore_cyclic_source_safe", func(t *testing.T) {
		t.Parallel()
		src := map[string]any{"name": "doc"}
		src["self"] = src
		got, err := Eval(src, `randomScore(42)`, map[string]any{})
		if err != nil {
			t.Fatalf("randomScore with cyclic sourceMap failed: %v", err)
		}
		f, ok := got.(float64)
		if !ok || f < 0 || f >= 1 {
			t.Fatalf("randomScore = %#v (%T), want float64 in [0, 1)", got, got)
		}
	})
}

func TestRound89_QuadraticOpsChargeBudget(t *testing.T) {
	t.Parallel()

	// Build lists small enough for fast execution when budget allows, large enough
	// to exceed a tight budget step counter.
	const n = 40
	a := make([]any, n)
	b := make([]any, n)
	for i := 0; i < n; i++ {
		a[i] = int64(i)
		b[i] = int64(n + i)
	}

	scripts := []struct {
		name     string
		script   string
		minSteps int
	}{
		{"Collections_disjoint", `Collections.disjoint(params.a, params.b)`, n},
		{"Set_copyOf", `Set.copyOf(params.a)`, n},
		{"Collections_indexOfSubList", `Collections.indexOfSubList(params.a, params.b)`, 1},
		{"Collections_lastIndexOfSubList", `Collections.lastIndexOfSubList(params.a, params.b)`, 1},
		{"Collectors_toSet", `params.a.stream().collect(Collectors.toSet())`, n},
		{"List_containsAll", `params.a.containsAll(params.b)`, n},
		{"new_HashSet", `new HashSet(params.a)`, n},
		{"List_removeAll", `def l = new ArrayList(params.a); l.removeAll(params.b); return l;`, n},
		{"List_retainAll", `def l = new ArrayList(params.a); l.retainAll(params.b); return l;`, n},
		{"Stream_distinct", `params.a.stream().distinct().toList()`, n},
		{"Collections_nCopies", `Collections.nCopies(40, 'x')`, 1},
		{"Collections_frequency", `Collections.frequency(params.a, 999)`, n},
		{"Collections_fill", `def l = new ArrayList(params.a); Collections.fill(l, 1); return l;`, n},
		{"Collections_rotate", `def l = new ArrayList(params.a); Collections.rotate(l, 3); return l;`, n},
		{"Collections_replaceAll", `def l = new ArrayList(params.a); Collections.replaceAll(l, 999, 1); return l;`, n},
		{"Arrays_fill", `def l = new ArrayList(params.a); Arrays.fill(l, 1); return l;`, n},
	}

	for _, tc := range scripts {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			budget := newEvalBudget(nil)
			params := map[string]any{"a": append([]any{}, a...), "b": append([]any{}, b...), "__eval_budget": budget}
			ctxOp := ""
			var err error
			if strings.Contains(tc.script, ";") {
				err = execBlock(map[string]any{}, tc.script, params, &ctxOp, budget)
			} else {
				_, err = evalRHSExprDepth(map[string]any{}, tc.script, params, 0)
			}
			if err != nil && !errors.Is(err, errPainlessReturn) {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			if budget.steps < tc.minSteps {
				t.Fatalf("%s charged only %d steps, expected >= %d", tc.name, budget.steps, tc.minSteps)
			}
		})
	}
}

func TestRound89Painless_NumericLiteralOverflowRejected(t *testing.T) {
	t.Parallel()

	rejectCases := []struct {
		name   string
		script string
	}{
		{"bare_pos_exp", `ctx._source.00=1e700`},
		{"bare_neg_exp", `ctx._source.x=-1e700`},
		{"double_suffix_overflow", `ctx._source.x=1e400d`},
		{"float_suffix_overflow", `ctx._source.x=1e50f`},
		{"huge_int_320_nines", `ctx._source.x=` + strings.Repeat("9", 320)},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			t.Parallel()
			req := &UpdateRequest{Script: &ScriptSpec{Source: tc.script}}
			if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), req, true); err == nil {
				t.Fatalf("expected error for out-of-range numeric literal in %q, got nil", tc.script)
			}
		})
	}

	acceptCases := []struct {
		name   string
		script string
	}{
		{"max_double_exp", `ctx._source.x=1e308`},
		{"float_suffix", `ctx._source.x=1.5f`},
		{"long_suffix", `ctx._source.x=42L`},
		{"double_suffix", `ctx._source.x=3.14d`},
	}
	for _, tc := range acceptCases {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			t.Parallel()
			req := &UpdateRequest{Script: &ScriptSpec{Source: tc.script}}
			out, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), req, true)
			if err != nil {
				t.Fatalf("expected %q to succeed, got error: %v", tc.script, err)
			}
			var parsed map[string]any
			if uErr := json.Unmarshal(out, &parsed); uErr != nil {
				t.Fatalf("invalid JSON %q for %q: %v", string(out), tc.script, uErr)
			}
		})
	}
}

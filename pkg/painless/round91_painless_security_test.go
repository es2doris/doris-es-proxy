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

func TestRound91_ChildScopeParamsAliasSandboxEscapesBlocked(t *testing.T) {
	t.Parallel()

	escapes := []struct {
		name   string
		script string
	}{
		{
			name:   "for_loop_alias_put",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.put('__eval_budget', null); } return 1;`,
		},
		{
			name:   "for_loop_alias_putAll",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.putAll(['__eval_budget': null]); } return 1;`,
		},
		{
			name:   "for_loop_alias_remove",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.remove('__eval_budget'); } return 1;`,
		},
		{
			name:   "for_loop_alias_remove_kv",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.remove('__eval_budget', null); } return 1;`,
		},
		{
			name:   "for_loop_alias_compute",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.compute('__eval_budget', (k, v) -> null); } return 1;`,
		},
		{
			name:   "for_loop_alias_computeIfAbsent",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.computeIfAbsent('__eval_budget', k -> 1); } return 1;`,
		},
		{
			name:   "for_loop_alias_computeIfPresent",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.computeIfPresent('__eval_budget', (k, v) -> null); } return 1;`,
		},
		{
			name:   "for_loop_alias_merge",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.merge('__eval_budget', 1, (a, b) -> b); } return 1;`,
		},
		{
			name:   "for_loop_alias_bracket_assign",
			script: `def p = params; for (int i = 0; i < 1; i++) { p['__eval_budget'] = null; } return 1;`,
		},
		{
			name:   "for_loop_alias_putIfAbsent",
			script: `def p = params; for (int i = 0; i < 1; i++) { p.putIfAbsent('__eval_budget', 1); } return 1;`,
		},
		{
			name:   "while_loop_alias_put",
			script: `def p = params; int i = 0; while (i < 1) { p.put('__eval_budget', 1); i++; } return 1;`,
		},
		{
			name:   "foreach_alias_put",
			script: `def p = params; for (def x : [1]) { p.put('__eval_budget', 1); } return 1;`,
		},
		{
			name:   "lambda_alias_put",
			script: `def p = params; return [1].stream().map(x -> { p.put('__eval_budget', 1); return x; }).toList();`,
		},
		{
			name:   "user_func_alias_put",
			script: `void attack(def p) { p.put('__eval_budget', 1); } attack(params); return 1;`,
		},
		{
			name:   "user_class_method_alias_put",
			script: `class A { void attack(def p) { p.put('__eval_budget', 1); } } new A().attack(params); return 1;`,
		},
		{
			name:   "user_class_ctor_alias_put",
			script: `class A { A(def p) { p.put('__eval_budget', 1); } } new A(params); return 1;`,
		},
		{
			name:   "user_func_internal_sentinel_put",
			script: `void attack(def p) { p['__explicit_params_keys'] = [:]; } attack(params); return 1;`,
		},
	}

	for _, tc := range escapes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Eval(map[string]any{}, tc.script, map[string]any{"x": int64(1)})
			if err == nil {
				t.Fatalf("expected sandbox escape %s to fail, got nil error", tc.name)
			}
		})
	}
}

func TestRound91_ProtectedParamsMapHelpers(t *testing.T) {
	t.Parallel()

	budget := newEvalBudget(nil)
	outerScope := map[string]any{"k": int64(1)}
	innerScope := map[string]any{"k": int64(2)}
	registerScopeMapR91(budget, outerScope)
	if !isProtectedParamsMapR91(outerScope, innerScope, budget) {
		t.Fatal("expected registered outer scope map to be protected")
	}
	if isProtectedParamsMapR91(map[string]any{"a": 1}, innerScope, budget) {
		t.Fatal("expected plain user map not to be protected")
	}
	for _, sentinel := range []string{"__eval_budget", "__explicit_params_keys", "__script_locals", "__loop_declared"} {
		m := map[string]any{sentinel: true}
		if !isProtectedParamsMapR91(m, innerScope, nil) {
			t.Fatalf("expected map containing sentinel %q to be protected", sentinel)
		}
	}
}

func TestRound91_ChildScopeClearDoesNotWipeEngineKeys(t *testing.T) {
	t.Parallel()

	res, err := Eval(map[string]any{}, `def p = params; for (int i = 0; i < 1; i++) { p.clear(); } return params.containsKey('a');`, map[string]any{"a": int64(42)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res != false {
		t.Fatalf("expected outer user key 'a' to be cleared, got %v", res)
	}
}

func TestRound91_DatesUntilBudgetAndAllocationCharged(t *testing.T) {
	t.Parallel()

	b := &evalBudget{steps: MaxPainlessSteps - 5}
	if _, err := evalLocalDateDatesUntilPainless("2020-01-01", "2020-01-30", nil, b); err == nil {
		t.Fatal("expected step budget exhaustion inside datesUntil")
	}

	bPin := &evalBudget{pinnedElements: MaxPinnedElements - 2}
	if _, err := evalLocalDateDatesUntilPainless("2020-01-01", "2020-01-10", nil, bPin); err == nil {
		t.Fatal("expected pinned element budget exhaustion inside datesUntil")
	}

	bStep := &evalBudget{steps: MaxPainlessSteps - 3}
	if _, err := evalLocalDateDatesUntilPainless("2020-01-01", "2020-06-01", "P1M", bStep); err == nil {
		t.Fatal("expected step budget exhaustion inside stepped datesUntil")
	}
}

func TestRound91_ArraysCopyOfAndRangeBudgetCharged(t *testing.T) {
	t.Parallel()

	b := &evalBudget{pinnedElements: MaxPinnedElements - 3}
	if _, err := evalArraysCopyOfRound59([]any{1, 2}, 10, b); err == nil {
		t.Fatal("expected evalArraysCopyOfRound59 to charge allocated elements and fail")
	}
	b2 := &evalBudget{pinnedElements: MaxPinnedElements - 3}
	if _, err := evalArraysCopyOfRangeRound59([]any{1, 2, 3, 4}, 0, 4, b2); err == nil {
		t.Fatal("expected evalArraysCopyOfRangeRound59 to charge allocated elements and fail")
	}
	bSteps := &evalBudget{steps: MaxPainlessSteps}
	if _, err := evalArraysCopyOfRound59([]any{1}, 1, bSteps); err == nil {
		t.Fatal("expected evalArraysCopyOfRound59 to fail on exhausted step budget")
	}
	bSteps2 := &evalBudget{steps: MaxPainlessSteps}
	if _, err := evalArraysCopyOfRangeRound59([]any{1}, 0, 1, bSteps2); err == nil {
		t.Fatal("expected evalArraysCopyOfRangeRound59 to fail on exhausted step budget")
	}
}

func TestRound91_BigIntegerModInverseAndGCDBounded(t *testing.T) {
	t.Parallel()

	huge := new(big.Int).Lsh(big.NewInt(1), 4097)
	hugeHex := huge.Text(16)

	if _, err := Eval(nil, `return new BigInteger(params.a, 16).modInverse(BigInteger.valueOf(3));`, map[string]any{"a": hugeHex}); err == nil {
		t.Fatal("expected >4096-bit BigInteger.modInverse operand to be rejected")
	}
	if _, err := Eval(nil, `return new BigInteger(params.a, 16).modInverse(BigInteger.ONE);`, map[string]any{"a": hugeHex}); err == nil {
		t.Fatal("expected >4096-bit BigInteger.modInverse with mod=1 to be rejected")
	}
	if _, err := Eval(nil, `return new BigInteger(params.a, 16).gcd(BigInteger.valueOf(3));`, map[string]any{"a": hugeHex}); err == nil {
		t.Fatal("expected >4096-bit BigInteger.gcd operand to be rejected")
	}

	// Verify budget charging occurs on valid operands.
	big512 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 512), big.NewInt(1))
	bInv := &evalBudget{steps: MaxPainlessSteps - 2}
	_, err := evalNumericBitSetJoinerComparatorMethodPainless(".modInverse(", newPainlessBigInteger(big512), "BigInteger.valueOf(65537)", nil, map[string]any{"__eval_budget": bInv}, 0)
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("expected budget error from BigInteger.modInverse, got %v", err)
	}
	bGCD := &evalBudget{steps: MaxPainlessSteps - 2}
	_, err = evalNumericBitSetJoinerComparatorMethodPainless(".gcd(", newPainlessBigInteger(big512), "BigInteger.valueOf(65537)", nil, map[string]any{"__eval_budget": bGCD}, 0)
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("expected budget error from BigInteger.gcd, got %v", err)
	}
}

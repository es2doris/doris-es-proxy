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
	"strings"
	"testing"
)

func TestRound94Security_ConstructorChainRecursionAndBudget(t *testing.T) {
	t.Parallel()

	t.Run("recursive_this_ctor_hits_depth_limit", func(t *testing.T) {
		t.Parallel()
		script := `
class Boom {
  int x;
  Boom() { this(1); }
  Boom(int n) { this(); }
}
new Boom();
`
		_, err := Eval(map[string]any{}, script, map[string]any{})
		if err == nil {
			t.Fatal("expected recursion/depth error for mutually recursive constructors")
		}
		if !strings.Contains(err.Error(), "depth") && !strings.Contains(err.Error(), "step") {
			t.Fatalf("expected depth/step limit error, got: %v", err)
		}
	})

	t.Run("direct_depth_limit", func(t *testing.T) {
		t.Parallel()
		cls := &painlessUserClass{name: "C", fields: nil}
		uo := &painlessUserObject{class: cls, fields: map[string]any{}}
		err := runUserClassConstructorChainPainless(uo, cls, nil, map[string]any{}, map[string]any{}, 65)
		if err == nil || !strings.Contains(err.Error(), "maximum recursion depth (64)") {
			t.Fatalf("expected max recursion depth (64) error, got %v", err)
		}
	})

	t.Run("budget_depth_limit_and_exhaustion", func(t *testing.T) {
		t.Parallel()
		cls := &painlessUserClass{name: "C", fields: nil}
		uo := &painlessUserObject{class: cls, fields: map[string]any{}}
		b := newEvalBudget(nil)
		b.depth = MaxPainlessDepth
		err := runUserClassConstructorChainPainless(uo, cls, nil, map[string]any{}, map[string]any{"__eval_budget": b}, 0)
		if err == nil || !strings.Contains(err.Error(), "maximum recursion depth") {
			t.Fatalf("expected budget depth error, got %v", err)
		}
		if b.depth != MaxPainlessDepth {
			t.Fatalf("expected budget.depth restored to %d, got %d", MaxPainlessDepth, b.depth)
		}

		bSteps := newEvalBudget(nil)
		bSteps.steps = MaxPainlessSteps
		errSteps := runUserClassConstructorChainPainless(uo, cls, nil, map[string]any{}, map[string]any{"__eval_budget": bSteps}, 0)
		if errSteps == nil {
			t.Fatal("expected budget step exhaustion error")
		}
	})

	t.Run("field_init_scope_map_registered_protected", func(t *testing.T) {
		t.Parallel()
		budget := newEvalBudget(nil)
		params := map[string]any{"__eval_budget": budget, "safe": int64(1)}
		cls := &painlessUserClass{
			name: "FieldInit",
			fields: []painlessUserField{
				{name: "bad", typeName: "int", initExpr: `params.__eval_budget = null`},
			},
		}
		uo := &painlessUserObject{class: cls, fields: map[string]any{}}
		_ = initDeclaredClassFieldsRound57Painless(uo, cls, map[string]any{}, params, 0)
		if params["__eval_budget"] != budget {
			t.Fatal("field initializer clobbered params.__eval_budget")
		}
		// Ensure the scope map itself is protected via registerScopeMapR91.
		if len(budget.scopeMaps) == 0 {
			t.Fatal("expected initDeclaredClassFieldsRound57Painless to register localScope in budget.scopeMaps")
		}
	})
}

func TestRound94Security_BareInternalKeyPrefixAndPollBackingMap(t *testing.T) {
	t.Parallel()

	t.Run("arbitrary_double_underscore_blocked", func(t *testing.T) {
		t.Parallel()
		for _, k := range []string{"__arbitrary_secret", "__var_type_x", "__user_var_class_x", "__alias_x", "__col_kind_x", "__current_class", "__method_params", "__in_user_func", "__switch_yield_val"} {
			if !isBlockedBareInternalReadKeyR92(k) {
				t.Errorf("expected %q to be blocked by isBlockedBareInternalReadKeyR92", k)
			}
			got, err := Eval(map[string]any{}, `return `+k+`;`, map[string]any{k: "SECRET"})
			if err == nil && got != nil {
				t.Errorf("bare read of %q leaked %v", k, got)
			}
		}
		for _, allowed := range []string{"__mr0", "__mr1", "__MOVING_FN_NAN__", "__MOVING_FN_DEFERRED_ERR__", "__ctor_res", "__stream_res", "__painless_new_tmp_0", "__mref_arg_0"} {
			if isBlockedBareInternalReadKeyR92(allowed) {
				t.Errorf("expected preserved synthetic key %q NOT to be blocked", allowed)
			}
		}
	})

	t.Run("poll_entry_protects_unmodifiable_and_params_backing_map", func(t *testing.T) {
		t.Parallel()
		budget := newEvalBudget(nil)
		unmodBacking := map[string]any{"a": int64(1), "z": int64(9)}
		markUnmodMapPainless(budget, unmodBacking)
		params := map[string]any{"__eval_budget": budget}

		tmFirst := map[string]any{"a": int64(1), "z": int64(9), "__backing_map": unmodBacking}
		if _, err := evalCollectionZeroArgMethodPainless(".pollFirstEntry()", "m", tmFirst, nil, params); err == nil || !isPainlessExceptionType(err, "UnsupportedOperationException") {
			t.Fatalf("pollFirstEntry on unmodifiable backing map: expected UnsupportedOperationException, got %v", err)
		}
		if _, exists := tmFirst["a"]; !exists {
			t.Fatal("pollFirstEntry mutated view map even though backing map was unmodifiable")
		}

		tmLast := map[string]any{"a": int64(1), "z": int64(9), "__backing_map": unmodBacking}
		if _, err := evalCollectionZeroArgMethodPainless(".pollLastEntry()", "m", tmLast, nil, params); err == nil || !isPainlessExceptionType(err, "UnsupportedOperationException") {
			t.Fatalf("pollLastEntry on unmodifiable backing map: expected UnsupportedOperationException, got %v", err)
		}
		if _, exists := tmLast["z"]; !exists {
			t.Fatal("pollLastEntry mutated view map even though backing map was unmodifiable")
		}

		// Protected params map backing map must reject internal key deletion.
		pBudget := newEvalBudget(nil)
		pMap := map[string]any{"__eval_budget": pBudget}
		tmParams := map[string]any{"__eval_budget": pBudget, "__backing_map": pMap}
		// Add a visible key matching an internal key name to test rejectInternalParamsKeyR87 path directly.
		tmParams["__secret_key"] = "v"
		pMap["__secret_key"] = "v"
		// Verify backing map stays intact if pollFirstEntry/pollLastEntry encounters an internal key.
		if _, err := evalCollectionZeroArgMethodPainless(".pollFirstEntry()", "m", tmParams, nil, pMap); err != nil {
			t.Fatalf("unexpected error for empty visible keys: %v", err)
		}
		if pMap["__eval_budget"] != pBudget {
			t.Fatal("pollFirstEntry deleted __eval_budget from params backing map")
		}
	})
}

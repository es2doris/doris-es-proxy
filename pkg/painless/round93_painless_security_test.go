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

func TestRound93_UserFuncRejectsInternalParamsAndPropagatesGuards(t *testing.T) {
	t.Parallel()

	t.Run("declaration_time_reject", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{"__eval_budget", "__script_locals", "_ctx_op", "_source"} {
			src := "def f(" + bad + ") { return 1; } return f(1);"
			if _, err := Eval(map[string]any{}, src, map[string]any{}); err == nil {
				t.Fatalf("expected user func param %q to be rejected at declaration", bad)
			}
		}
	})

	t.Run("invocation_time_reject", func(t *testing.T) {
		t.Parallel()
		budget := newEvalBudget(nil)
		fn := &painlessUserFunc{
			name:       "evil",
			paramNames: []string{"__eval_budget"},
			body:       "return 1;",
		}
		budget.userFuncOverloads = map[string]map[int]*painlessUserFunc{
			"evil": {1: fn},
		}
		params := map[string]any{"__eval_budget": budget}
		_, handled, err := evalUserFuncCallRound59("evil", "1", []string{"1"}, map[string]any{}, params, budget, 0)
		if !handled || err == nil || !strings.Contains(err.Error(), "internal params key") {
			t.Fatalf("expected invocation-time rejection, got handled=%v err=%v", handled, err)
		}
	})

	t.Run("all_9_guard_keys_propagated", func(t *testing.T) {
		t.Parallel()
		guards := map[string]any{
			"__disallow_update_create_op": true,
			"__forbid_metadata_routing":   true,
			"__allow_create_op":           true,
			"__strict_doc_fields":         map[string]bool{"allowed": true},
			"__strict_doc_mapping":        true,
			"__disabled_doc_values":       map[string]string{"secret": "doc_values disabled"},
			"__disabled_fields_api":       map[string]string{"secret_f": "fields disabled"},
			"__upsert_forbid_routing":     true,
			"__upsert_insert_mode":        true,
		}
		// 1. __disabled_doc_values enforced inside user function.
		p1 := map[string]any{}
		for k, v := range guards {
			p1[k] = v
		}
		src1 := `def readSecret() { return doc['secret'].value; } return readSecret();`
		if _, err := Eval(map[string]any{"secret": "top"}, src1, p1); err == nil {
			t.Fatal("expected __disabled_doc_values guard to propagate into user function")
		}
		// 2. __disabled_fields_api enforced inside user function.
		p2 := map[string]any{}
		for k, v := range guards {
			p2[k] = v
		}
		src2 := `def readField() { return field('secret_f').get('x'); } return readField();`
		if _, err := Eval(map[string]any{"secret_f": "top"}, src2, p2); err == nil {
			t.Fatal("expected __disabled_fields_api guard to propagate into user function")
		}
		// 3. __strict_doc_fields enforced inside user function.
		p3 := map[string]any{}
		for k, v := range guards {
			p3[k] = v
		}
		src3 := `def readUnknown() { return doc['unknown'].size(); } return readUnknown();`
		if _, err := Eval(map[string]any{"allowed": "ok"}, src3, p3); err == nil {
			t.Fatal("expected __strict_doc_fields guard to propagate into user function")
		}
		// 4. Directly verify evalUserFuncCallRound59 sees all 9 guard keys inside fnParams (including bool mode flags).
		budget := newEvalBudget(nil)
		fn := &painlessUserFunc{
			name:       "checkGuards",
			paramNames: nil,
			body:       "ctx._routing = 'new_r'; return 1;",
		}
		budget.userFuncOverloads = map[string]map[int]*painlessUserFunc{
			"checkGuards": {0: fn},
		}
		p4 := map[string]any{
			"__eval_budget":               budget,
			"_ctx_routing":                "orig_r",
			"__disallow_update_create_op": true,
			"__forbid_metadata_routing":   true,
			"__allow_create_op":           false,
			"__strict_doc_fields":         map[string]bool{"allowed": true},
			"__strict_doc_mapping":        true,
			"__disabled_doc_values":       map[string]string{"secret": "disabled"},
			"__disabled_fields_api":       map[string]string{"secret_f": "disabled"},
			"__upsert_forbid_routing":     true,
			"__upsert_insert_mode":        true,
		}
		// Verify __forbid_metadata_routing / __upsert_insert_mode prevents ctx.routing mutation inside fn.
		_, _, err := evalUserFuncCallRound59("checkGuards", "", nil, map[string]any{}, p4, budget, 0)
		if err == nil {
			t.Fatal("expected __upsert_insert_mode / __forbid_metadata_routing to propagate into user function and block ctx.routing mutation")
		}
		// Also verify __disallow_update_create_op and __allow_create_op are not directly readable from user functions.
		fnCreate := &painlessUserFunc{
			name:       "setOp",
			paramNames: nil,
			body:       "return __disallow_update_create_op;",
		}
		budget.userFuncOverloads["setOp"] = map[int]*painlessUserFunc{0: fnCreate}
		if got, _, err := evalUserFuncCallRound59("setOp", "", nil, map[string]any{}, p4, budget, 0); err != nil || got != nil {
			t.Fatalf("expected bare read of __disallow_update_create_op to return (nil, nil), got (%#v, %v)", got, err)
		}
	})

	t.Run("ctx_meta_not_copied_when_shadowed", func(t *testing.T) {
		t.Parallel()
		budget := newEvalBudget(nil)
		fn := &painlessUserFunc{
			name:       "shadowMeta",
			paramNames: []string{"_ctx_op"},
			body:       "return 1;",
		}
		budget.userFuncOverloads = map[string]map[int]*painlessUserFunc{
			"shadowMeta": {1: fn},
		}
		params := map[string]any{"__eval_budget": budget, "_ctx_op": "index"}
		if _, _, err := evalUserFuncCallRound59("shadowMeta", "'delete'", []string{"'delete'"}, map[string]any{}, params, budget, 0); err == nil {
			t.Fatal("expected _ctx_op parameter to be rejected")
		}
		if params["_ctx_op"] != "index" {
			t.Fatalf("caller _ctx_op mutated: got %v, want index", params["_ctx_op"])
		}
	})
}

func TestRound93_CatchAndForEachRejectInternalBindings(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"__eval_budget", "__script_locals", "_ctx_op", "_source"} {
		trySrc := "try { throw new RuntimeException('boom'); } catch (Exception " + bad + ") { return 1; } return 0;"
		if _, err := Eval(map[string]any{}, trySrc, map[string]any{}); err == nil || !strings.Contains(err.Error(), "internal params key") {
			t.Fatalf("catch (%s): expected internal key error, got %v", bad, err)
		}
		forSrc := "for (def " + bad + " : [1, 2]) { return 1; } return 0;"
		if _, err := Eval(map[string]any{}, forSrc, map[string]any{}); err == nil || !strings.Contains(err.Error(), "internal params key") {
			t.Fatalf("for-each (%s): expected internal key error, got %v", bad, err)
		}
	}
}

func TestRound93_StreamCollectorLambdasRejectInternalParams(t *testing.T) {
	t.Parallel()

	scripts := []string{
		`return [1, 2].stream().reduce((__eval_budget, x) -> x).orElse(0);`,
		`return [1, 2].stream().collect(Collectors.summingInt(__eval_budget -> 1));`,
		`return [1, 2].stream().collect(Collectors.toMap(__eval_budget -> 'k', v -> v));`,
		`return [1, 2].stream().collect(Collectors.toMap(k -> k, __eval_budget -> 1));`,
		`return [1, 2].stream().collect(Collectors.toMap(k -> 'dup', v -> v, (__eval_budget, b) -> b));`,
		`return [1, 2].stream().collect(Collectors.groupingBy(__eval_budget -> 'g'));`,
		`return [1, 2].stream().collect(Collectors.partitioningBy(__eval_budget -> true));`,
		`return [1, 2].stream().collect(Collectors.collectingAndThen(Collectors.toList(), __eval_budget -> 1));`,
		`return [1, 2].stream().collect(Collectors.reducing(0, __eval_budget -> 1, (a, b) -> a + b));`,
		`return [1, 2].stream().collect(Collectors.reducing(0, (__eval_budget, b) -> b));`,
		`return [1, 2].stream().collect(Collectors.mapping(__eval_budget -> 1, Collectors.toList()));`,
		`return [1, 2].stream().collect(Collectors.filtering(__eval_budget -> true, Collectors.toList()));`,
		`return [1, 2].stream().collect(Collectors.flatMapping(__eval_budget -> [1], Collectors.toList()));`,
		`return [1, 2].stream().collect(Collectors.teeing(Collectors.counting(), Collectors.counting(), (__eval_budget, b) -> b));`,
		`return Stream.iterate(0, __eval_budget -> __eval_budget + 1).limit(2).collect(Collectors.toList());`,
		`return Stream.iterate(0, __eval_budget -> __eval_budget < 2, x -> x + 1).collect(Collectors.toList());`,
	}
	for _, src := range scripts {
		if _, err := Eval(map[string]any{}, src, map[string]any{}); err == nil || !strings.Contains(err.Error(), "internal params key") {
			t.Fatalf("script %q: expected internal key rejection, got %v", src, err)
		}
	}
}

func TestRound93_LambdaLiteralAndInvokeRejectInternalParams(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"__eval_budget -> 1", "(__eval_budget) -> 1", "(int _ctx_op) -> 1"} {
		if _, ok := tryParseTopLevelLambdaOrMethodRefRound60(nil, bad, nil); ok {
			t.Fatalf("tryParseTopLevelLambdaOrMethodRefRound60(%q): expected rejection", bad)
		}
	}

	budget := newEvalBudget(nil)
	pl := &PainlessLambda{
		ParamNames: []string{"__eval_budget"},
		Body:       "1",
		Captured:   map[string]any{"__eval_budget": budget},
	}
	if _, err := pl.Invoke([]any{1}, nil, map[string]any{"__eval_budget": budget}, 0); err == nil || !strings.Contains(err.Error(), "internal params key") {
		t.Fatalf("Invoke: expected internal key rejection, got %v", err)
	}

	// Verify InvokeWithArgExprs registers its scope map in budget.scopeMaps.
	budget2 := newEvalBudget(nil)
	plOK := &PainlessLambda{
		ParamNames: []string{"x"},
		Body:       "x + 1",
		Captured:   map[string]any{"__eval_budget": budget2},
	}
	got, err := plOK.Invoke([]any{int64(41)}, nil, map[string]any{"__eval_budget": budget2}, 0)
	if err != nil || got != int64(42) {
		t.Fatalf("Invoke valid lambda: got %#v, err=%v", got, err)
	}
	if len(budget2.scopeMaps) == 0 {
		t.Fatal("expected InvokeWithArgExprs to register scope map in budget.scopeMaps")
	}
}

func TestRound93_UserClassCtorAndMethodRejectInternalParams(t *testing.T) {
	t.Parallel()

	budget := newEvalBudget(nil)
	params := map[string]any{"__eval_budget": budget}

	parentCls := &painlessUserClass{
		name: "Base",
		constructors: []*painlessUserFunc{
			{name: "Base", paramNames: []string{}, body: ""},
		},
	}

	// 1. this(...) delegation ctor scope
	clsThis := &painlessUserClass{
		name: "ThisBad",
		constructors: []*painlessUserFunc{
			{name: "ThisBad", paramNames: []string{}, body: ""},
			{name: "ThisBad", paramNames: []string{"__eval_budget"}, body: "this();"},
		},
	}
	uo := &painlessUserObject{class: clsThis, fields: map[string]any{}}
	if err := runUserClassConstructorChainPainless(uo, clsThis, []any{1}, map[string]any{}, params, 0); err == nil || !strings.Contains(err.Error(), "internal params key") {
		t.Fatalf("this() ctor: expected internal key rejection, got %v", err)
	}

	// 2. super(...) delegation ctor scope
	clsSuper := &painlessUserClass{
		name:   "SuperBad",
		parent: parentCls,
		constructors: []*painlessUserFunc{
			{name: "SuperBad", paramNames: []string{"__eval_budget"}, body: "super();"},
		},
	}
	uo2 := &painlessUserObject{class: clsSuper, fields: map[string]any{}}
	if err := runUserClassConstructorChainPainless(uo2, clsSuper, []any{1}, map[string]any{}, params, 0); err == nil || !strings.Contains(err.Error(), "internal params key") {
		t.Fatalf("super() ctor: expected internal key rejection, got %v", err)
	}

	// 3. normal ctor body scope
	clsBody := &painlessUserClass{
		name: "BodyBad",
		constructors: []*painlessUserFunc{
			{name: "BodyBad", paramNames: []string{"__eval_budget"}, body: "return;"},
		},
	}
	uo3 := &painlessUserObject{class: clsBody, fields: map[string]any{}}
	if err := runUserClassConstructorChainPainless(uo3, clsBody, []any{1}, map[string]any{}, params, 0); err == nil || !strings.Contains(err.Error(), "internal params key") {
		t.Fatalf("ctor body: expected internal key rejection, got %v", err)
	}

	// 4. user class method scope
	clsMethod := &painlessUserClass{
		name: "MethodBad",
		methods: map[string][]*painlessUserFunc{
			"bad": {{name: "bad", paramNames: []string{"__eval_budget"}, body: "return 1;"}},
		},
	}
	uo4 := &painlessUserObject{class: clsMethod, fields: map[string]any{}}
	if _, err := evalUserClassMethodWithArgsPainless(uo4, clsMethod, "bad", []any{1}, false, map[string]any{}, params, 0); err == nil || !strings.Contains(err.Error(), "internal params key") {
		t.Fatalf("method: expected internal key rejection, got %v", err)
	}
}

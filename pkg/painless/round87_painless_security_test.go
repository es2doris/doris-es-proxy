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

func TestRound87SafePainlessSprintfSecurity(t *testing.T) {
	t.Parallel()

	// P0-1: Cyclic container passed to %v must terminate safely via FormatValueSafe.
	cyc := []any{nil}
	cyc[0] = cyc
	gotCyc, err := safePainlessSprintfR77("%v", []any{cyc})
	if err != nil {
		t.Fatalf("expected cycle-safe output, got err: %v", err)
	}
	if !strings.Contains(gotCyc, "(this Collection)") {
		t.Fatalf("expected cycle marker in %q", gotCyc)
	}

	// P0-1: Exponential shared DAG passed to %v and hasMidSpecIndex path must stay bounded.
	dag := []any{"leaf"}
	for i := 0; i < 30; i++ {
		dag = []any{dag, dag}
	}
	gotDAG, err := safePainlessSprintfR77("%v", []any{dag})
	if err != nil {
		t.Fatalf("expected DAG-safe output, got err: %v", err)
	}
	if len(gotDAG) > MaxPainlessStringBytes {
		t.Fatalf("DAG output exceeded max bytes: %d", len(gotDAG))
	}

	// P0-1: hasMidSpecIndex path must also sanitize cyclic containers before fmt.Sprintf.
	gotMid, err := safePainlessSprintfR77("%.[1]s %v", []any{"hello", cyc})
	if err != nil {
		t.Fatalf("expected mid-spec-index cycle-safe output, got err: %v", err)
	}
	if !strings.Contains(gotMid, "(this Collection)") {
		t.Fatalf("expected cycle marker on hasMidSpecIndex path, got %q", gotMid)
	}

	// P0-1: Scalar verbs must keep working identically.
	gotScalar, err := safePainlessSprintfR77("%s-%d-%.2f-%x-%t", []any{"ok", int64(7), 3.14159, int64(255), true})
	if err != nil || gotScalar != "ok-7-3.14-ff-true" {
		t.Fatalf("scalar format mismatch: got %q err=%v", gotScalar, err)
	}

	// P0-1: String.format charges evalBudget allocation.
	bParams := map[string]any{}
	exhaustedParams := map[string]any{"s": strings.Repeat("a", 1000)}
	getOrInitEvalBudget(exhaustedParams).pinnedElements = MaxPinnedElements
	if _, err := evalRHSExprDepth(nil, `String.format("%s", params.s)`, exhaustedParams, 0); err == nil {
		t.Fatal("expected String.format allocation budget error")
	}
	if _, err := Eval(nil, `return String.format("%s", "hello");`, bParams); err != nil {
		t.Fatalf("unexpected String.format error: %v", err)
	}
}

func TestRound87ParamsInternalKeyProtection(t *testing.T) {
	t.Parallel()

	// P0-2: Direct mutations of internal params keys must fail with IllegalArgumentException.
	attacks := []string{
		`params.put('__eval_budget', null);`,
		`params.putAll(['__eval_budget': null]);`,
		`params.putIfAbsent('__eval_budget', null);`,
		`params.remove('__eval_budget');`,
		`params.remove('__eval_budget', null);`,
		`params['__eval_budget'] = null;`,
		`params.__eval_budget = null;`,
		`params.put('_ctx_op', 'delete');`,
		`params.put('__readonly_ctx_meta', false);`,
		`def x = params.put('__eval_budget', null);`,
		`def x = params.putIfAbsent('__eval_budget', null);`,
		`def x = params.remove('__eval_budget');`,
		`def x = params.putAll(['__eval_budget': null]);`,
		`def p = params; p.put('__eval_budget', null);`,
	}
	for _, script := range attacks {
		_, err := Eval(map[string]any{"a": 1}, script, map[string]any{"ok": "yes"})
		if err == nil {
			t.Fatalf("expected error for internal params tampering script: %s", script)
		}
		if !strings.Contains(err.Error(), "internal params key") {
			t.Fatalf("expected internal params key error for %q, got: %v", script, err)
		}
	}

	// P0-2: ApplyUpdate must filter internal keys from req.Script.Params.
	out, err := ApplyUpdate(json.RawMessage(`{"x":1}`), &UpdateRequest{
		AllowMetaMutation: false,
		Script: &ScriptSpec{
			Source: `ctx._source.hasReadonly = params.containsKey('__readonly_ctx_meta'); ctx._source.hasCustom = params.containsKey('custom');`,
			Params: map[string]any{
				"__eval_budget":       "spoofed",
				"__readonly_ctx_meta": false,
				"_ctx_op":             "delete",
				"custom":              "ok",
			},
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdate failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if doc["hasCustom"] != true {
		t.Fatalf("expected custom param to be preserved, got doc=%v", doc)
	}
	// Verify __readonly_ctx_meta was still enforced (cannot modify ctx._id).
	if _, err := ApplyUpdate(json.RawMessage(`{"x":1}`), &UpdateRequest{
		AllowMetaMutation: false,
		Script: &ScriptSpec{
			Source: `ctx._id = 'hacked';`,
			Params: map[string]any{
				"__readonly_ctx_meta": false,
				"__is_update_doc":     false,
			},
		},
	}); err == nil {
		t.Fatal("expected readonly ctx._id guard to hold even with spoofed Script.Params")
	}
}

func TestRound87ProcessorsConvertCycleAndDAG(t *testing.T) {
	t.Parallel()

	// P0-3: Cyclic slice must return ErrSelfReferencingIterable.
	cyc := []any{nil}
	cyc[0] = cyc
	_, err := evalProcessorsStaticRound60("convert", []string{"params.c", "'string'"}, []any{cyc, "string"}, nil, map[string]any{"c": cyc})
	if !errors.Is(err, ErrSelfReferencingIterable) {
		t.Fatalf("expected ErrSelfReferencingIterable for cyclic Processors.convert, got: %v", err)
	}

	// P0-3: Shared diamond DAG must hit walk/alloc budget quickly instead of exploding.
	dag := []any{"1"}
	for i := 0; i < 25; i++ {
		dag = []any{dag, dag}
	}
	if _, err := evalProcessorsStaticRound60("convert", []string{"params.d", "'integer'"}, []any{dag, "integer"}, nil, map[string]any{"d": dag}); err == nil {
		t.Fatal("expected error for DAG Processors.convert")
	}
}

func TestRound87AppendAndAddAllBounds(t *testing.T) {
	t.Parallel()

	// P0-4: Processors.append rejects exceeding MaxPainlessSliceItems.
	half := make([]any, MaxPainlessSliceItems/2+1)
	if _, err := evalProcessorsStaticRound60("append", []string{"params.a", "params.b"}, []any{half, half}, nil, map[string]any{"a": half, "b": half}); err == nil {
		t.Fatal("expected Processors.append overflow error")
	}

	// P0-4: Collections.addAll rejects doubling beyond MaxPainlessSliceItems.
	if _, err := Eval(nil, `Collections.addAll(params.a, params.b);`, map[string]any{"a": half, "b": half}); err == nil {
		t.Fatal("expected Collections.addAll overflow error")
	}
}

func TestRound87JSONLoadAndProcessorsJSONBounds(t *testing.T) {
	t.Parallel()

	// P1-5: Json.load rejects oversized input string.
	bigJSON := `"` + strings.Repeat("a", MaxPainlessStringBytes+1) + `"`
	if _, err := Eval(nil, `return Json.load(params.s);`, map[string]any{"s": bigJSON}); err == nil {
		t.Fatal("expected Json.load oversized input error")
	}

	// P1-5: Json.load rejects array exceeding MaxPainlessSliceItems.
	bigArr := "[" + strings.Repeat("1,", MaxPainlessSliceItems+1) + "1]"
	if _, err := Eval(nil, `return Json.load(params.s);`, map[string]any{"s": bigArr}); err == nil {
		t.Fatal("expected Json.load oversized array error")
	}

	// P1-5: Processors.json rejects oversized input string and oversized array.
	if _, err := evalProcessorsStaticRound60("json", []string{"params.s"}, []any{bigJSON}, nil, map[string]any{"s": bigJSON}); err == nil {
		t.Fatal("expected Processors.json oversized input error")
	}
	if _, err := evalProcessorsStaticRound60("json", []string{"params.s"}, []any{bigArr}, nil, map[string]any{"s": bigArr}); err == nil {
		t.Fatal("expected Processors.json oversized array error")
	}
}

func TestRound87StringBuilderAndStringReplaceBounds(t *testing.T) {
	t.Parallel()

	// P1-6: StringBuilder.setLength with multi-byte UTF-8 content must check byte length (not rune count).
	// Each emoji/CJK char is 3-4 UTF-8 bytes.
	mb := strings.Repeat("é", 100) // 100 runes, 200 UTF-8 bytes
	sb := &painlessStringBuilder{buf: mb}
	// Request length = MaxPainlessStringBytes - 50 -> total UTF-8 bytes = 200 + (Max-50-100) = Max+50 > Max!
	targetLen := int64(MaxPainlessStringBytes - 50)
	if _, err := evalRHSExprDepth(nil, `params.sb.setLength(params.n)`, map[string]any{"sb": sb, "n": targetLen}, 0); err == nil {
		t.Fatal("expected StringBuilder.setLength UTF-8 byte overflow error")
	}
	if sb.buf != mb {
		t.Fatal("expected StringBuilder buffer to remain unmodified on overflow error")
	}

	// P1-6: StringBuilder.append / insert / replace reject exceeding MaxPainlessStringBytes.
	fullSB := &painlessStringBuilder{buf: strings.Repeat("a", MaxPainlessStringBytes)}
	if _, err := evalRHSExprDepth(nil, `params.sb.append('x')`, map[string]any{"sb": fullSB}, 0); err == nil {
		t.Fatal("expected StringBuilder.append overflow error")
	}
	if _, err := evalRHSExprDepth(nil, `params.sb.insert(0, 'x')`, map[string]any{"sb": fullSB}, 0); err == nil {
		t.Fatal("expected StringBuilder.insert overflow error")
	}
	if _, err := evalRHSExprDepth(nil, `params.sb.replace(0, 1, 'xx')`, map[string]any{"sb": fullSB}, 0); err == nil {
		t.Fatal("expected StringBuilder.replace overflow error")
	}

	// P1-6: String.replace charges allocation budget.
	repParams := map[string]any{"s": strings.Repeat("a", 1000)}
	getOrInitEvalBudget(repParams).pinnedElements = MaxPinnedElements
	if _, err := evalRHSExprDepth(nil, `params.s.replace('a', 'bb')`, repParams, 0); err == nil {
		t.Fatal("expected String.replace allocation budget error")
	}
}

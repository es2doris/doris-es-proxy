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
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRound83_Painless_CyclicContainersNoStackOverflow(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		script    string
		allowMeta bool
		wantErr   bool
	}{
		{
			name:   "cyclic_list_trim",
			script: `List l = []; l.add(l); return l.trim();`,
		},
		{
			name:   "cyclic_map_trim",
			script: `Map m = [:]; m.put('self', m); return m.trim();`,
		},
		{
			name:    "cyclic_list_debug_explain",
			script:  `List l = []; l.add(l); Debug.explain(l);`,
			wantErr: true,
		},
		{
			name:    "cyclic_map_debug_explain",
			script:  `Map m = [:]; m.put('self', m); Debug.explain(m);`,
			wantErr: true,
		},
		{
			name:   "cyclic_list_map_key_index",
			script: `List l = []; l.add(l); Map m = [:]; m[l] = 1; return m.size();`,
		},
		{
			name:   "cyclic_map_map_key_index",
			script: `Map k = [:]; k.put('s', k); Map m = [:]; m[k] = 1; return m.size();`,
		},
		{
			name:    "cyclic_list_throw_runtime_exception",
			script:  `List l = []; l.add(l); throw new RuntimeException(l);`,
			wantErr: true,
		},
		{
			name:    "cyclic_map_throw_runtime_exception",
			script:  `Map m = [:]; m.put('s', m); throw new RuntimeException(m);`,
			wantErr: true,
		},
		{
			name:   "ctx_op_self_assign",
			script: `ctx.op = ctx; return 'ok';`,
		},
		{
			name:      "ctx_id_self_assign",
			script:    `ctx._id = ctx; return 'ok';`,
			allowMeta: true,
		},
		{
			name:    "cyclic_list_integer_parse_int",
			script:  `List l = []; l.add(l); return Integer.parseInt(l);`,
			wantErr: true,
		},
		{
			name:    "cyclic_map_integer_parse_int",
			script:  `Map m = [:]; m.put('s', m); return Integer.parseInt(m);`,
			wantErr: true,
		},
		{
			name:   "cyclic_list_collectors_joining",
			script: `List l = []; l.add(l); return ['a', 'b'].stream().collect(Collectors.joining(l));`,
		},
		{
			name:   "cyclic_map_collectors_joining",
			script: `Map m = [:]; m.put('s', m); return ['a', 'b'].stream().collect(Collectors.joining(m));`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := &UpdateRequest{
				Doc:               map[string]any{"x": 1},
				Script:            &ScriptSpec{Source: tc.script},
				AllowMetaMutation: tc.allowMeta,
				MetaID:            "doc1",
			}
			// Run via ApplyUpdate for ctx.* cases and Eval for standalone scripts.
			if strings.HasPrefix(tc.name, "ctx_") {
				_, err := ApplyUpdate(json.RawMessage(`{"x":1}`), req)
				if err != nil && !tc.wantErr {
					t.Logf("%s returned bounded error: %v", tc.name, err)
				}
				return
			}
			got, err := Eval(map[string]any{"x": 1}, tc.script, nil)
			if tc.wantErr && err == nil {
				t.Fatalf("%s: expected error, got %v", tc.name, got)
			}
			if !tc.wantErr && err != nil {
				t.Logf("%s returned bounded error: %v", tc.name, err)
			}
			if s, ok := got.(string); ok && len(s) > MaxPainlessStringBytes+64 {
				t.Fatalf("%s: output length %d exceeds bound", tc.name, len(s))
			}
		})
	}
}

func TestRound83_Painless_UserObjectStringerAndRecursiveToString(t *testing.T) {
	t.Parallel()

	t.Run("self_returning_toString_no_recursion", func(t *testing.T) {
		t.Parallel()
		got, err := Eval(nil, `
			class A { Object toString() { return this; } }
			A a = new A();
			return a.toString();
		`, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		uo, ok := got.(*painlessUserObject)
		if !ok {
			t.Fatalf("expected *painlessUserObject, got %T (%v)", got, got)
		}
		if s := uo.String(); !strings.HasPrefix(s, "A@0x") {
			t.Fatalf("expected pointer identity string A@0x..., got %q", s)
		}
		if s := fmt.Sprintf("%v", uo); !strings.HasPrefix(s, "A@0x") {
			t.Fatalf("expected fmt %%v to return A@0x..., got %q", s)
		}
		if s := FormatValueSafe(uo); !strings.HasPrefix(s, "A@0x") {
			t.Fatalf("expected FormatValueSafe to return A@0x..., got %q", s)
		}
	})

	t.Run("self_returning_toString_concat_and_valueOf", func(t *testing.T) {
		t.Parallel()
		got, err := Eval(nil, `
			class A { Object toString() { return this; } }
			A a = new A();
			return [("" + a), String.valueOf(a)];
		`, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		arr, ok := got.([]any)
		if !ok || len(arr) != 2 {
			t.Fatalf("expected 2-element slice, got %#v", got)
		}
		for i, el := range arr {
			s, isStr := el.(string)
			if !isStr || !strings.HasPrefix(s, "A@0x") {
				t.Fatalf("arr[%d]: expected A@0x..., got %#v", i, el)
			}
		}
	})

	t.Run("self_concat_toString_hits_depth_limit", func(t *testing.T) {
		t.Parallel()
		_, err := Eval(nil, `
			class A { String toString() { return "" + this; } }
			A a = new A();
			return "" + a;
		`, nil)
		if err == nil {
			t.Fatal("expected recursion/budget error for self-concatenating toString()")
		}
	})

	t.Run("mutually_recursive_toString_hits_depth_limit", func(t *testing.T) {
		t.Parallel()
		_, err := Eval(nil, `
			class A {
				def other;
				String toString() { return this.other.toString(); }
			}
			class B {
				def other;
				String toString() { return this.other.toString(); }
			}
			A a = new A();
			B b = new B();
			a.other = b;
			b.other = a;
			return a.toString();
		`, nil)
		if err == nil {
			t.Fatal("expected recursion/budget error for mutually recursive toString()")
		}
	})
}

func TestRound83_Painless_SharedDAGWalkBudget(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		script string
	}{
		{
			name: "dag30_toString",
			script: `
				def a = ["x"];
				for (int i = 0; i < 30; i++) { a = [a, a]; }
				return a.toString();
			`,
		},
		{
			name: "dag30_arrays_deepToString",
			script: `
				def a = ["x"];
				for (int i = 0; i < 30; i++) { a = [a, a]; }
				return Arrays.deepToString(a);
			`,
		},
		{
			name: "dag30_hashCode",
			script: `
				def a = ["x"];
				for (int i = 0; i < 30; i++) { a = [a, a]; }
				return a.hashCode();
			`,
		},
		{
			name: "dag30_equals_distinct",
			script: `
				def a = ["x"];
				def b = ["x"];
				for (int i = 0; i < 30; i++) { a = [a, a]; b = [b, b]; }
				return a.equals(b);
			`,
		},
		{
			name: "dag30_equals_self",
			script: `
				def a = ["x"];
				for (int i = 0; i < 30; i++) { a = [a, a]; }
				return a.equals(a);
			`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			got, err := Eval(nil, tc.script, nil)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("%s failed: %v (elapsed %v)", tc.name, err, elapsed)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("%s took %v (expected < 500ms)", tc.name, elapsed)
			}
			if s, ok := got.(string); ok && len(s) > MaxPainlessStringBytes+64 {
				t.Fatalf("%s output length %d exceeds MaxPainlessStringBytes", tc.name, len(s))
			}
			t.Logf("%s completed in %v", tc.name, elapsed)
		})
	}
}

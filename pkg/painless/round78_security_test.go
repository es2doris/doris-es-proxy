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

func TestRound78_Sec_UserClassEqualsRecursionAndBudgetBounds(t *testing.T) {
	t.Parallel()

	// Recursive equals() via Objects.equals, list.contains, and == must fail bounded without stack overflow.
	scripts := []string{
		`class SelfEq { public boolean equals(Object o) { return Objects.equals(this, o); } } SelfEq a = new SelfEq(); SelfEq b = new SelfEq(); return a.equals(b);`,
		`class LoopEq { public boolean equals(Object o) { List xs = [this]; return xs.contains(o); } } LoopEq a = new LoopEq(); LoopEq b = new LoopEq(); return Objects.equals(a, b);`,
		`class ValEq { public boolean equals(Object o) { return this == o; } } ValEq a = new ValEq(); ValEq b = new ValEq(); return a.equals(b);`,
	}
	for _, sc := range scripts {
		_, err := Eval(nil, sc, nil)
		if err == nil || (!strings.Contains(err.Error(), "recursion") && !strings.Contains(err.Error(), "step")) {
			t.Fatalf("expected recursion/budget error for recursive equals script, got %v", err)
		}
	}

	// Valid bounded equals() continues to work cleanly.
	val, err := Eval(nil, `
		class Pair {
			int v;
			Pair(int x) { this.v = x; }
			boolean equals(def o) { return o instanceof Pair && o.v == this.v; }
		}
		Pair p1 = new Pair(7);
		Pair p2 = new Pair(7);
		return Objects.equals(p1, p2) && (p1 == p2);
	`, nil)
	if err != nil || val != true {
		t.Fatalf("expected valid user class equals() == true, got val=%v err=%v", val, err)
	}
}

func TestRound78_Sec_RegexReplacementExpansionAndSliceOOMBounds(t *testing.T) {
	t.Parallel()

	bigMatch := strings.Repeat("a", 50000)
	bigRepl := strings.Repeat("$0", 25) // 25 * 50KB > MaxPainlessStringBytes (1MB)

	oomScripts := []string{
		`/a+/.matcher(params.in).replaceAll(params.rep)`,
		`/a+/.matcher(params.in).replaceFirst(params.rep)`,
		`/a+/.matcher(params.in).replaceAll(m -> params.rep)`,
		`return params.over10k.getBytes();`,
		`return params.over10k.getBytes('UTF-16BE');`,
		`return params.over10kComma.splitOnToken(',');`,
		`return params.over10k.toCharArray();`,
		`return params.over10k.chars().count();`,
		`return params.over10k.codePoints().count();`,
		`return params.over10kLines.lines();`,
		`return params.over10kLines.lines().stream().count();`,
	}
	params := map[string]any{
		"in":           bigMatch,
		"rep":          bigRepl,
		"over10k":      strings.Repeat("x", MaxPainlessSliceItems+5),
		"over10kComma": strings.Repeat("a,", MaxPainlessSliceItems+5),
		"over10kLines": strings.Repeat("line\n", MaxPainlessSliceItems+5),
	}
	for _, sc := range oomScripts {
		_, err := Eval(nil, sc, params)
		if err == nil {
			t.Fatalf("expected OOM/length bound error for script %q, got nil", sc)
		}
	}
}

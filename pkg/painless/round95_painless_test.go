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
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound95_Security_ResolveParamPathBlocksInternalKeys(t *testing.T) {
	t.Parallel()

	params := map[string]any{
		"__eval_budget":          &evalBudget{},
		"__explicit_params_keys": map[string]bool{"alias": true, "safe": true},
		"safe":                   "ok",
		"localVar":               "local-ok",
		"nested": map[string]any{
			"__secret": "hidden",
			"ok":       "visible",
		},
	}
	params["alias"] = params

	// Bare internal key blocked at i == 0.
	if got := resolveParamPath(params, []string{"__eval_budget"}); got != nil {
		t.Fatalf("expected nil for bare __eval_budget, got %#v", got)
	}
	// Aliased internal key blocked at i > 0.
	if got := resolveParamPath(params, []string{"alias", "__eval_budget"}); got != nil {
		t.Fatalf("expected nil for aliased __eval_budget, got %#v", got)
	}
	if got := resolveParamPath(params, []string{"alias", "localVar"}); got != nil {
		t.Fatalf("expected nil for aliased non-explicit key localVar, got %#v", got)
	}
	if got := resolveParamPath(params, []string{"nested", "__secret"}); got != nil {
		t.Fatalf("expected nil for nested __secret, got %#v", got)
	}
	// Flat-key fallback must also block internal keys.
	flat := map[string]any{
		"a.__secret": "hidden",
		"a.b":        "visible",
		"wrap": map[string]any{
			"a.__secret": "hidden",
			"x.y":        "visible",
		},
	}
	if got := resolveParamPath(flat, []string{"a", "__secret"}); got != nil {
		t.Fatalf("expected nil for flat-key internal segment, got %#v", got)
	}
	if got := resolveParamPath(flat, []string{"wrap", "a", "__secret"}); got != nil {
		t.Fatalf("expected nil for nested flat-key internal segment, got %#v", got)
	}
	// Valid non-internal paths and flat keys still work.
	if got := resolveParamPath(params, []string{"localVar"}); got != "local-ok" {
		t.Fatalf("expected local-ok for bare non-__* localVar, got %#v", got)
	}
	if got := resolveParamPath(params, []string{"alias", "safe"}); got != "ok" {
		t.Fatalf("expected ok for explicit aliased safe key, got %#v", got)
	}
	if got := resolveParamPath(flat, []string{"a", "b"}); got != "visible" {
		t.Fatalf("expected visible for safe flat key a.b, got %#v", got)
	}
	if got := resolveParamPath(flat, []string{"wrap", "x", "y"}); got != "visible" {
		t.Fatalf("expected visible for safe nested flat key x.y, got %#v", got)
	}
}

func TestRound95_Security_CompoundPlusEqualsBudgeted(t *testing.T) {
	t.Parallel()

	// 1. Direct script hitting cumulative string allocation cap via += (eval_stmt.go path).
	src := `
		String s = "0123456789abcdef";
		for (int i = 0; i < 50; i++) {
			s += s;
		}
		return s.length();
	`
	if _, err := Eval(map[string]any{}, src, map[string]any{}); err == nil {
		t.Fatal("expected cumulative allocation budget error for repeated s += s")
	}

	// 2. Expression-level compound += on ctx._source (eval_stmt.go / round59.go paths).
	srcCtx := `
		ctx._source.s = "0123456789abcdef";
		for (int i = 0; i < 50; i++) {
			ctx._source.s += ctx._source.s;
		}
		return ctx._source.s.length();
	`
	if _, err := Eval(map[string]any{}, srcCtx, map[string]any{}); err == nil {
		t.Fatal("expected cumulative allocation budget error for repeated ctx._source.s += ctx._source.s")
	}

	// 3. Direct evalCompoundAssignRound57Painless with exhausted budget.
	b := &evalBudget{pinnedElements: MaxPinnedElements}
	p := map[string]any{"__eval_budget": b}
	if _, err := evalCompoundAssignRound57Painless("hello", "world", "+=", "s", "'world'", "", nil, p, 0); err == nil {
		t.Fatal("expected budget error from evalCompoundAssignRound57Painless when alloc budget exhausted")
	}
	if _, err := evalCompoundAssignRound57Painless("hello", "world", "+=", "s", "'world'", "String", nil, p, 0); err == nil {
		t.Fatal("expected budget error from typed evalCompoundAssignRound57Painless when alloc budget exhausted")
	}
}

func TestRound95_Parity_UTF16StringAndStringBuilder(t *testing.T) {
	t.Parallel()

	// "a😀b" in UTF-16 code units: ['a' (0), 0xD83D (1), 0xDE00 (2), 'b' (3)], length = 4.
	script := `
		String s = "a😀b";
		StringBuilder sb = new StringBuilder(s);
		return [
			s.length(),
			sb.length(),
			s.substring(1, 3),
			sb.substring(1, 3),
			s.substring(3),
			s.charAt(0),
			s.charAt(3),
			s.codePointAt(1),
			s.codePointAt(2),
			sb.codePointAt(1),
			sb.codePointAt(2),
			s.indexOf("b"),
			s.indexOf("b", 2),
			s.indexOf("b", 4),
			s.indexOf("😀"),
			sb.indexOf("b"),
			s.lastIndexOf("b"),
			s.lastIndexOf("b", 3),
			s.lastIndexOf("😀", 1),
			s.lastIndexOf("😀", 0),
			sb.lastIndexOf("b"),
			s.indexOf(null),
			s.lastIndexOf(null),
			s.startsWith(null)
		];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok || len(got) != 24 {
		t.Fatalf("unexpected result %#v", res)
	}
	want := []any{
		int64(4), int64(4),
		"😀", "😀", "b",
		"a", "b",
		int64(0x1F600), int64(0xDE00),
		int64(0x1F600), int64(0xDE00),
		int64(3), int64(3), int64(-1), int64(1), int64(3),
		int64(3), int64(3), int64(1), int64(-1), int64(3),
		int64(-1), int64(-1), false,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %T(%#v), want %T(%#v)", i, got[i], got[i], want[i], want[i])
		}
	}

	// StringBuilder.setCharAt UTF-16 valid index.
	resSB, err := Eval(map[string]any{}, `def sb = new StringBuilder("a😀b"); sb.setCharAt(3, 'Z'); return sb.toString();`, map[string]any{})
	if err != nil || resSB != "a😀Z" {
		t.Fatalf("setCharAt valid UTF-16 index: got (%#v, %v), want a😀Z", resSB, err)
	}

	// StringBuilder.setCharAt OOB throws IndexOutOfBoundsException.
	for _, badIdx := range []string{"-1", "4", "10"} {
		_, err := Eval(map[string]any{}, `def sb = new StringBuilder("a😀b"); sb.setCharAt(`+badIdx+`, 'Z'); return sb.toString();`, map[string]any{})
		if err == nil || !strings.Contains(err.Error(), "IndexOutOfBoundsException") {
			t.Fatalf("setCharAt(%s): expected IndexOutOfBoundsException, got %v", badIdx, err)
		}
	}

	// Error propagation in setCharAt, indexOf, and lastIndexOf.
	for _, errScript := range []string{
		`def sb = new StringBuilder("abc"); sb.setCharAt(1 / 0, 'Z');`,
		`def sb = new StringBuilder("abc"); sb.setCharAt(0, 1 / 0);`,
		`return "abc".indexOf(1 / 0, 0);`,
		`return "abc".indexOf("a", 1 / 0);`,
		`return "abc".lastIndexOf(1 / 0, 2);`,
		`return "abc".lastIndexOf("a", 1 / 0);`,
	} {
		if _, err := Eval(map[string]any{}, errScript, map[string]any{}); err == nil {
			t.Fatalf("expected error propagated for %q", errScript)
		}
	}
}

func TestRound95_Parity_DTFNanoRegex(t *testing.T) {
	t.Parallel()

	layout := "2006-01-02T15:04:05.999999999-" + painlessDayOfYear1TokenR89
	pat, grp, kind, _, ok := buildPainlessSentinelRegexR94(layout)
	if !ok || kind != "doy1" || grp != 1 {
		t.Fatalf("unexpected sentinel regex result: pat=%q grp=%d kind=%q ok=%v", pat, grp, kind, ok)
	}
	if !strings.Contains(pat, `\d{1,9}`) {
		t.Fatalf("expected \\d{1,9} in sentinel regex for 999999999, got %q", pat)
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		t.Fatalf("failed to compile sentinel regex %q: %v", pat, err)
	}
	if !re.MatchString("2026-03-04T12:34:56.123456-63") {
		t.Fatalf("sentinel regex %q failed to match valid nanosecond timestamp", pat)
	}
	// End-to-end parse with n token alongside DOY sentinel.
	tm, err := parseTimeWithPainlessLayoutBudgetedR90(layout, "2026-03-04T12:34:56.123456789-63", time.UTC, nil)
	if err != nil {
		t.Fatalf("parseTimeWithPainlessLayoutBudgetedR90 failed: %v", err)
	}
	if tm.Nanosecond() != 123456789 {
		t.Fatalf("expected 123456789ns, got %d", tm.Nanosecond())
	}
}

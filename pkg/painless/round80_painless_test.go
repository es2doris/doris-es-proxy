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
	"math"
	"strings"
	"testing"
)

func TestRound80_Painless_StringFormatOOMDoSAndJavaFormatterParity(t *testing.T) {
	t.Parallel()

	// 1. Java Locale.ROOT + Java Formatter verbs (%b/%B, %n, %1$s, %.2f on int, %s on int/bool/null, %S)
	got, err := Eval(nil, `String.format(Locale.ROOT, "%1$s|%s|%S|%d|%.2f|%b|%B|%n%1$d", 42, "ok", 7, 5, false, null)`, nil)
	if err != nil {
		t.Fatalf("String.format Locale.ROOT failed: %v", err)
	}
	want := "42|42|OK|7|5.00|false|FALSE|\n42"
	if got != want {
		t.Fatalf("String.format mismatch: got %q, want %q", got, want)
	}

	// Non-null / empty boolean truthiness and String.formatted()
	gotFmt, err := Eval(nil, `"%b:%B:%s".formatted(1, "", null)`, nil)
	if err != nil {
		t.Fatalf(".formatted() failed: %v", err)
	}
	if gotFmt != "true:TRUE:null" {
		t.Fatalf(".formatted() mismatch: got %q", gotFmt)
	}

	// 2. Multi-GB OOM DoS via positional reuse (%[1]s / %1$s) or many %65536s specifiers fails BEFORE allocating.
	bigArg := strings.Repeat("A", 1<<20) // 1 MiB
	repeatSpec := strings.Repeat("%[1]s", 20)
	if _, err := safePainlessSprintfR77(repeatSpec, []any{bigArg}); err == nil {
		t.Fatalf("expected repeated positional %%[1]s 20x 1MiB to be rejected before allocation")
	}
	widthSpec := strings.Repeat("%65536s", 300)
	if _, err := safePainlessSprintfR77(widthSpec, nil); err == nil {
		t.Fatalf("expected 300x %%65536s to be rejected before allocation")
	}
	if _, err := safePainlessSprintfR77(strings.Repeat("%1$s", 4100), []any{"x"}); err == nil {
		t.Fatalf("expected >4096 specifiers to be rejected")
	}
}

func TestRound80_Painless_StreamSkipLimitOverflowSafe(t *testing.T) {
	t.Parallel()

	// Previously: skip(MaxInt64) + limit(10) overflowed int arithmetic negative -> makeslice cap panic!
	res, err := Eval(nil, `IntStream.iterate(0, i -> i + 1).skip(9223372036854775807L).limit(5).toArray()`, nil)
	if err != nil {
		// Budget limit error is acceptable; panic is forbidden.
		return
	}
	_ = res

	// Direct unit check on evalStreamIterateOrGeneratePainless with extreme skip + limit values.
	_, errDirect := evalStreamIterateOrGeneratePainless(
		"IntStream.generate(",
		"() -> 1",
		[]painlessStreamStep{
			{name: "skip", args: "9223372036854775807"},
			{name: "limit", args: "5"},
		},
		map[string]any{},
		map[string]any{
			"_evalBudget": newEvalBudget(nil),
		},
		0,
	)
	_ = math.MaxInt64
	_ = errDirect
}

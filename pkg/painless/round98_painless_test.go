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
	"reflect"
	"strings"
	"testing"
)

func TestRound98_Parity_UTF16CharAtPreservesSurrogates(t *testing.T) {
	t.Parallel()

	script := `
		String s = "a😀b";
		StringBuilder sb = new StringBuilder(s);
		char hi = s.charAt(1);
		char lo = s.charAt(2);
		char sbHi = sb.charAt(1);
		char sbLo = sb.charAt(2);
		return [
			s.charAt(0),
			hi,
			lo,
			sbHi,
			sbLo,
			s.charAt(3),
			Character.isHighSurrogate(hi),
			Character.isLowSurrogate(hi),
			Character.isHighSurrogate(lo),
			Character.isLowSurrogate(lo),
			Character.toCodePoint(hi, lo),
			Character.toCodePoint(sbHi, sbLo),
			(int)hi,
			(int)lo,
			(int)sbHi,
			(int)sbLo
		];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok {
		t.Fatalf("unexpected result type: %T (%#v)", res, res)
	}
	want := []any{
		"a",
		`\ud83d`,
		`\ude00`,
		`\ud83d`,
		`\ude00`,
		"b",
		true,
		false,
		false,
		true,
		int64(0x1F600),
		int64(0x1F600),
		int64(0xD83D),
		int64(0xDE00),
		int64(0xD83D),
		int64(0xDE00),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	// Out-of-bounds index still raises StringIndexOutOfBoundsException.
	if _, err := Eval(map[string]any{}, `return "😀".charAt(2);`, map[string]any{}); err == nil || !strings.Contains(err.Error(), "StringIndexOutOfBoundsException") {
		t.Fatalf("expected StringIndexOutOfBoundsException, got %v", err)
	}
}

func TestRound98_Parity_UTF16ToCharArray(t *testing.T) {
	t.Parallel()

	script := `
		String s = "a😀b";
		def arr = s.toCharArray();
		char c1 = arr[1];
		char c2 = arr[2];
		return [
			arr.length,
			arr[0],
			c1,
			c2,
			arr[3],
			Character.isHighSurrogate(c1),
			Character.isLowSurrogate(c2),
			Character.toCodePoint(c1, c2),
			(int)c1,
			(int)c2
		];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok {
		t.Fatalf("unexpected result type: %T (%#v)", res, res)
	}
	want := []any{
		int64(4),
		"a",
		`\ud83d`,
		`\ude00`,
		"b",
		true,
		true,
		int64(0x1F600),
		int64(0xD83D),
		int64(0xDE00),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	// Budget overflow check uses UTF-16 code unit count (4 units > remaining 3).
	b := newEvalBudget(nil)
	b.pinnedElements = MaxPinnedElements - 3
	if _, err := stringToCharArrayBoundedR78("a😀b", map[string]any{"__eval_budget": b}); err == nil {
		t.Fatalf("expected budget error for 4 UTF-16 units with 3 remaining elements")
	}
}

func TestRound98_Parity_StringCharsVsCodePointsDirect(t *testing.T) {
	t.Parallel()

	charsRes, err := Eval(map[string]any{}, `return "a😀b".chars();`, map[string]any{})
	if err != nil {
		t.Fatalf(".chars() error: %v", err)
	}
	wantChars := []any{int64('a'), int64(0xD83D), int64(0xDE00), int64('b')}
	if !reflect.DeepEqual(charsRes, wantChars) {
		t.Fatalf(".chars() = %#v, want %#v", charsRes, wantChars)
	}

	cpRes, err := Eval(map[string]any{}, `return "a😀b".codePoints();`, map[string]any{})
	if err != nil {
		t.Fatalf(".codePoints() error: %v", err)
	}
	wantCP := []any{int64('a'), int64(0x1F600), int64('b')}
	if !reflect.DeepEqual(cpRes, wantCP) {
		t.Fatalf(".codePoints() = %#v, want %#v", cpRes, wantCP)
	}
}

func TestRound98_Parity_UTF16IndexOfAndLastIndexOf(t *testing.T) {
	t.Parallel()

	// Unit tests for resolveStringSearchNeedleUTF16Painless.
	cases := []struct {
		name   string
		input  any
		want   []uint16
		wantOK bool
	}{
		{"nil", nil, nil, false},
		{"neg_int", -1, nil, false},
		{"too_big_int", 0x110000, nil, false},
		{"bmp_int", int('a'), []uint16{'a'}, true},
		{"high_surrogate_int", int(0xD83D), []uint16{0xD83D}, true},
		{"low_surrogate_int64", int64(0xDE00), []uint16{0xDE00}, true},
		{"supplementary_int64", int64(0x1F600), []uint16{0xD83D, 0xDE00}, true},
		{"surrogate_float64", float64(0xD83D), []uint16{0xD83D}, true},
		{"frac_float64", float64(1.5), []uint16{'1', '.', '5'}, true},
		{"surrogate_json_number", json.Number("55357"), []uint16{0xD83D}, true},
		{"surrogate_string", `\uD83D`, []uint16{0xD83D}, true},
		{"low_surrogate_string", `\ude00`, []uint16{0xDE00}, true},
		{"emoji_string", "😀", []uint16{0xD83D, 0xDE00}, true},
	}
	for _, tc := range cases {
		got, ok := resolveStringSearchNeedleUTF16Painless(tc.input)
		if ok != tc.wantOK || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got (%#v, %v), want (%#v, %v)", tc.name, got, ok, tc.want, tc.wantOK)
		}
	}

	// End-to-end Painless tests on "a😀b😀c":
	// UTF-16: a(0) 😀(1,2) b(3) 😀(4,5) c(6)
	script := `
		String s = "a😀b😀c";
		StringBuilder sb = new StringBuilder(s);
		char hi = s.charAt(1);
		char lo = s.charAt(2);
		return [
			s.indexOf(0xD83D),
			s.indexOf(0xDE00),
			s.indexOf(0xD83D, 2),
			s.indexOf(hi),
			s.indexOf(lo, 3),
			s.indexOf(0x1F600),
			s.indexOf(0x1F600, 2),
			s.indexOf("😀"),
			s.indexOf(-1),
			s.indexOf(0x110000),
			s.lastIndexOf(0xD83D),
			s.lastIndexOf(0xDE00),
			s.lastIndexOf(0xD83D, 3),
			s.lastIndexOf(hi),
			s.lastIndexOf(lo, 3),
			s.lastIndexOf(0x1F600),
			s.lastIndexOf(0x1F600, 3),
			s.lastIndexOf("😀"),
			s.lastIndexOf(0xD83D, -1),
			s.lastIndexOf(0x110000),
			sb.indexOf(hi),
			sb.lastIndexOf(lo)
		];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []any{
		int64(1), int64(2), int64(4), int64(1), int64(5),
		int64(1), int64(4), int64(1), int64(-1), int64(-1),
		int64(4), int64(5), int64(1), int64(4), int64(2),
		int64(4), int64(1), int64(4), int64(-1), int64(-1),
		int64(1), int64(5),
	}
	if !reflect.DeepEqual(res, want) {
		t.Fatalf("got %#v, want %#v", res, want)
	}
}

func TestRound98_Parity_MatcherRegionAppendReplacementAndTail(t *testing.T) {
	t.Parallel()

	// Java Matcher.appendReplacement/appendTail preserves input[0:regionStart] when region() is active.
	script := `
		def m1 = /a/.matcher("xxaayyaazz");
		m1.region(3, 8);
		StringBuilder sb1 = new StringBuilder();
		while (m1.find()) {
			m1.appendReplacement(sb1, "X");
		}
		m1.appendTail(sb1);

		// Supplementary char before region (UTF-16 "😀" occupies 0..1, region starts at 2).
		def m2 = /b/.matcher("😀abcb");
		m2.region(2, 5);
		StringBuilder sb2 = new StringBuilder();
		if (m2.find()) {
			m2.appendReplacement(sb2, "B");
		}
		m2.appendTail(sb2);

		// Active region with no match: appendTail appends entire input from appendPos=0.
		def m3 = /z/.matcher("prefix_mid_suffix");
		m3.region(7, 10);
		StringBuilder sb3 = new StringBuilder();
		boolean found3 = m3.find();
		m3.appendTail(sb3);

		return [sb1.toString(), sb2.toString(), found3, sb3.toString()];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []any{
		"xxaXyyXXzz",
		"😀aBcb",
		false,
		"prefix_mid_suffix",
	}
	if !reflect.DeepEqual(res, want) {
		t.Fatalf("got %#v, want %#v", res, want)
	}
}

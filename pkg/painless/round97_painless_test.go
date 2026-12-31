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

func TestRound97_Parity_UTF16MatcherFind(t *testing.T) {
	t.Parallel()

	// "a😀b": UTF-16 indices a(0), 😀(1,2), b(3), len=4.
	script := `
		String s = "a😀b";
		def m = /./.matcher(s);
		boolean f1 = m.find();
		String g1 = m.group();
		int e1 = m.end();

		boolean f2 = m.find(e1);
		String g2 = m.group();
		int e2 = m.end();

		boolean f3 = m.find(e2);
		String g3 = m.group();
		int e3 = m.end();

		boolean f4 = m.find(e3);
		return [f1, g1, e1, f2, g2, e2, f3, g3, e3, f4];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok || len(got) != 10 {
		t.Fatalf("unexpected result: %#v", res)
	}
	want := []any{
		true, "a", int64(1),
		true, "😀", int64(3),
		true, "b", int64(4),
		false,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %T(%#v), want %T(%#v)", i, got[i], got[i], want[i], want[i])
		}
	}

	// Mid-surrogate start index (2 inside "😀") snaps monotonically to rune start (1), consistent with utf16IndexToByteOffsetR96.
	midRes, err := Eval(map[string]any{}, `def m = /😀|b/.matcher("a😀b"); boolean ok = m.find(2); return [ok, m.group(), m.start(), m.end()];`, map[string]any{})
	if err != nil {
		t.Fatalf("mid-surrogate find failed: %v", err)
	}
	midGot, ok := midRes.([]any)
	if !ok || len(midGot) != 4 || midGot[0] != true || midGot[1] != "😀" || midGot[2] != int64(1) || midGot[3] != int64(3) {
		t.Fatalf("unexpected mid-surrogate find result: %#v", midRes)
	}

	// Out-of-bounds start indices throw IndexOutOfBoundsException.
	for _, expr := range []string{
		`return /a/.matcher("a😀b").find(-1);`,
		`return /a/.matcher("a😀b").find(5);`,
		`return /a/.matcher("😀abc").find(6);`,
	} {
		if _, err := Eval(map[string]any{}, expr, map[string]any{}); err == nil || !strings.Contains(err.Error(), "IndexOutOfBoundsException") {
			t.Fatalf("expected IndexOutOfBoundsException for %q, got %v", expr, err)
		}
	}
}

func TestRound97_Parity_UTF16StringBuilderAppendSubsequence(t *testing.T) {
	t.Parallel()

	// "😀abc": UTF-16 😀(0,1), a(2), b(3), c(4), len=5.
	// "a😀b":  UTF-16 a(0), 😀(1,2), b(3), len=4.
	script := `
		StringBuilder sb = new StringBuilder();
		sb.append("😀abc", 2, 5);
		sb.append(":");
		sb.append("a😀b", 1, 4);
		sb.append(":");
		sb.append("😀ff", 2, 4);
		sb.append(":");
		sb.append("😀ff", 2, 2);
		return sb.toString();
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res != "abc:😀b:ff:" {
		t.Fatalf("got %q, want %q", res, "abc:😀b:ff:")
	}

	// OOB indices throw IndexOutOfBoundsException (no silent clamping).
	for _, expr := range []string{
		`new StringBuilder().append("a😀b", -1, 2);`,
		`new StringBuilder().append("a😀b", 3, 2);`,
		`new StringBuilder().append("a😀b", 0, 5);`,
		`new StringBuilder().append("😀abc", 2, 6);`,
	} {
		if _, err := Eval(map[string]any{}, expr, map[string]any{}); err == nil || !strings.Contains(err.Error(), "IndexOutOfBoundsException") {
			t.Fatalf("expected IndexOutOfBoundsException for %q, got %v", expr, err)
		}
	}

	// Evaluation errors in args[1] and args[2] must propagate.
	for _, expr := range []string{
		`new StringBuilder().append("😀abc", 1/0, 3);`,
		`new StringBuilder().append("😀abc", 2, 1/0);`,
		`new StringBuilder().append("😀abc", Integer.parseInt("bad"), 3);`,
		`new StringBuilder().append("😀abc", 2, Integer.parseInt("bad"));`,
	} {
		if _, err := Eval(map[string]any{}, expr, map[string]any{}); err == nil {
			t.Fatalf("expected arg evaluation error to propagate for %q, got nil", expr)
		}
	}
}

func TestRound97_Parity_UTF16HexFormatSlices(t *testing.T) {
	t.Parallel()

	// "😀ff": UTF-16 😀(0,1), f(2), f(3), len=4.
	// "😀abc": UTF-16 😀(0,1), a(2), b(3), c(4), len=5.
	// "a😀b": UTF-16 a(0), 😀(1,2), b(3), len=4.
	script := `
		HexFormat hf = HexFormat.of();
		def p1 = hf.parseHex("😀ff", 2, 4);
		def p2 = hf.parseHex("😀ff", 2, 2);
		int d1 = HexFormat.fromHexDigits("😀ff", 2, 4);
		int d2 = HexFormat.fromHexDigits("😀abc", 2, 5);
		int d3 = hf.fromHexDigits("a😀b", 3, 4);
		long l1 = HexFormat.fromHexDigitsToLong("😀ff", 2, 4);
		long l2 = HexFormat.fromHexDigitsToLong("😀abc", 2, 5);
		long l3 = hf.fromHexDigitsToLong("a😀b", 3, 4);
		return [p1, p2, d1, d2, d3, l1, l2, l3];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok || len(got) != 8 {
		t.Fatalf("unexpected result: %#v", res)
	}
	p1, ok := got[0].([]any)
	if !ok || len(p1) != 1 || p1[0] != int64(0xff) {
		t.Fatalf("parseHex p1 = %#v, want [255]", got[0])
	}
	p2, ok := got[1].([]any)
	if !ok || len(p2) != 0 {
		t.Fatalf("parseHex p2 = %#v, want []", got[1])
	}
	wantScalars := []int64{0xff, 0xabc, 0xb, 0xff, 0xabc, 0xb}
	for i, w := range wantScalars {
		if got[i+2] != w {
			t.Errorf("scalar[%d]: got %T(%#v), want int64(%#x)", i, got[i+2], got[i+2], w)
		}
	}

	// Out-of-bounds UTF-16 ranges throw IndexOutOfBoundsException.
	for _, expr := range []string{
		`return HexFormat.of().parseHex("😀ff", -1, 4);`,
		`return HexFormat.of().parseHex("😀ff", 3, 2);`,
		`return HexFormat.of().parseHex("😀ff", 2, 5);`,
		`return HexFormat.fromHexDigits("😀ff", -1, 4);`,
		`return HexFormat.fromHexDigits("😀ff", 3, 2);`,
		`return HexFormat.fromHexDigits("😀ff", 2, 5);`,
		`return HexFormat.fromHexDigitsToLong("😀abc", -1, 5);`,
		`return HexFormat.fromHexDigitsToLong("😀abc", 4, 2);`,
		`return HexFormat.fromHexDigitsToLong("😀abc", 2, 6);`,
	} {
		_, err := Eval(map[string]any{}, expr, map[string]any{})
		if err == nil || !strings.Contains(err.Error(), "IndexOutOfBoundsException") {
			t.Fatalf("expected IndexOutOfBoundsException for %q, got %v", expr, err)
		}
	}
}

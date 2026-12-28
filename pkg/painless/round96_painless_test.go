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
	"time"
)

func TestRound96_Parity_UTF16Helpers(t *testing.T) {
	t.Parallel()

	s := "a😀𠀀b" // UTF-16: a(0), 😀(1,2), 𠀀(3,4), b(5); bytes: a(0), 😀(1..5), 𠀀(5..9), b(9..10)
	if got := utf16LenPainless(s); got != 6 {
		t.Fatalf("utf16LenPainless = %d, want 6", got)
	}
	if got := byteOffsetToUTF16IndexR96(s, -5); got != 0 {
		t.Fatalf("byteOffsetToUTF16IndexR96(-5) = %d, want 0", got)
	}
	if got := byteOffsetToUTF16IndexR96(s, 5); got != 3 {
		t.Fatalf("byteOffsetToUTF16IndexR96(5) = %d, want 3", got)
	}
	if got := byteOffsetToUTF16IndexR96(s, 99); got != 6 {
		t.Fatalf("byteOffsetToUTF16IndexR96(99) = %d, want 6", got)
	}

	if b, ok := utf16IndexToByteOffsetR96(s, -1); ok || b != 0 {
		t.Fatalf("utf16IndexToByteOffsetR96(-1) = (%d, %v), want (0, false)", b, ok)
	}
	if b, ok := utf16IndexToByteOffsetR96(s, 0); !ok || b != 0 {
		t.Fatalf("utf16IndexToByteOffsetR96(0) = (%d, %v), want (0, true)", b, ok)
	}
	if b, ok := utf16IndexToByteOffsetR96(s, 2); !ok || b != 1 {
		t.Fatalf("utf16IndexToByteOffsetR96(2 mid-surrogate) = (%d, %v), want (1, true)", b, ok)
	}
	if b, ok := utf16IndexToByteOffsetR96(s, 3); !ok || b != 5 {
		t.Fatalf("utf16IndexToByteOffsetR96(3) = (%d, %v), want (5, true)", b, ok)
	}
	if b, ok := utf16IndexToByteOffsetR96(s, 6); !ok || b != len(s) {
		t.Fatalf("utf16IndexToByteOffsetR96(6) = (%d, %v), want (%d, true)", b, ok, len(s))
	}
	if b, ok := utf16IndexToByteOffsetR96(s, 7); ok || b != len(s) {
		t.Fatalf("utf16IndexToByteOffsetR96(7) = (%d, %v), want (%d, false)", b, ok, len(s))
	}

	if sub, ok := sliceUTF16UnitsR96(s, 1, 5); !ok || sub != "😀𠀀" {
		t.Fatalf("sliceUTF16UnitsR96(1, 5) = (%q, %v), want (\"😀𠀀\", true)", sub, ok)
	}
	if _, ok := sliceUTF16UnitsR96(s, 3, 2); ok {
		t.Fatal("expected false for reversed bounds")
	}
	if _, ok := sliceUTF16UnitsR96(s, 0, 7); ok {
		t.Fatal("expected false for OOB end")
	}
}

func TestRound96_Parity_UTF16MatcherMethods(t *testing.T) {
	t.Parallel()

	// "a😀𠀀(?<num>123)b":
	// UTF-16: a(0) 😀(1,2) 𠀀(3,4) 1(5) 2(6) 3(7) b(8) -> len 9
	script := `
		String s = "a😀𠀀123b";
		def m = /(?<num>\d+)/.matcher(s);
		m.region(1, 8);
		boolean found = m.find();
		return [
			found,
			m.regionStart(),
			m.regionEnd(),
			m.start(),
			m.end(),
			m.start(1),
			m.end(1),
			m.start("num"),
			m.end("num"),
			s.substring(m.start(), m.end()),
			m.group(),
			m.reset().regionEnd()
		];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok || len(got) != 12 {
		t.Fatalf("unexpected result: %#v", res)
	}
	want := []any{
		true,
		int64(1), int64(8),
		int64(5), int64(8),
		int64(5), int64(8),
		int64(5), int64(8),
		"123", "123",
		int64(9),
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %T(%#v), want %T(%#v)", i, got[i], got[i], want[i], want[i])
		}
	}

	// Mid-surrogate region bounds should not panic or invert.
	resMid, err := Eval(map[string]any{}, `def m = /b/.matcher("a😀b"); m.region(2, 4); return [m.find(), m.start(), m.end(), m.group()];`, map[string]any{})
	if err != nil {
		t.Fatalf("mid-surrogate region failed: %v", err)
	}
	gotMid, ok := resMid.([]any)
	if !ok || gotMid[0] != true || gotMid[1] != int64(3) || gotMid[2] != int64(4) || gotMid[3] != "b" {
		t.Fatalf("unexpected mid-surrogate region result: %#v", resMid)
	}

	// OOB region throws IndexOutOfBoundsException.
	for _, expr := range []string{
		`def m = /a/.matcher("a😀b"); m.region(-1, 2);`,
		`def m = /a/.matcher("a😀b"); m.region(0, 5);`,
		`def m = /a/.matcher("a😀b"); m.region(3, 2);`,
	} {
		if _, err := Eval(map[string]any{}, expr, map[string]any{}); err == nil || !strings.Contains(err.Error(), "IndexOutOfBoundsException") {
			t.Fatalf("expected IndexOutOfBoundsException for %q, got %v", expr, err)
		}
	}

	// start()/end() before match throw IllegalStateException.
	for _, expr := range []string{
		`return /a/.matcher("a😀b").start();`,
		`return /a/.matcher("a😀b").end();`,
		`return /(a)/.matcher("a😀b").start(1);`,
	} {
		if _, err := Eval(map[string]any{}, expr, map[string]any{}); err == nil || !strings.Contains(err.Error(), "IllegalStateException") {
			t.Fatalf("expected IllegalStateException for %q, got %v", expr, err)
		}
	}
}

func TestRound96_Parity_UTF16StringRegionMatchesAndStartsWith(t *testing.T) {
	t.Parallel()

	script := `
		String s = "a😀𠀀Abc";
		return [
			s.regionMatches(5, "xAbc", 1, 3),
			s.regionMatches(true, 5, "xabc", 1, 3),
			s.regionMatches(1, "😀𠀀", 0, 4),
			s.regionMatches(1, "😀", 0, 4),
			s.regionMatches(0, "a", 0, 999999999),
			s.startsWith("𠀀A", 3),
			s.startsWith("Abc", 5),
			s.startsWith("😀", 1),
			s.startsWith("😀", 2),
			s.startsWith("a", -1),
			s.startsWith("a", 99),
			s.startsWith(null, 0)
		];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok || len(got) != 12 {
		t.Fatalf("unexpected result: %#v", res)
	}
	want := []bool{
		true, true, true, false, false,
		true, true, true, false, false, false, false,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %#v, want %v", i, got[i], want[i])
		}
	}
}

func TestRound96_Parity_UTF16StringBuilderMutationsAndErrors(t *testing.T) {
	t.Parallel()

	// "a😀𠀀b" -> UTF-16: a(0), 😀(1,2), 𠀀(3,4), b(5), len=6.
	script := `
		StringBuilder sb1 = new StringBuilder("a😀𠀀b");
		sb1.replace(3, 5, "X");
		StringBuilder sb2 = new StringBuilder("a😀𠀀b");
		sb2.insert(3, "|");
		StringBuilder sb3 = new StringBuilder("a😀𠀀b");
		sb3.delete(1, 3);
		StringBuilder sb4 = new StringBuilder("a😀𠀀b");
		sb4.deleteCharAt(5);
		StringBuilder sb5 = new StringBuilder("a😀𠀀b");
		sb5.setLength(3);
		StringBuilder sb6 = new StringBuilder("a😀b");
		sb6.setLength(6);
		return [
			sb1.toString(),
			sb2.toString(),
			sb3.toString(),
			sb4.toString(),
			sb5.toString(),
			sb6.length()
		];
	`
	res, err := Eval(map[string]any{}, script, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok || len(got) != 6 {
		t.Fatalf("unexpected result: %#v", res)
	}
	want := []any{"a😀Xb", "a😀|𠀀b", "a𠀀b", "a😀𠀀", "a😀", int64(6)}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %#v, want %#v", i, got[i], want[i])
		}
	}

	// Null replacement in StringBuilder.replace preserves non-throwing "null" contract.
	resNull, err := Eval(map[string]any{}, `def sb = new StringBuilder("a😀b"); sb.replace(1, 3, null); return sb.toString();`, map[string]any{})
	if err != nil || resNull != "anullb" {
		t.Fatalf("StringBuilder.replace null: got (%#v, %v), want \"anullb\"", resNull, err)
	}

	// Argument evaluation errors must propagate instead of being discarded.
	for _, errScript := range []string{
		`def sb = new StringBuilder("abc"); sb.replace(1 / 0, 2, "x");`,
		`def sb = new StringBuilder("abc"); sb.replace(0, 1 / 0, "x");`,
		`def sb = new StringBuilder("abc"); sb.replace(0, 1, 1 / 0);`,
		`def sb = new StringBuilder("abc"); sb.delete(1 / 0, 2);`,
		`def sb = new StringBuilder("abc"); sb.delete(0, 1 / 0);`,
		`def sb = new StringBuilder("abc"); sb.deleteCharAt(1 / 0);`,
		`def sb = new StringBuilder("abc"); sb.setLength(1 / 0);`,
		`def sb = new StringBuilder("abc"); sb.insert(1 / 0, "x");`,
		`def sb = new StringBuilder("abc"); sb.insert(0, 1 / 0);`,
	} {
		if _, err := Eval(map[string]any{}, errScript, map[string]any{}); err == nil {
			t.Fatalf("expected error propagated for %q", errScript)
		}
	}

	// Multi-byte UTF-8 setLength overflow remains enforced.
	mb := strings.Repeat("é", 100)
	sb := &painlessStringBuilder{buf: mb}
	if _, err := evalRHSExprDepth(nil, `params.sb.setLength(params.n)`, map[string]any{"sb": sb, "n": int64(MaxPainlessStringBytes - 50)}, 0); err == nil {
		t.Fatal("expected setLength UTF-8 byte overflow error")
	}
	if sb.buf != mb {
		t.Fatal("expected StringBuilder buffer unchanged after overflow error")
	}
}

func TestRound96_Parity_DateTimeFormatterFractionalAndNanos(t *testing.T) {
	t.Parallel()

	// case 'S' after '.' capped at 9 zeros.
	gotS := translateJavaDateTimePatternToGo("yyyy-MM-dd'T'HH:mm:ss.SSSSSSSSSSSS")
	if gotS != "2006-01-02T15:04:05.000000000" {
		t.Fatalf("dotted S x12 = %q, want 2006-01-02T15:04:05.000000000", gotS)
	}
	gotS3 := translateJavaDateTimePatternToGo("ss.SSS")
	if gotS3 != "05.000" {
		t.Fatalf("dotted S x3 = %q, want 05.000", gotS3)
	}

	// Un-dotted n/N must not inject a spurious '.' literal.
	for _, pat := range []string{"n", "N"} {
		gotN := translateJavaDateTimePatternToGo(pat)
		if strings.Contains(gotN, ".") {
			t.Fatalf("translateJavaDateTimePatternToGo(%q) = %q contains spurious '.'", pat, gotN)
		}
		if gotN != painlessFracSecTokenR94(9) {
			t.Fatalf("translateJavaDateTimePatternToGo(%q) = %q, want %q", pat, gotN, painlessFracSecTokenR94(9))
		}
		tm := time.Date(2026, 3, 4, 12, 34, 56, 123456789, time.UTC)
		formatted := formatTimeWithPainlessLayoutR89(tm, gotN)
		if formatted != "123456789" {
			t.Fatalf("format %q = %q, want 123456789", pat, formatted)
		}
		parsed, err := parseTimeWithPainlessLayoutBudgetedR90(gotN, "123456789", time.UTC, nil)
		if err != nil || parsed.Nanosecond() != 123456789 {
			t.Fatalf("parse %q = (%v, %v), want 123456789ns", pat, parsed, err)
		}
	}

	// Dotted n/N still maps directly to Go's 999999999.
	if gotDN := translateJavaDateTimePatternToGo("ss.n"); gotDN != "05.999999999" {
		t.Fatalf("dotted n = %q, want 05.999999999", gotDN)
	}
}

func TestRound96_Cleanup_SimplifiedHelperSignatures(t *testing.T) {
	t.Parallel()

	// evalUUIDZeroArgMethodPainless no longer returns an always-nil error.
	uuidStr := "550e8400-e29b-41d4-a716-446655440000"
	if v := evalUUIDZeroArgMethodPainless(".version()", uuidStr); v != int64(4) {
		t.Fatalf("UUID.version() = %#v, want 4", v)
	}
	if v := evalUUIDZeroArgMethodPainless(".variant()", uuidStr); v != int64(2) {
		t.Fatalf("UUID.variant() = %#v, want 2", v)
	}
	if v := evalUUIDZeroArgMethodPainless(".version()", "invalid"); v != int64(0) {
		t.Fatalf("invalid UUID.version() = %#v, want 0", v)
	}
	if v := evalUUIDZeroArgMethodPainless(".unknown()", uuidStr); v != int64(0) {
		t.Fatalf("unknown UUID method = %#v, want 0", v)
	}

	// evalGeoBoundingBoxMethodRound61 no longer returns an always-nil error.
	if _, ok := evalGeoBoundingBoxMethodRound61(nil, "top"); ok {
		t.Fatal("expected nil GeoBoundingBoxVal to return ok=false")
	}
	box := &GeoBoundingBoxVal{
		TopLeft:     &GeoPointVal{Lat: 52.5, Lon: 4.0},
		BottomRight: &GeoPointVal{Lat: 50.0, Lon: 6.5},
	}
	if v, ok := evalGeoBoundingBoxMethodRound61(box, "top"); !ok || v != 52.5 {
		t.Fatalf("box.top = (%#v, %v), want (52.5, true)", v, ok)
	}
	if _, ok := evalGeoBoundingBoxMethodRound61(box, "nonexistent"); ok {
		t.Fatal("expected nonexistent method to return ok=false")
	}
}

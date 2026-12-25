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
	"reflect"
	"testing"
)

func TestRound92ComparatorReverseOrderAndWrap(t *testing.T) {
	t.Run("thenComparing.reversed flips full comparison including non-null items", func(t *testing.T) {
		script := `
			def list = [
				['a': 1, 'b': 2],
				['a': 1, 'b': 5],
				['a': 2, 'b': 1]
			];
			Comparator cmp = Comparator.comparing((Map m) -> m.a).thenComparing((Map m) -> m.b).reversed();
			list.sort(cmp);
			return list.stream().map(m -> m.a + ':' + m.b).collect(Collectors.toList());
		`
		got, err := Eval(map[string]any{}, script, map[string]any{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []any{"2:1", "1:5", "1:2"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("Collections.reverseOrder(cmp) reverses custom comparator", func(t *testing.T) {
		script := `
			def list = ['pear', 'fig', 'apple'];
			list.sort(Collections.reverseOrder(Comparator.comparing(s -> s.length())));
			return list;
		`
		got, err := Eval(map[string]any{}, script, map[string]any{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []any{"apple", "pear", "fig"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("Collections.reverseOrder(lambda) reverses lambda comparator", func(t *testing.T) {
		script := `
			def list = [3, 1, 2];
			list.sort(Collections.reverseOrder((a, b) -> a - b));
			return list;
		`
		got, err := Eval(map[string]any{}, script, map[string]any{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []any{int64(3), int64(2), int64(1)}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
}

func TestRound92TemporalLowercaseXXXXPattern(t *testing.T) {
	if got := translateJavaDateTimePatternToGo("yyyy-MM-dd'T'HH:mm:ssxxxx"); got != "2006-01-02T15:04:05-0700" {
		t.Fatalf("xxxx translated to %q, want %q", got, "2006-01-02T15:04:05-0700")
	}
	if got := translateJavaDateTimePatternToGo("yyyy-MM-dd'T'HH:mm:ssxxx"); got != "2006-01-02T15:04:05-07:00" {
		t.Fatalf("xxx translated to %q, want %q", got, "2006-01-02T15:04:05-07:00")
	}
	if got := translateJavaDateTimePatternToGo("xx"); got != "-0700" {
		t.Fatalf("xx translated to %q, want %q", got, "-0700")
	}
}

func TestRound92HexFormatRuneSlicing(t *testing.T) {
	// Prefix contains multi-byte rune 'é' (2 UTF-8 bytes, 1 rune).
	got, err := Eval(map[string]any{}, `return HexFormat.of().parseHex("é0a1b", 1, 5);`, map[string]any{})
	if err != nil {
		t.Fatalf("parseHex with multibyte prefix failed: %v", err)
	}
	want := []any{int64(0x0a), int64(0x1b)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseHex got %v, want %v", got, want)
	}

	gotInt, err := Eval(map[string]any{}, `return HexFormat.fromHexDigits("é00ff", 1, 5);`, map[string]any{})
	if err != nil {
		t.Fatalf("fromHexDigits with multibyte prefix failed: %v", err)
	}
	if gotInt != int64(0xff) {
		t.Fatalf("fromHexDigits got %v, want 255", gotInt)
	}

	gotLong, err := Eval(map[string]any{}, `return HexFormat.fromHexDigitsToLong("é0000000100", 1, 11);`, map[string]any{})
	if err != nil {
		t.Fatalf("fromHexDigitsToLong with multibyte prefix failed: %v", err)
	}
	if gotLong != int64(0x100) {
		t.Fatalf("fromHexDigitsToLong got %v, want 256", gotLong)
	}
}

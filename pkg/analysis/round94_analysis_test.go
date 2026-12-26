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

package analysis

import (
	"strings"
	"testing"
)

func TestRound94_DecompounderUnicodeCaseLengthNoPanic(t *testing.T) {
	t.Parallel()
	// "İ" (U+0130) lowercases to "i\u0307" (2 runes), changing rune count.
	// "\u212A" (Kelvin sign) lowercases to "k".
	dict := map[string]bool{
		"İ\u212A": true,
		"ab":      true,
		"cd":      true,
	}
	cases := []struct {
		name string
		term string
	}{
		{"dotted_I_kelvin", "İ\u212A"},
		{"dotted_I_prefix", "İ\u212Aabcd"},
		{"repeated_dotted_I", "İİİİ"},
		{"mixed_kelvin_ascii", "abİcd"},
		{"normal_compound", "abcd"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			toks := []Token{{Term: tc.term, StartOffset: 0, EndOffset: len(tc.term), Position: 0}}
			out, err := applyDecompounder(toks, dict, 2, 2, 6, false, newTokenStreamBudget(64))
			if err != nil {
				t.Fatalf("applyDecompounder(%q) unexpected error: %v", tc.term, err)
			}
			if len(out) == 0 || out[0].Term != tc.term {
				t.Fatalf("applyDecompounder(%q) lost original token: got %+v", tc.term, out)
			}
		})
	}
}

func TestRound94_WordNetSynonymsAndPrunedHelpers(t *testing.T) {
	t.Parallel()
	lines := []string{
		"s(100001740,1,'car',n,1,0).",
		"s(100001740,2,'auto',n,1,0).",
		"s(100001740,3,'automobile',n,1,0).",
	}
	analyzePhrase := func(s string) ([]string, error) { return strings.Fields(s), nil }
	entries, err := compileWordNetSynonyms(lines, true, false, analyzePhrase)
	if err != nil {
		t.Fatalf("compileWordNetSynonyms unexpected error: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected non-empty WordNet synonym entries")
	}

	// Verify expandJavaReplacement still handles escaped runes and capture groups cleanly.
	got, err := expandJavaReplacement("hello123", []int{0, 8, 5, 8}, `\$1=$1\x`, 64)
	if err != nil {
		t.Fatalf("expandJavaReplacement failed: %v", err)
	}
	if got != "$1=123x" {
		t.Fatalf("expandJavaReplacement got %q, want %q", got, "$1=123x")
	}

	// Verify path hierarchy tokenizer with trailing delimiter and leading delimiter (post-prune).
	toks, err := tokenizePathHierarchy(newCharStream("/a/b/", 0), 0, '/', '/', false, 0, newTokenStreamBudget(16))
	if err != nil {
		t.Fatalf("tokenizePathHierarchy failed: %v", err)
	}
	if len(toks) == 0 || toks[len(toks)-1].Term != "/a/b/" {
		t.Fatalf("unexpected path hierarchy tokens: %+v", toks)
	}
}

func TestRound94_PhoneticAndSinosphericPostPrune(t *testing.T) {
	t.Parallel()
	if got := encodeBeiderMorse("wcz", "gen", "exact", []string{"english"}); len(got) == 0 {
		t.Fatal("expected non-empty Beider-Morse encoding for wcz")
	}
	if got := convertSinosphericNumber("三百二十五"); got != "325" {
		t.Fatalf("convertSinosphericNumber got %q, want 325", got)
	}
	if got := convertSinosphericNumber("一二三"); got != "123" {
		t.Fatalf("convertSinosphericNumber digits got %q, want 123", got)
	}
}

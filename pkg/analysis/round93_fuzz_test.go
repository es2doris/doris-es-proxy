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
	"testing"
	"unicode/utf8"
)

func FuzzRound93_FoldASCIICombiningMarksAndFullwidthNormalizers(f *testing.F) {
	f.Add("café naïve résumé")
	f.Add("ＡＢＣ１２３　ａｂｃ")
	f.Add("a\u0301e\u0308o\u0302\u0308")
	f.Add(`  \ foo\   =>  \ bar\  `)
	f.Add("ß Æ œ Ł ł")

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 512 {
			return
		}
		validIn := utf8.ValidString(input)
		folded, changed := foldASCII(input)
		if !changed && folded != input {
			t.Fatalf("foldASCII reported unchanged but modified %q -> %q", input, folded)
		}
		if validIn && !utf8.ValidString(folded) {
			t.Fatalf("foldASCII produced invalid UTF-8 for %q", input)
		}
		digits := foldDecimalDigit(input)
		if validIn && !utf8.ValidString(digits) {
			t.Fatalf("foldDecimalDigit produced invalid UTF-8 for %q", input)
		}
		cjk := foldCJKWidth(input)
		if validIn && !utf8.ValidString(cjk) {
			t.Fatalf("foldCJKWidth produced invalid UTF-8 for %q", input)
		}
		if cjk2 := foldCJKWidth(cjk); cjk2 != cjk {
			t.Fatalf("foldCJKWidth not idempotent: %q -> %q -> %q", input, cjk, cjk2)
		}
		if low, err := NormalizeTerm(input, "lowercase", nil, Options{}); err == nil && validIn && !utf8.ValidString(low) {
			t.Fatalf("NormalizeTerm(lowercase) produced invalid UTF-8 for %q", input)
		}
		if af, err := NormalizeTerm(input, "asciifolding", nil, Options{}); err == nil && validIn && !utf8.ValidString(af) {
			t.Fatalf("NormalizeTerm(asciifolding) produced invalid UTF-8 for %q", input)
		}
		trimmed := trimUnescapedSpace(input)
		if len(trimmed) > len(input) {
			t.Fatalf("trimUnescapedSpace grew string from %d to %d bytes", len(input), len(trimmed))
		}
		if rules, err := parseMappingRules([]string{input}); err == nil && len(rules) > 1 {
			t.Fatalf("parseMappingRules returned %d rules for single line %q", len(rules), input)
		}
	})
}

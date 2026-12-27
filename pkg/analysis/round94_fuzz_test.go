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
	"unicode/utf8"
)

func FuzzRound94_DecompounderUnicodeCaseLengthAndWordNetSynonyms(f *testing.F) {
	f.Add("İ\u212A", "İ", "s(100001740,1,'car',n,1,0).", true)
	f.Add("İ\u212Aabcd", "ab", "s(100001740,2,'auto',n,1,0).", false)
	f.Add("straße", "ss", "s(1,1,'it''s',n,1,0).", true)
	f.Add("hello", "he", "invalid line", true)

	f.Fuzz(func(t *testing.T, term, dictWord, wnLine string, expand bool) {
		if len(term) > 256 || len(dictWord) > 128 || len(wnLine) > 256 {
			return
		}
		dict := map[string]bool{}
		if dictWord != "" {
			dict[dictWord] = true
		}
		toks := []Token{{Term: term, StartOffset: 0, EndOffset: len(term), Position: 0}}
		out, err := applyDecompounder(toks, dict, 1, 1, 8, false, newTokenStreamBudget(128))
		if err == nil {
			if len(out) == 0 {
				t.Fatalf("applyDecompounder dropped original token for %q", term)
			}
			if out[0].Term != term {
				t.Fatalf("applyDecompounder altered original token %q -> %q", term, out[0].Term)
			}
			for _, tok := range out {
				if tok.StartOffset < 0 || tok.EndOffset < tok.StartOffset || tok.EndOffset > len(term) {
					t.Fatalf("applyDecompounder invalid offsets [%d,%d] for %q (len=%d)", tok.StartOffset, tok.EndOffset, term, len(term))
				}
			}
		}
		analyzePhrase := func(s string) ([]string, error) { return strings.Fields(s), nil }
		if entries, wnErr := compileWordNetSynonyms([]string{wnLine}, expand, true, analyzePhrase); wnErr == nil {
			for _, e := range entries {
				if utf8.ValidString(wnLine) {
					for _, p := range e.src {
						if !utf8.ValidString(p) {
							t.Fatalf("compileWordNetSynonyms produced invalid UTF-8 src %q from %q", p, wnLine)
						}
					}
				}
			}
		}
	})
}

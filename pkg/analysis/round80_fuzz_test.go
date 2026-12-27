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

func FuzzRound80HTMLStripMappingCharFiltersAndAnalyze(f *testing.F) {
	f.Add("<p>Hello <b>Doris &amp; ES</b>!</p><!-- c --><script>alert(1)</script>", "ph => f", `[0-9]+`, "0")
	f.Add("<div class=\"a > b\" data-x='1'>Café\u00a0Crème</div>", `\\u0020 => _`, `([a-z]+)`, "$1")
	f.Add("<<<unclosed <script><a>&unknown;&amp;&#x41;&#65;", "invalid_rule", `(\w+)`, `$0`)

	f.Fuzz(func(t *testing.T, text, rule, pattern, repl string) {
		if len(text) > 2048 || len(rule) > 512 || len(pattern) > 256 || len(repl) > 128 {
			return
		}
		inputValidUTF8 := utf8.ValidString(text)
		cs := newCharStream(text, 0)
		stripped, err := applyHTMLStrip(cs, map[string]bool{"b": true})
		if err == nil {
			s := stripped.String()
			if inputValidUTF8 && !utf8.ValidString(s) {
				t.Fatalf("applyHTMLStrip produced invalid UTF-8 for valid input %q: %q", text, s)
			}
			for i := 0; i < len(stripped.runes) && i < 8; i++ {
				so, eo := stripped.sliceOffsets(i, i+1)
				if so < 0 || eo < so || eo > len(text) {
					t.Fatalf("applyHTMLStrip offset out of bounds [%d,%d] for len=%d input=%q", so, eo, len(text), text)
				}
			}
		}

		if pairs, perr := parseMappingRules([]string{rule}); perr == nil {
			if mapped, merr := applyMappingCharFilter(cs, pairs); merr == nil {
				ms := mapped.String()
				if inputValidUTF8 && !utf8.ValidString(ms) {
					t.Fatalf("applyMappingCharFilter produced invalid UTF-8 for input=%q rule=%q", text, rule)
				}
				if len(mapped.runes) > 0 {
					so, eo := mapped.sliceOffsets(0, len(mapped.runes))
					if so < 0 || eo < so || eo > len(text) {
						t.Fatalf("applyMappingCharFilter offset out of bounds [%d,%d] for len=%d", so, eo, len(text))
					}
				}
			}
		}
		if re, rerr := compileJavaRegex(pattern, ""); rerr == nil {
			if replaced, perr := applyPatternReplaceCharFilter(cs, re, repl); perr == nil {
				rs := replaced.String()
				if inputValidUTF8 && !utf8.ValidString(rs) {
					t.Fatalf("applyPatternReplaceCharFilter produced invalid UTF-8 for input=%q pattern=%q", text, pattern)
				}
			}
		}

		cfg, cerr := ParseIndexAnalysisConfig(map[string]any{
			"analysis": map[string]any{
				"char_filter": map[string]any{
					"cf_html": map[string]any{"type": "html_strip", "escaped_tags": []any{"b"}},
				},
				"analyzer": map[string]any{
					"custom_html": map[string]any{
						"tokenizer":   "standard",
						"char_filter": []any{"cf_html"},
						"filter":      []any{"lowercase"},
					},
				},
			},
		}, Options{})
		if cerr == nil && cfg != nil {
			if resp, aerr := Analyze(AnalyzeRequest{
				Text:     []string{text},
				Analyzer: "custom_html",
				Config:   cfg,
			}); aerr == nil && resp != nil {
				for _, tok := range resp.Tokens {
					if tok.StartOffset < 0 || tok.EndOffset < tok.StartOffset || tok.EndOffset > len(text) {
						t.Fatalf("Analyze token offset out of bounds [%d,%d] for len=%d token=%q text=%q", tok.StartOffset, tok.EndOffset, len(text), tok.Token, text)
					}
					if inputValidUTF8 && !utf8.ValidString(tok.Token) {
						t.Fatalf("Analyze token invalid UTF-8 %q for text=%q", tok.Token, text)
					}
				}
			}
			if norm, nerr := NormalizeTerm(text, "lowercase", cfg, Options{}); nerr == nil && inputValidUTF8 && !utf8.ValidString(norm) {
				t.Fatalf("NormalizeTerm produced invalid UTF-8 %q for text=%q", norm, text)
			}
		}
	})
}

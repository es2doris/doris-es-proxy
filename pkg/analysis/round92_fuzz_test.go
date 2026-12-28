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

func FuzzRound92_KeywordMarkerUnanchoredPatternAndAnalyzerPipeline(f *testing.F) {
	f.Add("foobarbaz", "bar", "ＡＢＣ\u0301\u093c", true)
	f.Add("café\u0301", "^caf", "！～\u1ab0\u1dc0\ufe20", false)
	f.Add("か\u3099", "foo|bar", "hello\u064e", true)
	f.Add("RunningFast", "run", "０１２９", false)
	f.Add("İıßﬀﬁﬂﬃﬄ", "ff|ss", "İıßﬀﬁﬂﬃﬄ\u0301 Σίσυφοςİ", true)

	cfg, _ := ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"km": map[string]any{
					"type":             "keyword_marker",
					"keywords_pattern": "bar",
				},
			},
			"analyzer": map[string]any{
				"r92": map[string]any{
					"type":      "custom",
					"tokenizer": "standard",
					"filter":    []any{"lowercase", "asciifolding", "km"},
				},
			},
		},
	}, Options{})

	f.Fuzz(func(t *testing.T, term, pattern, text string, ignoreCase bool) {
		if len(term) > 128 || len(pattern) > 64 || len(text) > 256 {
			return
		}
		validText := utf8.ValidString(text)
		validTerm := utf8.ValidString(term)
		folded, _ := foldASCII(text)
		if validText && !utf8.ValidString(folded) {
			t.Fatalf("foldASCII produced invalid UTF-8 for valid text %q: %q", text, folded)
		}
		anToks, _ := AnalyzeTokens(text, "r92", cfg, Options{})
		if len(anToks) > 4096 {
			t.Fatalf("AnalyzeTokens exceeded bounded count: %d", len(anToks))
		}
		for _, tok := range anToks {
			if validText && !utf8.ValidString(tok.Term) {
				t.Fatalf("AnalyzeTokens produced invalid UTF-8 token %q from %q", tok.Term, text)
			}
			if len(tok.Term) > 4096 {
				t.Fatalf("AnalyzeTokens produced unbounded token length %d from %q", len(tok.Term), text)
			}
		}
		if km, err := buildTokenFilter("km_fuzz", "keyword_marker", map[string]any{
			"keywords_pattern": pattern,
			"ignore_case":      ignoreCase,
		}, false, filterBuildContext{}); err == nil && km != nil {
			toks, _ := km.apply([]Token{{Term: term}}, newTokenStreamBudget(512))
			if len(toks) > 512 {
				t.Fatalf("keyword_marker exceeded token budget: %d", len(toks))
			}
			for _, tok := range toks {
				if validTerm && !utf8.ValidString(tok.Term) {
					t.Fatalf("keyword_marker produced invalid UTF-8 token %q from %q", tok.Term, term)
				}
				if len(tok.Term) > 4096 {
					t.Fatalf("keyword_marker produced unbounded token length %d from %q", len(tok.Term), term)
				}
			}
		}
	})
}

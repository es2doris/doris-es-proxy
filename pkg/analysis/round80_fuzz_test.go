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
)

func FuzzRound80HTMLStripMappingCharFiltersAndAnalyze(f *testing.F) {
	f.Add("<p>Hello <b>Doris &amp; ES</b>!</p><!-- c --><script>alert(1)</script>", "ph => f", `[0-9]+`, "0")
	f.Add("<div class=\"a > b\" data-x='1'>Café\u00a0Crème</div>", `\\u0020 => _`, `([a-z]+)`, "$1")
	f.Add("<<<unclosed <script><a>&unknown;&amp;&#x41;&#65;", "invalid_rule", `(\w+)`, `$0`)

	f.Fuzz(func(t *testing.T, text, rule, pattern, repl string) {
		if len(text) > 2048 || len(rule) > 512 || len(pattern) > 256 || len(repl) > 128 {
			return
		}
		cs := newCharStream(text, 0)
		stripped, err := applyHTMLStrip(cs, map[string]bool{"b": true})
		if err == nil {
			_ = stripped.String()
			for i := 0; i < len(stripped.runes) && i < 8; i++ {
				_, _ = stripped.sliceOffsets(i, i+1)
			}
		}

		if pairs, perr := parseMappingRules([]string{rule}); perr == nil {
			_, _ = applyMappingCharFilter(cs, pairs)
		}
		if re, rerr := compileJavaRegex(pattern, ""); rerr == nil {
			_, _ = applyPatternReplaceCharFilter(cs, re, repl)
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
			_, _ = Analyze(AnalyzeRequest{
				Text:     []string{text},
				Analyzer: "custom_html",
				Config:   cfg,
			})
			_, _ = NormalizeTerm(text, "lowercase", cfg, Options{})
		}
	})
}

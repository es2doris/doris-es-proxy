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

import "testing"

func TestRound85_PatternReplaceZeroWidthMatches(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		text        string
		pattern     string
		flags       string
		replacement string
		replaceAll  *bool
		want        string
	}{
		{
			name:        "end_of_string_dollar_no_tail_duplication",
			text:        "abc",
			pattern:     "$",
			replacement: "!",
			want:        "abc!",
		},
		{
			name:        "end_of_string_dollar_all_false",
			text:        "abc",
			pattern:     "$",
			replacement: "!",
			replaceAll:  boolPtrR85(false),
			want:        "abc!",
		},
		{
			name:        "start_of_string_caret",
			text:        "abc",
			pattern:     "^",
			replacement: "!",
			want:        "!abc",
		},
		{
			name:        "empty_pattern_ascii",
			text:        "ab",
			pattern:     "",
			replacement: "-",
			want:        "-a-b-",
		},
		{
			name:        "empty_pattern_multibyte_utf8",
			text:        "aé",
			pattern:     "",
			replacement: "-",
			want:        "-a-é-",
		},
		{
			name:        "empty_pattern_empty_input",
			text:        "",
			pattern:     "",
			replacement: "X",
			want:        "X",
		},
		{
			name:        "caret_dollar_empty_input",
			text:        "",
			pattern:     "^$",
			replacement: "X",
			want:        "X",
		},
		{
			name:        "multiline_dollar",
			text:        "a\nb",
			pattern:     "$",
			flags:       "MULTILINE",
			replacement: "!",
			want:        "a!\nb!",
		},
		{
			name:        "word_boundary_with_end_of_string",
			text:        "foo",
			pattern:     `\b`,
			replacement: "|",
			want:        "|foo|",
		},
		{
			name:        "star_quantifier_with_trailing_zero_width",
			text:        "ab",
			pattern:     "a*",
			replacement: "X",
			want:        "XbX",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			def := map[string]any{
				"type":        "pattern_replace",
				"pattern":     tc.pattern,
				"replacement": tc.replacement,
			}
			if tc.flags != "" {
				def["flags"] = tc.flags
			}
			if tc.replaceAll != nil {
				def["all"] = *tc.replaceAll
			}
			if tc.text == "" {
				// Keyword tokenizer emits 0 tokens for empty input; invoke the compiled filter directly.
				f, err := buildTokenFilter("pr", "pattern_replace", def, false, filterBuildContext{})
				if err != nil {
					t.Fatalf("buildTokenFilter(pat=%q) unexpected error: %v", tc.pattern, err)
				}
				out, err := f.apply([]Token{{Term: "", StartOffset: 0, EndOffset: 0, Type: "word", Position: 0}}, newTokenStreamBudget(1024))
				if err != nil {
					t.Fatalf("filter.apply(%q, pat=%q) unexpected error: %v", tc.text, tc.pattern, err)
				}
				if len(out) != 1 || out[0].Term != tc.want {
					t.Fatalf("filter.apply(%q, pat=%q) = %+v, want [%q]", tc.text, tc.pattern, out, tc.want)
				}
				return
			}
			resp, err := Analyze(AnalyzeRequest{
				Text:      []string{tc.text},
				Tokenizer: "keyword",
				Filter:    []any{def},
			})
			if err != nil {
				t.Fatalf("Analyze(%q, pat=%q) unexpected error: %v", tc.text, tc.pattern, err)
			}
			if len(resp.Tokens) != 1 {
				t.Fatalf("Analyze(%q, pat=%q) got %d tokens (%+v), want 1", tc.text, tc.pattern, len(resp.Tokens), resp.Tokens)
			}
			if resp.Tokens[0].Token != tc.want {
				t.Fatalf("Analyze(%q, pat=%q) = %q, want %q", tc.text, tc.pattern, resp.Tokens[0].Token, tc.want)
			}
		})
	}
}

func boolPtrR85(b bool) *bool { return &b }

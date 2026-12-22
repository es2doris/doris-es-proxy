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

func FuzzRound90_WordDelimiterGraphAndPhoneticEncoders(f *testing.F) {
	f.Add("123-456", "ALPHANUM", byte(0xff), true)
	f.Add("PowerShot2-SD500's", "SUBWORD_DELIM", byte(0x55), false)
	f.Add("HTMLParser_v2alpha", "ALPHA", byte(0x0f), true)
	f.Add("Müller-Schmitt", "DIGIT", byte(0xaa), false)
	f.Add("héllo世界123", "LOWER", byte(0x33), true)
	f.Add("", "UPPER", byte(0x00), false)

	encoders := []string{
		"metaphone",
		"double_metaphone",
		"soundex",
		"refined_soundex",
		"caverphone1",
		"caverphone2",
		"cologne",
		"koelnerphonetik",
		"haasephonetik",
		"nysiis",
		"beider_morse",
		"daitch_mokotoff",
	}

	f.Fuzz(func(t *testing.T, input, ruleType string, flags byte, replace bool) {
		if len(input) > 128 {
			input = input[:128]
		}
		if ruleType != "LOWER" && ruleType != "UPPER" && ruleType != "ALPHA" &&
			ruleType != "DIGIT" && ruleType != "ALPHANUM" && ruleType != "SUBWORD_DELIM" {
			ruleType = "ALPHANUM"
		}
		wdDef := map[string]any{
			"type":                  "word_delimiter_graph",
			"generate_word_parts":   flags&1 != 0,
			"generate_number_parts": flags&2 != 0,
			"catenate_words":        flags&4 != 0,
			"catenate_numbers":      flags&8 != 0,
			"catenate_all":          flags&16 != 0,
			"split_on_case_change":  flags&32 != 0,
			"split_on_numerics":     flags&64 != 0,
			"preserve_original":     flags&128 != 0,
			"type_table":            []any{"- => " + ruleType, "_ => " + ruleType},
		}
		wdFilter, err := buildTokenFilter("wdg_fuzz", "word_delimiter_graph", wdDef, false, filterBuildContext{})
		if err != nil {
			t.Fatalf("buildTokenFilter(word_delimiter_graph) failed: %v", err)
		}
		baseTokens := []Token{{
			Term:           input,
			StartOffset:    0,
			EndOffset:      len([]rune(input)),
			Type:           "word",
			Position:       0,
			PositionLength: 1,
			TermFrequency:  1,
		}}
		budget := newTokenStreamBudget(DefaultMaxTokenCount)
		wdTokens, err := wdFilter.apply(baseTokens, budget)
		if err == nil {
			for _, tk := range wdTokens {
				if tk.Position < 0 || tk.PositionLength < 1 {
					t.Fatalf("word_delimiter_graph emitted invalid position metadata: %+v", tk)
				}
			}
		}

		enc := encoders[int(flags)%len(encoders)]
		phDef := map[string]any{
			"type":         "phonetic",
			"encoder":      enc,
			"replace":      replace,
			"max_code_len": 1 + int(flags%12),
		}
		phFilter, err := buildPhoneticTokenFilter("ph_fuzz", phDef)
		if err != nil {
			t.Fatalf("buildPhoneticTokenFilter(%s) failed: %v", enc, err)
		}
		phBudget := newTokenStreamBudget(DefaultMaxTokenCount)
		inToks := wdTokens
		if len(inToks) == 0 {
			inToks = baseTokens
		}
		if len(inToks) > 16 {
			inToks = inToks[:16]
		}
		phTokens, err := phFilter.apply(inToks, phBudget)
		if err == nil {
			for _, tk := range phTokens {
				if tk.Position < 0 || tk.PositionLength < 1 {
					t.Fatalf("phonetic(%s) emitted invalid position metadata: %+v", enc, tk)
				}
			}
		}
	})
}

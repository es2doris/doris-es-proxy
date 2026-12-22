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
	"reflect"
	"testing"
)

func TestRound90_WordDelimiterGraphAlphaNumBitmask(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"digits_hyphen_digits", "123-456", []string{"123-456"}},
		{"alpha_hyphen_digits", "foo-123", []string{"foo-123"}},
		{"digits_hyphen_alpha", "123-abc", []string{"123-abc"}},
		{"upper_hyphen_lower", "ABC-def", []string{"ABC-def"}},
		{"still_splits_plain_case", "fooBar", []string{"foo", "Bar"}},
		{"still_splits_plain_numeric", "foo123", []string{"foo", "123"}},
	}

	f, err := buildTokenFilter("wdg_r90", "word_delimiter_graph", map[string]any{
		"split_on_numerics":    true,
		"split_on_case_change": true,
		"type_table":           []any{"- => ALPHANUM"},
	}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("buildTokenFilter failed: %v", err)
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			toks, err := f.apply([]Token{{
				Term:           tc.in,
				StartOffset:    0,
				EndOffset:      len([]rune(tc.in)),
				Type:           "word",
				Position:       0,
				PositionLength: 1,
				TermFrequency:  1,
			}}, newTokenStreamBudget(DefaultMaxTokenCount))
			if err != nil {
				t.Fatalf("apply(%q) failed: %v", tc.in, err)
			}
			got := make([]string, len(toks))
			for i, tk := range toks {
				got[i] = tk.Term
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("apply(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

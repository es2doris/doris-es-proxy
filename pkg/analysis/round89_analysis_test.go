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

func TestRound89_WordDelimiterSingleSubwordAndPossessive(t *testing.T) {
	t.Parallel()

	t.Run("single_alpha_kept_when_catenate_words_only", func(t *testing.T) {
		t.Parallel()
		res, err := Analyze(AnalyzeRequest{
			Tokenizer: "whitespace",
			Filter: []any{
				map[string]any{
					"type":                  "word_delimiter",
					"generate_word_parts":   false,
					"generate_number_parts": false,
					"catenate_words":        true,
				},
			},
			Text: []string{"alpha 123"},
		})
		if err != nil {
			t.Fatalf("AnalyzeText err: %v", err)
		}
		if got, want := extractTerms(res), []string{"alpha"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("terms = %v, want %v", got, want)
		}
	})

	t.Run("single_digit_kept_when_catenate_numbers_only", func(t *testing.T) {
		t.Parallel()
		res, err := Analyze(AnalyzeRequest{
			Tokenizer: "whitespace",
			Filter: []any{
				map[string]any{
					"type":                  "word_delimiter",
					"generate_word_parts":   false,
					"generate_number_parts": false,
					"catenate_numbers":      true,
				},
			},
			Text: []string{"alpha 123"},
		})
		if err != nil {
			t.Fatalf("AnalyzeText err: %v", err)
		}
		if got, want := extractTerms(res), []string{"123"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("terms = %v, want %v", got, want)
		}
	})

	t.Run("zero_tokens_when_all_flags_false", func(t *testing.T) {
		t.Parallel()
		res, err := Analyze(AnalyzeRequest{
			Tokenizer: "whitespace",
			Filter: []any{
				map[string]any{
					"type":                  "word_delimiter",
					"generate_word_parts":   false,
					"generate_number_parts": false,
					"catenate_words":        false,
					"catenate_numbers":      false,
					"catenate_all":          false,
					"preserve_original":     false,
				},
			},
			Text: []string{"alpha 123"},
		})
		if err != nil {
			t.Fatalf("AnalyzeText err: %v", err)
		}
		if len(res.Tokens) != 0 {
			t.Fatalf("expected 0 tokens, got %v", extractTerms(res))
		}
	})

	t.Run("strips_possessive_before_delimiter_and_end", func(t *testing.T) {
		t.Parallel()
		res, err := Analyze(AnalyzeRequest{
			Tokenizer: "whitespace",
			Filter: []any{
				map[string]any{
					"type":                    "word_delimiter",
					"stem_english_possessive": true,
				},
			},
			Text: []string{"O'Neil's-book dog\u2019S,cat foo'sbar"},
		})
		if err != nil {
			t.Fatalf("AnalyzeText err: %v", err)
		}
		want := []string{"O", "Neil", "book", "dog", "cat", "foo", "sbar"}
		if got := extractTerms(res); !reflect.DeepEqual(got, want) {
			t.Fatalf("terms = %v, want %v", got, want)
		}
	})
}

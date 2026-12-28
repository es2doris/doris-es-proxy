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

func TestRound96CovTopupAnalysis(t *testing.T) {
	t.Run("normalizeICURune sharp s folding", func(t *testing.T) {
		if got := normalizeICURune('ß', "nfkc", true); got != "ss" {
			t.Fatalf("expected ss for ß, got %q", got)
		}
		if got := normalizeICURune('ẞ', "nfkc", true); got != "ss" {
			t.Fatalf("expected ss for ẞ, got %q", got)
		}
	})

	t.Run("compileSynonymEntries invalid rule", func(t *testing.T) {
		_, err := compileSynonymEntries([]string{"=>"}, "solr", true, false, func(s string) ([]string, error) {
			return strings.Fields(s), nil
		})
		if err == nil || !strings.Contains(err.Error(), "Invalid synonym rule") {
			t.Fatalf("expected Invalid synonym rule error, got %v", err)
		}
		_, err = compileSynonymEntries([]string{","}, "solr", true, false, func(s string) ([]string, error) {
			return strings.Fields(s), nil
		})
		if err == nil || !strings.Contains(err.Error(), "empty token list") {
			t.Fatalf("expected empty token list error, got %v", err)
		}
	})

	t.Run("encodeMetaphone truncation at maxCodeLen", func(t *testing.T) {
		if got := encodeMetaphone("EXACT", 1); len(got) != 1 {
			t.Fatalf("expected length 1, got %q", got)
		}
	})

	t.Run("caverphone and double metaphone edge cases", func(t *testing.T) {
		if got := encodeCaverphone("", true); got != "1111111111" {
			t.Fatalf("expected 1111111111 for empty caverphone2, got %q", got)
		}
		if got := encodeCaverphone("s", true); got == "" {
			t.Fatal("unexpected empty for 's'")
		}
		p, a := encodeDoubleMetaphone("SMITH", 4)
		if p == "" && a == "" {
			t.Fatal("expected non-empty double metaphone")
		}
	})

	t.Run("path_hierarchy and ml_classic tokenizers via AnalyzeRequest", func(t *testing.T) {
		resp, err := Analyze(AnalyzeRequest{
			Tokenizer: "path_hierarchy",
			Text:      []string{"/"},
		})
		if err != nil {
			t.Fatalf("unexpected error for single delim: %v", err)
		}
		if len(resp.Tokens) != 1 || resp.Tokens[0].Token != "/" {
			t.Fatalf("expected ['/'], got %+v", resp.Tokens)
		}
		resp2, err := Analyze(AnalyzeRequest{
			Tokenizer: "path_hierarchy",
			Text:      []string{"a/"},
		})
		if err != nil {
			t.Fatalf("unexpected error for trailing delim: %v", err)
		}
		if len(resp2.Tokens) == 0 {
			t.Fatal("expected tokens for 'a/'")
		}
		_, err = Analyze(AnalyzeRequest{
			Tokenizer: "ml_classic",
			Text:      []string{"   ///  "},
		})
		if err != nil {
			t.Fatalf("unexpected ml_classic error: %v", err)
		}
	})

	t.Run("synonym graph stacked and flat via ParseIndexAnalysisConfig", func(t *testing.T) {
		cfg, err := ParseIndexAnalysisConfig(map[string]any{
			"analysis": map[string]any{
				"filter": map[string]any{
					"sg": map[string]any{
						"type":     "synonym_graph",
						"synonyms": []string{"a => b c", "b c => d"},
					},
					"sf": map[string]any{
						"type":     "synonym",
						"synonyms": []string{"foo, bar baz qux", "qux, z"},
					},
				},
				"analyzer": map[string]any{
					"a_sg": map[string]any{"tokenizer": "whitespace", "filter": []string{"sg"}},
					"a_sf": map[string]any{"tokenizer": "whitespace", "filter": []string{"sf"}},
				},
			},
		}, Options{})
		if err != nil {
			t.Fatalf("unexpected config error: %v", err)
		}
		toks, err := AnalyzeTokens("a x", "a_sg", cfg, Options{})
		if err != nil || len(toks) == 0 {
			t.Fatalf("expected synonym_graph tokens, got %+v err=%v", toks, err)
		}
		toks2, err := AnalyzeTokens("foo qux", "a_sf", cfg, Options{})
		if err != nil || len(toks2) == 0 {
			t.Fatalf("expected synonym tokens, got %+v err=%v", toks2, err)
		}
	})

	t.Run("applySynonymFlat pending out-of-order positions", func(t *testing.T) {
		entries := []synonymEntry{
			{src: []string{"foo"}, targets: [][]string{{"a", "b", "c"}}, keepOrig: true},
			{src: []string{"bar"}, targets: [][]string{{"x", "y"}}, keepOrig: true},
		}
		in := []Token{
			{Term: "foo", Position: 0, PositionLength: 1},
			{Term: "bar", Position: 0, PositionLength: 1},
		}
		budget := newTokenStreamBudget(1000)
		out, err := applySynonymFlat(in, entries, budget)
		if err != nil || len(out) == 0 {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("applyFlattenGraph basic", func(t *testing.T) {
		in := []Token{
			{Term: "a", Position: 0, PositionLength: 1},
			{Term: "b", Position: 2, PositionLength: 0},
		}
		out := applyFlattenGraph(in)
		if len(out) != 2 {
			t.Fatalf("expected 2 tokens, got %d", len(out))
		}
	})

	t.Run("applySynonymGraph stacked advances curNode past nextNode", func(t *testing.T) {
		entries := []synonymEntry{
			{src: []string{"foo"}, targets: [][]string{{"a", "b", "c"}}, keepOrig: false},
			{src: []string{"bar"}, targets: [][]string{{"x"}}, keepOrig: false},
		}
		in := []Token{
			{Term: "foo", Position: 0, PositionLength: 1},
			{Term: "bar", Position: 0, PositionLength: 1},
		}
		budget := newTokenStreamBudget(1000)
		out, err := applySynonymGraph(in, entries, budget)
		if err != nil || len(out) == 0 {
			t.Fatalf("expected synonym_graph tokens, got %+v err=%v", out, err)
		}
	})

	t.Run("pattern_replace zero-width match", func(t *testing.T) {
		cfg, err := ParseIndexAnalysisConfig(map[string]any{
			"analysis": map[string]any{
				"filter": map[string]any{
					"pr": map[string]any{
						"type":        "pattern_replace",
						"pattern":     "",
						"replacement": "",
					},
				},
				"analyzer": map[string]any{
					"a_pr": map[string]any{"tokenizer": "keyword", "filter": []string{"pr"}},
				},
			},
		}, Options{})
		if err != nil {
			t.Fatalf("unexpected config error: %v", err)
		}
		toks, err := AnalyzeTokens("abc", "a_pr", cfg, Options{})
		if err != nil || len(toks) != 1 || toks[0].Term != "abc" {
			t.Fatalf("unexpected result: %+v err=%v", toks, err)
		}
	})

	t.Run("daitchMokotoff and caverphone non-letter skip", func(t *testing.T) {
		if got := encodeDaitchMokotoff("1234"); len(got) != 0 {
			t.Fatalf("expected empty code for digits-only input, got %+v", got)
		}
		if got := encodeDaitchMokotoff("SMITH"); len(got) == 0 {
			t.Fatal("expected code for SMITH")
		}
	})
}

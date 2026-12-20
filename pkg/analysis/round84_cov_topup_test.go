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

func TestRound84CovE_PhoneticEdgeBranches(t *testing.T) {
	t.Parallel()

	// encodeMetaphone truncation (len(res) > maxCodeLen).
	if got := encodeMetaphone("ABCDEFGHJKLMNPQRST", 2); len(got) != 2 {
		t.Fatalf("encodeMetaphone truncation got %q (len %d), want len 2", got, len(got))
	}

	// encodeDoubleMetaphone GN not at i==1 after vowel.
	p, a := encodeDoubleMetaphone("SIGN", 6)
	if p == "" || a == "" {
		t.Fatalf("encodeDoubleMetaphone(SIGN) got (%q, %q)", p, a)
	}
	p, a = encodeDoubleMetaphone("DIAGNOSE", 6)
	if p == "" || a == "" {
		t.Fatalf("encodeDoubleMetaphone(DIAGNOSE) got (%q, %q)", p, a)
	}

	// encodeCaverphone v2 starting with 'y' not followed by vowel (so not "y3").
	if got := encodeCaverphone("yk", true); got == "" {
		t.Fatalf("encodeCaverphone(yk, true) returned empty")
	}

	// encodeKoelnerOrHaase with >= 8 matching variant patterns.
	if got := encodeKoelnerOrHaase("CHOWNRBSCHGLIAUXEUXILLEA", true); got == "" {
		t.Fatalf("encodeKoelnerOrHaase returned empty")
	}

	// encodeBeiderMorse German/Polish branches.
	if got := encodeBeiderMorse("ceci", "generic", "approx", []string{"german"}); len(got) == 0 {
		t.Fatalf("encodeBeiderMorse returned empty")
	}

	// buildPhoneticTokenFilter with replace=true and replace=false.
	for _, repl := range []bool{true, false} {
		tf, err := buildPhoneticTokenFilter("ph", map[string]any{
			"encoder": "beider_morse",
			"replace": repl,
		})
		if err != nil {
			t.Fatalf("buildPhoneticTokenFilter(replace=%v): %v", repl, err)
		}
		toks := []Token{
			{Term: "smith", Position: 0, PositionLength: 1, TermFrequency: 1},
			{Term: "müller", Position: 1, PositionLength: 1, TermFrequency: 1},
		}
		out, err := tf.apply(toks, newTokenStreamBudget(1000))
		if err != nil {
			t.Fatalf("phonetic apply(replace=%v): %v", repl, err)
		}
		if len(out) == 0 {
			t.Fatalf("phonetic apply(replace=%v) returned no tokens", repl)
		}
	}
}

func TestRound84CovE_CharFiltersTokenizersAndNormalizers(t *testing.T) {
	t.Parallel()

	// html_strip with nested/overlapping comment & CDATA and repeated unclosed tags to trigger memoization.
	hs, err := buildCharFilter("hs", "html_strip", nil, Options{})
	if err != nil {
		t.Fatalf("buildCharFilter(html_strip): %v", err)
	}
	inputs := []string{
		"<!-- <!-- x --> <!-- y -->",
		"<![CDATA[ <![CDATA[ a ]]> <![CDATA[ b ]]>",
		strings.Repeat(`<a attr="unclosed `, 12) + "tail",
		"<p>hello &amp; world</p>",
	}
	for _, in := range inputs {
		if _, err := hs.apply(newCharStream(in, 0)); err != nil {
			t.Fatalf("html_strip(%q) error: %v", in, err)
		}
	}

	// pattern_replace amplification hitting MaxCharFilterOutputRunes limit.
	pr, err := buildCharFilter("pr", "pattern_replace", map[string]any{
		"pattern":     "a",
		"replacement": strings.Repeat("b", 2000),
	}, Options{})
	if err != nil {
		t.Fatalf("buildCharFilter(pattern_replace): %v", err)
	}
	if _, err := pr.apply(newCharStream(strings.Repeat("a", 600), 0)); err == nil {
		t.Fatalf("expected pattern_replace amplification error")
	}

	// path_hierarchy tokenizer: trailing delimiter and no delimiter, both skip=0 and skip=1.
	for _, def := range []map[string]any{
		{"delimiter": "/", "skip": 0},
		{"delimiter": "/", "skip": 1},
	} {
		tok, err := buildTokenizer("ph", "path_hierarchy", def, DefaultMaxNGramDiff)
		if err != nil {
			t.Fatalf("buildTokenizer(path_hierarchy): %v", err)
		}
		for _, text := range []string{"/a/b/", "plain", "/", "a/"} {
			if _, err := tok.tokenize(newCharStream(text, 0), 0, newTokenStreamBudget(100)); err != nil {
				t.Fatalf("path_hierarchy(%q, skip=%v): %v", text, def["skip"], err)
			}
		}
	}

	// whitespace tokenizer term exceeding MaxTokenTermBytes.
	wsTok, err := buildTokenizer("ws", "whitespace", nil, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(whitespace): %v", err)
	}
	if _, err := wsTok.tokenize(newCharStream(strings.Repeat("x", MaxTokenTermBytes+10), 0), 0, newTokenStreamBudget(100)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes error from whitespace tokenizer")
	}

	// classic tokenizer recognizing email token.
	classicTok, err := buildTokenizer("cl", "classic", nil, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(classic): %v", err)
	}
	toks, err := classicTok.tokenize(newCharStream("contact user@example.com today", 0), 0, newTokenStreamBudget(100))
	if err != nil {
		t.Fatalf("classic tokenize error: %v", err)
	}
	foundEmail := false
	for _, tk := range toks {
		if tk.Type == "<EMAIL>" {
			foundEmail = true
		}
	}
	if !foundEmail {
		t.Fatalf("expected <EMAIL> token, got %+v", toks)
	}

	// Turkish lowercase with standalone combining dot above (\u0307).
	if got := lowercaseWithLang("a\u0307B", "turkish"); got != "ab" {
		t.Fatalf("lowercaseWithLang turkish got %q, want %q", got, "ab")
	}

	// ICU folding handling sharp s ('ß' and 'ẞ').
	icuFilt, err := buildICUFoldingFilter("icuf", nil)
	if err != nil {
		t.Fatalf("buildICUFoldingFilter: %v", err)
	}
	icuOut, err := icuFilt.apply([]Token{{Term: "Straßeẞ", Position: 0, PositionLength: 1, TermFrequency: 1}}, newTokenStreamBudget(100))
	if err != nil || len(icuOut) != 1 || !strings.Contains(icuOut[0].Term, "ss") {
		t.Fatalf("unexpected icu folding result: %+v, err=%v", icuOut, err)
	}
}

func TestRound84CovE_SynonymsDecompounderAndAnalyzeLimits(t *testing.T) {
	t.Parallel()

	// Invalid empty synonym rule in non-lenient mode (empty rule after comma splitting).
	bctx := filterBuildContext{opts: Options{}}
	// Use a rule whose comma-split yields empty string with len<2 is filtered out earlier; verify error path on empty LHS/RHS arrow rule.
	if _, err := buildTokenFilter("syn", "synonym", map[string]any{
		"synonyms": []any{" => "},
		"lenient":  false,
	}, false, bctx); err == nil {
		t.Errorf("expected error for blank arrow synonym rule")
	}

	// Flat synonym filter exercising out-of-order pending positions.
	synFilt, err := buildTokenFilter("syn_flat", "synonym", map[string]any{
		"synonyms": []any{
			"a b, c d e",
			"b, x y",
		},
		"expand": true,
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(syn_flat): %v", err)
	}
	synIn := []Token{
		{Term: "a", StartOffset: 0, EndOffset: 1, Position: 0, PositionLength: 1, TermFrequency: 1},
		{Term: "b", StartOffset: 2, EndOffset: 3, Position: 1, PositionLength: 1, TermFrequency: 1},
		{Term: "z", StartOffset: 4, EndOffset: 5, Position: 2, PositionLength: 1, TermFrequency: 1},
	}
	if _, err := synFilt.apply(synIn, newTokenStreamBudget(100)); err != nil {
		t.Fatalf("syn_flat apply error: %v", err)
	}

	// Dictionary decompounder with Turkish dotted capital 'İ' (1 rune -> 2 runes on ToLower).
	dc, err := buildTokenFilter("dc", "dictionary_decompounder", map[string]any{
		"word_list":        []any{"istanbul", "bul"},
		"min_word_size":    3,
		"min_subword_size": 2,
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(dictionary_decompounder): %v", err)
	}
	if _, err := dc.apply([]Token{{Term: "İstanbul", Position: 0, PositionLength: 1, TermFrequency: 1}}, newTokenStreamBudget(100)); err != nil {
		t.Fatalf("dictionary_decompounder apply error: %v", err)
	}

	// Analyze maxTokenCount exceeded across multi-text input.
	limitCfg := &IndexAnalysisConfig{MaxTokenCount: 2}
	if _, err := Analyze(AnalyzeRequest{
		Analyzer: "whitespace",
		Text:     []string{"one two three four"},
		Config:   limitCfg,
	}); err == nil {
		t.Fatalf("expected error when max token count exceeded")
	}
	limitCfg3 := &IndexAnalysisConfig{MaxTokenCount: 3}
	if _, err := Analyze(AnalyzeRequest{
		Analyzer: "whitespace",
		Text:     []string{"one two", "three four"},
		Config:   limitCfg3,
	}); err == nil {
		t.Fatalf("expected error when multi-text max token count exceeded")
	}
	// Also test analyze with explain=false and filter-stage maxTokenCount overflow using synonym expansion.
	synCfg := &IndexAnalysisConfig{MaxTokenCount: 2}
	if _, err := Analyze(AnalyzeRequest{
		Tokenizer: "whitespace",
		Filter: []any{
			map[string]any{
				"type":     "synonym",
				"synonyms": []any{"one, alpha beta gamma"},
			},
		},
		Text:   []string{"one"},
		Config: synCfg,
	}); err == nil {
		t.Errorf("expected error when synonym filter exceeds max token count")
	}
	if _, err := AnalyzeTokens("one two three four", "whitespace", limitCfg, Options{}); err == nil {
		t.Errorf("expected error from AnalyzeTokens when max token count exceeded")
	}
}

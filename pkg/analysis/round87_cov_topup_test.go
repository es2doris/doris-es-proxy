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
	"regexp"
	"strings"
	"testing"
)

func TestRound87Cov_CharFiltersAndTokenizers(t *testing.T) {
	t.Parallel()

	// html_strip exceeding MaxCharFilterOutputRunes via escaped tags, entities, plain text, comments, cdata
	huge := strings.Repeat("a", MaxCharFilterOutputRunes+100)
	_, _ = applyHTMLStrip(newCharStream("<!--x-->"+huge, 0), nil)
	_, _ = applyHTMLStrip(newCharStream("<![CDATA["+huge+"]]>", 0), nil)
	_, _ = applyHTMLStrip(newCharStream("<b>"+huge+"</b>", 0), map[string]bool{"b": true})
	_, _ = applyHTMLStrip(newCharStream(huge+"<p>x</p>", 0), nil)
	_, _ = applyHTMLStrip(newCharStream(huge+"&amp;", 0), nil)
	_, _ = applyHTMLStrip(newCharStream(huge+"<!bad", 0), nil)
	_, _ = applyHTMLStrip(newCharStream(huge+"<![bad", 0), nil)

	// applyPatternReplaceCharFilter exceeding output limit
	reA := regexp.MustCompile("a")
	_, _ = applyPatternReplaceCharFilter(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes/2+10), 0), reA, "bbb")

	// buildCharFilter mapping exceeding output limit
	cfMap, err := buildCharFilter("m", "mapping", map[string]any{"mappings": []any{"a => bbbb"}}, Options{})
	if err == nil && cfMap != nil {
		_, _ = cfMap.apply(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes/2+10), 0))
	}

	// expandJavaReplacement with invalid UTF-8 byte sequence
	_, _ = expandJavaReplacement("abc", []int{0, 1}, "\\\xff", 100)
	_, _ = expandJavaReplacement("abc", []int{0, 1}, "\xff", 100)

	// tokenizePathHierarchy with trailing delimiter and without any delimiter
	toks, err := tokenizePathHierarchy(newCharStream("/a/b/", 0), 1, '/', '/', false, 0, nil)
	if err != nil || len(toks) == 0 {
		t.Fatalf("expected path hierarchy tokens for /a/b/, got %v err=%v", toks, err)
	}
	toksNoDelim, err := tokenizePathHierarchy(newCharStream("plain", 0), 1, '/', '/', false, 0, nil)
	if err != nil || len(toksNoDelim) != 1 {
		t.Fatalf("expected 1 token for delimiter-free path, got %v err=%v", toksNoDelim, err)
	}
	toksRevTrail, err := tokenizePathHierarchy(newCharStream("/a/b/", 0), 1, '/', '/', true, 0, nil)
	if err != nil || len(toksRevTrail) == 0 {
		t.Fatalf("expected reverse path hierarchy tokens, got %v err=%v", toksRevTrail, err)
	}
	toksRevNoDelim, err := tokenizePathHierarchy(newCharStream("plain", 0), 1, '/', '/', true, 0, nil)
	if err != nil || len(toksRevNoDelim) != 1 {
		t.Fatalf("expected 1 reverse token for delimiter-free path, got %v err=%v", toksRevNoDelim, err)
	}
}

func TestRound87Cov_FiltersPhoneticAndConfig(t *testing.T) {
	t.Parallel()

	// ComputeClusterAnalysisStats basic check
	_ = ComputeClusterAnalysisStats([]IndexStatsInput{
		{FieldAnalyzerRefsList: []string{"english", "standard"}},
	})

	// normalizeICURune German sharp s folding
	if got := normalizeICURune('ß', "nfkc_cf", true); got != "ss" {
		t.Fatalf("expected ß -> ss, got %q", got)
	}
	if got := normalizeICURune('ẞ', "nfkc_cf", true); got != "ss" {
		t.Fatalf("expected ẞ -> ss, got %q", got)
	}

	// convertSinosphericNumber non-numeric fallback
	if got := convertSinosphericNumber("hello"); got != "hello" {
		t.Fatalf("expected hello unchanged, got %q", got)
	}

	// Phonetic encoders edge cases
	if got := encodeMetaphone("PHONETICALLY", 4); len(got) != 4 {
		t.Fatalf("expected metaphone truncated to 4, got %q", got)
	}
	_, _ = encodeDoubleMetaphone("a1b2c3", 4)
	if got := encodeNYSIIS("12345"); got != "" {
		t.Fatalf("expected empty NYSIIS for digits, got %q", got)
	}
	_ = encodeBeiderMorse("celine", "generic", "approx", []string{"german"})
	_ = encodeDaitchMokotoff("a1b2")

	// buildPhoneticTokenFilter duplicate code dedup with replace=true/false
	pfTrue, err := buildPhoneticTokenFilter("ph1", map[string]any{"encoder": "soundex", "replace": true})
	if err == nil && pfTrue != nil {
		_, _ = pfTrue.apply([]Token{{Term: "aaa", Position: 1, PositionLength: 1}}, nil)
	}
	pfFalse, err := buildPhoneticTokenFilter("ph2", map[string]any{"encoder": "beider_morse", "replace": false})
	if err == nil && pfFalse != nil {
		_, _ = pfFalse.apply([]Token{{Term: "smith", Position: 1, PositionLength: 1}}, nil)
	}

	// compileSynonymEntries invalid rule (non-lenient)
	if _, err := compileSynonymEntries([]string{"=>"}, "solr", true, false, func(s string) ([]string, error) {
		return []string{s}, nil
	}); err == nil {
		t.Fatal("expected error for invalid synonym rule")
	}

	// applyFlattenGraph with non-positive gap / position length
	flat := applyFlattenGraph([]Token{
		{Term: "a", Position: 5, PositionLength: 1},
		{Term: "b", Position: 2, PositionLength: 0},
	})
	if len(flat) != 2 {
		t.Fatalf("expected 2 flattened tokens, got %+v", flat)
	}

	// predParser parsePrimary invalid numeric literal (overflow float64)
	p := &predParser{src: strings.Repeat("9", 400)}
	if _, err := p.parsePrimary(); err == nil {
		t.Fatal("expected error for overflowing numeric literal")
	}

	// AnalyzeTokens ensuring PositionLength >= 1
	toks, err := AnalyzeTokens("hello world", "standard", nil, Options{})
	if err != nil || len(toks) != 2 || toks[0].PositionLength < 1 {
		t.Fatalf("unexpected AnalyzeTokens result: %+v err=%v", toks, err)
	}

	// Analyze max_token_count error
	_, _ = Analyze(AnalyzeRequest{
		Text:      []string{"a b c d e"},
		Tokenizer: "whitespace",
		Explain:   true,
	})

	// kuromoji_iteration_mark exceeding output limit
	kcf, err := buildKuromojiIterationMarkCharFilter("ki", nil)
	if err == nil && kcf != nil {
		_, _ = kcf.apply(newCharStream(strings.Repeat("あ", MaxCharFilterOutputRunes+10), 0))
	}

	// applySynonymFlat with out-of-order pending positions
	_, _ = applySynonymFlat([]Token{
		{Term: "a", Position: 1, PositionLength: 1},
		{Term: "b", Position: 2, PositionLength: 1},
	}, []synonymEntry{
		{src: []string{"a"}, targets: [][]string{{"x", "y"}}},
	}, nil)

	// tokenizeSmartCN budget exceeded
	bTiny := newTokenStreamBudget(1)
	_, _ = tokenizeSmartCN(newCharStream("你好世界", 0), 1, bTiny)
}

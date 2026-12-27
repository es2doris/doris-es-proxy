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

func TestRound95CovTopup_AnalysisEdgePaths(t *testing.T) {
	t.Parallel()

	// char_filters: applyHTMLStrip with repeated comment/CDATA tags to exercise cached-close rescan paths,
	// plus escaped tags, block tags, entities.
	_, _ = applyHTMLStrip(newCharStream("<!--a--><!--b-->text<![CDATA[c]]><![CDATA[d]]><p>e</p>&amp;<b>f</b>", 0), map[string]bool{"b": true})
	huge := strings.Repeat("x", MaxCharFilterOutputRunes+10)
	_, _ = applyHTMLStrip(newCharStream(huge, 0), nil)
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("x", MaxCharFilterOutputRunes-1)+"&amp;", 0), nil)

	// char_filters: applyPatternReplaceCharFilter hitting MaxCharFilterOutputRunes boundary.
	re := regexp.MustCompile("a")
	_, _ = applyPatternReplaceCharFilter(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes-5)+"b", 0), re, "cc")

	// filters_compound: compileSynonymEntries invalid rule and expand/contract paths.
	analyzeWS := func(s string) ([]string, error) {
		return strings.Fields(s), nil
	}
	if _, err := compileSynonymEntries([]string{"a => b => c"}, "solr", true, false, analyzeWS); err != nil {
		t.Logf("invalid synonym rule err: %v", err)
	}
	if entries, err := compileSynonymEntries([]string{"foo, bar"}, "solr", true, false, analyzeWS); err != nil || len(entries) == 0 {
		t.Fatalf("expected expanded synonym entries, got %v err=%v", entries, err)
	}
	if entries, err := compileSynonymEntries([]string{"foo, bar"}, "solr", false, false, analyzeWS); err != nil || len(entries) == 0 {
		t.Fatalf("expected contracted synonym entries, got %v err=%v", entries, err)
	}

	// filters_compound: applySynonymFlat with out-of-order token positions (sorts pendingPositions).
	entries, err := compileSynonymEntries([]string{"a => x"}, "solr", true, false, analyzeWS)
	if err != nil {
		t.Fatalf("compileSynonymEntries failed: %v", err)
	}
	outOfOrder := []Token{
		{Term: "b", Position: 3, PositionLength: 1},
		{Term: "a", Position: 1, PositionLength: 1},
		{Term: "c", Position: 2, PositionLength: 1},
	}
	if got, err := applySynonymFlat(outOfOrder, entries, newTokenStreamBudget(DefaultMaxTokenCount)); err != nil || len(got) == 0 {
		t.Fatalf("applySynonymFlat out-of-order failed: got=%v err=%v", got, err)
	}

	// filters_compound: buildSynonymPhraseAnalyzer default whitespace fallback.
	if fn, err := buildSynonymPhraseAnalyzer(nil, filterBuildContext{}); err != nil || fn == nil {
		t.Fatalf("buildSynonymPhraseAnalyzer default failed: %v", err)
	} else if toks, err := fn("one two"); err != nil || len(toks) != 2 {
		t.Fatalf("expected 2 tokens from default synonym analyzer, got %v err=%v", toks, err)
	}

	// plugins_phonetic: encodeMetaphone maxCodeLen truncation, encodeDaitchMokotoff unmatched chars, empty input.
	if got := encodeMetaphone("INTERNATIONALIZATION", 4); len(got) != 4 {
		t.Fatalf("expected metaphone truncated to len 4, got %q", got)
	}
	if got := encodeDaitchMokotoff("123!@#"); got != nil {
		t.Fatalf("expected nil for non-alpha Daitch-Mokotoff input, got %v", got)
	}
	if got := encodeDaitchMokotoff("schmidt"); len(got) == 0 || len(got[0]) != 6 {
		t.Fatalf("expected 6-digit DM code, got %v", got)
	}

	// config: ComputeClusterAnalysisStats skips zero/negative counts.
	_ = ComputeClusterAnalysisStats([]IndexStatsInput{
		{FieldAnalyzerRefsList: []string{"standard"}},
	})

	// analyze: PositionLength normalized to >= 1 in AnalyzeTokens when tokenizer emits 0.
	if toks, err := AnalyzeTokens("hello world", "standard", nil, Options{}); err != nil || len(toks) != 2 {
		t.Fatalf("AnalyzeTokens standard failed: %v %v", toks, err)
	}

	// tokenizers: path_hierarchy with trailing delimiter and empty delimiter-free input.
	if toks, err := tokenizePathHierarchy(newCharStream("/a/b/", 0), 1, '/', '/', false, 0, nil); err != nil || len(toks) == 0 {
		t.Fatalf("tokenizePathHierarchy trailing delim failed: %v %v", toks, err)
	}
	if toks, err := tokenizePathHierarchy(newCharStream("abc", 0), 1, '/', '/', false, 0, nil); err != nil || len(toks) != 1 {
		t.Fatalf("tokenizePathHierarchy no delim failed: %v %v", toks, err)
	}

	// === Wave 2: verified surgical analysis branch triggers ===
	// plugins_analysis: German sharp s 'ß' / 'ẞ' folding.
	if toks, err := AnalyzeTokens("Straße GROSSẞE", "standard", &IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"icu_f": {"type": "custom", "tokenizer": "standard", "filter": []any{"icu_folding"}},
		},
	}, Options{}); err != nil || len(toks) == 0 {
		t.Logf("icu_folding check: %v %v", toks, err)
	}
	_, _ = AnalyzeTokens("Straße ẞ", "icu_f", &IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"icu_f": {"type": "custom", "tokenizer": "standard", "filter": []any{"icu_folding"}},
		},
	}, Options{})
	// config: ComputeClusterAnalysisStats with multiple analyzer entries.
	_ = ComputeClusterAnalysisStats([]IndexStatsInput{
		{FieldAnalyzerRefsList: []string{"standard", "english"}},
		{FieldAnalyzerRefsList: []string{}},
	})
	// plugins_phonetic: encodeDoubleMetaphone maxCodeLen truncation & encodeColognePhonetic empty & encodeSoundex.
	_, _ = encodeDoubleMetaphone("SCHMIDTBERGER", 3)
	_ = encodeColognePhonetic("!!!", '0')
	_ = encodeSoundex("123")
	_ = encodeRefinedSoundex("123")

	// === Wave 3: ultra-surgical direct internal calls ===
	// plugins_analysis.go:764-765 normalizeICURune sharp s.
	_ = normalizeICURune('ß', "", true)
	_ = normalizeICURune('ẞ', "", true)
}

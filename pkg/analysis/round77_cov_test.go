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
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestRound77PluginAnalyzersAndTokenizersBudget(t *testing.T) {
	t.Parallel()

	bctx := filterBuildContext{
		opts: Options{
			ResolveResourcePath: func(settingName, pathVal string) ([]string, error) {
				return nil, newIllegalArgError("missing file " + pathVal)
			},
		},
	}

	// buildPluginAnalyzer error and option branches.
	if _, err := buildPluginAnalyzer("icu_bad", "icu_analyzer", map[string]any{"mode": "bad"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid icu_analyzer mode")
	}
	if an, err := buildPluginAnalyzer("icu_usf", "icu_analyzer", map[string]any{"unicodeSetFilter": "[a-z]"}, 100, bctx); err != nil || an == nil {
		t.Fatalf("expected icu_analyzer with unicodeSetFilter to build, got err=%v", err)
	}
	if _, err := buildPluginAnalyzer("kuro_bad_mode", "kuromoji", map[string]any{"mode": "bogus"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid kuromoji mode")
	}
	if _, err := buildPluginAnalyzer("kuro_bad_sw", "kuromoji", map[string]any{"stopwords_path": "nope.txt"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid kuromoji stopwords_path")
	}
	if an, err := buildPluginAnalyzer("kuro_comp_rules", "kuromoji_completion", map[string]any{
		"mode":                  "query",
		"user_dictionary_rules": []any{"東京スカイツリー,東京 スカイツリー,トウキョウ スカイツリー,カスタム名詞"},
	}, 100, bctx); err != nil || an == nil {
		t.Fatalf("expected kuromoji_completion with user_dictionary_rules to succeed, got err=%v", err)
	}
	if _, err := buildPluginAnalyzer("kuro_comp_bad_ud", "kuromoji_completion", map[string]any{"user_dictionary": "bad.txt"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid kuromoji_completion user_dictionary")
	}
	if _, err := buildPluginAnalyzer("nori_bad_mode", "nori", map[string]any{"decompound_mode": "invalid"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid nori decompound_mode")
	}
	if _, err := buildPluginAnalyzer("nori_bad_tags", "nori", map[string]any{"stoptags_path": "bad.txt"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid nori stoptags_path")
	}
	if _, err := buildPluginAnalyzer("smartcn_bad_sw", "smartcn", map[string]any{"stopwords_path": "bad.txt"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid smartcn stopwords_path")
	}
	if _, err := buildPluginAnalyzer("polish_bad_sw", "polish", map[string]any{"stopwords_path": "bad.txt"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid polish stopwords_path")
	}
	if _, err := buildPluginAnalyzer("uk_bad_sw", "ukrainian", map[string]any{"stopwords_path": "bad.txt"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid ukrainian stopwords_path")
	}

	// tokenizeKuromoji: budget exhaustion across all token categories.
	kuroCases := []struct {
		name            string
		text            string
		mode            string
		discardPunct    bool
		discardCompound bool
		userWords       []string
		budget          *tokenStreamBudget
	}{
		{"punct_budget", "!", "normal", false, false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"user_word_byte_budget", "カスタム", "normal", true, false, []string{"カスタム"}, &tokenStreamBudget{maxTokens: 5, maxBytes: 2}},
		{"search_subword_budget", "関西国際空港", "search", true, false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"search_compound_budget", "関西国際空港", "search", true, false, nil, &tokenStreamBudget{maxTokens: 1, maxBytes: 100}},
		{"normal_lex_budget", "新宿", "normal", true, false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"ascii_budget", "hello123", "normal", true, false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"katakana_budget", "テスト", "normal", true, false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"kanji_budget", "山", "normal", true, false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"hiragana_budget", "あいう", "normal", true, false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
	}
	for _, tc := range kuroCases {
		if _, err := tokenizeKuromoji(newCharStream(tc.text, 0), 0, tc.mode, tc.discardPunct, tc.discardCompound, tc.userWords, tc.budget); err == nil {
			t.Fatalf("tokenizeKuromoji(%s): expected budget error, got nil", tc.name)
		}
	}

	// tokenizeNori: budget exhaustion across all token categories.
	noriCases := []struct {
		name         string
		text         string
		discardPunct bool
		userWords    []string
		budget       *tokenStreamBudget
	}{
		{"space_budget", "   ", false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"punct_budget", "!", false, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"userword_byte_budget", "사용자단어", true, []string{"사용자단어"}, &tokenStreamBudget{maxTokens: 5, maxBytes: 2}},
		{"number_budget", "십만", true, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"lexicon_stem_budget", "뿌리가", true, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"single_hangul_budget", "가", true, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"hangul_particle_stem_budget", "사과를", true, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"hangul_particle_tail_budget", "사과를", true, nil, &tokenStreamBudget{maxTokens: 1, maxBytes: 100}},
		{"hanja_budget", "韓國", true, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
		{"alnum_budget", "abc123", true, nil, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}},
	}
	for _, tc := range noriCases {
		if _, err := tokenizeNori(newCharStream(tc.text, 0), 0, "discard", tc.discardPunct, tc.userWords, tc.budget); err == nil {
			t.Fatalf("tokenizeNori(%s): expected budget error, got nil", tc.name)
		}
	}

	// SmartCN budget exhaustion and Polish/Ukrainian edge paths.
	if _, err := tokenizeSmartCN(newCharStream("中华人民共和国，hello", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected SmartCN budget error")
	}
	if _, err := tokenizeSmartCN(newCharStream("，", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected SmartCN punctuation budget error")
	}
	if _, err := tokenizeSmartCN(newCharStream("hello", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected SmartCN ascii budget error")
	}
	if got := stemPolish("abc"); got != "abc" {
		t.Fatalf("expected short polish word unchanged, got %q", got)
	}
	if got := stemPolish("studenci"); got != "student" {
		t.Fatalf("expected studenci -> student, got %q", got)
	}
	if _, err := applyUkrainianLemmatizer([]Token{{Term: "місто", Keyword: true}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on keyword token in applyUkrainianLemmatizer")
	}
	if _, err := applyUkrainianLemmatizer([]Token{{Term: "колу"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on dict token in applyUkrainianLemmatizer")
	}
	if _, err := applyUkrainianLemmatizer([]Token{{Term: "словами"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on fallback token in applyUkrainianLemmatizer")
	}
}

func TestRound77TokenFiltersAndCharFilters(t *testing.T) {
	t.Parallel()

	bctx := filterBuildContext{}

	// delimited_term_freq with custom delimiter + budget error on token without delimiter.
	dtf, err := buildTokenFilter("dtf", "delimited_term_freq", map[string]any{"delimiter": ":", "max_term_freq": 10}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(delimited_term_freq) failed: %v", err)
	}
	if toks, err := dtf.apply([]Token{{Term: "foo:3"}}, newTokenStreamBudget(10)); err != nil || len(toks) != 1 || toks[0].TermFrequency != 3 || toks[0].Term != "foo" {
		t.Fatalf("unexpected delimited_term_freq result: %+v err=%v", toks, err)
	}
	if _, err := dtf.apply([]Token{{Term: "plain"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error for delimited_term_freq without delimiter")
	}

	// pattern_replace token filter: empty-match expansion exceeding MaxTokenTermBytes & scanWork limit.
	prEmpty, err := buildTokenFilter("pr_empty", "pattern_replace", map[string]any{
		"pattern":     "",
		"replacement": strings.Repeat("x", 1000),
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(pattern_replace empty) failed: %v", err)
	}
	if _, err := prEmpty.apply([]Token{{Term: strings.Repeat("a", 40)}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected term length exceeded error for empty-match pattern_replace")
	}
	prLongRepl, err := buildTokenFilter("pr_long", "pattern_replace", map[string]any{
		"pattern":     "a",
		"replacement": strings.Repeat("b", 300000),
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(pattern_replace long) failed: %v", err)
	}
	// 900 * 300000 > 256<<20 (268,435,456) -> triggers scanWork > maxPatternReplaceScanBytes.
	if _, err := prLongRepl.apply([]Token{{Term: strings.Repeat("a", 900)}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected scanWork limit error for pattern_replace token filter")
	}
	// Prefix exceeding MaxTokenTermBytes on non-empty match.
	prPrefix, err := buildTokenFilter("pr_prefix", "pattern_replace", map[string]any{
		"pattern":     "z",
		"replacement": "y",
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(pattern_replace prefix) failed: %v", err)
	}
	if _, err := prPrefix.apply([]Token{{Term: strings.Repeat("a", MaxTokenTermBytes+10) + "z"}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected prefix > MaxTokenTermBytes error")
	}

	// condition token filter with tight budget (remBytes <= 0, subMaxToks <= 0, addToken error).
	condFilt, err := buildTokenFilter("cond", "condition", map[string]any{
		"script": map[string]any{"source": "token.term.length() > 1"},
		"filter": []any{"lowercase"},
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(condition) failed: %v", err)
	}
	if _, err := condFilt.apply([]Token{{Term: "AB"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 0}); err == nil {
		t.Fatalf("expected condition filter budget error")
	}
	if _, err := condFilt.apply([]Token{{Term: "AB"}}, &tokenStreamBudget{maxTokens: 1, maxBytes: 0, usedBytes: 5}); err == nil {
		t.Fatalf("expected condition filter remBytes<0 budget error")
	}

	// multiplexer with tight budget (remBytes < 0) and sub-filter error.
	muxErrFilt, err := buildTokenFilter("mux_err", "multiplexer", map[string]any{
		"filters":           []any{"lowercase"},
		"preserve_original": false,
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(multiplexer) failed: %v", err)
	}
	if _, err := muxErrFilt.apply([]Token{{Term: "HELLO"}}, &tokenStreamBudget{maxTokens: 5, maxBytes: 1, usedBytes: 10}); err == nil {
		t.Fatalf("expected multiplexer remBytes<0 budget error")
	}
	// multiplexer branch error via sub-filter failure.
	muxSubErr, err := buildTokenFilter("mux_sub_err", "multiplexer", map[string]any{
		"filters": []any{"dtf_bad"},
	}, false, filterBuildContext{
		cfg: &IndexAnalysisConfig{
			FilterDefs: map[string]map[string]any{
				"dtf_bad": {"type": "delimited_term_freq"},
			},
		},
	})
	if err != nil {
		t.Fatalf("buildTokenFilter(mux_sub_err) failed: %v", err)
	}
	if _, err := muxSubErr.apply([]Token{{Term: "bad|notanint"}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected multiplexer branch error on invalid delimited_term_freq")
	}

	// pattern_capture with tight byte budget.
	pcap, err := buildTokenFilter("pcap", "pattern_capture", map[string]any{
		"patterns":          []any{"([a-z]+)"},
		"preserve_original": false,
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(pattern_capture) failed: %v", err)
	}
	if _, err := pcap.apply([]Token{{Term: "abcdef"}}, &tokenStreamBudget{maxTokens: 5, maxBytes: 2}); err == nil {
		t.Fatalf("expected pattern_capture byte budget error")
	}

	// char_filters: applyHTMLStrip entity abort & hasRunePrefixFold non-ASCII & applyPatternReplaceCharFilter overflow.
	outHTML, err := applyHTMLStrip(newCharStream("& foo; &<bar; &&amp; <![À", 0), nil)
	if err != nil {
		t.Fatalf("applyHTMLStrip failed: %v", err)
	}
	if !strings.Contains(outHTML.String(), "& foo;") || !strings.Contains(outHTML.String(), "&&") {
		t.Fatalf("unexpected applyHTMLStrip output: %q", outHTML.String())
	}

	// applyPatternReplaceCharFilter exceeding MaxCharFilterOutputRunes.
	bigInput := newCharStream(strings.Repeat("a", 10), 0)
	longRepl := strings.Repeat("b", 120000)
	reA := regexp.MustCompile("a")
	if _, err := applyPatternReplaceCharFilter(bigInput, reA, longRepl); err == nil {
		t.Fatalf("expected MaxCharFilterOutputRunes exceeded error for non-empty pattern_replace")
	}
	reEmpty := regexp.MustCompile("")
	if _, err := applyPatternReplaceCharFilter(bigInput, reEmpty, longRepl); err == nil {
		t.Fatalf("expected MaxCharFilterOutputRunes exceeded error for empty-match pattern_replace")
	}
	// Too complex regex pattern with >=3 combining marks.
	if _, err := compileJavaRegex("a\u0300\u0301\u0302[unclosed", ""); err == nil {
		t.Fatalf("expected error for invalid regex with combining marks")
	}
}

func TestRound77TokenizersMLScriptsAndAnalyzeHelpers(t *testing.T) {
	t.Parallel()

	// tokenizePathHierarchy edge cases: skip >= len(spans), reverse skipped < skip, tight budget.
	if toks, err := tokenizePathHierarchy(newCharStream("/a/b", 0), 0, '/', '/', false, 10, newTokenStreamBudget(10)); err != nil || toks != nil {
		t.Fatalf("expected nil,nil when skip >= spans, got toks=%v err=%v", toks, err)
	}
	if toks, err := tokenizePathHierarchy(newCharStream("/a/b", 0), 0, '/', '/', true, 10, newTokenStreamBudget(10)); err != nil || toks != nil {
		t.Fatalf("expected nil,nil when reverse skipped < skip, got toks=%v err=%v", toks, err)
	}
	if _, err := tokenizePathHierarchy(newCharStream("/alpha/beta", 0), 0, '/', '/', false, 0, &tokenStreamBudget{maxTokens: 10, maxBytes: 3}); err == nil {
		t.Fatalf("expected budget error in tokenizePathHierarchy")
	}

	// tokenizeStandard budget errors across all token types.
	for _, sample := range []string{
		"https://example.com",
		"あいう",
		"アイウ",
		"한국어",
		"ภาษาไทย",
		"😀",
		"abcdef",
	} {
		if _, err := tokenizeStandard(newCharStream(sample, 0), 0, 255, true, &tokenStreamBudget{maxTokens: 10, maxBytes: 2}); err == nil {
			t.Fatalf("expected budget error in tokenizeStandard for %q", sample)
		}
	}

	// tokenizeThai tight budget.
	if _, err := tokenizeThai(newCharStream("กรุงเทพ", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error for Thai segment")
	}
	if _, err := tokenizeThai(newCharStream("hello", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error for non-Thai segment in tokenizeThai")
	}

	// ML tokenizers & char_filter.
	if _, err := applyFirstLineWithLettersCharFilter(charStream{runes: make([]rune, MaxCharFilterOutputRunes+1)}); err == nil {
		t.Fatalf("expected error for oversized input in applyFirstLineWithLettersCharFilter")
	}
	mlText := "https://example.com/p(1) ftp://host/f file:///tmp http:// C:\\win\\path /var/log user@host.com 0xdeadbeef a1b2 2017-12-13T10 word"
	mlToks, err := tokenizeML(newCharStream(mlText, 0), 0, true, newTokenStreamBudget(100))
	if err != nil || len(mlToks) == 0 {
		t.Fatalf("tokenizeML failed: toks=%v err=%v", mlToks, err)
	}
	for _, sample := range []string{"https://example.com/a", "C:\\foo\\bar", "/var/log", "hello"} {
		if _, err := tokenizeML(newCharStream(sample, 0), 0, true, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
			t.Fatalf("expected budget error in tokenizeML for %q", sample)
		}
		if _, err := tokenizeML(newCharStream(sample, 0), 0, true, &tokenStreamBudget{maxTokens: 10, maxBytes: 1}); err == nil {
			t.Fatalf("expected byte budget error in tokenizeML for %q", sample)
		}
	}

	// analyze.go, config.go, types.go, script_eval.go helpers.
	if norm, err := NormalizeTerm("", "lowercase", nil, Options{}); err != nil || norm != "" {
		t.Fatalf("expected empty NormalizeTerm for empty text, got %q err=%v", norm, err)
	}
	if _, err := NormalizeTerm("abc", "missing_norm", nil, Options{}); err == nil {
		t.Fatalf("expected error for missing normalizer")
	}
	if _, err := AnalyzeForQuery("hello", "missing_an", nil, Options{}); err == nil {
		t.Fatalf("expected error for missing analyzer in AnalyzeForQuery")
	}
	if _, err := AnalyzeTokens("hello", "missing_an", nil, Options{}); err == nil {
		t.Fatalf("expected error for missing analyzer in AnalyzeTokens")
	}

	// IndexAnalysisConfig helpers: UsesSynonymSet, MissingSynonymSets, HasNormalizer, NewRegistry.
	reg, err := NewRegistry(map[string]any{
		"settings": map[string]any{
			"index": map[string]any{
				"analysis": map[string]any{
					"filter": map[string]any{
						"my_syn": map[string]any{
							"type":         "synonym",
							"synonyms_set": "set_1",
						},
					},
					"analyzer": map[string]any{
						"my_an": map[string]any{
							"tokenizer": "standard",
							"filter":    []any{"my_syn"},
						},
					},
					"normalizer": map[string]any{
						"my_norm": map[string]any{
							"type":   "custom",
							"filter": []any{"lowercase"},
						},
					},
				},
			},
		},
	}, Options{
		ResolveSynonymSet: func(setID string) ([]string, error) {
			if setID == "set_1" {
				return []string{"foo => bar"}, nil
			}
			return nil, errors.New("not found")
		},
	})
	if err != nil {
		t.Fatalf("NewRegistry failed: %v", err)
	}
	if !reg.HasNormalizer("my_norm") || !reg.HasNormalizer("lowercase") {
		t.Fatalf("expected HasNormalizer true for my_norm and lowercase")
	}
	if got := reg.UsesSynonymSet("set_1"); len(got) != 1 || got[0] != "my_an" {
		t.Fatalf("expected UsesSynonymSet(set_1)=[my_an], got %v", got)
	}
	if got := reg.UsesSynonymSet(""); got != nil {
		t.Fatalf("expected nil for empty setID, got %v", got)
	}
	if got := reg.UsesSynonymSet("unknown"); got != nil {
		t.Fatalf("expected nil for unknown setID, got %v", got)
	}
	if miss := reg.MissingSynonymSets(func(string) ([]string, error) { return nil, errors.New("boom") }); len(miss) != 1 || miss[0] != "set_1" {
		t.Fatalf("expected MissingSynonymSets=[set_1], got %v", miss)
	}
	if miss := (*IndexAnalysisConfig)(nil).MissingSynonymSets(nil); miss != nil {
		t.Fatalf("expected nil on nil config")
	}

	// types.go methods: PayloadBase64, SingleTermAlternatives, PhrasePaths, IsEmpty.
	if got := (TokenOut{Payload: "not-hex!"}).PayloadBase64(); got != "" {
		t.Fatalf("expected empty PayloadBase64 on invalid hex, got %q", got)
	}
	if got := (QueryToken{}).PayloadBase64(); got != "" {
		t.Fatalf("expected empty QueryToken.PayloadBase64 when empty, got %q", got)
	}
	seg := QueryGraphSegment{Alternatives: [][]string{{"a"}, {"b"}}}
	if !seg.IsSingleTermAlternatives() || len(seg.SingleTermAlternatives()) != 2 {
		t.Fatalf("expected single term alternatives")
	}
	multiSeg := QueryGraphSegment{Alternatives: [][]string{{"a", "b"}}}
	if multiSeg.SingleTermAlternatives() != nil {
		t.Fatalf("expected nil SingleTermAlternatives for multi-term alt")
	}
	if !(QueryTokenGraph{}).IsEmpty() {
		t.Fatalf("expected empty QueryTokenGraph.IsEmpty() true")
	}
	if paths := (QueryTokenGraph{}).PhrasePaths(0); paths != nil {
		t.Fatalf("expected nil PhrasePaths on empty graph")
	}

	// script_eval.go error and edge branches.
	tokCtx := &TokenContext{Term: "abc"}
	for _, expr := range []string{
		"return 123",
		"123",
		"true || 1",
		"true && 1",
		"1 + true",
		"1 - true",
		"!1",
		"-\"abc\"",
		"\"unclosed",
		"(true",
		"unknownIdent",
		"true extra",
		"token.term += \"" + strings.Repeat("x", MaxTokenTermBytes) + "\"",
		"token.term = \"" + strings.Repeat("x", MaxTokenTermBytes+1) + "\"",
		"params",
		"params[1",
		"token.term.length(",
		"token.term.length)",
		"token.type.foo",
		"token.term.bar()",
		"token.type = \"word\" extra",
	} {
		if _, err := DefaultEvalPredicateScript(map[string]any{"source": expr}, tokCtx); err == nil {
			t.Fatalf("expected error from DefaultEvalPredicateScript(%q)", expr)
		}
	}
}

func TestRound77CompoundFiltersCharStreamAndConfig(t *testing.T) {
	t.Parallel()

	bctx := filterBuildContext{}

	// charStream & charStreamBuilder edge cases.
	cs := newCharStream("abc", 0)
	if s, e := cs.sliceOffsets(0, 10); s != 0 || e != 3 {
		t.Fatalf("expected sliceOffsets clamped to (0,3), got (%d,%d)", s, e)
	}
	bigBuilder := newCharStreamBuilder(charStream{runes: make([]rune, MaxCharFilterOutputRunes+1)})
	bigBuilder.appendReplacement(make([]rune, MaxCharFilterOutputRunes), 0, 1)
	bigBuilder.appendUnchanged(cs, 0)
	if !bigBuilder.exceeded {
		t.Fatalf("expected appendUnchanged to mark builder exceeded")
	}
	bigBuilder.appendUnchanged(cs, 0) // early return when already exceeded
	rangeBuilder := newCharStreamBuilder(cs)
	rangeBuilder.appendReplacement(make([]rune, MaxCharFilterOutputRunes-1), 0, 1)
	rangeBuilder.appendRangeUnchanged(cs, 0, 2)
	if !rangeBuilder.exceeded {
		t.Fatalf("expected appendRangeUnchanged to mark builder exceeded")
	}
	// applyCharTransform empty input, oversized input, and b.exceeded.
	if out, err := applyCharTransform(charStream{}, nil, nil); err != nil || out.String() != "" {
		t.Fatalf("expected empty applyCharTransform passthrough, got %q err=%v", out.String(), err)
	}
	if _, err := applyCharTransform(charStream{runes: make([]rune, MaxCharFilterOutputRunes+1)}, nil, nil); err == nil {
		t.Fatalf("expected oversized input error in applyCharTransform")
	}
	if _, err := applyCharTransform(newCharStream("aa", 0), nil, func(rune) (string, bool) {
		return strings.Repeat("b", MaxCharFilterOutputRunes), true
	}); err == nil {
		t.Fatalf("expected exceeded error in per-rune applyCharTransform")
	}

	// NGram & EdgeNGram tight budgets and preserve_original.
	edgeNG, err := buildTokenFilter("edge_ng", "edge_ngram", map[string]any{
		"min_gram":          1,
		"max_gram":          4,
		"preserve_original": true,
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(edge_ngram) failed: %v", err)
	}
	if toks, err := edgeNG.apply([]Token{{Term: "ab"}}, newTokenStreamBudget(10)); err != nil || len(toks) != 2 {
		t.Fatalf("unexpected edge_ngram(ab) result: %v err=%v", toks, err)
	}
	if _, err := edgeNG.apply([]Token{{Term: "ab"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected canAddOne error in edge_ngram")
	}
	if _, err := edgeNG.apply([]Token{{Term: "ab"}}, &tokenStreamBudget{maxTokens: 5, maxBytes: 0}); err == nil {
		t.Fatalf("expected addToken byte error in edge_ngram")
	}
	if _, err := edgeNG.apply([]Token{{Term: "abcde"}}, &tokenStreamBudget{maxTokens: 4, maxBytes: 100}); err == nil {
		t.Fatalf("expected preserve_original budget error in edge_ngram")
	}
	ng, err := buildTokenFilter("ng", "ngram", map[string]any{"min_gram": 1, "max_gram": 2}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(ngram) failed: %v", err)
	}
	if _, err := ng.apply([]Token{{Term: "abc"}}, &tokenStreamBudget{maxTokens: 5, maxBytes: 0}); err == nil {
		t.Fatalf("expected byte budget error in ngram")
	}

	// Shingle tight budgets & output_unigrams_if_no_shingles.
	shU, err := buildTokenFilter("sh_u", "shingle", map[string]any{"output_unigrams": true}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(sh_u) failed: %v", err)
	}
	if _, err := shU.apply([]Token{{Term: "aa", Position: 0}}, &tokenStreamBudget{maxTokens: 2, maxBytes: 1}); err == nil {
		t.Fatalf("expected byte budget error on shingle unigram")
	}
	shNoU, err := buildTokenFilter("sh_nou", "shingle", map[string]any{"output_unigrams": false}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(sh_nou) failed: %v", err)
	}
	if _, err := shNoU.apply([]Token{{Term: "aa", Position: 0}, {Term: "bb", Position: 1}}, &tokenStreamBudget{maxTokens: 2, maxBytes: 1}); err == nil {
		t.Fatalf("expected byte budget error on shingle compound")
	}
	shIfNone, err := buildTokenFilter("sh_ifnone", "shingle", map[string]any{
		"output_unigrams":                false,
		"output_unigrams_if_no_shingles": true,
		"min_shingle_size":               3,
		"max_shingle_size":               4,
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(sh_ifnone) failed: %v", err)
	}
	if _, err := shIfNone.apply([]Token{{Term: "aa", Position: 0}}, &tokenStreamBudget{maxTokens: 2, maxBytes: 1}); err == nil {
		t.Fatalf("expected byte budget error on shingle output_unigrams_if_no_shingles")
	}

	// CommonGrams index/query modes & oversized gram + tight budgets.
	bigHalf := strings.Repeat("a", MaxTokenTermBytes/2+2)
	cgIdx, err := buildTokenFilter("cg_idx", "common_grams", map[string]any{"common_words": []any{bigHalf}}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(cg_idx) failed: %v", err)
	}
	if _, err := cgIdx.apply([]Token{{Term: bigHalf, Position: 0}}, &tokenStreamBudget{maxTokens: 1, maxBytes: 1}); err == nil {
		t.Fatalf("expected budget error in common_grams index mode")
	}
	if _, err := cgIdx.apply([]Token{{Term: bigHalf, Position: 0}, {Term: bigHalf, Position: 1}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes exceeded error in common_grams index mode")
	}
	cgQ, err := buildTokenFilter("cg_q", "common_grams", map[string]any{"common_words": []any{bigHalf}, "query_mode": true}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(cg_q) failed: %v", err)
	}
	if _, err := cgQ.apply([]Token{{Term: bigHalf, Position: 0}, {Term: bigHalf, Position: 1}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes exceeded error in common_grams query mode")
	}
	cgQSmall, err := buildTokenFilter("cg_qs", "common_grams", map[string]any{"common_words": []any{"the"}, "query_mode": true}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(cg_qs) failed: %v", err)
	}
	if _, err := cgQSmall.apply([]Token{{Term: "the", Position: 0}, {Term: "dog", Position: 1}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error in common_grams query mode emit")
	}

	// Decompounder byte budget on both all-subwords and only_longest_match.
	decAll, err := buildTokenFilter("dec_all", "dictionary_decompounder", map[string]any{"word_list": []any{"foo"}}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(dec_all) failed: %v", err)
	}
	if _, err := decAll.apply([]Token{{Term: "foobar"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected orig budget error in decompounder")
	}
	if _, err := decAll.apply([]Token{{Term: "foobar"}}, &tokenStreamBudget{maxTokens: 5, maxBytes: 6}); err == nil {
		t.Fatalf("expected subword byte budget error in decompounder")
	}
	decLong, err := buildTokenFilter("dec_long", "dictionary_decompounder", map[string]any{"word_list": []any{"foo"}, "only_longest_match": true}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(dec_long) failed: %v", err)
	}
	if _, err := decLong.apply([]Token{{Term: "foobar"}}, &tokenStreamBudget{maxTokens: 5, maxBytes: 6}); err == nil {
		t.Fatalf("expected longest subword byte budget error in decompounder")
	}

	// Synonym dynamic synonyms_set edge cases & analyzer phrase error.
	synDynCfg, err := NewRegistry(map[string]any{
		"settings": map[string]any{
			"index": map[string]any{
				"analysis": map[string]any{
					"filter": map[string]any{
						"bad_dtf":   map[string]any{"type": "delimited_term_freq"},
						"syn_empty": map[string]any{"type": "synonym", "synonyms_set": "empty_set", "updateable": true},
						"syn_bad":   map[string]any{"type": "synonym", "synonyms_set": "bad_set", "updateable": true},
					},
					"analyzer": map[string]any{
						"fail_an": map[string]any{"tokenizer": "whitespace", "filter": []any{"bad_dtf"}},
					},
				},
			},
		},
	}, Options{
		ResolveSynonymSet: func(setID string) ([]string, error) {
			switch setID {
			case "empty_set":
				return nil, nil
			case "bad_set":
				return []string{"a => => b"}, nil
			default:
				return []string{"ok => yes"}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewRegistry synDynCfg failed: %v", err)
	}
	synEmpty, err := resolveTokenFilterStep("syn_empty", filterBuildContext{
		cfg:  synDynCfg,
		opts: Options{ResolveSynonymSet: func(string) ([]string, error) { return nil, nil }},
	})
	if err != nil {
		t.Fatalf("resolveTokenFilterStep(syn_empty) failed: %v", err)
	}
	if _, err := synEmpty.apply([]Token{{Term: "x"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on empty synonym set passthrough")
	}
	synBad, err := resolveTokenFilterStep("syn_bad", filterBuildContext{
		cfg:  synDynCfg,
		opts: Options{ResolveSynonymSet: func(string) ([]string, error) { return []string{","}, nil }},
	})
	if err != nil {
		t.Fatalf("resolveTokenFilterStep(syn_bad) failed: %v", err)
	}
	if _, err := synBad.apply([]Token{{Term: "x"}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected compile error on bad dynamic synonym set")
	}
	if _, err := buildTokenFilter("syn_an", "synonym", map[string]any{"analyzer": "fail_an", "synonyms": []any{"foo|bad => baz"}}, false, filterBuildContext{cfg: synDynCfg}); err == nil {
		t.Fatalf("expected error from failing phrase analyzer in synonym")
	}

	// Config & Analyze validation edge cases.
	if cfgEmpty, err := NewRegistry(nil, Options{}); err != nil || cfgEmpty == nil {
		t.Fatalf("expected NewRegistry(nil) default config, got err=%v", err)
	}
	for _, badSettings := range []map[string]any{
		{"settings": map[string]any{"index": map[string]any{"analyze": map[string]any{"max_token_count": -1}}}},
		{"settings": map[string]any{"index": map[string]any{"max_ngram_diff": -1}}},
		{"settings": map[string]any{"index": map[string]any{"max_shingle_diff": -1}}},
		{"settings": map[string]any{"index": map[string]any{"analysis": map[string]any{"normalizer": map[string]any{"bad_norm": map[string]any{"type": "unknown_norm"}}}}}},
		{"settings": map[string]any{"index": map[string]any{"analysis": map[string]any{"normalizer": map[string]any{"bad_icu": map[string]any{"type": "icu_normalizer", "name": "bogus"}}}}}},
		{"settings": map[string]any{"index": map[string]any{"analysis": map[string]any{"normalizer": map[string]any{"bad_tf": map[string]any{"type": "custom", "token_filter": []any{"nonexistent_tf"}}}}}}},
	} {
		if _, err := NewRegistry(badSettings, Options{}); err == nil {
			t.Fatalf("expected NewRegistry error for %+v", badSettings)
		}
	}
	// Dotted settings deep merge collision + token_filter alias + icu_normalizer standalone normalizer + excessive chain length.
	regMerged, err := NewRegistry(map[string]any{
		"settings": map[string]any{
			"index.analysis.token_filter.my_low": map[string]any{"type": "lowercase"},
			"index.analysis.normalizer.n_icu":    map[string]any{"type": "icu_normalizer", "name": "nfkc"},
			"index":                              map[string]any{"analysis": map[string]any{"filter": map[string]any{"my_low2": map[string]any{"type": "uppercase"}}}},
		},
	}, Options{})
	if err != nil {
		t.Fatalf("NewRegistry regMerged failed: %v", err)
	}
	if got := effectiveMaxTokenCount(&IndexAnalysisConfig{MaxTokenCount: MaxAllowedTokenCount + 50}); got != MaxAllowedTokenCount {
		t.Fatalf("expected clamped effectiveMaxTokenCount=%d, got %d", MaxAllowedTokenCount, got)
	}
	if norm, err := NormalizeTerm("Ａ", "n_icu", regMerged, Options{}); err != nil || norm != "A" {
		t.Fatalf("expected icu_normalizer n_icu('Ａ')='A', got %q err=%v", norm, err)
	}
	tooMany := make([]any, MaxFilterChainLength+1)
	for i := range tooMany {
		tooMany[i] = "lowercase"
	}
	if _, _, _, err := compileCustomChain(tooMany, "standard", nil, false, nil, Options{}); err == nil {
		t.Fatalf("expected error for char_filter chain > MaxFilterChainLength")
	}
	if _, _, _, err := compileCustomChain(nil, "standard", tooMany, false, nil, Options{}); err == nil {
		t.Fatalf("expected error for filter chain > MaxFilterChainLength")
	}
	if _, _, _, err := compileCustomChain([]any{"nonexistent_cf"}, "standard", nil, false, nil, Options{}); err == nil {
		t.Fatalf("expected error for nonexistent char_filter")
	}
	if _, err := resolveTokenFilterStep("plain", filterBuildContext{depth: maxFilterNestingDepth}); err == nil {
		t.Fatalf("expected maxFilterNestingDepth error")
	}
	var nilBudget *tokenStreamBudget
	if err := nilBudget.canAddOne(); err != nil {
		t.Fatalf("expected nil from nilBudget.canAddOne, got %v", err)
	}
	if b := newTokenStreamBudget(MaxAllowedTokenCount + 10); b.maxTokens != MaxAllowedTokenCount {
		t.Fatalf("expected newTokenStreamBudget clamped to %d, got %d", MaxAllowedTokenCount, b.maxTokens)
	}
	if err := newTokenStreamBudget(10).add(MaxTokenTermBytes + 1); err == nil {
		t.Fatalf("expected error from budget.add(> MaxTokenTermBytes)")
	}
	if err := (&tokenStreamBudget{maxTokens: 0}).canAddOne(); err == nil {
		t.Fatalf("expected error from canAddOne with maxTokens=0")
	}
	// buildTokenizerWithOpts / resolveNamedNormalizer invalid icu_normalizer and stopwords single/preset forms.
	if _, err := buildTokenFilter("sw_str", "stop", map[string]any{"stopwords": "the"}, false, bctx); err != nil {
		t.Fatalf("expected stop with string stopwords to build, got %v", err)
	}
	if _, err := buildTokenFilter("sw_preset", "stop", map[string]any{"stopwords": []any{"_english_"}}, false, bctx); err != nil {
		t.Fatalf("expected stop with [_english_] stopwords to build, got %v", err)
	}
}

func TestRound77StemmersNormalizersAndPhoneticsEdgeCases(t *testing.T) {
	t.Parallel()

	// normalizers_unicode.go edge branches.
	if got := normalizeScandinavian("ax"); got != "ax" {
		t.Fatalf("expected normalizeScandinavian('ax')='ax', got %q", got)
	}
	if got := foldScandinavian("ax"); got != "ax" {
		t.Fatalf("expected foldScandinavian('ax')='ax', got %q", got)
	}
	if got := foldScandinavian("oa"); got != "oa" {
		t.Fatalf("expected foldScandinavian('oa')='oa', got %q", got)
	}
	if got := foldScandinavian("øå"); got != "oa" {
		t.Fatalf("expected foldScandinavian('øå')='oa', got %q", got)
	}
	if got := lowercaseWithLang("I\u0307", "turkish"); got == "" {
		t.Fatalf("expected non-empty turkish lowercase")
	}
	if got := lowercaseWithLang("ABC", "other_lang"); got != "abc" {
		t.Fatalf("expected fallback lowercase 'abc', got %q", got)
	}
	if isIrishUpperVowel('X') {
		t.Fatalf("expected isIrishUpperVowel('X')=false")
	}
	if got := applyClassicFilter(Token{Term: "foo's", Type: "word"}); got.Term != "foo" {
		t.Fatalf("unexpected applyClassicFilter(word foo's) output: %+v", got)
	}
	if got := applyClassicFilter(Token{Term: "U.S.A.", Type: "<ACRONYM>"}); got.Term != "USA" {
		t.Fatalf("unexpected applyClassicFilter(acronym) output: %+v", got)
	}

	// plugins_analysis.go isolated helpers.
	if got := normalizeICURune('ß', "nfkc_cf", true); got != "ss" {
		t.Fatalf("expected 'ß' -> 'ss' in nfkc_cf, got %q", got)
	}
	if got := convertCJKNumberString("not_cjk_num"); got != "not_cjk_num" {
		t.Fatalf("expected non-CJK string unchanged, got %q", got)
	}
	if _, err := buildPluginTokenFilter("col_up", "icu_collation", map[string]any{"case_first": "upper"}, false, filterBuildContext{}); err != nil {
		t.Fatalf("icu_collation(case_first=upper) failed: %v", err)
	}

	// plugins_phonetic.go Metaphone / DoubleMetaphone edge branches.
	if got := encodeMetaphone("CK", 4); got == "" {
		t.Fatalf("expected non-empty metaphone for CK")
	}
	if got := encodeMetaphone("ABCDEF", 2); len(got) != 2 {
		t.Fatalf("expected maxCodeLen=2 truncation in encodeMetaphone, got %q", got)
	}
	if p, _ := encodeDoubleMetaphone("WRITE$WAGON", 8); !strings.HasPrefix(p, "RT") {
		t.Fatalf("expected WRITE$WAGON double metaphone to handle WR and '$', got %q", p)
	}

	// stemmers.go edge branches.
	_ = stemKStem("talking")
	_ = stemKStem("talked")
	if !porterIsConsonant([]byte("yes"), 0) {
		t.Fatalf("expected initial 'y' to be consonant")
	}
	if porterHasVowel([]byte("bcdf")) {
		t.Fatalf("expected no vowel in bcdf")
	}
	if porterCVC([]byte("ab")) {
		t.Fatalf("expected false for 2-byte porterCVC")
	}
	_ = stemFrench("châteaux")
	_ = stemLightFrench("balles")
	_ = stemDutch("liefs")
}

func TestRound77TokenizersPluginsFiltersAndPipelineErrors(t *testing.T) {
	t.Parallel()

	bctx := filterBuildContext{}

	// tokenizePathHierarchy single-delim & tight budget.
	if _, err := tokenizePathHierarchy(newCharStream("/", 0), 0, '/', '/', false, 0, &tokenStreamBudget{maxTokens: 1, maxBytes: 0}); err == nil {
		t.Fatalf("expected budget error on single slash PathHierarchy")
	}
	if toks, err := tokenizePathHierarchy(newCharStream("/", 0), 0, '/', '/', false, 1, newTokenStreamBudget(10)); err != nil || toks != nil {
		t.Fatalf("expected nil,nil for single slash with skip=1, got %v err=%v", toks, err)
	}

	// NGram / EdgeNGram / Pattern / UAX / SimplePattern / SimplePatternSplit tight budgets.
	ngTok, err := buildTokenizer("ng_tok", "ngram", map[string]any{"min_gram": 1, "max_gram": 2}, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(ngram) failed: %v", err)
	}
	if _, err := ngTok.tokenize(newCharStream("abc", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected maxTokens=0 error in ngram tokenizer")
	}
	if _, err := ngTok.tokenize(newCharStream("abc", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 0}); err == nil {
		t.Fatalf("expected maxBytes=0 error in ngram tokenizer")
	}
	edgeTok, err := buildTokenizer("edge_tok", "edge_ngram", map[string]any{"min_gram": 1, "max_gram": 2}, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(edge_ngram) failed: %v", err)
	}
	if _, err := edgeTok.tokenize(newCharStream("abc", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 0}); err == nil {
		t.Fatalf("expected maxBytes=0 error in edge_ngram tokenizer")
	}
	patSplit, err := buildTokenizer("pat_split", "pattern", map[string]any{"pattern": ","}, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(pattern split) failed: %v", err)
	}
	if _, err := patSplit.tokenize(newCharStream("abc,def", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 0}); err == nil {
		t.Fatalf("expected maxBytes=0 error in pattern split tokenizer")
	}
	patGrp, err := buildTokenizer("pat_grp", "pattern", map[string]any{"pattern": "([a-z]+)", "group": 1}, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(pattern group) failed: %v", err)
	}
	if _, err := patGrp.tokenize(newCharStream("abc def", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 0}); err == nil {
		t.Fatalf("expected maxBytes=0 error in pattern group tokenizer")
	}
	uaxTok, err := buildTokenizer("uax", "uax_url_email", nil, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(uax_url_email) failed: %v", err)
	}
	if _, err := uaxTok.tokenize(newCharStream("user@example.com https://example.com hello", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error on URL/email in UAX tokenizer")
	}
	if _, err := uaxTok.tokenize(newCharStream("hello", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error on ASCII in UAX tokenizer")
	}
	spTok, err := buildTokenizer("sp", "simple_pattern", map[string]any{"pattern": "[a-z]+"}, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(simple_pattern) failed: %v", err)
	}
	if _, err := spTok.tokenize(newCharStream("abc def", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected maxTokens=0 error in simple_pattern tokenizer")
	}
	if _, err := spTok.tokenize(newCharStream("abc def", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error in simple_pattern tokenizer")
	}
	spsTok, err := buildTokenizer("sps", "simple_pattern_split", map[string]any{"pattern": ","}, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(simple_pattern_split) failed: %v", err)
	}
	if _, err := spsTok.tokenize(newCharStream("abc,def", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected maxTokens=0 error in simple_pattern_split tokenizer")
	}
	if _, err := spsTok.tokenize(newCharStream("abc,def", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error in simple_pattern_split tokenizer")
	}
	if _, err := spsTok.tokenize(newCharStream(",abc", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error on tail in simple_pattern_split tokenizer")
	}

	// plugins_analysis.go: buildPluginAnalyzer invalid kuromoji_completion mode, tokenizeICU tight budgets, kuromoji_completion filter budgets.
	if _, err := buildPluginAnalyzer("kc_bad_mode", "kuromoji_completion", map[string]any{"mode": "invalid"}, 100, bctx); err == nil {
		t.Fatalf("expected error for invalid kuromoji_completion mode")
	}
	icuTok, err := buildPluginTokenizer("icu", "icu_tokenizer", nil, Options{})
	if err != nil {
		t.Fatalf("buildPluginTokenizer(icu_tokenizer) failed: %v", err)
	}
	if _, err := icuTok.tokenize(newCharStream("中华人民共和国", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected maxTokens=0 error on CJK in icu_tokenizer")
	}
	if _, err := icuTok.tokenize(newCharStream("中华人民共和国", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error on CJK in icu_tokenizer")
	}
	if _, err := icuTok.tokenize(newCharStream("hello", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected maxTokens=0 error on ASCII fallback in icu_tokenizer")
	}
	kcQuery, err := buildPluginTokenFilter("kc_q", "kuromoji_completion", map[string]any{"mode": "query"}, false, bctx)
	if err != nil {
		t.Fatalf("buildPluginTokenFilter(kc_q) failed: %v", err)
	}
	if _, err := kcQuery.apply([]Token{{Term: "東京"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on surface in kuromoji_completion query mode")
	}
	if _, err := kcQuery.apply([]Token{{Term: "東京"}}, &tokenStreamBudget{maxTokens: 1, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on romaji in kuromoji_completion query mode")
	}
	kcIndex, err := buildPluginTokenFilter("kc_i", "kuromoji_completion", map[string]any{"mode": "index"}, false, bctx)
	if err != nil {
		t.Fatalf("buildPluginTokenFilter(kc_i) failed: %v", err)
	}
	if _, err := kcIndex.apply([]Token{{Term: "東京"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on surface in kuromoji_completion index mode")
	}

	// filters.go: pattern_replace multi-byte rune past MaxTokenTermBytes & condition subMaxToks < 0.
	prMulti, err := buildTokenFilter("pr_multi", "pattern_replace", map[string]any{"pattern": "^|z*", "replacement": ""}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(pr_multi) failed: %v", err)
	}
	if _, err := prMulti.apply([]Token{{Term: strings.Repeat("a", MaxTokenTermBytes-1) + "é"}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes exceeded on trailing multi-byte rune")
	}
	condNegSub, err := buildTokenFilter("cond_neg", "condition", map[string]any{
		"script": map[string]any{"source": "token.term == \"AB\""},
		"filter": []any{"lowercase"},
	}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(cond_neg) failed: %v", err)
	}
	if _, err := condNegSub.apply([]Token{{Term: "AB"}}, &tokenStreamBudget{maxTokens: 1, curTokens: 5, maxBytes: 100}); err == nil {
		t.Fatalf("expected condition filter curTokens > maxTokens error")
	}

	// analyze.go: resolveRequestPipeline edge cases & invalid chains.
	tooManySteps := make([]any, MaxFilterChainLength+1)
	for i := range tooManySteps {
		tooManySteps[i] = "lowercase"
	}
	for _, req := range []AnalyzeRequest{
		{Text: []string{"hi"}, CharFilter: tooManySteps},
		{Text: []string{"hi"}, Filter: tooManySteps},
		{Text: []string{"hi"}, Analyzer: "standard", Normalizer: "lowercase"},
		{Text: []string{"hi"}, Normalizer: "lowercase", Filter: []any{"lowercase"}},
		{Text: []string{"hi"}, Filter: []any{"nonexistent_adhoc_filter"}},
		{Text: []string{"hi"}, Tokenizer: "nonexistent_adhoc_tok"},
	} {
		if _, err := Analyze(req); err == nil {
			t.Fatalf("expected Analyze error for invalid request %+v", req)
		}
	}
	if resp, err := Analyze(AnalyzeRequest{Text: []string{"ABC"}, Filter: []any{"lowercase"}}); err != nil || len(resp.Tokens) != 1 || resp.Tokens[0].Token != "abc" {
		t.Fatalf("expected ad-hoc filter-only normalizer to produce ['abc'], got %+v err=%v", resp, err)
	}

	// zero_width_spaces char_filter oversized check & expandJavaReplacement maxOutBytes guards.
	zwsCF, err := buildCharFilter("zws", "zero_width_spaces", nil, Options{})
	if err != nil {
		t.Fatalf("buildCharFilter(zero_width_spaces) failed: %v", err)
	}
	if _, err := zwsCF.apply(charStream{runes: make([]rune, MaxCharFilterOutputRunes+1)}); err == nil {
		t.Fatalf("expected oversized error in zero_width_spaces")
	}
	if _, err := expandJavaReplacement("a", []int{0, 1}, `\b`, 0); err == nil {
		t.Fatalf("expected errReplacementTooLarge for escaped char at maxOutBytes=0")
	}
	if _, err := expandJavaReplacement("a", []int{0, 1}, "b", 0); err == nil {
		t.Fatalf("expected errReplacementTooLarge for literal char at maxOutBytes=0")
	}

	// word_delimiter budget & catenate_all MaxTokenTermBytes guards.
	wd, err := buildTokenFilter("wd", "word_delimiter", map[string]any{"catenate_all": true}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(word_delimiter) failed: %v", err)
	}
	if _, err := wd.apply([]Token{{Term: "hello"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error in word_delimiter single subword")
	}
	wdLong := strings.Repeat("a", MaxTokenTermBytes/2+2) + "-" + strings.Repeat("b", MaxTokenTermBytes/2+2)
	if _, err := wd.apply([]Token{{Term: wdLong}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes error in word_delimiter catenate_all")
	}

	// script_eval.go: float32 comparisons & string methods.
	if lf, ok := toFloat64Script(float32(1.5)); !ok || lf != 1.5 {
		t.Fatalf("expected float32(1.5) in toFloat64Script")
	}
	if res, err := DefaultEvalPredicateScript(map[string]any{"source": "token.term.toLowerCase() == \"abc\" && 1 < 2"}, &TokenContext{Term: "ABC"}); err != nil || !res {
		t.Fatalf("expected true from script string method & < comparison, got res=%v err=%v", res, err)
	}
	if _, err := DefaultEvalPredicateScript(map[string]any{"source": "token.term = \"unterminated"}, &TokenContext{Term: "a"}); err == nil {
		t.Fatalf("expected unterminated string error in script_eval")
	}

	// plugins_phonetic.go: Cologne/Haase/BeiderMorse & replace/inject budget errors.
	if got := encodeKoelnerOrHaase("!!!", false); got != "" {
		t.Fatalf("expected empty Koelner for symbols, got %q", got)
	}
	if got := encodeKoelnerOrHaase("AUNOWNRBRWWSKRSKA", false); got == "" {
		t.Fatalf("expected non-empty Koelner variant-cap result")
	}
	if got := encodeKoelnerOrHaase("CX", true); !strings.Contains(got, "8") {
		t.Fatalf("expected Haase CX to hit C-X rule, got %q", got)
	}
	bmGerm, err := buildTokenFilter("bm_g", "phonetic", map[string]any{"encoder": "beider_morse", "languageset": []any{"german"}}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(beider_morse german) failed: %v", err)
	}
	if _, err := bmGerm.apply([]Token{{Term: "ceci"}}, newTokenStreamBudget(10)); err != nil {
		t.Fatalf("beider_morse german apply failed: %v", err)
	}
	bmReplace, err := buildTokenFilter("bm_rep", "phonetic", map[string]any{"encoder": "beider_morse", "replace": true}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(bm_rep) failed: %v", err)
	}
	if _, err := bmReplace.apply([]Token{{Term: "smith"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error in phonetic replace=true")
	}
	bmInject, err := buildTokenFilter("bm_inj", "phonetic", map[string]any{"encoder": "beider_morse", "replace": false}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(bm_inj) failed: %v", err)
	}
	if _, err := bmInject.apply([]Token{{Term: "smith"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on orig in phonetic replace=false")
	}
	if _, err := bmInject.apply([]Token{{Term: "smith"}}, &tokenStreamBudget{maxTokens: 1, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on injected code in phonetic replace=false")
	}

	// Extra edge cases: html_strip memoization, simple_pattern_split "", whitespace budget/len,
	// computeGraphSegments(empty), BuildQueryTokenGraph maxDFSVisits, types PhrasePaths/PayloadBase64, CJK no-unit.
	for _, sample := range []string{"<a b='<a b='<a b='", "<script x='<script x='", "</1>"} {
		if _, err := applyHTMLStrip(newCharStream(sample, 0), nil); err != nil {
			t.Fatalf("applyHTMLStrip(%q) unexpected err: %v", sample, err)
		}
	}
	spsEmpty, err := buildTokenizer("sps_e", "simple_pattern_split", map[string]any{"pattern": ""}, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(sps empty) failed: %v", err)
	}
	if toks, err := spsEmpty.tokenize(newCharStream("", 0), 0, newTokenStreamBudget(10)); err != nil || toks != nil {
		t.Fatalf("expected nil,nil on empty sps, got %v err=%v", toks, err)
	}
	if _, err := spsEmpty.tokenize(newCharStream(strings.Repeat("a", MaxTokenTermBytes+1), 0), 0, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes error in sps empty")
	}
	if _, err := spsEmpty.tokenize(newCharStream("abc", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error in sps empty")
	}
	wsTok, err := buildTokenizer("ws", "whitespace", nil, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(whitespace) failed: %v", err)
	}
	if _, err := wsTok.tokenize(newCharStream(strings.Repeat("a", MaxTokenTermBytes+1), 0), 0, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes error in whitespace tokenizer")
	}
	if _, err := wsTok.tokenize(newCharStream("abc", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error in whitespace tokenizer")
	}
	if segs := computeGraphSegments(nil, nil, nil); segs != nil {
		t.Fatalf("expected nil segments for empty posOrder, got %v", segs)
	}
	var fanToks []Token
	for i := 0; i < 11; i++ {
		fanToks = append(fanToks,
			Token{Term: "a", Position: i, PositionLength: 1},
			Token{Term: "b", Position: i, PositionLength: 1},
		)
	}
	fanToks = append(fanToks, Token{Term: "span", Position: 0, PositionLength: 11})
	if g := BuildQueryTokenGraph(fanToks); len(g.Segments) == 0 {
		t.Fatalf("expected non-empty graph for fanToks")
	}
	if got := (TokenOut{Payload: ""}).PayloadBase64(); got != "" {
		t.Fatalf("expected empty PayloadBase64 for empty payload")
	}
	_ = (QueryTokenGraph{Segments: []QueryGraphSegment{{Alternatives: nil}}}).PhrasePaths(0)
	if got := convertCJKNumberString("零"); got != "0" {
		t.Fatalf("expected '零' -> '0', got %q", got)
	}

	// analyze.go, char_filters.go, filters_compound.go synonym/synonym_graph extra edge cases.
	normStripCfg, err := NewRegistry(map[string]any{
		"settings": map[string]any{
			"index": map[string]any{
				"analysis": map[string]any{
					"char_filter": map[string]any{
						"strip_ws": map[string]any{"type": "pattern_replace", "pattern": "\\s+", "replacement": ""},
					},
					"normalizer": map[string]any{
						"norm_strip": map[string]any{"type": "custom", "char_filter": []any{"strip_ws"}},
					},
				},
			},
		},
	}, Options{})
	if err != nil {
		t.Fatalf("NewRegistry norm_strip failed: %v", err)
	}
	if norm, err := NormalizeTerm("   ", "norm_strip", normStripCfg, Options{}); err != nil || norm != "" {
		t.Fatalf("expected empty NormalizeTerm for blank stripped text, got %q err=%v", norm, err)
	}
	if _, err := Analyze(AnalyzeRequest{
		Text:   []string{"a b", "c d"},
		Config: &IndexAnalysisConfig{MaxTokenCount: 3},
	}); err == nil {
		t.Fatalf("expected MaxTokenCount exceeded for multi-element Analyze Text")
	}
	if _, err := AnalyzeTokens("a b c", "standard", &IndexAnalysisConfig{MaxTokenCount: 2}, Options{}); err == nil {
		t.Fatalf("expected MaxTokenCount exceeded in AnalyzeTokens")
	}
	cycCfg, err := NewRegistry(map[string]any{
		"settings": map[string]any{
			"index": map[string]any{
				"analysis": map[string]any{
					"filter": map[string]any{
						"syn_cyc": map[string]any{"type": "synonym", "analyzer": "an_cyc", "synonyms": []any{"a => b"}},
					},
					"analyzer": map[string]any{
						"an_cyc": map[string]any{"type": "custom", "tokenizer": "whitespace", "filter": []any{"syn_cyc"}},
					},
				},
			},
		},
	}, Options{})
	if err == nil && cycCfg != nil {
		_, _ = AnalyzeTokens("a", "an_cyc", cycCfg, Options{})
	}
	if hasRunePrefixFold(nil, "a") {
		t.Fatalf("expected false from hasRunePrefixFold(nil, 'a')")
	}
	if idx := indexRunes(nil, ""); idx != -1 {
		t.Fatalf("expected -1 from indexRunes(nil, ''), got %d", idx)
	}
	synFlat, err := buildTokenFilter("syn_flat", "synonym", map[string]any{"synonyms": []any{"foo, bar"}}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(syn_flat) failed: %v", err)
	}
	if _, err := synFlat.apply([]Token{{Term: "x"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on unmatched token in synonym filter")
	}
	if _, err := synFlat.apply([]Token{{Term: "foo"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on keepOrig token in synonym filter")
	}
	synGr, err := buildTokenFilter("syn_gr", "synonym_graph", map[string]any{"synonyms": []any{"foo, bar"}}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(syn_gr) failed: %v", err)
	}
	if _, err := synGr.apply([]Token{{Term: "x"}}, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected budget error on unmatched token in synonym_graph")
	}
	if toks, err := synGr.apply([]Token{
		{Term: "foo", Position: 0},
		{Term: "baz", Position: 0},
	}, newTokenStreamBudget(10)); err != nil || len(toks) == 0 {
		t.Fatalf("expected stacked token before synonym_graph match to succeed, got err=%v", err)
	}
	if toks, err := synGr.apply([]Token{
		{Term: "x", Position: 0},
		{Term: "foo", Position: 0},
	}, newTokenStreamBudget(10)); err != nil || len(toks) == 0 {
		t.Fatalf("expected stacked token entering synonym_graph match to succeed, got err=%v", err)
	}

	// Extra script_eval, config, and word_delimiter coverage.
	tokCtx2 := &TokenContext{Term: "abc"}
	if ok, err := DefaultEvalPredicateScript(map[string]any{"source": "; 1 != 2 && 1 <= 2 && 1 > 0 && 1 >= 1"}, tokCtx2); err != nil || !ok {
		t.Fatalf("expected true from multi-op script, got ok=%v err=%v", ok, err)
	}
	for _, badSrc := range []string{
		"return \"bad",
		"token.term += unknownIdent",
		"false || \"bad",
		"true && \"bad",
		"1 + \"bad",
		"1 + \"" + strings.Repeat("x", MaxTokenTermBytes) + "\"",
		"!\"bad",
		"token.term.toUpperCase() == \"ABC\" && \"a\" != \"b\" && \"bad",
	} {
		if _, err := DefaultEvalPredicateScript(map[string]any{"source": badSrc}, tokCtx2); err == nil {
			t.Fatalf("expected script error for %q", badSrc)
		}
	}
	if _, ok := extractBool("maybe"); ok {
		t.Fatalf("expected false from extractBool('maybe')")
	}
	if cfg, err := NewRegistry(map[string]any{"foo": "bar"}, Options{}); err != nil || cfg == nil {
		t.Fatalf("expected non-analysis config to succeed, got err=%v", err)
	}
	if cfg, err := NewRegistry(map[string]any{
		"foo":      1,
		"settings": map[string]any{"index": map[string]any{"max_ngram_diff": 2}},
		"index":    map[string]any{},
	}, Options{}); err != nil || cfg == nil {
		t.Fatalf("expected nested settings/index config to succeed, got err=%v", err)
	}
	if _, err := resolveCharFilterStep(map[string]any{"type": ""}, nil, Options{}); err == nil {
		t.Fatalf("expected error for empty inline char_filter type")
	}
	if _, err := resolveCharFilterStep(123, nil, Options{}); err == nil {
		t.Fatalf("expected error for invalid char_filter spec")
	}
	if _, err := resolveTokenizerStepWithOpts(map[string]any{"type": ""}, nil, Options{}); err == nil {
		t.Fatalf("expected error for empty inline tokenizer type")
	}
	if _, err := resolveTokenFilterStep(123, bctx); err == nil {
		t.Fatalf("expected error for invalid token filter spec")
	}
	wdCatW, err := buildTokenFilter("wd_cw", "word_delimiter", map[string]any{"catenate_words": true, "catenate_numbers": false}, false, bctx)
	if err != nil {
		t.Fatalf("buildTokenFilter(wd_cw) failed: %v", err)
	}
	if _, err := wdCatW.apply([]Token{{Term: "foo-123"}}, newTokenStreamBudget(10)); err != nil {
		t.Fatalf("expected wdCatW on foo-123 to succeed, got %v", err)
	}
	wdLongW := strings.Repeat("a", MaxTokenTermBytes/2+2) + "-" + strings.Repeat("b", MaxTokenTermBytes/2+2)
	if _, err := wdCatW.apply([]Token{{Term: wdLongW}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes exceeded in catenate_words")
	}

	// analyze.go PositionLength/TermFrequency < 1 normalization, script_eval remaining ops, config nested merge,
	// and standalone synonym phrase analyzer preceding char_filter / filter errors.
	if out := formatTokenOutSlice([]Token{{Term: "a", PositionLength: 0, TermFrequency: 0}}, false, nil); len(out) != 1 {
		t.Fatalf("expected 1 formatted token, got %v", out)
	}
	if g := buildQueryTokenGraph([]Token{{Term: "a", PositionLength: 0}}); len(g.Tokens) != 1 || g.Tokens[0].PositionLength != 1 {
		t.Fatalf("expected normalized PositionLength=1, got %+v", g.Tokens)
	}
	for _, s := range []string{"!(unknownIdent)", "params[unknownIdent]", "token.term.substring(1", `"a" <= 1`} {
		if _, err := DefaultEvalPredicateScript(map[string]any{"source": s}, tokCtx2); err == nil {
			t.Fatalf("expected script error for %q", s)
		}
	}
	if ok, err := DefaultEvalPredicateScript(map[string]any{"source": `"a" <= "b" && true != false`}, tokCtx2); err != nil || !ok {
		t.Fatalf("expected true for string <= and bool !=, got ok=%v err=%v", ok, err)
	}
	for i := 0; i < 6; i++ {
		_, _ = NewRegistry(map[string]any{
			"settings.index.analysis.filter.f1.type": "lowercase",
			"settings.index.analysis.filter.f1":      map[string]any{"language": "english"},
			"settings.index.analysis.filter":         map[string]any{"f2": map[string]any{"type": "uppercase"}},
		}, Options{})
	}
	badDTF, _ := buildTokenFilter("bdtf", "delimited_term_freq", nil, false, bctx)
	badCF, _ := buildCharFilter("bcf", "pattern_replace", map[string]any{"pattern": "a", "replacement": strings.Repeat("b", 120000)}, Options{})
	tokWS, _ := buildTokenizer("ws", "whitespace", nil, DefaultMaxNGramDiff)
	if _, err := buildTokenFilter("syn_cf_fail", "synonym", map[string]any{"synonyms": []any{"aaaaaaaaaa => z"}}, false, filterBuildContext{
		precedingChars: []*compiledCharFilter{badCF},
		chainTokenizer: tokWS,
	}); err == nil {
		t.Fatalf("expected precedingChars error in synonym phrase analyzer")
	}
	if _, err := buildTokenFilter("syn_tf_fail", "synonym", map[string]any{"synonyms": []any{"foo|notint => z"}}, false, filterBuildContext{
		chainTokenizer: tokWS,
		precedingFilts: []*compiledTokenFilter{badDTF},
	}); err == nil {
		t.Fatalf("expected precedingFilts error in synonym phrase analyzer")
	}

	// Extra tokenizers (keyword, Thai dict/tone/oversize/budget), Armenian/French stemmers, delimited_term_freq passthrough.
	kwTok, err := buildTokenizer("kw", "keyword", nil, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(keyword) failed: %v", err)
	}
	if _, err := kwTok.tokenize(newCharStream("abc", 0), 0, &tokenStreamBudget{maxTokens: 0, maxBytes: 100}); err == nil {
		t.Fatalf("expected maxTokens=0 error in keyword tokenizer")
	}
	if _, err := kwTok.tokenize(newCharStream("abc", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error in keyword tokenizer")
	}
	if _, err := tokenizeThai(newCharStream("ขการ่การ", 0), 0, newTokenStreamBudget(10)); err != nil {
		t.Fatalf("tokenizeThai combining tone mark failed: %v", err)
	}
	if _, err := tokenizeThai(newCharStream(strings.Repeat("ก", MaxTokenTermBytes+1), 0), 0, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("expected MaxTokenTermBytes error in tokenizeThai")
	}
	if _, err := tokenizeThai(newCharStream("กรุงเทพ", 0), 0, &tokenStreamBudget{maxTokens: 5, maxBytes: 1}); err == nil {
		t.Fatalf("expected maxBytes=1 error in tokenizeThai")
	}
	if arm, err := buildTokenFilter("arm", "stemmer", map[string]any{"language": "armenian"}, false, bctx); err == nil {
		_, _ = arm.apply([]Token{{Term: "բա"}}, newTokenStreamBudget(10))
	}
	if fr, err := buildTokenFilter("fr", "stemmer", map[string]any{"language": "french"}, false, bctx); err == nil {
		_, _ = fr.apply([]Token{{Term: "chassette"}}, newTokenStreamBudget(10))
	}
	dtfPass, _ := buildTokenFilter("dtf_pass", "delimited_term_freq", nil, false, bctx)
	if toks, err := dtfPass.apply([]Token{{Term: "plain"}}, newTokenStreamBudget(10)); err != nil || len(toks) != 1 {
		t.Fatalf("expected plain token passthrough in delimited_term_freq, got %v err=%v", toks, err)
	}
}

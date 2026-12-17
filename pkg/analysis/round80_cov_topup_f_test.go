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

func TestRound80TopF_TokenizersAndCharFilters(t *testing.T) {
	t.Parallel()

	// tokenizePathHierarchy: trailing delimiter & no delimiter, both forward and reverse (7 stmts)
	cfgPH, err := ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"tokenizer": map[string]any{
				"ph_fwd":  map[string]any{"type": "path_hierarchy", "delimiter": "/"},
				"ph_rev":  map[string]any{"type": "path_hierarchy", "delimiter": "/", "reverse": true},
				"pat_oob": map[string]any{"type": "pattern", "pattern": "([a-z]+)", "group": 5},
			},
			"analyzer": map[string]any{
				"a_ph_fwd": map[string]any{"tokenizer": "ph_fwd"},
				"a_ph_rev": map[string]any{"tokenizer": "ph_rev"},
				"a_pat":    map[string]any{"tokenizer": "pat_oob"},
				"a_thai":   map[string]any{"tokenizer": "thai"},
			},
		},
	}, Options{})
	if err != nil {
		t.Fatalf("ParseIndexAnalysisConfig failed: %v", err)
	}
	for _, tc := range []struct {
		an   string
		text string
	}{
		{"a_ph_fwd", "/a/b/"},
		{"a_ph_fwd", "nodelim"},
		{"a_ph_rev", "/a/b/"},
		{"a_ph_rev", "nodelim"},
		{"a_pat", "abc 123"},
		{"a_thai", "กิ"},
		{"a_thai", "กาิ"},
	} {
		if _, err := AnalyzeTokens(tc.text, tc.an, cfgPH, Options{}); err != nil {
			t.Fatalf("AnalyzeTokens(%s, %q) failed: %v", tc.an, tc.text, err)
		}
	}

	// parseHTMLTagAtMemo short tag at end & findTagCloseMemo quote path & applyHTMLStrip comments/CDATA/blocks/entities
	if _, _, _, ok := parseHTMLTagAtMemo([]rune("<a"), 0, nil); ok {
		t.Fatalf("expected false for truncated tag <a")
	}
	csHTML := newCharStream("<!-- a --> <!-- b --><![CDATA[x]]><![CDATA[y]]><p>Hi &amp; bye</p><a", 0)
	if out, err := applyHTMLStrip(csHTML, nil); err != nil || out.String() == "" {
		t.Fatalf("applyHTMLStrip failed: %v", err)
	}
	// Exceed MaxCharFilterOutputRunes in HTMLStrip across comment, CDATA, escaped tag, block tag, entity, normal char
	longPad := strings.Repeat("x", MaxCharFilterOutputRunes-1)
	for _, s := range []string{
		longPad + "<!--x",
		longPad + "<![CDATA[x]]>",
		longPad + "<![CDATA[x",
		longPad + "<b>x</b>",
		longPad + "<p>x</p>",
		longPad + "&amp;",
		longPad + "yz",
	} {
		_, _ = applyHTMLStrip(newCharStream(s, 0), map[string]bool{"b": true})
	}
	// kuromoji_iteration_mark exceeding MaxCharFilterOutputRunes
	if cf, err := buildKuromojiIterationMarkCharFilter("kim", map[string]any{}); err == nil {
		_, _ = cf.apply(newCharStream(strings.Repeat("あ", MaxCharFilterOutputRunes+1), 0))
	}

	// pattern_replace char_filter exceeding maxOutBytes / maxPatternReplaceScanBytes
	if re, err := compileJavaRegex("a", ""); err == nil {
		_, _ = applyPatternReplaceCharFilter(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes), 0), re, "bbbb")
		_, _ = applyPatternReplaceCharFilter(newCharStream(strings.Repeat("z", MaxCharFilterOutputRunes+2), 0), re, "b")
	}
}

func TestRound80TopF_PhoneticStemmersAndICU(t *testing.T) {
	t.Parallel()

	// Metaphone & DoubleMetaphone
	_ = encodeMetaphone("kit", 4)
	_ = encodeMetaphone("blablablabla", 4)
	_, _ = encodeDoubleMetaphone("gnome", 4)
	_, _ = encodeDoubleMetaphone("wrap", 4)
	_, _ = encodeDoubleMetaphone("wham", 4)
	_, _ = encodeDoubleMetaphone("a1b", 4)

	// Caverphone, Cologne, Koelner/Haase, Daitch-Mokotoff
	_ = encodeCaverphone("yoyo", true)
	_ = encodeCaverphone("hat", false)
	_ = encodeColognePhonetic("cx", '0')
	_ = encodeKoelnerOrHaase("OWN RB WSK A SCH GLI CH EAU", true)
	_ = encodeDaitchMokotoff("a!b")

	// Beider-Morse Polish/German 'c' before e/i and 'w'
	cfgBM, err := ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"bm_de": map[string]any{"type": "beider_morse", "rule_type": "approx", "name_type": "generic", "languages": []any{"german"}},
			},
			"analyzer": map[string]any{
				"a_bm": map[string]any{"tokenizer": "standard", "filter": []any{"bm_de"}},
			},
		},
	}, Options{})
	if err == nil {
		_, _ = AnalyzeTokens("wce ci", "a_bm", cfgBM, Options{})
	}

	// Phonetic filter with duplicate codes & inject=true, replace=false
	cfgPh, err := ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"ph_inj": map[string]any{"type": "phonetic", "encoder": "double_metaphone", "replace": false},
				"ph_rep": map[string]any{"type": "phonetic", "encoder": "double_metaphone", "replace": true},
			},
			"analyzer": map[string]any{
				"a_inj": map[string]any{"tokenizer": "standard", "filter": []any{"ph_inj"}},
				"a_rep": map[string]any{"tokenizer": "standard", "filter": []any{"ph_rep"}},
			},
		},
	}, Options{})
	if err == nil {
		_, _ = AnalyzeTokens("123 smith", "a_inj", cfgPh, Options{})
		_, _ = AnalyzeTokens("123 smith", "a_rep", cfgPh, Options{})
	}

	// ICU folding on ß/ẞ, collation key caseFirst != upper, Sinospheric non-number
	_ = normalizeICURune('ß', "nfkc_cf", true)
	_ = normalizeICURune('ẞ', "nfkc_cf", true)
	_ = computeICUCollationKey("Ab", "tertiary", "non-ignorable", "lower", false)
	_ = convertSinosphericNumber("hello")

	// Stemmers: abli, onion, Armenian short, double-consonant French/Italian
	_ = stemEnglishPorter("abli")
	_ = stemEnglishPorter("onion")
	_ = stemArmenian("ա")
	_ = stemItalian("pallone")
	_ = stemFrench("chattes")

	// Synonym rule error (L1392: comma-only or empty-after-split rule via ParseIndexAnalysisConfig)
	if _, err := ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"bad_syn": map[string]any{"type": "synonym", "synonyms": []any{","}},
			},
			"analyzer": map[string]any{
				"a_bad_syn": map[string]any{"tokenizer": "standard", "filter": []any{"bad_syn"}},
			},
		},
	}, Options{}); err == nil {
		t.Fatalf("expected invalid synonym rule error")
	}

	// stemKStem double-consonant -ed, stemLightFrench double-consonant, matchTokenPhrase, applyFlattenGraph
	_ = stemKStem("stopped")
	_ = stemLightFrench("ballotte")
	_ = matchTokenPhrase([]Token{{Term: "a"}}, []string{"a", "b"})
	_ = matchTokenPhrase([]Token{{Term: "a", Position: 0}, {Term: "b", Position: 2}}, []string{"a", "b"})
	_ = applyFlattenGraph([]Token{
		{Term: "a", Position: 1, PositionLength: 1},
		{Term: "b", Position: 1, PositionLength: 0},
		{Term: "c", Position: 0, PositionLength: 1},
	})
	_, _ = encodeDoubleMetaphone("write", 4)
	_, _ = encodeDoubleMetaphone("who", 4)
	_ = convertSinosphericNumber("一a")

	// Check tokenStreamBudget maxTokens <= 0 & exceeded
	b := newTokenStreamBudget(0)
	if b.maxTokens != DefaultMaxTokenCount {
		t.Fatalf("expected DefaultMaxTokenCount, got %d", b.maxTokens)
	}
	bSmall := newTokenStreamBudget(1)
	_ = bSmall.addToken(Token{Term: "a"})
	if err := bSmall.addToken(Token{Term: "b"}); err == nil {
		t.Fatalf("expected maxTokenCount error")
	}
}

func TestRound80TopF_CharFilterMemoAndTokenLimits(t *testing.T) {
	t.Parallel()

	// char_filters.go: L672, L716 visited memo in findTagCloseMemo / parseHTMLTagAtMemo
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("<div 'abc ", 8), 0), nil)
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("<a \" ", 8), 0), nil)

	// char_filters.go: L892 empty match large repl, L899 scanWork exceeded, L911 match at end `$`
	if reZero, err := compileJavaRegex("^", ""); err == nil {
		_, _ = applyPatternReplaceCharFilter(newCharStream("abc", 0), reZero, strings.Repeat("x", MaxCharFilterOutputRunes*4+10))
	}
	if reDot, err := compileJavaRegex(".", ""); err == nil {
		_, _ = applyPatternReplaceCharFilter(newCharStream(strings.Repeat("a", 5000), 0), reDot, strings.Repeat("x", 5000))
	}
	if reEnd, err := compileJavaRegex("$", ""); err == nil {
		_, _ = applyPatternReplaceCharFilter(newCharStream("abc", 0), reEnd, "Z")
	}

	// analyze.go: L181/219/228/305/394 token limit & maxTokens exceeded via filter expansion
	cfgLim, err := ParseIndexAnalysisConfig(map[string]any{
		"index.analyze.max_token_count": 2,
		"analysis": map[string]any{
			"filter": map[string]any{
				"ng": map[string]any{"type": "ngram", "min_gram": 1, "max_gram": 2},
			},
			"analyzer": map[string]any{
				"a_ng": map[string]any{"tokenizer": "whitespace", "filter": []any{"ng"}},
			},
		},
	}, Options{})
	if err == nil {
		_, _ = AnalyzeTokens("abcd", "a_ng", cfgLim, Options{})
		_, _ = Analyze(AnalyzeRequest{Analyzer: "a_ng", Text: []string{"abcd"}, Config: cfgLim, Explain: true})
		_, _ = Analyze(AnalyzeRequest{Analyzer: "whitespace", Text: []string{"a", "b", "c"}, Config: cfgLim})
	}
	// b.add maxBytes & canAddOne & maxTokens
	b := newTokenStreamBudget(1)
	b.maxBytes = 3
	_ = b.add(5)
	_ = b.canAddOne()
	_ = b.add(2)
	_ = b.canAddOne()
	_ = b.add(1)

	// filters_compound.go:1019 Turkish İ changes rune count on ToLower, plugins_phonetic.go:761 WR not at start, char_filters.go memo visited (>256 runes)
	_, _ = Analyze(AnalyzeRequest{
		Tokenizer: "whitespace",
		Filter:    []any{map[string]any{"type": "dictionary_decompounder", "word_list": []any{"foo"}}},
		Text:      []string{"\u0130foobar"},
	})
	_, _ = encodeDoubleMetaphone("awrong", 4)
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("<div 'abc ", 40), 0), nil)
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("<a \" ", 60), 0), nil)

	// analyze.go: L95, L219, L228 explicit IndexAnalysisConfig MaxTokenCount=2 limits
	cfgTwo := &IndexAnalysisConfig{
		MaxTokenCount: 2,
		AnalyzerDefs: map[string]map[string]any{
			"a_ng": {
				"tokenizer": "whitespace",
				"filter":    []any{map[string]any{"type": "ngram", "min_gram": 1, "max_gram": 2}},
			},
		},
	}
	_, _ = Analyze(AnalyzeRequest{Analyzer: "whitespace", Text: []string{"a b", "c"}, Config: cfgTwo})
	_, _ = AnalyzeTokens("a b c", "whitespace", cfgTwo, Options{})
	_, _ = AnalyzeTokens("abcd", "a_ng", cfgTwo, Options{})
}

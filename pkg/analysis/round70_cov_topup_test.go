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
	"strings"
	"testing"
)

func TestRound70CovTopup_StemmersAndNormalizers(t *testing.T) {
	t.Parallel()
	// Stemmer branches: Czech palatalisation, Portuguese/French/Spanish accents, Indonesian vowel-count early exits,
	// Galician/Irish/Danish/Turkish/Hungarian branches.
	for _, tc := range []struct {
		filter map[string]any
		tokens []string
	}{
		// Czech palatalisation: -či, -če, -ži, -že, -čtě, -čti, -čtí, -ště, -šti, -ští
		{
			filter: map[string]any{"type": "stemmer", "language": "czech"},
			tokens: []string{"kluči", "kluče", "muži", "muže", "česčtě", "česčti", "česčtí", "měště", "měšti", "měští", "učt", "ušt"},
		},
		// Light French / Spanish / Portuguese accent folding inside stemmer
		{
			filter: map[string]any{"type": "stemmer", "language": "light_french"},
			tokens: []string{"àáâãä", "òóôõö", "garçon", "héros", "cœur"},
		},
		{
			filter: map[string]any{"type": "stemmer", "language": "portuguese"},
			tokens: []string{"coração", "àáâãä", "òóôõö", "ações"},
		},
		// Indonesian stemmer early returns when <= 2 vowels after particle/possessive stripping
		{
			filter: map[string]any{"type": "stemmer", "language": "indonesian"},
			tokens: []string{"bukulah", "bukuku", "makanannya", "mempermainkannya", "ba"},
		},
		// Danish & Norwegian & Swedish double consonant / r1 < 3 branches
		{
			filter: map[string]any{"type": "stemmer", "language": "danish"},
			tokens: []string{"katte", "kattens", "heste", "ab"},
		},
		{
			filter: map[string]any{"type": "stemmer", "language": "norwegian"},
			tokens: []string{"katten", "kattens", "hester", "ab"},
		},
		// Turkish dotted/dotless & suffix
		{
			filter: map[string]any{"type": "stemmer", "language": "turkish"},
			tokens: []string{"dağlar", "evlerimiz", "gözler"},
		},
		// English stemmer double consonant / short word
		{
			filter: map[string]any{"type": "stemmer", "language": "english"},
			tokens: []string{"running", "hopping", "falling", "hissing", "fizzing", "a", "be"},
		},
	} {
		tf, err := buildTokenFilter("tf", "stemmer", tc.filter, false, filterBuildContext{})
		if err != nil {
			t.Fatalf("buildTokenFilter(%v) failed: %v", tc.filter, err)
		}
		in := make([]Token, len(tc.tokens))
		for i, term := range tc.tokens {
			in[i] = Token{Term: term, Position: i, PositionLength: 1}
		}
		if _, err := tf.apply(in, nil); err != nil {
			t.Fatalf("apply(%v) failed: %v", tc.filter, err)
		}
	}

	// Normalizers & asciifolding unicode branches
	for _, tc := range []struct {
		filter map[string]any
		input  string
	}{
		{map[string]any{"type": "asciifolding"}, "a\u0301e\u0308o\u0302"},
		{map[string]any{"type": "decimal_digit"}, "123\u0660\u0661\u200c"},
		{map[string]any{"type": "cjk_width"}, "ＡＢＣ\u3000１２３"},
		{map[string]any{"type": "arabic_normalization"}, "كـتَابُ الإِسلام\u0640\u064B\u064C\u064D\u064E\u064F\u0650\u0651\u0652"},
		{map[string]any{"type": "persian_normalization"}, "می\u200Cخواهم\u0654 كتاب\u06CC\u06A9\u06C0"},
		{map[string]any{"type": "sorani_normalization"}, "كوردی\u0640\u200C\u064A\u0643\u0647\u0692"},
		{map[string]any{"type": "lowercase", "language": "turkish"}, "I\u0307STANBUL İZMİR"},
		{map[string]any{"type": "lowercase", "language": "greek"}, "ΣΊΓΜΑς"},
		{map[string]any{"type": "lowercase", "language": "irish"}, "tAthair nAthair"},
	} {
		tf, err := buildTokenFilter("tf", tc.filter["type"].(string), tc.filter, false, filterBuildContext{})
		if err != nil {
			t.Fatalf("buildTokenFilter(%v) failed: %v", tc.filter, err)
		}
		if _, err := tf.apply([]Token{{Term: tc.input, Position: 0, PositionLength: 1}}, nil); err != nil {
			t.Fatalf("apply(%v) failed: %v", tc.filter, err)
		}
	}

	// normalizeTokenTerm / stemmer helper direct edge checks
	_ = normalizeArabic("a\u0640\u064b\u064c\u064d\u064e\u064f\u0650\u0651\u0652")
	_ = normalizePersian("a\u0654")
	_ = normalizeSorani("a\u0640\u200c")
	_ = czechPalatalise([]rune("abči"))
	_ = czechPalatalise([]rune("abži"))
	_ = czechPalatalise([]rune("abčtě"))
	_ = czechPalatalise([]rune("abště"))
	_ = czechPalatalise([]rune("abčt"))
	_ = czechPalatalise([]rune("abšt"))
}

func TestRound70CovTopup_PhoneticAndPlugins(t *testing.T) {
	t.Parallel()
	// Phonetic encoders: Double Metaphone, Metaphone, Cologne, Beider-Morse
	dmWords := []string{
		"WRIGHT", "WHITE", "WATER", "ACQUIRE", "EDGAR", "DGD", "GHIA", "GHOST", "AGNOSTIC", "GNOME",
		"EDGE", "JJ", "QQ", "XIA", "BEAUX", "CHIA", "CIA", "SCHMIDT", "SIOUX", "THOMAS", "THOR",
		"CZAR", "CAESAR", "MCCLURE", "DUMB", "DUMBER", "PHILLIP", "VWXYZ", "123", "SUPERCALIFRAGILISTICEXPIALIDOCIOUS",
	}
	for _, w := range dmWords {
		_, _ = encodeDoubleMetaphone(w, 4)
		_ = encodeMetaphone(w, 4)
		_ = encodeColognePhonetic(w, '0')
	}
	// Cologne C after K/Q/C and empty/dedup cases
	_ = encodeColognePhonetic("CKCQ", '0')
	_ = encodeColognePhonetic("ACK", '0')
	_ = encodeColognePhonetic("", '0')
	// Beider-Morse branches
	for _, nameType := range []string{"generic", "ashkenazi", "sephardic"} {
		for _, w := range []string{"yankel", "haim", "schwarz", "zimmermann", "cecil", "wagner", ""} {
			_ = encodeBeiderMorse(w, nameType, "approx", []string{"german", "english"})
		}
	}

	// ICU plugin components: icu_folding (ß/ẞ), icu_transform (katakana-hiragana, hiragana-katakana, null), icu_normalizer
	tfFold, err := buildPluginTokenFilter("icu_folding", "icu_folding", nil, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("icu_folding failed: %v", err)
	}
	if _, err := tfFold.apply([]Token{{Term: "Straße ẞ", Position: 0, PositionLength: 1}}, nil); err != nil {
		t.Fatalf("icu_folding apply failed: %v", err)
	}
	for _, xform := range []string{"null", "any-null", "katakana-hiragana", "hiragana-katakana", "cyrillic-latin"} {
		tf, err := buildPluginTokenFilter("tx", "icu_transform", map[string]any{"id": xform}, false, filterBuildContext{})
		if err != nil {
			t.Fatalf("icu_transform(%s) failed: %v", xform, err)
		}
		if _, err := tf.apply([]Token{{Term: "カタカナ ひらがな Привет", Position: 0, PositionLength: 1}}, nil); err != nil {
			t.Fatalf("icu_transform(%s) apply failed: %v", xform, err)
		}
	}
	// Invalid ICU normalizer method / unicodeSetFilter error branches
	if _, err := buildPluginTokenFilter("bad_norm", "icu_normalizer", map[string]any{"name": "bad_mode"}, false, filterBuildContext{}); err == nil {
		t.Fatal("expected error for invalid icu_normalizer name")
	}
	if _, err := buildPluginTokenFilter("bad_flt", "icu_folding", map[string]any{"unicode_set_filter": "[invalid"}, false, filterBuildContext{}); err == nil {
		t.Fatal("expected error for invalid unicode_set_filter")
	}

	// Kuromoji & Nori & SmartCN analyzers & char filters & sinospheric numbers
	_ = convertSinosphericNumber("123万")
	_ = convertSinosphericNumber("0000")
	_ = convertSinosphericNumber("3.5万")
	_ = convertSinosphericNumber("12abc")
	_ = convertSinosphericNumber("2025")

	// kuromoji_iteration_mark with explicit bool flags + invalid bool errors
	if _, err := buildKuromojiIterationMarkCharFilter("kim", map[string]any{"normalize_kanji": false, "normalize_kana": false}); err != nil {
		t.Fatalf("kuromoji_iteration_mark failed: %v", err)
	}
	if _, err := buildKuromojiIterationMarkCharFilter("kim_bad1", map[string]any{"normalize_kanji": "nope"}); err == nil {
		t.Fatal("expected error for invalid normalize_kanji")
	}
	if _, err := buildKuromojiIterationMarkCharFilter("kim_bad2", map[string]any{"normalize_kana": "nope"}); err == nil {
		t.Fatal("expected error for invalid normalize_kana")
	}

	// kuromoji_part_of_speech with stoptags array, kuromoji_stemmer with minimum_length, kuromoji_analyzer with user_dictionary_rules
	kuroCfg, err := ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"analyzer": map[string]any{
				"kuro_custom": map[string]any{
					"type":                  "kuromoji",
					"user_dictionary_rules": []any{"東京スカイツリー,東京 スカイツリー,トウキョウ スカイツリー,カスタム名詞"},
				},
			},
			"filter": map[string]any{
				"k_pos": map[string]any{
					"type":     "kuromoji_part_of_speech",
					"stoptags": []any{"助詞-格助詞"},
				},
				"k_stem": map[string]any{
					"type":           "kuromoji_stemmer",
					"minimum_length": 3,
				},
			},
		},
	}, Options{})
	if err != nil {
		t.Fatalf("ParseIndexAnalysisConfig kuromoji failed: %v", err)
	}
	if _, err := Analyze(AnalyzeRequest{Analyzer: "kuro_custom", Text: []string{"東京スカイツリーに行きます。コンピューター"}, Config: kuroCfg}); err != nil {
		t.Fatalf("Analyze kuro_custom failed: %v", err)
	}
	if _, err := Analyze(AnalyzeRequest{Tokenizer: "nori_tokenizer", Text: []string{"한국어 1234 ABCD !@# 공항"}, Config: kuroCfg}); err != nil {
		t.Fatalf("Analyze nori failed: %v", err)
	}
	if _, err := Analyze(AnalyzeRequest{Tokenizer: "smartcn_tokenizer", Text: []string{"中华人民共和国 2025, hello!"}, Config: kuroCfg}); err != nil {
		t.Fatalf("Analyze smartcn failed: %v", err)
	}
}

func TestRound70CovTopup_TokenizersCharFiltersAndConfig(t *testing.T) {
	t.Parallel()
	// Path hierarchy single delimiter & skip edge cases
	for _, tc := range []struct {
		opts map[string]any
		text string
	}{
		{map[string]any{"type": "path_hierarchy", "delimiter": "/"}, "/"},
		{map[string]any{"type": "path_hierarchy", "delimiter": "/", "reverse": true}, "/"},
		{map[string]any{"type": "path_hierarchy", "delimiter": "/", "skip": 1}, "/"},
		{map[string]any{"type": "path_hierarchy", "delimiter": "/", "reverse": true}, "a/b/"},
		{map[string]any{"type": "path_hierarchy", "delimiter": "/", "skip": 5}, "a/b"},
		// Standard tokenizer with Hiragana+combining voiced mark, Katakana, Hangul, Thai/SoutheastAsian, Emoji ZWJ
		{map[string]any{"type": "standard"}, "か\u3099 カタカナ\u30FC 한국어 ภาษาไทย 👨‍👩‍👧‍👦"},
		// Keyword / pattern / ngram empty or short inputs
		{map[string]any{"type": "keyword"}, ""},
		{map[string]any{"type": "pattern"}, ""},
		{map[string]any{"type": "ngram", "min_gram": 4, "max_gram": 5}, "ab"},
	} {
		tok, err := buildTokenizerWithOpts("t", tc.opts["type"].(string), tc.opts, 2, Options{})
		if err != nil {
			t.Fatalf("buildTokenizerWithOpts(%v) failed: %v", tc.opts, err)
		}
		if _, err := tok.tokenize(newCharStream(tc.text, 0), 0, nil); err != nil {
			t.Fatalf("tokenize(%v, %q) failed: %v", tc.opts, tc.text, err)
		}
	}
	if _, err := buildTokenizerWithOpts("t_bad", "ngram", map[string]any{"min_gram": 1, "max_gram": 0}, 2, Options{}); err == nil {
		t.Fatal("expected error for max_gram: 0")
	}

	// HTML strip char filter memoization, nested comments/CDATA, quote mask, and pattern_replace edge cases
	htmlCF, err := buildCharFilter("html_strip", "html_strip", nil, Options{})
	if err != nil {
		t.Fatalf("buildCharFilter html_strip failed: %v", err)
	}
	for _, sample := range []string{
		"<!-- <!-- nested -->ok",
		"<![CDATA[ <![CDATA[ inner ]]>ok",
		"<?pi <?nested 'quoted' ",
		"<div attr='unclosed <span other='x'",
		"<p>hello</p> <!-- unclosed",
	} {
		if _, err := htmlCF.apply(newCharStream(sample, 0)); err != nil {
			t.Fatalf("htmlCF.apply(%q) failed: %v", sample, err)
		}
	}

	// pattern_replace char filter with too-complex combining marks (CANON_EQ) & empty-string regex
	if _, err := buildCharFilter("pr_bad", "pattern_replace", map[string]any{"pattern": "a\u0301\u0302\u0303", "flags": "CANON_EQ", "replacement": "b"}, Options{}); err == nil {
		t.Fatal("expected error for combining-mark-heavy regex")
	}
	prCF, err := buildCharFilter("pr_ok", "pattern_replace", map[string]any{"pattern": "x*", "replacement": "_"}, Options{})
	if err != nil {
		t.Fatalf("pattern_replace build failed: %v", err)
	}
	if _, err := prCF.apply(newCharStream("axbx", 0)); err != nil {
		t.Fatalf("pattern_replace apply failed: %v", err)
	}

	// mapping char filter comments & blank lines
	mapCF, err := buildCharFilter("mp", "mapping", map[string]any{"mappings": []any{"", "# comment", "ph => f"}}, Options{})
	if err != nil {
		t.Fatalf("mapping build failed: %v", err)
	}
	if cs, err := mapCF.apply(newCharStream("phone", 0)); err != nil || cs.String() != "fone" {
		t.Fatalf("mapping apply got %q, err=%v", cs.String(), err)
	}

	// Script filter error branches: non-boolean predicate, non-string method receiver, unterminated escape, \r escape, !=, <, supplementary plane
	for _, badScript := range []string{
		"123",
		"token.position.toLowerCase()",
		`token.term == "abc\`,
		`token.term == "abc)`,
	} {
		tf, err := buildTokenFilter("sc", "predicate_token_filter", map[string]any{"type": "predicate_token_filter", "script": map[string]any{"source": badScript}}, false, filterBuildContext{})
		if err == nil {
			_, _ = tf.apply([]Token{{Term: "abc", Position: 0, PositionLength: 1}}, nil)
		}
	}
	tfOk, err := buildTokenFilter("sc_ok", "predicate_token_filter", map[string]any{
		"type":   "predicate_token_filter",
		"script": map[string]any{"source": `token.term != "x\r\q" && token.term < "z" && token.term.length() > 0`},
	}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("predicate_token_filter valid build failed: %v", err)
	}
	if toks, err := tfOk.apply([]Token{{Term: "b", Position: 0, PositionLength: 1}, {Term: "😀", Position: 1, PositionLength: 1}}, nil); err != nil || len(toks) != 1 || toks[0].Term != "b" {
		t.Fatalf("predicate_token_filter apply failed: toks=%v err=%v", toks, err)
	}

	// Config & Analyze helpers: default analyzer, NormalizeTerm empty, AnalyzeTokens "", UsesSynonymSet/MissingSynonymSets, dotted merge, error paths
	cfg, err := ParseIndexAnalysisConfig(map[string]any{
		"analysis.analyzer.default.type":        "custom",
		"analysis.analyzer.default.tokenizer":   "standard",
		"analysis.analyzer.default.filter":      []any{"lowercase", "stop"},
		"analysis.analyzer.default.filter_note": map[string]any{"a": 1},
		"analysis.analyzer.syn_a.type":          "custom",
		"analysis.analyzer.syn_a.tokenizer":     "whitespace",
		"analysis.analyzer.syn_a.filter":        []any{"my_syn"},
		"analysis.filter.my_syn.type":           "synonym_graph",
		"analysis.filter.my_syn.synonyms_set":   "set_one",
		"analysis.normalizer.norm_def.type":     "custom",
		"analysis.normalizer.norm_def.filter":   []any{"lowercase"},
	}, Options{})
	if err != nil {
		t.Fatalf("ParseIndexAnalysisConfig failed: %v", err)
	}
	if got := cfg.UsesSynonymSet("set_one"); len(got) != 1 || got[0] != "syn_a" {
		t.Fatalf("UsesSynonymSet mismatch: %v", got)
	}
	if got := cfg.UsesSynonymSet("other"); len(got) != 0 {
		t.Fatalf("UsesSynonymSet(other) mismatch: %v", got)
	}
	missing := cfg.MissingSynonymSets(func(setID string) ([]string, error) {
		return nil, errors.New("not found")
	})
	if len(missing) != 1 || missing[0] != "set_one" {
		t.Fatalf("MissingSynonymSets got %v", missing)
	}
	if term, err := NormalizeTerm("", "norm_def", cfg, Options{}); err != nil || term != "" {
		t.Fatalf("NormalizeTerm empty expected empty, got %q err=%v", term, err)
	}
	if term, err := NormalizeTerm("HeLLo", "norm_def", cfg, Options{}); err != nil || term != "hello" {
		t.Fatalf("NormalizeTerm(HeLLo) got %q err=%v", term, err)
	}
	if toks, err := AnalyzeTokens("Hello World", "", cfg, Options{}); err != nil || len(toks) != 2 {
		t.Fatalf("AnalyzeTokens default failed: toks=%v err=%v", toks, err)
	}
	if resp, err := Analyze(AnalyzeRequest{Text: []string{"Hello"}, Config: cfg}); err != nil || len(resp.Tokens) != 1 {
		t.Fatalf("Analyze default failed: %v", err)
	}
	if s := formatBytesRefString(""); s != "[]" {
		t.Fatalf("formatBytesRefString empty got %q", s)
	}
	// Error branches in config/helper extractors
	if _, err := resolveTokenizerStepWithOpts(123, nil, Options{}); err == nil {
		t.Fatal("expected error for non-string/non-map tokenizer spec")
	}
	if _, _, err := resolveTokenFilterStepWithRawName(map[string]any{"foo": "bar"}, filterBuildContext{}); err == nil {
		t.Fatal("expected error for inline token filter missing type")
	}
	if n, ok := extractInt(int32(7)); !ok || n != 7 {
		t.Fatalf("extractInt(int32) failed")
	}
	if _, ok := extractInt(1.5); ok {
		t.Fatalf("extractInt(1.5) should fail")
	}
	if _, ok := extractInt([]int{1}); ok {
		t.Fatalf("extractInt(slice) should fail")
	}
	if _, ok := extractBool(123); ok {
		t.Fatalf("extractBool(int) should fail")
	}
	if got := extractStringSlice(map[string]any{"a": 1}); got != nil {
		t.Fatalf("extractStringSlice(map) expected nil, got %v", got)
	}
	if got := extractFilterStepList(map[string]any{"k": "v"}); len(got) != 1 {
		t.Fatalf("extractFilterStepList(map) expected len 1, got %v", got)
	}
	if got := extractFilterStepList(123); got != nil {
		t.Fatalf("extractFilterStepList(int) expected nil, got %v", got)
	}
	if got := extractFilterStepList("   "); got != nil {
		t.Fatalf("extractFilterStepList(blank) expected nil, got %v", got)
	}
	// Deep dotted nested merge
	expanded := expandDottedMap(map[string]any{
		"a.b":   map[string]any{"x": 1},
		"a.b.y": 2,
	})
	if aMap, ok := expanded["a"].(map[string]any); !ok {
		t.Fatalf("expected nested map, got %v", expanded)
	} else if bMap, ok := aMap["b"].(map[string]any); !ok || bMap["x"] != 1 || bMap["y"] != 2 {
		t.Fatalf("expected merged bMap, got %v", aMap["b"])
	}

	// Synonym graph edge cases: gap, stacked tokens, position > 0 start, phrase mismatch
	entries, err := compileSynonymEntries([]string{
		"quick brown => fast_brown",
		"single_only",
	}, "solr", true, false, func(s string) ([]string, error) {
		return strings.Fields(s), nil
	})
	if err != nil {
		t.Fatalf("compileSynonymEntries failed: %v", err)
	}
	toksIn := []Token{
		{Term: "hello", Position: 2, PositionLength: 0},
		{Term: "hi", Position: 2, PositionLength: 1}, // stacked
		{Term: "quick", Position: 5, PositionLength: 1},
		{Term: "brown", Position: 6, PositionLength: 1},
	}
	if _, err := applySynonymGraph(toksIn, entries, nil); err != nil {
		t.Fatalf("applySynonymGraph failed: %v", err)
	}
	// Synonym error branches: single invalid empty rule
	if _, err := compileSynonymEntries([]string{"=>"}, "solr", true, false, func(s string) ([]string, error) {
		return strings.Fields(s), nil
	}); err == nil {
		t.Fatal("expected error for invalid synonym rule")
	}
}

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

func TestRound69Cov2Analysis_SynonymCompileAndApply(t *testing.T) {
	t.Parallel()
	// compileSynonymEntries edge cases: duplicate targets, self-mapping, lenient errors, too many terms, too many mappings, empty analysis
	idAnalyzer := func(s string) ([]string, error) {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, nil
		}
		if s == "BOOM" {
			return nil, errors.New("analyze failed")
		}
		return strings.Fields(s), nil
	}

	// Valid edge cases: comments, empty lines, self mapping, duplicate target, keepOrig upgrade, lenient skips, 1-term line
	entries, err := compileSynonymEntries([]string{
		"",
		"# comment",
		"foo => foo, bar",
		"foo => bar",
		"foo, baz",
		"singleterm",
		"a, b, c",
	}, "solr", true, false, idAnalyzer)
	if err != nil || len(entries) == 0 {
		t.Fatalf("compileSynonymEntries valid failed: %v", err)
	}

	// Lenient mode skipping invalid syntax & failing analyzer & empty tokens
	if _, err := compileSynonymEntries([]string{
		" => rhs",
		"lhs => ",
		"BOOM => ok",
		"ok => BOOM",
		"   => ok",
		"a, BOOM,   ",
		"badonly",
	}, "solr", false, true, idAnalyzer); err != nil {
		t.Fatalf("compileSynonymEntries lenient failed: %v", err)
	}

	// Strict mode errors
	strictErrLines := [][]string{
		{" => rhs"},
		{"BOOM => ok"},
		{"ok => BOOM"},
		{"   , x => ok"},
		{"ok =>   , x"},
		{"a, BOOM"},
		{"a,   "},
		{strings.Repeat("x,", maxTermsPerSynonymRule+1) + "y => z"},
		{strings.Repeat("x ", maxTermsPerSynonymRule+1) + "=> z"},
		{"z => " + strings.Repeat("x ", maxTermsPerSynonymRule+1)},
		{strings.Repeat("x,", maxTermsPerSynonymRule+1) + "y"},
		{strings.Repeat("x ", maxTermsPerSynonymRule+1)},
		{"a, " + strings.Repeat("x ", maxTermsPerSynonymRule+1)},
	}
	for i, lines := range strictErrLines {
		if _, err := compileSynonymEntries(lines, "solr", true, false, idAnalyzer); err == nil {
			t.Fatalf("strictErrLines[%d] expected error, got nil", i)
		}
	}

	// Exceed maxCompiledSynonymMappings quickly using 260 LHS x 260 RHS = 67600 mappings in 1 rule
	lhs260 := make([]string, 260)
	rhs260 := make([]string, 260)
	for i := 0; i < 260; i++ {
		lhs260[i] = "l" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		rhs260[i] = "r" + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	if _, err := compileSynonymEntries([]string{strings.Join(lhs260, ",") + " => " + strings.Join(rhs260, ",")}, "solr", false, false, idAnalyzer); err == nil {
		t.Fatalf("expected maxCompiledSynonymMappings error")
	}

	// applySynonymFlat & applySynonymGraph with tight budget + stacked positions + out-of-order pending positions
	synEntries, err := compileSynonymEntries([]string{"ny => new york", "big => large"}, "solr", false, false, idAnalyzer)
	if err != nil {
		t.Fatalf("synEntries err: %v", err)
	}
	toks := []Token{
		{Term: "ny", Position: 0, PositionLength: 1, StartOffset: 0, EndOffset: 2},
		{Term: "big", Position: 0, PositionLength: 1, StartOffset: 0, EndOffset: 2}, // stacked at pos 0
		{Term: "city", Position: 1, PositionLength: 1, StartOffset: 3, EndOffset: 7},
	}
	if got, err := applySynonymFlat(toks, synEntries, newTokenStreamBudget(50)); err != nil || len(got) == 0 {
		t.Fatalf("applySynonymFlat stacked failed: %v", err)
	}
	if _, err := applySynonymFlat(toks, synEntries, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("applySynonymFlat tight budget expected err")
	}
	if got, err := applySynonymGraph(toks, synEntries, newTokenStreamBudget(50)); err != nil || len(got) == 0 {
		t.Fatalf("applySynonymGraph stacked failed: %v", err)
	}
	if _, err := applySynonymGraph(toks, synEntries, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("applySynonymGraph tight budget expected err")
	}
}

func TestRound69Cov2Analysis_TokenizersAndTightBudgets(t *testing.T) {
	t.Parallel()
	// PathHierarchy edge cases: empty input, trailing delim, no delim, skip >= len(spans), reverse skip >= len, over MaxTokenTermBytes, tight budget
	if res, err := tokenizePathHierarchy(newCharStream("", 0), 0, '/', '/', false, 0, newTokenStreamBudget(10)); err != nil || res != nil {
		t.Fatalf("empty pathHierarchy = %v, %v", res, err)
	}
	if res, err := tokenizePathHierarchy(newCharStream("/a/b/", 0), 0, '/', '/', false, 0, newTokenStreamBudget(10)); err != nil || len(res) != 3 {
		t.Fatalf("trailing delim pathHierarchy = %v, %v", res, err)
	}
	if res, err := tokenizePathHierarchy(newCharStream("nodelim", 0), 0, '/', '/', false, 0, newTokenStreamBudget(10)); err != nil || len(res) != 1 {
		t.Fatalf("nodelim pathHierarchy = %v, %v", res, err)
	}
	if res, err := tokenizePathHierarchy(newCharStream("/a/b/", 0), 0, '/', '/', false, 1, newTokenStreamBudget(10)); err != nil || len(res) == 0 {
		t.Fatalf("skip=1 trailing delim = %v, %v", res, err)
	}
	if res, err := tokenizePathHierarchy(newCharStream("/a/b", 0), 0, '/', '/', false, 10, newTokenStreamBudget(10)); err != nil || res != nil {
		t.Fatalf("skip>=len = %v, %v", res, err)
	}
	if res, err := tokenizePathHierarchy(newCharStream("/a/b", 0), 0, '/', '/', true, 10, newTokenStreamBudget(10)); err != nil || res != nil {
		t.Fatalf("reverse skip>=len = %v, %v", res, err)
	}
	if _, err := tokenizePathHierarchy(newCharStream("/a/b/c", 0), 0, '/', '/', false, 0, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("pathHierarchy tight budget expected error")
	}
	if _, err := tokenizePathHierarchy(newCharStream("/a/b/c", 0), 0, '/', '/', true, 0, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("pathHierarchy reverse tight budget expected error")
	}
	longSeg := "/" + strings.Repeat("a", MaxTokenTermBytes+5)
	if _, err := tokenizePathHierarchy(newCharStream(longSeg, 0), 0, '/', '/', false, 0, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("pathHierarchy long segment expected error")
	}

	// Standard, UAX, Classic tokenizers with combining marks, scripts, ZWJ/ZWNJ, tight budget
	stdScriptSample := "a\u200Db 中\u0301 ひらがな カタカナ 한글 ภาษาไทย 👍🏽"
	if toks, err := tokenizeStandard(newCharStream(stdScriptSample, 0), 0, 255, false, newTokenStreamBudget(100)); err != nil || len(toks) == 0 {
		t.Fatalf("tokenizeStandard scripts failed: %v", err)
	}
	if _, err := tokenizeStandard(newCharStream(stdScriptSample, 0), 0, 255, false, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("tokenizeStandard tight budget expected err")
	}
	if _, err := tokenizeStandard(newCharStream("https://example.com a@b.com", 0), 0, 255, true, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("tokenizeStandard uax tight budget expected err")
	}
	if _, err := tokenizeClassic(newCharStream("hello world 東京", 0), 0, 255, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("tokenizeClassic tight budget expected err")
	}

	// Pattern tokenizer tight budget & long token
	patTok, err := buildTokenizer("pattern", "pattern", map[string]any{"pattern": `\s+`}, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("build pattern tokenizer failed: %v", err)
	}
	if _, err := patTok.tokenize(newCharStream("one two three", 0), 0, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("pattern tokenizer tight budget expected err")
	}
	if _, err := patTok.tokenize(newCharStream(strings.Repeat("x", MaxTokenTermBytes+5), 0), 0, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("pattern tokenizer long token expected err")
	}
}

func TestRound69Cov2Analysis_PluginsKuromojiNoriSmartCNICUAndPhonetic(t *testing.T) {
	t.Parallel()
	bctx := filterBuildContext{
		opts: Options{
			ResolveResourcePath: func(key, path string) ([]string, error) {
				if strings.Contains(path, "bad") {
					return nil, newIllegalArgError("missing: " + path)
				}
				return []string{"カスタム語", "は"}, nil
			},
		},
	}

	// Build plugin analyzers with various options & error cases
	for _, tc := range []struct {
		typ  string
		def  map[string]any
		want bool // true = expect success
	}{
		{"icu_analyzer", map[string]any{"method": "nfkc_cf", "mode": "decompose", "unicodeSetFilter": "[a-z]"}, true},
		{"icu_analyzer", map[string]any{"mode": "invalid"}, false},
		{"kuromoji", map[string]any{"stopwords": []any{"の"}, "stopwords_path": "ok.txt"}, true},
		{"kuromoji", map[string]any{"stopwords_path": "bad.txt"}, false},
		{"kuromoji_completion", map[string]any{"mode": "query", "user_dictionary": "ok.txt"}, true},
		{"kuromoji_completion", map[string]any{"mode": "bad"}, false},
		{"nori", map[string]any{"decompound_mode": "mixed", "stoptags": []any{"SP"}}, true},
		{"smartcn", map[string]any{"stopwords": []any{"的"}}, true},
		{"polish", nil, true},
	} {
		an, err := buildPluginAnalyzer("p", tc.typ, tc.def, 100, bctx)
		if tc.want && err != nil {
			t.Fatalf("buildPluginAnalyzer(%s) unexpected err: %v", tc.typ, err)
		}
		if !tc.want && err == nil {
			t.Fatalf("buildPluginAnalyzer(%s) expected error", tc.typ)
		}
		if an != nil {
			_, _ = AnalyzeTokens("東京 大阪 カタカナ は 한국어 北京 123 hello!", tc.typ, nil, Options{})
		}
	}

	// Kuromoji, Nori, SmartCN, ICU tight budgets and diverse char classes
	kTok, err := buildPluginTokenizer("k", "kuromoji_tokenizer", map[string]any{
		"mode":                   "extended",
		"discard_punctuation":    false,
		"discard_compound_token": false,
		"user_dictionary_rules":  []any{"東京スカイツリー,東京 スカイ ツリー,トウキョウ スカイ ツリー,カスタム名詞"},
	}, bctx.opts)
	if err != nil {
		t.Fatalf("kuromoji_tokenizer build failed: %v", err)
	}
	kSample := "。東京スカイツリー 関西国際空港 カタカナ ひらがな 123 ABC"
	if toks, err := kTok.tokenize(newCharStream(kSample, 0), 0, newTokenStreamBudget(100)); err != nil || len(toks) == 0 {
		t.Fatalf("kuromoji tokenize failed: %v", err)
	}
	if _, err := kTok.tokenize(newCharStream(kSample, 0), 0, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("kuromoji tight budget expected err")
	}
	if _, err := applyKuromojiCompletion([]Token{{Term: "東京"}, {Term: "カップ"}}, "index", newTokenStreamBudget(1)); err == nil {
		t.Fatalf("kuromoji_completion tight budget expected err")
	}

	nTok, err := buildPluginTokenizer("n", "nori_tokenizer", map[string]any{
		"decompound_mode":       "mixed",
		"discard_punctuation":   false,
		"user_dictionary_rules": []any{"삼성전자 삼성 전자"},
	}, bctx.opts)
	if err != nil {
		t.Fatalf("nori_tokenizer build failed: %v", err)
	}
	nSample := " 삼성전자! 123 가나다"
	if toks, err := nTok.tokenize(newCharStream(nSample, 0), 0, newTokenStreamBudget(100)); err != nil || len(toks) == 0 {
		t.Fatalf("nori tokenize failed: %v", err)
	}
	if _, err := nTok.tokenize(newCharStream(nSample, 0), 0, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("nori tight budget expected err")
	}

	sTok, err := buildPluginTokenizer("s", "smartcn_tokenizer", nil, bctx.opts)
	if err != nil {
		t.Fatalf("smartcn_tokenizer build failed: %v", err)
	}
	if _, err := sTok.tokenize(newCharStream("中华人民共和国 123 abc！", 0), 0, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("smartcn tight budget expected err")
	}

	iTok, err := buildPluginTokenizer("i", "icu_tokenizer", nil, bctx.opts)
	if err != nil {
		t.Fatalf("icu_tokenizer build failed: %v", err)
	}
	if _, err := iTok.tokenize(newCharStream("ภาษาไทย 中国 abc 123", 0), 0, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("icu tight budget expected err")
	}

	// Kuromoji iteration mark char filter & sinospheric numbers
	if cf, err := buildKuromojiIterationMarkCharFilter("kim", map[string]any{"normalize_kanji": "bad"}); err == nil || cf != nil {
		t.Fatalf("expected error on normalize_kanji=bad")
	}
	if cf, err := buildKuromojiIterationMarkCharFilter("kim", map[string]any{"normalize_kana": "bad"}); err == nil || cf != nil {
		t.Fatalf("expected error on normalize_kana=bad")
	}
	_ = convertSinosphericNumber("一二三")
	_ = convertSinosphericNumber("廿")

	// Phonetic encoders edge cases: DoubleMetaphone, BeiderMorse/Cologne/NYSIIS
	for _, w := range []string{"", "CCG", "CCAE", "WRECK", "WHALE", "WA", "MACDONALD", "KNIGHT", "KITE", "PHILLIP", "PFEFFER", "SCHMIDT", "EVAN", "QUEEN", "ZEBRA", "MACK", "AHOY", "AWESOME", "CH", "GX", "J", "X"} {
		_, _ = encodeDoubleMetaphone(w, 4)
		_ = encodeNYSIIS(w)
		_ = encodeColognePhonetic(w, '0')
	}
	for _, w := range []string{"yves", "hansen", "schwartz", "müller", "cx"} {
		_ = encodeBeiderMorse(w, "generic", "approx", nil)
	}
}

func TestRound69Cov2Analysis_FiltersCharFiltersNormalizersStemmersConfig(t *testing.T) {
	t.Parallel()
	// WordDelimiter, CommonGrams, Decompounder, NGram, Shingle tight budgets & edge paths
	wd, err := buildTokenFilter("wd", "word_delimiter", map[string]any{
		"preserve_original":    true,
		"catenate_words":       true,
		"catenate_numbers":     true,
		"catenate_all":         true,
		"split_on_case_change": true,
	}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("word_delimiter build failed: %v", err)
	}
	if _, err := wd.apply([]Token{{Term: "camelCase-123"}}, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("word_delimiter tight budget expected err")
	}
	longTerm := strings.Repeat("a", MaxTokenTermBytes)
	if _, err := wd.apply([]Token{{Term: longTerm + "-" + longTerm}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("word_delimiter term len limit expected err")
	}

	cg, _ := buildTokenFilter("cg", "common_grams", map[string]any{"common_words": []any{"the"}, "query_mode": false}, false, filterBuildContext{})
	if _, err := cg.apply([]Token{{Term: "the", Position: 0}, {Term: "cat", Position: 1}}, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("common_grams tight budget expected err")
	}
	cgQ, _ := buildTokenFilter("cgq", "common_grams", map[string]any{"common_words": []any{"the"}, "query_mode": true}, false, filterBuildContext{})
	exhaustedBudget := newTokenStreamBudget(1)
	exhaustedBudget.curTokens = 1
	if _, err := cgQ.apply([]Token{{Term: "the", Position: 0}}, exhaustedBudget); err == nil {
		t.Fatalf("common_grams query single tight budget expected err")
	}
	if _, err := cgQ.apply([]Token{{Term: "the", Position: 0}, {Term: "cat", Position: 1}, {Term: "runs", Position: 2}}, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("common_grams query tight budget expected err")
	}

	dec, _ := buildTokenFilter("dc", "dictionary_decompounder", map[string]any{"word_list": []any{"auto", "bahn"}, "only_longest_match": true}, false, filterBuildContext{})
	if _, err := dec.apply([]Token{{Term: "Autobahn"}}, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("decompounder tight budget expected err")
	}
	decAll, _ := buildTokenFilter("dca", "dictionary_decompounder", map[string]any{"word_list": []any{"auto", "bahn"}, "only_longest_match": false}, false, filterBuildContext{})
	if _, err := decAll.apply([]Token{{Term: "Autobahn"}}, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("decompounder all tight budget expected err")
	}

	ng, err := buildTokenFilter("ng", "ngram", map[string]any{"min_gram": 1, "max_gram": 2}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("ngram build failed: %v", err)
	}
	if _, err := ng.apply([]Token{{Term: "abcd"}}, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("ngram tight budget expected err")
	}

	// Normalizers: German (ä, ö, ü), Scandinavian (oe, oo), Turkish lowercaseWithLang, CJKBigram ignored_scripts, apostrophe
	ger, _ := buildTokenFilter("gn", "german_normalization", nil, true, filterBuildContext{})
	if res, err := ger.apply([]Token{{Term: "Äpfel"}, {Term: "äpfel"}, {Term: "Öl"}, {Term: "öl"}, {Term: "Über"}, {Term: "über"}}, newTokenStreamBudget(20)); err != nil || len(res) != 6 {
		t.Fatalf("german_normalization err: %v", err)
	}
	scand, _ := buildTokenFilter("sn", "scandinavian_normalization", nil, true, filterBuildContext{})
	if _, err := scand.apply([]Token{{Term: "AO"}, {Term: "OE"}, {Term: "oe"}, {Term: "OO"}}, newTokenStreamBudget(20)); err != nil {
		t.Fatalf("scandinavian_normalization err: %v", err)
	}
	turk, _ := buildTokenFilter("tl", "lowercase", map[string]any{"language": "turkish"}, false, filterBuildContext{})
	if res, err := turk.apply([]Token{{Term: "I\u0307STANBUL"}, {Term: "ISIK"}}, newTokenStreamBudget(10)); err != nil || len(res) != 2 {
		t.Fatalf("turkish lowercase err: %v", err)
	}
	cjk, _ := buildTokenFilter("cjk", "cjk_bigram", map[string]any{"ignored_scripts": []any{"katakana"}, "output_unigrams": true}, false, filterBuildContext{})
	if _, err := cjk.apply([]Token{{Term: "カ", Type: "<KATAKANA>"}, {Term: "中", Type: "<IDEOGRAPHIC>"}, {Term: "文", Type: "<IDEOGRAPHIC>"}}, newTokenStreamBudget(20)); err != nil {
		t.Fatalf("cjk_bigram err: %v", err)
	}
	apo, _ := buildTokenFilter("apo", "apostrophe", nil, true, filterBuildContext{})
	if res, err := apo.apply([]Token{{Term: "John's"}, {Term: "JANE'S"}}, newTokenStreamBudget(10)); err != nil || res[0].Term != "John" {
		t.Fatalf("apostrophe err: %v", err)
	}

	// Char filters: HTMLStrip (case-insensitive prefix/non-ascii, long output, attr quotes), PatternReplaceCharFilter errors
	hs, _ := buildCharFilter("hs", "html_strip", map[string]any{"escaped_tags": []any{"b"}}, Options{})
	if _, err := hs.apply(newCharStream(`<b attr="x">hi</b> &amp; &#x41; <!-- c --> <![CDATA[x]]> <script>var a=1;</script>`, 0)); err != nil {
		t.Fatalf("html_strip err: %v", err)
	}
	if _, err := applyPatternReplaceCharFilter(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes+1), 0), regexp.MustCompile("a"), "b"); err == nil {
		t.Fatalf("applyPatternReplaceCharFilter input limit expected err")
	}
	if _, err := applyPatternReplaceCharFilter(newCharStream("a", 0), regexp.MustCompile("a"), strings.Repeat("b", MaxCharFilterOutputRunes*4+1)); err == nil {
		t.Fatalf("applyPatternReplaceCharFilter repl limit expected err")
	}

	// Stemmers: german, porter (Step 1c y->i), romance accents, armenian, czech, dutch, french (-aux)
	for _, tc := range []struct {
		typ  string
		term string
	}{
		{"german", "häuser"},
		{"porter", "happy"},
		{"light_french", "journaux"},
		{"light_french", "belless"},
		{"armenian", "կարճ"},
		{"czech", "kočičí"},
		{"czech", "čtě"},
		{"czech", "ště"},
		{"dutch", "vrijheid"},
		{"dutch", "lopene"},
		{"dutch", "lopen"},
		{"dutch", "katten"},
		{"dutch", "huis"},
	} {
		sf, err := buildTokenFilter("st", "stemmer", map[string]any{"language": tc.typ}, false, filterBuildContext{})
		if err != nil {
			t.Fatalf("stemmer %s build err: %v", tc.typ, err)
		}
		if _, err := sf.apply([]Token{{Term: tc.term}}, newTokenStreamBudget(10)); err != nil {
			t.Fatalf("stemmer %s apply err: %v", tc.typ, err)
		}
	}

	// ComputeClusterAnalysisStats + enumerateSegmentPaths with gap + script_eval parsePrimary errors
	stats := ComputeClusterAnalysisStats([]IndexStatsInput{
		{
			Config: &IndexAnalysisConfig{
				CharFilterDefs: map[string]map[string]any{"cf1": {"type": "html_strip"}},
				TokenizerDefs:  map[string]map[string]any{"tk1": {"type": "standard"}},
				FilterDefs: map[string]map[string]any{
					"syn1": {"type": "synonym", "synonyms": []any{"a => b"}, "synonyms_path": "syn.txt", "synonyms_set": "set1"},
				},
				AnalyzerDefs: map[string]map[string]any{
					"an1": {"char_filter": []any{"cf1", "mapping"}, "tokenizer": "whitespace", "filter": []any{"syn1", "lowercase"}},
				},
			},
			FieldAnalyzerRefsList: []string{"", "an1", "standard", "english"},
		},
	})
	if stats.Synonyms["inline"].Count == 0 {
		t.Fatalf("expected non-zero stats: %+v", stats)
	}

	// enumerateSegmentPaths with gap (pos 1 missing)
	byPos := map[int][]QueryToken{
		0: {{Term: "a", Position: 0, PositionLength: 1}},
		2: {{Term: "b", Position: 2, PositionLength: 1}},
	}
	paths := enumerateSegmentPaths(0, 3, byPos, 10)
	if len(paths) != 1 || len(paths[0]) != 2 {
		t.Fatalf("enumerateSegmentPaths gap = %#v", paths)
	}

	// script_eval parsePrimary edge errors
	for _, expr := range []string{
		``,
		`(token.term == 'a'`,
		`token`,
		`token.unknown`,
		`token.getTerm`,
		`params`,
		`params['k'`,
		`unknownIdent`,
		`@`,
		`token.positionIncrement == 1 && token.positionLength == 1 && token.startOffset == 0 && token.endOffset == 1 && token.type == 'word' && token.keyword == false && token.getTerm() == 'a' && params['k'] == 'v'`,
	} {
		_, _ = DefaultEvalPredicateScript(
			map[string]any{"source": expr, "params": map[string]any{"k": "v"}},
			&TokenContext{Term: "a", Position: 0, PositionIncrement: 1, PositionLength: 1, StartOffset: 0, EndOffset: 1, Type: "word"},
		)
	}
}

func TestRound69Cov2Analysis_MoreFiltersPhoneticHTMLStripAndPlugins(t *testing.T) {
	t.Parallel()
	// pattern_replace token filter: zero-length match, $0 expansion overflow, work limit, escape replacement
	prZero, _ := buildTokenFilter("pr0", "pattern_replace", map[string]any{"pattern": "a*", "replacement": `\z$0`}, false, filterBuildContext{})
	if res, err := prZero.apply([]Token{{Term: "bab"}}, newTokenStreamBudget(10)); err != nil || len(res) != 1 {
		t.Fatalf("pattern_replace zero-len err: %v", err)
	}
	prOver, _ := buildTokenFilter("pro", "pattern_replace", map[string]any{"pattern": "a*", "replacement": strings.Repeat("x", MaxTokenTermBytes+5)}, false, filterBuildContext{})
	if _, err := prOver.apply([]Token{{Term: "b"}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("pattern_replace empty-match overflow expected err")
	}
	prTail, _ := buildTokenFilter("prt", "pattern_replace", map[string]any{"pattern": "a", "replacement": strings.Repeat("x", MaxTokenTermBytes)}, false, filterBuildContext{})
	if _, err := prTail.apply([]Token{{Term: "ab"}}, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("pattern_replace tail overflow expected err")
	}
	if _, err := expandJavaReplacement("abc", []int{0, 3, 0, 2}, `\a$10$0`, 2); err == nil {
		t.Fatalf("expandJavaReplacement maxOutBytes expected err")
	}
	if _, err := expandJavaReplacement("abc", []int{0, 1}, "x", -1); err == nil {
		t.Fatalf("expandJavaReplacement negative maxOutBytes expected err")
	}

	// HTMLStrip & Mapping char filters: empty, > MaxCharFilterOutputRunes, exceeding builder limit
	hs, _ := buildCharFilter("hs", "html_strip", nil, Options{})
	if out, err := hs.apply(newCharStream("", 0)); err != nil || len(out.runes) != 0 {
		t.Fatalf("html_strip empty err: %v", err)
	}
	if _, err := hs.apply(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes+1), 0)); err == nil {
		t.Fatalf("html_strip > MaxCharFilterOutputRunes expected err")
	}
	if _, err := applyMappingCharFilter(newCharStream("", 0), nil); err != nil {
		t.Fatalf("mapping empty err: %v", err)
	}
	// Mapping with unknown backslash escape (\z) & over MaxCharFilterOutputRunes
	mp, err := buildCharFilter("mp", "mapping", map[string]any{"mappings": []any{`\z => q`}}, Options{})
	if err != nil {
		t.Fatalf("mapping build err: %v", err)
	}
	if _, err := mp.apply(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes+1), 0)); err == nil {
		t.Fatalf("mapping > MaxCharFilterOutputRunes expected err")
	}
	if out, err := mp.apply(newCharStream("z", 0)); err != nil || string(out.runes) != "q" {
		t.Fatalf("mapping \\z err: %v, %q", err, string(out.runes))
	}

	// DoubleMetaphone & NYSIIS mid-word branches + maxCodeLen truncation
	for _, w := range []string{
		"ACCI", "MACCI", "VICTOR", "SCHUTZ", "BART", "WRIGHT", "WHICH", "WASHINGTON",
		"BEVAN", "AQUA", "ACKN", "APHO", "ASCHOOL", "AHOY", "AWFUL", "B", "",
	} {
		_, _ = encodeDoubleMetaphone(w, 2)
		_ = encodeNYSIIS(w)
	}

	// Sinospheric digits, preset stop filter (remove_trailing: false, ignore_case: true), kuromoji hiragana, nori punct
	_ = convertSinosphericNumber("1234万")
	_ = convertSinosphericNumber("零")
	js, err := buildPluginTokenFilter("js", "ja_stop", map[string]any{"stopwords": []any{"の"}, "remove_trailing": false, "ignore_case": true}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("ja_stop build err: %v", err)
	}
	if res, err := js.apply([]Token{{Term: "の"}, {Term: "東京"}, {Term: "の"}}, newTokenStreamBudget(10)); err != nil || len(res) != 2 {
		t.Fatalf("ja_stop remove_trailing=false got %#v, err=%v", res, err)
	}
	kTok, _ := buildPluginTokenizer("k", "kuromoji_tokenizer", map[string]any{"discard_punctuation": false}, Options{})
	_, _ = kTok.tokenize(newCharStream("あいうえお。漢字", 0), 0, newTokenStreamBudget(50))
	nTok, _ := buildPluginTokenizer("n", "nori_tokenizer", map[string]any{"discard_punctuation": false}, Options{})
	_, _ = nTok.tokenize(newCharStream("안녕! 123   세상", 0), 0, newTokenStreamBudget(50))

	// Analyzers: standard with stopwords_path, fingerprint with preserve_original: true
	bctx := filterBuildContext{
		opts: Options{
			ResolveResourcePath: func(key, path string) ([]string, error) {
				if strings.Contains(path, "bad") {
					return nil, errors.New("missing")
				}
				return []string{"stopword"}, nil
			},
		},
	}
	if _, err := buildBuiltInOrTypedAnalyzerWithCtx("std", "standard", map[string]any{"stopwords_path": "ok.txt"}, bctx); err != nil {
		t.Fatalf("standard stopwords_path err: %v", err)
	}
	if _, err := buildBuiltInOrTypedAnalyzerWithCtx("stdbad", "standard", map[string]any{"stopwords_path": "bad.txt"}, bctx); err == nil {
		t.Fatalf("standard bad stopwords_path expected err")
	}
	if _, err := buildBuiltInOrTypedAnalyzerWithCtx("fp", "fingerprint", map[string]any{"preserve_original": true}, bctx); err != nil {
		t.Fatalf("fingerprint preserve_original err: %v", err)
	}

	// Standard & Classic tokenizers: term length > MaxTokenTermBytes
	longWord := strings.Repeat("a", MaxTokenTermBytes+10)
	if _, err := tokenizeStandard(newCharStream(longWord, 0), 0, MaxTokenTermBytes+20, false, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("tokenizeStandard longWord expected err")
	}
	if _, err := tokenizeClassic(newCharStream(longWord, 0), 0, MaxTokenTermBytes+20, newTokenStreamBudget(10)); err == nil {
		t.Fatalf("tokenizeClassic longWord expected err")
	}
	if _, err := tokenizeClassic(newCharStream("中文", 0), 0, 255, newTokenStreamBudget(1)); err == nil {
		t.Fatalf("tokenizeClassic CJK tight budget expected err")
	}
}

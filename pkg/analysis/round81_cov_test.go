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

func TestRound81Cov_CharFiltersHTMLMemoAndPatternReplace(t *testing.T) {
	t.Parallel()

	// Trigger memoized failure paths in findTagCloseMemo and parseHTMLTagAtMemo.
	for _, input := range []string{
		"<!a <!b '>'",
		"<a \"<b \" c",
		"<script>var x = 1; <div <span \"unclosed</script>",
		"<style>body { color: red; } <!-- comment --></style>",
	} {
		out, err := applyHTMLStrip(newCharStream(input, 0), nil)
		if err != nil {
			t.Fatalf("applyHTMLStrip(%q) unexpected error: %v", input, err)
		}
		_ = out.String()
	}

	// Trigger pattern_replace char_filter empty-match hitting maxOutBytes and b.exceeded at appendUnchanged.
	reEnd := regexp.MustCompile("$")
	padNearLimit := strings.Repeat("a", MaxCharFilterOutputRunes-10)
	if _, err := applyPatternReplaceCharFilter(newCharStream(padNearLimit, 0), reEnd, strings.Repeat("x", 41)); err == nil {
		t.Fatalf("expected error when empty-match expansion exceeds maxOutBytes")
	}

	reZeroAtStart := regexp.MustCompile("b*")
	if _, err := applyPatternReplaceCharFilter(
		newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes-10), 0),
		reZeroAtStart,
		strings.Repeat("x", MaxCharFilterOutputRunes),
	); err == nil {
		t.Fatalf("expected error when zero-match appendUnchanged exceeds MaxCharFilterOutputRunes")
	}

	// Trigger maxPatternReplaceScanBytes without overflowing MaxCharFilterOutputRunes
	// by using a large replacement of non-matching group "$9" (expands to "").
	reA := regexp.MustCompile("a")
	hugeNoopRepl := strings.Repeat("$9", 2_000_000) // 4 MB < 4*MaxCharFilterOutputRunes
	manyAs := strings.Repeat("a", 68)               // 68 * 4 MB = 272 MB > 256 MB
	if _, err := applyPatternReplaceCharFilter(newCharStream(manyAs, 0), reA, hugeNoopRepl); err == nil {
		t.Fatalf("expected scan work limit exceeded error")
	}

	// Trigger multi-byte rune and invalid UTF-8 fallback in expandJavaReplacement.
	invalidUTF8 := string([]byte{0xff, 'a'})
	if got, err := expandJavaReplacement("hello", []int{0, 5}, "\\"+invalidUTF8+invalidUTF8, 64); err != nil || got == "" {
		t.Fatalf("unexpected expandJavaReplacement result: %q, err=%v", got, err)
	}
}

func TestRound81Cov_TokenizersAndCompoundFilters(t *testing.T) {
	t.Parallel()

	// Empty token_chars slice in ngram / char_group predicate parser.
	pred, err := parseNGramTokenChars(map[string]any{"token_chars": []string{}})
	if err != nil || pred != nil {
		t.Fatalf("expected nil predicate for empty token_chars, got err=%v", err)
	}

	// PathHierarchyTokenizer with trailing delimiter, reverse, and skip.
	for _, opts := range []map[string]any{
		{"delimiter": "/", "reverse": false},
		{"delimiter": "/", "reverse": true},
		{"delimiter": "/", "reverse": false, "skip": 1},
		{"delimiter": "/", "reverse": false, "skip": 10},
		{"delimiter": "/", "reverse": true, "skip": 1},
	} {
		tok, err := buildTokenizer("ph", "path_hierarchy", opts, DefaultMaxNGramDiff)
		if err != nil {
			t.Fatalf("buildTokenizer(path_hierarchy) failed: %v", err)
		}
		for _, path := range []string{"/a/b/", "/", "/single"} {
			if _, err := tok.tokenize(newCharStream(path, 0), 0, newTokenStreamBudget(DefaultMaxTokenCount)); err != nil {
				t.Fatalf("tokenize(%q) failed: %v", path, err)
			}
		}
	}

	// Thai tokenizer with dict word followed immediately by combining/dependent vowel.
	thaiTok, err := buildTokenizer("thai", "thai", nil, DefaultMaxNGramDiff)
	if err != nil {
		t.Fatalf("buildTokenizer(thai) failed: %v", err)
	}
	toks, err := thaiTok.tokenize(newCharStream("ภาษา\u0E31ไทย", 0), 0, newTokenStreamBudget(DefaultMaxTokenCount))
	if err != nil || len(toks) == 0 {
		t.Fatalf("thai tokenize failed: %v", err)
	}

	// NGram tokenizer exceeding budget with token_chars predicate.
	ngTok, err := buildTokenizer("ng", "ngram", map[string]any{
		"min_gram":    1,
		"max_gram":    3,
		"token_chars": []string{"letter"},
	}, 5)
	if err != nil {
		t.Fatalf("buildTokenizer(ngram) failed: %v", err)
	}
	if _, err := ngTok.tokenize(newCharStream("abcdef", 0), 0, newTokenStreamBudget(3)); err == nil {
		t.Fatalf("expected max token budget error in ngram")
	}

	// WordDelimiter with generate_word_parts=false and generate_number_parts=false (spanLen < 1).
	wd, err := buildTokenFilter("wd", "word_delimiter", map[string]any{
		"generate_word_parts":   false,
		"generate_number_parts": false,
		"catenate_all":          true,
	}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("buildTokenFilter(word_delimiter) failed: %v", err)
	}
	if _, err := wd.apply([]Token{{Term: "foo-bar-123", Position: 0, PositionLength: 1}}, newTokenStreamBudget(100)); err != nil {
		t.Fatalf("word_delimiter apply failed: %v", err)
	}

	// SynonymGraph with stacked tokens at same position and multi-word synonyms.
	sg, err := buildTokenFilter("sg", "synonym_graph", map[string]any{
		"synonyms": []string{
			"quick, fast speed",
			"fox => red fox",
		},
	}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("buildTokenFilter(synonym_graph) failed: %v", err)
	}
	stackedIn := []Token{
		{Term: "quick", Position: 0, PositionLength: 1},
		{Term: "rapid", Position: 0, PositionLength: 1},
		{Term: "fox", Position: 1, PositionLength: 1},
	}
	out, err := sg.apply(stackedIn, newTokenStreamBudget(100))
	if err != nil || len(out) == 0 {
		t.Fatalf("synonym_graph stacked apply failed: %v", err)
	}

	// FlattenGraph edge cases (non-contiguous positions, PositionLength <= 0).
	flat := applyFlattenGraph([]Token{
		{Term: "a", Position: 0, PositionLength: 0},
		{Term: "b", Position: 5, PositionLength: 1},
	})
	if len(flat) != 2 || flat[0].PositionLength != 1 {
		t.Fatalf("unexpected flatten_graph output: %+v", flat)
	}

	// Analyzer resolution cycle detection and normalizer fallback.
	cfg := &IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"cyc_a": {
				"type":      "custom",
				"tokenizer": "standard",
				"filter":    []any{"syn_cyc"},
			},
		},
		FilterDefs: map[string]map[string]any{
			"syn_cyc": {
				"type":     "synonym",
				"analyzer": "cyc_a",
				"synonyms": []string{"a => b"},
			},
		},
	}
	if _, err := AnalyzeTokens("hello", "cyc_a", cfg, Options{}); err == nil {
		t.Fatalf("expected cycle error in analyzer resolution")
	}
	if got, err := NormalizeTerm("Hello", "lowercase", nil, Options{}); err != nil || got != "hello" {
		t.Fatalf("NormalizeTerm failed: got=%q err=%v", got, err)
	}
}

func TestRound81Cov_PhoneticDecompounderConfigAndGraph(t *testing.T) {
	t.Parallel()

	// Phonetic encoders: metaphone maxCodeLen, double_metaphone KN, caverphone2 leading y, beider_morse German c+e/i & empty.
	for _, tc := range []struct {
		opts map[string]any
		term string
	}{
		{map[string]any{"encoder": "metaphone", "max_code_len": 4}, "internationalizationism"},
		{map[string]any{"encoder": "double_metaphone"}, "knights"},
		{map[string]any{"encoder": "caverphone2"}, "yellowstone"},
		{map[string]any{"encoder": "beider_morse", "languageset": []string{"german"}}, "cecil"},
		{map[string]any{"encoder": "beider_morse", "languageset": []string{"german"}}, ""},
	} {
		tf, err := buildTokenFilter("ph", "phonetic", tc.opts, false, filterBuildContext{})
		if err != nil {
			t.Fatalf("buildTokenFilter(phonetic, %v) failed: %v", tc.opts, err)
		}
		if _, err := tf.apply([]Token{{Term: tc.term, Position: 0, PositionLength: 1}}, newTokenStreamBudget(100)); err != nil {
			t.Fatalf("phonetic apply(%q) failed: %v", tc.term, err)
		}
	}

	// dictionary_decompounder with Unicode case folding changing byte/rune count (Turkish 'İ' / German 'ß').
	decomp, err := buildTokenFilter("dc", "dictionary_decompounder", map[string]any{
		"word_list": []string{"i", "ss", "test"},
	}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("buildTokenFilter(dictionary_decompounder) failed: %v", err)
	}
	if _, err := decomp.apply([]Token{{Term: "İßtest", Position: 0, PositionLength: 1}}, newTokenStreamBudget(100)); err != nil {
		t.Fatalf("decompounder apply failed: %v", err)
	}

	// german2 stemmer 'ß'/'ẞ' folding and icu_normalizer error branches.
	ger2, err := buildTokenFilter("g2", "stemmer", map[string]any{"language": "german2"}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("buildTokenFilter(german2) failed: %v", err)
	}
	if out, err := ger2.apply([]Token{{Term: "großẞ", Position: 0, PositionLength: 1}}, newTokenStreamBudget(100)); err != nil || len(out) == 0 {
		t.Fatalf("german2 apply failed: %v", err)
	}
	for _, badICU := range []map[string]any{
		{"name": "bad_method_xyz"},
		{"unicode_set_filter": "[unclosed"},
	} {
		if _, err := buildTokenFilter("icu", "icu_normalizer", badICU, false, filterBuildContext{}); err == nil {
			t.Fatalf("expected error for invalid icu_normalizer opts %v", badICU)
		}
	}

	// Invalid synonym rule, out-of-order positions in synonym filter, invalid position_increment_gap, deepMergeMaps, NormalizeTerm error, and BuildQueryTokenGraph DFS visit limit.
	if _, err := buildTokenFilter("syn_bad", "synonym", map[string]any{"synonyms": []string{"a => "}}, false, filterBuildContext{}); err == nil {
		t.Fatalf("expected error on invalid synonym rule")
	}
	syn, err := buildTokenFilter("syn", "synonym", map[string]any{"synonyms": []string{"a => b"}}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("synonym build failed: %v", err)
	}
	if _, err := syn.apply([]Token{{Term: "x", Position: 2, PositionLength: 1}, {Term: "y", Position: 1, PositionLength: 1}}, newTokenStreamBudget(100)); err != nil {
		t.Fatalf("synonym out-of-order apply failed: %v", err)
	}
	badCfg := &IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"bad_gap": {
				"type":                   "custom",
				"tokenizer":              "standard",
				"position_increment_gap": "not_int",
			},
		},
	}
	if _, err := AnalyzeTokens("hi", "bad_gap", badCfg, Options{}); err == nil {
		t.Fatalf("expected error for invalid position_increment_gap")
	}
	if _, err := NormalizeTerm("hello", "nonexistent_norm_r81", nil, Options{}); err == nil {
		t.Fatalf("expected error for nonexistent normalizer")
	}

	dst := map[string]any{"sub": map[string]any{"a": 1}}
	deepMergeMaps(dst, map[string]any{"sub": map[string]any{"b": 2}})
	if dst["sub"].(map[string]any)["b"] != 2 {
		t.Fatalf("deepMergeMaps failed: %#v", dst)
	}

	// Dense graph hitting maxDFSVisits in BuildQueryTokenGraph & PhrasePaths.
	var dense []Token
	for pos := 0; pos < 8; pos++ {
		for alt := 0; alt < 4; alt++ {
			dense = append(dense, Token{Term: "t", Position: pos, PositionLength: 1})
		}
	}
	g := BuildQueryTokenGraph(dense)
	_ = g.PhrasePaths(500)
}

func TestRound81Cov_Wave2AnalysisTargets(t *testing.T) {
	t.Parallel()

	// 1. HTML strip with escaped tag, comment, CDATA, block tag & entity exceeding budget/runes
	htmlStr := strings.Repeat("a", MaxCharFilterOutputRunes-5) + `<!-- c --><p>x</p><![CDATA[yz]]>&amp;<b>w</b>`
	_, _ = applyHTMLStrip(newCharStream(htmlStr, 0), map[string]bool{"b": true})
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes-1)+`<p>a`, 0), nil)
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes-1)+`&amp;`, 0), nil)
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes-1)+`<b`, 0), nil)

	// 2. pattern_replace char filter exceeding MaxCharFilterOutputRunes
	rePat := regexp.MustCompile(`a`)
	_, _ = applyPatternReplaceCharFilter(newCharStream(strings.Repeat("a", 5000), 0), rePat, strings.Repeat("x", 1000))

	// 3. path_hierarchy tokenizer with trailing delimiter & empty/no-delim input (forward & reverse)
	for _, tc := range []struct {
		text string
		rev  bool
	}{
		{"/a/b/", false},
		{"plain", false},
		{"/a/b/", true},
		{"plain", true},
		{"/", false},
	} {
		if _, err := tokenizePathHierarchy(newCharStream(tc.text, 0), 0, '/', '/', tc.rev, 0, newTokenStreamBudget(100)); err != nil {
			t.Fatalf("tokenizePathHierarchy(%q, rev=%v) failed: %v", tc.text, tc.rev, err)
		}
	}

	// 4. classic tokenizer with email & acronym (tokenizers.go:1336-1348) and tight token budget error
	if toks, err := tokenizeClassic(newCharStream("user@example.com I.B.M. hello", 0), 0, 255, newTokenStreamBudget(100)); err != nil || len(toks) < 3 {
		t.Fatalf("tokenizeClassic failed: toks=%v err=%v", toks, err)
	}
	_, _ = tokenizeClassic(newCharStream("a@b.com", 0), 0, 255, newTokenStreamBudget(1))
	_, _ = tokenizeClassic(newCharStream("I.B.M.", 0), 0, 255, newTokenStreamBudget(1))

	// 5. Analyze token count & stream bytes limits
	_, _ = Analyze(AnalyzeRequest{
		Analyzer: "standard",
		Text:     []string{strings.Repeat("w ", 20)},
		Config:   &IndexAnalysisConfig{MaxTokenCount: 5},
		Explain:  true,
	})
	// Turkish / Lithuanian combining dot below/above in lowercaseWithLang
	if got := lowercaseWithLang("I\u0307", "lt"); got == "" {
		t.Fatalf("unexpected empty lowercaseWithLang")
	}
	// Flatten graph & synonym graph edge cases
	fg := applyFlattenGraph([]Token{
		{Term: "a", Position: 5, PositionLength: 1},
		{Term: "b", Position: 5, PositionLength: 0},
	})
	if len(fg) != 2 {
		t.Fatalf("applyFlattenGraph len=%d", len(fg))
	}
	// ComputeClusterAnalysisStats & extractBool
	_ = ComputeClusterAnalysisStats([]IndexStatsInput{{Config: &IndexAnalysisConfig{}}})
	vB, okB := extractBool("false")
	if !okB || vB {
		t.Fatalf("extractBool false failed: %v %v", vB, okB)
	}
}

func TestRound81Cov_Wave5PrecisionSweep(t *testing.T) {
	t.Parallel()

	// 1. Path hierarchy tokenizer: trailing delim, single delim, reverse + skip
	for _, cfg := range []map[string]any{
		{"type": "path_hierarchy"},
		{"type": "path_hierarchy", "reverse": true, "skip": 1},
		{"type": "path_hierarchy", "replacement": "."},
	} {
		tok, err := buildTokenizer("ph", "path_hierarchy", cfg, DefaultMaxNGramDiff)
		if err != nil {
			t.Fatalf("buildTokenizer path_hierarchy failed: %v", err)
		}
		for _, txt := range []string{"/a/b/", "/", "nodelim", "/a/b/c/"} {
			_, _ = tok.tokenize(newCharStream(txt, 0), 0, newTokenStreamBudget(100))
		}
	}

	// 2. HTMLStrip comment/CDATA repeated prefixes & quote path memoization
	htmlRes, _ := applyHTMLStrip(newCharStream("<!-- <!-- a --> <!-- unclosed <![cdata[ <![cdata[ x ]]> <![cdata[ unclosed <div id='a' <span \"x>ok</div> &amp;", 0), map[string]bool{"b": true})
	_ = htmlRes

	// 3. Synonym filter compile errors & keep-original empty targets
	synTokFn := func(s string) ([]string, error) { return strings.Fields(s), nil }
	_, _ = compileSynonymEntries([]string{"bad => rule => extra"}, "solr", true, false, synTokFn)
	_, _ = compileSynonymEntries([]string{"solo"}, "solr", true, false, synTokFn)

	// 4. Flatten graph out-of-order positions & zero position length
	_ = applyFlattenGraph([]Token{
		{Term: "z", Position: 4, PositionLength: 1},
		{Term: "a", Position: 2, PositionLength: 0},
	})

	// 5. Phonetic edge cases: DoubleMetaphone KN mid-word + non-alpha, Beider-Morse German c+e/c+i, empty/dup codes
	_, _ = encodeDoubleMetaphone("BKNA", 8)
	_, _ = encodeDoubleMetaphone("A-B_C", 8)
	_ = encodeBeiderMorse("citroen", "generic", "approx", []string{"german"})
	pfDup, err := buildPhoneticTokenFilter("ph_dup", map[string]any{"encoder": "double_metaphone", "replace": false})
	if err == nil && pfDup != nil {
		_, _ = pfDup.apply([]Token{{Term: "", Position: 0}, {Term: "smith", Position: 1}}, newTokenStreamBudget(100))
	}
	pfRep, err := buildPhoneticTokenFilter("ph_rep", map[string]any{"encoder": "double_metaphone", "replace": true})
	if err == nil && pfRep != nil {
		_, _ = pfRep.apply([]Token{{Term: "A-B", Position: 0}}, newTokenStreamBudget(100))
	}

	// 6. Pattern replace char_filter & filter with zero-length/multibyte & $group
	prCF, _ := buildCharFilter("pr", "pattern_replace", map[string]any{"pattern": "", "replacement": "X"}, Options{})
	if prCF != nil {
		_, _ = prCF.apply(newCharStream("ab", 0))
	}
	prTF, _ := buildTokenFilter("pr_tf", "pattern_replace", map[string]any{"pattern": "", "replacement": "$1"}, false, filterBuildContext{})
	if prTF != nil {
		_, _ = prTF.apply([]Token{{Term: "ab", Position: 0}}, newTokenStreamBudget(100))
	}

	// 7. Error paths in buildBuiltInOrTypedAnalyzerWithCtx & pattern analyzer invalid flag
	_, _ = buildBuiltInOrTypedAnalyzerWithCtx("bad_stem_excl", "english", map[string]any{"stem_exclusion": "not_a_list"}, filterBuildContext{})
	_, _ = buildBuiltInOrTypedAnalyzerWithCtx("fp_bad", "fingerprint", map[string]any{"preserve_original": "not_bool"}, filterBuildContext{})
	_, _ = buildBuiltInOrTypedAnalyzerWithCtx("pat_bad", "pattern", map[string]any{"pattern": "["}, filterBuildContext{})
	_, _ = buildPluginAnalyzer("kuro_bad", "kuromoji_completion", map[string]any{"mode": "bad_mode"}, DefaultMaxNGramDiff, filterBuildContext{})
	_, _ = buildICUNormalizerCharFilter("icu_bad", map[string]any{"name": "unknown_norm_xyz"})
}

func TestRound81Cov_Wave6BudgetAndUnicodeLimits(t *testing.T) {
	t.Parallel()

	// 1. Trigger tokenStreamBudget limits across Analyze / AnalyzeTokens / ML tokenizer / phonetic / synonym
	_, _ = Analyze(AnalyzeRequest{
		Analyzer: "standard",
		Text:     []string{"a b", "c d", "e f"},
		Config:   &IndexAnalysisConfig{MaxTokenCount: 4},
		Explain:  true,
	})
	_, _ = AnalyzeTokens("alpha beta gamma delta", "ml_word", &IndexAnalysisConfig{MaxTokenCount: 1}, Options{})
	_, _ = AnalyzeTokens("alpha beta gamma delta", "ml_standard", &IndexAnalysisConfig{MaxTokenCount: 1}, Options{})
	_, _ = tokenizeML(newCharStream("alpha beta gamma", 0), 0, true, &tokenStreamBudget{maxTokens: 1, curTokens: 1, maxBytes: 100})
	// Phonetic / pattern_replace tokenStreamBudget exceeded
	pfTiny, _ := buildPhoneticTokenFilter("ph_b", map[string]any{"encoder": "double_metaphone", "replace": false})
	if pfTiny != nil {
		_, _ = pfTiny.apply([]Token{{Term: "smith", Position: 0}}, &tokenStreamBudget{maxTokens: 1, curTokens: 1, maxBytes: 100})
	}
	sfTiny, _ := buildTokenFilter("syn_b", "synonym_graph", map[string]any{"synonyms": []any{"foo => bar, baz"}}, false, filterBuildContext{})
	if sfTiny != nil {
		_, _ = sfTiny.apply([]Token{{Term: "foo", Position: 0}}, &tokenStreamBudget{maxTokens: 1, curTokens: 0, maxBytes: 100})
	}

	// 2. AnalyzeTokens positionLength < 1 clamp + enumerateSegmentPaths DFS limit
	_ = enumerateSegmentPaths(0, 100, map[int][]QueryToken{}, 0)

	// 3. MaxCharFilterOutputRunes exceeded across HTMLStrip, ZeroWidthSpaces, ICUNorm, PatternReplace
	oversized := strings.Repeat("a", MaxCharFilterOutputRunes+16)
	_, _ = applyHTMLStrip(newCharStream(oversized, 0), nil)
	_, _ = applyHTMLStrip(newCharStream("<b>"+oversized, 0), map[string]bool{"b": true})
	_, _ = applyHTMLStrip(newCharStream("<![CDATA["+oversized+"]]>", 0), nil)
	_, _ = applyHTMLStrip(newCharStream("<!--x-->"+oversized, 0), nil)
	_, _ = applyHTMLStrip(newCharStream("&amp;"+oversized, 0), nil)
	zwCF, _ := buildCharFilter("zw6", "zero_width_spaces", nil, Options{})
	if zwCF != nil {
		_, _ = zwCF.apply(newCharStream("\u200B"+oversized, 0))
	}
	icuCF, _ := buildICUNormalizerCharFilter("icu6", map[string]any{"name": "nfkc_cf"})
	if icuCF != nil {
		_, _ = icuCF.apply(newCharStream(oversized, 0))
	}
	prLongCF, _ := buildCharFilter("pr6", "pattern_replace", map[string]any{"pattern": "x", "replacement": "yy"}, Options{})
	if prLongCF != nil {
		_, _ = prLongCF.apply(newCharStream(oversized+"x", 0))
	}

	// 4. Unicode / Phonetic / Sinospheric edge branches
	if _, ok := unicodeDecimalDigitValue('a'); ok {
		t.Fatalf("expected non-digit")
	}
	_ = lowercaseWithLang("A\u0307", "lt")
	_ = normalizeICURune('ß', "nfkc_cf", true)
	_ = convertSinosphericNumber("not_a_number")
	_ = encodeMetaphone("THROUGHOUTSTATIONS", 4)
	_ = encodeCaverphone("yale", true)
	_ = encodeKoelnerOrHaase("schmidtmeier", true)

	// 5. Tokenizers path_hierarchy exceeding token budget and oversized single segment
	phTok, _ := buildTokenizer("ph6", "path_hierarchy", map[string]any{}, DefaultMaxNGramDiff)
	if phTok != nil {
		_, _ = phTok.tokenize(newCharStream("/a/b/", 0), 0, &tokenStreamBudget{maxTokens: 1, curTokens: 1, maxBytes: 100})
	}
}

func TestRound81Cov_Wave7PrecisionSweep(t *testing.T) {
	t.Parallel()

	// 1. Char filter b.exceeded via expanding input shorter than input limit
	halfLimit := MaxCharFilterOutputRunes/2 + 200
	icuCF, _ := buildCharFilter("icu7", "icu_normalizer", map[string]any{"name": "nfkc_cf"}, Options{})
	if icuCF != nil {
		// ß expands to "ss", doubling output length while staying under input limit.
		_, _ = icuCF.apply(newCharStream(strings.Repeat("ß", halfLimit), 0))
	}
	htmlInput := strings.Repeat("<!-- c -->", 10) + strings.Repeat("<![CDATA[x]]>", 10) + strings.Repeat("<b>a</b>", 10) + strings.Repeat("&amp;", halfLimit/2) + strings.Repeat("z", MaxCharFilterOutputRunes-halfLimit/2-100)
	_, _ = applyHTMLStrip(newCharStream(htmlInput, 0), map[string]bool{"b": true})
	_, _ = expandJavaReplacement("abc", []int{0, 3}, "$9\\q", 2)

	// 2. Decompounder / Synonym entries (expand=false, single term, budget) & FlattenGraph
	dict7 := map[string]bool{"foot": true, "ball": true}
	_, _ = applyDecompounder([]Token{{Term: "İFootball", Position: 0, StartOffset: 0, EndOffset: 9}}, dict7, 4, 2, 10, false, &tokenStreamBudget{maxTokens: 100, maxBytes: 4096})
	anSyn7 := func(s string) ([]string, error) { return strings.Fields(s), nil }
	_, _ = compileSynonymEntries([]string{"quick, fast => swift", "alpha, beta"}, "solr", false, false, anSyn7)
	_, _ = compileSynonymEntries([]string{strings.Repeat("a ", 50)}, "solr", true, false, anSyn7)
	_ = applyFlattenGraph([]Token{
		{Term: "a", Position: 0, PositionLength: 0, StartOffset: 0, EndOffset: 1},
		{Term: "b", Position: 0, PositionLength: 2, StartOffset: 0, EndOffset: 3},
	})

	// 3. Phonetic algorithms remaining paths
	_ = encodeNYSIIS("MACARONI")
	_ = encodeNYSIIS("AEIOU")
	_ = encodeMetaphone("THROUGHOUTSTATIONSZ", 4)
	_, _ = encodeDoubleMetaphone("GNATZ", 4)
	_ = encodeCaverphone("yahoo", true)
	_ = encodeCaverphone("enough", false)
	_ = encodeKoelnerOrHaase("meier", false)
	_ = encodeBeiderMorse("schmidt", "generic", "approx", []string{"german"})
	_ = encodeDaitchMokotoff("123!@#")

	// 4. Tokenizers classic email/acronym/budget & path_hierarchy trailing delimiter
	clsTok, _ := buildTokenizer("cls7", "classic", map[string]any{"max_token_length": 50}, DefaultMaxNGramDiff)
	if clsTok != nil {
		_, _ = clsTok.tokenize(newCharStream("a@b.com U.S.A. hello", 0), 0, &tokenStreamBudget{maxTokens: 1, maxBytes: 10})
	}
	phTok7, _ := buildTokenizer("ph7", "path_hierarchy", map[string]any{}, DefaultMaxNGramDiff)
	if phTok7 != nil {
		_, _ = phTok7.tokenize(newCharStream("/", 0), 0, &tokenStreamBudget{maxTokens: 100, maxBytes: 4096})
		_, _ = phTok7.tokenize(newCharStream("/a/b/", 0), 0, &tokenStreamBudget{maxTokens: 100, maxBytes: 4096})
	}

	// 5. Analyze token limit & stats & AnalyzeTokens
	_ = ComputeClusterAnalysisStats([]IndexStatsInput{{FieldAnalyzerRefsList: []string{"", "standard"}}})
	_, _ = Analyze(AnalyzeRequest{
		Analyzer: "standard",
		Text:     []string{strings.Repeat("a ", DefaultMaxTokenCount+5)},
	})
	_, _ = AnalyzeTokens("hello", "standard", nil, Options{})
}

func TestRound81Cov_Wave8AnalysisDeepTargets(t *testing.T) {
	t.Parallel()

	// 1. Multi-text Analyze token budget overflow (L95) & filter expansion overflow + explain bytes limit (L117, L122)
	halfToks := strings.Repeat("w ", DefaultMaxTokenCount/2+10)
	_, _ = Analyze(AnalyzeRequest{
		Analyzer: "standard",
		Text:     []string{halfToks, halfToks},
	})
	_, _ = Analyze(AnalyzeRequest{
		Text:      []string{strings.Repeat("abcdefg ", 800)},
		Tokenizer: "whitespace",
		Filter:    []any{map[string]any{"type": "ngram", "min_gram": 1, "max_gram": 6}},
		Explain:   true,
	})
	_, _ = Analyze(AnalyzeRequest{
		Text:      []string{strings.Repeat("a", 800)},
		Tokenizer: "keyword",
		Filter:    []any{map[string]any{"type": "ngram", "min_gram": 1, "max_gram": 20}},
		Explain:   true,
	})

	// 2. Custom pattern_replace char_filter output limit + expandJavaReplacement multibyte clamp
	prCF, _ := buildCharFilter("pr8", "pattern_replace", map[string]any{"pattern": "a", "replacement": strings.Repeat("b", 100)}, Options{})
	if prCF != nil {
		_, _ = prCF.apply(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes/50), 0))
	}
	_, _ = expandJavaReplacement("hello", []int{0, 5}, "αβγδε", 3)

	// 3. Token filter limits: pattern_replace scan work & zero-width UTF-8 step & phonetic duplicates/empty
	prTF, _ := buildTokenFilter("prtf8", "pattern_replace", map[string]any{"pattern": "", "replacement": "x"}, false, filterBuildContext{})
	if prTF != nil {
		_, _ = prTF.apply([]Token{{Term: "α", Position: 0}}, newTokenStreamBudget(10))
	}
	if phR, err := buildTokenFilter("phon8r", "phonetic", map[string]any{"encoder": "metaphone", "replace": true}, false, filterBuildContext{}); err == nil && phR != nil {
		_, _ = phR.apply([]Token{{Term: "!!!", Position: 0}, {Term: "smith", Position: 1}, {Term: "smyth", Position: 2}}, newTokenStreamBudget(100))
	}
	if phK, err := buildTokenFilter("phon8k", "phonetic", map[string]any{"encoder": "metaphone", "replace": false}, false, filterBuildContext{}); err == nil && phK != nil {
		_, _ = phK.apply([]Token{{Term: "!!!", Position: 0}, {Term: "smith", Position: 1}, {Term: "smyth", Position: 2}}, newTokenStreamBudget(100))
	}

	// 4. Synonym flat/graph stacked & FlattenGraph edge cases
	synEng, _ := compileSynonymEntries([]string{"a => x y, a"}, "solr", true, false, func(s string) ([]string, error) { return strings.Fields(s), nil })
	_, _ = applySynonymGraph([]Token{{Term: "a", Position: 0, PositionLength: 1}, {Term: "a", Position: 0, PositionLength: 1}}, synEng, &tokenStreamBudget{maxTokens: 2, maxBytes: 100})
	_, _ = applySynonymFlat([]Token{{Term: "a", Position: 0}, {Term: "b", Position: 0}}, synEng, &tokenStreamBudget{maxTokens: 100, maxBytes: 4096})
	_ = applyFlattenGraph([]Token{
		{Term: "root", Position: 0, PositionLength: 1},
		{Term: "alt", Position: 0, PositionLength: 0},
		{Term: "tail", Position: 2, PositionLength: 1},
	})

	// 5. Phonetic edge inputs (DoubleMetaphone GN/Z, BeiderMorse german ce/ci, NYSIIS)
	_, _ = encodeDoubleMetaphone("AGNOSTICBUZZ", 4)
	_ = encodeBeiderMorse("cecilie", "generic", "exact", []string{"german"})
	_ = encodeNYSIIS("MAC")
}

func TestRound81Cov_Wave9DirectSweep(t *testing.T) {
	t.Parallel()

	// 1. Decompounder with Turkish dotted I (İ -> i\u0307 shifts rune count on lowercasing) & lowercaseWithLang combining dot
	_, _ = applyDecompounder([]Token{{Term: "\u0130stanbul", StartOffset: 0, EndOffset: 8, Position: 0, PositionLength: 1}}, map[string]bool{"i": true, "stanbul": true}, 3, 2, 10, false, nil)
	_ = lowercaseWithLang("I\u0307", "az")
	_ = lowercaseWithLang("I\u0307", "tr")
	_ = lowercaseWithLang("A\u0307", "lt")

	// 2. Compile synonym entries invalid rules & keep_orig empty target
	tokFn := func(s string) ([]string, error) { return strings.Fields(s), nil }
	_, _ = compileSynonymEntries([]string{"=>", "bad => a => b"}, "solr", true, true, tokFn)
	_, _ = compileSynonymEntries([]string{"foo, bar => foo"}, "solr", true, true, tokFn)

	// 3. Phonetic duplicate codec names dedup
	_, _ = buildPhoneticTokenFilter("ph_dup", map[string]any{
		"encoder":     "double_metaphone",
		"replace":     false,
		"languageset": []any{"english", "english"},
	})

	// 4. Token filter pattern_replace empty match & overlapping & shingle
	_, _ = buildTokenFilter("pr_edge", "pattern_replace", map[string]any{
		"pattern":     "$|",
		"replacement": "x",
	}, false, filterBuildContext{})
	_, _ = buildTokenFilter("sh_ok", "shingle", map[string]any{}, false, filterBuildContext{})

	// 5. ComputeClusterAnalysisStats
	_ = ComputeClusterAnalysisStats([]IndexStatsInput{
		{FieldAnalyzerRefsList: []string{"", "a1"}},
		{Config: &IndexAnalysisConfig{
			AnalyzerDefs: map[string]map[string]any{"a1": {"type": "custom", "tokenizer": "standard"}},
		}},
	})
}

func TestRound81Cov_Wave10DirectPrecision(t *testing.T) {
	t.Parallel()

	// 1. Capital Sharp S in icu_folding & Turkish combining dot in lowercaseWithLang
	_, _ = buildTokenFilter("icu_ss", "icu_folding", map[string]any{}, false, filterBuildContext{})
	fSS, _ := buildTokenFilter("icu_ss", "icu_folding", map[string]any{}, false, filterBuildContext{})
	if fSS != nil {
		_, _ = fSS.apply([]Token{{Term: "\u1E9E", Position: 0, PositionLength: 1}}, nil)
	}
	_ = lowercaseWithLang("A\u0307B", "tr")

	// 2. HTMLStrip hitting MaxCharFilterOutputRunes across comment / CDATA / escaped tag / newline / entity / char
	pad := strings.Repeat("a", MaxCharFilterOutputRunes-2)
	for _, s := range []string{
		pad + "<br>",
		pad + "&amp;",
		pad + "x",
		pad + "<![CDATA[xyz]]>",
		pad + "<b/>",
		pad + "<!--c-->xyz",
	} {
		_, _ = applyHTMLStrip(newCharStream(s, 0), map[string]bool{"b": true})
	}
	_, _ = applyHTMLStrip(newCharStream(strings.Repeat("a", MaxCharFilterOutputRunes)+"<s>xyz", 0), nil)
	reWord := regexp.MustCompile("x")
	_, _ = applyPatternReplaceCharFilter(newCharStream(pad+"xyz", 0), reWord, "long_replacement")

	// 3. applyDecompounder non-ASCII lowercasing expansion check
	_, _ = applyDecompounder([]Token{{Term: "\u0130stanbul", StartOffset: 0, EndOffset: 9, Position: 0, PositionLength: 1}}, map[string]bool{"istanbul": true, "i": true}, 3, 1, 10, false, nil)
}

func TestRound81Cov_Wave11SurgicalHits(t *testing.T) {
	t.Parallel()

	// Capital Sharp S in german_normalization & Lithuanian combining dot in lowercaseWithLang
	fGerm, _ := buildTokenFilter("gn", "german_normalization", map[string]any{}, false, filterBuildContext{})
	if fGerm != nil {
		_, _ = fGerm.apply([]Token{{Term: "GRO\u1E9EE", Position: 0, PositionLength: 1}}, nil)
	}
	_ = lowercaseWithLang("i\u0307j", "lt")
	_ = lowercaseWithLang("I\u0307J", "lt")
}

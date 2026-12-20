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

func TestRound85Cov_CharFiltersAndTokenizers(t *testing.T) {
	t.Parallel()

	// applyHTMLStrip: multiple comments, CDATA, escaped tags, block tags, entities, and unclosed tags.
	htmlInput := "<div>hello</div><!-- c1 --><!-- c2 --><![CDATA[x]]><![CDATA[y]]><code id='1'>keep</code><p>p1</p>&amp;&lt;&#65; plain"
	cs := newCharStream(htmlInput, 0)
	out, err := applyHTMLStrip(cs, map[string]bool{"code": true})
	if err != nil {
		t.Fatalf("applyHTMLStrip unexpected error: %v", err)
	}
	if !strings.Contains(string(out.runes), "keep") || !strings.Contains(string(out.runes), "&") {
		t.Fatalf("unexpected html_strip output: %q", string(out.runes))
	}

	// applyHTMLStrip output limit exceeded across comment/CDATA/escaped/block/entity/plain.
	bigBlock := strings.Repeat("<p>a</p>", MaxCharFilterOutputRunes+10)
	if _, err := applyHTMLStrip(newCharStream(bigBlock, 0), nil); err == nil {
		t.Fatal("expected html_strip exceeded error for oversized input")
	}
	pad := strings.Repeat("x", MaxCharFilterOutputRunes-1)
	for _, tail := range []string{"<code id='1'>keep</code>", "<p>p</p>", "&amp;", "zz", "<![CDATA[ab]]>", "<!-- c -->"} {
		_, _ = applyHTMLStrip(newCharStream(pad+tail, 0), map[string]bool{"code": true})
	}
	// Multiple overlapping comment/CDATA tags to exercise scanFrom branch.
	_, _ = applyHTMLStrip(newCharStream("<!-- a <!-- b --> c --> <![CDATA[ x <![CDATA[ y ]]> z ]]>", 0), nil)

	// applyPatternReplaceCharFilter output limit check.
	re := regexp.MustCompile(`a`)
	if _, err := applyPatternReplaceCharFilter(newCharStream(strings.Repeat("a", 10), 0), re, strings.Repeat("b", MaxCharFilterOutputRunes/5)); err == nil {
		t.Fatal("expected pattern_replace char filter output limit error")
	}

	// expandJavaReplacement with invalid UTF-8 escape / literal rune.
	if _, err := expandJavaReplacement("abc", []int{0, 3}, `\`+string([]byte{0xff})+string([]byte{0xfe}), 100); err != nil {
		t.Fatalf("unexpected error in expandJavaReplacement: %v", err)
	}

	// tokenizePathHierarchy: trailing delimiter & no delimiter (normal + reverse).
	for _, rev := range []bool{false, true} {
		toks, err := tokenizePathHierarchy(newCharStream("/a/b/", 0), 0, '/', '/', rev, 0, newTokenStreamBudget(100))
		if err != nil || len(toks) == 0 {
			t.Fatalf("path_hierarchy trailing delim (rev=%v) failed: toks=%v err=%v", rev, toks, err)
		}
		toks, err = tokenizePathHierarchy(newCharStream("a/", 0), 0, '/', '/', rev, 0, newTokenStreamBudget(10))
		if err != nil || len(toks) == 0 {
			t.Fatalf("path_hierarchy a/ (rev=%v) failed: toks=%v err=%v", rev, toks, err)
		}
		toks, err = tokenizePathHierarchy(newCharStream("nodelim", 0), 0, '/', '/', rev, 0, newTokenStreamBudget(100))
		if err != nil || len(toks) != 1 {
			t.Fatalf("path_hierarchy no delim (rev=%v) failed: toks=%v err=%v", rev, toks, err)
		}
		toks, err = tokenizePathHierarchy(newCharStream("x", 0), 0, '/', '/', rev, 0, newTokenStreamBudget(10))
		if err != nil || len(toks) != 1 {
			t.Fatalf("path_hierarchy x (rev=%v) failed: toks=%v err=%v", rev, toks, err)
		}
	}

	// tokenizeClassic with email token.
	classicToks, err := tokenizeClassic(newCharStream("contact user@example.com today", 0), 0, 255, newTokenStreamBudget(100))
	if err != nil || len(classicToks) == 0 {
		t.Fatalf("tokenizeClassic failed: %v", err)
	}
	foundEmail := false
	for _, tk := range classicToks {
		if tk.Type == "<EMAIL>" {
			foundEmail = true
		}
	}
	if !foundEmail {
		t.Fatalf("expected <EMAIL> token in classic output: %+v", classicToks)
	}

	// tokenizeClassic byte budget exceeded.
	tightBudget := newTokenStreamBudget(100)
	tightBudget.usedBytes = DefaultMaxStreamBytes - 2
	if _, err := tokenizeClassic(newCharStream("user@example.com", 0), 0, 255, tightBudget); err == nil {
		t.Fatal("expected byte budget error in tokenizeClassic email emit")
	}
	tightWord := newTokenStreamBudget(100)
	tightWord.usedBytes = DefaultMaxStreamBytes - 1
	if _, err := tokenizeClassic(newCharStream("hello", 0), 0, 255, tightWord); err == nil {
		t.Fatal("expected byte budget error in tokenizeClassic word emit")
	}

	// tokenizePred token term > MaxTokenTermBytes.
	if _, err := tokenizePred(newCharStream(strings.Repeat("a", MaxTokenTermBytes+5), 0), 0, MaxTokenTermBytes+10, func(r rune) bool { return true }, false, newTokenStreamBudget(MaxTokenTermBytes+20)); err == nil {
		t.Fatal("expected MaxTokenTermBytes error in tokenizePred")
	}

	// tokenizeML empty/punctuation only.
	if _, err := tokenizeML(newCharStream("   ", 0), 0, true, newTokenStreamBudget(10)); err != nil {
		t.Fatalf("unexpected tokenizeML error: %v", err)
	}
}

func TestRound85Cov_SynonymsPhoneticAndConfig(t *testing.T) {
	t.Parallel()

	wsPhrase := func(s string) ([]string, error) { return strings.Fields(s), nil }
	_, _ = compileSynonymEntries([]string{"   "}, "solr", true, false, wsPhrase)
	many := make([]string, 0, 200)
	for i := 0; i < 200; i++ {
		many = append(many, "w"+string(rune('a'+(i%26))))
	}
	_, _ = compileSynonymEntries([]string{strings.Join(many, ", ")}, "solr", true, false, wsPhrase)

	synEntries, err := compileSynonymEntries([]string{"foo, bar => baz"}, "solr", true, false, wsPhrase)
	if err != nil {
		t.Fatalf("compileSynonymEntries failed: %v", err)
	}
	ooo := []Token{
		{Term: "foo", Position: 5, PositionLength: 1},
		{Term: "foo", Position: 2, PositionLength: 1},
		{Term: "qux", Position: 1, PositionLength: 1},
	}
	if _, err := applySynonymFlat(ooo, synEntries, newTokenStreamBudget(100)); err != nil {
		t.Fatalf("applySynonymFlat failed: %v", err)
	}

	// applyFlattenGraph with zero/negative gap and reversed position length.
	fg := applyFlattenGraph([]Token{
		{Term: "a", Position: 3, PositionLength: 0},
		{Term: "b", Position: 1, PositionLength: 1},
		{Term: "c", Position: 2, PositionLength: 0},
	})
	if len(fg) != 3 {
		t.Fatalf("expected 3 flattened tokens, got %d", len(fg))
	}

	// applyDecompounder with invalid UTF-8 bytes in term.
	if _, err := applyDecompounder([]Token{{Term: string([]byte{0xff, 'a', 'b'}), Position: 1, PositionLength: 1}}, map[string]bool{"ab": true}, 2, 1, 5, false, newTokenStreamBudget(10)); err != nil {
		t.Fatalf("applyDecompounder invalid utf8 unexpected err: %v", err)
	}

	// Phonetic encoders edge branches.
	if got := encodeMetaphone("CHROMOPHOTOGRAPHY", 4); len(got) > 4 {
		t.Fatalf("expected metaphone length <= 4, got %q", got)
	}
	_, _ = encodeDoubleMetaphone("hello!123world", 6)
	if got := encodeNYSIIS("12345!!!"); got != "" {
		t.Fatalf("expected empty NYSIIS for non-alpha input, got %q", got)
	}
	_ = encodeBeiderMorse("cecil", "generic", "approx", []string{"german"})
	_ = encodeBeiderMorse("cirkel", "generic", "approx", []string{"german"})
	_ = encodeBeiderMorse("cezar", "generic", "exact", []string{"german"})
	_ = encodeDaitchMokotoff("a1!b@c")
	_ = encodeDaitchMokotoff("123-456")

	pf, err := buildPhoneticTokenFilter("ph", map[string]any{"encoder": "beider_morse", "replace": true})
	if err != nil {
		t.Fatalf("buildPhoneticTokenFilter replace failed: %v", err)
	}
	_, _ = pf.apply([]Token{{Term: "schmidt", Position: 1, PositionLength: 1}, {Term: "123", Position: 2, PositionLength: 1}}, newTokenStreamBudget(100))

	pfInj, err := buildPhoneticTokenFilter("ph_inj", map[string]any{"encoder": "beider_morse", "replace": false})
	if err != nil {
		t.Fatalf("buildPhoneticTokenFilter inject failed: %v", err)
	}
	_, _ = pfInj.apply([]Token{{Term: "schmidt", Position: 1, PositionLength: 1}}, newTokenStreamBudget(100))

	// ICU German sharp-s folding & Sinospheric number non-number fallback.
	if got := normalizeICURune('ß', "nfkc", true); got != "ss" {
		t.Fatalf("expected sharp-s folded to ss, got %q", got)
	}
	if got := normalizeICURune('ẞ', "nfc", true); got != "ss" {
		t.Fatalf("expected capital sharp-s folded to ss, got %q", got)
	}
	if got := convertSinosphericNumber("hello"); got != "hello" {
		t.Fatalf("expected unchanged non-sinospheric string, got %q", got)
	}

	// ComputeClusterAnalysisStats with an empty config and analyzer refs.
	stats := ComputeClusterAnalysisStats([]IndexStatsInput{
		{
			Config:                &IndexAnalysisConfig{},
			FieldAnalyzerRefsList: []string{"standard"},
		},
	})
	if stats.BuiltInAnalyzers == nil {
		t.Fatal("expected initialized ClusterAnalysisStats")
	}

	// AnalyzeTokens normalizer & maxTokenCount exceeded via IndexAnalysisConfig.
	if _, err := Analyze(AnalyzeRequest{
		Text:      []string{"a b c d e"},
		Tokenizer: "whitespace",
		Config:    &IndexAnalysisConfig{MaxTokenCount: 2},
	}); err == nil {
		t.Fatal("expected max token count error in Analyze")
	}
	if toks, err := AnalyzeTokens("HELLO", "standard", nil, Options{}); err != nil || len(toks) != 1 || toks[0].PositionLength < 1 {
		t.Fatalf("unexpected AnalyzeTokens result: %+v err=%v", toks, err)
	}
	_, _ = Analyze(AnalyzeRequest{
		Text:     []string{"hello world"},
		Analyzer: "standard",
		Explain:  true,
	})
	if _, err := resolveNamedNormalizer("asciifolding", nil, Options{}); err != nil {
		t.Fatalf("unexpected resolveNamedNormalizer error: %v", err)
	}

	// runCompiledAnalyzerSingleText max token limit.
	ca, err := resolveNamedNormalizer("lowercase", nil, Options{})
	if err != nil {
		t.Fatalf("resolveNamedNormalizer failed: %v", err)
	}
	if _, err := runCompiledAnalyzerSingleText(ca, "hello", 0); err == nil {
		t.Fatal("expected maxTokenCount=0 error in runCompiledAnalyzerSingleText")
	}
}

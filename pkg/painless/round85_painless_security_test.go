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

package painless

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestRound85_BitSetWordScanAndBudget(t *testing.T) {
	t.Parallel()

	// Sparse high indices spanning word boundaries up to maxBitSetBits-1.
	sparse := newPainlessBitSet()
	indices := []int{0, 1, 63, 64, 65, 127, 128, 1000, 1_000_000, maxBitSetBits - 1}
	for _, idx := range indices {
		if err := sparse.setBit(idx, true); err != nil {
			t.Fatalf("setBit(%d) failed: %v", idx, err)
		}
	}

	budget := &evalBudget{}
	card, err := sparse.cardinalityBudgeted(budget)
	if err != nil || card != int64(len(indices)) {
		t.Fatalf("cardinalityBudgeted = (%d, %v), want (%d, nil)", card, err, len(indices))
	}
	if budget.steps == 0 {
		t.Fatal("expected cardinalityBudgeted to charge evalBudget steps")
	}

	if l, err := sparse.lengthBudgeted(budget); err != nil || l != int64(maxBitSetBits) {
		t.Fatalf("lengthBudgeted = (%d, %v), want (%d, nil)", l, err, maxBitSetBits)
	}

	// Verify nextSetBit across all set indices and past the end.
	prev := -1
	for _, want := range indices {
		got, err := sparse.nextSetBitBudgeted(prev+1, budget)
		if err != nil || got != int64(want) {
			t.Fatalf("nextSetBitBudgeted(%d) = (%d, %v), want (%d, nil)", prev+1, got, err, want)
		}
		prev = want
	}
	if got, err := sparse.nextSetBitBudgeted(maxBitSetBits, budget); err != nil || got != -1 {
		t.Fatalf("nextSetBitBudgeted(%d) = (%d, %v), want (-1, nil)", maxBitSetBits, got, err)
	}

	// Verify previousSetBit walking backward across all set indices.
	start := maxBitSetBits + 500
	for i := len(indices) - 1; i >= 0; i-- {
		got, err := sparse.previousSetBitBudgeted(start, budget)
		if err != nil || got != int64(indices[i]) {
			t.Fatalf("previousSetBitBudgeted(%d) = (%d, %v), want (%d, nil)", start, got, err, indices[i])
		}
		start = indices[i] - 1
	}
	if got, err := sparse.previousSetBitBudgeted(-1, budget); err != nil || got != -1 {
		t.Fatalf("previousSetBitBudgeted(-1) = (%d, %v), want (-1, nil)", got, err)
	}

	// Verify nextClearBit and previousClearBit around dense word boundaries.
	dense := newPainlessBitSet()
	dense.words = []uint64{^uint64(0), 0x7} // bits 0..66 set, 67 clear
	if got, err := dense.nextClearBitBudgeted(0, budget); err != nil || got != 67 {
		t.Fatalf("nextClearBitBudgeted(0) = (%d, %v), want (67, nil)", got, err)
	}
	if got, err := dense.nextClearBitBudgeted(64, budget); err != nil || got != 67 {
		t.Fatalf("nextClearBitBudgeted(64) = (%d, %v), want (67, nil)", got, err)
	}
	if got, err := dense.nextClearBitBudgeted(500, budget); err != nil || got != 500 {
		t.Fatalf("nextClearBitBudgeted(500) = (%d, %v), want (500, nil)", got, err)
	}
	if got, err := dense.previousClearBitBudgeted(66, budget); err != nil || got != -1 {
		t.Fatalf("previousClearBitBudgeted(66) = (%d, %v), want (-1, nil)", got, err)
	}
	if got, err := dense.previousClearBitBudgeted(67, budget); err != nil || got != 67 {
		t.Fatalf("previousClearBitBudgeted(67) = (%d, %v), want (67, nil)", got, err)
	}
	if got, err := dense.previousClearBitBudgeted(200, budget); err != nil || got != 200 {
		t.Fatalf("previousClearBitBudgeted(200) = (%d, %v), want (200, nil)", got, err)
	}

	// Verify negative index errors.
	if _, err := sparse.nextSetBitBudgeted(-1, budget); err == nil {
		t.Fatal("expected error for nextSetBitBudgeted(-1)")
	}
	if _, err := sparse.nextClearBitBudgeted(-1, budget); err == nil {
		t.Fatal("expected error for nextClearBitBudgeted(-1)")
	}
	if _, err := sparse.previousSetBitBudgeted(-2, budget); err == nil {
		t.Fatal("expected error for previousSetBitBudgeted(-2)")
	}
	if _, err := sparse.previousClearBitBudgeted(-2, budget); err == nil {
		t.Fatal("expected error for previousClearBitBudgeted(-2)")
	}

	// Verify word-level getRange across unaligned and aligned boundaries.
	r1, err := sparse.getRangeBudgeted(60, 70, budget)
	if err != nil {
		t.Fatalf("getRangeBudgeted(60, 70) failed: %v", err)
	}
	// Original set bits in [60, 70): 63, 64, 65 -> shifted: 3, 4, 5.
	gotR1, err := r1.streamSliceBudgeted(budget)
	if err != nil || fmt.Sprint(gotR1) != "[3 4 5]" {
		t.Fatalf("getRangeBudgeted(60, 70) bits = (%v, %v), want [3 4 5]", gotR1, err)
	}
	r2, err := sparse.getRangeBudgeted(64, 129, budget)
	if err != nil {
		t.Fatalf("getRangeBudgeted(64, 129) failed: %v", err)
	}
	// Original set bits in [64, 129): 64, 65, 127, 128 -> shifted: 0, 1, 63, 64.
	gotR2, err := r2.streamSliceBudgeted(budget)
	if err != nil || fmt.Sprint(gotR2) != "[0 1 63 64]" {
		t.Fatalf("getRangeBudgeted(64, 129) bits = (%v, %v), want [0 1 63 64]", gotR2, err)
	}

	// Mid-scan budget exhaustion on sparse BitSet (~16K words -> ~256 step charges).
	nearEmpty := &evalBudget{steps: MaxPainlessSteps - 5}
	if _, err := sparse.cardinalityBudgeted(nearEmpty); err == nil {
		t.Fatal("expected cardinalityBudgeted to fail on mid-scan budget exhaustion")
	}
	nearEmpty = &evalBudget{steps: MaxPainlessSteps - 5}
	if _, err := sparse.nextSetBitBudgeted(1001, nearEmpty); err == nil {
		t.Fatal("expected nextSetBitBudgeted to fail on mid-scan budget exhaustion")
	}
	nearEmpty = &evalBudget{steps: MaxPainlessSteps - 5}
	if _, err := sparse.previousSetBitBudgeted(999_999, nearEmpty); err == nil {
		t.Fatal("expected previousSetBitBudgeted to fail on mid-scan budget exhaustion")
	}

	// Exhausted budget must immediately reject every budgeted BitSet operation.
	other := newPainlessBitSet()
	_ = other.setBit(10, true)
	exhausted := func() *evalBudget { return &evalBudget{steps: MaxPainlessSteps} }
	if _, err := sparse.getRangeBudgeted(0, 100, exhausted()); err == nil {
		t.Fatal("expected getRangeBudgeted error on exhausted budget")
	}
	if _, err := sparse.nextSetBitBudgeted(0, exhausted()); err == nil {
		t.Fatal("expected nextSetBitBudgeted error on exhausted budget")
	}
	if _, err := sparse.nextClearBitBudgeted(0, exhausted()); err == nil {
		t.Fatal("expected nextClearBitBudgeted error on exhausted budget")
	}
	if _, err := sparse.previousSetBitBudgeted(10, exhausted()); err == nil {
		t.Fatal("expected previousSetBitBudgeted error on exhausted budget")
	}
	if _, err := sparse.previousClearBitBudgeted(10, exhausted()); err == nil {
		t.Fatal("expected previousClearBitBudgeted error on exhausted budget")
	}
	if _, err := sparse.cardinalityBudgeted(exhausted()); err == nil {
		t.Fatal("expected cardinalityBudgeted error on exhausted budget")
	}
	if _, err := sparse.lengthBudgeted(exhausted()); err == nil {
		t.Fatal("expected lengthBudgeted error on exhausted budget")
	}
	if _, err := sparse.intersectsBudgeted(other, exhausted()); err == nil {
		t.Fatal("expected intersectsBudgeted error on exhausted budget")
	}
	if err := other.andBudgeted(sparse, exhausted()); err == nil {
		t.Fatal("expected andBudgeted error on exhausted budget")
	}
	if err := other.orBudgeted(sparse, exhausted()); err == nil {
		t.Fatal("expected orBudgeted error on exhausted budget")
	}
	if err := other.xorBudgeted(sparse, exhausted()); err == nil {
		t.Fatal("expected xorBudgeted error on exhausted budget")
	}
	if err := other.andNotBudgeted(sparse, exhausted()); err == nil {
		t.Fatal("expected andNotBudgeted error on exhausted budget")
	}
	if _, err := other.toByteArrayBudgeted(exhausted()); err == nil {
		t.Fatal("expected toByteArrayBudgeted error on exhausted budget")
	}
	if _, err := other.toLongArrayBudgeted(exhausted()); err == nil {
		t.Fatal("expected toLongArrayBudgeted error on exhausted budget")
	}
	if _, err := other.streamSliceBudgeted(exhausted()); err == nil {
		t.Fatal("expected streamSliceBudgeted error on exhausted budget")
	}
	if _, err := other.toStringBudgeted(exhausted()); err == nil {
		t.Fatal("expected toStringBudgeted error on exhausted budget")
	}

	// Eval end-to-end check on sparse BitSet methods.
	got, err := Eval(nil, `
		BitSet bs = new BitSet();
		bs.set(1000000);
		return [bs.cardinality(), bs.length(), bs.isEmpty(), bs.nextSetBit(0), bs.nextClearBit(1000000), bs.previousSetBit(1000005), bs.previousClearBit(1000000), bs.toString()];
	`, nil)
	if err != nil {
		t.Fatalf("Eval sparse BitSet failed: %v", err)
	}
	if fmt.Sprint(got) != "[1 1000001 false 1000000 1000001 1000000 999999 {1000000}]" {
		t.Fatalf("Eval sparse BitSet = %v", got)
	}
}

func TestRound85_BitSetBoundsAndOOM(t *testing.T) {
	t.Parallel()

	// Exact signed-byte and long-array output for small BitSet.
	small := newPainlessBitSet()
	small.words = []uint64{0x80FF} // bytes: -1, -128
	b := &evalBudget{}
	bytesOut, err := small.toByteArrayBudgeted(b)
	if err != nil || fmt.Sprint(bytesOut) != "[-1 -128]" {
		t.Fatalf("toByteArrayBudgeted = (%v, %v), want [-1 -128]", bytesOut, err)
	}
	longsOut, err := small.toLongArrayBudgeted(b)
	if err != nil || fmt.Sprint(longsOut) != "[33023]" {
		t.Fatalf("toLongArrayBudgeted = (%v, %v), want [33023]", longsOut, err)
	}
	if b.pinnedElements != 3 {
		t.Fatalf("expected pinnedElements=3 (2 bytes + 1 long), got %d", b.pinnedElements)
	}

	// toByteArray exceeding MaxPainlessSliceItems.
	overBytes := newPainlessBitSet()
	if err := overBytes.setBit(MaxPainlessSliceItems*8, true); err != nil {
		t.Fatalf("setBit failed: %v", err)
	}
	if _, err := overBytes.toByteArrayBudgeted(&evalBudget{}); err == nil {
		t.Fatal("expected toByteArrayBudgeted to reject output > MaxPainlessSliceItems")
	}

	// toLongArray exceeding MaxPainlessSliceItems.
	overLongs := newPainlessBitSet()
	if err := overLongs.setBit(MaxPainlessSliceItems*64, true); err != nil {
		t.Fatalf("setBit failed: %v", err)
	}
	if _, err := overLongs.toLongArrayBudgeted(&evalBudget{}); err == nil {
		t.Fatal("expected toLongArrayBudgeted to reject output > MaxPainlessSliceItems")
	}

	// stream() / streamSliceBudgeted exceeding MaxPainlessSliceItems (160 words * 64 = 10,240 set bits).
	overStream := newPainlessBitSet()
	overStream.words = make([]uint64, (MaxPainlessSliceItems/64)+4)
	for i := range overStream.words {
		overStream.words[i] = ^uint64(0)
	}
	if _, err := overStream.streamSliceBudgeted(&evalBudget{}); err == nil {
		t.Fatal("expected streamSliceBudgeted to reject > MaxPainlessSliceItems set bits")
	}
	// Via Eval pipeline (exercises eval_streams_collections.go BitSet.stream()).
	if _, err := Eval(nil, `return params.bs.stream().count();`, map[string]any{"bs": overStream}); err == nil {
		t.Fatal("expected Eval BitSet.stream().count() to reject > MaxPainlessSliceItems set bits")
	}
	if _, err := Eval(nil, `return params.bs.stream();`, map[string]any{"bs": overStream}); err == nil {
		t.Fatal("expected Eval BitSet.stream() to reject > MaxPainlessSliceItems set bits")
	}

	// MaxPinnedElements enforcement on streamSliceBudgeted, toByteArrayBudgeted, toLongArrayBudgeted.
	pinnedFull := &evalBudget{pinnedElements: MaxPinnedElements - 1}
	if _, err := small.streamSliceBudgeted(pinnedFull); err == nil {
		t.Fatal("expected streamSliceBudgeted to reject when pinnedElements exceeds MaxPinnedElements")
	}
	pinnedFull = &evalBudget{pinnedElements: MaxPinnedElements - 1}
	if _, err := small.toByteArrayBudgeted(pinnedFull); err == nil {
		t.Fatal("expected toByteArrayBudgeted to reject when pinnedElements exceeds MaxPinnedElements")
	}
	pinnedFull = &evalBudget{pinnedElements: MaxPinnedElements}
	if _, err := small.toLongArrayBudgeted(pinnedFull); err == nil {
		t.Fatal("expected toLongArrayBudgeted to reject when pinnedElements exceeds MaxPinnedElements")
	}

	// toString exceeding MaxPainlessStringBytes (2500 words * 64 = 160,000 set bits -> >1.2 MB).
	overStr := newPainlessBitSet()
	overStr.words = make([]uint64, 2500)
	for i := range overStr.words {
		overStr.words[i] = ^uint64(0)
	}
	if _, err := overStr.toStringBudgeted(&evalBudget{}); err == nil {
		t.Fatal("expected toStringBudgeted to reject output > MaxPainlessStringBytes")
	}
	if _, err := Eval(nil, `return params.bs.toString();`, map[string]any{"bs": overStr}); err == nil {
		t.Fatal("expected Eval BitSet.toString() to reject output > MaxPainlessStringBytes")
	}
	// fmt.Stringer fallback must remain bounded within MaxPainlessStringBytes.
	s := overStr.String()
	if len(s) > MaxPainlessStringBytes || !strings.HasSuffix(s, "}") {
		t.Fatalf("BitSet.String() exceeded bound or malformed: len=%d max=%d", len(s), MaxPainlessStringBytes)
	}
}

func TestRound85_MatcherReplacementIterative(t *testing.T) {
	t.Parallel()

	// Zero-width and anchored patterns must match Go regexp.ReplaceAllString semantics.
	cases := []struct {
		name string
		pat  string
		in   string
		repl string
	}{
		{"empty_pat_ascii", "", "abc", "X"},
		{"empty_pat_utf8", "", "日本語", "X"},
		{"empty_pat_empty_in", "", "", "X"},
		{"star_zero_width", "a*", "abc", "X"},
		{"star_multi_match", "a*", "aaabaa", "X"},
		{"start_anchor", "^", "abc", "X"},
		{"start_or_end", "^|$", "abc", "|"},
		{"start_anchor_multiline", "(?m)^", "a\nb\n", "X"},
		{"word_boundary", `\b`, "foo bar", "|"},
		{"non_word_boundary", `\B`, "foo", "."},
		{"end_anchor", "$", "abc", "X"},
		{"end_anchor_multiline", "(?m)$", "a\nb\n", "X"},
		{"start_of_text", `\A`, "abc", "X"},
		{"end_of_text", `\z`, "abc", "X"},
		{"no_match", "z+", "abc", "X"},
	}
	for _, tc := range cases {
		re := regexp.MustCompile(tc.pat)
		want := re.ReplaceAllString(tc.in, tc.repl)
		budget := &evalBudget{}
		got, err := applyJavaMatcherReplacementBudgeted(re, tc.in, tc.repl, false, budget)
		if err != nil {
			t.Fatalf("%s: unexpected err: %v", tc.name, err)
		}
		if got != want {
			t.Fatalf("%s: got %q, want %q", tc.name, got, want)
		}
		if budget.steps == 0 {
			t.Fatalf("%s: expected budget steps to be charged", tc.name)
		}
	}

	// Capture groups and escaped literals.
	reCap := regexp.MustCompile(`(\w+)=(\d+)`)
	gotCap, err := applyJavaMatcherReplacementBudgeted(reCap, "a=1, b=22", "$2:$1(\\$)", false, &evalBudget{})
	if err != nil || gotCap != "1:a($), 22:b($)" {
		t.Fatalf("capture group replacement = (%q, %v), want (%q, nil)", gotCap, err, "1:a($), 22:b($)")
	}

	// Output cap exceeded incrementally via literal growth and via backreference expansion.
	reA := regexp.MustCompile("a")
	bigRepl := strings.Repeat("x", MaxPainlessStringBytes/10+1)
	if _, err := applyJavaMatcherReplacementBudgeted(reA, strings.Repeat("a", 12), bigRepl, false, &evalBudget{}); err == nil {
		t.Fatal("expected replaceAll to reject output exceeding MaxPainlessStringBytes")
	}
	reAll := regexp.MustCompile(`([a]+)`)
	bigSrc := strings.Repeat("a", 1000)
	bigRef := strings.Repeat("$1", (MaxPainlessStringBytes/1000)+5)
	if _, err := applyJavaMatcherReplacementBudgeted(reAll, bigSrc, bigRef, false, &evalBudget{}); err == nil {
		t.Fatal("expected replaceAll backreference expansion to reject output exceeding MaxPainlessStringBytes")
	}

	// Budget exhaustion (immediate and mid-loop).
	if _, err := applyJavaMatcherReplacementBudgeted(reA, "aaa", "b", false, &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatal("expected replaceAll error on exhausted budget")
	}
	if _, err := applyJavaMatcherReplacementBudgeted(reA, "aaa", "b", true, &evalBudget{steps: MaxPainlessSteps}); err == nil {
		t.Fatal("expected replaceFirst error on exhausted budget")
	}
	if _, err := applyJavaMatcherReplacementBudgeted(reA, strings.Repeat("a", 20), "b", false, &evalBudget{steps: MaxPainlessSteps - 3}); err == nil {
		t.Fatal("expected replaceAll error on mid-loop budget exhaustion")
	}

	// High capture-group count must be capped by slot budget rather than allocating unbounded index arrays.
	reManyGroups := regexp.MustCompile(strings.Repeat("(a)", 200)) // 2*(200+1) = 402 slots/match -> max 652 matches
	if _, err := findBoundedSubmatchIndicesR85(reManyGroups, strings.Repeat(strings.Repeat("a", 200), 700), false, nil); err == nil {
		t.Fatal("expected findBoundedSubmatchIndicesR85 to reject match count exceeding slot budget")
	}

	// Lambda Matcher.replaceAll with zero-width match, mixed anchor (^|$), region, and output cap.
	gotStartEnd, err := Eval(nil, `
		def m = Pattern.compile("^|$").matcher("abc");
		return m.replaceAll(mr -> "|");
	`, nil)
	if err != nil || gotStartEnd != "|abc|" {
		t.Fatalf("lambda Matcher.replaceAll('^|$') = (%v, %v), want |abc|", gotStartEnd, err)
	}
	gotLambda, err := Eval(nil, `
		def m = Pattern.compile("a*").matcher("abc");
		return m.replaceAll(mr -> "X");
	`, nil)
	if err != nil || gotLambda != "XbXcX" {
		t.Fatalf("lambda Matcher.replaceAll('a*') = (%v, %v), want XbXcX", gotLambda, err)
	}
	gotAnchor, err := Eval(nil, `
		def m = Pattern.compile("^").matcher("abc");
		return m.replaceAll(mr -> "X");
	`, nil)
	if err != nil || gotAnchor != "Xabc" {
		t.Fatalf("lambda Matcher.replaceAll('^') = (%v, %v), want Xabc", gotAnchor, err)
	}
	gotRegion, err := Eval(nil, `
		def m = Pattern.compile("a").matcher("aaaaa");
		m.region(1, 4);
		return m.replaceAll(mr -> "Z");
	`, nil)
	if err != nil || gotRegion != "aZZZa" {
		t.Fatalf("lambda Matcher.replaceAll region = (%v, %v), want aZZZa", gotRegion, err)
	}
	if _, err := Eval(nil, `
		def m = Pattern.compile("a").matcher(params.s);
		return m.replaceAll(mr -> params.r);
	`, map[string]any{"s": strings.Repeat("a", 12), "r": bigRepl}); err == nil {
		t.Fatal("expected lambda Matcher.replaceAll to reject output exceeding MaxPainlessStringBytes")
	}
	if _, err := Eval(nil, `
		def m = Pattern.compile("a").matcher(params.s);
		return m.replaceAll(params.r);
	`, map[string]any{"s": strings.Repeat("a", 12), "r": bigRepl}); err == nil {
		t.Fatal("expected Matcher.replaceAll to reject output exceeding MaxPainlessStringBytes")
	}
	if _, err := Eval(nil, `return params.s.replaceAll("a", params.r);`,
		map[string]any{"s": strings.Repeat("a", 12), "r": bigRepl}); err == nil {
		t.Fatal("expected String.replaceAll to reject output exceeding MaxPainlessStringBytes")
	}
}

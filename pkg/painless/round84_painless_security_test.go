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
	"math"
	"strings"
	"testing"
)

func TestRound84_ProcessorsGsubBounds(t *testing.T) {
	t.Parallel()

	// Normal 3-arg and 4-arg (mutating) calls with backreferences.
	params := map[string]any{}
	got, err := evalProcessorsStaticRound60("gsub", []string{"'a-b'", "'([a-z])-([a-z])'", "'$2:$1'"}, []any{"a-b", "([a-z])-([a-z])", "$2:$1"}, nil, params)
	if err != nil || got != "b:a" {
		t.Fatalf("gsub 3-arg got (%v, %v), want (b:a, nil)", got, err)
	}
	budget := getOrInitEvalBudget(params)
	if budget.pinnedElements == 0 {
		t.Fatal("expected gsub to charge string allocation against eval budget")
	}

	doc := map[string]any{"msg": "hello world"}
	gotMut, err := evalProcessorsStaticRound60("gsub", []string{"ctx", "'msg'", "'world'", "'painless'"}, []any{doc, "msg", "world", "painless"}, doc, map[string]any{})
	if err != nil || gotMut != "hello painless" || doc["msg"] != "hello painless" {
		t.Fatalf("gsub 4-arg got (%v, %v, doc=%v)", gotMut, err, doc["msg"])
	}

	// Oversized literal replacement growth exceeding MaxPainlessStringBytes.
	bigRepl := strings.Repeat("x", MaxPainlessStringBytes/2+1)
	if _, err := evalProcessorsStaticRound60("gsub", []string{"'aa'", "'a'", "params.r"}, []any{"aa", "a", bigRepl}, nil, map[string]any{}); err == nil {
		t.Fatal("expected error when gsub replacement output exceeds MaxPainlessStringBytes")
	}

	// Oversized backreference expansion ($1 repeated) exceeding MaxPainlessStringBytes.
	src := strings.Repeat("a", 1000)
	backrefRepl := strings.Repeat("$1", (MaxPainlessStringBytes/1000)+5)
	if _, err := evalProcessorsStaticRound60("gsub", []string{"params.s", "'(.*)'", "params.r"}, []any{src, "(.*)", backrefRepl}, nil, map[string]any{}); err == nil {
		t.Fatal("expected error when gsub backreference expansion exceeds MaxPainlessStringBytes")
	}

	// Named capture group backreference expansion.
	namedParams := map[string]any{}
	gotNamed, err := evalProcessorsStaticRound60("gsub", []string{"'ab'", "'(?P<ch>a)'", "'${ch}${ch}'"}, []any{"ab", "(?P<ch>a)", "${ch}${ch}"}, nil, namedParams)
	if err != nil || gotNamed != "aab" {
		t.Fatalf("gsub named capture got (%v, %v), want (aab, nil)", gotNamed, err)
	}

	// Oversized unchanged input (no match) exceeds MaxPainlessStringBytes.
	bigSrc := strings.Repeat("z", MaxPainlessStringBytes+1)
	if _, err := evalProcessorsStaticRound60("gsub", []string{"params.s", "'q'", "'r'"}, []any{bigSrc, "q", "r"}, nil, map[string]any{}); err == nil {
		t.Fatal("expected error when gsub no-match output exceeds MaxPainlessStringBytes")
	}

	// Exhausted budget rejects allocation charge.
	exhaustedParams := map[string]any{}
	exhausted := getOrInitEvalBudget(exhaustedParams)
	exhausted.pinnedElements = MaxPinnedElements
	if _, err := evalProcessorsStaticRound60("gsub", []string{"'a'", "'a'", "'b'"}, []any{"a", "a", "b"}, nil, exhaustedParams); err == nil {
		t.Fatal("expected error when gsub runs with exhausted eval budget")
	}
}

func TestRound84_ProcessorsJoinBounds(t *testing.T) {
	t.Parallel()

	// Normal valid joins (3-arg mutating, 2-arg value, empty slice, scalar).
	doc := map[string]any{"items": []any{"one", "two", "three"}}
	got, err := evalProcessorsStaticRound60("join", []string{"ctx", "'items'", "','"}, []any{doc, "items", ","}, doc, map[string]any{})
	if err != nil || got != "one,two,three" || doc["items"] != "one,two,three" {
		t.Fatalf("join 3-arg got (%v, %v, doc=%v)", got, err, doc["items"])
	}
	if empty, err := joinProcessorSliceBudgetedR88([]any{}, ",", nil); err != nil || empty != "" {
		t.Fatalf("join empty got (%q, %v)", empty, err)
	}
	if scalar, err := joinProcessorSliceBudgetedR88("solo", ",", nil); err != nil || scalar != "solo" {
		t.Fatalf("join scalar got (%q, %v)", scalar, err)
	}

	// Oversized joined output via element length.
	half := strings.Repeat("a", MaxPainlessStringBytes/2+1)
	if _, err := evalProcessorsStaticRound60("join", []string{"params.l", "','"}, []any{[]any{half, half}, ","}, nil, map[string]any{}); err == nil {
		t.Fatal("expected error when joined element lengths exceed MaxPainlessStringBytes")
	}

	// Oversized joined output via separator * (len-1) pre-check.
	emptyItems := make([]any, 1024)
	for i := range emptyItems {
		emptyItems[i] = ""
	}
	bigSep := strings.Repeat("-", (MaxPainlessStringBytes/1023)+2)
	if _, err := joinProcessorSliceBudgetedR88(emptyItems, bigSep, nil); err == nil {
		t.Fatal("expected error when separator expansion exceeds MaxPainlessStringBytes")
	}

	// Oversized scalar input.
	if _, err := joinProcessorSliceBudgetedR88(strings.Repeat("b", MaxPainlessStringBytes+1), ",", nil); err == nil {
		t.Fatal("expected error when scalar join value exceeds MaxPainlessStringBytes")
	}
}

func TestRound84_ProcessorsSplitBounds(t *testing.T) {
	t.Parallel()

	// Normal valid split with budget charging.
	params := map[string]any{}
	got, err := evalProcessorsStaticRound60("split", []string{"'a,b,c'", "','"}, []any{"a,b,c", ","}, nil, params)
	if err != nil {
		t.Fatalf("split valid failed: %v", err)
	}
	parts, ok := got.([]any)
	if !ok || len(parts) != 3 || parts[0] != "a" || parts[2] != "c" {
		t.Fatalf("split valid got %#v", got)
	}
	if getOrInitEvalBudget(params).pinnedElements < 3 {
		t.Fatalf("expected split to charge at least 3 elements, got %d", getOrInitEvalBudget(params).pinnedElements)
	}

	// Oversized split exceeding MaxPainlessSliceItems.
	overInput := strings.Repeat("a,", MaxPainlessSliceItems+5) + "a"
	if _, err := splitProcessorRegexBoundedR84(overInput, ",", nil); err == nil {
		t.Fatal("expected error when splitProcessorRegexBoundedR84 exceeds MaxPainlessSliceItems")
	}
	if _, err := evalProcessorsStaticRound60("split", []string{"params.s", "','"}, []any{overInput, ","}, nil, map[string]any{}); err == nil {
		t.Fatal("expected error when Processors.split exceeds MaxPainlessSliceItems")
	}

	// Exhausted budget rejects split allocation.
	exhaustedParams := map[string]any{}
	getOrInitEvalBudget(exhaustedParams).pinnedElements = MaxPinnedElements - 1
	if _, err := evalProcessorsStaticRound60("split", []string{"'a,b'", "','"}, []any{"a,b", ","}, nil, exhaustedParams); err == nil {
		t.Fatal("expected error when Processors.split exceeds eval budget")
	}
}

func TestRound84_HexFormatFormatHexBounds(t *testing.T) {
	t.Parallel()

	// Normal valid formatting (lower, upper, prefix/suffix/delimiter, range, empty).
	val, err := Eval(nil, `return HexFormat.ofDelimiter(":").withPrefix("0x").withSuffix("h").withUpperCase().formatHex(new byte[]{1, 10, 255}, 1, 3);`, nil)
	if err != nil || val != "0x0Ah:0xFFh" {
		t.Fatalf("formatHex valid got (%v, %v), want (0x0Ah:0xFFh, nil)", val, err)
	}
	emptyVal, err := Eval(nil, `return HexFormat.of().formatHex(new byte[]{});`, nil)
	if err != nil || emptyVal != "" {
		t.Fatalf("formatHex empty got (%v, %v)", emptyVal, err)
	}

	// Oversized raw byte slice (> MaxPainlessStringBytes/2 bytes -> > MaxPainlessStringBytes hex chars).
	bigBytes := make([]byte, MaxPainlessStringBytes/2+1)
	if _, err := Eval(nil, `return HexFormat.of().formatHex(params.b);`, map[string]any{"b": bigBytes}); err == nil {
		t.Fatal("expected error when formatHex output exceeds MaxPainlessStringBytes")
	}

	// Oversized prefix/suffix/delimiter expansion on a small byte slice.
	bigAffix := strings.Repeat("p", MaxPainlessStringBytes/2)
	if _, err := Eval(nil, `return HexFormat.of().withPrefix(params.p).formatHex(new byte[]{1, 2, 3});`, map[string]any{"p": bigAffix}); err == nil {
		t.Fatal("expected error when formatHex prefix expansion exceeds MaxPainlessStringBytes")
	}
	bigDelim := strings.Repeat(":", MaxPainlessStringBytes)
	if _, err := Eval(nil, `return HexFormat.ofDelimiter(params.d).formatHex(new byte[]{1, 2});`, map[string]any{"d": bigDelim}); err == nil {
		t.Fatal("expected error when formatHex delimiter expansion exceeds MaxPainlessStringBytes")
	}

	// Valid sub-range of an oversized byte slice succeeds when formatted range fits.
	subVal, err := Eval(nil, `return HexFormat.of().formatHex(params.b, 0, 2);`, map[string]any{"b": bigBytes})
	if err != nil || subVal != "0000" {
		t.Fatalf("formatHex bounded sub-range got (%v, %v), want (0000, nil)", subVal, err)
	}

	// Huge int64 toIdx triggers IndexOutOfBoundsException without int truncation.
	if _, err := Eval(nil, `return HexFormat.of().formatHex(new byte[]{1, 2}, 0, params.n);`, map[string]any{"n": int64(math.MaxInt64)}); err == nil {
		t.Fatal("expected IndexOutOfBoundsException for huge toIdx")
	}
}

func TestRound84_StringRepeatBounds(t *testing.T) {
	t.Parallel()

	// Normal valid repeat.
	got, err := evalStringRepeatBudgetedR88("ab", int64(3), nil)
	if err != nil || got != "ababab" {
		t.Fatalf("evalStringRepeatBudgetedR88 valid got (%v, %v), want (ababab, nil)", got, err)
	}

	// Huge repeat count clamped strictly within MaxPainlessStringBytes.
	clamped, err := evalStringRepeatBudgetedR88("x", int64(math.MaxInt64), nil)
	if err != nil {
		t.Fatalf("evalStringRepeatBudgetedR88 huge failed: %v", err)
	}
	if cs, ok := clamped.(string); !ok || len(cs) == 0 || len(cs) > MaxPainlessStringBytes {
		t.Fatalf("evalStringRepeatBudgetedR88 huge len=%d exceeds MaxPainlessStringBytes=%d", len(cs), MaxPainlessStringBytes)
	}

	// Base string larger than MaxPainlessStringBytes clamps repeat count to 0.
	oversizedBase := strings.Repeat("q", MaxPainlessStringBytes+10)
	zeroRes, err := evalStringRepeatBudgetedR88(oversizedBase, int64(2), nil)
	if err != nil {
		t.Fatalf("evalStringRepeatBudgetedR88 oversized base failed: %v", err)
	}
	if zs, ok := zeroRes.(string); !ok || len(zs) != 0 {
		t.Fatalf("expected empty clamped string for oversized base, got len=%d", len(zs))
	}
}

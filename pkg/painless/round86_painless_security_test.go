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
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"testing"
)

func buildBillionLaughsDAGRound86(levels int) map[string]any {
	cur := map[string]any{"leaf": "x"}
	for i := 0; i < levels; i++ {
		cur = map[string]any{"a": cur, "b": cur}
	}
	return cur
}

func TestRound86_BillionLaughsDAGAndJsonDump(t *testing.T) {
	t.Parallel()

	// Exponential shared DAG (2^20 leaf visits) must hit walk node limit instead of hanging/OOMing.
	dag := buildBillionLaughsDAGRound86(20)
	if err := ValidateAcyclicValue(dag); err == nil {
		t.Fatal("expected ValidateAcyclicValue to reject billion-laughs DAG")
	} else if errors.Is(err, ErrSelfReferencingIterable) {
		t.Fatalf("expected walk-budget limit error, got cycle error: %v", err)
	}
	if _, err := CloneValueCycleSafe(dag); err == nil {
		t.Fatal("expected CloneValueCycleSafe to reject billion-laughs DAG")
	} else if errors.Is(err, ErrSelfReferencingIterable) {
		t.Fatalf("expected walk-budget limit error, got cycle error: %v", err)
	}

	// Small shared non-cyclic DAG remains valid.
	shared := map[string]any{"k": "v"}
	smallDAG := map[string]any{"a": shared, "b": shared}
	if err := ValidateAcyclicValue(smallDAG); err != nil {
		t.Fatalf("unexpected error on small shared DAG: %v", err)
	}
	if _, err := CloneValueCycleSafe(smallDAG); err != nil {
		t.Fatalf("unexpected clone error on small shared DAG: %v", err)
	}

	// True cycle still reports ErrSelfReferencingIterable.
	cyc := map[string]any{}
	cyc["self"] = cyc
	if err := ValidateAcyclicValue(cyc); !errors.Is(err, ErrSelfReferencingIterable) {
		t.Fatalf("expected ErrSelfReferencingIterable, got %v", err)
	}
	if _, err := CloneValueCycleSafe(cyc); !errors.Is(err, ErrSelfReferencingIterable) {
		t.Fatalf("expected ErrSelfReferencingIterable, got %v", err)
	}

	// Json.dump rejects oversized escaped output (> MaxPainlessStringBytes) before returning string.
	bigQuoted := strings.Repeat(`"`, MaxPainlessStringBytes/2+10)
	params := map[string]any{"s": bigQuoted}
	if _, handled, err := evalStaticCallPainless(nil, "Json.dump(params.s)", params, 0); !handled || err == nil {
		t.Fatalf("expected Json.dump to reject oversized escaped output, got handled=%v err=%v", handled, err)
	}

	// Json.dump repeated escaping loop charges budget and terminates with error.
	escParams := map[string]any{"s": strings.Repeat(`\`, 200)}
	if _, err := Eval(map[string]any{}, `def s = params.s; for (int i = 0; i < 20; i++) { s = Json.dump(s); } return s;`, escParams); err == nil {
		t.Fatal("expected repeated Json.dump escaping loop to fail with budget or length limit error")
	}

	// Normal Json.dump charges eval budget.
	normParams := map[string]any{"v": map[string]any{"a": "hello"}}
	res, handled, err := evalStaticCallPainless(nil, "Json.dump(params.v)", normParams, 0)
	if !handled || err != nil || res != `{"a":"hello"}` {
		t.Fatalf("unexpected Json.dump result: (%v, %v, %v)", res, handled, err)
	}
	if getOrInitEvalBudget(normParams).pinnedElements == 0 {
		t.Fatal("expected Json.dump to charge eval budget")
	}
}

func TestRound86_StringAmplificationEncodingAndQuote(t *testing.T) {
	t.Parallel()

	// Encoding.encodeHex / Hex.encodeHexString oversized input rejected before allocation.
	halfPlus := strings.Repeat("a", MaxPainlessStringBytes/2+1)
	for _, expr := range []string{"Encoding.encodeHex(params.s)", "Hex.encodeHexString(params.s)"} {
		if _, handled, err := evalStaticCallPainless(nil, expr, map[string]any{"s": halfPlus}, 0); !handled || err == nil {
			t.Fatalf("expected %s to reject oversized output, got handled=%v err=%v", expr, handled, err)
		}
	}

	// Encoding.encodeHex loop cannot amplify exponentially without hitting budget/length limit.
	if _, err := Eval(map[string]any{}, `def s = 'a'; for (int i = 0; i < 25; i++) { s = Encoding.encodeHex(s); } return s;`, map[string]any{}); err == nil {
		t.Fatal("expected Encoding.encodeHex loop to fail on length or budget limit")
	}

	// Normal Encoding.encodeHex / decodeHex charge budget.
	hexParams := map[string]any{"s": "hello world"}
	encHex, handled, err := evalStaticCallPainless(nil, "Encoding.encodeHex(params.s)", hexParams, 0)
	if !handled || err != nil || encHex != hex.EncodeToString([]byte("hello world")) {
		t.Fatalf("Encoding.encodeHex got (%v, %v, %v)", encHex, handled, err)
	}
	if getOrInitEvalBudget(hexParams).pinnedElements == 0 {
		t.Fatal("expected Encoding.encodeHex to charge eval budget")
	}
	decHexParams := map[string]any{"s": encHex}
	decHex, handled, err := evalStaticCallPainless(nil, "Encoding.decodeHex(params.s)", decHexParams, 0)
	if !handled || err != nil || decHex != "hello world" {
		t.Fatalf("Encoding.decodeHex got (%v, %v, %v)", decHex, handled, err)
	}
	if getOrInitEvalBudget(decHexParams).pinnedElements == 0 {
		t.Fatal("expected Encoding.decodeHex to charge eval budget")
	}

	// Encoding.decodeHex / decodeBase64 reject oversized inputs.
	tooBig := strings.Repeat("a", MaxPainlessStringBytes*2+2)
	for _, expr := range []string{"Encoding.decodeHex(params.s)", "Encoding.decodeBase64(params.s)"} {
		if _, handled, err := evalStaticCallPainless(nil, expr, map[string]any{"s": tooBig}, 0); !handled || err == nil {
			t.Fatalf("expected %s to reject oversized input, got handled=%v err=%v", expr, handled, err)
		}
	}

	// Encoding.encodeBase64 rejects oversized output and charges budget on normal input.
	bigB64Src := strings.Repeat("a", (MaxPainlessStringBytes*3)/4+4)
	if _, handled, err := evalStaticCallPainless(nil, "Encoding.encodeBase64(params.s)", map[string]any{"s": bigB64Src}, 0); !handled || err == nil {
		t.Fatalf("expected Encoding.encodeBase64 to reject oversized output, got handled=%v err=%v", handled, err)
	}
	b64Params := map[string]any{"s": "hello world"}
	encB64, handled, err := evalStaticCallPainless(nil, "Encoding.encodeBase64(params.s)", b64Params, 0)
	if !handled || err != nil || encB64 != base64.StdEncoding.EncodeToString([]byte("hello world")) {
		t.Fatalf("Encoding.encodeBase64 got (%v, %v, %v)", encB64, handled, err)
	}
	if getOrInitEvalBudget(b64Params).pinnedElements == 0 {
		t.Fatal("expected Encoding.encodeBase64 to charge eval budget")
	}
	decB64Params := map[string]any{"s": encB64}
	decB64, handled, err := evalStaticCallPainless(nil, "Encoding.decodeBase64(params.s)", decB64Params, 0)
	if !handled || err != nil || decB64 != "hello world" {
		t.Fatalf("Encoding.decodeBase64 got (%v, %v, %v)", decB64, handled, err)
	}
	if getOrInitEvalBudget(decB64Params).pinnedElements == 0 {
		t.Fatal("expected Encoding.decodeBase64 to charge eval budget")
	}

	// Base64.getEncoder().encodeToString / getDecoder().decode enforce limits and charge budget.
	if _, err := evalRHSExprDepth(nil, "Base64.getEncoder().encodeToString(params.s)", map[string]any{"s": bigB64Src}, 0); err == nil {
		t.Fatal("expected Base64.getEncoder().encodeToString to reject oversized output")
	}
	if _, err := evalRHSExprDepth(nil, "Base64.getDecoder().decode(params.s)", map[string]any{"s": tooBig}, 0); err == nil {
		t.Fatal("expected Base64.getDecoder().decode to reject oversized input")
	}
	if _, err := evalRHSExprDepth(nil, "Base64.getUrlDecoder().decode(params.s)", map[string]any{"s": tooBig}, 0); err == nil {
		t.Fatal("expected Base64.getUrlDecoder().decode to reject oversized input")
	}
	if _, err := evalRHSExprDepth(nil, "Base64.getMimeDecoder().decode(params.s)", map[string]any{"s": tooBig}, 0); err == nil {
		t.Fatal("expected Base64.getMimeDecoder().decode to reject oversized input")
	}
	jB64Params := map[string]any{"s": "azra-test"}
	jEnc, err := evalRHSExprDepth(nil, "Base64.getEncoder().encodeToString(params.s)", jB64Params, 0)
	if err != nil || jEnc != base64.StdEncoding.EncodeToString([]byte("azra-test")) {
		t.Fatalf("Base64.getEncoder().encodeToString got (%v, %v)", jEnc, err)
	}
	if getOrInitEvalBudget(jB64Params).pinnedElements == 0 {
		t.Fatal("expected Base64.getEncoder().encodeToString to charge eval budget")
	}
	jDecParams := map[string]any{"s": jEnc}
	jDec, err := evalRHSExprDepth(nil, "Base64.getDecoder().decode(params.s)", jDecParams, 0)
	if err != nil || jDec != "azra-test" {
		t.Fatalf("Base64.getDecoder().decode got (%v, %v)", jDec, err)
	}
	if getOrInitEvalBudget(jDecParams).pinnedElements == 0 {
		t.Fatal("expected Base64.getDecoder().decode to charge eval budget")
	}

	// Matcher.quoteReplacement / Pattern.quote reject oversized escaping and loops.
	bigSlash := strings.Repeat(`\`, MaxPainlessStringBytes/2+1)
	if _, handled, err := evalStaticCallPainless(nil, "Matcher.quoteReplacement(params.s)", map[string]any{"s": bigSlash}, 0); !handled || err == nil {
		t.Fatalf("expected Matcher.quoteReplacement to reject oversized escaped output, got handled=%v err=%v", handled, err)
	}
	bigMeta := strings.Repeat(".", MaxPainlessStringBytes/2+1)
	if _, handled, err := evalStaticCallPainless(nil, "Pattern.quote(params.s)", map[string]any{"s": bigMeta}, 0); !handled || err == nil {
		t.Fatalf("expected Pattern.quote to reject oversized escaped output, got handled=%v err=%v", handled, err)
	}
	if _, err := Eval(map[string]any{}, `def s = '$'; for (int i = 0; i < 25; i++) { s = Matcher.quoteReplacement(s); } return s;`, map[string]any{}); err == nil {
		t.Fatal("expected Matcher.quoteReplacement loop to fail on length or budget limit")
	}
	if _, err := Eval(map[string]any{}, `def s = '.'; for (int i = 0; i < 25; i++) { s = Pattern.quote(s); } return s;`, map[string]any{}); err == nil {
		t.Fatal("expected Pattern.quote loop to fail on length or budget limit")
	}
	qrParams := map[string]any{"s": `$1\2`}
	qr, handled, err := evalStaticCallPainless(nil, "Matcher.quoteReplacement(params.s)", qrParams, 0)
	if !handled || err != nil || qr != `\$1\\2` {
		t.Fatalf("Matcher.quoteReplacement got (%v, %v, %v)", qr, handled, err)
	}
	if getOrInitEvalBudget(qrParams).pinnedElements == 0 {
		t.Fatal("expected Matcher.quoteReplacement to charge eval budget")
	}
	pqParams := map[string]any{"s": "a.b+c"}
	pq, handled, err := evalStaticCallPainless(nil, "Pattern.quote(params.s)", pqParams, 0)
	if !handled || err != nil || pq != regexp.QuoteMeta("a.b+c") {
		t.Fatalf("Pattern.quote got (%v, %v, %v)", pq, handled, err)
	}
	if getOrInitEvalBudget(pqParams).pinnedElements == 0 {
		t.Fatal("expected Pattern.quote to charge eval budget")
	}
}

func TestRound86_MatcherResultsAndGsubCaptureGroupBlowup(t *testing.T) {
	t.Parallel()

	// Many capture groups x many matches exceeds maxRegexReplacementSlotsR85.
	pat := "a" + strings.Repeat("()", 250) // 250 subexps -> 502 slots/match -> max 522 matches
	re, err := regexp.Compile(pat)
	if err != nil {
		t.Fatalf("compile pattern: %v", err)
	}
	input := strings.Repeat("a", 600)

	// Matcher.results() rejects capture-group slot blowup.
	pm := &painlessMatcher{re: re, pat: &painlessPattern{raw: pat, re: re}, input: input}
	params := map[string]any{}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".results()", "m", pm, nil, params, 0); !handled || err == nil {
		t.Fatalf("expected Matcher.results() to reject capture-group blowup, got handled=%v err=%v", handled, err)
	}

	// Normal Matcher.results() succeeds and charges slice & step budget.
	normRe := regexp.MustCompile(`(\d+)`)
	normPM := &painlessMatcher{re: normRe, pat: &painlessPattern{raw: `(\d+)`, re: normRe}, input: "a1b22c333"}
	normParams := map[string]any{}
	got, handled, err := evalRound54ZeroArgMethodPainless(".results()", "m", normPM, nil, normParams, 0)
	if !handled || err != nil {
		t.Fatalf("normal Matcher.results() failed: handled=%v err=%v", handled, err)
	}
	slice, ok := got.([]any)
	if !ok || len(slice) != 3 {
		t.Fatalf("expected 3 match results, got %T len=%d", got, len(slice))
	}
	budget := getOrInitEvalBudget(normParams)
	if budget.pinnedElements < 3 || budget.steps < 3 {
		t.Fatalf("expected Matcher.results() to charge budget (pinned=%d steps=%d)", budget.pinnedElements, budget.steps)
	}

	// Processors.gsub (replaceAllStringBoundedR84) rejects capture-group blowup.
	gsubBudget := &evalBudget{}
	if _, err := replaceAllStringBoundedR84(re, input, "x", gsubBudget); err == nil {
		t.Fatal("expected replaceAllStringBoundedR84 to reject capture-group blowup")
	}

	// replaceAllStringBoundedR84 charges step budget per match.
	stepBudget := &evalBudget{steps: MaxPainlessSteps - 2}
	if _, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "aaaa", "b", stepBudget); err == nil {
		t.Fatal("expected replaceAllStringBoundedR84 to fail when step budget exhausted")
	}

	// nil budget guard does not panic.
	if out, err := replaceAllStringBoundedR84(regexp.MustCompile("a"), "ababa", "x", nil); err != nil || out != "xbxbx" {
		t.Fatalf("replaceAllStringBoundedR84 nil budget got (%q, %v)", out, err)
	}
}

func TestRound86_BoundedSplitsAndHexFormatParseHex(t *testing.T) {
	t.Parallel()

	// String.split("") over MaxPainlessSliceItems rejects.
	tooManyRunes := strings.Repeat("a", MaxPainlessSliceItems+1)
	if _, err := evalRHSExprDepth(nil, `params.s.split("")`, map[string]any{"s": tooManyRunes}, 0); err == nil {
		t.Fatal("expected String.split(\"\") over MaxPainlessSliceItems to error")
	}

	// String.split("", 3) on long string succeeds without allocating full rune slice.
	parts3, err := evalRHSExprDepth(nil, `params.s.split("", 3)`, map[string]any{"s": tooManyRunes}, 0)
	if err != nil {
		t.Fatalf("expected bounded String.split(\"\", 3) to succeed, got %v", err)
	}
	sl3, ok := parts3.([]any)
	if !ok || len(sl3) != 3 || sl3[0] != "a" || sl3[1] != "a" || len(sl3[2].(string)) != MaxPainlessSliceItems-1 {
		t.Fatalf("unexpected split(\"\", 3) result: ok=%v len=%d", ok, len(sl3))
	}

	// String.split(",", -1) and Pattern.compile(",").split(...) over MaxPainlessSliceItems reject.
	tooManyCommas := strings.Repeat("a,", MaxPainlessSliceItems+1) + "a"
	if _, err := evalRHSExprDepth(nil, `params.s.split(",", -1)`, map[string]any{"s": tooManyCommas}, 0); err == nil {
		t.Fatal("expected String.split(\",\", -1) over MaxPainlessSliceItems to error")
	}
	if _, err := evalRHSExprDepth(nil, `params.s.split(",")`, map[string]any{"s": tooManyCommas}, 0); err == nil {
		t.Fatal("expected String.split(\",\") over MaxPainlessSliceItems to error")
	}
	if _, err := evalRHSExprDepth(nil, `Pattern.compile(",").split(params.s)`, map[string]any{"s": tooManyCommas}, 0); err == nil {
		t.Fatal("expected Pattern.split over MaxPainlessSliceItems to error")
	}

	// Pattern.splitAsStream over MaxPainlessSliceItems rejects; normal input works and charges budget.
	if _, err := evalRHSExprDepth(nil, `Pattern.compile(",").splitAsStream(params.s)`, map[string]any{"s": tooManyCommas}, 0); err == nil {
		t.Fatal("expected Pattern.splitAsStream over MaxPainlessSliceItems to error")
	}
	streamParams := map[string]any{"s": "x,y,z,"}
	streamRes, err := evalRHSExprDepth(nil, `Pattern.compile(",").splitAsStream(params.s)`, streamParams, 0)
	if err != nil {
		t.Fatalf("normal Pattern.splitAsStream failed: %v", err)
	}
	if sl, ok := streamRes.([]any); !ok || len(sl) != 3 {
		t.Fatalf("expected 3 items from splitAsStream, got %#v", streamRes)
	}
	if getOrInitEvalBudget(streamParams).pinnedElements < 3 {
		t.Fatal("expected Pattern.splitAsStream to charge eval budget")
	}

	// HexFormat.parseHex with delimiter and without delimiter reject over MaxPainlessSliceItems.
	tooManyDelimHex := strings.Repeat("aa:", MaxPainlessSliceItems) + "aa"
	if _, err := evalHexFormatMethodPainless(".parseHex(", painlessHexFormat{delimiter: ":"}, "params.s", nil, map[string]any{"s": tooManyDelimHex}, 0); err == nil {
		t.Fatal("expected delimited HexFormat.parseHex over MaxPainlessSliceItems to error")
	}
	tooManyRawHex := strings.Repeat("aa", MaxPainlessSliceItems+1)
	if _, err := evalHexFormatMethodPainless(".parseHex(", painlessHexFormat{}, "params.s", nil, map[string]any{"s": tooManyRawHex}, 0); err == nil {
		t.Fatal("expected raw HexFormat.parseHex over MaxPainlessSliceItems to error")
	}

	// Normal HexFormat.parseHex works and charges eval budget.
	hexFmtParams := map[string]any{"s": "0a:ff"}
	hexRes, err := evalHexFormatMethodPainless(".parseHex(", painlessHexFormat{delimiter: ":"}, "params.s", nil, hexFmtParams, 0)
	if err != nil {
		t.Fatalf("normal HexFormat.parseHex failed: %v", err)
	}
	if sl, ok := hexRes.([]any); !ok || len(sl) != 2 || sl[0] != int64(10) || sl[1] != int64(255) {
		t.Fatalf("unexpected HexFormat.parseHex result: %#v", hexRes)
	}
	if getOrInitEvalBudget(hexFmtParams).pinnedElements < 2 {
		t.Fatal("expected HexFormat.parseHex to charge eval budget")
	}
}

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
	"strings"
	"testing"
	"time"
)

func FuzzRound96_UTF16StringMatcherAndBigMathBudget(f *testing.F) {
	f.Add("a😀𠀀123b", `\d+`, 0, 4, "xyz", "yyyy-MM-dd'T'HH:mm:ss.SSSSSSSSSSSS", "__secret", int64(25))
	f.Add("😀é中𐐷foo", `[a-z]+`, 1, 6, "𠀀", "n", "nested.__internal", int64(5))
	f.Add("hello world", `w\w+`, -1, 99, "AB", "N", "a.__x", int64(10))
	f.Add("", `a*`, 0, 0, "", "ss.nnnnnnnnnnnn", "safe", int64(1))

	f.Fuzz(func(t *testing.T, s, pat string, i1, i2 int, repl, dtPat, keyPath string, repeatN int64) {
		if len(s) > 128 {
			s = s[:128]
		}
		if len(pat) > 64 {
			pat = pat[:64]
		}
		if len(repl) > 64 {
			repl = repl[:64]
		}
		if len(dtPat) > 64 {
			dtPat = dtPat[:64]
		}
		if len(keyPath) > 64 {
			keyPath = keyPath[:64]
		}
		if repeatN < -5 {
			repeatN = -5
		}
		if repeatN > 200 {
			repeatN = 200
		}

		// Sanitize to valid UTF-8 so Java UTF-16 equivalence holds.
		s = strings.ToValidUTF8(s, "?")
		repl = strings.ToValidUTF8(repl, "?")
		u16Len := utf16LenPainless(s)

		// 1. UTF-16 helper invariants.
		if got := byteOffsetToUTF16IndexR96(s, len(s)); got != u16Len {
			t.Fatalf("byteOffsetToUTF16IndexR96(%q, len) = %d, want %d", s, got, u16Len)
		}
		if b, ok := utf16IndexToByteOffsetR96(s, -1); ok || b != 0 {
			t.Fatalf("utf16IndexToByteOffsetR96 negative index returned (%d, %v)", b, ok)
		}
		if b, ok := utf16IndexToByteOffsetR96(s, u16Len+1); ok || b != len(s) {
			t.Fatalf("utf16IndexToByteOffsetR96 OOB index returned (%d, %v)", b, ok)
		}
		if _, ok := sliceUTF16UnitsR96(s, -1, 1); ok {
			t.Fatalf("sliceUTF16UnitsR96 accepted negative start")
		}
		if _, ok := sliceUTF16UnitsR96(s, 0, u16Len+1); ok {
			t.Fatalf("sliceUTF16UnitsR96 accepted OOB end")
		}

		// 2. String.substring / charAt / startsWith / regionMatches invariants.
		params := map[string]any{"s": s, "repl": repl, "i1": int64(i1), "i2": int64(i2), "pat": pat}
		if i1 < 0 || i2 < i1 || i2 > u16Len {
			if _, err := evalRHSExprDepth(nil, "params.s.substring(params.i1, params.i2)", params, 0); err == nil {
				t.Fatalf("expected OOB error for substring(%d, %d) on len %d", i1, i2, u16Len)
			}
		} else {
			if _, err := evalRHSExprDepth(nil, "params.s.substring(params.i1, params.i2)", params, 0); err != nil {
				t.Fatalf("unexpected substring(%d, %d) error on len %d: %v", i1, i2, u16Len, err)
			}
		}
		if i1 < 0 || i1 >= u16Len {
			if _, err := evalRHSExprDepth(nil, "params.s.charAt(params.i1)", params, 0); err == nil {
				t.Fatalf("expected OOB error for charAt(%d) on len %d", i1, u16Len)
			}
		}
		_, _ = evalRHSExprDepth(nil, "params.s.startsWith(params.repl, params.i1)", params, 0)
		_, _ = evalRHSExprDepth(nil, "params.s.regionMatches(true, params.i1, params.repl, 0, params.i2)", params, 0)

		// 3. StringBuilder UTF-16 mutations must not panic and preserve OOB on setCharAt.
		sb := &painlessStringBuilder{buf: s}
		sbParams := map[string]any{"sb": sb, "i1": int64(i1), "i2": int64(i2), "repl": repl}
		_, _ = evalRHSExprDepth(nil, "params.sb.replace(params.i1, params.i2, params.repl)", sbParams, 0)
		sb.buf = s
		_, _ = evalRHSExprDepth(nil, "params.sb.insert(params.i1, params.repl)", sbParams, 0)
		sb.buf = s
		_, _ = evalRHSExprDepth(nil, "params.sb.delete(params.i1, params.i2)", sbParams, 0)
		sb.buf = s
		_, _ = evalRHSExprDepth(nil, "params.sb.deleteCharAt(params.i1)", sbParams, 0)
		sb.buf = s
		if i1 < 0 || i1 >= u16Len {
			if _, err := evalRHSExprDepth(nil, "params.sb.setCharAt(params.i1, 'Z')", sbParams, 0); err == nil {
				t.Fatalf("expected OOB error for setCharAt(%d) on len %d", i1, u16Len)
			}
		}

		// 4. Matcher invariants: s.substring(m.start(), m.end()) == m.group() and OOB region returns error.
		if re, rErr := compilePainlessRegexp(pat); rErr == nil && re != nil {
			m := &painlessMatcher{re: re, pat: &painlessPattern{re: re, raw: pat}, input: s}
			mp := map[string]any{"s": s, "m": m, "i1": int64(i1), "i2": int64(i2)}
			if i1 < 0 || i2 < 0 || i1 > u16Len || i2 > u16Len || i1 > i2 {
				if _, err := evalRHSExprDepth(nil, "params.m.region(params.i1, params.i2)", mp, 0); err == nil {
					t.Fatalf("expected OOB error for Matcher.region(%d, %d) on len %d", i1, i2, u16Len)
				}
			} else {
				if _, err := evalRHSExprDepth(nil, "params.m.region(params.i1, params.i2)", mp, 0); err != nil {
					t.Fatalf("unexpected Matcher.region(%d, %d) error on len %d: %v", i1, i2, u16Len, err)
				}
				rs, _ := evalRHSExprDepth(nil, "params.m.regionStart()", mp, 0)
				reEnd, _ := evalRHSExprDepth(nil, "params.m.regionEnd()", mp, 0)
				rsI, ok1 := rs.(int64)
				reI, ok2 := reEnd.(int64)
				if !ok1 || !ok2 || rsI < 0 || reI < rsI || reI > int64(u16Len) {
					t.Fatalf("invalid region bounds [%v, %v] for utf16 len %d", rs, reEnd, u16Len)
				}
			}
			m2 := &painlessMatcher{re: re, pat: &painlessPattern{re: re, raw: pat}, input: s}
			m2p := map[string]any{"s": s, "m": m2}
			if found, fErr := evalRHSExprDepth(nil, "params.m.find()", m2p, 0); fErr == nil && found == true {
				stVal, stErr := evalRHSExprDepth(nil, "params.m.start()", m2p, 0)
				enVal, enErr := evalRHSExprDepth(nil, "params.m.end()", m2p, 0)
				grpVal, gErr := evalRHSExprDepth(nil, "params.m.group()", m2p, 0)
				if stErr == nil && enErr == nil && gErr == nil {
					subVal, subErr := evalRHSExprDepth(nil, fmt.Sprintf("params.s.substring(%d, %d)", stVal, enVal), m2p, 0)
					if subErr != nil {
						t.Fatalf("s.substring(%v, %v) failed for %q / %q: %v", stVal, enVal, s, pat, subErr)
					}
					if subVal != grpVal {
						t.Fatalf("s.substring(%v, %v)=%q != m.group()=%q for s=%q pat=%q", stVal, enVal, subVal, grpVal, s, pat)
					}
				}
			}
		}

		// 5. resolveParamPath must never leak any __* segment (bare, aliased, nested, or flat-key).
		secParams := map[string]any{
			"__eval_budget":          &evalBudget{},
			"__secret":               "leaked",
			"__explicit_params_keys": map[string]bool{"alias": true, "nested": true, "safe": true},
			"safe":                   "ok",
			"a.__x":                  "leaked-flat",
			"nested": map[string]any{
				"__internal": "leaked-nested",
				"a.__x":      "leaked-nested-flat",
			},
		}
		secParams["alias"] = secParams
		segs := strings.Split(keyPath, ".")
		hasInternal := false
		for _, seg := range segs {
			if strings.HasPrefix(seg, "__") {
				hasInternal = true
				break
			}
		}
		if hasInternal {
			if got := resolveParamPath(secParams, segs); got != nil {
				t.Fatalf("resolveParamPath leaked internal key %q: %#v", keyPath, got)
			}
			if got := resolveParamPath(secParams, append([]string{"alias"}, segs...)); got != nil {
				t.Fatalf("resolveParamPath leaked aliased internal key %q: %#v", keyPath, got)
			}
		}

		// 6. Budgeted +=, BigDecimal/BigInteger, String.repeat, and DateTimeFormatter under tight budget.
		tightBudget := &evalBudget{pinnedElements: MaxPinnedElements}
		_, _ = evalCompoundAssignRound57Painless(s, repl, "+=", "s", "params.repl", "String", nil, map[string]any{"__eval_budget": tightBudget, "repl": repl}, 0)
		_, _ = evalStringRepeatBudgetedR88(s, repeatN, tightBudget)
		_, _ = Eval(map[string]any{}, `return new BigDecimal("1.2345").pow(20);`, map[string]any{"__eval_budget": tightBudget})
		_, _ = Eval(map[string]any{}, `return new BigInteger("1234567890123456789").pow(20);`, map[string]any{"__eval_budget": tightBudget})

		goLayout := translateJavaDateTimePatternToGo(dtPat)
		if idx := strings.Index(goLayout, ".0000000000"); idx >= 0 {
			t.Fatalf("translateJavaDateTimePatternToGo(%q) produced >9 fraction zeros: %q", dtPat, goLayout)
		}
		_, _ = parseTimeWithPainlessLayoutBudgetedR90(goLayout, s, time.UTC, tightBudget)
	})
}

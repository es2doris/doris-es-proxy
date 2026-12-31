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
	"strings"
	"testing"
)

func FuzzRound97_UTF16MatcherFindBuilderAppendAndHexFormat(f *testing.F) {
	f.Add("a😀b", `.`, 0, 4)
	f.Add("😀abc", `[a-z]`, 2, 5)
	f.Add("😀ff", `f+`, 2, 4)
	f.Add("𠀀01ff", `\w+`, -1, 99)
	f.Add("", `.*`, 0, 0)

	f.Fuzz(func(t *testing.T, s, pat string, i1, i2 int) {
		if len(s) > 128 {
			s = s[:128]
		}
		if len(pat) > 64 {
			pat = pat[:64]
		}
		s = strings.ToValidUTF8(s, "?")
		u16Len := utf16LenPainless(s)

		// 1. Matcher.find(start) bounds and non-panicking behavior.
		re, reErr := compilePainlessRegexp(pat)
		if reErr == nil && re != nil {
			m := &painlessMatcher{re: re, pat: &painlessPattern{re: re, raw: pat}, input: s}
			mParams := map[string]any{"m": m, "i1": int64(i1)}
			_, err := evalRHSExprDepth(nil, "params.m.find(params.i1)", mParams, 0)
			if i1 < 0 || i1 > u16Len {
				if err == nil || !strings.Contains(err.Error(), "IndexOutOfBoundsException") {
					t.Fatalf("expected IndexOutOfBoundsException for find(%d) on len %d, got %v", i1, u16Len, err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error for find(%d) on len %d: %v", i1, u16Len, err)
			}
		}

		// 2. StringBuilder.append(cs, start, end) UTF-16 bounds invariants.
		sb := &painlessStringBuilder{}
		sbParams := map[string]any{"sb": sb, "s": s, "i1": int64(i1), "i2": int64(i2)}
		_, sbErr := evalRHSExprDepth(nil, "params.sb.append(params.s, params.i1, params.i2)", sbParams, 0)
		if i1 < 0 || i1 > i2 || i2 > u16Len {
			if sbErr == nil || !strings.Contains(sbErr.Error(), "IndexOutOfBoundsException") {
				t.Fatalf("expected IndexOutOfBoundsException for append(%q, %d, %d) on len %d, got %v", s, i1, i2, u16Len, sbErr)
			}
		} else if sbErr != nil {
			t.Fatalf("unexpected error for append(%q, %d, %d) on len %d: %v", s, i1, i2, u16Len, sbErr)
		}

		// 3. HexFormat.parseHex / fromHexDigits / fromHexDigitsToLong UTF-16 bounds invariants.
		hfParams := map[string]any{"hf": painlessHexFormat{}, "s": s, "i1": int64(i1), "i2": int64(i2)}
		for _, expr := range []string{
			"params.hf.parseHex(params.s, params.i1, params.i2)",
			"params.hf.fromHexDigits(params.s, params.i1, params.i2)",
			"params.hf.fromHexDigitsToLong(params.s, params.i1, params.i2)",
		} {
			_, hErr := evalRHSExprDepth(nil, expr, hfParams, 0)
			if i1 < 0 || i1 > i2 || i2 > u16Len {
				if hErr == nil || !strings.Contains(hErr.Error(), "IndexOutOfBoundsException") {
					t.Fatalf("expected IndexOutOfBoundsException for %s (%d, %d) on len %d, got %v", expr, i1, i2, u16Len, hErr)
				}
			} else if hErr != nil && strings.Contains(hErr.Error(), "IndexOutOfBoundsException") {
				t.Fatalf("unexpected IndexOutOfBoundsException for %s (%d, %d) on len %d: %v", expr, i1, i2, u16Len, hErr)
			}
		}
	})
}

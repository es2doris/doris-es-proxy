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
	"time"
)

func FuzzRound94_UserFuncParamShadowingLambdaHeadersAndDateTimeFormatter(f *testing.F) {
	f.Add("x", "__eval_budget", "yyyyMMddHHmmssSSS", "20250315090507123", "H:mm ZZZZZ", "9:05 +02:00", "a😀b")
	f.Add("_ctx_op", "__secret", "yyyy-D", "2024-5", "yyyy-DD", "2024-05", "😀")
	f.Add("v", "__ctor_res", "H", "0", "S", "5", "hello")
	f.Add("a", "__painless_new_tmp_0", "HH:mm:ss.SSS", "12:30:45.678", "ZZZZZ", "Z", "x\U0001F680y")

	f.Fuzz(func(t *testing.T, paramName, keyName, fmtPat1, val1, fmtPat2, val2, strVal string) {
		if len(paramName) > 24 || len(keyName) > 32 || len(fmtPat1) > 32 || len(val1) > 40 || len(fmtPat2) > 32 || len(val2) > 40 || len(strVal) > 48 {
			return
		}

		// 1. User function parameter shadowing and internal key read protection.
		if strings.HasPrefix(keyName, "__") &&
			keyName != "__mr0" && keyName != "__mr1" &&
			keyName != "__MOVING_FN_NAN__" && keyName != "__MOVING_FN_DEFERRED_ERR__" &&
			keyName != "__ctor_res" && keyName != "__stream_res" &&
			!strings.HasPrefix(keyName, "__painless_new_tmp_") &&
			!strings.HasPrefix(keyName, "__mref_arg_") {
			if !isBlockedBareInternalReadKeyR92(keyName) {
				t.Fatalf("isBlockedBareInternalReadKeyR92 failed to block %q", keyName)
			}
		}
		budget := newEvalBudget(nil)
		params := map[string]any{"__eval_budget": budget, "_ctx_op": "index", "s": strVal}
		safeParam := sanitizeIdentR92(paramName)
		_, _ = Eval(map[string]any{}, "int f(def "+safeParam+") { return 1; } return f(params.s);", params)
		if params["__eval_budget"] != budget {
			t.Fatalf("user func clobbered __eval_budget for param=%q", safeParam)
		}

		// 2. Lambda header safety.
		_, _ = Eval(map[string]any{}, "return [1, 2].stream().map("+safeParam+" -> "+safeParam+").count();", map[string]any{
			"__eval_budget": newEvalBudget(nil),
		})

		// 3. DateTimeFormatter sentinel layout format/parse safety (no panics).
		for _, pair := range [][2]string{{fmtPat1, val1}, {fmtPat2, val2}} {
			layout := translateJavaDateTimePatternToGo(pair[0])
			_ = formatTimeWithPainlessLayoutR89(time.Date(2025, 3, 15, 9, 5, 7, 123000000, time.UTC), layout)
			_, _ = parseTimeWithPainlessLayoutBudgetedR90(layout, pair[1], time.UTC, newEvalBudget(nil))
		}

		// 4. .chars() UTF-16 length >= .codePoints() length invariant.
		chars, cErr := stringUTF16UnitsToInt64SliceBoundedR94(strVal, map[string]any{"__eval_budget": newEvalBudget(nil)})
		cps, cpErr := stringRunesToInt64SliceBoundedR78(strVal, map[string]any{"__eval_budget": newEvalBudget(nil)})
		if cErr == nil && cpErr == nil && len(chars) < len(cps) {
			t.Fatalf("UTF-16 units (%d) < Unicode code points (%d) for %q", len(chars), len(cps), strVal)
		}
	})
}

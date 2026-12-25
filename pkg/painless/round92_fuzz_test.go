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
	"math/big"
	"strings"
	"testing"
)

func FuzzRound92_PainlessSandboxMutationAndBigNumBudget(f *testing.F) {
	f.Add("lowercase", "__eval_budget", "HELLO", "xxxx", int64(1), int64(5))
	f.Add("rename", "__script_locals", "world", "xxx", int64(0), int64(4))
	f.Add("json", "ok", `{"__eval_budget":1}`, "xx", int64(1), int64(3))
	f.Add("urlDecode", "safe", "a%20b", "x", int64(0), int64(2))

	f.Fuzz(func(t *testing.T, method, field, val, tzPat string, fromIdx, toIdx int64) {
		if len(method) > 16 || len(field) > 32 || len(val) > 64 || len(tzPat) > 16 {
			return
		}
		budget := newEvalBudget(nil)
		params := map[string]any{"__eval_budget": budget, "safe": val}
		_, _ = evalProcessorsStaticRound60(method, []string{"params"}, []any{params, field, val}, nil, params)

		// Post-call assignment and bare internal-key operations must never panic or leak.
		_, _ = Eval(map[string]any{}, `Map f() { return params; } f().`+sanitizeIdentR92(field)+` = 1;`, map[string]any{"__eval_budget": newEvalBudget(nil)})
		_, _ = Eval(map[string]any{}, `__eval_budget++; __eval_budget += 1; return __eval_budget;`, map[string]any{"__eval_budget": newEvalBudget(nil)})

		// BigInteger / BigDecimal budget path.
		bi := newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), 512))
		bd := newPainlessBigDecimal(big.NewInt(42), 0)
		_, _ = Eval(map[string]any{}, `params.bi.multiply(params.bi).toString(16); params.bd.setScale(300, RoundingMode.HALF_UP).toPlainString();`, map[string]any{
			"__eval_budget": newEvalBudget(nil),
			"bi":            bi,
			"bd":            bd,
		})

		// Comparator.reverseOrder / thenComparing.reversed, temporal xxxx, and HexFormat rune slicing.
		_, _ = Eval(map[string]any{}, `def l = [2, 1, 3]; l.sort(Collections.reverseOrder(Comparator.comparing(x -> x)).thenComparing(x -> x).reversed());`, map[string]any{})
		goPat := translateJavaDateTimePatternToGo(tzPat)
		if tzPat == "xxxx" && goPat != "-0700" {
			t.Fatalf("xxxx translated to %q, want -0700", goPat)
		}
		_, _ = Eval(map[string]any{}, `return HexFormat.fromHexDigits(params.s, params.f, params.t);`, map[string]any{
			"s": "é" + val,
			"f": fromIdx,
			"t": toIdx,
		})
	})
}

func sanitizeIdentR92(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9') {
			sb.WriteByte(c)
		}
	}
	if sb.Len() == 0 {
		return "k"
	}
	return sb.String()
}

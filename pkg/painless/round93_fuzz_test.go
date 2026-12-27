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
	"testing"
)

func FuzzRound93_ProcessorsTargetPathPostCallWriteAndBigNumBudget(f *testing.F) {
	f.Add("lowercase", "__eval_budget", "HELLO", "hh:mm a", int64(1), int64(2), int64(-2))
	f.Add("rename", "_ctx_op", "world", "HH:mm 'at' ss", int64(0), int64(100), int64(-3))
	f.Add("set", "safe", "12:34", "HH:mm:ss 'GMT'", int64(-1), int64(9223372036854775807), int64(0))
	f.Add("json", "nested.k", `{"__eval_budget":1}`, "yy 'at' HH", int64(9223372036854775807), int64(1), int64(-1))

	f.Fuzz(func(t *testing.T, method, targetPath, val, dtPat string, off, cnt, scale int64) {
		if len(method) > 16 || len(targetPath) > 32 || len(val) > 64 || len(dtPat) > 24 {
			return
		}
		budget := newEvalBudget(nil)
		params := map[string]any{"__eval_budget": budget, "safe": val}
		_, _ = evalProcessorsStaticRound60(method, []string{"params"}, []any{params, targetPath, val}, nil, params)
		if params["__eval_budget"] != budget {
			t.Fatalf("evalProcessorsStaticRound60 clobbered __eval_budget for method=%q targetPath=%q", method, targetPath)
		}

		// Post-call write must never panic or bypass internal key guards.
		_, _ = Eval(map[string]any{}, `Map f() { return params; } f().`+sanitizeIdentR92(targetPath)+` = 1;`, map[string]any{"__eval_budget": newEvalBudget(nil)})

		// String.valueOf / indexOf / lastIndexOf bounds & overflow safety.
		_, svErr := Eval(map[string]any{}, `return String.valueOf(['a', 'b', 'c'], params.off, params.cnt);`, map[string]any{
			"off": off,
			"cnt": cnt,
		})
		if (off < 0 || cnt < 0) && svErr == nil {
			t.Fatalf("expected error from String.valueOf with negative off=%d cnt=%d", off, cnt)
		}
		_, _ = Eval(map[string]any{}, `return params.s.indexOf("", params.off) + params.s.lastIndexOf("", params.cnt);`, map[string]any{
			"s":   val,
			"off": off,
			"cnt": cnt,
		})

		// DateTimeFormatter typed layout safety (no panic / no double translation).
		_, _ = Eval(map[string]any{}, `def fmt = DateTimeFormatter.ofPattern(params.p); return LocalTime.of(12, 30, 0).format(fmt);`, map[string]any{
			"p": dtPat,
		})

		// BigInteger / BigDecimal budget and negative preferred scale safety.
		if scale < -32 {
			scale = -32
		}
		if scale > 32 {
			scale = 32
		}
		bdA := newPainlessBigDecimal(big.NewInt(123000), int(scale))
		bdB := newPainlessBigDecimal(big.NewInt(1), 0)
		q, r, divErr := bdA.divideAndRemainder(bdB)
		if divErr == nil && (q == nil || r == nil) {
			t.Fatalf("divideAndRemainder returned nil quotient/remainder with nil error for scale=%d", scale)
		}
		bi := newPainlessBigInteger(new(big.Int).Lsh(big.NewInt(1), 256))
		_, _ = Eval(map[string]any{}, `return params.bi.multiply(params.bi).toString(16);`, map[string]any{
			"__eval_budget": newEvalBudget(nil),
			"bi":            bi,
		})
	})
}

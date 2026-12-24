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
	"time"
)

func FuzzRound91_LocalAliasSandboxEscapeDateTimeDOYAndBigIntPrime(f *testing.F) {
	f.Add("__eval_budget", "2024-01-01", "2024-01-05", "P1D", "D-2006", "5-2024", "65537", int64(10))
	f.Add("__explicit_params_keys", "2024-03-01", "2024-01-31", "P1M", "DD/2006", "05/2024", "17", int64(5))
	f.Add("normal", "2020-02-29", "2021-03-01", "P0D", strings.Repeat(painlessDayOfYear1TokenR89+"-", 5)+"2006", "1-1-1-1-1-2024", "0", int64(0))
	f.Add("__script_locals", "bad", "2024-01-01", "P-1D", "yyyy-MM-dd'T'HH:mm:ss.SSS", "2024-01-01T00:00:00.123", strings.Repeat("f", 1025), int64(100))

	f.Fuzz(func(t *testing.T, key, d1, d2, step, layout, dateVal, hexNum string, certainty int64) {
		if len(key) > 64 {
			key = key[:64]
		}
		if len(d1) > 64 || len(d2) > 64 || len(step) > 32 || len(layout) > 128 || len(dateVal) > 128 {
			return
		}
		if len(hexNum) > 1200 {
			hexNum = hexNum[:1200]
		}

		// 1. Child-scope params alias must reject internal keys.
		_, aliasErr := Eval(nil, `def p = params; for (int i = 0; i < 1; i++) { p.put(params.k, 1); } return 1;`, map[string]any{"k": key})
		if isInternalPainlessMapKey(nil, key) && aliasErr == nil {
			t.Fatalf("child-scope p.put allowed internal key %q", key)
		}

		// 2. datesUntil must stay bounded under budget.
		b := newEvalBudget(nil)
		if out, err := evalLocalDateDatesUntilPainless(d1, d2, step, b); err == nil && len(out) > 10000 {
			t.Fatalf("datesUntil exceeded maxDates: %d", len(out))
		}

		// 3. DOY layout parsing with budget must stay bounded and never panic.
		_, _ = parseTimeWithPainlessLayoutBudgetedR90(layout, dateVal, time.UTC, newEvalBudget(nil))

		// 4. BigInteger.modInverse, gcd, and isProbablePrime must reject >4096-bit operands.
		if bi, ok := new(big.Int).SetString(hexNum, 16); ok {
			over := bi.BitLen() > 4096
			pbi := newPainlessBigInteger(bi)
			params := map[string]any{"__eval_budget": newEvalBudget(nil), "c": certainty}
			_, invErr := evalNumericBitSetJoinerComparatorMethodPainless(".modInverse(", pbi, "BigInteger.valueOf(3)", nil, params, 0)
			if over && invErr == nil {
				t.Fatalf("expected >4096-bit modInverse error for bitLen=%d", bi.BitLen())
			}
			_, gcdErr := evalNumericBitSetJoinerComparatorMethodPainless(".gcd(", pbi, "BigInteger.valueOf(3)", nil, params, 0)
			if over && gcdErr == nil {
				t.Fatalf("expected >4096-bit gcd error for bitLen=%d", bi.BitLen())
			}
			_, primeErr := evalNumericBitSetJoinerComparatorMethodPainless(".isProbablePrime(", pbi, "params.c", nil, params, 0)
			if over && bi.Sign() > 0 && certainty > 0 && primeErr == nil {
				t.Fatalf("expected >4096-bit isProbablePrime error for bitLen=%d", bi.BitLen())
			}
		}

		// 5. Boolean.parseBoolean must never trim whitespace around "true".
		if got, err := Eval(nil, `return Boolean.parseBoolean(params.s);`, map[string]any{"s": " " + key + " "}); err == nil && got == true {
			t.Fatalf("Boolean.parseBoolean trimmed whitespace and returned true for %q", " "+key+" ")
		}
	})
}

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
	"testing"
	"time"
)

func FuzzRound87_SprintfParamsTamperProcessorsAndMathBigDecimal(f *testing.F) {
	f.Add("%s %d", "hello", "UTC", int64(1000000), 1.5, "string")
	f.Add("%1$9999999s", "world", "UT+05:30:15", int64(-2000000), math.NaN(), "integer")
	f.Add("%[1]s", "x", "-023045", int64(50000000), math.Inf(1), "long")
	f.Add("%d", "__eval_budget", "Z", int64(0), math.Copysign(0, -1), "boolean")

	f.Fuzz(func(t *testing.T, fmtStr, textArg, zoneStr string, amount int64, num float64, targetType string) {
		if len(fmtStr) > 128 || len(textArg) > 128 || len(zoneStr) > 64 || len(targetType) > 32 {
			return
		}
		// safePainlessSprintfR77 must never panic, OOM, or exceed MaxPainlessStringBytes.
		if out, err := safePainlessSprintfR77(fmtStr, []any{textArg, amount, num}); err == nil && len(out) > MaxPainlessStringBytes {
			t.Fatalf("safePainlessSprintfR77 exceeded MaxPainlessStringBytes: %d", len(out))
		}

		// Internal params key tampering must stay rejected in root and child scopes.
		_, tamperErr := Eval(nil, `params.put(params.k, 1); return params.k;`, map[string]any{"k": textArg})
		if isInternalPainlessMapKey(nil, textArg) && tamperErr == nil {
			t.Fatalf("params.put accepted internal key %q", textArg)
		}
		_, childTamperErr := Eval(nil, `def p = params; for (int i = 0; i < 1; i++) { p.put(params.k, 1); } return 1;`, map[string]any{"k": textArg})
		if isInternalPainlessMapKey(nil, textArg) && childTamperErr == nil {
			t.Fatalf("child-scope aliased p.put accepted internal key %q", textArg)
		}

		// Processors helpers on cyclic / bounded containers.
		b := &evalBudget{}
		wb := newWalkBudgetR83()
		seen := make(map[uintptr]bool)
		_, _ = convertProcessorScalarCycleSafeR87([]any{textArg, num}, targetType, seen, 0, wb, b)
		if appended, err := appendProcessorValuesBoundedR87([]any{textArg}, []any{amount, num}, b); err == nil && len(appended) > MaxPainlessSliceItems {
			t.Fatalf("appendProcessorValuesBoundedR87 exceeded MaxPainlessSliceItems: %d", len(appended))
		}
		_, _ = normalizeJSONNumbersBoundedR87(map[string]any{"a": num, "b": []any{textArg}}, wb, b, "json")

		// Temporal zone parsing & >292yr ChronoUnit addition.
		_ = parseZoneLocationPainless(zoneStr)
		base := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		_, _ = addChronoUnitToTimeRound62(base, amount, "HOURS")
		_, _ = addChronoUnitToTimeRound62(base, amount, "MINUTES")

		// Math & BigDecimal edge cases must never panic.
		_, _ = Eval(nil, `return Math.nextAfter(params.a, params.b);`, map[string]any{"a": num, "b": num})
		if math.IsNaN(num) || math.IsInf(num, 0) {
			if _, bdErr := Eval(nil, `return BigDecimal.valueOf(params.a);`, map[string]any{"a": num}); bdErr == nil {
				t.Fatalf("expected BigDecimal.valueOf(%v) to return error", num)
			}
		} else {
			_, _ = Eval(nil, `return BigDecimal.valueOf(params.a);`, map[string]any{"a": num})
		}
	})
}

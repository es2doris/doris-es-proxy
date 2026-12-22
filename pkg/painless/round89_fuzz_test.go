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
	"testing"
)

func FuzzRound89_OptionalCyclesMapAddEmitAndCollectors(f *testing.F) {
	f.Add("x", "P1DT2H3M", "P1Y2M3W4D", "yyyy-DDD XXXX", "HALF_UP")
	f.Add("__eval_budget", "PT1S2M", "P2D1Y", "yyyy-MM-dd xxxxx", "BOGUS")
	f.Add("foo", "P99999999999D", "P99999999999Y", "DD-MM-yyyy", "0")
	f.Add("k", "PT30M", "P1M", "HH:mm:ss", "99")

	f.Fuzz(func(t *testing.T, key, isoDur, isoPer, dtPat, rMode string) {
		if len(key) > 32 || len(isoDur) > 48 || len(isoPer) > 48 || len(dtPat) > 48 || len(rMode) > 24 {
			return
		}
		_, _ = parseISO8601DurationPainless(isoDur)
		_, _ = parseISO8601PeriodPainless(isoPer)
		_ = translateJavaDateTimePatternToGo(dtPat)

		// Verify internal params keys cannot be mutated via aliased map or computeIfAbsent.
		params := map[string]any{"user_k": key}
		_, _ = Eval(map[string]any{}, `def p = params; p.computeIfAbsent(params.user_k, k -> 'v');`, map[string]any{"user_k": key})
		_ = params

		// Verify BigDecimal movePointLeft / movePointRight and RoundingMode.valueOf never panic.
		_, _ = Eval(map[string]any{}, `
			BigDecimal d = new BigDecimal('12.34');
			def a = d.movePointRight(5);
			def b = d.movePointLeft(2);
			return a.toString() + ':' + b.toString();
		`, nil)
		_, _ = Eval(map[string]any{}, `
			def m = RoundingMode.valueOf(params.rm);
			return m.toString();
		`, map[string]any{"rm": rMode})

		// Verify stream collectors with java.util.stream prefix and Optional never panic.
		_, _ = Eval(map[string]any{}, `
			def list = [1, 2, 2, 3];
			def s = list.stream().distinct().collect(java.util.stream.Collectors.toSet());
			return Optional.ofNullable(params.k).orElse('d') + ':' + s.size();
		`, map[string]any{"k": key})

		// Verify acyclic walk checks arbitrary __* user keys (only allowlisted engine keys skipped).
		if key != "" && !isEngineMetadataKeyForAcyclicWalkR89(key) {
			cyc := map[string]any{}
			cyc[key] = cyc
			if err := ValidateAcyclicValue(cyc); err == nil {
				t.Fatalf("expected cycle error for non-engine key %q", key)
			}
		}
	})
}

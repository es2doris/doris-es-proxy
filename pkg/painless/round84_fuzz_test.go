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

func FuzzRound84_PainlessProcessorsBigDecimalTemporal(f *testing.F) {
	f.Add("hello world", "9007199254740993", "9007199254740992")
	f.Add("a,b,c,d", "1.234567", "3.0")
	f.Add("", "100", "0")
	scripts := []string{
		`return Processors.gsub(params.s, '[a-z]+', '$0$0').length() >= 0;`,
		`return Processors.join([params.s, params.a], ',').length() >= 0;`,
		`return Processors.split(params.s, ',').size() >= 0;`,
		`return HexFormat.of().formatHex(params.s.getBytes()).length() >= 0;`,
		`return Long.valueOf(params.a).compareTo(Long.valueOf(params.b)) != 99;`,
		`return new BigDecimal(params.a).divide(new BigDecimal(params.b), new MathContext(6)).toString().length() > 0;`,
		`return ChronoUnit.MONTHS.between(ZonedDateTime.parse('2026-01-31T23:00:00Z'), ZonedDateTime.parse('2026-03-01T00:00:00Z')) >= 0;`,
		`return [params.a, params.b].stream().max(Comparator.naturalOrder()).isPresent();`,
		`return new BigDecimal(params.a).compareTo(new BigDecimal(params.b)) >= -1;`,
		`return IntStream.of(1, 2, 3).average().isPresent();`,
	}
	f.Fuzz(func(t *testing.T, s, a, b string) {
		if len(s) > 128 {
			s = s[:128]
		}
		if len(a) > 64 {
			a = a[:64]
		}
		if len(b) > 64 {
			b = b[:64]
		}
		params := map[string]any{"s": s, "a": a, "b": b}
		doc := map[string]any{"f": s}
		for _, src := range scripts {
			_, _ = EvalFilter(doc, src, params)
			if _, leaked := params["__eval_budget"]; leaked {
				t.Fatalf("EvalFilter leaked __eval_budget into caller params for script %q", src)
			}
			if _, leaked := params["__emitted_vals"]; leaked {
				t.Fatalf("EvalFilter leaked __emitted_vals into caller params for script %q", src)
			}
		}
		// BigDecimal.compareTo reflexivity and antisymmetry.
		bdA, errA := parsePainlessBigDecimalStringChecked(a)
		if errA == nil && bdA != nil {
			if cmp := bdA.cmp(bdA); cmp != 0 {
				t.Fatalf("BigDecimal.compareTo(%q, %q) = %d, want 0", a, a, cmp)
			}
			if bdB, errB := parsePainlessBigDecimalStringChecked(b); errB == nil && bdB != nil {
				cAB := bdA.cmp(bdB)
				cBA := bdB.cmp(bdA)
				if cAB != -cBA {
					t.Fatalf("BigDecimal.compareTo antisymmetry violated for (%q, %q): cmp(a,b)=%d cmp(b,a)=%d", a, b, cAB, cBA)
				}
			}
		}
	})
}

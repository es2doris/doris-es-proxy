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
	"errors"
	"strings"
	"testing"
	"time"
)

func FuzzRound90_AcyclicAllowlistBoundedJSONDumpAndLambdaShadowing(f *testing.F) {
	f.Add("__user_data", `{"a":1}`, "1.23", int64(5), "D-2006", "0a1b", "PT1H2M3S", "P1Y2M3D")
	f.Add("__eval_budget", strings.Repeat("x", 200), "100", int64(-3), "\x01DOY1-\x01DOY1-\x01DOY1-\x01DOY1-\x01DOY1-2006", "deadbeef", "PT2S1S", "P1D1W")
	f.Add("__mr0", "", "0.001", int64(500), "yyyy-MM-dd", "ZZ", "PT0S", "P-1D")
	f.Add("normal", "hello", "-42.5", int64(100000), "DD/2006", "00:ff", "P1DT2H", "P306783378W2D")

	f.Fuzz(func(t *testing.T, key, payload, decStr string, shift int64, layout, hexStr, durStr, perStr string) {
		if len(key) > 64 {
			key = key[:64]
		}
		if len(payload) > 256 {
			payload = payload[:256]
		}
		if len(decStr) > 64 {
			decStr = decStr[:64]
		}
		if len(layout) > 128 {
			layout = layout[:128]
		}
		if len(hexStr) > 64 {
			hexStr = hexStr[:64]
		}
		if len(durStr) > 64 {
			durStr = durStr[:64]
		}
		if len(perStr) > 64 {
			perStr = perStr[:64]
		}

		// 1. Round 89 acyclic allowlist invariant: non-allowlisted keys with cyclic values must fail.
		isMeta := isEngineMetadataKeyForAcyclicWalkR89(key)
		cyc := map[string]any{}
		cyc["self"] = cyc
		root := map[string]any{key: cyc}
		err := ValidateAcyclicValue(root)
		if !isMeta && !errors.Is(err, ErrSelfReferencingIterable) {
			t.Fatalf("non-metadata key %q bypassed ValidateAcyclicValue cycle check: err=%v", key, err)
		}

		// 2. boundedJSONWriterR89 invariant: never exceeds configured limit.
		const limit = 64
		bw := &boundedJSONWriterR89{limit: limit}
		if _, wErr := bw.Write([]byte(payload)); wErr == nil && bw.buf.Len() > limit {
			t.Fatalf("boundedJSONWriterR89 exceeded limit: len=%d > %d", bw.buf.Len(), limit)
		}
		_, _ = Eval(nil, `return Json.dump(['k': params.p]);`, map[string]any{"p": payload})

		// 3. checkLambdaParamNamesR89 invariant: internal keys (except __mr0/__mr1) must be rejected.
		lErr := checkLambdaParamNamesR89([]string{key})
		if isInternalPainlessMapKey(nil, key) && key != "__mr0" && key != "__mr1" && lErr == nil {
			t.Fatalf("checkLambdaParamNamesR89 failed to reject internal key %q", key)
		}

		// 4. BigDecimal.movePointLeft / movePointRight bounds.
		params := map[string]any{"d": decStr, "s": shift}
		_, _ = Eval(nil, `return new BigDecimal(params.d).movePointLeft(params.s).toString();`, params)
		_, _ = Eval(nil, `return new BigDecimal(params.d).movePointRight(params.s).toString();`, params)

		// 5. buildPainlessSentinelRegexR94 + budgeted sentinel parser (capped iterations + saferegex).
		_, _, _, _, _ = buildPainlessSentinelRegexR94(layout)
		_, _ = parseTimeWithPainlessLayoutBudgetedR90(layout, payload, time.UTC, newEvalBudget(nil))

		// 6. HexFormat formatHex / parseHex.
		_, _ = Eval(nil, `def b = HexFormat.of().parseHex(params.h); return HexFormat.of().formatHex(b);`, map[string]any{"h": hexStr})

		// 7. Strict ISO-8601 Duration & Period parsing.
		_, _ = parseISO8601DurationStrictPainless(durStr)
		_, _ = parseISO8601PeriodStrictPainless(perStr)
	})
}

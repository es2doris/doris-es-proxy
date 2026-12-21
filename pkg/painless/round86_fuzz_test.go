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
)

func FuzzRound86_DAGBudgetStringAmplificationAndSplitCaps(f *testing.F) {
	f.Add("abc,def,ghi", ",", "1.5", int64(3), int32(2))
	f.Add(`a\b$c`, "", "-1.0", int64(10), int32(3000))
	f.Add("00112233", ":", "1e309", int64(0), int32(-5000))
	f.Add("%1$999999s", "", "NaN", int64(5), int32(0))
	f.Add("UT+05:30:15", ":", "+020030", int64(2), int32(1))

	f.Fuzz(func(t *testing.T, input, delim, numStr string, depth int64, scale int32) {
		if len(input) > 256 || len(delim) > 16 || len(numStr) > 64 {
			return
		}
		if depth < 0 {
			depth = 0
		}
		if depth > 20 {
			depth = 20
		}
		dag := []any{1, 2}
		for i := int64(0); i < depth; i++ {
			dag = []any{dag, dag}
		}
		_ = ValidateAcyclicValue(dag)
		_, _ = CloneValueCycleSafe(dag)

		if len(delim) == 0 {
			_, _ = javaSplitEmptyPatternBoundedR86(input, 0, nil)
		}
		_, _ = Eval(nil, `return Encoding.encodeHex(params.s);`, map[string]any{"s": input})
		_, _ = Eval(nil, `return Pattern.quote(params.s);`, map[string]any{"s": input})
		_, _ = Eval(nil, `return Matcher.quoteReplacement(params.s);`, map[string]any{"s": input})
		_ = math.IsNaN(math.Ldexp(1.0, int(scale)))
		_, _ = parseISO8601DurationPainless("PT1." + numStr + "S")
		_, _ = safePainlessSprintfR77(input, []any{numStr, depth})
		_ = parseZoneLocationPainless(input)
	})
}

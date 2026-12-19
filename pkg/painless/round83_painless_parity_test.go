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

func TestRound83_Painless_PrecisionTemporalAndMathRound(t *testing.T) {
	t.Parallel()

	// 1. Long.toString exact int64 precision (beyond 2^53).
	res, err := Eval(map[string]any{}, "return Long.toString(9007199254740993L);", nil)
	if err != nil {
		t.Fatalf("Long.toString failed: %v", err)
	}
	if res != "9007199254740993" {
		t.Fatalf("Long.toString precision loss: got %v, want 9007199254740993", res)
	}

	// 2. Collectors.summingLong exact int64 precision.
	res, err = Eval(map[string]any{}, "return [9007199254740992L, 1L].stream().collect(Collectors.summingLong(x -> x));", nil)
	if err != nil {
		t.Fatalf("Collectors.summingLong failed: %v", err)
	}
	if iv, ok := res.(int64); !ok || iv != 9007199254740993 {
		t.Fatalf("Collectors.summingLong precision loss: got %T(%v), want int64(9007199254740993)", res, res)
	}

	// 3. ChronoUnit.SECONDS.between across > 292 years (no time.Duration overflow).
	res, err = Eval(map[string]any{}, `return ChronoUnit.SECONDS.between(ZonedDateTime.parse("1900-01-01T00:00:00Z"), ZonedDateTime.parse("2250-01-01T00:00:00Z"));`, nil)
	if err != nil {
		t.Fatalf("ChronoUnit.SECONDS.between 350y failed: %v", err)
	}
	// 350 years (1900-2249) have 85 leap years (2000 is leap; 1900, 2100, 2200 are not): 350*365 + 85 = 127835 days.
	wantSecs := int64(127835 * 86400)
	if iv, ok := res.(int64); !ok || iv != wantSecs {
		t.Fatalf("ChronoUnit.SECONDS.between 350y: got %T(%v), want %d", res, res, wantSecs)
	}

	// 4. Math.round JDK-6430675 edge cases.
	res, err = Eval(map[string]any{}, "return Math.round(0.49999999999999994);", nil)
	if err != nil {
		t.Fatalf("Math.round failed: %v", err)
	}
	if iv, ok := res.(int64); !ok || iv != 0 {
		t.Fatalf("Math.round(0.49999999999999994): got %T(%v), want int64(0)", res, res)
	}
	res, err = Eval(map[string]any{}, "return Math.round(-0.5);", nil)
	if err != nil {
		t.Fatalf("Math.round(-0.5) failed: %v", err)
	}
	if iv, ok := res.(int64); !ok || iv != 0 {
		t.Fatalf("Math.round(-0.5): got %T(%v), want int64(0)", res, res)
	}
}

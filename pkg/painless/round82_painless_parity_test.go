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
)

func TestRound82_PainlessParity_LongCompare_ChronoUnit_MapGroupBy_AndSumBudget(t *testing.T) {
	t.Parallel()

	// 1. Long.compare preserves exact int64 precision above 2^53.
	res, err := Eval(map[string]any{}, "return Long.compare(9007199254740992L, 9007199254740993L);", nil)
	if err != nil {
		t.Fatalf("Long.compare err: %v", err)
	}
	if res != int64(-1) {
		t.Fatalf("expected Long.compare(2^53, 2^53+1) == -1, got %#v", res)
	}

	// 2. ChronoUnit.DAYS.between & WEEKS.between: time-of-day truncation & >292y span without overflow.
	dRes, err := Eval(map[string]any{}, `return ChronoUnit.DAYS.between(ZonedDateTime.parse('2026-01-01T23:00:00Z'), ZonedDateTime.parse('2026-01-02T01:00:00Z'));`, nil)
	if err != nil {
		t.Fatalf("DAYS.between err: %v", err)
	}
	if dRes != int64(0) {
		t.Fatalf("expected 0 full days between 23:00 and next-day 01:00, got %#v", dRes)
	}
	spanRes, err := Eval(map[string]any{}, `return ChronoUnit.DAYS.between(LocalDate.of(1600, 1, 1), LocalDate.of(2000, 1, 1));`, nil)
	if err != nil {
		t.Fatalf("DAYS.between 400y err: %v", err)
	}
	if spanRes != int64(146097) {
		t.Fatalf("expected 146097 days in 400 Gregorian years, got %#v", spanRes)
	}
	wRes, err := Eval(map[string]any{}, `return ChronoUnit.WEEKS.between(LocalDate.of(1600, 1, 1), LocalDate.of(2000, 1, 1));`, nil)
	if err != nil {
		t.Fatalf("WEEKS.between 400y err: %v", err)
	}
	if wRes != int64(146097/7) {
		t.Fatalf("expected %d weeks in 400 Gregorian years, got %#v", 146097/7, wRes)
	}

	// 3. Map.groupBy returns map-of-maps instead of map-of-lists.
	gbRes, err := Eval(map[string]any{}, `def m = ['a': 1, 'b': 2, 'c': 1]; return m.groupBy(e -> e.value);`, nil)
	if err != nil {
		t.Fatalf("Map.groupBy err: %v", err)
	}
	gbMap, ok := gbRes.(map[string]any)
	if !ok {
		t.Fatalf("expected map result from Map.groupBy, got %T %#v", gbRes, gbRes)
	}
	sub, okS := gbMap["1"].(map[string]any)
	if !okS || len(sub) != 2 {
		t.Fatalf("expected map-of-maps bucket of size 2 for key '1', got %T %#v", gbMap["1"], gbMap["1"])
	}

	// 4. Zero-arg .sum() enforces step budget on []int64 and []float64 fast paths.
	bigInts := make([]int64, MaxPainlessSteps+10)
	_, err = sumPainlessSliceR78(bigInts, "", map[string]any{}, map[string]any{}, 0)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "budget") && !strings.Contains(strings.ToLower(err.Error()), "limit") && !strings.Contains(strings.ToLower(err.Error()), "step") {
		t.Fatalf("expected step budget error on oversized []int64.sum(), got %v", err)
	}
	bigFloats := make([]float64, MaxPainlessSteps+10)
	_, err = sumPainlessSliceR78(bigFloats, "", map[string]any{}, map[string]any{}, 0)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "budget") && !strings.Contains(strings.ToLower(err.Error()), "limit") && !strings.Contains(strings.ToLower(err.Error()), "step") {
		t.Fatalf("expected step budget error on oversized []float64.sum(), got %v", err)
	}
}

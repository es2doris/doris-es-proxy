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
	"time"
)

func TestRound90_TemporalAdjustersEnumParity(t *testing.T) {
	t.Parallel()

	// Direct parser check for DayOfWeekEnum and *DayOfWeekEnum.
	if dow, ok := parseDayOfWeekNumberPainless(DayOfWeekEnum{Value: 3}); !ok || dow != 3 {
		t.Fatalf("expected (3, true) for DayOfWeekEnum{3}, got (%d, %v)", dow, ok)
	}
	wed := DayOfWeekEnum{Value: 5}
	if dow, ok := parseDayOfWeekNumberPainless(&wed); !ok || dow != 5 {
		t.Fatalf("expected (5, true) for *DayOfWeekEnum{5}, got (%d, %v)", dow, ok)
	}
	if _, ok := parseDayOfWeekNumberPainless(DayOfWeekEnum{Value: 9}); ok {
		t.Fatal("expected out-of-range DayOfWeekEnum{9} to fail")
	}
	if _, ok := parseDayOfWeekNumberPainless((*DayOfWeekEnum)(nil)); ok {
		t.Fatal("expected nil *DayOfWeekEnum to fail")
	}

	// LocalDate.with(MonthEnum) including end-of-month clamping.
	cases := []struct {
		name   string
		script string
		want   string
	}{
		{"with_month_enum_clamp", `return LocalDate.of(2023, 3, 31).with(params.feb).toString();`, "2023-02-28"},
		{"with_month_enum_ptr_leap", `return LocalDate.of(2024, 3, 31).with(params.febPtr).toString();`, "2024-02-29"},
		{"with_dow_enum", `return LocalDate.of(2024, 5, 8).with(params.mon).toString();`, "2024-05-06"},
		{"with_dow_enum_ptr", `return LocalDate.of(2024, 5, 8).with(params.friPtr).toString();`, "2024-05-10"},
		{"adjuster_next_dow_enum", `return LocalDate.of(2024, 5, 8).with(TemporalAdjusters.next(params.mon)).toString();`, "2024-05-13"},
		{"adjuster_first_in_month_dow_ptr", `return LocalDate.of(2024, 5, 15).with(TemporalAdjusters.firstInMonth(params.friPtr)).toString();`, "2024-05-03"},
		{"adjuster_previous_dow_enum", `return LocalDate.of(2024, 5, 8).with(TemporalAdjusters.previous(params.friPtr)).toString();`, "2024-05-03"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			params := map[string]any{
				"feb":    MonthEnum{Value: 2},
				"febPtr": &MonthEnum{Value: 2},
				"mon":    DayOfWeekEnum{Value: 1},
				"friPtr": &DayOfWeekEnum{Value: 5},
			}
			got, err := Eval(nil, tc.script, params)
			if err != nil || got != tc.want {
				t.Fatalf("%s -> (%#v, %v), want %q", tc.name, got, err, tc.want)
			}
		})
	}
}

func TestRound90_InvalidBracketedZoneIDRejected(t *testing.T) {
	t.Parallel()

	invalidInputs := []string{
		"2024-05-10T12:00:00Z[Invalid/Zone]",
		"2024-05-10T12:00:00[Mars/Olympus]",
		"2024-05-10 12:00:00[Not_A_Zone]",
	}
	for _, in := range invalidInputs {
		if tm, ok := parsePainlessDateTime(in); ok {
			t.Fatalf("expected invalid bracketed zone %q to be rejected, got %v", in, tm)
		}
	}

	validCases := []struct {
		in   string
		want time.Time
	}{
		{"2024-05-10T12:00:00Z[UTC]", time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)},
		{"2024-05-10T12:00:00[UTC]", time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC)},
	}
	for _, tc := range validCases {
		got, ok := parsePainlessDateTime(tc.in)
		if !ok || !got.Equal(tc.want) {
			t.Fatalf("parsePainlessDateTime(%q) -> (%v, %v), want %v", tc.in, got, ok, tc.want)
		}
	}
}

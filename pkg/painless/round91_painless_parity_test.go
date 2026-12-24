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

func TestRound91_ComparatorNullsFirstLastReversed(t *testing.T) {
	t.Parallel()

	// nullsFirst reversed: nulls must sort LAST.
	res, err := Eval(nil, `def xs = [null, 2, 1]; xs.sort(Comparator.nullsFirst(Comparator.naturalOrder()).reversed()); return xs;`, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got, ok := res.([]any)
	if !ok || len(got) != 3 {
		t.Fatalf("unexpected result: %#v", res)
	}
	if got[0] != int64(2) || got[1] != int64(1) || got[2] != nil {
		t.Fatalf("nullsFirst().reversed() wrong order: got %#v, want [2 1 <nil>]", got)
	}

	// nullsLast reversed: nulls must sort FIRST.
	res2, err := Eval(nil, `def xs = [1, 2, null]; xs.sort(Comparator.nullsLast(Comparator.naturalOrder()).reversed()); return xs;`, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got2, ok := res2.([]any)
	if !ok || len(got2) != 3 {
		t.Fatalf("unexpected result: %#v", res2)
	}
	if got2[0] != nil || got2[1] != int64(2) || got2[2] != int64(1) {
		t.Fatalf("nullsLast().reversed() wrong order: got %#v, want [<nil> 2 1]", got2)
	}
}

func TestRound91_ISOFormattersPreserveFractionalSeconds(t *testing.T) {
	t.Parallel()

	if got := resolveDateTimeFormatterLayoutPainless("ISO_LOCAL_TIME"); got != "15:04:05.999999999" {
		t.Fatalf("ISO_LOCAL_TIME layout = %q, want 15:04:05.999999999", got)
	}
	if got := resolveDateTimeFormatterLayoutPainless("ISO_OFFSET_TIME"); got != "15:04:05.999999999Z07:00" {
		t.Fatalf("ISO_OFFSET_TIME layout = %q, want 15:04:05.999999999Z07:00", got)
	}
	if got := resolveDateTimeFormatterLayoutPainless("ISO_LOCAL_DATE_TIME"); got != "2006-01-02T15:04:05.999999999" {
		t.Fatalf("ISO_LOCAL_DATE_TIME layout = %q, want 2006-01-02T15:04:05.999999999", got)
	}

	// Verify constants in Eval match too.
	res, err := Eval(nil, `return [DateTimeFormatter.ISO_LOCAL_DATE_TIME, DateTimeFormatter.ISO_OFFSET_TIME, DateTimeFormatter.ISO_LOCAL_TIME];`, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	arr, ok := res.([]any)
	if !ok || len(arr) != 3 {
		t.Fatalf("unexpected result: %#v", res)
	}
	if arr[0] != "2006-01-02T15:04:05.999999999" || arr[1] != "15:04:05.999999999Z07:00" || arr[2] != "15:04:05.999999999" {
		t.Fatalf("unexpected DateTimeFormatter constants: %#v", arr)
	}

	// Verify formatting preserves fractional seconds.
	otRes, err := Eval(nil, `return OffsetTime.parse("10:15:30.123+02:00").format(DateTimeFormatter.ISO_OFFSET_TIME);`, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected OffsetTime error: %v", err)
	}
	if otRes != "10:15:30.123+02:00" {
		t.Fatalf("OffsetTime ISO_OFFSET_TIME = %v, want 10:15:30.123+02:00", otRes)
	}
}

func TestRound91_PeriodBetweenPropagatesErrorsAndUsesClampedHelper(t *testing.T) {
	t.Parallel()

	// Error in first or second argument must propagate instead of being swallowed.
	if _, err := Eval(nil, `return Period.between(Integer.parseInt("bad"), LocalDate.parse("2024-01-01"));`, map[string]any{}); err == nil {
		t.Fatal("expected error in first arg of Period.between to propagate")
	}
	if _, err := Eval(nil, `return Period.between(LocalDate.parse("2024-01-01"), Integer.parseInt("bad"));`, map[string]any{}); err == nil {
		t.Fatal("expected error in second arg of Period.between to propagate")
	}

	// End-of-month negative period parity (delegates to evalLocalDateUntilPeriodPainless).
	res, err := Eval(nil, `return Period.between(LocalDate.parse("2024-03-01"), LocalDate.parse("2024-01-31")).toString();`, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := evalLocalDateUntilPeriodPainless("2024-03-01", "2024-01-31").String()
	if res != want {
		t.Fatalf("Period.between = %v, want %v", res, want)
	}
}

func TestRound91_BooleanParseBooleanNoTrim(t *testing.T) {
	t.Parallel()

	tests := []struct {
		expr string
		want bool
	}{
		{`Boolean.parseBoolean("true")`, true},
		{`Boolean.parseBoolean("TRUE")`, true},
		{`Boolean.parseBoolean(" true ")`, false},
		{`Boolean.parseBoolean("true ")`, false},
		{`Boolean.parseBoolean(" true")`, false},
		{`Boolean.valueOf(" true ")`, false},
		{`Boolean.valueOf("TrUe")`, true},
		{`Boolean.valueOf(true)`, true},
	}
	for _, tc := range tests {
		got, err := Eval(nil, `return `+tc.expr+`;`, map[string]any{})
		if err != nil {
			t.Fatalf("%s returned error: %v", tc.expr, err)
		}
		if got != tc.want {
			t.Fatalf("%s = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

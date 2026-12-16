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

func TestRound79_Painless_RegexWhitespace_And_DateTimeFormatterJavaPattern(t *testing.T) {
	t.Parallel()

	// 1. Regex find (=~) and exact match (==~) on string patterns preserve leading/trailing whitespace.
	v, err := Eval(map[string]any{}, `
		boolean findSpaced = ("  foo  " =~ " foo ");
		boolean findTrimmedOnly = ("foo" =~ " foo ");
		boolean fullSpacedMatch = ("\tbar\n" ==~ "\tbar\n");
		boolean fullUnspacedMismatch = ("bar" ==~ "\tbar\n");
		boolean rawLitStillWorks = ("hello" =~ /hello/);
		return findSpaced + "|" + findTrimmedOnly + "|" + fullSpacedMatch + "|" + fullUnspacedMismatch + "|" + rawLitStillWorks;
	`, nil)
	if err != nil {
		t.Fatalf("whitespace regex eval failed: %v", err)
	}
	if got, _ := v.(string); got != "true|false|true|false|true" {
		t.Fatalf("unexpected whitespace regex match result: %q", got)
	}

	// 2. DateTimeFormatter.ofPattern translates Java patterns even when literals/tokens contain "01", "02", "15", or "PM".
	dtVal, err := Eval(map[string]any{}, `
		def zdt = ZonedDateTime.parse("2026-03-09T14:05:06Z");
		def a = zdt.format(DateTimeFormatter.ofPattern("yyyy/MM/dd '01'"));
		def b = zdt.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm '02'"));
		def c = zdt.format(DateTimeFormatter.ofPattern("yyyy-MM-dd '15'"));
		return a + "|" + b + "|" + c;
	`, nil)
	if err != nil {
		t.Fatalf("DateTimeFormatter.ofPattern eval failed: %v", err)
	}
	if got, _ := dtVal.(string); got != "2026/03/09 03|2026-03-09 14:05 09|2026-03-09 14" {
		t.Fatalf("expected Java pattern translation instead of Go layout bypass, got %q", got)
	}
	if _, pmErr := Eval(map[string]any{}, `DateTimeFormatter.ofPattern("PM");`, nil); pmErr == nil || !strings.Contains(pmErr.Error(), "Unknown pattern letter: P") {
		t.Fatalf("expected Java pattern validation error for \"PM\", got %v", pmErr)
	}
}

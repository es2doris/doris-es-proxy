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

package analysis

import (
	"testing"
)

func TestRound95_KStemNonASCIIGuard(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"running", "run"},
		{"cafés", "cafés"},
		{"résumés", "résumés"},
		{"über", "über"},
		{"Running", "Running"},
		{"test_ing", "test_ing"},
		{"mice", "mouse"},
	}
	for _, tc := range cases {
		if got := stemKStem(tc.in); got != tc.want {
			t.Errorf("stemKStem(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRound95_GermanUmlautReplacerHoisted(t *testing.T) {
	t.Parallel()
	if germanUmlautReplacer == nil {
		t.Fatal("expected package-level germanUmlautReplacer")
	}
	if got := stemGerman("Häuser"); got != "Haus" {
		t.Fatalf("stemGerman(Häuser) = %q, want %q", got, "Haus")
	}
	if got := stemGerman("große"); got != "gross" {
		t.Fatalf("stemGerman(große) = %q, want %q", got, "gross")
	}
}

func TestRound95_DecompounderTurkishDottedI(t *testing.T) {
	t.Parallel()
	budget := newTokenStreamBudget(100)
	dict := map[string]bool{"haus": true, "ihaus": true}
	toks := []Token{{Term: "İHAUS", StartOffset: 0, EndOffset: len("İHAUS"), Position: 0}}
	out, err := applyDecompounder(toks, dict, 2, 2, 16, false, budget)
	if err != nil {
		t.Fatalf("applyDecompounder err: %v", err)
	}
	foundHaus := false
	for _, tk := range out {
		if tk.Term == "HAUS" {
			foundHaus = true
		}
	}
	if !foundHaus {
		t.Fatalf("expected decompounder to emit HAUS from İHAUS, got %+v", out)
	}
}

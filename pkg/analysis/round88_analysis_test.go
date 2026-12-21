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

func TestRound88_DelimitedPayloadAndTermFreqSplitFirstIndex(t *testing.T) {
	t.Parallel()

	dp, err := buildTokenFilter("dp", "delimited_payload", map[string]any{"encoding": "identity", "delimiter": "|"}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("build delimited_payload failed: %v", err)
	}
	out, err := dp.apply([]Token{{Term: "foo|bar|baz", Position: 0}}, newTokenStreamBudget(100))
	if err != nil {
		t.Fatalf("delimited_payload apply failed: %v", err)
	}
	if len(out) != 1 || out[0].Term != "foo" || string(out[0].Payload) != "bar|baz" {
		t.Fatalf("expected term=foo payload=bar|baz, got %+v (payload=%q)", out, string(out[0].Payload))
	}

	dtf, err := buildTokenFilter("dtf", "delimited_term_freq", map[string]any{"delimiter": "|"}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("build delimited_term_freq failed: %v", err)
	}
	if _, err := dtf.apply([]Token{{Term: "foo|2|3", Position: 0}}, newTokenStreamBudget(100)); err == nil {
		t.Fatalf("expected delimited_term_freq to reject foo|2|3 with invalid term frequency 2|3")
	}
}

func TestRound88_ShingleSamePositionGroupingAndNoDrift(t *testing.T) {
	t.Parallel()

	in := []Token{
		{Term: "cafe", StartOffset: 0, EndOffset: 4, Position: 0, PositionLength: 1},
		{Term: "café", StartOffset: 0, EndOffset: 4, Position: 0, PositionLength: 1},
		{Term: "bar", StartOffset: 5, EndOffset: 8, Position: 1, PositionLength: 1},
		{Term: "baz", StartOffset: 20, EndOffset: 23, Position: 10, PositionLength: 1},
	}
	out, err := applyShingleFilter(in, 2, 2, true, false, " ", "_", newTokenStreamBudget(100))
	if err != nil {
		t.Fatalf("applyShingleFilter failed: %v", err)
	}
	posByTerm := make(map[string]int, len(out))
	for _, tok := range out {
		if tok.Term == "cafe café" {
			t.Fatalf("unexpected cross-synonym shingle %q in output: %+v", tok.Term, out)
		}
		posByTerm[tok.Term] = tok.Position
	}
	if posByTerm["cafe"] != 0 || posByTerm["café"] != 0 {
		t.Fatalf("expected synonyms at position 0, got %+v", posByTerm)
	}
	if posByTerm["bar"] != 1 {
		t.Fatalf("expected 'bar' at position 1 without drift, got %+v", posByTerm)
	}
	if posByTerm["cafe bar"] != 0 || posByTerm["café bar"] != 0 {
		t.Fatalf("expected both synonym bigrams at position 0, got %+v", posByTerm)
	}
	if posByTerm["baz"] != 10 {
		t.Fatalf("expected 'baz' at original position 10 after clamped gap, got %+v", posByTerm)
	}
}

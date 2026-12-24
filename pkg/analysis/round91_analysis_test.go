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

func TestRound91_KeywordMarkerPatternUnanchored(t *testing.T) {
	t.Parallel()

	tf, err := buildTokenFilter("km", "keyword_marker", map[string]any{
		"keywords_pattern": "bar",
	}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("buildTokenFilter failed: %v", err)
	}
	got, err := tf.apply([]Token{{Term: "foobarbaz"}, {Term: "baz"}, {Term: "FOOBAR"}}, newTokenStreamBudget(100))
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if !got[0].Keyword {
		t.Fatalf("expected unanchored substring match 'bar' inside 'foobarbaz' to mark keyword: %+v", got[0])
	}
	if got[1].Keyword {
		t.Fatalf("expected 'baz' not to be marked keyword: %+v", got[1])
	}
	if got[2].Keyword {
		t.Fatalf("expected case-sensitive 'FOOBAR' not to match 'bar': %+v", got[2])
	}

	// Anchored pattern still works when explicitly anchored.
	tfAnch, err := buildTokenFilter("km_anch", "keyword_marker", map[string]any{
		"keywords_pattern": "^bar$",
		"ignore_case":      true,
	}, false, filterBuildContext{})
	if err != nil {
		t.Fatalf("buildTokenFilter anchored failed: %v", err)
	}
	gotAnch, err := tfAnch.apply([]Token{{Term: "foobar"}, {Term: "BAR"}}, newTokenStreamBudget(100))
	if err != nil {
		t.Fatalf("apply anchored failed: %v", err)
	}
	if gotAnch[0].Keyword || !gotAnch[1].Keyword {
		t.Fatalf("unexpected anchored keyword_marker results: %+v", gotAnch)
	}
}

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

func TestRound89CovTopup_Analysis(t *testing.T) {
	t.Parallel()

	t.Run("path_hierarchy_single_delim_and_skip", func(t *testing.T) {
		t.Parallel()
		tok0, err := buildTokenizer("ph0", "path_hierarchy", map[string]any{"delimiter": "/"}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if toks, err := tok0.tokenize(newCharStream("/", 0), 0, newTokenStreamBudget(64)); err != nil || len(toks) == 0 {
			t.Fatalf("expected token for single '/': %+v err=%v", toks, err)
		}
		tokSkip, err := buildTokenizer("phs", "path_hierarchy", map[string]any{"delimiter": "/", "skip": 1}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if toks, err := tokSkip.tokenize(newCharStream("/", 0), 0, newTokenStreamBudget(64)); err != nil || toks != nil {
			t.Fatalf("expected nil tokens when skip>=len(spans): %+v err=%v", toks, err)
		}
		if _, err := tokSkip.tokenize(newCharStream("/a/b", 0), 0, newTokenStreamBudget(64)); err != nil {
			t.Fatalf("unexpected error for /a/b with skip=1: %v", err)
		}
	})

	t.Run("dictionary_decompounder_lowercase_rune_expansion", func(t *testing.T) {
		t.Parallel()
		f, err := buildCompoundTokenFilter("dd", "dictionary_decompounder", map[string]any{
			"word_list": []any{"foo", "bar"},
		}, filterBuildContext{})
		if err != nil {
			t.Fatal(err)
		}
		// U+0130 ('İ') lowercases to 'i' + U+0307 (1 rune -> 2 runes).
		if _, err := f.apply([]Token{{Term: "İfoobar", Position: 0, EndOffset: 7}}, newTokenStreamBudget(64)); err != nil {
			t.Fatalf("unexpected error on rune-expanding lowercase: %v", err)
		}
	})
}

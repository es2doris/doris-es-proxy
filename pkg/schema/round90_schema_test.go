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

package schema

import "testing"

func TestRound90_LockFreeGlobAndDotIndexScanning(t *testing.T) {
	t.Parallel()

	t.Run("glob_matches_newlines_unicode_and_meta", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			pat, cand string
			want      bool
		}{
			{"*", "a\nb\nc", true},
			{"a*c", "a\nb\nc", true},
			{"a?c", "a\nc", true},
			{"a?c", "aé" + "c", true},
			{"a?c", "ac", false},
			{"a**b**c", "aXXbYYc", true},
			{"a[b", "a[b", true},
			{"a(b)", "a(b)", true},
			{"", "anything", false},
			{"foo_*", "foo_bar", true},
			{"foo_*", "bar_foo", false},
			{"a*b", "ab", true},
			{"a*b", "axbxb", true},
			{"a*b", "axbc", false},
		}
		for _, tc := range cases {
			if got := matchSourceFilterGlob(tc.pat, tc.cand); got != tc.want {
				t.Fatalf("matchSourceFilterGlob(%q, %q) = %v, want %v", tc.pat, tc.cand, got, tc.want)
			}
		}
	})

	t.Run("source_path_matches_patterns_dot_index", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			fullPath string
			patterns []string
			wantDir  bool
			wantAnc  bool
		}{
			{"a.b", []string{"a.b"}, true, true},
			{"a.b.c", []string{"a.b"}, true, true},
			{"a", []string{"a.b.c"}, false, true},
			{"a.b", []string{"a.b.c"}, false, true},
			{"a.c", []string{"a.b.c"}, false, false},
			{"a", []string{"a.*"}, false, true},
			{"a.x", []string{"a.*"}, true, true},
			{"ab", []string{"a.b"}, false, false},
			{"a.b.c", []string{"  ", ""}, false, false},
			{"a.b", []string{"a.c", "a.b.d"}, false, true},
		}
		for _, tc := range cases {
			gotDir, gotAnc := sourcePathMatchesPatterns(tc.fullPath, tc.patterns)
			if gotDir != tc.wantDir || gotAnc != tc.wantAnc {
				t.Fatalf("sourcePathMatchesPatterns(%q, %v) = (%v, %v), want (%v, %v)",
					tc.fullPath, tc.patterns, gotDir, gotAnc, tc.wantDir, tc.wantAnc)
			}
		}
	})

	t.Run("dynamic_template_regex_vs_glob", func(t *testing.T) {
		t.Parallel()
		if !matchDynamicTemplatePattern("log_*", "log_line1\nline2", "wildcard") {
			t.Fatal("expected glob dynamic template to match newline")
		}
		if !matchDynamicTemplatePattern("a?b", "a界b", "") {
			t.Fatal("expected glob '?' to match multi-byte rune")
		}
		if !matchDynamicTemplatePattern("^log_[0-9]+$", "log_42", "regex") {
			t.Fatal("expected regex dynamic template to match")
		}
		if matchDynamicTemplatePattern("[invalid", "log_42", "regex") {
			t.Fatal("expected invalid regex dynamic template to return false")
		}
		if !matchDynamicTemplatePattern("", "anything", "wildcard") {
			t.Fatal("expected empty pattern to match everything")
		}
	})
}

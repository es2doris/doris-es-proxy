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
	"regexp"
	"testing"
)

func FuzzRound86_PatternReplaceCharFilterFlags(f *testing.F) {
	f.Add("foo", "UNICODE_CASE", "FOO")
	f.Add("[a-z]+", "CASE_INSENSITIVE|UNICODE_CASE", "ABC")
	f.Add("(", "MULTILINE|DOTALL", "abc")
	f.Add("([a-z]+)-([0-9]+)", "CASE_INSENSITIVE", "unmatched-token")
	f.Add("bar", "CASE_INSENSITIVE", "foobarbaz")
	f.Add("^run", "", "running")
	f.Add(`\ foo\ `, "", `bar\\ `)

	f.Fuzz(func(t *testing.T, pattern, flags, input string) {
		if len(pattern) > 128 || len(flags) > 64 || len(input) > 256 {
			return
		}
		if re, err := compileJavaRegex(pattern, flags); err == nil && re != nil {
			_ = re.ReplaceAllString(input, "X")
			_, _ = applyPatternCapture([]Token{{Term: input}}, []*regexp.Regexp{re}, false, newTokenStreamBudget(1024))
		}
		if km, err := buildTokenFilter("fuzz_km", "keyword_marker", map[string]any{
			"keywords_pattern": pattern,
			"ignore_case":      flags != "",
		}, false, filterBuildContext{}); err == nil && km != nil {
			_, _ = km.apply([]Token{{Term: input}}, newTokenStreamBudget(1024))
		}
		// Round 93: exercise unescaped-whitespace trimming in parseMappingRules and WordNet escaping.
		_, _ = parseMappingRules([]string{pattern + " => " + input})
		_ = trimUnescapedSpace(pattern)
		_, _ = compileWordNetSynonyms([]string{
			`s(100000001,1,'` + pattern + `',n,1,0).`,
			`s(100000001,2,'` + input + `',n,1,0).`,
		}, true, true, func(s string) ([]string, error) {
			if s == "" {
				return nil, nil
			}
			return []string{s}, nil
		})
	})
}

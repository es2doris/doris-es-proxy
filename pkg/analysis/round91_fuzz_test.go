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

func FuzzRound91_WordDelimiterGraphBitmaskAndLuceneCaseSensitiveWildcard(f *testing.F) {
	f.Add("PowerShot2000-XL", "bar", true, false)
	f.Add("camelCase_v2.1", "foo.*", false, true)
	f.Add("foo-bar_baz", "^[a-z]+", true, true)
	f.Add("αβγ-ΔΕΖ", "βγ", false, false)
	f.Add("Ｈｅｌｌｏ　Ｗｏｒｌｄ\u0301\u093c", "hello", true, false)
	f.Add("café\u0301\u064e\u3099", "cafe", false, true)

	f.Fuzz(func(_ *testing.T, input, pattern string, flagA, flagB bool) {
		if len(input) > 256 || len(pattern) > 128 {
			return
		}
		_, _ = foldASCII(input)
		if wd, err := buildTokenFilter("wdg", "word_delimiter_graph", map[string]any{
			"generate_word_parts":   flagA,
			"generate_number_parts": flagB,
			"catenate_words":        flagA && flagB,
			"catenate_numbers":      flagA && !flagB,
			"catenate_all":          !flagA && flagB,
			"split_on_case_change":  flagA,
			"split_on_numerics":     flagB,
			"preserve_original":     !flagA,
		}, false, filterBuildContext{}); err == nil && wd != nil {
			_, _ = wd.apply([]Token{{Term: input}}, newTokenStreamBudget(1024))
		}
		if km, err := buildTokenFilter("km", "keyword_marker", map[string]any{
			"keywords_pattern": pattern,
			"ignore_case":      flagA,
		}, false, filterBuildContext{}); err == nil && km != nil {
			_, _ = km.apply([]Token{{Term: input}}, newTokenStreamBudget(1024))
		}
	})
}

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

package saferegex

import (
	"testing"
)

func FuzzRound85_SafeRegexValidationAndCompile(f *testing.F) {
	f.Add("^[a-z0-9_]+$", "hello_123", 128)
	f.Add("(a{1,5}){1,5}", "aaaaa", 64)
	f.Add("(a{1000}){1000}", "a", 256)
	f.Add("((((a))))", "a", 16)
	f.Add("(?i)(?:foo|bar)*$", "FOOBAR", 512)
	f.Fuzz(func(t *testing.T, pattern, input string, maxLen int) {
		if len(pattern) > 512 {
			pattern = pattern[:512]
		}
		if len(input) > 256 {
			input = input[:256]
		}
		if maxLen < 0 {
			maxLen = 0
		}
		if maxLen > DefaultMaxPatternLen {
			maxLen = DefaultMaxPatternLen
		}
		err := ValidateSyntax(pattern, maxLen)
		re, cErr := CompileWithLimit(pattern, maxLen)
		if (err == nil) != (cErr == nil) {
			if len(pattern) <= maxLen || maxLen == 0 {
				t.Fatalf("ValidateSyntax (%v) disagreed with CompileWithLimit (%v) for %q", err, cErr, pattern)
			}
		}
		if re != nil {
			_ = re.MatchString(input)
		}
	})
}

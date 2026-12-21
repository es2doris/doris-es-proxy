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

func FuzzRound88_PatternCaptureConditionAndCharFilterPipeline(f *testing.F) {
	f.Add("foo|bar|baz", "(\\w+)", "$1", true)
	f.Add("a b c d", "(a|b)", "X", false)
	f.Add("cafe café", "^", "_", true)
	f.Add("", "(.*)", "$0", false)

	f.Fuzz(func(t *testing.T, text, pattern, repl string, preserveOrig bool) {
		if len(text) > 128 || len(pattern) > 64 || len(repl) > 32 {
			return
		}
		if cf, err := buildCharFilter("pr", "pattern_replace", map[string]any{
			"pattern":     pattern,
			"replacement": repl,
		}, Options{}); err == nil && cf != nil {
			if outCS, cfErr := cf.apply(newCharStream(text, 0)); cfErr == nil {
				text = string(outCS.runes)
			}
		}
		pc, err := buildTokenFilter("pc", "pattern_capture", map[string]any{
			"patterns":          []any{pattern},
			"preserve_original": preserveOrig,
		}, false, filterBuildContext{})
		if err != nil {
			return
		}
		dp, err := buildTokenFilter("dp", "delimited_payload", map[string]any{
			"delimiter": "|",
			"encoding":  "identity",
		}, false, filterBuildContext{})
		if err != nil {
			return
		}
		budget := newTokenStreamBudget(512)
		toks, err := pc.apply([]Token{{Term: text, Position: 0, EndOffset: len(text)}}, budget)
		if err != nil {
			return
		}
		out, err := dp.apply(toks, budget)
		if err == nil && len(out) > 10000 {
			t.Fatalf("unexpected token blowup: %d tokens for %q", len(out), text)
		}
	})
}

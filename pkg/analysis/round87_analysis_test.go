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
	"reflect"
	"testing"
)

func TestRound87_PatternCaptureEmitsUnmatchedWhenPreserveOriginalFalse(t *testing.T) {
	t.Parallel()

	resp, err := Analyze(AnalyzeRequest{
		Text:      []string{"hello foo@bar"},
		Tokenizer: "whitespace",
		Filter: []any{
			map[string]any{
				"type":              "pattern_capture",
				"preserve_original": false,
				"patterns":          []any{"([^@]+)@([^@]+)"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Analyze(pattern_capture) failed: %v", err)
	}
	got := extractTerms(resp)
	want := []string{"hello", "foo", "bar"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pattern_capture terms = %v, want %v", got, want)
	}

	// Empty-only capture group must also emit the original token when preserve_original is false.
	respEmpty, err := Analyze(AnalyzeRequest{
		Text:      []string{"hello"},
		Tokenizer: "whitespace",
		Filter: []any{
			map[string]any{
				"type":              "pattern_capture",
				"preserve_original": false,
				"patterns":          []any{"(x*)"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Analyze(pattern_capture empty group) failed: %v", err)
	}
	if gotEmpty := extractTerms(respEmpty); !reflect.DeepEqual(gotEmpty, []string{"hello"}) {
		t.Fatalf("pattern_capture empty group terms = %v, want [hello]", gotEmpty)
	}
}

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
	"strings"
	"testing"
)

func TestRound73_MLAnalyzersAndFirstLineCharFilter(t *testing.T) {
	t.Parallel()

	// first_line_with_letters char_filter with \r\n, \r, \n, and all-numeric input
	resCR, err := Analyze(AnalyzeRequest{
		CharFilter: []any{"first_line_with_letters"},
		Tokenizer:  "keyword",
		Text:       []string{"12345\r\n98765\nHello World\r\nSecond Line"},
	})
	if err != nil || len(resCR.Tokens) != 1 || resCR.Tokens[0].Token != "Hello World" {
		t.Fatalf("expected Hello World after skipping numeric lines, got %+v err=%v", resCR, err)
	}
	resCR2, err := Analyze(AnalyzeRequest{
		CharFilter: []any{"first_line_with_letters"},
		Tokenizer:  "keyword",
		Text:       []string{"12345\r67890\n   "},
	})
	if err != nil || len(resCR2.Tokens) != 0 {
		t.Fatalf("expected empty tokens for no-letter input, got %+v err=%v", resCR2, err)
	}

	// ml_standard & ml_classic across URLs, Windows paths, Unix paths, emails, IPs, hex, combined marks
	samples := []string{
		"Visit https://example.com:8443/v1/query?a=1&b=2#sec or ftp://files.example.org/a.txt",
		`Read C:\Windows\System32\drivers\etc\hosts and /var/log/doris/fe.log then alert admin@example.com`,
		"Host 10.0.0.1 failed hex DEADBEEF 123456 with foo_bar-baz.qux café\u0301",
		"user@sub.example.org / single slash only",
	}
	for _, tok := range []string{"ml_standard", "ml_classic"} {
		for _, txt := range samples {
			res, aErr := Analyze(AnalyzeRequest{
				Tokenizer: tok,
				Text:      []string{txt},
			})
			if aErr != nil {
				t.Fatalf("Analyze(%s) failed on %q: %v", tok, txt, aErr)
			}
			if len(res.Tokens) == 0 {
				t.Fatalf("expected tokens for (%s) %q", tok, txt)
			}
		}
	}

	// Token length cap inside ml_standard
	hugeWord := strings.Repeat("a", MaxTokenTermBytes+10)
	if _, err := Analyze(AnalyzeRequest{Tokenizer: "ml_standard", Text: []string{hugeWord}}); err == nil {
		t.Fatalf("expected MaxTokenTermBytes error for oversized ml_standard token")
	}
}

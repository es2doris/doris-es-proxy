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

import "testing"

var mlTestStopwords = []any{
	"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
	"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun",
	"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December",
	"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
	"GMT", "UTC",
}

func TestMLClassicAndStandardAnalyzers(t *testing.T) {
	t.Parallel()
	logLine := "[elasticsearch] [2017-12-13T10:46:30,816][INFO ][o.e.c.m.MetadataCreateIndexService] [node-0] [.watcher-history-7-2017.12.13] creating index, cause [auto(bulk api)], templates [.watch-history-7], shards [1]/[1], mappings [doc]"

	classicResp, err := Analyze(AnalyzeRequest{
		Tokenizer: "ml_classic",
		Filter:    []any{map[string]any{"type": "stop", "stopwords": mlTestStopwords}},
		Text:      []string{logLine},
	})
	if err != nil {
		t.Fatalf("ml_classic analyze failed: %v", err)
	}
	wantClassic := []TokenOut{
		{Token: "elasticsearch", StartOffset: 1, EndOffset: 14, Position: 0},
		{Token: "INFO", StartOffset: 42, EndOffset: 46, Position: 5},
		{Token: "o.e.c.m.MetadataCreateIndexService", StartOffset: 49, EndOffset: 83, Position: 6},
		{Token: "node-0", StartOffset: 86, EndOffset: 92, Position: 7},
		{Token: "watcher-history-7-2017.12.13", StartOffset: 96, EndOffset: 124, Position: 8},
		{Token: "creating", StartOffset: 126, EndOffset: 134, Position: 9},
		{Token: "index", StartOffset: 135, EndOffset: 140, Position: 10},
		{Token: "cause", StartOffset: 142, EndOffset: 147, Position: 11},
		{Token: "auto", StartOffset: 149, EndOffset: 153, Position: 12},
		{Token: "bulk", StartOffset: 154, EndOffset: 158, Position: 13},
		{Token: "api", StartOffset: 159, EndOffset: 162, Position: 14},
		{Token: "templates", StartOffset: 166, EndOffset: 175, Position: 15},
		{Token: "watch-history-7", StartOffset: 178, EndOffset: 193, Position: 16},
		{Token: "shards", StartOffset: 196, EndOffset: 202, Position: 17},
		{Token: "mappings", StartOffset: 212, EndOffset: 220, Position: 20},
		{Token: "doc", StartOffset: 222, EndOffset: 225, Position: 21},
	}
	assertTokensMatch(t, "ml_classic", classicResp.Tokens, wantClassic)

	stdResp, err := Analyze(AnalyzeRequest{
		CharFilter: []any{"first_line_with_letters"},
		Tokenizer:  "ml_standard",
		Filter:     []any{map[string]any{"type": "stop", "stopwords": mlTestStopwords}},
		Text:       []string{logLine},
	})
	if err != nil {
		t.Fatalf("ml_standard analyze failed: %v", err)
	}
	wantStd := append([]TokenOut(nil), wantClassic...)
	wantStd[14].Position = 21
	wantStd[15].Position = 22
	assertTokensMatch(t, "ml_standard", stdResp.Tokens, wantStd)

	// Multiline with blank lines & strange lines without letters
	multiResp, err := Analyze(AnalyzeRequest{
		CharFilter: []any{"first_line_with_letters"},
		Tokenizer:  "ml_standard",
		Filter:     []any{map[string]any{"type": "stop", "stopwords": mlTestStopwords}},
		Text: []string{
			"   \nfirst line\nsecond line",
			"   \nfirst line of second message\nsecond line of second message",
		},
	})
	if err != nil {
		t.Fatalf("ml_standard multiline failed: %v", err)
	}
	wantMulti := []TokenOut{
		{Token: "first", StartOffset: 4, EndOffset: 9, Position: 0},
		{Token: "line", StartOffset: 10, EndOffset: 26, Position: 1},
		{Token: "first", StartOffset: 31, EndOffset: 36, Position: 102},
		{Token: "line", StartOffset: 37, EndOffset: 41, Position: 103},
		{Token: "of", StartOffset: 42, EndOffset: 44, Position: 104},
		{Token: "second", StartOffset: 45, EndOffset: 51, Position: 105},
		{Token: "message", StartOffset: 52, EndOffset: 89, Position: 106},
	}
	assertTokensMatch(t, "ml_standard_multi", multiResp.Tokens, wantMulti)

	strangeResp, err := Analyze(AnalyzeRequest{
		CharFilter: []any{"first_line_with_letters"},
		Tokenizer:  "ml_standard",
		Filter:     []any{map[string]any{"type": "stop", "stopwords": mlTestStopwords}},
		Text: []string{
			"\n-----\nMay 27, 2021 @ 19:51:15.288 UTC log message one\n-----\n",
			"\n-----\nMay 27, 2021 @ 19:52:25.288 UTC log message two\n-----\n",
		},
	})
	if err != nil {
		t.Fatalf("ml_standard strange lines failed: %v", err)
	}
	wantStrange := []TokenOut{
		{Token: "log", StartOffset: 39, EndOffset: 42, Position: 7},
		{Token: "message", StartOffset: 43, EndOffset: 50, Position: 8},
		{Token: "one", StartOffset: 51, EndOffset: 61, Position: 9},
		{Token: "log", StartOffset: 101, EndOffset: 104, Position: 117},
		{Token: "message", StartOffset: 105, EndOffset: 112, Position: 118},
		{Token: "two", StartOffset: 113, EndOffset: 123, Position: 119},
	}
	assertTokensMatch(t, "ml_standard_strange", strangeResp.Tokens, wantStrange)
}

func assertTokensMatch(t *testing.T, label string, got, want []TokenOut) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: len(got)=%d, want=%d\ngot=%+v", label, len(got), len(want), got)
	}
	for i := range want {
		if got[i].Token != want[i].Token ||
			got[i].StartOffset != want[i].StartOffset ||
			got[i].EndOffset != want[i].EndOffset ||
			got[i].Position != want[i].Position {
			t.Errorf("%s[%d]: got={token:%q start:%d end:%d pos:%d}, want={token:%q start:%d end:%d pos:%d}",
				label, i,
				got[i].Token, got[i].StartOffset, got[i].EndOffset, got[i].Position,
				want[i].Token, want[i].StartOffset, want[i].EndOffset, want[i].Position)
		}
	}
}

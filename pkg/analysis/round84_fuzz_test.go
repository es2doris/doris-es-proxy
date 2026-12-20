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

func FuzzRound84_AnalysisTokenizersAndFilters(f *testing.F) {
	f.Add("Hello Café World 123!", "standard")
	f.Add("foo_bar-baz.qux", "whitespace")
	f.Add("ElasticSearch Doris Proxy", "keyword")
	f.Add("naïve résumé über", "custom_edge")
	analyzers := []string{"standard", "whitespace", "keyword", "simple", "custom_edge"}
	cfg, _ := ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"en": map[string]any{"type": "edge_ngram", "min_gram": 1, "max_gram": 6},
			},
			"analyzer": map[string]any{
				"custom_edge": map[string]any{
					"tokenizer": "standard",
					"filter":    []any{"lowercase", "asciifolding", "en"},
				},
			},
		},
	}, Options{})
	f.Fuzz(func(t *testing.T, text, analyzer string) {
		if len(text) > 1024 {
			text = text[:1024]
		}
		if len(analyzer) > 32 {
			analyzer = analyzers[len(text)%len(analyzers)]
		}
		res, err := Analyze(AnalyzeRequest{Text: []string{text}, Analyzer: analyzer, Config: cfg})
		if err == nil {
			for i := 1; i < len(res.Tokens); i++ {
				if res.Tokens[i].Position < res.Tokens[i-1].Position {
					t.Fatalf("non-monotonic token positions: %d < %d", res.Tokens[i].Position, res.Tokens[i-1].Position)
				}
			}
		}
		_, _ = AnalyzeTokens(text, analyzer, cfg, Options{})
		_, _ = AnalyzeForQuery(text, analyzer, cfg, Options{})
	})
}

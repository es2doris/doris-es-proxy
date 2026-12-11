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
	"encoding/json"
	"testing"
)

func FuzzRound77AnalysisConfigJSON(f *testing.F) {
	f.Add(`{"index":{"analysis":{"analyzer":{"custom_an":{"type":"custom","tokenizer":"standard","filter":["lowercase","stop"]}}}}}`, "custom_an", "The Quick Brown Fox")
	f.Add(`{"settings":{"analysis":{"char_filter":{"map_cf":{"type":"mapping","mappings":["ph => f"]}},"tokenizer":{"edge_tok":{"type":"edge_ngram","min_gram":2,"max_gram":5}},"analyzer":{"a1":{"tokenizer":"edge_tok","char_filter":["map_cf"]}}}}}`, "a1", "philosophy")
	f.Add(`{"analysis":{"normalizer":{"norm_low":{"type":"custom","filter":["lowercase","asciifolding"]}}}}`, "standard", "Café Crème")

	f.Fuzz(func(t *testing.T, settingsJSON, analyzerName, text string) {
		if len(settingsJSON) > 4096 || len(analyzerName) > 128 || len(text) > 1024 {
			return
		}
		var raw map[string]any
		if json.Unmarshal([]byte(settingsJSON), &raw) != nil {
			raw = map[string]any{}
		}
		cfg, err := ParseIndexAnalysisConfig(raw, Options{})
		if err == nil && cfg != nil {
			_, _ = Analyze(AnalyzeRequest{
				Text:     []string{text},
				Analyzer: analyzerName,
				Config:   cfg,
			})
		}
	})
}

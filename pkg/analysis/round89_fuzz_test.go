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

func FuzzRound89_DelimitedPayloadTermFreqAndShingleGrouping(f *testing.F) {
	f.Add("router dog's-cat's", false, true, false)
	f.Add("O'Brien's 123-456", true, false, true)
	f.Add("alpha|1.5 beta|2.0", false, false, false)
	f.Add("wi-fi's v2.0", true, true, true)

	f.Fuzz(func(t *testing.T, text string, genWordParts, catWords, catAll bool) {
		if len(text) > 128 {
			return
		}
		bctx := filterBuildContext{}
		wd, err := buildTokenFilter("wd", "word_delimiter_graph", map[string]any{
			"generate_word_parts":   genWordParts,
			"generate_number_parts": genWordParts,
			"catenate_words":        catWords,
			"catenate_all":          catAll,
		}, false, bctx)
		if err != nil {
			return
		}
		dp, err := buildTokenFilter("dp", "delimited_payload", map[string]any{
			"delimiter": "|",
			"encoding":  "float",
		}, false, bctx)
		if err != nil {
			return
		}
		sh, err := buildTokenFilter("sh", "shingle", map[string]any{
			"min_shingle_size": 2,
			"max_shingle_size": 3,
		}, false, bctx)
		if err != nil {
			return
		}
		budget := newTokenStreamBudget(512)
		toks := []Token{{Term: text, Position: 0, EndOffset: len(text)}}
		out, err := wd.apply(toks, budget)
		if err != nil {
			return
		}
		out, err = dp.apply(out, budget)
		if err != nil {
			return
		}
		out, err = sh.apply(out, budget)
		if err == nil && len(out) > 10000 {
			t.Fatalf("unexpected token blowup: %d tokens for %q", len(out), text)
		}
	})
}

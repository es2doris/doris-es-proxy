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

func FuzzRound97_QueryTokenGraphAndPredicateScriptFilter(f *testing.F) {
	f.Add("quick brown fox", "token.term.length() > 3", 0, 1)
	f.Add("ny new york", "token.term.startsWith('n') && !token.term.isEmpty()", 0, 2)
	f.Add("a b c", "token.position >= 1 && params.minLen <= token.term.length()", 1, 1)
	f.Add("", "token.term == 'x'", 0, 1)

	f.Fuzz(func(t *testing.T, text, scriptSrc string, posInc, posLen int) {
		if len(text) > 256 {
			text = text[:256]
		}
		if len(scriptSrc) > 256 {
			scriptSrc = scriptSrc[:256]
		}
		if posInc < 0 || posInc > 5 {
			posInc = 1
		}
		if posLen < 1 || posLen > 5 {
			posLen = 1
		}

		toks, err := AnalyzeTokens(text, "standard", nil, Options{})
		if err == nil {
			if len(toks) > 0 {
				toks[0].PositionLength = posLen
				if posInc > 0 {
					toks[0].Position = posInc
				}
			}
			_ = BuildQueryTokenGraph(toks)
		}

		tok := &TokenContext{
			Term:              text,
			Position:          posInc,
			PositionIncrement: posInc,
			PositionLength:    posLen,
			StartOffset:       0,
			EndOffset:         len(text),
			Type:              "<ALPHANUM>",
		}
		script := map[string]any{
			"source": scriptSrc,
			"params": map[string]any{"minLen": 2},
		}
		_, _ = DefaultEvalPredicateScript(script, tok)
	})
}

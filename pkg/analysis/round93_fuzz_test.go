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

func FuzzRound93_FoldASCIICombiningMarksAndFullwidthNormalizers(f *testing.F) {
	f.Add("café naïve résumé")
	f.Add("ＡＢＣ１２３　ａｂｃ")
	f.Add("a\u0301e\u0308o\u0302\u0308")
	f.Add(`  \ foo\   =>  \ bar\  `)
	f.Add("ß Æ œ Ł ł")

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 512 {
			return
		}
		_, _ = foldASCII(input)
		_ = foldDecimalDigit(input)
		_ = foldCJKWidth(input)
		_, _ = NormalizeTerm(input, "lowercase", nil, Options{})
		_, _ = NormalizeTerm(input, "asciifolding", nil, Options{})
		_ = trimUnescapedSpace(input)
		_, _ = parseMappingRules([]string{input})
	})
}

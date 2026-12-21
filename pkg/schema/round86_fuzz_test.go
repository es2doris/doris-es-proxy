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

package schema

import (
	"strings"
	"testing"
)

func FuzzRound86_ShredderAllTextAndUnsignedLong(f *testing.F) {
	f.Add("hello", "world", 5)
	f.Add("", "longervalue", 3)
	f.Add("unicode-café", "x", 0)
	f.Add("abcdefg", "1234567890", 4)

	f.Fuzz(func(t *testing.T, v1, v2 string, ignoreAbove int) {
		if len(v1) > 256 || len(v2) > 256 {
			return
		}
		if ignoreAbove < 0 {
			ignoreAbove = 0
		}
		if ignoreAbove > 100 {
			ignoreAbove = 100
		}
		sch := &IndexSchema{
			Fields: map[string]FieldBinding{
				"a":    {ESType: "keyword", IgnoreAbove: ignoreAbove},
				"b.c":  {ESType: "text"},
				"flat": {ESType: "flattened", IgnoreAbove: ignoreAbove},
			},
		}
		var sb strings.Builder
		collectAllTextWithSchema(map[string]any{
			"a":    v1,
			"b":    map[string]any{"c": []any{v2, nil, 123}},
			"flat": map[string]any{"sub": v1, "nested": map[string]any{"leaf": v2}},
		}, sch, nil, &sb)
	})
}

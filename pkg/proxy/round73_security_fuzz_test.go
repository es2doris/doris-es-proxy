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

package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound73ESQLParamsParserAndMLResultsIndex(f *testing.F) {
	f.Add(`((((title == "a"))))`, `{"n":"val"}`, "shared")
	f.Add(strings.Repeat("NOT ", 75)+`k == 1`, `{"n":{"bad":1}}`, "../etc")
	f.Add(strings.Repeat("(", 80)+`k == "x"`+strings.Repeat(")", 80), `[1,2]`, ".ml-anomalies-ok")

	f.Fuzz(func(t *testing.T, expr, paramJSON, resIdx string) {
		if len(expr) > 4096 || len(paramJSON) > 1024 || len(resIdx) > 256 {
			return
		}
		p := &esqlPushdownParserR72{
			toks: tokenizeESQLExpr(expr),
			summary: esqlIndexFieldSummaryRound63{
				colTypes: map[string]string{"k": "keyword", "title": "keyword"},
			},
		}
		_, _ = p.parseWhereExpr()

		var paramVal any
		if json.Unmarshal([]byte(paramJSON), &paramVal) == nil {
			_ = validateESQLParamScalarR73(paramVal)
			formatted := formatESQLBoundLiteral(paramVal)
			if strings.Contains(formatted, "map[") {
				t.Fatalf("non-scalar leaked raw Go map syntax into ES|QL literal: %q", formatted)
			}
		}

		err := validateMLResultsIndexNameR73(resIdx)
		if err == nil && (strings.Contains(resIdx, "..") || strings.ContainsAny(resIdx, `*?\/,`)) {
			t.Fatalf("expected unsafe results_index_name %q to be rejected", resIdx)
		}
	})
}

func FuzzRound73HybridLinearDepthAndPPLCommands(f *testing.F) {
	f.Add(uint8(4), uint8(2), `search source=idx | where a = 1 | fields a`)
	f.Add(uint8(20), uint8(70), `search source=idx | ENRICH p ON a`)

	f.Fuzz(func(t *testing.T, depthRaw, widthRaw uint8, ppl string) {
		if len(ppl) > 2048 {
			return
		}
		depth := int(depthRaw % 20)
		width := int(widthRaw % 70)
		if width == 0 {
			width = 1
		}

		leaf := esast.Query{MatchAll: map[string]any{}}
		cur := &leaf
		for range depth {
			cur = &esast.Query{Hybrid: &esast.HybridQuerySpec{Queries: esast.QuerySlice{*cur}}}
		}
		err := validateHybridQueryDepthAndFanoutR73(cur)
		if depth >= maxHybridQueryDepthR73 && err == nil {
			t.Fatalf("expected hybrid depth >= %d (%d) to fail", maxHybridQueryDepthR73, depth)
		}

		clauses := make(esast.QuerySlice, width)
		for i := range clauses {
			clauses[i] = leaf
		}
		fanErr := validateHybridQueryDepthAndFanoutR73(&esast.Query{Hybrid: &esast.HybridQuerySpec{Queries: clauses}})
		if width > maxHybridQueryChildrenR73 && fanErr == nil {
			t.Fatalf("expected hybrid width %d > %d to fail", width, maxHybridQueryChildrenR73)
		}

		_, _, _ = translateOpenSearchPPLToESQLWithOffsetR88(ppl)
	})
}

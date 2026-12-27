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

package transpiler

import (
	"math"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func hasBalancedSQLParensR95(sql string) bool {
	inSingle := false
	inBacktick := false
	depth := 0
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if inSingle {
			if c == '\\' && i+1 < len(sql) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(sql) && sql[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return !inSingle && !inBacktick && depth == 0
}

func FuzzRound95_LuceneRegexpAngleBracketsPercentilesAndBoxplot(f *testing.F) {
	f.Add("<001-100>", "INTERVAL", "foo\x1fbar", 10.0, 50.0, 95.0, true)
	f.Add("item_<0-99>_(a|b)*", "ALL", "alpha\x1fbeta", 1.0, 2.5, 99.9, false)
	f.Add("<10-20>~<05-15>", "NONE", `x\x1fy`, -5.0, 0.0, 25.0, true)
	f.Add("[a-z]+<1-1000>", "COMPLEMENT", "plain text", 0.0, 100.0, 100.0, false)

	sc := schema.CompileIndexSchema("es_fuzz", "r95_tr_fuzz", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
			"val":  {Type: "double"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	f.Fuzz(func(t *testing.T, pattern, flags, queryText string, v1, v2, pct float64, es8Mode bool) {
		if len(pattern) > 128 || len(flags) > 32 || len(queryText) > 256 {
			return
		}
		if compiled, err := CompileLuceneRegexpToSQLPredicates(pattern, flags, es8Mode); err == nil && compiled != nil {
			sql, safeSQL, _ := compiled.ScalarSQL("`f__body`", false, false)
			for _, part := range []string{sql, safeSQL, compiled.ArrayElemSQL("_x")} {
				if part != "" {
					if !hasBalancedIdentifierBackticks(part) {
						t.Fatalf("unbalanced quotes/backticks from regexp %q: %s", pattern, part)
					}
					if !hasBalancedSQLParensR95(part) {
						t.Fatalf("unbalanced parens from regexp %q: %s", pattern, part)
					}
				}
			}
		}

		if !math.IsNaN(v1) && !math.IsInf(v1, 0) && !math.IsNaN(v2) && !math.IsInf(v2, 0) &&
			!math.IsNaN(pct) && !math.IsInf(pct, 0) && pct >= 0 && pct <= 100 {
			vals := []float64{v1, v2}
			_, _ = ComputeESPercentilesMode(vals, []float64{pct}, nil, es8Mode)
			bp := ComputeESBoxplotWithVersion(vals, 100, es8Mode)
			if bp.Min != nil && bp.Max != nil && *bp.Min > *bp.Max {
				t.Fatalf("boxplot invariant violated: min=%v > max=%v for %v", *bp.Min, *bp.Max, vals)
			}
		}

		req := &esast.SearchRequest{
			Query: &esast.Query{
				Match: map[string]esast.MatchEntry{
					"body": {Query: queryText},
				},
			},
		}
		if plan, err := tr.BuildSearchPlan(req); err == nil && plan != nil {
			if containsUnitSepR95(queryText) && (strings.Contains(plan.HitsSQL, " MATCH_") || strings.Contains(plan.HitsSQL, "SEARCH(")) {
				t.Fatalf("unit-sep query %q leaked MATCH_/SEARCH in HitsSQL: %s", queryText, plan.HitsSQL)
			}
			if !hasBalancedIdentifierBackticks(plan.HitsSQL) || !hasBalancedSQLParensR95(plan.HitsSQL) {
				t.Fatalf("unbalanced SQL in HitsSQL for %q: %s", queryText, plan.HitsSQL)
			}
		}
	})
}

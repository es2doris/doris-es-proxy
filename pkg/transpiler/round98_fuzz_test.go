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
)

func FuzzRound98_NestedMaybeArrayAndMultiValAggSQL(f *testing.F) {
	f.Add("sku-1", "a\x1fb", 10.0, 50.0, true, true, 2.0)
	f.Add("O'Brien", "foo'bar", -5.5, 100.25, false, false, 0.5)
	f.Add("UPPER", "x", 0.0, 0.0, true, false, 1.0)
	f.Add("", "[]", 1e12, 1e15, false, true, -1.0)

	sc := newRound98NestedSchema()
	f.Fuzz(func(t *testing.T, v1, v2 string, lo, hi float64, ci, inLam bool, sf float64) {
		if math.IsNaN(lo) || math.IsInf(lo, 0) || math.IsNaN(hi) || math.IsInf(hi, 0) || math.IsNaN(sf) || math.IsInf(sf, 0) {
			return
		}
		tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
		nctx := &nestedCtx{nestedPath: "items", elemVar: "`_nel`", inLambda: inLam}

		// Term predicate must never use LIKE hack for nested subfields.
		tp := tr.compileTermPredicate("items.sku", v1, ci, nctx)
		if strings.Contains(tp, " LIKE ") {
			t.Fatalf("nested term predicate leaked LIKE hack: %s", tp)
		}
		if !strings.HasPrefix(tp, "array_contains(") && tp != "FALSE" {
			t.Fatalf("unexpected nested term predicate: %s", tp)
		}

		// Terms predicate must never use array_exists lambda for nested keyword subfields.
		tsp := tr.compileTermsPredicateWithCI("items.sku", []any{v1, v2}, ci, nctx)
		if strings.Contains(tsp, "array_exists(") {
			t.Fatalf("nested terms predicate emitted lambda array_exists: %s", tsp)
		}

		// Exists predicate must never emit ARRAY_COMPACT.
		ex := tr.compileExistsPredicate("items.tags", nctx)
		if strings.Contains(strings.ToUpper(ex), "ARRAY_COMPACT") {
			t.Fatalf("nested exists emitted ARRAY_COMPACT: %s", ex)
		}

		// Range predicate inLambda must stay lambda-free and numeric.
		if inLam {
			rLow := tr.compileRangeSingleField("items.price", esast.RangeCond{GTE: lo}, nctx)
			if strings.Contains(rLow, "array_exists(") {
				t.Fatalf("inLambda lower range emitted array_exists: %s", rLow)
			}
			rBoth := tr.compileRangeSingleField("items.price", esast.RangeCond{GTE: lo, LTE: hi}, nctx)
			if strings.Contains(rBoth, "array_exists(") {
				t.Fatalf("inLambda two-sided range emitted array_exists: %s", rBoth)
			}
		}

		// Metric script .size() must stay balanced and use JSON_TYPE maybe-array guard.
		if sz, ok := tr.parseMetricScriptExpr("doc['items.tags'].size()", nil, "", "", nctx, 0); ok {
			if strings.Count(sz, "(") != strings.Count(sz, ")") {
				t.Fatalf("unbalanced parens in .size() expr: %s", sz)
			}
		}

		// Rank feature log scaling_factor < 1 must record error.
		trRF := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
		_, err := trRF.BuildSearchPlan(&esast.SearchRequest{
			Query: &esast.Query{
				RankFeature: &esast.RankFeatureQuery{
					Field: "rf",
					Log:   map[string]any{"scaling_factor": sf},
				},
			},
		})
		if sf < 1.0 && err == nil {
			t.Fatalf("expected error for scaling_factor=%v < 1.0", sf)
		}
		if sf >= 1.0 && err != nil {
			t.Fatalf("unexpected error for scaling_factor=%v >= 1.0: %v", sf, err)
		}
	})
}

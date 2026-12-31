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
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func newRound98NestedSchema() *schema.IndexSchema {
	boolTrue := true
	sc := schema.CompileIndexSchema("es_db", "r98_nested", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"rf":  {Type: "rank_feature"},
			"val": {Type: "double"},
			"wt":  {Type: "double"},
			"grp": {Type: "keyword"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"sku":    {Type: "keyword"},
					"name":   {Type: "keyword"},
					"tags":   {Type: "keyword"},
					"ver":    {Type: "version"},
					"price":  {Type: "double"},
					"qty":    {Type: "long"},
					"flag":   {Type: "boolean"},
					"active": {Type: "keyword", IgnoreMalformed: &boolTrue},
					"u_val":  {Type: "unsigned_long"},
				},
			},
		},
	})
	for _, f := range []string{"items.tags", "items.price", "items.qty", "items.u_val"} {
		b := sc.Fields[f]
		b.IsMultiValued = true
		sc.Fields[f] = b
	}
	return sc
}

func TestRound98_SchemaPrecomputedIgnoredFields(t *testing.T) {
	t.Parallel()
	tBool := true

	// 1. Minimal schema with no ignore rules.
	plain := schema.CompileIndexSchema("es_db", "r98_plain", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"count": {Type: "long"},
		},
	})
	if plain.CanProduceIgnoredFields || plain.HasShredderOnlyIgnoredRules || len(plain.IgnoredCheckFields) != 0 || len(plain.IgnoreAboveFields) != 0 {
		t.Fatalf("expected plain schema to have no ignored rules, got can=%v shred=%v check=%d above=%d",
			plain.CanProduceIgnoredFields, plain.HasShredderOnlyIgnoredRules, len(plain.IgnoredCheckFields), len(plain.IgnoreAboveFields))
	}

	// 2. ignore_above only: IgnoreAboveFields and IgnoredCheckFields populated, HasShredderOnlyIgnoredRules false.
	above := schema.CompileIndexSchema("es_db", "r98_above", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw": {Type: "keyword", IgnoreAbove: 64},
		},
	})
	if !above.CanProduceIgnoredFields || above.HasShredderOnlyIgnoredRules || len(above.IgnoreAboveFields) != 1 || len(above.IgnoredCheckFields) != 1 {
		t.Fatalf("unexpected ignore_above precomputed flags: can=%v shred=%v above=%d check=%d",
			above.CanProduceIgnoredFields, above.HasShredderOnlyIgnoredRules, len(above.IgnoreAboveFields), len(above.IgnoredCheckFields))
	}

	// 3. Shredder-only ignored rules across field types, enabled:false, dynamic:false, and DefaultIgnoreMalformed.
	cases := []struct {
		name string
		spec *esast.MappingSpec
		def  *bool
	}{
		{"ignore_malformed_field", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"n": {Type: "integer", IgnoreMalformed: &tBool}}}, nil},
		{"flattened", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"f": {Type: "flattened"}}}, nil},
		{"histogram", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"h": {Type: "histogram"}}}, nil},
		{"aggregate_metric_double", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"m": {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "max"}}}, nil},
		{"dense_vector", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"v": {Type: "dense_vector", Dims: 3}}}, nil},
		{"sparse_vector", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"sv": {Type: "sparse_vector"}}}, nil},
		{"enabled_false", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"raw": {Type: "object", Enabled: new(bool)}}}, nil},
		{"dynamic_false_root", &esast.MappingSpec{Dynamic: "false", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}}, nil},
		{"default_ignore_malformed", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}}, &tBool},
	}
	for _, tc := range cases {
		sc := schema.CompileIndexSchema("es_db", "r98_"+tc.name, tc.spec)
		if tc.def != nil {
			sc.CopyIndexMappingSettingsFrom(&schema.IndexSchema{DefaultIgnoreMalformed: tc.def})
		}
		if !sc.HasShredderOnlyIgnoredRules || !sc.CanProduceIgnoredFields {
			t.Fatalf("%s: expected HasShredderOnlyIgnoredRules=true and CanProduceIgnoredFields=true, got shred=%v can=%v",
				tc.name, sc.HasShredderOnlyIgnoredRules, sc.CanProduceIgnoredFields)
		}
		cloned := sc.CloneIndexSchema()
		if cloned.HasShredderOnlyIgnoredRules != sc.HasShredderOnlyIgnoredRules || cloned.CanProduceIgnoredFields != sc.CanProduceIgnoredFields {
			t.Fatalf("%s: CloneIndexSchema did not preserve ignored flags", tc.name)
		}
	}
}

func TestRound98_RankFeatureLogScalingFactorValidation(t *testing.T) {
	t.Parallel()
	// 1. JSON unmarshal rejects scaling_factor < 1.0
	for _, raw := range []string{
		`{"rank_feature":{"field":"rf","log":{"scaling_factor":0.5}}}`,
		`{"rank_feature":{"field":"rf","log":{"scaling_factor":0.999}}}`,
	} {
		var q esast.Query
		err := json.Unmarshal([]byte(raw), &q)
		if err == nil || !strings.Contains(err.Error(), "illegal_argument_exception: [rank_feature.log.scaling_factor] must be >= 1") {
			t.Fatalf("expected >= 1 error for %s, got %v", raw, err)
		}
	}
	// scaling_factor == 1.0 is accepted
	var okQ esast.Query
	if err := json.Unmarshal([]byte(`{"rank_feature":{"field":"rf","log":{"scaling_factor":1.0}}}`), &okQ); err != nil {
		t.Fatalf("expected scaling_factor=1.0 to succeed, got %v", err)
	}

	// 2. Transpiler rejects programmatic AST with scaling_factor < 1.0
	sc := newRound98NestedSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	_, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{
			RankFeature: &esast.RankFeatureQuery{
				Field: "rf",
				Log:   map[string]any{"scaling_factor": 0.5},
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "illegal_argument_exception: [rank_feature.log.scaling_factor] must be >= 1") {
		t.Fatalf("expected transpiler error for programmatic scaling_factor=0.5, got %v", err)
	}
}

func TestRound98_NestedTermTermsRangeExistsSortScriptSQL(t *testing.T) {
	t.Parallel()
	sc := newRound98NestedSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	nctx := &nestedCtx{nestedPath: "items", elemVar: "`_nel`", inLambda: false}
	nctxLam := &nestedCtx{nestedPath: "items", elemVar: "`_nel`", inLambda: true}

	// 1. compileTermPredicate replaces LIKE hack with non-lambda array_contains
	tExact := tr.compileTermPredicate("items.sku", "SKU-1", false, nctx)
	if !strings.HasPrefix(tExact, "array_contains(") || strings.Contains(tExact, "LIKE") || !strings.Contains(tExact, "'SKU-1'") {
		t.Fatalf("unexpected nested exact term SQL: %s", tExact)
	}
	tCI := tr.compileTermPredicate("items.sku", "AbC", true, nctx)
	if !strings.HasPrefix(tCI, "array_contains(") || !strings.Contains(tCI, "lower(json_extract_string(") || !strings.Contains(tCI, ", 'abc')") {
		t.Fatalf("unexpected nested CI term SQL: %s", tCI)
	}
	tDbl := tr.compileTermPredicate("items.price", 12.5, false, nctx)
	if !strings.Contains(tDbl, "array_contains(TRY_CAST(") || !strings.Contains(tDbl, "AS ARRAY<DOUBLE>)") || strings.Contains(tDbl, "LIKE") {
		t.Fatalf("unexpected nested double term SQL: %s", tDbl)
	}
	tLong := tr.compileTermPredicate("items.qty", int64(42), false, nctx)
	if !strings.Contains(tLong, "array_contains(TRY_CAST(") || !strings.Contains(tLong, "AS ARRAY<BIGINT>)") || strings.Contains(tLong, "LIKE") {
		t.Fatalf("unexpected nested bigint term SQL: %s", tLong)
	}
	tLarge := tr.compileTermPredicate("items.u_val", uint64(42), false, nctx)
	if !strings.Contains(tLarge, "array_contains(TRY_CAST(") || !strings.Contains(tLarge, "AS ARRAY<LARGEINT>)") || strings.Contains(tLarge, "LIKE") {
		t.Fatalf("unexpected nested largeint term SQL: %s", tLarge)
	}

	// 2. compileTermsPredicateWithCI uses non-lambda arrays_overlap even for non-IsMultiValued nested fields
	tsScalar := tr.compileTermsPredicateWithCI("items.sku", []any{"A", "B"}, false, nctx)
	if !strings.Contains(tsScalar, "arrays_overlap(") || strings.Contains(tsScalar, "array_exists(") || strings.Contains(tsScalar, "LIKE") {
		t.Fatalf("unexpected nested scalar terms SQL: %s", tsScalar)
	}
	tsCI := tr.compileTermsPredicateWithCI("items.sku", []any{"Aa", "Bb"}, true, nctxLam)
	if !strings.Contains(tsCI, "arrays_overlap(") || !strings.Contains(tsCI, "lower(json_extract_string(") || !strings.Contains(tsCI, "'aa'") {
		t.Fatalf("unexpected nested CI terms SQL: %s", tsCI)
	}
	tsUnitSep := tr.compileTermsPredicateWithCI("items.sku", []any{"a\x1fb", "c"}, false, nctx)
	if !strings.Contains(tsUnitSep, "array_contains(") || !strings.Contains(tsUnitSep, "arrays_overlap(") {
		t.Fatalf("expected \\x1f safety split into array_contains + arrays_overlap, got: %s", tsUnitSep)
	}
	tsVer := tr.compileTermsPredicateWithCI("items.ver", []any{"1.0.0+b1", "2.0.0"}, false, nctx)
	if !strings.Contains(tsVer, "JSON_TYPE(TRY_CAST(") {
		t.Fatalf("expected scalar-safe maybe-array wrapper for non-IsMultiValued nested version terms, got: %s", tsVer)
	}

	// 3. compileRangeSingleField inside inLambda uses ARRAY_MAX/ARRAY_MIN and sets NeedsRuntimeEval for two-sided multi-valued
	var qLow, qHigh, qBoth esast.Query
	_ = json.Unmarshal([]byte(`{"nested":{"path":"items","query":{"range":{"items.qty":{"gte":10}}}}}`), &qLow)
	trLow := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	rLow := trLow.compileRangeSingleField("items.qty", esast.RangeCond{GTE: 10}, nctxLam)
	if !strings.Contains(rLow, "ARRAY_MAX(TRY_CAST(") || !strings.Contains(rLow, ">= 10") || trLow.hasRuntimeOnlyNested {
		t.Fatalf("unexpected single-sided lower nested range SQL=%q runtime=%v", rLow, trLow.hasRuntimeOnlyNested)
	}
	_ = json.Unmarshal([]byte(`{"nested":{"path":"items","query":{"range":{"items.price":{"lt":50.5}}}}}`), &qHigh)
	trHigh := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	rHigh := trHigh.compileRangeSingleField("items.price", esast.RangeCond{LT: 50.5}, nctxLam)
	if !strings.Contains(rHigh, "ARRAY_MIN(TRY_CAST(") || !strings.Contains(rHigh, "< 50.5") || trHigh.hasRuntimeOnlyNested {
		t.Fatalf("unexpected single-sided upper nested range SQL=%q runtime=%v", rHigh, trHigh.hasRuntimeOnlyNested)
	}
	_ = json.Unmarshal([]byte(`{"nested":{"path":"items","query":{"bool":{"must":[{"range":{"items.qty":{"gte":10,"lte":50}}}]}}}}`), &qBoth)
	trBoth := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	rBoth := trBoth.compileRangeSingleField("items.qty", esast.RangeCond{GTE: 10, LTE: 50}, nctxLam)
	if !strings.Contains(rBoth, "ARRAY_MAX(TRY_CAST(") || !strings.Contains(rBoth, "ARRAY_MIN(TRY_CAST(") || !trBoth.hasRuntimeOnlyNested {
		t.Fatalf("unexpected two-sided multi-valued nested range SQL=%q runtime=%v", rBoth, trBoth.hasRuntimeOnlyNested)
	}
	// Verify NeedsRuntimeEval propagates through BuildSearchPlan for a nested two-sided range inside a lambda.
	var qLambda esast.Query
	_ = json.Unmarshal([]byte(`{"bool":{"must_not":[{"nested":{"path":"items","query":{"range":{"items.qty":{"gte":10,"lte":50}}}}}]}}`), &qLambda)
	planBoth, err := trBoth.BuildSearchPlan(&esast.SearchRequest{Query: &qLambda})
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(planBoth.HitsSQL, "ARRAY_MAX(TRY_CAST(") || !strings.Contains(planBoth.HitsSQL, "ARRAY_MIN(TRY_CAST(") {
		t.Fatalf("expected ARRAY_MAX/ARRAY_MIN in HitsSQL, got:\n%s", planBoth.HitsSQL)
	}
	if !planBoth.NeedsRuntimeEval {
		t.Fatalf("expected plan.NeedsRuntimeEval=true for two-sided multi-valued nested range in lambda, got:\n%s", planBoth.HitsSQL)
	}

	// 4. Nested multi-valued sort uses ARRAY_FLATTEN(array_map(...))
	var sortReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"sort": [
			{"items.qty": {"order": "asc", "mode": "min", "nested": {"path": "items", "filter": {"term": {"items.sku": "A"}}}}},
			{"items.tags": {"order": "desc", "mode": "max", "nested": {"path": "items", "filter": {"term": {"items.sku": "A"}}}}}
		]
	}`), &sortReq); err != nil {
		t.Fatalf("unmarshal sortReq: %v", err)
	}
	sortPlan, err := tr.BuildSearchPlan(&sortReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan sort failed: %v", err)
	}
	if !strings.Contains(sortPlan.HitsSQL, "ARRAY_FLATTEN(array_map(") || !strings.Contains(sortPlan.HitsSQL, "CAST([] AS ARRAY<BIGINT>)") || !strings.Contains(sortPlan.HitsSQL, "CAST([] AS ARRAY<STRING>)") {
		t.Fatalf("expected ARRAY_FLATTEN nested multi-valued sort SQL, got:\n%s", sortPlan.HitsSQL)
	}

	// 5. parseMetricScriptExpr .size() uses sqlNestedMaybeArraySizeExprR97
	szExpr, ok := tr.parseMetricScriptExpr("doc['items.tags'].size()", nil, "", "", nctx, 0)
	if !ok || !strings.Contains(szExpr, "JSON_TYPE(TRY_CAST(") || !strings.Contains(szExpr, "ELSE 1 END") {
		t.Fatalf("expected sqlNestedMaybeArraySizeExprR97 from parseMetricScriptExpr, got ok=%v expr=%q", ok, szExpr)
	}

	// 6. compileExistsPredicate rejects empty and all-null nested arrays without ARRAY_COMPACT
	exSQL := tr.compileExistsPredicate("items.tags", nctx)
	if !strings.Contains(exSQL, "!= '[]'") || !strings.Contains(exSQL, "!= 'null'") ||
		!strings.Contains(exSQL, "LOWER(JSON_TYPE(TRY_CAST(") || !strings.Contains(exSQL, "ARRAY_MAX(TRY_CAST(") ||
		strings.Contains(strings.ToUpper(exSQL), "ARRAY_COMPACT") {
		t.Fatalf("unexpected nested exists SQL: %s", exSQL)
	}

	// 7. weighted_avg drops COALESCE(..., 0) and enforces HAVING COUNT(v) > 0 AND SUM(w) != 0
	var waReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"wa_top": {"weighted_avg": {"value": {"field": "val"}, "weight": {"field": "wt"}}},
			"by_grp": {
				"terms": {"field": "grp"},
				"aggs": {
					"wa_sub": {"weighted_avg": {"value": {"field": "val"}, "weight": {"field": "wt"}}}
				}
			}
		}
	}`), &waReq); err != nil {
		t.Fatalf("unmarshal waReq: %v", err)
	}
	waPlan, err := tr.BuildSearchPlan(&waReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan weighted_avg failed: %v", err)
	}
	if strings.Contains(waPlan.AggsSQL, "COALESCE(SUM((`f__val`)") {
		t.Fatalf("did not expect COALESCE(SUM(...), 0) in weighted_avg SQL, got:\n%s", waPlan.AggsSQL)
	}
	if strings.Count(waPlan.AggsSQL, "CAST(SUM((`f__val`) * (`f__wt`)) / NULLIF(SUM(`f__wt`), 0) AS DOUBLE)") != 2 {
		t.Fatalf("expected raw SUM/NULLIF weighted_avg projection twice, got:\n%s", waPlan.AggsSQL)
	}
	if strings.Count(waPlan.AggsSQL, "HAVING COUNT(`f__val`) > 0 AND SUM(`f__wt`) != 0") != 2 {
		t.Fatalf("expected HAVING COUNT(`f__val`) > 0 AND SUM(`f__wt`) != 0 for both top-level and sub-agg weighted_avg, got:\n%s", waPlan.AggsSQL)
	}
}

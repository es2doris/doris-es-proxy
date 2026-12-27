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

func TestRound93_Doris41ArrayConstructorSyntax(t *testing.T) {
	t.Parallel()

	largeIntB := schema.FieldBinding{Kind: schema.StoragePromotedArray, DorisType: schema.DorisLargeIntArray}
	if got := typedRangeMissingArraySQLR91(largeIntB, false, "18446744073709551615", true); got != "CAST(ARRAY(CAST(18446744073709551615 AS LARGEINT)) AS ARRAY<LARGEINT>)" {
		t.Fatalf("exact LARGEINT missing array mismatch: %s", got)
	}
	if got := typedRangeMissingArraySQLR91(largeIntB, false, "42", false); got != "CAST(ARRAY(TRY_CAST(42 AS LARGEINT)) AS ARRAY<LARGEINT>)" {
		t.Fatalf("non-exact LARGEINT missing array mismatch: %s", got)
	}
	floatB := schema.FieldBinding{Kind: schema.StoragePromotedArray, DorisType: schema.DorisFloatArray}
	if got := typedRangeMissingArraySQLR91(floatB, false, "3.25", false); got != "CAST(ARRAY(CAST(3.25 AS FLOAT)) AS ARRAY<FLOAT>)" {
		t.Fatalf("FLOAT missing array mismatch: %s", got)
	}
	if got := sqlRuntimeSourceArrayExpr("tags"); !strings.Contains(got, "ELSE ARRAY(") || strings.Contains(got, "ELSE [") {
		t.Fatalf("sqlRuntimeSourceArrayExpr must emit ARRAY(...): %s", got)
	}
	if got := sqlRuntimeGeoArrayExprR63("loc"); !strings.Contains(got, "ELSE ARRAY(") || strings.Contains(got, "ELSE [") {
		t.Fatalf("sqlRuntimeGeoArrayExprR63 must emit ARRAY(...): %s", got)
	}

	sc := schema.CompileIndexSchema("es_db", "r93_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dyn_kw": {Type: "keyword", Index: boolPtrR93(true)},
			"loc":    {Type: "geo_point"},
		},
		Runtime: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
		},
	})
	arrExpr, _ := tr.buildCountedTermsSourceArrayExprR63("unmapped_kw", schema.FieldBinding{ESFieldPath: "unmapped_kw", Kind: schema.StorageDynamicVariant})
	if !strings.Contains(arrExpr, "THEN ARRAY(CAST(") || strings.Contains(arrExpr, "THEN [CAST(") {
		t.Fatalf("buildCountedTermsSourceArrayExprR63 must emit ARRAY(CAST(...)): %s", arrExpr)
	}
	locB := sc.Fields["loc"]
	locB.FromRuntime = true
	sc.Fields["loc"] = locB
	trGeo := NewTranspiler(sc, TranspilerOptions{})
	geoPred := trGeo.evalGeoPointPredForFieldWithRelationR63("loc", "INTERSECTS", nil, func(latExpr, lonExpr string) string {
		return latExpr + " > 0"
	})
	if !strings.Contains(geoPred, "THEN ARRAY(`f__loc`)") || strings.Contains(geoPred, "THEN [`f__loc`]") {
		t.Fatalf("evalGeoPointPredForFieldWithRelationR63 must emit ARRAY(`f__loc`): %s", geoPred)
	}

	// Live Doris 4.1.3 regression: range agg on StoragePromotedArray must use LATERAL VIEW EXPLODE + COUNT(DISTINCT `_id`)
	// instead of array_exists(_x -> ...) over WITH base_matched (avoids Nereids LogicalCTEConsumer producer-slot error).
	scRange := schema.CompileIndexSchema("es_db", "r93_rng", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"uid":      {Type: "unsigned_long", CopyTo: []string{"all_uids"}},
			"all_uids": {Type: "unsigned_long"},
		},
	})
	trRange := NewTranspiler(scRange, TranspilerOptions{ES8Compat: true, UseDoris4SearchFunc: true})
	var rngReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"size":0,"aggs":{"u":{"range":{"field":"all_uids","missing":0,"ranges":[{"to":10},{"from":10}]}}}}`), &rngReq); err != nil {
		t.Fatalf("unmarshal range req: %v", err)
	}
	rngPlan, err := trRange.BuildSearchPlan(&rngReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan range agg failed: %v", err)
	}
	if strings.Contains(rngPlan.AggsSQL, "array_exists(") {
		t.Fatalf("range agg on StoragePromotedArray must not emit array_exists over base_matched: %s", rngPlan.AggsSQL)
	}
	if !strings.Contains(rngPlan.AggsSQL, "LATERAL VIEW EXPLODE(") || !strings.Contains(rngPlan.AggsSQL, "COUNT(DISTINCT `_id`)") {
		t.Fatalf("range agg on StoragePromotedArray must emit LATERAL VIEW EXPLODE + COUNT(DISTINCT `_id`): %s", rngPlan.AggsSQL)
	}
}

func TestRound93_NestedBM25ReqSkipsLambdaVars(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r93_bm25_nested", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"title": {Type: "text"},
				},
			},
		},
	})
	nctx := &nestedCtx{nestedPath: "items", elemVar: "_el"}

	// Case 1: with PrefilterArrayCol set, records table-level ARRAY_JOIN(`<prefilter>`, ' ').
	bWithPF := sc.ResolveEffectiveField("items.title", false)
	bWithPF.PrefilterArrayCol = "a__items__title"
	tr1 := NewTranspiler(sc, TranspilerOptions{})
	_, _ = tr1.compileBM25SingleTermScoreR63("items.title", "items.title", bWithPF, "alpha", false, 1.0, "TRUE", nctx)
	_, _ = tr1.compileBM25MultiTokenMatchScoreR63("items.title", "items.title", bWithPF, []string{"alpha", "beta"}, false, 1.0, "TRUE", nctx)
	_, _ = tr1.compileBM25PhraseScoreR63("items.title", "items.title", bWithPF, []string{"alpha", "beta"}, false, 1.0, "TRUE", nctx)
	if len(tr1.collectedBM25Reqs) != 3 {
		t.Fatalf("expected 3 BM25 requirements with prefilter col, got %d", len(tr1.collectedBM25Reqs))
	}
	for i, r := range tr1.collectedBM25Reqs {
		if strings.Contains(r.ColExpr, "_el") || strings.Contains(r.ColExpr, "_nel") {
			t.Fatalf("req[%d] must not capture lambda var: %+v", i, r)
		}
		if r.ColExpr != "ARRAY_JOIN(`a__items__title`, ' ')" {
			t.Fatalf("req[%d] unexpected ColExpr: %q", i, r.ColExpr)
		}
	}

	// Case 2: without any array column, skips recording completely.
	bNoArr := schema.FieldBinding{
		ESFieldPath:      "items.title",
		Kind:             schema.StorageNestedSubfield,
		NestedPath:       "items",
		RelativeJSONPath: []string{"title"},
		ESType:           "text",
		DorisType:        schema.DorisString,
	}
	tr2 := NewTranspiler(sc, TranspilerOptions{})
	_, _ = tr2.compileBM25SingleTermScoreR63("items.title", "items.title", bNoArr, "alpha", false, 1.0, "TRUE", nctx)
	_, _ = tr2.compileBM25MultiTokenMatchScoreR63("items.title", "items.title", bNoArr, []string{"alpha", "beta"}, false, 1.0, "TRUE", nctx)
	_, _ = tr2.compileBM25PhraseScoreR63("items.title", "items.title", bNoArr, []string{"alpha", "beta"}, false, 1.0, "TRUE", nctx)
	if len(tr2.collectedBM25Reqs) != 0 {
		t.Fatalf("expected 0 BM25 requirements without array col, got %+v", tr2.collectedBM25Reqs)
	}
}

func TestRound93_FormatArrayElemLiteralDouble(t *testing.T) {
	t.Parallel()

	dblArr := schema.FieldBinding{Kind: schema.StoragePromotedArray, ESType: "double", DorisType: schema.DorisDouble}
	kwArr := schema.FieldBinding{Kind: schema.StoragePromotedArray, ESType: "keyword", DorisType: schema.DorisString}

	cases := []struct {
		name string
		b    schema.FieldBinding
		val  any
		want string
	}{
		{"json_number_sci", dblArr, json.Number("1e-5"), "'0.00001'"},
		{"float64_whole", dblArr, float64(42.0), "'42'"},
		{"float64_small", dblArr, float64(1e-6), "'0.000001'"},
		{"int64", dblArr, int64(7), "'7'"},
		{"int", dblArr, int(9), "'9'"},
		{"keyword_passthrough", kwArr, "abc", "'abc'"},
	}
	for _, tc := range cases {
		if got := formatArrayElemLiteralR93(tc.b, tc.val); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}

	sc := &schema.IndexSchema{
		IndexName:  "r93_dbl_arr",
		DorisDB:    "es_db",
		DorisTable: "r93_dbl_arr",
		Fields: map[string]schema.FieldBinding{
			"vals": {
				ESFieldPath: "vals",
				ColumnName:  "a__vals",
				Kind:        schema.StoragePromotedArray,
				ESType:      "double",
				DorisType:   schema.DorisDouble,
			},
			"nested.vals": {
				ESFieldPath:       "nested.vals",
				NestedPath:        "nested",
				PrefilterArrayCol: "a__nested__vals",
				Kind:              schema.StorageNestedSubfield,
				ESType:            "double",
				DorisType:         schema.DorisDouble,
			},
		},
	}
	tr := NewTranspiler(sc, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
		},
	})
	if got := tr.compileTermPredicate("vals", float64(1e-5), false, nil); !strings.Contains(got, "'0.00001'") {
		t.Fatalf("promoted array term predicate did not format double: %s", got)
	}
	if got := tr.compileTermPredicate("nested.vals", json.Number("1e-5"), false, nil); !strings.Contains(got, "'0.00001'") {
		t.Fatalf("nested prefilter array term predicate did not format double: %s", got)
	}
	if got := tr.compileTermsPredicateWithCI("vals", []any{float64(1e-5), int64(2)}, false, nil); !strings.Contains(got, "'0.00001'") || !strings.Contains(got, "'2'") {
		t.Fatalf("terms predicate did not format double array elems: %s", got)
	}
}

func TestRound93_WhitespaceMatchPhraseAvoidsFulltextMatch(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r93_ws_phrase", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ws_text": {Type: "text", Analyzer: "whitespace"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	cp := tr.compileMatchPhraseField("ws_text", "Alpha Beta", 0, 1.0, false, true, nil)
	if cp.UsesFulltextMatch {
		t.Fatalf("expected non-prefix whitespace match_phrase to disable fulltext match: %+v", cp)
	}
	if strings.Contains(cp.WhereSQL, "MATCH_PHRASE") {
		t.Fatalf("expected no MATCH_PHRASE for whitespace analyzer: %s", cp.WhereSQL)
	}

	cpPrefix := tr.compileMatchPhraseField("ws_text", "Alpha Be", 0, 1.0, true, true, nil)
	if cpPrefix.UsesFulltextMatch {
		t.Fatalf("expected prefix whitespace match_phrase_prefix to disable fulltext match: %+v", cpPrefix)
	}
	if strings.Contains(cpPrefix.WhereSQL, "MATCH_PHRASE_PREFIX") {
		t.Fatalf("expected no MATCH_PHRASE_PREFIX for whitespace analyzer: %s", cpPrefix.WhereSQL)
	}
}

func TestRound93_TotalCountSQLAndNativeScoreWithRT(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r93_score", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
	sz := 10
	req := &esast.SearchRequest{
		Size:  &sz,
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}},
	}

	plan, err := tr.BuildSearchPlan(req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(plan.HitsSQL, "score() AS `_score`") {
		t.Fatalf("expected native score() pushdown in HitsSQL: %s", plan.HitsSQL)
	}
	if plan.AggsSQL != "" {
		t.Fatalf("expected empty AggsSQL, got: %s", plan.AggsSQL)
	}
	if plan.TotalCountSQL == "" || !strings.Contains(plan.TotalCountSQL, "__meta_total") {
		t.Fatalf("expected TotalCountSQL populated with __meta_total, got: %q", plan.TotalCountSQL)
	}

	// Disabled track_total_hits must leave TotalCountSQL empty.
	reqNoTrack := &esast.SearchRequest{
		Size:           &sz,
		TrackTotalHits: false,
		Query:          req.Query,
	}
	planNoTrack, err := tr.BuildSearchPlan(reqNoTrack)
	if err != nil {
		t.Fatalf("BuildSearchPlan(no track) failed: %v", err)
	}
	if planNoTrack.TotalCountSQL != "" {
		t.Fatalf("expected empty TotalCountSQL when track_total_hits=false, got: %s", planNoTrack.TotalCountSQL)
	}

	// Aggregations already compute __meta_total, so TotalCountSQL stays empty.
	reqAgg := &esast.SearchRequest{
		Size:  &sz,
		Query: req.Query,
		Aggs:  map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "body"}}},
	}
	planAgg, err := tr.BuildSearchPlan(reqAgg)
	if err != nil {
		t.Fatalf("BuildSearchPlan(with aggs) failed: %v", err)
	}
	if planAgg.AggsSQL == "" || planAgg.TotalCountSQL != "" {
		t.Fatalf("expected AggsSQL populated and TotalCountSQL empty, got aggs=%q total=%q", planAgg.AggsSQL, planAgg.TotalCountSQL)
	}

	// QueryCanUseNativeDorisScoreForSchemaWithRTR93 merges caller + request runtime mappings.
	if !QueryCanUseNativeDorisScoreForSchemaWithRTR93(req, sc, nil) {
		t.Fatal("expected nil runtime mappings to allow native score for plain body match")
	}
	if QueryCanUseNativeDorisScoreForSchemaWithRTR93(req, sc, map[string]esast.FieldProperty{"body": {Type: "keyword"}}) {
		t.Fatal("expected caller runtime mapping shadowing 'body' to disable native score")
	}
	reqWithRT := &esast.SearchRequest{
		Size:            &sz,
		Query:           req.Query,
		RuntimeMappings: map[string]esast.FieldProperty{"body": {Type: "keyword"}},
	}
	if QueryCanUseNativeDorisScoreForSchemaWithRTR93(reqWithRT, sc, map[string]esast.FieldProperty{"other": {Type: "keyword"}}) {
		t.Fatal("expected request runtime mapping shadowing 'body' to disable native score even when caller passes other RT")
	}
}

func TestRound93_GeoShapeContainsAndOutOfRangeCoords(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r93_geo", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"pt":    {Type: "geo_point"},
			"gs":    {Type: "geo_shape"},
			"shape": {Type: "shape"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
		},
	})

	envShape := map[string]any{
		"type":        "envelope",
		"coordinates": []any{[]any{-10.0, 20.0}, []any{10.0, 0.0}},
	}
	if got := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "pt", Shape: envShape, Relation: "CONTAINS"}, false, nil); got.WhereSQL != "FALSE" {
		t.Fatalf("geo_point envelope CONTAINS must be FALSE, got %s", got.WhereSQL)
	}
	if got := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "gs", Shape: envShape, Relation: "CONTAINS"}, false, nil); got.WhereSQL == "FALSE" {
		t.Fatalf("geo_shape envelope CONTAINS must fall back to exists, got FALSE")
	}
	if got := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "shape", Shape: envShape, Relation: "CONTAINS"}, false, nil); got.WhereSQL == "FALSE" {
		t.Fatalf("shape envelope CONTAINS must fall back to exists, got FALSE")
	}

	lineShape := map[string]any{
		"type":        "linestring",
		"coordinates": []any{[]any{200.0, 120.0}, []any{210.0, 130.0}},
	}
	if got := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "pt", Shape: lineShape, Relation: "CONTAINS"}, false, nil); got.WhereSQL != "FALSE" {
		t.Fatalf("geo_point linestring CONTAINS must be FALSE, got %s", got.WhereSQL)
	}
	if got := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "gs", Shape: lineShape, Relation: "CONTAINS"}, false, nil); got.WhereSQL == "FALSE" {
		t.Fatalf("geo_shape linestring CONTAINS must fall back to exists, got FALSE")
	}
	if got := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "shape", Shape: lineShape, Relation: "CONTAINS"}, false, nil); got.WhereSQL == "FALSE" {
		t.Fatalf("shape linestring CONTAINS must fall back to exists, got FALSE")
	}
	// Cartesian coordinates outside ±90/±180 must seed bbox properly instead of clamping to [90..-90].
	gotIntersects := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "shape", Shape: lineShape, Relation: "INTERSECTS"}, false, nil)
	if !strings.Contains(gotIntersects.WhereSQL, "120") || !strings.Contains(gotIntersects.WhereSQL, "130") || !strings.Contains(gotIntersects.WhereSQL, "200") {
		t.Fatalf("expected Cartesian bbox coords seeded from first point, got: %s", gotIntersects.WhereSQL)
	}
}

func boolPtrR93(v bool) *bool { return &v }

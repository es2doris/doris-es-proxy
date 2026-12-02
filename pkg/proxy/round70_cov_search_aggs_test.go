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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

type r70CovErrReader struct{}

func (r70CovErrReader) Read([]byte) (int, error) {
	return 0, errors.New("read failed")
}

func r70CovBasicHdr(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

func TestRound70Cov_SearchAggs_MovingFnAndDateAndSpatialHelpers(t *testing.T) {
	t.Parallel()

	// 1. evalMovingFnWindowNullableRound60 (round60_search_painless.go)
	if v, ok := evalMovingFnWindowNullableRound60([]float64{1, 2}, nil); ok || v != 0 {
		t.Fatalf("expected (0,false) for nil spec, got (%v,%v)", v, ok)
	}
	if v, ok := evalMovingFnWindowNullableRound60([]float64{3, 4}, &esast.MovingAvgAggSpec{
		Script: map[string]any{
			"source": "return values.length > 0 ? values[0] * params.mult : null;",
			"params": map[string]any{"mult": 2.5},
		},
	}); !ok || v != 7.5 {
		t.Fatalf("expected (7.5,true), got (%v,%v)", v, ok)
	}
	if v, ok := evalMovingFnWindowNullableRound60([]float64{}, &esast.MovingAvgAggSpec{
		Script: map[string]any{"source": "return null;"},
	}); ok || v != 0 {
		t.Fatalf("expected (0,false) for null script result, got (%v,%v)", v, ok)
	}
	if v, ok := evalMovingFnWindowNullableRound60([]float64{math.NaN()}, &esast.MovingAvgAggSpec{
		Script: map[string]any{"source": "return values[0];"},
	}); ok || v != 0 {
		t.Fatalf("expected (0,false) for NaN script result, got (%v,%v)", v, ok)
	}
	if v, ok := evalMovingFnWindowNullableRound60(nil, &esast.MovingAvgAggSpec{Model: "simple"}); ok || v != 0 {
		t.Fatalf("expected (0,false) for empty slice without script, got (%v,%v)", v, ok)
	}
	if v, ok := evalMovingFnWindowNullableRound60([]float64{2, 4}, &esast.MovingAvgAggSpec{Model: "simple"}); !ok || v != 3 {
		t.Fatalf("expected (3,true) for simple model, got (%v,%v)", v, ok)
	}
	if v, ok := evalMovingFnWindowNullableRound60([]float64{math.NaN()}, &esast.MovingAvgAggSpec{Model: "simple"}); ok || v != 0 {
		t.Fatalf("expected (0,false) for NaN simple model, got (%v,%v)", v, ok)
	}

	// 2. formatTSDBTimestampISOForConflictR63 (round63_search_aggs_runtime.go)
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{bad`)); got != "" {
		t.Fatalf("expected empty for invalid json, got %q", got)
	}
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":["not-a-date"]}`)); got != "not-a-date" {
		t.Fatalf("expected raw string fallback for unparseable array ts, got %q", got)
	}
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":1700000000000}`)); got != "2023-11-14T22:13:20.000Z" {
		t.Fatalf("expected formatted ISO timestamp for json.Number, got %q", got)
	}
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":true}`)); got != "" {
		t.Fatalf("expected empty for non-timestamp type, got %q", got)
	}

	// 3. geomIntersectsSimpleBoxR64 (round64_spatial_search_aggs.go)
	singleLine := parsedGeomR64{kind: geomLineR64, line: [][2]float64{{5, 5}}}
	if !geomIntersectsSimpleBoxR64(singleLine, 10, 0, 0, 10) {
		t.Fatalf("expected single-point line inside box to intersect")
	}
	if geomIntersectsSimpleBoxR64(singleLine, 4, 0, 0, 4) {
		t.Fatalf("expected single-point line outside box not to intersect")
	}
	// Thin triangle whose edge crosses box [0..10, 0..10] without any vertex inside box and without any box corner/center inside triangle.
	edgeCrossPoly := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{-1, 5}, {5, -1}, {0.5, -1}},
	}
	if !geomIntersectsSimpleBoxR64(edgeCrossPoly, 10, 0, 0, 10) {
		t.Fatalf("expected polygon whose edge crosses box edge to intersect")
	}
	// Polygon whose bbox overlaps box [4.5..10, 4.5..10], but no vertex/corner/edge intersects.
	disjointPoly := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{-1, 5}, {5, -1}, {-1, -1}},
	}
	if geomIntersectsSimpleBoxR64(disjointPoly, 10, 4.5, 4.5, 10) {
		t.Fatalf("expected disjoint polygon not to intersect box")
	}
	if geomIntersectsSimpleBoxR64(parsedGeomR64{kind: geomKindR64(99)}, 10, 0, 0, 10) {
		t.Fatalf("expected unknown geom kind to return false")
	}

	// 4. computeRuntimeCountedTermsBucketDocsR64 (round64_spatial_search_aggs.go)
	bNil, cNil, kNil := computeRuntimeCountedTermsBucketDocsR64(nil, nil, nil)
	if len(bNil) != 0 || len(cNil) != 0 || len(kNil) != 0 {
		t.Fatalf("expected empty result for nil tSpec")
	}
	idxSc := schema.CompileIndexSchema("es_compat", "r70_ct", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts":      {Type: "date"},
			"ts_nano": {Type: "date_nanos"},
			"flag":    {Type: "boolean"},
			"kw":      {Type: "keyword", Normalizer: "lowercase"},
		},
	})
	docs := []runtimeMatchedDoc{
		{doc: map[string]any{"ts": "2026-01-01T00:00:00Z", "ts_nano": int64(1700000000123000000), "flag": "1", "kw": "Alpha"}},
		{doc: map[string]any{"ts": int64(1700000000000), "ts_nano": int64(1700000000999000000), "flag": "0", "kw": "BETA"}},
		{doc: map[string]any{}},
	}
	_, cntDate, keysDate := computeRuntimeCountedTermsBucketDocsR64(idxSc, docs, &esast.TermsAggSpec{
		Field:   "ts",
		Missing: "fallback_missing",
	})
	if cntDate["fallback_missing"] != 1 || len(keysDate) != 3 {
		t.Fatalf("unexpected date counted terms: counts=%v keys=%v", cntDate, keysDate)
	}
	_, cntNano, _ := computeRuntimeCountedTermsBucketDocsR64(idxSc, docs, &esast.TermsAggSpec{
		Field:         "ts_nano",
		MissingBucket: true,
	})
	if cntNano["__ES_MISSING_BUCKET__"] != 1 || cntNano["1700000000123"] != 1 {
		t.Fatalf("unexpected date_nanos counted terms: %v", cntNano)
	}
	_, cntBool, _ := computeRuntimeCountedTermsBucketDocsR64(idxSc, docs, &esast.TermsAggSpec{
		Field: "flag",
	})
	if cntBool["true"] != 1 || cntBool["false"] != 1 {
		t.Fatalf("unexpected boolean counted terms: %v", cntBool)
	}
	_, cntKW, _ := computeRuntimeCountedTermsBucketDocsR64(idxSc, docs, &esast.TermsAggSpec{
		Field: "kw",
	})
	if cntKW["alpha"] != 1 || cntKW["beta"] != 1 {
		t.Fatalf("unexpected lowercased keyword counted terms: %v", cntKW)
	}
	_, cntScript, _ := computeRuntimeCountedTermsBucketDocsR64(idxSc, docs, &esast.TermsAggSpec{
		Field:  "kw",
		Script: map[string]any{"source": "doc['kw'].size() > 0 ? doc['kw'].value : null"},
	})
	if cntScript["Alpha"] != 1 || cntScript["BETA"] != 1 {
		t.Fatalf("unexpected scripted counted terms: %v", cntScript)
	}
}

func TestRound70Cov_SearchAggs_Round61SearchHelpers(t *testing.T) {
	t.Parallel()

	// 1. extractNestedChildMapsPreservingOffsetsR61Search
	if got := extractNestedChildMapsPreservingOffsetsR61Search(nil, "items"); got != nil {
		t.Fatalf("expected nil for nil doc, got %v", got)
	}
	if got := extractNestedChildMapsPreservingOffsetsR61Search(map[string]any{"a": nil}, "a"); got != nil {
		t.Fatalf("expected nil for nil nested node, got %v", got)
	}
	if got := extractNestedChildMapsPreservingOffsetsR61Search(map[string]any{"a": "scalar"}, "a"); got != nil {
		t.Fatalf("expected nil for scalar nested node, got %v", got)
	}
	if got := extractNestedChildMapsPreservingOffsetsR61Search(map[string]any{"a": "scalar"}, "a.b"); got != nil {
		t.Fatalf("expected nil for scalar intermediate node, got %v", got)
	}
	docTyped := map[string]any{
		"outer": []map[string]any{
			{"inner": []map[string]any{{"k": "v1"}}},
			{"inner": map[string]any{"k": "v2"}},
		},
		"flat.sub": []any{map[string]any{"k": "v3"}},
	}
	if got := extractNestedChildMapsPreservingOffsetsR61Search(docTyped, "outer.inner"); len(got) != 2 {
		t.Fatalf("expected 2 nested maps from []map[string]any, got %v", got)
	}
	if got := extractNestedChildMapsPreservingOffsetsR61Search(docTyped, "flat.sub"); len(got) != 1 || got[0]["k"] != "v3" {
		t.Fatalf("expected 1 nested map from dotted key, got %v", got)
	}

	// 2. isValidESDateFetchFormatR61Search
	for _, tc := range []struct {
		fmt  string
		want bool
	}{
		{"", false},
		{"yyyy||", false},
		{"yyyy''MM", true},
		{"yyyy-'T'HH:mm:ss", true},
		{"'unclosed", false},
		{"---", false},
		{"yyyy-jj", false},
		{"epoch_millis||strict_date_optional_time", true},
	} {
		if got := isValidESDateFetchFormatR61Search(tc.fmt); got != tc.want {
			t.Fatalf("isValidESDateFetchFormatR61Search(%q) = %v, want %v", tc.fmt, got, tc.want)
		}
	}

	// 3. findMatchingParenInScriptR61Search
	scriptParen := `foo('a\'b)', "c\"d)")`
	if got := findMatchingParenInScriptR61Search(scriptParen, 3); got != len(scriptParen)-1 {
		t.Fatalf("expected matching paren at %d, got %d", len(scriptParen)-1, got)
	}
	if got := findMatchingParenInScriptR61Search(`foo(1, 2`, 3); got != -1 {
		t.Fatalf("expected -1 for unbalanced paren, got %d", got)
	}

	// 4. evalMovingFnWindowR61Search
	if _, err := evalMovingFnWindowR61Search(nil, nil); err == nil {
		t.Fatalf("expected error for nil spec")
	}
	if _, err := evalMovingFnWindowR61Search(nil, &esast.MovingAvgAggSpec{Script: map[string]any{"source": "  "}}); err == nil {
		t.Fatalf("expected error for empty script")
	}
	if _, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: map[string]any{"source": "if (values.length > 0) { MovingFunctions.holtWinters(values, 0.1, 0.1, 0.1, 4, false); }"},
	}); err == nil {
		t.Fatalf("expected deferred holtWinters error when branch entered")
	}
	if v, err := evalMovingFnWindowR61Search(nil, &esast.MovingAvgAggSpec{
		Script: map[string]any{"source": "1.0 / 0.0"},
	}); err != nil || v != nil {
		t.Fatalf("expected (nil,nil) for Inf literal, got (%v,%v)", v, err)
	}
	if v, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: map[string]any{
			"source": "return params.f32;",
			"params": map[string]any{"f32": float32(4.5)},
		},
	}); err != nil || v != float64(4.5) {
		t.Fatalf("expected 4.5 for float32 return, got (%v,%v)", v, err)
	}
	if v, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: map[string]any{
			"source": "return params.f32nan;",
			"params": map[string]any{"f32nan": float32(math.NaN())},
		},
	}); err != nil || v != nil {
		t.Fatalf("expected nil for float32 NaN, got (%v,%v)", v, err)
	}
	if v, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: map[string]any{
			"source": "return params.i64;",
			"params": map[string]any{"i64": int64(9)},
		},
	}); err != nil || v != float64(9) {
		t.Fatalf("expected 9 for int64 return, got (%v,%v)", v, err)
	}
	if v, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: map[string]any{
			"source": "return params.jn;",
			"params": map[string]any{"jn": json.Number("12.25")},
		},
	}); err != nil || v != 12.25 {
		t.Fatalf("expected 12.25 for json.Number return, got (%v,%v)", v, err)
	}
	if v, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: map[string]any{
			"source": "return params.jnBad;",
			"params": map[string]any{"jnBad": json.Number("NaN")},
		},
	}); err != nil || v != nil {
		t.Fatalf("expected nil for NaN json.Number return, got (%v,%v)", v, err)
	}
	if v, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: map[string]any{"source": "return 'hello';"},
	}); err != nil || v != nil {
		t.Fatalf("expected nil for non-numeric return, got (%v,%v)", v, err)
	}

	// 5. extractFormattedSpatialFieldValuesR61Search
	gpBinding := schema.FieldBinding{ESFieldPath: "loc", ESType: "geo_point", SourceJSONPath: []string{"loc"}}
	if vals, st, _, _ := extractFormattedSpatialFieldValuesR61Search(map[string]any{}, "loc", "loc", gpBinding, "use_field_mapping", false); st != 0 || vals != nil {
		t.Fatalf("expected nil,0 for missing geo_point, got (%v,%d)", vals, st)
	}
	if vals, st, _, _ := extractFormattedSpatialFieldValuesR61Search(map[string]any{"loc": "not_a_point"}, "loc", "loc", gpBinding, "geojson", false); st != 0 || vals != nil {
		t.Fatalf("expected nil,0 for unparseable geo_point, got (%v,%d)", vals, st)
	}
	if vals, st, _, _ := extractFormattedSpatialFieldValuesR61Search(map[string]any{"loc": "40.7,-74.0"}, "loc", "loc", gpBinding, "", true); st != 0 || len(vals) != 1 {
		t.Fatalf("expected 1 WKT point for docvalue_fields geo_point, got (%v,%d)", vals, st)
	}
	gsBinding := schema.FieldBinding{ESFieldPath: "area", ESType: "geo_shape", SourceJSONPath: []string{"area"}}
	if vals, st, _, _ := extractFormattedSpatialFieldValuesR61Search(map[string]any{"area": []any{"CUSTOM_SHAPE"}}, "area", "area", gsBinding, "wkt", false); st != 0 || len(vals) != 1 {
		t.Fatalf("expected fallback conversion for slice geo_shape, got (%v,%d)", vals, st)
	}
	if vals, st, _, _ := extractFormattedSpatialFieldValuesR61Search(map[string]any{"area": "CUSTOM_SHAPE"}, "area", "area", gsBinding, "geojson", false); st != 0 || len(vals) != 1 {
		t.Fatalf("expected fallback conversion for scalar geo_shape, got (%v,%d)", vals, st)
	}

	// 6. resolveDocCompletionContextValuesR61Search
	if got := resolveDocCompletionContextValuesR61Search(map[string]any{}, completionDocEntryR61Search{}, nil); got != nil {
		t.Fatalf("expected nil for empty ctxDefs")
	}
	ctxRes := resolveDocCompletionContextValuesR61Search(
		map[string]any{
			"geo_pair":  []any{-74.0, 40.7},
			"geo_multi": []any{"40.7,-74.0", "41.0,-73.5"},
		},
		completionDocEntryR61Search{},
		[]esast.CompletionContextDef{
			{Name: "g1", Type: "geo", Path: "geo_pair", Precision: []any{4, "5km"}},
			{Name: "g2", Type: "geo", Path: "geo_multi", Precision: nil},
			{Name: "g3", Type: "geo", Default: []any{"40.7,-74.0"}},
			{Name: "c1", Type: "category", Default: "news"},
			{Name: "empty", Type: "category", Path: "missing_path"},
		},
	)
	if len(ctxRes["g1"]) != 1 || len(ctxRes["g2"]) != 2 || len(ctxRes["g3"]) != 1 || len(ctxRes["c1"]) != 1 || len(ctxRes["empty"]) != 0 {
		t.Fatalf("unexpected completion context values: %+v", ctxRes)
	}
}

func TestRound70Cov_SearchAggs_PopulateNestedKNNInnerHitsAndEmitFields(t *testing.T) {
	t.Parallel()

	// 1. populateNestedKNNInnerHitsR61Search (round61_server_search.go)
	if got := populateNestedKNNInnerHitsR61Search(nil, nil, nil, nil); got != nil {
		t.Fatalf("expected nil for nil req/schema")
	}
	boolTrue := true
	idxNested := schema.CompileIndexSchema("es_compat", "r70_nested_knn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"tag": {Type: "keyword"},
					"vec": {Type: "dense_vector", Dims: 2, Index: &boolTrue, Similarity: "cosine"},
				},
			},
		},
	})
	// Strip vector metadata on the resolved field binding to exercise RawMapping fallback in populateNestedKNNInnerHitsR61Search.
	bVec := idxNested.Fields["items.vec"]
	bVec.VectorMetric = ""
	bVec.VectorElementType = ""
	bVec.VectorDims = 0
	idxNested.Fields["items.vec"] = bVec
	// Also test non-nested-kind field with ancestor in NestedRoots.
	bTag := idxNested.Fields["items.tag"]
	bTag.Kind = schema.StoragePromotedScalar
	bTag.NestedPath = ""
	idxNested.Fields["items.tag"] = bTag

	if got := populateNestedKNNInnerHitsR61Search(&HitRow{ID: "d0"}, nil, idxNested, &esast.SearchRequest{}); got != nil {
		t.Fatalf("expected nil when doc and source are empty")
	}

	rawHitBytes := []byte(`{"items":[{"tag":"b","vec":[1.0,0.0]},{"tag":"a","vec":[1.0,0.0]},{"tag":"c","vec":[0.0,1.0]}]}`)
	simZero := -2.0
	pfReq := &esast.SearchRequest{
		PostFilter: &esast.Query{
			KNN: &esast.KNNQuery{
				Field:       "items.vec",
				QueryVector: []float64{1.0, 0.0},
				K:           3,
				HasK:        true,
				Similarity:  &simZero,
				InnerHits: &esast.InnerHitsSpec{
					Name:   "pf_hits",
					From:   -1,
					Sort:   esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}}},
					Source: &esast.SourceFilter{Includes: []string{"items.nonexistent"}},
				},
			},
		},
	}
	resIH := populateNestedKNNInnerHitsR61Search(&HitRow{ID: "d1", Index: "r70_nested_knn", Source: rawHitBytes}, nil, idxNested, pfReq)
	pfNode, ok := resIH["pf_hits"].(map[string]any)
	if !ok || pfNode["hits"] == nil {
		t.Fatalf("expected pf_hits inner_hits, got %+v", resIH)
	}

	// Non-nested field inside inner_hits -> outInnerHits empty -> returns nil
	nonNestedReq := &esast.SearchRequest{
		KNN: esast.KNNSlice{{
			Field:       "non_nested_vec",
			QueryVector: []float64{1.0, 0.0},
			InnerHits:   &esast.InnerHitsSpec{Name: "none"},
		}},
	}
	if got := populateNestedKNNInnerHitsR61Search(&HitRow{ID: "d1", Source: rawHitBytes}, nil, idxNested, nonNestedReq); got != nil {
		t.Fatalf("expected nil when no nested path matched, got %+v", got)
	}

	// 2. emitSingleMatchedFieldIntoOutR61Search (round61_server_search.go)
	srv, _ := newTestServer()
	idxFields := schema.CompileIndexSchema("es_compat", "r70_emit", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"id_alias":   {Type: "alias", Path: "_id"},
			"title":      {Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}},
			"flat":       {Type: "flattened"},
			"agg_metric": {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "min"},
			"gp":         {Type: "geo_point"},
			"calc":       {Type: "long", Script: map[string]any{"source": "emit(10L);"}},
		},
	})
	// Remove title.kw from idxFields.Fields so lookupRawPropertyWithMultiFieldR61Search branch is exercised.
	delete(idxFields.Fields, "title.kw")

	hRow := HitRow{
		ID:          "doc1",
		Index:       "r70_emit",
		SearchScope: &activeSearchScope{srv: srv, ctx: nil},
	}
	docEmit := map[string]any{
		"title": "hello world",
		"agg_metric": []any{
			map[string]any{"min": json.Number("1"), "max": json.Number("2.5"), "ignored": json.Number("bad"), "nilv": nil},
			map[string]any{},
		},
		"gp": "bad_point",
	}
	rtDocEmit := map[string]any{
		"rt_gp":    map[string]any{"lat": 40.7, "lon": -74.0},
		"rt_shape": map[string]any{"nested": []any{"POINT (1 2)"}},
		"rt_num":   "123",
	}
	rtDefs := map[string]esast.FieldProperty{
		"rt_lookup": {Type: "lookup"},
		"rt_gp":     {Type: "geo_point"},
		"rt_shape":  {Type: "geo_shape"},
		"rt_num":    {Type: "long"},
	}

	out := make(map[string][]any)
	// Metadata alias error format
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, nil, nil, "id_alias", "id_alias", "bad_fmt", false, idxFields, out); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for id_alias with format, got %d", st)
	}
	// Multi-field via RawMapping fallback
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, nil, nil, "title.kw", "title.kw", "", false, idxFields, out); st != 0 {
		t.Fatalf("unexpected err for title.kw: %d", st)
	}
	// Lookup runtime field: docvalue_fields -> 400; normal -> ok
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, rtDocEmit, rtDefs, "rt_lookup", "rt_lookup", "", true, idxFields, out); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for docvalue_fields on lookup, got %d", st)
	}
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, rtDocEmit, rtDefs, "rt_lookup", "rt_lookup", "", false, idxFields, out); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for fields on lookup without target_index, got %d", st)
	}
	// Runtime geo_point bad format -> 400
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, rtDocEmit, rtDefs, "rt_gp", "rt_gp", "bad", false, idxFields, out); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for rt_gp bad format, got %d", st)
	}
	// Runtime geo_shape bad format -> 400; nested path in doc -> ok
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, rtDocEmit, rtDefs, "rt_shape", "rt_shape", "bad", false, idxFields, out); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for rt_shape bad format, got %d", st)
	}
	rtShapeNested := map[string]esast.FieldProperty{"rt_shape.nested": {Type: "geo_shape"}}
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", map[string]any{"rt_shape": map[string]any{"nested": []any{"POINT (1 2)"}}}, nil, rtShapeNested, "rt_shape.nested", "rt_shape.nested", "wkt", false, idxFields, out); st != 0 || len(out["rt_shape.nested"]) != 1 {
		t.Fatalf("expected 1 wkt rt_shape.nested, got st=%d out=%v", st, out["rt_shape.nested"])
	}
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", nil, map[string]any{"rt_shape": map[string]any{"nested": "POINT (3 4)"}}, rtShapeNested, "rt_shape.nested", "rt_shape.nested", "geojson", false, idxFields, out); st != 0 || len(out["rt_shape.nested"]) != 1 {
		t.Fatalf("expected 1 geojson rt_shape.nested from runtimeDoc, got st=%d out=%v", st, out["rt_shape.nested"])
	}
	// Unbound runtime field (inRTDefs && !hasBinding) with bad date format -> 400
	rtBadDate := map[string]esast.FieldProperty{"rt_dt": {Type: "date"}}
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", map[string]any{}, map[string]any{"rt_dt": "2026-01-01T00:00:00Z"}, rtBadDate, "rt_dt", "rt_dt", "invalid_date_fmt_jjj", false, idxFields, out); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid format on runtime date, got %d", st)
	}
	// Whole flattened missing (docvalue=true and false)
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, nil, nil, "flat", "flat", "", true, idxFields, out); st != 0 {
		t.Fatalf("unexpected error for missing flat docvalue: %d", st)
	}
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, nil, nil, "flat", "flat", "", false, idxFields, out); st != 0 {
		t.Fatalf("unexpected error for missing flat fields: %d", st)
	}
	// Spatial bad format error
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, nil, nil, "gp", "gp", "bad_geo_fmt", false, idxFields, out); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for gp bad format, got %d", st)
	}
	// aggregate_metric_double missing + array normalization
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", map[string]any{}, nil, nil, "agg_metric", "agg_metric", "", false, idxFields, out); st != 0 {
		t.Fatalf("unexpected error for missing agg_metric: %d", st)
	}
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", docEmit, nil, nil, "agg_metric", "agg_metric", "", false, idxFields, out); st != 0 || len(out["agg_metric"]) != 1 {
		t.Fatalf("expected 1 normalized agg_metric object, got st=%d out=%v", st, out["agg_metric"])
	}
	// Index-time script fallback for multi-field / unstored calculated field
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hRow, "r70_emit", map[string]any{}, nil, nil, "calc", "calc", "", false, idxFields, out); st != 0 || len(out["calc"]) != 1 {
		t.Fatalf("expected index-time calc script emission, got st=%d out=%v", st, out["calc"])
	}
}

func TestRound70Cov_SearchAggs_AliasesDataStreamsAndRollover(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	srv.SetAuth("elastic", "admin-pass", "")
	h := srv.Handler()
	adminHdr := r70CovBasicHdr("elastic", "admin-pass")

	// Setup RBAC role & user with limited permissions (only read on idx_a)
	st, _, raw := doRound70JSONReq(t, h, http.MethodPut, "/_security/role/r70_ro", `{"indices":[{"names":["idx_a"],"privileges":["read"]}]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put role failed (%d): %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/_security/user/r70_user", `{"password":"pw1","roles":["r70_ro"]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put user failed (%d): %s", st, raw)
	}
	limitedHdr := r70CovBasicHdr("r70_user", "pw1")

	// Create indices idx_a, idx_b
	for _, idx := range []string{"idx_a", "idx_b"} {
		st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, adminHdr)
		if st != http.StatusOK {
			t.Fatalf("create %s failed (%d): %s", idx, st, raw)
		}
	}

	// 1. handleUpdateAliasesR62Search RBAC 403 on add, remove, remove_index
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"idx_a","alias":"al_1"}}]}`, limitedHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 RBAC on add alias, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"remove":{"index":"idx_a","alias":"al_1"}}]}`, limitedHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 RBAC on remove alias, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"remove_index":{"index":"idx_a"}}]}`, limitedHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 RBAC on remove_index, got %d: %s", st, raw)
	}

	// Metadata block 403 on add, remove, remove_index
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/idx_b/_settings", `{"index":{"blocks.metadata":true}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put blocks.metadata failed (%d): %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"idx_b","alias":"al_b"}}]}`, adminHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 metadata block on add alias, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"remove":{"index":"idx_b","alias":"al_b"}}]}`, adminHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 metadata block on remove alias, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"remove_index":{"index":"idx_b"}}]}`, adminHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 metadata block on remove_index, got %d: %s", st, raw)
	}

	// Unblock idx_b and test alias exclusion / wildcard remove branches
	_, _, _ = doRound70JSONReq(t, h, http.MethodPut, "/idx_b/_settings", `{"index":{"blocks.metadata":false}}`, adminHdr)
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{
		"actions":[
			{"add":{"index":"idx_a","alias":"keep_al"}},
			{"add":{"index":"idx_a","alias":"drop_al"}}
		]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("add aliases failed (%d): %s", st, raw)
	}
	// Remove with exclusion and missing concrete alias inside exclusion list -> partial error recorded / 404 when single action
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{
		"actions":[
			{"remove":{"index":"idx_a","aliases":["*","-keep_al","missing_al"]}}
		]
	}`, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing concrete alias in remove exclusion, got %d: %s", st, raw)
	}
	// Remove with empty alias token & wildcard `_all` / `drop*`
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{
		"actions":[
			{"remove":{"index":"idx_a","aliases":["","drop*"]}}
		]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for wildcard remove, got %d: %s", st, raw)
	}
	// Direct GET on handleUpdateAliasesR62Search -> 405
	recAliasGet := httptest.NewRecorder()
	srv.handleUpdateAliasesR62Search(recAliasGet, httptest.NewRequest(http.MethodGet, "/_aliases", nil))
	if recAliasGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET handleUpdateAliasesR62Search, got %d", recAliasGet.Code)
	}
	// Add alias with excluded token "-ignored"
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{
		"actions":[
			{"add":{"index":"idx_a","aliases":["-ignored","al_ok"]}}
		]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("add alias with exclusion token failed (%d): %s", st, raw)
	}
	// Remove with exclusion matching 0 aliases -> !foundAny && missingAl == "" -> 404
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_aliases", `{
		"actions":[
			{"remove":{"index":"idx_a","aliases":["*","-keep_al","-al_ok"]}}
		]
	}`, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 when exclusion leaves 0 matching aliases, got %d: %s", st, raw)
	}
	// Unreadable request body on handleUpdateAliasesR62Search
	reqBadBody := httptest.NewRequest(http.MethodPost, "/_aliases", r70CovErrReader{})
	reqBadBody.Header.Set("Authorization", adminHdr["Authorization"])
	recBadBody := httptest.NewRecorder()
	h.ServeHTTP(recBadBody, reqBadBody)
	if recBadBody.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unreadable body, got %d", recBadBody.Code)
	}

	// 2. normalizeSearchSliceBodyR62Search
	if got := string(normalizeSearchSliceBodyR62Search([]byte(`{"size":1}`))); got != `{"size":1}` {
		t.Fatalf("unexpected change without slice: %s", got)
	}
	if got := string(normalizeSearchSliceBodyR62Search([]byte(`{"slice":`))); got != `{"slice":` {
		t.Fatalf("unexpected change on invalid json: %s", got)
	}
	if got := string(normalizeSearchSliceBodyR62Search([]byte(`{"slice":"bad"}`))); got != `{"slice":"bad"}` {
		t.Fatalf("unexpected change on non-map slice: %s", got)
	}
	if got := string(normalizeSearchSliceBodyR62Search([]byte(`{"slice":{"id":"1","max":"4"}}`))); !strings.Contains(got, `"id":1`) || !strings.Contains(got, `"max":4`) {
		t.Fatalf("expected string id/max normalized to ints, got: %s", got)
	}

	// 3. Index template + DataStream + enrichDataStreamResponseMapLockedR62Search + handleDataStreamR62Search + handleRolloverR62Search
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/_index_template/r70_ds_tpl", `{
		"index_patterns": ["logs-r70*"],
		"data_stream": {},
		"_meta": {"owner": "platform"},
		"template": {
			"mappings": {
				"properties": {
					"@timestamp": {"type": "date"},
					"msg": {"type": "keyword"}
				}
			}
		}
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put index template failed (%d): %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/_data_stream/logs-r70-a", "", adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create data stream failed (%d): %s", st, raw)
	}

	// enrichDataStreamResponseMapLockedR62Search with failure_store (indices:nil, __lazy_rollover), missing template + TSDB schema
	srv.mu.Lock()
	srv.indices["tsdb_backing_idx"] = &schema.IndexSchema{
		IndexName:           "tsdb_backing_idx",
		IndexMode:           "time_series",
		TimeSeriesStartTime: "2026-01-01T00:00:00Z",
		TimeSeriesEndTime:   "2026-01-02T00:00:00Z",
	}
	enriched := srv.enrichDataStreamResponseMapLockedR62Search(map[string]any{
		"name":            "logs-r70-a",
		"__lazy_rollover": true,
		"failure_store":   map[string]any{"enabled": true, "__lazy_rollover": true, "indices": nil},
		"indices":         []any{map[string]any{"index_name": "tsdb_backing_idx"}},
	})
	srv.mu.Unlock()
	if enriched["template"] != "r70_ds_tpl" || enriched["_meta"] == nil || enriched["time_series"] == nil {
		t.Fatalf("expected template, _meta, and time_series in enriched data stream, got %+v", enriched)
	}

	// handleDataStreamR62Search edge cases:
	// PUT with read error
	reqDSReadErr := httptest.NewRequest(http.MethodPut, "/_data_stream/logs-r70-err", r70CovErrReader{})
	reqDSReadErr.Header.Set("Authorization", adminHdr["Authorization"])
	recDSReadErr := httptest.NewRecorder()
	h.ServeHTTP(recDSReadErr, reqDSReadErr)
	if recDSReadErr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unreadable DS body, got %d", recDSReadErr.Code)
	}
	// GET unauthorized concrete & expand_wildcards=none & missing
	st, _, raw = doRound70JSONReq(t, h, http.MethodGet, "/_data_stream/logs-r70-a", "", limitedHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 GET DS for limited user, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodGet, "/_data_stream/*?expand_wildcards=none", "", adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 GET DS expand_wildcards=none, got %d: %s", st, raw)
	}
	// DELETE invalid expand_wildcards, unauthorized, hidden skip, missing
	st, _, raw = doRound70JSONReq(t, h, http.MethodDelete, "/_data_stream/logs-r70-a?expand_wildcards=bogus", "", adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid expand_wildcards, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodDelete, "/_data_stream/logs-r70-a", "", limitedHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 DELETE DS for limited user, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodDelete, "/_data_stream/logs-r70-*", "", limitedHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 wildcard DELETE DS for limited user, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodDelete, "/_data_stream/logs-r70-missing", "", adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing DS, got %d: %s", st, raw)
	}
	// Hidden DS skipped on wildcard delete without expand_wildcards=hidden
	srv.mu.Lock()
	srv.dataStreams[".hidden-ds"] = map[string]any{"name": ".hidden-ds", "hidden": true}
	srv.mu.Unlock()
	st, _, raw = doRound70JSONReq(t, h, http.MethodDelete, "/_data_stream/*hidden*", "", adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 wildcard DELETE skipping hidden DS, got %d: %s", st, raw)
	}
	// Unsupported method PATCH on /_data_stream/logs-r70-a -> 405
	st, _, raw = doRound70JSONReq(t, h, http.MethodPatch, "/_data_stream/logs-r70-a", "", adminHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH on _data_stream, got %d: %s", st, raw)
	}

	// handleRolloverR62Search edge cases:
	// Unknown field in rollover body -> 400; invalid JSON -> 400; dry_run in body -> 200
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover", `{bad`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid json rollover, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover", `{"unknown_key":1}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown field rollover, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover", `{"dry_run":true}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on dry_run body rollover, got %d: %s", st, raw)
	}
	// target_failure_store=true & lazy=true: with conditions -> 400; without conditions when fsMap == nil -> 200
	srv.mu.Lock()
	delete(srv.dataStreams["logs-r70-a"], "failure_store")
	srv.mu.Unlock()
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover?target_failure_store=true&lazy=true", `{"conditions":{"max_docs":1}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on lazy failure store rollover with conditions, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover?target_failure_store=true&lazy=true", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on lazy failure store rollover, got %d: %s", st, raw)
	}
	// Real failure_store rollover (initializes failure store) + second rollover with invalid condition
	srv.mu.Lock()
	delete(srv.dataStreams["logs-r70-a"], "failure_store")
	srv.mu.Unlock()
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover?target_failure_store=true", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on failure_store rollover, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover?target_failure_store=true", `{"conditions":{"bad_cond":1}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid failure_store rollover condition, got %d: %s", st, raw)
	}
	// Normal DS rollover with invalid condition -> 400
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover", `{"conditions":{"bad_cond":1}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid normal rollover condition, got %d: %s", st, raw)
	}
	// Normal DS rollover with empty indices, generation=0, ilm_policy set -> hits oldIdx fallback, nextGen<2, and ilm_policy propagation
	srv.mu.Lock()
	srv.dataStreams["logs-r70-a"]["indices"] = []any{}
	srv.dataStreams["logs-r70-a"]["generation"] = 0
	srv.dataStreams["logs-r70-a"]["ilm_policy"] = "r70_ilm"
	srv.mu.Unlock()
	st, parsedRO, raw := doRound70JSONReq(t, h, http.MethodPost, "/logs-r70-a/_rollover", `{}`, adminHdr)
	if st != http.StatusOK || parsedRO["rolled_over"] != true || parsedRO["old_index"] != "logs-r70-a" {
		t.Fatalf("expected rolled_over=true with old_index fallback, got %d: %s", st, raw)
	}
}

func TestRound70Cov_SearchAggs_RuntimeMappingsAndAggFieldRefs(t *testing.T) {
	t.Parallel()

	// 1. collectAggFieldRefsR62Search (round62_search_aggs_runtime.go)
	rtCands := map[string]bool{"rt1": true, "rt2": true, "rt3": true}
	collected := make(map[string]bool)
	addF := func(f string) {
		if f != "" {
			collected[f] = true
		}
	}
	aggs := map[string]esast.AggSpec{
		"ct": {
			CountedTerms: &esast.TermsAggSpec{
				Field:  "rt1",
				Script: map[string]any{"source": "doc['rt2'].value"},
			},
		},
		"flt": {
			Filters: &esast.FiltersAggSpec{
				AnonymousFilters: []esast.Query{{Term: map[string]esast.TermEntry{"rt1": {Value: "x"}}}},
			},
		},
		"comp": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"h": {Histogram: &esast.HistogramAggSpec{Field: "rt1", Script: map[string]any{"source": "doc['rt2'].value"}}}},
					{"gt": {GeotileGrid: &esast.GeoGridAggSpec{Field: "rt3"}}},
				},
			},
		},
		"pr": {
			PercentileRanks: &esast.PercentileRanksAggSpec{
				Field:  "rt1",
				Script: map[string]any{"source": "doc['rt2'].value"},
			},
		},
		"rt": {
			Rate: &esast.RateAggSpec{
				Field:  "rt1",
				Script: map[string]any{"source": "doc['rt2'].value"},
			},
		},
		"cb":  {CartesianBounds: &esast.GeoBoundsAggSpec{Field: "rt1"}},
		"cc":  {CartesianCentroid: &esast.MetricAggSpec{Field: "rt2"}},
		"gl":  {GeoLine: &esast.GeoLineAggSpec{Point: esast.GeoLinePointSpec{Field: "rt1"}, Sort: &esast.GeoLinePointSpec{Field: "rt2"}}},
		"ghg": {GeoHexGrid: &esast.GeoHexGridAggSpec{Field: "rt3"}},
		"th": {
			TopHits: &esast.TopHitsAggSpec{
				Fields:         []esast.FieldRequestSpec{{Field: "rt1"}},
				DocvalueFields: []esast.FieldRequestSpec{{Field: "rt2"}},
				Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_script", Script: map[string]any{"source": "doc['rt3'].value"}}}},
				ScriptFields:   map[string]any{"sf": map[string]any{"script": map[string]any{"source": "doc['rt1'].value"}}},
			},
		},
		"tm": {
			TopMetrics: &esast.TopMetricsAggSpec{
				Metrics: []esast.TopMetricsValSpec{{Field: "rt1"}},
				Sort:    esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "rt2"}}},
			},
		},
	}
	collectAggFieldRefsR62Search(aggs, rtCands, addF)
	if !collected["rt1"] || !collected["rt2"] || !collected["rt3"] {
		t.Fatalf("expected all runtime refs collected, got %+v", collected)
	}

	// 2. evalRuntimeMappingsOrderedOnDocWithOutR62Search (round62_search_aggs_runtime.go)
	idxSc := schema.CompileIndexSchema("es_compat", "r70_rt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"loc":   {Type: "geo_point"},
					"shape": {Type: "geo_shape"},
					"name":  {Type: "keyword"},
				},
			},
			"gp": {Type: "geo_point"},
			"gs": {Type: "geo_shape"},
		},
	})

	// Nested runtime fields: scriptless geo_point, geo_shape, scalar, plus script error continue vs fail
	rtNested := map[string]esast.FieldProperty{
		"items.loc_rt":   {Type: "geo_point"},
		"items.shape_rt": {Type: "geo_shape"},
		"items.flat_rt":  {Type: "keyword"},
		"items.err_cont": {Type: "long", OnScriptError: "continue", Script: map[string]any{"source": "emit(unknownVar);"}},
		"items.non_emit": {Type: "keyword", Script: map[string]any{"source": "return 'ok';"}},
		"empty_src":      {Type: "keyword", Script: map[string]any{"source": "   "}},
		"gp_sub.pt":      {Type: "geo_point"},
		"gs_sub.sh":      {Type: "geo_shape"},
		"stale_kw":       {Type: "long", Script: map[string]any{"source": "return 'not_a_number';"}},
		"fmt_dt":         {Type: "date", Format: "yyyy-MM-dd", Script: map[string]any{"source": "emit('2026-05-01');"}},
	}
	docNested := map[string]any{
		"items": []any{
			map[string]any{
				"loc_rt":   "40.7,-74.0",
				"shape_rt": "POINT (1 2)",
				"flat_rt":  "v1",
			},
			"not_a_map",
		},
		"gp_sub":   map[string]any{"pt": "41.0,-73.5"},
		"gs_sub":   map[string]any{"sh": "POINT (3 4)"},
		"stale_kw": "old_bad",
	}
	orderNested := []string{
		"items.loc_rt", "items.shape_rt", "items.flat_rt",
		"items.err_cont", "items.non_emit", "empty_src",
		"gp_sub.pt", "gs_sub.sh", "stale_kw", "fmt_dt",
	}
	_, rtOut, mod, _, evalErr := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSc, rtNested, orderNested, docNested, true)
	if evalErr != nil || !mod {
		t.Fatalf("expected success and modified=true, got err=%v mod=%v", evalErr, mod)
	}
	if _, stillHasStale := docNested["stale_kw"]; stillHasStale {
		t.Fatalf("expected stale_kw deleted when coercion yielded empty")
	}
	if rtOut["items.flat_rt"] == nil || rtOut["gp_sub.pt"] == nil || rtOut["gs_sub.sh"] == nil {
		t.Fatalf("unexpected rtOut: %+v", rtOut)
	}

	// Fail-fast error paths: nested EmitContext error, nested Eval error, composite error, scalar Eval error
	_, _, _, _, err1 := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSc, map[string]esast.FieldProperty{
		"items.fail_emit": {Type: "long", Script: map[string]any{"source": "if (true) { throw new Exception('boom'); } emit(1L);"}},
	}, []string{"items.fail_emit"}, map[string]any{"items": []any{map[string]any{"x": 1}}}, true)
	if err1 == nil {
		t.Fatalf("expected fail-fast error for nested emit")
	}
	_, _, _, _, err2 := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSc, map[string]esast.FieldProperty{
		"items.fail_eval": {Type: "keyword", Script: map[string]any{"source": "throw new Exception('boom');"}},
	}, []string{"items.fail_eval"}, map[string]any{"items": []any{map[string]any{"x": 1}}}, true)
	if err2 == nil {
		t.Fatalf("expected fail-fast error for nested eval")
	}
	_, _, _, _, err3 := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSc, map[string]esast.FieldProperty{
		"comp_fail": {
			Type:   "composite",
			Fields: map[string]esast.FieldProperty{"sub": {Type: ""}},
			Script: map[string]any{"source": "throw new Exception('boom');"},
		},
	}, []string{"comp_fail"}, map[string]any{}, true)
	if err3 == nil {
		t.Fatalf("expected fail-fast error for composite")
	}
	// Composite with OnScriptError=continue and empty subType
	_, _, _, _, err4 := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSc, map[string]esast.FieldProperty{
		"comp_cont": {
			Type:          "composite",
			OnScriptError: "continue",
			Fields:        map[string]esast.FieldProperty{"sub": {Type: ""}},
			Script:        map[string]any{"source": "throw new Exception('boom');"},
		},
		"comp_ok": {
			Type:   "composite",
			Fields: map[string]esast.FieldProperty{"sub_empty": {Type: "long"}, "sub_def": {Type: ""}},
			Script: map[string]any{"source": "emit('sub_empty', 'bad'); emit('sub_def', 'ok');"},
		},
	}, []string{"comp_cont", "comp_ok"}, map[string]any{}, true)
	if err4 != nil {
		t.Fatalf("expected nil err for comp_cont+comp_ok, got %v", err4)
	}
	// Standard scalar EmitContext error + Eval error (both fail-fast and continue)
	_, _, _, _, err5 := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSc, map[string]esast.FieldProperty{
		"s_emit_fail": {Type: "long", Script: map[string]any{"source": "if (true) { throw new Exception('boom'); } emit(1L);"}},
	}, []string{"s_emit_fail"}, map[string]any{}, true)
	if err5 == nil {
		t.Fatalf("expected fail-fast error for scalar emit")
	}
	_, _, _, _, err6 := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSc, map[string]esast.FieldProperty{
		"s_eval_fail": {Type: "keyword", Script: map[string]any{"source": "throw new Exception('boom');"}},
	}, []string{"s_eval_fail"}, map[string]any{}, true)
	if err6 == nil {
		t.Fatalf("expected fail-fast error for scalar eval")
	}
	_, _, _, _, err7 := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSc, map[string]esast.FieldProperty{
		"s_emit_cont": {Type: "long", OnScriptError: "continue", Script: map[string]any{"source": "if (true) { throw new Exception('boom'); } emit(1L);"}},
		"s_eval_cont": {Type: "keyword", OnScriptError: "continue", Script: map[string]any{"source": "throw new Exception('boom');"}},
	}, []string{"s_emit_cont", "s_eval_cont"}, map[string]any{}, true)
	if err7 != nil {
		t.Fatalf("expected nil err for scalar continue, got %v", err7)
	}
}

func TestRound70Cov_SearchAggs_ProfileSignificantTextAndRRF(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	h := srv.Handler()

	// Create index with 2 shards, routing required, copy_to, annotated_text, dense_vector
	st, _, raw := doRound70JSONReq(t, h, http.MethodPut, "/r70_prof", `{
		"settings": {
			"number_of_shards": 2,
			"analysis": {
				"analyzer": {
					"custom_ws": {"type": "whitespace"}
				}
			}
		},
		"mappings": {
			"_routing": {"required": true},
			"properties": {
				"cat":   {"type": "keyword"},
				"sub":   {"type": "keyword"},
				"price": {"type": "double"},
				"ts":    {"type": "date"},
				"body":  {"type": "text", "analyzer": "custom_ws", "copy_to": "all_text"},
				"all_text": {"type": "text"},
				"ann":   {"type": "annotated_text"},
				"vec":   {"type": "dense_vector", "dims": 3, "index": true, "similarity": "cosine"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r70_prof failed (%d): %s", st, raw)
	}

	for _, doc := range []struct {
		id, routing, body string
	}{
		{"1", "r1", `{"cat":"alpha","sub":"x","price":10.5,"ts":"2026-11-01T00:00:00Z","body":"apache doris lakehouse","ann":"[doris](org) fast [search](feat)","vec":[1.0,0.0,0.0]}`},
		{"2", "r2", `{"cat":"alpha","sub":"y","price":20.5,"ts":"2026-11-02T00:00:00Z","body":"apache doris vector","ann":"vector [engine](tech)","vec":[0.8,0.6,0.0]}`},
		{"3", "r3", `{"cat":"beta","sub":"z","price":30.5,"ts":"2026-11-03T00:00:00Z","body":"doris hybrid query","ann":"plain text no tag","vec":[0.0,1.0,0.0]}`},
	} {
		st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/r70_prof/_doc/"+doc.id+"?routing="+doc.routing+"&refresh=true", doc.body, nil)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("index doc %s failed (%d): %s", doc.id, st, raw)
		}
	}

	// 1. enrichSearchProfilePayloadR62Search direct edge cases + computeSignificantTextProfileDebugR66
	if got := enrichSearchProfilePayloadR62Search(srv, nil, nil, nil, nil, 0, nil); got != nil {
		t.Fatalf("expected nil for nil profilePayload")
	}
	if got := enrichSearchProfilePayloadR62Search(srv, map[string]any{"shards": []map[string]any{}}, nil, &esast.SearchRequest{}, nil, 0, nil); got == nil {
		t.Fatalf("expected non-nil map for empty shards")
	}
	if got := computeSignificantTextProfileDebugR66(srv, nil, nil, nil, nil, nil, 5); got["total_buckets"] != 5 {
		t.Fatalf("expected fallbackBuckets=5 for nil stSpec, got %+v", got)
	}

	idxSc := srv.getOrCompileReadOnlySchema(context.Background(), "r70_prof")
	srv.mu.Lock()
	srv.clusterTransientSettings["search.aggs.rewrite_to_filter_by_filter"] = false
	srv.mu.Unlock()

	zero := 0
	profReq := &esast.SearchRequest{
		Size: &zero,
		Aggs: map[string]esast.AggSpec{
			"terms_from_filters": {
				Terms: &esast.TermsAggSpec{Field: "cat", CollectMode: "breadth_first"},
			},
			"filter_wrap": {
				Filter: &esast.Query{MatchAll: map[string]any{}},
				Aggs: map[string]esast.AggSpec{
					"nested_bf": {
						Terms: &esast.TermsAggSpec{Field: "cat", CollectMode: "breadth_first"},
						Aggs:  map[string]esast.AggSpec{"c": {Avg: &esast.MetricAggSpec{Field: "price"}}},
					},
					"map_bf": {
						Terms: &esast.TermsAggSpec{Field: "cat", ExecutionHint: "map", CollectMode: "breadth_first"},
						Aggs:  map[string]esast.AggSpec{"c": {Avg: &esast.MetricAggSpec{Field: "price"}}},
					},
				},
			},
			"num_terms": {
				Terms: &esast.TermsAggSpec{Field: "price"},
			},
			"adh": {
				AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Buckets: 2},
			},
			"card_direct": {
				Cardinality: &esast.MetricAggSpec{Field: "cat", ExecutionHint: "direct"},
			},
			"card_num": {
				Cardinality: &esast.MetricAggSpec{Field: "price"},
			},
			"card_kw": {
				Cardinality: &esast.MetricAggSpec{Field: "cat"},
			},
			"hist": {
				Histogram: &esast.HistogramAggSpec{Field: "price", Interval: 10},
			},
			"sig_cat": {
				Terms: &esast.TermsAggSpec{Field: "cat.keyword"},
				Aggs: map[string]esast.AggSpec{
					"sig_ann":  {SignificantText: &esast.TermsAggSpec{Field: "ann"}},
					"sig_body": {SignificantText: &esast.TermsAggSpec{Field: "body"}},
					"sig_ct":   {SignificantText: &esast.TermsAggSpec{Field: "all_text"}},
				},
			},
		},
	}
	baseProf := buildSearchProfilePayloadR61Search("r70_prof", profReq, 1000)
	// Pass empty allHits so QueryHits sampling path runs, plus empty aggsOut for StringTermsAggregatorFromFilters fallback.
	aggsOutMock := map[string]any{
		"adh": map[string]any{
			"buckets": []any{
				map[string]any{"key": "k1", "doc_count": int64(2)},
			},
		},
		"hist": map[string]any{
			"buckets": map[string]any{
				"0.0":  map[string]any{"doc_count": int64(1)},
				"10.0": map[string]any{"doc_count": int64(0)},
			},
		},
		"sig_cat": map[string]any{
			"buckets": map[string]any{
				"alpha": map[string]any{"doc_count": int64(2)},
			},
		},
	}
	// Trigger StringTermsAggregatorFromFilters even with cluster setting by passing a separate breadth_first top-level agg (already in profReq).
	enrichedProf := enrichSearchProfilePayloadR62Search(srv, baseProf, idxSc, profReq, aggsOutMock, 3, nil)
	shardsProf, _ := enrichedProf["shards"].([]map[string]any)
	if len(shardsProf) == 0 || shardsProf[0]["aggregations"] == nil {
		t.Fatalf("expected enriched aggregations profile, got %+v", enrichedProf)
	}

	// Test computeSignificantTextProfileDebugR66 directly with []map[string]any and []any parent buckets
	sampleHits := []HitRow{
		{ID: "1", Source: []byte(`{"cat":"alpha","ann":"[doris](org) fast","all_text":""}`), Schema: idxSc},
		{ID: "2", Source: []byte(`{"cat":"beta","body":"copy me"}`), Schema: idxSc},
	}
	stDbg1 := computeSignificantTextProfileDebugR66(
		srv, idxSc, &esast.SignificantTextAggSpec{Field: "ann"}, sampleHits,
		&esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "cat"}},
		map[string]any{"buckets": []map[string]any{{"key": "alpha"}}}, 0,
	)
	if stDbg1["total_buckets"] == nil {
		t.Fatalf("expected total_buckets in stDbg1")
	}
	stDbg2 := computeSignificantTextProfileDebugR66(
		srv, idxSc, &esast.SignificantTextAggSpec{Field: "all_text"}, sampleHits,
		&esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "cat.keyword"}},
		map[string]any{"buckets": []any{map[string]any{"key": "beta"}}}, 0,
	)
	if stDbg2["values_fetched"].(int64) < 1 {
		t.Fatalf("expected copy_to values_fetched >= 1, got %+v", stDbg2)
	}

	// 2. executeRRFSearchR62Search + cloneRetrieverWithFilterR70 + extractFieldValueStringR70 + extractRerankTextFromHitR70
	// Test cloneRetrieverWithFilterR70 for nil, KNN, RRF, Rule, TextSimilarityReranker
	if cloneRetrieverWithFilterR70(nil, nil) != nil {
		t.Fatalf("expected nil for nil retriever")
	}
	extraF := esast.QuerySlice{{Term: map[string]esast.TermEntry{"cat": {Value: "alpha"}}}}
	_ = cloneRetrieverWithFilterR70(&esast.RetrieverSpec{KNN: &esast.KNNRetrieverSpec{Field: "vec"}}, extraF)
	_ = cloneRetrieverWithFilterR70(&esast.RetrieverSpec{RRF: &esast.RRFRetrieverSpec{}}, extraF)
	_ = cloneRetrieverWithFilterR70(&esast.RetrieverSpec{Rule: &esast.RuleRetrieverSpec{Retriever: &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{}}}}, extraF)
	_ = cloneRetrieverWithFilterR70(&esast.RetrieverSpec{TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{}}, extraF)

	// Test extractFieldValueStringR70 & extractRerankTextFromHitR70
	if got := extractFieldValueStringR70(nil, "a"); got != "" {
		t.Fatalf("expected empty for nil map")
	}
	nestedMap := map[string]any{
		"nilv": nil,
		"arr":  []any{map[string]any{"k": []string{"s1", "s2"}}, 42},
		"a.b":  "flat_ab",
	}
	if got := extractFieldValueStringR70(nestedMap, "nilv"); got != "" {
		t.Fatalf("expected empty for nil value, got %q", got)
	}
	if got := extractFieldValueStringR70(nestedMap, "arr.k"); got != "s1 s2" {
		t.Fatalf("expected 's1 s2', got %q", got)
	}
	if got := extractFieldValueStringR70(nestedMap, "arr"); !strings.Contains(got, "42") {
		t.Fatalf("expected '42' in slice output, got %q", got)
	}
	if got := extractFieldValueStringR70(nestedMap, "a.b"); got != "flat_ab" {
		t.Fatalf("expected 'flat_ab', got %q", got)
	}
	if got := extractFieldValueStringR70(nestedMap, "missing.path"); got != "" {
		t.Fatalf("expected empty for missing path, got %q", got)
	}

	if got := extractRerankTextFromHitR70(nil, "body"); got != "" {
		t.Fatalf("expected empty for nil hit")
	}
	if got := extractRerankTextFromHitR70(map[string]any{"_source": json.RawMessage(`{"body":"from_raw"}`)}, "body"); got != "from_raw" {
		t.Fatalf("expected 'from_raw', got %q", got)
	}
	if got := extractRerankTextFromHitR70(map[string]any{"_source": []byte(`{"body":"from_bytes"}`)}, "body"); got != "from_bytes" {
		t.Fatalf("expected 'from_bytes', got %q", got)
	}
	if got := extractRerankTextFromHitR70(map[string]any{"_source": `{"body":"from_str"}`}, "body"); got != "from_str" {
		t.Fatalf("expected 'from_str', got %q", got)
	}
	if got := extractRerankTextFromHitR70(map[string]any{"fields": map[string]any{"body": []any{"from_fields"}}}, "body"); got != "from_fields" {
		t.Fatalf("expected 'from_fields', got %q", got)
	}
	if got := extractRerankTextFromHitR70(map[string]any{}, "body"); got != "" {
		t.Fatalf("expected empty for empty hit")
	}

	// executeRRFSearchR62Search: sub.query.KNN, explain=true, profile=true, track_total_hits=false, multi-shard sorting, standard Query==nil
	win := 5
	rc := 10
	rrfReq := &esast.SearchRequest{
		Size:           &win,
		Explain:        true,
		Profile:        true,
		TrackTotalHits: false,
		Rank:           &esast.RankSpec{RRF: &esast.RRFSpec{WindowSize: &win, RankConstant: &rc, Filter: &esast.Query{MatchAll: map[string]any{}}}},
		Retriever: &esast.RetrieverSpec{
			RRF: &esast.RRFRetrieverSpec{
				RankWindowSize: &win,
				RankConstant:   &rc,
				Retrievers: []esast.RetrieverSpec{
					{Rule: &esast.RuleRetrieverSpec{Retriever: nil}},
					{Standard: &esast.StandardRetrieverSpec{Query: nil}},
					{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{
						KNN: &esast.KNNQuery{Field: "vec", QueryVector: []float64{1.0, 0.0, 0.0}, K: 3, HasK: true, NumCandidates: 3, HasNumCandidates: true},
					}}},
				},
			},
		},
	}
	respRRF, stRRF, etRRF, erRRF := srv.executeRRFSearchR62Search(context.Background(), nil, "r70_prof", []string{"r70_prof"}, rrfReq, time.Now())
	if stRRF != http.StatusOK || respRRF["profile"] == nil {
		t.Fatalf("executeRRFSearchR62Search failed (%d %s %s): %+v", stRRF, etRRF, erRRF, respRRF)
	}

	// executeRRFSearchR62Search with top-level Query + KNN + Aggs matching 0 docs (MatchNone aggs path)
	rrfZeroReq := &esast.SearchRequest{
		Size:  &win,
		Query: &esast.Query{Term: map[string]esast.TermEntry{"cat": {Value: "no_such_cat"}}},
		KNN: esast.KNNSlice{{
			Field:            "vec",
			QueryVector:      []float64{1.0, 0.0, 0.0},
			NumCandidates:    2,
			HasNumCandidates: true,
			Filter:           esast.QuerySlice{{Term: map[string]esast.TermEntry{"cat": {Value: "no_such_cat"}}}},
		}},
		Rank: &esast.RankSpec{RRF: &esast.RRFSpec{WindowSize: &win, Filter: &esast.Query{MatchAll: map[string]any{}}}},
		Aggs: map[string]esast.AggSpec{
			"cats": {Terms: &esast.TermsAggSpec{Field: "cat"}},
		},
	}
	respRRFZero, stZ, _, _ := srv.executeRRFSearchR62Search(context.Background(), nil, "r70_prof", []string{"r70_prof"}, rrfZeroReq, time.Now())
	if stZ != http.StatusOK || respRRFZero["aggregations"] == nil {
		t.Fatalf("expected 200 and empty aggregations on 0-hit RRF, got %d: %+v", stZ, respRRFZero)
	}
}

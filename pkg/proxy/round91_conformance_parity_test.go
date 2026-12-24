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
	"math"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound91Parity_MovingFnShiftLookaheadAndRightEdge(t *testing.T) {
	t.Parallel()

	shift := 2
	win := 3
	buckets := []map[string]any{
		{"key": 1, "doc_count": 1, "v": map[string]any{"value": 10.0}},
		{"key": 2, "doc_count": 1, "v": map[string]any{"value": 20.0}},
		{"key": 3, "doc_count": 1, "v": map[string]any{"value": 30.0}},
		{"key": 4, "doc_count": 1, "v": map[string]any{"value": 40.0}},
	}
	subAggs := map[string]esast.AggSpec{
		"mf": {
			MovingFn: &esast.MovingAvgAggSpec{
				BucketsPath: "v",
				Window:      win,
				Shift:       &shift,
				Script:      "MovingFunctions.unweightedAvg(values)",
			},
		},
	}
	evaluateChildPipelineAggsWithoutBucketSort(buckets, subAggs)
	want := []float64{15, 20, 30, 35}
	for i, w := range want {
		got := buckets[i]["mf"].(map[string]any)["value"].(float64)
		if math.Abs(got-w) > 1e-6 {
			t.Fatalf("bucket %d moving_fn = %v, want %v", i, got, w)
		}
	}
}

func TestRound91Parity_ESQLRoundNullLargeIntAndMVDedupeSort(t *testing.T) {
	t.Parallel()

	if got := evalESQLFunc("ROUND", []any{12.34, nil}); got != nil {
		t.Fatalf("ROUND(12.34, NULL) = %#v, want nil", got)
	}
	if got := evalESQLFunc("ROUND", []any{12.34, int64(500)}); got != 12.34 {
		t.Fatalf("ROUND(12.34, 500) = %#v, want 12.34", got)
	}
	if got := evalESQLFunc("ROUND", []any{int64(9007199254740993), int64(0)}); got != int64(9007199254740993) {
		t.Fatalf("ROUND(9007199254740993, 0) = %#v, want exact int64", got)
	}
	if got, _ := evalESQLFuncRound57("MV_DEDUPE", []any{[]any{int64(1), json.Number("1"), float64(1), int64(2)}}); len(toESQLMultiValueSlice(got)) != 2 {
		t.Fatalf("MV_DEDUPE numeric cross-type = %#v, want 2 elements", got)
	}
	if got, _ := evalESQLFuncRound57("MV_DEDUPE", []any{[]any{nil}}); got != nil {
		t.Fatalf("MV_DEDUPE([nil]) = %#v, want untyped nil", got)
	}
	if got, _ := evalESQLFuncRound57("MV_SORT", []any{[]any{"b", nil, "a"}, "ASC"}); len(toESQLMultiValueSlice(got)) != 2 {
		t.Fatalf("MV_SORT with nil = %#v, want [a b]", got)
	}
}

func TestRound91Parity_SpatialCircleCartesianEdgeHolesAndBBox(t *testing.T) {
	t.Parallel()

	cartSc := schema.CompileIndexSchema("es_r91", "canvas", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"g": {Type: "shape"}},
	})
	docLine := map[string]any{"g": "LINESTRING (0 4, 10 4)"}
	circle := map[string]any{"type": "circle", "coordinates": []any{5.0, 5.0}, "radius": 2.0}
	if !evalDocGeoShapeQueryR64(cartSc, docLine, &esast.GeoShapeQuery{Field: "g", Relation: "INTERSECTS", Shape: circle}) {
		t.Fatal("expected Cartesian circle (5,5) r=2 to INTERSECT linestring (0,4)-(10,4)")
	}
	// Polygon with hole must NOT contain a circle overlapping the hole.
	polyWithHole := map[string]any{
		"g": map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{[]any{0.0, 0.0}, []any{20.0, 0.0}, []any{20.0, 20.0}, []any{0.0, 20.0}, []any{0.0, 0.0}},
				[]any{[]any{4.0, 4.0}, []any{6.0, 4.0}, []any{6.0, 6.0}, []any{4.0, 6.0}, []any{4.0, 4.0}},
			},
		},
	}
	if evalDocGeoShapeQueryR64(cartSc, polyWithHole, &esast.GeoShapeQuery{Field: "g", Relation: "CONTAINS", Shape: map[string]any{"type": "circle", "coordinates": []any{5.0, 5.0}, "radius": 2.0}}) {
		t.Fatal("expected polygon with hole NOT to CONTAINS circle overlapping hole")
	}
}

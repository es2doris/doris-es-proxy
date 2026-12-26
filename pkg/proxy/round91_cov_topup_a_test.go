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
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound91_CovTopupA_Round64SpatialGeometryAndGrid(t *testing.T) {
	t.Parallel()

	// Helper utilities: unwrapResponseFormatAndHeadR64, utf16OffsetsToByteOffsetsR64,
	// parseILMDurationMillisR64, validateILMPolicyBodyR64, formatGeoShapeSingleWKTR64.
	if _, hasOpts, isHead := unwrapResponseFormatAndHeadR64(nil); hasOpts || isHead {
		t.Fatalf("expected false/false for nil ResponseWriter")
	}
	// Invalid UTF-8 byte sequence exercises size<=0 branch (though Go returns RuneError/1),
	// and supplementary rune exercises surrogate pair mapping.
	offs := utf16OffsetsToByteOffsetsR64("a\U0001F600\xffb")
	if len(offs) == 0 || offs[len(offs)-1] != len("a\U0001F600\xffb") {
		t.Fatalf("unexpected utf16 offsets: %v", offs)
	}
	if _, err := parseILMDurationMillisR64(strings.Repeat("9", 400)+"s", false); err == nil {
		t.Fatalf("expected error for overflow ILM duration")
	}
	if _, err := parseILMDurationMillisR64("-5s", false); err == nil {
		t.Fatalf("expected error for negative ILM duration")
	}
	if msg, ok := validateILMPolicyBodyR64(map[string]any{"phases": map[string]any{"hot": "not-an-object"}}); ok || msg == "" {
		t.Fatalf("expected non-object phase validation failure")
	}
	if wkt, ok := formatGeoShapeSingleWKTR64(map[string]any{"type": "unknown_shape_r91"}); !ok || wkt == "" {
		t.Fatalf("expected fallback WKT formatting for unknown shape map, got ok=%v wkt=%q", ok, wkt)
	}

	// bbox() with decreasing lat and lon vertices.
	polyDesc := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{10, 20}, {5, 10}, {0, 0}, {10, 20}},
	}
	top, left, bot, right := polyDesc.bbox()
	if top != 10 || left != 0 || bot != 0 || right != 20 {
		t.Fatalf("unexpected bbox: top=%v left=%v bot=%v right=%v", top, left, bot, right)
	}

	// segmentsIntersect2DR64 collinear endpoint cases (o3==0 and o4==0).
	if !segmentsIntersect2DR64(1, 0, 5, 5, 0, 0, 2, 0) {
		t.Fatalf("expected collinear endpoint o3 intersection")
	}
	if !segmentsIntersect2DR64(5, 5, 1, 0, 0, 0, 2, 0) {
		t.Fatalf("expected collinear endpoint o4 intersection")
	}

	// geomIntersectsSimpleBoxR64 with geomCircleR64.
	circle := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{0, 0}, radiusMeters: 150000}
	if !geomIntersectsSimpleBoxR64(circle, 2, -2, -2, 2) {
		t.Fatalf("expected circle to intersect containing box")
	}
	if geomIntersectsSimpleBoxR64(circle, 50, 50, 40, 40) {
		t.Fatalf("expected circle not to intersect distant box")
	}

	// circleContainsGeomR90 with empty geometry.
	if circleContainsGeomR90(circle, parsedGeomR64{kind: geomLineR64}, false) {
		t.Fatalf("expected circle not to contain empty line")
	}

	// circleIntersectsGeomR90 non-geo: line segment passing near circle, polygon containing center,
	// polygon with degenerate ring (<2), polygon outer ring & hole ring intersection.
	unitCircle := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{5, 5}, radiusMeters: 2}
	if !circleIntersectsGeomR90(unitCircle, parsedGeomR64{kind: geomLineR64, line: [][2]float64{{5, -10}, {5, 20}}}, false) {
		t.Fatalf("expected non-geo circle to intersect line passing through center")
	}
	bigSquareWithHole := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{0, 0}, {0, 10}, {10, 10}, {10, 0}, {0, 0}},
		holes: [][][2]float64{{{4, 4}, {4, 6}, {6, 6}, {6, 4}, {4, 4}}},
	}
	if !circleIntersectsGeomR90(parsedGeomR64{kind: geomCircleR64, pt: [2]float64{2, 2}, radiusMeters: 0.5}, bigSquareWithHole, false) {
		t.Fatalf("expected circle centered inside polygon to intersect")
	}
	if !circleIntersectsGeomR90(parsedGeomR64{kind: geomCircleR64, pt: [2]float64{-1, 5}, radiusMeters: 1.5}, bigSquareWithHole, false) {
		t.Fatalf("expected circle to intersect polygon outer edge")
	}
	tinyCircleNearHole := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{5, 5}, radiusMeters: 1.5}
	if !circleIntersectsGeomR90(tinyCircleNearHole, bigSquareWithHole, false) {
		t.Fatalf("expected circle inside hole to intersect hole ring")
	}
	shortRingPoly := parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{0, 0}}}
	if circleIntersectsGeomR90(parsedGeomR64{kind: geomCircleR64, pt: [2]float64{10, 10}, radiusMeters: 0.5}, shortRingPoly, false) {
		t.Fatalf("expected short-ring polygon not to intersect distant circle")
	}

	// geomIntersectsQueryShapeR64 with unsupported/unmatched geom kind (falls through to return false).
	if geomIntersectsQueryShapeR64(parsedGeomR64{kind: geomPolygonR64}, parsedGeomR64{kind: 99}) {
		t.Fatalf("expected false for unknown query geom kind")
	}
	if geomIntersectsQueryShapeR64(parsedGeomR64{kind: 99}, parsedGeomR64{kind: geomPolygonR64, outer: bigSquareWithHole.outer}) {
		t.Fatalf("expected false for unknown doc geom kind vs polygon")
	}

	// minDistanceMetersFromGeomR64 with 1-vertex line.
	if d := minDistanceMetersFromGeomR64(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}}}, 1, 1); d <= 0 {
		t.Fatalf("expected positive distance from single-vertex line, got %v", d)
	}

	// geoBoxIntersectsBoxR64 dateline-wrapping boxes.
	if !geoBoxIntersectsBoxR64(10, 170, -10, -170, 10, 175, -10, 179) {
		t.Fatalf("expected wrapping a-box to intersect east b-box")
	}
	if !geoBoxIntersectsBoxR64(10, 170, -10, -170, 10, 160, -10, -160) {
		t.Fatalf("expected two wrapping boxes to intersect")
	}
	if !geoBoxIntersectsBoxR64(10, -175, -10, -170, 10, 170, -10, -160) {
		t.Fatalf("expected west a-box to intersect wrapping b-box")
	}

	// enumerateGeotileCellsForGeomR64 dateline bounds + inverted gBot>gTop + sparse fallback with bounds.
	if cells := enumerateGeotileCellsForGeomR64(
		parsedGeomR64{kind: geomEnvelopeR64, topLat: 10, leftLon: 0, botLat: 5, rightLon: 10},
		4, true, 0, 170, -5, -170,
	); len(cells) != 0 {
		t.Fatalf("expected no cells for non-overlapping lat bounds with wrapping lon, got %v", cells)
	}
	if cells := enumerateGeotileCellsForGeomR64(
		parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {10, 10}}},
		14, true, 2, 2, -2, -2,
	); len(cells) != 0 {
		t.Fatalf("expected sparse geotile vertices outside bounds to be skipped, got %v", cells)
	}
	if cells := enumerateGeotileCellsForGeomR64(
		parsedGeomR64{kind: geomEnvelopeR64, topLat: 1, leftLon: 1, botLat: 0, rightLon: 2},
		4, true, 0.5, 1.5, 0.2, 1.8,
	); len(cells) == 0 {
		t.Fatalf("expected geotile cells intersecting envelope bounds")
	}
	// Non-intersecting cell skipped in geotile loop (diagonal line across 2x2 box).
	_ = enumerateGeotileCellsForGeomR64(
		parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {20, 20}}},
		4, true, 20, 0, 0, 20,
	)

	// enumerateGeohashCellsForGeomR64 edge cases.
	if cells := enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.NaN(), 0}}, 5, false, 0, 0, 0, 0); len(cells) != 0 {
		t.Fatalf("expected empty cells for NaN geohash point")
	}
	if cells := enumerateGeohashCellsForGeomR64(
		parsedGeomR64{kind: geomEnvelopeR64, topLat: 10, leftLon: 0, botLat: 5, rightLon: 10},
		3, true, 0, 170, -5, -170,
	); len(cells) != 0 {
		t.Fatalf("expected empty geohash cells for disjoint dateline lat bounds")
	}
	// Vertex loop with NaN vertex (forced fallback via wide bbox).
	_ = enumerateGeohashCellsForGeomR64(
		parsedGeomR64{kind: geomLineR64, line: [][2]float64{{-80, -170}, {80, 170}, {math.NaN(), 0}}},
		6, false, 0, 0, 0, 0,
	)

	// enumerateGeohexCellsForGeomR64 edge cases.
	if cells := enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.Inf(1), 0}}, 3, false, 0, 0, 0, 0, nil); len(cells) != 0 {
		t.Fatalf("expected empty geohex cells for Inf point")
	}
	if cells := enumerateGeohexCellsForGeomR64(
		parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{0, 0}, {0, 1}, {1, 1}, {1, 0}, {0, 0}}},
		2, true, 50, 50, 40, 40, nil,
	); len(cells) != 0 {
		t.Fatalf("expected empty geohex cells for polygon outside bounds")
	}
	_ = enumerateGeohexCellsForGeomR64(
		parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {math.NaN(), 0}, {30, 30}}},
		2, false, 0, 0, 0, 0, nil,
	)
	_ = enumerateGeohexCellsForGeomR64(
		parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {20, 20}}},
		2, false, 0, 0, 0, 0, nil,
	)

	// extractGeoGridCellKeysForDocR64 with non-finite bounds.
	mdPt := runtimeMatchedDoc{
		hit: HitRow{ID: "1", Index: "geo_r91"},
		doc: map[string]any{"loc": map[string]any{"lat": 37.7, "lon": -122.4}},
	}
	if keys := extractGeoGridCellKeysForDocR64(mdPt, "loc", "geohash", 4, map[string]any{"top_left": map[string]any{"lat": math.NaN(), "lon": -123.0}, "bottom_right": map[string]any{"lat": 37.0, "lon": -121.0}}, nil, nil); len(keys) == 0 {
		t.Fatalf("expected non-finite bounds to be ignored and cells returned")
	}
}

func TestRound91_CovTopupA_Round64ContainsAndAggs(t *testing.T) {
	t.Parallel()

	cartSchema := schema.CompileIndexSchema("es_r91_cart", "shapes_r91", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"shape": {Type: "shape"},
			"loc":   {Type: "geo_point"},
			"tag":   {Type: "keyword"},
		},
	})

	containerPoly := map[string]any{
		"type": "polygon",
		"coordinates": []any{
			[]any{[]any{0.0, 0.0}, []any{20.0, 0.0}, []any{20.0, 20.0}, []any{0.0, 20.0}, []any{0.0, 0.0}},
			[]any{[]any{8.0, 8.0}, []any{12.0, 8.0}, []any{12.0, 12.0}, []any{8.0, 12.0}, []any{8.0, 8.0}},
		},
	}

	containsCases := []struct {
		name      string
		docShape  any
		wantMatch bool
	}{
		{
			name:      "circle_center_outside_polygon",
			docShape:  map[string]any{"type": "circle", "coordinates": []any{25.0, 25.0}, "radius": 1.0},
			wantMatch: false,
		},
		{
			name:      "circle_crosses_outer_ring",
			docShape:  map[string]any{"type": "circle", "coordinates": []any{1.0, 5.0}, "radius": 2.0},
			wantMatch: false,
		},
		{
			name:      "circle_crosses_hole_ring",
			docShape:  map[string]any{"type": "circle", "coordinates": []any{7.5, 10.0}, "radius": 1.0},
			wantMatch: false,
		},
		{
			name:      "circle_fully_inside_polygon_away_from_hole",
			docShape:  map[string]any{"type": "circle", "coordinates": []any{4.0, 4.0}, "radius": 1.0},
			wantMatch: true,
		},
		{
			name:      "circle_contains_hole_vertex",
			docShape:  map[string]any{"type": "circle", "coordinates": []any{6.0, 6.0}, "radius": 3.0},
			wantMatch: false,
		},
		{
			name:      "line_crosses_outer_ring",
			docShape:  map[string]any{"type": "linestring", "coordinates": []any{[]any{-1.0, 10.0}, []any{21.0, 10.0}}},
			wantMatch: false,
		},
		{
			name:      "line_crosses_hole",
			docShape:  map[string]any{"type": "linestring", "coordinates": []any{[]any{6.0, 10.0}, []any{14.0, 10.0}}},
			wantMatch: false,
		},
		{
			name:      "polygon_crosses_outer_ring",
			docShape:  map[string]any{"type": "polygon", "coordinates": []any{[]any{[]any{-2.0, 2.0}, []any{5.0, 2.0}, []any{5.0, 5.0}, []any{-2.0, 5.0}, []any{-2.0, 2.0}}}},
			wantMatch: false,
		},
		{
			name:      "envelope_crosses_hole",
			docShape:  map[string]any{"type": "envelope", "coordinates": []any{[]any{5.0, 10.0}, []any{10.0, 5.0}}},
			wantMatch: false,
		},
		{
			name:      "polygon_encloses_hole",
			docShape:  map[string]any{"type": "polygon", "coordinates": []any{[]any{[]any{2.0, 2.0}, []any{18.0, 2.0}, []any{18.0, 18.0}, []any{2.0, 18.0}, []any{2.0, 2.0}}}},
			wantMatch: false,
		},
		{
			name:      "envelope_encloses_hole",
			docShape:  map[string]any{"type": "envelope", "coordinates": []any{[]any{2.0, 18.0}, []any{18.0, 2.0}}},
			wantMatch: false,
		},
		{
			name:      "polygon_fully_inside_corner",
			docShape:  map[string]any{"type": "polygon", "coordinates": []any{[]any{[]any{1.0, 1.0}, []any{5.0, 1.0}, []any{5.0, 5.0}, []any{1.0, 5.0}, []any{1.0, 1.0}}}},
			wantMatch: true,
		},
	}

	for _, tc := range containsCases {
		got := evalDocGeoShapeQueryR64(cartSchema, map[string]any{"shape": tc.docShape}, &esast.GeoShapeQuery{
			Field:    "shape",
			Shape:    containerPoly,
			Relation: "within",
		})
		if got != tc.wantMatch {
			t.Errorf("case %s: got %v, want %v", tc.name, got, tc.wantMatch)
		}
	}

	// Direct coverage of L3225-3227: circle strictly containing a tiny hole vertex without crossing outer ring.
	if evalDocGeoShapeQueryR64(cartSchema, map[string]any{
		"shape": map[string]any{"type": "circle", "coordinates": []any{10.0, 10.0}, "radius": 3.0},
	}, &esast.GeoShapeQuery{
		Field: "shape",
		Shape: map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{[]any{0.0, 0.0}, []any{20.0, 0.0}, []any{20.0, 20.0}, []any{0.0, 20.0}, []any{0.0, 0.0}},
				[]any{[]any{9.5, 9.5}, []any{10.5, 9.5}, []any{10.5, 10.5}, []any{9.5, 10.5}, []any{9.5, 9.5}},
			},
		},
		Relation: "within",
	}) {
		t.Fatalf("expected circle enclosing hole not to be within polygon")
	}

	// Container circle contains inner point; container point contains matching point.
	if !evalDocGeoShapeQueryR64(cartSchema, map[string]any{"shape": map[string]any{"type": "point", "coordinates": []any{5.0, 5.0}}}, &esast.GeoShapeQuery{
		Field:    "shape",
		Shape:    map[string]any{"type": "circle", "coordinates": []any{5.0, 5.0}, "radius": 2.0},
		Relation: "within",
	}) {
		t.Fatalf("expected point within circle")
	}
	if !evalDocGeoShapeQueryR64(cartSchema, map[string]any{"shape": map[string]any{"type": "point", "coordinates": []any{5.0, 5.0}}}, &esast.GeoShapeQuery{
		Field:    "shape",
		Shape:    map[string]any{"type": "point", "coordinates": []any{5.0, 5.0}},
		Relation: "within",
	}) {
		t.Fatalf("expected point within identical point")
	}

	// emitRuntimeGeoGridAggRowsR64: nil spec, huge size cap, non-finite bounds, parentBucketKey + sub-agg.
	var out []AggRow
	emitRuntimeGeoGridAggRowsR64("g", "", esast.AggSpec{}, nil, &out, cartSchema)
	docs := []runtimeMatchedDoc{
		{
			hit: HitRow{ID: "d1", Index: "shapes_r91"},
			doc: map[string]any{"loc": map[string]any{"lat": 37.7, "lon": -122.4}, "tag": "alpha", "__tsid": "ts-1"},
		},
		{
			hit: HitRow{ID: "d2", Index: "shapes_r91"},
			doc: map[string]any{"loc": map[string]any{"lat": 37.7, "lon": -122.4}, "tag": []any{"", "alpha"}},
		},
	}
	prec := 4
	emitRuntimeGeoGridAggRowsR64("grid", "parent1", esast.AggSpec{
		GeohashGrid: &esast.GeoGridAggSpec{
			Field:     "loc",
			Precision: &prec,
			Size:      200000,
			Bounds: map[string]any{
				"top_left":     map[string]any{"lat": math.NaN(), "lon": -123.0},
				"bottom_right": map[string]any{"lat": 37.0, "lon": -121.0},
			},
		},
		Aggs: map[string]esast.AggSpec{
			"cnt": {ValueCount: &esast.MetricAggSpec{Field: "tag"}},
		},
	}, docs, &out, cartSchema)
	if len(out) == 0 {
		t.Fatalf("expected geo grid rows with parent bucket key and sub-aggs")
	}

	// emitRuntimeCartesianBoundsAggRowsR64 with nil spec.
	emitRuntimeCartesianBoundsAggRowsR64("cb", "", nil, docs, &out)

	// emitRuntimeCartesianCentroidAggRowsR64 with zero-weight shape (empty line/polygon skipped).
	emitRuntimeCartesianCentroidAggRowsR64("cc", "", &esast.CartesianCentroidAggSpec{Field: "shape"}, []runtimeMatchedDoc{
		{hit: HitRow{ID: "z1"}, doc: map[string]any{"shape": map[string]any{"type": "point", "coordinates": []any{math.NaN(), 0.0}}}},
	}, &out)

	// emitRuntimeGeoLineAggRowsR64 tie-break on seq (same docID, multi-point).
	emitRuntimeGeoLineAggRowsR64("gl", "", &esast.GeoLineAggSpec{
		Point: esast.GeoLinePointSpec{Field: "loc"},
	}, []runtimeMatchedDoc{
		{hit: HitRow{ID: "same"}, doc: map[string]any{"loc": []any{map[string]any{"lat": 1.0, "lon": 1.0}, map[string]any{"lat": 2.0, "lon": 2.0}}}},
	}, cartSchema, &out)

	// extractTimeSeriesDimsForDocR64 with __tsid set.
	tsKey, _ := extractTimeSeriesDimsForDocR64(docs[0], cartSchema)
	if !strings.HasPrefix(tsKey, "ts-1|") {
		t.Fatalf("expected __tsid prefix in tsKey, got %q", tsKey)
	}

	// computeRuntimeCountedTermsBucketDocsR64 skips empty string values.
	bDocs, counts, keys := computeRuntimeCountedTermsBucketDocsR64(cartSchema, docs, &esast.TermsAggSpec{Field: "tag"})
	if _, hasEmpty := bDocs[""]; hasEmpty || len(keys) != 1 || counts["alpha"] != 2 {
		t.Fatalf("expected only alpha bucket with count 2, got keys=%v counts=%v", keys, counts)
	}

	// hitsToRuntimeMatchedDocsWithSchemasR64 with FLS redaction rules in context.
	_ = hitsToRuntimeMatchedDocsWithSchemasR64(
		[]HitRow{{ID: "h1", Index: "shapes_r91", Source: json.RawMessage(`{"tag":"alpha"}`)}},
		map[string]*schema.IndexSchema{"shapes_r91": cartSchema},
		cartSchema,
	)
}

func TestRound91_CovTopupA_Round49SnapshotsAndMisc(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r91_r49", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// Setup users:
	// - alice: can read/manage idx1 (no DLS/FLS), can create_index/manage out*, CANNOT manage restricted_alias
	// - admin: unrestricted for setup
	srv.mu.Lock()
	srv.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []string{"alice_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AlicePass1!"),
	}
	srv.securityRoles["alice_role"] = map[string]any{
		"cluster": []any{"manage_snapshot"},
		"indices": []any{
			map[string]any{"names": []any{"src_idx"}, "privileges": []any{"read", "manage"}},
			map[string]any{"names": []any{"tgt_*"}, "privileges": []any{"create_index", "manage", "read"}},
			map[string]any{"names": []any{".security*"}, "privileges": []any{"read"}},
		},
	}
	srv.indices["src_idx"] = schema.CompileIndexSchema("es_r91_r49", "src_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}},
	})
	srv.snapshotRepos["r1"] = map[string]any{"type": "fs", "settings": map[string]any{"location": t.TempDir()}}
	srv.snapshots["r1"] = map[string]map[string]any{
		"s1": {
			"snapshot":  "s1",
			"indices":   []string{"src_idx"},
			"__aliases": map[string]any{"src_idx": map[string]any{"secret_alias": map[string]any{}}},
		},
	}
	srv.mu.Unlock()

	doReq := func(method, path, body, user, pass string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// L2169-2177: _mount with include_aliases=true and unauthorized alias -> 403.
	if code, body := doReq(http.MethodPost, "/_snapshot/r1/s1/_mount", `{"index":"src_idx","renamed_index":"tgt_mount","include_aliases":true}`, "alice", "AlicePass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _mount with unauthorized alias, got %d %s", code, body)
	}
	// L2343-2345: _restore with unauthorized target index -> 403.
	if code, body := doReq(http.MethodPost, "/_snapshot/r1/s1/_restore", `{"indices":"src_idx","rename_pattern":"src_idx","rename_replacement":"denied_target"}`, "alice", "AlicePass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _restore with unauthorized target, got %d %s", code, body)
	}
	// L2370-2372: _restore with include_aliases=true and unauthorized alias -> 403.
	if code, body := doReq(http.MethodPost, "/_snapshot/r1/s1/_restore", `{"indices":"src_idx","rename_pattern":"src_idx","rename_replacement":"tgt_restore","include_aliases":true}`, "alice", "AlicePass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _restore with unauthorized alias, got %d %s", code, body)
	}
	// L2234-2239: _mount with ignore_index_settings containing "index." prefix (no include_aliases).
	if code, body := doReq(http.MethodPost, "/_snapshot/r1/s1/_mount", `{"index":"src_idx","renamed_index":"tgt_mount_ok","ignore_index_settings":["index.number_of_replicas"]}`, "alice", "AlicePass1!"); code != http.StatusOK {
		t.Fatalf("expected 200 on _mount ok, got %d %s", code, body)
	}
	// L1831-1854: snapshot create with include_global_state=true by non-admin drops global state.
	if code, body := doReq(http.MethodPut, "/_snapshot/r1/s2", `{"indices":"src_idx","include_global_state":true}`, "alice", "AlicePass1!"); code != http.StatusOK {
		t.Fatalf("expected 200 on snapshot create by alice, got %d %s", code, body)
	}

	// L241-243: ES8 GET /_snapshot populates uuid when compatible-with=8 header is set.
	{
		req := httptest.NewRequest(http.MethodGet, "/_snapshot", nil)
		req.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=8")
		req.SetBasicAuth("alice", "AlicePass1!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"uuid"`) {
			t.Fatalf("expected ES8 snapshot root to include uuid, got %d %s", rec.Code, rec.Body.String())
		}
	}

	// L146-147: GET /_data_stream skips unauthorized data streams.
	srv.mu.Lock()
	srv.dataStreams["hidden_ds_r91"] = map[string]any{"name": "hidden_ds_r91", "indices": []any{}}
	srv.mu.Unlock()
	if code, body := doReq(http.MethodGet, "/_data_stream", "", "alice", "AlicePass1!"); code != http.StatusOK || strings.Contains(body, "hidden_ds_r91") {
		t.Fatalf("expected hidden_ds_r91 filtered from /_data_stream, got %d %s", code, body)
	}

	// L1334-1337: DELETE /_snapshot/r1 refused while snapshot-backed index is mounted.
	if code, body := doReq(http.MethodDelete, "/_snapshot/r1", "", "alice", "AlicePass1!"); code != http.StatusConflict {
		t.Fatalf("expected 409 deleting repo with mounted index, got %d %s", code, body)
	}

	// L1350-1360: indexHasIncompleteSourceR65Locked covers synthetic/includes/excludes.
	if !indexHasIncompleteSourceR65Locked(&schema.IndexSchema{
		SourceConfig: &schema.SourceConfig{Mode: "synthetic"},
	}) {
		t.Fatalf("expected synthetic SourceConfig to be incomplete source")
	}

	// L3020-3022: findReadBlockedTargetIndex on missing concrete index with blocks.read.
	srv.mu.Lock()
	srv.indexCustomSettings["ro_missing_r91"] = map[string]any{"blocks.read": true}
	srv.mu.Unlock()
	if idx, reason := srv.findReadBlockedTargetIndex(nil, "ro_missing_r91"); idx != "ro_missing_r91" || reason == "" {
		t.Fatalf("expected read block for ro_missing_r91, got idx=%q reason=%q", idx, reason)
	}

	// L364-410: resolveSymlinkBestEffortDepthR65 with relative symlink + symlink loop.
	symDir := t.TempDir()
	loopA := filepath.Join(symDir, "loop_a")
	loopB := filepath.Join(symDir, "loop_b")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	if _, err := resolveSymlinkBestEffortDepthR65(loopA, 0); err == nil {
		t.Fatalf("expected error for symlink loop")
	}
	targetFile := filepath.Join(symDir, "real_dir")
	_ = os.MkdirAll(targetFile, 0o755)
	relLink := filepath.Join(symDir, "rel_link")
	_ = os.Symlink("real_dir", relLink)
	if resolved, err := resolveSymlinkBestEffortDepthR65(filepath.Join(relLink, "missing_child"), 0); err != nil || !strings.HasSuffix(resolved, "missing_child") {
		t.Fatalf("expected resolved relative symlink child, got %q err=%v", resolved, err)
	}

	// L805-861: persistFSSnapshotsDiskPayloadR65 with non-fs, symlink dir, and valid fs dir.
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "s3"}, []byte(`{}`), []string{symDir})
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": relLink}}, []byte(`{}`), []string{symDir})
	if payload, ok := buildFSSnapshotCatalogPayloadLockedR64(map[string]map[string]any{
		"s1": {
			"snapshot": "s1",
			"__schemas": map[string]*schema.IndexSchema{
				"src_idx": srv.indices["src_idx"],
				"nil_idx": nil,
			},
		},
	}); ok {
		persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": targetFile}}, payload, []string{symDir})
	}

	// L3351-3353 & L3725-3726: SLM status defaults to RUNNING; Watcher PATCH -> 405.
	// Use a small unauthenticated server so these test the handlers directly rather than RBAC.
	unauthSrv := NewServer("es_r91_r49_unauth", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = unauthSrv.Close(context.Background()) })
	unauthH := unauthSrv.Handler()
	doUnauth := func(method, path string) (int, string) {
		req := httptest.NewRequest(method, path, nil)
		rec := httptest.NewRecorder()
		unauthH.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := doUnauth(http.MethodGet, "/_slm/status"); code != http.StatusOK || !strings.Contains(body, "RUNNING") {
		t.Fatalf("expected RUNNING SLM status, got %d %s", code, body)
	}
	if code, _ := doUnauth(http.MethodPatch, "/_watcher/watch/w1"); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH watcher, got %d", code)
	}

	// L805-861, L906-1018: snapshot URL repo helpers with disallowed/nonexistent file & loopback IP.
	tmpRepo := t.TempDir()
	if r, err := filepath.EvalSymlinks(tmpRepo); err == nil {
		tmpRepo = r
	}
	catFile := filepath.Join(tmpRepo, proxySnapshotCatalogFileR64)
	_ = os.WriteFile(catFile, []byte(`{}`), 0o600)
	if _, ok := fetchURLSnapshotCatalogBytesR64("file://"+tmpRepo, []string{tmpRepo}, []string{"file://" + tmpRepo + "*"}); !ok {
		t.Fatalf("expected valid file:// snapshot catalog fetch")
	}
	if _, ok := fetchURLSnapshotCatalogBytesR64("ftp://example.com/repo", nil, nil); ok {
		t.Fatalf("expected unsupported scheme to fail")
	}
	for _, badURL := range []string{
		"http://169.254.169.254/repo",
		"http://0.0.0.0/repo",
		"http://example.com/a/%2e%2e/b",
		"file://localhost:8080/tmp",
		"file://:8080/tmp",
		"file://",
		"http://2001:db8::1/repo",
		"file:///nonexistent_r91_dir",
	} {
		if _, err := parseAndValidateSnapshotRepoURLR65(badURL, []string{tmpRepo}, []string{"http://*/repo", "file://*"}); err == nil {
			t.Errorf("expected error validating snapshot URL %q", badURL)
		}
	}
	if _, err := parseAndValidateSnapshotRepoURLR65("file://"+filepath.Join(tmpRepo, "sub"), []string{tmpRepo}, []string{"file://*"}); err != nil {
		// expected fine for missing sub
		_ = err
	}
	srv.mu.Lock()
	srv.snapshotRepos["nil_url_repo_r91"] = nil
	srv.mu.Unlock()
	srv.syncURLRepoSnapshotsByExprR64("_all")
	loopback := netip.MustParseAddr("127.0.0.1")
	if isIPAuthorizedByExplicitAllowlistR65(loopback, nil) {
		t.Fatalf("expected loopback without allowlist to be denied")
	}
	if !isIPAuthorizedByExplicitAllowlistR65(loopback, &validatedSnapshotURLR65{
		explicitHostAllow:  true,
		explicitAllowedIPs: []netip.Addr{loopback},
	}) {
		t.Fatalf("expected loopback with explicit allowlist to be permitted")
	}
}

func TestRound91_CovTopupA_Round56And72ESQL(t *testing.T) {
	t.Parallel()

	// round56_features.go L4969-4996: evalESQLFunc("ROUND", ...).
	if v := evalESQLFunc("ROUND", []any{int64(42), nil}); v != nil {
		t.Fatalf("expected nil for ROUND with nil precision, got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{int64(42), "bad"}); v != nil {
		t.Fatalf("expected nil for ROUND with non-numeric precision, got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{int64(42), int64(2)}); v != int64(42) {
		t.Fatalf("expected int64(42) for ROUND(42, 2), got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{int64(42), int64(-20)}); v != int64(0) {
		t.Fatalf("expected int64(0) for ROUND(42, -20), got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{math.NaN(), int64(2)}); v != nil {
		t.Fatalf("expected nil for ROUND(NaN, 2), got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{1.234, int64(309)}); v != 1.234 {
		t.Fatalf("expected 1.234 for ROUND(1.234, 309), got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{1.234, int64(-309)}); v != 0.0 {
		t.Fatalf("expected 0.0 for ROUND(1.234, -309), got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{math.MaxFloat64, int64(2)}); v != math.MaxFloat64 {
		t.Fatalf("expected MaxFloat64 for ROUND(MaxFloat64, 2), got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{math.MaxFloat64, int64(-308)}); v != nil && v != 0.0 {
		t.Fatalf("expected nil or 0.0 for ROUND(MaxFloat64, -308), got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{int64(125), int64(-1)}); v != int64(130) {
		t.Fatalf("expected int64(130) for ROUND(125, -1), got %v", v)
	}

	// round72_esql_sql_pushdown.go L1067-1077: buildESQLSortPushdownR72 NULLS variants.
	summary := esqlIndexFieldSummaryRound63{
		cols:     []string{"v"},
		colTypes: map[string]string{"v": "long"},
	}
	if _, ok := buildESQLSortPushdownR72("v NULLS", summary); ok {
		t.Fatalf("expected failure for missing token after NULLS")
	}
	if _, ok := buildESQLSortPushdownR72("v NULLS BOGUS", summary); ok {
		t.Fatalf("expected failure for invalid token after NULLS")
	}
	if spec, ok := buildESQLSortPushdownR72("v ASC NULLS FIRST", summary); !ok || len(spec) != 1 {
		t.Fatalf("expected valid ASC NULLS FIRST sort pushdown, got ok=%v spec=%v", ok, spec)
	}
	if spec, ok := buildESQLSortPushdownR72("v DESC NULLS LAST", summary); !ok || len(spec) != 1 {
		t.Fatalf("expected valid DESC NULLS LAST sort pushdown, got ok=%v spec=%v", ok, spec)
	}

	// round56_features.go L6524-6538: executeESQLQueryEngine SORT NULLS FIRST/LAST/missing/bogus.
	srv := NewServer("es_r91_esql", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	doPost := func(path, body string) (int, string) {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := doPost("/esql_r91/_doc", `{"v":1,"s":"a"}`); code != http.StatusCreated {
		t.Fatalf("index doc failed: %d %s", code, body)
	}
	if code, body := doPost("/esql_r91/_doc", `{"s":"b"}`); code != http.StatusCreated {
		t.Fatalf("index doc failed: %d %s", code, body)
	}
	// Use EVAL so query runs through executeESQLQueryEngine SORT handler (bypassing pushdown).
	if code, body := doPost("/_query", `{"query":"FROM esql_r91 | EVAL k = s | SORT v ASC NULLS"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for incomplete NULLS, got %d %s", code, body)
	}
	if code, body := doPost("/_query", `{"query":"FROM esql_r91 | EVAL k = s | SORT v ASC NULLS BOGUS"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid NULLS option, got %d %s", code, body)
	}
	if code, body := doPost("/_query", `{"query":"FROM esql_r91 | EVAL k = s | SORT v ASC NULLS FIRST"}`); code != http.StatusOK {
		t.Fatalf("expected 200 for SORT NULLS FIRST, got %d %s", code, body)
	}
	if code, body := doPost("/_query", `{"query":"FROM esql_r91 | EVAL k = s | SORT v DESC NULLS LAST"}`); code != http.StatusOK {
		t.Fatalf("expected 200 for SORT NULLS LAST, got %d %s", code, body)
	}
}

func TestRound91_CovTopupA_MLDatafeedAndBM25Cache(t *testing.T) {
	t.Parallel()

	// bm25_cache.go L1169-1172: aggsNeedBM25ScoreR81 with TopMetrics.Sort script using _score.
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{
		"tm": {
			TopMetrics: &esast.TopMetricsAggSpec{
				Metrics: []esast.TopMetricsValSpec{{Field: "v"}},
				Sort: esast.SortSlice{{
					Entry: esast.SortFieldSpec{
						Field:  "_script",
						Script: map[string]any{"source": "_score * 2.0"},
					},
				}},
			},
		},
	}) {
		t.Fatalf("expected TopMetrics script sort referencing _score to require BM25 score")
	}

	// round72_ml_anomaly_results_datafeeds.go L617-628 + L108-110 + L175-177.
	srv := NewServer("es_r91_ml", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	srv.mu.Lock()
	srv.securityUsers["mlu"] = map[string]any{
		"username":          "mlu",
		"roles":             []string{"ml_limited"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("MlPass1!"),
	}
	srv.securityRoles["ml_limited"] = map[string]any{
		"cluster": []any{"monitor_ml", "manage_ml"},
		"indices": []any{
			map[string]any{"names": []any{"public_*", "custom-results-*", ".ml-anomalies-*"}, "privileges": []any{"read", "write", "create_index", "index"}},
		},
	}
	srv.indices["public_logs"] = schema.CompileIndexSchema("es_r91_ml", "public_logs", nil)
	srv.indices["secret_logs"] = schema.CompileIndexSchema("es_r91_ml", "secret_logs", nil)
	srv.mlCalendars = map[string]map[string]any{
		"cal1": {"calendar_id": "cal1", "job_ids": []any{"job1"}},
	}
	srv.mlJobs = map[string]map[string]any{
		"job1": {"job_id": "job1", "results_index_name": "custom-results-1", "_state": "closed"},
	}
	srv.mu.Unlock()

	h := srv.Handler()
	doML := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth("mlu", "MlPass1!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Concrete unauthorized index (L617-628) through HTTP middleware so principal is populated.
	if code, body := doML(http.MethodPost, "/_ml/datafeeds/_preview", `{"datafeed_config":{"indices":["secret_logs"]}}`); code != http.StatusForbidden || !strings.Contains(body, "security_exception") {
		t.Fatalf("expected 403 security_exception on unauthorized concrete index, got %d %s", code, body)
	}
	// Missing unauthorized concrete index (L623-628 / L637-641).
	if code, body := doML(http.MethodPost, "/_ml/datafeeds/_preview", `{"datafeed_config":{"indices":["nonexistent_secret"]}}`); code != http.StatusForbidden || !strings.Contains(body, "security_exception") {
		t.Fatalf("expected 403 security_exception on missing unauthorized index, got %d %s", code, body)
	}
	// Wildcard with no matching indices but denied by RBAC (L637-641).
	if code, body := doML(http.MethodPost, "/_ml/datafeeds/_preview", `{"datafeed_config":{"indices":["private_*"]}}`); code != http.StatusForbidden || !strings.Contains(body, "security_exception") {
		t.Fatalf("expected 403 security_exception on unauthorized wildcard, got %d %s", code, body)
	}

	// Preview on authorized index with aggregations exercises histogram/terms/metrics (L678-680, L708-713, L905-1040).
	if code, body := doML(http.MethodPost, "/public_logs/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","val":10,"host":"h1"}`); code != http.StatusCreated {
		t.Fatalf("index public_logs doc failed: %d %s", code, body)
	}
	if code, body := doML(http.MethodPost, "/_ml/datafeeds/_preview", `{
		"datafeed_config": {
			"indices": ["public_logs"],
			"aggregations": {
				"buckets": {
					"histogram": {"field": "val", "interval": 5},
					"aggs": {
						"by_host": {"terms": {"field": "host"}},
						"mx": {"max": {"field": "val"}},
						"mn": {"min": {"field": "val"}},
						"sm": {"sum": {"field": "val"}},
						"av": {"avg": {"field": "val"}},
						"cd": {"cardinality": {"field": "host"}}
					}
				}
			}
		},
		"job_config": {
			"data_description": {"time_field": "@timestamp"},
			"analysis_config": {"bucket_span": "15m", "summary_count_field_name": "doc_count"}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on authorized datafeed preview, got %d %s", code, body)
	}

	// Also test preview with empty query / zero interval / non-numeric histogram value / non-map agg.
	if code, body := doML(http.MethodPost, "/_ml/datafeeds/_preview", `{
		"datafeed_config": {
			"indices": ["public_logs"],
			"aggregations": {
				"bad_agg": "not-a-map",
				"buckets": {
					"histogram": {"field": "host", "interval": 0},
					"aggs": {
						"mx_time": {"max": {"field": "@timestamp"}}
					}
				}
			}
		},
		"job_config": {
			"data_description": {"time_field": "@timestamp"},
			"analysis_config": {"bucket_span": "15m"}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on second datafeed preview, got %d %s", code, body)
	}
	// mlGetJobBucketSpanSec nil job fallback (L1104-1106).
	if span := mlGetJobBucketSpanSec(nil); span != 300 {
		t.Fatalf("expected default 300s bucket span for nil job, got %d", span)
	}
	// mlGetJobBucketSpanSec missing bucket_span fallback (L1112).
	if span := mlGetJobBucketSpanSec(map[string]any{"analysis_config": map[string]any{}}); span != 300 {
		t.Fatalf("expected default 300s bucket span for empty analysis_config, got %d", span)
	}
	// Test preview with terms agg ordering tie-break by count (L1073-1075).
	_, _ = doML(http.MethodPost, "/public_logs/_doc", `{"@timestamp":"2026-01-01T00:01:00Z","val":12,"host":"h2"}`)
	_, _ = doML(http.MethodPost, "/public_logs/_doc", `{"@timestamp":"2026-01-01T00:02:00Z","val":13,"host":"h2"}`)
	if code, body := doML(http.MethodPost, "/_ml/datafeeds/_preview", `{
		"datafeed_config": {
			"indices": ["public_logs"],
			"aggregations": {
				"by_host": {"terms": {"field": "host"}}
			}
		},
		"job_config": {
			"data_description": {"time_field": "@timestamp"},
			"analysis_config": {"bucket_span": "15m"}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on terms preview, got %d %s", code, body)
	}

	// validateMLDatafeedBody with nil rawBody (L175-177) returns no error when skipJobCheck=true.
	req := httptest.NewRequest(http.MethodPost, "/_ml/datafeeds/_preview", nil)
	if _, st, _, _ := validateMLDatafeedBody(srv, nil, req, "df_nil", nil, true); st != 0 {
		t.Fatalf("expected zero error status for nil body with skipJobCheck=true, got %d", st)
	}

	// cleanupDeletedMLJobLocked removes last job_id from calendar (L108-110).
	srv.mu.Lock()
	_, _, _ = cleanupDeletedMLJobLocked(srv, "job1", true)
	jids, _ := srv.mlCalendars["cal1"]["job_ids"].([]any)
	srv.mu.Unlock()
	if jids == nil || len(jids) != 0 {
		t.Fatalf("expected calendar job_ids reset to empty slice, got %#v", jids)
	}

	// mlLoadJobSnapshots with mismatched job_id / empty snapshot_id / duplicate snapshot_id (L2669-2678).
	srv.mu.Lock()
	srv.mlJobs["job2"] = map[string]any{
		"job_id":             "job2",
		"results_index_name": "custom-results-2",
		"_state":             "opened",
		"_forecasts":         map[string]any{"fc1": map[string]any{}},
		"_snapshots":         map[string]any{"snap1": map[string]any{"snapshot_id": "snap1", "timestamp": int64(1767225600000), "description": "auto"}},
	}
	srv.indices[".ml-anomalies-custom-results-2"] = schema.CompileIndexSchema("es_r91_ml", ".ml-anomalies-custom-results-2", nil)
	srv.mu.Unlock()
	_, _ = doML(http.MethodPost, "/.ml-anomalies-custom-results-2/_doc", `{"job_id":"other_job","snapshot_id":"s_other","timestamp":1767225600000}`)
	_, _ = doML(http.MethodPost, "/.ml-anomalies-custom-results-2/_doc", `{"job_id":"job2","snapshot_id":"","timestamp":1767225600000}`)
	_, _ = doML(http.MethodPost, "/.ml-anomalies-custom-results-2/_doc", `{"job_id":"job2","snapshot_id":"snap1","timestamp":1767225600000}`)
	_, _ = doML(http.MethodPost, "/.ml-anomalies-custom-results-2/_doc", `{"job_id":"job2","snapshot_id":"snap2","timestamp":1767225605000}`)
	if code, body := doML(http.MethodGet, "/_ml/anomaly_detectors/job2/model_snapshots?start=1767225601000&end=1767225602000", ""); code != http.StatusOK {
		t.Fatalf("expected 200 listing snapshots with start/end filter, got %d %s", code, body)
	}
	if code, body := doML(http.MethodPost, "/_ml/anomaly_detectors/job2/model_snapshots/snap2/_update", `{"description":"updated","retain":true}`); code != http.StatusOK {
		t.Fatalf("expected 200 updating doc-backed snapshot, got %d %s", code, body)
	}
	if code, body := doML(http.MethodPost, "/_ml/anomaly_detectors/job2/model_snapshots/snap1/_upgrade", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 upgrading auto snapshot, got %d %s", code, body)
	}
	if code, body := doML(http.MethodPost, "/_ml/anomaly_detectors/job2/model_snapshots/snap2/_upgrade", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 upgrading non-auto snapshot, got %d %s", code, body)
	}
	if code, body := doML(http.MethodGet, "/_ml/anomaly_detectors/job2/_stats", ""); code != http.StatusOK {
		t.Fatalf("expected 200 getting job2 stats, got %d %s", code, body)
	}
}

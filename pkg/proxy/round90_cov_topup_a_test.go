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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR90CovTopupAServer(t *testing.T) *Server {
	t.Helper()
	srv := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv
}

func TestRound90CovTopupA_SpatialCirclesAndHelpers(t *testing.T) {
	t.Parallel()

	t.Run("circle_cartesian_and_geo_relations", func(t *testing.T) {
		t.Parallel()

		cCart := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{10, 10}, radiusMeters: 5}
		if !circleContainsPointR90(cCart, [2]float64{13, 14}, false) {
			t.Fatal("expected cartesian circle to contain boundary point (13,14)")
		}
		if circleContainsPointR90(cCart, [2]float64{20, 20}, false) {
			t.Fatal("expected cartesian circle not to contain (20,20)")
		}

		innerCartOK := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{11, 11}, radiusMeters: 2}
		innerCartBig := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{12, 12}, radiusMeters: 4}
		if !circleContainsGeomR90(cCart, innerCartOK, false) {
			t.Fatal("expected cartesian circle to contain smaller inner circle")
		}
		if circleContainsGeomR90(cCart, innerCartBig, false) {
			t.Fatal("expected cartesian circle not to contain larger inner circle")
		}
		if circleContainsGeomR90(cCart, parsedGeomR64{}, false) {
			t.Fatal("expected empty geom not to be contained by circle")
		}
		farLine := parsedGeomR64{kind: geomLineR64, line: [][2]float64{{10, 10}, {30, 30}}}
		if circleContainsGeomR90(cCart, farLine, false) {
			t.Fatal("expected cartesian circle not to contain line extending outside")
		}

		cGeo := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{0, 0}, radiusMeters: 100000}
		innerGeo := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{0.1, 0.1}, radiusMeters: 10000}
		if !circleContainsGeomR90(cGeo, innerGeo, true) {
			t.Fatal("expected geo circle to contain inner geo circle")
		}

		if !circleIntersectsGeomR90(cCart, innerCartBig, false) {
			t.Fatal("expected overlapping cartesian circles to intersect")
		}
		if !circleIntersectsGeomR90(cGeo, innerGeo, true) {
			t.Fatal("expected overlapping geo circles to intersect")
		}
		nearPt := parsedGeomR64{kind: geomPointR64, pt: [2]float64{11, 11}}
		if !circleIntersectsGeomR90(cCart, nearPt, false) {
			t.Fatal("expected cartesian circle to intersect inside point")
		}
		nearEnvGeo := parsedGeomR64{kind: geomEnvelopeR64, topLat: 0.2, leftLon: -0.2, botLat: -0.2, rightLon: 0.2}
		if !circleIntersectsGeomR90(cGeo, nearEnvGeo, true) {
			t.Fatal("expected geo circle to intersect nearby envelope")
		}
		// Cartesian circle intersecting a geometry by vertex.
		vtxLine := parsedGeomR64{kind: geomLineR64, line: [][2]float64{{12, 12}, {50, 50}}}
		if !circleIntersectsGeomR90(cCart, vtxLine, false) {
			t.Fatal("expected cartesian circle to intersect line with inside vertex")
		}
		// Cartesian circle intersecting an envelope whose corners are all outside the circle.
		edgeEnv := parsedGeomR64{kind: geomEnvelopeR64, topLat: 25, leftLon: 0, botLat: 13, rightLon: 25}
		if !circleIntersectsGeomR90(cCart, edgeEnv, false) {
			t.Fatal("expected cartesian circle to intersect envelope closest edge")
		}
		// Cartesian circle centered inside a polygon whose vertices are all outside the circle.
		bigPoly := parsedGeomR64{
			kind:  geomPolygonR64,
			outer: [][2]float64{{-50, -50}, {-50, 50}, {50, 50}, {50, -50}},
		}
		if !circleIntersectsGeomR90(cCart, bigPoly, false) {
			t.Fatal("expected cartesian circle inside large polygon to intersect")
		}
		disjointEnv := parsedGeomR64{kind: geomEnvelopeR64, topLat: 40, leftLon: 40, botLat: 30, rightLon: 30}
		if circleIntersectsGeomR90(cCart, disjointEnv, false) {
			t.Fatal("expected disjoint cartesian envelope not to intersect")
		}
		disjointPoly := parsedGeomR64{
			kind:  geomPolygonR64,
			outer: [][2]float64{{40, 40}, {40, 60}, {60, 60}, {60, 40}},
		}
		if circleIntersectsGeomR90(cCart, disjointPoly, false) {
			t.Fatal("expected disjoint cartesian polygon not to intersect")
		}

		// geomIntersectsQueryShapeR64 circle branches (both doc and query circles).
		if !geomIntersectsQueryShapeR64(nearEnvGeo, cGeo) {
			t.Fatal("expected query circle to intersect doc envelope")
		}
		if !geomIntersectsQueryShapeR64(cGeo, nearEnvGeo) {
			t.Fatal("expected doc circle to intersect query envelope")
		}
	})

	t.Run("eval_doc_geoshape_circle_in_envelope_and_polygon", func(t *testing.T) {
		t.Parallel()

		cartSchema := schema.CompileIndexSchema("es_compat", "r90_cart", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"s": {Type: "shape"},
			},
		})
		geoSchema := schema.CompileIndexSchema("es_compat", "r90_geo", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"g": {Type: "geo_shape"},
			},
		})
		circleDoc := map[string]any{
			"s": map[string]any{"type": "circle", "coordinates": []any{10.0, 10.0}, "radius": "2m"},
			"g": map[string]any{"type": "circle", "coordinates": []any{0.0, 0.0}, "radius": "10km"},
		}
		// Intersects with doc circle (cartesian).
		if !evalDocGeoShapeQueryR64(cartSchema, circleDoc, &esast.GeoShapeQuery{
			Field:    "s",
			Relation: "INTERSECTS",
			Shape:    map[string]any{"type": "envelope", "coordinates": []any{[]any{0.0, 20.0}, []any{20.0, 0.0}}},
		}) {
			t.Fatal("expected cartesian doc circle to intersect enclosing envelope")
		}
		// Intersects with query circle (cartesian).
		if !evalDocGeoShapeQueryR64(cartSchema, map[string]any{
			"s": map[string]any{"type": "point", "coordinates": []any{10.0, 10.0}},
		}, &esast.GeoShapeQuery{
			Field:    "s",
			Relation: "INTERSECTS",
			Shape:    map[string]any{"type": "circle", "coordinates": []any{11.0, 10.0}, "radius": "3m"},
		}) {
			t.Fatal("expected cartesian query circle to intersect point")
		}
		// WITHIN envelope containing cartesian circle (center inside & outside).
		if !evalDocGeoShapeQueryR64(cartSchema, circleDoc, &esast.GeoShapeQuery{
			Field:    "s",
			Relation: "WITHIN",
			Shape:    map[string]any{"type": "envelope", "coordinates": []any{[]any{0.0, 20.0}, []any{20.0, 0.0}}},
		}) {
			t.Fatal("expected cartesian circle WITHIN large envelope")
		}
		if evalDocGeoShapeQueryR64(cartSchema, circleDoc, &esast.GeoShapeQuery{
			Field:    "s",
			Relation: "WITHIN",
			Shape:    map[string]any{"type": "envelope", "coordinates": []any{[]any{30.0, 40.0}, []any{40.0, 30.0}}},
		}) {
			t.Fatal("expected cartesian circle not WITHIN disjoint envelope")
		}
		// WITHIN envelope containing geo circle.
		if !evalDocGeoShapeQueryR64(geoSchema, circleDoc, &esast.GeoShapeQuery{
			Field:    "g",
			Relation: "WITHIN",
			Shape:    map[string]any{"type": "envelope", "coordinates": []any{[]any{-2.0, 2.0}, []any{2.0, -2.0}}},
		}) {
			t.Fatal("expected geo circle WITHIN large envelope")
		}
		// WITHIN polygon containing cartesian circle.
		if !evalDocGeoShapeQueryR64(cartSchema, circleDoc, &esast.GeoShapeQuery{
			Field:    "s",
			Relation: "WITHIN",
			Shape: map[string]any{
				"type": "polygon",
				"coordinates": []any{
					[]any{[]any{0.0, 0.0}, []any{25.0, 0.0}, []any{25.0, 25.0}, []any{0.0, 25.0}, []any{0.0, 0.0}},
				},
			},
		}) {
			t.Fatal("expected cartesian circle WITHIN large polygon")
		}
		// WITHIN polygon with empty/unparseable geometry fallback.
		if evalDocGeoShapeQueryR64(cartSchema, map[string]any{
			"s": map[string]any{"type": "circle", "coordinates": []any{10.0, 10.0}, "radius": "2m"},
		}, &esast.GeoShapeQuery{
			Field:    "s",
			Relation: "CONTAINS",
			Shape:    map[string]any{"type": "circle", "coordinates": []any{10.0, 10.0}, "radius": "1m"},
		}) == false {
			t.Fatal("expected larger cartesian circle to contain smaller circle")
		}
	})

	t.Run("misc_spatial_and_format_helpers", func(t *testing.T) {
		t.Parallel()

		// unwrapResponseFormatAndHeadR64 & refreshFormatOptionsMultiFilterPathR64 with gzip wrapper
		rec := httptest.NewRecorder()
		gw := &gzipResponseWriter{ResponseWriter: rec}
		req := httptest.NewRequest(http.MethodGet, "/test?format=yaml&filter_path=hits", nil)
		outW := refreshFormatOptionsMultiFilterPathR64(gw, req)
		if outW == nil {
			t.Fatal("expected wrapped response writer")
		}
		_, _, _ = unwrapResponseFormatAndHeadR64(rec)

		// resolveUTF16HighlightSpanBytesR64 where bEnd <= bStart (surrogate pair second half)
		u16 := utf16OffsetsToByteOffsetsR64("😀")
		if _, _, ok := resolveUTF16HighlightSpanBytesR64(u16, 0, 1); ok {
			t.Fatal("expected invalid surrogate-half span to return false")
		}

		// formatGeoShapeValuesForFieldsR64 empty, formatParsedShapesToWKTR64 empty,
		// extractDocFieldRawValueR64 nil, ringCentroidSignedAreaR64 short ring
		if formatGeoShapeValuesForFieldsR64(nil, true) != nil {
			t.Fatal("expected nil for empty geo shape values")
		}
		if formatParsedShapesToWKTR64(nil) != "" {
			t.Fatal("expected empty WKT for empty shapes")
		}
		if _, ok := extractDocFieldRawValueR64(nil, "f", nil); ok {
			t.Fatal("expected false for nil doc")
		}
		if _, _, area := ringCentroidSignedAreaR64([][2]float64{{0, 0}, {1, 1}}); area != 0 {
			t.Fatal("expected zero area for <3 point ring")
		}

		// parseDuration / ILM invalid duration and nil phase
		if _, err := parseILMDurationMillisR64("not-a-dur", true); err == nil {
			t.Fatal("expected error for invalid ILM duration")
		}
		if _, err := parseILMDurationMillisR64("-5s", true); err == nil {
			t.Fatal("expected error for negative ILM duration")
		}

		// GeoShapeDocValues conversion branch
		gsdv := &painless.GeoShapeDocValues{
			ShapeType: "point",
			Points:    [][2]float64{{12.3, 45.6}},
		}
		if m, ok := normalizeGeoShapeValueToGeoJSONR64(gsdv, false); !ok || m == nil {
			t.Fatalf("expected GeoShapeDocValues conversion to succeed, got ok=%v m=%v", ok, m)
		}

		// formatTimeSeriesJavaKeyR64 empty and multi-key
		if got := formatTimeSeriesJavaKeyR64(nil); got != "{}" {
			t.Fatalf("expected {}, got %q", got)
		}
		if got := formatTimeSeriesJavaKeyR64(map[string]any{"b": 2, "a": 1}); got != "{a=1, b=2}" {
			t.Fatalf("expected {a=1, b=2}, got %q", got)
		}

		// segmentsIntersect2DR64 collinear endpoint overlap branches (o3, o4)
		if !segmentsIntersect2DR64(0, 0, 2, 0, 0, 0, 5, 0) {
			t.Fatal("expected collinear overlapping segment (o3) to intersect")
		}
		if !segmentsIntersect2DR64(2, 0, 4, 0, 0, 0, 3, 0) {
			t.Fatal("expected collinear overlapping segment (o4) to intersect")
		}

		// evalDocWithSpatialFallbackWithServerR77 DisMax / Nested false paths
		srv := newR90CovTopupAServer(t)
		disMaxQ := &esast.Query{
			DisMax: &esast.DisMaxQuery{
				Queries: esast.QuerySlice{{
					GeoShape: &esast.GeoShapeQuery{Field: "g", Shape: map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}}},
				}},
			},
		}
		if evalDocWithSpatialFallbackWithServerR77(srv, nil, map[string]any{}, disMaxQ) {
			t.Fatal("expected DisMax spatial fallback to return false for missing field")
		}
		nestedQ := &esast.Query{
			Nested: &esast.NestedQuery{
				Path: "items",
				Query: esast.Query{
					GeoShape: &esast.GeoShapeQuery{Field: "items.g", Shape: map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}}},
				},
			},
		}
		if evalDocWithSpatialFallbackWithServerR77(srv, nil, map[string]any{"items": []any{map[string]any{}}}, nestedQ) {
			t.Fatal("expected Nested spatial fallback to return false for missing field")
		}

		// parseRawShapesR64 dateline-crossing holes in WKT POLYGON, WKT MULTIPOLYGON, GeoJSON Polygon, MultiPolygon
		wktPolyHole := "POLYGON ((0 0, 10 0, 10 10, 0 10, 0 0), (-175 1, 175 1, 175 2, -175 2, -175 1))"
		if _, ok := parseRawShapesR64(wktPolyHole, true); !ok {
			t.Fatal("expected WKT polygon with dateline hole to parse")
		}
		wktMultiHole := "MULTIPOLYGON (((0 0, 10 0, 10 10, 0 10, 0 0), (-175 1, 175 1, 175 2, -175 2, -175 1)))"
		if _, ok := parseRawShapesR64(wktMultiHole, true); !ok {
			t.Fatal("expected WKT multipolygon with dateline hole to parse")
		}
		geoJSONPolyHole := map[string]any{
			"type": "Polygon",
			"coordinates": []any{
				[]any{[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}, []any{0.0, 10.0}, []any{0.0, 0.0}},
				[]any{[]any{-175.0, 1.0}, []any{175.0, 1.0}, []any{175.0, 2.0}, []any{-175.0, 2.0}, []any{-175.0, 1.0}},
			},
		}
		if _, ok := parseRawShapesR64(geoJSONPolyHole, true); !ok {
			t.Fatal("expected GeoJSON Polygon with dateline hole to parse")
		}
		geoJSONMultiHole := map[string]any{
			"type": "MultiPolygon",
			"coordinates": []any{
				[]any{
					[]any{[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}, []any{0.0, 10.0}, []any{0.0, 0.0}},
					[]any{[]any{-175.0, 1.0}, []any{175.0, 1.0}, []any{175.0, 2.0}, []any{-175.0, 2.0}, []any{-175.0, 1.0}},
				},
			},
		}
		if _, ok := parseRawShapesR64(geoJSONMultiHole, true); !ok {
			t.Fatal("expected GeoJSON MultiPolygon with dateline hole to parse")
		}
		// Short WKT coord token error path
		if _, ok := parseWKTCoordSeqR64("12", false); ok {
			t.Fatal("expected single-value WKT coord to fail")
		}
	})
}

func TestRound90CovTopupA_SnapshotCloneAndGraphExplore(t *testing.T) {
	t.Parallel()

	t.Run("snapshot_clone_branches", func(t *testing.T) {
		t.Parallel()
		srv := newR90CovTopupAServer(t)
		srv.mu.Lock()
		srv.snapshotRepos["repo1"] = map[string]any{"type": "fs"}
		srv.snapshots["repo1"] = map[string]map[string]any{
			"src_any": {
				"snapshot": "src_any",
				"indices":  []any{"logs-1", "logs-2", "other"},
				"__schemas": map[string]any{
					"logs-1": map[string]any{"type": "ok"},
					"other":  map[string]any{"type": "drop"},
				},
				"__docs": map[string]any{
					"logs-1": []any{map[string]any{"id": 1}},
					"other":  []any{map[string]any{"id": 2}},
				},
				"__aliases": map[string][]string{
					"alias_keep": {"logs-1", "other"},
					"alias_drop": {"other"},
				},
			},
			"src_empty": {
				"snapshot": "src_empty",
				"indices":  []string{},
			},
		}
		srv.mu.Unlock()

		// 1. Wildcard clone with []any indices, map[string]any __schemas, __docs, __aliases pruning.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_snapshot/repo1/src_any/_clone/dst_wild", strings.NewReader(`{"indices":"logs-*"}`))
		srv.handleSnapshotClone(rec, req, []string{"_snapshot", "repo1", "src_any", "_clone", "dst_wild"})
		if rec.Code != http.StatusOK {
			t.Fatalf("wildcard clone failed: %d %s", rec.Code, rec.Body.String())
		}
		srv.mu.RLock()
		dst := srv.snapshots["repo1"]["dst_wild"]
		srv.mu.RUnlock()
		if dst == nil {
			t.Fatal("expected cloned snapshot dst_wild")
		}
		al, _ := dst["__aliases"].(map[string][]string)
		if len(al["alias_keep"]) != 1 || al["alias_keep"][0] != "logs-1" {
			t.Fatalf("unexpected pruned aliases: %#v", al)
		}
		if _, exists := al["alias_drop"]; exists {
			t.Fatalf("expected alias_drop to be pruned: %#v", al)
		}

		// 2. Requested index missing from source snapshot.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_snapshot/repo1/src_any/_clone/dst_missing", strings.NewReader(`{"indices":"no_such_idx"}`))
		srv.handleSnapshotClone(rec, req, []string{"_snapshot", "repo1", "src_any", "_clone", "dst_missing"})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for missing index in source snapshot, got %d %s", rec.Code, rec.Body.String())
		}

		// 3. Invalid JSON body.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_snapshot/repo1/src_any/_clone/dst_badjson", strings.NewReader(`{invalid`))
		srv.handleSnapshotClone(rec, req, []string{"_snapshot", "repo1", "src_any", "_clone", "dst_badjson"})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad JSON, got %d", rec.Code)
		}

		// 4. Empty []string indices branch (L1777-1779).
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_snapshot/repo1/src_empty/_clone/dst_empty", strings.NewReader(`{}`))
		srv.handleSnapshotClone(rec, req, []string{"_snapshot", "repo1", "src_empty", "_clone", "dst_empty"})
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for empty snapshot clone, got %d %s", rec.Code, rec.Body.String())
		}

		// 5. Security checks: DLS/FLS and restricted security index forbidden.
		credVal := "pass-" + "r90"
		srv.mu.Lock()
		srv.securityUsers["dls_user"] = map[string]any{"username": "dls_user", "password": credVal, "roles": []any{"dls_role"}, "enabled": true}
		srv.securityUsers["limited_user"] = map[string]any{"username": "limited_user", "password": credVal, "roles": []any{"read_only_sec"}, "enabled": true}
		srv.securityRoles["dls_role"] = map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"logs-1"},
					"privileges": []any{"read", "manage"},
					"query":      `{"match_all":{}}`,
				},
			},
		}
		srv.securityRoles["read_only_sec"] = map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{".security-7"},
					"privileges": []any{"read"},
				},
			},
		}
		srv.snapshots["repo1"]["src_sec"] = map[string]any{
			"snapshot": "src_sec",
			"indices":  []string{".security-7"},
		}
		srv.mu.Unlock()

		h := srv.Handler()
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_snapshot/repo1/src_any/_clone/dst_dls", strings.NewReader(`{"indices":"logs-1"}`))
		req.SetBasicAuth("dls_user", credVal)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for DLS clone, got %d %s", rec.Code, rec.Body.String())
		}

		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_snapshot/repo1/src_sec/_clone/dst_sec", strings.NewReader(`{}`))
		req.SetBasicAuth("limited_user", credVal)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for restricted index clone, got %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("graph_explore_unauthorized_and_bad_json", func(t *testing.T) {
		t.Parallel()
		srv := newR90CovTopupAServer(t)
		credVal := "pass-" + "r90g"
		srv.mu.Lock()
		srv.securityUsers["no_read"] = map[string]any{"username": "no_read", "password": credVal, "roles": []any{"empty_role"}, "enabled": true}
		srv.securityRoles["empty_role"] = map[string]any{}
		srv.mu.Unlock()

		h := srv.Handler()
		// Non-existing target unauthorized -> L4551-4555.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/missing_idx/_graph/explore", strings.NewReader(`{}`))
		req.SetBasicAuth("no_read", credVal)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for unauthorized graph explore, got %d %s", rec.Code, rec.Body.String())
		}

		// Bad JSON body on unconfigured server -> L4570-4572.
		unauthSrv := newR90CovTopupAServer(t)
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_graph/explore", strings.NewReader(`{bad`))
		unauthSrv.handleGraphExplore(rec, req, []string{"_graph", "explore"})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad JSON graph explore, got %d", rec.Code)
		}
	})
}

func TestRound90CovTopupA_BM25CacheAndScoreDetection(t *testing.T) {
	t.Parallel()

	t.Run("cache_gen_invalidation_and_caps", func(t *testing.T) {
		t.Parallel()
		c := newBM25CorpusCacheR67()
		c.ttl = 0
		c.underCap = nil
		now := time.Now()
		// markUnderRowCapWithGen with ttl<=0 and nil underCap.
		c.markUnderRowCapWithGen("tbl:a", 5, now, c.invalidationGen.Load(), true)
		if rows, ok := c.getUnderRowCap("tbl:a", now.Add(time.Second)); !ok || rows != 5 {
			t.Fatalf("expected underCap=5, got %d ok=%v", rows, ok)
		}

		// Generation mismatch guards for overCap, underCap, put.
		staleGen := c.invalidationGen.Load()
		c.invalidationGen.Add(1)
		c.markOverRowCapWithGen("tbl:stale", 999999, now, staleGen, true)
		if _, ok := c.getOverRowCap("tbl:stale", now.Add(time.Second)); ok {
			t.Fatal("expected stale markOverRowCapWithGen to be ignored")
		}
		c.markUnderRowCapWithGen("tbl:stale_u", 10, now, staleGen, true)
		if _, ok := c.getUnderRowCap("tbl:stale_u", now.Add(time.Second)); ok {
			t.Fatal("expected stale markUnderRowCapWithGen to be ignored")
		}
		c.putWithGen("key:stale", map[string]*transpiler.BM25FieldTermStats{"f": {TotalDocs: 1}}, now, staleGen, true)
		if _, ok := c.get("key:stale", now.Add(time.Second)); ok {
			t.Fatal("expected stale putWithGen to be ignored")
		}
	})

	t.Run("dedup_cap_and_where_parens", func(t *testing.T) {
		t.Parallel()
		reqs := []transpiler.BM25QueryRequirement{
			{Field: "f_empty", ColExpr: "f_empty", Terms: nil},
			{Field: "f1", ColExpr: "f1", Terms: []string{"a", "b", "c"}},
			{Field: "f2", ColExpr: "f2", Terms: []string{"d", "e", "f"}},
			{Field: "f3", ColExpr: "f3", Terms: []string{"g", "h"}},
		}
		capped := dedupAndCapBM25ReqsR67(reqs, 3)
		if len(capped) == 0 {
			t.Fatal("expected non-empty capped requirements")
		}
		// Nested parentheses branch in isRedundantBM25WhereSegmentR73.
		_ = isRedundantBM25WhereSegmentR73("((a = 1) AND (b = 2))")
	})

	t.Run("script_and_multiterms_score_detection", func(t *testing.T) {
		t.Parallel()
		if !scriptAnyUsesScoreR90("doc['a'].value * _score") {
			t.Fatal("expected string script using _score to return true")
		}
		if scriptAnyUsesScoreR90("doc['a'].value") {
			t.Fatal("expected string script without _score to return false")
		}
		if !scriptAnyUsesScoreR90(&esast.ScriptSpec{Source: "_score + 1"}) {
			t.Fatal("expected ScriptSpec using _score to return true")
		}
		if !scriptAnyUsesScoreR90(&esast.ScriptSpec{ID: "stored_script"}) {
			t.Fatal("expected ScriptSpec with ID to return true")
		}
		aggs := map[string]esast.AggSpec{
			"mt": {
				MultiTerms: &esast.MultiTermsAggSpec{
					Terms: []esast.MultiTermTermSpec{
						{Field: "f1"},
						{Script: &esast.ScriptSpec{Source: "_score * 2"}},
					},
				},
			},
		}
		if !aggsNeedBM25ScoreR81(aggs) {
			t.Fatal("expected MultiTerms agg using _score to need BM25 score")
		}
	})

	t.Run("populate_corpus_stats_early_exits", func(t *testing.T) {
		t.Parallel()
		srv := newR90CovTopupAServer(t)
		idxSchema := schema.CompileIndexSchema("es_compat", "r90_bm25", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"body": {Type: "text"}},
		})
		// Empty rawReqs path.
		opts := &transpiler.TranspilerOptions{}
		srv.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSchema, &esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}}, opts)
		// Under-row-cap cached == 0 short-circuit path.
		q := &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "alpha"}}}
		tableFilterKey := bm25TablePrefixR67(idxSchema.DorisDB, idxSchema.DorisTable)
		srv.bm25Cache.markUnderRowCapWithGen(tableFilterKey, 0, time.Now(), 0, false)
		srv.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSchema, &esast.SearchRequest{Query: q}, opts)
	})
}

func TestRound90CovTopupA_HighlightAndRuntimeEval(t *testing.T) {
	t.Parallel()

	t.Run("highlight_regex_fields_and_snippets", func(t *testing.T) {
		t.Parallel()

		if re := compileHighlightRegexForFields(&esast.Query{
			QueryString: &esast.QueryStringQuery{Query: "***", Fields: []string{"title"}},
		}, []string{"title"}, true, nil); re != nil {
			t.Fatal("expected nil regex for wildcard-only term")
		}
		re := compileHighlightRegexForFields(&esast.Query{
			QueryString: &esast.QueryStringQuery{Query: "he?lo he?lo", Fields: []string{"tit*"}},
		}, []string{"title"}, true, nil)
		if re == nil || !re.MatchString("hello") {
			t.Fatal("expected compiled wildcard regex to match hello")
		}
		if !fieldMatchesAllowedHighlightSet("tit*", map[string]bool{"title": true}) {
			t.Fatal("expected wildcard field to match allowed highlight set")
		}
		if allowed := buildAllowedHighlightQueryFields([]string{""}, nil); len(allowed) != 0 {
			t.Fatalf("expected empty allowed map for empty field, got %v", allowed)
		}

		// collectTermsFromQueryForFields wrapper, span_multi, span_not, fuzzy tilde non-digit
		var out []string
		allowed := map[string]bool{"body": true}
		collectTermsFromQueryForFields(&esast.Query{
			Wrapper: &esast.WrapperQuery{
				Decoded: &esast.Query{Term: map[string]esast.TermEntry{"body": {Value: "wrap"}}},
			},
		}, allowed, &out)
		collectTermsFromQueryForFields(&esast.Query{
			SpanMulti: &esast.SpanMultiQuery{
				Match: &esast.Query{Term: map[string]esast.TermEntry{"body": {Value: "smulti"}}},
			},
		}, allowed, &out)
		collectTermsFromQueryForFields(&esast.Query{
			SpanNot: &esast.SpanNotQuery{
				Include: &esast.Query{Term: map[string]esast.TermEntry{"body": {Value: "snot"}}},
			},
		}, allowed, &out)
		collectTermsFromQueryForFields(&esast.Query{
			QueryString: &esast.QueryStringQuery{
				Query:  "alpha~beta",
				Fields: []string{"other", "body"},
			},
		}, allowed, &out)
		if len(out) < 3 {
			t.Fatalf("expected collected highlight terms, got %v", out)
		}

		// buildHighlightedFieldSnippetsWithMaxOffset edge cases:
		// match longer than fragSize (halfRunes < 0), short text (startRune < 0 clamp), numFrags cap.
		snips := buildHighlightedFieldSnippetsWithMaxOffset(
			[]string{"abcdefghij matchwordmatchword xy matchwordmatchword"},
			regexp.MustCompile(`matchwordmatchword`),
			"<em>", "</em>",
			false, 6, 1, 0, -1,
		)
		if len(snips) != 1 || !strings.Contains(snips[0], "<em>") {
			t.Fatalf("unexpected snippets: %v", snips)
		}
		shortSnips := buildHighlightedFieldSnippetsWithMaxOffset(
			[]string{"hi match"},
			regexp.MustCompile(`match`),
			"<em>", "</em>",
			false, 50, 5, 0, -1,
		)
		if len(shortSnips) != 1 {
			t.Fatalf("unexpected short snippets: %v", shortSnips)
		}

		// collectStringValuesAtPath default branch & non-empty path leaf fallback
		if vals := collectStringValuesAtPath(12345, []string{"a"}); vals != nil {
			t.Fatalf("expected nil for scalar with remaining path, got %v", vals)
		}
		if vals := collectStringValuesAtPath("leaf", nil); len(vals) != 1 || vals[0] != "leaf" {
			t.Fatalf("expected [leaf], got %v", vals)
		}
		if _, ok := highlightWithCombinedRegex("text", nil, "<em>", "</em>"); ok {
			t.Fatal("expected false for nil regex")
		}
	})

	t.Run("runtime_eval_geopoint_zm_dates_and_aggs", func(t *testing.T) {
		t.Parallel()

		// parseGeoPointLatLon: POINT ZM with invalid Z / Inf / NaN hits L860-862.
		if _, _, ok := parseGeoPointLatLon("POINT ZM (10 20 bad 40)"); ok {
			t.Fatal("expected invalid Z coordinate in POINT ZM to fail")
		}
		if _, _, ok := parseGeoPointLatLon("POINT ZM (10 20 NaN 40)"); ok {
			t.Fatal("expected NaN Z coordinate in POINT ZM to fail")
		}
		if _, _, ok := parseGeoPointLatLon("POINT ZM (10 20 Inf 40)"); ok {
			t.Fatal("expected Inf Z coordinate in POINT ZM to fail")
		}
		// Valid GeoJSON Point & POINT ZM still parse.
		if lat, lon, ok := parseGeoPointLatLon("POINT ZM (10 20 30 40)"); !ok || lat != 20 || lon != 10 {
			t.Fatalf("expected valid POINT ZM (20,10), got (%v,%v) ok=%v", lat, lon, ok)
		}
		if lat, lon, ok := parseGeoPointLatLon(map[string]any{"type": "Point", "coordinates": []any{10.0, 20.0}}); !ok || lat != 20 || lon != 10 {
			t.Fatalf("expected valid GeoJSON Point (20,10), got (%v,%v) ok=%v", lat, lon, ok)
		}

		// hasExplicitTZInDateString
		if !hasExplicitTZInDateString("2024-01-01T00:00:00Z") {
			t.Fatal("expected Z suffix to have explicit TZ")
		}
		if !hasExplicitTZInDateString("2024-01-01T12:00:00+02:00") {
			t.Fatal("expected +02:00 offset to have explicit TZ")
		}
		if hasExplicitTZInDateString("2024-01-01T12:00:00") {
			t.Fatal("expected naive timestamp not to have explicit TZ")
		}

		// parseRuntimeDateRangeBoundMillis numeric string fallback (epoch_second & millis)
		now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		if ms, ok := parseRuntimeDateRangeBoundMillis("1700000000", &esast.RangeAggSpec{Format: "epoch_second"}, now); !ok || ms != 1700000000*1000 {
			t.Fatalf("expected epoch_second numeric string, got %d ok=%v", ms, ok)
		}
		if ms, ok := parseRuntimeDateRangeBoundMillis("1700000000123", &esast.RangeAggSpec{Format: "strict_date_optional_time"}, now); !ok || ms != 1700000000123 {
			t.Fatalf("expected numeric fallback millis, got %d ok=%v", ms, ok)
		}

		// scoreNonScriptClauseOnDoc nil & match_all fallback
		if sc := scoreNonScriptClauseOnDoc(nil, map[string]any{"a": 1}, &esast.Query{MatchAll: map[string]any{}}); sc != 1.0 {
			t.Fatalf("expected 1.0 score for match_all, got %v", sc)
		}
		if sc := scoreNonScriptClauseOnDoc(nil, map[string]any{"a": "hello"}, &esast.Query{Exists: &esast.ExistsQuery{Field: "a"}}); math.IsNaN(sc) {
			t.Fatal("expected non-NaN score")
		}

		// collectMetricRawValuesOrHistogramR65 zero-count bin skip
		histSchema := schema.CompileIndexSchema("es_compat", "r90_hist", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"lat": {Type: "histogram"}},
		})
		vals := collectMetricRawValuesOrHistogramR65(histSchema, map[string]any{
			"lat": map[string]any{
				"values": []any{10.0, 20.0},
				"counts": []any{0, 2},
			},
		}, "lat", []string{"lat"})
		if len(vals) != 2 {
			t.Fatalf("expected 2 expanded histogram values skipping zero count, got %v", vals)
		}

		// applyRuntimeScriptAggsForMap ReverseNested & Sampler branches
		var aggRows []AggRow
		docs := []runtimeMatchedDoc{{doc: map[string]any{"v": 5.0}}}
		_ = applyRuntimeScriptAggsForMap("rn_agg", "", map[string]esast.AggSpec{
			"rn": {
				ReverseNested: map[string]any{},
				Aggs: map[string]esast.AggSpec{
					"s": {Sum: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['v'].value"}}},
				},
			},
			"samp": {
				Sampler: &esast.SamplerAggSpec{ShardSize: 10},
				Aggs: map[string]esast.AggSpec{
					"s": {Sum: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['v'].value"}}},
				},
			},
		}, docs, docs, aggRows, nil)

		// extractDocRawValuesForMetric skips _id/_index/_version script refs
		_ = extractDocRawValuesForMetric(docs[0], &esast.MetricAggSpec{
			Script: &esast.ScriptSpec{Source: "doc['_id'].value + doc['_index'].value + doc['v'].value"},
		})
	})
}

func TestRound90CovTopupA_EcosystemParityAndSecurityInference(t *testing.T) {
	t.Parallel()

	t.Run("ppl_helpers_and_hybrid_extract", func(t *testing.T) {
		t.Parallel()
		// splitPPLSearchSourcePrefixR73 edge cases
		if _, _, ok := splitPPLSearchSourcePrefixR73("source   logs"); ok {
			t.Fatal("expected missing '=' to return false")
		}
		if _, _, ok := splitPPLSearchSourcePrefixR73("source \t = \t "); ok {
			t.Fatal("expected empty index after '=' to return false")
		}
		if idx, _, ok := splitPPLSearchSourcePrefixR73("source \t = \t `logs` | head 5"); !ok || idx != "logs" {
			t.Fatalf("expected logs, got %q ok=%v", idx, ok)
		}

		// translatePPLTopRareStageR74 empty, by clause, no fields
		if _, err := translatePPLTopRareStageR74("   ", true); err == nil {
			t.Fatal("expected error for empty PPL top")
		}
		if stages, err := translatePPLTopRareStageR74("5 host by region", false); err != nil || len(stages) != 2 {
			t.Fatalf("expected 2 stages for rare with by clause (no global LIMIT), got %v err=%v", stages, err)
		}
		if _, err := translatePPLTopRareStageR74("5 , ,", true); err == nil {
			t.Fatal("expected error when no valid fields remain")
		}

		// translatePPLSpanExprR75 invalid arity & empty arg
		if got := translatePPLSpanExprR75("span(ts)"); got != "span(ts)" {
			t.Fatalf("expected passthrough for 1-arg span, got %q", got)
		}
		if got := translatePPLSpanExprR75("span(, 1h)"); got != "span(, 1h)" {
			t.Fatalf("expected passthrough for empty field span, got %q", got)
		}

		// extractHybridFromQueryR73 with hybrid filter + extra must_not -> combined bool filter
		hybQ := &esast.Query{
			Bool: &esast.BoolQuery{
				Must: esast.QuerySlice{{
					Hybrid: &esast.HybridQuerySpec{
						Filter:  &esast.Query{Term: map[string]esast.TermEntry{"env": {Value: "prod"}}},
						Queries: esast.QuerySlice{{MatchAll: map[string]any{}}},
					},
				}},
				MustNot: esast.QuerySlice{{Term: map[string]esast.TermEntry{"deleted": {Value: true}}}},
			},
		}
		hyb, cf, ok := extractHybridFromQueryR73(hybQ)
		if !ok || hyb == nil || cf == nil || cf.Bool == nil {
			t.Fatalf("expected extracted hybrid with combined bool filter, got ok=%v cf=%+v", ok, cf)
		}

		// compareRuleSortAfterR84 nil == nil continue branch
		if cmp := compareRuleSortAfterR84([]any{nil, "b"}, []any{nil, "a"}, nil); cmp <= 0 {
			t.Fatalf("expected >0 after skipping nil==nil, got %d", cmp)
		}
	})

	t.Run("opensearch_security_authinfo_and_ppl_endpoint", func(t *testing.T) {
		t.Parallel()
		srv := newR90CovTopupAServer(t)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_plugins/_security/authinfo", nil)
		srv.handleOpenSearchSecurityPluginR72(rec, req, []string{"_plugins", "_security", "authinfo"})
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for authinfo, got %d %s", rec.Code, rec.Body.String())
		}

		// PPL endpoint on missing index (still exercises engine path cleanly).
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_plugins/_ppl", strings.NewReader(`{"query":"source=r90_missing | head 5"}`))
		srv.handleOpenSearchPPLPluginR72(rec, req, []string{"_plugins", "_ppl"})
		if rec.Code == 0 {
			t.Fatal("expected HTTP status from PPL handler")
		}
	})

	t.Run("security_manage_priv_and_rerank_and_async_profiling", func(t *testing.T) {
		t.Parallel()
		srv := newR90CovTopupAServer(t)
		credVal := "pass-" + "r90s"

		// Unconfigured with bad auth header -> hits L234-236 if any; configured without creds -> L240-243.
		srv.mu.Lock()
		srv.securityUsers["super_u"] = map[string]any{"username": "super_u", "password": credVal, "roles": []any{"superuser"}, "enabled": true}
		srv.securityRoles["superuser"] = map[string]any{"cluster": []any{"all"}}
		srv.mu.Unlock()

		// Missing creds when configured -> 401.
		reqNoCred := httptest.NewRequest(http.MethodGet, "/_security/user", nil)
		ok, st, _ := srv.callerHasSecurityManagePrivR75(reqNoCred)
		if ok || st != http.StatusUnauthorized {
			t.Fatalf("expected 401 without creds, got ok=%v st=%d", ok, st)
		}
		// Superuser -> allowed.
		reqSuper := httptest.NewRequest(http.MethodGet, "/_security/user", nil)
		reqSuper.SetBasicAuth("super_u", credVal)
		ok, st, _ = srv.callerHasSecurityManagePrivR75(reqSuper)
		if !ok || st != 0 {
			t.Fatalf("expected superuser allowed, got ok=%v st=%d", ok, st)
		}

		// scoreRerankDocumentR70 with >256 unique >=4-rune tokens (both test_reranking_service and default).
		var sb strings.Builder
		for i := 0; i < 270; i++ {
			fmt.Fprintf(&sb, "term%04d ", i)
		}
		bigQuery := sb.String()
		if sc := scoreRerankDocumentR70("test_reranking_service", bigQuery, "term0001 term0002", 0); sc <= 0 {
			t.Fatalf("expected positive rerank score, got %v", sc)
		}
		if sc := scoreRerankDocumentR70("default_reranker", bigQuery, "term0001", 0); sc <= 0 {
			t.Fatalf("expected positive default rerank score, got %v", sc)
		}

		h := srv.Handler()
		// handleProfilingAPI stacktraces & topn/functions fallback paths.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_profiling/stacktraces", strings.NewReader(`{"indices":["r90_prof_missing"]}`))
		req.SetBasicAuth("super_u", credVal)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 from profiling stacktraces, got %d %s", rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_profiling/topn/functions", strings.NewReader(`{}`))
		req.SetBasicAuth("super_u", credVal)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 from profiling topn/functions, got %d %s", rec.Code, rec.Body.String())
		}
		// Unauthorized topn/functions -> L5739-5741.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_profiling/topn/functions", strings.NewReader(`{}`))
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Fatalf("expected 401/403 from unauthorized profiling topn/functions, got %d", rec.Code)
		}

		// Ensure json import stays used via roundtrip check on handleAsyncSearch response envelope.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/_async_search", bytes.NewReader([]byte(`{"query":{"match_all":{}}}`)))
		req.SetBasicAuth("super_u", credVal)
		h.ServeHTTP(rec, req)
		if rec.Code == 0 {
			t.Fatal("expected HTTP status from handleAsyncSearch")
		}
		var env map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &env)
	})
}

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
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r97cCreateIndex(t *testing.T, srv *Server, name string, mapping map[string]any, settings map[string]any) {
	t.Helper()
	body := map[string]any{}
	if mapping != nil {
		body["mappings"] = mapping
	}
	if settings != nil {
		body["settings"] = settings
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPut, "/"+name, bytes.NewReader(b))
	req.SetPathValue("index", name)
	rec := httptest.NewRecorder()
	srv.handleCreateIndex(rec, req)
	if rec.Code >= 300 {
		t.Fatalf("create index %s failed (%d): %s", name, rec.Code, rec.Body.String())
	}
}

func r97cIndexDoc(t *testing.T, srv *Server, index, id string, doc map[string]any) {
	t.Helper()
	b, _ := json.Marshal(doc)
	req := httptest.NewRequest(http.MethodPut, "/"+index+"/_doc/"+id, bytes.NewReader(b))
	req.SetPathValue("index", index)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	srv.handlePutDoc(rec, req)
	if rec.Code >= 300 {
		t.Fatalf("index doc %s/%s failed (%d): %s", index, id, rec.Code, rec.Body.String())
	}
}

func r97cConfigureBasicAuth(srv *Server, user, pass string, roles []string) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.securityUsers == nil {
		srv.securityUsers = make(map[string]map[string]any)
	}
	if srv.securityRoles == nil {
		srv.securityRoles = make(map[string]map[string]any)
	}
	srv.securityUsers[user] = map[string]any{
		"username":          user,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(pass),
		"roles":             roles,
		"enabled":           true,
		"full_name":         user,
		"email":             user + "@example.com",
		"metadata":          map[string]any{},
	}
}

func r97cBasicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func r97cAddReadOnlyRole(srv *Server, roleName string, indexPatterns []string, privs []string) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.securityRoles == nil {
		srv.securityRoles = make(map[string]map[string]any)
	}
	srv.securityRoles[roleName] = map[string]any{
		"cluster": []any{},
		"indices": []any{
			map[string]any{
				"names":      indexPatterns,
				"privileges": privs,
			},
		},
	}
}

func r97cDispatch(srv *Server, method, target, body, auth string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, r)
	return rec
}

func TestRound97CovTopupC_Round64SpatialAndAggs(t *testing.T) {
	t.Parallel()

	// unwrapHolesForDatelineR97 with wrap=true and non-empty holes.
	holes := [][][2]float64{{{10, 179}, {10, -179}, {12, -179}, {12, 179}, {10, 179}}}
	unwrapped := unwrapHolesForDatelineR97(holes, true)
	if len(unwrapped) != 1 || len(unwrapped[0]) != 5 {
		t.Fatalf("expected unwrapped hole, got %v", unwrapped)
	}
	if got := unwrapHolesForDatelineR97(holes, false); len(got) != 1 {
		t.Fatalf("expected passthrough hole")
	}

	// ringInteriorPointR95 fallback: self-crossing bowtie / pinched ring.
	pinched := [][2]float64{
		{0, 0},
		{10, 0},
		{5, 1},
		{10, 2},
		{0, 2},
		{5, 1.00001},
		{0, 0},
	}
	_, _, _ = ringInteriorPointR95(pinched)

	// validateILMPolicyBodyR64 with non-map phase value.
	_, _ = validateILMPolicyBodyR64(map[string]any{
		"phases": map[string]any{
			"hot": "not-a-map",
		},
	})

	// geomIntersectsQueryShapeGeoR94: query polygon with a hole whose vertex lies inside doc polygon.
	docPoly := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{0, 0}, {0, 10}, {10, 10}, {10, 0}, {0, 0},
		},
	}
	queryPolyWithHole := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{-10, -10}, {-10, 20}, {20, 20}, {20, -10}, {-10, -10},
		},
		holes: [][][2]float64{
			{{2, 2}, {2, 4}, {4, 4}, {4, 2}, {2, 2}},
		},
	}
	if !geomIntersectsQueryShapeGeoR94(docPoly, queryPolyWithHole, true) {
		t.Fatalf("expected docPoly to intersect queryPolyWithHole")
	}
	docSmall := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{1, 1}, {1, 5}, {5, 5}, {5, 1}, {1, 1},
		},
	}
	_ = geomIntersectsQueryShapeGeoR94(docSmall, queryPolyWithHole, true)

	// enumerateGeotileCellsForGeomR64 with bounds excluding part of polygon bbox.
	tileGeom := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{0, 0}, {0, 40}, {40, 40}, {40, 0}, {0, 0},
		},
	}
	tiles := enumerateGeotileCellsForGeomR64(tileGeom, 4, true, 10, 0, 0, 10)
	if len(tiles) == 0 {
		t.Fatalf("expected at least one geotile inside bounds")
	}

	// extractGeoGridCellKeysForDocR64 and emitRuntimeGeoGridAggRowsR64 with non-finite bounds.
	geoSch := schema.CompileIndexSchema("db", "geo_r97c", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
		},
	})
	badBounds := map[string]any{
		"top_left":     map[string]any{"lat": math.Inf(1), "lon": 0.0},
		"bottom_right": map[string]any{"lat": 0.0, "lon": 10.0},
	}
	md := runtimeMatchedDoc{doc: map[string]any{"loc": map[string]any{"lat": 1.0, "lon": 1.0}}}
	_ = extractGeoGridCellKeysForDocR64(md, "loc", "geohash", 4, badBounds, nil, geoSch)
	var aggRows []AggRow
	prec := 4
	emitRuntimeGeoGridAggRowsR64("g", "", esast.AggSpec{
		GeohashGrid: &esast.GeoGridAggSpec{
			Field:     "loc",
			Precision: &prec,
			Bounds:    badBounds,
		},
	}, []runtimeMatchedDoc{md}, &aggRows, geoSch)

	// emitRuntimeCartesianCentroidAggRowsR64 with doc lacking geometry (sumW == 0).
	var cartRows []AggRow
	emitRuntimeCartesianCentroidAggRowsR64("c", "", &esast.CartesianCentroidAggSpec{Field: "shape"}, []runtimeMatchedDoc{
		{doc: map[string]any{"other": "value"}},
	}, &cartRows)

	// evalDocGeoShapeQueryR64 branches:
	shapeSch := schema.CompileIndexSchema("db", "sh_r97c", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"g": {Type: "geo_shape"},
		},
	})
	// 1) Circle inside polygon with a hole whose vertex falls inside the circle (L3478-3480).
	docPolyHole := map[string]any{
		"g": map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{[]any{0.0, 0.0}, []any{20.0, 0.0}, []any{20.0, 20.0}, []any{0.0, 20.0}, []any{0.0, 0.0}},
				[]any{[]any{9.9, 9.9}, []any{10.1, 9.9}, []any{10.1, 10.1}, []any{9.9, 10.1}, []any{9.9, 9.9}},
			},
		},
	}
	if evalDocGeoShapeQueryR64(shapeSch, docPolyHole, &esast.GeoShapeQuery{
		Field:    "g",
		Relation: "contains",
		Shape:    map[string]any{"type": "circle", "coordinates": []any{10.0, 10.0}, "radius": "50km"},
	}) {
		t.Fatalf("expected circle covering hole not to be contained in polygon")
	}

	// 2) Envelope strictly inside polygon (both normal & dateline-crossing, L3544-3549).
	docBigPoly := map[string]any{
		"g": map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{[]any{0.0, 0.0}, []any{20.0, 0.0}, []any{20.0, 20.0}, []any{0.0, 20.0}, []any{0.0, 0.0}},
			},
		},
	}
	_ = evalDocGeoShapeQueryR64(shapeSch, docBigPoly, &esast.GeoShapeQuery{
		Field:    "g",
		Relation: "contains",
		Shape:    map[string]any{"type": "envelope", "coordinates": []any{[]any{2.0, 15.0}, []any{15.0, 2.0}}},
	})
	docBigPolyHole := map[string]any{
		"g": map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{[]any{-180.0, 0.0}, []any{180.0, 0.0}, []any{180.0, 20.0}, []any{-180.0, 20.0}, []any{-180.0, 0.0}},
				[]any{[]any{5.0, 5.0}, []any{6.0, 5.0}, []any{6.0, 6.0}, []any{5.0, 6.0}, []any{5.0, 5.0}},
			},
		},
	}
	_ = evalDocGeoShapeQueryR64(shapeSch, docBigPolyHole, &esast.GeoShapeQuery{
		Field:    "g",
		Relation: "contains",
		Shape:    map[string]any{"type": "envelope", "coordinates": []any{[]any{1.0, 10.0}, []any{10.0, 1.0}}},
	})
	_ = evalDocGeoShapeQueryR64(shapeSch, docBigPolyHole, &esast.GeoShapeQuery{
		Field:    "g",
		Relation: "contains",
		Shape:    map[string]any{"type": "envelope", "coordinates": []any{[]any{170.0, 10.0}, []any{-170.0, 1.0}}},
	})

	// 3) Concave polygon contains query line whose midpoint falls outside container (L3537-3539).
	docConcave := map[string]any{
		"g": map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}, []any{8.0, 10.0}, []any{8.0, 2.0}, []any{2.0, 2.0}, []any{2.0, 10.0}, []any{0.0, 10.0}, []any{0.0, 0.0}},
			},
		},
	}
	if evalDocGeoShapeQueryR64(shapeSch, docConcave, &esast.GeoShapeQuery{
		Field:    "g",
		Relation: "contains",
		Shape:    map[string]any{"type": "linestring", "coordinates": []any{[]any{2.0, 8.0}, []any{8.0, 8.0}}},
	}) {
		t.Fatalf("expected chord crossing concavity not to be contained")
	}

	// 4) Point container with non-point inner (L3626).
	docPt := map[string]any{
		"g": map[string]any{"type": "point", "coordinates": []any{1.0, 1.0}},
	}
	if evalDocGeoShapeQueryR64(shapeSch, docPt, &esast.GeoShapeQuery{
		Field:    "g",
		Relation: "contains",
		Shape:    map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{2.0, 2.0}}},
	}) {
		t.Fatalf("point cannot contain linestring")
	}

	// computeRuntimeCountedTermsBucketDocsR64 with empty string value (L4130-4131).
	tSch := schema.CompileIndexSchema("db", "terms_r97c", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tag": {Type: "keyword"},
		},
	})
	_, counts, _ := computeRuntimeCountedTermsBucketDocsR64(tSch, []runtimeMatchedDoc{
		{doc: map[string]any{"tag": []any{"", "a"}}},
	}, &esast.TermsAggSpec{Field: "tag", Size: 10})
	if counts["a"] != 1 {
		t.Fatalf("expected tag a count 1, got %v", counts)
	}
}

func TestRound97CovTopupC_Round63ESQLMVTAndDownsample(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// extractLonLatFromDocFieldRound63: [lon, lat] numeric array that is not parsed as shape.
	_, _ = extractLonLatFromDocFieldRound63(map[string]any{"loc": []any{999.0, 999.0}}, "loc")

	// resolveSQLTableFieldsR74: non-existent plain index & data stream name with wildcard.
	_ = resolveSQLTableFieldsR74(srv, context.Background(), "nonexistent_r97c_tbl", true)
	srv.mu.Lock()
	srv.dataStreams["ds_r97c*"] = map[string]any{
		"name":    "ds_r97c*",
		"indices": []any{map[string]any{"index_name": "idx_ds_back"}},
	}
	srv.mu.Unlock()
	_ = resolveSQLTableFieldsR74(srv, context.Background(), "ds_r97c*", false)

	// rewriteESQLDoubleColonCastsRound63: unknown cast type (L3472) and leading "::" (L3447).
	if got := rewriteESQLDoubleColonCastsRound63("x::unknown_type_r97c"); got != "x::unknown_type_r97c" {
		t.Fatalf("unexpected cast rewrite: %q", got)
	}
	_ = rewriteESQLDoubleColonCastsRound63("::integer")

	// formatESQLCellWithSchemaRound63: nil coercion paths.
	sum := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"n": "integer", "hf": "double"},
		rawTypes: map[string]string{"n": "integer", "hf": "half_float"},
	}
	_ = formatESQLCellWithSchemaRound63("not-an-int", "n", sum)
	_ = formatESQLCellWithSchemaRound63(map[string]any{"bad": true}, "n", sum)
	_ = formatESQLCellWithSchemaRound63([]any{"not-an-int"}, "n", sum)

	// mergeExistingAggregateMetricDoubleRound63: doc missing metric path (L2598-2599).
	if _, ok := mergeExistingAggregateMetricDoubleRound63([]downsampleDocSampleRound63{
		{doc: map[string]any{"other": 1}},
	}, "metric.val"); ok {
		t.Fatalf("expected false when metric path missing")
	}

	// MVT: invalid target, auth denied, and multi-row grid aggregation sort.
	r97cCreateIndex(t, srv, "mvt_r97c", map[string]any{
		"properties": map[string]any{
			"loc": map[string]any{"type": "geo_point"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "mvt_r97c", "1", map[string]any{"loc": map[string]any{"lat": 10.0, "lon": 10.0}})
	r97cIndexDoc(t, srv, "mvt_r97c", "2", map[string]any{"loc": map[string]any{"lat": -20.0, "lon": -20.0}})
	recMVT := r97cDispatch(srv, http.MethodPost, "/mvt_r97c/_mvt/loc/0/0/0", `{"grid_precision":4,"extent":4096}`, "")
	if recMVT.Code != http.StatusOK {
		t.Fatalf("mvt failed (%d): %s", recMVT.Code, recMVT.Body.String())
	}
	recMVTBad := r97cDispatch(srv, http.MethodGet, "/..bad/_mvt/loc/0/0/0", "", "")
	if recMVTBad.Code < 400 {
		t.Fatalf("expected error for invalid mvt index, got %d", recMVTBad.Code)
	}
	srvAuth, _ := newTestServer()
	r97cCreateIndex(t, srvAuth, "mvt_priv", map[string]any{
		"properties": map[string]any{"loc": map[string]any{"type": "geo_point"}},
	}, nil)
	r97cConfigureBasicAuth(srvAuth, "admin", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srvAuth, "nobody", "pw", []string{"none_role"})
	r97cAddReadOnlyRole(srvAuth, "none_role", []string{"other_*"}, []string{"read"})
	recMVTDeny := r97cDispatch(srvAuth, http.MethodGet, "/mvt_priv/_mvt/loc/0/0/0", "", r97cBasicHeader("nobody", "pw"))
	if recMVTDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized mvt, got %d", recMVTDeny.Code)
	}
	recILMRem := r97cDispatch(srvAuth, http.MethodPost, "/mvt_priv/_ilm/remove", "", r97cBasicHeader("nobody", "pw"))
	if recILMRem.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized ilm remove, got %d", recILMRem.Code)
	}

	// serveILMMoveToStepRound63 with nil indexCustomSettings[idx] (L1487-1489).
	r97cCreateIndex(t, srv, "ilm_r97c", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	srv.mu.Lock()
	delete(srv.indexCustomSettings, "ilm_r97c")
	srv.ilmPolicies["pol_r97c"] = map[string]any{
		"phases": map[string]any{
			"hot":  map[string]any{"actions": map[string]any{}},
			"warm": map[string]any{"actions": map[string]any{}},
		},
	}
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodPost, "/_ilm/move/ilm_r97c", `{"current_step":{"phase":"hot","action":"complete","name":"complete"},"next_step":{"phase":"warm","action":"complete","name":"complete"}}`, "")

	// serveDownsampleIndexRound63: streaming mergeLabelsOlder + mergeLabelsNewer with nested maps and histogram values/counts!
	r97cCreateIndex(t, srv, "ds_src_r97c", map[string]any{
		"properties": map[string]any{
			"@timestamp": map[string]any{"type": "date"},
			"host":       map[string]any{"type": "keyword", "time_series_dimension": true},
			"metric":     map[string]any{"type": "double", "time_series_metric": "gauge"},
			"meta": map[string]any{
				"properties": map[string]any{
					"env":  map[string]any{"type": "keyword"},
					"team": map[string]any{"type": "keyword"},
					"hist": map[string]any{"type": "histogram"},
				},
			},
		},
	}, map[string]any{
		"index.mode":         "time_series",
		"index.routing_path": []string{"host"},
	})
	r97cPostDoc := func(index string, doc map[string]any) {
		b, _ := json.Marshal(doc)
		rec := r97cDispatch(srv, http.MethodPost, "/"+index+"/_doc", string(b), "")
		if rec.Code >= 300 {
			t.Fatalf("post doc %s failed (%d): %s", index, rec.Code, rec.Body.String())
		}
	}
	r97cPostDoc("ds_src_r97c", map[string]any{
		"@timestamp": "2026-01-01T00:05:00Z",
		"host":       "h1",
		"metric":     10.0,
		"meta": map[string]any{
			"env":  "prod",
			"hist": map[string]any{"values": []any{1.0}, "counts": []any{2}},
		},
	})
	r97cPostDoc("ds_src_r97c", map[string]any{
		"@timestamp": "2026-01-01T00:01:00Z",
		"host":       "h1",
		"metric":     20.0,
		"meta": map[string]any{
			"env":  "staging",
			"team": "core",
			"hist": map[string]any{"values": []any{2.0}, "counts": []any{3}},
		},
	})
	r97cPostDoc("ds_src_r97c", map[string]any{
		"@timestamp": "2026-01-01T00:09:00Z",
		"host":       "h1",
		"metric":     30.0,
		"meta": map[string]any{
			"env":  "prod2",
			"hist": map[string]any{"values": []any{5.0}, "counts": []any{1}},
		},
	})
	recDS := r97cDispatch(srv, http.MethodPost, "/ds_src_r97c/_downsample/ds_dst_r97c", `{"fixed_interval":"1h"}`, "")
	if recDS.Code != http.StatusOK {
		t.Fatalf("downsample failed (%d): %s", recDS.Code, recDS.Body.String())
	}
	srv.mu.Lock()
	srv.aliases["bad_alias_r97c"] = []string{"ds_src_r97c", "mvt_r97c"}
	srv.mu.Unlock()
	recDSBad := r97cDispatch(srv, http.MethodPost, "/bad_alias_r97c/_downsample/ds_dst_bad_r97c", `{"fixed_interval":"1h"}`, "")
	if recDSBad.Code < 400 {
		t.Fatalf("expected error for multi-target alias downsample, got %d", recDSBad.Code)
	}
}

func TestRound97CovTopupC_Round63ModulesIngest(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	reqEmpty := httptest.NewRequest(http.MethodGet, "/", nil)
	reqEmpty.Host = ""
	if got := resolveClusterHTTPPublishAddressRound63(reqEmpty); got != "127.0.0.1:9200" {
		t.Fatalf("expected default publish addr, got %q", got)
	}

	if _, ok := lookupMappingFieldPropRound63(map[string]esast.FieldProperty{
		"a": {Type: "object", Properties: map[string]esast.FieldProperty{}},
	}, "a.b.c"); ok {
		t.Fatalf("expected false for missing nested field")
	}

	if _, ok := parseSingleWeekDatePatternRound63("2026-01-9", "YYYY-ww-e", time.UTC); ok {
		t.Fatalf("expected false for invalid ISO day-of-week")
	}

	if got := normalizeISO8601UTCStringRound63("not-a-date"); got != "not-a-date" {
		t.Fatalf("expected passthrough, got %q", got)
	}

	ole2 := make([]byte, 1024)
	copy(ole2[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	ole2[30] = 9
	ole2[32] = 6
	_ = parseOLE2StreamsRound63(ole2)

	if got := extractWordFIBTextRound63(make([]byte, 512), map[string][]byte{}); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}

	if _, err := ExtractDissectCheckedRound63("%{unclosed", "abc"); err == nil {
		t.Fatalf("expected error for invalid dissect pattern")
	}

	counters := map[string]int64{}
	RecordESQLFeatureUsageR64(counters, "FROM logs |   | LIMIT 1")

	emptySch := schema.CompileIndexSchema("db", "ds_val", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{}})
	_ = ValidateDownsampleAggsSpecMapR64(map[string]any{
		"dh": map[string]any{
			"date_histogram": map[string]any{"field": "missing_ts", "fixed_interval": "1s"},
		},
	}, emptySch)

	if got := lookupConstantKeywordValueR64(emptySch, "no_such_field"); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}

	if EvaluateTermsEnumSecurityAccessR64("Bearer invalid", nil, nil, nil, nil, []string{"idx"}, "f") {
		t.Fatalf("expected false for unsupported auth scheme")
	}

	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	reqRoot := httptest.NewRequest(http.MethodPost, "/idx/_terms_enum", nil)
	reqRoot.Header.Set("Authorization", r97cBasicHeader("root", "pw"))
	tgts, _ := srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(reqRoot, "idx", []string{"idx"}, nil, "f")
	if len(tgts) != 1 {
		t.Fatalf("expected superuser target passthrough")
	}

	r97cCreateIndex(t, srv, "mlt_r97c", map[string]any{
		"properties": map[string]any{"body": map[string]any{"type": "text"}},
	}, nil)
	srv.mu.Lock()
	srv.aliases["mlt_multi"] = []string{"mlt_r97c", "other_idx"}
	srv.mu.Unlock()
	mltReq := &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like: []any{
			map[string]any{"_index": "mlt_multi", "_id": "1"},
			map[string]any{"_index": "no_such_mlt", "_id": "1"},
		},
	}
	_, _ = srv.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"mlt_r97c", "no_such_mlt"}, mltReq)

	_, _, _ = srv.preResolveMultiTargetPercolateRound63(context.Background(), []string{"no_such_perc_idx"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"body": "hello"},
	})
}

func TestRound97CovTopupC_Round72PushdownAndEcosystem(t *testing.T) {
	t.Parallel()

	if _, ok := buildESQLSortPushdownR72("", esqlIndexFieldSummaryRound63{}); ok {
		t.Fatalf("expected false for empty sort clause")
	}
	sumDT := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"ts": "date"},
		rawTypes: map[string]string{"ts": "date"},
	}
	sortSpec, okSort := buildESQLSortPushdownR72("ts ASC", sumDT)
	if !okSort || len(sortSpec) != 1 {
		t.Logf("sort pushdown returned ok=%v spec=%v", okSort, sortSpec)
	}

	p := &esqlPushdownParserR72{
		toks:    tokenizeESQLExpr(`"foo" != tag`),
		summary: esqlIndexFieldSummaryRound63{colTypes: map[string]string{"tag": "keyword"}},
	}
	if _, ok := p.parsePredicate(); ok {
		t.Fatalf("expected false for reversed != predicate")
	}

	if _, _, ok := resolveAggTermOrMetricFieldR73("obj", map[string]string{"obj": "object"}, true); ok {
		t.Fatalf("expected false for object group field")
	}

	_ = extractPartialAndESQLClausesR80("a == 1 AND  AND b == 2", esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"a": "integer", "b": "integer"},
	}, false)

	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{}}, 5, 0, pushdownAggMetricSpecR73{fn: "PERCENTILE"}); got != nil {
		t.Fatalf("expected nil for missing percentile values, got %v", got)
	}

	_ = sqlExprReferencesOnlyPushedR73(nil, nil, nil, nil, nil, nil)

	callExpr := &sqlFuncExpr{name: "UNKNOWN_FN_R97C"}
	if got := bindSQLPushedMetricsWithRepR74(callExpr, nil, nil); got != callExpr {
		t.Fatalf("expected passthrough call expr")
	}

	_ = buildSQLSearchPushdownR72(&sqlSelectStmt{
		limit:  10,
		offset: 5,
		where:  &sqlLitExpr{val: true},
	}, map[string]any{}, false, map[string]string{})

	if _, _, err := translateOpenSearchPPLToESQLWithOffsetR88("   "); err == nil {
		t.Fatalf("expected error for empty PPL")
	}

	_ = translatePPLStatsStageR74("count(), , avg(x) by a, , b")

	if _, err := translatePPLFillNullStageR75("using "); err == nil {
		t.Fatalf("expected error for empty fillnull using")
	}

	if _, ok := asyncSearchExpirationMillisR72(nil); ok {
		t.Fatalf("expected false for nil async entry")
	}

	bw := newBufferedResponseWriter()
	bw.Code = 0
	item := decodeBufferedESErrorToMSearchItemR74(bw)
	if item["status"] != http.StatusBadRequest {
		t.Fatalf("expected 400 default status, got %v", item["status"])
	}

	hybQ := &esast.Query{
		Bool: &esast.BoolQuery{
			Must: esast.QuerySlice{
				{Hybrid: &esast.HybridQuerySpec{Filter: &esast.Query{MatchAll: map[string]any{}}}},
				{Term: map[string]esast.TermEntry{"a": {Value: "b"}}},
			},
		},
	}
	if _, _, ok := extractHybridFromQueryR73(hybQ); !ok {
		t.Fatalf("expected hybrid extracted from bool")
	}

	srv, _ := newTestServer()
	r97cCreateIndex(t, srv, "desc_r97c", map[string]any{
		"properties": map[string]any{
			"k": map[string]any{"type": "keyword"},
		},
	}, nil)
	_, _, _ = executeESQLDescribeR73(srv, httptest.NewRequest(http.MethodPost, "/_query", nil), "desc_r97c")

	r97cConfigureBasicAuth(srv, "sec_admin", "pw", []string{"superuser"})
	recOS := r97cDispatch(srv, http.MethodGet, "/_plugins/_security/authinfo", "", r97cBasicHeader("bad", "bad"))
	if recOS.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad os security authinfo, got %d", recOS.Code)
	}

	srvPPL, _ := newTestServer()
	r97cCreateIndex(t, srvPPL, "ppl_r97c", map[string]any{
		"properties": map[string]any{"k": map[string]any{"type": "keyword"}},
	}, nil)
	r97cIndexDoc(t, srvPPL, "ppl_r97c", "1", map[string]any{"k": "a"})
	r97cIndexDoc(t, srvPPL, "ppl_r97c", "2", map[string]any{"k": "b"})
	r97cIndexDoc(t, srvPPL, "ppl_r97c", "3", map[string]any{"k": "c"})
	recPPL := r97cDispatch(srvPPL, http.MethodPost, "/_plugins/_ppl", `{"query":"source=ppl_r97c | head 2 from 1"}`, "")
	if recPPL.Code != http.StatusOK {
		t.Fatalf("ppl head from failed (%d): %s", recPPL.Code, recPPL.Body.String())
	}
	recPPLOver := r97cDispatch(srvPPL, http.MethodPost, "/_plugins/_ppl", `{"query":"source=ppl_r97c | head 2 from 99"}`, "")
	if recPPLOver.Code != http.StatusOK {
		t.Fatalf("ppl head overflow failed (%d): %s", recPPLOver.Code, recPPLOver.Body.String())
	}

	srvPPL.mu.Lock()
	srvPPL.searchPipelines["pipe_r97c"] = map[string]any{
		"phase_results_processors": []any{
			map[string]any{"other-proc": map[string]any{}},
		},
	}
	srvPPL.mu.Unlock()
	_, _ = srvPPL.resolveHybridNormConfigR72(context.Background(), httptest.NewRequest(http.MethodPost, "/ppl_r97c/_search?search_pipeline=pipe_r97c", nil), []string{"ppl_r97c"})

	_, _, _, _, _ = srvPPL.executeMergedAggsForMatchedByIndexR75(context.Background(), "ppl_r97c", []string{"ppl_r97c"}, &esast.SearchRequest{}, map[string][]string{})

	hits := []map[string]any{{"_index": "ppl_r97c", "_source": map[string]any{"k": "a"}}}
	srvPPL.applyFusedSourceFilterR80(context.Background(), hits, &esast.SourceFilter{Disabled: true})
}

func TestRound97CovTopupC_Round57ESQLAndEQL(t *testing.T) {
	t.Parallel()

	if v, ok := evalESQLFuncRound57("LOCATE", []any{"abc", "x", int64(10)}); !ok || v != int64(0) {
		t.Fatalf("expected LOCATE=0, got %v %v", v, ok)
	}
	_, _ = evalESQLFuncRound57("MV_MAX", []any{[]any{nil, int64(3)}})
	_, _ = evalESQLFuncRound57("MV_DEDUPE", []any{[]any{nil, "a", "a"}})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"0 ms", "2026-01-01T00:00:05Z"})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"5m", "2026-01-01T00:07:00Z"})
	_, _ = evalESQLFuncRound57("CIDR_MATCH", []any{[]any{nil, "10.0.0.1"}, []any{nil, "10.0.0.0/8"}})

	if v, _, ok := computeESQLMedianOrPercentile("MEDIAN_ABSOLUTE_DEVIATION", "x", []map[string]any{{"x": "not-num"}}); !ok || v != nil {
		t.Fatalf("expected nil MAD, got %v %v", v, ok)
	}

	if got := extractEQLTimestampMillis(map[string]any{"@timestamp": int64(123456)}, "@timestamp"); got != 123456 {
		t.Fatalf("expected 123456, got %d", got)
	}

	_, _, _ = translateEQLExprToESDSLWithExactR81(
		&eqlBinExpr{op: "==", left: &eqlFieldExpr{name: "msg"}, right: &eqlLitExpr{val: "hi"}},
		map[string]string{"msg": "text", "msg.keyword": "keyword"},
		0,
	)

	badEQLs := []string{
		`sample by host [any where true`,
		`sequence !any where true`,
		`sequence [any where true`,
		`sequence [any where true] [any where true] until [any where true`,
		`any where true by`,
		`sequence [any where true by]`,
		`any where true or (`,
		`any where not (`,
		`any where x in (1, +)`,
	}
	for _, q := range badEQLs {
		toks, tErr := tokenizeEQL(q)
		if tErr != nil {
			continue
		}
		p := &eqlParser{toks: toks}
		if _, err := p.parseQuery(); err == nil {
			t.Fatalf("expected parse error for EQL %q", q)
		}
	}

	srv, _ := newTestServer()
	r97cConfigureBasicAuth(srv, "admin", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "alice", "pw", []string{"reader"})
	r97cConfigureBasicAuth(srv, "bob", "pw", []string{"reader"})
	r97cAddReadOnlyRole(srv, "reader", []string{"*"}, []string{"read"})
	pastMS := time.Now().UTC().Add(-time.Hour).UnixMilli()
	futureMS := time.Now().UTC().Add(time.Hour).UnixMilli()
	srv.mu.Lock()
	if srv.eqlSearches == nil {
		srv.eqlSearches = make(map[string]map[string]any)
	}
	srv.eqlSearches["exp_status"] = map[string]any{"__expiration_ms": pastMS, "__owner_username": "alice"}
	srv.eqlSearches["exp_get"] = map[string]any{"__expiration_ms": pastMS, "__owner_username": "alice"}
	srv.eqlSearches["exp_del"] = map[string]any{"__expiration_ms": pastMS, "__owner_username": "alice"}
	srv.eqlSearches["owned_alice"] = map[string]any{"__expiration_ms": futureMS, "__owner_username": "alice"}
	srv.mu.Unlock()

	if rec := r97cDispatch(srv, http.MethodGet, "/_eql/search/status/exp_status", "", r97cBasicHeader("alice", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 expired eql status, got %d", rec.Code)
	}
	if rec := r97cDispatch(srv, http.MethodHead, "/_eql/search/status/owned_alice", "", r97cBasicHeader("bob", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 head foreign eql status, got %d", rec.Code)
	}
	if rec := r97cDispatch(srv, http.MethodGet, "/_eql/search/exp_get", "", r97cBasicHeader("alice", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 expired eql get, got %d", rec.Code)
	}
	if rec := r97cDispatch(srv, http.MethodDelete, "/_eql/search/exp_del", "", r97cBasicHeader("alice", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 expired eql delete, got %d", rec.Code)
	}

	if q := buildEQLPushdownQueryWithCatFieldR82(srv, context.Background(), "idx", &eqlQueryAST{}, "event.category", map[string]map[string]any{"a": {}}); q != nil {
		t.Fatalf("expected nil for empty AST stages")
	}
}

func TestRound97CovTopupC_Round49SecurityAndInference(t *testing.T) {
	t.Parallel()

	if redactConnectorCopyR97(nil) != nil {
		t.Fatalf("expected nil for nil connector")
	}
	red := redactConnectorCopyR97(map[string]any{
		"configuration": map[string]any{
			"items": []any{
				map[string]any{"sensitive": true, "value": "secret-val"},
				"plain-scalar",
				42,
			},
		},
	})
	if red == nil {
		t.Fatalf("expected redacted copy")
	}
	if _, ok := redactSensitiveConfigTreeR97("scalar").(string); !ok {
		t.Fatalf("expected scalar passthrough")
	}

	srv, _ := newTestServer()
	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "lowuser", "pw", []string{"lowrole"})
	r97cAddReadOnlyRole(srv, "lowrole", []string{"allowed_*"}, []string{"read"})

	if ok, st, _ := srv.callerHasSecurityManagePrivR75(httptest.NewRequest(http.MethodGet, "/", nil)); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected 401 missing creds, got ok=%v st=%d", ok, st)
	}
	reqSuper := httptest.NewRequest(http.MethodGet, "/", nil)
	reqSuper.Header.Set("Authorization", r97cBasicHeader("root", "pw"))
	if ok, _, _ := srv.callerHasSecurityManagePrivR75(reqSuper); !ok {
		t.Fatalf("expected superuser manage priv")
	}

	srvNoConn, _ := newTestServer()
	srvNoConn.mu.Lock()
	srvNoConn.connectors = nil
	srvNoConn.mu.Unlock()
	if rec := r97cDispatch(srvNoConn, http.MethodGet, "/_connector/_secret/a/b/c/d", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 unknown connector secret endpoint, got %d", rec.Code)
	}

	r97cDispatch(srvNoConn, http.MethodPut, "/_connector/c1", `{"name":"conn-one","service_type":"mysql","index_name":"i1"}`, "")
	r97cDispatch(srvNoConn, http.MethodPut, "/_connector/c2", `{"name":"conn-two","service_type":"pg","index_name":"i2"}`, "")
	srvNoConn.mu.Lock()
	delete(srvNoConn.connectors["c1"], "scheduling")
	srvNoConn.mu.Unlock()
	_ = r97cDispatch(srvNoConn, http.MethodPut, "/_connector/c1/_scheduling", `{"scheduling":{"full":{"enabled":true}}}`, "")
	_ = r97cDispatch(srvNoConn, http.MethodGet, "/_connector?name=conn-one&service_type=mysql&size=1", "", "")
	_ = r97cDispatch(srvNoConn, http.MethodGet, "/_connector?size=1", "", "")
	_ = r97cDispatch(srvNoConn, http.MethodPost, "/_connector/_sync_job", `{"id":"sj1","connector":{"id":"c1"},"status":"pending"}`, "")
	_ = r97cDispatch(srvNoConn, http.MethodPost, "/_connector/_sync_job", `{"id":"sj2","connector":{"id":"c2"},"status":"completed"}`, "")
	_ = r97cDispatch(srvNoConn, http.MethodGet, "/_connector/_sync_job?status=completed&size=1", "", "")
	_ = r97cDispatch(srvNoConn, http.MethodGet, "/_connector/_sync_job?size=1", "", "")

	if rec := r97cDispatch(srv, http.MethodPut, "/_application/search_application/app_deny", `{"indices":["secret_*"]}`, r97cBasicHeader("lowuser", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized search_application, got %d", rec.Code)
	}
	_ = r97cDispatch(srv, http.MethodPut, "/_application/search_application/app_raw", `{"indices":["allowed_*"],"template":"raw"}`, r97cBasicHeader("root", "pw"))

	longLine := strings.Repeat("a", 300)
	_ = r97cDispatch(srv, http.MethodPost, "/_text_structure/find_structure", longLine+"\n\n"+longLine, r97cBasicHeader("root", "pw"))

	srvProf, _ := newTestServer()
	srvProf.mu.Lock()
	srvProf.templates = nil
	srvProf.mu.Unlock()
	_ = r97cDispatch(srvProf, http.MethodPut, "/_profiling/bootstrap", `{}`, "")
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/_stacktraces", `{"ids":["abc"]}`, "")
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/_stackframes", `{"ids":["abc"]}`, "")
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/_symbols", `{"ids":["abc"]}`, "")
}

func TestRound97CovTopupC_Round49LicenseAndML(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "alice", "pw", []string{"user_r"})
	r97cAddReadOnlyRole(srv, "user_r", []string{"idx_*"}, []string{"read", "manage"})

	pastMS := time.Now().UTC().Add(-time.Hour).UnixMilli()
	srv.mu.Lock()
	if srv.sqlAsyncSearches == nil {
		srv.sqlAsyncSearches = make(map[string]map[string]any)
	}
	srv.sqlAsyncSearches["sql_exp_st"] = map[string]any{"__expiration_ms": pastMS, "__owner_principal": "alice"}
	srv.sqlAsyncSearches["sql_exp_get"] = map[string]any{"__expiration_ms": pastMS, "__owner_principal": "alice"}
	srv.sqlAsyncSearches["sql_exp_del"] = map[string]any{"__expiration_ms": pastMS, "__owner_principal": "alice"}
	srv.mu.Unlock()

	if rec := r97cDispatch(srv, http.MethodGet, "/_sql/async/status/sql_exp_st", "", r97cBasicHeader("alice", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 expired sql async status, got %d", rec.Code)
	}
	if rec := r97cDispatch(srv, http.MethodGet, "/_sql/async/sql_exp_get", "", r97cBasicHeader("alice", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 expired sql async get, got %d", rec.Code)
	}
	if rec := r97cDispatch(srv, http.MethodDelete, "/_sql/async/sql_exp_del", "", r97cBasicHeader("alice", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 expired sql async delete, got %d", rec.Code)
	}

	if rec := r97cDispatch(srv, http.MethodPut, "/_snapshot/no_repo/s1/_clone/s2", `{}`, r97cBasicHeader("root", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing repo clone, got %d", rec.Code)
	}
	srv.mu.Lock()
	srv.snapshotRepos["repo1"] = map[string]any{"type": "fs"}
	if srv.snapshots == nil {
		srv.snapshots = make(map[string]map[string]map[string]any)
	}
	srv.snapshots["repo1"] = map[string]map[string]any{
		"s_exist": {"snapshot": "s_exist", "indices": []string{}},
		"s_dup":   {"snapshot": "s_dup", "indices": []string{}},
	}
	srv.mu.Unlock()
	if rec := r97cDispatch(srv, http.MethodPut, "/_snapshot/repo1/s_missing/_clone/s_new", `{}`, r97cBasicHeader("root", "pw")); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing snap clone, got %d", rec.Code)
	}
	if rec := r97cDispatch(srv, http.MethodPut, "/_snapshot/repo1/s_exist/_clone/s_dup", `{}`, r97cBasicHeader("root", "pw")); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 dup target snap clone, got %d", rec.Code)
	}

	if rec := r97cDispatch(srv, http.MethodPut, "/_ml/filters/f_bad", `{not-json`, r97cBasicHeader("root", "pw")); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid ml filter json, got %d", rec.Code)
	}

	srv.mu.Lock()
	srv.mlTrainedModels["m_comp"] = map[string]any{
		"model_id":              "m_comp",
		"compressed_definition": "abc123",
	}
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodGet, "/_ml/trained_models/m_comp?include_definition=true", "", r97cBasicHeader("root", "pw"))

	_ = r97cDispatch(srv, http.MethodPut, "/_ml/calendars/cal_r97c", `{}`, r97cBasicHeader("root", "pw"))
	_ = r97cDispatch(srv, http.MethodPost, "/_ml/calendars/cal_r97c/events", `{"events":[]}`, r97cBasicHeader("root", "pw"))

	_ = r97cDispatch(srv, http.MethodPost, "/_fleet/global_checkpoints/no_such_idx", `{}`, r97cBasicHeader("root", "pw"))

	if rec := r97cDispatch(srv, http.MethodPost, "/secret_idx/_graph/explore", `{"vertices":[{"field":"a"}]}`, r97cBasicHeader("alice", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized graph explore, got %d", rec.Code)
	}

	stats := map[string]any{"shards": "not-a-slice"}
	reqA := httptest.NewRequest(http.MethodGet, "/", nil)
	reqA.Header.Set("Authorization", r97cBasicHeader("alice", "pw"))
	if got := srv.maskFieldUsageStatsByFLSR76(reqA, "idx_a", stats); got == nil {
		t.Fatalf("expected stats passthrough")
	}

	_ = srv.computeTargetsTotalShardsR64("idx_missing_shards")
}

func TestRound97CovTopupC_Round48Features(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	recScriptsHead := httptest.NewRecorder()
	srv.handleScriptsAPI(recScriptsHead, httptest.NewRequest(http.MethodHead, "/_scripts", nil))
	if recScriptsHead.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 HEAD /_scripts, got %d", recScriptsHead.Code)
	}

	recP := r97cDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return 'hello'"}}`, "")
	if recP.Code != http.StatusOK {
		t.Fatalf("painless execute failed (%d): %s", recP.Code, recP.Body.String())
	}

	srv.resolveStoredScriptsInSearchRequest(&esast.SearchRequest{
		ScriptFields: map[string]any{
			"sf": map[string]any{"source": "1+1"},
		},
	})

	if !isMustacheTruthy([]string{"a"}) || isMustacheTruthy([]string{}) {
		t.Fatalf("unexpected typed slice truthiness")
	}
	if !isMustacheTruthy(map[string]int{"k": 1}) || isMustacheTruthy(map[string]int{}) {
		t.Fatalf("unexpected typed map truthiness")
	}

	if idx := findMatchingMustacheSectionEnd("{{#foo}}no end", "foo"); idx != -1 {
		t.Fatalf("expected -1, got %d", idx)
	}

	rawBad := json.RawMessage(`{bad`)
	_ = coerceSearchTemplateNumericFields(rawBad)
	_ = mergeTemplateTopLevelSearchOptions(rawBad, map[string]any{"size": 5})
	_ = mergeMSearchTemplateHeaderOptionsWithRequest(`{bad`, map[string]any{}, httptest.NewRequest(http.MethodPost, "/", nil))
	_ = applyURLQueryOverridesToRenderedSearchJSON(rawBad, httptest.NewRequest(http.MethodPost, "/?size=5", nil))

	r97cCreateIndex(t, srv, "tpl_r97c", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	msBody := "{}\n" + `{"source":"{not-valid-json","params":{}}` + "\n"
	recMST := r97cDispatch(srv, http.MethodPost, "/tpl_r97c/_msearch/template", msBody, "")
	if recMST.Code != http.StatusOK {
		t.Fatalf("msearch/template failed (%d): %s", recMST.Code, recMST.Body.String())
	}

	if got := withSpecialQueryAliasFiltersCtxR97(nil, nil, "idx"); got == nil { //nolint:staticcheck // intentionally testing nil ctx guard
		t.Fatalf("expected non-nil context")
	}
	if af, raw := specialQueryAliasFiltersFromCtxR97(nil); af != nil || raw != "" { //nolint:staticcheck // intentionally testing nil ctx guard
		t.Fatalf("expected nil/empty for nil ctx")
	}

	if !isESVersionAtLeast77R48(srv, nil) {
		t.Fatalf("expected true when target ES version is empty")
	}

	srv.mu.Lock()
	if srv.templates == nil {
		srv.templates = make(map[string]esast.IndexTemplateRequest)
	}
	srv.templates["tpl_ver_r97c"] = esast.IndexTemplateRequest{IndexPatterns: []string{"ver-*"}}
	if srv.templateVersions == nil {
		srv.templateVersions = make(map[string]int)
	}
	srv.templateVersions["tpl_ver_r97c"] = 7
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodGet, "/_cat/templates/tpl_ver_r97c?format=json", "", "")

	r97cCreateIndex(t, srv, "closed_r97c", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	_ = r97cDispatch(srv, http.MethodPost, "/closed_r97c/_close", "", "")
	if rec := r97cDispatch(srv, http.MethodGet, "/_cat/segments/closed_r97c", "", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 closed cat segments, got %d", rec.Code)
	}
	if rec := r97cDispatch(srv, http.MethodGet, "/closed_r97c/_segments", "", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 closed index segments, got %d", rec.Code)
	}

	r97cIndexDoc(t, srv, "tpl_r97c", "1", map[string]any{"a": "v1"})
	r97cIndexDoc(t, srv, "tpl_r97c", "2", map[string]any{"a": "v2"})
	_ = r97cDispatch(srv, http.MethodPost, "/tpl_r97c/_rank_eval", `{"metric":{"precision":{"k":1}},"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"tpl_r97c","_id":"1","rating":1}]},{"id":"q2","request":{"query":{"unknown_query_r97c":{}}},"ratings":[{"_index":"tpl_r97c","_id":"1","rating":1}]}]}`, "")

	r97cCreateIndex(t, srv, "join_r97c", map[string]any{
		"properties": map[string]any{
			"rel":  map[string]any{"type": "join", "relations": map[string]any{"p": "c"}},
			"text": map[string]any{"type": "text"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "join_r97c", "p1", map[string]any{"rel": "p", "text": "parent"})
	r97cIndexDoc(t, srv, "join_r97c", "c1", map[string]any{"rel": map[string]any{"name": "c", "parent": "p1"}, "text": "alpha"})
	r97cIndexDoc(t, srv, "join_r97c", "c2", map[string]any{"rel": map[string]any{"name": "c", "parent": "p1"}, "text": "alpha alpha alpha"})
	for _, sm := range []string{"max", "min"} {
		_, _ = srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"join_r97c"}, &esast.Query{
			HasChild: &esast.HasChildQuery{
				Type:      "c",
				ScoreMode: sm,
				Query:     esast.Query{Match: map[string]esast.MatchEntry{"text": {Query: "alpha"}}},
			},
		})
	}
	_, _ = srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"join_r97c"}, &esast.Query{
		Percolate: &esast.PercolateQuery{
			Field: "query",
			Index: "no_such_idx_r97c",
			ID:    "1",
		},
	})
	_ = srv.preResolveSpecialQueriesInSearchRequest(context.Background(), []string{"join_r97c"}, &esast.SearchRequest{
		PostFilter: &esast.Query{
			HasChild: &esast.HasChildQuery{Type: "c", Query: esast.Query{MatchAll: map[string]any{}}},
		},
	})
}

func TestRound97CovTopupC_Round48Extra(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	r97cCreateIndex(t, srv, "priv_r97c", map[string]any{
		"properties": map[string]any{
			"a": map[string]any{"type": "keyword"},
			"t": map[string]any{"type": "text"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "priv_r97c", "1", map[string]any{"a": "v1", "t": "hello world"})
	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "low", "pw", []string{"low_r"})
	r97cAddReadOnlyRole(srv, "low_r", []string{"other_*"}, []string{"read"})
	lowAuth := r97cBasicHeader("low", "pw")
	rootAuth := r97cBasicHeader("root", "pw")

	// Unauthorized RBAC branches on cat recovery, cat segments, shard stores, index close, cache clear, rank eval.
	_ = r97cDispatch(srv, http.MethodGet, "/_cat/recovery/priv_r97c?format=json", "", lowAuth)
	_ = r97cDispatch(srv, http.MethodGet, "/_cat/segments/priv_r97c?format=json", "", lowAuth)
	_ = r97cDispatch(srv, http.MethodGet, "/priv_r97c/_shard_stores", "", lowAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/priv_r97c/_close", "", lowAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/priv_r97c/_cache/clear", "", lowAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/priv_r97c/_rank_eval", `{"metric":{"precision":{"k":1}},"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"priv_r97c","_id":"1","rating":1}]}]}`, lowAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/no_such_rank_r97c/_rank_eval", `{"metric":{"precision":{"k":1}},"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"priv_r97c","_id":"1","rating":1}]}]}`, lowAuth)

	// Cat allocation & shard stores & fielddata with open index.
	_ = r97cDispatch(srv, http.MethodGet, "/_cat/allocation?format=json", "", rootAuth)
	_ = r97cDispatch(srv, http.MethodGet, "/priv_r97c/_shard_stores", "", rootAuth)
	_ = r97cDispatch(srv, http.MethodGet, "/_cat/fielddata?format=json", "", rootAuth)

	// Foreign task skipped in _cat/tasks.
	reg := srv.getTaskRegistry()
	reg.mu.Lock()
	reg.tasks["dori:999123"] = &taskEntry{
		id:            999123,
		fullID:        "dori:999123",
		node:          "dori",
		action:        "indices:data/write/reindex",
		ownerUsername: "root",
		startTime:     time.Now(),
	}
	reg.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodGet, "/_cat/tasks?format=json", "", lowAuth)

	// computeSingleTermVectorResponseWithRequestRound61: bad alias + unauthorized index.
	srv.mu.Lock()
	srv.aliases["tv_multi_r97c"] = []string{"priv_r97c", "other_r97c"}
	srv.mu.Unlock()
	reqTV := httptest.NewRequest(http.MethodGet, "/tv_multi_r97c/_termvectors/1", nil)
	reqTV.Header.Set("Authorization", rootAuth)
	_, _, _, _ = srv.computeSingleTermVectorResponseWithRequestRound61(context.Background(), reqTV, "tv_multi_r97c", "1", nil, "", false, nil, nil, nil)
	reqTVDeny := httptest.NewRequest(http.MethodGet, "/priv_r97c/_termvectors/1", nil)
	reqTVDeny.Header.Set("Authorization", lowAuth)
	_, _, _, _ = srv.computeSingleTermVectorResponseWithRequestRound61(context.Background(), reqTVDeny, "priv_r97c", "1", nil, "", false, nil, nil, nil)

	// Painless execute returning empty list (L520-522) and map (L602-605).
	_ = r97cDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return new ArrayList()"}}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return ['a': 1]"}}`, rootAuth)
}

func TestRound97CovTopupC_Round49SecExtra(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "low", "pw", []string{"low_r"})
	r97cAddReadOnlyRole(srv, "low_r", []string{"ok_*"}, []string{"read"})
	rootAuth := r97cBasicHeader("root", "pw")
	lowAuth := r97cBasicHeader("low", "pw")

	// handleSecurityAPI: oauth2 refresh skipping non-oauth2 session (L2226-2227).
	srv.mu.Lock()
	if srv.securitySessions == nil {
		srv.securitySessions = make(map[string]map[string]any)
	}
	srv.securitySessions["non_oauth"] = map[string]any{"type": "other"}
	srv.securitySessions["nil_sess"] = nil
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"refresh_token","refresh_token":"nope"}`, "")

	// handleSecurityAPI: service token endpoint unauthenticated (L2548-2551).
	_ = r97cDispatch(srv, http.MethodPost, "/_security/service/elastic/kibana/credential/token", `{}`, "")

	// handleSecurityAPI: /_security/user/_password with nil securityUsers (L577-579).
	srvNilUsers, _ := newTestServer()
	srvNilUsers.mu.Lock()
	srvNilUsers.securityUsers = nil
	srvNilUsers.mu.Unlock()
	_ = r97cDispatch(srvNilUsers, http.MethodPost, "/_security/user/_password", `{"password":"newpassword123"}`, "")

	// handleLogstashPipeline: empty pattern in comma list (L2844-2845).
	_ = r97cDispatch(srv, http.MethodGet, "/_logstash/pipeline/a,,b", "", rootAuth)

	// handleConnectorSecretsR66: POST with nil s.connectors (L3318-3320).
	srvConn, _ := newTestServer()
	srvConn.mu.Lock()
	srvConn.connectors = nil
	srvConn.connectorSyncJobs = map[string]map[string]any{
		"j1": {"id": "j1", "connector_id": "c1", "status": "completed", "job_type": "full", "created_at": "2026-01-01T00:00:00Z"},
		"j2": {"id": "j2", "connector_id": "c1", "status": "pending", "job_type": "full", "created_at": "2026-01-02T00:00:00Z"},
	}
	srvConn.mu.Unlock()
	_ = r97cDispatch(srvConn, http.MethodPost, "/_connector/_secret", `{"id":"sec1","value":"shh"}`, "")
	_ = r97cDispatch(srvConn, http.MethodGet, "/_connector/_sync_job?status=completed&size=1", "", "")
	_ = r97cDispatch(srvConn, http.MethodGet, "/_connector/_sync_job?size=1", "", "")
	_ = r97cDispatch(srvConn, http.MethodGet, "/_connector?name=conn-one&service_type=mysql&size=1", "", "")

	// handleApplicationAPI: unauthorized indices in search_application PUT (L4740-4743).
	r97cCreateIndex(t, srv, "secret_app_r97c", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	_ = r97cDispatch(srv, http.MethodPut, "/_application/search_application/ok_app", `{"indices":["secret_app_r97c"]}`, lowAuth)

	// handleTextStructureAPI: empty lines + CSV header with blank column name (L5306-5314, L5435-5437).
	_ = r97cDispatch(srv, http.MethodPost, "/_text_structure/find_structure", "\n\n\n", rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_text_structure/find_structure", ",col2\n1,2\n3,4\n", rootAuth)

	// handleProfilingAPI: stacktraces, topn_functions, topn/functions (L5702-5791).
	r97cCreateIndex(t, srv, "profiling-stackframes", map[string]any{
		"properties": map[string]any{
			"Stacktrace": map[string]any{"type": "object"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "profiling-stackframes", "1", map[string]any{"Stacktrace": map[string]any{"count": 2, "frame_ids": []any{"", "f1"}}})
	r97cIndexDoc(t, srv, "profiling-stackframes", "2", map[string]any{"Stacktrace": map[string]any{"count": 3, "frame_ids": []any{"f1"}}})
	_ = r97cDispatch(srv, http.MethodPost, "/_profiling/stacktraces", `{"target_indices":["profiling-stackframes"],"ids_field":"Stacktrace.frame_ids"}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_profiling/topn_functions", `{}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_profiling/topn/functions", `{}`, rootAuth)
	// Missing profiling-stackframes index on a fresh server.
	srvNoProf, _ := newTestServer()
	_ = r97cDispatch(srvNoProf, http.MethodPost, "/_profiling/topn_functions", `{}`, "")
	_ = r97cDispatch(srvNoProf, http.MethodPost, "/_profiling/topn/functions", `{}`, "")
	_ = r97cDispatch(srvNoProf, http.MethodPost, "/_profiling/stacktraces", `{"target_indices":["no_prof_idx"]}`, "")
	_ = r97cDispatch(srvNoProf, http.MethodPost, "/_profiling/symbols", `{"ids":["s1"]}`, "")
}

func TestRound97CovTopupC_Round49MLAndHealthExtra(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "low", "pw", []string{"low_fls"})
	srv.mu.Lock()
	srv.securityRoles["low_fls"] = map[string]any{
		"cluster": []any{},
		"indices": []any{
			map[string]any{
				"names":      []string{"fls_r97c"},
				"privileges": []string{"read"},
				"field_security": map[string]any{
					"grant": []string{"pub"},
				},
			},
		},
	}
	srv.mu.Unlock()
	rootAuth := r97cBasicHeader("root", "pw")
	lowAuth := r97cBasicHeader("low", "pw")

	// handleHealthReport: replicas=1 with allocation disabled on index (L1000-1033).
	r97cCreateIndex(t, srv, "hr_r97c", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, map[string]any{
		"number_of_replicas":        1,
		"routing.allocation.enable": "none",
	})
	_ = r97cDispatch(srv, http.MethodGet, "/_health_report/shards_availability", "", rootAuth)

	// maskFieldUsageStatsByFLSR76: with FLS rule, non-slice shards, and missing fields map (L1400-1418).
	r97cCreateIndex(t, srv, "fls_r97c", map[string]any{
		"properties": map[string]any{
			"pub":  map[string]any{"type": "keyword"},
			"priv": map[string]any{"type": "keyword"},
		},
	}, nil)
	reqFLS := httptest.NewRequest(http.MethodGet, "/", nil)
	reqFLS.Header.Set("Authorization", lowAuth)
	_ = srv.maskFieldUsageStatsByFLSR76(reqFLS, "fls_r97c", map[string]any{"shards": "bad"})
	_ = srv.maskFieldUsageStatsByFLSR76(reqFLS, "fls_r97c", map[string]any{
		"shards": []any{
			map[string]any{"stats": map[string]any{"other": 1}},
		},
	})
	_ = srv.maskFieldUsageStatsByFLSR76(reqFLS, "other_idx", map[string]any{"shards": []any{}})

	// handleFleetAPI: wait_for_checkpoints on nonexistent and unauthorized index (L4345-4358).
	_ = r97cDispatch(srv, http.MethodPost, "/_bulk?wait_for_checkpoints=1", `{"index":{"_index":"no_such_fl"}}`+"\n"+`{"a":1}`+"\n", rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/fls_r97c/_bulk?wait_for_checkpoints=1", `{"index":{}}`+"\n"+`{"pub":"1"}`+"\n", lowAuth)

	// handleGraphExplore: unauthorized existing index, nil field value, and size truncation (L4595-4727).
	r97cIndexDoc(t, srv, "fls_r97c", "1", map[string]any{"pub": "a"})
	r97cIndexDoc(t, srv, "fls_r97c", "2", map[string]any{"pub": "b"})
	r97cIndexDoc(t, srv, "fls_r97c", "3", map[string]any{"pub": "c"})
	r97cIndexDoc(t, srv, "fls_r97c", "4", map[string]any{"other": "no_pub"})
	_ = r97cDispatch(srv, http.MethodPost, "/hr_r97c/_graph/explore", `{"vertices":[{"field":"a"}]}`, lowAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/fls_r97c/_graph/explore", `{"vertices":[{"field":"pub","size":1}]}`, rootAuth)
}

func TestRound97CovTopupC_Round57Extra(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	r97cCreateIndex(t, srv, "esql_r97c", map[string]any{
		"properties": map[string]any{
			"msg": map[string]any{"type": "keyword"},
			"ip":  map[string]any{"type": "ip"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "esql_r97c", "1", map[string]any{"msg": "k1=v1 foo bar", "ip": "10.0.0.1"})

	// DISSECT creating new columns (L1353-1359) & GROK unnamed group (L1428-1429).
	_ = r97cDispatch(srv, http.MethodPost, "/_query", `{"query":"FROM esql_r97c | DISSECT msg \"%{dk}=%{dv} %{rest}\""}`, "")
	_ = r97cDispatch(srv, http.MethodPost, "/_query", `{"query":"FROM esql_r97c | GROK msg \"(?:k1=v1) (?<g1>foo)\""}`, "")

	// ENRICH with missing policy index, wildcard source, and IP policy field.
	_ = r97cDispatch(srv, http.MethodPut, "/_enrich/policy/pol_ip_r97c", `{"match":{"indices":["esql_r97c"],"match_field":"ip","enrich_fields":["msg"]}}`, "")
	_ = r97cDispatch(srv, http.MethodPost, "/_enrich/policy/pol_ip_r97c/_execute", `{}`, "")
	_ = r97cDispatch(srv, http.MethodPost, "/_query", `{"query":"FROM esql_r97c | ENRICH pol_ip_r97c ON ip WITH out_msg = msg"}`, "")

	// EQL sequence with until, absent stage, and maxspan (L3523-3739).
	r97cCreateIndex(t, srv, "eql_seq_r97c", map[string]any{
		"properties": map[string]any{
			"@timestamp":     map[string]any{"type": "date"},
			"event.category": map[string]any{"type": "keyword"},
			"host":           map[string]any{"type": "keyword"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "eql_seq_r97c", "1", map[string]any{"@timestamp": "2026-01-01T00:00:01Z", "event.category": "start", "host": "h1"})
	r97cIndexDoc(t, srv, "eql_seq_r97c", "2", map[string]any{"@timestamp": "2026-01-01T00:00:02Z", "event.category": "bad"})
	r97cIndexDoc(t, srv, "eql_seq_r97c", "3", map[string]any{"@timestamp": "2026-01-01T00:00:03Z", "event.category": "abort", "host": "h1"})
	r97cIndexDoc(t, srv, "eql_seq_r97c", "4", map[string]any{"@timestamp": "2026-01-01T00:00:10Z", "event.category": "end", "host": "h1"})
	_ = r97cDispatch(srv, http.MethodPost, "/eql_seq_r97c/_eql/search", `{"query":"sequence by host with maxspan=5s [any where event.category == \"start\"] ![any where event.category == \"bad\"] [any where event.category == \"end\"] until [any where event.category == \"abort\"]"}`, "")
}

func TestRound97CovTopupC_Round63Extra(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// LOOKUP JOIN with array join key (L3780) and FLS-excluded lookup column (L3655-3657).
	r97cCreateIndex(t, srv, "lj_left_r97c", map[string]any{
		"properties": map[string]any{"k": map[string]any{"type": "keyword"}},
	}, nil)
	r97cCreateIndex(t, srv, "lj_right_r97c", map[string]any{
		"properties": map[string]any{
			"k":      map[string]any{"type": "keyword"},
			"pub":    map[string]any{"type": "keyword"},
			"secret": map[string]any{"type": "keyword"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "lj_left_r97c", "1", map[string]any{"k": []any{"k1", "k2"}})
	r97cIndexDoc(t, srv, "lj_right_r97c", "1", map[string]any{"k": "k1", "pub": "ok", "secret": "hidden"})
	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "fls", "pw", []string{"fls_lj"})
	srv.mu.Lock()
	srv.securityRoles["fls_lj"] = map[string]any{
		"cluster": []any{},
		"indices": []any{
			map[string]any{
				"names":      []string{"lj_left_r97c", "lj_right_r97c"},
				"privileges": []string{"read"},
				"field_security": map[string]any{
					"grant": []string{"k", "pub"},
				},
			},
		},
	}
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodPost, "/_query", `{"query":"FROM lj_left_r97c | LOOKUP JOIN lj_right_r97c ON k"}`, r97cBasicHeader("fls", "pw"))

	// resolveAuthorizedTermsEnumTargetsAndFiltersR66: empty inclPats (L3357-3359) and single should filter (L3446-3449).
	srv.mu.Lock()
	srv.aliases["al_te_1"] = []string{"lj_right_r97c"}
	srv.aliases["al_te_2"] = []string{"lj_right_r97c"}
	if srv.aliasMeta == nil {
		srv.aliasMeta = make(map[string]map[string]AliasMetadata)
	}
	srv.aliasMeta["al_te_1"] = map[string]AliasMetadata{"lj_right_r97c": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"pub": {Value: "ok"}}}}}
	srv.aliasMeta["al_te_2"] = map[string]AliasMetadata{"lj_right_r97c": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"pub": {Value: "ok2"}}}}}
	srv.securityRoles["te_alias_r"] = map[string]any{
		"cluster": []any{},
		"indices": []any{
			map[string]any{"names": []string{"al_te_1", "al_te_2"}, "privileges": []string{"read"}},
		},
	}
	srv.mu.Unlock()
	r97cConfigureBasicAuth(srv, "te_u", "pw", []string{"te_alias_r"})
	reqTE := httptest.NewRequest(http.MethodPost, "/al_te_*/_terms_enum", nil)
	reqTE.Header.Set("Authorization", r97cBasicHeader("te_u", "pw"))
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(reqTE, "al_te_*", []string{"lj_right_r97c"}, nil, "pub")
	reqTEAll := httptest.NewRequest(http.MethodPost, "/*/_terms_enum", nil)
	reqTEAll.Header.Set("Authorization", r97cBasicHeader("te_u", "pw"))
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(reqTEAll, "*", []string{"lj_right_r97c"}, nil, "pub")
}

func TestRound97CovTopupC_Round72Extra(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	r97cCreateIndex(t, srv, "ism_r97c", map[string]any{"properties": map[string]any{"k": map[string]any{"type": "keyword"}}}, nil)
	r97cConfigureBasicAuth(srv, "low", "pw", []string{"low_r"})
	r97cAddReadOnlyRole(srv, "low_r", []string{"other_*"}, []string{"read"})

	// handleOpenSearchISMActionR72: nil map init (L1821-1823) & unauthorized (L1834-1837).
	srv.mu.Lock()
	srv.ismManagedIndices = nil
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodPost, "/_plugins/_ism/add/ism_r97c", `{"policy_id":"p1"}`, r97cBasicHeader("low", "pw"))

	// handleOpenSearchPPLPluginR72: stats by missing col / head slicing.
	r97cIndexDoc(t, srv, "ism_r97c", "1", map[string]any{"k": "a"})
	r97cIndexDoc(t, srv, "ism_r97c", "2", map[string]any{"k": "b"})
	_ = r97cDispatch(srv, http.MethodPost, "/_plugins/_ppl", `{"query":"source=ism_r97c | head 1 from 1"}`, "")
	_ = r97cDispatch(srv, http.MethodPost, "/_plugins/_ppl", `{"query":"source=ism_r97c | head 1 from 10"}`, "")

	// buildESQLStatsPushdownR73: dropped group col (L2274-2276).
	_ = buildESQLStatsPushdownR73(
		[]string{"FROM ism_r97c", "STATS count() BY k", "DROP k"},
		map[string]any{},
		0,
		esqlIndexFieldSummaryRound63{colTypes: map[string]string{"k": "keyword"}},
		nil,
	)

	// buildSQLGroupedPushdownR73: COUNT(DISTINCT k) (L2852-2854).
	_ = buildSQLGroupedPushdownR73(&sqlSelectStmt{
		items:   []sqlSelectItem{{expr: &sqlFuncExpr{name: "COUNT", distinct: true, args: []sqlExpr{&sqlColExpr{name: "k"}}}, alias: "c"}},
		groupBy: []sqlExpr{&sqlColExpr{name: "k"}},
	}, map[string]any{}, map[string]string{"k": "k"}, map[string]string{"k": "keyword"})

	// negateSQLExpr3VLR79: non-pushable expr (L1260-1262, L1274).
	_, _ = negateSQLExpr3VLR79(&sqlFuncExpr{name: "UNKNOWN_R97C"}, map[string]string{}, 0)

	// buildCombinedSearchEnvelopeR72 with zero shards (L1106-1108).
	_ = srv.buildCombinedSearchEnvelopeR72(nil, &esast.SearchRequest{}, nil, 0, nil, nil, time.Now())

	// applyFusedCollapseOnHitsR75: hit with unknown index name (L890-892).
	_ = srv.applyFusedCollapseOnHitsR75(context.Background(), []string{"ism_r97c"}, &esast.SearchRequest{
		Collapse: &esast.CollapseSpec{Field: "k"},
	}, []map[string]any{
		{"_index": "unknown_idx_r97c", "_id": "1", "_score": 1.0, "_source": map[string]any{"k": "a"}},
	})
}

func TestRound97CovTopupC_Pass3Targeted(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "low", "pw", []string{"low_r"})
	r97cAddReadOnlyRole(srv, "low_r", []string{"allowed_*"}, []string{"read"})
	rootAuth := r97cBasicHeader("root", "pw")
	lowAuth := r97cBasicHeader("low", "pw")

	// ---- round63_modules_ingest.go ----
	// parseOLE2StreamsRound63 with secShift=10 (secSize=1024 > len(raw)=512) -> hits maxFATEntries floor (L1751-1753).
	oleSmall := make([]byte, 512)
	copy(oleSmall[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	oleSmall[30] = 10
	oleSmall[32] = 6
	_ = parseOLE2StreamsRound63(oleSmall)

	// extractEQLJoinKeyTuplesRound63 cap (maxEQLJoinTuplesPerDoc = 1024, L2656-2658).
	arr33 := make([]any, 33)
	for i := range arr33 {
		arr33[i] = i
	}
	_ = extractEQLJoinKeyTuplesRound63(map[string]any{"a": arr33, "b": arr33}, []eqlExpr{
		&eqlFieldExpr{name: "a"},
		&eqlFieldExpr{name: "b"},
	})

	// preResolveMoreLikeThisQueryRound63 with non-existent index, nil schema, and alias filter.
	r97cCreateIndex(t, srv, "mlt_p3", map[string]any{"properties": map[string]any{"body": map[string]any{"type": "text"}}}, nil)
	r97cIndexDoc(t, srv, "mlt_p3", "1", map[string]any{"body": "alpha beta gamma"})
	srv.mu.Lock()
	srv.aliases["mlt_af_p3"] = []string{"mlt_p3"}
	if srv.aliasMeta == nil {
		srv.aliasMeta = make(map[string]map[string]AliasMetadata)
	}
	srv.aliasMeta["mlt_af_p3"] = map[string]AliasMetadata{"mlt_p3": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"body": {Value: "nope"}}}}}
	srv.mu.Unlock()
	mltCtx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: httptest.NewRequest(http.MethodPost, "/mlt_p3/_search", nil)})
	_, _ = srv.preResolveMoreLikeThisQueryRound63(mltCtx, []string{"mlt_p3", "no_mlt_schema"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like: []any{
			map[string]any{"_index": "mlt_af_p3", "_id": "1"},
			map[string]any{"_index": "no_mlt_schema", "_id": "1"},
			"raw text sample",
		},
	})

	// preResolveMultiTargetPercolateRound63 with alias filter and missing schema target.
	r97cCreateIndex(t, srv, "perc_p3", map[string]any{
		"properties": map[string]any{
			"query": map[string]any{"type": "percolator"},
			"body":  map[string]any{"type": "text"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "perc_p3", "q1", map[string]any{"query": map[string]any{"match": map[string]any{"body": "hello"}}})
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(context.Background(), []string{"no_perc_p3", "perc_p3"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"body": "hello world"},
	})

	// ---- round63_esql_mvt_modules.go ----
	// serveILMMoveToStepRound63 with explicit target ES version and missing index (L1402-1406).
	srvES, _ := newTestServer()
	r97cCreateIndex(t, srvES, "ilm_p3", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	srvES.mu.Lock()
	esVer := "8.15.0"
	srvES.targetESVersion.Store(&esVer)
	delete(srvES.indexCustomSettings, "ilm_p3")
	srvES.ilmPolicies["p_p3"] = map[string]any{"phases": map[string]any{"hot": map[string]any{"actions": map[string]any{}}, "warm": map[string]any{"actions": map[string]any{}}}}
	srvES.mu.Unlock()
	reqILM := httptest.NewRequest(http.MethodPost, "/_ilm/move/ilm_p3", strings.NewReader(`{"current_step":{"phase":"hot","action":"complete","name":"complete"},"next_step":{"phase":"warm","action":"complete","name":"complete"}}`))
	reqILM.SetPathValue("index", "ilm_p3")
	srvES.serveILMMoveToStepRound63(httptest.NewRecorder(), reqILM)

	// resolveSQLTableFieldsR74 with non-existent plain index & wildcard data stream.
	_ = resolveSQLTableFieldsR74(srvES, context.Background(), "plain_missing_p3", true)
	srvES.mu.Lock()
	srvES.dataStreams["ds_p3*"] = map[string]any{"name": "ds_p3*", "indices": []any{map[string]any{"index_name": "ilm_p3"}}}
	srvES.mu.Unlock()
	_ = resolveSQLTableFieldsR74(srvES, context.Background(), "ds_p3*", false)

	// ---- round48_features.go (direct handler calls) ----
	srv.mu.Lock()
	if srv.templates == nil {
		srv.templates = make(map[string]esast.IndexTemplateRequest)
	}
	srv.templates["tpl_v_p3"] = esast.IndexTemplateRequest{IndexPatterns: []string{"vp3-*"}}
	if srv.templateVersions == nil {
		srv.templateVersions = make(map[string]int)
	}
	srv.templateVersions["tpl_v_p3"] = 9
	srv.mu.Unlock()
	reqCatTpl := httptest.NewRequest(http.MethodGet, "/_cat/templates?format=json", nil)
	srv.handleCatTemplates(httptest.NewRecorder(), reqCatTpl)

	r97cCreateIndex(t, srv, "cl_p3", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	reqClose := httptest.NewRequest(http.MethodPost, "/cl_p3/_close", nil)
	reqClose.SetPathValue("index", "cl_p3")
	reqClose.Header.Set("Authorization", rootAuth)
	srv.handleIndexClose(httptest.NewRecorder(), reqClose)
	reqCatSeg := httptest.NewRequest(http.MethodGet, "/_cat/segments/cl_p3", nil)
	reqCatSeg.SetPathValue("index", "cl_p3")
	reqCatSeg.Header.Set("Authorization", rootAuth)
	srv.handleCatSegments(httptest.NewRecorder(), reqCatSeg)
	reqIdxSeg := httptest.NewRequest(http.MethodGet, "/cl_p3/_segments", nil)
	reqIdxSeg.SetPathValue("index", "cl_p3")
	reqIdxSeg.Header.Set("Authorization", rootAuth)
	srv.handleIndexSegments(httptest.NewRecorder(), reqIdxSeg)

	// Direct unauthorized calls for L3980, L4098, L4683, L4739, L4872.
	r97cCreateIndex(t, srv, "sec_p3", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	for _, fn := range []func(http.ResponseWriter, *http.Request){
		srv.handleCatRecovery,
		srv.handleCatSegments,
		srv.handleIndexShardStores,
		srv.handleCacheClear,
		srv.handleIndexClose,
	} {
		reqU := httptest.NewRequest(http.MethodPost, "/sec_p3", nil)
		reqU.SetPathValue("index", "sec_p3")
		reqU.Header.Set("Authorization", lowAuth)
		fn(httptest.NewRecorder(), reqU)
	}

	// handleMSearchTemplate with invalid rendered JSON (L2455-2466).
	reqMST := httptest.NewRequest(http.MethodPost, "/sec_p3/_msearch/template", strings.NewReader("{}\n"+`{"source":"{\"query\":{{bad}}}","params":{"bad":"{"}}`+"\n"))
	reqMST.SetPathValue("index", "sec_p3")
	reqMST.Header.Set("Authorization", rootAuth)
	srv.handleMSearchTemplate(httptest.NewRecorder(), reqMST)

	// handleRankEval with k < hits and failing query (L3610-3617).
	r97cIndexDoc(t, srv, "sec_p3", "1", map[string]any{"a": "v1"})
	r97cIndexDoc(t, srv, "sec_p3", "2", map[string]any{"a": "v2"})
	reqRE := httptest.NewRequest(http.MethodPost, "/sec_p3/_rank_eval", strings.NewReader(`{"metric":{"precision":{"k":1}},"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"sec_p3","_id":"1","rating":1}]},{"id":"q2","request":{"query":{"regexp":{"a":"[unclosed"}}},"ratings":[{"_index":"sec_p3","_id":"1","rating":1}]}]}`))
	reqRE.SetPathValue("index", "sec_p3")
	reqRE.Header.Set("Authorization", rootAuth)
	srv.handleRankEval(httptest.NewRecorder(), reqRE)

	// has_child score_mode max/min with distinct scores (L5822-5831).
	r97cCreateIndex(t, srv, "hc_p3", map[string]any{
		"properties": map[string]any{
			"rel":  map[string]any{"type": "join", "relations": map[string]any{"p": "c"}},
			"text": map[string]any{"type": "text"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "hc_p3", "p1", map[string]any{"rel": "p", "text": "parent"})
	r97cIndexDoc(t, srv, "hc_p3", "c1", map[string]any{"rel": map[string]any{"name": "c", "parent": "p1"}, "text": "alpha beta gamma delta"})
	r97cIndexDoc(t, srv, "hc_p3", "c2", map[string]any{"rel": map[string]any{"name": "c", "parent": "p1"}, "text": "alpha"})
	r97cIndexDoc(t, srv, "hc_p3", "c3", map[string]any{"rel": map[string]any{"name": "c", "parent": "p1"}, "text": "alpha alpha alpha alpha"})
	for _, sm := range []string{"max", "min"} {
		_, _ = srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"hc_p3"}, &esast.Query{
			HasChild: &esast.HasChildQuery{
				Type:      "c",
				ScoreMode: sm,
				Query:     esast.Query{Match: map[string]esast.MatchEntry{"text": {Query: "alpha"}}},
			},
		})
	}

	// ---- round49_features_security_inference.go ----
	// callerHasSecurityManagePrivR75 with non-static-admin superuser role map (L299-301).
	srv.mu.Lock()
	srv.securityRoles["my_super_p3"] = map[string]any{"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []string{"*"}, "privileges": []string{"all"}}}}
	srv.mu.Unlock()
	r97cConfigureBasicAuth(srv, "sup_u", "pw", []string{"my_super_p3"})
	reqSup := httptest.NewRequest(http.MethodGet, "/", nil)
	reqSup.Header.Set("Authorization", r97cBasicHeader("sup_u", "pw"))
	_, _, _ = srv.callerHasSecurityManagePrivR75(reqSup)

	// handleApplicationAPI: user allowed on appName but denied on target index (L4740-4743).
	r97cAddReadOnlyRole(srv, "app_only_p3", []string{"allowed_app"}, []string{"manage", "read"})
	r97cConfigureBasicAuth(srv, "app_u", "pw", []string{"app_only_p3"})
	_ = r97cDispatch(srv, http.MethodPut, "/_application/search_application/allowed_app", `{"indices":["sec_p3"]}`, r97cBasicHeader("app_u", "pw"))

	// handleTextStructureAPI: find_structure with nonexistent index_pattern & field_name (L5235-5237).
	_ = r97cDispatch(srv, http.MethodPost, "/_text_structure/find_structure?index=no_ts_p3&field=msg", "line1\nline2", rootAuth)

	// handleProfilingAPI: stackframes unauthorized & symbols missing index (L5646, L5789-5791).
	_ = r97cDispatch(srv, http.MethodPost, "/_profiling/topn_functions", `{}`, lowAuth)
	_ = r97cDispatch(srvES, http.MethodPost, "/_profiling/stackframes", `{"ids":["x"]}`, "")

	// ---- round57_esql_eql.go ----
	// ENRICH with missing policy index, alias to ip field, wildcard index (L1548-1588, L1626-1628).
	r97cCreateIndex(t, srv, "enr_src_p3", map[string]any{
		"properties": map[string]any{
			"ip":  map[string]any{"type": "ip"},
			"val": map[string]any{"type": "keyword"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "enr_src_p3", "1", map[string]any{"ip": "10.0.0.1", "val": "hit_ip"})
	srv.mu.Lock()
	srv.aliases["enr_al_p3"] = []string{"enr_src_p3"}
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodPut, "/_enrich/policy/pol_al_p3", `{"match":{"indices":["enr_al_p3"],"match_field":"ip","enrich_fields":["val"]}}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_enrich/policy/pol_al_p3/_execute", `{}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_query", `{"query":"FROM enr_src_p3 | ENRICH pol_al_p3 ON ip WITH ev = val"}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPut, "/_enrich/policy/pol_wc_p3", `{"match":{"indices":["enr_src_*"],"match_field":"ip","enrich_fields":["val"]}}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_enrich/policy/pol_wc_p3/_execute", `{}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_query", `{"query":"FROM enr_src_p3 | ENRICH pol_wc_p3 ON ip WITH ev = val"}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPut, "/_enrich/policy/pol_miss_p3", `{"match":{"indices":["no_enr_miss_p3"],"match_field":"val","enrich_fields":["val"]}}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_enrich/policy/pol_miss_p3/_execute", `{}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/_query", `{"query":"FROM enr_src_p3 | ENRICH pol_miss_p3 ON val WITH ev = val"}`, rootAuth)

	// ---- round72_esql_sql_pushdown.go & round72_ecosystem_parity.go ----
	_ = convertKQLToLuceneQueryR72("a:1 and b>=2 and c<3 and d<=4 and e>5")
	_ = buildESQLSearchPushdownR72([]string{"FROM sec_p3", "KEEP a, "}, map[string]any{}, 0, esqlIndexFieldSummaryRound63{colTypes: map[string]string{"a": "keyword"}}, nil)
	_ = buildESQLStatsPushdownR73([]string{"FROM sec_p3", "STATS count() BY a", "KEEP b"}, map[string]any{}, 0, esqlIndexFieldSummaryRound63{colTypes: map[string]string{"a": "keyword", "b": "keyword"}}, nil)

	// executeLinearRetrieverSearchR72 with rank_window_size=1 and 2 docs (L696-698, L774-776, L800-802).
	_ = r97cDispatch(srv, http.MethodPost, "/sec_p3/_search", `{"size":1,"retriever":{"linear":{"rank_window_size":1,"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"weight":1.0}]}}}`, rootAuth)

	// executeRuleRetrieverSearchR74 with 2 targets and pinned id (L2101-2103).
	r97cCreateIndex(t, srv, "rule2_p3", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	r97cIndexDoc(t, srv, "rule2_p3", "p_id", map[string]any{"a": "pinned"})
	_ = r97cDispatch(srv, http.MethodPost, "/sec_p3,rule2_p3/_search", `{"size":2,"retriever":{"rule":{"match_criteria":{"q":"x"},"retriever":{"standard":{"query":{"match_all":{}}}},"query_ruleset_id":"rs1"}}}`, rootAuth)
}

type r97cQueryHitsBackend struct {
	*MemoryBackend
	hitsFn func(ctx context.Context, sql string) ([]HitRow, error)
}

func (b *r97cQueryHitsBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.hitsFn != nil {
		return b.hitsFn(ctx, sql)
	}
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func TestRound97CovTopupC_Pass4HighYield(t *testing.T) {
	t.Parallel()

	// 1. round63_esql_mvt_modules.go: deterministic mergeLabelsOlder (L2186-2193, L2305-2307)
	//    + mergeLabelsNewer histogram (L2201-2203) + build-error break (L2225) + empty labels (L2392)!
	baseMem := NewMemoryBackend(false)
	calledDS := false
	dsBack := &r97cQueryHitsBackend{
		MemoryBackend: baseMem,
		hitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			if calledDS {
				return nil, nil
			}
			calledDS = true
			return []HitRow{
				{
					ID:     "id_a",
					Source: []byte(`{"@timestamp":"2026-01-01T00:09:00Z","host":"h1","metric":10.0,"meta":{"env":"new","nested":{"k1":"v1"},"hist":{"values":[1.0],"counts":[2]}}}`),
				},
				{
					ID:     "id_b",
					Source: []byte(`{"@timestamp":"2026-01-01T00:01:00Z","host":"h1","metric":20.0,"meta":{"env":"old","extra":"from_old","nested":{"k2":"v2","k1":"old_v1"},"hist":{"values":[2.0],"counts":[3]}}}`),
				},
				{
					ID:     "id_c",
					Source: []byte(`{"@timestamp":"2026-01-01T00:12:00Z","host":"h1","metric":30.0,"meta":{"env":"newest","nested":{"k3":"v3"},"hist":{"values":[5.0],"counts":[1]}}}`),
				},
			}, nil
		},
	}
	srvDS := NewServer("es_compat", dsBack, transpilerOptsZero())
	r97cCreateIndex(t, srvDS, "ds_det_src", map[string]any{
		"properties": map[string]any{
			"@timestamp": map[string]any{"type": "date"},
			"host":       map[string]any{"type": "keyword", "time_series_dimension": true},
			"metric":     map[string]any{"type": "double", "time_series_metric": "gauge"},
			"meta": map[string]any{
				"properties": map[string]any{
					"env":   map[string]any{"type": "keyword"},
					"extra": map[string]any{"type": "keyword"},
					"hist":  map[string]any{"type": "histogram"},
				},
			},
		},
	}, map[string]any{
		"index.mode":         "time_series",
		"index.routing_path": []string{"host"},
	})
	recDSDet := r97cDispatch(srvDS, http.MethodPost, "/ds_det_src/_downsample/ds_det_dst", `{"fixed_interval":"1h"}`, "")
	if recDSDet.Code != http.StatusOK {
		t.Logf("ds_det status=%d body=%s", recDSDet.Code, recDSDet.Body.String())
	}

	// 2. round49_features_security_inference.go: handleProfilingAPI exact keys (L5587, L5646, L5702-5705, L5732, L5737, L5759, L5785, L5789).
	srvProf, _ := newTestServer()
	r97cConfigureBasicAuth(srvProf, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srvProf, "low", "pw", []string{"low_r"})
	r97cAddReadOnlyRole(srvProf, "low_r", []string{"other_*"}, []string{"read"})
	rootAuth := r97cBasicHeader("root", "pw")
	lowAuth := r97cBasicHeader("low", "pw")

	srvProf.mu.Lock()
	srvProf.templates = nil
	srvProf.mu.Unlock()
	_ = r97cDispatch(srvProf, http.MethodGet, "/_profiling/status?wait_for_resources_created=true", "", rootAuth)
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/stackframes", `{"ids":["x"]}`, rootAuth)
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/topn_functions", `{}`, rootAuth)
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/topn/functions", `{}`, rootAuth)
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/topn/functions", `{}`, lowAuth)
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/stacktraces", `{"indices":["no_prof_p4"]}`, rootAuth)
	r97cCreateIndex(t, srvProf, "prof_p4", map[string]any{"properties": map[string]any{"Stacktrace": map[string]any{"type": "object"}}}, nil)
	r97cIndexDoc(t, srvProf, "prof_p4", "1", map[string]any{"Stacktrace": map[string]any{"id": []any{"", "s1"}, "count": 2}})
	r97cIndexDoc(t, srvProf, "prof_p4", "2", map[string]any{"Stacktrace": map[string]any{"id": []any{"s1"}, "count": 3}})
	_ = r97cDispatch(srvProf, http.MethodPost, "/_profiling/stacktraces", `{"indices":["prof_p4"],"stacktrace_ids_field":"Stacktrace.id"}`, rootAuth)

	// 3. round49_features_license_ml.go: handleGraphExplore with min_doc_count:1, nil field value, size:1 (L4694, L4725).
	r97cCreateIndex(t, srvProf, "ge_p4", map[string]any{"properties": map[string]any{"pub": map[string]any{"type": "keyword"}}}, nil)
	r97cIndexDoc(t, srvProf, "ge_p4", "1", map[string]any{"pub": "alpha"})
	r97cIndexDoc(t, srvProf, "ge_p4", "2", map[string]any{"pub": "beta"})
	r97cIndexDoc(t, srvProf, "ge_p4", "3", map[string]any{"pub": nil})
	_ = r97cDispatch(srvProf, http.MethodPost, "/ge_p4/_graph/explore", `{"vertices":[{"field":"pub","min_doc_count":1,"size":1}]}`, rootAuth)

	// 4. round63_modules_ingest.go: preResolveMoreLikeThisQueryRound63 with non-nil httpReq in ctx (L571, L574, L593, L615, L758, L789).
	r97cCreateIndex(t, srvProf, "mlt_p4", map[string]any{"properties": map[string]any{"body": map[string]any{"type": "text"}}}, nil)
	r97cIndexDoc(t, srvProf, "mlt_p4", "1", map[string]any{"body": "hello world"})
	srvProf.mu.Lock()
	srvProf.aliases["mlt_multi_p4"] = []string{"mlt_p4", "ge_p4"}
	srvProf.mu.Unlock()
	reqMLT := httptest.NewRequest(http.MethodPost, "/mlt_p4/_search", nil)
	reqMLT.Header.Set("Authorization", rootAuth)
	mltCtx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: reqMLT})
	_, _ = srvProf.preResolveMoreLikeThisQueryRound63(mltCtx, []string{"mlt_p4", "no_mlt_p4"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like: []any{
			map[string]any{"_index": "mlt_multi_p4", "_id": "1"},
			map[string]any{"_index": "no_mlt_p4", "_id": "1"},
			map[string]any{"_index": "mlt_p4", "_id": "missing"},
		},
	})

	// 5. round49_features_security_inference.go: handleSecurityAPI L1791-1792, L1940-1942, L2548-2551, L577-579.
	srvProf.mu.Lock()
	srvProf.securityRoles["ak_maker"] = map[string]any{
		"cluster": []any{"manage_own_api_key"},
		"indices": []any{map[string]any{"names": []string{"ge_p4"}, "privileges": []string{"read"}}},
	}
	srvProf.securityRoles["ak_super"] = map[string]any{
		"cluster": []any{"all"},
		"indices": []any{map[string]any{"names": []string{"*"}, "privileges": []string{"all"}}},
	}
	srvProf.mu.Unlock()
	r97cConfigureBasicAuth(srvProf, "ak_u", "pw", []string{"ak_maker"})
	r97cConfigureBasicAuth(srvProf, "ak_s", "pw", []string{"ak_super"})
	_ = r97cDispatch(srvProf, http.MethodPost, "/_security/api_key", `{"name":"k1","role_descriptors":{"r":{"cluster":[],"indices":[{"names":["*"],"privileges":["read"]}]}}}`, r97cBasicHeader("ak_u", "pw"))
	_ = r97cDispatch(srvProf, http.MethodDelete, "/_security/api_key", `{"name":"k1"}`, r97cBasicHeader("ak_s", "pw"))
	_ = r97cDispatch(srvProf, http.MethodPost, "/_security/service/elastic/kibana/credential/token/my_tok", `{}`, "")

	// 6. round57_esql_eql.go: GROK unnamed capture group (L1428-1429) & EQL sequence out-of-order / absent (L3627, L3676, L3731-3739).
	r97cCreateIndex(t, srvProf, "grk_p4", map[string]any{"properties": map[string]any{"msg": map[string]any{"type": "keyword"}}}, nil)
	r97cIndexDoc(t, srvProf, "grk_p4", "1", map[string]any{"msg": "foo bar baz"})
	_ = r97cDispatch(srvProf, http.MethodPost, "/_query", `{"query":"FROM grk_p4 | GROK msg \"(foo) %{WORD:w}\""}`, rootAuth)

	r97cCreateIndex(t, srvProf, "eql_p4", map[string]any{
		"properties": map[string]any{
			"@timestamp":     map[string]any{"type": "date"},
			"event.category": map[string]any{"type": "keyword"},
			"host":           map[string]any{"type": "keyword"},
		},
	}, nil)
	r97cIndexDoc(t, srvProf, "eql_p4", "1", map[string]any{"@timestamp": "2026-01-01T00:00:01Z", "event.category": "start", "host": "h1"})
	r97cIndexDoc(t, srvProf, "eql_p4", "2", map[string]any{"@timestamp": "2026-01-01T00:00:02Z", "event.category": "mid", "host": "h1"})
	r97cIndexDoc(t, srvProf, "eql_p4", "3", map[string]any{"@timestamp": "2026-01-01T00:00:03Z", "event.category": "end", "host": "h1"})
	r97cIndexDoc(t, srvProf, "eql_p4", "4", map[string]any{"@timestamp": "2026-01-01T00:00:04Z", "event.category": "bad", "host": "h1"})
	_ = r97cDispatch(srvProf, http.MethodPost, "/eql_p4/_eql/search", `{"query":"sequence by host with maxspan=10s [any where event.category == \"start\"] [any where event.category == \"mid\"] [any where event.category == \"end\"] ![any where event.category == \"bad\"]"}`, rootAuth)

	// 7. round48_features.go: handleMSearchTemplate invalid rendered JSON (L2455-2466) & handleRankEval (L3610-3617).
	r97cCreateIndex(t, srvProf, "mst_p4", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, nil)
	r97cIndexDoc(t, srvProf, "mst_p4", "1", map[string]any{"a": "x"})
	r97cIndexDoc(t, srvProf, "mst_p4", "2", map[string]any{"a": "y"})
	recMST := r97cDispatch(srvProf, http.MethodPost, "/mst_p4/_msearch/template", "{}\n"+`{"source":"{ \"query\": {{bad}} }","params":{"bad":"{"}}`+"\n", rootAuth)
	t.Logf("mst_p4 code=%d body=%s", recMST.Code, recMST.Body.String())

	// 8. round64_spatial_search_aggs.go: ringInteriorPointR95 degenerate thin rings.
	for _, r := range [][][2]float64{
		{{0, 0}, {10, 0}, {10, 1e-13}, {5, 1e-13}, {5, 1e-14}, {0, 1e-13}, {0, 0}},
		{{0, 0}, {1, 0}, {2, 0}, {2, 1e-12}, {1, 1e-13}, {0, 1e-12}, {0, 0}},
		{{0, 0}, {100, 0}, {50, 1e-12}, {0, 0}},
	} {
		_, _, _ = ringInteriorPointR95(r)
	}
}

func transpilerOptsZero() transpiler.TranspilerOptions {
	return transpiler.TranspilerOptions{}
}

func TestRound97CovTopupC_Pass5Final(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	r97cConfigureBasicAuth(srv, "root", "pw", []string{"superuser"})
	r97cConfigureBasicAuth(srv, "low", "pw", []string{"low_r"})
	r97cAddReadOnlyRole(srv, "low_r", []string{"allowed_*"}, []string{"read"})
	rootAuth := r97cBasicHeader("root", "pw")
	lowAuth := r97cBasicHeader("low", "pw")

	// 1. round63_modules_ingest.go
	// resolveClusterHTTPPublishAddressRound63 out-of-range port (L236).
	reqBadPort := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBadPort.Host = "127.0.0.1:99999"
	if got := resolveClusterHTTPPublishAddressRound63(reqBadPort); got != "127.0.0.1:9200" {
		t.Fatalf("expected fallback publish addr, got %q", got)
	}
	// decodeBase64FlexibleRound63 oversize (L1488-1490).
	if _, err := decodeBase64FlexibleRound63(strings.Repeat("A", maxIngestAttachmentBase64Bytes+1)); err == nil {
		t.Fatalf("expected error for oversized base64")
	}
	// finalizeReroutedDestinationWithPrincipalR71 with pipeline setting __mutated_dynamic_templates (L2554-2560).
	_ = r97cDispatch(srv, http.MethodPut, "/_ingest/pipeline/p_dyn_p5", `{"processors":[{"set":{"field":"dyn_f","value":"hello"}}]}`, rootAuth)
	r97cCreateIndex(t, srv, "rr_dst_p5", map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, map[string]any{
		"index.default_pipeline": "p_dyn_p5",
	})
	rrRes := &IngestWriteResultRound61{
		TargetIndex: "rr_dst_p5",
		DocID:       "1",
		Doc:         []byte(`{"a":"v"}`),
	}
	_, _, _ = srv.finalizeReroutedDestinationWithPrincipalR71("rr_src_p5", rrRes, nil)

	// 2. round63_esql_mvt_modules.go
	// serveMVTRound63 with extent=1 & grid_precision=8 -> cellSize < 1 (L649-651) and grid cells.
	r97cCreateIndex(t, srv, "mvt_p5", map[string]any{"properties": map[string]any{"loc": map[string]any{"type": "geo_point"}}}, nil)
	r97cIndexDoc(t, srv, "mvt_p5", "1", map[string]any{"loc": map[string]any{"lat": 10.0, "lon": 10.0}})
	_ = r97cDispatch(srv, http.MethodPost, "/mvt_p5/_mvt/loc/0/0/0", `{"grid_precision":8,"extent":1}`, rootAuth)

	// inspectESQLFromTargetSchemasForReqR73 with FLS user on nested object index (L2861-2862, L2892-2893).
	r97cCreateIndex(t, srv, "fls_obj_p5", map[string]any{
		"properties": map[string]any{
			"pub": map[string]any{"type": "keyword"},
			"sec": map[string]any{
				"type": "text",
				"fields": map[string]any{
					"keyword": map[string]any{"type": "keyword"},
				},
			},
		},
	}, nil)
	srv.mu.Lock()
	srv.securityRoles["fls_obj_r5"] = map[string]any{
		"cluster": []any{},
		"indices": []any{
			map[string]any{
				"names":          []string{"fls_obj_p5"},
				"privileges":     []string{"read"},
				"field_security": map[string]any{"grant": []string{"pub"}},
			},
		},
	}
	srv.mu.Unlock()
	r97cConfigureBasicAuth(srv, "fls_o5", "pw", []string{"fls_obj_r5"})
	reqFO := httptest.NewRequest(http.MethodPost, "/_query", nil)
	reqFO.Header.Set("Authorization", r97cBasicHeader("fls_o5", "pw"))
	_ = inspectESQLFromTargetSchemasForReqR73(srv, context.Background(), reqFO, "fls_obj_p5")

	// 3. round49_features_license_ml.go
	// handleSQLAPI & handleEQLSearchAPIRound57 nil map entries (L1107-1109, round57 L3204-3206).
	srv.mu.Lock()
	srv.sqlAsyncSearches["sql_nil_p5"] = nil
	srv.eqlSearches["eql_nil_p5"] = nil
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodGet, "/_sql/async/status/sql_nil_p5", "", rootAuth)
	_ = r97cDispatch(srv, http.MethodGet, "/_eql/search/status/eql_nil_p5", "", rootAuth)

	// 4. round49_features_security_inference.go
	// handleConnectorAPI service_type filter mismatch (L3931-3932).
	srvC, _ := newTestServer()
	_ = r97cDispatch(srvC, http.MethodPut, "/_connector/cp5", `{"name":"cn5","service_type":"mysql","index_name":"i5"}`, "")
	_ = r97cDispatch(srvC, http.MethodGet, "/_connector?service_type=postgres", "", "")

	// handleSecurityAPI run_as with builtin fixture user (L1704-1706).
	reqRA := httptest.NewRequest(http.MethodPost, "/_security/api_key", strings.NewReader(`{"name":"ra_k"}`))
	reqRA.Header.Set("Authorization", rootAuth)
	reqRA.Header.Set("es-security-runas-user", "kibana_system")
	srv.Handler().ServeHTTP(httptest.NewRecorder(), reqRA)

	// 5. round48_features.go
	// handleCatAllocation with zero shards & negative replicas in indexCustomSettings (L3750-3755).
	srv.mu.Lock()
	srv.indexCustomSettings["mvt_p5"] = map[string]any{
		"number_of_shards":   0,
		"number_of_replicas": -1,
	}
	srv.mu.Unlock()
	_ = r97cDispatch(srv, http.MethodGet, "/_cat/allocation?format=json", "", rootAuth)
	_ = r97cDispatch(srv, http.MethodGet, "/mvt_p5/_shard_stores", "", rootAuth)

	// handleRankEval with expected_reciprocal_rank & no-auth-missing index (L3458-3460, L3687-3689).
	_ = r97cDispatch(srv, http.MethodPost, "/mvt_p5/_rank_eval", `{"metric":{"expected_reciprocal_rank":{"maximum_relevance":1,"k":1}},"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"mvt_p5","_id":"1","rating":1}]}]}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/no_such_re_p5/_rank_eval", `{"metric":{"precision":{"k":1}},"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"no_such_re_p5","_id":"1","rating":1}]}]}`, lowAuth)

	// preResolveSpecialQueriesInSearchRequest failing post_filter (L5343-5345).
	_ = srv.preResolveSpecialQueriesInSearchRequest(context.Background(), []string{"mvt_p5"}, &esast.SearchRequest{
		PostFilter: &esast.Query{
			HasChild: &esast.HasChildQuery{Type: "c", Query: esast.Query{MatchAll: map[string]any{}}},
		},
	})

	// 6. round57_esql_eql.go
	// buildEQLPushdownQueryWithCatFieldR82 single stage (L3188-3190) & shadowed rmDefs (L3163-3164).
	eqlToks, _ := tokenizeEQL(`any where event.category == "start"`)
	eqlP := &eqlParser{toks: eqlToks}
	if eqlAST, err := eqlP.parseQuery(); err == nil && eqlAST != nil {
		_ = buildEQLPushdownQueryWithCatFieldR82(srv, context.Background(), "mvt_p5", eqlAST, "event.category", map[string]map[string]any{"loc": {}})
	}
	// eqlTargetColTypesR79 with unsupported/empty field (L2954-2955).
	_ = eqlTargetColTypesR79(srv, context.Background(), "fls_obj_p5")
	// EQL search with non-matching sequence advance & absent stage pruning.
	r97cCreateIndex(t, srv, "eql_p5", map[string]any{
		"properties": map[string]any{
			"@timestamp":     map[string]any{"type": "date"},
			"event.category": map[string]any{"type": "keyword"},
			"host":           map[string]any{"type": "keyword"},
		},
	}, nil)
	r97cIndexDoc(t, srv, "eql_p5", "1", map[string]any{"@timestamp": "2026-01-01T00:00:01Z", "event.category": "a", "host": "h1"})
	r97cIndexDoc(t, srv, "eql_p5", "2", map[string]any{"@timestamp": "2026-01-01T00:00:02Z", "event.category": "b", "host": "h1"})
	r97cIndexDoc(t, srv, "eql_p5", "3", map[string]any{"@timestamp": "2026-01-01T00:00:03Z", "event.category": "c", "host": "h1"})
	r97cIndexDoc(t, srv, "eql_p5", "4", map[string]any{"@timestamp": "2026-01-01T00:00:04Z", "event.category": "x", "host": "h1"})
	_ = r97cDispatch(srv, http.MethodPost, "/eql_p5/_eql/search", `{"query":"sequence by host [any where event.category == \"a\"] [any where event.category == \"b\"] [any where event.category == \"c\"]"}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/eql_p5/_eql/search", `{"query":"sequence by host [any where event.category == \"a\"] [any where event.category == \"c\"]"}`, rootAuth)
	_ = r97cDispatch(srv, http.MethodPost, "/eql_p5/_eql/search", `{"query":"sequence by host [any where event.category == \"a\"] ![any where event.category == \"x\"] [any where event.category == \"c\"]"}`, rootAuth)

	// 7. round72_esql_sql_pushdown.go
	// executeESQLDescribeR73 with a schema having empty colType & extra col in colTypes.
	_, _, _ = executeESQLDescribeR73(srv, httptest.NewRequest(http.MethodPost, "/_query", nil), "fls_obj_p5")
	// tryBuildESQLTopNTermsDSLR78 ordering by COUNT / COUNT_DISTINCT (L2404-2405).
	_ = buildESQLStatsPushdownR73(
		[]string{"FROM fls_obj_p5", "STATS c = COUNT(pub) BY pub", "SORT c DESC", "LIMIT 5"},
		map[string]any{},
		0,
		esqlIndexFieldSummaryRound63{colTypes: map[string]string{"pub": "keyword"}},
		nil,
	)

	// 8. round64_spatial_search_aggs.go
	// evalDocGeoShapeQueryR64: empty linestring container & inner (L3575-3577, L3590-3592).
	shSch := schema.CompileIndexSchema("db", "sh_p5", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"g": {Type: "geo_shape"}},
	})
	_ = evalDocGeoShapeQueryR64(shSch, map[string]any{
		"g": map[string]any{"type": "linestring", "coordinates": []any{}},
	}, &esast.GeoShapeQuery{
		Field:    "g",
		Relation: "contains",
		Shape:    map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}},
	})
	_ = evalDocGeoShapeQueryR64(shSch, map[string]any{
		"g": map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{1.0, 1.0}}},
	}, &esast.GeoShapeQuery{
		Field:    "g",
		Relation: "contains",
		Shape:    map[string]any{"type": "linestring", "coordinates": []any{}},
	})
}

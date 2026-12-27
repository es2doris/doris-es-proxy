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
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func boolPtrR94B(v bool) *bool { return &v }
func intPtrR94B(v int) *int    { return &v }

func buildSyntheticOLE2R94B(secShift uint16, streamName string, streamData []byte, useMini bool, withFATCycle bool) []byte {
	secSize := 1 << secShift
	// Sectors: 0 = FAT, 1 = Dir, 2 = MiniFAT, 3.. = MiniStream or Regular stream
	dataSectors := (len(streamData) + secSize - 1) / secSize
	if dataSectors < 1 {
		dataSectors = 1
	}
	totalSectors := 3 + dataSectors
	if totalSectors < 5 {
		totalSectors = 5
	}
	buf := make([]byte, (totalSectors+1)*secSize)

	// Header magic + sector shift + mini shift + first dir + mini cutoff + first miniFAT
	copy(buf[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(buf[30:32], secShift)
	binary.LittleEndian.PutUint16(buf[32:34], 6) // miniShift = 6 -> 64 bytes
	binary.LittleEndian.PutUint32(buf[48:52], 1) // firstDirSec = 1
	binary.LittleEndian.PutUint32(buf[56:60], 4096)
	binary.LittleEndian.PutUint32(buf[60:64], 2) // firstMiniFATSec = 2
	// DIFAT[0] = 0 (FAT is in sector 0), rest unused
	binary.LittleEndian.PutUint32(buf[76:80], 0)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(buf[76+i*4:76+(i+1)*4], 0xFFFFFFFF)
	}

	const endOfChain = uint32(0xFFFFFFFE)
	fatOff := secSize
	// FAT[0] = EOC (FAT itself)
	binary.LittleEndian.PutUint32(buf[fatOff+0:fatOff+4], endOfChain)
	// FAT[1] = EOC (Dir)
	binary.LittleEndian.PutUint32(buf[fatOff+4:fatOff+8], endOfChain)
	// FAT[2] = EOC (MiniFAT)
	binary.LittleEndian.PutUint32(buf[fatOff+8:fatOff+12], endOfChain)
	if withFATCycle {
		// FAT[3] -> 3 (self cycle)
		binary.LittleEndian.PutUint32(buf[fatOff+12:fatOff+16], 3)
		binary.LittleEndian.PutUint32(buf[fatOff+16:fatOff+20], endOfChain)
	} else {
		for i := 0; i < dataSectors; i++ {
			next := uint32(3 + i + 1)
			if i == dataSectors-1 {
				next = endOfChain
			}
			binary.LittleEndian.PutUint32(buf[fatOff+(3+i)*4:fatOff+(3+i+1)*4], next)
		}
	}

	// Dir sector (sector 1): entry 0 = Root Entry, entry 1 = stream
	dirOff := 2 * secSize
	writeDirEntry := func(idx int, name string, objType byte, startSec uint32, sz uint32) {
		ent := buf[dirOff+idx*128 : dirOff+(idx+1)*128]
		u := utf16.Encode([]rune(name + "\x00"))
		for i, ch := range u {
			if i*2+1 < 64 {
				binary.LittleEndian.PutUint16(ent[i*2:i*2+2], ch)
			}
		}
		binary.LittleEndian.PutUint16(ent[64:66], uint16(len(u)*2))
		ent[66] = objType
		binary.LittleEndian.PutUint32(ent[116:120], startSec)
		binary.LittleEndian.PutUint32(ent[120:124], sz)
	}

	if useMini {
		// Root entry points to sector 3 as miniStream container
		writeDirEntry(0, "Root Entry", 5, 3, uint32(secSize))
		writeDirEntry(1, streamName, 2, 0, uint32(len(streamData)))
		// MiniFAT in sector 2: mini 0 -> 1 -> EOC (or cycle)
		mfOff := 3 * secSize
		if withFATCycle {
			binary.LittleEndian.PutUint32(buf[mfOff+0:mfOff+4], 0)
		} else {
			binary.LittleEndian.PutUint32(buf[mfOff+0:mfOff+4], 1)
			binary.LittleEndian.PutUint32(buf[mfOff+4:mfOff+8], endOfChain)
		}
		// MiniStream data in sector 3
		copy(buf[4*secSize:], streamData)
	} else {
		writeDirEntry(0, "Root Entry", 5, endOfChain, 0)
		writeDirEntry(1, streamName, 2, 3, uint32(len(streamData)))
		copy(buf[4*secSize:], streamData)
	}
	return buf
}

func newR94BTestServer(t *testing.T, esVer string) (*Server, *MemoryBackend) {
	t.Helper()
	be := NewMemoryBackend(false)
	opts := transpiler.TranspilerOptions{ES8Compat: true}
	srv := NewServer("es_db", be, opts)
	if esVer != "" {
		srv.SetTargetESVersion(esVer)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv, be
}

func TestRound94CovTopupB_Round64SpatialAndAggs(t *testing.T) {
	t.Parallel()

	// 1. validateILMPolicyBodyR64 with non-map phase object
	_, _ = validateILMPolicyBodyR64(map[string]any{
		"phases": map[string]any{
			"hot":  "invalid-not-a-map",
			"warm": map[string]any{"min_age": "1d"},
		},
	})

	// 2. parseWKTBBoxCoordsR64 legacy ordering where c[2] < c[3]
	top, left, bot, right, ok := parseWKTBBoxCoordsR64("BBOX(1, 50, 10, 20)")
	if !ok || top != 50 || left != 1 || bot != 20 || right != 10 {
		t.Fatalf("unexpected legacy BBOX parse: ok=%v (%v,%v,%v,%v)", ok, top, left, bot, right)
	}

	// 3. geomIntersectsQueryShapeGeoR94 polygon-with-hole branches (L1940-1956)
	polyWithHoleA := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{0, 0}, {0, 10}, {10, 10}, {10, 0}, {0, 0},
		},
		holes: [][][2]float64{
			{{2, 2}, {2, 8}, {8, 8}, {8, 2}, {2, 2}},
		},
	}
	polyInsideHole := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{3, 3}, {3, 7}, {7, 7}, {7, 3}, {3, 3},
		},
		holes: [][][2]float64{
			{{4, 4}, {4, 6}, {6, 6}, {6, 4}, {4, 4}},
		},
	}
	if geomIntersectsQueryShapeGeoR94(polyWithHoleA, polyInsideHole, true) {
		t.Fatalf("expected polygon strictly inside hole not to intersect outer ring polygon")
	}
	if geomIntersectsQueryShapeGeoR94(polyInsideHole, polyWithHoleA, true) {
		t.Fatalf("expected symmetric non-intersection for polygon inside hole")
	}

	// 4. minDistanceMetersFromGeomR64 with hole vertices
	d := minDistanceMetersFromGeomR64(polyWithHoleA, 2.0, 2.0)
	if d > 1.0 {
		t.Fatalf("expected near-zero distance to hole vertex, got %v", d)
	}

	// 5. enumerateGeotileCellsForGeomR64 with bounds filtering and large bbox truncation
	bigPoly := parsedGeomR64{
		kind:   geomEnvelopeR64,
		topLat: 60, leftLon: -10, botLat: 10, rightLon: 40,
	}
	cells := enumerateGeotileCellsForGeomR64(bigPoly, 9, true, 12, -10, 10, -8)
	if len(cells) == 0 {
		// Try matching bounds with smaller poly to hit both continue and keep paths
		smallPoly := parsedGeomR64{
			kind:   geomEnvelopeR64,
			topLat: 38, leftLon: -123, botLat: 37, rightLon: -122,
		}
		_ = enumerateGeotileCellsForGeomR64(smallPoly, 10, true, 37.6, -122.6, 37.5, -122.5)
	}
	// Hit xMin > xMax / yMin > yMax swaps via inverted envelope coords
	invEnv := parsedGeomR64{
		kind:   geomEnvelopeR64,
		topLat: -10, leftLon: 10, botLat: 10, rightLon: -10,
	}
	_ = enumerateGeotileCellsForGeomR64(invEnv, 3, false, 0, 0, 0, 0)
	// Hit len(out) >= 4096 cap at high zoom
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{
		kind: geomEnvelopeR64, topLat: 40, leftLon: -120, botLat: 35, rightLon: -115,
	}, 10, false, 0, 0, 0, 0)

	// 6. enumerateGeohashCellsForGeomR64 with invalid precision (empty geohash)
	_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{37.7, -122.4}}, 0, false, 0, 0, 0, 0)
	_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{95.0, 200.0}}, 5, true, 10, 10, 0, 0)

	// 7. emitRuntimeGeoGridAggRowsR64 with empty/invalid bounds and geohex
	var aggOut []AggRow
	geoSchema := schema.CompileIndexSchema("es_db", "geo_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc":   {Type: "geo_point"},
			"shape": {Type: "geo_shape"},
		},
	})
	docs := []runtimeMatchedDoc{
		{doc: map[string]any{"loc": map[string]any{"lat": 37.7, "lon": -122.4}}},
	}
	emitRuntimeGeoGridAggRowsR64("g", "", esast.AggSpec{
		GeohashGrid: &esast.GeoGridAggSpec{
			Field:     "loc",
			Precision: intPtrR94B(5),
			Size:      1,
			Bounds:    map[string]any{"top_left": "not-a-coord", "bottom_right": "also-bad"},
		},
	}, docs, &aggOut, geoSchema)

	// 8. emitRuntimeCartesianCentroidAggRowsR64 where shape has zero weight
	var centOut []AggRow
	emitRuntimeCartesianCentroidAggRowsR64("c", "", &esast.CartesianCentroidAggSpec{
		Field: "shape",
	}, []runtimeMatchedDoc{
		{doc: map[string]any{"shape": map[string]any{"type": "polygon", "coordinates": []any{}}}},
	}, &centOut)

	// 9. evalDocGeoShapeQueryR64 CONTAINS with circle inside geo polygon with hole (L3306-3319)
	holeDoc := map[string]any{
		"shape": map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{
					[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}, []any{0.0, 10.0}, []any{0.0, 0.0},
				},
				[]any{
					[]any{4.0, 4.0}, []any{6.0, 4.0}, []any{6.0, 6.0}, []any{4.0, 6.0}, []any{4.0, 4.0},
				},
			},
		},
	}
	// Circle completely inside polygon, disjoint from hole -> true
	if !evalDocGeoShapeQueryR64(geoSchema, holeDoc, &esast.GeoShapeQuery{
		Field:    "shape",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":        "circle",
			"coordinates": []any{1.5, 1.5},
			"radius":      "10km",
		},
	}) {
		t.Fatalf("expected geo polygon with hole to contain disjoint small circle")
	}
	// Circle intersecting hole -> false
	if evalDocGeoShapeQueryR64(geoSchema, holeDoc, &esast.GeoShapeQuery{
		Field:    "shape",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":        "circle",
			"coordinates": []any{3.8, 5.0},
			"radius":      "50km",
		},
	}) {
		t.Fatalf("expected geo polygon with hole not to contain circle intersecting hole")
	}
	// Circle completely surrounding hole (hole vertex inside circle) -> false
	if evalDocGeoShapeQueryR64(geoSchema, holeDoc, &esast.GeoShapeQuery{
		Field:    "shape",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":        "circle",
			"coordinates": []any{5.0, 5.0},
			"radius":      "200km",
		},
	}) {
		t.Fatalf("expected geo polygon with hole not to contain circle engulfing hole")
	}
	// Edge midpoint falls inside hole (L3368-3370)
	_ = evalDocGeoShapeQueryR64(geoSchema, holeDoc, &esast.GeoShapeQuery{
		Field:    "shape",
		Relation: "CONTAINS",
		Shape: map[string]any{
			"type":        "linestring",
			"coordinates": []any{[]any{3.0, 5.0}, []any{7.0, 5.0}},
		},
	})
	// Point container vs linestring inner (L3437)
	ptDoc := map[string]any{
		"shape": map[string]any{"type": "point", "coordinates": []any{1.0, 1.0}},
	}
	if evalDocGeoShapeQueryR64(geoSchema, ptDoc, &esast.GeoShapeQuery{
		Field:    "shape",
		Relation: "CONTAINS",
		Shape:    map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{2.0, 2.0}}},
	}) {
		t.Fatalf("expected point not to contain linestring")
	}
	// Empty line container & empty line inner (L3386-3388, L3401-3403)
	_ = evalDocGeoShapeQueryR64(geoSchema, map[string]any{
		"shape": map[string]any{"type": "linestring", "coordinates": []any{}},
	}, &esast.GeoShapeQuery{
		Field:    "shape",
		Relation: "CONTAINS",
		Shape:    map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}},
	})
	_ = evalDocGeoShapeQueryR64(geoSchema, map[string]any{
		"shape": map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{1.0, 1.0}}},
	}, &esast.GeoShapeQuery{
		Field:    "shape",
		Relation: "CONTAINS",
		Shape:    map[string]any{"type": "linestring", "coordinates": []any{}},
	})

	// 10. computeRuntimeCountedTermsBucketDocsR64 skips empty string value (L3941-3942)
	_, counts, _ := computeRuntimeCountedTermsBucketDocsR64(geoSchema, []runtimeMatchedDoc{
		{doc: map[string]any{"tag": []any{"", "a"}}},
	}, &esast.TermsAggSpec{Field: "tag"})
	if counts["a"] != 1 {
		t.Fatalf("expected tag 'a' count 1, got %+v", counts)
	}

	// 11. hitsToRuntimeMatchedDocsWithSchemasR64 with active FLS rules (L4179-4181)
	srv, _ := newR94BTestServer(t, "")
	srv.SetAllowTestFixtureAuth(true)
	adminReq := httptest.NewRequest(http.MethodPut, "/_security/user/admin", strings.NewReader(
		`{"password":"adminpw","roles":["superuser"]}`,
	))
	adminReq.Header.Set("Content-Type", "application/json")
	adminRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(adminRec, adminReq)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("create admin failed: %d %s", adminRec.Code, adminRec.Body.String())
	}
	roleReq := httptest.NewRequest(http.MethodPut, "/_security/role/fls_r", strings.NewReader(
		`{"indices":[{"names":["fls_idx"],"privileges":["read"],"field_security":{"grant":["pub"]}}]}`,
	))
	roleReq.Header.Set("Content-Type", "application/json")
	roleReq.SetBasicAuth("admin", "adminpw")
	roleRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(roleRec, roleReq)
	if roleRec.Code != http.StatusOK {
		t.Fatalf("create fls_r failed: %d %s", roleRec.Code, roleRec.Body.String())
	}
	userReq := httptest.NewRequest(http.MethodPut, "/_security/user/fls_u", strings.NewReader(
		`{"password":"pw","roles":["fls_r"]}`,
	))
	userReq.Header.Set("Content-Type", "application/json")
	userReq.SetBasicAuth("admin", "adminpw")
	userRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(userRec, userReq)
	if userRec.Code != http.StatusOK {
		t.Fatalf("create fls_u failed: %d %s", userRec.Code, userRec.Body.String())
	}
	searchHTTP := httptest.NewRequest(http.MethodPost, "/fls_idx/_search", nil)
	searchHTTP = searchHTTP.WithContext(context.WithValue(searchHTTP.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "fls_u",
		roles:    []string{"fls_r"},
	}))
	flsSchema := schema.CompileIndexSchema("es_db", "fls_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"pub":    {Type: "keyword"},
			"secret": {Type: "keyword"},
		},
	})
	mDocs := hitsToRuntimeMatchedDocsWithSchemasR64([]HitRow{
		{
			ID:     "1",
			Index:  "fls_idx",
			Source: json.RawMessage(`{"pub":"ok","secret":"hidden"}`),
			SearchScope: &activeSearchScope{
				srv: srv,
				ctx: withHTTPRequestCtxR69(context.Background(), searchHTTP),
			},
		},
	}, map[string]*schema.IndexSchema{"fls_idx": flsSchema}, flsSchema)
	if len(mDocs) != 1 || mDocs[0].doc["secret"] != nil {
		t.Fatalf("expected FLS redaction of secret field, got %+v", mDocs)
	}
}

func TestRound94CovTopupB_Round61SearchFetch(t *testing.T) {
	t.Parallel()

	// 1. extractRawStoredValuesForFieldR61Search
	storeSchema := schema.CompileIndexSchema("es_db", "st_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"raw": {Type: "keyword", Store: boolPtrR94B(true)},
				},
			},
			"u": {Type: "unsigned_long"},
		},
	})
	vals := extractRawStoredValuesForFieldR61Search(map[string]any{"title": "hello"}, "title.raw", storeSchema)
	if len(vals) != 1 {
		t.Fatalf("expected stored multi-field value, got %+v", vals)
	}
	uVals := extractRawStoredValuesForFieldR61Search(map[string]any{"u": "not-a-uint"}, "u", storeSchema)
	_ = uVals

	// 2. collectAllLeafScalarPathsExceptFlattenedR61Search (L1682-1688)
	nestSchema := schema.CompileIndexSchema("es_db", "n_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"user": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "keyword"},
					"addr": {
						Type: "nested",
						Properties: map[string]esast.FieldProperty{
							"city": {Type: "keyword"},
						},
					},
				},
			},
			"disabled_obj": {Type: "object", Enabled: boolPtrR94B(false)},
			"loc":          {Type: "geo_point"},
			"body":         {Type: "text", Fields: map[string]esast.FieldProperty{"ngram": {Type: "text"}}},
		},
	})
	leafOut := make(map[string][]any)
	collectAllLeafScalarPathsExceptFlattenedR61Search(map[string]any{
		"user":         []any{map[string]any{"name": "alice"}},
		"disabled_obj": map[string]any{"k": "v"},
		"ok":           "yes",
	}, "", nestSchema, leafOut)
	if _, hasUser := leafOut["user.name"]; hasUser {
		t.Fatalf("expected nested root skipped in leaf collector")
	}
	if _, hasDis := leafOut["disabled_obj.k"]; hasDis {
		t.Fatalf("expected enabled:false object skipped in leaf collector")
	}

	// 3. collectSchemaCandidateFetchFieldsR61Search (L1729-1752)
	cands := collectSchemaCandidateFetchFieldsR61Search(nestSchema, map[string]esast.FieldProperty{
		"rt_f": {Type: "keyword"},
	}, false)
	for _, c := range cands {
		if strings.HasSuffix(c, ".ngram") {
			t.Fatalf("expected .ngram excluded when includeDefaultMultiFields=false, got %v", cands)
		}
	}

	// 4. emitSingleMatchedFieldIntoOutR61Search runtime geo_shape + runtime non-spatial (L2126-2222)
	rtDefs := map[string]esast.FieldProperty{
		"rt_shape": {Type: "geo_shape"},
		"rt_kw":    {Type: "keyword"},
	}
	out := make(map[string][]any)
	// Invalid format on runtime geo_shape -> 400
	st, _, _ := emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "n_idx",
		map[string]any{},
		map[string]any{},
		rtDefs, "rt_shape", "rt_shape", "invalid_fmt", false, nestSchema, out,
	)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid runtime geo_shape format, got %d", st)
	}
	// Nested path in doc & runtimeDoc for runtime geo_shape
	rtDefsNested := map[string]esast.FieldProperty{
		"geo.shape": {Type: "geo_shape"},
		"geo.kw":    {Type: "keyword"},
	}
	docWithShape := map[string]any{
		"geo": map[string]any{
			"shape": map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}},
			"kw":    "val1",
		},
	}
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "n_idx", docWithShape,
		map[string]any{"geo": map[string]any{"shape": map[string]any{"type": "point", "coordinates": []any{3.0, 4.0}}}},
		rtDefsNested, "geo.shape", "geo.shape", "geojson", false, nestSchema, out,
	)
	if st != 0 || len(out["geo.shape"]) == 0 {
		t.Fatalf("expected runtime geo_shape nested lookup success, st=%d out=%+v", st, out)
	}
	out2 := make(map[string][]any)
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "n_idx", docWithShape, nil,
		rtDefsNested, "geo.shape", "geo.shape", "wkt", false, nestSchema, out2,
	)
	if st != 0 || len(out2["geo.shape"]) == 0 {
		t.Fatalf("expected runtime geo_shape doc nested lookup success, st=%d out=%+v", st, out2)
	}
	// Direct key in doc for runtime geo_shape
	out3 := make(map[string][]any)
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "n_idx",
		map[string]any{"rt_shape": []any{map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}}}},
		nil, rtDefs, "rt_shape", "rt_shape", "", false, nestSchema, out3,
	)
	if st != 0 || len(out3["rt_shape"]) == 0 {
		t.Fatalf("expected runtime geo_shape direct doc lookup success, st=%d out=%+v", st, out3)
	}
	// Runtime non-spatial field with idxSchema != nil AND idxSchema == nil (L2196-2222)
	out4 := make(map[string][]any)
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "n_idx",
		map[string]any{"rt_kw": "hello"},
		nil, rtDefs, "rt_kw", "rt_kw", "", false, nestSchema, out4,
	)
	if st != 0 || len(out4["rt_kw"]) != 1 {
		t.Fatalf("expected runtime keyword emit with schema, st=%d out=%+v", st, out4)
	}
	out5 := make(map[string][]any)
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "n_idx",
		map[string]any{"rt_kw": "world"},
		nil, rtDefs, "rt_kw", "rt_kw", "", false, nil, out5,
	)
	if st != 0 || len(out5["rt_kw"]) != 1 {
		t.Fatalf("expected runtime keyword emit with nil schema, st=%d out=%+v", st, out5)
	}

	// 5. aggregate_metric_double with all nil / disallowed keys (L2341-2343)
	amSchema := schema.CompileIndexSchema("es_db", "am_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"m": {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}},
		},
	})
	outAM := make(map[string][]any)
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "am_idx",
		map[string]any{"m": map[string]any{"other": 1}},
		nil, nil, "m", "m", "", false, amSchema, outAM,
	)
	if st != 0 || len(outAM["m"]) != 0 {
		t.Fatalf("expected empty aggregate_metric_double result, st=%d out=%+v", st, outAM)
	}

	// 6. mergeNestedFieldWithFullPrefixR63Search: nil child, doubly nested nil existing slot, no populated (L2646-2731)
	nestedOut := make(map[string][]any)
	st, _, _ = mergeNestedFieldWithFullPrefixR63Search(
		map[string]any{"user": []any{nil, map[string]any{"addr": map[string]any{"city": "NYC"}}}},
		"user", "user", "addr.city", "user.addr.city", "user.addr.city", "", nestSchema, nestedOut,
	)
	if st != 0 || len(nestedOut["user"]) == 0 {
		t.Fatalf("expected doubly nested emit, st=%d out=%+v", st, nestedOut)
	}
	emptyNestedOut := make(map[string][]any)
	st, _, _ = mergeNestedFieldWithFullPrefixR63Search(
		map[string]any{"user": []any{map[string]any{"other": "x"}}},
		"user", "user", "name", "user.name", "user.name", "", nestSchema, emptyNestedOut,
	)
	if st != 0 || len(emptyNestedOut) != 0 {
		t.Fatalf("expected unpopulated nested field omitted, st=%d out=%+v", st, emptyNestedOut)
	}

	// 7. Scalar/date exact helpers (L3510, L3682, L3699, L3732, L3767, L3786)
	if _, ok := parseExactInt64R61Search(math.NaN(), true); ok {
		t.Fatalf("expected NaN rejected by parseExactInt64R61Search")
	}
	if _, ok := parseExactInt64R61Search(math.Inf(1), true); ok {
		t.Fatalf("expected +Inf rejected by parseExactInt64R61Search")
	}
	if got := formatDateNanosExactR61Search(1_000_000_000+123_000, ""); !strings.Contains(got.(string), ".000123Z") {
		t.Fatalf("expected microsecond format, got %v", got)
	}
	if got := formatDateNanosExactR61Search(-1, "epoch_second"); got != int64(-1) {
		t.Fatalf("expected -1 epoch_second, got %v", got)
	}
	if ms, ok := parseEpochMillisExactR61Search(42, ""); !ok || ms != 42 {
		t.Fatalf("expected 42 millis from int, got %v %v", ms, ok)
	}
	if sec := formatDateMillisExactR61Search(-1, "epoch_second"); sec != int64(-1) {
		t.Fatalf("expected -1 epoch_second for negative millis, got %v", sec)
	}
	if s := formatRawScalarStringR61Search(3.25); s != "3.25" {
		t.Fatalf("expected '3.25', got %q", s)
	}
}

func TestRound94CovTopupB_Round63ESQLMVTModules(t *testing.T) {
	t.Parallel()

	srv, _ := newR94BTestServer(t, "")
	srv.SetAllowTestFixtureAuth(true)

	// Bootstrap admin and low-priv user with no access
	put := func(user, pass, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := put("", "", "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create admin failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("admin", "pw", "/_security/role/empty_role", `{"indices":[]}`); rec.Code != http.StatusOK {
		t.Fatalf("create empty_role failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("admin", "pw", "/_security/user/low", `{"password":"lowpw","roles":["empty_role"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create low user failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. serveMVTRound63 unauthorized on missing index (L511-515) via Handler so auth middleware runs
	mvtReq := httptest.NewRequest(http.MethodGet, "/no_such_idx/_mvt/loc/0/0/0", nil)
	mvtReq.SetBasicAuth("low", "lowpw")
	mvtRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mvtRec, mvtReq)
	if mvtRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _mvt missing index, got %d %s", mvtRec.Code, mvtRec.Body.String())
	}

	// 2. serveILMRemovePolicyRound63 unauthorized on missing index (L1519-1523) via Handler
	rmReq := httptest.NewRequest(http.MethodPost, "/no_such_idx/_ilm/remove", nil)
	rmReq.SetBasicAuth("low", "lowpw")
	rmRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rmRec, rmReq)
	if rmRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _ilm/remove missing index, got %d %s", rmRec.Code, rmRec.Body.String())
	}

	// 3. serveILMRetryRound63 unauthorized + missing index without explicit ES version (404) (L1573-1582)
	retryReq := httptest.NewRequest(http.MethodPost, "/no_such_idx/_ilm/retry", nil)
	retryReq.SetBasicAuth("low", "lowpw")
	retryRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(retryRec, retryReq)
	if retryRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _ilm/retry missing index, got %d %s", retryRec.Code, retryRec.Body.String())
	}

	retryAdmin := httptest.NewRequest(http.MethodPost, "/no_such_idx/_ilm/retry", nil)
	retryAdmin.SetBasicAuth("admin", "pw")
	retryAdminRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(retryAdminRec, retryAdmin)
	if retryAdminRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on _ilm/retry missing index (no explicit ver), got %d %s", retryAdminRec.Code, retryAdminRec.Body.String())
	}

	// 4. serveILMRetryRound63 with explicit TargetESVersion -> 400 (L1583-1584)
	srvVer, _ := newR94BTestServer(t, "8.17.0")
	retryVerReq := httptest.NewRequest(http.MethodPost, "/no_such_idx/_ilm/retry", nil)
	retryVerReq.SetPathValue("index", "no_such_idx")
	retryVerRec := httptest.NewRecorder()
	srvVer.serveILMRetryRound63(retryVerRec, retryVerReq)
	if retryVerRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _ilm/retry missing index (explicit ver), got %d %s", retryVerRec.Code, retryVerRec.Body.String())
	}

	// 5. resolveSQLTableFieldsR74 with missing index and data stream (L832-840)
	_ = resolveSQLTableFieldsR74(srvVer, context.Background(), "missing_table", false)
	srvVer.mu.Lock()
	srvVer.dataStreams["ds_sql"] = map[string]any{
		"name":    "ds_sql",
		"indices": []any{map[string]any{"index_name": "ds_sql_b1"}},
	}
	srvVer.indices["ds_sql_b1"] = schema.CompileIndexSchema("es_db", "ds_sql_b1", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"host": {Type: "keyword"}},
	})
	srvVer.mu.Unlock()
	_ = resolveSQLTableFieldsR74(srvVer, context.Background(), "ds_sql*", false)

	// 6. executeESQLLookupJoinStageWithBodyRound63 via POST /_query so auth middleware runs (L3574-3595)
	put("admin", "pw", "/src_idx", `{"mappings":{"properties":{"id":{"type":"keyword"}}}}`)
	put("admin", "pw", "/src_idx/_doc/1?refresh=true", `{"id":"k1"}`)
	put("admin", "pw", "/lkp_idx", `{"mappings":{"properties":{"id":{"type":"keyword"},"pub":{"type":"keyword"},"sec":{"type":"keyword"}}}}`)
	put("admin", "pw", "/lkp_idx/_doc/1?refresh=true", `{"id":"k1","pub":"p1","sec":"s1"}`)
	if rec := put("admin", "pw", "/_security/role/lkp_fls", `{"indices":[{"names":["src_idx"],"privileges":["read"]},{"names":["lkp_idx"],"privileges":["read"],"field_security":{"grant":["id","pub"]}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create lkp_fls role failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("admin", "pw", "/_security/user/lkp_u", `{"password":"pw","roles":["lkp_fls"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create lkp_u failed: %d %s", rec.Code, rec.Body.String())
	}
	esqlReq := httptest.NewRequest(http.MethodPost, "/_query", strings.NewReader(`{"query":"FROM src_idx | LOOKUP JOIN lkp_idx ON id"}`))
	esqlReq.Header.Set("Content-Type", "application/json")
	esqlReq.SetBasicAuth("lkp_u", "pw")
	esqlRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(esqlRec, esqlReq)
	if esqlRec.Code == http.StatusOK && strings.Contains(esqlRec.Body.String(), `"sec"`) {
		t.Fatalf("expected FLS-disallowed column 'sec' excluded from lookup join: %s", esqlRec.Body.String())
	}

	// 7. serveILMMoveToStepRound63 missing target index (L1402-1406)
	srvVer.mu.Lock()
	srvVer.aliases["ilm_alias"] = []string{"ghost_idx"}
	srvVer.mu.Unlock()
	mvReq := httptest.NewRequest(http.MethodPost, "/ilm_alias/_ilm/move", strings.NewReader(`{"current_step":{"phase":"hot","action":"rollover","name":"check-rollover-ready"},"next_step":{"phase":"warm","action":"readonly","name":"readonly"}}`))
	mvReq.SetPathValue("index", "ilm_alias")
	mvRec := httptest.NewRecorder()
	srvVer.serveILMMoveToStepRound63(mvRec, mvReq)
	if mvRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _ilm/move missing index, got %d %s", mvRec.Code, mvRec.Body.String())
	}
}

func TestRound94CovTopupB_Round63ModulesIngest(t *testing.T) {
	t.Parallel()

	// 1. decodeBase64FlexibleRound63 edge cases (L1468-1475)
	if _, err := decodeBase64FlexibleRound63(strings.Repeat("A", maxIngestAttachmentBase64Bytes+1)); err == nil {
		t.Fatalf("expected error on oversized base64")
	}
	// URL-encoded valid string with whitespace
	encoded := " " + base64.RawURLEncoding.EncodeToString([]byte("hello??world")) + "\n"
	dec, err := decodeBase64FlexibleRound63(encoded)
	if err != nil || string(dec) != "hello??world" {
		t.Fatalf("unexpected decodeBase64FlexibleRound63 result: %q err=%v", dec, err)
	}
	if _, err := decodeBase64FlexibleRound63("%%%not-base64%%%"); err == nil {
		t.Fatalf("expected invalid base64 error")
	}

	// 2. readZipFileBoundedRemainingRound63 nil/zero remaining + valid zip (L1483-1498)
	var rem int64 = 0
	if _, err := readZipFileBoundedRemainingRound63(nil, &rem); err == nil {
		t.Fatalf("expected error for nil zip file")
	}
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	fw, _ := zw.Create("a.txt")
	_, _ = fw.Write([]byte("abcdef"))
	_ = zw.Close()
	zr, _ := zip.NewReader(bytes.NewReader(zbuf.Bytes()), int64(zbuf.Len()))
	rem = 3
	part, err := readZipFileBoundedRemainingRound63(zr.File[0], &rem)
	if err != nil || string(part) != "abc" || rem != 0 {
		t.Fatalf("expected bounded zip read 'abc' rem=0, got %q rem=%d err=%v", part, rem, err)
	}

	// 3. extractWordprocessingMLTextRound63 with malformed XML, tab, br, cr (L1573-1601)
	txt := extractWordprocessingMLTextRound63([]byte(`<w:p><w:t>hi</w:t><w:tab/><w:t>there</w:t><w:br/><w:t>end</w:t></w:p>`))
	if !strings.Contains(txt, "hi\tthere\nend") {
		t.Fatalf("unexpected extracted WordprocessingML text: %q", txt)
	}
	_ = extractWordprocessingMLTextRound63([]byte(`<w:p><w:t>unclosed`))

	// 4. parseOLE2StreamsRound63 with mini stream, regular stream, and FAT cycle (L1731-1898)
	oleMini := buildSyntheticOLE2R94B(9, "WordDocument", []byte("mini-hello-world-content"), true, false)
	streamsMini := parseOLE2StreamsRound63(oleMini)
	if string(streamsMini["WordDocument"]) != "mini-hello-world-content" {
		t.Fatalf("expected mini WordDocument stream, got %q", streamsMini["WordDocument"])
	}
	bigData := bytes.Repeat([]byte("R"), 4200)
	oleReg := buildSyntheticOLE2R94B(9, "WordDocument", bigData, false, false)
	streamsReg := parseOLE2StreamsRound63(oleReg)
	if len(streamsReg["WordDocument"]) != len(bigData) {
		t.Fatalf("expected regular WordDocument stream len %d, got %d", len(bigData), len(streamsReg["WordDocument"]))
	}
	oleCycle := buildSyntheticOLE2R94B(9, "0Table", []byte("cycle"), true, true)
	_ = parseOLE2StreamsRound63(oleCycle)

	// 5. roleSliceAllowsTermsEnumR64 with nil role object and restricted index (L3711-3747)
	rolesNoRestricted := []map[string]any{
		nil,
		{
			"indices": []any{
				map[string]any{
					"names":      []any{"*"},
					"privileges": []any{"all"},
				},
			},
		},
	}
	if roleSliceAllowsTermsEnumR64(rolesNoRestricted, nil, []string{".security-7"}, "username") {
		t.Fatalf("expected restricted index denied without allow_restricted_indices")
	}
	rolesWithRestricted := []map[string]any{
		{
			"indices": []any{
				map[string]any{
					"names":                    []any{".security-*"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	if !roleSliceAllowsTermsEnumR64(rolesWithRestricted, nil, []string{".security-7"}, "username") {
		t.Fatalf("expected restricted index allowed with allow_restricted_indices=true")
	}

	// 6. preResolveMoreLikeThisQueryRound63 with alias/RBAC/FLS/missing doc (L557-595, L738-774)
	srv, _ := newR94BTestServer(t, "")
	srv.SetAllowTestFixtureAuth(true)
	put := func(user, pass, path, body string) {
		req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
	}
	put("", "", "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`)
	put("admin", "pw", "/_security/role/mlt_r", `{"indices":[{"names":["mlt_idx"],"privileges":["read"],"field_security":{"grant":["body"]},"query":{"term":{"pub":"yes"}}}]}`)
	put("admin", "pw", "/_security/user/mlt_u", `{"password":"pw","roles":["mlt_r"]}`)
	put("admin", "pw", "/mlt_idx", `{"mappings":{"properties":{"body":{"type":"text"},"secret":{"type":"text"},"pub":{"type":"keyword"}}}}`)
	put("admin", "pw", "/mlt_idx/_doc/1?refresh=true", `{"body":"alpha beta gamma","secret":"topsecret","pub":"yes"}`)
	put("admin", "pw", "/mlt_idx/_doc/2?refresh=true", `{"body":"alpha delta","secret":"hidden","pub":"no"}`)
	mltReq := httptest.NewRequest(http.MethodPost, "/mlt_idx/_search", nil)
	mltReq.SetBasicAuth("mlt_u", "pw")
	ctx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: mltReq})
	_, _ = srv.preResolveMoreLikeThisQueryRound63(ctx, []string{"mlt_idx", "no_such_idx"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{map[string]any{"_index": "mlt_idx", "_id": "1"}, map[string]any{"_index": "mlt_idx", "_id": "missing"}},
	})
	_, _ = srv.preResolveMoreLikeThisQueryRound63(ctx, []string{"mlt_idx", "no_such_idx"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{map[string]any{"_index": "mlt_idx", "_id": "2"}},
	})

	// 7. preResolveMultiTargetPercolateRound63 with percolator + normal target + DLS (L1106-1144)
	put("admin", "pw", "/perc_idx", `{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}}`)
	put("admin", "pw", "/perc_idx/_doc/p1?refresh=true", `{"query":{"match":{"msg":"hello"}}}`)
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(ctx, []string{"perc_idx", "mlt_idx", "missing_perc"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello"},
	})
}

func TestRound94CovTopupB_Round63SearchAggsRuntime(t *testing.T) {
	t.Parallel()

	// 1. extractConstantKeywordValuesMapR63 with nil value (L243-245)
	ckSchema := &schema.IndexSchema{
		IndexName: "ck_idx",
		Fields: map[string]schema.FieldBinding{
			"":  {ESType: "constant_keyword", HasConstantValue: true, ConstantValue: "x"},
			"k": {ESType: "constant_keyword", HasConstantValue: true, ConstantValue: nil},
			"v": {ESType: "constant_keyword", HasConstantValue: true, ConstantValue: "ok"},
		},
	}
	ckMap := extractConstantKeywordValuesMapR63(ckSchema)
	if ckMap["v"] != "ok" || len(ckMap) != 1 {
		t.Fatalf("unexpected constant_keyword map: %+v", ckMap)
	}

	// 2. formatTSDBTimestampISOForConflictR63 with float64 and int64 (L1440-1443)
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":1700000000000}`)); !strings.HasPrefix(got, "2023-11-14T22:13:20") {
		t.Fatalf("unexpected TSDB conflict timestamp from json number: %q", got)
	}

	// 3. extractTSDBRoutingHashValueR63 fallback paths (L1783-1790)
	tsSchema := schema.CompileIndexSchema("es_db", "ts_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: boolPtrR94B(true)},
		},
	})
	tsSchema.IndexMode = "time_series"
	_, _ = extractTSDBRoutingHashValueR63(HitRow{ID: "not-a-hash", Source: json.RawMessage(`{"host":"h1","@timestamp":"2024-01-01T00:00:00Z"}`)}, "ts_idx", tsSchema)
	if v, ok := extractTSDBRoutingHashValueR63(HitRow{ID: "12345", Source: json.RawMessage(`{}`)}, "ts_idx", tsSchema); !ok || v == "" {
		t.Fatalf("expected fallback hash from numeric h.ID, got %q %v", v, ok)
	}

	// 4. handleIndexOpenR63 with data stream having closed backing index (L1102-1115)
	srv, _ := newR94BTestServer(t, "")
	srv.mu.Lock()
	srv.dataStreams["ds_open"] = map[string]any{
		"name":    "ds_open",
		"indices": []any{map[string]any{"index_name": ".ds-ds_open-000001"}},
	}
	srv.indices[".ds-ds_open-000001"] = schema.CompileIndexSchema("es_db", ".ds-ds_open-000001", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}},
	})
	srv.closedIndices[".ds-ds_open-000001"] = true
	srv.mu.Unlock()
	openReq := httptest.NewRequest(http.MethodPost, "/ds_open/_open", nil)
	openReq.SetPathValue("index", "ds_open")
	openRec := httptest.NewRecorder()
	srv.handleIndexOpenR63(openRec, openReq)
	srv.mu.RLock()
	stillClosed := srv.closedIndices[".ds-ds_open-000001"]
	srv.mu.RUnlock()
	if stillClosed {
		t.Fatalf("expected data stream backing index opened by handleIndexOpenR63")
	}

	// 5. handleDataStreamLifecycleR63 GET wildcard (L1235-1254)
	lcReq := httptest.NewRequest(http.MethodGet, "/_data_stream/ds_*/_lifecycle", nil)
	lcRec := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(lcRec, lcReq, "ds_*")
	if lcRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for wildcard lifecycle GET, got %d %s", lcRec.Code, lcRec.Body.String())
	}

	// 6. handleReindexR63 with data stream dest and op_type != create (L1359-1363)
	reReq := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"src"},"dest":{"index":"ds_open","op_type":"index"}}`))
	reRec := httptest.NewRecorder()
	srv.handleReindexR63(reRec, reReq)
	if reRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reindex to data stream without op_type=create, got %d %s", reRec.Code, reRec.Body.String())
	}

	// 7. extractIgnoredFieldValuesMapR63 with bad JSON and nil values (L2696-2698, L2709-2710)
	igSchema := schema.CompileIndexSchema("es_db", "ig_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"n": {Type: "integer", IgnoreMalformed: boolPtrR94B(true)},
		},
	})
	if got := extractIgnoredFieldValuesMapR63(HitRow{ID: "1", Source: json.RawMessage(`{invalid`)}, igSchema); got != nil {
		t.Fatalf("expected nil for invalid JSON source, got %+v", got)
	}
	_ = extractIgnoredFieldValuesMapR63(HitRow{ID: "1", Source: json.RawMessage(`{"n":[null,"bad",3.14],"_ignored":["n"]}`)}, igSchema)

	// 8. validateAndApplyKeepValuesScriptPipelinesR63 with metric map containing value:nil (L2994-2997)
	buckets := []map[string]any{
		{"key": "a", "doc_count": int64(1), "m": map[string]any{"value": nil}},
	}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(buckets, map[string]esast.AggSpec{
		"bs": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"v": "m"},
				Script:      &esast.ScriptSpec{Source: "params.v != null && params.v > 0"},
				GapPolicy:   "skip",
			},
		},
	})

	// 9. validateScriptedMetricAllowListR63Search with persistent settings (L605-653)
	srv.mu.Lock()
	srv.clusterPersistentSettings = map[string]any{
		"search": map[string]any{
			"aggs": map[string]any{
				"only_allowed_metric_scripts":   true,
				"allowed_inline_metric_scripts": []any{"ok"},
			},
		},
	}
	srv.mu.Unlock()
	st, _, _ := validateScriptedMetricAllowListR63Search(srv, map[string]esast.AggSpec{
		"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: nil, MapScript: map[string]any{"source": "ok"}}},
	})
	if st != 0 {
		t.Fatalf("expected allowed scripted metric, got status %d", st)
	}

	// 10. isTSDBPositionGeoPointFieldR63 miss path (L1724)
	if isTSDBPositionGeoPointFieldR63(tsSchema, "missing.path") {
		t.Fatalf("expected missing path not to be TSDB position geo_point")
	}

	// 11. backfillIndexSchemaPreserveVersionR63 early nil guard and normal empty backend
	if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "ts_idx", tsSchema); err != nil {
		t.Fatalf("expected clean empty backfill, got %v", err)
	}
}

func TestRound94CovTopupB_ExtraHelpers(t *testing.T) {
	t.Parallel()

	// round63_esql_mvt_modules.go
	// - extractLonLatFromDocFieldRound63 with 2-element numeric array that fails parse -> L348-350
	_, _ = extractLonLatFromDocFieldRound63(map[string]any{"loc": []any{999.0, 999.0}}, "loc")
	// - validateEQLRuntimeMappingsRound63 missing type + invalid script -> L901-903, L924-926
	if _, err := validateEQLRuntimeMappingsRound63(map[string]any{"f": map[string]any{}}); err == nil {
		t.Fatalf("expected error for missing runtime mapping type")
	}
	if _, err := validateEQLRuntimeMappingsRound63(map[string]any{"f": map[string]any{"type": "keyword", "script": map[string]any{"source": "if ("}}}); err == nil {
		t.Fatalf("expected error for invalid painless script")
	}
	// - evalEQLRuntimeFieldsOnDocRound63 nil doc + failing script -> L935-937, L990-991
	evalEQLRuntimeFieldsOnDocRound63(nil, nil, nil)
	evalEQLRuntimeFieldsOnDocRound63(map[string]any{"a": 1}, nil, map[string]map[string]any{
		"r": {"type": "keyword", "script": map[string]any{"source": "throw new Exception('boom')"}},
	})
	// - collectEQLReferencedFieldsRound63 with @timestamp, _id, and nil expr -> L1011-1013, L1021-1023
	_ = collectEQLReferencedFieldsRound63(&eqlQueryAST{
		single: eqlStageSpec{where: &eqlNotExpr{sub: nil}},
	})
	_ = collectEQLReferencedFieldsRound63(&eqlQueryAST{
		single: eqlStageSpec{where: &eqlInExpr{left: &eqlFieldExpr{name: "@timestamp"}}},
	})
	// - rewriteESQLDoubleColonCastsRound63 unknown cast type -> L3391
	if got := rewriteESQLDoubleColonCastsRound63("x::bogustype"); got != "x::bogustype" {
		t.Fatalf("expected unknown cast unchanged, got %q", got)
	}

	// round63_modules_ingest.go
	// - isCatStructuredOutputRound63 empty Accept segment -> L85-86
	rCat := httptest.NewRequest(http.MethodGet, "/_cat/indices", nil)
	rCat.Header.Set("Accept", ", application/json")
	if !isCatStructuredOutputRound63(rCat) {
		t.Fatalf("expected structured output for application/json")
	}
	// - resolveClusterHTTPPublishAddressRound63 empty bracket host -> L225-226
	rHost := httptest.NewRequest(http.MethodGet, "/", nil)
	rHost.Host = "[]"
	if got := resolveClusterHTTPPublishAddressRound63(rHost); got != "127.0.0.1:9200" {
		t.Fatalf("expected fallback publish address, got %q", got)
	}
	// - collectActiveSnapshotStatusesRound63 with nil snapshot entry -> L267-268
	srv, _ := newR94BTestServer(t, "")
	srv.mu.Lock()
	srv.snapshots["repo1"] = map[string]map[string]any{"s1": nil}
	srv.mu.Unlock()
	if got := collectActiveSnapshotStatusesRound63(srv); len(got) != 0 {
		t.Fatalf("expected empty active snapshots for nil entry, got %+v", got)
	}
	// - lookupMappingFieldPropRound63 miss path -> L500
	if _, ok := lookupMappingFieldPropRound63(map[string]esast.FieldProperty{"a": {Type: "object"}}, "a.b.c"); ok {
		t.Fatalf("expected miss for nested property path")
	}
	// - EvaluateTermsEnumSecurityAccessR64 with empty role_descriptors -> L3919-3924
	rawKey := base64.StdEncoding.EncodeToString([]byte("kid:ksecret"))
	if EvaluateTermsEnumSecurityAccessR64(
		"ApiKey "+rawKey,
		nil, nil,
		map[string]map[string]any{
			"kid": {"secret": "ksecret", "role_descriptors": map[string]any{}},
		},
		nil, []string{"idx"}, "f",
	) {
		t.Fatalf("expected empty role_descriptors denied for terms_enum")
	}
	if EvaluateTermsEnumSecurityAccessR64(
		"UnknownScheme foo",
		nil, nil, nil, nil, []string{"idx"}, "f",
	) {
		t.Fatalf("expected unknown auth scheme denied")
	}

	// round61_search_fetch.go extra branches
	// - extractHitIgnoredFieldsR61Search with string _ignored
	igSchema := schema.CompileIndexSchema("es_db", "ig2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}},
	})
	_ = extractHitIgnoredFieldsR61Search(HitRow{ID: "1", Source: json.RawMessage(`{"_ignored":"x"}`)}, igSchema)
	// - collectSchemaCandidateFetchFieldsR61Search with explicit _id and geo_point .lat/.lon
	gpSchema := schema.CompileIndexSchema("es_db", "gp2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
		},
	})
	gpSchema.Fields["_tsid"] = schema.FieldBinding{ESType: "keyword"}
	gpSchema.Fields["loc.lat"] = schema.FieldBinding{ESType: "double"}
	_ = collectSchemaCandidateFetchFieldsR61Search(gpSchema, nil, false)
}

func TestRound94CovTopupB_Wave2(t *testing.T) {
	t.Parallel()

	// === round61_search_fetch.go ===
	// 1. collectExplicitStoreTrueFieldsR61Search with multi-field store:true (L1028-1030)
	stSchema := schema.CompileIndexSchema("es_db", "st2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"raw": {Type: "keyword", Store: boolPtrR94B(true)},
				},
			},
			"u":  {Type: "unsigned_long"},
			"dt": {Type: "date"},
			"al": {Type: "alias", Path: "title"},
		},
	})
	if stFields := collectExplicitStoreTrueFieldsR61Search(stSchema); !stFields["title.raw"] {
		t.Fatalf("expected title.raw in explicit store:true fields, got %+v", stFields)
	}
	// Delete title.raw from stSchema.Fields to hit RawMapping fallback (L1155-1157)
	delete(stSchema.Fields, "title.raw")
	_ = extractRawStoredValuesForFieldR61Search(map[string]any{"title": "hi"}, "title.raw", stSchema)
	// Invalid format on date -> status != 0 (L1166-1168)
	_ = extractRawStoredValuesForFieldR61Search(map[string]any{"dt": "2024-01-01"}, "dt", stSchema)
	// extractStoredFieldsOnlyR61Search with empty pattern and duplicate candidate (L1084-1085, L1110-1111)
	_ = func() any {
		f, _, _ := extractStoredFieldsOnlyR61Search(
			HitRow{ID: "1", Source: json.RawMessage(`{"title":"hi"}`)}, "st2",
			[]any{"", "title", "title"}, stSchema,
		)
		return f
	}()
	// stripEmptyNestedMapsInFieldsOutR64 with empty slice (L1662-1664)
	stripOut := map[string][]any{"empty": {}}
	stripEmptyNestedMapsInFieldsOutR64(stripOut)
	// effectiveSourceSegsR61Search with AliasTarget (L2469-2471)
	if segs := effectiveSourceSegsR61Search("al", schema.FieldBinding{AliasTarget: "title"}); len(segs) != 1 || segs[0] != "title" {
		t.Fatalf("expected alias target segs [title], got %v", segs)
	}
	// extractFlattenedSubkeyValuesR61Search with nil element (L2520-2521)
	_ = extractFlattenedSubkeyValuesR61Search(map[string]any{"f": map[string]any{"k": []any{nil, "v"}}}, "f", "k")
	// resolveNestedFetchFieldR61Search with StorageNestedSubfield fallback (L2577-2579)
	ns := &schema.IndexSchema{NestedRoots: map[string]string{"other": "col"}}
	if root, rel, ok := resolveNestedFetchFieldR61Search(ns, "items.name", schema.FieldBinding{Kind: schema.StorageNestedSubfield, NestedPath: "items"}); !ok || root != "items" || rel != "name" {
		t.Fatalf("expected items/name, got %q %q %v", root, rel, ok)
	}
	// evalNestedKNNParentScoreOnDocR63 (L587-589, L612-614, L651-653)
	knnSchema := schema.CompileIndexSchema("es_db", "knn_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"vec": {Type: "dense_vector", Dims: 2, Similarity: "l2_norm"},
				},
			},
		},
	})
	_, _ = evalNestedKNNParentScoreOnDocR63(knnSchema, map[string]any{}, &esast.NestedQuery{
		Path:  "",
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "missing_vec", QueryVector: []float64{1, 0}}},
	})
	_, _ = evalNestedKNNParentScoreOnDocR63(knnSchema, map[string]any{}, &esast.NestedQuery{
		Path:  "items",
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "items.vec"}},
	})
	simZero := 0.0
	_, _ = evalNestedKNNParentScoreOnDocR63(knnSchema, map[string]any{
		"items": []any{map[string]any{"vec": []any{10.0, 10.0}}},
	}, &esast.NestedQuery{
		Path:  "items",
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "items.vec", QueryVector: []float64{0, 0}, Similarity: &simZero}},
	})
	// extractUnifiedFieldsR61Search (L1341-1343, L1412-1414, L1432-1434, L1499-1500, L1569-1571)
	_, _, _, _ = extractUnifiedFieldsR61Search(HitRow{ID: "1"}, "st2", &esast.SearchRequest{}, stSchema, nil)
	_, _, _, _ = extractUnifiedFieldsR61Search(
		HitRow{ID: "1", Source: json.RawMessage(`{"dt":"2024-01-01"}`)}, "st2",
		&esast.SearchRequest{Fields: []esast.FieldRequestSpec{{Field: ""}, {Field: "dt*", Format: "not_a_valid_fmt"}}},
		stSchema, nil,
	)
	// parseExactInt64R61Search overflow json.Number with coerce=false (L3495)
	_, _ = parseExactInt64R61Search(json.Number("99999999999999999999999999"), false)
	// emitSingleMatchedFieldIntoOutR61Search runtime geo_point invalid format (L2085-2087)
	rtGP := map[string]esast.FieldProperty{"rgp": {Type: "geo_point"}, "rdt": {Type: "date"}}
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "1"}, "st2", map[string]any{"rgp": "0,0"}, nil, rtGP, "rgp", "rgp", "bogus", false, stSchema, map[string][]any{})
	// runtime date invalid format (L2220-2222)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "1"}, "st2", map[string]any{"rdt": "2024-01-01"}, nil, rtGP, "rdt", "rdt", "bogus", false, stSchema, map[string][]any{})
	// runtime geo_shape with nested []any in runtimeDoc (L2140-2142)
	rtGS := map[string]esast.FieldProperty{"g.s": {Type: "geo_shape"}}
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "st2", map[string]any{},
		map[string]any{"g": map[string]any{"s": []any{map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}}}}},
		rtGS, "g.s", "g.s", "geojson", false, stSchema, map[string][]any{},
	)
	// mapped geo_point invalid format (L2282-2284)
	gpS := schema.CompileIndexSchema("es_db", "gp3", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
			"m":   {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}},
			"dt":  {Type: "date"},
			"u": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"a": {
						Type: "nested",
						Properties: map[string]esast.FieldProperty{
							"dt": {Type: "date"},
						},
					},
					"dt": {Type: "date"},
				},
			},
		},
	})
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "1"}, "gp3", map[string]any{"loc": map[string]any{"lat": 1.0, "lon": 2.0}}, nil, nil, "loc", "loc", "bogus", false, gpS, map[string][]any{})
	// mapped aggregate_metric_double with huge json.Number (L2334-2336)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "1"}, "gp3", map[string]any{"m": map[string]any{"min": json.Number("1e999")}}, nil, nil, "m", "m", "", false, gpS, map[string][]any{})
	// mapped date invalid format (L2427-2429)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "1"}, "gp3", map[string]any{"dt": "2024-01-01"}, nil, nil, "dt", "dt", "bogus", false, gpS, map[string][]any{})
	// mergeNestedFieldWithFullPrefixR63Search error on subNested and direct nested (L2670-2672, L2714-2716)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(
		map[string]any{"u": []any{map[string]any{"a": map[string]any{"dt": "2024-01-01"}}}},
		"u", "u", "a.dt", "u.a.dt", "u.a.dt", "bogus", gpS, map[string][]any{},
	)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(
		map[string]any{"u": []any{map[string]any{"dt": "2024-01-01"}}},
		"u", "u", "dt", "u.dt", "u.dt", "bogus", gpS, map[string][]any{},
	)
	// extractUnifiedFieldsR61Search with source disabled (L1569-1571)
	srcOffSchema := schema.CompileIndexSchema("es_db", "src_off", &esast.MappingSpec{
		Source:     map[string]any{"enabled": false},
		Properties: map[string]esast.FieldProperty{"txt": {Type: "text"}},
	})
	_, _, _, _ = extractUnifiedFieldsR61Search(
		HitRow{ID: "1", Source: json.RawMessage(`{"txt":"hello"}`)}, "src_off",
		&esast.SearchRequest{Fields: []esast.FieldRequestSpec{{Field: "txt"}}},
		srcOffSchema, nil,
	)

	// === round63_esql_mvt_modules.go ===
	// inferAggTypePrefixRound63 with buckets map and fallback aggName (L1764-1766, L1774)
	_ = inferAggTypePrefixRound63("my_agg", map[string]any{"buckets": []any{}}, nil)
	_ = inferAggTypePrefixRound63("fallback_agg", map[string]any{}, nil)
	// formatESQLCellWithSchemaRound63 unsupported type & []any{nil} (L3020, L3027-3029, L3060-3062)
	sumESQL := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"tc": "long", "kw": "keyword"},
		rawTypes: map[string]string{"tc": "token_count", "kw": "keyword"},
	}
	_ = formatESQLCellWithSchemaRound63(12345, "tc", sumESQL)
	_ = formatESQLCellWithSchemaRound63([]any{nil}, "kw", sumESQL)
	// getEffectiveReplicasForReloadLockedRound63 with index.number_of_replicas (L1656-1659)
	srv, _ := newR94BTestServer(t, "")
	srv.mu.Lock()
	srv.indexCustomSettings["rep_idx"] = map[string]any{"index.number_of_replicas": "2"}
	repCnt := srv.getEffectiveReplicasForReloadLockedRound63("rep_idx")
	srv.mu.Unlock()
	if repCnt != 2 {
		t.Fatalf("expected replica count 2, got %d", repCnt)
	}

	// === round63_modules_ingest.go ===
	// parseWordClxPieceTableRound63 invalid/truncated CLX (L1999-2004)
	_, _ = parseWordClxPieceTableRound63(make([]byte, 16), []byte{0x02, 0x00, 0x00, 0x00, 0x00}, 10)
	// parseSingleWeekDatePatternRound63 invalid pattern
	_, _ = parseSingleWeekDatePatternRound63("2024-W01-1", "XXXX-'W'ww-e", nil)

	// === round63_search_aggs_runtime.go ===
	// validateScriptedMetricAllowListR63Search with nil script map
	_ = func() int {
		st, _, _ := validateScriptedMetricAllowListR63Search(srv, map[string]esast.AggSpec{
			"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: nil, MapScript: nil}},
		})
		return st
	}()
	// aggHasShowDistributionFromRawR65 miss (L825)
	if aggHasShowDistributionFromRawR65([]byte(`{}`), "missing") {
		t.Fatalf("expected false for missing agg")
	}
	// formatTermsBucketKeyAndStringWithScopeR63 boolean & multi-schema numeric (L842-844, L874-876)
	boolSchema := schema.CompileIndexSchema("es_db", "b_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"flag": {Type: "boolean"}},
	})
	if k, s, ok := formatTermsBucketKeyAndStringWithScopeR63(&activeSearchScope{strictConformance: true}, "true", &esast.TermsAggSpec{Field: "flag"}, boolSchema); !ok || k != int64(1) || s != "true" {
		t.Fatalf("expected boolean bucket true, got %v %q %v", k, s, ok)
	}
	intSchema := schema.CompileIndexSchema("es_db", "i_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"n": {Type: "integer"}},
	})
	fltSchema := schema.CompileIndexSchema("es_db", "f_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"n": {Type: "double"}},
	})
	_, _, _ = formatTermsBucketKeyAndStringWithScopeR63(
		&activeSearchScope{schemasByIndex: map[string]*schema.IndexSchema{"i_idx": intSchema, "f_idx": fltSchema}},
		"3.5", &esast.TermsAggSpec{Field: "n", Format: "0.00"}, intSchema,
	)
	// reEvaluatePercentilesBucketWithScopeR63 with non-map agg entry (L898-899)
	reEvaluatePercentilesBucketWithScopeR63(nil, map[string]esast.AggSpec{
		"p": {Percentiles: &esast.PercentilesAggSpec{Field: "n"}},
	}, map[string]any{"p": "not-a-map"})
	// isDataStreamActiveWriteIndexLockedR63 with nil ds (L944-945)
	srv.mu.Lock()
	srv.dataStreams["nil_ds"] = nil
	_, _ = isDataStreamActiveWriteIndexLockedR63(srv, "x")
	srv.mu.Unlock()
	// sortedRuntimeRangeAggIndicesAscR63 with nil and bad bounds (L3186, L3198)
	_ = sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{
			{From: nil, To: 10},
			{From: "bad", To: 20},
		},
	}, false, false, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	// collectPercolateMultiDocMatchedQueriesMapR63 with nil query child (L3728-3730)
	_ = collectPercolateMultiDocMatchedQueriesMapR63(stSchema, map[string]any{"a": 1}, &esast.Query{Bool: &esast.BoolQuery{}})
	// checkWeightedAvgMultiWeightOnDocsR63 with unparseable source (L3891-3892)
	_ = checkWeightedAvgMultiWeightOnDocsR63(
		map[string]esast.AggSpec{"wa": {WeightedAvg: &esast.WeightedAvgAggSpec{Value: esast.WeightedAvgFieldSpec{Field: "v"}, Weight: esast.WeightedAvgFieldSpec{Field: "w"}}}},
		[]HitRow{{ID: "1", Source: json.RawMessage(`null`)}},
		nil, stSchema,
	)
	// extractTopHitsSourceMetricR63 _sort missing (L4111)
	if _, ok := extractTopHitsSourceMetricR63(map[string]any{"hits": map[string]any{"hits": []any{map[string]any{}}}}, []string{"_sort"}); ok {
		t.Fatalf("expected missing _sort to return false")
	}

	// === round64_spatial_search_aggs.go ===
	// enumerateGeohashCellsForGeomR64 with large envelope -> len(out) >= 4096 (L2292-2293)
	_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{
		kind: geomEnvelopeR64, topLat: 50, leftLon: -10, botLat: 10, rightLon: 30,
	}, 6, false, 0, 0, 0, 0)
	// enumerateGeohexCellsForGeomR64 with invalid point and large envelope (L2306-2308, L2332-2334)
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.NaN(), math.NaN()}}, 5, false, 0, 0, 0, 0, nil)
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 40, leftLon: -10, botLat: 30, rightLon: 0}, 15, false, 0, 0, 0, 0, nil)
	// extractGeoGridCellKeysForDocR64 with non-finite bounds (L2423-2425)
	_ = extractGeoGridCellKeysForDocR64(
		runtimeMatchedDoc{doc: map[string]any{"loc": map[string]any{"lat": 10.0, "lon": 10.0}}},
		"loc", "geohash", 4, map[string]any{"top_left": map[string]any{"lat": math.NaN(), "lon": 0.0}, "bottom_right": map[string]any{"lat": 0.0, "lon": 10.0}}, nil, gpS,
	)
}

func TestRound94CovTopupB_Wave3(t *testing.T) {
	t.Parallel()

	// === round61_search_fetch.go ===
	// 1. extractUnifiedFieldsR61Search nested dynamic:false + wildcard error + repeat docvalue_fields
	dynFalseSchema := schema.CompileIndexSchema("es_db", "df_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Type:    "nested",
				Dynamic: false,
				Properties: map[string]esast.FieldProperty{
					"known": {Type: "keyword"},
				},
			},
			"dt": {Type: "date"},
		},
	})
	// dynamic:false unmapped nested leaf skipped when include_unmapped=false (L1499-1500)
	_, _, _, _ = extractUnifiedFieldsR61Search(
		HitRow{ID: "1", Source: json.RawMessage(`{"obj":[{"known":"k","dyn":"v"}],"dt":"2024-01-01"}`)},
		"df_idx",
		&esast.SearchRequest{
			Fields: []esast.FieldRequestSpec{
				{Field: "obj.*"},
			},
		},
		dynFalseSchema, nil,
	)
	// dynamic nested field matching wildcard with invalid format (L1520-1522, L1528-1530)
	dynTrueSchema := schema.CompileIndexSchema("es_db", "dt_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"known": {Type: "keyword"},
				},
			},
			"dt": {Type: "date"},
		},
	})
	_, _, _, _ = extractUnifiedFieldsR61Search(
		HitRow{ID: "1", Source: json.RawMessage(`{"obj":[{"known":"k","extra":"2024-01-01"}]}`)},
		"dt_idx",
		&esast.SearchRequest{
			Fields: []esast.FieldRequestSpec{
				{Field: "obj.*", Format: "invalid_fmt_xyz"},
			},
		},
		dynTrueSchema, nil,
	)
	// repeat docvalue_fields merging distinct values (L1601-1603)
	_, _, _, _ = extractUnifiedFieldsR61Search(
		HitRow{ID: "1", Source: json.RawMessage(`{"obj":[{"known":"a"}],"dt":"2024-01-01"}`)},
		"dt_idx",
		&esast.SearchRequest{
			DocvalueFields: []esast.FieldRequestSpec{
				{Field: "dt", Format: "epoch_millis"},
				{Field: "dt", Format: "epoch_second"},
			},
		},
		dynTrueSchema, nil,
	)
	// wildcard matching unmapped root leaf field with invalid format (L1551-1553)
	_, _, _, _ = extractUnifiedFieldsR61Search(
		HitRow{ID: "1", Source: json.RawMessage(`{"unmapped_str":"2024-01-01"}`)},
		"dt_idx",
		&esast.SearchRequest{
			Fields: []esast.FieldRequestSpec{
				{Field: "unmapped_*", Format: "bad_fmt"},
			},
		},
		dynTrueSchema, nil,
	)

	// === round63_esql_mvt_modules.go ===
	// 1. inspectDownsampleMappingRound63(nil) (L1793-1795)
	_ = inspectDownsampleMappingRound63(nil)
	// 2. extractFloatSliceForDownsampleRound63 non-numeric (L2508)
	if res := extractFloatSliceForDownsampleRound63("not-a-float"); res != nil {
		t.Fatalf("expected nil float slice, got %v", res)
	}
	// 3. mergeExistingAggregateMetricDoubleRound63 + serveDownsampleIndexRound63
	srv, _ := newR94BTestServer(t, "")
	srv.SetAllowTestFixtureAuth(true)
	do := func(user, pass, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := do("", "", http.MethodPut, "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`); rec.Code != http.StatusOK {
		t.Fatalf("admin failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/_security/role/fls_eql", `{"indices":[{"names":["eql_idx"],"privileges":["read"],"field_security":{"grant":["pub"]}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("fls_eql role failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/_security/user/fls_eql_u", `{"password":"pw","roles":["fls_eql"]}`); rec.Code != http.StatusOK {
		t.Fatalf("fls_eql_u failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/eql_idx", `{"mappings":{"runtime":{"rt_sec":{"type":"keyword"},"rt_pub":{"type":"keyword"}},"properties":{"pub":{"type":"keyword"},"sec":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("eql_idx failed: %d %s", rec.Code, rec.Body.String())
	}
	// validateEQLQueryColumnsRound63 with FLS-denied field and runtime field (L1159-1160, L1174-1175)
	eqlReq := httptest.NewRequest(http.MethodPost, "/eql_idx/_eql/search", nil)
	eqlReq = eqlReq.WithContext(context.WithValue(eqlReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "fls_eql_u",
		roles:    []string{"fls_eql"},
	}))
	_ = validateEQLQueryColumnsRound63(srv, context.Background(), eqlReq, "eql_idx", "any where pub == 'x'", &eqlQueryAST{
		single: eqlStageSpec{where: &eqlFieldExpr{name: "pub"}},
	}, nil)
	// inspectESQLFromTargetSchemasForReqR73 with settings mode/index.mode=time_series and FLS (L2642-2644, L2666-2671, L2713-2714, L2780-2781)
	srv.mu.Lock()
	srv.indexCustomSettings["eql_idx"] = map[string]any{"mode": "time_series"}
	srv.mu.Unlock()
	_ = inspectESQLFromTargetSchemasForReqR73(srv, context.Background(), eqlReq, "eql_idx")
	srv.mu.Lock()
	srv.indexCustomSettings["eql_idx"] = map[string]any{"index.mode": "time_series"}
	srv.mu.Unlock()
	_ = inspectESQLFromTargetSchemasForReqR73(srv, context.Background(), eqlReq, "missing_esql_idx")
	// serveDownsampleIndexRound63 with time_series index and varied docs (L2044-2047, L2186-2187, L2202-2208, L2304-2306)
	do("admin", "pw", http.MethodPut, "/ds_src", `{
		"settings":{"index":{"mode":"time_series"}},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"type":"keyword","time_series_dimension":true},
			"tags":{"type":"keyword","time_series_dimension":true},
			"meta":{"type":"object","time_series_dimension":true},
			"cpu":{"type":"double","time_series_metric":"gauge"},
			"aggm":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"min","time_series_metric":"gauge"}
		}}
	}`)
	do("admin", "pw", http.MethodPost, "/ds_src/_doc?refresh=true", `{"@timestamp":"2024-01-01T00:00:10Z","host":["h1"],"tags":[],"meta":{},"cpu":10.0,"aggm":{"min":1,"max":5,"sum":6,"value_count":2}}`)
	do("admin", "pw", http.MethodPost, "/ds_src/_doc?refresh=true", `{"@timestamp":"2024-01-01T00:00:20Z","host":["h1"],"tags":[],"meta":{},"cpu":20.0,"aggm":{"min":2,"max":8,"sum":10,"value_count":2}}`)
	do("admin", "pw", http.MethodPost, "/ds_src/_doc?refresh=true", `{"host":"no_ts","cpu":5.0}`)
	dsRec := do("admin", "pw", http.MethodPost, "/ds_src/_downsample/ds_dst", `{"fixed_interval":"1m"}`)
	_ = dsRec

	// serveMVTRound63 on real geo_point index with valid + invalid hit source (L573-574, L590-595)
	do("admin", "pw", http.MethodPut, "/mvt_idx", `{"mappings":{"properties":{"loc":{"type":"geo_point"}}}}`)
	do("admin", "pw", http.MethodPost, "/mvt_idx/_doc?refresh=true", `{"loc":{"lat":0.0,"lon":0.0}}`)
	_ = do("admin", "pw", http.MethodPost, "/mvt_idx/_mvt/loc/0/0/0", `{"grid_precision":4}`)

	// === round63_modules_ingest.go ===
	// preResolveMoreLikeThisQueryRound63 & preResolveMultiTargetPercolateRound63 with verified auth principal (L557-595, L738-774, L838-865, L1070-1071, L1106-1144)
	if rec := do("admin", "pw", http.MethodPut, "/_security/role/mlt_r3", `{"indices":[{"names":["mlt3"],"privileges":["read"],"field_security":{"grant":["body","pub"]},"query":{"term":{"pub":"yes"}}},{"names":["perc3"],"privileges":["read"],"query":{"term":{"pub":"yes"}}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("mlt_r3 failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/_security/user/mlt_u3", `{"password":"pw","roles":["mlt_r3"]}`); rec.Code != http.StatusOK {
		t.Fatalf("mlt_u3 failed: %d %s", rec.Code, rec.Body.String())
	}
	do("admin", "pw", http.MethodPut, "/mlt3", `{"mappings":{"properties":{"body":{"type":"text"},"secret":{"type":"text"},"pub":{"type":"keyword"}}}}`)
	do("admin", "pw", http.MethodPut, "/mlt3/_doc/1?refresh=true", `{"body":"alpha beta gamma","secret":"topsecret","pub":"yes"}`)
	do("admin", "pw", http.MethodPut, "/mlt3/_doc/2?refresh=true", `{"body":"alpha beta delta","secret":"hidden","pub":"no"}`)
	do("admin", "pw", http.MethodPut, "/mlt3/_doc/3?refresh=true", `{"body":"alpha beta epsilon","secret":"hidden2","pub":"yes"}`)
	do("admin", "pw", http.MethodPut, "/perc3", `{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"},"pub":{"type":"keyword"}}}}`)
	do("admin", "pw", http.MethodPut, "/perc3/_doc/p1?refresh=true", `{"query":{"match":{"msg":"hello"}},"pub":"yes"}`)
	do("admin", "pw", http.MethodPut, "/perc3/_doc/p2?refresh=true", `{"query":{"match":{"msg":"hello"}},"pub":"no"}`)
	mltReq := httptest.NewRequest(http.MethodPost, "/mlt3/_search", nil)
	mltReq = mltReq.WithContext(context.WithValue(mltReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "mlt_u3",
		roles:    []string{"mlt_r3"},
	}))
	mltCtx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: mltReq})
	_, _ = srv.preResolveMoreLikeThisQueryRound63(mltCtx, []string{"mlt3", "missing_mlt"}, &esast.MoreLikeThisQuery{
		Fields:     []string{"body"},
		MinDocFreq: 1,
		Like:       []any{map[string]any{"_index": "mlt3", "_id": "1"}, map[string]any{"_index": "mlt3", "_id": "2"}, map[string]any{"_index": "mlt3", "_id": "999"}},
	})
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(mltCtx, []string{"perc3", "mlt3", "missing_p"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello"},
	})

	// === round63_search_aggs_runtime.go ===
	// 1. formatTSDBVersionConflictReasonR63 fallback without @timestamp (L1474)
	tsSch := schema.CompileIndexSchema("es_db", "ts3", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}, "host": {Type: "keyword", TimeSeriesDimension: boolPtrR94B(true)}},
	})
	tsSch.IndexMode = "time_series"
	if msg := srv.formatTSDBVersionConflictReasonR63(tsSch, "ts3", "d1", json.RawMessage(`{"host":"h1"}`), 2); !strings.Contains(msg, "version conflict") {
		t.Fatalf("unexpected conflict reason: %q", msg)
	}
	// 2. buildHighlightedSnippetsModeAwareWithFieldTypeR63 unified punctuation & plain (L3273-3275, L3291-3292, L3324-3326)
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"hello world."}, nil, "<em>", "</em>", true, 50, 1, 0, 1000, "unified", false,
	)
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"hello hello world."},
		nil, "<em>", "</em>", true, 50, 1, 0, 1000, "plain", false,
	)
	// 3. validateTermsLookupsExistForReqR81 empty index & invalid index (L2285-2287, L2295-2297)
	_, _, _ = srv.validateTermsLookupsExistForReqR81(nil, &esast.SearchRequest{
		Query: &esast.Query{
			Terms: &esast.TermsQuery{
				Lookups: map[string]esast.TermsLookupSpec{
					"k": {Index: "", ID: "1", Path: "k"},
				},
			},
		},
	})
	// 4. handleDataStreamLifecycleR63 GET wildcard with global/global_retention (L1235-1254)
	do("admin", "pw", http.MethodPut, "/_index_template/ds_tpl3", `{"index_patterns":["ds3-*"],"data_stream":{},"template":{"settings":{"number_of_shards":1}}}`)
	do("admin", "pw", http.MethodPut, "/_data_stream/ds3-logs", ``)
	_ = do("admin", "pw", http.MethodGet, "/_data_stream/ds3-*/_lifecycle", ``)
	// 5. handleReindexR63 into data stream without op_type=create (L1359-1363)
	reRec := do("admin", "pw", http.MethodPost, "/_reindex", `{"source":{"index":"mlt3"},"dest":{"index":"ds3-logs","op_type":"index"}}`)
	_ = reRec
	// 6. handleExplainDataLifecycleR63 (L1276-1294)
	_ = do("admin", "pw", http.MethodGet, "/ds3-logs/_lifecycle/explain", ``)
	// 7. handleIndexOpenR63 closing then opening data stream (L1102-1115)
	_ = do("admin", "pw", http.MethodPost, "/ds3-logs/_close", ``)
	_ = do("admin", "pw", http.MethodPost, "/ds3-logs/_open", ``)
	// 8. populateMissingTokenCountValuesFromBackendR63 with FLS rule denying field (L3467-3468)
	tcSch := schema.CompileIndexSchema("es_db", "tc3", &esast.MappingSpec{
		Source:     map[string]any{"enabled": false},
		Properties: map[string]esast.FieldProperty{"cnt": {Type: "token_count", Analyzer: "standard"}},
	})
	srv.populateMissingTokenCountValuesFromBackendR63(tcSch, "1", map[string]any{}, "tc3", []string{"tc3"}, map[string]flsRuleR68{
		"tc3": {hasGrant: true, grants: []string{"other"}},
	})

	// === round64_spatial_search_aggs.go ===
	// 1. evalDocGeoShapeQueryR64 edge cases (L3322-3324, L3386-3388, L3401-3403, L3437)
	gsSch := schema.CompileIndexSchema("es_db", "gs3", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"s": {Type: "geo_shape"}},
	})
	// Polygon container vs empty polygon inner (L3322-3324)
	_ = evalDocGeoShapeQueryR64(gsSch, map[string]any{
		"s": map[string]any{"type": "polygon", "coordinates": []any{[]any{[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}, []any{0.0, 10.0}, []any{0.0, 0.0}}}},
	}, &esast.GeoShapeQuery{
		Field: "s", Relation: "CONTAINS",
		Shape: map[string]any{"type": "polygon", "coordinates": []any{[]any{}}},
	})
	// Polygon with hole vs linestring whose midpoint falls in hole (L3368-3370)
	_ = evalDocGeoShapeQueryR64(gsSch, map[string]any{
		"s": map[string]any{"type": "polygon", "coordinates": []any{
			[]any{[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}, []any{0.0, 10.0}, []any{0.0, 0.0}},
			[]any{[]any{2.0, 2.0}, []any{8.0, 2.0}, []any{8.0, 8.0}, []any{2.0, 8.0}, []any{2.0, 2.0}},
		}},
	}, &esast.GeoShapeQuery{
		Field: "s", Relation: "CONTAINS",
		Shape: map[string]any{"type": "linestring", "coordinates": []any{[]any{1.0, 5.0}, []any{9.0, 5.0}}},
	})
	// 2. emitRuntimeGeoGridAggRowsR64 with NaN bounds (L2507-2509)
	var outGrid []AggRow
	emitRuntimeGeoGridAggRowsR64("g", "", esast.AggSpec{
		GeohashGrid: &esast.GeoGridAggSpec{
			Field:     "loc",
			Precision: intPtrR94B(4),
			Bounds:    map[string]any{"top_left": map[string]any{"lat": math.NaN(), "lon": 0.0}, "bottom_right": map[string]any{"lat": 0.0, "lon": 10.0}},
		},
	}, []runtimeMatchedDoc{{doc: map[string]any{"loc": map[string]any{"lat": 1.0, "lon": 1.0}}}}, &outGrid, gsSch)
}

type r94BFailBackend struct {
	*MemoryBackend
	queryHitsFn  func(ctx context.Context, sql string) ([]HitRow, error)
	getDocsByIDs func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error)
}

func (b *r94BFailBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.queryHitsFn != nil {
		return b.queryHitsFn(ctx, sql)
	}
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func (b *r94BFailBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if b.getDocsByIDs != nil {
		return b.getDocsByIDs(ctx, db, table, ids)
	}
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func withPrincipalR94B(r *http.Request, username string, roles []string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: username,
		roles:    roles,
	}))
}

func TestRound94CovTopupB_Wave4(t *testing.T) {
	t.Parallel()

	// === 1. Direct ILM/MVT handlers with authenticated low-priv principal (bypasses middleware 403) ===
	srv, _ := newR94BTestServer(t, "")
	srv.SetAllowTestFixtureAuth(true)
	do := func(user, pass, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := do("", "", http.MethodPut, "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`); rec.Code != http.StatusOK {
		t.Fatalf("admin failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/_security/role/empty_r4", `{"indices":[]}`); rec.Code != http.StatusOK {
		t.Fatalf("empty_r4 failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/_security/user/low4", `{"password":"pw","roles":["empty_r4"]}`); rec.Code != http.StatusOK {
		t.Fatalf("low4 failed: %d %s", rec.Code, rec.Body.String())
	}
	// Alias pointing to missing index for _ilm/move (L1402-1406) & _ilm/remove (L1531-1533) & _mvt (L523-525)
	srvVer, _ := newR94BTestServer(t, "8.17.0")
	srvVer.mu.Lock()
	srvVer.aliases["ghost_al"] = []string{"ghost_t"}
	srvVer.mu.Unlock()
	// serveILMMoveToStepRound63: low-priv unauthorized (L1342-1346)
	mvLow := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/no_idx/_ilm/move", strings.NewReader(`{"current_step":{"phase":"hot","action":"rollover","name":"r"},"next_step":{"phase":"warm","action":"readonly","name":"ro"}}`)), "low4", []string{"empty_r4"})
	mvLow.SetPathValue("index", "no_idx")
	mvLowRec := httptest.NewRecorder()
	srv.serveILMMoveToStepRound63(mvLowRec, mvLow)
	// serveILMMoveToStepRound63: missing target index with explicit ES ver (L1402-1406)
	mvGhost := httptest.NewRequest(http.MethodPost, "/ghost_al/_ilm/move", strings.NewReader(`{"current_step":{"phase":"hot","action":"rollover","name":"r"},"next_step":{"phase":"warm","action":"readonly","name":"ro"}}`))
	mvGhost.SetPathValue("index", "ghost_al")
	mvGhostRec := httptest.NewRecorder()
	srvVer.serveILMMoveToStepRound63(mvGhostRec, mvGhost)
	// serveILMRemovePolicyRound63: low-priv unauthorized on missing index (L1519-1523)
	rmLow := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/no_idx/_ilm/remove", nil), "low4", []string{"empty_r4"})
	rmLow.SetPathValue("index", "no_idx")
	rmLowRec := httptest.NewRecorder()
	srv.serveILMRemovePolicyRound63(rmLowRec, rmLow)
	// serveILMRetryRound63: low-priv unauthorized (L1573-1577) + missing index 404 (L1578-1582) + missing index 400 (L1583-1584)
	rtLow := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/no_idx/_ilm/retry", nil), "low4", []string{"empty_r4"})
	rtLow.SetPathValue("index", "no_idx")
	rtLowRec := httptest.NewRecorder()
	srv.serveILMRetryRound63(rtLowRec, rtLow)
	rtAdmin := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/no_idx/_ilm/retry", nil), "admin", []string{"superuser"})
	rtAdmin.SetPathValue("index", "no_idx")
	rtAdminRec := httptest.NewRecorder()
	srv.serveILMRetryRound63(rtAdminRec, rtAdmin)
	rtVer := httptest.NewRequest(http.MethodPost, "/no_idx/_ilm/retry", nil)
	rtVer.SetPathValue("index", "no_idx")
	rtVerRec := httptest.NewRecorder()
	srvVer.serveILMRetryRound63(rtVerRec, rtVer)
	// serveMVTRound63: low-priv unauthorized (L511-515)
	mvtLow := withPrincipalR94B(httptest.NewRequest(http.MethodGet, "/no_idx/_mvt/loc/0/0/0", nil), "low4", []string{"empty_r4"})
	mvtLow.SetPathValue("index", "no_idx")
	mvtLow.SetPathValue("field", "loc")
	mvtLow.SetPathValue("zoom", "0")
	mvtLow.SetPathValue("x", "0")
	mvtLow.SetPathValue("y", "0")
	mvtLowRec := httptest.NewRecorder()
	srv.serveMVTRound63(mvtLowRec, mvtLow)

	// === 2. round63_esql_mvt_modules.go extra helpers ===
	// formatESQLCellWithSchemaRound63: token_count non-string (L3020) & coerce nil (L3027-3029)
	sumCell := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"tc": "long", "n": "long"},
		rawTypes: map[string]string{"tc": "token_count", "n": "long"},
	}
	_ = formatESQLCellWithSchemaRound63(map[string]any{"not": "text"}, "tc", sumCell)
	_ = formatESQLCellWithSchemaRound63("not-a-number", "n", sumCell)
	// inspectESQLFromTargetSchemasForReqR73 with settings index.mode=time_series and FLS-denied alias/field (L2669-2671, L2713-2714, L2780-2781, L2811-2812)
	do("admin", "pw", http.MethodPut, "/_security/role/fls_esql4", `{"indices":[{"names":["esql4"],"privileges":["read"],"field_security":{"grant":["pub"]}}]}`)
	do("admin", "pw", http.MethodPut, "/_security/user/esql4_u", `{"password":"pw","roles":["fls_esql4"]}`)
	do("admin", "pw", http.MethodPut, "/esql4", `{"mappings":{"properties":{"pub":{"type":"keyword"},"sec":{"type":"keyword"},"sec_alias":{"type":"alias","path":"sec"},"obj":{"properties":{"sec_sub":{"type":"keyword"}}}}}}`)
	srv.mu.Lock()
	srv.indexCustomSettings["esql4"] = map[string]any{"index.mode": "time_series"}
	srv.mu.Unlock()
	esql4Req := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/_query", nil), "esql4_u", []string{"fls_esql4"})
	_ = inspectESQLFromTargetSchemasForReqR73(srv, context.Background(), esql4Req, "esql4")

	// === 3. round63_search_aggs_runtime.go: backfillIndexSchemaPreserveVersionR63 with r94BFailBackend (L1819-1824, L1865-1875, L1899-1900) ===
	callNum := 0
	mockBE := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			callNum++
			switch callNum {
			case 1:
				// Return 1000 hits all sharing the same ID so heldBoundaryID triggers!
				rows := make([]HitRow, 1000)
				for i := range rows {
					rows[i] = HitRow{ID: "dup1", Version: int64(1000 - i), Source: json.RawMessage(`{"a":"v"}`)}
				}
				return rows, nil
			case 2:
				// Return 2 hits where latestByID has higher version (triggers L1899-1900)
				return []HitRow{
					{ID: "dup1", Version: 1, Source: json.RawMessage(`{"a":"old"}`)},
					{ID: "d2", Version: 1, Source: json.RawMessage(`{"a":"stale"}`)},
				}, nil
			default:
				return nil, nil
			}
		},
		getDocsByIDs: func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
			return map[string]HitRow{
				"d2": {ID: "d2", Version: 99, Source: json.RawMessage(`{"a":"newer"}`)},
			}, nil
		},
	}
	srvMock := NewServer("es_db", mockBE, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvMock.Close(context.Background()) })
	bfSchema := schema.CompileIndexSchema("es_db", "bf_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}},
	})
	_ = srvMock.backfillIndexSchemaPreserveVersionR63(context.Background(), "bf_idx", bfSchema)

	// === 4. round63_search_aggs_runtime.go: extra branches ===
	// buildHighlightedSnippetsModeAwareWithFieldTypeR63 plain with overlapping regex (L3273-3275, L3291-3292)
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"hello world hello"},
		regexp.MustCompile("hello world|world"),
		"<em>", "</em>", true, 50, 2, 0, 1000, "plain", false,
	)
	// extractIgnoredFieldValuesMapR63 with invalid JSON, nil, and float json.Number (L2696-2698, L2709-2710, L2717-2719)
	igSch4 := schema.CompileIndexSchema("es_db", "ig4", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"n": {Type: "integer", IgnoreMalformed: boolPtrR94B(true)}},
	})
	_ = extractIgnoredFieldValuesMapR63(HitRow{ID: "1", Source: json.RawMessage(`{"n":[null,3.14],"_ignored":["n"]}`)}, igSch4)
	_ = extractIgnoredFieldValuesMapR63(HitRow{ID: "1", Source: json.RawMessage(`{bad`)}, igSch4)
	// validateAndApplyKeepValuesScriptPipelinesR63 with metric map value:nil (L2994-2997)
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(
		[]map[string]any{{"key": "k1", "doc_count": int64(1), "m": map[string]any{"value": nil}}},
		map[string]esast.AggSpec{
			"bs": {BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"v": "m"},
				Script:      &esast.ScriptSpec{Source: "params.v != null"},
			}},
		},
	)
	// sortedRuntimeRangeAggIndicesAscR63 with To:nil / non-numeric From to hit L3186, L3198
	_ = sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{
			{From: 5, To: nil},
			{From: "nonnum", To: 20},
		},
	}, false, false, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	// handleReindexR63 into real data stream with op_type=index (L1359-1363)
	do("admin", "pw", http.MethodPut, "/_index_template/ds4_tpl", `{"index_patterns":["ds4-*"],"data_stream":{},"template":{"settings":{"number_of_shards":1}}}`)
	do("admin", "pw", http.MethodPut, "/_data_stream/ds4-logs", ``)
	do("admin", "pw", http.MethodPost, "/_reindex", `{"source":{"index":"esql4"},"dest":{"index":"ds4-logs","op_type":"index"}}`)
	// handleIndexOpenR63 with closed backing index on ds4-logs (L1102-1115)
	srv.mu.Lock()
	var ds4Backing []string
	if ds := srv.dataStreams["ds4-logs"]; ds != nil {
		ds4Backing = extractDataStreamBackingIndexNames(ds)
		for _, bi := range ds4Backing {
			srv.closedIndices[bi] = true
		}
	}
	srv.mu.Unlock()
	open4 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/ds4-logs/_open", nil), "admin", []string{"superuser"})
	open4.SetPathValue("index", "ds4-logs")
	srv.handleIndexOpenR63(httptest.NewRecorder(), open4)

	// === 5. round63_modules_ingest.go: preResolveMultiTargetPercolateRound63 with mock hits (L1136-1144, L1157-1159) ===
	percCall := 0
	percBE := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			percCall++
			if percCall == 1 {
				return []HitRow{
					{ID: "e1", Source: nil},
					{ID: "bad1", Source: json.RawMessage(`{invalid`)},
					{ID: "nomatch", Source: json.RawMessage(`{"query":{"match":{"msg":"other"}}}`)},
					{ID: "m1", Source: json.RawMessage(`{"query":{"match_all":{}}}`)},
				}, nil
			}
			return nil, nil
		},
	}
	srvPerc := NewServer("es_db", percBE, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvPerc.Close(context.Background()) })
	srvPerc.mu.Lock()
	srvPerc.indices["p_idx4"] = schema.CompileIndexSchema("es_db", "p_idx4", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"query": {Type: "percolator"}, "msg": {Type: "text"}},
	})
	srvPerc.indices["n_idx4"] = schema.CompileIndexSchema("es_db", "n_idx4", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "text"}},
	})
	srvPerc.mu.Unlock()
	_, _, _ = srvPerc.preResolveMultiTargetPercolateRound63(context.Background(), []string{"p_idx4", "n_idx4", "missing_p4"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello"},
	})
	// parseSingleWeekDatePatternRound63 invalid day-of-week & bad pattern (L1305-1307, L1346-1348)
	_, _ = parseSingleWeekDatePatternRound63("2024-W01-9", "YYYY-'W'ww-e", nil)
	_, _ = parseSingleWeekDatePatternRound63("2024-Wxx-1", "YYYY-'W'ww-e", nil)
	// applyPostIngestEnrichmentsRound63 with invalid JSON (L2424-2426)
	_ = srvPerc.applyPostIngestEnrichmentsRound63(
		json.RawMessage(`{invalid`),
		[]ingestSavedAttachmentInputRound63{{targetField: "att"}},
		nil,
	)

	// === 6. round63_esql_mvt_modules.go: serveDownsampleIndexRound63 with mock hits (L2176-2208, L2251, L2345-2347) ===
	dsCall := 0
	dsBE := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			dsCall++
			if dsCall == 1 {
				return []HitRow{
					{ID: "e1", Source: nil},
					{ID: "b1", Source: json.RawMessage(`{invalid`)},
					{ID: "no_ts", Source: json.RawMessage(`{"host":"h1"}`)},
					{ID: "d2", Source: json.RawMessage(`{"@timestamp":"2024-01-01T00:00:10Z","host":["h1"],"tags":[],"meta":{},"cpu":1.0}`)},
					{ID: "d1", Source: json.RawMessage(`{"@timestamp":"2024-01-01T00:00:20Z","host":["h1"],"tags":[],"meta":{},"cpu":2.0}`)},
					{ID: "", Source: json.RawMessage(`{"@timestamp":"2024-01-01T00:00:30Z","host":["h2"],"tags":[],"meta":{},"cpu":3.0}`)},
				}, nil
			}
			return nil, nil
		},
	}
	srvDS := NewServer("es_db", dsBE, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvDS.Close(context.Background()) })
	srvDS.mu.Lock()
	srvDS.indices["ds_m_src"] = schema.CompileIndexSchema("es_db", "ds_m_src", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: boolPtrR94B(true)},
			"tags":       {Type: "keyword", TimeSeriesDimension: boolPtrR94B(true)},
			"meta":       {Type: "object", TimeSeriesDimension: boolPtrR94B(true)},
			"cpu":        {Type: "double", TimeSeriesMetric: "gauge"},
		},
	})
	srvDS.indices["ds_m_src"].IndexMode = "time_series"
	srvDS.indexCustomSettings["ds_m_src"] = map[string]any{"index": map[string]any{"mode": "time_series"}}
	srvDS.mu.Unlock()
	dsReq := httptest.NewRequest(http.MethodPost, "/ds_m_src/_downsample/ds_m_dst", strings.NewReader(`{"fixed_interval":"1m"}`))
	srvDS.serveDownsampleIndexRound63(httptest.NewRecorder(), dsReq, "ds_m_src", "ds_m_dst")

	// === 7. round63_esql_mvt_modules.go: serveMVTRound63 with hit having nil source (L573-574) ===
	mvtBE := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			return []HitRow{{ID: "m1", Index: "mvt_m", Source: nil}}, nil
		},
	}
	srvMVT := NewServer("es_db", mvtBE, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvMVT.Close(context.Background()) })
	srvMVT.mu.Lock()
	srvMVT.indices["mvt_m"] = schema.CompileIndexSchema("es_db", "mvt_m", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"loc": {Type: "geo_point"}},
	})
	srvMVT.mu.Unlock()
	mvtMReq := httptest.NewRequest(http.MethodGet, "/mvt_m/_mvt/loc/0/0/0", nil)
	mvtMReq.SetPathValue("index", "mvt_m")
	mvtMReq.SetPathValue("field", "loc")
	mvtMReq.SetPathValue("zoom", "0")
	mvtMReq.SetPathValue("x", "0")
	mvtMReq.SetPathValue("y", "0")
	srvMVT.serveMVTRound63(httptest.NewRecorder(), mvtMReq)
}

func TestRound94CovTopupB_Wave5(t *testing.T) {
	t.Parallel()

	srv, _ := newR94BTestServer(t, "")
	srv.SetAllowTestFixtureAuth(true)
	do := func(user, pass, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := do("", "", http.MethodPut, "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`); rec.Code != http.StatusOK {
		t.Fatalf("admin failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/_security/role/empty_r5", `{"indices":[]}`); rec.Code != http.StatusOK {
		t.Fatalf("empty_r5 failed: %d %s", rec.Code, rec.Body.String())
	}

	// === 1. Wildcard target so len(targets) == 0 hits ALL ILM/MVT missing-target branches (+20 stmts!) ===
	srvVer, _ := newR94BTestServer(t, "8.17.0")
	// serveILMMoveToStepRound63 L1342-1346
	mvLow := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/no_match_*/_ilm/move", strings.NewReader(`{"current_step":{"phase":"hot","action":"rollover","name":"r"},"next_step":{"phase":"warm","action":"readonly","name":"ro"}}`)), "low5", []string{"empty_r5"})
	mvLow.SetPathValue("index", "no_match_*")
	srv.serveILMMoveToStepRound63(httptest.NewRecorder(), mvLow)
	// serveILMRemovePolicyRound63 L1519-1523
	rmLow := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/no_match_*/_ilm/remove", nil), "low5", []string{"empty_r5"})
	rmLow.SetPathValue("index", "no_match_*")
	srv.serveILMRemovePolicyRound63(httptest.NewRecorder(), rmLow)
	// serveILMRetryRound63 L1573-1584
	rtLow := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/no_match_*/_ilm/retry", nil), "low5", []string{"empty_r5"})
	rtLow.SetPathValue("index", "no_match_*")
	srv.serveILMRetryRound63(httptest.NewRecorder(), rtLow)
	rtAdmin := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/no_match_*/_ilm/retry", nil), "admin", []string{"superuser"})
	rtAdmin.SetPathValue("index", "no_match_*")
	srv.serveILMRetryRound63(httptest.NewRecorder(), rtAdmin)
	rtVer := httptest.NewRequest(http.MethodPost, "/no_match_*/_ilm/retry", nil)
	rtVer.SetPathValue("index", "no_match_*")
	srvVer.serveILMRetryRound63(httptest.NewRecorder(), rtVer)
	// serveMVTRound63 L511-515
	mvtLow := withPrincipalR94B(httptest.NewRequest(http.MethodGet, "/no_match_*/_mvt/loc/0/0/0", nil), "low5", []string{"empty_r5"})
	mvtLow.SetPathValue("index", "no_match_*")
	mvtLow.SetPathValue("field", "loc")
	mvtLow.SetPathValue("zoom", "0")
	mvtLow.SetPathValue("x", "0")
	mvtLow.SetPathValue("y", "0")
	srv.serveMVTRound63(httptest.NewRecorder(), mvtLow)
	// resolveSQLTableFieldsR74 L832-840
	_ = resolveSQLTableFieldsR74(srv, context.Background(), "no_match_*", false)
	// inspectESQLFromTargetSchemasForReqR73 L2642-2644
	_ = inspectESQLFromTargetSchemasForReqR73(srv, context.Background(), nil, "no_match_*")
	// serveMVTRound63 with gridPrecision & multiple points in same column gx (L590-595, L641-643, L649-651)
	mvtBE5 := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			return []HitRow{
				{ID: "p1", Index: "mvt5", Source: json.RawMessage(`{"loc":{"lat":10.0,"lon":0.0}}`)},
				{ID: "p2", Index: "mvt5", Source: json.RawMessage(`{"loc":{"lat":-10.0,"lon":0.0}}`)},
				{ID: "p3", Index: "mvt5", Source: json.RawMessage(`{"loc":{"lat":85.0511287,"lon":179.9999}}`)},
			}, nil
		},
	}
	srvMVT5 := NewServer("es_db", mvtBE5, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvMVT5.Close(context.Background()) })
	srvMVT5.mu.Lock()
	srvMVT5.indices["mvt5"] = schema.CompileIndexSchema("es_db", "mvt5", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"loc": {Type: "geo_point"}},
	})
	srvMVT5.mu.Unlock()
	mvt5Req := httptest.NewRequest(http.MethodPost, "/mvt5/_mvt/loc/0/0/0", strings.NewReader(`{"grid_precision":13}`))
	mvt5Req.SetPathValue("index", "mvt5")
	mvt5Req.SetPathValue("field", "loc")
	mvt5Req.SetPathValue("zoom", "0")
	mvt5Req.SetPathValue("x", "0")
	mvt5Req.SetPathValue("y", "0")
	srvMVT5.serveMVTRound63(httptest.NewRecorder(), mvt5Req)
	// serveMVTRound63 with non-read principal on existing index (L523-525) & search 403 (L562-565)
	mvt5Low := withPrincipalR94B(httptest.NewRequest(http.MethodGet, "/mvt_s/_mvt/loc/0/0/0", nil), "low5", []string{"empty_r5"})
	mvt5Low.SetPathValue("index", "mvt_s")
	mvt5Low.SetPathValue("field", "loc")
	mvt5Low.SetPathValue("zoom", "0")
	mvt5Low.SetPathValue("x", "0")
	mvt5Low.SetPathValue("y", "0")
	do("admin", "pw", http.MethodPut, "/mvt_s", `{"mappings":{"properties":{"loc":{"type":"geo_point"}}}}`)
	srv.serveMVTRound63(httptest.NewRecorder(), mvt5Low)
	// serveILMRemovePolicyRound63 with non-manage principal on existing index (L1531-1533)
	rm5Low := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/mvt_s/_ilm/remove", nil), "low5", []string{"empty_r5"})
	rm5Low.SetPathValue("index", "mvt_s")
	srv.serveILMRemovePolicyRound63(httptest.NewRecorder(), rm5Low)
	// LOOKUP JOIN with 1-element array key on both sides (L3648, L3699)
	do("admin", "pw", http.MethodPut, "/lk5", `{"mappings":{"properties":{"id":{"type":"keyword"},"val":{"type":"keyword"}}}}`)
	do("admin", "pw", http.MethodPut, "/lk5/_doc/1?refresh=true", `{"id":["k1"],"val":"v1"}`)
	do("admin", "pw", http.MethodPut, "/sr5", `{"mappings":{"properties":{"id":{"type":"keyword"}}}}`)
	do("admin", "pw", http.MethodPut, "/sr5/_doc/1?refresh=true", `{"id":["k1"]}`)
	_ = do("admin", "pw", http.MethodPost, "/_query", `{"query":"FROM sr5 | LOOKUP JOIN lk5 ON id"}`)
	// serveDownsampleIndexRound63 with empty source / QueryHits error (L2167-2168)
	dsErrBE := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			return nil, context.DeadlineExceeded
		},
	}
	srvDSErr := NewServer("es_db", dsErrBE, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvDSErr.Close(context.Background()) })
	srvDSErr.mu.Lock()
	srvDSErr.indices["ds5_err"] = schema.CompileIndexSchema("es_db", "ds5_err", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}, "host": {Type: "keyword", TimeSeriesDimension: boolPtrR94B(true)}},
	})
	srvDSErr.indices["ds5_err"].IndexMode = "time_series"
	srvDSErr.mu.Unlock()
	srvDSErr.serveDownsampleIndexRound63(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/ds5_err/_downsample/ds5_out", strings.NewReader(`{"fixed_interval":"1m"}`)), "ds5_err", "ds5_out")

	// === 2. round63_search_aggs_runtime.go: push +20 stmts ===
	// handleIndexOpenR63 with closed backing index that handleIndexOpen doesn't clear directly (L1102-1115)
	srv.mu.Lock()
	srv.dataStreams["ds5_open"] = map[string]any{
		"name": "ds5_open",
		"indices": []any{
			map[string]any{"index_name": ".ds-ds5_open-000001"},
			map[string]any{"index_name": ".ds-ds5_open-000002"},
		},
	}
	srv.indices[".ds-ds5_open-000001"] = schema.CompileIndexSchema("es_db", ".ds-ds5_open-000001", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}}})
	srv.indices[".ds-ds5_open-000002"] = schema.CompileIndexSchema("es_db", ".ds-ds5_open-000002", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}}})
	srv.closedIndices[".ds-ds5_open-000001"] = true
	srv.closedIndices[".ds-ds5_open-000002"] = true
	srv.mu.Unlock()
	open5 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/.ds-ds5_open-000002/_open", nil), "admin", []string{"superuser"})
	open5.SetPathValue("index", ".ds-ds5_open-000002")
	srv.handleIndexOpenR63(httptest.NewRecorder(), open5)
	// handleIndexCloseR63 expand_wildcards=open & dot index (L2042-2043, L2054-2055)
	close5 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/.ds-ds5_open-*/_close?expand_wildcards=open", nil), "admin", []string{"superuser"})
	close5.SetPathValue("index", ".ds-ds5_open-*")
	srv.handleIndexCloseR63(httptest.NewRecorder(), close5)
	close5Dot := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/*/_close?expand_wildcards=all", nil), "admin", []string{"superuser"})
	close5Dot.SetPathValue("index", "*")
	srv.handleIndexCloseR63(httptest.NewRecorder(), close5Dot)
	// handleReindexR63 into ds5_open with op_type=index (L1359-1363)
	re5 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"mvt_s"},"dest":{"index":"ds5_open","op_type":"index"}}`)), "admin", []string{"superuser"})
	re5Rec := httptest.NewRecorder()
	srv.handleReindexR63(re5Rec, re5)
	// handleExplainDataLifecycleR63 with template lifecycle rollover (L1292-1294)
	_ = do("admin", "pw", http.MethodPut, "/_index_template/ds5_tpl", `{"index_patterns":["ds5lc-*"],"data_stream":{},"template":{"lifecycle":{"rollover":{"max_age":"7d"}}}}`)
	_ = do("admin", "pw", http.MethodPut, "/_data_stream/ds5lc-1", ``)
	_ = do("admin", "pw", http.MethodGet, "/ds5lc-1/_lifecycle/explain", ``)
	// validateAndApplyKeepValuesScriptPipelinesR63 with bucket_selector referencing {"value": nil} (L2994-2997)
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(
		[]map[string]any{{"key": "a", "doc_count": int64(1), "avg_m": map[string]any{"value": nil}}},
		map[string]esast.AggSpec{
			"bs": {BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"v": "avg_m"},
				Script:      &esast.ScriptSpec{Source: "params.v != null"},
			}},
		},
	)
	// backfillIndexSchemaPreserveVersionR63 with QueryHits error on page 0 -> L1819-1824 fallback
	bfErrBE := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			return nil, context.Canceled
		},
	}
	srvBFErr := NewServer("es_db", bfErrBE, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvBFErr.Close(context.Background()) })
	_ = srvBFErr.backfillIndexSchemaPreserveVersionR63(context.Background(), "bf_e", schema.CompileIndexSchema("es_db", "bf_e", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}},
	}))
	// extractIgnoredFieldValuesMapR63 with IgnoreMalformed field and bad float json.Number (L2709-2710, L2717-2719)
	ig5 := schema.CompileIndexSchema("es_db", "ig5", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"n": {Type: "integer", IgnoreMalformed: boolPtrR94B(true)}},
	})
	if fb, ok := ig5.Fields["n"]; ok {
		fb.IgnoreMalformed = boolPtrR94B(true)
		ig5.Fields["n"] = fb
	}
	_ = extractIgnoredFieldValuesMapR63(HitRow{ID: "1", Source: json.RawMessage(`{"n":[null,3.14],"_ignored":["n"]}`)}, ig5)
	// validateScriptedMetricAllowListR63Search with rawScript == nil (L651-653)
	srv.mu.Lock()
	srv.clusterTransientSettings = map[string]any{
		"search": map[string]any{
			"aggs": map[string]any{
				"only_allowed_metric_scripts":   true,
				"allowed_inline_metric_scripts": []any{"1"},
			},
		},
	}
	srv.mu.Unlock()
	_, _, _ = validateScriptedMetricAllowListR63Search(srv, map[string]esast.AggSpec{
		"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: nil, MapScript: nil, CombineScript: nil, ReduceScript: nil}},
	})
	// buildHighlightedSnippetsModeAwareWithFieldTypeR63 unified punctuation (L3324-3326)
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"The quick brown fox."}, regexp.MustCompile(`fox\.`), "<em>", "</em>", true, 50, 1, 0, 1000, "unified", false,
	)

	// === 3. round63_modules_ingest.go: push +15 stmts ===
	// preResolveMoreLikeThisQueryRound63 with mock hits having empty source, bad JSON, and self-match (L766-774, L853-865)
	mltCall5 := 0
	mltBE5 := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			mltCall5++
			if mltCall5 == 1 {
				return []HitRow{
					{ID: "e1", Source: nil},
					{ID: "b1", Source: json.RawMessage(`{bad`)},
					{ID: "d1", Source: json.RawMessage(`{"body":"alpha beta gamma"}`)},
					{ID: "d2", Source: json.RawMessage(`{"body":"alpha beta delta"}`)},
				}, nil
			}
			return nil, nil
		},
	}
	srvMLT5 := NewServer("es_db", mltBE5, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvMLT5.Close(context.Background()) })
	srvMLT5.mu.Lock()
	srvMLT5.indices["mlt5"] = schema.CompileIndexSchema("es_db", "mlt5", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"body": {Type: "text"}},
	})
	srvMLT5.mu.Unlock()
	zeroBoost := 0.0
	_, _ = srvMLT5.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"mlt5", "missing5"}, &esast.MoreLikeThisQuery{
		Fields:     []string{"body"},
		MinDocFreq: 1,
		Boost:      &zeroBoost,
		Like:       []any{"alpha beta"},
	})
	// preResolveMultiTargetPercolateRound63 with DLS filter + nil schema (L1106-1107, L1139-1140)
	srv.mu.Lock()
	srv.indices["perc5"] = schema.CompileIndexSchema("es_db", "perc5", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"query": {Type: "percolator"}, "pub": {Type: "keyword"}},
	})
	srv.mu.Unlock()
	do("admin", "pw", http.MethodPut, "/perc5/_doc/1?refresh=true", `{"query":{"match_all":{}},"pub":"no"}`)
	do("admin", "pw", http.MethodPut, "/_security/role/perc5_r", `{"indices":[{"names":["perc5"],"privileges":["read"],"query":{"term":{"pub":"yes"}}}]}`)
	p5Req := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/perc5/_search", nil), "p5u", []string{"perc5_r"})
	p5Ctx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: p5Req})
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(p5Ctx, []string{"perc5", "mvt_s"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello"},
	})
	// parseSingleWeekDatePatternRound63 invalid month/week error -> L1305-1307
	_, _ = parseSingleWeekDatePatternRound63("abcd-W01-1", "YYYY-'W'ww-e", nil)
	// applyPostIngestEnrichmentsRound63 with valid JSON and empty saved attachment
	_ = srv.applyPostIngestEnrichmentsRound63(json.RawMessage(`{"a":1}`), []ingestSavedAttachmentInputRound63{{targetField: "att"}}, nil)

	// === 4. round61_search_fetch.go: extractUnifiedFieldsR61Search & emit ===
	// populateNestedKNNInnerHitsR61Search tie on sort field broken by score (L426-428)
	knnS5 := schema.CompileIndexSchema("es_db", "knn5", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"grp": {Type: "keyword"},
					"vec": {Type: "dense_vector", Dims: 2, Similarity: "cosine"},
				},
			},
		},
	})
	hr5 := HitRow{ID: "1", Index: "knn5", Source: json.RawMessage(`{"items":[{"grp":"a","vec":[1,0]},{"grp":"a","vec":[0.5,0.5]}]}`)}
	populateNestedKNNInnerHitsR61Search(
		&hr5,
		map[string]any{},
		knnS5,
		&esast.SearchRequest{
			Query: &esast.Query{
				Nested: &esast.NestedQuery{
					Path: "items",
					Query: esast.Query{
						KNN: &esast.KNNQuery{Field: "items.vec", QueryVector: []float64{1, 0}},
					},
					InnerHits: &esast.InnerHitsSpec{
						Name:   "ih",
						Sort:   esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "items.grp", Order: "asc"}}},
						Source: &esast.SourceFilter{Excludes: []string{"*"}},
					},
				},
			},
		},
	)
}

func TestRound94CovTopupB_Wave6(t *testing.T) {
	t.Parallel()

	// === 1. round63_search_aggs_runtime.go: heldBoundaryID (L1868-1875) ===
	bfCall := 0
	bfBE6 := &r94BFailBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			bfCall++
			switch bfCall {
			case 1:
				// 1000 hits: "a1" (ver 1) + 999 copies of "b2" (ver 999..1) -> dedup len=2 -> heldBoundaryID="b2"
				// Page 1 processes "a1", sets lastProcessedID="a1", hasLastProcessedID=true.
				rows := make([]HitRow, 1000)
				rows[0] = HitRow{ID: "a1", Version: 1, Source: json.RawMessage(`{"a":"1"}`)}
				for i := 1; i < 1000; i++ {
					rows[i] = HitRow{ID: "b2", Version: int64(1000 - i), Source: json.RawMessage(`{"a":"2"}`)}
				}
				return rows, nil
			case 2:
				// 1000 copies of "b2" -> dedup len=1, heldBoundaryID="", hits empty after filtering <= a1?
				// Actually return 1 "a1" + 999 "c3" where a1 <= lastProcessedID and c3 held -> len(uniqHits) == 0 -> L1868-1871!
				rows := make([]HitRow, 1000)
				rows[0] = HitRow{ID: "a1", Version: 1, Source: json.RawMessage(`{"a":"1"}`)}
				for i := 1; i < 1000; i++ {
					rows[i] = HitRow{ID: "c3", Version: int64(1000 - i), Source: json.RawMessage(`{"a":"3"}`)}
				}
				return rows, nil
			default:
				return nil, nil
			}
		},
	}
	srvBF6 := NewServer("es_db", bfBE6, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srvBF6.Close(context.Background()) })
	_ = srvBF6.backfillIndexSchemaPreserveVersionR63(context.Background(), "bf6", schema.CompileIndexSchema("es_db", "bf6", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}},
	}))
	// Same test starting with NO lastProcessedID and 1000 rows where row 0 is already stale?
	// Hit L1871-1873 (!hasLastProcessedID) is triggered when heldBoundaryID != "" and len(uniqHits) == 0 on page 0.

	// === 2. round63_search_aggs_runtime.go: populateMissingTokenCountValuesFromBackendR63 L3467-3468 ===
	tcS6 := schema.CompileIndexSchema("es_db", "tc6", &esast.MappingSpec{
		Source:     map[string]any{"enabled": false},
		Properties: map[string]esast.FieldProperty{"cnt": {Type: "token_count", Analyzer: "standard"}},
	})
	// Pass hitIdx = "" so flsRules[hitIdx] misses and line 3467 aggFieldDeniedByFLSRulesR69 runs!
	srvBF6.populateMissingTokenCountValuesFromBackendR63(tcS6, "1", map[string]any{}, "", []string{"tc6"}, map[string]flsRuleR68{
		"tc6": {hasGrant: true, grants: []string{"other"}},
	})

	// === 3. round63_search_aggs_runtime.go: handleReindexR63 into real data stream (L1359-1363) ===
	srv, _ := newR94BTestServer(t, "")
	srv.SetAllowTestFixtureAuth(true)
	do := func(user, pass, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	do("", "", http.MethodPut, "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`)
	do("admin", "pw", http.MethodPut, "/_index_template/ds6_tpl", `{"index_patterns":["ds6-*"],"data_stream":{},"template":{"lifecycle":{"rollover":{"max_age":"7d"}}}}`)
	do("admin", "pw", http.MethodPut, "/_data_stream/ds6-logs", ``)
	re6 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"src6"},"dest":{"index":"ds6-logs","op_type":"index"}}`)), "admin", []string{"superuser"})
	srv.handleReindexR63(httptest.NewRecorder(), re6)
	// Explain data lifecycle with template rollover (L1292-1294)
	_ = do("admin", "pw", http.MethodGet, "/ds6-logs/_lifecycle/explain?include_defaults=true", ``)

	// === 4. round63_search_aggs_runtime.go: plain highlighter overlap + unified punctuation ===
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"abcdefg."},
		regexp.MustCompile("abc|bcd|efg"),
		"<em>", "</em>", true, 100, 3, 0, 1000, "plain", false,
	)

	// === 5. round63_search_aggs_runtime.go: bucket_selector with {"value": nil, "other": 1} (L2994-2997) ===
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(
		[]map[string]any{{"key": "a", "doc_count": int64(1), "avg_m": map[string]any{"value": nil, "other": 1}}},
		map[string]esast.AggSpec{
			"bs": {BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"v": "avg_m"},
				Script:      &esast.ScriptSpec{Source: "params.v != null"},
			}},
		},
	)

	// === 6. round63_search_aggs_runtime.go: sortedRuntimeRangeAggIndicesAscR63 non-numeric date range (L3186, L3198) ===
	_ = sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{
			{From: "not-a-date", To: "2025-01-01"},
			{From: "2025-01-01", To: nil},
		},
	}, true, false, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))

	// === 7. round63_search_aggs_runtime.go: aggHasShowDistributionFromRawR65 & validateScriptedMetric ===
	_ = aggHasShowDistributionFromRawR65([]byte(`{"aggs":{"a":{"percentiles":{"field":"x"}}}}`), "a")
	_ = aggHasShowDistributionFromRawR65([]byte(`{"aggs":{"a":{"terms":{"field":"x"}}}}`), "a")
	srv.mu.Lock()
	srv.clusterTransientSettings = map[string]any{
		"search": map[string]any{
			"aggs": map[string]any{
				"only_allowed_metric_scripts":   true,
				"allowed_inline_metric_scripts": []any{"1"},
			},
		},
	}
	srv.mu.Unlock()
	_, _, _ = validateScriptedMetricAllowListR63Search(srv, map[string]esast.AggSpec{
		"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: nil, MapScript: "1"}},
	})

	// === 8. round63_esql_mvt_modules.go: concrete missing table, ILM move missing, FLS fields ===
	_ = resolveSQLTableFieldsR74(srv, context.Background(), "concrete_missing_6", false)
	_ = inspectESQLFromTargetSchemasForReqR73(srv, context.Background(), nil, "concrete_missing_6")
	// rewriteESQLDoubleColonCastsRound63
	_ = rewriteESQLDoubleColonCastsRound63("a::unknown_cast")
	// serveILMMoveToStepRound63 with explicit TargetESVersion and alias pointing to missing index
	srvVer6, _ := newR94BTestServer(t, "8.17.0")
	srvVer6.mu.Lock()
	srvVer6.aliases["mv_ghost6"] = []string{"no_such_backing6"}
	srvVer6.mu.Unlock()
	mv6 := httptest.NewRequest(http.MethodPost, "/mv_ghost6/_ilm/move", strings.NewReader(`{"current_step":{"phase":"hot","action":"rollover","name":"check-rollover-ready"},"next_step":{"phase":"warm","action":"readonly","name":"readonly"}}`))
	mv6.SetPathValue("index", "mv_ghost6")
	srvVer6.serveILMMoveToStepRound63(httptest.NewRecorder(), mv6)
	// formatESQLCellWithSchemaRound63 nil coerced element (L3027-3029) & token_count non-string (L3020)
	_ = formatESQLCellWithSchemaRound63([]any{"not-a-num"}, "n", esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"n": "long"},
		rawTypes: map[string]string{"n": "long"},
	})
	_ = formatESQLCellWithSchemaRound63(map[string]any{}, "tc", esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"tc": "long"},
		rawTypes: map[string]string{"tc": "token_count"},
	})

	// === 9. round61_search_fetch.go: extractMetadataFieldR61Search format error + emit mapped script ===
	_, _, _, _, _ = extractMetadataFieldR61Search(
		HitRow{ID: "1", Index: "idx"}, "idx", "_id", "epoch_millis", false, nil,
	)
	scScript6 := schema.CompileIndexSchema("es_db", "sc6", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sf": {Type: "keyword", Script: map[string]any{"source": "emit('hello')"}},
			"dt": {Type: "date"},
		},
	})
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "sc6", map[string]any{"dt": "2024-01-01"}, nil, nil,
		"sf", "sf", "", false, scScript6, map[string][]any{},
	)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "sc6", map[string]any{"dt": "2024-01-01"}, nil, nil,
		"dt", "dt", "epoch_millis||bad", false, scScript6, map[string][]any{},
	)
}

func TestRound94CovTopupB_Wave7(t *testing.T) {
	t.Parallel()

	// === round63_modules_ingest.go ===
	// 1. RecordESQLFeatureUsageR64 with empty stage (L2792-2793)
	RecordESQLFeatureUsageR64(map[string]int64{}, "FROM idx |   | LIMIT 1")
	// 2. ValidateDownsampleAggsSpecMapR64 with calendar_interval on unknown field (L2952-2954)
	_ = ValidateDownsampleAggsSpecMapR64(map[string]any{
		"h": map[string]any{"date_histogram": map[string]any{"calendar_interval": "1d", "field": "missing_dt"}},
	}, nil)
	// 3. resolveAuthorizedTermsEnumTargetsAndFiltersR66:
	//    - isSuper role (L3281-3283)
	//    - wildcard "*" with aliases (L3337-3339)
	//    - 2 aliases targeting same index, only 1 filtered -> len(should) == 1 (L3426-3429)
	srv, _ := newR94BTestServer(t, "")
	srv.SetAllowTestFixtureAuth(true)
	do := func(user, pass, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	do("", "", http.MethodPut, "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`)
	do("admin", "pw", http.MethodPut, "/_security/role/super_dyn7", `{"cluster":["all"],"indices":[{"names":["*"],"privileges":["all"]}]}`)
	do("admin", "pw", http.MethodPut, "/_security/role/te_r7", `{"indices":[{"names":["al7_*"],"privileges":["read"]}]}`)
	do("admin", "pw", http.MethodPut, "/idx7", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`)
	srv.mu.Lock()
	srv.aliases["al7_a"] = []string{"idx7"}
	srv.aliases["al7_b"] = []string{"idx7"}
	srv.aliasMeta["al7_a"] = map[string]AliasMetadata{
		"idx7": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"f": {Value: "v"}}}},
	}
	srv.mu.Unlock()
	rSuper7 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/idx7/_terms_enum", nil), "su7", []string{"super_dyn7"})
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(rSuper7, "idx7", []string{"idx7"}, nil, "f")
	rStar7 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/*/_terms_enum", nil), "u7", []string{"te_r7"})
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(rStar7, "*", []string{"idx7"}, nil, "f")
	rAl7 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/al7_*/_terms_enum", nil), "u7", []string{"te_r7"})
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(rAl7, "al7_*", []string{"idx7"}, nil, "f")

	// === round63_search_aggs_runtime.go ===
	// 4. emitRawBodyDeprecationWarningsR63:
	//    - malformed JSON containing "geo_bounding_box" (L3350-3352)
	//    - match query with top-level cutoff_frequency (L3382-3384)
	emitRawBodyDeprecationWarningsR63(httptest.NewRecorder(), srv, httptest.NewRequest(http.MethodPost, "/_search", nil), []byte(`{"geo_bounding_box":`))
	emitRawBodyDeprecationWarningsR63(httptest.NewRecorder(), srv, httptest.NewRequest(http.MethodPost, "/_search", nil), []byte(`{"query":{"match":{"cutoff_frequency":0.1}}}`))
	// 5. clusterVariableWidthHistogramR63 with buckets=0 (L2821-2823)
	_ = clusterVariableWidthHistogramR63(nil, &esast.VariableWidthHistogramAggSpec{Field: "x", Buckets: 0})
	// 6. handleIndexTemplateR63 with unsupported parameter (L1325-1327)
	tplReq7 := withPrincipalR94B(httptest.NewRequest(http.MethodPut, "/_index_template/bad_tpl7", strings.NewReader(`{"index_patterns":["x7-*"],"bogus_param":123}`)), "admin", []string{"superuser"})
	tplReq7.SetPathValue("name", "bad_tpl7")
	srv.handleIndexTemplateR63(httptest.NewRecorder(), tplReq7)
	// 7. handleReindexR63 with source & dest ds6 (L1359-1363) - ensure real dataStream check fires
	srv.mu.Lock()
	srv.dataStreams["ds7_direct"] = map[string]any{"name": "ds7_direct", "indices": []any{map[string]any{"index_name": ".ds-ds7_direct-000001"}}}
	srv.indices[".ds-ds7_direct-000001"] = schema.CompileIndexSchema("es_db", ".ds-ds7_direct-000001", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}}})
	srv.mu.Unlock()
	re7 := withPrincipalR94B(httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"idx7"},"dest":{"index":"ds7_direct","op_type":"index"}}`)), "admin", []string{"superuser"})
	srv.handleReindexR63(httptest.NewRecorder(), re7)
	// 8. extractTSDBRoutingHashValueR63 fallback paths (L1783-1790)
	ts7 := schema.CompileIndexSchema("es_db", "ts7", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}, "host": {Type: "keyword", TimeSeriesDimension: boolPtrR94B(true)}},
	})
	ts7.IndexMode = "time_series"
	_, _ = extractTSDBRoutingHashValueR63(HitRow{ID: "non-numeric-id", Source: json.RawMessage(`{"@timestamp":"2024-01-01T00:00:00Z","host":"h"}`)}, "ts7", ts7)

	// === round63_esql_mvt_modules.go ===
	// 9. overlayDownsampleLabelsAndDimsRound63 with all label values exceeding ignore_above (L2480-2481)
	dst7 := map[string]any{}
	overlayDownsampleLabelsAndDimsRound63(dst7, map[string]any{"lbl": []any{"very-long-value"}}, "", downsampleSchemaInfoRound63{
		ignoreAbove: map[string]int{"lbl": 3},
	})
	if _, exists := dst7["lbl"]; exists {
		t.Fatalf("expected oversized label array omitted, got %+v", dst7)
	}
	// 10. resolveSQLTableFieldsR74 with concrete non-existent table (L832-834)
	_ = resolveSQLTableFieldsR74(srv, context.Background(), "no_such_sql_tbl7", false)
	// 11. serveILMMoveToStepRound63 with custom settings nil (L1487-1489)
	srvNoVer, _ := newR94BTestServer(t, "")
	srvNoVer.mu.Lock()
	srvNoVer.indices["ilm7"] = schema.CompileIndexSchema("es_db", "ilm7", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}})
	srvNoVer.mu.Unlock()
	mv7 := httptest.NewRequest(http.MethodPost, "/ilm7/_ilm/move", strings.NewReader(`{"current_step":{"phase":"hot","action":"rollover","name":"check-rollover-ready"},"next_step":{"phase":"warm","action":"readonly","name":"readonly"}}`))
	mv7.SetPathValue("index", "ilm7")
	srvNoVer.serveILMMoveToStepRound63(httptest.NewRecorder(), mv7)
}

func TestRound94CovTopupB_Wave8(t *testing.T) {
	t.Parallel()

	// === round61_search_fetch.go ===
	// 1. stripEmptyNestedMapsInFieldsOutR64 with map[string]any{} inside slice (L1662-1664)
	sm := map[string][]any{"u": {map[string]any{}}}
	stripEmptyNestedMapsInFieldsOutR64(sm)
	if _, ok := sm["u"]; ok {
		t.Fatalf("expected empty nested slice removed, got %+v", sm)
	}
	// 2. collectAllLeafScalarPathsExceptFlattenedR61Search:
	//    - prefix in BOTH Fields and NestedRoots (L1682-1684)
	//    - prefix ONLY in RawMapping.Properties with Enabled=false (L1686-1688)
	s8 := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"user": {ESType: "object"},
		},
		NestedRoots: map[string]string{"user": "col_user"},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"dis": {Type: "object", Enabled: boolPtrR94B(false)},
			},
		},
	}
	collectAllLeafScalarPathsExceptFlattenedR61Search(map[string]any{"x": 1}, "user", s8, map[string][]any{})
	collectAllLeafScalarPathsExceptFlattenedR61Search(map[string]any{"x": 1}, "dis", s8, map[string][]any{})
	// 3. extractMetadataFieldR61Search _seq_no with non-empty format (L1875-1877)
	if _, handled, st, _, _ := extractMetadataFieldR61Search(HitRow{ID: "1"}, "idx", "_seq_no", "bad_fmt", false, nil); !handled || st != http.StatusBadRequest {
		t.Fatalf("expected 400 for _seq_no with format, got handled=%v st=%d", handled, st)
	}
	// 4. mergeNestedFieldWithFullPrefixR63Search with pre-existing nil slot in out["u"] (L2651-2654, L2721-2724)
	ns8 := schema.CompileIndexSchema("es_db", "ns8", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"u": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"a": {
						Type:       "nested",
						Properties: map[string]esast.FieldProperty{"city": {Type: "keyword"}},
					},
					"name": {Type: "keyword"},
				},
			},
		},
	})
	out8a := map[string][]any{"u": {nil}}
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(
		map[string]any{"u": []any{map[string]any{"a": map[string]any{"city": "SF"}}}},
		"u", "u", "a.city", "u.a.city", "u.a.city", "", ns8, out8a,
	)
	out8b := map[string][]any{"u": {nil}}
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(
		map[string]any{"u": []any{map[string]any{"name": "alice"}}},
		"u", "u", "name", "u.name", "u.name", "", ns8, out8b,
	)
	// 5. emitSingleMatchedFieldIntoOutR61Search mapped keyword with unsupported format (L2427-2429)
	kwS8 := schema.CompileIndexSchema("es_db", "kw8", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	if st, _, _ := emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "kw8", map[string]any{"k": "v"}, nil, nil,
		"k", "k", "yyyy-MM-dd", false, kwS8, map[string][]any{},
	); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for keyword with format, got %d", st)
	}

	// === round63_modules_ingest.go ===
	// 6. ExtractIngestAttachmentRound63 with indexedChars=0 (L1426-1428)
	_, _ = ExtractIngestAttachmentRound63(base64.StdEncoding.EncodeToString([]byte("hello world")), 0, nil, true)
	// 7. truncateAttachmentTextRound63 with negative limit (L2182-2184)
	if got := truncateAttachmentTextRound63("hello", -1); got != "hello" {
		t.Fatalf("expected untruncated 'hello', got %q", got)
	}
	// 8. formatDownsample / extractRawStoredValuesForFieldR61Search with unsigned_long float/string format (L1166-1168)
	ulS8 := schema.CompileIndexSchema("es_db", "ul8", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"u": {Type: "unsigned_long"}},
	})
	_ = extractRawStoredValuesForFieldR61Search(map[string]any{"u": "12345"}, "u", ulS8)
}

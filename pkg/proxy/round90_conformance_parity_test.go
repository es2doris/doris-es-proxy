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
	"math"
	"regexp"
	"testing"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound90Parity_GeoShapeCircleAndCartesian(t *testing.T) {
	t.Parallel()

	// Circle INTERSECTS / WITHIN / CONTAINS / DISJOINT.
	geoSc := schema.CompileIndexSchema("es_r90_geo", "places", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc": {Type: "geo_shape"},
		},
	})
	docIn := map[string]any{"loc": map[string]any{"type": "point", "coordinates": []any{-73.985, 40.748}}}
	docOut := map[string]any{"loc": map[string]any{"type": "point", "coordinates": []any{-75.0, 41.0}}}
	circle := map[string]any{"type": "circle", "coordinates": []any{-73.985, 40.748}, "radius": "5km"}

	if !evalDocGeoShapeQueryR64(geoSc, docIn, &esast.GeoShapeQuery{Field: "loc", Relation: "INTERSECTS", Shape: circle}) {
		t.Fatal("expected docIn to INTERSECT circle")
	}
	if !evalDocGeoShapeQueryR64(geoSc, docIn, &esast.GeoShapeQuery{Field: "loc", Relation: "WITHIN", Shape: circle}) {
		t.Fatal("expected docIn to be WITHIN circle")
	}
	if evalDocGeoShapeQueryR64(geoSc, docOut, &esast.GeoShapeQuery{Field: "loc", Relation: "INTERSECTS", Shape: circle}) {
		t.Fatal("expected docOut NOT to INTERSECT circle")
	}
	if !evalDocGeoShapeQueryR64(geoSc, docOut, &esast.GeoShapeQuery{Field: "loc", Relation: "DISJOINT", Shape: circle}) {
		t.Fatal("expected docOut to be DISJOINT from circle")
	}

	// Cartesian shape outside [-90,90]x[-180,180] must not be clamped.
	cartSc := schema.CompileIndexSchema("es_r90_geo", "canvas", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"geom": {Type: "shape"},
		},
	})
	docCart := map[string]any{"geom": "POINT (500 500)"}
	envHit := map[string]any{"type": "envelope", "coordinates": []any{[]any{400.0, 600.0}, []any{600.0, 400.0}}}
	envMiss := map[string]any{"type": "envelope", "coordinates": []any{[]any{0.0, 200.0}, []any{200.0, 0.0}}}
	if !evalDocGeoShapeQueryR64(cartSc, docCart, &esast.GeoShapeQuery{Field: "geom", Relation: "WITHIN", Shape: envHit}) {
		t.Fatal("expected Cartesian POINT(500 500) WITHIN [400..600]")
	}
	if evalDocGeoShapeQueryR64(cartSc, docCart, &esast.GeoShapeQuery{Field: "geom", Relation: "WITHIN", Shape: envMiss}) {
		t.Fatal("expected Cartesian POINT(500 500) NOT WITHIN [0..200]")
	}
}

func TestRound90Parity_GeoJSONPointAnd3DWKT(t *testing.T) {
	t.Parallel()

	lat, lon, ok := parseGeoPointLatLon(map[string]any{
		"type":        "Point",
		"coordinates": []any{-73.98, 40.75, 12.0},
	})
	if !ok || math.Abs(lat-40.75) > 1e-9 || math.Abs(lon-(-73.98)) > 1e-9 {
		t.Fatalf("GeoJSON Point failed: (%v, %v, %v)", lat, lon, ok)
	}
	lat2, lon2, ok2 := parseGeoPointLatLon("POINT Z (-73.98 40.75 10)")
	if !ok2 || math.Abs(lat2-40.75) > 1e-9 || math.Abs(lon2-(-73.98)) > 1e-9 {
		t.Fatalf("3D WKT POINT Z failed: (%v, %v, %v)", lat2, lon2, ok2)
	}
}

func TestRound90Parity_SQLLocateReplaceFloorCeil(t *testing.T) {
	t.Parallel()

	if got := evalSQLScalarFunc("LOCATE", []any{"bar", "foobar"}); got != int64(4) {
		t.Fatalf("SQL LOCATE('bar','foobar') = %#v, want 4", got)
	}
	if got := evalSQLScalarFunc("REPLACE", []any{"a.b.c", ".", "_"}); got != "a_b_c" {
		t.Fatalf("SQL REPLACE('a.b.c','.','_') = %#v, want 'a_b_c'", got)
	}
	if got := evalSQLScalarFunc("REPLACE", []any{"a.b.c", nil, "_"}); got != nil {
		t.Fatalf("SQL REPLACE with NULL arg = %#v, want nil", got)
	}
	if got := evalSQLScalarFunc("FLOOR", []any{math.NaN()}); got != nil {
		t.Fatalf("SQL FLOOR(NaN) = %#v, want nil", got)
	}
	if got := evalSQLScalarFunc("CEIL", []any{math.Inf(1)}); got != nil {
		t.Fatalf("SQL CEIL(+Inf) = %#v, want nil", got)
	}
}

func TestRound90Parity_HighlightRuneWindow(t *testing.T) {
	t.Parallel()

	text := "一二三四五六七八九十甲乙丙丁戊己庚辛壬癸子丑寅卯"
	snips := buildHighlightedFieldSnippetsWithMaxOffset([]string{text}, regexp.MustCompile("甲乙"), "<em>", "</em>", false, 12, 1, 0, -1)
	if len(snips) != 1 {
		t.Fatalf("expected 1 snippet, got %v", snips)
	}
	plain := snips[0]
	for _, tag := range []string{"<em>", "</em>"} {
		for len(plain) > 0 {
			i := indexOfStrR90(plain, tag)
			if i < 0 {
				break
			}
			plain = plain[:i] + plain[i+len(tag):]
		}
	}
	if got := utf8.RuneCountInString(plain); got < 12 {
		t.Fatalf("expected >= 12 runes in highlight fragment, got %d (%q)", got, plain)
	}
}

func indexOfStrR90(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

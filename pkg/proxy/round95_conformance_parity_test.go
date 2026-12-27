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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound95_Conformance_SpatialHoleContainmentBoxAndWKTBBox(t *testing.T) {
	t.Parallel()
	// Antimeridian WKT BBOX preserves leftLon > rightLon.
	top, left, bot, right, ok := parseWKTBBoxCoordsR64("BBOX (170, -170, 10, -10)")
	if !ok || left != 170 || right != -170 || top != 10 || bot != -10 {
		t.Fatalf("antimeridian BBOX inverted: ok=%v top=%v left=%v bot=%v right=%v", ok, top, left, bot, right)
	}
	// parsedGeomR64.toWKT() emits standard BBOX(minLon, maxLon, maxLat, minLat).
	envWKT := (parsedGeomR64{kind: geomEnvelopeR64, topLat: 20, leftLon: -10, botLat: -20, rightLon: 10}).toWKT()
	if envWKT != "BBOX (-10.0, 10.0, 20.0, -20.0)" {
		t.Fatalf("unexpected WKT BBOX order: %s", envWKT)
	}

	// Polygon with hole self-containment & hole-adjacent containment.
	idxSchema := schema.CompileIndexSchema("es_db", "r95_sp", nil)
	polyWKT := "POLYGON ((0 0, 10 0, 10 10, 0 10, 0 0), (4 4, 6 4, 6 6, 4 6, 4 4))"
	holeWKT := "POLYGON ((4 4, 6 4, 6 6, 4 6, 4 4))"
	adjWKT := "POLYGON ((0 0, 4 0, 4 10, 0 10, 0 0))"
	makeGSQ := func(shape, rel string) *esast.GeoShapeQuery {
		var gsq esast.GeoShapeQuery
		raw, _ := json.Marshal(map[string]any{"g": map[string]any{"shape": shape, "relation": rel}})
		if err := json.Unmarshal(raw, &gsq); err != nil {
			t.Fatalf("unmarshal GeoShapeQuery: %v", err)
		}
		return &gsq
	}
	if !evalDocGeoShapeQueryR64(idxSchema, map[string]any{"g": polyWKT}, makeGSQ(polyWKT, "within")) ||
		!evalDocGeoShapeQueryR64(idxSchema, map[string]any{"g": polyWKT}, makeGSQ(polyWKT, "contains")) {
		t.Fatalf("polygon with hole must satisfy self within/contains")
	}
	if evalDocGeoShapeQueryR64(idxSchema, map[string]any{"g": holeWKT}, makeGSQ(polyWKT, "within")) {
		t.Fatalf("hole interior polygon must NOT be within polygon-with-hole")
	}
	if !evalDocGeoShapeQueryR64(idxSchema, map[string]any{"g": adjWKT}, makeGSQ(polyWKT, "within")) {
		t.Fatalf("hole-boundary-adjacent polygon must be within polygon-with-hole")
	}

	// U-shaped hole peninsula intersects interior bounding box [2,8]x[2,8].
	uPoly := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{0, 0}, {0, 10}, {10, 10}, {10, 0}, {0, 0}},
		holes: [][][2]float64{{{1, 1}, {1, 9}, {9, 9}, {9, 1}, {6, 1}, {6, 4}, {4, 4}, {4, 1}, {1, 1}}},
	}
	if !geomIntersectsSimpleBoxGeoR92(uPoly, 8, 2, 2, 8, true) {
		t.Fatalf("expected U-shaped hole peninsula to intersect bounding box [2,8]x[2,8]")
	}
}

func TestRound95_Conformance_ESQLKeysOverflowNaNSubstringAndPPLTopHead(t *testing.T) {
	t.Parallel()
	// ES|QL SUBSTRING negative start < -len returns "".
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"abcdef", int64(-10), int64(3)}); !ok || v != "" {
		t.Fatalf("expected SUBSTRING('abcdef', -10, 3) == '', got %#v (ok=%v)", v, ok)
	}
	// ES|QL MV_SUM int64 overflow promotes to float64 without wrapping.
	if v, ok := evalESQLFuncRound57("MV_SUM", []any{[]any{int64(math.MaxInt64), int64(1)}}); !ok {
		t.Fatalf("expected MV_SUM ok")
	} else if iv, isInt := v.(int64); isInt && iv < 0 {
		t.Fatalf("MV_SUM wrapped to negative int64: %d", iv)
	}
	// ES|QL MOD NaN/Inf returns nil.
	if v, ok := evalESQLFuncRound57("MOD", []any{math.Inf(1), 2.0}); !ok || v != nil {
		t.Fatalf("expected MOD(Inf, 2) == nil, got %#v", v)
	}
	// parseESQLDateTime supports json.Number.
	if _, ok := parseESQLDateTime(json.Number("1700000000000")); !ok {
		t.Fatalf("expected parseESQLDateTime to parse json.Number")
	}

	// End-to-end ES|QL STATS BY collision, DEDUP collision, SUM overflow, and PPL top ... by ... | head.
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	for _, doc := range []string{
		`{"a":"x|string:y","b":"z","x":9223372036854775807}`,
		`{"a":"x","b":"y|string:z","x":1}`,
		`{"a":"foo bar","b":"baz","x":0}`,
		`{"a":"foo","b":"bar baz","x":0}`,
	} {
		if rec := do(http.MethodPost, "/r95_esql/_doc?refresh=true", doc); rec.Code != http.StatusCreated {
			t.Fatalf("index doc: %d %s", rec.Code, rec.Body.String())
		}
	}
	statsRec := do(http.MethodPost, "/_query", `{"query":"FROM r95_esql | STATS c = COUNT(*) BY a, b"}`)
	if statsRec.Code != http.StatusOK {
		t.Fatalf("STATS BY failed: %d %s", statsRec.Code, statsRec.Body.String())
	}
	var statsObj map[string]any
	_ = json.Unmarshal(statsRec.Body.Bytes(), &statsObj)
	if vals, _ := statsObj["values"].([]any); len(vals) != 4 {
		t.Fatalf("expected 4 distinct STATS BY buckets (no delimiter collision), got %d body=%s", len(vals), statsRec.Body.String())
	}
	dedupRec := do(http.MethodPost, "/_query", `{"query":"FROM r95_esql | DEDUP a, b"}`)
	var dedupObj map[string]any
	_ = json.Unmarshal(dedupRec.Body.Bytes(), &dedupObj)
	if vals, _ := dedupObj["values"].([]any); len(vals) != 4 {
		t.Fatalf("expected 4 distinct DEDUP rows (no space-join collision), got %d body=%s", len(vals), dedupRec.Body.String())
	}
	sumRec := do(http.MethodPost, "/_query", `{"query":"FROM r95_esql | STATS s = SUM(x)"}`)
	if strings.Contains(sumRec.Body.String(), "-9223372036854775808") {
		t.Fatalf("ES|QL STATS SUM wrapped int64: %s", sumRec.Body.String())
	}

	// PPL `top 2 status by region | head 3`.
	for _, doc := range []string{
		`{"region":"r1","status":"200"}`, `{"region":"r1","status":"200"}`,
		`{"region":"r1","status":"404"}`, `{"region":"r1","status":"500"}`,
		`{"region":"r2","status":"200"}`, `{"region":"r2","status":"404"}`,
		`{"region":"r2","status":"500"}`,
		`{"region":"r3","status":"200"}`,
	} {
		if rec := do(http.MethodPost, "/r95_ppl/_doc?refresh=true", doc); rec.Code != http.StatusCreated {
			t.Fatalf("index ppl doc: %d %s", rec.Code, rec.Body.String())
		}
	}
	pplRec := do(http.MethodPost, "/_plugins/_ppl", `{"query":"source=r95_ppl | top 2 status by region | head 3"}`)
	if pplRec.Code != http.StatusOK {
		t.Fatalf("PPL failed: %d %s", pplRec.Code, pplRec.Body.String())
	}
	var pplObj map[string]any
	_ = json.Unmarshal(pplRec.Body.Bytes(), &pplObj)
	if rows, _ := pplObj["datarows"].([]any); len(rows) != 3 {
		t.Fatalf("expected 3 rows from top 2 by region | head 3, got %d body=%s", len(rows), pplRec.Body.String())
	}
}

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
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound94_Parity_SpatialHoleEdgesAndGeoBox(t *testing.T) {
	t.Parallel()
	polyWithHole := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{0, 0}, {0, 10}, {10, 10}, {10, 0}},
		holes: [][][2]float64{{{2, 2}, {2, 8}, {8, 8}, {8, 2}}},
	}
	// Line strictly inside hole does not intersect polygon.
	lineInHole := parsedGeomR64{
		kind: geomLineR64,
		line: [][2]float64{{4, 4}, {6, 6}},
	}
	if geomIntersectsQueryShapeGeoR94(lineInHole, polyWithHole, true) {
		t.Fatalf("expected line strictly inside hole not to intersect polygon")
	}
	if geomIntersectsQueryShapeGeoR94(polyWithHole, lineInHole, true) {
		t.Fatalf("expected polygon not to intersect line strictly inside hole")
	}
	// Line touching hole boundary intersects polygon.
	lineTouchHole := parsedGeomR64{
		kind: geomLineR64,
		line: [][2]float64{{4, 2}, {6, 5}},
	}
	if !geomIntersectsQueryShapeGeoR94(lineTouchHole, polyWithHole, true) {
		t.Fatalf("expected line touching hole edge to intersect polygon")
	}
	if !geomIntersectsQueryShapeGeoR94(polyWithHole, lineTouchHole, true) {
		t.Fatalf("expected polygon to intersect line touching hole edge")
	}
	// Smaller polygon strictly inside hole does not intersect outer polygon.
	polyInHole := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{3, 3}, {3, 7}, {7, 7}, {7, 3}},
	}
	if geomIntersectsQueryShapeGeoR94(polyInHole, polyWithHole, true) {
		t.Fatalf("expected polygon strictly inside hole not to intersect outer polygon")
	}
	// Polygon touching hole boundary intersects outer polygon.
	polyTouchHole := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{3, 2}, {3, 7}, {7, 7}, {7, 2}},
	}
	if !geomIntersectsQueryShapeGeoR94(polyTouchHole, polyWithHole, true) {
		t.Fatalf("expected polygon touching hole boundary to intersect outer polygon")
	}
}

func TestRound94_Parity_CheckedInt64Helpers(t *testing.T) {
	t.Parallel()
	if _, ok := checkedAddInt64R94(math.MaxInt64, 1); ok {
		t.Fatalf("expected MaxInt64+1 overflow")
	}
	if _, ok := checkedAddInt64R94(math.MinInt64, -1); ok {
		t.Fatalf("expected MinInt64-1 overflow")
	}
	if _, ok := checkedSubInt64R94(math.MinInt64, 1); ok {
		t.Fatalf("expected MinInt64-1 sub overflow")
	}
	if _, ok := checkedMulInt64R94(math.MaxInt64, 2); ok {
		t.Fatalf("expected MaxInt64*2 overflow")
	}
	if _, ok := checkedMulInt64R94(math.MinInt64, -1); ok {
		t.Fatalf("expected MinInt64*-1 overflow")
	}
	if got, ok := checkedMulInt64R94(0, math.MinInt64); !ok || got != 0 {
		t.Fatalf("expected 0*MinInt64 == 0, got %d %v", got, ok)
	}
}

func TestRound94_Parity_PPLPerGroupTopRareAndNegativeLimit(t *testing.T) {
	t.Parallel()
	esql, meta, err := translateOpenSearchPPLToESQLWithMetaR94("source=logs | top 2 status by host")
	if err != nil {
		t.Fatalf("unexpected PPL translate error: %v", err)
	}
	if meta.limit != 2 || len(meta.byCols) != 1 || meta.byCols[0] != "host" {
		t.Fatalf("unexpected per-group meta: %+v esql=%s", meta, esql)
	}
	if _, _, err := translateOpenSearchPPLToESQLWithMetaR94("source=logs | top 0 status"); err == nil {
		t.Fatalf("expected top 0 rejected")
	}
	if _, _, err := translateOpenSearchPPLToESQLWithMetaR94("source=logs | rare -1 status"); err == nil {
		t.Fatalf("expected rare -1 rejected")
	}

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	docs := []string{
		`{"host":"h1","status":"200"}`,
		`{"host":"h1","status":"200"}`,
		`{"host":"h1","status":"404"}`,
		`{"host":"h1","status":"500"}`,
		`{"host":"h2","status":"200"}`,
		`{"host":"h2","status":"503"}`,
		`{"host":"h2","status":"503"}`,
	}
	for i, d := range docs {
		if rec := do(http.MethodPut, "/ppl_logs/_doc/"+string(rune('1'+i))+"?refresh=true", d); rec.Code != http.StatusCreated {
			t.Fatalf("seed doc %d failed: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	rec := do(http.MethodPost, "/_plugins/_ppl", `{"query":"source=ppl_logs | top 1 status by host"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "h1") || !strings.Contains(rec.Body.String(), "h2") {
		t.Fatalf("expected per-group top 1 rows for h1 and h2, got %d %s", rec.Code, rec.Body.String())
	}
}

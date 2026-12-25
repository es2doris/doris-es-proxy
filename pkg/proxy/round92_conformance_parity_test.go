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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound92Parity_ESQLDateTruncSQLCastAndPPLFillNull(t *testing.T) {
	t.Parallel()

	// DATE_TRUNC overflow, zero multiplier, and Unix-epoch anchoring.
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"72057594037927936 days", "2026-01-01T00:00:00Z"}); !ok || v != nil {
		t.Fatalf("expected nil on DATE_TRUNC overflow, got (%#v, %v)", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"0 days", "2026-01-01T00:00:00Z"}); !ok || v != nil {
		t.Fatalf("expected nil on DATE_TRUNC 0 days, got (%#v, %v)", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"3 years", "1970-05-15T00:00:00Z"}); !ok || v != "1970-01-01T00:00:00.000Z" {
		t.Fatalf("expected 1970-01-01T00:00:00.000Z for 3 years, got (%#v, %v)", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"3 quarters", "1970-10-15T00:00:00Z"}); !ok || v != "1970-10-01T00:00:00.000Z" {
		t.Fatalf("expected 1970-10-01T00:00:00.000Z for 3 quarters, got (%#v, %v)", v, ok)
	}

	// ES|QL TO_INTEGER / TO_DOUBLE / ABS NaN/Inf/MinInt64 guards.
	if v := evalESQLFunc("TO_INTEGER", []any{"NaN"}); v != nil {
		t.Fatalf("expected nil for TO_INTEGER(NaN), got %#v", v)
	}
	if v := evalESQLFunc("TO_DOUBLE", []any{"Infinity"}); v != nil {
		t.Fatalf("expected nil for TO_DOUBLE(Infinity), got %#v", v)
	}
	if v := evalESQLFunc("ABS", []any{int64(-9223372036854775808)}); v != nil {
		t.Fatalf("expected nil for ABS(MinInt64), got %#v", v)
	}

	// SQL CAST NaN/Infinity guards.
	if v := evalSQLCastValueR75("NaN", "BIGINT"); v != nil {
		t.Fatalf("expected nil for SQL CAST(NaN AS BIGINT), got %#v", v)
	}
	if v := evalSQLCastValueR75("Infinity", "DOUBLE"); v != nil {
		t.Fatalf("expected nil for SQL CAST(Infinity AS DOUBLE), got %#v", v)
	}

	// PPL fillnull inf must be quoted as string literal.
	esql, err := translatePPLFillNullStageR75("value=inf label")
	if err != nil || !strings.Contains(esql, `"inf"`) {
		t.Fatalf("expected quoted \"inf\" in fillnull translation, got %q (err=%v)", esql, err)
	}
}

func TestRound92Parity_ExtendedStatsSingleDocNullAndSpatialAndExplainScriptScoreMin(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r92_par", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	do := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	if code, body := do(http.MethodPut, "/es_idx/_doc/1?refresh=true", `{"g":"one","v":10}`); code != http.StatusCreated {
		t.Fatalf("seed 1 failed: %d %s", code, body)
	}
	code, raw := do(http.MethodPost, "/es_idx/_search", `{"size":0,"aggs":{"es":{"extended_stats":{"field":"v"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("extended_stats failed: %d %s", code, raw)
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatal(err)
	}
	esObj := resp["aggregations"].(map[string]any)["es"].(map[string]any)
	if esObj["variance_sampling"] != nil || esObj["std_deviation_sampling"] != nil {
		t.Fatalf("expected null sampling stats for count==1, got %+v", esObj)
	}
	bounds := esObj["std_deviation_bounds"].(map[string]any)
	if bounds["upper_sampling"] != nil || bounds["lower_sampling"] != nil {
		t.Fatalf("expected null sampling bounds for count==1, got %+v", bounds)
	}

	// Self-equal polygon CONTAINS & WITHIN.
	var polyShape map[string]any
	if err := json.Unmarshal([]byte(`{"type":"polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]]]}`), &polyShape); err != nil {
		t.Fatal(err)
	}
	if !evalDocGeoShapeQueryR64(nil, map[string]any{"g": polyShape}, &esast.GeoShapeQuery{Field: "g", Relation: "contains", Shape: polyShape}) {
		t.Fatal("expected polygon to CONTAINS itself")
	}
	if !evalDocGeoShapeQueryR64(nil, map[string]any{"g": polyShape}, &esast.GeoShapeQuery{Field: "g", Relation: "within", Shape: polyShape}) {
		t.Fatal("expected polygon to be WITHIN itself")
	}
	// Cartesian circle bounding box.
	circle := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{5, 5}, radiusMeters: 2}
	if !geomIntersectsBoxGeoR92(circle, 8, 6, 6, 8, false) {
		t.Fatal("expected Cartesian circle (5,5) r=2 to intersect box [6,6]..[8,8]")
	}
	if geomIntersectsBoxGeoR92(circle, 8, 6, 6, 8, true) {
		t.Fatal("expected geographic circle (5,5) r=2m NOT to intersect box [6,6]..[8,8]")
	}

	// Explain script_score with min_score > script score flips matched=false (covers features.go:4249-4253).
	if code, body := do(http.MethodPost, "/es_idx/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":10.0}}}`); code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
		t.Fatalf("expected _explain matched:false for script_score min_score, got %d %s", code, body)
	}
}

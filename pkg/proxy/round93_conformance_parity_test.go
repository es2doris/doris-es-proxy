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
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound93Parity_ESQLDateTruncFormatRoundBucketValuesAndSQLInf(t *testing.T) {
	t.Parallel()

	// DATE_TRUNC second overflow & week bounds return null (no panic).
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"2305843009213693952 seconds", "2024-01-01T00:00:00Z"}); !ok || v != nil {
		t.Fatalf("expected nil for huge seconds DATE_TRUNC, got %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"1000000000000000000 weeks", "1960-01-01T00:00:00Z"}); !ok || v != nil {
		t.Fatalf("expected nil for huge weeks DATE_TRUNC, got %v %v", v, ok)
	}
	// Single-arg DATE_FORMAT(date).
	if v, ok := evalESQLFuncRound57("DATE_FORMAT", []any{"2024-07-15T14:30:00Z"}); !ok || v != "2024-07-15T14:30:00.000Z" {
		t.Fatalf("unexpected single-arg DATE_FORMAT: %v %v", v, ok)
	}
	// ROUND(MaxInt64, -1) -> nil, ROUND(1e200, 200) -> 1e200.
	if v := evalESQLFunc("ROUND", []any{int64(math.MaxInt64), int64(-1)}); v != nil {
		t.Fatalf("expected nil for ROUND(MaxInt64, -1), got %v", v)
	}
	if v := evalESQLFunc("ROUND", []any{1e200, int64(200)}); v != 1e200 {
		t.Fatalf("expected 1e200 for ROUND(1e200, 200), got %v", v)
	}
	// BUCKET(MinInt64, 10) -> nil.
	if v, ok := evalBucketOrHistogramR74([]any{int64(math.MinInt64), int64(10)}); !ok || v != nil {
		t.Fatalf("expected nil for BUCKET(MinInt64, 10), got %v %v", v, ok)
	}
	// ES|QL float overflow -> nil.
	if v := evalESQLArith("*", 1e308, 10.0); v != nil {
		t.Fatalf("expected nil for 1e308*10 overflow, got %v", v)
	}
	// STATS VALUES canonical dedup & null on all-null group.
	grp := []map[string]any{{"v": int64(1)}, {"v": float64(1.0)}, {"v": nil}}
	vals, _ := computeESQLAggregate("VALUES", "v", grp)
	if sl, ok := vals.([]any); !ok || len(sl) != 1 {
		t.Fatalf("expected 1 deduplicated element in VALUES, got %#v", vals)
	}
	nullVals, _ := computeESQLAggregate("VALUES", "v", []map[string]any{{"v": nil}})
	if nullVals != nil {
		t.Fatalf("expected nil for all-null VALUES group, got %#v", nullVals)
	}

	// SQL float overflow returns valid JSON null.
	srv := NewServer("es_r93_par", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	req := httptest.NewRequest(http.MethodPost, "/_sql", strings.NewReader(`{"query":"SELECT 1e308 * 10 AS ov"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "[null]") {
		t.Fatalf("expected 200 [null] from SQL overflow, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound93Parity_SpatialDatelineLineContains_AutoDateDST_And_MovingFnNaN(t *testing.T) {
	t.Parallel()

	// Dateline-crossing envelope intersects [175..179, -5..5].
	dlEnv := parsedGeomR64{kind: geomEnvelopeR64, topLat: 10, botLat: -10, leftLon: 170, rightLon: -170}
	if !geomIntersectsSimpleBoxGeoR92(dlEnv, 5, 175, -5, 179, true) {
		t.Fatal("expected dateline-crossing envelope to intersect [175..179, -5..5]")
	}
	// LineString CONTAINS point and sub-linestring.
	var ls, pt, subLS map[string]any
	_ = json.Unmarshal([]byte(`{"type":"linestring","coordinates":[[0,0],[10,0]]}`), &ls)
	_ = json.Unmarshal([]byte(`{"type":"point","coordinates":[5,0]}`), &pt)
	_ = json.Unmarshal([]byte(`{"type":"linestring","coordinates":[[2,0],[8,0]]}`), &subLS)
	if !evalDocGeoShapeQueryR64(nil, map[string]any{"g": ls}, &esast.GeoShapeQuery{Field: "g", Relation: "contains", Shape: pt}) {
		t.Fatal("expected LineString to CONTAINS midpoint Point")
	}
	if !evalDocGeoShapeQueryR64(nil, map[string]any{"g": ls}, &esast.GeoShapeQuery{Field: "g", Relation: "contains", Shape: subLS}) {
		t.Fatal("expected LineString to CONTAINS collinear sub-LineString")
	}

	// auto_date_histogram wall-clock stepping across America/New_York DST spring-forward.
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("LoadLocation failed: %v", err)
	}
	cand := autoDateIntervalR62Search{fixedMs: 86400000}
	d1 := time.Date(2024, 3, 10, 0, 0, 0, 0, ny).UnixMilli()
	d2 := stepAutoDateCandMillisR62Search(d1, cand, ny)
	if t2 := time.UnixMilli(d2).In(ny); t2.Hour() != 0 || t2.Day() != 11 {
		t.Fatalf("expected 2024-03-11 00:00 EDT after DST step, got %s", t2)
	}

	// Sub-day Asia/Kolkata alignment.
	ist := time.FixedZone("IST", 5*3600+1800)
	hCand := autoDateIntervalR62Search{fixedMs: 3600000}
	sample := time.Date(2024, 3, 10, 0, 45, 0, 0, ist).UnixMilli()
	floored := floorAutoDateCandMillisR62Search(sample, hCand, ist)
	if tf := time.UnixMilli(floored).In(ist); tf.Hour() != 0 || tf.Minute() != 0 {
		t.Fatalf("expected 00:00 IST floor, got %s", tf)
	}

	// MovingFunctions rejects NaN alpha/beta/gamma and non-finite period.
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"values", "params.a"}, []float64{1.0, 2.0}, map[string]any{"a": math.NaN()}); err == nil {
		t.Fatal("expected ewma to reject NaN alpha")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values", "0.5", "params.b"}, []float64{1.0, 2.0}, map[string]any{"b": math.NaN()}); err == nil {
		t.Fatal("expected holt to reject NaN beta")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values", "0.5", "0.5", "1.5", "2", "false"}, []float64{1.0, 2.0}, nil); err == nil {
		t.Fatal("expected holtWinters to reject gamma > 1.0")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values", "0.5", "0.5", "0.5", "params.p", "false"}, []float64{1.0, 2.0}, map[string]any{"p": math.NaN()}); err == nil {
		t.Fatal("expected holtWinters to reject NaN period")
	}
}

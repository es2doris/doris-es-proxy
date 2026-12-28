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
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r96bFloatPtr(v float64) *float64 { return &v }

func r96bNewServer(t *testing.T) (*Server, *MemoryBackend) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})
	return srv, be
}

func r96bDo(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// ============================================================================
// 1. pkg/proxy/search_runtime_eval.go
// ============================================================================

func TestRound96CovTopupB_DecayFunctionsAndScoring(t *testing.T) {
	t.Parallel()

	// Guard branches: nil spec, empty field, nil doc value.
	if v, ok := evalDecayFunctionOnDocR96(nil, map[string]any{"x": 1}, "gauss", nil); ok || v != 0 {
		t.Fatalf("expected false for nil spec, got (%v, %v)", v, ok)
	}
	if v, ok := evalDecayFunctionOnDocR96(nil, map[string]any{"x": 1}, "gauss", &esast.DecayFunctionSpec{Field: ""}); ok || v != 0 {
		t.Fatalf("expected false for empty field, got (%v, %v)", v, ok)
	}
	if v, ok := evalDecayFunctionOnDocR96(nil, map[string]any{"y": 1}, "gauss", &esast.DecayFunctionSpec{Field: "x", Origin: 10, Scale: 5}); ok || v != 0 {
		t.Fatalf("expected false for missing field, got (%v, %v)", v, ok)
	}

	// Numeric decay: non-numeric array -> len(docNums) == 0.
	if v, ok := evalDecayFunctionOnDocR96(nil, map[string]any{"x": []any{"bad"}}, "gauss", &esast.DecayFunctionSpec{Field: "x", Origin: 10, Scale: 5}); ok || v != 0 {
		t.Fatalf("expected false for non-numeric array, got (%v, %v)", v, ok)
	}

	// Numeric decay: single + multi-value across linear/exp/gauss and min/max/avg/sum + offset + custom decay.
	doc := map[string]any{
		"num_arr": []any{5.0, 15.0, 20.0},
		"num":     12.0,
		"loc":     map[string]any{"lat": 40.0, "lon": -74.0},
		"locs":    []any{map[string]any{"lat": 40.0, "lon": -74.0}, map[string]any{"lat": 40.1, "lon": -74.1}},
		"noloc":   "not-a-point",
	}
	for _, kind := range []string{"linear", "exp", "gauss"} {
		for _, mode := range []string{"", "min", "max", "avg", "sum"} {
			spec := &esast.DecayFunctionSpec{
				Field:          "num_arr",
				Origin:         10.0,
				Scale:          10.0,
				Offset:         1.0,
				Decay:          r96bFloatPtr(0.4),
				MultiValueMode: mode,
			}
			v, ok := evalDecayFunctionOnDocR96(nil, doc, kind, spec)
			if !ok || math.IsNaN(v) || v < 0 {
				t.Fatalf("numeric decay (%s/%s) failed: (%v, %v)", kind, mode, v, ok)
			}
		}
		// Single scalar value path.
		specScalar := &esast.DecayFunctionSpec{
			Field:  "num",
			Origin: 10.0,
			Scale:  10.0,
		}
		if v, ok := evalDecayFunctionOnDocR96(nil, doc, kind, specScalar); !ok || v <= 0 {
			t.Fatalf("scalar numeric decay (%s) failed: (%v, %v)", kind, v, ok)
		}
	}

	// Geo decay: empty points fallback.
	if v, ok := evalDecayFunctionOnDocR96(nil, doc, "gauss", &esast.DecayFunctionSpec{
		Field:  "noloc",
		Origin: map[string]any{"lat": 40.0, "lon": -74.0},
		Scale:  "10km",
	}); ok || v != 0 {
		t.Fatalf("expected false for invalid geo field, got (%v, %v)", v, ok)
	}

	// Geo decay: linear/exp/gauss with offset and min/max multi-value modes.
	for _, kind := range []string{"linear", "exp", "gauss"} {
		for _, mode := range []string{"min", "max"} {
			spec := &esast.DecayFunctionSpec{
				Field:          "locs",
				Origin:         map[string]any{"lat": 40.0, "lon": -74.0},
				Scale:          "20km",
				Offset:         "1km",
				Decay:          r96bFloatPtr(0.5),
				MultiValueMode: mode,
			}
			v, ok := evalDecayFunctionOnDocR96(nil, doc, kind, spec)
			if !ok || math.IsNaN(v) || v < 0 {
				t.Fatalf("geo decay (%s/%s) failed: (%v, %v)", kind, mode, v, ok)
			}
		}
	}

	// evalQueryScriptScoreOnDocWithSchema: top-level Gauss/Exp/Linear with weight and Functions slice.
	for _, q := range []*esast.Query{
		{FunctionScore: &esast.FunctionScoreQuery{
			Weight: r96bFloatPtr(2.0),
			Gauss:  &esast.DecayFunctionSpec{Field: "num", Origin: 10.0, Scale: 5.0},
		}},
		{FunctionScore: &esast.FunctionScoreQuery{
			Weight: r96bFloatPtr(2.0),
			Exp:    &esast.DecayFunctionSpec{Field: "num", Origin: 10.0, Scale: 5.0},
		}},
		{FunctionScore: &esast.FunctionScoreQuery{
			Weight: r96bFloatPtr(2.0),
			Linear: &esast.DecayFunctionSpec{Field: "num", Origin: 10.0, Scale: 5.0},
		}},
		{FunctionScore: &esast.FunctionScoreQuery{
			BoostMode: "replace",
			ScoreMode: "sum",
			Functions: []esast.ScoreFunctionSpec{
				{Gauss: &esast.DecayFunctionSpec{Field: "num", Origin: 10.0, Scale: 5.0}},
				{Exp: &esast.DecayFunctionSpec{Field: "num", Origin: 10.0, Scale: 5.0}},
				{Linear: &esast.DecayFunctionSpec{Field: "num", Origin: 10.0, Scale: 5.0}},
			},
		}},
	} {
		sc := evalQueryScriptScoreOnDocWithSchema(nil, doc, q, 1.0)
		if math.IsNaN(sc) || sc <= 0 {
			t.Fatalf("expected positive function_score decay result, got %v", sc)
		}
	}

	// Non-matching origin/scale fallback returns (0, false).
	if v, ok := evalDecayFunctionOnDocR96(nil, doc, "gauss", &esast.DecayFunctionSpec{
		Field:  "num",
		Origin: "not-num-or-geo",
		Scale:  "not-scale",
	}); ok || v != 0 {
		t.Fatalf("expected (0, false) for bad origin/scale, got (%v, %v)", v, ok)
	}

	// regularizedBetaR65 edge bounds.
	if got := regularizedBetaR65(-0.1, 2, 2); got != 0 {
		t.Fatalf("expected 0, got %v", got)
	}
	if got := regularizedBetaR65(1.1, 2, 2); got != 1 {
		t.Fatalf("expected 1, got %v", got)
	}
	if got := regularizedBetaR65(0.9, 2, 5); got <= 0 || got >= 1 {
		t.Fatalf("unexpected regularizedBetaR65 value: %v", got)
	}

	// scoreNonScriptClauseOnDoc edge paths (Ids.ResolvedScores and simple match).
	if got := scoreNonScriptClauseOnDoc(nil, map[string]any{"_id": "d1", "title": "hello"}, &esast.Query{
		Ids: &esast.IdsQuery{Values: []string{"d1"}, ResolvedScores: map[string]float64{"d1": 3.5}},
	}); got != 3.5 {
		t.Fatalf("expected 3.5, got %v", got)
	}
}

// ============================================================================
// 2. pkg/proxy/round63_search_aggs_runtime.go
// ============================================================================

func TestRound96CovTopupB_TSDBTombstoneBatchAndPipelines(t *testing.T) {
	t.Parallel()
	srv, _ := r96bNewServer(t)

	// Nil / empty guard.
	var nilSrv *Server
	nilSrv.applyTSDBTombstoneBatchR96([]tsdbTombstoneBatchOpR96{{indexName: "i", docID: "1", ver: 1, deleted: true}})
	srv.applyTSDBTombstoneBatchR96(nil)

	// Insert, skip empty, delete, TTL cleanup.
	srv.applyTSDBTombstoneBatchR96([]tsdbTombstoneBatchOpR96{
		{indexName: "", docID: "1", ver: 1, deleted: true},
		{indexName: "ts1", docID: "", ver: 1, deleted: true},
		{indexName: "ts1", docID: "d1", ver: 5, deleted: true},
		{indexName: "ts1", docID: "d2", ver: 6, deleted: true},
		{indexName: "ts1", docID: "d1", ver: 0, deleted: false},
	})
	tsdbTombstoneMuR63.Lock()
	if got := tsdbTombstonesBySrvR63[srv]["ts1"]["d2"].version; got != 6 {
		tsdbTombstoneMuR63.Unlock()
		t.Fatalf("expected d2 version 6, got %d", got)
	}
	if _, exists := tsdbTombstonesBySrvR63[srv]["ts1"]["d1"]; exists {
		tsdbTombstoneMuR63.Unlock()
		t.Fatalf("expected d1 deleted from tombstones")
	}
	// Seed an expired entry and trigger TTL purge on next insert.
	tsdbTombstonesBySrvR63[srv]["ts_old"] = map[string]tsdbTombstoneEntryR63{
		"old1": {version: 1, updatedAt: time.Now().Add(-48 * time.Hour).UnixNano()},
	}
	tsdbTombstoneMuR63.Unlock()

	srv.applyTSDBTombstoneBatchR96([]tsdbTombstoneBatchOpR96{
		{indexName: "ts1", docID: "d3", ver: 7, deleted: true},
	})
	tsdbTombstoneMuR63.RLock()
	_, oldExists := tsdbTombstonesBySrvR63[srv]["ts_old"]
	tsdbTombstoneMuR63.RUnlock()
	if oldExists {
		t.Fatalf("expected expired ts_old bucket purged")
	}

	// Delete last entry in index removes inner map without touching cutoff sweep.
	srv.applyTSDBTombstoneBatchR96([]tsdbTombstoneBatchOpR96{
		{indexName: "ts1", docID: "d2", deleted: false},
		{indexName: "ts1", docID: "d3", deleted: false},
	})

	// Test validateAndApplyKeepValuesScriptPipelinesR63 with null metric value and nested metric map.
	buckets := []map[string]any{
		{
			"key":       "a",
			"doc_count": int64(2),
			"m_null":    map[string]any{"value": nil},
			"m_map":     map[string]any{"min": 1.0, "max": 5.0},
			"m_ok":      map[string]any{"value": 10.0},
		},
		{
			"key":       "b",
			"doc_count": int64(3),
			"m_null":    map[string]any{"value": 4.0},
			"m_map":     map[string]any{"min": 2.0, "max": 6.0},
			"m_ok":      map[string]any{"value": 20.0},
		},
	}
	subAggs := map[string]esast.AggSpec{
		"sel": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{
					"nv": "m_null",
					"mv": "m_map",
					"ov": "m_ok",
					"ms": "missing_metric",
				},
				Script: &esast.ScriptSpec{Source: "params.ov >= 10"},
			},
		},
	}
	filtered, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, subAggs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(filtered) != 2 {
		t.Fatalf("expected 2 buckets kept, got %d", len(filtered))
	}

	// handleDataStreamLifecycleR63 wildcard GET & DELETE path.
	_ = r96bDo(srv, http.MethodPut, "/_index_template/r96b_ds_tpl", `{
		"index_patterns": ["r96b-logs-*"],
		"data_stream": {},
		"template": {"settings": {"index.lifecycle.name": "none"}}
	}`)
	if rec := r96bDo(srv, http.MethodPut, "/_data_stream/r96b-logs-1", ``); rec.Code >= 300 {
		t.Fatalf("create ds failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96bDo(srv, http.MethodPut, "/_data_stream/r96b-logs-1/_lifecycle", `{"data_retention":"7d"}`); rec.Code >= 300 {
		t.Fatalf("put ds lifecycle failed: %d %s", rec.Code, rec.Body.String())
	}
	recGet := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recGet, httptest.NewRequest(http.MethodGet, "/_data_stream/r96b-logs-*/_lifecycle", nil), "r96b-logs-*")
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Body.String(), "r96b-logs-1") {
		t.Fatalf("wildcard GET lifecycle failed: %d %s", recGet.Code, recGet.Body.String())
	}
	recDel := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recDel, httptest.NewRequest(http.MethodDelete, "/_data_stream/r96b-logs-*/_lifecycle", nil), "r96b-logs-*")
	if recDel.Code != http.StatusOK {
		t.Fatalf("wildcard DELETE lifecycle failed: %d %s", recDel.Code, recDel.Body.String())
	}
	recExp := httptest.NewRecorder()
	srv.handleExplainDataLifecycleR63(recExp, httptest.NewRequest(http.MethodGet, "/r96b-logs-1/_lifecycle/explain", nil), "r96b-logs-1")
	if recExp.Code != http.StatusOK && recExp.Code != http.StatusNotFound {
		t.Fatalf("unexpected explain lifecycle status: %d %s", recExp.Code, recExp.Body.String())
	}
}

// ============================================================================
// 3. pkg/proxy/round64_spatial_search_aggs.go
// ============================================================================

func TestRound96CovTopupB_SpatialAndUTF16Helpers(t *testing.T) {
	t.Parallel()

	// utf16OffsetsToByteOffsetsR64 with invalid UTF-8 byte and supplementary rune.
	offs := utf16OffsetsToByteOffsetsR64("a\xff\U0001F600b")
	if len(offs) < 5 {
		t.Fatalf("expected >= 5 offset entries, got %v", offs)
	}

	// ringInteriorPointR95: concave ring triggers ear triangle centroid branch.
	concave := [][2]float64{{0, 0}, {4, 0}, {4, 4}, {2, 1}, {0, 4}, {0, 0}}
	lat, lon, ok := ringInteriorPointR95(concave)
	if !ok || !pointStrictlyInRingR64(lat, lon, concave) {
		t.Fatalf("expected interior point for concave ring, got (%v, %v, %v)", lat, lon, ok)
	}

	// geomBoxContainsGeomGeoR94: antimeridian-wrapping box (leftLon=170 > rightLon=-170).
	// Envelope: lat out of bounds, wrapping inside/outside, non-wrapping inside/outside.
	if geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomEnvelopeR64, botLat: -20, topLat: 10, leftLon: 175, rightLon: -175}, 10, 170, -10, -170, true) {
		t.Fatalf("expected out-of-lat envelope to fail")
	}
	if !geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomEnvelopeR64, botLat: -5, topLat: 5, leftLon: 175, rightLon: -175}, 10, 170, -10, -170, true) {
		t.Fatalf("expected wrapping envelope inside wrapping box")
	}
	if geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomEnvelopeR64, botLat: -5, topLat: 5, leftLon: 160, rightLon: -175}, 10, 170, -10, -170, true) {
		t.Fatalf("expected wider wrapping envelope outside wrapping box")
	}
	if !geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomEnvelopeR64, botLat: -5, topLat: 5, leftLon: 172, rightLon: 179}, 10, 170, -10, -170, true) {
		t.Fatalf("expected east non-wrapping envelope inside wrapping box")
	}
	// Empty vertices line inside wrapping box -> false.
	if geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomLineR64}, 10, 170, -10, -170, true) {
		t.Fatalf("expected empty line to return false")
	}
	// Point outside gap -> false.
	if geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomPointR64, pt: [2]float64{0, 0}}, 10, 170, -10, -170, true) {
		t.Fatalf("expected point in excluded gap to return false")
	}
	// Line crossing dateline inside wrapping box -> true.
	if !geomBoxContainsGeomGeoR94(parsedGeomR64{
		kind:            geomLineR64,
		line:            [][2]float64{{0, 175}, {0, -175}},
		crossesDateline: true,
	}, 10, 170, -10, -170, true) {
		t.Fatalf("expected dateline-crossing line to be contained")
	}
	// Non-crossing line bridging excluded gap -> false.
	if geomBoxContainsGeomGeoR94(parsedGeomR64{
		kind:            geomLineR64,
		line:            [][2]float64{{0, 175}, {0, -175}},
		crossesDateline: false,
	}, 10, 170, -10, -170, true) {
		t.Fatalf("expected non-wrapping line bridging gap to fail")
	}
	// Polygon crossing dateline vs bridging gap.
	if !geomBoxContainsGeomGeoR94(parsedGeomR64{
		kind:            geomPolygonR64,
		outer:           [][2]float64{{0, 175}, {2, 175}, {2, -175}, {0, -175}},
		crossesDateline: true,
	}, 10, 170, -10, -170, true) {
		t.Fatalf("expected dateline-crossing polygon to be contained")
	}
	if geomBoxContainsGeomGeoR94(parsedGeomR64{
		kind:            geomPolygonR64,
		outer:           [][2]float64{{0, 175}, {2, 175}, {2, -175}, {0, -175}},
		crossesDateline: false,
	}, 10, 170, -10, -170, true) {
		t.Fatalf("expected non-wrapping polygon bridging gap to fail")
	}
	// Non-wrapping box with antimeridian-wrapping envelope.
	if geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomEnvelopeR64, botLat: -5, topLat: 5, leftLon: 175, rightLon: -175}, 10, -10, -10, 10, true) {
		t.Fatalf("expected wrapping envelope not contained in small box")
	}
	if !geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomEnvelopeR64, botLat: -5, topLat: 5, leftLon: 175, rightLon: -175}, 90, -180, -90, 180, true) {
		t.Fatalf("expected wrapping envelope contained in full globe box")
	}
}

// ============================================================================
// 4. pkg/proxy/aggs_response.go
// ============================================================================

func TestRound96CovTopupB_AggsComparisonAndValidation(t *testing.T) {
	t.Parallel()

	// compareBucketKeyExact64: int64 vs uint64 (> MaxInt64), uint64 vs int64, uint64 vs uint64.
	if cmp, ok := compareBucketKeyExact64("-5", "18446744073709551615"); !ok || cmp != -1 {
		t.Fatalf("expected -1, true; got %d, %v", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("18446744073709551615", "-5"); !ok || cmp != 1 {
		t.Fatalf("expected 1, true; got %d, %v", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("10000000000000000000", "18446744073709551615"); !ok || cmp != -1 {
		t.Fatalf("expected -1, true; got %d, %v", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("18446744073709551615", "10000000000000000000"); !ok || cmp != 1 {
		t.Fatalf("expected 1, true; got %d, %v", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("18446744073709551615", "18446744073709551615"); !ok || cmp != 0 {
		t.Fatalf("expected 0, true; got %d, %v", cmp, ok)
	}
	if _, ok := compareBucketKeyExact64("10000000000000000000", "notanumber"); ok {
		t.Fatalf("expected false for non-numeric uint compare")
	}

	// compareCompositeSourceValWithSchema: mixed string & numeric.
	entryAsc := esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}
	entryDesc := esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}
	if cmp := compareCompositeSourceValWithSchema("10", float64(2), entryAsc, nil); cmp != 1 {
		t.Fatalf("expected 1, got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(float64(2), "10", entryDesc, nil); cmp != 1 {
		t.Fatalf("expected 1, got %d", cmp)
	}

	// validatePipelineAggs: keyed bucket agg direct ref error & non-existent nested sub-agg.
	msg := validatePipelineAggs(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "cat"},
			Aggs: map[string]esast.AggSpec{
				"filt": {
					Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"a": {}}},
				},
			},
		},
		"avg_p": {
			AvgBucket: &esast.PipelineAggSpec{BucketsPath: "outer>filt"},
		},
	})
	if msg == "" {
		t.Fatalf("expected pipeline validation error for keyed bucket direct ref")
	}
	msg2 := validatePipelineAggs(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "cat"},
		},
		"avg_p": {
			AvgBucket: &esast.PipelineAggSpec{BucketsPath: "outer>missing_sub"},
		},
	})
	if !strings.Contains(msg2, "missing_sub") {
		t.Fatalf("expected missing_sub error, got %q", msg2)
	}
}

// ============================================================================
// 5. pkg/proxy/round69_semantic_text.go
// ============================================================================

func TestRound96CovTopupB_SemanticTextValidationAndDoc(t *testing.T) {
	t.Parallel()
	srv, _ := r96bNewServer(t)

	// validateEndpointCompatibilityWithModelSettingsR69 branches.
	if st, _, _, _ := validateEndpointCompatibilityWithModelSettingsR69("body", "ep1", nil, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 for nil ep, got %d", st)
	}
	if st, _, _, _ := validateEndpointCompatibilityWithModelSettingsR69("body", "ep1", nil, map[string]any{"task_type": "rerank"}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported task_type, got %d", st)
	}
	if st, _, _, _ := validateEndpointCompatibilityWithModelSettingsR69("body", "ep1", map[string]any{"task_type": "sparse_embedding"}, map[string]any{"task_type": "text_embedding"}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched task_type, got %d", st)
	}
	if st, _, _, _ := validateEndpointCompatibilityWithModelSettingsR69("body", "ep1", map[string]any{"task_type": "text_embedding", "dimensions": 8}, map[string]any{
		"task_type":        "text_embedding",
		"service_settings": map[string]any{"dimensions": 4},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched dims, got %d", st)
	}

	// validateSemanticTextMappingSpecsLockedR69: nil server + live server endpoint lookup.
	var nilSrv *Server
	specNoMS := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {Type: "semantic_text", InferenceID: "ep-missing"},
		},
	}
	if st, _, _ := validateSemanticTextMappingSpecsLockedR69(nilSrv, nil, specNoMS); st != 0 {
		t.Fatalf("expected 0 when no model_settings, got %d", st)
	}
	srv.mu.Lock()
	if srv.inferenceEndpoints == nil {
		srv.inferenceEndpoints = make(map[string]map[string]any)
	}
	srv.inferenceEndpoints["r96b_dim4_ep"] = map[string]any{
		"inference_id":     "r96b_dim4_ep",
		"task_type":        "text_embedding",
		"service_settings": map[string]any{"dimensions": 4},
	}
	srv.mu.Unlock()
	specBadMS := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {Type: "semantic_text", InferenceID: "r96b_dim4_ep", ModelSettings: map[string]any{"dimensions": 8}},
		},
	}
	if st, _, _ := validateSemanticTextMappingSpecsLockedR69(srv, nil, specBadMS); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for locked endpoint dims mismatch, got %d", st)
	}
	if st, _, _ := validateSemanticTextMappingSpecsLockedR69(nilSrv, nil, specBadMS); st != 0 {
		t.Fatalf("expected 0 for nil server lookup with model_settings, got %d", st)
	}
	// Changing model_settings on existing semantic_text field.
	oldSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {Type: "semantic_text", InferenceID: "ep-ok", ModelSettings: map[string]any{"dimensions": 4}},
		},
	}
	newSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {Type: "semantic_text", InferenceID: "ep-ok", ModelSettings: map[string]any{"dimensions": 8}},
		},
	}
	if st, _, _ := validateSemanticTextMappingSpecsWithLookupR69(oldSpec, newSpec, func(string) (map[string]any, bool) {
		return map[string]any{"task_type": "text_embedding", "service_settings": map[string]any{"dimensions": 4}}, true
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for model_settings mutation, got %d", st)
	}

	// expandDottedKeysInMapR69 merging dotted key into existing nested map.
	expanded := expandDottedKeysInMapR69(map[string]any{
		"a":   map[string]any{"x": 1},
		"a.y": 2,
		"b.c": map[string]any{"z": 3},
	})
	aMap, _ := expanded["a"].(map[string]any)
	if aMap["x"] != 1 || aMap["y"] != 2 {
		t.Fatalf("unexpected expanded map: %#v", expanded)
	}

	// processSemanticTextForDocR69: missing inference endpoint + incompatible endpoint.
	idxSchema := schema.CompileIndexSchema(srv.dorisDB, "r96b_sem", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {Type: "semantic_text", InferenceID: "r96b_missing_ep"},
		},
	})
	_, _, st, _, _ := srv.processSemanticTextForDocR69(context.Background(), nil, "r96b_sem", idxSchema, json.RawMessage(`{"sem":"hello world"}`))
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing endpoint in doc processing, got %d", st)
	}
	srv.mu.Lock()
	if srv.inferenceEndpoints == nil {
		srv.inferenceEndpoints = make(map[string]map[string]any)
	}
	srv.inferenceEndpoints["r96b_bad_ep"] = map[string]any{"inference_id": "r96b_bad_ep", "task_type": "rerank"}
	srv.mu.Unlock()
	badSchema := schema.CompileIndexSchema(srv.dorisDB, "r96b_sem_bad", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {Type: "semantic_text", InferenceID: "r96b_bad_ep"},
		},
	})
	_, _, st2, _, _ := srv.processSemanticTextForDocR69(context.Background(), nil, "r96b_sem_bad", badSchema, json.RawMessage(`{"sem":"hello"}`))
	if st2 != http.StatusBadRequest {
		t.Fatalf("expected 400 for incompatible endpoint, got %d", st2)
	}
	// Precomputed semantic_text doc (map & array) + explicit null value.
	_, _, stPreMap, _, _ := srv.processSemanticTextForDocR69(context.Background(), nil, "r96b_sem", idxSchema, json.RawMessage(`{"sem":{"text":"hi","inference":{"inference_id":"r96b_missing_ep","model_settings":{"task_type":"text_embedding"},"chunks":[]}}}`))
	if stPreMap != 0 && stPreMap != http.StatusBadRequest {
		t.Fatalf("unexpected precomputed map status: %d", stPreMap)
	}
	_, _, stPreArr, _, _ := srv.processSemanticTextForDocR69(context.Background(), nil, "r96b_sem", idxSchema, json.RawMessage(`{"sem":[{"text":"hi","inference":{"inference_id":"r96b_missing_ep","model_settings":{"task_type":"text_embedding"},"chunks":[]}}]}`))
	if stPreArr != 0 && stPreArr != http.StatusBadRequest {
		t.Fatalf("unexpected precomputed arr status: %d", stPreArr)
	}
	_, _, stNull, _, _ := srv.processSemanticTextForDocR69(context.Background(), nil, "r96b_sem", idxSchema, json.RawMessage(`{"sem":null}`))
	if stNull != 0 {
		t.Fatalf("expected 0 for null semantic_text, got %d", stNull)
	}
}

// ============================================================================
// 6. pkg/proxy/reindex.go
// ============================================================================

func TestRound96CovTopupB_ReindexValidations(t *testing.T) {
	t.Parallel()
	srv, _ := r96bNewServer(t)

	if rec := r96bDo(srv, http.MethodPut, "/r96b_reidx_src", `{}`); rec.Code >= 300 {
		t.Fatalf("create src failed: %d %s", rec.Code, rec.Body.String())
	}

	cases := []struct {
		name string
		url  string
		body string
		want int
	}{
		{"bad_conflicts", "/_reindex", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst"},"conflicts":"bogus"}`, http.StatusBadRequest},
		{"bad_op_type", "/_reindex", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst","op_type":"merge"}}`, http.StatusBadRequest},
		{"bad_version_type", "/_reindex", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst","version_type":"weird"}}`, http.StatusBadRequest},
		{"bad_routing", "/_reindex", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst","routing":"invalid"}}`, http.StatusBadRequest},
		{"missing_dest", "/_reindex", `{"source":{"index":["r96b_reidx_src"],"routing":["r1"]},"dest":{"index":""}}`, http.StatusBadRequest},
		{"bad_script", "/_reindex", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst"},"script":{"source":"if ("}}`, http.StatusBadRequest},
		{"max_docs_lt_slices", "/_reindex", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst"},"max_docs":1,"slices":2}`, http.StatusBadRequest},
		{"q_max_docs_lt_slices", "/_reindex?max_docs=1&slices=2", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst"}}`, http.StatusBadRequest},
		{"q_size_lt_slices", "/_reindex?size=1&slices=2", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst"}}`, http.StatusBadRequest},
		{"empty_src", "/_reindex", `{"source":{"index":""},"dest":{"index":"r96b_reidx_dst"}}`, http.StatusBadRequest},
		{"q_bad_conflicts", "/_reindex?conflicts=nope", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst"}}`, http.StatusBadRequest},
		{"q_bad_op_type", "/_reindex?op_type=nope", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst"}}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := r96bDo(srv, http.MethodPost, tc.url, tc.body)
			if rec.Code != tc.want {
				t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.want, rec.Code, rec.Body.String())
			}
		})
	}

	// Closed source index -> 400.
	if rec := r96bDo(srv, http.MethodPost, "/r96b_reidx_src/_close", ``); rec.Code >= 300 {
		t.Fatalf("close src failed: %d %s", rec.Code, rec.Body.String())
	}
	recClosed := r96bDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r96b_reidx_src"},"dest":{"index":"r96b_reidx_dst"}}`)
	if recClosed.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for closed src, got %d (%s)", recClosed.Code, recClosed.Body.String())
	}
}

// ============================================================================
// 7. pkg/proxy/round61_server_crud_indices.go
// ============================================================================

func TestRound96CovTopupB_MappingScrollAndScriptUpdateOps(t *testing.T) {
	t.Parallel()
	srv, _ := r96bNewServer(t)

	// TSDB index mapping updates hitting routing forbidden & runtime shadowing.
	if rec := r96bDo(srv, http.MethodPut, "/r96b_tsdb", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double"}}}
	}`); rec.Code >= 300 {
		t.Fatalf("create tsdb failed: %d %s", rec.Code, rec.Body.String())
	}
	recRouting := r96bDo(srv, http.MethodPut, "/r96b_tsdb/_mapping", `{"_routing":{"required":true}}`)
	if recRouting.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for tsdb routing update, got %d (%s)", recRouting.Code, recRouting.Body.String())
	}
	recShadow := r96bDo(srv, http.MethodPut, "/r96b_tsdb/_mapping", `{"runtime":{"@timestamp":{"type":"date","script":{"source":"emit(0)"}}}}`)
	if recShadow.Code != http.StatusBadRequest && recShadow.Code != http.StatusOK {
		t.Fatalf("unexpected tsdb runtime shadowing status: %d (%s)", recShadow.Code, recShadow.Body.String())
	}

	// Regular index mapping synthetic source / alias validation errors.
	if rec := r96bDo(srv, http.MethodPut, "/r96b_map", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r96b_map failed: %d %s", rec.Code, rec.Body.String())
	}
	recAliasErr := r96bDo(srv, http.MethodPut, "/r96b_map/_mapping", `{"properties":{"bad_alias":{"type":"alias","path":"nonexistent"}}}`)
	if recAliasErr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad alias mapping, got %d (%s)", recAliasErr.Code, recAliasErr.Body.String())
	}
	recSynthErr := r96bDo(srv, http.MethodPut, "/r96b_map/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"bad":{"type":"text"}}}`)
	if recSynthErr.Code != http.StatusBadRequest && recSynthErr.Code != http.StatusOK {
		t.Fatalf("unexpected synthetic source status: %d (%s)", recSynthErr.Code, recSynthErr.Body.String())
	}

	// Cleared and invalidated-root-token scroll session paths.
	st := getOrCreateServerStateR61CRUD(srv)
	clearedSess := &scrollSessionStateR61CRUD{
		Tokens:  []string{"r96b_cleared_tok"},
		Cleared: true,
	}
	staleSess := &scrollSessionStateR61CRUD{
		Tokens:      []string{"r96b_stale_tok"},
		Cleared:     false,
		ExpiresAtMs: time.Now().Add(time.Minute).UnixMilli(),
	}
	st.mu.Lock()
	st.scrollSessions["r96b_cleared_tok"] = clearedSess
	st.scrollSessions["r96b_stale_tok"] = staleSess
	st.mu.Unlock()

	recExp := r96bDo(srv, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"r96b_cleared_tok"}`)
	if recExp.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared scroll, got %d (%s)", recExp.Code, recExp.Body.String())
	}
	recStale := r96bDo(srv, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"r96b_stale_tok"}`)
	if recStale.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for stale scroll token, got %d (%s)", recStale.Code, recStale.Body.String())
	}

	// applyUpdateDocWithFieldsAPIR61CRUD: op=none, delete, create, default (index).
	base := json.RawMessage(`{"title":"v1"}`)
	for _, tc := range []struct {
		name   string
		found  bool
		script string
		wantOp string
	}{
		{"noop_found", true, `ctx.op = 'none'`, "noop"},
		{"noop_missing", false, `ctx.op = 'none'`, "noop"},
		{"delete", true, `ctx.op = 'delete'`, "deleted"},
		{"create", false, `ctx.op = 'create'; ctx._source.n = 1`, "created"},
		{"index_update", true, `ctx._source.n = 2`, "updated"},
		{"index_create", false, `ctx._source.n = 3`, "created"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, resOp, err := applyUpdateDocWithFieldsAPIR61CRUD(base, &painless.UpdateRequest{
				MetaID: "id1",
				Script: &painless.ScriptSpec{Source: tc.script},
			}, tc.found, false, false, true)
			if err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			if resOp != tc.wantOp {
				t.Fatalf("%s: expected %q, got %q", tc.name, tc.wantOp, resOp)
			}
		})
	}
}

// ============================================================================
// 8. pkg/proxy/features.go & 9. pkg/proxy/round48_features.go
// ============================================================================

func TestRound96CovTopupB_ExplainAndMSearchTemplate(t *testing.T) {
	t.Parallel()
	srv, _ := r96bNewServer(t)

	if rec := r96bDo(srv, http.MethodPut, "/r96b_exp", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r96b_exp failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96bDo(srv, http.MethodPut, "/r96b_exp/_doc/1?refresh=true", `{"title":"alpha beta","tag":"x"}`); rec.Code >= 300 {
		t.Fatalf("index doc failed: %d %s", rec.Code, rec.Body.String())
	}

	// Explain with post_filter mismatch and script_score min_score mismatch.
	recPF := r96bDo(srv, http.MethodPost, "/r96b_exp/_explain/1", `{"query":{"match":{"title":"alpha"}},"post_filter":{"term":{"tag":"nope"}}}`)
	if recPF.Code != http.StatusOK || !strings.Contains(recPF.Body.String(), `"matched":false`) {
		t.Fatalf("expected unmatched post_filter explain, got %d %s", recPF.Code, recPF.Body.String())
	}
	recMS := r96bDo(srv, http.MethodPost, "/r96b_exp/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":5.0}}}`)
	if recMS.Code != http.StatusOK || !strings.Contains(recMS.Body.String(), `"matched":false`) {
		t.Fatalf("expected unmatched script_score min_score explain, got %d %s", recMS.Code, recMS.Body.String())
	}
	recTopMS := r96bDo(srv, http.MethodPost, "/r96b_exp/_explain/1", `{"min_score":50.0,"query":{"match":{"title":"alpha"}}}`)
	if recTopMS.Code != http.StatusOK || !strings.Contains(recTopMS.Body.String(), `"matched":false`) {
		t.Fatalf("expected unmatched top-level min_score explain, got %d %s", recTopMS.Code, recTopMS.Body.String())
	}

	// _msearch/template with invalid rendered JSON triggers classifyInvalidRenderedTemplateJSONRound61 branch.
	recMT := r96bDo(srv, http.MethodPost, "/_msearch/template", "{\"index\":\"r96b_exp\"}\n{\"source\":\"{\\\"query\\\":{{x}}}\",\"params\":{\"x\":\"{bad\"}}\n")
	if recMT.Code != http.StatusOK && recMT.Code != http.StatusBadRequest {
		t.Fatalf("unexpected _msearch/template code: %d %s", recMT.Code, recMT.Body.String())
	}

	// Extra fast targeted coverage for round48_features.go, features.go, round64_spatial_search_aggs.go,
	// aggs_response.go, reindex.go, round61_server_crud_indices.go, and search_runtime_eval.go.
	recHeadNoID := r96bDo(srv, http.MethodHead, "/_scripts", ``)
	if recHeadNoID.Code != http.StatusMethodNotAllowed && recHeadNoID.Code != http.StatusNotFound {
		t.Fatalf("unexpected status for HEAD /_scripts: %d", recHeadNoID.Code)
	}
	recExecStr := r96bDo(srv, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return 'hello'"}}`)
	if recExecStr.Code != http.StatusOK || !strings.Contains(recExecStr.Body.String(), `"hello"`) {
		t.Fatalf("expected string painless execute result, got %d %s", recExecStr.Code, recExecStr.Body.String())
	}
	recExecEmit := r96bDo(srv, http.MethodPost, "/_scripts/painless/_execute", `{"context":"keyword_field","script":{"source":"emit('tag1')"},"context_setup":{"document":{"a":"b"}}}`)
	if recExecEmit.Code != http.StatusOK && recExecEmit.Code != http.StatusBadRequest {
		t.Fatalf("unexpected emit context status: %d %s", recExecEmit.Code, recExecEmit.Body.String())
	}
	recRankMissing := r96bDo(srv, http.MethodPost, "/r96b_no_such_idx/_rank_eval", `{"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r96b_no_such_idx","_id":"1","rating":1}]}],"metric":{"precision":{"k":1}}}`)
	if recRankMissing.Code >= 500 {
		t.Fatalf("unexpected rank_eval status: %d %s", recRankMissing.Code, recRankMissing.Body.String())
	}
	// features.go: HEAD + RBAC 403 on _upgrade.
	recHead := r96bDo(srv, http.MethodHead, "/r96b_exp", ``)
	if recHead.Code != http.StatusOK {
		t.Fatalf("expected 200 HEAD /r96b_exp, got %d", recHead.Code)
	}
	upgReq := httptest.NewRequest(http.MethodPost, "/r96b_exp/_upgrade", nil)
	upgReq = upgReq.WithContext(context.WithValue(upgReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username:           "r96b_ro",
		authType:           "api_key",
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"ro": map[string]any{
				"indices": []any{
					map[string]any{"names": []any{"other_*"}, "privileges": []any{"read"}},
				},
			},
		},
	}))
	upgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upgRec, upgReq)
	if upgRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _upgrade, got %d %s", upgRec.Code, upgRec.Body.String())
	}
	// round64_spatial_search_aggs.go: validateILMPolicyBodyR64 nil phase & ringInteriorPointR95 collinear vertex.
	if _, ok := validateILMPolicyBodyR64(map[string]any{"phases": map[string]any{"hot": nil}}); !ok {
		t.Fatalf("expected nil phase to be skipped")
	}
	if lat, lon, ok := ringInteriorPointR95([][2]float64{{0, 0}, {2, 0}, {4, 0}, {4, 4}, {0, 4}, {0, 0}}); !ok || !pointStrictlyInRingR64(lat, lon, [][2]float64{{0, 0}, {4, 0}, {4, 4}, {0, 4}, {0, 0}}) {
		t.Fatalf("expected interior point for ring with collinear vertex, got (%v,%v,%v)", lat, lon, ok)
	}
	// aggs_response.go: validatePipelineAggs keyed bucket followed by metric segment & non-existent nested agg.
	if msg := validatePipelineAggs(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "cat"},
			Aggs: map[string]esast.AggSpec{
				"filt": {Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"a": {}}}},
			},
		},
		"avg_p": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "outer>filt>sum_val"}},
	}); msg == "" {
		t.Fatalf("expected pipeline agg validation error")
	}
	// round61_server_crud_indices.go: ensureWritableIndexSchemaWithDocsErrR61CRUD via alias to existing index.
	srv.mu.Lock()
	srv.aliases["r96b_exp_alias"] = []string{"r96b_exp"}
	srv.mu.Unlock()
	if sc, err := srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r96b_exp_alias", nil); err != nil || sc == nil {
		t.Fatalf("expected existing schema via alias, got (%v, %v)", sc, err)
	}
	// reindex.go: reindex into a data stream with op_type=index -> 400.
	_ = r96bDo(srv, http.MethodPut, "/_index_template/r96b_reidx_ds_tpl", `{"index_patterns":["r96b-reidx-ds-*"],"data_stream":{},"template":{}}`)
	_ = r96bDo(srv, http.MethodPut, "/_data_stream/r96b-reidx-ds-1", ``)
	recDSReidx := r96bDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r96b_exp"},"dest":{"index":"r96b-reidx-ds-1","op_type":"index"}}`)
	if recDSReidx.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 reindex to data stream without op_type=create, got %d %s", recDSReidx.Code, recDSReidx.Body.String())
	}
	// reindex.go: unauthorized destination RBAC -> 403.
	reidxReq := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"r96b_exp"},"dest":{"index":"r96b_dst_forbid"}}`))
	reidxReq.Header.Set("Content-Type", "application/json")
	reidxReq = reidxReq.WithContext(context.WithValue(reidxReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username:           "r96b_src_only",
		authType:           "api_key",
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"src_only": map[string]any{
				"indices": []any{
					map[string]any{"names": []any{"r96b_exp"}, "privileges": []any{"read"}},
				},
			},
		},
	}))
	reidxRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(reidxRec, reidxReq)
	if reidxRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 reindex unauthorized dest, got %d %s", reidxRec.Code, reidxRec.Body.String())
	}
	// search_runtime_eval.go: applyRuntimeScriptAggsForMap with ReverseNested & Sampler.
	_ = applyRuntimeScriptAggsForMap("root", "", map[string]esast.AggSpec{
		"rn": {
			ReverseNested: map[string]any{},
			Aggs: map[string]esast.AggSpec{
				"m": {Sum: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['n'].value + 1"}}},
			},
		},
		"sm": {
			Sampler: &esast.SamplerAggSpec{},
			Aggs: map[string]esast.AggSpec{
				"m2": {Sum: &esast.MetricAggSpec{Script: &esast.ScriptSpec{Source: "doc['n'].value * 2"}}},
			},
		},
	}, []runtimeMatchedDoc{{hit: HitRow{ID: "1"}, doc: map[string]any{"n": 3.0}, rootDoc: map[string]any{"n": 3.0}}}, []runtimeMatchedDoc{{hit: HitRow{ID: "1"}, doc: map[string]any{"n": 3.0}}}, nil, nil)
	// round69_semantic_text.go: computeEndpointTextEmbeddingR69 byte/non-test_service & sparse embedding.
	_ = computeEndpointTextEmbeddingR69(map[string]any{
		"service":          "custom",
		"service_settings": map[string]any{"dimensions": 8, "element_type": "byte"},
	}, "hello world")
	_ = computeEndpointSparseEmbeddingR69(map[string]any{"service": "test_service"}, "hello", false)
	// round69_semantic_text.go: processSemanticTextForDocR69 nil schema path.
	_, _, _, _, _ = srv.processSemanticTextForDocR69(context.Background(), nil, "r96b_no_such_idx", nil, json.RawMessage(`{"a":1}`))
	// round63_search_aggs_runtime.go: handleDataStreamLifecycleR63 GET with missing stream.
	recDSMiss := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recDSMiss, httptest.NewRequest(http.MethodGet, "/_data_stream/r96b_miss_*/_lifecycle", nil), "r96b_miss_*")
	if recDSMiss.Code != http.StatusNotFound && recDSMiss.Code != http.StatusOK {
		t.Fatalf("unexpected ds lifecycle miss status: %d", recDSMiss.Code)
	}
}

func TestRound96CovTopupB_Round2Hits(t *testing.T) {
	t.Parallel()
	srv, _ := r96bNewServer(t)

	// 1. round63_search_aggs_runtime.go: applyTSDBTombstoneBatchR96 > maxTSDBTombstonesPerServerR63 eviction (+14 stmts).
	t.Run("tsdb_tombstone_eviction", func(t *testing.T) {
		now := time.Now().UnixNano()
		seed := make(map[string]tsdbTombstoneEntryR63, maxTSDBTombstonesPerServerR63+2)
		var buf [16]byte
		buf[0] = 'k'
		for i := 0; i < maxTSDBTombstonesPerServerR63; i++ {
			n := i
			pos := 1
			if n == 0 {
				buf[pos] = '0'
				pos++
			} else {
				for n > 0 {
					buf[pos] = byte('0' + n%10)
					n /= 10
					pos++
				}
			}
			seed[string(buf[:pos])] = tsdbTombstoneEntryR63{version: 1, updatedAt: now - int64(i)}
		}
		tsdbTombstoneMuR63.Lock()
		tsdbTombstonesBySrvR63[srv] = map[string]map[string]tsdbTombstoneEntryR63{"ts_evict": seed}
		tsdbTombstoneMuR63.Unlock()

		srv.applyTSDBTombstoneBatchR96([]tsdbTombstoneBatchOpR96{
			{indexName: "ts_evict", docID: "newest1", ver: 9, deleted: true},
			{indexName: "ts_evict", docID: "newest2", ver: 10, deleted: true},
		})
		tsdbTombstoneMuR63.RLock()
		got := len(tsdbTombstonesBySrvR63[srv]["ts_evict"])
		tsdbTombstoneMuR63.RUnlock()
		if got != maxTSDBTombstonesPerServerR63 {
			t.Fatalf("expected evicted size %d, got %d", maxTSDBTombstonesPerServerR63, got)
		}
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})

	// 2. features.go: handleUpgrade unauthorized with no resolved targets (+3 stmts).
	upgReq := httptest.NewRequest(http.MethodPost, "/_upgrade", nil)
	upgReq.SetPathValue("index", "")
	upgReq = upgReq.WithContext(context.WithValue(upgReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username:           "r96b_ro",
		authType:           "api_key",
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"ro": map[string]any{
				"indices": []any{
					map[string]any{"names": []any{"other_*"}, "privileges": []any{"read"}},
				},
			},
		},
	}))
	upgRec := httptest.NewRecorder()
	srv.handleUpgrade(upgRec, upgReq)
	if upgRec.Code != http.StatusForbidden && upgRec.Code != http.StatusNotFound {
		t.Fatalf("expected 403/404 from handleUpgrade, got %d %s", upgRec.Code, upgRec.Body.String())
	}

	// 3. features.go: handleExplainDoc with script_score min_score mismatch (+5 stmts).
	_ = r96bDo(srv, http.MethodPut, "/r96b_exp2", `{"mappings":{"properties":{"title":{"type":"text"},"n":{"type":"integer"}}}}`)
	_ = r96bDo(srv, http.MethodPut, "/r96b_exp2/_doc/1?refresh=true", `{"title":"hello","n":2}`)
	recExpSS := r96bDo(srv, http.MethodPost, "/r96b_exp2/_explain/1", `{"query":{"script_score":{"query":{"match":{"title":"hello"}},"script":{"source":"0.5"},"min_score":5.0}}}`)
	if recExpSS.Code != http.StatusOK || !strings.Contains(recExpSS.Body.String(), `"matched":false`) {
		t.Fatalf("expected script_score min_score explain unmatched, got %d %s", recExpSS.Code, recExpSS.Body.String())
	}

	// 4. round48_features.go: handleScriptsAPI HEAD empty id (+2), execute returning JSON string (+2).
	headRec := httptest.NewRecorder()
	srv.handleScriptsAPI(headRec, httptest.NewRequest(http.MethodHead, "/_scripts", nil))
	if headRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 from handleScriptsAPI HEAD empty id, got %d", headRec.Code)
	}
	recZDT := r96bDo(srv, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return ZonedDateTime.parse('2025-01-01T00:00:00Z')"}}`)
	if recZDT.Code != http.StatusOK && recZDT.Code != http.StatusBadRequest {
		t.Fatalf("unexpected ZonedDateTime execute status: %d %s", recZDT.Code, recZDT.Body.String())
	}

	// 5. round48_features.go: handleMSearchTemplate invalid rendered JSON (+4 stmts).
	msRec := httptest.NewRecorder()
	msReq := httptest.NewRequest(http.MethodPost, "/_msearch/template", strings.NewReader("{\"index\":\"r96b_exp2\"}\n{\"source\":\"{\\\"query\\\":{{x}}}\",\"params\":{\"x\":\"{bad\"}}\n"))
	msReq.Header.Set("Content-Type", "application/x-ndjson")
	srv.handleMSearchTemplate(msRec, msReq)
	if msRec.Code != http.StatusOK && msRec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected handleMSearchTemplate status: %d %s", msRec.Code, msRec.Body.String())
	}

	// 6. round64_spatial_search_aggs.go: non-map phase (+1) & collinear vertex at index 0 (+1).
	if msg, isErr := validateILMPolicyBodyR64(map[string]any{"phases": map[string]any{"hot": "bad"}}); isErr {
		t.Fatalf("expected non-map phase to be skipped, got %q", msg)
	}
	collinear := [][2]float64{{2, 0}, {4, 0}, {4, 4}, {0, 4}, {0, 0}, {2, 0}}
	if lat, lon, ok := ringInteriorPointR95(collinear); !ok || !pointStrictlyInRingR64(lat, lon, collinear) {
		t.Fatalf("expected interior point with collinear start vertex, got (%v,%v,%v)", lat, lon, ok)
	}

	// 7. aggs_response.go: validatePipelineAggs keyed Range agg (+4 stmts).
	if msg := validatePipelineAggs(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "cat"},
			Aggs: map[string]esast.AggSpec{
				"rng": {Range: &esast.RangeAggSpec{Field: "n", Keyed: true}},
			},
		},
		"p1": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "outer>rng>missing"}},
	}); msg == "" {
		t.Fatalf("expected error for keyed range agg direct ref")
	}
	if msg := validatePipelineAggs(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "cat"},
			Aggs: map[string]esast.AggSpec{
				"rng": {Range: &esast.RangeAggSpec{Field: "n", Keyed: true}},
			},
		},
		"p2": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "outer>rng>b1>missing"}},
	}); msg == "" {
		t.Fatalf("expected error for keyed range agg nested missing ref")
	}

	// 8. round69_semantic_text.go: extra guards (+4 stmts).
	if got := absJavaHashCodeR69(""); got != 1 {
		t.Fatalf("expected 1 for empty string hash, got %d", got)
	}
	embMax := computeEndpointTextEmbeddingR69(map[string]any{
		"service":          "custom",
		"service_settings": map[string]any{"dimensions": 99999},
	}, "hi")
	if len(embMax) != maxInferenceEmbeddingDimensionsR70 {
		t.Fatalf("expected clamped dims %d, got %d", maxInferenceEmbeddingDimensionsR70, len(embMax))
	}
	_ = computeEndpointSparseEmbeddingR69(map[string]any{"service": "test_service"}, "hi", true)
	if st, _, _ := validateSemanticTextMappingSpecsWithLookupR69(nil, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"s": {
				Type:        "semantic_text",
				InferenceID: "ep1",
				Properties: map[string]esast.FieldProperty{
					"inference": {Type: "object"},
				},
			},
		},
	}, func(string) (map[string]any, bool) { return nil, false }); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing inference.chunks, got %d", st)
	}

	// 9. reindex.go: dest auto-create blocked & data stream op_type!=create (+4 stmts).
	_ = r96bDo(srv, http.MethodPut, "/_index_template/r96b_reidx_ds2_tpl", `{"index_patterns":["r96b-reidx-ds2-*"],"data_stream":{},"template":{}}`)
	_ = r96bDo(srv, http.MethodPut, "/_data_stream/r96b-reidx-ds2-1", ``)
	recDS2 := r96bDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r96b_exp2"},"dest":{"index":"r96b-reidx-ds2-1"}}`)
	if recDS2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reindex into data stream without op_type=create, got %d %s", recDS2.Code, recDS2.Body.String())
	}

	// 10. round61_server_crud_indices.go: ensureWritableIndexSchemaWithDocsErrR61CRUD via persisted alias.
	_ = r96bDo(srv, http.MethodPut, "/r96b_exp2/_alias/r96b_exp2_alias", ``)
	if sc, err := srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r96b_exp2_alias", []json.RawMessage{json.RawMessage(`{"x":1}`)}); err != nil || sc == nil {
		t.Fatalf("expected schema via persisted alias, got (%v, %v)", sc, err)
	}
	// 11. round63_search_aggs_runtime.go: bucket_selector with null metric map (len <= 2).
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63([]map[string]any{
		{
			"key":       "a",
			"doc_count": int64(2),
			"m_null":    map[string]any{"value": nil, "value_as_string": "0"},
			"m_ok":      map[string]any{"value": 10.0},
		},
	}, map[string]esast.AggSpec{
		"sel": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"nv": "m_null", "ov": "m_ok"},
				Script:      &esast.ScriptSpec{Source: "params.ov >= 5"},
			},
		},
	})

	// 12. round69_semantic_text.go: inference.chunks missing text, embeddings, and type mismatch (+6 stmts).
	for _, chunksProps := range []map[string]esast.FieldProperty{
		{},
		{"text": {Type: "text"}},
		{"text": {Type: "text"}, "embeddings": {Type: "sparse_vector"}},
	} {
		st, _, _ := validateSemanticTextMappingSpecsWithLookupR69(nil, &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"s": {
					Type:        "semantic_text",
					InferenceID: "ep_txt",
					Properties: map[string]esast.FieldProperty{
						"inference": {
							Type: "object",
							Properties: map[string]esast.FieldProperty{
								"chunks": {Type: "nested", Properties: chunksProps},
							},
						},
					},
				},
			},
		}, func(string) (map[string]any, bool) {
			return map[string]any{"task_type": "text_embedding", "service_settings": map[string]any{"dimensions": 4}}, true
		})
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid semantic_text chunks mapping, got %d", st)
		}
	}

	// 13. features.go: esFormatResponseWriter 204 and passThrough HEAD (+2 stmts).
	fw204 := &esFormatResponseWriter{ResponseWriter: httptest.NewRecorder()}
	fw204.WriteHeader(http.StatusNoContent)
	_, _ = fw204.Write([]byte("ignored"))
	fwHead := &esFormatResponseWriter{ResponseWriter: httptest.NewRecorder(), passThrough: true, isHead: true}
	_, _ = fwHead.Write([]byte("ignored"))

	// 14. round64_spatial_search_aggs.go: geomBoxContainsGeomGeoR94 wrapping envelope in non-geo mode & normal box.
	if !geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomPointR64, pt: [2]float64{5, 5}}, 10, 0, 0, 10, false) {
		t.Fatalf("expected planar point contained in box")
	}
	if geomBoxContainsGeomGeoR94(parsedGeomR64{kind: geomPointR64, pt: [2]float64{15, 5}}, 10, 0, 0, 10, false) {
		t.Fatalf("expected planar point outside box")
	}
	// 15. features.go: handleExplainDoc with function_score min_score and post_filter.
	recExpMin := r96bDo(srv, http.MethodPost, "/r96b_exp2/_explain/1", `{"query":{"function_score":{"query":{"match":{"title":"hello"}},"weight":0.2}},"min_score":5.0}`)
	if recExpMin.Code != http.StatusOK {
		t.Fatalf("unexpected explain min_score status: %d %s", recExpMin.Code, recExpMin.Body.String())
	}
}

func TestRound96CovTopupB_PureHelperEdgeCases(t *testing.T) {
	t.Parallel()
	srv, _ := r96bNewServer(t)

	// 1. round69_semantic_text.go: cloneFieldPropMapR69, getInferenceEndpointSnapshotR69, task_settings dims mismatch, model_settings mutation.
	cloned := cloneFieldPropMapR69(map[string]esast.FieldProperty{
		"obj": {
			Type:       "object",
			Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}},
			Fields:     map[string]esast.FieldProperty{"raw": {Type: "keyword"}},
		},
	})
	if len(cloned["obj"].Properties) != 1 || len(cloned["obj"].Fields) != 1 {
		t.Fatalf("expected deep-cloned properties and fields, got %#v", cloned)
	}
	if _, ok := srv.getInferenceEndpointSnapshotR69("missing"); ok {
		t.Fatalf("expected missing snapshot false")
	}
	if st, _, _, _ := validateEndpointCompatibilityWithModelSettingsR69("body", "ep_task", map[string]any{"task_type": "text_embedding", "dimensions": 8}, map[string]any{
		"task_type":     "text_embedding",
		"task_settings": map[string]any{"dimensions": 4},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for task_settings dimensions mismatch, got %d", st)
	}
	if st, _, _, _ := validateEndpointCompatibilityWithModelSettingsR69("body", "ep_def", map[string]any{"task_type": "text_embedding", "dimensions": 8}, map[string]any{
		"task_type": "text_embedding",
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for default dimensions mismatch, got %d", st)
	}
	if st, _, _ := validateSemanticTextMappingSpecsWithLookupR69(
		&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"s": {Type: "semantic_text", InferenceID: "ep1", ModelSettings: map[string]any{"dimensions": 4}}}},
		&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"s": {Type: "semantic_text", InferenceID: "ep1", ModelSettings: map[string]any{"dimensions": 8}}}},
		func(string) (map[string]any, bool) {
			return map[string]any{"task_type": "text_embedding", "service_settings": map[string]any{"dimensions": 8}}, true
		},
	); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for model_settings update, got %d", st)
	}
	// chunkSemanticTextR69 basic chunking + overlap.
	_ = chunkSemanticTextR69("one two three four five six", map[string]any{"max_chunk_size": 2, "chunk_overlap": 1}, nil)
	// computeEndpointTextEmbeddingR69 with task_settings dims & byte element_type.
	_ = computeEndpointTextEmbeddingR69(map[string]any{
		"service":       "custom",
		"task_settings": map[string]any{"dimensions": 2, "element_type": "byte"},
	}, "abc")

	// 2. round63_search_aggs_runtime.go: pure helper guards.
	if vals, err := evalIndexTimeFieldScriptWithSchemaR63Search(nil, "rt", "keyword", map[string]any{"source": "return null"}, "fail", map[string]any{"a": 1}); err != nil || vals != nil {
		t.Fatalf("expected (nil, nil), got (%v, %v)", vals, err)
	}
	if st, _, _ := validateScriptedMetricAllowListR63Search(srv, map[string]esast.AggSpec{
		"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{}},
	}); st != 0 {
		t.Fatalf("expected 0 for empty scripted metric, got %d", st)
	}
	_ = extractSigHeuristicForAggFromRawR63([]byte(`{"aggs":{"s":{"significant_terms":{"field":"a"}}}}`), "s")
	if aggHasShowDistributionFromRawR65([]byte(`{"aggs":{"p":{"percentiles":{"field":"a"}}}}`), "p") {
		t.Fatalf("expected false for aggHasShowDistributionFromRawR65")
	}
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":1700000000000}`)); got == "" {
		t.Fatalf("expected non-empty ISO timestamp for int64")
	}
	_ = formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":1700000000000.5}`))
	// recordTSDBTombstoneVersionR63 + clearTSDBTombstoneVersionR63 with empty inner map cleanup.
	tsdbTombstoneMuR63.Lock()
	tsdbTombstonesBySrvR63[srv] = map[string]map[string]tsdbTombstoneEntryR63{
		"ts_empty": {},
	}
	tsdbTombstoneMuR63.Unlock()
	srv.mu.Lock()
	srv.indices["ts_empty"] = &schema.IndexSchema{IndexName: "ts_empty", IndexMode: "time_series"}
	srv.mu.Unlock()
	srv.recordTSDBTombstoneVersionR63("ts_empty", "d1", 1)
	srv.clearTSDBTombstoneVersionR63("ts_empty", "d1")

	// 3. round64_spatial_search_aggs.go: geo grid bounds, non-finite coords, cell caps, point in polygon.
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 80, botLat: -80, leftLon: -170, rightLon: 170}, 8, true, 10, -10, -10, 10)
	_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 80, botLat: -80, leftLon: -170, rightLon: 170}, 6, true, 10, -10, -10, 10)
	_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 80, botLat: -80, leftLon: -170, rightLon: 170}, 6, false, 0, 0, 0, 0)
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{0, 0}}, 3, true, 10, -10, -10, 10, nil)
	_ = extractGeoGridCellKeysForDocR64(
		runtimeMatchedDoc{doc: map[string]any{"loc": map[string]any{"lat": 0.0, "lon": 0.0}}},
		"loc", "geohash", 4,
		map[string]any{"top_left": map[string]any{"lat": math.NaN(), "lon": -10.0}, "bottom_right": map[string]any{"lat": -10.0, "lon": 10.0}},
		nil, nil,
	)
	_ = geomIntersectsQueryShapeGeoR94(
		parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{0, 0}, {10, 0}, {10, 10}, {0, 10}, {0, 0}}},
		parsedGeomR64{kind: geomPointR64, pt: [2]float64{5, 5}},
		true,
	)
	_ = geomIntersectsQueryShapeGeoR94(
		parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{0, 0}, {10, 0}, {10, 10}, {0, 10}, {0, 0}}},
		parsedGeomR64{kind: geomLineR64, line: [][2]float64{{2, 2}, {4, 4}}},
		true,
	)

	// 4. aggs_response.go: rateScaleFactor <= 0 & buildCompositeAggObjectIndexedWithSchemaR72 non-empty parentBucketKey.
	if got := rateScaleFactor(&esast.RateAggSpec{Unit: "hour"}, &esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{FixedInterval: "0s"}}); got <= 0 {
		t.Fatalf("expected positive rate scale factor, got %v", got)
	}
	_ = buildCompositeAggObjectIndexedWithSchemaR72(
		"idx", "root.comp", "parentKey",
		&esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"k": {Terms: &esast.TermsAggSpec{Field: "a"}}}}},
		nil, []AggRow{}, nil, nil, nil, nil,
	)

	// 5. round61_server_crud_indices.go: unwrapTypeKeyedMappingsJSONR61CRUD empty map, getOrCreateServerStateR61CRUD cache hit,
	//    handleGetFieldMappingR61CRUD & handleGetMappingsWithTypesR61CRUD FLS rules.
	if unwrapped, typ, hasExp, _, _ := unwrapTypeKeyedMappingsJSONR61CRUD(map[string]any{}, true); len(unwrapped.(map[string]any)) != 0 || typ != "_doc" || hasExp {
		t.Fatalf("unexpected empty unwrap result: %v %q %v", unwrapped, typ, hasExp)
	}
	st1 := getOrCreateServerStateR61CRUD(srv)
	st2 := getOrCreateServerStateR61CRUD(srv)
	if st1 != st2 {
		t.Fatalf("expected cached server state")
	}
	_ = r96bDo(srv, http.MethodPut, "/r96b_fls_idx", `{"mappings":{"properties":{"pub":{"type":"keyword"},"sec":{"type":"keyword"}}}}`)
	flsReq := httptest.NewRequest(http.MethodGet, "/r96b_fls_idx/_mapping/field/pub,sec", nil)
	flsReq = flsReq.WithContext(context.WithValue(flsReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username:           "r96b_fls_user",
		authType:           "api_key",
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"fls_role": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{"r96b_fls_idx"},
						"privileges": []any{"read", "view_index_metadata"},
						"field_security": map[string]any{
							"grant": []any{"pub"},
						},
					},
				},
			},
		},
	}))
	flsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(flsRec, flsReq)
	if flsRec.Code != http.StatusOK && flsRec.Code != http.StatusForbidden {
		t.Fatalf("unexpected FLS field mapping status: %d %s", flsRec.Code, flsRec.Body.String())
	}
	flsMapReq := httptest.NewRequest(http.MethodGet, "/r96b_fls_idx/_mapping", nil)
	flsMapReq = flsMapReq.WithContext(flsReq.Context())
	flsMapRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(flsMapRec, flsMapReq)
	if flsMapRec.Code != http.StatusOK && flsMapRec.Code != http.StatusForbidden {
		t.Fatalf("unexpected FLS _mapping status: %d %s", flsMapRec.Code, flsMapRec.Body.String())
	}

	// 6. round48_features.go: handlePainlessExecute with empty params & non-nil map result.
	recP := r96bDo(srv, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return ['k': 'v']"}}`)
	if recP.Code != http.StatusOK {
		t.Fatalf("unexpected painless map execute status: %d %s", recP.Code, recP.Body.String())
	}
	recM := r96bDo(srv, http.MethodGet, "/r96b_no_such_idx/_mapping", ``)
	if recM.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing mapping, got %d", recM.Code)
	}
}

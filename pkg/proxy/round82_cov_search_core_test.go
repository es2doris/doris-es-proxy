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
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/spatial"
)

func r82scIntPtr(v int) *int           { return &v }
func r82scFloatPtr(v float64) *float64 { return &v }
func r82scBoolPtr(v bool) *bool        { return &v }

func TestRound82Cov_SearchCore_AggsResponse(t *testing.T) {
	t.Parallel()

	t.Run("buildAggsMap_global_subIdxNil", func(t *testing.T) {
		t.Parallel()
		aggs := map[string]esast.AggSpec{
			"all": {
				Global: map[string]any{},
				Aggs: map[string]esast.AggSpec{
					"nested_cnt": {Avg: &esast.MetricAggSpec{Field: "x"}},
					"rn_cnt":     {Avg: &esast.MetricAggSpec{Field: "y"}},
				},
			},
		}
		bucketsByAgg := map[string][]AggRow{
			"all":            {{AggName: "all", BucketKey: "_global", DocCount: 3}},
			"all.nested_cnt": {{AggName: "all.nested_cnt", BucketKey: "_nested_doc_count\x1fa", DocCount: 2, Value: 10}},
			"all.rn_cnt":     {{AggName: "all.rn_cnt", BucketKey: "_reverse_nested\x1fb", DocCount: 1, Value: 5}},
		}
		out := buildAggsMapIndexedWithSchemaR72("idx", "", aggs, bucketsByAgg, nil, 3, nil, nil)
		allObj, ok := out["all"].(map[string]any)
		if !ok || allObj["doc_count"] != int64(3) {
			t.Fatalf("unexpected global agg output: %#v", out)
		}
	})

	t.Run("attachSubAggs_subIdxNil_fallbacks", func(t *testing.T) {
		t.Parallel()
		subAggs := map[string]esast.AggSpec{
			"st":   {Stats: &esast.MetricAggSpec{Field: "price"}},
			"pct":  {Percentiles: &esast.PercentilesAggSpec{Field: "price", Percents: []float64{50.0}}},
			"bp":   {Boxplot: &esast.MetricAggSpec{Field: "price"}},
			"pr":   {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "price", Values: []float64{10.0}}},
			"sst":  {StringStats: &esast.MetricAggSpec{Field: "tag"}},
			"subt": {Terms: &esast.TermsAggSpec{Field: "tag", Size: 5}},
		}
		bucketsByAgg := map[string][]AggRow{
			"top.st._stats_count":         {{BucketKey: "b1", DocCount: 2, Value: 2}},
			"top.st._stats_min":           {{BucketKey: "b1", DocCount: 2, Value: 10}},
			"top.st._stats_max":           {{BucketKey: "b1", DocCount: 2, Value: 20}},
			"top.st._stats_avg":           {{BucketKey: "b1", DocCount: 2, Value: 15}},
			"top.st._stats_sum":           {{BucketKey: "b1", DocCount: 2, Value: 30}},
			"top.pct.50.0":                {{BucketKey: "b1", DocCount: 2, Value: 15, Weight: 1}},
			"top.bp.0.0":                  {{BucketKey: "b1", DocCount: 2, Value: 10, Weight: 1}},
			"top.bp.25.0":                 {{BucketKey: "b1", DocCount: 2, Value: 12, Weight: 1}},
			"top.bp.50.0":                 {{BucketKey: "b1", DocCount: 2, Value: 15, Weight: 1}},
			"top.bp.75.0":                 {{BucketKey: "b1", DocCount: 2, Value: 18, Weight: 1}},
			"top.bp.100.0":                {{BucketKey: "b1", DocCount: 2, Value: 20, Weight: 1}},
			"top.pr.10.0":                 {{BucketKey: "b1", DocCount: 2, Value: 50, Weight: 1}},
			"top.sst._sstats_count":       {{BucketKey: "b1", DocCount: 2, Value: 2}},
			"top.sst._sstats_min":         {{BucketKey: "b1", DocCount: 2, Value: 3}},
			"top.sst._sstats_max":         {{BucketKey: "b1", DocCount: 2, Value: 5}},
			"top.sst._sstats_avg":         {{BucketKey: "b1", DocCount: 2, Value: 4}},
			"top.sst._sstats_entropy":     {{BucketKey: "b1", DocCount: 2, Value: 1}},
			"top.sst._sstats_total_chars": {{BucketKey: "b1", DocCount: 2, Value: 8}},
			"top.sst._sstats_dist:a":      {{BucketKey: "b1", DocCount: 3}},
			"top.subt":                    {{BucketKey: "b1\x1ffoo", DocCount: 2}},
		}
		bucket := map[string]any{"key": "b1", "doc_count": int64(2)}
		attachSubAggsToBucketIndexedWithSchemaR72("idx", bucket, "top", "b1", subAggs, bucketsByAgg, nil, nil, nil)
		for _, k := range []string{"st", "pct", "bp", "pr", "sst", "subt"} {
			if _, ok := bucket[k]; !ok {
				t.Fatalf("expected sub-agg %q in bucket: %#v", k, bucket)
			}
		}

		// Also cover parentBucketKey == "" branch with Terms sub-agg and key_as_string.
		rootBucket := map[string]any{"key": "root", "doc_count": int64(1)}
		rootSub := map[string]esast.AggSpec{
			"subt": {Terms: &esast.TermsAggSpec{Field: "ts", Size: 5, Format: "yyyy-MM-dd"}},
		}
		rootRows := map[string][]AggRow{
			"top.subt": {{BucketKey: "1704067200000", DocCount: 1}},
		}
		sc := schema.CompileIndexSchema("es_compat", "idx", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"ts": {Type: "date"}},
		})
		attachSubAggsToBucketIndexedWithSchemaR72("idx", rootBucket, "top", "", rootSub, rootRows, nil, nil, sc)
		if _, ok := rootBucket["subt"]; !ok {
			t.Fatalf("expected subt in rootBucket")
		}
	})

	t.Run("composite_and_compare", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_compat", "idx", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"val": {Type: "double"}},
		})
		comp := &esast.CompositeAggSpec{
			Size: 10,
			Sources: []map[string]esast.AggSpec{
				{"val": {Terms: &esast.TermsAggSpec{Field: "val"}}},
			},
		}
		rows := []AggRow{
			{BucketKey: "p\x1f2.5", DocCount: 2},
			{BucketKey: "p\x1f1.5", DocCount: 1},
		}
		res := buildCompositeAggObjectIndexedWithSchemaR72("idx", "comp", "p", comp, nil, rows, nil, nil, nil, sc)
		if _, ok := res["buckets"]; !ok {
			t.Fatalf("expected buckets in composite result: %#v", res)
		}
		if got := compareCompositeSourceValWithSchema(nil, nil, esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "val"}}, sc); got != 0 {
			t.Fatalf("expected 0 for nil==nil, got %d", got)
		}
		descEntry := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "val", Order: map[string]any{"_key": "desc"}}}
		if got := compareCompositeSourceValWithSchema(1.5, 2.5, descEntry, sc); got != 1 {
			t.Fatalf("expected 1 for 1.5 vs 2.5 desc, got %d", got)
		}
		ascEntry := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "val", Order: map[string]any{"_key": "asc"}}}
		if got := compareCompositeSourceValWithSchema(2.5, 1.5, ascEntry, sc); got != 1 {
			t.Fatalf("expected 1 for 2.5 vs 1.5 asc, got %d", got)
		}
	})

	t.Run("rateScaleFactor_and_compareBucketKeyExact64", func(t *testing.T) {
		t.Parallel()
		if got := rateScaleFactor(nil, nil); got != 1.0 {
			t.Fatalf("expected 1.0, got %v", got)
		}
		if got := rateScaleFactor(&esast.RateAggSpec{Unit: "day"}, &esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{}}); got <= 0 {
			t.Fatalf("expected positive scale factor, got %v", got)
		}
		if got := rateScaleFactor(&esast.RateAggSpec{}, &esast.AggSpec{Histogram: &esast.HistogramAggSpec{Interval: 10}}); got != 0.1 {
			t.Fatalf("expected 0.1 for non-date histogram interval=10, got %v", got)
		}
		if got := rateScaleFactor(&esast.RateAggSpec{}, &esast.AggSpec{Histogram: &esast.HistogramAggSpec{Interval: 0}}); got != 1.0 {
			t.Fatalf("expected 1.0 for non-date histogram interval=0, got %v", got)
		}
		if c, ok := compareBucketKeyExact64("18446744073709551615", "18446744073709551615"); !ok || c != 0 {
			t.Fatalf("expected 0,true got %d,%v", c, ok)
		}
		if c, ok := compareBucketKeyExact64("10", "18446744073709551615"); !ok || c != -1 {
			t.Fatalf("expected -1,true got %d,%v", c, ok)
		}
		if c, ok := compareBucketKeyExact64("18446744073709551615", "10"); !ok || c != 1 {
			t.Fatalf("expected 1,true got %d,%v", c, ok)
		}
	})

	t.Run("validatePipelineAggs_and_bucketSort", func(t *testing.T) {
		t.Parallel()
		if msg := validatePipelineAggs(map[string]esast.AggSpec{
			"cp": {ChangePoint: &esast.ChangePointAggSpec{BucketsPath: "missing_agg"}},
		}); msg == "" {
			t.Fatal("expected error for invalid change_point pipeline agg")
		}
		if msg := validatePipelineAggs(map[string]esast.AggSpec{
			"flt": {
				Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"a": {}}},
				Aggs:    map[string]esast.AggSpec{"sub": {Terms: &esast.TermsAggSpec{Field: "k"}}},
			},
			"ab": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "flt>nope"}},
		}); msg == "" {
			t.Fatal("expected error for keyed bucket path ending at non-metric")
		}
		if msg := validatePipelineAggs(map[string]esast.AggSpec{
			"flt": {
				Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"sub": {}}},
				Aggs:    map[string]esast.AggSpec{"sub": {Avg: &esast.MetricAggSpec{Field: "x"}}},
			},
			"ab": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "flt>sub>sub"}},
		}); msg != "" {
			t.Fatalf("unexpected error for key collision path: %s", msg)
		}
		if msg := validatePipelineAggs(map[string]esast.AggSpec{
			"h":  {Histogram: &esast.HistogramAggSpec{Field: "x", Interval: 1}},
			"ab": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "h"}},
		}); msg == "" {
			t.Fatal("expected error for pipeline agg referencing bucket agg directly")
		}

		// evaluateBucketSortPipelineAggs with missing values and _first.
		bsSpec := &esast.BucketSortAggSpec{
			Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "m", Order: "asc", Missing: "_first"}}},
		}
		bks := []map[string]any{
			{"key": "a", "doc_count": int64(2), "m": map[string]any{"value": 5.0}},
			{"key": "b", "doc_count": int64(1)},
			{"key": "c", "doc_count": int64(3)},
		}
		sorted := evaluateBucketSortPipelineAggs(bks, map[string]esast.AggSpec{"bs": {BucketSort: bsSpec}})
		if len(sorted) != 3 {
			t.Fatalf("expected 3 buckets after bucket_sort, got %d", len(sorted))
		}
	})

	t.Run("metric_extraction_and_scripts", func(t *testing.T) {
		t.Parallel()
		b := map[string]any{
			"doc_count": int64(4),
			"sub": map[string]any{
				"doc_count": int64(4),
			},
			"pct": map[string]any{
				"values": map[string]float64{"50.0": 12.5},
			},
			"terms_b": map[string]any{"buckets": []map[string]any{{"key": "x"}}},
			"empty_m": map[string]any{"values": map[string]any{"50.0": nil}},
		}
		if _, ok := extractBucketMetricBySegs(map[string]any{
			"doc_count": int64(0),
			"pct":       map[string]any{"values": map[string]float64{"50.0": 12.5}},
		}, []string{"pct", "50.0"}); ok {
			t.Fatal("expected false for zero doc_count bucket with values")
		}
		if v, ok := extractBucketMetricBySegs(b, []string{"sub", "_count"}); !ok || v != 4 {
			t.Fatalf("expected 4,true got %v,%v", v, ok)
		}
		if v, ok := extractBucketMetricBySegs(b, []string{"pct", "50.0"}); !ok || v != 12.5 {
			t.Fatalf("expected 12.5,true got %v,%v", v, ok)
		}
		if _, ok := extractMatrixStatsFieldMetricR66(nil, []string{"a", "mean"}); ok {
			t.Fatal("expected false for nil matrix stats fields")
		}
		fields := []map[string]any{{"name": "f1", "covariance": map[string]any{"f1": 2.0}}}
		if _, ok := extractMatrixStatsFieldMetricR66(fields, []string{"f1", "covariance", "other"}); ok {
			t.Fatal("expected false for missing subName")
		}
		if _, ok := extractMatrixStatsFieldMetricR66(fields, []string{"missing", "mean"}); ok {
			t.Fatal("expected false for missing field")
		}
		if _, ok := extractBucketMetricMapByPath(nil, ""); ok {
			t.Fatal("expected false for nil bucket")
		}
		if _, ok := extractBucketMetricMapByPath(b, "terms_b"); ok {
			t.Fatal("expected false for bucket container")
		}
		if _, ok := extractBucketMetricMapByPath(map[string]any{
			"doc_count": int64(0),
			"empty_m":   map[string]any{"values": map[string]any{"50.0": nil}},
		}, "empty_m"); ok {
			t.Fatal("expected false for zero doc_count metric map")
		}
		if _, ok := extractBucketMetricMapByPath(b, "nope"); ok {
			t.Fatal("expected false for missing path")
		}
		if _, ok := evalBucketScript(b, nil); ok {
			t.Fatal("expected false for nil spec")
		}
		if _, ok := evalBucketScript(b, &esast.BucketSelectorAggSpec{}); ok {
			t.Fatal("expected false for empty script")
		}
		if v, ok := evalBucketScript(b, &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"cnt": "sub._count"},
			Script:      map[string]any{"source": "params.cnt + params.extra", "params": map[string]any{"extra": 1}},
		}); !ok || v != 5 {
			t.Fatalf("expected 5,true got %v,%v", v, ok)
		}
		if !evalBucketSelector(b, nil) || !evalBucketSelector(b, &esast.BucketSelectorAggSpec{}) {
			t.Fatal("expected true for nil/empty bucket_selector")
		}
		if evalBucketSelector(b, &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"m": "missing_metric"},
			GapPolicy:   "insert_zeros",
			Script:      "params.m > 0",
		}) {
			t.Fatal("expected false for insert_zeros m=0 > 0")
		}
		if !evalBucketSelector(b, &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"cnt": "sub._count"},
			Script:      "params.cnt + 1",
		}) {
			t.Fatal("expected true for truthy numeric bucket_selector result")
		}
		if _, ok := evalBucketArithmeticExprDepth("bad ? 1 : 2", map[string]float64{}, 0); ok {
			t.Fatal("expected false for invalid ternary condition")
		}
		if _, ok := evalBucketArithmeticExprDepth("missing + 1", map[string]float64{}, 0); ok {
			t.Fatal("expected false for missing left + operand")
		}
		if _, ok := evalBucketArithmeticExprDepth("missing * 2", map[string]float64{}, 0); ok {
			t.Fatal("expected false for missing left * operand")
		}
	})

	t.Run("downsampled_unmerged_collect_topHits", func(t *testing.T) {
		t.Parallel()
		dh := &esast.DateHistogramAggSpec{FixedInterval: "1h", TimeZone: "Not/A_TZ"}
		if _, ok := resolveDownsampledDateHistogramSpecR66(dh, nil); ok {
			t.Fatal("expected false for invalid timezone")
		}
		var nilSrv *Server
		nilSrv.recordUnmergedOverwrittenSourceR66("idx", []byte(`{}`))
		srv, _ := newTestServer()
		srv.recordUnmergedOverwrittenSourceR66("", []byte(`{}`))
		srv.recordUnmergedOverwrittenSourceR66("idx", []byte("   "))
		srv.recordUnmergedOverwrittenSourceR66("idx", make([]byte, maxUnmergedBytesPerIndexR67+1))
		srv.mu.Lock()
		srv.unmergedDeletedSources = nil
		srv.unmergedDeletedBytes = nil
		srv.mu.Unlock()
		srv.recordUnmergedOverwrittenSourceR66("idx", []byte(`{"a":1}`))

		var vals []float64
		var keys []string
		collectKeyedValuesFromAggContainerWithZeroPolicy(nil, []string{"a"}, false, false, "", &vals, &keys)
		if len(vals) != 0 {
			t.Fatal("expected no values from nil container")
		}
		hits := buildTopHitsList("idx", []AggRow{{BucketKey: "a\x1fidx\x001"}}, &esast.TopHitsAggSpec{}, nil)
		if len(hits) != 1 {
			t.Fatalf("expected 1 top hit candidate with nil docLookup, got %d", len(hits))
		}
	})
}

func TestRound82Cov_SearchCore_Round64Spatial(t *testing.T) {
	t.Parallel()

	t.Run("utf16_and_ilm_policy", func(t *testing.T) {
		t.Parallel()
		offs := utf16OffsetsToByteOffsetsR64("a\xffb")
		if len(offs) == 0 {
			t.Fatal("expected non-empty utf16 offsets")
		}
		if _, ok := validateILMPolicyBodyR64(nil); !ok {
			t.Fatal("expected nil policy ok")
		}
		if _, ok := validateILMPolicyBodyR64(map[string]any{}); !ok {
			t.Fatal("expected empty policy ok")
		}
		_, _ = validateILMPolicyBodyR64(map[string]any{"phases": map[string]any{"hot": nil, "warm": "bad"}})
	})

	t.Run("parseRawShapes_dateline_holes", func(t *testing.T) {
		t.Parallel()
		if _, ok := parseRawShapesR64("LINESTRING(0 0, 1 1)", false); !ok {
			t.Fatal("expected linestring parsed")
		}
		_, _ = parseRawShapesR64("POLYGON((170 0, -170 0, -170 10, 170 10, 170 0),(175 2, -175 2, -175 5, 175 5, 175 2))", false)
		_, _ = parseRawShapesR64("MULTIPOLYGON((),((0 0, 1 0)),((170 0, -170 0, -170 10, 170 10, 170 0),(175 2, -175 2, -175 5, 175 5, 175 2)))", false)
		_, _ = parseRawShapesR64(map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{[]any{170.0, 0.0}, []any{-170.0, 0.0}, []any{-170.0, 10.0}, []any{170.0, 10.0}, []any{170.0, 0.0}},
				[]any{[]any{175.0, 2.0}, []any{-175.0, 2.0}, []any{-175.0, 5.0}, []any{175.0, 5.0}, []any{175.0, 2.0}},
			},
		}, false)
		_, _ = parseRawShapesR64(map[string]any{
			"type": "multipolygon",
			"coordinates": []any{
				[]any{
					[]any{[]any{170.0, 0.0}, []any{-170.0, 0.0}, []any{-170.0, 10.0}, []any{170.0, 10.0}, []any{170.0, 0.0}},
					[]any{[]any{175.0, 2.0}, []any{-175.0, 2.0}, []any{-175.0, 5.0}, []any{175.0, 5.0}, []any{175.0, 2.0}},
				},
			},
		}, false)
	})

	t.Run("grid_cell_enumeration_edges", func(t *testing.T) {
		t.Parallel()
		x0, y0 := geotileCoordsForLatLonR64(0, -200, -1)
		if x0 != 0 || y0 != 0 {
			t.Fatalf("expected (0,0), got (%d,%d)", x0, y0)
		}
		_, _ = geotileCoordsForLatLonR64(10, 10, 35)

		hugeEnv := parsedGeomR64{kind: geomEnvelopeR64, topLat: 80, botLat: -80, leftLon: -170, rightLon: 170}
		tiles := enumerateGeotileCellsForGeomR64(hugeEnv, 8, false, 0, 0, 0, 0)
		if len(tiles) > 4096 {
			t.Fatalf("expected <=4096 tiles, got %d", len(tiles))
		}
		_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 5, botLat: 1, leftLon: 10, rightLon: 20}, 4, true, 50, 50, 40, 40)

		nanPt := parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.NaN(), 0}}
		if got := enumerateGeohashCellsForGeomR64(nanPt, 4, false, 0, 0, 0, 0); got != nil {
			t.Fatalf("expected nil for NaN point, got %v", got)
		}
		nanEnv := parsedGeomR64{kind: geomEnvelopeR64, topLat: math.NaN(), botLat: 0, leftLon: 0, rightLon: 1}
		if got := enumerateGeohashCellsForGeomR64(nanEnv, 4, false, 0, 0, 0, 0); got != nil {
			t.Fatalf("expected nil for NaN envelope, got %v", got)
		}
		_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 10, botLat: 0, leftLon: 10, rightLon: 20}, 4, true, 50, 50, 40, 40)
		_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{math.NaN(), 0}, {1, 1}}}, 4, false, 0, 0, 0, 0)

		_ = enumerateGeohexCellsForGeomR64(nanPt, 2, false, 0, 0, 0, 0, nil)
		_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{10, 10}}, 2, true, 50, 50, 40, 40, map[uint64]bool{})
	})

	t.Run("runtime_geo_aggs_and_queries", func(t *testing.T) {
		t.Parallel()
		var rows []AggRow
		emitRuntimeGeoBoundsAggRowsR64("gb", "_metric", nil, nil, &rows)
		dlDocs := []runtimeMatchedDoc{
			{doc: map[string]any{"loc": "LINESTRING(170 0, -170 10)"}},
		}
		emitRuntimeGeoBoundsAggRowsR64("gb", "_metric", &esast.GeoBoundsAggSpec{Field: "loc", WrapLongitude: r82scBoolPtr(false)}, dlDocs, &rows)
		emitRuntimeGeoCentroidAggRowsR64("gc", "_metric", &esast.MetricAggSpec{Field: "loc"}, []runtimeMatchedDoc{
			{doc: map[string]any{}},
			{doc: map[string]any{"loc": "POLYGON((0 0, 2 0, 2 2, 0 2, 0 0))"}},
		}, &rows)
		emitRuntimeCartesianCentroidAggRowsR64("cc", "_metric", nil, nil, &rows)
		emitRuntimeCartesianCentroidAggRowsR64("cc", "_metric", &esast.CartesianCentroidAggSpec{Field: "loc"}, []runtimeMatchedDoc{
			{doc: map[string]any{}},
		}, &rows)
		if _, rv, ok := extractGeoLineSortValueR64(runtimeMatchedDoc{doc: map[string]any{}}, "", nil); !ok || rv == nil {
			t.Fatalf("expected default sort value, got %v,%v", rv, ok)
		}
		if _, _, ok := extractGeoLineSortValueR64(runtimeMatchedDoc{doc: map[string]any{}}, "ts", nil); ok {
			t.Fatal("expected false for missing sort field")
		}
		if _, _, ok := extractGeoLineSortValueR64(runtimeMatchedDoc{doc: map[string]any{"ts": []any{"not_a_date"}}}, "ts", nil); ok {
			t.Fatal("expected false for unparseable array sort value")
		}
		emitRuntimeGeoLineAggRowsR64("gl", "_metric", nil, nil, nil, &rows)
		emitRuntimeGeoLineAggRowsR64("gl", "_metric", &esast.GeoLineAggSpec{
			Point: esast.GeoLinePointSpec{Field: "loc"},
			Sort:  &esast.GeoLinePointSpec{Field: "ts"},
		}, []runtimeMatchedDoc{{doc: map[string]any{"loc": "POINT(0 0)"}}}, nil, &rows)

		if evalDocGeoGridQueryR64(nil, map[string]any{}, nil) {
			t.Fatal("expected false for nil geo_grid")
		}
		hexCell, err := spatial.LatLonToCell(0, 0, 3)
		if err == nil {
			hexStr := spatial.CellToString(hexCell)
			_ = evalDocGeoGridQueryR64(nil, map[string]any{"loc": "POLYGON((-1 -1, 1 -1, 1 1, -1 1, -1 -1))"}, &esast.GeoGridQuery{
				Field:  "loc",
				Geohex: hexStr,
			})
		}
		if evalDocGeoShapeQueryR64(nil, map[string]any{}, nil) {
			t.Fatal("expected false for nil geo_shape")
		}
		_ = evalDocGeoShapeQueryR64(nil, map[string]any{"loc": "POINT(0 0)"}, &esast.GeoShapeQuery{
			Field: "loc",
			Shape: map[string]any{"type": "envelope", "coordinates": []any{[]any{-1.0, 1.0}, []any{1.0, -1.0}}},
		})
		if evalDocGeoShapeQueryR64(nil, map[string]any{"loc": "POLYGON((-5 -5, 5 -5, 5 5, -5 5, -5 -5))"}, &esast.GeoShapeQuery{
			Field:    "loc",
			Relation: "within",
			Shape:    map[string]any{"type": "envelope", "coordinates": []any{[]any{-1.0, 1.0}, []any{1.0, -1.0}}},
		}) {
			t.Fatal("expected false for polygon extending outside within envelope")
		}

		if evalDocWithSpatialFallbackWithServerR77(nil, nil, map[string]any{}, &esast.Query{Exists: &esast.ExistsQuery{Field: "missing"}}) {
			t.Fatal("expected false for missing exists field")
		}
		if evalDocWithSpatialFallbackWithServerR77(nil, nil, map[string]any{}, &esast.Query{
			Bool: &esast.BoolQuery{Filter: []esast.Query{{Exists: &esast.ExistsQuery{Field: "missing"}}}},
		}) {
			t.Fatal("expected false for failing bool.filter")
		}
		if evalDocWithSpatialFallbackWithServerR77(nil, nil, map[string]any{}, &esast.Query{
			Bool: &esast.BoolQuery{
				Should:             []esast.Query{{Exists: &esast.ExistsQuery{Field: "missing"}}},
				MinimumShouldMatch: 1,
			},
		}) {
			t.Fatal("expected false for unmet min_should_match")
		}

		mds := hitsToRuntimeMatchedDocsWithSchemasR64([]HitRow{{Index: "idx", ID: "1", Version: 7}}, nil, nil)
		if len(mds) != 1 || mds[0].doc["__meta_version"] != int64(7) {
			t.Fatalf("unexpected matched docs: %#v", mds)
		}
	})
}

func TestRound82Cov_SearchCore_SearchRuntimeEval(t *testing.T) {
	t.Parallel()

	t.Run("queryHasMinScore_and_script_checks", func(t *testing.T) {
		t.Parallel()
		fs := &esast.Query{FunctionScore: &esast.FunctionScoreQuery{MinScore: r82scFloatPtr(0.5)}}
		if !queryHasMinScore(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{Filter: fs}}}}) {
			t.Fatal("expected true for function_score filter with min_score")
		}
		if !queryHasMinScore(&esast.Query{Bool: &esast.BoolQuery{MustNot: []esast.Query{*fs}}}) {
			t.Fatal("expected true for bool.must_not with min_score")
		}
		if !queryHasMinScore(&esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: *fs}}) {
			t.Fatal("expected true for constant_score with min_score")
		}
		if !queryHasMinScore(&esast.Query{Pinned: &esast.PinnedQuery{Organic: fs}}) {
			t.Fatal("expected true for pinned.organic with min_score")
		}
		if !aggSpecHasDirectRuntimeScript(esast.AggSpec{CountedTerms: &esast.TermsAggSpec{Script: "doc['a'].value"}}) {
			t.Fatal("expected true for counted_terms script")
		}
		if !aggSpecHasDirectRuntimeScript(esast.AggSpec{Filters: &esast.FiltersAggSpec{AnonymousFilters: []esast.Query{{Script: &esast.ScriptQuery{Script: map[string]any{"source": "true"}}}}}}) {
			t.Fatal("expected true for anonymous filters script")
		}
		if !aggSpecHasDirectRuntimeScript(esast.AggSpec{TopHits: &esast.TopHitsAggSpec{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Script: map[string]any{"source": "1"}}}}}}) {
			t.Fatal("expected true for top_hits script sort")
		}
		if got := resolveMinimumShouldMatch(nil, 2, true); got != 1 {
			t.Fatalf("expected 1, got %d", got)
		}
		if got := resolveMinimumShouldMatch(nil, 2, false); got != 0 {
			t.Fatalf("expected 0, got %d", got)
		}
	})

	t.Run("sampler_schema_alias_scoring", func(t *testing.T) {
		t.Parallel()
		docs := []runtimeMatchedDoc{
			{hit: HitRow{ID: "1", Score: 2}, doc: map[string]any{"tags": []any{"a", "b"}}},
			{hit: HitRow{ID: "2", Score: 1}, doc: map[string]any{"tags": []any{"a"}}},
		}
		sampled := sampleDocsForSampler(docs, esast.AggSpec{
			DiversifiedSampler: &esast.SamplerAggSpec{Script: "doc['tags'].value"},
		}, nil)
		if len(sampled) == 0 {
			t.Fatal("expected non-empty sampled docs")
		}

		srv, _ := newTestServer()
		srv.mu.Lock()
		sc := schema.CompileIndexSchema("es_compat", "r82sc_idx", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"ts": {Type: "date", Format: "yyyy-MM-dd"}, "val": {Type: "long"}},
		})
		srv.indices["r82sc_idx"] = sc
		srv.aliases["r82sc_alias"] = []string{"r82sc_idx"}
		srv.mu.Unlock()
		if got := srv.getOrCompileReadOnlySchema(context.Background(), "r82sc_alias"); got != sc {
			t.Fatal("expected alias to resolve to compiled schema")
		}
		if srv.docMatchesAliasFilterWithSchema(context.Background(), "r82sc_idx", nil, "1", json.RawMessage("{bad"), &esast.Query{}) {
			t.Fatal("expected false for invalid JSON source")
		}
		srv.applyArrayPromotionDelta(context.Background(), "r82sc_missing", sc, &esast.MappingSpec{})

		_ = scoreNonScriptClauseOnDoc(sc, map[string]any{"val": 1}, &esast.Query{MatchAll: map[string]any{}})
		_ = srv.scoreNonScriptDocWithCorpusR66(context.Background(), "r82sc_idx", sc, map[string]any{"val": 1}, &esast.Query{MatchAll: map[string]any{}}, nil, nil)
	})

	t.Run("runtime_aggs_emitters", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_compat", "r82sc_aggs", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"ts":  {Type: "date", Format: "yyyy-MM-dd"},
				"num": {Type: "double"},
				"tag": {Type: "keyword"},
				"loc": {Type: "geo_point"},
			},
		})
		var rows []AggRow
		emitRuntimeMADAggRows("mad", "_metric", nil, nil, &rows)
		emitRuntimeMADAggRows("mad", "_metric", &esast.MetricAggSpec{Field: "num"}, []runtimeMatchedDoc{{doc: map[string]any{}}}, &rows)

		_, kas, ok := formatTermsBucketKeyAndString("1704067200000", &esast.TermsAggSpec{Field: "ts"}, sc)
		if !ok || kas == "" {
			t.Fatalf("expected date key_as_string, got %q (%v)", kas, ok)
		}
		_, numKAS, numOK := formatTermsBucketKeyAndString("12.5", &esast.TermsAggSpec{Field: "num", Format: "0.00"}, sc)
		if !numOK || numKAS == "" {
			t.Fatalf("expected formatted numeric key_as_string, got %q (%v)", numKAS, numOK)
		}

		// MultiTerms with nil/empty, unifiedFieldTypes fallback, and duplicate tuples.
		emitRuntimeMultiTermsAggRowsWithOptionsR65("mt", "", esast.AggSpec{}, nil, nil, &rows, sc, nil)
		docs := []runtimeMatchedDoc{
			{hit: HitRow{ID: "1"}, doc: map[string]any{"tag": "a", "num": 1.0}},
			{hit: HitRow{ID: "1"}, doc: map[string]any{"tag": "a", "num": 1.0}},
			{hit: HitRow{ID: "2"}, doc: map[string]any{"tag": "b", "num": 2.0}},
		}
		emitRuntimeMultiTermsAggRowsWithOptionsR65("mt", "", esast.AggSpec{
			MultiTerms: &esast.MultiTermsAggSpec{
				Terms: []esast.MultiTermTermSpec{{Field: "tag"}, {Field: "num"}},
			},
		}, docs, docs, &rows, sc, map[string]string{"num": "double"})

		// RareTerms with nil spec, include/exclude, and parentBucketKey.
		emitRuntimeRareTermsAggRows("rt", "", esast.AggSpec{}, nil, &rows, sc)
		emitRuntimeRareTermsAggRows("rt", "p", esast.AggSpec{
			RareTerms: &esast.RareTermsAggSpec{Field: "tag", Include: []any{"a"}, Exclude: []any{"b"}},
		}, docs, &rows, sc)

		// VariableWidthHistogram with nil spec, empty docs, and sub-agg.
		emitRuntimeVariableWidthHistogramAggRows("vwh", "", esast.AggSpec{}, nil, &rows, sc)
		emitRuntimeVariableWidthHistogramAggRows("vwh", "", esast.AggSpec{
			VariableWidthHistogram: &esast.VariableWidthHistogramAggSpec{Field: "num", Buckets: 2},
		}, nil, &rows, sc)
		emitRuntimeVariableWidthHistogramAggRows("vwh", "", esast.AggSpec{
			VariableWidthHistogram: &esast.VariableWidthHistogramAggSpec{Field: "num", Buckets: 2},
			Aggs:                   map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "num"}}},
		}, docs, &rows, sc)

		// GeoDistance with nil spec, bad origin, empty unit, parentBucketKey, sub-agg.
		emitRuntimeGeoDistanceAggRows("gd", "", esast.AggSpec{}, nil, &rows, sc)
		emitRuntimeGeoDistanceAggRows("gd", "", esast.AggSpec{GeoDistance: &esast.GeoDistanceAggSpec{Field: "loc", Origin: "bad"}}, nil, &rows, sc)
		emitRuntimeGeoDistanceAggRows("gd", "p", esast.AggSpec{
			GeoDistance: &esast.GeoDistanceAggSpec{
				Field:  "loc",
				Origin: "0,0",
				Ranges: []esast.RangeAggBucket{{To: 1000.0}},
			},
			Aggs: map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "num"}}},
		}, []runtimeMatchedDoc{{doc: map[string]any{"loc": "0,0", "num": 1.0}}}, &rows, sc)

		// AdjacencyMatrix with nil, empty bucket, parentBucketKey, sub-agg.
		emitRuntimeAdjacencyMatrixAggRows("am", "", esast.AggSpec{}, nil, &rows, sc)
		emitRuntimeAdjacencyMatrixAggRows("am", "p", esast.AggSpec{
			AdjacencyMatrix: &esast.AdjacencyMatrixAggSpec{
				Filters: map[string]esast.Query{
					"a": {Term: map[string]esast.TermEntry{"tag": {Value: "a"}}},
					"z": {Term: map[string]esast.TermEntry{"tag": {Value: "missing"}}},
				},
			},
			Aggs: map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "num"}}},
		}, docs, &rows, sc)

		// Histogram with nil, zero interval, min_doc_count skip.
		emitRuntimeHistogramAggRows("h", "", esast.AggSpec{}, nil, &rows, sc)
		emitRuntimeHistogramAggRows("h", "p", esast.AggSpec{
			Histogram: &esast.HistogramAggSpec{Field: "num", Interval: 0, MinDocCount: r82scIntPtr(5)},
		}, docs, &rows, sc)

		nowUTC := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if ms, ok := parseRuntimeDateRangeBoundMillis("1704067200.5", &esast.RangeAggSpec{Format: "epoch_second"}, nowUTC); !ok || ms <= 0 {
			t.Fatalf("expected epoch_second millis, got %d (%v)", ms, ok)
		}
		if ms, ok := parseRuntimeDateRangeBoundMillis("1704067200000", &esast.RangeAggSpec{}, nowUTC); !ok || ms != 1704067200000 {
			t.Fatalf("expected epoch_millis, got %d (%v)", ms, ok)
		}

		// emitRuntimeAllSubAggRowsWithGlobal: geo_line empty parent + nested with nil rootDoc/rootSchema.
		emitRuntimeAllSubAggRowsWithGlobal("root", "", map[string]esast.AggSpec{
			"gl": {GeoLine: &esast.GeoLineAggSpec{Point: esast.GeoLinePointSpec{Field: "loc"}}},
			"n":  {Nested: &esast.NestedAggSpec{Path: "items"}, Aggs: map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "items.x"}}}},
		}, []runtimeMatchedDoc{{hit: HitRow{ID: "d1"}, doc: map[string]any{"items": []any{map[string]any{"x": 1}}}}}, nil, &rows, sc)

		// partitionDocsByParentBucket: missing date bucket & composite short key.
		dhSpec := esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "1d"}}
		miss := partitionDocsByParentBucket(sc, []runtimeMatchedDoc{{doc: map[string]any{}}}, dhSpec, "__ES_MISSING_BUCKET__")
		if len(miss) != 1 {
			t.Fatalf("expected 1 missing bucket doc, got %d", len(miss))
		}
		compSpec := esast.AggSpec{Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{
			{"a": {Terms: &esast.TermsAggSpec{Field: "tag"}}},
			{"b": {Terms: &esast.TermsAggSpec{Field: "num"}}},
		}}}
		if got := partitionDocsByParentBucket(sc, docs, compSpec, "only_one"); len(got) != len(docs) {
			t.Fatalf("expected unchanged docs for short composite key, got %d", len(got))
		}

		// validateStatsDateFormattingOverflowR65: nil schema and bucket recursion.
		aggsOut := map[string]any{
			"t": map[string]any{
				"buckets": []map[string]any{{"key": "a", "s": map[string]any{"min": 1.0}}},
			},
		}
		aggsSpec := map[string]esast.AggSpec{
			"t": {Terms: &esast.TermsAggSpec{Field: "tag"}, Aggs: map[string]esast.AggSpec{"s": {Stats: &esast.MetricAggSpec{Field: "ts"}}}},
		}
		if err := validateStatsDateFormattingOverflowR65(aggsOut, aggsSpec, map[string]*schema.IndexSchema{"nil_idx": nil}, sc, true); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestRound82Cov_SearchCore_Round62Eval(t *testing.T) {
	t.Parallel()

	t.Run("validateMappedPropertyScripts_and_runtimeMappings", func(t *testing.T) {
		t.Parallel()
		badErr := validateMappedPropertyScriptsR62Search(&esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"f": {Type: "keyword", OnScriptError: "bogus"}},
		})
		if badErr == nil {
			t.Fatal("expected error for invalid on_script_error")
		}
		if err := validateMappedPropertyScriptsR62Search(&esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"f": {Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword", OnScriptError: "bogus"}}},
			},
		}); err == nil {
			t.Fatal("expected error in nested Fields")
		}
		if err := validateMappedPropertyScriptsR62Search(&esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword", OnScriptError: "bogus"}}},
			},
		}); err == nil {
			t.Fatal("expected error in nested Properties")
		}

		setIngestPathIfNoScalarConflictR62Search(nil, "a", 1)
		setIngestPathIfNoScalarConflictR62Search(map[string]any{}, "", 1)
		m := map[string]any{}
		setIngestPathIfNoScalarConflictR62Search(m, "single", 42)
		if m["single"] != 42 {
			t.Fatalf("expected 42, got %#v", m["single"])
		}

		_, _, _, _, err := evalRuntimeMappingsOrderedOnDocWithOutR62Search(nil, map[string]esast.FieldProperty{
			"rt": {Script: "emit('ok')"},
		}, []string{"rt"}, map[string]any{"a": 1}, false)
		if err != nil {
			t.Fatalf("unexpected runtime mapping error: %v", err)
		}

		srv, _ := newTestServer()
		if _, err := srv.EvalRuntimeMappingsOnHitRowsLazyR62Search(nil, nil, nil, &esast.SearchRequest{}, nil, nil); err != nil {
			t.Fatalf("unexpected lazy runtime mapping error: %v", err)
		}
		_, _ = srv.EvalRuntimeMappingsOnHitRowsLazyR62Search(nil, schema.CompileIndexSchema("es_compat", "idx", nil), map[string]esast.FieldProperty{
			"rt": {Type: "keyword", Script: "emit('x')"},
		}, &esast.SearchRequest{}, nil, []HitRow{{ID: "1"}})
	})

	t.Run("explain_ipPrefix_sort_autoDate_sigText_profile", func(t *testing.T) {
		t.Parallel()
		ex := buildSearchHitExplanationR62Search("idx", HitRow{ID: "1", Score: 1.5}, nil, &esast.SearchRequest{
			Rescore: esast.RescoreSlice{{}},
		})
		if ex["description"] != "ConstantScore(*:*)^1.0" {
			t.Fatalf("unexpected nil-query explanation: %#v", ex)
		}
		ex2 := buildSearchHitExplanationR62Search("idx", HitRow{ID: "1", Score: 2.0}, nil, &esast.SearchRequest{
			Query: &esast.Query{Term: map[string]esast.TermEntry{"f": {Value: "v"}}},
		})
		if ex2["value"] != 2.0 {
			t.Fatalf("unexpected term explanation: %#v", ex2)
		}

		var rows []AggRow
		emitRuntimeIPPrefixAggRowsR62Search("ip", "", esast.AggSpec{}, nil, &rows, nil)
		emitRuntimeIPPrefixAggRowsR62Search("ip", "", esast.AggSpec{
			IPPrefix: &esast.IPPrefixAggSpec{Field: "ip", PrefixLength: 24},
			Aggs:     map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "ip"}}},
		}, []runtimeMatchedDoc{
			{doc: map[string]any{"ip": "not_an_ip"}},
			{doc: map[string]any{"ip": "10.0.0.1"}},
			{doc: map[string]any{"ip": "10.0.0.2"}},
		}, &rows, nil)

		bks := []map[string]any{{"key": 2, "doc_count": int64(1)}, {"key": 1, "doc_count": int64(2)}}
		if got := sortHistogramBucketsR62Search(bks, nil); len(got) != 2 {
			t.Fatalf("expected 2 buckets, got %d", len(got))
		}
		_ = sortHistogramBucketsR62Search(bks, "bad_order")
		_ = sortHistogramBucketsR62Search(bks, []any{map[string]any{"_time": "asc"}, "ignored"})

		_ = floorAutoDateCandMillisR62Search(1704067200000, autoDateIntervalR62Search{calYear: 5}, nil)
		_ = floorAutoDateCandMillisR62Search(1704067200000, autoDateIntervalR62Search{fixedMs: 0}, time.UTC)
		emitRuntimeAutoDateHistogramAggRowsR62Search("adh", "", esast.AggSpec{}, nil, &rows, nil)

		if st, _, _ := validateSignificantTextSpecsInAggsR62Search(map[string]esast.AggSpec{
			"st": {SignificantText: &esast.TermsAggSpec{}},
		}, nil); st != http.StatusBadRequest {
			t.Fatalf("expected 400 for empty significant_text field, got %d", st)
		}
		if st, _, _ := validateSignificantTextSpecsInAggsR62Search(map[string]esast.AggSpec{
			"p": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{
				"st": {SignificantText: &esast.TermsAggSpec{Field: "n"}},
			}},
		}, []*schema.IndexSchema{nil, schema.CompileIndexSchema("es_compat", "idx", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"n": {Type: "long"}},
		})}); st != http.StatusBadRequest {
			t.Fatalf("expected 400 for non-text significant_text field, got %d", st)
		}

		emitRuntimeSignificantTextAggRowsR62Search("st", "", esast.AggSpec{}, nil, nil, &rows, nil)

		srv, _ := newTestServer()
		if _, st, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(context.Background(), map[string]any{"k": "1"}, nil, nil, "lk", esast.FieldProperty{
			TargetIndex: "missing_lookup_idx",
			InputField:  "k",
			TargetField: "v",
		}); st != http.StatusBadRequest {
			t.Fatalf("expected 400 for missing lookup index, got %d", st)
		}

		sc := schema.CompileIndexSchema("es_compat", "idx", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"num": {Type: "long"}, "kw": {Type: "keyword"}},
		})
		prof := map[string]any{"shards": []map[string]any{{"aggregations": []map[string]any{}}}}
		_ = enrichSearchProfilePayloadR62Search(srv, prof, sc, &esast.SearchRequest{
			Aggs: map[string]esast.AggSpec{
				"t":  {Terms: &esast.TermsAggSpec{Field: "kw"}},
				"ab": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "t>_count"}},
			},
		}, map[string]any{"t": map[string]any{"buckets": []map[string]any{}}}, 1, []HitRow{{ID: "1", Source: json.RawMessage(`{"kw":"a","num":1}`)}})

		if c := profileAggClassR62Search(esast.AggSpec{Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"a": {}}}}, nil, sc, true, false, false); c != "FilterByFilterAggregator" {
			t.Fatalf("expected FilterByFilterAggregator, got %q", c)
		}
		if c := profileAggClassR62Search(esast.AggSpec{TimeSeries: &esast.TimeSeriesAggSpec{}}, nil, sc, true, false, false); c != "TimeSeriesAggregator" {
			t.Fatalf("expected TimeSeriesAggregator, got %q", c)
		}
		_ = profileAggClassR62Search(esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "num"}}, nil, sc, true, false, false)
	})
}

func TestRound82Cov_SearchCore_Round63Runtime(t *testing.T) {
	t.Parallel()

	t.Run("script_sources_and_allowlist", func(t *testing.T) {
		t.Parallel()
		if _, ok := extractUntrimmedScriptSourceR63(nil); ok {
			t.Fatal("expected false for nil")
		}
		if _, ok := extractUntrimmedScriptSourceR63(&esast.ScriptSpec{ID: "stored"}); ok {
			t.Fatal("expected false for *ScriptSpec with ID")
		}
		if _, ok := extractUntrimmedScriptSourceR63(esast.ScriptSpec{ID: "stored"}); ok {
			t.Fatal("expected false for ScriptSpec with ID")
		}
		if _, ok := extractUntrimmedScriptSourceR63(12345); ok {
			t.Fatal("expected false for int")
		}

		srv, _ := newTestServer()
		srv.mu.Lock()
		srv.clusterPersistentSettings = map[string]any{
			"script": map[string]any{"allowed_contexts": "aggs"},
		}
		srv.mu.Unlock()
		st, _, _ := validateScriptedMetricAllowListR63Search(srv, map[string]esast.AggSpec{
			"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: nil, MapScript: 12345}},
		})
		_ = st
	})

	t.Run("show_distribution_and_terms_formatting", func(t *testing.T) {
		t.Parallel()
		if aggHasShowDistributionFromRawR65([]byte("{bad"), "a") {
			t.Fatal("expected false for invalid JSON")
		}
		if aggHasShowDistributionFromRawR65([]byte(`{"aggs":{}}`), "missing") {
			t.Fatal("expected false for missing agg")
		}
		if !aggHasShowDistributionFromRawR65([]byte(`{"aggs":{"s":{"string_stats":{"show_distribution":"true"}}}}`), "s") {
			t.Fatal("expected true for string true show_distribution")
		}
		if aggHasShowDistributionFromRawR65([]byte(`{"aggs":{"s":{"string_stats":{}}}}`), "s") {
			t.Fatal("expected false when unset")
		}

		scBool := schema.CompileIndexSchema("es_compat", "b", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"flag": {Type: "boolean"}, "f": {Type: "double"}},
		})
		_, _, _ = formatTermsBucketKeyAndStringWithScopeR63(nil, "true", &esast.TermsAggSpec{Field: "flag"}, scBool)
		scope := &activeSearchScope{schemasByIndex: map[string]*schema.IndexSchema{"nil": nil, "b": scBool}}
		_, kas, ok := formatTermsBucketKeyAndStringWithScopeR63(scope, "3.5", &esast.TermsAggSpec{Field: "f", Format: "0.00"}, scBool)
		if !ok || kas == "" {
			t.Fatalf("expected formatted float, got %q (%v)", kas, ok)
		}
	})

	t.Run("http_handlers_edge_paths", func(t *testing.T) {
		t.Parallel()
		srv, _ := newTestServer()
		doJSON(t, srv, http.MethodPut, "/r82sc_open_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
		srv.mu.Lock()
		srv.closedIndices["r82sc_open_idx"] = true
		srv.mu.Unlock()
		req := httptest.NewRequest(http.MethodPost, "/r82sc_open_idx,,/_open", nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("unexpected open error: %d %s", rec.Code, rec.Body.String())
		}

		req2 := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader("{bad"))
		rec2 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec2, req2)
		if rec2.Code < 400 {
			t.Fatalf("expected 4xx for bad reindex JSON, got %d", rec2.Code)
		}

		emitRawBodyDeprecationWarningsR63(httptest.NewRecorder(), srv, httptest.NewRequest(http.MethodGet, "/_search", nil), []byte("{bad"))
		emitRawBodyDeprecationWarningsR63(httptest.NewRecorder(), srv, httptest.NewRequest(http.MethodGet, "/_search", nil), []byte(`{"aggs":[{"date_histogram":{"interval":"1d"}}]}`))
	})

	t.Run("misc_round63_helpers", func(t *testing.T) {
		t.Parallel()
		if _, ok := extractTSDBRoutingHashValueR63(HitRow{}, "idx", nil); ok {
			t.Fatal("expected false for nil schema")
		}
		srv, _ := newTestServer()
		if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "", nil); err != nil {
			t.Fatalf("expected nil err for empty backfill, got %v", err)
		}
		srv.populateMissingTokenCountValuesFromBackendR63(nil, "", nil, "", nil, nil)

		if st, _, _ := srv.validateTermsLookupsExistForReqR81(nil, nil); st != 0 {
			t.Fatalf("expected 0 for nil req, got %d", st)
		}
		doJSON(t, srv, http.MethodPut, "/r82sc_cat_idx", `{}`)
		_, _, _ = srv.validateTermsLookupsExistForReqR81(nil, &esast.SearchRequest{
			KNN: esast.KNNSlice{{Filter: []esast.Query{{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{
				"k1": {Index: "", ID: "1", Path: "a"},
				"k2": {Index: "r82sc_nope", ID: "1", Path: "a"},
			}}}}}},
		})

		if cl := clusterVariableWidthHistogramR63(nil, nil); cl != nil {
			t.Fatalf("expected nil clusters, got %#v", cl)
		}
		if cl := clusterVariableWidthHistogramR63(nil, &esast.VariableWidthHistogramAggSpec{Field: "x", Buckets: 0}); cl != nil {
			t.Fatalf("expected nil clusters for empty docs, got %#v", cl)
		}

		nowUTC := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if idxs := sortedRuntimeRangeAggIndicesAscR63(nil, false, false, nowUTC); idxs != nil {
			t.Fatalf("expected nil for nil rangeSpec, got %#v", idxs)
		}
		idxs := sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
			Ranges: []esast.RangeAggBucket{{To: 10.0}, {From: 10.0}},
		}, false, false, nowUTC)
		if len(idxs) != 2 {
			t.Fatalf("expected 2 sorted range indices, got %#v", idxs)
		}

		snips := buildHighlightedSnippetsModeAwareWithFieldTypeR63(
			[]string{"hello world."}, regexp.MustCompile(`world`), "<em>", "</em>", false, 100, 1, 0, -1, "plain", false,
		)
		if len(snips) == 0 {
			t.Fatal("expected highlighted snippet")
		}

		if mq := collectPercolateMultiDocMatchedQueriesMapR63(nil, nil, nil); mq != nil {
			t.Fatalf("expected nil for nil percolate input, got %#v", mq)
		}
		if _, ok := parseCompositeDateBoundWithTZR63(nil, nil, nowUTC); ok {
			t.Fatal("expected false for nil composite bound")
		}
		if _, ok := parseCompositeDateBoundWithTZR63("   ", &esast.DateHistogramAggSpec{}, nowUTC); ok {
			t.Fatal("expected false for blank composite bound")
		}
		if _, ok := parseCompositeDateBoundWithTZR63(struct{}{}, &esast.DateHistogramAggSpec{}, nowUTC); ok {
			t.Fatal("expected false for unsupported composite bound type")
		}

		scIP := schema.CompileIndexSchema("es_compat", "ip_idx", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"addr": {Type: "ip"}, "kw": {Type: "keyword"}},
		})
		_ = detectCrossIndexTermsValueTypeShardFailureMapR65(
			[]string{"nil_idx", "ip_idx"},
			map[string]*schema.IndexSchema{"nil_idx": nil, "ip_idx": scIP},
			map[string]esast.AggSpec{
				"a": {Terms: &esast.TermsAggSpec{Field: "missing", ValueType: "ip"}},
				"b": {Terms: &esast.TermsAggSpec{Field: "kw", ValueType: "ip"}},
				"c": {Terms: &esast.TermsAggSpec{Field: "addr", ValueType: "long"}},
			},
		)

		kept, _, failed, _, _, _ := evalMultiIndexScriptFieldsWithPartialFailuresR63(srv, nil, []string{"ip_idx"}, "ip_idx", nil, map[string]*schema.IndexSchema{"ip_idx": scIP}, &esast.SearchRequest{})
		if len(kept) != 0 || failed != 0 {
			t.Fatalf("unexpected partial failure result: kept=%d failed=%d", len(kept), failed)
		}
	})
}

func TestRound82Cov_SearchCore_SearchExec(t *testing.T) {
	t.Parallel()

	t.Run("terms_lookup_agg_walkers", func(t *testing.T) {
		t.Parallel()
		lkQ := &esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"f": {Index: "other", ID: "1", Path: "v"}}}}
		compAgg := esast.AggSpec{Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{
			{"s": {Filter: lkQ}},
		}}}
		if !hasTermsLookupInAggSpec(compAgg) {
			t.Fatal("expected true for composite source lookup")
		}
		thAgg := esast.AggSpec{TopHits: &esast.TopHitsAggSpec{
			Highlight: &esast.HighlightSpec{Fields: map[string]any{"body": map[string]any{"highlight_query": map[string]any{"terms": map[string]any{"f": map[string]any{"index": "other", "id": "1", "path": "v"}}}}}},
		}}
		_ = hasTermsLookupInAggSpec(thAgg)
		if !hasTermsLookupInAggSpec(esast.AggSpec{Aggs: map[string]esast.AggSpec{"sub": {Filter: lkQ}}}) {
			t.Fatal("expected true for sub-agg lookup")
		}
		srv, _ := newTestServer()
		srv.resolveTermsLookupsInAggSpec(context.Background(), nil)
		sp := esast.AggSpec{Aggregations: map[string]esast.AggSpec{"sub": {Filter: &esast.Query{MatchAll: map[string]any{}}}}}
		srv.resolveTermsLookupsInAggSpec(context.Background(), &sp)
	})

	t.Run("search_after_sort_and_collapse", func(t *testing.T) {
		t.Parallel()
		sorts := []esast.SortSpec{
			{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}},
		}
		if comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2"}, sorts) >= 0 {
			t.Fatal("expected 10.0.0.1 < 10.0.0.2")
		}
		if comparePreparedSortKeysR75([]any{"10.0.0.2"}, []any{"10.0.0.1"}, sorts) <= 0 {
			t.Fatal("expected 10.0.0.2 > 10.0.0.1")
		}
		if comparePreparedSortKeysR75([]any{}, []any{"10.0.0.1"}, sorts) != 0 {
			t.Fatal("expected 0 for short valsA")
		}
		_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"ip":"10.0.0.2"}`)}, sorts, []any{"10.0.0.1"}, nil)
		_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"ip":"10.0.0.1"}`)}, sorts, []any{"10.0.0.2"}, nil)
		_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"ip":"10.0.0.1"}`)}, sorts, []any{}, nil)
		_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"_tsid":"0001"}`)}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_tsid", Order: "asc"}}}, []any{"0002"}, nil)

		scBool := schema.CompileIndexSchema("es_compat", "cb", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"flag": {Type: "boolean"}, "dt": {Type: "date"}},
		})
		bv := collectCollapseCandidateValues(HitRow{Source: json.RawMessage(`{"flag":1.5}`)}, "flag", scBool)
		if len(bv) != 1 || bv[0] != true {
			t.Fatalf("expected [true], got %#v", bv)
		}
		dv := collectCollapseCandidateValues(HitRow{Source: json.RawMessage(`{"dt":"2024-01-01T00:00:00Z"}`)}, "dt", scBool)
		if len(dv) != 1 {
			t.Fatalf("expected 1 date candidate, got %#v", dv)
		}
	})

	t.Run("suggest_and_explain_handlers", func(t *testing.T) {
		t.Parallel()
		srv, _ := newTestServer()
		doJSON(t, srv, http.MethodPut, "/r82sc_sug", `{"mappings":{"properties":{"sug":{"type":"completion"},"txt":{"type":"text"}}}}`)
		hits := []HitRow{
			{Index: "r82sc_sug", ID: "1", Source: json.RawMessage(`{"sug":{"input":["alpha","beta"]},"txt":"hello"}`)},
			{Index: "r82sc_sug", ID: "2", Source: json.RawMessage(`{"sug":{"input":"gamma"},"txt":"world"}`)},
		}
		sug, st, _, _ := srv.evaluateSearchSuggest(
			context.Background(),
			[]string{"r82sc_sug"},
			nil,
			map[string]*schema.IndexSchema{"r82sc_sug": nil},
			nil,
			&esast.SearchRequest{},
			map[string]esast.SuggestSpec{
				"c": {Prefix: "a", Completion: &esast.CompletionSuggestSpec{Field: "sug", Size: 5}},
				"t": {Text: "", Term: &esast.TermSuggestSpec{Field: "txt"}},
			},
			hits,
		)
		if st != 0 || sug == nil {
			t.Fatalf("unexpected suggest result st=%d sug=%#v", st, sug)
		}

		req := httptest.NewRequest(http.MethodPost, "/r82sc_unknown/_doris_explain", strings.NewReader(`{"query":{"match_all":{}}}`))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("unexpected doris_explain status %d: %s", rec.Code, rec.Body.String())
		}
	})
}

func TestRound82Cov_SearchCore_MemBackend(t *testing.T) {
	t.Parallel()

	mem := NewMemoryBackend(false)
	mem.mu.Lock()
	mem.duplicateTables["r82sc_dup"] = true
	mem.mu.Unlock()
	if err := mem.StreamLoad(context.Background(), "r82sc_dup", []byte("\n{\"_id\":\"1\",\"k\":\"a\"}\n   \n{\"_id\":\"2\",\"k\":\"b\"}\n"), true); err != nil {
		t.Fatalf("StreamLoad failed: %v", err)
	}
	if err := mem.DeleteDocsByIDs(context.Background(), "es_compat", "r82sc_dup", nil); err != nil {
		t.Fatalf("DeleteDocsByIDs empty failed: %v", err)
	}
	if err := mem.DeleteDocsByIDs(context.Background(), "es_compat", "r82sc_nonexistent", []string{"1"}); err != nil {
		t.Fatalf("DeleteDocsByIDs missing table failed: %v", err)
	}
	if err := mem.DeleteDocsByIDs(context.Background(), "es_compat", "r82sc_dup", []string{"1"}); err != nil {
		t.Fatalf("DeleteDocsByIDs dup failed: %v", err)
	}
	mem.mu.Lock()
	remaining := len(mem.dupRows["r82sc_dup"])
	mem.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("expected 1 remaining dup row, got %d", remaining)
	}

	if got := memEvalFromUnixtime(map[string]any{"t": 100.0}, "t + 1"); got == nil {
		t.Fatal("expected non-nil from_unixtime arithmetic result")
	}
	if got := memEvalFromUnixtime(map[string]any{}, "-0.25"); got == nil {
		t.Fatal("expected non-nil from_unixtime negative fractional result")
	}
	if got := memEvalDaysAddR79MemoR85(map[string]any{"d": 2.0}, "'2024-01-01 00:00:00'", "d + 1", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatal("expected non-nil days_add arithmetic result")
	}

	row := map[string]any{"msg": "hello world"}
	if evalDoris4SearchDSLR80Mem(row, ") AND OR", "msg", "ALL") {
		t.Fatal("expected false for malformed DSL tokens")
	}

	rows := finalizeMemTermsBucketsR79(func(r []AggRow) []AggRow { return r }, "agg", map[string]int64{"a": 2, "b": 1}, "", " , ", 10)
	if len(rows) != 2 {
		t.Fatalf("expected 2 terms buckets, got %d", len(rows))
	}
}

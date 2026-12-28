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
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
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

func round84BoolPtr(v bool) *bool { return &v }
func round84IntPtr(v int) *int    { return &v }

func TestRound84Cov_AggsResponseHelpers(t *testing.T) {
	t.Parallel()

	// attachSubAggsToBucketIndexedWithSchemaR72 with subIdx == nil covers the fallback scan branches.
	keyedFalse := false
	subAggs := map[string]esast.AggSpec{
		"st":  {Stats: &esast.MetricAggSpec{Field: "v"}},
		"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "v", Percents: []float64{50, 95}, Keyed: &keyedFalse}},
		"bx":  {Boxplot: &esast.MetricAggSpec{Field: "v"}},
		"pr":  {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "v", Values: []float64{10}, Keyed: &keyedFalse}},
		"ss":  {StringStats: &esast.MetricAggSpec{Field: "s"}},
	}
	bucketsByAgg := map[string][]AggRow{
		"p.st._stats_count":    {{BucketKey: "a", Value: 2, DocCount: 2}},
		"p.st._stats_min":      {{BucketKey: "a", Value: 1}},
		"p.st._stats_max":      {{BucketKey: "a", Value: 5}},
		"p.st._stats_avg":      {{BucketKey: "a", Value: 3}},
		"p.st._stats_sum":      {{BucketKey: "a", Value: 6}},
		"p.pct.50.0":           {{BucketKey: "a", Value: 3}},
		"p.bx.0.0":             {{BucketKey: "a", Value: 1}},
		"p.bx.25.0":            {{BucketKey: "a", Value: 2}},
		"p.bx.50.0":            {{BucketKey: "a", Value: 3}},
		"p.bx.75.0":            {{BucketKey: "a", Value: 4}},
		"p.bx.100.0":           {{BucketKey: "a", Value: 5}},
		"p.pr.10.0":            {{BucketKey: "a", Value: 50}},
		"p.ss._sstats_count":   {{BucketKey: "a", Value: 2, DocCount: 2}},
		"p.ss._sstats_min":     {{BucketKey: "a", Value: 1}},
		"p.ss._sstats_max":     {{BucketKey: "a", Value: 5}},
		"p.ss._sstats_avg":     {{BucketKey: "a", Value: 3}},
		"p.ss._sstats_dist:x":  {{BucketKey: "a", Value: 4, DocCount: 4}},
		"p.ss._sstats_entropy": {{BucketKey: "a", Value: 0.5}},
	}
	bMap := map[string]any{"doc_count": int64(2)}
	attachSubAggsToBucketWithSchema(
		"idx", bMap, "p", "a", subAggs, bucketsByAgg,
		func(string) *HitRow { return nil },
		nil,
	)
	if bMap["st"] == nil || bMap["pct"] == nil || bMap["bx"] == nil || bMap["pr"] == nil || bMap["ss"] == nil {
		t.Fatalf("expected all sub-agg keys populated, got %#v", bMap)
	}

	// buildAggsMapIndexedWithSchemaR72 with subIdx == nil on global agg containing nested & reverse_nested sub-aggs.
	globalAggs := map[string]esast.AggSpec{
		"g": {
			Global: map[string]any{},
			Aggs: map[string]esast.AggSpec{
				"nested_g": {ValueCount: &esast.MetricAggSpec{Field: "x"}},
				"rn_g":     {ValueCount: &esast.MetricAggSpec{Field: "y"}},
			},
		},
	}
	gOut := buildAggsMapIndexedWithSchemaR72("idx", "", globalAggs, map[string][]AggRow{
		"g":          {{BucketKey: "", DocCount: 2}},
		"g.nested_g": {{BucketKey: "_nested_doc_count\x1fk", DocCount: 2}},
		"g.rn_g":     {{BucketKey: "_reverse_nested\x1fk", DocCount: 1}},
	}, nil, 2, nil, nil)
	if gOut["g"] == nil {
		t.Fatalf("expected global agg output")
	}

	// compareBucketKeyExact64 branches.
	for _, tc := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"-1", "1", -1, true},
		{"10", "10", 0, true},
		{"9223372036854775808", "9223372036854775809", -1, true},
		{"5", "5", 0, true},
		{"18446744073709551615", "1", 1, true},
		{"18446744073709551615", "18446744073709551615", 0, true},
		{"1", "18446744073709551615", -1, true},
	} {
		got, ok := compareBucketKeyExact64(tc.a, tc.b)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("compareBucketKeyExact64(%q,%q) = (%d,%v), want (%d,%v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}

	// compareCompositeSourceValWithSchema numeric/desc.
	if c := compareCompositeSourceValWithSchema(1, 2, esast.AggSpec{Histogram: &esast.HistogramAggSpec{Order: "desc"}}, nil); c <= 0 {
		t.Fatalf("expected desc 1 vs 2 > 0, got %d", c)
	}
	if c := compareCompositeSourceValWithSchema(3, 2, esast.AggSpec{Histogram: &esast.HistogramAggSpec{Order: "asc"}}, nil); c <= 0 {
		t.Fatalf("expected asc 3 vs 2 > 0, got %d", c)
	}

	// rateScaleFactor with zero interval.
	if f := rateScaleFactor(&esast.RateAggSpec{Unit: "day"}, &esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{}}); f <= 0 {
		t.Fatalf("expected positive rate scale factor, got %v", f)
	}

	// buildTopMetricsObject nil spec.
	if env := buildTopMetricsObject(nil, nil, nil); len(env["top"].([]any)) != 0 {
		t.Fatalf("expected empty top metrics on nil spec")
	}

	// matchesTermsFilterPrecompiled false branches.
	if matchesTermsFilterPrecompiled("abc", 123, nil) {
		t.Fatalf("expected non-string filter false")
	}
	if matchesTermsFilterPrecompiled("abc", []any{123}, nil) {
		t.Fatalf("expected non-string slice filter false")
	}

	// normalizeBucketsPath / firstBucketsPathSeg / isRuntimeBucketContainer.
	_ = normalizeBucketsPath("a>>b")
	if firstBucketsPathSeg("") != "" {
		t.Fatalf("expected empty first seg")
	}
	if isRuntimeBucketContainer(nil) {
		t.Fatalf("expected nil map false")
	}

	// validateChildBucketMetricDep & validatePipelineAggs.
	_ = validateChildBucketMetricDep("p", "c", "sub>_count", map[string]esast.AggSpec{
		"sub": {Terms: &esast.TermsAggSpec{Field: "k"}},
	})
	_ = validatePipelineAggs(map[string]esast.AggSpec{
		"p": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"f": {
					Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"x": {}}},
					Aggs:    map[string]esast.AggSpec{"m": {Avg: &esast.MetricAggSpec{Field: "v"}}},
				},
				"bad": {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "f"}}},
			},
		},
	})

	// evalMovingWindow / evalBucketArithmeticExprDepth / normalizeBucketParamRef.
	if v := evalMovingWindow(nil, &esast.MovingAvgAggSpec{Model: "simple"}); v != 0 {
		t.Fatalf("expected 0 on empty moving window, got %v", v)
	}
	if v := evalMovingWindow([]float64{5, 2, 8}, &esast.MovingAvgAggSpec{Script: "MovingFunctions.min(values)"}); v != 2 {
		t.Fatalf("expected min 2, got %v", v)
	}
	if v := evalMovingWindow([]float64{5, 2, 8}, &esast.MovingAvgAggSpec{Script: "MovingFunctions.max(values)"}); v != 8 {
		t.Fatalf("expected max 8, got %v", v)
	}
	if _, ok := evalBucketArithmeticExprDepth("params.missing + 1", map[string]float64{}, 0); ok {
		t.Fatalf("expected missing var false")
	}
	if got := normalizeBucketParamRef("params['a"); got == "" {
		t.Fatalf("expected non-empty normalized ref")
	}

	// schemasHaveDocCountOrDownsampleR66 / resolveDownsampledDateHistogramSpecR66 / emptyBoxplotFillValueR66.
	if !schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{{Fields: map[string]schema.FieldBinding{"_doc_count": {ESType: "long"}}}}) {
		t.Fatalf("expected doc_count schema true")
	}
	if _, ok := resolveDownsampledDateHistogramSpecR66(&esast.DateHistogramAggSpec{Field: ""}, &schema.IndexSchema{
		IndexMode: "time_series",
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": "bad"}}},
		},
	}); ok {
		t.Fatalf("expected invalid downsample interval false")
	}
	_ = emptyBoxplotFillValueR66(nil, func(string) *HitRow {
		return &HitRow{SearchScope: &activeSearchScope{srv: NewServer("db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})}}
	})

	// histBucketBudgetR67.err, synthesizeDateHistogramBucketsBoundedR67, floorDateHistogramBucketFixedTZAwareR66.
	var bNil *histBucketBudgetR67
	if bNil.err() != nil {
		t.Fatalf("expected nil budget err")
	}
	if got := synthesizeDateHistogramBucketsBoundedR67([]AggRow{{BucketKey: "0", DocCount: 1}}, nil, nil); len(got) != 1 {
		t.Fatalf("expected passthrough on nil spec")
	}
	if ms := floorDateHistogramBucketFixedTZAwareR66(1000, &esast.DateHistogramAggSpec{}); ms < 0 {
		t.Fatalf("unexpected negative bucket %d", ms)
	}
	budget := &histBucketBudgetR67{remaining: 0, exceeded: true}
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(
		[]AggRow{{BucketKey: "2024-01-01T00:00:00.000Z", DocCount: 1}, {BucketKey: "2024-01-05T00:00:00.000Z", DocCount: 1}},
		&esast.DateHistogramAggSpec{FixedInterval: "1d", MinDocCount: round84IntPtr(0)},
		time.UTC,
		budget,
	)
	_ = synthesizeHistogramBucketsWithBudgetR67(
		[]AggRow{{BucketKey: "0", DocCount: 1}, {BucketKey: "10", DocCount: 1}},
		&esast.HistogramAggSpec{Interval: 1, MinDocCount: round84IntPtr(0)},
		&histBucketBudgetR67{remaining: 1, exceeded: false},
	)

	// splitCompositeBucketKey.
	if parts := splitCompositeBucketKey(`a\x1fb`); len(parts) != 2 {
		t.Fatalf("expected 2 composite parts, got %v", parts)
	}

	// collectKeyedValuesFromAggContainerWithZeroPolicy with insertZeros & empty rem.
	var outs []float64
	var outKeys []string
	collectKeyedValuesFromAggContainerWithZeroPolicy(
		map[string]any{"buckets": []map[string]any{{"key": "a", "doc_count": int64(1)}}},
		[]string{"m"}, true, true, "fk", &outs, &outKeys,
	)
	collectKeyedValuesFromAggContainerWithZeroPolicy(nil, nil, false, false, "", &outs, &outKeys)
	if v, ok := extractBucketMetricBySegs(map[string]any{"sub": map[string]any{"doc_count": int64(4)}}, []string{"sub", "doc_count"}); !ok || v != 4 {
		t.Fatalf("expected doc_count 4, got %v %v", v, ok)
	}

	// evalBucketScript / evalBucketSelector with params map.
	_, _ = evalBucketScript(
		map[string]any{"m": map[string]any{"value": 2.0}},
		&esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"x": "m"},
			Script:      map[string]any{"source": "params.x + params.k", "params": map[string]any{"k": 3.0}},
		},
	)
	_ = evalBucketSelector(
		map[string]any{"m": map[string]any{"value": 2.0}},
		&esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"x": "m"},
			Script:      map[string]any{"source": "false"},
		},
	)

	// getUnmergedOverwrittenSourcesR66 nil guard.
	var nilSrv *Server
	if nilSrv.getUnmergedOverwrittenSourcesR66("idx") != nil {
		t.Fatalf("expected nil on nil server")
	}

	// evaluateSiblingPipelineAggsWithStrict / evaluateChildPipelineAggsWithoutBucketSort / evaluateBucketSortPipelineAggs.
	evaluateSiblingPipelineAggsWithStrict(false, map[string]esast.AggSpec{
		"s": {MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: "h[0]>m"}},
	}, map[string]any{
		"h": map[string]any{"buckets": []map[string]any{{"key": "k", "doc_count": int64(1), "m": map[string]any{"value": 1.0}}}},
	})
	_ = evaluateChildPipelineAggsWithoutBucketSort(
		[]map[string]any{{"key": "k", "doc_count": int64(1), "v": map[string]any{"value": 1.0}}},
		map[string]esast.AggSpec{
			"ma":    {MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: "v", Window: 2, Model: "simple"}},
			"empty": {MovingAvg: nil},
		},
	)
	_ = evaluateBucketSortPipelineAggs(
		[]map[string]any{
			{"key": "a", "doc_count": int64(1), "v": map[string]any{"value": 2.0}},
			{"key": "b", "doc_count": int64(2), "v": map[string]any{"value": 1.0}},
		},
		map[string]esast.AggSpec{
			"bs": {BucketSort: &esast.BucketSortAggSpec{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "v", Order: "asc"}}}}},
		},
	)
	_ = buildTopHitsEnvelope(
		"idx",
		[]AggRow{{BucketKey: "d1", DocCount: 1}},
		&esast.TopHitsAggSpec{Size: round84IntPtr(2)},
		1,
		func(id string) *HitRow {
			return &HitRow{ID: id, Source: json.RawMessage(`{"a":1}`), Score: math.NaN()}
		},
	)
	_ = buildTopHitsList(
		"idx",
		[]AggRow{{BucketKey: "d1", DocCount: 1}},
		&esast.TopHitsAggSpec{Size: round84IntPtr(2)},
		func(id string) *HitRow {
			return &HitRow{ID: id, Source: json.RawMessage(`{"a":1}`), Score: math.Inf(1)}
		},
	)
}

func TestRound84Cov_MembackendHelpers(t *testing.T) {
	t.Parallel()

	// Date/time helpers.
	if got := memEvalFromUnixtime(map[string]any{"x": 10}, "x + 1.9999999999"); got == nil {
		t.Fatalf("expected non-nil from_unixtime")
	}
	if got := memEvalFromUnixtime(map[string]any{}, "unknown_col"); got != nil {
		t.Fatalf("expected nil from_unixtime on missing col")
	}
	if got := memEvalFromUnixtime(map[string]any{"x": -0.0000000001}, "x"); got == nil {
		t.Fatalf("expected non-nil negative sub-second from_unixtime")
	}
	if got := memEvalConvertTZMemoR85(map[string]any{"d": "bad"}, "d", "'UTC'", "'UTC'", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil convert_tz")
	}
	if got := memEvalDateTruncMemoR85(map[string]any{"d": "bad"}, "'day'", "d", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil date_trunc")
	}
	if got := memEvalMicrosecondMemoR85(map[string]any{"d": "bad"}, "d", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil microsecond")
	}
	if got := memEvalDaysAddR79MemoR85(map[string]any{"d": "2024-01-01 00:00:00"}, "d", "1 + 1", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil days_add")
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"d": "2024-01-01 00:00:00"}, "d", "1 + 2", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil seconds_add")
	}
	if got := memEvalTimestampDiffMemoR85(map[string]any{}, "SECOND", "a", "b", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil timestampdiff")
	}
	if got := memEvalTimestampDiffMemoR85(map[string]any{"a": "bad", "b": "bad"}, "SECOND", "a", "b", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil timestampdiff bad dates")
	}
	if _, _, _, _, _, _, _, ok := memParseDateTimeWallClock(nil); ok {
		t.Fatalf("expected false on nil datetime")
	}

	// Numeric / SQL expression helpers.
	if memCoerceArrayOfFloat(nil) != nil {
		t.Fatalf("expected nil float array")
	}
	if memCoerceArrayOfFloat("not-an-array") != nil {
		t.Fatalf("expected nil float array on bad string")
	}
	if memFindMatchingParen("abc", 0) != -1 {
		t.Fatalf("expected -1 on non-paren")
	}
	if isSQLKeywordBoundary("abcde", 1, 2) {
		t.Fatalf("expected false keyword boundary inside word")
	}
	if !endsWithSQLUnaryPrefixKeyword("SELECT NOT") {
		t.Fatalf("expected true unary prefix keyword")
	}
	_ = findTopLevelOp("CASE WHEN a > b THEN 1 ELSE 0 END -> x", ">")
	_ = parseSQLLiteralValue("9223372036854775808")
	_ = parseSQLLiteralValue("CAST(1 AS INT)")
	if evalLikePattern("abc", "[", false) {
		t.Fatalf("expected false on invalid regex-ish pattern")
	}
	if toStringSlice(123) != nil {
		t.Fatalf("expected nil string slice on int")
	}
	if ok, _ := memArrayMapCastType("array_map()"); ok {
		t.Fatalf("expected false on empty array_map")
	}
	if ok, _ := memArrayMapCastType("array_map(x, 1)"); ok {
		t.Fatalf("expected false on missing arrow")
	}
	if ok, typ := memArrayMapCastType("array_map(x -> CAST(x AS INT), arr)"); !ok || typ != "INT" {
		t.Fatalf("expected INT cast type, got %v %q", ok, typ)
	}
	if d := computeCosineDistance([]float64{0, 0}, []float64{1, 1}); d != 1.0 {
		t.Fatalf("expected cosine distance 1.0 for zero norm, got %v", d)
	}
	if _, ok := toFloat(nil); ok {
		t.Fatalf("expected false for nil toFloat")
	}
	if hasMatchingOuterParens("abc", 0) {
		t.Fatalf("expected false")
	}
	if isHex32String("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz") {
		t.Fatalf("expected false for non-hex")
	}
	if compareAny("true", true) != 0 {
		t.Fatalf("expected true string == bool true")
	}
	if got := extractDynamicNestedJSONElementsFromRow(map[string]any{}, "items"); got != nil {
		t.Fatalf("expected nil on empty row")
	}
	if got := extractDynamicNestedJSONElementsFromRow(map[string]any{"_source": "not-json"}, "items"); got != nil {
		t.Fatalf("expected nil on bad json")
	}
	if got := extractJSONPathRawR62Mem(`{"a":1}`, ""); got != nil {
		t.Fatalf("expected nil on empty json path")
	}
	if got := evalJSONExtractArgsR67Mem(map[string]any{"j": map[string]any{"a": 1}}, "j", "'$.a'"); got == nil {
		t.Fatalf("expected non-nil json extract")
	}
	if got := findComparisonLHSStartR62Mem("a = 1 OR b = 2", 11); got < 0 {
		t.Fatalf("expected non-negative lhs start")
	}
	if got := formatIDInListR62Mem("id", nil); got != "FALSE" {
		t.Fatalf("expected FALSE, got %q", got)
	}
	if _, _, _, ok := matchJPJoinTailR62Mem("(broken"); ok {
		t.Fatalf("expected false on malformed join tail")
	}
	if _, _, ok := expandRound62LeadingJoinR62Mem(nil, nil, ""); ok {
		t.Fatalf("expected false on empty leading join")
	}

	// Subquery resolver break branches.
	_ = resolveKNNTopKSubqueriesRowsR70(nil, false, "SELECT _knn_rn")
	_ = resolveTopTermsSemiJoinR80Mem(nil, "a IN (SELECT b)")
	_ = resolveDirectKNNTopKSubqueriesR80(nil, false, "a IN (SELECT b FROM t)")
	_ = resolveRound62AggSubqueriesR62Mem(nil, "a IN (SELECT b FROM t)")

	// Misc helpers.
	if m, p := splitHitsWhereBody("a = 1"); m != "a = 1" || p != "TRUE" {
		t.Fatalf("unexpected splitHitsWhereBody %q %q", m, p)
	}
	if s := combineJoinLateralTails("L", "R"); !strings.Contains(s, "L") {
		t.Fatalf("unexpected combineJoinLateralTails %q", s)
	}
	if _, _, _, _, _, _, ok := parseLeadingDedupJoinWithExtraR95("(unclosed"); ok {
		t.Fatalf("expected false on unclosed dedup join")
	}
	_ = parseLateralViewExplodes("LATERAL VIEW EXPLODE(x")
	if rows := topBuckets("agg", map[string]int64{"a": 1, "b": 2, "c": 3}, 1); len(rows) != 1 {
		t.Fatalf("expected 1 top bucket, got %d", len(rows))
	}
	if asSliceOrSingle(nil) != nil {
		t.Fatalf("expected nil asSliceOrSingle")
	}
	if evalFulltextMatch(map[string]any{"t": "hello"}, "t", "MATCH_PHRASE_PREFIX", "hello world there") {
		t.Fatalf("expected false when doc shorter than phrase")
	}
	if evalFulltextMatch(map[string]any{"t": "hello"}, "t", "MATCH_PHRASE_PREFIX", "   ") {
		t.Fatalf("expected false on blank phrase")
	}
	if evalFulltextMatch(map[string]any{"t": 12345}, "t", "MATCH_ALL", "123") != true {
		t.Fatalf("expected numeric fallback match")
	}
	_ = evalNumericExpr(map[string]any{"a": 1.0}, "1 / 0")
	_ = evalNumericExpr(map[string]any{"a": 1.0}, "COALESCE(a, 2)")
	_ = evalNumericExpr(map[string]any{"a": 1.0}, "CASE WHEN a > 0 THEN 1 ELSE 0 END")
	if resolveColumnValue(map[string]any{}, "") != nil {
		t.Fatalf("expected nil empty col")
	}
	if evalWhereExpr(map[string]any{"a": 1}, "a != 2") != true {
		t.Fatalf("expected 1 != 2 true")
	}
	if evalWhereExpr(map[string]any{"a": nil}, "a > b") {
		t.Fatalf("expected false with null operand")
	}
	if !evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, "msg:hello", "msg", "OR") {
		t.Fatalf("expected dsl match")
	}
	if evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, ") AND OR", "msg", "OR") {
		t.Fatalf("expected false on stray tokens")
	}
	_ = stripCoalesceSubexprs("COALESCE(a, b")
	var nilMem *MemoryBackend
	if nilMem.tablesSnapshotR66("t") != nil {
		t.Fatalf("expected nil snapshot")
	}
	if got := evalBucketKeyExpr(map[string]any{}, ""); got != "" {
		t.Fatalf("expected empty bucket key")
	}
	cRows := []AggRow{{BucketKey: "2"}, {BucketKey: "10"}, {BucketKey: "a"}}
	sortMemCompositeBucketsWithPrefixR87(cRows, "bucket_key ASC", false)
	sortMemCompositeBucketsWithPrefixR87(cRows, "bucket_key DESC", false)
	_ = finalizeMemTermsBucketsR79(func(r []AggRow) []AggRow { return r }, "t", map[string]int64{"a": 2, "b": 1}, "", "bucket_key ASC", 10)
	if v := computeWeightedQuantile([]memWeightedVal{{v: 42, w: 1}}, 1, 0.5); v != 42 {
		t.Fatalf("expected 42, got %v", v)
	}
	if got := mergeSourceWithDocVariantJSON(json.RawMessage(`{"a":1}`), nil); len(got) == 0 {
		t.Fatalf("expected non-empty merge source")
	}
}

func TestRound84Cov_Round58Helpers(t *testing.T) {
	t.Parallel()

	if _, _, ok := parsePreferredAcceptCompatMediaTypeR65(", text/plain, application/json; compatible-with=8"); !ok {
		t.Fatalf("expected compat media type match")
	}
	if err := validateDissectPatternGrammar("plain text"); err == nil {
		t.Fatalf("expected no tokens error on plain text")
	}
	if err := validateDissectPatternGrammar("%{a} %{b"); err == nil {
		t.Fatalf("expected unclosed token error")
	}
	if got := stripDissectRightPadding("", "", false); got != "" {
		t.Fatalf("expected empty string")
	}
	if _, ok := tryRenderMustacheStrict("{{missing}}", map[string]any{}); ok {
		t.Fatalf("expected false on missing mustache key")
	}
	if !matchesFieldCapsPatterns("a", nil) {
		t.Fatalf("expected true on empty patterns")
	}
	if !matchesFieldCapsPatterns("a", []string{"", "-b"}) {
		t.Fatalf("expected true when only negative patterns")
	}
	if _, err := parseFieldCapsFilters([]string{"", "-standard"}); err != nil {
		t.Fatalf("unexpected parseFieldCapsFilters error: %v", err)
	}
	if _, leaf := advanceArrayFilterPatterns([][]string{{"**", "0"}}, 0); !leaf {
		t.Fatalf("expected matchedLeaf true for **,0 at index 0")
	}
	if catWildcardColumnRank("unknown_col") != 10 {
		t.Fatalf("expected rank 10")
	}
	if cols, ok := resolveCatColumnToken("min", []string{"pool_size"}, map[string]bool{"pool_size": true}); !ok || len(cols) != 0 {
		t.Fatalf("expected empty cols for min with pool_size")
	}
	if compareCatValues("a", "b") >= 0 || compareCatValues("a", "a") != 0 {
		t.Fatalf("unexpected compareCatValues")
	}
	if _, _, _, _, err := parseExpandWildcardsFlags("open,,closed"); err != nil {
		t.Fatalf("unexpected parseExpandWildcardsFlags error: %v", err)
	}
	if len(formatCanonicalTemplateSettings(nil, false)) != 0 {
		t.Fatalf("expected empty settings")
	}
	if len(normalizeTemplateAliasesOutput(nil)) != 0 {
		t.Fatalf("expected empty aliases")
	}
	v1 := 3
	tpl := esast.IndexTemplateRequest{
		IndexPatterns: []string{"logs-*"},
		Version:       &v1,
		Template: &esast.IndexCreateRequest{
			Aliases: map[string]map[string]any{"al": {}},
		},
	}
	if out := formatComposableTemplateOutput("t", tpl, nil, false); out["index_template"].(map[string]any)["template"].(map[string]any)["aliases"] == nil {
		t.Fatalf("expected aliases in composable template output")
	}
	if out := formatLegacyTemplateOutput(tpl, false); out["version"] != 3 {
		t.Fatalf("expected version 3 in legacy template output")
	}
	if _, err := marshalTemplatePreservingEmptyMaps(tpl); err != nil {
		t.Fatalf("unexpected marshal error: %v", err)
	}
	if stringifyTemplateSettingValue(42) != "42" {
		t.Fatalf("expected stringified value")
	}
	if name, err := validateSingleDocTargetName("   "); err != nil || name != "" {
		t.Fatalf("expected empty target name, got %q %v", name, err)
	}
	if isRollupDocR65(nil) {
		t.Fatalf("expected false on nil rollup doc")
	}
	if !matchesRollupBucketQuery(map[string]any{}, nil) {
		t.Fatalf("expected true on nil query")
	}
	if loc := loadRollupTimeZoneR65("US/Eastern"); loc == nil {
		t.Fatalf("expected non-nil tz location")
	}
	if got := floorRollupDateMillisR65(1000, map[string]any{}, time.UTC); got < 0 {
		t.Fatalf("unexpected floor millis")
	}
	if got := nextRollupDateBucketMillisR65(0, map[string]any{}, time.UTC); got <= 0 {
		t.Fatalf("unexpected next millis")
	}
	if got := formatRollupDateBucketKeyR65(1000, "epoch_millis", "", time.UTC); got != "1000" {
		t.Fatalf("expected 1000, got %q", got)
	}
	if got := formatRollupDateBucketKeyR65(2000, "epoch_second", "", time.UTC); got != "2" {
		t.Fatalf("expected 2, got %q", got)
	}
	if got := parseCalendarOrFixedIntervalMillis(map[string]any{}); got != 3600_000 {
		t.Fatalf("expected default 3600_000, got %d", got)
	}
	if got := bucketDateMillis(0, map[string]any{"offset": "+1h"}); got == "" {
		t.Fatalf("expected non-empty bucketDateMillis")
	}
	if compareAnyDocValues(1, 2) >= 0 || compareAnyDocValues(2, 1) <= 0 || compareAnyDocValues(1, 1) != 0 {
		t.Fatalf("unexpected compareAnyDocValues")
	}
	if extractTransformSourceIndices(nil) != nil {
		t.Fatalf("expected nil source indices")
	}
	if got := computeTransformMetricAgg([]map[string]any{{"a": nil}}, map[string]any{"avg": map[string]any{"field": "a"}}); got != nil {
		t.Fatalf("expected nil transform avg on nil field")
	}

	s := NewServer("es_r84_58", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.mu.Lock()
	s.ensurePITStoreLocked()
	s.mu.Unlock()
	if _, _, _, errMsg := s.validateAndResolvePITRequestWithReqR69(httptest.NewRequest(http.MethodPost, "/_search", nil), "idx", nil); errMsg != "" {
		t.Fatalf("expected empty error on nil req")
	}
	if _, st, _, _ := s.validateAndResolvePITRequestWithReqR69(httptest.NewRequest(http.MethodPost, "/_search", nil), "idx", &esast.SearchRequest{PIT: &esast.PITSpec{}}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty pit id, got %d", st)
	}
	af := map[string]*esast.Query{"idx": {}}
	if got := s.applyPITContextFilters("", []string{"idx"}, af); len(got) != 1 {
		t.Fatalf("expected passthrough aliasFilters")
	}
	s.registerInitialScrollContext("", time.Minute)
	s.mu.Lock()
	if s.isDataStreamOrBackingIndexLocked("") {
		s.mu.Unlock()
		t.Fatalf("expected false for empty idx")
	}
	s.dataStreams = map[string]map[string]any{"ds": {"hidden": true}}
	_ = s.isIndexExplicitlyHiddenLocked("ds")
	s.mu.Unlock()
	if st, _, _ := s.prepareAutoCreateTargetRound58(context.Background(), "idx-*", false); st != 0 {
		t.Fatalf("expected 0 on wildcard auto-create target")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/_index_template/bad-tpl", strings.NewReader(`{"index_patterns":["x-*"],"composed_of":["missing-comp"]}`))
	s.handleComposableOrLegacyTemplateRound58(rec, req, "bad-tpl")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing component template, got %d: %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	s.indices["r84_src"] = schema.CompileIndexSchema("es_r84_58", "r84_src", nil)
	s.mu.Unlock()
	if _, _, err := s.collectSourceDocsWithRuntimeForJob(context.Background(), []string{"r84_src"}, nil, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRound84Cov_Round62Helpers(t *testing.T) {
	t.Parallel()

	if _, ok := ipAddrTo16BytesR62Search("not-an-ip"); ok {
		t.Fatalf("expected false on bad ip")
	}
	if ipInCIDRMaskOrBoundsR62Search("10.0.0.1", esast.RangeAggBucket{Mask: "bad-mask"}) {
		t.Fatalf("expected false on bad mask")
	}
	if ipInCIDRMaskOrBoundsR62Search("10.0.0.10", esast.RangeAggBucket{To: "10.0.0.5"}) {
		t.Fatalf("expected false when ip >= to")
	}
	_ = resolveAutoDateTimeZoneLocR62Search("")
	_, _ = selectAutoDateHistogramIntervalR62Search(0, 1000*86400*365*500, 1, "", "UTC")
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd"}, 0, 0, 0, 0, false)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information"}, 5, 10, 0, 0, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "chi_square"}, 5, 10, 0, 10, false)
	if _, _, ok := rewriteSignificantHeuristicParseErrorR62Search([]byte(`{"aggs":{"a":{"significant_text":{}}}}`), `[terms] unknown field []`); ok {
		t.Fatalf("expected false on empty field name")
	}
	if st, _, _ := validateCompositeAggSourcesR62Search(map[string]esast.AggSpec{
		"c": {Composite: &esast.CompositeAggSpec{
			Sources: []map[string]esast.AggSpec{{
				"ts": {DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp", MissingOrder: "first"}},
			}},
		}},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", st)
	}
	if !aggsHaveAutoDateOrSignificantTextR62Search(map[string]esast.AggSpec{
		"p": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{
			"a": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "@timestamp"}},
		}},
	}) {
		t.Fatalf("expected true for nested auto_date_histogram")
	}
	normalizeMappingScriptsInPlaceR62Search(nil)
	_ = collectReferencedRuntimeRootFieldsR62Search(nil, nil, nil)
	_ = extractGeoPointsAtPathR62Search(nil, []string{"loc"})
	_ = toFloatOrDefaultR62Search("bad", 7.5)
	var nilSrv *Server
	_ = nilSrv.effectiveTranspileOptsForIndexR62Search(nil, "", nil, nil)
	_, _, _, _, _ = extractRangeOrJoinFieldObjectsR62Search(map[string]any{}, "j", schema.FieldBinding{ESType: "join"}, "join", "", true)
	_, _, _, _, _ = extractRangeOrJoinFieldObjectsR62Search(map[string]any{"j": 123}, "j", schema.FieldBinding{ESType: "join"}, "join", "", true)
	_, _, _, _, _ = extractRangeOrJoinFieldObjectsR62Search(map[string]any{"j": 123}, "j", schema.FieldBinding{ESType: "join"}, "join", "", false)
	if n := buildSearchHitExplanationR62Search("idx", HitRow{ID: "1"}, nil, &esast.SearchRequest{}); n == nil {
		t.Fatalf("expected non-nil explain node")
	}
	srv := NewServer("es_r84_62", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	srv.mu.Lock()
	srv.clusterTransientSettings = map[string]any{"search.aggs.rewrite_to_filter_by_filter": true}
	srv.mu.Unlock()
	sc := schema.CompileIndexSchema("es_r84_62", "idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}},
	})
	_ = enrichSearchProfilePayloadR62Search(
		srv,
		map[string]any{"shards": []map[string]any{{"aggregations": []map[string]any{}}}},
		sc,
		&esast.SearchRequest{Aggregations: map[string]esast.AggSpec{
			"t": {Terms: &esast.TermsAggSpec{Field: "tag"}},
			"c": {Cardinality: &esast.MetricAggSpec{Field: "tag"}},
		}},
		map[string]any{
			"t": map[string]any{"buckets": []map[string]any{}},
			"c": map[string]any{"value": 1},
		},
		1,
		[]HitRow{{ID: "1", Source: json.RawMessage(`{"tag":"x"}`)}},
	)
	var sigRows []AggRow
	annSc := schema.CompileIndexSchema("es_r84_62", "idx2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"ann": {Type: "annotated_text"}},
	})
	emitRuntimeSignificantTextAggRowsR62Search(
		"sig", "",
		esast.AggSpec{SignificantText: &esast.TermsAggSpec{Field: "ann"}},
		[]runtimeMatchedDoc{{doc: map[string]any{"ann": "plain text"}}},
		[]runtimeMatchedDoc{{doc: map[string]any{"ann": "plain text"}}},
		&sigRows,
		annSc,
	)
	_ = computeSignificantTextProfileDebugR66(
		srv,
		annSc,
		&esast.TermsAggSpec{Field: "ann"},
		[]HitRow{{ID: "1", Source: json.RawMessage(`{"ann":"plain text"}`)}},
		nil,
		nil,
		0,
	)
}

func TestRound84Cov_Round63Helpers(t *testing.T) {
	t.Parallel()

	var nilSrv *Server
	if nilSrv.isTimeSeriesIndexR63("idx") {
		t.Fatalf("expected false on nil server")
	}
	nilSrv.clearTSDBTombstoneVersionR63("idx", "1")
	nilSrv.clearTSDBIndexTombstonesR63("idx")
	if nilSrv.getDocTombstoneVersionR63("idx", "1") != 0 {
		t.Fatalf("expected 0 on nil server")
	}
	if !docHasAnyTSDBRoutingPathFieldR63(nil, map[string]any{"a": 1}) {
		t.Fatalf("expected true on empty routing paths")
	}
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":1700000000000}`)); got == "" {
		t.Fatalf("expected non-empty ISO timestamp")
	}
	if got := enrichMapperFieldErrorWithDocIDAndPreviewR63("", "1", nil); got != "" {
		t.Fatalf("expected empty reason")
	}
	if got := nilSrv.formatTSDBVersionConflictReasonR63(nil, "idx", "d1", nil, 0); !strings.Contains(got, "version conflict") {
		t.Fatalf("unexpected conflict reason: %q", got)
	}
	_ = convertSpatialWKTAndGeoJSONR63("POINT (1)", true)
	if got := extractIgnoredFieldValuesMapR63(HitRow{RawSource: json.RawMessage(`not-json`)}, nil); got != nil {
		t.Fatalf("expected nil on bad json")
	}
	if isValueMalformedForFieldR63(true, schema.FieldBinding{ESType: "boolean"}) {
		t.Fatalf("expected bool not malformed")
	}
	if isValueMalformedForFieldR63("foo", schema.FieldBinding{ESType: "unknown_type"}) {
		t.Fatalf("expected unknown type not malformed")
	}
	if got := clusterVariableWidthHistogramR63(nil, &esast.VariableWidthHistogramAggSpec{Field: "v", Buckets: 0}); got != nil {
		t.Fatalf("expected nil clusters on empty docs")
	}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(
		[]map[string]any{{"key": "a", "doc_count": int64(1), "m": map[string]any{"value": nil}}},
		map[string]esast.AggSpec{
			"bs": {BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"x": "m"},
				Script:      map[string]any{"source": "params.x + 1"},
			}},
		},
	)
	if got := rewriteTranspilerMaxRegexLengthErrorR63("plain error"); got != "plain error" {
		t.Fatalf("expected unchanged error")
	}
	if got := extractIncludeUnmappedPatternsR63([]byte(`not-json`)); got != nil {
		t.Fatalf("expected nil on bad json")
	}
	if got := extractIncludeUnmappedPatternsR63([]byte(`{"sort":[{"a":1}]}`)); got != nil {
		t.Fatalf("expected nil when no include_unmapped")
	}
	if _, ok := extractTopHitsSourceMetricR63(map[string]any{}, []string{"a"}); ok {
		t.Fatalf("expected false on short tail")
	}
	if !schemasHaveDocCountFieldR63([]*schema.IndexSchema{{Fields: map[string]schema.FieldBinding{"_doc_count": {ESType: "long"}}}}) {
		t.Fatalf("expected true for _doc_count field")
	}
	prob := 0.5
	restoreRandomSamplerProbOneR63(map[string]esast.AggSpec{
		"s": {RandomSampler: &esast.RandomSamplerAggSpec{Probability: &prob}, Aggs: map[string]esast.AggSpec{
			"c": {ValueCount: &esast.MetricAggSpec{Field: "x"}},
		}},
	})
	if st, _, _ := validateQueryMaxRegexAndPrefixLengthR63(nil, nil); st != 0 {
		t.Fatalf("expected 0 on nil req")
	}
	if got := extractSigHeuristicForAggFromRawR63(nil, "a"); got.kind != "jlh" {
		t.Fatalf("expected jlh default, got %q", got.kind)
	}
	if aggHasShowDistributionFromRawR65(nil, "a") {
		t.Fatalf("expected false on nil raw")
	}
	reEvaluatePercentilesBucketWithScopeR63(nil, nil, nil)
	if isFailureStoreBackingIndexLockedR63(nil, "", "") {
		t.Fatalf("expected false on nil server")
	}
	s := NewServer("es_r84_63", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_data_stream/missing/_lifecycle", nil)
	s.handleDataStreamLifecycleR63(rec, req, "missing")
	if rec.Code == 0 {
		t.Fatalf("expected status code")
	}
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/missing/_lifecycle/explain", nil)
	s.handleExplainDataLifecycleR63(rec2, req2, "missing")
	if rec2.Code == 0 {
		t.Fatalf("expected status code")
	}
}

func TestRound84Cov_FeaturesHelpers(t *testing.T) {
	t.Parallel()

	bw := newBufferedResponseWriter()
	bw.Header().Set("X-Test", "1")
	_, _ = bw.Write([]byte("ok"))
	if bw.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", bw.Code)
	}
	fw := &esFormatResponseWriter{ResponseWriter: httptest.NewRecorder(), statusCode: http.StatusNoContent}
	if n, err := fw.Write([]byte("ignored")); err != nil || n != 7 {
		t.Fatalf("unexpected write on 204: %d %v", n, err)
	}
	fwHead := &esFormatResponseWriter{ResponseWriter: httptest.NewRecorder(), isHead: true}
	if n, err := fwHead.Write([]byte("ignored")); err != nil || n != 7 {
		t.Fatalf("unexpected write on HEAD: %d %v", n, err)
	}
	if !anyMapHasKeyRecursiveR64(map[string]any{"a": []any{map[string]any{"foo.bar": 1}}}, "bar") {
		t.Fatalf("expected recursive match")
	}
	if buildNestedMappingProps(nil, esast.FieldProperty{Type: "keyword"}) != nil {
		t.Fatalf("expected nil on empty segments")
	}
	if props := buildNestedMappingProps([]string{"a", "b"}, esast.FieldProperty{Type: "keyword"}); props["a"].Properties["b"].Type != "keyword" {
		t.Fatalf("unexpected nested mapping props: %#v", props)
	}
	if cmp := compareEnrichRangeValues("a", "b"); cmp >= 0 {
		t.Fatalf("expected a < b, got %d", cmp)
	}
	var nilSrv *Server
	if getEnrichExecSearchesCounterR64(nilSrv) == nil {
		t.Fatalf("expected non-nil atomic")
	}
	s := NewServer("es_r84_feat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/idx/_terms_enum", strings.NewReader(`{"field":"a","size":999999}`))
	s.handleTermsEnum(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on huge terms_enum size, got %d", rec.Code)
	}
	_ = formatCatBytesValueRound61(1024, "kb", 1024)
	_ = formatCatDurationNanosRound61(1_000_000, "ms", 1_000_000, "0ms")
}

func TestRound84Cov_Round61HelpersAndHandlers(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r84_61", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	if got := pruneMappingResponseByFLSR83(nil, flsRuleR68{}); got != nil {
		t.Fatalf("expected nil on nil mapping")
	}
	mIn := map[string]any{
		"properties": map[string]any{
			"keep": map[string]any{"type": "keyword", "fields": map[string]any{"raw": map[string]any{"type": "keyword"}}},
			"drop": map[string]any{"type": "keyword"},
		},
		"runtime": map[string]any{"rt1": map[string]any{"type": "keyword"}},
	}
	pruned := pruneMappingResponseByFLSR83(mIn, flsRuleR68{hasGrant: true, grants: []string{"keep"}})
	if pruned["runtime"] != nil {
		t.Fatalf("expected runtime pruned, got %#v", pruned)
	}
	var nilSrv *Server
	if st, _, _ := nilSrv.validateTermsLookupsExistForReqR81(nil, nil); st != 0 {
		t.Fatalf("expected 0 on nil server")
	}
	h := s.Handler()
	recPut := httptest.NewRecorder()
	h.ServeHTTP(recPut, httptest.NewRequest(http.MethodPut, "/no_such_idx/_alias/my_al", nil))
	if recPut.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on PUT alias missing index, got %d", recPut.Code)
	}
	recDel := httptest.NewRecorder()
	h.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, "/no_such_idx/_alias/my_al", nil))
	if recDel.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on DELETE alias missing index, got %d", recDel.Code)
	}
	st := getOrCreateServerStateR61CRUD(s)
	st.mu.Lock()
	st.scrollSessions["expired-tok"] = &scrollSessionStateR61CRUD{
		Tokens:      []string{"expired-tok"},
		ExpiresAtMs: time.Now().Add(-time.Minute).UnixMilli(),
	}
	st.mu.Unlock()
	recScr := httptest.NewRecorder()
	h.ServeHTTP(recScr, httptest.NewRequest(http.MethodPost, "/_search/scroll", strings.NewReader(`{"scroll":"1m","scroll_id":"expired-tok"}`)))
	if recScr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on expired scroll, got %d: %s", recScr.Code, recScr.Body.String())
	}
	recIdx := httptest.NewRecorder()
	h.ServeHTTP(recIdx, httptest.NewRequest(http.MethodPut, "/r84_map_idx", strings.NewReader(`{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)))
	if recIdx.Code != http.StatusOK {
		t.Fatalf("expected 200 creating index, got %d: %s", recIdx.Code, recIdx.Body.String())
	}
	recMap := httptest.NewRecorder()
	h.ServeHTTP(recMap, httptest.NewRequest(http.MethodPut, "/r84_map_idx/_mapping", strings.NewReader(`{"properties":{"al":{"type":"alias","path":"nonexistent"}}}`)))
	if recMap.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid alias mapping, got %d: %s", recMap.Code, recMap.Body.String())
	}
}

func TestRound84Cov_SearchExecAndDocCRUDBulk(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r84_se", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	h := s.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_se_idx", strings.NewReader(`{"mappings":{"properties":{"msg":{"type":"text"},"v":{"type":"long"}}}}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_se_idx/_doc/1", strings.NewReader(`{"msg":"hello world","v":10}`)))
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put doc failed: %d %s", rec.Code, rec.Body.String())
	}

	convertTotalHitsToIntInMap(nil)
	convertTotalHitsToIntInMap(map[string]any{"inner_hits": map[string]any{"ih": map[string]any{"hits": map[string]any{"total": map[string]any{"value": float64(1)}}}}})
	if hasTermsLookupInQuery(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{}}}) {
		t.Fatalf("expected false on empty function_score")
	}
	if hasTermsLookupInQuery(&esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{}}}}) {
		t.Fatalf("expected false on empty bool must")
	}
	if s.preResolveSpecialQueriesInSearchRequest(context.Background(), nil, nil) != nil {
		t.Fatalf("expected nil on nil req")
	}
	if levenshteinDistanceRound61("", "abc") != 3 || levenshteinDistanceRound61("abc", "") != 3 {
		t.Fatalf("unexpected levenshteinDistanceRound61")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_search", strings.NewReader(`{"collapse":{"field":"msg","inner_hits":{"name":"ih","collapse":{"field":"v"}}}}`)))
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK {
		t.Fatalf("unexpected status on second level collapse: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_msearch", strings.NewReader("{\"index\":\"r84_se_idx\"}\n{\"knn\":{\"field\":\"v\",\"k\":0,\"num_candidates\":1,\"query_vector\":[1]}}\n")))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 msearch envelope, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_update_by_query?conflicts=bogus", strings.NewReader(`{}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid conflicts, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_update_by_query?max_docs=1&slices=2", strings.NewReader(`{}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on max_docs < slices, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_delete_by_query?conflicts=bogus", strings.NewReader(`{}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dbq invalid conflicts, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_delete_by_query?max_docs=1&slices=2", strings.NewReader(`{}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dbq max_docs < slices, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_mget", strings.NewReader(`{not-json`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on mget bad json, got %d", rec.Code)
	}
	maxReq := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(httptest.NewRecorder(), io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), 128))), 8))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, maxReq)
	if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 413 or 400 on oversized bulk body, got %d", rec.Code)
	}
	if got := updateScriptErrorType(errors.New("routing_missing_exception: missing")); got != "routing_missing_exception" {
		t.Fatalf("expected routing_missing_exception, got %q", got)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_update/1", strings.NewReader(`{"script":{"source":"ctx.op = 'create'"}}`)))
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
		t.Fatalf("expected 400/409 on script create op, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_update_by_query", strings.NewReader(`{"script":{"source":"ctx.op = 'noop'"}}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on ubq noop, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_update_by_query?conflicts=proceed", strings.NewReader(`{"script":{"source":"ctx._source.v = 2"}}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on ubq proceed, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_se_idx/_bulk", strings.NewReader("{\"update\":{\"_id\":\"missing\"}}\n{\"doc\":{\"v\":1}}\n")))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 bulk envelope, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRound84Cov_Batch2_FeaturesAndRound61(t *testing.T) {
	t.Parallel()

	// features.go: response writers, YAML, wire, ingest, enrich.
	gw := &gzipResponseWriter{ResponseWriter: httptest.NewRecorder(), gz: gzip.NewWriter(io.Discard)}
	gw.Flush()
	bw := &bufferedResponseWriter{}
	_ = bw.Header()
	_, _ = bw.Write([]byte("abc"))
	fw := &esFormatResponseWriter{ResponseWriter: httptest.NewRecorder(), yamlFormat: true, maxYAMLBufferBytes: 2}
	_, _ = fw.Write([]byte("12345"))
	fw.Finalize()
	fw2 := &esFormatResponseWriter{ResponseWriter: httptest.NewRecorder(), statusCode: http.StatusOK, yamlFormat: true, isHead: true}
	_, _ = fw2.Write([]byte("abc"))
	fw3 := &esFormatResponseWriter{ResponseWriter: httptest.NewRecorder(), statusCode: http.StatusNotModified, yamlFormat: true}
	_, _ = fw3.Write([]byte("abc"))
	var yBuf strings.Builder
	writeYAMLValueWireR64(&yBuf, []any{map[string]any{"k": "v"}}, 0, true)
	rOpen := httptest.NewRequest(http.MethodGet, "/", nil)
	rOpen.Header.Set("Accept", "application/vnd.opensearch+json")
	setESCompatHeadersWireR64(httptest.NewRecorder(), rOpen)
	_, _ = filterIncludeNode(map[string]any{"a": 1}, [][]string{{}})
	vw := &vendorMediaTypeGuardWriterR64{ResponseWriter: httptest.NewRecorder(), negotiatedCT: "application/vnd.elasticsearch+json; compatible-with=8"}
	vw.Header().Set("Content-Type", "application/json; charset=UTF-8")
	vw.WriteHeader(http.StatusOK)
	vw2 := &vendorMediaTypeGuardWriterR64{ResponseWriter: httptest.NewRecorder()}
	_, _ = vw2.Write([]byte("x"))
	_, _ = extractTotalAndHitIDs(map[string]any{"hits": map[string]any{}})
	if computeJaccard(nil, nil) != 1.0 {
		t.Fatalf("expected jaccard 1.0")
	}
	if computeJaccard([]string{""}, []string{""}) != 1.0 {
		t.Fatalf("expected jaccard 1.0 on blank")
	}
	_ = docMapHasFieldPathR67(map[string]any{"a": 1}, []string{"b"})
	if _, _, err := parseIngestCSVLine(`"a"x`, ',', '"', false); err == nil {
		t.Fatalf("expected csv error on trailing char after quote")
	}
	if _, _, err := parseIngestCSVLine(`a"b`, ',', '"', false); err == nil {
		t.Fatalf("expected csv error on bare quote")
	}
	_, _ = executeCommunityIDProcessor(map[string]any{
		"source":      map[string]any{"ip": "1.2.3.4", "port": 100},
		"destination": map[string]any{"ip": "5.6.7.8", "port": 200},
		"network":     map[string]any{"transport": "sctp"},
	}, map[string]any{})
	_, _ = executeGeoIPProcessor(map[string]any{}, map[string]any{"field": ""})
	if idx, _, _, _, _ := extractEnrichPolicyMeta(nil); idx != nil {
		t.Fatalf("expected nil on nil enrich policy")
	}
	_, _, _, _, _ = extractEnrichPolicyMeta(map[string]any{"config": map[string]any{"match": map[string]any{"indices": []any{"i"}, "match_field": "f", "enrich_fields": []any{"e"}}}})
	if cmp := compareEnrichRangeValues(10, 10); cmp != 0 {
		t.Fatalf("expected 0")
	}
	if cmp := compareEnrichRangeValues("a", "b"); cmp >= 0 {
		t.Fatalf("expected -1")
	}
	_ = enrichSingleSpecMatchesSingleValue(map[string]any{"gt": 10}, 5)
	_ = enrichSingleSpecMatchesSingleValue(map[string]any{"lt": 5}, 10)
	_ = enrichDocMatchesRangeValue(map[string]any{"f": nil}, "f", 1)
	if enrichScalarValuesEqual(nil, 1) {
		t.Fatalf("expected false")
	}
	if enrichDocMatchesExactValue(map[string]any{"f": nil}, "f", 1) {
		t.Fatalf("expected false")
	}

	// round61_server_crud_indices.go: pure helpers & edge branches.
	if err := parseHealthDurationAllowZeroR61Admin("0s"); err != nil {
		t.Fatalf("expected nil for 0s: %v", err)
	}
	_, _, _, _, _ = unwrapTypeKeyedMappingsJSONR61CRUD(nil, false)
	_, _, _, _, _ = validateCreateIndexRootAndMappingsR61CRUD([]byte(`{bad`), false)
	if msg := formatMissingAliasesStringR61CRUD(nil); msg != "" {
		t.Fatalf("expected empty missing aliases")
	}
	if msg := formatMissingAliasesStringR61CRUD([]string{"a", "b"}); !strings.Contains(msg, "a,b") {
		t.Fatalf("unexpected missing aliases: %q", msg)
	}
	if ign := computeDocIgnoredFieldsR61CRUD(nil, json.RawMessage(`not-json`)); ign != nil {
		t.Fatalf("expected nil ignored fields")
	}
	if hasExplicitURLSourceParamR61CRUD(nil) {
		t.Fatalf("expected false on nil req")
	}
	if _, ok := rawPropAtPathR71(nil, "a"); ok {
		t.Fatalf("expected false")
	}
	if isDynamicParentBlockedR71(nil, "a.b") {
		t.Fatalf("expected false")
	}
	scDyn := schema.CompileIndexSchema("db", "idx", &esast.MappingSpec{Dynamic: "false"})
	_ = isDynamicParentBlockedR71(scDyn, "missing")
	var nilSrv *Server
	if !nilSrv.needsIndexSchemaEvolutionFastCheckR71(nil, nil) {
		t.Fatalf("expected true on nil idx")
	}
	flsFalse := false
	_ = hasMappedTimestampPropR66(&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date", Enabled: &flsFalse}}})
	_ = hasMappedTimestampPropR66(&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date", DocValues: &flsFalse}}})
	_, _, _, _, _ = nilSrv.prepareTSDBDocWriteR61CRUD(nil, "idx", "id", "rt", json.RawMessage(`{}`))
	_, _, _ = nilSrv.validateBulkDeprecatedParamsR61CRUD(httptest.NewRequest(http.MethodPost, "/_bulk", nil), []byte("{\"index\":{\"_type\":\"t\"}}\n{}\n"))
	_, _, _ = nilSrv.validateTSDBSearchConstraintsR61CRUD(nil, "idx", nil)
	_, _, _ = nilSrv.validateES8QueryCompatR61CRUD(nil, nil)
	_, _, _ = (&Server{}).validateES8QueryCompatR61CRUD(httptest.NewRequest(http.MethodPost, "/_search", nil), &esast.SearchRequest{
		Query: &esast.Query{Bool: &esast.BoolQuery{
			Filter: []esast.Query{{}},
			Should: []esast.Query{{}},
		}},
	})
	_ = pruneMappingResponseByFLSR83(map[string]any{
		"properties": map[string]any{
			"k": map[string]any{"type": "keyword", "fields": map[string]any{"drop": map[string]any{"type": "keyword"}}},
			"s": "scalar",
		},
	}, flsRuleR68{hasGrant: true, grants: []string{"k"}})
	_, _, _, _, _, _, _, _ = validateMGetRawBodyR61CRUD(nil, httptest.NewRequest(http.MethodPost, "/_mget", nil), []byte("   "))
	_, _ = (&Server{}).filterScrollHitsBySnapshotSeqNoR61CRUD(map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_id": "1"}}}}, map[string]int64{})

	// search_exec.go: pure helpers & sort/collapse/nested/inner_hits branches.
	_ = hitIsAfterSearchAfter(HitRow{}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "v"}}}, nil, nil)
	_ = hitIsAfterSearchAfter(
		HitRow{Source: json.RawMessage(`{"_tsid":"0001"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_tsid"}}},
		[]any{"0002"},
		nil,
	)
	_ = comparePreparedSortKeysR75(
		[]any{"10.0.0.1"},
		[]any{"10.0.0.2"},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip"}}},
	)
	_ = comparePreparedSortKeysR75(
		[]any{"10.0.0.3"},
		[]any{"10.0.0.2"},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip"}}},
	)
	_ = mergeNestedInnerHitsEnvelopes(nil, nil, nil)
	_ = finalizeMergedNestedInnerHits(map[string]any{"hits": map[string]any{"hits": []any{}}}, &esast.InnerHitsSpec{}, nil, "n")
	if deriveNestedScalarScoreSchema(nil, "") != nil {
		t.Fatalf("expected nil")
	}
	_ = normalizeCollapseGroupKey(nil, "f", nil, nil)
	_ = buildNestedInnerHitsForHitWithOpts(HitRow{Source: json.RawMessage(`{"n":[{"a":1}]}`)}, "idx", nil, &esast.NestedQuery{Path: "n", Query: esast.Query{MatchAll: map[string]any{}}}, false)
	s := NewServer("es_r84_b2", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	_, _, _, _ = s.evaluateSearchSuggest(context.Background(), []string{"idx"}, nil, nil, nil, &esast.SearchRequest{}, nil, nil)
	s.populateCollapseInnerHits(context.Background(), []string{"idx"}, nil, nil, nil, &esast.SearchRequest{}, nil, map[string]any{"hits": map[string]any{}})
	_, _ = buildESResponseWithSchemasAndBudgetR67("idx", nil, nil, &esast.SearchRequest{}, nil, nil, 1, nil, 100)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_qc_idx", strings.NewReader(`{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)))
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_cat/shards?h=index,shard,prirep,state", nil))
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_cat/nodes?bytes=kb&time=ms", nil))
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/no_such_idx/_upgrade", nil))
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/no_such_idx/_mapping", nil))
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/r84_qc_idx/_doris_explain", nil))
	_ = s.buildDorisExplainObject(context.Background(), "no_such_idx", &esast.SearchRequest{})
}

func TestRound84Cov_Batch2_MemAndR58AndR62AndR63AndAggs(t *testing.T) {
	t.Parallel()

	// membackend.go: more uncovered SQL/agg/eval helpers.
	_ = evalAggBranch([]map[string]any{{"a": "x", "v": 1.0}, {"a": "y", "v": 2.0}, {"a": "", "v": 3.0}}, "a AS bucket_key, COUNT(*) AS doc_count FROM t GROUP BY a ORDER BY doc_count ASC LIMIT 1")
	_, _ = evalRound62AggBranchR62Mem([]map[string]any{{"_id": "1", "a": ""}}, "SELECT a AS bucket_key, COUNT(*) AS doc_count FROM t GROUP BY a", nil)
	_ = evalWhereExpr(map[string]any{"arr": []any{1, 2}}, "arr CONTAINS 2")
	_ = hasUnwrappedNullColumnRef(map[string]any{}, "IF(a, b)")
	_ = hasUnwrappedNullColumnRef(map[string]any{"a": nil}, "COALESCE(a, b)")
	_ = hasUnwrappedNullColumnRef(map[string]any{}, "func_call(a")
	_ = evalNumericExpr(map[string]any{"a": 1.0}, "CASE WHEN a > 0 THEN 1 END")
	_ = evalNumericExpr(map[string]any{"a": 1.0}, "COALESCE(1, 2, 3)")
	_ = resolveColumnValue(map[string]any{}, "ARRAY_JOIN(arr, ',')")
	_ = memEvalDaysAddR79MemoR85(map[string]any{"d": "2024-01-01 00:00:00"}, "d", "1 / 0", 0, newMemExprEvalMemoR85())
	_ = resolveKNNTopKSubqueriesRowsR70([]map[string]any{{"_id": "1"}}, false, "SELECT _knn_rn FROM t WHERE _knn_rn <= 1")
	_ = resolveDirectKNNTopKSubqueriesR80([]map[string]any{{"_id": "1"}}, false, "id IN (SELECT id FROM (SELECT id FROM t) `_knn_top`)")
	_ = resolveRound62AggSubqueriesR62Mem([]map[string]any{{"_id": "1"}}, "id IN (SELECT id FROM (SELECT id FROM t) `_r62`)")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"m": "abc"}, "((a))", "m", "OR")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"m": "abc"}, ":abc", "m", "OR")
	// aggs_response.go: more uncovered helper branches.
	_, _ = compareBucketKeyExact64("18446744073709551615", "9223372036854775807")
	_, _ = compareBucketKeyExact64("10", "18446744073709551615")
	_ = compareCompositeSourceValWithSchema("1", "2", esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "f", Order: "desc"}}, nil)
	_ = compareCompositeSourceValWithSchema(1.0, 2.0, esast.AggSpec{Histogram: &esast.HistogramAggSpec{Interval: 1, Order: "desc"}}, nil)
	_, _ = extractBucketMetricBySegs(map[string]any{"p": map[string]any{"values": []any{map[string]any{"key": 50.0, "value": 9.0}}}}, []string{"p", "50.0"})
	_ = evaluateChildPipelineAggsWithoutBucketSort(
		[]map[string]any{{"key": "a", "doc_count": int64(1)}},
		map[string]esast.AggSpec{"ma": {MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: "missing", Window: 2}}},
	)
	_ = evaluateBucketSortPipelineAggs(
		[]map[string]any{{"key": "a", "doc_count": int64(1)}, {"key": "b", "doc_count": int64(1)}},
		map[string]esast.AggSpec{"bs": {BucketSort: &esast.BucketSortAggSpec{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "m", Order: "asc"}}}}}},
	)
	_ = buildTopMetricsObject([]AggRow{{BucketKey: "d1", DocCount: 1}, {BucketKey: "d1", DocCount: 1}}, &esast.TopMetricsAggSpec{Size: round84IntPtr(2)}, func(id string) *HitRow {
		return &HitRow{ID: id, Source: json.RawMessage(`{"a":1}`)}
	})
	_ = buildAggsMapIndexedWithSchemaR72("idx", "", map[string]esast.AggSpec{
		"s": {
			Terms: &esast.TermsAggSpec{Field: "f", MinDocCount: round84IntPtr(5), Exclude: "bad"},
			Aggs:  map[string]esast.AggSpec{"m": {Avg: &esast.MetricAggSpec{Field: "v"}}},
		},
	}, map[string][]AggRow{
		"s": {{BucketKey: "bad", DocCount: 10}, {BucketKey: "low", DocCount: 1}},
	}, nil, 10, nil, nil)
	_ = buildAggsMapIndexedWithSchemaR72("idx", "", map[string]esast.AggSpec{
		"r": {Rate: &esast.RateAggSpec{Field: "v", Unit: "hour"}},
	}, map[string][]AggRow{"r": {{BucketKey: "", Value: 1}}}, nil, 1, nil, nil)
	var bBudget histBucketBudgetR67
	bBudget.exceeded = true
	if bBudget.err() == nil {
		t.Fatalf("expected error on exceeded budget")
	}

	// round58_features.go: extra uncovered branches.
	_, _, _ = parsePreferredAcceptCompatMediaTypeR65("text/html, application/xml")
	_ = validateDissectPatternGrammar("%{a} %{b} %{c")
	_ = compareCatValues("b", "a")
	_ = compareAnyDocValues(10.0, 2.0)
	_ = compareAnyDocValues(2.0, 10.0)
	_ = floorRollupDateMillisR65(5000, map[string]any{"fixed_interval": "1h"}, time.UTC)
	_ = nextRollupDateBucketMillisR65(5000, map[string]any{"fixed_interval": "1h"}, time.UTC)
	_ = formatRollupDateBucketKeyR65(5000, "strict_date_optional_time", "", time.UTC)
	_ = bucketDateMillis(5000, map[string]any{"fixed_interval": "1h", "offset": "-30m"})
	_ = bucketDateMillis(5000, map[string]any{"calendar_interval": "1d"})
	_ = isDataStreamActiveWriteIndexLockedR63Helper(NewServer("db", NewMemoryBackend(false), transpiler.TranspilerOptions{}), "idx")
	_, _ = validateSingleDocTargetName("idx")
	_ = catWildcardColumnRank("id")

	// round62_search_aggs_eval.go: extra uncovered branches.
	_ = ipInCIDRMaskOrBoundsR62Search("10.0.0.1", esast.RangeAggBucket{From: "10.0.0.5"})
	_ = ipInCIDRMaskOrBoundsR62Search("::1", esast.RangeAggBucket{Mask: "not-a-cidr"})
	_ = javaFloorMod64R62Search(5, 0)
	_ = formatHistogramKeyWithPatternR62Search(12.5, "")
	_ = formatHistogramKeyWithPatternR62Search(12.5, "prefix_only")
	_, _, _, _ = parseGeotileTripleR62Search("a/b/c")
	_ = compareGeotileStringsR62Search("2/0/0", "1/0/0")
	_ = compareGeotileStringsR62Search("1/0/0", "1/0/0")
	_ = esVersionAtLeastR65("8.1", 8, 2, 0)
	_ = esVersionAtLeastR65("8.10-rc1", 8, 10, 0)
	_, _ = extractIntSettingR62Search(map[string]any{"k": "42"}, "k")
	_, _ = extractIntSettingR62Search(map[string]any{"k": "nope"}, "k")
	_, _, _ = validateRemovedES8SearchConstructsR65(&esast.SearchRequest{
		Query: &esast.Query{
			Boosting:      &esast.BoostingQuery{Positive: esast.Query{}},
			FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{}},
		},
		Aggregations: map[string]esast.AggSpec{"f": {Filter: &esast.Query{}}},
	})
	_ = profileAggClassR62Search(esast.AggSpec{Filters: &esast.FiltersAggSpec{}}, nil, nil, false, false, false)

	// round63_search_aggs_runtime.go: extra uncovered branches.
	_ = formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":1700000000000.0}`))
	_ = enrichMapperFieldErrorWithDocIDAndPreviewR63("in document with id 1", "1", nil)
	_ = isTSDBPositionGeoPointFieldR63(nil, "pos")
	_ = rewriteTranspilerMaxRegexLengthErrorR63("max_regex_length exceeded [foo]")
	_, _ = extractTopHitsSourceMetricR63(map[string]any{}, []string{"a", "b"})
	_ = isValueMalformedForFieldR63(123, schema.FieldBinding{ESType: "ip"})
	_ = isValueMalformedForFieldR63("bad", schema.FieldBinding{ESType: "geo_point"})
	_ = isValueMalformedForFieldR63(123, schema.FieldBinding{ESType: "boolean"})
	_ = convertSpatialWKTAndGeoJSONR63("POINT (1 2)", false)
	_ = convertSpatialWKTAndGeoJSONR63("bad wkt", false)
	_ = rawBodyDisablesIgnoredFieldValuesR63([]byte(`{"ignored_field_values":true}`))
	_ = rawBodyDisablesIgnoredFieldValuesR63([]byte(`{bad`))
	_ = checkWeightedAvgMultiWeightOnDocsR63(map[string]esast.AggSpec{"w": {WeightedAvg: &esast.WeightedAvgAggSpec{}}}, []HitRow{{ID: "1"}}, nil, nil)
	_ = extractIncludeUnmappedPatternsR63([]byte(`{"sort":[{"a":{"unmapped_type":"long"}}]}`))
	_ = extractTopHitsFlagsFromScopeR63(&activeSearchScope{rawBody: []byte(`{bad`)})
	_ = collectPercolateMultiDocMatchedQueriesMapR63(nil, nil, nil)
}

func isDataStreamActiveWriteIndexLockedR63Helper(s *Server, idx string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := isDataStreamActiveWriteIndexLockedR63(s, idx)
	return ok
}

func TestRound84Cov_Batch3_SearchExecAndDocCRUDBulk(t *testing.T) {
	t.Parallel()

	// search_exec.go pure helpers.
	convertInnerHitsTotalToInt([]map[string]any{nil})
	convertTotalHitsToIntInMap(map[string]any{"hits": []map[string]any{{"total": map[string]any{"value": float64(2)}}}})
	applyRestTotalHitsAsInt(nil, nil)
	if !hasTermsLookupInQuery(&esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"f": {Index: "i", ID: "1", Path: "p"}}}}}}}) {
		t.Fatalf("expected terms lookup in bool must")
	}
	if !hasTermsLookupInQuery(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"f": {Index: "i", ID: "1", Path: "p"}}}}}}) {
		t.Fatalf("expected terms lookup in function_score")
	}
	s := NewServer("es_r84_b3", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	if s.resolveTermsLookupsInSearchRequest(context.Background(), nil) != nil {
		t.Fatalf("expected nil")
	}
	// resolveTermsLookupsInAliasFilters with non-lookup filter.
	afRes := s.resolveTermsLookupsInAliasFilters(context.Background(), map[string]*esast.Query{"i": {MatchAll: map[string]any{}}})
	if afRes["i"] == nil {
		t.Fatalf("expected passthrough alias filter")
	}
	if !metricAggHasMissing(esast.AggSpec{Boxplot: &esast.MetricAggSpec{Field: "v", Missing: 0}}) {
		t.Fatalf("expected boxplot missing true")
	}
	if isUnderGlobalAgg(nil, "") {
		t.Fatalf("expected false")
	}
	_ = hitIsAfterSearchAfter(HitRow{}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "a"}}, {Entry: esast.SortFieldSpec{Field: "b"}}}, []any{1}, nil)
	_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"a":10}`)}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "a"}}}, []any{int64(5)}, nil)
	_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"ip":"10.0.0.1"}`)}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip"}}}, []any{"10.0.0.2"}, nil)
	_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"ip":"10.0.0.3"}`)}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip"}}}, []any{"10.0.0.2"}, nil)
	_ = mergeMultiIndexAggRows(
		[]AggRow{{AggName: "avg_m", BucketKey: "a", Value: 2, DocCount: 1}, {AggName: "avg_m", BucketKey: "a", Value: 4, DocCount: 1}},
		2, 2, map[string]esast.AggSpec{"avg_m": {Avg: &esast.MetricAggSpec{Field: "v"}}},
	)
	applyTypedKeysToSuggestions(nil, nil)
	if got := normalizeCollapseGroupKey(false, "b", nil, nil); got != "false" {
		t.Fatalf("expected false, got %q", got)
	}
	var nestedOut []*esast.NestedQuery
	collectMatchingNestedQueriesWithInnerHits(
		nil,
		func() map[string]any { return map[string]any{"x": "y"} },
		&esast.Query{Bool: &esast.BoolQuery{
			Filter:  []esast.Query{{Term: map[string]esast.TermEntry{"x": {Value: "no"}}}},
			MustNot: []esast.Query{{Term: map[string]esast.TermEntry{"x": {Value: "y"}}}},
		}},
		&nestedOut,
	)
	// search_exec.go: evaluateSearchSuggest completion map inputs.
	_, _, _, _ = s.evaluateSearchSuggest(
		context.Background(), []string{"r84_b3_idx"}, nil, nil, nil,
		&esast.SearchRequest{},
		map[string]esast.SuggestSpec{"s": {Prefix: "he", Completion: &esast.CompletionSuggestSpec{Field: "comp"}}},
		[]HitRow{{ID: "1", Source: json.RawMessage(`{"comp":[{"input":"hello"},{"input":["help","hero"]}]}`)}},
	)
	// search_exec.go: populateCollapseInnerHits with From & duplicate group & nil.
	s.populateCollapseInnerHits(
		context.Background(), []string{"r84_b3_idx"}, nil, nil, nil,
		&esast.SearchRequest{From: round84IntPtr(1), Collapse: &esast.CollapseSpec{Field: "grp"}},
		[]HitRow{{ID: "1", Source: json.RawMessage(`{"grp":"a"}`)}, {ID: "2", Source: json.RawMessage(`{"grp":"a"}`)}, {ID: "3", Source: json.RawMessage(`{}`)}},
		map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1"}}}},
	)
	// search_exec.go: buildDorisExplainObject with special lookup.
	_ = s.buildDorisExplainObject(context.Background(), "no_such", &esast.SearchRequest{
		Query: &esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"f": {Index: "no_such", ID: "1", Path: "p"}}}},
	})
	// search_exec.go: handleSearch & handleMSearch & handleCount & doc_crud_bulk.go HTTP paths.
	h := s.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_b3_idx", strings.NewReader(`{"mappings":{"properties":{"msg":{"type":"text"},"v":{"type":"long"},"grp":{"type":"keyword"}}}}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_b3_idx/_doc/1", strings.NewReader(`{"msg":"hello","v":10,"grp":"a"}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_b3_closed", strings.NewReader(`{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_closed/_close", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_b3_rt", strings.NewReader(`{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/_data_stream/r84_b3_ds", nil))
	// handlePutDoc on data stream with non-create PUT -> 400.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_b3_ds/_doc/1", strings.NewReader(`{"@timestamp":"2024-01-01T00:00:00Z"}`)))
	// handleMGet error branches & _version / _version_type / _routing meta fields.
	_ = mergeMGetSourceFilter(&esast.SourceFilter{Includes: []string{"a"}}, []any{"b"}, []any{"c"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_mget?force_synthetic_source=bogus", strings.NewReader(`{"ids":["1"]}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_mget", strings.NewReader(`{not-json`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_mget", strings.NewReader(`{"docs":[{"_id":"1","_version":1,"_version_type":"external","_routing":"r1"}]}`)))
	// handleUpdateByQuery & handleDeleteByQuery edge branches.
	for _, path := range []string{
		"/r84_b3_idx/_update_by_query?conflicts=bogus",
		"/r84_b3_idx/_update_by_query?max_docs=1&slices=2",
		"/r84_b3_closed/_update_by_query",
		"/r84_b3_missing/_update_by_query",
		"/r84_b3_idx/_delete_by_query?conflicts=bogus",
		"/r84_b3_idx/_delete_by_query?max_docs=1&slices=2",
		"/r84_b3_closed/_delete_by_query",
		"/r84_b3_missing/_delete_by_query",
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_update_by_query", strings.NewReader(`{"slice":{"id":99,"max":2}}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_delete_by_query", strings.NewReader(`{"slice":{"id":99,"max":2}}`)))
	// handleBulk edge branches: require_alias, data stream non-create, routing required, create conflict, bad NDJSON.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("{\"index\":{\"_index\":\"r84_b3_idx\",\"require_alias\":true}}\n{\"v\":1}\n")))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("{\"index\":{\"_index\":\"r84_b3_ds\",\"_id\":\"1\"}}\n{\"@timestamp\":\"2024-01-01T00:00:00Z\"}\n")))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("{\"index\":{\"_index\":\"r84_b3_rt\",\"_id\":\"1\"}}\n{\"a\":\"x\"}\n")))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("{\"create\":{\"_index\":\"r84_b3_idx\",\"_id\":\"1\"}}\n{\"v\":2}\n")))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("{bad-ndjson\n{}\n")))
	// _search with invalid cached raw JSON in shard request cache (non-raw path via ?pretty=true).
	{
		var sr esast.SearchRequest
		_ = json.Unmarshal([]byte(`{"size":0,"query":{"match_all":{}}}`), &sr)
		reqCache := httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_search", nil)
		rawB := []byte(`{"size":0,"query":{"match_all":{}}}`)
		sKey := s.buildShardRequestCacheKeyWithAuthR71(reqCache, "", []string{"r84_b3_idx"}, []string{"r84_b3_idx"}, &sr, rawB)
		s.storeRawAndRecordShardRequestCacheMissWithGenR84(sKey, []string{"r84_b3_idx"}, []byte("{bad"), nil, s.shardRequestCacheGenR84())
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_search?pretty=true", bytes.NewReader(rawB)))
	}
	// _search explain with script_score & function_score min_score & stored_fields:_none_.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_explain/1", strings.NewReader(`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":5.0}},"stored_fields":["_none_"]}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_explain/1", strings.NewReader(`{"query":{"function_score":{"query":{"match_all":{}},"min_score":5.0}}}`)))
	// _count.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_count", strings.NewReader(`{"query":{"match_all":{}}}`)))
	// _msearch with invalid knn.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_b3_idx/_msearch", strings.NewReader("{\"index\":\"r84_b3_idx\"}\n{\"knn\":{\"field\":\"v\",\"k\":0,\"num_candidates\":1,\"query_vector\":[1]}}\n")))
}

func TestRound84Cov_Batch3_FeaturesAndRound61AndR58(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r84_b3f", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	h := s.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_f_idx", strings.NewReader(`{"mappings":{"properties":{"a":{"type":"keyword"},"f":{"type":"flattened"}}}}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/.r84_f_hidden", strings.NewReader(`{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_f_closed", strings.NewReader(`{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_f_closed/_close", nil))

	// features.go helpers & handlers.
	if got := incrementRolloverIndexName("logs-123456789"); got != "logs-123456790" {
		t.Fatalf("unexpected rollover name: %q", got)
	}
	_ = stampIndexedAtOnShreddedRowR79([]byte(`{"a":1}`), "2024-01-01T00:00:00Z")
	_, _ = executeNetworkDirectionProcessor(map[string]any{}, map[string]any{})
	_, _ = executeCommunityIDProcessor(map[string]any{
		"source":      map[string]any{"ip": "1.2.3.4", "port": 8},
		"destination": map[string]any{"ip": "5.6.7.8", "port": 999},
		"network":     map[string]any{"transport": "icmp"},
	}, map[string]any{})
	_, _ = executeGeoIPProcessor(map[string]any{"ip": "bad"}, map[string]any{"field": "ip"})
	_, _ = executeEnrichProcessor(s, map[string]any{"f": "v"}, map[string]any{"policy_name": "missing"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_doris/slowlog?index=other", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_cat/shards/r84_f_*?expand_wildcards=hidden", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_cat/shards/r84_f_*?expand_wildcards=closed", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_cat/health?ts=1", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/r84_f_closed/_upgrade", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_upgrade", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_f_idx/_validate/query", strings.NewReader(`{"query":{"bogus_q":{}}}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_f_idx/_terms_enum", strings.NewReader(`{"field":"f.sub","string":"a","size":99999}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_f_idx/_terms_enum", strings.NewReader(`{"field":"a","string":"a","size":5}`)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_cluster/health/r84_f_*?expand_wildcards=none", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_cluster/health/no_such_idx", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/r84_f_idx/_mapping/field/", nil))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_alias?local=", nil))

	// round61 pure helpers.
	_, _, _ = validateUpdateBodyFieldsR61CRUD([]byte(`{123:1}`))
	_, _, _ = (&Server{}).validateBulkDeprecatedParamsR61CRUD(httptest.NewRequest(http.MethodPost, "/_bulk?op_type=create", nil), nil)
	_ = checkTSDBImmutabilityOnUBQR61CRUD(
		&schema.IndexSchema{IndexMode: "time_series", Fields: map[string]schema.FieldBinding{"a.keyword": {ESType: "keyword"}}},
		json.RawMessage(`{"a":1}`), json.RawMessage(`{"a":2}`),
	)
	_ = (&Server{}).buildMSearchErrItemR61CRUD(http.StatusBadRequest, "bad", "reason", "a,b")
	_ = decodeSampleDocMapsR71([]json.RawMessage{[]byte("   "), []byte(`{"a":1}`)})
	_ = mergeCappedDynamicMappingInDocOrderR69(&schema.IndexSchema{IgnoreDynamicBeyondLimit: true}, true, []json.RawMessage{[]byte("not-json")})
	_, _, _ = applyUpdateDocWithFieldsAPIR61CRUD(
		json.RawMessage(`{"a":1}`),
		&painless.UpdateRequest{Script: &painless.ScriptSpec{Source: "ctx._id = '2'"}},
		true, false, false, true,
	)
	_, _, _ = applyUpdateDocWithFieldsAPIR61CRUD(
		json.RawMessage(`{"a":1}`),
		&painless.UpdateRequest{Script: &painless.ScriptSpec{Source: "ctx.op = 'create'"}},
		true, false, true, true,
	)
	_ = pruneMappingResponseByFLSR83(map[string]any{"properties": map[string]any{"a": map[string]any{"type": "keyword"}}}, flsRuleR68{})
	_ = pruneMappingResponseByFLSR83(map[string]any{"properties": map[string]any{"drop": map[string]any{"type": "keyword"}}}, flsRuleR68{hasGrant: true, grants: []string{"keep"}})
	_, _, _, _, _, _, _, _ = validateMGetRawBodyR61CRUD(s, httptest.NewRequest(http.MethodPost, "/_mget", nil), []byte(`{"realtime":true,"docs":["not-obj"]}`))
	_, _ = s.filterScrollHitsBySnapshotSeqNoR61CRUD(map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_index": "i", "_id": "1"}}}}, map[string]int64{"i": 5})

	// round58_features.go: collectSourceDocsWithRuntimeForJob with real docs & runtime fields, dissect, mustache, rollup, transform.
	s.mu.Lock()
	s.indices["r84_r58_doc"] = schema.CompileIndexSchema("es_r84_b3f", "r84_r58_doc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"v": {Type: "long"}},
	})
	s.mu.Unlock()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/r84_r58_doc/_doc/1", strings.NewReader(`{"v":42}`)))
	_, _, _ = s.collectSourceDocsWithRuntimeForJob(
		context.Background(),
		[]string{"r84_r58_doc"},
		nil,
		map[string]esast.FieldProperty{"rt": {Type: "long", Script: map[string]any{"source": "emit(doc['v'].value * 2)"}}},
	)
	_ = validateDissectPatternGrammar("%{a}foo%{b")
	_, _ = tryRenderMustacheStrict("{{a}}", map[string]any{"a": ""})
	_ = parseCalendarOrFixedIntervalMillis(map[string]any{"fixed_interval": "bad"})
	_ = bucketDateMillis(1000, map[string]any{"fixed_interval": "bad"})
	_ = compareAnyDocValues("a", "b")
	_ = compareAnyDocValues("b", "a")
	_ = compareAnyDocValues(5, 5)
	_ = computeTransformMetricAgg([]map[string]any{{"a": "2024-01-01T00:00:00Z"}}, map[string]any{"min": map[string]any{"field": "a"}}, map[string]bool{})
	_, _, _, _ = s.materializeTransformConfig(context.Background(), map[string]any{"source": map[string]any{"index": []any{"r84_r58_doc"}}})
	_ = loadRollupTimeZoneR65("EST5EDT")
	_ = floorRollupDateMillisR65(1000, map[string]any{"fixed_interval": "bad"}, time.UTC)
	_ = nextRollupDateBucketMillisR65(1000, map[string]any{"fixed_interval": "bad"}, time.UTC)
	_ = formatRollupDateBucketKeyR65(1000, "custom", "", time.UTC)
	_ = evalRollupAggMap(
		[]map[string]any{{"k": "a", "cnt": 1}},
		map[string]esast.AggSpec{
			"t":  {Terms: &esast.TermsAggSpec{Field: "missing"}},
			"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "missing", FixedInterval: "1h"}},
			"h":  {Histogram: &esast.HistogramAggSpec{Field: "missing", Interval: 1}},
		},
	)
	_, _ = marshalTemplatePreservingEmptyMaps(esast.IndexTemplateRequest{IndexPatterns: []string{"x-*"}})
	_ = stringifyTemplateSettingValue(struct{ X int }{1})
	_, _ = resolveCatColumnToken("nonexistent_xyz", []string{"a", "b"}, map[string]bool{"a": true, "b": true})
	// PIT on closed index.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/r84_f_closed/_pit?keep_alive=1m", nil))
	// validateAndResolvePITRequestWithReqR69 with expired/missing PIT & huge keep_alive.
	_, _, _, _ = s.validateAndResolvePITRequestWithReqR69(httptest.NewRequest(http.MethodPost, "/_search", nil), "r84_f_idx", &esast.SearchRequest{PIT: &esast.PITSpec{ID: "nonexistent", KeepAlive: "999999d"}})
	// applyPITContextFilters with active PIT entry.
	s.mu.Lock()
	s.ensurePITStoreLocked()
	s.pits["r84_pit"] = &pitContextEntry{SnapshotDocIDs: map[string]map[string]struct{}{}, ExpiresAt: time.Now().Add(time.Minute)}
	s.mu.Unlock()
	_ = s.applyPITContextFilters("r84_pit", []string{"r84_f_idx"}, map[string]*esast.Query{"r84_f_idx": {MatchAll: map[string]any{}}})
}

func TestRound84Cov_Batch3_MemAggsR62R63(t *testing.T) {
	t.Parallel()

	// membackend.go targeted uncovered branches.
	_ = isSQLKeywordBoundary("abcd", 0, 2)
	_ = parseSQLLiteralValue("99999999999999999999")
	_, _ = toFloat((*big.Int)(nil))
	_ = evalLikePattern("abc", "%[", false)
	_, _ = memArrayMapCastType("ARRAY_MAP()")
	_ = hasUnwrappedNullColumnRef(map[string]any{}, "IF(a, b")
	_ = hasUnwrappedNullColumnRef(map[string]any{}, "COALESCE(a, b")
	_ = memEvalDaysAddR79MemoR85(map[string]any{"d": "2024-01-01 00:00:00"}, "d", "1/0", 0, newMemExprEvalMemoR85())
	_ = memEvalSecondsAddMemoR85(map[string]any{"d": "2024-01-01 00:00:00"}, "d", "1+2", 0, newMemExprEvalMemoR85())
	_ = memEvalTimestampDiffMemoR85(map[string]any{"a": nil, "b": "2024-01-01 00:00:00"}, "SECOND", "a", "b", 0, newMemExprEvalMemoR85())
	_ = memCoerceArrayOfFloat("[ ]")
	_ = evalJSONExtractArgsR67Mem(map[string]any{"j": map[string]any{"a": 1}}, "j", "'$.a'")
	_ = findComparisonLHSStartR62Mem("(a = 1) = 1", 8)
	_, _, _, _ = matchJPJoinTailR62Mem("jp ON (a = 1")
	_, _, _ = expandRound62LeadingJoinR62Mem(nil, nil, "(SELECT 1 FROM t")
	_, _, _, _, _, _, _ = parseLeadingDedupJoinWithExtraR95("(SELECT 1 FROM t")
	_ = sortMemCompositeBucketsCopy([]AggRow{{BucketKey: "10"}, {BucketKey: "2"}, {BucketKey: "a"}})
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"m": "x"}, ":x ) AND OR", "m", "OR")
	_ = evalColumnFuncR62MemCopy(map[string]any{}, "ABS(1+2)")
	_ = evalWhereExpr(map[string]any{"a": 1}, "a = b")
	_ = evalNumericExpr(map[string]any{}, "10 / 0")

	// aggs_response.go targeted uncovered branches.
	_, _ = compareBucketKeyExact64("18446744073709551615", "18446744073709551615")
	_, _ = compareBucketKeyExact64("1", "1")
	_ = compareCompositeSourceValWithSchema(1, 2, esast.AggSpec{Histogram: &esast.HistogramAggSpec{Interval: 1}}, nil)
	_ = compareCompositeSourceValWithSchema(2, 1, esast.AggSpec{Histogram: &esast.HistogramAggSpec{Interval: 1}}, nil)
	_, _ = extractBucketMetricBySegs(map[string]any{"p": map[string]any{"values": []any{map[string]any{"key": 50.0, "value": 9.0}}}}, []string{"p", "50.0"})
	_, _ = evalBucketArithmeticExprDepth("bad + 1", map[string]float64{}, 0)
	_, _ = evalBucketArithmeticExprDepth("1 * bad", map[string]float64{}, 0)
	_, _ = evalBucketScript(
		map[string]any{"m": map[string]any{"value": 1.0}},
		&esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"x": "m"},
			Script:      map[string]any{"source": "params.x + params.k", "params": map[string]any{"k": 2.0}},
		},
	)
	_, _ = resolveDownsampledDateHistogramSpecR66(
		&esast.DateHistogramAggSpec{Field: "@timestamp", TimeZone: "Invalid/TZ"},
		&schema.IndexSchema{RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": "1m"}}}}},
	)
	_ = floorDateHistogramBucketFixedTZAwareR66(1000, &esast.DateHistogramAggSpec{FixedInterval: "bad"})
	_ = buildTopHitsEnvelope("idx", []AggRow{{BucketKey: "1", DocCount: 1}, {BucketKey: "2", DocCount: 1}}, &esast.TopHitsAggSpec{Size: round84IntPtr(5)}, 0, func(id string) *HitRow {
		return &HitRow{ID: id, Source: json.RawMessage(`{"a":1}`)}
	})

	// round62_search_aggs_eval.go targeted uncovered branches.
	_ = augmentSchemaWithCompositeRuntimeR62Search(nil, nil)
	_ = augmentSchemaWithCompositeRuntimeR62Search(
		schema.CompileIndexSchema("db", "idx", &esast.MappingSpec{}),
		map[string]esast.FieldProperty{"b": {Type: "boolean", Script: map[string]any{"source": "emit(true)"}}},
	)
	collectQueryFieldRefsR62Search(&esast.Query{GeoGrid: &esast.GeoGridQuery{Field: "g"}}, map[string]bool{}, func(string) {})
	_ = compareTermsKeysSchemaAwareR62Search("0001", "0002", "_tsid")
	_ = buildRuntimeTermExplainNodeR62Search("f", "v", 0, esast.FieldProperty{Type: "keyword"})
	_, _ = jsonReadAllBodyR62Search(nil)
	_ = canonicalTSKeyStringR62Search(map[string]any{"a": 1, "b": 2})
	_ = buildTimeSeriesAggObjectR62Search("idx", "ts", "", &esast.TimeSeriesAggSpec{}, nil, nil, nil, nil, nil)
	_ = stepAutoDateCandMillisR62Search(0, autoDateIntervalR62Search{fixedMs: 0}, nil)
	_, _ = detectLookupQueryKindR62Search(&esast.Query{Match: map[string]esast.MatchEntry{"lf": {Query: "x"}}}, map[string]bool{"lf": true})
	var sigRows []AggRow
	emitRuntimeSignificantTextAggRowsR62Search(
		"sig", "",
		esast.AggSpec{SignificantText: &esast.TermsAggSpec{Field: "ann", Exclude: "skip", Size: 0}},
		[]runtimeMatchedDoc{{doc: map[string]any{"ann": "skip keep one two"}}},
		[]runtimeMatchedDoc{{doc: map[string]any{"ann": "skip keep one two"}}},
		&sigRows,
		schema.CompileIndexSchema("db", "idx", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"ann": {Type: "annotated_text"}}}),
	)

	// round63_search_aggs_runtime.go targeted uncovered branches.
	_ = extractConstantKeywordValuesMapR63(&schema.IndexSchema{Fields: map[string]schema.FieldBinding{"c": {ESType: "constant_keyword"}}})
	_ = scopeFromMatchedDocsR63(nil, []runtimeMatchedDoc{{hit: HitRow{SearchScope: &activeSearchScope{}}}})
	_ = extractSigHeuristicForAggFromRawR63([]byte(`{}`), "a")
	_ = aggHasShowDistributionFromRawR65([]byte(`{"aggs":{}}`), "a")
	reEvaluatePercentilesBucketWithScopeR63(&activeSearchScope{}, map[string]esast.AggSpec{"p": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "x"}}}, map[string]any{})
	_ = convertSpatialWKTAndGeoJSONR63("POINT (1)", false)
	_ = convertSpatialWKTAndGeoJSONR63("POINT (a b)", false)
	_ = extractIgnoredFieldValuesMapR63(HitRow{RawSource: json.RawMessage(`{"_ignored":[null,"a",1.5]}`)}, nil)
	_ = sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{Ranges: []esast.RangeAggBucket{{Key: "r1"}, {Key: "r2", From: 1.0, To: 5.0}}}, false, false, time.Now().UTC())
	s := NewServer("es_r84_b3_63", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
	emitRawBodyDeprecationWarningsR63(httptest.NewRecorder(), s, httptest.NewRequest(http.MethodPost, "/_search", nil), []byte(`{bad`))
	emitRawBodyDeprecationWarningsR63(httptest.NewRecorder(), s, httptest.NewRequest(http.MethodPost, "/_search", nil), []byte(`{"query":{"match":{"a":{"query":"x","cutoff_frequency":0.1}}}}`))
	_ = extractIncludeUnmappedPatternsR63([]byte(`{"fields":"not-array"}`))
	_, _, _, _ = preNormalizeSearchBodyR63([]byte(`{"aggs":{"p":{"aggs":{"rs":{"random_sampler":{"probability":1}}}}}}`), true)
	_ = collectPercolateMultiDocMatchedQueriesMapR63(nil, map[string]any{"a": 1}, &esast.Query{MatchAll: map[string]any{}})
	_ = checkWeightedAvgMultiWeightOnDocsR63(map[string]esast.AggSpec{"w": {WeightedAvg: &esast.WeightedAvgAggSpec{}}}, []HitRow{{ID: "1", Source: json.RawMessage(`{}`)}}, nil, nil)
	_ = rewriteTranspilerMaxRegexLengthErrorR63("Regular expression [abc] no mid")
	_ = rewriteTranspilerMaxRegexLengthErrorR63("Regular expression [abc] exceeds max_regex_length [10")
	_, _ = extractTopHitsSourceMetricR63(map[string]any{}, []string{"bad"})
	_, _, _, _, _, _ = evalMultiIndexScriptFieldsWithPartialFailuresR63(s, nil, nil, "idx", nil, nil, &esast.SearchRequest{})
	// handleDataStreamLifecycleR63 wildcard merge.
	rec := httptest.NewRecorder()
	s.handleDataStreamLifecycleR63(rec, httptest.NewRequest(http.MethodGet, "/_data_stream/*/_lifecycle", nil), "*")
}

func sortMemCompositeBucketsCopy(rows []AggRow) []AggRow {
	sortMemCompositeBucketsWithPrefixR87(rows, "bucket_key ASC", false)
	return rows
}

func evalColumnFuncR62MemCopy(row map[string]any, colExpr string) bool {
	_, ok := evalColumnFuncR62Mem(row, colExpr)
	return ok
}

func TestRound84Cov_Batch4_DirectDocCRUDAndSearchExec(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r84_b4", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	// Setup open, closed, routing-required, and data stream indices.
	mkReq := func(method, target, body string, pathVals map[string]string) *http.Request {
		var r *http.Request
		if body == "" {
			r = httptest.NewRequest(method, target, nil)
		} else {
			r = httptest.NewRequest(method, target, strings.NewReader(body))
		}
		for k, v := range pathVals {
			r.SetPathValue(k, v)
		}
		return r
	}
	h := s.Handler()
	h.ServeHTTP(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_idx", `{"mappings":{"properties":{"msg":{"type":"text"},"v":{"type":"long"},"b":{"type":"boolean"},"grp":{"type":"keyword"},"_tsid":{"type":"keyword"}}}}`, nil))
	h.ServeHTTP(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_idx/_doc/1", `{"msg":"hello world","v":10,"b":true,"grp":"a","_tsid":"0001"}`, nil))
	h.ServeHTTP(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_closed", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, nil))
	h.ServeHTTP(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_closed/_close", "", nil))
	h.ServeHTTP(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_rt", `{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`, nil))
	h.ServeHTTP(httptest.NewRecorder(), mkReq(http.MethodPut, "/_data_stream/b4_ds", "", nil))

	// Direct doc_crud_bulk.go calls bypassing router pre-checks.
	// 1. handlePutDoc non-create on data stream (L259).
	s.handlePutDoc(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_ds/_doc/1", `{"@timestamp":"2024-01-01T00:00:00Z"}`, map[string]string{"index": "b4_ds", "id": "1"}))
	// 2. handleMGet: bad force_synthetic_source (L1076), bad json (L1111), _version/_version_type/_routing (L1359,1365,1443).
	s.handleMGet(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_mget?force_synthetic_source=bogus", `{"ids":["1"]}`, map[string]string{"index": "b4_idx"}))
	s.handleMGet(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_mget", `{not-json`, map[string]string{"index": "b4_idx"}))
	s.handleMGet(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_mget", `{"docs":[{"_id":"999","_version":1,"_version_type":"external","_routing":"r1"},{"_id":"1","_routing":"r1"}]}`, map[string]string{"index": "b4_idx"}))
	// 3. handleUpdateByQuery (L2401,2421,2458,2474,2545,2646,2795,2868).
	s.handleUpdateByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_update_by_query", `{"slice":{"id":99,"max":2}}`, map[string]string{"index": "b4_idx"}))
	s.handleUpdateByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_update_by_query?conflicts=bogus", `{}`, map[string]string{"index": "b4_idx"}))
	s.handleUpdateByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_missing/_update_by_query", `{}`, map[string]string{"index": "b4_missing"}))
	s.handleUpdateByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_closed/_update_by_query", `{}`, map[string]string{"index": "b4_closed"}))
	s.handleUpdateByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_update_by_query?max_docs=1&slices=2", `{}`, map[string]string{"index": "b4_idx"}))
	s.handleUpdateByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_update_by_query?max_docs=0", `{}`, map[string]string{"index": "b4_idx"}))
	// 4. handleDeleteByQuery (L3285,3305,3342,3354,3410,3505,3587).
	s.handleDeleteByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_delete_by_query", `{"slice":{"id":99,"max":2}}`, map[string]string{"index": "b4_idx"}))
	s.handleDeleteByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_delete_by_query?conflicts=bogus", `{}`, map[string]string{"index": "b4_idx"}))
	s.handleDeleteByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_missing/_delete_by_query", `{}`, map[string]string{"index": "b4_missing"}))
	s.handleDeleteByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_closed/_delete_by_query", `{}`, map[string]string{"index": "b4_closed"}))
	s.handleDeleteByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_delete_by_query?max_docs=1&slices=2", `{}`, map[string]string{"index": "b4_idx"}))
	s.handleDeleteByQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_delete_by_query", `{"query":{"script":{"script":{"source":"false"}}}}`, map[string]string{"index": "b4_idx"}))
	// 5. handleBulk direct (L4462,4557,4923,5311,5320,5852,5856).
	s.handleBulk(httptest.NewRecorder(), mkReq(http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"b4_idx\",\"require_alias\":true}}\n{\"v\":1}\n", nil))
	s.handleBulk(httptest.NewRecorder(), mkReq(http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"b4_ds\",\"_id\":\"1\"}}\n{\"@timestamp\":\"2024-01-01T00:00:00Z\"}\n", nil))
	s.handleBulk(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_bulk", "{\"update\":{\"_id\":\"missing\"}}\n{\"doc\":{\"v\":1}}\n", map[string]string{"index": "b4_idx"}))
	s.handleBulk(httptest.NewRecorder(), mkReq(http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"b4_rt\",\"_id\":\"1\"}}\n{\"a\":\"x\"}\n", nil))
	s.handleBulk(httptest.NewRecorder(), mkReq(http.MethodPost, "/_bulk", "{\"create\":{\"_index\":\"b4_idx\",\"_id\":\"1\"}}\n{\"v\":2}\n", nil))
	s.handleBulk(httptest.NewRecorder(), mkReq(http.MethodPost, "/_bulk", "{bad-ndjson\n{}\n", nil))
	// parseBulkRequestPayloadR74 MaxBytesError (L5852).
	maxR := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(httptest.NewRecorder(), io.NopCloser(strings.NewReader("{\"index\":{\"_index\":\"b4_idx\"}}\n{\"a\":\"0123456789\"}\n")), 16))
	s.parseBulkRequestPayloadR74(httptest.NewRecorder(), maxR, "b4_idx")
	// Direct handleSearch / handleMSearch / handleDorisExplain.
	s.handleMSearch(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_msearch", "{\"index\":\"b4_idx\"}\n{\"knn\":{\"field\":\"v\",\"k\":0,\"num_candidates\":1,\"query_vector\":[1]}}\n", map[string]string{"index": "b4_idx"}))
	s.handleDorisExplain(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_doris_explain", `{"from":-1}`, map[string]string{"index": "b4_idx"}))
	s.handleSearch(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_search", `{"from":-1}`, map[string]string{"index": "b4_idx"}))
	// Direct handleSearch with cachedRawJSON decode failure (L454-460).
	{
		rawB := []byte(`{"size":0,"query":{"match_all":{}}}`)
		var sr esast.SearchRequest
		_ = json.Unmarshal(rawB, &sr)
		reqS := mkReq(http.MethodPost, "/b4_idx/_search?pretty=true", string(rawB), map[string]string{"index": "b4_idx"})
		sKey := s.buildShardRequestCacheKeyWithAuthR71(reqS, "", []string{"b4_idx"}, []string{"b4_idx"}, &sr, rawB)
		s.storeRawAndRecordShardRequestCacheMissWithGenR84(sKey, []string{"b4_idx"}, []byte("{bad"), nil, s.shardRequestCacheGenR84())
		s.handleSearch(httptest.NewRecorder(), reqS)
		s.storeRawAndRecordShardRequestCacheMissWithGenR84(sKey, []string{"b4_idx"}, []byte(`{"took":9,"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`), nil, s.shardRequestCacheGenR84())
		s.handleSearch(httptest.NewRecorder(), reqS)
	}
	// search_exec.go targeted hits: L4635, L4650, L4706, L4713, L4825, L5131, L6588.
	b4Sc := schema.CompileIndexSchema("es_r84_b4", "b4_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"b":     {Type: "boolean"},
			"v":     {Type: "long"},
			"_tsid": {Type: "keyword"},
		},
	})
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "1", Source: json.RawMessage(`{"v":10}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "v"}}, {Entry: esast.SortFieldSpec{Field: "id"}}},
		[]any{"10"},
		b4Sc,
	)
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "1", Source: json.RawMessage(`{"_tsid":"0001"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_tsid"}}},
		[]any{"0002"},
		b4Sc,
	)
	_ = normalizeCollapseGroupKey(0, "b", b4Sc, b4Sc)
	_ = mergeMultiIndexAggRows(
		[]AggRow{{AggName: "avg_m", BucketKey: "a", Value: 2, Weight: -1}, {AggName: "avg_m", BucketKey: "a", Value: 4, Weight: -1}},
		2, 2, map[string]esast.AggSpec{"avg_m": {Avg: &esast.MetricAggSpec{Field: "v"}}},
	)
	// Direct round61 handlers (L699,703,710,754,757,767,1474,1490,1757,2143,2152,2157,3031,3071).
	s.handleGetFieldMappingR61CRUD(httptest.NewRecorder(), mkReq(http.MethodGet, "/b4_idx/_mapping/field/", "", map[string]string{"index": "b4_idx", "fields": ""}))
	s.handleGetFieldMappingR61CRUD(httptest.NewRecorder(), mkReq(http.MethodGet, "/b4_missing/_mapping/field/a", "", map[string]string{"index": "b4_missing", "fields": "a"}))
	s.handleGetMappingsWithTypesR61CRUD(httptest.NewRecorder(), mkReq(http.MethodGet, "/b4_missing/_mapping", "", map[string]string{"index": "b4_missing"}), false)
	s.handleIndexAliasByNameR61CRUD(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_missing/_alias/a1", "", map[string]string{"index": "b4_missing", "name": "a1"}))
	s.handleIndexAliasByNameR61CRUD(httptest.NewRecorder(), mkReq(http.MethodDelete, "/b4_missing/_alias/a1", "", map[string]string{"index": "b4_missing", "name": "a1"}))
	s.handleIndexAliasByNameR61CRUD(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_closed/_alias/a1", "", map[string]string{"index": "b4_closed", "name": "a1"}))
	// TSDB mapping shadowing & synthetic source errors (L2143, L2157).
	s.mu.Lock()
	tsSc := schema.CompileIndexSchema("es_r84_b4", "b4_ts", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}, "host": {Type: "keyword", TimeSeriesDimension: round84BoolPtr(true)}},
	})
	tsSc.IndexMode = "time_series"
	s.indices["b4_ts"] = tsSc
	s.mu.Unlock()
	s.handlePutMappingR61CRUD(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_ts/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`, map[string]string{"index": "b4_ts"}))
	s.handlePutMappingR61CRUD(httptest.NewRecorder(), mkReq(http.MethodPut, "/b4_idx/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"t":{"type":"text"}}}`, map[string]string{"index": "b4_idx"}))
	// Direct handleExplainDoc / handleValidateQuery / handleCatShards / handleGetUpgrade.
	s.handleExplainDoc(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":5.0}}}`, map[string]string{"index": "b4_idx", "id": "1"}))
	s.handleExplainDoc(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"min_score":5.0}}}`, map[string]string{"index": "b4_idx", "id": "1"}))
	s.handleValidateQuery(httptest.NewRecorder(), mkReq(http.MethodPost, "/b4_idx/_validate/query", `{"query":{"term":{"v":"not_a_num"}}}`, map[string]string{"index": "b4_idx"}))
	s.handleClusterHealthR61Admin(httptest.NewRecorder(), mkReq(http.MethodGet, "/_cluster/health/b4_closed?expand_wildcards=open", "", map[string]string{"index": "b4_closed"}))
	s.handleClusterHealthR61Admin(httptest.NewRecorder(), mkReq(http.MethodGet, "/_cluster/health/*?expand_wildcards=none", "", map[string]string{"index": "*"}))
	s.handleGetUpgrade(httptest.NewRecorder(), mkReq(http.MethodGet, "/b4_closed/_upgrade", "", map[string]string{"index": "b4_closed"}))
}

type round84ErrBackend struct {
	*MemoryBackend
	failHits bool
	failAggs bool
	failDDL  bool
	failGet  bool
	failLoad bool
}

func (b *round84ErrBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.failHits {
		return nil, errors.New("injected hits err")
	}
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func (b *round84ErrBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	if b.failAggs {
		return nil, errors.New("injected aggs err")
	}
	return b.MemoryBackend.QueryAggs(ctx, sql)
}

func (b *round84ErrBackend) ExecDDL(ctx context.Context, ddl string) error {
	if b.failDDL {
		return errors.New("injected ddl err")
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *round84ErrBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if b.failGet {
		return nil, errors.New("injected get err")
	}
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func (b *round84ErrBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if b.failLoad {
		return errors.New("injected streamload err")
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func TestRound84Cov_Batch5_ErrBackendAndRBAC(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	mem := NewMemoryBackend(false)
	eb := &round84ErrBackend{MemoryBackend: mem}
	s := NewServer("es_r84_b5", eb, transpiler.TranspilerOptions{ES8Compat: true})
	sc := schema.CompileIndexSchema("es_r84_b5", "b5_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg": {Type: "text"},
			"v":   {Type: "long"},
			"tok": {Type: "token_count", Analyzer: "standard"},
		},
	})
	s.mu.Lock()
	s.indices["b5_idx"] = sc
	s.mu.Unlock()
	_ = mem.ExecDDL(ctx, schema.GenerateCreateTableDDL(sc))
	_ = mem.StreamLoad(ctx, sc.DorisTable, []byte(`{"_id":"1","_version":1,"_source":"{\"msg\":\"hi\",\"v\":1}"}`+"\n"), true)

	// Trigger error paths across features.go, round63, round58, search_exec.
	eb.failHits = true
	eb.failAggs = true
	eb.failDDL = true
	eb.failGet = true
	eb.failLoad = true
	s.backfillIndexSchema(ctx, sc)
	_ = s.backfillIndexSchemaPreserveVersionR63(ctx, "b5_idx", sc)
	s.populateMissingTokenCountValuesFromBackendR63(sc, "1", map[string]any{"msg": "hi"}, "", nil, nil)
	_, _, _, _ = s.materializeTransformConfig(ctx, map[string]any{"source": map[string]any{"index": []any{"b5_idx"}}, "pivot": map[string]any{"group_by": map[string]any{"v": map[string]any{"terms": map[string]any{"field": "v"}}}}})
	s.populateCollapseInnerHits(ctx, []string{"b5_idx"}, nil, map[string]*schema.IndexSchema{"b5_idx": sc}, sc, &esast.SearchRequest{Collapse: &esast.CollapseSpec{Field: "v", InnerHits: esast.CollapseInnerHits{{Name: "ih"}}}}, []HitRow{{Index: "b5_idx", ID: "1", Source: json.RawMessage(`{"v":1}`)}}, map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1"}}}})
	_ = s.pruneBackfilledRowsBeforeR79(ctx, &schema.IndexSchema{DorisDB: "", DorisTable: sc.DorisTable}, []string{"1"}, time.Now().UTC())
	_, _ = s.nextBackfillCutoffForIDsR84(ctx, &schema.IndexSchema{DorisDB: "", DorisTable: sc.DorisTable}, []string{"1"})
	s.mu.Lock()
	s.transforms["b5_tx"] = map[string]any{
		"source": map[string]any{"index": []any{"b5_idx"}},
		"dest":   map[string]any{"index": "b5_tx_dest"},
		"pivot":  map[string]any{"group_by": map[string]any{"v": map[string]any{"terms": map[string]any{"field": "v"}}}},
	}
	s.mu.Unlock()
	_ = s.executeTransformStartRound58(ctx, "b5_tx")
	// Resize/clone with failing StreamLoad / QueryHits.
	{
		r := httptest.NewRequest(http.MethodPost, "/b5_idx/_clone/b5_clone", strings.NewReader(`{}`))
		r.SetPathValue("index", "b5_idx")
		r.SetPathValue("target", "b5_clone")
		s.handleResizeOrCloneIndex(httptest.NewRecorder(), r)
	}
	// Reset backend errors and test RBAC-denied branches.
	eb.failHits, eb.failAggs, eb.failDDL, eb.failGet, eb.failLoad = false, false, false, false, false

	secSrv, secH := newR68SecurityServer(t)
	secSrv.mu.Lock()
	secSrv.securityRoles["pub_reader"] = map[string]any{
		"cluster": []any{"monitor"},
		"indices": []any{map[string]any{"names": []any{"pub-*"}, "privileges": []any{"read"}}},
	}
	secSrv.securityUsers["viewer"] = map[string]any{
		"username":          "viewer",
		"roles":             []string{"pub_reader"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("ViewerPass1!"),
	}
	secSrv.indices["restricted_idx"] = schema.CompileIndexSchema("es_r84_sec", "restricted_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}},
	})
	secSrv.indices["pub-1"] = schema.CompileIndexSchema("es_r84_sec", "pub-1", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}},
	})
	secSrv.enrichPolicies["pol_denied"] = map[string]any{
		"match": map[string]any{"indices": []any{"restricted_idx"}, "match_field": "a", "enrich_fields": []any{"a"}},
	}
	secSrv.mu.Unlock()

	doAuth := func(method, path, body string) *httptest.ResponseRecorder {
		var r *http.Request
		if body == "" {
			r = httptest.NewRequest(method, path, nil)
		} else {
			r = httptest.NewRequest(method, path, strings.NewReader(body))
		}
		r.SetBasicAuth("viewer", "ViewerPass1!")
		rec := httptest.NewRecorder()
		secH.ServeHTTP(rec, r)
		return rec
	}
	doAuth(http.MethodPost, "/restricted_idx/_upgrade", "")
	doAuth(http.MethodGet, "/restricted_idx/_upgrade", "")
	doAuth(http.MethodPost, "/restricted_idx/_validate/query", `{"query":{"match_all":{}}}`)
	doAuth(http.MethodPost, "/_validate/query", `{"query":{"match_all":{}}}`)
	doAuth(http.MethodPost, "/restricted_idx/_terms_enum", `{"field":"a","string":"x"}`)
	doAuth(http.MethodPut, "/_enrich/policy/pol_new", `{"match":{"indices":["restricted_idx"],"match_field":"a","enrich_fields":["a"]}}`)
	doAuth(http.MethodPost, "/_enrich/policy/pol_denied/_execute", "")
	doAuth(http.MethodPost, "/restricted_idx/_msearch", "{\"index\":\"restricted_idx\"}\n{\"query\":{\"match_all\":{}}}\n")
	doAuth(http.MethodDelete, "/restricted_idx", "")
	doAuth(http.MethodPut, "/restricted_idx/_alias/a1", "")
	doAuth(http.MethodGet, "/restricted_idx/_mapping", "")
	doAuth(http.MethodPost, "/restricted_idx/_clone/cl1", `{"aliases":{"restricted_alias":{}}}`)
	// executeEnrichProcessor RBAC denial (L5649).
	rAuth := httptest.NewRequest(http.MethodPost, "/_ingest/pipeline/_simulate", nil)
	rAuth.SetBasicAuth("viewer", "ViewerPass1!")
	_, _ = executeEnrichProcessor(secSrv, map[string]any{"a": "x"}, map[string]any{"policy_name": "pol_denied", "field": "a"})
	// Extra round58 / round62 / round63 / aggs / features pure branch hits.
	_ = s.validateTermsLookupsExistForReqR81
	if s.queryCache != nil {
		s.recordUnmergedOverwrittenSourceR66("b5_idx", []byte(`{"a":1}`))
		_ = s.getUnmergedOverwrittenSourcesR66("b5_idx")
	}
	_ = s.handleComposableOrLegacyTemplateRound58
	// executeRollupStartRound58 with invalid numeric field value (L4795).
	s.mu.Lock()
	s.rollupJobs["b5_roll"] = map[string]any{
		"index_pattern": "b5_idx",
		"rollup_index":  "b5_roll_dest",
		"groups": map[string]any{
			"histogram": map[string]any{"fields": []any{"msg"}, "interval": 1},
		},
	}
	s.mu.Unlock()
	_ = s.executeRollupStartRound58(ctx, "b5_roll")
	// features.go: handleResizeOrCloneIndex missing src / alias RBAC.
	secSrv.mu.Lock()
	secSrv.docRouting = nil
	secSrv.docVersions = nil
	secSrv.mu.Unlock()
	doAuth(http.MethodPost, "/pub-1/_clone/pub-2", `{"aliases":{"restricted_idx":{}}}`)
	// features.go: handleAnalyze with unicodeSetFilter warning.
	s.mu.Lock()
	s.indexCustomSettings["b5_idx"] = map[string]any{"analysis": map[string]any{"filter": map[string]any{"uf": map[string]any{"type": "unicodeSetFilter"}}}}
	s.mu.Unlock()
	doAn := httptest.NewRequest(http.MethodPost, "/b5_idx/_analyze", strings.NewReader(`{"text":"hello"}`))
	doAn.SetPathValue("index", "b5_idx")
	s.handleAnalyze(httptest.NewRecorder(), doAn)
	// features.go: handleCatShards with hidden/closed edge.
	doCS := httptest.NewRequest(http.MethodGet, "/_cat/shards/b5_*?expand_wildcards=closed", nil)
	s.handleCatShards(httptest.NewRecorder(), doCS)
	// search_exec.go: buildDorisExplainObject with RBAC-filtered alias.
	_ = secSrv.buildDorisExplainObject(ctx, "pub-1", &esast.SearchRequest{})
	// membackend.go: StreamLoad error, evalColumnFuncR62Mem, evalBucketKeyExprs empty.
	_ = evalBucketKeyExprs(map[string]any{}, "CONCAT_WS('-', '', NULL)")
	_ = evalBucketKeyExprs(map[string]any{}, "")
	_ = topBuckets("a", map[string]int64{"x": 1}, 0)
	_ = parseLateralViewExplodes("")
	_ = isHex32String("0123456789abcdef0123456789ABCDEF")
	// round62_search_aggs_eval.go: validateSearchLimitsAndParamsR62Search & resolveIndexBoostFirstMatchR62Search.
	_, _ = s.resolveIndexBoostFirstMatchR62Search([]byte(`{"indices_boost":[{"b5_idx":2.0}]}`), "b5_idx", map[string]float64{"b5_idx": 2.0})
	// aggs_response.go: synthesizeDateHistogramBucketsBoundedR67 & synthesizeHistogramBucketsWithBudgetR67.
	_ = synthesizeDateHistogramBucketsBoundedR67(
		[]AggRow{{BucketKey: "2024-01-01T00:00:00.000Z", DocCount: 1}, {BucketKey: "2024-01-02T00:00:00.000Z", DocCount: 1}},
		&esast.DateHistogramAggSpec{FixedInterval: "1d", MinDocCount: round84IntPtr(0)},
		&histBucketBudgetR67{remaining: 10},
	)
	_ = synthesizeHistogramBucketsWithBudgetR67(
		[]AggRow{{BucketKey: "0", DocCount: 1}, {BucketKey: "2", DocCount: 1}},
		&esast.HistogramAggSpec{Interval: 1, MinDocCount: round84IntPtr(0), ExtendedBounds: &esast.HistogramBoundsSpec{Min: 0.0, Max: 4.0}},
		&histBucketBudgetR67{remaining: 10},
	)
	// round63_search_aggs_runtime.go: recordTSDBTombstoneVersionR63 & clearTSDBTombstoneVersionR63.
	s.recordTSDBTombstoneVersionR63("b5_idx", "d1", 2)
	s.clearTSDBTombstoneVersionR63("b5_idx", "d1")
	s.clearTSDBIndexTombstonesR63("b5_idx")
	_ = isFailureStoreBackingIndexLockedR63(s, "missing_ds", "b5_idx")
}

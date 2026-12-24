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
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound91_CovTopupB_MovingPercentilesAndQuantiles(t *testing.T) {
	t.Parallel()

	// lookupRawValuesForBucketR61Search: direct seenByParent[cand] hit.
	vals, ok := lookupRawValuesForBucketR61Search(
		map[string][]float64{"p1\x1fb1": {1, 2, 3}},
		map[string]bool{"p1\x1fb1": true},
		"p1",
		map[string]any{"key": "b1"},
	)
	if !ok || len(vals) != 3 {
		t.Fatalf("expected direct lookup hit, got ok=%v vals=%v", ok, vals)
	}

	// buildExactQuantileMetricObjectR61Search: boxplot/MAD compression > 0 and empty AggSpec.
	comp := 200.0
	bpObj, err := buildExactQuantileMetricObjectR61Search(esast.AggSpec{
		Boxplot: &esast.MetricAggSpec{Field: "v", Compression: &comp},
	}, []float64{1, 2, 3, 4, 5}, true)
	if err != nil || bpObj == nil {
		t.Fatalf("expected boxplot result, got obj=%v err=%v", bpObj, err)
	}
	madObj, err := buildExactQuantileMetricObjectR61Search(esast.AggSpec{
		MedianAbsoluteDeviation: &esast.MetricAggSpec{Field: "v", Compression: &comp},
	}, []float64{1, 2, 3, 4, 5}, true)
	if err != nil || madObj == nil {
		t.Fatalf("expected MAD result, got obj=%v err=%v", madObj, err)
	}
	if emptyObj, err := buildExactQuantileMetricObjectR61Search(esast.AggSpec{}, []float64{1}, true); err != nil || emptyObj != nil {
		t.Fatalf("expected nil, nil for empty AggSpec, got %v, %v", emptyObj, err)
	}

	// extractAllBucketsPathsFromSpecR61Search: moving_percentiles and bucket_selector.
	if got := extractAllBucketsPathsFromSpecR61Search(esast.AggSpec{
		MovingPercentiles: &esast.MovingPercentilesAggSpec{BucketsPath: "p"},
	}); len(got) != 1 || got[0] != "p" {
		t.Fatalf("moving_percentiles buckets_path = %v", got)
	}
	if got := extractAllBucketsPathsFromSpecR61Search(esast.AggSpec{
		BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "m1"}},
	}); len(got) != 1 || got[0] != "m1" {
		t.Fatalf("bucket_selector buckets_path = %v", got)
	}

	// applyMovingPercentilesFromRawBucketsR65: empty percents fallback, keyed overrides, parentBucketKey, empty combined window.
	keyedFalse := false
	keyedTrue := true
	win := 2
	buckets := []map[string]any{
		{"key": "t0", "doc_count": 0},
		{"key": "t1", "doc_count": 0},
		{"key": "t2", "doc_count": 1, "pct": map[string]any{}},
	}
	rawByAgg := map[string]map[string][]float64{
		"hist.pct": {"parent\x1ft2": {10, 20, 30}},
	}
	seenByAgg := map[string]map[string]bool{
		"hist.pct": {"parent\x1ft2": true},
	}
	applyMovingPercentilesFromRawBucketsR65("hist", "parent", map[string]esast.AggSpec{
		"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "v", Keyed: &keyedFalse}},
		"mp1": {MovingPercentiles: &esast.MovingPercentilesAggSpec{BucketsPath: "pct", Window: &win, Keyed: &keyedTrue}},
		"mp2": {MovingPercentiles: &esast.MovingPercentilesAggSpec{BucketsPath: "pct", Window: &win}},
	}, buckets, rawByAgg, seenByAgg, true)
	if _, has := buckets[1]["mp1"]; has {
		t.Fatalf("expected bucket t1 with empty combined window to skip mp1, got %v", buckets[1]["mp1"])
	}
	// Also cover empty combined window where endIdx >= 0 and earlier buckets have no values.
	applyMovingPercentilesFromRawBucketsR65("hist", "parent", map[string]esast.AggSpec{
		"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "v"}},
		"mp3": {MovingPercentiles: &esast.MovingPercentilesAggSpec{BucketsPath: "pct", Window: &win}},
	}, []map[string]any{
		{"key": "t0", "doc_count": 0},
		{"key": "t1", "doc_count": 0},
	}, map[string]map[string][]float64{
		"hist.pct": {},
	}, map[string]map[string]bool{
		"hist.pct": {"other": true},
	}, true)

	// applyExactQuantilesWalkR61Search: error propagation across []map[string]any, []any, map[string]any, single-bucket, and doc_count==0.
	digitsNeg := -1
	badPR := esast.AggSpec{
		PercentileRanks: &esast.PercentileRanksAggSpec{
			Field:  "v",
			Values: []float64{5},
			HDR:    &esast.HDRConfig{NumberOfSignificantValueDigits: &digitsNeg},
		},
	}
	errAggs := map[string]esast.AggSpec{"pr": badPR}
	rawErr := map[string]map[string][]float64{
		"pr":   {"b1": {1, 2}},
		"g>pr": {"p\x1fb1": {1, 2}, "b1": {1, 2}},
	}
	seenErr := map[string]map[string]bool{
		"pr":   {"b1": true},
		"g>pr": {"p\x1fb1": true, "b1": true},
	}
	_ = applyExactQuantilesWalkR61Search("", "p", map[string]esast.AggSpec{"pr": badPR}, map[string]any{"doc_count": 0}, map[string]map[string][]float64{"pr": {}}, map[string]map[string]bool{"pr": {"p": true}}, true)
	for name, container := range map[string]map[string]any{
		"slice_map": {"g": map[string]any{"buckets": []map[string]any{{"key": "b1", "doc_count": 1}}}},
		"slice_any": {"g": map[string]any{"buckets": []any{map[string]any{"key": "b1", "doc_count": 1}}}},
		"keyed_map": {"g": map[string]any{"buckets": map[string]any{"b1": map[string]any{"doc_count": 1}}}},
		"single":    {"g": map[string]any{"doc_count": 1}},
	} {
		subSpec := map[string]esast.AggSpec{"g": {Filter: &esast.Query{MatchAll: map[string]any{}}, Aggs: errAggs}}
		if name != "single" {
			subSpec["g"] = esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "f"}, Aggs: errAggs}
		}
		_ = applyExactQuantilesWalkR61Search("", "p", subSpec, container, rawErr, seenErr, true)
	}
}

func TestRound91_CovTopupB_MovingFnAndHoltWinters(t *testing.T) {
	t.Parallel()

	// evalMovingFnWindowR61Search: deferred error literal, NaN/Inf literal, int return, evalErr with deferredErr.
	if _, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: "if (values.length > 10) { MovingFunctions.holtWinters(values, 0.3, 0.1, 0.1, 4, false) }",
	}); err != nil {
		t.Fatalf("unexpected error for guarded holtWinters: %v", err)
	}
	if _, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: "if (values.length > 1) { MovingFunctions.holtWinters(values, 0.3, 0.1, 0.1, 4, false) }",
	}); err == nil {
		t.Fatal("expected deferred holtWinters error when branch executes")
	}
	if _, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: "return __MOVING_FN_DEFERRED_ERR__;",
	}); err == nil {
		t.Fatal("expected error for direct deferred sentinel")
	}
	if res, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: "return 42;",
	}); err != nil || res != 42.0 {
		t.Fatalf("expected 42.0 from int script return, got %#v err=%v", res, err)
	}
	// Direct deferredErr fast path (`trimmed == "(__MOVING_FN_DEFERRED_ERR__)"`) and Inf literal.
	if _, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: "MovingFunctions.holtWinters(values, 0.3, 0.1, 0.1, 4, false) /* if */",
	}); err == nil {
		t.Fatal("expected deferred holtWinters error on fast path")
	}
	if _, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: "if (values.length > 10) { MovingFunctions.holtWinters(values, 0.3, 0.1, 0.1, 4, false) }; return __MOVING_FN_DEFERRED_ERR__;",
	}); err == nil {
		t.Fatal("expected error for deferred sentinel return")
	}
	if res, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{
		Script: "Inf",
	}); err != nil || res != nil {
		t.Fatalf("expected nil, nil for Inf literal, got %#v err=%v", res, err)
	}
	if _, err := resolveMovingFnNumericArgR61Search("()", nil); err == nil {
		t.Fatal("expected error for empty parenthesized numeric arg")
	}

	// injectImplicitReturnInIfBlockR61Search: single-statement if block gets implicit return.
	if got := injectImplicitReturnInIfBlockR61Search("if (a) { x }"); got != "if (a) { return x; }" {
		t.Fatalf("expected implicit return injection, got %q", got)
	}

	// rewriteMovingFunctionsCallsR61Search: unbalanced parens.
	if _, _, err := rewriteMovingFunctionsCallsR61Search("MovingFunctions.unweightedAvg(values", []float64{1, 2}, nil); err == nil {
		t.Fatal("expected error for unbalanced parentheses")
	}

	// computeESHoltWintersR61Search: multiplicative with zero periodAvgs and zero seasonal denom.
	_ = computeESHoltWintersR61Search([]float64{0, 0, 0, 0, 1, 2}, 0.5, 0.1, 0.1, 2, true)
	_ = computeESHoltWintersR61Search([]float64{0, 1, 0, 1, 0, 1}, 0.5, 0.1, 0.1, 2, true)

	// normalizeTypedKeysForPipelineLookupR61Search(nil).
	if got := normalizeTypedKeysForPipelineLookupR61Search(nil); got != nil {
		t.Fatalf("expected nil for nil input, got %v", got)
	}
}

func TestRound91_CovTopupB_NestedTopHitsAndDeprecationWarnings(t *testing.T) {
	t.Parallel()

	baseSc := schema.CompileIndexSchema("es_r91b", "idx_base", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "keyword"},
					"val":  {Type: "long"},
				},
			},
		},
	})
	otherSc := schema.CompileIndexSchema("es_r91b", "idx_other", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "keyword"},
					"val":  {Type: "long"},
				},
			},
		},
	})

	size := 10
	parentHits := []HitRow{
		{ID: "bad", Index: "idx_base", Source: []byte(`null`), Schema: baseSc},
		{
			ID:          "p2",
			Index:       "idx_other",
			Source:      []byte(`{"items":[null,{"name":"a","val":10},{"name":"a","val":10}]}`),
			Schema:      otherSc,
			SearchScope: &activeSearchScope{},
		},
		{
			ID:          "p1",
			Index:       "idx_base",
			Source:      []byte(`{"items":[{"name":"a","val":10}]}`),
			Schema:      baseSc,
			Version:     0,
			HasSeqNo:    false,
			SearchScope: &activeSearchScope{},
		},
	}
	resSorted := evaluateNestedTopHitsAggR61Search(
		"items",
		parentHits,
		&esast.Query{MatchAll: map[string]any{}},
		&esast.TopHitsAggSpec{
			Size: &size,
			Sort: esast.SortSlice{{Entry: esast.SortEntry{Field: "items.val", Order: "asc"}}},
			Source: &esast.SourceFilter{
				Includes: []string{"items.nonexistent"},
			},
			Version:          true,
			SeqNoPrimaryTerm: true,
		},
		baseSc,
	)
	if resSorted == nil {
		t.Fatal("expected non-nil nested top_hits result")
	}

	resUnsorted := evaluateNestedTopHitsAggR61Search(
		"items",
		[]HitRow{
			{ID: "a", Index: "idx_base", Score: 1.5, Source: []byte(`{"items":[{"name":"x","val":1}]}`), Schema: baseSc},
			{ID: "b", Index: "idx_base", Score: 3.0, Source: []byte(`{"items":[{"name":"y","val":2}]}`), Schema: baseSc},
			{ID: "c", Index: "idx_base", Score: 0, Source: []byte(`{"items":[{"name":"z","val":3}]}`), Schema: baseSc},
		},
		nil,
		&esast.TopHitsAggSpec{Size: &size},
		baseSc,
	)
	if resUnsorted == nil {
		t.Fatal("expected non-nil unsorted nested top_hits result")
	}

	// collectAggDeprecationWarningsR61Search requires isES8 == false.
	warns := collectAggDeprecationWarningsR61Search(map[string]esast.AggSpec{
		"dh": {DateHistogram: &esast.DateHistogramAggSpec{
			Field:    "ts",
			Interval: "1d",
			Order:    map[string]any{"_time": "asc"},
		}},
		"comp": {Composite: &esast.CompositeAggSpec{
			Sources: []map[string]esast.AggSpec{
				{"dt": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", Interval: "1h"}}},
			},
		}},
	}, false)
	if len(warns) < 2 {
		t.Fatalf("expected >= 2 deprecation warnings in ES7 mode, got %v", warns)
	}
	if !orderContainsKeyR61Search([]any{map[string]any{"_time": "asc"}}, "_time") {
		t.Fatal("expected orderContainsKeyR61Search to detect _time in slice")
	}
	if m, sc, err := evalAndScoreIntervalsQueryOnDocWithServerR77(nil, nil, nil, nil, true); err != nil || !m || sc != 1.0 {
		t.Fatalf("expected nil query -> true, 1.0, nil, got %v, %v, %v", m, sc, err)
	}
}

func TestRound91_CovTopupB_IntervalsCompoundAndMinShouldMatch(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r91b_iv", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	sc := schema.CompileIndexSchema("es_r91b_iv", "iv_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":     {Type: "text"},
			"body_ali": {Type: "alias", Path: "body"},
			"children": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"txt": {Type: "text"},
				},
			},
		},
	})

	// Alias field lookup + nil element in array.
	docAlias := map[string]any{"body": []any{nil, "alpha beta gamma"}}
	qAlias := &esast.Query{
		Intervals: map[string]esast.IntervalsRule{
			"body_ali": {Match: &esast.IntervalsMatch{Query: "alpha"}},
		},
	}
	if m, _, err := evalIntervalsCompoundQueryWithServerR77(srv, sc, docAlias, qAlias, true, true); err != nil || !m {
		t.Fatalf("expected alias interval match, got m=%v err=%v", m, err)
	}

	// AllOf with MaxGaps == 0 and extended gap > 0.
	maxGapsZero := 0
	qAllOf := &esast.Query{
		Intervals: map[string]esast.IntervalsRule{
			"body": {AllOf: &esast.IntervalsAllOf{
				MaxGaps: &maxGapsZero,
				Ordered: true,
				Intervals: []esast.IntervalsRule{
					{Match: &esast.IntervalsMatch{Query: "alpha"}},
					{Match: &esast.IntervalsMatch{Query: "alpha"}},
				},
			}},
		},
	}
	_, _, _ = evalIntervalsCompoundQueryWithServerR77(srv, sc, map[string]any{"body": "alpha x alpha"}, qAllOf, true, true)

	// Invalid intervals rule script error propagation across Bool, Boosting, DisMax, Nested.
	badRule := esast.Query{
		Intervals: map[string]esast.IntervalsRule{
			"body": {Match: &esast.IntervalsMatch{Query: "alpha", Filter: &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: "if ( { {"}}}},
		},
	}
	goodRule := esast.Query{
		Intervals: map[string]esast.IntervalsRule{
			"body": {Match: &esast.IntervalsMatch{Query: "alpha"}},
		},
	}
	docSimple := map[string]any{"body": "alpha beta", "children": []any{nil, map[string]any{"txt": "alpha"}, map[string]any{"txt": "alpha beta alpha"}}}
	for _, q := range []*esast.Query{
		{Bool: &esast.BoolQuery{MustNot: []esast.Query{badRule}}},
		{Bool: &esast.BoolQuery{Filter: []esast.Query{badRule}}},
		{Bool: &esast.BoolQuery{Must: []esast.Query{badRule}}},
		{Bool: &esast.BoolQuery{Should: []esast.Query{badRule}}},
		{Boosting: &esast.BoostingQuery{Positive: goodRule, Negative: badRule}},
		{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{badRule}}},
		{Nested: &esast.NestedQuery{Path: "children", Query: badRule}},
	} {
		_, _, _ = evalIntervalsCompoundQueryWithServerR77(srv, sc, docSimple, q, true, true)
	}

	// Nested max/min score_mode with multiple matching elements and nil child.
	for _, mode := range []string{"max", "min"} {
		qn := &esast.Query{
			Nested: &esast.NestedQuery{
				Path:      "children",
				ScoreMode: mode,
				Query: esast.Query{
					Intervals: map[string]esast.IntervalsRule{
						"children.txt": {Match: &esast.IntervalsMatch{Query: "alpha"}},
					},
				},
			},
		}
		if m, _, err := evalIntervalsCompoundQueryWithServerR77(srv, sc, docSimple, qn, true, true); err != nil || !m {
			t.Fatalf("expected nested %s match, got m=%v err=%v", mode, m, err)
		}
	}

	// intervalsRuleMinExtentR63: empty match query -> 1, empty rule -> 0.
	if ext := intervalsRuleMinExtentR63(&esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "   "}}); ext != 1 {
		t.Fatalf("expected min extent 1 for blank match query, got %d", ext)
	}
	if ext := intervalsRuleMinExtentR63(&esast.IntervalsRule{}); ext != 0 {
		t.Fatalf("expected min extent 0 for empty rule, got %d", ext)
	}

	// resolveBoolMinShouldMatchR61Search: int, int64, unknown type.
	if got := resolveBoolMinShouldMatchR61Search(&esast.BoolQuery{MinimumShouldMatch: 2}, 4); got != 2 {
		t.Fatalf("expected 2, got %d", got)
	}
	if got := resolveBoolMinShouldMatchR61Search(&esast.BoolQuery{MinimumShouldMatch: int64(3)}, 4); got != 3 {
		t.Fatalf("expected 3, got %d", got)
	}
	if got := resolveBoolMinShouldMatchR61Search(&esast.BoolQuery{MinimumShouldMatch: struct{}{}}, 4); got != 0 {
		t.Fatalf("expected 0 for unknown type, got %d", got)
	}
}

func TestRound91_CovTopupB_DocCrudBulkErrorsAndTSDB(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r91b_bulk", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	doReq := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	if code, body := doReq(http.MethodPut, "/strict_idx", `{"mappings":{"dynamic":"strict","properties":{"a":{"type":"long"}}}}`); code != http.StatusOK {
		t.Fatalf("create strict_idx failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/rt_idx", `{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`); code != http.StatusOK {
		t.Fatalf("create rt_idx failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/closed_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`); code != http.StatusOK {
		t.Fatalf("create closed_idx failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/closed_idx/_close", ""); code != http.StatusOK {
		t.Fatalf("close closed_idx failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/upd_idx/_doc/1?refresh=true", `{"a":"v1","n":1}`); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("seed upd_idx failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/upd_idx/_doc/2?routing=r2&refresh=true", `{"a":"v2","n":2}`); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("seed upd_idx doc2 failed: %d %s", code, body)
	}

	// handleMGet: bad force_synthetic_source, bad ids type, _version/_version_type/_routing, missing doc in ES7 mode (_type: nil).
	if code, _ := doReq(http.MethodPost, "/upd_idx/_mget?force_synthetic_source=maybe", `{"ids":["1"]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad force_synthetic_source, got %d", code)
	}
	if code, _ := doReq(http.MethodPost, "/upd_idx/_mget", `{"ids":"not-a-slice"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad ids type, got %d", code)
	}
	_, _ = doReq(http.MethodPost, "/_mget", `{"docs":[{"_index":"upd_idx","_id":"1","_version":1,"_version_type":"external"},{"_index":"upd_idx","_id":"2","_routing":"r2"},{"_index":"nonexistent_es7","_id":"9"}]}`)

	// handleMGet ES7 _type: nil on unknown index.
	es7Srv := NewServer("es_r91b_es7", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
	t.Cleanup(func() { _ = es7Srv.Close(context.Background()) })
	es7Rec := httptest.NewRecorder()
	es7Req := httptest.NewRequest(http.MethodPost, "/_mget", strings.NewReader(`{"docs":[{"_index":"unknown_r91b","_id":"9"}]}`))
	es7Req.Header.Set("Content-Type", "application/json")
	es7Srv.Handler().ServeHTTP(es7Rec, es7Req)
	if es7Rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on ES7 _mget missing doc, got %d %s", es7Rec.Code, es7Rec.Body.String())
	}

	// handleUpdateByQuery: invalid slice, invalid conflicts, closed index, max_docs < slices, nonexistent index.
	if code, _ := doReq(http.MethodPost, "/upd_idx/_update_by_query?slices=2", `{"slice":{"id":9,"max":2}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid slice, got %d", code)
	}
	if code, _ := doReq(http.MethodPost, "/upd_idx/_update_by_query?conflicts=bogus", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid conflicts, got %d", code)
	}
	if code, _ := doReq(http.MethodPost, "/closed_idx/_update_by_query", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on closed index UBQ, got %d", code)
	}
	if code, _ := doReq(http.MethodPost, "/upd_idx/_update_by_query?slices=3", `{"max_docs":1}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on max_docs < slices, got %d", code)
	}
	_, _ = doReq(http.MethodPost, "/no_such_ubq_idx/_update_by_query", `{}`)

	// handleDeleteByQuery: closed index, max_docs < slices, nonexistent index, script filter.
	if code, _ := doReq(http.MethodPost, "/closed_idx/_delete_by_query", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on closed index DBQ, got %d", code)
	}
	if code, _ := doReq(http.MethodPost, "/upd_idx/_delete_by_query?slices=3", `{"max_docs":1}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DBQ max_docs < slices, got %d", code)
	}
	_, _ = doReq(http.MethodPost, "/no_such_dbq_idx/_delete_by_query", `{}`)
	_, _ = doReq(http.MethodPost, "/upd_idx/_delete_by_query", `{"query":{"script":{"script":{"source":"doc['n'].value == 999"}}}}`)

	// handleBulk: require_alias, routing missing, strict mapping error, missing pipeline, delete nonexistent, update missing doc.
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"upd_idx","_id":"ra1","require_alias":true}}`,
		`{"a":"x"}`,
		`{"index":{"_index":"rt_idx","_id":"r1"}}`,
		`{"a":"x"}`,
		`{"index":{"_index":"strict_idx","_id":"s1"}}`,
		`{"unknown_field":"boom"}`,
		`{"index":{"_index":"upd_idx","_id":"p1","pipeline":"missing_pipe_r91b"}}`,
		`{"a":"x"}`,
		`{"update":{"_index":"upd_idx","_id":"missing_upd_r91b"}}`,
		`{"doc":{"a":"x"},"doc_as_upsert":false}`,
		`{"delete":{"_index":"upd_idx","_id":"never_existed_r91b"}}`,
		"",
	}, "\n")
	if code, body := doReq(http.MethodPost, "/_bulk?refresh=true", bulkBody); code != http.StatusOK || !strings.Contains(body, `"errors":true`) {
		t.Fatalf("expected 200 with errors:true from bulk edge cases, got %d %s", code, body)
	}

	// parseBulkRequestPayloadR74: invalid NDJSON payload (missing newline/malformed JSON after preprocess).
	w1 := httptest.NewRecorder()
	r1 := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("not-json-at-all\n"))
	_, _, _, ok1 := srv.parseBulkRequestPayloadR74(w1, r1, "")
	if ok1 || w1.Code != http.StatusBadRequest {
		t.Fatalf("expected parse failure 400, got ok=%v code=%d body=%s", ok1, w1.Code, w1.Body.String())
	}

	// TSDB strict mapping error on handlePutDoc & bulk explicit-ID existing-doc DB lookup + create conflict.
	// Use legacy docType path (/ts_bulk/_doc/_bulk) to bypass preEvolvedBatchSchemas and exercise L5380-L5420.
	trueVal := true
	tsSc := schema.CompileIndexSchema("es_r91b_bulk", "ts_bulk", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: &trueVal},
			"cpu":        {Type: "double", TimeSeriesMetric: "gauge"},
		},
	})
	tsSc.IndexMode = "time_series"
	srv.mu.Lock()
	srv.indices["ts_bulk"] = tsSc
	srv.mu.Unlock()
	_ = srv.backend.ExecDDL(context.Background(), schema.GenerateCreateTableDDL(tsSc))

	tsStrictSc := schema.CompileIndexSchema("es_r91b_bulk", "ts_strict", &esast.MappingSpec{
		Dynamic: "strict",
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: &trueVal},
		},
	})
	tsStrictSc.IndexMode = "time_series"
	srv.mu.Lock()
	srv.indices["ts_strict"] = tsStrictSc
	srv.mu.Unlock()
	if code, _ := doReq(http.MethodPut, "/ts_strict/_doc/1", `{"@timestamp":"2025-01-01T00:00:00Z","host":"h1","bad_extra":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB strict mapping error, got %d", code)
	}

	tsDoc := `{"@timestamp":"2025-01-01T00:00:00Z","host":"h1","cpu":0.5}`
	_, _ = doReq(http.MethodPost, "/ts_bulk/t1/_bulk?refresh=true", `{"index":{"_id":"ts1"}}`+"\n"+tsDoc+"\n")
	// Second bulk create on same TSDB doc with fresh request hits DB GetDocByID lookup + create conflict.
	_, _ = doReq(http.MethodPost, "/ts_bulk/t1/_bulk?refresh=true", `{"create":{"_id":"ts1"}}`+"\n"+tsDoc+"\n")
	// Delete non-existing doc in TSDB/regular index + overwrite tombstone.
	_, _ = doReq(http.MethodPost, "/ts_bulk/t1/_bulk?refresh=true", `{"delete":{"_id":"ts_never"}}`+"\n")
	_, _ = doReq(http.MethodPost, "/ts_bulk/t1/_bulk?refresh=true", `{"delete":{"_id":"ts1"}}`+"\n")
	_, _ = doReq(http.MethodPost, "/ts_bulk/t1/_bulk?refresh=true", `{"index":{"_id":"ts1"}}`+"\n"+tsDoc+"\n")
	// Routing-required missing routing inside post-preEvolve path via legacy doc type.
	_, _ = doReq(http.MethodPost, "/rt_idx/t1/_bulk?refresh=true", `{"index":{"_id":"r_legacy_1"}}`+"\n"+`{"a":"x"}`+"\n")
	// Strict mapping error via legacy doc type.
	_, _ = doReq(http.MethodPost, "/strict_idx/t1/_bulk?refresh=true", `{"index":{"_id":"s_legacy"}}`+"\n"+`{"unknown_field":"boom"}`+"\n")
	// Also delete & update missing doc via regular bulk.
	_, _ = doReq(http.MethodPost, "/upd_idx/t1/_bulk?refresh=true", `{"update":{"_id":"missing_u_legacy"}}`+"\n"+`{"doc":{"a":"x"}}`+"\n")
	_, _ = doReq(http.MethodPost, "/upd_idx/t1/_bulk?refresh=true", `{"update":{"_id":"missing_u_empty"}}`+"\n"+`{"doc_as_upsert":false}`+"\n")
	// Exercise legacy docType bulk path on ES7 server to bypass preEvolvedBatchSchemas (L5369-L5421, L5426-L5451).
	es7TS := schema.CompileIndexSchema("es_r91b_es7", "ts_es7", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: &trueVal},
			"cpu":        {Type: "double", TimeSeriesMetric: "gauge"},
		},
	})
	es7TS.IndexMode = "time_series"
	es7Srv.mu.Lock()
	es7Srv.indices["ts_es7"] = es7TS
	es7Srv.mu.Unlock()
	_ = es7Srv.backend.ExecDDL(context.Background(), schema.GenerateCreateTableDDL(es7TS))
	doES7 := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		es7Srv.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	_, _ = doES7(http.MethodPost, "/ts_es7/t1/_bulk?refresh=true", `{"index":{"_id":"e1"}}`+"\n"+tsDoc+"\n")
	_, _ = doES7(http.MethodPost, "/ts_es7/t1/_bulk?refresh=true", `{"create":{"_id":"e1"}}`+"\n"+tsDoc+"\n")
	_, _ = doES7(http.MethodPost, "/ts_es7/t1/_bulk?refresh=true", `{"delete":{"_id":"e_missing"}}`+"\n")
	_, _ = doES7(http.MethodPost, "/ts_es7/t1/_bulk?refresh=true", `{"delete":{"_id":"e1"}}`+"\n")
	_, _ = doES7(http.MethodPost, "/ts_es7/t1/_bulk?refresh=true", `{"index":{"_id":"e1"}}`+"\n"+tsDoc+"\n")
	_, _ = doES7(http.MethodPut, "/rt_es7", `{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`)
	_, _ = doES7(http.MethodPost, "/rt_es7/t1/_bulk?refresh=true", `{"index":{"_id":"r1"}}`+"\n"+`{"a":"x"}`+"\n")
	_, _ = doES7(http.MethodPut, "/strict_es7", `{"mappings":{"dynamic":"strict","properties":{"a":{"type":"long"}}}}`)
	_, _ = doES7(http.MethodPost, "/strict_es7/t1/_bulk?refresh=true", `{"index":{"_id":"s1"}}`+"\n"+`{"unknown":"x"}`+"\n")
	_, _ = doES7(http.MethodPost, "/upd_es7/t1/_bulk?refresh=true", `{"index":{"_id":"u1"}}`+"\n"+`{"a":"v1"}`+"\n")
	_, _ = doES7(http.MethodPost, "/upd_es7/t1/_bulk?refresh=true", `{"delete":{"_id":"u_never"}}`+"\n")
	_, _ = doES7(http.MethodPost, "/upd_es7/_bulk?refresh=true", `{"update":{"_id":"u_missing"}}`+"\n"+`{"doc":{"a":"x"},"doc_as_upsert":false}`+"\n")
}

func TestRound91_CovTopupB_SearchExecHelpersAndErrors(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r91b_srch", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.queryCache.Configure(time.Minute, 100)
	h := srv.Handler()

	doReq := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	if code, body := doReq(http.MethodPut, "/s_idx/_doc/1?refresh=true", `{"title":"hello world","sug":{"input":["alpha","beta"]},"grp":"g1","num":10}`); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("seed s_idx failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/s_idx/_doc/2?refresh=true", `{"title":"hello go","sug":{"input":"gamma"},"grp":"g1","num":20}`); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("seed s_idx doc2 failed: %d %s", code, body)
	}

	// handleSearch & handleDorisExplain error type mapping branches.
	for _, path := range []string{"/s_idx/_search", "/s_idx/_doris/explain", "/no_such_explain_idx/_doris/explain"} {
		_, _ = doReq(http.MethodPost, path, `{"query":{"range":{"num":{"gte":1,"lte":2,"boost":"bad"}}}}`)
	}
	_, _ = doReq(http.MethodPost, "/no_such_explain_idx/_doris/explain?bogus_param=1", `{"query":{"match_all":{}}}`)

	// _msearch with invalid KNN request.
	_, _ = doReq(http.MethodPost, "/_msearch", "{\"index\":\"s_idx\"}\n{\"knn\":{\"field\":\"v\",\"query_vector\":[1],\"k\":0,\"num_candidates\":1}}\n")

	// _msearch with RBAC user denied access to nonexistent index (with and without PIT) + .tasks DLS.
	srv.mu.Lock()
	srv.securityUsers["r91u"] = map[string]any{"username": "r91u", "roles": []string{"r91r"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass1!")}
	srv.securityRoles["r91r"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{".tasks"}, "privileges": []any{"read"}, "query": `{"term":{"action":"nope"}}`},
		},
	}
	srv.mu.Unlock()
	for _, m := range []struct{ method, path, body string }{
		{http.MethodPost, "/_msearch", "{\"index\":\"secret_missing\"}\n{\"query\":{\"match_all\":{}}}\n"},
		{http.MethodPost, "/_msearch", "{\"index\":\"secret_missing\"}\n{\"pit\":{\"id\":\"p1\"},\"query\":{\"match_all\":{}}}\n"},
		{http.MethodPost, "/.tasks/_search", `{"query":{"match_all":{}}}`},
	} {
		req := httptest.NewRequest(m.method, m.path, strings.NewReader(m.body))
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth("r91u", "Pass1!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}

	// Cached search hit with unindexed variant fields (raw + non-raw) with autoPromoteThreshold=1.
	// Use size > 0 so shard request cache is bypassed and match the exact authScope used by executeSearchRequest.
	atomic.StoreInt64(&srv.autoPromoteThreshold, 1)
	sc := srv.ensureIndexSchema(context.Background(), "s_idx")
	sz5 := 5
	reqObj := &esast.SearchRequest{Size: &sz5, Query: &esast.Query{MatchAll: map[string]any{}}}
	authScope := srv.buildQueryCacheAuthScopeR66(nil)
	digest := srv.queryCache.BuildKeyDigestForAuthWithParams([]string{"s_idx"}, reqObj, authScope, nil)
	rawCtx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{allowRawCacheJSON: true})
	srv.queryCache.PutWithMetaByDigest(digest, []string{"s_idx"}, map[string]any{"hits": map[string]any{"hits": []any{}}}, []string{"unidx_f"})
	for i := 0; i < 3; i++ {
		_, _, _, _ = srv.executeSearchRequest(rawCtx, "s_idx", reqObj)
	}
	for i := 0; i < 3; i++ {
		_, _, _, _ = srv.executeSearchRequest(context.Background(), "s_idx", reqObj)
	}
	// resolveTermsLookupsInSearchRequest with nil ctx.
	_ = srv.resolveTermsLookupsInSearchRequest(nil, &esast.SearchRequest{}) //nolint:staticcheck // intentionally testing nil context fallback
	// buildESResponseWithSchemasAndBudgetR67 with nil docLookup and date_histogram triggers localScope sentinel.
	_, _ = buildESResponseWithSchemasAndBudgetR67(
		"s_idx",
		sc,
		map[string]*schema.IndexSchema{"s_idx": sc},
		&esast.SearchRequest{Aggs: map[string]esast.AggSpec{"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "1d"}}}},
		nil,
		nil,
		1,
		nil,
		10,
	)

	// Negative size clamped (effWinSize < 0).
	negSize := -1
	_, _, _, _ = srv.executeSearchRequest(context.Background(), "s_idx", &esast.SearchRequest{
		Size:  &negSize,
		Query: &esast.Query{MatchAll: map[string]any{}},
	})

	// hitIsAfterSearchAfter: _tsid sort branch.
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "1", Source: []byte(`{"_tsid":"0002"}`)},
		[]esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid", Order: "asc"}}},
		[]any{"0001"},
		sc,
	)

	// evaluateSearchSuggest: use a clean server without auth configured so extractFieldStrings and levenshtein execute.
	sugSrv := NewServer("es_r91b_sug", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = sugSrv.Close(context.Background()) })
	sugSc := schema.CompileIndexSchema("es_r91b_sug", "sug_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
		},
	})
	_, _, _, _ = sugSrv.evaluateSearchSuggest(
		context.Background(),
		[]string{"sug_idx"},
		map[string]*esast.Query{},
		map[string]*schema.IndexSchema{"sug_idx": sugSc},
		sugSc,
		&esast.SearchRequest{},
		map[string]esast.SuggestSpec{
			"c1": {Prefix: "al", Text: "al", Completion: &esast.CompletionSuggestSpec{Field: "sug"}},
			"t1": {Text: "alpha", Term: &esast.TermSuggestSpec{Field: "sug"}},
			"t2": {Text: "", Term: &esast.TermSuggestSpec{Field: "sug"}},
		},
		[]HitRow{
			{ID: "1", Index: "sug_idx", Source: []byte(`{"title":"hello","sug":{"input":["alpha","beta",123]}}`)},
			{ID: "2", Index: "sug_idx", Source: []byte(`{"title":"world","sug":{"input":"gamma"}}`)},
		},
	)

	// buildESResponseWithSchemasAndBudgetR67: percolator matched queries without _percolator_document_slot.
	percSc := schema.CompileIndexSchema("es_r91b_srch", "perc_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"query": {Type: "percolator"},
			"msg":   {Type: "text"},
		},
	})
	percReq := &esast.SearchRequest{
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:    "query",
				Document: map[string]any{"msg": "hello world"},
				Name:     "pq1",
			},
		},
	}
	_, _ = buildESResponseWithSchemasAndBudgetR67(
		"perc_idx",
		percSc,
		map[string]*schema.IndexSchema{"perc_idx": percSc},
		percReq,
		[]HitRow{{ID: "q1", Index: "perc_idx", Score: 1.0, Source: []byte(`{"query":{"bool":{"should":[{"term":{"msg":{"value":"hello","_name":"nm1"}}}]}}}`)}},
		nil,
		1,
		nil,
		1000,
	)

	// buildNestedInnerHitsForHitWithOpts: hitSchema != nil dynamic nested inference + score=1.0 fallback.
	ih := buildNestedInnerHitsForHitWithOpts(
		HitRow{ID: "n1", Index: "s_idx", Source: []byte(`{"items":[{"k":"v"}]}`)},
		"s_idx",
		sugSc,
		&esast.NestedQuery{
			Path:      "items",
			Query:     esast.Query{MatchAll: map[string]any{}},
			InnerHits: &esast.InnerHitsSpec{Name: "ih1"},
		},
		false,
	)
	if ih == nil {
		t.Fatal("expected non-nil inner_hits")
	}

	// populateCollapseInnerHits: nil collapse early return, rescore with From > 0, missing schema fallback, nil & dup collapse values.
	srv.populateCollapseInnerHits(context.Background(), []string{"s_idx"}, nil, map[string]*schema.IndexSchema{"s_idx": sc}, sc, &esast.SearchRequest{}, nil, map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1"}}}})
	fromOne := 1
	szTwo := 2
	colReq := &esast.SearchRequest{
		From:     &fromOne,
		Size:     &szTwo,
		Collapse: &esast.CollapseSpec{Field: "grp", InnerHits: esast.CollapseInnerHits{{Name: "top"}}},
		Rescore:  esast.RescoreSlice{{Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{MatchAll: map[string]any{}}}}},
	}
	uncol := []HitRow{
		{ID: "1", Index: "missing_idx_r91b", Score: 1.0, Source: []byte(`{"grp":["g1","g1",null]}`)},
		{ID: "2", Index: "s_idx", Score: 2.0, Source: []byte(`{"grp":"g1"}`)},
	}
	srv.populateCollapseInnerHits(context.Background(), []string{"s_idx"}, nil, map[string]*schema.IndexSchema{"s_idx": sc}, sc, colReq, uncol, map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1", "_source": map[string]any{"grp": "g1"}}}}})
	// Also call without rescore and with explicit nil schema entry + duplicate/nil values.
	colReqNoRescore := &esast.SearchRequest{
		Size:     &szTwo,
		Collapse: &esast.CollapseSpec{Field: "grp", InnerHits: esast.CollapseInnerHits{{Name: "top"}}},
	}
	srv.populateCollapseInnerHits(context.Background(), []string{"s_idx"}, nil, map[string]*schema.IndexSchema{"s_idx": sc}, sc, colReqNoRescore, uncol, map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1", "_source": map[string]any{"grp": "g1"}}}}})
}

func TestRound91_CovTopupB_FinalGap(t *testing.T) {
	t.Parallel()

	// utf16OffsetsToByteOffsetsR64: supplementary rune (surrogate pair) and invalid UTF-8 byte.
	u16 := utf16OffsetsToByteOffsetsR64("a😀\xffb")
	if len(u16) < 5 {
		t.Fatalf("expected UTF-16 offset table for surrogate pair + invalid byte, got %v", u16)
	}

	// enumerateGeotileCellsForGeomR64: extreme zoom sparse fallback + bounds rejection + invalid polygon bbox.
	poly := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{10, 10}, {10, 20}, {20, 20}, {20, 10}, {10, 10}},
	}
	_ = enumerateGeotileCellsForGeomR64(poly, 20, true, 15, 12, 11, 18)
	_ = enumerateGeotileCellsForGeomR64(poly, 20, true, 5, 12, 1, 18)   // gBot > gTop after clamp
	_ = enumerateGeotileCellsForGeomR64(poly, 20, true, 5, -10, 1, -20) // dateline gBot <= gTop
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.NaN(), 0}}, 5, false, 0, 0, 0, 0)

	// enumerateGeohashCellsForGeomR64: out-of-bounds point, NaN point, clamped-empty polygon, large poly fallback.
	_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.NaN(), 0}}, 4, false, 0, 0, 0, 0)
	_ = enumerateGeohashCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{40, -70}}, 4, true, 10, 10, 0, 0)
	_ = enumerateGeohashCellsForGeomR64(poly, 4, true, 5, 12, 1, 18)
	_ = enumerateGeohashCellsForGeomR64(poly, 9, false, 0, 0, 0, 0)

	// enumerateGeohexCellsForGeomR64: NaN point, boundsSet rejection, non-finite envelope.
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.NaN(), 0}}, 3, false, 0, 0, 0, 0, nil)
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{10, 10}}, 3, true, 20, 20, 0, 0, map[uint64]bool{})
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: math.Inf(1)}, 3, false, 0, 0, 0, 0, nil)

	// evalMovingFnWindowR61Search: deferred error triggered & non-triggered, float/int/json returns, multi-stmt if.
	if _, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "if (values.length > 0) { return MovingFunctions.holtWinters(values, 0.1, 0.1, 0.1, 2); } return 0;"}); err == nil {
		t.Fatalf("expected deferred HoltWinters error when branch executes")
	}
	if _, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "MovingFunctions.holtWinters(values, 0.1, 0.1, 0.1, 2)"}); err == nil {
		t.Fatalf("expected direct HoltWinters error")
	}
	if v, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "if (values.length == 0) { return 99.0; }"}); err != nil || v != 0.0 {
		t.Fatalf("expected 0.0 for untaken if without else, got v=%v err=%v", v, err)
	}
	if v, err := evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "if (values.length > 0) { def x = 1; x + 2 }"}); err != nil || v != 3.0 {
		t.Fatalf("expected 3.0 for multi-stmt implicit return, got v=%v err=%v", v, err)
	}
	if _, err := evalMovingFnWindowR61Search([]float64{1}, &esast.MovingAvgAggSpec{Script: "Double.NaN"}); err != nil {
		t.Fatalf("expected nil,nil for Double.NaN, got %v", err)
	}
	if _, err := evalMovingFnWindowR61Search([]float64{1}, &esast.MovingAvgAggSpec{Script: "return (float)1.5;"}); err != nil {
		t.Fatalf("expected float32 return to succeed, got %v", err)
	}
	if _, err := evalMovingFnWindowR61Search([]float64{1}, &esast.MovingAvgAggSpec{Script: "return 1L + 2L;"}); err != nil {
		t.Fatalf("expected int64 return to succeed, got %v", err)
	}

	// applyExactQuantilesWalkR61Search: doc_count=0 empty overwrite and keyed map[string]any buckets.
	pctSpec := esast.AggSpec{Percentiles: &esast.PercentilesAggSpec{Field: "v"}}
	parentSpec := esast.AggSpec{
		Filters: &esast.FiltersAggSpec{},
		Aggs:    map[string]esast.AggSpec{"p": pctSpec},
	}
	container := map[string]any{
		"doc_count": 0,
		"p":         map[string]any{"values": map[string]any{"50.0": 1.0}},
	}
	if err := applyExactQuantilesWalkR61Search("root", "k0", map[string]esast.AggSpec{"p": pctSpec}, container, map[string]map[string][]float64{}, map[string]map[string]bool{"root.p": {"k0": true}}, true); err != nil {
		t.Fatalf("applyExactQuantilesWalkR61Search doc_count=0 failed: %v", err)
	}
	keyedContainer := map[string]any{
		"f": map[string]any{
			"buckets": map[string]any{
				"a": map[string]any{"doc_count": 1, "p": map[string]any{"values": map[string]any{}}},
				"b": "non-map-skip",
			},
		},
	}
	if err := applyExactQuantilesWalkR61Search("", "", map[string]esast.AggSpec{"f": parentSpec}, keyedContainer, map[string]map[string][]float64{"f.p": {"a": {1, 2, 3}}}, map[string]map[string]bool{"f.p": {"a": true}}, true); err != nil {
		t.Fatalf("applyExactQuantilesWalkR61Search keyed failed: %v", err)
	}

	// ML model snapshot endpoints: _update (new _snapshots map), _revert, _upgrade (corrupt & auto), DELETE unknown.
	srv := NewServer("es_r91b_ml", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.mu.Lock()
	srv.mlJobs["j_r91b"] = map[string]any{
		"job_id": "j_r91b",
		"_snapshots": map[string]any{
			"s1": map[string]any{"snapshot_id": "s1", "description": "auto", "timestamp": 1000},
			"s2": map[string]any{"snapshot_id": "s2", "description": "manual", "timestamp": 2000},
		},
	}
	srv.mu.Unlock()
	doML := func(method, path, body string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	_ = doML(http.MethodPost, "/_ml/anomaly_detectors/j_r91b/model_snapshots/s1/_update", `{"description":"updated","retain":true}`)
	_ = doML(http.MethodPost, "/_ml/anomaly_detectors/j_r91b/model_snapshots/s1/_revert", `{}`)
	_ = doML(http.MethodPost, "/_ml/anomaly_detectors/j_r91b/model_snapshots/s1/_upgrade", `{}`)
	_ = doML(http.MethodPost, "/_ml/anomaly_detectors/j_r91b/model_snapshots/s2/_upgrade", `{}`)
	_ = doML(http.MethodGet, "/_ml/anomaly_detectors/j_r91b/model_snapshots/_upgrade", ``)
	_ = doML(http.MethodPost, "/_ml/anomaly_detectors/j_r91b/model_snapshots/s1/_bogus", `{}`)
	_ = doML(http.MethodGet, "/_ml/anomaly_detectors/j_r91b/model_snapshots/s1/_update", ``)
	_ = doML(http.MethodDelete, "/_ml/anomaly_detectors/j_r91b/model_snapshots/missing_snap", ``)
	_ = doML(http.MethodPost, "/_ml/anomaly_detectors/j_r91b/model_snapshots/missing_snap/_update", `{}`)
}

func TestRound91_CovTopupB_Reach980(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r91b_980", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	doReq := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// 1. Mustache invalid rendered JSON across _render/template, _search/template, _msearch/template.
	if code, body := doReq(http.MethodPost, "/_render/template", `{"source":"{not-valid-json","params":{}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 from _render/template invalid JSON, got %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/_search/template", `{"source":"{not-valid-json","params":{}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 from _search/template invalid JSON, got %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/_msearch/template", "{}\n"+`{"source":"{not-valid-json","params":{}}`+"\n"); code != http.StatusOK || !strings.Contains(body, `"status":400`) {
		t.Fatalf("expected 200 with per-item 400 from _msearch/template invalid JSON, got %d %s", code, body)
	}

	// 2. _explain script_score and function_score min_score rejection.
	if code, body := doReq(http.MethodPut, "/exp_idx/_doc/1?refresh=true", `{"title":"hello"}`); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("seed exp_idx failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/exp_idx/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":10.0}}}`); code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
		t.Fatalf("expected 200 matched:false for script_score min_score, got %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/exp_idx/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"weight":1.0,"min_score":10.0}}}`); code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
		t.Fatalf("expected 200 matched:false for function_score min_score, got %d %s", code, body)
	}

	// 3. TSDB non-dimension metric shadowing on PUT /_mapping (round61_server_crud_indices.go:L2151-2156).
	trueVal := true
	tsSc := schema.CompileIndexSchema("es_r91b_980", "ts_map_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: &trueVal},
			"cpu":        {Type: "double", TimeSeriesMetric: "gauge"},
		},
	})
	tsSc.IndexMode = "time_series"
	srv.mu.Lock()
	srv.indices["ts_map_idx"] = tsSc
	srv.mu.Unlock()
	if code, body := doReq(http.MethodPut, "/ts_map_idx/_mapping", `{"runtime":{"cpu":{"type":"double"}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB metric runtime shadowing, got %d %s", code, body)
	}

	// 4. Alias cycle mapping validation (round61_server_crud_indices.go:L2160-2164).
	if code, body := doReq(http.MethodPut, "/exp_idx/_mapping", `{"properties":{"a":{"type":"alias","path":"b"},"b":{"type":"alias","path":"a"}}}`); code != http.StatusBadRequest || !strings.Contains(body, "mapper_parsing_exception") {
		t.Fatalf("expected 400 mapper_parsing_exception on alias cycle, got %d %s", code, body)
	}

	// 5. Mustache section output byte cap (round69_watcher.go:L700-703).
	out := renderMustacheStringWithBudgetR70("{{#flag}}1234567890{{/flag}}", &mustacheBudgetR70{maxDepth: 10, maxOutBytes: 5, maxSteps: 100}, map[string]any{"flag": true})
	if len(out) > 5 {
		t.Fatalf("expected mustache output capped to 5 bytes, got %d (%q)", len(out), out)
	}

	// 6. keep_values bucket_script metric-map null value (round63_search_aggs_runtime.go:L2994-2997).
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(
		[]map[string]any{{"key": "a", "m": map[string]any{"value": nil}}},
		map[string]esast.AggSpec{
			"bs": {
				BucketScript: &esast.BucketSelectorAggSpec{
					BucketsPath: map[string]string{"x": "m"},
					Script:      map[string]any{"source": "params.x == null ? 0 : 1"},
					GapPolicy:   "keep_values",
				},
			},
		},
	)

	// 7. OpenSearch dashboardsinfo unsupported method.
	if code, body := doReq(http.MethodPost, "/_plugins/_security/dashboardsinfo", `{}`); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST dashboardsinfo, got %d %s", code, body)
	}
}

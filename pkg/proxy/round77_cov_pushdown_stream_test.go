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
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound77Cov_Pushdown_ApplyFusedPostProcessing(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/r77_post_idx", `{
		"mappings": {
			"properties": {
				"title": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"price": {"type": "double"},
				"tag": {"type": "keyword"}
			}
		}
	}`)
	ctx := context.Background()

	type customSrc struct {
		Title string  `json:"title"`
		Price float64 `json:"price"`
		Tag   string  `json:"tag"`
	}

	makeHits := func() []map[string]any {
		return []map[string]any{
			nil,
			{"_index": "r77_post_idx", "_id": "1", "_score": 1.0, "_source": map[string]any{"title": "alpha", "price": 5.0, "tag": "low"}},
			{"_index": "r77_post_idx", "_id": "2", "_score": 2.0, "_source": map[string]any{"title": "beta", "price": 15.0, "tag": "mid"}},
			{"_index": "r77_post_idx", "_id": "3", "_score": 1.5, "_source": customSrc{Title: "gamma", Price: 30.0, Tag: "hi"}},
			{"_index": "unknown_idx", "_id": "4", "_score": 3.0, "_source": nil},
		}
	}

	// Nil req fast path
	nilOut, nilTot, nilMax := srv.applyFusedPostProcessingR77(ctx, []string{"r77_post_idx"}, nil, makeHits()[1:3], 0, 10)
	if len(nilOut) != 2 || nilTot != 2 || nilMax != nil {
		t.Fatalf("unexpected nil req result: len=%d tot=%d max=%v", len(nilOut), nilTot, nilMax)
	}

	// PostFilter + Rescore + Sort + SearchAfter + pagination
	req := &esast.SearchRequest{
		PostFilter: &esast.Query{
			Range: map[string]esast.RangeCond{
				"price": {GTE: 10.0},
			},
		},
		Rescore: esast.RescoreSlice{
			{
				Query: &esast.RescoreQuerySpec{
					RescoreQuery: &esast.Query{
						Term: map[string]esast.TermEntry{
							"tag": {Value: "hi"},
						},
					},
				},
			},
		},
		Sort: esast.SortSlice{
			{Entry: esast.SortFieldSpec{Field: "price", Order: "asc"}},
		},
		SearchAfter: []any{16.0},
	}

	out, tot, maxScore := srv.applyFusedPostProcessingR77(ctx, []string{"r77_post_idx"}, req, makeHits(), 1, 1)
	if tot != 2 || len(out) != 1 || out[0]["_id"] != "3" {
		t.Fatalf("expected hit 3 with pre-search_after tot=2 after post_filter+rescore+sort+search_after, got tot=%d out=%v", tot, out)
	}
	if out[0]["sort"] == nil || maxScore == nil {
		t.Fatalf("expected sort values and maxScore, got sort=%v maxScore=%v", out[0]["sort"], maxScore)
	}

	// from >= len(orderedHits) and size == 0 return empty hits while preserving totalAfterPost and maxScore
	simpleReq := &esast.SearchRequest{
		Sort: esast.SortSlice{
			{Entry: esast.SortFieldSpec{Field: "price", Order: "desc"}},
		},
	}
	outEmptyFrom, totFrom, maxFrom := srv.applyFusedPostProcessingR77(ctx, []string{"r77_post_idx"}, simpleReq, makeHits(), 100, 5)
	if len(outEmptyFrom) != 0 || totFrom != 4 || maxFrom == nil {
		t.Fatalf("expected empty slice for out-of-range from, got len=%d tot=%d max=%v", len(outEmptyFrom), totFrom, maxFrom)
	}
	outZeroSize, totZero, maxZero := srv.applyFusedPostProcessingR77(ctx, []string{"r77_post_idx"}, simpleReq, makeHits(), 0, 0)
	if len(outZeroSize) != 0 || totZero != 4 || maxZero == nil {
		t.Fatalf("expected empty slice for size=0, got len=%d tot=%d max=%v", len(outZeroSize), totZero, maxZero)
	}
}

func TestRound77Cov_Pushdown_JSONQueryNodeRuntimeField(t *testing.T) {
	t.Parallel()
	rt := map[string]struct{}{"rt_field": {}}

	cases := []struct {
		name  string
		node  any
		depth int
		want  bool
	}{
		{"nil_node", nil, 0, false},
		{"over_depth", map[string]any{"field": "rt_field"}, maxExprDepthR74 + 1, false},
		{"direct_key", map[string]any{"rt_field": "x"}, 0, true},
		{"field_key", map[string]any{"field": "rt_field.keyword"}, 0, true},
		{"default_field_key", map[string]any{"default_field": "rt_field"}, 0, true},
		{"path_key", map[string]any{"path": "rt_field.sub"}, 0, true},
		{"fields_slice_hit", map[string]any{"fields": []any{"other", "rt_field^2"}}, 0, true},
		{"fields_map_hit", map[string]any{"fields": map[string]any{"rt_field": map[string]any{}}}, 0, true},
		{"query_string_explicit_fields_hit", map[string]any{"query_string": map[string]any{"fields": []any{"rt_field"}}}, 0, true},
		{"query_string_explicit_fields_miss", map[string]any{"query_string": map[string]any{"fields": []any{"normal"}}}, 0, false},
		{"query_string_default_field_hit", map[string]any{"query_string": map[string]any{"default_field": "rt_field"}}, 0, true},
		{"query_string_default_field_miss", map[string]any{"query_string": map[string]any{"default_field": "normal"}}, 0, false},
		{"simple_query_string_implicit_star", map[string]any{"simple_query_string": map[string]any{"query": "abc"}}, 0, true},
		{"multi_match_implicit_empty", map[string]any{"multi_match": map[string]any{"query": "abc"}}, 0, true},
		{"multi_match_explicit_hit", map[string]any{"multi_match": map[string]any{"fields": []any{"rt*"}}}, 0, true},
		{"combined_fields_miss", map[string]any{"combined_fields": map[string]any{"fields": []any{"other"}}}, 0, false},
		{"script_source_hit", map[string]any{"script": map[string]any{"source": "doc['rt_field'].value > 0"}}, 0, true},
		{"script_inline_hit", map[string]any{"script": map[string]any{"inline": "doc['rt_field'].value"}}, 0, true},
		{"script_stored_id", map[string]any{"script": map[string]any{"id": "my_stored"}}, 0, true},
		{"script_string_hit", map[string]any{"script": "doc['rt_field'].size()"}, 0, true},
		{"script_miss", map[string]any{"script": map[string]any{"source": "doc['other'].value"}}, 0, false},
		{"slice_nested_hit", []any{map[string]any{"field": "other"}, map[string]any{"field": "rt_field"}}, 0, true},
		{"slice_nested_miss", []any{map[string]any{"field": "other"}}, 0, false},
	}

	for _, tc := range cases {
		if got := jsonQueryNodeUsesRuntimeFieldR77(tc.node, rt, tc.depth); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRound77Cov_Pushdown_QueryASTHiddenRuntimeField(t *testing.T) {
	t.Parallel()
	rt := map[string]struct{}{"rt_geo": {}, "rt_f": {}}
	hiddenRT := esast.Query{GeoShape: &esast.GeoShapeQuery{Field: "rt_geo"}}
	hiddenNonRT := esast.Query{GeoShape: &esast.GeoShapeQuery{Field: "plain_geo"}}

	if queryASTHasHiddenRuntimeFieldR77(nil, rt) {
		t.Fatal("nil query must return false")
	}
	if queryASTHasHiddenRuntimeFieldR77(&hiddenRT, nil) {
		t.Fatal("empty rtNames must return false")
	}

	posCases := []struct {
		name string
		q    *esast.Query
	}{
		{"geo_shape", &esast.Query{GeoShape: &esast.GeoShapeQuery{Field: "rt_geo"}}},
		{"geo_distance", &esast.Query{GeoDistance: &esast.GeoDistanceQuery{Field: "rt_geo"}}},
		{"geo_bbox", &esast.Query{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Field: "rt_geo"}}},
		{"geo_polygon", &esast.Query{GeoPolygon: &esast.GeoPolygonQuery{Field: "rt_geo"}}},
		{"geo_grid", &esast.Query{GeoGrid: &esast.GeoGridQuery{Field: "rt_geo"}}},
		{"bool_must", &esast.Query{Bool: &esast.BoolQuery{Must: esast.QuerySlice{hiddenRT}}}},
		{"bool_filter", &esast.Query{Bool: &esast.BoolQuery{Filter: esast.QuerySlice{hiddenRT}}}},
		{"bool_should", &esast.Query{Bool: &esast.BoolQuery{Should: esast.QuerySlice{hiddenRT}}}},
		{"bool_must_not", &esast.Query{Bool: &esast.BoolQuery{MustNot: esast.QuerySlice{hiddenRT}}}},
		{"dis_max", &esast.Query{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{hiddenRT}}}},
		{"boosting_pos", &esast.Query{Boosting: &esast.BoostingQuery{Positive: hiddenRT, Negative: hiddenNonRT}}},
		{"boosting_neg", &esast.Query{Boosting: &esast.BoostingQuery{Positive: hiddenNonRT, Negative: hiddenRT}}},
		{"constant_score", &esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: hiddenRT}}},
		{"func_score_query", &esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &hiddenRT}}},
		{"func_score_fn_filter", &esast.Query{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{Filter: &hiddenRT}}}}},
		{"script_score", &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &hiddenRT}}},
		{"nested", &esast.Query{Nested: &esast.NestedQuery{Path: "p", Query: hiddenRT}}},
		{"has_child", &esast.Query{HasChild: &esast.HasChildQuery{Type: "c", Query: hiddenRT}}},
		{"has_parent", &esast.Query{HasParent: &esast.HasParentQuery{ParentType: "p", Query: hiddenRT}}},
		{"pinned", &esast.Query{Pinned: &esast.PinnedQuery{Organic: &hiddenRT}}},
		{"wrapper", &esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &hiddenRT}}},
	}
	for _, tc := range posCases {
		if !queryASTHasHiddenRuntimeFieldR77(tc.q, rt) {
			t.Errorf("%s: expected true", tc.name)
		}
	}
	if queryASTHasHiddenRuntimeFieldR77(&hiddenNonRT, rt) {
		t.Fatal("expected false for non-runtime geo_shape")
	}
}

func TestRound77Cov_Pushdown_SearchRequestUsesRuntimeFields(t *testing.T) {
	t.Parallel()
	rtProps := map[string]esast.FieldProperty{"rt_f": {Type: "keyword"}}
	rtQuery := &esast.Query{Term: map[string]esast.TermEntry{"rt_f": {Value: "v"}}}

	if searchRequestUsesRuntimeFieldsR77(nil, nil, nil, rtProps) {
		t.Fatal("nil req must be false")
	}
	if searchRequestUsesRuntimeFieldsR77(&esast.SearchRequest{}, nil, nil, map[string]esast.FieldProperty{"": {Type: "keyword"}}) {
		t.Fatal("empty rt name must be false")
	}

	posReqs := []struct {
		name  string
		req   *esast.SearchRequest
		sAF   *esast.Query
		allAF map[string]*esast.Query
	}{
		{"fields", &esast.SearchRequest{Fields: []esast.FieldRequestSpec{{Field: "rt_f"}}}, nil, nil},
		{"docvalue_fields", &esast.SearchRequest{DocvalueFields: []esast.FieldRequestSpec{{Field: "rt_f"}}}, nil, nil},
		{"collapse", &esast.SearchRequest{Collapse: &esast.CollapseSpec{Field: "rt_f"}}, nil, nil},
		{"highlight_field", &esast.SearchRequest{Highlight: &esast.HighlightSpec{Fields: map[string]any{"rt_f": map[string]any{}}}}, nil, nil},
		{"highlight_query", &esast.SearchRequest{Highlight: &esast.HighlightSpec{HighlightQuery: rtQuery}}, nil, nil},
		{"suggest", &esast.SearchRequest{Suggest: map[string]esast.SuggestSpec{"s1": {Text: "hi", Term: &esast.TermSuggestSpec{Field: "rt_f"}}}}, nil, nil},
		{"sort_field", &esast.SearchRequest{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "rt_f"}}}}, nil, nil},
		{"sort_script_map", &esast.SearchRequest{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_script", Script: map[string]any{"source": "doc['rt_f'].value"}}}}}, nil, nil},
		{"sort_script_str", &esast.SearchRequest{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_script", Script: "doc['rt_f'].value"}}}}, nil, nil},
		{"script_fields", &esast.SearchRequest{ScriptFields: map[string]any{"sf": map[string]any{"script": map[string]any{"source": "doc['rt_f'].value"}}}}, nil, nil},
		{"rescore", &esast.SearchRequest{Rescore: esast.RescoreSlice{{Query: &esast.RescoreQuerySpec{RescoreQuery: rtQuery}}}}, nil, nil},
		{"query", &esast.SearchRequest{Query: rtQuery}, nil, nil},
		{"post_filter", &esast.SearchRequest{PostFilter: rtQuery}, nil, nil},
		{"single_alias_filter", &esast.SearchRequest{}, rtQuery, nil},
		{"all_alias_filters", &esast.SearchRequest{}, nil, map[string]*esast.Query{"idx": rtQuery}},
		{"agg_filter", &esast.SearchRequest{Aggs: map[string]esast.AggSpec{"a": {Filter: rtQuery}}}, nil, nil},
		{"agg_filters_named", &esast.SearchRequest{Aggs: map[string]esast.AggSpec{"a": {Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"k": *rtQuery}}}}}, nil, nil},
		{"agg_filters_anon", &esast.SearchRequest{Aggs: map[string]esast.AggSpec{"a": {Filters: &esast.FiltersAggSpec{AnonymousFilters: []esast.Query{*rtQuery}}}}}, nil, nil},
		{"agg_metric_field", &esast.SearchRequest{Aggs: map[string]esast.AggSpec{"a": {ValueCount: &esast.MetricAggSpec{Field: "rt_f"}}}}, nil, nil},
		{"agg_subagg", &esast.SearchRequest{Aggs: map[string]esast.AggSpec{"a": {Global: map[string]any{}, Aggs: map[string]esast.AggSpec{"sub": {ValueCount: &esast.MetricAggSpec{Field: "rt_f"}}}}}}, nil, nil},
	}

	for _, tc := range posReqs {
		if !searchRequestUsesRuntimeFieldsR77(tc.req, tc.sAF, tc.allAF, rtProps) {
			t.Errorf("%s: expected true", tc.name)
		}
	}

	missReq := &esast.SearchRequest{
		Query: &esast.Query{Term: map[string]esast.TermEntry{"normal": {Value: "v"}}},
		Aggs:  map[string]esast.AggSpec{"a": {ValueCount: &esast.MetricAggSpec{Field: "normal"}}},
	}
	if searchRequestUsesRuntimeFieldsR77(missReq, nil, nil, rtProps) {
		t.Fatal("expected false when no runtime field is referenced")
	}
}

func TestRound77Cov_Pushdown_CoalescerFlushTable(t *testing.T) {
	t.Parallel()

	t.Run("empty_and_nil_ctx", func(t *testing.T) {
		t.Parallel()
		c := newStreamLoadCoalescer(func(context.Context, string, []byte, bool) error { return nil })
		if err := c.FlushTable(nil, "missing_table"); err != nil { //nolint:staticcheck // intentionally exercising nil context handling
			t.Fatalf("expected nil on missing table, got %v", err)
		}
	})

	t.Run("pending_shard_batch_with_error_and_multi_table_flush_all", func(t *testing.T) {
		t.Parallel()
		wantErr := errors.New("load boom")
		var flushed atomic.Int32
		c := newStreamLoadCoalescer(func(_ context.Context, table string, _ []byte, _ bool) error {
			flushed.Add(1)
			if table == "tbl_err" {
				return wantErr
			}
			return nil
		})
		shErr := c.getOrCreateShard("tbl_err")
		shErr.mu.Lock()
		shErr.batch = &coalesceBatch{
			submissions: []*coalesceSubmission{{data: []byte(`{"id":"1"}` + "\n")}},
			totalBytes:  11,
			done:        make(chan struct{}),
			timer:       time.AfterFunc(time.Hour, func() {}),
		}
		shErr.mu.Unlock()

		if err := c.FlushTable(context.Background(), "tbl_err"); !errors.Is(err, wantErr) {
			t.Fatalf("expected wantErr, got %v", err)
		}

		// Multi-table FlushAll + Close
		sh1 := c.getOrCreateShard("t1")
		sh1.mu.Lock()
		sh1.batch = &coalesceBatch{submissions: []*coalesceSubmission{{data: []byte("{\"a\":1}\n")}}, totalBytes: 8, done: make(chan struct{})}
		sh1.mu.Unlock()

		sh2 := c.getOrCreateShard("tbl_err")
		sh2.mu.Lock()
		sh2.batch = &coalesceBatch{submissions: []*coalesceSubmission{{data: []byte("{\"b\":2}\n")}}, totalBytes: 8, done: make(chan struct{})}
		sh2.mu.Unlock()

		if err := c.FlushAll(context.Background()); !errors.Is(err, wantErr) {
			t.Fatalf("expected wantErr from FlushAll, got %v", err)
		}
		if err := c.Close(context.Background()); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		if flushed.Load() != 3 {
			t.Fatalf("expected 3 flushes, got %d", flushed.Load())
		}
	})

	t.Run("inflight_wait_ctx_cancel_and_expired_deadline_detached", func(t *testing.T) {
		t.Parallel()
		detachedDone := make(chan struct{})
		c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
			close(detachedDone)
			return nil
		})

		// 1. In-flight batch blocks waitBatches, canceled ctx triggers runDetached for sh.batch
		ibDone := make(chan struct{})
		ib := &coalesceBatch{done: ibDone}
		pendingB := &coalesceBatch{
			submissions: []*coalesceSubmission{{data: []byte("{\"k\":1}\n")}},
			totalBytes:  8,
			done:        make(chan struct{}),
		}
		sh := c.getOrCreateShard("tbl_cancel")
		sh.mu.Lock()
		sh.inflight[ib] = struct{}{}
		sh.batch = pendingB
		sh.mu.Unlock()

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := c.FlushTable(canceledCtx, "tbl_cancel"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		close(ibDone)
		<-detachedDone

		// 2. Expired deadline with sh.batch != nil triggers execShardDetached
		detached2 := make(chan struct{})
		c2 := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
			close(detached2)
			return nil
		})
		sh2 := c2.getOrCreateShard("tbl_dl")
		sh2.mu.Lock()
		sh2.batch = &coalesceBatch{
			submissions: []*coalesceSubmission{{data: []byte("{\"k\":2}\n")}},
			totalBytes:  8,
			done:        make(chan struct{}),
		}
		sh2.mu.Unlock()
		expCtx, expCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer expCancel()
		if err := c2.FlushTable(expCtx, "tbl_dl"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v", err)
		}
		<-detached2

		_ = c.Close(context.Background())
		_ = c2.Close(context.Background())
	})

	t.Run("legacy_batches_and_inflight_error_and_deadline", func(t *testing.T) {
		t.Parallel()
		ibErr := errors.New("inflight err")
		c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
			return nil
		})
		doneCh := make(chan struct{})
		close(doneCh)
		ib := &coalesceBatch{done: doneCh, err: ibErr}
		c.mu.Lock()
		c.inflight[ib] = "tbl_legacy"
		c.batches["tbl_legacy"] = &coalesceBatch{
			submissions: []*coalesceSubmission{{data: []byte("{\"x\":1}\n")}},
			totalBytes:  8,
			done:        make(chan struct{}),
			timer:       time.AfterFunc(time.Hour, func() {}),
		}
		c.mu.Unlock()

		if err := c.FlushTable(context.Background(), "tbl_legacy"); !errors.Is(err, ibErr) {
			t.Fatalf("expected ibErr, got %v", err)
		}

		// Legacy batch with expired deadline
		legacyDetached := make(chan struct{})
		c2 := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
			close(legacyDetached)
			return nil
		})
		c2.mu.Lock()
		c2.batches["tbl_leg_dl"] = &coalesceBatch{
			submissions: []*coalesceSubmission{{data: []byte("{\"y\":1}\n")}},
			totalBytes:  8,
			done:        make(chan struct{}),
		}
		c2.mu.Unlock()
		expCtx, expCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer expCancel()
		if err := c2.FlushTable(expCtx, "tbl_leg_dl"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v", err)
		}
		<-legacyDetached
		_ = c.Close(context.Background())
		_ = c2.Close(context.Background())
	})
}

func TestRound77Cov_Pushdown_StreamLoadAndProbeHealth(t *testing.T) {
	t.Parallel()

	t.Run("probe_fe_health", func(t *testing.T) {
		t.Parallel()
		var nilClient *StreamLoadClient
		if nilClient.ProbeFEHealth(context.Background()) {
			t.Fatal("nil client should return false")
		}
		emptyClient := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: ""})
		if emptyClient.ProbeFEHealth(context.Background()) {
			t.Fatal("empty endpoint should return false")
		}
		blockedClient := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: "http://169.254.169.254:8030"})
		if blockedClient.ProbeFEHealth(context.Background()) {
			t.Fatal("blocked metadata endpoint should return false")
		}

		okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/health" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer okSrv.Close()
		okCli := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: okSrv.URL, User: "root", Password: "pw"})
		if !okCli.ProbeFEHealth(context.Background()) {
			t.Fatal("expected true on 200 /api/health")
		}

		bootSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/health" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer bootSrv.Close()
		bootCli := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: bootSrv.URL})
		if !bootCli.ProbeFEHealth(context.Background()) {
			t.Fatal("expected true on /api/bootstrap fallback")
		}

		badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer badSrv.Close()
		badCli := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: badSrv.URL})
		if badCli.ProbeFEHealth(context.Background()) {
			t.Fatal("expected false on 503")
		}

		deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		deadURL := deadSrv.URL
		deadSrv.Close()
		deadCli := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: deadURL})
		if deadCli.ProbeFEHealth(context.Background()) {
			t.Fatal("expected false on unreachable server")
		}
	})

	t.Run("batch_redirect_publish_timeout_label_exists_and_error_url", func(t *testing.T) {
		t.Parallel()

		// BE server handles actual stream load + _load_error fetch
		var mode atomic.Value
		mode.Store("success")
		var pollCount atomic.Int32

		var feSrvURL string
		beSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "_load_error") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<b>line 1 bad json</b>"))
				return
			}
			m := mode.Load().(string)
			switch m {
			case "success":
				_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Success", NumberTotalRows: 1, NumberLoadedRows: 1})
			case "txn_not_exists_then_visible":
				if pollCount.Add(1) == 1 {
					_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Fail", Message: "TXN_NOT_EXISTS and TOO_MANY_VERSIONS"})
					return
				}
				_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Label Already Exists", ExistingJobStatus: "VISIBLE"})
			case "label_committed_sync":
				if pollCount.Add(1) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Label Already Exists", ExistingJobStatus: "COMMITTED"})
			case "label_prepare_aborted":
				_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Label Already Exists", ExistingJobStatus: "PREPARE", Message: "in prepare", ErrorURL: feSrvURL + "/api/_load_error?id=1"})
			case "label_cancelled":
				_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Label Already Exists", ExistingJobStatus: "CANCELLED", Message: "cancelled", ErrorURL: feSrvURL + "/api/_load_error?id=2"})
			case "publish_timeout_visible_filtered":
				_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Publish Timeout", NumberTotalRows: 2, NumberFilteredRows: 1, Message: "filtered", ErrorURL: feSrvURL + "/api/_load_error?id=3"})
			case "publish_timeout_visible_clean":
				_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Publish Timeout"})
			case "publish_timeout_aborted":
				_ = json.NewEncoder(w).Encode(streamLoadResponse{Status: "Publish Timeout", Message: "pub timeout", ErrorURL: feSrvURL + "/api/_load_error?id=4"})
			}
		}))
		defer beSrv.Close()

		var pollState atomic.Value
		pollState.Store("VISIBLE")
		var redirectTarget atomic.Value
		redirectTarget.Store(beSrv.URL)

		feSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/get_load_state") {
				st := pollState.Load().(string)
				_ = json.NewEncoder(w).Encode(map[string]any{"data": st})
				return
			}
			if strings.Contains(r.URL.Path, "_load_error") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<b>bad col value</b>"))
				return
			}
			tgt := redirectTarget.Load().(string)
			http.Redirect(w, r, tgt+r.URL.Path, http.StatusTemporaryRedirect)
		}))
		defer feSrv.Close()
		feSrvURL = feSrv.URL

		cli := NewStreamLoadClient(StreamLoadConfig{
			FEHTTPEndpoint: feSrv.URL,
			User:           "root",
			Database:       "es_db",
			MaxRetries:     2,
			BaseBackoff:    time.Millisecond,
			MaxBackoff:     2 * time.Millisecond,
		})
		var cbCalled atomic.Int32
		cli.SetOnLoadComplete(func(_ time.Duration, _ int64, _ int, _ error) {
			cbCalled.Add(1)
		})

		ctx := WithTraceMeta(context.Background(), TraceMeta{Traceparent: "00-abc\r\n", RequestID: "req-1", OpaqueID: "op-1"})
		payload := []byte(`{"id":"1"}` + "\n")

		// Empty payload -> nil
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", nil, false, StreamLoadOptions{}); err != nil {
			t.Fatalf("empty payload failed: %v", err)
		}

		// Valid redirect FE -> BE
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, false, StreamLoadOptions{TableKeyModel: "duplicate"}); err != nil {
			t.Fatalf("redirect stream load failed: %v", err)
		}

		// TXN_NOT_EXISTS retry -> Label Already Exists VISIBLE on attempt 2
		pollCount.Store(0)
		mode.Store("txn_not_exists_then_visible")
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, false, StreamLoadOptions{}); err != nil {
			t.Fatalf("expected VISIBLE on retry, got %v", err)
		}

		// Label Already Exists COMMITTED with syncRefresh=false on attempt 2 -> returns nil without polling
		pollCount.Store(0)
		mode.Store("label_committed_sync")
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, false, StreamLoadOptions{}); err != nil {
			t.Fatalf("expected COMMITTED with syncRefresh=false on retry to return nil, got %v", err)
		}

		// Label Already Exists COMMITTED with syncRefresh=true -> polls get_load_state -> VISIBLE
		pollCount.Store(0)
		mode.Store("label_committed_sync")
		pollState.Store("VISIBLE")
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, true, StreamLoadOptions{}); err != nil {
			t.Fatalf("expected COMMITTED->VISIBLE, got %v", err)
		}

		// Label Already Exists PREPARE -> polls ABORTED -> exhausts retries & fetches ErrorURL
		mode.Store("label_prepare_aborted")
		pollState.Store("ABORTED")
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, true, StreamLoadOptions{}); err == nil || !strings.Contains(err.Error(), "bad col value") {
			t.Fatalf("expected ErrorURL detail on PREPARE->ABORTED, got %v", err)
		}

		// Label Already Exists CANCELLED -> retries with new label & fails
		mode.Store("label_cancelled")
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, false, StreamLoadOptions{}); err == nil || !strings.Contains(err.Error(), "CANCELLED") {
			t.Fatalf("expected CANCELLED error, got %v", err)
		}

		// Publish Timeout + syncRefresh=true -> VISIBLE clean
		mode.Store("publish_timeout_visible_clean")
		pollState.Store("VISIBLE")
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, true, StreamLoadOptions{}); err != nil {
			t.Fatalf("expected nil on Publish Timeout -> VISIBLE, got %v", err)
		}

		// Publish Timeout + syncRefresh=true -> VISIBLE with filtered rows
		mode.Store("publish_timeout_visible_filtered")
		pollState.Store("VISIBLE")
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, true, StreamLoadOptions{}); err == nil || !strings.Contains(err.Error(), "filtered 1/2 rows") {
			t.Fatalf("expected filtered rows error, got %v", err)
		}

		// Publish Timeout + syncRefresh=true -> ABORTED
		mode.Store("publish_timeout_aborted")
		pollState.Store("ABORTED")
		if err := cli.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, true, StreamLoadOptions{}); err == nil {
			t.Fatal("expected error on Publish Timeout -> ABORTED")
		}

		// Redirect validation failure (untrusted host & invalid path)
		cliRedir := NewStreamLoadClient(StreamLoadConfig{
			FEHTTPEndpoint: feSrv.URL,
			Database:       "es_db",
			MaxRetries:     -1,
		})
		redirectTarget.Store("http://evil.example.com")
		if err := cliRedir.loadSingleNDJSONBatchWithOptions(ctx, "tbl", payload, false, StreamLoadOptions{}); err == nil || !strings.Contains(err.Error(), "untrusted redirect host") {
			t.Fatalf("expected untrusted redirect error, got %v", err)
		}
		if err := cliRedir.validateStreamLoadTargetURL(mustParseURL(t, feSrv.URL+"/bad/path")); err == nil {
			t.Fatal("expected non-stream-load path rejection")
		}
		if cbCalled.Load() == 0 {
			t.Fatal("expected OnLoadComplete callback to be invoked")
		}
	})
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}
	return u
}

func TestRound77Cov_Pushdown_ESQLAndSQLPushdown(t *testing.T) {
	t.Parallel()

	summary := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{
			"title":      "text",
			"tag":        "keyword",
			"price":      "double",
			"cnt":        "long",
			"active":     "boolean",
			"@timestamp": "date",
		},
		hasMappings: true,
	}

	t.Run("parsePredicate_and_parseFullTextCall", func(t *testing.T) {
		t.Parallel()
		parse := func(expr string, fls bool) (any, bool) {
			s := summary
			s.hasFLS = fls
			if fls {
				s.flsRules = map[string]flsRuleR68{"idx": {grants: []string{"title", "tag", "price", "active"}}}
			}
			p := &esqlPushdownParserR72{toks: tokenizeESQLExpr(expr), summary: s}
			return p.parsePredicate()
		}

		goodExprs := []string{
			`(tag == "a" OR price > 10)`,
			`MATCH(title, "hello world")`,
			`MATCH("hello")`,
			`KQL("price >= 10 and tag:ok")`,
			`QSTR("title:foo")`,
			`tag IS NULL`,
			`tag IS NOT NULL`,
			`tag IN ("a", "b")`,
			`tag NOT IN ("c", "d")`,
			`tag LIKE "ab%"`,
			`tag NOT LIKE "cd%"`,
			`tag RLIKE "a.*"`,
			`tag NOT RLIKE "b.*"`,
			`price <= 50`,
			`active`,
			`10 < price`,
		}
		for _, expr := range goodExprs {
			if _, ok := parse(expr, false); !ok {
				t.Errorf("expected parsePredicate(%q) to succeed", expr)
			}
		}

		badExprs := []struct {
			expr string
			fls  bool
		}{
			{`(tag == "a"`, false},
			{`UNKNOWN_FN(1)`, false},
			{`KQL("a:b")`, true},
			{`QSTR("a:b")`, true},
			{`MATCH("hello")`, true},
			{`MATCH(title, "hi", "extra")`, false},
			{`tag IS FOO`, false},
			{`tag NOT FOO`, false},
			{`tag LIKE 123`, false},
			{`tag NOT LIKE 123`, false},
			{`tag RLIKE 123`, false},
			{`tag NOT RLIKE 123`, false},
			{`tag ==`, false},
			{`10 < 20`, false},
			{`_score == 1`, false},
		}
		for _, tc := range badExprs {
			if _, ok := parse(tc.expr, tc.fls); ok {
				t.Errorf("expected parsePredicate(%q, fls=%v) to fail", tc.expr, tc.fls)
			}
		}
	})

	t.Run("translateSQLExprToESDSLDepthR74", func(t *testing.T) {
		t.Parallel()
		mapped := map[string]string{"tag": "keyword", "price": "double", "title": "text", "ts": "date"}
		if cl, ok := translateSQLExprToESDSLDepthR74(nil, mapped, 0); !ok || cl != nil {
			t.Fatalf("nil expr: got (%v, %v)", cl, ok)
		}
		if _, ok := translateSQLExprToESDSLDepthR74(&sqlColExpr{name: "tag"}, mapped, maxExprDepthR74+1); ok {
			t.Fatal("over max depth should return false")
		}

		goodASTs := []sqlExpr{
			&sqlBinaryExpr{op: "AND", left: &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "tag"}, right: &sqlLitExpr{val: "a"}}, right: &sqlBinaryExpr{op: "<", left: &sqlLitExpr{val: 5.0}, right: &sqlColExpr{name: "price"}}},
			&sqlBinaryExpr{op: "OR", left: &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "tag"}, right: &sqlLitExpr{val: "a"}}, right: &sqlBinaryExpr{op: ">=", left: &sqlColExpr{name: "price"}, right: &sqlLitExpr{val: 10.0}}},
			&sqlUnaryExpr{op: "NOT", sub: &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "tag"}, right: &sqlLitExpr{val: "x"}}},
			&sqlIsNullExpr{sub: &sqlColExpr{name: "tag"}, negate: false},
			&sqlIsNullExpr{sub: &sqlColExpr{name: "tag"}, negate: true},
			&sqlInExpr{left: &sqlColExpr{name: "tag"}, list: []sqlExpr{&sqlLitExpr{val: "a"}, &sqlLitExpr{val: "b"}}},
			&sqlBetweenExpr{val: &sqlColExpr{name: "price"}, low: &sqlLitExpr{val: 1.0}, high: &sqlLitExpr{val: 9.0}, negate: false},
			&sqlBetweenExpr{val: &sqlColExpr{name: "price"}, low: &sqlLitExpr{val: 1.0}, high: &sqlLitExpr{val: 9.0}, negate: true},
			&sqlLikeExpr{left: &sqlColExpr{name: "tag"}, pattern: &sqlLitExpr{val: "a%"}, caseInsensitive: true},
			&sqlLikeExpr{left: &sqlColExpr{name: "tag"}, pattern: &sqlLitExpr{val: "a.*"}, isRegex: true, negate: true},
			&sqlFuncExpr{name: "MATCH", args: []sqlExpr{&sqlLitExpr{val: "hello"}}},
			&sqlFuncExpr{name: "MATCH", args: []sqlExpr{&sqlColExpr{name: "title"}, &sqlLitExpr{val: "hello"}}},
			&sqlFuncExpr{name: "MATCH", args: []sqlExpr{&sqlLitExpr{val: "title"}, &sqlLitExpr{val: "hello"}}},
			&sqlFuncExpr{name: "QUERY", args: []sqlExpr{&sqlLitExpr{val: "tag:a"}}},
		}
		for i, ast := range goodASTs {
			if cl, ok := translateSQLExprToESDSLDepthR74(ast, mapped, 0); !ok || len(cl) == 0 {
				t.Errorf("ast[%d] failed: cl=%v ok=%v", i, cl, ok)
			}
		}

		// OR with unpushable branch -> false
		badOR := &sqlBinaryExpr{op: "OR", left: &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "tag"}, right: &sqlLitExpr{val: "a"}}, right: &sqlColExpr{name: "unpushable"}}
		if _, ok := translateSQLExprToESDSLDepthR74(badOR, mapped, 0); ok {
			t.Fatal("expected bad OR to return false")
		}
	})

	t.Run("buildESQLSearchPushdownR72", func(t *testing.T) {
		t.Parallel()
		plan := buildESQLSearchPushdownR72(
			[]string{"FROM idx", "WHERE price > ?", "KEEP tag, price", "DROP secret", "SORT price ASC, _score DESC", "LIMIT 25"},
			map[string]any{"filter": map[string]any{"term": map[string]any{"active": true}}, "params": []any{5}},
			0,
			summary,
			[]string{"_score"},
		)
		if !plan.hasSize || plan.size != 25 || len(plan.sort) != 2 || !plan.pushedWhereStages[1] {
			t.Fatalf("unexpected plan: %+v", plan)
		}

		// SORT blocked by DROP/KEEP and LIMIT > 10000 clamped
		planDropped := buildESQLSearchPushdownR72(
			[]string{"FROM idx", "KEEP tag", "DROP tag", "SORT tag ASC"},
			map[string]any{},
			0,
			summary,
			nil,
		)
		if planDropped.size != 10000 || len(planDropped.sort) != 0 {
			t.Fatalf("expected fallback size 10000 and no pushed sort, got %+v", planDropped)
		}
		planBigLimit := buildESQLSearchPushdownR72(
			[]string{"FROM idx", "LIMIT 50000", "WHERE price > 1"},
			map[string]any{},
			0,
			summary,
			nil,
		)
		if planBigLimit.size != 10000 || planBigLimit.pushedWhereStages[2] {
			t.Fatalf("expected clamped size and unpushed WHERE after LIMIT, got %+v", planBigLimit)
		}
	})

	t.Run("extractSQLAggFuncCallR73_and_extractMetricValueFromESAggsR73", func(t *testing.T) {
		t.Parallel()
		colTypes := map[string]string{"price": "double", "tag": "keyword", "ts": "date"}
		mapped := map[string]string{"price": "double", "tag": "keyword", "ts": "date"}

		validCalls := []sqlExpr{
			&sqlFuncExpr{name: "COUNT", starArg: true},
			&sqlFuncExpr{name: "COUNT", args: []sqlExpr{&sqlColExpr{name: "tag"}}},
			&sqlFuncExpr{name: "COUNT", args: []sqlExpr{&sqlColExpr{name: "tag"}}, distinct: true},
			&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "price"}}},
			&sqlFuncExpr{name: "AVG", args: []sqlExpr{&sqlColExpr{name: "price"}}},
			&sqlFuncExpr{name: "MIN", args: []sqlExpr{&sqlColExpr{name: "ts"}}},
			&sqlFuncExpr{name: "MAX", args: []sqlExpr{&sqlColExpr{name: "price"}}},
			&sqlFuncExpr{name: "STDDEV_POP", args: []sqlExpr{&sqlColExpr{name: "price"}}},
			&sqlFuncExpr{name: "VAR_POP", args: []sqlExpr{&sqlColExpr{name: "price"}}},
			&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlColExpr{name: "price"}, &sqlLitExpr{val: 95}}},
		}
		for i, c := range validCalls {
			if _, ok := extractSQLAggFuncCallR73(c, mapped, colTypes); !ok {
				t.Errorf("validCalls[%d] failed", i)
			}
		}
		invalidCalls := []sqlExpr{
			nil,
			&sqlColExpr{name: "price"},
			&sqlFuncExpr{name: "SUM", starArg: true},
			&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlColExpr{name: "price"}}},
			&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlColExpr{name: "price"}, &sqlLitExpr{val: 101}}},
			&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlColExpr{name: "price"}, &sqlLitExpr{val: math.NaN()}}},
			&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "tag"}}},
			&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "price"}}, distinct: true},
			&sqlFuncExpr{name: "FOOBAR", args: []sqlExpr{&sqlColExpr{name: "price"}}},
		}
		for i, c := range invalidCalls {
			if _, ok := extractSQLAggFuncCallR73(c, mapped, colTypes); ok {
				t.Errorf("invalidCalls[%d] unexpectedly succeeded", i)
			}
		}

		// extractMetricValueFromESAggsR73 branches
		aggs := map[string]any{
			"a0_filt": map[string]any{"doc_count": int64(3)},
			"a1":      map[string]any{"count": int64(0), "std_deviation": 1.2},
			"a2":      map[string]any{"count": int64(2), "variance": 2.5},
			"a3":      map[string]any{"values": map[string]any{"50.0": 12.5}},
			"a4":      map[string]any{"values": map[string]any{"95.0": 42.0}},
			"a5":      map[string]any{"value": 0.0},
			"a5_vc":   map[string]any{"value": int64(0)},
			"a6":      map[string]any{"value": float64(1700000000000), "value_as_string": "2023-11-14T22:13:20.000Z"},
			"a7":      map[string]any{"value": float64(7.0)},
			"a8":      map[string]any{"value": int64(4)},
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 0, pushdownAggMetricSpecR73{fn: "COUNT_STAR", filterDSL: map[string]any{}}); v != int64(3) {
			t.Fatalf("filtered COUNT_STAR: got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 9, pushdownAggMetricSpecR73{fn: "COUNT_STAR", filterDSL: map[string]any{}}); v != int64(0) {
			t.Fatalf("missing _filt COUNT_STAR: got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 1, pushdownAggMetricSpecR73{fn: "STD_DEV"}); v != nil {
			t.Fatalf("count=0 STD_DEV should be nil, got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 2, pushdownAggMetricSpecR73{fn: "VARIANCE"}); v != 2.5 {
			t.Fatalf("VARIANCE got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 3, pushdownAggMetricSpecR73{fn: "MEDIAN"}); v != 12.5 {
			t.Fatalf("MEDIAN got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 4, pushdownAggMetricSpecR73{fn: "PERCENTILE", percentilePct: 95}); v != 42.0 {
			t.Fatalf("PERCENTILE got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 5, pushdownAggMetricSpecR73{fn: "SUM"}); v != nil {
			t.Fatalf("SUM with vc=0 should be nil, got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 6, pushdownAggMetricSpecR73{fn: "MIN", wantType: "date"}); v == nil {
			t.Fatal("MIN date should be non-nil")
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 7, pushdownAggMetricSpecR73{fn: "MAX", wantType: "integer"}); v != int64(7) {
			t.Fatalf("MAX integer got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 8, pushdownAggMetricSpecR73{fn: "COUNT", wantType: "double"}); v != float64(4) {
			t.Fatalf("COUNT double got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 99, pushdownAggMetricSpecR73{fn: "COUNT"}); v != int64(0) {
			t.Fatalf("missing agg COUNT got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(aggs, 10, 99, pushdownAggMetricSpecR73{fn: "SUM"}); v != nil {
			t.Fatalf("missing agg SUM got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"values": map[string]any{}}}, 10, 0, pushdownAggMetricSpecR73{fn: "PERCENTILE", percentilePct: 95}); v != nil {
			t.Fatalf("empty percentile values should be nil, got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"values": map[string]any{"50.0": 9.5}}}, 10, 0, pushdownAggMetricSpecR73{fn: "PERCENTILE", percentilePct: 95}); v != 9.5 {
			t.Fatalf("fallback percentile value got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"value": nil}}, 10, 0, pushdownAggMetricSpecR73{fn: "COUNT"}); v != int64(0) {
			t.Fatalf("nil COUNT value got %v", v)
		}
		if v := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"value": float64(1700000000000)}}, 10, 0, pushdownAggMetricSpecR73{fn: "MAX", wantType: "date"}); v == nil {
			t.Fatal("MAX date numeric fallback should be non-nil")
		}
		if v := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"value": int64(7)}}, 10, 0, pushdownAggMetricSpecR73{fn: "MAX", wantType: "long"}); v != int64(7) {
			t.Fatalf("MAX long got %v", v)
		}
	})

	t.Run("buildSQLGroupedPushdownR73_and_executeCompositeSearchPagesR73", func(t *testing.T) {
		t.Parallel()
		colTypes := map[string]string{"tag": "keyword", "price": "double", "ts": "date"}
		mapped := map[string]string{"tag": "keyword", "price": "double", "ts": "date"}

		if buildSQLGroupedPushdownR73(nil, nil, mapped, colTypes) != nil {
			t.Fatal("nil stmt should return nil")
		}
		// DISTINCT with HAVING -> nil
		if buildSQLGroupedPushdownR73(&sqlSelectStmt{distinct: true, having: &sqlLitExpr{val: true}}, nil, mapped, colTypes) != nil {
			t.Fatal("distinct with having should return nil")
		}
		// Valid DISTINCT select (including duplicate column)
		distPlan := buildSQLGroupedPushdownR73(&sqlSelectStmt{
			distinct: true,
			items: []sqlSelectItem{
				{expr: &sqlColExpr{name: "tag"}, alias: "t1"},
				{expr: &sqlColExpr{name: "tag"}, alias: "t2"},
			},
		}, map[string]any{"filter": map[string]any{"match_all": map[string]any{}}}, mapped, colTypes)
		if distPlan == nil || len(distPlan.groupCols) != 1 {
			t.Fatalf("expected 1 groupCol for distinct, got %+v", distPlan)
		}

		// GROUP BY with DATE_TRUNC + SUM + HAVING + ORDER BY alias & metric
		grpPlan := buildSQLGroupedPushdownR73(&sqlSelectStmt{
			items: []sqlSelectItem{
				{expr: &sqlColExpr{name: "tag"}},
				{expr: &sqlFuncExpr{name: "DATE_TRUNC", args: []sqlExpr{&sqlLitExpr{val: "1h"}, &sqlColExpr{name: "ts"}}}, alias: "hr"},
				{expr: &sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "price"}}}, alias: "total_price"},
			},
			groupBy: []sqlExpr{
				&sqlColExpr{name: "tag"},
				&sqlColExpr{name: "hr"},
			},
			having:  &sqlBinaryExpr{op: ">", left: &sqlFuncExpr{name: "COUNT", starArg: true}, right: &sqlLitExpr{val: 1}},
			orderBy: []sqlOrderItem{{expr: &sqlColExpr{name: "total_price"}, desc: true}, {expr: &sqlFuncExpr{name: "MAX", args: []sqlExpr{&sqlColExpr{name: "price"}}}}},
		}, nil, mapped, colTypes)
		if grpPlan == nil || len(grpPlan.groupCols) != 2 || len(grpPlan.aggMetrics) != 3 {
			t.Fatalf("unexpected grouped plan: %+v", grpPlan)
		}

		// executeCompositeSearchPagesR73: error path + multi-page + canceled ctx
		srv, _ := newTestServer()
		doJSON(t, srv, http.MethodPut, "/r77_comp_idx", `{"mappings":{"properties":{"grp":{"type":"keyword"}}}}`)
		var bulk strings.Builder
		for i := 0; i < 6; i++ {
			fmt.Fprintf(&bulk, "{\"index\":{\"_index\":\"r77_comp_idx\",\"_id\":\"%d\"}}\n{\"grp\":\"g%02d\"}\n", i, i)
		}
		doJSON(t, srv, http.MethodPost, "/_bulk?refresh=true", bulk.String())

		errReq := httptest.NewRequest(http.MethodPost, "/_query", nil)
		_, errCode, _, _ := executeCompositeSearchPagesR73(srv, errReq, "missing_comp_idx", map[string]any{"size": 0})
		if errCode < 400 {
			t.Fatalf("expected error code for missing index, got %d", errCode)
		}

		okReq := httptest.NewRequest(http.MethodPost, "/_query", nil)
		compDSL := map[string]any{
			"size": 0,
			"aggs": map[string]any{
				"_grp": map[string]any{
					"composite": map[string]any{
						"size":    2,
						"sources": []any{map[string]any{"g0": map[string]any{"terms": map[string]any{"field": "grp"}}}},
					},
				},
			},
		}
		resp, code, _, _ := executeCompositeSearchPagesR73(srv, okReq, "r77_comp_idx", compDSL)
		if code != http.StatusOK || resp == nil {
			t.Fatalf("expected 200 composite response, got %d", code)
		}
		buckets := resp["aggregations"].(map[string]any)["_grp"].(map[string]any)["buckets"].([]any)
		if len(buckets) != 6 {
			t.Fatalf("expected 6 paginated buckets, got %d", len(buckets))
		}
	})
}

func TestRound77Cov_Pushdown_EcosystemParity(t *testing.T) {
	t.Parallel()

	t.Run("hybrid_and_linear_retriever_search", func(t *testing.T) {
		t.Parallel()
		srv, _ := newTestServer()
		doJSON(t, srv, http.MethodPut, "/r77_eco_idx", `{
			"mappings": {
				"properties": {
					"title": {"type": "text"},
					"cat": {"type": "keyword"},
					"score_val": {"type": "double"}
				}
			}
		}`)
		doJSON(t, srv, http.MethodPost, "/_bulk?refresh=true",
			`{"index":{"_index":"r77_eco_idx","_id":"1"}}`+"\n"+`{"title":"alpha search","cat":"a","score_val":10}`+"\n"+
				`{"index":{"_index":"r77_eco_idx","_id":"2"}}`+"\n"+`{"title":"beta search","cat":"b","score_val":20}`+"\n"+
				`{"index":{"_index":"r77_eco_idx","_id":"3"}}`+"\n"+`{"title":"alpha beta","cat":"a","score_val":30}`+"\n")

		// Seed a normalization search pipeline
		doJSON(t, srv, http.MethodPut, "/_search/pipeline/r77_norm_pl", `{
			"phase_results_processors": [{
				"normalization-processor": {
					"normalization": {"technique": "min_max"},
					"combination": {
						"technique": "arithmetic_mean",
						"parameters": {"weights": [0.7, 0.3]}
					}
				}
			}]
		}`)

		ctx := context.Background()
		start := time.Now()
		httpReq := httptest.NewRequest(http.MethodPost, "/r77_eco_idx/_search?search_pipeline=r77_norm_pl", nil)

		// Hybrid error paths
		_, st, _, _ := srv.executeHybridQuerySearchR72(ctx, httpReq, "r77_eco_idx", []string{"r77_eco_idx"}, &esast.SearchRequest{
			Query: &esast.Query{Hybrid: &esast.HybridQuerySpec{}},
		}, start)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for empty hybrid queries, got %d", st)
		}
		badDepth := 0
		_, st, _, _ = srv.executeHybridQuerySearchR72(ctx, httpReq, "r77_eco_idx", []string{"r77_eco_idx"}, &esast.SearchRequest{
			Query: &esast.Query{Hybrid: &esast.HybridQuerySpec{
				Queries:         esast.QuerySlice{{MatchAll: map[string]any{}}},
				PaginationDepth: &badDepth,
			}},
		}, start)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for pagination_depth<=0, got %d", st)
		}
		_, st, _, _ = srv.executeHybridQuerySearchR72(ctx, httptest.NewRequest(http.MethodPost, "/r77_eco_idx/_search?search_pipeline=no_such_pl", nil), "r77_eco_idx", []string{"r77_eco_idx"}, &esast.SearchRequest{
			Query: &esast.Query{Hybrid: &esast.HybridQuerySpec{Queries: esast.QuerySlice{{MatchAll: map[string]any{}}}}},
		}, start)
		if st != http.StatusNotFound {
			t.Fatalf("expected 404 for missing pipeline, got %d", st)
		}

		// Hybrid success with Filter, Boost, MinScore, PaginationDepth, Aggs
		pd := 10
		boost := 2.0
		minSc := 0.1
		sz := 2
		fr := 0
		hybResp, st, eT, eR := srv.executeHybridQuerySearchR72(ctx, httpReq, "r77_eco_idx", []string{"r77_eco_idx"}, &esast.SearchRequest{
			From:     &fr,
			Size:     &sz,
			MinScore: &minSc,
			Query: &esast.Query{
				Hybrid: &esast.HybridQuerySpec{
					PaginationDepth: &pd,
					Boost:           &boost,
					Filter:          &esast.Query{Term: map[string]esast.TermEntry{"cat": {Value: "a"}}},
					Queries: esast.QuerySlice{
						{Match: map[string]esast.MatchEntry{"title": {Query: "alpha"}}},
						{MatchAll: map[string]any{}},
					},
				},
			},
			Aggs: map[string]esast.AggSpec{
				"cats": {Terms: &esast.TermsAggSpec{Field: "cat"}},
			},
		}, start)
		if st != http.StatusOK || hybResp == nil {
			t.Fatalf("hybrid search failed: %d %s %s", st, eT, eR)
		}

		// Linear retriever error paths & success
		badWin := 0
		_, st, _, _ = srv.executeLinearRetrieverSearchR72(ctx, httpReq, "r77_eco_idx", []string{"r77_eco_idx"}, &esast.SearchRequest{
			Retriever: &esast.RetrieverSpec{
				Linear: &esast.LinearRetrieverSpec{
					RankWindowSize: &badWin,
					Retrievers: []esast.LinearSubRetrieverSpec{
						{Retriever: &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}},
					},
				},
			},
		}, start)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for rank_window_size<=0, got %d", st)
		}
		tooBigWin := 20000
		_, st, _, _ = srv.executeLinearRetrieverSearchR72(ctx, httpReq, "r77_eco_idx", []string{"r77_eco_idx"}, &esast.SearchRequest{
			Retriever: &esast.RetrieverSpec{
				Linear: &esast.LinearRetrieverSpec{
					RankWindowSize: &tooBigWin,
					Retrievers: []esast.LinearSubRetrieverSpec{
						{Retriever: &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}},
					},
				},
			},
		}, start)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for rank_window_size>10000, got %d", st)
		}

		win := 10
		w1 := 0.8
		w2 := 0.2
		linMin := 0.05
		linResp, st, eT, eR := srv.executeLinearRetrieverSearchR72(ctx, httpReq, "r77_eco_idx", []string{"r77_eco_idx"}, &esast.SearchRequest{
			Size:    &sz,
			Explain: true,
			Retriever: &esast.RetrieverSpec{
				Linear: &esast.LinearRetrieverSpec{
					RankWindowSize: &win,
					MinScore:       &linMin,
					Filter:         esast.QuerySlice{{Term: map[string]esast.TermEntry{"cat": {Value: "a"}}}},
					Retrievers: []esast.LinearSubRetrieverSpec{
						{
							Weight:     &w1,
							Normalizer: "min_max",
							Retriever:  &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "alpha"}}}}},
						},
						{
							Weight:     &w2,
							Normalizer: "",
							Retriever:  &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
						},
					},
				},
			},
			Aggs: map[string]esast.AggSpec{
				"cats": {Terms: &esast.TermsAggSpec{Field: "cat"}},
			},
		}, start)
		if st != http.StatusOK || linResp == nil {
			t.Fatalf("linear retriever search failed: %d %s %s", st, eT, eR)
		}
	})

	t.Run("translateOpenSearchPPLToESQLR72", func(t *testing.T) {
		t.Parallel()
		ppl := `SEARCH source=logs status=200 | WHERE age > 10 | FIELDS +a, b | FIELDS -secret | SORT -ts, +id, name | HEAD 5 | STATS count() by tag | TOP 3 tag | RARE 2 tag | EVAL x = a + 1 | RENAME a AS a1 | DEDUP tag | PARSE msg ".*" | FILLNULL value=0 count`
		esql, err := translateOpenSearchPPLToESQLR72(ppl)
		if err != nil {
			t.Fatalf("unexpected PPL translation error: %v", err)
		}
		for _, want := range []string{"FROM logs", "KEEP a, b", "DROP secret", "SORT ts DESC, id ASC, name", "LIMIT 5", "STATS", "EVAL", "RENAME", "DEDUP", "GROK"} {
			if !strings.Contains(esql, want) {
				t.Errorf("expected %q in %q", want, esql)
			}
		}

		if d, err := translateOpenSearchPPLToESQLR72("DESCRIBE source=logs"); err != nil || d != "DESCRIBE logs" {
			t.Fatalf("describe failed: %q %v", d, err)
		}
		badPPLs := []string{
			"",
			"SEARCH foo",
			"SEARCH source=logs | HEAD -1",
			"DESCRIBE ",
			"SEARCH source=logs | UNKNOWNCMD x",
		}
		for _, bad := range badPPLs {
			if _, err := translateOpenSearchPPLToESQLR72(bad); err == nil {
				t.Errorf("expected error for PPL %q", bad)
			}
		}
	})

	t.Run("handleOpenSearchISMActionR72", func(t *testing.T) {
		t.Parallel()
		srv, _ := newTestServer()
		doJSON(t, srv, http.MethodPut, "/r77_ism_idx", `{}`)
		srv.mu.Lock()
		srv.ismPolicies["pol1"] = map[string]any{"policy_id": "pol1"}
		srv.mu.Unlock()

		callISM := func(method, action string, segs []string, body string) int {
			req := httptest.NewRequest(method, "/_plugins/_ism/"+action, strings.NewReader(body))
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			srv.handleOpenSearchISMActionR72(rec, req, segs, action)
			return rec.Code
		}

		if code := callISM(http.MethodGet, "change_policy", []string{"_plugins", "_ism", "change_policy", "r77_ism_idx"}, ""); code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", code)
		}
		if code := callISM(http.MethodPost, "change_policy", []string{"_plugins", "_ism", "change_policy"}, ""); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for missing target, got %d", code)
		}
		if code := callISM(http.MethodPost, "change_policy", []string{"_plugins", "_ism", "change_policy", "bad/idx"}, ""); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid target, got %d", code)
		}
		if code := callISM(http.MethodPost, "change_policy", []string{"_plugins", "_ism", "change_policy", "r77_ism_idx"}, `{}`); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for missing policy_id, got %d", code)
		}
		if code := callISM(http.MethodPost, "change_policy", []string{"_plugins", "_ism", "change_policy", "r77_ism_idx"}, `{"policy_id":"missing"}`); code != http.StatusNotFound {
			t.Fatalf("expected 404 for unknown policy_id, got %d", code)
		}
		if code := callISM(http.MethodPost, "change_policy", []string{"_plugins", "_ism", "change_policy", "r77_ism_*"}, `{"policy_id":"pol1","state":"hot"}`); code != http.StatusOK {
			t.Fatalf("expected 200 on change_policy, got %d", code)
		}
		if code := callISM(http.MethodPost, "retry", []string{"_plugins", "_ism", "retry", "*"}, `{"state":"warm"}`); code != http.StatusOK {
			t.Fatalf("expected 200 on retry, got %d", code)
		}
	})
}

func TestRound77Cov_Pushdown_PainlessProxyHelpers(t *testing.T) {
	t.Parallel()

	t.Run("PrepareDocForRuntimeScriptRound61", func(t *testing.T) {
		t.Parallel()
		// nil schema preserves __meta_seq_no & __meta_primary_term
		cpNil := PrepareDocForRuntimeScriptRound61(nil, map[string]any{
			"a":                   1,
			"__meta_seq_no":       int64(7),
			"__meta_primary_term": int64(2),
		}, true)
		if cpNil["__meta_seq_no"] != int64(7) || cpNil["__meta_primary_term"] != int64(2) {
			t.Fatalf("expected seq/term preserved, got %v", cpNil)
		}

		fBool := false
		tBool := true
		idxSchema := &schema.IndexSchema{
			IndexName:  "eval_idx",
			SourceMode: "disabled",
			Fields: map[string]schema.FieldBinding{
				"vec": {ESType: "dense_vector", VectorDims: 3},
				"dvf": {ESType: "keyword", DocValuesFalse: true},
				"amd": {ESType: "aggregate_metric_double", DefaultMetric: "avg"},
			},
			RawMapping: &esast.MappingSpec{
				Dynamic: "strict",
				Source:  map[string]any{"enabled": false},
				Properties: map[string]esast.FieldProperty{
					"txt":   {Type: "text"},
					"mot":   {Type: "match_only_text"},
					"kw_dv": {Type: "keyword", DocValues: &fBool, Store: &tBool},
					"flat":  {Type: "flattened"},
					"gp":    {Type: "geo_point"},
					"vec":   {Type: "dense_vector", ElementType: "byte"},
				},
				Runtime: map[string]esast.FieldProperty{
					"rt_kw": {Format: "strict_date"},
				},
			},
		}
		doc := map[string]any{
			"amd":  map[string]any{"sum": 10.0, "value_count": 2.0},
			"flat": map[string]any{"k": "v"},
			"gp":   map[string]any{"lat": 1.0, "lon": 2.0},
		}
		cp := PrepareDocForRuntimeScriptRound61(idxSchema, doc, true)
		if cp["__strict_doc_fields"] == nil || cp["__disabled_doc_values"] == nil || cp["__disabled_fields_api"] == nil {
			t.Fatalf("expected strict/disabled metadata maps, got %v", cp)
		}
	})

	t.Run("coerceRuntimeValuesWithScriptFlagR62Search", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		ipVal, _ := painless.ParseIPAddressVal("10.0.0.1")
		zdt := &painless.ZonedDateTimeVal{Time: now}

		checks := []struct {
			esType     string
			format     string
			vals       []any
			fromScript bool
			minOut     int
		}{
			{"geo_shape", "", []any{map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}}}, true, 1},
			{"geo_point", "", []any{&painless.GeoPointVal{Lat: 10.0, Lon: 20.0}, "10.0,20.0"}, true, 2},
			{"geo_point", "", []any{&painless.GeoPointVal{Lat: 10.0, Lon: 20.0}, "10.0,20.0"}, false, 2},
			{"ip", "", []any{ipVal, "192.168.1.1", "not-an-ip", 42}, true, 4},
			{"unsigned_long", "", []any{uint64(5), int(6), int64(7), json.Number("8"), json.Number("18446744073709551615"), "9", "18446744073709551615", "12.0", float64(1e19)}, true, 9},
			{"long", "", []any{int64(3), json.Number("4"), "5", "6.0", float64(7)}, true, 5},
			{"half_float", "", []any{float64(1.5), "2.5"}, true, 2},
			{"float", "", []any{float64(1.5), "2.5"}, true, 2},
			{"double", "", []any{float64(1.5), "2.5"}, true, 2},
			{"boolean", "", []any{true, "true", "false", "1", "0"}, true, 5},
			{"date_nanos", "", []any{"2026-01-02T03:04:05.000000000Z", "raw-str"}, true, 2},
			{"date", "epoch_millis", []any{zdt, "1700000000000", int64(1700000000000), int(1700000000), json.Number("1700000000000")}, false, 5},
			{"date", "", []any{int64(1), json.Number("2"), float64(3), "2026-01-02T03:04:05.000Z", "2026-01-02", "unparsed"}, true, 6},
			{"keyword", "", []any{map[string]any{"a": 1}, []any{1, 2}, "ok"}, false, 1},
		}
		for _, ck := range checks {
			out := coerceRuntimeValuesWithScriptFlagR62Search(ck.esType, ck.format, ck.vals, now, ck.fromScript)
			if len(out) < ck.minOut {
				t.Errorf("%s (fromScript=%v): got %d outputs (%v), want >= %d", ck.esType, ck.fromScript, len(out), out, ck.minOut)
			}
		}
	})

	t.Run("EvalUpdateScriptWithFieldsAPIRound61", func(t *testing.T) {
		t.Parallel()
		doc := map[string]any{"count": int64(1)}

		if _, err := EvalUpdateScriptWithFieldsAPIRound61(doc, "1", "idx", 0, "", false, true, painless.ScriptSpec{Lang: "js", Source: "1"}, false, true); err == nil {
			t.Fatal("expected unsupported lang error")
		}
		if _, err := EvalUpdateScriptWithFieldsAPIRound61(doc, "1", "idx", 0, "", false, true, painless.ScriptSpec{Source: "if ("}, false, true); err == nil {
			t.Fatal("expected compile error")
		}
		op, err := EvalUpdateScriptWithFieldsAPIRound61(doc, "1", "idx", 2, "r1", false, true, painless.ScriptSpec{Source: `ctx._source.count += params.inc`, Params: map[string]any{"inc": int64(2)}}, false, true)
		if err != nil || op != "index" || doc["count"] != int64(3) {
			t.Fatalf("unexpected update result: op=%q err=%v doc=%v", op, err, doc)
		}
		// Upsert routing guard error (routingRequired=true, routing="")
		if _, err := EvalUpdateScriptWithFieldsAPIRound61(map[string]any{}, "2", "idx", 0, "", true, false, painless.ScriptSpec{Source: `ctx._source.x = 1`}, false, true); err == nil {
			t.Fatal("expected routing required error on upsert")
		}
		// ctx._id mutation rejected
		if _, err := EvalUpdateScriptWithFieldsAPIRound61(map[string]any{}, "3", "idx", 1, "", false, true, painless.ScriptSpec{Source: `ctx._id = 'other'`}, false, true); err == nil {
			t.Fatal("expected ctx._id mutation error")
		}
	})
}

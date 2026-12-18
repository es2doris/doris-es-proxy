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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type mockAutoDateBackendR78 struct {
	*MemoryBackend
	mu        sync.Mutex
	queryAggs func(callIdx int, sql string) ([]AggRow, error)
	calls     int
}

func (m *mockAutoDateBackendR78) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	m.mu.Lock()
	idx := m.calls
	m.calls++
	fn := m.queryAggs
	m.mu.Unlock()
	if fn != nil {
		return fn(idx, sql)
	}
	return m.MemoryBackend.QueryAggs(ctx, sql)
}

func TestRound78Cov_TwoPhaseAutoDateHistogram(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	mb := NewMemoryBackend(false)
	mockBE := &mockAutoDateBackendR78{MemoryBackend: mb}
	s := NewServer("es_r78_adh", mockBE, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(ctx) })

	for _, idx := range []string{"adh_t1", "adh_t2", "adh_nanos"} {
		dateType := "date"
		if idx == "adh_nanos" {
			dateType = "date_nanos"
		}
		doJSON(t, s, http.MethodPut, "/"+idx, fmt.Sprintf(`{
			"mappings": {
				"properties": {
					"ts": {"type": %q},
					"tag": {"type": "keyword"},
					"cnt": {"type": "integer"}
				}
			}
		}`, dateType))
	}

	scT1 := s.getOrCompileReadOnlySchema(ctx, "adh_t1")
	scT2 := s.getOrCompileReadOnlySchema(ctx, "adh_t2")
	scNanos := s.getOrCompileReadOnlySchema(ctx, "adh_nanos")
	rawSchemas := map[string]*schema.IndexSchema{
		"adh_t1":    scT1,
		"adh_t2":    scT2,
		"adh_nanos": scNanos,
	}

	baseReq := &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Buckets: 5}},
		},
	}

	// 1. Nil / empty / runtime-only guards
	var nilSrv *Server
	if r, iv := nilSrv.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, baseReq, nil, rawSchemas); r != nil || iv != nil {
		t.Fatalf("expected nil on nil server, got %v %v", r, iv)
	}
	noBESrv := &Server{}
	if r, iv := noBESrv.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, baseReq, nil, rawSchemas); r != nil || iv != nil {
		t.Fatalf("expected nil on nil backend, got %v %v", r, iv)
	}
	if r, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, nil, nil, rawSchemas); r != nil {
		t.Fatal("expected nil on nil req")
	}
	if r, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, nil, baseReq, nil, rawSchemas); r != nil {
		t.Fatal("expected nil on empty targets")
	}
	if r, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, &esast.SearchRequest{}, nil, rawSchemas); r != nil {
		t.Fatal("expected nil on empty aggs")
	}

	rejectAggCases := []struct {
		name string
		aggs map[string]esast.AggSpec
	}{
		{"no_auto_date", map[string]esast.AggSpec{"t": {Terms: &esast.TermsAggSpec{Field: "tag"}}}},
		{"nested_auto_date", map[string]esast.AggSpec{"t": {Terms: &esast.TermsAggSpec{Field: "tag"}, Aggs: map[string]esast.AggSpec{"inner": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts"}}}}}},
		{"sig_text", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts"}}, "st": {SignificantText: &esast.TermsAggSpec{Field: "tag"}}}},
		{"cat_text", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts"}}, "ct": {CategorizeText: &esast.CategorizeTextAggSpec{Field: "tag"}}}},
		{"freq_items", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts"}}, "fi": {FrequentItemSets: &esast.FrequentItemSetsAggSpec{Fields: []esast.FrequentItemSetsFieldSpec{{Field: "tag"}}}}}},
		{"sig_terms_bg", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts"}}, "sg": {SignificantTerms: &esast.TermsAggSpec{Field: "tag", BackgroundFilter: &esast.Query{MatchAll: map[string]any{}}}}}},
		{"sig_terms_pvalue", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts"}}, "sg": {SignificantTerms: &esast.TermsAggSpec{Field: "tag", PValue: map[string]any{"threshold": 0.1}}}}},
		{"comp_geotile", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts"}}, "c": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"g": {GeotileGrid: &esast.GeoGridAggSpec{Field: "loc"}}}}}}}},
		{"empty_field", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: ""}}}},
		{"script_field", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Script: map[string]any{"source": "doc['ts'].value"}}}}},
		{"wildcard_field", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts*"}}}},
		{"non_date_field", map[string]esast.AggSpec{"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "tag"}}}},
	}
	for _, tc := range rejectAggCases {
		req := &esast.SearchRequest{Aggs: tc.aggs}
		if r, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, req, nil, rawSchemas); r != nil {
			t.Fatalf("%s: expected nil fallback, got %+v", tc.name, r)
		}
	}

	// Missing schema and unrefreshedDocs fallback
	if r, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_missing"}, baseReq, nil, rawSchemas); r != nil {
		t.Fatal("expected nil when schema missing")
	}
	s.mu.Lock()
	s.unrefreshedDocs["adh_t1"] = map[int]map[string]unrefreshedDocState{0: {"d1": {}}}
	s.mu.Unlock()
	if r, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, baseReq, nil, rawSchemas); r != nil {
		t.Fatal("expected nil when unrefreshedDocs > 0")
	}
	s.refreshAllIndexShardsRound60("adh_t1")

	// Backend non-table-not-found error -> nil
	mockBE.mu.Lock()
	mockBE.calls = 0
	mockBE.queryAggs = func(_ int, _ string) ([]AggRow, error) {
		return nil, errors.New("connection refused")
	}
	mockBE.mu.Unlock()
	if r, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, baseReq, nil, rawSchemas); r != nil {
		t.Fatal("expected nil on backend query error")
	}

	// BuildSearchPlan error / empty AggsSQL via invalid query
	badPlanReq := &esast.SearchRequest{
		Query: &esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "1 == 1"}}},
		Aggs:  baseReq.Aggs,
	}
	if r, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, badPlanReq, nil, rawSchemas); r != nil {
		t.Fatal("expected nil when BuildSearchPlan fails")
	}

	// 2. Multi-target with table-not-found skip + NaN/zero-count ignore + min/max update + sibling agg + composite non-geotile allowed
	multiReq := &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"adh":  {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Buckets: 5, TimeZone: "UTC"}, Aggs: map[string]esast.AggSpec{"by_tag": {Terms: &esast.TermsAggSpec{Field: "tag"}}}},
			"cnt":  {ValueCount: &esast.MetricAggSpec{Field: "cnt"}},
			"comp": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"k": {Terms: &esast.TermsAggSpec{Field: "tag"}}}}}},
		},
	}
	tFeb1 := float64(time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC).UnixMilli())
	tMar1 := float64(time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC).UnixMilli())
	tJan1 := float64(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli())
	tMay1 := float64(time.Date(2025, 5, 1, 0, 0, 0, 0, time.UTC).UnixMilli())

	mockBE.mu.Lock()
	mockBE.calls = 0
	mockBE.queryAggs = func(callIdx int, _ string) ([]AggRow, error) {
		switch callIdx {
		case 0:
			return nil, errors.New("ERROR 1146 (42S02): Unknown table 'es_r78_adh.adh_t1'")
		case 1:
			return []AggRow{
				{AggName: "__r78_adh_min_adh", Value: math.NaN(), DocCount: 1},
				{AggName: "__r78_adh_min_adh", Value: tFeb1, DocCount: 1},
				{AggName: "__r78_adh_max_adh", Value: tMar1, DocCount: 1},
				{AggName: "__r78_adh_max_adh", Value: tMay1, DocCount: 0},
			}, nil
		default:
			return []AggRow{
				{AggName: "__r78_adh_min_adh", Value: tJan1, DocCount: 2},
				{AggName: "__r78_adh_max_adh", Value: tMay1, DocCount: 2},
			}, nil
		}
	}
	mockBE.mu.Unlock()
	rwMonth, ivMonth := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1", "adh_t2", "adh_nanos"}, multiReq, nil, rawSchemas)
	if rwMonth == nil || rwMonth.Aggs["adh"].DateHistogram == nil || rwMonth.Aggs["adh"].DateHistogram.CalendarInterval != "month" || ivMonth["adh"] != "1M" {
		t.Fatalf("expected month calendar interval, got rw=%+v iv=%v", rwMonth, ivMonth)
	}
	if rwMonth.Aggs["cnt"].ValueCount == nil || rwMonth.Aggs["comp"].Composite == nil {
		t.Fatalf("expected sibling aggs preserved, got %+v", rwMonth.Aggs)
	}

	// 3. Interval cases: empty rows -> fixed 1s; fixed 1d; quarter (3M); year (1y); >1y fallback (nil)
	spanCases := []struct {
		name        string
		minT, maxT  time.Time
		buckets     int
		emptyRows   bool
		wantNil     bool
		wantCal     string
		wantFixed   string
		wantIvLabel string
	}{
		{
			name:        "empty_rows_default_1s",
			emptyRows:   true,
			buckets:     5,
			wantFixed:   "1s",
			wantIvLabel: "1s",
		},
		{
			name:        "fixed_1d",
			minT:        time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
			maxT:        time.Date(2025, 1, 5, 0, 0, 0, 0, time.UTC),
			buckets:     5,
			wantFixed:   "1d",
			wantIvLabel: "1d",
		},
		{
			name:        "calendar_quarter",
			minT:        time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
			maxT:        time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC),
			buckets:     5,
			wantCal:     "quarter",
			wantIvLabel: "3M",
		},
		{
			name:        "calendar_year",
			minT:        time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC),
			maxT:        time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
			buckets:     5,
			wantCal:     "year",
			wantIvLabel: "1y",
		},
		{
			name:    "gt_1y_fallback_nil",
			minT:    time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC),
			maxT:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
			buckets: 4,
			wantNil: true,
		},
	}
	for _, tc := range spanCases {
		mockBE.mu.Lock()
		mockBE.calls = 0
		mockBE.queryAggs = func(_ int, _ string) ([]AggRow, error) {
			if tc.emptyRows {
				return nil, nil
			}
			return []AggRow{
				{AggName: "__r78_adh_min_adh", Value: float64(tc.minT.UnixMilli()), DocCount: 1},
				{AggName: "__r78_adh_max_adh", Value: float64(tc.maxT.UnixMilli()), DocCount: 1},
			}, nil
		}
		mockBE.mu.Unlock()
		req := &esast.SearchRequest{
			Aggs: map[string]esast.AggSpec{
				"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Buckets: tc.buckets}},
			},
		}
		rw, iv := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"adh_t1"}, req, nil, rawSchemas)
		if tc.wantNil {
			if rw != nil || iv != nil {
				t.Fatalf("%s: expected nil fallback for >1y, got %+v %v", tc.name, rw, iv)
			}
			continue
		}
		if rw == nil || rw.Aggs["adh"].DateHistogram == nil {
			t.Fatalf("%s: expected rewritten DateHistogram, got %+v", tc.name, rw)
		}
		dh := rw.Aggs["adh"].DateHistogram
		if dh.CalendarInterval != tc.wantCal || dh.FixedInterval != tc.wantFixed || iv["adh"] != tc.wantIvLabel {
			t.Fatalf("%s: got cal=%q fixed=%q iv=%q, want cal=%q fixed=%q iv=%q",
				tc.name, dh.CalendarInterval, dh.FixedInterval, iv["adh"], tc.wantCal, tc.wantFixed, tc.wantIvLabel)
		}
	}
}

func TestRound78Cov_InnerHitsUseRuntimeField(t *testing.T) {
	t.Parallel()
	rt := map[string]struct{}{"rt_f": {}}

	// Negative case: non-runtime fields across all inner_hits sections
	clean := []esast.InnerHitsSpec{{
		Fields:         []esast.FieldRequestSpec{{Field: "plain"}},
		DocvalueFields: []esast.FieldRequestSpec{{Field: "plain"}},
		Source:         &esast.SourceFilter{Includes: []string{"plain"}},
		Highlight:      &esast.HighlightSpec{Fields: map[string]any{"plain": map[string]any{}}, HighlightQuery: &esast.Query{Term: map[string]esast.TermEntry{"plain": {Value: "x"}}}},
		Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_script", Script: "doc['plain'].value"}}},
		ScriptFields:   map[string]any{"nil_sf": nil, "ok": "doc['plain'].value"},
		Collapse:       &esast.CollapseSpec{Field: "plain", InnerHits: []esast.InnerHitsSpec{{Fields: []esast.FieldRequestSpec{{Field: "plain"}}}}},
	}}
	if innerHitsListUseRuntimeFieldR78(clean, rt) {
		t.Fatal("expected false when no runtime field is referenced in inner_hits")
	}

	posCases := []struct {
		name string
		ihs  []esast.InnerHitsSpec
	}{
		{"fields", []esast.InnerHitsSpec{{Fields: []esast.FieldRequestSpec{{Field: "rt_f"}}}}},
		{"docvalue_fields", []esast.InnerHitsSpec{{DocvalueFields: []esast.FieldRequestSpec{{Field: "rt_f"}}}}},
		{"highlight_field", []esast.InnerHitsSpec{{Highlight: &esast.HighlightSpec{Fields: map[string]any{"rt_f": map[string]any{}}}}}},
		{"highlight_query", []esast.InnerHitsSpec{{Highlight: &esast.HighlightSpec{HighlightQuery: &esast.Query{Term: map[string]esast.TermEntry{"rt_f": {Value: "v"}}}}}}},
		{"sort_field", []esast.InnerHitsSpec{{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "rt_f"}}}}}},
		{"sort_script_map", []esast.InnerHitsSpec{{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_script", Script: map[string]any{"source": "doc['rt_f'].value"}}}}}}},
		{"sort_script_str", []esast.InnerHitsSpec{{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_script", Script: "doc['rt_f'].value"}}}}}},
		{"script_fields_map", []esast.InnerHitsSpec{{ScriptFields: map[string]any{"nil_entry": nil, "sf": map[string]any{"script": map[string]any{"source": "doc['rt_f'].value"}}}}}},
		{"script_fields_str", []esast.InnerHitsSpec{{ScriptFields: map[string]any{"sf": "doc['rt_f'].value"}}}},
		{"collapse_field", []esast.InnerHitsSpec{{Collapse: &esast.CollapseSpec{Field: "rt_f"}}}},
		{"collapse_nested_inner_hits", []esast.InnerHitsSpec{{
			Source:   &esast.SourceFilter{Includes: []string{"plain"}},
			Collapse: &esast.CollapseSpec{Field: "plain", InnerHits: []esast.InnerHitsSpec{{Fields: []esast.FieldRequestSpec{{Field: "rt_f"}}}}},
		}}},
	}
	for _, tc := range posCases {
		if !innerHitsListUseRuntimeFieldR78(tc.ihs, rt) {
			t.Errorf("%s: expected true", tc.name)
		}
	}
}

func TestRound78Cov_QueryUsesFulltextBM25Scoring(t *testing.T) {
	t.Parallel()

	matchQ := esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}}
	termQ := esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "ok"}}}

	negCases := []struct {
		name string
		q    *esast.Query
	}{
		{"nil", nil},
		{"constant_score_wrapping_match", &esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: matchQ}}},
		{"term", &termQ},
		{"bool_filter_only", &esast.Query{Bool: &esast.BoolQuery{Filter: esast.QuerySlice{matchQ}, Must: esast.QuerySlice{termQ}, Should: esast.QuerySlice{termQ}}}},
		{"dis_max_non_ft", &esast.Query{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{termQ}}}},
		{"boosting_non_ft", &esast.Query{Boosting: &esast.BoostingQuery{Positive: termQ, Negative: termQ}}},
		{"function_score_non_ft", &esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &termQ}}},
		{"nested_non_ft", &esast.Query{Nested: &esast.NestedQuery{Path: "items", Query: termQ}}},
	}
	for _, tc := range negCases {
		if queryUsesFulltextBM25ScoringR78(tc.q) {
			t.Errorf("%s: expected false", tc.name)
		}
	}

	posCases := []struct {
		name string
		q    *esast.Query
	}{
		{"match", &matchQ},
		{"match_phrase", &esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"title": {Query: "doris"}}}},
		{"multi_match", &esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "doris"}}},
		{"query_string", &esast.Query{QueryString: &esast.QueryStringQuery{Query: "doris"}}},
		{"simple_query_string", &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "doris"}}},
		{"more_like_this", &esast.Query{MoreLikeThis: &esast.MoreLikeThisQuery{Like: "doris"}}},
		{"intervals", &esast.Query{Intervals: map[string]esast.IntervalsRule{"title": {Match: &esast.IntervalsMatch{Query: "doris"}}}}},
		{"span_term", &esast.Query{SpanTerm: map[string]esast.TermEntry{"title": {Value: "doris"}}}},
		{"bool_must", &esast.Query{Bool: &esast.BoolQuery{Must: esast.QuerySlice{termQ, matchQ}}}},
		{"bool_should", &esast.Query{Bool: &esast.BoolQuery{Should: esast.QuerySlice{matchQ}}}},
		{"dis_max", &esast.Query{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{termQ, matchQ}}}},
		{"boosting_pos", &esast.Query{Boosting: &esast.BoostingQuery{Positive: matchQ, Negative: termQ}}},
		{"boosting_neg", &esast.Query{Boosting: &esast.BoostingQuery{Positive: termQ, Negative: matchQ}}},
		{"function_score", &esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &matchQ}}},
		{"nested", &esast.Query{Nested: &esast.NestedQuery{Path: "items", Query: matchQ}}},
	}
	for _, tc := range posCases {
		if !queryUsesFulltextBM25ScoringR78(tc.q) {
			t.Errorf("%s: expected true", tc.name)
		}
	}
}

func TestRound78Cov_CanPushSliceRequest(t *testing.T) {
	t.Parallel()

	s, _ := newTestServer()
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	doJSON(t, s, http.MethodPut, "/r78_slice_1", `{
		"settings": {"number_of_shards": 1},
		"mappings": {
			"properties": {
				"tenant": {"type": "keyword"},
				"part_col": {"type": "keyword"},
				"body_text": {"type": "text"}
			}
		}
	}`)
	doJSON(t, s, http.MethodPut, "/r78_slice_3", `{
		"settings": {"number_of_shards": 3}
	}`)

	ctx := context.Background()
	sc1 := s.getOrCompileReadOnlySchema(ctx, "r78_slice_1")
	sc3 := s.getOrCompileReadOnlySchema(ctx, "r78_slice_3")
	sc1.AutoPartitionColumn = "f__part_col"
	schemas := map[string]*schema.IndexSchema{"r78_slice_1": sc1, "r78_slice_3": sc3}

	var nilSrv *Server
	if nilSrv.canPushSliceRequestR78([]string{"r78_slice_1"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2}}) {
		t.Fatal("nil server must return false")
	}
	if s.canPushSliceRequestR78([]string{"r78_slice_1"}, schemas, nil) {
		t.Fatal("nil req must return false")
	}
	if s.canPushSliceRequestR78([]string{"r78_slice_1"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 1}}) {
		t.Fatal("slice.max <= 1 must return false")
	}
	if s.canPushSliceRequestR78(nil, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2}}) {
		t.Fatal("empty targets must return false")
	}
	// nShards (3) >= Slice.Max (2) -> false
	if s.canPushSliceRequestR78([]string{"r78_slice_3"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2}}) {
		t.Fatal("nShards >= Slice.Max must return false")
	}
	// unrefreshedDocs > 0 -> false
	s.mu.Lock()
	s.unrefreshedDocs["r78_slice_1"] = map[int]map[string]unrefreshedDocState{0: {"d1": {}}}
	s.mu.Unlock()
	if s.canPushSliceRequestR78([]string{"r78_slice_1"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2}}) {
		t.Fatal("unrefreshedDocs > 0 must return false")
	}
	s.refreshAllIndexShardsRound60("r78_slice_1")

	// Missing schema for non-_id slice field -> false
	if s.canPushSliceRequestR78([]string{"r78_slice_1"}, map[string]*schema.IndexSchema{}, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2, Field: "tenant"}}) {
		t.Fatal("missing schema must return false for custom slice field")
	}
	// Non-promoted / unmapped slice field -> false
	if s.canPushSliceRequestR78([]string{"r78_slice_1"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2, Field: "unknown_dyn"}}) {
		t.Fatal("non-promoted slice field must return false")
	}
	// AutoPartitionColumn slice field -> false
	if s.canPushSliceRequestR78([]string{"r78_slice_1"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2, Field: "part_col"}}) {
		t.Fatal("AutoPartitionColumn slice field must return false")
	}
	// Valid promoted scalar slice field -> true
	if !s.canPushSliceRequestR78([]string{"r78_slice_1"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2, Field: "tenant"}}) {
		t.Fatal("promoted scalar slice field should return true")
	}
	// Default _id slice -> true
	if !s.canPushSliceRequestR78([]string{"r78_slice_1"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2}}) {
		t.Fatal("default _id slice should return true")
	}
}

func TestRound78Cov_SecurityFLSHelpersAndHTTP(t *testing.T) {
	t.Parallel()

	rule := flsRuleR68{
		hasGrant: true,
		grants:   []string{"pub", "pub_geo", "nested_ok", "nested_ok.label"},
		excepts:  []string{"secret", "secret_geo", "nested_ok.secret"},
	}
	inactiveRule := flsRuleR68{}

	// 1. filterFieldRequestSpecsByFLSR78
	if got := filterFieldRequestSpecsByFLSR78(nil, rule); len(got) != 0 {
		t.Fatalf("expected empty specs preserved, got %+v", got)
	}
	specs := []esast.FieldRequestSpec{{Field: ""}, {Field: "pub"}, {Field: "secret"}}
	keptSpecs := filterFieldRequestSpecsByFLSR78(specs, rule)
	if len(keptSpecs) != 2 || keptSpecs[0].Field != "" || keptSpecs[1].Field != "pub" {
		t.Fatalf("unexpected filterFieldRequestSpecsByFLSR78 result: %+v", keptSpecs)
	}

	// 2. sanitizeHighlightSpecForFLSR78
	if sanitizeHighlightSpecForFLSR78(nil, rule) != nil {
		t.Fatal("expected nil highlight preserved")
	}
	hl := &esast.HighlightSpec{
		HighlightQuery:    &esast.Query{Term: map[string]esast.TermEntry{"secret": {Value: "x"}}},
		Fields:            map[string]any{"pub": map[string]any{}, "secret": map[string]any{}},
		OrderedFieldNames: []string{"pub", "secret"},
	}
	sanHL := sanitizeHighlightSpecForFLSR78(hl, rule)
	if _, leaked := sanHL.Fields["secret"]; leaked || len(sanHL.Fields) != 1 || len(sanHL.OrderedFieldNames) != 1 || sanHL.HighlightQuery.MatchNone == nil {
		t.Fatalf("unexpected sanitized highlight: %+v", sanHL)
	}

	// 3. geoDistanceSortHasDeniedFieldR78
	if geoDistanceSortHasDeniedFieldR78("bad_type", inactiveRule) {
		t.Fatal("inactive rule should allow non-map geo_distance")
	}
	if !geoDistanceSortHasDeniedFieldR78("bad_type", rule) {
		t.Fatal("active rule should deny non-map geo_distance")
	}
	metaOnlyGeo := map[string]any{"order": "asc", "unit": "km", "mode": "min", "distance_type": "arc", "validation_method": "STRICT", "ignore_unmapped": true}
	if !geoDistanceSortHasDeniedFieldR78(metaOnlyGeo, rule) {
		t.Fatal("active rule should deny geo_distance with no field key")
	}
	if geoDistanceSortHasDeniedFieldR78(metaOnlyGeo, inactiveRule) {
		t.Fatal("inactive rule should allow metaOnlyGeo")
	}
	if !geoDistanceSortHasDeniedFieldR78(map[string]any{"secret_geo": []any{0, 0}}, rule) {
		t.Fatal("expected denied geo field to return true")
	}
	if geoDistanceSortHasDeniedFieldR78(map[string]any{"pub_geo": []any{0, 0}, "unit": "km"}, rule) {
		t.Fatal("expected allowed geo field to return false")
	}

	// 4. filterSortSliceByFLSR78
	if got := filterSortSliceByFLSR78(nil, rule); len(got) != 0 {
		t.Fatalf("expected empty sort slice preserved, got %+v", got)
	}
	sorts := esast.SortSlice{
		{Entry: esast.SortFieldSpec{Field: "_script", Script: map[string]any{"source": "1"}}},
		{Entry: esast.SortFieldSpec{Field: "_geo_distance", Script: map[string]any{"secret_geo": "0,0"}}},
		{Entry: esast.SortFieldSpec{Field: "_geo_distance", Script: map[string]any{"pub_geo": "0,0"}}},
		{Entry: esast.SortFieldSpec{Field: "pub", Script: map[string]any{"source": "1"}}},
		{Entry: esast.SortFieldSpec{Field: "secret"}},
		{Entry: esast.SortFieldSpec{Field: "_score"}},
		{Entry: esast.SortFieldSpec{Field: "_doc"}},
		{Entry: esast.SortFieldSpec{Field: "pub", Nested: &esast.NestedSortSpec{Path: "secret"}}},
		{Entry: esast.SortFieldSpec{Field: "nested_ok.label", Nested: &esast.NestedSortSpec{Path: "nested_ok", Filter: &esast.Query{Term: map[string]esast.TermEntry{"nested_ok.secret": {Value: "x"}}}}}},
	}
	keptSorts := filterSortSliceByFLSR78(sorts, rule)
	if len(keptSorts) != 4 || keptSorts[0].Entry.Field != "_geo_distance" || keptSorts[1].Entry.Field != "_score" || keptSorts[2].Entry.Field != "_doc" || keptSorts[3].Entry.Field != "nested_ok.label" {
		t.Fatalf("unexpected filterSortSliceByFLSR78 output: %+v", keptSorts)
	}
	if keptSorts[3].Entry.Nested.Filter.MatchNone == nil {
		t.Fatalf("expected nested sort filter rewritten to match_none, got %+v", keptSorts[3].Entry.Nested.Filter)
	}

	// 5. sanitizeInnerHitsSpecForFLSR78
	sanitizeInnerHitsSpecForFLSR78(nil, rule)
	ihInactive := &esast.InnerHitsSpec{ScriptFields: map[string]any{"sf": map[string]any{"script": "1"}}}
	sanitizeInnerHitsSpecForFLSR78(ihInactive, inactiveRule)
	if len(ihInactive.ScriptFields) != 1 {
		t.Fatal("expected ScriptFields preserved when FLS rule is inactive")
	}
	ih := &esast.InnerHitsSpec{
		Sort:           sorts,
		ScriptFields:   map[string]any{"sf": map[string]any{"script": "doc['secret'].value"}},
		Fields:         []esast.FieldRequestSpec{{Field: "pub"}, {Field: "secret"}},
		DocvalueFields: []esast.FieldRequestSpec{{Field: "pub"}, {Field: "secret"}},
		Highlight:      hl,
	}
	sanitizeInnerHitsSpecForFLSR78(ih, rule)
	if ih.ScriptFields != nil || len(ih.Fields) != 1 || len(ih.DocvalueFields) != 1 || len(ih.Highlight.Fields) != 1 || len(ih.Sort) != 4 {
		t.Fatalf("unexpected sanitized InnerHitsSpec: %+v", ih)
	}

	// 6. End-to-end HTTP FLS /_search covering _source, fields, docvalue_fields, highlight, inner_hits, _geo_distance/script/field sorts, top_hits
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := r68BasicHdr("admin", "admin-pass")
	if st, _, raw := doWireTestReq(t, h, http.MethodPut, "/r78_fls_http", `{
		"mappings": {
			"properties": {
				"pub": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"secret": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"pub_geo": {"type": "geo_point"},
				"secret_geo": {"type": "geo_point"},
				"nested_ok": {
					"type": "nested",
					"properties": {
						"label": {"type": "keyword"},
						"secret": {"type": "keyword"}
					}
				}
			}
		}
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create index failed (%d): %s", st, raw)
	}
	if st, _, raw := doWireTestReq(t, h, http.MethodPut, "/r78_fls_http/_doc/1?refresh=true", `{
		"pub": "public hello",
		"secret": "SECRET_MARKER_99",
		"pub_geo": {"lat": 40.7, "lon": -74.0},
		"secret_geo": {"lat": 10.0, "lon": 10.0},
		"nested_ok": [{"label": "ok_lbl", "secret": "NESTED_SECRET_99"}]
	}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed (%d): %s", st, raw)
	}
	if st, _, raw := doWireTestReq(t, h, http.MethodPut, "/_security/role/r78_fls_role", `{
		"indices": [{
			"names": ["r78_fls_http"],
			"privileges": ["read"],
			"field_security": {
				"grant": ["pub", "pub_geo", "nested_ok", "nested_ok.label"],
				"except": ["secret", "secret_geo", "nested_ok.secret"]
			}
		}]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create role failed (%d): %s", st, raw)
	}
	if st, _, raw := doWireTestReq(t, h, http.MethodPut, "/_security/user/r78_fls_u", `{"password":"UserPass1!","roles":["r78_fls_role"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create user failed (%d): %s", st, raw)
	}
	uHdr := r68BasicHdr("r78_fls_u", "UserPass1!")

	searchBody := `{
		"_source": ["pub", "secret"],
		"fields": ["pub.keyword", "secret.keyword"],
		"docvalue_fields": ["pub.keyword", "secret.keyword"],
		"highlight": {
			"fields": {"pub": {}, "secret": {}},
			"highlight_query": {"match": {"pub": "public"}}
		},
		"sort": [
			{"_geo_distance": {"secret_geo": [0, 0], "order": "asc"}},
			{"_geo_distance": {"pub_geo": [0, 0], "order": "asc"}},
			{"_script": {"type": "number", "script": {"source": "1"}, "order": "asc"}},
			{"secret.keyword": "asc"},
			{"pub.keyword": "asc"}
		],
		"query": {
			"nested": {
				"path": "nested_ok",
				"query": {"term": {"nested_ok.label": "ok_lbl"}},
				"inner_hits": {
					"_source": ["nested_ok.label", "nested_ok.secret"],
					"fields": ["nested_ok.label", "nested_ok.secret"],
					"docvalue_fields": ["nested_ok.label", "nested_ok.secret"],
					"highlight": {"fields": {"nested_ok.label": {}, "nested_ok.secret": {}}},
					"script_fields": {"sf_leak": {"script": "doc['nested_ok.secret'].value"}},
					"sort": [{"nested_ok.secret": "asc"}, {"nested_ok.label": "asc"}]
				}
			}
		},
		"aggs": {
			"th": {
				"top_hits": {
					"size": 1,
					"fields": ["pub.keyword", "secret.keyword"],
					"docvalue_fields": ["pub.keyword", "secret.keyword"],
					"highlight": {"fields": {"pub": {}, "secret": {}}},
					"script_fields": {"sf": {"script": "doc['secret.keyword'].value"}},
					"sort": [{"secret.keyword": "asc"}, {"pub.keyword": "asc"}]
				}
			}
		}
	}`
	st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r78_fls_http/_search", searchBody, uHdr)
	rawBytes, _ := json.Marshal(resp)
	raw := string(rawBytes)
	if st != http.StatusOK {
		t.Fatalf("FLS HTTP _search failed (%d): %s", st, raw)
	}
	if strings.Contains(raw, "SECRET_MARKER_99") || strings.Contains(raw, "NESTED_SECRET_99") {
		t.Fatalf("FLS leaked secret value in HTTP response: %s", raw)
	}
}

func TestRound78Cov_ESQLTopNTermsAndSQLPushdown(t *testing.T) {
	t.Parallel()

	// 1. Direct unit tests for tryBuildESQLTopNTermsDSLR78
	baseQ := map[string]any{"match_all": map[string]any{}}
	termsGroup := []groupedSourceSpecR74{{
		source: map[string]any{"g0": map[string]any{"terms": map[string]any{"field": "env", "missing_bucket": true}}},
	}}
	nonTermsGroup := []groupedSourceSpecR74{{
		source: map[string]any{"g0": map[string]any{"date_histogram": map[string]any{"field": "ts"}}},
	}}
	cols := []string{"env"}
	gTypesKW := map[string]string{"env": "keyword"}
	gTypesInt := map[string]string{"env": "integer"}
	metrics := []pushdownAggMetricSpecR73{
		{fn: "COUNT_STAR", outCol: "c0"},
		{fn: "COUNT_STAR", outCol: "c1"},
		{fn: "SUM", field: "v", outCol: "s", filterDSL: map[string]any{"term": map[string]any{"ok": true}}},
		{fn: "AVG", field: "v", outCol: "a"},
	}

	cur := 0
	if _, ok := tryBuildESQLTopNTermsDSLR78([]string{"SORT env", "LIMIT 5"}, nil, &cur, baseQ, nil, cols, gTypesKW, metrics); ok {
		t.Fatal("expected false when groupSpecs len != 1")
	}
	if _, ok := tryBuildESQLTopNTermsDSLR78([]string{"SORT env", "LIMIT 5"}, nil, &cur, baseQ, nonTermsGroup, cols, gTypesKW, metrics); ok {
		t.Fatal("expected false when group is not terms")
	}
	if _, ok := tryBuildESQLTopNTermsDSLR78([]string{"SORT env", "LIMIT 5"}, nil, &cur, baseQ, termsGroup, cols, gTypesInt, metrics); ok {
		t.Fatal("expected false when group type is integer")
	}
	emptyFieldGroup := []groupedSourceSpecR74{{source: map[string]any{"g0": map[string]any{"terms": map[string]any{"field": ""}}}}}
	if _, ok := tryBuildESQLTopNTermsDSLR78([]string{"SORT env", "LIMIT 5"}, nil, &cur, baseQ, emptyFieldGroup, cols, gTypesKW, metrics); ok {
		t.Fatal("expected false when esField is empty")
	}
	if _, ok := tryBuildESQLTopNTermsDSLR78([]string{"", "   ", "SORT env"}, nil, &cur, baseQ, termsGroup, cols, gTypesKW, metrics); ok {
		t.Fatal("expected false when fewer than 2 non-empty tail stages")
	}
	rejectTails := [][]string{
		{"WHERE x > 1", "LIMIT 5"},
		{"SORT env, a", "LIMIT 5"},
		{"SORT   ", "LIMIT 5"},
		{"SORT env DESC extra", "LIMIT 5"},
		{"SORT env SIDEWAYS", "LIMIT 5"},
		{"SORT env ASC", "LIMIT 0"},
		{"SORT env ASC", "LIMIT 1001"},
		{"SORT env ASC", "LIMIT abc"},
		{"SORT s DESC", "LIMIT 5"},
		{"SORT unknown DESC", "LIMIT 5"},
	}
	for _, tail := range rejectTails {
		c := 0
		if _, ok := tryBuildESQLTopNTermsDSLR78(tail, nil, &c, baseQ, termsGroup, cols, gTypesKW, metrics); ok {
			t.Fatalf("expected false for tail %v", tail)
		}
	}

	// Positive cases: sort by group key, sort by AVG metric, sort by COUNT_STAR[0] with param LIMIT
	c := 0
	if dsl, ok := tryBuildESQLTopNTermsDSLR78([]string{"", "SORT env ASC", "LIMIT 5"}, nil, &c, baseQ, termsGroup, cols, gTypesKW, metrics); !ok {
		t.Fatal("expected ok for SORT env ASC")
	} else if order := dsl["aggs"].(map[string]any)["_grp"].(map[string]any)["terms"].(map[string]any)["order"].([]map[string]any); order[0]["_key"] != "asc" {
		t.Fatalf("expected _key asc order, got %v", order)
	}
	c = 0
	if dsl, ok := tryBuildESQLTopNTermsDSLR78([]string{"SORT a DESC", "LIMIT 3"}, nil, &c, baseQ, termsGroup, cols, gTypesKW, metrics); !ok {
		t.Fatal("expected ok for SORT a DESC")
	} else if order := dsl["aggs"].(map[string]any)["_grp"].(map[string]any)["terms"].(map[string]any)["order"].([]map[string]any); order[0]["a3"] != "desc" {
		t.Fatalf("expected a3 desc order, got %v", order)
	}
	c = 0
	if dsl, ok := tryBuildESQLTopNTermsDSLR78([]string{"SORT c0 DESC", "LIMIT ?"}, []any{4}, &c, baseQ, termsGroup, cols, gTypesKW, metrics); !ok || c != 1 {
		t.Fatalf("expected ok with param cursor=1, got ok=%v c=%d dsl=%v", ok, c, dsl)
	}
	c = 0
	if dsl, ok := tryBuildESQLTopNTermsDSLR78([]string{"SORT c1 DESC", "LIMIT 5"}, nil, &c, baseQ, termsGroup, cols, gTypesKW, metrics); !ok {
		t.Fatalf("expected ok for SORT c1 DESC (COUNT_STAR at index 1)")
	} else if order := dsl["aggs"].(map[string]any)["_grp"].(map[string]any)["terms"].(map[string]any)["order"].([]map[string]any); order[0]["_count"] != "desc" {
		t.Fatalf("expected _count desc order for c1, got %v", order)
	}

	// 2. KEEP / DROP + BUCKET edge cases in buildESQLStatsPushdownR73
	sum := esqlIndexFieldSummaryRound63{
		hasMappings: true,
		colTypes:    map[string]string{"env": "keyword", "score": "integer", "ts": "date"},
	}
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", "DROP ts*", "STATS c = COUNT(*) BY BUCKET(ts, 1 hour)"}, map[string]any{}, 0, sum, nil); plan.ok {
		t.Fatal("expected DROP wildcard dropping BUCKET field to block pushdown")
	}
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", "KEEP env, score", "STATS s = SUM(score) BY env"}, map[string]any{}, 0, sum, nil); !plan.ok || !plan.pushedWhereStages[1] {
		t.Fatalf("expected KEEP preserving env and score to push down, got %+v", plan)
	}
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", "DROP ts", "STATS s = SUM(score) BY env"}, map[string]any{}, 0, sum, nil); !plan.ok || !plan.pushedWhereStages[1] {
		t.Fatalf("expected DROP ts preserving env and score to push down, got %+v", plan)
	}
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", "DROP score", "STATS s = SUM(score) BY env"}, map[string]any{}, 0, sum, nil); plan.ok {
		t.Fatal("expected DROP score referenced by metric to block pushdown")
	}

	// 3. buildSQLSearchPushdownR72: NOT BETWEEN + ORDER BY NULLS FIRST/LAST + limit/offset branches
	nfTrue := true
	nfFalse := false
	stmt := &sqlSelectStmt{
		where: &sqlBetweenExpr{
			val:    &sqlColExpr{name: "score"},
			low:    &sqlLitExpr{val: 10},
			high:   &sqlLitExpr{val: 20},
			negate: true,
		},
		orderBy: []sqlOrderItem{
			{expr: &sqlColExpr{name: "score"}, desc: false, nullsFirst: &nfTrue},
			{expr: &sqlColExpr{name: "env"}, desc: true, nullsFirst: &nfFalse},
		},
		top:    50,
		limit:  25,
		offset: 10,
	}
	mapped := map[string]string{"score": "integer", "env": "keyword"}
	dsl1 := buildSQLSearchPushdownR72(stmt, map[string]any{"filter": map[string]any{"term": map[string]any{"env": "prod"}}}, false, mapped)
	if dsl1["from"] != 10 || dsl1["size"] != 25 {
		t.Fatalf("expected from=10 size=25, got %v", dsl1)
	}
	dslJSON, _ := json.Marshal(dsl1)
	if !strings.Contains(string(dslJSON), `"must_not":[{"range":{"score":{"gte":10,"lte":20}}}]`) ||
		!strings.Contains(string(dslJSON), `"missing":"_first"`) ||
		!strings.Contains(string(dslJSON), `"missing":"_last"`) {
		t.Fatalf("unexpected SQL pushdown DSL: %s", dslJSON)
	}

	// offset == 0 && effLimit < 10000
	stmt2 := &sqlSelectStmt{top: -1, limit: 15, offset: 0}
	dsl2 := buildSQLSearchPushdownR72(stmt2, map[string]any{}, false, mapped)
	if dsl2["size"] != 15 || dsl2["from"] != nil {
		t.Fatalf("expected size=15 with no from, got %v", dsl2)
	}
}

func TestRound78Cov_OpenSearchPipelineAndHybridHelpers(t *testing.T) {
	t.Parallel()

	// 1. decodeJSONMapWithNumbersR78
	if _, ok := decodeJSONMapWithNumbersR78([]byte("   ")); ok {
		t.Fatal("expected empty input false")
	}
	if _, ok := decodeJSONMapWithNumbersR78([]byte("null")); ok {
		t.Fatal("expected null false")
	}
	if _, ok := decodeJSONMapWithNumbersR78([]byte("[1,2]")); ok {
		t.Fatal("expected array false")
	}
	if m, ok := decodeJSONMapWithNumbersR78([]byte(`{"n": 42}`)); !ok {
		t.Fatal("expected valid object true")
	} else if _, isNum := m["n"].(json.Number); !isNum {
		t.Fatalf("expected json.Number, got %T", m["n"])
	}

	// 2. jsonQueryNodeHasHybridR78 & requestBodyHasHybridQueryR78
	if jsonQueryNodeHasHybridR78(nil, 0) {
		t.Fatal("nil node must be false")
	}
	if jsonQueryNodeHasHybridR78(map[string]any{"hybrid": map[string]any{}}, 65) {
		t.Fatal("depth > 64 must return false")
	}
	if !jsonQueryNodeHasHybridR78(map[string]any{"bool": map[string]any{"must": []any{map[string]any{"hybrid": map[string]any{}}}}}, 0) {
		t.Fatal("expected hybrid under bool.must slice to return true")
	}
	if !jsonQueryNodeHasHybridR78(map[string]any{"boosting": map[string]any{"negative": map[string]any{"dis_max": map[string]any{"queries": []any{map[string]any{"hybrid": map[string]any{}}}}}}}, 0) {
		t.Fatal("expected hybrid under boosting/dis_max to return true")
	}
	if jsonQueryNodeHasHybridR78([]any{map[string]any{"term": map[string]any{"a": "b"}}}, 0) {
		t.Fatal("expected slice without hybrid to return false")
	}
	if requestBodyHasHybridQueryR78([]byte(`{"query":{"match":{"a":"b"}}}`)) {
		t.Fatal("expected false without hybrid substring")
	}
	if requestBodyHasHybridQueryR78([]byte(`{"query":{"hybrid":`)) {
		t.Fatal("expected false on malformed JSON")
	}
	if requestBodyHasHybridQueryR78([]byte(`{"aggs":{"hybrid":{}}}`)) {
		t.Fatal("expected false when query is missing")
	}

	// 3. interceptSearchWithPipelineR71
	s, _ := newTestServer()
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("2.15.0")
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	doJSON(t, s, http.MethodPut, "/r78_os_idx", `{"mappings":{"properties":{"old_f":{"type":"keyword"}}}}`)
	doJSON(t, s, http.MethodPost, "/r78_os_idx/_doc/1?refresh=true", `{"old_f":"val1"}`)

	// Missing pipeline -> 404
	rec404 := httptest.NewRecorder()
	req404 := httptest.NewRequest(http.MethodPost, "/r78_os_idx/_search?search_pipeline=no_such", strings.NewReader(`{}`))
	if !s.interceptSearchWithPipelineR71(rec404, req404, "no_such", []byte(`{}`)) || rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing pipeline, got %d", rec404.Code)
	}

	// Hybrid query strips normalization-processor and score-ranker-processor while running rename_field
	s.mu.Lock()
	s.searchPipelines["r78_hybrid_pl"] = map[string]any{
		"response_processors": []any{
			map[string]any{"normalization-processor": map[string]any{}},
			map[string]any{"score-ranker-processor": map[string]any{}},
			map[string]any{"rename_field": map[string]any{"field": "old_f", "target_field": "new_f"}},
		},
	}
	s.searchPipelines["r78_norm_only_pl"] = map[string]any{
		"response_processors": []any{
			map[string]any{"normalization-processor": map[string]any{}},
			map[string]any{"score-ranker-processor": map[string]any{}},
		},
	}
	s.mu.Unlock()

	hybridBody := `{"query":{"hybrid":{"queries":[{"match_all":{}}]}}}`
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "/r78_os_idx/_search?search_pipeline=r78_hybrid_pl", strings.NewReader(hybridBody))
	if !s.interceptSearchWithPipelineR71(recOK, reqOK, "r78_hybrid_pl", []byte(hybridBody)) || recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on hybrid pipeline search, got %d: %s", recOK.Code, recOK.Body.String())
	}
	if !strings.Contains(recOK.Body.String(), `"new_f":"val1"`) {
		t.Fatalf("expected rename_field response processor to run, got %s", recOK.Body.String())
	}

	// Only norm+ranker processors on hybrid query -> len(filteredProcs) == 0 falls through to raw write
	recNorm := httptest.NewRecorder()
	reqNorm := httptest.NewRequest(http.MethodPost, "/r78_os_idx/_search?search_pipeline=r78_norm_only_pl", strings.NewReader(hybridBody))
	if !s.interceptSearchWithPipelineR71(recNorm, reqNorm, "r78_norm_only_pl", []byte(hybridBody)) || recNorm.Code != http.StatusOK {
		t.Fatalf("expected 200 fallthrough, got %d: %s", recNorm.Code, recNorm.Body.String())
	}
	if !strings.Contains(recNorm.Body.String(), `"old_f":"val1"`) {
		t.Fatalf("expected unmodified _source on norm-only fallthrough, got %s", recNorm.Body.String())
	}

	// Non-200 inner search -> raw error response returned
	recErr := httptest.NewRecorder()
	badSearchBody := `{"query":{"unknown_clause_r78":{}}}`
	reqErr := httptest.NewRequest(http.MethodPost, "/r78_os_idx/_search?search_pipeline=r78_hybrid_pl", strings.NewReader(badSearchBody))
	if !s.interceptSearchWithPipelineR71(recErr, reqErr, "r78_hybrid_pl", []byte(badSearchBody)) || recErr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from inner handleSearch, got %d: %s", recErr.Code, recErr.Body.String())
	}
}

func TestRound78Cov_TasksRegistryEvictionAndACL(t *testing.T) {
	t.Parallel()

	// 1. getTaskRegistry lazy init
	s, _ := setupRound73DynamicRBACServer(t)
	s.mu.Lock()
	s.taskReg = nil
	s.mu.Unlock()
	tr1 := s.getTaskRegistry()
	tr2 := s.getTaskRegistry()
	if tr1 == nil || tr1 != tr2 {
		t.Fatal("expected getTaskRegistry to lazily initialize and return singleton")
	}

	// 2. evictCompletedLocked: active, waiter>0, TTL expired, and > maxCompletedTasks overflow with tie-break sort
	now := time.Now()
	tr1.mu.Lock()
	tr1.tasks["active"] = &taskEntry{fullID: "active", id: 1, completed: false}
	tr1.tasks["waiter"] = &taskEntry{fullID: "waiter", id: 2, completed: true, activeWaiters: 1, endTime: now.Add(-2 * time.Hour)}
	tr1.tasks["expired"] = &taskEntry{fullID: "expired", id: 3, completed: true, endTime: now.Add(-completedTaskTTL - time.Minute)}
	baseEnd := now.Add(-time.Minute)
	for i := 0; i < maxCompletedTasks+5; i++ {
		fid := fmt.Sprintf("done_%d", i)
		endT := baseEnd.Add(time.Duration(i) * time.Millisecond)
		if i < 3 {
			// Exercise endTime.Equal tie-breaker path
			endT = baseEnd
		}
		tr1.tasks[fid] = &taskEntry{
			fullID:    fid,
			id:        int64(100 + i),
			completed: true,
			endTime:   endT,
		}
	}
	tr1.evictCompletedLocked(now)
	_, hasActive := tr1.tasks["active"]
	_, hasWaiter := tr1.tasks["waiter"]
	_, hasExpired := tr1.tasks["expired"]
	_, hasOldest0 := tr1.tasks["done_0"]
	_, hasOldest4 := tr1.tasks["done_4"]
	_, hasNewest := tr1.tasks[fmt.Sprintf("done_%d", maxCompletedTasks+4)]
	tr1.mu.Unlock()
	if !hasActive || !hasWaiter || hasExpired || hasOldest0 || hasOldest4 || !hasNewest {
		t.Fatalf("evictCompletedLocked state unexpected: active=%v waiter=%v expired=%v d0=%v d4=%v newest=%v",
			hasActive, hasWaiter, hasExpired, hasOldest0, hasOldest4, hasNewest)
	}

	// 3. callerHasClusterPrivilegeR78 & callerCanAccessTaskR78
	admHdr := r68BasicHdr("admin", "admin-pass")
	h := s.Handler()
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/r78_mon", `{"cluster":["monitor"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create monitor role failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/r78_all", `{"cluster":["all"]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create all role failed: %d", st)
	}
	if st, _, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/r78_plain", `{"indices":[{"names":["*"],"privileges":["read"]}]}`, admHdr); st != http.StatusOK {
		t.Fatalf("create plain role failed: %d", st)
	}

	var nilSrv *Server
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/_tasks", nil)
	if !nilSrv.callerHasClusterPrivilegeR78(reqNoAuth, []string{"monitor"}) {
		t.Fatal("nil server should return true")
	}
	if !s.callerHasClusterPrivilegeR78(nil, []string{"monitor"}) {
		t.Fatal("nil request should return true")
	}
	if !s.callerHasClusterPrivilegeR78(reqNoAuth, []string{"monitor"}) {
		t.Fatal("nil principal should return true")
	}

	reqWithPrincipal := func(p *securityPrincipalR67) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/_tasks", nil)
		return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, p))
	}
	if !s.callerHasClusterPrivilegeR78(reqWithPrincipal(&securityPrincipalR67{username: "admin", roles: []string{"superuser"}}), []string{"monitor"}) {
		t.Fatal("superuser should return true")
	}
	if !s.callerHasClusterPrivilegeR78(reqWithPrincipal(&securityPrincipalR67{username: "u_all", roles: []string{"r78_all"}}), []string{"monitor"}) {
		t.Fatal("cluster:all role (isSuper) should return true")
	}
	if !s.callerHasClusterPrivilegeR78(reqWithPrincipal(&securityPrincipalR67{username: "u_mon", roles: []string{"r78_mon"}}), []string{"monitor"}) {
		t.Fatal("monitor role should have monitor privilege")
	}
	if s.callerHasClusterPrivilegeR78(reqWithPrincipal(&securityPrincipalR67{username: "u_plain", roles: []string{"r78_plain"}}), []string{"monitor"}) {
		t.Fatal("plain role should not have monitor privilege")
	}

	ownedTask := &taskEntry{ownerUsername: "u_plain"}
	otherTask := &taskEntry{ownerUsername: "someone_else"}
	if !nilSrv.callerCanAccessTaskR78(reqNoAuth, ownedTask) || !s.callerCanAccessTaskR78(nil, ownedTask) || !s.callerCanAccessTaskR78(reqNoAuth, nil) {
		t.Fatal("nil guard in callerCanAccessTaskR78 should return true")
	}
	if !s.callerCanAccessTaskR78(reqNoAuth, otherTask) {
		t.Fatal("nil principal should return true")
	}
	if !s.callerCanAccessTaskR78(reqWithPrincipal(&securityPrincipalR67{username: "u_mon", roles: []string{"r78_mon"}}), otherTask) {
		t.Fatal("monitor privilege should access other user's task")
	}
	if !s.callerCanAccessTaskR78(reqWithPrincipal(&securityPrincipalR67{username: "u_plain", roles: []string{"r78_plain"}}), ownedTask) {
		t.Fatal("owner should access own task")
	}
	if s.callerCanAccessTaskR78(reqWithPrincipal(&securityPrincipalR67{username: "u_plain", roles: []string{"r78_plain"}}), otherTask) {
		t.Fatal("non-owner without privilege should be denied")
	}

	// 4. clampTaskTimeoutR78
	if clampTaskTimeoutR78(0) != 30*time.Second || clampTaskTimeoutR78(-time.Second) != 30*time.Second {
		t.Fatal("expected <= 0 timeout clamped to 30s")
	}
	if clampTaskTimeoutR78(10*time.Hour) != maxTaskWaitTimeoutR78 {
		t.Fatalf("expected > 5m clamped to %v", maxTaskWaitTimeoutR78)
	}
	if clampTaskTimeoutR78(45*time.Second) != 45*time.Second {
		t.Fatal("expected 45s preserved")
	}
}

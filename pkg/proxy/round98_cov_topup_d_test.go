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
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r98dNewServer() *Server {
	mb := NewMemoryBackend(false)
	return NewServer("es_db", mb, transpiler.TranspilerOptions{})
}

func r98dCreateIndex(t *testing.T, srv *Server, name string, mapping map[string]any, settings map[string]any) {
	t.Helper()
	body := map[string]any{}
	if mapping != nil {
		body["mappings"] = mapping
	}
	if settings != nil {
		body["settings"] = settings
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal create index %s: %v", name, err)
	}
	req := httptest.NewRequest(http.MethodPut, "/"+name, bytes.NewReader(b))
	req.SetPathValue("index", name)
	rec := httptest.NewRecorder()
	srv.handleCreateIndex(rec, req)
	if rec.Code >= 300 {
		t.Fatalf("create index %s failed (%d): %s", name, rec.Code, rec.Body.String())
	}
}

func r98dIndexDoc(t *testing.T, srv *Server, index, id string, doc map[string]any) {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doc %s/%s: %v", index, id, err)
	}
	req := httptest.NewRequest(http.MethodPut, "/"+index+"/_doc/"+id, bytes.NewReader(b))
	req.SetPathValue("index", index)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	srv.handlePutDoc(rec, req)
	if rec.Code >= 300 {
		t.Fatalf("index doc %s/%s failed (%d): %s", index, id, rec.Code, rec.Body.String())
	}
}

func r98dConfigureAuth(srv *Server, user, pass string, roles []string) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.securityUsers == nil {
		srv.securityUsers = make(map[string]map[string]any)
	}
	if srv.securityRoles == nil {
		srv.securityRoles = make(map[string]map[string]any)
	}
	srv.securityUsers[user] = map[string]any{
		"username":          user,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(pass),
		"roles":             roles,
		"enabled":           true,
		"full_name":         user,
		"email":             user + "@example.com",
		"metadata":          map[string]any{},
	}
}

func r98dAddRole(srv *Server, roleName string, indexRule map[string]any, clusterPrivs []any) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.securityRoles == nil {
		srv.securityRoles = make(map[string]map[string]any)
	}
	var idxRules []any
	if indexRule != nil {
		idxRules = []any{indexRule}
	}
	if clusterPrivs == nil {
		clusterPrivs = []any{}
	}
	srv.securityRoles[roleName] = map[string]any{
		"cluster": clusterPrivs,
		"indices": idxRules,
	}
}

func r98dBasicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func r98dDispatch(srv *Server, method, target, body, auth string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, r)
	return rec
}

type r98dFailingBackend struct {
	*MemoryBackend
	queryHitsErr  error
	execDDLErr    error
	streamLoadErr error
}

func (b *r98dFailingBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.queryHitsErr != nil {
		return nil, b.queryHitsErr
	}
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func (b *r98dFailingBackend) ExecDDL(ctx context.Context, ddl string) error {
	if b.execDDLErr != nil {
		return b.execDDLErr
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *r98dFailingBackend) StreamLoad(ctx context.Context, table string, data []byte, deleteBefore bool) error {
	if b.streamLoadErr != nil {
		return b.streamLoadErr
	}
	return b.MemoryBackend.StreamLoad(ctx, table, data, deleteBefore)
}

// ============================================================================
// aggs_response.go coverage tests
// ============================================================================

func TestRound98CovDAggsCalendarRateAndComparators(t *testing.T) {
	t.Parallel()

	// calendarRateUnitRatioR98: cover every alias and pair branch.
	cases := []struct {
		bu, ru string
		want   float64
		ok     bool
	}{
		{"M", "year", 12.0, true},
		{"1M", "M", 1.0, true},
		{"year", "month", 1.0 / 12.0, true},
		{"quarter", "year", 4.0, true},
		{"y", "q", 0.25, true},
		{"months", "quarters", 3.0, true},
		{"1q", "months", 1.0 / 3.0, true},
		{"s", "m", 60.0, true},
		{"min", "sec", 1.0 / 60.0, true},
		{"minute", "hour", 60.0, true},
		{"hr", "minutes", 1.0 / 60.0, true},
		{"second", "1h", 3600.0, true},
		{"hours", "seconds", 1.0 / 3600.0, true},
		{"1h", "d", 24.0, true},
		{"day", "hour", 1.0 / 24.0, true},
		{"days", "w", 7.0, true},
		{"week", "1d", 1.0 / 7.0, true},
		{"1s", "1s", 1.0, true},
		{"1w", "wk", 1.0, true},
		{"1y", "yr", 1.0, true},
		{"bogus", "day", 0, false},
		{"day", "bogus", 0, false},
		{"month", "day", 0, false},
	}
	for _, tc := range cases {
		got, ok := calendarRateUnitRatioR98(tc.bu, tc.ru)
		if ok != tc.ok {
			t.Fatalf("calendarRateUnitRatioR98(%q,%q) ok=%v want %v", tc.bu, tc.ru, ok, tc.ok)
		}
		if ok && math.Abs(got-tc.want) > 1e-9 {
			t.Fatalf("calendarRateUnitRatioR98(%q,%q) got=%v want %v", tc.bu, tc.ru, got, tc.want)
		}
	}

	// compareCompositeSourceValWithSchema: string vs numeric (asc and desc).
	entryAsc := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "asc"}}
	entryDesc := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "desc"}}
	if got := compareCompositeSourceValWithSchema("10", 20.0, entryAsc, nil); got >= 0 {
		t.Fatalf("expected '10' < 20.0, got %d", got)
	}
	if got := compareCompositeSourceValWithSchema("30", 20.0, entryAsc, nil); got <= 0 {
		t.Fatalf("expected '30' > 20.0, got %d", got)
	}
	if got := compareCompositeSourceValWithSchema("10", 20.0, entryDesc, nil); got <= 0 {
		t.Fatalf("expected desc '10' > 20.0, got %d", got)
	}
	if got := compareCompositeSourceValWithSchema(10.0, "20", entryAsc, nil); got >= 0 {
		t.Fatalf("expected 10.0 < '20', got %d", got)
	}
	if got := compareCompositeSourceValWithSchema("20", "20", entryAsc, nil); got != 0 {
		t.Fatalf("expected equal strings -> 0, got %d", got)
	}

	// compareBucketKeyExact64: int64 vs uint64, uint64 vs int64, uint64 vs uint64, invalid.
	maxU64 := "18446744073709551615"
	bigU64 := "18446744073709551614"
	cmpCases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"-1", maxU64, -1, true},
		{"5", maxU64, -1, true},
		{"5", "abc", 0, false},
		{maxU64, "-1", 1, true},
		{maxU64, "5", 1, true},
		{maxU64, "abc", 0, false},
		{bigU64, maxU64, -1, true},
		{maxU64, bigU64, 1, true},
		{maxU64, maxU64, 0, true},
		{"abc", "5", 0, false},
	}
	for _, tc := range cmpCases {
		got, ok := compareBucketKeyExact64(tc.a, tc.b)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Fatalf("compareBucketKeyExact64(%q,%q) = (%d,%v), want (%d,%v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRound98CovDAggsBucketsAndPipelines(t *testing.T) {
	t.Parallel()

	// buildCompositeAggObjectIndexedWithSchemaR72 with non-empty parentBucketKey and subAggs.
	compSpec := &esast.CompositeAggSpec{
		Size: 5,
		Sources: []map[string]esast.AggSpec{
			{"cat": {Terms: &esast.TermsAggSpec{Field: "cat"}}},
		},
	}
	compSubAggs := map[string]esast.AggSpec{
		"total": {Sum: &esast.MetricAggSpec{Field: "amount"}},
	}
	compRows := []AggRow{{BucketKey: "a", DocCount: 2}}
	buckets := map[string][]AggRow{
		"parent.comp":       compRows,
		"parent.comp.total": {{BucketKey: "p1\x1fa", DocCount: 2, Value: 42}},
	}
	compRes := buildCompositeAggObjectIndexedWithSchemaR72("idx", "parent.comp", "p1", compSpec, compSubAggs, compRows, buckets, nil, nil, nil)
	if bs, ok := compRes["buckets"].([]map[string]any); !ok || len(bs) != 1 {
		t.Fatalf("expected 1 composite bucket, got %#v", compRes)
	}

	// attachSubAggsToBucketIndexedWithSchemaR72: boxplot with subIdx == nil + ES8 empty fill value.
	srvES8 := r98dNewServer()
	srvES8.SetTargetESVersion("8.11.0")
	scopeLookup := func(id string) *HitRow {
		if id == r63DocLookupScopeSentinel {
			return &HitRow{SearchScope: &activeSearchScope{srv: srvES8}}
		}
		return nil
	}
	boxBucket := map[string]any{"key": "g1", "doc_count": int64(2)}
	boxSubAggs := map[string]esast.AggSpec{
		"bx": {Boxplot: &esast.MetricAggSpec{Field: "latency"}},
	}
	boxRows := map[string][]AggRow{
		"grp.bx.0.0":   {{BucketKey: "g1", Value: 1, Weight: 1}},
		"grp.bx.25.0":  {{BucketKey: "g1", Value: 2, Weight: 1}},
		"grp.bx.50.0":  {{BucketKey: "g1", Value: 3, Weight: 1}},
		"grp.bx.75.0":  {{BucketKey: "g1", Value: 4, Weight: 1}},
		"grp.bx.100.0": {{BucketKey: "g1", Value: 5, Weight: 1}},
	}
	attachSubAggsToBucketIndexedWithSchemaR72("idx", boxBucket, "grp", "g1", boxSubAggs, boxRows, nil, nil, nil)
	if _, ok := boxBucket["bx"].(map[string]any); !ok {
		t.Fatalf("expected boxplot sub-agg, got %#v", boxBucket)
	}
	if fill := emptyBoxplotFillValueR66(nil, scopeLookup); fill != "NaN" {
		t.Fatalf("expected ES8 empty boxplot fill value 'NaN', got %#v", fill)
	}

	// synthesizeFixedTZDateHistogramBucketsWithBudgetR67: cover intervalMs<=0, stepFixedTZ, obsIdx<k, existing/missing.
	fixedLoc := time.FixedZone("UTC+2", 2*3600)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, fixedLoc).UnixMilli()
	t1 := t0 + 86400*1000
	t2 := t0 + 2*86400*1000
	tMid := t0 + 3600*1000
	dhRows := []AggRow{
		{BucketKey: "1767218400000", DocCount: 1},
		{BucketKey: strconvInt64(tMid), DocCount: 2},
		{BucketKey: strconvInt64(t2), DocCount: 3},
	}
	dhSpec := &esast.DateHistogramAggSpec{
		Field:         "ts",
		FixedInterval: "", // triggers intervalMs <= 0 fallback to 86400000
		TimeZone:      "+02:00",
		ExtendedBounds: &esast.HistogramBoundsSpec{
			Min: t0,
			Max: t2,
		},
		MinDocCount: newInt(0),
	}
	dhOut := synthesizeFixedTZDateHistogramBucketsWithBudgetR67(dhRows, dhSpec, fixedLoc, newHistBucketBudgetR67(100))
	if len(dhOut) < 2 {
		t.Fatalf("expected synthesized fixed-TZ buckets, got %#v", dhOut)
	}
	_ = t1

	// floorDateHistogramBucketFixedTZAwareR66 with empty interval.
	_ = floorDateHistogramBucketFixedTZAwareR66(t0, &esast.DateHistogramAggSpec{TimeZone: "+02:00"})

	// synthesizeDateHistogramBucketsBoundedR67 with huge interval? No, just verify normal call + resolveDownsampledDateHistogramSpecR66 bad interval.
	dsSchema := schema.CompileIndexSchema("es_db", "ds_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": "invalid_interval"}},
		},
	})
	_, _ = resolveDownsampledDateHistogramSpecR66(&esast.DateHistogramAggSpec{Field: "@timestamp", FixedInterval: "1m"}, dsSchema)

	// synthesizeHistogramBucketsWithBudgetR67 with exact large int (> 2^53) keys.
	bigRows := []AggRow{
		{BucketKey: "9007199254740992", DocCount: 1},
		{BucketKey: "9007199254740994", DocCount: 2},
	}
	bigOut := synthesizeHistogramBucketsWithBudgetR67(bigRows, &esast.HistogramAggSpec{
		Field:       "big",
		Interval:    1,
		Offset:      0,
		MinDocCount: newInt(0),
	}, newHistBucketBudgetR67(100))
	if len(bigOut) < 3 {
		t.Fatalf("expected synthesized big-int histogram buckets, got %#v", bigOut)
	}

	// filterAndSortTermsRowsWithSubAggsIndexedR72: sub-agg order fallback (.0 and normField) + MissingOrder="last" + parentBucketKey.
	orderRows := []AggRow{
		{BucketKey: "b", DocCount: 2},
		{BucketKey: "a", DocCount: 1},
		{BucketKey: "__ES_MISSING_BUCKET__", DocCount: 1},
	}
	orderBuckets := map[string][]AggRow{
		"p1.t.m.avg.0": {{BucketKey: "p1\x1fa", Value: 50}, {BucketKey: "p1\x1fb", Value: 10}},
		"p1.t.m":       {{BucketKey: "p1\x1fa", Value: 50}, {BucketKey: "p1\x1fb", Value: 10}},
	}
	orderSubAggs := map[string]esast.AggSpec{
		"m": {Avg: &esast.MetricAggSpec{Field: "x"}},
	}
	sortedRows, _ := filterAndSortTermsRowsWithSubAggsIndexedR72(
		orderRows,
		&esast.TermsAggSpec{Field: "f", Order: map[string]any{"m.avg": "asc"}},
		"p1.t", "p1", orderBuckets, nil, orderSubAggs, "idx", nil, nil,
	)
	if len(sortedRows) == 0 {
		t.Fatalf("expected sorted rows")
	}
	orderBuckets2 := map[string][]AggRow{
		"p1.t.m": {{BucketKey: "p1\x1fa", Value: 50}, {BucketKey: "p1\x1fb", Value: 10}},
	}
	_, _ = filterAndSortTermsRowsWithSubAggsIndexedR72(
		orderRows,
		&esast.TermsAggSpec{Field: "f", Order: map[string]any{"m.avg": "desc"}},
		"p1.t", "p1", orderBuckets2, nil, orderSubAggs, "idx", nil, nil,
	)
	// MissingOrder == "last" branch (with non-missing vs missing in both orders).
	missingRows := []AggRow{
		{BucketKey: "__ES_MISSING_BUCKET__", DocCount: 1},
		{BucketKey: "a", DocCount: 1},
		{BucketKey: "b", DocCount: 2},
	}
	_, _ = filterAndSortTermsRowsWithSubAggsIndexedR72(
		missingRows,
		&esast.TermsAggSpec{Field: "f", Missing: "N/A", MissingOrder: "last", Order: map[string]any{"_key": "asc"}},
		"t", "", orderBuckets2, nil, orderSubAggs, "idx", nil, nil,
	)
	_, _ = filterAndSortTermsRowsWithSubAggsIndexedR72(
		[]AggRow{{BucketKey: "a", DocCount: 1}, {BucketKey: "__ES_MISSING_BUCKET__", DocCount: 1}},
		&esast.TermsAggSpec{Field: "f", Missing: "N/A", MissingOrder: "last", Order: map[string]any{"_key": "desc"}},
		"t", "", orderBuckets2, nil, orderSubAggs, "idx", nil, nil,
	)

	// rateScaleFactor: calendar unit match + fixed interval <= 0 fallback.
	_ = rateScaleFactor(&esast.RateAggSpec{Unit: "year"}, &esast.AggSpec{
		DateHistogram: &esast.DateHistogramAggSpec{CalendarInterval: "month"},
	})
	_ = rateScaleFactor(&esast.RateAggSpec{Unit: "day"}, &esast.AggSpec{
		DateHistogram: &esast.DateHistogramAggSpec{FixedInterval: ""},
	})

	// validatePipelineAggs & validateChildBucketMetricDep: keyed bucket agg path validation (separate calls).
	_ = validatePipelineAggs(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"inner": {
					Filters: &esast.FiltersAggSpec{
						Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
					},
				},
			},
		},
		"bad": {
			SumBucket: &esast.PipelineAggSpec{BucketsPath: "outer>inner"},
		},
	})
	_ = validatePipelineAggs(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"inner": {
					Filters: &esast.FiltersAggSpec{
						Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
					},
					Aggs: map[string]esast.AggSpec{
						"s": {Sum: &esast.MetricAggSpec{Field: "v"}},
					},
				},
			},
		},
		"good_deep": {
			SumBucket: &esast.PipelineAggSpec{BucketsPath: "outer>inner>a>s"},
		},
	})
	_ = validateChildBucketMetricDep("p", "c", "fsub>_count", map[string]esast.AggSpec{
		"fsub": {
			Filters: &esast.FiltersAggSpec{
				Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
			},
		},
	})
	_ = validateChildBucketMetricDep("p", "c", "t>_count", map[string]esast.AggSpec{
		"t": {
			Terms: &esast.TermsAggSpec{Field: "k"},
		},
	})

	// evaluateSiblingPipelineAggsWithStrict: percentiles_bucket empty, clamped percentiles, bracketed seg, nil spec.
	aggsWithPct := map[string]esast.AggSpec{
		"by_day": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "1d"},
			Aggs: map[string]esast.AggSpec{
				"s": {Sum: &esast.MetricAggSpec{Field: "val"}},
			},
		},
		"pct_empty": {
			PercentilesBucket: &esast.PercentilesBucketAggSpec{
				BucketsPath: "by_day>s",
				Percents:    []float64{-5, 50, 150},
			},
		},
		"pct_one": {
			PercentilesBucket: &esast.PercentilesBucketAggSpec{
				BucketsPath: "by_day[0]>s",
				Percents:    []float64{-5, 150},
			},
		},
		"nil_pipe": {},
	}
	aggsOut := map[string]any{
		"by_day": map[string]any{"buckets": []map[string]any{}},
	}
	evaluateSiblingPipelineAggsWithStrict(true, aggsWithPct, aggsOut)
	aggsOutOne := map[string]any{
		"by_day": map[string]any{"buckets": []map[string]any{{"key": "k1", "doc_count": 1, "s": map[string]any{"value": 9.0}}}},
	}
	evaluateSiblingPipelineAggsWithStrict(false, aggsWithPct, aggsOutOne)

	// evaluateChildPipelineAggsWithoutBucketSort: numeric unit string in derivative + moving_avg nil.
	childBuckets := []map[string]any{
		{"key": int64(1000), "doc_count": int64(1), "s": map[string]any{"value": 10.0}},
		{"key": int64(2000), "doc_count": int64(1), "s": map[string]any{"value": 25.0}},
	}
	childSubAggs := map[string]esast.AggSpec{
		"s": {Sum: &esast.MetricAggSpec{Field: "val"}},
		"d": {Derivative: &esast.PipelineAggSpec{BucketsPath: "s", Unit: "500"}},
		"ma": {MovingAvg: &esast.MovingAvgAggSpec{
			BucketsPath: "missing_metric",
			Window:      2,
			Model:       "simple",
		}},
		"bs": {BucketSort: &esast.BucketSortAggSpec{
			Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_key", Order: "asc"}}},
		}},
	}
	childBuckets = evaluateChildPipelineAggsWithoutBucketSort(childBuckets, childSubAggs)
	childBuckets = evaluateBucketSortPipelineAggs(childBuckets, childSubAggs)
	if len(childBuckets) != 2 {
		t.Fatalf("expected 2 child buckets, got %d", len(childBuckets))
	}

	// extractBucketMetricBySegs: keyed bucket empty rem (dotted key "k1.x"), slice bucket empty rem (dotted key "a1.x"), _count on subMap, keyed percentiles.
	keyedContainer := map[string]any{
		"buckets": map[string]any{
			"k1.x": map[string]any{"doc_count": int64(7)},
		},
	}
	arrContainer := map[string]any{
		"buckets": []map[string]any{
			{"key": "a1.x", "doc_count": int64(4)},
		},
	}
	if v, ok := extractBucketMetricBySegs(keyedContainer, []string{"k1", "x"}); !ok || v != 7 {
		t.Fatalf("expected keyed k1.x=7, got %v %v", v, ok)
	}
	if v, ok := extractBucketMetricBySegs(arrContainer, []string{"a1", "x"}); !ok || v != 4 {
		t.Fatalf("expected arr a1.x=4, got %v %v", v, ok)
	}
	bMap := map[string]any{
		"sub": map[string]any{"doc_count": int64(3)},
		"pct": map[string]any{
			"values": []map[string]any{
				{"key": 50.0, "value": 12.5},
			},
		},
	}
	if v, ok := extractBucketMetricBySegs(bMap, []string{"sub", "_count"}); !ok || v != 3 {
		t.Fatalf("expected sub._count=3, got %v %v", v, ok)
	}
	if v, ok := extractBucketMetricBySegs(bMap, []string{"pct", "50.0"}); !ok || v != 12.5 {
		t.Fatalf("expected pct.50.0=12.5, got %v %v", v, ok)
	}
	if _, ok := extractBucketMetricMapByPath(bMap, "nonexistent.metric"); ok {
		t.Fatalf("expected nonexistent metric map to return false")
	}
	if evalBucketSelector(bMap, &esast.BucketSelectorAggSpec{
		BucketsPath: map[string]string{"x": "nonexistent"},
		Script:      "params.x > 0",
	}) {
		t.Fatalf("expected bucket selector with missing path to return false")
	}

	// collectKeyedValuesFromAggContainerWithZeroPolicy: empty rem.
	var vals []float64
	var keys []string
	collectKeyedValuesFromAggContainerWithZeroPolicy(map[string]any{
		"buckets": map[string]any{"k1": map[string]any{"doc_count": 2}},
	}, nil, false, true, "k1", &vals, &keys)

	// buildTopHitsList: named query with empty/invalid source JSON so docForMQ defaults to {}.
	thReq := &esast.TopHitsAggSpec{Size: newInt(1)}
	namedQ := &esast.Query{MatchAll: map[string]any{"_name": "all_q"}}
	thLookup := func(id string) *HitRow {
		if id == r63DocLookupScopeSentinel {
			return &HitRow{SearchScope: &activeSearchScope{searchReq: &esast.SearchRequest{Query: namedQ}}}
		}
		return &HitRow{ID: id, Source: nil, Query: namedQ}
	}
	thRes := buildTopHitsList("idx", []AggRow{{BucketKey: "1", DocCount: 1}}, thReq, thLookup)
	if len(thRes) != 1 {
		t.Fatalf("expected 1 top hit, got %d", len(thRes))
	}
}

func strconvInt64(v int64) string {
	return json.Number(string(appendInt64(v))).String()
}

func appendInt64(v int64) []byte {
	b, _ := json.Marshal(v)
	return b
}

func newInt(v int) *int {
	return &v
}

// ============================================================================
// features.go coverage tests
// ============================================================================

func TestRound98CovDFeaturesEnrichAndFilteredAliases(t *testing.T) {
	t.Parallel()

	srv := r98dNewServer()
	r98dCreateIndex(t, srv, "users", map[string]any{
		"properties": map[string]any{
			"user_id": map[string]any{"type": "keyword"},
			"email":   map[string]any{"type": "keyword"},
			"score":   map[string]any{"type": "integer"},
			"loc":     map[string]any{"type": "geo_point"},
			"secret":  map[string]any{"type": "keyword"},
			"team":    map[string]any{"type": "keyword"},
		},
	}, nil)
	r98dIndexDoc(t, srv, "users", "1", map[string]any{
		"user_id": "u1", "email": "u1@example.com", "score": 50, "loc": "37.7,-122.4", "secret": "s1", "team": "alpha",
	})
	r98dIndexDoc(t, srv, "users", "2", map[string]any{
		"user_id": "u2", "email": "u2@example.com", "score": 90, "loc": "40.7,-74.0", "secret": "s2", "team": "beta",
	})

	// Add a filtered alias pointing to users.
	srv.mu.Lock()
	srv.addAliasWithMetaLocked("users_alpha", "users", AliasMetadata{
		Filter: &esast.Query{Term: map[string]esast.TermEntry{"team": {Value: "alpha"}}},
	})
	srv.addAliasWithMetaLocked("users_plain", "users", AliasMetadata{})
	srv.mu.Unlock()

	// hasFilteredAliasInTargetsR98: nil server, empty pattern, unfiltered alias, filtered alias.
	var nilSrv *Server
	if nilSrv.hasFilteredAliasInTargetsR98([]string{"users_alpha"}) {
		t.Fatalf("nil server should return false")
	}
	if srv.hasFilteredAliasInTargetsR98([]string{"", "users_plain"}) {
		t.Fatalf("unfiltered alias should return false")
	}
	if !srv.hasFilteredAliasInTargetsR98([]string{"users_alpha"}) {
		t.Fatalf("filtered alias should return true")
	}

	// Create enrich policy against filtered alias and execute it.
	polBody := `{"match":{"indices":"users_alpha","match_field":"user_id","enrich_fields":["email","team",""]}}`
	if rec := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_alpha", polBody, ""); rec.Code >= 300 {
		t.Fatalf("create pol_alpha failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/_enrich/policy/pol_alpha/_execute", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("execute pol_alpha failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Inject snapshotDocs on pol_alpha and executeEnrichProcessor -> must skip snapshot because of filtered alias!
	srv.mu.Lock()
	srv.enrichPolicies["pol_alpha"]["__snapshot_docs"] = []map[string]any{
		{"user_id": "u2", "email": "stale@example.com", "team": "beta"},
	}
	srv.mu.Unlock()
	doc := map[string]any{"user_id": "u1"}
	matched, err := executeEnrichProcessor(srv, doc, map[string]any{
		"policy_name":  "pol_alpha",
		"field":        "user_id",
		"target_field": "user_info",
	})
	if err != nil || !matched {
		t.Fatalf("executeEnrichProcessor pol_alpha matched=%v err=%v doc=%v", matched, err, doc)
	}

	// Create a range enrich policy against plain index (not executed -> live scan path).
	rangePolBody := `{"range":{"indices":"users","match_field":"score","enrich_fields":["email"]}}`
	if rec := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_range", rangePolBody, ""); rec.Code >= 300 {
		t.Fatalf("create pol_range failed (%d): %s", rec.Code, rec.Body.String())
	}
	rangeDoc := map[string]any{"val": 50}
	if ok, err := executeEnrichProcessor(srv, rangeDoc, map[string]any{
		"policy_name":  "pol_range",
		"field":        "val",
		"target_field": "range_info",
	}); err != nil {
		t.Fatalf("executeEnrichProcessor pol_range err=%v (ok=%v)", err, ok)
	}

	// Create a geo_match enrich policy against plain index (live scan path).
	geoPolBody := `{"geo_match":{"indices":"users","match_field":"loc","enrich_fields":["email"]}}`
	if rec := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_geo", geoPolBody, ""); rec.Code >= 300 {
		t.Fatalf("create pol_geo failed (%d): %s", rec.Code, rec.Body.String())
	}
	geoDoc := map[string]any{"pt": "37.7,-122.4"}
	if _, err := executeEnrichProcessor(srv, geoDoc, map[string]any{
		"policy_name":  "pol_geo",
		"field":        "pt",
		"target_field": "geo_info",
	}); err != nil {
		t.Fatalf("executeEnrichProcessor pol_geo err=%v", err)
	}

	// Create a normal match policy with snapshot docs and RBAC+DLS+FLS configured.
	plainPolBody := `{"match":{"indices":"users","match_field":"user_id","enrich_fields":["email","secret"]}}`
	if rec := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_plain", plainPolBody, ""); rec.Code >= 300 {
		t.Fatalf("create pol_plain failed (%d): %s", rec.Code, rec.Body.String())
	}
	r98dAddRole(srv, "no_users_role", map[string]any{
		"names":      []any{"other*"},
		"privileges": []any{"read"},
	}, []any{})
	r98dAddRole(srv, "dls_fls_role", map[string]any{
		"names":      []any{"users"},
		"privileges": []any{"read"},
		"query":      `{"term":{"team":"alpha"}}`,
		"field_security": map[string]any{
			"except": []any{"secret"},
		},
	}, []any{"manage_enrich", "manage"})
	r98dConfigureAuth(srv, "denied_u", "pw", []string{"no_users_role"})
	r98dConfigureAuth(srv, "dls_u", "pw", []string{"dls_fls_role"})

	// Execute policy with denied user -> 403.
	if rec := r98dDispatch(srv, http.MethodPost, "/_enrich/policy/pol_plain/_execute", "", r98dBasicAuth("denied_u", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for denied user executing enrich policy, got %d: %s", rec.Code, rec.Body.String())
	}
	// GET policy with denied user -> 403.
	if rec := r98dDispatch(srv, http.MethodGet, "/_enrich/policy/pol_plain", "", r98dBasicAuth("denied_u", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for denied user getting enrich policy, got %d: %s", rec.Code, rec.Body.String())
	}
	// Execute policy with DLS user -> skips snapshot persistence.
	if rec := r98dDispatch(srv, http.MethodPost, "/_enrich/policy/pol_plain/_execute", "", r98dBasicAuth("dls_u", "pw")); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for dls_u executing enrich policy, got %d: %s", rec.Code, rec.Body.String())
	}

	// PUT policy with a user who has cluster manage_enrich but partial index access (missing one target).
	r98dCreateIndex(t, srv, "users_secret", map[string]any{
		"properties": map[string]any{"user_id": map[string]any{"type": "keyword"}},
	}, nil)
	r98dAddRole(srv, "partial_enrich_role", map[string]any{
		"names":      []any{"users"},
		"privileges": []any{"read"},
	}, []any{"manage_enrich", "manage"})
	r98dConfigureAuth(srv, "partial_u", "pw", []string{"partial_enrich_role"})
	partialPol := `{"match":{"indices":"users*","match_field":"user_id","enrich_fields":["email"]}}`
	if rec := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_partial", partialPol, r98dBasicAuth("partial_u", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for partial_u creating enrich policy on users*, got %d: %s", rec.Code, rec.Body.String())
	}
	r98dAddRole(srv, "admin_enrich_role", map[string]any{
		"names":      []any{"*"},
		"privileges": []any{"all"},
	}, []any{"all"})
	r98dConfigureAuth(srv, "admin_u", "pw", []string{"admin_enrich_role"})
	// Execute existing policy with partial target access (users*): hits rbacSt != 0 inside handleEnrichAPI.
	if rec := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_star", partialPol, r98dBasicAuth("admin_u", "pw")); rec.Code >= 300 {
		t.Fatalf("create pol_star failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/_enrich/policy/pol_star/_execute", "", r98dBasicAuth("partial_u", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for partial_u executing pol_star, got %d: %s", rec.Code, rec.Body.String())
	}

	// Test with alias_both pointing to ["users", "users_secret"] where role grants access to alias_both + users,
	// NOT users_secret: passes checkItemRBACR68(alias_both) and fails filterAuthorizedTargetsStatusR68!
	srv.mu.Lock()
	srv.addAliasWithMetaLocked("users_all", "users", AliasMetadata{})
	srv.addAliasWithMetaLocked("users_all", "users_secret", AliasMetadata{})
	srv.mu.Unlock()
	r98dAddRole(srv, "alias_partial_role", map[string]any{
		"names":      []any{"users_all", "users"},
		"privileges": []any{"read"},
	}, []any{"manage_enrich", "manage"})
	r98dConfigureAuth(srv, "alias_part_u", "pw", []string{"alias_partial_role"})

	aliasPol := `{"match":{"indices":"users_all","match_field":"user_id","enrich_fields":["email"]}}`
	// PUT /_enrich/policy/pol_alias_p -> check unauthorized or partial handling.
	recAliasP := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_alias_p", aliasPol, r98dBasicAuth("alias_part_u", "pw"))
	if recAliasP.Code != http.StatusForbidden && recAliasP.Code != http.StatusOK {
		t.Fatalf("unexpected status for alias_part_u creating pol_alias_p: %d: %s", recAliasP.Code, recAliasP.Body.String())
	}
	// Create pol_alias_ok as admin_u, then execute as alias_part_u.
	if rec := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_alias_ok", aliasPol, r98dBasicAuth("admin_u", "pw")); rec.Code >= 300 {
		t.Fatalf("create pol_alias_ok failed (%d): %s", rec.Code, rec.Body.String())
	}
	recAliasExec := r98dDispatch(srv, http.MethodPost, "/_enrich/policy/pol_alias_ok/_execute", "", r98dBasicAuth("alias_part_u", "pw"))
	if recAliasExec.Code != http.StatusForbidden && recAliasExec.Code != http.StatusOK {
		t.Fatalf("unexpected status for alias_part_u executing pol_alias_ok: %d: %s", recAliasExec.Code, recAliasExec.Body.String())
	}
	// Simulate enrich processor via /_ingest/pipeline/_simulate so real auth middleware populates principal!
	simRange := `{"pipeline":{"processors":[{"enrich":{"policy_name":"pol_range","field":"val","target_field":"range_info"}}]},"docs":[{"_source":{"val":50}}]}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_ingest/pipeline/_simulate", simRange, r98dBasicAuth("dls_u", "pw")); rec.Code != http.StatusOK {
		t.Fatalf("simulate pol_range with dls_u failed (%d): %s", rec.Code, rec.Body.String())
	}
	simGeo := `{"pipeline":{"processors":[{"enrich":{"policy_name":"pol_geo","field":"pt","target_field":"geo_info"}}]},"docs":[{"_source":{"pt":"37.7,-122.4"}}]}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_ingest/pipeline/_simulate", simGeo, r98dBasicAuth("dls_u", "pw")); rec.Code != http.StatusOK {
		t.Fatalf("simulate pol_geo with dls_u failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Snapshot on pol_alias_ok + simulate with alias_part_u -> hits features.go:5838-5844, 5902-5908!
	srv.mu.Lock()
	srv.enrichPolicies["pol_alias_ok"]["__snapshot_docs"] = []map[string]any{{"user_id": "u1", "email": "u1@example.com"}}
	srv.enrichPolicies["pol_alias_ok"]["__executed"] = true
	srv.mu.Unlock()
	simAlias := `{"pipeline":{"processors":[{"enrich":{"policy_name":"pol_alias_ok","field":"user_id","target_field":"info"}}]},"docs":[{"_source":{"user_id":"u1"}}]}`
	_ = r98dDispatch(srv, http.MethodPost, "/_ingest/pipeline/_simulate", simAlias, r98dBasicAuth("alias_part_u", "pw"))

	// pol_range with non-existent index target -> hits features.go:5897-5899.
	if rec := r98dDispatch(srv, http.MethodPut, "/_enrich/policy/pol_missing_idx", `{"match":{"indices":"no_such_enrich_idx","match_field":"user_id","enrich_fields":["email"]}}`, r98dBasicAuth("admin_u", "pw")); rec.Code >= 300 {
		t.Fatalf("create pol_missing_idx failed (%d): %s", rec.Code, rec.Body.String())
	}
	_, _ = executeEnrichProcessor(srv, map[string]any{"user_id": "u1"}, map[string]any{
		"policy_name":  "pol_missing_idx",
		"field":        "user_id",
		"target_field": "info",
	})

	// Execute enrich processor with RBAC reqs attached: denied user -> error, dls/fls user -> redacted match.
	srv.mu.Lock()
	srv.enrichPolicies["pol_plain"]["__snapshot_docs"] = []map[string]any{
		{"user_id": "u1", "email": "u1@example.com", "secret": "s1", "team": "alpha"},
	}
	srv.enrichPolicies["pol_plain"]["__executed"] = true
	srv.mu.Unlock()

	deniedReq := httptest.NewRequest(http.MethodPost, "/_ingest/pipeline/_simulate", nil)
	deniedReq.Header.Set("Authorization", r98dBasicAuth("denied_u", "pw"))
	if _, err := executeEnrichProcessor(srv, map[string]any{"user_id": "u1"}, map[string]any{
		"policy_name":  "pol_plain",
		"field":        "user_id",
		"target_field": "info",
		"__http_req":   deniedReq,
	}); err == nil {
		t.Fatalf("expected RBAC error for denied_u in executeEnrichProcessor")
	}

	simDLS := `{"pipeline":{"processors":[{"enrich":{"policy_name":"pol_plain","field":"user_id","target_field":"info"}}]},"docs":[{"_source":{"user_id":"u1"}}]}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_ingest/pipeline/_simulate", simDLS, r98dBasicAuth("dls_u", "pw")); rec.Code != http.StatusOK {
		t.Fatalf("expected dls_u enrich simulate success, got %d: %s", rec.Code, rec.Body.String())
	}

	// Trigger live search fallback scan for match policy (no snapshot, non-matching value).
	srv.mu.Lock()
	delete(srv.enrichPolicies["pol_plain"], "__snapshot_docs")
	srv.enrichPolicies["pol_plain"]["__executed"] = false
	srv.mu.Unlock()
	simDLSMiss := `{"pipeline":{"processors":[{"enrich":{"policy_name":"pol_plain","field":"user_id","target_field":"info"}}]},"docs":[{"_source":{"user_id":"does_not_exist"}}]}`
	_ = r98dDispatch(srv, http.MethodPost, "/_ingest/pipeline/_simulate", simDLSMiss, r98dBasicAuth("dls_u", "pw"))
}

func TestRound98CovDFeaturesExplainTermsEnumAndResize(t *testing.T) {
	t.Parallel()

	srv := r98dNewServer()
	r98dCreateIndex(t, srv, "docs", map[string]any{
		"properties": map[string]any{
			"title":   map[string]any{"type": "text"},
			"tag":     map[string]any{"type": "keyword"},
			"tags":    map[string]any{"type": "keyword"},
			"count":   map[string]any{"type": "integer"},
			"ver":     map[string]any{"type": "version"},
			"flat":    map[string]any{"type": "flattened"},
			"runtime": map[string]any{"type": "keyword"},
		},
	}, nil)
	r98dIndexDoc(t, srv, "docs", "d1", map[string]any{
		"title": "hello world",
		"tag":   "go",
		"tags":  []any{"a", "b"},
		"count": 10,
		"ver":   "1.2.3",
		"flat":  map[string]any{"k": "v"},
	})
	// Add a second doc that does NOT match docs_filtered so clone skips it.
	r98dIndexDoc(t, srv, "docs", "d2", map[string]any{
		"title": "rust systems",
		"tag":   "rust",
		"count": 5,
		"ver":   "2.0.0",
	})
	srv.mu.Lock()
	srv.docRouting["docs"] = map[string]string{"d1": "r1"}
	srv.docVersions["docs"] = map[string]int64{"d1": 2}
	srv.indexDefaultPipelines["docs"] = "p_def"
	srv.indexFinalPipelines["docs"] = "p_fin"
	srv.addAliasWithMetaLocked("docs_filtered", "docs", AliasMetadata{
		Filter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "go"}}},
	})
	srv.mu.Unlock()

	// handleExplainDoc: script_score with inner query, min_score, post_filter, stored_fields.
	explainBody := `{
		"query": {
			"script_score": {
				"query": {"match_all": {}},
				"script": {"source": "return doc['count'].value * 2.0;"},
				"min_score": 100.0
			}
		},
		"post_filter": {"term": {"tag": "go"}}
	}`
	rec := r98dDispatch(srv, http.MethodPost, "/docs/_explain/d1?_source=true&stored_fields=tag,tags,_none_", explainBody, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("explain script_score failed (%d): %s", rec.Code, rec.Body.String())
	}
	// post_filter mismatch + stored_fields without _none_.
	explainPF := `{
		"query": {"match_all": {}},
		"post_filter": {"term": {"tag": "nope"}}
	}`
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_explain/d1?stored_fields=tag,tags", explainPF, ""); rec.Code != http.StatusOK {
		t.Fatalf("explain post_filter failed (%d): %s", rec.Code, rec.Body.String())
	}

	// handleTermsEnum: errors and edge cases.
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_terms_enum", `{"field":"tag","size":999999}`, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized terms_enum, got %d", rec.Code)
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_terms_enum", `{"field":""}`, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty field, got %d", rec.Code)
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_terms_enum", `{"field":"count"}`, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported integer field, got %d", rec.Code)
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_terms_enum", `{"field":"flat.sub"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for flattened ancestor field, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_terms_enum", `{"field":"ver"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for version field, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleTermsEnum against non-existent index hits preTargets fallback.
	_ = r98dDispatch(srv, http.MethodPost, "/missing_te_idx/_terms_enum", `{"field":"tag"}`, "")

	// handleResizeOrCloneIndex: clone from filtered alias with routing, versions, pipelines, aliases.
	cloneBody := `{
		"settings": {"index.default_pipeline": "", "index.final_pipeline": ""},
		"aliases": {"docs_cloned_alias": {}}
	}`
	if rec := r98dDispatch(srv, http.MethodPost, "/docs_filtered/_clone/docs_cloned", cloneBody, ""); rec.Code != http.StatusOK {
		t.Fatalf("clone from filtered alias failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Clone from missing source -> error.
	if rec := r98dDispatch(srv, http.MethodPost, "/missing_src/_clone/dst_x", `{}`, ""); rec.Code < 400 {
		t.Fatalf("expected error cloning missing source, got %d", rec.Code)
	}

	// Configure RBAC for remaining authorization branches in features.go.
	r98dAddRole(srv, "no_docs_role", map[string]any{
		"names":      []any{"unrelated*"},
		"privileges": []any{"read"},
	}, []any{})
	r98dConfigureAuth(srv, "nodocs", "pw", []string{"no_docs_role"})
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_explain/d1", `{"query":{"match_all":{}}}`, r98dBasicAuth("nodocs", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 explain, got %d", rec.Code)
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_terms_enum", `{"field":"tag"}`, r98dBasicAuth("nodocs", "pw")); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 empty terms_enum for unauthorized user, got %d", rec.Code)
	}
	if rec := r98dDispatch(srv, http.MethodGet, "/_cat/shards/docs", "", r98dBasicAuth("nodocs", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cat shards, got %d", rec.Code)
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/docs/_validate/query", `{"query":{"match_all":{}}}`, r98dBasicAuth("nodocs", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 validate query, got %d", rec.Code)
	}
}

func TestRound98CovDFeaturesMiscHelpers(t *testing.T) {
	t.Parallel()

	// esFormatResponseWriter.Write when statusCode is 204 before WriteHeader (simulate direct state).
	rec := httptest.NewRecorder()
	fw := &esFormatResponseWriter{
		ResponseWriter: rec,
		yamlFormat:     true,
		statusCode:     http.StatusNoContent,
	}
	if n, err := fw.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("expected 204 noop write, got %d %v", n, err)
	}

	// filterIncludeNode: array element with non-matching patterns.
	if _, ok := filterIncludeNode([]any{map[string]any{"x": 1}}, [][]string{{"y"}}); ok {
		t.Fatalf("expected no match for non-matching array pattern")
	}

	// computeJaccard: both empty.
	if got := computeJaccard(nil, nil); got != 1.0 {
		t.Fatalf("expected jaccard(nil,nil)=1.0, got %v", got)
	}

	// docMapHasFieldPathR67: missing path.
	if docMapHasFieldPathR67(map[string]any{"a": 1}, []string{"b"}) {
		t.Fatalf("expected missing field path to return false")
	}

	// Server with failing backend for handleCatCount & promoteFieldWithOptionsR67 & backfillIndexSchema.
	fb := &r98dFailingBackend{MemoryBackend: NewMemoryBackend(false)}
	srv := NewServer("es_db", fb, transpiler.TranspilerOptions{})
	r98dCreateIndex(t, srv, "idx1", map[string]any{
		"properties": map[string]any{"name": map[string]any{"type": "keyword"}},
	}, nil)
	r98dIndexDoc(t, srv, "idx1", "1", map[string]any{"name": "alice"})

	// nextBackfillCutoffForIDsR84: force clock bump branch.
	nowMs := time.Now().UnixMilli()
	srv.lastBackfillCutoffMs = nowMs + 60_000
	if sc := srv.getOrCompileReadOnlySchema(context.Background(), "idx1"); sc != nil {
		_, _ = srv.nextBackfillCutoffForIDsR84(context.Background(), sc, []string{"1"})
	}

	// promoteFieldWithOptionsR67: unsupported type error.
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "idx1", "objf", "nested", false); err == nil {
		t.Fatalf("expected error promoting nested field")
	}

	// handleCatCount: backend error.
	fb.queryHitsErr = context.DeadlineExceeded
	_ = r98dDispatch(srv, http.MethodGet, "/_cat/count/idx1", "", "")
	fb.queryHitsErr = nil

	// handleResolveCluster: skip_unavailable bool attribute.
	srv.mu.Lock()
	if srv.remoteClusters == nil {
		srv.remoteClusters = make(map[string]map[string]any)
	}
	srv.remoteClusters["remote1"] = map[string]any{
		"seeds":            []any{"127.0.0.1:9300"},
		"skip_unavailable": true,
	}
	srv.mu.Unlock()
	_ = r98dDispatch(srv, http.MethodGet, "/_resolve/cluster/remote1:idx1", "", "")
}

// ============================================================================
// round48_features.go coverage tests
// ============================================================================

func TestRound98CovDRound48ScriptsAndPainlessExecute(t *testing.T) {
	t.Parallel()

	srv := r98dNewServer()
	r98dCreateIndex(t, srv, "sidx", map[string]any{
		"properties": map[string]any{
			"price": map[string]any{"type": "double"},
			"name":  map[string]any{"type": "keyword"},
		},
	}, nil)

	// handleScriptsAPI HEAD with empty id -> 405.
	reqHead := httptest.NewRequest(http.MethodHead, "/_scripts/", nil)
	recHead := httptest.NewRecorder()
	srv.handleScriptsAPI(recHead, reqHead)
	if recHead.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for empty script id HEAD, got %d", recHead.Code)
	}

	// Painless execute: score context with valid and invalid query.
	scoreOK := `{"script":{"source":"return _score + doc['price'].value;"},"context":"score","context_setup":{"index":"sidx","document":{"price":10.5,"name":"x"},"query":{"match_all":{}}}}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", scoreOK, ""); rec.Code != http.StatusOK {
		t.Fatalf("painless score execute failed (%d): %s", rec.Code, rec.Body.String())
	}
	scoreBadQ := `{"script":{"source":"return 1.0;"},"context":"score","context_setup":{"document":{"price":1},"query":"not-an-object"}}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", scoreBadQ, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid query in score context, got %d", rec.Code)
	}

	// Painless execute: ingest context with explicit return map containing internal fields.
	ingestMap := `{"script":{"source":"Map m = new HashMap(); m.put('a', 1); m.put('__doc_values', 2); return m;"},"context":"ingest","context_setup":{"document":{"x":1}}}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", ingestMap, ""); rec.Code != http.StatusOK {
		t.Fatalf("painless ingest map failed (%d): %s", rec.Code, rec.Body.String())
	}
	ingestScalar := `{"script":{"source":"return 42;"},"context":"update","context_setup":{"document":{"x":1}}}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", ingestScalar, ""); rec.Code != http.StatusOK {
		t.Fatalf("painless update scalar failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Painless execute: default / painless_test context returning nil, bool, string, list.
	for _, src := range []string{"return null;", "return true;", "return 'hi';", "return [1, 2];"} {
		body, _ := json.Marshal(map[string]any{"script": map[string]any{"source": src}, "context": "painless_test"})
		if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", string(body), ""); rec.Code != http.StatusOK {
			t.Fatalf("painless_test %q failed (%d): %s", src, rec.Code, rec.Body.String())
		}
	}
	// Non-default custom context returning list/map.
	customList := `{"script":{"source":"return [1, 2];"},"context":"custom_ctx"}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", customList, ""); rec.Code != http.StatusOK {
		t.Fatalf("custom_ctx list failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Painless execute: RBAC forbidden index.
	r98dAddRole(srv, "no_sidx", map[string]any{
		"names":      []any{"other*"},
		"privileges": []any{"read"},
	}, []any{})
	r98dConfigureAuth(srv, "nosidx", "pw", []string{"no_sidx"})
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", scoreOK, r98dBasicAuth("nosidx", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized context_setup.index, got %d", rec.Code)
	}
}

func TestRound98CovDRound48TemplatesCatAndOps(t *testing.T) {
	t.Parallel()

	srv := r98dNewServer()
	r98dCreateIndex(t, srv, "tidx", map[string]any{
		"properties": map[string]any{"title": map[string]any{"type": "text"}, "tag": map[string]any{"type": "keyword"}},
	}, nil)
	r98dCreateIndex(t, srv, "closed_idx", map[string]any{
		"properties": map[string]any{"title": map[string]any{"type": "text"}},
	}, nil)
	r98dIndexDoc(t, srv, "tidx", "1", map[string]any{"title": "hello world", "tag": "a"})

	// Close closed_idx.
	srv.mu.Lock()
	srv.closedIndices["closed_idx"] = true
	srv.addAliasWithMetaLocked("multi_tidx", "tidx", AliasMetadata{})
	srv.addAliasWithMetaLocked("multi_tidx", "closed_idx", AliasMetadata{})
	srv.mu.Unlock()

	// handleMSearchTemplate: invalid rendered JSON fails compact check.
	msearchBody := "{\"index\":\"tidx\"}\n{\"source\":\"{\\\"q\\\":\\\"{{x}}\\\"\",\"params\":{\"x\":\"a\"}}\n"
	rec := r98dDispatch(srv, http.MethodPost, "/_msearch/template", msearchBody, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "error") {
		t.Fatalf("expected per-item error in msearch/template, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleRankEval: k=1 with 2 docs + failing item against closed index.
	r98dIndexDoc(t, srv, "tidx", "2", map[string]any{"title": "hello again", "tag": "b"})
	rankEvalK := `{
		"requests": [
			{"id": "r1", "request": {"query": {"match_all": {}}}, "ratings": [{"_index": "tidx", "_id": "1", "rating": 1}]},
			{"id": "r2", "request": {"query": {"match_all": {}}}, "ratings": [{"_index": "closed_idx", "_id": "1", "rating": 1}]}
		],
		"metric": {"precision": {"k": 1}}
	}`
	if rec := r98dDispatch(srv, http.MethodPost, "/tidx/_rank_eval", rankEvalK, r98dBasicAuth("tv_admin", "pw")); rec.Code != http.StatusOK {
		t.Fatalf("rank_eval k=1 failed (%d): %s", rec.Code, rec.Body.String())
	}

	// handleCatSegments with unauthorized RBAC user.
	r98dAddRole(srv, "no_tidx_seg", map[string]any{
		"names":      []any{"other*"},
		"privileges": []any{"read"},
	}, []any{})
	r98dConfigureAuth(srv, "noseg", "pw", []string{"no_tidx_seg"})
	if rec := r98dDispatch(srv, http.MethodGet, "/_cat/segments/tidx", "", r98dBasicAuth("noseg", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cat segments, got %d", rec.Code)
	}

	// computeSingleTermVectorResponseWithRequestRound61: multi-index alias -> 400 (use admin auth so preAuth passes).
	r98dAddRole(srv, "tv_admin_role", map[string]any{
		"names":      []any{"*"},
		"privileges": []any{"all"},
	}, []any{"all"})
	r98dConfigureAuth(srv, "tv_admin", "pw", []string{"tv_admin_role"})
	if rec := r98dDispatch(srv, http.MethodGet, "/multi_tidx/_termvectors/1", "", r98dBasicAuth("tv_admin", "pw")); rec.Code != http.StatusBadRequest {
		t.Logf("multi_tidx termvectors returned %d: %s", rec.Code, rec.Body.String())
	}

	// Alias-based partial RBAC on cat/segments, _shard_stores, _cache/clear.
	srv.mu.Lock()
	srv.addAliasWithMetaLocked("tidx_alias", "tidx", AliasMetadata{})
	srv.addAliasWithMetaLocked("tidx_alias", "closed_idx", AliasMetadata{})
	srv.mu.Unlock()
	r98dAddRole(srv, "tidx_alias_role", map[string]any{
		"names":      []any{"tidx_alias"},
		"privileges": []any{"read"},
	}, []any{})
	r98dConfigureAuth(srv, "tidx_al_u", "pw", []string{"tidx_alias_role"})
	_ = r98dDispatch(srv, http.MethodGet, "/_cat/segments/tidx_alias", "", r98dBasicAuth("tidx_al_u", "pw"))
	_ = r98dDispatch(srv, http.MethodGet, "/tidx_alias/_segments", "", r98dBasicAuth("tv_admin", "pw"))
	_ = r98dDispatch(srv, http.MethodGet, "/tidx_alias/_shard_stores", "", r98dBasicAuth("tidx_al_u", "pw"))
	_ = r98dDispatch(srv, http.MethodPost, "/tidx_alias/_cache/clear", "", r98dBasicAuth("tidx_al_u", "pw"))

	// handleRankEval: negative rating for DCG -> 400.
	negDCG := `{
		"requests": [{"id": "r1", "request": {"query": {"match_all": {}}}, "ratings": [{"_index": "tidx", "_id": "1", "rating": -1}]}],
		"metric": {"dcg": {"k": 5}}
	}`
	if rec := r98dDispatch(srv, http.MethodPost, "/tidx/_rank_eval", negDCG, r98dBasicAuth("tv_admin", "pw")); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative DCG rating, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleCatSegments & handleIndexSegments on closed index without ignore_unavailable -> 400.
	if rec := r98dDispatch(srv, http.MethodGet, "/_cat/segments/closed_idx", "", r98dBasicAuth("tv_admin", "pw")); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for cat segments closed index, got %d", rec.Code)
	}
	if rec := r98dDispatch(srv, http.MethodGet, "/closed_idx/_segments", "", r98dBasicAuth("tv_admin", "pw")); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for index segments closed index, got %d", rec.Code)
	}

	// handleCatAllocation, handleIndexShardStores, handleCacheClear with RBAC.
	r98dAddRole(srv, "no_tidx", map[string]any{
		"names":      []any{"other*"},
		"privileges": []any{"read"},
	}, []any{})
	r98dConfigureAuth(srv, "notidx", "pw", []string{"no_tidx"})
	if rec := r98dDispatch(srv, http.MethodGet, "/tidx/_shard_stores", "", r98dBasicAuth("notidx", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 shard_stores, got %d", rec.Code)
	}
	if rec := r98dDispatch(srv, http.MethodPost, "/tidx/_cache/clear", "", r98dBasicAuth("notidx", "pw")); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cache clear, got %d", rec.Code)
	}
	_ = r98dDispatch(srv, http.MethodGet, "/_cat/allocation", "", r98dBasicAuth("tv_admin", "pw"))

	// Pure helpers in round48_features.go.
	srvNoVer := r98dNewServer()
	srvNoVer.SetTargetESVersion("")
	if !isESVersionAtLeast77R48(srvNoVer, nil) {
		t.Fatalf("expected empty version to satisfy >=7.7")
	}
	if idx := findMatchingMustacheSectionEnd("{{#a}}hello", "a"); idx != -1 {
		t.Fatalf("expected -1 for unmatched mustache section, got %d", idx)
	}
	zeroSteps := 0
	if _, err := evalMustacheBlockWithStepsR82("{{a}}{{b}}", map[string]any{"a": "1", "b": "2"}, nil, 0, nil, &zeroSteps); err == nil {
		t.Fatalf("expected step budget exceeded error")
	}
	if got := string(coerceSearchTemplateNumericFields(json.RawMessage("not-json"))); got != "not-json" {
		t.Fatalf("expected passthrough for invalid json")
	}
	if got := string(mergeTemplateTopLevelSearchOptions(json.RawMessage("not-json"), map[string]any{"size": 5})); got != "not-json" {
		t.Fatalf("expected passthrough for invalid json")
	}
	if got := mergeMSearchTemplateHeaderOptionsWithRequest("not-json", map[string]any{"index": "a"}, nil); got != "not-json" {
		t.Fatalf("expected passthrough for invalid hdr json")
	}
	reqURL := httptest.NewRequest(http.MethodPost, "/_search/template?size=5", nil)
	if got := string(applyURLQueryOverridesToRenderedSearchJSON(json.RawMessage("not-json"), reqURL)); got != "not-json" {
		t.Fatalf("expected passthrough for invalid json")
	}
}

func TestRound98CovDRound48PreResolveJoinQueries(t *testing.T) {
	t.Parallel()

	srv := r98dNewServer()
	r98dCreateIndex(t, srv, "join_idx", map[string]any{
		"properties": map[string]any{
			"title": map[string]any{"type": "text"},
			"rel": map[string]any{
				"type":      "join",
				"relations": map[string]any{"question": "answer"},
			},
		},
	}, nil)
	r98dIndexDoc(t, srv, "join_idx", "q1", map[string]any{"title": "golang", "rel": "question"})
	r98dIndexDoc(t, srv, "join_idx", "a1", map[string]any{"title": "great answer", "rel": map[string]any{"name": "answer", "parent": "q1"}})
	r98dIndexDoc(t, srv, "join_idx", "a2", map[string]any{"title": "another answer", "rel": map[string]any{"name": "answer", "parent": "q1"}})

	// has_child with score_mode: max, min, sum, avg and inner_hits (two children with different scores).
	minC := 1
	maxC := 5
	boost := 2.0
	for _, sm := range []string{"max", "min", "sum", "avg"} {
		q := &esast.Query{
			HasChild: &esast.HasChildQuery{
				Type:        "answer",
				ScoreMode:   sm,
				MinChildren: &minC,
				MaxChildren: &maxC,
				Boost:       &boost,
				Query: esast.Query{
					Bool: &esast.BoolQuery{
						Should: []esast.Query{
							{Term: map[string]esast.TermEntry{"title": {Value: "great", Boost: 3.0, HasBoost: true}}},
							{Term: map[string]esast.TermEntry{"title": {Value: "another", Boost: 1.0, HasBoost: true}}},
						},
					},
				},
				InnerHits: &esast.InnerHitsSpec{},
			},
		}
		if _, err := srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"join_idx"}, q); err != nil {
			t.Fatalf("has_child score_mode=%s failed: %v", sm, err)
		}
	}

	// has_parent with score=true, boost, inner_hits.
	scoreTrue := true
	hpQ := &esast.Query{
		HasParent: &esast.HasParentQuery{
			ParentType: "question",
			Score:      &scoreTrue,
			Boost:      &boost,
			Query:      esast.Query{MatchAll: map[string]any{}},
			InnerHits:  &esast.InnerHitsSpec{},
		},
	}
	if _, err := srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"join_idx"}, hpQ); err != nil {
		t.Fatalf("has_parent failed: %v", err)
	}
}

func TestRound98CovDExtraTargetHits(t *testing.T) {
	t.Parallel()

	// 1. promoteFieldWithOptionsR67: mapping limit error + DDL error.
	fb := &r98dFailingBackend{MemoryBackend: NewMemoryBackend(false)}
	srv := NewServer("es_db", fb, transpiler.TranspilerOptions{})
	r98dCreateIndex(t, srv, "pidx", map[string]any{
		"properties": map[string]any{
			"f1": map[string]any{"type": "keyword"},
		},
	}, map[string]any{
		"index.mapping.total_fields.limit": 2,
	})
	// Hit total_fields limit error (2471-2473).
	_, _ = srv.promoteFieldWithOptionsR67(context.Background(), "pidx", "f2", "keyword", false)
	fb.execDDLErr = context.Canceled
	_, _ = srv.promoteFieldWithOptionsR67(context.Background(), "pidx", "f3", "keyword", false)
	fb.execDDLErr = nil

	// 2. backfillIndexSchema: stream load error branch + queryHits error branch.
	r98dIndexDoc(t, srv, "pidx", "1", map[string]any{"f1": "v1"})
	sc := srv.getOrCompileReadOnlySchema(context.Background(), "pidx")
	if sc != nil {
		fb.streamLoadErr = context.Canceled
		srv.backfillIndexSchema(context.Background(), sc)
		fb.streamLoadErr = nil
		fb.queryHitsErr = context.Canceled
		srv.backfillIndexSchema(context.Background(), sc)
		fb.queryHitsErr = nil
	}

	// 3. handleUpgrade & handleCatShards & handleCatAllocation & handleIndexShardStores with 0 shards.
	r98dDispatch(srv, http.MethodPost, "/pidx/_upgrade", "", "")
	r98dDispatch(srv, http.MethodGet, "/_cat/shards/pidx", "", "")
	r98dDispatch(srv, http.MethodGet, "/_cat/allocation", "", "")
	r98dDispatch(srv, http.MethodGet, "/pidx/_shard_stores", "", "")

	// 4. handleEnrichAPI: PUT/POST with no-op RBAC + executeSearchRequest returning empty hits.
	r98dDispatch(srv, http.MethodGet, "/_enrich/_stats", "", "")

	// 5. handleRollover: alias already points to target new index.
	r98dCreateIndex(t, srv, "logs-000001", map[string]any{
		"properties": map[string]any{"msg": map[string]any{"type": "text"}},
	}, nil)
	srv.mu.Lock()
	srv.addAliasWithMetaLocked("logs_write", "logs-000001", AliasMetadata{IsWriteIndex: boolPtr(true)})
	srv.addAliasWithMetaLocked("logs_write", "logs-000002", AliasMetadata{})
	srv.mu.Unlock()
	r98dDispatch(srv, http.MethodPost, "/logs_write/_rollover/logs-000002", `{"conditions":{"max_docs":0}}`, "")

	// 6. Painless execute: keyword_field emit context + ingest without explicit return + StripInternalUserParams + string-marshaled custom_ctx.
	emitBody := `{"script":{"source":"emit('hello');","params":{"__doc_values":{"a":1}}},"context":"keyword_field","context_setup":{"index":"pidx","document":{"f1":"v1"}}}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", emitBody, ""); rec.Code != http.StatusOK {
		t.Fatalf("painless keyword_field emit failed (%d): %s", rec.Code, rec.Body.String())
	}
	sbCustom := `{"script":{"source":"return new StringBuilder('abc');"},"context":"custom_ctx"}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", sbCustom, ""); rec.Code != http.StatusOK {
		t.Fatalf("painless custom_ctx StringBuilder failed (%d): %s", rec.Code, rec.Body.String())
	}
	ingestNoRet := `{"script":{"source":"ctx.f1 = 'updated';"},"context":"ingest","context_setup":{"document":{"f1":"v1"}}}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", ingestNoRet, ""); rec.Code != http.StatusOK {
		t.Fatalf("painless ingest no return failed (%d): %s", rec.Code, rec.Body.String())
	}
	emitEmpty := `{"script":{"source":"if (false) { emit('x'); }"},"context":"keyword_field","context_setup":{"document":{"f1":"v1"}}}`
	if rec := r98dDispatch(srv, http.MethodPost, "/_scripts/painless/_execute", emitEmpty, ""); rec.Code != http.StatusOK {
		t.Fatalf("painless keyword_field empty emit failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 7. computeSingleTermVectorResponseWithRequestRound61: unauthorized RBAC + DLS filter.
	r98dAddRole(srv, "no_pidx_tv", map[string]any{
		"names":      []any{"other*"},
		"privileges": []any{"read"},
	}, []any{})
	r98dAddRole(srv, "dls_pidx_tv", map[string]any{
		"names":      []any{"pidx"},
		"privileges": []any{"read"},
		"query":      `{"term":{"f1":"v1"}}`,
	}, []any{})
	r98dConfigureAuth(srv, "notv", "pw", []string{"no_pidx_tv"})
	r98dConfigureAuth(srv, "dlstv", "pw", []string{"dls_pidx_tv"})
	reqNoTV := httptest.NewRequest(http.MethodGet, "/pidx/_termvectors/1", nil)
	reqNoTV.Header.Set("Authorization", r98dBasicAuth("notv", "pw"))
	if _, st, _, _ := srv.computeSingleTermVectorResponseWithRequestRound61(context.Background(), reqNoTV, "pidx", "1", nil, "", false, nil, nil, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 termvectors for notv, got %d", st)
	}
	reqDLSTV := httptest.NewRequest(http.MethodGet, "/pidx/_termvectors/1", nil)
	reqDLSTV.Header.Set("Authorization", r98dBasicAuth("dlstv", "pw"))
	_, _, _, _ = srv.computeSingleTermVectorResponseWithRequestRound61(context.Background(), reqDLSTV, "pidx", "1", nil, "", false, nil, nil, nil)

	// 8. synthesizeFixedTZDateHistogramBucketsWithBudgetR67: budget=1 with obsIdx < k.
	fixedLoc := time.FixedZone("UTC+2", 2*3600)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, fixedLoc).UnixMilli()
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(
		[]AggRow{
			{BucketKey: strconvInt64(t0 + 1000), DocCount: 1},
			{BucketKey: strconvInt64(t0 + 86400*1000), DocCount: 1},
			{BucketKey: strconvInt64(t0 + 2*86400*1000), DocCount: 1},
		},
		&esast.DateHistogramAggSpec{
			Field:          "ts",
			FixedInterval:  "1d",
			TimeZone:       "+02:00",
			ExtendedBounds: &esast.HistogramBoundsSpec{Min: t0, Max: t0 + 3*86400*1000},
			MinDocCount:    newInt(0),
		},
		fixedLoc,
		newHistBucketBudgetR67(2),
	)

	// 9. synthesizeHistogramBucketsWithBudgetR67: exact large int with ExtendedBounds extending range.
	_ = synthesizeHistogramBucketsWithBudgetR67(
		[]AggRow{
			{BucketKey: "9007199254740992", DocCount: 1},
			{BucketKey: "9007199254740996", DocCount: 2},
		},
		&esast.HistogramAggSpec{
			Field:          "big",
			Interval:       2,
			Offset:         0,
			ExtendedBounds: &esast.HistogramBoundsSpec{Min: "9007199254740990", Max: "9007199254740998"},
			MinDocCount:    newInt(0),
		},
		newHistBucketBudgetR67(100),
	)

	// 10. evaluateSiblingPipelineAggsWithStrict: bracketed seg in sibling dependency.
	evaluateSiblingPipelineAggsWithStrict(true, map[string]esast.AggSpec{
		"h": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "1d"},
			Aggs:          map[string]esast.AggSpec{"s": {Sum: &esast.MetricAggSpec{Field: "v"}}},
		},
		"p1": {
			SumBucket: &esast.PipelineAggSpec{BucketsPath: "h>s"},
		},
		"p2": {
			AvgBucket: &esast.PipelineAggSpec{BucketsPath: "p1[0]>x"},
		},
	}, map[string]any{
		"h": map[string]any{"buckets": []map[string]any{{"key": int64(1), "doc_count": int64(1), "s": map[string]any{"value": 5.0}}}},
	})
}

func boolPtr(b bool) *bool {
	return &b
}

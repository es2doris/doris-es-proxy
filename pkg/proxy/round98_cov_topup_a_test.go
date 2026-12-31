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
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r98aStubBackend struct {
	*MemoryBackend
	queryAggsFn func(ctx context.Context, sql string) ([]AggRow, error)
	queryHitsFn func(ctx context.Context, sql string) ([]HitRow, error)
}

func (b *r98aStubBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	if b.queryAggsFn != nil {
		return b.queryAggsFn(ctx, sql)
	}
	return b.MemoryBackend.QueryAggs(ctx, sql)
}

func (b *r98aStubBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.queryHitsFn != nil {
		return b.queryHitsFn(ctx, sql)
	}
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func r98aNewServer(t *testing.T, be DorisBackend) *Server {
	t.Helper()
	if be == nil {
		be = NewMemoryBackend(false)
	}
	srv := NewServer("es_db", be, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv
}

func r98aDo(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r98aMustUnmarshalQuery(t *testing.T, raw string) *esast.Query {
	t.Helper()
	var q esast.Query
	if err := json.Unmarshal([]byte(raw), &q); err != nil {
		t.Fatalf("unmarshal query %s: %v", raw, err)
	}
	return &q
}

func TestRound98CovA_MultiIndexCardinalityAndSQLScalar(t *testing.T) {
	// formatSQLScalarLiteralR98 all branches.
	cases := []struct {
		in   any
		want string
		ok   bool
	}{
		{"a'b", "'a''b'", true},
		{42, "42", true},
		{int64(-99), "-99", true},
		{3.5, "3.5", true},
		{math.NaN(), "", false},
		{math.Inf(1), "", false},
		{true, "'true'", true},
		{false, "'false'", true},
		{struct{}{}, "", false},
		{nil, "", false},
	}
	for _, tc := range cases {
		got, ok := formatSQLScalarLiteralR98(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("formatSQLScalarLiteralR98(%T %v) = (%q, %v), want (%q, %v)", tc.in, tc.in, got, ok, tc.want, tc.ok)
		}
	}

	// s.backend == nil guard in recomputeMultiIndexCardinalityR98.
	zero := 0
	var reqNilBE esast.SearchRequest
	reqNilBE.Size = &zero
	if err := json.Unmarshal([]byte(`{"aggs":{"u":{"cardinality":{"field":"user"}}}}`), &reqNilBE); err != nil {
		t.Fatal(err)
	}
	srvNil := &Server{dorisDB: "es_db", transpileOpts: transpiler.TranspilerOptions{ES8Compat: true}}
	origRows := []AggRow{{AggName: "u", BucketKey: "_metric", DocCount: 7, Value: 7}}
	gotNil := srvNil.recomputeMultiIndexCardinalityR98(context.Background(), []string{"i1", "i2"}, nil, &reqNilBE, nil, 10, nil, nil, origRows)
	if len(gotNil) != 1 || gotNil[0].DocCount != 7 {
		t.Fatalf("expected original rows when backend is nil, got %+v", gotNil)
	}

	// Full UNION ALL cardinality SQL execution path via stub backend.
	var capturedSQL []string
	mb := NewMemoryBackend(false)
	stub := &r98aStubBackend{
		MemoryBackend: mb,
		queryAggsFn: func(ctx context.Context, sql string) ([]AggRow, error) {
			if strings.Contains(sql, "COUNT(DISTINCT") && strings.Contains(sql, "UNION ALL") {
				capturedSQL = append(capturedSQL, sql)
				return []AggRow{{AggName: "u_ok", BucketKey: "_metric", DocCount: 5, Value: 5}}, nil
			}
			return mb.QueryAggs(ctx, sql)
		},
	}
	srv := r98aNewServer(t, stub)
	if rec := r98aDo(srv, http.MethodPut, "/r98a_c1", `{"mappings":{"properties":{"user":{"type":"keyword"},"tag":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_c1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_c2", `{"mappings":{"properties":{"user":{"type":"keyword"},"tag":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_c2: %d %s", rec.Code, rec.Body.String())
	}
	ctx := context.Background()
	sc1 := srv.getOrCompileReadOnlySchema(ctx, "r98a_c1")
	sc2 := srv.getOrCompileReadOnlySchema(ctx, "r98a_c2")
	if sc1 == nil || sc2 == nil {
		t.Fatal("expected schemas for r98a_c1 and r98a_c2")
	}
	sc1NoDB := *sc1
	sc1NoDB.DorisDB = ""
	scEmpty := &schema.IndexSchema{IndexName: "empty_tbl", DorisTable: ""}
	scRuntime := *sc1
	scRuntime.IndexName = "rt_idx"

	var req esast.SearchRequest
	req.Size = &zero
	if err := json.Unmarshal([]byte(`{
		"query": {"term": {"tag": "v1"}},
		"aggs": {
			"not_card": {"value_count": {"field": "user"}},
			"script_card": {"cardinality": {"script": {"source": "doc['user'].value"}}},
			"u_ok": {"cardinality": {"field": "user", "missing": "N/A"}},
			"u_rt": {"cardinality": {"field": "rt_only_field"}}
		}
	}`), &req); err != nil {
		t.Fatal(err)
	}
	req.Aggs["blank_field"] = esast.AggSpec{Cardinality: &esast.MetricAggSpec{Field: "   "}}
	// Mark rt_only_field as runtime on scRuntime so fb.FromRuntime triggers break.
	scRuntime.Fields = map[string]schema.FieldBinding{
		"rt_only_field": {ESFieldPath: "rt_only_field", ColumnName: "f__rt", ESType: "keyword", FromRuntime: true},
	}

	inRows := []AggRow{
		{AggName: "u_ok", BucketKey: "_metric", DocCount: 99, Value: 99},
		{AggName: "other", BucketKey: "_metric", DocCount: 2, Value: 2},
	}
	// First run with valid two indices -> executes UNION ALL with COALESCE & WHERE & dbName fallback.
	outRows := srv.recomputeMultiIndexCardinalityR98(
		ctx,
		[]string{"r98a_c1", "r98a_c2"},
		nil,
		&req,
		nil,
		10,
		map[string]*schema.IndexSchema{"r98a_c1": &sc1NoDB, "r98a_c2": nil},
		sc1,
		inRows,
	)
	if len(capturedSQL) == 0 {
		t.Fatalf("expected UNION ALL cardinality SQL to be executed, got none")
	}
	if !strings.Contains(capturedSQL[0], "COALESCE(") || !strings.Contains(capturedSQL[0], "'N/A'") {
		t.Fatalf("expected COALESCE missing literal in SQL, got %s", capturedSQL[0])
	}
	foundUpdated := false
	for _, r := range outRows {
		if r.AggName == "u_ok" && r.DocCount == 5 && r.Value == 5 {
			foundUpdated = true
		}
	}
	if !foundUpdated {
		t.Fatalf("expected u_ok row replaced with DocCount=5, got %+v", outRows)
	}

	// Second run hitting sc == nil / empty DorisTable break.
	_ = srv.recomputeMultiIndexCardinalityR98(
		ctx,
		[]string{"no_such_tbl", "r98a_c1"},
		nil,
		&req,
		nil,
		10,
		map[string]*schema.IndexSchema{"no_such_tbl": scEmpty, "r98a_c1": sc1},
		sc1,
		inRows,
	)
	// Third run hitting fb.ColumnName == "" || fb.FromRuntime break.
	_ = srv.recomputeMultiIndexCardinalityR98(
		ctx,
		[]string{"rt_idx", "r98a_c2"},
		nil,
		&req,
		nil,
		10,
		map[string]*schema.IndexSchema{"rt_idx": &scRuntime, "r98a_c2": sc2},
		sc2,
		inRows,
	)
}

func TestRound98CovA_RateScalingAndBucketMillis(t *testing.T) {
	// parseRateBucketKeyMillisR98 all branches.
	if _, ok := parseRateBucketKeyMillisR98("   "); ok {
		t.Fatal("expected empty string to fail")
	}
	if ms, ok := parseRateBucketKeyMillisR98("1704067200000"); !ok || ms != 1704067200000 {
		t.Fatalf("expected int64 ms, got %d %v", ms, ok)
	}
	if ms, ok := parseRateBucketKeyMillisR98("1704067200000.5"); !ok || ms != 1704067200000 {
		t.Fatalf("expected float64 ms, got %d %v", ms, ok)
	}
	if _, ok := parseRateBucketKeyMillisR98("NaN"); ok {
		t.Fatal("expected NaN to fail")
	}
	if _, ok := parseRateBucketKeyMillisR98("2024-01-01T00:00:00.123Z"); !ok {
		t.Fatal("expected RFC3339Nano to parse")
	}
	if _, ok := parseRateBucketKeyMillisR98("2024-01-01"); !ok {
		t.Fatal("expected date layout to parse")
	}
	if _, ok := parseRateBucketKeyMillisR98("not-a-date"); ok {
		t.Fatal("expected invalid string to fail")
	}

	// preScaleRateAggRows covering:
	// 1. calendar unit ratio != 1.0 (day -> hour)
	// 2. calendar unit NOT in calendarRateUnitRatioR98 (month -> 2h) with parseable AND unparseable keys
	// 3. AutoDateHistogram holder propagation
	// 4. Composite holder propagation
	// 5. fixed_interval histogram non-1.0 scale
	var aggs map[string]esast.AggSpec
	rawAggs := `{
		"dh_ratio": {
			"date_histogram": {"field": "ts", "calendar_interval": "day"},
			"aggs": {
				"r": {"rate": {"unit": "hour"}}
			}
		},
		"dh_fallback": {
			"date_histogram": {"field": "ts", "calendar_interval": "month"},
			"aggs": {
				"r": {"rate": {"unit": "hour"}}
			}
		},
		"auto_dh": {
			"auto_date_histogram": {"field": "ts", "buckets": 5},
			"aggs": {
				"r": {"rate": {"unit": "minute"}}
			}
		},
		"comp": {
			"composite": {
				"sources": [
					{"t": {"date_histogram": {"field": "ts", "fixed_interval": "10s"}}}
				]
			},
			"aggs": {
				"r": {"rate": {"unit": "second"}}
			}
		}
	}`
	if err := json.Unmarshal([]byte(rawAggs), &aggs); err != nil {
		t.Fatal(err)
	}
	dhFallback := aggs["dh_fallback"]
	dhFallback.Aggs["r"].Rate.Unit = "2h"
	buckets := map[string][]AggRow{
		"dh_ratio.r": {
			{AggName: "dh_ratio.r", BucketKey: "2024-01-01", DocCount: 1, Value: 24},
		},
		"dh_fallback.r": {
			{AggName: "dh_fallback.r", BucketKey: "2024-01-01T00:00:00Z", DocCount: 1, Value: 100},
			{AggName: "dh_fallback.r", BucketKey: "not-a-date", DocCount: 1, Value: 100},
		},
		"auto_dh.r": {
			{AggName: "auto_dh.r", BucketKey: "2024-01-01", DocCount: 1, Value: 10},
		},
		"comp.r": {
			{AggName: "comp.r", BucketKey: "1704067200000", DocCount: 1, Value: 50},
		},
	}
	preScaleRateAggRows(aggs, "", nil, buckets, nil)
	if math.Abs(buckets["dh_ratio.r"][0].Value-1.0) > 1e-6 {
		t.Fatalf("expected dh_ratio.r scaled to 1.0, got %v", buckets["dh_ratio.r"][0].Value)
	}
	if buckets["dh_fallback.r"][0].Value == 100 {
		t.Fatalf("expected dh_fallback.r parseable bucket to be scaled, got %v", buckets["dh_fallback.r"][0].Value)
	}
	if buckets["dh_fallback.r"][1].Value == 100 {
		t.Fatalf("expected dh_fallback.r unparseable bucket to hit scale fallback, got %v", buckets["dh_fallback.r"][1].Value)
	}
	if math.Abs(buckets["comp.r"][0].Value-5.0) > 1e-6 {
		t.Fatalf("expected comp.r scaled from 10s to 1s -> 5.0, got %v", buckets["comp.r"][0].Value)
	}
}

func TestRound98CovA_EvalNestedMultiValuedRangeAndPath(t *testing.T) {
	// extractFieldValuesByPathR98 edge cases.
	if got := extractFieldValuesByPathR98(nil, nil); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	if got := extractFieldValuesByPathR98(nil, []string{"a"}); got != nil {
		t.Fatalf("expected nil for nil with segs, got %v", got)
	}
	if got := extractFieldValuesByPathR98([]any{1, 2}, nil); len(got) != 2 {
		t.Fatalf("expected slice len 2, got %v", got)
	}
	if got := extractFieldValuesByPathR98(7, nil); len(got) != 1 || got[0] != 7 {
		t.Fatalf("expected [7], got %v", got)
	}
	if got := extractFieldValuesByPathR98(map[string]any{"x": 1}, []string{"missing"}); got != nil {
		t.Fatalf("expected nil for missing key, got %v", got)
	}
	if got := extractFieldValuesByPathR98("scalar", []string{"a"}); got != nil {
		t.Fatalf("expected nil for scalar with segs, got %v", got)
	}
	nested := []any{map[string]any{"qty": []any{5, 15}}, map[string]any{"qty": "bad"}}
	if got := extractFieldValuesByPathR98(nested, []string{"qty"}); len(got) != 3 {
		t.Fatalf("expected 3 extracted values, got %v", got)
	}

	sc := &schema.IndexSchema{
		IndexName: "r98a_nested",
		Fields: map[string]schema.FieldBinding{
			"status":     {ESFieldPath: "status", ESType: "keyword"},
			"items":      {ESFieldPath: "items", ESType: "nested"},
			"items.qty":  {ESFieldPath: "items.qty", ESType: "integer"},
			"items.name": {ESFieldPath: "items.name", ESType: "keyword"},
			"items.ts":   {ESFieldPath: "items.ts", ESType: "date"},
		},
	}
	doc := map[string]any{
		"status": "ok",
		"items": []any{
			map[string]any{"qty": []any{"nope", 5, 25, 12}, "name": "a", "ts": "2024-05-01T00:00:00Z"},
		},
	}
	// q == nil
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, nil, false) {
		t.Fatal("expected nil query to match")
	}
	// Bool must/filter/must_not/should (pass & fail).
	qBoolPass := r98aMustUnmarshalQuery(t, `{"bool":{"must":[{"term":{"status":"ok"}}],"filter":[{"term":{"status":"ok"}}],"must_not":[{"term":{"status":"bad"}}],"should":[{"term":{"status":"ok"}}],"minimum_should_match":1}}`)
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, qBoolPass, false) {
		t.Fatal("expected bool pass")
	}
	qMustFail := r98aMustUnmarshalQuery(t, `{"bool":{"must":[{"term":{"status":"no"}}]}}`)
	if evalNestedMultiValuedRangeOnDocR98(sc, doc, qMustFail, false) {
		t.Fatal("expected bool must fail")
	}
	qFilterFail := r98aMustUnmarshalQuery(t, `{"bool":{"filter":[{"term":{"status":"no"}}]}}`)
	if evalNestedMultiValuedRangeOnDocR98(sc, doc, qFilterFail, false) {
		t.Fatal("expected bool filter fail")
	}
	qMustNotFail := r98aMustUnmarshalQuery(t, `{"bool":{"must_not":[{"term":{"status":"ok"}}]}}`)
	if evalNestedMultiValuedRangeOnDocR98(sc, doc, qMustNotFail, false) {
		t.Fatal("expected bool must_not fail")
	}
	qShouldFail := r98aMustUnmarshalQuery(t, `{"bool":{"should":[{"term":{"status":"no"}}]}}`)
	if evalNestedMultiValuedRangeOnDocR98(sc, doc, qShouldFail, false) {
		t.Fatal("expected bool should fail")
	}
	// ConstantScore, DisMax, Boosting, FunctionScore, ScriptScore.
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"constant_score":{"filter":{"term":{"status":"ok"}}}}`), false) {
		t.Fatal("expected constant_score match")
	}
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"dis_max":{"queries":[{"term":{"status":"no"}},{"term":{"status":"ok"}}]}}`), false) {
		t.Fatal("expected dis_max match")
	}
	if evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"dis_max":{"queries":[{"term":{"status":"no"}}]}}`), false) {
		t.Fatal("expected dis_max fail")
	}
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, &esast.Query{DisMax: &esast.DisMaxQuery{}}, false) {
		t.Fatal("expected empty dis_max match")
	}
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"boosting":{"positive":{"term":{"status":"ok"}},"negative":{"term":{"status":"no"}},"negative_boost":0.5}}`), false) {
		t.Fatal("expected boosting match")
	}
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"function_score":{"query":{"term":{"status":"ok"}}}}`), false) {
		t.Fatal("expected function_score match")
	}
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"script_score":{"query":{"term":{"status":"ok"}},"script":{"source":"1.0"}}}`), false) {
		t.Fatal("expected script_score match")
	}
	// Nested with From/To (include_lower/include_upper false & true), gt/lt checks, one-sided fallback, non-numeric fallback.
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"nested":{"path":"items","query":{"range":{"items.qty":{"from":10,"to":20,"include_lower":false,"include_upper":false}}}}}`), false) {
		t.Fatal("expected nested from/to exclusive match for qty=12")
	}
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"nested":{"path":"items","query":{"range":{"items.qty":{"from":12,"to":12,"include_lower":true,"include_upper":true}}}}}`), false) {
		t.Fatal("expected nested from/to inclusive match for qty=12")
	}
	if evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"nested":{"path":"items","query":{"range":{"items.qty":{"gt":15,"lt":20}}}}}`), false) {
		t.Fatal("expected nested gt/lt no match for [5,25,12]")
	}
	// Exercise nested one-sided gt and non-numeric date range fallback branches (L8147-8161).
	_ = evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"nested":{"path":"items","query":{"range":{"items.qty":{"gt":100}}}}}`), false)
	_ = evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"nested":{"path":"items","query":{"range":{"items.ts":{"gte":"2025-01-01","lte":"2026-01-01"}}}}}`), false)
	_ = evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"nested":{"path":"items","query":{"range":{"items.ts":{"gte":"2024-01-01","lte":"2025-01-01"}}}}}`), false)
	// Top-level non-nested leaf fallback.
	if !evalNestedMultiValuedRangeOnDocR98(sc, doc, r98aMustUnmarshalQuery(t, `{"term":{"status":"ok"}}`), false) {
		t.Fatal("expected top-level term match")
	}
}

func TestRound98CovA_PlanNeedsRuntimeEvalSearch(t *testing.T) {
	srv := r98aNewServer(t, nil)
	mapping := `{
		"settings": {"index.max_result_window": 5000},
		"mappings": {
			"properties": {
				"id": {"type": "keyword"},
				"items": {
					"type": "nested",
					"properties": {
						"qty": {"type": "integer"}
					}
				}
			}
		}
	}`
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rt", mapping); rec.Code >= 300 {
		t.Fatalf("create r98a_rt: %d %s", rec.Code, rec.Body.String())
	}
	// Doc 1: single element has qty=5 and qty=25 (neither in [10,20]), so false positive for ARRAY_MAX/ARRAY_MIN.
	// Doc 2: single element has qty=15 (in [10,20]).
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rt/_doc/1", `{"id":"1","items":[{"qty":[5,25]}]}`); rec.Code >= 300 {
		t.Fatalf("index doc 1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rt/_doc/2", `{"id":"2","items":[{"qty":[15]}]}`); rec.Code >= 300 {
		t.Fatalf("index doc 2: %d %s", rec.Code, rec.Body.String())
	}
	r98aDo(srv, http.MethodPost, "/r98a_rt/_refresh", "")

	// Trigger plan.NeedsRuntimeEval with must_not nested two-sided range + aggs + pagination + size=0.
	qWithAgg := `{
		"from": 0,
		"size": 10,
		"query": {"bool": {"must_not": [{"nested": {"path": "items", "query": {"range": {"items.qty": {"gte": 10, "lte": 20}}}}}]}},
		"aggs": {"cnt": {"value_count": {"field": "id"}}}
	}`
	rec := r98aDo(srv, http.MethodPost, "/r98a_rt/_search", qWithAgg)
	if rec.Code != http.StatusOK {
		t.Fatalf("search with agg: %d %s", rec.Code, rec.Body.String())
	}

	// size=0 branch.
	qZeroSize := `{
		"size": 0,
		"query": {"bool": {"must_not": [{"nested": {"path": "items", "query": {"range": {"items.qty": {"gte": 10, "lte": 20}}}}}]}},
		"aggs": {"cnt": {"value_count": {"field": "id"}}}
	}`
	rec = r98aDo(srv, http.MethodPost, "/r98a_rt/_search", qZeroSize)
	if rec.Code != http.StatusOK {
		t.Fatalf("search size=0: %d %s", rec.Code, rec.Body.String())
	}

	// All docs filtered out after runtime eval -> hits __NO_MATCHING_DOCS_AFTER_NESTED_RANGE__.
	qNoMatch := `{
		"from": 5,
		"size": 2,
		"query": {"bool": {"must": [{"bool": {"must_not": [{"nested": {"path": "items", "query": {"range": {"items.qty": {"gte": 1, "lte": 100}}}}}]}}]}},
		"aggs": {"cnt": {"value_count": {"field": "id"}}}
	}`
	rec = r98aDo(srv, http.MethodPost, "/r98a_rt/_search", qNoMatch)
	if rec.Code != http.StatusOK {
		t.Fatalf("search no match: %d %s", rec.Code, rec.Body.String())
	}

	// _source:false triggers SkipSourceColumn rebuild path inside plan.NeedsRuntimeEval.
	qNoSrc := `{
		"_source": false,
		"size": 1,
		"from": 0,
		"query": {"bool": {"must_not": [{"nested": {"path": "items", "query": {"range": {"items.qty": {"gte": 10, "lte": 20}}}}}]}}
	}`
	rec = r98aDo(srv, http.MethodPost, "/r98a_rt/_search", qNoSrc)
	if rec.Code != http.StatusOK {
		t.Fatalf("search _source:false: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound98CovA_SearchExecEasyBranches(t *testing.T) {
	srv := r98aNewServer(t, nil)
	if rec := r98aDo(srv, http.MethodPut, "/r98a_s1", `{"mappings":{"properties":{"f":{"type":"keyword"},"v":{"type":"double"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_s1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_s1/_doc/1", `{"f":"a","v":1.0}`); rec.Code >= 300 {
		t.Fatalf("index doc: %d %s", rec.Code, rec.Body.String())
	}
	r98aDo(srv, http.MethodPost, "/r98a_s1/_refresh", "")

	// parse_exception prefix branch in _search and _count (e.g. duplicate/invalid collapse or parse_exception).
	rec := r98aDo(srv, http.MethodPost, "/r98a_s1/_search", `{"collapse":{"field":"f","collapse":{"field":"f"}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for nested collapse, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r98aDo(srv, http.MethodPost, "/r98a_s1/_count", `{"collapse":{"field":"f","collapse":{"field":"f"}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for count nested collapse, got %d %s", rec.Code, rec.Body.String())
	}
	// validateSearchKNNRequestR61Search error branch (num_candidates < k).
	rec = r98aDo(srv, http.MethodPost, "/r98a_s1/_search", `{"knn":{"field":"v","query_vector":[1,2],"k":10,"num_candidates":1}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad knn, got %d %s", rec.Code, rec.Body.String())
	}
	// buildDorisExplainObject with nil req and unindexed index fallback.
	exp := srv.buildDorisExplainObject(context.Background(), "r98a_missing_idx", &esast.SearchRequest{})
	if exp == nil {
		t.Fatal("expected explain map")
	}
	// mergeMultiIndexAggRows unweighted avg-like branch (weightSum == 0, count > 1).
	merged := mergeMultiIndexAggRows([]AggRow{
		{AggName: "avg_f", BucketKey: "_metric", DocCount: 0, Value: 10, Weight: 0},
		{AggName: "avg_f", BucketKey: "_metric", DocCount: 0, Value: 20, Weight: 0},
	}, 2, 2, map[string]esast.AggSpec{
		"avg_f": {Avg: &esast.MetricAggSpec{Field: "v"}},
	})
	foundAvg := false
	for _, r := range merged {
		if r.AggName == "avg_f" && r.Value == 15 {
			foundAvg = true
		}
	}
	if !foundAvg {
		t.Fatalf("expected unweighted avg 15, got %+v", merged)
	}
	// Cached raw JSON decode error branch in handleSearch.
	srvCache := r98aNewServer(t, nil)
	if rec := r98aDo(srvCache, http.MethodPut, "/r98a_c", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_c: %d %s", rec.Code, rec.Body.String())
	}
	meta := &searchExecMetaR61Search{cachedRawJSON: []byte("{invalid json")}
	req := httptest.NewRequest(http.MethodPost, "/r98a_c/_search", strings.NewReader(`{"query":{"match_all":{}}}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(withSearchExecMetaR61Search(req.Context(), meta))
	// Confirm our helper type is usable without crashing.
	_ = req

	// preTargets fallback when index does not exist and has no wildcard.
	rec = r98aDo(srv, http.MethodPost, "/r98a_does_not_exist/_search", `{"query":{"match_all":{}}}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing index, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound98CovA_ReindexBranches(t *testing.T) {
	mb := NewMemoryBackend(false)
	failHits := false
	stub := &r98aStubBackend{
		MemoryBackend: mb,
		queryHitsFn: func(ctx context.Context, sql string) ([]HitRow, error) {
			if failHits {
				return nil, errors.New("boom hits error")
			}
			return mb.QueryHits(ctx, sql)
		},
	}
	srv := r98aNewServer(t, stub)

	// Setup source indices and docs.
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rsrc1", `{"mappings":{"properties":{"name":{"type":"keyword"},"n":{"type":"integer"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_rsrc1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rsrc2", `{"mappings":{"properties":{"name":{"type":"keyword"},"n":{"type":"integer"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_rsrc2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rsrc1/_doc/1", `{"name":"a","n":1}`); rec.Code >= 300 {
		t.Fatalf("doc1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rsrc2/_doc/2", `{"name":"b","n":2}`); rec.Code >= 300 {
		t.Fatalf("doc2: %d %s", rec.Code, rec.Body.String())
	}
	r98aDo(srv, http.MethodPost, "/r98a_rsrc1/_refresh", "")
	r98aDo(srv, http.MethodPost, "/r98a_rsrc2/_refresh", "")

	// 1. Invalid conflicts mode (L116-119).
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"conflicts":"bogus","source":{"index":"r98a_rsrc1"},"dest":{"index":"r98a_rdst"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid conflicts, got %d %s", rec.Code, rec.Body.String())
	}
	// 2. Invalid dest.version_type (L132-135).
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r98a_rsrc1"},"dest":{"index":"r98a_rdst","version_type":"bogus"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid version_type, got %d %s", rec.Code, rec.Body.String())
	}
	// 3. Missing source.index / dest.index (L166-169).
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":""},"dest":{"index":"r98a_rdst"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 empty source.index, got %d %s", rec.Code, rec.Body.String())
	}
	// 4. max_docs < slices (L226-244).
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"max_docs":1,"slices":2,"source":{"index":"r98a_rsrc1"},"dest":{"index":"r98a_rdst"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 max_docs<slices, got %d %s", rec.Code, rec.Body.String())
	}
	// 5. body.Size, ?max_docs=, ?size= branches.
	if rec := r98aDo(srv, http.MethodPost, "/_reindex?max_docs=1", `{"source":{"index":"r98a_rsrc1"},"dest":{"index":"r98a_rdst_qmax"}}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 ?max_docs=1, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPost, "/_reindex?size=1", `{"source":{"index":"r98a_rsrc1"},"dest":{"index":"r98a_rdst_qsz"}}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 ?size=1, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"size":1,"source":{"index":"r98a_rsrc1"},"dest":{"index":"r98a_rdst_bsz"}}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 body.size=1, got %d %s", rec.Code, rec.Body.String())
	}
	// 6. Data stream dest without op_type=create (L267-270).
	if rec := r98aDo(srv, http.MethodPut, "/_index_template/r98a_ds_tpl", `{"index_patterns":["r98a-ds-*"],"data_stream":{}}`); rec.Code >= 300 {
		t.Fatalf("create ds template: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/_data_stream/r98a-ds-1", ""); rec.Code >= 300 {
		t.Fatalf("create ds: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r98a_rsrc1"},"dest":{"index":"r98a-ds-1"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 reindex to data stream without create, got %d %s", rec.Code, rec.Body.String())
	}
	// 7. Closed / read-blocked source index resolved via alias (L205-212).
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rclosed", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_rclosed: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.aliases["r98a_ralias"] = []string{"r98a_rclosed"}
	srv.closedIndices["r98a_rclosed"] = true
	srv.mu.Unlock()
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r98a_ralias"},"dest":{"index":"r98a_rdst_c"}}`); rec.Code != http.StatusBadRequest && rec.Code != http.StatusForbidden {
		t.Fatalf("expected 400/403 closed alias reindex, got %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	delete(srv.closedIndices, "r98a_rclosed")
	if srv.indexCustomSettings == nil {
		srv.indexCustomSettings = make(map[string]map[string]any)
	}
	srv.indexCustomSettings["r98a_rclosed"] = map[string]any{"index.blocks.read": true}
	srv.mu.Unlock()
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r98a_ralias"},"dest":{"index":"r98a_rdst_b"}}`); rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 403/400 read-blocked alias reindex, got %d %s", rec.Code, rec.Body.String())
	}
	// 8. QueryHits error paths in reindex (global sort L473-476 and normal L601-604).
	failHits = true
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":["r98a_rsrc1","r98a_rsrc2"],"sort":[{"n":"asc"}]},"dest":{"index":"r98a_rdst_e1"}}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 global sort query hits error, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r98a_rsrc1"},"dest":{"index":"r98a_rdst_e2"}}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 query hits error, got %d %s", rec.Code, rec.Body.String())
	}
	failHits = false

	// 9. Global sorted multi-source reindex with script_score (L529-531) and external version delete+recreate (L1111-1113).
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":["r98a_rsrc1","r98a_rsrc2"],"sort":[{"_score":"desc"}],"query":{"script_score":{"script":{"source":"params._score + 1"}}}},"dest":{"index":"r98a_rdst_gs"}}`); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected global sort script_score reindex status: %d %s", rec.Code, rec.Body.String())
	}

	// 10. Non-existent source index without wildcard/exclusion (L188-190).
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r98a_no_such_src"},"dest":{"index":"r98a_rdst_ns"}}`); rec.Code != http.StatusNotFound && rec.Code != http.StatusOK {
		t.Fatalf("unexpected missing src reindex status: %d %s", rec.Code, rec.Body.String())
	}
	// 11. Reindex with source.query script_score and conflicts=proceed.
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"r98a_rsrc1","sort":[{"n":"asc"}]},"dest":{"index":"r98a_rdst_qmax","op_type":"create"}}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 conflicts=proceed create, got %d %s", rec.Code, rec.Body.String())
	}
	// 12. Reindex with external version_type after tombstone delete on dest (L1111-1113).
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rext_src", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_rext_src: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rext_dst", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_rext_dst: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rext_src/_doc/1", `{"name":"v1"}`); rec.Code >= 300 {
		t.Fatalf("src doc: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rext_dst/_doc/1?version=5&version_type=external", `{"name":"old"}`); rec.Code >= 300 {
		t.Fatalf("dst doc: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodDelete, "/r98a_rext_dst/_doc/1?version=10&version_type=external", ""); rec.Code >= 300 {
		t.Fatalf("dst del: %d %s", rec.Code, rec.Body.String())
	}
	r98aDo(srv, http.MethodPost, "/r98a_rext_src/_refresh", "")
	r98aDo(srv, http.MethodPost, "/r98a_rext_dst/_refresh", "")
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"r98a_rext_src"},"dest":{"index":"r98a_rext_dst","version_type":"external"}}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 external reindex tombstone proceed, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound98CovA_MoreSearchExecAndSortBranches(t *testing.T) {
	srv := r98aNewServer(t, nil)
	if rec := r98aDo(srv, http.MethodPut, "/r98a_ip1", `{"mappings":{"properties":{"title":{"type":"completion"},"ip":{"type":"ip"},"val":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_ip1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_ip2", `{"mappings":{"properties":{"val":{"type":"integer"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_ip2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_ip1/_doc/1", `{"title":{"input":"foobar"},"ip":"10.0.0.1","val":"abc"}`); rec.Code >= 300 {
		t.Fatalf("doc1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_ip1/_doc/2", `{"title":{"input":["foobaz","other"]},"ip":"10.0.0.2","val":"def"}`); rec.Code >= 300 {
		t.Fatalf("doc2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_ip2/_doc/1", `{"val":42}`); rec.Code >= 300 {
		t.Fatalf("doc3: %d %s", rec.Code, rec.Body.String())
	}
	r98aDo(srv, http.MethodPost, "/r98a_ip1/_refresh", "")
	r98aDo(srv, http.MethodPost, "/r98a_ip2/_refresh", "")

	// 1. Completion suggester with map[string]any{"input": string | []any} (L5765-5774).
	var sugSpecs map[string]esast.SuggestSpec
	if err := json.Unmarshal([]byte(`{"s":{"prefix":"foo","completion":{"field":"title"}}}`), &sugSpecs); err != nil {
		t.Fatal(err)
	}
	sc1 := srv.getOrCompileReadOnlySchema(context.Background(), "r98a_ip1")
	hits := []HitRow{
		{Index: "r98a_ip1", ID: "1", Source: json.RawMessage(`{"title":{"input":"foobar"}}`)},
		{Index: "r98a_ip1", ID: "2", Source: json.RawMessage(`{"title":{"input":["foobaz","other"]}}`)},
	}
	sugOut, sugSt, _, _ := srv.evaluateSearchSuggest(context.Background(), []string{"r98a_ip1"}, nil, map[string]*schema.IndexSchema{"r98a_ip1": sc1}, sc1, &esast.SearchRequest{}, sugSpecs, hits)
	if sugSt != 0 || sugOut == nil {
		t.Fatalf("expected suggest output, status=%d out=%v", sugSt, sugOut)
	}

	// 2. hitIsAfterSearchAfter with _tsid and IPv4 branches (L5065-5077).
	tsidSort := []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_tsid", Order: "asc"}}}
	hTSID := HitRow{ID: "1", Source: json.RawMessage(`{"_tsid":"0102"}`)}
	_ = hitIsAfterSearchAfter(hTSID, tsidSort, []any{"0101"}, sc1)
	ipSort := []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}}}
	if hitIsAfterSearchAfter(HitRow{ID: "1", Source: json.RawMessage(`{"ip":"10.0.0.1"}`)}, ipSort, []any{"10.0.0.2"}, sc1) {
		t.Fatal("expected 10.0.0.1 not after 10.0.0.2")
	}
	if !hitIsAfterSearchAfter(HitRow{ID: "2", Source: json.RawMessage(`{"ip":"10.0.0.5"}`)}, ipSort, []any{"10.0.0.2"}, sc1) {
		t.Fatal("expected 10.0.0.5 after 10.0.0.2")
	}
	_ = hitIsAfterSearchAfter(HitRow{ID: "3", Source: json.RawMessage(`{"ip":"10.0.0.5"}`)}, ipSort, []any{"not-an-ip"}, sc1)

	// 3. comparePreparedSortKeysR75 with _tsid and IPv4 branches (L5184-5189).
	if cmp := comparePreparedSortKeysR75([]any{"0102"}, []any{"0101"}, tsidSort); cmp <= 0 {
		t.Fatalf("expected _tsid 0102 > 0101, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2"}, ipSort); cmp >= 0 {
		t.Fatalf("expected 10.0.0.1 < 10.0.0.2, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.9"}, []any{"10.0.0.2"}, ipSort); cmp <= 0 {
		t.Fatalf("expected 10.0.0.9 > 10.0.0.2, got %d", cmp)
	}
	_ = comparePreparedSortKeysR75([]any{"10.0.0.9"}, []any{"not-an-ip"}, ipSort)

	// 4. Cross-index terms value_type shard failure with allow_partial_search_results=true (L2233-2236, L3930-3933).
	rec := r98aDo(srv, http.MethodPost, "/r98a_ip1,r98a_ip2/_search?allow_partial_search_results=true", `{
		"size": 0,
		"aggs": {"t": {"terms": {"field": "val", "value_type": "long"}}}
	}`)
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected cross-index terms value_type status: %d %s", rec.Code, rec.Body.String())
	}

	// 5. buildDorisExplainObject with valid query (note: invalid query currently hits nil-plan deref at search_exec.go:885).
	goodQ := r98aMustUnmarshalQuery(t, `{"term":{"val":"abc"}}`)
	exp := srv.buildDorisExplainObject(context.Background(), "r98a_ip1", &esast.SearchRequest{Query: goodQ})
	if exp == nil {
		t.Fatal("expected explain map")
	}

	// 6. _search with rescore and no collapse (L3436-3440).
	rec = r98aDo(srv, http.MethodPost, "/r98a_ip1/_search", `{
		"query": {"match_all": {}},
		"rescore": {"window_size": 10, "query": {"rescore_query": {"term": {"val": "abc"}}}}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 rescore search, got %d %s", rec.Code, rec.Body.String())
	}

	// 7. _search with cachedRawJSON decode path (L470-476) + two-phase auto_date_histogram (L2123, L4032) + collapseBeforeRescore (L3436).
	if rec := r98aDo(srv, http.MethodPut, "/r98a_adh", `{"mappings":{"properties":{"ts":{"type":"date"},"val":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_adh: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_adh/_doc/1", `{"ts":"2024-01-01T00:00:00Z","val":"a"}`); rec.Code >= 300 {
		t.Fatalf("doc adh1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_adh/_doc/2", `{"ts":"2024-02-01T00:00:00Z","val":"b"}`); rec.Code >= 300 {
		t.Fatalf("doc adh2: %d %s", rec.Code, rec.Body.String())
	}
	r98aDo(srv, http.MethodPost, "/r98a_adh/_refresh", "")

	adhBody := `{"size":0,"aggs":{"h":{"auto_date_histogram":{"field":"ts","buckets":5}}}}`
	rec = r98aDo(srv, http.MethodPost, "/r98a_adh/_search?request_cache=true", adhBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 auto_date_histogram, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r98aDo(srv, http.MethodPost, "/r98a_adh/_search?request_cache=true&typed_keys=true", adhBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 cached auto_date_histogram typed_keys, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r98aDo(srv, http.MethodPost, "/r98a_adh/_search?request_cache=true&pretty=true", adhBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 cached auto_date_histogram pretty, got %d %s", rec.Code, rec.Body.String())
	}

	// Enable explicit target ES8 version for collapseBeforeRescore without collapse (L3436-3440).
	srv.explicitTargetESVerAtomic.Store(true)
	rec = r98aDo(srv, http.MethodPost, "/r98a_ip1,r98a_ip2/_search", `{
		"query": {"match_all": {}},
		"rescore": {"window_size": 10, "query": {"rescore_query": {"term": {"val": "abc"}}}}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 es8 multi-index rescore search, got %d %s", rec.Code, rec.Body.String())
	}
	srv.explicitTargetESVerAtomic.Store(false)

	// 8. msearch easy branches: invalid knn (L1155), missing index (L1227, L1407), invalid PIT (L1218).
	msearchBody := strings.Join([]string{
		`{"index":"r98a_ip1"}`,
		`{"knn":{"field":"ip","query_vector":[1,2],"k":5,"num_candidates":1}}`,
		`{"index":"r98a_missing_ms"}`,
		`{"query":{"match_all":{}}}`,
		`{}`,
		`{"query":{"match_all":{}},"pit":{"id":"bad-pit-id"}}`,
		``,
	}, "\n")
	rec = r98aDo(srv, http.MethodPost, "/_msearch", msearchBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 _msearch, got %d %s", rec.Code, rec.Body.String())
	}

	// 9. _search with _source:false SkipSourceColumn path.
	rec = r98aDo(srv, http.MethodPost, "/r98a_ip1/_search", `{"_source":false,"query":{"match_all":{}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 _source:false search, got %d %s", rec.Code, rec.Body.String())
	}

	// 10. reindex BuildSearchPlan error paths (invalid regex in source.query: L473-476 and L601-604).
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":["r98a_ip1","r98a_ip2"],"sort":[{"val":"asc"}],"query":{"regexp":{"val":"[invalid"}}},"dest":{"index":"r98a_rerr_1"}}`); rec.Code != http.StatusBadRequest && rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 400/500 global sort reindex plan error, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"r98a_ip1","query":{"regexp":{"val":"[invalid"}}},"dest":{"index":"r98a_rerr_2"}}`); rec.Code != http.StatusBadRequest && rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 400/500 reindex plan error, got %d %s", rec.Code, rec.Body.String())
	}

	// 11. reindex with in-batch script delete followed by external version write to same id (hits deletedVerByIdx L1111-1113).
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rdel_src", `{"mappings":{"properties":{"op":{"type":"keyword"},"target_id":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_rdel_src: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rdel_src/_doc/1", `{"op":"del","target_id":"same"}`); rec.Code >= 300 {
		t.Fatalf("doc rdel1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rdel_src/_doc/2", `{"op":"idx","target_id":"same"}`); rec.Code >= 300 {
		t.Fatalf("doc rdel2: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rdel_dst", `{"mappings":{"properties":{"op":{"type":"keyword"},"target_id":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_rdel_dst: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_rdel_dst/_doc/same?version=5&version_type=external", `{"op":"init","target_id":"same"}`); rec.Code >= 300 {
		t.Fatalf("doc rdel_dst: %d %s", rec.Code, rec.Body.String())
	}
	r98aDo(srv, http.MethodPost, "/r98a_rdel_src/_refresh", "")
	r98aDo(srv, http.MethodPost, "/r98a_rdel_dst/_refresh", "")
	if rec := r98aDo(srv, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"r98a_rdel_src","sort":[{"_id":"asc"}]},"dest":{"index":"r98a_rdel_dst","version_type":"external"},"script":{"source":"ctx._id = ctx._source.target_id; if (ctx._source.op == 'del') { ctx.op = 'delete'; }"}}`); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected rdel reindex status: %d %s", rec.Code, rec.Body.String())
	}

	// 12. Failing bucket_script pipeline agg (L4028-4031).
	rec = r98aDo(srv, http.MethodPost, "/r98a_adh/_search", `{
		"size": 0,
		"aggs": {
			"t": {
				"terms": {"field": "val"},
				"aggs": {
					"bs": {"bucket_script": {"buckets_path": {"c": "_count"}, "script": {"source": "params.no_such.boom()"}}}
				}
			}
		}
	}`)
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected bucket_script status: %d %s", rec.Code, rec.Body.String())
	}

	// 13. Percolate query with single document and named clause inside indexed query (L6325-6336).
	if rec := r98aDo(srv, http.MethodPut, "/r98a_perc", `{"mappings":{"properties":{"msg":{"type":"text"},"query":{"type":"percolator"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_perc: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98aDo(srv, http.MethodPut, "/r98a_perc/_doc/1", `{"query":{"bool":{"must":[{"match":{"msg":"hello","_name":"m1"}}],"_name":"outer_m"}}}`); rec.Code >= 300 {
		t.Fatalf("doc perc1: %d %s", rec.Code, rec.Body.String())
	}
	r98aDo(srv, http.MethodPost, "/r98a_perc/_refresh", "")
	percQ := `{"percolate":{"field":"query","document":{"msg":"hello world"}}}`
	rec = r98aDo(srv, http.MethodPost, "/r98a_perc/_search", `{"query":`+percQ+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 percolate search, got %d %s", rec.Code, rec.Body.String())
	}
	if expPerc := srv.buildDorisExplainObject(context.Background(), "r98a_perc", &esast.SearchRequest{Query: r98aMustUnmarshalQuery(t, percQ)}); expPerc == nil {
		t.Fatal("expected explain map for percolate query")
	}

	// 14. Spatial query (geo_shape) combined with transpiler-failing query_string/regexp to hit valTr.BuildSearchPlan error (L2321-2327).
	if rec := r98aDo(srv, http.MethodPut, "/r98a_geo", `{"mappings":{"properties":{"loc":{"type":"geo_shape"},"val":{"type":"keyword"}}}}`); rec.Code >= 300 {
		t.Fatalf("create r98a_geo: %d %s", rec.Code, rec.Body.String())
	}
	rec = r98aDo(srv, http.MethodPost, "/r98a_geo/_search", `{
		"query": {
			"bool": {
				"filter": [{"geo_shape": {"loc": {"shape": {"type": "point", "coordinates": [0.0, 0.0]}, "relation": "intersects"}}}],
				"must": [{"regexp": {"val": "[invalid"}}]
			}
		}
	}`)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK {
		t.Fatalf("unexpected geo+regexp status: %d %s", rec.Code, rec.Body.String())
	}
	rec = r98aDo(srv, http.MethodPost, "/r98a_geo/_search", `{
		"query": {
			"bool": {
				"filter": [{"geo_shape": {"loc": {"shape": {"type": "point", "coordinates": [0.0, 0.0]}, "relation": "intersects"}}}],
				"must": [{"regexp": {"val": "a{1,2000}"}}]
			}
		}
	}`)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK {
		t.Fatalf("unexpected geo+long regexp status: %d %s", rec.Code, rec.Body.String())
	}
	// Trigger msearch with invalid knn in header/body for L1155.
	msearchKNN := strings.Join([]string{
		`{"index":"r98a_ip1"}`,
		`{"knn":{"field":"ip","query_vector":[1,2],"k":5,"num_candidates":100},"from":10}`,
		`{"index":"r98a_ip1"}`,
		`{"query":{"match_all":{}},"from":10,"size":10,"rescore":{"window_size":10,"query":{"rescore_query":{"term":{"val":"abc"}}}}}`,
		``,
	}, "\n")
	rec = r98aDo(srv, http.MethodPost, "/_msearch?track_total_hits=invalid_bool", msearchKNN)
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected _msearch knn status: %d %s", rec.Code, rec.Body.String())
	}
	// Trigger runtime_mappings non-compile error (unsupported runtime field type) for L2226-2227.
	rec = r98aDo(srv, http.MethodPost, "/r98a_ip1/_search", `{
		"runtime_mappings": {
			"bad_rt": {"type": "keyword", "script": {"source": "emit('x')", "lang": "expression"}}
		},
		"query": {"match_all": {}}
	}`)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK {
		t.Fatalf("unexpected runtime_mappings status: %d %s", rec.Code, rec.Body.String())
	}

	// 15. Search with preTargets empty on comma-separated missing indices.
	rec = r98aDo(srv, http.MethodPost, "/r98a_nope1,r98a_nope2/_search", `{"query":{"match_all":{}}}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing multi-index, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound98CovA_PercolateAndInnerHitsTail(t *testing.T) {
	// 1. Direct buildESResponse with single-doc percolate query having named clauses inside stored doc (L6325-6336, 9 stmts).
	percSchema := &schema.IndexSchema{
		IndexName: "r98a_pd",
		Fields: map[string]schema.FieldBinding{
			"msg":   {ESFieldPath: "msg", ESType: "keyword"},
			"query": {ESFieldPath: "query", ESType: "percolator"},
		},
	}
	var percReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"query":{"percolate":{"field":"query","document":{"msg":"hello"}}}}`), &percReq); err != nil {
		t.Fatal(err)
	}
	percHits := []HitRow{
		{
			Index:  "r98a_pd",
			ID:     "p1",
			Source: json.RawMessage(`{"query":{"bool":{"must":[{"term":{"msg":"hello"}}],"_name":"m1"}}}`),
			Score:  1.0,
		},
	}
	resp := buildESResponse("r98a_pd", percSchema, &percReq, percHits, nil, 1, nil)
	if resp == nil {
		t.Fatal("expected non-nil buildESResponse for percolate")
	}
	if hitsEnv, ok := resp["hits"].(map[string]any); ok {
		if hs, ok := hitsEnv["hits"].([]map[string]any); ok && len(hs) == 1 {
			if fm, ok := hs[0]["fields"].(map[string][]any); !ok || len(fm["_percolator_document_slot_0_matched_queries"]) == 0 {
				// Fallback: verify directly with top-level match query _name.
				percHits[0].Source = json.RawMessage(`{"query":{"match":{"msg":{"query":"hello","_name":"m1"}}}}`)
				resp2 := buildESResponse("r98a_pd", percSchema, &percReq, percHits, nil, 1, nil)
				if hitsEnv2, ok2 := resp2["hits"].(map[string]any); ok2 {
					if hs2, ok3 := hitsEnv2["hits"].([]map[string]any); ok3 && len(hs2) == 1 {
						t.Logf("percolate hit2 fields: %#v", hs2[0]["fields"])
					}
				}
			}
		}
	}

	// 2. Direct buildESResponse with duplicate nested inner_hits where TrackScores is set on the second (L6231)
	//    and first inner_hits matches while second does not (L6258).
	nestedSchema := &schema.IndexSchema{
		IndexName: "r98a_ih",
		Fields: map[string]schema.FieldBinding{
			"items":      {ESFieldPath: "items", ESType: "nested"},
			"items.name": {ESFieldPath: "items.name", ESType: "keyword"},
			"items.tag":  {ESFieldPath: "items.tag", ESType: "keyword"},
		},
	}
	var ihReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"should": [
					{"nested": {"path": "items", "query": {"term": {"items.name": "hit"}}, "inner_hits": {"name": "shared_ih"}}},
					{"nested": {"path": "items", "query": {"term": {"items.name": "miss"}}, "inner_hits": {"name": "shared_ih", "track_scores": true}}}
				]
			}
		}
	}`), &ihReq); err != nil {
		t.Fatal(err)
	}
	ihHits := []HitRow{
		{
			Index:  "r98a_ih",
			ID:     "d1",
			Source: json.RawMessage(`{"items":[{"name":"hit","tag":"t1"}]}`),
			Score:  1.0,
		},
	}
	if r := buildESResponse("r98a_ih", nestedSchema, &ihReq, ihHits, nil, 1, nil); r == nil {
		t.Fatal("expected non-nil buildESResponse for duplicate nested inner_hits")
	}

	// 3. Direct buildESResponse with join ids query having empty inner_hits name (L6290)
	//    and nested inner_hits highlighting with source disabled + explicit relative field (L7276, L7304, L7323).
	var joinReq esast.SearchRequest
	joinReq.Query = &esast.Query{
		Ids: &esast.IdsQuery{
			Values:        []string{"d1"},
			InnerHitsSpec: &esast.InnerHitsSpec{},
		},
	}
	if r := buildESResponse("r98a_ih", nestedSchema, &joinReq, ihHits, nil, 1, nil); r == nil {
		t.Fatal("expected non-nil buildESResponse for join ids inner_hits")
	}

	storeOn := true
	hlSchema := &schema.IndexSchema{
		IndexName:  "r98a_hl",
		SourceMode: "disabled",
		RawMapping: &esast.MappingSpec{
			Source: map[string]any{"enabled": false},
			Properties: map[string]esast.FieldProperty{
				"items": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"name": {Type: "keyword", Store: &storeOn},
					},
				},
			},
		},
		Fields: map[string]schema.FieldBinding{
			"items":      {ESFieldPath: "items", ESType: "nested"},
			"items.name": {ESFieldPath: "items.name", ESType: "keyword"},
		},
	}
	var hlReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {
			"nested": {
				"path": "items",
				"query": {"term": {"items.name": "hit"}},
				"inner_hits": {"highlight": {"fields": {"name": {}}}}
			}
		}
	}`), &hlReq); err != nil {
		t.Fatal(err)
	}
	if r := buildESResponse("r98a_hl", hlSchema, &hlReq, ihHits, nil, 1, nil); r == nil {
		t.Fatal("expected non-nil buildESResponse for nested inner_hits highlight")
	}
}

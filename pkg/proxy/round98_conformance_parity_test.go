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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound98_MultiIndexWeightedAvgAndCardinality(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	for _, idx := range []string{"r98_mi_a", "r98_mi_b"} {
		if st, _ := r98DoReq(t, srv, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"user":{"type":"keyword"},"score":{"type":"double"},"w":{"type":"double"}}}}`, nil); st != http.StatusOK {
			t.Fatalf("create %s: %d", idx, st)
		}
	}
	_, _ = r98DoReq(t, srv, http.MethodPut, "/r98_mi_a/_doc/1?refresh=true", `{"user":"u1","score":10,"w":1}`, nil)
	_, _ = r98DoReq(t, srv, http.MethodPut, "/r98_mi_a/_doc/2?refresh=true", `{"user":"u2","score":20,"w":3}`, nil)
	_, _ = r98DoReq(t, srv, http.MethodPut, "/r98_mi_b/_doc/1?refresh=true", `{"user":"u2","score":100,"w":1}`, nil)
	_, _ = r98DoReq(t, srv, http.MethodPut, "/r98_mi_b/_doc/2?refresh=true", `{"user":"u3","score":0,"w":5}`, nil)

	// Pooled weighted_avg = (10*1 + 20*3 + 100*1 + 0*5) / (1 + 3 + 1 + 5) = 170 / 10 = 17.0
	// Exact union cardinality = |{u1, u2, u3}| = 3
	st, resp := r98DoReq(t, srv, http.MethodPost, "/r98_mi_a,r98_mi_b/_search", `{
		"size": 10,
		"aggs": {
			"wa": {"weighted_avg": {"value": {"field": "score"}, "weight": {"field": "w"}}},
			"uniq": {"cardinality": {"field": "user"}}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("search failed: %d %#v", st, resp)
	}
	aggs := resp["aggregations"].(map[string]any)
	waVal, _ := aggs["wa"].(map[string]any)["value"].(float64)
	if math.Abs(waVal-17.0) > 1e-6 {
		t.Fatalf("expected pooled weighted_avg 17.0, got %v", waVal)
	}
	uniqVal, _ := aggs["uniq"].(map[string]any)["value"].(float64)
	if uniqVal != 3.0 {
		t.Fatalf("expected cross-index cardinality 3, got %v", uniqVal)
	}
}

func TestRound98_CalendarRateExactRatioAndPerBucketDuration(t *testing.T) {
	// month -> year = 12.0 exact
	aggs := map[string]esast.AggSpec{
		"over_time": {
			DateHistogram: &esast.DateHistogramAggSpec{
				Field:            "ts",
				CalendarInterval: "month",
			},
			Aggs: map[string]esast.AggSpec{
				"per_year": {Rate: &esast.RateAggSpec{Unit: "year"}},
				"per_day":  {Rate: &esast.RateAggSpec{Unit: "day"}},
			},
		},
	}
	bucketsByAgg := map[string][]AggRow{
		"over_time.per_year": {
			{AggName: "over_time.per_year", BucketKey: "2024-01-01T00:00:00Z", Value: 5},
			{AggName: "over_time.per_year", BucketKey: "2024-02-01T00:00:00Z", Value: 2},
		},
		"over_time.per_day": {
			{AggName: "over_time.per_day", BucketKey: "2024-01-01T00:00:00Z", Value: 31},
			{AggName: "over_time.per_day", BucketKey: "2024-02-01T00:00:00Z", Value: 29},
		},
	}
	preScaleRateAggRows(aggs, "", nil, bucketsByAgg, nil)
	if math.Abs(bucketsByAgg["over_time.per_year"][0].Value-60.0) > 1e-6 || math.Abs(bucketsByAgg["over_time.per_year"][1].Value-24.0) > 1e-6 {
		t.Fatalf("expected month->year exact 12.0x scaling, got %#v", bucketsByAgg["over_time.per_year"])
	}
	if math.Abs(bucketsByAgg["over_time.per_day"][0].Value-1.0) > 1e-6 {
		t.Fatalf("expected Jan 2024 (31 days) rate=1.0/day, got %v", bucketsByAgg["over_time.per_day"][0].Value)
	}
	if math.Abs(bucketsByAgg["over_time.per_day"][1].Value-1.0) > 1e-6 {
		t.Fatalf("expected Feb 2024 (29 leap days) rate=1.0/day, got %v", bucketsByAgg["over_time.per_day"][1].Value)
	}
}

func TestRound98_ESQLAndSQLIntegerDivision(t *testing.T) {
	if got := evalESQLArith("/", int64(7), int64(2)); got != int64(3) {
		t.Fatalf("expected ES|QL 7/2 == int64(3), got %#v (%T)", got, got)
	}
	if got := evalESQLArith("/", int64(7), int64(0)); got != nil {
		t.Fatalf("expected ES|QL 7/0 == nil, got %#v", got)
	}
	if got := evalESQLArith("/", int64(math.MinInt64), int64(-1)); got != nil {
		t.Fatalf("expected ES|QL MinInt64/-1 == nil, got %#v", got)
	}
	if got := evalESQLArith("/", float64(7), float64(2)); got != 3.5 {
		t.Fatalf("expected ES|QL 7.0/2.0 == 3.5, got %#v", got)
	}
}

func TestRound98_DateDiffAndDateExtractExtendedUnits(t *testing.T) {
	check := func(name string, args []any, want int64) {
		t.Helper()
		got, ok := evalESQLFuncRound57(name, args)
		if !ok || got != want {
			t.Fatalf("%s(%v) = %#v (%v), want %d", name, args, got, ok, want)
		}
	}
	check("DATE_DIFF", []any{"quarter", "2024-01-01T00:00:00Z", "2024-10-01T00:00:00Z"}, 3)
	check("DATE_DIFF", []any{"M", "2024-01-01T00:00:00Z", "2024-04-01T00:00:00Z"}, 3)
	check("DATE_DIFF", []any{"m", "2024-01-01T00:00:00Z", "2024-01-01T01:30:00Z"}, 90)
	check("DATE_DIFF", []any{"microsecond", "2024-01-01T00:00:00.000000Z", "2024-01-01T00:00:01.000250Z"}, 1_000_250)
	check("DATE_DIFF", []any{"nanosecond", "2024-01-01T00:00:00.000000000Z", "2024-01-01T00:00:00.000000500Z"}, 500)
	check("DATE_DIFF", []any{"yyyy", "2020-01-01T00:00:00Z", "2024-01-01T00:00:00Z"}, 4)
	// Overflowing nanosecond span must return nil without panicking.
	got, ok := evalESQLFuncRound57("DATE_DIFF", []any{"ns", "1900-01-01T00:00:00Z", "2300-01-01T00:00:00Z"})
	if !ok || got != nil {
		t.Fatalf("expected nil on overflowing DATE_DIFF ns, got %#v (%v)", got, ok)
	}
	check("DATE_EXTRACT", []any{"quarter", "2024-08-15T12:00:00.123456789Z"}, 3)
	check("DATE_EXTRACT", []any{"week_of_weekyear", "2024-01-04T00:00:00Z"}, 1)
	check("DATE_EXTRACT", []any{"microsecond", "2024-08-15T12:00:00.123456789Z"}, 123456)
	check("DATE_EXTRACT", []any{"nanosecond", "2024-08-15T12:00:00.123456789Z"}, 123456789)
	_ = json.Marshal
}

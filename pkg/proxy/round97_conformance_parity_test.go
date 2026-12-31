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
	"math"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound97_ConfP01_RLikeAnchoredPushdown(t *testing.T) {
	colTypes := map[string]string{"host": "keyword"}
	q, ok := buildRegexDSLPredicateR77("host", "prod", false, colTypes)
	if !ok {
		t.Fatal("expected RLIKE pushdown ok")
	}
	val := q.(map[string]any)["regexp"].(map[string]any)["host"].(map[string]any)["value"].(string)
	if val != "prod" {
		t.Fatalf("expected anchored pattern 'prod', got %q", val)
	}
	qAlt, ok := buildRegexDSLPredicateR77("host", "foo|bar", false, colTypes)
	if !ok {
		t.Fatal("expected alternation RLIKE pushdown ok")
	}
	valAlt := qAlt.(map[string]any)["regexp"].(map[string]any)["host"].(map[string]any)["value"].(string)
	if valAlt != "foo|bar" {
		t.Fatalf("expected anchored alternation 'foo|bar', got %q", valAlt)
	}
}

func TestRound97_ConfP1_FunctionScoreWeightedAvgAndUnmatchedFunctionsAndDecay(t *testing.T) {
	idxSchema := schema.CompileIndexSchema("db", "idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"price": {Type: "double"},
			"tag":   {Type: "keyword"},
		},
	})
	w1, w2 := 1.0, 3.0
	boost := 2.0
	maxBoost := 1.5
	qAvg := &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			ScoreMode: "avg",
			BoostMode: "replace",
			Functions: []esast.ScoreFunctionSpec{
				{Weight: &w1, Filter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "a"}}}},
				{Weight: &w2, Filter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "a"}}}},
			},
		},
	}
	docMatch := map[string]any{"tag": "a", "price": 100.0}
	// Weighted avg: (1*1 + 3*1) / (1 + 3) = 4/4 = 1.0 (not (1+3)/2 = 2.0).
	sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, docMatch, qAvg, 5.0)
	if math.Abs(sc-1.0) > 1e-6 {
		t.Fatalf("expected weighted avg score 1.0, got %v", sc)
	}
	// Unmatched functions: return baseScore * boost (skip boost_mode & max_boost).
	qUnmatched := &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			ScoreMode: "sum",
			BoostMode: "replace",
			MaxBoost:  &maxBoost,
			Boost:     &boost,
			Functions: []esast.ScoreFunctionSpec{
				{Weight: &w2, Filter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "nomatch"}}}},
			},
		},
	}
	scUn := evalQueryScriptScoreOnDocWithSchema(idxSchema, docMatch, qUnmatched, 5.0)
	if math.Abs(scUn-10.0) > 1e-6 {
		t.Fatalf("expected unmatched functions score baseScore*boost=10.0, got %v", scUn)
	}
	scErr, err := evalRuntimeSearchScoreWithErrorWithServerR77(nil, idxSchema, docMatch, qUnmatched, 5.0)
	if err != nil || math.Abs(scErr-10.0) > 1e-6 {
		t.Fatalf("expected runtime score 10.0 err=nil, got %v err=%v", scErr, err)
	}

	// Gauss decay branch in evalRuntimeSearchScoreWithErrorWithServerR77.
	qGauss := &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			BoostMode: "replace",
			Gauss:     &esast.DecayFunctionSpec{Field: "price", Origin: 100.0, Scale: 10.0},
		},
	}
	gSc, err := evalRuntimeSearchScoreWithErrorWithServerR77(nil, idxSchema, docMatch, qGauss, 1.0)
	if err != nil || math.Abs(gSc-1.0) > 1e-6 {
		t.Fatalf("expected gauss decay at origin = 1.0, got %v err=%v", gSc, err)
	}
}

func TestRound97_ConfP1_DatelinePolygon_DSTDateHistogram_IPv6_SQLCastAndRegex(t *testing.T) {
	// Conf-P1-6: dateline-crossing polygon contains point at (0, -179).
	outer := [][2]float64{{-5, 175}, {5, 175}, {5, -175}, {-5, -175}}
	if !pointInPolygonGeoR97(0, -179, outer, nil, true, true) {
		t.Fatal("expected point (0, -179) inside dateline-crossing polygon")
	}
	if pointInPolygonGeoR97(0, 0, outer, nil, true, true) {
		t.Fatal("expected point (0, 0) outside dateline-crossing polygon")
	}
	// Non-wrapping box cannot contain dateline-crossing polygon.
	pg := parsedGeomR64{kind: geomPolygonR64, outer: outer, crossesDateline: true}
	if geomBoxContainsGeomGeoR94(pg, 10, -180, -10, 0, true) {
		t.Fatal("expected non-full-globe box not to contain dateline-crossing polygon")
	}

	// Conf-P1-7: distinct fall-back DST repeated hours in America/New_York (2024-11-03 01:xx EDT vs EST).
	ny, err := time.LoadLocation("America/New_York")
	if err == nil {
		edt := time.Date(2024, 11, 3, 5, 30, 0, 0, time.UTC).UnixMilli() // 01:30 EDT (-04:00)
		est := time.Date(2024, 11, 3, 6, 30, 0, 0, time.UTC).UnixMilli() // 01:30 EST (-05:00)
		spec := &esast.DateHistogramAggSpec{CalendarInterval: "hour", TimeZone: "America/New_York"}
		bEDT := floorDateHistogramBucketMillisRound59(edt, spec)
		bEST := floorDateHistogramBucketMillisRound59(est, spec)
		if bEDT == bEST {
			t.Fatalf("expected distinct DST fall-back hour buckets, both got %d", bEDT)
		}
		aEDT := floorAutoDateCandMillisR62Search(edt, autoDateIntervalR62Search{fixedMs: 3600000}, ny)
		aEST := floorAutoDateCandMillisR62Search(est, autoDateIntervalR62Search{fixedMs: 3600000}, ny)
		if aEDT == aEST {
			t.Fatalf("expected distinct auto_date_histogram DST hour buckets, both got %d", aEDT)
		}
	}

	// Conf-P1-8: canonical IPv6 ordering in reduceSortFieldValues & compareMultiTermsTupleElemR65.
	if got := reduceSortFieldValues([]any{"2001:db8::2", "::ffff:10.0.0.1"}, "min", "asc"); got != "::ffff:10.0.0.1" {
		t.Fatalf("expected ::ffff:10.0.0.1 < 2001:db8::2, got %v", got)
	}
	if cmp := compareMultiTermsTupleElemR65("10.0.0.1", "::ffff:10.0.0.1", "ip"); cmp != 0 {
		t.Fatalf("expected canonical IPv4-mapped equality, got %d", cmp)
	}

	// Conf-P2-1: SQL cast signed range overflow returns nil, invalid negated regex returns false.
	if v := evalSQLCastValueR75(int64(3000000000), "INT"); v != nil {
		t.Fatalf("expected INT overflow -> nil, got %v", v)
	}
	if v := evalSQLCastValueR75(int64(40000), "SMALLINT"); v != nil {
		t.Fatalf("expected SMALLINT overflow -> nil, got %v", v)
	}
	if v := evalSQLCastValueR75(int64(200), "TINYINT"); v != nil {
		t.Fatalf("expected TINYINT overflow -> nil, got %v", v)
	}
	badRe := &sqlLikeExpr{
		left:    &sqlLitExpr{val: "hello"},
		pattern: &sqlLitExpr{val: "[unclosed"},
		isRegex: true,
		negate:  true,
	}
	if res := evalSQLExprOnRowDepthR74(badRe, map[string]any{}, nil, 0); res != false {
		t.Fatalf("expected invalid negated RLIKE to return false, got %#v", res)
	}
}

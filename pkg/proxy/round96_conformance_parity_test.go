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

func TestRound96_DecayAndBoostingNestedScoring(t *testing.T) {
	t.Parallel()
	scale := 10.0
	decay := 0.5
	sc := schema.CompileIndexSchema("es_db", "r96_decay", nil)
	q := &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{MatchAll: map[string]any{}},
			Gauss: &esast.DecayFunctionSpec{Field: "price", Origin: 100.0, Scale: scale, Decay: &decay},
		},
	}
	sExact := evalQueryScriptScoreOnDocWithSchema(sc, map[string]any{"price": 100.0}, q, 1.0)
	sScale := evalQueryScriptScoreOnDocWithSchema(sc, map[string]any{"price": 110.0}, q, 1.0)
	if math.Abs(sExact-1.0) > 1e-6 || math.Abs(sScale-0.5) > 1e-6 {
		t.Fatalf("unexpected gauss decay scores: exact=%v scale=%v", sExact, sScale)
	}
	negNested := &esast.Query{
		Boosting: &esast.BoostingQuery{
			Positive: esast.Query{MatchAll: map[string]any{}},
			Negative: esast.Query{Nested: &esast.NestedQuery{Path: "items", Query: esast.Query{MatchAll: map[string]any{}}}},
		},
	}
	if !queryHasNestedScoring(negNested) {
		t.Fatalf("expected queryHasNestedScoring=true for Boosting.Negative nested query")
	}
}

func TestRound96_SpatialAntimeridianBoxContainment(t *testing.T) {
	t.Parallel()
	wrapEnv := parsedGeomR64{kind: geomEnvelopeR64, topLat: 10, botLat: -10, leftLon: 175, rightLon: -175, crossesDateline: true}
	if !geomBoxContainsGeomGeoR94(wrapEnv, 20, 170, -20, -170, true) {
		t.Fatalf("expected wrapping envelope inside wider wrapping box")
	}
	if geomBoxContainsGeomGeoR94(wrapEnv, 20, -10, -20, 10, true) {
		t.Fatalf("expected wrapping envelope outside non-wrapping [-10,10] box")
	}
	bridgeLine := parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 175}, {0, -175}}, crossesDateline: false}
	if geomBoxContainsGeomGeoR94(bridgeLine, 20, 170, -20, -170, true) {
		t.Fatalf("expected non-wrapping line crossing gap to fail containment")
	}
}

func TestRound96_DSTAutoDateSteppingAndESQLSQLOverflowAndAnchoring(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("America/New_York tzdata unavailable: %v", err)
	}
	// 2024-03-10 spring-forward day (23 hours in NY).
	start := time.Date(2024, 3, 10, 0, 0, 0, 0, loc).UnixMilli()
	end := time.Date(2024, 3, 11, 0, 0, 0, 0, loc).UnixMilli()
	cand := autoDateIntervalR62Search{fixedMs: 3600000} // 1h
	if cnt := countAutoDateCandBucketsR62Search(start, end, cand, loc); cnt != 24 {
		t.Fatalf("expected 24 buckets across NY spring-forward midnight..midnight (inclusive), got %d", cnt)
	}

	// Overflow-safe MV_MEDIAN / MV_AVG.
	med, _ := evalESQLFuncRound57("MV_MEDIAN", []any{[]any{1e308, 1e308}})
	if mf, ok := med.(float64); !ok || math.IsInf(mf, 0) || mf != 1e308 {
		t.Fatalf("expected overflow-safe MV_MEDIAN=1e308, got %#v", med)
	}
	if avg, _ := evalESQLFuncRound57("MV_AVG", []any{[]any{1e308, 1e308}}); avg != nil {
		t.Fatalf("expected MV_AVG overflow to return nil, got %#v", avg)
	}

	// ES|QL TO_INTEGER / TO_INT enforce int32 range.
	if v := evalESQLFunc("TO_INTEGER", []any{int64(math.MaxInt32) + 1}); v != nil {
		t.Fatalf("expected TO_INTEGER overflow to return nil, got %#v", v)
	}
	if v := evalESQLFunc("TO_INT", []any{int64(math.MinInt32) - 1}); v != nil {
		t.Fatalf("expected TO_INT underflow to return nil, got %#v", v)
	}
	if v := evalESQLFunc("TO_LONG", []any{int64(math.MaxInt32) + 1}); v != int64(math.MaxInt32)+1 {
		t.Fatalf("expected TO_LONG to allow > MaxInt32, got %#v", v)
	}

	// Full-string anchoring for EQL regex and SQL RLIKE.
	eqRes, err := evalEQLExpr(&eqlFuncExpr{
		name: "regex",
		args: []eqlExpr{&eqlLitExpr{val: "prefix_abc_suffix"}, &eqlLitExpr{val: "abc"}},
	}, nil)
	if err != nil || eqRes != false {
		t.Fatalf("expected anchored EQL regex('prefix_abc_suffix','abc')=false, got %v err=%v", eqRes, err)
	}
	sqlRes := evalSQLExprOnRowDepthR74(&sqlLikeExpr{
		left:    &sqlLitExpr{val: "prefix_abc_suffix"},
		pattern: &sqlLitExpr{val: "abc"},
		isRegex: true,
	}, nil, nil, 0)
	if sqlRes != false {
		t.Fatalf("expected anchored SQL RLIKE('prefix_abc_suffix','abc')=false, got %v", sqlRes)
	}

	// PPL unquoted byCols and ordered postHeads.
	_, meta, errPPL := translateOpenSearchPPLToESQLWithMetaR94("source=logs | top 2 uri by `host` | head 3 from 1 | head 1")
	if errPPL != nil {
		t.Fatalf("translateOpenSearchPPLToESQLWithMetaR94 failed: %v", errPPL)
	}
	if len(meta.byCols) != 1 || meta.byCols[0] != "host" {
		t.Fatalf("expected unquoted byCols=[host], got %#v", meta.byCols)
	}
	if len(meta.postHeads) != 2 || meta.postHeads[0].offset != 1 || meta.postHeads[0].limit != 3 || meta.postHeads[1].limit != 1 {
		t.Fatalf("unexpected ordered postHeads: %#v", meta.postHeads)
	}
}

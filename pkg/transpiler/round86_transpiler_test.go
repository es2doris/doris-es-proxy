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

package transpiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound86_Transpiler_UseDorisScoreAndFilterBM25(t *testing.T) {
	t.Parallel()
	sch := &schema.IndexSchema{
		IndexName:  "docs",
		DorisDB:    "es_db",
		DorisTable: "docs",
		Fields: map[string]schema.FieldBinding{
			"body": {ColumnName: "f__body", Kind: schema.StoragePromotedScalar, ESType: "text", DorisType: schema.DorisString},
		},
	}
	tr := NewTranspiler(sch, TranspilerOptions{UseDoris4SearchFunc: true})
	sz := 10

	// Plain match keeps bare score().
	plainReq := &esast.SearchRequest{
		Size:  &sz,
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}},
	}
	plan, err := tr.BuildSearchPlan(plainReq)
	if err != nil {
		t.Fatalf("plain BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(plan.HitsSQL, "score() AS `_score`") {
		t.Fatalf("expected bare score() AS `_score` for plain match, got %s", plan.HitsSQL)
	}
	if !QueryCanUseNativeDorisScoreR86(plainReq) {
		t.Fatal("expected QueryCanUseNativeDorisScoreR86=true for plain match")
	}

	// Optional bool.should (minimum_should_match nil) must disable useDorisScore.
	optShould := &esast.SearchRequest{
		Size: &sz,
		Query: &esast.Query{Bool: &esast.BoolQuery{
			Must:   esast.QuerySlice{{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}}},
			Should: esast.QuerySlice{{Match: map[string]esast.MatchEntry{"body": {Query: "search"}}}},
		}},
	}
	if QueryCanUseNativeDorisScoreR86(optShould) {
		t.Fatal("expected QueryCanUseNativeDorisScoreR86=false for optional bool.should")
	}

	// Filter containing fulltext match must disable useDorisScore.
	filterFT := &esast.SearchRequest{
		Size: &sz,
		Query: &esast.Query{Bool: &esast.BoolQuery{
			Must:   esast.QuerySlice{{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}}},
			Filter: esast.QuerySlice{{Match: map[string]esast.MatchEntry{"body": {Query: "noise"}}}},
		}},
	}
	if QueryCanUseNativeDorisScoreR86(filterFT) {
		t.Fatal("expected QueryCanUseNativeDorisScoreR86=false when bool.filter has fulltext match")
	}

	// match_all with json.Number non-unit boost must disable useDorisScore.
	if !queryHasCustomScoringWrapperR83(&esast.Query{MatchAll: map[string]any{"boost": json.Number("2.5")}}) {
		t.Fatal("expected json.Number boost on match_all to disable native Doris score")
	}
	if queryHasCustomScoringWrapperR83(&esast.Query{MatchAll: map[string]any{"boost": json.Number("1.0")}}) {
		t.Fatal("expected unit json.Number boost on match_all to stay eligible")
	}

	// PostFilter containing fulltext match must disable useDorisScore.
	pfReq := &esast.SearchRequest{
		Size:       &sz,
		Query:      &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "doris"}}},
		PostFilter: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "pf"}}},
	}
	if QueryCanUseNativeDorisScoreR86(pfReq) {
		t.Fatal("expected QueryCanUseNativeDorisScoreR86=false when post_filter has fulltext match")
	}
}

func TestRound86_Transpiler_UnsignedLongAndStrictCastAndSearchField(t *testing.T) {
	t.Parallel()
	sch := &schema.IndexSchema{
		IndexName:  "metrics",
		DorisDB:    "es_db",
		DorisTable: "metrics",
		Fields: map[string]schema.FieldBinding{
			"ul":      {ColumnName: "f__ul", Kind: schema.StoragePromotedScalar, ESType: "unsigned_long", DorisType: schema.DorisLargeInt},
			"norm_kw": {ColumnName: "f__norm_kw", Kind: schema.StoragePromotedScalar, ESType: "keyword", DorisType: schema.DorisString, NormalizerName: "custom_norm"},
			"sa_txt":  {ColumnName: "f__sa_txt", Kind: schema.StoragePromotedScalar, ESType: "text", DorisType: schema.DorisString, SearchAnalyzer: "whitespace"},
			"ok_txt":  {ColumnName: "f__ok_txt", Kind: schema.StoragePromotedScalar, ESType: "text", DorisType: schema.DorisString},
			"num_col": {ColumnName: "f__num_col", Kind: schema.StoragePromotedScalar, ESType: "long", DorisType: schema.DorisBigInt},
			"ts_col":  {ColumnName: "f__ts_col", Kind: schema.StoragePromotedScalar, ESType: "date", DorisType: schema.DorisDateTimeV2},
		},
	}
	tr := NewTranspiler(sch, TranspilerOptions{UseDoris4SearchFunc: true})

	// P1-2: Promoted LARGEINT unsigned_long must NOT cast to DOUBLE for integer samples.
	ulExpr := tr.sqlTypedColumnRef("ul", json.Number("42"), false, nil)
	if strings.Contains(ulExpr, "AS DOUBLE") {
		t.Fatalf("expected promoted LARGEINT unsigned_long to avoid DOUBLE cast for int sample, got %s", ulExpr)
	}
	// Float sample still casts to DOUBLE.
	ulFloatExpr := tr.sqlTypedColumnRef("ul", float64(42.5), false, nil)
	if !strings.Contains(ulFloatExpr, "AS DOUBLE") {
		t.Fatalf("expected promoted LARGEINT unsigned_long to cast to DOUBLE for float sample, got %s", ulFloatExpr)
	}

	// P1-3: buildDateHistogramBucketKeySQL uses TRY_CAST instead of CAST for inner BIGINT.
	dhSQL := tr.buildDateHistogramBucketKeySQL(&esast.DateHistogramAggSpec{CalendarInterval: "day"}, "`f__ts_col`")
	if !strings.Contains(dhSQL, "TRY_CAST(FLOOR(") {
		t.Fatalf("expected TRY_CAST in buildDateHistogramBucketKeySQL, got %s", dhSQL)
	}
	dhWeek := tr.buildDateHistogramBucketKeySQL(&esast.DateHistogramAggSpec{CalendarInterval: "week"}, "`f__ts_col`")
	if !strings.Contains(dhWeek, "TRY_CAST(FLOOR(") {
		t.Fatalf("expected TRY_CAST in weekly buildDateHistogramBucketKeySQL, got %s", dhWeek)
	}
	dhNil := tr.buildDateHistogramBucketKeySQL(nil, "`f__ts_col`")
	if !strings.Contains(dhNil, "TRY_CAST(") {
		t.Fatalf("expected TRY_CAST in nil date histogram SQL, got %s", dhNil)
	}
	dhFixed := tr.buildDateHistogramBucketKeySQL(&esast.DateHistogramAggSpec{FixedInterval: "10s"}, "`f__ts_col`")
	if !strings.Contains(dhFixed, "TRY_CAST(") {
		t.Fatalf("expected TRY_CAST in fixed date histogram SQL, got %s", dhFixed)
	}

	// P1-4: isDoris4SearchableField rejects NormalizerName, unsupported SearchAnalyzer, and non-text/keyword types.
	if tr.isDoris4SearchableField("norm_kw") {
		t.Fatal("expected NormalizerName field rejected by isDoris4SearchableField")
	}
	if tr.isDoris4SearchableField("sa_txt") {
		t.Fatal("expected custom SearchAnalyzer field rejected by isDoris4SearchableField")
	}
	if tr.isDoris4SearchableField("num_col") {
		t.Fatal("expected long field rejected by isDoris4SearchableField")
	}
	if !tr.isDoris4SearchableField("ok_txt") {
		t.Fatal("expected standard text field accepted by isDoris4SearchableField")
	}
}

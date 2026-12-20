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

func TestRound85_Transpiler_UseDorisScoreGuards(t *testing.T) {
	t.Parallel()
	if !queryHasCustomScoringWrapperR83(&esast.Query{Nested: &esast.NestedQuery{Path: "items"}}) {
		t.Fatal("expected Nested query treated as custom scoring")
	}
	if !queryHasCustomScoringWrapperR83(&esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "v", Boost: 2.0, HasBoost: true}}}) {
		t.Fatal("expected boosted Term treated as custom scoring")
	}
	if !queryHasCustomScoringWrapperR83(&esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "hi", Fields: []string{"title^3", "body"}}}) {
		t.Fatal("expected per-field ^boost in MultiMatch treated as custom scoring")
	}
	if !queryHasCustomScoringWrapperR83(&esast.Query{QueryString: &esast.QueryStringQuery{Query: "title:hi^2"}}) {
		t.Fatal("expected inline ^boost in QueryString treated as custom scoring")
	}
	if !queryHasCustomScoringWrapperR83(&esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{MatchAll: map[string]any{"boost": 3.0}}}}) {
		t.Fatal("expected Wrapper.Decoded boost treated as custom scoring")
	}
	sc := &schema.IndexSchema{
		DorisDB:    "db",
		DorisTable: "tbl",
		Fields: map[string]schema.FieldBinding{
			"title": {ESType: "text", DorisType: schema.DorisString, ColumnName: "title", Kind: schema.StoragePromotedScalar},
			"items": {ESType: "nested", ColumnName: "items", Kind: schema.StorageNestedSubfield},
		},
	}
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"query":{"match":{"title":"hello"}},"rescore":[{"window_size":10,"query":{"rescore_query":{"match_all":{}}}}]}`), &req); err != nil {
		t.Fatal(err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plan.HitsSQL, "score() AS `_score`") {
		t.Fatalf("expected rescore query to avoid bare score(), got %s", plan.HitsSQL)
	}
}

func TestRound85_Transpiler_AutoPartitionAndSearchPushdown(t *testing.T) {
	t.Parallel()
	sc := &schema.IndexSchema{
		DorisDB:    "db",
		DorisTable: "tbl",
		Fields: map[string]schema.FieldBinding{
			"@timestamp": {ESType: "date", DorisType: schema.DorisDateTimeV2, ColumnName: "ts", Kind: schema.StoragePromotedScalar},
			"ts_ns":      {ESType: "date_nanos", DorisType: schema.DorisDateTimeV2, ColumnName: "ts_ns", Kind: schema.StoragePromotedScalar},
			"ws":         {ESType: "text", DorisType: schema.DorisString, ColumnName: "ws", Kind: schema.StoragePromotedScalar, Analyzer: "whitespace"},
			"loc":        {ESType: "geo_point", DorisType: schema.DorisString, ColumnName: "loc", Kind: schema.StoragePromotedScalar},
			"k1":         {ESType: "keyword", DorisType: schema.DorisString, ColumnName: "k1", Kind: schema.StoragePromotedScalar},
			"k2":         {ESType: "keyword", DorisType: schema.DorisString, ColumnName: "k2", Kind: schema.StoragePromotedScalar},
		},
	}
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
	if got := tr.autoPartitionEpochExprForBinding("ts_ns", sc.Fields["ts_ns"]); !strings.Contains(got, "* 1000000") {
		t.Fatalf("expected date_nanos scaling, got %s", got)
	}
	if tr.isDoris4SearchableField("ws") {
		t.Fatal("expected whitespace-analyzed field excluded from SEARCH()")
	}
	if tr.isDoris4SearchableField("loc") {
		t.Fatal("expected geo_point excluded from SEARCH()")
	}
	// Multi-source keyword composite after should use tuple comparison instead of \x1f concat.
	var compReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"size":0,"aggs":{"c":{"composite":{"size":10,"sources":[{"a":{"terms":{"field":"k1"}}},{"b":{"terms":{"field":"k2"}}}],"after":{"a":"x","b":"y"}}}}}`), &compReq); err != nil {
		t.Fatal(err)
	}
	plan, err := tr.BuildSearchPlan(&compReq)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plan.AggsSQL, "> 'x\x1fy'") || !strings.Contains(plan.AggsSQL, "> 'x'") || !strings.Contains(plan.AggsSQL, "> 'y'") {
		t.Fatalf("expected multi-source composite after to use tuple comparison instead of \\x1f concatenation, got %s", plan.AggsSQL)
	}
}

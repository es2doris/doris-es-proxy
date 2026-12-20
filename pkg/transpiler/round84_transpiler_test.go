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

func TestRound84_Transpiler_ScoringVariantCompositeAndGuards(t *testing.T) {
	t.Parallel()
	var m esast.MappingSpec
	if err := json.Unmarshal([]byte(`{
		"properties": {
			"title": {"type": "text"},
			"tag": {"type": "keyword"},
			"ver": {"type": "version"},
			"ts": {"type": "date"},
			"ni": {"type": "text", "index": false},
			"cnt": {"type": "long"}
		}
	}`), &m); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	sc := schema.CompileIndexSchema("es_db", "r84_tr", &m)
	sc.AutoPartitionInterval = "day"
	sc.AutoPartitionColumn = "ts"
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	// P0-1: Plain fulltext match emits bare score() AS `_score`.
	var plainReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"match":{"title":"doris"}},"size":5}`), &plainReq)
	plainPlan, err := tr.BuildSearchPlan(&plainReq)
	if err != nil {
		t.Fatalf("plain plan: %v", err)
	}
	if !strings.Contains(plainPlan.HitsSQL, "score() AS `_score`") {
		t.Fatalf("expected bare score() AS `_score`, got:\n%s", plainPlan.HitsSQL)
	}

	// P0-1: Custom scoring wrapper (function_score / constant_score) must NOT multiply score() * mainQ.ScoreSQL.
	var fsReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"function_score":{"query":{"match":{"title":"doris"}},"weight":2.5}},"size":5}`), &fsReq)
	fsPlan, err := tr.BuildSearchPlan(&fsReq)
	if err != nil {
		t.Fatalf("function_score plan: %v", err)
	}
	if strings.Contains(fsPlan.HitsSQL, "COALESCE(score(), 1.0) *") {
		t.Fatalf("unexpected BM25^2 double-scoring in HitsSQL:\n%s", fsPlan.HitsSQL)
	}

	// P1-8: Dynamic VARIANT integer sample <= 2^53 casts as DOUBLE.
	vExpr := tr.sqlTypedColumnRef("dyn_num", json.Number("42"), false, nil)
	if !strings.Contains(vExpr, "AS DOUBLE") {
		t.Fatalf("expected DOUBLE cast for small integer VARIANT sample, got: %s", vExpr)
	}
	vBig := tr.sqlTypedColumnRef("dyn_num", json.Number("9007199254740993"), false, nil)
	if !strings.Contains(vBig, "AS BIGINT") {
		t.Fatalf("expected BIGINT cast for >2^53 integer VARIANT sample, got: %s", vBig)
	}

	// P1-9: Composite agg on integral field casts sort expr as BIGINT.
	var compReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"size":0,"aggs":{"c":{"composite":{"sources":[{"cnt":{"terms":{"field":"cnt"}}}]}}}}`), &compReq)
	compPlan, err := tr.BuildSearchPlan(&compReq)
	if err != nil {
		t.Fatalf("composite plan: %v", err)
	}
	if strings.Contains(compPlan.AggsSQL, "TRY_CAST(CAST(`cnt` AS STRING) AS DOUBLE)") {
		t.Fatalf("expected BIGINT sort cast for composite integral source, got:\n%s", compPlan.AggsSQL)
	}

	// P1-10: AUTO PARTITION date ORDER BY wraps column with NULLIF sentinel guard.
	var sortReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"match_all":{}},"sort":[{"ts":"asc"}],"size":5}`), &sortReq)
	sortPlan, err := tr.BuildSearchPlan(&sortReq)
	if err != nil {
		t.Fatalf("sort plan: %v", err)
	}
	if !strings.Contains(sortPlan.HitsSQL, "NULLIF(`f__ts`, CAST('1970-01-01 00:00:00.000' AS DATETIMEV2(3)))") {
		t.Fatalf("expected NULLIF sentinel guard for AUTO PARTITION ORDER BY, got:\n%s", sortPlan.HitsSQL)
	}

	// P1-11: Non-searchable types (version) and unescaped colon/boost in value rejected by SEARCH(...) rewrite.
	if tr.isDoris4SearchableField("ver") {
		t.Fatal("expected version field not searchable via Doris SEARCH()")
	}
	if _, ok := tr.rewriteDoris4SearchQuery("tag:foo^2"); ok {
		t.Fatal("expected boosted field clause rejected by rewriteDoris4SearchQuery")
	}
}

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

func TestRound82_SubAggSemiJoinPushdown_CompositeRareMultiTerms(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r82_semi", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat": {Type: "keyword"},
			"sub": {Type: "keyword"},
			"val": {Type: "double"},
		},
	})

	reqJSON := `{
		"size": 0,
		"aggs": {
			"comp": {
				"composite": {"size": 5, "sources": [{"c": {"terms": {"field": "cat"}}}]},
				"aggs": {"s": {"sum": {"field": "val"}}}
			},
			"rare": {
				"rare_terms": {"field": "cat", "max_doc_count": 2},
				"aggs": {"s": {"sum": {"field": "val"}}}
			},
			"mt": {
				"multi_terms": {"size": 5, "terms": [{"field": "cat"}, {"field": "sub"}]},
				"aggs": {"s": {"sum": {"field": "val"}}}
			}
		}
	}`
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		t.Fatalf("unmarshal req: %v", err)
	}
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan single-index: %v", err)
	}
	if cnt := strings.Count(plan.AggsSQL, "IN (SELECT `_bucket_key` FROM ("); cnt < 3 {
		t.Fatalf("expected semi-join pushdown for composite, rare_terms, and multi_terms sub-aggs (got %d):\n%s", cnt, plan.AggsSQL)
	}

	trMulti := NewTranspiler(sc, TranspilerOptions{ES8Compat: true, MultiIndex: true})
	planMulti, err := trMulti.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan multi-index: %v", err)
	}
	if strings.Contains(planMulti.AggsSQL, "_top_terms_") {
		t.Fatalf("expected multi-index mode to omit semi-join pushdown:\n%s", planMulti.AggsSQL)
	}
}

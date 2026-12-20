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

func TestRound80_MultiIndexMinDocCount_ChunkedInclude_And_SemiJoinSubAggs(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_aggs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":  {Type: "keyword"},
			"num":  {Type: "long"},
			"unum": {Type: "unsigned_long"},
			"val":  {Type: "double"},
		},
	})

	req := &esast.SearchRequest{}
	if err := json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"by_cat": {
				"terms": {
					"field": "cat",
					"size": 5,
					"min_doc_count": 3,
					"shard_min_doc_count": 2
				},
				"aggs": {
					"avg_val": {"avg": {"field": "val"}}
				}
			}
		}
	}`), req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// Single index pushes min_doc_count=3 AND bounds child avg_val via _top_terms semi-join.
	trSingle := NewTranspiler(sc, TranspilerOptions{MultiIndex: false})
	pSingle, err := trSingle.BuildSearchPlan(req)
	if err != nil {
		t.Fatalf("single BuildSearchPlan: %v", err)
	}
	if !strings.Contains(pSingle.AggsSQL, "HAVING CAST(COUNT(*) AS DOUBLE) >= 3") {
		t.Fatalf("expected single-index HAVING >= 3, got:\n%s", pSingle.AggsSQL)
	}
	if !strings.Contains(pSingle.AggsSQL, "`_top_terms_") {
		t.Fatalf("expected bounded _top_terms semi-join on child sub-agg, got:\n%s", pSingle.AggsSQL)
	}

	// Multi-index honors ShardMinDocCount=2 safely instead of premature HAVING >= 3.
	trMulti := NewTranspiler(sc, TranspilerOptions{MultiIndex: true})
	pMulti, err := trMulti.BuildSearchPlan(req)
	if err != nil {
		t.Fatalf("multi BuildSearchPlan: %v", err)
	}
	if strings.Contains(pMulti.AggsSQL, "HAVING CAST(COUNT(*) AS DOUBLE) >= 3") {
		t.Fatalf("multi-index must NOT push full min_doc_count=3 into SQL HAVING:\n%s", pMulti.AggsSQL)
	}
	if !strings.Contains(pMulti.AggsSQL, "HAVING CAST(COUNT(*) AS DOUBLE) >= 2") {
		t.Fatalf("expected multi-index to push shard_min_doc_count=2:\n%s", pMulti.AggsSQL)
	}

	// Unsigned_long key ordering uses TRY_CAST AS LARGEINT.
	var unumReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"size":0,"aggs":{"u":{"terms":{"field":"unum","order":{"_key":"desc"}}}}}`), &unumReq)
	pUnum, err := trSingle.BuildSearchPlan(&unumReq)
	if err != nil {
		t.Fatalf("unum BuildSearchPlan: %v", err)
	}
	if !strings.Contains(pUnum.AggsSQL, "TRY_CAST(`_bucket_key` AS LARGEINT) DESC") {
		t.Fatalf("expected LARGEINT cast for unsigned_long _key order, got:\n%s", pUnum.AggsSQL)
	}
}

func TestRound80_NereidsNegation_WindowCols_NonANNKNN_And_AutoPart(t *testing.T) {
	t.Parallel()

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"title":      {Type: "text"},
			"cat":        {Type: "keyword"},
			"vec":        {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
		},
	}
	sc := schema.CompileIndexSchema("es_compat", "r80_push", spec)
	sc.AutoPartitionInterval = "day"
	sc.AutoPartitionColumn = "@timestamp"
	sc.VectorANNActive = true
	sc.VectorANNColumns = map[string]bool{sc.Fields["vec"].ColumnName: true}

	tr := NewTranspiler(sc, TranspilerOptions{})

	// 1. Negated parent/bool with subquery does not emit bare NOT (IN (SELECT ...)) without COALESCE.
	var negReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"size": 5,
		"query": {
			"bool": {
				"must_not": [
					{"knn": {"field": "vec", "query_vector": [1,0,0], "num_candidates": 5}}
				]
			}
		}
	}`), &negReq)
	pNeg, err := tr.BuildSearchPlan(&negReq)
	if err != nil {
		t.Fatalf("negated knn BuildSearchPlan: %v", err)
	}
	if !strings.Contains(pNeg.HitsSQL, "COALESCE(") && !strings.Contains(pNeg.HitsSQL, "CASE WHEN") {
		t.Fatalf("expected COALESCE/CASE WHEN guarding negated SQL subquery, got:\n%s", pNeg.HitsSQL)
	}

	// 2. Non-ANN KNN uses ORDER BY ... DESC, _id ASC LIMIT N instead of ROW_NUMBER() window.
	scNoANN := schema.CompileIndexSchema("es_compat", "r80_push_noann", spec)
	scNoANN.VectorANNActive = false
	scNoANN.VectorANNColumns = nil
	trNoANN := NewTranspiler(scNoANN, TranspilerOptions{})
	var knnReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"size":3,"knn":{"field":"vec","query_vector":[1,0,0],"k":4,"num_candidates":8}}`), &knnReq)
	pKNN, err := trNoANN.BuildSearchPlan(&knnReq)
	if err != nil {
		t.Fatalf("non-ANN knn BuildSearchPlan: %v", err)
	}
	if strings.Contains(pKNN.HitsSQL, "ROW_NUMBER()") || !strings.Contains(pKNN.HitsSQL, "DESC, `_id` ASC LIMIT ") {
		t.Fatalf("expected LIMIT pushdown instead of ROW_NUMBER() for non-ANN kNN, got:\n%s", pKNN.HitsSQL)
	}

	// 3a. Collapsed search window avoids SELECT *.
	var colReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"size": 2,
		"collapse": {"field": "cat"}
	}`), &colReq)
	pCol, err := tr.BuildSearchPlan(&colReq)
	if err != nil {
		t.Fatalf("collapse BuildSearchPlan: %v", err)
	}
	if strings.Contains(pCol.HitsSQL, "FROM (SELECT *") {
		t.Fatalf("expected explicit window select columns instead of SELECT *, got:\n%s", pCol.HitsSQL)
	}

	// 3b. Auto-partition search_after includes sargable partition bound and bare sort col.
	var saReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"size": 2,
		"sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
		"search_after": ["2026-06-01T00:00:00Z", "id1"]
	}`), &saReq)
	pSA, err := tr.BuildSearchPlan(&saReq)
	if err != nil {
		t.Fatalf("search_after BuildSearchPlan: %v", err)
	}
	if !strings.Contains(pSA.HitsSQL, "`f___40_timestamp` >= '2026-06-01 00:00:00.000'") {
		t.Fatalf("expected sargable partition lower bound on search_after, got:\n%s", pSA.HitsSQL)
	}
	if !strings.Contains(pSA.HitsSQL, "ORDER BY NULLIF(`f___40_timestamp`, CAST('1970-01-01 00:00:00.000' AS DATETIMEV2(3))) ASC") || strings.Contains(pSA.HitsSQL, "ORDER BY COALESCE(") {
		t.Fatalf("expected NULLIF sentinel-guarded column in ORDER BY when no custom missing option, got:\n%s", pSA.HitsSQL)
	}

	// 4. Cosine ANN exists skips _source fallback scan.
	var exReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"exists":{"field":"vec"}}}`), &exReq)
	pEx, err := tr.BuildSearchPlan(&exReq)
	if err != nil {
		t.Fatalf("exists BuildSearchPlan: %v", err)
	}
	if strings.Contains(pEx.HitsSQL, "json_extract_string(`_source`") {
		t.Fatalf("cosine ANN exists must skip _source scan fallback, got:\n%s", pEx.HitsSQL)
	}
}

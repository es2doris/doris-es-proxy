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

func buildAutoPartTestSchemaR70() *schema.IndexSchema {
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"status":     {Type: "keyword"},
			"vec_create": {Type: "dense_vector", Dims: 3, Similarity: "l2_norm"},
			"vec_alter":  {Type: "dense_vector", Dims: 3, Similarity: "l2_norm"},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_ap_idx", spec)
	sc.TableKeyModel = "duplicate"
	sc.AutoPartitionInterval = "day"
	sc.AutoPartitionColumn = "@timestamp"
	sc.VectorANNActive = true
	sc.VectorANNMode = "hnsw"
	sc.LayoutFinalized = true
	sc.VectorANNColumns = map[string]bool{"f__vec_create": true}
	return sc
}

func TestRound70_AutoPartitionDateTimeSQL_And_ANNSafety(t *testing.T) {
	t.Parallel()

	sc := buildAutoPartTestSchemaR70()
	tr := NewTranspiler(sc, TranspilerOptions{
		ES8Compat:        true,
		VectorANNMode:    "hnsw",
		AllowANNPushdown: true,
	})

	// 1. Range excluding epoch 0 emits pure native DATETIMEV2(3) predicates without _source guard for partition pruning.
	var reqRange esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"query":{"range":{"@timestamp":{"gte":"2026-11-27T00:00:00Z","lt":"2026-11-28T00:00:00Z"}}}}`), &reqRange); err != nil {
		t.Fatalf("unmarshal range failed: %v", err)
	}
	pRange, err := tr.BuildSearchPlan(&reqRange)
	if err != nil {
		t.Fatalf("range BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(pRange.HitsSQL, "`f___40_timestamp` >= '2026-11-27 00:00:00.000'") ||
		!strings.Contains(pRange.HitsSQL, "`f___40_timestamp` < '2026-11-28 00:00:00.000'") {
		t.Fatalf("expected native DATETIMEV2(3) range literals, got:\n%s", pRange.HitsSQL)
	}
	if strings.Contains(pRange.HitsSQL, "JSON_TYPE") {
		t.Fatalf("did not expect _source JSON_TYPE guard when range excludes epoch 0:\n%s", pRange.HitsSQL)
	}

	// 2. Range spanning epoch 0 adds missing-field sentinel guard so omitted-timestamp docs aren't falsely matched.
	var reqOpenLow esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"query":{"range":{"@timestamp":{"lte":"2026-11-28T00:00:00Z"}}}}`), &reqOpenLow); err != nil {
		t.Fatalf("unmarshal open range failed: %v", err)
	}
	pOpenLow, err := tr.BuildSearchPlan(&reqOpenLow)
	if err != nil {
		t.Fatalf("open range BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(pOpenLow.HitsSQL, "`f___40_timestamp` <= '2026-11-28 00:00:00.000'") ||
		!strings.Contains(pOpenLow.HitsSQL, "1970-01-01 00:00:00.000") ||
		!strings.Contains(pOpenLow.HitsSQL, "JSON_TYPE") {
		t.Fatalf("expected epoch-zero missing-field sentinel guard on open lower range, got:\n%s", pOpenLow.HitsSQL)
	}

	// 3. Term and terms emit native DATETIMEV2(3) literals, guarding epoch 0 with _source JSON_TYPE check.
	for _, rawQ := range []string{
		`{"query":{"term":{"@timestamp":"2026-11-27T01:02:03Z"}}}`,
		`{"query":{"terms":{"@timestamp":["2026-11-27T01:02:03Z","1970-01-01T00:00:00Z"]}}}`,
	} {
		var r esast.SearchRequest
		_ = json.Unmarshal([]byte(rawQ), &r)
		p, err := tr.BuildSearchPlan(&r)
		if err != nil {
			t.Fatalf("term/terms BuildSearchPlan(%s) failed: %v", rawQ, err)
		}
		if !strings.Contains(p.HitsSQL, "'2026-11-27 01:02:03.000'") {
			t.Fatalf("expected DATETIMEV2 literal in %s:\n%s", rawQ, p.HitsSQL)
		}
		if strings.Contains(rawQ, "1970-01-01") && !strings.Contains(p.HitsSQL, "JSON_TYPE") {
			t.Fatalf("expected _source guard for epoch-0 terms lookup:\n%s", p.HitsSQL)
		}
	}

	// 4. Exists on @timestamp checks _source JSON_TYPE instead of NOT NULL sentinel column; sort & search_after & aggs convert to epoch ms.
	var reqSortAgg esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query":{"exists":{"field":"@timestamp"}},
		"sort":[{"@timestamp":"desc"}],
		"search_after":[1764201600000],
		"aggs":{
			"by_day":{"date_histogram":{"field":"@timestamp","calendar_interval":"day"}},
			"ts_stats":{"stats":{"field":"@timestamp"}}
		}
	}`), &reqSortAgg); err != nil {
		t.Fatalf("unmarshal sort/agg failed: %v", err)
	}
	pSA, err := tr.BuildSearchPlan(&reqSortAgg)
	if err != nil {
		t.Fatalf("sort/agg BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(pSA.HitsSQL, "JSON_TYPE") || !strings.Contains(pSA.HitsSQL, "TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', DATE_TRUNC(") || !strings.Contains(pSA.HitsSQL, "MICROSECOND(") {
		t.Fatalf("expected JSON_TYPE exists + UNIX_TIMESTAMP/MICROSECOND sort & search_after SQL, got:\n%s", pSA.HitsSQL)
	}
	if !strings.Contains(pSA.AggsSQL, "TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', DATE_TRUNC(") || !strings.Contains(pSA.AggsSQL, "MICROSECOND(") {
		t.Fatalf("expected epoch-ms expression in AggsSQL, got:\n%s", pSA.AggsSQL)
	}

	// 5. ANN pushdown: CREATE-time column uses two-stage oversampling pushdown + zero-vector exclusion + LIMIT k;
	// standalone ES 8 `query.knn` ALSO uses ANN pushdown; ALTER-added column falls back to exact kNN.
	var reqTopKNN, reqQueryKNN, reqAlterKNN, reqExistsVec esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"knn":{"field":"vec_create","query_vector":[1,0,0],"k":4,"num_candidates":12}}`), &reqTopKNN)
	_ = json.Unmarshal([]byte(`{"query":{"knn":{"field":"vec_create","query_vector":[1,0,0],"k":4,"num_candidates":12}}}`), &reqQueryKNN)
	_ = json.Unmarshal([]byte(`{"knn":{"field":"vec_alter","query_vector":[1,0,0],"k":4,"num_candidates":12}}`), &reqAlterKNN)
	_ = json.Unmarshal([]byte(`{"query":{"exists":{"field":"vec_create"}}}`), &reqExistsVec)

	for name, r := range map[string]*esast.SearchRequest{
		"top_knn":   &reqTopKNN,
		"query_knn": &reqQueryKNN,
	} {
		p, err := tr.BuildSearchPlan(r)
		if err != nil {
			t.Fatalf("%s BuildSearchPlan failed: %v", name, err)
		}
		if !strings.Contains(p.HitsSQL, "l2_distance_approximate(") ||
			!strings.Contains(p.HitsSQL, "LIMIT 36") ||
			!strings.Contains(p.HitsSQL, "_knn_ann") ||
			!strings.Contains(p.HitsSQL, "L2_DISTANCE(") ||
			!strings.Contains(p.HitsSQL, "LIMIT 4") {
			t.Fatalf("%s expected two-stage ANN oversampling + zero-vector guard + LIMIT 4, got:\n%s", name, p.HitsSQL)
		}
	}

	pAlter, err := tr.BuildSearchPlan(&reqAlterKNN)
	if err != nil {
		t.Fatalf("alter knn failed: %v", err)
	}
	if strings.Contains(pAlter.HitsSQL, "_approximate(") {
		t.Fatalf("expected ALTER-added nullable vector column to fall back to exact kNN, got:\n%s", pAlter.HitsSQL)
	}

	pExistsVec, err := tr.BuildSearchPlan(&reqExistsVec)
	if err != nil {
		t.Fatalf("exists vec_create failed: %v", err)
	}
	if !strings.Contains(pExistsVec.HitsSQL, "L2_DISTANCE(") {
		t.Fatalf("expected zero-vector check on exists(vec_create), got:\n%s", pExistsVec.HitsSQL)
	}

	// Non-ANN schema must NEVER emit `_approximate` even if TranspilerOptions.AllowANNPushdown=true.
	scNoANN := schema.CompileIndexSchema("es_db", "r70_noann", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"vec": {Type: "dense_vector", Dims: 3, Similarity: "l2_norm"}},
	})
	trNoANN := NewTranspiler(scNoANN, TranspilerOptions{ES8Compat: true, VectorANNMode: "hnsw", AllowANNPushdown: true})
	var rNoANN esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"knn":{"field":"vec","query_vector":[1,0,0],"k":3,"num_candidates":10}}`), &rNoANN)
	pNoANN, err := trNoANN.BuildSearchPlan(&rNoANN)
	if err != nil {
		t.Fatalf("non-ANN schema knn failed: %v", err)
	}
	if strings.Contains(pNoANN.HitsSQL, "_approximate(") {
		t.Fatalf("expected non-ANN schema to reject ANN pushdown, got:\n%s", pNoANN.HitsSQL)
	}
}

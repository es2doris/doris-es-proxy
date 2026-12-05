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

func TestRound68CosineANNPushdownAndNormalize(t *testing.T) {
	t.Parallel()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec_cos": {Type: "dense_vector", Dims: 2, Similarity: "cosine"},
			"status":  {Type: "keyword"},
		},
	}
	sch := schema.CompileIndexSchema("es_db", "r68_cos_idx", spec)
	sch.VectorANNActive = true
	sch.VectorNormalizeCosine = true

	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{"knn":{"field":"vec_cos","query_vector":[3.0,4.0],"k":5,"num_candidates":20}}`), &req); err != nil {
		t.Fatalf("unmarshal search req failed: %v", err)
	}

	// Default (AllowCosineANNPushdown=false) keeps exact fallback.
	trDefault := NewTranspiler(sch, TranspilerOptions{
		ES8Compat:        true,
		VectorANNMode:    "hnsw",
		AllowANNPushdown: true,
	})
	planDefault, err := trDefault.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan default failed: %v", err)
	}
	if strings.Contains(planDefault.HitsSQL, "inner_product_approximate(") {
		t.Fatalf("did not expect cosine ANN pushdown without AllowCosineANNPushdown:\n%s", planDefault.HitsSQL)
	}

	// With AllowCosineANNPushdown=true + VectorNormalizeCosine=true, pushes down L2-normalized inner_product_approximate.
	trANN := NewTranspiler(sch, TranspilerOptions{
		ES8Compat:              true,
		VectorANNMode:          "hnsw",
		AllowANNPushdown:       true,
		AllowCosineANNPushdown: true,
	})
	planANN, err := trANN.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan cosine ANN failed: %v", err)
	}
	if !strings.Contains(planANN.HitsSQL, "inner_product_approximate(") ||
		!strings.Contains(planANN.HitsSQL, "0.6, 0.8") ||
		!strings.Contains(planANN.HitsSQL, "LIMIT 5") {
		t.Fatalf("expected normalized cosine inner_product_approximate pushdown, got:\n%s", planANN.HitsSQL)
	}
}

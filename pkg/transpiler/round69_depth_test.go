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
	"fmt"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func buildDeepNestedBoolQueryR69(depth int) *esast.Query {
	q := &esast.Query{
		Term: map[string]esast.TermEntry{
			"status": {Value: "ok"},
		},
	}
	for i := 0; i < depth; i++ {
		q = &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: []esast.Query{*q},
			},
		}
	}
	return q
}

func TestRound69QueryDepthAndSQLBudgetAndCosineANN(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r69_tr_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"status": {Type: "keyword"},
			"vec":    {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
		},
	})
	sc.VectorANNActive = true
	sc.VectorNormalizeCosine = true

	// 1. Nesting within limit succeeds; nesting > maxQueryCompileDepth fails cleanly with query_shard_exception.
	size10 := 10
	okReq := &esast.SearchRequest{Size: &size10, Query: buildDeepNestedBoolQueryR69(20)}
	if _, err := NewTranspiler(sc, TranspilerOptions{}).BuildSearchPlan(okReq); err != nil {
		t.Fatalf("expected depth=20 query to succeed, got: %v", err)
	}
	tooDeepReq := &esast.SearchRequest{Size: &size10, Query: buildDeepNestedBoolQueryR69(maxQueryCompileDepth + 10)}
	if _, err := NewTranspiler(sc, TranspilerOptions{}).BuildSearchPlan(tooDeepReq); err == nil || !strings.Contains(err.Error(), "max query nesting depth") {
		t.Fatalf("expected max query nesting depth error, got: %v", err)
	}

	// 2. Oversized compiled SQL budget returns too_many_clauses cleanly via BuildSearchPlan.
	bigIDs := make([]string, 10_000)
	pad := strings.Repeat("x", 250)
	for i := range bigIDs {
		bigIDs[i] = fmt.Sprintf("%s_%d", pad, i)
	}
	oversizeReq := &esast.SearchRequest{
		Size: &size10,
		Query: &esast.Query{
			Ids: &esast.IdsQuery{Values: bigIDs},
		},
	}
	if _, err := NewTranspiler(sc, TranspilerOptions{}).BuildSearchPlan(oversizeReq); err == nil || !strings.Contains(err.Error(), "too_many_clauses") {
		t.Fatalf("expected too_many_clauses SQL budget error, got: %v", err)
	}

	// 3. Cosine ANN pushdown fires for both hnsw and ivf when AllowCosineANNPushdown=true.
	for _, annMode := range []string{"hnsw", "ivf"} {
		size5 := 5
		knnReq := &esast.SearchRequest{
			Size: &size5,
			KNN: []esast.KNNQuery{
				{
					Field:         "vec",
					QueryVector:   []float64{1, 0, 0},
					K:             5,
					NumCandidates: 20,
				},
			},
		}
		planOn, err := NewTranspiler(sc, TranspilerOptions{
			VectorANNMode:          annMode,
			AllowANNPushdown:       true,
			AllowCosineANNPushdown: true,
		}).BuildSearchPlan(knnReq)
		if err != nil {
			t.Fatalf("cosine ANN plan (%s) failed: %v", annMode, err)
		}
		if !strings.Contains(planOn.HitsSQL, "inner_product_approximate(") {
			t.Fatalf("expected inner_product_approximate pushdown for %s cosine KNN, got:\n%s", annMode, planOn.HitsSQL)
		}
		planOff, err := NewTranspiler(sc, TranspilerOptions{
			VectorANNMode:          annMode,
			AllowANNPushdown:       true,
			AllowCosineANNPushdown: false,
		}).BuildSearchPlan(knnReq)
		if err != nil {
			t.Fatalf("exact cosine fallback (%s) failed: %v", annMode, err)
		}
		if strings.Contains(planOff.HitsSQL, "inner_product_approximate(") {
			t.Fatalf("did not expect approximate ANN pushdown when AllowCosineANNPushdown=false:\n%s", planOff.HitsSQL)
		}
	}
}

func FuzzDeepESASTTranspileDepthAndSQLCap(f *testing.F) {
	sc := schema.CompileIndexSchema("es_db", "fuzz_depth_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"status": {Type: "keyword"},
		},
	})
	f.Add(uint8(8), uint8(2), "ok")
	f.Add(uint8(72), uint8(1), "boom")
	f.Add(uint8(4), uint8(16), "val")
	f.Fuzz(func(t *testing.T, depth, width uint8, val string) {
		if len(val) > 64 {
			val = val[:64]
		}
		d := int(depth % 90)
		w := int(width%8) + 1
		clauses := make([]esast.Query, 0, w)
		for i := 0; i < w; i++ {
			clauses = append(clauses, esast.Query{
				Term: map[string]esast.TermEntry{
					"status": {Value: fmt.Sprintf("%s_%d", val, i)},
				},
			})
		}
		cur := &esast.Query{Bool: &esast.BoolQuery{Should: clauses}}
		for i := 0; i < d; i++ {
			cur = &esast.Query{Bool: &esast.BoolQuery{Filter: []esast.Query{*cur}}}
		}
		size10 := 10
		_, err := NewTranspiler(sc, TranspilerOptions{}).BuildSearchPlan(&esast.SearchRequest{Size: &size10, Query: cur})
		if d+1 > maxQueryCompileDepth && err == nil {
			t.Fatalf("expected depth error for depth=%d > %d", d+1, maxQueryCompileDepth)
		}
	})
}

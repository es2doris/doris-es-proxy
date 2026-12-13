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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound78_PushdownPlans_SearchAfter_RadialKNN_Slice_MinScoreZero(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r78_push", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"k":   {Type: "keyword"},
			"txt": {Type: "text"},
			"num": {Type: "integer"},
			"vec": {Type: "dense_vector", Dims: 3, Similarity: "l2_norm"},
		},
	})
	sc.VectorANNActive = true
	sc.VectorANNMode = "hnsw"
	sc.VectorANNColumns = map[string]bool{sc.Fields["vec"].ColumnName: true}

	tr := NewTranspiler(sc, TranspilerOptions{
		AllowANNPushdown: true,
		VectorANNMode:    "hnsw",
	})

	// 1. Flat search_after with TrackTotalHits=true still pushes WHERE + LIMIT directly without COUNT(*) OVER().
	size5 := 5
	saPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Size:           &size5,
		TrackTotalHits: true,
		Sort:           []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "k", Order: "asc"}}},
		SearchAfter:    []any{"alpha"},
	})
	if err != nil {
		t.Fatalf("BuildSearchPlan(search_after) failed: %v", err)
	}
	if strings.Contains(saPlan.HitsSQL, "COUNT(*) OVER()") || !strings.Contains(saPlan.HitsSQL, "CAST(-1 AS BIGINT) AS `_total_hits`") {
		t.Fatalf("expected flat search_after SQL without window count, got:\n%s", saPlan.HitsSQL)
	}

	// 2. Radial kNN (min_score / max_distance / similarity) must NEVER route to approximate ANN.
	minSc := 0.5
	maxDist := 1.2
	for _, kq := range []esast.KNNQuery{
		{Field: "vec", QueryVector: []float64{1, 0, 0}, K: 5, HasK: true, MinScore: &minSc},
		{Field: "vec", QueryVector: []float64{1, 0, 0}, K: 5, HasK: true, MaxDistance: &maxDist},
		{Field: "vec", QueryVector: []float64{1, 0, 0}, K: 5, HasK: true, Similarity: &minSc},
	} {
		fn, _, useANN := tr.resolveKNNANNFuncR67(&kq, "vec", sc.Fields["vec"], "float", "l2_norm", nil, nil)
		if useANN || fn != "" {
			t.Fatalf("expected radial kNN filter to disable ANN top-K pushdown, got useANN=%v fn=%q", useANN, fn)
		}
	}

	// 3. req.Slice compiles MURMUR_HASH3_32 modulo SQL predicate for _id and mapped keyword/scalar fields.
	sIDPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Size:  &size5,
		Slice: &esast.SliceSpec{ID: 1, Max: 3},
	})
	if err != nil || !strings.Contains(sIDPlan.HitsSQL, "MURMUR_HASH3_32(`_id`)") || !strings.Contains(sIDPlan.HitsSQL, "% 3 = 1") {
		t.Fatalf("expected MURMUR_HASH3_32(_id) %% 3 = 1 in SQL, err=%v sql:\n%s", err, sIDPlan.HitsSQL)
	}
	sNumPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Size:  &size5,
		Slice: &esast.SliceSpec{ID: 0, Max: 2, Field: "num"},
	})
	if err != nil || !strings.Contains(sNumPlan.HitsSQL, "MURMUR_HASH3_32(CAST(`") || !strings.Contains(sNumPlan.HitsSQL, "% 2 = 0") {
		t.Fatalf("expected numeric slice cast + MURMUR_HASH3_32 in SQL, err=%v sql:\n%s", err, sNumPlan.HitsSQL)
	}

	// 4. min_score + size=0 pushes score filter into AggsSQL.
	zero := 0
	msVal := 0.25
	msPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Size:     &zero,
		MinScore: &msVal,
		Query:    &esast.Query{Match: map[string]esast.MatchEntry{"txt": {Query: "hello"}}},
	})
	if err != nil || msPlan.AggsSQL == "" || !strings.Contains(msPlan.AggsSQL, ">= 0.25") {
		t.Fatalf("expected min_score filter in AggsSQL, err=%v sql:\n%s", err, msPlan.AggsSQL)
	}
}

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

func TestRound77_FlatSearchAfterAndBoolWrappedKNNANN(t *testing.T) {
	t.Parallel()

	var m esast.MappingSpec
	if err := json.Unmarshal([]byte(`{
		"properties": {
			"cat": {"type": "keyword"},
			"ts": {"type": "long"},
			"title": {"type": "text"},
			"vec": {"type": "dense_vector", "dims": 3, "index": true, "similarity": "l2_norm"}
		}
	}`), &m); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	sc := schema.CompileIndexSchema("es_db", "r77_push", &m)
	sc.VectorANNActive = true
	tr := NewTranspiler(sc, TranspilerOptions{
		AllowANNPushdown: true,
		VectorANNMode:    "hnsw",
		ES8Compat:        true,
	})

	// 1. Flat search_after without track_total_hits and without _score in sort
	var flatReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 5,
		"track_total_hits": false,
		"sort": [{"ts": "asc"}, {"_id": "asc"}],
		"search_after": [100, "doc-2"]
	}`), &flatReq); err != nil {
		t.Fatalf("unmarshal flatReq: %v", err)
	}
	flatPlan, err := tr.BuildSearchPlan(&flatReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan flat search_after failed: %v", err)
	}
	if strings.Contains(flatPlan.HitsSQL, ") `_scored`") || strings.Contains(flatPlan.HitsSQL, "COUNT(*) OVER()") {
		t.Fatalf("expected flat SELECT without _scored subquery or COUNT(*) OVER(), got:\n%s", flatPlan.HitsSQL)
	}
	if !strings.Contains(flatPlan.HitsSQL, "LIMIT 5 OFFSET 0") {
		t.Fatalf("expected LIMIT 5 OFFSET 0, got:\n%s", flatPlan.HitsSQL)
	}

	// 2. Round 78: track_total_hits: true also uses flat search_after with CAST(-1 AS BIGINT) AS _total_hits (count runs in parallel),
	// whereas sorting by _score keeps the _scored wrapper.
	var trackedReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 5,
		"track_total_hits": true,
		"sort": [{"ts": "asc"}, {"_id": "asc"}],
		"search_after": [100, "doc-2"]
	}`), &trackedReq); err != nil {
		t.Fatalf("unmarshal trackedReq: %v", err)
	}
	trackedPlan, err := tr.BuildSearchPlan(&trackedReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan tracked search_after failed: %v", err)
	}
	if strings.Contains(trackedPlan.HitsSQL, ") `_scored`") || !strings.Contains(trackedPlan.HitsSQL, "CAST(-1 AS BIGINT) AS `_total_hits`") {
		t.Fatalf("expected flat search_after with sentinel _total_hits when track_total_hits=true, got:\n%s", trackedPlan.HitsSQL)
	}
	var scoreTrackedReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 5,
		"track_total_hits": true,
		"sort": ["_score", {"_id": "asc"}],
		"search_after": [1.0, "doc-2"]
	}`), &scoreTrackedReq); err != nil {
		t.Fatalf("unmarshal scoreTrackedReq: %v", err)
	}
	scoreTrackedPlan, err := tr.BuildSearchPlan(&scoreTrackedReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan score tracked search_after failed: %v", err)
	}
	if !strings.Contains(scoreTrackedPlan.HitsSQL, ") `_scored`") || !strings.Contains(scoreTrackedPlan.HitsSQL, "COUNT(*) OVER()") {
		t.Fatalf("expected _scored wrapper when sorting by _score with search_after, got:\n%s", scoreTrackedPlan.HitsSQL)
	}

	// 3. bool-wrapped knn uses l2_distance_approximate ANN pushdown
	var boolKNNReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 3,
		"query": {
			"bool": {
				"must": [{"knn": {"field": "vec", "query_vector": [1, 2, 3], "k": 3}}],
				"filter": [{"term": {"cat": "books"}}]
			}
		}
	}`), &boolKNNReq); err != nil {
		t.Fatalf("unmarshal boolKNNReq: %v", err)
	}
	boolKNNPlan, err := tr.BuildSearchPlan(&boolKNNReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan boolKNNReq failed: %v", err)
	}
	if !strings.Contains(boolKNNPlan.HitsSQL, "l2_distance_approximate(") {
		t.Fatalf("expected bool-wrapped knn to push down l2_distance_approximate, got:\n%s", boolKNNPlan.HitsSQL)
	}
}

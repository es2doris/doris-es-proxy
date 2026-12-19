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

func TestRound79_DateHistogram_DaysAddSecondsAdd_AvoidsInt32Overflow(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r79_dh_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts": {Type: "date"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	sizeZero := 0
	req := &esast.SearchRequest{
		Size: &sizeZero,
		Aggs: map[string]esast.AggSpec{
			"by_month": {
				DateHistogram: &esast.DateHistogramAggSpec{
					Field:            "ts",
					CalendarInterval: "month",
					TimeZone:         "America/New_York",
				},
			},
			"by_hour_dst": {
				DateHistogram: &esast.DateHistogramAggSpec{
					Field:         "ts",
					FixedInterval: "1h",
					TimeZone:      "America/New_York",
				},
			},
		},
	}
	plan, err := tr.BuildSearchPlan(req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(plan.AggsSQL, "DAYS_ADD(") || !strings.Contains(plan.AggsSQL, "SECONDS_ADD(DAYS_ADD(") {
		t.Fatalf("expected DAYS_ADD + SECONDS_ADD decomposition in AggsSQL, got:\n%s", plan.AggsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "86400.0") {
		t.Fatalf("expected 86400s day/remainder split in AggsSQL, got:\n%s", plan.AggsSQL)
	}
}

func TestRound79_KNN_ANNLimitHonorsNumCandidates(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r79_knn_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"emb": {Type: "dense_vector", Dims: 3, Similarity: "l2_norm"},
			"tag": {Type: "keyword"},
		},
	})
	sc.DorisDB = "es_compat"
	sc.DorisTable = "r79_knn_idx"
	sc.VectorANNActive = true
	sc.VectorANNMode = "hnsw"

	tr := NewTranspiler(sc, TranspilerOptions{AllowANNPushdown: true, VectorANNMode: "hnsw"})
	size := 5
	req := &esast.SearchRequest{
		Size: &size,
		KNN: []esast.KNNQuery{
			{
				Field:         "emb",
				QueryVector:   []float64{1, 0, 0},
				K:             5,
				NumCandidates: 400,
			},
		},
	}
	plan, err := tr.BuildSearchPlan(req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(plan.HitsSQL, "LIMIT 400)") {
		t.Fatalf("expected ANN subquery LIMIT 400 matching NumCandidates, got:\n%s", plan.HitsSQL)
	}
}

func TestRound79_UseDoris4SearchFunc_ScoreConsistencyGates(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r79_d4_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"grp":   {Type: "keyword"},
			"emb":   {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
		},
	})
	sc.DorisDB = "es_compat"
	sc.DorisTable = "r79_d4_idx"

	tr := NewTranspiler(sc, TranspilerOptions{
		UseDoris4SearchFunc: true,
		AllowANNPushdown:    true,
		VectorANNMode:       "hnsw",
	})
	size := 5
	minScore := 0.5
	matchQ := &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}}

	// 1. Plain match uses native score() directly in HitsSQL (Round 83 drops REGEXP_REPLACE wrapper).
	plainPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{Size: &size, Query: matchQ})
	if err != nil {
		t.Fatalf("plain BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(plainPlan.HitsSQL, "CAST(score() AS DOUBLE) AS `_score`") {
		t.Fatalf("expected direct score() in plain HitsSQL, got:\n%s", plainPlan.HitsSQL)
	}

	// 2. MinScore, Collapse, PIT, SearchAfter must not inject score() in HitsSQL.
	cases := []struct {
		name string
		req  *esast.SearchRequest
	}{
		{
			name: "min_score",
			req:  &esast.SearchRequest{Size: &size, Query: matchQ, MinScore: &minScore},
		},
		{
			name: "collapse",
			req:  &esast.SearchRequest{Size: &size, Query: matchQ, Collapse: &esast.CollapseSpec{Field: "grp"}},
		},
		{
			name: "pit",
			req:  &esast.SearchRequest{Size: &size, Query: matchQ, PIT: &esast.PITSpec{ID: "pit-1"}},
		},
		{
			name: "search_after",
			req: &esast.SearchRequest{
				Size:        &size,
				Query:       matchQ,
				Sort:        esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
				SearchAfter: []any{"doc-1"},
			},
		},
	}
	for _, tc := range cases {
		p, pErr := tr.BuildSearchPlan(tc.req)
		if pErr != nil {
			t.Fatalf("%s BuildSearchPlan failed: %v", tc.name, pErr)
		}
		if strings.Contains(p.HitsSQL, "score()") {
			t.Fatalf("%s must not inject score() into HitsSQL:\n%s", tc.name, p.HitsSQL)
		}
	}

	// 3. Hybrid Query + KNN must preserve combined KNN score in activeMainScoreSQL.
	hybridPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Size:  &size,
		Query: matchQ,
		KNN:   []esast.KNNQuery{{Field: "emb", QueryVector: []float64{1, 0, 0}, K: 3, NumCandidates: 20}},
	})
	if err != nil {
		t.Fatalf("hybrid BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(hybridPlan.HitsSQL, "_knn") && !strings.Contains(tr.activeMainScoreSQL, "+") {
		t.Fatalf("expected combined non-score main score in activeMainScoreSQL, got %q", tr.activeMainScoreSQL)
	}
}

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

package esast

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRound72_LinearRetrieverAndHybridQueryAST(t *testing.T) {
	t.Parallel()

	// Valid linear retriever + LowerRetrieverToSearchRequest
	validReqJSON := `{
		"size": 5,
		"retriever": {
			"linear": {
				"retrievers": [
					{
						"retriever": {"standard": {"query": {"match": {"title": "doris"}}}},
						"weight": 0.4,
						"normalizer": "minmax"
					},
					{
						"retriever": {"knn": {"field": "vec", "query_vector": [1.0, 0.0], "k": 5, "num_candidates": 10}},
						"weight": 0.6,
						"normalizer": "l2"
					}
				],
				"rank_window_size": 25,
				"min_score": 0.1,
				"filter": {"term": {"status": "published"}}
			}
		}
	}`
	var req SearchRequest
	if err := json.Unmarshal([]byte(validReqJSON), &req); err != nil {
		t.Fatalf("unexpected linear retriever unmarshal error: %v", err)
	}
	if req.Retriever == nil || req.Retriever.Linear == nil || len(req.Retriever.Linear.Retrievers) != 2 {
		t.Fatalf("expected 2 linear sub-retrievers, got %#v", req.Retriever)
	}
	LowerRetrieverToSearchRequest(&req)
	if req.Query == nil || req.Query.Bool == nil || req.MinScore == nil || *req.MinScore != 0.1 {
		t.Fatalf("expected lowered linear retriever filter & min_score, got query=%#v minScore=%v", req.Query, req.MinScore)
	}

	// Invalid linear retriever cases
	badRetrievers := []struct {
		name string
		raw  string
		want string
	}{
		{"non_object", `{"linear":"bad"}`, "must be an object"},
		{"unknown_field", `{"linear":{"unknown_f":1}}`, "unknown field"},
		{"empty_retrievers", `{"linear":{"retrievers":[]}}`, "requires non-empty"},
		{"missing_inner_retriever", `{"linear":{"retrievers":[{"weight":1.0}]}}`, "requires [retriever]"},
		{"negative_weight", `{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"weight":-0.5}]}}`, "non-negative"},
		{"unknown_normalizer", `{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"normalizer":"zscore"}]}}`, "unknown [normalizer]"},
		{"bad_rank_window", `{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}}}],"rank_window_size":0}}`, "rank_window_size"},
		{"negative_min_score", `{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}}}],"min_score":-1}}`, "min_score"},
	}
	for _, tc := range badRetrievers {
		var r RetrieverSpec
		err := json.Unmarshal([]byte(tc.raw), &r)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected error containing %q, got %v", tc.name, tc.want, err)
		}
	}

	// Valid hybrid query + invalid hybrid queries
	var hq Query
	if err := json.Unmarshal([]byte(`{
		"hybrid": {
			"queries": [
				{"match": {"body": "search"}},
				{"term": {"tag": "v3"}}
			],
			"pagination_depth": 50,
			"filter": {"term": {"active": true}},
			"boost": 1.5
		}
	}`), &hq); err != nil {
		t.Fatalf("unexpected valid hybrid query error: %v", err)
	}
	if hq.Hybrid == nil || len(hq.Hybrid.Queries) != 2 || hq.Hybrid.PaginationDepth == nil || *hq.Hybrid.PaginationDepth != 50 {
		t.Fatalf("unexpected hybrid query AST: %#v", hq.Hybrid)
	}

	badQueries := []struct {
		name string
		raw  string
		want string
	}{
		{"empty_queries", `{"hybrid":{"queries":[]}}`, "non-empty [queries]"},
		{"zero_pagination_depth", `{"hybrid":{"queries":[{"match_all":{}}],"pagination_depth":0}}`, "pagination_depth"},
		{"negative_boost", `{"hybrid":{"queries":[{"match_all":{}}],"boost":-1.0}}`, "non-negative"},
	}
	for _, tc := range badQueries {
		var q Query
		err := json.Unmarshal([]byte(tc.raw), &q)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}

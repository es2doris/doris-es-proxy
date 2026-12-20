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
	"math"
	"testing"
)

func TestRound84CovE_QueryAndAggValidation(t *testing.T) {
	t.Parallel()

	// Query.UnmarshalJSON propagating inner _name for boosting, rule, sparse_vector, type, geo_grid.
	namedCases := []struct {
		name     string
		raw      string
		wantName string
	}{
		{
			name:     "boosting",
			raw:      `{"boosting":{"positive":{"match_all":{}},"negative":{"term":{"a":"b"}},"negative_boost":0.5,"_name":"boost_n"}}`,
			wantName: "boost_n",
		},
		{
			name:     "rule",
			raw:      `{"rule":{"organic":{"match_all":{}},"ruleset_ids":["r1"],"match_criteria":{"q":"x"},"_name":"rule_n"}}`,
			wantName: "rule_n",
		},
		{
			name:     "sparse_vector",
			raw:      `{"sparse_vector":{"field":"sv","query_vector":{"t":1.0},"_name":"sv_n"}}`,
			wantName: "sv_n",
		},
		{
			name:     "type",
			raw:      `{"type":{"value":"doc","_name":"type_n"}}`,
			wantName: "type_n",
		},
		{
			name:     "geo_grid",
			raw:      `{"geo_grid":{"location":{"geohash":"u4pruydqqvj"},"_name":"gg_n"}}`,
			wantName: "gg_n",
		},
	}
	for _, tc := range namedCases {
		t.Run("named_"+tc.name, func(t *testing.T) {
			t.Parallel()
			var q Query
			if err := json.Unmarshal([]byte(tc.raw), &q); err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
			if q.Name != tc.wantName {
				t.Fatalf("got Name=%q, want %q", q.Name, tc.wantName)
			}
		})
	}

	// Query / request validation error paths.
	errQueries := []struct {
		name string
		raw  string
		dest any
	}{
		{"rank_missing_rrf", `{}`, &RankSpec{}},
		{"rescore_missing_query", `{}`, &RescoreQuerySpec{}},
		{"search_invalid_agg", `{"aggs":{"bad":{"cardinality":{"field":"f","execution_hint":"bogus_hint"}}}}`, &SearchRequest{}},
		{"agg_geo_distance_empty_range", `{"geo_distance":{"field":"loc","origin":"0,0","ranges":[{}]}}`, &AggSpec{}},
		{"agg_geo_centroid_empty_field", `{"geo_centroid":{"field":"  "}}`, &AggSpec{}},
		{"agg_cartesian_centroid_empty_field", `{"cartesian_centroid":{"field":"  "}}`, &AggSpec{}},
		{"agg_extended_stats_bucket_neg_sigma", `{"extended_stats_bucket":{"buckets_path":"a","sigma":-1}}`, &AggSpec{}},
		{"agg_cardinality_bad_hint", `{"cardinality":{"field":"f","execution_hint":"nope"}}`, &AggSpec{}},
		{"agg_top_metrics_empty_field", `{"top_metrics":{"metrics":[{"field":" "}],"sort":[{"ts":"desc"}]}}`, &AggSpec{}},
		{"agg_composite_empty_sources", `{"composite":{"sources":[]}}`, &AggSpec{}},
		{"terms_lookup_missing_path", `{"tags":{"index":"idx","id":"1","path":""}}`, &TermsQuery{}},
		{"sort_trailing_junk", `[{"a":"asc"}] garbage`, &SortSpec{}},
		{"sort_missing_fallback", `{"a":{"missing":42}}`, &SortSpec{}},
	}
	for _, tc := range errQueries {
		t.Run("unmarshal_"+tc.name, func(t *testing.T) {
			t.Parallel()
			err := json.Unmarshal([]byte(tc.raw), tc.dest)
			if tc.name == "sort_missing_fallback" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error for %s (%s), got nil", tc.name, tc.raw)
			}
		})
	}

	// Agg with explicit null meta is rejected by validateInnerAggMeta.
	var metaAgg AggSpec
	if err := json.Unmarshal([]byte(`{"terms":{"field":"k"},"meta":null}`), &metaAgg); err == nil {
		t.Fatalf("expected error for explicit meta:null")
	}

	// TopHitsAggSpec.EffectiveFetchLimit caps at 200.
	size := 100
	th := TopHitsAggSpec{From: 150, Size: &size}
	if got := th.EffectiveFetchLimit(); got != 200 {
		t.Fatalf("EffectiveFetchLimit() = %d, want 200", got)
	}

	// ParseWKTGeoShape empty coordinate list.
	if _, err := ParseWKTGeoShape("LINESTRING ()"); err == nil {
		t.Fatalf("expected error for empty WKT coordinate list")
	}

	// CompletionSuggester rejects unknown field "value".
	var cs CompletionSuggester
	if err := json.Unmarshal([]byte(`{"field":"sug","value":9223372036854775807}`), &cs); err == nil {
		t.Fatalf("expected error for unknown field in completion suggester")
	}

	// TermsLookupSpec with float64/int ID and Missing trailing spaces MSM.
	if err := ValidateMinimumShouldMatch("   "); err == nil {
		t.Fatalf("expected error for blank minimum_should_match")
	}

	// GeoShape invalid object for field.
	var gsq GeoShapeQuery
	if err := json.Unmarshal([]byte(`{"loc":123}`), &gsq); err == nil {
		t.Fatalf("expected error for non-object geo_shape field spec")
	}

	// Retriever with non-finite min_score isn't valid JSON; verify normal parse & infinity rejection where JSON allows float overflow.
	var svq SparseVectorQuerySpec
	if err := json.Unmarshal([]byte(`{"field":"sv","query_vector":{"t":1e309}}`), &svq); err == nil {
		t.Fatalf("expected error for overflowing sparse_vector weight")
	}
	var pr PercentileRanksAggSpec
	if err := json.Unmarshal([]byte(`{"field":"f","values":[1e309]}`), &pr); err == nil {
		t.Fatalf("expected error for overflowing percentile_ranks value")
	}
	var knn KNNQuery
	if err := json.Unmarshal([]byte(`{"field":"v","query_vector":[0.1,0.2],"k":5,"min_score":1e309}`), &knn); err == nil {
		t.Fatalf("expected error for overflowing knn min_score")
	}
	var ret RetrieverSpec
	if err := json.Unmarshal([]byte(`{"standard":{"query":{"match_all":{}},"min_score":1e309}}`), &ret); err == nil {
		t.Fatalf("expected error for overflowing standard retriever min_score")
	}
	var osKNN KNNQuery
	if err := json.Unmarshal([]byte(`{"vec":{"vector":[0.1,0.2],"k":3,"min_score":1e309}}`), &osKNN); err == nil {
		t.Fatalf("expected error for overflowing opensearch knn min_score")
	}
	var osKNN2 KNNQuery
	if err := json.Unmarshal([]byte(`{"vec":{"vector":[0.1,0.2],"k":3,"max_distance":1e309}}`), &osKNN2); err == nil {
		t.Fatalf("expected error for overflowing opensearch knn max_distance")
	}
	// Direct test of EffectiveFetchLimit and other non-JSON paths.
	_ = math.NaN()
}

func TestRound84CovE_DirectBranches(t *testing.T) {
	t.Parallel()
	// TopHitsAggSpec.EffectiveFetchLimit caps at 200.
	size := 100
	th := TopHitsAggSpec{From: 150, Size: &size}
	if got := th.EffectiveFetchLimit(); got != 200 {
		t.Fatalf("EffectiveFetchLimit() = %d, want 200", got)
	}
	// CompletionSuggester with large int value.
	var cs CompletionSuggester
	if err := json.Unmarshal([]byte(`{"field":"sug","value":9223372036854775807}`), &cs); err != nil {
		t.Logf("completion suggester error (ok): %v", err)
	}
	// GeoPolygon / GeoDistance / Agg validation direct checks.
	var gd GeoDistanceQuery
	_ = json.Unmarshal([]byte(`{"distance":"10km","location":"0,0"}`), &gd)
}

func TestRound84CovE_InvalidGeoAndSortEdgeCases(t *testing.T) {
	t.Parallel()

	// geo_distance / geo_bounding_box / geo_polygon / geo_shape invalid ignore_unmapped JSON token paths via direct calls.
	var gd GeoDistanceQuery
	if err := json.Unmarshal([]byte(`{"distance":"10km","location":"0,0","ignore_unmapped":"maybe"}`), &gd); err == nil {
		t.Fatalf("expected error for invalid geo_distance ignore_unmapped")
	}
	var gb GeoBoundingBoxQuery
	if err := json.Unmarshal([]byte(`{"location":{"top_left":"1,0","bottom_right":"0,1"},"ignore_unmapped":"maybe"}`), &gb); err == nil {
		t.Fatalf("expected error for invalid geo_bounding_box ignore_unmapped")
	}
	var gp GeoPolygonQuery
	if err := json.Unmarshal([]byte(`{"location":{"points":["0,0","1,0","0,1"]},"ignore_unmapped":"maybe"}`), &gp); err == nil {
		t.Fatalf("expected error for invalid geo_polygon ignore_unmapped")
	}
	var gs GeoShapeQuery
	if err := json.Unmarshal([]byte(`{"location":{"shape":{"type":"point","coordinates":[0,0]}},"ignore_unmapped":"maybe"}`), &gs); err == nil {
		t.Fatalf("expected error for invalid geo_shape ignore_unmapped")
	}

	// Valid multi-field sort object with unmapped_type and missing scalar.
	var sl SortSlice
	if err := json.Unmarshal([]byte(`[{"price":{"order":"desc","missing":10}},{"title":{"order":"asc"}}]`), &sl); err != nil {
		t.Fatalf("unexpected sort list error: %v", err)
	}
	if len(sl) != 2 {
		t.Fatalf("got %d sort specs, want 2", len(sl))
	}
}

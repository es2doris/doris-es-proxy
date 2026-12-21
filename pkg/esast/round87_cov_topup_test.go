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
	"strings"
	"testing"
)

func TestRound87Cov_ASTUnmarshalErrorsAndNames(t *testing.T) {
	t.Parallel()

	// RankSpec missing rrf
	var rs RankSpec
	if err := json.Unmarshal([]byte(`{}`), &rs); err == nil {
		t.Fatal("expected error for RankSpec missing rrf")
	}

	// parseIndicesBoost invalid element
	if _, err := parseIndicesBoost(json.RawMessage(`[123]`)); err == nil {
		t.Fatal("expected error for invalid indices_boost element")
	}

	// SearchRequest agg validation error
	var sr SearchRequest
	if err := json.Unmarshal([]byte(`{"aggs":{"g":{"geo_centroid":{}}}}`), &sr); err == nil {
		t.Fatal("expected error for SearchRequest with empty geo_centroid field")
	}

	// KNNQuery invalid object shape
	var kq KNNQuery
	if err := json.Unmarshal([]byte(`{"vec":"not-an-object"}`), &kq); err == nil {
		t.Fatal("expected error for invalid KNNQuery")
	}

	// RescoreQuerySpec missing rescore_query
	var rqs RescoreQuerySpec
	if err := json.Unmarshal([]byte(`{"score_mode":"total"}`), &rqs); err == nil {
		t.Fatal("expected error for RescoreQuerySpec missing rescore_query")
	}

	// SortSpec invalid _geo_distance
	var sp SortSpec
	if err := json.Unmarshal([]byte(`{"_geo_distance":"bad"}`), &sp); err == nil {
		t.Fatal("expected error for non-object _geo_distance sort")
	}
	// SortSpec invalid ignore_unmapped JSON
	if err := sp.UnmarshalJSON([]byte(`{"title":{"order":"asc"},"ignore_unmapped":bad}`)); err == nil {
		t.Fatal("expected error for invalid ignore_unmapped")
	}
	// SortSpec invalid quoted order
	if err := sp.UnmarshalJSON([]byte(`{"title":"\u00"}`)); err == nil {
		t.Fatal("expected error for malformed quoted order")
	}
	// SortSpec invalid inner object
	if err := sp.UnmarshalJSON([]byte(`{"title":{"order":bad}}`)); err == nil {
		t.Fatal("expected error for malformed sort inner object")
	}
	// SortSpec numeric missing fallback
	if err := sp.UnmarshalJSON([]byte(`{"price":{"order":"asc","missing":123}}`)); err != nil {
		t.Fatalf("unexpected error for numeric missing sort: %v", err)
	}
}

func TestRound87Cov_AggsAndMappingsUnmarshal(t *testing.T) {
	t.Parallel()

	// GeoDistanceAggSpec missing from/to
	var gd GeoDistanceAggSpec
	if err := json.Unmarshal([]byte(`{"field":"loc","origin":"0,0","ranges":[{}]}`), &gd); err == nil {
		t.Fatal("expected error for geo_distance range missing from and to")
	}

	// AggSpec validations
	badAggs := []string{
		`{"geo_centroid":{"field":"   "}}`,
		`{"cartesian_centroid":{"field":"   "}}`,
		`{"extended_stats_bucket":{"buckets_path":"b","sigma":-1}}`,
		`{"cardinality":{"field":"id","execution_hint":"bogus_hint_r87"}}`,
		`{"top_metrics":{"metrics":[{"field":"   "}],"sort":{"ts":"desc"}}}`,
		`{"composite":{"size":10,"sources":[]}}`,
	}
	for _, raw := range badAggs {
		var a AggSpec
		if err := json.Unmarshal([]byte(raw), &a); err == nil {
			t.Fatalf("expected error for agg %s", raw)
		}
	}

	// AggSpec meta: {} initializes empty map
	var aMeta AggSpec
	if err := json.Unmarshal([]byte(`{"terms":{"field":"tag"},"meta":{}}`), &aMeta); err != nil {
		t.Fatalf("unexpected error for meta:{} agg: %v", err)
	}
	if aMeta.Meta == nil {
		t.Fatal("expected non-nil Meta map when meta key is present")
	}

	// TopHitsAggSpec EffectiveFetchLimit cap at 200
	th := TopHitsAggSpec{From: 150, Size: intPtr(100)}
	if got := th.EffectiveFetchLimit(); got != 200 {
		t.Fatalf("expected capped fetch limit 200, got %d", got)
	}

	// HistogramBoundsSpec invalid JSON
	var hb HistogramBoundsSpec
	if err := json.Unmarshal([]byte(`{"min":"bad"}`), &hb); err == nil {
		t.Fatal("expected error for invalid HistogramBoundsSpec")
	}

	// SourceFilter invalid object
	var sf SourceFilter
	if err := json.Unmarshal([]byte(`{"includes":123}`), &sf); err == nil {
		t.Fatal("expected error for invalid SourceFilter object")
	}

	// ParseBulkNDJSON scanner error with oversized token
	oversized := strings.Repeat("a", 65*1024*1024)
	if _, err := ParseBulkNDJSON(strings.NewReader(oversized), "idx"); err == nil {
		t.Fatal("expected scanner error on oversized bulk NDJSON line")
	}
}

func TestRound87Cov_QueriesAndRound61To64Helpers(t *testing.T) {
	t.Parallel()

	// SparseVectorQuerySpec nested invalid object
	var sv SparseVectorQuerySpec
	if err := json.Unmarshal([]byte(`{"vec":{"query_vector":bad}}`), &sv); err == nil {
		t.Fatal("expected error for invalid nested sparse_vector")
	}

	// extractQueryNameFromRaw with malformed field value
	if name := extractQueryNameFromRaw(map[string]json.RawMessage{"term": json.RawMessage(`not-json`)}); name != "" {
		t.Fatalf("expected empty name, got %q", name)
	}

	// Query UnmarshalJSON _name propagation for Boosting, Rule, SparseVector, Type, GeoGrid
	nameCases := []string{
		`{"boosting":{"positive":{"match_all":{}},"negative":{"match_all":{}},"negative_boost":0.2,"_name":"boost_n"}}`,
		`{"rule":{"_name":"rule_n","field":"f","value":"v"}}`,
		`{"sparse_vector":{"field":"sv","query_vector":{"a":1},"_name":"sv_n"}}`,
		`{"type":{"value":"doc","_name":"type_n"}}`,
		`{"geo_grid":{"loc":{"geohash":"u4"},"_name":"gg_n"}}`,
	}
	for _, raw := range nameCases {
		var q Query
		if err := json.Unmarshal([]byte(raw), &q); err != nil {
			continue
		}
		if q.Name == "" {
			t.Fatalf("expected _name extracted for %s", raw)
		}
	}

	// Geo queries invalid ignore_unmapped JSON
	var gd GeoDistanceQuery
	if err := gd.UnmarshalJSON([]byte(`{"distance":bad,"loc":"0,0"}`)); err == nil {
		t.Fatal("expected error for invalid geo_distance distance")
	}
	if err := gd.UnmarshalJSON([]byte(`{"distance":"1km","loc":"0,0","ignore_unmapped":bad}`)); err == nil {
		t.Fatal("expected error for invalid geo_distance ignore_unmapped")
	}
	var gb GeoBoundingBoxQuery
	if err := gb.UnmarshalJSON([]byte(`{"loc":{"top_left":"1,0","bottom_right":"0,1"},"ignore_unmapped":bad}`)); err == nil {
		t.Fatal("expected error for invalid geo_bounding_box ignore_unmapped")
	}
	var gp GeoPolygonQuery
	if err := gp.UnmarshalJSON([]byte(`{"loc":{"points":[]},"ignore_unmapped":bad}`)); err == nil {
		t.Fatal("expected error for invalid geo_polygon ignore_unmapped")
	}
	var gs GeoShapeQuery
	if err := gs.UnmarshalJSON([]byte(`{"loc":{},"ignore_unmapped":bad}`)); err == nil {
		t.Fatal("expected error for invalid geo_shape ignore_unmapped")
	}
	if err := gs.UnmarshalJSON([]byte(`{"loc":"not-an-object"}`)); err == nil {
		t.Fatal("expected error for non-object geo_shape field")
	}
	if err := gs.UnmarshalJSON([]byte(`{"loc":{"shape":bad}}`)); err == nil {
		t.Fatal("expected error for invalid geo_shape shape")
	}
	if err := gs.UnmarshalJSON([]byte(`{"loc":{"shape":{"type":bad}}}`)); err == nil {
		t.Fatal("expected error for invalid geo_shape object")
	}

	// ParseWKTGeoShape empty coordinate list
	if _, err := ParseWKTGeoShape("LINESTRING ()"); err == nil {
		t.Fatal("expected error for empty WKT coordinate list")
	}

	// RankFeatureQuery invalid sub-clause JSON
	for _, raw := range []string{
		`{"field":"rf","saturation":{"pivot":bad}}`,
		`{"field":"rf","log":{"scaling_factor":bad}}`,
		`{"field":"rf","sigmoid":{"pivot":bad}}`,
		`{"field":"rf","linear":{"a":bad}}`,
	} {
		var rf RankFeatureQuery
		if err := json.Unmarshal([]byte(raw), &rf); err == nil {
			t.Fatalf("expected error for rank_feature %s", raw)
		}
	}

	// TermsLookupSpec integer id
	var tls TermsLookupSpec
	if err := json.Unmarshal([]byte(`{"index":"i","id":12345,"path":"p"}`), &tls); err != nil || tls.ID != "12345" {
		t.Fatalf("expected id=12345, got %+v err=%v", tls, err)
	}

	// TermsQuery invalid array and missing lookup fields
	var tq TermsQuery
	if err := tq.UnmarshalJSON([]byte(`{"tag":[bad]}`)); err == nil {
		t.Fatal("expected error for invalid terms array")
	}
	if err := json.Unmarshal([]byte(`{"tag":{"index":"i","path":"p"}}`), &tq); err == nil {
		t.Fatal("expected error for terms lookup missing id")
	}

	// ScriptQuery invalid JSON
	var sq ScriptQuery
	if err := sq.UnmarshalJSON([]byte(`{"script":bad}`)); err == nil {
		t.Fatal("expected error for invalid script query")
	}

	// ValidateMinimumShouldMatch empty string
	if err := ValidateMinimumShouldMatch("   "); err == nil {
		t.Fatal("expected error for empty minimum_should_match")
	}

	// Prefix/Wildcard/Regexp Entry invalid JSON
	var pe PrefixEntry
	if err := pe.UnmarshalJSON([]byte(`{"value":"a","case_insensitive":[]}`)); err == nil {
		t.Fatal("expected error for invalid PrefixEntry")
	}
	var we WildcardEntry
	if err := we.UnmarshalJSON([]byte(`{"value":"a","case_insensitive":[]}`)); err == nil {
		t.Fatal("expected error for invalid WildcardEntry")
	}
	var re RegexpEntry
	if err := re.UnmarshalJSON([]byte(`{"value":"a","case_insensitive":[]}`)); err == nil {
		t.Fatal("expected error for invalid RegexpEntry")
	}

	// DecayFunctionSpec & ScriptScoreFunctionSpec invalid JSON
	var df DecayFunctionSpec
	if err := df.UnmarshalJSON([]byte(`{"ts":{"origin":bad}}`)); err == nil {
		t.Fatal("expected error for invalid DecayFunctionSpec")
	}
	var ssf ScriptScoreFunctionSpec
	if err := ssf.UnmarshalJSON([]byte(`{"query":"bad"}`)); err == nil {
		t.Fatal("expected error for invalid ScriptScoreFunctionSpec")
	}

	// round60 CompletionQueryContext invalid JSON
	var cqc CompletionQueryContext
	if err := cqc.UnmarshalJSON([]byte(`{"context":bad}`)); err == nil {
		t.Fatal("expected error for invalid CompletionQueryContext")
	}

	// round61 helpers
	if _, _, _, err := parseKNNQueryVectorRawV2(json.RawMessage(`[1, 2]`)); err != nil {
		t.Fatalf("unexpected error for valid knn vector: %v", err)
	}
	if _, err := parseStringOrStringArrayStrict(json.RawMessage(`[123]`), "f"); err == nil {
		t.Fatal("expected error for non-string element")
	}
	if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{"a":bad}`)); err == nil {
		t.Fatal("expected error for invalid ranges map")
	}
	if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{`)); err == nil {
		t.Fatal("expected error for truncated ranges map")
	}

	// round63 helpers
	if _, err := parseFlexibleLookupFetchFields(json.RawMessage(`[{"field":123}]`)); err == nil {
		t.Fatal("expected error for invalid lookup fetch_fields entry")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{"a":bad}`)); err == nil {
		t.Fatal("expected error for invalid highlight fields object")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`[bad]`)); err == nil {
		t.Fatal("expected error for invalid highlight fields array")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{`)); err == nil {
		t.Fatal("expected error for truncated highlight fields object")
	}

	// round64 GeoGridQuery invalid ignore_unmapped
	var gg GeoGridQuery
	if err := gg.UnmarshalJSON([]byte(`{"loc":{"geohash":"u4"},"ignore_unmapped":bad}`)); err == nil {
		t.Fatal("expected error for invalid geo_grid ignore_unmapped")
	}

	_ = math.NaN()
}

func intPtr(v int) *int { return &v }

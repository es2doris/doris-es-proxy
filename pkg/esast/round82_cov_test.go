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
	"testing"
)

func TestRound82Cov_QueryUnmarshalBranches(t *testing.T) {
	t.Parallel()

	// Named query propagation in Query.UnmarshalJSON.
	namedCases := []struct {
		name string
		raw  string
		want string
	}{
		{"boosting", `{"boosting":{"_name":"nb","positive":{"match_all":{}},"negative":{"match_all":{}},"negative_boost":0.5}}`, "nb"},
		{"rule", `{"rule":{"_name":"nr","ruleset_id":"rs1","match_criteria":{"k":"v"},"organic":{"match_all":{}}}}`, "nr"},
		{"sparse_vector", `{"sparse_vector":{"_name":"nsv","field":"vec","query_vector":{"a":1.0}}}`, "nsv"},
		{"type", `{"type":{"_name":"nt","value":"doc"}}`, "nt"},
		{"geo_grid", `{"geo_grid":{"_name":"ngg","loc":{"geohash":"u4pruy"}}}`, "ngg"},
	}
	for _, tc := range namedCases {
		var q Query
		if err := json.Unmarshal([]byte(tc.raw), &q); err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if q.Name != tc.want {
			t.Fatalf("%s: expected Name=%q, got %q", tc.name, tc.want, q.Name)
		}
	}

	// Error paths in query spec unmarshalers (type mismatches / validation).
	errQueries := []struct {
		name string
		raw  string
		dst  func() json.Unmarshaler
	}{
		{"rule_bad_type", `{"ruleset_id":123}`, func() json.Unmarshaler { return &RuleQuerySpec{} }},
		{"geobbox_bad_type", `{"type":123,"loc":{"top_left":[0,0],"bottom_right":[0,0]}}`, func() json.Unmarshaler { return &GeoBoundingBoxQuery{} }},
		{"geoshape_bad_field_val", `{"loc":"not-an-object"}`, func() json.Unmarshaler { return &GeoShapeQuery{} }},
		{"wrapper_bad_query_type", `{"query":123}`, func() json.Unmarshaler { return &WrapperQuery{} }},
		{"pinned_doc_bad_index", `{"_index":123,"_id":"1"}`, func() json.Unmarshaler { return &PinnedDoc{} }},
		{"pinned_bad_organic", `{"ids":["1"],"organic":123}`, func() json.Unmarshaler { return &PinnedQuery{} }},
		{"mlt_bad_min_term_freq", `{"min_term_freq":"abc"}`, func() json.Unmarshaler { return &MoreLikeThisQuery{} }},
		{"distance_feature_bad_field", `{"field":123}`, func() json.Unmarshaler { return &DistanceFeatureQuery{} }},
		{"has_child_bad_type", `{"type":123}`, func() json.Unmarshaler { return &HasChildQuery{} }},
		{"has_parent_bad_type", `{"parent_type":123}`, func() json.Unmarshaler { return &HasParentQuery{} }},
		{"parent_id_bad_type", `{"type":123,"id":"1"}`, func() json.Unmarshaler { return &ParentIDQuery{} }},
		{"percolate_bad_ignore_unmapped", `{"field":"q","document":{},"ignore_unmapped":"maybe"}`, func() json.Unmarshaler { return &PercolateQuery{} }},
		{"percolate_bad_boost", `{"field":"q","document":{},"boost":-1}`, func() json.Unmarshaler { return &PercolateQuery{} }},
		{"boosting_bad_neg_boost", `{"negative_boost":"bad"}`, func() json.Unmarshaler { return &BoostingQuery{} }},
		{"boosting_bad_boost", `{"positive":{"match_all":{}},"negative":{"match_all":{}},"negative_boost":0.5,"boost":-1}`, func() json.Unmarshaler { return &BoostingQuery{} }},
		{"terms_missing_lookup_id", `{"f":{"index":"i","path":"p"}}`, func() json.Unmarshaler { return &TermsQuery{} }},
		{"terms_set_bad_terms", `{"terms":"not-an-array"}`, func() json.Unmarshaler { return &TermsSetEntry{} }},
		{"combined_fields_bad_op", `{"query":"hi","operator":123}`, func() json.Unmarshaler { return &CombinedFieldsQuery{} }},
		{"script_score_bad_query", `{"query":123}`, func() json.Unmarshaler { return &ScriptScoreQuery{} }},
		{"term_entry_bad_name", `{"_name":123,"value":"x"}`, func() json.Unmarshaler { return &TermEntry{} }},
		{"ids_bad_name", `{"_name":123,"values":["1"]}`, func() json.Unmarshaler { return &IdsQuery{} }},
		{"range_cond_bad_relation", `{"relation":123}`, func() json.Unmarshaler { return &RangeCond{} }},
		{"match_bad_operator", `{"query":"hi","operator":123}`, func() json.Unmarshaler { return &MatchEntry{} }},
		{"multi_match_bad_operator", `{"query":"hi","operator":123}`, func() json.Unmarshaler { return &MultiMatchQuery{} }},
		{"decay_bad_decay", `{"loc":{"origin":"0,0","scale":"1km","decay":"bad"}}`, func() json.Unmarshaler { return &DecayFunctionSpec{} }},
		{"random_score_bad_field", `{"field":123}`, func() json.Unmarshaler { return &RandomScoreSpec{} }},
		{"script_score_fn_bad_type", `{"script":{"source":123}}`, func() json.Unmarshaler { return &ScriptScoreFunctionSpec{} }},
		{"geo_grid_bad_ignore_unmapped", `{"loc":{"geohash":"u4"},"ignore_unmapped":[]}`, func() json.Unmarshaler { return &GeoGridQuery{} }},
	}
	for _, tc := range errQueries {
		if err := tc.dst().UnmarshalJSON([]byte(tc.raw)); err == nil {
			t.Errorf("%s: expected error for %s", tc.name, tc.raw)
		}
	}

	// CombinedFieldsQuery valid boost path.
	var cfq CombinedFieldsQuery
	if err := cfq.UnmarshalJSON([]byte(`{"query":"hi","fields":["a"],"boost":2.5}`)); err != nil {
		t.Fatalf("combined_fields valid boost failed: %v", err)
	}
	if cfq.Boost == nil || *cfq.Boost != 2.5 {
		t.Fatalf("expected boost 2.5, got %v", cfq.Boost)
	}

	// Direct helper calls.
	if _, err := ParseWKTGeoShape("LINESTRING ()"); err == nil {
		t.Fatalf("expected error for empty WKT LINESTRING")
	}
	if err := validatePositiveScaleOrPivot(true, "test"); err == nil {
		t.Fatalf("expected error for bool scale")
	}
	if err := validateNonNegativeOffset("-5s", "test"); err == nil {
		t.Fatalf("expected error for negative offset")
	}
	if _, err := parseGeoCoordFloat(json.RawMessage(`{`)); err == nil {
		t.Fatalf("expected error for malformed geo coord")
	}
	if err := ValidateMinimumShouldMatch("   "); err == nil {
		t.Fatalf("expected error for whitespace minimum_should_match")
	}
	var tls TermsLookupSpec
	if err := tls.UnmarshalJSON([]byte(`{"index":"i","id":123,"path":"p"}`)); err != nil {
		t.Fatalf("TermsLookupSpec numeric id failed: %v", err)
	}
	if tls.ID != "123" {
		t.Fatalf("expected ID=123, got %q", tls.ID)
	}
}

func TestRound82Cov_AstAndAggBranches(t *testing.T) {
	t.Parallel()

	// ast.go branches.
	var rank RankSpec
	if err := rank.UnmarshalJSON([]byte(`{}`)); err == nil {
		t.Fatalf("expected error for empty rank spec")
	}
	var ret RetrieverSpec
	for _, raw := range []string{
		`{"knn":{"k":"bad","field":"v","query_vector":[1,2]}}`,
		`{"rule":{"ruleset_id":123}}`,
		`{"text_similarity_reranker":{"field":123}}`,
		`{"linear":{"retrievers":"bad"}}`,
	} {
		if err := ret.UnmarshalJSON([]byte(raw)); err == nil {
			t.Errorf("RetrieverSpec: expected error for %s", raw)
		}
	}
	var sr SearchRequest
	if err := sr.UnmarshalJSON([]byte(`{"point_in_time":{"id":123}}`)); err == nil {
		t.Fatalf("expected error for invalid point_in_time")
	}
	if err := sr.UnmarshalJSON([]byte(`{"aggs":{"bad":{"terms":{}}}}`)); err == nil {
		t.Fatalf("expected error for invalid agg in SearchRequest")
	}
	if _, err := parseStrictSearchFloatJSON(json.RawMessage(`1e9999`), "min_score"); err == nil {
		t.Fatalf("expected error for overflowing float")
	}
	var cfs CompletionFuzzySpec
	if err := cfs.UnmarshalJSON([]byte(`{"prefix_length":"bad"}`)); err == nil {
		t.Fatalf("expected error for invalid prefix_length")
	}
	var css CompletionSuggestSpec
	if err := css.UnmarshalJSON([]byte(`{"field":123}`)); err == nil {
		t.Fatalf("expected error for invalid completion suggest field")
	}
	var kq KNNQuery
	if err := kq.UnmarshalJSON([]byte(`{"v":{"k":"bad","query_vector":[1,2]}}`)); err == nil {
		t.Fatalf("expected error for invalid knn k")
	}
	var rqs RescoreQuerySpec
	if err := rqs.UnmarshalJSON([]byte(`{}`)); err == nil {
		t.Fatalf("expected error for missing rescore_query")
	}
	var hs HighlightSpec
	if err := hs.UnmarshalJSON([]byte(`{"fragment_size":"bad"}`)); err == nil {
		t.Fatalf("expected error for invalid highlight fragment_size")
	}
	if err := validateGeoSortTargetValue([]any{[]any{999.0, 0.0}}, "STRICT"); err == nil {
		t.Fatalf("expected error for invalid geo sort target")
	}
	var ss SortSpec
	if err := ss.UnmarshalJSON([]byte(`{"_geo_distance":123}`)); err == nil {
		t.Fatalf("expected error for invalid _geo_distance sort")
	}
	var ssMiss SortSpec
	if err := ssMiss.UnmarshalJSON([]byte(`{"price":{"order":"asc","missing":10}}`)); err != nil {
		t.Fatalf("SortSpec numeric missing failed: %v", err)
	}

	// ast_aggs.go branches.
	var gdAgg GeoDistanceAggSpec
	if err := gdAgg.UnmarshalJSON([]byte(`{"field":"loc","origin":"0,0","ranges":[{}]}`)); err == nil {
		t.Fatalf("expected error for empty geo_distance range")
	}
	var ggAgg GeoGridAggSpec
	if err := ggAgg.UnmarshalJSON([]byte(`{"field":"loc","precision":true}`)); err == nil {
		t.Fatalf("expected error for bool geo_grid precision")
	}
	var agg AggSpec
	for _, raw := range []string{
		`{"geo_centroid":{}}`,
		`{"cartesian_centroid":{}}`,
		`{"extended_stats_bucket":{"buckets_path":"a","sigma":-1}}`,
		`{"cardinality":{"field":"a","execution_hint":"bogus"}}`,
	} {
		if err := agg.UnmarshalJSON([]byte(raw)); err == nil {
			t.Errorf("AggSpec: expected error for %s", raw)
		}
	}
	var metaAgg AggSpec
	if err := metaAgg.UnmarshalJSON([]byte(`{"meta":null,"terms":{"field":"a"}}`)); err == nil {
		t.Fatalf("expected error for null meta")
	}
	var tm TopMetricsAggSpec
	if err := tm.UnmarshalJSON([]byte(`{"size":"bad"}`)); err == nil {
		t.Fatalf("expected error for bad top_metrics size")
	}
	if err := tm.UnmarshalJSON([]byte(`{"metrics":[{}],"sort":["a"]}`)); err == nil {
		t.Fatalf("expected error for empty top_metrics field")
	}
	var mv MovingAvgAggSpec
	if err := mv.UnmarshalJSON([]byte(`{"window":"bad"}`)); err == nil {
		t.Fatalf("expected error for bad moving_avg window")
	}
	var sd SerialDiffAggSpec
	if err := sd.UnmarshalJSON([]byte(`{"lag":"bad"}`)); err == nil {
		t.Fatalf("expected error for bad serial_diff lag")
	}
	var comp CompositeAggSpec
	if err := comp.UnmarshalJSON([]byte(`{"sources":[]}`)); err == nil {
		t.Fatalf("expected error for empty composite sources")
	}
	var fa FiltersAggSpec
	if err := fa.UnmarshalJSON([]byte(`{"other_bucket_key":123}`)); err == nil {
		t.Fatalf("expected error for non-string other_bucket_key")
	}
	var pa PercentilesAggSpec
	if err := pa.UnmarshalJSON([]byte(`{"field":123}`)); err == nil {
		t.Fatalf("expected error for non-string percentiles field")
	}
	sz100 := 100
	th := TopHitsAggSpec{From: 150, Size: &sz100}
	if got := th.EffectiveFetchLimit(); got != 200 {
		t.Fatalf("expected fetch limit cap 200, got %d", got)
	}
	var hb HistogramBoundsSpec
	if err := hb.UnmarshalJSON([]byte(`{"min":"bad"}`)); err == nil {
		t.Fatalf("expected error for non-numeric histogram_bounds min")
	}
	var ra RangeAggSpec
	if err := ra.UnmarshalJSON([]byte(`{"field":123}`)); err == nil {
		t.Fatalf("expected error for non-string range field")
	}
	var ma MetricAggSpec
	if err := ma.UnmarshalJSON([]byte(`{"field":"a","compression":100,"execution_hint":"bogus"}`)); err == nil {
		t.Fatalf("expected error for invalid execution_hint with compression")
	}

	// round60/61/62/63_ast.go branches.
	if _, _, _, err := parseKNNQueryVectorRawV2(json.RawMessage(`["bad"]`)); err == nil {
		t.Fatalf("expected error for non-numeric knn vector")
	}
	if _, err := unmarshalMissingAggSpec([]byte(`{"field":123}`)); err == nil {
		t.Fatalf("expected error for non-string missing agg field")
	}
	if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{1}`)); err == nil {
		t.Fatalf("expected error for malformed ranges object")
	}
	var ccd CompletionContextDef
	if err := ccd.UnmarshalJSON([]byte(`{"name":123}`)); err == nil {
		t.Fatalf("expected error for non-string completion context name")
	}
	var ip IPPrefixAggSpec
	if err := ip.UnmarshalJSON([]byte(`{"field":123}`)); err == nil {
		t.Fatalf("expected error for non-string ip_prefix field")
	}
	var ts TimeSeriesAggSpec
	if err := ts.UnmarshalJSON([]byte(`{"size":"bad"}`)); err == nil {
		t.Fatalf("expected error for non-int time_series size")
	}
	var ch ChildrenAggSpec
	if err := ch.UnmarshalJSON([]byte(`{"type":123}`)); err == nil {
		t.Fatalf("expected error for non-string children type")
	}
	var par ParentAggSpec
	if err := par.UnmarshalJSON([]byte(`{"type":123}`)); err == nil {
		t.Fatalf("expected error for non-string parent type")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{1}`)); err == nil {
		t.Fatalf("expected error for malformed highlight fields object")
	}
}

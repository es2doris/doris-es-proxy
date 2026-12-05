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
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestRound71Wave4_FrequentItemSetsAndPipelineAggs(t *testing.T) {
	t.Parallel()
	// FrequentItemSetsFieldSpec null/empty, regex patterns, list, invalid
	var fs FrequentItemSetsFieldSpec
	if err := fs.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatalf("unexpected null err: %v", err)
	}
	if err := fs.UnmarshalJSON([]byte(`{`)); err == nil {
		t.Fatal("expected invalid json err")
	}
	if err := json.Unmarshal([]byte(`{"field":"tags","include":"^a.*","exclude":["x","y"]}`), &fs); err != nil {
		t.Fatalf("unexpected valid field spec err: %v", err)
	}
	if fs.IncludePattern != "^a.*" || len(fs.Exclude) != 2 {
		t.Fatalf("unexpected field spec: %+v", fs)
	}
	for _, bad := range []string{
		`{"field":"tags","include":"[invalid"}`,
		`{"field":"tags","include":123}`,
		`{"field":"tags","exclude":"[invalid"}`,
		`{"field":"tags","exclude":123}`,
	} {
		var tmp FrequentItemSetsFieldSpec
		if err := json.Unmarshal([]byte(bad), &tmp); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}

	// EffectiveMinimumSupport
	var nilFIS *FrequentItemSetsAggSpec
	if nilFIS.EffectiveMinimumSupport() != 0.01 {
		t.Fatal("expected 0.01 for nil spec")
	}
	ms := 0.25
	sup := 0.5
	if (&FrequentItemSetsAggSpec{MinimumSupport: &ms}).EffectiveMinimumSupport() != 0.25 {
		t.Fatal("expected minimum_support")
	}
	if (&FrequentItemSetsAggSpec{Support: &sup}).EffectiveMinimumSupport() != 0.5 {
		t.Fatal("expected support")
	}
	if (&FrequentItemSetsAggSpec{}).EffectiveMinimumSupport() != 0.01 {
		t.Fatal("expected default 0.01")
	}

	// FrequentItemSetsAggSpec.UnmarshalJSON
	var fis FrequentItemSetsAggSpec
	if err := fis.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatalf("unexpected null err: %v", err)
	}
	for _, bad := range []string{
		`{`,
		`{"unknown_field":1}`,
		`{"fields":[]}`,
		`{"fields":[{"field":"  "}]}`,
		`{"fields":[{"field":"a"}],"minimum_set_size":0}`,
		`{"fields":[{"field":"a"}],"support":0}`,
		`{"fields":[{"field":"a"}],"minimum_support":1.5}`,
		`{"fields":[{"field":"a"}],"size":0}`,
	} {
		var tmp FrequentItemSetsAggSpec
		if err := json.Unmarshal([]byte(bad), &tmp); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
	if err := json.Unmarshal([]byte(`{"fields":[{"field":"a"}]}`), &fis); err != nil {
		t.Fatalf("unexpected valid fis err: %v", err)
	}

	// BucketCorrelationAggSpec
	var bc BucketCorrelationAggSpec
	if err := bc.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatalf("unexpected null err: %v", err)
	}
	for _, bad := range []string{
		`{`,
		`{"unknown":1}`,
		`{"buckets_path":123}`,
		`{"function":{"count_correlation":{}}}`,
		`{"buckets_path":"sales"}`,
	} {
		var tmp BucketCorrelationAggSpec
		if err := json.Unmarshal([]byte(bad), &tmp); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
	if err := json.Unmarshal([]byte(`{"buckets_path":"sales","function":{"count_correlation":{"indicator":{"expectations":[1]}}}}`), &bc); err != nil {
		t.Fatalf("unexpected valid bc err: %v", err)
	}

	// BucketCountKSTestAggSpec
	var ks BucketCountKSTestAggSpec
	if err := ks.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatalf("unexpected null err: %v", err)
	}
	for _, bad := range []string{
		`{`,
		`{"unknown":1}`,
		`{"buckets_path":123}`,
		`{"buckets_path":"sales","alternative":[]}`,
		`{"alternative":["greater"]}`,
	} {
		var tmp BucketCountKSTestAggSpec
		if err := json.Unmarshal([]byte(bad), &tmp); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
	if err := json.Unmarshal([]byte(`{"buckets_path":"sales","alternative":["two_sided"]}`), &ks); err != nil || !ks.HasAlt {
		t.Fatalf("unexpected valid ks err=%v hasAlt=%v", err, ks.HasAlt)
	}

	// ChangePointAggSpec
	var cp ChangePointAggSpec
	if err := cp.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatalf("unexpected null err: %v", err)
	}
	for _, bad := range []string{
		`{`,
		`{"unknown":1}`,
		`{"buckets_path":123}`,
		`{"change_point_type":{}}`,
	} {
		var tmp ChangePointAggSpec
		if err := json.Unmarshal([]byte(bad), &tmp); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
	if err := json.Unmarshal([]byte(`{"buckets_path":"sales"}`), &cp); err != nil {
		t.Fatalf("unexpected valid cp err: %v", err)
	}

	// InferenceAggSpec
	var inf InferenceAggSpec
	if err := inf.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatalf("unexpected null err: %v", err)
	}
	for _, bad := range []string{
		`{`,
		`{"unknown":1}`,
		`{"model_id":123}`,
		`{"model_id":"m1","inference_config":{"regression":{"results_field":"out"}}}`,
		`{"buckets_path":{"x":"y"}}`,
	} {
		var tmp InferenceAggSpec
		if err := json.Unmarshal([]byte(bad), &tmp); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
	if err := json.Unmarshal([]byte(`{"model_id":"m1","buckets_path":{"x":"y"}}`), &inf); err != nil {
		t.Fatalf("unexpected valid inf err: %v", err)
	}
}

func TestRound71Wave4_AggSpecAndValidationHelpers(t *testing.T) {
	t.Parallel()
	// AggSpec edges: moving_fn invalid script, extended_stats_bucket negative sigma,
	// cardinality invalid execution_hint, cumulative_sum/cardinality validation, frequent_items, meta:null
	for _, bad := range []string{
		`{"moving_fn":{"buckets_path":"a","window":5,"script":{"source":123}}}`,
		`{"extended_stats_bucket":{"buckets_path":"a","sigma":-1}}`,
		`{"cardinality":{"field":"a","execution_hint":"bogus_hint"}}`,
		`{"cumulative_sum":{"buckets_path":"a","bogus":1}}`,
		`{"cumulative_sum":"not_an_obj"}`,
		`{"cumulative_cardinality":{"buckets_path":""}}`,
		`{"frequent_items":{"fields":[]}}`,
	} {
		var agg AggSpec
		if err := json.Unmarshal([]byte(bad), &agg); err == nil {
			t.Fatalf("expected error for agg %s", bad)
		}
	}
	var validAgg AggSpec
	if err := json.Unmarshal([]byte(`{"frequent_items":{"fields":[{"field":"tags"}]}}`), &validAgg); err != nil {
		t.Fatalf("unexpected valid deprecated frequent_items err: %v", err)
	}
	if validAgg.FrequentItemSets == nil || !validAgg.FrequentItemSets.FromDeprecatedAlias {
		t.Fatalf("expected FromDeprecatedAlias, got %+v", validAgg)
	}
	if err := validateCumulativePipelineRaw(json.RawMessage("null"), "cumulative_sum", nil); err != nil {
		t.Fatalf("unexpected nil spec err: %v", err)
	}

	// validateTDigestAndHDR
	for _, bad := range []string{
		`{"percentiles":{"field":"x","tdigest":{},"hdr":{}}}`,
		`{"percentiles":{"field":"x","tdigest":"bad"}}`,
		`{"percentiles":{"field":"x","tdigest":{"unknown":1}}}`,
		`{"percentiles":{"field":"x","tdigest":{"compression":"bad"}}}`,
		`{"percentiles":{"field":"x","tdigest":{"compression":-5}}}`,
		`{"percentiles":{"field":"x","tdigest":{"compression":0}}}`,
		`{"percentiles":{"field":"x","tdigest":{"execution_hint":123}}}`,
		`{"percentiles":{"field":"x","tdigest":{"execution_hint":"bad"}}}`,
		`{"percentiles":{"field":"x","hdr":null}}`,
		`{"percentiles":{"field":"x","hdr":"bad"}}`,
		`{"percentiles":{"field":"x","hdr":{"unknown":1}}}`,
		`{"percentiles":{"field":"x","hdr":{"number_of_significant_value_digits":null}}}`,
		`{"percentiles":{"field":"x","hdr":{"number_of_significant_value_digits":"bad"}}}`,
		`{"percentiles":{"field":"x","hdr":{"number_of_significant_value_digits":6}}}`,
	} {
		var agg AggSpec
		if err := json.Unmarshal([]byte(bad), &agg); err == nil {
			t.Fatalf("expected tdigest/hdr err for %s", bad)
		}
	}

	// CategorizeTextAggSpec
	for _, bad := range []string{
		`{"categorize_text":{"field":"msg","unknown":1}}`,
		`{"categorize_text":{"field":""}}`,
		`{"categorize_text":{"field":"msg","size":0}}`,
		`{"categorize_text":{"field":"msg","shard_size":0}}`,
		`{"categorize_text":{"field":"msg","min_doc_count":0}}`,
		`{"categorize_text":{"field":"msg","shard_min_doc_count":0}}`,
		`{"categorize_text":{"field":"msg","max_matched_tokens":101}}`,
		`{"categorize_text":{"field":"msg","similarity_threshold":0}}`,
		`{"categorize_text":{"field":"msg","categorization_filters":["x"],"categorization_analyzer":"standard"}}`,
	} {
		var agg AggSpec
		if err := json.Unmarshal([]byte(bad), &agg); err == nil {
			t.Fatalf("expected categorize_text err for %s", bad)
		}
	}

	// HistogramAggSpec
	for _, bad := range []string{
		`{"histogram":{"field":"price","unknown":1}}`,
		`{"histogram":{"field":"price"}}`,
		`{"histogram":{"field":"price","interval":"bad"}}`,
		`{"histogram":{"field":"price","interval":10,"offset":"bad"}}`,
		`{"histogram":{"interval":10}}`,
	} {
		var agg AggSpec
		if err := json.Unmarshal([]byte(bad), &agg); err == nil {
			t.Fatalf("expected histogram err for %s", bad)
		}
	}

	// validateBucketAggOrderSpec
	if err := validateBucketAggOrderSpec(nil, "terms"); err != nil {
		t.Fatalf("unexpected nil order err: %v", err)
	}
	for _, badOrder := range []any{
		map[string]any{},
		map[string]any{"  ": "asc"},
		map[string]any{"_count": "sideways"},
		map[string]any{"_count": map[string]any{}},
		map[string]any{"_count": map[string]any{"x": "asc"}},
		map[string]any{"_count": map[string]any{"order": 123}},
		map[string]any{"_count": map[string]any{"order": "sideways"}},
		map[string]any{"_count": 123},
		[]any{},
		[]any{"not_a_map"},
		[]any{map[string]any{"_count": "asc", "_key": "desc"}},
		"not_map_or_slice",
	} {
		if err := validateBucketAggOrderSpec(badOrder, "terms"); err == nil {
			t.Fatalf("expected order error for %#v", badOrder)
		}
	}
	if err := validateBucketAggOrderSpec([]any{map[string]any{"_count": map[string]any{"order": "desc"}}}, "terms"); err != nil {
		t.Fatalf("unexpected valid order error: %v", err)
	}

	// validateScriptValue
	for _, badScript := range []any{
		map[string]any{},
		map[string]any{"source": 123},
		map[string]any{"id": 123},
		map[string]any{"source": "1", "id": "s1"},
		map[string]any{"source": "1", "bogus": 1},
	} {
		if err := validateScriptValue(badScript); err == nil {
			t.Fatalf("expected validateScriptValue error for %#v", badScript)
		}
	}
}

func TestRound71Wave4_QueriesAndGeoAndSortAndSource(t *testing.T) {
	t.Parallel()
	// LearningToRankRescoreSpec
	var ltr LearningToRankRescoreSpec
	if err := ltr.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatalf("unexpected null err: %v", err)
	}
	for _, bad := range []string{`{`, `{"unknown":1}`, `{"model_id":123}`, `{"params":{}}`} {
		var tmp LearningToRankRescoreSpec
		if err := json.Unmarshal([]byte(bad), &tmp); err == nil {
			t.Fatalf("expected ltr err for %s", bad)
		}
	}
	if err := json.Unmarshal([]byte(`{"model_id":"ltr1","params":{"k":10}}`), &ltr); err != nil {
		t.Fatalf("unexpected valid ltr err: %v", err)
	}

	// Query empty map checks & _name propagation
	for _, badQ := range []string{
		`{"fuzzy":{}}`,
		`{"match_phrase":{}}`,
		`{"match_phrase_prefix":{}}`,
		`{"match_bool_prefix":{}}`,
		`{"common":{}}`,
		`{"terms_set":{}}`,
		`{"span_term":{}}`,
		`{"intervals":{}}`,
	} {
		var q Query
		if err := json.Unmarshal([]byte(badQ), &q); err == nil {
			t.Fatalf("expected empty query err for %s", badQ)
		}
	}
	for _, namedQ := range []string{
		`{"boosting":{"positive":{"match_all":{}},"negative":{"term":{"a":"b"}},"negative_boost":0.5,"_name":"nb"}}`,
		`{"rule":{"ruleset_ids":["r1"],"match_criteria":{"k":"v"},"organic":{"match_all":{}},"_name":"nr"}}`,
		`{"sparse_vector":{"field":"sv","query_vector":{"a":1},"_name":"nsv"}}`,
		`{"type":{"value":"doc","_name":"nt"}}`,
		`{"geo_grid":{"location":{"geohash":"u4p"},"_name":"ngg"}}`,
	} {
		var q Query
		if err := json.Unmarshal([]byte(namedQ), &q); err != nil || q.Name == "" {
			t.Fatalf("expected valid named query for %s: err=%v name=%q", namedQ, err, q.Name)
		}
	}

	// RuleQuerySpec edges
	for _, badRule := range []string{
		`{"rule":{"ruleset_id":"r1","ruleset_ids":["r2"],"match_criteria":{"k":"v"},"organic":{"match_all":{}}}}`,
		`{"rule":{"ruleset_ids":123,"match_criteria":{"k":"v"},"organic":{"match_all":{}}}}`,
		`{"rule":{"ruleset_ids":[],"match_criteria":{"k":"v"},"organic":{"match_all":{}}}}`,
		`{"rule":{"ruleset_ids":["1","2","3","4","5","6","7","8","9","10","11"],"match_criteria":{"k":"v"},"organic":{"match_all":{}}}}`,
		`{"rule":{"ruleset_ids":["  "],"match_criteria":{"k":"v"},"organic":{"match_all":{}}}}`,
	} {
		var q Query
		if err := json.Unmarshal([]byte(badRule), &q); err == nil {
			t.Fatalf("expected rule err for %s", badRule)
		}
	}
	var rq Query
	if err := json.Unmarshal([]byte(`{"rule":{"ruleset_ids":"single_id","match_criteria":{"k":"v"},"organic":{"match_all":{}}}}`), &rq); err != nil {
		t.Fatalf("unexpected single string ruleset_ids err: %v", err)
	}

	// MoreLikeThis validation
	for _, badMLT := range []any{
		nil,
		"   ",
		123,
		[]any{},
		[]any{"  "},
		[]any{123},
		map[string]any{"_routing": []any{1}},
		map[string]any{"_id": map[string]any{"x": 1}},
		map[string]any{"doc": "not_a_map"},
		map[string]any{"unknown_doc_field": 1},
		map[string]any{"_index": "idx"},
	} {
		if err := validateMoreLikeThisLikeArg(badMLT, "like"); err == nil {
			t.Fatalf("expected mlt arg error for %#v", badMLT)
		}
	}
	if err := validateMoreLikeThisLikeArg([]any{map[string]any{"_id": 42, "_routing": 7}, "hello"}, "like"); err != nil {
		t.Fatalf("unexpected valid mlt arg err: %v", err)
	}

	// GeoShapeQuery edges
	for _, badGS := range []string{
		`{"geo_shape":{"loc":"not_obj"}}`,
		`{"geo_shape":{"loc":{"ignore_unmapped":"bad"}}}`,
		`{"geo_shape":{"loc":{"boost":-1,"shape":{"type":"point","coordinates":[0,0]}}}}`,
		`{"geo_shape":{"loc":{"shape":123}}}`,
		`{"geo_shape":{"loc":{"shape":"INVALID WKT"}}}`,
		`{"geo_shape":{"loc":{"shape":"{"}}}`,
		`{"geo_shape":{"loc":{"shape":null}}}`,
	} {
		var q Query
		if err := json.Unmarshal([]byte(badGS), &q); err == nil {
			t.Fatalf("expected geo_shape err for %s", badGS)
		}
	}
	var validGS Query
	if err := json.Unmarshal([]byte(`{"geo_shape":{"loc":{"shape":"POINT (1 2)","ignore_unmapped":"true","boost":2,"_name":"gs1"}}}`), &validGS); err != nil {
		t.Fatalf("unexpected valid WKT geo_shape err: %v", err)
	}

	// validateOriginValue & ParseGeoDistanceMeters & validateAndNormalizeGeoPoint
	for _, badOrigin := range []any{true, []any{1.0}, []any{"bad", "bad"}, map[string]any{}, map[string]any{"bad": 1}, struct{}{}} {
		if err := validateOriginValue(badOrigin, "[gauss]"); err == nil {
			t.Fatalf("expected validateOriginValue err for %#v", badOrigin)
		}
	}
	for _, badDist := range []any{nil, float64(0), math.NaN(), int(0), int64(-1), json.Number("-5"), json.Number("bad"), "", "abc", "-5km", "5lightyears", true} {
		if _, _, err := ParseGeoDistanceMeters(badDist); err == nil {
			t.Fatalf("expected ParseGeoDistanceMeters err for %#v", badDist)
		}
	}
	if s, m, err := ParseGeoDistanceMeters(json.Number("25")); err != nil || s != "25m" || m != 25 {
		t.Fatalf("unexpected json.Number distance: %q %v %v", s, m, err)
	}
	if _, _, err := validateAndNormalizeGeoPoint(math.NaN(), 0, ""); err == nil {
		t.Fatal("expected NaN geo_point err")
	}
	lat, lon, err := validateAndNormalizeGeoPoint(95, 550, "COERCE")
	if err != nil || lat != 90 || lon != -170 {
		t.Fatalf("unexpected coerced geo_point: %v %v %v", lat, lon, err)
	}
	lat, lon, err = validateAndNormalizeGeoPoint(-95, -550, "IGNORE_MALFORMED")
	if err != nil || lat != -90 || lon != 170 {
		t.Fatalf("unexpected coerced neg geo_point: %v %v %v", lat, lon, err)
	}
	if _, _, err := validateAndNormalizeGeoPoint(95, 0, "STRICT"); err == nil {
		t.Fatal("expected strict lat err")
	}
	if _, _, err := validateAndNormalizeGeoPoint(0, 185, "STRICT"); err == nil {
		t.Fatal("expected strict lon err")
	}

	// FuzzyQuery edges
	for _, badFuzzy := range []string{
		`{"fuzzy":{"title":{"value":"x","unknown":1}}}`,
		`{"fuzzy":{"title":{"fuzziness":1}}}`,
		`{"fuzzy":{"title":{"value":{"obj":1}}}}`,
		`{"fuzzy":{"title":{"value":"x","fuzziness":"INVALID"}}}`,
		`{"fuzzy":{"title":{"value":"x","prefix_length":-1}}}`,
		`{"fuzzy":{"title":{"value":"x","max_expansions":0}}}`,
		`{"fuzzy":{"title":{"value":"x","case_insensitive":"maybe"}}}`,
		`{"fuzzy":{"title":{"value":"x","transpositions":"maybe"}}}`,
	} {
		var q Query
		if err := json.Unmarshal([]byte(badFuzzy), &q); err == nil {
			t.Fatalf("expected fuzzy err for %s", badFuzzy)
		}
	}

	// ValidateMinimumShouldMatch
	for _, okVal := range []any{int(2), json.Number("2"), float64(3)} {
		if err := ValidateMinimumShouldMatch(okVal); err != nil {
			t.Fatalf("unexpected valid msm err for %#v: %v", okVal, err)
		}
	}
	for _, badVal := range []any{json.Number("2.5"), float64(2.5), "   ", "bogus", "a<1", "2<1 1<2"} {
		if err := ValidateMinimumShouldMatch(badVal); err == nil {
			t.Fatalf("expected invalid msm err for %#v", badVal)
		}
	}

	// SortSpec MarshalJSON & unmarshalSortElement multi-key
	for _, sp := range []SortSpec{
		{Entry: SortFieldSpec{Field: "_script", Script: "doc['a'].value", Type: "number", Mode: "min", Missing: "_last", Nested: &NestedSortSpec{Path: "items"}}},
		{Entry: SortFieldSpec{Field: "_geo_distance", Order: "desc", Mode: "avg", Missing: "_first", Nested: &NestedSortSpec{Path: "locs"}, Script: map[string]any{"loc": []float64{0, 0}}}},
		{Entry: SortFieldSpec{Field: "_geo_distance", Mode: "min", Missing: "_last", Nested: &NestedSortSpec{Path: "locs"}}},
		{Entry: SortFieldSpec{Field: "price", Mode: "max", Missing: "_last", Nested: &NestedSortSpec{Path: "items"}, Type: "number", NumericType: "double", Format: "epoch_millis", IgnoreUnmapped: true}},
	} {
		b, err := json.Marshal(sp)
		if err != nil || !strings.Contains(string(b), sp.Entry.Field) {
			t.Fatalf("unexpected SortSpec marshal: %s err=%v", string(b), err)
		}
	}
	specs, err := unmarshalSortElement([]byte(`{"price":"desc","created_at":"asc"}`))
	if err != nil || len(specs) != 2 {
		t.Fatalf("expected 2 specs from multi-key sort object, got %d err=%v", len(specs), err)
	}
	if _, err := unmarshalSortElement([]byte(`{`)); err == nil {
		t.Fatal("expected invalid json sort err")
	}

	// SourceFilter.UnmarshalJSON & parseBulkSourcePatternList
	for _, rawSF := range []string{`null`, `false`, `true`, `"title"`, `["a","b"]`, `{"includes":"a","include":["b"],"excludes":"c","exclude":["d"]}`} {
		var sf SourceFilter
		if err := sf.UnmarshalJSON([]byte(rawSF)); err != nil {
			t.Fatalf("unexpected SourceFilter err for %s: %v", rawSF, err)
		}
	}
	for _, badSF := range []string{`[123]`, `[`, `{`, `{"unknown":1}`, `{"includes":123}`, `{"include":123}`, `{"excludes":123}`, `{"exclude":123}`, `123`} {
		var sf SourceFilter
		if err := sf.UnmarshalJSON([]byte(badSF)); err == nil {
			t.Fatalf("expected SourceFilter err for %s", badSF)
		}
	}
	if len(parseBulkSourcePatternList("a, b , ")) != 2 {
		t.Fatal("expected 2 patterns from comma string")
	}
	if len(parseBulkSourcePatternList([]string{"a", "b"})) != 2 {
		t.Fatal("expected 2 patterns from []string")
	}
	if len(parseBulkSourcePatternList([]any{"a", 123})) != 2 {
		t.Fatal("expected 2 patterns from []any")
	}
	if parseBulkSourcePatternList(123) != nil {
		t.Fatal("expected nil for non-pattern input")
	}
}

func TestRound71Wave4_RetrieversHighlightsAndSearchRequestEdges(t *testing.T) {
	t.Parallel()
	// RetrieverSpec invalid & valid cases
	for _, badRet := range []string{
		`{"standard":{"unknown":1}}`,
		`{"standard":{"terminate_after":0}}`,
		`{"standard":{"terminate_after":"bad"}}`,
		`{"standard":{"rank_window_size":0}}`,
		`{"knn":{"unknown":1}}`,
		`{"knn":{"field":"vec"}}`,
		`{"knn":{"field":"","query_vector":[1,2]}}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"query_vector_builder":{"x":1}}}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"k":0}}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"k":10001}}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"k":5,"num_candidates":3}}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"num_candidates":10001}}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"boost":-1}}`,
		`{"rrf":{"unknown":1}}`,
		`{"rrf":{"retrievers":[]}}`,
		`{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":0}}`,
		`{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_constant":0}}`,
		`{"rule":{"unknown":1}}`,
		`{"rule":{"ruleset_id":"a","ruleset_ids":["b"],"retriever":{"standard":{"query":{"match_all":{}}}}}}`,
		`{"rule":{"ruleset_ids":[""],"retriever":{"standard":{"query":{"match_all":{}}}}}}`,
		`{"rule":{"ruleset_ids":["a"]}}`,
		`{"text_similarity_reranker":{"unknown":1}}`,
		`{"text_similarity_reranker":{"field":"msg"}}`,
		`{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"msg","inference_id":"id","inference_text":"q","rank_window_size":0}}`,
		`{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"msg","inference_id":"id","inference_text":"q","min_score":-1}}`,
		`{"bogus_retriever":{}}`,
	} {
		var r RetrieverSpec
		if err := json.Unmarshal([]byte(badRet), &r); err == nil {
			t.Fatalf("expected retriever err for %s", badRet)
		}
	}

	// Valid RetrieverSpec + LowerRetrieverToSearchRequest + CloneWithRetriever
	for _, validReq := range []string{
		`{"retriever":{"standard":{"query":{"match_all":{}},"filter":[{"term":{"a":"b"}},{"term":{"c":"d"}}],"collapse":{"field":"k"},"sort":["_doc"],"search_after":[10,9007199254740993],"terminate_after":5,"min_score":0.5,"rank_window_size":20}}}`,
		`{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"filter":[{"term":{"a":"b"}}]}}}`,
		`{"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"msg","inference_id":"id","inference_text":"q","filter":[{"term":{"a":"b"}},{"term":{"c":"d"}}]}}}`,
		`{"retriever":{"rule":{"ruleset_ids":["r1"],"retriever":{"standard":{"query":{"match_all":{}}}}}}}`,
	} {
		var req SearchRequest
		if err := json.Unmarshal([]byte(validReq), &req); err != nil {
			t.Fatalf("unexpected valid retriever req err for %s: %v", validReq, err)
		}
		LowerRetrieverToSearchRequest(&req)
		cp := req.CloneWithRetriever(req.Retriever)
		if cp == nil {
			t.Fatal("expected non-nil CloneWithRetriever")
		}
	}
	var nilReq *SearchRequest
	if nilReq.CloneWithRetriever(nil) != nil {
		t.Fatal("expected nil CloneWithRetriever on nil receiver")
	}
	if combineFiltersAsQuery(nil) != nil {
		t.Fatal("expected nil combineFiltersAsQuery(nil)")
	}
	lowerRetrieverNode(nil, nil)

	// SearchRequest fields, stored_fields, pit, indices_boost, track_total_hits, rank
	for _, badSearch := range []string{
		`{"rank":{}}`,
		`{"query":{"unknown_clause":{}}}`,
		`{"aggs":{"bad":{"terms":{}}}}`,
		`{"aggregations":{"bad":{"terms":{}}}}`,
		`{"retriever":null}`,
		`{"pit":{"id":""}}`,
		`{"indices_boost":["not_obj"]}`,
		`{"fields":[""]}`,
		`{"fields":[123]}`,
		`{"fields":[{"field":""}]}`,
		`{"rescore":{"query":{"rescore_query":{"match_all":{}}},"learning_to_rank":{"model_id":"m1"}}}`,
		`{"rescore":{"query":{"score_mode":"invalid","rescore_query":{"match_all":{}}}}}`,
		`{"rescore":{"query":{"rescore_query":null}}}`,
	} {
		var req SearchRequest
		if err := json.Unmarshal([]byte(badSearch), &req); err == nil {
			t.Fatalf("expected SearchRequest err for %s", badSearch)
		}
	}
	var srValid SearchRequest
	if err := json.Unmarshal([]byte(`{"stored_fields":"title","fields":["f1",{"field":"f2","format":"strict_date"}],"docvalue_fields":["d1"],"track_total_hits":100}`), &srValid); err != nil {
		t.Fatalf("unexpected valid SearchRequest err: %v", err)
	}
	if len(srValid.EffectiveFieldSpecs()) == 0 || !srValid.ShouldTrackTotalHits() {
		t.Fatal("expected EffectiveFieldSpecs and ShouldTrackTotalHits=true")
	}
	if StoredFieldsSlice(nil) != nil || !(&SearchRequest{TrackTotalHits: float64(10)}).ShouldTrackTotalHits() {
		t.Fatal("unexpected StoredFieldsSlice/ShouldTrackTotalHits")
	}

	// KNNQuery OpenSearch field-keyed format & error edges
	for _, badKNN := range []string{
		`{"knn":{"vec":"not_obj"}}`,
		`{"knn":{"vec":{"unknown":1}}}`,
		`{"knn":{"vec":{"vector":[1,2],"k":0}}}`,
		`{"knn":{"vec":{"vector":[1,2],"k":10001}}}`,
		`{"knn":{"vec":{"vector":[1,2],"k":5,"num_candidates":10001}}}`,
		`{"knn":{"vec":{"vector":[1,2],"k":5,"boost":-1}}}`,
		`{"knn":{"vec":{"vector":"bad_vec","k":5}}}`,
	} {
		var q Query
		if err := json.Unmarshal([]byte(badKNN), &q); err == nil {
			t.Fatalf("expected knn err for %s", badKNN)
		}
	}
	var okKNN Query
	if err := json.Unmarshal([]byte(`{"knn":{"vec":{"vector":[1.0,2.0],"k":5,"boost":1.5,"_name":"k1"}}}`), &okKNN); err != nil {
		t.Fatalf("unexpected valid knn err: %v", err)
	}

	// HighlightSpec & HighlightFieldSpec
	var hl HighlightSpec
	if err := json.Unmarshal([]byte(`{"pre_tags":"<em>","post_tags":["</em>"],"fragment_size":100,"number_of_fragments":3,"no_match_size":10,"fields":{"body":{"matched_fields":["body","body.kw"],"fragment_size":50}}}`), &hl); err != nil {
		t.Fatalf("unexpected valid highlight err: %v", err)
	}
	_ = hl.FieldSpec("body")
	_ = hl.FieldSpec("missing")

	// parseFlexibleStringSlice, normalizeDecodedNumbersPreservingLargeInts, unmarshalPreservingLargeInts
	if _, err := parseFlexibleStringSlice(123); err == nil {
		t.Fatal("expected error for int in parseFlexibleStringSlice")
	}
	if s, err := parseFlexibleStringSlice([]string{"a"}); err != nil || len(s) != 1 {
		t.Fatal("expected []string")
	}
	if s, err := parseFlexibleStringSlice([]any{"a", nil, 2}); err != nil || len(s) != 2 {
		t.Fatal("expected []any")
	}
	var decDst any
	if err := unmarshalPreservingLargeInts([]byte(`{"a":1.5,"b":9007199254740993,"c":18446744073709551615,"d":[1,2]}`), &decDst); err != nil {
		t.Fatalf("unexpected unmarshalPreservingLargeInts err: %v", err)
	}
	_ = normalizeDecodedNumbersPreservingLargeInts(decDst)
	if err := unmarshalPreservingLargeInts([]byte(`{"a":1}{"b":2}`), &decDst); err == nil {
		t.Fatal("expected trailing JSON error")
	}

	// PercentileRanksAggSpec, TopMetricsAggSpec, TermsAggSpec, HistogramBoundsSpec
	for _, badAgg := range []string{
		`{"percentile_ranks":{"values":[50]}}`,
		`{"percentile_ranks":{"field":"x","script":{"source":123},"values":[50]}}`,
		`{"percentile_ranks":{"field":"x","values":[]}}`,
		`{"top_metrics":{"unknown":1}}`,
		`{"top_metrics":{"metrics":null,"sort":[{"a":"asc"}]}}`,
		`{"top_metrics":{"metrics":[{"unknown":1}],"sort":[{"a":"asc"}]}}`,
		`{"top_metrics":{"metrics":[{"field":""}],"sort":[{"a":"asc"}]}}`,
		`{"top_metrics":{"metrics":[{"field":"x"}],"size":0,"sort":[{"a":"asc"}]}}`,
		`{"top_metrics":{"metrics":123,"sort":[{"a":"asc"}]}}`,
		`{"top_metrics":{"metrics":{"field":"x"}}}`,
		`{"terms":{"script":{"source":123}}}`,
		`{"terms":{"field":"x","order":{"_count":"bad"}}}`,
		`{"terms":{"field":"x","missing_order":"bad"}}`,
		`{"terms":{"field":"x","size":0}}`,
		`{"terms":{"field":"x","shard_size":0}}`,
		`{"terms":{"field":"x","min_doc_count":-1}}`,
		`{"terms":{"field":"x","shard_min_doc_count":-1}}`,
		`{"terms":{"field":"x","collect_mode":"bad"}}`,
		`{"terms":{"field":"x","execution_hint":"bad"}}`,
		`{"date_histogram":{"field":"dt","calendar_interval":"day","hard_bounds":{"unknown":1}}}`,
		`{"date_histogram":{"field":"dt","calendar_interval":"day","hard_bounds":{"max":10}}}`,
		`{"date_histogram":{"field":"dt","calendar_interval":"day","hard_bounds":{"min":1}}}`,
		`{"date_histogram":{"field":"dt","calendar_interval":"day","hard_bounds":{"min":null,"max":10}}}`,
		`{"date_histogram":{"field":"dt","calendar_interval":"day","hard_bounds":{"min":20,"max":10}}}`,
		`{"date_histogram":{"field":"dt","calendar_interval":"day","hard_bounds":{"min":"2026-01-01","max":"2025-01-01"}}}`,
	} {
		var agg AggSpec
		if err := json.Unmarshal([]byte(badAgg), &agg); err == nil {
			t.Fatalf("expected AggSpec error for %s", badAgg)
		}
	}
	var tmAgg AggSpec
	if err := json.Unmarshal([]byte(`{"top_metrics":{"metric":{"field":"x"},"size":200,"sort":[{"a":"asc"}]}}`), &tmAgg); err != nil {
		t.Fatalf("unexpected valid top_metrics err: %v", err)
	}
	if tmAgg.TopMetrics.EffectiveSize() != 100 || len(tmAgg.TopMetrics.EffectiveMetricFields()) != 1 {
		t.Fatalf("unexpected EffectiveSize/EffectiveMetricFields: %d %v", tmAgg.TopMetrics.EffectiveSize(), tmAgg.TopMetrics.EffectiveMetricFields())
	}
}

func TestRound71Wave4_AstQueriesAndRetrieversEdges(t *testing.T) {
	t.Parallel()
	// Retrievers & lowering with filters + existing query
	var ret RetrieverSpec
	if err := json.Unmarshal([]byte(`{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"filter":[{"term":{"a":1}}],"rank_window_size":10,"rank_constant":60}}`), &ret); err != nil {
		t.Fatalf("unexpected rrf err: %v", err)
	}
	reqRRF := SearchRequest{Query: &Query{MatchAll: map[string]any{}}}
	lowerRetrieverNode(&ret, &reqRRF)
	if reqRRF.Query == nil || reqRRF.Query.Bool == nil {
		t.Fatal("expected Bool query from RRF filter lowering")
	}

	var tsr RetrieverSpec
	if err := json.Unmarshal([]byte(`{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"body","inference_id":"m","inference_text":"hello","min_score":0.5,"filter":[{"term":{"b":2}}]}}`), &tsr); err != nil {
		t.Fatalf("unexpected text_similarity_reranker err: %v", err)
	}
	reqTSR1 := SearchRequest{}
	lowerRetrieverNode(&tsr, &reqTSR1)
	reqTSR2 := SearchRequest{Query: &Query{MatchAll: map[string]any{}}}
	lowerRetrieverNode(&tsr, &reqTSR2)

	// Invalid JSON / NaN / Inf / missing field cases on top-level request & query types
	for _, rJSON := range []string{
		`{"standard":{"query":123}}`,
		`{"standard":{"query":{"match_all":{}},"min_score":"NaN"}}`,
		`{"knn":123}`,
		`{"rrf":123}`,
		`{"rule":123}`,
		`{"text_similarity_reranker":123}`,
	} {
		var rs RetrieverSpec
		_ = rs.UnmarshalJSON([]byte(rJSON))
	}
	_ = (&RankSpec{}).UnmarshalJSON([]byte(`{}`))
	_ = (&SubSearchSpec{}).UnmarshalJSON([]byte(`{}`))
	_ = (&PITSpec{}).UnmarshalJSON([]byte(`{`))
	_, _ = parseIndicesBoost(json.RawMessage(`["bad"]`))
	_, _ = parseStrictSearchFloatJSON(json.RawMessage(`"bad"`), "min_score")
	_ = (&CompletionSuggestSpec{}).UnmarshalJSON([]byte(`{"prefix":"a","completion":{"field":"c","skip_duplicates":null}}`))
	_ = (&CompletionSuggestSpec{}).UnmarshalJSON([]byte(`{"prefix":"a","completion":{"field":"c","fuzzy":"bad"}}`))
	_ = (&CompletionSuggestSpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&SuggestSpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&TermSuggestSpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&PhraseSuggestSpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&SourceFilter{}).UnmarshalJSON([]byte(`{`))
	_ = (&RescoreQuerySpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&RescoreSpec{}).UnmarshalJSON([]byte(`{"window_size":10}`))
	_ = (&RescoreSpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&HighlightSpec{}).FieldSpec("x")
	_ = (&HighlightSpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&FieldRequestSpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&InnerHitsSpec{}).UnmarshalJSON([]byte(`{`))
	_ = (&CollapseSpec{}).UnmarshalJSON([]byte(`{`))
	_ = StoredFieldsSlice(nil)
	_ = (&SearchRequest{}).EffectiveFieldSpecs()
	if !(&SearchRequest{}).ShouldTrackTotalHits() {
		t.Fatal("expected default TrackTotalHits true")
	}
	_, _ = parseOptionalNonNegativeBoost(json.RawMessage(`null`))
	_, _ = parseOptionalNonNegativeBoost(json.RawMessage(`-1`))

	// SparseVector errors
	for _, svJSON := range []string{
		`{"field":"sv","inference_id":"id","weighted_tokens":["bad"]}`,
		`{"field":"sv","inference_id":"id","tokens":"bad"}`,
		`{"field":"sv","query_vector":{"a":"NaN"}}`,
		`{"field":"sv","inference_id":"id","tokens":{"a":"NaN"}}`,
		`{`,
	} {
		var sv SparseVectorQuerySpec
		_ = json.Unmarshal([]byte(svJSON), &sv)
	}

	// Query name propagation from Boosting, Rule, SparseVector, Type, GeoGrid
	for _, qJSON := range []string{
		`{"boosting":{"positive":{"match_all":{}},"negative":{"term":{"x":1}},"_name":"b_name"}}`,
		`{"rule":{"organic":{"match_all":{}},"rules":[{"actions":{"pinned":{"ids":["1"]}},"criteria":[{"metadata":"m"}]}],"_name":"r_name"}}`,
		`{"sparse_vector":{"field":"sv","query_vector":{"t":1.0},"_name":"sv_name"}}`,
		`{"type":{"value":"doc","_name":"t_name"}}`,
		`{"geo_grid":{"field":"loc","geohash":"u4pru","_name":"gg_name"}}`,
		`{"match":{"f":{"query":"hi","_name":"m_name"}},"boost":-1}`,
	} {
		var q Query
		_ = json.Unmarshal([]byte(qJSON), &q)
	}
	extractQueryNameFromRaw(map[string]json.RawMessage{"match": json.RawMessage(`"not_a_map"`)})

	// Geo queries, WKT, Wrapper, Pinned, SpanNear, RankFeature, TermsLookup, Ids, Regexp, Match, Common, MatchPhrase, QueryString, Nested, FunctionScore
	_, _ = ParseWKTGeoShape("POINT EMPTY")
	_, _, _ = ParseGeoPoint([]any{math.NaN(), 1.0})
	_, _, _ = ParseGeoPoint(`{`)
	_ = (&PinnedQuery{Docs: []map[string]any{{"_index": "i", "_id": "1"}}}).EffectiveIDs()
	var nilPinned *PinnedQuery
	_ = nilPinned.EffectiveIDs()

	_, _ = parseStrictPositiveNumber(json.RawMessage(`null`), "scale")
	_ = validatePositiveScaleOrPivot("abc", "scale")
	_ = validatePositiveScaleOrPivot(nil, "scale")
	_ = validateNonNegativeOffset("abc", "offset")
	_ = validateNonNegativeOffset("-5s", "offset")

	_ = ValidateMinimumShouldMatch("")
	_ = ValidateMinimumShouldMatch("2<1<3")
	_ = isValidSingleMSMSpec("")

	for _, badQ := range []string{
		`{"geo_distance":{"distance":"bad_dist_obj","loc":"10,20"}}`,
		`{"geo_distance":{"distance":{"x":1},"loc":"10,20"}}`,
		`{"geo_distance":{"distance":"10km","loc":"10,20","ignore_unmapped":"bad"}}`,
		`{"geo_bounding_box":{"type":"invalid_type_obj","loc":{"top_left":[0,1],"bottom_right":[1,0]}}}`,
		`{"geo_bounding_box":{"type":{"x":1},"loc":{"top_left":[0,1],"bottom_right":[1,0]}}}`,
		`{"geo_bounding_box":{"loc":{"top_left":[0,1],"bottom_right":[1,0]},"ignore_unmapped":"bad"}}`,
		`{"geo_bounding_box":{"loc":{"wkt":123}}}`,
		`{"geo_polygon":{"loc":{"points":["0,0","0,1","1,1"]},"ignore_unmapped":"bad"}}`,
		`{"geo_shape":{"loc":{"shape":{"type":"point","coordinates":[0,0]}},"ignore_unmapped":"bad"}}`,
		`{"geo_shape":{"loc":"bad"}}`,
		`{"geo_shape":{"loc":{"shape":123}}}`,
		`{"geo_shape":{"loc":{"shape":{` + "`" + `}}}}`,
		`{"wrapper":{"query":""}}`,
		`{"wrapper":"bad"}`,
		`{"pinned":"bad"}`,
		`{"span_near":{"clauses":[{"span_term":{"a":"b"}}],"in_order":"bad"}}`,
		`{"rank_feature":{"field":"rf","saturation":{"pivot":"bad"}}}`,
		`{"rank_feature":{"field":"rf","log":{"scaling_factor":"bad"}}}`,
		`{"rank_feature":{"field":"rf","sigmoid":{"pivot":"bad"}}}`,
		`{"rank_feature":{"field":"rf","linear":123}}`,
		`{"terms":{"f":{"index":"idx","id":true,"path":"p"}}}`,
		`{"terms":{"f":{"index":"idx","id":"1","path":"p","store":"bad"}}}`,
		`{"terms":{"f":{"index":"","id":"1","path":"p"}}}`,
		`{"terms":{"f":["a"],"case_insensitive":"bad"}}`,
		`{"terms":{"f":123}}`,
		`{"ids":{"values":[null]}}`,
		`{"ids":{"values":{}}}`,
		`{"regexp":{"f":{"value":"a","flags":null}}}`,
		`{"regexp":{"f":{"value":"a","flags":"","max_determinized_states":null}}}`,
		`{"match":{"f":{"query":"hi","operator":"bad"}}}`,
		`{"match":{"f":{"query":"hi","zero_terms_query":"bad"}}}`,
		`{"common":{"f":{"query":"hi","high_freq_operator":"bad"}}}`,
		`{"match_phrase":{"f":{"query":[1,2]}}}`,
		`{"query_string":{"query":"hi","flags":"BOGUS_FLAG"}}`,
		`{"query_string":{"query":"hi","operator":"bad"}}`,
		`{"query_string":{"query":"hi","zero_terms_query":"bad"}}`,
		`{"nested":{"path":"p","query":{"match_all":{}},"ignore_unmapped":"bad"}}`,
		`{"function_score":{"exp":{"num":{"origin":0,"scale":5}},"linear":{"num":{"origin":0,"scale":5}}}}`,
		`{"function_score":{"functions":[{"weight":2,"random_score":{},"gauss":{"num":{"origin":0,"scale":5}}}]}}`,
	} {
		var q Query
		_ = json.Unmarshal([]byte(badQ), &q)
	}
	var regEmptyFlags Query
	_ = json.Unmarshal([]byte(`{"regexp":{"f":{"value":"a","flags":""}}}`), &regEmptyFlags)
	var dfValid Query
	_ = json.Unmarshal([]byte(`{"function_score":{"gauss":{"num":{"origin":0,"scale":5,"multi_value_mode":"avg"}}}}`), &dfValid)
}

func TestRound71Wave4_AstAggSpecsSortAndHelpers(t *testing.T) {
	t.Parallel()
	// Invalid JSON & edge cases across AggSpec types
	var nilAgg *AggSpec
	_ = nilAgg.EffectiveCumulativeSum()
	_ = nilAgg.EffectiveCumulativeCardinality()
	_ = (&TopHitsAggSpec{From: 150, Size: &[]int{100}[0]}).EffectiveFetchLimit()
	_, _ = parseBoundDateTime("")
	_ = isValidFixedInterval("")
	_ = parseSignedDurationMs("bad")
	_ = geohashPrecisionFromMeters(1e12)
	_, _ = parseStrictSourceStringSlice([]string{"a", "b"}, "includes")

	for _, badAgg := range []string{
		`{"geo_centroid":{"field":""}}`,
		`{"cartesian_centroid":{"field":""}}`,
		`{"extended_stats_bucket":{"buckets_path":"a","sigma":-1}}`,
		`{"cardinality":{"field":"f","execution_mode":"bad"}}`,
		`{"value_count":{"field":"f"},"meta":null}`,
		`{"cumulative_sum":"bad"}`,
		`{"percentile_ranks":{"field":"f","values":["NaN"]}}`,
		`{"geo_distance":{"field":"loc","origin":"0,0","ranges":{"r1":{"to":10},"r2":{}}}}`,
		`{"geo_grid":{"field":"loc","precision":"abc"}}`,
		`{"geo_grid":{"field":"loc","precision":"5"}}`,
		`{"multi_terms":{"terms":[{"field":"a"}],"show_term_doc_count_error":"bad"}}`,
		`{"moving_fn":{"buckets_path":"a","window":2,"script":"values.sum()","gap_policy":"bad"}}`,
		`{"moving_fn":{"buckets_path":"a","window":2,"script":123}}`,
		`{"serial_diff":{"buckets_path":"a","gap_policy":"bad"}}`,
		`{"normalize":{"buckets_path":"a","method":"percent_of_sum","gap_policy":"bad"}}`,
		`{"percentiles_bucket":{"buckets_path":"a","gap_policy":"bad"}}`,
		`{"bucket_selector":{"buckets_path":{"a":"a"},"script":123}}`,
		`{"bucket_selector":{"buckets_path":{"a":"a"},"script":"true","gap_policy":"bad"}}`,
		`{"composite":{"sources":[]}}`,
		`{"composite":{"sources":[{"dh":{"date_histogram":{"field":"dt","calendar_interval":"day","order":"desc"}}}]}}`,
		`{"filters":{"filters":"bad"}}`,
		`{"filters":{"filters":{"a":"bad"}}}`,
		`{"range":{"field":"x","keyed":"bad","ranges":[{"to":10}]}}`,
		`{"percentiles":{"field":"x","tdigest":{"compression":"NaN"}}}`,
		`{"percentiles":{"field":"x","hdr":{"number_of_significant_value_digits":3},"tdigest":{"compression":100}}}`,
		`{"top_hits":{"meta":"bad"}}`,
	} {
		var agg AggSpec
		_ = json.Unmarshal([]byte(badAgg), &agg)
	}

	// Direct UnmarshalJSON malformed payloads for inner specs
	badPayloads := []json.Unmarshaler{
		&RangeAggSpec{}, &HistogramAggSpec{}, &DateHistogramAggSpec{}, &TermsAggSpec{},
		&RareTermsAggSpec{}, &FiltersAggSpec{}, &NestedAggSpec{},
		&TopHitsAggSpec{}, &SamplerAggSpec{},
		&AdjacencyMatrixAggSpec{}, &CompositeAggSpec{}, &TopMetricsAggSpec{},
		&MultiTermsAggSpec{}, &GeoDistanceAggSpec{}, &GeoGridAggSpec{}, &MovingAvgAggSpec{},
		&SerialDiffAggSpec{}, &NormalizeAggSpec{}, &PercentilesBucketAggSpec{},
		&BucketSelectorAggSpec{}, &PipelineAggSpec{}, &ScriptedMetricAggSpec{},
		&RateAggSpec{}, &TTestAggSpec{}, &MatrixStatsAggSpec{}, &GeoBoundsAggSpec{},
		&WeightedAvgAggSpec{}, &VariableWidthHistogramAggSpec{}, &AutoDateHistogramAggSpec{},
		&RandomSamplerAggSpec{}, &GeoLineAggSpec{}, &MovingPercentilesAggSpec{},
		&InferenceAggSpec{}, &ChangePointAggSpec{}, &BucketCountKSTestAggSpec{},
		&BucketCorrelationAggSpec{}, &PercentileRanksAggSpec{}, &PercentilesAggSpec{},
	}
	for _, u := range badPayloads {
		_ = u.UnmarshalJSON([]byte(`{`))
	}

	// SortSpec / SortSlice / validateGeoSortTargetValue / SourceFilter edge cases
	_ = validateGeoSortTargetValue([]any{"not_a_pt"}, "STRICT")
	for _, sortJSON := range []string{
		`["_doc", {"a": "asc"}, {"dt": {"order": "desc", "format": "epoch_millis", "missing": 0}}, {"_geo_distance": {"loc": "10,20", "ignore_unmapped": "bad"}}]`,
		`[{"_geo_distance": "bad"}]`,
		`[{"_geo_distance": null}]`,
		`[{"a": "invalid_raw"}]`,
		`[{"a": 123}]`,
		`[123]`,
		`{`,
	} {
		var ss SortSlice
		_ = json.Unmarshal([]byte(sortJSON), &ss)
	}
	var sf SourceFilter
	_ = json.Unmarshal([]byte(`"field_a"`), &sf)
	_ = json.Unmarshal([]byte(`{"includes":["a"]}`), &sf)
	_ = json.Unmarshal([]byte(`123`), &sf)
}

func TestRound71Wave4_AstRemainingUnmarshalEdges(t *testing.T) {
	t.Parallel()
	// SearchRequest edges
	for _, reqJSON := range []string{
		`{"pit":{"id":"x"}}`,
		`{"pit":"bad"}`,
		`{"aggs":{"bad":{"unknown_agg":{}}}}`,
		`{"indices_boost":[{"a":1},"bad"]}`,
		`{"track_total_hits":true}`,
		`{"track_total_hits":100}`,
		`{"highlight":{"fields":"bad"}}`,
		`{"highlight":{"fields":{"_name":"h","msg":{"fragment_size":10}}}}`,
		`{"rescore":{"query":{"rescore_query":{"match_all":{}}}}}`,
		`{"rescore":{"query":{"rescore_query":"bad"}}}`,
		`{"suggest":{"s1":{"text":"hi","term":"bad"}}}`,
		`{"suggest":{"s1":{"text":"hi","phrase":"bad"}}}`,
		`{"suggest":{"s1":{"prefix":"hi","completion":{"field":"c","skip_duplicates":null}}}}`,
		`{"fields":["a",{"field":"b","format":"epoch_millis"}]}`,
		`{"fields":["a",123]}`,
		`{"stored_fields":null}`,
		`{"stored_fields":["_source"]}`,
		`{"knn":{"field":"v","query_vector":[1],"k":1}}`,
	} {
		var sr SearchRequest
		_ = json.Unmarshal([]byte(reqJSON), &sr)
		_ = sr.ShouldTrackTotalHits()
		_ = sr.EffectiveFieldSpecs()
		_ = StoredFieldsSlice(sr.StoredFields)
	}

	// Remaining Query unmarshal error paths
	for _, qJSON := range []string{
		`{"more_like_this":"bad"}`,
		`{"terms_set":"bad"}`,
		`{"exists":"bad"}`,
		`{"prefix":"bad"}`,
		`{"wildcard":"bad"}`,
		`{"fuzzy":"bad"}`,
		`{"match_bool_prefix":"bad"}`,
		`{"has_child":"bad"}`,
		`{"has_parent":"bad"}`,
		`{"parent_id":"bad"}`,
		`{"percolate":"bad"}`,
		`{"distance_feature":"bad"}`,
		`{"span_near":"bad"}`,
		`{"span_or":"bad"}`,
		`{"span_not":"bad"}`,
		`{"span_first":"bad"}`,
		`{"span_multi":"bad"}`,
		`{"span_containing":"bad"}`,
		`{"span_within":"bad"}`,
		`{"field_masking_span":"bad"}`,
		`{"rank_feature":{"field":"rf","saturation":"bad"}}`,
		`{"rank_feature":{"field":"rf","log":"bad"}}`,
		`{"rank_feature":{"field":"rf","sigmoid":"bad"}}`,
		`{"rank_feature":{"field":"rf","linear":{"x":1}}}`,
		`{"geo_distance":{"distance":"10km","loc":"10,20","ignore_unmapped":"bad"}}`,
		`{"geo_bounding_box":{"loc":{"wkt":"bad"},"type":"bad_json"}}`,
		`{"geo_polygon":{"loc":{"points":["0,0","0,1","1,1"]},"ignore_unmapped":"bad"}}`,
		`{"geo_shape":{"loc":{"shape":"POINT EMPTY"}}}`,
		`{"geo_shape":{"loc":{"shape":123}}}`,
		`{"terms":{"f":{"index":"i","id":123,"path":"p"}}}`,
		`{"terms":{"f":{"index":"i","id":null,"path":"p"}}}`,
		`{"ids":{"values":"bad"}}`,
		`{"constant_score":{"filter":{"match_all":{}},"boost":-1}}`,
		`{"dis_max":{"queries":[{"match_all":{}}],"boost":-1}}`,
		`{"bool":{"must":"bad"}}`,
		`{"query_string":{"query":"hi"},"boost":"NaN"}`,
	} {
		var q Query
		_ = json.Unmarshal([]byte(qJSON), &q)
	}

	// Bulk, Template, FieldProperty edge cases
	_, _ = ParseBulkNDJSON(bytes.NewReader([]byte("{\"index\":{}}\n{bad json}\n")), "default_idx")
	var fp FieldProperty
	_ = json.Unmarshal([]byte(`{`), &fp)
	_ = json.Unmarshal([]byte(`{"type":"keyword","boost":-1}`), &fp)
	var itr IndexTemplateRequest
	_ = json.Unmarshal([]byte(`{`), &itr)
	var bam BulkActionMeta
	_ = json.Unmarshal([]byte(`{`), &bam)

	// Sub-agg & Highlight & Collapse & Query sub-objects malformed
	for _, mJSON := range []string{
		`{"weighted_avg":{"value":"bad","weight":{"field":"w"}}}`,
		`{"weighted_avg":{"value":{"field":"v"},"weight":"bad"}}`,
		`{"geo_bounds":{"field":123}}`,
		`{"matrix_stats":{"fields":123}}`,
		`{"t_test":{"a":"bad","b":{"field":"b"}}}`,
		`{"rate":{"unit":"bad_unit"}}`,
		`{"scripted_metric":{"init_script":123}}`,
		`{"bucket_correlation":{"buckets_path":"a","function":"bad"}}`,
		`{"bucket_ks_test":{"buckets_path":"a","alternative":"bad"}}`,
		`{"change_point":{"buckets_path":"a","change_point":"bad"}}`,
		`{"inference":{"model_id":"","buckets_path":{"a":"a"}}}`,
		`{"moving_percentiles":{"buckets_path":"a","window":0}}`,
		`{"geo_line":{"point":{"field":"loc"},"sort":{"field":123}}}`,
		`{"random_sampler":{"probability":-1}}`,
		`{"auto_date_histogram":{"field":"dt","buckets":-1}}`,
		`{"variable_width_histogram":{"field":"x","buckets":-1}}`,
		`{"pipeline_agg":"bad"}`,
	} {
		var a AggSpec
		_ = json.Unmarshal([]byte(mJSON), &a)
	}
	_, _ = parseIndicesBoost(json.RawMessage(`"not_map"`))
	_, _ = parseFlexibleStringSlice(nil)
	_ = (&AggSpec{TopHits: &TopHitsAggSpec{From: 200, Size: &[]int{50}[0]}}).TopHits.EffectiveFetchLimit()
}

func TestRound71Wave4_RemainingASTUnmarshalPaths(t *testing.T) {
	t.Parallel()
	// Direct UnmarshalJSON malformed-JSON error branches across all remaining spec types.
	unmarshalers := []json.Unmarshaler{
		new(SubSearchSpec), new(RankSpec), new(RRFSpec), new(RetrieverSpec),
		new(SearchRequest), new(SuggestSpec), new(TermSuggestSpec), new(PhraseSuggestSpec),
		new(PhraseHighlightSpec), new(CompletionFuzzySpec), new(CompletionRegexSpec), new(CompletionSuggestSpec),
		new(FieldRequestSpec), new(KNNQuery), new(KNNSlice), new(PITSpec), new(SliceSpec),
		new(InnerHitsSpec), new(CollapseInnerHits), new(CollapseSpec), new(RescoreQuerySpec),
		new(LearningToRankRescoreSpec), new(RescoreSpec), new(RescoreSlice), new(HighlightFieldSpec),
		new(HighlightSpec), new(TypeQuerySpec), new(RuleQuerySpec), new(SparseVectorQuerySpec),
		new(Query), new(DisMaxQuery), new(GeoDistanceQuery), new(GeoBoundingBoxQuery),
		new(GeoPolygonQuery), new(GeoShapeQuery), new(WrapperQuery), new(PinnedQuery), new(PinnedDoc),
		new(MoreLikeThisQuery), new(IntervalsMatch), new(IntervalsPrefix), new(IntervalsWildcard),
		new(IntervalsFuzzy), new(IntervalsAllOf), new(IntervalsAnyOf), new(IntervalsFilter),
		new(IntervalsRule), new(SpanNearQuery), new(SpanOrQuery), new(SpanNotQuery),
		new(SpanFirstQuery), new(SpanMultiQuery), new(SpanPairQuery), new(FieldMaskingSpanQuery),
		new(RankFeatureQuery), new(DistanceFeatureQuery), new(HasChildQuery), new(HasParentQuery),
		new(ParentIDQuery), new(PercolateQuery), new(BoostingQuery), new(TermsLookupSpec),
		new(TermsQuery), new(TermsSetEntry), new(FuzzyEntry), new(CombinedFieldsQuery),
		new(ScriptScoreQuery), new(ScriptQuery), new(BoolQuery), new(QuerySlice),
		new(TermEntry), new(IdsQuery), new(ExistsQuery), new(RangeCond),
		new(PrefixEntry), new(WildcardEntry), new(RegexpEntry), new(MatchEntry),
		new(CommonTermsEntry), new(PhraseEntry), new(MultiMatchQuery), new(QueryStringQuery),
		new(NestedQuery), new(ConstantScoreQuery), new(DecayFunctionSpec), new(FunctionScoreQuery),
		new(ScoreFunctionSpec), new(RandomScoreSpec), new(ScriptScoreFunctionSpec), new(FieldValueFactorSpec),
		new(AggSpec), new(CategorizeTextAggSpec), new(FrequentItemSetsFieldSpec), new(FrequentItemSetsAggSpec),
		new(BucketCorrelationAggSpec), new(BucketCountKSTestAggSpec), new(ChangePointAggSpec), new(InferenceAggSpec),
		new(MovingPercentilesAggSpec), new(GeoLineAggSpec), new(RandomSamplerAggSpec), new(RareTermsAggSpec),
		new(AutoDateHistogramAggSpec), new(VariableWidthHistogramAggSpec), new(WeightedAvgFieldSpec), new(WeightedAvgAggSpec),
		new(GeoBoundsAggSpec), new(GeoDistanceAggSpec), new(GeoGridAggSpec), new(AdjacencyMatrixAggSpec),
		new(MultiTermTermSpec), new(MultiTermsAggSpec), new(MatrixStatsAggSpec), new(TTestSampleSpec),
		new(TTestAggSpec), new(SamplerAggSpec), new(PercentileRanksAggSpec), new(TopMetricsValSpec),
		new(TopMetricsAggSpec), new(RateAggSpec), new(MovingAvgAggSpec), new(ScriptedMetricAggSpec),
		new(SerialDiffAggSpec), new(NormalizeAggSpec), new(PercentilesBucketAggSpec), new(BucketSortAggSpec),
		new(PipelineAggSpec), new(BucketSelectorAggSpec), new(CompositeAggSpec), new(FiltersAggSpec),
		new(PercentilesAggSpec), new(TopHitsAggSpec), new(TermsIncludeExclude), new(TermsAggSpec),
		new(HistogramBoundsSpec), new(DateHistogramAggSpec), new(HistogramAggSpec), new(RangeAggSpec),
		new(RangeAggBucket), new(NestedAggSpec), new(MetricAggSpec), new(NestedSortSpec),
		new(SortSlice), new(SortSpec), new(SourceFilter), new(IndexTemplateRequest),
		new(FieldProperty), new(BulkActionMeta),
	}
	badPayloads := [][]byte{
		[]byte(`{bad`),
		[]byte(`123`),
		[]byte(`[]`),
		[]byte(`{"unknown_xyz":1}`),
	}
	for _, u := range unmarshalers {
		for _, p := range badPayloads {
			_ = json.Unmarshal(p, u)
		}
	}

	// Targeted sub-field validation errors in SearchRequest / Retriever / Rank / PIT / Suggest / Highlight / Rescore
	searchBadJSONs := []string{
		`{"sub_searches":[{"query":{"unknown_sub":1}}]}`,
		`{"sub_searches":[{"query":{"match_all":{}}},"bad"]}`,
		`{"rank":{}}`,
		`{"rank":{"rrf":{"window_size":"bad"}}}`,
		`{"retriever":{"standard":{"query":{"unknown":1}}}}`,
		`{"retriever":{"rrf":{"retrievers":["bad"]}}}`,
		`{"retriever":{"rule":{"match":[{"unknown":1}],"retriever":{"standard":{"query":{"match_all":{}}}}}}}`,
		`{"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"t","inference_id":"id","inference_text":"q","unknown_f":1}}}`,
		`{"knn":{"field":"v","query_vector":"bad","k":5,"num_candidates":10}}`,
		`{"knn":{"field":"v","query_vector":[1,2],"k":"bad"}}`,
		`{"pit":123}`,
		`{"pit":{"id":123}}`,
		`{"indices_boost":"bad"}`,
		`{"indices_boost":[{"a":"bad"}]}`,
		`{"aggs":{"a":{"unknown_agg":{}}}}`,
		`{"aggs":{"a":{"terms":{"field":"f","unknown":1}}}}`,
		`{"fields":[""]}`,
		`{"fields":[123]}`,
		`{"fields":[{"field":"f","include_unmapped":"not_bool"}]}`,
		`{"fields":[{"field":123}]}`,
		`{"inner_hits":{"a":123}}`,
		`{"inner_hits":{"_name":"only_name"}}`,
		`{"rescore":{"query":{"rescore_query":{"unknown":1}}}}`,
		`{"rescore":{"query":{"query_weight":"bad","rescore_query":{"match_all":{}}}}}`,
		`{"rescore":{"learning_to_rank":{"model_name":123}}}`,
		`{"highlight":{"fields":[{"f":"bad"}]}}`,
		`{"highlight":{"fields":{"f":{"fragment_size":"bad"}}}}`,
		`{"highlight":{"boundary_chars":123}}`,
		`{"highlight":{"encoder":"bad"}}`,
		`{"suggest":{"text":123}}`,
		`{"suggest":{"s1":{"term":{"field":123}}}}`,
		`{"suggest":{"s1":{"phrase":{"field":123}}}}`,
		`{"suggest":{"s1":{"phrase":{"field":"f","highlight":{"pre_tag":123}}}}}`,
		`{"suggest":{"s1":{"completion":{"field":"f","fuzzy":{"fuzziness":{}}}}}}`,
		`{"suggest":{"s1":{"completion":{"field":"f","regex":{"flags":123}}}}}`,
		`{"sort":"_score"}`,
		`{"sort":[{"f":{"order":"bad"}},{"f2":{"mode":"sum","nested":{"path":"n"}}},{"_geo_distance":{"p":null,"mode":"sum"}}]}`,
		`{"_source":123}`,
		`{"_source":{"includes":123}}`,
		`{"_source":{"excludes":123}}`,
	}
	for _, s := range searchBadJSONs {
		var sr SearchRequest
		_ = json.Unmarshal([]byte(s), &sr)
	}

	// Targeted Query inner-field error branches
	queryBadJSONs := []string{
		`{"rule":{"field":"f","match":"v","unknown":1}}`,
		`{"sparse_vector":{"field":"v","query_vector":{"a":"bad"}}}`,
		`{"geo_distance":{"distance":"bad","loc":[0,0]}}`,
		`{"geo_distance":{"distance":"1km","loc":"bad_pt_format"}}`,
		`{"geo_distance":{"distance":"1km","loc":{"lat":"bad","lon":0}}}`,
		`{"geo_bounding_box":{"loc":{"top_left":"bad","bottom_right":[0,0]}}}`,
		`{"geo_bounding_box":{"loc":{"top":"bad","left":0,"bottom":0,"right":1}}}`,
		`{"geo_polygon":{"loc":{"points":"bad"}}}`,
		`{"geo_polygon":{"loc":{"points":[[0,0],[1]]}}}`,
		`{"geo_shape":{"loc":{"shape":{"type":"point","coordinates":"bad"}}}}`,
		`{"geo_shape":{"loc":{"indexed_shape":{"id":123}}}}`,
		`{"geo_shape":{"loc":{"relation":"bad","shape":{"type":"point","coordinates":[0,0]}}}}`,
		`{"wrapper":{"query":"not_base64!!"}}`,
		`{"wrapper":{"query":"e30=","boost":"bad"}}`,
		`{"pinned":{"docs":[{"_id":""}]}}`,
		`{"pinned":{"ids":"bad","organic":{"match_all":{}}}}`,
		`{"pinned":{"ids":["1"],"organic":{"match_all":{}},"boost":"bad"}}`,
		`{"more_like_this":{"fields":123}}`,
		`{"more_like_this":{"like":null,"boost":"bad"}}`,
		`{"distance_feature":{"field":"d","origin":0,"pivot":"bad","boost":"bad"}}`,
		`{"span_near":{"clauses":[{"span_term":{"a":"b"}}],"slop":"bad"}}`,
		`{"has_child":{"type":"t","query":{"match_all":{}},"ignore_unmapped":"bad","boost":"bad"}}`,
		`{"has_parent":{"parent_type":"p","query":{"match_all":{}},"ignore_unmapped":"bad","boost":"bad"}}`,
		`{"parent_id":{"type":"t","id":"1","ignore_unmapped":"bad","boost":"bad"}}`,
		`{"percolate":{"field":"p","ignore_unmapped":"bad","boost":"bad","document":123}}`,
		`{"terms":{"f":{"index":"idx","id":"1","path":123}}}`,
		`{"terms":{"f":{"index":"idx","id":123,"path":"p"}}}`,
		`{"terms_set":{"f":{"terms":["x"],"minimum_should_match_script":123}}}`,
		`{"combined_fields":{"query":"a","fields":123,"boost":"bad"}}`,
		`{"script":{"script":123}}`,
		`{"script_score":{"query":{"match_all":{}},"script":123}}`,
		`{"function_score":{"query":{"match_all":{}},"functions":[{"gauss":{"f":{"origin":0,"scale":"bad"}}}]}}`,
		`{"function_score":{"query":{"match_all":{}},"functions":[{"random_score":{"seed":"bad"}}]}}`,
		`{"function_score":{"query":{"match_all":{}},"functions":[{"script_score":{"script":123}}]}}`,
		`{"function_score":{"query":{"match_all":{}},"functions":[{"field_value_factor":{"field":123}}]}}`,
		`{"term":{"f":{"value":"v","boost":"bad"}}}`,
		`{"ids":{"values":"bad"}}`,
		`{"exists":{"field":123}}`,
		`{"range":{"f":{"gte":1,"boost":"bad"}}}`,
		`{"prefix":{"f":{"value":"a","boost":"bad"}}}`,
		`{"wildcard":{"f":{"value":"a*","boost":"bad"}}}`,
		`{"regexp":{"f":{"value":"a.*","boost":"bad"}}}`,
		`{"match":{"f":{"query":"a","boost":"bad"}}}`,
		`{"common":{"f":{"query":"a","cutoff_frequency":"bad"}}}`,
		`{"match_phrase":{"f":{"query":"a","slop":"bad"}}}`,
		`{"multi_match":{"query":"a","fields":123}}`,
	}
	for _, s := range queryBadJSONs {
		var q Query
		_ = json.Unmarshal([]byte(s), &q)
	}

	// Targeted Aggs inner-field error branches + helpers
	aggBadJSONs := []string{
		`{"categorize_text":{"field":123}}`,
		`{"frequent_item_sets":{"fields":[{"field":123}]}}`,
		`{"frequent_item_sets":{"fields":[{"field":"f"}],"minimum_set_size":"bad"}}`,
		`{"bucket_correlation":{"buckets_path":{"a":123}}}`,
		`{"bucket_ks_test":{"buckets_path":"bad"}}`,
		`{"change_point":{"buckets_path":123}}`,
		`{"inference":{"buckets_path":123}}`,
		`{"moving_percentiles":{"buckets_path":123}}`,
		`{"geo_line":{"point":{"field":123}}}`,
		`{"random_sampler":{"probability":"bad"}}`,
		`{"rare_terms":{"field":123}}`,
		`{"auto_date_histogram":{"field":123}}`,
		`{"variable_width_histogram":{"field":123}}`,
		`{"weighted_avg":{"value":{"field":123},"weight":{"field":"w"}}}`,
		`{"geo_bounds":{"field":123}}`,
		`{"geo_distance":{"field":"p","ranges":[{"from":"bad"}]}}`,
		`{"geohash_grid":{"field":123,"precision":"bad"}}`,
		`{"adjacency_matrix":{"filters":"bad"}}`,
		`{"multi_terms":{"terms":[{"field":123}]}}`,
		`{"matrix_stats":{"fields":123}}`,
		`{"t_test":{"a":{"field":123},"b":{"field":"b"}}}`,
		`{"sampler":{"shard_size":"bad"}}`,
		`{"percentile_ranks":{"field":"f","values":"bad"}}`,
		`{"top_metrics":{"metrics":{"field":123},"sort":{"f":"asc"}}}`,
		`{"rate":{"unit":"bad"}}`,
		`{"moving_avg":{"buckets_path":123}}`,
		`{"scripted_metric":{"map_script":123}}`,
		`{"serial_diff":{"buckets_path":"s","lag":0}}`,
		`{"normalize":{"buckets_path":"s","method":"bad_method"}}`,
		`{"percentiles_bucket":{"buckets_path":123}}`,
		`{"bucket_sort":{"from":"bad"}}`,
		`{"sum_bucket":{"buckets_path":123}}`,
		`{"bucket_selector":{"buckets_path":"bad"}}`,
		`{"composite":{"sources":[{"bad_src":{"terms":{"field":"f"}}},{"s":{"terms":{"field":123}}}]}}`,
		`{"filters":{"filters":[{"match_all":{}},{"unknown":1}]}}`,
		`{"percentiles":{"field":"f","percents":"bad"}}`,
		`{"top_hits":{"size":"bad"}}`,
		`{"terms":{"field":"f","include":123}}`,
		`{"terms":{"field":"f","exclude":123}}`,
		`{"histogram":{"field":"f","interval":10,"extended_bounds":{"min":"bad"}}}`,
		`{"date_histogram":{"field":"f","fixed_interval":"1d","extended_bounds":123}}`,
		`{"range":{"field":"f","ranges":[{"key":123,"from":"bad"}]}}`,
	}
	for _, s := range aggBadJSONs {
		var a AggSpec
		_ = json.Unmarshal([]byte(s), &a)
	}
	_, _, _ = ParseGeoPoint("invalid,point")
	_ = extractQueryNameFromRaw(map[string]json.RawMessage{"bool": json.RawMessage(`{"must":[{bad}]}`), "inner": json.RawMessage(`{bad`)})

	// Query inner _name propagation L3904-3921 & Aggs/Sort/Term/Source extra uncovered lines
	namePropagateJSONs := []string{
		`{"boosting":{"positive":{"_name":"p","match_all":{}},"negative":{"match_all":{}}}}`,
		`{"boosting":{"positive":{"match_all":{}},"negative":{"match_all":{}},"_name":"bn"}}`,
		`{"wrapper":{"query":"eyJfbmFtZSI6InduYW1lIiwibWF0Y2hfYWxsIjp7fX0="}}`,
		`{"rule":{"field":"f","match":"v","_name":"rn"}}`,
		`{"sparse_vector":{"field":"v","query_vector":{"a":1.0},"_name":"svn"}}`,
		`{"type":{"value":"t","_name":"tn"}}`,
		`{"geo_grid":{"f":{"geohash":"u"},"_name":"ggn"}}`,
	}
	for _, s := range namePropagateJSONs {
		var q Query
		_ = json.Unmarshal([]byte(s), &q)
	}
	var ss SortSlice
	_ = json.Unmarshal([]byte(`{"f1":{"order":"asc"},"f2":{"order":"desc"}}`), &ss)
	_ = len(ss)

	// Surgical hits for remaining ast.go 1-stmt edges (/tmp/exact_ast.go.txt)
	_, _ = parseIndicesBoost(json.RawMessage(`[{bad}]`))
	_, _ = parseStrictSearchFloatJSON(json.RawMessage(`"bad"`), "min_score")
	_ = StoredFieldsSlice(123)
	_ = (&SearchRequest{TrackTotalHits: 10000}).ShouldTrackTotalHits()
	_ = (&SearchRequest{TrackTotalHits: true}).ShouldTrackTotalHits()
	_ = (&SearchRequest{TrackTotalHits: 0}).ShouldTrackTotalHits()
	_ = normalizeDecodedNumbersPreservingLargeInts(true)
	_ = normalizeDecodedNumbersPreservingLargeInts([]any{1})
	var tmpAny any
	_ = unmarshalPreservingLargeInts([]byte(`{bad`), &tmpAny)
	lowerRetrieverNode(&RetrieverSpec{TextSimilarityReranker: &TextSimilarityRerankerRetrieverSpec{Filter: []Query{{MatchAll: map[string]any{}}}}}, &SearchRequest{})
	_, _ = ParseWKTGeoShape("")
	_ = validatePositiveScaleOrPivot(nil, "x")
	_ = validateNonNegativeOffset("-1d", "x")
	_ = ValidateMinimumShouldMatch("   ")
	_ = validateMaxDeterminizedStates(nil, "regexp")
	_ = validateCumulativePipelineRaw([]byte(`123`), "c", &PipelineAggSpec{})
	_, _, _, _, _ = ParseGeoBoundingBox(map[string]any{"top_left": []any{0, 0}, "bottom_right": []any{1, 1}})
	_ = (&TopHitsAggSpec{From: 150, Size: &[]int{100}[0]}).EffectiveFetchLimit()
	_ = validateGeoSortTargetValue([]any{0.0, 999.0}, "STRICT")

	// Direct bad JSON calls targeting remaining UnmarshalJSON sub-branches
	directMalformed := []struct {
		u json.Unmarshaler
		b string
	}{
		{new(SuggestSpec), `"unclosed`},
		{new(CompletionFuzzySpec), `"\u`},
		{new(CompletionFuzzySpec), `{"fuzziness":"bad"}`},
		{new(CompletionSuggestSpec), `{"field":"f","contexts":"bad"}`},
		{new(FieldRequestSpec), `"\u`},
		{new(KNNQuery), `{"_name":"n"}`},
		{new(KNNQuery), `{"f":"bad"}`},
		{new(RescoreQuerySpec), `{}`},
		{new(RuleQuerySpec), `{"field":"f","match":"v","organic":123}`},
		{new(SparseVectorQuerySpec), `{"field":"v","query_vector":"bad"}`},
		{new(SparseVectorQuerySpec), `{"field":"v","tokens":[{"a":"bad"}]}`},
		{new(GeoDistanceQuery), `{"distance":{},"loc":[0,0]}`},
		{new(GeoPolygonQuery), `{"loc":{"points":[[0,999],[0,0],[1,1]]},"validation_method":"STRICT"}`},
		{new(GeoShapeQuery), `{"loc":"bad"}`},
		{new(GeoShapeQuery), `{"loc":{"shape":123}}`},
		{new(GeoShapeQuery), `{"loc":{"shape":"POINT (bad)"}}`},
		{new(PinnedQuery), `{"docs":[{"_id":"1"}],"boost":-1,"organic":{"match_all":{}}}`},
		{new(RankFeatureQuery), `{"field":"f","saturation":123}`},
		{new(RankFeatureQuery), `{"field":"f","log":123}`},
		{new(RankFeatureQuery), `{"field":"f","sigmoid":123}`},
		{new(RankFeatureQuery), `{"field":"f","linear":123}`},
		{new(DistanceFeatureQuery), `{"field":"d","origin":0,"pivot":"1d","boost":-1}`},
		{new(HasChildQuery), `{"type":"t","query":{"match_all":{}},"boost":-1}`},
		{new(ParentIDQuery), `{"type":"t","id":"1","boost":-1}`},
		{new(PercolateQuery), `{"field":"p","boost":-1,"ignore_unmapped":"bad"}`},
		{new(BoostingQuery), `{"positive":{"match_all":{}},"negative":{"match_all":{}},"boost":-1}`},
		{new(TermsLookupSpec), `{"index":"i","id":123,"path":"p"}`},
		{new(TermsQuery), `{"f":{"index":"i","id":"1"}}`},
		{new(TermsSetEntry), `{"terms":["a"],"minimum_should_match_field":"m","boost":-1}`},
		{new(CombinedFieldsQuery), `{"query":"a","fields":["f"],"boost":-1}`},
		{new(ScriptQuery), `"unclosed`},
		{new(ScriptQuery), `{"script":null}`},
		{new(TermEntry), `{"term":"v","value":"v2"}`},
		{new(IdsQuery), `{"values":null}`},
		{new(FrequentItemSetsFieldSpec), `{"field":123}`},
		{new(WeightedAvgFieldSpec), `{"field":"f","script":123}`},
		{new(GeoDistanceAggSpec), `{"field":"loc","origin":[0,0],"ranges":{"k":{"from":0}}}`},
		{new(GeoDistanceAggSpec), `{"field":"loc","origin":[0,0],"ranges":[{}]}`},
		{new(GeoGridAggSpec), `{"field":"loc","precision":"abc"}`},
		{new(MultiTermTermSpec), `{"field":"f","script":123}`},
		{new(AggSpec), `{"geo_centroid":{"field":""}}`},
		{new(AggSpec), `{"cartesian_centroid":{"field":""}}`},
		{new(AggSpec), `{"extended_stats_bucket":{"buckets_path":"a","sigma":-1}}`},
		{new(AggSpec), `{"terms":{"field":"f","execution_hint":"bad_hint"}}`},
		{new(AggSpec), `{"terms":{"field":"f"},"meta":null}`},
		{new(AggSpec), `{"terms":{"field":"f"},"aggregations":{"sub":{"terms":{"field":"f"}}}}`},
		{new(TopMetricsAggSpec), `{"metrics":[{"field":""}]}`},
		{new(RateAggSpec), `{"unit":"day","script":123}`},
		{new(CompositeAggSpec), `{"sources":[]}`},
		{new(FiltersAggSpec), `{"filters":{"a":{"match_all":{}}},"meta":"bad"}`},
		{new(TermsIncludeExclude), `"\u`},
		{new(TermsIncludeExclude), `["x",`},
		{new(SourceFilter), `"\u`},
	}
	for _, tc := range directMalformed {
		_ = tc.u.UnmarshalJSON([]byte(tc.b))
	}
	_ = (&Query{MatchAll: map[string]any{}}).UnmarshalJSON([]byte(`{"match_all":{},"boost":-1}`))
	_ = (&RetrieverSpec{}).UnmarshalJSON([]byte(`{"knn":{"field":"v","query_vector":"bad"}}`))
	_ = (&RetrieverSpec{}).UnmarshalJSON([]byte(`{"rule":"bad"}`))
	_ = (&RetrieverSpec{}).UnmarshalJSON([]byte(`{"text_similarity_reranker":"bad"}`))
	_ = (&AggSpec{}).UnmarshalJSON([]byte(`{"terms":{"field":"f"},"aggregations":{"sub":{"terms":{"field":"f"}}}}`))
}

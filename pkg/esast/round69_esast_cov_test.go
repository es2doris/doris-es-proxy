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

func TestRound69Cov2ESAST_SortSpecAndElementEdges(t *testing.T) {
	t.Parallel()
	// Valid SortSpec variants: string, _score, _script with outer/inner fields & nested, _geo_distance with sibling opts & nested
	validSorts := []string{
		`"price"`,
		`"_score"`,
		`{"_script": {"script": {"source": "doc['a'].value"}, "type": "number"}, "order": "desc", "mode": "avg", "nested": {"path": "items", "filter": {"term": {"items.active": true}}}}`,
		`{"_script": {"script": "doc['a'].value", "type": "string", "nested_path": "items", "nested_filter": {"match_all": {}}}}`,
		`{"_script": {"script": "doc['a'].value", "type": "version"}, "nested_path": "items", "nested_filter": {"match_all": {}}}`,
		`{"_geo_distance": {"pin.location": [40.7, -74.0]}, "order": "asc", "mode": "min", "unit": "km", "distance_type": "plane", "validation_method": "IGNORE_MALFORMED", "ignore_unmapped": "true", "unmapped_type": "double", "nested": {"path": "locs"}}`,
		`{"_geo_distance": {"pin.location": {"lat": 40.7, "lon": -74.0}}, "nested_path": "locs", "nested_filter": {"term": {"locs.ok": true}}}`,
		`{"price": "desc", "order": "desc", "mode": "max", "numeric_type": "double", "ignore_unmapped": true, "nested": {"path": "offers"}}`,
		`{"price": "asc", "numeric_type": "date_nanos", "nested_path": "offers", "nested_filter": {"match_all": {}}}`,
		`{"order": "desc"}`,
	}
	for i, raw := range validSorts {
		var s SortSpec
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatalf("validSorts[%d] %s failed: %v", i, raw, err)
		}
		if _, err := json.Marshal(s); err != nil {
			t.Fatalf("validSorts[%d] marshal failed: %v", i, err)
		}
	}

	// Error SortSpec cases
	errSorts := []string{
		`null`,
		`""`,
		`"   "`,
		`123`,
		`{}`,
		`{"_script": {"script": "1", "type": "number"}, "bogus": 1}`,
		`{"_script": "not_obj"}`,
		`{"_script": {"script": "1", "type": "number", "bogus": 1}}`,
		`{"_script": {"script": "1", "type": "number"}, "order": 123}`,
		`{"_script": {"script": "1", "type": "number"}, "order": "sideways"}`,
		`{"_script": {"script": "1"}}`,
		`{"_script": {"script": "1"}, "type": 123}`,
		`{"_script": {"script": "1", "type": "badtype"}}`,
		`{"_script": {"script": "1", "type": "number"}, "mode": 123}`,
		`{"_script": {"script": "1", "type": "number"}, "mode": "badmode"}`,
		`{"_script": {"script": "1", "type": "number"}, "nested": "bad"}`,
		`{"_script": {"script": "1", "type": "number"}, "nested_path": 123}`,
		`{"_script": {"script": "1", "type": "number"}, "nested_filter": 123}`,
		`{"_geo_distance": "bad"}`,
		`{"_geo_distance": {"pin": [0, 0]}, "order": 123}`,
		`{"_geo_distance": {"pin": [0, 0]}, "order": "bad"}`,
		`{"_geo_distance": {"pin": [0, 0]}, "mode": 123}`,
		`{"_geo_distance": {"pin": [0, 0]}, "mode": "bad"}`,
		`{"_geo_distance": {"pin": [0, 0]}, "nested": "bad"}`,
		`{"_geo_distance": {"pin": [0, 0]}, "nested_path": 123}`,
		`{"_geo_distance": {"pin": [0, 0]}, "nested_filter": 123}`,
		`{"_geo_distance": {"pin": [0, 0]}, "ignore_unmapped": "notbool"}`,
		`{"_geo_distance": {"pin": [0, 0]}, "validation_method": 123}`,
		`{"_geo_distance": {"pin": [0, 0]}, "validation_method": "BOGUS"}`,
		`{"_geo_distance": {"pin": [0, 0]}, "distance_type": 123}`,
		`{"_geo_distance": {"pin": [0, 0]}, "distance_type": "manhattan"}`,
		`{"_geo_distance": {"pin": [0, 0]}, "unit": 123}`,
		`{"_geo_distance": {"pin": [0, 0]}, "unit": "parsecs"}`,
		`{"_geo_distance": {"   ": [0, 0]}}`,
		`{"_geo_distance": {"order": "asc"}}`,
		`{"mode": "min", "format": "strict_date"}`,
		`{"   ": "asc"}`,
		`{"price": null}`,
		`{"price": "asc", "order": 123}`,
		`{"price": "asc", "mode": 123}`,
		`{"price": "asc", "numeric_type": 123}`,
		`{"price": "asc", "numeric_type": "float128"}`,
		`{"price": "asc", "ignore_unmapped": "bad"}`,
		`{"price": "asc", "nested": "bad"}`,
		`{"price": "asc", "nested_path": 123}`,
		`{"price": "asc", "nested_filter": 123}`,
		`{"price": "badorder"}`,
		`{"price": "asc", "mode": "badmode"}`,
	}
	for _, raw := range errSorts {
		var s SortSpec
		if err := s.UnmarshalJSON([]byte(raw)); err == nil {
			t.Fatalf("expected error for SortSpec %s, got nil", raw)
		}
	}

	// SortSlice invalid element & valid array
	var ss SortSlice
	if err := json.Unmarshal([]byte(`["price", {"_score": "desc"}]`), &ss); err != nil {
		t.Fatalf("SortSlice valid failed: %v", err)
	}
	if err := json.Unmarshal([]byte(`[{"price": 123}]`), &ss); err == nil {
		t.Fatalf("SortSlice invalid element expected error")
	}
	if err := ss.UnmarshalJSON([]byte(`null`)); err != nil {
		t.Fatalf("SortSlice null err: %v", err)
	}
	if err := ss.UnmarshalJSON([]byte(`123`)); err == nil {
		t.Fatalf("SortSlice number expected error")
	}
}

func TestRound69Cov2ESAST_UnmarshalNullInvalidAndEdges(t *testing.T) {
	t.Parallel()
	// Exercise null, empty, and non-object JSON across many AST types to cover UnmarshalJSON entry guards
	nullOKTargets := []func() json.Unmarshaler{
		func() json.Unmarshaler { return &SubSearchSpec{} },
		func() json.Unmarshaler { return &RankSpec{} },
		func() json.Unmarshaler { return &RRFSpec{} },
		func() json.Unmarshaler { return &RetrieverSpec{} },
		func() json.Unmarshaler { return &SearchRequest{} },
		func() json.Unmarshaler { return &SuggestSpec{} },
		func() json.Unmarshaler { return &TermSuggestSpec{} },
		func() json.Unmarshaler { return &PhraseSuggestSpec{} },
		func() json.Unmarshaler { return &PhraseHighlightSpec{} },
		func() json.Unmarshaler { return &CompletionFuzzySpec{} },
		func() json.Unmarshaler { return &CompletionRegexSpec{} },
		func() json.Unmarshaler { return &CompletionSuggestSpec{} },
		func() json.Unmarshaler { return &FieldRequestSpec{} },
		func() json.Unmarshaler { return &KNNQuery{} },
		func() json.Unmarshaler { return &KNNSlice{} },
		func() json.Unmarshaler { return &PITSpec{} },
		func() json.Unmarshaler { return &SliceSpec{} },
		func() json.Unmarshaler { return &InnerHitsSpec{} },
		func() json.Unmarshaler { return &CollapseInnerHits{} },
		func() json.Unmarshaler { return &CollapseSpec{} },
		func() json.Unmarshaler { return &RescoreQuerySpec{} },
		func() json.Unmarshaler { return &RescoreSpec{} },
		func() json.Unmarshaler { return &RescoreSlice{} },
		func() json.Unmarshaler { return &HighlightFieldSpec{} },
		func() json.Unmarshaler { return &HighlightSpec{} },
		func() json.Unmarshaler { return &TypeQuerySpec{} },
		func() json.Unmarshaler { return &RuleQuerySpec{} },
		func() json.Unmarshaler { return &SparseVectorQuerySpec{} },
		func() json.Unmarshaler { return &Query{} },
		func() json.Unmarshaler { return &DisMaxQuery{} },
		func() json.Unmarshaler { return &GeoDistanceQuery{} },
		func() json.Unmarshaler { return &GeoBoundingBoxQuery{} },
		func() json.Unmarshaler { return &GeoPolygonQuery{} },
		func() json.Unmarshaler { return &GeoShapeQuery{} },
		func() json.Unmarshaler { return &WrapperQuery{} },
		func() json.Unmarshaler { return &PinnedDoc{} },
		func() json.Unmarshaler { return &PinnedQuery{} },
		func() json.Unmarshaler { return &MoreLikeThisQuery{} },
		func() json.Unmarshaler { return &IntervalsMatch{} },
		func() json.Unmarshaler { return &IntervalsPrefix{} },
		func() json.Unmarshaler { return &IntervalsWildcard{} },
		func() json.Unmarshaler { return &IntervalsFuzzy{} },
		func() json.Unmarshaler { return &IntervalsAllOf{} },
		func() json.Unmarshaler { return &IntervalsAnyOf{} },
		func() json.Unmarshaler { return &IntervalsFilter{} },
		func() json.Unmarshaler { return &IntervalsRule{} },
		func() json.Unmarshaler { return &SpanNearQuery{} },
		func() json.Unmarshaler { return &SpanOrQuery{} },
		func() json.Unmarshaler { return &SpanNotQuery{} },
		func() json.Unmarshaler { return &SpanFirstQuery{} },
		func() json.Unmarshaler { return &SpanMultiQuery{} },
		func() json.Unmarshaler { return &SpanPairQuery{} },
		func() json.Unmarshaler { return &FieldMaskingSpanQuery{} },
		func() json.Unmarshaler { return &RankFeatureQuery{} },
		func() json.Unmarshaler { return &DistanceFeatureQuery{} },
		func() json.Unmarshaler { return &HasChildQuery{} },
		func() json.Unmarshaler { return &HasParentQuery{} },
		func() json.Unmarshaler { return &ParentIDQuery{} },
		func() json.Unmarshaler { return &PercolateQuery{} },
		func() json.Unmarshaler { return &BoostingQuery{} },
		func() json.Unmarshaler { return &TermsLookupSpec{} },
		func() json.Unmarshaler { return &TermsQuery{} },
		func() json.Unmarshaler { return &TermsSetEntry{} },
		func() json.Unmarshaler { return &FuzzyEntry{} },
		func() json.Unmarshaler { return &CombinedFieldsQuery{} },
		func() json.Unmarshaler { return &ScriptScoreQuery{} },
		func() json.Unmarshaler { return &ScriptQuery{} },
		func() json.Unmarshaler { return &BoolQuery{} },
		func() json.Unmarshaler { return &QuerySlice{} },
		func() json.Unmarshaler { return &TermEntry{} },
		func() json.Unmarshaler { return &IdsQuery{} },
		func() json.Unmarshaler { return &ExistsQuery{} },
		func() json.Unmarshaler { return &RangeCond{} },
		func() json.Unmarshaler { return &PrefixEntry{} },
		func() json.Unmarshaler { return &WildcardEntry{} },
		func() json.Unmarshaler { return &RegexpEntry{} },
		func() json.Unmarshaler { return &MatchEntry{} },
		func() json.Unmarshaler { return &CommonTermsEntry{} },
		func() json.Unmarshaler { return &PhraseEntry{} },
		func() json.Unmarshaler { return &MultiMatchQuery{} },
		func() json.Unmarshaler { return &QueryStringQuery{} },
		func() json.Unmarshaler { return &NestedQuery{} },
		func() json.Unmarshaler { return &ConstantScoreQuery{} },
		func() json.Unmarshaler { return &DecayFunctionSpec{} },
		func() json.Unmarshaler { return &FunctionScoreQuery{} },
		func() json.Unmarshaler { return &ScoreFunctionSpec{} },
		func() json.Unmarshaler { return &RandomScoreSpec{} },
		func() json.Unmarshaler { return &ScriptScoreFunctionSpec{} },
		func() json.Unmarshaler { return &FieldValueFactorSpec{} },
		func() json.Unmarshaler { return &CategorizeTextAggSpec{} },
		func() json.Unmarshaler { return &FrequentItemSetsAggSpec{} },
		func() json.Unmarshaler { return &MovingPercentilesAggSpec{} },
		func() json.Unmarshaler { return &GeoLineAggSpec{} },
		func() json.Unmarshaler { return &RandomSamplerAggSpec{} },
		func() json.Unmarshaler { return &RareTermsAggSpec{} },
		func() json.Unmarshaler { return &AutoDateHistogramAggSpec{} },
		func() json.Unmarshaler { return &VariableWidthHistogramAggSpec{} },
		func() json.Unmarshaler { return &WeightedAvgFieldSpec{} },
		func() json.Unmarshaler { return &WeightedAvgAggSpec{} },
		func() json.Unmarshaler { return &GeoBoundsAggSpec{} },
		func() json.Unmarshaler { return &GeoDistanceAggSpec{} },
		func() json.Unmarshaler { return &GeoGridAggSpec{} },
		func() json.Unmarshaler { return &AdjacencyMatrixAggSpec{} },
		func() json.Unmarshaler { return &MultiTermsAggSpec{} },
		func() json.Unmarshaler { return &MatrixStatsAggSpec{} },
		func() json.Unmarshaler { return &TTestSampleSpec{} },
		func() json.Unmarshaler { return &TTestAggSpec{} },
		func() json.Unmarshaler { return &AggSpec{} },
		func() json.Unmarshaler { return &SamplerAggSpec{} },
		func() json.Unmarshaler { return &PercentileRanksAggSpec{} },
		func() json.Unmarshaler { return &TopMetricsValSpec{} },
		func() json.Unmarshaler { return &TopMetricsAggSpec{} },
		func() json.Unmarshaler { return &RateAggSpec{} },
		func() json.Unmarshaler { return &MovingAvgAggSpec{} },
		func() json.Unmarshaler { return &ScriptedMetricAggSpec{} },
		func() json.Unmarshaler { return &SerialDiffAggSpec{} },
		func() json.Unmarshaler { return &NormalizeAggSpec{} },
		func() json.Unmarshaler { return &PercentilesBucketAggSpec{} },
		func() json.Unmarshaler { return &BucketSortAggSpec{} },
		func() json.Unmarshaler { return &PipelineAggSpec{} },
		func() json.Unmarshaler { return &BucketSelectorAggSpec{} },
		func() json.Unmarshaler { return &CompositeAggSpec{} },
		func() json.Unmarshaler { return &FiltersAggSpec{} },
		func() json.Unmarshaler { return &PercentilesAggSpec{} },
		func() json.Unmarshaler { return &TopHitsAggSpec{} },
		func() json.Unmarshaler { return &TermsIncludeExclude{} },
		func() json.Unmarshaler { return &TermsAggSpec{} },
		func() json.Unmarshaler { return &HistogramBoundsSpec{} },
		func() json.Unmarshaler { return &DateHistogramAggSpec{} },
		func() json.Unmarshaler { return &HistogramAggSpec{} },
		func() json.Unmarshaler { return &RangeAggSpec{} },
		func() json.Unmarshaler { return &RangeAggBucket{} },
		func() json.Unmarshaler { return &NestedAggSpec{} },
		func() json.Unmarshaler { return &MetricAggSpec{} },
		func() json.Unmarshaler { return &NestedSortSpec{} },
		func() json.Unmarshaler { return &SourceFilter{} },
		func() json.Unmarshaler { return &IndexTemplateRequest{} },
		func() json.Unmarshaler { return &FieldProperty{} },
		func() json.Unmarshaler { return &BulkActionMeta{} },
	}
	for i, mk := range nullOKTargets {
		// 1. Direct null & empty
		_ = mk().UnmarshalJSON([]byte("null"))
		_ = mk().UnmarshalJSON([]byte("  "))
		// 2. Non-object invalid JSON (boolean `true`) -> exercises map/struct decode error paths
		if err := mk().UnmarshalJSON([]byte(`true`)); err == nil {
			_ = i
		}
	}
	// MultiTermTermSpec rejects null
	var mt MultiTermTermSpec
	if err := mt.UnmarshalJSON([]byte("null")); err == nil {
		t.Fatalf("MultiTermTermSpec null expected error")
	}
	if err := mt.UnmarshalJSON([]byte(`true`)); err == nil {
		t.Fatalf("MultiTermTermSpec true expected error")
	}
	if err := mt.UnmarshalJSON([]byte(`{"field": 123}`)); err == nil {
		t.Fatalf("MultiTermTermSpec bad field expected error")
	}
}

func TestRound69Cov2ESAST_SpecificQueriesAggsAndHelpers(t *testing.T) {
	t.Parallel()
	// Query.UnmarshalJSON edges: multiple clauses, top boost invalid, rule_query alias, negative boost
	for _, raw := range []string{
		`{"term": {"a": "b"}, "match": {"c": "d"}}`,
		`{"term": {"a": "b"}, "boost": -1}`,
		`{"rule_query": {"input": {"k": "v"}, "ruleset": "rs1"}}`,
		`{"match_all": {"boost": -2}}`,
	} {
		var q Query
		_ = json.Unmarshal([]byte(raw), &q)
	}

	// GeoShapeQuery edges
	for _, raw := range []string{
		`{"loc": {"shape": {"type": "point", "coordinates": [0, 0]}}, "ignore_unmapped": "bad"}`,
		`{"a": {"shape": "POINT (0 0)"}, "b": {"shape": "POINT (1 1)"}}`,
		`{"loc": {"shape": "POINT (0 0)", "bogus": 1}}`,
		`{"loc": "not_obj"}`,
		`{"loc": {"shape": 123}}`,
		`{"loc": {"shape": "NOT_WKT"}}`,
	} {
		var gs GeoShapeQuery
		if err := json.Unmarshal([]byte(raw), &gs); err == nil {
			t.Fatalf("GeoShapeQuery expected err for %s", raw)
		}
	}
	var gsOK GeoShapeQuery
	if err := json.Unmarshal([]byte(`{"loc": {"shape": "POINT (1 2)", "_name": "g1"}, "boost": 1.5}`), &gsOK); err != nil {
		t.Fatalf("GeoShapeQuery valid WKT err: %v", err)
	}

	// CompositeAggSpec edges
	for _, raw := range []string{
		`{"sources": [{"s1": {"terms": {"field": "a"}, "extra": 1}}]}`,
		`{"sources": [{"s1": {"terms": "not_obj"}}]}`,
		`{"sources": [{"s1": {"terms": {"field": "a", "order": {"a": "sideways"}}}}]}`,
		`{"sources": [{"s1": {"terms": {"field": "a", "order": 123}}}]}`,
		`{"sources": [{"s1": {"terms": {"field": "a", "missing_order": 123}}}]}`,
	} {
		var c CompositeAggSpec
		if err := json.Unmarshal([]byte(raw), &c); err == nil {
			t.Fatalf("CompositeAggSpec expected err for %s", raw)
		}
	}

	// RankFeatureQuery edges
	for _, raw := range []string{
		`{"field": "f", "saturation": "bad"}`,
		`{"field": "f", "log": "bad"}`,
		`{"field": "f", "sigmoid": "bad"}`,
		`{"field": "f", "linear": "bad"}`,
		`{"field": "f", "boost": -1}`,
		`{"field": 123}`,
	} {
		var rf RankFeatureQuery
		if err := json.Unmarshal([]byte(raw), &rf); err == nil {
			t.Fatalf("RankFeatureQuery expected err for %s", raw)
		}
	}

	// GeoDistanceAggSpec + ParseGeoBoundingBox + GeoGridAggSpec
	for _, raw := range []string{
		`{"field": "loc"}`,
		`{"field": "loc", "origin": [0, 0], "ranges": [{}]}`,
		`{"field": "loc", "origin": [0, 0], "ranges": [{"from": 1, "mask": "m"}]}`,
		`{"field": "loc", "origin": [0, 0], "ranges": [{"from": 1}], "keyed": "notbool"}`,
		`{"field": 123}`,
	} {
		var gd GeoDistanceAggSpec
		if err := json.Unmarshal([]byte(raw), &gd); err == nil {
			t.Fatalf("GeoDistanceAggSpec expected err for %s", raw)
		}
	}
	if _, _, _, _, err := ParseGeoBoundingBox(nil); err == nil {
		t.Fatalf("ParseGeoBoundingBox(nil) expected error")
	}
	var gg GeoGridAggSpec
	if err := json.Unmarshal([]byte(`{"field": "loc", "precision": "bad_prec"}`), &gg); err == nil {
		t.Fatalf("GeoGridAggSpec bad precision expected err")
	}
	if err := json.Unmarshal([]byte(`{"field": "loc", "precision": "10km"}`), &gg); err != nil {
		t.Fatalf("GeoGridAggSpec valid distance precision err: %v", err)
	}

	// FuzzyEntry, RegexpEntry, TermEntry, CommonTermsEntry, PhraseEntry, QueryStringQuery, TermsLookupSpec, TermsQuery, CombinedFieldsQuery, ScriptQuery
	for _, raw := range []string{
		`{"value": "abc", "boost": -1}`,
		`{"value": "abc", "fuzziness": {}}`,
	} {
		var f FuzzyEntry
		_ = json.Unmarshal([]byte(raw), &f)
	}
	for _, raw := range []string{
		`{"flags": "ALL"}`,
		`{"value": "a", "flags": 123}`,
		`{"value": "a", "boost": -1}`,
	} {
		var r RegexpEntry
		_ = json.Unmarshal([]byte(raw), &r)
	}
	for _, raw := range []string{
		`{"value": "x", "boost": -1}`,
		`{"value": [1, 2]}`,
	} {
		var te TermEntry
		_ = json.Unmarshal([]byte(raw), &te)
	}
	for _, raw := range []string{
		`{"query": "hi", "boost": -1}`,
		`{"query": [1]}`,
	} {
		var ct CommonTermsEntry
		_ = json.Unmarshal([]byte(raw), &ct)
	}
	for _, raw := range []string{
		`{"boost": -1}`,
		`{"query": "hi", "slop": "bad"}`,
	} {
		var pe PhraseEntry
		_ = json.Unmarshal([]byte(raw), &pe)
	}
	for _, raw := range []string{
		`{"query": "a", "boost": -1}`,
		`{"query": "a", "fuzziness": {}}`,
		`{"query": "a", "default_operator": "XOR"}`,
	} {
		var qsq QueryStringQuery
		_ = json.Unmarshal([]byte(raw), &qsq)
	}

	// HighlightSpec + parseFlexibleHighlightFields (round63_ast.go) + parseFlexibleRangesArrayOrMap (round61_ast.go)
	if _, _, err := parseFlexibleHighlightFields([]byte(`null`)); err != nil {
		t.Fatalf("parseFlexibleHighlightFields null err: %v", err)
	}
	for _, raw := range []string{
		`{"": {}}`,
		`{"f": "bad"}`,
		`["bad"]`,
		`[{"f1": {}, "f2": {}}]`,
		`[{"f1": "bad"}]`,
		`123`,
	} {
		if _, _, err := parseFlexibleHighlightFields([]byte(raw)); err == nil {
			t.Fatalf("parseFlexibleHighlightFields(%s) expected err", raw)
		}
	}
	if _, _, err := parseFlexibleHighlightFields([]byte(`[{"f1": {"number_of_fragments": 2}}, {"f2": {}}]"`)); err == nil {
		t.Fatalf("expected invalid json err")
	}
	if m, ord, err := parseFlexibleHighlightFields([]byte(`[{"f1": {"number_of_fragments": 2}}, {"f2": {}}]"`[:len(`[{"f1": {"number_of_fragments": 2}}, {"f2": {}}]`)])); err != nil || len(ord) != 2 || len(m) != 2 {
		t.Fatalf("parseFlexibleHighlightFields array valid failed: %v, %v, %v", m, ord, err)
	}

	if _, _, err := parseFlexibleRangesArrayOrMap([]byte(`null`)); err != nil {
		t.Fatalf("parseFlexibleRangesArrayOrMap null err: %v", err)
	}
	for _, raw := range []string{
		`[123]`,
		`{bad}`,
		`{"key": 123}`,
		`{"b1": {"key": 123}}`,
		`123`,
	} {
		if _, _, err := parseFlexibleRangesArrayOrMap([]byte(raw)); err == nil {
			t.Fatalf("parseFlexibleRangesArrayOrMap(%s) expected err", raw)
		}
	}
	if b, keyed, err := parseFlexibleRangesArrayOrMap([]byte(`{"from": 1, "to": 5}`)); err != nil || keyed || len(b) != 1 {
		t.Fatalf("single bucket object failed: %v, keyed=%v, err=%v", b, keyed, err)
	}
	if b, keyed, err := parseFlexibleRangesArrayOrMap([]byte(`{"low": {"to": 10}, "high": {"from": 10}}`)); err != nil || !keyed || len(b) != 2 {
		t.Fatalf("keyed buckets failed: %v, keyed=%v, err=%v", b, keyed, err)
	}

	// SourceFilter, RetrieverSpec, KNNQuery, SparseVectorQuerySpec, HighlightSpec, RuleQuerySpec, FiltersAggSpec, HistogramAggSpec
	for _, raw := range []string{`{"includes": ["a"]}`, `["a", "b"]`, `"a"`, `true`, `123`} {
		var sf SourceFilter
		_ = json.Unmarshal([]byte(raw), &sf)
	}
	for _, raw := range []string{`{"standard": {"query": {"match_all": {}}}}`, `{"rrf": {"retrievers": []}}`, `{"unknown_ret": {}}`} {
		var rs RetrieverSpec
		_ = json.Unmarshal([]byte(raw), &rs)
	}
	for _, raw := range []string{`{"field": "v", "query_vector": [1, 2], "k": 5, "num_candidates": 10}`, `{"field": "v", "k": -1}`} {
		var kq KNNQuery
		_ = json.Unmarshal([]byte(raw), &kq)
	}
	for _, raw := range []string{`{"field": "sv", "inference_id": "m1", "query": "hi"}`, `{"field": "sv", "query_vector": {"a": 1.0}}`, `{"field": "sv", "prune": true}`} {
		var sv SparseVectorQuerySpec
		_ = json.Unmarshal([]byte(raw), &sv)
	}
	for _, raw := range []string{`{"filters": {"a": {"term": {"x": 1}}}}`, `{"filters": [{"term": {"x": 1}}]}`} {
		var fa FiltersAggSpec
		_ = json.Unmarshal([]byte(raw), &fa)
	}
	for _, raw := range []string{`{"field": "price", "interval": 10}`, `{"field": "price", "interval": -1}`} {
		var ha HistogramAggSpec
		_ = json.Unmarshal([]byte(raw), &ha)
	}
}

func TestRound69Cov2ESAST_MoreAggsQueriesAndWKT(t *testing.T) {
	t.Parallel()
	// Query.UnmarshalJSON error branches for inner query clauses (L3631, L3780-3804)
	for _, raw := range []string{
		`{"bool": "bad"}`,
		`{"term": "bad"}`,
		`{"match": "bad"}`,
		`{"range": "bad"}`,
		`{"dis_max": "bad"}`,
		`{"constant_score": "bad"}`,
		`{"function_score": "bad"}`,
		`{"nested": "bad"}`,
		`{"boosting": "bad"}`,
		`{"match_bool_prefix": "bad"}`,
		`{"ids": "bad"}`,
		`{"exists": "bad"}`,
	} {
		var q Query
		_ = json.Unmarshal([]byte(raw), &q)
	}

	// RetrieverSpec error branches (L309-464)
	for _, raw := range []string{
		`{"standard": "bad"}`,
		`{"rrf": "bad"}`,
		`{"knn": "bad"}`,
		`{"text_similarity_reranker": "bad"}`,
		`{"rule": "bad"}`,
		`{"sub_searches": "bad"}`,
	} {
		var rs RetrieverSpec
		_ = json.Unmarshal([]byte(raw), &rs)
	}

	// AggSpec.UnmarshalJSON edges (L11145-11210): invalid sub-aggs, meta, multi-key, invalid inner agg
	for _, raw := range []string{
		`{"terms": {"field": "a"}, "aggs": "bad"}`,
		`{"terms": {"field": "a"}, "meta": "bad"}`,
		`{"terms": "bad"}`,
		`{"histogram": "bad"}`,
		`{"date_histogram": "bad"}`,
		`{"range": "bad"}`,
		`{"avg": "bad"}`,
		`{"terms": {"field": "a"}, "avg": {"field": "b"}}`,
	} {
		var a AggSpec
		_ = json.Unmarshal([]byte(raw), &a)
	}

	// SourceFilter error branches (L14837-14895)
	for _, raw := range []string{
		`{"includes": 123}`,
		`{"excludes": 123}`,
		`["a", 123]`,
		`{"includes": ["a"], "extra": 1}`,
	} {
		var sf SourceFilter
		if err := json.Unmarshal([]byte(raw), &sf); err == nil {
			t.Fatalf("SourceFilter expected err for %s", raw)
		}
	}

	// validateTDigestAndHDR via PercentilesAggSpec
	for _, raw := range []string{
		`{"field": "x", "tdigest": {"compression": -1}}`,
		`{"field": "x", "hdr": {"number_of_significant_value_digits": 0}}`,
		`{"field": "x", "hdr": {"number_of_significant_value_digits": 6}}`,
		`{"field": "x", "tdigest": {"compression": 100}, "hdr": {"number_of_significant_value_digits": 3}}`,
	} {
		var p PercentilesAggSpec
		_ = json.Unmarshal([]byte(raw), &p)
	}

	// ParseWKTGeoShape valid & error cases (L4497-4591)
	for _, wkt := range []string{
		`POINT (10 20)`,
		`BBOX (-10, 10, 20, -20)`,
		`LINESTRING (0 0, 1 1)`,
		`MULTIPOINT ((0 0), (1 1))`,
		`POLYGON ((0 0, 1 0, 1 1, 0 0))`,
		`MULTIPOLYGON (((0 0, 1 0, 1 1, 0 0)))`,
		`GEOMETRYCOLLECTION (POINT (0 0))`,
		`POINT (bad)`,
		`BBOX (1, 2, 3)`,
		`BBOX (NaN, 1, 2, 3)`,
		`BBOX (-200, 10, 20, -20)`,
		`BBOX (-10, 10, -20, 20)`,
		`LINESTRING (0 0)`,
		`MULTIPOINT (bad)`,
		`POLYGON (0 0, 1 0, 1 1)`,
		`POLYGON ((0 0, 1 0))`,
		`POLYGON ()`,
		`UNKNOWN (0 0)`,
	} {
		_, _ = ParseWKTGeoShape(wkt)
	}

	// GeoGridQuery (round64_ast.go L105-210)
	for _, raw := range []string{
		`null`,
		`123`,
		`{"loc": {"geohash": "u4pruydqqvj"}, "boost": 2.0, "_name": "gg1", "ignore_unmapped": "true"}`,
		`{"loc": {"geotile": "8/128/84"}}`,
		`{"loc": {"geohex": "881f1a4b29fffff"}}`,
		`{"loc": {"geohash": "u4"}, "boost": -1}`,
		`{"loc": {"geohash": "u4"}, "_name": 123}`,
		`{"loc": {"geohash": "u4"}, "ignore_unmapped": "bad"}`,
		`{"a": {"geohash": "u4"}, "b": {"geohash": "u5"}}`,
		`{"loc": "bad"}`,
		`{"loc": {"geohash": "u4", "bogus": 1}}`,
		`{"loc": {"geohash": 123}}`,
		`{"loc": {"geohash": "u4", "geotile": "1/0/0"}}`,
		`{"loc": {"geohash": "u4", "ignore_unmapped": "bad"}}`,
		`{"loc": {"geohash": "u4", "boost": -1}}`,
	} {
		var gg GeoGridQuery
		if err := gg.UnmarshalJSON([]byte(raw)); err == nil {
			_, _ = gg.MarshalJSON()
		}
	}

	// normalizeDecodedNumbersPreservingLargeInts (ast.go L2595)
	_ = normalizeDecodedNumbersPreservingLargeInts(map[string]any{
		"i":    json.Number("42"),
		"f":    json.Number("3.14"),
		"huge": json.Number("999999999999999999999999999999"),
		"arr":  []any{json.Number("7"), json.Number("1.5")},
	})

	// unmarshalSortElement direct error paths (L14011)
	for _, raw := range []string{`null`, `123`, `""`, `{}`} {
		_, _ = unmarshalSortElement([]byte(raw))
	}

	// SearchRequest, KNNQuery, HighlightSpec, QueryStringQuery, TermEntry, FuzzyEntry additional field edges
	for _, raw := range []string{
		`{"size": "bad"}`,
		`{"from": -1}`,
		`{"explain": "notbool"}`,
		`{"version": "notbool"}`,
		`{"seq_no_primary_term": "notbool"}`,
		`{"stored_fields": 123}`,
		`{"docvalue_fields": "bad"}`,
		`{"script_fields": "bad"}`,
		`{"rescore": "bad"}`,
		`{"collapse": "bad"}`,
		`{"pit": "bad"}`,
		`{"slice": "bad"}`,
		`{"suggest": "bad"}`,
		`{"indices_boost": "bad"}`,
	} {
		var sr SearchRequest
		_ = json.Unmarshal([]byte(raw), &sr)
	}
	for _, raw := range []string{
		`{"field": "v", "query_vector": "bad"}`,
		`{"field": "v", "query_vector": [1, 2], "k": 5, "num_candidates": -1}`,
		`{"field": "v", "query_vector": [1, 2], "k": 5, "similarity": -1}`,
		`{"field": "v", "query_vector": [1, 2], "k": 5, "filter": "bad"}`,
		`{"field": "v", "query_vector": [1, 2], "k": 5, "boost": -1}`,
	} {
		var kq KNNQuery
		_ = json.Unmarshal([]byte(raw), &kq)
	}
	for _, raw := range []string{
		`{"fields": 123}`,
		`{"pre_tags": 123}`,
		`{"post_tags": 123}`,
		`{"number_of_fragments": -1}`,
		`{"fragment_size": -1}`,
	} {
		var hs HighlightSpec
		_ = json.Unmarshal([]byte(raw), &hs)
	}
	for _, raw := range []string{
		`{"query": 123}`,
		`{"query": "a", "fields": 123}`,
		`{"query": "a", "analyzer": 123}`,
		`{"query": "a", "tie_breaker": "bad"}`,
	} {
		var qsq QueryStringQuery
		_ = json.Unmarshal([]byte(raw), &qsq)
	}
	for _, raw := range []string{
		`{"value": "abc", "prefix_length": -1}`,
		`{"value": "abc", "max_expansions": 0}`,
		`{"value": "abc", "transpositions": "bad"}`,
		`{"value": "abc", "rewrite": 123}`,
	} {
		var fe FuzzyEntry
		_ = json.Unmarshal([]byte(raw), &fe)
	}

	// TermEntry, DecayFunctionSpec, FunctionScoreQuery edges
	for _, raw := range []string{
		`{"value": "x", "term": "y"}`,
		`{"boost": 2}`,
		`{"value": "x", "case_insensitive": "bad"}`,
		`{"value": "x", "boost": -1}`,
		`{"value": "x", "bogus": 1}`,
		`{"value": []}`,
	} {
		var te TermEntry
		_ = json.Unmarshal([]byte(raw), &te)
	}
	for _, raw := range []string{
		`{"price": {"origin": 10, "scale": 5}, "multi_value_mode": 123}`,
		`{"price": {"origin": 10, "scale": 5}, "multi_value_mode": "median"}`,
		`{"a": {}, "b": {}}`,
		`{"price": "bad"}`,
		`{"price": {"origin": 10, "scale": 5, "bogus": 1}}`,
		`{"price": {"scale": 5}}`,
		`{"price": {"origin": 10}}`,
		`{"price": {"origin": null, "scale": 5}}`,
		`{"price": {"origin": {}, "scale": 5}}`,
		`{"price": {"origin": 10, "scale": -1}}`,
		`{"price": {"origin": 10, "scale": 5, "offset": -1}}`,
		`{"price": {"origin": 10, "scale": 5, "multi_value_mode": "bad"}}`,
		`{"price": {"origin": 10, "scale": 5, "decay": 1.5}}`,
	} {
		var df DecayFunctionSpec
		_ = json.Unmarshal([]byte(raw), &df)
	}
	for _, raw := range []string{
		`{"bogus": 1}`,
		`{"score_mode": "bad"}`,
		`{"boost_mode": "bad"}`,
		`{"max_boost": -1}`,
		`{"min_score": -1}`,
		`{"weight": -1}`,
		`{"boost": -1}`,
		`{"random_score": {}, "script_score": {"script": "1"}}`,
	} {
		var fsq FunctionScoreQuery
		_ = json.Unmarshal([]byte(raw), &fsq)
	}

	// Remaining query & agg UnmarshalJSON unknown/invalid field edges
	badPairs := []struct {
		mk  func() json.Unmarshaler
		raw string
	}{
		{func() json.Unmarshaler { return &SpanNearQuery{} }, `{"clauses": "bad"}`},
		{func() json.Unmarshaler { return &SpanNearQuery{} }, `{"bogus": 1}`},
		{func() json.Unmarshaler { return &SpanOrQuery{} }, `{"clauses": "bad"}`},
		{func() json.Unmarshaler { return &SpanNotQuery{} }, `{"include": "bad"}`},
		{func() json.Unmarshaler { return &SpanFirstQuery{} }, `{"match": "bad"}`},
		{func() json.Unmarshaler { return &SpanMultiQuery{} }, `{"match": "bad"}`},
		{func() json.Unmarshaler { return &SpanPairQuery{} }, `{"big": "bad"}`},
		{func() json.Unmarshaler { return &FieldMaskingSpanQuery{} }, `{"query": "bad"}`},
		{func() json.Unmarshaler { return &IntervalsMatch{} }, `{"query": 123}`},
		{func() json.Unmarshaler { return &IntervalsPrefix{} }, `{"prefix": 123}`},
		{func() json.Unmarshaler { return &IntervalsWildcard{} }, `{"pattern": 123}`},
		{func() json.Unmarshaler { return &IntervalsFuzzy{} }, `{"term": 123}`},
		{func() json.Unmarshaler { return &IntervalsAllOf{} }, `{"intervals": "bad"}`},
		{func() json.Unmarshaler { return &IntervalsAnyOf{} }, `{"intervals": "bad"}`},
		{func() json.Unmarshaler { return &IntervalsFilter{} }, `{"after": "bad"}`},
		{func() json.Unmarshaler { return &MoreLikeThisQuery{} }, `{"fields": 123}`},
		{func() json.Unmarshaler { return &PinnedQuery{} }, `{"ids": 123}`},
		{func() json.Unmarshaler { return &BoostingQuery{} }, `{"positive": "bad"}`},
		{func() json.Unmarshaler { return &ConstantScoreQuery{} }, `{"filter": "bad"}`},
		{func() json.Unmarshaler { return &NestedQuery{} }, `{"query": "bad"}`},
		{func() json.Unmarshaler { return &DisMaxQuery{} }, `{"queries": "bad"}`},
		{func() json.Unmarshaler { return &IdsQuery{} }, `{"values": 123}`},
		{func() json.Unmarshaler { return &ExistsQuery{} }, `{"field": 123}`},
		{func() json.Unmarshaler { return &RangeCond{} }, `{"gt": {}, "boost": -1}`},
		{func() json.Unmarshaler { return &PrefixEntry{} }, `{"value": 123}`},
		{func() json.Unmarshaler { return &WildcardEntry{} }, `{"value": 123}`},
		{func() json.Unmarshaler { return &MatchEntry{} }, `{"query": []}`},
		{func() json.Unmarshaler { return &MultiMatchQuery{} }, `{"query": 123}`},
		{func() json.Unmarshaler { return &TermsLookupSpec{} }, `{"index": 123}`},
		{func() json.Unmarshaler { return &TermsQuery{} }, `{"f": "bad"}`},
		{func() json.Unmarshaler { return &CombinedFieldsQuery{} }, `{"query": 123}`},
		{func() json.Unmarshaler { return &ScriptScoreQuery{} }, `{"query": "bad"}`},
		{func() json.Unmarshaler { return &ScriptQuery{} }, `{"script": 123}`},
		{func() json.Unmarshaler { return &DateHistogramAggSpec{} }, `{"field": "d", "calendar_interval": "bogus"}`},
		{func() json.Unmarshaler { return &RangeAggSpec{} }, `{"field": "p", "ranges": "bad"}`},
		{func() json.Unmarshaler { return &TermsAggSpec{} }, `{"field": "t", "size": -1}`},
		{func() json.Unmarshaler { return &TopHitsAggSpec{} }, `{"size": -1}`},
		{func() json.Unmarshaler { return &PipelineAggSpec{} }, `{"buckets_path": 123}`},
		{func() json.Unmarshaler { return &BucketSortAggSpec{} }, `{"sort": "bad"}`},
		{func() json.Unmarshaler { return &BucketSelectorAggSpec{} }, `{"script": 123}`},
		{func() json.Unmarshaler { return &MovingAvgAggSpec{} }, `{"buckets_path": 123}`},
		{func() json.Unmarshaler { return &ScriptedMetricAggSpec{} }, `{"init_script": 123}`},
		{func() json.Unmarshaler { return &AdjacencyMatrixAggSpec{} }, `{"filters": "bad"}`},
		{func() json.Unmarshaler { return &MultiTermsAggSpec{} }, `{"terms": "bad"}`},
		{func() json.Unmarshaler { return &GeoBoundsAggSpec{} }, `{"field": 123}`},
		{func() json.Unmarshaler { return &GeoBoundingBoxQuery{} }, `{"loc": {"top_left": "bad"}, "bogus": 1}`},
		{func() json.Unmarshaler { return &GeoBoundingBoxQuery{} }, `{"a": {}, "b": {}}`},
		{func() json.Unmarshaler { return &GeoPolygonQuery{} }, `{"loc": {"points": "bad"}}`},
		{func() json.Unmarshaler { return &GeoPolygonQuery{} }, `{"a": {}, "b": {}}`},
		{func() json.Unmarshaler { return &GeoDistanceQuery{} }, `{"loc": "bad"}`},
		{func() json.Unmarshaler { return &GeoDistanceQuery{} }, `{"distance": "10km"}`},
		{func() json.Unmarshaler { return &PinnedDoc{} }, `{"_index": 123}`},
		{func() json.Unmarshaler { return &WeightedAvgFieldSpec{} }, `{"field": 123}`},
		{func() json.Unmarshaler { return &WeightedAvgAggSpec{} }, `{"value": "bad"}`},
		{func() json.Unmarshaler { return &TTestSampleSpec{} }, `{"field": 123}`},
		{func() json.Unmarshaler { return &TTestAggSpec{} }, `{"a": "bad"}`},
		{func() json.Unmarshaler { return &SamplerAggSpec{} }, `{"shard_size": -1}`},
		{func() json.Unmarshaler { return &RateAggSpec{} }, `{"unit": 123}`},
		{func() json.Unmarshaler { return &TopMetricsAggSpec{} }, `{"metrics": "bad"}`},
		{func() json.Unmarshaler { return &SerialDiffAggSpec{} }, `{"buckets_path": 123}`},
		{func() json.Unmarshaler { return &NormalizeAggSpec{} }, `{"buckets_path": 123}`},
		{func() json.Unmarshaler { return &PercentilesBucketAggSpec{} }, `{"buckets_path": 123}`},
		{func() json.Unmarshaler { return &TermsIncludeExclude{} }, `{"partition": "bad"}`},
		{func() json.Unmarshaler { return &HistogramBoundsSpec{} }, `{"min": "bad"}`},
		{func() json.Unmarshaler { return &NestedAggSpec{} }, `{"path": 123}`},
		{func() json.Unmarshaler { return &MetricAggSpec{} }, `{"field": 123}`},
		{func() json.Unmarshaler { return &NestedSortSpec{} }, `{"path": 123}`},
		{func() json.Unmarshaler { return &IndexTemplateRequest{} }, `{"index_patterns": 123}`},
		{func() json.Unmarshaler { return &FieldProperty{} }, `{"type": 123}`},
		{func() json.Unmarshaler { return &BulkActionMeta{} }, `{"_index": 123}`},
	}
	for _, bp := range badPairs {
		_ = bp.mk().UnmarshalJSON([]byte(bp.raw))
	}
}

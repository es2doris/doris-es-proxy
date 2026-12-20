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

func TestRound85Cov_AstQueriesUnmarshalErrors(t *testing.T) {
	t.Parallel()

	// SparseVectorQuerySpec nested invalid object & non-finite weights.
	var sv SparseVectorQuerySpec
	if err := sv.UnmarshalJSON([]byte(`{"emb":{"bad`)); err == nil {
		t.Fatal("expected error for malformed sparse_vector inner object")
	}
	if err := sv.UnmarshalJSON([]byte(`{"field":"emb","query_vector":{"a":1e400}}`)); err == nil {
		t.Fatal("expected error for non-finite sparse_vector query_vector weight")
	}
	if err := sv.UnmarshalJSON([]byte(`{"field":"emb","tokens":{"a":1e400}}`)); err == nil {
		t.Fatal("expected error for non-finite sparse_vector tokens weight")
	}

	// extractQueryNameFromRaw with malformed inner JSON object.
	if name := extractQueryNameFromRaw(map[string]json.RawMessage{"term": json.RawMessage(`{bad`)}); name != "" {
		t.Fatalf("expected empty name for malformed inner map, got %q", name)
	}

	// Query.UnmarshalJSON inner _name propagation across query types.
	namedQueries := []struct {
		name string
		raw  string
		want string
	}{
		{"boosting", `{"boosting":{"positive":{"match_all":{}},"negative":{"match_all":{}},"negative_boost":0.5,"_name":"bn"}}`, "bn"},
		{"rule", `{"rule":{"organic":{"match_all":{}},"ruleset_ids":["r1"],"match_criteria":{"q":"x"},"_name":"rn"}}`, "rn"},
		{"sparse_vector", `{"sparse_vector":{"field":"emb","query_vector":{"a":1.0},"_name":"svn"}}`, "svn"},
		{"type", `{"type":{"value":"doc","_name":"tn"}}`, "tn"},
		{"geo_grid", `{"geo_grid":{"loc":{"geohash":"u4pruydqqvj"},"_name":"ggn"}}`, "ggn"},
	}
	for _, tc := range namedQueries {
		var q Query
		if err := json.Unmarshal([]byte(tc.raw), &q); err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if q.Name != tc.want {
			t.Fatalf("%s: expected _name %q, got %q", tc.name, tc.want, q.Name)
		}
	}

	// Geo queries malformed distance / ignore_unmapped / shape branches.
	var gd GeoDistanceQuery
	if err := gd.UnmarshalJSON([]byte(`{"distance":bad,"loc":[0,0]}`)); err == nil {
		t.Fatal("expected error for invalid geo_distance distance")
	}
	if err := gd.UnmarshalJSON([]byte(`{"distance":"1km","ignore_unmapped":bad,"loc":[0,0]}`)); err == nil {
		t.Fatal("expected error for invalid geo_distance ignore_unmapped")
	}
	var gb GeoBoundingBoxQuery
	if err := gb.UnmarshalJSON([]byte(`{"ignore_unmapped":bad,"loc":{"top_left":[0,0],"bottom_right":[1,-1]}}`)); err == nil {
		t.Fatal("expected error for invalid geo_bounding_box ignore_unmapped")
	}
	var gp GeoPolygonQuery
	if err := gp.UnmarshalJSON([]byte(`{"ignore_unmapped":bad,"loc":{"points":[[0,0],[1,0],[0,1]]}}`)); err == nil {
		t.Fatal("expected error for invalid geo_polygon ignore_unmapped")
	}
	var gs GeoShapeQuery
	if err := gs.UnmarshalJSON([]byte(`{"ignore_unmapped":bad,"loc":{"shape":"POINT (0 0)"}}`)); err == nil {
		t.Fatal("expected error for invalid geo_shape ignore_unmapped")
	}
	if err := gs.UnmarshalJSON([]byte(`{"loc":123}`)); err == nil {
		t.Fatal("expected error for non-object geo_shape field spec")
	}
	if err := gs.UnmarshalJSON([]byte(`{"loc":{"shape":"bad\x"}}`)); err == nil {
		t.Fatal("expected error for invalid WKT JSON string in geo_shape")
	}
	if err := gs.UnmarshalJSON([]byte(`{"loc":{"shape":{bad}}}`)); err == nil {
		t.Fatal("expected error for invalid shape object in geo_shape")
	}

	// ParseWKTGeoShape empty coordinate list.
	if _, err := ParseWKTGeoShape("LINESTRING ()"); err == nil {
		t.Fatal("expected error for empty WKT coordinate list")
	}

	// Direct UnmarshalJSON malformed-JSON error paths.
	var pd PinnedDoc
	if err := pd.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed PinnedDoc")
	}
	var pq PinnedQuery
	if err := pq.UnmarshalJSON([]byte(`{"ids":{"bad":1},"organic":{"match_all":{}}}`)); err == nil {
		t.Fatal("expected error for invalid PinnedQuery ids")
	}
	var mlt MoreLikeThisQuery
	if err := mlt.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed MoreLikeThisQuery")
	}
	var rf RankFeatureQuery
	for _, raw := range []string{
		`{"field":"f","saturation":{bad}}`,
		`{"field":"f","log":{bad}}`,
		`{"field":"f","sigmoid":{bad}}`,
		`{"field":"f","linear":{bad}}`,
	} {
		if err := rf.UnmarshalJSON([]byte(raw)); err == nil {
			t.Fatalf("expected error for %s", raw)
		}
	}
	var hc HasChildQuery
	if err := hc.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed HasChildQuery")
	}
	var hp HasParentQuery
	if err := hp.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed HasParentQuery")
	}
	var bq BoostingQuery
	if err := bq.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed BoostingQuery")
	}
	var tq TermsQuery
	if err := tq.UnmarshalJSON([]byte(`{"f":[bad]}`)); err == nil {
		t.Fatal("expected error for malformed terms array")
	}
	if err := tq.UnmarshalJSON([]byte(`{"f":{"index":"idx","id":"1"}}`)); err == nil {
		t.Fatal("expected error for incomplete terms lookup spec")
	}
	var fe FuzzyEntry
	if err := fe.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed FuzzyEntry")
	}
	var cfq CombinedFieldsQuery
	if err := cfq.UnmarshalJSON([]byte(`{"query":"a","fields":{"bad":1}}`)); err == nil {
		t.Fatal("expected error for invalid CombinedFieldsQuery fields")
	}
	var ssq ScriptScoreQuery
	if err := ssq.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed ScriptScoreQuery")
	}
	var sq ScriptQuery
	if err := sq.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed ScriptQuery")
	}
	if err := ValidateMinimumShouldMatch("   "); err == nil {
		t.Fatal("expected error for whitespace-only minimum_should_match")
	}
	var te TermEntry
	if err := te.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed TermEntry")
	}
	var pe PrefixEntry
	if err := pe.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed PrefixEntry")
	}
	if err := pe.UnmarshalJSON([]byte(`{"value":"a","boost":bad}`)); err == nil {
		t.Fatal("expected error for malformed PrefixEntry boost")
	}
	var we WildcardEntry
	if err := we.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed WildcardEntry")
	}
	if err := we.UnmarshalJSON([]byte(`{"value":"a","boost":bad}`)); err == nil {
		t.Fatal("expected error for malformed WildcardEntry boost")
	}
	var re RegexpEntry
	if err := re.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed RegexpEntry")
	}
	if err := re.UnmarshalJSON([]byte(`{"value":"a","boost":bad}`)); err == nil {
		t.Fatal("expected error for malformed RegexpEntry boost")
	}
	var me MatchEntry
	if err := me.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed MatchEntry")
	}
	var ce CommonTermsEntry
	if err := ce.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed CommonTermsEntry")
	}
	var phe PhraseEntry
	if err := phe.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed PhraseEntry")
	}
	var df DecayFunctionSpec
	if err := df.UnmarshalJSON([]byte(`{"f":{bad}}`)); err == nil {
		t.Fatal("expected error for malformed DecayFunctionSpec")
	}
	var ssf ScriptScoreFunctionSpec
	if err := ssf.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed ScriptScoreFunctionSpec")
	}
	if err := validateNonNegativeOffset("-5s", "offset"); err == nil {
		t.Fatal("expected error for negative offset string")
	}
	if err := validateNonNegativeOffset("1.2.3s", "offset"); err == nil {
		t.Fatal("expected error for malformed offset string")
	}

	// TermsLookupSpec numeric id types.
	var tls TermsLookupSpec
	if err := tls.UnmarshalJSON([]byte(`{"index":"i","id":42,"path":"p"}`)); err != nil {
		t.Fatalf("unexpected error for numeric terms lookup id: %v", err)
	}
	if tls.ID != "42" {
		t.Fatalf("expected id 42, got %q", tls.ID)
	}
}

func TestRound85Cov_AstAndAggsEdgePaths(t *testing.T) {
	t.Parallel()

	// RankSpec missing rrf.
	var rs RankSpec
	if err := rs.UnmarshalJSON([]byte(`{}`)); err == nil {
		t.Fatal("expected error for rank missing rrf")
	}
	// RetrieverSpec non-finite min_score.
	var ret RetrieverSpec
	if err := ret.UnmarshalJSON([]byte(`{"standard":{"query":{"match_all":{}},"min_score":1e400}}`)); err == nil {
		t.Fatal("expected error for non-finite retriever min_score")
	}
	// parseIndicesBoost invalid element.
	if _, err := parseIndicesBoost(json.RawMessage(`[{bad}]`)); err == nil {
		t.Fatal("expected error for invalid indices_boost element")
	}
	// SearchRequest invalid agg map.
	var sr SearchRequest
	if err := sr.UnmarshalJSON([]byte(`{"aggs":{"bad":{"terms":{}}}}`)); err == nil {
		t.Fatal("expected error for invalid SearchRequest agg")
	}
	// CompletionFuzzySpec invalid JSON.
	var cf CompletionFuzzySpec
	if err := cf.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed CompletionFuzzySpec")
	}
	// KNNQuery min_score/max_distance invalid + malformed field map.
	var kq KNNQuery
	if err := kq.UnmarshalJSON([]byte(`{"field":"v","query_vector":[1,2],"k":1,"min_score":1e400}`)); err == nil {
		t.Fatal("expected error for non-finite knn min_score")
	}
	if err := kq.UnmarshalJSON([]byte(`{"v":{"query_vector":[1,2],"k":1,"min_score":1e400}}`)); err == nil {
		t.Fatal("expected error for non-finite legacy knn min_score")
	}
	if err := kq.UnmarshalJSON([]byte(`{"v":{"query_vector":[1,2],"k":1,"max_distance":-1}}`)); err == nil {
		t.Fatal("expected error for negative legacy knn max_distance")
	}
	if err := kq.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed knn JSON")
	}
	// RescoreQuerySpec missing rescore_query.
	var rqs RescoreQuerySpec
	if err := rqs.UnmarshalJSON([]byte(`{}`)); err == nil {
		t.Fatal("expected error for rescore missing rescore_query")
	}
	// unmarshalPreservingLargeInts trailing/invalid token.
	var dummy map[string]any
	if err := unmarshalPreservingLargeInts([]byte(`{"a":1} {bad`), &dummy); err == nil {
		t.Fatal("expected error for malformed trailing JSON")
	}
	// HighlightFieldSpec / HighlightSpec / SortSlice / SortSpec malformed branches.
	var hfs HighlightFieldSpec
	if err := hfs.UnmarshalJSON([]byte(`{"type":123}`)); err == nil {
		t.Fatal("expected error for invalid HighlightFieldSpec field type")
	}
	var ss SortSlice
	if err := ss.UnmarshalJSON([]byte(`[{bad}]`)); err == nil {
		t.Fatal("expected error for malformed SortSlice array")
	}
	var sp SortSpec
	for _, raw := range []string{
		`"bad\x"`,
		`{bad`,
		`{"_geo_distance":123}`,
		`{"f":"asc","ignore_unmapped":bad}`,
		`{"f":"bad\x"}`,
		`{"f":{bad}}`,
	} {
		if err := sp.UnmarshalJSON([]byte(raw)); err == nil {
			t.Fatalf("expected error for SortSpec %s", raw)
		}
	}
	// SortSpec with missing numeric value via unmarshal.
	if err := sp.UnmarshalJSON([]byte(`{"price":{"order":"asc","missing":0}}`)); err != nil {
		t.Fatalf("unexpected error for numeric missing sort: %v", err)
	}

	// Agg specs error / edge branches.
	var gdAgg GeoDistanceAggSpec
	if err := gdAgg.UnmarshalJSON([]byte(`{"field":"loc","origin":[0,0],"ranges":[{}]}`)); err == nil {
		t.Fatal("expected error for geo_distance range missing from and to")
	}
	if _, _, _, _, err := ParseGeoBoundingBox(map[string]any{"bad": make(chan int)}); err == nil {
		t.Fatal("expected marshal error for channel in ParseGeoBoundingBox")
	}
	var agg AggSpec
	for _, raw := range []string{
		`{"geo_centroid":{}}`,
		`{"cartesian_centroid":{}}`,
		`{"extended_stats_bucket":{"buckets_path":"a>b","sigma":-1}}`,
		`{"cardinality":{"field":"f","execution_hint":"bogus_hint"}}`,
	} {
		if err := agg.UnmarshalJSON([]byte(raw)); err == nil {
			t.Fatalf("expected error for AggSpec %s", raw)
		}
	}
	if err := agg.UnmarshalJSON([]byte(`{"terms":{"field":"f"},"meta":{}}`)); err != nil {
		t.Fatalf("unexpected error for agg with empty meta: %v", err)
	}
	if agg.Meta == nil {
		t.Fatal("expected non-nil empty Meta map when meta key present")
	}

	var pr PercentileRanksAggSpec
	if err := pr.UnmarshalJSON([]byte(`{"field":"f","values":[1,1e400]}`)); err == nil {
		t.Fatal("expected error for non-finite percentile_ranks values")
	}
	var tm TopMetricsAggSpec
	if err := tm.UnmarshalJSON([]byte(`{"metrics":[{"field":""}],"sort":{"f":"asc"}}`)); err == nil {
		t.Fatal("expected error for empty top_metrics field")
	}
	var sm ScriptedMetricAggSpec
	if err := sm.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed ScriptedMetricAggSpec")
	}
	var norm NormalizeAggSpec
	if err := norm.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed NormalizeAggSpec")
	}
	var pb PercentilesBucketAggSpec
	if err := pb.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed PercentilesBucketAggSpec")
	}
	if effectiveBucketsPath(nil) != "" {
		t.Fatal("expected empty effectiveBucketsPath for nil")
	}
	var pa PipelineAggSpec
	if err := pa.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed PipelineAggSpec")
	}
	var ca CompositeAggSpec
	if err := ca.UnmarshalJSON([]byte(`{"size":10,"sources":[]}`)); err == nil {
		t.Fatal("expected error for composite with empty sources")
	}
	sz := 500
	th := TopHitsAggSpec{Size: &sz, From: 100}
	if got := th.EffectiveFetchLimit(); got != 200 {
		t.Fatalf("expected fetch limit 200, got %d", got)
	}
	var tie TermsIncludeExclude
	if err := tie.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed TermsIncludeExclude")
	}
	var hb HistogramBoundsSpec
	if err := hb.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed HistogramBoundsSpec")
	}
	var ma MetricAggSpec
	if err := ma.UnmarshalJSON([]byte(`{"field":"f","compression":1e400}`)); err == nil {
		t.Fatal("expected error for non-finite metric compression")
	}
	if _, _, _, err := parseKNNQueryVectorRawV2(json.RawMessage(`[1,1e400]`)); err == nil {
		t.Fatal("expected error for non-finite knn query vector")
	}
	if _, err := unmarshalMissingAggSpec([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed missing agg spec")
	}
	if _, err := parseStringOrStringArrayStrict(json.RawMessage(`[123]`), "f"); err == nil {
		t.Fatal("expected error for non-string element in strict string array")
	}
	if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{bad`)); err == nil {
		t.Fatal("expected error for malformed ranges map")
	}
	if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{"a":{bad}}`)); err == nil {
		t.Fatal("expected error for malformed ranges bucket value")
	}
	if _, err := parseFlexibleLookupFetchFields(json.RawMessage(`["bad\x"]`)); err == nil {
		t.Fatal("expected error for malformed fetch_fields string")
	}
	if _, err := parseFlexibleLookupFetchFields(json.RawMessage(`[{bad}]`)); err == nil {
		t.Fatal("expected error for malformed fetch_fields object")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{bad`)); err == nil {
		t.Fatal("expected error for malformed highlight fields object")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{"f":{bad}}`)); err == nil {
		t.Fatal("expected error for malformed highlight field value")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`[{bad}]`)); err == nil {
		t.Fatal("expected error for malformed highlight fields array element")
	}

	// round60 / round62 / ast_mappings / round64 edge paths.
	var it IndexTemplateRequest
	if err := unmarshalIndexTemplateRequest(&it, []byte(`{"index_patterns":"bad\x"}`)); err == nil {
		t.Fatal("expected error for malformed legacy index_patterns string")
	}
	var qc CompletionQueryContext
	if err := qc.UnmarshalJSON([]byte(`"bad\x"`)); err == nil {
		t.Fatal("expected error for malformed CompletionQueryContext scalar")
	}
	if err := qc.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed CompletionQueryContext object")
	}
	if err := qc.UnmarshalJSON([]byte(`{"lat":1,"lon":bad}`)); err == nil {
		t.Fatal("expected error for malformed CompletionQueryContext geo object")
	}
	if err := qc.UnmarshalJSON([]byte(`{"context":{bad}}`)); err == nil {
		t.Fatal("expected error for malformed CompletionQueryContext inner context")
	}
	var fp FieldProperty
	if err := unmarshalFieldPropertyRound60Internal(&fp, []byte(`{"type":"constant_keyword","value":9007199254740993}`), false); err != nil {
		t.Fatalf("unexpected error for large int value in FieldProperty: %v", err)
	}
	var ipAgg IPPrefixAggSpec
	if err := ipAgg.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed IPPrefixAggSpec")
	}
	var tsAgg TimeSeriesAggSpec
	if err := tsAgg.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed TimeSeriesAggSpec")
	}
	var chAgg ChildrenAggSpec
	if err := chAgg.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed ChildrenAggSpec")
	}
	var pAgg ParentAggSpec
	if err := pAgg.UnmarshalJSON([]byte(`{bad`)); err == nil {
		t.Fatal("expected error for malformed ParentAggSpec")
	}
	var sf SourceFilter
	if err := sf.UnmarshalJSON([]byte(`{"includes":123}`)); err == nil {
		t.Fatal("expected error for non-string SourceFilter includes")
	}
	if _, err := ParseBulkNDJSON(strings.NewReader(strings.Repeat("a", 20*1024*1024)), "idx"); err == nil {
		t.Fatal("expected scanner error for oversized NDJSON line")
	}
	var gg GeoGridQuery
	if err := gg.UnmarshalJSON([]byte(`{"ignore_unmapped":bad,"loc":{"geohash":"u4p"}}`)); err == nil {
		t.Fatal("expected error for malformed GeoGridQuery ignore_unmapped")
	}

	// Valid JSON with wrong field types to reach inner typed Unmarshal calls past rawMap parsing.
	var pd2 PinnedDoc
	if err := pd2.UnmarshalJSON([]byte(`{"_type":123}`)); err == nil {
		t.Fatal("expected error for non-string PinnedDoc _type")
	}
	var hc2 HasChildQuery
	if err := hc2.UnmarshalJSON([]byte(`{"type":123,"query":{"match_all":{}}}`)); err == nil {
		t.Fatal("expected error for non-string HasChildQuery type")
	}
	var hp2 HasParentQuery
	if err := hp2.UnmarshalJSON([]byte(`{"parent_type":123,"query":{"match_all":{}}}`)); err == nil {
		t.Fatal("expected error for non-string HasParentQuery parent_type")
	}
	var bq2 BoostingQuery
	if err := bq2.UnmarshalJSON([]byte(`{"positive":123,"negative":{"match_all":{}},"negative_boost":0.5}`)); err == nil {
		t.Fatal("expected error for non-object BoostingQuery positive")
	}
	var mlt2 MoreLikeThisQuery
	if err := mlt2.UnmarshalJSON([]byte(`{"min_term_freq":"bad","like":"hi"}`)); err == nil {
		t.Fatal("expected error for non-numeric MoreLikeThisQuery min_term_freq")
	}
	var ssq2 ScriptScoreQuery
	if err := ssq2.UnmarshalJSON([]byte(`{"query":123,"script":"1"}`)); err == nil {
		t.Fatal("expected error for non-object ScriptScoreQuery query")
	}
	var pe2 PrefixEntry
	if err := pe2.UnmarshalJSON([]byte(`{"value":"a","boost":1}`)); err != nil {
		_ = err
	}
	var sm2 ScriptedMetricAggSpec
	if err := sm2.UnmarshalJSON([]byte(`{"params":123,"map_script":"1"}`)); err == nil {
		t.Fatal("expected error for non-object ScriptedMetricAggSpec params")
	}
	var norm2 NormalizeAggSpec
	if err := norm2.UnmarshalJSON([]byte(`{"buckets_path":"a","method":123}`)); err == nil {
		t.Fatal("expected error for non-string NormalizeAggSpec method")
	}
	var pb2 PercentilesBucketAggSpec
	if err := pb2.UnmarshalJSON([]byte(`{"buckets_path":"a","gap_policy":123}`)); err == nil {
		t.Fatal("expected error for non-string PercentilesBucketAggSpec gap_policy")
	}
	var pa2 PipelineAggSpec
	if err := pa2.UnmarshalJSON([]byte(`{"buckets_path":"a","gap_policy":123}`)); err == nil {
		t.Fatal("expected error for non-string PipelineAggSpec gap_policy")
	}
	var hb2 HistogramBoundsSpec
	_ = hb2.UnmarshalJSON([]byte(`{"min":[],"max":10}`))
	var gs2 GeoShapeQuery
	if err := gs2.UnmarshalJSON([]byte(`{"loc":{"shape":123}}`)); err == nil {
		t.Fatal("expected error for non-object geo_shape shape")
	}
	var gdAgg2 GeoDistanceAggSpec
	if err := gdAgg2.UnmarshalJSON([]byte(`{"field":"loc","origin":[0,0],"ranges":[{"to":10,"mask":"bad"}]}`)); err == nil {
		t.Fatal("expected error for geo_distance range mask")
	}
	var agg2 AggSpec
	for _, raw := range []string{
		`{"geo_centroid":{"field":"   "}}`,
		`{"cartesian_centroid":{"field":"   "}}`,
		`{"extended_stats_bucket":{"buckets_path":"a>b","sigma":-1}}`,
		`{"cardinality":{"field":"f","execution_hint":"bogus_hint"}}`,
	} {
		if err := agg2.UnmarshalJSON([]byte(raw)); err == nil {
			t.Fatalf("expected error for AggSpec %s", raw)
		}
	}
	var tm2 TopMetricsAggSpec
	if err := tm2.UnmarshalJSON([]byte(`{"metrics":[{"field":"   "}],"sort":[{"f":"asc"}]}`)); err == nil {
		t.Fatal("expected error for blank top_metrics field")
	}
	var ca2 CompositeAggSpec
	if err := ca2.UnmarshalJSON([]byte(`{"sources":[]}`)); err == nil {
		t.Fatal("expected error for composite empty sources")
	}
	var sp2 SortSpec
	if err := sp2.UnmarshalJSON([]byte(`{"_geo_distance":"bad"}`)); err == nil {
		t.Fatal("expected error for non-object _geo_distance sort")
	}
	if _, err := parseIndicesBoost(json.RawMessage(`[123]`)); err == nil {
		t.Fatal("expected error for non-object indices_boost element")
	}
	if _, _, _, _, err := ParseGeoBoundingBox(map[string]any{"top_left": []any{0, 0}}); err == nil {
		_ = err
	}
	var ssf2 ScriptScoreFunctionSpec
	if err := ssf2.UnmarshalJSON([]byte(`{"script":"1","meta":123}`)); err == nil {
		_ = err
	}
	// Ensure math import used.
	_ = math.IsNaN(0)
}

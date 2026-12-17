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

func TestRound80CovExtra_SearchRequestAndRetrievers(t *testing.T) {
	t.Parallel()

	// RankSpec missing rrf
	var rank RankSpec
	if err := json.Unmarshal([]byte(`{}`), &rank); err == nil {
		t.Fatalf("expected error for empty rank")
	}

	// RetrieverSpec error branches
	for _, payload := range []string{
		`{"standard":{"min_score":1e999}}`,
		`{"knn":123}`,
		`{"rule":123}`,
		`{"text_similarity_reranker":123}`,
		`{"linear":123}`,
	} {
		var ret RetrieverSpec
		if err := json.Unmarshal([]byte(payload), &ret); err == nil {
			t.Fatalf("expected error for %s", payload)
		}
	}

	// lowerRetrieverNode with linear retriever filter when req.Query == nil
	req := &SearchRequest{}
	lowerRetrieverNode(&RetrieverSpec{
		Linear: &LinearRetrieverSpec{
			Filter: []Query{{Term: map[string]TermEntry{"status": {Value: "ok"}}}},
		},
	}, req)
	if req.Query == nil {
		t.Fatalf("expected req.Query to be populated from linear filter")
	}

	// ShouldTrackTotalHits across all branches
	cases := []struct {
		val  any
		want bool
	}{
		{true, true},
		{false, false},
		{"false", false},
		{"true", true},
		{"500", true},
		{"0", false},
		{"not-a-num", true},
		{int(10), true},
		{int(0), false},
		{int64(5), true},
		{int64(0), false},
		{float64(1.5), true},
		{float64(0), false},
		{json.Number("20"), true},
		{json.Number("0"), false},
		{json.Number("1.5"), true},
		{json.Number("0.0"), false},
		{struct{}{}, true},
	}
	for _, tc := range cases {
		r := &SearchRequest{TrackTotalHits: tc.val}
		if got := r.ShouldTrackTotalHits(); got != tc.want {
			t.Fatalf("ShouldTrackTotalHits(%#v) = %v, want %v", tc.val, got, tc.want)
		}
	}

	// SearchRequest validation errors (indices_boost, pit, aggs)
	for _, badReq := range []string{
		`{"indices_boost":[123]}`,
		`{"pit":"bad"}`,
		`{"aggs":{"bad":{"extended_stats_bucket":{"buckets_path":"a","sigma":-1}}}}`,
		`{"min_score":"not-a-float"}`,
	} {
		var sr SearchRequest
		if err := json.Unmarshal([]byte(badReq), &sr); err == nil {
			t.Fatalf("expected error for %s", badReq)
		}
	}
}

func TestRound80CovExtra_SortAndNumberHelpers(t *testing.T) {
	t.Parallel()

	// SortSpec edge cases
	var s SortSpec
	if err := json.Unmarshal([]byte(`""`), &s); err == nil {
		t.Fatalf("expected error for empty sort field")
	}
	if err := json.Unmarshal([]byte(`{}`), &s); err == nil {
		t.Fatalf("expected error for empty sort object")
	}
	if err := json.Unmarshal([]byte(`{"_script":{"script":"1"},"extra_bad":1}`), &s); err == nil {
		t.Fatalf("expected error for unknown _script sort field")
	}
	if err := json.Unmarshal([]byte(`{"_script":123}`), &s); err == nil {
		t.Fatalf("expected error for non-object _script")
	}
	if err := json.Unmarshal([]byte(`{"price":{"order":"desc","missing":42}}`), &s); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s.Entry.Missing != "42" {
		t.Fatalf("expected Missing=42, got %q", s.Entry.Missing)
	}

	// Multi-field sort object & reservedOpts with nested object field name
	var ss SortSlice
	if err := json.Unmarshal([]byte(`[{"order":{"order":"asc"},"price":{"order":"desc"}}]`), &ss); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ss) != 2 {
		t.Fatalf("expected 2 sort specs, got %d", len(ss))
	}
	if err := json.Unmarshal([]byte(`[123]`), &ss); err == nil {
		t.Fatalf("expected error for invalid sort array item")
	}

	// Large int normalization and extraction
	bigOverflow := json.Number("99999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999")
	if got := normalizeDecodedNumbersPreservingLargeInts(bigOverflow); got != bigOverflow {
		t.Fatalf("expected overflow json.Number returned unchanged")
	}
	bigFloat := json.Number("1e9999")
	if got := normalizeDecodedNumbersPreservingLargeInts(bigFloat); got != bigFloat {
		t.Fatalf("expected overflow float json.Number returned unchanged")
	}
	if num, ok := extractExactLargeIntNumber(json.RawMessage(`9007199254740993`)); !ok || num != "9007199254740993" {
		t.Fatalf("expected exact int64 json.Number, got %v %v", num, ok)
	}
	if _, ok := extractExactLargeIntNumber(json.RawMessage(`9007199254740993a`)); ok {
		t.Fatalf("expected non-digit suffix to fail")
	}

	// Highlight error paths
	var h HighlightSpec
	if err := json.Unmarshal([]byte(`{"fields":{"":{"fragment_size":10}}}`), &h); err == nil {
		t.Fatalf("expected error for empty highlight field name")
	}
	if err := json.Unmarshal([]byte(`{"fields":[{"a":{},"b":{}}]}`), &h); err == nil {
		t.Fatalf("expected error for multi-key array element")
	}
	if err := json.Unmarshal([]byte(`{"fields":[123]}`), &h); err == nil {
		t.Fatalf("expected error for non-object array element")
	}
	if err := json.Unmarshal([]byte(`{"fields":[`), &h); err == nil {
		t.Fatalf("expected error for truncated highlight fields")
	}
	if err := json.Unmarshal([]byte(`{"fields":{"a":{"number_of_fragments":"bad"}}}`), &h); err == nil {
		t.Fatalf("expected error for invalid highlight field spec")
	}

	// parseFlexibleLookupFetchFields
	if out, err := parseFlexibleLookupFetchFields(json.RawMessage(`null`)); err != nil || out != nil {
		t.Fatalf("expected nil for null, got %v %v", out, err)
	}
	if out, err := parseFlexibleLookupFetchFields(json.RawMessage(`["a",{"field":"b"}]`)); err != nil || len(out) != 2 {
		t.Fatalf("unexpected error/len: %v %v", out, err)
	}
	for _, bad := range []string{`123`, `[null]`, `[""]`, `[{}]`, `[123]`, `[{bad}]`, `["unterminated`} {
		if _, err := parseFlexibleLookupFetchFields(json.RawMessage(bad)); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}

	// FieldProperty lookup helpers
	fp := FieldProperty{
		Type:        "lookup",
		KeyField:    "k1",
		FetchFields: []map[string]any{{"field": "f1"}, {"other": "x"}},
	}
	if !fp.IsLookupRuntime() || fp.EffectiveLookupTargetField() != "k1" || len(fp.LookupFetchFieldNames()) != 1 {
		t.Fatalf("unexpected FieldProperty lookup helpers result")
	}
	fp.TargetField = "t1"
	if fp.EffectiveLookupTargetField() != "t1" {
		t.Fatalf("expected TargetField precedence")
	}
}

func TestRound80CovExtra_AggsAndQueriesEdgeCases(t *testing.T) {
	t.Parallel()

	// AggSpec error paths and meta edge case
	for _, badAgg := range []string{
		`{"geo_distance":{"field":"loc","origin":"0,0","ranges":[{}]}}`,
		`{"geo_centroid":{"field":""}}`,
		`{"cartesian_centroid":{"field":"  "}}`,
		`{"extended_stats_bucket":{"buckets_path":"a","sigma":-1}}`,
		`{"cardinality":{"field":"k","execution_hint":"bogus"}}`,
		`{"percentile_ranks":{"field":"x","values":[1,1e999]}}`,
		`{"top_metrics":{"metrics":{"field":""}}}`,
		`{"composite":{"sources":[]}}`,
		`{"percentiles":{"field":"x","tdigest":{"compression":0}}}`,
		`{"percentiles":{"field":"x","tdigest":{"compression":100,"execution_hint":"bad"}}}`,
		`{"cardinality":{"field":"x","execution_hint":"bad_hint"}}`,
		`{"missing":{}}`,
		`{"missing":{"bogus":1}}`,
		`{"time_series":{"unknown_opt":1}}`,
		`{"time_series":{"size":0}}`,
		`{"children":{}}`,
		`{"parent":{}}`,
	} {
		var a AggSpec
		if err := json.Unmarshal([]byte(badAgg), &a); err == nil {
			t.Fatalf("expected error for agg %s", badAgg)
		}
	}

	var aggWithEmptyMeta AggSpec
	if err := json.Unmarshal([]byte(`{"terms":{"field":"tag"},"meta":{}}`), &aggWithEmptyMeta); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if aggWithEmptyMeta.Meta == nil {
		t.Fatalf("expected non-nil empty meta map")
	}

	// GeoGridAggSpec string precision & CompositeAggSpec limit clamping
	var gg GeoGridAggSpec
	if err := json.Unmarshal([]byte(`{"field":"loc","precision":"5"}`), &gg); err != nil || gg.Precision == nil || *gg.Precision != 5 {
		t.Fatalf("expected precision=5, got %+v err=%v", gg, err)
	}
	if _, _, _, _, err := ParseGeoBoundingBox(map[string]any{"top_left": "bad"}); err == nil {
		t.Fatalf("expected error for invalid geo bounding box")
	}
	from := 150
	size := 100
	th := TopHitsAggSpec{From: from, Size: &size}
	if th.EffectiveFetchLimit() != 200 {
		t.Fatalf("expected EffectiveFetchLimit clamped to 200, got %d", th.EffectiveFetchLimit())
	}

	// Query UnmarshalJSON _name propagation & validation errors
	namedQueries := []string{
		`{"boosting":{"_name":"b1","positive":{"match_all":{}},"negative":{"match_all":{}},"negative_boost":0.5}}`,
		`{"rule":{"_name":"r1","ruleset_id":"rs1","match_criteria":{"query_string":"foo"},"organic":{"match_all":{}}}}`,
		`{"sparse_vector":{"_name":"sv1","field":"vec","query_vector":{"a":1.0}}}`,
		`{"type":{"_name":"t1","value":"doc"}}`,
		`{"geo_grid":{"_name":"g1","loc":{"geohash":"u4pruydqqvj"}}}`,
	}
	for _, nq := range namedQueries {
		var q Query
		if err := json.Unmarshal([]byte(nq), &q); err != nil {
			t.Fatalf("unexpected error for %s: %v", nq, err)
		}
		if q.Name == "" {
			t.Fatalf("expected non-empty Name for %s", nq)
		}
	}

	// TermsQuery, TermQuery, GeoShape, GeoDistance, MinimumShouldMatch, CommonTerms errors
	for _, badQuery := range []string{
		`{"terms":{"tag":["a"],"case_insensitive":123}}`,
		`{"terms":{"tag":{"index":"idx"}}}`,
		`{"terms":{"tag":"scalar"}}`,
		`{"terms":{}}`,
		`{"term":{"f":{"value":"a","term":"b"}}}`,
		`{"term":{"f":{"term":"only_term"}}}`,
		`{"match":{"f":{"query":"hi","minimum_should_match":"   "}}}`,
		`{"geo_distance":{"distance":{},"loc":[0,0]}}`,
		`{"geo_shape":{"loc":{"shape":"POINT ()"}}}`,
	} {
		var q Query
		err := json.Unmarshal([]byte(badQuery), &q)
		if strings.Contains(badQuery, "only_term") {
			if err != nil {
				t.Fatalf("expected only_term to succeed, got %v", err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("expected error for query %s", badQuery)
		}
	}

	// TermsLookupSpec numeric id & store bool
	var tls TermsLookupSpec
	if err := json.Unmarshal([]byte(`{"index":"users","id":42,"path":"roles","store":"true"}`), &tls); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tls.ID != "42" || tls.Store == nil || !*tls.Store {
		t.Fatalf("unexpected TermsLookupSpec: %+v", tls)
	}

	// round61_ast helpers
	if idx := findClosingUnescapedSlash("abc\ndef/", 0); idx != -1 {
		t.Fatalf("expected -1 on newline")
	}
	if idx := findClosingUnescapedSlash("abc", 0); idx != -1 {
		t.Fatalf("expected -1 on missing closing slash")
	}
	props := map[string]FieldProperty{
		"a.b": {Fields: map[string]FieldProperty{"raw": {Type: "keyword"}}},
	}
	if fp, ok := LookupFieldPropertyBySegments(props, []string{"a", "b", "raw"}); !ok || fp.Type != "keyword" {
		t.Fatalf("expected LookupFieldPropertyBySegments multi-field hit, got %+v %v", fp, ok)
	}
	if _, _, _, err := parseKNNQueryVectorRawV2(json.RawMessage(`[1.0, 2.0]`)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := formatJavaDouble(math.NaN()); got != "NaN" {
		t.Fatalf("expected NaN, got %s", got)
	}
	if got := formatRangeBoundKey(json.Number("not-a-num")); got != "not-a-num" {
		t.Fatalf("expected not-a-num, got %s", got)
	}
	if !isEmptyOrNullJSONQueryObject(json.RawMessage(`null`)) {
		t.Fatalf("expected true for null")
	}
	if err := validateFiltersAggRawClauses(nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out, err := parseStringOrStringArrayStrict(json.RawMessage(`null`), "f"); err != nil || out != nil {
		t.Fatalf("expected nil, nil, got %v %v", out, err)
	}
	if out, err := parseStringOrStringArrayStrict(json.RawMessage(`"hello"`), "f"); err != nil || len(out) != 1 || out[0] != "hello" {
		t.Fatalf("expected [hello], got %v %v", out, err)
	}
	if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{"a":{"from":1},"b":{"to":2}}`)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if off, err := parseFlexibleDateHistogramOffset(json.RawMessage(`null`)); err != nil || off != "" {
		t.Fatalf("expected empty offset, got %q %v", off, err)
	}
	if _, err := parseFlexibleDateHistogramOffset(json.RawMessage(`1e999`)); err == nil {
		t.Fatalf("expected error for non-finite offset")
	}
	if m, err := unmarshalAggMapWithContext(json.RawMessage(`null`)); err != nil || m != nil {
		t.Fatalf("expected nil agg map, got %v %v", m, err)
	}

	// KNNQuery non-finite min_score / max_distance
	var kq KNNQuery
	if err := json.Unmarshal([]byte(`{"field":"v","query_vector":[1,2],"k":1,"min_score":1e999}`), &kq); err == nil {
		t.Fatalf("expected error for infinite min_score")
	}
	if err := json.Unmarshal([]byte(`{"field":"v","query_vector":[1,2],"k":1,"max_distance":-1}`), &kq); err == nil {
		t.Fatalf("expected error for negative max_distance")
	}
}

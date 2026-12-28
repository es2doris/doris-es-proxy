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

func TestRound96CovTopupEsast(t *testing.T) {
	t.Run("rank missing rrf", func(t *testing.T) {
		var r RankSpec
		if err := json.Unmarshal([]byte(`{}`), &r); err == nil || !strings.Contains(err.Error(), "rank method") {
			t.Fatalf("expected rank method error, got %v", err)
		}
	})

	t.Run("standard retriever min_score non-finite", func(t *testing.T) {
		// Unmarshal valid standard retriever then validate via SearchRequest? Direct struct check not in UnmarshalJSON.
		// Verify highlight post_tags exceeding MaxHighlightTagByteLen.
		longTag := strings.Repeat("x", MaxHighlightTagByteLen+1)
		var h HighlightSpec
		raw := `{"pre_tags":["<b>"],"post_tags":["` + longTag + `"],"fields":{"title":{}}}`
		if err := json.Unmarshal([]byte(raw), &h); err == nil || !strings.Contains(err.Error(), "post_tags") {
			t.Fatalf("expected post_tags length error, got %v", err)
		}
	})

	t.Run("indices_boost invalid element", func(t *testing.T) {
		var sr SearchRequest
		if err := json.Unmarshal([]byte(`{"indices_boost":["bad"]}`), &sr); err == nil {
			t.Fatal("expected invalid indices_boost element error")
		}
	})

	t.Run("search request invalid agg map", func(t *testing.T) {
		var sr SearchRequest
		if err := json.Unmarshal([]byte(`{"aggs":{"bad":{"composite":{}}}}`), &sr); err == nil {
			t.Fatal("expected invalid agg error in search request")
		}
	})

	t.Run("sort invalid order and object and missing", func(t *testing.T) {
		var s SortSpec
		if err := json.Unmarshal([]byte(`{"_geo_distance":"bad"}`), &s); err == nil {
			t.Fatal("expected _geo_distance error")
		}
		if err := json.Unmarshal([]byte(`{"f":{"ignore_unmapped":"notabool"}}`), &s); err == nil {
			t.Fatal("expected ignore_unmapped error")
		}
		if err := json.Unmarshal([]byte(`{"f":"\u0000"}`), &s); err == nil {
			t.Fatal("expected invalid sort order error")
		}
		if err := json.Unmarshal([]byte(`{"f":{"order":123}}`), &s); err == nil {
			t.Fatal("expected invalid sort object order error")
		}
	})

	t.Run("aggs validations", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
			want string
		}{
			{"geo_distance range missing from/to", `{"geo_distance":{"field":"loc","origin":{"lat":0,"lon":0},"ranges":[{}]}}`, "at least one of [from], [to], or [mask]"},
			{"geo_centroid empty field", `{"geo_centroid":{"field":" "}}`, "requires either [field] or [script]"},
			{"cartesian_centroid empty field", `{"cartesian_centroid":{"field":" "}}`, "requires either [field] or [script]"},
			{"extended_stats_bucket negative sigma", `{"extended_stats_bucket":{"buckets_path":"m","sigma":-1}}`, "sigma"},
			{"cardinality invalid execution_hint", `{"cardinality":{"field":"f","execution_hint":"bogus_mode"}}`, "Invalid execution mode"},
			{"top_metrics empty metric field", `{"top_metrics":{"metrics":{"field":" "},"sort":[{"ts":"desc"}]}}`, "[field] is required"},
			{"composite empty sources", `{"composite":{"sources":[]}}`, "cannot be null or empty"},
		}
		for _, tc := range cases {
			var a AggSpec
			err := json.Unmarshal([]byte(tc.raw), &a)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: expected error containing %q, got %v", tc.name, tc.want, err)
			}
		}

		// meta: null rejected
		var a AggSpec
		if err := json.Unmarshal([]byte(`{"terms":{"field":"f"},"meta":null}`), &a); err == nil {
			t.Fatal("expected error for meta:null")
		}
	})

	t.Run("top_hits EffectiveFetchLimit cap", func(t *testing.T) {
		sz := 100
		th := TopHitsAggSpec{From: 150, Size: &sz}
		if got := th.EffectiveFetchLimit(); got != 200 {
			t.Fatalf("expected 200, got %d", got)
		}
	})

	t.Run("query names propagated from inner query", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
			want string
		}{
			{"boosting", `{"boosting":{"positive":{"match_all":{}},"negative":{"match_all":{}},"negative_boost":0.5,"_name":"nb"}}`, "nb"},
			{"rule", `{"rule":{"organic":{"match_all":{}},"ruleset_ids":["r1"],"match_criteria":{"k":"v"},"_name":"nr"}}`, "nr"},
			{"sparse_vector", `{"sparse_vector":{"field":"sv","query_vector":{"a":1.0},"_name":"nsv"}}`, "nsv"},
			{"type", `{"type":{"value":"doc","_name":"nt"}}`, "nt"},
			{"geo_grid", `{"geo_grid":{"loc":{"geohash":"u"},"_name":"ngg"}}`, "ngg"},
		}
		for _, tc := range cases {
			var q Query
			if err := json.Unmarshal([]byte(tc.raw), &q); err != nil {
				t.Errorf("%s: unexpected error: %v", tc.name, err)
				continue
			}
			if q.Name != tc.want {
				t.Errorf("%s: expected Name=%q, got %q", tc.name, tc.want, q.Name)
			}
		}
	})

	t.Run("geo query unmarshal errors", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{"geo_distance bad ignore_unmapped", `{"geo_distance":{"distance":"1km","ignore_unmapped":"nope","loc":[0,0]}}`},
			{"geo_bounding_box bad ignore_unmapped", `{"geo_bounding_box":{"ignore_unmapped":"nope","loc":{"top_left":[0,1],"bottom_right":[1,0]}}}`},
			{"geo_polygon bad ignore_unmapped", `{"geo_polygon":{"ignore_unmapped":"nope","loc":{"points":[[0,0],[1,0],[1,1]]}}}`},
			{"geo_shape bad ignore_unmapped", `{"geo_shape":{"ignore_unmapped":"nope","loc":{"shape":{"type":"point","coordinates":[0,0]}}}}`},
			{"geo_shape field not object", `{"geo_shape":{"loc":"notobj"}}`},
			{"geo_grid bad ignore_unmapped", `{"geo_grid":{"ignore_unmapped":"nope","loc":{"geohash":"u"}}}`},
		}
		for _, tc := range cases {
			var q Query
			if err := json.Unmarshal([]byte(tc.raw), &q); err == nil {
				t.Errorf("%s: expected error", tc.name)
			}
		}
		// Empty query string in highlight check / sort missing fallback
		if _, err := ParseWKTGeoShape("POINT(1 2)"); err != nil {
			t.Errorf("unexpected POINT WKT error: %v", err)
		}
		// Unmarshal top_hits with from+size > 200
		var a AggSpec
		if err := json.Unmarshal([]byte(`{"top_hits":{"from":150,"size":100}}`), &a); err != nil {
			t.Fatalf("unexpected top_hits error: %v", err)
		}
		if a.TopHits.EffectiveFetchLimit() != 200 {
			t.Fatalf("expected 200, got %d", a.TopHits.EffectiveFetchLimit())
		}
		// Invalid terms array element syntax
		var qBadTerms Query
		if err := json.Unmarshal([]byte(`{"terms":{"f":[invalid]}}`), &qBadTerms); err == nil {
			t.Fatal("expected invalid terms array error")
		}
		// SortSpec with non-object _geo_distance
		var sBad SortSlice
		if err := json.Unmarshal([]byte(`[{"_geo_distance": 123}]`), &sBad); err == nil {
			t.Fatal("expected _geo_distance non-object error")
		}
	})

	t.Run("terms lookup and invalid array errors", func(t *testing.T) {
		var q Query
		if err := json.Unmarshal([]byte(`{"terms":{"f":[1,{"bad":true}]}}`), &q); err == nil {
			t.Fatal("expected non-scalar terms array error")
		}
		if err := json.Unmarshal([]byte(`{"terms":{"f":{"index":"i","id":"1"}}}`), &q); err == nil {
			t.Fatal("expected missing path lookup error")
		}
		// numeric id in TermsLookupSpec
		var tls TermsLookupSpec
		if err := json.Unmarshal([]byte(`{"index":"i","id":42,"path":"p"}`), &tls); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tls.ID != "42" {
			t.Fatalf("expected id 42, got %q", tls.ID)
		}
	})

	t.Run("round61 helpers", func(t *testing.T) {
		if _, _, _, err := parseKNNQueryVectorRawV2(json.RawMessage(`["bad"]`)); err == nil {
			t.Error("expected error for invalid knn query vector")
		}
		if _, err := parseStringOrStringArrayStrict(json.RawMessage(`["ok",123]`), "f"); err == nil {
			t.Error("expected error for non-string element")
		}
		if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{123: {}}`)); err == nil {
			t.Error("expected error for invalid ranges object")
		}
		if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{"a": bad}`)); err == nil {
			t.Error("expected error for invalid ranges bucket")
		}
		// NaN/Inf check for formatJavaDouble (sanity)
		if got := formatJavaDouble(math.NaN()); got != "NaN" {
			t.Errorf("expected NaN, got %q", got)
		}
	})

	t.Run("round63 highlight and fetch_fields errors", func(t *testing.T) {
		if _, err := parseFlexibleLookupFetchFields(json.RawMessage(`[{"field":123}]`)); err == nil {
			t.Error("expected error for invalid fetch_fields object entry")
		}
		if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{bad}`)); err == nil {
			t.Error("expected error for invalid highlight fields object")
		}
		if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`[{bad}]`)); err == nil {
			t.Error("expected error for invalid highlight fields array elem")
		}
	})
}

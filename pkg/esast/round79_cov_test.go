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

func TestEsastQueryNeuralAndNamedSubqueriesR79(t *testing.T) {
	t.Parallel()

	// Neural query rewriting to knn with query_text + model_id, plus nil spec skip
	var q1 Query
	if err := json.Unmarshal([]byte(`{"neural":{"emb":null}}`), &q1); err != nil {
		t.Fatalf("neural nil spec failed: %v", err)
	}
	var q2 Query
	if err := json.Unmarshal([]byte(`{"neural":{"emb":{"query_text":"hello","model_id":"m1","k":5}}}`), &q2); err != nil {
		t.Fatalf("neural rewrite failed: %v", err)
	}
	if q2.KNN == nil {
		t.Fatalf("expected neural to rewrite to KNN, got %+v", q2)
	}

	// Query._name propagation from Boosting, Wrapper, Rule, SparseVector, Type, GeoGrid
	namedCases := []string{
		`{"boosting":{"positive":{"match_all":{}},"negative":{"match_all":{}},"negative_boost":0.2,"_name":"boost_n"}}`,
		`{"wrapper":{"query":"eyJtYXRjaF9hbGwiOnt9LCJfbmFtZSI6IndyYXBfbiJ9"}}`,
		`{"rule":{"ruleset_ids":["r1"],"match_criteria":{"field":"a"},"organic":{"match_all":{}},"_name":"rule_n"}}`,
		`{"sparse_vector":{"field":"sv","query_vector":{"a":1.0},"_name":"sv_n"}}`,
		`{"type":{"value":"_doc","_name":"type_n"}}`,
		`{"geo_grid":{"loc":{"geotile":"1/1/1"},"_name":"gg_n"}}`,
	}
	for _, raw := range namedCases {
		var q Query
		if err := json.Unmarshal([]byte(raw), &q); err != nil {
			t.Fatalf("unmarshal named query %s failed: %v", raw, err)
		}
		if q.Name == "" {
			t.Fatalf("expected _name propagated for %s", raw)
		}
	}
}

func TestEsastHighlightRangesKNNAndAggSpecsR79(t *testing.T) {
	t.Parallel()

	// parseFlexibleHighlightFields error & edge cases
	if m, o, err := parseFlexibleHighlightFields(nil); err != nil || m != nil || o != nil {
		t.Fatalf("expected nil on empty highlight fields, got %v %v %v", m, o, err)
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{"": {}}`)); err == nil {
		t.Fatalf("expected error on empty highlight field name")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{"f": 123}`)); err == nil {
		t.Fatalf("expected error on non-object highlight field spec")
	}
	if _, _, err := parseFlexibleHighlightFields(json.RawMessage(`{invalid`)); err == nil {
		t.Fatalf("expected error on malformed highlight fields JSON")
	}

	// parseFlexibleRangesArrayOrMap: keyed object and error paths
	if b, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{"low":{"to":10},"high":{"from":10}}`)); err != nil || len(b) != 2 {
		t.Fatalf("expected 2 keyed range buckets, got len=%d err=%v", len(b), err)
	}
	if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{"bad":"not_an_object"}`)); err == nil {
		t.Fatalf("expected error on invalid keyed range bucket")
	}
	if _, _, err := parseFlexibleRangesArrayOrMap(json.RawMessage(`{"ok":{"to":1},"bad":123}`)); err == nil {
		t.Fatalf("expected error on malformed range bucket value")
	}

	// LookupFieldPropertyBySegments hitting .Fields multi-field
	props := map[string]FieldProperty{
		"title": {
			Type: "text",
			Fields: map[string]FieldProperty{
				"keyword": {Type: "keyword"},
			},
		},
	}
	if fp, ok := LookupFieldPropertyBySegments(props, []string{"title", "keyword"}); !ok || fp.Type != "keyword" {
		t.Fatalf("expected title.keyword lookup, got ok=%v fp=%+v", ok, fp)
	}

	// parseKNNQueryVectorRawV2
	if bits, hx, isHex, err := parseKNNQueryVectorRawV2(json.RawMessage(`"ff"`)); err != nil || !isHex || hx != "ff" || len(bits) != 8 {
		t.Fatalf("expected hex bit vector, got bits=%v hx=%q isHex=%v err=%v", bits, hx, isHex, err)
	}
	if _, _, _, err := parseKNNQueryVectorRawV2(json.RawMessage(`"not-hex!"`)); err == nil {
		t.Fatalf("expected invalid hex vector error")
	}
	if _, _, _, err := parseKNNQueryVectorRawV2(json.RawMessage(`"unterminated`)); err == nil {
		t.Fatalf("expected invalid json string error")
	}

	// round62_ast helpers
	if off, err := parseFlexibleDateHistogramOffset(json.RawMessage(`-25200000.4`)); err != nil || off != "-25200000ms" {
		t.Fatalf("expected -25200000ms, got %q err=%v", off, err)
	}
	if _, err := parseFlexibleDateHistogramOffset(json.RawMessage(`"bad`)); err == nil {
		t.Fatalf("expected error for malformed offset string")
	}
	if _, err := parseFlexibleDateHistogramOffset(json.RawMessage(`true`)); err == nil {
		t.Fatalf("expected error for non-number offset")
	}
	if _, err := parseFlexiblePercentsSlice(nil, "percentiles"); err == nil {
		t.Fatalf("expected error for empty percents")
	}
	if _, err := parseFlexiblePercentsSlice(json.RawMessage(`[]`), "percentiles"); err == nil {
		t.Fatalf("expected error for empty percents array")
	}
	if _, err := parseFlexiblePercentsSlice(json.RawMessage(`["bad"]`), "percentiles"); err == nil {
		t.Fatalf("expected error for invalid percents array")
	}

	var ts TimeSeriesAggSpec
	if err := json.Unmarshal([]byte(`null`), &ts); err != nil {
		t.Fatalf("TimeSeriesAggSpec null failed: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"unknown":1}`), &ts); err == nil {
		t.Fatalf("expected TimeSeriesAggSpec unknown field error")
	}
	var ip IPPrefixAggSpec
	if err := json.Unmarshal([]byte(`null`), &ip); err != nil {
		t.Fatalf("IPPrefixAggSpec null failed: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"unknown":1}`), &ip); err == nil {
		t.Fatalf("expected IPPrefixAggSpec unknown field error")
	}
	var ch ChildrenAggSpec
	if err := json.Unmarshal([]byte(`null`), &ch); err != nil {
		t.Fatalf("ChildrenAggSpec null failed: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"unknown":1}`), &ch); err == nil {
		t.Fatalf("expected ChildrenAggSpec unknown field error")
	}
	if err := json.Unmarshal([]byte(`{}`), &ch); err == nil {
		t.Fatalf("expected ChildrenAggSpec missing type error")
	}
	var pr ParentAggSpec
	if err := json.Unmarshal([]byte(`null`), &pr); err != nil {
		t.Fatalf("ParentAggSpec null failed: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"unknown":1}`), &pr); err == nil {
		t.Fatalf("expected ParentAggSpec unknown field error")
	}

	// CompletionQueryContext direct geo_point and scalar
	var c1, c2, c3 CompletionQueryContext
	if err := json.Unmarshal([]byte(`"cafe"`), &c1); err != nil || c1.Context != "cafe" {
		t.Fatalf("scalar CompletionQueryContext failed: %+v err=%v", c1, err)
	}
	if err := json.Unmarshal([]byte(`{"lat":43.662,"lon":-79.38}`), &c2); err != nil {
		t.Fatalf("geo CompletionQueryContext failed: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"foo":"bar"}`), &c3); err == nil {
		t.Fatalf("expected missing context error")
	}

	// KNNQuery validation: min_score + max_distance, negative max_distance, bad boost
	var kq KNNQuery
	if err := json.Unmarshal([]byte(`{"field":"v","query_vector":[1,2],"k":2,"min_score":0.5,"max_distance":1.0}`), &kq); err == nil {
		t.Fatalf("expected error for both min_score and max_distance")
	}
	if err := json.Unmarshal([]byte(`{"field":"v","query_vector":[1,2],"k":2,"max_distance":-1.0}`), &kq); err == nil {
		t.Fatalf("expected error for negative max_distance")
	}
	if err := json.Unmarshal([]byte(`{"field":"v","query_vector":[1,2],"k":2,"boost":-1}`), &kq); err == nil {
		t.Fatalf("expected error for negative boost")
	}
}

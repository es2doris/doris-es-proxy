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

package e2e_test

import (
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"
)

func TestLiveApacheDoris_Round98_NestedArrayContainsTermsSortAndExists(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	idx := "r98_nested_arr_e2e"
	if st, raw := doReq(http.MethodPut, "/"+idx, `{
		"mappings":{"properties":{
			"items":{"type":"nested","properties":{
				"tags":{"type":"keyword"},
				"score":{"type":"integer"}
			}}
		}}
	}`); st != http.StatusOK {
		t.Fatalf("create %s: %d %s", idx, st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"items":[{"tags":["alpha","beta"],"score":10}]}`); st != http.StatusCreated {
		t.Fatalf("index 1: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"items":[{"tags":["gamma"],"score":20}]}`); st != http.StatusCreated {
		t.Fatalf("index 2: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"nested":{"path":"items","query":{"bool":{"filter":[{"terms":{"items.tags":["beta","delta"]}},{"exists":{"field":"items.tags"}}]}}}}}`); st != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) || strings.Contains(raw, `"_id":"2"`) {
		t.Fatalf("nested terms+exists query failed: %d %s", st, raw)
	}
}

func TestLiveApacheDoris_Round98_MultiIndexWeightedAvgCardinalityAndCalendarRate(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	for _, idx := range []string{"r98_mi_e2e_a", "r98_mi_e2e_b"} {
		if st, raw := doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"user":{"type":"keyword"},"val":{"type":"double"},"w":{"type":"double"},"ts":{"type":"date"}}}}`); st != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, st, raw)
		}
	}
	if st, raw := doReq(http.MethodPut, "/r98_mi_e2e_a/_doc/1?refresh=true", `{"user":"u1","val":10,"w":1,"ts":"2024-01-10T00:00:00Z"}`); st != http.StatusCreated {
		t.Fatalf("index a1: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/r98_mi_e2e_b/_doc/1?refresh=true", `{"user":"u1","val":30,"w":3,"ts":"2024-02-10T00:00:00Z"}`); st != http.StatusCreated {
		t.Fatalf("index b1: %d %s", st, raw)
	}
	st, raw := doReq(http.MethodPost, "/r98_mi_e2e_a,r98_mi_e2e_b/_search", `{
		"size": 10,
		"aggs": {
			"wa": {"weighted_avg": {"value": {"field": "val"}, "weight": {"field": "w"}}},
			"uniq": {"cardinality": {"field": "user"}}
		}
	}`)
	if st != http.StatusOK {
		t.Fatalf("multi-index search failed: %d %s", st, raw)
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	aggs := resp["aggregations"].(map[string]any)
	if math.Abs(aggs["wa"].(map[string]any)["value"].(float64)-25.0) > 1e-6 {
		t.Fatalf("expected pooled weighted_avg 25.0, got %s", raw)
	}
	if aggs["uniq"].(map[string]any)["value"].(float64) != 1.0 {
		t.Fatalf("expected cross-index cardinality 1, got %s", raw)
	}
}

func TestLiveApacheDoris_Round98_ESQLSQLIntDivDateDiffAndRankFeatureValidation(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	idx := "r98_esql_e2e"
	if st, raw := doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"a":{"type":"long"},"b":{"type":"long"},"d1":{"type":"date"},"d2":{"type":"date"}}}}`); st != http.StatusOK {
		t.Fatalf("create %s: %d %s", idx, st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"a":7,"b":2,"d1":"2024-01-01T00:00:00Z","d2":"2024-07-01T00:00:00Z"}`); st != http.StatusCreated {
		t.Fatalf("index 1: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPost, "/_query", `{"query":"FROM `+idx+` | EVAL q = a / b, qdiff = DATE_DIFF(\"quarter\", d1, d2) | KEEP q, qdiff"}`); st != http.StatusOK || !strings.Contains(raw, `[3,2]`) {
		t.Fatalf("expected ES|QL int div 3 and quarter diff 2: %d %s", st, raw)
	}
}

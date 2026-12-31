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
	"net/http"
	"strings"
	"testing"
)

func TestLiveApacheDoris_Round97_NestedMultiValuedAndDepth2Scalar(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	idx := "r97_nested_mv"
	if st, raw := doReq(http.MethodPut, "/"+idx, `{
		"mappings":{"properties":{
			"items":{"type":"nested","properties":{
				"tags":{"type":"keyword"},
				"meta":{"properties":{"tier":{"type":"keyword"},"score":{"type":"integer"}}}
			}}
		}}
	}`); st != http.StatusOK {
		t.Fatalf("create %s: %d %s", idx, st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"items":[{"tags":["a","b"],"meta":{"tier":"gold","score":10}},{"tags":["c"],"meta":{"tier":"silver","score":5}}]}`); st != http.StatusCreated {
		t.Fatalf("index 1: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"nested":{"path":"items","query":{"bool":{"filter":[{"term":{"items.tags":"b"}},{"term":{"items.meta.tier":"gold"}}]}}}}}`); st != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) {
		t.Fatalf("nested multi-valued query failed: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"nested":{"path":"items","query":{"bool":{"filter":[{"prefix":{"items.meta.tier":"go"}},{"range":{"items.meta.score":{"gte":8,"lte":12}}}]}}}}}`); st != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) {
		t.Fatalf("nested depth-2 scalar prefix+range query failed: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPost, "/"+idx+"/_search", `{"size":0,"aggs":{"items":{"nested":{"path":"items"},"aggs":{"tiers":{"terms":{"field":"items.meta.tier"},"aggs":{"avg_score":{"avg":{"field":"items.meta.score"}}}}}}}}`); st != http.StatusOK || !strings.Contains(raw, `"key":"gold"`) || !strings.Contains(raw, `"value":10`) || !strings.Contains(raw, `"key":"silver"`) || !strings.Contains(raw, `"value":5`) {
		t.Fatalf("nested depth-2 scalar terms+avg agg failed: %d %s", st, raw)
	}
}

func TestLiveApacheDoris_Round97_FunctionScoreAvgAndRankFeatureGuarded(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	idx := "r97_fs_avg"
	if st, raw := doReq(http.MethodPut, "/"+idx, `{
		"mappings":{"properties":{
			"tag":{"type":"keyword"},
			"rank":{"type":"rank_feature"}
		}}
	}`); st != http.StatusOK {
		t.Fatalf("create %s: %d %s", idx, st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"tag":"hit","rank":10}`); st != http.StatusCreated {
		t.Fatalf("index 1: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"function_score":{"score_mode":"avg","boost_mode":"replace","functions":[{"weight":1,"filter":{"term":{"tag":"hit"}}},{"weight":3,"filter":{"term":{"tag":"hit"}}}]}}}`); st != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) {
		t.Fatalf("function_score avg failed: %d %s", st, raw)
	}
}

func TestLiveApacheDoris_Round97_ESQLSQLRLikeAnchoredPushdown(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	idx := "r97_rlike_idx"
	if st, raw := doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"host":{"type":"keyword"}}}}`); st != http.StatusOK {
		t.Fatalf("create %s: %d %s", idx, st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"host":"web-prod-01"}`); st != http.StatusCreated {
		t.Fatalf("index 1: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"host":"prod"}`); st != http.StatusCreated {
		t.Fatalf("index 2: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPost, "/_query", `{"query":"FROM `+idx+` | WHERE host RLIKE \"prod\" | KEEP host"}`); st != http.StatusOK || !strings.Contains(raw, `"prod"`) || strings.Contains(raw, `"web-prod-01"`) {
		t.Fatalf("expected anchored ES|QL RLIKE to match only exact 'prod': %d %s", st, raw)
	}
}

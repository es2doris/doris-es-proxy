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

package transpiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound77_Doris41_CollectListBoundBoxplotHAVINGAndANNOrder(t *testing.T) {
	t.Parallel()

	var m esast.MappingSpec
	if err := json.Unmarshal([]byte(`{
		"properties": {
			"latency": {"type": "double"},
			"dept": {"type": "keyword"},
			"tags": {"type": "keyword"},
			"ip": {"type": "ip"},
			"vec": {"type": "dense_vector", "dims": 3, "index": true, "similarity": "l2_norm"}
		}
	}`), &m); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	sc := schema.CompileIndexSchema("ProdES", "metrics_r77", &m)
	sc.VectorANNActive = true
	tr := NewTranspiler(sc, TranspilerOptions{
		AllowANNPushdown: true,
		VectorANNMode:    "hnsw",
		ES8Compat:        true,
	})

	// 1. Boxplot & grouped MAD emit bounded COLLECT_LIST(..., 50001) + HAVING COUNT(...) > 0
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"bp": {"boxplot": {"field": "latency"}},
			"by_dept": {
				"terms": {"field": "dept"},
				"aggs": {"mad": {"median_absolute_deviation": {"field": "latency"}}}
			},
			"ip4_pfx": {"ip_prefix": {"field": "ip", "prefix_length": 24, "is_ipv6": false}}
		}
	}`), &req); err != nil {
		t.Fatalf("unmarshal aggs req: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan aggs failed: %v", err)
	}
	if !strings.Contains(plan.AggsSQL, "COLLECT_LIST(TRY_CAST(`f__latency` AS DOUBLE), 50001)") {
		t.Fatalf("expected bounded COLLECT_LIST(..., 50001) in AggsSQL, got: %s", plan.AggsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "HAVING COUNT(`f__latency`) > 0") {
		t.Fatalf("expected HAVING COUNT(`f__latency`) > 0 on boxplot & grouped MAD, got: %s", plan.AggsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "IPV4_NUM_TO_STRING(TRY_CAST((TRY_CAST(CONV(RIGHT(") || !strings.Contains(plan.AggsSQL, "IS NOT NULL") {
		t.Fatalf("expected ip_prefix is_ipv6:false to compute IPv4 prefix from low 32 bits, got: %s", plan.AggsSQL)
	}
	if strings.Contains(plan.AggsSQL, "= '00000000000000000000FFFF'") {
		t.Fatalf("ip_prefix is_ipv6:false must match ES 8.15.5 aggregations/ip_prefix.yml (bucket IPv6 low 32 bits too), got: %s", plan.AggsSQL)
	}

	// 2. ANN pushdown preserves ORDER BY `_ann_dist` before outer LIMIT
	var knnReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"knn": {"field": "vec", "query_vector": [1.0, 2.0, 3.0], "k": 5, "num_candidates": 20}
	}`), &knnReq); err != nil {
		t.Fatalf("unmarshal knn req: %v", err)
	}
	knnPlan, err := tr.BuildSearchPlan(&knnReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan knn failed: %v", err)
	}
	if !strings.Contains(knnPlan.HitsSQL, "AS `_ann_dist`") || !strings.Contains(knnPlan.HitsSQL, "ORDER BY `_ann_dist` ") {
		t.Fatalf("expected ANN outer subquery to preserve ORDER BY _ann_dist before LIMIT, got: %s", knnPlan.HitsSQL)
	}
}

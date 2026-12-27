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

func FuzzRound78TranspileSliceSearchAfterKNN(f *testing.F) {
	f.Add(`{"size":5,"track_total_hits":true,"sort":[{"ts":"asc"},{"_id":"asc"}],"search_after":[100,"d1"]}`, int64(0), int64(2), "_id")
	f.Add(`{"size":5,"slice":{"id":1,"max":4,"field":"cat"},"query":{"term":{"cat":"books"}}}`, int64(1), int64(4), "cat")
	f.Add(`{"size":3,"knn":{"field":"vec","query_vector":[1,0,0],"k":3,"min_score":0.5}}`, int64(0), int64(1), "_id")

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts":  {Type: "date"},
			"cat": {Type: "keyword"},
			"num": {Type: "integer"},
			"vec": {Type: "dense_vector", Dims: 3, ExplicitDims: true, Similarity: "l2_norm"},
		},
	}
	sc := schema.CompileIndexSchema("es_fuzz", "r78_fuzz_idx", spec)
	sc.VectorANNActive = true

	f.Fuzz(func(t *testing.T, bodyJSON string, sliceID, sliceMax int64, sliceField string) {
		if len(bodyJSON) > 4096 || len(sliceField) > 64 || strings.ContainsAny(sliceField, "\r\n\x00`") {
			return
		}
		var req esast.SearchRequest
		if json.Unmarshal([]byte(bodyJSON), &req) != nil {
			return
		}
		if req.Slice == nil && sliceMax > 1 {
			req.Slice = &esast.SliceSpec{ID: int(sliceID), Max: int(sliceMax), Field: sliceField}
		}
		tr := NewTranspiler(sc, TranspilerOptions{
			ES8Compat:        true,
			VectorANNMode:    "hnsw",
			AllowANNPushdown: true,
		})
		plan, err := tr.BuildSearchPlan(&req)
		if err == nil && plan != nil {
			for label, sql := range map[string]string{
				"HitsSQL":       plan.HitsSQL,
				"TotalCountSQL": plan.TotalCountSQL,
				"AggsSQL":       plan.AggsSQL,
			} {
				if sql == "" {
					continue
				}
				if !hasBalancedIdentifierBackticks(sql) {
					t.Fatalf("unbalanced quotes/backticks in %s: %s", label, sql)
				}
				if !hasBalancedSQLParensR95(sql) {
					t.Fatalf("unbalanced parens in %s: %s", label, sql)
				}
			}
		}
	})
}

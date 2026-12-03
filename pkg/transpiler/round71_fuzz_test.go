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

func FuzzAutoPartitionAndANNTranspilerSQLSafetyR71(f *testing.F) {
	f.Add("day", "@timestamp", `{"query":{"range":{"@timestamp":{"gte":"now-1d"}}},"aggs":{"ts":{"terms":{"field":"@timestamp"}},"c":{"cardinality":{"field":"@timestamp"}}}}`)
	f.Add("hour", "_indexed_at", `{"knn":{"field":"emb","query_vector":[0.1,0.2,0.3],"k":5,"num_candidates":20}}`)

	f.Fuzz(func(t *testing.T, partInterval, partCol, bodyJSON string) {
		if len(partInterval) > 32 || len(partCol) > 64 || len(bodyJSON) > 8192 {
			return
		}
		if strings.ContainsAny(partCol, "\r\n\x00`") || strings.ContainsAny(partInterval, "\r\n\x00`") {
			return
		}
		spec := &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
				"emb":        {Type: "dense_vector", Dims: 3, ExplicitDims: true, Similarity: "cosine"},
				"tag":        {Type: "keyword"},
			},
		}
		idx := schema.CompileIndexSchema("es_fuzz_db", "r71_fuzz_ap", spec)
		idx.AutoPartitionInterval = partInterval
		idx.AutoPartitionColumn = partCol
		_ = schema.GenerateCreateTableDDLWithOptions(idx, schema.DorisDDLOptions{
			AutoPartitionInterval: partInterval,
			AutoPartitionColumn:   partCol,
		})
		var req esast.SearchRequest
		if json.Unmarshal([]byte(bodyJSON), &req) != nil {
			return
		}
		tr := NewTranspiler(idx, TranspilerOptions{VectorANNMode: "hnsw", AllowANNPushdown: true, AllowCosineANNPushdown: true})
		plan, err := tr.BuildSearchPlan(&req)
		if err == nil && plan != nil && plan.HitsSQL != "" {
			if strings.ContainsRune(plan.HitsSQL, '\x00') {
				t.Fatalf("NUL byte leaked into generated SQL: %q", plan.HitsSQL)
			}
		}
	})
}

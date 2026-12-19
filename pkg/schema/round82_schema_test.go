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

package schema

import (
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound82_VectorANN_L2SimilarityParity(t *testing.T) {
	t.Parallel()

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec_l2":     {Type: "dense_vector", Dims: 4, Similarity: "l2"},
			"vec_l2norm": {Type: "dense_vector", Dims: 4, Similarity: "l2_norm"},
			"vec_cos":    {Type: "dense_vector", Dims: 4, Similarity: "cosine"},
			"vec_dot":    {Type: "dense_vector", Dims: 4, Similarity: "dot_product"},
		},
	}
	sc := CompileIndexSchema("es_db", "r82_vec", spec)
	ddl := GenerateCreateTableDDLWithOptions(sc, DorisDDLOptions{
		TableKeyModel:  "duplicate",
		VectorANNMode:  "hnsw",
		ReplicationNum: 1,
	})
	for _, want := range []string{
		"INDEX `idx_ann_f__vec_l2` (`f__vec_l2`) USING ANN PROPERTIES(\"index_type\" = \"hnsw\", \"metric_type\" = \"l2_distance\", \"dim\" = \"4\")",
		"INDEX `idx_ann_f__vec_l2norm` (`f__vec_l2norm`) USING ANN PROPERTIES(\"index_type\" = \"hnsw\", \"metric_type\" = \"l2_distance\", \"dim\" = \"4\")",
		"INDEX `idx_ann_f__vec_cos` (`f__vec_cos`) USING ANN PROPERTIES(\"index_type\" = \"hnsw\", \"metric_type\" = \"inner_product\", \"dim\" = \"4\")",
		"INDEX `idx_ann_f__vec_dot` (`f__vec_dot`) USING ANN PROPERTIES(\"index_type\" = \"hnsw\", \"metric_type\" = \"inner_product\", \"dim\" = \"4\")",
	} {
		if !strings.Contains(ddl, want) {
			t.Fatalf("missing expected ANN DDL clause %q in:\n%s", want, ddl)
		}
	}
}

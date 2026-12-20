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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound84_SchemaDDLVectorANNAndShredder(f *testing.F) {
	f.Add("events", `{"@timestamp":"2026-01-01T00:00:00Z","nested":{"k":"v"},"vec":[0.1,0.2,0.3]}`, uint8(0))
	f.Add("logs", `{"@timestamp":"1969-12-31T23:59:59Z","extra":{"a":1,"b":[1,2]}}`, uint8(1))
	f.Add("docs", `{}`, uint8(2))
	f.Fuzz(func(t *testing.T, idxName, payload string, mode uint8) {
		if len(idxName) > 64 {
			idxName = idxName[:64]
		}
		if len(payload) > 1024 {
			payload = payload[:1024]
		}
		sc := CompileIndexSchema("es_fuzz", idxName, &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
				"title":      {Type: "text"},
				"vec":        {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
			},
		})
		opts := DorisDDLOptions{}
		switch mode % 4 {
		case 0:
			opts.TableKeyModel = "duplicate"
			opts.VectorANNMode = "hnsw"
			opts.AutoPartitionInterval = "day"
		case 1:
			opts.TableKeyModel = "duplicate"
			opts.VectorANNMode = "ivf"
			opts.AutoPartitionInterval = "month"
		case 2:
			opts.TableKeyModel = "unique"
			opts.VectorANNMode = "hnsw"
			opts.AllowUniqueKeyANN = true
			opts.AutoPartitionInterval = "hour"
		default:
			opts.TableKeyModel = "unique"
			opts.VectorANNMode = "off"
		}
		_ = GenerateCreateTableDDLWithOptions(sc, opts)
		_, _ = ShredDocument(sc, "doc1", 1, false, []byte(payload))
	})
}

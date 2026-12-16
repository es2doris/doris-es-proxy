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
	"encoding/json"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound79SchemaCompileShredAndJoin(f *testing.F) {
	f.Add(`{"dynamic":"runtime","properties":{"rel":{"type":"join","relations":{"question":["answer","comment"]}},"ts":{"type":"date"},"cat":{"type":"keyword"}}}`, `{"rel":{"name":"question"},"extra_num":42,"extra_flag":true,"cat":"go","ts":"2026-03-09T10:00:00Z"}`, "answer")
	f.Add(`{"properties":{"nested_items":{"type":"nested","properties":{"k":{"type":"keyword"}}},"vec":{"type":"dense_vector","dims":3,"similarity":"cosine"}}}`, `{"nested_items":[{"k":"v1"},{"k":"v2"}],"vec":[1,0,0]}`, "child")
	f.Add(`{}`, `{}`, "")

	f.Fuzz(func(t *testing.T, mappingJSON, docJSON, childType string) {
		if len(mappingJSON) > 4096 || len(docJSON) > 4096 || len(childType) > 64 {
			return
		}
		var spec esast.MappingSpec
		_ = json.Unmarshal([]byte(mappingJSON), &spec)
		_, _ = InferDynamicRuntimeFieldsFromDocs([]json.RawMessage{json.RawMessage(docJSON)}, &spec)

		idx := CompileIndexSchema("es_fuzz", "r79_schema_fuzz", &spec)
		for _, fb := range idx.Fields {
			if fb.ESType == "join" {
				_ = fb.HasChild(childType)
			}
		}
		_, _ = ShredDocument(idx, "doc-1", 1, false, json.RawMessage(docJSON))
	})
}

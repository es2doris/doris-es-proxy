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

func FuzzRound95_MappingValidateMergeTSDBAndRangeHistogramShred(f *testing.F) {
	f.Add(
		`{"properties":{"rng":{"type":"integer_range"},"drng":{"type":"date_range"},"hist":{"type":"histogram"},"title":{"type":"text","copy_to":"all_text"},"all_text":{"type":"text"}}}`,
		`{"properties":{"extra":{"type":"keyword"},"rng":{"type":"integer_range"}}}`,
		`{"rng":{"gte":1,"lte":10},"drng":{"gte":"2026-01-01T00:00:00Z","lt":"2026-01-02T00:00:00Z"},"hist":{"values":[1,2,3],"counts":[4,5,6]},"title":"doris"}`,
		"host",
		"doc-1",
	)
	f.Add(
		`{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}`,
		`{"properties":{"region":{"type":"keyword","time_series_dimension":true}}}`,
		`{"@timestamp":"2026-10-01T00:00:00Z","host":"h1","cpu":0.42}`,
		"host",
		"ts-doc-1",
	)
	f.Add(
		`{"properties":{"s":{"type":"keyword","script":{"lang":"painless","source":"emit('ok')"}}}}`,
		`{}`,
		`{"s":"ignored"}`,
		"",
		"id\x00bad",
	)

	f.Fuzz(func(t *testing.T, oldMappingJSON, newMappingJSON, docJSON, routingField, docID string) {
		if len(oldMappingJSON) > 2048 || len(newMappingJSON) > 2048 || len(docJSON) > 2048 || len(routingField) > 64 || len(docID) > 128 {
			return
		}
		var oldSpec, newSpec esast.MappingSpec
		if json.Unmarshal([]byte(oldMappingJSON), &oldSpec) != nil {
			return
		}
		_ = ValidateMappingSpec(&oldSpec)
		var rp []string
		if routingField != "" {
			rp = []string{routingField}
		}
		_ = ValidateTSDBMapping(&oldSpec, rp)
		_ = ValidateTSDBDocID(docID, "r95_fuzz_idx")

		if json.Unmarshal([]byte(newMappingJSON), &newSpec) == nil {
			_ = ValidateMappingSpec(&newSpec)
			_ = ValidateMappingUpdateCompatibility(&oldSpec, &newSpec)
			merged := MergeMappingSpecs(&oldSpec, &newSpec)
			if merged != nil {
				sc := CompileIndexSchema("es_fuzz", "r95_fuzz_idx", merged)
				if sc == nil {
					t.Fatal("CompileIndexSchema returned nil")
				}
				_ = sc.CopyToSourcePaths("all_text")
				_ = sc.CopyToSourcePaths("all_text.keyword")
				_ = sc.HasMappedPropertyScripts
				if shredded, err := ShredDocument(sc, "doc-1", 1, false, []byte(docJSON)); err == nil && len(shredded) > 0 {
					if !json.Valid(shredded) {
						t.Fatalf("ShredDocument emitted invalid JSON: %q", string(shredded))
					}
				}
			}
		}
	})
}

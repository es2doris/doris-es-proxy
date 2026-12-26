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
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound87_PromoteDDLAndFlattenedIgnoreAbove(f *testing.F) {
	f.Add("tags", "text", "shardA", "hello world", 8)
	f.Add("meta.name", "keyword", "", "abcdefghijkl", 4)
	f.Add("score", "rank_feature", "r1", "val", 0)
	f.Add("metrics", "aggregate_metric_double", "r2", "x", 2)

	f.Fuzz(func(t *testing.T, field, esType, routing, val string, ignoreAbove int) {
		if len(field) > 64 || len(esType) > 32 || len(routing) > 64 || len(val) > 256 {
			return
		}
		if ignoreAbove < 0 {
			ignoreAbove = 0
		}
		if ignoreAbove > 64 {
			ignoreAbove = 64
		}
		oldSc := CompileIndexSchema("es_compat", "r87_fuzz", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"flat": {Type: "flattened", IgnoreAbove: ignoreAbove},
			},
		})
		_ = GeneratePromoteVariantFieldDDL(oldSc, field, esType)

		newSc := CompileIndexSchema("es_compat", "r87_fuzz", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"flat": {Type: "flattened", IgnoreAbove: ignoreAbove},
				"dyn":  {Type: esType},
			},
		})
		_ = GenerateAlterTableDDLWithOptions(oldSc, newSc, DorisDDLOptions{})
		docBytes := []byte(`{"flat":{"nested":{"k":"` + escapeSimpleJSON(val) + `"}}}`)
		_, _ = ShredDocumentWithOptions(oldSc, "1", 1, false, docBytes, time.Unix(0, 0).UTC(), routing)
		// Round 93: exercise OrderedFields scan and ES8Mode dynamic vector prefilter.
		_, _, _ = InspectAutoDimsAndDynamicVectors(oldSc, [][]byte{docBytes})
		newSc.ES8Mode = true
		_, _, _ = InspectAutoDimsAndDynamicVectors(newSc, [][]byte{docBytes})
	})
}

func escapeSimpleJSON(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' || c < 0x20 {
			continue
		}
		out = append(out, c)
	}
	return string(out)
}

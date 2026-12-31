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

func FuzzRound97_DottedSubobjectsDenseVectorAndTSDBValidation(f *testing.F) {
	f.Add("a.b.c", "keyword", "float", 3, true, "time_series", "host.name")
	f.Add("metrics.vec", "dense_vector", "byte", 4, false, "time_series", "a.b")
	f.Add(".bad", "text", "bit", 8, true, "logs", "")
	f.Add("x..y", "double", "float", 0, false, "", "x.*")

	f.Fuzz(func(t *testing.T, path, fType, elemType string, dims int, subobjectsFalse bool, mode, routing string) {
		if len(path) > 128 {
			path = path[:128]
		}
		if len(routing) > 64 {
			routing = routing[:64]
		}
		if dims < -4 || dims > 4096 {
			dims = 3
		}
		props := map[string]esast.FieldProperty{
			path: {
				Type:        fType,
				ElementType: elemType,
				Dims:        dims,
			},
		}
		_, _ = ExpandDottedPropertiesWithSubobjects(props, subobjectsFalse)
		_, _ = ValidateDenseVectorIndexOptions(path, fType, elemType, dims, map[string]any{"type": "hnsw"})
		if mode != "" {
			var rp []string
			if routing != "" {
				rp = []string{routing}
			}
			_ = ValidateTSDBMapping(&esast.MappingSpec{Properties: props}, rp)
		}
	})
}

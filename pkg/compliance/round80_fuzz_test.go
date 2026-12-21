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

package compliance

import (
	"testing"
)

func FuzzRound80SpecSchemaValidatorAndYAML(f *testing.F) {
	f.Add(`{"endpoints":[{"name":"search","methods":["POST"],"url":{"paths":["/_search"]}}],"types":[{"kind":"interface","name":{"namespace":"search","name":"Request"},"properties":[]}]}`, "---\nsetup:\n  - do:\n      indices.create:\n        index: test\n")
	f.Add(`{bad`, "a: &ref [1, 2]\nb: *ref\n")
	f.Add(`{"endpoints":null,"types":[]}`, "foo:\n  <<: *missing\n")
	f.Add(`{"endpoints":[{"name":"indices.flush_synced","methods":["POST"],"url":{"paths":["/{index}/_flush/synced"]},"params":{"allow_no_indices":{"type":"boolean"}}}],"types":[]}`, "base: &b\n  k: v\nchild:\n  <<: *b\n  extra: [1, {nested: *b}]\n")

	f.Fuzz(func(t *testing.T, schemaJSON, yamlDoc string) {
		if len(schemaJSON) > 4096 || len(yamlDoc) > 4096 {
			return
		}
		_, _ = ParseSpecSchemaValidator([]byte(schemaJSON))
		_, _ = ParseYAMLDocuments(yamlDoc)
		_, _ = ParseSpecFile(yamlDoc)
	})
}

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

import "testing"

func FuzzRound79ComplianceParsersAndSchemaValidator(f *testing.F) {
	f.Add("---\n\"Basic search\":\n  - do:\n      search:\n        index: idx\n        body: { query: { match_all: {} } }\n  - length: { hits.hits: 1 }\n", `{"ok":true}`, "GET", "/_search", 200)
	f.Add("skip:\n  features: \"gt\"\n---\nsetup:\n  - do:\n      indices.create:\n        index: t1\n", `{"error":{"type":"parsing_exception","reason":"bad"},"status":400}`, "POST", "/t1/_search", 400)
	f.Add("", `[]`, "PUT", "/t1/_doc/1", 201)

	const minimalSchema = `{
  "endpoints": [
    {
      "name": "search",
      "urls": [{"methods": ["GET", "POST"], "path": "/_search"}, {"methods": ["GET", "POST"], "path": "/{index}/_search"}],
      "response": {"name": "Response", "namespace": "search"},
      "responseMediaType": ["application/json"]
    },
    {
      "name": "index",
      "urls": [{"methods": ["PUT", "POST"], "path": "/{index}/_doc/{id}"}],
      "response": {"name": "Response", "namespace": "index"},
      "responseMediaType": ["application/json"]
    }
  ],
  "types": [
    {
      "kind": "interface",
      "name": {"name": "Response", "namespace": "search"},
      "properties": [
        {"name": "took", "required": false, "type": {"kind": "instance_of", "type": {"namespace": "_types", "name": "long"}}},
        {"name": "timed_out", "required": false, "type": {"kind": "instance_of", "type": {"namespace": "_builtins", "name": "boolean"}}}
      ]
    },
    {
      "kind": "interface",
      "name": {"name": "Response", "namespace": "index"},
      "properties": [
        {"name": "_id", "required": true, "type": {"kind": "instance_of", "type": {"namespace": "_builtins", "name": "string"}}}
      ]
    }
  ]
}`
	baseVal, err := ParseSpecSchemaValidator([]byte(minimalSchema))
	if err != nil {
		f.Fatalf("base validator compile failed: %v", err)
	}

	f.Fuzz(func(t *testing.T, yamlContent, schemaOrPayload, method, path string, statusCode int) {
		if len(yamlContent) > 4096 || len(schemaOrPayload) > 4096 || len(method) > 16 || len(path) > 256 {
			return
		}
		_, _ = ParseYAMLDocuments(yamlContent)
		if spec, err := ParseSpecFile(yamlContent); err == nil && spec != nil {
			_ = ToNative(spec)
		}
		if v, err := ParseSpecSchemaValidator([]byte(schemaOrPayload)); err == nil && v != nil {
			_ = v.EndpointCount()
			_ = v.TypeCount()
			if ep := v.MatchEndpoint(method, path); ep != "" {
				_ = v.ValidateHTTPResponse(ep, statusCode, []byte(schemaOrPayload))
			}
		}
		if ep := baseVal.MatchEndpoint(method, path); ep != "" {
			_ = baseVal.ValidateHTTPResponse(ep, statusCode, []byte(schemaOrPayload))
		}
	})
}

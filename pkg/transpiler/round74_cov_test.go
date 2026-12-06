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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound74Cov_MatchBoolPrefixAndRangeSpecialTypes(t *testing.T) {
	t.Parallel()

	rawMap := `{
		"settings": {
			"analysis": {
				"analyzer": {
					"r74_custom": {"type": "custom", "tokenizer": "standard", "filter": ["lowercase", "stop"]}
				}
			}
		},
		"properties": {
			"title": {"type": "text", "analyzer": "standard", "fields": {"kw": {"type": "keyword"}}},
			"ws_title": {"type": "text", "analyzer": "whitespace"},
			"cust_text": {"type": "text", "analyzer": "r74_custom"},
			"num": {"type": "integer"},
			"latency_hist": {"type": "histogram"},
			"app_ver": {"type": "version"}
		}
	}`
	var spec esast.MappingSpec
	if err := json.Unmarshal([]byte(rawMap), &spec); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	idx := schema.CompileIndexSchema("es_db", "r74_tr_cov", &spec)

	for _, body := range []string{
		`{"query":{"match_bool_prefix":{"*title":{"query":"hello wor"}}}}`,
		`{"query":{"match_bool_prefix":{"nonexistent*":{"query":"abc"}}}}`,
		`{"query":{"match_bool_prefix":{"cust_text":{"query":"the a","zero_terms_query":"all"}}}}`,
		`{"query":{"match_bool_prefix":{"cust_text":{"query":"the a","zero_terms_query":"none"}}}}`,
		`{"query":{"match_bool_prefix":{"ws_title":{"query":"Hello Wor"}}}}`,
		`{"query":{"match_bool_prefix":{"num":{"query":"12","lenient":true}}}}`,
		`{"query":{"range":{"latency_hist":{"gte":1.5,"lte":9.5}}}}`,
		`{"query":{"range":{"latency_hist":{}}}}`,
		`{"query":{"range":{"app_ver":{"gte":"1.0.0","lt":"2.0.0"}}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("parse %s: %v", body, err)
		}
		tr := NewTranspiler(idx, TranspilerOptions{})
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("transpile %s failed: %v", body, err)
		}
	}

	// Non-lenient error paths
	for _, errBody := range []string{
		`{"query":{"match_bool_prefix":{"num":{"query":"12"}}}}`,
		`{"query":{"range":{"latency_hist":{"gte":"not-a-number"}}}}`,
		`{"query":{"range":{"app_ver":{"gte":"not-semver!!!"}}}}`,
		`{"query":{"range":{"app_ver":{"lt":"bad$$"}}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(errBody), &req); err != nil {
			t.Fatalf("parse err case %s: %v", errBody, err)
		}
		tr := NewTranspiler(idx, TranspilerOptions{})
		if _, err := tr.BuildSearchPlan(&req); err == nil {
			t.Fatalf("expected error for %s", errBody)
		}
	}
}

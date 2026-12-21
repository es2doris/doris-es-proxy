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

func FuzzRound87_DorisScorePushdownIPPrefixAndCompositeAgg(f *testing.F) {
	f.Add(`{"query":{"match":{"title":"hello"}}}`, "ip_field", 24, false)
	f.Add(`{"query":{"bool":{"should":[{"term":{"a":"b"}}],"minimum_should_match":0}}}`, "ip6", 64, true)
	f.Add(`{"aggs":{"c":{"composite":{"sources":[{"k":{"terms":{"field":"k","order":"desc"}}}],"after":{"k":"abc"}}}}}`, "ip_field", 16, false)

	f.Fuzz(func(t *testing.T, reqJSON, col string, prefixLen int, isIPv6 bool) {
		if len(reqJSON) > 2048 || len(col) > 64 {
			return
		}
		var req esast.SearchRequest
		if json.Unmarshal([]byte(reqJSON), &req) == nil {
			_ = QueryCanUseNativeDorisScoreR86(&req)
		}
		if prefixLen < 0 {
			prefixLen = 0
		}
		if prefixLen > 128 {
			prefixLen = 128
		}
		spec := &esast.IPPrefixAggSpec{
			Field:        col,
			PrefixLength: prefixLen,
			IsIPv6:       isIPv6,
		}
		_, _, _ = buildIPPrefixBucketKeySQL("`f__ip`", spec)

		sc := schema.CompileIndexSchema("es_compat", "r87_fuzz", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"ts":    {Type: "date"},
				"title": {Type: "text"},
				"k":     {Type: "keyword"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
		if b, ok := sc.Fields["ts"]; ok {
			_ = tr.autoPartitionEpochScaledSQLExpr("ts", b, 1)
		}
		if len(reqJSON) > 0 && req.Aggs != nil {
			_, _ = tr.BuildSearchPlan(&req)
		}
	})
}

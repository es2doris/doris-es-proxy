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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func FuzzRound79PushdownAggsAndEpochSQL(f *testing.F) {
	f.Add(`{"size":0,"aggs":{"t":{"terms":{"field":"cat","min_doc_count":2,"include":["a","b"],"exclude":["b"],"order":{"_key":"desc"}}}}}`, "`f__num` * 1000")
	f.Add(`{"size":0,"aggs":{"c":{"composite":{"size":2,"sources":[{"cat":{"terms":{"field":"cat","order":"desc"}}},{"num":{"terms":{"field":"num","order":"asc"}}}],"after":{"cat":"b","num":10}}}}}`, "UNIX_TIMESTAMP(`f__ts`)")
	f.Add(`{"size":0,"aggs":{"dh":{"date_histogram":{"field":"ts","calendar_interval":"day","time_zone":"+02:00"}}}}`, "-86401")

	sc := schema.CompileIndexSchema("es_fuzz", "r79_fuzz_aggs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":  {Type: "keyword"},
			"num":  {Type: "long"},
			"unum": {Type: "unsigned_long"},
			"ts":   {Type: "date"},
		},
	})

	f.Fuzz(func(t *testing.T, reqJSON, secExpr string) {
		if len(reqJSON) > 4096 || len(secExpr) > 256 || strings.ContainsAny(secExpr, "\x00") {
			return
		}
		if secExpr != "" {
			epochSQL := buildEpochSecondsAddSQLR79("CAST('1970-01-01 00:00:00' AS DATETIMEV2(3))", secExpr)
			if !strings.HasPrefix(epochSQL, "SECONDS_ADD(DAYS_ADD(") {
				t.Fatalf("unexpected epoch SQL prefix: %q", epochSQL)
			}
		}
		var req esast.SearchRequest
		if json.Unmarshal([]byte(reqJSON), &req) != nil {
			return
		}
		tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
		_, _ = tr.BuildSearchPlan(&req)
	})
}

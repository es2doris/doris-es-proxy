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

func FuzzRound92_Doris41ScoreOrderByRE2BackrefAndNestedIPCIDR(f *testing.F) {
	f.Add(`"running fast"`, "eng", "10.0.0.0/24", "1844")
	f.Add(`body:"hello world"`, "std", "192.168.1.1", "42")
	f.Add(`(a|b)\1`, "std", "::1/128", "18*15")
	f.Add(`plain terms`, "u64", "not-a-cidr", "0*")

	sc := schema.CompileIndexSchema("es_db", "r92_fuzz_tr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"eng":  {Type: "text", Analyzer: "english"},
			"std":  {Type: "text", Analyzer: "standard"},
			"u64":  {Type: "unsigned_long"},
			"tags": {Type: "keyword"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ip": {Type: "ip"},
				},
			},
		},
	})
	u64B := sc.Fields["u64"]
	u64B.Kind = schema.StoragePromotedArray
	u64B.DorisType = schema.DorisLargeIntArray
	sc.Fields["u64"] = u64B
	tagsB := sc.Fields["tags"]
	tagsB.Kind = schema.StoragePromotedArray
	tagsB.DorisType = schema.DorisString
	sc.Fields["tags"] = tagsB

	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	f.Fuzz(func(t *testing.T, rawQ, field, ipVal, numPfx string) {
		if len(rawQ) > 128 || len(field) > 32 || len(ipVal) > 64 || len(numPfx) > 32 {
			return
		}
		cq := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:        rawQ,
			DefaultField: field,
		}, true, nil, false)
		if field == "eng" && strings.Contains(rawQ, `"`) && strings.Contains(cq.WhereSQL, "SEARCH(") {
			t.Fatalf("quoted english query must not emit SEARCH(): %s", cq.WhereSQL)
		}
		_ = tr.compilePrefixSingleField("u64", numPfx, true, nil)
		_ = tr.compileWildcardSingleField("u64", numPfx, false, nil)
		_ = tr.compileRangeSingleField("tags", esast.RangeCond{GT: json.Number("1"), LT: json.Number("9")}, nil)
		_ = tr.compileTermPredicate("items.ip", ipVal, false, &nestedCtx{nestedPath: "items", elemVar: "_n0"})
		_ = tr.buildAggsCTESQL("TRUE", "TRUE", "", "", nil)
	})
}

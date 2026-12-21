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
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound88_PromoteUnpromotableGuardAndRoutingShredder(f *testing.F) {
	f.Add("tags", "text", "routing-1", `["a","b"]`)
	f.Add("rf", "rank_feature", "r2", `[1.5, 2.5]`)
	f.Add("am", "aggregate_metric_double", "", `{"min":1,"max":2}`)
	f.Add("fl", "flattened", "r3", `{"k":"v"}`)

	f.Fuzz(func(t *testing.T, fieldName, fieldType, routing, rawVal string) {
		if len(fieldName) > 32 || len(fieldType) > 32 || len(routing) > 32 || len(rawVal) > 128 {
			return
		}
		if fieldName == "" || strings.ContainsAny(fieldName, ".`\x00") {
			fieldName = "f"
		}
		oldSc := CompileIndexSchema("es_db", "r88_fuzz", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
				fieldName:    {Type: fieldType},
			},
		})
		newSc := CompileIndexSchema("es_db", "r88_fuzz", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
				fieldName:    {Type: fieldType},
				"extra":      {Type: "keyword"},
			},
		})
		ddls := GenerateAlterTableDDLWithOptions(oldSc, newSc, DorisDDLOptions{})
		for _, stmt := range ddls {
			if strings.Count(stmt, "`")%2 != 0 {
				t.Fatalf("unbalanced backticks in ALTER DDL: %s", stmt)
			}
		}
		doc := []byte(`{"@timestamp":"2026-01-01T00:00:00Z","` + fieldName + `":` + rawVal + `}`)
		_, _ = ShredDocumentWithOptions(newSc, "doc1", 1, false, doc, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), routing)
	})
}

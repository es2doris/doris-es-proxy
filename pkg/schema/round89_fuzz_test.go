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

func FuzzRound89_AutoPartitionArrayUpgradeAndCopyToLargeInt(f *testing.F) {
	f.Add("u64", "dst_u", `["2026-01-02T03:04:05Z","2026-01-03T00:00:00Z"]`, `["18446744073709551615","1"]`)
	f.Add("cnt", "dst_arr", `"2026-05-06T07:08:09Z"`, `9223372036854775808`)
	f.Add("n", "target", `[1700000000000]`, `"bad"`)
	f.Add("x", "dst", `null`, `[]`)

	f.Fuzz(func(t *testing.T, srcField, dstField, tsJSON, valJSON string) {
		if len(srcField) > 24 || len(dstField) > 24 || len(tsJSON) > 96 || len(valJSON) > 96 {
			return
		}
		if srcField == "" || strings.ContainsAny(srcField, ".`\"\\\x00") {
			srcField = "u64"
		}
		if dstField == "" || strings.ContainsAny(dstField, ".`\"\\\x00") || dstField == srcField {
			dstField = "dst_u"
		}
		sc := CompileIndexSchema("es_db", "r89_sc_fuzz", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
				srcField:     {Type: "unsigned_long", CopyTo: []string{dstField}},
				dstField:     {Type: "unsigned_long"},
			},
		})
		ddl := GenerateCreateTableDDLWithOptions(sc, DorisDDLOptions{AutoPartitionInterval: "day", AutoPartitionColumn: "@timestamp"})
		if strings.Count(ddl, "`")%2 != 0 {
			t.Fatalf("unbalanced backticks in CREATE DDL: %s", ddl)
		}
		if b, ok := sc.Fields[dstField]; ok && b.Kind == StoragePromotedArray && b.DorisType != DorisLargeIntArray {
			t.Fatalf("expected upgraded unsigned_long copy_to target %q to be DorisLargeIntArray, got %s", dstField, b.DorisType)
		}
		doc := []byte(`{"@timestamp":` + tsJSON + `,"` + srcField + `":` + valJSON + `}`)
		_, _ = ShredDocumentWithOptions(sc, "id1", 1, false, doc, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), "")
	})
}

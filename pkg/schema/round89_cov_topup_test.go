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
	"encoding/json"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound89CovTopup_SchemaAndShredder(t *testing.T) {
	t.Parallel()

	t.Run("copy_to_unsigned_long_array_upgrade_and_subfields", func(t *testing.T) {
		t.Parallel()
		sc := CompileIndexSchema("es_db", "r89_cov_sc", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"src1": {Type: "unsigned_long", CopyTo: []string{"dst_arr", "dst_parent"}},
				"src2": {Type: "unsigned_long", CopyTo: []string{"dst_arr", "dst_parent"}},
				"dst_arr": {
					Type:        "unsigned_long",
					MultiValued: true,
				},
				"dst_parent": {
					Type: "unsigned_long",
					Fields: map[string]esast.FieldProperty{
						"u64": {Type: "unsigned_long"},
					},
				},
			},
		})
		if b, ok := sc.Fields["dst_arr"]; !ok || b.DorisType != DorisLargeIntArray {
			t.Fatalf("expected dst_arr DorisLargeIntArray, got %+v", b)
		}
		if b, ok := sc.Fields["dst_parent.u64"]; !ok || b.DorisType != DorisLargeIntArray {
			t.Fatalf("expected dst_parent.u64 DorisLargeIntArray, got %+v", b)
		}
	})

	t.Run("auto_partition_json_number_and_int64_arrays", func(t *testing.T) {
		t.Parallel()
		sc := CompileIndexSchema("es_db", "r89_cov_part", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"ts": {Type: "date", MultiValued: true},
			},
		})
		_ = GenerateCreateTableDDLWithOptions(sc, DorisDDLOptions{AutoPartitionInterval: "day", AutoPartitionColumn: "ts"})

		row1 := map[string]any{sc.Fields["ts"].ColumnName: []json.Number{json.Number("bad"), json.Number("1700000000000")}}
		applyAutoPartitionDateTimeFormatting(sc, row1)
		row2 := map[string]any{sc.Fields["ts"].ColumnName: []json.Number{json.Number("bad")}}
		applyAutoPartitionDateTimeFormatting(sc, row2)
		row3 := map[string]any{sc.Fields["ts"].ColumnName: []int64{1700000000000}}
		applyAutoPartitionDateTimeFormatting(sc, row3)
		row4 := map[string]any{sc.Fields["ts"].ColumnName: []int64{}}
		applyAutoPartitionDateTimeFormatting(sc, row4)
		if row1[sc.AutoPartitionDorisColumn] == nil || row2[sc.AutoPartitionDorisColumn] == nil ||
			row3[sc.AutoPartitionDorisColumn] == nil || row4[sc.AutoPartitionDorisColumn] == nil {
			t.Fatalf("expected auto partition datetime populated: %v %v %v %v", row1, row2, row3, row4)
		}
	})

	t.Run("replace_and_clean_malformed_nested_leaf_maps", func(t *testing.T) {
		t.Parallel()
		m1 := map[string]any{"a": "old"}
		if !replacePathSliceInMap(m1, []string{"a"}, []any{"new"}) || m1["a"] == nil {
			t.Fatalf("expected replacePathSliceInMap single-segment update")
		}
		m2 := map[string]any{"a.b": "old"}
		if !replacePathSliceInMap(m2, []string{"a", "b"}, []any{"new"}) {
			t.Fatalf("expected replacePathSliceInMap dotted-key update")
		}
		if replacePathSliceInMap(map[string]any{}, []string{"missing"}, []any{"x"}) {
			t.Fatalf("expected false for missing key")
		}
		now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		ignoreMalf := true
		longBind := FieldBinding{ESType: "long", IgnoreMalformed: &ignoreMalf}
		m3 := map[string]any{"n": "not-a-num"}
		if !cleanMalformedNestedLeafInMap(m3, []string{"n"}, longBind, now) {
			t.Fatalf("expected malformed leaf deleted")
		}
		m4 := map[string]any{"n": []any{"1", "bad"}}
		if !cleanMalformedNestedLeafInMap(m4, []string{"n"}, longBind, now) {
			t.Fatalf("expected malformed slice element cleaned")
		}
	})

	t.Run("prune_disabled_object_property", func(t *testing.T) {
		t.Parallel()
		enabledFalse := false
		sc := CompileIndexSchema("es_db", "r89_cov_dis", &esast.MappingSpec{
			Dynamic: "true",
			Properties: map[string]esast.FieldProperty{
				"raw": {Type: "object", Enabled: &enabledFalse},
			},
		})
		now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if _, err := ShredDocumentWithOptions(sc, "1", 1, false, []byte(`{"raw":{"a":1},"ok":"yes"}`), now, ""); err != nil {
			t.Fatalf("expected disabled object doc to succeed: %v", err)
		}
	})
}

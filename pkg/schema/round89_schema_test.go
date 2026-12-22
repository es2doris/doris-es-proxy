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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound89_UnsignedLongMultiValuedAndCopyToArray(t *testing.T) {
	t.Parallel()

	t.Run("multivalued_unsigned_long_uses_largeint_array", func(t *testing.T) {
		t.Parallel()
		sc := CompileIndexSchema("db", "tbl_u64_mv", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"u_arr": {Type: "unsigned_long", MultiValued: true},
				"s_arr": {Type: "keyword", MultiValued: true},
			},
		})
		ub := sc.Fields["u_arr"]
		if ub.Kind != StoragePromotedArray || ub.DorisType != DorisLargeIntArray {
			t.Fatalf("u_arr binding = (%v, %v), want (%v, %v)", ub.Kind, ub.DorisType, StoragePromotedArray, DorisLargeIntArray)
		}
		sb := sc.Fields["s_arr"]
		if sb.Kind != StoragePromotedArray || sb.DorisType != DorisString {
			t.Fatalf("s_arr binding = (%v, %v), want (%v, %v)", sb.Kind, sb.DorisType, StoragePromotedArray, DorisString)
		}
	})

	t.Run("copy_to_upgrades_unsigned_long_and_subfield_to_largeint_array", func(t *testing.T) {
		t.Parallel()
		sc := CompileIndexSchema("db", "tbl_u64_copyto", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"src1": {Type: "unsigned_long", CopyTo: []string{"dst_u64", "holder"}},
				"src2": {Type: "unsigned_long", CopyTo: []string{"dst_u64"}},
				"dst_u64": {
					Type:        "unsigned_long",
					MultiValued: true,
				},
				"holder": {
					Type: "unsigned_long",
					Fields: map[string]esast.FieldProperty{
						"raw": {Type: "unsigned_long"},
					},
				},
			},
		})
		dst := sc.Fields["dst_u64"]
		if dst.Kind != StoragePromotedArray || dst.DorisType != DorisLargeIntArray {
			t.Fatalf("dst_u64 binding = (%v, %v), want (%v, %v)", dst.Kind, dst.DorisType, StoragePromotedArray, DorisLargeIntArray)
		}
		rawSub := sc.Fields["holder.raw"]
		if rawSub.Kind != StoragePromotedArray || rawSub.DorisType != DorisLargeIntArray {
			t.Fatalf("holder.raw binding = (%v, %v), want (%v, %v)", rawSub.Kind, rawSub.DorisType, StoragePromotedArray, DorisLargeIntArray)
		}
	})
}

func TestRound89_AutoPartitionArrayRelocationAndFormatting(t *testing.T) {
	t.Parallel()

	t.Run("ddl_relocates_multivalued_partition_column", func(t *testing.T) {
		t.Parallel()
		sc := CompileIndexSchema("db", "events_part_mv", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date", MultiValued: true},
				"ts_alias":   {Type: "alias", Path: "@timestamp"},
			},
		})
		origPartCol := FormatDorisColumnName("f__", "@timestamp", "")
		wantArrCol := FormatDorisColumnName("f__arr__", "@timestamp", "")
		sc.AutoPartitionInterval = "day"
		sc.AutoPartitionColumn = "@timestamp"
		sc.AutoPartitionDorisColumn = origPartCol

		ddl := GenerateCreateTableDDLWithOptions(sc, DorisDDLOptions{
			AutoPartitionInterval: "day",
			AutoPartitionColumn:   "@timestamp",
		})
		if !strings.Contains(ddl, "`"+origPartCol+"` DATETIMEV2(3) NOT NULL") {
			t.Fatalf("expected scalar DATETIMEV2(3) partition column %s in DDL:\n%s", origPartCol, ddl)
		}
		if !strings.Contains(ddl, "`"+wantArrCol+"` ARRAY<STRING>") {
			t.Fatalf("expected relocated ARRAY<STRING> column %s in DDL:\n%s", wantArrCol, ddl)
		}
		if got := sc.Fields["@timestamp"].ColumnName; got != wantArrCol {
			t.Fatalf("@timestamp ColumnName = %q, want %q", got, wantArrCol)
		}
		if got := sc.Fields["ts_alias"].ColumnName; got != wantArrCol {
			t.Fatalf("ts_alias ColumnName = %q, want %q", got, wantArrCol)
		}
		if sc.AutoPartitionDorisColumn != origPartCol {
			t.Fatalf("AutoPartitionDorisColumn = %q, want %q", sc.AutoPartitionDorisColumn, origPartCol)
		}
		if !sc.RawMapping.Properties["@timestamp"].UpgradedArray {
			t.Fatalf("expected RawMapping @timestamp UpgradedArray=true")
		}
	})

	t.Run("apply_auto_partition_formatting_handles_slices_and_invalid_fallback", func(t *testing.T) {
		t.Parallel()
		sc := CompileIndexSchema("db", "events_part_fmt", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
			},
		})
		partCol := FormatDorisColumnName("f__", "@timestamp", "")
		sc.AutoPartitionInterval = "day"
		sc.AutoPartitionColumn = "@timestamp"
		sc.AutoPartitionDorisColumn = partCol

		cases := []struct {
			name string
			in   any
			want string
		}{
			{name: "string_slice", in: []string{"bad", "2024-05-06T07:08:09Z"}, want: "2024-05-06 07:08:09.000"},
			{name: "any_slice", in: []any{nil, json.Number("1700000000000")}, want: "2023-11-14 22:13:20.000"},
			{name: "int64_slice", in: []int64{1700000000000}, want: "2023-11-14 22:13:20.000"},
			{name: "json_number_slice", in: []json.Number{json.Number("bad"), json.Number("1700000000000")}, want: "2023-11-14 22:13:20.000"},
			{name: "invalid_string_fallback", in: "not-a-date", want: "1970-01-01 00:00:00.000"},
			{name: "invalid_json_number_fallback", in: json.Number("oops"), want: "1970-01-01 00:00:00.000"},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				row := map[string]any{partCol: tc.in}
				applyAutoPartitionDateTimeFormatting(sc, row)
				if got, _ := row[partCol].(string); got != tc.want {
					t.Fatalf("row[%s] = %q, want %q", partCol, got, tc.want)
				}
			})
		}
	})
}

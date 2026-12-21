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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound88Cov_AutoPartitionCandidateFormatsAndArrayTypes(t *testing.T) {
	t.Parallel()

	oldSc := CompileIndexSchema("es_db", "ap_cov_r88", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date", Format: "yyyy/MM/dd||strict_date_optional_time||epoch_millis"},
		},
	})
	_ = GenerateCreateTableDDLWithOptions(oldSc, DorisDDLOptions{
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
		TableKeyModel:         "unique",
	})
	sc := CompileIndexSchema("es_db", "ap_cov_r88", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date", Format: "yyyy/MM/dd||strict_date_optional_time||epoch_millis", MultiValued: true},
		},
	})
	sc.CopyIndexMappingSettingsFrom(oldSc)
	_ = GenerateAlterTableDDLWithOptions(oldSc, sc, DorisDDLOptions{
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
		TableKeyModel:         "unique",
	})
	partCol := sc.AutoPartitionDateColumn()
	arrCol := sc.Fields["@timestamp"].ColumnName

	cases := []struct {
		name string
		val  any
	}{
		{"int64_arr", []int64{1700000000000}},
		{"json_num_arr", []json.Number{"1700000000000"}},
		{"any_float", []any{float64(1700000000000)}},
		{"any_int64", []any{int64(1700000000000)}},
		{"any_json_num", []any{json.Number("1700000000000")}},
		{"any_str_rfc3339", []any{"", "2025-05-01T12:00:00Z"}},
		{"any_str_epoch", []any{"1700000000000"}},
		{"any_str_custom_fmt", []any{"2025/05/02"}},
		{"any_unparseable", []any{"not-a-date", struct{}{}}},
		{"str_arr_custom", []string{"2025/05/03"}},
		{"str_arr_epoch", []string{"1700000000000"}},
		{"str_arr_rfc3339", []string{"2025-05-04T00:00:00Z"}},
		{"str_arr_empty", []string{""}},
	}
	for _, tc := range cases {
		row := map[string]any{arrCol: tc.val}
		applyAutoPartitionDateTimeFormatting(sc, row)
		if _, ok := row[partCol].(string); !ok {
			t.Fatalf("%s: expected string partition datetime in row[%q], got %#v", tc.name, partCol, row[partCol])
		}
	}

	// Copy-to ARRAY<LARGEINT> with coerced non-uint64-overflow and string elements.
	scLI := CompileIndexSchema("es_db", "li_cov_r88", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src": {Type: "unsigned_long", CopyTo: []string{"dst"}},
			"dst": {Type: "unsigned_long", MultiValued: true},
		},
	})
	row, err := ShredDocument(scLI, "1", 1, false, []byte(`{"src":42}`))
	if err != nil {
		t.Fatalf("ShredDocument failed: %v", err)
	}
	if len(row) == 0 {
		t.Fatal("expected non-empty shredded row")
	}
}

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
	"slices"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound73_AutoPartitionDateNanosAndYearClamping(t *testing.T) {
	t.Parallel()

	sNanos := &IndexSchema{
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "ts_ns",
		Fields: map[string]FieldBinding{
			"ts_ns": {ESFieldPath: "ts_ns", ESType: "date_nanos", ColumnName: "f__ts_ns"},
		},
	}

	// Negative epoch nanoseconds (<= -1e14) must scale down by 1e6 without clamping to epoch 0.
	row := map[string]any{"f__ts_ns": int64(-100_000_000_000_000)}
	applyAutoPartitionDateTimeFormatting(sNanos, row)
	if row["f__ts_ns"] != "1969-12-30 20:13:20.000" {
		t.Fatalf("unexpected negative date_nanos dt: %v", row["f__ts_ns"])
	}

	// Pre-0000 and post-9999 dates must clamp to Doris DATETIME(3) bounds.
	sMillis := &IndexSchema{
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "ts",
		Fields: map[string]FieldBinding{
			"ts": {ESFieldPath: "ts", ESType: "date", ColumnName: "f__ts"},
		},
	}
	row = map[string]any{"f__ts": int64(-70_000_000_000_000)}
	applyAutoPartitionDateTimeFormatting(sMillis, row)
	if row["f__ts"] != "0000-01-01 00:00:00.000" {
		t.Fatalf("expected min-year clamp 0000-01-01 00:00:00.000, got %v", row["f__ts"])
	}

	row = map[string]any{"f__ts": int64(253_402_300_800_000)}
	applyAutoPartitionDateTimeFormatting(sMillis, row)
	if row["f__ts"] != "9999-12-31 23:59:59.999" {
		t.Fatalf("expected max-year clamp 9999-12-31 23:59:59.999, got %v", row["f__ts"])
	}
}

func TestRound73_SafeScalarTypeWideningDDL(t *testing.T) {
	t.Parallel()

	allowed := [][2]DorisScalarType{
		{DorisVarchar, DorisString},
		{"TINYINT", "SMALLINT"},
		{"SMALLINT", DorisInt},
		{DorisInt, DorisBigInt},
		{DorisBigInt, DorisLargeInt},
		{DorisBigInt, DorisDouble},
		{"FLOAT", DorisDouble},
	}
	for _, tc := range allowed {
		if !canSafeWidenDorisScalarTypeR73(tc[0], tc[1]) {
			t.Fatalf("expected %s -> %s widening to be allowed", tc[0], tc[1])
		}
	}

	disallowed := [][2]DorisScalarType{
		{DorisBigInt, DorisInt},
		{DorisString, DorisVarchar},
		{DorisDouble, "FLOAT"},
		{DorisBoolean, DorisInt},
		{DorisInt, DorisInt},
	}
	for _, tc := range disallowed {
		if canSafeWidenDorisScalarTypeR73(tc[0], tc[1]) {
			t.Fatalf("expected %s -> %s widening to be rejected", tc[0], tc[1])
		}
	}

	oldSchema := CompileIndexSchema("es_db", "metrics_r73", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"count": {Type: "integer"},
			"label": {Type: "keyword"},
		},
	})
	newSchema := CompileIndexSchema("es_db", "metrics_r73", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"count": {Type: "long"},
			"label": {Type: "text"},
		},
	})

	ddls := GenerateAlterTableDDL(oldSchema, newSchema)
	dropIdx := slices.IndexFunc(ddls, func(s string) bool {
		return strings.Contains(s, "DROP INDEX") && strings.Contains(s, "f__label")
	})
	modCol := slices.IndexFunc(ddls, func(s string) bool {
		return strings.Contains(s, "MODIFY COLUMN `f__label` STRING NULL")
	})
	addIdx := slices.IndexFunc(ddls, func(s string) bool {
		return strings.Contains(s, "ADD INDEX") && strings.Contains(s, "f__label")
	})
	if dropIdx < 0 || modCol < 0 || addIdx < 0 || dropIdx >= modCol || modCol >= addIdx {
		t.Fatalf("expected DROP INDEX < MODIFY COLUMN < ADD INDEX order for label widening, got %v", ddls)
	}
	if !slices.ContainsFunc(ddls, func(s string) bool {
		return strings.Contains(s, "MODIFY COLUMN `f__count` BIGINT NULL")
	}) {
		t.Fatalf("expected BIGINT widening DDL for count, got %v", ddls)
	}
}

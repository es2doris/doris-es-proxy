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
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound88_AutoPartitionPreservedAfterScalarToArrayUpgrade(t *testing.T) {
	t.Parallel()

	oldSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "text"},
		},
	}
	oldSc := CompileIndexSchema("es_db", "logs_r88", oldSpec)
	ddl := GenerateCreateTableDDLWithOptions(oldSc, DorisDDLOptions{
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
		TableKeyModel:         "unique",
	})
	if !strings.Contains(ddl, "AUTO PARTITION BY RANGE") || !oldSc.HasAutoPartition() {
		t.Fatalf("expected AUTO PARTITION in initial DDL, got: %s", ddl)
	}
	origPartCol := oldSc.AutoPartitionDateColumn()
	if origPartCol == "" || origPartCol == "_indexed_at" {
		t.Fatalf("expected physical @timestamp partition col, got %q", origPartCol)
	}

	// Simulate scalar-to-array upgrade via merge + ALTER DDL (both UNIQUE and DUPLICATE KEY).
	newSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date", MultiValued: true},
			"msg":        {Type: "text"},
		},
	}
	newSc := CompileIndexSchema("es_db", "logs_r88", newSpec)
	newSc.CopyIndexMappingSettingsFrom(oldSc)
	stmts := GenerateAlterTableDDLWithOptions(oldSc, newSc, DorisDDLOptions{
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
		TableKeyModel:         "unique",
	})
	if len(stmts) == 0 {
		t.Fatalf("expected ALTER TABLE DDL for scalar-to-array upgrade")
	}
	if !newSc.HasAutoPartition() {
		t.Fatalf("expected HasAutoPartition() == true after scalar-to-array upgrade")
	}
	if got := newSc.AutoPartitionDateColumn(); got != origPartCol {
		t.Fatalf("expected AutoPartitionDateColumn()=%q after upgrade, got %q", origPartCol, got)
	}
	if newSc.Fields["@timestamp"].ColumnName == origPartCol {
		t.Fatalf("expected upgraded array field to move off physical partition column %q", origPartCol)
	}

	// Shred multi-valued @timestamp and verify physical partition column gets first parsed timestamp.
	doc := json.RawMessage(`{"@timestamp":["2025-03-14T15:09:26.123Z","2025-03-15T00:00:00.000Z"],"msg":"hello"}`)
	rowBytes, err := ShredDocumentWithNow(newSc, "doc1", 1, false, doc, time.Date(2025, 3, 14, 15, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ShredDocumentWithNow failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(rowBytes, &row); err != nil {
		t.Fatalf("unmarshal shredded row: %v", err)
	}
	if got := row[origPartCol]; got != "2025-03-14 15:09:26.123" {
		t.Fatalf("expected physical partition col %q to be 2025-03-14 15:09:26.123, got %#v", origPartCol, got)
	}

	// Empty array falls back to 1970-01-01 00:00:00.000.
	docEmpty := json.RawMessage(`{"@timestamp":[],"msg":"empty"}`)
	emptyRowBytes, err := ShredDocumentWithNow(newSc, "doc2", 1, false, docEmpty, time.Date(2025, 3, 14, 15, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ShredDocumentWithNow empty failed: %v", err)
	}
	var emptyRow map[string]any
	if err := json.Unmarshal(emptyRowBytes, &emptyRow); err != nil {
		t.Fatalf("unmarshal empty row: %v", err)
	}
	if got := emptyRow[origPartCol]; got != "1970-01-01 00:00:00.000" {
		t.Fatalf("expected default partition timestamp, got %#v", got)
	}

	// DUPLICATE KEY must NOT silently flip to _indexed_at after upgrade.
	dupSc := CompileIndexSchema("es_db", "logs_r88_dup", newSpec)
	dupSc.AutoPartitionInterval = "day"
	dupSc.AutoPartitionColumn = "@timestamp"
	dupSc.AutoPartitionDorisColumn = origPartCol
	dupSc.TableKeyModel = "duplicate"
	if got := dupSc.AutoPartitionDateColumn(); got != origPartCol {
		t.Fatalf("DUPLICATE KEY silently flipped partition column to %q instead of %q", got, origPartCol)
	}
}

func TestRound88_CopyToUnsignedLongLargeIntArray(t *testing.T) {
	t.Parallel()

	sc := CompileIndexSchema("es_db", "u64_copy_r88", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src_id":    {Type: "unsigned_long", CopyTo: []string{"target_id"}},
			"target_id": {Type: "unsigned_long"},
		},
	})
	tb, ok := sc.Fields["target_id"]
	if !ok {
		t.Fatalf("missing target_id binding")
	}
	if tb.Kind != StoragePromotedArray || tb.DorisType != DorisLargeIntArray {
		t.Fatalf("expected target_id to be StoragePromotedArray/ARRAY<LARGEINT>, got kind=%v dorisType=%q", tb.Kind, tb.DorisType)
	}
	ddl := GenerateCreateTableDDL(sc)
	if !strings.Contains(ddl, "`"+tb.ColumnName+"` ARRAY<LARGEINT>") {
		t.Fatalf("expected ARRAY<LARGEINT> in DDL, got:\n%s", ddl)
	}

	doc := json.RawMessage(`{"src_id":18446744073709551615,"target_id":[1,18446744073709551614]}`)
	rowBytes, err := ShredDocument(sc, "u1", 1, false, doc)
	if err != nil {
		t.Fatalf("ShredDocument failed: %v", err)
	}
	// Ensure JSON array contains unquoted integer literals (not quoted strings).
	rawStr := string(rowBytes)
	if strings.Contains(rawStr, `"18446744073709551615"`) || strings.Contains(rawStr, `"18446744073709551614"`) {
		t.Fatalf("expected unquoted JSON integers for ARRAY<LARGEINT>, got: %s", rawStr)
	}
	if !strings.Contains(rawStr, `18446744073709551615`) || !strings.Contains(rawStr, `18446744073709551614`) {
		t.Fatalf("expected large unsigned_long values in shredded row, got: %s", rawStr)
	}
}

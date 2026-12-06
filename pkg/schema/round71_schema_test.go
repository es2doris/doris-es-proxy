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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound71_AutoPartitionPinnedOnFinalizeAndPreservedAcrossEvolution(t *testing.T) {
	t.Parallel()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "keyword"},
		},
	}
	sc := CompileIndexSchema("es_db", "r71_ap_idx", spec)
	opts := DorisDDLOptions{
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
	}
	ddl := GenerateCreateTableDDLWithOptions(sc, opts)
	if !strings.Contains(ddl, "AUTO PARTITION BY RANGE (date_trunc(`f___40_timestamp`, 'day'))") {
		t.Fatalf("expected AUTO PARTITION BY RANGE on @timestamp, got:\n%s", ddl)
	}
	if !sc.LayoutFinalized || sc.AutoPartitionInterval != "day" || sc.AutoPartitionColumn != "@timestamp" {
		t.Fatalf("expected pinned AutoPartition metadata on finalized schema, got finalized=%v interval=%q col=%q",
			sc.LayoutFinalized, sc.AutoPartitionInterval, sc.AutoPartitionColumn)
	}

	evolved := CompileIndexSchema("es_db", "r71_ap_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "keyword"},
			"extra":      {Type: "keyword"},
		},
	})
	evolved.CopyIndexMappingSettingsFrom(sc)
	if evolved.AutoPartitionInterval != "day" || evolved.AutoPartitionColumn != "@timestamp" {
		t.Fatalf("expected AutoPartition metadata preserved across CopyIndexMappingSettingsFrom, got interval=%q col=%q",
			evolved.AutoPartitionInterval, evolved.AutoPartitionColumn)
	}

	// Global config flip should not mutate an already finalized partition column/interval.
	stmts := GenerateAlterTableDDLWithOptions(sc, evolved, DorisDDLOptions{
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "hour",
		AutoPartitionColumn:   "other_date",
	})
	for _, st := range stmts {
		if strings.Contains(st, "AUTO PARTITION") || strings.Contains(st, "other_date") {
			t.Fatalf("unexpected partition drift in ALTER statement: %s", st)
		}
	}
}

func TestRound71_DorisColumnNameFormattingAndCollisionDisambiguation(t *testing.T) {
	t.Parallel()
	// 1. Canonical short lowercase uncolliding names stay unchanged.
	if got := FormatDorisColumnName("f__", "title", ""); got != "f__title" {
		t.Fatalf("FormatDorisColumnName canonical mismatch: got %q", got)
	}
	if got := FormatDorisColumnName("f__", "@timestamp", ""); got != "f___40_timestamp" {
		t.Fatalf("FormatDorisColumnName @timestamp mismatch: got %q", got)
	}

	// 2. Long field names > 64 bytes truncate deterministically with an 8-hex hash suffix.
	longName := strings.Repeat("a", 80)
	shortCol := FormatDorisColumnName("f__", longName, "")
	if len(shortCol) > 64 || !strings.HasPrefix(shortCol, "f__") {
		t.Fatalf("expected <= 64 byte hashed column for long field, got len=%d %q", len(shortCol), shortCol)
	}
	if FormatDorisColumnName("f__", longName, "") != shortCol {
		t.Fatalf("expected deterministic hashing for %q", longName)
	}

	// 3. Case-insensitive and punctuation collisions get distinct <= 64 byte Doris column names,
	// while preserving the existing owner's column name during mapping evolution.
	s1 := CompileIndexSchema("es_db", "r71_coll", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"status_code": {Type: "integer"},
		},
	})
	origCol := s1.Fields["status_code"].ColumnName
	if origCol != "f__status_code" {
		t.Fatalf("expected uncolliding owner column f__status_code, got %q", origCol)
	}
	s2 := CompileIndexSchema("es_db", "r71_coll", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"status_code": {Type: "integer"},
			"Status_Code": {Type: "keyword"},
			"status-code": {Type: "keyword"},
		},
	})
	s2.CopyIndexMappingSettingsFrom(s1)
	if s2.Fields["status_code"].ColumnName != origCol {
		t.Fatalf("expected existing field owner to keep %q across evolution, got %q", origCol, s2.Fields["status_code"].ColumnName)
	}
	seenLower := map[string]string{}
	for _, fn := range []string{"status_code", "Status_Code", "status-code"} {
		col := s2.Fields[fn].ColumnName
		if len(col) == 0 || len(col) > 64 {
			t.Fatalf("invalid column length for %s: %q", fn, col)
		}
		lc := strings.ToLower(col)
		if prev, dup := seenLower[lc]; dup {
			t.Fatalf("case-insensitive collision between %q and %q: %q", prev, fn, col)
		}
		seenLower[lc] = fn
	}
}

func TestRound71_PrecomputedFlagsAndRoutingShredderAndGeoPointArray(t *testing.T) {
	t.Parallel()
	if !IsGeoPointLonLatArray([]any{12.5, 55.6}) {
		t.Fatalf("expected [lon, lat] float pair to be detected as geo_point array")
	}
	if IsGeoPointLonLatArray([]any{[]any{12.5, 55.6}, []any{13.0, 56.0}}) {
		t.Fatalf("expected multi-point nested array not to be classified as single lon/lat pair")
	}

	scNoCopy := CompileIndexSchema("es_db", "r71_flags", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tag":    {Type: "constant_keyword"},
			"status": {Type: "keyword"},
		},
	})
	if !scNoCopy.HasUnadoptedConstantKeyword {
		t.Fatalf("expected HasUnadoptedConstantKeyword=true when constant_keyword has no preset value")
	}
	if scNoCopy.HasCopyTo {
		t.Fatalf("expected HasCopyTo=false when no copy_to targets are declared")
	}

	now := time.UnixMilli(1700000000000).UTC()
	rowBytes, err := ShredDocumentWithOptions(scNoCopy, "doc1", 1, false, json.RawMessage(`{"tag":"prod","status":"ok"}`), now, "shardA")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(rowBytes, &row); err != nil {
		t.Fatalf("unmarshal shredded row: %v", err)
	}
	if row["_routing"] != "shardA" {
		t.Fatalf("expected _routing=\"shardA\", got %v", row["_routing"])
	}

	// CopyTo enabled schema properly propagates copy_to text.
	props := make(map[string]esast.FieldProperty, 12)
	for i := 0; i < 10; i++ {
		props[fmt.Sprintf("f%d", i)] = esast.FieldProperty{Type: "keyword", CopyTo: []string{"all_kw"}}
	}
	props["all_kw"] = esast.FieldProperty{Type: "text"}
	scCopy := CompileIndexSchema("es_db", "r71_copy", &esast.MappingSpec{Properties: props})
	if !scCopy.HasCopyTo {
		t.Fatalf("expected HasCopyTo=true when copy_to targets exist")
	}
	rowCopyBytes, err := ShredDocumentWithOptions(scCopy, "doc2", 1, false, json.RawMessage(`{"f0":"hello","f1":"world"}`), now, "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions copy_to failed: %v", err)
	}
	var rowCopy map[string]any
	if err := json.Unmarshal(rowCopyBytes, &rowCopy); err != nil {
		t.Fatalf("unmarshal copy_to row: %v", err)
	}
	if got, _ := rowCopy["f__all_kw"].(string); !strings.Contains(got, "hello") || !strings.Contains(got, "world") {
		t.Fatalf("expected copy_to destination populated, got %q", got)
	}
}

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

func TestRound80_DuplicateKeyIndexedAtPrefixAndDateNanos(t *testing.T) {
	t.Parallel()

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "text"},
		},
	}

	sc := CompileIndexSchema("es_db", "r80_dups", spec)
	sc.TableKeyModel = "duplicate"
	ddl := GenerateCreateTableDDLWithOptions(sc, DorisDDLOptions{
		ReplicationNum:        1,
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "day",
	})
	if !strings.Contains(ddl, "DUPLICATE KEY(`_id`, `f___40_timestamp`, `_indexed_at`)") {
		t.Fatalf("expected _indexed_at right in contiguous DUPLICATE KEY prefix, got:\n%s", ddl)
	}
	idIdx := strings.Index(ddl, "`_id` ")
	iaIdx := strings.Index(ddl, "`_indexed_at` ")
	tsColIdx := strings.Index(ddl, "`f___40_timestamp` ")
	msgIdx := strings.Index(ddl, "`f__msg` ")
	if idIdx < 0 || iaIdx < 0 || tsColIdx < 0 || msgIdx < 0 || iaIdx > msgIdx {
		t.Fatalf("expected _indexed_at placed before non-key value column f__msg, got:\n%s", ddl)
	}

	// Default non-auto-partition duplicate key index
	sc2 := CompileIndexSchema("es_db", "r80_dups_plain", spec)
	sc2.TableKeyModel = "duplicate"
	ddl2 := GenerateCreateTableDDLWithOptions(sc2, DorisDDLOptions{
		ReplicationNum: 1,
		TableKeyModel:  "duplicate",
	})
	if !strings.Contains(ddl2, "DUPLICATE KEY(`_id`, `_indexed_at`)") {
		t.Fatalf("expected DUPLICATE KEY(`_id`, `_indexed_at`), got:\n%s", ddl2)
	}
}

func TestRound80_DateNanosAutoPartitionColumnFormatting(t *testing.T) {
	t.Parallel()

	sc := CompileIndexSchema("es_db", "r80_nanos", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts_small": {Type: "date_nanos"},
			"ts_zero":  {Type: "date_nanos"},
			"ts_neg":   {Type: "date_nanos"},
		},
	})
	sc.AutoPartitionInterval = "day"
	sc.AutoPartitionColumn = "ts_small"
	// Re-compile DDL options or Shred with synthetic AutoPartitionColumn
	doc := json.RawMessage(`{"ts_small":"1970-01-01T00:00:01.000Z","ts_zero":0}`)
	rowBytes, err := ShredDocument(sc, "n1", 1, false, doc)
	if err != nil {
		t.Fatalf("ShredDocument failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rowBytes, &parsed); err != nil {
		t.Fatalf("unmarshal shredded row failed: %v", err)
	}
	smallCol := sc.Fields["ts_small"].ColumnName
	if got, _ := parsed[smallCol].(string); got != "1970-01-01 00:00:01.000" {
		t.Fatalf("expected auto-partition column for date_nanos 1s -> 1970-01-01 00:00:01.000, got %q (row=%s)", got, string(rowBytes))
	}
	zeroCol := sc.Fields["ts_zero"].ColumnName
	if got, ok := parsed[zeroCol].(float64); !ok || int64(got) != 0 {
		t.Fatalf("expected non-partition date_nanos zero -> 0, got %v (%T)", parsed[zeroCol], parsed[zeroCol])
	}
	if _, negErr := ShredDocument(sc, "n2", 1, false, json.RawMessage(`{"ts_neg":-1000}`)); negErr == nil || !strings.Contains(negErr.Error(), "before the epoch") {
		t.Fatalf("expected pre-epoch rejection for ts_neg=-1000, got %v", negErr)
	}
}

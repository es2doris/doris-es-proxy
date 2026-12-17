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
	"math"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound68AutoPartitionAndDuplicateKeyAndVectorANN(t *testing.T) {
	t.Parallel()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "text"},
			"vec_cos":    {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
			"vec_l2":     {Type: "dense_vector", Dims: 2, Similarity: "l2_norm"},
		},
	}
	sc := CompileIndexSchema("es_db", "logs_2026", spec)
	sc.TableKeyModel = "duplicate"
	sc.VectorANNActive = true
	sc.VectorNormalizeCosine = true

	// 1. AUTO PARTITION BY RANGE on @timestamp with DUPLICATE KEY prefix ordering.
	partOpts := DorisDDLOptions{
		TableKeyModel:         "duplicate",
		VectorANNMode:         "hnsw",
		AutoPartitionInterval: "day",
	}
	if !partOpts.ANNEnabled() {
		t.Fatalf("expected ANNEnabled() true for duplicate + hnsw")
	}
	ddl := GenerateCreateTableDDLWithOptions(sc, partOpts)
	if !strings.Contains(ddl, "DUPLICATE KEY(`_id`, `f___40_timestamp`, `_indexed_at`)") {
		t.Fatalf("expected composite DUPLICATE KEY prefix in DDL:\n%s", ddl)
	}
	if !strings.Contains(ddl, "AUTO PARTITION BY RANGE (date_trunc(`f___40_timestamp`, 'day')) ()") {
		t.Fatalf("expected AUTO PARTITION BY RANGE on @timestamp in DDL:\n%s", ddl)
	}
	// Verify partition column comes before `_version` (contiguous KEY prefix rule).
	if strings.Index(ddl, "`f___40_timestamp`") > strings.Index(ddl, "`_version`") {
		t.Fatalf("expected key column f___40_timestamp before _version in DDL:\n%s", ddl)
	}

	// 2. Fallback to `_indexed_at` when `@timestamp` is absent on data stream / logsdb / empty column.
	scNoTS := CompileIndexSchema("es_db", ".ds-logs-000001", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}},
	})
	ddlDS := GenerateCreateTableDDLWithOptions(scNoTS, DorisDDLOptions{AutoPartitionInterval: "hour"})
	if !strings.Contains(ddlDS, "UNIQUE KEY(`_id`, `_indexed_at`)") ||
		!strings.Contains(ddlDS, "AUTO PARTITION BY RANGE (date_trunc(`_indexed_at`, 'hour')) ()") {
		t.Fatalf("expected fallback _indexed_at partition DDL for data stream:\n%s", ddlDS)
	}
	if strings.Index(ddlDS, "`_indexed_at`") > strings.Index(ddlDS, "`_version`") {
		t.Fatalf("expected key column _indexed_at before _version in DDL:\n%s", ddlDS)
	}

	// 3. ShredDocument: DUPLICATE KEY omits __DORIS_DELETE_SIGN__, partial docs get zero vector fallback,
	// and cosine vector is L2-normalized while _source stays verbatim.
	partialRaw := []byte(`{"@timestamp":"2026-11-27T00:00:00Z","msg":"hello","vec_cos":[3.0,4.0,0.0]}`)
	shredded, err := ShredDocument(sc, "doc1", 1, false, partialRaw)
	if err != nil {
		t.Fatalf("ShredDocument partial ANN doc failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(shredded, &row); err != nil {
		t.Fatalf("unmarshal shredded row failed: %v", err)
	}
	if _, hasDel := row["__DORIS_DELETE_SIGN__"]; hasDel {
		t.Fatalf("did not expect __DORIS_DELETE_SIGN__ for DUPLICATE KEY table row")
	}
	l2Fallback, okL2 := row["f__vec_l2"].([]any)
	if !okL2 || len(l2Fallback) != 2 {
		t.Fatalf("expected 2-dim zero fallback for omitted NOT NULL ANN column, got %#v", row["f__vec_l2"])
	}
	cosNorm, okCos := row["f__vec_cos"].([]any)
	if !okCos || len(cosNorm) != 3 {
		t.Fatalf("expected 3-dim normalized cosine vector, got %#v", row["f__vec_cos"])
	}
	v0, _ := cosNorm[0].(float64)
	v1, _ := cosNorm[1].(float64)
	if math.Abs(v0-0.6) > 1e-6 || math.Abs(v1-0.8) > 1e-6 {
		t.Fatalf("expected L2-normalized cosine vector [0.6, 0.8, 0], got [%v, %v]", v0, v1)
	}

	// 4. CopyIndexMappingSettingsFrom propagates TableKeyModel / ANN / AutoPartition fields.
	if sc.AutoPartitionInterval != "day" || sc.AutoPartitionColumn != "@timestamp" {
		t.Fatalf("expected finalized AutoPartition (day, @timestamp), got (%q, %q)", sc.AutoPartitionInterval, sc.AutoPartitionColumn)
	}
	if scNoTS.AutoPartitionInterval != "hour" || scNoTS.AutoPartitionColumn != "_indexed_at" {
		t.Fatalf("expected finalized fallback AutoPartition (hour, _indexed_at), got (%q, %q)", scNoTS.AutoPartitionInterval, scNoTS.AutoPartitionColumn)
	}
	dst := CompileIndexSchema("es_db", "logs_copy", nil)
	dst.CopyIndexMappingSettingsFrom(sc)
	dst.AutoPartitionInterval = ""
	dst.AutoPartitionColumn = ""
	src2 := &IndexSchema{
		TableKeyModel:         "duplicate",
		VectorANNActive:       true,
		VectorNormalizeCosine: true,
		AutoPartitionInterval: "month",
		AutoPartitionColumn:   "_indexed_at",
	}
	dst.CopyIndexMappingSettingsFrom(src2)
	if dst.AutoPartitionInterval != "month" || dst.AutoPartitionColumn != "_indexed_at" || !dst.VectorNormalizeCosine {
		t.Fatalf("CopyIndexMappingSettingsFrom did not propagate Round-68 schema fields: %+v", dst)
	}
}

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

func TestRound70_AutoPartitionHelpers_And_AlterVectorDDL(t *testing.T) {
	t.Parallel()

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "keyword"},
			"vec_create": {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
		},
	}
	sc := CompileIndexSchema("es_db", "r70_ddl_idx", spec)
	sc.TableKeyModel = "duplicate"
	sc.VectorANNActive = true
	sc.VectorNormalizeCosine = true
	sc.VectorANNMode = "hnsw"
	sc.AutoPartitionInterval = "day"
	sc.AutoPartitionColumn = "@timestamp"

	if !sc.HasAutoPartition() {
		t.Fatalf("expected HasAutoPartition() true")
	}
	if got := sc.AutoPartitionDateColumn(); got != "f___40_timestamp" {
		t.Fatalf("expected AutoPartitionDateColumn=f___40_timestamp, got %q", got)
	}

	opts := DorisDDLOptions{
		ReplicationNum:        1,
		TableKeyModel:         "duplicate",
		VectorANNMode:         "hnsw",
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
	}
	createDDL := GenerateCreateTableDDLWithOptions(sc, opts)
	if !strings.Contains(createDDL, "USING ANN") || !strings.Contains(createDDL, "AUTO PARTITION BY RANGE") {
		t.Fatalf("expected CREATE TABLE DDL to include USING ANN and AUTO PARTITION:\n%s", createDDL)
	}
	if !sc.LayoutFinalized {
		t.Fatalf("expected GenerateCreateTableDDLWithOptions to mark LayoutFinalized=true")
	}
	if !sc.VectorANNColumns["f__vec_create"] {
		t.Fatalf("expected VectorANNColumns to record f__vec_create, got %+v", sc.VectorANNColumns)
	}

	// Schema configured on `_indexed_at` must return HasAutoPartition() == true and AutoPartitionDateColumn() == "".
	scIdxAt := CompileIndexSchema("es_db", "r70_idxat", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}},
	})
	scIdxAt.TableKeyModel = "duplicate"
	scIdxAt.AutoPartitionInterval = "hour"
	scIdxAt.AutoPartitionColumn = "_indexed_at"
	if !scIdxAt.HasAutoPartition() {
		t.Fatalf("expected _indexed_at schema HasAutoPartition() true")
	}
	if got := scIdxAt.AutoPartitionDateColumn(); got != "" {
		t.Fatalf("expected empty AutoPartitionDateColumn for _indexed_at partition, got %q", got)
	}

	// Dynamically adding another dense_vector via PUT _mapping must produce nullable ARRAY<FLOAT> NULL without USING ANN.
	newSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "keyword"},
			"vec_create": {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
			"vec_alter":  {Type: "dense_vector", Dims: 4, Similarity: "l2_norm"},
		},
	}
	scNew := CompileIndexSchema("es_db", "r70_ddl_idx", newSpec)
	scNew.CopyIndexMappingSettingsFrom(sc)
	if !scNew.LayoutFinalized || !scNew.VectorANNColumns["f__vec_create"] || scNew.VectorANNColumns["f__vec_alter"] {
		t.Fatalf("CopyIndexMappingSettingsFrom failed to preserve LayoutFinalized/VectorANNColumns: %+v", scNew)
	}
	cloned := scNew.CloneIndexSchema()
	if !cloned.LayoutFinalized || !cloned.VectorANNColumns["f__vec_create"] || cloned.VectorANNColumns["f__vec_alter"] {
		t.Fatalf("CloneIndexSchema failed to preserve LayoutFinalized/VectorANNColumns: %+v", cloned)
	}
	cloned.VectorANNColumns["mutated"] = true
	if scNew.VectorANNColumns["mutated"] {
		t.Fatalf("expected CloneIndexSchema to deep-clone VectorANNColumns")
	}

	alterStmts := GenerateAlterTableDDLWithOptions(sc, scNew, opts)
	joinedAlter := strings.Join(alterStmts, "\n")
	if !strings.Contains(joinedAlter, "ADD COLUMN `f__vec_alter` ARRAY<FLOAT> NULL;") {
		t.Fatalf("expected nullable ARRAY<FLOAT> NULL on ALTER TABLE ADD COLUMN, got:\n%s", joinedAlter)
	}
	if strings.Contains(joinedAlter, "USING ANN") || strings.Contains(joinedAlter, "NOT NULL") {
		t.Fatalf("ALTER TABLE must not emit NOT NULL or USING ANN for vector columns, got:\n%s", joinedAlter)
	}

	// ShredDocument supplies zero-vector fallback ONLY for CREATE-time ANN columns, NOT ALTER-added nullable vector columns.
	shredded, err := ShredDocument(scNew, "d1", 1, false, []byte(`{"msg":"only msg"}`))
	if err != nil {
		t.Fatalf("ShredDocument failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(shredded, &row); err != nil {
		t.Fatalf("unmarshal shredded row failed: %v", err)
	}
	if _, hasCreateVec := row["f__vec_create"]; !hasCreateVec {
		t.Fatalf("expected zero-vector fallback on CREATE-time ANN column f__vec_create")
	}
	if _, hasAlterVec := row["f__vec_alter"]; hasAlterVec {
		t.Fatalf("did NOT expect zero-vector fallback on ALTER-added nullable vector column f__vec_alter, got %#v", row["f__vec_alter"])
	}

	// Finalized legacy schema (non-duplicate, non-ANN) must NOT be overwritten when CopyIndexMappingSettingsFrom runs.
	oldLegacy := CompileIndexSchema("es_db", "r70_legacy", spec)
	oldLegacy.LayoutFinalized = true
	oldLegacy.TableKeyModel = "unique"
	oldLegacy.VectorANNActive = false
	updatedLegacy := CompileIndexSchema("es_db", "r70_legacy", newSpec)
	updatedLegacy.TableKeyModel = "duplicate"
	updatedLegacy.VectorANNActive = true
	updatedLegacy.CopyIndexMappingSettingsFrom(oldLegacy)
	if updatedLegacy.TableKeyModel != "unique" || updatedLegacy.VectorANNActive {
		t.Fatalf("expected finalized oldLegacy settings to win, got model=%q ann=%v", updatedLegacy.TableKeyModel, updatedLegacy.VectorANNActive)
	}
}

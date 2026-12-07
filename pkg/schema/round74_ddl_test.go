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
)

func TestRound74_DDL_AlterPromotedScalarGuard_DropIndexIfExists_And_FloatNoBKD(t *testing.T) {
	t.Parallel()

	oldSchema := &IndexSchema{
		DorisDB:    "es_db",
		DorisTable: "r74_tbl",
		Fields: map[string]FieldBinding{
			"cnt": {
				ESFieldPath: "cnt",
				ESType:      "integer",
				ColumnName:  "f__cnt",
				DorisType:   DorisInt,
				Kind:        StoragePromotedScalar,
			},
			"dyn_num": {
				ESFieldPath: "dyn_num",
				ESType:      "integer",
				ColumnName:  "f__dyn_num",
				DorisType:   DorisInt,
				Kind:        StorageDynamicVariant,
			},
			"flt": {
				ESFieldPath: "flt",
				ESType:      "float",
				ColumnName:  "f__flt",
				DorisType:   "FLOAT",
				Kind:        StoragePromotedScalar,
			},
		},
	}
	newSchema := &IndexSchema{
		DorisDB:    "es_db",
		DorisTable: "r74_tbl",
		Fields: map[string]FieldBinding{
			"cnt": {
				ESFieldPath: "cnt",
				ESType:      "long",
				ColumnName:  "f__cnt",
				DorisType:   DorisBigInt,
				Kind:        StoragePromotedScalar,
			},
			"dyn_num": {
				ESFieldPath: "dyn_num",
				ESType:      "long",
				ColumnName:  "f__dyn_num",
				DorisType:   DorisBigInt,
				Kind:        StoragePromotedScalar,
			},
			"flt": {
				ESFieldPath: "flt",
				ESType:      "double",
				ColumnName:  "f__flt",
				DorisType:   DorisDouble,
				Kind:        StoragePromotedScalar,
			},
		},
	}

	// Verify FLOAT never generates a BKD inverted index.
	colDef, idxDef := buildColumnAndIndexDDLWithOptionsInternal(oldSchema.Fields["flt"], DorisDDLOptions{}, true)
	if !strings.Contains(colDef, "`f__flt` FLOAT NULL") || idxDef != "" {
		t.Fatalf("expected FLOAT column without inverted index, got colDef=%q idxDef=%q", colDef, idxDef)
	}

	stmts := GenerateAlterTableDDLWithOptions(oldSchema, newSchema, DorisDDLOptions{})
	joined := strings.Join(stmts, "\n")
	if !strings.Contains(joined, "DROP INDEX IF EXISTS `idx_f__cnt` ON `es_db`.`r74_tbl`;") {
		t.Fatalf("expected DROP INDEX IF EXISTS for widened promoted scalar, got:\n%s", joined)
	}
	if !strings.Contains(joined, "MODIFY COLUMN `f__cnt` BIGINT NULL;") {
		t.Fatalf("expected MODIFY COLUMN BIGINT for promoted scalar widening, got:\n%s", joined)
	}
	if strings.Contains(joined, "MODIFY COLUMN `f__dyn_num`") {
		t.Fatalf("expected non-promoted StorageVariant column NOT to emit MODIFY COLUMN widening, got:\n%s", joined)
	}
	if !slices.ContainsFunc(stmts, func(s string) bool { return strings.Contains(s, "ADD INDEX `idx_f__cnt`") }) {
		t.Fatalf("expected recreated inverted index on widened promoted scalar, got:\n%s", joined)
	}
	if strings.Contains(joined, "idx_f__flt") {
		t.Fatalf("expected no inverted index DDL on FLOAT->DOUBLE column, got:\n%s", joined)
	}
}

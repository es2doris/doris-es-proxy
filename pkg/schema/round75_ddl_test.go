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

func TestRound75_DDL_StandaloneDropIndexOnTable(t *testing.T) {
	t.Parallel()

	oldSchema := &IndexSchema{
		IndexName:  "r75_ddl_idx",
		DorisDB:    "es_db",
		DorisTable: "es_r75_ddl_idx",
		Fields: map[string]FieldBinding{
			"code": {
				ESFieldPath: "code",
				ESType:      "integer",
				ColumnName:  "f__code",
				DorisType:   DorisInt,
				Kind:        StoragePromotedScalar,
			},
		},
	}
	newSchema := &IndexSchema{
		IndexName:  "r75_ddl_idx",
		DorisDB:    "es_db",
		DorisTable: "es_r75_ddl_idx",
		Fields: map[string]FieldBinding{
			"code": {
				ESFieldPath: "code",
				ESType:      "long",
				ColumnName:  "f__code",
				DorisType:   DorisBigInt,
				Kind:        StoragePromotedScalar,
			},
		},
	}

	stmts := GenerateAlterTableDDLWithOptions(oldSchema, newSchema, DorisDDLOptions{})
	expectedDrop := "DROP INDEX IF EXISTS `idx_f__code` ON `es_db`.`es_r75_ddl_idx`;"
	if !slices.Contains(stmts, expectedDrop) {
		t.Fatalf("expected standalone %q, got:\n%s", expectedDrop, strings.Join(stmts, "\n"))
	}
	for _, st := range stmts {
		if strings.Contains(st, "ALTER TABLE") && strings.Contains(st, "DROP INDEX") {
			t.Fatalf("unexpected non-Doris-4.x ALTER TABLE ... DROP INDEX statement: %s", st)
		}
	}
}

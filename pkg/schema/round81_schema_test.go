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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func boolPtrR81Schema(v bool) *bool { return &v }

func TestRound81_AlterDDLBuildIndexOrdering(t *testing.T) {
	t.Parallel()

	oldSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"code":   {Type: "keyword", Index: boolPtrR81Schema(false)},
			"count":  {Type: "integer"},
			"status": {Type: "keyword"},
		},
	}
	newSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"code":   {Type: "keyword", Index: boolPtrR81Schema(true)},
			"count":  {Type: "long"},
			"status": {Type: "text"},
			"added":  {Type: "keyword"},
		},
	}
	oldSc := CompileIndexSchema("es_db", "r81_ddl", oldSpec)
	newSc := CompileIndexSchema("es_db", "r81_ddl", newSpec)
	// Force widening on code/count (index: false->true, integer->long -> BIGINT).
	bCode := newSc.Fields["code"]
	bCode.NotIndexed = false
	newSc.Fields["code"] = bCode

	stmts := GenerateAlterTableDDLWithOptions(oldSc, newSc, DorisDDLOptions{})
	joined := strings.Join(stmts, "\n")
	if !strings.Contains(joined, "BUILD INDEX `idx_f__code` ON `es_db`.`r81_ddl`;") {
		t.Fatalf("expected BUILD INDEX for newly enabled index on code, got:\n%s", joined)
	}
	if !strings.Contains(joined, "BUILD INDEX `idx_f__count` ON `es_db`.`r81_ddl`;") {
		t.Fatalf("expected BUILD INDEX after widened count column ADD INDEX, got:\n%s", joined)
	}

	// Verify strict ordering: column DDL before ADD INDEX, and BUILD INDEX strictly after ADD INDEX.
	lastAddIdx := -1
	firstBuildIdx := len(stmts)
	for i, s := range stmts {
		up := strings.ToUpper(strings.TrimSpace(s))
		if strings.Contains(up, " ADD INDEX ") {
			lastAddIdx = i
		}
		if strings.HasPrefix(up, "BUILD INDEX ") && i < firstBuildIdx {
			firstBuildIdx = i
		}
	}
	if lastAddIdx < 0 || firstBuildIdx <= lastAddIdx {
		t.Fatalf("expected all BUILD INDEX statements after ADD INDEX, lastAddIdx=%d firstBuildIdx=%d:\n%s", lastAddIdx, firstBuildIdx, joined)
	}
}

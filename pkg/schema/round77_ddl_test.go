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

func TestRound77_DDL_UntokenizedNonTextAndCasePreservingDB(t *testing.T) {
	t.Parallel()

	if got := EscapeDorisDatabaseIdent("ProdES"); got != "ProdES" {
		t.Fatalf("expected case-preserving EscapeDorisDatabaseIdent(\"ProdES\") == \"ProdES\", got %q", got)
	}
	if got := EscapeDorisDatabaseIdent("  Prod`ES\x00  "); got != "Prod``ES" {
		t.Fatalf("expected backtick escaping and NUL stripping, got %q", got)
	}

	var m esast.MappingSpec
	if err := json.Unmarshal([]byte(`{
		"properties": {
			"loc": {"type": "geo_point"},
			"widened_kw": {"type": "keyword"},
			"body": {"type": "text", "analyzer": "standard"}
		}
	}`), &m); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	sc := CompileIndexSchema("ProdES", "idx_r77", &m)
	b := sc.Fields["widened_kw"]
	b.DorisType = DorisString
	sc.Fields["widened_kw"] = b

	ddl := GenerateCreateTableDDL(sc)
	if !strings.Contains(ddl, "INDEX `idx_f__widened_kw` (`f__widened_kw`) USING INVERTED\n") {
		t.Fatalf("expected untokenized inverted index on widened keyword STRING column, got DDL:\n%s", ddl)
	}
	if strings.Contains(ddl, "idx_f__widened_kw` (`f__widened_kw`) USING INVERTED PROPERTIES(\"parser\"") {
		t.Fatalf("keyword STRING column must not get tokenized parser properties, got DDL:\n%s", ddl)
	}
	if strings.Contains(ddl, "idx_f__loc` (`f__loc`) USING INVERTED PROPERTIES(\"parser\"") {
		t.Fatalf("geo_point column must not get tokenized parser properties, got DDL:\n%s", ddl)
	}
	if !strings.Contains(ddl, "INDEX `idx_f__body` (`f__body`) USING INVERTED PROPERTIES(\"parser\" = \"standard\"") {
		t.Fatalf("expected text column to retain tokenized inverted index parser properties, got DDL:\n%s", ddl)
	}
}

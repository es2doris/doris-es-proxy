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

func assertSafeDDLR83(t *testing.T, label, ddl string) {
	t.Helper()
	if strings.ContainsRune(ddl, 0) {
		t.Fatalf("%s contains NUL byte: %q", label, ddl)
	}
	inBacktick := false
	inSingle := false
	var unquoted strings.Builder
	for i := 0; i < len(ddl); i++ {
		c := ddl[i]
		if inBacktick {
			if c == '`' {
				if i+1 < len(ddl) && ddl[i+1] == '`' {
					i++
					continue
				}
				inBacktick = false
			}
			continue
		}
		if inSingle {
			if c == '\\' && i+1 < len(ddl) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(ddl) && ddl[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '`':
			inBacktick = true
		case '\'':
			inSingle = true
		default:
			unquoted.WriteByte(c)
		}
	}
	if inBacktick {
		t.Fatalf("%s has unbalanced backticks: %q", label, ddl)
	}
	if inSingle {
		t.Fatalf("%s has unbalanced single quotes: %q", label, ddl)
	}
	if strings.Contains(strings.ToUpper(unquoted.String()), "; DROP") {
		t.Fatalf("%s contains unquoted '; DROP': %q", label, ddl)
	}
}

func assertSafeDBIdentR83(t *testing.T, escaped string) {
	t.Helper()
	if strings.ContainsRune(escaped, 0) {
		t.Fatalf("EscapeDorisDatabaseIdent contains NUL byte: %q", escaped)
	}
	for i := 0; i < len(escaped); i++ {
		if escaped[i] == '`' {
			if i+1 >= len(escaped) || escaped[i+1] != '`' {
				t.Fatalf("EscapeDorisDatabaseIdent contains unescaped backtick: %q", escaped)
			}
			i++
		}
	}
	assertSafeDDLR83(t, "EscapeDorisDatabaseIdent(quoted)", "`"+escaped+"`")
}

func FuzzRound83_SchemaEvolutionAndAlterDDLInjection(f *testing.F) {
	f.Add("idx-1", "field_a", "keyword", "val1")
	f.Add("idx`; DROP TABLE x;--", "a`b;c", "long", "123")
	f.Add("logs", "@timestamp", "date", "2026-01-01T00:00:00Z")
	f.Add("unicode_idx", "title", "text", "héllo 世界 🌍 café")
	f.Fuzz(func(t *testing.T, idxName, fieldName, fieldType, sampleVal string) {
		if len(idxName) > 64 {
			idxName = idxName[:64]
		}
		if len(fieldName) > 64 {
			fieldName = fieldName[:64]
		}
		if len(fieldType) > 32 {
			fieldType = fieldType[:32]
		}
		if len(sampleVal) > 128 {
			sampleVal = sampleVal[:128]
		}
		sc := CompileIndexSchema("es_fuzz", idxName, &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"base": {Type: "keyword", IgnoreAbove: 16},
				"txt":  {Type: "text"},
			},
		})
		createDDL := GenerateCreateTableDDL(sc)
		assertSafeDDLR83(t, "GenerateCreateTableDDL", createDDL)
		escapedDB := EscapeDorisDatabaseIdent(idxName)
		assertSafeDBIdentR83(t, escapedDB)
		_ = SanitizeDorisIdentifier(fieldName)
		_, _ = ShredDocument(sc, "id1", 1, false, []byte(`{"base":"ok","txt":"hello"}`))
		if b, err := json.Marshal(map[string]any{"base": sampleVal, "txt": sampleVal}); err == nil {
			_, _ = ShredDocument(sc, "id2", 2, false, b)
		}

		if fieldName != "" {
			var docVal any = sampleVal
			switch fieldType {
			case "long", "integer":
				docVal = int64(len(sampleVal))
			case "double", "float":
				docVal = float64(len(sampleVal)) + 0.5
			case "boolean":
				docVal = len(sampleVal)%2 == 0
			case "date":
				docVal = "2026-01-01T00:00:00Z"
			}
			rawDoc, err := json.Marshal(map[string]any{
				"base":    "ok",
				fieldName: docVal,
			})
			if err == nil {
				inferred := InferMappingFromSampleDocsForSchema(sc, []json.RawMessage{rawDoc})
				if inferred != nil && len(inferred.Properties) > 0 {
					sc2 := CompileIndexSchema("es_fuzz", idxName, inferred)
					opts := DorisDDLOptions{TableKeyModel: "unique"}
					if fieldType == "dense_vector" {
						opts.VectorANNMode = "hnsw"
						opts.AllowUniqueKeyANN = true
					}
					for _, stmt := range GenerateAlterTableDDLWithOptions(sc, sc2, opts) {
						assertSafeDDLR83(t, "GenerateAlterTableDDLWithOptions", stmt)
					}
				}
			}
		}
	})
}

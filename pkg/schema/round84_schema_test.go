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

func TestRound84_Schema_PerIndexTableKeyModelANNAndShredder(t *testing.T) {
	t.Parallel()
	var m esast.MappingSpec
	if err := json.Unmarshal([]byte(`{"properties":{"emb":{"type":"dense_vector","dims":4},"title":{"type":"text"}}}`), &m); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	sc := CompileIndexSchema("es_db", "r84_vec", &m)
	sc.TableKeyModel = "duplicate"

	// opts.TableKeyModel empty, per-index TableKeyModel="duplicate" must still emit USING ANN.
	ddl := GenerateCreateTableDDLWithOptions(sc, DorisDDLOptions{
		VectorANNMode:     "hnsw",
		AllowUniqueKeyANN: false,
	})
	if !strings.Contains(ddl, "DUPLICATE KEY") {
		t.Fatalf("expected DUPLICATE KEY in DDL:\n%s", ddl)
	}
	if !strings.Contains(ddl, "USING ANN") {
		t.Fatalf("expected USING ANN when per-index TableKeyModel=duplicate:\n%s", ddl)
	}

	// Shredder fast path with no ignored fields should succeed cleanly without allocating ignoredSeen.
	row, err := ShredDocument(sc, "d1", 1, false, json.RawMessage(`{"title":"hello","extra":{"a":1}}`))
	if err != nil {
		t.Fatalf("ShredDocument: %v", err)
	}
	if !strings.Contains(string(row), `"extra"`) {
		t.Fatalf("expected dynamic extra field in shredded row: %s", string(row))
	}
}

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

func BenchmarkShredDocument_50Fields_NoCopyTo(b *testing.B) {
	props := make(map[string]esast.FieldProperty, 50)
	var docParts []string
	for i := 0; i < 50; i++ {
		name := fmt.Sprintf("field_%02d", i)
		switch i % 4 {
		case 0:
			props[name] = esast.FieldProperty{Type: "keyword"}
			docParts = append(docParts, fmt.Sprintf(`"%s":"val_%d"`, name, i))
		case 1:
			props[name] = esast.FieldProperty{Type: "long"}
			docParts = append(docParts, fmt.Sprintf(`"%s":%d`, name, i*100))
		case 2:
			props[name] = esast.FieldProperty{Type: "double"}
			docParts = append(docParts, fmt.Sprintf(`"%s":%d.25`, name, i))
		default:
			props[name] = esast.FieldProperty{Type: "boolean"}
			docParts = append(docParts, fmt.Sprintf(`"%s":true`, name))
		}
	}
	sc := CompileIndexSchema("es_db", "bench_shred_50", &esast.MappingSpec{Properties: props})
	rawDoc := json.RawMessage("{" + strings.Join(docParts, ",") + "}")
	now := time.UnixMilli(1700000000000).UTC()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		row, err := ShredDocumentWithOptions(sc, "id_1", 1, false, rawDoc, now, "r1")
		if err != nil || len(row) == 0 {
			b.Fatalf("shred failed: %v", err)
		}
	}
}

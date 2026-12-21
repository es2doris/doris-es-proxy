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

// TestRound87_ShredderFlattenedIgnoreAbove verifies Round 87 P2-4: parent
// flattened field ignore_above propagates into unmapped child keys in _all_text.
func TestRound87_ShredderFlattenedIgnoreAbove(t *testing.T) {
	t.Parallel()

	sc := CompileIndexSchema("es_compat", "r87_flat", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"meta": {Type: "flattened", IgnoreAbove: 5},
		},
	})
	doc := map[string]any{
		"meta": map[string]any{
			"short": "ok",
			"long":  "toolongvalue",
		},
	}
	var sb strings.Builder
	collectAllTextWithSchemaIgnoreAbove(doc, sc, nil, 0, &sb)
	got := sb.String()
	if !strings.Contains(got, "ok") || strings.Contains(got, "toolongvalue") {
		t.Fatalf("expected parent flattened ignore_above=5 to include 'ok' and exclude 'toolongvalue', got %q", got)
	}
}

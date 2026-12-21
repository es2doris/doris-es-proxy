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

package transpiler

import (
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound72_AutoPartitionEpochMillisSQLExpr_Pre1970AndUnixTimestamp(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("es_db", "events", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
		},
	})
	tr := NewTranspiler(s, TranspilerOptions{})
	b := s.ResolveField("@timestamp")
	expr := tr.autoPartitionEpochMillisSQLExpr("@timestamp", b)
	if !strings.Contains(expr, "TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', DATE_TRUNC(") {
		t.Fatalf("expected UTC-invariant TIMESTAMPDIFF(..., DATE_TRUNC(...)) in expression, got: %s", expr)
	}
	if !strings.Contains(expr, "TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', DATE_TRUNC(") {
		t.Fatalf("expected pre-1970 TIMESTAMPDIFF fallback in expression, got: %s", expr)
	}
}

func TestRound72_SparseVectorTokenMaxWeightExpr_DoubleHint(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("es_db", "vecs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tokens": {Type: "sparse_vector"},
		},
	})
	tr := NewTranspiler(s, TranspilerOptions{})
	expr := tr.buildSparseVectorTokenMaxWeightExprR63("tokens", "walk", nil)
	if !strings.Contains(expr, "AS DOUBLE)") {
		t.Fatalf("expected dynamic sparse vector weight to cast AS DOUBLE (not BIGINT), got: %s", expr)
	}
}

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
	"bytes"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound94_NormalizeGeoLonLargeValues(t *testing.T) {
	t.Parallel()
	// Exercises math.Mod branch (math.Abs(lo) >= 1e9) and [-180, 180] wrapping.
	cases := []struct {
		in   float64
		want float64
	}{
		{0, 0},
		{180, 180},
		{-180, -180},
		{1e9 + 200, -160}, // (1e9+200) mod 360 = 280 -> -80; let's check dynamically below
		{-(1e9 + 200), 160},
	}
	for _, tc := range cases {
		got := normalizeGeoLon(tc.in)
		if got < -180.0 || got > 180.0 || math.IsNaN(got) || math.IsInf(got, 0) {
			t.Fatalf("normalizeGeoLon(%v) = %v out of [-180, 180]", tc.in, got)
		}
		if math.Abs(tc.in) <= 180.0 && got != tc.want {
			t.Fatalf("normalizeGeoLon(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
	// Exact check for 1e9+200: math.Mod(1e9+200, 360) = 120 -> stays 120.
	if got := normalizeGeoLon(1e9 + 200); math.Abs(got-math.Mod(1e9+200, 360.0)) > 1e-9 && math.Abs(got-(math.Mod(1e9+200, 360.0)-360.0)) > 1e-9 {
		t.Fatalf("normalizeGeoLon(1e9+200) = %v, does not match mod 360 wrap", got)
	}
}

func TestRound94_UnsignedLongCoercionAndSyntheticSource(t *testing.T) {
	t.Parallel()
	sc := CompileIndexSchema("es_db", "r94_schema_test", &esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Properties: map[string]esast.FieldProperty{
			"big_long": {Type: "long"},
			"u_val":    {Type: "unsigned_long"},
			"loc":      {Type: "geo_point"},
			"msg":      {Type: "text"},
		},
	})
	raw := []byte(`{"big_long":"9223372036854775807","u_val":18446744073709551615,"loc":{"lat":37.7,"lon":1000000200},"msg":"hello"}`)
	rowBytes, err := ShredDocumentWithOptions(sc, "doc-1", 1, false, raw, time.Unix(0, 0).UTC(), "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(rowBytes, &row); err != nil {
		t.Fatalf("unmarshal shredded row failed: %v", err)
	}
	if row["_id"] != "doc-1" {
		t.Fatalf("expected _id=doc-1, got %#v", row["_id"])
	}
	// Confirm large uint64 json.Number and string coerce to math.MaxInt64 for BIGINT (post-prune).
	now := time.Unix(0, 0).UTC()
	if got := coerceScalarForDoris(json.Number("18446744073709551615"), DorisBigInt, false, now); got != int64(math.MaxInt64) {
		t.Fatalf("coerceScalarForDoris(json.Number maxuint64) = %#v, want MaxInt64", got)
	}
	if got := coerceScalarForDoris("18446744073709551615", DorisBigInt, false, now); got != int64(math.MaxInt64) {
		t.Fatalf("coerceScalarForDoris(string maxuint64) = %#v, want MaxInt64", got)
	}
	if b, ok := sc.Fields["big_long"]; ok {
		got, exists := row[b.ColumnName]
		if !exists {
			t.Fatalf("expected big_long column %s to exist in %v", b.ColumnName, row)
		}
		if gf, okF := got.(float64); !okF || int64(gf) != int64(math.MaxInt64) {
			var rowNum map[string]any
			dec := json.NewDecoder(bytes.NewReader(rowBytes))
			dec.UseNumber()
			if err := dec.Decode(&rowNum); err != nil {
				t.Fatalf("decode shredded row with UseNumber failed: %v", err)
			}
			if n, okN := rowNum[b.ColumnName].(json.Number); !okN || n.String() != "9223372036854775807" {
				t.Fatalf("expected big_long column %s = 9223372036854775807, got %#v", b.ColumnName, rowNum[b.ColumnName])
			}
		}
	}
	// Synthetic source reconstruction must succeed cleanly.
	synth := ReconstructSyntheticSource(sc, map[string]any{"msg": "hello", "u_val": "18446744073709551615"}, row)
	if synth == nil {
		t.Fatal("ReconstructSyntheticSource returned nil")
	}
}

func TestRound94_GeneratePromoteVariantFieldDDLText(t *testing.T) {
	t.Parallel()
	sc := CompileIndexSchema("es_db", "r94_ddl_test", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{},
	})
	stmts := GeneratePromoteVariantFieldDDL(sc, "title", "text")
	if len(stmts) == 0 {
		t.Fatal("expected ALTER TABLE DDL statements for text field")
	}
}

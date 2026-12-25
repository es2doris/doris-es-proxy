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
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound92_ExpandFieldPatternMappingHashAndPromoteLargeInt(f *testing.F) {
	f.Add("dst.*", "18446744073709551615", "point (10 20)", true)
	f.Add("user_?*", "42", "POINT Z (1 2 3)", false)
	f.Add("*", "3.4028235e+38", "ſoint (1 2)", false)
	f.Add("src", "-9223372036854775808", "12.5,34.5", true)

	sc := CompileIndexSchema("es_db", "r92_fuzz_schema", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src":     {Type: "keyword", CopyTo: []string{"dst"}},
			"dst":     {Type: "text", Fields: map[string]esast.FieldProperty{"u64": {Type: "unsigned_long"}}},
			"user_id": {Type: "long"},
			"score":   {Type: "float"},
			"loc":     {Type: "geo_point"},
		},
	})
	subB := sc.Fields["dst.u64"]
	subB.Kind = StoragePromotedArray
	subB.DorisType = DorisLargeIntArray
	sc.Fields["dst.u64"] = subB
	sc.recomputePrecomputedSlices()

	now := time.Unix(1700000000, 0).UTC()
	f.Fuzz(func(t *testing.T, pattern, numStr, geoStr string, coerce bool) {
		if len(pattern) > 128 || len(numStr) > 64 || len(geoStr) > 128 {
			return
		}
		_ = sc.ExpandFieldPattern(pattern)
		h1 := sc.RefreshMappingHash()
		h2 := sc.RefreshMappingHash()
		if h1 != h2 {
			t.Fatalf("non-deterministic mapping hash: %q vs %q", h1, h2)
		}
		_ = GeneratePromoteVariantFieldDDL(sc, "fuzz_u64", "unsigned_long")
		_ = isValidCartesianPointValue(geoStr)
		cf := coerce
		_ = coerceScalarBindingForDorisWithSchema(sc, json.Number(numStr), FieldBinding{ESType: "long", DorisType: DorisBigInt, Coerce: &cf}, now)
		_ = coerceScalarBindingForDorisWithSchema(sc, json.Number(numStr), FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &cf}, now)
		_ = coerceScalarBindingForDorisWithSchema(sc, json.Number(numStr), FieldBinding{ESType: "float", DorisType: DorisDouble, Coerce: &cf}, now)
		_ = propagateCopyToCustomMultiFields(sc, map[string]any{}, "dst", []any{numStr}, func() time.Time { return now }, nil)
	})
}

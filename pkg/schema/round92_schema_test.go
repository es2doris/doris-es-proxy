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
	"math"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound92_CoerceReachableLongOverflowAndMaxFloat32(t *testing.T) {
	t.Parallel()
	coerceFalse := false
	now := time.Unix(1700000000, 0).UTC()

	// Reachable branch: json.Number("18446744073709551615") on `long` with coerce:false
	// passes the uint64 check in the !coerce guard, then is rejected by parseSignedIntString.
	longB := FieldBinding{
		ESType:    "long",
		DorisType: DorisBigInt,
		Coerce:    &coerceFalse,
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, json.Number("18446744073709551615"), longB, now); got != nil {
		t.Fatalf("expected nil for uint64-max json.Number on long with coerce:false, got %v", got)
	}

	// Reachable branch: float 3.4028235e+38 exceeds math.MaxFloat32 in float64
	// but rounds to finite math.MaxFloat32 in float32.
	floatB := FieldBinding{
		ESType:    "float",
		DorisType: DorisDouble,
	}
	gotF := coerceScalarBindingForDorisWithSchema(nil, float64(3.4028235e+38), floatB, now)
	fv, ok := gotF.(float64)
	if !ok {
		t.Fatalf("expected float64 result for 3.4028235e+38, got %T (%v)", gotF, gotF)
	}
	if fv != float64(math.MaxFloat32) {
		t.Fatalf("expected clamped float32 max %g, got %g", float64(math.MaxFloat32), fv)
	}
}

func TestRound92_CopyToCustomSubfieldsPrecomputedAndLargeIntArray(t *testing.T) {
	t.Parallel()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src": {
				Type:   "keyword",
				CopyTo: []string{"dst"},
			},
			"dst": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"u64": {Type: "unsigned_long"},
				},
			},
		},
	}
	sc := CompileIndexSchema("es_db", "r92_copy_to_u64", spec)
	if len(sc.copyToCustomSubfields["dst"]) != 1 {
		t.Fatalf("expected 1 precomputed copyToCustomSubfields entry for dst, got %+v", sc.copyToCustomSubfields)
	}
	subB := sc.Fields["dst.u64"]
	subB.Kind = StoragePromotedArray
	subB.DorisType = DorisLargeIntArray
	sc.Fields["dst.u64"] = subB
	sc.recomputePrecomputedSlices()

	row := map[string]any{
		subB.ColumnName: []json.Number{json.Number("7")},
	}
	if err := propagateCopyToCustomMultiFields(sc, row, "dst", []any{"18446744073709551615", "42"}, time.Now, nil); err != nil {
		t.Fatalf("propagateCopyToCustomMultiFields failed: %v", err)
	}
	nums, ok := row[subB.ColumnName].([]json.Number)
	if !ok || len(nums) != 3 {
		t.Fatalf("expected 3 preserved/appended json.Number values, got %T %#v", row[subB.ColumnName], row[subB.ColumnName])
	}
	if nums[0].String() != "7" || nums[1].String() != "18446744073709551615" || nums[2].String() != "42" {
		t.Fatalf("unexpected json.Number slice: %#v", nums)
	}

	// Verify fallback when !hasPrecomputedFlags.
	scFallback := *sc
	scFallback.hasPrecomputedFlags = false
	rowFB := map[string]any{
		subB.ColumnName: []json.Number{json.Number("1")},
	}
	if err := propagateCopyToCustomMultiFields(&scFallback, rowFB, "dst", []any{"99"}, time.Now, nil); err != nil {
		t.Fatalf("fallback propagateCopyToCustomMultiFields failed: %v", err)
	}
	numsFB, ok := rowFB[subB.ColumnName].([]json.Number)
	if !ok || len(numsFB) != 2 || numsFB[0].String() != "1" || numsFB[1].String() != "99" {
		t.Fatalf("unexpected fallback json.Number slice: %T %#v", rowFB[subB.ColumnName], rowFB[subB.ColumnName])
	}
}

func TestRound92_ZeroAllocPointPrefixAndDeadCodeCleanup(t *testing.T) {
	t.Parallel()
	if !isValidCartesianPointValue("point (10 20)") {
		t.Fatal("expected lowercase POINT WKT to be valid")
	}
	if !isValidCartesianPointValue("PoInT (10 20)") {
		t.Fatal("expected mixed-case POINT WKT to be valid")
	}
	if isValidCartesianPointValue("poin (10 20)") {
		t.Fatal("expected short prefix not to match POINT")
	}
	if replacePathSliceInMap(map[string]any{"a": 1}, []string{"missing"}, []any{2}) {
		t.Fatal("expected false for missing len-1 path")
	}
	if cleanMalformedNestedLeafInMap(map[string]any{"a": 1}, []string{"missing"}, FieldBinding{}, time.Now()) {
		t.Fatal("expected false for missing len-1 path")
	}
	if replaceNullsAtPathInMap(map[string]any{"a": 1}, []string{"missing"}, "x") {
		t.Fatal("expected false for missing len-1 path")
	}
}

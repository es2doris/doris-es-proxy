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
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound91_CovTopup_ShredderHelpers(t *testing.T) {
	t.Parallel()

	// L1638-1640: normalizeGeoLon wraps values below -180.
	if got := normalizeGeoLon(-200.0); got != 160.0 {
		t.Fatalf("normalizeGeoLon(-200) = %v, want 160", got)
	}

	// L1806-1808: parseAndFormatGeoPointValue rejects non-numeric pair elements.
	if _, _, _, ok := parseAndFormatGeoPointValue([]any{"bad", 1.0}); ok {
		t.Fatal("expected invalid geo_point pair to return ok=false")
	}

	// L2126-2128: validateDocumentLimits rejects overlong nested segment name.
	longSeg := strings.Repeat("a", 40)
	if err := validateDocumentLimits(map[string]any{"x." + longSeg: 1}, 1, 20, 32); err == nil {
		t.Fatal("expected error for overlong dotted field segment")
	}

	// parseUnsignedLongString: '+123' parses cleanly; '12.5' is rejected when allowCoerce=false.
	if u, ok := parseUnsignedLongString("+123", false); !ok || u != 123 {
		t.Fatalf("expected '+123' -> (123, true), got (%d, %v)", u, ok)
	}
	if _, ok := parseUnsignedLongString("12.5", false); ok {
		t.Fatal("expected '12.5' to be rejected when allowCoerce=false")
	}

	// L2266-2268, L2387-2389, L2413-2415, L2456-2458, L2518-2520, L2617-2624:
	// coerceScalarBindingForDorisWithSchema edge cases.
	fFalse := false
	now := time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC)
	if got := coerceScalarBindingForDorisWithSchema(nil, nil, FieldBinding{ESType: "murmur3"}, now); got != nil {
		t.Fatalf("murmur3 nil = %v, want nil", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, 12.5, FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &fFalse}, now); got != nil {
		t.Fatalf("unsigned_long non-int float with coerce=false = %v, want nil", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &fFalse}, now); got != nil {
		t.Fatalf("unsigned_long string with coerce=false = %v, want nil", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "12.0", FieldBinding{ESType: "long", DorisType: DorisBigInt, Coerce: &fFalse}, now); got != nil {
		t.Fatalf("long decimal string with coerce=false = %v, want nil", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: &fFalse}, now); got != nil {
		t.Fatalf("integer string with coerce=false = %v, want nil", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, 40000, FieldBinding{ESType: "short", DorisType: DorisInt}, now); got != nil {
		t.Fatalf("short overflow = %v, want nil", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, 200, FieldBinding{ESType: "byte", DorisType: DorisInt}, now); got != nil {
		t.Fatalf("byte overflow = %v, want nil", got)
	}

	// L2739 & L2754: coerceScalarForDoris uint64 within int64 range via json.Number / string.
	if got := coerceScalarForDoris(json.Number("9223372036854775807"), DorisBigInt, false, now); got != int64(9223372036854775807) {
		t.Fatalf("expected MaxInt64, got %#v", got)
	}
	if got := coerceScalarForDoris("18446744073709551615", DorisBigInt, false, now); got != int64(9223372036854775807) {
		t.Fatalf("expected clamped MaxInt64, got %#v", got)
	}

	// L3409: parseESStrictDateTimeString rejects invalid date.
	if _, ok := parseESStrictDateTimeString("not-a-date", true); ok {
		t.Fatal("expected parseESStrictDateTimeString to reject invalid string")
	}

	// L4198-4200: ParseESDateBoundToEpochMillis rejects unparseable prefix before '||'.
	if _, ok := ParseESDateBoundToEpochMillis("not-a-date||+1d", now, false); ok {
		t.Fatal("expected invalid date math prefix to return ok=false")
	}

	// L4288: parseISODateString rejects malformed ISO string.
	if _, ok := parseISODateString("2026-99-99T00:00:00Z"); ok {
		t.Fatal("expected invalid ISO date to return ok=false")
	}

	// L5503: parseExactVectorSignedByte parses integer-valued float json.Number.
	if got, ok := parseExactVectorSignedByte(json.Number("42.0")); !ok || got != 42 {
		t.Fatalf("parseExactVectorSignedByte(json.Number(\"42.0\")) = (%d, %v), want (42, true)", got, ok)
	}

	// L5618-5620: extractAndValidateTypedVectorValuesWithMode with nil/empty default value.
	if _, present, err := extractAndValidateTypedVectorValuesWithMode(nil, nil, FieldBinding{ESFieldPath: "v", ESType: "dense_vector", VectorDims: 3}, false); err != nil || present {
		t.Fatalf("expected (present=false, err=nil) for nil vector, got (%v, %v)", present, err)
	}

	// L5689-5691: FilterSourceBytesIncludesExcludes returns empty object when all excluded.
	filtered := FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), nil, []string{"*"})
	if string(filtered) != "{}" {
		t.Fatalf("expected '{}', got %q", string(filtered))
	}

	// sourcePathMatchesPatterns: ancestor pattern matches descendant; non-matching pattern returns false.
	if direct, anc := sourcePathMatchesPatterns("a.b.c", []string{"a.x"}); direct || anc {
		t.Fatalf("expected (false, false), got (%v, %v)", direct, anc)
	}
	if direct, anc := sourcePathMatchesPatterns("a.b.c", []string{"a.b"}); !direct || !anc {
		t.Fatalf("expected (true, true) for descendant under ancestor pattern, got (%v, %v)", direct, anc)
	}

	// L5069-5072: replacePathSliceInMap.
	m1 := map[string]any{"k": "old"}
	if !replacePathSliceInMap(m1, []string{"k"}, []any{"new"}) {
		t.Fatal("expected replacePathSliceInMap to modify map")
	}

	// L5118-5127: cleanMalformedNestedLeafInMap (delete, replace, unchanged).
	imTrue := true
	longB := FieldBinding{ESType: "long", DorisType: DorisBigInt, IgnoreMalformed: &imTrue}
	mDel := map[string]any{"x": "bad"}
	if !cleanMalformedNestedLeafInMap(mDel, []string{"x"}, longB, now) {
		t.Fatal("expected malformed leaf to be deleted")
	}
	if _, exists := mDel["x"]; exists {
		t.Fatal("expected key 'x' to be deleted")
	}
	mRep := map[string]any{"x": []any{"bad", 7}}
	if !cleanMalformedNestedLeafInMap(mRep, []string{"x"}, longB, now) {
		t.Fatal("expected malformed array element to be cleaned")
	}
	mKeep := map[string]any{"x": 7}
	if cleanMalformedNestedLeafInMap(mKeep, []string{"x"}, longB, now) {
		t.Fatal("expected valid leaf to remain unchanged")
	}

	// L5169-5171: cleanMalformedNestedLeafValue slice element modified without removal.
	geoB := FieldBinding{ESType: "geo_point", DorisType: DorisString}
	geoArr := []any{map[string]any{"lat": 1.0, "lon": 2.0}}
	if _, keep, _ := cleanMalformedNestedLeafValue(geoArr, geoB, now); !keep {
		t.Fatal("expected valid geo_point slice to be kept")
	}

	// L6559-6563: replaceNullsAtPathInMap replaces null with null_value.
	mNull := map[string]any{"k": nil}
	if !replaceNullsAtPathInMap(mNull, []string{"k"}, "fallback") || mNull["k"] != "fallback" {
		t.Fatalf("expected null replaced with fallback, got %#v", mNull)
	}

	// L6362 & L6394: normalizeNestedLeafValueWithSchema for flattened & range fields.
	flatB := FieldBinding{ESType: "flattened", DorisType: DorisVariant}
	if got := normalizeNestedLeafValueWithSchema(nil, map[string]any{"a": "b"}, flatB, func() time.Time { return now }); got == nil {
		t.Fatal("expected normalized flattened map")
	}
	rngB := FieldBinding{ESType: "integer_range", DorisType: DorisVariant}
	if got := normalizeNestedLeafValueWithSchema(nil, map[string]any{"gte": 1, "lte": 5}, rngB, func() time.Time { return now }); got == nil {
		t.Fatal("expected normalized range map")
	}
}

func TestRound91_CovTopup_ShredDocumentBranches(t *testing.T) {
	t.Parallel()

	fFalse := false
	tTrue := true
	sc := CompileIndexSchema("es_db", "r91_cov_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"disabled_obj": {Type: "object", Enabled: &fFalse},
			"obj_arr": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"hidden": {Type: "object", Enabled: &fFalse},
				},
			},
			"kw_null": {Type: "keyword", NullValue: "MISSING_VAL", IgnoreAbove: 20},
			"kw_ia":   {Type: "keyword", IgnoreAbove: 3},
			"num_ws":  {Type: "long", NullValue: int64(99)},
			"num_ws2": {Type: "long"},
			"tc":      {Type: "token_count", Analyzer: "standard"},
			"ul_src":  {Type: "unsigned_long", CopyTo: []string{"ul_dst", "ul_dst_arr"}},
			"ul_dst":  {Type: "unsigned_long"},
			"bad_src": {Type: "keyword", CopyTo: []string{"num_dst"}},
			"num_dst": {Type: "long"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ul_arr": {Type: "unsigned_long", IgnoreMalformed: &tTrue},
				},
			},
		},
	})
	// Force scalar promoted bindings for kw_ia, num_ws, num_ws2 to hit scalar ignore_above & empty-string paths (L813-816, L828-833).
	if b, ok := sc.Fields["kw_ia"]; ok {
		b.Kind = StoragePromotedScalar
		b.DorisType = DorisVarchar
		b.IsMultiValued = false
		sc.Fields["kw_ia"] = b
	}
	if b, ok := sc.Fields["num_ws"]; ok {
		b.Kind = StoragePromotedScalar
		b.DorisType = DorisBigInt
		b.IsMultiValued = false
		sc.Fields["num_ws"] = b
	}
	if b, ok := sc.Fields["num_ws2"]; ok {
		b.Kind = StoragePromotedScalar
		b.DorisType = DorisBigInt
		b.IsMultiValued = false
		sc.Fields["num_ws2"] = b
	}
	// Add promoted LARGEINT array copy_to target for L1391-1393 and promoted STRING array target for L1381-1384.
	sc.Fields["ul_dst_arr"] = FieldBinding{
		ESFieldPath:    "ul_dst_arr",
		SourceJSONPath: []string{"ul_dst_arr"},
		ColumnName:     "f__ul_dst_arr",
		Kind:           StoragePromotedArray,
		ESType:         "unsigned_long",
		DorisType:      DorisString,
		IsMultiValued:  true,
	}

	// L3064-3067 (enabled: false pruning) + L3127-3129 (slice child pruned) +
	// L647-649 (explicit null with null_value and ignore_above) +
	// L690-691 (token_count array with nil) +
	// L813-816 (ignore_above on non-string keyword) +
	// L828-833 (empty string on numeric field with and without null_value) +
	// L1381-1384 (copy_to unsigned_long > MaxInt64) +
	// L985-987 (nested unsigned_long array with malformed element).
	doc := `{
		"disabled_obj": {"ignored": true},
		"obj_arr": [{"hidden": {"x": 1}}],
		"kw_null": null,
		"kw_ia": 12345,
		"num_ws": "   ",
		"num_ws2": "   ",
		"tc": [null, "hello world"],
		"ul_src": ["18446744073709551615", null],
		"items": [{"ul_arr": ["bad", "10"]}]
	}`
	now := time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC)
	rowBytes, err := ShredDocumentWithOptions(sc, "doc1", 1, false, json.RawMessage(doc), now, "")
	if err != nil {
		t.Fatalf("unexpected shred error: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(rowBytes, &row); err != nil {
		t.Fatalf("unmarshal shredded row: %v", err)
	}
	if row["f__kw_null"] != "MISSING_VAL" {
		t.Fatalf("expected MISSING_VAL for explicit null keyword, got %#v", row["f__kw_null"])
	}
	if row["f__num_ws"] != float64(99) {
		t.Fatalf("expected 99 for whitespace numeric with null_value, got %#v", row["f__num_ws"])
	}

	// L1261: copy_to malformed numeric target returns mapper_parsing_exception.
	if _, err := ShredDocumentWithOptions(sc, "doc2", 1, false, json.RawMessage(`{"bad_src": "not_a_number"}`), now, ""); err == nil {
		t.Fatal("expected mapper_parsing_exception for malformed copy_to target")
	}

	// L3064-3067 & L3127-3129: direct validateStrictDynamicObjectWithRuntime / Slice with enabled: false.
	fFalseDirect := false
	disabledObj := map[string]any{"secret": map[string]any{"a": 1}}
	disabledProps := map[string]esast.FieldProperty{
		"secret": {Type: "object", Enabled: &fFalseDirect},
	}
	if pruned, err := validateStrictDynamicObjectWithRuntime(disabledObj, disabledProps, nil, "true", nil, ""); err != nil || !pruned {
		t.Fatalf("expected enabled:false object to be pruned, got (%v, %v)", pruned, err)
	}
	if pruned, err := validateStrictDynamicSliceWithRuntime([]any{map[string]any{"secret": map[string]any{"a": 1}}}, disabledProps, nil, "true", nil, "arr"); err != nil || !pruned {
		t.Fatalf("expected enabled:false child in slice to be pruned, got (%v, %v)", pruned, err)
	}

	// L6039-6040, L6113-6114, L6117-6118: normalizeNestedElementForStorage edge cases.
	nestedSc := CompileIndexSchema("es_db", "r91_cov_nested_norm", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"a": {Type: "keyword", CopyTo: []string{"items.c"}},
					"b": {Type: "keyword", CopyTo: []string{"items.c"}},
					"c": {Type: "keyword"},
				},
			},
		},
	})
	nestedSc.Fields["items.a.x.y"] = FieldBinding{
		ESFieldPath:    "items.a.x.y",
		SourceJSONPath: []string{"items", "a"},
		Kind:           StorageNestedSubfield,
		NestedPath:     "items",
		ESType:         "keyword",
		DorisType:      DorisString,
	}
	nestedSc.Fields["items.orphan.kw"] = FieldBinding{
		ESFieldPath:    "items.orphan.kw",
		SourceJSONPath: []string{"items", "orphan"},
		Kind:           StorageNestedSubfield,
		NestedPath:     "items",
		ESType:         "keyword",
		DorisType:      DorisString,
	}
	normElem := normalizeNestedElementForStorage(nestedSc, "items", []string{"items"}, map[string]any{"a": "v"}, func() time.Time { return now })
	if normElem == nil {
		t.Fatal("expected normalized nested element")
	}

	// L6698-6700: traverseFieldInDocMap propagates error from leafFn inside dotted-key slice.
	sentinelErr := esWireError("boom")
	if _, err := traverseFieldInDocMap(map[string]any{"a.b": []any{map[string]any{"c": 1}}}, []string{"a", "b", "c"}, func(map[string]any, string) (bool, error) {
		return false, sentinelErr
	}); err == nil {
		t.Fatal("expected traverseFieldInDocMap to propagate callback error")
	}

	// L4667-4668: propagateCopyToCustomMultiFields skips mismatched SourceJSONPath.
	customSc := CompileIndexSchema("es_db", "r91_cov_cf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dst": {Type: "text"},
		},
	})
	customSc.Fields["dst.sub"] = FieldBinding{
		ESFieldPath:    "dst.sub",
		ColumnName:     "f__dst_sub",
		SourceJSONPath: []string{"other"},
		ESType:         "keyword",
		DorisType:      DorisString,
	}
	if err := propagateCopyToCustomMultiFields(customSc, map[string]any{}, "dst", []any{"val"}, time.Now, func(string) {}); err != nil {
		t.Fatalf("unexpected error from propagateCopyToCustomMultiFields: %v", err)
	}
}

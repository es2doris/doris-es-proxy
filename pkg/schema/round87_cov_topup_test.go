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
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound87Cov_MappingExpansionAndValidation(t *testing.T) {
	t.Parallel()

	// expandDottedPropertiesWithBase duplicate key merge & conflict
	props := map[string]esast.FieldProperty{
		"a": {
			Type: "object",
			Properties: map[string]esast.FieldProperty{
				"x": {Type: "keyword"},
			},
		},
	}
	sub := map[string]esast.FieldProperty{
		"a": {
			Type: "object",
			Properties: map[string]esast.FieldProperty{
				"y": {Type: "long"},
			},
		},
	}
	// Trigger merge path under subobjects=false
	merged, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a.b": {Type: "keyword"},
	}, props, true)
	if err != nil || len(merged) == 0 {
		t.Fatalf("expected merged dotted props under subobjects=false, got err=%v", err)
	}
	_ = sub

	// SerializeMappings with empty schema returns empty map
	empty := CompileIndexSchema("es_compat", "r87_empty", &esast.MappingSpec{})
	if got := SerializeMappings(empty); len(got) != 0 {
		t.Fatalf("expected empty serialized mappings, got %v", got)
	}

	// validateNullValueForField rank_feature <= 0
	if err := validateNullValueForField("rf", "rank_feature", esast.FieldProperty{Type: "rank_feature", NullValue: float64(0)}); err == nil {
		t.Fatal("expected error for rank_feature null_value <= 0")
	}

	// ValidateMappingSpec lookup runtime field path
	_ = ValidateMappingSpec(&esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{
			"lk": {Type: "lookup"},
		},
	})
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "alias", Path: "b", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
			"b": {Type: "keyword"},
		},
	}); err == nil {
		t.Fatal("expected error for alias field with sub-properties")
	}

	// ValidateMappingUpdateCompatibility error from dotted expansion conflict
	oldM := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "keyword"},
		},
	}
	newM := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a":   {Type: "long"},
			"a.b": {Type: "keyword"},
		},
	}
	if err := ValidateMappingUpdateCompatibility(oldM, newM); err == nil {
		t.Fatal("expected mapping update conflict for conflicting dotted expansion")
	}

	// FormatDorisColumnWithSuffix with short base column
	if got := FormatDorisColumnWithSuffix("f_a", "kw"); !strings.HasSuffix(got, "kw") {
		t.Fatalf("expected suffix kw, got %q", got)
	}

	// matchDynamicTemplatePattern & ExpandFieldPattern
	if !matchDynamicTemplatePattern("foo_*", "foo_bar", "wildcard") {
		t.Fatal("expected wildcard dynamic template pattern to match")
	}
	if got := empty.ExpandFieldPattern("foo_*"); len(got) != 0 {
		t.Fatalf("expected empty expansion, got %v", got)
	}

	// mergeFieldProperty when existing Fields is nil
	mf := mergeFieldProperty(esast.FieldProperty{Type: "text"}, esast.FieldProperty{Type: "keyword"})
	if mf.Type == "" {
		t.Fatal("expected non-empty merged field property type")
	}

	// ValidateIndexSortFields rejecting nested field
	scNested := CompileIndexSchema("es_compat", "r87_sort_nested", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"price": {Type: "long"},
				},
			},
		},
	})
	if err := ValidateIndexSortFields(scNested, map[string]any{
		"index": map[string]any{
			"sort": map[string]any{
				"field": "items.price",
			},
		},
	}); err == nil {
		t.Fatal("expected error for index sort on nested field")
	}

	// GeneratePromoteVariantFieldDDL with multi-valued keyword
	scPromote := CompileIndexSchema("es_compat", "r87_promote", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text", MultiValued: true},
		},
	})
	_ = GeneratePromoteVariantFieldDDL(scPromote, "tags", "text")
}

func TestRound87Cov_ShredderCoercionAndHelpers(t *testing.T) {
	t.Parallel()

	now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	// normalizeGeoLon wrapping below -180
	if got := normalizeGeoLon(-190); got != 170 {
		t.Fatalf("expected -190 wrapped to 170, got %v", got)
	}

	// parseAndFormatGeoPointValue invalid array elements
	if _, _, _, ok := parseAndFormatGeoPointValue([]any{"bad", "val"}); ok {
		t.Fatal("expected invalid geo point array to fail")
	}

	// validateDocumentLimits exceeding maxFieldNameLength
	if err := validateDocumentLimits(map[string]any{"toolongname": 1}, 0, 10, 5); err == nil {
		t.Fatal("expected error for field name exceeding maxFieldNameLength")
	}

	// parseUnsignedLongString allowCoerce=false edge cases
	if _, ok := parseUnsignedLongString("1.5", false); ok {
		t.Fatal("expected fractional string to fail when allowCoerce=false")
	}
	if _, ok := parseUnsignedLongString("1.5e2", false); ok {
		t.Fatal("expected scientific string to fail when allowCoerce=false")
	}
	if _, ok := parseUnsignedLongString("12.5", false); ok {
		t.Fatal("expected fractional string to fail when allowCoerce=false")
	}

	// coerceScalarBindingForDorisWithSchema edge cases
	fFalse := false
	if got := coerceScalarBindingForDorisWithSchema(nil, nil, FieldBinding{ESType: "murmur3"}, now); got != nil {
		t.Fatalf("expected nil for nil murmur3, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, float64(1.5), FieldBinding{ESType: "unsigned_long", Coerce: &fFalse}, now); got != nil {
		t.Fatalf("expected nil for fractional unsigned_long without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "unsigned_long", Coerce: &fFalse}, now); got != nil {
		t.Fatalf("expected nil for string unsigned_long without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "integer", Coerce: &fFalse}, now); got != nil {
		t.Fatalf("expected nil for string integer without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, math.MaxInt16+10, FieldBinding{ESType: "short"}, now); got != nil {
		t.Fatalf("expected nil for overflowing short, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, math.MaxInt8+10, FieldBinding{ESType: "byte"}, now); got != nil {
		t.Fatalf("expected nil for overflowing byte, got %v", got)
	}

	// coerceScalarForDoris uint64 within int64 range
	if got := coerceScalarForDoris(uint64(42), DorisBigInt, false, now); got != int64(42) {
		t.Fatalf("expected int64(42), got %#v", got)
	}

	// parseESStrictDateTimeString invalid input & ParseESDateBoundToEpochMillis invalid prefix
	if _, ok := parseESStrictDateTimeString("not-a-date", true); ok {
		t.Fatal("expected invalid strict date to fail")
	}
	if _, ok := ParseESDateBoundToEpochMillis("not-a-date||/d", now, false); ok {
		t.Fatal("expected invalid date math prefix to fail")
	}
	if _, ok := parseISODateString("not-a-date"); ok {
		t.Fatal("expected invalid ISO date to fail")
	}

	// parseESWeekDatePatternR63 invalid day of week & short TZ offset
	_, _, _ = parseESWeekDatePatternR63("2024-W01-9", "YYYY-'W'ww-e")
	_, _, _ = parseESWeekDatePatternR63("2024-W01-1+05", "YYYY-'W'ww-eX")

	// extractScalarValue with non-matching slice
	if got := extractScalarValue([]any{"a"}, []string{"missing"}); got != nil {
		t.Fatalf("expected nil for non-matching slice scalar extraction, got %v", got)
	}

	// replacePathSliceInMap & replaceNullsAtPathInMap
	m := map[string]any{"a": "old"}
	if !replacePathSliceInMap(m, []string{"a"}, []any{"new"}) {
		t.Fatal("expected replacePathSliceInMap to modify map")
	}
	mNull := map[string]any{"a": nil}
	if !replaceNullsAtPathInMap(mNull, []string{"a"}, "fallback") || mNull["a"] != "fallback" {
		t.Fatalf("expected null replaced with fallback, got %v", mNull)
	}

	// cleanMalformedNestedLeafInMap
	mClean := map[string]any{"n": "not-an-int"}
	if !cleanMalformedNestedLeafInMap(mClean, []string{"n"}, FieldBinding{ESType: "integer"}, now) {
		t.Fatal("expected malformed nested leaf to be cleaned")
	}
	mKeep := map[string]any{"n": 7}
	if cleanMalformedNestedLeafInMap(mKeep, []string{"n"}, FieldBinding{ESType: "integer"}, now) {
		t.Fatal("expected valid nested leaf to remain unchanged")
	}

	// parseExactVectorSignedByte with float64
	if b, ok := parseExactVectorSignedByte(float64(12)); !ok || b != 12 {
		t.Fatalf("expected 12, got %d %v", b, ok)
	}

	// FilterSourceBytesIncludesExcludes returning empty map when all excluded
	if out := string(FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), nil, []string{"*"})); out != "{}" {
		t.Fatalf("expected empty JSON object when all excluded, got %q", out)
	}

	// CanonicalIPToUpperHex16 & IPToSortableFloat sanity
	if h, ok := CanonicalIPToUpperHex16("127.0.0.1"); !ok || len(h) != 32 {
		t.Fatalf("unexpected canonical IP hex: %q %v", h, ok)
	}
	if _, ok := IPToSortableFloat("::1"); !ok {
		t.Fatal("expected valid sortable float for ::1")
	}

	// normalizeCleanFloat32AsFloat64
	_ = normalizeCleanFloat32AsFloat64(1.23456789012345)

	// formatSyntheticDateValue fallback default format for unrecognized custom format
	if got, ok := formatSyntheticDateValue(int64(1704067200000), FieldBinding{ESType: "date", Format: "unknown_custom_format"}, nil, "ts"); !ok || got == "" {
		t.Fatalf("expected formatted synthetic date, got %v %v", got, ok)
	}

	// ValidateIndexSortFields L1689: field binding with NestedPath set without matching NestedRoots entry
	scSyntheticNested := &IndexSchema{
		Fields: map[string]FieldBinding{
			"items.price": {ESFieldPath: "items.price", ESType: "long", NestedPath: "items"},
		},
	}
	if err := ValidateIndexSortFields(scSyntheticNested, map[string]any{
		"index": map[string]any{"sort": map[string]any{"field": "items.price"}},
	}); err == nil {
		t.Fatal("expected error for synthetic nested field in index sort")
	}

	// reconstructSyntheticFlattenedValue with nil, empty nested, and scalar
	if _, ok := reconstructSyntheticFlattenedValue(nil, nil, FieldBinding{ESType: "flattened"}); ok {
		t.Fatal("expected nil flattened value to return false")
	}
	if got, ok := reconstructSyntheticFlattenedValue(nil, []any{nil, "hi"}, FieldBinding{ESType: "flattened"}); !ok || got == nil {
		t.Fatalf("expected non-nil flattened slice, got %v %v", got, ok)
	}
	if _, ok := reconstructSyntheticFlattenedValue(nil, map[string]any{"k": nil}, FieldBinding{ESType: "flattened"}); ok {
		t.Fatal("expected nil-only flattened map to return false")
	}
	if got, ok := reconstructSyntheticFlattenedValue(nil, "scalar", FieldBinding{ESType: "flattened"}); !ok || got != "scalar" {
		t.Fatalf("expected scalar flattened value, got %v %v", got, ok)
	}
	if _, ok := reconstructSyntheticFlattenedValue(nil, map[string]any{"k": []any{nil}}, FieldBinding{ESType: "flattened"}); ok {
		t.Fatal("expected nil-slice flattened map to return false")
	}
	if _, ok := reconstructSyntheticFlattenedValue(nil, map[string]any{"k": map[string]any{}}, FieldBinding{ESType: "flattened"}); ok {
		t.Fatal("expected empty nested flattened map to return false")
	}

	// ReconstructSyntheticSource & mergeIgnoredSourceIntoSynthetic
	scSyn := CompileIndexSchema("es_compat", "r87_syn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"name": {Type: "keyword"},
		},
	})
	_ = ReconstructSyntheticSource(scSyn, nil, map[string]any{})
	mergeIgnoredSourceIntoSynthetic(scSyn, map[string]any{}, map[string]any{})
	_ = isUnmappedScopeInSynthetic(scSyn, "name")
	if v, ok := reconstructIgnoredSourceValue(scSyn, map[string]any{}, "unknown"); !ok || v == nil {
		t.Fatalf("expected empty object for ignored empty map, got %v %v", v, ok)
	}

	// ShredDocumentWithOptions exercising null_value, ignore_above non-string, empty string coercion
	scShred := CompileIndexSchema("es_compat", "r87_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "keyword", IgnoreAbove: 2},
			"num": {Type: "integer"},
			"nv":  {Type: "keyword", NullValue: "MISSING", IgnoreAbove: 20},
		},
	})
	if _, err := ShredDocumentWithOptions(scShred, "doc1", 1, false, json.RawMessage(`{"kw":12345,"num":"   ","nv":null}`), now, ""); err != nil {
		t.Fatalf("unexpected ShredDocumentWithOptions error: %v", err)
	}

	// TSDB empty start_time / end_time errors
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index": map[string]any{
			"mode": "time_series",
			"time_series": map[string]any{
				"start_time": "",
			},
		},
	}); err == nil {
		t.Fatal("expected error for empty TSDB start_time")
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index": map[string]any{
			"mode": "time_series",
			"time_series": map[string]any{
				"start_time": "2024-01-01T00:00:00Z",
				"end_time":   "",
			},
		},
	}); err == nil {
		t.Fatal("expected error for empty TSDB end_time")
	}

	// effectiveDenseVectorIndexTypeAndM
	_, _ = effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{Type: "dense_vector", ElementType: "float", IndexOptions: map[string]any{"type": "hnsw"}})

	// expandInferDocKeysOneLevel merging nested map keys
	_ = expandInferDocKeysOneLevel(map[string]any{
		"a":   map[string]any{"x": 1},
		"a.y": 2,
	}, map[string]esast.FieldProperty{})
}

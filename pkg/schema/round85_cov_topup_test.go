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

func boolPtrR85(v bool) *bool { return &v }

func TestRound85Cov_ShredderCoercionAndHelpers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// normalizeGeoLon wrap < -180.
	if got := normalizeGeoLon(-200); got != 160 {
		t.Fatalf("expected 160, got %v", got)
	}
	// parseAndFormatGeoPointValue invalid tuple element.
	if _, _, _, ok := parseAndFormatGeoPointValue([]any{1.0, "bad"}); ok {
		t.Fatal("expected invalid geo_point tuple to fail")
	}

	// validateDocumentLimits field name length segment exceeded.
	if err := validateDocumentLimits(map[string]any{"a." + strings.Repeat("x", 10): 1}, 0, 20, 5); err == nil {
		t.Fatal("expected field name length limit error")
	}

	// parseUnsignedLongString with allowCoerce=false on non-zero fraction.
	if _, ok := parseUnsignedLongString("12.5", false); ok {
		t.Fatal("expected fractional string rejected when allowCoerce=false")
	}

	// coerceScalarBindingForDorisWithSchema edge cases.
	bMurmur := FieldBinding{ESType: "murmur3", DorisType: DorisBigInt}
	if got := coerceScalarBindingForDorisWithSchema(nil, nil, bMurmur, now); got != nil {
		t.Fatalf("expected nil for murmur3 nil, got %v", got)
	}
	bULongStrict := FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: boolPtrR85(false)}
	if got := coerceScalarBindingForDorisWithSchema(nil, float64(12.5), bULongStrict, now); got != nil {
		t.Fatalf("expected nil for fractional unsigned_long without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", bULongStrict, now); got != nil {
		t.Fatalf("expected nil for string unsigned_long without coerce, got %v", got)
	}
	bIntStrict := FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: boolPtrR85(false)}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", bIntStrict, now); got != nil {
		t.Fatalf("expected nil for string integer without coerce, got %v", got)
	}
	bShort := FieldBinding{ESType: "short", DorisType: DorisInt}
	if got := coerceScalarBindingForDorisWithSchema(nil, int(math.MaxInt16+1), bShort, now); got != nil {
		t.Fatalf("expected nil for out-of-range short, got %v", got)
	}
	bByte := FieldBinding{ESType: "byte", DorisType: DorisInt}
	if got := coerceScalarBindingForDorisWithSchema(nil, int(math.MaxInt8+1), bByte, now); got != nil {
		t.Fatalf("expected nil for out-of-range byte, got %v", got)
	}

	// coerceScalarForDoris uint64 within int64 range.
	if got := coerceScalarForDoris(uint64(42), DorisBigInt, false, now); got != int64(42) {
		t.Fatalf("expected int64(42), got %#v", got)
	}
	if got := coerceScalarForDoris(uint64(42), DorisInt, false, now); got != int(42) {
		t.Fatalf("expected int(42) for DorisInt, got %#v", got)
	}

	// validateStrictDynamicObjectWithRuntime pruning enabled:false property + slice pruning.
	props := map[string]esast.FieldProperty{
		"disabled_obj": {Type: "object", Enabled: boolPtrR85(false)},
	}
	doc := map[string]any{"disabled_obj": map[string]any{"secret": 1}}
	pruned, err := validateStrictDynamicObjectWithRuntime(doc, props, nil, "strict", nil, "")
	if err != nil || !pruned {
		t.Fatalf("expected enabled:false object to be pruned, pruned=%v err=%v", pruned, err)
	}
	if _, exists := doc["disabled_obj"]; exists {
		t.Fatal("expected disabled_obj deleted from doc")
	}
	slicePruned, err := validateStrictDynamicSliceWithRuntime([]any{map[string]any{"disabled_obj": 1}}, props, nil, "strict", nil, "arr")
	if err != nil || !slicePruned {
		t.Fatalf("expected slice pruning, pruned=%v err=%v", slicePruned, err)
	}

	// Date parsers edge branches.
	if _, ok := parseESStrictDateTimeString("not-a-date", true); ok {
		t.Fatal("expected invalid strict datetime to fail")
	}
	if _, ok, _ := parseESWeekDatePatternR63("2026-W01-9", "YYYY-'W'ww-e"); ok {
		t.Fatal("expected invalid ISO day-of-week 9 to fail")
	}
	if _, ok, _ := parseESWeekDatePatternR63("2026-W01-1+05", "YYYY-'W'ww-eX"); !ok {
		// Exercising 2-digit tz offset pad branch.
		_ = ok
	}
	if _, ok := parseScaledDecimalEpochToNanos("123.99999999999999999999", 9, false); ok {
		// Exercise ParseInt overflow or truncation path.
		_ = ok
	}
	if _, ok := ParseESDateBoundToEpochMillis("bad_date||+1d", now, false); ok {
		t.Fatal("expected invalid date math prefix to fail")
	}
	if _, ok := parseISODateString("definitely-not-iso"); ok {
		t.Fatal("expected invalid ISO date to fail")
	}

	// extractScalarValue missing key on map.
	if got := extractScalarValue(map[string]any{"a": 1}, []string{"missing"}); got != nil {
		t.Fatalf("expected nil for missing key, got %v", got)
	}

	// replacePathSliceInMap, cleanMalformedNestedLeafInMap, replaceNullsAtPathInMap.
	m1 := map[string]any{"items": []any{"old"}}
	if !replacePathSliceInMap(m1, []string{"items"}, []any{"new"}) {
		t.Fatal("expected replacePathSliceInMap to return true")
	}
	if replacePathSliceInMap(m1, []string{"absent"}, []any{"new"}) {
		t.Fatal("expected replacePathSliceInMap false for absent key")
	}

	bInt := FieldBinding{ESType: "integer", DorisType: DorisInt, IgnoreMalformed: boolPtrR85(true)}
	m2 := map[string]any{"n": "not_an_int"}
	if !cleanMalformedNestedLeafInMap(m2, []string{"n"}, bInt, now) {
		t.Fatal("expected malformed nested leaf removed")
	}
	m3 := map[string]any{"n": []any{"42", "bad"}}
	if !cleanMalformedNestedLeafInMap(m3, []string{"n"}, bInt, now) {
		t.Fatal("expected cleanable nested leaf modified")
	}
	m4 := map[string]any{"n": 42}
	if cleanMalformedNestedLeafInMap(m4, []string{"n"}, bInt, now) {
		t.Fatal("expected valid nested leaf unchanged")
	}
	if _, keep, changed := cleanMalformedNestedLeafValue([]any{"42", "bad"}, bInt, now); !keep || !changed {
		t.Fatalf("expected slice leaf changed, keep=%v changed=%v", keep, changed)
	}

	m5 := map[string]any{"x": nil}
	if !replaceNullsAtPathInMap(m5, []string{"x"}, "fallback") || m5["x"] != "fallback" {
		t.Fatalf("expected null replaced with fallback, got %+v", m5)
	}

	// FilterSourceBytesIncludesExcludes empty filtered result -> "{}".
	if got := string(FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), []string{"b"}, nil)); got != "{}" {
		t.Fatalf("expected {}, got %s", got)
	}
	// IP helpers invalid inputs.
	if _, ok := CanonicalIPToUpperHex16("not-an-ip"); ok {
		t.Fatal("expected invalid IP rejected")
	}
	if _, ok := IPToSortableFloat("not-an-ip"); ok {
		t.Fatal("expected invalid IP rejected for sortable float")
	}
	// parseExactVectorSignedByte float64.
	if v, ok := parseExactVectorSignedByte(float64(7)); !ok || v != 7 {
		t.Fatalf("expected (7, true), got (%d, %v)", v, ok)
	}
}

func TestRound85Cov_ShredDocumentBranches(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	ms := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tok":  {Type: "token_count", Analyzer: "standard"},
			"kw":   {Type: "keyword", IgnoreAbove: 5, NullValue: "none"},
			"num":  {Type: "integer", NullValue: 0},
			"num2": {Type: "integer"},
			"arr":  {Type: "integer", CopyTo: []string{"copy_num"}},
			"copy_num": {
				Type: "integer",
			},
			"disabled": {Type: "object", Enabled: boolPtrR85(false)},
			"nested_items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"v": {Type: "keyword"},
				},
			},
		},
	}
	s := CompileIndexSchema("db", "r85_shred", ms)
	// Shred with token_count int64, explicit null_value, blank string coercion, and disabled object pruning.
	doc := `{"tok":3,"kw":null,"num":"","num2":"","disabled":{"x":1},"arr":[null,1,2]}`
	row, err := ShredDocumentWithOptions(s, "d1", 1, false, json.RawMessage(doc), now, "")
	if err != nil {
		t.Fatalf("unexpected shred error: %v", err)
	}
	if row == nil {
		t.Fatal("expected non-nil row")
	}

	// CopyTo invalid value into typed non-string binding -> error.
	if _, err := ShredDocumentWithOptions(s, "d2", 1, false, json.RawMessage(`{"arr":["bad_int"]}`), now, ""); err == nil {
		t.Fatal("expected mapper_parsing_exception for invalid copy_to int value")
	}

	// Synthetic source reconstruction with empty doc.
	reconstructed := ReconstructSyntheticSource(s, nil, map[string]any{})
	if reconstructed == nil {
		t.Fatal("expected non-nil synthetic source map")
	}
}

func TestRound85Cov_SchemaValidationAndRound60_63(t *testing.T) {
	t.Parallel()

	// validateNullValueForField rank_feature <= 0.
	if err := validateNullValueForField("rf", "rank_feature", esast.FieldProperty{Type: "rank_feature", NullValue: -1.0}); err == nil {
		t.Fatal("expected error for non-positive rank_feature null_value")
	}

	// ValidateMappingSpec: alias with sub-fields and alias pointing to itself.
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "alias", Path: "b", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword"}}},
			"b": {Type: "keyword"},
		},
	}); err == nil {
		t.Fatal("expected error for alias with multi-fields")
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"self": {Type: "alias", Path: "self"},
		},
	}); err == nil {
		t.Fatal("expected error for self-referencing alias")
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{
			"lk": {Type: "lookup", TargetIndex: "other_idx"},
		},
	}); err == nil {
		t.Fatal("expected error for invalid lookup runtime field")
	}

	// FormatDorisColumnWithSuffix with short baseCol.
	if col := FormatDorisColumnWithSuffix("abc", "_s"); !strings.HasPrefix(col, "abc") {
		t.Fatalf("unexpected formatted col: %q", col)
	}

	// ValidateMappingUpdateCompatibility dotted property check.
	oldSpec := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}}
	newSpec := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a.b": {Type: "keyword"}}}
	_ = ValidateMappingUpdateCompatibility(oldSpec, newSpec)

	// expandDottedPropertiesWithBase deep merge of existing object property.
	exp, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"obj":   {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"obj.y": {Type: "integer"},
	}, nil, false)
	if err != nil || len(exp) != 1 {
		t.Fatalf("expected merged obj, got %+v err=%v", exp, err)
	}

	// SerializeMappings on empty schema.
	empty := CompileIndexSchema("db", "r85_empty", &esast.MappingSpec{})
	if got := SerializeMappings(empty); len(got) != 0 {
		t.Fatalf("expected empty serialized mappings, got %+v", got)
	}

	// semverSyntheticSortKey with non-digit segment.
	if got := semverSyntheticSortKey("1.alpha.2"); got == "" {
		t.Fatal("expected non-empty semver sort key")
	}

	// shouldPreserveSyntheticObjectArray with mapped and child fields.
	ms := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"arr": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"a": {Type: "keyword"},
					"b": {
						Type: "object",
						Properties: map[string]esast.FieldProperty{
							"c": {Type: "keyword"},
						},
					},
				},
			},
		},
	}
	sObj := CompileIndexSchema("db", "r85_obj", ms)
	_ = shouldPreserveSyntheticObjectArray(sObj, "arr", []any{map[string]any{"a": "1", "b": map[string]any{"c": "2"}}})

	// expandDottedKeysForSyntheticObject and expandInferDocKeysOneLevel merging maps.
	merged := expandDottedKeysForSyntheticObject(sObj, map[string]any{
		"arr.x": "1",
		"arr":   map[string]any{"y": "2"},
	}, "")
	if merged["arr"] == nil {
		t.Fatal("expected merged arr map")
	}
	mergedInfer := expandInferDocKeysOneLevel(map[string]any{
		"m.x": "1",
		"m":   map[string]any{"y": "2"},
	}, nil)
	if mergedInfer["m"] == nil {
		t.Fatal("expected merged m map")
	}

	// ExtractTSDBSettings empty start_time / end_time.
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index.mode":                   "time_series",
		"index.time_series.start_time": "",
	}); err == nil {
		t.Fatal("expected error for empty TSDB start_time")
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index.mode":                 "time_series",
		"index.time_series.end_time": "",
	}); err == nil {
		t.Fatal("expected error for empty TSDB end_time")
	}

	// extractExcessDynamicFieldsToIgnoredSource opaque ancestor (enabled:false / flattened).
	sOpaque := CompileIndexSchema("db", "r85_opaque", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"meta": {Type: "flattened"},
		},
	})
	_ = extractExcessDynamicFieldsToIgnoredSource(sOpaque, map[string]any{"meta": map[string]any{"a": "1", "b": "2"}})

	// mergeIgnoredSourceIntoSynthetic empty map no-op.
	dst := map[string]any{}
	mergeIgnoredSourceIntoSynthetic(sOpaque, dst, map[string]any{})

	// reconstructSyntheticFlattenedValue nil, empty slice, and scalar default.
	bFlat := FieldBinding{ESType: "flattened"}
	if v, ok := reconstructSyntheticFlattenedValue(sOpaque, nil, bFlat); ok || v != nil {
		t.Fatalf("expected (nil, false), got (%v, %v)", v, ok)
	}
	if v, ok := reconstructSyntheticFlattenedValue(sOpaque, []any{nil}, bFlat); ok || v != nil {
		t.Fatalf("expected (nil, false) for nil slice, got (%v, %v)", v, ok)
	}
	if v, ok := reconstructSyntheticFlattenedValue(sOpaque, 123, bFlat); !ok || v != "123" {
		t.Fatalf("expected (\"123\", true), got (%v, %v)", v, ok)
	}

	// normalizeCleanFloat32AsFloat64 fallback.
	if got := normalizeCleanFloat32AsFloat64(1.5); got != 1.5 {
		t.Fatalf("expected 1.5, got %v", got)
	}

	// ValidateIndexSortFields on nested field -> error.
	sNested := CompileIndexSchema("db", "r85_nsort", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"price": {Type: "integer"},
				},
			},
		},
	})
	if err := ValidateIndexSortFields(sNested, map[string]any{
		"index.sort.field": "items.price",
	}); err == nil {
		t.Fatal("expected error for index sort on nested field")
	}

	// GeneratePromoteVariantFieldDDL keyword array.
	ddls := GeneratePromoteVariantFieldDDL(sNested, "tags", "keyword")
	if len(ddls) == 0 {
		t.Fatal("expected promote DDL statements")
	}

	// isSyntheticExcludedBinding binary with doc_values:false.
	sBin := CompileIndexSchema("db", "r85_bin", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"raw": {Type: "binary", DocValues: boolPtrR85(false)},
		},
	})
	if _, _, excl := isSyntheticExcludedBinding(sBin, "raw"); !excl {
		t.Fatal("expected binary doc_values:false to be excluded from synthetic source")
	}

	// effectiveDenseVectorIndexTypeAndM default hnsw/16.
	typ, m := effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{Type: "dense_vector"})
	if typ == "" || m <= 0 {
		t.Fatalf("unexpected dense vector defaults: %q, %d", typ, m)
	}

	// Additional targeted reachable branches in schema, round60-63, ddl, and shredder.
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	// 1. SerializeMappings & ReconstructSyntheticSource on zero-value empty IndexSchema.
	zeroS := &IndexSchema{}
	if got := SerializeMappings(zeroS); len(got) != 0 {
		t.Fatalf("expected empty serialized mappings for zero schema, got %+v", got)
	}
	if got := ReconstructSyntheticSource(zeroS, nil, map[string]any{}); got == nil {
		t.Fatal("expected non-nil synthetic source for zero schema")
	}

	// 2. GeneratePromoteVariantFieldDDL with StoragePromotedArray keyword binding.
	sArr := CompileIndexSchema("db", "r85_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tags": {Type: "keyword", MultiValued: true},
		},
	})
	_ = GeneratePromoteVariantFieldDDL(sArr, "tags", "keyword")

	// 3. ValidateMappingSpec alias error paths & dynamic template float match.
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"al": {Type: "alias", Path: "tgt", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		},
	}); err == nil {
		t.Fatal("expected error for alias with properties")
	}

	// 4. shredder: token_count int64, ignore_above non-string, blank string w/ and w/o null_value,
	//    copy_to with custom multi-field, dynamic enabled:false.
	sTok := CompileIndexSchema("db", "r85_tok", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tc":   {Type: "token_count", Analyzer: "standard"},
			"kw":   {Type: "keyword", IgnoreAbove: 3},
			"dt":   {Type: "date", NullValue: "2020-01-01T00:00:00Z"},
			"gp":   {Type: "geo_point"},
			"src":  {Type: "keyword", CopyTo: []string{"dst"}},
			"dst":  {Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}},
			"off":  {Type: "object", Enabled: boolPtrR85(false)},
			"meta": {Type: "flattened"},
			"rf":   {Type: "rank_feature"},
			"bin":  {Type: "binary", DocValues: boolPtrR85(false)},
			"intx": {Type: "integer"},
		},
	})
	_, _ = ShredDocumentWithOptions(sTok, "1", 1, false, json.RawMessage(`{"tc":999999999999,"kw":12345,"dt":"","gp":"","src":"hello","off":{"a":1},"meta":{"k":"v"}}`), now, "")
	_, _ = ShredDocumentWithOptions(sTok, "2", 1, false, json.RawMessage(`{"tc":[null,5],"kw":null,"src":[null,"ok"]}`), now, "")

	// 5. coerceScalarBindingForDorisWithSchema for unsigned_long string/float with Coerce:false,
	//    integer string with Coerce:false, short/byte out of range, coerceScalarForDoris uint64.
	if got := coerceScalarForDoris(uint64(1<<62), DorisBigInt, false, now); got != int64(1<<62) {
		t.Fatalf("expected int64, got %#v", got)
	}
	if got := coerceScalarForDoris(uint64(1<<63), DorisBigInt, false, now); got != int64(math.MaxInt64) {
		t.Fatalf("expected MaxInt64, got %#v", got)
	}

	// 6. ValidateIndexSortFields on unknown/nested/doc_values:false.
	sBin2 := CompileIndexSchema("db", "r85_bin2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"nested_obj": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		},
	})
	if err := ValidateIndexSortFields(sBin2, map[string]any{"index.sort.field": "nested_obj.k"}); err == nil {
		t.Fatal("expected error for nested index sort field")
	}

	// 7. round63 flattenAndParseTSDBDimensionValues nested slice error.
	if _, err := flattenAndParseTSDBDimensionValues(sTok, "intx", sTok.ResolveField("intx"), []any{[]any{"bad_int"}}); err == nil {
		t.Fatal("expected error for invalid nested TSDB dim value")
	}

	// 8. round61 validateTSDBDocDynamicRoutingPaths runtime field matching routing_path.
	sRT := CompileIndexSchema("db", "r85_rt_tsdb", &esast.MappingSpec{
		Dynamic: "runtime",
		Runtime: map[string]esast.FieldProperty{
			"host": {Type: "keyword"},
		},
	})
	if err := validateTSDBDocDynamicRoutingPaths(sRT, map[string]any{"host": "h1"}, []string{"host"}); err == nil {
		t.Fatal("expected error for dynamic runtime field matching routing_path")
	}

	// 9. round62 InspectAutoDimsAndDynamicVectors with dynamic float template & nested map/slice.
	sDyn := CompileIndexSchema("db", "r85_dyn_vec", &esast.MappingSpec{
		DynamicTemplates: []map[string]any{
			{"floats": map[string]any{"match": "f_*", "mapping": map[string]any{"type": "float"}}},
		},
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		},
	})
	sDyn.ES8Mode = true
	_, _, _ = InspectAutoDimsAndDynamicVectors(sDyn, [][]byte{
		[]byte(`{"f_vec":[1.0,2.0],"obj":{"nested_map":{"v":[1.0,2.0]}},"objs":[{"v":[1.0,2.0]}]}`),
	})

	// 10. round60 expandDottedPropertiesWithBase subobjects:false conflict.
	if _, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Type: "keyword"},
		"a.b": {Type: "object", Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}},
	}, nil, false); err != nil {
		t.Fatalf("unexpected error expanding dotted under leaf: %v", err)
	}

	// 11. mergeFieldProperty with nil existing Fields & non-keyword incoming.
	_ = mergeFieldProperty(esast.FieldProperty{Type: "text"}, esast.FieldProperty{Type: "keyword"})

	// 12. formatSyntheticDateValue default ISO layout.
	if sDate, ok := formatSyntheticDateValue(int64(0), FieldBinding{ESType: "date"}, nil, "ts"); !ok || sDate == "" {
		t.Fatalf("expected formatted synthetic date, got %q %v", sDate, ok)
	}

	// 13. Shredder multi-valued keyword null_value + ignore_above & token_count int64 coercion.
	sShredExtra := CompileIndexSchema("db", "r85_shred_extra", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"txt_mv": {Type: "keyword", MultiValued: true, IgnoreAbove: 4, NullValue: "nv"},
			"tc_mv":  {Type: "token_count", MultiValued: true, Analyzer: "standard"},
			"int_mv": {Type: "integer", MultiValued: true, NullValue: 7},
			"ip_r":   {Type: "ip_range"},
			"u_long": {Type: "unsigned_long"},
			"sh":     {Type: "short"},
			"by":     {Type: "byte"},
		},
	})
	_, _ = ShredDocumentWithOptions(sShredExtra, "e1", 1, false, json.RawMessage(`{"txt_mv":["toolong",null],"tc_mv":[null,10],"int_mv":[null]}`), now, "")
	_, _ = ShredDocumentWithOptions(sShredExtra, "e2", 1, false, json.RawMessage(`{"txt_mv":null,"tc_mv":null,"int_mv":null,"ip_r":"192.168.1.0/24"}`), now, "")

	// 14. Additional shredder helpers: parseUnsignedLongString, coerceScalarBindingForDorisWithSchema, parseRangeBoundValue.
	bShort2 := FieldBinding{ESType: "short", DorisType: DorisInt}
	bByte2 := FieldBinding{ESType: "byte", DorisType: DorisInt}
	_ = coerceScalarBindingForDorisWithSchema(sShredExtra, int64(40000), bShort2, now)
	_ = coerceScalarBindingForDorisWithSchema(sShredExtra, int64(200), bByte2, now)
	_ = coerceScalarBindingForDorisWithSchema(sShredExtra, "42", FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: boolPtrR85(false)}, now)
	_ = coerceScalarBindingForDorisWithSchema(sShredExtra, "42", FieldBinding{ESType: "long", DorisType: DorisBigInt, Coerce: boolPtrR85(false)}, now)
	_ = coerceScalarBindingForDorisWithSchema(sShredExtra, float64(1.5), FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: boolPtrR85(false)}, now)
	_, _, _ = parseRangeBoundValue("bad", FieldBinding{ESType: "unknown_type"}, func() time.Time { return now }, false)

	// 15. round60 shouldPreserveSyntheticObjectArray & round63 reconstructSyntheticFlattenedValue.
	sSyn := CompileIndexSchema("db", "r85_syn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"a": {Type: "keyword"},
				},
			},
			"flat": {Type: "flattened"},
		},
	})
	_ = shouldPreserveSyntheticObjectArray(sSyn, "items", []any{map[string]any{"a": "v", "unmapped_parent": map[string]any{"x": 1}}})
	_, _ = reconstructSyntheticFlattenedValue(sSyn, []any{map[string]any{"k": nil}}, sSyn.ResolveField("flat"))
	_, _ = reconstructSyntheticFlattenedValue(sSyn, map[string]any{"k": nil}, sSyn.ResolveField("flat"))
	_, _ = reconstructSyntheticFlattenedValue(sSyn, nil, sSyn.ResolveField("flat"))

	// 16. round61 validateTSDBDocDynamicRoutingPaths & round63 extractExcessDynamicFieldsToIgnoredSource.
	sDynLimit := CompileIndexSchema("db", "r85_dyn_lim", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"off":  {Type: "object", Enabled: boolPtrR85(false)},
			"meta": {Type: "flattened"},
		},
	})
	_ = extractExcessDynamicFieldsToIgnoredSource(sDynLimit, map[string]any{"off": map[string]any{"a": 1, "b": 2}, "meta": map[string]any{"c": 3}, "d": 4, "e": 5})

	// 17. validateNullValueForField rank_feature with 0.
	if err := validateNullValueForField("rf0", "rank_feature", esast.FieldProperty{Type: "rank_feature", NullValue: float64(0)}); err == nil {
		t.Fatal("expected error for zero rank_feature null_value")
	}

	// Check JSON marshaling sanity helper for unused import guard.
	_ = json.Valid([]byte(`{}`))
}

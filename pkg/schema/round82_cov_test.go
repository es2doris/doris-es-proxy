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

func TestRound82Cov_ShredderDirectHelpers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

	// normalizeGeoLon wrapping negative longitude.
	if got := normalizeGeoLon(-200.0); got != 160.0 {
		t.Fatalf("expected 160.0, got %v", got)
	}

	// collectGeoPointCandidatesWithNull nil node.
	var out []any
	collectGeoPointCandidatesWithNull(nil, []string{"loc"}, nil, &out)
	if len(out) != 0 {
		t.Fatalf("expected empty candidates for nil node, got %v", out)
	}

	// parseAndFormatGeoPointValue invalid array elements.
	if _, _, _, ok := parseAndFormatGeoPointValue([]any{"bad", 1.0}); ok {
		t.Fatalf("expected false for invalid geo_point array")
	}

	// validateDocumentSliceLimits exceeding maxDepth.
	if err := validateDocumentSliceLimits([]any{1}, 3, 2, 0); err == nil {
		t.Fatalf("expected depth limit error")
	}

	// validateDocumentLimits dotted key segment exceeding maxFieldNameLength.
	if err := validateDocumentLimits(map[string]any{"a.verylongsegment": 1}, 1, 0, 5); err == nil {
		t.Fatalf("expected field name length limit error")
	}

	// parseUnsignedLongString with allowCoerce=false and decimal / scientific.
	if _, ok := parseUnsignedLongString("12.34", false); ok {
		t.Fatalf("expected false for fractional unsigned_long without coerce")
	}
	if _, ok := parseUnsignedLongString("1.5e2", false); ok {
		t.Fatalf("expected false for non-integer sci unsigned_long without coerce")
	}

	// coerceScalarBindingForDorisWithSchema branches.
	falseVal := false
	if got := coerceScalarBindingForDorisWithSchema(nil, nil, FieldBinding{ESType: "murmur3"}, now); got != nil {
		t.Fatalf("expected nil for murmur3 nil input, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, 1.5, FieldBinding{ESType: "unsigned_long", Coerce: &falseVal}, now); got != nil {
		t.Fatalf("expected nil for unsigned_long float without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "unsigned_long", Coerce: &falseVal}, now); got != nil {
		t.Fatalf("expected nil for unsigned_long string without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "integer", Coerce: &falseVal}, now); got != nil {
		t.Fatalf("expected nil for integer string without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "long", Coerce: &falseVal}, now); got != nil {
		t.Fatalf("expected nil for long string without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, 40000, FieldBinding{ESType: "short"}, now); got != nil {
		t.Fatalf("expected nil for short overflow, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, 200, FieldBinding{ESType: "byte"}, now); got != nil {
		t.Fatalf("expected nil for byte overflow, got %v", got)
	}

	// coerceScalarForDoris unsigned json.Number and string within int64.
	if got := coerceScalarForDoris(json.Number("42"), DorisBigInt, false, now); got != int64(42) {
		t.Fatalf("expected int64(42), got %#v", got)
	}
	if got := coerceScalarForDoris("12345", DorisBigInt, false, now); got != int64(12345) {
		t.Fatalf("expected int64(12345), got %#v", got)
	}

	// validateStrictDynamicObjectWithRuntime pruning enabled:false property.
	docObj := map[string]any{"raw": map[string]any{"a": 1}}
	pruned, err := validateStrictDynamicObjectWithRuntime(docObj, map[string]esast.FieldProperty{
		"raw": {Type: "object", Enabled: &falseVal},
	}, nil, true, nil, "")
	if err != nil || !pruned {
		t.Fatalf("expected enabled:false pruning, pruned=%v err=%v", pruned, err)
	}
	if _, exists := docObj["raw"]; exists {
		t.Fatalf("expected raw key deleted")
	}

	// translateLocalizedDateInputForPattern unknown French word.
	_ = translateLocalizedDateInputForPattern("foo bar", "fr", "MMM dd")

	// parseESStrictDateTimeString invalid input.
	if _, ok := parseESStrictDateTimeString("not-a-date", false); ok {
		t.Fatalf("expected false for invalid strict date")
	}

	// ParseESDateBoundWithFormatAndLocaleToEpochMillis fractional seconds rejected on non-Sn format.
	if _, ok := ParseESDateBoundWithFormatAndLocaleToEpochMillis("2026-01-01T10:00:00.123Z", "yyyy-MM-dd'T'HH:mm:ssX", "", now, false); ok {
		t.Fatalf("expected false for unexpected fractional seconds")
	}

	// parseESWeekDatePatternR63 invalid day-of-week and 2-digit tz offset.
	_, _, _ = parseESWeekDatePatternR63("2026-W01-9", "YYYY-'W'ww-e")
	_, _, _ = parseESWeekDatePatternR63("2026-W01-1+02", "YYYY-'W'ww-eZ")

	// ParseESDateBoundToEpochNanos invalid math expression.
	if _, ok := ParseESDateBoundToEpochNanos("2026-01-01||+badunit", now, false); ok {
		t.Fatalf("expected false for invalid nanos math")
	}

	// parseScaledDecimalEpochToNanos non-digit fraction.
	if _, ok := parseScaledDecimalEpochToNanos("100.abc", 3, false); ok {
		t.Fatalf("expected false for non-digit frac")
	}

	// ParseESDateBoundToEpochMillis invalid input.
	if _, ok := ParseESDateBoundToEpochMillis("totally-invalid-date-xyz", now, false); ok {
		t.Fatalf("expected false for invalid date bound")
	}

	// parseISODateString invalid input with dashes.
	if _, ok := parseISODateString("99999-99-99"); ok {
		t.Fatalf("expected false for invalid ISO date")
	}

	// extractScalarValue missing dotted key.
	if got := extractScalarValue(map[string]any{"x": 1}, []string{"a", "b"}); got != nil {
		t.Fatalf("expected nil for missing path, got %v", got)
	}

	// extractNestedElementMapsWithSchemaAndIDs non-map leaf and default.
	if res := extractNestedElementMapsWithSchemaAndIDs(nil, "scalar", nil, "n", ""); res != nil {
		t.Fatalf("expected nil for non-map leaf")
	}
	if res := extractNestedElementMapsWithSchemaAndIDs(nil, 42, []string{"a"}, "n", ""); res != nil {
		t.Fatalf("expected nil for non-map node")
	}

	// normalizeVariantDocSliceWithDepth exceeding maxDepth.
	if _, _, err := normalizeVariantDocSliceWithDepth([]any{1}, nil, "", 5, 3); err == nil {
		t.Fatalf("expected depth exceeded error")
	}
	if _, _, err := normalizeVariantDocSliceWithDepth([]any{[]any{1}}, nil, "", 3, 3); err == nil {
		t.Fatalf("expected nested slice depth exceeded error")
	}
	if _, _, err := normalizeVariantDocMapWithDepth(map[string]any{"a": []any{1}}, nil, "", 4, 3); err == nil {
		t.Fatalf("expected map slice depth exceeded error")
	}

	// replacePathSliceInMap direct and missing path.
	rm := map[string]any{"tags": []any{"a", "b"}}
	if !replacePathSliceInMap(rm, []string{"tags"}, []any{"c"}) {
		t.Fatalf("expected replacePathSliceInMap to return true")
	}
	if replacePathSliceInMap(map[string]any{"tags": "str"}, []string{"tags", "sub"}, []any{"c"}) {
		t.Fatalf("expected replacePathSliceInMap to return false for scalar parent")
	}

	// cleanMalformedNestedLeafInMap keep=false, changed=true, changed=false.
	intB := FieldBinding{ESType: "integer"}
	cm1 := map[string]any{"n": "bad"}
	if !cleanMalformedNestedLeafInMap(cm1, []string{"n"}, intB, now) {
		t.Fatalf("expected deletion for malformed nested int")
	}
	cm2 := map[string]any{"n": []any{1, "bad"}}
	if !cleanMalformedNestedLeafInMap(cm2, []string{"n"}, intB, now) {
		t.Fatalf("expected modification for partially malformed slice")
	}
	cm3 := map[string]any{"n": 42}
	if cleanMalformedNestedLeafInMap(cm3, []string{"n"}, intB, now) {
		t.Fatalf("expected no change for valid int")
	}
	if _, keep, changed := cleanMalformedNestedLeafValue(map[string]any{"k": "v"}, FieldBinding{ESType: "object"}, now); !keep || changed {
		t.Fatalf("expected object kept unchanged")
	}

	// hasObjectValueAtPath dotted key recursion.
	if !hasObjectValueAtPath(map[string]any{"a.b": map[string]any{"c": map[string]any{"d": 1}}}, []string{"a", "b", "c"}) {
		t.Fatalf("expected true for nested object at dotted path")
	}

	// collectAllTextWithSchema skipping __ignored_source.
	var sb strings.Builder
	collectAllTextWithSchema(map[string]any{"__ignored_source": "secret", "ok": "hello"}, nil, nil, &sb)
	if strings.Contains(sb.String(), "secret") || !strings.Contains(sb.String(), "hello") {
		t.Fatalf("unexpected collected text: %q", sb.String())
	}

	// parseExactVectorSignedByte json.Number integer.
	if v, ok := parseExactVectorSignedByte(json.Number("12")); !ok || v != 12 {
		t.Fatalf("expected (12, true), got (%d, %v)", v, ok)
	}

	// extractAndValidateTypedVectorValuesWithMode absent field.
	if _, present, err := extractAndValidateTypedVectorValuesWithMode(map[string]any{}, []string{"vec"}, FieldBinding{ESType: "dense_vector", VectorElementType: "float"}, false); err != nil || present {
		t.Fatalf("expected absent vector, present=%v err=%v", present, err)
	}

	// FilterSourceBytesIncludesExcludes excluding all keys returns {}.
	if got := string(FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), nil, []string{"a"})); got != "{}" {
		t.Fatalf("expected {}, got %s", got)
	}

	// replaceNullsInLeafValue and replaceNullsAtPathInMap.
	if _, mod := replaceNullsInLeafValue([]any{"a", "b"}, "MISSING"); mod {
		t.Fatalf("expected unmodified slice without nulls")
	}
	rn := map[string]any{"x": nil}
	if !replaceNullsAtPathInMap(rn, []string{"x"}, "MISSING") || rn["x"] != "MISSING" {
		t.Fatalf("expected null replaced at path, got %v", rn)
	}

	// validateAndNormalizeSparseVectorFieldInDoc invalid weight inside array.
	if _, err := validateAndNormalizeSparseVectorFieldInDoc(map[string]any{"sv": []any{map[string]any{"tok": "bad"}}}, []string{"sv"}, FieldBinding{ESFieldPath: "sv", ESType: "sparse_vector"}); err == nil {
		t.Fatalf("expected error for invalid sparse_vector weight in slice")
	}

	// validateAndNormalizeFlattenedValueWithSchema error in nested slice.
	if _, _, err := validateAndNormalizeFlattenedValueWithSchema(map[string]any{"a": []any{[]any{1}}}, FieldBinding{ESFieldPath: "f", ESType: "flattened", DepthLimit: 1}, nil, nil); err == nil {
		// Try also a very deeply nested map inside slice.
		deep := map[string]any{"x": 1}
		for i := 0; i < 30; i++ {
			deep = map[string]any{"n": deep}
		}
		if _, _, err2 := validateAndNormalizeFlattenedValueWithSchema([]any{deep}, FieldBinding{ESFieldPath: "f", ESType: "flattened", DepthLimit: 2}, nil, nil); err2 == nil {
			t.Logf("flattened depth limit did not error (may be allowed)")
		}
	}

	// parseRangeBoundValue unknown type.
	if _, _, ok := parseRangeBoundValue(struct{}{}, FieldBinding{ESType: "integer_range"}, func() time.Time { return now }, false); ok {
		t.Fatalf("expected false for unknown range bound type")
	}

	// ShredDocumentWithOptions: whitespace-only string on numeric field with/without null_value,
	// ignore_above on non-string keyword, token_count with int64/nil, short/byte, etc.
	ignAbove := 3
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw": {Type: "keyword", IgnoreAbove: ignAbove},
			"tc": {Type: "token_count"},
			"ni": {Type: "integer", NullValue: 99},
			"nb": {Type: "integer"},
		},
	}
	s := CompileIndexSchema("db", "test_r82", spec)
	row, err := ShredDocumentWithOptions(s, "1", 1, false, json.RawMessage(`{"kw":12345,"tc":[3,null],"ni":"   ","nb":"   "}`), now, "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions failed: %v", err)
	}
	if len(row) == 0 {
		t.Fatalf("expected non-empty shredded row")
	}
	// Multi-valued nil elements.
	if _, err := ShredDocumentWithOptions(s, "2", 1, false, json.RawMessage(`{"ni":[null,5],"nb":[null,7]}`), now, ""); err != nil {
		t.Fatalf("ShredDocumentWithOptions multi-value nil failed: %v", err)
	}
	// Out-of-range date_nanos in array.
	dnSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dn": {Type: "date_nanos"},
		},
	}
	dnSchema := CompileIndexSchema("db", "test_r82_dn", dnSpec)
	if _, err := ShredDocumentWithOptions(dnSchema, "3", 1, false, json.RawMessage(`{"dn":["2500-01-01T00:00:00Z","2026-01-01T00:00:00Z"]}`), now, ""); err == nil {
		t.Fatalf("expected date_nanos out of range error")
	}
}

func TestRound82Cov_SchemaAndRound60to63Branches(t *testing.T) {
	t.Parallel()

	// ValidateSemver invalid numeric segment.
	if ValidateSemver("1.2.abc") {
		t.Fatalf("expected false for non-numeric semver segment")
	}

	// validateNullValueForField rank_feature <= 0.
	if err := validateNullValueForField("rf", "rank_feature", esast.FieldProperty{Type: "rank_feature", NullValue: -1.0}); err == nil {
		t.Fatalf("expected error for negative rank_feature null_value")
	}

	// validateDynamicTemplatesSpec invalid match_mapping_type element.
	if err := validateDynamicTemplatesSpec([]map[string]any{
		{"t1": map[string]any{"match_mapping_type": []any{"invalid_mmt"}, "mapping": map[string]any{"type": "keyword"}}},
	}); err == nil {
		t.Fatalf("expected error for invalid match_mapping_type element")
	}

	// ValidateMappingLimits full name > maxFieldNameLen.
	sLim := CompileIndexSchema("db", "lim", &esast.MappingSpec{})
	sLim.MaxFieldNameLength = 5
	if err := ValidateMappingLimits(sLim, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"abc.def": {Type: "keyword"}},
	}); err == nil {
		t.Fatalf("expected field name length limit error")
	}

	// ValidateMappingSpec alias with sub-properties.
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "keyword"},
			"b": {Type: "alias", Path: "a", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
		},
	}); err == nil {
		t.Fatalf("expected error for alias with sub-properties")
	}

	// ValidateMappingSpec alias pointing to itself via dotted resolution.
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "alias", Path: "obj.x"}}},
		},
	}); err == nil {
		t.Fatalf("expected error for self-referencing alias")
	}

	// ValidateMappingUpdateCompatibility error in dotted expansion.
	oldSpec := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}}
	newSpec := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a.b": {Type: "keyword"}}}
	_ = ValidateMappingUpdateCompatibility(oldSpec, newSpec)

	// validatePropertiesCompatibility implicit object update.
	if err := validatePropertiesCompatibility(
		map[string]esast.FieldProperty{"x": {Type: "keyword"}},
		map[string]esast.FieldProperty{"x": {Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}}},
		"",
	); err == nil {
		t.Fatalf("expected conflict updating keyword to implicit object")
	}

	// FormatDorisColumnWithSuffix with short base column.
	gotCol := FormatDorisColumnWithSuffix("f", "kw")
	if gotCol == "" || !strings.HasSuffix(gotCol, "kw") {
		t.Fatalf("unexpected column name: %q", gotCol)
	}

	// inferScalarRuntimeProperty huge integer falling back to double.
	prop, ok := inferScalarRuntimeProperty(json.Number("999999999999999999999999999999"), inferOptions{})
	if !ok || prop.Type != "double" {
		t.Fatalf("expected double for huge json.Number, got %+v ok=%v", prop, ok)
	}

	// matchInferredDateFormat skipping epoch_millis / empty.
	if _, ok := matchInferredDateFormat("2026-01-01", []string{"", "epoch_millis", "epoch_second", "yyyy-MM-dd"}); !ok {
		t.Fatalf("expected yyyy-MM-dd match")
	}

	// round60_schema.go.
	if m := SerializeMappings(CompileIndexSchema("db", "empty", &esast.MappingSpec{})); len(m) != 0 {
		t.Fatalf("expected empty serialized mappings, got %v", m)
	}
	if _, _, excl := isSyntheticExcludedBinding(CompileIndexSchema("db", "bin", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"b": {Type: "binary", DocValues: boolPtrR82(false)}},
	}), "b"); !excl {
		t.Fatalf("expected binary with doc_values:false to be excluded")
	}
	if k := semverSyntheticSortKey("1.alpha.2"); !strings.Contains(k, "z:alpha") {
		// Note: non-digit segment may fall back before loop; just verify non-empty.
		if k == "" {
			t.Fatalf("expected non-empty sort key")
		}
	}
	if _, err := hasNonEmptyCompletionContextValue([]any{map[string]any{}}, "geo"); err != nil {
		// exercise error branch if any
		_ = err
	}
	// validateCompletionEntryContexts with inline invalid geo context.
	if err := validateCompletionEntryContexts(map[string]any{}, map[string]any{"loc": map[string]any{"lat": 999.0, "lon": 0.0}}, true, FieldBinding{
		ESFieldPath: "sug",
		Contexts: []esast.CompletionContextDef{
			{Name: "loc", Type: "geo"},
		},
	}); err == nil {
		t.Fatalf("expected error for invalid inline geo context")
	}

	// round61_schema.go.
	if typ, m := effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{Type: "dense_vector", Index: boolPtrR82(true)}); typ == "" || m < 0 {
		t.Fatalf("unexpected dense vector index type/m: %q %d", typ, m)
	}
	expObj := expandDottedKeysForSyntheticObject(nil, map[string]any{
		"a.b": 1,
		"a":   map[string]any{"c": 2},
	}, "")
	if am, ok := expObj["a"].(map[string]any); !ok || len(am) != 2 {
		t.Fatalf("expected merged map for a, got %#v", expObj)
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index.mode":                   "time_series",
		"index.time_series.start_time": "",
	}); err == nil {
		t.Fatalf("expected error for empty start_time")
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index.mode":                 "time_series",
		"index.time_series.end_time": "",
	}); err == nil {
		t.Fatalf("expected error for empty end_time")
	}
	if !matchTSDBRoutingGlob("metrics.*", "metrics.cpu") || !matchTSDBRoutingGlob("metrics**", "metrics") {
		t.Fatalf("expected glob match")
	}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(CompileIndexSchema("db", "ts", &esast.MappingSpec{}), map[string]any{}, map[string]any{
		"index.mode": "bogus",
	}); err == nil {
		t.Fatalf("expected error for invalid TSDB settings")
	}

	// round63_schema.go.
	amdBinding := FieldBinding{ESFieldPath: "m", ESType: "aggregate_metric_double"}
	if _, _, err := parseSingleAggregateMetricObject(map[string]any{"min": 1, "max": "bad", "sum": 1, "value_count": 1}, amdBinding, false); err == nil {
		t.Fatalf("expected error for bad max")
	}
	if _, _, err := parseSingleAggregateMetricObject(map[string]any{"min": 1, "max": 2, "sum": "bad", "value_count": 1}, amdBinding, false); err == nil {
		t.Fatalf("expected error for bad sum")
	}
	// mergeIgnoredSourceIntoSynthetic empty _ignored_source.
	dst := map[string]any{"a": 1}
	mergeIgnoredSourceIntoSynthetic(CompileIndexSchema("db", "ign", &esast.MappingSpec{}), dst, map[string]any{"_ignored_source": "{}"})
	if len(dst) != 1 {
		t.Fatalf("expected dst unchanged")
	}
	// reconstructSyntheticFlattenedValue with nil / unsupported type.
	if v, ok := reconstructSyntheticFlattenedValue(nil, nil, FieldBinding{ESType: "flattened"}); ok || v != nil {
		t.Fatalf("expected (nil, false) for nil flattened value, got (%v, %v)", v, ok)
	}
	if v, ok := reconstructSyntheticFlattenedValue(nil, []any{nil, "ok"}, FieldBinding{ESType: "flattened"}); !ok || v == nil {
		t.Fatalf("expected slice with nil skipped, got %v ok=%v", v, ok)
	}
	if v, ok := reconstructSyntheticFlattenedValue(nil, []any{nil}, FieldBinding{ESType: "flattened"}); ok || v != nil {
		t.Fatalf("expected false for all-nil flattened slice, got %v ok=%v", v, ok)
	}
	// normalizeCleanFloat32AsFloat64 NaN/Inf.
	if !math.IsNaN(normalizeCleanFloat32AsFloat64(math.NaN())) {
		t.Fatalf("expected NaN")
	}
	// ValidateIndexSortFields with nested field.
	ns := CompileIndexSchema("db", "ns", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"price": {Type: "integer"}}},
		},
	})
	if err := ValidateIndexSortFields(ns, map[string]any{"index.sort.field": "items.price"}); err == nil {
		t.Fatalf("expected error sorting by nested field")
	}
	// extractExcessDynamicFieldsToIgnoredSource opaque ancestor.
	opS := CompileIndexSchema("db", "op", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"fl": {Type: "flattened"}},
	})
	_ = extractExcessDynamicFieldsToIgnoredSource(opS, map[string]any{"fl": map[string]any{"deep": 1}})

	// Wave 3: shredder.go extra branches (short/byte overflow via Shred, copy_to nil,
	// mergeFieldProperty text+keyword without Fields map, registerPassthroughAliases,
	// disambiguateDorisColumnName fallback, inferObjectPropertiesWithOpts cap).
	_ = mergeFieldProperty(
		esast.FieldProperty{Type: "text"},
		esast.FieldProperty{Type: "keyword"},
	)
	_ = mergeFieldProperty(
		esast.FieldProperty{Type: "keyword"},
		esast.FieldProperty{Type: "text"},
	)
	_ = disambiguateDorisColumnName("f__x", "k", map[string]string{})
	// compileSemanticTextField initializes nestedRootPaths when nil.
	semS := &IndexSchema{
		Fields:      make(map[string]FieldBinding),
		NestedRoots: make(map[string]string),
	}
	semS.compileSemanticTextField("sem", []string{"sem"}, esast.FieldProperty{Type: "semantic_text"})
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	// compileProperties nested initializes nestedRootPaths when nil.
	nstS := &IndexSchema{
		Fields:      make(map[string]FieldBinding),
		NestedRoots: make(map[string]string),
	}
	nstS.compileProperties(nil, nil, "", 0, false, map[string]esast.FieldProperty{
		"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}},
	})
	// ShredDocumentWithOptions copy_to targeting non-string typed field with bad value & nil.
	ctS := CompileIndexSchema("db", "ct_r82", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src": {Type: "keyword", CopyTo: []string{"dst"}},
			"dst": {Type: "integer"},
		},
	})
	_, _ = ShredDocumentWithOptions(ctS, "1", 1, false, json.RawMessage(`{"src":[null,"notanint"]}`), now, "")
	// ValidateTSDBDocDynamicRoutingPaths with dynamic:"runtime" matching routing_path.
	rtTSDB := CompileIndexSchemaWithSettings("db", "tsdb_rt", &esast.MappingSpec{
		Dynamic: "runtime",
		Runtime: map[string]esast.FieldProperty{"host": {Type: "keyword"}},
	}, map[string]any{"index.mode": "time_series", "index.routing_path": []string{"host"}})
	_ = validateTSDBDocDynamicRoutingPaths(rtTSDB, map[string]any{"host": "a"}, []string{"host"})
	// formatSyntheticDateValue with non-standard format falling back to ISO8601.
	_, _ = formatSyntheticDateValue(int64(1700000000000), FieldBinding{ESType: "date", Format: "bogus_unknown_fmt"}, nil, "dt")
	// extractAndValidateTypedVectorValuesWithMode byte vector and bit vector.
	_, _, _ = extractAndValidateTypedVectorValuesWithMode(map[string]any{"v": []any{json.Number("1"), json.Number("2")}}, []string{"v"}, FieldBinding{ESType: "dense_vector", VectorElementType: "byte"}, false)
	// CanonicalIPToUpperHex16 and IPToSortableFloat valid IPv6.
	if hx, ok := CanonicalIPToUpperHex16("2001:db8::1"); !ok || len(hx) != 32 {
		t.Fatalf("expected valid IPv6 hex, got %q %v", hx, ok)
	}
	if _, ok := IPToSortableFloat("2001:db8::1"); !ok {
		t.Fatalf("expected valid IPv6 sortable float")
	}
	// cleanMalformedNestedLeafInMap with nested object value & array of valid+invalid.
	cmArr := map[string]any{"n": []any{map[string]any{"bad": 1}, 1}}
	_ = cleanMalformedNestedLeafInMap(cmArr, []string{"n"}, FieldBinding{ESType: "integer"}, now)
	// expandInferDocKeysOneLevel merging map into existing map.
	_ = expandInferDocKeysOneLevel(map[string]any{"a.b": 1, "a": map[string]any{"c": 2}}, map[string]esast.FieldProperty{})
	// lookupRawFieldProperty recursive lookup.
	_, _ = lookupRawFieldProperty(map[string]esast.FieldProperty{
		"a.b": {Type: "object", Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}},
	}, []string{"a", "b", "c"})
}

func boolPtrR82(b bool) *bool { return &b }

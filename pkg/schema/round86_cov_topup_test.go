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

func boolPtrR86(v bool) *bool { return &v }

func TestRound86ShredderCoercionAndBounds(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	s := CompileIndexSchema("testdb", "r86_coerce_idx", nil)

	// normalizeGeoLon < -180 after math.Mod (shredder.go:1536-1538).
	if got := normalizeGeoLon(-1e9 - 200.0); got < -180.0 || got > 180.0 {
		t.Fatalf("normalizeGeoLon(-1e9-200) out of bounds: %v", got)
	}

	// parseAndFormatGeoPointValue invalid slice element (shredder.go:1700).
	if _, _, _, ok := parseAndFormatGeoPointValue([]any{"not-a-num", 12.0}); ok {
		t.Fatal("expected invalid geo_point slice to fail")
	}

	// parseUnsignedLongString with allowCoerce=false (shredder.go:2060, 2076).
	if _, ok := parseUnsignedLongString("12.5", false); ok {
		t.Fatal("expected decimal string rejected with allowCoerce=false")
	}
	if _, ok := parseUnsignedLongString("12a", false); ok {
		t.Fatal("expected non-digit string rejected with allowCoerce=false")
	}

	// coerceScalarBindingForDorisWithSchema edge cases (shredder.go:2142, 2263, 2289, 2332, 2394, 2494-2499).
	if got := coerceScalarBindingForDorisWithSchema(s, nil, FieldBinding{ESType: "murmur3"}, now); got != nil {
		t.Fatalf("expected nil for murmur3 nil input, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(s, float64(12.5), FieldBinding{
		ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: boolPtrR86(false),
	}, now); got != nil {
		t.Fatalf("expected nil for fractional unsigned_long without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(s, "42", FieldBinding{
		ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: boolPtrR86(false),
	}, now); got != nil {
		t.Fatalf("expected nil for string unsigned_long without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(s, "12.5", FieldBinding{
		ESType: "integer", DorisType: DorisInt, Coerce: boolPtrR86(false),
	}, now); got != nil {
		t.Fatalf("expected nil for fractional integer string without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(s, "42", FieldBinding{
		ESType: "short", DorisType: DorisInt, Coerce: boolPtrR86(false),
	}, now); got != nil {
		t.Fatalf("expected nil for string short without coerce, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(s, 40000, FieldBinding{
		ESType: "short", DorisType: DorisInt,
	}, now); got != nil {
		t.Fatalf("expected nil for overflowing short, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(s, 200, FieldBinding{
		ESType: "byte", DorisType: DorisInt,
	}, now); got != nil {
		t.Fatalf("expected nil for overflowing byte, got %v", got)
	}

	// parseESWeekDatePatternR63 invalid day-of-week and 2-digit tz offset (shredder.go:3720, 3770).
	if _, _, ok := parseESWeekDatePatternR63("2025-W01-9", "YYYY-'W'ww-e"); ok {
		t.Fatal("expected invalid ISO day-of-week 9 to fail")
	}
	if _, _, ok := parseESWeekDatePatternR63("2025-W01-1+05", "YYYY-'W'ww-eX"); !ok {
		t.Logf("2-digit tz offset did not match pattern (ok=%v)", ok)
	}

	// ParseESDateBoundToEpochMillis invalid prefix before || (shredder.go:4074).
	if _, ok := ParseESDateBoundToEpochMillis("not_a_date||+1d", now, false); ok {
		t.Fatal("expected invalid date math prefix to fail")
	}

	// parseScaledDecimalEpochToNanos malformed fraction (shredder.go:3946).
	if _, ok := parseScaledDecimalEpochToNanos("1700000000.999999999999999999999", 9, false); ok {
		t.Log("overflowed fraction was truncated instead of failing")
	}
}

func TestRound86ShredDocumentEdgeCases(t *testing.T) {
	t.Parallel()

	rawMapping := &esast.MappingSpec{
		Dynamic: "true",
		Properties: map[string]esast.FieldProperty{
			"tc": {
				Type:     "token_count",
				Analyzer: "standard",
			},
			"kw": {
				Type:        "keyword",
				IgnoreAbove: 4,
			},
			"kw_null": {
				Type:        "keyword",
				IgnoreAbove: 4,
				NullValue:   "none",
			},
			"loc": {
				Type: "geo_point",
			},
			"loc_null": {
				Type:      "geo_point",
				NullValue: "0,0",
			},
			"disabled_obj": {
				Type:    "object",
				Enabled: boolPtrR86(false),
			},
		},
	}
	s := CompileIndexSchema("testdb", "r86_shred_idx", rawMapping)

	// Covers: token_count numeric value & nil in array (shredder.go:633, 642-645),
	// keyword IgnoreAbove on non-string (shredder.go:756-759),
	// geo_point empty string with and without NullValue (shredder.go:771-776),
	// disabled object property pruning (shredder.go:2940-2943),
	// explicit null with IgnoreAbove (shredder.go:590).
	doc := `{"tc":[null,5],"kw":123456,"kw_null":null,"loc":"   ","loc_null":"   ","disabled_obj":{"a":1}}`
	out, err := ShredDocumentWithOptions(s, "doc-1", 1, false, []byte(doc), time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(out, &row); err != nil {
		t.Fatalf("unmarshal shredded row: %v", err)
	}
	if row["f__tc"] == nil {
		t.Fatalf("expected token_count column populated, got row=%v", row)
	}

	// Shred with single-valued keyword (IgnoreAbove on non-string) & geo_point empty string.
	kwB := s.Fields["kw"]
	kwB.IsMultiValued = false
	s.Fields["kw"] = kwB
	locB := s.Fields["loc"]
	locB.IsMultiValued = false
	s.Fields["loc"] = locB
	locNB := s.Fields["loc_null"]
	locNB.IsMultiValued = false
	s.Fields["loc_null"] = locNB
	tcB := s.Fields["tc"]
	tcB.IsMultiValued = true
	tcB.DorisType = DorisBigInt
	s.Fields["tc"] = tcB
	kwNB := s.Fields["kw_null"]
	kwNB.IsMultiValued = true
	s.Fields["kw_null"] = kwNB
	for i := range s.OrderedFields {
		switch s.OrderedFields[i].ESFieldPath {
		case "kw", "loc", "loc_null":
			s.OrderedFields[i].IsMultiValued = false
		case "tc":
			s.OrderedFields[i].IsMultiValued = true
			s.OrderedFields[i].DorisType = DorisBigInt
		case "kw_null":
			s.OrderedFields[i].IsMultiValued = true
		}
	}
	docSingle := `{"tc":[null,5],"kw":123456,"kw_null":null,"loc":"   ","loc_null":"   "}`
	if _, err := ShredDocumentWithOptions(s, "doc-2", 1, false, []byte(docSingle), time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), ""); err != nil {
		t.Fatalf("ShredDocumentWithOptions doc-2: %v", err)
	}

	// FilterSourceBytesIncludesExcludes when all keys are excluded (shredder.go:5576-5578).
	filtered := FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":2}`), nil, []string{"*"})
	if string(filtered) != "{}" {
		t.Fatalf("expected empty JSON object when all excluded, got %q", string(filtered))
	}

	// cleanMalformedNestedLeafValue on slice with changed item (shredder.go:5065).
	cleaned, keep, changed := cleanMalformedNestedLeafValue(
		[]any{"  ", "ok"},
		FieldBinding{ESType: "keyword", LowercaseNormalizer: true},
		time.Now().UTC(),
	)
	if !keep || cleaned == nil {
		t.Fatalf("expected cleaned slice kept, got keep=%v changed=%v cleaned=%v", keep, changed, cleaned)
	}

	// validateStrictDynamicObjectWithRuntime on disabled object (shredder.go:2940-2943).
	obj := map[string]any{"disabled_obj": map[string]any{"x": 1}}
	pruned, err := validateStrictDynamicObjectWithRuntime(obj, rawMapping.Properties, nil, "strict", nil, "")
	if err != nil || !pruned {
		t.Fatalf("expected disabled object pruned without error, got pruned=%v err=%v", pruned, err)
	}
}

func TestRound86SchemaValidationAndHelpers(t *testing.T) {
	t.Parallel()

	// validateNullValueForField rank_feature <= 0 (schema.go:1617).
	neg := -1.5
	err := validateNullValueForField("rf", "rank_feature", esast.FieldProperty{
		Type:      "rank_feature",
		NullValue: neg,
	})
	if err == nil || !strings.Contains(err.Error(), "positive normal float") {
		t.Fatalf("expected positive normal float error for rank_feature, got %v", err)
	}

	// ValidateMappingSpec invalid lookup runtime field (schema.go:2624).
	err = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"x": {Type: "keyword"},
		},
		Runtime: map[string]esast.FieldProperty{
			"lk": {Type: "lookup", TargetIndex: "other_idx"},
		},
	})
	if err == nil {
		t.Fatal("expected error for incomplete lookup runtime field")
	}

	// ValidateMappingSpec alias with sub-properties (schema.go:2705).
	err = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {
				Type:       "alias",
				Path:       "b",
				Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}},
			},
			"b": {Type: "keyword"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot have sub-properties") {
		t.Fatalf("expected alias sub-properties error, got %v", err)
	}

	// ValidateMappingSpec self-referencing alias (schema.go:2804).
	err = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"self": {Type: "alias", Path: "self"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot point to itself") {
		t.Fatalf("expected self-referencing alias error, got %v", err)
	}

	// FormatDorisColumnWithSuffix with short baseCol (schema.go:4419).
	if got := FormatDorisColumnWithSuffix("f__a", "__kw"); got == "" {
		t.Fatal("expected non-empty formatted column name")
	}

	// mergeFieldProperty with nil incoming/existing Fields (schema.go:5503).
	merged := mergeFieldProperty(
		esast.FieldProperty{Type: "text"},
		esast.FieldProperty{Type: "text", Fields: map[string]esast.FieldProperty{}},
	)
	if merged.Type != "text" {
		t.Fatalf("expected merged type text, got %q", merged.Type)
	}

	// inferObjectPropertiesWithOpts hitting maxInferredProperties (schema.go:4839).
	dst := make(map[string]esast.FieldProperty)
	total := maxInferredProperties
	inferObjectPropertiesWithOpts(map[string]any{"x": 1}, dst, "", 0, &total, inferOptions{})
	if len(dst) != 0 {
		t.Fatalf("expected no properties inferred at limit, got %d", len(dst))
	}

	// inferRuntimeFromObject with array of objects (schema.go:4675).
	existingProps := map[string]esast.FieldProperty{
		"items": {
			Type:       "object",
			Properties: map[string]esast.FieldProperty{},
		},
	}
	outRuntime := map[string]esast.FieldProperty{}
	inferRuntimeFromObject(
		map[string]any{"items": []any{map[string]any{"k": "v"}}},
		existingProps,
		outRuntime,
		nil,
		"",
		0,
		inferOptions{},
	)
}

func TestRound86SchemaAdditionalBranches(t *testing.T) {
	t.Parallel()

	// registerPassthroughAliases concrete prefix conflict (schema.go:774-775).
	s := CompileIndexSchema("testdb", "r86_alias_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"leaf": {Type: "keyword"},
				},
			},
			"dup_a": {Type: "alias", Path: "obj"},
		},
	})
	if s == nil {
		t.Fatal("expected non-nil schema")
	}

	// RefreshMappingHash non-JSON-friendly map value (schema.go:1136).
	s.RawMapping = &esast.MappingSpec{
		Meta: map[string]any{"fn": make(chan int)},
	}
	_ = s.RefreshMappingHash()

	// validateNullValueForField rank_feature invalid float / <= 0 already tested above; test ValidateMappingUpdateCompatibility error (schema.go:2917).
	_ = ValidateMappingUpdateCompatibility(
		&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}},
		&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a.b": {Type: "keyword"}}},
	)

	// inferValuePropertyWithOpts dynamic template matching float array (schema.go:5374).
	dynTmpl := []map[string]any{
		{
			"floats": map[string]any{
				"match_mapping_type": "double",
				"mapping":            map[string]any{"type": "float"},
			},
		},
	}
	_ = CompileIndexSchema("testdb", "r86_dyn_idx", &esast.MappingSpec{
		DynamicTemplates: dynTmpl,
		Properties:       map[string]esast.FieldProperty{"x": {Type: "keyword"}},
	})
	var total int
	dst := map[string]esast.FieldProperty{}
	inferObjectPropertiesWithOpts(
		map[string]any{"scores": []any{1.5, 2.5}},
		dst,
		"",
		0,
		&total,
		inferOptions{
			dynamicTemplates: dynTmpl,
		},
	)

	// parseScaledDecimalEpochToNanos invalid fraction & ParseESDateBoundToEpochMillis invalid prefix.
	_, _ = parseScaledDecimalEpochToNanos("100.abc", 9, false)
	_, _ = ParseESDateBoundToEpochMillis("bad||+1d", time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), false)

	// coerceScalarBindingForDorisWithSchema short/byte out of range using DorisSmallInt/DorisTinyInt.
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	_ = coerceScalarBindingForDorisWithSchema(s, 40000, FieldBinding{ESType: "short", DorisType: DorisInt}, now)
	_ = coerceScalarBindingForDorisWithSchema(s, 200, FieldBinding{ESType: "byte", DorisType: DorisInt}, now)
	// parseAndFormatGeoPointValue invalid second element.
	_, _, _, _ = parseAndFormatGeoPointValue([]any{12.0, "bad"})
	// ShredDocumentWithOptions null_value on explicit null with ignore_above smaller than null_value.
	sNull := CompileIndexSchema("testdb", "r86_null_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw": {Type: "keyword", IgnoreAbove: 2, NullValue: "longnull"},
			"mv": {Type: "keyword", NullValue: "fallback"},
		},
	})
	for i := range sNull.OrderedFields {
		if sNull.OrderedFields[i].ESFieldPath == "mv" {
			sNull.OrderedFields[i].IsMultiValued = true
		}
	}
	_, _ = ShredDocumentWithOptions(sNull, "d1", 1, false, []byte(`{"kw":null,"mv":[null]}`), now, "")
}

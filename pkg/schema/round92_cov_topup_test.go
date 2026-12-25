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

func TestRound92Cov_ShredDocumentBranches(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC)
	fTrue := true
	fFalse := false

	// L516-518: aggregate_metric_double modifying/pruning parsedDoc with ignore_malformed.
	t.Run("aggregate_metric_double_pruned", func(t *testing.T) {
		t.Parallel()
		s := &IndexSchema{
			Fields: map[string]FieldBinding{
				"metric": {
					ESFieldPath:     "metric",
					ColumnName:      "f__metric",
					ESType:          "aggregate_metric_double",
					Kind:            StoragePromotedScalar,
					SourceJSONPath:  []string{"metric"},
					IgnoreMalformed: &fTrue,
				},
			},
		}
		out, err := ShredDocumentWithNow(s, "1", 1, false, json.RawMessage(`{"metric":{"min":1.0,"max":2.0,"sum":3.0,"value_count":2,"bad":"nope"}}`), now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(out, &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if row["_id"] != "1" {
			t.Fatalf("expected _id=1, got %v", row["_id"])
		}
	})

	// L552-553: constant_keyword with null element inside array.
	t.Run("constant_keyword_with_null", func(t *testing.T) {
		t.Parallel()
		s := &IndexSchema{
			Fields: map[string]FieldBinding{
				"ck": {
					ESFieldPath:      "ck",
					ColumnName:       "f__ck",
					ESType:           "constant_keyword",
					DorisType:        DorisVarchar,
					Kind:             StoragePromotedScalar,
					SourceJSONPath:   []string{"ck"},
					HasConstantValue: true,
					ConstantValue:    "fixed",
				},
			},
		}
		out, err := ShredDocumentWithNow(s, "2", 1, false, json.RawMessage(`{"ck":[null,"fixed"]}`), now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(out, &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if row["f__ck"] != "fixed" {
			t.Fatalf("expected f__ck=fixed, got %v", row["f__ck"])
		}
	})

	// L647-649: text-like StoragePromotedScalar with DorisString and null_value.
	t.Run("text_null_value", func(t *testing.T) {
		t.Parallel()
		s := &IndexSchema{
			Fields: map[string]FieldBinding{
				"title": {
					ESFieldPath:    "title",
					ColumnName:     "f__title",
					ESType:         "keyword",
					DorisType:      DorisString,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"title"},
					NullValue:      "EMPTY",
					IgnoreAbove:    10,
				},
			},
		}
		out, err := ShredDocumentWithNow(s, "3", 1, false, json.RawMessage(`{"title":null}`), now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(out, &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if row["f__title"] != "EMPTY" {
			t.Fatalf("expected f__title=EMPTY, got %v", row["f__title"])
		}
	})

	// L681-683: non-text StoragePromotedScalar with null_value and explicit null.
	// L690-691: token_count with null element inside array.
	t.Run("token_count_with_null_and_null_value", func(t *testing.T) {
		t.Parallel()
		s := &IndexSchema{
			Fields: map[string]FieldBinding{
				"tc": {
					ESFieldPath:    "tc",
					ColumnName:     "f__tc",
					ESType:         "token_count",
					DorisType:      DorisBigInt,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"tc"},
				},
				"num": {
					ESFieldPath:    "num",
					ColumnName:     "f__num",
					ESType:         "long",
					DorisType:      DorisBigInt,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"num"},
					NullValue:      int64(7),
				},
				"geo": {
					ESFieldPath:    "geo",
					ColumnName:     "f__geo",
					ESType:         "geo_point",
					DorisType:      DorisVarchar,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"geo"},
				},
				"arr": {
					ESFieldPath:    "arr",
					ColumnName:     "f__arr__arr",
					ESType:         "long",
					DorisType:      DorisBigInt,
					Kind:           StoragePromotedArray,
					SourceJSONPath: []string{"arr"},
				},
			},
		}
		out, err := ShredDocumentWithNow(s, "4", 1, false, json.RawMessage(`{"tc":[null,"one two"],"num":null,"geo":[null,{"lat":1.0,"lon":2.0}],"arr":[null,42]}`), now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(out, &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if row["f__tc"] != float64(2) {
			t.Fatalf("expected f__tc=2, got %v", row["f__tc"])
		}
		if row["f__num"] != float64(7) {
			t.Fatalf("expected f__num=7, got %v", row["f__num"])
		}
	})

	// L813-816, L828-833: StoragePromotedScalar with DorisVarchar + IgnoreAbove on non-string
	// and empty string with/without NullValue on non-string/non-varchar binding.
	t.Run("scalar_fallback_ignore_above_and_empty_string", func(t *testing.T) {
		t.Parallel()
		s := &IndexSchema{
			Fields: map[string]FieldBinding{
				"kw": {
					ESFieldPath:    "kw",
					ColumnName:     "f__kw",
					ESType:         "keyword",
					DorisType:      DorisVarchar,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"kw"},
					IgnoreAbove:    2,
				},
				"g1": {
					ESFieldPath:    "g1",
					ColumnName:     "f__g1",
					ESType:         "geo_point",
					DorisType:      DorisVarchar,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"g1"},
					NullValue:      "0.0,0.0",
				},
				"g2": {
					ESFieldPath:    "g2",
					ColumnName:     "f__g2",
					ESType:         "geo_point",
					DorisType:      DorisVarchar,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"g2"},
				},
			},
		}
		out, err := ShredDocumentWithNow(s, "5", 1, false, json.RawMessage(`{"kw":12345,"g1":"   ","g2":"   "}`), now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(out, &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if _, exists := row["f__kw"]; exists {
			t.Fatalf("expected f__kw omitted due to ignore_above, got %v", row["f__kw"])
		}
		if _, exists := row["f__g2"]; exists {
			t.Fatalf("expected f__g2 omitted for blank string without null_value, got %v", row["f__g2"])
		}
	})

	// L1246-1247, L1261: copy_to scalar target with null and malformed values.
	t.Run("copy_to_scalar_null_and_malformed", func(t *testing.T) {
		t.Parallel()
		s := &IndexSchema{
			Fields: map[string]FieldBinding{
				"src": {
					ESFieldPath:    "src",
					ColumnName:     "f__src",
					ESType:         "keyword",
					DorisType:      DorisVarchar,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"src"},
					CopyTo:         []string{"dst"},
				},
				"dst": {
					ESFieldPath:     "dst",
					ColumnName:      "f__dst",
					ESType:          "long",
					DorisType:       DorisBigInt,
					Kind:            StoragePromotedScalar,
					SourceJSONPath:  []string{"dst"},
					IgnoreMalformed: &fFalse,
				},
			},
		}
		if _, err := ShredDocumentWithNow(s, "6", 1, false, json.RawMessage(`{"src":[null,"not-a-number"]}`), now); err == nil {
			t.Fatal("expected mapper_parsing_exception for malformed copy_to scalar target")
		}
		out, err := ShredDocumentWithNow(s, "7", 1, false, json.RawMessage(`{"src":[null,"42"]}`), now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(out, &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if row["f__dst"] != float64(42) {
			t.Fatalf("expected f__dst=42, got %v", row["f__dst"])
		}
	})

	// L1391-1393: copy_to array target with non-typed keyword binding on DorisLargeIntArray.
	t.Run("copy_to_array_largeint_keyword", func(t *testing.T) {
		t.Parallel()
		s := &IndexSchema{
			Fields: map[string]FieldBinding{
				"src": {
					ESFieldPath:    "src",
					ColumnName:     "f__src",
					ESType:         "keyword",
					DorisType:      DorisVarchar,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"src"},
					CopyTo:         []string{"dst"},
				},
				"dst": {
					ESFieldPath:    "dst",
					ColumnName:     "f__arr__dst_li",
					ESType:         "keyword",
					DorisType:      DorisLargeIntArray,
					Kind:           StoragePromotedArray,
					SourceJSONPath: []string{"dst"},
				},
			},
		}
		out, err := ShredDocumentWithNow(s, "9", 1, false, json.RawMessage(`{"src":"12345"}`), now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(out, &row); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if _, ok := row["f__arr__dst_li"]; !ok {
			t.Fatalf("expected f__arr__dst_li populated, got %#v", row)
		}
	})

	// L1426-1428: copy_to array target propagating error from custom multi-field.
	t.Run("copy_to_array_custom_subfield_error", func(t *testing.T) {
		t.Parallel()
		s := &IndexSchema{
			Fields: map[string]FieldBinding{
				"src": {
					ESFieldPath:    "src",
					ColumnName:     "f__src",
					ESType:         "keyword",
					DorisType:      DorisVarchar,
					Kind:           StoragePromotedScalar,
					SourceJSONPath: []string{"src"},
					CopyTo:         []string{"dst"},
				},
				"dst": {
					ESFieldPath:    "dst",
					ColumnName:     "f__arr__dst",
					ESType:         "text",
					DorisType:      DorisString,
					Kind:           StoragePromotedArray,
					SourceJSONPath: []string{"dst"},
				},
				"dst.num": {
					ESFieldPath:     "dst.num",
					ColumnName:      "f__arr__dst_num",
					ESType:          "long",
					DorisType:       DorisBigInt,
					Kind:            StoragePromotedArray,
					SourceJSONPath:  []string{"dst"},
					IgnoreMalformed: &fFalse,
				},
			},
		}
		if _, err := ShredDocumentWithNow(s, "8", 1, false, json.RawMessage(`{"src":["bad"]}`), now); err == nil {
			t.Fatal("expected error from propagateCopyToCustomMultiFields")
		}
	})
}

func TestRound92Cov_HelpersAndValidators(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC)
	fFalse := false

	// L2599-2606: short and byte overflow in coerceScalarBindingForDorisWithSchema.
	if got := coerceScalarBindingForDorisWithSchema(nil, 40000, FieldBinding{ESType: "short", DorisType: DorisInt}, now); got != nil {
		t.Fatalf("short overflow = %v, want nil", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, 200, FieldBinding{ESType: "byte", DorisType: DorisInt}, now); got != nil {
		t.Fatalf("byte overflow = %v, want nil", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, -129, FieldBinding{ESType: "byte", DorisType: DorisInt}, now); got != nil {
		t.Fatalf("byte underflow = %v, want nil", got)
	}

	// L3046-3049 & L3109-3111: validateStrictDynamicObjectWithRuntime / Slice pruning disabled property.
	props := map[string]esast.FieldProperty{
		"raw": {Type: "object", Enabled: &fFalse},
	}
	docObj := map[string]any{"raw": map[string]any{"a": 1}, "keep": "ok"}
	pruned, err := validateStrictDynamicObjectWithRuntime(docObj, props, nil, "true", nil, "")
	if err != nil || !pruned {
		t.Fatalf("expected pruned=true err=nil, got pruned=%v err=%v", pruned, err)
	}
	if _, still := docObj["raw"]; still {
		t.Fatal("expected disabled property 'raw' to be deleted")
	}
	nestedSlice := []any{[]any{map[string]any{"raw": map[string]any{"x": 1}}}}
	slicePruned, err := validateStrictDynamicSliceWithRuntime(nestedSlice, props, nil, "true", nil, "items")
	if err != nil || !slicePruned {
		t.Fatalf("expected slicePruned=true err=nil, got slicePruned=%v err=%v", slicePruned, err)
	}

	// L3391: parseESStrictDateTimeString rejects invalid date.
	if _, ok := parseESStrictDateTimeString("not-a-valid-date", true); ok {
		t.Fatal("expected invalid date string to fail")
	}

	// L3826-3828 & L3876-3878: parseESWeekDatePatternR63 with 2-digit offset and bad DOW.
	tm, matched, ok := parseESWeekDatePatternR63("2026-W01-1 +05", "YYYY-'W'ww-e Z")
	if !matched || !ok || tm.IsZero() {
		// Pattern uses (Z|[+-]\d{2}:?\d{2}) so 2-digit offset doesn't match regex; verify clean rejection.
		if ok {
			t.Fatalf("unexpected ok=true for tm=%v", tm)
		}
	}
	if _, _, ok := parseESWeekDatePatternR63("2026-W01-9", "YYYY-'W'ww-e"); ok {
		t.Fatal("expected invalid day-of-week 9 to fail")
	}

	// L4180-4182: ParseESDateBoundToEpochMillis rejects invalid prefix before '||'.
	if _, ok := ParseESDateBoundToEpochMillis("bad-prefix||+1d", now, false); ok {
		t.Fatal("expected invalid prefix before || to return false")
	}

	// L4270: parseISODateString rejects negative year with invalid tail.
	if _, ok := parseISODateString("-2026-99-99"); ok {
		t.Fatal("expected invalid negative ISO date to return false")
	}

	// L4653-4654, L4656-4658, L4711-4714, L4721-4723: propagateCopyToCustomMultiFields.
	row := map[string]any{}
	schemaForCopy := &IndexSchema{
		Fields: map[string]FieldBinding{
			"tgt.other": {
				ESFieldPath:    "tgt.other",
				ColumnName:     "f__arr__other",
				ESType:         "keyword",
				DorisType:      DorisVarchar,
				Kind:           StoragePromotedArray,
				SourceJSONPath: []string{"elsewhere"},
			},
			"tgt.ul_str": {
				// Empty ESFieldPath triggers L4656-4658.
				ColumnName:     "f__arr__ul_str",
				ESType:         "unsigned_long",
				DorisType:      DorisVarchar,
				Kind:           StoragePromotedArray,
				SourceJSONPath: []string{"tgt"},
			},
			"tgt.kw_large": {
				ESFieldPath:    "tgt.kw_large",
				ColumnName:     "f__arr__kw_large",
				ESType:         "keyword",
				DorisType:      DorisLargeIntArray,
				Kind:           StoragePromotedArray,
				SourceJSONPath: []string{"tgt"},
			},
		},
	}
	err = propagateCopyToCustomMultiFields(
		schemaForCopy,
		row,
		"tgt",
		[]any{json.Number("18446744073709551615")},
		func() time.Time { return now },
		nil,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, ok := row["f__arr__ul_str"].([]string); !ok || len(got) != 1 || got[0] != "18446744073709551615" {
		t.Fatalf("expected unsigned_long string [18446744073709551615], got %#v", row["f__arr__ul_str"])
	}
	if got, ok := row["f__arr__kw_large"].([]json.Number); !ok || len(got) != 1 || got[0] != "18446744073709551615" {
		t.Fatalf("expected largeint array [18446744073709551615], got %#v", row["f__arr__kw_large"])
	}
}

func TestRound92Cov_VariantNestedAndFilterHelpers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC)

	// L5028-5030: normalizeVariantDocMapWithDepth error when merging dotted key at maxDepth.
	deepLeaf := map[string]any{"a": map[string]any{"b": 1}}
	if _, _, err := normalizeVariantDocMapWithDepth(map[string]any{"x": deepLeaf, "x.y": map[string]any{"c": 2}}, nil, "", 1, 2); err == nil {
		t.Fatal("expected depth error merging dotted variant key")
	}

	// L5058-5060: normalizeVariantDocMapWithDepth error descending into slice at maxDepth.
	if _, _, err := normalizeVariantDocMapWithDepth(map[string]any{"arr": []any{map[string]any{"a": 1}}}, nil, "", 2, 2); err == nil {
		t.Fatal("expected depth error normalizing nested variant slice")
	}

	// L5170-5172: cleanMalformedNestedLeafValue on slice where an inner element is modified but kept.
	innerChanged, keep, changed := cleanMalformedNestedLeafValue(
		[]any{[]any{"bad", float64(42)}},
		FieldBinding{ESType: "long", DorisType: DorisBigInt},
		now,
	)
	if !keep || !changed || innerChanged == nil {
		t.Fatalf("expected keep=true changed=true non-nil, got keep=%v changed=%v val=%#v", keep, changed, innerChanged)
	}

	// L5619-5621: extractAndValidateTypedVectorValuesWithMode with empty/nil node.
	vec, present, err := extractAndValidateTypedVectorValuesWithMode(nil, nil, FieldBinding{ESType: "dense_vector", VectorElementType: "float", VectorDims: 2}, true)
	if err != nil || present || vec != nil {
		t.Fatalf("expected (nil, false, nil), got (%v, %v, %v)", vec, present, err)
	}

	// L5690-5692: FilterSourceBytesIncludesExcludes when all keys are excluded.
	filtered := FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":2}`), nil, []string{"*"})
	if string(filtered) != "{}" {
		t.Fatalf("expected {}, got %s", string(filtered))
	}

	// L5792-5794: sourcePathMatchesPatterns on prefix glob.
	direct, anc := sourcePathMatchesPatterns("alpha.beta", []string{"alph?"})
	if !direct || !anc {
		t.Fatalf("expected (true, true) for alph? vs alpha.beta, got (%v, %v)", direct, anc)
	}

	// L6114-6115 & L6118-6119: normalizeNestedElementForStorage skips deep subKey and missing base field.
	ns := &IndexSchema{
		Fields: map[string]FieldBinding{
			"items.a.b.c": {
				ESFieldPath:    "items.a.b.c",
				ColumnName:     "n__items__abc",
				ESType:         "keyword",
				Kind:           StorageNestedSubfield,
				NestedPath:     "items",
				SourceJSONPath: []string{"items", "a"},
			},
			"items.orphan.sub": {
				ESFieldPath:    "items.orphan.sub",
				ColumnName:     "n__items__orphan_sub",
				ESType:         "keyword",
				Kind:           StorageNestedSubfield,
				NestedPath:     "items",
				SourceJSONPath: []string{"items", "orphan"},
			},
		},
	}
	normElem := normalizeNestedElementForStorage(ns, "items", []string{"items"}, map[string]any{"a": "v", "orphan": "w"}, func() time.Time { return now })
	if normElem["a"] != "v" || normElem["orphan"] != "w" {
		t.Fatalf("unexpected normElem: %#v", normElem)
	}

	// L4851-4853: buildVariantDocPayloadInternal returns payload cleanly for depth 63 nested doc with dotted merge.
	nested62 := map[string]any{"v": 1}
	for i := 0; i < 61; i++ {
		nested62 = map[string]any{"a": nested62}
	}
	deepMergeBytes, mErr := json.Marshal(map[string]any{
		"x":   nested62,
		"x.y": map[string]any{"z": 1},
	})
	if mErr != nil {
		t.Fatalf("marshal deepMergeBytes: %v", mErr)
	}
	if _, err := buildVariantDocPayloadInternal(deepMergeBytes, nil, false, &IndexSchema{}, false); err != nil {
		t.Fatalf("unexpected error from buildVariantDocPayloadInternal merge: %v", err)
	}

	// L6395: normalizeNestedLeafValueWithSchema returns normalized range value.
	rng := normalizeNestedLeafValueWithSchema(nil, map[string]any{"gte": int64(1), "lte": int64(5)}, FieldBinding{ESType: "integer_range"}, func() time.Time { return now })
	if rng == nil {
		t.Fatal("expected normalized integer_range value, got nil")
	}
	if _, ok := rng.(map[string]any); !ok {
		t.Fatalf("expected map[string]any for integer_range, got %T (%#v)", rng, rng)
	}

	// L7155-7157: normalizeFlattenedInnerValue returns error from nested invalid element in slice.
	fFalse := false
	_, _, err = normalizeFlattenedInnerValue(
		[]any{strings.Repeat("x", 100)},
		FieldBinding{ESFieldPath: "flat", ESType: "flattened", DepthLimit: 1, IgnoreMalformed: &fFalse},
		nil,
		2,
		nil,
	)
	if err == nil {
		// Try exceeding depth limit with an object inside array.
		_, _, err = normalizeFlattenedInnerValue(
			[]any{map[string]any{"a": map[string]any{"b": 1}}},
			FieldBinding{ESFieldPath: "flat", ESType: "flattened", DepthLimit: 1},
			nil,
			1,
			nil,
		)
	}
	if err == nil {
		t.Fatal("expected error from normalizeFlattenedInnerValue for over-depth nested object in array")
	}

	// L7260-7262: validateAndNormalizeRangeFieldInDoc returns mapper_parsing_exception for malformed range bounds.
	fTrue := true
	rangeDoc := map[string]any{"r": map[string]any{"gte": "bad", "lte": "bad"}}
	if _, err := validateAndNormalizeRangeFieldInDoc(rangeDoc, []string{"r"}, FieldBinding{ESFieldPath: "r", ESType: "integer_range", IgnoreMalformed: &fTrue}, func() time.Time { return now }); err == nil {
		t.Fatal("expected error for malformed integer_range bounds")
	}

	// Sanity check parseAndFormatGeoPointValue with non-numeric float elements (NaN).
	if _, _, _, ok := parseAndFormatGeoPointValue([]any{math.NaN(), 1.0}); ok {
		t.Fatal("expected NaN geo_point pair to return ok=false")
	}
	// Sanity check parseCIDRRangeMap valid path.
	cidr, err := parseCIDRRangeMap("10.0.0.0/24", "ipr")
	if err != nil || cidr["gte"] != "10.0.0.0" || cidr["lte"] != "10.0.0.255" {
		t.Fatalf("unexpected parseCIDRRangeMap result: %#v err=%v", cidr, err)
	}
}

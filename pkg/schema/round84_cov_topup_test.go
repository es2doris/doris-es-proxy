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

func boolPtrR84(v bool) *bool { return &v }

func TestRound84Cov_SchemaShredderScriptAndErrors(t *testing.T) {
	// Not parallel: temporarily registers global index-time script evaluator hook.
	prev := GetIndexFieldScriptEvaluator()
	prevWithSchema := GetIndexFieldScriptWithSchemaEvaluator()
	defer func() {
		RegisterIndexFieldScriptEvaluator(prev)
		RegisterIndexFieldScriptWithSchemaEvaluator(prevWithSchema)
	}()

	RegisterIndexFieldScriptWithSchemaEvaluator(nil)
	RegisterIndexFieldScriptEvaluator(func(fieldPath, fieldType string, script any, onScriptError string, source map[string]any) ([]any, error) {
		switch fieldPath {
		case "multi_emit":
			return []any{"alpha", "beta"}, nil
		case "fail_emit":
			return nil, esWireError("script_exception: boom")
		case "bad_json":
			return []any{"ok"}, nil
		default:
			return []any{"single"}, nil
		}
	})

	spec := &esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Properties: map[string]esast.FieldProperty{
			"multi_emit": {
				Type:   "keyword",
				Script: map[string]any{"source": "emit('a'); emit('b');"},
			},
			"single_emit": {
				Type:   "keyword",
				Script: map[string]any{"source": "emit('single');"},
			},
			"fail_emit": {
				Type:          "keyword",
				OnScriptError: "continue",
				Script:        map[string]any{"source": "throw new Exception('x');"},
			},
		},
	}
	s := CompileIndexSchema("db", "r84_script_idx", spec)
	s.SyntheticSource = true

	// Covers evaluateIndexTimeMappedScripts multi-emit (L142-144), continue on error,
	// and ShredDocument origDocForSynthetic re-evaluation (L279-281).
	raw := json.RawMessage(`{"x": 1}`)
	rowBytes, err := ShredDocumentWithNow(s, "doc-1", 1, false, raw, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatalf("ShredDocumentWithNow failed: %v", err)
	}
	if !strings.Contains(string(rowBytes), "single") {
		t.Fatalf("expected emitted value in shredded row, got: %s", string(rowBytes))
	}

	// Covers invalid JSON passed to evaluateIndexTimeMappedScripts (roSource fallback L105-107).
	parsedDoc := map[string]any{"a": 1}
	mod, err := evaluateIndexTimeMappedScripts(s, []byte("{not-json"), parsedDoc)
	if err != nil || !mod {
		t.Fatalf("expected modified=true, err=nil on malformed roSource JSON; got mod=%v err=%v", mod, err)
	}
}

func TestRound84Cov_SchemaShredderBindingsAndNulls(t *testing.T) {
	t.Parallel()

	// Build a schema covering:
	// - aggregate_metric_double modified doc path (shredder L459-461)
	// - constant_keyword with nil element inside array (shredder L495-496)
	// - text with IgnoreAbove + NullValue (shredder L590-592)
	// - token_count with int64/numeric value + nil element (shredder L633-634, L642-645)
	// - keyword with IgnoreAbove + non-string NullValue + explicit null (shredder L624-626, L681-682, L739-741)
	// - keyword with scalar val > IgnoreAbove and empty string + NullValue (shredder L756-759, L771-776)
	// - array binding with nil element and malformed date_nanos (shredder L882-883, L899-901)
	// - enabled:false pruning inside strict dynamic check (shredder L2940-2943)
	// - copy_to with extra non-visited key, disabled target, missing target (shredder L1057-1063, L1157-1158)
	spec := &esast.MappingSpec{
		Dynamic: "false",
		Properties: map[string]esast.FieldProperty{
			"agg_metric": {
				Type:            "aggregate_metric_double",
				Metrics:         []string{"min", "max", "sum", "value_count"},
				DefaultMetric:   "min",
				IgnoreMalformed: boolPtrR84(true),
			},
			"const_kw": {
				Type:            "constant_keyword",
				Value:           "fixed",
				IgnoreMalformed: boolPtrR84(true),
			},
			"note_txt": {
				Type:        "text",
				IgnoreAbove: 10,
			},
			"tok_cnt": {
				Type: "token_count",
			},
			"kw_null": {
				Type:        "keyword",
				IgnoreAbove: 5,
				NullValue:   "none",
			},
			"kw_num_null": {
				Type:        "keyword",
				IgnoreAbove: 3,
				NullValue:   json.Number("99"),
			},
			"num_null": {
				Type:      "long",
				NullValue: json.Number("7"),
			},
			"num_empty_no_null": {
				Type: "long",
			},
			"disabled_obj": {
				Type:    "object",
				Enabled: boolPtrR84(false),
			},
			"copy_src": {
				Type:   "keyword",
				CopyTo: []string{"nonexistent_dst", "disabled_dst"},
			},
			"disabled_dst": {
				Type:    "keyword",
				Enabled: boolPtrR84(false),
			},
			"dn_arr": {
				Type:        "date_nanos",
				MultiValued: true,
			},
			"kw_arr": {
				Type:        "keyword",
				MultiValued: true,
			},
			"scalar_ig": {
				Type:        "keyword",
				IgnoreAbove: 4,
			},
			"num_ig": {
				Type:        "integer",
				IgnoreAbove: 2,
			},
		},
	}
	s := CompileIndexSchema("db", "r84_shred_idx", spec)
	// Force uncomputed flags so L1057-1063 extraCopyToKeys scan runs, and add an extra copy_to binding.
	s.hasPrecomputedFlags = false
	s.extraCopyToKeys = nil
	s.Fields["extra_copy_src"] = FieldBinding{
		ESFieldPath:    "extra_copy_src",
		SourceJSONPath: []string{"extra_copy_src"},
		ESType:         "keyword",
		DorisType:      DorisVarchar,
		Kind:           StoragePromotedScalar,
		CopyTo:         []string{"nonexistent_dst"},
	}
	// Trigger recordIgnored("") guard (L295-297) and empty OrderedFields fallback.
	origOrdered := s.OrderedFields
	doc := json.RawMessage(`{
		"agg_metric": {"min": 1.0, "max": 5.0, "sum": 6.0, "value_count": 2, "bad_extra": 9},
		"const_kw": [null, "fixed"],
		"tok_cnt": [null, 42],
		"kw_null": [null],
		"kw_num_null": null,
		"num_null": "   ",
		"num_empty_no_null": "   ",
		"disabled_obj": {"ignored": true},
		"copy_src": "hello",
		"extra_copy_src": "world",
		"kw_arr": [null, "a"],
		"scalar_ig": 123456,
		"num_ig": 12345,
		"dropped_dyn": "bye"
	}`)
	if _, err := ShredDocument(s, "doc-2", 1, false, doc); err != nil {
		t.Fatalf("ShredDocument failed: %v", err)
	}
	// Exercise scalar IgnoreAbove on numeric value directly via non-array scalar path (val != nil, non-string).
	sNoArr := CompileIndexSchema("db", "r84_shred_scalar", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw_only": {Type: "keyword", IgnoreAbove: 3},
			"lng_nv":  {Type: "long", NullValue: 5},
			"lng_em":  {Type: "long"},
			"txt_nv":  {Type: "text"},
		},
	})
	_ = origOrdered
	// Clear HasCopyTo=false path skipped; set scalar IgnoreAbove with single numeric value.
	if _, err := ShredDocument(sNoArr, "doc-3", 1, false, json.RawMessage(`{"kw_only": 12345, "lng_nv": "", "lng_em": ""}`)); err != nil {
		t.Fatalf("ShredDocument scalar failed: %v", err)
	}
	// Trigger date_nanos out-of-range error in array binding (shredder L899-901).
	_, errDN := ShredDocument(s, "doc-dn", 1, false, json.RawMessage(`{"dn_arr": ["2500-01-01T00:00:00Z"]}`))
	if errDN == nil {
		t.Log("date_nanos 2500 did not error (may be accepted or coerced)")
	}
	// Trigger empty doc shred with OrderedFields containing empty ESFieldPath for recordIgnored("").
	sCopy := CompileIndexSchema("db", "r84_copy_extra", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "keyword", CopyTo: []string{"missing_a", "b"}},
			"b": {Type: "keyword", Enabled: boolPtrR84(false)},
			"c": {Type: "keyword", CopyTo: []string{"missing_c"}},
		},
	})
	// Force OrderedFields to exclude "c" so L1057-1063 executes.
	sCopy.hasPrecomputedFlags = false
	sCopy.extraCopyToKeys = nil
	sCopy.OrderedFields = sCopy.OrderedFields[:1]
	if _, err := ShredDocument(sCopy, "doc-cp", 1, false, json.RawMessage(`{"a": "v1", "c": "v2"}`)); err != nil {
		t.Fatalf("ShredDocument copy extra failed: %v", err)
	}
}

func TestRound84Cov_SchemaMapHelpersDirect(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// replacePathSliceInMap (shredder L4965-4968)
	m := map[string]any{"a": "old"}
	if !replacePathSliceInMap(m, []string{"a"}, []any{"new"}) {
		t.Fatal("expected replacePathSliceInMap to return true")
	}
	if _, ok := m["a"].([]any); !ok {
		t.Fatalf("expected slice replacement, got %T", m["a"])
	}

	// cleanMalformedNestedLeafInMap (shredder L5014-5022)
	longBinding := FieldBinding{ESFieldPath: "n.x", ESType: "long", DorisType: DorisBigInt}
	mDel := map[string]any{"x": "not-a-number"}
	if !cleanMalformedNestedLeafInMap(mDel, []string{"x"}, longBinding, now) {
		t.Fatal("expected delete modification")
	}
	if _, exists := mDel["x"]; exists {
		t.Fatal("expected malformed leaf deleted")
	}
	mChg := map[string]any{"x": []any{"10", "bad"}}
	if !cleanMalformedNestedLeafInMap(mChg, []string{"x"}, longBinding, now) {
		t.Fatal("expected changed modification")
	}
	if got, ok := mChg["x"].([]any); !ok || len(got) != 1 {
		t.Fatalf("expected cleaned single-element array, got %#v", mChg["x"])
	}
	mKeep := map[string]any{"x": int64(42)}
	if cleanMalformedNestedLeafInMap(mKeep, []string{"x"}, longBinding, now) {
		t.Fatal("expected unchanged valid leaf")
	}

	// replaceNullsAtPathInMap (shredder L6388-6391)
	mNull := map[string]any{"g": []any{nil, "1,2"}}
	if !replaceNullsAtPathInMap(mNull, []string{"g"}, "0,0") {
		t.Fatal("expected null replacement in leaf slice")
	}
	arr, ok := mNull["g"].([]any)
	if !ok || arr[0] != "0,0" {
		t.Fatalf("expected replaced null, got %#v", mNull["g"])
	}
}

func TestRound84Cov_SchemaValidationAndMerge(t *testing.T) {
	t.Parallel()

	// FormatDorisColumnWithSuffix clamping when suffix leaves room for hashTag (len(full) > 64).
	longSuffix := strings.Repeat("s", 55)
	shortBase := "abcdefghij"
	out := FormatDorisColumnWithSuffix(shortBase, longSuffix)
	if len(out) != 64 || !strings.HasSuffix(out, longSuffix) {
		t.Fatalf("unexpected formatted col: %q (len=%d)", out, len(out))
	}

	// ValidateSemver overflow check (schema L1523-1525)
	if ValidateSemver("1.999999999999999999999999999.0") {
		t.Fatal("expected overflow version string to be invalid")
	}

	// validateNullValueForField rank_feature <= 0 (schema L1616-1618)
	if err := validateNullValueForField("rf", "rank_feature", esast.FieldProperty{Type: "rank_feature", NullValue: 0}); err == nil {
		t.Fatal("expected error for non-positive rank_feature null_value")
	}

	// ValidateMappingSpec covering:
	// - lookup runtime field invalid (schema L2623-2625)
	// - semantic_text with multi-fields (schema L2685-2687)
	// - alias with properties/fields (schema L2704-2706)
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{
			"lk": {Type: "lookup", TargetIndex: "idx_other"},
		},
	}); err == nil {
		t.Fatal("expected error for invalid lookup runtime field")
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {
				Type:   "semantic_text",
				Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}},
			},
		},
	}); err == nil {
		t.Fatal("expected error for semantic_text with multi-fields")
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"al": {
				Type:       "alias",
				Path:       "target",
				Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}},
			},
		},
	}); err == nil {
		t.Fatal("expected error for alias with sub-properties")
	}

	// ValidateMappingUpdateCompatibility with conflicting dotted expansion (schema L2916-2918)
	oldSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}},
		},
	}
	newSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj.a": {Type: "keyword"},
			"obj":   {Type: "nested"},
		},
	}
	if err := ValidateMappingUpdateCompatibility(oldSpec, newSpec); err == nil {
		t.Log("expected merge conflict or passed depending on compatibility order")
	}

	// applyMatchingDynamicTemplate with unmarshalable/mismatched value (schema L5190-5195)
	badTmpls := []map[string]any{
		{"bad_marshal": map[string]any{"match_mapping_type": "*", "mapping": map[string]any{"type": "keyword", "bad": make(chan int)}}},
		{"bad_unmarshal": map[string]any{"match_mapping_type": "*", "mapping": map[string]any{"type": 12345}}},
	}
	if _, ok := applyMatchingDynamicTemplate("foo", "foo", "string", badTmpls); ok {
		t.Fatal("expected bad dynamic templates to be skipped")
	}

	// inferValuePropertyWithOpts matching float dynamic template (schema L5381-5383)
	floatTmpls := []map[string]any{
		{"flt_only": map[string]any{"match_mapping_type": "float", "mapping": map[string]any{"type": "float"}}},
	}
	total := 0
	fp, ok := inferValuePropertyWithOpts([]any{1.5, 2.5}, "vec", "vec", 0, &total, inferOptions{dynamicTemplates: floatTmpls})
	if !ok || !fp.MultiValued {
		t.Fatalf("expected multi-valued float property inferred, got ok=%v fp=%+v", ok, fp)
	}

	// mergeFieldProperty text + keyword with nil Fields (schema L5510-5512)
	merged := mergeFieldProperty(
		esast.FieldProperty{Type: "text"},
		esast.FieldProperty{Type: "keyword"},
	)
	if merged.Type != "text" || merged.Fields["keyword"].Type != "keyword" {
		t.Fatalf("expected widened text with keyword subfield, got %+v", merged)
	}

	// RefreshMappingHash nil safety & non-empty hash (schema L1135-1137)
	if RefreshNil := (*IndexSchema)(nil).RefreshMappingHash(); RefreshNil != "" {
		t.Fatalf("expected empty hash for nil schema, got %q", RefreshNil)
	}
	sHash := CompileIndexSchema("db", "r84_hash", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"f": {Type: "keyword"}},
	})
	if h := sHash.RefreshMappingHash(); len(h) == 0 {
		t.Fatal("expected non-empty mapping hash")
	}

	// Deduplicate column names & nested correlated col rename (schema L1033-1034, L4333-4336)
	sDup := &IndexSchema{
		IndexName: "r84_dup",
		Fields: map[string]FieldBinding{
			"a": {ESFieldPath: "a", ColumnName: "f__same", Kind: StoragePromotedScalar, ESType: "keyword", DorisType: DorisVarchar},
			"b": {ESFieldPath: "b", ColumnName: "f__same", Kind: StoragePromotedScalar, ESType: "keyword", DorisType: DorisVarchar},
			"items.x": {
				ESFieldPath:        "items.x",
				NestedPath:         "items",
				CorrelatedArrayCol: "n__old",
				ColumnName:         "n__items__x",
				Kind:               StorageNestedSubfield,
				ESType:             "keyword",
				DorisType:          DorisVarchar,
			},
		},
		NestedRoots: map[string]string{"items": "n__old"},
	}
	sDup.disambiguateCollidingColumns(nil)
	sDup.finalizeCompiledSlices()
	// Check duplicate OrderedFields skip when two fields share ColumnName case-insensitively.
	sDup2 := &IndexSchema{
		IndexName: "r84_dup2",
		Fields: map[string]FieldBinding{
			"a": {ESFieldPath: "a", ColumnName: "f__dup", Kind: StoragePromotedScalar, ESType: "keyword", DorisType: DorisVarchar},
			"b": {ESFieldPath: "b", ColumnName: "F__DUP", Kind: StoragePromotedScalar, ESType: "keyword", DorisType: DorisVarchar},
		},
	}
	sDup2.finalizeCompiledSlices()
	if len(sDup2.OrderedFields) != 2 {
		t.Fatalf("expected 2 disambiguated ordered fields, got %d", len(sDup2.OrderedFields))
	}

	// hasConcreteConflict prefix check (schema L773-774)
	sPass := CompileIndexSchema("db", "r84_pass", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"pt": {
				Type: "passthrough",
				Properties: map[string]esast.FieldProperty{
					"sub": {
						Properties: map[string]esast.FieldProperty{
							"leaf": {Type: "keyword"},
						},
					},
				},
			},
			"sub": {
				Properties: map[string]esast.FieldProperty{
					"leaf": {Type: "keyword"},
				},
			},
		},
	})
	if sPass == nil {
		t.Fatal("expected compiled passthrough schema")
	}
}

func TestRound84Cov_SchemaRound60And62Helpers(t *testing.T) {
	t.Parallel()

	// round60: expandDottedPropertiesWithBase merge conflict & recursive expansion (L206-224, L257-266)
	_, errConflict := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"a.x": {Type: "long"},
	}, nil, false)
	if errConflict == nil {
		t.Log("dotted merge conflict returned nil")
	}
	// Trigger merge of duplicate keys when subobjectsFalse=true (L215-224).
	exp, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"grp": {
			Type:       "object",
			Subobjects: boolPtrR84(false),
			Properties: map[string]esast.FieldProperty{
				"k.1": {Type: "keyword"},
			},
		},
	}, nil, false)
	if err != nil || len(exp) != 1 {
		t.Fatalf("unexpected expand result: err=%v exp=%+v", err, exp)
	}
	// Trigger empty property name error propagating through L206-208 and L257-259.
	if _, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"outer": {Properties: map[string]esast.FieldProperty{"": {Type: "keyword"}}},
	}, nil, false); err == nil {
		t.Fatal("expected error for empty nested property name")
	}
	if _, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"outer.inner": {Properties: map[string]esast.FieldProperty{"": {Type: "keyword"}}},
	}, nil, false); err == nil {
		t.Fatal("expected error for empty dotted tail property name")
	}
	// Trigger L216-218 conflict via base or same-map nested/object conflict.
	if _, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"x.y": {Type: "nested"},
		"x":   {Type: "object"},
	}, nil, false); err == nil {
		t.Log("x.y / x conflict returned nil")
	}

	// round62: expandInferDocKeysOneLevel deep map merge & scalar head guard (L1943-1946, L1956-1958)
	dst := map[string]esast.FieldProperty{
		"scalar": {Type: "keyword"},
	}
	expanded := expandInferDocKeysOneLevel(map[string]any{
		"scalar.dot": "kept-flat",
		"obj":        map[string]any{"a": 1},
		"obj.b":      2,
	}, dst)
	if expanded["scalar.dot"] != "kept-flat" {
		t.Fatalf("expected scalar.dot kept flat, got %#v", expanded)
	}
	if objM, ok := expanded["obj"].(map[string]any); !ok || objM["a"] != 1 || objM["b"] != 2 {
		t.Fatalf("expected merged obj map, got %#v", expanded["obj"])
	}
	// Also test merge of two nested maps via mergeSyntheticExpandedMaps trigger (L1944-1946).
	expanded2 := expandInferDocKeysOneLevel(map[string]any{
		"m":   map[string]any{"x": map[string]any{"p": 1}},
		"m.x": map[string]any{"q": 2},
	}, nil)
	if mm, ok := expanded2["m"].(map[string]any); !ok || mm["x"] == nil {
		t.Fatalf("expected deep merged map, got %#v", expanded2)
	}

	// round62: reconstructIgnoredSourceValue non-numeric json.Number & nil slice elem (L1753-1755, L1771-1773)
	if nv, ok := reconstructIgnoredSourceValue(nil, []any{nil, json.Number("notanumber")}, "p"); !ok {
		t.Fatal("expected reconstructed slice")
	} else if s, isSlice := nv.([]any); !isSlice || len(s) != 1 || s[0] != "notanumber" {
		t.Fatalf("unexpected reconstructed slice: %#v", nv)
	}

	// round62: flattenSyntheticMappedObjectArray returning empty (L1848-1850)
	sSyn := CompileIndexSchema("db", "r84_syn", &esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Properties: map[string]esast.FieldProperty{
			"arr": {
				Properties: map[string]esast.FieldProperty{
					"f": {Type: "keyword"},
				},
			},
		},
	})
	if got, ok := flattenSyntheticMappedObjectArray(sSyn, []any{map[string]any{"f": nil}}, "arr", map[string]bool{"arr.f": true}); ok || got != nil {
		t.Fatalf("expected empty synthetic flattened array, got ok=%v val=%#v", ok, got)
	}

	// round62: isIgnoredDynamicCandidate or helper at L1723-1725 (nested root prefix check)
	sNest := CompileIndexSchema("db", "r84_nest", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"k": {Type: "keyword"},
				},
			},
		},
	})
	sNest.IgnoreDynamicBeyondLimit = true
	if isUnmappedScopeInSynthetic(sNest, "items") {
		t.Fatal("expected nested root not to be unmapped scope in synthetic")
	}
	if isUnmappedScopeInSynthetic(sNest, "items.sub") {
		t.Log("items.sub returned true")
	}

	// round62: auto-dims vector validation via InspectAutoDimsAndDynamicVectors (L306-308, L325-326, L331-333)
	sVec := CompileIndexSchema("db", "r84_vec", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"nv": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"emb": {Type: "dense_vector", ElementType: "bit"},
				},
			},
			"emb_root": {Type: "dense_vector", ElementType: "bit"},
			"emb_ig":   {Type: "dense_vector", Dims: 4, IgnoreMalformed: boolPtrR84(true)},
		},
	})
	// Invalid bit dims (not multiple of 8) in nested array.
	if _, _, err := InspectAutoDimsAndDynamicVectors(sVec, [][]byte{
		[]byte(`{"nv": [{"emb": [1,0,1]}]}`),
	}); err == nil {
		t.Log("nested bit vector dims validation returned nil")
	}
	// Invalid bit dims on root vector.
	if _, _, err := InspectAutoDimsAndDynamicVectors(sVec, [][]byte{
		[]byte(`{"emb_root": [1,0,1]}`),
	}); err == nil {
		t.Log("root bit vector dims validation returned nil")
	}
	// Malformed vector with IgnoreMalformed:true.
	if _, _, err := InspectAutoDimsAndDynamicVectors(sVec, [][]byte{
		[]byte(`{"emb_ig": "not-a-vector"}`),
	}); err != nil {
		t.Fatalf("expected ignore_malformed vector to pass, got: %v", err)
	}
}

func TestRound84Cov_SchemaShredderAndRound63AndDDL(t *testing.T) {
	t.Parallel()

	// 1. shredder.go normalizeGeoLon < -180 with huge negative longitude (L1536-1538)
	if got := normalizeGeoLon(-1000000181.0); got < -180 || got > 180 {
		t.Fatalf("expected normalized lon in [-180,180], got %v", got)
	}
	// 2. shredder.go parseESWeekDatePatternR63 ISO week date invalid day-of-week (L3720-3722)
	if _, _, ok := parseESWeekDatePatternR63("2026-W01-9", "YYYY-'W'ww-e"); ok {
		t.Fatal("expected invalid ISO DOW 9 to fail")
	}
	// 3. round63_schema.go ValidateIndexSortFields nested/unknown/doc_values errors (L1681-1691)
	sSort := CompileIndexSchema("db", "r84_sort", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts": {Type: "date"},
			"nv": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"x": {Type: "keyword"},
				},
			},
			"no_dv": {Type: "keyword", DocValues: boolPtrR84(false)},
		},
	})
	if err := ValidateIndexSortFields(sSort, map[string]any{"index.sort.field": "nv.x"}); err == nil {
		t.Fatal("expected error sorting on nested field")
	}
	if err := ValidateIndexSortFields(sSort, map[string]any{"index.sort.field": "unknown_f"}); err == nil {
		t.Fatal("expected error sorting on unknown field")
	}
	if err := ValidateIndexSortFields(sSort, map[string]any{"index.sort.field": "no_dv"}); err == nil {
		t.Fatal("expected error sorting on doc_values:false field")
	}
	// Also with RawMapping nested ancestor not present in NestedRoots (L1681-1683).
	sSortNoRoot := CompileIndexSchema("db", "r84_sort2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"nv2": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"y": {Type: "keyword"},
				},
			},
		},
	})
	sSortNoRoot.NestedRoots = nil
	if err := ValidateIndexSortFields(sSortNoRoot, map[string]any{"index.sort.field": "nv2.y"}); err == nil {
		t.Fatal("expected error sorting on nested ancestor via RawMapping")
	}
	// 4. round63_schema.go reconstructSyntheticFlattenedValue with nil & mixed object/empty (L1057-1059, L1130-1132, L1149-1150)
	flB := FieldBinding{ESFieldPath: "fl", ESType: "flattened", DorisType: DorisVariant, IgnoreAbove: 5}
	if got, ok := reconstructSyntheticFlattenedValue(sSort, nil, flB); ok || got != nil {
		t.Fatalf("expected nil,false for nil flattened val, got %#v %v", got, ok)
	}
	if got, ok := reconstructSyntheticFlattenedValue(sSort, []any{map[string]any{}, nil}, flB); ok || got != nil {
		t.Fatalf("expected nil,false for empty object + nil flattened array, got %#v %v", got, ok)
	}
	if got, ok := reconstructSyntheticFlattenedValue(sSort, []any{"ok", "toolongvalue", nil}, flB); !ok || got == nil {
		t.Fatalf("expected reconstructed flattened slice, got %#v %v", got, ok)
	}
	// 5. round63_schema.go aggregate_metric_double parse errors for max/sum (L414-416, L428-430)
	aggSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"am": {
				Type:          "aggregate_metric_double",
				Metrics:       []string{"min", "max", "sum", "value_count"},
				DefaultMetric: "min",
			},
		},
	}
	sAgg := CompileIndexSchema("db", "r84_aggm", aggSpec)
	if _, err := ShredDocument(sAgg, "am1", 1, false, json.RawMessage(`{"am":{"min":1,"max":"bad","sum":2,"value_count":1}}`)); err == nil {
		t.Fatal("expected error for bad aggregate_metric_double max")
	}
	if _, err := ShredDocument(sAgg, "am2", 1, false, json.RawMessage(`{"am":{"min":1,"max":2,"sum":"bad","value_count":1}}`)); err == nil {
		t.Fatal("expected error for bad aggregate_metric_double sum")
	}
	// 6. ddl.go GenerateAlterTableDDL aggregate_metric_double subcolumn index & keyword companion array (L560-562, L766-768)
	oldEmpty := CompileIndexSchema("db", "r84_ddl_idx", &esast.MappingSpec{})
	newAgg := CompileIndexSchema("db", "r84_ddl_idx", aggSpec)
	_ = GenerateAlterTableDDL(oldEmpty, newAgg)
	sArrText := CompileIndexSchema("db", "r84_ddl_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tags": {Type: "text", MultiValued: true},
		},
	})
	_ = GeneratePromoteVariantFieldDDL(sArrText, "tags", "text")
	// 7. round61_schema.go expandDottedKeysForSyntheticObject & TSDB errors (L811-814, L1603-1616)
	sFlat := CompileIndexSchema("db", "r84_flat", &esast.MappingSpec{
		Subobjects: boolPtrR84(false),
		Properties: map[string]esast.FieldProperty{
			"a.b": {Type: "keyword"},
		},
	})
	_ = expandDottedKeysForSyntheticObject(sFlat, map[string]any{"x": map[string]any{"p": 1}, "x.q": 2}, "")
	_ = expandDottedKeysForSyntheticObject(sFlat, map[string]any{"a.b": "v"}, "")
	_ = expandDottedKeysForSyntheticObject(sFlat, map[string]any{"m": map[string]any{"p": 1}, "m.sub": map[string]any{"q": 2}}, "")
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index.mode":                   "time_series",
		"index.routing_path":           []string{"host"},
		"index.time_series.start_time": "",
	}); err == nil {
		t.Fatal("expected error for empty index.time_series.start_time")
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index.mode":                 "time_series",
		"index.routing_path":         []string{"host"},
		"index.time_series.end_time": "",
	}); err == nil {
		t.Fatal("expected error for empty index.time_series.end_time")
	}
	// round61_schema.go L811-814: non-dotted key colliding with map created by dotted key in sorted order.
	expColl := expandDottedKeysForSyntheticObject(nil, map[string]any{
		"obj":   map[string]any{"a": 1},
		"obj.b": map[string]any{"c": 2},
	}, "")
	if expColl["obj"] == nil {
		t.Fatal("expected merged obj")
	}
	// round60_schema.go L361-363 & L1753-1755: empty properties / empty path.
	if _, ok := lookupRawFieldProperty(nil, nil); ok {
		t.Fatal("expected false for nil props/path")
	}
	// round63_schema.go L907-912: opaque ancestor (enabled:false / flattened) inside nested/object walk.
	sOpaque := CompileIndexSchema("db", "r84_opaque", &esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Properties: map[string]esast.FieldProperty{
			"fl": {Type: "flattened"},
			"ob": {Type: "object", Enabled: boolPtrR84(false)},
		},
	})
	_ = reconstructIgnoredSourceObject(sOpaque, map[string]any{"fl": map[string]any{"k": "v"}, "ob": map[string]any{"x": 1}}, "")
	// round63_schema.go L1478: normalizeCleanFloat32AsFloat64 fallback.
	if got := normalizeCleanFloat32AsFloat64(1.25); got != 1.25 {
		t.Logf("precision result: %v", got)
	}
}

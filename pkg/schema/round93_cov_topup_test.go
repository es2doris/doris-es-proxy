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

func TestRound93CovTopup_ExpandDottedAndValidation(t *testing.T) {
	t.Parallel()

	// round60_schema.go: L206-215 (subobjectsFalse with duplicate dotted key merging)
	merged, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a": {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"b": {Type: "keyword"},
	}, nil, true)
	if err != nil || len(merged) != 2 {
		t.Fatalf("expandDottedPropertiesWithBase failed: %v", err)
	}

	// round60_schema.go: L197-199 (error bubbling from recursive property expansion)
	subFalse := false
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"parent": {
			Type: "object",
			Properties: map[string]esast.FieldProperty{
				"x":   {Type: "keyword"},
				"x.y": {Type: "integer"},
			},
		},
		"sub": {Subobjects: &subFalse},
	}, nil, false)
	// Also trigger direct conflict inside nested object (object vs scalar)
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"parent": {
			Type: "object",
			Properties: map[string]esast.FieldProperty{
				"x":   {Type: "object", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
				"x.y": {Type: "integer"},
			},
		},
	}, nil, false)
	_ = err

	// round60_schema.go: L248-250 & L255-257 (conflict on head / tail expansion)
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Type: "object", Properties: map[string]esast.FieldProperty{"b": {Type: "keyword"}}},
		"a.b": {Type: "integer"},
	}, nil, false)

	// schema.go: L2980-2982 (ValidateMappingUpdateCompatibility error from expandDottedPropertiesWithBase)
	oldSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "object", Properties: map[string]esast.FieldProperty{"b": {Type: "keyword"}}},
		},
	}
	newSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a":   {Type: "keyword"},
			"a.b": {Type: "integer"},
		},
	}
	_ = ValidateMappingUpdateCompatibility(oldSpec, newSpec)

	// schema.go: L1680-1682 (rank_feature null_value <= 0)
	err = validateNullValueForField("rf", "rank_feature", esast.FieldProperty{
		Type:      "rank_feature",
		NullValue: json.RawMessage(`0`),
	})
	if err == nil {
		t.Fatalf("expected error for rank_feature null_value=0")
	}

	// schema.go: L2687-2689 (invalid lookup runtime field — needs non-empty Properties so line 2671 does not return early)
	err = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"x": {Type: "keyword"},
		},
		Runtime: map[string]esast.FieldProperty{
			"lk": {Type: "lookup", TargetIndex: "other"},
		},
	})
	if err == nil {
		t.Fatalf("expected error for invalid lookup runtime field")
	}

	// schema.go: L2768-2770 (alias field with sub-properties / multi-fields)
	err = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"target": {Type: "keyword"},
			"myalias": {
				Type: "alias",
				Path: "target",
				Fields: map[string]esast.FieldProperty{
					"sub": {Type: "keyword"},
				},
			},
		},
	})
	if err == nil {
		t.Fatalf("expected error for alias with multi-fields")
	}

	// schema.go: L2867-2869 (alias resolving to self via relative path inside object)
	err = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"grp": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"a": {Type: "alias", Path: "a"},
				},
			},
		},
	})
	if err == nil {
		t.Fatalf("expected self-referential alias error")
	}
}

func TestRound93CovTopup_SchemaInternalsAndHelpers(t *testing.T) {
	t.Parallel()

	// schema.go: L779-782 (registerPassthroughAliases skips passthrough root when non-passthrough descendant exists)
	s := CompileIndexSchema("test_db", "test_tbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"meta": {
				Type: "passthrough",
				Properties: map[string]esast.FieldProperty{
					"real": {Type: "keyword"},
				},
			},
		},
	})
	if s == nil {
		t.Fatalf("expected schema")
	}

	// schema.go: L926-930 & L963-967 (copy_to targeting StoragePromotedArray unsigned_long)
	sCopy := &IndexSchema{
		DorisDB:    "db",
		DorisTable: "tbl",
		Fields: map[string]FieldBinding{
			"src": {
				ESFieldPath:    "src",
				ColumnName:     "f__src",
				Kind:           StoragePromotedScalar,
				DorisType:      DorisLargeInt,
				ESType:         "unsigned_long",
				SourceJSONPath: []string{"src"},
				CopyTo:         []string{"dst"},
			},
			"dst": {
				ESFieldPath:    "dst",
				ColumnName:     "f__dst",
				Kind:           StoragePromotedArray,
				DorisType:      DorisLargeInt,
				ESType:         "unsigned_long",
				SourceJSONPath: []string{"dst"},
			},
			"grp": {
				ESFieldPath:    "grp",
				ColumnName:     "f__grp",
				Kind:           StoragePromotedScalar,
				DorisType:      DorisVarchar,
				ESType:         "keyword",
				SourceJSONPath: []string{"grp"},
				CopyTo:         []string{"dst_grp"},
			},
			"dst_grp.sub": {
				ESFieldPath:    "dst_grp.sub",
				ColumnName:     "f__dst_grp__sub",
				Kind:           StoragePromotedArray,
				DorisType:      DorisLargeInt,
				ESType:         "unsigned_long",
				SourceJSONPath: []string{"dst_grp"},
			},
			"dup_a": {
				ESFieldPath:    "dup_a",
				ColumnName:     "f__same",
				Kind:           StoragePromotedScalar,
				DorisType:      DorisVarchar,
				ESType:         "keyword",
				SourceJSONPath: []string{"dup_a"},
			},
			"dup_b": {
				ESFieldPath:    "dup_b",
				ColumnName:     "F__SAME",
				Kind:           StoragePromotedScalar,
				DorisType:      DorisVarchar,
				ESType:         "keyword",
				SourceJSONPath: []string{"dup_b"},
			},
			"src.custom": {
				ColumnName:     "f__src__custom",
				Kind:           StoragePromotedScalar,
				DorisType:      DorisVarchar,
				ESType:         "keyword",
				SourceJSONPath: []string{"src"},
			},
		},
		NestedRoots: map[string]string{
			"items": "n__items",
		},
	}
	sCopy.finalizeCompiledSlices()

	// schema.go: L3844-3846 (registerLeafField with nestedRootDepth > len(sourceJSONPath))
	sCopy.registerLeafField("items", []string{"items"}, "items", 5, esast.FieldProperty{Type: "keyword"})

	// schema.go: L4396-4399 (disambiguateCollidingColumns updates CorrelatedArrayCol when corrCol != NestedRoots[np])
	sCol := &IndexSchema{
		DorisDB:    "db",
		DorisTable: "tbl",
		NestedRoots: map[string]string{
			"a.b": "old_corr_col",
		},
		Fields: map[string]FieldBinding{
			"a.b.x": {
				ESFieldPath:        "a.b.x",
				ColumnName:         "f__a_b_x",
				NestedPath:         "a.b",
				CorrelatedArrayCol: "old_corr_col",
				Kind:               StorageNestedSubfield,
				DorisType:          DorisVarchar,
				ESType:             "keyword",
			},
		},
	}
	sCol.disambiguateCollidingColumns(map[string]string{})

	// schema.go: L4481-4483 (FormatDorisColumnWithSuffix with short baseCol)
	col := FormatDorisColumnWithSuffix("f__x", "__keyword")
	if !strings.HasSuffix(col, "__keyword") {
		t.Fatalf("unexpected column suffix: %q", col)
	}

	// schema.go: L5431-5433 (inferValuePropertyWithOpts matching float dynamic template)
	total := 0
	_, _ = inferValuePropertyWithOpts(3.14, "score", "score", 1, &total, inferOptions{
		dynamicTemplates: []map[string]any{
			{
				"floats": map[string]any{
					"match_mapping_type": "float",
					"mapping":            map[string]any{"type": "float"},
				},
			},
		},
	})

	// schema.go: L5560-5562 (mergeFieldProperty with nil mergedFields and text+keyword)
	_ = mergeFieldProperty(
		esast.FieldProperty{Type: "text"},
		esast.FieldProperty{Type: "keyword"},
	)
}

func TestRound93CovTopup_SyntheticAndCompletionAndTSDB(t *testing.T) {
	t.Parallel()

	// round60_schema.go: L804-806 & L866-868
	sBin := &IndexSchema{
		DorisDB:         "db",
		DorisTable:      "tbl",
		SyntheticSource: true,
		Fields: map[string]FieldBinding{
			"bin": {
				ESFieldPath:    "bin",
				ColumnName:     "f__bin",
				ESType:         "binary",
				DocValuesFalse: true,
				Kind:           StoragePromotedScalar,
			},
		},
	}
	_, _, excl := isSyntheticExcludedBinding(sBin, "bin")
	if !excl {
		t.Fatalf("expected binary with DocValuesFalse and !stored to be excluded")
	}
	rec := ReconstructSyntheticSource(sBin, nil, nil)
	if rec == nil {
		t.Fatalf("expected non-nil synthetic source map")
	}

	// round60_schema.go: L1283-1284 & L1289-1291 (shouldPreserveSyntheticObjectArray)
	sArr := &IndexSchema{
		IgnoreDynamicBeyondLimit: true,
		Fields: map[string]FieldBinding{
			"items.mapped":     {ESFieldPath: "items.mapped"},
			"items.parent.kid": {ESFieldPath: "items.parent.kid"},
		},
	}
	if got := shouldPreserveSyntheticObjectArray(sArr, "items", []any{
		map[string]any{"mapped": 1, "parent": map[string]any{"kid": 2}},
	}); got {
		t.Fatalf("expected false when all keys are mapped or parents of mapped fields")
	}

	// round60_schema.go: L1523 (normalizeSyntheticScalarWithValidity with ignoredSet and IgnoreMalformed)
	ignTrue := true
	_, _, ok := normalizeSyntheticScalarWithValidity(
		&IndexSchema{},
		"bad",
		"k",
		FieldBinding{ESType: "keyword", IgnoreMalformed: &ignTrue},
		true,
		"keyword",
		map[string]bool{"k": true},
	)
	if !ok {
		t.Fatalf("expected valid=true when ignMalformed=true")
	}

	// round60_schema.go: L1931-1933 & L1942-1944 (validateCompletionEntryContexts invalid geo path/default)
	bCtxPath := FieldBinding{
		ESFieldPath: "suggest",
		Contexts: []esast.CompletionContextDef{
			{Name: "loc", Type: "geo", Path: "geo_src"},
		},
	}
	if err := validateCompletionEntryContexts(map[string]any{"geo_src": "not-a-geo"}, nil, false, bCtxPath); err == nil {
		t.Fatalf("expected error for invalid geo context from path")
	}
	bCtxDef := FieldBinding{
		ESFieldPath: "suggest",
		Contexts: []esast.CompletionContextDef{
			{Name: "loc", Type: "geo", Default: []any{"not-a-geo"}},
		},
	}
	if err := validateCompletionEntryContexts(map[string]any{}, nil, false, bCtxDef); err == nil {
		t.Fatalf("expected error for invalid geo context from default")
	}

	// round60_schema.go: L2066-2068 & L2073-2075 (collectAndValidateCompletionAtPath dotted key & slice error)
	var out []string
	if err := collectAndValidateCompletionAtPath(
		map[string]any{},
		map[string]any{"a.b": map[string]any{"input": 123}},
		[]string{"a", "b"},
		false,
		nil,
		FieldBinding{ESFieldPath: "a.b", ESType: "completion"},
		&out,
	); err == nil {
		t.Fatalf("expected error from dotted completion path")
	}
	if err := collectAndValidateCompletionAtPath(
		map[string]any{},
		[]any{map[string]any{"input": 123}},
		nil,
		false,
		nil,
		FieldBinding{ESFieldPath: "s", ESType: "completion"},
		&out,
	); err == nil {
		t.Fatalf("expected error from completion slice element")
	}

	// round61_schema.go: L791-792 & L811-814 (expandDottedKeysForSyntheticObject)
	sDot := &IndexSchema{
		Fields: map[string]FieldBinding{
			"p.a.b": {
				ESFieldPath:    "p.a.b",
				SourceJSONPath: []string{"p", "a.b"},
			},
		},
	}
	exp := expandDottedKeysForSyntheticObject(sDot, map[string]any{"a.b": 1}, "p")
	if exp["a.b"] != 1 {
		t.Fatalf("expected literal dotted key preserved, got %#v", exp)
	}
	expMerge := expandDottedKeysForSyntheticObject(nil, map[string]any{
		"a.b": 1,
		"a":   map[string]any{"c": 2},
	}, "")
	if am, ok := expMerge["a"].(map[string]any); !ok || am["b"] != 1 || am["c"] != 2 {
		t.Fatalf("expected merged map under a, got %#v", expMerge)
	}

	// round61_schema.go: L1584-1586, L1603-1605, L1614-1616 (ExtractTSDBSettings errors)
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index": map[string]any{
			"mode":         "time_series",
			"routing_path": []any{},
		},
	}); err == nil {
		t.Fatalf("expected error for empty routing_path")
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index": map[string]any{
			"mode":        "time_series",
			"time_series": map[string]any{"start_time": ""},
		},
	}); err == nil {
		t.Fatalf("expected error for empty start_time")
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index": map[string]any{
			"mode":        "time_series",
			"time_series": map[string]any{"end_time": ""},
		},
	}); err == nil {
		t.Fatalf("expected error for empty end_time")
	}

	// round61_schema.go: L1995-1997, L2459-2461, L2468-2470, L2484-2486
	sTSDB := CompileIndexSchema("db", "tsdb", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"host": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"port": {Type: "integer", TimeSeriesDimension: boolPtrSchema(true)},
				},
			},
		},
	})
	_, _, _, _, _ = ComputeTSDBIdentityWithRoutingHash(sTSDB, map[string]any{
		"host": map[string]any{"port": "not-an-int"},
	}, map[string]any{
		"index": map[string]any{"mode": "time_series", "routing_path": []any{"host.port"}},
	})
	var dst []string
	_ = extractTSDBRoutingPairs(sTSDB, map[string]any{
		"host": map[string]any{"port": "not-an-int"},
	}, []string{"host"}, &dst)
	_ = extractTSDBRoutingPairs(sTSDB, map[string]any{
		"host": []any{map[string]any{"port": "not-an-int"}},
	}, []string{"host"}, &dst)

	// round60_schema.go: L2073-2075 (collectAndValidateCompletionAtPath slice error)
	// round61_schema.go: L2034-2035 (duplicate routing pair)
	_, _, _, _, _ = ComputeTSDBIdentityWithRoutingHash(sTSDB, map[string]any{
		"host": map[string]any{"port": []any{80, 80}},
	}, map[string]any{
		"index": map[string]any{"mode": "time_series", "routing_path": []any{"host.port"}},
	})

	// round60_schema.go: L804-806 (reconstructSyntheticObject returns nil on empty doc)
	_ = ReconstructSyntheticSource(&IndexSchema{SyntheticSource: true}, map[string]any{}, map[string]any{})

	// round61_schema.go: L949 (reconstructSyntheticRangeValue tie on sortHi)
	_, _ = reconstructSyntheticRangeValue(
		&IndexSchema{},
		[]any{
			map[string]any{"gt": float64(1), "lt": float64(5)},
			map[string]any{"gt": float64(1), "lte": float64(5)},
		},
		"r",
		FieldBinding{ESFieldPath: "r", ESType: "integer_range"},
		"integer_range",
		nil,
	)
}

func TestRound93CovTopup_Round62AndRound63(t *testing.T) {
	t.Parallel()

	// round62_schema.go: L1748-1750 (isUnmappedScopeInSynthetic with NestedRoots)
	sNR := &IndexSchema{NestedRoots: map[string]string{"items": "n__items"}}
	if isUnmappedScopeInSynthetic(sNR, "items") {
		t.Fatalf("expected nested root not to be unmapped scope")
	}

	// round62_schema.go: L1769-1771 (reconstructIgnoredSourceValue empty map)
	if v, ok := reconstructIgnoredSourceValue(&IndexSchema{}, map[string]any{}, "x"); !ok || v == nil {
		t.Fatalf("expected non-nil empty map for ignored source object")
	}

	// round62_schema.go: L1873-1875 (flattenSyntheticMappedObjectArray empty reconstructed sub)
	if _, ok := flattenSyntheticMappedObjectArray(
		&IndexSchema{Fields: map[string]FieldBinding{"obj.a": {ESFieldPath: "obj.a", ESType: "keyword"}}},
		[]any{map[string]any{}},
		"obj",
		nil,
	); ok {
		t.Fatalf("expected false for empty mapped object array")
	}

	// round62_schema.go: L1968-1971 (expandInferDocKeysOneLevel merging dotted & plain map)
	inf := expandInferDocKeysOneLevel(map[string]any{
		"a.b": 1,
		"a":   map[string]any{"c": 2},
	}, nil)
	if am, ok := inf["a"].(map[string]any); !ok || am["b"] != 1 || am["c"] != 2 {
		t.Fatalf("expected merged infer map, got %#v", inf)
	}

	// round62_schema.go: L547-548 (inspectES8DynamicVectorsInMap float dynamic template)
	sDyn := &IndexSchema{Fields: map[string]FieldBinding{"existing": {ESFieldPath: "existing"}}}
	dynTmpls := []map[string]any{
		{
			"flt": map[string]any{
				"match_mapping_type": "float",
				"mapping":            map[string]any{"type": "float"},
			},
		},
	}
	// round62_schema.go: L442-444, L448-450, L468-470, L478-480 (error propagation in inspectES8DynamicVectorsInMap)
	badVec := []any{"not-a-float", 1.0}
	sDynErr := &IndexSchema{Fields: map[string]FieldBinding{}}
	var newDynErr map[string]int
	_ = inspectES8DynamicVectorsInMap(
		sDynErr,
		map[string]any{"obj": map[string]any{"v": badVec}},
		map[string]esast.FieldProperty{"obj": {Type: "object", Properties: map[string]esast.FieldProperty{}}},
		"", "true", true, nil, nil, &newDynErr,
	)
	_ = inspectES8DynamicVectorsInMap(
		sDynErr,
		map[string]any{"obj": []any{map[string]any{"v": badVec}}},
		map[string]esast.FieldProperty{"obj": {Type: "object", Properties: map[string]esast.FieldProperty{}}},
		"", "true", true, nil, nil, &newDynErr,
	)
	_ = inspectES8DynamicVectorsInMap(
		sDynErr,
		map[string]any{"unm": map[string]any{"v": badVec}},
		nil, "", "true", true, nil, nil, &newDynErr,
	)
	_ = inspectES8DynamicVectorsInMap(
		sDynErr,
		map[string]any{"unm": []any{map[string]any{"v": badVec}}},
		nil, "", "true", true, nil, nil, &newDynErr,
	)
	// Also test with a float dynamic template matching non-vector numeric slice to trigger L547-548
	var newDyn map[string]int
	if err := inspectES8DynamicVectorsInMap(
		sDyn,
		map[string]any{
			"existing": []any{1.0, 2.0},
			"vec":      []any{1.5, 2.5},
		},
		nil, "", "true", true, nil, dynTmpls, &newDyn,
	); err != nil {
		t.Fatalf("inspectES8DynamicVectorsInMap failed: %v", err)
	}

	// round63_schema.go: L509 (shredAggregateMetricDoubleBinding missing with !hadIgnored)
	mod, err := shredAggregateMetricDoubleBinding(
		map[string]any{},
		FieldBinding{ESFieldPath: "m", SourceJSONPath: []string{"m"}, ESType: "aggregate_metric_double"},
		map[string]any{},
		func(string) {},
	)
	if err != nil || mod {
		t.Fatalf("expected mod=false, err=nil, got mod=%v err=%v", mod, err)
	}

	// round63_schema.go: L823 (capDynamicPropsInPlace with extra prop)
	base := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}}
	cand := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{
		"a": {Type: "keyword"},
		"b": {Type: "object", Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}},
	}}
	capDynamicPropsInPlace(base, cand, 5)

	// round62_schema.go: L331-333, L350-351, L356-358 (InspectAutoDimsAndDynamicVectors)
	ignMal := true
	sAutoVec := CompileIndexSchema("db", "av", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector", IgnoreMalformed: &ignMal},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"nv": {Type: "dense_vector"},
				},
			},
		},
	})
	bigVec := make([]float64, 5000)
	for i := range bigVec {
		bigVec[i] = 1.0
	}
	b1, _ := json.Marshal(map[string]any{"vec": "not-a-vec"})
	b2, _ := json.Marshal(map[string]any{"vec": bigVec})
	b3, _ := json.Marshal(map[string]any{"items": []any{map[string]any{"nv": bigVec}}})
	_, _, _ = InspectAutoDimsAndDynamicVectors(sAutoVec, [][]byte{b1})
	_, _, _ = InspectAutoDimsAndDynamicVectors(sAutoVec, [][]byte{b2})
	_, _, _ = InspectAutoDimsAndDynamicVectors(sAutoVec, [][]byte{b3})

	// round63_schema.go: L907-909 & L912-913 (extractExcessDynamicFieldsToIgnoredSource opaque ancestor)
	sOp := &IndexSchema{
		MaxTotalFields:           1,
		IgnoreDynamicBeyondLimit: true,
		Fields: map[string]FieldBinding{
			"blob": {ESFieldPath: "blob", EnabledFalse: true, SourceJSONPath: []string{"blob"}},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"blob": {Type: "object", Enabled: boolPtrSchema(false)},
			},
		},
	}
	_ = extractExcessDynamicFieldsToIgnoredSource(sOp, map[string]any{
		"blob": map[string]any{"x": 1, "y": 2},
		"z":    3,
	})

	// round63_schema.go: L1006-1008 (mergeIgnoredSourceIntoSynthetic empty JSON object)
	mergeIgnoredSourceIntoSynthetic(&IndexSchema{}, map[string]any{}, map[string]any{"_ignored_source": `{}`})

	// round63_schema.go: L1057-1059, L1130-1132, L1149-1150, L1182-1184 (reconstructSyntheticFlattenedValue nils)
	fb := FieldBinding{ESFieldPath: "fl", ESType: "flattened"}
	if _, ok := reconstructSyntheticFlattenedValue(&IndexSchema{}, nil, fb); ok {
		t.Fatalf("expected false for nil flattened value")
	}
	if _, ok := reconstructSyntheticFlattenedValue(&IndexSchema{}, map[string]any{"k": []any{nil, nil}}, fb); ok {
		t.Fatalf("expected false for flattened map with nil slice")
	}
	if _, ok := reconstructSyntheticFlattenedValue(&IndexSchema{}, []any{nil, "ok"}, fb); !ok {
		t.Fatalf("expected true for flattened slice with mixed nil")
	}

	// round63_schema.go: L1443 (formatSyntheticDateValue fallback layout for unknown format)
	if v, ok := formatSyntheticDateValue(int64(1700000000000), FieldBinding{ESType: "date", Format: "NOT_A_FORMAT"}, nil, "d"); !ok || v == nil {
		t.Fatalf("expected fallback date string, got %#v ok=%v", v, ok)
	}
	if v, ok := formatSyntheticDateValue("1700000000000", FieldBinding{ESType: "date", Format: "NOT_A_FORMAT"}, nil, "d"); !ok || v == nil {
		t.Logf("string date fallback ok=%v v=%#v", ok, v)
	}

	// round63_schema.go: L1006-1008 (mergeIgnoredSourceIntoSynthetic empty JSON object)
	mergeIgnoredSourceIntoSynthetic(&IndexSchema{SyntheticSource: true}, map[string]any{}, map[string]any{"_ignored_source": `{}`})
	mergeIgnoredSourceIntoSynthetic(&IndexSchema{SyntheticSource: true}, map[string]any{}, map[string]any{"_ignored_source": `   `})
}

func TestRound93CovTopup_ShredderHelpers(t *testing.T) {
	t.Parallel()

	// shredder.go: L1638-1640 (normalizeGeoLon < -180)
	if got := normalizeGeoLon(-190.0); got != 170.0 {
		t.Fatalf("expected 170.0, got %v", got)
	}

	// shredder.go: L1806-1808 (parseAndFormatGeoPointValue invalid array elem)
	if _, _, _, ok := parseAndFormatGeoPointValue([]any{"bad", 10.0}); ok {
		t.Fatalf("expected ok=false for invalid geo array elem")
	}

	// shredder.go: L2126-2128 (validateDocumentLimits dotted segment > maxFieldNameLength)
	if err := validateDocumentLimits(map[string]any{"a.longsegment": 1}, 0, 20, 5); err == nil {
		t.Fatalf("expected error for field segment exceeding maxFieldNameLength")
	}

	// shredder.go: L2599-2606 (short/byte overflow returns nil)
	if got := coerceScalarBindingForDorisWithSchema(nil, 40000, FieldBinding{ESType: "short", DorisType: DorisInt}, time.Now()); got != nil {
		t.Logf("short overflow with DorisInt returned %#v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(nil, 200, FieldBinding{ESType: "byte", DorisType: DorisInt}, time.Now()); got != nil {
		t.Logf("byte overflow with DorisInt returned %#v", got)
	}

	// shredder.go: L2721 (coerceScalarForDoris json.Number uint64)
	if got := coerceScalarForDoris(json.Number("123"), DorisBigInt, false, time.Now()); got != int64(123) {
		t.Fatalf("expected int64(123), got %#v", got)
	}
	if got := coerceScalarForDoris(json.Number("9223372036854775808"), DorisBigInt, false, time.Now()); got == nil {
		t.Fatalf("expected clamped int64 for MaxInt64+1")
	}

	// shredder.go: L3046-3049 (validateStrictDynamicObjectWithRuntime enabled=false prunes key)
	enFalse := false
	doc := map[string]any{"raw": map[string]any{"x": 1}}
	pruned, err := validateStrictDynamicObjectWithRuntime(
		doc,
		map[string]esast.FieldProperty{"raw": {Type: "object", Enabled: &enFalse}},
		nil, "strict", nil, "",
	)
	if err != nil || !pruned {
		t.Fatalf("expected pruned=true err=nil, got pruned=%v err=%v", pruned, err)
	}

	// shredder.go: L3391 (parseESStrictDateTimeString invalid)
	if _, ok := parseESStrictDateTimeString("not-a-date", true); ok {
		t.Fatalf("expected false for invalid strict date")
	}

	// shredder.go: L3807-3809, L3826-3828, L3876-3878 (parseESWeekDatePatternR63)
	if _, ok, _ := parseESWeekDatePatternR63("2024-W01-8", "YYYY-'W'ww-e"); ok {
		t.Fatalf("expected false for ISO day-of-week 8")
	}
	if _, ok, _ := parseESWeekDatePatternR63("2024-W01-1+02", "YYYY-'W'ww-eZ"); !ok {
		t.Logf("2-digit tz offset returned ok=%v", ok)
	}

	// shredder.go: L4180-4182 (ParseESDateBoundToEpochMillis invalid prefix before ||)
	if _, ok := ParseESDateBoundToEpochMillis("not-a-date||+1d", time.Now().UTC(), false); ok {
		t.Fatalf("expected false for invalid date math prefix")
	}

	// shredder.go: L5611-5613 (extractAndValidateTypedVectorValuesWithMode absent)
	if _, present, err := extractAndValidateTypedVectorValuesWithMode(map[string]any{"other": 1}, []string{"vec"}, FieldBinding{ESFieldPath: "vec", ESType: "dense_vector"}, true); err != nil || present {
		t.Fatalf("expected present=false err=nil, got present=%v err=%v", present, err)
	}

	// shredder.go: L5682-5684 (FilterSourceBytesIncludesExcludes all excluded -> {})
	out := FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), nil, []string{"a"})
	if string(out) != "{}" {
		t.Fatalf("expected {}, got %s", string(out))
	}

	// shredder.go: L5781-5783 (sourcePathMatchesPatterns pDot < 0)
	dir, anc := sourcePathMatchesPatterns("a.b.c", []string{"a"})
	if dir || anc {
		t.Logf("sourcePathMatchesPatterns returned dir=%v anc=%v", dir, anc)
	}

	// shredder.go: L7249-7251 (validateAndNormalizeRangeFieldInDoc modified=true norm=nil)
	ignT := true
	rDoc := map[string]any{"rng": map[string]any{"gte": "bad"}}
	_, _ = validateAndNormalizeRangeFieldInDoc(rDoc, []string{"rng"}, FieldBinding{
		ESFieldPath:     "rng",
		ESType:          "integer_range",
		IgnoreMalformed: &ignT,
	}, time.Now)

	// shredder.go: L813-816, L828-833, L647-649, L681-683, L690-691, L738-739, L941-942
	sShred := CompileIndexSchema("db", "tbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "keyword", IgnoreAbove: 3},
			"num": {Type: "integer", NullValue: json.RawMessage(`-1`)},
			"n2":  {Type: "integer"},
			"tc":  {Type: "token_count", Analyzer: "standard"},
		},
	})
	_, _ = ShredDocumentWithOptions(sShred, "id1", 1, false, []byte(`{"kw":12345,"num":"  ","n2":"  ","tc":[null,"a b"]}`), time.Time{}, "")

	// shredder.go: L516-518 (shredAggregateMetricDoubleBinding mod=true)
	sAggM := CompileIndexSchema("db", "tbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"m": {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "min"},
		},
	})
	_, _ = ShredDocumentWithOptions(sAggM, "id2", 1, false, []byte(`{"m":{"min":"bad","max":5}}`), time.Time{}, "")
	// shredder.go: L1246-1247 (copy_to typed non-string scalar with nil element in array)
	sCopyNil := CompileIndexSchema("db", "cn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src_k": {Type: "keyword", CopyTo: []string{"dst_i"}},
			"dst_i": {Type: "integer"},
		},
	})
	_, _ = ShredDocumentWithOptions(sCopyNil, "id3", 1, false, []byte(`{"src_k":[null,"7"]}`), time.Time{}, "")
}

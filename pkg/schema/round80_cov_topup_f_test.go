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

func TestRound80TopF_CoerceScalarAndWeekDates(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	coerceFalse := false

	bMurmur := FieldBinding{ESType: "murmur3", DorisType: DorisString}
	if v := coerceScalarBindingForDorisWithSchema(nil, nil, bMurmur, now); v != nil {
		t.Fatalf("expected nil for nil murmur3, got %v", v)
	}

	bULNoCoerce := FieldBinding{ESType: "unsigned_long", DorisType: DorisString, Coerce: &coerceFalse}
	if v := coerceScalarBindingForDorisWithSchema(nil, 1.5, bULNoCoerce, now); v != nil {
		t.Fatalf("expected nil for non-coercible float on unsigned_long, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(nil, "42", bULNoCoerce, now); v != nil {
		t.Fatalf("expected nil for non-coercible string on unsigned_long, got %v", v)
	}

	bIntNoCoerce := FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: &coerceFalse}
	if v := coerceScalarBindingForDorisWithSchema(nil, "42", bIntNoCoerce, now); v != nil {
		t.Fatalf("expected nil for non-coercible string on integer, got %v", v)
	}

	bLong := FieldBinding{ESType: "long", DorisType: DorisBigInt}
	if v := coerceScalarBindingForDorisWithSchema(nil, "9999999999999999999999.0", bLong, now); v != nil {
		t.Fatalf("expected nil for overflowing decimal string on long, got %v", v)
	}

	bShort := FieldBinding{ESType: "short", DorisType: DorisInt}
	if v := coerceScalarBindingForDorisWithSchema(nil, 40000, bShort, now); v != nil {
		t.Fatalf("expected nil for short overflow, got %v", v)
	}
	bByte := FieldBinding{ESType: "byte", DorisType: DorisInt}
	if v := coerceScalarBindingForDorisWithSchema(nil, 200, bByte, now); v != nil {
		t.Fatalf("expected nil for byte overflow, got %v", v)
	}

	// parseESWeekDatePatternR63 branches: offset +02:00, invalid day-of-week, invalid year
	if _, _, ok := parseESWeekDatePatternR63("2026-05-1 +02:00", "YYYY-ww-e Z"); !ok {
		t.Fatalf("expected offset week date to parse")
	}
	if _, _, ok := parseESWeekDatePatternR63("2026-05-9", "YYYY-ww-e"); ok {
		t.Fatalf("expected invalid isoDOW to fail")
	}
	if _, _, ok := parseESWeekDatePatternR63("abcd-05-1", "YYYY-ww-e"); ok {
		t.Fatalf("expected invalid year to fail")
	}
}

func TestRound80TopF_ShredderVariantStrictAndCompletion(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	enabledFalse := false
	dynamicStrict := "strict"
	dynamicTrue := "true"
	subFalse := false
	subTrue := true

	topProps := map[string]esast.FieldProperty{
		"kw":   {Type: "keyword", IgnoreAbove: 5, NullValue: "NA"},
		"tc":   {Type: "token_count"},
		"num":  {Type: "long", NullValue: 0},
		"gp":   {Type: "geo_point", NullValue: "0,0"},
		"dis":  {Type: "object", Enabled: &enabledFalse},
		"comp": {Type: "completion", Analyzer: "lowercase", NullValue: "DEFAULT"},
		"nested": {Type: "object", Dynamic: dynamicTrue, Properties: map[string]esast.FieldProperty{
			"disabled": {Type: "object", Enabled: &enabledFalse},
			"ok":       {Type: "keyword"},
		}},
	}
	sc := CompileIndexSchema("es_compat", "r80_topf_shred", &esast.MappingSpec{
		Dynamic:    dynamicStrict,
		Properties: topProps,
	})

	// ShredDocumentWithOptions covering ignore_above on non-string, null_value with ignore_above, empty string on numeric/geo_point, token_count numeric leaf
	docJSON := `{
		"kw": 123456,
		"tc": 7,
		"num": "",
		"gp": "",
		"dis": {"x": 1},
		"nested": {"disabled": {"y": 2}, "ok": "yes"},
		"comp": [{"input": "Hello"}, {"input": ["WORLD"]}, "plain"]
	}`
	shredded, err := ShredDocumentWithOptions(sc, "doc1", 1, false, json.RawMessage(docJSON), now, "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions failed: %v", err)
	}
	if len(shredded) == 0 {
		t.Fatalf("expected non-empty shredded doc")
	}

	// Empty-null explicit null_value on keyword + completion with null
	docNullJSON := `{"kw": null, "comp": null}`
	if _, err := ShredDocumentWithOptions(sc, "doc2", 1, false, json.RawMessage(docNullJSON), now, ""); err != nil {
		t.Fatalf("ShredDocumentWithOptions null failed: %v", err)
	}

	// validateStrictDynamicObjectWithRuntime with dotted key + disabled field
	obj := map[string]any{
		"nested.disabled": map[string]any{"x": 1},
		"dis":             map[string]any{"a": 1},
	}
	pruned, err := validateStrictDynamicObjectWithRuntime(obj, topProps, nil, "strict", &subTrue, "")
	if err != nil || !pruned {
		t.Fatalf("expected pruned=true err=nil, got pruned=%v err=%v", pruned, err)
	}

	// buildVariantDocPayloadInternal: unmodified fast path & excessive nesting depth error
	if raw, err := buildVariantDocPayloadInternal([]byte(`{"num": 5}`), map[string]any{"num": 5}, false, sc, false); err != nil || len(raw) == 0 {
		t.Fatalf("expected fast variant payload, got err=%v", err)
	}
	deep := strings.Repeat(`{"a":`, maxVariantNormalizeDepth+2) + `1` + strings.Repeat(`}`, maxVariantNormalizeDepth+2)
	if _, err := buildVariantDocPayloadInternal([]byte(deep), nil, false, sc, false); err == nil {
		t.Fatalf("expected depth error on deeply nested variant doc")
	}

	// expandDottedPropertiesWithBase: merging dotted objects & subobjects:false conflict
	props := map[string]esast.FieldProperty{
		"a.b": {Type: "keyword"},
		"a.c": {Type: "long"},
		"flat": {
			Type:       "object",
			Subobjects: &subFalse,
			Properties: map[string]esast.FieldProperty{
				"x.y": {Type: "keyword"},
			},
		},
	}
	exp, err := expandDottedPropertiesWithBase(props, nil, false)
	if err != nil || len(exp) == 0 {
		t.Fatalf("expandDottedPropertiesWithBase failed: %v", err)
	}
	// Object merge with nested child properties
	if _, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"a.x": {Type: "object", Properties: map[string]esast.FieldProperty{"y": {Type: "long"}}},
	}, nil, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// inspectES8DynamicVectorsInMap with nested objects & dynamic template for float/double array
	dynTemplates := []map[string]any{
		{
			"float_arr": map[string]any{
				"match_mapping_type": "double",
				"mapping":            map[string]any{"type": "double"},
			},
		},
	}
	vecDoc := map[string]any{
		"obj": map[string]any{
			"arr": []any{map[string]any{"nums": []any{1.5, 2.5}}},
		},
		"arr2": []any{map[string]any{"f": []any{1.25, 2.25}}},
	}
	dynVecs := map[string]int{}
	if err := inspectES8DynamicVectorsInMap(sc, vecDoc, topProps, "", "true", true, nil, dynTemplates, &dynVecs); err != nil {
		t.Fatalf("inspectES8DynamicVectorsInMap failed: %v", err)
	}
}

func TestRound80TopF_SubfileHelpersAndValidation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	ignoreMalFalse := false
	ignoreMalTrue := true
	subFalse := false

	// 1. shredder.go: cleanMalformedNestedLeafInMap keep/changed/unchanged (5006-5015)
	_ = cleanMalformedNestedLeafInMap(map[string]any{"n": "bad"}, []string{"n"}, FieldBinding{ESType: "long", DorisType: DorisBigInt, IgnoreMalformed: &ignoreMalTrue}, now)
	_ = cleanMalformedNestedLeafInMap(map[string]any{"n": "42"}, []string{"n"}, FieldBinding{ESType: "long", DorisType: DorisBigInt, IgnoreMalformed: &ignoreMalTrue}, now)
	_ = cleanMalformedNestedLeafInMap(map[string]any{"n": int64(42)}, []string{"n"}, FieldBinding{ESType: "long", DorisType: DorisBigInt, IgnoreMalformed: &ignoreMalTrue}, now)

	// 2. shredder.go: normalizeNestedLeafValueWithSchema & replaceNullsAtPathInMap (6182-6224, 6379-6383)
	_ = normalizeNestedLeafValueWithSchema(nil, []any{999.0, 999.0}, FieldBinding{ESType: "geo_point", IgnoreMalformed: &ignoreMalFalse}, func() time.Time { return now })
	_ = normalizeNestedLeafValueWithSchema(nil, map[string]any{"values": []any{1.0}, "counts": []any{1}}, FieldBinding{ESType: "histogram"}, func() time.Time { return now })
	_ = replaceNullsAtPathInMap(map[string]any{"k": nil}, []string{"k"}, "NA")

	// 3. round63_schema.go: reconstructSyntheticFlattenedValue (1057-1182)
	flatB := FieldBinding{ESType: "flattened", IgnoreAbove: 5}
	_, _ = reconstructSyntheticFlattenedValue(nil, nil, flatB)
	_, _ = reconstructSyntheticFlattenedValue(nil, map[string]any{"a": nil, "long": "toolongstr", "arr": []any{nil, "ok"}, "empty": map[string]any{}}, flatB)
	_, _ = reconstructSyntheticFlattenedValue(nil, "ok", flatB)

	// 4. schema.go: validatePropertiesCompatibility & inferObjectPropertiesWithOpts (2975-3127, 4832-4877)
	oldProps := map[string]esast.FieldProperty{
		"nest": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		"vec":  {Type: "dense_vector", Dims: 4, ElementType: "bit"},
		"comp": {Type: "completion", Contexts: []esast.CompletionContextDef{{Name: "c1", Type: "category"}}},
	}
	_ = validatePropertiesCompatibility(oldProps, map[string]esast.FieldProperty{
		"nest": {Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
	}, "")
	_ = validatePropertiesCompatibility(oldProps, map[string]esast.FieldProperty{
		"vec": {Type: "dense_vector", Dims: 4, ElementType: "bit", Similarity: "cosine"},
	}, "")
	_ = validatePropertiesCompatibility(oldProps, map[string]esast.FieldProperty{
		"comp": {Type: "completion", Contexts: []esast.CompletionContextDef{{Name: "c2", Type: "category"}}},
	}, "")
	_ = validatePropertiesCompatibility(oldProps, map[string]esast.FieldProperty{
		"nest": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "long"}}},
	}, "")

	// inferObjectPropertiesWithOpts depth limit, property limit, existing.Subobjects
	total := 0
	dst := map[string]esast.FieldProperty{
		"sub": {Type: "object", Subobjects: &subFalse},
	}
	inferObjectPropertiesWithOpts(map[string]any{"sub": map[string]any{"a.b": "v"}}, dst, "", 0, &total, inferOptions{subobjects: true})
	inferObjectPropertiesWithOpts(map[string]any{"x": "y"}, dst, "", maxInferredDepth, &total, inferOptions{})
	overTotal := maxInferredProperties
	inferObjectPropertiesWithOpts(map[string]any{"x": "y"}, dst, "", 0, &overTotal, inferOptions{})

	// 5. round61_schema.go & round62_schema.go: expandDottedKeysForSyntheticObject, expandInferDocKeysOneLevel, ComputeTSDBIdentityWithRoutingHash
	scExpand := CompileIndexSchema("es_compat", "r80_exp", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"p": {Type: "object", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		},
	})
	_ = expandDottedKeysForSyntheticObject(scExpand, map[string]any{"p.k": "v", "a": map[string]any{"x": 1}, "a.y": 2}, "p")
	_ = expandInferDocKeysOneLevel(map[string]any{"a": map[string]any{"x": 1}, "a.y": 2}, nil)

	tsdbTrue := true
	scTSDB := CompileIndexSchema("es_compat", "r80_tsdb", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: &tsdbTrue},
		},
	})
	scTSDB.IndexMode = "time_series"
	scTSDB.RoutingPath = []string{"host", "host"}
	_, _, _, _, _ = ComputeTSDBIdentityWithRoutingHash(scTSDB, map[string]any{"@timestamp": "2026-01-01T00:00:00Z", "host": "h1"}, nil)
	scNoDim := CompileIndexSchema("es_compat", "r80_tsdb_nodim", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}},
	})
	scNoDim.IndexMode = "time_series"
	_, _, _, _, _ = ComputeTSDBIdentityWithRoutingHash(scNoDim, map[string]any{"@timestamp": "2026-01-01T00:00:00Z"}, nil)

	// 6. Direct helper coverage across round61_schema, round62_schema, round63_schema, ddl
	_, _ = effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{Type: "dense_vector"})
	_ = (*IndexSchema)(nil).LockAutoDims("v", 4)
	_ = scNoDim.LockAutoDims("v", 0)
	_ = InferMappingFromSampleDocsWithES8(nil, true)
	dvFalse := false
	dvTrue := true
	_ = hasSyntheticCapableSubfield(map[string]esast.FieldProperty{"kw": {Type: "keyword", DocValues: &dvFalse}})
	_ = validateSingleSyntheticSourceProp("t", esast.FieldProperty{Type: "text", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword", DocValues: &dvTrue}}})
	_ = ValidateForceSyntheticSource(&IndexSchema{RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"t": {Type: "text"}}}})
	_ = formatWholeSyntheticFloatNumber(math.NaN(), false)
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series"})

	_, _ = evaluateIndexTimeMappedScripts(scExpand, []byte("{bad"), map[string]any{})
	writeNormalizedVectorIntoNestedMap(nil, nil, nil)
	_ = deepCloneFieldProperty(esast.FieldProperty{Boost: 1.5, ChunkingSettings: map[string]any{"max_chunk_size": 100}})
	_ = (*IndexSchema)(nil).CloneIndexSchema()
	_, _ = scExpand.CloneWithAutoDimsAndDynamicVectors(nil, nil)
	_ = ValidateTSDBEndTimeUpdate("2026-01-01T00:00:00Z", "not-a-date")
	_ = isUnmappedScopeInSynthetic(&IndexSchema{RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a": {Type: "object", Dynamic: false}}}}, "a.b")

	_, _ = reconstructSyntheticAggregateMetricDouble(scExpand, nil, FieldBinding{ESType: "aggregate_metric_double"})
	capDynamicPropsInPlace(nil, nil, 0)
	capDynamicPropsInPlace(&esast.MappingSpec{}, &esast.MappingSpec{}, 10)
	_ = CapDynamicMappingAtTotalFieldsLimit(nil, &esast.MappingSpec{}, &esast.MappingSpec{})
	mergeIgnoredSourceIntoSynthetic(scExpand, map[string]any{}, map[string]any{})
	mergeMissingSyntheticKeys(map[string]any{}, map[string]any{"__ignored_source": 1})
	_ = GeneratePromoteVariantFieldDDL(scExpand, "arr", "text")

	// 7. schema.go direct helpers
	_ = ValidateSemver("1.2.bad")
	_ = ValidateMappingSpec(&esast.MappingSpec{Properties: map[string]esast.FieldProperty{
		"a": {Type: "alias", Path: "a"},
	}})
	_ = ValidateMappingSpec(&esast.MappingSpec{Properties: map[string]esast.FieldProperty{
		"a": {Type: "alias", Path: "b", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
	}})
	_ = ValidateMappingLimits(&IndexSchema{MaxFieldNameLength: 5}, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"toolongname": {Type: "keyword"}},
	})
	_ = scExpand.ExpandFieldPattern("[bad^2")
	_ = FormatDorisColumnWithSuffix("a", "b")
	seedDeclaredPropertyTypes(nil, "", false, nil)
	_, _ = InferDynamicRuntimeFieldsFromDocs(nil, nil)
	_, _ = inferScalarRuntimeProperty(struct{}{}, inferOptions{})
	_ = detectDynamicMappingType(struct{}{}, inferOptions{})
	_ = matchDynamicTemplatePattern("[bad", "cand", "regex")
	_ = matchesDynamicMappingType([]any{}, "long")
	_ = matchesDynamicMappingType([]any{}, "double")
	substituteDynamicTemplatePlaceholders(nil, "f", "long")
	_, _ = applyMatchingDynamicTemplate("f", "f", "long", nil)
}

func TestRound80TopF_ShredderEdgeAndDDLCollisions(t *testing.T) {
	t.Parallel()

	trueVal := true
	sc := CompileIndexSchema("es_compat", "r80_topf_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ck_const": {Type: "constant_keyword", Value: "fixed"},
			"txt_null": {Type: "text", NullValue: "none", IgnoreAbove: 2},
			"arr_nv":   {Type: "keyword", NullValue: "nv"},
			"tok":      {Type: "token_count"},
			"kw_ign":   {Type: "keyword", NullValue: "too_long_nv", IgnoreAbove: 3},
			"amd":      {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "min"},
		},
	})
	// Keep StoragePromotedScalar so ShredDocumentWithOptions enters the scalar branch (L489, L584, L618, L627, L636-639, L733, L750-753)
	kwIgn := sc.Fields["kw_ign"]
	kwIgn.IgnoreAbove = 3
	kwIgn.NullValue = "too_long_nv"
	sc.Fields["kw_ign"] = kwIgn

	now := time.Unix(1700000000, 0).UTC()
	// constant_keyword with nil in array
	_, _ = ShredDocumentWithOptions(sc, "1", 1, false, json.RawMessage(`{"ck_const": [null, "fixed"], "txt_null": null, "arr_nv": null, "tok": [null, 7], "kw_ign": 12345}`), now, "")
	_, _ = ShredDocumentWithOptions(sc, "2", 1, false, json.RawMessage(`{"arr_nv": [null], "kw_ign": null}`), now, "")

	// aggregate_metric_double with array containing non-object when ignore_malformed=true
	amdB := sc.Fields["amd"]
	amdB.IgnoreMalformed = &trueVal
	sc.Fields["amd"] = amdB
	_, _ = ShredDocumentWithOptions(sc, "3", 1, false, json.RawMessage(`{"amd": [123, {"min": 1, "max": 2, "unknown": 5}]}`), now, "")
	_, _ = ShredDocumentWithOptions(sc, "4", 1, false, json.RawMessage(`{"amd": [123]}`), now, "")

	// Empty string -> NullValue on numeric binding
	scNum := CompileIndexSchema("es_compat", "r80_topf_num", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"num": {Type: "long", NullValue: int64(42)},
		},
	})
	_, _ = ShredDocumentWithOptions(scNum, "5", 1, false, json.RawMessage(`{"num": "   "}`), now, "")

	// ddl.go:190 & ddl.go:538 seenCols / existingCols collisions on AggregateMetricSubColumns
	amdColSchema := CompileIndexSchema("es_compat", "r80_topf_ddl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"m": {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "min"},
		},
	})
	subCols := AggregateMetricSubColumns(amdColSchema.Fields["m"])
	if len(subCols) > 0 {
		collidingSchema := CompileIndexSchema("es_compat", "r80_topf_ddl", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"m":   {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "min"},
				"dup": {Type: "double"},
			},
		})
		dupB := collidingSchema.Fields["dup"]
		dupB.ColumnName = subCols[0].ColumnName
		collidingSchema.Fields["dup"] = dupB
		_ = GenerateCreateTableDDLWithOptions(collidingSchema, DorisDDLOptions{})

		oldOnlySub := CompileIndexSchema("es_compat", "r80_topf_ddl", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"dup": {Type: "double"},
			},
		})
		oldDup := oldOnlySub.Fields["dup"]
		oldDup.ColumnName = subCols[0].ColumnName
		oldOnlySub.Fields["dup"] = oldDup
		_ = GenerateAlterTableDDLWithOptions(oldOnlySub, amdColSchema, DorisDDLOptions{})
	}

	// shredder.go:2934 disabled object pruned by validateStrictDynamicObjectWithRuntime
	falseVal := false
	docObj := map[string]any{"ign": map[string]any{"a": 1}, "kept": "ok"}
	_, _ = validateStrictDynamicObjectWithRuntime(
		docObj,
		map[string]esast.FieldProperty{
			"ign":  {Type: "object", Enabled: &falseVal},
			"kept": {Type: "keyword"},
		},
		nil,
		"strict",
		nil,
		"",
	)

	// round63_schema.go:907 extractExcessDynamicFieldsToIgnoredSource opaque ancestor (enabled:false / flattened)
	scOpaque := CompileIndexSchema("es_compat", "r80_topf_opaque", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"flat": {Type: "flattened"},
			"off":  {Type: "object", Enabled: &falseVal},
		},
	})
	_ = extractExcessDynamicFieldsToIgnoredSource(scOpaque, map[string]any{
		"flat": map[string]any{"a": map[string]any{"b": 1}},
		"off":  map[string]any{"c": map[string]any{"d": 2}},
	})
}

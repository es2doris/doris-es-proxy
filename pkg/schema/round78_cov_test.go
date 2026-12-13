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

func boolPtrR78(v bool) *bool { return &v }

func TestRound78Cov_ShredderCleanLeafAndCoercion(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)

	// cleanMalformedNestedLeafInMap: len(path)==1 (!keep, changed, unchanged, missing)
	bInt := FieldBinding{ESFieldPath: "n.age", ESType: "integer", DorisType: DorisInt}
	m := map[string]any{"age": "not_an_int"}
	if !cleanMalformedNestedLeafInMap(m, []string{"age"}, bInt, now) {
		t.Fatal("expected true when malformed leaf deleted")
	}
	if _, exists := m["age"]; exists {
		t.Fatalf("expected malformed key deleted, got %#v", m)
	}
	m2 := map[string]any{"age": []any{"not_an_int", int64(42)}}
	if !cleanMalformedNestedLeafInMap(m2, []string{"age"}, bInt, now) {
		t.Fatalf("expected changed=true when filtering malformed slice element, got %#v", m2)
	}
	if s, ok := m2["age"].([]any); !ok || len(s) != 1 || s[0] != int64(42) {
		t.Fatalf("expected filtered slice [42], got %#v", m2["age"])
	}
	m3 := map[string]any{"age": int64(42)}
	if cleanMalformedNestedLeafInMap(m3, []string{"age"}, bInt, now) {
		t.Fatalf("expected false for already valid int64 leaf")
	}
	if cleanMalformedNestedLeafInMap(m3, []string{"missing"}, bInt, now) {
		t.Fatalf("expected false for missing key")
	}

	// ShredDocumentWithOptions: null_value > ignore_above, token_count [null, 5], empty string -> null_value,
	// histogram, synthetic source + mapped runtime script, coerce=false & bounds
	rawMap := `{
		"settings": {
			"index": {
				"mode": "standard",
				"mapping.synthetic_source.enabled": true
			}
		},
		"properties": {
			"txt_nv": {"type": "text", "null_value": "too_long_null", "ignore_above": 4},
			"kw_nv": {"type": "keyword", "null_value": "too_long_kw", "ignore_above": 4},
			"tc": {"type": "token_count", "analyzer": "standard", "ignore_malformed": true},
			"num_nv": {"type": "integer", "null_value": 99},
			"num_empty": {"type": "integer"},
			"hist": {"type": "histogram"},
			"ul_noc": {"type": "unsigned_long", "coerce": false, "ignore_malformed": true},
			"ul": {"type": "unsigned_long"},
			"sh": {"type": "short", "ignore_malformed": true},
			"by": {"type": "byte", "ignore_malformed": true},
			"fl": {"type": "float", "ignore_malformed": true},
			"bo": {"type": "boolean"},
			"mm3": {"type": "murmur3"}
		},
		"runtime": {
			"rt_emit": {
				"type": "keyword",
				"script": {"source": "emit('val_' + params._source.num_nv)"}
			}
		}
	}`
	var parsed struct {
		Settings map[string]any `json:"settings"`
		esast.MappingSpec
	}
	if err := json.Unmarshal([]byte(rawMap), &parsed); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	idx := CompileIndexSchemaWithSettings("es_db", "r78_shred", &parsed.MappingSpec, parsed.Settings)

	doc := json.RawMessage(`{
		"txt_nv": null,
		"kw_nv": [null],
		"tc": [null, 5],
		"num_nv": "",
		"num_empty": "  ",
		"hist": {"values": [1.0, 2.0], "counts": [3, 4]},
		"ul_noc": "123",
		"ul": 18446744073709551615,
		"sh": 40000,
		"by": 200,
		"fl": 1e300,
		"bo": 0,
		"mm3": "hello"
	}`)
	rowBytes, err := ShredDocumentWithOptions(idx, "doc1", 1, false, doc, now, "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(rowBytes, &row); err != nil {
		t.Fatalf("unmarshal shredded row: %v", err)
	}
	if _, ok := row[idx.Fields["kw_nv"].ColumnName]; ok {
		t.Fatalf("expected kw_nv omitted when null_value exceeds ignore_above, got %v", row[idx.Fields["kw_nv"].ColumnName])
	}
	if row[idx.Fields["tc"].ColumnName] != float64(5) {
		t.Fatalf("expected token_count 5 from [null, 5], got %v (row=%#v)", row[idx.Fields["tc"].ColumnName], row)
	}
	if row[idx.Fields["num_nv"].ColumnName] != float64(99) {
		t.Fatalf("expected num_nv fallback 99, got %v", row[idx.Fields["num_nv"].ColumnName])
	}
	if _, ok := row[idx.Fields["num_empty"].ColumnName]; ok {
		t.Fatalf("expected empty string without null_value to remain nil, got %v", row[idx.Fields["num_empty"].ColumnName])
	}
	if _, ok := row[idx.Fields["ul_noc"].ColumnName]; ok {
		t.Fatalf("expected ul_noc string rejected when coerce=false, got %v", row[idx.Fields["ul_noc"].ColumnName])
	}
	if _, ok := row[idx.Fields["sh"].ColumnName]; ok {
		t.Fatalf("expected short 40000 rejected, got %v", row[idx.Fields["sh"].ColumnName])
	}
	if _, ok := row[idx.Fields["by"].ColumnName]; ok {
		t.Fatalf("expected byte 200 rejected, got %v", row[idx.Fields["by"].ColumnName])
	}
	if _, ok := row[idx.Fields["bo"].ColumnName]; !ok {
		t.Fatalf("expected boolean 0 parsed, got %#v", row)
	}

	// Direct coerceScalarBindingForDorisWithSchema & coerceScalarForDoris edge branches
	bULNoCoerce := FieldBinding{ESType: "unsigned_long", Coerce: boolPtrR78(false)}
	if got := coerceScalarBindingForDorisWithSchema(idx, 1.5, bULNoCoerce, now); got != nil {
		t.Fatalf("expected nil for fractional float on unsigned_long with coerce=false, got %v", got)
	}
	bMM3 := FieldBinding{ESType: "murmur3"}
	if got := coerceScalarBindingForDorisWithSchema(idx, nil, bMM3, now); got != nil {
		t.Fatalf("expected nil for murmur3 nil, got %v", got)
	}
	bIntNoCoerce := FieldBinding{ESType: "integer", Coerce: boolPtrR78(false)}
	if got := coerceScalarBindingForDorisWithSchema(idx, "42", bIntNoCoerce, now); got != nil {
		t.Fatalf("expected nil for string with coerce=false, got %v", got)
	}
	if got := coerceScalarForDoris(json.Number("0"), DorisBoolean, false, now); got != false {
		t.Fatalf("expected false for json.Number(0), got %v", got)
	}
	if got := coerceScalarForDoris(uint64(12), DorisBigInt, false, now); got != int64(12) {
		t.Fatalf("expected int64(12) for uint64, got %v", got)
	}
	if got := coerceScalarForDoris(json.Number("9223372036854775808"), DorisBigInt, false, now); got != int64(math.MaxInt64) {
		t.Fatalf("expected MaxInt64 for json.Number > MaxInt64, got %v", got)
	}
	if got := coerceScalarForDoris("9223372036854775808", DorisBigInt, false, now); got != int64(math.MaxInt64) {
		t.Fatalf("expected MaxInt64 for string > MaxInt64, got %v", got)
	}
	if got := coerceScalarForDoris(math.NaN(), DorisDouble, false, now); got != nil {
		t.Fatalf("expected nil for NaN double, got %v", got)
	}
}

func TestRound78Cov_TSDBDynamicVectorsAndTemplates(t *testing.T) {
	t.Parallel()

	// extractTSDBTypedDimensionsFromDoc: constant_keyword with null in doc -> falls back to ConstantValue
	rawTSDB := `{
		"settings": {"index": {"mode": "time_series"}},
		"properties": {
			"@timestamp": {"type": "date"},
			"ck_dim": {"type": "constant_keyword", "value": "prod", "time_series_dimension": true},
			"kw_dim": {"type": "keyword", "time_series_dimension": true},
			"metric": {"type": "double", "time_series_metric": "gauge"}
		}
	}`
	var parsedTSDB struct {
		Settings map[string]any `json:"settings"`
		esast.MappingSpec
	}
	if err := json.Unmarshal([]byte(rawTSDB), &parsedTSDB); err != nil {
		t.Fatalf("unmarshal tsdb: %v", err)
	}
	idxTSDB := CompileIndexSchemaWithSettings("es_db", "r78_tsdb", &parsedTSDB.MappingSpec, parsedTSDB.Settings)
	dims, err := extractTSDBTypedDimensionsFromDoc(idxTSDB, map[string]any{"ck_dim": nil, "kw_dim": "a"})
	if err != nil {
		t.Fatalf("extractTSDBTypedDimensionsFromDoc failed: %v", err)
	}
	if len(dims) != 2 {
		t.Fatalf("expected 2 tsdb dims, got %#v", dims)
	}

	// InspectAutoDimsAndDynamicVectors & inspectES8DynamicVectorsInMap
	rawVecMap := `{
		"dynamic": "true",
		"subobjects": true,
		"properties": {
			"obj": {
				"type": "object",
				"properties": {
					"disabled_obj": {"type": "object", "enabled": false},
					"v_auto": {"type": "dense_vector", "ignore_malformed": true}
				}
			},
			"nested_v": {
				"type": "nested",
				"properties": {
					"nv": {"type": "dense_vector", "ignore_malformed": true}
				}
			}
		}
	}`
	var vecSpec esast.MappingSpec
	if err := json.Unmarshal([]byte(rawVecMap), &vecSpec); err != nil {
		t.Fatalf("unmarshal vec map: %v", err)
	}
	idxVec := CompileIndexSchemaWithSettings("es_db", "r78_vec", &vecSpec, map[string]any{"index.mode": "standard"})
	idxVec.ES8Mode = true
	docsVec := [][]byte{
		[]byte(`{
			"obj": {"disabled_obj": {"x": 1}, "dyn_sub": {"vec": [1.0, 2.0]}},
			"nested_v": [{"nv": "bad"}, {"nv": [1.0, 2.0]}],
			"dyn_obj": {"arr": [{"vec2": [1.0, null]}]},
			"dyn_arr_maps": [{"a": 1}],
			"dyn_vec_bad": [1.0, "bad"]
		}`),
	}
	if _, _, err := InspectAutoDimsAndDynamicVectors(idxVec, docsVec); err != nil {
		t.Fatalf("InspectAutoDimsAndDynamicVectors failed: %v", err)
	}

	// validateDynamicTemplatesSpec & applyMatchingDynamicTemplate
	validTemplates := []map[string]any{
		{
			"objs": map[string]any{
				"match_mapping_type": "object",
				"match":              "*_obj",
				"unmatch":            "skip_*",
				"path_match":         "*",
				"path_unmatch":       "bad.*",
				"mapping":            map[string]any{"type": "object"},
			},
		},
		{
			"bins": map[string]any{
				"match_mapping_type":   "binary",
				"unmatch_mapping_type": "string",
				"mapping":              map[string]any{"type": "binary"},
			},
		},
	}
	if err := validateDynamicTemplatesSpec(validTemplates); err != nil {
		t.Fatalf("expected valid dynamic templates, got %v", err)
	}
	if fp, ok := applyMatchingDynamicTemplate("my_obj", "my_obj", "object", validTemplates); !ok || fp.Type != "object" {
		t.Fatalf("expected object dynamic template match, got %+v ok=%v", fp, ok)
	}
	if _, ok := applyMatchingDynamicTemplate("skip_obj", "skip_obj", "object", validTemplates); ok {
		t.Fatal("expected unmatch to reject skip_obj")
	}
	if _, ok := applyMatchingDynamicTemplate("x_obj", "bad.x_obj", "object", validTemplates); ok {
		t.Fatal("expected path_unmatch to reject bad.x_obj")
	}

	badTemplates := [][]map[string]any{
		{{"bad_mmt": map[string]any{"match_mapping_type": "not_a_type", "mapping": map[string]any{"type": "keyword"}}}},
		{{"empty_type": map[string]any{"match_mapping_type": "string", "mapping": map[string]any{"type": ""}}}},
	}
	for i, bt := range badTemplates {
		if err := validateDynamicTemplatesSpec(bt); err == nil {
			t.Fatalf("expected error for bad template #%d", i)
		}
	}
}

func TestRound78Cov_ExpansionCompletionLimitsAndInference(t *testing.T) {
	t.Parallel()

	// expandDottedPropertiesWithBase: merge dotted keys + subobjects:false + conflict
	subFalse := false
	props := map[string]esast.FieldProperty{
		"a":   {Type: "object", Subobjects: &subFalse, Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"a.y": {Type: "integer"},
	}
	expanded, err := expandDottedPropertiesWithBase(props, nil, false)
	if err != nil || expanded["a"].Properties["y"].Type != "integer" {
		t.Fatalf("expandDottedPropertiesWithBase got %+v err %v", expanded, err)
	}
	conflictProps := map[string]esast.FieldProperty{
		"a":  {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"a.": {Type: "integer"},
	}
	if _, err := expandDottedPropertiesWithBase(conflictProps, nil, false); err == nil {
		t.Fatal("expected error for empty tail in dotted property")
	}

	// collectAndValidateCompletionAtPath: lowercase, nullVal, array, dotted map, nil node
	bComp := FieldBinding{ESFieldPath: "sug", ESType: "completion"}
	var outComp []string
	docComp := map[string]any{
		"sug": []any{
			map[string]any{"input": []any{"Hello", "WORLD"}, "weight": 5},
			"PlainText",
			nil,
		},
	}
	if err := collectAndValidateCompletionAtPath(docComp, docComp, []string{"sug"}, true, "fallback_kw", bComp, &outComp); err != nil {
		t.Fatalf("collectAndValidateCompletionAtPath failed: %v", err)
	}
	if len(outComp) == 0 {
		t.Fatal("expected non-empty completion entries")
	}
	if err := collectAndValidateCompletionAtPath(docComp, nil, []string{"sug"}, false, nil, bComp, &outComp); err != nil {
		t.Fatalf("expected nil error on nil node, got %v", err)
	}

	// ValidateMappingLimits: nil spec, field name too long, IgnoreDynamicBeyondLimit
	if err := ValidateMappingLimits(nil, nil); err != nil {
		t.Fatalf("expected nil on nil spec, got %v", err)
	}
	longName := strings.Repeat("x", 200)
	sLim := &IndexSchema{MaxFieldNameLength: 10, MaxTotalFields: 2, IgnoreDynamicBeyondLimit: true}
	if err := ValidateMappingLimits(sLim, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{longName: {Type: "keyword"}},
	}); err == nil {
		t.Fatal("expected error for field name exceeding limit")
	}
	baseRaw := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}}
	sLim.RawMapping = baseRaw
	expandedLim := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{
		"a": {Type: "keyword"},
		"b": {Type: "keyword"},
		"c": {Type: "keyword"},
	}}
	if err := ValidateMappingLimits(sLim, expandedLim); err != nil {
		t.Fatalf("expected IgnoreDynamicBeyondLimit to cap dynamic fields, got %v", err)
	}

	// extractExcessDynamicFieldsToIgnoredSource & reconstructSyntheticFlattenedValue
	sIgn := CompileIndexSchema("es_db", "r78_ign", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"flat":   {Type: "flattened"},
			"opaque": {Type: "object", Enabled: boolPtrR78(false)},
			"nested_g": {
				Type:       "nested",
				Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
			},
		},
	})
	sIgn.IgnoreDynamicBeyondLimit = true
	docIgn := map[string]any{
		"flat":     map[string]any{"x": "1"},
		"opaque":   map[string]any{"y": "2"},
		"nested_g": map[string]any{"k": "v", "extra": "dyn"},
		"dyn_x":    "extra",
	}
	extractExcessDynamicFieldsToIgnoredSource(sIgn, docIgn)
	if v, ok := reconstructSyntheticFlattenedValue(sIgn, nil, FieldBinding{}); ok || v != nil {
		t.Fatalf("expected nil false for nil flattened value, got %v %v", v, ok)
	}
	if v, ok := reconstructSyntheticFlattenedValue(sIgn, map[string]any{"k": nil, "arr": []any{nil}}, FieldBinding{}); ok || v != nil {
		t.Fatalf("expected nil false for empty flattened map, got %v %v", v, ok)
	}

	// InferMappingFromSampleDocsWithES8: empty docs, empty/invalid JSON, baseSpec with runtime
	if got := InferMappingFromSampleDocsWithES8(nil, true); got != nil {
		t.Fatalf("expected nil for empty docs, got %+v", got)
	}
	baseRT := &esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{"rt": {Type: "keyword"}},
	}
	if got := InferMappingFromSampleDocsWithES8([]json.RawMessage{json.RawMessage(` `), json.RawMessage(`{bad`)}, true, baseRT); got == nil || len(got.Runtime) != 1 {
		t.Fatalf("expected baseRT preserved when no props inferred, got %+v", got)
	}
}

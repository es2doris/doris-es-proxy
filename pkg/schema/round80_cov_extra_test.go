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
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func boolPtrR80(b bool) *bool { return &b }

func TestRound80CovExtra_CoerceScalarBindingForDoris(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	idx := &IndexSchema{}

	// murmur3 across types
	for _, val := range []any{"abc", json.Number("123"), true, int64(7), float64(1.5)} {
		if got := coerceScalarBindingForDorisWithSchema(idx, val, FieldBinding{ESType: "murmur3"}, now); got == nil {
			t.Fatalf("expected non-nil murmur3 hash for %T", val)
		}
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, nil, FieldBinding{ESType: "murmur3"}, now); got != nil {
		t.Fatalf("expected nil for nil murmur3")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, struct{}{}, FieldBinding{ESType: "murmur3"}, now); got != nil {
		t.Fatalf("expected nil for unsupported murmur3")
	}

	// Coerce=false on int/double/boolean
	bIntNoCoerce := FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: boolPtrR80(false)}
	if got := coerceScalarBindingForDorisWithSchema(idx, "12", bIntNoCoerce, now); got != nil {
		t.Fatalf("expected nil when coerce=false for string int, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, float64(1.5), bIntNoCoerce, now); got != nil {
		t.Fatalf("expected nil when coerce=false for fractional float, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, json.Number("1.5"), bIntNoCoerce, now); got != nil {
		t.Fatalf("expected nil when coerce=false for fractional json.Number, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, json.Number("bad"), bIntNoCoerce, now); got != nil {
		t.Fatalf("expected nil for bad json.Number, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "1.5", FieldBinding{ESType: "double", DorisType: DorisDouble, Coerce: boolPtrR80(false)}, now); got != nil {
		t.Fatalf("expected nil when coerce=false for string double")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "true", FieldBinding{ESType: "boolean", DorisType: DorisBoolean, Coerce: boolPtrR80(false)}, now); got != nil {
		t.Fatalf("expected nil when coerce=false for string boolean")
	}

	// ip, version (ES8Mode), geo_point, rank_feature
	if got := coerceScalarBindingForDorisWithSchema(idx, 123, FieldBinding{ESType: "ip"}, now); got != nil {
		t.Fatalf("expected nil for non-string ip")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "bad-ip", FieldBinding{ESType: "ip"}, now); got != nil {
		t.Fatalf("expected nil for invalid ip")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, " 1.2.3 ", FieldBinding{ESType: "version", ES8Mode: true}, now); got != nil {
		t.Fatalf("expected nil for padded ES8 version")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "1.2.3-beta", FieldBinding{ESType: "version", ES8Mode: true}, now); got != "1.2.3-beta" {
		t.Fatalf("expected ES8 version string, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "bad-geo", FieldBinding{ESType: "geo_point"}, now); got != nil {
		t.Fatalf("expected nil for bad geo_point")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "2.5", FieldBinding{ESType: "rank_feature"}, now); got != 2.5 {
		t.Fatalf("expected 2.5 for rank_feature, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, float64(-1), FieldBinding{ESType: "rank_feature"}, now); got != nil {
		t.Fatalf("expected nil for non-positive rank_feature")
	}

	// unsigned_long
	bULong := FieldBinding{ESType: "unsigned_long"}
	if got := coerceScalarBindingForDorisWithSchema(idx, int64(-1), bULong, now); got != nil {
		t.Fatalf("expected nil for negative int64 unsigned_long")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int(-1), bULong, now); got != nil {
		t.Fatalf("expected nil for negative int unsigned_long")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "42", bULong, now); got != uint64(42) {
		t.Fatalf("expected uint64(42), got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "42", FieldBinding{ESType: "unsigned_long", Coerce: boolPtrR80(false)}, now); got != nil {
		t.Fatalf("expected nil when coerce=false for string unsigned_long")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, float64(1.5), FieldBinding{ESType: "unsigned_long", Coerce: boolPtrR80(false)}, now); got != nil {
		t.Fatalf("expected nil when coerce=false for fractional float unsigned_long")
	}

	// signed integer types (long/integer/short/byte)
	if got := coerceScalarBindingForDorisWithSchema(idx, "12.34", FieldBinding{ESType: "integer"}, now); got != int(12) {
		t.Fatalf("expected 12, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "1e2", FieldBinding{ESType: "long"}, now); got != int64(100) {
		t.Fatalf("expected 100, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "12.", FieldBinding{ESType: "integer"}, now); got != nil {
		t.Fatalf("expected nil for trailing dot")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "12.a", FieldBinding{ESType: "integer"}, now); got != nil {
		t.Fatalf("expected nil for non-digit fraction")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, "-.5", FieldBinding{ESType: "integer"}, now); got != int(0) {
		t.Fatalf("expected 0 for -.5, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, uint64(math.MaxUint64), FieldBinding{ESType: "long"}, now); got != nil {
		t.Fatalf("expected nil for uint64 overflow in long")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int64(40000), FieldBinding{ESType: "short"}, now); got != nil {
		t.Fatalf("expected nil for short overflow")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int64(200), FieldBinding{ESType: "byte"}, now); got != nil {
		t.Fatalf("expected nil for byte overflow")
	}

	// date_nanos & date with Coerce=false and FromScript
	bDateNanos := FieldBinding{ESType: "date_nanos", Format: "yyyy-MM-dd", Coerce: boolPtrR80(false)}
	if got := coerceScalarBindingForDorisWithSchema(idx, int64(1000), bDateNanos, now); got != nil {
		t.Fatalf("expected nil for numeric date_nanos when coerce=false")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int64(1000), FieldBinding{ESType: "date_nanos"}, now); got == nil {
		t.Fatalf("expected non-nil for int64 date_nanos")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int(1000), FieldBinding{ESType: "date_nanos"}, now); got == nil {
		t.Fatalf("expected non-nil for int date_nanos")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, float64(1000), FieldBinding{ESType: "date_nanos"}, now); got == nil {
		t.Fatalf("expected non-nil for float64 date_nanos")
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int(12345), FieldBinding{ESType: "date", Format: "yyyy-MM-dd", FromScript: true}, now); got != int64(12345) {
		t.Fatalf("expected 12345 for FromScript date, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, json.Number("12345"), FieldBinding{ESType: "date", Format: "yyyy-MM-dd", FromScript: true}, now); got != int64(12345) {
		t.Fatalf("expected 12345 for FromScript json.Number date, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, 1e39, FieldBinding{ESType: "float", DorisType: DorisDouble}, now); got != nil {
		t.Fatalf("expected nil for float32 overflow, got %v", got)
	}
}

func TestRound80CovExtra_ShredDocumentAndMapHelpers(t *testing.T) {
	t.Parallel()

	// Build schema with histogram, rank_feature, constant_keyword, token_count, nested, enabled:false
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"hist":     {Type: "histogram", IgnoreMalformed: boolPtrR80(true)},
			"rf":       {Type: "rank_feature", IgnoreMalformed: boolPtrR80(true)},
			"ck":       {Type: "constant_keyword", Value: "fixed", IgnoreMalformed: boolPtrR80(true)},
			"ck_adopt": {Type: "constant_keyword", IgnoreMalformed: boolPtrR80(true)},
			"tc":       {Type: "token_count", Analyzer: "standard", IgnoreMalformed: boolPtrR80(true)},
			"kw":       {Type: "keyword", IgnoreAbove: 5, NullValue: "none"},
			"disabled": {Type: "object", Enabled: boolPtrR80(false)},
			"items":    {Type: "nested", Properties: map[string]esast.FieldProperty{"ck_sub": {Type: "constant_keyword", Value: "v1"}}},
		},
	}
	s := CompileIndexSchema("db", "idx", spec)
	// Reset cached histogramFieldKeys to exercise lazy rebuild path
	s.histogramFieldKeys = nil

	doc := json.RawMessage(`{
		"hist": "not-a-histogram",
		"rf": [1.0, 2.0],
		"ck": ["fixed", "wrong"],
		"ck_adopt": ["a", "b"],
		"tc": ["hello world", 3],
		"kw": null,
		"disabled": {"secret": 1},
		"items": [{"ck_sub": "v1"}]
	}`)
	nowShred := time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	resBytes, err := ShredDocumentWithOptions(s, "doc1", 1, false, doc, nowShred, "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions failed: %v", err)
	}
	if len(resBytes) == 0 {
		t.Fatalf("expected non-empty shredded output")
	}

	// Strict error paths for histogram & rank_feature
	strictSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"hist": {Type: "histogram"},
			"rf":   {Type: "rank_feature"},
			"ck":   {Type: "constant_keyword", Value: "fixed"},
		},
	}
	strictS := CompileIndexSchema("db", "idx2", strictSpec)
	if _, err := ShredDocumentWithOptions(strictS, "d1", 1, false, json.RawMessage(`{"hist":"bad"}`), nowShred, ""); err == nil {
		t.Fatalf("expected error for malformed histogram")
	}
	if _, err := ShredDocumentWithOptions(strictS, "d2", 1, false, json.RawMessage(`{"rf":[1.0,2.0]}`), nowShred, ""); err == nil {
		t.Fatalf("expected error for array rank_feature")
	}
	if _, err := ShredDocumentWithOptions(strictS, "d3", 1, false, json.RawMessage(`{"ck":"wrong"}`), nowShred, ""); err == nil {
		t.Fatalf("expected error for wrong constant_keyword")
	}

	// Map helpers: replacePathSliceInMap, cleanMalformedNestedLeafInMap, replaceNullsAtPathInMap, buildVariantDocPayloadInternal
	m := map[string]any{
		"a": map[string]any{"b": "old"},
		"arr": []any{
			map[string]any{"x": "1"},
		},
		"c.d": "dotted",
		"n":   nil,
	}
	if !replacePathSliceInMap(m, []string{"c", "d"}, []any{"new"}) {
		t.Fatalf("expected dotted replacePathSliceInMap true")
	}
	if !replacePathSliceInMap(m, []string{"arr", "x"}, []any{"2"}) {
		t.Fatalf("expected array replacePathSliceInMap true")
	}
	if replacePathSliceInMap(m, []string{"missing"}, []any{"x"}) {
		t.Fatalf("expected false for missing path")
	}
	if !replaceNullsAtPathInMap(m, []string{"n"}, "def") || m["n"] != "def" {
		t.Fatalf("expected null replaced with def")
	}
	now := time.Now()
	bNum := FieldBinding{ESType: "integer"}
	mNested := map[string]any{"val": "bad-int"}
	if !cleanMalformedNestedLeafInMap(mNested, []string{"val"}, bNum, now) {
		t.Fatalf("expected malformed nested leaf cleaned")
	}
	if _, exists := mNested["val"]; exists {
		t.Fatalf("expected malformed leaf deleted")
	}

	// buildVariantDocPayloadInternal
	raw := []byte(`{"a.b": 1, "disabled": {"x": 2}}`)
	var parsed map[string]any
	_ = json.Unmarshal(raw, &parsed)
	if _, err := buildVariantDocPayloadInternal(raw, parsed, false, s, false); err != nil {
		t.Fatalf("buildVariantDocPayloadInternal failed: %v", err)
	}
}

func TestRound80CovExtra_SchemaValidationTSDBAndDDL(t *testing.T) {
	t.Parallel()

	// expandDottedPropertiesWithBase conflicts & passthrough
	props := map[string]esast.FieldProperty{
		"a":   {Type: "keyword"},
		"a.b": {Type: "integer"},
		"p":   {Type: "passthrough", Properties: map[string]esast.FieldProperty{"x.y": {Type: "keyword"}}},
	}
	exp, err := expandDottedPropertiesWithBase(props, nil, false)
	if err != nil {
		t.Fatalf("expandDottedPropertiesWithBase failed: %v", err)
	}
	if _, ok := exp["a.b"]; !ok {
		t.Fatalf("expected flat dotted key preserved when head is scalar")
	}

	// conflict case: object vs scalar under subobjects:false
	_, err = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"obj":   {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"obj.y": {Type: "keyword"},
	}, map[string]esast.FieldProperty{
		"obj": {Type: "keyword"},
	}, false)
	_ = err

	// reconstructSyntheticFlattenedValue
	idx := &IndexSchema{}
	flatB := FieldBinding{IgnoreAbove: 4, LowercaseNormalizer: true}
	rawFlat := map[string]any{
		"tags":  []any{"ALPHA", "toolongvalue", "ALPHA"},
		"mixed": []any{map[string]any{"k": "V"}, "LOOSE", nil},
		"empty": map[string]any{},
		"nilv":  nil,
	}
	if got, ok := reconstructSyntheticFlattenedValue(idx, rawFlat, flatB); !ok || got == nil {
		t.Fatalf("expected reconstructed flattened value, got %v %v", got, ok)
	}
	if _, ok := reconstructSyntheticFlattenedValue(idx, nil, flatB); ok {
		t.Fatalf("expected false for nil rawVal")
	}

	// extractExcessDynamicFieldsToIgnoredSource
	sDyn := &IndexSchema{
		IgnoreDynamicBeyondLimit: true,
		Fields: map[string]FieldBinding{
			"known":     {ESFieldPath: "known"},
			"flat":      {ESFieldPath: "flat", ESType: "flattened"},
			"parent.c1": {ESFieldPath: "parent.c1"},
		},
		NestedRoots: map[string]string{"nest": "nest"},
	}
	ignored := extractExcessDynamicFieldsToIgnoredSource(sDyn, map[string]any{
		"_id":    "1",
		"known":  "ok",
		"flat":   map[string]any{"dyn": 1},
		"parent": map[string]any{"c1": "v", "extra": "x"},
		"nest":   map[string]any{"sub": "y"},
		"extra2": 42,
	})
	if ignored["extra2"] != 42 {
		t.Fatalf("expected extra2 in ignored source, got %+v", ignored)
	}

	// inspectES8DynamicVectorsInMap: 128-dim float vector and zero-magnitude vector
	vec128 := make([]any, 128)
	zeroVec128 := make([]any, 128)
	for i := range vec128 {
		vec128[i] = float64(i+1) * 0.1
		zeroVec128[i] = float64(0.0)
	}
	var dynVecs map[string]int
	if err := inspectES8DynamicVectorsInMap(
		&IndexSchema{Fields: map[string]FieldBinding{}},
		map[string]any{"emb": vec128},
		nil, "", "true", true, nil, nil, &dynVecs,
	); err != nil || dynVecs["emb"] != 128 {
		t.Fatalf("expected 128-dim dynamic vector, got %v err=%v", dynVecs, err)
	}
	if err := inspectES8DynamicVectorsInMap(
		&IndexSchema{Fields: map[string]FieldBinding{}},
		map[string]any{"emb": zeroVec128},
		nil, "", "true", true, nil, nil, &dynVecs,
	); err == nil {
		t.Fatalf("expected zero-magnitude cosine error")
	}

	// ExtractTSDBSettings error paths & matchTSDBRoutingGlob
	for _, badSettings := range []map[string]any{
		{"index": map[string]any{"mode": "time_series", "time_series": map[string]any{"start_time": ""}}},
		{"index": map[string]any{"mode": "time_series", "time_series": map[string]any{"end_time": ""}}},
		{"index": map[string]any{"mode": "time_series", "time_series": map[string]any{"start_time": "2025-02-01T00:00:00Z", "end_time": "2025-01-01T00:00:00Z"}}},
	} {
		if _, _, _, _, err := ExtractTSDBSettings(badSettings); err == nil {
			t.Fatalf("expected TSDB settings error for %+v", badSettings)
		}
	}
	if !matchTSDBRoutingGlob("metrics.**.cpu?", "metrics.a.b.cpu1") {
		t.Fatalf("expected glob match")
	}
	if matchTSDBRoutingGlob("", "a") {
		t.Fatalf("expected empty glob false")
	}

	// DDL helpers: GeneratePromoteVariantFieldDDL + buildColumnAndIndexDDLWithOptionsInternal + ValidateForceSyntheticSource
	sArr := &IndexSchema{
		DorisDB:    "db",
		DorisTable: "tbl",
		Fields: map[string]FieldBinding{
			"title": {ESFieldPath: "title", ColumnName: "title", Kind: StorageDynamicVariant, ESType: "text", DorisType: DorisString},
		},
	}
	stmts := GeneratePromoteVariantFieldDDL(sArr, "title", "text")
	if len(stmts) == 0 {
		t.Fatalf("expected DDL statements for promoted array text")
	}
	if c, ix := buildColumnAndIndexDDLWithOptionsInternal(FieldBinding{Kind: StorageKind(99)}, DorisDDLOptions{}, false); c != "" || ix != "" {
		t.Fatalf("expected empty DDL for unknown StorageKind")
	}
	markPropsUpgradedArrayAtPath(nil, []string{"a"}, "")
	if err := ValidateForceSyntheticSource(nil); err != nil {
		t.Fatalf("expected nil for nil index")
	}
	if err := ValidateDenseVectorUpdate("v", esast.FieldProperty{Type: "dense_vector", Dims: 3, Index: boolPtrR80(false)}, esast.FieldProperty{Type: "dense_vector", Dims: 3}); err != nil {
		t.Fatalf("expected nil for unindexed dense_vector without index_options, got %v", err)
	}
	if err := ValidateDenseVectorUpdate("v",
		esast.FieldProperty{Type: "dense_vector", Dims: 3, IndexOptions: map[string]any{"type": "bogus_idx"}},
		esast.FieldProperty{Type: "dense_vector", Dims: 3, IndexOptions: map[string]any{"type": "hnsw"}},
	); err == nil {
		t.Fatalf("expected error for invalid old index_options.type")
	}
}

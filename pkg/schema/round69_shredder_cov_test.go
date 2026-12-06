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

func boolPtrR69SchCov(b bool) *bool { return &b }

func TestRound69CovShredder_IgnoreMalformedAndScalarArrayPaths(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	// 1. Flattened + sparse_vector + constant_keyword ignore_malformed in ShredDocumentWithNow (L294-299, L321-326, L418-421)
	sc1 := CompileIndexSchema("es_db", "r69cov_ign", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"flat":   {Type: "flattened", IgnoreMalformed: boolPtrR69SchCov(true)},
			"spv":    {Type: "sparse_vector", IgnoreMalformed: boolPtrR69SchCov(true)},
			"ck_val": {Type: "constant_keyword", Value: "only_this", IgnoreMalformed: boolPtrR69SchCov(true)},
		},
	})
	rowBytes, err := ShredDocumentWithNow(sc1, "d1", 1, false, []byte(`{
		"flat": "not_an_object",
		"spv": "not_a_map",
		"ck_val": "wrong_val"
	}`), now)
	if err != nil {
		t.Fatalf("ShredDocumentWithNow ignore_malformed failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(rowBytes, &row); err != nil {
		t.Fatalf("unmarshal row failed: %v", err)
	}
	ignored, _ := row["_ignored"].([]any)
	if len(ignored) != 3 {
		t.Fatalf("expected 3 ignored fields (flat, spv, ck_val), got %v", ignored)
	}

	// 2. Custom IndexSchema:
	// - completion as StoragePromotedScalar with IgnoreMalformed (L479-484)
	// - StoragePromotedScalar text-like with hasObjAtPath && len(strs) > 0 (L517-522)
	// - StoragePromotedArray typed non-string with nil + empty string + NullValue vs empty string without NullValue (L799-806)
	// - CopyTo targeting StoragePromotedScalar with IgnoreAbove > 0 (L1106-1111)
	custom := &IndexSchema{
		DorisDB:    "es_db",
		DorisTable: "r69cov_custom",
		OrderedFields: []FieldBinding{
			{
				ESFieldPath:     "comp_sc",
				SourceJSONPath:  []string{"comp_sc"},
				Kind:            StoragePromotedScalar,
				ColumnName:      "f__comp_sc",
				DorisType:       DorisString,
				ESType:          "completion",
				IgnoreMalformed: boolPtrR69SchCov(true),
			},
			{
				ESFieldPath:     "kw_sc",
				SourceJSONPath:  []string{"kw_sc"},
				Kind:            StoragePromotedScalar,
				ColumnName:      "f__kw_sc",
				DorisType:       DorisString,
				ESType:          "keyword",
				IgnoreMalformed: boolPtrR69SchCov(true),
			},
			{
				ESFieldPath:    "arr_int_nv",
				SourceJSONPath: []string{"arr_int_nv"},
				Kind:           StoragePromotedArray,
				ColumnName:     "f__arr_int_nv",
				DorisType:      DorisString,
				ESType:         "integer",
				NullValue:      int64(99),
			},
			{
				ESFieldPath:    "arr_int_nonv",
				SourceJSONPath: []string{"arr_int_nonv"},
				Kind:           StoragePromotedArray,
				ColumnName:     "f__arr_int_nonv",
				DorisType:      DorisString,
				ESType:         "integer",
			},
			{
				ESFieldPath:    "ct_src",
				SourceJSONPath: []string{"ct_src"},
				Kind:           StoragePromotedScalar,
				ColumnName:     "f__ct_src",
				DorisType:      DorisVarchar,
				ESType:         "keyword",
				CopyTo:         []string{"ct_dst_sc"},
			},
			{
				ESFieldPath:    "ct_dst_sc",
				SourceJSONPath: []string{"ct_dst_sc"},
				Kind:           StoragePromotedScalar,
				ColumnName:     "f__ct_dst_sc",
				DorisType:      DorisVarchar,
				ESType:         "text",
				IgnoreAbove:    4,
			},
		},
	}
	custom.Fields = make(map[string]FieldBinding, len(custom.OrderedFields))
	for _, b := range custom.OrderedFields {
		custom.Fields[b.ESFieldPath] = b
	}
	cBytes, err := ShredDocumentWithNow(custom, "d2", 1, false, []byte(`{
		"comp_sc": {"input": "ok", "weight": -1},
		"kw_sc": [{"bad": 1}, "valid_kw"],
		"arr_int_nv": [null, "  ", "12"],
		"arr_int_nonv": [null, "  ", "34"],
		"ct_src": ["ok", "toolong"]
	}`), now)
	if err != nil {
		t.Fatalf("ShredDocumentWithNow custom failed: %v", err)
	}
	var cRow map[string]any
	if err := json.Unmarshal(cBytes, &cRow); err != nil {
		t.Fatalf("unmarshal cRow failed: %v", err)
	}
	if cRow["f__kw_sc"] != "valid_kw" {
		t.Fatalf("expected valid_kw in f__kw_sc, got %v", cRow["f__kw_sc"])
	}
	if cRow["f__ct_dst_sc"] != "ok" {
		t.Fatalf("expected copy_to scalar target filtered by ignore_above to 'ok', got %v", cRow["f__ct_dst_sc"])
	}
}

func TestRound69CovShredder_CopyToNestedAndFlattenedAndNotIndexed(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	// 1. ShredDocumentWithNow copy_to inside nested path -> relative nested target & alias target (L1041-1052),
	// plus normalizeNestedElementForStorage copy_to relative + alias + normalizer + ignore_above (L5779-5790),
	// plus flattened copy_to with dotted prefix and slice of objects (L1707-1715),
	// plus collectAllTextWithSchema NotIndexed with CopyTo targeting indexed field (L5194-5198).
	sc := CompileIndexSchema("es_db", "r69cov_nested_ct", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"hidden_src": {
				Type:   "keyword",
				Index:  boolPtrR69SchCov(false),
				CopyTo: "visible_dst",
			},
			"visible_dst": {Type: "text"},
			"flat": {
				Type:   "flattened",
				CopyTo: "visible_dst",
			},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"src":      {Type: "keyword", CopyTo: "rel_alias"},
					"rel_real": {Type: "text", Normalizer: "lc", IgnoreAbove: 5, Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}},
					"rel_alias": {
						Type: "alias",
						Path: "items.rel_real",
					},
				},
			},
		},
	})
	if err := sc.SetAnalysisSettings(map[string]any{
		"analysis": map[string]any{
			"normalizer": map[string]any{
				"lc": map[string]any{"type": "custom", "filter": []any{"lowercase"}},
			},
		},
	}); err != nil {
		t.Fatalf("SetAnalysisSettings failed: %v", err)
	}

	// Ensure flattened copy_to hits collectFlattenedLeafsAtPath dotted key & slice branches directly
	flatLeafs := extractFlattenedLeafValues(map[string]any{
		"a.b": map[string]any{"c": "dot_hit"},
		"x":   []any{map[string]any{"y": "arr_hit"}},
	}, []string{"a", "b", "c"})
	if len(flatLeafs) != 1 || flatLeafs[0] != "dot_hit" {
		t.Fatalf("expected dot_hit from collectFlattenedLeafsAtPath, got %v", flatLeafs)
	}
	flatArrLeafs := extractFlattenedLeafValues([]any{map[string]any{"a": "arr_hit"}}, []string{"a"})
	if len(flatArrLeafs) != 1 || flatArrLeafs[0] != "arr_hit" {
		t.Fatalf("expected arr_hit from collectFlattenedLeafsAtPath slice, got %v", flatArrLeafs)
	}

	docBytes, err := ShredDocumentWithNow(sc, "n1", 1, false, []byte(`{
		"hidden_src": "from_hidden",
		"flat": {"k1": "v1"},
		"items": [
			{"src": "AB"},
			{"src": "TOOLONG_VAL"}
		]
	}`), now)
	if err != nil {
		t.Fatalf("ShredDocumentWithNow nested copy_to failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(docBytes, &row); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !strings.Contains(row["_all_text"].(string), "from_hidden") {
		t.Fatalf("expected NotIndexed field with indexed copy_to target in _all_text, got %q", row["_all_text"])
	}

	// 2. appendNestedCopyToAtPath companion key branches (L5934-5944)
	tbWithKW := FieldBinding{
		ESFieldPath:      "items.title",
		ESType:           "text",
		KeywordCompanion: "n__items__title__keyword",
	}
	// Case A: companion key already exists as slice and as scalar
	currCompSlice := map[string]any{
		"title":          "base",
		"title__keyword": []any{"prev1"},
	}
	appendNestedCopyToAtPath(sc, currCompSlice, []string{"title"}, []string{"added"}, tbWithKW)
	if got, ok := currCompSlice["title__keyword"].([]any); !ok || len(got) != 2 {
		t.Fatalf("expected 2 items in title__keyword slice, got %#v", currCompSlice["title__keyword"])
	}
	currCompScalar := map[string]any{
		"title":          "base",
		"title__keyword": "prev_scalar",
	}
	appendNestedCopyToAtPath(sc, currCompScalar, []string{"title"}, []string{"added"}, tbWithKW)
	if got, ok := currCompScalar["title__keyword"].([]any); !ok || len(got) != 2 {
		t.Fatalf("expected 2 items after appending to scalar companion, got %#v", currCompScalar["title__keyword"])
	}
	// Case B: companion key does NOT exist, while base key exists as slice and as scalar
	currBaseSlice := map[string]any{
		"title": []any{"base1", "base2"},
	}
	appendNestedCopyToAtPath(sc, currBaseSlice, []string{"title"}, []string{"added"}, tbWithKW)
	if got, ok := currBaseSlice["title__keyword"].([]any); !ok || len(got) != 3 {
		t.Fatalf("expected 3 items copied from base slice, got %#v", currBaseSlice["title__keyword"])
	}
	currBaseScalar := map[string]any{
		"title": "base_scalar",
	}
	appendNestedCopyToAtPath(sc, currBaseScalar, []string{"title"}, []string{"added"}, tbWithKW)
	if got, ok := currBaseScalar["title__keyword"].([]any); !ok || len(got) != 2 {
		t.Fatalf("expected 2 items copied from base scalar, got %#v", currBaseScalar["title__keyword"])
	}
}

func TestRound69CovShredder_HelperEdgeCases(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	// 1. parseUnsignedLongString (L1953-1968)
	for _, s := range []string{"12.", "12.ab", "12.5"} {
		if _, ok := parseUnsignedLongString(s, false); ok {
			t.Errorf("parseUnsignedLongString(%q, false) expected false", s)
		}
	}
	for _, s := range []string{"12.", "12.ab"} {
		if _, ok := parseUnsignedLongString(s, true); ok {
			t.Errorf("parseUnsignedLongString(%q, true) expected false", s)
		}
	}
	if u, ok := parseUnsignedLongString("+.0", true); !ok || u != 0 {
		t.Fatalf("expected 0, true for '+.0', got %d, %v", u, ok)
	}
	if u, ok := parseUnsignedLongString("1.5e2", true); !ok || u != 150 {
		t.Fatalf("expected 150, true for '1.5e2', got %d, %v", u, ok)
	}

	// 2. replacePathSliceInMap len(path)==1 (L4863-4868)
	mRep := map[string]any{"k": "old"}
	if !replacePathSliceInMap(mRep, []string{"k"}, []any{"new"}) {
		t.Fatalf("expected true for single-key replace")
	}
	if replacePathSliceInMap(mRep, []string{"missing"}, []any{"new"}) {
		t.Fatalf("expected false for missing single-key replace")
	}

	// 3. cleanMalformedNestedLeafInMap len(path)==1 (L4908-4922)
	intB := FieldBinding{ESFieldPath: "n", ESType: "integer", IgnoreMalformed: boolPtrR69SchCov(true)}
	mClean := map[string]any{
		"bad":     "xyz",
		"mixed":   []any{"xyz", "7"},
		"already": "7",
	}
	if cleanMalformedNestedLeafInMap(mClean, []string{"missing"}, intB, now) {
		t.Fatalf("expected false for missing key")
	}
	if !cleanMalformedNestedLeafInMap(mClean, []string{"bad"}, intB, now) {
		t.Fatalf("expected true deleting all-bad leaf")
	}
	if !cleanMalformedNestedLeafInMap(mClean, []string{"mixed"}, intB, now) {
		t.Fatalf("expected true updating mixed leaf")
	}
	if cleanMalformedNestedLeafInMap(mClean, []string{"already"}, intB, now) {
		t.Fatalf("expected false for already-valid leaf")
	}

	// 4. hasArrayValueAtPath (L5069-5080)
	if !hasArrayValueAtPath(map[string]any{"a.b": []any{1, 2}}, []string{"a", "b"}) {
		t.Fatalf("expected true for dotted array value")
	}
	if !hasArrayValueAtPath([]any{map[string]any{"a": []any{1}}}, []string{"a"}) {
		t.Fatalf("expected true inside slice of objects")
	}

	// 5. parseExactVectorSignedByte (L5270-5276)
	if v, ok := parseExactVectorSignedByte(int64(42)); !ok || v != 42 {
		t.Fatalf("expected 42, got %d %v", v, ok)
	}
	if _, ok := parseExactVectorSignedByte(int64(200)); ok {
		t.Fatalf("expected false for int64 > 127")
	}
	if v, ok := parseExactVectorSignedByte(float64(-128)); !ok || v != -128 {
		t.Fatalf("expected -128, got %d %v", v, ok)
	}
	for _, bad := range []any{float64(1.5), float64(200), math.NaN(), math.Inf(1)} {
		if _, ok := parseExactVectorSignedByte(bad); ok {
			t.Fatalf("expected false for %v", bad)
		}
	}

	// 6. replaceNullsAtPathInMap (L6285-6292, L6303-6308)
	if replaceNullsAtPathInMap(map[string]any{"x": "val"}, []string{"missing"}, "nv") {
		t.Fatalf("expected false for missing single key")
	}
	mSingle := map[string]any{"x": nil}
	if !replaceNullsAtPathInMap(mSingle, []string{"x"}, "nv") || mSingle["x"] != "nv" {
		t.Fatalf("expected single nil key replaced, got %#v", mSingle)
	}
	mDotSlice := map[string]any{
		"a.b": []any{map[string]any{"c": nil}},
	}
	if !replaceNullsAtPathInMap(mDotSlice, []string{"a", "b", "c"}, "nv") {
		t.Fatalf("expected true replacing null in dotted prefix slice")
	}

	// 7. validateSingleHistogramObject non-increasing float64/int values (L6682-6686)
	if _, _, _, _, err := validateSingleHistogramObject(map[string]any{
		"values": []any{float64(10), float64(5)},
		"counts": []any{1, 1},
	}, "h"); err == nil || !strings.Contains(err.Error(), "10.0") || !strings.Contains(err.Error(), "5.0") {
		t.Fatalf("expected non-increasing error with formatted 10.0/5.0, got %v", err)
	}
}

func TestRound69CovShredder_SemanticTextSchemaAndLimits(t *testing.T) {
	t.Parallel()
	// 1. compileSemanticTextField (schema.go:3437) across int, int64, float64, json.Number, and sparse_embedding
	semSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem_int": {
				Type:             "semantic_text",
				InferenceID:      "ep-dense",
				ModelSettings:    map[string]any{"task_type": "text_embedding", "dimensions": 8},
				ChunkingSettings: map[string]any{"strategy": "word", "max_chunk_size": 50},
			},
			"sem_i64": {
				Type:          "semantic_text",
				InferenceID:   "ep-dense",
				ModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": int64(16), "similarity": "dot_product", "element_type": "byte"},
			},
			"sem_f64": {
				Type:          "semantic_text",
				InferenceID:   "ep-dense",
				ModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": float64(32)},
			},
			"sem_jn": {
				Type:          "semantic_text",
				InferenceID:   "ep-dense",
				ModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": json.Number("64")},
			},
			"sem_sparse": {
				Type:        "semantic_text",
				InferenceID: "ep-sparse",
			},
		},
	}
	scSem := CompileIndexSchema("es_db", "r69cov_sem", semSpec)
	if b, ok := scSem.Fields["sem_int.inference.chunks.embeddings"]; !ok || b.ESType != "dense_vector" || b.VectorDims != 8 {
		t.Fatalf("expected dense_vector dims=8 binding, got %+v ok=%v", b, ok)
	}
	if b, ok := scSem.Fields["sem_i64.inference.chunks.embeddings"]; !ok || b.VectorDims != 16 || b.VectorMetric != "dot_product" || b.VectorElementType != "byte" {
		t.Fatalf("expected dense_vector dims=16 dot_product byte, got %+v ok=%v", b, ok)
	}
	if b, ok := scSem.Fields["sem_f64.inference.chunks.embeddings"]; !ok || b.VectorDims != 32 {
		t.Fatalf("expected dense_vector dims=32, got %+v ok=%v", b, ok)
	}
	if b, ok := scSem.Fields["sem_jn.inference.chunks.embeddings"]; !ok || b.VectorDims != 64 {
		t.Fatalf("expected dense_vector dims=64, got %+v ok=%v", b, ok)
	}
	if b, ok := scSem.Fields["sem_sparse.inference.chunks.embeddings"]; !ok || b.ESType != "sparse_vector" {
		t.Fatalf("expected sparse_vector binding, got %+v ok=%v", b, ok)
	}

	// 2. applyNotNullVectorFallbacks when OrderedFields is empty (shredder.go:55)
	fallbackSch := &IndexSchema{
		VectorANNActive: true,
		Fields: map[string]FieldBinding{
			"vec": {
				ESFieldPath: "vec",
				Kind:        StoragePromotedVector,
				ColumnName:  "f__vec",
				VectorDims:  3,
			},
		},
	}
	fbRow := make(map[string]any)
	applyNotNullVectorFallbacks(fallbackSch, fbRow)
	if v, ok := fbRow["f__vec"].([]float32); !ok || len(v) != 3 {
		t.Fatalf("expected 3-dim fallback vector, got %#v", fbRow["f__vec"])
	}

	// 3. normalizeGeoLon wrapping branches (shredder.go:1423)
	if got := normalizeGeoLon(190.0); got != -170.0 {
		t.Fatalf("expected -170, got %v", got)
	}
	if got := normalizeGeoLon(-190.0); got != 170.0 {
		t.Fatalf("expected 170, got %v", got)
	}
	if got := normalizeGeoLon(2e9 + 190.0); got < -180.0 || got > 180.0 {
		t.Fatalf("expected wrapped large lon in [-180,180], got %v", got)
	}
	if got := normalizeGeoLon(360.0); got != 0 {
		t.Fatalf("expected 0 for 360.0, got %v", got)
	}

	// 4. validateDocumentSliceLimits & validateDocumentLimits (shredder.go:1868-1924)
	if err := validateDocumentLimits(map[string]any{"a": []any{[]any{map[string]any{"b": 1}}}}, 1, 2, 0); err == nil {
		t.Fatalf("expected mapping depth limit exceeded in nested slice")
	}
	deepSlice := []any{"x"}
	for i := 0; i < maxVariantNormalizeDepth+2; i++ {
		deepSlice = []any{deepSlice}
	}
	if err := validateDocumentSliceLimits(deepSlice, 1, 0, 0); err == nil {
		t.Fatalf("expected maxVariantNormalizeDepth error in slice")
	}

	// 5. validateStrictDynamicSliceWithRuntime (shredder.go:2888)
	if _, err := validateStrictDynamicSliceWithRuntime([]any{[]any{map[string]any{"x": 1}}}, map[string]esast.FieldProperty{}, nil, "true", nil, ""); err != nil {
		t.Fatalf("expected dynamic slice of slices to pass, got %v", err)
	}
	if pruned, err := validateStrictDynamicSliceWithRuntime([]any{map[string]any{"extra": 1}}, map[string]esast.FieldProperty{}, nil, "false", nil, ""); err != nil || !pruned {
		t.Fatalf("expected dynamic:false slice pruning to pass, got pruned=%v err=%v", pruned, err)
	}
	if _, err := validateStrictDynamicSliceWithRuntime([]any{[]any{map[string]any{"extra": 1}}}, map[string]esast.FieldProperty{}, nil, "strict", nil, ""); err == nil {
		t.Fatalf("expected strict error inside nested slice")
	}

	// 6. inferTSDBRuntimeDynamicLeafType (round61_schema.go:2138)
	for _, tc := range []struct {
		v    any
		es8  bool
		want string
	}{
		{true, false, "boolean"},
		{int64(5), false, "long"},
		{float64(5.0), false, "long"},
		{float64(1.5), false, "double"},
		{float64(1.5), true, "float"},
		{json.Number("10"), false, "long"},
		{json.Number("10.5"), false, "double"},
		{json.Number("10.5"), true, "float"},
		{"2026-11-30T00:00:00Z", false, "date"},
		{"plain", false, "keyword"},
		{struct{}{}, false, "keyword"},
	} {
		if got := inferTSDBRuntimeDynamicLeafType(tc.v, tc.es8); got != tc.want {
			t.Errorf("inferTSDBRuntimeDynamicLeafType(%#v, %v) = %q, want %q", tc.v, tc.es8, got, tc.want)
		}
	}
}

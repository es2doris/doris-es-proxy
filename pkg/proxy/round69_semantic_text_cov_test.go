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

package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound69CovSemanticText_EmbeddingsAndSettingsHelpers(t *testing.T) {
	t.Parallel()
	// 1. computeEndpointTextEmbeddingR69: task_settings dims, element_type=byte quantization, non-test_service
	epByte := map[string]any{
		"service":       "hugging_face",
		"task_settings": map[string]any{"dimensions": json.Number("6"), "element_type": "byte"},
	}
	vecByte := computeEndpointTextEmbeddingR69(epByte, "hello byte quantization")
	if len(vecByte) != 6 {
		t.Fatalf("expected 6 dims, got %d", len(vecByte))
	}
	hasNonZero := false
	for _, v := range vecByte {
		if v < -128 || v > 127 {
			t.Fatalf("byte quantized value out of range: %v", v)
		}
		if v != 0 {
			hasNonZero = true
		}
	}
	if !hasNonZero {
		t.Fatalf("expected non-zero byte vector")
	}

	// test_service with dims=4 and element_type=float uses computeDeterministicEmbedding
	epDet := map[string]any{
		"service":          "test_service",
		"service_settings": map[string]any{"dimensions": 4, "element_type": "float"},
	}
	vecDet := computeEndpointTextEmbeddingR69(epDet, "det input")
	if len(vecDet) != 4 || !reflect.DeepEqual(vecDet, computeDeterministicEmbedding("det input")) {
		t.Fatalf("expected deterministic embedding for test_service dims=4 float")
	}

	// fallback dims=4 when neither service_settings nor task_settings specifies valid dimensions
	epDefaultDims := map[string]any{
		"service":          "custom_svc",
		"service_settings": map[string]any{"dimensions": "0"},
		"task_settings":    map[string]any{"element_type": "byte", "dimensions": -2},
	}
	if got := computeEndpointTextEmbeddingR69(epDefaultDims, ""); len(got) != 4 {
		t.Fatalf("expected fallback 4 dims, got %d", len(got))
	}

	// 2. computeEndpointSparseEmbeddingR69: non-test_service and test_service query vs index
	spOther := computeEndpointSparseEmbeddingR69(map[string]any{"service": "elser"}, "sparse query", false)
	if len(spOther) == 0 {
		t.Fatalf("expected sparse embedding for non-test_service")
	}
	spTestIdx := computeEndpointSparseEmbeddingR69(map[string]any{"service": "test_service"}, "sparse query", false)
	spTestQry := computeEndpointSparseEmbeddingR69(map[string]any{"service": "test_service"}, "sparse query", true)
	if len(spTestIdx) != 5 || len(spTestQry) != 5 {
		t.Fatalf("expected 5 tokens from test_service sparse embedding")
	}

	// 3. semanticInferenceResultTypeNameR69 all branches
	if got := semanticInferenceResultTypeNameR69("sparse_embedding"); got != "text_expansion_result" {
		t.Fatalf("got %q, want text_expansion_result", got)
	}
	if got := semanticInferenceResultTypeNameR69("text_embedding"); got != "text_embedding_result" {
		t.Fatalf("got %q, want text_embedding_result", got)
	}
	if got := semanticInferenceResultTypeNameR69("rerank"); got != "rerank" {
		t.Fatalf("got %q, want rerank", got)
	}

	// 4. buildLockedModelSettingsFromEndpointR69 with task_settings & defaults
	lockedFromTask := buildLockedModelSettingsFromEndpointR69(map[string]any{
		"task_type":     "text_embedding",
		"task_settings": map[string]any{"dimensions": 12, "similarity": "dot_product", "element_type": "byte"},
	}, map[string]any{"custom": "keep"})
	if lockedFromTask["dimensions"] != 12 || lockedFromTask["similarity"] != "dot_product" ||
		lockedFromTask["element_type"] != "byte" || lockedFromTask["custom"] != "keep" {
		t.Fatalf("unexpected locked settings from task_settings: %#v", lockedFromTask)
	}
	lockedDefaults := buildLockedModelSettingsFromEndpointR69(map[string]any{
		"task_type": "text_embedding",
	}, nil)
	if lockedDefaults["dimensions"] != 4 || lockedDefaults["similarity"] != "cosine" || lockedDefaults["element_type"] != "float" {
		t.Fatalf("unexpected default locked settings: %#v", lockedDefaults)
	}

	// 5. extractIntFromSettingMapR69 edge types
	if _, ok := extractIntFromSettingMapR69(nil, "k"); ok {
		t.Fatalf("expected false on nil map")
	}
	if v, ok := extractIntFromSettingMapR69(map[string]any{"a": int64(7), "b": float64(8), "c": " 9 ", "d": true, "e": nil}, "a"); !ok || v != 7 {
		t.Fatalf("expected 7, got %d %v", v, ok)
	}
	if v, ok := extractIntFromSettingMapR69(map[string]any{"b": float64(8)}, "b"); !ok || v != 8 {
		t.Fatalf("expected 8, got %d %v", v, ok)
	}
	if v, ok := extractIntFromSettingMapR69(map[string]any{"c": " 9 "}, "c"); !ok || v != 9 {
		t.Fatalf("expected 9, got %d %v", v, ok)
	}
	if _, ok := extractIntFromSettingMapR69(map[string]any{"d": true}, "d"); ok {
		t.Fatalf("expected false for bool")
	}
	if _, ok := extractIntFromSettingMapR69(map[string]any{"e": nil}, "e"); ok {
		t.Fatalf("expected false for nil value")
	}
}

func TestRound69CovSemanticText_MappingAndPathHelpers(t *testing.T) {
	t.Parallel()
	// 1. indexHasSemanticTextFieldsR69 & mappingPropsHaveSemanticTextR69
	if indexHasSemanticTextFieldsR69(nil) {
		t.Fatalf("expected false for nil schema")
	}
	rawOnlySchema := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"outer": {
					Type: "object",
					Properties: map[string]esast.FieldProperty{
						"inner_sem": {Type: "semantic_text", InferenceID: "ep1"},
					},
				},
			},
		},
	}
	if !indexHasSemanticTextFieldsR69(rawOnlySchema) {
		t.Fatalf("expected true when semantic_text is nested in RawMapping")
	}
	plainSchema := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"outer": {Type: "object", Properties: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}},
			},
		},
	}
	if indexHasSemanticTextFieldsR69(plainSchema) {
		t.Fatalf("expected false for schema without semantic_text")
	}

	// 2. collectSemanticTextFieldSpecsR69 including RawMapping-only nested semantic_text + copy_to from sub-fields & nested objects
	if specs := collectSemanticTextFieldSpecsR69(nil); specs != nil {
		t.Fatalf("expected nil specs for nil schema")
	}
	if specs := collectSemanticTextFieldSpecsR69(plainSchema); specs != nil {
		t.Fatalf("expected nil specs when no semantic_text")
	}
	specRichSchema := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"top_sem": {ESType: "semantic_text", InferenceID: "ep1"},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"src": {
					Type:   "text",
					CopyTo: "top_sem",
					Fields: map[string]esast.FieldProperty{
						"sub": {Type: "keyword", CopyTo: "outer.inner_sem"},
					},
				},
				"outer": {
					Type: "object",
					Properties: map[string]esast.FieldProperty{
						"inner_sem": {Type: "semantic_text", InferenceID: "ep2"},
					},
				},
			},
		},
	}
	specs := collectSemanticTextFieldSpecsR69(specRichSchema)
	if len(specs) != 2 || specs[0].dotPath != "outer.inner_sem" || specs[1].dotPath != "top_sem" {
		t.Fatalf("unexpected collected specs: %+v", specs)
	}
	if len(specs[0].copyToSources) != 1 || specs[0].copyToSources[0] != "src.sub" {
		t.Fatalf("expected copy_to from sub-field, got %+v", specs[0].copyToSources)
	}

	// 3. findRawFieldPropAtPathR69 & updateRawFieldPropAtPathR69
	props := map[string]esast.FieldProperty{
		"leaf": {Type: "keyword"},
		"parent": {
			Type: "text",
			Fields: map[string]esast.FieldProperty{
				"kw": {Type: "keyword"},
			},
			Properties: map[string]esast.FieldProperty{
				"child": {Type: "semantic_text", InferenceID: "ep1"},
			},
		},
	}
	if _, ok := findRawFieldPropAtPathR69(props, nil); ok {
		t.Fatalf("expected false for empty segs")
	}
	if _, ok := findRawFieldPropAtPathR69(props, []string{"missing"}); ok {
		t.Fatalf("expected false for missing key")
	}
	if fp, ok := findRawFieldPropAtPathR69(props, []string{"parent", "kw"}); !ok || fp.Type != "keyword" {
		t.Fatalf("expected multi-field lookup via Fields, got %+v %v", fp, ok)
	}
	if fp, ok := findRawFieldPropAtPathR69(props, []string{"parent", "child"}); !ok || fp.Type != "semantic_text" {
		t.Fatalf("expected nested Properties lookup, got %+v %v", fp, ok)
	}

	if updateRawFieldPropAtPathR69(props, nil, func(*esast.FieldProperty) {}) {
		t.Fatalf("expected false on empty segs")
	}
	if updateRawFieldPropAtPathR69(props, []string{"missing"}, func(*esast.FieldProperty) {}) {
		t.Fatalf("expected false on missing key")
	}
	if updateRawFieldPropAtPathR69(props, []string{"leaf", "sub"}, func(*esast.FieldProperty) {}) {
		t.Fatalf("expected false when leaf has no Properties")
	}
	if updateRawFieldPropAtPathR69(props, []string{"parent", "nonexistent"}, func(*esast.FieldProperty) {}) {
		t.Fatalf("expected false when nested child missing")
	}
	if !updateRawFieldPropAtPathR69(props, []string{"parent", "child"}, func(fp *esast.FieldProperty) {
		fp.ModelSettings = map[string]any{"task_type": "text_embedding"}
	}) {
		t.Fatalf("expected true updating nested child")
	}
	if props["parent"].Properties["child"].ModelSettings["task_type"] != "text_embedding" {
		t.Fatalf("expected updated ModelSettings on nested child")
	}

	// 4. setDocValueAtPathR69 & expandDottedKeysInMapR69
	setDocValueAtPathR69(nil, []string{"a"}, 1)
	setDocValueAtPathR69(map[string]any{}, nil, 1)
	doc := map[string]any{"a": "not-a-map"}
	setDocValueAtPathR69(doc, []string{"a", "b", "c"}, "val")
	if v, ok := extractDocValueAtPathR69(doc, []string{"a", "b", "c"}); !ok || v != "val" {
		t.Fatalf("expected nested map overwrite and set, got %v %v", v, ok)
	}
	if expandDottedKeysInMapR69(nil) != nil {
		t.Fatalf("expected nil from nil input")
	}
	expanded := expandDottedKeysInMapR69(map[string]any{
		"a.b": 1,
		"a":   map[string]any{"c.d": 2},
	})
	if v, ok := extractDocValueAtPathR69(expanded, []string{"a", "b"}); !ok || v != 1 {
		t.Fatalf("expected expanded a.b=1, got %#v", expanded)
	}
	if v, ok := extractDocValueAtPathR69(expanded, []string{"a", "c", "d"}); !ok || v != 2 {
		t.Fatalf("expected expanded a.c.d=2, got %#v", expanded)
	}
}

func TestRound69CovSemanticText_ValidateMappingSpecsAndChunking(t *testing.T) {
	t.Parallel()
	srv, _ := newRound61AdminTestServer(t, "8.15.5")
	srv.mu.Lock()
	srv.inferenceEndpoints["dense-4"] = map[string]any{
		"inference_id":     "dense-4",
		"task_type":        "text_embedding",
		"service":          "test_service",
		"service_settings": map[string]any{"dimensions": 4},
		"chunking_settings": map[string]any{
			"strategy":       "word",
			"max_chunk_size": 3,
			"chunk_overlap":  1,
		},
	}
	srv.inferenceEndpoints["sparse-1"] = map[string]any{
		"inference_id": "sparse-1",
		"task_type":    "sparse_embedding",
		"service":      "test_service",
	}
	srv.inferenceEndpoints["rerank-1"] = map[string]any{
		"inference_id": "rerank-1",
		"task_type":    "rerank",
		"service":      "test_service",
	}
	srv.mu.Unlock()

	// 1. validateSemanticTextMappingSpecsR69 branches
	if st, _, _ := validateSemanticTextMappingSpecsR69(srv, nil, nil); st != 0 {
		t.Fatalf("expected 0 for nil spec")
	}
	// Missing inference_id inherited from oldSpec succeeds
	oldSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {
				Type:          "semantic_text",
				InferenceID:   "dense-4",
				ModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": 4},
			},
			"wrap": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"nested_sem": {Type: "semantic_text", InferenceID: "dense-4"},
				},
			},
		},
	}
	inheritSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem": {Type: "semantic_text"},
		},
	}
	if st, _, er := validateSemanticTextMappingSpecsR69(srv, oldSpec, inheritSpec); st != 0 {
		t.Fatalf("expected inherited inference_id to pass, got %d %s", st, er)
	}

	// Bad cases
	badSpecs := []struct {
		name string
		old  *esast.MappingSpec
		spec *esast.MappingSpec
		code int
	}{
		{
			name: "incompatible_model_settings",
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {
						Type:          "semantic_text",
						InferenceID:   "dense-4",
						ModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": 8},
					},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "unsupported_task_type_on_endpoint",
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {
						Type:          "semantic_text",
						InferenceID:   "rerank-1",
						ModelSettings: map[string]any{"task_type": "rerank"},
					},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "missing_chunks_prop",
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {
						Type:        "semantic_text",
						InferenceID: "dense-4",
						Properties: map[string]esast.FieldProperty{
							"inference": {Properties: map[string]esast.FieldProperty{}},
						},
					},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "missing_chunks_text_prop",
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {
						Type:        "semantic_text",
						InferenceID: "dense-4",
						Properties: map[string]esast.FieldProperty{
							"inference": {
								Properties: map[string]esast.FieldProperty{
									"chunks": {Properties: map[string]esast.FieldProperty{}},
								},
							},
						},
					},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "missing_chunks_embeddings_prop",
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {
						Type:        "semantic_text",
						InferenceID: "dense-4",
						Properties: map[string]esast.FieldProperty{
							"inference": {
								Properties: map[string]esast.FieldProperty{
									"chunks": {
										Properties: map[string]esast.FieldProperty{
											"text": {Type: "text"},
										},
									},
								},
							},
						},
					},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "dense_endpoint_with_sparse_vector",
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {
						Type:        "semantic_text",
						InferenceID: "dense-4",
						Properties: map[string]esast.FieldProperty{
							"inference": {
								Properties: map[string]esast.FieldProperty{
									"chunks": {
										Properties: map[string]esast.FieldProperty{
											"text":       {Type: "text"},
											"embeddings": {Type: "sparse_vector"},
										},
									},
								},
							},
						},
					},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "sparse_endpoint_with_dense_vector",
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {
						Type:        "semantic_text",
						InferenceID: "sparse-1",
						Properties: map[string]esast.FieldProperty{
							"inference": {
								Properties: map[string]esast.FieldProperty{
									"chunks": {
										Properties: map[string]esast.FieldProperty{
											"text":       {Type: "text"},
											"embeddings": {Type: "dense_vector"},
										},
									},
								},
							},
						},
					},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "change_inference_id_against_oldSpec",
			old:  oldSpec,
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {Type: "semantic_text", InferenceID: "sparse-1"},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "change_model_settings_against_oldSpec",
			old:  oldSpec,
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"sem": {
						Type:          "semantic_text",
						InferenceID:   "dense-4",
						ModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": 8},
					},
				},
			},
			code: http.StatusBadRequest,
		},
		{
			name: "nested_object_error_propagation",
			spec: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"wrap": {
						Type: "object",
						Properties: map[string]esast.FieldProperty{
							"bad_sem": {Type: "semantic_text"},
						},
					},
				},
			},
			code: http.StatusBadRequest,
		},
	}
	for _, tc := range badSpecs {
		st, _, er := validateSemanticTextMappingSpecsR69(srv, tc.old, tc.spec)
		if st != tc.code {
			t.Fatalf("%s: got status %d (%s), want %d", tc.name, st, er, tc.code)
		}
	}

	// 2. chunkSemanticTextR69
	if got := chunkSemanticTextR69("   ", nil, nil); got != nil {
		t.Fatalf("expected nil for blank text, got %v", got)
	}
	if got := chunkSemanticTextR69("one two three four", map[string]any{"strategy": "none", "max_chunk_size": 2}, nil); len(got) != 1 || got[0] != "one two three four" {
		t.Fatalf("expected single chunk for strategy=none, got %v", got)
	}
	// Fallback to ep["chunking_settings"] with overlap=1, max_chunk_size=3
	chunksEP := chunkSemanticTextR69("w1 w2 w3 w4 w5", nil, srv.inferenceEndpoints["dense-4"])
	if !reflect.DeepEqual(chunksEP, []string{"w1 w2 w3", "w3 w4 w5"}) {
		t.Fatalf("unexpected chunks from ep chunking_settings: %v", chunksEP)
	}
	// Invalid overlap (>= maxSize and < 0) resets overlap to 0
	chunksReset := chunkSemanticTextR69("w1 w2 w3 w4", map[string]any{"max_chunk_size": 2, "chunk_overlap": 5}, nil)
	if !reflect.DeepEqual(chunksReset, []string{"w1 w2", "w3 w4"}) {
		t.Fatalf("unexpected chunks when overlap>=maxSize: %v", chunksReset)
	}
}

func TestRound69CovSemanticText_ValueCollectionAndPrecomputedValidation(t *testing.T) {
	t.Parallel()
	// 1. collectStringsFromFieldValueR69 all branches
	if _, isNull, err := collectStringsFromFieldValueR69(nil, "f"); !isNull || err != "" {
		t.Fatalf("expected null=true for nil")
	}
	if strs, isNull, err := collectStringsFromFieldValueR69([]any{"a", nil, "b"}, "f"); isNull || err != "" || !reflect.DeepEqual(strs, []string{"a", "b"}) {
		t.Fatalf("unexpected slice strings result: %v %v %q", strs, isNull, err)
	}
	if strs, isNull, err := collectStringsFromFieldValueR69([]any{nil}, "f"); !isNull || err != "" || strs != nil {
		t.Fatalf("expected null=true for all-nil slice, got %v %v %q", strs, isNull, err)
	}
	if strs, isNull, err := collectStringsFromFieldValueR69([]any{map[string]any{"text": "x", "inference": map[string]any{}}}, "f"); isNull || err != "" || strs != nil {
		t.Fatalf("expected precomputed slice passthrough, got %v %v %q", strs, isNull, err)
	}
	if _, _, err := collectStringsFromFieldValueR69([]any{map[string]any{"text": "x"}}, "f"); err == "" {
		t.Fatalf("expected error for map without inference in slice")
	}
	if _, _, err := collectStringsFromFieldValueR69([]any{123}, "f"); err == "" {
		t.Fatalf("expected error for numeric element in slice")
	}
	if _, _, err := collectStringsFromFieldValueR69(map[string]any{"text": "a", "extra": 1}, "f"); err == "" {
		t.Fatalf("expected error for unexpected key in map")
	}
	if _, _, err := collectStringsFromFieldValueR69(map[string]any{"inference": "not-obj"}, "f"); err == "" {
		t.Fatalf("expected error for non-map inference")
	}
	if strs, isNull, err := collectStringsFromFieldValueR69(map[string]any{"text": "a", "inference": map[string]any{}}, "f"); isNull || err != "" || strs != nil {
		t.Fatalf("expected precomputed map passthrough, got %v %v %q", strs, isNull, err)
	}
	if _, _, err := collectStringsFromFieldValueR69(map[string]any{}, "f"); err == "" {
		t.Fatalf("expected error for empty map without text/inference")
	}
	if _, isNull, err := collectStringsFromFieldValueR69(map[string]any{"text": nil}, "f"); !isNull || err != "" {
		t.Fatalf("expected null=true for {text: nil}")
	}
	if strs, isNull, err := collectStringsFromFieldValueR69(map[string]any{"text": "ok"}, "f"); isNull || err != "" || !reflect.DeepEqual(strs, []string{"ok"}) {
		t.Fatalf("expected ['ok'], got %v %v %q", strs, isNull, err)
	}
	if _, _, err := collectStringsFromFieldValueR69(map[string]any{"text": 42}, "f"); err == "" {
		t.Fatalf("expected error for non-string text")
	}
	if _, _, err := collectStringsFromFieldValueR69(42, "f"); err == "" {
		t.Fatalf("expected error for non-string scalar")
	}

	// 2. validatePrecomputedSemanticDocR69
	specLocked := semanticTextFieldSpecR69{
		dotPath:     "sem",
		inferenceID: "ep-1",
		modelSettings: map[string]any{
			"task_type":    "text_embedding",
			"dimensions":   4,
			"similarity":   "cosine",
			"element_type": "float",
		},
	}
	specUnlocked := semanticTextFieldSpecR69{
		dotPath:     "sem",
		inferenceID: "ep-1",
	}
	badPre := []map[string]any{
		{"inference": "bad"},
		{"inference": map[string]any{"inference_id": "other"}},
		{"inference": map[string]any{"inference_id": "ep-1", "chunks": []any{}}},
		{"inference": map[string]any{"inference_id": "ep-1", "chunks": []any{"bad"}}},
		{"inference": map[string]any{"inference_id": "ep-1", "chunks": []any{map[string]any{"text": " ", "embeddings": []float64{1}}}}},
		{"inference": map[string]any{"inference_id": "ep-1", "chunks": []any{map[string]any{"text": "ok"}}}},
		{"inference": map[string]any{
			"inference_id":   "ep-1",
			"model_settings": map[string]any{"task_type": "text_embedding", "dimensions": 8},
			"chunks":         []any{map[string]any{"text": "ok", "embeddings": []float64{1, 2, 3, 4}}},
		}},
	}
	for i, bp := range badPre {
		if _, st, _, _ := validatePrecomputedSemanticDocR69(specLocked, bp); st != http.StatusBadRequest {
			t.Fatalf("badPre[%d]: expected 400, got %d", i, st)
		}
	}
	goodPreWithMS := map[string]any{
		"text": "ok",
		"inference": map[string]any{
			"inference_id":   "ep-1",
			"model_settings": map[string]any{"task_type": "text_embedding", "dimensions": 4, "similarity": "cosine", "element_type": "float"},
			"chunks":         []any{map[string]any{"text": "ok", "embeddings": []float64{1, 0, 0, 0}}},
		},
	}
	if lockedMS, st, _, _ := validatePrecomputedSemanticDocR69(specLocked, goodPreWithMS); st != 0 || lockedMS["task_type"] != "text_embedding" {
		t.Fatalf("expected valid precomputed doc with lockedMS, got st=%d ms=%v", st, lockedMS)
	}
	goodPreNoMS := map[string]any{
		"text": "ok",
		"inference": map[string]any{
			"inference_id": "ep-1",
			"chunks":       []any{map[string]any{"text": "ok", "embeddings": []float64{1, 0, 0, 0}}},
		},
	}
	if lockedMS, st, _, _ := validatePrecomputedSemanticDocR69(specUnlocked, goodPreNoMS); st != 0 || lockedMS != nil {
		t.Fatalf("expected valid precomputed doc without model_settings, got st=%d ms=%v", st, lockedMS)
	}
}

func TestRound69CovSemanticText_DocAndUpdateProcessing(t *testing.T) {
	t.Parallel()
	srv, handler := newRound61AdminTestServer(t, "8.15.5")
	code, _ := doReqR69Semantic(t, handler, http.MethodPut, "/_inference/text_embedding/dense-cov",
		`{"service":"test_service","service_settings":{"dimensions":4}}`, "")
	if code != http.StatusOK {
		t.Fatalf("create dense-cov failed: %d", code)
	}
	code, _ = doReqR69Semantic(t, handler, http.MethodPut, "/_inference/sparse_embedding/sparse-cov",
		`{"service":"test_service","service_settings":{}}`, "")
	if code != http.StatusOK {
		t.Fatalf("create sparse-cov failed: %d", code)
	}

	// Create index with copy_to and standalone semantic_text fields
	code, resp := doReqR69Semantic(t, handler, http.MethodPut, "/cov-sem-idx", `{
		"mappings": {
			"properties": {
				"sem_direct": {"type": "semantic_text", "inference_id": "dense-cov"},
				"sem_ct":     {"type": "semantic_text", "inference_id": "dense-cov"},
				"src_a":      {"type": "text", "copy_to": "sem_ct"},
				"src_b":      {"type": "text", "copy_to": "sem_ct"},
				"sem_missing": {"type": "semantic_text", "inference_id": "nonexistent-ep"}
			}
		}
	}`, "")
	if code != http.StatusOK {
		t.Fatalf("create cov-sem-idx failed: %d %v", code, resp)
	}
	srv.mu.RLock()
	sc := srv.indices["cov-sem-idx"]
	srv.mu.RUnlock()
	if sc == nil {
		t.Fatalf("expected cov-sem-idx schema")
	}

	ctx := context.Background()

	// 1. validateBulkUpdateCopyToCompletenessR69
	if st, _, _ := validateBulkUpdateCopyToCompletenessR69(nil, nil); st != 0 {
		t.Fatalf("expected 0 for nil args")
	}
	if st, _, er := validateBulkUpdateCopyToCompletenessR69(sc, map[string]any{"src_a": "only one"}); st != http.StatusBadRequest || !strings.Contains(er, "src_b") {
		t.Fatalf("expected 400 mentioning missing src_b, got %d %q", st, er)
	}
	if st, _, er := validateBulkUpdateCopyToCompletenessR69(sc, map[string]any{"src_a": "a", "src_b": "b"}); st != 0 {
		t.Fatalf("expected 0 when all copy_to sources provided, got %d %q", st, er)
	}

	// 2. processSemanticTextForDocR69: invalid format, precomputed map & array, array of strings, missing endpoint, incompatible endpoint
	if _, _, st, _, _ := srv.processSemanticTextForDocR69(ctx, nil, "cov-sem-idx", sc, json.RawMessage(`{"sem_direct":123}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid scalar type, got %d", st)
	}
	if _, _, st, _, _ := srv.processSemanticTextForDocR69(ctx, nil, "cov-sem-idx", sc, json.RawMessage(`{"sem_missing":"hello"}`)); st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing endpoint, got %d", st)
	}
	// Precomputed single map & array (bad + good)
	if _, _, st, _, _ := srv.processSemanticTextForDocR69(ctx, nil, "cov-sem-idx", sc, json.RawMessage(`{"sem_direct":{"text":"hi","inference":{"inference_id":"wrong"}}}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on precomputed inference_id mismatch, got %d", st)
	}
	if _, _, st, _, _ := srv.processSemanticTextForDocR69(ctx, nil, "cov-sem-idx", sc, json.RawMessage(`{"sem_direct":[{"text":"hi","inference":{"inference_id":"wrong"}}]}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on precomputed array inference_id mismatch, got %d", st)
	}
	preGoodArr := `{"sem_direct":[{"text":"hi","inference":{"inference_id":"dense-cov","model_settings":{"task_type":"text_embedding","dimensions":4,"similarity":"cosine","element_type":"float"},"chunks":[{"text":"hi","embeddings":[1,0,0,0]}]}}]}`
	if _, nextSc, st, _, er := srv.processSemanticTextForDocR69(ctx, nil, "cov-sem-idx", sc, json.RawMessage(preGoodArr)); st != 0 {
		t.Fatalf("expected valid precomputed array to pass, got %d %s", st, er)
	} else {
		sc = nextSc
	}
	// Array of strings on sem_direct + copy_to sources only
	arrDoc, nextSc, st, _, er := srv.processSemanticTextForDocR69(ctx, nil, "cov-sem-idx", sc, json.RawMessage(`{"sem_direct":["first","second"],"src_a":"alpha","src_b":"beta"}`))
	if st != 0 {
		t.Fatalf("expected array semantic_text doc to pass, got %d %s", st, er)
	}
	sc = nextSc
	if !strings.Contains(string(arrDoc), `"sem_ct"`) || !strings.Contains(string(arrDoc), `"chunks"`) {
		t.Fatalf("expected sem_ct built from copy_to, got %s", arrDoc)
	}

	// 3. processSemanticTextForUpdateR69: all branches
	// Nil/non-semantic/invalid JSON
	if _, _, recomp, st, _, _ := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", nil, nil, json.RawMessage(`{}`)); st != 0 || recomp {
		t.Fatalf("expected passthrough for nil schema")
	}
	if _, _, recomp, st, _, _ := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc, map[string]any{"x": 1}, json.RawMessage(`not-json`)); st != 0 || recomp {
		t.Fatalf("expected passthrough for invalid merged JSON")
	}
	// Invalid format in directTouched
	if _, _, _, st, _, _ := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc, map[string]any{"sem_direct": 999}, json.RawMessage(`{"sem_direct":999}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid update format, got %d", st)
	}
	// Null direct update when no copy_to sources -> sets nil
	outNull, _, recomp, st, _, er := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc, map[string]any{"sem_direct": nil}, json.RawMessage(`{"sem_direct":null}`))
	if st != 0 || !recomp || !strings.Contains(string(outNull), `"sem_direct":null`) {
		t.Fatalf("expected sem_direct:null update, got recomp=%v st=%d er=%s out=%s", recomp, st, er, outNull)
	}
	// Null direct update on sem_ct when copy_to sources in mergedMap are empty -> {"text": nil}
	outCtEmpty, _, recomp, st, _, er := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc, map[string]any{"sem_ct": nil}, json.RawMessage(`{"sem_ct":null}`))
	if st != 0 || !recomp || !strings.Contains(string(outCtEmpty), `"sem_ct":{"text":null}`) {
		t.Fatalf("expected sem_ct:{text:null}, got recomp=%v st=%d er=%s out=%s", recomp, st, er, outCtEmpty)
	}
	// Direct update on sem_direct with array of strings + direct update on sem_ct with copy_to present in mergedMap
	outDirectArr, _, recomp, st, _, er := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc,
		map[string]any{"sem_direct": []any{"u1", "u2"}, "sem_ct": "ct_direct"},
		json.RawMessage(`{"sem_direct":["u1","u2"],"sem_ct":"ct_direct","src_a":"sa","src_b":"sb"}`))
	if st != 0 || !recomp || !strings.Contains(string(outDirectArr), `"u1"`) || !strings.Contains(string(outDirectArr), `"sa"`) {
		t.Fatalf("expected recomputed direct array + copy_to, got st=%d er=%s out=%s", st, er, outDirectArr)
	}
	// Direct update hitting missing endpoint & incompatible endpoint
	if _, _, _, st, _, _ := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc, map[string]any{"sem_missing": "hi"}, json.RawMessage(`{"sem_missing":"hi"}`)); st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing endpoint in direct update, got %d", st)
	}
	// Copy-to source touched while sem_ct NOT directly updated:
	// a) existing sem_ct is string
	outCT1, _, recomp, st, _, er := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc,
		map[string]any{"src_a": "new_a"}, json.RawMessage(`{"sem_ct":"orig_str","src_a":"new_a","src_b":"old_b"}`))
	if st != 0 || !recomp || !strings.Contains(string(outCT1), `"orig_str"`) {
		t.Fatalf("expected string existing sem_ct preserved, got st=%d er=%s out=%s", st, er, outCT1)
	}
	// b) existing sem_ct is []any
	outCT2, _, recomp, st, _, er := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc,
		map[string]any{"src_a": "new_a"}, json.RawMessage(`{"sem_ct":["orig_1","orig_2"],"src_a":"new_a"}`))
	if st != 0 || !recomp || !strings.Contains(string(outCT2), `"orig_2"`) {
		t.Fatalf("expected array existing sem_ct preserved, got st=%d er=%s out=%s", st, er, outCT2)
	}
	// c) existing sem_ct is map{"text":"orig_map_str"}
	outCT3, _, recomp, st, _, er := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc,
		map[string]any{"src_a": "new_a"}, json.RawMessage(`{"sem_ct":{"text":"orig_map_str"},"src_a":"new_a"}`))
	if st != 0 || !recomp || !strings.Contains(string(outCT3), `"orig_map_str"`) {
		t.Fatalf("expected map string existing sem_ct preserved, got st=%d er=%s out=%s", st, er, outCT3)
	}
	// d) existing sem_ct is map{"text":["m1","m2"]}
	outCT4, _, recomp, st, _, er := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc,
		map[string]any{"src_a": "new_a"}, json.RawMessage(`{"sem_ct":{"text":["m1","m2"]},"src_a":"new_a"}`))
	if st != 0 || !recomp || !strings.Contains(string(outCT4), `"m2"`) {
		t.Fatalf("expected map array existing sem_ct preserved, got st=%d er=%s out=%s", st, er, outCT4)
	}
	// e) existing sem_ct is nil and copy_to source in mergedMap is nil -> sets sem_ct to nil
	outCT5, _, recomp, st, _, er := srv.processSemanticTextForUpdateR69(ctx, nil, "cov-sem-idx", sc,
		map[string]any{"src_a": nil}, json.RawMessage(`{"sem_ct":null,"src_a":null,"src_b":null}`))
	if st != 0 || !recomp || !strings.Contains(string(outCT5), `"sem_ct":null`) {
		t.Fatalf("expected nil sem_ct when all inputs empty, got st=%d er=%s out=%s", st, er, outCT5)
	}

	// Copy-to missing endpoint & incompatible endpoint during copy-to-only update
	scCopyMissing := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"sem_m": {ESType: "semantic_text", InferenceID: "missing-ep"},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"src_m": {Type: "text", CopyTo: "sem_m"},
				"sem_m": {Type: "semantic_text", InferenceID: "missing-ep"},
			},
		},
	}
	if _, _, _, st, _, _ := srv.processSemanticTextForUpdateR69(ctx, nil, "x", scCopyMissing,
		map[string]any{"src_m": "hi"}, json.RawMessage(`{"src_m":"hi"}`)); st != http.StatusNotFound {
		t.Fatalf("expected 404 on copy_to missing endpoint, got %d", st)
	}
	scCopyBadDims := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"sem_d": {ESType: "semantic_text", InferenceID: "dense-cov", SemanticModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": 16}},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"src_d": {Type: "text", CopyTo: "sem_d"},
				"sem_d": {Type: "semantic_text", InferenceID: "dense-cov", ModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": 16}},
			},
		},
	}
	if _, _, _, st, _, _ := srv.processSemanticTextForUpdateR69(ctx, nil, "x", scCopyBadDims,
		map[string]any{"src_d": "hi"}, json.RawMessage(`{"src_d":"hi"}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on incompatible endpoint in copy_to update, got %d", st)
	}
	if _, _, _, st, _, _ := srv.processSemanticTextForUpdateR69(ctx, nil, "x", scCopyBadDims,
		map[string]any{"sem_d": "hi"}, json.RawMessage(`{"sem_d":"hi"}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on incompatible endpoint in direct update, got %d", st)
	}
}

func TestRound69CovSemanticText_PreprocessSemanticQueries(t *testing.T) {
	t.Parallel()
	srv, handler := newRound61AdminTestServer(t, "8.15.5")
	code, _ := doReqR69Semantic(t, handler, http.MethodPut, "/_inference/text_embedding/q-dense",
		`{"service":"test_service","service_settings":{"dimensions":4}}`, "")
	if code != http.StatusOK {
		t.Fatalf("create q-dense failed: %d", code)
	}
	code, _ = doReqR69Semantic(t, handler, http.MethodPut, "/_inference/sparse_embedding/q-sparse",
		`{"service":"test_service","service_settings":{}}`, "")
	if code != http.StatusOK {
		t.Fatalf("create q-sparse failed: %d", code)
	}

	// Register schemas directly on srv for query rewrite testing
	srv.mu.Lock()
	srv.indices["q-idx-1"] = &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"kw":        {ESType: "keyword"},
			"sem_dense": {ESType: "semantic_text", InferenceID: "q-dense", SemanticModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": 4}},
			"sem_unpop": {ESType: "semantic_text", InferenceID: "q-dense"},
			"sem_badep": {ESType: "semantic_text", InferenceID: "no-such-ep"},
			"sem_dimms": {ESType: "semantic_text", InferenceID: "q-dense", SemanticModelSettings: map[string]any{"task_type": "text_embedding", "dimensions": 16}},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"obj": {
					Type: "object",
					Properties: map[string]esast.FieldProperty{
						"sub_txt": {Type: "text"},
						"sub_sem": {Type: "semantic_text", InferenceID: "q-sparse", ModelSettings: map[string]any{"task_type": "sparse_embedding"}},
					},
				},
			},
		},
	}
	srv.indices["q-idx-2"] = &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"sem_dense": {ESType: "semantic_text", InferenceID: "q-sparse"},
		},
	}
	srv.mu.Unlock()

	callPre := func(rawIndex, target, body string) (int, string, []byte, bool) {
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		rec := httptest.NewRecorder()
		out, ok := srv.preprocessSemanticQueriesR69(rec, req, rawIndex, []byte(body))
		return rec.Code, rec.Body.String(), out, ok
	}

	// 1. Passthrough cases: empty, no "semantic", invalid JSON
	if _, _, _, ok := callPre("q-idx-1", "/q-idx-1/_search", ``); !ok {
		t.Fatalf("expected passthrough for empty body")
	}
	if _, _, _, ok := callPre("q-idx-1", "/q-idx-1/_search", `{"query":{"match_all":{}}}`); !ok {
		t.Fatalf("expected passthrough without semantic")
	}
	if _, _, _, ok := callPre("q-idx-1", "/q-idx-1/_search", `{"semantic":`); !ok {
		t.Fatalf("expected passthrough for invalid JSON")
	}

	// 2. Missing concrete index -> 404
	if st, body, _, ok := callPre("missing-concrete", "/missing-concrete/_search", `{"query":{"semantic":{"field":"sem_dense","query":"hi"}}}`); ok || st != http.StatusNotFound || !strings.Contains(body, "index_not_found_exception") {
		t.Fatalf("expected 404 for missing index, got st=%d ok=%v body=%s", st, ok, body)
	}

	// 3. Error cases: non-object semantic, missing field, non-semantic field (Fields & RawMapping), multi inference_id, missing endpoint, incompatible model_settings
	errCases := []struct {
		name     string
		rawIndex string
		body     string
		wantSt   int
		wantSub  string
	}{
		{"non_object_semantic", "q-idx-1", `{"query":{"semantic":"bad"}}`, http.StatusBadRequest, "expects JSON object"},
		{"missing_field", "q-idx-1", `{"query":{"semantic":{"query":"hi"}}}`, http.StatusBadRequest, "requires [field]"},
		{"non_semantic_in_fields", "q-idx-1", `{"query":{"semantic":{"field":"kw","query":"hi"}}}`, http.StatusBadRequest, "search_phase_execution_exception"},
		{"non_semantic_in_rawmapping", "q-idx-1", `{"query":{"semantic":{"field":"obj.sub_txt","query":"hi"}}}`, http.StatusBadRequest, "does not support semantic queries"},
		{"multi_inference_ids", "q-idx-1,q-idx-2", `{"query":{"semantic":{"field":"sem_dense","query":"hi"}}}`, http.StatusBadRequest, "multiple inference IDs"},
		{"missing_endpoint", "q-idx-1", `{"query":{"semantic":{"field":"sem_badep","query":"hi"}}}`, http.StatusNotFound, "Inference endpoint not found"},
		{"incompatible_dims_caused_by", "q-idx-1", `{"query":{"semantic":{"field":"sem_dimms","query":"hi"}}}`, http.StatusBadRequest, "caused_by"},
	}
	for _, tc := range errCases {
		st, respBody, _, ok := callPre(tc.rawIndex, "/"+tc.rawIndex+"/_search", tc.body)
		if ok || st != tc.wantSt || !strings.Contains(respBody, tc.wantSub) {
			t.Fatalf("%s: got st=%d ok=%v body=%s (want %d containing %q)", tc.name, st, ok, respBody, tc.wantSt, tc.wantSub)
		}
	}

	// 4. Unmapped field -> match_none with _name; unpopulated field -> match_none with _name
	if _, _, out, ok := callPre("q-idx-1", "/q-idx-1/_search", `{"query":{"semantic":{"field":"no_such_field","query":"hi","_name":"m1"}}}`); !ok || !strings.Contains(string(out), `"match_none"`) || !strings.Contains(string(out), `"m1"`) {
		t.Fatalf("expected match_none with _name for unmapped field, got ok=%v out=%s", ok, out)
	}
	if _, _, out, ok := callPre("q-idx-1", "/q-idx-1/_search", `{"query":{"semantic":{"field":"sem_unpop","query":"hi","_name":"m2"}}}`); !ok || !strings.Contains(string(out), `"match_none"`) || !strings.Contains(string(out), `"m2"`) {
		t.Fatalf("expected match_none with _name for unpopulated field, got ok=%v out=%s", ok, out)
	}

	// 5. Successful rewrites: bool.must array (dense knn + boost + _name) AND post_filter (RawMapping-only sparse_vector)
	bodyBoth := `{
		"query": {
			"bool": {
				"must": [
					{"semantic": {"field": "sem_dense", "query": "find me", "boost": 2.5, "_name": "q_dense"}}
				]
			}
		},
		"post_filter": {
			"semantic": {"field": "obj.sub_sem", "query": "sparse filter"}
		}
	}`
	st, respBody, outBoth, ok := callPre("q-idx-1", "/q-idx-1/_search", bodyBoth)
	if !ok || st != http.StatusOK {
		t.Fatalf("expected rewrite success, got st=%d ok=%v body=%s", st, ok, respBody)
	}
	outStr := string(outBoth)
	for _, want := range []string{`"knn"`, `"sem_dense.inference.chunks.embeddings"`, `"boost":2.5`, `"_name":"q_dense"`, `"sparse_vector"`, `"obj.sub_sem.inference.chunks.embeddings"`} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("expected %s in rewritten query: %s", want, outStr)
		}
	}

	// 6. Error in post_filter propagates cleanly
	if st, _, _, ok := callPre("q-idx-1", "/q-idx-1/_search", `{"query":{"match_all":{}},"post_filter":{"semantic":{"field":"kw","query":"x"}}}`); ok || st != http.StatusBadRequest {
		t.Fatalf("expected 400 from post_filter error, got st=%d ok=%v", st, ok)
	}
}

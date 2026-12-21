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

func TestFieldBindingHasChildAllVariantsR79(t *testing.T) {
	t.Parallel()

	// nil / empty Relations -> allows any child
	if !(FieldBinding{}).HasChild("answer") {
		t.Fatalf("expected nil Relations to allow child")
	}
	if !(FieldBinding{Relations: map[string]any{}}).HasChild("answer") {
		t.Fatalf("expected empty Relations to allow child")
	}

	// string relation
	fbStr := FieldBinding{Relations: map[string]any{"question": "answer"}}
	if !fbStr.HasChild("answer") || fbStr.HasChild("comment") {
		t.Fatalf("unexpected string relation HasChild result")
	}

	// []string relation
	fbSlice := FieldBinding{Relations: map[string]any{"question": []string{"answer", "comment"}}}
	if !fbSlice.HasChild("comment") || fbSlice.HasChild("other") {
		t.Fatalf("unexpected []string relation HasChild result")
	}

	// []any relation (with non-string elements)
	fbAny := FieldBinding{Relations: map[string]any{"question": []any{123, "answer", "note"}}}
	if !fbAny.HasChild("note") || fbAny.HasChild("other") {
		t.Fatalf("unexpected []any relation HasChild result")
	}
}

func TestShredderNestedCleanTokenCountVariantAndBoundsR79(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 3, 9, 10, 0, 0, 0, time.UTC)
	ignTrue := true
	bInt := FieldBinding{ESType: "integer", IgnoreMalformed: &ignTrue}

	// cleanMalformedNestedLeafInMap: keep=false (delete), changed=true, changed=false, dotFull, nested []any
	m := map[string]any{
		"bad":     "not-an-int",
		"str_num": "42",
		"ok":      int64(7),
		"a.b":     "not-int",
		"nested": []any{
			map[string]any{"leaf": "bad"},
			map[string]any{"leaf": "12"},
		},
	}
	if !cleanMalformedNestedLeafInMap(m, []string{"bad"}, bInt, now) {
		t.Fatalf("expected delete of malformed leaf")
	}
	if _, exists := m["bad"]; exists {
		t.Fatalf("expected malformed leaf deleted")
	}
	if cleanMalformedNestedLeafInMap(m, []string{"missing"}, bInt, now) {
		t.Fatalf("expected false for missing key")
	}
	if !cleanMalformedNestedLeafInMap(m, []string{"a", "b"}, bInt, now) {
		t.Fatalf("expected dotFull malformed key cleanup")
	}
	if !cleanMalformedNestedLeafInMap(m, []string{"nested", "leaf"}, bInt, now) {
		t.Fatalf("expected nested []any leaf cleanup")
	}
	// unchanged valid scalar
	_ = cleanMalformedNestedLeafInMap(m, []string{"ok"}, bInt, now)

	// token_count shredding with null_value, explicit null, and numeric scalar
	sc := CompileIndexSchema("db", "idx_tc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tc": {
				Type:            "token_count",
				NullValue:       5,
				IgnoreMalformed: &ignTrue,
			},
			"s":  {Type: "short", IgnoreMalformed: &ignTrue},
			"by": {Type: "byte", IgnoreMalformed: &ignTrue},
			"fl": {Type: "float", IgnoreMalformed: &ignTrue},
			"hf": {Type: "half_float", IgnoreMalformed: &ignTrue},
		},
	})
	docs := []string{
		`{"tc": null}`,
		`{"tc": 12}`,
		`{"tc": "one two three"}`,
		`{"s": 99999, "by": 999, "fl": 1e300, "hf": 70000}`,
	}
	for _, d := range docs {
		if _, err := ShredDocument(sc, "1", 1, false, json.RawMessage(d)); err != nil {
			t.Fatalf("ShredDocument(%s) failed: %v", d, err)
		}
	}

	// coerceScalarBindingForDorisWithSchema bounds directly for short/byte/float/half_float
	if v := coerceScalarBindingForDorisWithSchema(sc, int64(40000), sc.Fields["s"], now); v != nil {
		t.Fatalf("expected short overflow nil, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(sc, int64(200), sc.Fields["by"], now); v != nil {
		t.Fatalf("expected byte overflow nil, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(sc, math.MaxFloat32*2.0, sc.Fields["fl"], now); v != nil {
		t.Fatalf("expected float overflow nil, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(sc, 70000.0, sc.Fields["hf"], now); v != nil {
		t.Fatalf("expected half_float overflow nil, got %v", v)
	}

	// buildVariantDocPayloadInternal: enabled=false path + dotted key + excessive depth
	scVar := CompileIndexSchema("db", "idx_var", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"raw_blob": {Type: "object", Enabled: boolPtrR79Schema(false)},
		},
	})
	rawPayload, err := buildVariantDocPayloadInternal([]byte(`{"raw_blob":{"x":1},"a.b":2}`), map[string]any{"raw_blob": map[string]any{"x": 1}, "a.b": 2}, false, scVar, false)
	if err != nil || !strings.Contains(string(rawPayload), `"a"`) {
		t.Fatalf("buildVariantDocPayloadInternal failed: payload=%s err=%v", string(rawPayload), err)
	}
	// Deeply nested doc exceeding maxVariantNormalizeDepth
	deep := map[string]any{"k": "v"}
	for i := 0; i < maxVariantNormalizeDepth+5; i++ {
		deep = map[string]any{"n": deep}
	}
	if _, err := buildVariantDocPayloadInternal([]byte(`{}`), deep, false, scVar, true); err == nil {
		t.Fatalf("expected depth error for overly nested doc")
	}
}

func TestRound60And62SchemaTSDBDottedAndSyntheticR79(t *testing.T) {
	t.Parallel()

	tsTrue := true
	scTS := CompileIndexSchema("db", "idx_tsdb", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"const_dim": {
				Type:                "constant_keyword",
				Value:               "prod",
				TimeSeriesDimension: &tsTrue,
			},
			"str_dim": {
				Type:                "keyword",
				TimeSeriesDimension: &tsTrue,
			},
		},
	})
	dims, err := extractTSDBTypedDimensionsFromDoc(scTS, map[string]any{
		"const_dim": "prod",
		"str_dim":   "us-east",
	})
	if err != nil || len(dims) < 2 {
		t.Fatalf("extractTSDBTypedDimensionsFromDoc failed: dims=%+v err=%v", dims, err)
	}
	// Absent constant_keyword falls back to ConstantValue
	dims2, err := extractTSDBTypedDimensionsFromDoc(scTS, map[string]any{"str_dim": "eu"})
	if err != nil || len(dims2) < 2 {
		t.Fatalf("extractTSDBTypedDimensionsFromDoc fallback failed: dims=%+v err=%v", dims2, err)
	}

	// expandDottedPropertiesWithBase with subobjects:false and passthrough flattening
	subFalse := false
	merged, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"meta.tag": {Type: "keyword"},
		"pass": {
			Type: "passthrough",
			Properties: map[string]esast.FieldProperty{
				"nested": {Type: "keyword"},
			},
		},
	}, map[string]esast.FieldProperty{
		"meta.tag": {Type: "keyword", Subobjects: &subFalse},
	}, true)
	if err != nil || len(merged) == 0 {
		t.Fatalf("expandDottedPropertiesWithBase failed: err=%v", err)
	}
	// Object merge conflict & nested validation error
	if err := checkObjectMergeConflict("a", esast.FieldProperty{Type: "keyword"}, esast.FieldProperty{Properties: map[string]esast.FieldProperty{"b": {Type: "keyword"}}}); err == nil {
		t.Fatalf("expected merge conflict error (non-object vs object)")
	}
	if err := checkObjectMergeConflict("a", esast.FieldProperty{Properties: map[string]esast.FieldProperty{"b": {Type: "keyword"}}}, esast.FieldProperty{Type: "keyword"}); err == nil {
		t.Fatalf("expected merge conflict error (object vs non-object)")
	}
	if _, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"obj": {Properties: map[string]esast.FieldProperty{"": {Type: "keyword"}}},
	}, nil, false); err == nil {
		t.Fatalf("expected empty nested property name error")
	}

	// normalizeSyntheticScalarWithValidity: version non-string + LowercaseNormalizer + large json.Number
	bVer := FieldBinding{ESType: "version", LowercaseNormalizer: true}
	if v, ok, keep := normalizeSyntheticScalarWithValidity(nil, 123, "v", bVer, true, "version", nil); !ok || !keep || v != "123" {
		t.Fatalf("unexpected version normalize result: v=%v ok=%v keep=%v", v, ok, keep)
	}
	bUL := FieldBinding{ESType: "unsigned_long"}
	if v, ok, keep := normalizeSyntheticScalarWithValidity(nil, json.Number("18446744073709551615"), "u", bUL, true, "unsigned_long", nil); !ok || !keep || v == nil {
		t.Fatalf("unexpected unsigned_long json.Number normalize result: v=%v ok=%v keep=%v", v, ok, keep)
	}
}

func boolPtrR79Schema(b bool) *bool { return &b }

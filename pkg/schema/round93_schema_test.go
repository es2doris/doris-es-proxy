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
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound93_InspectAutoDimsOrderedFieldsAndEarlyExit(t *testing.T) {
	t.Parallel()

	// 1. Non-ES8 schema with no AutoDims fields exits early even on large docs.
	scNoVec := CompileIndexSchema("es_db", "r93_novec", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"count": {Type: "long"},
		},
	})
	if len(scNoVec.OrderedFields) == 0 {
		t.Fatal("expected OrderedFields to be populated")
	}
	locked, dynVecs, err := InspectAutoDimsAndDynamicVectors(scNoVec, [][]byte{
		[]byte(`{"title":"hello","bad_json":`), // would fail decode if not early-exited
	})
	if err != nil || len(locked) != 0 || len(dynVecs) != 0 {
		t.Fatalf("expected early exit with nil results, got locked=%v dyn=%v err=%v", locked, dynVecs, err)
	}

	// 2. ES8 schema with no AutoDims fields early-exits when no doc can hold a 128-dim array.
	scES8 := CompileIndexSchema("es_db", "r93_es8", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
		},
	})
	scES8.ES8Mode = true
	locked, dynVecs, err = InspectAutoDimsAndDynamicVectors(scES8, [][]byte{
		[]byte(`{"title":"short doc","arr":[1,2,3]}`),
		[]byte(`{"title":"` + strings.Repeat("x", 300) + `"}`),
	})
	if err != nil || len(locked) != 0 || len(dynVecs) != 0 {
		t.Fatalf("expected ES8 early exit on non-vector docs, got locked=%v dyn=%v err=%v", locked, dynVecs, err)
	}

	// 3. ES8 schema still detects a dynamic 128-dim float vector when prefilter passes.
	var vecBuf bytes.Buffer
	vecBuf.WriteString(`{"dyn_vec":[`)
	for i := 0; i < 128; i++ {
		if i > 0 {
			vecBuf.WriteByte(',')
		}
		fmt.Fprintf(&vecBuf, "%.2f", float64(i)*0.1)
	}
	vecBuf.WriteString(`]}`)
	locked, dynVecs, err = InspectAutoDimsAndDynamicVectors(scES8, [][]byte{vecBuf.Bytes()})
	if err != nil {
		t.Fatalf("unexpected error detecting ES8 dynamic vector: %v", err)
	}
	if dynVecs["dyn_vec"] != 128 {
		t.Fatalf("expected dyn_vec=128, got %v", dynVecs)
	}
	if len(locked) != 0 {
		t.Fatalf("expected no locked auto dims, got %v", locked)
	}

	// 4. Mapped AutoDims vector is still discovered on short docs via OrderedFields.
	scAuto := CompileIndexSchema("es_db", "r93_auto", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"emb": {Type: "dense_vector"},
		},
	})
	locked, _, err = InspectAutoDimsAndDynamicVectors(scAuto, [][]byte{[]byte(`{"emb":[0.1,0.2,0.3]}`)})
	if err != nil {
		t.Fatalf("unexpected error for auto dims vector: %v", err)
	}
	if locked["emb"] != 3 {
		t.Fatalf("expected emb=3, got %v", locked)
	}

	// 5. Fallback to Fields map when OrderedFields is empty.
	scFallback := &IndexSchema{
		IndexName: "r93_fallback",
		Fields: map[string]FieldBinding{
			"emb": scAuto.Fields["emb"],
		},
	}
	locked, _, err = InspectAutoDimsAndDynamicVectors(scFallback, [][]byte{[]byte(`{"emb":[1,2]}`)})
	if err != nil || locked["emb"] != 2 {
		t.Fatalf("expected fallback auto dims emb=2, got locked=%v err=%v", locked, err)
	}
}

func TestRound93_VariantPayloadAndSourceFilterAfterPruning(t *testing.T) {
	t.Parallel()

	enabledFalse := false
	sc := CompileIndexSchema("es_db", "r93_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"skip": {Type: "object", Enabled: &enabledFalse},
			"meta": {Type: "object"},
		},
	})
	raw := []byte(`{"skip":{"a":1},"meta.tag":"v1","keep":"yes"}`)
	row, err := ShredDocumentWithOptions(sc, "1", 1, false, raw, time.Unix(0, 0).UTC(), "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions failed: %v", err)
	}
	var shredded map[string]any
	if err := json.Unmarshal(row, &shredded); err != nil {
		t.Fatalf("invalid shredded row %s: %v", string(row), err)
	}
	var docMap map[string]any
	switch dv := shredded["_doc"].(type) {
	case string:
		if err := json.Unmarshal([]byte(dv), &docMap); err != nil {
			t.Fatalf("invalid _doc string %q: %v", dv, err)
		}
	case map[string]any:
		docMap = dv
	default:
		t.Fatalf("unexpected _doc type %T in %v", shredded["_doc"], shredded)
	}
	if _, exists := docMap["skip"]; exists {
		t.Fatalf("expected enabled:false field 'skip' to be stripped from _doc: %v", docMap)
	}

	// Exercise buildVariantDocPayloadInternal directly with allowInPlace=false and prunedDynamic=true.
	inDoc := map[string]any{"skip": map[string]any{"x": 1}, "ok": "val"}
	payload, err := buildVariantDocPayloadInternal([]byte(`{"ok":"val"}`), inDoc, true, sc, false)
	if err != nil || len(payload) == 0 {
		t.Fatalf("buildVariantDocPayloadInternal failed: payload=%s err=%v", string(payload), err)
	}

	// Exercise FilterSourceBytesIncludesExcludes with includes/excludes.
	filtered := FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":{"c":2,"d":3}}`), []string{"a", "b.*"}, []string{"b.d"})
	var fm map[string]any
	if err := json.Unmarshal(filtered, &fm); err != nil {
		t.Fatalf("invalid filtered JSON %s: %v", string(filtered), err)
	}
	if fm["a"] == nil {
		t.Fatalf("expected 'a' kept in filtered source: %s", string(filtered))
	}
	if bObj, ok := fm["b"].(map[string]any); !ok || bObj["c"] == nil || bObj["d"] != nil {
		t.Fatalf("unexpected filtered b object: %s", string(filtered))
	}
}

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

func TestShredderAndSchemaUncoveredPathsR79Cov2(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)
	ignAbove3 := 3
	falseBool := false
	trueBool := true

	sc := CompileIndexSchema("es_db", "r79_cov2", &esast.MappingSpec{
		Dynamic: "strict",
		Properties: map[string]esast.FieldProperty{
			"kw_num": {
				Type:        "keyword",
				IgnoreAbove: ignAbove3,
			},
			"num_null": {
				Type:      "integer",
				NullValue: 7,
			},
			"num_nil": {
				Type: "integer",
			},
			"fl": {
				Type: "float",
			},
			"raw_off": {
				Type:    "object",
				Enabled: &falseBool,
			},
			"dr": {
				Type:   "date_range",
				Format: "yyyy-MM-dd",
			},
			"dr_nofmt": {
				Type: "date_range",
			},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"tag": {
						Type: "text",
						Fields: map[string]esast.FieldProperty{
							"raw": {Type: "keyword"},
						},
					},
				},
			},
			"flat_obj": {
				Type: "flattened",
			},
			"dyn_false": {
				Type:    "object",
				Dynamic: "false",
			},
		},
	})

	// 1. shredder.go:L750-753 (non-string value on keyword with IgnoreAbove)
	//    shredder.go:L765-770 (whitespace string on integer with/without NullValue)
	for _, doc := range []string{
		`{"kw_num": 123456}`,
		`{"num_null": "   "}`,
		`{"num_nil": "   "}`,
		`{"raw_off": {"a": 1}}`,
	} {
		if _, err := ShredDocument(sc, "d1", 1, false, json.RawMessage(doc)); err != nil {
			t.Fatalf("ShredDocument(%s) error: %v", doc, err)
		}
	}

	// 2. shredder.go:L2500-2502: float slightly above MaxFloat32 that does not overflow float32 to +Inf
	flVal := float64(math.MaxFloat32) * 1.00000001
	if coerced := coerceScalarBindingForDorisWithSchema(sc, flVal, sc.Fields["fl"], now); coerced == nil {
		t.Fatalf("expected finite float32 rounding for %v", flVal)
	}

	// 3. shredder.go:L5566-5572: FilterSourceBytesIncludesExcludes when all keys are excluded (filtered == nil)
	if out := FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), nil, []string{"*"}); string(out) != "{}" {
		t.Fatalf("expected '{}' when all keys excluded, got %s", string(out))
	}

	// 4. shredder.go:L7243-7247: date_range bounds with failing format and integer epoch string
	if _, _, ok := parseRangeBoundValue("not-a-date", sc.Fields["dr"], func() time.Time { return now }, false); ok {
		t.Fatalf("expected false for invalid formatted date_range bound")
	}
	if _, ms, ok := parseRangeBoundValue("1700000000000", sc.Fields["dr_nofmt"], func() time.Time { return now }, false); !ok || ms != 1700000000000 {
		t.Fatalf("expected epoch millis parse for unformatted date_range bound, got ms=%d ok=%v", ms, ok)
	}

	// 5. shredder.go:L1051-1057: manual IndexSchema without OrderedFields having CopyTo field
	scManual := &IndexSchema{
		IndexName: "manual",
		Fields: map[string]FieldBinding{
			"src": {
				ESFieldPath:    "src",
				ColumnName:     "f__src",
				SourceJSONPath: []string{"src"},
				ESType:         "keyword",
				DorisType:      DorisVarchar,
				Kind:           StoragePromotedScalar,
				CopyTo:         []string{"all"},
			},
			"all": {
				ESFieldPath:    "all",
				ColumnName:     "f__all",
				SourceJSONPath: []string{"all"},
				ESType:         "text",
				DorisType:      DorisString,
				Kind:           StoragePromotedScalar,
				IsMultiValued:  true,
			},
		},
	}
	if _, err := ShredDocument(scManual, "m1", 1, false, json.RawMessage(`{"src":"hello"}`)); err != nil {
		t.Fatalf("ShredDocument manual CopyTo failed: %v", err)
	}

	// 6. ddl.go:L348-350 & L908-913
	if iv, _, col, ok := resolveAutoPartitionSpec(nil, DorisDDLOptions{
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "DAY",
	}); !ok || iv == "" || col != "_indexed_at" {
		t.Fatalf("expected duplicate _indexed_at auto partition, got iv=%q col=%q ok=%v", iv, col, ok)
	}
	if isUnpromotableDynamicScope(sc, "flat_obj.sub") {
		t.Fatalf("expected flattened child not to be unpromotable")
	}
	if !isUnpromotableDynamicScope(sc, "dyn_false.sub") {
		t.Fatalf("expected dynamic:false child to be unpromotable")
	}

	// 7. round62_schema.go:L1400-1415: constant_keyword TSDB dimension with nil and object values
	scTS := CompileIndexSchema("es_db", "r79_tsdb", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"const_dim": {
				Type:                "constant_keyword",
				Value:               "prod",
				TimeSeriesDimension: &trueBool,
			},
		},
	})
	dimsNil, err := extractTSDBTypedDimensionsFromDoc(scTS, map[string]any{"const_dim": nil})
	if err != nil || len(dimsNil) != 1 || dimsNil[0].canon != "prod" {
		t.Fatalf("expected fallback constant_keyword TSDB dim for nil value, got dims=%+v err=%v", dimsNil, err)
	}
	if _, err := extractTSDBTypedDimensionsFromDoc(scTS, map[string]any{"const_dim": map[string]any{"bad": 1}}); err == nil {
		t.Fatalf("expected error for object value in constant_keyword TSDB dim")
	}

	// 8. round62_schema.go:L485-509: dynamic dense_vector inference rejection branches
	vecNil := make([]any, 128)
	vecNaN := make([]any, 128)
	vecNumNaN := make([]any, 128)
	vecStr := make([]any, 128)
	for i := 0; i < 128; i++ {
		vecNil[i] = 1.0
		vecNaN[i] = 1.0
		vecNumNaN[i] = json.Number("1.0")
		vecStr[i] = 1.0
	}
	vecNil[0] = nil
	vecNaN[0] = math.NaN()
	vecNumNaN[0] = json.Number("NaN")
	vecStr[0] = "not-num"
	for _, vec := range [][]any{vecNil, vecNaN, vecNumNaN, vecStr} {
		var dynVecs map[string]int
		if err := inspectES8DynamicVectorsInMap(sc, map[string]any{"v": vec}, nil, "", "true", true, nil, nil, &dynVecs); err != nil {
			t.Fatalf("unexpected error in inspectES8DynamicVectorsInMap: %v", err)
		}
		if len(dynVecs) != 0 {
			t.Fatalf("expected invalid vector candidate not to infer dense_vector, got %+v", dynVecs)
		}
	}

	// 9. round63_schema.go:L907-913: extractExcessDynamicFieldsToIgnoredSource skipping opaque ancestor
	scCap := CompileIndexSchema("es_db", "r79_cap", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"flat": {Type: "flattened"},
		},
	})
	scCap.IgnoreDynamicBeyondLimit = true
	if ig := extractExcessDynamicFieldsToIgnoredSource(scCap, map[string]any{
		"flat": map[string]any{"nested": map[string]any{"a": 1}},
	}); len(ig) != 0 {
		t.Fatalf("expected flattened ancestor skipped in ignored source, got %+v", ig)
	}

	// 10. round63_schema.go:L1456-1466: parseSyntheticEpochMillis NaN, blank string, bool
	if _, ok := parseSyntheticEpochMillis(math.NaN(), "", "", now); ok {
		t.Fatalf("expected false for NaN")
	}
	if _, ok := parseSyntheticEpochMillis("   ", "", "", now); ok {
		t.Fatalf("expected false for blank string")
	}
	if _, ok := parseSyntheticEpochMillis(true, "", "", now); ok {
		t.Fatalf("expected false for bool")
	}

	// 11. schema.go:L1648-1652, L2221-2227, L5120-5127
	if err := validateNullValueForField("flag", "boolean", esast.FieldProperty{Type: "boolean", Coerce: &falseBool, NullValue: true}); err != nil {
		t.Fatalf("expected valid bool null_value with coerce:false, got %v", err)
	}
	if err := validateNullValueForField("flag", "boolean", esast.FieldProperty{Type: "boolean", NullValue: true}); err != nil {
		t.Fatalf("expected valid bool null_value with coerce:true, got %v", err)
	}
	if err := validateDynamicTemplatesSpec([]map[string]any{
		{"bad": map[string]any{"mapping": map[string]any{"match_mapping_type": "bogus", "type": "keyword"}}},
	}); err == nil {
		t.Fatalf("expected error for invalid match_mapping_type")
	}
	if err := validateDynamicTemplatesSpec([]map[string]any{
		{"wild": map[string]any{"mapping": map[string]any{"match_mapping_type": "*", "type": "keyword"}}},
	}); err != nil {
		t.Fatalf("expected valid '*' match_mapping_type, got %v", err)
	}
	if _, ok := applyMatchingDynamicTemplate("f", "f", "string", nil); ok {
		t.Fatalf("expected false for empty templates")
	}
	if fp, ok := applyMatchingDynamicTemplate("f", "f", "string", []map[string]any{
		{"match_mapping_type": "string", "mapping": map[string]any{"type": "keyword"}},
	}); !ok || fp.Type != "keyword" {
		t.Fatalf("expected direct-rule template match, got ok=%v fp=%+v", ok, fp)
	}

	// 12. round62_schema.go:L105-185, L417-455: runtime field script helpers, setPathValueInMap, validateAutoDimsVectorBinding
	setPathValueInMap(nil, nil, 1)
	if err := validateAutoDimsVectorBinding(FieldBinding{ESFieldPath: "v"}, 0); err != nil {
		t.Fatalf("expected nil for dims=0, got %v", err)
	}
	if err := validateAutoDimsVectorBinding(FieldBinding{ESFieldPath: "v"}, 5000); err == nil {
		t.Fatalf("expected error for dims=5000")
	}
	scRT := CompileIndexSchema("es_db", "r79_rt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Properties: map[string]esast.FieldProperty{
					"rt": {
						Type:          "keyword",
						Script:        &esast.ScriptSpec{Source: "emit('x')"},
						OnScriptError: "continue",
					},
				},
			},
			"arr_obj": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"sub": {Type: "keyword"},
				},
			},
		},
	})
	_, _ = evaluateIndexTimeMappedScripts(scRT, []byte("not-json"), map[string]any{})
	var dynVecs2 map[string]int
	_ = inspectES8DynamicVectorsInMap(scRT, map[string]any{
		"arr_obj": []any{map[string]any{"x": 1}},
		"dyn_arr": []any{map[string]any{"y": 2}},
		"dyn_obj": map[string]any{"z": 3},
	}, scRT.RawMapping.Properties, "", "true", true, nil, nil, &dynVecs2)

	// 13. round62_schema.go:L1406-1415 (constant_keyword slice of nil), L1522-1578
	dimsArrNil, err := extractTSDBTypedDimensionsFromDoc(scTS, map[string]any{"const_dim": []any{nil}})
	if err != nil || len(dimsArrNil) != 1 || dimsArrNil[0].canon != "prod" {
		t.Fatalf("expected fallback constant_keyword TSDB dim for [nil] slice, got dims=%+v err=%v", dimsArrNil, err)
	}
	(&IndexSchema{IndexMode: "time_series"}).BindTSDBFields()
	ApplyIndexModeDefaults(nil)
	ApplyIndexModeDefaults(&IndexSchema{IndexMode: "time_series", Fields: map[string]FieldBinding{}})

	// 14. round61_schema.go:L1571-1653: ExtractTSDBSettings validation errors & matchTSDBRoutingGlob
	nowUTC := time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC)
	_, _ = parseTSDBSettingTime("   ", nowUTC)
	_, _ = parseTSDBSettingTime("1700000000000", nowUTC)
	for _, tsSet := range []map[string]any{
		{"index.mode": "time_series", "index.time_series.start_time": ""},
		{"index.mode": "time_series", "index.time_series.start_time": "not-a-time"},
		{"index.mode": "time_series", "index.time_series.end_time": ""},
		{"index.mode": "time_series", "index.time_series.end_time": "not-a-time"},
		{"index.mode": "time_series", "index.time_series.start_time": "2026-03-10T00:00:00Z", "index.time_series.end_time": "2026-03-09T00:00:00Z"},
	} {
		if _, _, _, _, err := ExtractTSDBSettings(tsSet); err == nil {
			t.Fatalf("expected error for TSDB settings %v", tsSet)
		}
	}
	if matchTSDBRoutingGlob("", "a") {
		t.Fatalf("expected false for empty routing glob")
	}
	if !matchTSDBRoutingGlob("a.**", "a.b.c") {
		t.Fatalf("expected true for ** routing glob")
	}
}

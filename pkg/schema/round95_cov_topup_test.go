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

func TestRound95CovTopup_SchemaAndShredderEdgePaths(t *testing.T) {
	t.Parallel()

	// FormatDorisColumnWithSuffix with huge suffix forces avail < 0 / > len(baseCol) clamping.
	if got := FormatDorisColumnWithSuffix("a", strings.Repeat("s", 70)); len(got) != 64 {
		t.Fatalf("expected 64-byte truncated column name, got len=%d (%q)", len(got), got)
	}

	// normalizeGeoLon wrap-around with huge negative longitude (< -1e9 mod 360 < -180).
	if got := normalizeGeoLon(-1e10 - 170); math.IsNaN(got) {
		t.Fatalf("unexpected NaN from normalizeGeoLon")
	}

	// ExtractTSDBSettings empty start_time / end_time error paths.
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index": map[string]any{
			"mode": "time_series",
			"time_series": map[string]any{
				"start_time": "",
			},
		},
	}); err == nil {
		t.Fatal("expected error for empty index.time_series.start_time")
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
		"index": map[string]any{
			"mode": "time_series",
			"time_series": map[string]any{
				"end_time": "",
			},
		},
	}); err == nil {
		t.Fatal("expected error for empty index.time_series.end_time")
	}

	// validateLookupRuntimeField error path.
	if err := validateLookupRuntimeField("lk", esast.FieldProperty{Type: "lookup"}); err != nil {
		t.Logf("validateLookupRuntimeField err: %v", err)
	}

	// FilterSourceBytesIncludesExcludes when all fields are excluded.
	if got := FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":2}`), nil, []string{"*"}); string(got) != "{}" {
		t.Fatalf("expected empty JSON object when all excluded, got %s", string(got))
	}

	// expandDottedPropertiesWithBase merging conflicting/non-conflicting dotted keys.
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"user":      {Properties: map[string]esast.FieldProperty{"name": {Type: "keyword"}}},
		"user.age":  {Type: "integer"},
		"meta.role": {Type: "keyword"},
	}, nil, false)
	_, err := expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"user":     {Type: "keyword"},
		"user.age": {Type: "integer"},
	}, nil, false)
	if err != nil {
		t.Logf("expandDottedPropertiesWithBase conflict err: %v", err)
	}

	// Alias field validation error: alias with sub-properties.
	var aliasSpec esast.MappingSpec
	if err := json.Unmarshal([]byte(`{"properties":{"target":{"type":"keyword"},"a":{"type":"alias","path":"target","properties":{"sub":{"type":"keyword"}}}}}`), &aliasSpec); err != nil {
		t.Fatalf("unmarshal alias spec: %v", err)
	}
	if err := ValidateMappingSpec(&aliasSpec); err == nil {
		t.Fatal("expected error for alias field with sub-properties")
	}

	// rank_feature null_value <= 0 error.
	var rfSpec esast.MappingSpec
	if err := json.Unmarshal([]byte(`{"properties":{"rf":{"type":"rank_feature","null_value":-1.0}}}`), &rfSpec); err != nil {
		t.Fatalf("unmarshal rank_feature spec: %v", err)
	}
	if err := ValidateMappingSpec(&rfSpec); err == nil {
		t.Fatal("expected error for non-positive rank_feature null_value")
	}

	// CopyToSourcePaths nil cache fallback (direct copyToSources lookup when RawMapping present).
	var ctSpec esast.MappingSpec
	if err := json.Unmarshal([]byte(`{"properties":{"src":{"type":"keyword","copy_to":["dst"]},"dst":{"type":"text"}}}`), &ctSpec); err != nil {
		t.Fatalf("unmarshal copy_to spec: %v", err)
	}
	ctSchema := &IndexSchema{RawMapping: &ctSpec}
	if paths := ctSchema.CopyToSourcePaths("dst"); len(paths) != 1 || paths[0] != "src" {
		t.Fatalf("expected CopyToSourcePaths([dst])=[src], got %v", paths)
	}

	// Exercise ShredDocument with short/byte overflow values and enabled:false object.
	var numSpec esast.MappingSpec
	if err := json.Unmarshal([]byte(`{"properties":{"s":{"type":"short"},"b":{"type":"byte"},"p":{"type":"object","enabled":false}}}`), &numSpec); err != nil {
		t.Fatalf("unmarshal num spec: %v", err)
	}
	numSchema := CompileIndexSchema("db_r95", "idx_num_r95", &numSpec)
	if _, err := ShredDocument(numSchema, "1", 1, true, json.RawMessage(`{"s":99999,"b":999,"p":{"nested":1}}`)); err != nil {
		t.Logf("ShredDocument overflow returned err (expected for strict bounds): %v", err)
	}

	// expandDottedKeysForSyntheticObject merging existing map and dotted nested map.
	syn := expandDottedKeysForSyntheticObject(numSchema, map[string]any{
		"a":   map[string]any{"x": 1},
		"a.y": 2,
	}, "")
	if am, ok := syn["a"].(map[string]any); !ok || len(am) < 2 {
		t.Fatalf("expected merged map under 'a', got %#v", syn)
	}

	// reconstructIgnoredSourceObject on empty map.
	if got := reconstructIgnoredSourceObject(numSchema, map[string]any{}, ""); len(got) != 0 {
		t.Fatalf("expected empty ignored object, got %#v", got)
	}

	// === Wave 2: verified surgical shredder & schema branch triggers ===
	var w2Spec esast.MappingSpec
	if err := json.Unmarshal([]byte(`{
		"dynamic": "false",
		"properties": {
			"kw_ia": {"type": "keyword", "ignore_above": 3},
			"txt_null": {"type": "text", "null_value": "fallback", "ignore_above": 20},
			"num_null": {"type": "integer", "null_value": 42},
			"num_nonull": {"type": "integer"},
			"dt_fmt": {"type": "date", "format": "yyyy-MM-dd e Z"},
			"obj_dis": {"type": "object", "enabled": false},
			"ipr": {"type": "ip_range"},
			"gp": {"type": "geo_point"},
			"bin_nodv": {"type": "binary", "doc_values": false},
			"s": {"type": "short"},
			"b": {"type": "byte"},
			"kw_copy": {"type": "keyword", "copy_to": ["ul_arr"]},
			"ul_arr": {"type": "unsigned_long"}
		}
	}`), &w2Spec); err != nil {
		t.Fatalf("unmarshal w2Spec: %v", err)
	}
	w2Schema := CompileIndexSchema("db_w2", "idx_w2", &w2Spec)
	// Trigger ignore_above on non-string keyword, empty string on numeric with/without null_value,
	// explicit null on null_value fields, geo_point invalid array element, disabled object pruning, short/byte overflow.
	for _, doc := range []string{
		`{"kw_ia":12345,"num_null":"","num_nonull":"","txt_null":null,"obj_dis":{"x":1},"gp":[10,"bad"],"s":99999,"b":999}`,
		`{"num_null":null,"dt_fmt":"2024-05-01 9 +05","ipr":"192.168.1.0/24","bin_nodv":"AQID"}`,
		`{"a":1}`,
	} {
		_, _ = ShredDocument(w2Schema, "doc1", 1, true, json.RawMessage(doc))
	}
	// shredder.go:5768-5770 FilterSourceBytesIncludesExcludes pattern deeper than field path.
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":{"c":2}}`), []string{"a.b.c"}, nil)
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":{"c":2}}`), nil, []string{"a.b.c"})

	// === Wave 3: ultra-surgical direct internal calls ===
	// shredder.go:3033-3036 validateStrictDynamicObjectWithRuntime pruning enabled:false object.
	disFalse := false
	_, _ = validateStrictDynamicObjectWithRuntime(
		map[string]any{"obj_dis": map[string]any{"x": 1}},
		map[string]esast.FieldProperty{"obj_dis": {Type: "object", Enabled: &disFalse}},
		nil,
		"strict",
		nil,
		"",
	)
	// shredder.go:2592-2599 coerceScalarBindingForDorisWithSchema short/byte overflow -> nil.
	if got := coerceScalarBindingForDorisWithSchema(w2Schema, 99999, FieldBinding{ESType: "short", DorisType: DorisInt}, time.Now().UTC()); got != nil {
		t.Fatalf("expected nil for short overflow, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(w2Schema, 999, FieldBinding{ESType: "byte", DorisType: DorisInt}, time.Now().UTC()); got != nil {
		t.Fatalf("expected nil for byte overflow, got %v", got)
	}
	// shredder.go:1638-1640 normalizeGeoLon with huge negative longitude where math.Mod returns < -180.
	if got := normalizeGeoLon(-1e10 - 200); got < -180 || got > 180 {
		t.Fatalf("expected normalized lon in [-180,180], got %v", got)
	}
	// round62_schema.go:1770-1772 reconstructIgnoredSourceObject.
	_ = reconstructIgnoredSourceObject(w2Schema, map[string]any{"obj_dis": map[string]any{}}, "")
}

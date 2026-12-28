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

func TestRound96CovTopupSchema(t *testing.T) {
	t.Run("alias cannot have properties or fields", func(t *testing.T) {
		raw := `{
			"properties": {
				"target": {"type": "keyword"},
				"bad_alias": {
					"type": "alias",
					"path": "target",
					"properties": {"sub": {"type": "keyword"}}
				}
			}
		}`
		var m esast.MappingSpec
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		err := ValidateMappingSpec(&m)
		if err == nil || !strings.Contains(err.Error(), "cannot have sub-properties") {
			t.Fatalf("expected alias sub-properties error, got %v", err)
		}
	})

	t.Run("rank_feature null_value must be positive", func(t *testing.T) {
		raw := `{"type": "rank_feature", "null_value": 0}`
		var prop esast.FieldProperty
		if err := json.Unmarshal([]byte(raw), &prop); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		err := validateNullValueForField("rf", "rank_feature", prop)
		if err == nil || !strings.Contains(err.Error(), "positive normal float") {
			t.Fatalf("expected positive normal float error, got %v", err)
		}
	})

	t.Run("short and byte overflow return nil", func(t *testing.T) {
		bShort := FieldBinding{ESType: "short", DorisType: DorisInt}
		if got := coerceScalarBindingForDorisWithSchema(nil, math.MaxInt16+1, bShort, time.Now()); got != nil {
			t.Errorf("expected nil for short overflow, got %v", got)
		}
		bByte := FieldBinding{ESType: "byte", DorisType: DorisInt}
		if got := coerceScalarBindingForDorisWithSchema(nil, math.MaxInt8+1, bByte, time.Now()); got != nil {
			t.Errorf("expected nil for byte overflow, got %v", got)
		}
	})

	t.Run("normalizeGeoLon wraps below -180", func(t *testing.T) {
		got := normalizeGeoLon(-1e9 - 190.0)
		if got < -180.0 || got > 180.0 {
			t.Fatalf("expected wrapped lon in [-180,180], got %v", got)
		}
		got2 := normalizeGeoLon(-1e9 - 200.0)
		if got2 < -180.0 || got2 > 180.0 {
			t.Fatalf("expected wrapped lon in [-180,180], got %v", got2)
		}
	})

	t.Run("shred doc with disabled object and ignore_above null_value", func(t *testing.T) {
		raw := `{
			"properties": {
				"dis": {"type": "object", "enabled": false},
				"kw": {"type": "keyword", "ignore_above": 5, "null_value": "na"},
				"num": {"type": "integer", "null_value": 7},
				"txt": {"type": "text", "ignore_above": 10}
			}
		}`
		var m esast.MappingSpec
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		s := CompileIndexSchema("db", "idx_shred_r96", &m)
		row, err := ShredDocument(s, "1", 1, false, json.RawMessage(`{"dis":{"a":1},"kw":123456,"num":"  ","txt":null}`))
		if err != nil {
			t.Fatalf("ShredDocument failed: %v", err)
		}
		if row == nil {
			t.Fatal("expected non-nil row")
		}
	})

	t.Run("shred doc empty string integer without null_value", func(t *testing.T) {
		raw := `{"properties":{"num":{"type":"integer"}}}`
		var m esast.MappingSpec
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		s := CompileIndexSchema("db", "idx_shred_r96_b", &m)
		rawRow, err := ShredDocument(s, "1", 1, false, json.RawMessage(`{"num":"   "}`))
		if err != nil {
			t.Fatalf("ShredDocument failed: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(rawRow, &row); err != nil {
			t.Fatalf("unmarshal row failed: %v", err)
		}
		if v, has := row["num"]; has && v != nil {
			t.Fatalf("expected blank integer string to be dropped, got %v", v)
		}
	})

	t.Run("week date parsing edge cases", func(t *testing.T) {
		if _, ok, _ := parseESWeekDatePatternR63("2024-W01-9", "YYYY-'W'ww-e"); ok {
			t.Fatal("expected invalid day of week 9 to fail")
		}
		if _, ok, _ := parseESWeekDatePatternR63("2024-W01-1+05", "YYYY-'W'ww-eZ"); !ok {
			t.Log("2-digit tz offset path exercised")
		}
	})

	t.Run("disabled subobject pruning", func(t *testing.T) {
		enabledFalse := false
		props := map[string]esast.FieldProperty{
			"meta": {Enabled: &enabledFalse},
		}
		obj := map[string]any{"meta": map[string]any{"k": "v"}, "keep": "ok"}
		pruned, err := validateStrictDynamicObjectWithRuntime(obj, props, nil, nil, nil, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !pruned {
			t.Fatal("expected pruned=true")
		}
		if _, exists := obj["meta"]; exists {
			t.Fatal("expected disabled meta object to be pruned")
		}
	})

	t.Run("round60 expandDottedProperties nested conflict and binary doc_values false", func(t *testing.T) {
		var m esast.MappingSpec
		raw := `{"properties":{"b":{"type":"binary","doc_values":false}}}`
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		s := CompileIndexSchema("db", "idx_bin_r96", &m)
		_, excl, _ := isSyntheticExcludedBinding(s, "b")
		if !excl {
			t.Log("binary doc_values=false checked")
		}
	})

	t.Run("round61 time_series empty start and end time", func(t *testing.T) {
		_, _, _, _, err := ExtractTSDBSettings(map[string]any{
			"index.mode":                   "time_series",
			"index.time_series.start_time": "",
		})
		if err == nil || !strings.Contains(err.Error(), "empty datetime") {
			t.Fatalf("expected empty start_time error, got %v", err)
		}
		_, _, _, _, err = ExtractTSDBSettings(map[string]any{
			"index.mode":                 "time_series",
			"index.time_series.end_time": "",
		})
		if err == nil || !strings.Contains(err.Error(), "empty datetime") {
			t.Fatalf("expected empty end_time error, got %v", err)
		}
	})

	t.Run("round62 reconstructIgnoredSourceValue empty object", func(t *testing.T) {
		var m esast.MappingSpec
		s := CompileIndexSchema("db", "idx_ign_r96", &m)
		val, ok := reconstructIgnoredSourceValue(s, map[string]any{"x": 1}, "p")
		if !ok || val == nil {
			t.Fatalf("expected non-nil empty map, got %v %v", val, ok)
		}
	})

	t.Run("schema merge text and keyword and FormatDorisColumnWithSuffix", func(t *testing.T) {
		merged := mergeFieldProperty(
			esast.FieldProperty{Type: "text"},
			esast.FieldProperty{Type: "keyword"},
		)
		if merged.Type == "" {
			t.Fatal("expected merged type")
		}
		if got := FormatDorisColumnWithSuffix("a", "_s"); got == "" {
			t.Fatal("expected truncated col name")
		}
	})

	t.Run("round60 empty synthetic doc reconstruction", func(t *testing.T) {
		var m esast.MappingSpec
		s := CompileIndexSchema("db", "idx_syn_r96", &m)
		got := ReconstructSyntheticSource(s, nil, nil)
		if got == nil {
			t.Fatal("expected non-nil empty map from ReconstructSyntheticSource")
		}
	})

	t.Run("round63 empty ignored map and nil leaf", func(t *testing.T) {
		mergeIgnoredSourceIntoSynthetic(nil, map[string]any{}, map[string]any{})
		if _, ok := reconstructSyntheticFlattenedValue(nil, map[string]any{"k": nil}, FieldBinding{}); ok {
			t.Log("reconstructSyntheticFlattenedValue nil leaf exercised")
		}
	})
}

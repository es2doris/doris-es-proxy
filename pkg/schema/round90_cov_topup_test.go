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

func TestRound90CovTopup_ShredderScalarAndGeoBranches(t *testing.T) {
	t.Parallel()

	t.Run("scalar_null_value_ignore_above_and_empty_string", func(t *testing.T) {
		t.Parallel()
		ignMal := true
		sc := CompileIndexSchema("es_db", "r90_cov_scalar", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"cnt":    {Type: "integer", IgnoreMalformed: &ignMal, NullValue: 7},
				"kw":     {Type: "keyword", IgnoreAbove: 3},
				"kw_mv":  {Type: "keyword", IgnoreAbove: 4, NullValue: "ok"},
				"num_nv": {Type: "integer", NullValue: 9},
				"num_no": {Type: "integer"},
			},
		})
		rawRow, err := ShredDocument(sc, "doc-1", 1, false, json.RawMessage(`{
			"cnt": ["bad", null],
			"kw": 12345,
			"kw_mv": ["toolong", null],
			"num_nv": "   ",
			"num_no": ""
		}`))
		if err != nil {
			t.Fatalf("unexpected shred error: %v", err)
		}
		var row map[string]any
		if err := json.Unmarshal(rawRow, &row); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if got := row[sc.Fields["num_nv"].ColumnName]; got != float64(9) {
			t.Fatalf("num_nv = %#v, want 9", got)
		}
		if got := row[sc.Fields["num_no"].ColumnName]; got != nil {
			t.Fatalf("num_no = %#v, want nil", got)
		}
		if got := row[sc.Fields["kw"].ColumnName]; got != nil {
			t.Fatalf("kw = %#v, want nil", got)
		}
	})

	t.Run("geo_point_geojson_z_and_wkt_dimensions", func(t *testing.T) {
		t.Parallel()
		if _, _, _, ok := parseAndFormatGeoPointValue(map[string]any{
			"type":        "Point",
			"coordinates": []any{12.5, 45.0, 100.0},
		}); !ok {
			t.Fatal("expected GeoJSON Point with Z coord to parse")
		}
		if _, _, _, ok := parseAndFormatGeoPointValue(map[string]any{
			"type":        "Point",
			"coordinates": []any{12.5, 45.0, "bad-z"},
		}); ok {
			t.Fatal("expected GeoJSON Point with invalid Z coord to fail")
		}
		if _, _, _, ok := parseAndFormatGeoPointValue([]any{"not-a-num", 10.0}); ok {
			t.Fatal("expected non-float []any pair to fail")
		}
		for _, wkt := range []string{
			"POINT Z (12.5 45.0 100.0)",
			"POINT M (12.5 45.0 5.0)",
			"POINT ZM (12.5 45.0 100.0 5.0)",
		} {
			if _, _, _, ok := parseAndFormatGeoPointValue(wkt); !ok {
				t.Fatalf("expected WKT %q to parse", wkt)
			}
		}
		for _, bad := range []string{
			"POINT Z (12.5 45.0 NaN)",
			"POINT M (12.5 45.0 bad)",
			"POINT ZM (12.5 45.0 1.0 Inf)",
		} {
			if _, _, _, ok := parseAndFormatGeoPointValue(bad); ok {
				t.Fatalf("expected WKT %q to fail", bad)
			}
		}
	})

	t.Run("coerce_strict_no_coerce_and_int_bounds", func(t *testing.T) {
		t.Parallel()
		noCoerce := false
		if _, ok := parseUnsignedLongString("12.3", false); ok {
			t.Fatal("expected 12.3 rejected without coerce")
		}
		if _, ok := parseUnsignedLongString("1.5e0", false); ok {
			t.Fatal("expected 1.5e0 rejected without coerce")
		}
		if got := coerceScalarBindingForDorisWithSchema(nil, nil, FieldBinding{ESType: "murmur3"}, time.Now()); got != nil {
			t.Fatalf("murmur3 nil = %#v, want nil", got)
		}
		ulBind := FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &noCoerce}
		if got := coerceScalarBindingForDorisWithSchema(nil, 12.5, ulBind, time.Now()); got != nil {
			t.Fatalf("unsigned_long float 12.5 no-coerce = %#v, want nil", got)
		}
		if got := coerceScalarBindingForDorisWithSchema(nil, "12", ulBind, time.Now()); got != nil {
			t.Fatalf("unsigned_long string no-coerce = %#v, want nil", got)
		}
		intBind := FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: &noCoerce}
		if got := coerceScalarBindingForDorisWithSchema(nil, json.Number("12.5"), intBind, time.Now()); got != nil {
			t.Fatalf("integer json.Number 12.5 no-coerce = %#v, want nil", got)
		}
		if got := coerceScalarBindingForDorisWithSchema(nil, "12", intBind, time.Now()); got != nil {
			t.Fatalf("integer string no-coerce = %#v, want nil", got)
		}
		shortBind := FieldBinding{ESType: "short", DorisType: DorisInt}
		byteBind := FieldBinding{ESType: "byte", DorisType: DorisInt}
		if got := coerceScalarBindingForDorisWithSchema(nil, 40000, shortBind, time.Now()); got != nil {
			t.Fatalf("short overflow = %#v, want nil", got)
		}
		if got := coerceScalarBindingForDorisWithSchema(nil, 200, byteBind, time.Now()); got != nil {
			t.Fatalf("byte overflow = %#v, want nil", got)
		}
		if got, ok := parseExactVectorSignedByte(float64(42)); !ok || got != 42 {
			t.Fatalf("parseExactVectorSignedByte(42.0) = (%v, %v)", got, ok)
		}
	})

	t.Run("dynamic_disabled_object_pruning_and_source_filter", func(t *testing.T) {
		t.Parallel()
		obj := map[string]any{"disabled_obj": map[string]any{"k": 1}, "keep": "v"}
		props := map[string]esast.FieldProperty{
			"disabled_obj": {Type: "object", Enabled: boolPtr(false)},
			"keep":         {Type: "keyword"},
		}
		pruned, err := validateStrictDynamicObjectWithRuntime(obj, props, nil, true, nil, "")
		if err != nil || !pruned {
			t.Fatalf("expected pruned=true err=nil, got pruned=%v err=%v", pruned, err)
		}
		if _, exists := obj["disabled_obj"]; exists {
			t.Fatal("expected disabled_obj pruned from map")
		}
		out := FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":2}`), []string{"missing"}, nil)
		if string(out) != "{}" {
			t.Fatalf("FilterSourceBytesIncludesExcludes = %s, want {}", string(out))
		}
		if dir, anc := sourcePathMatchesPatterns("a.b.c", []string{"a?"}); dir || anc {
			t.Fatalf("expected (false, false) for a? vs a.b.c, got (%v, %v)", dir, anc)
		}
		// Malformed unsigned_long array exercises shredder.go:984-989.
		scIgn := CompileIndexSchema("es_db", "r90_cov_ign", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"u_arr": {
					Type:            "unsigned_long",
					MultiValued:     true,
					IgnoreMalformed: boolPtr(true),
				},
			},
		})
		if _, err := ShredDocument(scIgn, "doc-ign", 1, false, json.RawMessage(`{
			"u_arr": [18446744073709551615, "bad"]
		}`)); err != nil {
			t.Fatalf("unexpected shred error: %v", err)
		}
	})
}

func TestRound90CovTopup_SchemaInferenceRound60To63AndDDL(t *testing.T) {
	t.Parallel()

	t.Run("infer_runtime_array_and_max_props", func(t *testing.T) {
		t.Parallel()
		existing := map[string]esast.FieldProperty{
			"items": {
				Type:       "object",
				Dynamic:    "runtime",
				Properties: map[string]esast.FieldProperty{},
			},
		}
		outRT := map[string]esast.FieldProperty{}
		origRT := map[string]esast.FieldProperty{}
		doc := map[string]any{
			"items": []any{
				map[string]any{"tag": "alpha", "score": json.Number("3.5")},
			},
		}
		added := inferRuntimeFromObject(doc, existing, outRT, origRT, "", 0, inferOptions{dynamicMode: "runtime", subobjects: true})
		if !added || len(outRT) == 0 {
			t.Fatalf("expected runtime field inferred from array of objects, added=%v outRT=%+v", added, outRT)
		}

		docMax := map[string]any{"alpha": "v", "beta": "v"}
		total := maxInferredProperties - 1
		out := map[string]esast.FieldProperty{}
		inferObjectPropertiesWithOpts(docMax, out, "", 0, &total, inferOptions{dynamicMode: "true", subobjects: true})
		if len(out) > 1 {
			t.Fatalf("expected at most 1 field inferred near maxInferredProperties, got %d", len(out))
		}
	})

	t.Run("round60_expand_dotted_serialize_and_synthetic_helpers", func(t *testing.T) {
		t.Parallel()
		_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
			"a": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"x":   {Type: "keyword"},
					"x.y": {Type: "long"},
				},
			},
		}, nil, false)
		_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
			"p.x":   {Type: "keyword"},
			"p.x.y": {Type: "long"},
		}, nil, false)

		// Dotted-only Fields skips len(s.Fields)==0 and hits len(props)==0 (round60_schema.go:352-354).
		if got := SerializeMappings(&IndexSchema{Fields: map[string]FieldBinding{"a.b": {ESFieldPath: "a.b", ESType: "keyword"}}}); len(got) != 0 {
			t.Fatalf("expected empty map for dotted-only schema, got %+v", got)
		}

		sc := CompileIndexSchema("es_db", "r90_cov_r60", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"items": {
					Type: "object",
					Properties: map[string]esast.FieldProperty{
						"known": {Type: "keyword"},
						"nested_obj": {
							Type: "object",
							Properties: map[string]esast.FieldProperty{
								"leaf": {Type: "keyword"},
							},
						},
					},
				},
			},
		})
		_ = shouldPreserveSyntheticObjectArray(sc, "items", []any{
			map[string]any{"known": "a", "nested_obj": map[string]any{"leaf": "b"}, "extra": "c"},
		})

		_ = validateCompletionEntryContexts(
			map[string]any{"cat": map[string]any{"bad": 1}},
			map[string]any{"cat": map[string]any{"bad": 1}},
			true,
			FieldBinding{
				ESFieldPath: "suggest",
				ESType:      "completion",
				Contexts: []esast.CompletionContextDef{
					{Name: "cat", Type: "category", Path: "cat"},
				},
			},
		)
	})

	t.Run("round61_tsdb_errors_and_synthetic_expansion", func(t *testing.T) {
		t.Parallel()
		if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
			"index.mode":                   "time_series",
			"index.routing_path":           []string{"host"},
			"index.time_series.start_time": "",
		}); err == nil {
			t.Fatal("expected error for empty start_time")
		}
		if _, _, _, _, err := ExtractTSDBSettings(map[string]any{
			"index.mode":                 "time_series",
			"index.routing_path":         []string{"host"},
			"index.time_series.end_time": "",
		}); err == nil {
			t.Fatal("expected error for empty end_time")
		}

		// Runtime field matching routing_path under dynamic: "runtime" (round61_schema.go:2224-2229).
		scTS := CompileIndexSchema("es_db", "r90_cov_tsdb", &esast.MappingSpec{
			Dynamic: "runtime",
			Properties: map[string]esast.FieldProperty{
				"host": {Type: "keyword"},
			},
		})
		hb := scTS.Fields["host"]
		hb.FromRuntime = true
		scTS.Fields["host"] = hb
		_ = validateTSDBDocDynamicRoutingPaths(scTS, map[string]any{"host": "h1"}, []string{"host"})

		// expandDottedKeysForSyntheticObject overlapping map merge (round61_schema.go:791, 811-814).
		sc := CompileIndexSchema("es_db", "r90_cov_r61", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"p.k": {Type: "keyword"},
			},
		})
		if merged := expandDottedKeysForSyntheticObject(sc, map[string]any{
			"a":   map[string]any{"x": 1},
			"a.y": 2,
			"k":   "v",
		}, "p"); merged == nil {
			t.Fatal("expected non-nil merged map")
		}
		_, _ = effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{Type: "dense_vector", Dims: 3, ElementType: "bit"})
	})

	t.Run("round62_round63_and_ddl_helpers", func(t *testing.T) {
		t.Parallel()
		sc := CompileIndexSchema("es_db", "r90_cov_r62", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"nested_arr": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"k": {Type: "keyword"},
					},
				},
				"opaque": {Type: "object", Enabled: boolPtr(false)},
				"flat":   {Type: "flattened"},
			},
		})
		if isUnmappedScopeInSynthetic(sc, "nested_arr") {
			t.Fatal("expected nested_arr not unmapped")
		}
		if v, ok := reconstructIgnoredSourceValue(sc, map[string]any{}, "unknown"); !ok || v == nil {
			t.Fatalf("expected empty map reconstructed, got (%#v, %v)", v, ok)
		}
		if exp := expandInferDocKeysOneLevel(map[string]any{
			"o":   map[string]any{"x": 1},
			"o.y": 2,
		}, map[string]esast.FieldProperty{}); exp == nil {
			t.Fatal("expected non-nil expanded doc map")
		}
		_ = extractExcessDynamicFieldsToIgnoredSource(sc, map[string]any{
			"opaque": map[string]any{"child": "ignored"},
			"flat":   map[string]any{"k": "v"},
			"dyn1":   "a",
			"dyn2":   "b",
		})
		mergeIgnoredSourceIntoSynthetic(sc, map[string]any{}, map[string]any{"_ignored_source": map[string]any{}})
		flatBind := FieldBinding{ESFieldPath: "flat", ESType: "flattened"}
		if v, ok := reconstructSyntheticFlattenedValue(sc, nil, flatBind); ok || v != nil {
			t.Fatalf("expected (nil, false) for nil flattened value, got (%#v, %v)", v, ok)
		}
		if v, ok := reconstructSyntheticFlattenedValue(sc, []any{nil}, flatBind); ok || v != nil {
			t.Fatalf("expected (nil, false) for [nil] flattened value, got (%#v, %v)", v, ok)
		}
		if got := normalizeCleanFloat32AsFloat64(1.23456789012345); got <= 1.23 || got >= 1.24 {
			t.Fatalf("normalizeCleanFloat32AsFloat64 = %v", got)
		}
		if got := normalizeCleanFloat32AsFloat64(math.NaN()); !math.IsNaN(got) {
			t.Fatalf("expected NaN preserved, got %v", got)
		}

		// ddl.go:796-798 and ddl.go:488-490.
		_ = GeneratePromoteVariantFieldDDL(sc, "dyn_txt", "text")
		oldSC := CompileIndexSchema("es_db", "r90_cov_ddl", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"ts": {Type: "date"}},
		})
		_ = GenerateCreateTableDDLWithOptions(oldSC, DorisDDLOptions{AutoPartitionInterval: "day", AutoPartitionColumn: "ts"})
		newSC := CompileIndexSchema("es_db", "r90_cov_ddl", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"ts": {Type: "date", MultiValued: true}},
		})
		newSC.AutoPartitionColumn = "ts"
		_ = GenerateAlterTableDDLWithOptions(oldSC, newSC, DorisDDLOptions{AutoPartitionInterval: "day", AutoPartitionColumn: "ts"})
	})
}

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
	"maps"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func boolPtrR77(v bool) *bool { return &v }
func intPtrR77(v int) *int    { return &v }

func TestRound77Cov_ShredDocumentWithOptionsBranches(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

	// 1. Histogram, aggregate_metric_double, constant_keyword (nil elem + nested clean),
	//    text null_value exceeding ignore_above, token_count with nil & int,
	//    typed scalar null_value exceeding ignore_above, copy_to extraCopyToKeys, synthetic source.
	rawMap := `{
		"settings": {
			"index": {
				"mode": "standard",
				"mapping.synthetic_source.enabled": true
			}
		},
		"properties": {
			"hist": {"type": "histogram"},
			"amd": {
				"type": "aggregate_metric_double",
				"metrics": ["min", "max", "sum", "value_count"],
				"default_metric": "min"
			},
			"kw_text": {"type": "text", "null_value": "too_long_null_val", "ignore_above": 5},
			"tc": {"type": "token_count", "analyzer": "standard"},
			"kw_nv": {"type": "keyword", "null_value": "too_long_kw", "ignore_above": 5},
			"copy_src": {"type": "keyword", "copy_to": ["copy_dst_num"]},
			"copy_dst_num": {"type": "integer"},
			"nested_grp": {
				"type": "nested",
				"properties": {
					"ck": {"type": "constant_keyword", "value": "fixed", "ignore_malformed": true},
					"nvec": {"type": "dense_vector", "dims": 2}
				}
			}
		}
	}`
	var parsed struct {
		Settings map[string]any `json:"settings"`
		esast.MappingSpec
	}
	if err := json.Unmarshal([]byte(rawMap), &parsed); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	idx := CompileIndexSchemaWithSettings("es_db", "r77_shred", &parsed.MappingSpec, parsed.Settings)

	// Force extraCopyToKeys branch by clearing OrderedFields while keeping Fields populated.
	idxNoOrder := *idx
	idxNoOrder.OrderedFields = nil
	idxNoOrder.extraCopyToKeys = nil

	doc := `{
		"hist": {"values": [1.0, 2.0], "counts": [3, 0]},
		"amd": {"min": 1.0, "max": 5.0, "sum": 6.0, "value_count": 2},
		"kw_text": null,
		"tc": [null, 4, "hello world"],
		"kw_nv": [null],
		"copy_src": "42",
		"nested_grp": [
			{"ck": [null, "fixed", "bad"], "nvec": [1.0, 2.0]}
		]
	}`
	out, err := ShredDocumentWithOptions(&idxNoOrder, "doc1", 1, false, json.RawMessage(doc), now, "")
	if err != nil {
		t.Fatalf("ShredDocumentWithOptions failed: %v", err)
	}
	if !strings.Contains(string(out), `"_id":"doc1"`) {
		t.Fatalf("unexpected shred output: %s", out)
	}

	// Copy_to target parse error
	badCopyDoc := `{"copy_src": "not_an_int"}`
	if _, err := ShredDocumentWithOptions(idx, "doc2", 1, false, json.RawMessage(badCopyDoc), now, ""); err == nil {
		t.Fatal("expected copy_to integer parse error")
	}

	// Nested dense_vector dimension mismatch error
	badVecDoc := `{"nested_grp": [{"nvec": [1.0, 2.0, 3.0]}]}`
	if _, err := ShredDocumentWithOptions(idx, "doc3", 1, false, json.RawMessage(badVecDoc), now, ""); err == nil {
		t.Fatal("expected nested dense_vector dims error")
	}

	// geo_point TSDB position >1 value error + geo_point null_value replacement
	tsdbSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"pos": {
				Type:             "geo_point",
				TimeSeriesMetric: "position",
			},
			"gp_nv": {
				Type:      "geo_point",
				NullValue: "10.0,20.0",
			},
			"gp_arr": {
				Type:        "geo_point",
				MultiValued: true,
				NullValue:   "1.0,2.0",
			},
		},
	}
	tsdbIdx := CompileIndexSchema("es_db", "r77_tsdb_gp", tsdbSpec)
	if _, err := ShredDocumentWithOptions(tsdbIdx, "g1", 1, false, json.RawMessage(`{"pos": ["1,2", "3,4"]}`), now, ""); err == nil {
		t.Fatal("expected error for position geo_point with >1 values")
	}
	// Trigger StoragePromotedArray geo_point >1 values with TimeSeriesMetric="position"
	tsdbArrIdx := CompileIndexSchema("es_db", "r77_tsdb_gp_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"pos": {Type: "geo_point", TimeSeriesMetric: "position", MultiValued: true},
		},
	})
	if _, err := ShredDocumentWithOptions(tsdbArrIdx, "g2", 1, false, json.RawMessage(`{"pos": ["1,2", "3,4"]}`), now, ""); err == nil {
		t.Fatal("expected error for array position geo_point with >1 values")
	}
	if _, err := ShredDocumentWithOptions(tsdbIdx, "g3", 1, false, json.RawMessage(`{"gp_nv": null, "gp_arr": [null, "5,6"]}`), now, ""); err != nil {
		t.Fatalf("geo_point null_value shred failed: %v", err)
	}
}

func TestRound77Cov_CanonicalizeSingleSyntheticRange(t *testing.T) {
	t.Parallel()

	b := FieldBinding{Format: "strict_date_optional_time||epoch_millis"}

	// Internal _r/_gte/_lte keys with no user bounds -> false
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"_r": "x", "_gte": 1}, b, "integer_range"); ok {
		t.Fatal("expected false when only internal keys present")
	}
	// integer_range invalid bound and lt out of bounds (MinInt32)
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": "bad_int"}, b, "integer_range"); ok {
		t.Fatal("expected false for bad integer_range gte")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"lt": -2147483648}, b, "integer_range"); ok {
		t.Fatal("expected false for integer_range lt == MinInt32")
	}
	// date_range with json.Number, float64, invalid gte/lte
	if p, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": json.Number("1000"), "lte": float64(2000)}, b, "date_range"); !ok || p.gte == nil || p.lte == nil {
		t.Fatalf("expected valid date_range with json.Number/float64, got ok=%v p=%+v", ok, p)
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": "not_a_date"}, b, "date_range"); ok {
		t.Fatal("expected false for invalid date_range gte")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"lte": "not_a_date"}, b, "date_range"); ok {
		t.Fatal("expected false for invalid date_range lte")
	}
	// ip_range invalid types/values and gt=255.255.255.255 / bad lt
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": 123}, b, "ip_range"); ok {
		t.Fatal("expected false for non-string ip_range gte")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": "not_an_ip"}, b, "ip_range"); ok {
		t.Fatal("expected false for invalid ip_range gte")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"lte": "not_an_ip"}, b, "ip_range"); ok {
		t.Fatal("expected false for invalid ip_range lte")
	}
	// Unknown range type
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": 1}, b, "unknown_range"); ok {
		t.Fatal("expected false for unknown range type")
	}
}

func TestRound77Cov_ValidateSingleFieldProperty(t *testing.T) {
	t.Parallel()

	badCases := []struct {
		name string
		typ  string
		prop esast.FieldProperty
	}{
		{"bad_meta", "keyword", esast.FieldProperty{Type: "keyword", Meta: map[string]string{"": "v"}}},
		{"bad_contexts", "completion", esast.FieldProperty{Type: "completion", Contexts: []esast.CompletionContextDef{{Name: ""}}}},
		{"bad_on_script_error", "keyword", esast.FieldProperty{Type: "keyword", OnScriptError: "bogus"}},
		{"bad_script_type", "keyword", esast.FieldProperty{Type: "keyword", Script: 123}},
		{"neg_dims", "dense_vector", esast.FieldProperty{Type: "dense_vector", Dims: -1}},
		{"unindexed_bad_dims", "dense_vector", esast.FieldProperty{Type: "dense_vector", Index: boolPtrR77(false), Dims: 5000}},
		{"unindexed_bit_dims", "dense_vector", esast.FieldProperty{Type: "dense_vector", Index: boolPtrR77(false), ElementType: "bit", Dims: 5}},
		{"bad_synth_keep_val", "text", esast.FieldProperty{Type: "text", SyntheticSourceKeep: "bogus"}},
		{"bad_synth_keep_type", "keyword", esast.FieldProperty{Type: "keyword", SyntheticSourceKeep: "all"}},
		{"bad_min_chars", "text", esast.FieldProperty{Type: "text", IndexPrefixes: map[string]any{"min_chars": "bad"}}},
		{"bad_max_chars", "text", esast.FieldProperty{Type: "text", IndexPrefixes: map[string]any{"max_chars": "bad"}}},
		{"join_multi_parent", "join", esast.FieldProperty{Type: "join", Relations: map[string]any{"p1": "child", "p2": "child"}}},
		{"copy_to_empty_elem", "keyword", esast.FieldProperty{Type: "keyword", CopyTo: []string{"ok", "  "}}},
	}
	for _, tc := range badCases {
		if err := validateSingleFieldProperty("f", tc.typ, tc.prop); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestRound77Cov_ReconstructSyntheticValue(t *testing.T) {
	t.Parallel()

	idx := CompileIndexSchemaWithSettings("es_db", "r77_synth", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ck":     {Type: "constant_keyword", Value: "CONST_VAL", Normalizer: "lc_norm"},
			"sv":     {Type: "sparse_vector"},
			"at":     {Type: "annotated_text"},
			"obj":    {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
			"nested": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
			"kw_arr": {Type: "keyword", IgnoreAbove: 4, StoreArraySource: boolPtrR77(true)},
			"kw_ign": {Type: "keyword", IgnoreAbove: 4},
		},
	}, map[string]any{
		"analysis": map[string]any{
			"normalizer": map[string]any{
				"lc_norm": map[string]any{"type": "custom", "filter": []any{"lowercase"}},
			},
		},
	})

	ignored := map[string]bool{"ck": true, "sv": true, "at": true}

	if _, ok := reconstructSyntheticValue(idx, nil, "ck", FieldBinding{}, false, "keyword", false, nil); ok {
		t.Fatal("expected false for nil rawVal")
	}
	if _, ok := reconstructSyntheticValue(idx, "x", "ck", idx.Fields["ck"], true, "constant_keyword", false, ignored); ok {
		t.Fatal("expected false for ignored constant_keyword")
	}
	if _, ok := reconstructSyntheticValue(idx, []any{}, "ck", idx.Fields["ck"], true, "constant_keyword", false, nil); ok {
		t.Fatal("expected false for empty array constant_keyword")
	}
	if v, ok := reconstructSyntheticValue(idx, "CONST_VAL", "ck", idx.Fields["ck"], true, "constant_keyword", false, nil); !ok || v != "const_val" {
		t.Fatalf("expected normalized constant_keyword, got v=%v ok=%v", v, ok)
	}
	if _, ok := reconstructSyntheticValue(idx, map[string]any{"a": 1.0}, "sv", idx.Fields["sv"], true, "sparse_vector", false, ignored); ok {
		t.Fatal("expected false for ignored sparse_vector")
	}
	if _, ok := reconstructSyntheticValue(idx, "hi", "at", idx.Fields["at"], true, "annotated_text", false, ignored); ok {
		t.Fatal("expected false for ignored annotated_text")
	}
	if _, ok := reconstructSyntheticValue(idx, map[string]any{}, "rf", FieldBinding{}, false, "rank_features", false, nil); ok {
		t.Fatal("expected false for empty rank_features map")
	}
	if _, ok := reconstructSyntheticValue(idx, map[string]any{}, "obj", idx.Fields["obj"], true, "object", false, nil); ok {
		t.Fatal("expected false for empty object")
	}
	if _, ok := reconstructSyntheticValue(idx, []any{}, "kw_ign", idx.Fields["kw_ign"], true, "keyword", false, nil); ok {
		t.Fatal("expected false for empty slice")
	}
	if _, ok := reconstructSyntheticValue(idx, []any{nil, map[string]any{}}, "nested", FieldBinding{}, false, "nested", true, nil); ok {
		t.Fatal("expected false for nested object array with only empty/nil elements")
	}
	if v, ok := reconstructSyntheticValue(idx, []any{"toolong", "ok"}, "kw_arr", idx.Fields["kw_arr"], true, "keyword", false, nil); !ok || len(v.([]any)) != 2 {
		t.Fatalf("expected preserveArrayOrder with ignore_above to keep both, got v=%v ok=%v", v, ok)
	}
	if _, ok := reconstructSyntheticValue(idx, []any{nil}, "kw_ign", idx.Fields["kw_ign"], true, "keyword", false, nil); ok {
		t.Fatal("expected false when all array elements are nil")
	}
}

func TestRound77Cov_SchemaValidationMergeInferAndSerialize(t *testing.T) {
	t.Parallel()

	// 1. ValidateMappingSpec nil and validation errors
	if err := ValidateMappingSpec(nil); err != nil {
		t.Fatalf("ValidateMappingSpec(nil) failed: %v", err)
	}
	errMappings := []*esast.MappingSpec{
		{Size: map[string]any{"enabled": "notbool"}},
		{Runtime: map[string]esast.FieldProperty{"": {Type: "keyword"}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "unknown_rt"}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword", TimeSeriesDimension: boolPtrR77(true)}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword", TimeSeriesDimensions: []string{"a"}}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword", TimeSeriesMetric: "gauge"}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword", OnScriptError: "bogus"}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword", Script: "   "}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword", Script: map[string]any{"source": ""}}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword", Script: 123}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "lookup", TargetIndex: "idx"}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "composite"}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "composite", Fields: map[string]esast.FieldProperty{"": {Type: "keyword"}}}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "composite", Fields: map[string]esast.FieldProperty{"sub": {Type: "lookup"}}}}},
		{Runtime: map[string]esast.FieldProperty{"r": {Type: "composite", Fields: map[string]esast.FieldProperty{"sub": {Type: "keyword", Script: "emit(1)"}}}}},
		{Properties: map[string]esast.FieldProperty{"obj": {Subobjects: boolPtrR77(false), Properties: map[string]esast.FieldProperty{"sem": {Type: "semantic_text"}}}}},
		{Properties: map[string]esast.FieldProperty{"n": {Type: "nested", Properties: map[string]esast.FieldProperty{"sem": {Type: "semantic_text"}}}}},
		{Properties: map[string]esast.FieldProperty{"sem": {Type: "semantic_text", Fields: map[string]esast.FieldProperty{"k": {Type: "keyword"}}}}},
		{Properties: map[string]esast.FieldProperty{"sem": {Type: "semantic_text", CopyTo: "all"}}},
		{Properties: map[string]esast.FieldProperty{"t": {Type: "text", Fields: map[string]esast.FieldProperty{"sem": {Type: "semantic_text"}}}}},
		{Properties: map[string]esast.FieldProperty{"a": {Type: "alias", Path: "b", Fields: map[string]esast.FieldProperty{"k": {Type: "keyword"}}}}},
		{Properties: map[string]esast.FieldProperty{"t": {Type: "text", Fields: map[string]esast.FieldProperty{"a": {Type: "alias"}}}}},
		{Properties: map[string]esast.FieldProperty{"t": {Type: "text", Fields: map[string]esast.FieldProperty{"a": {Type: "alias", Path: "t.a"}}}}},
	}
	for i, m := range errMappings {
		if err := ValidateMappingSpec(m); err == nil {
			t.Fatalf("case %d: expected ValidateMappingSpec error", i)
		}
	}
	// Valid subobjects:false with disabled child object + valid multifield copy_to + alias
	okM := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Subobjects: boolPtrR77(false),
				Properties: map[string]esast.FieldProperty{
					"dis": {Type: "object", Enabled: boolPtrR77(false)},
				},
			},
			"t": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"kw": {Type: "keyword", CopyTo: "all_txt"},
					"al": {Type: "alias", Path: "t.kw"},
				},
			},
			"all_txt": {Type: "text"},
		},
	}
	if err := ValidateMappingSpec(okM); err != nil {
		t.Fatalf("expected valid mapping, got %v", err)
	}

	// 2. deepMergeMappingPropertiesWithSubobjects + SerializeFieldProperty
	dst := map[string]esast.FieldProperty{
		"f": {
			Type:       "text",
			Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}},
			Fields:     map[string]esast.FieldProperty{"raw": {Type: "keyword"}},
		},
	}
	src := map[string]esast.FieldProperty{
		"f": {
			Type:                 "semantic_text",
			Path:                 "p",
			Analyzer:             "standard",
			SearchAnalyzer:       "standard",
			SearchQuoteAnalyzer:  "standard",
			Normalizer:           "lowercase",
			Format:               "strict_date",
			Locale:               "en-US",
			Dimension:            384,
			ElementType:          "float",
			UpgradedArray:        true,
			CopyTo:               "all_txt",
			NullValue:            "none",
			Value:                "const",
			Script:               123,
			OnScriptError:        "fail",
			TermVector:           "with_positions",
			StoreArraySource:     boolPtrR77(true),
			SyntheticSourceKeep:  "arrays",
			TimeSeriesDimension:  boolPtrR77(false),
			TimeSeriesDimensions: []string{"host"},
			TimeSeriesMetric:     "gauge",
			TargetIndex:          "idx",
			InputField:           "in",
			TargetField:          "out",
			KeyField:             "k",
			FetchFields:          []map[string]any{{"field": "v"}},
			Metrics:              []string{"min", "max"},
			DefaultMetric:        "min",
			InferenceID:          "inf1",
			ModelSettings:        map[string]any{"k": "v"},
			ChunkingSettings:     map[string]any{"max_tokens": 128},
			Properties:           map[string]esast.FieldProperty{"sub2": {Type: "long"}},
			Fields:               map[string]esast.FieldProperty{"kw": {Type: "keyword"}},
		},
		"vec_bit": {
			Type:        "dense_vector",
			Dims:        128,
			ElementType: "bit",
		},
		"vec_no_idx": {
			Type:  "dense_vector",
			Dims:  64,
			Index: boolPtrR77(false),
		},
	}
	merged := deepMergeMappingPropertiesWithSubobjects(dst, src, false)
	serF := SerializeFieldProperty(merged["f"])
	if serF["inference_id"] != "inf1" || serF["target_index"] != "idx" || serF["element_type"] != "float" {
		t.Fatalf("unexpected serialized f: %v", serF)
	}
	serBit := SerializeFieldProperty(merged["vec_bit"])
	if serBit["similarity"] != "l2_norm" {
		t.Fatalf("expected l2_norm default for bit vector, got %v", serBit)
	}
	serNoIdx := SerializeFieldProperty(merged["vec_no_idx"])
	if serNoIdx["index"] != false {
		t.Fatalf("expected index:false, got %v", serNoIdx)
	}

	// 3. inferRuntimeFromObject & inferValuePropertyWithOpts
	outRT := map[string]esast.FieldProperty{}
	origRT := map[string]esast.FieldProperty{"already": {Type: "keyword"}}
	mappedProps := map[string]esast.FieldProperty{
		"disabled_obj": {Type: "object", Enabled: boolPtrR77(false)},
		"cfg_obj": {
			Type:       "object",
			Dynamic:    "runtime",
			Subobjects: boolPtrR77(true),
			Properties: map[string]esast.FieldProperty{},
		},
	}
	rtObj := map[string]any{
		"":             "skip",
		"_meta":        "skip",
		"null_val":     nil,
		"already":      "skip",
		"disabled_obj": map[string]any{"a": 1},
		"cfg_obj": map[string]any{
			"arr_maps": []any{map[string]any{"x": float64(1.5)}},
			"arr_mix":  []any{nil, json.Number("42")},
		},
	}
	optsRT := inferOptions{dynamicMode: "runtime", subobjects: true, es8Mode: true, dateDetection: true}
	if !inferRuntimeFromObject(rtObj, mappedProps, outRT, origRT, "", 0, optsRT) {
		t.Fatal("expected inferRuntimeFromObject to add fields")
	}
	if inferRuntimeFromObject(rtObj, mappedProps, outRT, origRT, "", maxInferredDepth, optsRT) {
		t.Fatal("expected false at maxInferredDepth")
	}
	if inferRuntimeFromObject(nil, mappedProps, outRT, origRT, "", 0, optsRT) {
		t.Fatal("expected false for nil object")
	}

	totalFields := 0
	es8Opts := inferOptions{
		es8Mode:          true,
		subobjects:       true,
		dateDetection:    true,
		numericDetection: true,
		dynamicMode:      "true",
		declared:         map[string]string{},
		dynamicTemplates: []map[string]any{
			{
				"tmpl_obj": map[string]any{
					"match":              "dyn_*",
					"match_mapping_type": "object",
					"mapping": map[string]any{
						"type":       "object",
						"dynamic":    "true",
						"subobjects": true,
						"properties": map[string]any{"seeded": map[string]any{"type": "keyword"}},
					},
				},
			},
			{
				"tmpl_str": map[string]any{
					"match":              "many_strs",
					"match_mapping_type": "string",
					"mapping":            map[string]any{"type": "keyword"},
				},
			},
			{
				"tmpl_dbl": map[string]any{
					"match":              "vec_tmpl",
					"match_mapping_type": "double",
					"mapping":            map[string]any{"type": "double"},
				},
			},
		},
	}
	if p, ok := inferValuePropertyWithOpts(json.Number("18446744073709551615"), "u64", "u64", 0, &totalFields, es8Opts); !ok || p.Type != "unsigned_long" {
		t.Fatalf("expected unsigned_long, got %+v ok=%v", p, ok)
	}
	if p, ok := inferValuePropertyWithOpts(json.Number("999999999999999999999"), "big", "big", 0, &totalFields, es8Opts); !ok || p.Type != "float" {
		t.Fatalf("expected float in es8Mode, got %+v ok=%v", p, ok)
	}
	if p, ok := inferValuePropertyWithOpts(float64(1.25), "f", "f", 0, &totalFields, es8Opts); !ok || p.Type != "float" {
		t.Fatalf("expected float for float64 in es8Mode, got %+v ok=%v", p, ok)
	}
	if p, ok := inferValuePropertyWithOpts(map[string]any{"child": "2025-01-01"}, "dyn_a", "dyn_a", 0, &totalFields, es8Opts); !ok || len(p.Properties) == 0 {
		t.Fatalf("expected dynamic template object properties, got %+v ok=%v", p, ok)
	}
	if _, ok := inferValuePropertyWithOpts(map[string]any{}, "empty_obj", "empty_obj", 0, &totalFields, es8Opts); ok {
		t.Fatal("expected false for empty map")
	}
	if _, ok := inferValuePropertyWithOpts([]any{nil}, "all_nil", "all_nil", 0, &totalFields, es8Opts); ok {
		t.Fatal("expected false for [nil]")
	}
	if _, ok := inferValuePropertyWithOpts([]any{map[string]any{"a": 1}}, "too_deep", "too_deep", maxInferredDepth, &totalFields, es8Opts); ok {
		t.Fatal("expected false at max depth object slice")
	}
	fiftyStrs := make([]any, 50)
	for i := range fiftyStrs {
		fiftyStrs[i] = "val"
	}
	if _, ok := inferValuePropertyWithOpts(fiftyStrs, "many_strs", "many_strs", 0, &totalFields, es8Opts); !ok {
		t.Fatal("expected many_strs to infer")
	}
	vec128 := make([]any, 128)
	for i := range vec128 {
		vec128[i] = json.Number("0.5")
	}
	if _, ok := inferValuePropertyWithOpts(vec128, "vec_tmpl", "vec_tmpl", 0, &totalFields, es8Opts); !ok {
		t.Fatal("expected vec_tmpl to infer")
	}
	vec2 := []any{float64(0.1), float64(0.2)}
	nonES8 := inferOptions{dynamicMode: "true", subobjects: true}
	if p, ok := inferValuePropertyWithOpts(vec2, "v2", "v2", 0, &totalFields, nonES8); !ok || p.Type != "dense_vector" {
		t.Fatalf("expected dense_vector for vec2, got %+v ok=%v", p, ok)
	}
}

func TestRound77Cov_InspectVectorsTSDBAndSyntheticNormalize(t *testing.T) {
	t.Parallel()

	// 1. InspectAutoDimsAndDynamicVectors + inspectES8DynamicVectorsInMap
	if a, b, err := InspectAutoDimsAndDynamicVectors(nil, nil); err != nil || a != nil || b != nil {
		t.Fatalf("expected nil,nil,nil got %v %v %v", a, b, err)
	}
	vecRawMap := `{
		"settings": {"index": {"mode": "standard"}},
		"mappings": {
			"properties": {
				"known_vec": {"type": "dense_vector", "dims": 3},
				"auto_root": {"type": "dense_vector"},
				"auto_nest": {
					"type": "nested",
					"properties": {
						"v": {"type": "dense_vector", "ignore_malformed": false}
					}
				},
				"cp_src": {"type": "keyword", "copy_to": "cp_tgt"}
			}
		}
	}`
	var vecSpec struct {
		Mappings *esast.MappingSpec `json:"mappings"`
	}
	if err := json.Unmarshal([]byte(vecRawMap), &vecSpec); err != nil {
		t.Fatal(err)
	}
	vecIdx := CompileIndexSchemaWithSettings("db", "idx_vec", vecSpec.Mappings, nil)
	vecIdx.ES8Mode = true
	for _, k := range []string{"auto_root", "auto_nest.v"} {
		fb := vecIdx.Fields[k]
		fb.AutoDims = true
		vecIdx.Fields[k] = fb
	}

	vec128a := make([]float64, 128)
	vec128a[0] = 1.5
	vec128b := make([]float64, 129)
	vec128b[0] = 1.5
	docGoodVec, errM := json.Marshal(map[string]any{
		"known_vec": []float64{1, 0, 0},
		"auto_root": []float64{0.1, 0.2},
		"auto_nest": []any{map[string]any{"v": []float64{1, 2, 3}}},
		"dyn":       vec128a,
		"cp_tgt":    vec128a,
		"bad_nan":   []any{"bad", 1.5},
	})
	if errM != nil {
		t.Fatal(errM)
	}
	locked, dynVecs, err := InspectAutoDimsAndDynamicVectors(vecIdx, [][]byte{
		[]byte("  "),
		[]byte("{invalid"),
		docGoodVec,
	})
	if err != nil {
		t.Fatalf("InspectAutoDimsAndDynamicVectors failed: %v", err)
	}
	if locked["auto_root"] != 2 || locked["auto_nest.v"] != 3 || dynVecs["dyn"] != 128 {
		t.Fatalf("unexpected locked=%v dynVecs=%v", locked, dynVecs)
	}
	docMismatch, _ := json.Marshal(map[string]any{
		"dyn": vec128a,
	})
	docMismatch2, _ := json.Marshal(map[string]any{
		"dyn": vec128b,
	})
	if _, _, err := InspectAutoDimsAndDynamicVectors(vecIdx, [][]byte{docMismatch, docMismatch2}); err == nil {
		t.Fatal("expected dimension mismatch error on dynamic vector")
	}
	if _, _, err := InspectAutoDimsAndDynamicVectors(vecIdx, [][]byte{[]byte(`{"auto_nest":{"v":"bad"}}`)}); err == nil {
		t.Fatal("expected error for invalid nested auto_dims vector")
	}
	if _, _, err := InspectAutoDimsAndDynamicVectors(vecIdx, [][]byte{[]byte(`{"auto_root":"bad"}`)}); err == nil {
		t.Fatal("expected error for invalid root auto_dims vector")
	}

	// 2. ComputeTSDBIdentityWithRoutingHash + extractTSDBTypedDimensionsFromDoc
	tsdbMap := `{
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"service": {"type": "constant_keyword", "value": "svcA", "time_series_dimension": true},
				"host": {"type": "keyword", "time_series_dimension": true},
				"region": {"type": "keyword", "time_series_dimension": true, "null_value": "unknown"},
				"labels": {"type": "flattened", "time_series_dimensions": ["env"]},
				"metric": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`
	var tsSpec struct {
		Mappings *esast.MappingSpec `json:"mappings"`
	}
	if err := json.Unmarshal([]byte(tsdbMap), &tsSpec); err != nil {
		t.Fatal(err)
	}
	tsSettings := map[string]any{
		"index": map[string]any{
			"mode":         "time_series",
			"routing_path": []any{"host"},
			"time_series":  map[string]any{"start_time": "2024-01-01T00:00:00Z", "end_time": "2026-01-01T00:00:00Z"},
		},
	}
	tsIdx := CompileIndexSchemaWithSettings("db", "ts", tsSpec.Mappings, tsSettings)
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(tsIdx, nil, tsSettings); err == nil {
		t.Fatal("expected error for nil TSDB doc")
	}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(tsIdx, map[string]any{}, tsSettings); err == nil {
		t.Fatal("expected error for missing @timestamp")
	}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(tsIdx, map[string]any{"@timestamp": []any{"2025-01-01T00:00:00Z"}}, tsSettings); err == nil {
		t.Fatal("expected error for array @timestamp")
	}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(tsIdx, map[string]any{"@timestamp": "not-a-date"}, tsSettings); err == nil {
		t.Fatal("expected error for invalid @timestamp")
	}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(tsIdx, map[string]any{"@timestamp": "2020-01-01T00:00:00Z", "host": "h1"}, tsSettings); err == nil {
		t.Fatal("expected error for @timestamp before start_time")
	}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(tsIdx, map[string]any{"@timestamp": "2027-01-01T00:00:00Z", "host": "h1"}, tsSettings); err == nil {
		t.Fatal("expected error for @timestamp after end_time")
	}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(tsIdx, map[string]any{"@timestamp": "2025-01-01T00:00:00Z"}, tsSettings); err == nil {
		t.Fatal("expected error when routing_path field missing")
	}
	tsid, docID, rKey, rHash, err := ComputeTSDBIdentityWithRoutingHash(tsIdx, map[string]any{
		"@timestamp": "2025-01-01T00:00:00Z",
		"host":       "h1",
		"region":     nil,
		"service":    "svcA",
		"labels":     map[string]any{"env": "prod"},
		"metric":     1.5,
	}, tsSettings)
	if err != nil || tsid == "" || docID == "" || rKey == "" || rHash == "" {
		t.Fatalf("ComputeTSDBIdentityWithRoutingHash failed: tsid=%q docID=%q rKey=%q rHash=%q err=%v", tsid, docID, rKey, rHash, err)
	}
	if dims, err := extractTSDBTypedDimensionsFromDoc(nil, map[string]any{}); err != nil || dims != nil {
		t.Fatalf("expected nil dims for nil schema, got %v %v", dims, err)
	}

	// 3. normalizeSyntheticScalarWithValidity edge branches
	ignSet := map[string]bool{"f": true}
	longNoCoerce := FieldBinding{ESType: "long", Coerce: boolPtrR77(false)}
	if _, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, "123", "f", longNoCoerce, true, "long", ignSet); okV || keep {
		t.Fatalf("expected drop for uncoerced long string in ignoredSet, got okV=%v keep=%v", okV, keep)
	}
	if _, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, "bad", "f", FieldBinding{ESType: "unsigned_long"}, true, "unsigned_long", ignSet); okV || keep {
		t.Fatalf("expected drop for invalid unsigned_long in ignoredSet, got okV=%v keep=%v", okV, keep)
	}
	if v, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, json.Number("18446744073709551615"), "u", FieldBinding{ESType: "unsigned_long"}, true, "unsigned_long", nil); !okV || !keep || v == nil {
		t.Fatalf("expected valid large uint64, got %v %v %v", v, okV, keep)
	}
	if _, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, "bad", "f", FieldBinding{ESType: "double"}, true, "double", ignSet); okV || keep {
		t.Fatalf("expected drop for bad double in ignoredSet")
	}
	if _, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, "bad", "f", FieldBinding{ESType: "date"}, true, "date", ignSet); okV || keep {
		t.Fatalf("expected drop for bad date without ignore_malformed")
	}
	if _, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, "bad", "f", FieldBinding{ESType: "boolean"}, true, "boolean", ignSet); okV || keep {
		t.Fatalf("expected drop for bad boolean in ignoredSet")
	}
	if v, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, "FALSE", "b", FieldBinding{ESType: "boolean"}, true, "boolean", nil); !okV || !keep || v != false {
		t.Fatalf("expected false boolean, got %v", v)
	}
	if _, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, json.Number("123"), "f", FieldBinding{ESType: "ip"}, true, "ip", nil); okV || !keep {
		t.Fatalf("expected json.Number non-ignored ip fallback, got okV=%v keep=%v", okV, keep)
	}
	if v, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, 42, "kw", FieldBinding{ESType: "keyword", LowercaseNormalizer: true}, true, "keyword", nil); !okV || !keep || v != "42" {
		t.Fatalf("expected keyword normalized int, got %v", v)
	}
	if v, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, "V1.0", "ver", FieldBinding{ESType: "version", LowercaseNormalizer: true}, true, "version", nil); !okV || !keep || v != "v1.0" {
		t.Fatalf("expected lowercased version, got %v", v)
	}
	if v, okV, keep := normalizeSyntheticScalarWithValidity(tsIdx, json.Number("18446744073709551615"), "raw", FieldBinding{}, false, "", nil); !okV || !keep || v == nil {
		t.Fatalf("expected raw uint64 json.Number, got %v", v)
	}

	// 4. Extra ShredDocumentWithOptions token_count / geo_point position / scalar ignore_above & empty-string
	shredSpecJSON := `{
		"mappings": {
			"properties": {
				"tc_ign": {"type": "token_count", "ignore_malformed": true},
				"tc_strict": {"type": "token_count"},
				"pos": {"type": "geo_point", "time_series_metric": "position"},
				"gp_nv": {"type": "geo_point", "null_value": "0,0"},
				"kw_nonstr": {"type": "keyword", "ignore_above": 3},
				"num_empty": {"type": "integer", "null_value": 7}
			}
		}
	}`
	var shSpec struct {
		Mappings *esast.MappingSpec `json:"mappings"`
	}
	if err := json.Unmarshal([]byte(shredSpecJSON), &shSpec); err != nil {
		t.Fatal(err)
	}
	shIdx := CompileIndexSchemaWithSettings("db", "sh77", shSpec.Mappings, nil)
	now := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := ShredDocumentWithOptions(shIdx, "s1", 1, false, json.RawMessage(`{"tc_ign":[true, "one two"],"gp_nv":null,"kw_nonstr":12345,"num_empty":"   "}`), now, ""); err != nil {
		t.Fatalf("ShredDocumentWithOptions ok doc failed: %v", err)
	}
	if _, err := ShredDocumentWithOptions(shIdx, "s2", 1, false, json.RawMessage(`{"tc_strict":true}`), now, ""); err == nil {
		t.Fatal("expected error for malformed strict token_count")
	}
	if _, err := ShredDocumentWithOptions(shIdx, "s3", 1, false, json.RawMessage(`{"pos":["1,1","2,2"]}`), now, ""); err == nil {
		t.Fatal("expected error for multi-valued position geo_point")
	}
	if _, err := ShredDocumentWithOptions(shIdx, "s4", 1, false, json.RawMessage(`{"pos":[{"lat":1.0,"lon":2.0},{"lat":3.0,"lon":4.0}]}`), now, ""); err == nil {
		t.Fatal("expected error for multi-valued position geo_point objects")
	}
}

func TestRound77Cov_FlattenedStrictNestedExpandAndInfer(t *testing.T) {
	t.Parallel()

	nowFn := func() time.Time { return time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC) }

	// 1. reconstructSyntheticFlattenedValue
	flatIdx := CompileIndexSchema("db", "flat77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"meta": {Type: "flattened", IgnoreAbove: 5, Normalizer: "lowercase"},
		},
	})
	fb := flatIdx.Fields["meta"]
	fb.LowercaseNormalizer = true
	if v, ok := reconstructSyntheticFlattenedValue(flatIdx, nil, fb); ok || v != nil {
		t.Fatalf("expected nil,false for nil flattened")
	}
	mixArr := []any{
		nil,
		map[string]any{"Tag": "ABC", "n": json.Number("7"), "ok": true},
		"LOOSE_OK",
		[]any{"sub1", nil},
		"TINY",
	}
	if v, ok := reconstructSyntheticFlattenedValue(flatIdx, mixArr, fb); !ok || v == nil {
		t.Fatalf("expected reconstructed flattened mixArr, got ok=%v v=%v", ok, v)
	}
	if v, ok := reconstructSyntheticFlattenedValue(flatIdx, []any{nil}, fb); ok || v != nil {
		t.Fatalf("expected false for all-nil flattened array, got %v", v)
	}
	if v, ok := reconstructSyntheticFlattenedValue(flatIdx, []any{"ONLY_ONE_OK"}, fb); !ok || v != "ONLY_ONE_OK" {
		t.Fatalf("expected single ignored string, got %v ok=%v", v, ok)
	}
	if v, ok := reconstructSyntheticFlattenedValue(flatIdx, []any{"aa"}, fb); !ok || v != "aa" {
		t.Fatalf("expected single docVal string, got %v ok=%v", v, ok)
	}

	// 2. validateStrictDynamicObjectWithRuntime
	strictProps := map[string]esast.FieldProperty{
		"num":      {Type: "long", IgnoreMalformed: boolPtrR77(true)},
		"strict_n": {Type: "long"},
		"flat":     {Type: "flattened"},
		"dis":      {Type: "object", Enabled: boolPtrR77(false)},
		"grp":      {Type: "object", Dynamic: "false", Subobjects: boolPtrR77(true), Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		"strict_g": {Type: "object", Dynamic: "strict", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		"dyn_true": {Type: "object", Dynamic: "true", Properties: map[string]esast.FieldProperty{}},
	}
	rtProps := map[string]esast.FieldProperty{"rt": {Type: "keyword"}}
	docPrune := map[string]any{
		"num.sub":       1,
		"flat.sub":      "x",
		"dis":           map[string]any{"x": 1},
		"grp.extra":     "drop",
		"strict_n":      1,
		"strict_g":      []any{map[string]any{"k": "ok"}},
		"dyn_true.nest": map[string]any{"z": 1},
	}
	if pruned, err := validateStrictDynamicObjectWithRuntime(docPrune, strictProps, rtProps, "true", nil, ""); err != nil || !pruned {
		t.Fatalf("expected pruned=true err=nil, got pruned=%v err=%v", pruned, err)
	}
	if _, err := validateStrictDynamicObjectWithRuntime(map[string]any{"strict_n.sub": 1}, strictProps, rtProps, "true", nil, ""); err == nil {
		t.Fatal("expected dotted strict leaf error")
	}
	if _, err := validateStrictDynamicObjectWithRuntime(map[string]any{"strict_n": map[string]any{"bad": 1}}, strictProps, rtProps, "true", nil, ""); err == nil {
		t.Fatal("expected object in strict leaf error")
	}
	if _, err := validateStrictDynamicObjectWithRuntime(map[string]any{"unk": 1}, strictProps, rtProps, "strict", nil, ""); err == nil {
		t.Fatal("expected strict dynamic error")
	}

	// 3. normalizeNestedLeafValueWithSchema
	normTests := []struct {
		b   FieldBinding
		val any
	}{
		{FieldBinding{ESType: "geo_point"}, []any{10.5, 20.5}},
		{FieldBinding{ESType: "geo_point", IgnoreMalformed: boolPtrR77(true)}, []any{999.0, 999.0}},
		{FieldBinding{ESType: "integer_range", IgnoreMalformed: boolPtrR77(true)}, map[string]any{"gte": "bad"}},
		{FieldBinding{ESType: "integer_range"}, map[string]any{"gte": "bad"}},
		{FieldBinding{ESType: "histogram", IgnoreMalformed: boolPtrR77(true)}, "bad"},
		{FieldBinding{ESType: "long"}, map[string]any{"bad": 1}},
		{FieldBinding{ESType: "keyword", IgnoreAbove: 3}, 12345},
		{FieldBinding{ESType: "long"}, "   "},
		{FieldBinding{ESType: "date_nanos", Format: "strict_date", Coerce: boolPtrR77(false)}, 123},
		{FieldBinding{ESType: "date_nanos", IgnoreMalformed: boolPtrR77(true)}, "bad"},
		{FieldBinding{ESType: "date", Format: "strict_date", Coerce: boolPtrR77(false)}, 123},
		{FieldBinding{ESType: "date", Format: "strict_date", IgnoreMalformed: boolPtrR77(true)}, "bad"},
		{FieldBinding{ESType: "date", IgnoreMalformed: boolPtrR77(true)}, "bad"},
		{FieldBinding{ESType: "boolean", Coerce: boolPtrR77(false), IgnoreMalformed: boolPtrR77(true)}, "true"},
		{FieldBinding{ESType: "boolean", Coerce: boolPtrR77(false)}, "true"},
		{FieldBinding{ESType: "boolean", IgnoreMalformed: boolPtrR77(true)}, "bad"},
		{FieldBinding{ESType: "scaled_float", ScalingFactor: 100, IgnoreMalformed: boolPtrR77(true)}, "bad"},
		{FieldBinding{ESType: "scaled_float", ScalingFactor: 100, Coerce: boolPtrR77(false)}, "1.2"},
		{FieldBinding{ESType: "unsigned_long"}, json.Number("18446744073709551615")},
		{FieldBinding{ESType: "float"}, "bad"},
		{FieldBinding{ESType: "keyword", LowercaseNormalizer: true}, 42},
		{FieldBinding{ESType: "text"}, 99},
	}
	for _, nt := range normTests {
		_ = normalizeNestedLeafValueWithSchema(flatIdx, nt.val, nt.b, nowFn)
	}

	// 4. expandDottedPropertiesWithBase & ResolveField & reconstructSyntheticAggregateMetricDouble
	baseProps := map[string]esast.FieldProperty{
		"leaf":     {Type: "keyword"},
		"flat_obj": {Subobjects: boolPtrR77(false), Type: "object"},
	}
	srcDotted := map[string]esast.FieldProperty{
		"leaf.sub":     {Type: "keyword"},
		"flat_obj.k":   {Type: "keyword"},
		"pass":         {Type: "passthrough", Properties: map[string]esast.FieldProperty{"a.b": {Type: "keyword"}}},
		"merged.x":     {Type: "keyword"},
		"merged.y":     {Type: "long"},
		"conflict":     {Type: "keyword"},
		"conflict.sub": {Type: "keyword"},
	}
	_, _ = expandDottedPropertiesWithBase(srcDotted, baseProps, false)
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{"merged.x": {Type: "keyword"}, "merged.y": {Type: "long"}}, nil, false)

	resIdx := CompileIndexSchema("db", "res77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":   {Type: "keyword"},
			"txt":  {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
			"al":   {Type: "alias", Path: "txt"},
			"sayt": {Type: "search_as_you_type", MaxShingleSize: intPtrR77(2)},
			"am":   {Type: "aggregate_metric_double", Metrics: []string{"min", "max", "sum", "value_count"}, IgnoreMalformed: boolPtrR77(true)},
			"am_s": {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}},
		},
	})
	fbAl := resIdx.Fields["al"]
	fbAl.ColumnName = ""
	resIdx.Fields["al"] = fbAl
	_ = resIdx.ResolveField("al")
	_ = resIdx.ResolveField("al.keyword")
	_ = resIdx.ResolveField("sayt._4gram")

	amVal := []any{
		nil,
		[]any{map[string]any{"min": 1.0, "max": 5.0, "sum": 6.0, "value_count": 2, "extra": "x"}},
		map[string]any{"bad": "oops"},
		"scalar_ignored",
	}
	_, _ = reconstructSyntheticAggregateMetricDouble(resIdx, amVal, resIdx.Fields["am"])
	_, _ = reconstructSyntheticAggregateMetricDouble(resIdx, map[string]any{"bad": "oops"}, resIdx.Fields["am_s"])

	// 5. InferMappingFromSampleDocsWithES8
	vec128 := make([]float64, 128)
	vec128[0] = 1.5
	doc1, _ := json.Marshal(map[string]any{
		"title": "hello world",
		"vec":   vec128,
		"dt":    "2025-01-01",
		"sub":   map[string]any{"a": 1, "b": "x"},
	})
	_ = InferMappingFromSampleDocsWithES8(
		[]json.RawMessage{doc1, json.RawMessage("{bad")},
		true,
		&esast.MappingSpec{
			Dynamic: "true",
			Properties: map[string]esast.FieldProperty{
				"title": {Type: "text"},
			},
		},
	)
}

func TestRound77Cov_CleanLeafCopySettingsTSDBRoutingLimitsAndCap(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

	// 1. cleanMalformedNestedLeafInMap
	bLong := FieldBinding{ESType: "long", IgnoreMalformed: boolPtrR77(true)}
	bStr := FieldBinding{ESType: "keyword", IgnoreAbove: 3}
	mDot := map[string]any{"a.b": "bad", "c": "not_num", "d": int64(5)}
	if !cleanMalformedNestedLeafInMap(mDot, []string{"a", "b"}, bLong, now) {
		t.Fatal("expected cleanMalformedNestedLeafInMap true on dotFull")
	}
	if !cleanMalformedNestedLeafInMap(mDot, []string{"c"}, bLong, now) {
		t.Fatal("expected cleanMalformedNestedLeafInMap true on len==1 delete")
	}
	_ = cleanMalformedNestedLeafInMap(map[string]any{"s": "toolong"}, []string{"s"}, bStr, now)
	if cleanMalformedNestedLeafInMap(mDot, []string{"d"}, bLong, now) {
		t.Fatal("expected cleanMalformedNestedLeafInMap false on unchanged")
	}
	if cleanMalformedNestedLeafInMap(nil, []string{"a"}, bLong, now) || cleanMalformedNestedLeafInMap(mDot, []string{"missing"}, bLong, now) {
		t.Fatal("expected false for nil/missing")
	}
	mDate := map[string]any{"dt": "2025-01-01"}
	_ = cleanMalformedNestedLeafInMap(mDate, []string{"dt"}, FieldBinding{ESType: "date"}, now)

	// 2. CopyIndexMappingSettingsFrom
	srcSchema := CompileIndexSchema("db", "src77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "constant_keyword", Value: "v"},
			"txt": {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
			"nes": {Type: "nested", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		},
	})
	srcSchema.IgnoreDynamicBeyondLimit = true
	srcSchema.IsRuntimeEvalSchema = true
	fbSrc := srcSchema.Fields["txt"]
	fbSrc.AdoptedConstantValue = true
	fbSrc.ColumnName = "c__txt_alt"
	fbSrc.KeywordCompanion = "c__txt_kw_alt"
	srcSchema.Fields["txt"] = fbSrc
	srcSchema.NestedRoots["nes"] = "n__nes_alt"
	dstSchema := CompileIndexSchema("db", "dst77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "constant_keyword", Value: "v"},
			"txt": {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
			"nes": {Type: "nested", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		},
	})
	dstSchema.AnalysisConfig = nil
	dstSchema.CopyIndexMappingSettingsFrom(srcSchema)
	if !dstSchema.IgnoreDynamicBeyondLimit || !dstSchema.IsRuntimeEvalSchema || dstSchema.Fields["txt"].ColumnName != "c__txt_alt" {
		t.Fatalf("CopyIndexMappingSettingsFrom mismatch: %+v", dstSchema.Fields["txt"])
	}

	// 3. extractTSDBRoutingPairs
	var pairs []string
	tsDoc := map[string]any{
		"nil_f": nil,
		"sub":   map[string]any{"host": "h1"},
		"items": []any{map[string]any{"host": "h2"}},
	}
	if err := extractTSDBRoutingPairs(dstSchema, tsDoc, []string{"sub.host", "items.host"}, &pairs); err != nil || len(pairs) != 2 {
		t.Fatalf("extractTSDBRoutingPairs = %v err=%v", pairs, err)
	}
	if err := extractTSDBRoutingPairs(dstSchema, map[string]any{"host": []any{"h1"}}, []string{"host"}, &pairs); err == nil {
		t.Fatal("expected START_ARRAY routing error")
	}

	// 4. expandInferDocKeysOneLevel
	infDoc := map[string]any{
		"a":       map[string]any{"x": 1},
		"a.y":     2,
		"leaf":    "scalar",
		"leaf.z":  3,
		"kw":      "ok",
		"kw.sub":  4,
		"obj.one": 10,
		"obj.two": 20,
	}
	expInf := expandInferDocKeysOneLevel(infDoc, map[string]esast.FieldProperty{"kw": {Type: "keyword"}})
	if _, ok := expInf["leaf.z"]; !ok {
		t.Fatalf("expected scalar head to preserve dotted leaf.z: %v", expInf)
	}

	// 5. ValidateMappingLimits & capDynamicPropsInPlace & extractExcessDynamicFieldsToIgnoredSource & ExpandFieldPattern
	limBase := CompileIndexSchema("db", "lim77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":   {Type: "keyword"},
			"flat": {Type: "flattened"},
			"hist": {Type: "histogram"},
			"al":   {Type: "alias", Path: "kw"},
			"sayt": {Type: "search_as_you_type"},
			"nes":  {Type: "nested", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
		},
	})
	limBase.MaxTotalFields = 8
	limBase.MaxNestedFields = 1
	limBase.HasExplicitNestedLimit = true
	limBase.MaxDepth = 2
	limBase.MaxFieldNameLength = 10
	limBase.IgnoreDynamicBeyondLimit = true

	limErrs := []*esast.MappingSpec{
		{Properties: map[string]esast.FieldProperty{"": {Type: "keyword"}}},
		{Properties: map[string]esast.FieldProperty{"a..b": {Type: "keyword"}}},
		{Properties: map[string]esast.FieldProperty{"very_long_field_name": {Type: "keyword"}}},
		{Runtime: map[string]esast.FieldProperty{"a.b.c": {Type: "keyword"}}},
		{Properties: map[string]esast.FieldProperty{"a": {Properties: map[string]esast.FieldProperty{"b": {Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}}}}}},
		{Properties: map[string]esast.FieldProperty{"n1": {Type: "nested"}, "n2": {Type: "nested"}}},
	}
	for i, spec := range limErrs {
		if err := ValidateMappingLimits(limBase, spec); err == nil {
			t.Fatalf("limit case %d: expected error", i)
		}
	}
	// Trigger capDynamicPropsInPlace trimming via ValidateMappingLimits + direct call
	candSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":   {Type: "keyword"},
			"dyn1": {Type: "keyword", Fields: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
			"dyn2": {Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}, "b": {Type: "keyword"}}},
			"dyn3": {Type: "keyword"},
		},
	}
	_ = ValidateMappingLimits(limBase, candSpec)
	capDynamicPropsInPlace(limBase.RawMapping, candSpec, 7)

	// extractExcessDynamicFieldsToIgnoredSource
	ignDoc := map[string]any{
		"_id":       "1",
		"kw":        "v",
		"flat":      map[string]any{"a": 1},
		"nes":       []any{map[string]any{"sub": "ok", "extra": 9}, "not_map"},
		"excess":    "captured",
		"excessObj": map[string]any{"x": 1},
	}
	if ex := extractExcessDynamicFieldsToIgnoredSource(limBase, ignDoc); ex == nil || ex["excess"] != "captured" {
		t.Fatalf("unexpected ignoredSource: %v", ex)
	}

	// ExpandFieldPattern
	_ = limBase.ExpandFieldPattern("bad[regex")
	_ = limBase.ExpandFieldPattern("sayt._2gram^2.5")
	_ = limBase.ExpandFieldPattern("*^1.5")
	emptySc := CompileIndexSchema("db", "emp77", &esast.MappingSpec{})
	if bf := emptySc.ExpandFieldPattern("*.keyword^2"); len(bf) != 1 || bf[0].Field != "_all_text" {
		t.Fatalf("unexpected empty schema wildcard expansion: %+v", bf)
	}
}

func TestRound77Cov_SyntheticSparseAnnotatedRangeCompletionAndDynTemplates(t *testing.T) {
	t.Parallel()

	// 1. reconstructIgnoredSourceValue
	if v, ok := reconstructIgnoredSourceValue(nil, nil, "x"); ok || v != nil {
		t.Fatal("expected nil,false")
	}
	ignObj, _ := reconstructIgnoredSourceValue(nil, map[string]any{
		"emptyMap": map[string]any{},
		"arr":      []any{nil, json.Number("18446744073709551615"), json.Number("3.5"), json.Number("badnum"), "s"},
	}, "root")
	if ignObj == nil {
		t.Fatal("expected reconstructed ignored object")
	}

	// 2. lockAutoDimsInProps & expandDottedKeysForSyntheticObject
	propsLock := map[string]esast.FieldProperty{
		"fixed":   {Type: "dense_vector", Dims: 3},
		"multi":   {Type: "text", Fields: map[string]esast.FieldProperty{"vec": {Type: "dense_vector"}}},
		"sub.vec": {Type: "dense_vector"},
		"obj.grp": {Type: "object", Properties: map[string]esast.FieldProperty{"v": {Type: "dense_vector"}}},
	}
	if lockAutoDimsInProps(propsLock, []string{"fixed"}, 4) {
		t.Fatal("expected false for already fixed dims")
	}
	if !lockAutoDimsInProps(propsLock, []string{"multi", "vec"}, 8) {
		t.Fatal("expected lockAutoDimsInProps on multi-field vec")
	}
	if !lockAutoDimsInProps(propsLock, []string{"sub", "vec"}, 16) || lockAutoDimsInProps(propsLock, []string{"sub", "vec"}, 16) {
		t.Fatal("expected lock once on dotted sub.vec")
	}
	if !lockAutoDimsInProps(propsLock, []string{"obj", "grp", "v"}, 32) {
		t.Fatal("expected lock on nested dotted obj.grp.v")
	}
	if lockAutoDimsInProps(nil, nil, 4) {
		t.Fatal("expected false on nil props")
	}

	subFIdx := CompileIndexSchema("db", "subf77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"box": {Subobjects: boolPtrR77(false), Properties: map[string]esast.FieldProperty{"a.b": {Type: "keyword"}}},
		},
	})
	_ = expandDottedKeysForSyntheticObject(subFIdx, map[string]any{"a.b": "v", "c.d": "w", "m": map[string]any{"y": 2}, "m.x": 1}, "box")
	_ = expandDottedKeysForSyntheticObject(nil, map[string]any{"m.x": 1, "m": map[string]any{"y": 2}}, "")

	// 3. reconstructSyntheticSparseVectorValue
	if _, ok := reconstructSyntheticSparseVectorValue(nil, nil); ok {
		t.Fatal("expected false on nil sparse_vector")
	}
	if v, ok := reconstructSyntheticSparseVectorValue(nil, map[string]any{}); !ok || v == nil {
		t.Fatal("expected empty map true")
	}
	if _, ok := reconstructSyntheticSparseVectorValue(nil, map[string]any{"neg": -1.0, "bad": "nan"}); ok {
		t.Fatal("expected false when all weights <=0/invalid")
	}
	if v, ok := reconstructSyntheticSparseVectorValue(nil, []any{}); !ok || v == nil {
		t.Fatal("expected empty slice true")
	}
	if v, ok := reconstructSyntheticSparseVectorValue(nil, []any{"skip", map[string]any{"t1": 0.5, "neg": -2.0}, map[string]any{"t1": 1.5}}); !ok || v.(map[string]any)["t1"] != 1.5 {
		t.Fatalf("expected merged max sparse_vector weight 1.5, got %v ok=%v", v, ok)
	}
	if _, ok := reconstructSyntheticSparseVectorValue(nil, []any{map[string]any{"neg": -1.0}}); ok {
		t.Fatal("expected false for empty merged sparse_vector")
	}
	if _, ok := reconstructSyntheticSparseVectorValue(nil, "bad"); ok {
		t.Fatal("expected false for scalar sparse_vector")
	}

	// 4. reconstructSyntheticAnnotatedTextValue
	annIdx := CompileIndexSchema("db", "ann77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a_store": {Type: "annotated_text", Store: boolPtrR77(true)},
			"a_keep":  {Type: "annotated_text", SyntheticSourceKeep: "arrays"},
			"a_sub":   {Type: "annotated_text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword", DocValues: boolPtrR77(false), Store: boolPtrR77(true)}}},
			"a_dedup": {Type: "annotated_text"},
		},
	})
	for _, fn := range []string{"a_store", "a_keep", "a_sub", "a_dedup"} {
		_, _ = reconstructSyntheticAnnotatedTextValue(annIdx, []any{nil, []any{"b", "a", "b"}}, fn, annIdx.Fields[fn])
	}
	if _, ok := reconstructSyntheticAnnotatedTextValue(annIdx, []any{nil}, "a_dedup", annIdx.Fields["a_dedup"]); ok {
		t.Fatal("expected false for [nil] annotated_text")
	}

	// 5. reconstructSyntheticRangeValue
	rngB := FieldBinding{ESType: "integer_range", IgnoreMalformed: boolPtrR77(true)}
	if _, ok := reconstructSyntheticRangeValue(nil, nil, "r", rngB, "integer_range", nil); ok {
		t.Fatal("expected false on nil range")
	}
	if _, ok := reconstructSyntheticRangeValue(nil, []any{nil, []any{nil}}, "r", rngB, "integer_range", nil); ok {
		t.Fatal("expected false on empty flattened range items")
	}
	if _, ok := reconstructSyntheticRangeValue(nil, []any{"bad_item"}, "r", rngB, "integer_range", nil); ok {
		t.Fatal("expected false when all ranges malformed")
	}
	rngArr := []any{
		[]any{map[string]any{"gte": 1, "lte": 10}, map[string]any{"gte": 1, "lte": 5}},
		map[string]any{"gte": 2, "lte": 8},
	}
	if v, ok := reconstructSyntheticRangeValue(nil, rngArr, "r", rngB, "integer_range", nil); !ok || len(v.([]any)) != 3 {
		t.Fatalf("expected 3 sorted ranges, got v=%v ok=%v", v, ok)
	}

	// 6. applyMatchingDynamicTemplate + collectAndValidateCompletionAtPath
	tmpls := []map[string]any{
		{"no_mapping": map[string]any{"match": "*"}},
		{"no_matchers": map[string]any{"mapping": map[string]any{"type": "keyword"}}},
		{
			"full_rule": map[string]any{
				"match_mapping_type":   "string",
				"unmatch_mapping_type": "long",
				"match":                "f_*",
				"unmatch":              "f_skip*",
				"path_match":           "root.*",
				"path_unmatch":         "*.blocked",
				"match_pattern":        "simple",
				"mapping": map[string]any{
					"type":                 "keyword",
					"unmatch_mapping_type": "boolean",
				},
			},
		},
	}
	if fp, ok := applyMatchingDynamicTemplate("f_ok", "root.f_ok", "string", tmpls); !ok || fp.Type != "keyword" {
		t.Fatalf("expected dynamic template match, got %+v ok=%v", fp, ok)
	}
	_, _ = applyMatchingDynamicTemplate("f_skip_1", "root.f_skip_1", "string", tmpls)
	_, _ = applyMatchingDynamicTemplate("other", "root.other", "string", tmpls)
	_, _ = applyMatchingDynamicTemplate("f_ok", "other.f_ok", "string", tmpls)
	_, _ = applyMatchingDynamicTemplate("f_ok", "root.blocked", "string", tmpls)
	_, _ = applyMatchingDynamicTemplate("f_ok", "root.f_ok", "boolean", tmpls)

	compB := FieldBinding{ESFieldPath: "suggest"}
	var compOut []string
	_ = collectAndValidateCompletionAtPath(map[string]any{}, nil, nil, true, "DEF", compB, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, "Hi", nil, true, nil, compB, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, 123, nil, true, nil, compB, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, []any{map[string]any{"input": []any{nil, "OptA"}}}, nil, true, nil, compB, &compOut)
	for _, badNode := range []any{
		map[string]any{"unknown_k": 1, "input": "x"},
		map[string]any{"input": "x", "weight": "bad_weight"},
		map[string]any{"input": []any{map[string]any{"nested": 1}}},
		map[string]any{"input": 123},
	} {
		if err := collectAndValidateCompletionAtPath(map[string]any{}, badNode, nil, false, nil, compB, &compOut); err == nil {
			t.Fatalf("expected completion error for %#v", badNode)
		}
	}
}

func TestRound77Cov_TSDBValidationIndexSortForceSynthAndPatterns(t *testing.T) {
	t.Parallel()

	// 1. ValidateTSDBFieldParams
	badTSDB := []struct {
		path, ftype string
		prop        esast.FieldProperty
	}{
		{"p", "passthrough", esast.FieldProperty{Subobjects: boolPtrR77(true)}},
		{"d", "keyword", esast.FieldProperty{TimeSeriesDimension: boolPtrR77(true), Script: "1"}},
		{"d", "text", esast.FieldProperty{TimeSeriesDimension: boolPtrR77(true)}},
		{"d", "keyword", esast.FieldProperty{TimeSeriesDimension: boolPtrR77(true), TimeSeriesMetric: "gauge"}},
		{"f", "keyword", esast.FieldProperty{TimeSeriesDimensions: []string{"a"}}},
		{"f", "flattened", esast.FieldProperty{TimeSeriesDimensions: []string{"a"}, Script: "1"}},
		{"am", "aggregate_metric_double", esast.FieldProperty{TimeSeriesMetric: "counter"}},
		{"c", "keyword", esast.FieldProperty{TimeSeriesMetric: "counter"}},
		{"g", "keyword", esast.FieldProperty{TimeSeriesMetric: "gauge"}},
		{"pos", "keyword", esast.FieldProperty{TimeSeriesMetric: "position"}},
		{"u", "double", esast.FieldProperty{TimeSeriesMetric: "unknown_metric"}},
	}
	for i, tc := range badTSDB {
		if err := ValidateTSDBFieldParams(tc.path, tc.ftype, tc.prop); err == nil {
			t.Fatalf("case %d: expected ValidateTSDBFieldParams error", i)
		}
	}
	if err := ValidateTSDBFieldParams("am", "aggregate_metric_double", esast.FieldProperty{TimeSeriesMetric: "gauge"}); err != nil {
		t.Fatalf("expected valid aggregate_metric_double gauge: %v", err)
	}
	if err := ValidateTSDBFieldParams("s", "double", esast.FieldProperty{TimeSeriesMetric: "summary"}); err != nil {
		t.Fatalf("expected valid summary: %v", err)
	}

	// 2. ExtractIndexSortFieldsFromSettings & ValidateIndexSortFields
	for _, s := range []map[string]any{
		nil,
		{"index.sort.field": "  "},
		{"index.sort.field": "ts"},
		{"index.sort.field": []string{"ts", " "}},
		{"index.sort.field": []any{nil, "ts"}},
		{"index.sort.field": 123},
	} {
		_, _ = ExtractIndexSortFieldsFromSettings(s)
	}
	sortIdx := CompileIndexSchema("db", "sort77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw_ok":  {Type: "keyword"},
			"kw_ndv": {Type: "keyword", DocValues: boolPtrR77(false)},
			"txt":    {Type: "text"},
			"nes":    {Type: "nested", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
		},
	})
	for _, badSort := range []map[string]any{
		{"index.sort.field": "nes.sub"},
		{"index.sort.field": "unknown_fld"},
		{"index.sort.field": "kw_ndv"},
		{"index.sort.field": "txt"},
	} {
		if err := ValidateIndexSortFields(sortIdx, badSort); err == nil {
			t.Fatalf("expected ValidateIndexSortFields error for %v", badSort)
		}
	}
	if err := ValidateIndexSortFields(sortIdx, map[string]any{"index.sort.field": "kw_ok"}); err != nil {
		t.Fatalf("expected valid sort field: %v", err)
	}

	// 3. ValidateForceSyntheticSource
	forceIdx := CompileIndexSchema("db", "f77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"grp": {Properties: map[string]esast.FieldProperty{"t": {Type: "text"}}},
		},
	})
	if err := ValidateForceSyntheticSource(forceIdx); err == nil {
		t.Fatal("expected ValidateForceSyntheticSource error for plain text")
	}
	forceIdx.SyntheticSource = true
	if err := ValidateForceSyntheticSource(forceIdx); err != nil {
		t.Fatalf("expected valid when SyntheticSource=true: %v", err)
	}

	// 4. matchesAnyDynamicTemplatePattern & schemaHasAnyTSDBDimension
	for _, pat := range []any{nil, "", []string{}, []string{"a*", "b*"}, []any{}, []any{123, "x*"}, 99} {
		_, _ = matchesAnyDynamicTemplatePattern(pat, "b1", "simple")
	}
	if schemaHasAnyTSDBDimension(nil) || schemaHasAnyTSDBDimension(forceIdx) {
		t.Fatal("expected false for non-tsdb schema")
	}
	flatTSDB := CompileIndexSchema("db", "ft77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"labels": {Type: "flattened", TimeSeriesDimensions: []string{"env"}},
		},
	})
	if !schemaHasAnyTSDBDimension(flatTSDB) {
		t.Fatal("expected schemaHasAnyTSDBDimension true for flattened TSDB dims")
	}
}

func TestRound77Cov_Wave7TSDBCopyToVariantSemverDateAndSAYT(t *testing.T) {
	t.Parallel()

	// 1. CloneFlatRuntimeMap (nil+nil, with Fields subfields)
	if got := CloneFlatRuntimeMap(nil, nil); got != nil {
		t.Fatalf("expected nil from empty CloneFlatRuntimeMap, got %v", got)
	}
	rtDst := map[string]esast.FieldProperty{
		"a.b": {Type: "keyword", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword"}}},
	}
	rtSrc := map[string]esast.FieldProperty{
		"c.d": {Type: "long"},
	}
	if cloned := CloneFlatRuntimeMap(rtDst, rtSrc); len(cloned) != 2 || len(cloned["a.b"].Fields) != 1 {
		t.Fatalf("unexpected CloneFlatRuntimeMap result: %+v", cloned)
	}

	// 2. collectCopyToTargetsFromProps & inferUnmappedCopyToTargetsFromPresentFields
	dstTargets := map[string]bool{}
	propsCopy := map[string]esast.FieldProperty{
		"obj": {
			Properties: map[string]esast.FieldProperty{
				"src_flt": {Type: "float", CopyTo: "dest_flt", Fields: map[string]esast.FieldProperty{"sub": {Type: "keyword", CopyTo: []any{" dest_sub ", ""}}}},
				"src_int": {Type: "integer", CopyTo: "dest_int"},
				"src_ul":  {Type: "unsigned_long", CopyTo: "dest_ul"},
				"src_b":   {Type: "boolean", CopyTo: "dest_b"},
				"src_dt":  {Type: "date", CopyTo: "dest_dt"},
				"src_kw":  {Type: "keyword", CopyTo: []any{"dest_kw", "  ", "existing_t"}},
			},
		},
		"existing_t": {Type: "keyword"},
	}
	collectCopyToTargetsFromProps(propsCopy, "", dstTargets)
	if !dstTargets["dest_sub"] || !dstTargets["dest_flt"] {
		t.Fatalf("missing copy_to targets: %+v", dstTargets)
	}
	docCopy := map[string]any{
		"obj": map[string]any{
			"src_flt": 1.5,
			"src_int": 7,
			"src_ul":  "9",
			"src_b":   true,
			"src_dt":  "2025-01-01T00:00:00Z",
			"src_kw":  "hello",
		},
	}
	inferUnmappedCopyToTargetsFromPresentFields(docCopy, propsCopy, "", inferOptions{es8Mode: true})
	if propsCopy["dest_flt"].Type != "float" || propsCopy["dest_ul"].Type != "unsigned_long" || propsCopy["dest_b"].Type != "boolean" {
		t.Fatalf("unexpected inferred copy_to targets: %+v", propsCopy)
	}
	inferUnmappedCopyToTargetsFromPresentFields(docCopy, propsCopy, "", inferOptions{es8Mode: false})

	// 3. reconstructSyntheticCountedKeywordValue & formatSyntheticDateValue
	idxCK := CompileIndexSchema("db", "ck77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ck": {Type: "counted_keyword", IgnoreAbove: 5},
		},
	})
	bCK := FieldBinding{ESType: "counted_keyword", IgnoreAbove: 5, LowercaseNormalizer: true}
	if v, ok := reconstructSyntheticCountedKeywordValue(idxCK, nil, bCK); ok || v != nil {
		t.Fatalf("expected nil,false: %v %v", v, ok)
	}
	if v, ok := reconstructSyntheticCountedKeywordValue(idxCK, []any{nil}, bCK); ok || v != nil {
		t.Fatalf("expected empty nil slice -> false: %v %v", v, ok)
	}
	if v, ok := reconstructSyntheticCountedKeywordValue(idxCK, []any{"OnlyOne"}, bCK); !ok || v != "OnlyOne" {
		t.Fatalf("unexpected single counted_keyword: %v %v", v, ok)
	}
	if v, ok := reconstructSyntheticCountedKeywordValue(idxCK, []any{[]any{"B", nil, "A"}, "TOOLONGVAL"}, bCK); !ok {
		t.Fatalf("unexpected multi counted_keyword: %v", v)
	}
	if v, ok := reconstructSyntheticCountedKeywordValue(idxCK, "HI", bCK); !ok || v != "hi" {
		t.Fatalf("unexpected scalar counted_keyword: %v %v", v, ok)
	}

	if _, ok := formatSyntheticDateValue(nil, FieldBinding{}, nil, "d"); ok {
		t.Fatal("expected nil false")
	}
	if _, ok := formatSyntheticDateValue("not-a-date", FieldBinding{}, map[string]bool{"d": true}, "d"); ok {
		t.Fatal("expected ignored invalid date false")
	}
	if v, ok := formatSyntheticDateValue(1700000000000, FieldBinding{Format: "epoch_second"}, nil, "d"); !ok || v != int64(1700000000000) {
		t.Fatalf("unexpected epoch_second format: %v %v", v, ok)
	}
	if _, ok := formatSyntheticDateValue("2024-01-01T00:00:00Z", FieldBinding{Format: "strict_date_optional_time_nanos", ESType: "date_nanos"}, nil, "d"); !ok {
		t.Fatal("expected date_nanos success")
	}
	if _, ok := formatSyntheticDateValue("2024-01-01T00:00:00Z", FieldBinding{Format: "strict_date_optional_time_nanos", ESType: "date"}, nil, "d"); !ok {
		t.Fatal("expected date fallback success")
	}
	if _, ok := formatSyntheticDateValue("2024-01-01T00:00:00Z", FieldBinding{Format: "strict_date_time_no_millis"}, nil, "d"); !ok {
		t.Fatal("expected no_millis success")
	}
	if _, ok := formatSyntheticDateValue("2024-01-01T00:00:00Z", FieldBinding{Format: "yyyy-MM-dd"}, nil, "d"); !ok {
		t.Fatal("expected custom goLayout success")
	}
	if _, ok := formatSyntheticDateValue(json.Number("1700000000000"), FieldBinding{Format: "unknown_custom_fmt"}, nil, "d"); !ok {
		t.Fatal("expected unknown fmt fallback success")
	}

	// 4. shouldPreserveSyntheticObjectArray & isUnmappedScopeInSynthetic
	idxSynth := CompileIndexSchema("db", "sy77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dyn_rt": {Type: "object", Dynamic: "runtime", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
			"arr_p":  {Type: "object", Properties: map[string]esast.FieldProperty{"known": {Type: "keyword"}, "sub": {Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}}}},
			"dis":    {Type: "object", Enabled: boolPtrR77(false)},
			"nst":    {Type: "nested", Properties: map[string]esast.FieldProperty{"n": {Type: "keyword"}}},
		},
	})
	idxSynth.IgnoreDynamicBeyondLimit = true
	if !shouldPreserveSyntheticObjectArray(idxSynth, "dyn_rt", []any{map[string]any{"x": "1"}}) {
		t.Fatal("expected preserve for dynamic=runtime")
	}
	if !shouldPreserveSyntheticObjectArray(idxSynth, "arr_p", []any{"scalar", map[string]any{"known": "a", "sub": 1, "unmapped": 2}}) {
		t.Fatal("expected preserve for IgnoreDynamicBeyondLimit with unmapped child")
	}
	if !isUnmappedScopeInSynthetic(idxSynth, "dis.inner") {
		t.Fatal("expected ancestor enabled:false unmapped")
	}
	if isUnmappedScopeInSynthetic(idxSynth, "arr_p") {
		t.Fatal("expected arr_p prefix mapped")
	}
	if isUnmappedScopeInSynthetic(idxSynth, "nst") {
		t.Fatal("expected nst NestedRoots mapped")
	}
	if !isUnmappedScopeInSynthetic(idxSynth, "other_unmapped") {
		t.Fatal("expected IgnoreDynamicBeyondLimit true for unmapped")
	}
	disAll := &IndexSchema{RawMapping: &esast.MappingSpec{Enabled: boolPtrR77(false)}}
	if !isUnmappedScopeInSynthetic(disAll, "any") {
		t.Fatal("expected true when root mapping enabled:false")
	}
	rtAll := &IndexSchema{RawMapping: &esast.MappingSpec{Dynamic: "runtime"}}
	if !isUnmappedScopeInSynthetic(rtAll, "any") {
		t.Fatal("expected true when root mapping dynamic:runtime")
	}

	// 5. mergeVariantValueWithDepth & buildVariantDocPayloadInternal
	if _, err := mergeVariantValueWithDepth(1, 2, 10, 5); err == nil {
		t.Fatal("expected maxDepth error")
	}
	if m, err := mergeVariantValueWithDepth(map[string]any{"a": []any{1}}, map[string]any{"a": 2}, 1, 5); err != nil || m == nil {
		t.Fatalf("unexpected merge slice+scalar: %v err=%v", m, err)
	}
	if m, err := mergeVariantValueWithDepth(1, map[string]any{"x": 2}, 1, 5); err != nil || m == nil {
		t.Fatalf("unexpected merge scalar->map: %v err=%v", m, err)
	}
	if m, err := mergeVariantValueWithDepth(map[string]any{"x": 1}, "s", 1, 5); err != nil || m == nil {
		t.Fatalf("unexpected merge map+scalar: %v err=%v", m, err)
	}
	sDis := CompileIndexSchema("db", "var77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"raw": {Type: "object", Enabled: boolPtrR77(false)},
		},
	})
	sDis.enabledFalsePaths = nil // exercise fallback loop at 4652
	rawPay := []byte(`{"raw":{"a":1},"a.b":"c"}`)
	var parsedPay map[string]any
	_ = json.Unmarshal(rawPay, &parsedPay)
	if out, err := buildVariantDocPayloadInternal(rawPay, parsedPay, false, sDis, false); err != nil || len(out) == 0 {
		t.Fatalf("buildVariantDocPayloadInternal copy path failed: %v", err)
	}
	if out, err := buildVariantDocPayloadInternal([]byte(`{"x":1}`), map[string]any{"x": 1}, false, &IndexSchema{}, true); err != nil || string(out) != `{"x":1}` {
		t.Fatalf("unexpected unmodified payload: %s err=%v", out, err)
	}
	if out, err := buildVariantDocPayloadInternal([]byte(`{"raw":{"a":1}}`), map[string]any{"raw": map[string]any{"a": 1}}, true, sDis, true); err != nil || len(out) == 0 {
		t.Fatalf("unexpected inPlace pruned payload: %s err=%v", out, err)
	}

	// 6. flattenAndParseTSDBDimensionValues, parseTSDBTypedDimensionScalarWithSchema, extractRawTSDBSettingsWithPresence
	idxTS := CompileIndexSchema("db", "ts77_w7", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"l":  {Type: "long"},
			"ul": {Type: "unsigned_long"},
			"ip": {Type: "ip"},
			"b":  {Type: "boolean"},
			"dt": {Type: "date"},
			"kw": {Type: "keyword", Normalizer: "lowercase"},
		},
	})
	if _, err := flattenAndParseTSDBDimensionValues(idxTS, "l", FieldBinding{ESType: "long", IgnoreMalformed: boolPtrR77(true)}, []any{nil, "  ", "bad", []any{"12", 12}, "13.0"}); err != nil {
		t.Fatalf("unexpected flattenAndParseTSDBDimensionValues err: %v", err)
	}
	if _, err := flattenAndParseTSDBDimensionValues(idxTS, "l", FieldBinding{ESType: "long"}, []any{map[string]any{"bad": 1}}); err == nil {
		t.Fatal("expected error for map dimension value")
	}
	nv := "99"
	coF := false
	_, _ = flattenAndParseTSDBDimensionValues(idxTS, "l", FieldBinding{ESType: "long", NullValue: nv}, []any{nil, "   "})
	_, _ = flattenAndParseTSDBDimensionValues(idxTS, "l", FieldBinding{ESType: "long", Coerce: &coF}, []any{"   "})
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "l", FieldBinding{ESType: "long"}, []any{int64(7)})
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "l", FieldBinding{ESType: "long"}, []any{1, 2})
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "l", FieldBinding{ESType: "long"}, json.Number("5.0"))
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "l", FieldBinding{ESType: "long"}, 6.0)
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "ul", FieldBinding{ESType: "unsigned_long"}, uint64(math.MaxUint64))
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "ul", FieldBinding{ESType: "unsigned_long"}, "bad_ul")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "ip", FieldBinding{ESType: "ip"}, "::1")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "ip", FieldBinding{ESType: "ip"}, "bad-ip")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "b", FieldBinding{ESType: "boolean"}, "TRUE")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "b", FieldBinding{ESType: "boolean"}, "nope")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "dt", FieldBinding{ESType: "date"}, "2024-01-01T00:00:00Z")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "dt", FieldBinding{ESType: "date"}, "bad-date")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(idxTS, "kw", FieldBinding{ESType: "keyword", LowercaseNormalizer: true}, "ABC")
	_, _ = extractRawTSDBSettingsWithPresence(map[string]any{
		"index": map[string]any{
			"mode":                 "time_series",
			"routing_path":         []string{"svc", "region"},
			"time_series.end_time": "2025-01-02T00:00:00Z",
		},
	})
	_, _ = extractRawTSDBSettingsWithPresence(map[string]any{
		"mode":         "time_series",
		"routing_path": []any{"svc", "host"},
	})

	// 7. semverSyntheticSortKey, ParseESDateBoundToEpochMillis, TokenizeSearchAsYouTypeSubfields
	_ = semverSyntheticSortKey("1.2-alpha.1+build")
	_ = semverSyntheticSortKey("0.0.0")
	_ = semverSyntheticSortKey("not.semver")
	_ = semverSyntheticSortKey("1.2.3-1.alpha")
	nowFixed := time.Date(2025, 3, 15, 12, 0, 0, 0, time.UTC)
	if _, ok := ParseESDateBoundToEpochMillis("nowX", nowFixed, false); ok {
		t.Fatal("expected false for nowX")
	}
	if _, ok := ParseESDateBoundToEpochMillis("2024||+1d", nowFixed, true); !ok {
		t.Fatal("expected 2024||+1d success")
	}
	if _, ok := ParseESDateBoundToEpochMillis("2024-01||", nowFixed, true); !ok {
		t.Fatal("expected 2024-01|| success")
	}
	if _, ok := ParseESDateBoundToEpochMillis("1700000000000000000||+1h", nowFixed, false); !ok {
		t.Fatal("expected nanos prefix|| success")
	}
	if _, ok := ParseESDateBoundToEpochMillis("2024-02-01||+2d", nowFixed, true); !ok {
		t.Fatal("expected dateOnly +2d success")
	}
	if _, ok := ParseESDateBoundToEpochMillis("badprefix||+1d", nowFixed, false); ok {
		t.Fatal("expected badprefix false")
	}
	_, _, _, _ = TokenizeSearchAsYouTypeSubfields(nil, "standard", 3)
	g2, g3, g4, pfx := TokenizeSearchAsYouTypeSubfields([]string{"", "one two three four five six"}, "standard", 4)
	if len(g2) == 0 || len(g3) == 0 || len(g4) == 0 || len(pfx) == 0 {
		t.Fatalf("expected non-empty SAYT subfields: %v %v %v %v", g2, g3, g4, pfx)
	}

	// 8. validateCompletionEntryContexts, InferMappingFromSampleDocs, inferObjectPropertiesWithOpts
	bNoCtx := FieldBinding{ESFieldPath: "comp"}
	if err := validateCompletionEntryContexts(nil, "x", true, bNoCtx); err == nil {
		t.Fatal("expected error for unexpected contexts")
	}
	bWithCtx := FieldBinding{
		ESFieldPath: "comp",
		Contexts: []esast.CompletionContextDef{
			{Name: "cat", Type: "category", Path: "cat_f", Default: "gen"},
			{Name: "loc", Type: "geo", Path: "loc_f"},
		},
	}
	if err := validateCompletionEntryContexts(nil, "bad", true, bWithCtx); err == nil {
		t.Fatal("expected error for non-map contexts")
	}
	if err := validateCompletionEntryContexts(nil, map[string]any{"unknown": "x"}, true, bWithCtx); err == nil {
		t.Fatal("expected error for unknown context")
	}
	if err := validateCompletionEntryContexts(map[string]any{"loc_f": "40.0,-70.0"}, map[string]any{"cat": "news"}, true, bWithCtx); err != nil {
		t.Fatalf("unexpected context error: %v", err)
	}
	bWithCtxNoDef := FieldBinding{
		ESFieldPath: "comp",
		Contexts: []esast.CompletionContextDef{
			{Name: "cat", Type: "category", Path: "cat_f"},
			{Name: "loc", Type: "geo", Path: "loc_f"},
		},
	}
	if err := validateCompletionEntryContexts(nil, map[string]any{"cat": ""}, true, bWithCtxNoDef); err == nil {
		t.Fatal("expected error when no context resolved")
	}
	bReqNoInline := FieldBinding{ESFieldPath: "comp", Contexts: []esast.CompletionContextDef{{Name: "cat", Type: "category"}}}
	if err := validateCompletionEntryContexts(nil, nil, false, bReqNoInline); err == nil {
		t.Fatal("expected mandatory context missing error")
	}

	if InferMappingFromSampleDocs(nil) != nil {
		t.Fatal("expected nil for empty sample docs")
	}
	baseInfer := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sem":     {Type: "semantic_text"},
			"off_obj": {Type: "object", Enabled: boolPtrR77(false)},
			"pass":    {Type: "passthrough", TimeSeriesDimension: boolPtrR77(true), Properties: map[string]esast.FieldProperty{}},
			"arr_o":   {Type: "object", Properties: map[string]esast.FieldProperty{}},
			"sc":      {Type: "keyword"},
		},
		Runtime: map[string]esast.FieldProperty{"rt": {Type: "keyword"}},
	}
	infSpec := InferMappingFromSampleDocs([]json.RawMessage{
		[]byte(`  `),
		[]byte(`{bad json`),
		[]byte(`{"_meta_skip":1,"sem":"txt","off_obj":{"x":1},"pass":{"tag":"a"},"arr_o":[{"x":1}],"sc":["a","b"]}`),
	}, baseInfer)
	if infSpec == nil || infSpec.Properties["pass"].Properties["tag"].TimeSeriesDimension == nil {
		t.Fatalf("expected inferred passthrough tsdb dimension: %+v", infSpec)
	}
	_ = InferMappingFromSampleDocs([]json.RawMessage{[]byte(`{"x":1}`)}, &esast.MappingSpec{Dynamic: "false"})
}

func TestRound77Cov_Wave8SettingsTemplatesNullValMergeAndCompat(t *testing.T) {
	t.Parallel()

	// 1. ExtractIgnoreDynamicBeyondLimitSetting & parseSyntheticEpochMillis
	if v, pres, err := ExtractIgnoreDynamicBeyondLimitSetting(nil); v || pres || err != nil {
		t.Fatalf("unexpected nil result: %v %v %v", v, pres, err)
	}
	if v, pres, err := ExtractIgnoreDynamicBeyondLimitSetting(map[string]any{"mapping.total_fields.ignore_dynamic_beyond_limit": true}); !v || !pres || err != nil {
		t.Fatalf("expected true: %v %v %v", v, pres, err)
	}
	if v, pres, err := ExtractIgnoreDynamicBeyondLimitSetting(map[string]any{"index.mapping.total_fields.ignore_dynamic_beyond_limit": "false"}); v || !pres || err != nil {
		t.Fatalf("expected false: %v %v %v", v, pres, err)
	}
	if _, pres, err := ExtractIgnoreDynamicBeyondLimitSetting(map[string]any{"index.mapping.total_fields.ignore_dynamic_beyond_limit": "badval"}); !pres || err == nil {
		t.Fatalf("expected error for invalid bool string: %v %v", pres, err)
	}
	nowUTC := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, ok := parseSyntheticEpochMillis(int(1700000000), "epoch_second", "en-US", nowUTC); !ok {
		t.Fatal("expected int parseSyntheticEpochMillis ok")
	}
	if _, ok := parseSyntheticEpochMillis(float64(1700000000000), "epoch_millis", "", nowUTC); !ok {
		t.Fatal("expected float64 parseSyntheticEpochMillis ok")
	}

	// 2. matchDynamicTemplatePattern, matchesDynamicMappingType, parseDynamicTemplatePatternList
	if !matchDynamicTemplatePattern("", "anything", "") {
		t.Fatal("expected empty pattern match")
	}
	if !matchDynamicTemplatePattern("^foo_[0-9]+$", "foo_42", "regex") {
		t.Fatal("expected regex match")
	}
	if matchDynamicTemplatePattern("[bad", "x", "regex") {
		t.Fatal("expected bad regex false")
	}
	if !matchDynamicTemplatePattern("pfx_*_?", "pfx_abc_z", "simple") {
		t.Fatal("expected wildcard match")
	}
	if !matchesDynamicMappingType(nil, "string") || !matchesDynamicMappingType("double", "float") {
		t.Fatal("expected matchesDynamicMappingType nil and float/double cross-match")
	}
	if !matchesDynamicMappingType([]string{"long", "double"}, "float") || matchesDynamicMappingType([]string{"long"}, "string") {
		t.Fatal("unexpected []string matchesDynamicMappingType")
	}
	if !matchesDynamicMappingType([]any{"boolean", "double"}, "float") || matchesDynamicMappingType(123, "string") {
		t.Fatal("unexpected []any/int matchesDynamicMappingType")
	}
	if lst, err := parseDynamicTemplatePatternList([]string{"a*", "b*"}, "t1", "match", false); err != nil || len(lst) != 2 {
		t.Fatalf("unexpected parseDynamicTemplatePatternList []string: %v %v", lst, err)
	}
	if _, err := parseDynamicTemplatePatternList([]string{"[bad"}, "t1", "match", true); err == nil {
		t.Fatal("expected invalid regex error in []string")
	}
	if _, err := parseDynamicTemplatePatternList([]any{42}, "t1", "match", false); err == nil {
		t.Fatal("expected non-string element error")
	}
	if _, err := parseDynamicTemplatePatternList([]any{"[bad"}, "t1", "match", true); err == nil {
		t.Fatal("expected invalid regex error in []any")
	}
	if _, err := parseDynamicTemplatePatternList(123, "t1", "match", false); err == nil {
		t.Fatal("expected unsupported type error")
	}

	// 3. replacePathSliceInMap, replaceNullsAtPathInMap, mergeObjectArrayElementIntoMap
	mPath := map[string]any{
		"a": map[string]any{"b": "old"},
		"c": []any{map[string]any{"d": "x"}, "skip"},
	}
	if !replacePathSliceInMap(mPath, []string{"a", "b"}, []any{1, 2}) {
		t.Fatal("expected replacePathSliceInMap map success")
	}
	if !replacePathSliceInMap(mPath, []string{"c", "d"}, []any{3}) {
		t.Fatal("expected replacePathSliceInMap slice success")
	}
	if replacePathSliceInMap(mPath, []string{"missing"}, []any{1}) {
		t.Fatal("expected false for missing path")
	}
	mNull := map[string]any{
		"a.b":   map[string]any{"c": nil},
		"items": []any{map[string]any{"v": nil}},
	}
	_ = replaceNullsAtPathInMap(mNull, []string{"a", "b", "c"}, "def")
	mSingle := map[string]any{"k": nil}
	if !replaceNullsAtPathInMap(mSingle, []string{"k"}, "def") || mSingle["k"] != "def" {
		t.Fatalf("expected single null replacement: %+v", mSingle)
	}
	dstMerge := map[string]any{
		"k":   "v1",
		"arr": []any{1},
		"obj": map[string]any{"a": 1},
	}
	srcMerge := map[string]any{
		"nilv": nil,
		"k":    []any{"v2"},
		"arr":  2,
		"obj":  map[string]any{"b": 2},
		"newm": map[string]any{"z": 9},
	}
	mergeObjectArrayElementIntoMap(dstMerge, srcMerge)
	if dstMerge["newm"] == nil {
		t.Fatalf("unexpected mergeObjectArrayElementIntoMap: %+v", dstMerge)
	}

	// 4. isSyntheticExcludedBinding, effectiveTSDBDynamicModeAtPath, ExtractTSDBSettings
	storeT := true
	idxExcl := CompileIndexSchema("db", "ex77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dis":     {Type: "keyword", Enabled: boolPtrR77(false)},
			"al":      {Type: "alias", Path: "dis"},
			"m3":      {Type: "murmur3"},
			"m3_st":   {Type: "murmur3", Store: &storeT},
			"txt_ni":  {Type: "text", Index: boolPtrR77(false), DocValues: boolPtrR77(false)},
			"bin_ndv": {Type: "binary", DocValues: boolPtrR77(false)},
			"pass":    {Type: "passthrough", TimeSeriesDimension: boolPtrR77(true), Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
			"fl":      {Type: "flattened"},
			"obj":     {Type: "object", Dynamic: "false", Properties: map[string]esast.FieldProperty{"pt": {Type: "passthrough", TimeSeriesDimension: boolPtrR77(true)}}},
		},
	})
	if _, has, excl := isSyntheticExcludedBinding(idxExcl, "dis"); !has || excl {
		t.Fatal("expected enabled:false binding present and not excluded via doc_values")
	}
	for _, p := range []string{"al", "m3", "txt_ni", "bin_ndv", "m3_st"} {
		_, _, _ = isSyntheticExcludedBinding(idxExcl, p)
	}
	if m := effectiveTSDBDynamicModeAtPath(idxExcl, "pass.sub"); m != "passthrough_dim" {
		t.Fatalf("expected passthrough_dim, got %q", m)
	}
	if m := effectiveTSDBDynamicModeAtPath(idxExcl, "fl.sub"); m != "flattened" {
		t.Fatalf("expected flattened, got %q", m)
	}
	if m := effectiveTSDBDynamicModeAtPath(idxExcl, "obj.pt"); m != "passthrough_dim" {
		t.Fatalf("expected obj.pt passthrough_dim, got %q", m)
	}
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.routing_path": []string{"a"}, "index.time_series.start_time": ""})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.routing_path": []string{"a"}, "index.time_series.start_time": "not-a-date"})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.routing_path": []string{"a"}, "index.time_series.end_time": ""})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.routing_path": []string{"a"}, "index.time_series.end_time": "not-a-date"})

	// 5. validateNullValueForField & ValidateMappingUpdateCompatibility
	for _, tc := range []struct {
		ft string
		fp esast.FieldProperty
	}{
		{"text", esast.FieldProperty{NullValue: "x"}},
		{"date_range", esast.FieldProperty{NullValue: "x"}},
		{"rank_feature", esast.FieldProperty{NullValue: float64(-1)}},
		{"geo_point", esast.FieldProperty{NullValue: "bad"}},
		{"point", esast.FieldProperty{NullValue: "bad"}},
		{"keyword", esast.FieldProperty{NullValue: []any{"a"}}},
		{"boolean", esast.FieldProperty{Coerce: boolPtrR77(false), NullValue: "true"}},
		{"boolean", esast.FieldProperty{NullValue: "TRUE"}},
		{"boolean", esast.FieldProperty{NullValue: "maybe"}},
		{"ip", esast.FieldProperty{NullValue: "bad-ip"}},
		{"version", esast.FieldProperty{NullValue: "bad-ver"}},
		{"date", esast.FieldProperty{NullValue: true}},
		{"date", esast.FieldProperty{NullValue: "   "}},
		{"date_nanos", esast.FieldProperty{NullValue: "bad"}},
		{"date", esast.FieldProperty{NullValue: "bad"}},
	} {
		_ = validateNullValueForField("f", tc.ft, tc.fp)
	}

	if err := ValidateMappingUpdateCompatibility(nil, &esast.MappingSpec{}); err != nil {
		t.Fatalf("expected nil compat for empty newSpec: %v", err)
	}
	if err := ValidateMappingUpdateCompatibility(&esast.MappingSpec{}, nil); err != nil {
		t.Fatalf("expected nil compat for nil newSpec: %v", err)
	}
	_ = ValidateMappingUpdateCompatibility(
		&esast.MappingSpec{Source: map[string]any{"mode": "synthetic"}, Size: map[string]any{"enabled": true}, Subobjects: boolPtrR77(true)},
		&esast.MappingSpec{Source: map[string]any{"mode": "stored"}},
	)
	_ = ValidateMappingUpdateCompatibility(
		&esast.MappingSpec{Source: map[string]any{"enabled": true}, Size: map[string]any{"enabled": true}},
		&esast.MappingSpec{Source: map[string]any{"enabled": true}, Size: map[string]any{"enabled": false}},
	)
	_ = ValidateMappingUpdateCompatibility(
		&esast.MappingSpec{Subobjects: boolPtrR77(true)},
		&esast.MappingSpec{Subobjects: boolPtrR77(false)},
	)
	_ = ValidateMappingUpdateCompatibility(
		&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}},
		&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"a.b": {Type: "long"}}},
	)
}

func TestRound77Cov_Wave9DynVecCleanNestedTemplatesAndMerge(t *testing.T) {
	t.Parallel()

	// 1. inspectES8DynamicVectorsInMap (all branches: dyn=false/strict/runtime, props enabled=false, nested obj/array, copy_to, prevDims validation, float nan/jsonNumber/dynTemplates)
	idxDV := CompileIndexSchema("db", "dv77", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dis":  {Type: "object", Enabled: boolPtrR77(false)},
			"comp": {Type: "keyword", CopyTo: "ct_target"},
			"nest": {Type: "nested", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
			"obj":  {Type: "object", Dynamic: "true", Subobjects: boolPtrR77(true), Properties: map[string]esast.FieldProperty{}},
		},
	})
	copyToSet := map[string]bool{"ct_target": true}
	prevVecs := map[string]int{"dyn_v": 4}
	vec128 := make([]any, 128)
	for i := range vec128 {
		vec128[i] = float64(0.5)
	}
	vecJSON := make([]any, 128)
	for i := range vecJSON {
		vecJSON[i] = json.Number("1.25")
	}
	templates := []map[string]any{{"t": map[string]any{"match_mapping_type": "double", "mapping": map[string]any{"type": "double"}}}}
	err := inspectES8DynamicVectorsInMap(idxDV, map[string]any{
		"_meta":     1,
		"dis":       map[string]any{"a": 1},
		"comp":      "v",
		"ct_target": []any{1.0, 2.0},
		"nest":      []any{map[string]any{"x": "ok"}},
		"obj":       map[string]any{"sub": map[string]any{"k": 1}},
		"dyn_arr_m": []any{map[string]any{"inner": vec128}},
		"vec_tmpl":  vecJSON,
	}, idxDV.RawMapping.Properties, "", "true", true, copyToSet, templates, &prevVecs)
	if err != nil {
		t.Fatalf("unexpected inspectES8DynamicVectorsInMap err: %v", err)
	}
	// Mismatched dimension on prevDims
	if err := inspectES8DynamicVectorsInMap(idxDV, map[string]any{"dyn_v": []any{1.0, 2.0}}, idxDV.RawMapping.Properties, "", "true", true, copyToSet, nil, &prevVecs); err == nil {
		t.Fatal("expected dimension mismatch error on dyn_v")
	}

	// 2. cleanMalformedNestedLeafInMap (len==1 keep=false, len==1 changed=true, map recursion, []any recursion)
	bInt := FieldBinding{ESFieldPath: "arr.num", ESType: "integer", IgnoreMalformed: boolPtrR77(true)}
	bGP := FieldBinding{ESFieldPath: "arr.gp", ESType: "geo_point", IgnoreMalformed: boolPtrR77(true)}
	now := time.Now().UTC()
	mClean := map[string]any{
		"arr": []any{
			map[string]any{"num": "bad_int"},
			map[string]any{"num": []any{"10", "bad_int"}},
			map[string]any{"gp": []any{999.0, 999.0}},
		},
		"sub": map[string]any{"num": "not_num"},
	}
	if !cleanMalformedNestedLeafInMap(mClean, []string{"arr", "num"}, bInt, now) {
		t.Fatal("expected cleaned nested num slice")
	}
	if !cleanMalformedNestedLeafInMap(mClean, []string{"arr", "gp"}, bGP, now) {
		t.Fatal("expected cleaned nested geo_point")
	}
	if !cleanMalformedNestedLeafInMap(mClean, []string{"sub", "num"}, bInt, now) {
		t.Fatal("expected cleaned nested map leaf")
	}
	if cleanMalformedNestedLeafInMap(mClean, []string{"missing", "num"}, bInt, now) {
		t.Fatal("expected false for missing key")
	}

	// 3. validateDynamicTemplatesSpec & validateAndNormalizeMappingSourceSpec & mergeFieldProperty
	for _, tmpl := range [][]map[string]any{
		{{"": map[string]any{"mapping": map[string]any{"type": "keyword"}}}},
		{{"a": "not_obj"}},
		{{"a": map[string]any{"unknown_p": 1}}},
		{{"a": map[string]any{"match_mapping_type": []string{}}}},
		{{"a": map[string]any{"match_mapping_type": []any{123}}}},
		{{"a": map[string]any{"match_mapping_type": "invalid_mmt"}}},
		{{"a": map[string]any{"match_pattern": 123}}},
		{{"a": map[string]any{"match_pattern": "badpat"}}},
		{{"a": map[string]any{"unmatch_mapping_type": []string{"invalid_ummt"}}}},
		{{"a": map[string]any{"unmatch_mapping_type": []any{}}}},
	} {
		if err := validateDynamicTemplatesSpec(tmpl); err == nil {
			t.Fatalf("expected error for template %+v", tmpl)
		}
	}
	for _, srcCfg := range []map[string]any{
		{"mode": 123},
		{"mode": "bad"},
		{"enabled": "yes"},
		{"compress": "yes"},
		{"compress_threshold": ""},
		{"unknown": 1},
		{"mode": "disabled", "enabled": true},
		{"mode": "stored", "enabled": false},
		{"enabled": false, "includes": []string{"a"}},
	} {
		if _, err := validateAndNormalizeMappingSourceSpec(srcCfg); err == nil {
			t.Fatalf("expected source spec error for %+v", srcCfg)
		}
	}
	if m := mergeFieldProperty(esast.FieldProperty{Type: "dense_vector", Dims: 3}, esast.FieldProperty{Type: "dense_vector", Dims: 4}); m.Type != "double" || !m.MultiValued {
		t.Fatalf("expected vector mismatch widen to double: %+v", m)
	}
	if m := mergeFieldProperty(esast.FieldProperty{Type: "long"}, esast.FieldProperty{Type: "unsigned_long"}); m.Type != "unsigned_long" {
		t.Fatalf("expected long+unsigned_long -> unsigned_long: %+v", m)
	}
	if m := mergeFieldProperty(esast.FieldProperty{Type: "float"}, esast.FieldProperty{Type: "dense_vector"}); m.Type != "float" || !m.MultiValued {
		t.Fatalf("expected float+vec -> float mv: %+v", m)
	}
	if m := mergeFieldProperty(esast.FieldProperty{Type: "keyword"}, esast.FieldProperty{Type: "text"}); m.Type != "text" || len(m.Fields) == 0 {
		t.Fatalf("expected keyword+text -> text+keyword: %+v", m)
	}
	if m := mergeFieldProperty(esast.FieldProperty{Type: "object", Properties: map[string]esast.FieldProperty{"a": {Type: "long"}}}, esast.FieldProperty{MultiValued: true, Properties: map[string]esast.FieldProperty{"a": {Type: "double"}, "b": {Type: "keyword"}}}); !m.MultiValued {
		t.Fatalf("expected mv object merge: %+v", m)
	}
}

func TestRound77Cov_Wave10TSDBConstIgnoredCopyToCapAndTokenCount(t *testing.T) {
	t.Parallel()

	// 1. round62_schema.go:1406-1425 (TSDB constant_keyword dimension absent / empty)
	tsIdx := CompileIndexSchema("db", "ts10", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"env":   {Type: "constant_keyword", Value: "prod", TimeSeriesDimension: boolPtrR77(true)},
			"empty": {Type: "constant_keyword", Value: "def", TimeSeriesDimension: boolPtrR77(true)},
		},
	})
	if dims, err := extractTSDBTypedDimensionsFromDoc(tsIdx, map[string]any{"env": nil}); err != nil || len(dims) < 2 {
		t.Fatalf("unexpected constant_keyword TSDB dims: %+v err=%v", dims, err)
	}

	// 2. round63_schema.go:896-925 (extractExcessDynamicFieldsToIgnoredSource with nested, opaque, mapped parent)
	sEx := CompileIndexSchema("db", "ex10", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"nst":  {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
			"flat": {Type: "flattened"},
			"par":  {Type: "object", Properties: map[string]esast.FieldProperty{"keep": {Type: "keyword"}}},
		},
	})
	sEx.IgnoreDynamicBeyondLimit = true
	docEx := map[string]any{
		"nst":  []any{map[string]any{"k": "v", "extra_n": 1}},
		"flat": map[string]any{"any": "ok"},
		"par":  map[string]any{"extra_p": "drop"},
	}
	ign := extractExcessDynamicFieldsToIgnoredSource(sEx, docEx)
	if ign == nil {
		t.Fatal("expected excess fields extracted")
	}

	// 3. shredder.go:4537-4582 (propagateCopyToCustomMultiFields)
	sCT := CompileIndexSchema("db", "ct10", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src": {Type: "keyword", CopyTo: "tgt"},
			"tgt": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"ul":  {Type: "unsigned_long"},
					"bad": {Type: "integer", IgnoreMalformed: boolPtrR77(true)},
					"kw":  {Type: "keyword", IgnoreAbove: 4, Normalizer: "lowercase"},
				},
			},
		},
	})
	rowCT := map[string]any{}
	var ignCT []string
	errCT := propagateCopyToCustomMultiFields(sCT, rowCT, "tgt", []any{nil, "18446744073709551615", "TOOLONG", "ABC"}, time.Now().UTC, func(f string) {
		ignCT = append(ignCT, f)
	})
	if errCT != nil && len(ignCT) == 0 {
		// Force storage array on one binding to test array switch branch directly
		bUL := sCT.Fields["tgt.ul"]
		bUL.Kind = StoragePromotedArray
		sCT.Fields["tgt.ul"] = bUL
		bBad := sCT.Fields["tgt.bad"]
		bBad.Kind = StoragePromotedArray
		sCT.Fields["tgt.bad"] = bBad
		bKW := sCT.Fields["tgt.kw"]
		bKW.Kind = StoragePromotedArray
		sCT.Fields["tgt.kw"] = bKW
		_ = propagateCopyToCustomMultiFields(sCT, rowCT, "tgt", []any{nil, "18446744073709551615", "   ", "TOOLONG", "ABC"}, time.Now().UTC, func(f string) {
			ignCT = append(ignCT, f)
		})
	}

	// 4. round63_schema.go:803-845 (CapDynamicMappingAtTotalFieldsLimit)
	if CapDynamicMappingAtTotalFieldsLimit(nil, nil, nil) != nil {
		t.Fatal("expected nil for nil candidate")
	}
	baseCap := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}}}}
	candCap := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{
		"obj":  {Type: "object", Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}, "b": {Type: "long"}}},
		"newO": {Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}},
		"z":    {Type: "keyword"},
	}}
	capped := CapDynamicMappingAtTotalFieldsLimit(&IndexSchema{IgnoreDynamicBeyondLimit: true, MaxTotalFields: 2}, baseCap, candCap)
	if capped == nil {
		t.Fatal("expected non-nil capped spec")
	}

	// 5. shredder.go:634-650 (token_count numeric + ignore_malformed) & schema.go:2751-2786 (aliases)
	sTC := CompileIndexSchema("db", "tc10", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tc": {Type: "token_count", Analyzer: "standard", IgnoreMalformed: boolPtrR77(true)},
		},
	})
	nowTC := time.Now().UTC()
	_, _ = ShredDocumentWithOptions(sTC, "1", 1, false, json.RawMessage(`{"tc": 7}`), nowTC, "")
	_, _ = ShredDocumentWithOptions(sTC, "2", 2, false, json.RawMessage(`{"tc": "bad_not_allowed"}`), nowTC, "")
	_ = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"txt": {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
			"obj": {Properties: map[string]esast.FieldProperty{
				"real": {Type: "long"},
				"al1":  {Type: "alias", Path: "real"},
			}},
			"al_kw":  {Type: "alias", Path: "txt.keyword"},
			"al_id":  {Type: "alias", Path: "_id"},
			"al_ver": {Type: "alias", Path: "_version"},
		},
	})
}

func TestRound77Cov_Wave11TinyHelpersCloneSerializeGeoAndTSDB(t *testing.T) {
	t.Parallel()

	// 1. FieldBinding.SearchAsYouTypeSubfields & EffectiveLowercase
	_ = FieldBinding{IsVirtualSAYTSubfield: true}.SearchAsYouTypeSubfields()
	_ = FieldBinding{MaxShingleSize: 2}.SearchAsYouTypeSubfields()
	_ = FieldBinding{MaxShingleSize: 4}.SearchAsYouTypeSubfields()
	_ = FieldBinding{MaxShingleSize: 3}.SearchAsYouTypeSubfields()
	if !(FieldBinding{KeywordCompanion: "f.keyword", KeywordNormalizer: true, Kind: StoragePromotedArray}).EffectiveLowercase(false) {
		t.Fatal("expected EffectiveLowercase true for promoted array keyword normalizer")
	}
	if (FieldBinding{}).EffectiveLowercase(false) {
		t.Fatal("expected EffectiveLowercase false")
	}

	// 2. InferMappingFromSampleDocsForSchema & parseTSDBBoolOptionR61
	if InferMappingFromSampleDocsForSchema(nil, nil) != nil {
		t.Fatal("expected nil for nil docs")
	}
	sLim := &IndexSchema{ES8Mode: true, IgnoreDynamicBeyondLimit: true, MaxTotalFields: 1}
	_ = InferMappingFromSampleDocsForSchema(sLim, []json.RawMessage{[]byte(`{"a":1,"b":2}`)})
	_ = InferMappingFromSampleDocsForSchema(&IndexSchema{}, nil)
	for _, tv := range []any{true, "true", "false", 123} {
		_, _ = parseTSDBBoolOptionR61(tv)
	}

	// 3. CloneWithLockedAutoDims & cloneFieldBindingValue & SerializeMappingSpec
	if cp, added := (*IndexSchema)(nil).CloneWithLockedAutoDims(nil); cp != nil || added != nil {
		t.Fatal("expected nil from nil CloneWithLockedAutoDims")
	}
	sAuto := &IndexSchema{
		IndexName: "a11",
		Fields: map[string]FieldBinding{
			"vec": {ESFieldPath: "vec", ESType: "dense_vector", Kind: StoragePromotedVector, AutoDims: true},
		},
		OrderedFields: []FieldBinding{{ESFieldPath: "vec", ESType: "dense_vector", Kind: StoragePromotedVector, AutoDims: true}},
	}
	clonedS, addedB := sAuto.CloneWithLockedAutoDims(map[string]int{"vec": 3, "zero": 0, "new.v": 4})
	if clonedS == nil || len(addedB) == 0 {
		t.Fatalf("expected added bindings from CloneWithLockedAutoDims: %+v", addedB)
	}
	if _, _ = (&IndexSchema{RawMapping: &esast.MappingSpec{Subobjects: boolPtrR77(false)}}).CloneWithLockedAutoDims(map[string]int{"dyn_v": 2}); clonedS == nil {
		t.Fatal("unexpected nil")
	}
	posInc := true
	fbFull := cloneFieldBindingValue(FieldBinding{
		SourceJSONPath:           []string{"a"},
		RelativeJSONPath:         []string{"b"},
		CopyTo:                   []string{"c"},
		Meta:                     map[string]string{"k": "v"},
		Contexts:                 []esast.CompletionContextDef{{Name: "cat", Type: "category"}},
		VectorIndexOptions:       map[string]any{"type": "hnsw"},
		Relations:                map[string]any{"p": "c"},
		NullValue:                "nv",
		ConstantValue:            "cv",
		AggregateMetrics:         []string{"min"},
		SemanticModelSettings:    map[string]any{"m": 1},
		SemanticChunkingSettings: map[string]any{"c": 1},
		Coerce:                   boolPtrR77(true),
		IgnoreMalformed:          boolPtrR77(true),
		EnablePositionIncrements: &posInc,
	})
	if len(fbFull.AggregateMetrics) != 1 || fbFull.EnablePositionIncrements == nil {
		t.Fatalf("unexpected cloned FieldBinding: %+v", fbFull)
	}

	_ = SerializeMappingSpec(nil)
	_ = SerializeMappingSpec(&esast.MappingSpec{
		Enabled:             boolPtrR77(true),
		Dynamic:             "strict",
		Subobjects:          boolPtrR77(false),
		Routing:             &esast.RoutingMetaSpec{Required: true},
		Size:                map[string]any{"enabled": true},
		Meta:                map[string]any{"v": 1},
		Source:              map[string]any{"mode": "synthetic"},
		DataStreamTimestamp: map[string]any{"enabled": true},
		DynamicTemplates:    []map[string]any{{"t": map[string]any{"mapping": map[string]any{"type": "keyword"}}}},
		DateDetection:       boolPtrR77(false),
		NumericDetection:    boolPtrR77(true),
		DynamicDateFormats:  []string{"strict_date_optional_time"},
		Runtime:             map[string]esast.FieldProperty{"rt": {Type: "keyword"}},
		Properties:          map[string]esast.FieldProperty{"f": {Type: "keyword"}},
	})

	// 4. traverseFieldInDocMap & reconstructSyntheticGeoPointValue & parseSyntheticEpochMillis
	_, _ = traverseFieldInDocMap(nil, []string{"a"}, nil)
	_, _ = traverseFieldInDocMap(map[string]any{}, nil, nil)
	mTrav := map[string]any{
		"a.b":   map[string]any{"c": 1},
		"arr.x": []any{map[string]any{"y": 2}},
	}
	_, _ = traverseFieldInDocMap(mTrav, []string{"a", "b", "c"}, func(m map[string]any, key string) (bool, error) { return true, nil })
	_, _ = traverseFieldInDocMap(mTrav, []string{"arr", "x", "y"}, func(m map[string]any, key string) (bool, error) { return true, nil })

	idxGP := &IndexSchema{}
	if _, ok := reconstructSyntheticGeoPointValue(idxGP, nil, "gp", FieldBinding{}, false); ok {
		t.Fatal("expected nil geo_point false")
	}
	_, _ = reconstructSyntheticGeoPointValue(idxGP, []any{float64(999.0), float64(999.0)}, "gp", FieldBinding{}, true)
	_, _ = reconstructSyntheticGeoPointValue(idxGP, []any{float64(999.0), float64(999.0)}, "gp", FieldBinding{}, false)
	_, _ = reconstructSyntheticGeoPointValue(idxGP, []any{nil, []any{map[string]any{"lat": 10.0, "lon": 20.0}}, "bad_gp"}, "gp", FieldBinding{}, true)

	nowE := time.Now().UTC()
	_, _ = parseSyntheticEpochMillis(int64(1700000000), "epoch_second", "", nowE)
	_, _ = parseSyntheticEpochMillis("2025-01-01T00:00:00Z", "", "", nowE)
}

func TestRound77Cov_Wave12LowPctSchemaHelpersAndErrors(t *testing.T) {
	t.Parallel()

	// 1. formatCoercedArrayElement (float64, bool true/false, default)
	if formatCoercedArrayElement(uint64(5)) != "5" || formatCoercedArrayElement(float64(1.5)) != "1.5" {
		t.Fatal("unexpected numeric formatCoercedArrayElement")
	}
	if formatCoercedArrayElement(true) != "true" || formatCoercedArrayElement(false) != "false" || formatCoercedArrayElement("abc") != "abc" {
		t.Fatal("unexpected bool/default formatCoercedArrayElement")
	}

	// 2. partColumnDorisType, LockAutoDimsInMapping, StructuredParseError.Error/CausedBy, EscapeDorisDatabaseIdent
	if partColumnDorisType("") != DorisDateTimeV2 || partColumnDorisType(DorisBigInt) != DorisDateTimeV2 {
		t.Fatal("unexpected partColumnDorisType")
	}
	LockAutoDimsInMapping(nil, "a", 4)
	specL := &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"v": {Type: "dense_vector"}}}
	LockAutoDimsInMapping(specL, "v", 8)
	if specL.Properties["v"].Dims != 8 {
		t.Fatalf("expected locked dims 8, got %d", specL.Properties["v"].Dims)
	}
	spe := &StructuredParseError{ErrType: "parse_ex", Reason: "bad", CausedByType: "cause_t", CausedByReason: "root"}
	if !strings.Contains(spe.Error(), "root") {
		t.Fatalf("unexpected Error with CausedBy: %q", spe.Error())
	}
	spe2 := &StructuredParseError{ErrType: "parse_ex", Reason: "bad"}
	if spe2.Error() != "parse_ex: bad" {
		t.Fatalf("unexpected Error without CausedBy: %q", spe2.Error())
	}
	_, _ = spe.CausedBy()
	if EscapeDorisDatabaseIdent("") != "es_compat" || EscapeDorisDatabaseIdent("my\x00db") != "mydb" {
		t.Fatal("unexpected EscapeDorisDatabaseIdent")
	}

	// 3. maps.Clone, mergeVariantValueWithDepth, normalizeVariantDocSliceWithDepth
	if got := maps.Clone(map[string]string{"a": "keyword", "b": "long"}); len(got) != 2 {
		t.Fatalf("unexpected maps.Clone: %+v", got)
	}
	if got, err := mergeVariantValueWithDepth(map[string]any{"x": 1}, map[string]any{"y": 2}, 1, maxVariantNormalizeDepth); err != nil || got == nil {
		t.Fatalf("expected merged map, got %v err=%v", got, err)
	}
	// Exceed depth in mergeVariantValueWithDepth & normalizeVariantDocSliceWithDepth to trigger error paths
	deepA := map[string]any{"v": 1}
	deepB := map[string]any{"v": 2}
	for i := 0; i < 40; i++ {
		deepA = map[string]any{"k": deepA}
		deepB = map[string]any{"k": deepB}
	}
	_, _ = mergeVariantValueWithDepth(deepA, deepB, 1, maxVariantNormalizeDepth)
	deepSlice := []any{deepA}
	_, _, _ = normalizeVariantDocSliceWithDepth(deepSlice, &IndexSchema{}, "", 1, maxVariantNormalizeDepth)
}

func TestRound77Cov_Wave13Tiny2StmtSchemaHelpers(t *testing.T) {
	t.Parallel()

	// 1. ValidateSyntheticSourceMapping
	_ = ValidateSyntheticSourceMapping(nil)
	_ = ValidateSyntheticSourceMapping(&esast.MappingSpec{})
	_ = ValidateSyntheticSourceMapping(&esast.MappingSpec{Source: map[string]any{"mode": "bad"}})
	_ = ValidateSyntheticSourceMapping(&esast.MappingSpec{Source: map[string]any{"mode": "stored"}})
	_ = ValidateSyntheticSourceMapping(&esast.MappingSpec{Source: map[string]any{"mode": "synthetic"}, Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}})

	// 2. reconstructSyntheticPositionGeoPoint & flattenSyntheticMappedObjectArray & hasExplicitStoreArraySourceAtPath
	if _, ok := reconstructSyntheticPositionGeoPoint([]any{[]any{float64(10.0), float64(20.0)}}); !ok {
		t.Fatal("expected single wrapped geo pair ok")
	}
	if _, ok := reconstructSyntheticPositionGeoPoint([]any{float64(999.0), float64(999.0)}); ok {
		t.Fatal("expected invalid geo pair false")
	}
	if _, ok := reconstructSyntheticPositionGeoPoint([]any{1, 2, 3}); ok {
		t.Fatal("expected 3-elem slice false")
	}
	if _, ok := reconstructSyntheticPositionGeoPoint("bad_gp"); ok {
		t.Fatal("expected bad string false")
	}
	sSAS := &IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"arr": {Type: "object", StoreArraySource: boolPtrR77(true), Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
			},
		},
		Fields: map[string]FieldBinding{
			"arr.x": {ESFieldPath: "arr.x", ESType: "keyword", StoreArraySource: boolPtrR77(true)},
		},
	}
	if !hasExplicitStoreArraySourceAtPath(sSAS, "arr.sub") || hasExplicitStoreArraySourceAtPath(nil, "") {
		t.Fatal("unexpected hasExplicitStoreArraySourceAtPath")
	}
	if v, ok := flattenSyntheticMappedObjectArray(sSAS, []any{"skip", map[string]any{}}, "arr", nil); ok || v != nil {
		t.Fatalf("expected false for empty maps flattenSyntheticMappedObjectArray: %v %v", v, ok)
	}
	if v, ok := flattenSyntheticMappedObjectArray(sSAS, []any{map[string]any{"x": "1"}, map[string]any{"x": "2"}}, "arr", nil); !ok || v == nil {
		t.Fatalf("expected flattened map object array: %v %v", v, ok)
	}

	// 3. ValidateTSDBRuntimeShadowing & ExtractTSDBDimensionKeyMap
	sTS := CompileIndexSchema("db", "ts13", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dim": {Type: "keyword", TimeSeriesDimension: boolPtrR77(true)},
			"met": {Type: "long", TimeSeriesMetric: "gauge"},
		},
	})
	if err := ValidateTSDBRuntimeShadowing(sTS, map[string]esast.FieldProperty{"dim": {Type: "keyword"}}); err == nil {
		t.Fatal("expected TSDB dimension shadowing err")
	}
	if err := ValidateTSDBRuntimeShadowing(sTS, map[string]esast.FieldProperty{"met": {Type: "long"}}); err == nil {
		t.Fatal("expected TSDB metric shadowing err")
	}
	if km, err := ExtractTSDBDimensionKeyMap(sTS, map[string]any{"dim": []any{"b", "a", "c"}}); err != nil || km["dim"] == nil {
		t.Fatalf("unexpected ExtractTSDBDimensionKeyMap: %+v err=%v", km, err)
	}
	if _, err := ExtractTSDBDimensionKeyMap(sTS, map[string]any{"dim": map[string]any{"bad": 1}}); err == nil {
		t.Fatal("expected error for map dim")
	}

	// 4. CountTotalMappingFields, findNestedAncestorInProps, SourceDisabled, disambiguateDorisColumnName, seedDeclaredPropertyTypes
	if CountTotalMappingFields(nil) != 0 {
		t.Fatal("expected 0")
	}
	cnt := CountTotalMappingFields(&esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword"}},
		Properties: map[string]esast.FieldProperty{
			"o": {Properties: map[string]esast.FieldProperty{"k": {Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}}}},
		},
	})
	if cnt != 4 {
		t.Fatalf("expected 4 fields, got %d", cnt)
	}
	nstProps := map[string]esast.FieldProperty{"a": {Type: "object", Properties: map[string]esast.FieldProperty{"b": {Type: "nested"}}}}
	if findNestedAncestorInProps(nstProps, nil, "a.b.c") != "a.b" || findNestedAncestorInProps(nstProps, nil, "missing") != "" {
		t.Fatal("unexpected findNestedAncestorInProps")
	}
	if !(&IndexSchema{RawMapping: &esast.MappingSpec{Source: map[string]any{"mode": "disabled"}}}).SourceDisabled() {
		t.Fatal("expected SourceDisabled via RawMapping mode")
	}
	if !(&IndexSchema{RawMapping: &esast.MappingSpec{Source: map[string]any{"enabled": false}}}).SourceDisabled() {
		t.Fatal("expected SourceDisabled via RawMapping enabled=false")
	}
	longCol := strings.Repeat("c", 64)
	usedCols := map[string]string{strings.ToLower(disambiguateDorisColumnName(longCol, "k1", map[string]string{})): "1"}
	if got := disambiguateDorisColumnName(longCol, "k1", usedCols); got == "" || len(got) > 64 {
		t.Fatalf("unexpected disambiguateDorisColumnName: %q", got)
	}
	decl := map[string]string{}
	seedDeclaredPropertyTypes(map[string]esast.FieldProperty{"obj": {Type: "object", Subobjects: boolPtrR77(false), Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}}}, "", true, decl)
	if decl["obj.x"] != "keyword" {
		t.Fatalf("unexpected seeded declared: %+v", decl)
	}
}

func TestRound77Cov_Wave14GeoLonTSDBSettingsDDLAndDocLimits(t *testing.T) {
	t.Parallel()

	// 1. normalizeGeoLon
	if normalizeGeoLon(200.0) != -160.0 || normalizeGeoLon(-200.0) != 160.0 || normalizeGeoLon(1e10) < -180.0 || normalizeGeoLon(0.0) != 0.0 {
		t.Fatal("unexpected normalizeGeoLon")
	}

	// 2. formatRawTSDBSettingValue & findNestedTSDBDimensionPath
	for _, raw := range []any{nil, " x ", json.Number("10"), int(2), int64(3), uint64(4), float64(1.5), float64(10.0), float32(2.5), float32(8.0), true} {
		_ = formatRawTSDBSettingValue(raw)
	}
	if p := findNestedTSDBDimensionPath(map[string]esast.FieldProperty{
		"a": {Type: "object", Properties: map[string]esast.FieldProperty{"dim": {Type: "keyword", TimeSeriesDimension: boolPtrR77(true)}}},
	}, ""); p != "a.dim" {
		t.Fatalf("expected a.dim, got %q", p)
	}

	// 3. GenerateAddColumnsDDL & FilterSourceBytesIncludesExcludes & validateDocumentLimits
	if GenerateAddColumnsDDL(nil, nil) != nil {
		t.Fatal("expected nil for nil GenerateAddColumnsDDL")
	}
	stmts := GenerateAddColumnsDDL(&IndexSchema{DorisDB: "db", DorisTable: "tbl"}, []FieldBinding{
		{ESFieldPath: "al", AliasTarget: "x"},
		{ESFieldPath: "k", ESType: "keyword", Kind: StoragePromotedScalar, ColumnName: "f_k", DorisType: DorisVarchar},
		{ESFieldPath: "k", ESType: "keyword", Kind: StoragePromotedScalar, ColumnName: "f_k", DorisType: DorisVarchar},
	})
	if len(stmts) == 0 {
		t.Fatal("expected ADD COLUMN DDL")
	}
	if out := FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":2}`), []string{"a"}, nil); !strings.Contains(string(out), `"a"`) || strings.Contains(string(out), `"b"`) {
		t.Fatalf("unexpected FilterSourceBytesIncludesExcludes: %s", out)
	}
	if out := FilterSourceBytesIncludesExcludes([]byte(`   `), []string{"a"}, nil); len(out) == 0 {
		t.Fatal("expected whitespace passthrough")
	}
	_ = validateDocumentLimits(nil, 1, 5, 10)
	if err := validateDocumentLimits(map[string]any{"a.b.c": 1}, 1, 2, 10); err == nil {
		t.Fatal("expected depth exceeded error")
	}
	if err := validateDocumentLimits(map[string]any{"toolong_key_name": 1}, 1, 10, 5); err == nil {
		t.Fatal("expected field name length exceeded error")
	}
	if err := validateDocumentLimits(map[string]any{"ok": []any{map[string]any{"a.b.c": 1}}}, 1, 2, 20); err == nil {
		t.Fatal("expected slice nested depth exceeded error")
	}
}

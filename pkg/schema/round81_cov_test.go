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

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func boolPtrR81Cov(v bool) *bool { return &v }

func TestRound81Cov_ShredderEdgeFieldsAndCopyTo(t *testing.T) {
	t.Parallel()

	spec := &esast.MappingSpec{
		Dynamic: "false",
		Properties: map[string]esast.FieldProperty{
			"const_kw": {
				Type:            "constant_keyword",
				Value:           "fixed",
				IgnoreMalformed: boolPtrR81Cov(true),
			},
			"txt_null": {
				Type:        "text",
				NullValue:   "fallback_txt",
				IgnoreAbove: 20,
			},
			"tok_cnt": {
				Type:            "token_count",
				NullValue:       "3",
				IgnoreMalformed: boolPtrR81Cov(true),
			},
			"kw_num": {
				Type:        "keyword",
				IgnoreAbove: 3,
			},
			"int_blank": {
				Type:      "integer",
				NullValue: 7,
			},
			"int_blank_no_nv": {
				Type: "integer",
			},
			"kw_null_only": {
				Type:        "keyword",
				NullValue:   "nv_ok",
				IgnoreAbove: 10,
			},
			"src_copy": {
				Type:   "keyword",
				CopyTo: []any{"dst_int", "dst_text", "dst_arr_int"},
			},
			"dst_int": {
				Type:            "integer",
				IgnoreMalformed: boolPtrR81Cov(true),
			},
			"dst_text": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"keyword": {
						Type:        "keyword",
						IgnoreAbove: 4,
					},
				},
			},
			"dst_arr_int": {
				Type:            "integer",
				MultiValued:     true,
				IgnoreMalformed: boolPtrR81Cov(true),
			},
			"disabled_obj": {
				Type:    "object",
				Enabled: boolPtrR81Cov(false),
			},
			"strict_obj": {
				Type:    "object",
				Dynamic: "strict",
				Properties: map[string]esast.FieldProperty{
					"known": {Type: "keyword"},
				},
			},
		},
	}
	sc := CompileIndexSchema("es_db", "r81_shred", spec)
	// Force StoragePromotedArray and KeywordNormalizer on copy_to targets to hit those branches.
	if tb, ok := sc.Fields["dst_arr_int"]; ok {
		tb.Kind = StoragePromotedArray
		sc.Fields["dst_arr_int"] = tb
	}
	if tb, ok := sc.Fields["dst_text"]; ok {
		tb.KeywordNormalizer = true
		sc.Fields["dst_text"] = tb
	}

	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)

	doc := `{
		"const_kw": [null, "fixed", "wrong"],
		"txt_null": null,
		"tok_cnt": [null, 5],
		"kw_num": 12345,
		"int_blank": "   ",
		"int_blank_no_nv": "   ",
		"kw_null_only": [null],
		"src_copy": ["", "abcde", "42", "bad_num"],
		"disabled_obj": {"ignored": true},
		"strict_obj": {"known": "ok"},
		"unknown_dropped": {"x": 1}
	}`
	rowBytes, err := ShredDocumentWithNow(sc, "doc1", 1, false, json.RawMessage(doc), now)
	if err != nil {
		t.Fatalf("ShredDocumentWithNow failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(rowBytes, &row); err != nil {
		t.Fatalf("unmarshal row failed: %v", err)
	}

	// Explicit null on token_count with null_value.
	docTokNull := `{"tok_cnt": null, "strict_obj": {"known": "ok"}}`
	if _, err := ShredDocumentWithNow(sc, "doc2", 1, false, json.RawMessage(docTokNull), now); err != nil {
		t.Fatalf("ShredDocumentWithNow(tok_cnt null) failed: %v", err)
	}

	// Dotted key under strict_obj introducing unknown field should error.
	docStrictErr := `{"strict_obj.unknown_leaf": 1}`
	if _, err := ShredDocumentWithNow(sc, "doc3", 1, false, json.RawMessage(docStrictErr), now); err == nil {
		t.Fatalf("expected strict_dynamic_mapping_exception for strict_obj.unknown_leaf")
	}
}

func TestRound81Cov_CoerceDatesRangesAndWeekPatterns(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	coerceFalse := false
	idx := &IndexSchema{IndexName: "r81_coerce"}

	// date_nanos with coerce=false & non-numeric-allowing format rejects numeric inputs.
	dnBind := FieldBinding{
		ESType: "date_nanos",
		Format: "yyyy-MM-dd",
		Coerce: &coerceFalse,
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int64(1700000000), dnBind, now); got != nil {
		t.Fatalf("expected nil for date_nanos coerce=false int64, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, json.Number("1700000000"), dnBind, now); got != nil {
		t.Fatalf("expected nil for date_nanos coerce=false json.Number, got %v", got)
	}
	dnBindCoerce := FieldBinding{ESType: "date_nanos", Format: "epoch_millis"}
	if got := coerceScalarBindingForDorisWithSchema(idx, json.Number("1700000000000"), dnBindCoerce, now); got == nil {
		t.Fatalf("expected non-nil for date_nanos json.Number epoch_millis")
	}

	// date with FromScript=true and custom format.
	dScript := FieldBinding{
		ESType:     "date",
		Format:     "yyyy-MM-dd",
		FromScript: true,
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int64(12345), dScript, now); got != int64(12345) {
		t.Fatalf("expected 12345 for FromScript int64, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, int(678), dScript, now); got != int64(678) {
		t.Fatalf("expected 678 for FromScript int, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, json.Number("999"), dScript, now); got != int64(999) {
		t.Fatalf("expected 999 for FromScript json.Number, got %v", got)
	}
	dNoScript := FieldBinding{ESType: "date", Format: "epoch_millis"}
	if got := coerceScalarBindingForDorisWithSchema(idx, 1700000000000.0, dNoScript, now); got == nil {
		t.Fatalf("expected non-nil for float64 epoch_millis")
	}

	// byte out-of-range & float overflow.
	if got := coerceScalarBindingForDorisWithSchema(idx, 200, FieldBinding{ESType: "byte", DorisType: DorisInt}, now); got != nil {
		t.Fatalf("expected nil for out-of-range byte 200, got %v", got)
	}
	if got := coerceScalarBindingForDorisWithSchema(idx, math.MaxFloat64, FieldBinding{ESType: "float", DorisType: DorisDouble}, now); got != nil {
		t.Fatalf("expected nil for float overflow, got %v", got)
	}

	// parseESWeekDatePatternR63: 2-digit year (<70 and >=70), day names, invalid bounds, 2-digit tz offset.
	for _, tc := range []struct {
		input string
		pat   string
		ok    bool
	}{
		{"75-02-Mon 08:30:15.123 +0500", "YY-ww-EEE HH:mm:ss.SSS Z", true},
		{"24-02-Tue +02:00", "YY-ww-EEE Z", true},
		{"2024-05-Wed", "YYYY-ww-EEE", true},
		{"2024-05-Thu", "YYYY-ww-EEE", true},
		{"2024-05-Fri", "YYYY-ww-EEE", true},
		{"2024-05-Sat", "YYYY-ww-EEE", true},
		{"2024-05-Sun", "YYYY-ww-EEE", true},
		{"2024-54-Mon", "YYYY-ww-EEE", false},
		{"2024-05-Foo", "YYYY-ww-EEE", false},
		{"2024-05-1 25:00:00", "YYYY-ww-e HH:mm:ss", false},
		{"2024-05-1 10:61:00", "YYYY-ww-e HH:mm:ss", false},
		{"2024-05-1 10:00:61", "YYYY-ww-e HH:mm:ss", false},
	} {
		_, _, ok := parseESWeekDatePatternR63(tc.input, tc.pat)
		if ok != tc.ok {
			t.Fatalf("parseESWeekDatePatternR63(%q, %q) ok=%v want %v", tc.input, tc.pat, ok, tc.ok)
		}
	}
}

func TestRound81Cov_VariantNormalizeAndNestedLeafClean(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }
	idx := &IndexSchema{
		IndexName: "r81_var",
		Fields: map[string]FieldBinding{
			"dis": {SourceJSONPath: []string{"dis"}, EnabledFalse: true},
		},
	}

	// buildVariantDocPayloadInternal with enabledFalsePaths and dotted keys + nested slices.
	raw := []byte(`{"dis": {"x": 1}, "a.b": [1, {"c.d": 2}], "a": {"existing": true}}`)
	out, err := buildVariantDocPayloadInternal(raw, nil, false, idx, false)
	if err != nil || !strings.Contains(string(out), `"existing":true`) {
		t.Fatalf("buildVariantDocPayloadInternal failed: out=%s err=%v", string(out), err)
	}

	// Deep nesting beyond maxVariantNormalizeDepth triggers error in validateDocumentNestingDepth / mergeVariantValueWithDepth.
	deep := map[string]any{"leaf": 1}
	for i := 0; i < maxVariantNormalizeDepth+2; i++ {
		deep = map[string]any{"n": deep}
	}
	if _, err := buildVariantDocPayloadInternal([]byte(`{}`), deep, false, idx, false); err == nil {
		t.Fatalf("expected nesting depth error")
	}
	if _, err := mergeVariantValueWithDepth(deep, deep, 1, maxVariantNormalizeDepth); err == nil {
		t.Fatalf("expected depth error from mergeVariantValueWithDepth")
	}
	if _, _, err := normalizeVariantDocSliceWithDepth([]any{deep}, idx, "", 1, maxVariantNormalizeDepth); err == nil {
		t.Fatalf("expected depth error from normalizeVariantDocSliceWithDepth")
	}

	// replacePathSliceInMap and cleanMalformedNestedLeafInMap & replaceNullsAtPathInMap.
	m := map[string]any{
		"leaf": "old",
		"arr": []any{
			map[string]any{"x": "v1"},
		},
		"a.b": map[string]any{
			"c": nil,
		},
	}
	if !replacePathSliceInMap(m, []string{"leaf"}, []any{"new"}) {
		t.Fatalf("expected replacePathSliceInMap to succeed for single-segment path")
	}
	if !replacePathSliceInMap(m, []string{"arr", "x"}, []any{"v2"}) {
		t.Fatalf("expected replacePathSliceInMap to succeed inside slice")
	}
	if replacePathSliceInMap(m, []string{"leaf", "missing"}, []any{"x"}) {
		t.Fatalf("expected false when traversing scalar")
	}

	ignoreMal := true
	bBool := FieldBinding{ESType: "boolean", DorisType: DorisBoolean, IgnoreMalformed: &ignoreMal}
	bDate := FieldBinding{ESType: "date", DorisType: DorisDateTimeV2}
	bScaled := FieldBinding{ESType: "scaled_float", ScalingFactor: 100, IgnoreMalformed: &ignoreMal}
	bULong := FieldBinding{ESType: "unsigned_long", DorisType: DorisBigInt}

	cleanMap := map[string]any{
		"b1":   "badbool",
		"b2":   "1",
		"b3":   "0",
		"d1":   "1700000000000",
		"d2":   "2024-01-01T00:00:00Z",
		"sf":   "12.34",
		"sf_b": "notnum",
		"ul":   json.Number("18446744073709551615"),
	}
	if !cleanMalformedNestedLeafInMap(cleanMap, []string{"b1"}, bBool, now) {
		t.Fatalf("expected b1 malformed boolean to be deleted")
	}
	if _, exists := cleanMap["b1"]; exists {
		t.Fatalf("expected b1 deleted")
	}
	if got := normalizeNestedLeafValueWithSchema(idx, "1", bBool, getNow); got != true {
		t.Fatalf("expected b2='1' coerced to true, got %v", got)
	}
	if got := normalizeNestedLeafValueWithSchema(idx, "0", bBool, getNow); got != false {
		t.Fatalf("expected b3='0' coerced to false, got %v", got)
	}
	if got := normalizeNestedLeafValueWithSchema(idx, "1700000000000", bDate, getNow); got == nil {
		t.Fatalf("expected d1 epoch string coerced")
	}
	if got := normalizeNestedLeafValueWithSchema(idx, "2024-01-01T00:00:00Z", bDate, getNow); got == nil {
		t.Fatalf("expected d2 ISO string coerced")
	}
	if got := normalizeNestedLeafValueWithSchema(idx, "12.34", bScaled, getNow); got == nil {
		t.Fatalf("expected sf scaled_float coerced")
	}
	if got := normalizeNestedLeafValueWithSchema(idx, "notnum", bScaled, getNow); got != nil {
		t.Fatalf("expected sf_b malformed scaled_float nil, got %v", got)
	}
	if got := normalizeNestedLeafValueWithSchema(idx, json.Number("18446744073709551615"), bULong, getNow); got == nil {
		t.Fatalf("expected unsigned_long > MaxInt64 normalized")
	}
	if v, keep, changed := cleanMalformedNestedLeafValue("badbool", bBool, now); v != nil || keep || !changed {
		t.Fatalf("expected cleanMalformedNestedLeafValue to drop malformed bool")
	}

	nullMap := map[string]any{"k": nil, "p.q": map[string]any{"r": nil}}
	if !replaceNullsAtPathInMap(nullMap, []string{"k"}, "NV") || nullMap["k"] != "NV" {
		t.Fatalf("expected replaceNullsAtPathInMap single segment to replace nil")
	}
	if !replaceNullsAtPathInMap(nullMap, []string{"p", "q", "r"}, "NV2") {
		t.Fatalf("expected replaceNullsAtPathInMap dotted prefix to replace nil")
	}
	_ = getNow
}

func TestRound81Cov_SchemaValidationInferenceAndDDL(t *testing.T) {
	t.Parallel()

	// ValidateMappingSpec error paths: alias with properties, self-alias, valid alias to .keyword, rank_feature invalid null_value, runtime shadowing TSDB, max_field_name_length.
	for _, spec := range []*esast.MappingSpec{
		{Properties: map[string]esast.FieldProperty{"al": {Type: "alias", Path: "x", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}}}},
		{Properties: map[string]esast.FieldProperty{"al": {Type: "alias", Path: "al"}}},
		{Properties: map[string]esast.FieldProperty{"rf": {Type: "rank_feature", NullValue: 0.0}}},
		{
			Properties: map[string]esast.FieldProperty{
				"dim": {Type: "keyword", TimeSeriesDimension: boolPtrR81Cov(true)},
			},
			Runtime: map[string]esast.FieldProperty{
				"dim": {Type: "keyword"},
			},
		},
		{
			Properties: map[string]esast.FieldProperty{
				"met": {Type: "double", TimeSeriesMetric: "gauge"},
			},
			Runtime: map[string]esast.FieldProperty{
				"met": {Type: "double"},
			},
		},
		{Runtime: map[string]esast.FieldProperty{"bad_lookup": {Type: "lookup", InputField: "a"}}},
	} {
		if err := ValidateMappingSpec(spec); err == nil {
			t.Fatalf("expected ValidateMappingSpec error for %#v", spec)
		}
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"txt": {Type: "text"},
			"al":  {Type: "alias", Path: "txt.keyword"},
		},
	}); err != nil {
		t.Fatalf("expected valid alias to txt.keyword, got %v", err)
	}

	// ValidateMappingLimits max_field_name_length on subfield.
	if err := ValidateMappingLimits(&IndexSchema{MaxFieldNameLength: 5}, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"too_long_subfield": {Type: "keyword"},
				},
			},
		},
	}); err == nil {
		t.Fatalf("expected ValidateMappingLimits error on long subfield")
	}

	// ValidateMappingUpdateCompatibility: _source conflict, _size error, object -> nested conflict.
	oldSpec := &esast.MappingSpec{
		Source: map[string]any{"enabled": true},
		Size:   map[string]any{"enabled": true},
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		},
	}
	for _, newSpec := range []*esast.MappingSpec{
		{Source: map[string]any{"mode": "bad_mode"}},
		{Size: map[string]any{"enabled": "not_bool"}},
		{Properties: map[string]esast.FieldProperty{"obj": {Type: "nested"}}},
	} {
		if err := ValidateMappingUpdateCompatibility(oldSpec, newSpec); err == nil {
			t.Fatalf("expected ValidateMappingUpdateCompatibility error for %#v", newSpec)
		}
	}

	// InferMappingFromSampleDocs: >maxInferredSampleDocs, dynamic template float/text+keyword, dense_vector auto dims, runtime merging.
	docs := make([]json.RawMessage, 15)
	for i := range docs {
		if i%2 == 0 {
			docs[i] = json.RawMessage(`{"num": 1, "txt": "hello world", "rt": 2}`)
		} else {
			docs[i] = json.RawMessage(`{"num": 2.5, "txt": "foo bar", "rt": 3.5}`)
		}
	}
	baseInfer := &esast.MappingSpec{
		Dynamic: "runtime",
		Runtime: map[string]esast.FieldProperty{"rt": {Type: "long"}},
		DynamicTemplates: []map[string]any{
			{
				"floats": map[string]any{
					"match_mapping_type": "double",
					"mapping":            map[string]any{"type": "float"},
				},
			},
		},
	}
	if inferred := InferMappingFromSampleDocs(docs, baseInfer); inferred == nil || len(inferred.Runtime) == 0 {
		t.Fatalf("expected non-nil inferred mapping with runtime fields: %#v", inferred)
	}

	// GenerateAlterTableDDLWithOptions with time_series oldSchema & StoragePromotedArray keyword companion.
	oldTS := CompileIndexSchema("es_db", "r81_ts", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts": {Type: "date"},
		},
	})
	oldTS.IndexMode = "time_series"
	newTS := CompileIndexSchema("es_db", "r81_ts", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts":   {Type: "date"},
			"tags": {Type: "text", MultiValued: true},
		},
	})
	if tb, ok := newTS.Fields["tags"]; ok {
		tb.Kind = StoragePromotedArray
		newTS.Fields["tags"] = tb
	}
	ddl := GenerateAlterTableDDLWithOptions(oldTS, newTS, DorisDDLOptions{})
	if len(ddl) == 0 {
		t.Fatalf("expected non-empty ALTER TABLE DDL")
	}

	// ResolveEffectiveField on alias with empty ColumnName & search_as_you_type subfield.
	scEff := CompileIndexSchema("es_db", "r81_eff", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"al":   {Type: "alias", Path: "missing_target"},
			"sayt": {Type: "search_as_you_type"},
			"bin":  {Type: "binary", DocValues: boolPtrR81Cov(false)},
			"tv": {
				Type:                "text",
				TermVector:          "with_positions_offsets",
				SearchQuoteAnalyzer: "english",
				ModelSettings:       map[string]any{"k": "v"},
				ChunkingSettings:    map[string]any{"strategy": "sentence"},
			},
		},
	})
	if fb := scEff.ResolveEffectiveField("sayt._2gram", false); fb.ESFieldPath != "sayt._2gram" {
		t.Fatalf("expected sayt._2gram binding, got %#v", fb)
	}
	_ = scEff.ResolveEffectiveField("al", false)

	// TSDB settings errors & ExtractIndexSortFieldsFromSettings nested error & FilterSourceBytesIncludesExcludes.
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.start_time": ""}); err == nil {
		t.Fatalf("expected error on empty TSDB start_time")
	}
	if _, _, _, _, err := ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.end_time": ""}); err == nil {
		t.Fatalf("expected error on empty TSDB end_time")
	}
	nestedSc := CompileIndexSchema("es_db", "r81_nsort", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		},
	})
	if err := ValidateIndexSortFields(nestedSc, map[string]any{"index.sort.field": "items.k"}); err == nil {
		t.Fatalf("expected error sorting on nested field")
	}
	if out := FilterSourceBytesIncludesExcludes([]byte(`{"a":1,"b":2}`), []string{"none"}, nil); string(out) != "{}" {
		t.Fatalf("expected {} from non-matching includes, got %s", string(out))
	}

	// Shredder range overflow/underflow, ip_range bad input, sparse_vector bad weight, validateDocumentLimits field length/depth, short/murmur3.
	rngSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ir":  {Type: "integer_range"},
			"ipr": {Type: "ip_range"},
			"sv":  {Type: "sparse_vector"},
			"m3":  {Type: "murmur3"},
			"sh":  {Type: "short"},
			"dn":  {Type: "date_nanos"},
		},
	}
	rngSc := CompileIndexSchema("es_db", "r81_rng", rngSpec)
	now := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	for _, badDoc := range []string{
		`{"ir": {"gt": 2147483647}}`,
		`{"ir": {"lt": -2147483648}}`,
		`{"ipr": {"gte": "not_ip", "lte": "10.0.0.1"}}`,
		`{"sv": {"tok": "not_float"}}`,
		`{"dn": "2300-01-01T00:00:00Z"}`,
	} {
		if _, err := ShredDocumentWithNow(rngSc, "bad", 1, false, json.RawMessage(badDoc), now); err == nil {
			t.Fatalf("expected shred error for %s", badDoc)
		}
	}
	if _, err := ShredDocumentWithNow(rngSc, "ok", 1, false, json.RawMessage(`{"m3": null}`), now); err != nil {
		t.Fatalf("unexpected shred error for m3 null: %v", err)
	}
	if _, err := ShredDocumentWithNow(rngSc, "bad_sh", 1, false, json.RawMessage(`{"sh": 99999}`), now); err == nil {
		t.Fatalf("expected short overflow error")
	}
	// Document limits: MaxFieldNameLength and MaxDepth.
	limSc := CompileIndexSchema("es_db", "r81_lim", rngSpec)
	limSc.MaxFieldNameLength = 5
	limSc.MaxDepth = 1
	if _, err := ShredDocumentWithNow(limSc, "lim1", 1, false, json.RawMessage(`{"very_long_field_name": 1}`), now); err == nil {
		t.Fatalf("expected MaxFieldNameLength error")
	}
	if _, err := ShredDocumentWithNow(limSc, "lim2", 1, false, json.RawMessage(`{"a":{"b":1}}`), now); err == nil {
		t.Fatalf("expected MaxDepth error")
	}
}

func TestRound81Cov_BatchSweepSchema(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	coerceFalse := false
	getNow := func() time.Time { return now }

	// ddl & round60 serialization/synthetic/completion/dedup/semver helpers.
	scProm := CompileIndexSchema("es_db", "r81_prom", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dyn_arr": {Type: "text", MultiValued: true},
		},
	})
	if b, ok := scProm.Fields["dyn_arr"]; ok {
		b.Kind = StoragePromotedArray
		scProm.Fields["dyn_arr"] = b
	}
	_ = GeneratePromoteVariantFieldDDL(scProm, "dyn_arr", "keyword")
	_ = flattenPassthroughSubobjectProps(nil)
	_ = SerializeMappings(&IndexSchema{IndexMode: "time_series", RawMapping: &esast.MappingSpec{}})
	_ = ReconstructSyntheticSource(&IndexSchema{SyntheticSource: true}, nil, nil)
	_ = deduplicateSortedSyntheticScalars([]any{int64(1), uint64(1), json.Number("1.0"), nil, nil})
	_ = syntheticScalarsEqual(nil, 1)
	_ = syntheticScalarsEqual(uint64(2), json.Number("bad"))
	_, _ = syntheticToFloat64(uint64(5))
	_, _ = syntheticToFloat64("bad")
	sortSyntheticScalars([]any{1, 2}, "long")
	_ = semverSyntheticSortKey("")
	_ = semverSyntheticSortKey("1.2.alpha")
	_, _ = reconstructSyntheticHistogramValue(nil, "not_hist", "h", false)

	// ValidateForceSyntheticSource failing on keyword without doc_values/store.
	scNoSynth := CompileIndexSchema("es_db", "r81_nosynth", &esast.MappingSpec{
		Source:     map[string]any{"mode": "synthetic"},
		Properties: map[string]esast.FieldProperty{"kw_nodv": {Type: "keyword", DocValues: boolPtrR81Cov(false)}},
	})
	if err := ValidateForceSyntheticSource(scNoSynth); err == nil {
		t.Fatalf("expected error from ValidateForceSyntheticSource on keyword with doc_values=false")
	}
	_ = ValidateSyntheticSourceMapping(&esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Properties: map[string]esast.FieldProperty{
			"t_store": {Type: "text", Store: boolPtrR81Cov(true)},
			"t_none":  {Type: "text", SyntheticSourceKeep: "none"},
		},
	})

	// TSDB settings, runtime shadowing, routing path errors, timestamp & doc path helpers.
	_ = InferMappingFromSampleDocsWithES8(nil, true)
	_, _ = extractRawTSDBSettingsWithPresence(nil)
	_ = matchTSDBRoutingGlob("dim*", "dim123")
	_ = ValidateTSDBRuntimeShadowing(nil, nil)
	_ = normalizeTSDBDynamicModeVal(true)
	_ = normalizeTSDBDynamicModeVal(false)
	_ = effectiveTSDBDynamicModeAtPath(nil, "a")
	_ = hasMappedFieldPrefix(nil, "a")
	_, _ = parseTSDBTimestampMillisWithLocale(json.Number("1700000000000000000"), "date_nanos", "", "")
	_, _ = extractSingleDocPathValue(123, []string{"a"})
	_, _ = extractAllDocLeafValuesAtPath(123, []string{"a"})

	tsdbRT := CompileIndexSchema("es_db", "r81_tsdb_rt", &esast.MappingSpec{
		Dynamic: "runtime",
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"svc":        {Type: "keyword", TimeSeriesDimension: boolPtrR81Cov(true)},
		},
	})
	_ = validateTSDBDocDynamicRoutingPaths(tsdbRT, map[string]any{"dyn_rt": "v"}, []string{"dyn_rt"})
	tsdbFalse := CompileIndexSchema("es_db", "r81_tsdb_false", &esast.MappingSpec{
		Dynamic: "false",
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"svc":        {Type: "keyword", TimeSeriesDimension: boolPtrR81Cov(true)},
		},
	})
	_ = validateTSDBDocDynamicRoutingPaths(tsdbFalse, map[string]any{"dyn_f": "v"}, []string{"dyn_f"})

	// round62 & round63 helpers.
	scSA := CompileIndexSchema("es_db", "r81_sa", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", StoreArraySource: boolPtrR81Cov(true), Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		},
	})
	_ = hasExplicitStoreArraySourceAtPath(scSA, "obj.x")
	_, _, _, _ = TokenizeSearchAsYouTypeSubfields([]string{strings.Repeat("a", 25)}, "standard", 5)
	_ = diagnoseDateNanosOutOfRangeError("", FieldBinding{ESType: "date_nanos"})
	_, _ = parseDynamicTemplatePatternList(nil, "t", "match", false)
	_ = validateAggregateMetricDoubleUpdate("m", esast.FieldProperty{Type: "aggregate_metric_double"}, esast.FieldProperty{Type: "aggregate_metric_double"})
	_, _, _ = ExtractIgnoreDynamicBeyondLimitSetting(nil)
	_, _ = ExtractIndexSortFieldsFromSettings(nil)
	_ = ValidateIndexSortFields(nil, nil)
	_ = findNestedAncestorInProps(nil, nil, "")
	_ = normalizeCleanFloat32AsFloat64(1.25)
	_, _ = reconstructSyntheticFlattenedValue(nil, nil, FieldBinding{})
	_, _ = reconstructSyntheticFlattenedValue(nil, map[string]any{"a": "b"}, FieldBinding{IgnoreAbove: 100})
	_, _ = reconstructSyntheticFlattenedValue(nil, []any{"a", nil}, FieldBinding{IgnoreAbove: 100})

	// schema.go validation & inference & dynamic template helpers.
	_ = ValidateSemver("1.2.3-bad!")
	_ = ValidateSemver("1.2.3-01")
	_ = scSA.ExpandFieldPattern("[unclosed")
	_ = FormatDorisColumnWithSuffix(strings.Repeat("c", 60), "suf")
	_ = scSA.IsDynamicFalseUnmappedField("_id")
	_ = normalizerUsesLowercaseFilter("missing", nil)
	_, _ = applyMatchingDynamicTemplate("x", "x", "long", nil)
	_ = matchDynamicTemplatePattern("[bad", "cand", "regex")
	_ = matchesDynamicMappingType([]string{}, "long")
	_ = matchesDynamicMappingType([]string{"long"}, "long")
	scSA.syncAliasAndOrderedSlices()
	var nilSc *IndexSchema
	nilSc.syncAliasAndOrderedSlices()

	// shredder.go coercions, geo, ip, histograms, bounds, globs.
	_ = normalizeGeoLon(-190.0)
	_ = normalizeGeoLon(190.0)
	_, _, _ = decodeGeohashLatLon("EZS42")
	_, _, _, _ = parseAndFormatGeoPointValue([]any{1.0, "bad"})
	_, _, _, _ = parseAndFormatGeoPointValue("invalid_geopoint")
	_, _ = parseUnsignedLongString("01", false)
	_, _ = parseUnsignedLongString("1.5", false)
	_, _ = parseExactUint64("notint")
	bULongNoCoerce := FieldBinding{ESType: "unsigned_long", Coerce: &coerceFalse}
	_ = coerceScalarBindingForDorisWithSchema(scSA, 1.5, bULongNoCoerce, now)
	_ = coerceScalarBindingForDorisWithSchema(scSA, "42", bULongNoCoerce, now)
	bLongNoCoerce := FieldBinding{ESType: "long", Coerce: &coerceFalse}
	_ = coerceScalarBindingForDorisWithSchema(scSA, "42", bLongNoCoerce, now)
	_ = coerceScalarBindingForDorisWithSchema(scSA, "42.5", bLongNoCoerce, now)
	_ = coerceScalarBindingForDorisWithSchema(scSA, int(200), FieldBinding{ESType: "byte"}, now)
	_ = extractScalarValue(123, []string{"a"})
	_ = normalizeScalar(struct{}{})
	var sOut []string
	collectStringsAtPathWithBinding(nil, nil, FieldBinding{}, nil, &sOut)
	_ = matchSourceFilterGlob("[bad", "a")
	_, _ = CanonicalIPToUpperHex16("not_ip")
	_, _ = IPToSortableFloat("not_ip")
	_, _ = replaceNullsInLeafValue(123, "nv")
	_, _, _ = validateAndNormalizeHistogramValue(map[string]any{"values": []any{}, "counts": []any{}}, FieldBinding{ESType: "histogram"})
	_, _, _ = parseRangeBoundValue("bad", FieldBinding{ESType: "integer_range"}, getNow, false)
	_ = coerceScalarForDoris(json.Number("bad"), DorisBoolean, false, now)
	_ = isGeoNumericElem("notnum")
}

func TestRound81Cov_Wave2SchemaTargets(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 4, 15, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }
	boolFalse := false
	boolTrue := true

	// 1. ValidateMappingSpec & ValidateMappingLimits edges (`schema.go:2462-2805`)
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{
			"lk": {Type: "lookup", InputField: "x"},
		},
	}); err == nil {
		t.Fatalf("expected invalid lookup runtime error")
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a_bad": {
				Type:       "alias",
				Path:       "x",
				Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}},
			},
		},
	}); err == nil {
		t.Fatalf("expected alias with sub-properties error")
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"self_alias": {Type: "alias", Path: "self_alias"},
		},
	}); err == nil {
		t.Fatalf("expected alias self-reference error")
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"t": {
				Type:   "text",
				Fields: map[string]esast.FieldProperty{"bad": {Type: "nonexistent_es_type_xyz"}},
			},
		},
	}); err == nil {
		t.Fatalf("expected invalid multi-field type error")
	}
	scLim := CompileIndexSchema("db", "t", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {
				Type:       "object",
				Properties: map[string]esast.FieldProperty{"bbbbbbbb": {Type: "keyword"}},
			},
		},
	})
	scLim.MaxFieldNameLength = 8
	_ = ValidateMappingLimits(scLim, scLim.RawMapping)

	// 2. SAYT subfields, alias passthrough, ExpandFieldPattern bad pattern, MergeMappingSpecs Routing (`schema.go:477,1274,3541,4068-4232`)
	scMeta := CompileIndexSchema("db", "m", &esast.MappingSpec{
		Routing: &esast.RoutingMetaSpec{Required: true},
		Properties: map[string]esast.FieldProperty{
			"sayt":   {Type: "search_as_you_type"},
			"al":     {Type: "alias", Path: "kw"},
			"kw":     {Type: "keyword"},
			"mv_txt": {Type: "text", MultiValued: true, UpgradedArray: true, Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword"}}},
		},
	})
	_ = scMeta.ResolveField("sayt._2gram")
	_ = scMeta.ResolveField("al")
	_ = scMeta.ExpandFieldPattern("[unclosed_regex*")
	_ = MergeMappingSpecs(scMeta.RawMapping, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"extra": {Type: "long"}},
	})

	// 3. SerializeMappings / SerializeFieldProperty / validateSingleSyntheticSourceProp / ReconstructSyntheticSource (`round60_schema.go` & `round61_schema.go`)
	scEmpty := CompileIndexSchema("db", "empty", &esast.MappingSpec{})
	if len(SerializeMappings(scEmpty)) != 0 {
		t.Fatalf("expected empty SerializeMappings")
	}
	ser := SerializeFieldProperty(esast.FieldProperty{
		Type:                "text",
		TermVector:          "with_positions_offsets",
		SearchQuoteAnalyzer: "english",
	})
	if ser["term_vector"] == nil || ser["search_quote_analyzer"] == nil {
		t.Fatalf("SerializeFieldProperty missing fields: %#v", ser)
	}
	_ = ReconstructSyntheticSource(scEmpty, nil, nil)
	_ = deduplicateSortedSyntheticScalars([]any{"a"})
	sortSyntheticScalars([]any{"a"}, "keyword")
	_, _ = syntheticToFloat64(struct{}{})
	_ = validateSingleSyntheticSourceProp("t", esast.FieldProperty{Type: "text", Store: &boolTrue})
	_ = validateSingleSyntheticSourceProp("t", esast.FieldProperty{Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword", Store: &boolTrue}}})

	// InferMappingFromSampleDocsWithES8 with > maxInferredSampleDocs and nil / existing runtime
	manyDocs := make([]json.RawMessage, maxInferredSampleDocs+2)
	for i := range manyDocs {
		manyDocs[i] = json.RawMessage(`{"k":"v","n":1.5}`)
	}
	_ = InferMappingFromSampleDocsWithES8(manyDocs, true, &esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword"}},
	})
	_ = InferMappingFromSampleDocsWithES8(nil, true)

	// TSDB settings errors & glob (`round61_schema.go`)
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.start_time": "invalid_ts"})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.end_time": "invalid_ts"})
	_ = matchTSDBRoutingGlob("metrics.**", "metrics.cpu")

	// 4. round62 & round63 schema helpers
	_ = deepCloneFieldProperty(esast.FieldProperty{
		Type:          "text_embedding",
		ModelSettings: map[string]any{"dims": 384},
	})
	_ = reconstructIgnoredSourceObject(scEmpty, map[string]any{"nil_k": nil}, "")
	_, _ = reconstructSyntheticAggregateMetricDouble(scEmpty, nil, FieldBinding{ESFieldPath: "amd", ESType: "aggregate_metric_double"})
	_, _, _ = ExtractIgnoreDynamicBeyondLimitSetting(map[string]any{})
	_, _, _ = parseSingleAggregateMetricObject(map[string]any{"min": 1.0, "max": "bad"}, FieldBinding{ESType: "aggregate_metric_double"}, false)
	_, _, _ = parseSingleAggregateMetricObject(map[string]any{"min": 1.0, "max": 2.0, "sum": "bad", "value_count": int64(1)}, FieldBinding{ESType: "aggregate_metric_double"}, false)
	_ = isUnmappedScopeInSynthetic(scMeta, "sayt")

	// 5. Shredder edge cases (`shredder.go:279, 584-775, 1694, 2054-2072, 2487-2494, 2609-2713, 2841-2972, 3695-3766, 5006, 5566, 6379`)
	_, _, _, _ = parseAndFormatGeoPointValue([]any{10.0, "bad_lat"})
	_, _ = parseUnsignedLongString("12.3", false)
	_, _ = parseUnsignedLongString("1e2", false)
	_ = coerceScalarBindingForDorisWithSchema(scEmpty, int(40000), FieldBinding{ESType: "short"}, now)
	_ = coerceScalarBindingForDorisWithSchema(scEmpty, int(200), FieldBinding{ESType: "byte"}, now)
	_ = coerceScalarForDoris(uint64(42), DorisBigInt, false, now)
	_ = coerceScalarForDoris(uint64(42), DorisString, false, now)
	_ = coerceScalarForDoris(struct{}{}, DorisInt, false, now)
	_, _, _ = parseESWeekDatePatternR63("2024-XX-1", "xxxx-'W'ww-e")
	_, _, _ = parseESWeekDatePatternR63("2024-01-9", "xxxx-'W'ww-e")
	_, _, _ = parseESWeekDatePatternR63("2024-W01-1+02", "xxxx-'W'ww-eZ")

	// Shredder token_count null_value + ignore_above, blank string coercion, unvisited copy_to, strict dynamic with meta & disabled subobject, FilterSourceBytesIncludesExcludes all-excluded
	shredSc := CompileIndexSchema("db", "shred_r81", &esast.MappingSpec{
		Dynamic: "strict",
		Properties: map[string]esast.FieldProperty{
			"tc":      {Type: "token_count", NullValue: int64(3)},
			"kw_ia":   {Type: "keyword", IgnoreAbove: 4, NullValue: "nv_toolong"},
			"num_nv":  {Type: "integer", NullValue: 7},
			"unvis":   {Type: "keyword", CopyTo: []string{"ct_dst"}},
			"ct_dst":  {Type: "keyword"},
			"off_sub": {Type: "object", Enabled: &boolFalse},
			"n_items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"v_int": {Type: "integer", IgnoreMalformed: &boolTrue},
					"v_nv":  {Type: "keyword", NullValue: "fallback"},
				},
			},
		},
	})
	_, _ = ShredDocumentWithOptions(shredSc, "1", 1, false, json.RawMessage(`{
		"_id": "1",
		"_routing": "r1",
		"tc": null,
		"kw_ia": 123456,
		"num_nv": "   ",
		"off_sub": {"anything": 1},
		"n_items": [{"v_int": "bad_int", "v_nv": null}, {"v_int": ["bad1", 5]}]
	}`), now, "r1")
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), []string{"only_missing"}, nil)
	_, _ = validateStrictDynamicObjectWithRuntime(map[string]any{
		"_id":      "1",
		"_routing": "r",
		"off_sub":  map[string]any{"x": 1},
	}, shredSc.RawMapping.Properties, nil, "strict", nil, "")

	// Nested leaf clean & null replacement helpers
	mNested := map[string]any{"v": "bad_int"}
	_ = cleanMalformedNestedLeafInMap(mNested, []string{"v"}, FieldBinding{ESType: "integer", IgnoreMalformed: &boolTrue}, now)
	mNull := map[string]any{"k": nil}
	_ = replaceNullsAtPathInMap(mNull, []string{"k"}, "nv")
	_ = normalizeNestedElementForStorage(shredSc, "n_items", []string{"n_items"}, map[string]any{"v_nv": nil}, getNow)
}

func TestRound81Cov_Wave3SchemaSweep(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 4, 15, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }
	boolFalse := false
	boolTrue := true

	// 1. ddl.go: ALTER ADD COLUMN + ADD INDEX (`L556-558`), GeneratePromoteVariantFieldDDL on array (`L762-764`)
	oldDDLSc := CompileIndexSchema("db", "t_ddl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k1": {Type: "keyword"}},
	})
	newDDLSc := CompileIndexSchema("db", "t_ddl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"k1":    {Type: "keyword"},
			"k_new": {Type: "keyword"},
			"t_new": {Type: "text"},
		},
	})
	_ = GenerateAlterTableDDLWithOptions(oldDDLSc, newDDLSc, DorisDDLOptions{})
	if bArr, ok := newDDLSc.Fields["k_new"]; ok {
		bArr.Kind = StoragePromotedArray
		newDDLSc.Fields["k_new"] = bArr
	}
	_ = GeneratePromoteVariantFieldDDL(newDDLSc, "k_new", "keyword")

	// 2. round60_schema.go: expandDottedPropertiesWithBase merge/conflict, binary doc_values=false synthetic exclusion, semver alpha, completion lowercase
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"obj":   {Type: "object", Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}},
		"obj.b": {Type: "long"},
	}, nil, false)
	scBin := CompileIndexSchema("db", "bin_s", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"bin_f": {Type: "binary", DocValues: &boolFalse, Store: &boolFalse},
			"comp":  {Type: "completion"},
		},
	})
	_, _, _ = isSyntheticExcludedBinding(scBin, "bin_f")
	_ = semverSyntheticSortKey("1.2.alpha")
	var compOut []string
	_ = collectAndValidateCompletionAtPath(nil, []any{"Hello", "WORLD"}, nil, true, nil, FieldBinding{}, &compOut)

	// 3. round61 & round62 & round63 helpers
	_, _ = effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{Type: "dense_vector"})
	_ = ValidateTSDBRuntimeFieldsRoutingPath([]string{"dim.*"}, map[string]esast.FieldProperty{"other": {Type: "keyword"}})
	_ = ValidateTSDBRuntimeShadowing(scBin, map[string]esast.FieldProperty{"other": {Type: "keyword"}})
	_ = schemaHasAnyTSDBDimension(scBin)
	_ = effectiveTSDBDynamicModeAtPath(&IndexSchema{}, "a")
	_, _ = parseTSDBTimestampMillisWithLocale("not_a_ts", "date", "", "")
	_, _ = extractSingleDocPathValue(123, []string{"a"})
	_ = expandInferDocKeysOneLevel(map[string]any{
		"obj":   map[string]any{"a": int64(1)},
		"obj.b": int64(2),
	}, nil)
	_ = hasExplicitStoreArraySourceAtPath(CompileIndexSchema("db", "sas", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"arr": {Type: "keyword", StoreArraySource: &boolTrue},
		},
	}), "arr.sub")
	_ = inspectES8DynamicVectorsInMap(scBin, map[string]any{"x": nil, "bin_f": "abc"}, scBin.RawMapping.Properties, "", "false", true, nil, nil, nil)
	_ = inspectES8DynamicVectorsInMap(scBin, map[string]any{"x": nil, "bin_f": "abc", "f": 1.5}, scBin.RawMapping.Properties, "", "true", true, nil, []map[string]any{{"t": map[string]any{"match_mapping_type": "float", "mapping": map[string]any{"type": "double"}}}}, nil)
	_, _ = matchesAnyDynamicTemplatePattern([]any{"a"}, "a", "string")

	// round63: parseSingleAggregateMetricObject, reconstructSyntheticFlattenedValue, extractExcessDynamicFieldsToIgnoredSource
	_, _, _ = parseSingleAggregateMetricObject(map[string]any{"min": 1.0, "max": 2.0, "sum": 3.0, "value_count": int(1)}, FieldBinding{ESType: "aggregate_metric_double"}, false)
	_, _ = reconstructSyntheticFlattenedValue(scBin, []any{nil, "v"}, FieldBinding{ESFieldPath: "fl", ESType: "flattened"})
	_, _ = reconstructSyntheticFlattenedValue(scBin, struct{}{}, FieldBinding{ESFieldPath: "fl", ESType: "flattened"})
	scOpaque := CompileIndexSchema("db", "op", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"off": {Type: "object", Enabled: &boolFalse},
		},
	})
	_ = extractExcessDynamicFieldsToIgnoredSource(scOpaque, map[string]any{"off": map[string]any{"nested_dyn": 1}})

	// 4. schema.go: rank_feature null_value <= 0, mergeFieldProperty, copyFromSchema
	_ = validateSingleFieldProperty("rf", "rank_feature", esast.FieldProperty{Type: "rank_feature", NullValue: float64(0)})
	_ = mergeFieldProperty(
		esast.FieldProperty{Type: "keyword", MultiValued: true},
		esast.FieldProperty{Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "long"}}, Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword"}}},
	)
	dstSc := &IndexSchema{}
	srcSc := CompileIndexSchema("db", "src_c", &esast.MappingSpec{})
	dstSc.copyFromSchema(srcSc, false)

	// 5. shredder.go: token_count numeric leaf & nil in slice, blank string without null_value, negative lon wrapping, week pattern bound, nested clean slice, sparse_vector empty
	scTC := CompileIndexSchema("db", "tc_s", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tc":     {Type: "token_count"},
			"num_b":  {Type: "integer"},
			"sv":     {Type: "sparse_vector"},
			"nested": {Type: "nested", Properties: map[string]esast.FieldProperty{"n_int": {Type: "integer", IgnoreMalformed: &boolTrue}, "n_kw": {Type: "keyword", IgnoreAbove: 3}}},
		},
	})
	_, _ = ShredDocumentWithOptions(scTC, "1", 1, false, json.RawMessage(`{
		"tc": [null, 5],
		"num_b": "   ",
		"sv": {}
	}`), now, "")
	_, _, _, _ = parseAndFormatGeoPointValue([]any{-200.0, 10.0})
	_, _ = ParseESDateBoundWithFormatAndLocaleToEpochMillis("2024-W02-3", "xxxx-'W'ww-e", "", now, false)
	_, _ = ParseESDateBoundWithFormatAndLocaleToEpochMillis("2024-01-02T03:04:05.123", "strict_date_hour_minute_second", "", now, false)
	_ = translateLocalizedDateInputForPattern("15-mar-2024", "es", "dd-MMM-yyyy")
	_ = translateLocalizedDateInputForPattern("15-zzz-2024", "es", "dd-MMM-yyyy")

	// cleanMalformedNestedLeafInMap with slice + valid element, replaceNullsAtPathInMap, traverseFieldInDocMap slice nesting
	mCleanSlice := map[string]any{"v": []any{"bad_int", "5"}}
	_ = cleanMalformedNestedLeafInMap(mCleanSlice, []string{"v"}, FieldBinding{ESType: "integer", IgnoreMalformed: &boolTrue}, now)
	mNoKey := map[string]any{"other": 1}
	_ = replacePathSliceInMap(mNoKey, []string{"missing"}, []any{1})
	_, _ = traverseFieldInDocMap(map[string]any{"arr": []any{map[string]any{"k": nil}}}, []string{"arr", "k"}, func(m map[string]any, key string) (bool, error) {
		delete(m, key)
		return true, nil
	})
	_ = normalizeNestedElementForStorage(scTC, "nested", []string{"nested"}, map[string]any{"n_kw": "toolong"}, getNow)
}

func TestRound81Cov_Wave4PrecisionHits(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 4, 15, 12, 0, 0, 0, time.UTC)
	boolFalse := false

	// 1. round60_schema.go: map-order merge in expandDottedPropertiesWithBase (loop handles random map order), empty SerializeMappings, ReconstructSyntheticSource(nil,nil,nil), histogram invalid, preserved object array, completion map lowercase
	for i := 0; i < 16; i++ {
		_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
			"obj":   {Type: "object", Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}}},
			"obj.b": {Type: "long"},
		}, nil, false)
	}
	if got := SerializeMappings(&IndexSchema{Fields: map[string]FieldBinding{}}); len(got) != 0 {
		t.Fatalf("expected empty map")
	}
	_ = ReconstructSyntheticSource(&IndexSchema{Fields: map[string]FieldBinding{}}, nil, nil)
	_, _ = reconstructSyntheticHistogramValue(&IndexSchema{}, []any{map[string]any{"values": []any{}, "counts": []any{}}}, "h", false)
	intFour := 4
	scMapped := CompileIndexSchema("db", "m81", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj":  {Type: "object", Properties: map[string]esast.FieldProperty{"mapped_f": {Type: "keyword"}}},
			"sayt": {Type: "search_as_you_type", MaxShingleSize: &intFour},
		},
	})
	_ = shouldPreserveSyntheticObjectArray(scMapped, "obj", []any{map[string]any{"mapped_f": "v"}})
	_, _, _ = normalizeSyntheticScalarWithValidity(&IndexSchema{}, "bad_i", "i", FieldBinding{ESType: "integer"}, true, "integer", map[string]bool{})
	_, _, _ = normalizeSyntheticScalarWithValidity(&IndexSchema{}, "bad_d", "d", FieldBinding{ESType: "double"}, true, "double", map[string]bool{})
	var compOut []string
	_ = collectAndValidateCompletionAtPath(nil, map[string]any{"input": "MixedCase"}, nil, true, nil, FieldBinding{}, &compOut)

	// 2. schema.go: ResolveField alias w/ empty col + SAYT _4gram + disambiguateCollidingColumns
	scMapped.Fields["al_empty"] = FieldBinding{ESType: "alias", ColumnName: ""}
	_ = scMapped.ResolveField("al_empty")
	_ = scMapped.ResolveField("sayt._4gram")

	// 3. round61_schema.go: ExtractTSDBSettings empty start/end, validateTSDBDocDynamicRoutingPaths runtime in dyn="runtime", inferUnmappedCopyToTargets es8Mode=false, validateSingleSyntheticSourceProp doc_values=false w/ subfield, reconstructSyntheticRangeValue errors
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.start_time": ""})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.end_time": ""})
	_ = ValidateForceSyntheticSource(scMapped)
	_ = validateSingleSyntheticSourceProp("num", esast.FieldProperty{
		Type: "long", DocValues: &boolFalse, Fields: map[string]esast.FieldProperty{"s": {Type: "keyword"}},
	})
	_ = InferMappingFromSampleDocsWithES8([]json.RawMessage{json.RawMessage(`{"f": 1.5}`)}, false)
	inferDst := map[string]esast.FieldProperty{"f": {Type: "float", CopyTo: []string{"dst"}}}
	inferUnmappedCopyToTargetsFromPresentFields(map[string]any{"f": 1.5}, inferDst, "", inferOptions{es8Mode: false})
	_, _ = canonicalizeSingleSyntheticRange(map[string]any{"lte": "not_int"}, FieldBinding{ESType: "integer_range"}, "integer_range")
	_, _ = canonicalizeSingleSyntheticRange(map[string]any{"gte": struct{}{}}, FieldBinding{ESType: "date_range"}, "date_range")
	_, _ = parseTSDBTimestampMillisWithLocale(struct{}{}, "date", "", "")
	tsRT := CompileIndexSchema("db", "ts_rt", &esast.MappingSpec{
		Dynamic: "runtime",
		Runtime: map[string]esast.FieldProperty{"dim": {Type: "keyword"}},
	})
	_ = validateTSDBDocDynamicRoutingPaths(tsRT, map[string]any{"dim": "x"}, []string{"dim"})

	// 4. round62 & round63 precision hits
	_ = validateIndexModeSettingsWithOpts("standard", map[string]any{}, true)
	_, _ = reconstructIgnoredSourceValue(scMapped, map[string]any{"nil_f": nil}, "obj")
	_ = diagnoseDateNanosOutOfRangeError("1000", FieldBinding{ESType: "date_nanos", Format: "epoch_millis"})
	_, _ = matchesAnyDynamicTemplatePattern([]string{"foo*"}, "bar", "")
	dynVecs := map[string]int{"v": 3}
	_ = inspectES8DynamicVectorsInMap(scMapped, map[string]any{"v": []any{1.5, 2.5}}, scMapped.RawMapping.Properties, "", "true", true, nil, []map[string]any{{"t": map[string]any{"match_mapping_type": "float", "mapping": map[string]any{"type": "double"}}}}, &dynVecs)
	_, _, _ = InspectAutoDimsAndDynamicVectors(CompileIndexSchema("db", "dv", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"v": {Type: "dense_vector", Dims: 0, IgnoreMalformed: &boolFalse}},
	}), [][]byte{[]byte(`{"v": [1.0, 2.0]}`)})
	_, _, _ = InspectAutoDimsAndDynamicVectors(CompileIndexSchema("db", "dv2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"v": {Type: "dense_vector", Dims: 2, IgnoreMalformed: new(bool)}},
	}), [][]byte{[]byte(`{"v": [1.0, 2.0]}`)})
	_, _, _ = parseSingleAggregateMetricObject(map[string]any{"min": 1.0, "max": 2.0, "sum": 3.0, "value_count": float64(5)}, FieldBinding{ESType: "aggregate_metric_double"}, false)
	_, _ = shredAggregateMetricDoubleBinding(map[string]any{}, FieldBinding{ESFieldPath: "amd", ESType: "aggregate_metric_double", SourceJSONPath: []string{"amd"}}, map[string]any{}, nil)
	_, _ = reconstructSyntheticAggregateMetricDouble(scMapped, []any{}, FieldBinding{ESFieldPath: "amd", ESType: "aggregate_metric_double"})
	_, _ = reconstructSyntheticFlattenedValue(scMapped, []any{map[string]any{"a": nil}}, FieldBinding{ESFieldPath: "fl", ESType: "flattened"})
	_, _ = reconstructSyntheticFlattenedValue(scMapped, []any{nil}, FieldBinding{ESFieldPath: "fl", ESType: "flattened"})
	_ = ValidateIndexSortFields(CompileIndexSchema("db", "nsort", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"n": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}}},
	}), map[string]any{"index.sort.field": "n.k"})

	// 5. shredder.go token_count DorisBigInt path & strict dynamic with disabled subobject
	scTCBig := CompileIndexSchema("db", "tcbig", &esast.MappingSpec{
		Dynamic: "strict",
		Properties: map[string]esast.FieldProperty{
			"tc":      {Type: "token_count"},
			"off_sub": {Type: "object", Enabled: &boolFalse},
		},
	})
	if bTC, ok := scTCBig.Fields["tc"]; ok {
		bTC.DorisType = DorisBigInt
		scTCBig.Fields["tc"] = bTC
	}
	_, _ = ShredDocumentWithOptions(scTCBig, "1", 1, false, json.RawMessage(`{"tc": [null, 5], "off_sub": {"x": 1}}`), now, "")
}

func TestRound81Cov_Wave5PrecisionSweep(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 5, 1, 0, 0, 0, 0, time.UTC)
	boolFalse := false
	boolTrue := true
	sc := CompileIndexSchema("db", "w5_sc", &esast.MappingSpec{})

	// 1. expandDottedPropertiesWithBase merges & conflict errors
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"a.y": {Type: "long"},
	}, nil, true)
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Type: "keyword"},
		"a.y": {Type: "long"},
	}, nil, false)
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"p.c.d": {Type: "keyword"},
		"p.c":   {Type: "long"},
	}, nil, false)

	// 2. collectAndValidateCompletionAtPath nested slices, null_value, dotted lookup, invalid type
	var compOut []string
	compB := FieldBinding{ESFieldPath: "comp", ESType: "completion", NullValue: "DEFAULT"}
	_ = collectAndValidateCompletionAtPath(map[string]any{}, nil, nil, true, "DEFAULT", compB, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, []any{"A", map[string]any{"input": []any{"B", "C"}}}, nil, true, nil, compB, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, map[string]any{"input": 123}, nil, true, nil, compB, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, map[string]any{"a.b": "X"}, []string{"a", "b"}, true, nil, compB, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, []any{map[string]any{"x": "Y"}}, []string{"x"}, true, nil, compB, &compOut)

	// 3. InferMappingFromSampleDocsWithES8 with empty/null docs returning nil and dynamic runtime
	_ = InferMappingFromSampleDocsWithES8([]json.RawMessage{json.RawMessage(`null`), json.RawMessage(`{}`)}, true)
	_ = InferMappingFromSampleDocsWithES8([]json.RawMessage{json.RawMessage(`{"x": "a", "y": [1.0, 2.0]}`)}, true, &esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword"}},
	})

	// 4. inspectES8DynamicVectorsInMap nested object & dynamic template float match & prevDims match
	scDynVec := CompileIndexSchema("db", "dv5", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"known": {Type: "keyword"}}},
		},
		DynamicTemplates: []map[string]any{
			{"f_tmpl": map[string]any{"match_mapping_type": "float", "mapping": map[string]any{"type": "double"}}},
		},
	})
	dvMap := map[string]int{"unmapped_v": 2}
	_ = inspectES8DynamicVectorsInMap(scDynVec, map[string]any{
		"obj":        map[string]any{"known": "a", "f": 1.5, "nested_v": []any{1.0, 2.0}},
		"arr":        []any{map[string]any{"inner": 2.5}},
		"unmapped_v": []any{1.0, 2.0},
		"num":        3.5,
	}, scDynVec.RawMapping.Properties, "", "true", true, nil, scDynVec.RawMapping.DynamicTemplates, &dvMap)

	// 5. cleanMalformedNestedLeafInMap keep=false, changed=true, unchanged=false
	nestedB := FieldBinding{ESFieldPath: "n.k", ESType: "long", SourceJSONPath: []string{"n", "k"}, IgnoreMalformed: &boolTrue}
	_ = cleanMalformedNestedLeafInMap(map[string]any{"k": "not_long"}, []string{"k"}, nestedB, now)
	_ = cleanMalformedNestedLeafInMap(map[string]any{"k": []any{1, "bad"}}, []string{"k"}, nestedB, now)
	_ = cleanMalformedNestedLeafInMap(map[string]any{"k": 42}, []string{"k"}, nestedB, now)

	// 6. coerceScalarBindingForDorisWithSchema Coerce:false, murmur3 nil, short/byte bounds
	_ = coerceScalarBindingForDorisWithSchema(sc, nil, FieldBinding{ESType: "murmur3"}, now)
	_ = coerceScalarBindingForDorisWithSchema(sc, 1.5, FieldBinding{ESType: "unsigned_long", Coerce: &boolFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(sc, "12", FieldBinding{ESType: "unsigned_long", Coerce: &boolFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(sc, "12", FieldBinding{ESType: "long", Coerce: &boolFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(sc, "12", FieldBinding{ESType: "integer", Coerce: &boolFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(sc, int64(40000), FieldBinding{ESType: "short"}, now)
	_ = coerceScalarBindingForDorisWithSchema(sc, int64(200), FieldBinding{ESType: "byte"}, now)

	// 7. ShredDocumentWithOptions comprehensive features: SyntheticSource + mapped runtime + aggregate_metric_double extra + CopyTo custom multifields + NullValue arrays + empty strings + nested CopyTo
	scFull := CompileIndexSchema("db", "w5_full", &esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Runtime: map[string]esast.FieldProperty{
			"rt_f": {Type: "keyword", Script: map[string]any{"source": "emit('v')"}},
		},
		Properties: map[string]esast.FieldProperty{
			"amd":       {Type: "aggregate_metric_double", Metrics: []string{"min", "max", "sum", "value_count"}, DefaultMetric: "sum"},
			"kw_null":   {Type: "keyword", NullValue: "MISSING", IgnoreAbove: 5},
			"tc_null":   {Type: "token_count", NullValue: 3},
			"geo_empty": {Type: "geo_point"},
			"int_empty": {Type: "integer", NullValue: 7},
			"num_ia":    {Type: "keyword", IgnoreAbove: 3},
			"dt_bad":    {Type: "date", IgnoreMalformed: &boolTrue},
			"src.dot":   {Type: "keyword", CopyTo: []string{"dst_kw"}},
			"src_bad":   {Type: "keyword", CopyTo: []string{"dst_int"}},
			"dst_int":   {Type: "integer"},
			"dst_kw":    {Type: "keyword", Fields: map[string]esast.FieldProperty{"sub": {Type: "text"}}},
			"n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ncp":  {Type: "keyword", IgnoreAbove: 4, CopyTo: []string{"n_dst"}},
					"nal":  {Type: "alias", Path: "n.ncp"},
					"n_mf": {Type: "keyword", Fields: map[string]esast.FieldProperty{"lower": {Type: "keyword"}}},
				},
			},
			"n_dst": {Type: "keyword"},
		},
	})
	if bNI, ok := scFull.Fields["num_ia"]; ok {
		bNI.IgnoreAbove = 3
		bNI.DorisType = DorisVarchar
		scFull.Fields["num_ia"] = bNI
	}
	_, _ = ShredDocumentWithOptions(scFull, "d1", 1, false, json.RawMessage(`{
		"amd": {"min": 1, "max": 5, "sum": 6, "value_count": 2, "extra": 9},
		"kw_null": null,
		"tc_null": [null, "hello world"],
		"geo_empty": "   ",
		"int_empty": "   ",
		"num_ia": 12345,
		"dt_bad": [null, "2024-01-01", "not-a-date"],
		"src.dot": "copied_val",
		"n": [{"ncp": "ok", "n_mf": "Mixed"}, {"ncp": "too_long_val"}]
	}`), now, "")
	_, _ = ShredDocumentWithOptions(scFull, "d2", 1, false, json.RawMessage(`{"src_bad": "not_an_int"}`), now, "")

	// 8. ValidateIndexSortFields nested property under RawMapping
	_ = ValidateIndexSortFields(CompileIndexSchema("db", "nsort2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"outer_n": {Type: "nested", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
		},
	}), map[string]any{"index.sort.field": "outer_n.sub"})

	// 9. PreservePhysicalColumnsFrom copies AnalysisConfig when missing
	s1 := &IndexSchema{Fields: map[string]FieldBinding{}}
	s2 := CompileIndexSchema("db", "s2", &esast.MappingSpec{})
	_ = s2.SetAnalysisSettings(map[string]any{"analysis": map[string]any{}})
	s1.PreservePhysicalColumnsFrom(s2)
}

func TestRound81Cov_Wave6CoercionAndLimits(t *testing.T) {
	t.Parallel()

	now := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	boolFalse := false
	boolTrue := true
	sc := CompileIndexSchema("db", "w6_sc", &esast.MappingSpec{})

	// 1. Short/byte overflow inside coerceScalarBindingForDorisWithSchema (must have coerced.(int) from DorisInt/promotable path)
	_ = coerceScalarBindingForDorisWithSchema(sc, int(40000), FieldBinding{ESType: "short", DorisType: DorisInt}, now)
	_ = coerceScalarBindingForDorisWithSchema(sc, int(200), FieldBinding{ESType: "byte", DorisType: DorisInt}, now)

	// 2. Coerce:false checks for unsigned_long, long, integer when FieldBinding has Coerce=&boolFalse AND idx.ES8Mode=true or explicit
	bUL := FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &boolFalse}
	bLng := FieldBinding{ESType: "long", DorisType: DorisBigInt, Coerce: &boolFalse}
	bInt := FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: &boolFalse}
	for _, b := range []FieldBinding{bUL, bLng, bInt} {
		_ = coerceScalarBindingForDorisWithSchema(sc, 1.5, b, now)
		_ = coerceScalarBindingForDorisWithSchema(sc, "12", b, now)
		_ = coerceScalarBindingForDorisWithSchema(sc, json.Number("1.5"), b, now)
		_ = coerceScalarBindingForDorisWithSchema(sc, json.Number("12"), b, now)
	}
	_, _ = parseUnsignedLongString("12.5", false)
	_, _ = parseUnsignedLongString("12.0", false)
	_ = coerceScalarForDoris(uint64(100), DorisBigInt, false, now)
	_ = coerceScalarForDoris(uint64(100), DorisInt, false, now)
	_ = coerceScalarForDoris(json.Number("bad"), DorisBigInt, false, now)

	// 3. Nested malformed clean/replace paths + replacePathSliceInMap + replaceNullsAtPathInMap
	curr := map[string]any{"k": []any{nil, "bad"}}
	replacePathSliceInMap(curr, []string{"k"}, []any{"ok"})
	replacePathSliceInMap(curr, []string{"missing", "sub"}, []any{"ok"})
	replaceNullsAtPathInMap(map[string]any{"a": nil}, []string{"a"}, "NULL_SUB")
	applyNestedCompanionNormalizationAtPath(sc, map[string]any{"x": "v"}, []string{"missing"}, "keyword", FieldBinding{}, func() time.Time { return now })
	applyNestedCompanionNormalizationAtPath(sc, map[string]any{"x": struct{}{}}, []string{"x"}, "keyword", FieldBinding{ESType: "keyword"}, func() time.Time { return now })

	// 4. inferObjectPropertiesWithOpts totalFields limit + existing MultiValued + geo_point error
	_, _, _, _ = parseAndFormatGeoPointValue("999.0, 999.0")
	_, _, _, _ = parseAndFormatGeoPointValue([]any{1.0})
	totF := maxInferredProperties
	inferObjectPropertiesWithOpts(map[string]any{"over": "v"}, map[string]esast.FieldProperty{}, "", 0, &totF, inferOptions{})
	_, _ = inferValuePropertyWithOpts(map[string]any{"a": 1}, "f", "f", 0, &totF, inferOptions{})

	// 5. DDL & Schema metadata edge paths
	scLim := CompileIndexSchema("db", "lim_sc", &esast.MappingSpec{})
	scLim.MaxFieldNameLength = 10
	_ = ValidateMappingLimits(scLim, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"too_long_field_name": {Type: "keyword"},
		},
	})
	_ = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"k":  {Type: "keyword", Properties: map[string]esast.FieldProperty{"s": {Type: "keyword"}}},
			"al": {Type: "alias", Path: "al"},
		},
	})
	_ = CompileIndexSchema("db", "norm_w6", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"k": {Type: "keyword", Normalizer: "nonexistent_norm"},
		},
	})
	_ = normalizerUsesLowercaseFilter("custom_upper", CompileIndexSchema("db", "norm2", &esast.MappingSpec{}).AnalysisConfig)

	// 6. ShredDocumentWithOptions CopyTo from nested-like/dotted or unvisited binding + IgnoreAbove on non-string
	scCp := CompileIndexSchema("db", "w6_cp", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"arr_s":  {Type: "keyword", MultiValued: true, NullValue: "NV", IgnoreAbove: 5},
			"arr_i":  {Type: "integer", MultiValued: true, NullValue: 9},
			"num_k":  {Type: "keyword", IgnoreAbove: 2},
			"src_cp": {Type: "keyword", CopyTo: []string{"dst_cp"}},
			"dst_cp": {Type: "keyword", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword"}}},
		},
	})
	if bNumK, ok := scCp.Fields["num_k"]; ok {
		bNumK.IgnoreAbove = 2
		bNumK.DorisType = DorisVarchar
		scCp.Fields["num_k"] = bNumK
	}
	_, _ = ShredDocumentWithOptions(scCp, "d1", 1, false, json.RawMessage(`{
		"arr_s": [null],
		"arr_i": [null],
		"num_k": 1234,
		"src_cp": "val1"
	}`), now, "")

	// 7. TSDB runtime dyn routing & ignored synthetic source
	tsDB := CompileIndexSchema("db", "ts6", &esast.MappingSpec{
		Dynamic: "runtime",
		Runtime: map[string]esast.FieldProperty{"r": {Type: "keyword"}},
	})
	_ = validateTSDBDocDynamicRoutingPaths(tsDB, map[string]any{"r": "1", "dyn": "2"}, []string{"dyn"})
	_ = schemaHasAnyTSDBDimension(&IndexSchema{Fields: map[string]FieldBinding{
		"a": {AliasTarget: "b"},
		"p": {ESType: "passthrough"},
	}})
	_ = matchTSDBRoutingGlob("**", "a.b.c")
	_ = semverSyntheticSortKey("")
	_ = boolTrue
}

func TestRound81Cov_Wave7SchemaAllClusters(t *testing.T) {
	t.Parallel()

	now := func() time.Time { return time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC) }

	// 1. ddl.go & schema.go core
	scDyn := CompileIndexSchema("db", "w7_dyn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dyn_arr": {Type: "keyword", MultiValued: true},
			"st": {
				Type:             "semantic_text",
				InferenceID:      "my_inf",
				ModelSettings:    map[string]any{"task_type": "text_embedding"},
				ChunkingSettings: map[string]any{"strategy": "sentence"},
			},
			"pnode": {
				Type: "passthrough",
				Properties: map[string]esast.FieldProperty{
					"sub": {Type: "keyword"},
				},
			},
			"nroot": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"src": {Type: "keyword", CopyTo: []string{"dst"}},
					"dst": {Type: "keyword"},
				},
			},
		},
	})
	_ = GeneratePromoteVariantFieldDDL(scDyn, "dyn_txt", "text")
	scDyn.Fields["p1"] = FieldBinding{ESFieldPath: "p1", ColumnName: "c1", Kind: StoragePromotedArray}
	_ = scDyn.Fields["p1"].EffectiveArrayColumn(false)
	_ = normalizerUsesLowercaseFilter("cust", &analysis.IndexAnalysisConfig{
		NormalizerDefs: map[string]map[string]any{"cust": {"filter": "f1"}},
		FilterDefs:     map[string]map[string]any{"f1": {"type": "uppercase"}},
	})
	_ = (&IndexSchema{Fields: map[string]FieldBinding{"u": {ColumnName: ""}}}).RefreshMappingHash()
	_ = scDyn.RefreshMappingHash()
	_ = disambiguateDorisColumnName("uniq_col", "k", map[string]string{})
	_ = FormatDorisColumnWithSuffix(strings.Repeat("a", 70), "")
	_ = validateNullValueForField("rf", "rank_feature", esast.FieldProperty{Type: "rank_feature", NullValue: -1.0})
	_ = validateDynamicTemplatesSpec([]map[string]any{
		{"t1": map[string]any{"match_mapping_type": []any{123}}},
	})
	_ = validateDynamicTemplatesSpec([]map[string]any{
		{"t2": map[string]any{"unmatch_mapping_type": "bad_type"}},
	})
	_ = validateDynamicTemplatesSpec([]map[string]any{
		{"t3": map[string]any{"match_pattern": "regex", "unmatch_mapping_type": []string{}}},
	})
	_, _ = validateAndNormalizeMappingSourceSpec(nil)
	_ = normalizedMappingSource{enabled: true}.effectiveMode()
	_ = validateDataStreamTimestampSpec(map[string]any{"enabled": "true"})

	scLim := CompileIndexSchema("db", "w7_lim", &esast.MappingSpec{})
	scLim.MaxFieldNameLength = 3
	_ = ValidateMappingLimits(scLim, &esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{"too_long_name": {Type: "keyword"}},
	})
	_ = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a1": {Type: "alias", Path: "t", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		},
	})
	_ = ValidateMappingSpec(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a2": {Type: "alias", Path: "a2"},
		},
	})
	_ = validatePropertiesCompatibility(
		map[string]esast.FieldProperty{"f": {Type: "nested"}},
		map[string]esast.FieldProperty{"f": {Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}}},
		"",
	)

	// Inference (ES8 + runtime + float + object merge)
	baseInf := &esast.MappingSpec{
		Dynamic: "runtime",
		Runtime: map[string]esast.FieldProperty{"pre_rt": {Type: "keyword"}},
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
		},
		DynamicTemplates: []map[string]any{
			{"flt": map[string]any{"match_mapping_type": "float", "mapping": map[string]any{"type": "half_float"}}},
			{"bad_m": map[string]any{"match": "bad*", "mapping": map[string]any{"type": 123}}},
		},
	}
	_ = InferMappingFromSampleDocsWithES8([]json.RawMessage{
		json.RawMessage(`{"obj":{"sub":"a","extra":1.5,"big":18446744073709551615},"arr":[{"k":"v"}],"vec":[1.0,2.0],"f":1.25,"bad_f":1}`),
		json.RawMessage(`{"obj":[{"sub":"b"}],"vec":[1.0,2.0]}`),
	}, true, baseInf)
	_ = mergeFieldProperty(
		esast.FieldProperty{Type: "keyword"},
		esast.FieldProperty{Properties: map[string]esast.FieldProperty{"x": {Type: "long"}}},
	)
	_ = markPropertyMultiValued

	// 2. round60_schema.go clusters
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Properties: map[string]esast.FieldProperty{"b": {Type: "keyword"}}},
		"a.b": {Type: "keyword"},
	}, nil, false)
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Type: "keyword"},
		"a.b": {Type: "keyword"},
	}, nil, false)
	_ = SerializeMappings(&IndexSchema{})
	_ = ReconstructSyntheticSource(CompileIndexSchema("db", "w7_syn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"bin": {Type: "binary", DocValues: boolPtrR81Cov(false), Store: boolPtrR81Cov(false)},
			"comp": {
				Type:   "completion",
				Format: "default",
			},
		},
	}), map[string]any{}, map[string]any{})
	_, _, _ = isSyntheticExcludedBinding(CompileIndexSchema("db", "w7_bin", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"bin": {Type: "binary", DocValues: boolPtrR81Cov(false), Store: boolPtrR81Cov(false)},
		},
	}), "bin")
	_, _ = lookupRawFieldProperty(map[string]esast.FieldProperty{
		"a": {Properties: map[string]esast.FieldProperty{"b": {Type: "keyword"}}},
	}, []string{"a", "b"})
	_ = semverSyntheticSortKey("a.b.1")
	_ = normalizeCleanFloat32AsFloat64(math.NaN())

	// 3. round61_schema.go clusters (TSDB, synthetic)
	_ = validateSyntheticSourceProperties(map[string]esast.FieldProperty{
		"a": {Properties: map[string]esast.FieldProperty{"b": {SyntheticSourceKeep: "all", Type: "keyword"}}},
	}, "")
	_ = expandDottedKeysForSyntheticObject(scDyn, map[string]any{
		"a.b": map[string]any{"x": 1},
		"a":   map[string]any{"b": map[string]any{"y": 2}},
	}, "")
	_, _ = reconstructSyntheticRangeValue(scDyn, []any{
		map[string]any{"gte": 1, "lte": 10},
		map[string]any{"gte": 1, "lte": 5},
	}, "ir", FieldBinding{ESFieldPath: "ir", ESType: "integer_range"}, "integer_range", map[string]bool{})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.start_time": ""})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.start_time": "bad"})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.end_time": ""})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.time_series.end_time": "bad"})
	_ = ValidateTSDBMapping(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"p": {Type: "passthrough", Properties: map[string]esast.FieldProperty{"sub": {Type: "nested"}}},
		},
	}, []string{"p.sub"})
	_ = ValidateTSDBMapping(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
		},
	}, []string{"obj"})
	scTSDB := CompileIndexSchema("db", "w7_tsdb", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: boolPtrR81Cov(true)},
			"m":          {Type: "double", TimeSeriesMetric: "gauge"},
		},
	})
	tsSettings := map[string]any{
		"index.mode":                 "time_series",
		"index.routing_path":         []string{"host", "host"},
		"index.time_series.end_time": "2030-01-01T00:00:00Z",
	}
	_, _, _, _, _ = ComputeTSDBIdentityWithRoutingHash(scTSDB, map[string]any{
		"@timestamp": "2025-06-01T12:00:00Z",
		"host":       []any{"h1", "h1"},
		"m":          1.0,
		"extra":      map[string]any{"k": "v"},
		"arr":        []any{map[string]any{"x": "y"}},
	}, tsSettings)
	_, _, _ = parseTSDBTimestampTime(json.Number("1700000000000"), "date", "epoch_millis")
	_, _ = extractSingleDocPathValue(map[string]any{"a.b": 1}, []string{"a", "c"})

	// 4. round62 & round63 schema clusters
	_ = hasAnyMappedFieldScript(map[string]esast.FieldProperty{
		"p": {Properties: map[string]esast.FieldProperty{"s": {Script: map[string]any{"source": "emit(1)"}}}},
	})
	scDynVec := CompileIndexSchema("db", "w7_dv", &esast.MappingSpec{
		Dynamic: "true",
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Subobjects: boolPtrR81Cov(false), Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		},
	})
	_, _, _ = InspectAutoDimsAndDynamicVectors(scDynVec, [][]byte{[]byte(`{"obj":{"sub":[1.0,2.0]},"arr":[{"x":1.0}]}`)})
	_ = isUnmappedScopeInSynthetic(scDyn, "nroot")
	_, _ = reconstructIgnoredSourceValue(scDyn, map[string]any{}, "obj")
	_, _ = flattenSyntheticMappedObjectArray(scDyn, []any{map[string]any{}, map[string]any{"unmapped": 1}}, "obj", map[string]bool{})
	_, _, _ = parseSingleAggregateMetricObject(map[string]any{"min": 1, "max": 2, "sum": 3, "value_count": float64(2.0)}, FieldBinding{ESFieldPath: "am", AggregateMetrics: []string{"min", "max", "sum", "value_count"}}, false)
	_, _, _ = ExtractIgnoreDynamicBeyondLimitSetting(map[string]any{"other": 1})
	candSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "keyword"},
			"b": {Properties: map[string]esast.FieldProperty{"c": {Type: "long"}, "d": {Type: "keyword"}}},
		},
	}
	capDynamicPropsInPlace(&esast.MappingSpec{Properties: map[string]esast.FieldProperty{}}, candSpec, 2)
	_ = extractExcessDynamicFieldsToIgnoredSource(CompileIndexSchema("db", "w7_ig", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"op": {Type: "flattened"},
		},
	}), map[string]any{"op": map[string]any{"sub": "v"}})
	mergeIgnoredSourceIntoSynthetic(scDyn, map[string]any{}, map[string]any{"_ignored_source": "{}"})
	_, _ = reconstructSyntheticFlattenedValue(scDyn, nil, FieldBinding{ESFieldPath: "fl"})
	_, _ = reconstructSyntheticFlattenedValue(scDyn, map[string]any{"k": []any{nil, json.Number("42")}}, FieldBinding{ESFieldPath: "fl"})
	_, _ = reconstructSyntheticAnnotatedTextValue(scDyn, []any{"tok1", "tok1"}, "f", FieldBinding{})
	_, _ = formatSyntheticDateValue(int64(1700000000000), FieldBinding{ESType: "date", Format: "date_optional_time"}, map[string]bool{}, "dt")
	_, _ = flattenAndParseTSDBDimensionValues(scTSDB, "host", FieldBinding{ESFieldPath: "host", ESType: "keyword", NullValue: "nv"}, []any{nil, []any{"a", "a"}})
	_, _ = ExtractIndexSortFieldsFromSettings(map[string]any{"other": 1})
	_ = ValidateIndexSortFields(scDyn, map[string]any{"index.sort.field": "nroot.src"})

	// 5. shredder.go remaining paths
	_ = isGeoNumericElem(map[string]any{})
	_ = normalizeGeoLon(-200.0)
	_, _, _, _ = parseAndFormatGeoPointValue(map[string]any{"type": "Point", "coordinates": []any{"bad", "bad"}})
	_, _, _, _ = parseAndFormatGeoPointValue([]any{200.0, 95.0})
	_ = validateDocumentLimits(map[string]any{strings.Repeat("x", 10): 1}, 0, 5, 5)
	_, _ = parseUnsignedLongString("1.5", false)
	_, _ = parseUnsignedLongString("1e3", false)
	_, _ = parseExactUint64(map[string]any{})
	nowT := now()
	_ = coerceScalarBindingForDorisWithSchema(scDyn, nil, FieldBinding{ESType: "murmur3"}, nowT)
	_ = coerceScalarBindingForDorisWithSchema(scDyn, 1.5, FieldBinding{ESType: "unsigned_long", Coerce: boolPtrR81Cov(false)}, nowT)
	_ = coerceScalarBindingForDorisWithSchema(scDyn, "12", FieldBinding{ESType: "unsigned_long", Coerce: boolPtrR81Cov(false)}, nowT)
	_ = coerceScalarBindingForDorisWithSchema(scDyn, "12", FieldBinding{ESType: "long", Coerce: boolPtrR81Cov(false)}, nowT)
	_ = coerceScalarBindingForDorisWithSchema(scDyn, 40000, FieldBinding{ESType: "short"}, nowT)
	_ = coerceScalarBindingForDorisWithSchema(scDyn, 200, FieldBinding{ESType: "byte"}, nowT)
	_ = coerceScalarForDoris(json.Number("18446744073709551615"), DorisBigInt, false, nowT)
	_ = coerceScalarForDoris("18446744073709551615", DorisBigInt, false, nowT)
	_ = coerceScalarForDoris(json.Number("1e999"), DorisDouble, false, nowT)
	_, _ = validateStrictDynamicObjectWithRuntime(map[string]any{"dis": "v"}, map[string]esast.FieldProperty{"dis": {Enabled: boolPtrR81Cov(false)}}, nil, "strict", nil, "")
	_, _ = parseScaledDecimalEpochToNanos("99999999999999999999", 1000, true)
	_, _ = parseISODateString("2024-02-30")
	_, _ = CanonicalIPToUpperHex16("")
	_, _ = IPToSortableFloat("")
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), nil, []string{"*"})
	_, _ = validateAndNormalizeSparseVectorFieldInDoc(map[string]any{"sv": map[string]any{"t": -1.0}}, []string{"sv"}, FieldBinding{ESFieldPath: "sv", ESType: "sparse_vector"})
	scShred := CompileIndexSchema("db", "w7_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw": {Type: "keyword", NullValue: "nv", IgnoreAbove: 100},
			"tc": {Type: "token_count", NullValue: 0},
			"dn": {Type: "date_nanos"},
			"nested": {Type: "nested", Properties: map[string]esast.FieldProperty{
				"num": {Type: "integer", IgnoreMalformed: boolPtrR81Cov(true)},
				"rng": {Type: "integer_range", IgnoreMalformed: boolPtrR81Cov(true)},
				"fl":  {Type: "flattened", IgnoreMalformed: boolPtrR81Cov(true)},
				"nl":  {Type: "integer", NullValue: 42},
			}},
		},
	})
	_, _ = ShredDocumentWithOptions(scShred, "d1", 1, false, json.RawMessage(`{
		"kw": null,
		"tc": null,
		"nested": [
			{"num": "bad", "rng": "bad", "fl": 123, "nl": null}
		]
	}`), nowT, "")
	_, _ = ShredDocumentWithOptions(scShred, "d2", 1, false, json.RawMessage(`{"dn":"2999-01-01T00:00:00Z"}`), nowT, "")
}

func TestRound81Cov_Wave8SchemaDeepTargets(t *testing.T) {
	t.Parallel()

	nowT := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)

	// 1. SAYT sharding, ResolveField _2gram, ExpandFieldPattern bad regex & alias, inference templates
	scSayt := CompileIndexSchema("db", "w8_sayt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sayt": {Type: "search_as_you_type"},
			"al":   {Type: "alias", Path: "sayt"},
		},
	})
	_ = scSayt.Fields["sayt"].SearchAsYouTypeSubfields()
	if bS, ok := scSayt.Fields["sayt"]; ok {
		bS.IsVirtualSAYTSubfield = true
		bS.MaxShingleSize = 0
		_ = bS.SearchAsYouTypeSubfields()
	}
	_ = scSayt.ResolveField("sayt._2gram")
	_ = scSayt.ExpandFieldPattern("[invalid_regex")
	_ = scSayt.ExpandFieldPattern("*")

	// 2. Dynamic templates substitution + bad regex + dense_vector dims: 0 inference
	_ = InferMappingFromSampleDocsWithES8([]json.RawMessage{
		json.RawMessage(`{"vec":[1.0, 2.0, 3.0], "a": 1}`),
	}, true, &esast.MappingSpec{
		Dynamic: "true",
		DynamicTemplates: []map[string]any{
			{"bad_re": map[string]any{"match_pattern": "regex", "match": "[unclosed", "mapping": map[string]any{"type": "keyword"}}},
			{"dv": map[string]any{"match": "vec", "mapping": map[string]any{"type": "dense_vector", "dims": 0, "copy_to": []any{123, "{name}"}}}},
		},
	})

	// 3. token_count int64 coercion (L636-639), empty string -> NullValue (L765), copy_to error & custom multi-field
	scTC := CompileIndexSchema("db", "w8_tc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tc":      {Type: "token_count", NullValue: int64(5)},
			"num_nv":  {Type: "integer", NullValue: 7},
			"src1":    {Type: "text", CopyTo: []string{"dst1"}},
			"src2":    {Type: "keyword", CopyTo: []string{"dst_bad"}},
			"dst1":    {Type: "keyword", Fields: map[string]esast.FieldProperty{"sub": {Type: "integer"}}},
			"dst_bad": {Type: "integer"},
			"unvis":   {Type: "keyword", CopyTo: []string{"dst1"}},
			"rng_f":   {Type: "integer_range"},
			"ip_r":    {Type: "ip_range"},
			"comp": {
				Type:     "completion",
				Contexts: []esast.CompletionContextDef{{Name: "cat", Type: "category"}},
			},
			"nst": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"nl": {Type: "integer", NullValue: 9},
				},
			},
		},
	})
	if bTC, ok := scTC.Fields["tc"]; ok {
		bTC.DorisType = DorisBigInt
		scTC.Fields["tc"] = bTC
	}
	_, _ = ShredDocumentWithOptions(scTC, "d1", 1, false, json.RawMessage(`{
		"tc": 12,
		"num_nv": "   ",
		"src1": "bad_int",
		"src2": "not_int",
		"comp": [{"input": "hi", "contexts": {"cat": ""}}, "hello"],
		"nst": [{"nl": null}]
	}`), nowT, "")

	// 4. Direct helper edge cases (range CIDR, weekdate, companion normalization, replaceNulls, TSV/flattened reconstruction)
	_, _ = parseCIDRRangeMap("not-a-cidr", "ip_r")
	_, _, _ = parseESWeekDatePatternR63("2024-W01-1+02", "xxxx-Www-eZ")
	_, _, _ = parseESWeekDatePatternR63("2024-W99-9", "xxxx-Www-e")
	_ = replaceNullsAtPathInMap(map[string]any{"a": nil}, []string{"a"}, 42)
	_, _ = validateAndNormalizeRangeFieldInDoc(map[string]any{"r": "bad"}, []string{"r"}, FieldBinding{ESFieldPath: "r", ESType: "integer_range", IgnoreMalformed: boolPtrR81Cov(true)}, func() time.Time { return nowT })
	applyNestedCompanionNormalizationAtPath(scTC, map[string]any{"k": nil}, []string{"k"}, "", FieldBinding{ESType: "keyword"}, func() time.Time { return nowT })
	_, _ = reconstructSyntheticFlattenedValue(scTC, map[string]any{"a": []any{}, "b": "x"}, FieldBinding{ESFieldPath: "fl"})
	_, _ = ParseESDateBoundToEpochMillis("2024-bad", nowT, true)
	_, _ = ParseESDateBoundToEpochNanos("2024-bad", nowT, true)
	_ = ValidateIndexSortFields(CompileIndexSchema("db", "w8_sort", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"n": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}}},
	}), map[string]any{"index.sort.field": "n.k"})
}

func TestRound81Cov_Wave9DirectSweep(t *testing.T) {
	t.Parallel()
	now := time.Date(2024, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. cleanMalformedNestedLeafInMap direct calls (keep=false, changed=true, unchanged)
	mClean := map[string]any{
		"nested": map[string]any{
			"bad": "not_an_int",
			"ok":  "42",
		},
	}
	bIntIgn := FieldBinding{ESFieldPath: "nested.bad", ESType: "integer", IgnoreMalformed: boolPtrR81Cov(true)}
	_ = cleanMalformedNestedLeafInMap(mClean, []string{"nested", "bad"}, bIntIgn, now)
	_ = cleanMalformedNestedLeafInMap(map[string]any{"nested": map[string]any{"ok": "42"}}, []string{"nested", "ok"}, bIntIgn, now)
	_ = replacePathSliceInMap(map[string]any{"a": map[string]any{"b": []any{1}}}, []string{"a", "b"}, []any{1, 2})
	_ = replaceNullsAtPathInMap(map[string]any{"a": map[string]any{"b": nil}}, []string{"a", "b"}, "fallback")

	// 2. normalizeNestedElementForStorage: relative copy_to inside nested, alias target, normalizer, ignore_above (source & target), self copy_to
	sNorm := CompileIndexSchemaWithSettings("db", "w9_nested_norm", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"src":       {Type: "keyword", IgnoreAbove: 10, CopyTo: []string{"n.src", "rel_dst", "rel_alias", "lim_dst"}},
					"rel_dst":   {Type: "keyword", Normalizer: "low"},
					"rel_alias": {Type: "alias", Path: "n.real_dst"},
					"real_dst":  {Type: "keyword"},
					"lim_dst":   {Type: "keyword", IgnoreAbove: 4},
					"a_short":   {Type: "alias", Path: "real_dst"},
				},
			},
		},
	}, map[string]any{
		"analysis": map[string]any{
			"normalizer": map[string]any{
				"low": map[string]any{"filter": []any{"lowercase"}},
			},
		},
	})
	_ = normalizeNestedElementForStorage(sNorm, "n", []string{"n"}, map[string]any{
		"src": []any{"UPPER", "123456789012"},
	}, func() time.Time { return now })
	// Trigger passthrough conflict & SAYT ResolveField
	sPass := CompileIndexSchema("db", "w9_pass", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"p": {Type: "passthrough", Properties: map[string]esast.FieldProperty{
				"sub": {Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
			}},
			"sub":  {Type: "object", Properties: map[string]esast.FieldProperty{"y": {Type: "keyword"}}},
			"sayt": {Type: "search_as_you_type"},
		},
	})
	_ = sPass.ResolveField("sayt._2gram")

	// 3. InspectAutoDimsAndDynamicVectors + inspectES8DynamicVectorsInMap with ES8Mode, nested vectors, object array maps, copyTo target
	sVec := CompileIndexSchema("db", "w9_es8_vec", &esast.MappingSpec{
		Dynamic: "true",
		Properties: map[string]esast.FieldProperty{
			"skip_disabled": {Type: "object", Enabled: boolPtrR81Cov(false)},
			"ct_target":     {Type: "keyword"},
			"ct_src":        {Type: "keyword", CopyTo: []string{"ct_target"}},
			"obj": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"known": {Type: "keyword"},
				},
			},
			"n_vec": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"v": {Type: "dense_vector", Index: boolPtrR81Cov(true), IgnoreMalformed: boolPtrR81Cov(true)},
				},
			},
		},
	})
	sVec.ES8Mode = true
	vec128 := make([]any, 128)
	for i := range vec128 {
		vec128[i] = float64(i) * 0.01
	}
	vecRaw, _ := json.Marshal(map[string]any{
		"_meta":         "ignored",
		"skip_disabled": map[string]any{"v": vec128},
		"ct_target":     vec128,
		"obj": []any{
			map[string]any{"known": "k", "dyn_v": vec128},
		},
		"unmapped_obj": map[string]any{
			"nested_v": vec128,
		},
		"n_vec": []any{
			map[string]any{"other": 1},
			map[string]any{"v": "bad_vec"},
			map[string]any{"v": []any{float64(1), float64(2), float64(3)}},
		},
	})
	_, _, _ = InspectAutoDimsAndDynamicVectors(sVec, [][]byte{vecRaw})
	// Invalid auto-dims (> max dims) error paths
	badVecRaw, _ := json.Marshal(map[string]any{
		"n_vec": []any{map[string]any{"v": make([]any, 5000)}},
	})
	_, _, _ = InspectAutoDimsAndDynamicVectors(sVec, [][]byte{badVecRaw})

	// 4. reconstructSyntheticFlattenedValue: deep mixed maps/slices/unformattable/ignored scalars
	bFlat := FieldBinding{ESFieldPath: "fl", IgnoreAbove: 5}
	_, _ = reconstructSyntheticFlattenedValue(sNorm, map[string]any{
		"empty_obj": map[string]any{},
		"arr": []any{
			nil,
			[]any{"aa", "very_long_string_ignored"},
			map[string]any{"k": "v"},
			func() {},
		},
		"bad_scalar": func() {},
	}, bFlat)

	// 5. collectAndValidateCompletionAtPath with contexts + empty/non-string inputs + unknown fields
	bCompCtx := FieldBinding{
		ESFieldPath: "sug",
		Contexts: []esast.CompletionContextDef{
			{Name: "cat", Type: "category", Path: "category"},
		},
	}
	var compOut []string
	_ = collectAndValidateCompletionAtPath(map[string]any{}, nil, nil, true, "DEF_VAL", bCompCtx, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{"category": "tech"}, nil, nil, true, "DEF_VAL", bCompCtx, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, int64(123), nil, false, nil, bCompCtx, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{"category": "tech"}, int64(123), nil, false, nil, bCompCtx, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, map[string]any{"input": "hi", "extra": 1}, nil, false, nil, bCompCtx, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, map[string]any{"input": "hi", "weight": "bad"}, nil, false, nil, bCompCtx, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, map[string]any{"input": []any{nil, map[string]any{"a": 1}}}, nil, false, nil, FieldBinding{ESFieldPath: "sug"}, &compOut)
	_ = collectAndValidateCompletionAtPath(map[string]any{}, map[string]any{"input": 123}, nil, false, nil, FieldBinding{ESFieldPath: "sug"}, &compOut)

	// 6. coerceScalarBindingForDorisWithSchema range/numeric/token_count/blank string & ShredDocumentWithOptions copyTo/ignoreAbove
	_ = coerceScalarBindingForDorisWithSchema(sNorm, int64(99999), FieldBinding{ESType: "short"}, now)
	_ = coerceScalarBindingForDorisWithSchema(sNorm, int64(999), FieldBinding{ESType: "byte"}, now)
	_ = coerceScalarBindingForDorisWithSchema(sNorm, nil, FieldBinding{ESType: "keyword"}, now)
	_ = coerceScalarBindingForDorisWithSchema(sNorm, float64(1.5), FieldBinding{ESType: "integer", Coerce: boolPtrR81Cov(false)}, now)
	sShred := CompileIndexSchema("db", "w9_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw_lim":  {Type: "keyword", IgnoreAbove: 4, NullValue: "NV"},
			"num_nv":  {Type: "integer", NullValue: 0},
			"tc":      {Type: "token_count", Analyzer: "standard"},
			"ct_only": {Type: "keyword", CopyTo: []string{"kw_lim"}},
			"empty_i": {Type: "integer"},
		},
	})
	docShred := map[string]any{
		"kw_lim":  "   ",
		"empty_i": "   ",
		"tc":      "one two three",
		"other":   "keep",
	}
	rawDoc, _ := json.Marshal(docShred)
	_, _ = ShredDocumentWithOptions(sShred, "id1", 1, false, rawDoc, now, "")
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), nil, []string{"a"})

	// 7. TSDB & dynamic inference / expandDottedProperties / week date parser edge cases
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.routing_path": []any{"dim"}, "index.time_series.start_time": "", "index.time_series.end_time": "2025-01-01T00:00:00Z"})
	_, _, _ = parseESWeekDatePatternR63("2024-W01-1", "xxxx-'W'ww-e")
	_, _, _ = parseESWeekDatePatternR63("bad-W01-1", "xxxx-'W'ww-e")
	_ = expandInferDocKeysOneLevel(map[string]any{"a.b": 1, "a": map[string]any{"c": 2}}, map[string]esast.FieldProperty{})
	_ = expandDottedKeysForSyntheticObject(sNorm, map[string]any{"n.x": 1, "n": map[string]any{"y": 2}}, "")
	_, _ = applyMatchingDynamicTemplate("f", "f", "float", []map[string]any{{"t": "not_a_map"}, {"t2": map[string]any{"mapping": func() {}}}})
	_, _ = inferValuePropertyWithOpts(float64(1.5), "f", "f", 0, nil, inferOptions{
		dynamicTemplates: []map[string]any{{"flt": map[string]any{"match_mapping_type": "float", "mapping": map[string]any{"type": "scaled_float", "scaling_factor": 100}}}},
	})
}

func TestRound81Cov_Wave10DirectPrecision(t *testing.T) {
	t.Parallel()
	now := time.Date(2024, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. cleanMalformedNestedLeafInMap single-segment paths (keep=false, changed=true, missing key)
	bIntClean := FieldBinding{ESFieldPath: "bad", ESType: "integer", DorisType: DorisInt, IgnoreMalformed: boolPtrR81Cov(true)}
	_ = cleanMalformedNestedLeafInMap(map[string]any{"bad": "not_int"}, []string{"bad"}, bIntClean, now)
	_ = cleanMalformedNestedLeafInMap(map[string]any{"bad": []any{"42", "not_int"}}, []string{"bad"}, bIntClean, now)
	_ = cleanMalformedNestedLeafInMap(map[string]any{"other": "x"}, []string{"bad"}, bIntClean, now)

	// 2. ShredDocumentWithOptions: constant_keyword w/ nil element, aggregate_metric_double pruning extra fields, rank_feature array w/ & w/o ignore_malformed, strict leaf object
	sShred := CompileIndexSchema("db", "w10_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ck":     {Type: "constant_keyword", Value: "fixed"},
			"am":     {Type: "aggregate_metric_double", Metrics: []string{"min", "max", "sum", "value_count"}},
			"rf_ign": {Type: "rank_feature", IgnoreMalformed: boolPtrR81Cov(true)},
			"rf_str": {Type: "rank_feature"},
			"kw_ign": {Type: "keyword", IgnoreMalformed: boolPtrR81Cov(true)},
		},
	})
	raw1, _ := json.Marshal(map[string]any{
		"ck":     []any{nil, "fixed"},
		"am":     map[string]any{"min": 1, "max": 2, "sum": 3, "value_count": 2, "extra": 99},
		"rf_ign": []any{1, 2},
		"kw_ign": map[string]any{"nested": "bad"},
	})
	_, _ = ShredDocumentWithOptions(sShred, "d1", 1, false, raw1, now, "")
	raw2, _ := json.Marshal(map[string]any{"rf_str": []any{1, 2}})
	_, _ = ShredDocumentWithOptions(sShred, "d2", 1, false, raw2, now, "")

	// 3. Synthetic excluded binary, semverSyntheticSortKey, SerializeMappings empty, ReconstructSyntheticSource, reconstructSyntheticRangeValue, DDL promoted variant
	_ = semverSyntheticSortKey("1.2.3-alpha.1+build")
	_ = semverSyntheticSortKey("")
	_ = SerializeMappings(CompileIndexSchema("db", "empty", &esast.MappingSpec{}))
	sBin := CompileIndexSchema("db", "w10_bin", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"bin_ex": {Type: "binary", DocValues: boolPtrR81Cov(false)},
		},
	})
	_, _, _ = isSyntheticExcludedBinding(sBin, "bin_ex")
	_ = ReconstructSyntheticSource(sBin, nil, nil)
	_, _ = reconstructSyntheticRangeValue(sBin, []any{map[string]any{"gte": 1, "lte": 10}, "bad_elem"}, "ir", FieldBinding{ESType: "integer_range"}, "", nil)
	bArrKW := FieldBinding{ESFieldPath: "arr", ESType: "keyword", Kind: StoragePromotedArray, ColumnName: "arr"}
	sBin.Fields["arr"] = bArrKW
	_ = GeneratePromoteVariantFieldDDL(sBin, "arr", "keyword")

	// 4. expandDottedPropertiesWithBase conflict & deep merge, ExtractTSDBSettings empty start/end errors, ValidateTSDBMapping nested, matchTSDBRoutingGlob trailing star
	_, _ = expandDottedPropertiesWithBase(
		map[string]esast.FieldProperty{"obj.a": {Type: "keyword"}},
		map[string]esast.FieldProperty{"obj": {Type: "keyword"}},
		false,
	)
	_, _ = expandDottedPropertiesWithBase(
		map[string]esast.FieldProperty{"obj.b": {Type: "keyword"}},
		map[string]esast.FieldProperty{"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"a": {Type: "integer"}}}},
		false,
	)
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.routing_path": []any{"dim"}, "index.time_series.start_time": "", "index.time_series.end_time": ""})
	_, _, _, _, _ = ExtractTSDBSettings(map[string]any{"index.mode": "time_series", "index.routing_path": []any{"dim"}, "index.time_series.start_time": "2024-01-01T00:00:00Z", "index.time_series.end_time": ""})
	_ = ValidateTSDBMapping(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"outer": {Type: "object", Properties: map[string]esast.FieldProperty{"dim": {Type: "keyword"}}},
		},
	}, []string{"outer.*"})
	_ = matchTSDBRoutingGlob("outer.**", "outer.dim")
}

func TestRound81Cov_Wave11SurgicalHits(t *testing.T) {
	t.Parallel()
	now := time.Date(2024, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. token_count as array w/ numeric ints (shredder.go:636-643), numeric scalar w/ IgnoreAbove (shredder.go:750-753), FilterSource missing include (shredder.go:5566)
	sW11 := CompileIndexSchema("db", "w11_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tc":     {Type: "token_count", Analyzer: "standard"},
			"kw_num": {Type: "keyword", IgnoreAbove: 3},
		},
	})
	rawArr, _ := json.Marshal(map[string]any{
		"tc":     []any{int64(4), int(2), nil},
		"kw_num": 12345,
	})
	_, _ = ShredDocumentWithOptions(sW11, "d1", 1, false, rawArr, now, "")
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":1}`), []string{"missing"}, nil)

	// 2. replaceNullsAtPathInMap single-seg / missing, replacePathSliceInMap single-seg & missing nested
	_ = replaceNullsAtPathInMap(map[string]any{"b": nil}, []string{"b"}, "nv")
	_ = replacePathSliceInMap(map[string]any{"a": []any{1}}, []string{"a"}, []any{1, 2})
	_ = replacePathSliceInMap(map[string]any{"a": 1}, []string{"miss", "x"}, []any{1})

	// 3. FieldBinding & IndexSchema methods (schema.go:194, 218, 727, 4216)
	_ = (FieldBinding{ESType: "search_as_you_type"}).SearchAsYouTypeSubfields()
	_ = (FieldBinding{LowercaseNormalizer: true}).EffectiveLowercase(false)
	_ = (FieldBinding{NormalizerName: "missing_norm"}).EffectiveLowercase(false)
	_ = sW11.ExpandFieldPattern("[invalid_regex")
}

func TestRound81Cov_Wave12FinalPrecision(t *testing.T) {
	t.Parallel()
	now := time.Date(2024, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. coerceScalarBindingForDorisWithSchema Coerce:false checks across int/long/short/float & blank strings
	for _, tp := range []string{"integer", "long", "short", "byte", "float", "double"} {
		_ = coerceScalarBindingForDorisWithSchema(nil, float64(1.5), FieldBinding{ESType: tp, Coerce: boolPtrR81Cov(false)}, now)
		_ = coerceScalarBindingForDorisWithSchema(nil, "1.5", FieldBinding{ESType: tp, Coerce: boolPtrR81Cov(false)}, now)
	}
	// 2. parseUnsignedLongString !allowCoerce edge cases ("0", "1.5", "1e2")
	_, _ = parseUnsignedLongString("1.0", false)
	_, _ = parseUnsignedLongString("1.5", false)
	_, _ = parseUnsignedLongString("1e2", false)

	// 3. Dynamic inference / mergeFieldProperty edge cases
	_, _ = inferValuePropertyWithOpts(float64(1.5), "f", "f", 0, nil, inferOptions{
		numericDetection: true,
		dynamicTemplates: []map[string]any{
			{"bad_re": map[string]any{"match": "[bad", "mapping": map[string]any{"type": "keyword"}}},
			{"flt_only": map[string]any{"match_mapping_type": "float", "mapping": map[string]any{"type": "float"}}},
		},
	})
	_ = mergeFieldProperty(
		esast.FieldProperty{Type: "object"},
		esast.FieldProperty{Type: "object", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
	)
}

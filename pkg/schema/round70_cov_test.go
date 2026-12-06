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
	"net/netip"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func boolPtrR70(b bool) *bool { return &b }

func TestRound70Cov_AutoPartitionDateTimeFormatting(t *testing.T) {
	t.Parallel()
	// No-op guards
	applyAutoPartitionDateTimeFormatting(nil, map[string]any{})
	applyAutoPartitionDateTimeFormatting(&IndexSchema{}, map[string]any{})
	applyAutoPartitionDateTimeFormatting(&IndexSchema{AutoPartitionInterval: "day", AutoPartitionColumn: "_indexed_at"}, map[string]any{})

	sMillis := &IndexSchema{
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "ts",
		Fields: map[string]FieldBinding{
			"ts": {ESFieldPath: "ts", ESType: "date", ColumnName: "f__ts"},
		},
	}
	// Missing field -> defaultPartitionDT
	row := map[string]any{}
	applyAutoPartitionDateTimeFormatting(sMillis, row)
	if row["f__ts"] != "1970-01-01 00:00:00.000" {
		t.Fatalf("unexpected default partition dt: %v", row["f__ts"])
	}
	// float64, json.Number, empty string, RFC3339Nano string
	row = map[string]any{"f__ts": float64(1700000000123)}
	applyAutoPartitionDateTimeFormatting(sMillis, row)
	if row["f__ts"] != "2023-11-14 22:13:20.123" {
		t.Fatalf("unexpected float64 formatted dt: %v", row["f__ts"])
	}
	row = map[string]any{"f__ts": json.Number("1700000000456")}
	applyAutoPartitionDateTimeFormatting(sMillis, row)
	if row["f__ts"] != "2023-11-14 22:13:20.456" {
		t.Fatalf("unexpected json.Number formatted dt: %v", row["f__ts"])
	}
	row = map[string]any{"f__ts": "   "}
	applyAutoPartitionDateTimeFormatting(sMillis, row)
	if row["f__ts"] != "1970-01-01 00:00:00.000" {
		t.Fatalf("unexpected blank string formatted dt: %v", row["f__ts"])
	}
	row = map[string]any{"f__ts": "2024-02-03T04:05:06.789Z"}
	applyAutoPartitionDateTimeFormatting(sMillis, row)
	if row["f__ts"] != "2024-02-03 04:05:06.789" {
		t.Fatalf("unexpected RFC3339Nano formatted dt: %v", row["f__ts"])
	}

	// date_nanos branch
	sNanos := &IndexSchema{
		AutoPartitionInterval: "hour",
		AutoPartitionColumn:   "ts_ns",
		Fields: map[string]FieldBinding{
			"ts_ns": {ESFieldPath: "ts_ns", ESType: "date_nanos", ColumnName: "f__ts_ns"},
		},
	}
	row = map[string]any{"f__ts_ns": int64(1700000000123000000)}
	applyAutoPartitionDateTimeFormatting(sNanos, row)
	if row["f__ts_ns"] != "2023-11-14 22:13:20.123" {
		t.Fatalf("unexpected date_nanos formatted dt: %v", row["f__ts_ns"])
	}
}

func TestRound70Cov_CoerceScalarBindingAndForDoris(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

	// nil input
	if got := coerceScalarBindingForDorisWithSchema(nil, nil, FieldBinding{ESType: "keyword"}, now); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	if got := coerceScalarForDoris(nil, DorisBigInt, false, now); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}

	// token_count with []string and []any
	tcB := FieldBinding{ESType: "token_count"}
	if got := coerceScalarBindingForDoris(nil, tcB, now); got != nil {
		t.Fatalf("expected nil")
	}
	if got := coerceScalarBindingForDoris([]string{"one two", "three"}, tcB, now); got != int64(3) {
		t.Fatalf("expected 3 tokens from []string, got %v", got)
	}
	if got := coerceScalarBindingForDoris([]any{"alpha beta", 123, "gamma"}, tcB, now); got != int64(3) {
		t.Fatalf("expected 3 tokens from []any, got %v", got)
	}

	// murmur3 types
	m3B := FieldBinding{ESType: "murmur3"}
	for _, v := range []any{"abc", json.Number("42"), true, int64(99)} {
		if got := coerceScalarBindingForDoris(v, m3B, now); got == nil {
			t.Fatalf("expected murmur3 hash for %T", v)
		}
	}
	if got := coerceScalarBindingForDoris(struct{}{}, m3B, now); got != nil {
		t.Fatalf("expected nil for unsupported murmur3 value, got %v", got)
	}

	// Coerce=false branches
	noCoerce := false
	if got := coerceScalarBindingForDoris(float64(1.5), FieldBinding{ESType: "long", Coerce: &noCoerce}, now); got != nil {
		t.Fatalf("expected nil for non-integer float with coerce=false, got %v", got)
	}
	if got := coerceScalarBindingForDoris(json.Number("1.5"), FieldBinding{ESType: "long", Coerce: &noCoerce}, now); got != nil {
		t.Fatalf("expected nil for float json.Number with coerce=false, got %v", got)
	}
	if got := coerceScalarBindingForDoris("1.5", FieldBinding{ESType: "double", Coerce: &noCoerce}, now); got != nil {
		t.Fatalf("expected nil for string double with coerce=false, got %v", got)
	}
	if got := coerceScalarBindingForDoris("true", FieldBinding{ESType: "boolean", Coerce: &noCoerce}, now); got != nil {
		t.Fatalf("expected nil for string boolean with coerce=false, got %v", got)
	}

	// version ES8Mode
	if got := coerceScalarBindingForDoris(" 1.0 ", FieldBinding{ESType: "version", ES8Mode: true}, now); got != nil {
		t.Fatalf("expected nil for untrimmed ES8 version, got %v", got)
	}
	if got := coerceScalarBindingForDoris("1.0-alpha", FieldBinding{ESType: "version", ES8Mode: true}, now); got != "1.0-alpha" {
		t.Fatalf("expected raw version in ES8Mode, got %v", got)
	}

	// rank_feature types
	rfB := FieldBinding{ESType: "rank_feature"}
	for _, v := range []any{int(3), int64(4), uint64(5), json.Number("2.5"), "1.25"} {
		if got := coerceScalarBindingForDoris(v, rfB, now); got == nil {
			t.Fatalf("expected rank_feature float for %T", v)
		}
	}
	if got := coerceScalarBindingForDoris(float64(-1), rfB, now); got != nil {
		t.Fatalf("expected nil for non-positive rank_feature")
	}

	// unsigned_long branches
	ulNoCoerce := FieldBinding{ESType: "unsigned_long", Coerce: &noCoerce}
	if got := coerceScalarBindingForDoris(float64(1.25), ulNoCoerce, now); got != nil {
		t.Fatalf("expected nil for fractional float unsigned_long with coerce=false")
	}
	if got := coerceScalarBindingForDoris(int(-1), ulNoCoerce, now); got != nil {
		t.Fatalf("expected nil for negative int unsigned_long")
	}
	if got := coerceScalarBindingForDoris("123", ulNoCoerce, now); got != nil {
		t.Fatalf("expected nil for string unsigned_long with coerce=false")
	}
	if got := coerceScalarBindingForDoris("not_num", FieldBinding{ESType: "unsigned_long"}, now); got != nil {
		t.Fatalf("expected nil for bad string unsigned_long")
	}
	if got := coerceScalarBindingForDoris(struct{}{}, FieldBinding{ESType: "unsigned_long"}, now); got != nil {
		t.Fatalf("expected nil for struct unsigned_long")
	}

	// signed int fractional/NaN/Inf
	if got := coerceScalarBindingForDoris(math.NaN(), FieldBinding{ESType: "integer"}, now); got != nil {
		t.Fatalf("expected nil for NaN integer")
	}
	if got := coerceScalarBindingForDoris("12.00", FieldBinding{ESType: "integer"}, now); got != 12 && got != int64(12) {
		t.Fatalf("expected 12 for 12.00 integer, got %v (%T)", got, got)
	}

	// coerceScalarForDoris DorisLargeInt, DorisBigInt, DorisInt edge branches
	for _, v := range []any{int64(-5), int(-3), float64(-1), json.Number("-2"), "bad", struct{}{}} {
		if got := coerceScalarForDoris(v, DorisLargeInt, false, now); got != nil {
			t.Fatalf("expected nil for DorisLargeInt(%T=%v), got %v", v, v, got)
		}
	}
	if got := coerceScalarForDoris(json.Number("18446744073709551615"), DorisBigInt, false, now); got != int64(math.MaxInt64) {
		t.Fatalf("expected clamped MaxInt64, got %v", got)
	}
	if got := coerceScalarForDoris("18446744073709551615", DorisBigInt, false, now); got != int64(math.MaxInt64) {
		t.Fatalf("expected clamped MaxInt64 for string, got %v", got)
	}
	if got := coerceScalarForDoris(json.Number("bad"), DorisBigInt, false, now); got != nil {
		t.Fatalf("expected nil for bad json.Number")
	}
	if got := coerceScalarForDoris(struct{}{}, DorisBigInt, false, now); got != nil {
		t.Fatalf("expected nil for struct DorisBigInt")
	}
	if got := coerceScalarForDoris(float64(-1e20), DorisInt, false, now); got != math.MinInt32 {
		t.Fatalf("expected MinInt32 clamp, got %v", got)
	}
	if got := coerceScalarForDoris(json.Number("1e20"), DorisInt, false, now); got != math.MaxInt32 {
		t.Fatalf("expected MaxInt32 clamp for json.Number, got %v", got)
	}
	if got := coerceScalarForDoris(json.Number("-1e20"), DorisInt, false, now); got != math.MinInt32 {
		t.Fatalf("expected MinInt32 clamp for json.Number, got %v", got)
	}
	if got := coerceScalarForDoris("1e20", DorisInt, false, now); got != math.MaxInt32 {
		t.Fatalf("expected MaxInt32 clamp for string, got %v", got)
	}
	if got := coerceScalarForDoris("-1e20", DorisInt, false, now); got != math.MinInt32 {
		t.Fatalf("expected MinInt32 clamp for string, got %v", got)
	}
	if got := coerceScalarForDoris(json.Number("bad"), DorisInt, false, now); got != nil {
		t.Fatalf("expected nil for bad json.Number DorisInt")
	}
}

func TestRound70Cov_ShredDocumentWithNow_And_NestedHelpers(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)

	// nil schema + empty rawSource + invalid JSON
	if _, err := ShredDocumentWithNow(nil, "1", 1, false, []byte(""), now); err != nil {
		t.Fatalf("unexpected error for empty rawSource: %v", err)
	}
	if _, err := ShredDocumentWithNow(nil, "1", 1, false, []byte("null"), now); err == nil {
		t.Fatalf("expected error for null document JSON")
	}

	// _size, _source disabled, MaxNestedObjects exceeded, alias write rejection
	spec := &esast.MappingSpec{
		Size:   map[string]any{"enabled": true},
		Source: map[string]any{"enabled": false},
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "keyword"},
					"val":  {Type: "integer", IgnoreMalformed: boolPtrR70(true)},
					"dt":   {Type: "date", Coerce: boolPtrR70(false), Format: "strict_date_optional_time", IgnoreMalformed: boolPtrR70(true)},
					"flag": {Type: "boolean", Coerce: boolPtrR70(false), IgnoreMalformed: boolPtrR70(true)},
				},
			},
			"title":       {Type: "text", IgnoreAbove: 5, NullValue: "none"},
			"title_alias": {Type: "alias", Path: "title"},
		},
	}
	idx := CompileIndexSchema("es_db", "r70_shred", spec)
	idx.MaxNestedObjects = 1

	// Exceeding MaxNestedObjects
	if _, err := ShredDocumentWithNow(idx, "d1", 1, false, []byte(`{"items":[{"name":"a"},{"name":"b"}]}`), now); err == nil {
		t.Fatalf("expected error when nested objects exceed MaxNestedObjects")
	}
	idx.MaxNestedObjects = 10

	// Writing to alias field rejected
	if _, err := ShredDocumentWithNow(idx, "d2", 1, false, []byte(`{"title_alias":"x"}`), now); err == nil {
		t.Fatalf("expected error writing to alias field")
	}

	// Valid doc with null_value on text (within IgnoreAbove) and malformed nested leaf cleanup
	out, err := ShredDocumentWithNow(idx, "d3", 1, false, []byte(`{"title":null,"items":[{"name":"ok","val":"bad","dt":12345,"flag":"notbool"}]}`), now)
	if err != nil {
		t.Fatalf("ShredDocumentWithNow failed: %v", err)
	}
	if len(out) == 0 {
		t.Fatalf("expected shredded JSON bytes")
	}

	// Direct normalizeNestedLeafValueWithSchema & parseRangeBoundValue & cleanMalformedNestedLeafInMap
	bFlattened := FieldBinding{ESType: "flattened", IgnoreMalformed: boolPtrR70(false)}
	if got := normalizeNestedLeafValueWithSchema(idx, 123, bFlattened, func() time.Time { return now }); got == nil {
		t.Fatalf("expected non-nil flattened fallback")
	}
	bRange := FieldBinding{ESType: "integer_range", IgnoreMalformed: boolPtrR70(false)}
	if got := normalizeNestedLeafValueWithSchema(idx, "bad", bRange, func() time.Time { return now }); got != "bad" {
		t.Fatalf("expected raw val when range ignore_malformed=false, got %v", got)
	}
	bHist := FieldBinding{ESType: "histogram", IgnoreMalformed: boolPtrR70(false)}
	if got := normalizeNestedLeafValueWithSchema(idx, "bad", bHist, func() time.Time { return now }); got != "bad" {
		t.Fatalf("expected raw val when histogram ignore_malformed=false, got %v", got)
	}

	// parseRangeBoundValue edge types
	if _, _, ok := parseRangeBoundValue(nil, FieldBinding{ESType: "integer_range"}, func() time.Time { return now }, false); ok {
		t.Fatalf("expected false for nil range bound")
	}
	if _, _, ok := parseRangeBoundValue(true, FieldBinding{ESType: "integer_range"}, func() time.Time { return now }, false); ok {
		t.Fatalf("expected false for bool range bound")
	}
	if _, _, ok := parseRangeBoundValue(float64(1e40), FieldBinding{ESType: "float_range"}, func() time.Time { return now }, false); ok {
		t.Fatalf("expected false for float32 overflow in float_range")
	}
	if _, _, ok := parseRangeBoundValue(json.Number("1700000000000.0"), FieldBinding{ESType: "date_range"}, func() time.Time { return now }, false); !ok {
		t.Fatalf("expected true for float json.Number in date_range")
	}
	if _, _, ok := parseRangeBoundValue(123, FieldBinding{ESType: "ip_range"}, func() time.Time { return now }, false); ok {
		t.Fatalf("expected false for non-string ip_range")
	}
}

func TestRound70Cov_CanonicalizeSyntheticRange_And_TSDB(t *testing.T) {
	t.Parallel()
	// canonicalizeSingleSyntheticRange edge cases
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{}, FieldBinding{ESType: "integer_range"}, "integer_range"); ok {
		t.Fatalf("expected false for empty map")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": 1, "unknown": 2}, FieldBinding{ESType: "integer_range"}, "integer_range"); ok {
		t.Fatalf("expected false for unknown key")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": 1, "gt": 2}, FieldBinding{ESType: "integer_range"}, "integer_range"); ok {
		t.Fatalf("expected false for conflicting gte/gt bounds")
	}
	// integer_range with int, int64, json.Number float, gt/lt out-of-range
	p, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": int(1), "lte": int64(10)}, FieldBinding{ESType: "integer_range"}, "integer_range")
	if !ok || p.gte != int64(1) || p.lte != int64(10) {
		t.Fatalf("unexpected integer_range pair: %+v ok=%v", p, ok)
	}
	if p2, ok2 := canonicalizeSingleSyntheticRange(map[string]any{"gt": json.Number("2.0"), "lt": "5"}, FieldBinding{ESType: "integer_range"}, "integer_range"); !ok2 || p2.gte != int64(3) || p2.lte != int64(4) {
		t.Fatalf("unexpected gt/lt integer_range: %+v ok=%v", p2, ok2)
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": int64(math.MaxInt32) + 1}, FieldBinding{ESType: "integer_range"}, "integer_range"); ok {
		t.Fatalf("expected overflow rejection")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gt": int64(math.MaxInt32)}, FieldBinding{ESType: "integer_range"}, "integer_range"); ok {
		t.Fatalf("expected gt at maxBound rejection")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"lt": int64(math.MinInt32)}, FieldBinding{ESType: "integer_range"}, "integer_range"); ok {
		t.Fatalf("expected lt at minBound rejection")
	}

	// float_range & double_range NaN / gt / lt
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": "not_float"}, FieldBinding{ESType: "float_range"}, "float_range"); ok {
		t.Fatalf("expected invalid float_range rejection")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"lte": "not_float"}, FieldBinding{ESType: "double_range"}, "double_range"); ok {
		t.Fatalf("expected invalid double_range rejection")
	}

	// date_range with int, int64, float64, gt/lt errors
	if p3, ok3 := canonicalizeSingleSyntheticRange(map[string]any{"gte": int(1000), "lte": float64(2000)}, FieldBinding{ESType: "date_range"}, "date_range"); !ok3 || p3.sortLo != 1000 || p3.sortHi != 2000 {
		t.Fatalf("unexpected date_range pair: %+v ok=%v", p3, ok3)
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gt": "bad_date"}, FieldBinding{ESType: "date_range"}, "date_range"); ok {
		t.Fatalf("expected bad gt date rejection")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"lt": "bad_date"}, FieldBinding{ESType: "date_range"}, "date_range"); ok {
		t.Fatalf("expected bad lt date rejection")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": int64(2000), "lte": int64(1000)}, FieldBinding{ESType: "date_range"}, "date_range"); ok {
		t.Fatalf("expected inverted date_range rejection")
	}

	// ip_range invalid/next/prev/inverted
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gt": "255.255.255.255"}, FieldBinding{ESType: "ip_range"}, "ip_range"); ok {
		t.Fatalf("expected ip_range Next() overflow rejection for ipv4 max")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"lt": "0.0.0.0"}, FieldBinding{ESType: "ip_range"}, "ip_range"); ok {
		t.Fatalf("expected ip_range Prev() underflow rejection for ipv4 min")
	}
	if _, ok := canonicalizeSingleSyntheticRange(map[string]any{"gte": "10.0.0.5", "lte": "10.0.0.1"}, FieldBinding{ESType: "ip_range"}, "ip_range"); ok {
		t.Fatalf("expected inverted ip_range rejection")
	}

	// canonicalizeTSDBDimensionScalar branches
	for _, tc := range []struct {
		raw any
		b   FieldBinding
		ok  bool
	}{
		{int(7), FieldBinding{ESType: "integer"}, true},
		{int64(8), FieldBinding{ESType: "long"}, true},
		{json.Number("9.0"), FieldBinding{ESType: "long"}, true},
		{"10.0", FieldBinding{ESType: "long"}, true},
		{"bad", FieldBinding{ESType: "long"}, false},
		{"bad_u", FieldBinding{ESType: "unsigned_long"}, false},
		{"bad_ip", FieldBinding{ESType: "ip"}, false},
		{"true", FieldBinding{ESType: "boolean"}, true},
		{"false", FieldBinding{ESType: "boolean"}, true},
		{"maybe", FieldBinding{ESType: "boolean"}, false},
		{"bad_dt", FieldBinding{ESType: "date"}, false},
	} {
		_, err := canonicalizeTSDBDimensionScalar("f", tc.b, tc.raw)
		if (err == nil) != tc.ok {
			t.Fatalf("canonicalizeTSDBDimensionScalar(%v, %s) err=%v wantOK=%v", tc.raw, tc.b.ESType, err, tc.ok)
		}
	}

	// ValidateDenseVectorIndexOptions branches
	for _, opts := range []any{
		map[string]any{},
		map[string]any{"type": ""},
		map[string]any{"type": "hnsw", "m": "bad"},
		map[string]any{"type": "hnsw", "m": 999},
		map[string]any{"type": "hnsw", "ef_construction": "bad"},
		map[string]any{"type": "hnsw", "ef_construction": 9999},
		map[string]any{"type": "int8_hnsw", "confidence_interval": 2.0},
		map[string]any{"type": "hnsw", "bogus": 1},
	} {
		if _, err := ValidateDenseVectorIndexOptions("dense_vector", "vec", "float", 4, opts); err == nil {
			t.Fatalf("expected error for ValidateDenseVectorIndexOptions(%v)", opts)
		}
	}
	if norm, err := ValidateDenseVectorIndexOptions("dense_vector", "vec", "float", 4, map[string]any{"type": "hnsw", "rescore_vector": map[string]any{"oversample": 2}}); err != nil || norm["rescore_vector"] == nil {
		t.Fatalf("expected rescore_vector pass-through, norm=%v err=%v", norm, err)
	}

	// ValidateTSDBMapping branches
	if err := ValidateTSDBMapping(nil, nil); err != nil {
		t.Fatalf("expected nil for nil mapping")
	}
	if err := ValidateTSDBMapping(&esast.MappingSpec{Source: map[string]any{"excludes": []string{"a"}}}, nil); err == nil {
		t.Fatalf("expected error for _source.excludes in TSDB")
	}
	if err := ValidateTSDBMapping(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"n": {Type: "nested", Properties: map[string]esast.FieldProperty{
				"d": {Type: "keyword", TimeSeriesDimension: boolPtrR70(true)},
			}},
		},
	}, nil); err == nil {
		t.Fatalf("expected error for nested TSDB dimension")
	}
	if err := ValidateTSDBMapping(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"p": {Type: "passthrough", Properties: map[string]esast.FieldProperty{
				"k": {Type: "keyword", TimeSeriesDimension: boolPtrR70(true)},
			}},
		},
	}, []string{"p.k"}); err != nil {
		t.Fatalf("unexpected error for passthrough child dim: %v", err)
	}
	if err := ValidateTSDBMapping(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{
				"k": {Type: "keyword", TimeSeriesDimension: boolPtrR70(true)},
			}},
		},
	}, []string{"obj.k"}); err != nil {
		t.Fatalf("unexpected error for object child dim: %v", err)
	}
	if err := ValidateTSDBMapping(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"labels": {Type: "flattened", TimeSeriesDimensions: []string{"host"}},
		},
	}, []string{"labels.host"}); err != nil {
		t.Fatalf("unexpected error for flattened routing_path match: %v", err)
	}
}

func TestRound70Cov_SchemaValidation_Merge_And_Infer(t *testing.T) {
	t.Parallel()
	// CopyIndexMappingSettingsFrom non-overwrite fallback branch
	dst := &IndexSchema{}
	src := &IndexSchema{
		TableKeyModel:         "duplicate",
		VectorANNActive:       true,
		VectorNormalizeCosine: true,
		VectorANNMode:         "ivf",
		VectorANNNList:        64,
		AllowUniqueKeyANN:     true,
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "ts",
		VectorANNColumns:      map[string]bool{"f__vec": true},
	}
	dst.CopyIndexMappingSettingsFrom(src)
	if dst.VectorANNMode != "ivf" || dst.VectorANNNList != 64 || !dst.AllowUniqueKeyANN || !dst.VectorANNColumns["f__vec"] {
		t.Fatalf("unexpected CopyIndexMappingSettingsFrom result: %+v", dst)
	}

	// MergeMappingSpecs preserving old Enabled, Subobjects, DateDetection, NumericDetection
	oldSpec := &esast.MappingSpec{
		Enabled:          boolPtrR70(true),
		Subobjects:       boolPtrR70(true),
		DateDetection:    boolPtrR70(false),
		NumericDetection: boolPtrR70(true),
		Properties:       map[string]esast.FieldProperty{"a": {Type: "keyword"}},
	}
	newSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"b": {Type: "long"}},
	}
	merged := MergeMappingSpecs(oldSpec, newSpec)
	if merged.Enabled == nil || !*merged.Enabled || merged.DateDetection == nil || *merged.DateDetection {
		t.Fatalf("expected preserved flags in MergeMappingSpecs: %+v", merged)
	}

	// isValidCartesianPointValue invalid cases
	for _, v := range []any{
		map[string]any{"coordinates": []any{1.0}},
		map[string]any{"x": 1.0},
		map[string]any{"x": 1.0, "y": 2.0, "z": 3.0},
		[]any{1.0},
		[]any{"bad", 2.0},
		"",
		"POINT (1)",
		"1,2,3",
		12345,
	} {
		if isValidCartesianPointValue(v) {
			t.Fatalf("expected invalid cartesian point for %#v", v)
		}
	}

	// validateNullValueForField branches
	if err := validateNullValueForField("rf", "rank_feature", esast.FieldProperty{NullValue: "bad"}); err == nil {
		t.Fatalf("expected error for invalid rank_feature null_value")
	}
	if err := validateNullValueForField("rf", "rank_feature", esast.FieldProperty{NullValue: float64(-1)}); err == nil {
		t.Fatalf("expected error for negative rank_feature null_value")
	}
	if err := validateNullValueForField("rf", "rank_feature", esast.FieldProperty{NullValue: float64(2.5)}); err != nil {
		t.Fatalf("unexpected error for valid rank_feature null_value: %v", err)
	}
	if err := validateNullValueForField("rng", "integer_range", esast.FieldProperty{NullValue: 1}); err == nil {
		t.Fatalf("expected error for null_value on range field")
	}

	// inferValuePropertyWithOpts ES8 float, subobjects=false with dynamic template, dense_vector & 50-string array
	opts := inferOptions{
		es8Mode:       true,
		dateDetection: true,
		subobjects:    true,
		declared:      map[string]string{},
		copyToTargets: map[string]bool{},
	}
	tot := 0
	if prop, ok := inferValuePropertyWithOpts(json.Number("3.14"), "f", "f", 0, &tot, opts); !ok || prop.Type != "float" {
		t.Fatalf("expected ES8 float for decimal json.Number, got %+v ok=%v", prop, ok)
	}
	if prop, ok := inferValuePropertyWithOpts(float64(2.5), "f", "f", 0, &tot, opts); !ok || prop.Type != "float" {
		t.Fatalf("expected ES8 float for float64, got %+v ok=%v", prop, ok)
	}
	// Array of 128 floats in ES8 mode -> dense_vector
	vec := make([]any, 128)
	for i := range vec {
		vec[i] = float64(i) * 0.1
	}
	if prop, ok := inferValuePropertyWithOpts(vec, "v", "v", 0, &tot, opts); !ok || prop.Type != "dense_vector" || prop.Dims != 128 {
		t.Fatalf("expected ES8 dense_vector(128), got %+v ok=%v", prop, ok)
	}
	// Array of 50 strings in ES7 mode -> text with keyword subfield
	strs := make([]any, 50)
	for i := range strs {
		strs[i] = "tag"
	}
	opts7 := inferOptions{
		es8Mode:       false,
		dateDetection: false,
		subobjects:    true,
		declared:      map[string]string{},
		copyToTargets: map[string]bool{},
	}
	if prop, ok := inferValuePropertyWithOpts(strs, "tags", "tags", 0, &tot, opts7); !ok || prop.Type != "text" {
		t.Fatalf("expected text+keyword for 50 strings, got %+v ok=%v", prop, ok)
	}
	// Subobjects=false with object dynamic template
	optsNoSub := opts7
	optsNoSub.subobjects = false
	optsNoSub.dynamicTemplates = []map[string]any{
		{
			"obj_tmpl": map[string]any{
				"match_mapping_type": "object",
				"mapping":            map[string]any{"type": "object"},
			},
		},
	}
	if _, ok := inferValuePropertyWithOpts(map[string]any{"x": 1}, "o", "o", 0, &tot, optsNoSub); ok {
		t.Fatalf("expected false when subobjects=false for object template")
	}
}

func TestRound70Cov_Shredder_TSDB_And_SchemaExtra(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 4, 5, 6, 7, 8, 0, time.UTC)

	// 1. cleanMalformedNestedLeafInMap (!keep, changed, unchanged)
	m := map[string]any{"a": map[string]any{"bad": "not_an_int", "good": []any{int64(42), "bad"}, "ok": int64(7)}}
	if !cleanMalformedNestedLeafInMap(m, []string{"a", "bad"}, FieldBinding{ESType: "integer", IgnoreMalformed: boolPtrR70(true)}, now) {
		t.Fatalf("expected true when malformed leaf deleted")
	}
	if _, exists := m["a"].(map[string]any)["bad"]; exists {
		t.Fatalf("expected malformed leaf removed")
	}
	if !cleanMalformedNestedLeafInMap(m, []string{"a", "good"}, FieldBinding{ESType: "integer", IgnoreMalformed: boolPtrR70(true)}, now) {
		t.Fatalf("expected true when malformed slice element cleaned")
	}
	if cleanMalformedNestedLeafInMap(m, []string{"a", "ok"}, FieldBinding{ESType: "integer"}, now) {
		t.Fatalf("expected false when leaf unchanged")
	}

	// 2. nested copy_to resolving nested-relative target AND alias target (L1090-1101 & L5829-5840)
	ctSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"src":       {Type: "keyword", CopyTo: []string{"alias_dst"}},
					"real":      {Type: "keyword"},
					"alias_dst": {Type: "alias", Path: "items.real"},
				},
			},
			"txt": {Type: "text", IgnoreMalformed: boolPtrR70(true)},
		},
	}
	ctIdx := CompileIndexSchema("es_db", "r70_ct", ctSpec)
	if _, err := ShredDocumentWithNow(ctIdx, "1", 1, false, []byte(`{"items":[{"src":"hello"}],"txt":["ok",{"sub":1}]}`), now); err != nil {
		t.Fatalf("ShredDocumentWithNow nested copy_to failed: %v", err)
	}

	// 3. normalizeNestedLeafValueWithSchema: NormalizerName with non-string + Coerce=false float
	normB := FieldBinding{ESType: "keyword", NormalizerName: "lower"}
	if got := normalizeNestedLeafValueWithSchema(ctIdx, 123, normB, func() time.Time { return now }); got != "123" {
		t.Fatalf("expected normalized string '123', got %v", got)
	}
	noCoerce := false
	if got := normalizeNestedLeafValueWithSchema(ctIdx, "", FieldBinding{ESType: "float", Coerce: &noCoerce}, func() time.Time { return now }); got != nil {
		t.Fatalf("expected nil for empty string float with coerce=false, got %v", got)
	}

	// 4. ParseESDateBoundWithFormatAndLocaleToEpochMillis date formats
	for _, tc := range []struct {
		val string
		fmt string
	}{
		{"2024-05-06T07:08:09Z", "strict_date_time_no_millis"},
		{"2024-05-06", "strict_date"},
		{"2024/05/06", "date"},
	} {
		if _, ok := ParseESDateBoundWithFormatAndLocaleToEpochMillis(tc.val, tc.fmt, "", now, false); !ok {
			t.Fatalf("expected date parse success for %q format %q", tc.val, tc.fmt)
		}
	}

	// 5. LockAutoDims on nested/object property & dims > 4096 error
	vecSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"vec": {Type: "dense_vector"},
				},
			},
		},
	}
	vecIdx := CompileIndexSchema("es_db", "r70_vec", vecSpec)
	if err := vecIdx.LockAutoDims("obj.vec", 5000); err == nil {
		t.Fatalf("expected dims > 4096 error")
	}
	if err := vecIdx.LockAutoDims("obj.vec", 8); err != nil {
		t.Fatalf("LockAutoDims failed: %v", err)
	}

	// 6. ValidateDenseVectorUpdate unindexed -> index_options error
	if err := ValidateDenseVectorUpdate("vec", esast.FieldProperty{Type: "dense_vector", Index: boolPtrR70(false)}, esast.FieldProperty{Type: "dense_vector", IndexOptions: map[string]any{"type": "hnsw"}}); err == nil {
		t.Fatalf("expected conflict error setting index_options on unindexed dense_vector")
	}

	// 7. ExtractTSDBSettings errors
	for _, settings := range []map[string]any{
		{"index.mode": "time_series", "index.time_series.start_time": ""},
		{"index.mode": "time_series", "index.time_series.start_time": "bad_time"},
		{"index.mode": "time_series", "index.time_series.end_time": ""},
		{"index.mode": "time_series", "index.time_series.end_time": "bad_time"},
	} {
		if _, _, _, _, err := ExtractTSDBSettings(settings); err == nil {
			t.Fatalf("expected ExtractTSDBSettings error for %v", settings)
		}
	}

	// 8. effectiveTSDBDynamicModeAtPath & parseTSDBTimestampMillis
	tsdbIdx := CompileIndexSchema("es_db", "r70_tsdb", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"pt":   {Type: "passthrough", TimeSeriesDimension: boolPtrR70(true)},
			"flat": {Type: "flattened"},
		},
	})
	if mode := effectiveTSDBDynamicModeAtPath(tsdbIdx, "pt.sub"); mode != "passthrough_dim" {
		t.Fatalf("expected passthrough_dim, got %q", mode)
	}
	if mode := effectiveTSDBDynamicModeAtPath(tsdbIdx, "flat.sub"); mode != "flattened" {
		t.Fatalf("expected flattened, got %q", mode)
	}
	if ms, ok := parseTSDBTimestampMillis(int64(1700000000000000000), "date_nanos", ""); !ok || ms != 1700000000000 {
		t.Fatalf("expected nanos-to-millis conversion, got %d ok=%v", ms, ok)
	}
	if ms, ok := parseTSDBTimestampMillis(json.Number("1700000000.0"), "date", ""); !ok || ms != 1700000000 {
		t.Fatalf("expected json.Number float ts, got %d ok=%v", ms, ok)
	}

	// 9. schema.go: validateNullValueForField boolean, substituteDynamicTemplatePlaceholders, mergeFieldProperty, SourceDisabled, ValidateMappingSpec runtime composite, validateAndNormalizeMappingSourceSpec
	if err := validateNullValueForField("b", "boolean", esast.FieldProperty{Coerce: boolPtrR70(false), NullValue: "true"}); err == nil {
		t.Fatalf("expected error for string null_value on boolean with coerce=false")
	}
	if err := validateNullValueForField("b", "boolean", esast.FieldProperty{NullValue: "true"}); err != nil {
		t.Fatalf("unexpected error for string 'true' null_value on boolean: %v", err)
	}
	fpSub := esast.FieldProperty{CopyTo: []string{"copy_{name}_{dynamic_type}"}}
	substituteDynamicTemplatePlaceholders(&fpSub, "myf", "long")
	mergedP := mergeFieldProperty(esast.FieldProperty{}, esast.FieldProperty{Type: "keyword"})
	if mergedP.Type != "keyword" {
		t.Fatalf("expected incoming type when existing empty")
	}
	mergedP2 := mergeFieldProperty(esast.FieldProperty{Type: "keyword"}, esast.FieldProperty{})
	if mergedP2.Type != "keyword" {
		t.Fatalf("expected existing type when incoming empty")
	}
	if !(&IndexSchema{SourceConfig: &SourceConfig{Enabled: boolPtrR70(false)}}).SourceDisabled() {
		t.Fatalf("expected SourceDisabled true for SourceConfig.Enabled=false")
	}
	if !(&IndexSchema{RawMapping: &esast.MappingSpec{Source: map[string]any{"mode": "disabled"}}}).SourceDisabled() {
		t.Fatalf("expected SourceDisabled true for RawMapping mode=disabled")
	}
	for _, rt := range []esast.FieldProperty{
		{Type: "composite"},
		{Type: "composite", Fields: map[string]esast.FieldProperty{" ": {Type: "keyword"}}},
		{Type: "composite", Fields: map[string]esast.FieldProperty{"x": {Type: "composite"}}},
		{Type: "composite", Fields: map[string]esast.FieldProperty{"x": {Type: "keyword", Script: "emit(1)"}}},
	} {
		if err := ValidateMappingSpec(&esast.MappingSpec{Runtime: map[string]esast.FieldProperty{"c": rt}}); err == nil {
			t.Fatalf("expected composite runtime validation error for %+v", rt)
		}
	}
	for _, srcCfg := range []map[string]any{
		{"excludes": 123},
		{"compress": "yes"},
		{"compress_threshold": ""},
	} {
		if err := ValidateMappingSpec(&esast.MappingSpec{Source: srcCfg}); err == nil {
			t.Fatalf("expected _source validation error for %v", srcCfg)
		}
	}
}

func TestRound70Cov_Wave2_Shredder_Round61_And_Schema(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)

	// 1. shredder.go: token_count + empty geo_point null_value + invalid geo_point + unsigned_long coerce=false + int8/16 overflow
	tcSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tc":  {Type: "token_count", Analyzer: "standard"},
			"gp":  {Type: "geo_point", NullValue: "10,20"},
			"ul":  {Type: "unsigned_long", Coerce: boolPtrR70(false), IgnoreMalformed: boolPtrR70(true)},
			"b8":  {Type: "byte", IgnoreMalformed: boolPtrR70(true)},
			"s16": {Type: "short", IgnoreMalformed: boolPtrR70(true)},
		},
	}
	tcIdx := CompileIndexSchema("es_db", "r70_w2", tcSpec)
	if _, err := ShredDocumentWithNow(tcIdx, "1", 1, false, []byte(`{"tc":"one two three","gp":"","ul":1.5,"b8":999,"s16":99999}`), now); err != nil {
		t.Fatalf("ShredDocumentWithNow wave2 failed: %v", err)
	}
	for _, badGP := range []any{"1,2,3", "bad,2"} {
		if _, _, _, ok := parseAndFormatGeoPointValue(badGP); ok {
			t.Fatalf("expected invalid geo_point for %v", badGP)
		}
	}
	if got := coerceScalarBindingForDoris(uint64(math.MaxUint64), FieldBinding{ESType: "integer"}, now); got != nil {
		t.Fatalf("expected nil for uint64 overflow on integer")
	}

	// 2. round61_schema.go: validateSyntheticSourceProperties, mergeSyntheticExpandedMaps, resolveDenseVectorIndexType, validateSyntheticSourceField
	errSyn := validateSyntheticSourceProperties(map[string]esast.FieldProperty{
		"t": {Type: "object", Fields: map[string]esast.FieldProperty{
			"sub": {Type: "keyword", SyntheticSourceKeep: "invalid_mode"},
		}},
	}, "")
	if errSyn == nil {
		t.Fatalf("expected invalid synthetic_source_keep error")
	}
	errSyn2 := validateSyntheticSourceProperties(map[string]esast.FieldProperty{
		"t": {Type: "object", Fields: map[string]esast.FieldProperty{
			"sub": {Type: "keyword", SyntheticSourceKeep: "all"},
		}},
	}, "")
	if errSyn2 == nil {
		t.Fatalf("expected unsupported synthetic_source_keep on keyword subfield error")
	}
	mergedMap := mergeSyntheticExpandedMaps(map[string]any{"a": 1}, map[string]any{"b": 2})
	if mergedMap["a"] != 1 || mergedMap["b"] != 2 {
		t.Fatalf("unexpected mergeSyntheticExpandedMaps: %v", mergedMap)
	}
	if _, err := ValidateDenseVectorIndexOptions("dense_vector", "v", "float", 4, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if typ, _ := effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{Type: "dense_vector", Index: boolPtrR70(false)}); typ != "" {
		t.Fatalf("expected empty index type for unindexed dense_vector, got %q", typ)
	}
	if typ, m := effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{Type: "dense_vector"}); typ != "int8_hnsw" || m != 16 {
		t.Fatalf("expected default int8_hnsw/16, got %q/%d", typ, m)
	}
	if err := validateSyntheticSourceProperties(map[string]esast.FieldProperty{"f": {Type: "keyword", DocValues: boolPtrR70(false), Store: boolPtrR70(true)}}, ""); err != nil {
		t.Fatalf("expected nil when store=true with doc_values=false: %v", err)
	}
	if err := validateSyntheticSourceProperties(map[string]esast.FieldProperty{"f": {Type: "keyword", DocValues: boolPtrR70(false)}}, ""); err == nil {
		t.Fatalf("expected error when doc_values=false and store!=true")
	}
	_ = formatRawTSDBSettingValue(float32(12.0))
	_ = formatRawTSDBSettingValue(float32(12.5))
	_ = formatRawTSDBSettingValue(true)

	// 3. schema.go: SetAnalysisSettings, ValidateSemver invalid build ident
	var nilIdx *IndexSchema
	if err := nilIdx.SetAnalysisSettings(nil); err != nil {
		t.Fatalf("expected nil on nil IndexSchema.SetAnalysisSettings")
	}
	if err := tcIdx.SetAnalysisSettings(map[string]any{"analysis": map[string]any{"analyzer": map[string]any{"bad": map[string]any{"type": "custom"}}}}); err == nil {
		t.Fatalf("expected error for invalid custom analyzer without tokenizer")
	}
	if ValidateSemver("1.2.3+") || ValidateSemver("1.2.3+bad!") {
		t.Fatalf("expected invalid semver for empty/bad build ident")
	}
}

func TestRound70Cov_Wave3_Shredder_TSDB_And_Schema(t *testing.T) {
	t.Parallel()
	nowFn := func() time.Time { return time.Date(2025, 5, 1, 12, 0, 0, 0, time.UTC) }

	// 1. shredder.go: ShredDocumentWithNow (token_count, ignore_above non-string, null_value > ignore_above, empty string + null_value, copy_to in nested/alias/disabled)
	igMalTrue := true
	coerceFalse := false
	idx := CompileIndexSchema("es_db", "r70_t", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":       {Type: "keyword", IgnoreAbove: 5, NullValue: "TOO_LONG_NULL"},
			"num_nv":   {Type: "integer", NullValue: float64(99)},
			"num_no":   {Type: "long"},
			"tc":       {Type: "token_count", IgnoreMalformed: &igMalTrue},
			"u64_nc":   {Type: "unsigned_long", Coerce: &coerceFalse},
			"hist":     {Type: "histogram", IgnoreMalformed: &igMalTrue},
			"ir":       {Type: "integer_range"},
			"lr":       {Type: "long_range"},
			"wk_dt":    {Type: "date", Format: "xxxx-'W'ww-e"},
			"disabled": {Type: "object", Enabled: boolPtrR70(false)},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"src":    {Type: "keyword", IgnoreAbove: 4, CopyTo: []string{"dst", "alias_dst"}},
					"dst":    {Type: "keyword"},
					"pt":     {Type: "geo_point", IgnoreMalformed: &igMalTrue},
					"badnum": {Type: "integer", IgnoreMalformed: &igMalTrue},
				},
			},
			"alias_dst": {Type: "alias", Path: "items.dst"},
		},
	})

	docs := []string{
		`{"kw":123456,"num_nv":"","num_no":"  ","tc":["one two","three"],"u64_nc":12.5,"hist":{"values":[1,2],"counts":[3]},"wk_dt":"2025-W18-4","ir":{"gte":1,"lte":10},"lr":{"gt":5,"lt":20},"items":[{"src":"ok","sub.k":"v","pt":["bad"],"badnum":"notint"}]}`,
		`{"kw":null,"tc":"bad","u64_nc":"18446744073709551615","hist":{"values":[3,1],"counts":[1,2]},"ir":{"gte":10,"lte":5},"items":[{"src":"toolongvalue","badnum":42}]}`,
	}
	for _, d := range docs {
		_, _ = ShredDocumentWithNow(idx, "id1", 1, false, []byte(d), nowFn())
	}

	// Direct shredder.go edge helpers
	_, _, _ = parseESWeekDatePatternR63("2025-W01-1", "xxxx-'W'ww-e")
	_, _, _ = parseESWeekDatePatternR63("2025-W52", "GGGG-'W'ww")
	_ = cleanMalformedNestedLeafInMap(
		map[string]any{"a.b": "bad", "arr": []any{map[string]any{"x": "bad"}}},
		[]string{"a", "b"},
		FieldBinding{ESType: "integer", IgnoreMalformed: &igMalTrue},
		nowFn(),
	)
	_ = cleanMalformedNestedLeafInMap(
		map[string]any{"arr": []any{map[string]any{"x": "bad"}}},
		[]string{"arr", "x"},
		FieldBinding{ESType: "integer", IgnoreMalformed: &igMalTrue},
		nowFn(),
	)
	_ = coerceScalarBindingForDorisWithSchema(idx, float64(12.5), FieldBinding{ESType: "unsigned_long", Coerce: &coerceFalse}, nowFn())
	_ = coerceScalarBindingForDorisWithSchema(idx, math.NaN(), FieldBinding{ESType: "unsigned_long"}, nowFn())
	_ = coerceScalarBindingForDorisWithSchema(idx, float64(-1), FieldBinding{ESType: "unsigned_long"}, nowFn())
	_, _, _ = validateAndNormalizeRangeValue(map[string]any{"gte": 1, "lte": 10}, FieldBinding{ESType: "integer_range"}, nowFn)
	_, _, _ = validateAndNormalizeRangeValue(map[string]any{"gt": int64(math.MaxInt64)}, FieldBinding{ESType: "long_range"}, nowFn)
	_, _, _, _ = parseAndFormatGeoPointValue([]any{120.5, 31.2})
	_, _, _, _ = parseAndFormatGeoPointValue([]any{999.0, 999.0})

	// 2. round61_schema.go: canonicalizeSingleSyntheticRange, ComputeTSDBIdentityWithRoutingHash, lockAutoDimsInProps, InferMappingFromSampleDocsWithES8
	for _, tc := range []struct {
		typ string
		raw map[string]any
	}{
		{"integer_range", map[string]any{"gt": float64(1), "lt": float64(10)}},
		{"integer_range", map[string]any{"gte": json.Number("2147483648")}},
		{"long_range", map[string]any{"gte": json.Number("10"), "lte": "20"}},
		{"long_range", map[string]any{"badkey": 1}},
		{"long_range", map[string]any{}},
	} {
		_, _ = canonicalizeSingleSyntheticRange(tc.raw, FieldBinding{ESType: tc.typ}, tc.typ)
	}
	_ = lockAutoDimsInProps(map[string]esast.FieldProperty{
		"host": {Type: "keyword"},
		"sub":  {Properties: map[string]esast.FieldProperty{"region": {Type: "keyword"}}},
	}, []string{"sub", "region"}, 1)
	_ = expandDottedKeysForSyntheticObject(idx, map[string]any{"a.b": 1, "c": []any{map[string]any{"d.e": 2}}}, "")

	tsIdx := CompileIndexSchema("es_db", "r70_ts_t", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: boolPtrR70(true)},
		},
	})
	tsIdx.RoutingPath = []string{"host"}
	tsIdx.TimeSeriesStartTime = "2025-01-01T00:00:00Z"
	tsIdx.TimeSeriesEndTime = "2026-01-01T00:00:00Z"
	for _, doc := range []map[string]any{
		{},
		{"@timestamp": []any{"2025-05-01T00:00:00Z"}},
		{"@timestamp": "not-a-date"},
		{"@timestamp": "2024-01-01T00:00:00Z"},
		{"@timestamp": "2027-01-01T00:00:00Z"},
		{"@timestamp": "2025-05-01T00:00:00Z", "host": "web-1"},
	} {
		_, _, _, _, _ = ComputeTSDBIdentityWithRoutingHash(tsIdx, doc, nil)
	}
	_ = InferMappingFromSampleDocsWithES8([]json.RawMessage{
		json.RawMessage(`{"msg":"hello","num":42,"ts":"2025-05-01T00:00:00Z","nested_obj":{"k":true}}`),
	}, true)

	// 3. schema.go: validateDynamicTemplatesSpec, applyMatchingDynamicTemplate, ValidateMappingSpec, validateNullValueForField
	_ = ValidateMappingSpec(&esast.MappingSpec{
		DynamicTemplates: []map[string]any{
			{"bad_mmt": map[string]any{"match_mapping_type": "invalid_type", "mapping": map[string]any{"type": "keyword"}}},
			{"bad_type": map[string]any{"match": "s_*", "mapping": map[string]any{"type": ""}}},
			{"no_type": map[string]any{"match": "x_*", "mapping": map[string]any{"index": false}}},
		},
	})
	_, _ = applyMatchingDynamicTemplate("str_col", "parent.str_col", "string", []map[string]any{
		{"rule1": map[string]any{
			"match_mapping_type":   "string",
			"unmatch_mapping_type": "long",
			"match":                "str_*",
			"unmatch":              "*_skip",
			"path_match":           "parent.*",
			"path_unmatch":         "other.*",
			"mapping":              map[string]any{"type": "keyword", "ignore_above": 256},
		}},
	})
	_ = validateNullValueForField("n", "integer", esast.FieldProperty{Type: "integer", NullValue: "bad_int"})
	_ = validateNullValueForField("b", "boolean", esast.FieldProperty{Type: "boolean", NullValue: "not_bool"})
}

func TestRound70Cov_Wave4_Synthetic_Metrics_And_DynamicVectors(t *testing.T) {
	t.Parallel()
	// 1. round63_schema.go: aggregate_metric_double, flattened, annotated_text
	aggB := FieldBinding{
		ESFieldPath:      "metrics",
		SourceJSONPath:   []string{"metrics"},
		ESType:           "aggregate_metric_double",
		AggregateMetrics: []string{"min", "max", "sum", "value_count"},
		IgnoreMalformed:  boolPtrR70(true),
	}
	for _, obj := range []map[string]any{
		{"min": math.NaN()},
		{"max": 10.0, "sum": 10.0, "value_count": 1},
		{"min": 1.0, "sum": 10.0, "value_count": 1},
		{"min": 1.0, "max": 10.0, "value_count": 1},
		{"min": 1.0, "max": 10.0, "sum": 10.0},
		{"min": int(1), "max": int64(5), "sum": json.Number("6"), "value_count": int64(2), "extra": "x"},
	} {
		_, _, _ = parseSingleAggregateMetricObject(obj, aggB, true)
	}
	docAM := map[string]any{
		"metrics": []any{
			nil,
			map[string]any{"min": 1.0, "max": 5.0, "sum": 6.0, "value_count": 2},
			map[string]any{"min": "bad"},
			"bad_entry",
		},
	}
	rowAM := map[string]any{}
	_, _ = shredAggregateMetricDoubleBinding(docAM, aggB, rowAM, func(string) {})
	docAllBad := map[string]any{"metrics": []any{map[string]any{"min": "bad"}}}
	_, _ = shredAggregateMetricDoubleBinding(docAllBad, aggB, map[string]any{}, func(string) {})
	_, _ = shredAggregateMetricDoubleBinding(map[string]any{}, aggB, map[string]any{}, func(string) {})

	aggIdx := CompileIndexSchema("es_db", "r70_am", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"metrics": {Type: "aggregate_metric_double", Metrics: []string{"min", "max", "sum", "value_count"}, IgnoreMalformed: boolPtrR70(true)},
			"flat":    {Type: "flattened", IgnoreAbove: 5},
			"ann":     {Type: "annotated_text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}},
		},
	})
	_, _ = reconstructSyntheticAggregateMetricDouble(aggIdx, nil, aggB)
	_, _ = reconstructSyntheticAggregateMetricDouble(aggIdx, map[string]any{"min": 1.0, "max": 2.0, "sum": 3.0, "value_count": 1}, aggB)
	_, _ = reconstructSyntheticAggregateMetricDouble(aggIdx, map[string]any{"min": "bad"}, aggB)
	_, _ = reconstructSyntheticAggregateMetricDouble(aggIdx, []any{nil, map[string]any{"min": 1.0, "max": 2.0, "sum": 3.0, "value_count": 1}, "bad"}, aggB)
	_, _ = reconstructSyntheticAggregateMetricDouble(aggIdx, 123, aggB)
	_, _ = reconstructSyntheticAggregateMetricDouble(aggIdx, 123, FieldBinding{ESFieldPath: "metrics", ESType: "aggregate_metric_double"})

	flatB := FieldBinding{ESFieldPath: "flat", ESType: "flattened", IgnoreAbove: 5}
	_, _ = reconstructSyntheticFlattenedValue(aggIdx, nil, flatB)
	_, _ = reconstructSyntheticFlattenedValue(aggIdx, map[string]any{"a": "ok", "b": "too_long_val", "n": json.Number("42"), "sub": map[string]any{"k": true}, "arr": []any{"x", map[string]any{"z": 1}}}, flatB)

	annB := FieldBinding{ESFieldPath: "ann", ESType: "annotated_text"}
	_, _ = reconstructSyntheticAnnotatedTextValue(aggIdx, nil, "ann", annB)
	_, _ = reconstructSyntheticAnnotatedTextValue(aggIdx, "[hello](world)", "ann", annB)
	_, _ = reconstructSyntheticAnnotatedTextValue(aggIdx, []any{"[a](b)", "[c](d)"}, "ann", annB)
	_, _ = reconstructSyntheticAnnotatedTextValue(aggIdx, 99, "ann", annB)

	// 2. round60_schema.go: normalizeSyntheticScalarWithValidity, reconstructSyntheticHistogramValue, reconstructSyntheticGeoPointValue, shouldPreserveSyntheticObjectArray, SerializeFieldProperty
	ignSet := map[string]bool{"bad_f": true}
	for _, sc := range []struct {
		v    any
		fp   string
		b    FieldBinding
		typ  string
		hasB bool
	}{
		{nil, "f", FieldBinding{}, "keyword", false},
		{"too_long", "f", FieldBinding{IgnoreAbove: 4}, "keyword", true},
		{int(7), "f", FieldBinding{ESType: "long"}, "long", true},
		{uint64(9), "f", FieldBinding{ESType: "long"}, "long", true},
		{"123", "f", FieldBinding{ESType: "long"}, "long", true},
		{"bad", "bad_f", FieldBinding{ESType: "long", IgnoreMalformed: boolPtrR70(true)}, "long", true},
		{"bad", "bad_f", FieldBinding{ESType: "long"}, "long", true},
		{"bad", "bad_f", FieldBinding{ESType: "double"}, "double", true},
		{"bad", "bad_f", FieldBinding{ESType: "date", IgnoreMalformed: boolPtrR70(true)}, "date", true},
		{"bad", "bad_f", FieldBinding{ESType: "date"}, "date", true},
		{"true", "f", FieldBinding{ESType: "boolean"}, "boolean", true},
		{"false", "f", FieldBinding{ESType: "boolean"}, "boolean", true},
		{"notbool", "f", FieldBinding{ESType: "boolean"}, "boolean", true},
		{"badip", "bad_f", FieldBinding{ESType: "ip"}, "ip", true},
		{"AbC", "f", FieldBinding{ESType: "keyword", LowercaseNormalizer: true}, "keyword", true},
		{json.Number("18446744073709551615"), "f", FieldBinding{ESType: "unsigned_long"}, "unsigned_long", true},
	} {
		_, _, _ = normalizeSyntheticScalarWithValidity(aggIdx, sc.v, sc.fp, sc.b, sc.hasB, sc.typ, ignSet)
	}
	_, _ = reconstructSyntheticHistogramValue(aggIdx, []any{nil, map[string]any{"values": []any{1.0}, "counts": []any{2}}}, "hist", false)
	_, _ = reconstructSyntheticHistogramValue(aggIdx, map[string]any{"values": []any{1.0}, "counts": []any{0}}, "hist", false)
	_, _ = reconstructSyntheticHistogramValue(aggIdx, "bad_hist", "hist", true)
	_, _ = reconstructSyntheticGeoPointValue(aggIdx, nil, "pt", FieldBinding{ESType: "geo_point"}, false)
	_, _ = reconstructSyntheticGeoPointValue(aggIdx, []any{[]any{10.0, 20.0}, []any{10.0, 20.0}, []any{5.0, 6.0}, nil}, "pt", FieldBinding{ESType: "geo_point"}, false)
	_, _ = reconstructSyntheticGeoPointValue(aggIdx, []any{"bad"}, "pt", FieldBinding{ESType: "geo_point"}, true)
	_, _ = reconstructSyntheticGeoPointValue(aggIdx, 12345, "pt", FieldBinding{ESType: "geo_point"}, false)

	_ = shouldPreserveSyntheticObjectArray(nil, "a", nil)
	rawIdx := &IndexSchema{
		RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"obj": {Type: "object"}}},
		Fields:     map[string]FieldBinding{"obj.dyn.leaf": {ESFieldPath: "obj.dyn.leaf"}},
	}
	_ = shouldPreserveSyntheticObjectArray(rawIdx, "obj", []any{"not_map", map[string]any{"dyn": "x"}})
	_ = SerializeFieldProperty(esast.FieldProperty{
		Type:                "dense_vector",
		Dims:                128,
		IndexOptions:        "offsets",
		Normalizer:          "lc",
		Analyzer:            "standard",
		SearchAnalyzer:      "standard",
		CopyTo:              []string{"all"},
		NullValue:           0,
		Similarity:          "BM25",
		IgnoreAbove:         256,
		ScalingFactor:       10,
		TimeSeriesDimension: boolPtrR70(true),
		TimeSeriesMetric:    "gauge",
		Meta:                map[string]string{"unit": "ms"},
		Fields:              map[string]esast.FieldProperty{"raw": {Type: "keyword"}},
	})

	// 3. round62_schema.go: InspectAutoDimsAndDynamicVectors (+ inspectES8DynamicVectorsInMap), extractTSDBTypedDimensionsFromDoc
	vec128F := make([]float64, 128)
	vec128Any := make([]any, 128)
	for i := range vec128F {
		vec128F[i] = 0.5
		vec128Any[i] = float64(0.5)
	}
	vec128Any[1] = json.Number("0.5")
	vec128Any[2] = math.NaN()
	dynPayload, _ := json.Marshal(map[string]any{"dv": []float64{0.1, 0.2}, "dyn_vec": vec128F, "nil_v": []any{nil}})
	vecIdx := CompileIndexSchema("es_db", "r70_vec", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dv":    {Type: "dense_vector"},
			"ck_ts": {Type: "constant_keyword", Value: "prod", TimeSeriesDimension: boolPtrR70(true)},
		},
	})
	vecIdx.ES8Mode = true
	_, _, _ = InspectAutoDimsAndDynamicVectors(vecIdx, [][]byte{dynPayload, []byte(`{"dv":[0.1,0.2,0.3]}`)})
	dynOut := make(map[string]int)
	_ = inspectES8DynamicVectorsInMap(vecIdx, map[string]any{"vec": vec128Any, "nil_v": []any{nil}}, nil, "", "true", true, nil, nil, &dynOut)
	_, _ = extractTSDBTypedDimensionsFromDoc(vecIdx, map[string]any{"ck_ts": "prod"})
	_, _ = extractTSDBTypedDimensionsFromDoc(vecIdx, map[string]any{})
}

func TestRound70Cov_Wave5_CloneAutoDims_IgnoredSrc_And_CoerceEdges(t *testing.T) {
	t.Parallel()
	// 1. round62_schema.go: CloneWithLockedAutoDims (nil, empty, existing, new), parseTSDBTypedDimensionScalarWithSchema, expandInferDocKeysOneLevel
	var nilSchema *IndexSchema
	_, _ = nilSchema.CloneWithLockedAutoDims(map[string]int{"dv": 2})

	vecIdx := CompileIndexSchema("es_db", "r70_cd", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"dv":    {Type: "dense_vector"},
			"ts_i":  {Type: "integer", TimeSeriesDimension: boolPtrR70(true)},
			"ts_b":  {Type: "boolean", TimeSeriesDimension: boolPtrR70(true)},
			"ts_d":  {Type: "double", TimeSeriesDimension: boolPtrR70(true)},
			"ts_kw": {Type: "keyword", TimeSeriesDimension: boolPtrR70(true)},
		},
	})
	_, _ = vecIdx.CloneWithLockedAutoDims(nil)
	cloned, err := vecIdx.CloneWithLockedAutoDims(map[string]int{"dv": 4, "skip": 0})
	if err != nil || cloned == nil {
		t.Fatalf("CloneWithLockedAutoDims failed: %v", err)
	}
	_, _ = parseTSDBTypedDimensionScalarWithSchema(vecIdx, "ts_i", vecIdx.Fields["ts_i"], "42")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(vecIdx, "ts_b", vecIdx.Fields["ts_b"], "true")
	_, _ = parseTSDBTypedDimensionScalarWithSchema(vecIdx, "ts_d", vecIdx.Fields["ts_d"], json.Number("3.5"))
	_, _ = parseTSDBTypedDimensionScalarWithSchema(vecIdx, "ts_kw", vecIdx.Fields["ts_kw"], int64(99))
	_ = expandInferDocKeysOneLevel(map[string]any{"a.b": 1, "c": map[string]any{"d": 2}}, map[string]esast.FieldProperty{})

	// 2. round63_schema.go: extractExcessDynamicFieldsToIgnoredSource
	dynIdx := CompileIndexSchema("es_db", "r70_ig", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"known": {Type: "keyword"},
			"obj": {
				Type:       "object",
				Properties: map[string]esast.FieldProperty{"in": {Type: "keyword"}},
			},
			"flat": {Type: "flattened"},
		},
	})
	docIG := map[string]any{
		"known":   "ok",
		"extra":   "dyn_val",
		"obj":     map[string]any{"in": "ok", "extra_in": 123},
		"empty_m": map[string]any{},
		"flat":    map[string]any{"anything": "kept"},
	}
	_ = extractExcessDynamicFieldsToIgnoredSource(dynIdx, docIG)

	// 3. round60_schema.go: expandDottedPropertiesWithBase & shredder binary/scaled_float/date_nanos
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a.b.c": {Type: "keyword"},
		"x":     {Properties: map[string]esast.FieldProperty{"y.z": {Type: "integer"}}},
	}, nil, false)
	now := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	_ = coerceScalarBindingForDorisWithSchema(dynIdx, "AQID", FieldBinding{ESType: "binary"}, now)
	_ = coerceScalarBindingForDorisWithSchema(dynIdx, 12.345, FieldBinding{ESType: "scaled_float", ScalingFactor: 100}, now)
	_ = coerceScalarBindingForDorisWithSchema(dynIdx, "2025-06-01T00:00:00.123456789Z", FieldBinding{ESType: "date_nanos"}, now)
}

func TestRound70Cov_Wave6_MoreSchema_And_ShredderBranches(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)

	// 1. ValidateTSDBFieldParams & ValidateMappingLimits & ValidateMappingSpec edges
	_ = ValidateTSDBFieldParams("m_gauge", "double", esast.FieldProperty{Type: "double", TimeSeriesMetric: "gauge", TimeSeriesDimension: boolPtrR70(true)})
	_ = ValidateTSDBFieldParams("m_bad", "double", esast.FieldProperty{Type: "double", TimeSeriesMetric: "invalid_metric"})
	_ = ValidateTSDBFieldParams("d_text", "text", esast.FieldProperty{Type: "text", TimeSeriesDimension: boolPtrR70(true)})
	_ = ValidateTSDBFieldParams("m_counter_str", "keyword", esast.FieldProperty{Type: "keyword", TimeSeriesMetric: "counter"})

	_ = ValidateMappingLimits(&IndexSchema{MaxTotalFields: 1, MaxDepth: 1}, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"a": {Type: "keyword", Fields: map[string]esast.FieldProperty{"f1": {Type: "keyword"}, "f2": {Type: "keyword"}}},
		},
	})
	_ = ValidateMappingLimits(&IndexSchema{MaxTotalFields: 100, MaxDepth: 10, HasExplicitNestedLimit: true, MaxNestedFields: 0}, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"n1": {Type: "nested", Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		},
	})

	// 2. inferValuePropertyWithOpts: float, bool, ip, date, dense array, nested object
	for _, sample := range []any{
		true,
		float64(3.14),
		json.Number("42"),
		json.Number("3.14"),
		"2025-06-01T12:00:00Z",
		"192.168.1.1",
		"plain string",
		[]any{1, 2, 3},
		map[string]any{"nested": "val"},
	} {
		cnt := 0
		_, _ = inferValuePropertyWithOpts(sample, "f", "f", 1, &cnt, inferOptions{})
	}

	// 3. CopyTo in ShredDocumentWithNow + nested normalizeNestedElementForStorage with CopyTo & IgnoreAbove
	idx := CompileIndexSchema("es_db", "r70_w6_s", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src":          {Type: "keyword", CopyTo: []string{"dst", "alias_dst", "disabled_dst"}},
			"dst":          {Type: "keyword"},
			"disabled_dst": {Type: "object", Enabled: boolPtrR70(false)},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"a":      {Type: "keyword", CopyTo: []string{"b", "items.c"}},
					"b":      {Type: "keyword"},
					"c":      {Type: "keyword"},
					"sub_pt": {Type: "geo_point"},
				},
			},
			"alias_dst": {Type: "alias", Path: "dst"},
		},
	})
	_, _ = ShredDocumentWithNow(idx, "w6", 1, false, []byte(`{"src":"hello","items":[{"a":"x","sub_pt":[120.5,31.2],"k.dot":"v"}]}`), now)
}

func TestRound70Cov_Wave7_CoerceScalarBinding_And_AggMetricEdges(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	coerceFalse := false
	idx := CompileIndexSchema("es_db", "r70_w7_c", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw": {Type: "keyword"},
		},
	})

	// coerceScalarBindingForDorisWithSchema remaining uncovered branches (shredder.go:2093..2459)
	_ = coerceScalarBindingForDorisWithSchema(idx, nil, FieldBinding{ESType: "murmur3"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, int(7), FieldBinding{ESType: "unsigned_long", Coerce: &coerceFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, int64(7), FieldBinding{ESType: "unsigned_long", Coerce: &coerceFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, "123", FieldBinding{ESType: "unsigned_long", Coerce: &coerceFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, "12.5", FieldBinding{ESType: "integer"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, "not_num", FieldBinding{ESType: "integer"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, int64(math.MaxInt64), FieldBinding{ESType: "integer"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, "12", FieldBinding{ESType: "integer", Coerce: &coerceFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, json.Number("1700000000"), FieldBinding{ESType: "date_nanos", Format: "yyyy-MM-dd", Coerce: &coerceFalse}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, int64(2025), FieldBinding{ESType: "date", Format: "yyyy"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, int(40000), FieldBinding{ESType: "short"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, int(200), FieldBinding{ESType: "byte"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, float64(1e40), FieldBinding{ESType: "float"}, now)
}

func TestRound70Cov_Wave8_DDL_Round63_And_Round62(t *testing.T) {
	t.Parallel()
	// 1. ddl.go: escapeDorisDDLString, resolveAutoPartitionSpec duplicate default _indexed_at, GenerateCreateTableDDLWithOptions, GenerateAlterTableDDLWithOptions, markRawMappingUpgradedArray
	_ = escapeDorisDDLString("a\"b\nc\r\x00\x7f\x01ok")
	dupIdx := CompileIndexSchema("es_db", "r70_dup", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"metrics": {Type: "aggregate_metric_double", Metrics: []string{"min", "max", "sum", "value_count"}},
			"msg":     {Type: "text"},
			"items": {
				Type:       "nested",
				Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
			},
		},
	})
	dupIdx.Buckets = 0
	dupIdx.AutoPartitionInterval = "day"
	_, _, _, _ = resolveAutoPartitionSpec(dupIdx, DorisDDLOptions{TableKeyModel: "duplicate"})
	_ = GenerateCreateTableDDLWithOptions(dupIdx, DorisDDLOptions{TableKeyModel: "duplicate"})
	_ = GenerateAlterTableDDLWithOptions(dupIdx, nil, DorisDDLOptions{})

	newIdx := CompileIndexSchema("es_db", "r70_dup", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"metrics": {Type: "aggregate_metric_double", Metrics: []string{"min", "max", "sum", "value_count"}},
			"msg":     {Type: "text"},
			"tag":     {Type: "keyword"},
			"items": {
				Type:       "nested",
				Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
			},
		},
	})
	_ = GenerateAlterTableDDLWithOptions(dupIdx, newIdx, DorisDDLOptions{})
	markRawMappingUpgradedArray(nil, "a", []string{"a"})
	markRawMappingUpgradedArray(newIdx.RawMapping, "items.k", []string{"items", "k"})

	// 2. round63_schema.go: deepCloneAny, deepCloneCompletionContexts, ValidateSizeMetaSpec, validateAggregateMetricDoubleProperty, AggregateMetricSubColumns, lookupIndexSettingPath
	_ = deepCloneAny([]map[string]any{{"a": 1}})
	_ = deepCloneCompletionContexts(nil)
	_, _, _ = ValidateSizeMetaSpec(nil)
	_ = validateAggregateMetricDoubleProperty("am", esast.FieldProperty{Type: "aggregate_metric_double", Metrics: []string{"min"}, DefaultMetric: "invalid_m"})
	_ = AggregateMetricSubColumns(FieldBinding{ESFieldPath: "items.am", ColumnName: "c_am", ESType: "aggregate_metric_double", Kind: StorageNestedSubfield, AggregateMetrics: []string{"min", "max"}})
	_, _ = lookupIndexSettingPath(map[string]any{"a": "not_map"}, "a.b")

	// 3. round62_schema.go: hasAnyMappedFieldScript, evaluateIndexTimeMappedScripts, setPathValueInMap
	scrIdx := CompileIndexSchema("es_db", "r70_scr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object", Properties: map[string]esast.FieldProperty{"f": {Type: "keyword", Fields: map[string]esast.FieldProperty{"sub": {Type: "keyword", Script: map[string]any{"source": "emit('x')"}}}}}},
		},
	})
	_ = hasAnyMappedFieldScript(scrIdx.RawMapping.Properties)
	_, _ = evaluateIndexTimeMappedScripts(scrIdx, []byte("not-json"), map[string]any{})
	mSet := map[string]any{"a": map[string]any{}}
	setPathValueInMap(mSet, []string{"a", "b"}, 42)
}

func TestRound70Cov_Wave9_Schema_Round60_Round61_Tail(t *testing.T) {
	t.Parallel()
	// 1. schema.go: nil receivers, normalizer single-string filter, ResolveField SAYT & alias subfield
	var nilIdx *IndexSchema
	nilIdx.CopyIndexMappingSettingsFrom(nil)
	_ = nilIdx.SourceDisabled()
	nilIdx.refreshNormalizerFlags()

	sIdx := CompileIndexSchema("es_db", "r70_w9_s", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"sayt":  {Type: "search_as_you_type"},
			"kw":    {Type: "keyword", Normalizer: "lc_str", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword"}}},
			"al_kw": {Type: "alias", Path: "kw"},
		},
	})
	_ = sIdx.SetAnalysisSettings(map[string]any{
		"analysis": map[string]any{
			"filter":     map[string]any{"lc_f": map[string]any{"type": "lowercase"}},
			"normalizer": map[string]any{"lc_str": map[string]any{"filter": "lc_f"}},
		},
	})
	_ = sIdx.ResolveField("sayt._2gram")
	_ = sIdx.ResolveField("al_kw.raw")

	// 2. round60_schema.go: syntheticNumericOrderVal, reconstructSyntheticGeoPointValue nested, expandDottedPropertiesWithBase merge
	_, _ = syntheticNumericOrderVal(json.Number("3.14"))
	_, _ = syntheticNumericOrderVal(float64(1.5))
	_, _ = syntheticNumericOrderVal(int64(2))
	_, _ = reconstructSyntheticGeoPointValue(sIdx, []any{[]any{[]any{10.0, 20.0}}}, "pt", FieldBinding{ESType: "geo_point"}, false)
	_, _ = expandDottedPropertiesWithBase(map[string]esast.FieldProperty{
		"a":   {Properties: map[string]esast.FieldProperty{"x": {Type: "keyword"}}},
		"a.y": {Type: "integer"},
	}, nil, false)

	// 3. round61_schema.go: denseVectorIndexTypeRank, MaterializeDenseVectorIndexOptions, effectiveDenseVectorIndexTypeAndM, ValidateDenseVectorUpdate, lastAddrInPrefix, extractRawTSDBSettingsWithPresence
	_, _ = denseVectorIndexTypeRank("bbq_flat")
	_ = MaterializeDenseVectorIndexOptions("", nil)
	_, _ = effectiveDenseVectorIndexTypeAndM(esast.FieldProperty{})
	_ = ValidateDenseVectorUpdate("v", esast.FieldProperty{Type: "dense_vector"}, esast.FieldProperty{Type: "dense_vector", IndexOptions: map[string]any{"type": "bad"}})
	_ = ValidateDenseVectorUpdate("v", esast.FieldProperty{Type: "dense_vector"}, esast.FieldProperty{Type: "dense_vector"})
	_ = lastAddrInPrefix(netip.MustParsePrefix("2001:db8::/35"))
	_, _ = extractRawTSDBSettingsWithPresence(map[string]any{"index": "not_map"})
}

func TestRound70Cov_Wave10_DDL_And_ResolveAutoPartition(t *testing.T) {
	t.Parallel()
	oldS := CompileIndexSchema("es_db", "r70_w10_d", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw": {Type: "keyword"},
		},
	})
	oldS.AutoPartitionInterval = "day"
	_, _, _, _ = resolveAutoPartitionSpec(oldS, DorisDDLOptions{TableKeyModel: "duplicate"})
	_ = isUnpromotableDynamicScope(nil, "a")
	_ = isUnpromotableDynamicScope(oldS, "")
	_ = isUnpromotableDynamicScope(oldS, "kw")

	newS := CompileIndexSchema("es_db", "r70_w10_d", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "keyword"},
			"am":  {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}},
			"u64": {Type: "unsigned_long"},
		},
	})
	u64B := newS.Fields["u64"]
	u64B.Kind = StoragePromotedArray
	u64B.DorisType = DorisLargeIntArray
	newS.Fields["u64"] = u64B
	for i := range newS.OrderedFields {
		if newS.OrderedFields[i].ESFieldPath == "u64" {
			newS.OrderedFields[i] = u64B
		}
	}
	_ = GenerateAlterTableDDLWithOptions(oldS, newS, DorisDDLOptions{})
	markRawMappingUpgradedArray(newS.RawMapping, "missing.sub", nil)
	markPropsUpgradedArrayAtPath(newS.RawMapping.Properties, []string{"kw"}, "")
}

func TestRound70Cov_Wave11_SchemaCoreBranches(t *testing.T) {
	t.Parallel()
	var nilIdx *IndexSchema
	nilIdx.recomputePrecomputedSlices()
	_ = nilIdx.RefreshMappingHash()

	sIdx := CompileIndexSchema("es_db", "r70_w11_s", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw": {Type: "keyword", Normalizer: "lc_slice"},
		},
	})
	_ = sIdx.SetAnalysisSettings(map[string]any{
		"analysis": map[string]any{
			"filter":     map[string]any{"lc_f": map[string]any{"type": "lowercase"}},
			"normalizer": map[string]any{"lc_slice": map[string]any{"filter": []string{"lc_f"}}},
		},
	})
	_ = sIdx.RefreshMappingHash()

	_ = ValidateMappingSpec(&esast.MappingSpec{
		Dynamic: 123,
		Properties: map[string]esast.FieldProperty{
			"k": {Type: "keyword"},
		},
	})
	_, _ = parseIntOption(int64(10), "ignore_above", "k")
	_, _ = parseIntOption(12.5, "ignore_above", "k")
	_ = ValidateSemver("1.2.")
	_ = ValidateSemver("1.2.3+a..b")
}

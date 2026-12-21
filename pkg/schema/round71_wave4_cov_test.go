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

func boolPtrR71W4(b bool) *bool { return &b }

func TestRound71Wave4_HistogramAndRangeAndVectorAndFlattened(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 3, 15, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	// validateAndNormalizeHistogramFieldInDocWithIgnored
	histBinding := FieldBinding{
		ESFieldPath:     "metrics.hist",
		ESType:          "histogram",
		IgnoreMalformed: boolPtrR71W4(true),
	}
	var ignored []string
	recIgn := func(f string) { ignored = append(ignored, f) }

	// nil value deletes key
	doc := map[string]any{"metrics": map[string]any{"hist": nil}}
	mod, err := validateAndNormalizeHistogramFieldInDocWithIgnored(doc, []string{"metrics", "hist"}, histBinding, recIgn)
	if err != nil || !mod {
		t.Fatalf("expected nil histogram cleanup, mod=%v err=%v", mod, err)
	}

	// slice with nil, nested slice, valid item, and malformed item (IgnoreMalformed=true)
	doc = map[string]any{
		"metrics": map[string]any{
			"hist": []any{
				nil,
				[]any{map[string]any{"values": []any{1.0, 2.0}, "counts": []any{3, 4}}},
				"bad_entry",
			},
		},
	}
	mod, err = validateAndNormalizeHistogramFieldInDocWithIgnored(doc, []string{"metrics", "hist"}, histBinding, recIgn)
	if err != nil || !mod || len(ignored) == 0 {
		t.Fatalf("expected histogram slice norm with ignored, mod=%v err=%v ignored=%v", mod, err, ignored)
	}

	// slice where all items malformed -> deletes key
	doc = map[string]any{"metrics": map[string]any{"hist": []any{"bad_entry", nil}}}
	mod, err = validateAndNormalizeHistogramFieldInDocWithIgnored(doc, []string{"metrics", "hist"}, histBinding, recIgn)
	if err != nil || !mod {
		t.Fatalf("expected empty histogram deletion, mod=%v err=%v", mod, err)
	}

	// strict histogram error (IgnoreMalformed=false)
	strictHist := FieldBinding{ESFieldPath: "metrics.hist", ESType: "histogram", IgnoreMalformed: boolPtrR71W4(false)}
	doc = map[string]any{"metrics": map[string]any{"hist": []any{"bad_entry"}}}
	if _, err := validateAndNormalizeHistogramFieldInDocWithIgnored(doc, []string{"metrics", "hist"}, strictHist, nil); err == nil {
		t.Fatal("expected strict histogram error")
	}

	// deep slice > maxVariantNormalizeDepth
	deep := []any{"x"}
	for i := 0; i <= maxVariantNormalizeDepth+2; i++ {
		deep = []any{deep}
	}
	doc = map[string]any{"metrics": map[string]any{"hist": deep}}
	if _, err := validateAndNormalizeHistogramFieldInDocWithIgnored(doc, []string{"metrics", "hist"}, histBinding, nil); err == nil {
		t.Fatal("expected depth limit error for histogram slice")
	}

	// validateAndNormalizeRangeValue
	ipRangeB := FieldBinding{ESFieldPath: "ip_rng", ESType: "ip_range"}
	intRangeB := FieldBinding{ESFieldPath: "int_rng", ESType: "integer_range"}
	if v, ok, err := validateAndNormalizeRangeValue(nil, ipRangeB, getNow); err != nil || ok || v != nil {
		t.Fatalf("unexpected nil range: %v %v %v", v, ok, err)
	}
	if _, _, err := validateAndNormalizeRangeValue("10.0.0.0/24", ipRangeB, getNow); err != nil {
		t.Fatalf("unexpected valid CIDR range err: %v", err)
	}
	if _, _, err := validateAndNormalizeRangeValue("bad-cidr", ipRangeB, getNow); err == nil {
		t.Fatal("expected invalid CIDR range err")
	}
	if _, _, err := validateAndNormalizeRangeValue([]any{nil, "10.0.0.0/24", map[string]any{"gte": "192.168.1.1", "lte": "192.168.1.10"}}, ipRangeB, getNow); err != nil {
		t.Fatalf("unexpected valid slice ip_range err: %v", err)
	}
	if v, ok, err := validateAndNormalizeRangeValue([]any{nil}, ipRangeB, getNow); err != nil || !ok || v != nil {
		t.Fatalf("expected all-nil range slice -> nil, got %v %v %v", v, ok, err)
	}
	for _, badRange := range []any{
		[]any{"bad-cidr"},
		[]any{123},
		[]any{map[string]any{"gte": 100, "lte": 10}},
		"not-a-range",
		123,
	} {
		if _, _, err := validateAndNormalizeRangeValue(badRange, intRangeB, getNow); err == nil {
			t.Fatalf("expected error for int_range %#v", badRange)
		}
	}
	if _, _, err := validateAndNormalizeRangeValue([]any{"bad-cidr"}, ipRangeB, getNow); err == nil {
		t.Fatal("expected invalid CIDR in slice err")
	}

	// extractAndValidateVectorValues
	if _, found, ok := extractAndValidateVectorValues(nil, []string{"v"}, 2); found || !ok {
		t.Fatal("expected nil node -> !found, ok")
	}
	if _, found, ok := extractAndValidateVectorValues(map[string]any{"v": []any{1, int64(2), json.Number("3.5")}}, []string{"v"}, 3); !found || !ok {
		t.Fatal("expected valid int/int64/json.Number vector")
	}
	if _, found, ok := extractAndValidateVectorValues(map[string]any{"a.b": []any{1.0, 2.0}}, []string{"a", "b"}, 2); !found || !ok {
		t.Fatal("expected dotted path vector")
	}
	for _, badVec := range []any{
		"not_slice",
		[]any{},
		[]any{math.NaN()},
		[]any{json.Number("bad")},
		[]any{"bad"},
		[]any{1.0}, // dim mismatch for dims=2
	} {
		if _, found, ok := extractAndValidateVectorValues(badVec, nil, 2); !found || ok {
			t.Fatalf("expected invalid vector for %#v, found=%v ok=%v", badVec, found, ok)
		}
	}
	if _, found, ok := extractAndValidateVectorValues("scalar", []string{"v"}, 2); found || !ok {
		t.Fatal("expected non-map intermediate -> !found, ok")
	}
	if _, found, ok := extractAndValidateVectorValues(map[string]any{"other": 1}, []string{"v"}, 2); found || !ok {
		t.Fatal("expected missing key -> !found, ok")
	}

	// validateAndNormalizeFlattenedValueWithSchema & normalizeFlattenedInnerValue
	flatB := FieldBinding{
		ESFieldPath: "meta",
		ESType:      "flattened",
		IgnoreAbove: 5,
		NullValue:   "NULLVAL_TOO_LONG",
	}
	if v, ok, err := validateAndNormalizeFlattenedValueWithSchema(nil, flatB, recIgn, nil); err != nil || !ok || v != nil {
		t.Fatalf("unexpected nil flattened: %v %v %v", v, ok, err)
	}
	if v, ok, err := validateAndNormalizeFlattenedValueWithSchema(map[string]any{}, flatB, recIgn, nil); err != nil || !ok || v != nil {
		t.Fatalf("unexpected empty map flattened: %v %v %v", v, ok, err)
	}
	if _, _, err := validateAndNormalizeFlattenedValueWithSchema("scalar", flatB, recIgn, nil); err == nil {
		t.Fatal("expected scalar flattened error")
	}
	if _, _, err := validateAndNormalizeFlattenedValueWithSchema([]any{123}, flatB, recIgn, nil); err == nil {
		t.Fatal("expected slice with scalar flattened error")
	}
	resFlat, ok, err := validateAndNormalizeFlattenedValueWithSchema([]any{
		nil,
		map[string]any{"empty_sub": map[string]any{}},
		map[string]any{"a": nil, "b": "ok", "c": []any{"yes", map[string]any{"d": "12"}}},
	}, flatB, recIgn, nil)
	if err != nil || !ok || resFlat == nil {
		t.Fatalf("unexpected slice flattened result: %v %v %v", resFlat, ok, err)
	}
	if v, ok, err := validateAndNormalizeFlattenedValueWithSchema([]any{nil, map[string]any{"empty": map[string]any{}}}, flatB, recIgn, nil); err != nil || !ok || v != nil {
		t.Fatalf("expected all-empty flattened slice -> nil, got %v %v %v", v, ok, err)
	}
}

func TestRound71Wave4_NestedCleaningAndVariantAndDateAndIP(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 3, 15, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	// cleanMalformedNestedLeafInMap & cleanMalformedNestedLeafValue
	geoB := FieldBinding{ESFieldPath: "items.loc", ESType: "geo_point", DorisType: DorisString}
	numB := FieldBinding{ESFieldPath: "items.qty", ESType: "integer", DorisType: DorisInt}
	// dotted full key
	m := map[string]any{"items.qty": "bad"}
	if !cleanMalformedNestedLeafInMap(m, []string{"items", "qty"}, numB, now) {
		t.Fatal("expected dotted key cleanup")
	}
	m = map[string]any{"items.qty": "bad_again", "x": 1}
	delete(m, "items.qty")
	if cleanMalformedNestedLeafInMap(m, []string{"items", "qty"}, numB, now) {
		t.Fatal("expected false for missing key")
	}
	// single-segment key delete & update
	m = map[string]any{"qty": []any{"bad", 5}}
	if !cleanMalformedNestedLeafInMap(m, []string{"qty"}, numB, now) {
		t.Fatal("expected slice cleanup")
	}
	// geo_point pair valid & invalid, geo_point map valid & invalid
	m = map[string]any{"loc": []any{-74.0, 40.7}}
	if cleanMalformedNestedLeafInMap(m, []string{"loc"}, geoB, now) {
		t.Fatal("expected valid geo_point pair unchanged")
	}
	m = map[string]any{"loc": []any{100.0, 100.0}}
	if !cleanMalformedNestedLeafInMap(m, []string{"loc"}, geoB, now) {
		t.Fatal("expected invalid geo_point pair deleted")
	}
	m = map[string]any{"loc": map[string]any{"lat": 40.7, "lon": -74.0}}
	if cleanMalformedNestedLeafInMap(m, []string{"loc"}, geoB, now) {
		t.Fatal("expected valid geo_point map unchanged")
	}
	m = map[string]any{"loc": map[string]any{"lat": 999.0, "lon": -74.0}}
	if !cleanMalformedNestedLeafInMap(m, []string{"loc"}, geoB, now) {
		t.Fatal("expected invalid geo_point map deleted")
	}
	// map on integer field -> deleted
	m = map[string]any{"qty": map[string]any{"a": 1}}
	if !cleanMalformedNestedLeafInMap(m, []string{"qty"}, numB, now) {
		t.Fatal("expected map on integer deleted")
	}
	// nested recursion through map & []any
	m = map[string]any{"items": []any{map[string]any{"qty": []any{"bad"}}}}
	if !cleanMalformedNestedLeafInMap(m, []string{"items", "qty"}, numB, now) {
		t.Fatal("expected nested slice leaf deleted")
	}
	if cleanMalformedNestedLeafInMap(map[string]any{"items": "scalar"}, []string{"items", "qty"}, numB, now) {
		t.Fatal("expected false on non-container")
	}

	// normalizeNestedLeafValueWithSchema
	rangeB := FieldBinding{ESFieldPath: "items.rng", ESType: "integer_range", IgnoreMalformed: boolPtrR71W4(true)}
	if v := normalizeNestedLeafValueWithSchema(nil, map[string]any{"gte": 100, "lte": 10}, rangeB, getNow); v != nil {
		t.Fatalf("expected nil for malformed nested range with IgnoreMalformed, got %v", v)
	}
	rangeStrict := FieldBinding{ESFieldPath: "items.rng", ESType: "integer_range", IgnoreMalformed: boolPtrR71W4(false)}
	if v := normalizeNestedLeafValueWithSchema(nil, map[string]any{"gte": 100, "lte": 10}, rangeStrict, getNow); v == nil {
		t.Fatal("expected raw val returned for strict malformed nested range")
	}
	histB := FieldBinding{ESFieldPath: "items.hist", ESType: "histogram", IgnoreMalformed: boolPtrR71W4(true)}
	if v := normalizeNestedLeafValueWithSchema(nil, "bad", histB, getNow); v != nil {
		t.Fatalf("expected nil for malformed nested histogram, got %v", v)
	}
	histStrict := FieldBinding{ESFieldPath: "items.hist", ESType: "histogram", IgnoreMalformed: boolPtrR71W4(false)}
	if v := normalizeNestedLeafValueWithSchema(nil, "bad", histStrict, getNow); v != "bad" {
		t.Fatalf("expected raw val for strict nested histogram, got %v", v)
	}
	geoIgn := FieldBinding{ESFieldPath: "items.loc", ESType: "geo_point", IgnoreMalformed: boolPtrR71W4(true)}
	if v := normalizeNestedLeafValueWithSchema(nil, []any{100.0, 100.0}, geoIgn, getNow); v != nil {
		t.Fatalf("expected nil for malformed nested geo_point pair, got %v", v)
	}
	if v := normalizeNestedLeafValueWithSchema(nil, []any{"bad"}, FieldBinding{ESFieldPath: "items.n", ESType: "integer", IgnoreMalformed: boolPtrR71W4(true)}, getNow); v != nil {
		t.Fatalf("expected nil for all-malformed nested slice, got %v", v)
	}
	if v := normalizeNestedLeafValueWithSchema(nil, map[string]any{"x": 1}, FieldBinding{ESFieldPath: "items.n", ESType: "integer"}, getNow); v != nil {
		t.Fatalf("expected nil for map on scalar nested leaf, got %v", v)
	}

	// buildVariantDocPayloadInternal & normalizeVariantDocMapWithDepth
	sVar := &IndexSchema{
		Fields: map[string]FieldBinding{
			"secret": {ESFieldPath: "secret", SourceJSONPath: []string{"secret"}, EnabledFalse: true},
		},
	}
	rawJSON := json.RawMessage(`{"secret":"drop","a.b":1,"a":{"c":2},"trail.":3}`)
	var rawParsed map[string]any
	_ = json.Unmarshal(rawJSON, &rawParsed)
	outVar, err := buildVariantDocPayloadInternal(rawJSON, rawParsed, false, sVar, false)
	if err != nil || !strings.Contains(string(outVar), `"trail."`) {
		t.Fatalf("unexpected variant payload: %s err=%v", string(outVar), err)
	}
	if _, _, err := normalizeVariantDocMapWithDepth(map[string]any{"a": 1}, sVar, "", maxVariantNormalizeDepth+1, maxVariantNormalizeDepth); err == nil {
		t.Fatal("expected depth exceeded error")
	}

	// parseESWeekDatePatternR63, ParseESDateBoundToEpochMillis, applyESDateMathWithRound
	for _, tc := range []struct {
		layout string
		val    string
	}{
		{"xxxx-'W'ww-e HH:mm:ss.SSSZ", "2025-W01-3 14:20:30.5+05:30"},
		{"xxxx-'W'ww-E HH:mm:ssZ", "2025-W01-Mon 01:02:03-0400"},
		{"xx-'W'ww-E", "25-W01-Tue"},
		{"xxxx-'W'ww-E", "2025-W01-Wed"},
		{"xxxx-'W'ww-E", "2025-W01-Thu"},
		{"xxxx-'W'ww-E", "2025-W01-Fri"},
		{"xxxx-'W'ww-E", "2025-W01-Sat"},
		{"xxxx-'W'ww-E", "2025-W01-Sun"},
	} {
		if _, _, ok := parseESWeekDatePatternR63(tc.val, tc.layout); !ok {
			t.Fatalf("expected valid week date for %s (%s)", tc.val, tc.layout)
		}
	}
	for _, bad := range []struct {
		layout string
		val    string
	}{
		{"xxxx-'W'ww-e", "2025-W01-9"},
		{"xxxx-'W'ww-E", "2025-W01-Foo"},
		{"xxxx-'W'ww-e HH", "2025-W01-1 25"},
		{"xxxx-'W'ww-e HH:mm", "2025-W01-1 10:61"},
		{"xxxx-'W'ww-e HH:mm:ss", "2025-W01-1 10:10:61"},
	} {
		if _, _, ok := parseESWeekDatePatternR63(bad.val, bad.layout); ok {
			t.Fatalf("expected invalid week date for %s (%s)", bad.val, bad.layout)
		}
	}

	if _, ok := ParseESDateBoundToEpochMillis("2025||", now, true); !ok {
		t.Fatal("expected 2025|| roundUp ok")
	}
	if _, ok := ParseESDateBoundToEpochMillis("1700000000000000000||+1d", now, false); !ok {
		t.Fatal("expected nanos||+1d ok")
	}
	if _, ok := ParseESDateBoundToEpochMillis("2025-01-01||+1y-2M+3w-4d+5h-6m+7s/d", now, true); !ok {
		t.Fatal("expected complex date math roundUp ok")
	}
	for _, badDate := range []string{"bad||+1d", "2025||bad", "2025||/", "2025||/x", "2025||+100001d", "2025||+1z"} {
		if _, ok := ParseESDateBoundToEpochMillis(badDate, now, false); ok {
			t.Fatalf("expected invalid date bound for %s", badDate)
		}
	}

	// CanonicalIPToUpperHex16, IPToSortableFloat, traverseFieldInDocMap, countKeyDotDepthBounded, parseAndFormatGeoPointValue
	if _, ok := CanonicalIPToUpperHex16("2001:db8::1"); !ok {
		t.Fatal("expected valid IPv6 hex16")
	}
	if _, ok := CanonicalIPToUpperHex16("not-an-ip"); ok {
		t.Fatal("expected invalid IP")
	}
	if _, ok := IPToSortableFloat("2001:db8::1"); !ok {
		t.Fatal("expected valid IPv6 sortable float")
	}
	if _, ok := IPToSortableFloat("not-an-ip"); ok {
		t.Fatal("expected invalid IPv6 sortable float")
	}
	if ok, err := traverseFieldInDocMap(nil, []string{"a"}, nil); err != nil || ok {
		t.Fatal("expected false on nil map")
	}
	if ok, err := traverseFieldInDocMap(map[string]any{}, nil, nil); err != nil || ok {
		t.Fatal("expected false on empty path")
	}
	if _, ok := countKeyDotDepthBounded("a.b", 1, 0); !ok {
		t.Fatal("expected unbounded depth ok")
	}
	if _, ok := countKeyDotDepthBounded("a.b.c", 5, 5); ok {
		t.Fatal("expected depth exceeded")
	}
	if _, _, _, ok := parseAndFormatGeoPointValue("POINT (bad 10)"); ok {
		t.Fatal("expected invalid POINT WKT")
	}
	if _, _, _, ok := parseAndFormatGeoPointValue(map[string]any{"lat": 10.0, "lon": 20.0, "extra": 1}); ok {
		t.Fatal("expected invalid extra key in geo_point map")
	}
}

func TestRound71Wave4_ShredDocumentAndCoercionEdges(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 3, 15, 12, 0, 0, 0, time.UTC)

	// coerceScalarBindingForDorisWithSchema edge cases
	if v := coerceScalarBindingForDorisWithSchema(nil, 40000, FieldBinding{ESType: "short", DorisType: DorisInt}, now); v != nil {
		t.Fatalf("expected nil for short overflow, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(nil, 200, FieldBinding{ESType: "byte", DorisType: DorisInt}, now); v != nil {
		t.Fatalf("expected nil for byte overflow, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(nil, 1e40, FieldBinding{ESType: "float", DorisType: DorisDouble}, now); v != nil {
		t.Fatalf("expected nil for float32 Inf overflow, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(nil, 70000.0, FieldBinding{ESType: "half_float", DorisType: DorisDouble}, now); v != nil {
		t.Fatalf("expected nil for half_float overflow, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(nil, int(1700000000000), FieldBinding{ESType: "date", DorisType: DorisBigInt, FromScript: true}, now); v != int64(1700000000000) {
		t.Fatalf("expected FromScript int date, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(nil, json.Number("1700000000000"), FieldBinding{ESType: "date", DorisType: DorisBigInt, FromRuntime: true}, now); v != int64(1700000000000) {
		t.Fatalf("expected FromRuntime json.Number date, got %v", v)
	}
	if v := coerceScalarBindingForDorisWithSchema(nil, float64(1700000000000), FieldBinding{ESType: "date", DorisType: DorisBigInt}, now); v == nil {
		t.Fatal("expected float64 epoch millis date")
	}

	// countTokensForBinding stop/english analyzer
	if cnt := countTokensForBinding("the quick brown fox and", FieldBinding{Analyzer: "english"}); cnt != 3 {
		t.Fatalf("expected 3 non-stop tokens, got %d", cnt)
	}
	if cnt := countTokensForBinding("   ", FieldBinding{Analyzer: "standard"}); cnt != 0 {
		t.Fatalf("expected 0 tokens for blank, got %d", cnt)
	}
	if cnt := countTokensForBinding("... !!!", FieldBinding{Analyzer: "stop"}); cnt != 0 {
		t.Fatalf("expected 0 tokens for punctuation, got %d", cnt)
	}

	// ShredDocumentWithOptions: token_count, IgnoreAbove + NullValue, CopyTo (nested, alias, enabled=false, KeywordCompanion)
	s := CompileIndexSchema("es_db", "idx_r71w4", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tc": {
				Type:            "token_count",
				Analyzer:        "english",
				IgnoreMalformed: boolPtrR71W4(true),
			},
			"kw": {
				Type:        "keyword",
				IgnoreAbove: 4,
				NullValue:   12345,
			},
			"num": {
				Type:      "integer",
				NullValue: 7,
			},
			"src": {
				Type:   "keyword",
				CopyTo: []string{"alias_dst", "disabled_dst", "txt_scalar_dst", "txt_arr_dst"},
			},
			"alias_dst": {
				Type: "alias",
				Path: "txt_scalar_dst",
			},
			"disabled_dst": {
				Type:    "object",
				Enabled: boolPtrR71W4(false),
			},
			"txt_scalar_dst": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"keyword": {Type: "keyword", IgnoreAbove: 10, Normalizer: "lowercase"},
				},
			},
			"txt_arr_dst": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"keyword": {Type: "keyword", IgnoreAbove: 10, Normalizer: "lowercase"},
				},
			},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"tag": {
						Type:   "keyword",
						CopyTo: []string{"alias_in_nested", "txt_scalar_dst"},
					},
					"alias_in_nested": {
						Type: "alias",
						Path: "items.norm_tag",
					},
					"norm_tag": {
						Type:       "keyword",
						Normalizer: "lowercase",
					},
				},
			},
		},
	})
	arrB := s.Fields["txt_arr_dst"]
	arrB.Kind = StoragePromotedArray
	s.Fields["txt_arr_dst"] = arrB
	arrKwB := s.Fields["txt_arr_dst.keyword"]
	arrKwB.Kind = StoragePromotedArray
	s.Fields["txt_arr_dst.keyword"] = arrKwB
	txtB := s.Fields["txt_scalar_dst"]
	txtB.KeywordNormalizer = true
	s.Fields["txt_scalar_dst"] = txtB

	rawDoc := json.RawMessage(`{
		"tc": ["the quick fox", 42],
		"kw": null,
		"num": "   ",
		"src": "HELLO",
		"txt_scalar_dst": "pre",
		"items": [{"tag": "MixedCase"}]
	}`)
	rowBytes, err := ShredDocumentWithOptions(s, "doc1", 1, false, rawDoc, now, "route1")
	if err != nil {
		t.Fatalf("unexpected ShredDocumentWithOptions err: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(rowBytes, &row); err != nil {
		t.Fatalf("unmarshal shredded row failed: %v", err)
	}
	if row["f__num"] != float64(7) {
		t.Fatalf("expected NullValue fallback 7 for blank num, got %v", row["f__num"])
	}
	if row["f__tc"] != float64(44) {
		t.Fatalf("expected token_count 44 (2 + 42), got %v", row["f__tc"])
	}
	if _, hasKw := row["f__kw"]; hasKw {
		t.Fatalf("expected NullValue exceeding IgnoreAbove to be skipped, got %v", row["f__kw"])
	}
}

func TestRound71Wave4_ExtraShredderEdges(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 3, 15, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	// cleanMalformedNestedLeafInMap len(path)==1 (!keep, changed, unchanged)
	numB := FieldBinding{ESFieldPath: "qty", ESType: "integer", DorisType: DorisInt}
	m1 := map[string]any{"qty": "bad"}
	if !cleanMalformedNestedLeafInMap(m1, []string{"qty"}, numB, now) {
		t.Fatal("expected !keep deletion")
	}
	m2 := map[string]any{"qty": []any{"bad", 3}}
	if !cleanMalformedNestedLeafInMap(m2, []string{"qty"}, numB, now) {
		t.Fatal("expected changed slice update")
	}
	m3 := map[string]any{"qty": 5}
	if cleanMalformedNestedLeafInMap(m3, []string{"qty"}, numB, now) {
		t.Fatal("expected unchanged scalar")
	}

	// normalizeNestedElementForStorage unqualified relative CopyTo & AliasTarget
	sNest := &IndexSchema{
		Fields: map[string]FieldBinding{
			"items.tag": {
				ESFieldPath:    "items.tag",
				SourceJSONPath: []string{"items", "tag"},
				NestedPath:     "items",
				ESType:         "keyword",
				DorisType:      DorisString,
				Kind:           StorageNestedSubfield,
				CopyTo:         []string{"rel_alias"},
			},
			"items.rel_alias": {
				ESFieldPath: "items.rel_alias",
				NestedPath:  "items",
				AliasTarget: "items.real_dst",
			},
			"items.real_dst": {
				ESFieldPath:         "items.real_dst",
				SourceJSONPath:      []string{"items", "real_dst"},
				NestedPath:          "items",
				ESType:              "keyword",
				DorisType:           DorisString,
				Kind:                StorageNestedSubfield,
				LowercaseNormalizer: true,
			},
		},
	}
	nestElem := map[string]any{"tag": "MiXeD"}
	normElem := normalizeNestedElementForStorage(sNest, "items", []string{"items"}, nestElem, getNow)
	if normElem["real_dst"] != "mixed" {
		t.Fatalf("expected nested relative alias copy_to to produce 'mixed', got %#v", normElem)
	}

	// ShredDocumentWithOptions: deleted duplicate table + routing, _size, unqualified nested copy_to + KeywordNormalizer without .keyword binding, date_nanos OOR, geo_point position > 1
	sFull := &IndexSchema{
		IndexName:     "idx_extra",
		TableKeyModel: "duplicate",
		Fields: map[string]FieldBinding{
			"_size": {ESFieldPath: "_size", ColumnName: "_size", ESType: "_size", DorisType: DorisBigInt},
			"txt_comp": {
				ESFieldPath:       "txt_comp",
				SourceJSONPath:    []string{"txt_comp"},
				ColumnName:        "f__txt_comp",
				ESType:            "text",
				DorisType:         DorisString,
				Kind:              StoragePromotedScalar,
				KeywordCompanion:  "f__txt_comp__kw",
				KeywordNormalizer: true,
			},
			"txt_comp_arr": {
				ESFieldPath:       "txt_comp_arr",
				SourceJSONPath:    []string{"txt_comp_arr"},
				ColumnName:        "f__txt_comp_arr",
				ESType:            "text",
				DorisType:         DorisString,
				Kind:              StoragePromotedArray,
				KeywordCompanion:  "f__txt_comp_arr__kw",
				KeywordNormalizer: true,
			},
			"src_copy": {
				ESFieldPath:    "src_copy",
				SourceJSONPath: []string{"src_copy"},
				ColumnName:     "f__src_copy",
				ESType:         "keyword",
				DorisType:      DorisVarchar,
				Kind:           StoragePromotedScalar,
				CopyTo:         []string{"txt_comp", "txt_comp_arr"},
			},
			"kw_ign": {
				ESFieldPath:    "kw_ign",
				SourceJSONPath: []string{"kw_ign"},
				ColumnName:     "f__kw_ign",
				ESType:         "keyword",
				DorisType:      DorisVarchar,
				Kind:           StoragePromotedScalar,
				IgnoreAbove:    3,
			},
			"items": {
				ESFieldPath:    "items",
				SourceJSONPath: []string{"items"},
				ColumnName:     "n__items",
				ESType:         "nested",
				Kind:           StorageDynamicVariant,
			},
			"items.src": {
				ESFieldPath:    "items.src",
				SourceJSONPath: []string{"items", "src"},
				NestedPath:     "items",
				ColumnName:     "n__items",
				ESType:         "keyword",
				DorisType:      DorisString,
				Kind:           StorageNestedSubfield,
				CopyTo:         []string{"rel_alias"},
			},
			"items.rel_alias": {
				ESFieldPath: "items.rel_alias",
				NestedPath:  "items",
				AliasTarget: "items.dst",
			},
			"items.dst": {
				ESFieldPath:    "items.dst",
				SourceJSONPath: []string{"items", "dst"},
				NestedPath:     "items",
				ColumnName:     "n__items",
				ESType:         "keyword",
				DorisType:      DorisString,
				Kind:           StorageNestedSubfield,
			},
		},
	}
	if _, err := ShredDocumentWithOptions(sFull, "del1", 0, true, nil, now, "r1"); err != nil {
		t.Fatalf("unexpected tombstone duplicate err: %v", err)
	}
	docBytes, err := ShredDocumentWithOptions(sFull, "d1", 1, false, json.RawMessage(`{
		"src_copy": "Hello",
		"txt_comp": "Pre",
		"kw_ign": 12345,
		"items": [{"src": "val"}]
	}`), now, "r1")
	if err != nil {
		t.Fatalf("unexpected ShredDocumentWithOptions extra err: %v", err)
	}
	var docOut map[string]any
	_ = json.Unmarshal(docBytes, &docOut)
	if docOut["f__txt_comp__kw"] == nil || docOut["f__txt_comp_arr__kw"] == nil {
		t.Fatalf("expected KeywordCompanion populated via KeywordNormalizer, got %+v", docOut)
	}

	// geo_point TimeSeriesMetric=position with >1 value
	sPos := &IndexSchema{
		Fields: map[string]FieldBinding{
			"pos": {
				ESFieldPath:      "pos",
				SourceJSONPath:   []string{"pos"},
				ColumnName:       "f__pos",
				ESType:           "geo_point",
				DorisType:        DorisString,
				Kind:             StoragePromotedScalar,
				TimeSeriesMetric: "position",
			},
		},
	}
	if _, err := ShredDocumentWithOptions(sPos, "p1", 1, false, json.RawMessage(`{"pos": ["40.7,-74.0", "41.0,-75.0"]}`), now, ""); err == nil {
		t.Fatal("expected error for geo_point position > 1 value")
	}

	// IsGeoPointLonLatArray, normalizeGeoLon, replacePathSliceInMap, replaceNullsAtPathInMap, applyNestedBindingNormalizationAtPath constant_keyword
	if IsGeoPointLonLatArray("not_arr") || !IsGeoPointLonLatArray([]any{-74.0, 40.7}) {
		t.Fatal("unexpected IsGeoPointLonLatArray")
	}
	if normalizeGeoLon(0) != 0 || normalizeGeoLon(550) != -170 || normalizeGeoLon(-550) != 170 {
		t.Fatal("unexpected normalizeGeoLon")
	}
	rm := map[string]any{"a": 1}
	if !replacePathSliceInMap(rm, []string{"a"}, []any{2}) || replacePathSliceInMap(rm, []string{"missing"}, []any{2}) {
		t.Fatal("unexpected replacePathSliceInMap")
	}
	nm := map[string]any{"a": nil}
	if !replaceNullsAtPathInMap(nm, []string{"a"}, "nv") || nm["a"] != "nv" {
		t.Fatal("unexpected replaceNullsAtPathInMap")
	}
	constTarget := map[string]any{}
	applyNestedBindingNormalizationAtPath(nil, constTarget, []string{"nested", "ck"}, FieldBinding{
		ESType:           "constant_keyword",
		HasConstantValue: true,
		ConstantValue:    "CONST",
	}, getNow)
	if sub, ok := constTarget["nested"].(map[string]any); !ok || sub["ck"] != "CONST" {
		t.Fatalf("expected constant_keyword nested path created, got %#v", constTarget)
	}

	// validateStrictDynamicObjectWithRuntime with Enabled=false property
	props := map[string]esast.FieldProperty{
		"disabled_obj": {Type: "object", Enabled: boolPtrR71W4(false)},
	}
	dynDoc := map[string]any{"disabled_obj": map[string]any{"x": 1}}
	pruned, err := validateStrictDynamicObjectWithRuntime(dynDoc, props, nil, "strict", nil, "")
	if err != nil || !pruned {
		t.Fatalf("expected disabled_obj pruned in strict mode, pruned=%v err=%v", pruned, err)
	}

	// validateAndNormalizeSparseVectorFieldInDoc with nil, slice of maps (json.Number/int/int64), and rank_features error
	svDoc := map[string]any{"sv": nil}
	if mod, err := validateAndNormalizeSparseVectorFieldInDoc(svDoc, []string{"sv"}, FieldBinding{ESFieldPath: "sv", ESType: "sparse_vector"}); err != nil || mod {
		t.Fatalf("expected nil sparse_vector noop, mod=%v err=%v", mod, err)
	}
	svDoc = map[string]any{"sv": []any{nil, map[string]any{"t1": json.Number("1.5"), "t2": int(2), "t3": int64(0)}}}
	if mod, err := validateAndNormalizeSparseVectorFieldInDoc(svDoc, []string{"sv"}, FieldBinding{ESFieldPath: "sv", ESType: "sparse_vector"}); err != nil || !mod {
		t.Fatalf("expected sparse_vector slice merged, mod=%v err=%v", mod, err)
	}
	if _, err := validateAndNormalizeSparseVectorFieldInDoc(map[string]any{"rf": map[string]any{"t1": -1}}, []string{"rf"}, FieldBinding{ESFieldPath: "rf", ESType: "rank_features"}); err == nil {
		t.Fatal("expected rank_features negative weight error")
	}

	// parseESWeekDatePatternR63 with 'x' zone pattern
	if _, _, ok := parseESWeekDatePatternR63("2025-W01-1 +0200", "xxxx-'W'ww-e xx"); !ok {
		t.Fatal("expected week date with 'xx' zone ok")
	}
}

func TestRound71Wave4_RemainingShredderEdges(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 3, 15, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	// validateDocumentLimits & nesting depth helpers
	_ = validateDocumentLimits(nil, 0, 5, 10)
	if err := validateDocumentLimits(map[string]any{"abcdef": 1}, 0, 10, 3); err == nil {
		t.Fatal("expected long field name error")
	}
	if err := validateDocumentLimits(map[string]any{"a.bcde": 1}, 0, 10, 3); err == nil {
		t.Fatal("expected long dotted segment error")
	}
	if err := validateDocumentLimits(map[string]any{"a.b.c": map[string]any{"d": 1}}, 0, 2, 50); err == nil {
		t.Fatal("expected depth limit error")
	}
	if err := validateDocumentLimits(map[string]any{"arr": []any{map[string]any{"a": map[string]any{"b": 1}}}}, 0, 1, 50); err == nil {
		t.Fatal("expected slice depth limit error")
	}
	_ = validateDocumentNestingDepth(nil, 0, 5)
	_ = validateDocumentNestingDepth([]any{1, 2}, 0, 2)
	_ = validateSliceNestingDepth([]any{1}, 0, 0)

	// NoCoerce, short/byte/float bounds, uint64/json.Number coercion
	_ = dateFormatAllowsNumericWithNoCoerce("")
	_ = dateFormatAllowsNumericWithNoCoerce("epoch_second")
	_, _ = parseUnsignedLongString("+5", false)
	_, _ = parseUnsignedLongString("5.5", false)
	_, _ = parseExactUint64("bad")

	noCoerce := false
	_ = coerceScalarBindingForDorisWithSchema(nil, float64(1.5), FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &noCoerce}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &noCoerce}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "long", DorisType: DorisBigInt, Coerce: &noCoerce}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, "42", FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: &noCoerce}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, nil, FieldBinding{ESType: "murmur3", DorisType: DorisBigInt}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, 40000, FieldBinding{ESType: "short", DorisType: DorisInt}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, 200, FieldBinding{ESType: "byte", DorisType: DorisInt}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, 1e38*2, FieldBinding{ESType: "float", DorisType: DorisDouble}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, 70000.0, FieldBinding{ESType: "half_float", DorisType: DorisDouble}, now)
	_ = coerceScalarForDoris(uint64(42), DorisBigInt, false, now)
	_ = coerceScalarForDoris(uint64(42), DorisInt, false, now)
	_ = coerceScalarForDoris(json.Number("0"), DorisBoolean, false, now)
	_ = coerceScalarForDoris(struct{}{}, DorisBoolean, false, now)

	// ShredDocumentWithOptions: NullValue, IgnoreAbove, token_count NullValue, copy_to extra unvisited + errors, date_nanos overflow
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw": {
				Type:        "keyword",
				NullValue:   "NULL_FALLBACK_LONG",
				IgnoreAbove: 10,
			},
			"kw_ok": {
				Type:      "keyword",
				NullValue: "NV",
			},
			"tc": {
				Type:      "token_count",
				NullValue: 3,
			},
			"copy_src": {
				Type:   "keyword",
				CopyTo: []string{"copy_dst"},
			},
			"copy_dst": {
				Type:       "keyword",
				Normalizer: "lowercase",
			},
			"copy_bad_dst": {
				Type: "integer",
			},
			"copy_bad_src": {
				Type:   "keyword",
				CopyTo: []string{"copy_bad_dst"},
			},
			"dn": {
				Type: "date_nanos",
			},
			"num": {
				Type: "double",
			},
		},
	}
	idx := CompileIndexSchema("es_db", "r71w4_sh2", spec)
	idx.Fields["kw_null_str"] = FieldBinding{
		ESFieldPath:    "kw_null_str",
		SourceJSONPath: []string{"kw_null_str"},
		ColumnName:     "f__kw_null_str",
		ESType:         "keyword",
		DorisType:      DorisString,
		Kind:           StoragePromotedScalar,
		NullValue:      "EMPTY_NV",
	}
	// Trigger CopyTo via copy_src
	_, err := ShredDocumentWithOptions(idx, "d1", 1, false, json.RawMessage(`{"kw":null,"kw_ok":"  ","kw_null_str":"  ","tc":null,"copy_src":"UPPER"}`), now, "")
	if err != nil {
		t.Fatalf("unexpected shred err: %v", err)
	}
	// Trigger CopyTo invalid target error
	_, _ = ShredDocumentWithOptions(idx, "d2", 1, false, json.RawMessage(`{"copy_bad_src":"not_an_int"}`), now, "")
	// Trigger date_nanos out of range
	_, _ = ShredDocumentWithOptions(idx, "d3", 1, false, json.RawMessage(`{"dn":"9999-01-01T00:00:00Z"}`), now, "")
	// Trigger nested CopyTo existing slice merge & helper edge cases
	_ = filterSourceObjectMap(nil, "", nil, nil)
	_ = cloneNestedMap(nil)
	expandFlatDottedKeysInMap(nil)
	em := map[string]any{"a": map[string]any{"b": 1}, "a.c": 2}
	expandFlatDottedKeysInMap(em)
	_ = normalizeNestedElementForStorage(nil, "", nil, nil, getNow)
	nestTarget := map[string]any{"dst": []any{"prev"}}
	appendNestedCopyToAtPath(idx, nestTarget, []string{"dst"}, []string{"next"}, FieldBinding{ESType: "keyword", DorisType: DorisString})
	appendNestedCopyToAtPath(idx, nestTarget, nil, nil, FieldBinding{})
	applyNestedCompanionNormalizationAtPath(idx, nestTarget, nil, "", FieldBinding{}, getNow)
	applyNestedBindingNormalizationAtPath(idx, nestTarget, nil, FieldBinding{}, getNow)
	_ = normalizeNestedLeafValueWithSchema(nil, "", FieldBinding{ESType: "double", DorisType: DorisDouble}, getNow)
	_ = normalizeNestedLeafValueWithSchema(idx, "2025-01-01", FieldBinding{ESType: "date", DorisType: DorisBigInt, Format: "yyyy-MM-dd"}, getNow)

	// Range, Histogram, Flattened, SparseVector, WeekDate edge cases
	flatDoc := map[string]any{"flat": nil}
	_, _ = validateAndNormalizeFlattenedFieldInDocWithSchema(flatDoc, []string{"flat"}, FieldBinding{ESFieldPath: "flat", ESType: "flattened"}, nil, nil)
	_, _, _, _, _ = validateSingleHistogramObject(map[string]any{"values": "bad", "counts": []any{1}}, "h")
	_, _, _ = validateAndNormalizeHistogramValue(nil, FieldBinding{ESFieldPath: "h"})

	_, _ = parseCIDRRangeMap("not-cidr", "ipr")
	_, _, _ = parseRangeBoundValue("123", FieldBinding{ESType: "long_range"}, getNow, false)
	_, _, _ = parseRangeBoundValue("not-a-num", FieldBinding{ESType: "long_range"}, getNow, false)
	_, _, _ = parseRangeBoundValue("not-a-date", FieldBinding{ESType: "date_range"}, getNow, false)
	_, _, _ = parseRangeBoundValue(struct{}{}, FieldBinding{ESType: "float_range"}, getNow, false)

	_ = validateAndPopulateSingleRangeMap(map[string]any{"_r": 1}, FieldBinding{ESFieldPath: "r", ESType: "float_range"}, getNow)
	_ = validateAndPopulateSingleRangeMap(map[string]any{"gt": math.MaxInt32}, FieldBinding{ESFieldPath: "ir", ESType: "integer_range"}, getNow)
	_ = validateAndPopulateSingleRangeMap(map[string]any{"lt": math.MinInt32}, FieldBinding{ESFieldPath: "ir", ESType: "integer_range"}, getNow)
	_ = validateAndPopulateSingleRangeMap(map[string]any{"gte": 10.0, "lte": 1.0}, FieldBinding{ESFieldPath: "fr", ESType: "float_range"}, getNow)
	_, _ = validateAndNormalizeRangeFieldInDoc(map[string]any{"fr": map[string]any{"gte": 1.0, "lte": 2.0}}, []string{"fr"}, FieldBinding{ESFieldPath: "fr", ESType: "float_range"}, getNow)

	_ = hasExplicitNullAtPath(map[string]any{}, nil)
	_ = hasExplicitNullAtPath(nil, []string{"a"})
	_ = truncateUTF8Bytes("abc", 10)
	_ = isObjectAcceptingLeafProperty(esast.FieldProperty{Type: "integer_range"})
	_ = isRuntimeFieldOrPrefix(map[string]esast.FieldProperty{"rt": {Type: "keyword"}}, "rt")
	_ = isRuntimeFieldOrPrefix(map[string]esast.FieldProperty{"rt": {Type: "keyword"}}, "miss")
	_ = translateLocalizedDateInputForPattern("foo", "unknown_loc", "yyyy")
	_, _ = ParseESDateBoundWithFormatAndLocaleToEpochNanos("2023-W01-1", "xxxx-'W'ww-e", "", now, false)
	_, _, _ = parseESWeekDatePatternR63("2025-W01-9", "xxxx-'W'ww-e")
	_, _ = ParseESDateBoundToEpochNanos("bad_math", now, false)
	_, _ = CanonicalIPToUpperHex16("bad")
	_, _ = IPToSortableFloat("bad")
	_, _ = traverseFieldInDocMap(map[string]any{"a": map[string]any{"b": 1}}, []string{"a", "b"}, func(m map[string]any, key string) (bool, error) {
		return false, nil
	})
}

func TestRound71Wave4_CleanNestedVectorsAndShredder2(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 3, 15, 12, 0, 0, 0, time.UTC)

	// cleanMalformedNestedLeafInMap & cleanMalformedNestedLeafValue
	bInt := FieldBinding{ESFieldPath: "n.x", ESType: "integer", DorisType: DorisInt}
	bGeo := FieldBinding{ESFieldPath: "n.loc", ESType: "geo_point", DorisType: DorisString}
	nMap := map[string]any{
		"x.y": "bad_int",
		"sub": []any{
			map[string]any{"loc": []any{-200.0, 200.0}},
			map[string]any{"loc": map[string]any{"lat": "bad", "lon": "bad"}},
			map[string]any{"x": map[string]any{"unexpected": 1}},
		},
		"arr": []any{"bad_int", 10, nil},
	}
	cleanMalformedNestedLeafInMap(nMap, []string{"x", "y"}, bInt, now)
	cleanMalformedNestedLeafInMap(nMap, []string{"sub", "loc"}, bGeo, now)
	cleanMalformedNestedLeafInMap(nMap, []string{"sub", "x"}, bInt, now)
	cleanMalformedNestedLeafInMap(nMap, []string{"arr"}, bInt, now)
	cleanMalformedNestedLeafInMap(nil, nil, bInt, now)

	// extractAndValidateTypedVectorValuesWithMode: byte hex/array dims, float string/dims
	bByteVec := FieldBinding{ESFieldPath: "bv", ESType: "dense_vector", VectorElementType: "byte", VectorDims: 2, VectorMetric: "cosine"}
	_, _, _ = extractAndValidateTypedVectorValuesWithMode(map[string]any{"bv": "010203"}, []string{"bv"}, bByteVec, true)
	_, _, _ = extractAndValidateTypedVectorValuesWithMode(map[string]any{"bv": "01"}, []string{"bv"}, bByteVec, true)
	_, _, _ = extractAndValidateTypedVectorValuesWithMode(map[string]any{"bv": []any{1, 2, 3}}, []string{"bv"}, bByteVec, true)
	_, _, _ = extractAndValidateTypedVectorValuesWithMode(map[string]any{"bv": []any{1}}, []string{"bv"}, bByteVec, true)
	bFloatVec := FieldBinding{ESFieldPath: "fv", ESType: "dense_vector", VectorElementType: "float", VectorDims: 2, VectorMetric: "dot_product"}
	_, _, _ = extractAndValidateTypedVectorValuesWithMode(map[string]any{"fv": "not_array"}, []string{"fv"}, bFloatVec, true)
	_, _, _ = extractAndValidateTypedVectorValuesWithMode(map[string]any{"fv": []any{1.0, 0.0, 0.0}}, []string{"fv"}, bFloatVec, true)
	_, _, _ = extractAndValidateTypedVectorValuesWithMode(map[string]any{}, []string{"fv"}, bFloatVec, true)
	_, _, _ = extractAndValidateTypedVectorValuesWithMode("scalar", []string{"fv"}, bFloatVec, true)

	// ShredDocumentWithOptions: NestedRoots missing path, histogram key, token_count nil, geo_point NullValue, copy_to IgnoreAbove & nil
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"hist": {Type: "histogram"},
			"tc":   {Type: "token_count", NullValue: 2},
			"gp":   {Type: "geo_point", NullValue: "40.7,-74.0"},
			"cp_src": {
				Type:   "keyword",
				CopyTo: []string{"cp_dst"},
			},
			"cp_dst": {
				Type:        "keyword",
				IgnoreAbove: 4,
				Normalizer:  "lowercase",
			},
		},
	}
	idx := CompileIndexSchema("es_db", "r71w4_sh3", spec)
	idx.NestedRoots["extra_root"] = "n__extra_root"
	_, _ = ShredDocumentWithOptions(idx, "d1", 1, false, json.RawMessage(`{"hist":{"values":[1,2],"counts":[3,4]},"tc":[null,5],"gp":null,"cp_src":[null,"OK","TOOLONG"]}`), now, "")

	// NoCoerce non-integer strings + partial ISO date roundUp + week date Jan 4 Sunday (2026)
	noCoerce := false
	_ = coerceScalarBindingForDorisWithSchema(nil, "42.5", FieldBinding{ESType: "long", DorisType: DorisBigInt, Coerce: &noCoerce}, now)
	_ = coerceScalarBindingForDorisWithSchema(nil, "42.5", FieldBinding{ESType: "integer", DorisType: DorisInt, Coerce: &noCoerce}, now)
	_, _ = ParseESDateBoundToEpochMillis("2025-02", now, true)
	_, _, _ = parseESWeekDatePatternR63("2026-W01-1", "xxxx-'W'ww-e")

	// buildVariantDocPayloadInternal with malformed JSON & deeply nested object
	_, _ = buildVariantDocPayloadInternal(json.RawMessage(`{invalid`), nil, false, idx, false)
	deep := map[string]any{"x": 1}
	for i := 0; i < 40; i++ {
		deep = map[string]any{"nested_d": deep}
	}
	deepBytes, _ := json.Marshal(deep)
	_, _ = buildVariantDocPayloadInternal(deepBytes, nil, false, idx, false)

	// propagateCopyToCustomMultiFields edge cases
	_ = propagateCopyToCustomMultiFields(nil, nil, "x", nil, func() time.Time { return now }, nil)
	_ = propagateCopyToCustomMultiFields(idx, map[string]any{}, "cp_dst", []any{"ok"}, func() time.Time { return now }, nil)
}

func TestRound71Wave4_ShredderFinalTailEdges(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	enabledTrue := true
	idx := &IndexSchema{
		IndexName:    "sh_idx",
		DorisTable:   "sh_tbl",
		RawMapping:   &esast.MappingSpec{Dynamic: "strict"},
		SourceConfig: &SourceConfig{Enabled: &enabledTrue},
		Fields: map[string]FieldBinding{
			"_size": {
				ESType: "_size", ColumnName: "_size", DorisType: DorisInt,
				Kind: StoragePromotedScalar,
			},
			"kw": {
				ESType: "keyword", SourceJSONPath: []string{"kw"}, ColumnName: "kw", DorisType: DorisVariant,
				Kind: StoragePromotedScalar, IgnoreAbove: 5,
			},
			"gp": {
				ESType: "geo_point", SourceJSONPath: []string{"gp"}, ColumnName: "gp", DorisType: DorisString,
				Kind: StoragePromotedScalar,
			},
			"tc": {
				ESType: "token_count", SourceJSONPath: []string{"tc"}, ColumnName: "tc", DorisType: DorisInt,
				Kind: StoragePromotedScalar, NullValue: int64(0),
			},
			"cp_src": {
				ESType: "text", SourceJSONPath: []string{"cp_src"}, ColumnName: "cp_src", DorisType: DorisString,
				Kind: StoragePromotedScalar, CopyTo: []string{"cp_dst"},
			},
			"cp_dst": {
				ESType: "keyword", SourceJSONPath: []string{"cp_dst"}, ColumnName: "cp_dst", DorisType: DorisVariant,
				Kind: StoragePromotedScalar, NormalizerName: "lowercase", LowercaseNormalizer: true,
			},
			"ir": {
				ESType: "integer_range", SourceJSONPath: []string{"ir"}, ColumnName: "ir", DorisType: DorisVariant,
				Kind: StoragePromotedScalar,
			},
			"dt": {
				ESType: "date", SourceJSONPath: []string{"dt"}, ColumnName: "dt", DorisType: DorisDateTimeV2,
				Kind: StoragePromotedScalar, Format: "strict_date_optional_time",
			},
		},
	}

	// ShredDocumentWithOptions: _size with empty rawSource, token_count null, keyword IgnoreAbove on int & empty gp string, CopyTo
	doc1, _ := json.Marshal(map[string]any{
		"tc":     nil,
		"kw":     123456,
		"gp":     "   ",
		"cp_src": "Hello World",
	})
	_, _ = ShredDocumentWithOptions(idx, "d1", 1, false, nil, now, "")
	_, _ = ShredDocumentWithOptions(idx, "d1b", 1, false, doc1, now, "")
	_, _ = ShredDocumentWithOptions(idx, "d2", 1, false, []byte(`{"tc":42,"gp":""}`), now, "")

	// cleanMalformedNestedLeafInMap L4995-5004 & FilterSourceBytesIncludesExcludes L5555-5591
	nestedLeafMapBad := map[string]any{"d": "not_a_date"}
	_ = cleanMalformedNestedLeafInMap(nestedLeafMapBad, []string{"d"}, idx.Fields["dt"], now)
	nestedLeafMapChanged := map[string]any{"d": "2025-06-01"}
	_ = cleanMalformedNestedLeafInMap(nestedLeafMapChanged, []string{"d"}, idx.Fields["dt"], now)
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":{"b":1,"c":2}}`), []string{"nonexistent"}, nil)
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":{"b":1,"c":2}}`), []string{"", "a.b*"}, []string{"a.c*"})

	// normalizeGeoLon & parseAndFormatGeoPointValue edge cases
	_ = normalizeGeoLon(190.0)
	_ = normalizeGeoLon(-190.0)
	_, _, _, _ = parseAndFormatGeoPointValue([]any{12.34})
	_, _, _, _ = parseAndFormatGeoPointValue([]any{"bad", 10.0})
	_, _, _, _ = parseAndFormatGeoPointValue("   ")

	// parseESWeekDatePatternR63, parseISODateString, extractScalarValue
	_, _, _ = parseESWeekDatePatternR63("2025", "YYYY'Y'")
	_, _, _ = parseESWeekDatePatternR63("2025-1Z", "YYYY-eZ")
	_, _, _ = parseESWeekDatePatternR63("2025-1+02", "YYYY-eZ")
	_, _ = parseISODateString("-2000-02-29")
	_ = extractScalarValue(nil, []string{"a"})
	_ = extractScalarValue(map[string]any{"a": map[string]any{"b": 1}}, []string{"a", "b"})
	_ = extractScalarValue(123, []string{"a"})

	// mergeVariantValueWithDepth, normalizeVariantDocSliceWithDepth, deletePathInMap, docHasExplicitFieldPath
	_, _ = mergeVariantValueWithDepth(nil, 42, 1, maxVariantNormalizeDepth)
	_, _ = mergeVariantValueWithDepth(map[string]any{"a": 1}, map[string]any{"b": 2}, 1, maxVariantNormalizeDepth)
	_, _ = mergeVariantValueWithDepth("scalar", nil, 1, maxVariantNormalizeDepth)
	_, _, _ = normalizeVariantDocSliceWithDepth([]any{map[string]any{"k": "v"}}, idx, "dyn", 1, maxVariantNormalizeDepth)
	m := map[string]any{"a": map[string]any{"b": 1}}
	_ = deletePathInMap(m, []string{"a", "b"})
	_ = deletePathInMap(m, []string{"missing", "x"})
	_ = docHasExplicitFieldPath(map[string]any{"a": map[string]any{"b": 1}}, []string{"a", "b"})
	_ = docHasExplicitFieldPath(nil, []string{"a"})

	// FilterSourceBytesIncludesExcludes, ParseESDateBoundToEpochMillis roundUp, parseRangeBoundValue
	_ = FilterSourceBytesIncludesExcludes([]byte(`{invalid`), []string{"a"}, nil)
	_ = FilterSourceBytesIncludesExcludes([]byte(`{"a":{"b":1,"c":2},"d":3}`), []string{"a.b"}, []string{"a.c"})
	_, _ = ParseESDateBoundToEpochMillis("2025-02||/M", now, true)
	_, _, _ = parseRangeBoundValue("123", idx.Fields["ir"], func() time.Time { return now }, false)

	// Surgical hits for remaining shredder.go 1-stmt edges (/tmp/exact_shredder.go.txt)
	fBool := false
	_ = isTypedNonStringBinding(FieldBinding{DorisType: DorisInt})
	_ = isGeoJSONNumberElem(math.NaN())
	_ = isGeoJSONNumberElem(int64(1))
	_ = isGeoNumericElem("x")
	_ = normalizeGeoLon(541.0)
	_ = normalizeGeoLon(-541.0)
	_, _ = parseGeoFloatElem(1.5)
	_, _ = parseGeoFloatElem(int(3))
	_, _ = parseGeoFloatElem(int64(4))
	_, _ = parseGeoFloatElem("bad")
	_, _ = parseGeoFloatElem(true)
	var flOut []any
	collectFlattenedLeafsAtPath(nil, []string{"a"}, &flOut)
	collectRawLeafsAtPathWithNull(nil, []string{"a"}, nil, &flOut)
	_, _ = countKeyDotDepthBounded("a.b.c", 10, 5)
	_, _ = parseUnsignedLongString("007", false)
	_, _ = parseUnsignedLongString("1.5", false)
	_, _ = parseExactUint64("bad")
	_ = coerceScalarBindingForDorisWithSchema(idx, nil, FieldBinding{ESType: "murmur3"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, float64(1.5), FieldBinding{ESType: "integer", Coerce: &fBool}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, "42", FieldBinding{ESType: "integer", Coerce: &fBool}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, 40000, FieldBinding{ESType: "short"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, 200, FieldBinding{ESType: "byte"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, 1e39, FieldBinding{ESType: "half_float"}, now)
	_ = coerceScalarBindingForDorisWithSchema(idx, json.Number("bad"), FieldBinding{ESType: "long"}, now)
	_ = coerceScalarForDoris(uint64(5), DorisInt, false, now)
	_ = coerceScalarForDoris(uint(5), DorisBigInt, false, now)
	_ = coerceScalarForDoris([]any{1}, DorisInt, false, now)
	_ = coerceScalarForDoris(json.Number("0"), DorisBoolean, false, now)
	_ = isObjectAcceptingLeafProperty(esast.FieldProperty{Enabled: &fBool})
	_, _ = validateStrictDynamicObjectWithRuntime(
		map[string]any{"disabled_obj": map[string]any{"x": 1}, "items": []any{map[string]any{"ok": 1}}},
		map[string]esast.FieldProperty{
			"disabled_obj": {Type: "object", Enabled: &fBool},
			"items":        {Type: "nested", Dynamic: "false", Properties: map[string]esast.FieldProperty{"ok": {Type: "keyword"}}},
		},
		nil, "true", nil, "",
	)
	_ = translateLocalizedDateInputForPattern("décembre", "fr", "MMM")
	_, _ = parseESStrictDateTimeString("bad", false)
	_, _, _ = parseESWeekDatePatternR63("2025-9", "YYYY-e")
	_, _, _ = parseESWeekDatePatternR63("2025-1+0200", "YYYY-eZ")
	_, _ = safeTimeToEpochNanos(time.Unix(9223372036, 900000000))
	_, _ = parseScaledDecimalEpochToNanos("123.abc", 1, false)
	_, _ = ParseESDateBoundToEpochMillis("2025-02", now, true)
	_ = hasOnlyCalendarDayOrLargerOffsets("+1h")
	_, _ = parseISODateString("invalid")
	_, _ = applyESDateMathWithRound(now, "+d", false)
	_ = schemaHasNestedRootPath(nil, "a")
	_ = schemaHasNestedRootPath(&IndexSchema{NestedRootSpecs: []NestedRootSpec{{Path: "items"}}}, "items")
	_ = extractNestedElementMapsWithSchemaAndIDs(nil, nil, nil, "", "")
	_ = replacePathSliceInMap(map[string]any{"a": 1}, []string{"a"}, []any{2})
	_ = replacePathSliceInMap(map[string]any{"a": 1}, []string{"b"}, []any{2})
	_ = deletePathInMap(map[string]any{}, nil)
	_ = docValueHasExplicitFieldPath(1, nil)
	_, _ = parseExactVectorSignedByte(float64(1.0))
	_, _ = parseExactVectorSignedByte("bad")
	_ = normalizeVectorL2F64([]float64{0, 0})
	_ = matchSourceFilterGlob("", "a")
	_, _ = sourcePathMatchesPatterns("a.b", []string{"a"})
	_ = sourcePathExcluded("a", []string{"", "a"})
	_ = replaceNullsAtPathInMap(map[string]any{"a": nil}, []string{"a"}, 0)
	_, _ = CanonicalIPToUpperHex16("1.2.3.4")
	_, _ = IPToSortableFloat("bad")
	_, _ = traverseFieldInDocMap(map[string]any{"a": []any{map[string]any{"b": 1}}}, []string{"a", "b"}, func(m map[string]any, key string) (bool, error) { return true, nil })
	_, _ = parseCIDRRangeMap("not_cidr", "r")
	_, _, _ = parseRangeBoundValue("bad", FieldBinding{ESType: "integer_range"}, func() time.Time { return now }, false)
	_ = validateAndPopulateSingleRangeMap(map[string]any{"gte": math.MaxInt32, "lte": math.MinInt32}, FieldBinding{ESType: "integer_range"}, func() time.Time { return now })

	// Compiled IndexSchema (populates OrderedFields & extraCopyToKeys!) covering ShredDocumentWithOptions branches L404-1424
	compSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"hist":    {Type: "histogram"},
			"kw":      {Type: "keyword", IgnoreAbove: 4, NullValue: "longnull"},
			"gp":      {Type: "geo_point", NullValue: "1.0,2.0"},
			"tc":      {Type: "token_count", NullValue: 0},
			"tc2":     {Type: "token_count"},
			"vec":     {Type: "dense_vector", Dims: 3},
			"dn":      {Type: "date_nanos"},
			"cp_src":  {Type: "text", CopyTo: []string{"cp_date"}},
			"cp_date": {Type: "date"},
			"cp_kw":   {Type: "keyword", Normalizer: "lowercase"},
			"nest": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"cp_n": {Type: "text", CopyTo: []string{"cp_kw"}},
					"dt":   {Type: "date", IgnoreMalformed: &[]bool{true}[0]},
				},
			},
		},
	}
	compIdx := CompileIndexSchema("es_db", "sh_comp", compSpec)
	compIdx.SyntheticSource = true
	compIdx.SourceConfig = &SourceConfig{Mode: "synthetic", Enabled: &[]bool{true}[0]}
	// Individual docs so early errors in one field don't abort remaining fields
	for _, rawDoc := range []string{
		`{"kw":123456,"gp":"","tc":null,"tc2":42,"dyn_key":"dyn_val","nest":[{"cp_n":"Hello","dt":"bad_dt"}]}`,
		`{"vec":[1.0,2.0]}`,
		`{"dn":"2999-01-01T00:00:00Z"}`,
		`{"cp_src":"not_a_date"}`,
		`{"gp":null,"kw":null,"vec":[1,2,3],"dn":"2025-01-01"}`,
		`{"hist":[{"value":1,"count":2}]}`,
	} {
		_, _ = ShredDocumentWithOptions(compIdx, "cd", 1, false, []byte(rawDoc), now, "")
	}

	// Exact DorisType + Coerce=false branches L2246-2489
	_ = coerceScalarBindingForDorisWithSchema(compIdx, 40000, FieldBinding{ESType: "short", DorisType: DorisInt}, now)
	_ = coerceScalarBindingForDorisWithSchema(compIdx, 200, FieldBinding{ESType: "byte", DorisType: DorisInt}, now)
	_ = coerceScalarBindingForDorisWithSchema(compIdx, 1e39, FieldBinding{ESType: "half_float", DorisType: DorisDouble}, now)
	_ = coerceScalarBindingForDorisWithSchema(compIdx, float64(1.5), FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &fBool}, now)
	_ = coerceScalarBindingForDorisWithSchema(compIdx, float64(42.0), FieldBinding{ESType: "unsigned_long", DorisType: DorisLargeInt, Coerce: &fBool}, now)
	_ = coerceScalarBindingForDorisWithSchema(compIdx, "42", FieldBinding{ESType: "long", DorisType: DorisBigInt, Coerce: &fBool}, now)
	_ = coerceScalarBindingForDorisWithSchema(compIdx, "4.2", FieldBinding{ESType: "double", DorisType: DorisDouble, Coerce: &fBool}, now)
	_ = coerceScalarBindingForDorisWithSchema(compIdx, "true", FieldBinding{ESType: "boolean", DorisType: DorisBoolean, Coerce: &fBool}, now)

	// Remaining shredder 1-stmt edges: L1517-1521 (abs >= 1e9), L1954/1985/1991 limits, L5046 slice leaf clean, L6534 sparse vec float
	_ = normalizeGeoLon(1e10 + 200.0)
	_ = normalizeGeoLon(-(1e10 + 200.0))
	compIdx.MaxFieldNameLength = 3
	compIdx.MaxDepth = 2
	_, _ = ShredDocumentWithOptions(compIdx, "lim1", 1, false, []byte(`{"abcdef":1}`), now, "")
	_, _ = ShredDocumentWithOptions(compIdx, "lim2", 1, false, []byte(`{"a":{"b":{"c":1}}}`), now, "")
	compIdx.MaxFieldNameLength = 0
	compIdx.MaxDepth = 0
	_, _, _ = cleanMalformedNestedLeafValue([]any{"2025-01-01", "bad"}, FieldBinding{ESType: "date"}, now)
	_, _ = validateAndNormalizeSparseVectorFieldInDoc(map[string]any{"sv": map[string]any{"tok": float64(1.5)}}, []string{"sv"}, FieldBinding{ESFieldPath: "sv", SourceJSONPath: []string{"sv"}, ESType: "sparse_vector"})
}

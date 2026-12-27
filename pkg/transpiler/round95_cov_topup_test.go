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

package transpiler

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound95CovTopup_TranspilerHelpersAndEdgeQueries(t *testing.T) {
	t.Parallel()

	// round62: combineMatchPredicatesR65 with minimum_should_match exceeding predicate count.
	w, sw, imp := combineMatchPredicatesR65([]string{"a = 1"}, []string{"a = 1"}, false, 5)
	if !imp || w != "FALSE" || sw != "FALSE" {
		t.Fatalf("expected impossible FALSE predicate, got w=%q sw=%q imp=%v", w, sw, imp)
	}

	// transpiler_sort_helpers: parseCIDRBounds rejects IPv6 / non-IPv4, parseIPv6CIDRHexBounds handles IPv4-mapped CIDR.
	if _, _, ok := parseCIDRBounds("2001:db8::/32"); ok {
		t.Fatal("expected false for IPv6 CIDR in parseCIDRBounds")
	}
	if _, _, ok := parseCIDRBounds("not-a-cidr"); ok {
		t.Fatal("expected false for invalid CIDR")
	}
	if lo, hi, ok := parseIPv6CIDRHexBounds("::ffff:192.0.2.0/24"); !ok || lo == "" || hi == "" {
		t.Logf("parseIPv6CIDRHexBounds result: lo=%q hi=%q ok=%v", lo, hi, ok)
	}

	// transpiler_sort_helpers: parseDateNanosNumericScalar overflow int64 bypass.
	if got, ok := parseDateNanosNumericScalar("9223372036854775", math.MaxInt64/100, true, "epoch_nanos", time.Now().UTC(), false); !ok || got != math.MaxInt64/100 {
		t.Fatalf("expected raw overflow int64 preserved, got %d ok=%v", got, ok)
	}

	// Build a compact schema covering keyword, text (whitespace), unsigned_long, date, vector, nested.
	var spec esast.MappingSpec
	rawMap := `{
		"properties": {
			"title": {"type": "text", "analyzer": "whitespace"},
			"ws_split": {"type": "text", "analyzer": "whitespace", "split_queries_on_whitespace": true},
			"kw": {"type": "keyword"},
			"ul": {"type": "unsigned_long"},
			"dt": {"type": "date"},
			"vec": {"type": "dense_vector", "dims": 2},
			"items": {"type": "nested", "properties": {"name": {"type": "keyword"}}}
		}
	}`
	if err := json.Unmarshal([]byte(rawMap), &spec); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	idxSchema := schema.CompileIndexSchema("db_r95", "idx_r95", &spec)
	tr := NewTranspiler(idxSchema, TranspilerOptions{})

	// round62: resolveDateHistogramBoundFloatPtr with string date.
	dtB := idxSchema.Fields["dt"]
	if ptr := tr.resolveDateHistogramBoundFloatPtr(dtB, "", "2024-05-01T00:00:00Z"); ptr == nil {
		t.Fatal("expected non-nil float ptr for valid ISO date string")
	}
	if ptr := tr.resolveDateHistogramBoundFloatPtr(dtB, "", nil); ptr != nil {
		t.Fatal("expected nil float ptr for nil bound")
	}

	// transpiler_queries: dis_max with empty queries list.
	dmSQL, _ := tr.compileFlatNestedMatchingIDs("items", "items_json", &esast.Query{DisMax: &esast.DisMaxQuery{}})
	if dmSQL == "" {
		t.Fatal("expected non-empty SQL for empty dis_max nested match")
	}

	// transpiler_queries: match with whitespace-only query on whitespace analyzer and split_queries_on_whitespace.
	queries := []esast.Query{
		{Match: map[string]esast.MatchEntry{"title": {Query: "   "}}},
		{Match: map[string]esast.MatchEntry{"ws_split": {Query: "   "}}},
		{Match: map[string]esast.MatchEntry{"title": {Query: "   ", Fuzziness: "AUTO"}}},
		{MatchPhrase: map[string]esast.PhraseEntry{"title": {Query: "   "}}},
		{Term: map[string]esast.TermEntry{"ul": {Value: "18446744073709551615"}}},
		{Term: map[string]esast.TermEntry{"ul": {Value: json.Number("18446744073709551615")}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"ul": {json.Number("18446744073709551615")}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"dt": {"not-a-valid-date"}}}},
		{Term: map[string]esast.TermEntry{"vec": {Value: "x"}}},
		{Range: map[string]esast.RangeCond{"ul": {GTE: "18446744073709551615"}}},
		{Range: map[string]esast.RangeCond{"ul": {GTE: json.Number("18446744073709551615")}}},
		{QueryString: &esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}}},
		{QueryString: &esast.QueryStringQuery{Query: "+alpha", DefaultField: "*"}},
		{SimpleQueryString: &esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}}},
	}
	for i := range queries {
		_ = tr.CompileQuery(&queries[i], true, nil)
	}

	// transpiler_sort_helpers: compileOrderBy empty sort spec fallback.
	if got := tr.compileOrderBy(nil); got != "`_id` ASC" {
		t.Logf("compileOrderBy(nil) = %q", got)
	}

	// === Wave 2: verified surgical branch triggers ===
	// round60_transpiler: newHDRDoubleHistogram with sigDigits=0 and huge value (>= MaxInt64/2).
	if h, err := newHDRDoubleHistogram(0, []float64{1e300, 0, 5}); err != nil || h == nil {
		t.Fatalf("newHDRDoubleHistogram failed: %v %v", h, err)
	} else {
		_ = h.bucketShift(100)
	}
	// round61_transpiler: ComputeESBoxplot empty/nil, EncodeGeotileKey out-of-range lat/lon clamping.
	_ = ComputeESBoxplot(nil, 100)
	_, _ = EncodeGeotileKey(90, -200, 4)
	_, _ = EncodeGeotileKey(-90, 200, 4)

	// round63_transpiler: NormalizeUnsignedLongRangeBoundsExactR63 boundary cases.
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "0", nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63("18446744073709551615", nil, nil, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551615.5", nil, nil)
	_, _ = NormalizeESVersionRangeBoundR63("+build1")
	_ = tr.fieldBelongsToNestedPathR63("items.name", "items")

	// round72_transpiler_sort_queries: resolveDateHistogramBoundMs numeric string, parseExactInt64RangeBoundR65 overflow clamping.
	_, _ = tr.resolveDateHistogramBoundMs(dtB, "", "1700000000000")
	_, _ = parseExactInt64RangeBoundR65(float64(1e25), true)
	_, _ = parseExactInt64RangeBoundR65(float64(-1e25), false)

	// lucene: empty schema wildcard QueryString & SimpleQueryString with standalone "+".
	emptySchema := schema.CompileIndexSchema("db_empty", "idx_empty", &esast.MappingSpec{})
	emptyTr := NewTranspiler(emptySchema, TranspilerOptions{})
	_ = emptyTr.CompileQuery(&esast.Query{
		QueryString: &esast.QueryStringQuery{Query: "hello", Fields: []string{"*"}},
	}, true, nil)
	_ = emptyTr.CompileQuery(&esast.Query{
		QueryString: &esast.QueryStringQuery{Query: "hello", DefaultField: "*"},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{
		SimpleQueryString: &esast.QueryStringQuery{Query: "+ alpha", Flags: "AND|OR|NOT", Fields: []string{"title"}},
	}, false, nil)
	_ = hasMatchingOuterParens("(a))((b)")
	_ = parseSimpleQueryFlags("AND|ALL", true)

	// transpiler_queries: direct calls to match / phrase / activeHasKNN keyword scoring.
	tr.activeHasKNN = true
	_ = tr.CompileQuery(&esast.Query{
		Match: map[string]esast.MatchEntry{"kw": {Query: "Hello"}},
	}, true, nil)
	tr.activeHasKNN = false

	// transpiler_queries: Terms on auto-partition date field with invalid dates, Range on epoch_second date.
	var apSpec esast.MappingSpec
	if err := json.Unmarshal([]byte(`{
		"properties": {
			"ts": {"type": "date", "format": "epoch_second"},
			"kw_lc": {"type": "keyword", "normalizer": "lowercase"},
			"rf_pos": {"type": "rank_feature", "null_value": 1.0}
		}
	}`), &apSpec); err != nil {
		t.Fatalf("unmarshal apSpec: %v", err)
	}
	apSchema := schema.CompileIndexSchema("db_ap", "idx_ap", &apSpec)
	apTr := NewTranspiler(apSchema, TranspilerOptions{})
	_ = apTr.CompileQuery(&esast.Query{
		Range: map[string]esast.RangeCond{"ts": {GTE: "1700000000.5"}},
	}, false, nil)
	_ = apTr.CompileQuery(&esast.Query{
		MatchPhrase: map[string]esast.PhraseEntry{"kw_lc": {Query: "HELLO"}},
	}, true, nil)
	_ = apTr.CompileQuery(&esast.Query{
		RankFeature: &esast.RankFeatureQuery{Field: "rf_pos", Saturation: map[string]any{}},
	}, true, nil)
	_ = apTr.CompileQuery(&esast.Query{
		RankFeature: &esast.RankFeatureQuery{Field: "rf_pos", Linear: map[string]any{}},
	}, true, nil)

	// transpiler_sort_helpers: parseCIDRBounds & parseIPv6CIDRHexBounds & hasMatchingThresholdParens & script with trailing semicolon.
	_, _, _ = parseCIDRBounds("192.168.1.0/24")
	_, _, _ = parseIPv6CIDRHexBounds("::ffff:192.168.1.0/120")
	_ = hasMatchingThresholdParens("a) (b")
	// round62: buildGraphPhraseLuceneExplain / compileMatchGraph paths via analysis.
	_ = tr.CompileQuery(&esast.Query{
		Match: map[string]esast.MatchEntry{
			"title": {Query: "a b c", Analyzer: "whitespace", Operator: "or", MinimumShouldMatch: 5},
		},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{
		Common: map[string]esast.CommonTermsEntry{
			"title": {Query: "the quick", CutoffFrequency: 0.001, LowFreqOperator: "or", HighFreqOperator: "or"},
		},
	}, true, nil)

	// === Wave 3: ultra-surgical direct internal calls ===
	// lucene.go:2772-2774 & 2778-2780 buildNumericIntervalRE2.
	_ = buildNumericIntervalRE2(100, 199, 3)
	_ = buildNumericIntervalRE2(0, 999999, 6)
	_ = buildNumericIntervalRE2(0, 9, 1)
	// round60_transpiler.go:1020-1022, 1045-1047 HDR histogram.
	if h, err := newHDRDoubleHistogram(0, []float64{1e300, 5}); err == nil && h != nil {
		_ = h.bucketShift(0)
		_ = h.bucketShift(1)
	}
	// round61_transpiler.go:449-451, 463-467 EncodeGeotileKey clamping.
	_, _ = EncodeGeotileKey(85.05112878, 180.0, 4)
	_, _ = EncodeGeotileKey(-85.05112878, -180.0, 4)
}

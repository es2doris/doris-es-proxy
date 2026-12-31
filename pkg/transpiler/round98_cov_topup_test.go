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
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func newRound98CovESchema() *schema.IndexSchema {
	boolTrue := true
	sc := schema.CompileIndexSchema("es_db", "r98_cov_e", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text"},
			"ws_text": {Type: "text", Analyzer: "whitespace"},
			"split_ws": {
				Type:                     "text",
				SplitQueriesOnWhitespace: &boolTrue,
			},
			"tag":    {Type: "keyword"},
			"ts":     {Type: "date"},
			"ts_sec": {Type: "date", Format: "epoch_second"},
			"ul":     {Type: "unsigned_long"},
			"ver":    {Type: "version"},
			"ip":     {Type: "ip"},
			"num":    {Type: "double"},
			"score":  {Type: "double"},
			"vec":    {Type: "dense_vector", Dims: 3},
			"sayt":   {Type: "search_as_you_type"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"sku":  {Type: "keyword"},
					"qty":  {Type: "integer"},
					"cost": {Type: "double"},
					"big":  {Type: "unsigned_long"},
				},
			},
		},
	})
	return sc
}

func TestRound98CovE_MatchFuzzyPhraseAndNested(t *testing.T) {
	t.Parallel()
	sc := newRound98CovESchema()
	tr := NewTranspiler(sc, TranspilerOptions{})

	// 1. compileFuzzyFieldWithOpts with empty/whitespace query string (L2032).
	if cp := tr.compileFuzzyFieldWithOpts("title", "   ", "or", 1, false, 0, nil, 1.0, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty fuzzy query, got %q", cp.WhereSQL)
	}

	// 2. compileMatchFieldWithAnalyzer with SplitQueriesOnWhitespace and blank string (L2333).
	if cp := tr.compileMatchFieldWithAnalyzer("split_ws", "   ", "or", "", 1.0, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank split_ws match, got %q", cp.WhereSQL)
	}

	// 3. compileMatchFieldWithAnalyzer with whitespace analyzer and blank string (L2372).
	if cp := tr.compileMatchFieldWithAnalyzer("ws_text", "   ", "or", "whitespace", 1.0, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank whitespace match, got %q", cp.WhereSQL)
	}

	// 4. activeHasKNN + exact keyword field scoring (L2460).
	trKNN := NewTranspiler(sc, TranspilerOptions{})
	trKNN.activeHasKNN = true
	cpKNN := trKNN.compileMatchFieldWithAnalyzer("tag", "alpha", "or", "", 2.0, true, nil)
	if !strings.Contains(cpKNN.ScoreSQL, "CASE WHEN") {
		t.Fatalf("expected CASE WHEN score SQL for keyword match with KNN, got %q", cpKNN.ScoreSQL)
	}

	// 5. compileMatchPhraseField with EffectiveLowercase(false) == true (L2632).
	trLow := NewTranspiler(sc, TranspilerOptions{})
	if b, ok := trLow.Schema.Fields["title"]; ok {
		b.LowercaseNormalizer = true
		trLow.Schema.Fields["title"] = b
	}
	cpLow := trLow.compileMatchPhraseField("title", "Hello World", 0, 1.0, false, false, nil)
	if cpLow.WhereSQL == "" {
		t.Fatal("expected non-empty SQL for lowercase match_phrase")
	}

	// 6. compileMatchPhraseField with whitespace analyzer and empty/whitespace input (L2657, L2670).
	cpWSP := tr.compileMatchPhraseField("ws_text", "   ", 0, 1.0, false, false, nil)
	if cpWSP.WhereSQL == "" {
		t.Fatal("expected non-empty SQL for blank whitespace match_phrase")
	}

	// 7. compileFlatNestedMatchingIDs with empty DisMax (L3675) and fallback query (L3814).
	exprEmpty, _ := tr.compileFlatNestedMatchingIDs("items", "`_nested_items`", &esast.Query{
		DisMax: &esast.DisMaxQuery{Queries: nil},
	})
	if exprEmpty != "CAST([] AS ARRAY<STRING>)" {
		t.Fatalf("expected empty ARRAY<STRING> for empty DisMax, got %q", exprEmpty)
	}
	exprFallback, _ := tr.compileFlatNestedMatchingIDs("items", "`_nested_items`", &esast.Query{
		Term: map[string]esast.TermEntry{"items.sku": {Value: "ABC", Boost: 1.0}},
	})
	if !strings.Contains(exprFallback, "_nested_id") {
		t.Fatalf("expected nested id expression, got %q", exprFallback)
	}
}

func TestRound98CovE_FunctionScoreDecayAndTermVariants(t *testing.T) {
	t.Parallel()
	sc := newRound98CovESchema()
	tr := NewTranspiler(sc, TranspilerOptions{})

	// Add synthetic promoted vector fields for version / generic term / terms branches.
	sc.AutoPartitionInterval = "day"
	sc.AutoPartitionColumn = "ts_part"
	sc.Fields["vec_ver"] = schema.FieldBinding{
		ESFieldPath: "vec_ver",
		ColumnName:  "vec_ver",
		ESType:      "version",
		DorisType:   schema.DorisString,
		Kind:        schema.StoragePromotedVector,
	}
	sc.Fields["vec_kw"] = schema.FieldBinding{
		ESFieldPath: "vec_kw",
		ColumnName:  "vec_kw",
		ESType:      "keyword",
		DorisType:   schema.DorisString,
		Kind:        schema.StoragePromotedVector,
	}
	sc.Fields["ts_auto"] = schema.FieldBinding{
		ESFieldPath: "ts_auto",
		ColumnName:  "ts_auto",
		ESType:      "date",
		DorisType:   schema.DorisDateTimeV2,
		Kind:        schema.StoragePromotedScalar,
	}
	sc.Fields["big_no_es"] = schema.FieldBinding{
		ESFieldPath: "big_no_es",
		ColumnName:  "big_no_es",
		ESType:      "",
		DorisType:   schema.DorisBigInt,
		Kind:        schema.StoragePromotedScalar,
	}
	sc.Fields["ip_vec"] = schema.FieldBinding{
		ESFieldPath: "ip_vec",
		ColumnName:  "ip_vec",
		ESType:      "ip",
		DorisType:   schema.DorisString,
		Kind:        schema.StoragePromotedVector,
	}
	sc.Fields["ts_part"] = schema.FieldBinding{
		ESFieldPath: "ts_part",
		ColumnName:  "ts_part",
		ESType:      "date",
		DorisType:   schema.DorisDateTimeV2,
		Kind:        schema.StoragePromotedScalar,
	}

	// compileTermPredicate on analyzed text without array column (L5260).
	if got := tr.compileTermPredicate("title", "hello world", false, nil); got == "" {
		t.Fatal("expected non-empty predicate for analyzed text term")
	}

	// compileTermPredicate on version field with StoragePromotedVector (L5355).
	if got := tr.compileTermPredicate("vec_ver", "1.2.3", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector version term, got %q", got)
	}

	// compileTermPredicate on date field with numeric string (L5443).
	if got := tr.compileTermPredicate("big_no_es", "1700000000000", false, nil); !strings.Contains(got, "1700000000000") {
		t.Fatalf("expected integer parse on big_no_es, got %q", got)
	}
	if got := tr.compileTermPredicate("ts", "1700000000000", false, nil); !strings.Contains(got, "1700000000000") {
		t.Fatalf("expected integer parse on ts, got %q", got)
	}

	// compileTermPredicate on unsigned_long with json.Number having leading '+' (L5511).
	if got := tr.compileTermPredicate("ul", json.Number("+42"), false, nil); !strings.Contains(got, "42") {
		t.Fatalf("expected 42 for unsigned_long +42 json.Number, got %q", got)
	}

	// compileTermPredicate on StoragePromotedVector keyword field (L5534).
	if got := tr.compileTermPredicate("vec_kw", "abc", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector keyword term, got %q", got)
	}

	// compileTermPredicate on auto-partition date with unparseable value (L5599).
	if got := tr.compileTermPredicate("ts_part", "not-a-date", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for unparseable auto-partition date, got %q", got)
	}

	// compileTermsPredicateWithCI on SAYT ._index_prefix with empty slice (L5743).
	if got := tr.compileTermsPredicateWithCI("sayt._index_prefix", nil, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for empty SAYT terms, got %q", got)
	}

	// compileTermsPredicateWithCI on version with StoragePromotedVector (L5779).
	if got := tr.compileTermsPredicateWithCI("vec_ver", []any{"1.0.0"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector version terms, got %q", got)
	}

	// compileTermsPredicateWithCI on ip CIDR with StoragePromotedVector (L5838).
	if got := tr.compileTermsPredicateWithCI("ip_vec", []any{"10.0.0.0/8"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector ip CIDR terms, got %q", got)
	}

	// compileTermsPredicateWithCI on unsigned_long with json.Number "+7" (L5945).
	if got := tr.compileTermsPredicateWithCI("ul", []any{json.Number("+7")}, false, nil); !strings.Contains(got, "7") {
		t.Fatalf("expected 7 for unsigned_long terms +7, got %q", got)
	}

	// compileTermsPredicateWithCI on auto-partition date with only invalid values (L5985).
	if got := tr.compileTermsPredicateWithCI("ts_part", []any{"not-a-date"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for invalid auto-partition date terms, got %q", got)
	}

	// compileWildcardSingleField on analyzed text where regex collapses to $^ (L6233).
	if got := tr.compileWildcardSingleField("title", "", false, nil); got == "" {
		t.Fatal("expected non-empty SQL for empty wildcard")
	}

	// compileFunctionScore with subquery filter and script/field_value_factor that can produce sentinel (L4723).
	fs := &esast.FunctionScoreQuery{
		Query: &esast.Query{MatchAll: map[string]any{}},
		Functions: []esast.ScoreFunctionSpec{
			{
				Filter: &esast.Query{
					Nested: &esast.NestedQuery{
						Path:  "items",
						Query: esast.Query{Term: map[string]esast.TermEntry{"items.sku": {Value: "X", Boost: 1.0}}},
					},
				},
				FieldValueFactor: &esast.FieldValueFactorSpec{
					Field:    "num",
					Modifier: "log",
				},
			},
		},
	}
	fsCP := tr.compileFunctionScore(fs, nil)
	if fsCP.ScoreSQL == "" {
		t.Fatal("expected non-empty ScoreSQL for function_score with nested filter")
	}

	// compileDecayFunction directly with missing field / non-null cond edge (L5052).
	if got := tr.compileDecayFunction("linear", &esast.DecayFunctionSpec{
		Field:  "num",
		Origin: 10.0,
		Scale:  5.0,
	}, nil); got == "" {
		t.Fatal("expected non-empty linear decay SQL")
	}
	if got := tr.compileDecayFunction("linear", &esast.DecayFunctionSpec{
		Field:  "num",
		Origin: 10.0,
		Scale:  5.0,
		Offset: 1.0,
	}, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}); got == "" {
		t.Fatal("expected non-empty nested linear decay SQL")
	}
}

func TestRound98CovE_RangeUnsignedLongAndNestedArrayElemTypes(t *testing.T) {
	t.Parallel()
	sc := newRound98CovESchema()
	tr := NewTranspiler(sc, TranspilerOptions{})

	// Add nested subfield bindings with empty ESType to exercise L6999-L7026.
	sc.Fields["items.dbl"] = schema.FieldBinding{
		ESFieldPath: "items.dbl",
		ColumnName:  "items",
		NestedPath:  "items",
		ESType:      "",
		DorisType:   schema.DorisDouble,
		Kind:        schema.StorageNestedSubfield,
	}
	sc.Fields["items.li"] = schema.FieldBinding{
		ESFieldPath: "items.li",
		ColumnName:  "items",
		NestedPath:  "items",
		ESType:      "",
		DorisType:   schema.DorisLargeInt,
		Kind:        schema.StorageNestedSubfield,
	}
	sc.Fields["items.bi"] = schema.FieldBinding{
		ESFieldPath: "items.bi",
		ColumnName:  "items",
		NestedPath:  "items",
		ESType:      "",
		DorisType:   schema.DorisBigInt,
		Kind:        schema.StorageNestedSubfield,
	}
	sc.Fields["items.any"] = schema.FieldBinding{
		ESFieldPath: "items.any",
		ColumnName:  "items",
		NestedPath:  "items",
		ESType:      "",
		DorisType:   schema.DorisVariant,
		Kind:        schema.StorageNestedSubfield,
	}

	// Range bound parsing on unsigned_long string > MaxInt64 (L6823-L6826).
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551610"}, nil); !strings.Contains(got, "18446744073709551610") {
		t.Fatalf("expected uint64 bound in SQL, got %q", got)
	}
	// Range bound parsing on unsigned_long float string >= 2^63 and >= 2^64 (L6833-L6837).
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "1e19"}, nil); got == "" {
		t.Fatal("expected SQL for 1e19 unsigned_long range")
	}
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{LTE: "1e25"}, nil); got == "" {
		t.Fatal("expected SQL for 1e25 unsigned_long range")
	}
	// Range bound parsing on unsigned_long json.Number > MaxInt64 (L6868-L6871).
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{GTE: json.Number("18446744073709551611")}, nil); !strings.Contains(got, "18446744073709551611") {
		t.Fatalf("expected json.Number uint64 bound in SQL, got %q", got)
	}
	// Range bound parsing on epoch_second float string (L6830-L6832).
	if got := tr.compileRangeSingleField("ts_sec", esast.RangeCond{GTE: "1700000000.5"}, nil); got == "" {
		t.Fatal("expected SQL for epoch_second float string range")
	}

	// Nested lambda range queries with ESType == "" across DorisType & sampleBound variants (L6999-L7026).
	nctx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	cases := []struct {
		field string
		rc    esast.RangeCond
	}{
		{"items.dbl", esast.RangeCond{GTE: 1.5}},
		{"items.li", esast.RangeCond{GTE: uint64(5)}},
		{"items.bi", esast.RangeCond{GTE: int64(5)}},
		{"items.any", esast.RangeCond{GTE: uint64(9)}},
		{"items.any", esast.RangeCond{GTE: int64(9)}},
		{"items.any", esast.RangeCond{GTE: float64(9)}},
		{"items.any", esast.RangeCond{GTE: float64(9.5)}},
		{"items.any", esast.RangeCond{GTE: json.Number("12")}},
		{"items.any", esast.RangeCond{GTE: json.Number("18446744073709551612")}},
		{"items.any", esast.RangeCond{GTE: json.Number("12.34")}},
	}
	for _, tc := range cases {
		if got := tr.compileRangeSingleField(tc.field, tc.rc, nctx); got == "" {
			t.Fatalf("expected non-empty SQL for %s %#v", tc.field, tc.rc)
		}
	}
}

func TestRound98CovE_TranspilerDirectHelpersBatch(t *testing.T) {
	t.Parallel()
	sc := newRound98CovESchema()
	tr := NewTranspiler(sc, TranspilerOptions{})

	// round62_transpiler.go:2324 - combineMatchPredicatesR65 impossible MSM.
	if w, _, imp := combineMatchPredicatesR65([]string{"a = 1"}, []string{"a = 1"}, false, 3); !imp || w != "FALSE" {
		t.Fatalf("expected impossible FALSE, got w=%q imp=%v", w, imp)
	}
	// round62_transpiler.go:3468 - formatAnalyzedPhraseLuceneExplain.
	_ = formatAnalyzedPhraseLuceneExplain("title", "   ", false, "standard", nil, analysis.Options{})
	_ = formatAnalyzedPhraseLuceneExplain("title", "hello", false, "standard", nil, analysis.Options{})
	// round62_transpiler.go:3553 - resolveDateHistogramBoundFloatPtr with date string.
	bDate := schema.FieldBinding{ESFieldPath: "ts", ColumnName: "ts", ESType: "date", DorisType: schema.DorisBigInt}
	if p := tr.resolveDateHistogramBoundFloatPtr(bDate, "yyyy-MM-dd", "2024-01-01"); p == nil {
		t.Fatal("expected parsed date bound float pointer")
	}

	// round72_transpiler_sort_queries.go:1311 - resolveDateHistogramBoundMs numeric string.
	if _, ok := tr.resolveDateHistogramBoundMs(bDate, "", "1700000000000"); !ok {
		t.Fatal("expected parsed numeric epoch string")
	}
	// round72_transpiler_sort_queries.go:1785,1791 - clampFloat64ToInt64RangeBoundR65.
	if v, ok := clampFloat64ToInt64RangeBoundR65(1e25, true); !ok || v != math.MaxInt64 {
		t.Fatalf("expected MaxInt64 clamp, got v=%d ok=%v", v, ok)
	}
	if v, ok := clampFloat64ToInt64RangeBoundR65(-1e25, false); !ok || v != math.MinInt64 {
		t.Fatalf("expected MinInt64 clamp, got v=%d ok=%v", v, ok)
	}
	// round72_transpiler_sort_queries.go:2256 - isExactSignedIntLiteralR65 invalid.
	if isExactSignedIntLiteralR65("1234567890123456789012345678901234567890xyz") {
		t.Fatal("expected false for invalid largeint literal")
	}
	// round72_transpiler_sort_queries.go:3897 - parseDurationOrDistancePivotMs plain numeric string.
	if v := parseDurationOrDistancePivotMs("42.5"); v != 42.5 {
		t.Fatalf("expected 42.5, got %v", v)
	}

	// round61_transpiler.go:449,463 - EncodeGeotileKey out-of-range & high-lat clamping.
	if _, ok := EncodeGeotileKey(0, -181, 2); ok {
		t.Fatal("expected ok=false for lon=-181")
	}
	if k, ok := EncodeGeotileKey(89.999999, 0, 2); !ok || k == "" {
		t.Fatalf("expected clamped geotile key for high lat, got %q ok=%v", k, ok)
	}
	// round61_transpiler.go:577 - ComputeESVectorScore cosine.
	if _, ok := ComputeESVectorScore([]float64{1, 0}, []float64{-1, 0}, "cosine", "float"); !ok {
		t.Fatal("expected ok for cosine score")
	}

	// round63_transpiler.go:313 - resolveBM25FieldParamsR63 metadata field with empty ESType.
	if isTxt, _, _ := tr.resolveBM25FieldParamsR63("_id", schema.FieldBinding{ESFieldPath: "_id", ESType: "", DorisType: schema.DorisString}); isTxt {
		t.Fatal("expected _id not to be treated as text")
	}
	// round63_transpiler.go:825,876,902 - NormalizeUnsignedLongRangeBoundsExactR63 extremes.
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, 0, nil); ok {
		t.Fatal("expected false for lt 0")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(uint64(math.MaxUint64), nil, nil, nil); ok {
		t.Fatal("expected false for gt MaxUint64")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, json.Number("18446744073709551615.5"), nil, nil); ok {
		t.Fatal("expected false for gte MaxUint64+0.5")
	}
	// round63_transpiler.go:1098 - CompileAggregateMetricExistsExprR63 empty binding.
	if got := CompileAggregateMetricExistsExprR63(schema.FieldBinding{}); got != "FALSE" {
		t.Fatalf("expected FALSE, got %q", got)
	}
	// round63_transpiler.go:1617 - fieldBelongsToNestedPathR63 via alias with NestedPath.
	sc.Fields["items_alias"] = schema.FieldBinding{
		ESFieldPath: "items_alias",
		NestedPath:  "items",
		ColumnName:  "items",
		Kind:        schema.StorageNestedSubfield,
	}
	if !tr.fieldBelongsToNestedPathR63("items_alias", "items") {
		t.Fatal("expected items_alias to belong to items nested path")
	}
	// round63_transpiler.go:2209 - analyzeTokensWithBuiltinGraphR63 unknown analyzer.
	if _, ok := analyzeTokensWithBuiltinGraphR63("hello", "no_such_analyzer_xyz"); ok {
		t.Fatal("expected false for unknown analyzer")
	}

	// transpiler_sort_helpers.go:71,135,156,219,268,394,538,1246.
	_, _ = tr.resolveDateHistogramMissingMs("date", "2024-01-01")
	if _, _, ok := parseCIDRBounds("::1/128"); ok {
		t.Fatal("expected false for IPv6 CIDR in IPv4 parser")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("10.0.0.0/24"); ok {
		t.Fatal("expected false for non-colon CIDR in IPv6 parser")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("::ffff:10.0.0.0/120"); !ok {
		t.Fatal("expected ok for IPv4-mapped IPv6 CIDR")
	}
	_, _ = parseDateNanosQueryScalar("2024-01-01T00:00:00Z", "", 3600000, time.Now().UTC(), false)
	_, _ = parseDateNanosNumericScalar("9223372036854775800", 9223372036854775800, true, "", time.Now().UTC(), false)
	if got := tr.compileTopHitsOrderByWithNested(nil, nil); got != "`_id` ASC" {
		t.Fatalf("expected default order by, got %q", got)
	}
	if src, _, ok := normalizeScriptSourceAndParams("return 1;;;"); !ok || src != "1" {
		t.Fatalf("expected stripped return and semicolons, got src=%q ok=%v", src, ok)
	}
	if hasMatchingThresholdParens("(a))(") {
		t.Fatal("expected false for unbalanced parens")
	}

	// round60_transpiler.go:962,1020,1122 - hdrDoubleHistogram edge cases.
	h0, err := newHDRDoubleHistogram(0, []float64{1e300, 1e308})
	if err != nil {
		t.Fatalf("newHDRDoubleHistogram: %v", err)
	}
	_ = h0.percentileAtOrBelow(1e308)

	// transpiler.go:1515 - isDorisNativeScoreFieldWithRTR89 exact keyword.
	if isDorisNativeScoreFieldWithRTR89(sc, nil, "tag", "", "abc") {
		t.Fatal("expected keyword field not to be native score field")
	}

	// lucene.go:1113,1205,3096 - Lucene parser edge cases.
	if hasMatchingOuterParens("(a))(") {
		t.Fatal("expected false for unbalanced closing paren")
	}
	if isAtomicRE2Unit("[a][b]") {
		t.Fatal("expected false for consecutive bracket classes")
	}
	_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:           "+ title:foo",
		Fields:          []string{"*"},
		DefaultOperator: "and",
	}, false, nil, false)
	_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "foo",
		DefaultField: "*",
	}, false, nil, false)
}

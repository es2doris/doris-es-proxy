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

func TestRound82Cov_QueryHelpersAndBranches(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

	// resolveFuzzyMaxEdits with json.Number <= 0.
	if got := resolveFuzzyMaxEdits(json.Number("0"), 5); got != 0 {
		t.Fatalf("expected 0 edits, got %d", got)
	}
	if got := resolveFuzzyMaxEdits(json.Number("-1.5"), 5); got != 0 {
		t.Fatalf("expected 0 edits for negative float, got %d", got)
	}

	// parseFieldBoost with non-numeric suffix.
	if f, b := parseFieldBoost("title^notanum", 2.0); f != "title" || b != 2.0 {
		t.Fatalf("expected (title, 2.0), got (%q, %v)", f, b)
	}

	// filterStopwordTokens whitespace-only.
	if rem, all := filterStopwordTokens("   ", "stop", "none"); rem != nil || all {
		t.Fatalf("expected (nil, false), got (%v, %v)", rem, all)
	}

	// negateBoolClauseSQLR66 with subquery.
	if got := negateBoolClauseSQLR66("EXISTS (SELECT 1 FROM t)"); !strings.HasPrefix(got, "NOT (") {
		t.Fatalf("expected NOT (...) wrapper for subquery, got %q", got)
	}

	// normalizeNestedPrefilterValue invalid IP.
	if _, ok := normalizeNestedPrefilterValue(schema.FieldBinding{ESType: "ip"}, "not-an-ip", false, now); ok {
		t.Fatalf("expected false for invalid IP")
	}

	// leftPadDigits20 with >= 20 digits.
	big := "123456789012345678901"
	if got := leftPadDigits20(big); got != big {
		t.Fatalf("expected unchanged %q, got %q", big, got)
	}

	// formatSemverBoundKey with non-digit segment.
	_ = formatSemverBoundKey("1.2.alpha")

	// Transpiler query compilation branches on unindexed / specialized schema.
	falseVal := false
	trueVal := true
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc":    {Type: "geo_point", Index: &falseVal},
			"kw":     {Type: "keyword", SplitQueriesOnWhitespace: &trueVal},
			"title":  {Type: "text", Analyzer: "english"},
			"ws":     {Type: "text", Analyzer: "whitespace"},
			"ver":    {Type: "version"},
			"ip":     {Type: "ip"},
			"vec":    {Type: "dense_vector", Dims: 2},
			"dt":     {Type: "date"},
			"ul":     {Type: "unsigned_long"},
			"fl":     {Type: "flattened"},
			"nested": {Type: "nested", Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}, "body": {Type: "text"}}},
			"eng":    {Type: "text", Analyzer: "english"},
			"rf":     {Type: "rank_feature"},
			"dn":     {Type: "date_nanos"},
		},
	}
	s := schema.CompileIndexSchema("db", "idx_r82", spec)
	tr := NewTranspiler(s, TranspilerOptions{})

	// Geo queries on index:false field.
	_ = tr.CompileQuery(&esast.Query{GeoDistance: &esast.GeoDistanceQuery{Field: "loc", Lat: 0, Lon: 0, DistanceMeters: 1000}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Field: "loc", Top: 1, Left: 0, Bottom: 0, Right: 1}}, false, nil)

	// Empty schema wildcard match/fuzzy/phrase/prefix/wildcard queries -> _all_text fallback.
	emptyTr := NewTranspiler(schema.CompileIndexSchema("db", "empty_r82", &esast.MappingSpec{}), TranspilerOptions{})
	_ = emptyTr.compileFuzzyFieldWithOpts("*", "hello", "or", 1, false, 0, &trueVal, 1.0, false, nil)
	_ = emptyTr.compileMatchFieldWithAnalyzer("*", "hello", "or", "", 1.0, false, nil)
	_ = emptyTr.compileMatchPhraseField("*", "hello world", 0, 1.0, false, false, nil)
	_ = emptyTr.compilePrefixPredicate("*", "hel", false, nil)
	_ = emptyTr.compileWildcardPredicate("*", "h*o", false, nil)

	// expandFieldPatternForContext with nil Schema inside nestedCtx.
	nilTr := &Transpiler{}
	if got := nilTr.expandFieldPatternForContext("a*", &nestedCtx{nestedPath: "nested"}); got != nil {
		t.Fatalf("expected nil for nil schema, got %v", got)
	}

	// Whitespace / empty token match paths.
	_ = tr.compileFuzzyFieldWithOpts("title", "   ", "or", 1, false, 0, &trueVal, 1.0, false, nil)
	_ = tr.compileMatchFieldWithAnalyzer("kw", "!!!", "or", "standard", 1.0, false, nil)
	_ = tr.compileMatchFieldWithAnalyzer("kw", "   ", "or", "", 1.0, false, nil)
	_ = tr.compileMatchFieldWithAnalyzer("ws", "   ", "or", "whitespace", 1.0, false, nil)

	// Match with activeHasKNN on keyword field.
	tr.activeHasKNN = true
	_ = tr.compileMatchFieldWithAnalyzer("kw", "foo", "or", "", 1.0, true, nil)
	tr.activeHasKNN = false

	// Match phrase with english stemming.
	_ = tr.compileMatchPhraseField("eng", "running the dogs", 0, 1.0, false, true, nil)
	_ = tr.compileMatchPhraseField("title", "Hello World", 0, 1.0, true, false, nil)

	// compileFlatNestedMatchingIDs empty DisMax.
	if sql, _ := tr.compileFlatNestedMatchingIDs("nested", "n__nested", &esast.Query{DisMax: &esast.DisMaxQuery{}}); !strings.Contains(sql, "ARRAY<STRING>") {
		t.Fatalf("expected empty array SQL for empty dis_max, got %q", sql)
	}

	// compileNestedWithParent score_mode=none and outer boost.
	b2 := 2.0
	_ = tr.compileNestedWithParent(&esast.NestedQuery{
		Path:      "nested",
		ScoreMode: "none",
		Boost:     &b2,
		Query:     esast.Query{Term: map[string]esast.TermEntry{"nested.tag": {Value: "a"}}},
	}, true, nil)

	// compileTermsSetTermPredicate returning FALSE.
	if got := tr.compileTermsSetTermPredicate("vec", "abc", nil); got != "FALSE" {
		t.Fatalf("expected FALSE for terms_set on vector, got %q", got)
	}

	// compileTermPredicate on vector and version on vector.
	if got := tr.compileTermPredicate("vec", "1.0", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for term on vector, got %q", got)
	}
	if got := tr.compileTermPredicate("dt", "1700000000000", false, nil); got == "FALSE" {
		t.Fatalf("expected valid date term predicate for epoch millis string")
	}
	if got := tr.compileTermPredicate("ul", json.Number("42"), false, nil); got == "FALSE" {
		t.Fatalf("expected valid unsigned_long term predicate")
	}

	// flattenedFieldMode on non-flattened field.
	if a, b := tr.flattenedFieldMode("kw", schema.FieldBinding{ESType: "keyword"}); a || b {
		t.Fatalf("expected (false, false) for non-flattened field")
	}

	// compileTermsPredicateWithCI branches.
	if got := tr.compileTermsPredicateWithCI("_ignored", []any{nil}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for all-nil _ignored terms, got %q", got)
	}
	if got := tr.compileTermsPredicateWithCI("kw", []any{"onlyone"}, false, nil); got == "" {
		t.Fatalf("expected non-empty single term predicate")
	}
	if got := tr.compileTermsPredicateWithCI("dt", []any{"1700000000000"}, false, nil); got == "FALSE" {
		t.Fatalf("expected valid date terms predicate")
	}
	if got := tr.compileTermsPredicateWithCI("ul", []any{json.Number("42")}, false, nil); got == "FALSE" {
		t.Fatalf("expected valid unsigned_long terms predicate")
	}

	// compileRangeSingleField empty bounds on version, ip, scalar.
	for _, f := range []string{"ver", "ip", "dt", "kw"} {
		if got := tr.compileRangeSingleField(f, esast.RangeCond{}, nil); got == "" {
			t.Errorf("empty range on %s: expected non-empty SQL", f)
		}
	}
	// unsigned_long range with string and json.Number.
	_ = tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551610", LTE: json.Number("18446744073709551615")}, nil)

	// compileExistsPredicate on auto-partition date field with source disabled.
	_ = tr.compileExistsPredicate("dt", nil)

	// parseBooleanScriptCond negation failure.
	if _, ok := tr.parseBooleanScriptCond("!not_a_valid_expr_$$$", nil, nil, 0); ok {
		t.Fatalf("expected false for invalid negated script cond")
	}
}

func TestRound82Cov_Round60to72AndLuceneHelpers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

	// round62_transpiler.go.
	if _, ok := FormatIPPrefixBucketKey("bad", 24, false, false); ok {
		t.Fatalf("expected false for invalid IP")
	}
	if got := CanonicalIPPrefixSortHex("not-an-ip"); got != "not-an-ip" {
		t.Fatalf("expected passthrough for invalid IP, got %q", got)
	}
	if _, _, imp := combineMatchPredicatesR65([]string{"a = 1"}, []string{"a = 1"}, false, 3); !imp {
		t.Fatalf("expected impossible when msm > len(preds)")
	}
	if got := formatAnalyzedPhraseLuceneExplain("title", "hello world", false, "standard", nil, analysis.Options{}); got == "" {
		t.Fatalf("expected non-empty lucene explain")
	}

	// round63_transpiler.go.
	if _, ok := BuildIPv6PrefixMaskWhereSQL("c", "bad-cidr"); ok {
		t.Fatalf("expected false for invalid CIDR")
	}
	if got := buildBM25ClauseFromColAndPatternR63("c", "", false, 1.2, 0.75, 1.0, "TRUE"); got == "" {
		t.Fatalf("expected non-empty BM25 clause")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, uint64(0), nil); ok {
		t.Fatalf("expected false for unsigned_long lt 0")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(uint64(math.MaxUint64), nil, nil, nil); ok {
		t.Fatalf("expected false for unsigned_long gt MaxUint64")
	}
	if _, ok := NormalizeESVersionRangeBoundR63(""); ok {
		t.Fatalf("expected false for empty version bound")
	}
	if got := CompileAggregateMetricExistsExprR63(schema.FieldBinding{ESFieldPath: "m", ESType: "aggregate_metric_double"}); got != "FALSE" {
		t.Fatalf("expected FALSE for aggregate_metric_double without sub-bindings, got %q", got)
	}
	if _, ok := analyzeTokensWithBuiltinGraphR63("hello world", "definitely_unknown_analyzer_xyz"); ok {
		t.Fatalf("expected false for unknown analyzer")
	}

	// transpiler_sort_helpers.go.
	if _, _, ok := parseCIDRBounds("::1/128"); ok {
		t.Fatalf("expected false for IPv6 CIDR in IPv4 parseCIDRBounds")
	}
	_, _, _ = parseIPv6CIDRHexBounds("::ffff:10.0.0.0/120")
	if ns, ok := parseDateNanosQueryScalar("1700000000", "epoch_second", 0, now, false); !ok || ns == 0 {
		t.Fatalf("expected valid epoch_second nanos parse, got %d %v", ns, ok)
	}
	if ns, ok := parseDateNanosNumericScalar("1700000000000000000", 1700000000000000000, true, "epoch_millis", now, false); !ok || ns == 0 {
		t.Fatalf("expected valid large epoch_millis nanos passthrough")
	}
	if src, _, ok := normalizeScriptSourceAndParams("return doc['a'].value;;"); !ok || strings.HasSuffix(src, ";") {
		t.Fatalf("expected stripped semicolons, got %q ok=%v", src, ok)
	}
	if hasMatchingThresholdParens("())(") {
		t.Fatalf("expected false for mismatched parens")
	}
	if m, ok := parseGeoSortMissingMeters("100", "unknown_unit"); !ok || m != 100 {
		t.Fatalf("expected (100, true), got (%v, %v)", m, ok)
	}

	// lucene.go.
	flags := parseSimpleQueryFlags("ALL", true)
	if !flags.and || !flags.or {
		t.Fatalf("expected ALL flags enabled")
	}
	if hasMatchingOuterParens("())(") {
		t.Fatalf("expected false for unbalanced parens")
	}
	if re := buildNumericIntervalRE2(10, 99, 2); !strings.Contains(re, "[0-9]") {
		t.Fatalf("expected [0-9] in interval RE2, got %q", re)
	}
	if isAtomicRE2Unit("[a-z][0-9]") {
		t.Fatalf("expected false for concatenated char classes")
	}

	// round61_transpiler.go.
	if b := ComputeESBoxplotWithVersion(nil, 100, true); b.Min != nil {
		t.Fatalf("expected empty boxplot for nil slice")
	}
	if m := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4}, 100, true); m == nil {
		t.Fatalf("expected non-nil MAD")
	}
	if k, ok := EncodeGeotileKey(90, -180, 2); !ok || k == "" {
		t.Fatalf("expected valid geotile key, got %q %v", k, ok)
	}
	if sc, ok := ComputeESVectorScore([]float64{-128}, []float64{127}, "dot_product", "byte"); !ok || sc < 0 {
		t.Fatalf("expected non-negative byte dot_product score, got %v %v", sc, ok)
	}
	if _, ok := coerceDocVectorFloat64(struct{}{}, "float"); ok {
		t.Fatalf("expected false for invalid vector type")
	}
	if sc, _, _ := EvaluateNestedKNNParentScoreWithRadialR75(
		[]map[string]any{{"v": "bad"}}, "v", []float64{1, 2}, "cosine", "float", nil, nil, nil, 1.0,
	); sc != 0 {
		t.Fatalf("expected 0 score for invalid doc vector, got %v", sc)
	}

	// round60_transpiler.go.
	if _, err := newHDRDoubleHistogram(0, []float64{1.0}); err != nil {
		t.Fatalf("newHDRDoubleHistogram sigDigits=0 failed: %v", err)
	}
	if _, err := newHDRDoubleHistogram(2, []float64{1e300}); err != nil {
		t.Fatalf("newHDRDoubleHistogram huge value failed: %v", err)
	}
	if toks := TokenizeByAnalyzerWithPositions("abc def", "simple"); len(toks) != 2 {
		t.Fatalf("expected 2 tokens, got %v", toks)
	}
	spans := combineSubIntervals([][]IntervalsSpan{
		{{Start: 1, End: 3}, {Start: 1, End: 2}},
		{{Start: 2, End: 4}},
	}, true, nil)
	_ = spans
	spansUnord := combineSubIntervals([][]IntervalsSpan{
		{{Start: 1, End: 3}, {Start: 1, End: 2}},
		{{Start: 1, End: 4}},
	}, false, nil)
	_ = spansUnord
	if sp, ok, err := EvaluateIntervalsRule(nil, "a b", "standard", nil); err != nil || ok || sp != nil {
		t.Fatalf("expected (nil, false, nil) for nil rule, got (%v, %v, %v)", sp, ok, err)
	}

	// round72_transpiler_sort_queries.go.
	if _, _, ok := formatAutoPartitionDateLiteral(schema.FieldBinding{ESType: "date"}, int64(1700000000000)); !ok {
		t.Fatalf("expected valid int64 auto partition date literal")
	}
	if _, ok := coerceRangeFieldQueryScalar(struct{}{}, schema.FieldBinding{ESType: "date_range"}, "", 0, false, false); ok {
		t.Fatalf("expected false for invalid date_range scalar")
	}
	if v, ok := clampFloat64ToInt64RangeBoundR65(1e30, true); !ok || v != math.MaxInt64 {
		t.Fatalf("expected MaxInt64 clamp, got %d %v", v, ok)
	}
	if v, ok := clampFloat64ToInt64RangeBoundR65(-1e30, false); !ok || v != math.MinInt64 {
		t.Fatalf("expected MinInt64 clamp, got %d %v", v, ok)
	}
	if isExactSignedIntLiteralR65("abc") {
		t.Fatalf("expected false for non-int literal")
	}
	if polys := extractGeoShapePolygons([]any{[]any{}}, "polygon"); len(polys) != 0 {
		t.Fatalf("expected empty polygons for empty ring")
	}
	if got := parseDurationOrDistancePivotMs("42.5"); got != 42.5 {
		t.Fatalf("expected 42.5, got %v", got)
	}
	if got := buildPointInPolygonSQL("lat", "lon", [][2]float64{{0, 0}, {0, 0}, {0, 0}}); got == "" {
		t.Fatalf("expected non-empty bbox fallback for degenerate polygon")
	}

	// Wave 2: compileMatchGraphToSQLR64 and compileCommonTermsQueryR64 branches.
	s2 := schema.CompileIndexSchema("db", "idx_r82_w2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
			"kw":   {Type: "keyword"},
			"eng":  {Type: "text", Analyzer: "english"},
			"nest": {Type: "nested", Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}}},
		},
	})
	tr2 := NewTranspiler(s2, TranspilerOptions{})
	// Empty segment + empty alternative in compileMatchGraphToSQLR64.
	gEmpty := analysis.QueryTokenGraph{
		Segments: []analysis.QueryGraphSegment{
			{},
			{Alternatives: [][]string{{}}},
		},
	}
	resG := tr2.compileMatchGraphToSQLR64("body", s2.Fields["body"], "standard", nil, gEmpty, "or", nil, "none", nil, 0, nil, nil, 1.0, false, nil)
	if resG.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty graph segments, got %q", resG.WhereSQL)
	}
	// Segment with scoring=true and non-empty single token.
	gOne := analysis.QueryTokenGraph{
		Segments: []analysis.QueryGraphSegment{
			{Alternatives: [][]string{{"hello"}}},
		},
	}
	_ = tr2.compileMatchGraphToSQLR64("body", s2.Fields["body"], "standard", nil, gOne, "or", nil, "none", nil, 0, nil, nil, 2.0, true, nil)

	// compileCommonTermsQueryR64: low only, high only, stopword only.
	_, _ = tr2.compileCommonTermsQueryR64("body", "the and or", "or", "or", 0.01, nil, "stop", "none", 1.0, true, nil, true)
	_, _ = tr2.compileCommonTermsQueryR64("body", "alpha beta", "or", "or", 0.01, nil, "standard", "none", 1.0, false, nil, true)
	_, _ = tr2.compileCommonTermsQueryR64("body", "the alpha", "or", "or", 0.01, nil, "english", "none", 1.0, true, nil, true)

	// compileMatchPhraseField on english field (multi-token with position gap).
	_ = tr2.compileMatchPhraseField("eng", "running the dogs quickly", 0, 1.0, false, true, nil)
	// Nested match on nested field via compileFlatNestedMatchingIDs default branch.
	if sql, _ := tr2.compileFlatNestedMatchingIDs("nest", "n__nest", &esast.Query{MatchAll: map[string]any{}}); sql == "" {
		t.Fatalf("expected non-empty SQL for nested match_all")
	}

	// resolveFieldInNestedCtx for _size and nested subfield fallback.
	_, _ = tr2.resolveFieldInNestedCtx("_size", false, nil)
	_, _ = tr2.resolveFieldInNestedCtx("tag", false, &nestedCtx{nestedPath: "nest"})

	// compileMLT with stopword-only query -> FALSE.
	_ = tr2.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{Fields: []string{"body"}, Like: "   "}, true, nil)

	// Wave 3: truly empty schema for _all_text fallbacks.
	trueVal := true
	bareTr := NewTranspiler(&schema.IndexSchema{Fields: map[string]schema.FieldBinding{}}, TranspilerOptions{})
	_ = bareTr.compileFuzzyFieldWithOpts("*", "hello", "or", 1, false, 0, &trueVal, 1.0, false, nil)
	_ = bareTr.compileMatchFieldWithAnalyzer("*", "hello", "or", "", 1.0, false, nil)
	_ = bareTr.compileMatchPhraseField("*", "hello world", 0, 1.0, false, false, nil)
	_ = bareTr.compilePrefixPredicate("*", "hel", false, nil)
	_ = bareTr.compileWildcardPredicate("*", "h*o", false, nil)

	// English analyzer multi-token phrase (L2554-L2568).
	engSchema := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"eng": {
				ESFieldPath: "eng",
				ColumnName:  "f__eng",
				Kind:        schema.StoragePromotedScalar,
				DorisType:   schema.DorisString,
				ESType:      "text",
				Analyzer:    "english",
			},
			"vec": {
				ESFieldPath: "vec",
				ColumnName:  "f__vec",
				Kind:        schema.StoragePromotedVector,
				DorisType:   schema.DorisString,
				ESType:      "dense_vector",
			},
			"vervec": {
				ESFieldPath: "vervec",
				ColumnName:  "f__vervec",
				Kind:        schema.StoragePromotedVector,
				DorisType:   schema.DorisString,
				ESType:      "version",
			},
			"apdt": {
				ESFieldPath: "apdt",
				ColumnName:  "f__apdt",
				Kind:        schema.StoragePromotedScalar,
				DorisType:   schema.DorisDouble,
				ESType:      "date",
			},
			"disabled_f": {
				ESFieldPath:  "disabled_f",
				ColumnName:   "f__disabled",
				EnabledFalse: true,
			},
			"amd": {
				ESFieldPath: "amd",
				ColumnName:  "f__amd",
				ESType:      "aggregate_metric_double",
			},
			"@timestamp": {
				ESFieldPath: "@timestamp",
				ColumnName:  "f__ts",
				Kind:        schema.StoragePromotedScalar,
				DorisType:   schema.DorisVarchar,
				ESType:      "keyword",
			},
		},
		NestedRoots: map[string]string{"nest": "n__nest", "other": "n__other"},
		OrderedFields: []schema.FieldBinding{
			{ESFieldPath: "disabled_f", ColumnName: "f__disabled", EnabledFalse: true},
		},
		RawMapping: &esast.MappingSpec{
			Source: map[string]any{"enabled": false},
		},
	}
	engSchema.Fields["kw"] = schema.FieldBinding{ESFieldPath: "kw", ColumnName: "f__kw", Kind: schema.StoragePromotedScalar, DorisType: schema.DorisVarchar, ESType: "keyword"}
	engTr := NewTranspiler(engSchema, TranspilerOptions{
		ImplicitTimestampSort: true,
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_text": {Type: "keyword"},
		},
	})
	_ = engTr.compileMatchPhraseField("eng", "running the dogs quickly", 0, 1.0, false, true, nil)
	_ = engTr.compileMatchPhraseField("eng", "Hello World", 0, 1.0, true, false, nil)
	// Vector term/terms/version predicates.
	if got := engTr.compileTermPredicate("vec", "abc", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector term, got %q", got)
	}
	if got := engTr.compileTermPredicate("vervec", "1.0.0", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for version on vector, got %q", got)
	}
	if got := engTr.compileTermsPredicateWithCI("vervec", []any{"1.0.0"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for version terms on vector, got %q", got)
	}
	// Auto-partition date exists with source disabled.
	_ = engTr.compileExistsPredicate("apdt", nil)

	// Nested sibling path (L3781-L3783) and outer boost with descendant nested (L3815-L3817).
	b3 := 3.0
	_ = tr2.compileNestedWithParent(&esast.NestedQuery{
		Path:  "nest",
		Query: esast.Query{Term: map[string]esast.TermEntry{"nest.tag": {Value: "x"}}},
	}, true, &nestedCtx{nestedPath: "other", elemVar: "_el", inLambda: true})
	_ = tr2.compileNestedWithParent(&esast.NestedQuery{
		Path:      "nest",
		ScoreMode: "max",
		Boost:     &b3,
		Query: esast.Query{
			Nested: &esast.NestedQuery{
				Path:  "nest",
				Query: esast.Query{Term: map[string]esast.TermEntry{"nest.tag": {Value: "x"}}},
			},
		},
	}, true, nil)

	// compileMatchGraphToSQLR64 with mixed empty segment + empty alt + valid token.
	gMix := analysis.QueryTokenGraph{
		Segments: []analysis.QueryGraphSegment{
			{},
			{Alternatives: [][]string{{}, {"hello"}}},
		},
	}
	_ = tr2.compileMatchGraphToSQLR64("body", s2.Fields["body"], "standard", nil, gMix, "and", nil, "none", nil, 0, nil, nil, 2.0, true, nil)

	// round63_transpiler.go: resolveBM25FieldParamsR63 for _id, appendSubAggregateMetricDoubleR63 missing min.
	if isText, _, _ := engTr.resolveBM25FieldParamsR63("_id", schema.FieldBinding{Kind: schema.StorageDynamicVariant}); isText {
		t.Fatalf("expected _id not to be text for BM25")
	}
	var subBranches []string
	engTr.appendSubAggregateMetricDoubleR63(&subBranches, "agg.m", "MIN", "amd", engSchema.Fields["amd"], "k", "t", "1=1")
	if engTr.searchErr == nil {
		t.Fatalf("expected error for missing min sub-column on aggregate_metric_double")
	}
	engTr.searchErr = nil
	_ = engTr.fieldBelongsToNestedPathR63("nest.tag", "nest")

	// round60_transpiler.go: compileMetadataExistsPredicate with EnabledFalse field + overlapping ordered spans.
	_, _ = engTr.compileMetadataExistsPredicate("_field_names")
	_ = combineSubIntervals([][]IntervalsSpan{{{Start: 2, End: 5}}, {{Start: 1, End: 3}}}, true, nil)

	// round61_transpiler.go: EvaluateIntervalsRuleWithAnalysis with empty field.
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("body", &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "foo"}}, func(string) ([]string, string) { return []string{"foo bar"}, "standard" }, nil, analysis.Options{}, nil)

	// round71_ml_aggs.go: runtime field in categorize_text and frequent_item_sets.
	engTr.validateMLAggsDepthR71("cat", esast.AggSpec{CategorizeText: &esast.CategorizeTextAggSpec{Field: "rt_text"}}, nil)
	engTr.validateMLAggsDepthR71("fis", esast.AggSpec{FrequentItemSets: &esast.FrequentItemSetsAggSpec{Fields: []esast.FrequentItemSetsFieldSpec{{Field: "rt_text"}}}}, nil)

	// transpiler_sort_helpers.go: effectiveSortsForRequest with non-date TSDB timestamp.
	_ = engTr.effectiveSortsForRequest(&esast.SearchRequest{})

	// lucene.go: compileQueryStringWithMode wildcard default_field + whitespace analyzer + '+' token + single _exists_.
	_ = bareTr.compileQueryStringWithMode(&esast.QueryStringQuery{Query: "+hello _exists_:foo", DefaultField: "*", Analyzer: "whitespace"}, false, nil, false)
	_ = parseLuceneTokenSliceWithFlags([]string{"+", "foo"}, "body", nil, "OR", "OR", 0, false, allSimpleQueryFlags())
	_ = engTr.isDoris4SearchableField("rt_text")

	// transpiler_aggs.go: resolveSimpleTermsOrderSQLR79 with empty order.
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{}, schema.FieldBinding{}); got == "" {
		t.Fatalf("expected non-empty default order SQL")
	}

	// round62_transpiler.go: checkExpensiveQueryString skipping quoted/regex terms.
	_ = tr2.checkExpensiveQueryString(&esast.QueryStringQuery{Query: `body:"foo*" body:/bar*/`}, false, nil)

	// round63_transpiler.go: buildBM25ClauseWithStatsR66 empty pattern + sortedRangeAggIndicesAscR63 +inf.
	_ = engTr.buildBM25ClauseWithStatsR66("body", "body", "`f__body`", "", false, 1.2, 0.75, 1.0, "TRUE")
	_ = engTr.sortedRangeAggIndicesAscR63("kw", &esast.RangeAggSpec{Field: "kw", Ranges: []esast.RangeAggBucket{{}, {From: 1}}}, now)
}

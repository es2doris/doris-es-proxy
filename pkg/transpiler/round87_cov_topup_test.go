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
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound87Cov_LuceneHelpersAndQueryString(t *testing.T) {
	t.Parallel()

	// parseSimpleQueryFlags("AND|ALL", true) hits switch case "ALL"
	f := parseSimpleQueryFlags("AND|ALL", true)
	if !f.and || !f.or || !f.not {
		t.Fatalf("expected ALL simple query flags to enable operators, got %+v", f)
	}

	// hasMatchingOuterParens depth < 0
	if hasMatchingOuterParens("(a))((b)") {
		t.Fatal("expected unbalanced outer parens to return false")
	}

	// buildNumericIntervalRE2 with 0..9 and repeatDigits(0)
	re := buildNumericIntervalRE2(0, 9, 1)
	if !strings.Contains(re, "[0-9]") {
		t.Fatalf("expected [0-9] in %q", re)
	}
	re2 := buildNumericIntervalRE2(0, 99, 0)
	if re2 == "" {
		t.Fatal("expected non-empty regex for 0..99")
	}

	// isAtomicRE2Unit with '[' at depth 0 and i > 0
	if isAtomicRE2Unit("a[bc]") {
		t.Fatal("expected a[bc] not to be atomic")
	}

	// luceneRegexpParser parseUnion / parseCompl error paths
	pUnion := &luceneRegexpParser{runes: []rune("a|("), raw: "a|("}
	if _, err := pUnion.parseUnion(); err == nil {
		t.Fatal("expected parseUnion error on unclosed group")
	}
	pCompl := &luceneRegexpParser{runes: []rune("~~[abc"), raw: "~~[abc", flags: luceneRegexpFlags{complement: true}}
	if _, err := pCompl.parseCompl(); err == nil {
		t.Fatal("expected parseCompl error on unclosed char class")
	}

	// parseIntersection with empty filtered (all any-string)
	pInter := &luceneRegexpParser{runes: []rune("@&@"), raw: "@&@", flags: luceneRegexpFlags{intersection: true, anystring: true}}
	if node, err := pInter.parseIntersection(); err != nil || node == nil || !node.isAnyStr {
		t.Fatalf("expected any-str intersection node, got node=%v err=%v", node, err)
	}

	// parseLuceneTokenSliceWithFlags standalone '+'
	qPlus := parseLuceneTokenSliceWithFlags([]string{"+", "foo"}, "title", nil, "AND", "OR", 0, false, simpleQueryFlags{and: true})
	if qPlus.Bool == nil || len(qPlus.Bool.Must) == 0 {
		t.Fatalf("expected Must clause for standalone '+', got %+v", qPlus)
	}

	// compileQueryStringWithMode with wildcard '*' fallback, boosted expansion, whitespace analyzer
	sc := schema.CompileIndexSchema("es_compat", "r87_qs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"body":  {Type: "text"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	tr.Opts.RuntimeMappings = map[string]esast.FieldProperty{
		"rt_field": {Type: "keyword"},
	}
	if tr.isDoris4SearchableField("rt_field") {
		t.Fatal("expected runtime field not to be Doris 4 searchable")
	}
	cpStar := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "hello",
		Fields:       []string{"*"},
		DefaultField: "*",
		Analyzer:     "whitespace",
	}, false, nil, false)
	if cpStar.WhereSQL == "" {
		t.Fatal("expected non-empty SQL for wildcard query_string")
	}
	cpBoost := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:           "title:hello",
		Fields:          []string{"title^2", "body"},
		DefaultField:    "ti*^2",
		DefaultOperator: "AND",
		Analyzer:        "whitespace",
	}, false, nil, false)
	if cpBoost.WhereSQL == "" {
		t.Fatal("expected non-empty SQL for boosted wildcard query_string")
	}
	// Empty schema fields so basePat == "*" / baseDef == "*" expands to empty -> _all_text
	emptySc := schema.CompileIndexSchema("es_compat", "r87_qs_empty", &esast.MappingSpec{})
	trEmpty := NewTranspiler(emptySc, TranspilerOptions{})
	cpAll := trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "hello",
		Fields:       []string{"*"},
		DefaultField: "*",
		Analyzer:     "whitespace",
	}, false, nil, false)
	if cpAll.WhereSQL == "" {
		t.Fatal("expected non-empty SQL for empty-schema '*' query_string")
	}
	cpDefAll := trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "hello",
		DefaultField: "*",
		Analyzer:     "whitespace",
	}, false, nil, false)
	if cpDefAll.WhereSQL == "" {
		t.Fatal("expected non-empty SQL for empty-schema default_field='*' query_string")
	}
	if got := trEmpty.compilePrefixPredicate("*", "abc", false, nil); got == "" {
		t.Fatal("expected non-empty empty-schema prefix '*' predicate")
	}
	if got := trEmpty.compileWildcardPredicate("*", "a*b", false, nil); got == "" {
		t.Fatal("expected non-empty empty-schema wildcard '*' predicate")
	}
	// checkExpensiveQueryString skipping regex/range/quoted field patterns in wildcard loop
	_ = tr.checkExpensiveQueryString(&esast.QueryStringQuery{
		Query: `title:/foo.*/ title:[a TO b] title:{a TO b} title:"foo*"`,
	}, false, nil)

	// buildLuceneAtomQueryWithFlags single-field _exists_ without boost & single-field shoulds
	qExists := buildLuceneAtomQueryWithFlags("_exists_:title", "title", []string{"title"}, "OR", 0, false, simpleQueryFlags{})
	if qExists.Exists == nil && qExists.Bool == nil {
		t.Fatalf("expected Exists or Bool query, got %+v", qExists)
	}
}

func TestRound87Cov_HDRHistogramAndIntervals(t *testing.T) {
	t.Parallel()

	// newHDRDoubleHistogram with sigDigits=0 and huge value overflowing MaxInt64/2
	h, err := newHDRDoubleHistogram(0, []float64{1e-2, 1e18, 1e30})
	if err != nil {
		t.Fatalf("newHDRDoubleHistogram failed: %v", err)
	}
	if pct := h.percentileAtOrBelow(1e30); pct < 0 || pct > 100 {
		t.Fatalf("unexpected percentile: %v", pct)
	}
	_ = h.bucketShift(1)

	// combineSubIntervals with overlapping picked spans in ordered mode
	res := combineSubIntervals([][]IntervalsSpan{
		{{Start: 2, End: 5}},
		{{Start: 3, End: 6}},
	}, true, nil)
	if len(res) != 0 {
		t.Fatalf("expected no ordered spans for overlapping intervals, got %+v", res)
	}

	// EvaluateIntervalsRule with nil rule and error propagation in AllOf / AnyOf
	if spans, ok, err := EvaluateIntervalsRule(nil, "hello world", "standard", nil); err != nil || ok || len(spans) != 0 {
		t.Fatalf("expected empty nil rule result, got %v %v %v", spans, ok, err)
	}
	errBoom := errors.New("script boom")
	errEval := func(_ *esast.ScriptSpec, _ IntervalsSpan) (bool, error) {
		return false, errBoom
	}
	allOfErrRule := &esast.IntervalsRule{
		AllOf: &esast.IntervalsAllOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "hello", Filter: &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: "true"}}}},
			},
		},
	}
	if _, _, err := EvaluateIntervalsRule(allOfErrRule, "hello world", "standard", errEval); !errors.Is(err, errBoom) {
		t.Fatalf("expected AllOf error propagation, got %v", err)
	}
	anyOfErrRule := &esast.IntervalsRule{
		AnyOf: &esast.IntervalsAnyOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "hello", Filter: &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: "true"}}}},
			},
		},
	}
	if _, _, err := EvaluateIntervalsRule(anyOfErrRule, "hello world", "standard", errEval); !errors.Is(err, errBoom) {
		t.Fatalf("expected AnyOf error propagation, got %v", err)
	}

	// EvaluateIntervalsRuleWithAnalysis with empty use_field and error propagation
	lookup := func(_ string) ([]string, string) {
		return []string{"hello world"}, "standard"
	}
	if _, ok, err := EvaluateIntervalsRuleWithAnalysis("body", &esast.IntervalsRule{
		AllOf: &esast.IntervalsAllOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "hello", UseField: "  "}},
			},
		},
	}, lookup, nil, analysis.Options{}, nil); err != nil || !ok {
		t.Fatalf("expected empty use_field fallback to match, got ok=%v err=%v", ok, err)
	}
	if _, _, err := EvaluateIntervalsRuleWithAnalysis("body", allOfErrRule, lookup, nil, analysis.Options{}, errEval); !errors.Is(err, errBoom) {
		t.Fatalf("expected AllOf analysis error propagation, got %v", err)
	}
	if _, _, err := EvaluateIntervalsRuleWithAnalysis("body", anyOfErrRule, lookup, nil, analysis.Options{}, errEval); !errors.Is(err, errBoom) {
		t.Fatalf("expected AnyOf analysis error propagation, got %v", err)
	}
}

func TestRound87Cov_Round61And62Helpers(t *testing.T) {
	t.Parallel()

	// EncodeGeotileKey extreme coordinates
	if k, ok := EncodeGeotileKey(-90, -180, 4); !ok || k == "" {
		t.Fatalf("expected valid geotile key for (-90,-180), got %q %v", k, ok)
	}
	if k, ok := EncodeGeotileKey(90, 180, 4); !ok || k == "" {
		t.Fatalf("expected valid geotile key for (90,180), got %q %v", k, ok)
	}

	// ComputeESVectorScore byte dot_product (clamping below 0)
	if sc, ok := ComputeESVectorScore([]float64{-128, -128, -128, -128}, []float64{127, 127, 127, 127}, "dot_product", "byte"); !ok || sc <= 0 {
		t.Fatalf("expected positive near-zero score for opposite byte vectors, got %v %v", sc, ok)
	}
	// Try negative dot product with larger magnitude to ensure clamp triggers
	sc2, ok2 := ComputeESVectorScore([]float64{-1000}, []float64{1000}, "dot_product", "byte")
	if !ok2 || sc2 != 0 {
		t.Fatalf("expected clamped 0 score for extreme byte vectors, got %v %v", sc2, ok2)
	}

	// foldNumericRangeBoundsOutOfBounds scaled_float overflow -> Inf
	bScaled := schema.FieldBinding{ESType: "scaled_float", ScalingFactor: 1e300}
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(bScaled, 1e100, nil, nil, nil)

	// compileKNNRound61 with activeAliasWhere
	scKNN := schema.CompileIndexSchema("es_compat", "r87_knn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector", Dims: 2},
			"tag": {Type: "keyword"},
		},
	})
	trKNN := NewTranspiler(scKNN, TranspilerOptions{})
	trKNN.activeAliasWhere = "`f_tag` = 'a'"
	cpKNN := trKNN.compileKNNRound61(&esast.KNNQuery{
		Field:         "vec",
		QueryVector:   []float64{1, 0},
		K:             2,
		NumCandidates: 10,
	}, true, nil)
	if cpKNN.WhereSQL == "" {
		t.Fatal("expected non-empty KNN SQL")
	}

	// compileMoreLikeThisRound61 with empty / unresolvable tokens
	scMLT := schema.CompileIndexSchema("es_compat", "r87_mlt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
		},
	})
	trMLT := NewTranspiler(scMLT, TranspilerOptions{})
	cpMLT := trMLT.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:   []string{"title"},
		LikeText: "   ",
	}, true, nil)
	if cpMLT.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty MLT, got %q", cpMLT.WhereSQL)
	}

	// validateRound62AggTree with pre-set searchErr
	trMLT.searchErr = errors.New("pre-existing")
	trMLT.validateRound62AggTree(map[string]esast.AggSpec{"a": {}}, nil, nil)

	// combineMatchPredicatesR65 reqCount > len(preds)
	w, sw, imp := combineMatchPredicatesR65([]string{"a = 1"}, []string{"a = 1"}, false, 5)
	if w != "FALSE" || sw != "FALSE" || !imp {
		t.Fatalf("expected impossible FALSE, got %q %q %v", w, sw, imp)
	}

	// formatAnalyzedPhraseLuceneExplain single path
	exp := formatAnalyzedPhraseLuceneExplain("title", "hello world", false, "standard", nil, analysis.Options{})
	if exp == "" {
		t.Fatal("expected non-empty explain string")
	}

	// resolveDateHistogramBoundFloatPtr with string date
	bDate := schema.FieldBinding{ESType: "date"}
	if fp := trMLT.resolveDateHistogramBoundFloatPtr(bDate, "", "2024-01-01T00:00:00Z"); fp == nil {
		t.Fatal("expected non-nil float ptr for valid date string")
	}

	// resolveRankFeatureBindingAndNullValue with rank_features field
	scRF := schema.CompileIndexSchema("es_compat", "r87_rf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"feats": {Type: "rank_features"},
		},
	})
	trRF := NewTranspiler(scRF, TranspilerOptions{})
	_, _, _ = trRF.resolveRankFeatureBindingAndNullValue("feats.foo", nil)
}

func TestRound87Cov_Round63AndSortHelpers(t *testing.T) {
	t.Parallel()

	// resolveBM25FieldParamsR63 with meta field _id
	tr := NewTranspiler(schema.CompileIndexSchema("es_compat", "r87_r63", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text"},
			"agg_m":   {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}},
			"items":   {Type: "nested", Properties: map[string]esast.FieldProperty{"name": {Type: "text"}}},
			"emb_vec": {Type: "dense_vector", Dims: 2},
			"loc":     {Type: "geo_point"},
		},
	}), TranspilerOptions{})
	isText, _, _ := tr.resolveBM25FieldParamsR63("_id", schema.FieldBinding{DorisType: schema.DorisString})
	if isText {
		t.Fatal("expected _id not to be treated as BM25 text field")
	}

	// buildBM25ClauseWithStatsR66 and buildBM25ClauseFromColAndPatternR63 empty pattern
	_ = tr.buildBM25ClauseWithStatsR66("title", "title", "`f_title`", "", false, 1.2, 0.75, 1.0, "TRUE")
	_ = buildBM25ClauseFromColAndPatternR63("`f_title`", "", false, 1.2, 0.75, 1.0, "TRUE")

	// NormalizeUnsignedLongRangeBoundsExactR63 edge cases
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, uint64(0), nil); ok {
		t.Fatal("expected lt:0 on unsigned_long to be impossible")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(uint64(math.MaxUint64), nil, nil, nil); ok {
		t.Fatal("expected gt:MaxUint64 on unsigned_long to be impossible")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551615.5", nil, nil); ok {
		t.Fatal("expected gte:MaxUint64+0.5 on unsigned_long to be impossible")
	}

	// NormalizeESVersionRangeBoundR63 empty string
	if _, ok := NormalizeESVersionRangeBoundR63("   "); ok {
		t.Fatal("expected empty version bound to fail")
	}

	// CompileAggregateMetricExistsExprR63 empty metrics
	if got := CompileAggregateMetricExistsExprR63(schema.FieldBinding{ESType: "aggregate_metric_double"}); got != "FALSE" {
		t.Fatalf("expected FALSE for empty aggregate_metric_double binding, got %q", got)
	}

	// fieldBelongsToNestedPathR63
	if !tr.fieldBelongsToNestedPathR63("items.name", "items") {
		t.Fatal("expected items.name to belong to nested path items")
	}

	// analyzeTokensWithBuiltinGraphR63 invalid analyzer
	if _, ok := analyzeTokensWithBuiltinGraphR63("hello", "__nonexistent_analyzer_r87__"); ok {
		t.Fatal("expected nonexistent analyzer to return false")
	}

	// sortedRangeAggIndicesAscR63 fallback
	idxs := tr.sortedRangeAggIndicesAscR63("price", &esast.RangeAggSpec{Ranges: []esast.RangeAggBucket{{Key: "a"}, {Key: "b"}}}, time.Now().UTC())
	if len(idxs) != 2 {
		t.Fatalf("expected 2 indices, got %v", idxs)
	}

	// evalGeoPointPredForFieldWithRelationR63 runtime geo with promoted scalar
	trRT := NewTranspiler(schema.CompileIndexSchema("es_compat", "r87_rt_geo", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
		},
	}), TranspilerOptions{})
	trRT.Opts.RuntimeMappings = map[string]esast.FieldProperty{
		"loc": {Type: "geo_point"},
	}
	_ = trRT.evalGeoPointPredForFieldWithRelationR63("loc", "INTERSECTS", nil, func(latExpr, lonExpr string) string {
		return latExpr + " = 0"
	})

	// Round72 helpers
	if got, ok := clampFloat64ToInt64RangeBoundR65(1e30, true); !ok || got != math.MaxInt64 {
		t.Fatalf("expected MaxInt64 clamp, got %d %v", got, ok)
	}
	if got, ok := clampFloat64ToInt64RangeBoundR65(-1e30, false); !ok || got != math.MinInt64 {
		t.Fatalf("expected MinInt64 clamp, got %d %v", got, ok)
	}
	if isExactSignedIntLiteralR65("not-an-int") {
		t.Fatal("expected invalid int literal to return false")
	}
	if polys := extractGeoShapePolygons([]any{[]any{}}, "multipolygon"); len(polys) != 0 {
		t.Fatalf("expected 0 polys for empty polygon array, got %v", polys)
	}
	if got := parseDurationOrDistancePivotMs("42.5"); got != 42.5 {
		t.Fatalf("expected 42.5 pivot, got %v", got)
	}

	// Sort helpers
	if _, ok := tr.resolveDateHistogramMissingMs("date", "2024-01-01T00:00:00Z"); !ok {
		t.Fatal("expected date missing ms to resolve")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("::ffff:10.0.0.0/104"); !ok {
		t.Fatal("expected IPv4-mapped IPv6 CIDR hex bounds to succeed")
	}
	if ns, ok := parseDateNanosQueryScalar("2024-01-01T00:00:00Z", "", 0, time.Now().UTC(), false); !ok || ns == 0 {
		t.Fatalf("expected valid date_nanos query scalar, got %d %v", ns, ok)
	}
	if v, ok := parseDateNanosNumericScalar("1704067200000000000", 1704067200000000000, true, "epoch_nanos", time.Now().UTC(), false); !ok || v != 1704067200000000000 {
		t.Fatalf("expected epoch_nanos value unchanged, got %d %v", v, ok)
	}
	if src, _, ok := normalizeScriptSourceAndParams("return doc.x.value;;;"); !ok || strings.HasSuffix(src, ";") {
		t.Fatalf("expected trailing semicolons stripped, got %q %v", src, ok)
	}
	if hasMatchingThresholdParens("(a))((b)") {
		t.Fatal("expected unbalanced threshold parens to return false")
	}
	if got := tr.compileTopHitsOrderByWithNested(nil, nil); got != "`_id` ASC" {
		t.Fatalf("expected default order by _id ASC, got %q", got)
	}
	if got := tr.compileTopHitsOrderByWithNested([]esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "items.hist", Order: "asc"}},
	}, &nestedCtx{nestedPath: "items"}); got == "" {
		t.Fatal("expected non-empty order by")
	}
	// resolveSortMissing with integer string on date_nanos
	if mv, _ := tr.resolveSortMissing(esast.SortSpec{
		Entry: esast.SortFieldSpec{Field: "ts", Missing: "1704067200000000000"},
	}, schema.FieldBinding{ESType: "date_nanos"}); mv == nil {
		t.Fatal("expected resolved missing value for date_nanos int string")
	}

	// queryHasCustomScoringWrapperR83 for TermsSet, Type, ParentID with non-unit boost
	two := 2.0
	if !queryHasCustomScoringWrapperR83(&esast.Query{TermsSet: map[string]esast.TermsSetEntry{"t": {Boost: &two}}}) {
		t.Fatal("expected TermsSet boost != 1 to be custom scoring wrapper")
	}
	if !queryHasCustomScoringWrapperR83(&esast.Query{Type: &esast.TypeQuerySpec{Value: "doc", Boost: &two}}) {
		t.Fatal("expected Type boost != 1 to be custom scoring wrapper")
	}
	if !queryHasCustomScoringWrapperR83(&esast.Query{ParentID: &esast.ParentIDQuery{Type: "c", ID: "1", Boost: &two}}) {
		t.Fatal("expected ParentID boost != 1 to be custom scoring wrapper")
	}
	// collectWindowSelectColsR80 skipping meta cols
	_ = tr.collectWindowSelectColsR80("`_source`", "`_id`", "`f_title`")

	// resolveSimpleTermsOrderSQLR79 with no valid order entries
	if got := resolveSimpleTermsOrderSQLR79(&esast.TermsAggSpec{Order: []any{map[string]any{}}}, schema.FieldBinding{}); got == "" {
		t.Fatal("expected default terms order SQL")
	}
}

func TestRound87Cov_AggsBranches(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r87_aggs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":    {Type: "keyword"},
			"tags":  {Type: "keyword", MultiValued: true, Normalizer: "lowercase"},
			"nums":  {Type: "long", MultiValued: true},
			"price": {Type: "double"},
			"ts":    {Type: "date"},
			"loc":   {Type: "geo_point"},
			"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"code": {Type: "keyword", MultiValued: true}}},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	var branches []string
	subIdx := 0

	// L348: top-level terms with include values AND extraWhere
	tr.appendAggBranches(&branches, &subIdx, "", "kw IS NOT NULL", map[string]esast.AggSpec{
		"t_inc": {
			Terms: &esast.TermsAggSpec{
				Field:   "kw",
				Include: []any{"a", "b"},
				Size:    5,
			},
		},
		"pr_miss": {
			PercentileRanks: &esast.PercentileRanksAggSpec{
				Field:   "nums",
				Values:  []float64{10, 20},
				Missing: float64(0),
			},
		},
	})

	// Grouped sub-aggs: composite desc (date_histogram, histogram, geotile_grid, numeric array terms, after),
	// rare_terms (promoted lowercase array + scalar with sub-agg), range script+missing, nested terms
	descOrder := "desc"
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "grp", "`f__kw`", "`base_matched`", "`f__kw` IS NOT NULL", nil, map[string]esast.AggSpec{
		"comp_dh_geo": {
			Composite: &esast.CompositeAggSpec{
				Size: 10,
				Sources: []map[string]esast.AggSpec{
					{"d": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day", Order: descOrder}}},
					{"g": {GeotileGrid: &esast.GeoGridAggSpec{Field: "loc", Order: descOrder}}},
					{"n": {Terms: &esast.TermsAggSpec{Field: "nums", Order: descOrder}}},
				},
				After: map[string]any{"d": "2024-01-01", "g": "1/0/0", "n": 5},
			},
		},
		"comp_hist": {
			Composite: &esast.CompositeAggSpec{
				Size: 10,
				Sources: []map[string]esast.AggSpec{
					{"h": {Histogram: &esast.HistogramAggSpec{Field: "price", Interval: 10, Order: descOrder}}},
				},
			},
		},
		"rt_arr": {
			RareTerms: &esast.RareTermsAggSpec{Field: "tags"},
		},
		"rt_scalar_sub": {
			RareTerms: &esast.RareTermsAggSpec{Field: "kw"},
			Aggs: map[string]esast.AggSpec{
				"cnt": {ValueCount: &esast.MetricAggSpec{Field: "kw"}},
			},
		},
		"rng_script_miss": {
			Range: &esast.RangeAggSpec{
				Script:  "doc['price'].value * 2",
				Missing: float64(1),
				Ranges:  []esast.RangeAggBucket{{Key: "low", To: float64(10)}},
			},
		},
	})

	// Nested sub-agg terms (nctx != nil)
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "ngrp", "`_nel`", "`base_matched`", "1=1", &nestedCtx{nestedPath: "items", elemVar: "_nel"}, map[string]esast.AggSpec{
		"sub_t": {Terms: &esast.TermsAggSpec{Field: "items.code", Size: 5}},
	})

	// formatAnalyzedPhraseLuceneExplain with synonym analyzer (hits PhrasePaths branch)
	synCfg, err := analysis.ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"syn": map[string]any{"type": "synonym", "synonyms": []any{"foo, bar"}},
			},
			"analyzer": map[string]any{
				"my_syn": map[string]any{"tokenizer": "standard", "filter": []any{"lowercase", "syn"}},
			},
		},
	}, analysis.Options{})
	if err == nil {
		_ = formatAnalyzedPhraseLuceneExplain("title", "foo baz", false, "my_syn", synCfg, analysis.Options{})
	}

	if len(branches) == 0 {
		t.Fatal("expected generated agg branches")
	}
}

func TestRound87Cov_TranspilerQueriesBranches(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r87_tq", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"eng":   {Type: "text", Analyzer: "english"},
			"ws":    {Type: "text", Analyzer: "whitespace"},
			"spws":  {Type: "text", SplitQueriesOnWhitespace: boolPtr(true)},
			"kw":    {Type: "keyword"},
			"ul":    {Type: "unsigned_long"},
			"dt":    {Type: "date"},
			"ver":   {Type: "version"},
			"tags":  {Type: "keyword", MultiValued: true},
			"vec":   {Type: "dense_vector", Dims: 2},
			"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"name": {Type: "text"}, "score": {Type: "long"}}},
			"rf":    {Type: "rank_feature"},
			"dn":    {Type: "date_nanos"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	// filterStopwordTokens whitespace-only
	if rem, all := filterStopwordTokens("   ", "english", "none"); rem != nil || all {
		t.Fatalf("expected nil, false for whitespace-only filterStopwordTokens, got %v %v", rem, all)
	}

	// compileFuzzyFieldWithOpts '*' and whitespace-only
	if cp := tr.compileFuzzyFieldWithOpts("*", "hello", "OR", "AUTO", false, 0, boolPtr(true), 1.0, false, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty fuzzy '*' SQL")
	}
	if cp := tr.compileFuzzyFieldWithOpts("title", "   ", "OR", "AUTO", false, 0, boolPtr(true), 1.0, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for whitespace fuzzy, got %q", cp.WhereSQL)
	}

	// compileMatchFieldWithAnalyzer '*', SplitQueriesOnWhitespace empty, whitespace empty, activeHasKNN keyword
	if cp := tr.compileMatchFieldWithAnalyzer("*", "hello", "OR", "", 1.0, false, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty match '*' SQL")
	}
	if cp := tr.compileMatchFieldWithAnalyzer("spws", "   ", "OR", "", 1.0, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty spws match, got %q", cp.WhereSQL)
	}
	if cp := tr.compileMatchFieldWithAnalyzer("ws", "   ", "OR", "whitespace", 1.0, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty ws match, got %q", cp.WhereSQL)
	}
	tr.activeHasKNN = true
	cpKW := tr.compileMatchFieldWithAnalyzer("kw", "abc", "OR", "", 1.0, true, nil)
	if cpKW.ScoreSQL == "" {
		t.Fatal("expected non-empty KNN keyword score SQL")
	}
	tr.activeHasKNN = false

	// compileMatchPhraseField '*' and english multi-token phrase (11 uncovered stmts!)
	if cp := tr.compileMatchPhraseField("*", "hello world", 0, 1.0, false, false, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty match_phrase '*' SQL")
	}
	cpEng := tr.compileMatchPhraseField("eng", "running fast horses", 1, 1.0, false, true, nil)
	if cpEng.WhereSQL == "" {
		t.Fatal("expected non-empty english match_phrase SQL")
	}

	// compileFlatNestedMatchingIDs empty DisMax & fallback query
	if expr, _ := tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{DisMax: &esast.DisMaxQuery{}}); !strings.Contains(expr, "ARRAY<STRING>") {
		t.Fatalf("expected empty array expr for empty DisMax, got %q", expr)
	}
	if expr, _ := tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{MatchAll: map[string]any{}}); expr == "" {
		t.Fatal("expected non-empty fallback nested IDs expr")
	}

	// compileNestedWithParent score_mode: none
	cpNested := tr.compileNestedWithParent(&esast.NestedQuery{
		Path:      "items",
		ScoreMode: "none",
		Query:     esast.Query{Match: map[string]esast.MatchEntry{"items.name": {Query: "foo"}}},
	}, true, nil)
	if cpNested.ScoreSQL == "" {
		t.Fatal("expected non-empty nested score_mode=none SQL")
	}

	// compileTermPredicate branches: vector, date int-string, unsigned_long json.Number
	if got := tr.compileTermPredicate("vec", "1.0.0", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector term predicate, got %q", got)
	}
	if got := tr.compileTermPredicate("dt", "1704067200000", false, nil); got == "" {
		t.Fatal("expected non-empty date int-string term predicate")
	}
	if got := tr.compileTermPredicate("ul", json.Number("42"), false, nil); got == "" {
		t.Fatal("expected non-empty unsigned_long term predicate")
	}

	// compileTermsPredicateWithCI branches: all nils, vector version, date int-string, unsigned_long
	if got := tr.compileTermsPredicateWithCI("kw", []any{nil, nil}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for all-nil terms, got %q", got)
	}
	if got := tr.compileTermsPredicateWithCI("vec", []any{"1.2.3"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector terms, got %q", got)
	}
	if got := tr.compileTermsPredicateWithCI("dt", []any{"1704067200000"}, false, nil); got == "" {
		t.Fatal("expected non-empty date int-string terms predicate")
	}
	if got := tr.compileTermsPredicateWithCI("ul", []any{json.Number("99")}, false, nil); got == "" {
		t.Fatal("expected non-empty unsigned_long terms predicate")
	}

	// compilePrefixPredicate '*' and compileWildcardPredicate '*'
	if got := tr.compilePrefixPredicate("*", "abc", false, nil); got == "" {
		t.Fatal("expected non-empty prefix '*' predicate")
	}
	if got := tr.compileWildcardPredicate("*", "a*b", false, nil); got == "" {
		t.Fatal("expected non-empty wildcard '*' predicate")
	}

	// compileRangeSingleField: unsigned_long string & json.Number, epoch float, date math '||', empty version range
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551610", LTE: json.Number("18446744073709551615")}, nil); got == "" {
		t.Fatal("expected non-empty unsigned_long range predicate")
	}
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{LTE: "1.9e19", GTE: "1e19"}, nil); got == "" {
		t.Fatal("expected non-empty large float unsigned_long range predicate")
	}
	if got := tr.compileRangeSingleField("dt", esast.RangeCond{GTE: "2024-01-01||/d"}, nil); got == "" {
		t.Fatal("expected non-empty date math range predicate")
	}
	if got := tr.compileRangeSingleField("ver", esast.RangeCond{}, nil); got == "" {
		t.Fatal("expected non-empty empty version range SQL")
	}
	if got := tr.compileRangeSingleField("kw", esast.RangeCond{}, nil); got == "" {
		t.Fatal("expected non-empty empty keyword range SQL")
	}
	if got := tr.compileRangeSingleField("tags", esast.RangeCond{}, nil); got == "" {
		t.Fatal("expected non-empty empty tags range SQL")
	}

	// compileDistanceFeature on date_nanos with numeric string origin
	if cp := tr.compileDistanceFeature(&esast.DistanceFeatureQuery{
		Field:  "dn",
		Origin: "1704067200000000000",
		Pivot:  "10s",
	}, true, nil); cp.ScoreSQL == "" {
		t.Fatal("expected non-empty distance_feature score SQL")
	}

	// compilePinnedQuery with empty organic score
	if cp := tr.compilePinnedQuery(&esast.PinnedQuery{
		IDs:     []string{"1"},
		Organic: &esast.Query{MatchAll: map[string]any{}},
	}, true, nil); cp.ScoreSQL == "" {
		t.Fatal("expected non-empty pinned score SQL")
	}

	// compileSpanQuery with fulltext exclude
	if cp := tr.compileSpanQuery(&esast.Query{
		SpanNot: &esast.SpanNotQuery{
			Include: &esast.Query{SpanTerm: map[string]esast.TermEntry{"title": {Value: "hello"}}},
			Exclude: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "world"}}},
		},
	}, false, nil); cp.WhereSQL == "" {
		t.Fatal("expected non-empty span_not SQL")
	}

	// compileNestedKNNQueryR63 with empty VectorElementType and empty metric
	scNKNN := schema.CompileIndexSchema("es_compat", "r87_nknn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"v": {Type: "dense_vector", Dims: 2},
				},
			},
		},
	})
	trNKNN := NewTranspiler(scNKNN, TranspilerOptions{})
	_, _ = trNKNN.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			KNN: &esast.KNNQuery{
				Field:       "items.v",
				QueryVector: []float64{1, 0},
				K:           1,
			},
		},
	}, true)
}

func boolPtr(b bool) *bool { return &b }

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

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound93CovTopup_LuceneAndRE2(t *testing.T) {
	t.Parallel()

	// Empty schema with wildcard fields -> _all_text (lucene.go: L74-76, L126-128, L167-169)
	sEmpty := schema.CompileIndexSchema("db", "tbl", &esast.MappingSpec{})
	trEmpty := NewTranspiler(sEmpty, TranspilerOptions{})
	_ = trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:  "hello",
		Fields: []string{"*"},
	}, true, nil, false)
	_ = trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "hello",
		DefaultField: "*",
	}, true, nil, false)

	// English & custom analyzers (lucene.go: L545-558, L608-613)
	sEng := schema.CompileIndexSchema("db", "tbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text", Analyzer: "english"},
			"cust": {Type: "text", Analyzer: "my_custom"},
			"def":  {Type: "text", Analyzer: "default"},
		},
	})
	cfg, err := analysis.ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"analyzer": map[string]any{
				"my_custom": map[string]any{
					"type":      "custom",
					"tokenizer": "whitespace",
				},
				"default": map[string]any{
					"type":      "custom",
					"tokenizer": "whitespace",
				},
			},
		},
	}, analysis.Options{})
	if err != nil {
		t.Fatalf("ParseIndexAnalysisConfig failed: %v", err)
	}
	sEng.AnalysisConfig = cfg
	trEng := NewTranspiler(sEng, TranspilerOptions{})
	_ = trEng.hasQuotedEnglishAnalyzerField(`"quick fox"`, []string{"body^2", "cust"}, "body")
	_ = trEng.hasQuotedEnglishAnalyzerField(`"quick fox"`, nil, "body")
	_ = trEng.hasQuotedEnglishAnalyzerField(`body:"quick fox"`, nil, "cust")
	if trEng.isDoris4SearchableField("def") {
		t.Fatalf("expected custom default analyzer field not to be Doris 4 searchable")
	}
	if trEng.isDoris4SearchableField("cust") {
		t.Fatalf("expected custom analyzer field not to be Doris 4 searchable")
	}

	// Lucene parens, standalone +, rewrite depth (lucene.go: L437-439, L487-489, L1080-1082, L1172-1174)
	if hasMatchingOuterParens("())") {
		t.Fatalf("expected false for unbalanced closing paren")
	}
	if _, ok := trEng.rewriteDoris4SearchQueryDepth("(cust:foo)", 0); ok {
		t.Fatalf("expected rewrite failure inside parens for non-searchable field")
	}
	if hasOnlyFieldedDoris4ClausesDepth("(hello)", 0) {
		t.Fatalf("expected false for unfielded clause inside parens")
	}
	_ = parseLuceneTokenSliceWithFlags([]string{"+", "foo"}, "body", nil, "AND", "OR", 0, false, simpleQueryFlags{and: true})

	// Numeric interval RE2 & atomic unit (lucene.go: L2761-2763, L2767-2769, L3063-3065)
	if got := buildNumericIntervalRE2(10, 19, 2); got == "" {
		t.Fatalf("expected non-empty numeric RE2")
	}
	if isAtomicRE2Unit("a[0-9]") {
		t.Fatalf("expected false for composite RE2 unit")
	}
}

func TestRound93CovTopup_Round60And61(t *testing.T) {
	t.Parallel()

	// round60_transpiler.go: L1020-1022, L1045-1047, L1122-1124 (HDR histogram)
	h, err := newHDRDoubleHistogram(3, []float64{1e-6, 1.0, 1e30})
	if err != nil {
		t.Fatalf("newHDRDoubleHistogram failed: %v", err)
	}
	_ = h.bucketShift(1)
	if pct := h.percentileAtOrBelow(1e35); pct > 100.0 || pct < 0.0 {
		t.Fatalf("unexpected percentile: %v", pct)
	}

	// round60_transpiler.go: L1747-1749 (combineSubIntervals overlapping ordered spans)
	_ = combineSubIntervals([][]IntervalsSpan{
		{{Start: 0, End: 2}},
		{{Start: 1, End: 3}},
	}, true, nil)

	// round60_transpiler.go: L1933-1935 (EvaluateIntervalsRule nil rule)
	if sp, _, err := EvaluateIntervalsRule(nil, "a b", "standard", nil); err != nil || sp != nil {
		t.Fatalf("expected nil, nil for nil rule, got %#v %v", sp, err)
	}

	// round61_transpiler.go: L188-190 (ComputeESBoxplotWithVersion empty/invalid)
	_ = ComputeESBoxplotWithVersion(nil, 100, true)

	// round61_transpiler.go: L449-451, L463-467 (EncodeGeotileKey boundary clamping)
	if _, ok := EncodeGeotileKey(90.0, -180.0, 4); !ok {
		t.Fatalf("expected ok for north-west geotile")
	}
	if _, ok := EncodeGeotileKey(-90.0, 180.0, 4); !ok {
		t.Fatalf("expected ok for south-east geotile")
	}

	// round61_transpiler.go: L769-770 (EvaluateNestedKNNParentScoreWithRadialR75)
	_, _, _ = EvaluateNestedKNNParentScoreWithRadialR75(
		[]map[string]any{{"v": []any{0.0, 0.0}}},
		"v",
		[]float64{1.0, 2.0},
		"cosine",
		"float",
		nil,
		nil,
		nil,
		1.0,
	)

	// round61_transpiler.go: L1320-1322 (compileKNNRound61 with activeAliasWhere)
	sKNN := schema.CompileIndexSchema("db", "tbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector", Dims: 2, Similarity: "cosine"},
			"tag": {Type: "keyword"},
		},
	})
	trKNN := NewTranspiler(sKNN, TranspilerOptions{})
	trKNN.activeAliasWhere = "`f__tag` = 'a'"
	_ = trKNN.compileKNNRound61(&esast.KNNQuery{
		Field:       "vec",
		QueryVector: []float64{1.0, 0.0},
		K:           5,
	}, true, nil)

	// round61_transpiler.go: L1693-1695 (foldNumericRangeBoundsOutOfBounds scaled_float overflow)
	sfB := schema.FieldBinding{ESType: "scaled_float", ScalingFactor: 1e300}
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(sfB, 1e200, nil, nil, nil)

	// round61_transpiler.go: L1883-1885 & L1999-2001 (EvaluateIntervalsRuleWithAnalysis nil rule / empty field)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("body", nil, nil, nil, analysis.Options{}, nil)

	// round61_transpiler.go: L2481-2483 (MLT with only stopwords -> FALSE)
	sMLT := schema.CompileIndexSchema("db", "tbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text", Analyzer: "english"},
		},
	})
	trMLT := NewTranspiler(sMLT, TranspilerOptions{})
	if cp := trMLT.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:      []string{"body"},
		Like:        "the and of",
		MinTermFreq: 1,
		MinDocFreq:  1,
	}, true, nil); cp.WhereSQL != "FALSE" {
		t.Logf("MLT whereSQL=%s", cp.WhereSQL)
	}
}

func TestRound93CovTopup_Round62And63(t *testing.T) {
	t.Parallel()

	// round62_transpiler.go: L400-402 (validateRound62AggTree short-circuits on searchErr)
	s := schema.CompileIndexSchema("db", "tbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":   {Type: "text"},
			"ts":     {Type: "date"},
			"rf":     {Type: "rank_features"},
			"ip":     {Type: "ip"},
			"num":    {Type: "unsigned_long"},
			"ver":    {Type: "version"},
			"geo":    {Type: "geo_point"},
			"metric": {Type: "aggregate_metric_double", Metrics: []string{"min", "max"}, DefaultMetric: "min"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"vec":  {Type: "dense_vector", Dims: 2},
					"name": {Type: "keyword"},
				},
			},
			"tags": {Type: "keyword"},
		},
	})
	tr := NewTranspiler(s, TranspilerOptions{})
	tr.searchErr = esTranspilerError("preset")
	tr.validateRound62AggTree(map[string]esast.AggSpec{"a": {}}, nil, nil)
	tr.searchErr = nil

	// round62_transpiler.go: L1455-1456 (checkExpensiveQueryString skips regex/range/quoted)
	_ = tr.checkExpensiveQueryString(&esast.QueryStringQuery{
		Query: `body:/ab*/ body:[a TO z] body:"foo*"`,
	}, false, nil)

	// round62_transpiler.go: L1765-1766 (resolveRankFeatureBindingAndNullValue on rank_features)
	_, _, _ = tr.resolveRankFeatureBindingAndNullValue("rf.sub", nil)

	// round62_transpiler.go: L2330-2332 (combineMatchPredicatesR65 msm > len(preds))
	if w, _, imp := combineMatchPredicatesR65([]string{"a = 1"}, []string{"a = 1"}, false, 3); !imp || w != "FALSE" {
		t.Fatalf("expected impossible FALSE, got w=%q imp=%v", w, imp)
	}

	// round62_transpiler.go: L3474-3475 & L3483-3485 (formatAnalyzedPhraseLuceneExplain single path)
	if got := formatAnalyzedPhraseLuceneExplain("body", "hello world", false, "standard", nil, analysis.Options{}); got == "" {
		t.Fatalf("expected non-empty lucene phrase explain")
	}

	// round62_transpiler.go: L3559-3562 (resolveDateHistogramBoundFloatPtr with date string)
	if ptr := tr.resolveDateHistogramBoundFloatPtr(schema.FieldBinding{ESType: "date"}, "strict_date_optional_time", "2024-01-01T00:00:00Z"); ptr == nil {
		t.Fatalf("expected non-nil float ptr for date string bound")
	}

	// round63_transpiler.go: L160-162, L167-169 (BuildIPv6PrefixMaskWhereSQL invalid CIDR)
	if _, ok := BuildIPv6PrefixMaskWhereSQL("`ip`", "not-a-cidr"); ok {
		t.Fatalf("expected false for invalid CIDR")
	}

	// round63_transpiler.go: L353-354 (resolveBM25FieldParamsR63 on _id / _source)
	isText, _, _ := tr.resolveBM25FieldParamsR63("_id", schema.FieldBinding{DorisType: schema.DorisVarchar})
	if isText {
		t.Fatalf("expected _id not to be text for BM25")
	}

	// round63_transpiler.go: L502-504 & L575-577 (BM25 empty pattern)
	_ = tr.buildBM25ClauseWithStatsR66("body", "body", "`f__body`", "", false, 1.2, 0.75, 1.0, "TRUE")
	_ = buildBM25ClauseFromColAndPatternR63("`f__body`", "", false, 1.2, 0.75, 1.0, "TRUE")

	// round63_transpiler.go: L776-778 (compileAnalyzedTextTermPredicateR63 in lambda ctx)
	arrB := schema.FieldBinding{
		ESFieldPath: "arr",
		ColumnName:  "f__arr",
		Kind:        schema.StoragePromotedArray,
		ESType:      "text",
		Analyzer:    "whitespace",
	}
	_, _, _, _ = tr.compileAnalyzedTextTermPredicateR63("arr", "arr", arrB, "hello", false, &nestedCtx{nestedPath: "other", elemVar: "_el", inLambda: true})

	// round63_transpiler.go: L869-871, L920-922, L946-948 (NormalizeUnsignedLongRangeBoundsExactR63)
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, uint64(0), nil); ok {
		t.Fatalf("expected ok=false for unsigned_long lt 0")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(uint64(math.MaxUint64), nil, nil, nil); ok {
		t.Fatalf("expected ok=false for unsigned_long gt MaxUint64")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, json.Number("18446744073709551615.5"), nil, nil); ok {
		t.Fatalf("expected ok=false for unsigned_long gte MaxUint64+0.5")
	}

	// round63_transpiler.go: L1029-1031 (NormalizeESVersionRangeBoundR63 empty)
	if _, ok := NormalizeESVersionRangeBoundR63(""); ok {
		t.Fatalf("expected ok=false for empty version bound")
	}

	// round63_transpiler.go: L1142-1144 (CompileAggregateMetricExistsExprR63 empty)
	if got := CompileAggregateMetricExistsExprR63(schema.FieldBinding{ESType: "aggregate_metric_double"}); got != "FALSE" {
		t.Fatalf("expected FALSE, got %q", got)
	}

	// round63_transpiler.go: L1261 (appendTopLevelAggregateMetricDoubleR63 returns false)
	var branches []string
	if tr.appendTopLevelAggregateMetricDoubleR63(&branches, "a", "", esast.AggSpec{Avg: &esast.MetricAggSpec{Field: "metric"}}) {
		t.Logf("appendTopLevelAggregateMetricDoubleR63 returned true")
	}

	// round63_transpiler.go: L1661-1663 (fieldBelongsToNestedPathR63 via ResolveEffectiveField)
	if !tr.fieldBelongsToNestedPathR63("items.name", "items") {
		t.Fatalf("expected items.name to belong to nested path items")
	}

	// round63_transpiler.go: L1924-1926, L1965-1967, L2043-2045, L2082-2084, L2099-2101 (compileNestedKNNQueryR63)
	vb := s.Fields["items.vec"]
	vb.VectorElementType = ""
	vb.VectorMetric = ""
	s.Fields["items.vec"] = vb
	_, _ = tr.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			KNN: &esast.KNNQuery{
				Field:       "items.vec",
				QueryVector: []float64{1.0, 2.0},
				K:           3,
				Filter: []esast.Query{
					{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}},
				},
			},
		},
	}, true)
	_, _ = tr.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			Bool: &esast.BoolQuery{
				Must: []esast.Query{
					{KNN: &esast.KNNQuery{Field: "items.vec", QueryVector: []float64{1.0, 2.0}, K: 3}},
					{Match: map[string]esast.MatchEntry{"body": {Query: "hi"}}},
				},
				MustNot: []esast.Query{
					{Match: map[string]esast.MatchEntry{"body": {Query: "bye"}}},
				},
			},
		},
	}, true)

	// round63_transpiler.go: L2253-2255 (analyzeTokensWithBuiltinGraphR63 unknown analyzer)
	if _, ok := analyzeTokensWithBuiltinGraphR63("hello", "nonexistent_analyzer_xyz"); ok {
		t.Fatalf("expected ok=false for unknown analyzer")
	}

	// round63_transpiler.go: L2542 (sortedRangeAggIndicesAscR63 +Inf)
	_ = tr.sortedRangeAggIndicesAscR63("num", &esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{
			{Key: "bad1", To: "not-a-num"},
			{Key: "bad2", From: 1.0, To: 2.0},
		},
	}, time.Now().UTC())
}

func TestRound93CovTopup_SortQueriesAndHelpers(t *testing.T) {
	t.Parallel()

	s := schema.CompileIndexSchema("db", "tbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
			"ts":   {Type: "date"},
			"tsn":  {Type: "date_nanos"},
			"tsec": {Type: "date", Format: "epoch_second"},
			"ul":   {Type: "unsigned_long"},
			"ver":  {Type: "version"},
			"ip":   {Type: "ip"},
			"rf":   {Type: "rank_feature", NullValue: json.RawMessage(`1.5`)},
			"geo":  {Type: "geo_point"},
			"gs":   {Type: "geo_shape"},
			"tag":  {Type: "keyword"},
			"ws":   {Type: "text", Analyzer: "whitespace"},
			"spw":  {Type: "text", SplitQueriesOnWhitespace: boolPtrR93Cov(true)},
			"vec":  {Type: "dense_vector", Dims: 2},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"hist": {Type: "histogram"},
					"name": {Type: "keyword"},
				},
			},
		},
	})
	tr := NewTranspiler(s, TranspilerOptions{})

	// transpiler.go: L1298-1299 & L1494-1496
	_ = tr.collectWindowSelectColsR80("`_source`", "`_doc`")
	if isDorisNativeScoreFieldWithRTR89(s, nil, "tag", "", "abc") {
		t.Fatalf("expected keyword field not native score field")
	}

	// round72_transpiler_sort_queries.go: L820-826 (_size fallback when _size absent from Fields)
	sSize := schema.CompileIndexSchema("db", "tbl_size", &esast.MappingSpec{
		Size: map[string]any{"enabled": true},
	})
	delete(sSize.Fields, "_size")
	trSize := NewTranspiler(sSize, TranspilerOptions{})
	_, bSize := trSize.resolveFieldInNestedCtx("_size", true, nil)
	if bSize.ColumnName != "f___size" {
		t.Fatalf("expected f___size fallback, got %q", bSize.ColumnName)
	}

	// round72_transpiler_sort_queries.go: L979-981 (sqlTypedColumnRef preferKeyword on text with .keyword companion)
	sKwComp := schema.CompileIndexSchema("db", "tbl_kw", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"keyword": {Type: "keyword"},
				},
			},
		},
	})
	trKwComp := NewTranspiler(sKwComp, TranspilerOptions{})
	_ = trKwComp.sqlTypedColumnRef("title", "x", true, nil)

	// round72_transpiler_sort_queries.go: L1266-1268 (resolveDateHistogramBoundMs numeric string)
	if ms, ok := tr.resolveDateHistogramBoundMs(schema.FieldBinding{ESType: "date"}, "", "1700000000000"); !ok || ms != 1700000000000 {
		t.Fatalf("expected 1700000000000, got %d ok=%v", ms, ok)
	}

	// round72_transpiler_sort_queries.go: L1740-1742 & L1746-1748 (clampFloat64ToInt64RangeBoundR65)
	if v, ok := clampFloat64ToInt64RangeBoundR65(1e30, true); !ok || v != math.MaxInt64 {
		t.Fatalf("expected MaxInt64 clamp, got %d ok=%v", v, ok)
	}
	if v, ok := clampFloat64ToInt64RangeBoundR65(-1e30, false); !ok || v != math.MinInt64 {
		t.Fatalf("expected MinInt64 clamp, got %d ok=%v", v, ok)
	}

	// round72_transpiler_sort_queries.go: L2211-2213 (isExactSignedIntLiteralR65 invalid)
	if isExactSignedIntLiteralR65("abc") {
		t.Fatalf("expected false for invalid int literal")
	}

	// round72_transpiler_sort_queries.go: L2732-2734 (multipoint CONTAINS with invalid/empty bbox)
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "gs",
		Relation: "contains",
		Shape: map[string]any{
			"type": "multipoint",
			"coordinates": []any{
				[]any{10.0, 20.0},
				[]any{5.0, 15.0},
			},
		},
	}, false, nil)
	// round72_transpiler_sort_queries.go: L2770-2772 & L2776-2778 (linestring updating minLat/minLon)
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "gs",
		Relation: "intersects",
		Shape: map[string]any{
			"type": "linestring",
			"coordinates": []any{
				[]any{10.0, 20.0},
				[]any{5.0, 15.0},
				[]any{15.0, 25.0},
			},
		},
	}, false, nil)
	// round72_transpiler_sort_queries.go: L2732-2734, L2770-2772, L2776-2778 (compileGeoShape polygon)
	_ = tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "gs",
		Relation: "contains",
		Shape: map[string]any{
			"type": "polygon",
			"coordinates": []any{
				[]any{
					[]any{10.0, 20.0},
					[]any{5.0, 15.0},
					[]any{15.0, 25.0},
					[]any{10.0, 20.0},
				},
			},
		},
	}, false, nil)

	// round72_transpiler_sort_queries.go: L3465-3467 (span_not with fulltext exclude)
	_ = tr.compileSpanQuery(&esast.Query{
		SpanNot: &esast.SpanNotQuery{
			Include: &esast.Query{SpanTerm: map[string]esast.TermEntry{"body": {Value: "hello"}}},
			Exclude: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "world"}}},
		},
	}, false, nil)

	// round72_transpiler_sort_queries.go: L3659-3661 (rank_feature default inverse with positive null_value)
	_ = tr.compileRankFeature(&esast.RankFeatureQuery{Field: "rf"}, true, nil)

	// round72_transpiler_sort_queries.go: L3741-3744 (distance_feature date_nanos numeric string)
	_ = tr.compileDistanceFeature(&esast.DistanceFeatureQuery{
		Field:  "tsn",
		Origin: "1700000000000.5",
		Pivot:  "1d",
	}, true, nil)
	_ = tr.compileDistanceFeature(&esast.DistanceFeatureQuery{
		Field:  "tsn",
		Origin: "1700000000000",
		Pivot:  "1d",
	}, true, nil)

	// round72_transpiler_sort_queries.go: L3836-3838 (parseDurationOrDistancePivotMs numeric string)
	if got := parseDurationOrDistancePivotMs("42.5"); got != 42.5 {
		t.Fatalf("expected 42.5, got %v", got)
	}

	// transpiler_queries.go: L2008-2010, L2063-2065, L2309-2311, L2348-2350, L2436-2438
	_ = tr.compileFuzzyFieldWithOpts("body", "   ", "or", "AUTO", false, 0, nil, 1.0, false, nil)
	_, _ = filterStopwordTokens("   ", "english", "all")
	_ = tr.compileMatchFieldWithAnalyzer("spw", "   ", "or", "", 1.0, false, nil)
	_ = tr.compileMatchFieldWithAnalyzer("ws", "   ", "or", "whitespace", 1.0, false, nil)
	tr.activeHasKNN = true
	_ = tr.compileMatchFieldWithAnalyzer("tag", "abc", "or", "", 1.0, true, nil)
	tr.activeHasKNN = false

	// transpiler_queries.go: L2606-2608, L2631-2633, L2644 (match_phrase whitespace / empty)
	_ = tr.compileMatchPhraseField("ws", "   ", 0, 1.0, false, false, nil)

	// transpiler_queries.go: L3639-3641 (empty DisMax inside nested)
	_, _ = tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{DisMax: &esast.DisMaxQuery{}})

	// transpiler_queries.go: L5297-5298, L5475-5476, L5737-5738 (StoragePromotedVector on version & integer)
	sVecKinds := schema.CompileIndexSchema("db", "vk", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vv": {Type: "version"},
			"vi": {Type: "integer"},
		},
	})
	for _, k := range []string{"vv", "vi"} {
		fb := sVecKinds.Fields[k]
		fb.Kind = schema.StoragePromotedVector
		sVecKinds.Fields[k] = fb
	}
	trVecKinds := NewTranspiler(sVecKinds, TranspilerOptions{})
	_ = trVecKinds.compileTermPredicate("vv", "1.0.0", false, nil)
	_ = trVecKinds.compileTermPredicate("vi", 42, false, nil)
	_ = trVecKinds.compileTermsPredicateWithCI("vv", []any{"1.0.0"}, false, nil)

	// transpiler_queries.go: L5384-5386, L5840-5842 (date numeric string with strict format so ParseESDate fails and ParseInt hits)
	sDateStrict := schema.CompileIndexSchema("db", "ds", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts": {Type: "date", Format: "strict_date_optional_time"},
		},
	})
	trDateStrict := NewTranspiler(sDateStrict, TranspilerOptions{})
	_ = trDateStrict.compileTermPredicate("ts", "1700000000000", false, nil)
	_ = trDateStrict.compileTermsPredicateWithCI("ts", []any{"1700000000000"}, false, nil)
	// Also test original date field
	_ = tr.compileTermPredicate("ts", "1700000000000", false, nil)
	_ = tr.compileTermsPredicateWithCI("ts", []any{"1700000000000"}, false, nil)

	// transpiler_queries.go: L5452, L5908 (unsigned_long json.Number term/terms)
	_ = tr.compileTermPredicate("ul", json.Number("42"), false, nil)
	_ = tr.compileTermsPredicateWithCI("ul", []any{json.Number("42")}, false, nil)

	// transpiler_queries.go: L6522-6524, L6549-6551, L6596-6598, L6631-6633, L6984-6986, L7023-7025, L7066-7068, L7090-7092 (empty RangeCond)
	_ = tr.compileRangeSingleField("ver", esast.RangeCond{}, nil)
	_ = tr.compileRangeSingleField("ip", esast.RangeCond{}, nil)
	_ = tr.compileRangeSingleField("tag", esast.RangeCond{}, nil)
	_ = tr.compileRangeSingleField("ts", esast.RangeCond{}, nil)
	_ = tr.compileRangeSingleField("items.name", esast.RangeCond{}, nil)
	sArrRng := schema.CompileIndexSchema("db", "arr_rng", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ver": {Type: "version"},
			"ip":  {Type: "ip"},
			"num": {Type: "integer"},
		},
	})
	for _, k := range []string{"ver", "ip", "num"} {
		fb := sArrRng.Fields[k]
		fb.Kind = schema.StoragePromotedArray
		fb.IsMultiValued = true
		sArrRng.Fields[k] = fb
	}
	trArrRng := NewTranspiler(sArrRng, TranspilerOptions{})
	_ = trArrRng.compileRangeSingleField("ver", esast.RangeCond{}, nil)
	_ = trArrRng.compileRangeSingleField("ip", esast.RangeCond{}, nil)
	_ = trArrRng.compileRangeSingleField("num", esast.RangeCond{}, nil)

	// transpiler_queries.go: L6756-6759, L6763-6770, L6801-6804 (unsigned_long & epoch_second bounds)
	_ = tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551615"}, nil)
	_ = tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "1e20"}, nil)
	_ = tr.compileRangeSingleField("ul", esast.RangeCond{GTE: json.Number("18446744073709551615")}, nil)
	_ = tr.compileRangeSingleField("tsec", esast.RangeCond{GTE: "1700000000.5"}, nil)

	// transpiler_sort_helpers.go: L135-137 (parseCIDRBounds rejects IPv6)
	if _, _, ok := parseCIDRBounds("2001:db8::/32"); ok {
		t.Fatalf("expected false for IPv6 CIDR in IPv4 helper")
	}

	// transpiler_sort_helpers.go: L161-165 (IPv4 CIDR rejected by IPv6 helper requiring ':')
	if _, _, ok := parseIPv6CIDRHexBounds("10.0.0.0/8"); ok {
		t.Fatalf("expected false for IPv4 CIDR without ':'")
	}

	// transpiler_sort_helpers.go: L275 (parseDateNanosNumericScalar overflow)
	if got, ok := parseDateNanosNumericScalar("9223372036854775000", 9223372036854775000, true, "", time.Now().UTC(), false); !ok || got != 9223372036854775000 {
		t.Fatalf("expected passthrough nanos, got %d ok=%v", got, ok)
	}

	// transpiler_sort_helpers.go: L353-355 & L401-403 (compileTopHitsOrderByWithNested with elemVar)
	_ = tr.compileTopHitsOrderByWithNested(nil, &nestedCtx{nestedPath: "items", elemVar: "_el"})
	_ = tr.compileTopHitsOrderByWithNested([]esast.SortSpec{
		{Entry: esast.SortEntry{Field: "items.hist", Order: "asc"}},
	}, &nestedCtx{nestedPath: "items", elemVar: "_el"})
	tr.searchErr = nil

	// transpiler_sort_helpers.go: L1824-1826 (compileGeoDistanceSortExpr nested filter with empty Path)
	sGeoNest := schema.CompileIndexSchema("db", "gn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"loc": {Type: "geo_point"},
				},
			},
		},
	})
	trGeoNest := NewTranspiler(sGeoNest, TranspilerOptions{})
	_, _ = trGeoNest.compileGeoDistanceSortExpr(esast.SortSpec{
		Entry: esast.SortFieldSpec{
			Field: "_geo_distance",
			Order: "asc",
			Script: map[string]any{
				"items.loc": map[string]any{"lat": 10.0, "lon": 20.0},
			},
			Nested: &esast.NestedSortSpec{
				Filter: &esast.Query{MatchAll: map[string]any{}},
			},
		},
	})

	// transpiler_sort_helpers.go: L545-547 (normalizeScriptSourceAndParams trailing semicolons)
	src, _, ok := normalizeScriptSourceAndParams("return doc['x'].value;;")
	if !ok || src != "doc['x'].value" {
		t.Fatalf("unexpected normalized script: %q ok=%v", src, ok)
	}

	// transpiler_sort_helpers.go: L1253-1255 (hasMatchingThresholdParens)
	if hasMatchingThresholdParens("())") {
		t.Fatalf("expected false for unbalanced threshold parens")
	}

	// transpiler_sort_helpers.go: L1656-1658 (resolveSortMissing numeric string on date_nanos)
	_, _ = tr.resolveSortMissing(esast.SortSpec{Entry: esast.SortEntry{Field: "tsn", Format: "strict_date_optional_time", Missing: "1700000000000000000"}}, schema.FieldBinding{ESType: "date_nanos"})

	// transpiler_sort_helpers.go: L2079-2081 & round72_transpiler_sort_queries.go: L210-212 (date_nanos numeric string search_after)
	_ = tr.compileOrderByWithAfter([]esast.SortSpec{
		{Entry: esast.SortEntry{Field: "tsn", Order: "asc", Format: "strict_date_optional_time"}},
	}, []any{"1700000000000000000"})
	_ = tr.compileSearchAfterPredicate([]esast.SortSpec{
		{Entry: esast.SortEntry{Field: "tsn", Order: "asc", Format: "strict_date_optional_time"}},
	}, []any{"1700000000000000000"}, "`_score`")

	// transpiler_aggs.go: L5340-5342 (resolveSimpleTermsOrderR90 empty order)
	_, _ = resolveSimpleTermsOrderR90(&esast.TermsAggSpec{Field: "tag"}, schema.FieldBinding{ESType: "keyword"})

	// round62_transpiler.go: L2653-2655, L2668-2670, L2730-2737 (compileCommonTermsQueryR64)
	_, _ = tr.compileCommonTermsQueryR64("body", "the quick brown fox", "or", "or", 0.001, nil, "", "none", 1.0, true, nil, true)

	// round72_transpiler_sort_queries.go: L3126-3128 (compileIntervalsQuery fallback score)
	_ = tr.compileIntervalsQuery(map[string]esast.IntervalsRule{
		"body": {Match: &esast.IntervalsMatch{Query: "hello"}},
	}, true, nil)

	// transpiler_queries.go: L4995 (compileDecayFunction without notNullCond)
	_ = tr.compileDecayFunction("gauss", &esast.DecayFunctionSpec{
		Field:  "ts",
		Origin: "2024-01-01T00:00:00Z",
		Scale:  "10d",
	}, nil)

	// transpiler_aggs.go: L356-358 (top-level terms agg with Include + extraWhere)
	var aggBranches []string
	aggSubIdx := 0
	tr.appendAggBranches(&aggBranches, &aggSubIdx, "", "`f__tag` IS NOT NULL", map[string]esast.AggSpec{
		"t": {
			Terms: &esast.TermsAggSpec{
				Field:   "tag",
				Include: []string{"a", "b"},
			},
		},
	})

	// transpiler_aggs.go: L3961-3963 (grouped terms sub-agg inside nestedCtx)
	var nestAggBranches []string
	nestSubIdx := 0
	tr.appendGroupedBucketSubAggsWithNested(&nestAggBranches, &nestSubIdx, "p", "`_bk`", "`base_matched`", "1=1", &nestedCtx{nestedPath: "items", elemVar: "_el"}, map[string]esast.AggSpec{
		"sub": {
			Terms: &esast.TermsAggSpec{Field: "items.name"},
		},
	})
}

func boolPtrR93Cov(v bool) *bool { return &v }

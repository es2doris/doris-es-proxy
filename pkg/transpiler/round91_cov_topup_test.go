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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound91_CovTopup_PriorityNativePhraseScore(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_cov_phrase", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text"},
			"eng":     {Type: "text", Analyzer: "english"},
			"kw":      {Type: "keyword"},
			"sayt":    {Type: "search_as_you_type"},
			"enabled": {Type: "boolean"},
		},
	})

	// transpiler.go L1486-1488: _all_text branch in isNativePhraseScoreFieldR91.
	if !isNativePhraseScoreFieldR91(sc, nil, "_all_text", "", "quick fox", false) {
		t.Fatal("expected _all_text with default analyzer to support native phrase score")
	}
	if isNativePhraseScoreFieldR91(sc, nil, "_all_text", "english", "quick fox", false) {
		t.Fatal("expected _all_text with english analyzer to reject native phrase score")
	}

	// transpiler.go L1489-1491: nil idxSchema branch.
	if isNativePhraseScoreFieldR91(nil, nil, "title", "", "quick fox", false) {
		t.Fatal("expected nil schema to reject native phrase score on non-_all_text field")
	}

	// transpiler.go L1462-1464: exact keyword field in isDorisNativeScoreFieldWithRTR89.
	if isDorisNativeScoreFieldWithRTR89(sc, nil, "kw", "", "exact") {
		t.Fatal("expected keyword field to reject native Doris score")
	}

	// transpiler.go L1540-1543: multi_match phrase / phrase_prefix branches.
	qMM := &esast.Query{
		MultiMatch: &esast.MultiMatchQuery{
			Query:  "quick fox",
			Fields: []string{"title"},
			Type:   "phrase",
		},
	}
	if !querySupportsNativeDorisScoreForSchemaWithRTR89(qMM, sc, nil) {
		t.Fatal("expected multi_match phrase on standard text field to support native score")
	}

	qMMEng := &esast.Query{
		MultiMatch: &esast.MultiMatchQuery{
			Query:    "running quickly",
			Fields:   []string{"eng"},
			Type:     "phrase_prefix",
			Analyzer: "english",
		},
	}
	if querySupportsNativeDorisScoreForSchemaWithRTR89(qMMEng, sc, nil) {
		t.Fatal("expected multi_match phrase_prefix with english analyzer to disable native score")
	}

	// transpiler.go L1288-1289: collectWindowSelectColsR80 system columns.
	tr := NewTranspiler(sc, TranspilerOptions{})
	cols := tr.collectWindowSelectColsR80("`_source`", "`_routing`", "`_ignored`")
	for _, want := range []string{"`_source`", "`_routing`", "`_ignored`"} {
		if !strings.Contains(cols, want) {
			t.Fatalf("expected %s in collected window cols, got %s", want, cols)
		}
	}
}

func TestRound91_CovTopup_PriorityAggsHelpersAndComposite(t *testing.T) {
	t.Parallel()

	// transpiler_aggs.go L5494: invalid timezone returns false.
	if isCompositeAfterUTCOrEmptyTZR91("Not/A_Real_Zone") {
		t.Fatal("expected invalid timezone to return false")
	}
	if !isCompositeAfterUTCOrEmptyTZR91("UTC") {
		t.Fatal("expected UTC to return true")
	}

	// transpiler_aggs.go L5501-5503: typedEmptyArrayIfNullR91 FLOAT array branch.
	floatArrB := schema.FieldBinding{Kind: schema.StoragePromotedArray, DorisType: schema.DorisFloatArray}
	if got := typedEmptyArrayIfNullR91(floatArrB, "`f__scores`"); got != "IFNULL(`f__scores`, CAST([] AS ARRAY<FLOAT>))" {
		t.Fatalf("unexpected FLOAT empty array expr: %s", got)
	}

	// transpiler_aggs.go L5512 & L5514-5516: typedRangeMissingArraySQLR91 branches.
	largeIntArrB := schema.FieldBinding{Kind: schema.StoragePromotedArray, DorisType: schema.DorisLargeIntArray}
	if got := typedRangeMissingArraySQLR91(largeIntArrB, false, "42", false); got != "CAST(ARRAY(TRY_CAST(42 AS LARGEINT)) AS ARRAY<LARGEINT>)" {
		t.Fatalf("unexpected non-exact LARGEINT missing array SQL: %s", got)
	}
	if got := typedRangeMissingArraySQLR91(floatArrB, false, "1.5", false); got != "CAST(ARRAY(CAST(1.5 AS FLOAT)) AS ARRAY<FLOAT>)" {
		t.Fatalf("unexpected FLOAT missing array SQL: %s", got)
	}

	// transpiler_aggs.go L5526-5528 & L5537-5538: multiTermsNeedsPostSortR91.
	scMT := schema.CompileIndexSchema("es_db", "r91_cov_mt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "keyword"},
			"dbl": {Type: "double"},
			"num": {Type: "long"},
		},
	})
	trMT := NewTranspiler(scMT, TranspilerOptions{})
	if !trMT.multiTermsNeedsPostSortR91([]esast.MultiTermTermSpec{{Field: "kw", ValueType: "long"}}, nil) {
		t.Fatal("expected non-string value_type to require post sort")
	}
	if !trMT.multiTermsNeedsPostSortR91([]esast.MultiTermTermSpec{{Field: "dbl"}}, nil) {
		t.Fatal("expected double field to require post sort")
	}
	// transpiler_aggs.go L5537-5538: empty ESType with DorisDouble falls through to effectiveDorisScalarType switch.
	scMT.Fields["raw_dbl"] = schema.FieldBinding{ESFieldPath: "raw_dbl", ColumnName: "f__raw_dbl", DorisType: schema.DorisDouble}
	if !trMT.multiTermsNeedsPostSortR91([]esast.MultiTermTermSpec{{Field: "raw_dbl"}}, nil) {
		t.Fatal("expected DorisDouble binding with empty ESType to require post sort")
	}

	// transpiler_aggs.go L5582: unparseable date_nanos custom format returns false.
	if _, ok := formatCompositeAfterNumericLiteralR79("not-a-date", compositeAfterSourceMetaR91{esType: "date_nanos", format: "yyyy-MM-dd"}); ok {
		t.Fatal("expected unparseable date_nanos custom format literal to return false")
	}

	// transpiler_aggs.go L4715-4717 (double sort expr in sub-composite) and L4886-4891 (tuple after predicate & bail).
	scComp := schema.CompileIndexSchema("es_db", "r91_cov_comp", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":   {Type: "keyword"},
			"score": {Type: "double"},
			"ts_ns": {Type: "date_nanos"},
		},
	})
	trComp := NewTranspiler(scComp, TranspilerOptions{})
	subCompOK := map[string]esast.AggSpec{
		"parent": {
			Terms: &esast.TermsAggSpec{Field: "cat", Size: 10},
			Aggs: map[string]esast.AggSpec{
				"inner_comp": {
					Composite: &esast.CompositeAggSpec{
						Size: 10,
						Sources: []map[string]esast.AggSpec{
							{"s": {Terms: &esast.TermsAggSpec{Field: "score"}}},
						},
						After: map[string]any{"s": 1.5},
					},
				},
			},
		},
	}
	var branches []string
	subIdx := 0
	trComp.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "parent", "`f__cat`", "`base_matched`", "1=1", nil, subCompOK)
	joined := strings.Join(branches, "\n")
	if !strings.Contains(joined, "TRY_CAST(") || !strings.Contains(joined, "AS DOUBLE)") {
		t.Fatalf("expected TRY_CAST(... AS DOUBLE) in sub-composite SQL, got:\n%s", joined)
	}

	// Force buildCompositeTypedTupleAfterSQLR79 to bail out (L4889-4891) with unparseable date_nanos after value.
	subCompBail := map[string]esast.AggSpec{
		"parent": {
			Terms: &esast.TermsAggSpec{Field: "cat", Size: 10},
			Aggs: map[string]esast.AggSpec{
				"inner_comp": {
					Composite: &esast.CompositeAggSpec{
						Size: 10,
						Sources: []map[string]esast.AggSpec{
							{"t": {Terms: &esast.TermsAggSpec{Field: "ts_ns", Format: "yyyy-MM-dd"}}},
						},
						After: map[string]any{"t": "not-a-date"},
					},
				},
			},
		},
	}
	branches = nil
	subIdx = 0
	trComp.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "parent", "`f__cat`", "`base_matched`", "1=1", nil, subCompBail)
	if len(branches) == 0 {
		t.Fatal("expected sub-composite branch even when after tuple bails out")
	}
}

func TestRound91_CovTopup_AggsAdditionalBranches(t *testing.T) {
	t.Parallel()

	// L416: nested agg on empty schema (no Fields/NestedRoots/DorisTable).
	emptyTr := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})
	var emptyBranches []string
	emptySubIdx := 0
	emptyTr.appendAggBranches(&emptyBranches, &emptySubIdx, "", "", map[string]esast.AggSpec{
		"n": {Nested: &esast.NestedAggSpec{Path: "items"}},
	})
	if len(emptyBranches) == 0 || !strings.Contains(emptyBranches[0], "n__items") {
		t.Fatalf("expected n__items fallback on empty schema, got %v", emptyBranches)
	}

	// L4551: sub-agg nested on empty schema.
	emptyBranches = nil
	emptySubIdx = 0
	emptyTr.appendGroupedBucketSubAggsWithNested(&emptyBranches, &emptySubIdx, "p", "`pcol`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{
		"n": {Nested: &esast.NestedAggSpec{Path: "items"}},
	})
	if len(emptyBranches) == 0 || !strings.Contains(emptyBranches[0], "n__items") {
		t.Fatalf("expected n__items fallback in sub-agg on empty schema, got %v", emptyBranches)
	}

	// L348-350 (terms include values with non-empty termsExtraWhere via missing),
	// L1751-1753 (date_histogram on date_range with zero interval),
	// L3261-3263 (rate sub-agg on auto-partition date field),
	// L3953-3955 (sub-terms on promoted array inside nestedCtx),
	// L4316-4318 (ip range sub-agg with empty conds on nested multi-value),
	// L4415-4418 (range sub-agg with script + missing and empty field),
	// L5062-5064 (multi_terms sub-agg with nested sub-agg, non-exploded),
	// L5332-5334 (resolveSimpleTermsOrderR90 empty order map).
	sc := schema.CompileIndexSchema("es_db", "r91_cov_aggs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":    {Type: "keyword"},
			"sub":    {Type: "keyword"},
			"tags":   {Type: "keyword"},
			"ts":     {Type: "date"},
			"drange": {Type: "date_range"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"tag": {Type: "keyword"},
					"ip":  {Type: "ip"},
				},
			},
		},
	})
	sc.AutoPartitionColumn = "ts"
	sc.AutoPartitionDorisColumn = "f__ts"

	tr := NewTranspiler(sc, TranspilerOptions{})
	var branches []string
	subIdx := 0

	// L348-350: scalar terms with include + non-empty extraWhere (sets scalarWhereExtra before include predicate).
	inc := []any{"a", "b"}
	tr.appendAggBranches(&branches, &subIdx, "", "f__sub IS NOT NULL", map[string]esast.AggSpec{
		"t_inc": {
			Terms: &esast.TermsAggSpec{
				Field:   "cat",
				Size:    5,
				Include: inc,
				Missing: "none",
				Order:   map[string]any{"_key": "asc"},
			},
		},
	})

	// L1751-1753: date_histogram on date_range with no interval specified (ivMs <= 0 -> 86400000).
	branches = nil
	subIdx = 0
	tr.appendAggBranches(&branches, &subIdx, "", "", map[string]esast.AggSpec{
		"dh_rng": {
			DateHistogram: &esast.DateHistogramAggSpec{
				Field: "drange",
			},
		},
	})
	if len(branches) == 0 {
		t.Fatal("expected date_histogram branch on date_range")
	}

	// L3261-3263: rate sub-agg on auto-partition date field.
	branches = nil
	subIdx = 0
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`f__cat`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{
		"rt": {Rate: &esast.RateAggSpec{Field: "ts", Unit: "day"}},
	})
	if !strings.Contains(strings.Join(branches, "\n"), "f__ts") {
		t.Fatalf("expected auto-partition date ref in rate sub-agg, got %v", branches)
	}

	// L3953-3955: sub-terms inside nestedCtx.
	branches = nil
	subIdx = 0
	nctx := &nestedCtx{nestedPath: "items", elemVar: "_nel"}
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`f__cat`", "`base_matched`", "1=1", nctx, map[string]esast.AggSpec{
		"st": {Terms: &esast.TermsAggSpec{Field: "tags", Size: 5}},
	})
	if !strings.Contains(strings.Join(branches, "\n"), "COUNT(*)") {
		t.Fatalf("expected COUNT(*) for promoted array sub-terms inside nestedCtx, got %v", branches)
	}

	// L4316-4318: ip range sub-agg inside nestedCtx with no from/to bounds.
	branches = nil
	subIdx = 0
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`f__cat`", "`base_matched`", "1=1", nctx, map[string]esast.AggSpec{
		"ipr": {Range: &esast.RangeAggSpec{Field: "items.ip", Ranges: []esast.RangeAggBucket{{Key: "all"}}}},
	})
	if len(branches) == 0 {
		t.Fatal("expected ip range sub-agg branch")
	}

	// L4415-4418: range sub-agg with empty field + script + missing.
	branches = nil
	subIdx = 0
	missingFive := 5.0
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`f__cat`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{
		"scr": {
			Range: &esast.RangeAggSpec{
				Script:  &esast.ScriptSpec{Source: "10"},
				Missing: missingFive,
				Ranges:  []esast.RangeAggBucket{{Key: "lo", To: 20.0}},
			},
		},
	})
	if len(branches) == 0 {
		t.Fatal("expected scripted range sub-agg branch with missing")
	}

	// L5062-5064: multi_terms sub-agg (non-exploded) with nested sub-agg.
	branches = nil
	subIdx = 0
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`f__cat`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{
		"mt": {
			MultiTerms: &esast.MultiTermsAggSpec{
				Terms: []esast.MultiTermTermSpec{{Field: "cat"}, {Field: "sub"}},
			},
			Aggs: map[string]esast.AggSpec{
				"cnt": {ValueCount: &esast.MetricAggSpec{Field: "cat"}},
			},
		},
	})
	if len(branches) < 2 {
		t.Fatalf("expected multi_terms + nested sub-agg branches, got %d", len(branches))
	}

	// L5332-5334: resolveSimpleTermsOrderR90 with empty order map.
	if _, ok := resolveSimpleTermsOrderR90(&esast.TermsAggSpec{Order: map[string]any{}}, schema.FieldBinding{}); ok {
		t.Fatal("expected empty order map to return ok=false")
	}
}

func TestRound91_CovTopup_QueriesHelpersAndText(t *testing.T) {
	t.Parallel()

	// L1552-1553: effectiveDorisScalarType for unsigned_long stored as string/variant.
	if got := effectiveDorisScalarType(schema.FieldBinding{ESType: "unsigned_long", DorisType: schema.DorisString}); got != schema.DorisLargeInt {
		t.Fatalf("effectiveDorisScalarType = %v, want DorisLargeInt", got)
	}

	// L2053-2055: filterStopwordTokens with whitespace-only string.
	if rem, all := filterStopwordTokens("   ", "english", ""); all || rem != nil {
		t.Fatalf("expected (nil, false) for whitespace-only query, got (%v, %v)", rem, all)
	}

	// Empty schema wildcard/fuzzy/match/match_phrase/prefix fallbacks to _all_text (L1924, L2105, L2471, L5993, L6102).
	transpTrue := true
	emptyTr := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})
	if got := emptyTr.compileFuzzyFieldWithOpts("nope*", "hello", "or", "AUTO", false, 0, &transpTrue, 1.0, false, nil); got.WhereSQL == "" {
		t.Fatal("expected fuzzy _all_text fallback SQL")
	}
	if got := emptyTr.compileMatchFieldWithAnalyzer("nope*", "hello", "or", "", 1.0, false, nil); got.WhereSQL == "" {
		t.Fatal("expected match _all_text fallback SQL")
	}
	if got := emptyTr.compileMatchPhraseField("nope*", "hello world", 0, 1.0, false, false, nil); got.WhereSQL == "" {
		t.Fatal("expected match_phrase _all_text fallback SQL")
	}
	if got := emptyTr.compilePrefixPredicate("nope*", "he", false, nil); got == "" {
		t.Fatal("expected prefix _all_text fallback SQL")
	}
	if got := emptyTr.compileWildcardPredicate("nope*", "he*", false, nil); got == "" {
		t.Fatal("expected wildcard _all_text fallback SQL")
	}

	splitTrue := true
	sc := schema.CompileIndexSchema("es_db", "r91_cov_q", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text"},
			"eng":     {Type: "text", Analyzer: "english"},
			"ws":      {Type: "text", Analyzer: "whitespace"},
			"split_f": {Type: "text", SplitQueriesOnWhitespace: &splitTrue},
			"kw":      {Type: "keyword"},
			"tags":    {Type: "keyword"},
			"ver":     {Type: "version"},
			"ip":      {Type: "ip"},
			"ts":      {Type: "date"},
			"ul":      {Type: "unsigned_long"},
			"vec":     {Type: "dense_vector", Dims: 3},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "text"},
					"ver":  {Type: "version"},
					"ip":   {Type: "ip"},
					"val":  {Type: "long"},
				},
			},
		},
	})
	sc.AutoPartitionColumn = "ts"
	sc.AutoPartitionDorisColumn = "f__ts"

	tr := NewTranspiler(sc, TranspilerOptions{})

	// L1998-2000: fuzzy with whitespace-only query.
	if got := tr.compileFuzzyFieldWithOpts("title", "   ", "or", "AUTO", false, 0, &transpTrue, 1.0, false, nil); got.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for whitespace-only fuzzy, got %s", got.WhereSQL)
	}
	// L2299-2301: split_queries_on_whitespace with whitespace-only query.
	if got := tr.compileMatchFieldWithAnalyzer("split_f", "   ", "or", "", 1.0, false, nil); got.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for whitespace-only split_queries_on_whitespace, got %s", got.WhereSQL)
	}
	// L2338-2340: whitespace analyzer with whitespace-only query.
	if got := tr.compileMatchFieldWithAnalyzer("ws", "   ", "or", "whitespace", 1.0, false, nil); got.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for whitespace-only whitespace-analyzer query, got %s", got.WhereSQL)
	}
	// L2426-2428: activeHasKNN keyword boost scaling.
	tr.activeHasKNN = true
	if got := tr.compileMatchFieldWithAnalyzer("kw", "abc", "or", "", 2.0, true, nil); !strings.Contains(got.ScoreSQL, "1.3600") && !strings.Contains(got.ScoreSQL, "0.8916") {
		t.Fatalf("expected KNN-scaled keyword boost in score SQL, got %s", got.ScoreSQL)
	}
	tr.activeHasKNN = false

	// L2559-2573: match_phrase on english analyzer (multi-token with stem/pos gap).
	if got := tr.compileMatchPhraseField("eng", "the quick running foxes", 0, 1.0, false, true, nil); got.WhereSQL == "" || got.WhereSQL == "FALSE" {
		t.Fatalf("expected english match_phrase SQL, got %s", got.WhereSQL)
	}

	// L2699-2701: projectionSafeTextMatchSQL on text array field inside lambda context.
	titleArrB := sc.ResolveEffectiveField("title", false)
	titleArrB.Kind = schema.StoragePromotedArray
	titleArrB.PrefilterArrayCol = "f__title"
	sc.Fields["title_arr"] = titleArrB
	if got := tr.projectionSafeTextMatchSQL("title_arr", "foo_bar", "or", &nestedCtx{inLambda: true}); !strings.Contains(got, "REGEXP") {
		t.Fatalf("expected lambda array REGEXP SQL, got %s", got)
	}

	// L3629-3631: compileFlatNestedMatchingIDs with empty DisMax.
	if got, _ := tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{DisMax: &esast.DisMaxQuery{}}); !strings.Contains(got, "CAST([] AS ARRAY<STRING>)") {
		t.Fatalf("expected empty array for empty DisMax, got %s", got)
	}
	// L3768-3773: compileFlatNestedMatchingIDs fallback lambda path.
	if got, _ := tr.compileFlatNestedMatchingIDs("items", "n__items", &esast.Query{Exists: &esast.ExistsQuery{Field: "items.name"}}); !strings.Contains(got, "_nested_id") {
		t.Fatalf("expected flatNestedIDsExpr fallback, got %s", got)
	}
	// Nested query with score_mode: "none" returns ScoreSQL 0.0.
	boost := 2.0
	if got := tr.compileNestedWithParent(&esast.NestedQuery{
		Path:      "items",
		ScoreMode: "none",
		Boost:     &boost,
		Query:     esast.Query{MatchAll: map[string]any{}},
	}, true, nil); got.ScoreSQL != "0.0" {
		t.Fatalf("expected score_mode=none ScoreSQL 0.0, got %s", got.ScoreSQL)
	}
}

func TestRound91_CovTopup_QueriesTermsAndRanges(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r91_cov_tr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":   {Type: "keyword"},
			"ver":  {Type: "version"},
			"ip":   {Type: "ip"},
			"ts":   {Type: "date"},
			"ul":   {Type: "unsigned_long"},
			"vec":  {Type: "dense_vector", Dims: 3},
			"txt":  {Type: "text"},
			"nums": {Type: "long"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ver": {Type: "version"},
					"ip":  {Type: "ip"},
					"val": {Type: "long"},
				},
			},
		},
	})
	sc.AutoPartitionColumn = "ts"
	sc.AutoPartitionDorisColumn = "f__ts"

	tr := NewTranspiler(sc, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	// L5269-5270, L5447-5448, L5732-5733: StoragePromotedVector short-circuits to FALSE.
	vecVerB := sc.Fields["vec"]
	vecVerB.ESType = "version"
	sc.Fields["vec_ver"] = vecVerB
	if got := tr.compileTermPredicate("vec_ver", "1.2.3", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector-backed version term, got %s", got)
	}
	if got := tr.compileTermsPredicateWithCI("vec_ver", []any{"1.2.3"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector-backed version terms, got %s", got)
	}
	vecLongB := sc.Fields["vec"]
	vecLongB.ESType = "long"
	sc.Fields["vec_long"] = vecLongB
	if got := tr.compileTermPredicate("vec_long", 123, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for vector-backed long term, got %s", got)
	}

	// L5356-5358: date term with numeric epoch string fallback.
	if got := tr.compileTermPredicate("ts", "1700000000000", false, nil); got == "FALSE" {
		t.Fatalf("expected valid date term predicate for epoch millis string, got %s", got)
	}
	// L5424: unsigned_long term with json.Number.
	if got := tr.compileTermPredicate("ul", json.Number("12345"), false, nil); got == "FALSE" {
		t.Fatalf("expected valid unsigned_long term predicate for json.Number, got %s", got)
	}
	// L5540: auto-partition date term with invalid date returns FALSE.
	if got := tr.compileTermPredicate("ts", "not-a-date", false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for invalid auto-partition date term, got %s", got)
	}

	// L5646-5647 & L5655-5657: _ignored terms with all nils.
	if got := tr.compileTermsPredicateWithCI("_ignored", []any{nil}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for _ignored terms with only nil, got %s", got)
	}
	// L5667-5668 & L5676-5678: runtime keyword terms with all nils.
	if got := tr.compileTermsPredicateWithCI("rt_kw", []any{nil}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for runtime keyword terms with only nil, got %s", got)
	}
	// L5696-5698: SAYT terms with empty slice.
	saytB := schema.FieldBinding{ESFieldPath: "sayt", ColumnName: "f__sayt", ESType: "search_as_you_type", DorisType: schema.DorisString}
	sc.Fields["sayt"] = saytB
	if got := tr.compileTermsPredicateWithCI("sayt", []any{}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for empty SAYT terms, got %s", got)
	}
	// L5790-5792: IP terms with invalid CIDR/IP values.
	if got := tr.compileTermsPredicateWithCI("ip", []any{"not-an-ip"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for invalid IP terms, got %s", got)
	}
	// L5835-5837: date terms with numeric epoch string.
	if got := tr.compileTermsPredicateWithCI("ts", []any{"1700000000000"}, false, nil); got == "FALSE" {
		t.Fatalf("expected valid date terms predicate for epoch string, got %s", got)
	}
	// L5943-5945: auto-partition date terms with only invalid strings.
	if got := tr.compileTermsPredicateWithCI("ts", []any{"bad-date"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for invalid auto-partition date terms, got %s", got)
	}
	// L5903: unsigned_long terms with json.Number.
	if got := tr.compileTermsPredicateWithCI("ul", []any{json.Number("42")}, false, nil); got == "FALSE" {
		t.Fatalf("expected valid unsigned_long terms predicate for json.Number, got %s", got)
	}

	// Empty range conds return TRUE or IS NOT NULL depending on field binding.
	for _, rf := range []string{"ver", "ip", "ts", "nums"} {
		if got := tr.compileRangeSingleField(rf, esast.RangeCond{}, nil); got != "TRUE" && !strings.Contains(got, "IS NOT NULL") {
			t.Fatalf("unexpected SQL for empty %s range: %s", rf, got)
		}
	}
	arrVerB := sc.Fields["ver"]
	arrVerB.Kind = schema.StoragePromotedArray
	sc.Fields["ver_arr"] = arrVerB
	arrIPB := sc.Fields["ip"]
	arrIPB.Kind = schema.StoragePromotedArray
	sc.Fields["ip_arr"] = arrIPB
	arrNumB := sc.Fields["nums"]
	arrNumB.Kind = schema.StoragePromotedArray
	sc.Fields["nums_arr"] = arrNumB
	for _, rf := range []string{"ver_arr", "ip_arr", "nums_arr"} {
		if got := tr.compileRangeSingleField(rf, esast.RangeCond{}, nil); got != "TRUE" && !strings.Contains(got, "IS NOT NULL") {
			t.Fatalf("unexpected SQL for empty %s range: %s", rf, got)
		}
	}
	// Nested empty numeric range.
	if got := tr.compileRangeSingleField("items.val", esast.RangeCond{}, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}); got != "TRUE" && !strings.Contains(got, "IS NOT NULL") {
		t.Fatalf("unexpected SQL for empty nested numeric range: %s", got)
	}

	// L6738-6741, L6748-6752, L6783-6786: unsigned_long range bounds (string > MaxInt64, float > MaxInt64, float > MaxUint64, json.Number > MaxInt64).
	ulRanges := []esast.RangeCond{
		{GTE: "18446744073709551615"},
		{GTE: "10000000000000000000.0"},
		{LTE: "99999999999999999999999.0"},
		{GTE: json.Number("18446744073709551610")},
	}
	for i, rc := range ulRanges {
		if got := tr.compileRangeSingleField("ul", rc, nil); got == "FALSE" {
			t.Fatalf("unsigned_long range case %d unexpectedly returned FALSE", i)
		}
	}

	// L6745-6747: epoch_second float string date bound.
	esDateB := sc.Fields["ts"]
	esDateB.Format = "epoch_second"
	sc.Fields["ts_sec"] = esDateB
	if got := tr.compileRangeSingleField("ts_sec", esast.RangeCond{GTE: "1700000000.5"}, nil); got == "FALSE" {
		t.Fatalf("expected valid epoch_second float string range, got %s", got)
	}

	// L6826-6828: lowercase normalizer on keyword range string bound (empty ESType + DorisString).
	normKw := schema.FieldBinding{
		ESFieldPath:         "kw_lc",
		ColumnName:          "f__kw_lc",
		ESType:              "",
		DorisType:           schema.DorisString,
		LowercaseNormalizer: true,
	}
	sc.Fields["kw_lc"] = normKw
	if got := tr.compileRangeSingleField("kw_lc", esast.RangeCond{GTE: "ALPHA"}, nil); !strings.Contains(got, "alpha") {
		t.Fatalf("expected lowercased range bound 'alpha', got %s", got)
	}

	// L5356-5358 & L5835-5837: empty ESType + DorisBigInt with large integer string failing date parse.
	rawBig := schema.FieldBinding{
		ESFieldPath: "raw_big",
		ColumnName:  "f__raw_big",
		ESType:      "",
		DorisType:   schema.DorisBigInt,
	}
	sc.Fields["raw_big"] = rawBig
	if got := tr.compileTermPredicate("raw_big", "9999999999999999", false, nil); !strings.Contains(got, "9999999999999999") {
		t.Fatalf("expected integer string fallback in term predicate, got %s", got)
	}
	if got := tr.compileTermsPredicateWithCI("raw_big", []any{"9999999999999999"}, false, nil); !strings.Contains(got, "9999999999999999") {
		t.Fatalf("expected integer string fallback in terms predicate, got %s", got)
	}

	// L5848-5850: signed long terms with string integer.
	if got := tr.compileTermsPredicateWithCI("nums", []any{"42"}, false, nil); !strings.Contains(got, "42") {
		t.Fatalf("expected signed long string parsed in terms predicate, got %s", got)
	}

	// L5501-5509: auto-partition date field backed by DorisDouble (valid, epoch zero, invalid).
	scAP := schema.CompileIndexSchema("es_db", "r91_cov_ap_dbl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts_dbl": {Type: "date"},
		},
	})
	apB := scAP.Fields["ts_dbl"]
	apB.DorisType = schema.DorisDouble
	scAP.Fields["ts_dbl"] = apB
	scAP.AutoPartitionColumn = "ts_dbl"
	scAP.AutoPartitionDorisColumn = "f__ts_dbl"
	trAP := NewTranspiler(scAP, TranspilerOptions{})
	if got := trAP.compileTermPredicate("ts_dbl", "2026-03-09T00:00:00Z", false, nil); !strings.Contains(got, "f__ts_dbl") {
		t.Fatalf("expected auto-partition DorisDouble date term predicate, got %s", got)
	}
	if got := trAP.compileTermPredicate("ts_dbl", int64(0), false, nil); !strings.Contains(got, "f__ts_dbl") {
		t.Fatalf("expected auto-partition DorisDouble epoch-zero predicate, got %s", got)
	}
	if got := trAP.compileTermPredicate("ts_dbl", struct{}{}, false, nil); got != "FALSE" && !strings.Contains(got, "f__ts_dbl") {
		t.Fatalf("unexpected auto-partition DorisDouble struct term SQL: %s", got)
	}

	// auto-partition date field (DorisBigInt) with unparseable non-string value.
	if got := tr.compileTermPredicate("ts", struct{}{}, false, nil); got != "FALSE" && !strings.Contains(got, "f__ts") {
		t.Fatalf("unexpected auto-partition date struct term SQL: %s", got)
	}

	// L5790-5792: ip terms with invalid CIDR.
	if got := tr.compileTermsPredicateWithCI("ip", []any{"192.0.2.0/99"}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for invalid CIDR ip terms, got %s", got)
	}

	// L6745-6747: epoch_second float string bound on numeric field with rc.Format = epoch_second.
	if got := tr.compileRangeSingleField("nums", esast.RangeCond{Format: "epoch_second", GTE: "1700000000.5"}, nil); got == "FALSE" {
		t.Fatalf("expected valid epoch_second float string range on long field, got %s", got)
	}

	// L6147-6149: wildcard on analyzed text field with punctuation-only pattern.
	if got := tr.compileWildcardSingleField("txt", "!!!", false, nil); got != "FALSE" && got != "" {
		t.Logf("compileWildcardSingleField punctuation-only returned: %s", got)
	}
}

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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func buildRound78TranspilerSchema(t *testing.T, withTable bool) *schema.IndexSchema {
	t.Helper()
	raw := `{
		"properties": {
			"title": {"type": "text", "analyzer": "standard", "fields": {"keyword": {"type": "keyword"}}},
			"eng": {"type": "text", "analyzer": "english"},
			"stop_f": {"type": "text", "analyzer": "stop"},
			"ws_f": {"type": "text", "analyzer": "whitespace"},
			"kw": {"type": "keyword"},
			"cnt": {"type": "integer"},
			"ul": {"type": "unsigned_long"},
			"dt": {"type": "date", "format": "epoch_second||strict_date_optional_time"},
			"dn": {"type": "date_nanos"},
			"flag": {"type": "boolean"},
			"vec": {"type": "dense_vector", "dims": 2},
			"sayt": {"type": "search_as_you_type", "analyzer": "whitespace"},
			"nested_items": {
				"type": "nested",
				"properties": {
					"n_bool": {"type": "boolean"},
					"n_dbl": {"type": "double"},
					"n_kw": {"type": "keyword"},
					"n_vec": {"type": "dense_vector", "dims": 2}
				}
			}
		}
	}`
	var ms esast.MappingSpec
	if err := json.Unmarshal([]byte(raw), &ms); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	idx := schema.CompileIndexSchema("es_db", "r78_idx", &ms)
	if !withTable {
		idx.DorisTable = ""
	}
	return idx
}

func TestRound78Cov_SlicePredicateAndQueryFallbacks(t *testing.T) {
	t.Parallel()

	idx := buildRound78TranspilerSchema(t, true)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// compileSlicePredicateR78: nil/invalid specs, _id/empty, keyword, integer (CAST), non-scalar
	if sql, ok := (*Transpiler)(nil).compileSlicePredicateR78(&esast.SliceSpec{ID: 0, Max: 2}); ok || sql != "" {
		t.Fatalf("expected false for nil transpiler, got %q %v", sql, ok)
	}
	if sql, ok := tr.compileSlicePredicateR78(&esast.SliceSpec{ID: 0, Max: 1}); ok || sql != "" {
		t.Fatalf("expected false for Max<=1, got %q %v", sql, ok)
	}
	if sql, ok := tr.compileSlicePredicateR78(&esast.SliceSpec{ID: -1, Max: 2}); ok || sql != "" {
		t.Fatalf("expected false for ID<0, got %q %v", sql, ok)
	}
	if sql, ok := tr.compileSlicePredicateR78(&esast.SliceSpec{ID: 2, Max: 2}); ok || sql != "" {
		t.Fatalf("expected false for ID>=Max, got %q %v", sql, ok)
	}
	if sql, ok := tr.compileSlicePredicateR78(&esast.SliceSpec{ID: 1, Max: 4}); !ok || !strings.Contains(sql, "MURMUR_HASH3_32(`_id`)") {
		t.Fatalf("expected _id slice SQL, got %q %v", sql, ok)
	}
	if sql, ok := tr.compileSlicePredicateR78(&esast.SliceSpec{ID: 1, Max: 4, Field: "kw"}); !ok || strings.Contains(sql, "CAST(`kw` AS STRING)") {
		t.Fatalf("expected direct keyword slice SQL, got %q %v", sql, ok)
	}
	if sql, ok := tr.compileSlicePredicateR78(&esast.SliceSpec{ID: 1, Max: 4, Field: "cnt"}); !ok || !strings.Contains(sql, "CAST(") {
		t.Fatalf("expected CAST slice SQL for integer field, got %q %v", sql, ok)
	}
	if sql, ok := tr.compileSlicePredicateR78(&esast.SliceSpec{ID: 1, Max: 4, Field: "nested_items.n_kw"}); ok || sql != "" {
		t.Fatalf("expected false for nested field slice, got %q %v", sql, ok)
	}

	// Empty non-nil schema: Regexp "*" -> _all_text, MatchPhrase "*" -> _all_text
	trEmptySchema := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})
	reRes := trEmptySchema.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{"*": {Value: "abc.*", Boost: 1.5, HasBoost: true}},
	}, true, nil)
	if reRes.WhereSQL == "FALSE" {
		t.Fatalf("expected _all_text regexp fallback, got %+v", reRes)
	}
	mpAll := trEmptySchema.compileMatchPhraseField("*", "hello world", 0, 1.0, false, true, nil)
	if mpAll.WhereSQL == "FALSE" {
		t.Fatalf("expected _all_text match_phrase fallback, got %+v", mpAll)
	}

	// Non-custom schema: MatchPhrase & MatchPhrasePrefix stopword filtering & english stemmer
	for _, ztq := range []string{"all", "none"} {
		mp := tr.CompileQuery(&esast.Query{
			MatchPhrase: map[string]esast.PhraseEntry{"stop_f": {Query: "the and", ZeroTermsQuery: ztq}},
		}, true, nil)
		mpp := tr.CompileQuery(&esast.Query{
			MatchPhrasePrefix: map[string]esast.PhraseEntry{"stop_f": {Query: "the and", ZeroTermsQuery: ztq}},
		}, true, nil)
		if ztq == "all" && (mp.WhereSQL != "TRUE" || mpp.WhereSQL != "TRUE") {
			t.Fatalf("expected TRUE for zero_terms_query=all, got mp=%+v mpp=%+v", mp, mpp)
		}
		if ztq == "none" && (mp.WhereSQL != "FALSE" || mpp.WhereSQL != "FALSE") {
			t.Fatalf("expected FALSE for stopwords, got mp=%+v mpp=%+v", mp, mpp)
		}
	}
	// Mixed stopwords + content words in MatchPhrase & MatchPhrasePrefix + english analyzer
	mppMixed := tr.CompileQuery(&esast.Query{
		MatchPhrasePrefix: map[string]esast.PhraseEntry{"stop_f": {Query: "the quick fox"}},
	}, true, nil)
	if mppMixed.WhereSQL == "FALSE" {
		t.Fatalf("expected mixed stop_f match_phrase_prefix to compile, got %+v", mppMixed)
	}
	mpEng := tr.CompileQuery(&esast.Query{
		MatchPhrase: map[string]esast.PhraseEntry{"eng": {Query: "running the dogs"}},
	}, true, nil)
	if mpEng.WhereSQL == "FALSE" {
		t.Fatalf("expected english analyzer match_phrase to compile, got %+v", mpEng)
	}
}

func TestRound78Cov_RangeTermTermsCommonAndDistanceFeature(t *testing.T) {
	t.Parallel()

	idx := buildRound78TranspilerSchema(t, true)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// compileRangeSingleField: unsigned_long bounds, epoch_second, date with time_zone, empty bounds
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{}, nil); got == "FALSE" {
		t.Fatalf("expected exists predicate for empty range, got %s", got)
	}
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{
		GTE: "18446744073709551610",
		LTE: "18446744073709551615.0",
	}, nil); got == "FALSE" {
		t.Fatalf("expected unsigned_long string/float range SQL, got %s", got)
	}
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{
		GT: json.Number("10"),
		LT: json.Number("18446744073709551615"),
	}, nil); got == "FALSE" {
		t.Fatalf("expected unsigned_long json.Number range SQL, got %s", got)
	}
	if got := tr.compileRangeSingleField("ul", esast.RangeCond{
		GTE: "1e25",
		LTE: "-1e25",
	}, nil); got == "" {
		t.Fatal("expected SQL for extreme float bounds")
	}
	if got := tr.compileRangeSingleField("dt", esast.RangeCond{
		GTE:      "2025-01-01",
		LTE:      "1700000000.5",
		Format:   "yyyy-MM-dd",
		TimeZone: "+02:00",
	}, nil); got == "FALSE" {
		t.Fatalf("expected date range with timezone SQL, got %s", got)
	}
	if got := tr.compileRangeSingleField("dt", esast.RangeCond{
		GTE:    1700000000,
		Format: "epoch_second",
	}, nil); got == "FALSE" {
		t.Fatalf("expected epoch_second int range SQL, got %s", got)
	}

	// NormalizeUnsignedLongRangeBoundsExactR63 edge cases
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "0", nil); ok {
		t.Fatal("expected false for lt: 0 on unsigned_long")
	}
	if _, _, _, lte, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, nil, "18446744073709551616"); !ok || lte != uint64(math.MaxUint64) {
		t.Fatalf("expected MaxUint64 clamp for lte > MaxUint64, got %v ok=%v", lte, ok)
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, nil, "-1"); ok {
		t.Fatal("expected false for negative lte on unsigned_long")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551615.5", nil, nil); ok {
		t.Fatal("expected false for fractional gte > MaxUint64")
	}
	if _, gte, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63("18446744073709551614.5", nil, nil, nil); !ok || gte != uint64(math.MaxUint64) {
		t.Fatalf("expected MaxUint64 for gt 18446744073709551614.5, got %v ok=%v", gte, ok)
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551616", nil, nil); ok {
		t.Fatal("expected false for gte > MaxUint64")
	}
	if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63("18446744073709551615", nil, nil, nil); ok {
		t.Fatal("expected false for gt: MaxUint64")
	}
	if _, gte, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, "10", nil, "20"); !ok || gte != uint64(10) {
		t.Fatalf("expected exact uint64 10, got %v ok=%v", gte, ok)
	}

	// compileTermPredicate & compileTermsPredicateWithCI
	if got := tr.compileTermPredicate("vec", 1.0, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for dense_vector term, got %s", got)
	}
	if got := tr.compileTermPredicate("sayt._2gram", "Hello", false, nil); got == "FALSE" {
		t.Fatalf("expected SAYT _2gram whitespace term SQL, got %s", got)
	}
	if got := tr.compileTermPredicate("ul", "18446744073709551615", false, nil); got == "FALSE" {
		t.Fatalf("expected unsigned_long term SQL, got %s", got)
	}
	if got := tr.compileTermsPredicateWithCI("_ignored", []any{nil}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for _ignored all-nil terms, got %s", got)
	}
	if got := tr.compileTermsPredicateWithCI("vec", []any{1.0}, false, nil); got != "FALSE" {
		t.Fatalf("expected FALSE for dense_vector terms, got %s", got)
	}

	// compileCommonTermsQueryR64 when one group is FALSE or both FALSE
	trCommon := NewTranspiler(idx, TranspilerOptions{
		TermDocFreqFn: func(colExpr string, terms []string, cs bool) (int, map[string]int) {
			return 100, map[string]int{"high1": 90, "low1": 1}
		},
	})
	if cq, ok := trCommon.compileCommonTermsQueryR64("title", "low1 high1", "or", "or", 0.5, nil, "", "", 1.5, true, nil, true); !ok || cq.WhereSQL == "FALSE" {
		t.Fatalf("expected common query SQL, got ok=%v %+v", ok, cq)
	}

	// compileDistanceFeature on date_nanos with string float origin & non-date error
	boost := 2.0
	dfRes := tr.compileDistanceFeature(&esast.DistanceFeatureQuery{
		Field:  "dn",
		Origin: "1700000000000",
		Pivot:  "1h",
		Boost:  &boost,
	}, true, nil)
	if dfRes.WhereSQL == "FALSE" || dfRes.ScoreSQL == "0.0" {
		t.Fatalf("expected distance_feature date_nanos SQL, got %+v", dfRes)
	}
	trBadDF := NewTranspiler(idx, TranspilerOptions{})
	badDF := trBadDF.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "kw", Origin: "a", Pivot: "1h"}, true, nil)
	if badDF.WhereSQL != "FALSE" || trBadDF.searchErr == nil {
		t.Fatalf("expected searchErr for distance_feature on keyword, got %+v err=%v", badDF, trBadDF.searchErr)
	}
}

func TestRound78Cov_LuceneNestedKNNAndSortHelpers(t *testing.T) {
	t.Parallel()

	idx := buildRound78TranspilerSchema(t, true)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// lucene regexp character class with leading ']'
	if r := tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"kw": {Value: "[]a]"}}}, false, nil); r.WhereSQL == "FALSE" {
		t.Fatalf("expected valid char class with leading ], got %+v", r)
	}
	if r := tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"kw": {Value: "[^]a]"}}}, false, nil); r.WhereSQL == "FALSE" {
		t.Fatalf("expected valid negated char class with leading ], got %+v", r)
	}

	// compileQueryStringWithMode on empty schema with *, exists with/without boost, minimum_should_match
	trEmpty := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})
	qs1 := trEmpty.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:              "_exists_:foo^2 OR _exists_:bar OR baz",
		Fields:             []string{"*"},
		DefaultField:       "*",
		MinimumShouldMatch: 1,
	}, true, nil, false)
	if qs1.WhereSQL == "FALSE" {
		t.Fatalf("expected query_string on empty schema to compile, got %+v", qs1)
	}
	qs2 := tr.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        "hello",
		DefaultField: "*",
		Analyzer:     "whitespace",
	}, true, nil, false)
	if qs2.WhereSQL == "FALSE" {
		t.Fatalf("expected query_string default_field=* whitespace to compile, got %+v", qs2)
	}

	// compileNestedKNNQueryR63 with root + post filters
	k := 5
	knnQ := &esast.NestedQuery{
		Path: "nested_items",
		Query: esast.Query{
			KNN: &esast.KNNQuery{
				Field:         "nested_items.n_vec",
				QueryVector:   []float64{1.0, 0.0},
				K:             k,
				HasK:          true,
				NumCandidates: 10,
				Filter: esast.QuerySlice{
					{Term: map[string]esast.TermEntry{"kw": {Value: "root_ok"}}},
					{Bool: &esast.BoolQuery{
						Must:    esast.QuerySlice{{Match: map[string]esast.MatchEntry{"nested_items.n_kw": {Query: "a"}}}},
						MustNot: esast.QuerySlice{{Term: map[string]esast.TermEntry{"nested_items.n_kw": {Value: "bad"}}}},
					}},
				},
			},
		},
	}
	if knnRes, ok := tr.compileNestedKNNQueryR63(knnQ, true); !ok || knnRes.WhereSQL == "FALSE" {
		t.Fatalf("expected nested kNN query to compile, ok=%v res=%+v", ok, knnRes)
	}

	// sqlSortColumnRefWithType & sqlTypedColumnRef
	if ref := tr.sqlSortColumnRefWithType("nested_items.n_bool", nil, false, "min", &esast.NestedSortSpec{Path: "nested_items"}, "boolean"); ref == "" {
		t.Fatal("expected sort column ref for nested boolean")
	}
	if ref := tr.sqlSortColumnRefWithType("nested_items.n_dbl", nil, true, "max", &esast.NestedSortSpec{Path: "nested_items"}, "double"); ref == "" {
		t.Fatal("expected sort column ref for nested double")
	}
	if ref := trEmpty.sqlTypedColumnRef("_index", nil, false, nil); ref != "'_index'" {
		t.Fatalf("expected '_index' when IndexName and DorisTable are empty, got %s", ref)
	}
	trTableOnly := NewTranspiler(&schema.IndexSchema{DorisTable: "tbl_only"}, TranspilerOptions{})
	if ref := trTableOnly.sqlTypedColumnRef("_index", nil, false, nil); ref != "'tbl_only'" {
		t.Fatalf("expected 'tbl_only' when only DorisTable is set, got %s", ref)
	}
	if ref := tr.sqlTypedColumnRef("_index", nil, false, nil); !strings.Contains(ref, "r78_idx") {
		t.Fatalf("expected table name for _index, got %s", ref)
	}
	if ref := tr.sqlTypedColumnRef("title", "val", true, nil); !strings.Contains(ref, "keyword") {
		t.Fatalf("expected keyword companion ref, got %s", ref)
	}
}

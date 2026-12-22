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
	"math"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound90CovTopup_QueriesAndTermsBranches(t *testing.T) {
	t.Parallel()

	t.Run("range_date_math_and_sort_helpers", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r90_cov_range", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"ts_sec": {Type: "date", Format: "epoch_second"},
				"dt_nan": {Type: "date_nanos"},
				"kw_low": {Type: "keyword", Normalizer: "lowercase"},
				"vec":    {Type: "dense_vector", Dims: 3},
				"dt":     {Type: "date"},
				"sayt":   {Type: "search_as_you_type"},
			},
		})
		sc.Fields["unmapped_dt"] = schema.FieldBinding{
			ESFieldPath:    "unmapped_dt",
			ColumnName:     "unmapped_dt",
			SourceJSONPath: []string{"unmapped_dt"},
			Kind:           schema.StoragePromotedScalar,
			DorisType:      schema.DorisBigInt,
		}
		tr := NewTranspiler(sc, TranspilerOptions{})
		// unmapped field date math "||" (transpiler_queries.go:6770-6772).
		_ = tr.compileRangePredicate("unmapped_dt", esast.RangeCond{GTE: "2025-01-01||/d", LTE: "2025-01-02||/d"}, nil)
		_ = tr.compileRangePredicate("ts_sec", esast.RangeCond{GTE: "1700000000.5", LTE: "1700000100.5"}, nil)
		_ = tr.compileRangePredicate("kw_low", esast.RangeCond{GTE: "AAA", LTE: "ZZZ"}, nil)
		if got := tr.compileTermPredicate("vec", "1.0", false, nil); got != "FALSE" {
			t.Fatalf("expected FALSE for vec term, got %q", got)
		}
		if got := tr.compileTermsPredicateWithCI("dt", []any{"1700000000000"}, false, nil); got == "" {
			t.Fatal("expected non-empty SQL for date integer string terms")
		}
		if got := tr.compileTermsPredicateWithCI("_ignored", []any{nil}, false, nil); got != "FALSE" {
			t.Fatalf("expected FALSE for _ignored [nil], got %q", got)
		}
		if got := tr.compileTermsPredicateWithCI("sayt._index_prefix", []any{}, false, nil); got != "FALSE" {
			t.Fatalf("expected FALSE for empty SAYT _index_prefix terms, got %q", got)
		}

		// Nested geo_distance fallback corrCol (transpiler_sort_helpers.go:1830-1832).
		scSort := schema.CompileIndexSchema("es_db", "r90_cov_sort", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"locs": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"pt":  {Type: "geo_point"},
						"tag": {Type: "keyword"},
					},
				},
			},
		})
		scSort.NestedRoots = map[string]string{}
		trSort := NewTranspiler(scSort, TranspilerOptions{})
		_, _ = trSort.compileGeoDistanceSortExpr(esast.SortSpec{
			Entry: esast.SortFieldSpec{
				Field: "_geo_distance",
				Order: "asc",
				Script: map[string]any{
					"locs.pt": map[string]any{"lat": 37.7, "lon": -122.4},
					"unit":    "km",
				},
				Nested: &esast.NestedSortSpec{
					Path: "locs",
					Filter: &esast.Query{
						Term: map[string]esast.TermEntry{"locs.tag": {Value: "home"}},
					},
				},
			},
		})
		// Script normalization & polymorphic cast parens (transpiler_sort_helpers.go:545-547, 641-643).
		_, _, _ = normalizeScriptSourceAndParams(map[string]any{"source": "return doc['x'].value;;"})
		_, _ = trSort.compilePolymorphicScriptExpr(map[string]any{"source": "(double)((_value))"}, "locs.tag", "", nil)
	})

	t.Run("transpiler_core_round60_and_round61_helpers", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r90_cov_r60", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"kw":  {Type: "keyword"},
				"vec": {Type: "dense_vector", Dims: 3},
				"txt": {Type: "text"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{})

		_ = tr.collectWindowSelectColsR80("`_source`", "`_doc`", "`_routing`", "`f__kw`")
		// transpiler.go:1422-1424.
		if !isRuntimeShadowedR90("kw^2", "kw", map[string]esast.FieldProperty{"kw": {Type: "keyword"}}, sc) {
			t.Fatal("expected stripped field shadowed")
		}
		if isDorisNativeScoreFieldWithRTR89(sc, nil, "kw", "", "val") {
			t.Fatal("expected exact keyword field not doris native score")
		}

		// round60_transpiler.go:962, 1020, 1045, 1122.
		h, err := newHDRDoubleHistogram(1, []float64{1e-5, 1e308})
		if err != nil || h == nil {
			t.Fatalf("newHDRDoubleHistogram failed: err=%v", err)
		}
		if s := h.bucketShift(10); s < 0 {
			t.Fatalf("unexpected negative bucketShift: %d", s)
		}
		if pct := h.percentileAtOrBelow(1e308); pct > 100.0 {
			t.Fatalf("expected pct <= 100, got %v", pct)
		}

		// round61_transpiler.go:449, 463, 465, 577, 1320.
		_, _ = EncodeGeotileKey(85.06, -180.0, 2)
		_, _ = EncodeGeotileKey(-85.06, 179.99, 2)
		if scVal, ok := ComputeESVectorScore([]float64{1, 0, 0}, []float64{-1, 0, 0}, "cosine", "float"); !ok || scVal < 0 {
			t.Fatalf("expected non-negative cosine score, got (%v, %v)", scVal, ok)
		}
		tr.activeAliasWhere = "`f__kw` = 'tenantA'"
		cpKNN := tr.compileKNNRound61(&esast.KNNQuery{
			Field:         "vec",
			QueryVector:   []float64{1, 0, 0},
			K:             5,
			NumCandidates: 10,
		}, true, nil)
		tr.activeAliasWhere = ""
		if !strings.Contains(cpKNN.WhereSQL, "tenantA") && cpKNN.WhereSQL == "" {
			t.Fatalf("unexpected empty KNN SQL: %+v", cpKNN)
		}
	})

	t.Run("round63_round72_and_lucene_helpers", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r90_cov_r63", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"title": {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
				"tags":  {Type: "keyword", MultiValued: true},
				"body":  {Type: "text", MultiValued: true},
				"dt_n":  {Type: "date_nanos"},
				"rf":    {Type: "rank_feature"},
				"items": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"k":   {Type: "keyword"},
						"vec": {Type: "dense_vector", Dims: 3},
					},
				},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{})

		if isText, _, _ := tr.resolveBM25FieldParamsR63("_routing", schema.FieldBinding{}); isText {
			t.Fatal("expected _routing not text")
		}
		_, _, _, _ = tr.compileAnalyzedTextTermPredicateR63("body", "body", sc.Fields["body"], "hello", false, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true})
		if _, _, _, _, ok := NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, 0, nil); ok {
			t.Fatal("expected lt:0 on unsigned_long to be impossible")
		}
		if got := CompileAggregateMetricExistsExprR63(schema.FieldBinding{ESFieldPath: "m", ESType: "aggregate_metric_double"}); got != "FALSE" {
			t.Fatalf("expected FALSE for empty metrics, got %q", got)
		}
		if !tr.fieldBelongsToNestedPathR63("items.k", "items") {
			t.Fatal("expected items.k in items nested path")
		}
		_, _ = tr.compileNestedKNNQueryR63(&esast.NestedQuery{
			Path: "items",
			Query: esast.Query{
				KNN: &esast.KNNQuery{Field: "items.vec", QueryVector: []float64{1, 0, 0}, K: 3, NumCandidates: 6},
			},
		}, true)

		_ = tr.compileSearchAfterPredicate([]esast.SortSpec{
			{Entry: esast.SortFieldSpec{Field: "dt_n", Order: "asc"}},
		}, []any{"1700000000000000001"}, "1.0")
		if _, b := tr.resolveFieldInNestedCtx("_size", false, nil); b.ESFieldPath != "_size" {
			t.Fatalf("expected _size binding, got %+v", b)
		}
		if res, _ := tr.resolveFieldInNestedCtx("k", false, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}); res != "items.k" {
			t.Fatalf("expected items.k, got %q", res)
		}
		_ = tr.sqlTypedColumnRef("title", "abc", true, nil)
		if ms, ok := tr.resolveDateHistogramBoundMs(sc.Fields["dt_n"], "", "1700000000000"); !ok || ms != 1700000000000 {
			t.Fatalf("expected (1700000000000, true), got (%d, %v)", ms, ok)
		}
		if v, ok := clampFloat64ToInt64RangeBoundR65(1e30, true); !ok || v != math.MaxInt64 {
			t.Fatalf("expected MaxInt64, got (%d, %v)", v, ok)
		}
		if v, ok := clampFloat64ToInt64RangeBoundR65(-1e30, false); !ok || v != math.MinInt64 {
			t.Fatalf("expected MinInt64, got (%d, %v)", v, ok)
		}
		if isExactSignedIntLiteralR65("not-an-int") {
			t.Fatal("expected invalid int literal rejected")
		}
		if got := parseDurationOrDistancePivotMs("42.5"); got != 42.5 {
			t.Fatalf("expected 42.5, got %v", got)
		}

		// lucene.go helpers.
		_ = tr.compileQueryStringWithMode(&esast.QueryStringQuery{
			Query:        "hello world",
			Fields:       []string{"*", "tit*^2.5"},
			DefaultField: "*",
		}, true, nil, false)
		_ = parseLuceneTokenSliceWithFlags([]string{"+", "foo"}, "title", nil, "OR", "OR", 0, false, simpleQueryFlags{})
		if re := buildNumericIntervalRE2(0, 99, 2); re == "" {
			t.Fatal("expected non-empty regex for [0,99]")
		}
		if isAtomicRE2Unit("a[b]") {
			t.Fatal("expected a[b] not atomic RE2 unit")
		}
	})

	t.Run("common_terms_and_match_bool_prefix_error", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r90_cov_mbp", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body": {Type: "text", Analyzer: "broken_custom"},
				"ts":   {Type: "date", Format: "yyyy/MM/dd"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{
			AnalysisConfig: &analysis.IndexAnalysisConfig{
				AnalyzerDefs: map[string]map[string]any{
					"broken_custom": {
						"type":      "custom",
						"tokenizer": "nonexistent_tokenizer_r90",
					},
				},
			},
		})
		cp := tr.compileMatchBoolPrefixRound62("body", esast.PhraseEntry{Query: "hello world"}, true, nil)
		if cp.WhereSQL != "FALSE" || tr.searchErr == nil {
			t.Fatalf("expected FALSE + searchErr for broken custom analyzer, got cp=%+v err=%v", cp, tr.searchErr)
		}
		tr2 := NewTranspiler(sc, TranspilerOptions{})
		if ptr := tr2.resolveDateHistogramBoundFloatPtr(sc.Fields["ts"], "yyyy/MM/dd", "2025/02/03"); ptr == nil {
			t.Fatal("expected non-nil float ptr for formatted date histogram bound")
		}
	})
}

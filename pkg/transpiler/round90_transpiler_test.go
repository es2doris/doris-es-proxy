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

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound90_Doris41AndParityFixes(t *testing.T) {
	t.Parallel()

	t.Run("effective_doris_scalar_type_largeint_array", func(t *testing.T) {
		t.Parallel()
		b := schema.FieldBinding{DorisType: schema.DorisLargeIntArray, ESType: "unsigned_long"}
		if got := effectiveDorisScalarType(b); got != schema.DorisLargeInt {
			t.Fatalf("effectiveDorisScalarType(DorisLargeIntArray) = %q, want %q", got, schema.DorisLargeInt)
		}
	})

	t.Run("match_and_phrase_guard_untokenized_columns_and_tilde", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r90_ft", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body": {Type: "text"},
				"wc":   {Type: "wildcard"},
				"ver":  {Type: "version"},
				"sem":  {Type: "semantic_text"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{})
		// Text column still uses MATCH_*
		cText := tr.compileMatchField("body", "hello world", "or", 1.0, false, nil)
		if !cText.UsesFulltextMatch || !strings.Contains(cText.WhereSQL, "MATCH_ANY") {
			t.Fatalf("expected MATCH_ANY on text field, got %+v", cText)
		}
		// Untokenized columns must NOT emit MATCH_*
		for _, f := range []string{"wc", "ver", "sem"} {
			cm := tr.compileMatchField(f, "hello world", "and", 1.0, false, nil)
			if cm.UsesFulltextMatch || strings.Contains(cm.WhereSQL, "MATCH_") {
				t.Fatalf("compileMatchField(%s) unexpectedly emitted MATCH_*: %+v", f, cm)
			}
			cp := tr.compileMatchPhraseField(f, "hello world", 0, 1.0, false, false, nil)
			if cp.UsesFulltextMatch || strings.Contains(cp.WhereSQL, "MATCH_") {
				t.Fatalf("compileMatchPhraseField(%s) unexpectedly emitted MATCH_*: %+v", f, cp)
			}
			cpp := tr.compileMatchPhraseField(f, "hello world", 0, 1.0, true, false, nil)
			if cpp.UsesFulltextMatch || strings.Contains(cpp.WhereSQL, "MATCH_") {
				t.Fatalf("compileMatchPhrasePrefix(%s) unexpectedly emitted MATCH_*: %+v", f, cpp)
			}
		}
		// Tilde in queryStr with slop > 0 must NOT emit MATCH_PHRASE
		cpTilde := tr.compileMatchPhraseField("body", "foo~bar baz", 2, 1.0, false, false, nil)
		if cpTilde.UsesFulltextMatch || strings.Contains(cpTilde.WhereSQL, "MATCH_PHRASE") {
			t.Fatalf("expected slop>0 with '~' to bypass MATCH_PHRASE, got %+v", cpTilde)
		}
	})

	t.Run("runtime_source_date_preserves_timezone_offset", func(t *testing.T) {
		t.Parallel()
		ms := sqlRuntimeSourceDateMillisExpr("`s`")
		ns := sqlRuntimeSourceDateNanosExpr("`s`")
		for name, expr := range map[string]string{"millis": ms, "nanos": ns} {
			if strings.Contains(expr, "SUBSTRING(") || strings.Contains(expr, "REPLACE(`s`, 'Z'") {
				t.Fatalf("%s expr should not truncate or strip Z: %s", name, expr)
			}
			if !strings.Contains(expr, `REGEXP_REPLACE(`+"`s`"+`, '(\\.[0-9]{6})[0-9]+', '$1')`) {
				t.Fatalf("%s expr missing fractional clamping REGEXP_REPLACE: %s", name, expr)
			}
		}
		if !strings.Contains(ns, `REGEXP_EXTRACT(`+"`s`"+`, '\\.[0-9]{6}([0-9]{1,3})', 1)`) {
			t.Fatalf("nanos expr missing sub-microsecond REGEXP_EXTRACT: %s", ns)
		}
	})

	t.Run("terms_order_unified_date_bigint_and_semijoin_guard", func(t *testing.T) {
		t.Parallel()
		// Single-key/direction validation consistency
		cases := []struct {
			name string
			spec *esast.TermsAggSpec
			want bool
		}{
			{"nil", nil, true},
			{"multi_key_single_map", &esast.TermsAggSpec{Order: map[string]any{"_count": "desc", "_key": "asc"}}, false},
			{"bad_dir", &esast.TermsAggSpec{Order: map[string]any{"_count": "sideways"}}, false},
			{"non_string_dir", &esast.TermsAggSpec{Order: map[string]any{"_count": 123}}, false},
			{"multi_pair_slice", &esast.TermsAggSpec{Order: []map[string]any{{"_count": "desc"}, {"_key": "asc"}}}, true},
			{"empty_map_in_slice", &esast.TermsAggSpec{Order: []map[string]any{{}}}, false},
			{"empty_slice", &esast.TermsAggSpec{Order: []map[string]any{}}, false},
		}
		for _, tc := range cases {
			_, gotSimple := resolveSimpleTermsOrderR90(tc.spec, schema.FieldBinding{ESType: "keyword"})
			if gotSimple != tc.want {
				t.Fatalf("%s: resolveSimpleTermsOrderR90 simple = %v, want %v", tc.name, gotSimple, tc.want)
			}
			if gotLegacy := termsOrderIsSimpleCountOrKeyR80(tc.spec); gotLegacy != tc.want {
				t.Fatalf("%s: termsOrderIsSimpleCountOrKeyR80 = %v, want %v", tc.name, gotLegacy, tc.want)
			}
		}

		// date & date_nanos must sort as BIGINT
		for _, dt := range []string{"date", "date_nanos"} {
			ord, ok := resolveSimpleTermsOrderR90(&esast.TermsAggSpec{Order: map[string]any{"_key": "asc"}}, schema.FieldBinding{ESType: dt})
			if !ok || !strings.Contains(ord, "TRY_CAST(`_bucket_key` AS BIGINT) ASC") {
				t.Fatalf("expected BIGINT key sort for %s, got (%q, %v)", dt, ord, ok)
			}
		}

		// useSemiJoin must be disabled when MissingOrder or ValueType is set
		sc := schema.CompileIndexSchema("es_db", "r90_aggs", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"cat": {Type: "keyword"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{})
		base := &esast.SearchRequest{
			Aggs: map[string]esast.AggSpec{
				"c": {
					Terms: &esast.TermsAggSpec{Field: "cat", MissingOrder: "first"},
					Aggs:  map[string]esast.AggSpec{"sub": {Terms: &esast.TermsAggSpec{Field: "cat"}}},
				},
			},
		}
		planMissing, err := tr.BuildSearchPlan(base)
		if err != nil {
			t.Fatalf("BuildSearchPlan(missing_order) err: %v", err)
		}
		if strings.Contains(planMissing.AggsSQL, "IN (SELECT `_bucket_key`") {
			t.Fatalf("expected semi-join disabled for missing_order, got SQL: %s", planMissing.AggsSQL)
		}
		base.Aggs["c"].Terms.MissingOrder = ""
		base.Aggs["c"].Terms.ValueType = "string"
		planVT, err := tr.BuildSearchPlan(base)
		if err != nil {
			t.Fatalf("BuildSearchPlan(value_type) err: %v", err)
		}
		if strings.Contains(planVT.AggsSQL, "IN (SELECT `_bucket_key`") {
			t.Fatalf("expected semi-join disabled for value_type, got SQL: %s", planVT.AggsSQL)
		}
	})

	t.Run("literal_caret_and_index_level_runtime_shadowing", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r90_rt", &esast.MappingSpec{
			Runtime: map[string]esast.FieldProperty{
				"idx_rt":   {Type: "keyword"},
				"body^2.0": {Type: "keyword"},
			},
			Properties: map[string]esast.FieldProperty{
				"body":  {Type: "text"},
				"title": {Type: "text"},
			},
		})
		reqRT := map[string]esast.FieldProperty{
			"title^3": {Type: "keyword"},
		}
		if isDorisNativeScoreFieldWithRTR89(sc, reqRT, "body^2.0", "", "foo") {
			t.Fatal("expected index-level literal caret runtime field body^2.0 to disable native score")
		}
		if isDorisNativeScoreFieldWithRTR89(sc, reqRT, "title^3", "", "foo") {
			t.Fatal("expected request-level literal caret runtime field title^3 to disable native score")
		}
		if !isDorisNativeScoreFieldWithRTR89(sc, reqRT, "body", "", "foo") {
			t.Fatal("expected unshadowed base field body to stay native-score eligible")
		}
		tr := NewTranspiler(sc, TranspilerOptions{RuntimeMappings: reqRT})
		if tr.isDoris4SearchableField("idx_rt") {
			t.Fatal("expected index-level runtime field idx_rt to be non-searchable by Doris 4 SEARCH")
		}
		if tr.isDoris4SearchableField("body^2.0") {
			t.Fatal("expected literal caret index-level runtime field body^2.0 to be non-searchable by Doris 4 SEARCH")
		}
		if tr.isDoris4SearchableField("title^3") {
			t.Fatal("expected literal caret request-level runtime field title^3 to be non-searchable by Doris 4 SEARCH")
		}
	})

	t.Run("geoshape_contains_falls_back_to_exists_for_shape_fields", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r90_geo", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"area": {Type: "geo_shape"},
				"pt":   {Type: "geo_point"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{})
		circle := map[string]any{"type": "circle", "coordinates": []any{0.0, 0.0}, "radius": "10km"}
		poly := map[string]any{"type": "polygon", "coordinates": []any{[]any{[]any{0.0, 0.0}, []any{1.0, 0.0}, []any{1.0, 1.0}, []any{0.0, 0.0}}}}
		for _, shp := range []map[string]any{circle, poly} {
			gotShape := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "area", Shape: shp, Relation: "CONTAINS"}, false, nil)
			if gotShape.WhereSQL == "FALSE" {
				t.Fatalf("expected geo_shape CONTAINS to fall back to exists predicate, got FALSE for %v", shp["type"])
			}
			gotPt := tr.compileGeoShape(&esast.GeoShapeQuery{Field: "pt", Shape: shp, Relation: "CONTAINS"}, false, nil)
			if gotPt.WhereSQL != "FALSE" {
				t.Fatalf("expected geo_point CONTAINS to remain FALSE, got %s for %v", gotPt.WhereSQL, shp["type"])
			}
		}
	})

	t.Run("wildcard_case_sensitivity_for_keyword_and_normalizer", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r90_wc", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"kw":      {Type: "keyword"},
				"kw_lc":   {Type: "keyword", Normalizer: "lc_norm"},
				"wc":      {Type: "wildcard"},
				"flat":    {Type: "flattened"},
				"body":    {Type: "text"},
				"kw_text": {Type: "text", Analyzer: "keyword"},
			},
		})
		sc.AnalysisConfig = &analysis.IndexAnalysisConfig{
			NormalizerDefs: map[string]map[string]any{
				"lc_norm": {"type": "custom", "filter": []any{"lowercase"}},
			},
		}
		kwLC := sc.Fields["kw_lc"]
		kwLC.LowercaseNormalizer = true
		sc.Fields["kw_lc"] = kwLC
		tr := NewTranspiler(sc, TranspilerOptions{})
		cases := []struct {
			q      *esast.QueryStringQuery
			field  string
			wantCI bool
		}{
			{&esast.QueryStringQuery{Query: "kw:Foo*"}, "kw", false},
			{&esast.QueryStringQuery{Query: "kw_lc:Foo*"}, "kw_lc", true},
			{&esast.QueryStringQuery{Query: "wc:Foo*"}, "wc", false},
			{&esast.QueryStringQuery{Query: "flat:Foo*"}, "flat", false},
			{&esast.QueryStringQuery{Query: "body:Foo*"}, "body", true},
			{&esast.QueryStringQuery{Query: "kw_text:Foo*"}, "kw_text", false},
			{&esast.QueryStringQuery{Query: "body:Foo*", Analyzer: "keyword"}, "body", false},
		}
		for _, tc := range cases {
			flags := parseSimpleQueryFlags(tc.q.Flags, false)
			flags.analyzer = tc.q.Analyzer
			flags.isCaseSensitiveWildcardField = func(fname string) bool {
				if strings.EqualFold(flags.analyzer, "whitespace") || strings.EqualFold(flags.analyzer, "keyword") {
					return true
				}
				_, b := tr.resolveFieldInNestedCtx(fname, false, nil)
				effAn := effectiveFieldSearchAnalyzer(b)
				isExactOrWS := strings.HasSuffix(fname, ".keyword") ||
					b.ESType == "keyword" || b.ESType == "constant_keyword" || b.ESType == "wildcard" || b.ESType == "flattened" ||
					strings.EqualFold(effAn, "whitespace") || strings.EqualFold(effAn, "keyword")
				return isExactOrWS && !b.EffectiveLowercase(true)
			}
			ast := parseSimpleLuceneToASTWithFlags(tc.q.Query, "_all_text", nil, "OR", 0, false, flags)
			var we esast.WildcardEntry
			var ok bool
			var findWC func(q esast.Query)
			findWC = func(q esast.Query) {
				if ok {
					return
				}
				if e, found := q.Wildcard[tc.field]; found {
					we, ok = e, true
					return
				}
				if q.Bool != nil {
					for _, sub := range q.Bool.Must {
						findWC(sub)
					}
					for _, sub := range q.Bool.Should {
						findWC(sub)
					}
				}
			}
			findWC(ast)
			if !ok {
				t.Fatalf("expected wildcard on %q for %q, got %+v", tc.field, tc.q.Query, ast)
			}
			if we.CaseInsensitive != tc.wantCI {
				t.Fatalf("query %q field %q CaseInsensitive=%v wantCI=%v", tc.q.Query, tc.field, we.CaseInsensitive, tc.wantCI)
			}
		}
		// Also verify end-to-end compileQueryStringWithMode SQL reflects case sensitivity on exact/keyword/wildcard/flattened/normalizer fields.
		for _, tc := range cases[:len(cases)-1] {
			cq := tr.compileQueryStringWithMode(tc.q, false, nil, false)
			gotCI := strings.Contains(strings.ToUpper(cq.WhereSQL), "LOWER(") || strings.Contains(cq.WhereSQL, "(?i)")
			if gotCI != tc.wantCI {
				t.Fatalf("compileQueryStringWithMode(%q) field %q gotCI=%v wantCI=%v sql=%s", tc.q.Query, tc.field, gotCI, tc.wantCI, cq.WhereSQL)
			}
		}
	})

	t.Run("pipeline_agg_spec_unit_roundtrip", func(t *testing.T) {
		t.Parallel()
		var p esast.PipelineAggSpec
		if err := json.Unmarshal([]byte(`{"buckets_path":"sales","unit":"1d"}`), &p); err != nil {
			t.Fatalf("Unmarshal PipelineAggSpec failed: %v", err)
		}
		if p.Unit != "1d" {
			t.Fatalf("expected Unit == 1d, got %q", p.Unit)
		}
	})
}

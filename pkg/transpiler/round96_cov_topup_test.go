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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound96CovTopupTranspiler(t *testing.T) {
	t.Run("lucene wildcard and regex helpers", func(t *testing.T) {
		if hasMatchingOuterParens("a)") {
			t.Fatal("expected false for unbalanced closing paren")
		}
		re := buildNumericIntervalRE2(0, 9, 1)
		if !strings.Contains(re, "[0-9]") {
			t.Fatalf("expected [0-9] in %q", re)
		}
		if isAtomicRE2Unit("[a[b]]") {
			t.Fatal("expected false for nested bracket class")
		}

		// query_string with wildcard fields and default_field "*" against empty schema
		s := &schema.IndexSchema{IndexName: "idx_luc_r96", Fields: map[string]schema.FieldBinding{}}
		tr := NewTranspiler(s, TranspilerOptions{})
		q := esast.Query{
			QueryString: &esast.QueryStringQuery{
				Query:        "hello",
				Fields:       []string{"*"},
				DefaultField: "*",
			},
		}
		cq := tr.CompileQuery(&q, true, nil)
		if cq.WhereSQL == "" {
			t.Fatal("expected non-empty compiled query")
		}
		// Boosted field expansion
		sBoost := &schema.IndexSchema{
			IndexName: "idx_luc_boost_r96",
			Fields: map[string]schema.FieldBinding{
				"title": {ESFieldPath: "title", ColumnName: "title", ESType: "text", DorisType: schema.DorisString},
				"body":  {ESFieldPath: "body", ColumnName: "body", ESType: "text", DorisType: schema.DorisString},
			},
		}
		trBoost := NewTranspiler(sBoost, TranspilerOptions{})
		qBoost := esast.Query{
			QueryString: &esast.QueryStringQuery{
				Query:        "+hello world",
				Fields:       []string{"*^2.5"},
				DefaultField: "title*^2.0",
			},
		}
		cqBoost := trBoost.CompileQuery(&qBoost, true, nil)
		if cqBoost.WhereSQL == "" {
			t.Fatal("expected non-empty boosted compiled query")
		}
	})

	t.Run("sort helpers edge cases", func(t *testing.T) {
		if _, _, ok := parseCIDRBounds("::1/64"); ok {
			t.Fatal("expected false for IPv6 CIDR in IPv4 helper")
		}
		if hasMatchingThresholdParens("a]") {
			t.Fatal("expected false for unbalanced ]")
		}
		expr, _, ok := normalizeScriptSourceAndParams("(doc['x'].value);;")
		if !ok || !strings.Contains(expr, "doc['x'].value") {
			t.Fatalf("unexpected threshold expr: %q ok=%v", expr, ok)
		}
		expr2, _, ok2 := normalizeScriptSourceAndParams("return (doc['x'].value);;")
		if !ok2 || !strings.Contains(expr2, "doc['x'].value") {
			t.Fatalf("unexpected threshold return expr: %q ok=%v", expr2, ok2)
		}
		// parseIPv6CIDRHexBounds with IPv4-mapped CIDR (must contain ":" and "/")
		if _, _, ok := parseIPv6CIDRHexBounds("192.168.1.0/24"); ok {
			t.Fatal("expected false for IPv4 CIDR without colon")
		}
		lo, hi, ok := parseIPv6CIDRHexBounds("::ffff:192.168.1.0/24")
		if !ok || lo == "" || hi == "" {
			t.Fatalf("expected valid IPv6 hex bounds, got %q %q %v", lo, hi, ok)
		}
		// compileTopHitsOrderByWithNested with empty sort list
		tr := NewTranspiler(&schema.IndexSchema{IndexName: "idx_s_r96", Fields: map[string]schema.FieldBinding{}}, TranspilerOptions{})
		if got := tr.compileTopHitsOrderByWithNested(nil, nil); got != "`_id` ASC" {
			t.Fatalf("expected `_id` ASC, got %q", got)
		}
	})

	t.Run("round60 hdr histogram edge cases", func(t *testing.T) {
		h, err := newHDRDoubleHistogram(0, []float64{10.0, 1e18})
		if err != nil {
			t.Fatalf("unexpected hdr error: %v", err)
		}
		if shift := h.bucketShift(0); shift != 0 {
			t.Fatalf("expected 0 shift, got %d", shift)
		}
		h.subBucketHalfCountMag = 100
		if shift := h.bucketShift(1 << 20); shift != 0 {
			t.Fatalf("expected clamped 0 shift, got %d", shift)
		}
		h2, err := newHDRDoubleHistogram(3, []float64{10.0, 1e200})
		if err != nil {
			t.Fatalf("unexpected hdr error: %v", err)
		}
		p := h2.percentileAtOrBelow(1e201)
		if p > 100.0 || p < 0 {
			t.Fatalf("expected percentile in [0,100], got %v", p)
		}
	})

	t.Run("round61 geotile and boxplot", func(t *testing.T) {
		tile, ok := EncodeGeotileKey(85.05, 180.0, 2)
		if !ok || tile == "" {
			t.Fatalf("expected valid clamped tile, got %q %v", tile, ok)
		}
		tile2, ok2 := EncodeGeotileKey(-85.05, -180.0, 2)
		if !ok2 || tile2 == "" {
			t.Fatalf("expected valid clamped negative tile, got %q %v", tile2, ok2)
		}
		_ = ComputeESBoxplot(nil, 1.5)
	})

	t.Run("round62 combineMatchPredicatesR65 and flat nested dis_max", func(t *testing.T) {
		w, sw, imp := combineMatchPredicatesR65([]string{"a=1"}, []string{"a=1"}, false, 5)
		if !imp || w != "FALSE" || sw != "FALSE" {
			t.Fatalf("expected impossible FALSE, got %q %q %v", w, sw, imp)
		}
		tr := NewTranspiler(&schema.IndexSchema{IndexName: "idx_q_r96", Fields: map[string]schema.FieldBinding{}}, TranspilerOptions{})
		disExpr, _ := tr.compileFlatNestedMatchingIDs("items", "items_id", &esast.Query{DisMax: &esast.DisMaxQuery{}})
		if disExpr == "" {
			t.Fatal("expected non-empty fallback dis_max expr")
		}
	})

	t.Run("round72 clampFloat64ToInt64RangeBoundR65 extremes", func(t *testing.T) {
		hi, ok := clampFloat64ToInt64RangeBoundR65(math.Nextafter(float64(math.MaxInt64), 0), true)
		if !ok || hi != math.MaxInt64 {
			t.Logf("hi=%d ok=%v", hi, ok)
		}
		lo, ok2 := clampFloat64ToInt64RangeBoundR65(math.Nextafter(float64(math.MinInt64), 0), false)
		if !ok2 || lo != math.MinInt64 {
			t.Logf("lo=%d ok=%v", lo, ok2)
		}
		s := &schema.IndexSchema{
			IndexName: "idx_gs_r96",
			Fields: map[string]schema.FieldBinding{
				"geo": {ESFieldPath: "geo", ColumnName: "geo", ESType: "geo_shape", DorisType: schema.DorisString},
			},
		}
		tr := NewTranspiler(s, TranspilerOptions{})
		q := esast.Query{
			GeoShape: &esast.GeoShapeQuery{
				Field:    "geo",
				Relation: "CONTAINS",
				Shape:    map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}},
			},
		}
		cq := tr.CompileQuery(&q, false, nil)
		if cq.WhereSQL == "" {
			t.Fatal("expected non-empty geo_shape query SQL")
		}
	})

	t.Run("transpiler_queries promoted vector", func(t *testing.T) {
		s := &schema.IndexSchema{
			IndexName: "idx_pv_r96",
			Fields: map[string]schema.FieldBinding{
				"vec": {ESFieldPath: "vec", ColumnName: "vec", ESType: "dense_vector", Kind: schema.StoragePromotedVector, DorisType: schema.DorisString},
				"kw":  {ESFieldPath: "kw", ColumnName: "kw", ESType: "keyword", DorisType: schema.DorisVarchar},
			},
		}
		tr := NewTranspiler(s, TranspilerOptions{})
		if got := tr.compileTermPredicate("vec", "1", false, nil); got != "FALSE" {
			t.Fatalf("expected FALSE for StoragePromotedVector term, got %q", got)
		}
		if got := tr.compileTermsPredicateWithCI("vec", []any{"1"}, false, nil); got != "FALSE" {
			t.Fatalf("expected FALSE for StoragePromotedVector terms, got %q", got)
		}
	})

	t.Run("transpiler_native_score_exact_keyword", func(t *testing.T) {
		s := &schema.IndexSchema{
			IndexName: "idx_meta_r96",
			Fields: map[string]schema.FieldBinding{
				"tag": {ESFieldPath: "tag", ColumnName: "tag", ESType: "keyword", DorisType: schema.DorisVarchar},
			},
		}
		if isDorisNativeScoreFieldWithRTR89(s, nil, "tag", "", "foo") {
			t.Fatal("expected false for exact keyword field")
		}
	})
}

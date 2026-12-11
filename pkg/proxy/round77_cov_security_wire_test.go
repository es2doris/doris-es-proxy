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

package proxy

import (
	"container/list"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound77Cov_SecurityFLSGlobsAndQueryStrings(t *testing.T) {
	t.Parallel()

	// collapseGlobStarsR76
	if got := collapseGlobStarsR76("abc"); got != "abc" {
		t.Fatalf("collapseGlobStarsR76(abc) = %q", got)
	}
	if got := collapseGlobStarsR76("a***b**c****"); got != "a*b*c*" {
		t.Fatalf("collapseGlobStarsR76(a***b**c****) = %q", got)
	}

	// globPatternsIntersectR76 & globPatternSubsetR76
	longPat := strings.Repeat("a?", 70)
	if !globPatternsIntersectR76("*", "foo") || !globPatternsIntersectR76("foo", "_all") {
		t.Fatal("expected wildcard intersect true")
	}
	if !globPatternsIntersectR76(longPat, "a") || !globPatternsIntersectR76("a", longPat) {
		t.Fatal("expected oversized pattern intersect to fail open (true)")
	}
	if !globPatternsIntersectR76("a*b?c", "a?b*c") || globPatternsIntersectR76("foo*", "bar*") {
		t.Fatal("unexpected globPatternsIntersectR76 result")
	}

	for _, tc := range []struct {
		sub, sup string
		want     bool
	}{
		{"foo", "*", true},
		{"foo", "_all", true},
		{"a*b", "a*b", true},
		{"abc", "a?c", true},
		{"abcd", "a?c", false},
		{longPat, "a*", false},
		{"a*", longPat, false},
		{"a*", "a**", true},
		{"a", "a*b", false},
		{"a?", "a", false},
		{"a*b", "a*", true},
		{"a*b", "a", false},
		{"a*b", "acb", false},
		{"a?b", "a*b", true},
		{"a?b", "a?b", true},
		{"a?b", "axb", false},
		{"a*b?c*d", "a*?*d", true},
		{"a*b?c*e", "a*?*d", false},
	} {
		if got := globPatternSubsetR76(tc.sub, tc.sup); got != tc.want {
			t.Fatalf("globPatternSubsetR76(%q, %q) = %v, want %v", tc.sub, tc.sup, got, tc.want)
		}
	}

	// flsRuleAllowsFieldR74
	emptyGrantRule := flsRuleR68{hasGrant: true}
	if !flsRuleAllowsFieldR74("", emptyGrantRule) || !flsRuleAllowsFieldR74("_id", emptyGrantRule) {
		t.Fatal("expected empty and metadata field allowed")
	}
	if flsRuleAllowsFieldR74("pub", emptyGrantRule) {
		t.Fatal("expected field denied when hasGrant && len(grants)==0")
	}
	if flsRuleAllowsFieldR74("_all", flsRuleR68{excepts: []string{"secret"}}) {
		t.Fatal("expected _all denied when excepts present")
	}
	if flsRuleAllowsFieldR74("_all_text", flsRuleR68{excepts: []string{"secret"}}) {
		t.Fatal("expected _all_text denied when excepts present")
	}
	wcRule := flsRuleR68{hasGrant: true, grants: []string{"pub_*"}, excepts: []string{"", "pub_secret"}}
	if !flsRuleAllowsFieldR74("pub_ok*", wcRule) || !flsRuleAllowsFieldR74("pub_ok*.keyword", wcRule) {
		t.Fatal("expected pub_ok* and .keyword allowed")
	}
	if flsRuleAllowsFieldR74("pub_*", wcRule) || flsRuleAllowsFieldR74("other_*", wcRule) {
		t.Fatal("expected intersecting except or non-subset wildcard denied")
	}
	if flsRuleAllowsFieldR74("pub_secret*.keyword", flsRuleR68{excepts: []string{"pub_secret"}}) {
		t.Fatal("expected wildcard .keyword intersecting except denied")
	}
	if !flsRuleAllowsFieldR74("any_*", flsRuleR68{}) {
		t.Fatal("expected wildcard allowed under unrestricted rule")
	}

	// Lucene helpers: findFirstUnescapedColonR76, stripLuceneTrailingBoostR76, isExistsOrMissingFieldPrefixR76, extractExistsTargetFieldR76
	if findFirstUnescapedColonR76(`"a:b"`) != -1 || findFirstUnescapedColonR76(`a\:b:c`) != 4 || findFirstUnescapedColonR76(`a[b:c`) != -1 || findFirstUnescapedColonR76(`abc`) != -1 {
		t.Fatal("unexpected findFirstUnescapedColonR76 result")
	}
	if stripLuceneTrailingBoostR76(`foo`) != "foo" || stripLuceneTrailingBoostR76(`foo\^2`) != `foo\^2` ||
		stripLuceneTrailingBoostR76(`foo^`) != "foo^" || stripLuceneTrailingBoostR76(`foo^abc`) != "foo^abc" ||
		stripLuceneTrailingBoostR76(`foo^.`) != "foo^." || stripLuceneTrailingBoostR76(`foo^2.5`) != "foo" {
		t.Fatal("unexpected stripLuceneTrailingBoostR76 result")
	}
	if !isExistsOrMissingFieldPrefixR76("+(_exists_:") || isExistsOrMissingFieldPrefixR76("pub:") || isExistsOrMissingFieldPrefixR76("pub") {
		t.Fatal("unexpected isExistsOrMissingFieldPrefixR76 result")
	}

	// queryStringHasDeniedFieldR75
	rule := flsRuleR68{hasGrant: true, grants: []string{"pub", "pub_*", "http", "https"}, excepts: []string{"pub_secret", "secret"}}
	for _, tc := range []struct {
		q    string
		rule flsRuleR68
		want bool
	}{
		{"", rule, false},
		{`/secret:foo/ AND pub:ok`, rule, false},
		{`+secret:/abc/`, rule, true},
		{`pub:/a\/b/ AND pub:ok`, rule, false},
		{`123:456`, rule, false},
		{`http://example.com AND https://example.com`, rule, false},
		{`http://example.com`, flsRuleR68{excepts: []string{"http"}}, true},
		{`_exists_:pub_secret`, rule, true},
		{`_exists_:"pub_secret"`, rule, true},
		{`_exists_:'pub_secret'`, rule, true},
		{`_exists_: pub_secret`, rule, true},
		{`_exists_: "pub_secret"`, rule, true},
		{`_exists_: 'pub_secret'`, rule, true},
		{`_exists_: "pub_ok" AND _missing_: 'pub_secret'`, rule, true},
		{`_exists_:(pub OR pub_secret)`, rule, true},
		{`_missing_: (pub AND pub_secret)`, rule, true},
		{`_exists_:"pub_secret`, rule, true},
		{`pu\b:ok`, rule, false},
		{`pub_sec\ret:ok`, rule, true},
		{`"secret:val" AND 'secret:val'`, rule, false},
		{`pub:[1 TO 10] AND pub:{a TO z}`, rule, false},
		{`pub:ok | pub_secret:x & pub:z`, rule, true},
		{`pub:ok AND +(_exists_:"pub_secret")`, rule, true},
		{`pub:"a:b" AND pub:'c:d'`, rule, false},
		{`secret:"val"`, rule, true},
		{`secret:'val'`, rule, true},
		{`secret:[1 TO 2]`, rule, true},
		{`secret:{1 TO 2}`, rule, true},
		{`secret:(a b)`, rule, true},
		{`(secret:a)`, rule, true},
		{`:val`, rule, false},
	} {
		if got := queryStringHasDeniedFieldR75(tc.q, tc.rule); got != tc.want {
			t.Fatalf("queryStringHasDeniedFieldR75(%q) = %v, want %v", tc.q, got, tc.want)
		}
	}

	// queryStringAllTermsExplicitlyFieldedR76
	for _, tc := range []struct {
		q    string
		want bool
	}{
		{"", false},
		{"*", false},
		{"*:*", false},
		{"hello", false},
		{"/regex/", false},
		{"*:val", false},
		{"_all:val", false},
		{"123:val", false},
		{`pub\:val`, false},
		{`"unfielded phrase"`, false},
		{`'unfielded phrase'`, false},
		{`[1 TO 10]`, false},
		{`{a TO z}`, false},
		{`(foo AND bar)`, false},
		{`pub:"unclosed`, false},
		{`pub:/abc\/`, false},
		{`pub:[1 TO 2`, false},
		{`pub:(a AND b`, false},
		{`pub:hello AND pub:world OR NOT pub:bar`, true},
		{`pub:"hello world" AND pub:'single'`, true},
		{`pub:[1 TO 10] AND pub:{a TO z}`, true},
		{`pub:(foo AND "bar" [1 TO 5] {a TO b})`, true},
		{`pub:/abc\/def/`, true},
		{`p\ub:ok`, true},
		{`+(pub:a) | pub:b & -pub:c`, true},
	} {
		if got := queryStringAllTermsExplicitlyFieldedR76(tc.q); got != tc.want {
			t.Fatalf("queryStringAllTermsExplicitlyFieldedR76(%q) = %v, want %v", tc.q, got, tc.want)
		}
	}
}

func TestRound77Cov_SecurityFLSAggNeutralizeAndRedact(t *testing.T) {
	t.Parallel()

	rule := flsRuleR68{
		hasGrant: true,
		grants:   []string{"pub", "pub_*"},
		excepts:  []string{"pub_secret"},
	}

	// 1. Every agg type neutralized when referencing denied field "pub_secret"
	deniedAggs := map[string]esast.AggSpec{
		"terms_agg":            {Terms: &esast.TermsAggSpec{Field: "pub_secret", MissingBucket: true, Order: map[string]any{"sub_denied": "desc", "sub_ok": "asc"}}},
		"terms_list_order":     {Terms: &esast.TermsAggSpec{Field: "pub", Order: []any{map[string]any{"terms_agg": "desc"}, map[string]any{"allowed_metric": "asc"}, "_count"}}},
		"terms_empty_order":    {Terms: &esast.TermsAggSpec{Field: "pub", Order: map[string]any{"terms_agg": "desc"}}},
		"counted_terms":        {CountedTerms: &esast.TermsAggSpec{Field: "pub_secret"}},
		"multi_terms":          {MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "pub"}, {Field: "pub_secret"}}}},
		"rare_terms":           {RareTerms: &esast.RareTermsAggSpec{Field: "pub_secret"}},
		"sig_terms":            {SignificantTerms: &esast.TermsAggSpec{Field: "pub_secret", BackgroundFilter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}}},
		"sig_text":             {SignificantText: &esast.TermsAggSpec{Field: "pub_secret", BackgroundFilter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}}},
		"categorize_text":      {CategorizeText: &esast.CategorizeTextAggSpec{Field: "pub_secret"}},
		"freq_item_sets":       {FrequentItemSets: &esast.FrequentItemSetsAggSpec{Fields: []esast.FrequentItemSetsFieldSpec{{Field: "pub_secret"}}, Filter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}}},
		"date_hist":            {DateHistogram: &esast.DateHistogramAggSpec{Field: "pub_secret"}},
		"auto_date_hist":       {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "pub_secret"}},
		"var_width_hist":       {VariableWidthHistogram: &esast.VariableWidthHistogramAggSpec{Field: "pub_secret"}},
		"histogram":            {Histogram: &esast.HistogramAggSpec{Field: "pub_secret"}},
		"range":                {Range: &esast.RangeAggSpec{Field: "pub_secret"}},
		"date_range":           {DateRange: &esast.RangeAggSpec{Field: "pub_secret"}},
		"ip_range":             {IPRange: &esast.RangeAggSpec{Field: "pub_secret"}},
		"composite":            {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"k": {Terms: &esast.TermsAggSpec{Field: "pub_secret"}}}}}},
		"missing":              {Missing: &esast.ExistsQuery{Field: "pub_secret"}},
		"nested":               {Nested: &esast.NestedAggSpec{Path: "pub_secret"}},
		"div_sampler":          {DiversifiedSampler: &esast.SamplerAggSpec{Field: "pub_secret"}},
		"cardinality":          {Cardinality: &esast.MetricAggSpec{Field: "pub_secret", Missing: 0}},
		"value_count":          {ValueCount: &esast.MetricAggSpec{Field: "pub_secret"}},
		"avg":                  {Avg: &esast.MetricAggSpec{Field: "pub_secret"}},
		"sum":                  {Sum: &esast.MetricAggSpec{Field: "pub_secret"}},
		"min":                  {Min: &esast.MetricAggSpec{Field: "pub_secret"}},
		"max":                  {Max: &esast.MetricAggSpec{Field: "pub_secret"}},
		"mad":                  {MedianAbsoluteDeviation: &esast.MetricAggSpec{Field: "pub_secret"}},
		"stats":                {Stats: &esast.MetricAggSpec{Field: "pub_secret"}},
		"ext_stats":            {ExtendedStats: &esast.MetricAggSpec{Field: "pub_secret"}},
		"string_stats":         {StringStats: &esast.MetricAggSpec{Field: "pub_secret"}},
		"boxplot":              {Boxplot: &esast.MetricAggSpec{Field: "pub_secret"}},
		"geo_centroid":         {GeoCentroid: &esast.MetricAggSpec{Field: "pub_secret"}},
		"cartesian_centroid":   {CartesianCentroid: &esast.MetricAggSpec{Field: "pub_secret"}},
		"weighted_avg":         {WeightedAvg: &esast.WeightedAvgAggSpec{Value: esast.WeightedAvgFieldSpec{Field: "pub_secret"}, Weight: esast.WeightedAvgFieldSpec{Field: "pub"}}},
		"matrix_stats":         {MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"pub", "pub_secret"}}},
		"ttest":                {TTest: &esast.TTestAggSpec{A: esast.TTestSampleSpec{Field: "pub_secret", Filter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: 1}}}}, B: esast.TTestSampleSpec{Field: "pub", Filter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: 2}}}}}},
		"percentiles":          {Percentiles: &esast.PercentilesAggSpec{Field: "pub_secret"}},
		"percentile_ranks":     {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "pub_secret"}},
		"top_metrics":          {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "pub_secret"}}, Sort: esast.SortSlice{{Entry: esast.SortEntry{Field: "pub"}}}}},
		"rate":                 {Rate: &esast.RateAggSpec{Field: "pub_secret"}},
		"geo_bounds":           {GeoBounds: &esast.GeoBoundsAggSpec{Field: "pub_secret"}},
		"cartesian_bounds":     {CartesianBounds: &esast.GeoBoundsAggSpec{Field: "pub_secret"}},
		"geo_line":             {GeoLine: &esast.GeoLineAggSpec{Point: esast.GeoLinePointSpec{Field: "pub_secret"}, Sort: &esast.GeoLinePointSpec{Field: "pub"}}},
		"geo_distance":         {GeoDistance: &esast.GeoDistanceAggSpec{Field: "pub_secret"}},
		"geohash_grid":         {GeohashGrid: &esast.GeoGridAggSpec{Field: "pub_secret"}},
		"geotile_grid":         {GeotileGrid: &esast.GeoGridAggSpec{Field: "pub_secret"}},
		"geohex_grid":          {GeoHexGrid: &esast.GeoHexGridAggSpec{Field: "pub_secret"}},
		"ip_prefix":            {IPPrefix: &esast.IPPrefixAggSpec{Field: "pub_secret"}},
		"scripted_metric":      {ScriptedMetric: &esast.ScriptedMetricAggSpec{MapScript: map[string]any{"source": "doc['pub_secret'].value"}}},
		"filter_agg":           {Filter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}},
		"filters_agg":          {Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"a": {Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}}, AnonymousFilters: []esast.Query{{Term: map[string]esast.TermEntry{"pub_secret": {Value: "y"}}}}}},
		"adj_matrix":           {AdjacencyMatrix: &esast.AdjacencyMatrixAggSpec{Filters: map[string]esast.Query{"g1": {Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}}}},
		"reverse_nested":       {ReverseNested: map[string]any{}},
		"global":               {Global: map[string]any{}, Aggs: map[string]esast.AggSpec{"inner": {Avg: &esast.MetricAggSpec{Field: "pub_secret"}}}},
		"sampler":              {Sampler: &esast.SamplerAggSpec{ShardSize: 100}, Aggregations: map[string]esast.AggSpec{"inner": {Sum: &esast.MetricAggSpec{Field: "pub"}}}},
		"allowed_metric":       {Avg: &esast.MetricAggSpec{Field: "pub"}},
		"pipeline_avg_bucket":  {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "terms_agg>allowed_metric"}},
		"pipeline_sum_bucket":  {SumBucket: &esast.PipelineAggSpec{BucketsPath: "terms_agg>allowed_metric"}},
		"pipeline_cum_sum":     {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "allowed_metric"}},
		"pipeline_bucket_sort": {BucketSort: &esast.BucketSortAggSpec{}},
	}
	redacted := redactAggMapForFLSR77(deniedAggs, rule, 0)
	if redacted["terms_agg"].Terms.Field != "__fls_denied_field__" || redacted["terms_agg"].Terms.MissingBucket {
		t.Fatalf("expected terms_agg neutralized, got %+v", redacted["terms_agg"].Terms)
	}
	if redacted["terms_empty_order"].Terms.Order != nil {
		t.Fatalf("expected terms_empty_order.Order cleared, got %+v", redacted["terms_empty_order"].Terms.Order)
	}
	if ord, ok := redacted["terms_list_order"].Terms.Order.([]any); !ok || len(ord) != 2 {
		t.Fatalf("expected terms_list_order filtered to 2 entries, got %+v", redacted["terms_list_order"].Terms.Order)
	}
	if redacted["allowed_metric"].Avg.Field != "pub" {
		t.Fatalf("expected allowed_metric preserved, got %+v", redacted["allowed_metric"].Avg)
	}
	if redacted["global"].Aggs["inner"].Avg.Field != "__fls_denied_field__" {
		t.Fatalf("expected nested global sub-agg neutralized, got %+v", redacted["global"].Aggs["inner"])
	}
	if redacted["geo_line"].GeoLine.Point.Field != "__fls_denied_field__" || redacted["geo_line"].GeoLine.Sort.Field != "__fls_denied_field__" {
		t.Fatalf("expected geo_line neutralized, got %+v", redacted["geo_line"].GeoLine)
	}
	if redacted["scripted_metric"].ScriptedMetric.InitScript == nil {
		t.Fatal("expected scripted_metric neutralized with stub scripts")
	}

	// 2. Empty and max-depth boundary for redactAggMapForFLSR77
	if len(redactAggMapForFLSR77(nil, rule, 0)) != 0 {
		t.Fatal("expected nil agg map returned as-is")
	}
	if out := redactAggMapForFLSR77(deniedAggs, rule, maxExprDepthR74+1); out["terms_agg"].Terms.Field != "pub_secret" {
		t.Fatal("expected depth > maxExprDepthR74 to return aggs unmodified")
	}

	// 3. aggSpecHasDirectDocScriptR77 branches + script-driven neutralization
	scriptSpecs := []esast.AggSpec{
		{ScriptedMetric: &esast.ScriptedMetricAggSpec{}},
		{Avg: &esast.MetricAggSpec{Field: "pub", Script: map[string]any{"source": "doc['pub'].value"}}},
		{WeightedAvg: &esast.WeightedAvgAggSpec{Value: esast.WeightedAvgFieldSpec{Field: "pub", Script: "s"}, Weight: esast.WeightedAvgFieldSpec{Field: "pub"}}},
		{WeightedAvg: &esast.WeightedAvgAggSpec{Value: esast.WeightedAvgFieldSpec{Field: "pub"}, Weight: esast.WeightedAvgFieldSpec{Field: "pub", Script: "s"}}},
		{TTest: &esast.TTestAggSpec{A: esast.TTestSampleSpec{Field: "pub", Script: "s"}, B: esast.TTestSampleSpec{Field: "pub"}}},
		{TTest: &esast.TTestAggSpec{A: esast.TTestSampleSpec{Field: "pub"}, B: esast.TTestSampleSpec{Field: "pub", Script: "s"}}},
		{Percentiles: &esast.PercentilesAggSpec{Field: "pub", Script: "s"}},
		{PercentileRanks: &esast.PercentileRanksAggSpec{Field: "pub", Script: "s"}},
		{Terms: &esast.TermsAggSpec{Field: "pub", Script: "s"}},
		{CountedTerms: &esast.TermsAggSpec{Field: "pub", Script: "s"}},
		{SignificantTerms: &esast.TermsAggSpec{Field: "pub", Script: "s"}},
		{SignificantText: &esast.TermsAggSpec{Field: "pub", Script: "s"}},
		{Histogram: &esast.HistogramAggSpec{Field: "pub", Script: "s"}},
		{DateHistogram: &esast.DateHistogramAggSpec{Field: "pub", Script: "s"}},
	}
	for i, sp := range scriptSpecs {
		if !aggSpecHasDirectDocScriptR77(sp) {
			t.Fatalf("case %d: expected aggSpecHasDirectDocScriptR77 true", i)
		}
		redSp, denied := redactSingleAggSpecForFLSR77(sp, rule, 0)
		if !denied {
			t.Fatalf("case %d: expected script agg denied under FLS rule", i)
		}
		if redSp.Terms != nil && redSp.Terms.Script != nil {
			t.Fatalf("case %d: expected script cleared", i)
		}
	}
	if aggSpecHasDirectDocScriptR77(esast.AggSpec{Avg: &esast.MetricAggSpec{Field: "pub"}}) {
		t.Fatal("expected non-script agg to return false")
	}

	// 4. Granted vs Excepted FLS rules
	exceptOnlyRule := flsRuleR68{excepts: []string{"secret_*"}}
	mixed := map[string]esast.AggSpec{
		"allowed_t": {Terms: &esast.TermsAggSpec{Field: "normal_field"}},
		"denied_t":  {Terms: &esast.TermsAggSpec{Field: "secret_ssn"}},
	}
	resMixed := redactAggMapForFLSR77(mixed, exceptOnlyRule, 0)
	if resMixed["allowed_t"].Terms.Field != "normal_field" || resMixed["denied_t"].Terms.Field != "__fls_denied_field__" {
		t.Fatalf("unexpected except-only agg redaction: %+v", resMixed)
	}
}

func TestRound77Cov_SecurityFLSRequestAndQueryRewrite(t *testing.T) {
	t.Parallel()

	rule := flsRuleR68{
		hasGrant: true,
		grants:   []string{"pub", "pub_*"},
		excepts:  []string{"pub_secret"},
	}
	noGrantExceptRule := flsRuleR68{excepts: []string{"pub_secret"}}
	emptyGrantRule := flsRuleR68{hasGrant: true, grants: []string{"pub_secret"}, excepts: []string{"pub_secret"}}

	// redactSearchRequestForFLSR74: Rescore, Sort, Collapse, Aggs, Aggregations, target match
	req := &esast.SearchRequest{
		Rescore: esast.RescoreSlice{
			{Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: 1}}}}},
		},
		Sort: esast.SortSlice{
			{Entry: esast.SortEntry{Field: "_script", Script: map[string]any{"source": "1"}}},
			{Entry: esast.SortEntry{Field: "_score"}},
			{Entry: esast.SortEntry{Field: "pub_secret"}},
			{Entry: esast.SortEntry{Field: "pub", Nested: &esast.NestedSortSpec{Path: "pub_secret"}}},
			{Entry: esast.SortEntry{Field: "pub", Nested: &esast.NestedSortSpec{Path: "pub", Filter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: 1}}}}}},
		},
		Collapse: &esast.CollapseSpec{
			Field: "pub",
			InnerHits: esast.CollapseInnerHits{
				{
					Name:         "ih1",
					ScriptFields: map[string]any{"sf": map[string]any{"script": "1"}},
					Sort: esast.SortSlice{
						{Entry: esast.SortEntry{Field: "_script"}},
						{Entry: esast.SortEntry{Field: "_doc"}},
						{Entry: esast.SortEntry{Field: "pub_secret"}},
						{Entry: esast.SortEntry{Field: "pub", Nested: &esast.NestedSortSpec{Path: "pub_secret"}}},
						{Entry: esast.SortEntry{Field: "pub", Nested: &esast.NestedSortSpec{Path: "pub", Filter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: 1}}}}}},
					},
				},
			},
		},
		Aggs:         map[string]esast.AggSpec{"a1": {Avg: &esast.MetricAggSpec{Field: "pub_secret"}}},
		Aggregations: map[string]esast.AggSpec{"a2": {Sum: &esast.MetricAggSpec{Field: "pub_secret"}}},
	}
	red := redactSearchRequestForFLSR74(req, "idx1", map[string]flsRuleR68{"idx1": rule}, nil)
	if red.Rescore[0].Query.RescoreQuery.MatchNone == nil {
		t.Fatal("expected rescore query redacted")
	}
	if len(red.Sort) != 2 || red.Sort[1].Entry.Nested.Filter.MatchNone == nil {
		t.Fatalf("unexpected redacted Sort: %+v", red.Sort)
	}
	if red.Collapse == nil || red.Collapse.InnerHits[0].ScriptFields != nil || len(red.Collapse.InnerHits[0].Sort) != 2 {
		t.Fatalf("unexpected redacted Collapse: %+v", red.Collapse)
	}
	if red.Aggs["a1"].Avg.Field != "__fls_denied_field__" || red.Aggregations["a2"].Sum.Field != "__fls_denied_field__" {
		t.Fatal("expected Aggs and Aggregations neutralized")
	}

	// Denied Collapse field drops Collapse completely + PostFilter + KNN + targets fallback
	redDropCol := redactSearchRequestForFLSR74(&esast.SearchRequest{
		PostFilter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: 1}}},
		KNN: esast.KNNSlice{
			{Field: "pub_secret", Filter: esast.QuerySlice{{Term: map[string]esast.TermEntry{"pub_secret": {Value: 1}}}}},
			{Field: "pub", Filter: esast.QuerySlice{{Term: map[string]esast.TermEntry{"pub": {Value: 1}}}}},
		},
		Collapse: &esast.CollapseSpec{Field: "pub_secret"},
	}, "", map[string]flsRuleR68{"idx1": rule}, []string{"missing", "idx1"})
	if redDropCol.Collapse != nil || redDropCol.PostFilter.MatchNone == nil || redDropCol.KNN[0].Field != "__fls_denied_vector_field__" {
		t.Fatal("expected denied Collapse/PostFilter/KNN redacted via targets fallback")
	}
	if redactSearchRequestForFLSR74(nil, "idx1", map[string]flsRuleR68{"idx1": rule}, nil) != nil {
		t.Fatal("expected nil req returned as nil")
	}
	if redactSearchRequestForFLSR74(req, "missing", map[string]flsRuleR68{"idx1": rule}, []string{"missing"}) != req {
		t.Fatal("expected unmatched target to return original req")
	}

	// rewriteQueryForFLSR74 extra branches
	if rewriteQueryForFLSR74(nil, rule, 0) != nil {
		t.Fatal("expected nil query to return nil")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{}, rule, maxExprDepthR74+1); out.MatchNone == nil {
		t.Fatal("expected depth-capped query to return match_none")
	}
	validWrapperB64 := base64.StdEncoding.EncodeToString([]byte(`{"term":{"pub_secret":"x"}}`))
	invalidJSONB64 := base64.StdEncoding.EncodeToString([]byte(`{bad json`))
	deniedTerm := esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}
	allowedTerm := esast.Query{Term: map[string]esast.TermEntry{"pub": {Value: "ok"}}}
	queries := []*esast.Query{
		{Bool: &esast.BoolQuery{Must: esast.QuerySlice{deniedTerm}, Filter: esast.QuerySlice{deniedTerm}, Should: esast.QuerySlice{deniedTerm}, MustNot: esast.QuerySlice{deniedTerm}}},
		{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{deniedTerm, allowedTerm}}},
		{Boosting: &esast.BoostingQuery{Positive: deniedTerm, Negative: allowedTerm}},
		{ConstantScore: &esast.ConstantScoreQuery{Filter: deniedTerm}},
		{Hybrid: &esast.HybridQuerySpec{Queries: esast.QuerySlice{deniedTerm}, Filter: &deniedTerm}},
		{Nested: &esast.NestedQuery{Path: "pub_secret", Query: allowedTerm}},
		{Nested: &esast.NestedQuery{Path: "pub", Query: deniedTerm}},
		{HasChild: &esast.HasChildQuery{Query: deniedTerm}},
		{HasParent: &esast.HasParentQuery{Query: deniedTerm}},
		{Exists: &esast.ExistsQuery{Field: "pub_secret"}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"pub_secret": {"a"}}}},
		{Range: map[string]esast.RangeCond{"pub_secret": {}}},
		{Prefix: map[string]esast.PrefixEntry{"pub_secret": {Value: "a"}}},
		{Wildcard: map[string]esast.WildcardEntry{"pub_secret": {Value: "a*"}}},
		{Regexp: map[string]esast.RegexpEntry{"pub_secret": {Value: ".*"}}},
		{Fuzzy: map[string]esast.FuzzyEntry{"pub_secret": {Value: "x"}}},
		{Match: map[string]esast.MatchEntry{"pub_secret": {Query: "hi"}}},
		{MatchPhrase: map[string]esast.PhraseEntry{"pub_secret": {Query: "hi"}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"pub_secret": {Query: "hi"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"pub_secret": {Query: "hi"}}},
		{Common: map[string]esast.CommonTermsEntry{"pub_secret": {}}},
		{Intervals: map[string]esast.IntervalsRule{"pub_secret": {}}},
		{SpanTerm: map[string]esast.TermEntry{"pub_secret": {Value: "hi"}}},
		{SpanNear: &esast.SpanNearQuery{Clauses: []esast.Query{deniedTerm}}},
		{SpanOr: &esast.SpanOrQuery{Clauses: []esast.Query{deniedTerm}}},
		{SpanNot: &esast.SpanNotQuery{Include: &deniedTerm, Exclude: &allowedTerm}},
		{SpanFirst: &esast.SpanFirstQuery{Match: &deniedTerm, End: 2}},
		{SpanMulti: &esast.SpanMultiQuery{Match: &deniedTerm}},
		{SpanContaining: &esast.SpanPairQuery{Little: &deniedTerm, Big: &allowedTerm}},
		{SpanWithin: &esast.SpanPairQuery{Little: &allowedTerm, Big: &deniedTerm}},
		{FieldMaskingSpan: &esast.FieldMaskingSpanQuery{Field: "pub_secret", Query: &allowedTerm}},
		{FieldMaskingSpan: &esast.FieldMaskingSpanQuery{Field: "pub", Query: &deniedTerm}},
		{GeoDistance: &esast.GeoDistanceQuery{Field: "pub_secret"}},
		{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Field: "pub_secret"}},
		{GeoPolygon: &esast.GeoPolygonQuery{Field: "pub_secret"}},
		{GeoShape: &esast.GeoShapeQuery{Field: "pub_secret"}},
		{GeoGrid: &esast.GeoGridQuery{Field: "pub_secret"}},
		{RankFeature: &esast.RankFeatureQuery{Field: "pub_secret"}},
		{DistanceFeature: &esast.DistanceFeatureQuery{Field: "pub_secret"}},
		{Percolate: &esast.PercolateQuery{Field: "pub_secret"}},
		{KNN: &esast.KNNQuery{Field: "pub_secret"}},
		{KNN: &esast.KNNQuery{Field: "pub", Filter: esast.QuerySlice{deniedTerm}}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "hi"}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "hi", Fields: []string{"pub_secret"}}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "hi", Fields: []string{"pub", "pub_secret"}}},
		{CombinedFields: &esast.CombinedFieldsQuery{Query: "hi"}},
		{CombinedFields: &esast.CombinedFieldsQuery{Query: "hi", Fields: []string{"pub_secret"}}},
		{CombinedFields: &esast.CombinedFieldsQuery{Query: "hi", Fields: []string{"pub", "pub_secret"}}},
		{FunctionScore: &esast.FunctionScoreQuery{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: "1"}}},
		{FunctionScore: &esast.FunctionScoreQuery{FieldValueFactor: &esast.FieldValueFactorSpec{Field: "pub_secret"}}},
		{FunctionScore: &esast.FunctionScoreQuery{RandomScore: &esast.RandomScoreSpec{Field: "pub_secret"}}},
		{FunctionScore: &esast.FunctionScoreQuery{Gauss: &esast.DecayFunctionSpec{Field: "pub_secret"}}},
		{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{Exp: &esast.DecayFunctionSpec{Field: "pub_secret"}}}}},
		{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{Filter: &deniedTerm}}}},
		{QueryString: &esast.QueryStringQuery{Query: "pub_secret:x"}},
		{QueryString: &esast.QueryStringQuery{Query: "hi", DefaultField: "*"}},
		{QueryString: &esast.QueryStringQuery{Query: "hi", DefaultField: "pub_secret"}},
		{QueryString: &esast.QueryStringQuery{Query: "hi", Fields: []string{"pub_secret"}}},
		{QueryString: &esast.QueryStringQuery{Query: "hi", Fields: []string{"pub", "pub_secret"}}},
		{QueryString: &esast.QueryStringQuery{Query: "hi"}},
		{SimpleQueryString: &esast.QueryStringQuery{Query: "pub_secret:x"}},
		{SimpleQueryString: &esast.QueryStringQuery{Query: "hi", Fields: []string{"pub_secret"}}},
		{SimpleQueryString: &esast.QueryStringQuery{Query: "hi", Fields: []string{"pub", "pub_secret"}}},
		{SimpleQueryString: &esast.QueryStringQuery{Query: "hi"}},
		{Wrapper: &esast.WrapperQuery{Query: "!!!not-base64!!!"}},
		{Wrapper: &esast.WrapperQuery{Query: invalidJSONB64}},
		{Wrapper: &esast.WrapperQuery{Query: validWrapperB64}},
		{Wrapper: &esast.WrapperQuery{Decoded: &deniedTerm}},
		{Script: &esast.ScriptQuery{}},
		{ScriptScore: &esast.ScriptScoreQuery{Script: "1"}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &deniedTerm}},
		{Pinned: &esast.PinnedQuery{Organic: &deniedTerm}},
		{Rule: &esast.RuleQuerySpec{Organic: &deniedTerm}},
		{TermsSet: map[string]esast.TermsSetEntry{"pub_secret": {}}},
		{TermsSet: map[string]esast.TermsSetEntry{"pub": {MinimumShouldMatchField: "pub_secret"}}},
		{TermsSet: map[string]esast.TermsSetEntry{"pub": {MinimumShouldMatchScript: "1"}}},
		{SparseVector: &esast.SparseVectorQuerySpec{Field: "pub_secret"}},
		{SparseVector: &esast.SparseVectorQuerySpec{Field: "pub", Filter: &deniedTerm}},
		{MoreLikeThis: &esast.MoreLikeThisQuery{}},
		{MoreLikeThis: &esast.MoreLikeThisQuery{Fields: []string{"pub_secret"}}},
		{MoreLikeThis: &esast.MoreLikeThisQuery{Fields: []string{"pub", "pub_secret"}}},
	}
	for i, q := range queries {
		out := rewriteQueryForFLSR74(q, rule, 0)
		if out == nil {
			t.Fatalf("query %d returned nil", i)
		}
	}

	// No-grant except-only rule & empty-grant rule on MultiMatch / CombinedFields / QueryString / SimpleQueryString / MoreLikeThis
	if out := rewriteQueryForFLSR74(&esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "hi"}}, noGrantExceptRule, 0); out.MatchNone == nil {
		t.Fatal("expected unfielded MultiMatch denied under except-only rule")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "hi"}}, emptyGrantRule, 0); out.MatchNone == nil {
		t.Fatal("expected unfielded MultiMatch denied when all grants are excepted")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{CombinedFields: &esast.CombinedFieldsQuery{Query: "hi"}}, noGrantExceptRule, 0); out.MatchNone == nil {
		t.Fatal("expected unfielded CombinedFields denied under except-only rule")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{CombinedFields: &esast.CombinedFieldsQuery{Query: "hi"}}, emptyGrantRule, 0); out.MatchNone == nil {
		t.Fatal("expected unfielded CombinedFields denied when all grants are excepted")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{QueryString: &esast.QueryStringQuery{Query: "hello"}}, noGrantExceptRule, 0); out.MatchNone == nil {
		t.Fatal("expected unfielded QueryString denied under except-only rule")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{QueryString: &esast.QueryStringQuery{Query: "pub:hello"}}, noGrantExceptRule, 0); out.MatchNone != nil {
		t.Fatal("expected explicitly fielded QueryString allowed under except-only rule")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{QueryString: &esast.QueryStringQuery{Query: "hi"}}, emptyGrantRule, 0); out.MatchNone == nil {
		t.Fatal("expected QueryString denied when all grants are excepted")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "hi"}}, noGrantExceptRule, 0); out.MatchNone == nil {
		t.Fatal("expected unfielded SimpleQueryString denied under except-only rule")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "hi"}}, emptyGrantRule, 0); out.MatchNone == nil {
		t.Fatal("expected SimpleQueryString denied when all grants are excepted")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{MoreLikeThis: &esast.MoreLikeThisQuery{}}, noGrantExceptRule, 0); out.MatchNone == nil {
		t.Fatal("expected unfielded MoreLikeThis denied under except-only rule")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{MoreLikeThis: &esast.MoreLikeThisQuery{}}, emptyGrantRule, 0); out.MatchNone == nil {
		t.Fatal("expected MoreLikeThis denied when all grants are excepted")
	}
}

func TestRound77Cov_SecurityRBACDescriptorsAndDLS(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	srv.mu.Lock()
	srv.indices["logs-1"] = &schema.IndexSchema{IndexName: "logs-1"}
	srv.indices["metrics-1"] = &schema.IndexSchema{IndexName: "metrics-1"}
	srv.aliases["logs-alias"] = []string{"logs-1"}
	srv.dataStreams["ds-logs"] = map[string]any{"indices": []any{map[string]any{"index_name": ".ds-logs-000001"}}}
	srv.aliases["ds-alias"] = []string{"ds-logs"}
	srv.scripts["dls_tpl"] = map[string]any{"source": `{"term":{"dept":"{{_user.metadata.dept}}"}}`}
	srv.securityUsers["reader"] = map[string]any{"roles": []string{"reader_role"}}
	srv.securityRoles["reader_role"] = map[string]any{
		"cluster": []string{"monitor"},
		"run_as":  []string{"svc-*"},
		"indices": []any{
			map[string]any{
				"names":      []string{"logs-*", "metrics-1"},
				"privileges": []string{"read", "view_index_metadata"},
				"query":      `{"term":{"tenant":"t1"}}`,
				"field_security": map[string]any{
					"grant":  []string{"pub_*", "msg"},
					"except": []string{"pub_secret"},
				},
			},
		},
		"applications": []any{
			map[string]any{
				"application": "kibana-*",
				"privileges":  []string{"all"},
				"resources":   []string{"*"},
			},
		},
	}
	srv.securityRoles["all_cluster_role"] = map[string]any{
		"cluster": []string{"all"},
		"run_as":  []string{"*"},
		"indices": []any{
			map[string]any{
				"names":      []string{"*"},
				"privileges": []string{"all"},
			},
		},
	}
	srv.mu.Unlock()

	// 1. intersectRoleDescriptorsWithOwnerLockedR68
	srv.mu.RLock()
	if got := srv.intersectRoleDescriptorsWithOwnerLockedR68(nil, nil); got != nil {
		t.Fatal("expected nil on empty descs")
	}
	ownerRoles := []map[string]any{srv.securityRoles["reader_role"]}
	descs := map[string]any{
		"invalid_type": "not-a-map",
		"sub_role": map[string]any{
			"cluster": []string{"all", "manage"},
			"run_as":  []string{"svc-app", "*", "other-*"},
			"indices": []any{
				map[string]any{"names": []string{}, "privileges": []string{"read"}},
				map[string]any{
					"names":      []string{"logs-*", "secret-*"},
					"privileges": []string{"all"},
					"query":      `{"match":{"env":"prod"}}`,
					"field_security": map[string]any{
						"grant":  []string{"pub_*"},
						"except": []string{"pub_extra"},
					},
				},
			},
			"applications": []any{
				"bad",
				map[string]any{"application": "", "privileges": []string{"read"}},
				map[string]any{"application": "kibana-space", "privileges": []string{"read"}},
				map[string]any{"application": "other-app", "privileges": []string{"read"}, "resources": []string{"r1"}},
			},
		},
	}
	inter := srv.intersectRoleDescriptorsWithOwnerLockedR68(descs, ownerRoles)
	if len(inter) != 1 || len(inter[0]["indices"].([]any)) == 0 {
		t.Fatalf("unexpected intersected descriptors: %+v", inter)
	}

	// Also test oPat == "*" and wildcardPatternSubsumesR69(pat, oPat) in run_as
	interStar := srv.intersectRoleDescriptorsWithOwnerLockedR68(map[string]any{
		"r": map[string]any{
			"run_as": []string{"svc-*", "alice"},
			"indices": []any{
				map[string]any{"names": []string{"logs-*"}, "privileges": []string{"read"}},
			},
		},
	}, []map[string]any{
		{"run_as": []string{"*", "svc-1"}, "indices": []any{map[string]any{"names": []string{"*"}, "privileges": []string{"read"}}}},
	})
	if len(interStar) != 1 {
		t.Fatalf("unexpected star intersection: %+v", interStar)
	}

	// 2. roleDescriptorsExceedRoleMapsLockedR69
	if srv.roleDescriptorsExceedRoleMapsLockedR69(nil, ownerRoles) {
		t.Fatal("expected empty descs not to exceed")
	}
	if !srv.roleDescriptorsExceedRoleMapsLockedR69(descs, nil) {
		t.Fatal("expected non-empty descs with empty ownerRoleMaps to exceed")
	}
	if srv.roleDescriptorsExceedRoleMapsLockedR69(map[string]any{"bad": 123}, ownerRoles) {
		t.Fatal("expected non-map desc skipped")
	}
	if srv.roleDescriptorsExceedRoleMapsLockedR69(map[string]any{
		"ok": map[string]any{
			"cluster":      []string{"", "none", "monitor"},
			"run_as":       []string{"svc-1"},
			"indices":      []any{map[string]any{"names": []string{"metrics-1"}, "privileges": []string{"none", "read"}}},
			"applications": []any{"bad", map[string]any{"application": "kibana-1", "privileges": []string{"read"}}},
		},
	}, ownerRoles) {
		t.Fatal("expected subsumed descriptor not to exceed")
	}
	// Exceeding cases
	for _, exc := range []map[string]any{
		{"c_all": map[string]any{"cluster": []string{"all"}}},
		{"c_priv": map[string]any{"cluster": []string{"manage"}}},
		{"ra": map[string]any{"run_as": []string{"admin-*"}}},
		{"idx": map[string]any{"indices": []any{map[string]any{"names": []string{"secret-1"}, "privileges": []string{"read"}}}}},
		{"app": map[string]any{"applications": []any{map[string]any{"application": "forbidden-app", "privileges": []string{"read"}, "resources": []string{"r1"}}}}},
	} {
		if !srv.roleDescriptorsExceedRoleMapsLockedR69(exc, ownerRoles) {
			t.Fatalf("expected descriptor %+v to exceed", exc)
		}
	}
	if srv.roleDescriptorsExceedRoleMapsLockedR69(map[string]any{
		"ok_all": map[string]any{"cluster": []string{"all"}, "run_as": []string{"anyone"}, "indices": []any{map[string]any{"names": []string{"any-*"}, "privileges": []string{"write"}}}},
	}, []map[string]any{srv.securityRoles["all_cluster_role"]}) {
		t.Fatal("expected all_cluster_role to cover all descriptors")
	}
	srv.mu.RUnlock()

	// 3. filterAuthorizedTargetsStatusR68
	var nilSrv *Server
	if _, st, _, _ := nilSrv.filterAuthorizedTargetsStatusR68(nil, "*", []string{"a"}, []string{"read"}); st != 0 {
		t.Fatal("expected nil server to pass through")
	}
	reqNoUser := httptest.NewRequest(http.MethodGet, "/logs-1/_search", nil)
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(reqNoUser, "logs-1", []string{"logs-1"}, []string{"read"}); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 when auth configured and principal missing, got %d", st)
	}
	saCtx := context.WithValue(context.Background(), searchAppAuthorizedCtxKeyR68{}, true)
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(reqNoUser.WithContext(saCtx), "logs-1", []string{"logs-1"}, []string{"read"}); st != 0 {
		t.Fatal("expected searchAppAuthorizedCtx to bypass")
	}
	superP := &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/logs-1/_search", superP), "logs-1", []string{"logs-1"}, []string{"read"}); st != 0 {
		t.Fatal("expected superuser allowed")
	}
	emptyRoleP := &securityPrincipalR67{username: "nobody", roles: []string{"unknown_role"}}
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/logs-1/_search", emptyRoleP), "logs-1", []string{"logs-1"}, []string{"read"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for empty roleMaps, got %d", st)
	}
	readerP := &securityPrincipalR67{username: "reader", roles: []string{"reader_role"}}
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/secret-1/_search", readerP), "secret-1", []string{"secret-1"}, []string{"read"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for explicit unauthorized target, got %d", st)
	}
	// Wildcard with no matching targets, one with role entry vs one without write role entry
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/logs-*/_search", readerP), "logs-*", nil, []string{"read"}); st != 0 {
		t.Fatalf("expected wildcard with read role entry allowed, got %d", st)
	}
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/logs-*/_doc", readerP), "logs-*", nil, []string{"write"}); st != http.StatusForbidden {
		t.Fatalf("expected wildcard with no matching write role entry 403, got %d", st)
	}
	// Alias authorized target + dataStream backing index
	srv.mu.Lock()
	srv.securityRoles["ds_alias_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{"ds-alias"}, "privileges": []string{"read"}}},
	}
	srv.mu.Unlock()
	dsP := &securityPrincipalR67{username: "ds", roles: []string{"ds_alias_role"}}
	allowed, st, _, _ := srv.filterAuthorizedTargetsStatusR68(syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/ds-alias/_search", dsP), "ds-alias", []string{".ds-logs-000001"}, []string{"read"})
	if st != 0 || len(allowed) != 1 || allowed[0] != ".ds-logs-000001" {
		t.Fatalf("expected ds-alias to authorize backing index, got allowed=%v st=%d", allowed, st)
	}

	// 4. renderDLSRoleQueryJSONWithScriptsR71
	pWithMeta := &securityPrincipalR67{username: "u1", roles: []string{"r1"}, metadata: map[string]any{"dept": "eng"}, fullName: "U One", email: "u1@x"}
	if _, ok := renderDLSRoleQueryJSONWithScriptsR71("  ", pWithMeta, nil); ok {
		t.Fatal("expected blank string false")
	}
	if _, ok := renderDLSRoleQueryJSONWithScriptsR71("null", pWithMeta, nil); ok {
		t.Fatal("expected null string false")
	}
	if b, ok := renderDLSRoleQueryJSONWithScriptsR71("raw-non-json", pWithMeta, nil); !ok || string(b) != "raw-non-json" {
		t.Fatalf("unexpected non-json string render: %s %v", b, ok)
	}
	if _, ok := renderDLSRoleQueryJSONWithScriptsR71(func() {}, pWithMeta, nil); ok {
		t.Fatal("expected unmarshalable value false")
	}
	if b, ok := renderDLSRoleQueryJSONWithScriptsR71([]string{"a"}, pWithMeta, nil); !ok || string(b) != `["a"]` {
		t.Fatalf("unexpected slice render: %s %v", b, ok)
	}
	if _, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{"template": "bad"}, pWithMeta, nil); ok {
		t.Fatal("expected invalid template map false")
	}
	if _, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{"template": map[string]any{"id": "missing"}}, pWithMeta, nil); ok {
		t.Fatal("expected missing script id false")
	}
	if b, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{
		"template": map[string]any{"id": "dls_tpl", "params": map[string]any{"k": "v"}},
	}, pWithMeta, map[string]any{"dls_tpl": `{"term":{"dept":"{{_user.metadata.dept}}"}}`}); !ok || !strings.Contains(string(b), `"eng"`) {
		t.Fatalf("expected rendered script id template, got %s %v", b, ok)
	}
	if b, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{
		"template": map[string]any{"source": `{"term":{"user":"{{_user.username}}"}}`},
	}, &securityPrincipalR67{username: "bob"}, nil); !ok || !strings.Contains(string(b), `"bob"`) {
		t.Fatalf("expected rendered inline template with nil roles/meta, got %s %v", b, ok)
	}
	// Intersected bool.must template: success, failure, and invalid JSON subclause
	if b, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{
		"bool": map[string]any{"must": []any{
			map[string]any{"template": map[string]any{"id": "dls_tpl"}},
			map[string]any{"term": map[string]any{"ok": true}},
		}},
	}, pWithMeta, map[string]any{"dls_tpl": `{"term":{"dept":"{{_user.metadata.dept}}"}}`}); !ok || !strings.Contains(string(b), `"eng"`) {
		t.Fatalf("expected intersected bool.must rendered, got %s %v", b, ok)
	}
	if b, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{
		"bool": map[string]any{"must": []any{map[string]any{"template": map[string]any{"id": "missing"}}}},
	}, pWithMeta, nil); !ok || string(b) != `{"match_none":{}}` {
		t.Fatalf("expected failed subclause to fail closed, got %s %v", b, ok)
	}
	if b, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{
		"bool": map[string]any{"must": []any{"not-json"}},
	}, pWithMeta, nil); !ok || string(b) != `{"match_none":{}}` {
		t.Fatalf("expected non-json subclause to fail closed, got %s %v", b, ok)
	}

	// 5. applyDynamicDLSFiltersWithPrivsR72
	srv.mu.Lock()
	srv.securityRoles["dls_multi_role"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []string{"logs-1"}, "privileges": []string{"read"}, "query": map[string]any{"template": map[string]any{"id": "dls_tpl"}}},
			map[string]any{"names": []string{"logs-1"}, "privileges": []string{"read"}, "query": `{}`},
			map[string]any{"names": []string{"logs-1"}, "privileges": []string{"read"}, "query": `{bad`},
			map[string]any{"names": []string{"logs-1"}, "privileges": []string{"read"}, "query": map[string]any{"template": map[string]any{"id": "missing"}}},
			map[string]any{"names": []string{"metrics-1"}, "privileges": []string{"read"}},
		},
	}
	srv.mu.Unlock()
	dlsP := &securityPrincipalR67{username: "u1", roles: []string{"dls_multi_role"}, metadata: map[string]any{"dept": "eng"}}
	dlsReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/logs-1,metrics-1,unmatched-1/_search", dlsP)
	aliasFilters := map[string]*esast.Query{
		"logs-1": {Term: map[string]esast.TermEntry{"alias_f": {Value: 1}}},
	}
	resDLS := srv.applyDynamicDLSFiltersWithPrivsR72(dlsReq, []string{"logs-1", "metrics-1", "unmatched-1"}, aliasFilters, nil)
	if resDLS["logs-1"] == nil || resDLS["logs-1"].Bool == nil || len(resDLS["logs-1"].Bool.Filter) != 1 {
		t.Fatalf("expected logs-1 DLS merged with aliasFilter, got %+v", resDLS["logs-1"])
	}
	if resDLS["unmatched-1"] == nil || resDLS["unmatched-1"].MatchNone == nil {
		t.Fatalf("expected unmatched-1 fail closed to match_none, got %+v", resDLS["unmatched-1"])
	}
	if resDLS["metrics-1"] != nil {
		t.Fatalf("expected unrestricted metrics-1 to have no DLS filter, got %+v", resDLS["metrics-1"])
	}
}

func TestRound77Cov_SecurityDynamicRBACRoutes(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	srv.mu.Lock()
	srv.indices["logs-1"] = &schema.IndexSchema{IndexName: "logs-1"}
	srv.aliases["logs-alias"] = []string{"logs-1"}
	srv.searchApplications["my-app"] = map[string]any{"indices": []any{"logs-1"}}
	srv.securityRoles["mon_role"] = map[string]any{
		"cluster": []string{"monitor"},
		"indices": []any{
			map[string]any{"names": []string{"logs-1", ".elastic-connectors-v1"}, "privileges": []string{"read", "view_index_metadata"}},
		},
		"applications": []any{
			map[string]any{"application": "app1", "privileges": []string{"manage"}, "resources": []string{"*"}},
		},
		"global": map[string]any{
			"application": map[string]any{
				"manage": map[string]any{
					"applications": []string{"app1"},
				},
			},
		},
	}
	srv.securityRoles["unpriv_role"] = map[string]any{
		"cluster": []string{},
		"indices": []any{},
	}
	srv.mu.Unlock()

	callRBAC := func(method, path, body string, p *securityPrincipalR67) (bool, int) {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, strings.NewReader(body))
			if p != nil {
				r = r.WithContext(reqWithSecurityPrincipalR72(r.Context(), p))
			}
		} else {
			r = syntheticRequestWithPrincipalR72(context.Background(), method, path, p)
		}
		rec := httptest.NewRecorder()
		ok := srv.checkDynamicRBACR67(rec, r, p)
		return ok, rec.Code
	}

	monP := &securityPrincipalR67{username: "mon", roles: []string{"mon_role"}, authType: "basic"}
	unprivP := &securityPrincipalR67{username: "unpriv", roles: []string{"unpriv_role"}, authType: "basic"}
	tokP := &securityPrincipalR67{username: "tok", roles: []string{"mon_role"}, authType: "token"}
	svcP := &securityPrincipalR67{username: "svc", roles: []string{"unpriv_role"}, isServiceToken: true}
	akRestricted := &securityPrincipalR67{
		username: "ak", authType: "api_key", apiKeyID: "ak1", roles: []string{"unpriv_role"},
		roleDescriptors: map[string]any{
			"r": map[string]any{
				"indices": []any{map[string]any{"names": []string{"logs-1"}, "privileges": []string{"read"}}},
			},
		},
		metadata: map[string]any{"_restriction": map[string]any{"workflows": []any{"search_application_query"}}},
	}
	akSearchApp := &securityPrincipalR67{username: "ak2", authType: "api_key", apiKeyID: "ak2", roles: []string{"unpriv_role"}}

	// Self / password / authType / superuser / unprivileged branches
	if ok, _ := srv.checkDynamicRBACR67(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), nil), 0; !ok {
		t.Fatal("expected nil principal allowed")
	}
	if ok, st := callRBAC(http.MethodGet, "/_cat/indices", "", akRestricted); ok || st != http.StatusForbidden {
		t.Fatalf("expected apiKey restriction deny, got ok=%v st=%d", ok, st)
	}
	if ok, _ := callRBAC(http.MethodGet, "/_xpack/security/user/mon", "", monP); !ok {
		t.Fatal("expected GET own user allowed via _xpack/security rewrite")
	}
	if ok, st := callRBAC(http.MethodPut, "/_security/user/tok/_password", "", tokP); ok || st != http.StatusForbidden {
		t.Fatalf("expected token password change 403, got ok=%v st=%d", ok, st)
	}
	if ok, _ := callRBAC(http.MethodPost, "/_security/user/mon/_password", "", monP); !ok {
		t.Fatal("expected basic self password change allowed")
	}
	if ok, st := callRBAC(http.MethodGet, "/_search", "", &securityPrincipalR67{username: "noroles"}); ok || st != http.StatusForbidden {
		t.Fatalf("expected no assigned roles 403, got ok=%v st=%d", ok, st)
	}
	if ok, st := callRBAC(http.MethodGet, "/_search", "", &securityPrincipalR67{username: "fleet_unprivileged_secrets", roles: []string{"fleet_unprivileged"}}); ok || st != http.StatusForbidden {
		t.Fatalf("expected explicit unprivileged fixture 403, got ok=%v st=%d", ok, st)
	}
	if ok, st := callRBAC(http.MethodGet, "/_search", "", &securityPrincipalR67{username: "ghost", roles: []string{"nonexistent"}}); ok || st != http.StatusForbidden {
		t.Fatalf("expected empty roleMaps 403, got ok=%v st=%d", ok, st)
	}

	// /metrics
	if ok, _ := callRBAC(http.MethodGet, "/metrics", "", monP); !ok {
		t.Fatal("expected GET /metrics allowed for monitor")
	}
	if ok, _ := callRBAC(http.MethodPost, "/metrics", "", monP); ok {
		t.Fatal("expected POST /metrics denied")
	}

	// _security subroutes: privilege (app-specific + body + oversized), api_key (grant/delete/get/post), user delete service token
	if ok, _ := callRBAC(http.MethodPut, "/_security/privilege/app1", "", monP); !ok {
		t.Fatal("expected app1 privilege manage allowed")
	}
	if ok, _ := callRBAC(http.MethodPost, "/_security/privilege", `{"app1":{}}`, monP); !ok {
		t.Fatal("expected body app1 privilege manage allowed")
	}
	if ok, st := callRBAC(http.MethodPost, "/_security/privilege", strings.Repeat("a", (1<<20)+10), monP); ok || st != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized privilege body, got ok=%v st=%d", ok, st)
	}
	if ok, st := callRBAC(http.MethodPost, "/_security/api_key/grant", "", unprivP); ok || st != http.StatusForbidden {
		t.Fatalf("expected api_key grant 403, got ok=%v st=%d", ok, st)
	}
	if ok, _ := callRBAC(http.MethodDelete, "/_security/api_key", "", unprivP); ok {
		t.Fatal("expected unpriv DELETE api_key denied")
	}
	if ok, _ := callRBAC(http.MethodGet, "/_security/api_key", "", unprivP); ok {
		t.Fatal("expected unpriv GET api_key denied")
	}
	if ok, _ := callRBAC(http.MethodPost, "/_security/api_key/invalidate", "", unprivP); ok {
		t.Fatal("expected unpriv POST api_key/invalidate denied")
	}
	if ok, st := callRBAC(http.MethodDelete, "/_security/user/foo", "", svcP); ok || st != http.StatusForbidden {
		t.Fatalf("expected service token user delete 403, got ok=%v st=%d", ok, st)
	}

	// _xpack, _data_stream, _connector, _application, and other top-level _* endpoints
	allowedCalls := []struct{ m, p string }{
		{http.MethodGet, "/_xpack"},
		{http.MethodGet, "/_data_stream/ds1"},
		{http.MethodGet, "/_connector"},
		{http.MethodPost, "/_application/search_application/my-app/_search"},
		{http.MethodGet, "/_ingest/pipeline"},
		{http.MethodGet, "/_ilm/policy"},
		{http.MethodGet, "/_slm/policy"},
		{http.MethodGet, "/_template/t1"},
		{http.MethodGet, "/_ml/anomaly_detectors"},
		{http.MethodGet, "/_inference/model"},
		{http.MethodGet, "/_watcher/watch/w1"},
		{http.MethodGet, "/_ccr/stats"},
		{http.MethodGet, "/_fleet/agents"},
		{http.MethodGet, "/_rollup/job"},
		{http.MethodGet, "/_autoscaling/policy"},
		{http.MethodGet, "/_enrich/policy"},
		{http.MethodPost, "/_transform/_preview"},
		{http.MethodGet, "/_snapshot/repo"},
		{http.MethodGet, "/_license"},
		{http.MethodPost, "/_text_structure/find_field_structure"},
		{http.MethodPost, "/_profiling/stacktraces"},
		{http.MethodGet, "/_cluster/health"},
		{http.MethodGet, "/_cat/indices"},
		{http.MethodGet, "/_resolve/index/logs-1"},
		{http.MethodGet, "/_tasks"},
		{http.MethodPost, "/_plugins/_sql"},
		{http.MethodGet, "/_plugins/_security/authinfo"},
		{http.MethodPost, "/_plugins/_asynchronous_search"},
		{http.MethodGet, "/_plugins/_ism/policies"},
		{http.MethodGet, "/_search/pipeline"},
		{http.MethodPost, "/_search"},
		{http.MethodPost, "/_field_caps"},
		{http.MethodPost, "/_analyze"},
		{http.MethodGet, "/_mapping"},
		{http.MethodGet, "/_disk_usage"},
		{http.MethodGet, "/_all/_search"},
		{http.MethodGet, "/logs-1/_ccr/stats"},
		{http.MethodPost, "/logs-*/_search"},
		{http.MethodGet, "/logs-alias/_mapping"},
	}
	for _, c := range allowedCalls {
		if ok, st := callRBAC(c.m, c.p, "", monP); !ok {
			t.Fatalf("expected %s %s allowed for monP, got st=%d", c.m, c.p, st)
		}
	}

	deniedCalls := []struct {
		m, p string
		pr   *securityPrincipalR67
	}{
		{http.MethodGet, "/_xpack/security/role", unprivP},
		{http.MethodDelete, "/_data_stream/ds1", unprivP},
		{http.MethodPut, "/_data_stream/ds1", unprivP},
		{http.MethodGet, "/_fleet/secrets", monP},
		{http.MethodGet, "/_connector/_secret/s1", monP},
		{http.MethodPost, "/_connector/_secret/s1", monP},
		{http.MethodPost, "/_connector", monP},
		{http.MethodPost, "/_query_rules/r1", monP},
		{http.MethodPost, "/_synonyms/s1", monP},
		{http.MethodPost, "/_application/analytics/c1/event", monP},
		{http.MethodGet, "/_application/analytics/c1", monP},
		{http.MethodPost, "/_application/search_application/my-app/_search", akSearchApp},
		{http.MethodPost, "/_application/search_application/my-app/_search", unprivP},
		{http.MethodPost, "/_application/search_application/my-app", unprivP},
		{http.MethodPost, "/_tasks/123/_cancel", monP},
		{http.MethodPost, "/_stats", monP},
		{http.MethodPost, "/_bulk", monP},
		{http.MethodPost, "/_plugins/_sql", unprivP},
		{http.MethodPost, "/_plugins/_asynchronous_search", unprivP},
		{http.MethodPost, "/_plugins/_ism/policies/p1", unprivP},
		{http.MethodPost, "/_plugins/unknown", monP},
		{http.MethodPost, "/_search/pipeline/p1", monP},
		{http.MethodPost, "/_search", unprivP},
		{http.MethodPost, "/_field_caps", unprivP},
		{http.MethodPut, "/_mapping", monP},
		{http.MethodPost, "/_cache/clear", monP},
		{http.MethodGet, "/_disk_usage", unprivP},
		{http.MethodPost, "/_reload_search_analyzers", monP},
		{http.MethodPost, "/_all/_doc", monP},
		{http.MethodGet, "/_unknown_endpoint", monP},
		{http.MethodPost, "/logs-1/_downsample/ds", monP},
		{http.MethodPost, "/logs-1/_ccr/follow", monP},
		{http.MethodDelete, "/logs-1", monP},
		{http.MethodPut, "/logs-1", monP},
		{http.MethodDelete, "/logs-1/_doc/1", monP},
		{http.MethodPost, "/logs-1/_delete_by_query", monP},
		{http.MethodPost, "/logs-1/_update/1", monP},
		{http.MethodPost, "/logs-1/_doc/1", monP},
		{http.MethodPost, "/logs-1/_doc/1?op_type=create", monP},
		{http.MethodPut, "/missing-*/_doc/1", monP},
		{http.MethodPost, "/secret-1/_search", monP},
	}
	for _, c := range deniedCalls {
		if ok, _ := callRBAC(c.m, c.p, "", c.pr); ok {
			t.Fatalf("expected %s %s denied for %s", c.m, c.p, c.pr.username)
		}
	}
}

type r77ReadyzBackend struct {
	*MemoryBackend
	mu          sync.Mutex
	pingErr     error
	aliveBEs    int
	feOK        bool
	healthErr   error
	beforeProbe func()
}

func (b *r77ReadyzBackend) Ping(ctx context.Context) error {
	b.mu.Lock()
	err := b.pingErr
	hook := b.beforeProbe
	b.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err != nil {
		return err
	}
	return b.MemoryBackend.Ping(ctx)
}

func (b *r77ReadyzBackend) CheckClusterHealth(context.Context) (int, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.aliveBEs, b.feOK, b.healthErr
}

func TestRound77Cov_SecurityDesiredNodesReadyzAndQueryCache(t *testing.T) {
	t.Parallel()

	// 1. internal_routes.go: parseAndNormalizeDesiredNodesBodyR67, handleUpdateDesiredNodesR67, handleDesiredNodesRouteR67
	validBody := `{"nodes":[{"settings":{"node":{"name":"n1","external_id":"e1","roles":["master","data"]}},"processors":4,"memory":"8gb","storage":"100gb"}]}`
	invalidBodies := []string{
		``,
		`{bad`,
		`{}`,
		`{"nodes":"not-array"}`,
		`{"nodes":[]}`,
		`{"nodes":[123]}`,
		`{"nodes":[{}]}`,
		`{"nodes":[{"settings":"bad"}]}`,
		`{"nodes":[{"settings":{"a..b":1}}]}`,
		`{"nodes":[{"settings":{"node":1,"node.name":"n1"}}]}`,
		`{"nodes":[{"settings":{"other":"v"},"processors":1,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node.external_id":"e1"},"processors":1,"memory":"1gb","storage":"1gb"},{"settings":{"node.external_id":"e1"},"processors":1,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1","roles":"master, ,data"}},"processors":1,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1","roles":["bad_role"]}},"processors":1,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1","roles":[123]}},"processors":1,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1","roles":123}},"processors":1,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1","roles":"bad_role"}},"processors":1,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1","roles":["data"]}},"processors":1,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors":1,"processors_range":{"min":1},"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors":"4","memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors":0,"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors_range":"bad","memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors_range":{},"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors_range":{"min":-1},"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors_range":{"min":4,"max":-1},"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors_range":{"min":4,"max":2},"memory":"1gb","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors":2,"storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors":2,"memory":"badsize","storage":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors":2,"memory":"1gb"}]}`,
		`{"nodes":[{"settings":{"node":{"name":"n1"}},"processors":2,"memory":"1gb","storage":"badsize"}]}`,
	}
	for i, body := range invalidBodies {
		_, _, _, st, _, _ := parseAndNormalizeDesiredNodesBodyR67([]byte(body), "8.15.0")
		if st != http.StatusBadRequest {
			t.Fatalf("invalidBody[%d] expected 400, got %d (%s)", i, st, body)
		}
	}
	rangeBody := `{"nodes":[{"settings":{"node.name":"n1","node.roles":"master,data"},"processors_range":{"min":2,"max":8},"memory":"8gb","storage":"100gb","node_version":"8.15.0"}]}`
	nodes, _, usedDep, st, _, _ := parseAndNormalizeDesiredNodesBodyR67([]byte(rangeBody), "8.15.0")
	if st != 0 || len(nodes) != 1 || !usedDep {
		t.Fatalf("expected valid rangeBody with node_version deprecation, got st=%d usedDep=%v", st, usedDep)
	}

	srv, _ := newTestServer()
	doRoute := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		rec := httptest.NewRecorder()
		segs := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
		srv.handleDesiredNodesRouteR67(rec, req, segs)
		return rec
	}

	// GET before set -> 404, POST -> 405, _latest POST -> 405, PUT wrong segs -> 404, default -> 404
	if rec := doRoute(http.MethodGet, "/_internal/desired_nodes", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 before set, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPost, "/_internal/desired_nodes", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /_internal/desired_nodes, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPost, "/_internal/desired_nodes/_latest", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /_internal/desired_nodes/_latest, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPut, "/_internal/desired_nodes/only_one", validBody); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on short PUT path, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPost, "/_internal/desired_nodes/a/b", validBody); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unsupported route method, got %d", rec.Code)
	}

	// handleUpdateDesiredNodesR67 validation branches
	for _, tc := range []struct {
		target string
		body   string
		code   int
	}{
		{"/_internal/desired_nodes/%20/1", validBody, http.StatusBadRequest},
		{"/_internal/desired_nodes/h1/notlong", validBody, http.StatusBadRequest},
		{"/_internal/desired_nodes/h1/0", validBody, http.StatusBadRequest},
		{"/_internal/desired_nodes/h1/1?dry_run=maybe", validBody, http.StatusBadRequest},
		{"/_internal/desired_nodes/h1/1", `{"nodes":[{"settings":{"other":"v"},"processors":1,"memory":"1gb","storage":"1gb"}]}`, http.StatusBadRequest},
	} {
		if rec := doRoute(http.MethodPut, tc.target, tc.body); rec.Code != tc.code {
			t.Fatalf("PUT %s expected %d, got %d: %s", tc.target, tc.code, rec.Code, rec.Body.String())
		}
	}

	// Dry-run, deprecation, idempotency, conflict, different digest, version eviction (>256), history replacement, GET/HEAD/DELETE
	if rec := doRoute(http.MethodPut, "/_internal/desired_nodes/h1/1?dry_run=true", rangeBody); rec.Code != http.StatusOK || rec.Header().Get("Warning") == "" {
		t.Fatalf("expected dry_run=true 200 with Warning header, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPut, "/_internal/desired_nodes/h1/2?dry_run=false", validBody); rec.Code != http.StatusOK {
		t.Fatalf("expected PUT h1/2 200, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPut, "/_internal/desired_nodes/h1/1", validBody); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for superseded version, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPut, "/_internal/desired_nodes/h1/2", rangeBody); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for same version different digest, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPut, "/_internal/desired_nodes/h1/2", validBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 idempotent same version+digest, got %d", rec.Code)
	}
	// Pre-populate >256 versions to cover pruning loop
	srv.internalClusterState.mu.Lock()
	for v := int64(10); v < 270; v++ {
		srv.internalClusterState.desiredNodes.Versions[v] = desiredNodesVersionRecordR67{version: v, digest: "d"}
	}
	srv.internalClusterState.mu.Unlock()
	if rec := doRoute(http.MethodPut, "/_internal/desired_nodes/h1/300", validBody); rec.Code != http.StatusOK {
		t.Fatalf("expected PUT h1/300 200, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodPut, "/_internal/desired_nodes/h2/1", validBody); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"replaced_existing_history_id":true`) {
		t.Fatalf("expected replaced_existing_history_id:true, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRoute(http.MethodGet, "/_internal/desired_nodes/_latest", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected GET _latest 200, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodHead, "/_internal/desired_nodes", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected HEAD 200, got %d", rec.Code)
	}
	if rec := doRoute(http.MethodDelete, "/_internal/desired_nodes", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected DELETE 200, got %d", rec.Code)
	}

	// 2. observability.go: readyzCacheR67.check
	mem := NewMemoryBackend(false)
	hb := &r77ReadyzBackend{MemoryBackend: mem, aliveBEs: 1, feOK: true}
	rsrv := NewServer("es_compat", hb, transpiler.TranspilerOptions{})
	var nilRC *readyzCacheR67
	if st, p := nilRC.check(context.Background(), rsrv); st != http.StatusOK || p["status"] != "ready" {
		t.Fatalf("expected nil readyzCache to probe directly, got st=%d p=%v", st, p)
	}
	if st, _ := (&readyzCacheR67{}).check(context.Background(), nil); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for nil server, got %d", st)
	}
	rc := &readyzCacheR67{ttl: 0}
	if st, p := rc.check(context.Background(), rsrv); st != http.StatusOK || p["status"] != "ready" {
		t.Fatalf("expected readyz probe 200, got st=%d p=%v", st, p)
	}
	// Cache hit
	if st, p := rc.check(context.Background(), rsrv); st != http.StatusOK || p["status"] != "ready" {
		t.Fatalf("expected readyz cache hit 200, got st=%d p=%v", st, p)
	}
	// Stale cache -> unhealthy ClusterHealthBackend -> 503
	rc.mu.Lock()
	rc.snapshot.checkedAt = time.Now().Add(-time.Hour)
	rc.mu.Unlock()
	hb.mu.Lock()
	hb.feOK = false
	hb.mu.Unlock()
	if st, _ := rc.check(context.Background(), rsrv); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when feOK=false, got %d", st)
	}
	// ClusterHealth error
	rc.mu.Lock()
	rc.snapshot = nil
	rc.mu.Unlock()
	hb.mu.Lock()
	hb.healthErr = errors.New("be err")
	hb.mu.Unlock()
	if st, _ := rc.check(context.Background(), rsrv); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on CheckClusterHealth error, got %d", st)
	}
	// Ping error
	rc.mu.Lock()
	rc.snapshot = nil
	rc.mu.Unlock()
	hb.mu.Lock()
	hb.pingErr = errors.New("ping down")
	hb.mu.Unlock()
	if st, _ := rc.check(context.Background(), rsrv); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on Ping error, got %d", st)
	}
	// Draining toggled during probe
	rc2 := &readyzCacheR67{ttl: time.Second}
	hb.mu.Lock()
	hb.pingErr = nil
	hb.healthErr = nil
	hb.feOK = true
	hb.beforeProbe = func() { rc2.markDraining() }
	hb.mu.Unlock()
	if st, p := rc2.check(context.Background(), rsrv); st != http.StatusServiceUnavailable || p["status"] != "draining" {
		t.Fatalf("expected 503 draining when marked during probe, got st=%d p=%v", st, p)
	}
	if st, p := rc2.check(context.Background(), rsrv); st != http.StatusServiceUnavailable || p["status"] != "draining" {
		t.Fatalf("expected immediate 503 draining, got st=%d p=%v", st, p)
	}

	// 3. querycache.go: clearShardRequestCacheEntriesR63
	var nilCacheSrv *Server
	nilCacheSrv.clearShardRequestCacheEntriesR63([]string{"idx1"})
	stCache := srv.getOrCreateShardRequestCacheR63()
	stCache.mu.Lock()
	stCache.entries["k1"] = shardRequestCacheEntryR63{payload: []byte("1234"), targets: []string{"idx1\x00route1"}}
	stCache.entries["k2"] = shardRequestCacheEntryR63{payload: []byte("12345"), targets: []string{"idx2"}}
	stCache.totalBytes = 9
	stCache.bytesByIdx["idx1\x00route1"] = 4
	stCache.bytesByIdx["idx2"] = 5
	stCache.lruList = list.New()
	stCache.lruIndex["stale"] = stCache.lruList.PushBack("stale")
	stCache.lruIndex["k1"] = stCache.lruList.PushBack("k1")
	stCache.lruIndex["k2"] = stCache.lruList.PushBack("k2")
	stCache.mu.Unlock()

	srv.clearShardRequestCacheEntriesR63([]string{"idx1"})
	stCache.mu.RLock()
	if _, ok := stCache.entries["k1"]; ok {
		t.Fatal("expected k1 cleared by baseTarget idx1")
	}
	if _, ok := stCache.entries["k2"]; !ok || stCache.totalBytes != 5 {
		t.Fatalf("expected k2 preserved and totalBytes=5, got %d", stCache.totalBytes)
	}
	stCache.mu.RUnlock()

	srv.clearShardRequestCacheEntriesR63(nil)
	stCache.mu.RLock()
	if len(stCache.entries) != 0 || stCache.totalBytes != 0 {
		t.Fatalf("expected full clear on empty targets, got entries=%d bytes=%d", len(stCache.entries), stCache.totalBytes)
	}
	stCache.mu.RUnlock()
}

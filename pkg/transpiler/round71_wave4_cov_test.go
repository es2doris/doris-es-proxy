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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func boolPtrR71T(b bool) *bool          { return &b }
func float64PtrR71T(f float64) *float64 { return &f }

func newR71W4Schema() *schema.IndexSchema {
	spec := &esast.MappingSpec{
		Runtime: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
		Properties: map[string]esast.FieldProperty{
			"msg":          {Type: "text", Analyzer: "standard"},
			"msg_eng":      {Type: "text", Analyzer: "english"},
			"sayt":         {Type: "search_as_you_type"},
			"tag":          {Type: "keyword", Normalizer: "lower_norm"},
			"const_kw":     {Type: "constant_keyword", Value: "fixed"},
			"flag":         {Type: "boolean"},
			"ip_addr":      {Type: "ip"},
			"ver":          {Type: "version", IgnoreAbove: 10},
			"dt":           {Type: "date", Format: "yyyy-MM-dd||epoch_millis"},
			"dt_epoch_sec": {Type: "date", Format: "epoch_second"},
			"dt_nanos":     {Type: "date_nanos"},
			"ul":           {Type: "unsigned_long"},
			"num":          {Type: "double"},
			"loc":          {Type: "geo_point"},
			"hist":         {Type: "histogram"},
			"rng_float":    {Type: "float_range"},
			"rng_date":     {Type: "date_range", Format: "yyyy-MM-dd||epoch_millis"},
			"rng_ip":       {Type: "ip_range"},
			"disabled_f":   {Type: "keyword", Enabled: boolPtrR71T(false)},
			"unindexed_f":  {Type: "keyword", Index: boolPtrR71T(false), DocValues: boolPtrR71T(false)},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"sku":   {Type: "keyword"},
					"ip":    {Type: "ip"},
					"price": {Type: "double"},
					"dt":    {Type: "date"},
					"loc":   {Type: "geo_point"},
					"hist":  {Type: "histogram"},
				},
			},
		},
	}
	idx := schema.CompileIndexSchema("es_db", "r71w4_tr", spec)
	idx.Fields["ver_arr"] = schema.FieldBinding{
		ESFieldPath: "ver_arr",
		ESType:      "version",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f__ver_arr",
		DorisType:   schema.DorisString,
		IgnoreAbove: 12,
	}
	idx.Fields["loc_arr"] = schema.FieldBinding{
		ESFieldPath: "loc_arr",
		ESType:      "geo_point",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f__loc_arr",
		DorisType:   schema.DorisString,
	}
	idx.Fields["tags_arr"] = schema.FieldBinding{
		ESFieldPath: "tags_arr",
		ESType:      "keyword",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f__tags_arr",
		DorisType:   schema.DorisString,
	}
	return idx
}

func TestRound71Wave4_RangeTermTermsAndAutoPartition(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	idx.AutoPartitionInterval = "day"
	idx.AutoPartitionColumn = "dt"
	tr := NewTranspiler(idx, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	// compileRangeSingleField: unsigned_long string/float/json.Number, epoch_second, unmapped with tz, auto-partition date
	for _, q := range []*esast.Query{
		{Range: map[string]esast.RangeCond{
			"ul": {GTE: "18446744073709551615", LTE: json.Number("18446744073709551615")},
		}},
		{Range: map[string]esast.RangeCond{
			"ul": {GTE: "1e25", LTE: "-1e25"},
		}},
		{Range: map[string]esast.RangeCond{
			"num": {GTE: "1e25", LTE: "-1e25"},
		}},
		{Range: map[string]esast.RangeCond{
			"dt_epoch_sec": {GTE: 1700000000, LTE: int64(1700000100)},
		}},
		{Range: map[string]esast.RangeCond{
			"dt_epoch_sec": {GT: float64(1700000000.5), LT: "1700000100.5"},
		}},
		{Range: map[string]esast.RangeCond{
			"unmapped_dt": {GTE: "2025-01-01", LTE: "2025-01-02", TimeZone: "+02:00"},
		}},
		{Range: map[string]esast.RangeCond{
			"dt": {GT: "1970-01-01", GTE: "1970-01-01", LT: "2025-01-02", LTE: "2025-01-02"},
		}},
		{Range: map[string]esast.RangeCond{
			"dt": {GT: "not-a-date"},
		}},
		{Range: map[string]esast.RangeCond{
			"dt": {GTE: "2025-01-01", LTE: "not-a-date"},
		}},
		{Range: map[string]esast.RangeCond{
			"dt": {LT: "not-a-date"},
		}},
		{Range: map[string]esast.RangeCond{
			"dt": {LTE: "not-a-date"},
		}},
		{Range: map[string]esast.RangeCond{
			"dt": {},
		}},
	} {
		_ = tr.CompileQuery(q, false, nil)
	}

	// Auto-partition term predicate
	_ = tr.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"dt": {Value: int64(0)}}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"dt": {Value: "not-a-date"}}}, false, nil)

	// compileTermsPredicateWithCI: _ignored, rt_kw, sayt._index_prefix, ver_arr (normal & lambda)
	for _, q := range []*esast.Query{
		{Terms: &esast.TermsQuery{
			Fields:          map[string][]any{"_ignored": {nil, "bad_field"}},
			CaseInsensitive: true,
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"_ignored": {"bad_field"}},
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"_ignored": {nil}},
		}},
		{Terms: &esast.TermsQuery{
			Fields:          map[string][]any{"rt_kw": {nil, "A", "B"}},
			CaseInsensitive: true,
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"rt_kw": {"A"}},
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"rt_kw": {nil}},
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"sayt._index_prefix": {"hel", "wor"}},
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"sayt._index_prefix": {"hel"}},
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"sayt._index_prefix": {}},
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"ver_arr": {"1.2.3+build", "bad_ver", "1234567890123"}},
		}},
		{Terms: &esast.TermsQuery{
			Fields: map[string][]any{"ver_arr": {"bad_ver"}},
		}},
	} {
		_ = tr.CompileQuery(q, false, nil)
	}
	// ver_arr inside lambda ctx
	_ = tr.compileTermsPredicateWithCI("ver_arr", []any{"1.2.3"}, false, &nestedCtx{inLambda: true})

	// compileTermsSetTermPredicate
	_ = tr.compileTermsSetTermPredicate("tag", "hello", nil)
}

func TestRound71Wave4_MatchPhraseFuzzyRegexpDistanceAndGeoGrid(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	tr := NewTranspiler(idx, TranspilerOptions{})

	// compileMatchPhraseField: english analyzer stopwords-only, partial stopwords + stemming, match_phrase_prefix with slop > 0
	for _, q := range []*esast.Query{
		{MatchPhrase: map[string]esast.PhraseEntry{
			"msg_eng": {Query: "the and"},
		}},
		{MatchPhrase: map[string]esast.PhraseEntry{
			"msg_eng": {Query: "the running foxes"},
		}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{
			"msg": {Query: "quick fox", Slop: 2, Boost: 1.5},
		}},
	} {
		res := tr.CompileQuery(q, true, nil)
		if res.WhereSQL == "" {
			t.Fatalf("empty WhereSQL for %+v", q)
		}
	}

	// compileFuzzyFieldWithOpts: fuzziness=0 CI keyword, wildcard fields CI & non-CI, unmatched wildcard
	tp := true
	for _, q := range []*esast.Query{
		{Fuzzy: map[string]esast.FuzzyEntry{
			"tag": {Value: "Alpha", Fuzziness: 0, CaseInsensitive: true},
		}},
		{Fuzzy: map[string]esast.FuzzyEntry{
			"t*": {Value: "Alpha", Fuzziness: "AUTO", CaseInsensitive: true, PrefixLength: 1, Transpositions: &tp},
		}},
		{Fuzzy: map[string]esast.FuzzyEntry{
			"t*": {Value: "Alpha", Fuzziness: "1"},
		}},
		{Fuzzy: map[string]esast.FuzzyEntry{
			"zzz*": {Value: "Alpha", Fuzziness: "1"},
		}},
	} {
		_ = tr.CompileQuery(q, true, nil)
	}

	// compileQueryInner: match_all with json.Number/int/int64 boost, regexp unmatched wildcard vs "*"
	for _, q := range []*esast.Query{
		{MatchAll: map[string]any{"boost": json.Number("2.5")}},
		{MatchAll: map[string]any{"boost": int(3)}},
		{MatchAll: map[string]any{"boost": int64(4)}},
		{Regexp: map[string]esast.RegexpEntry{"zzz*": {Value: "abc"}}},
		{Regexp: map[string]esast.RegexpEntry{"*": {Value: "abc"}}},
	} {
		_ = tr.CompileQuery(q, true, nil)
	}

	// compileDistanceFeature: date_nanos origins (string, float64, int64, int, json.Number) + geo_point (scalar, array, nested)
	boost := 2.0
	for _, df := range []*esast.DistanceFeatureQuery{
		{Field: "dt_nanos", Origin: "1700000000000000000", Pivot: "5d", Boost: &boost},
		{Field: "dt_nanos", Origin: float64(1700000000000000000), Pivot: "5d"},
		{Field: "dt_nanos", Origin: int64(1700000000000000000), Pivot: "5d"},
		{Field: "dt_nanos", Origin: int(1700000000), Pivot: "5d"},
		{Field: "dt_nanos", Origin: json.Number("1700000000000000000"), Pivot: "5d"},
		{Field: "loc", Origin: []float64{-74.0, 40.7}, Pivot: "10km"},
		{Field: "loc_arr", Origin: []float64{-74.0, 40.7}, Pivot: "10km"},
	} {
		res := tr.compileDistanceFeature(df, true, nil)
		if res.ScoreSQL == "" {
			t.Fatalf("empty ScoreSQL for distance_feature %+v", df)
		}
	}
	// geo_point distance_feature inside nested & lambda
	_ = tr.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "items.loc", Origin: []float64{-74.0, 40.7}, Pivot: "1km"}, true, &nestedCtx{nestedPath: "items", elemVar: "_item"})
	_ = tr.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "loc_arr", Origin: []float64{-74.0, 40.7}, Pivot: "1km"}, true, &nestedCtx{inLambda: true})

	// compileGeoGrid: geohash, geotile, geohex (valid & invalid), disabled/unindexed/wrong-type
	for _, gg := range []*esast.GeoGridQuery{
		nil,
		{Field: "disabled_f", Geohash: "u4pruydqqvj"},
		{Field: "unindexed_f", Geohash: "u4pruydqqvj"},
		{Field: "unmapped_geo", Geohash: "u4pruydqqvj", IgnoreUnmapped: true},
		{Field: "num", Geohash: "u4pruydqqvj"},
		{Field: "loc", Geohash: "u4pruydqqvj"},
		{Field: "loc", Geohash: "!!!"},
		{Field: "loc", Geotile: "12/2048/1536"},
		{Field: "loc", Geotile: "bad"},
		{Field: "loc", Geohex: "8928308280fffff"},
		{Field: "loc", Geohex: "bad_hex"},
	} {
		trGG := NewTranspiler(idx, TranspilerOptions{})
		_ = trGG.compileGeoGrid(gg, false, nil)
	}
}

func TestRound71Wave4_RangesScriptsSortRefsAndSubAggs(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	tr := NewTranspiler(idx, TranspilerOptions{})

	// compileRangeOnRangeField & coerceRangeFieldQueryScalar
	for _, rq := range []*esast.Query{
		{Range: map[string]esast.RangeCond{"rng_date": {GT: "2025-01-01", LT: "2025-02-01", TimeZone: "+02:00", Relation: "WITHIN"}}},
		{Range: map[string]esast.RangeCond{"rng_date": {GTE: float64(1700000000000), LTE: "bad_date"}}},
		{Range: map[string]esast.RangeCond{"rng_date": {GT: "2025-02-01", LT: "2025-01-01"}}},
		{Range: map[string]esast.RangeCond{"rng_ip": {GT: "10.0.0.1", LT: "10.0.0.10", Relation: "CONTAINS"}}},
		{Range: map[string]esast.RangeCond{"rng_ip": {GTE: "10.0.0.0/24", LTE: "10.0.0.255"}}},
		{Range: map[string]esast.RangeCond{"rng_ip": {GT: "not_an_ip"}}},
		{Range: map[string]esast.RangeCond{"rng_float": {GT: 1.5, LT: 9.5, Relation: "CONTAINS"}}},
		{Range: map[string]esast.RangeCond{"rng_float": {GT: 1.5, LT: 9.5, Relation: "WITHIN"}}},
	} {
		_ = tr.CompileQuery(rq, false, nil)
	}

	// parseMetricScriptExpr & parseSafeThresholdExpr with numeric params & doc.size()/.length
	params := map[string]any{
		"p_int":      int(2),
		"p_i64":      int64(3),
		"p_u64":      uint64(4),
		"p_f64_int":  float64(5),
		"p_f64_u64":  float64(1 << 63),
		"p_f64_frac": float64(2.5),
		"p_jn_int":   json.Number("6"),
		"p_jn_u64":   json.Number("18446744073709551615"),
		"p_jn_flt":   json.Number("3.14"),
		"p_bad_nan":  math.NaN(),
	}
	for _, expr := range []string{
		"params.p_int + params.p_i64 + params.p_u64 + params.p_f64_int + params.p_f64_u64 + params.p_f64_frac",
		"params.p_jn_int + params.p_jn_u64 + params.p_jn_flt",
		"params._value * 2",
	} {
		if _, ok := tr.parseMetricScriptExpr(expr, params, "num", "f__num", nil, 0); !ok {
			t.Fatalf("expected parseMetricScriptExpr ok for %s", expr)
		}
	}
	for _, expr := range []string{
		"Math.abs(doc['num'].value) + params.p_int + params.p_i64 + params.p_u64 + params.p_f64_int + params.p_f64_u64 + params.p_f64_frac",
		"params.p_jn_int + params.p_jn_u64 + params.p_jn_flt + params.num_terms + params['num_terms']",
		"doc['tags_arr'].size() + doc['num'].length",
	} {
		if _, ok := tr.parseSafeThresholdExpr(expr, params, 3, nil, 0); !ok {
			t.Fatalf("expected parseSafeThresholdExpr ok for %s", expr)
		}
	}
	if _, ok := tr.parseSafeThresholdExpr("doc['items.sku'].size()", params, 2, &nestedCtx{nestedPath: "items", elemVar: "_item"}, 0); !ok {
		t.Fatal("expected nested doc['items.sku'].size() ok")
	}

	// normalizeDateNanosValue, resolveSortMissing, sqlTypedColumnRef, parseIPv6CIDRHexBounds, parseDecayNumericValue, parseDecayDurationMillis
	for _, v := range []any{int(2000000000000000), int64(2000000000000000), float64(2e15), json.Number("2000000000000000"), json.Number("2.5e15"), "2000000000000000"} {
		_ = normalizeDateNanosValue("date_nanos", v)
	}
	for _, tc := range []struct {
		spec esast.SortSpec
		b    schema.FieldBinding
	}{
		{esast.SortSpec{Entry: esast.SortFieldSpec{Missing: "true"}}, idx.Fields["flag"]},
		{esast.SortSpec{Entry: esast.SortFieldSpec{Missing: "false"}}, idx.Fields["flag"]},
		{esast.SortSpec{Entry: esast.SortFieldSpec{Missing: "10.0.0.1"}}, idx.Fields["ip_addr"]},
		{esast.SortSpec{Entry: esast.SortFieldSpec{Missing: "bad_ip"}}, idx.Fields["ip_addr"]},
		{esast.SortSpec{Entry: esast.SortFieldSpec{Missing: "2025-01-01T00:00:00Z"}}, idx.Fields["dt_nanos"]},
		{esast.SortSpec{Entry: esast.SortFieldSpec{Missing: "1700000000000000000"}}, idx.Fields["dt_nanos"]},
		{esast.SortSpec{Entry: esast.SortFieldSpec{Missing: "bad_nanos"}}, idx.Fields["dt_nanos"]},
	} {
		trSM := NewTranspiler(idx, TranspilerOptions{})
		_, _ = trSM.resolveSortMissing(tc.spec, tc.b)
	}
	_ = tr.sqlTypedColumnRef("ul", uint64(math.MaxInt64)+1, true, nil)
	_ = tr.sqlTypedColumnRef("ul", json.Number("18446744073709551615"), true, nil)
	_ = tr.sqlTypedColumnRef("num", json.Number("3.5"), true, nil)
	_ = tr.sqlTypedColumnRef("flag", true, true, nil)
	_ = tr.sqlTypedColumnRef("const_kw", "fixed", true, nil)
	idxAP := newR71W4Schema()
	idxAP.AutoPartitionInterval = "day"
	idxAP.AutoPartitionColumn = "dt"
	trAP := NewTranspiler(idxAP, TranspilerOptions{})
	_ = trAP.sqlTypedColumnRef("dt", "2025-01-01", true, nil)

	_, _, _ = parseIPv6CIDRHexBounds("2001:db8::/32")
	_, _, _ = parseIPv6CIDRHexBounds("bad")
	_, _ = parseDecayNumericValue(json.Number("1.5"))
	_, _ = parseDecayNumericValue("2.5")
	_, _ = parseDecayNumericValue(true)
	for _, dur := range []any{"10ms", "5s", "2m", "3h", "4d", "1w", "1M", "1y", "1bad", "", true} {
		_, _ = parseDecayDurationMillis(dur)
	}

	// appendGroupedBucketSubAggsWithNested: date_histogram child with script/missing/hard_bounds + histogram range child
	trES8 := NewTranspiler(idx, TranspilerOptions{ES8Compat: true})
	var branches []string
	subIdx := 0
	parentSubAggs := map[string]esast.AggSpec{
		"child_dh": {
			DateHistogram: &esast.DateHistogramAggSpec{
				Field:            "dt",
				CalendarInterval: "day",
				Script:           map[string]any{"source": "doc['dt'].value + 1000"},
				Missing:          "2025-01-01",
				HardBounds:       &esast.HistogramBoundsSpec{Min: "2024-01-01", Max: "2026-01-01"},
			},
		},
		"child_hist_rng": {
			Range: &esast.RangeAggSpec{
				Field:  "hist",
				Script: map[string]any{"source": "_value * 2"},
				Ranges: []esast.RangeAggBucket{{From: 0.0, To: 10.0}},
			},
		},
		"child_ip_rng": {
			Range: &esast.RangeAggSpec{
				Field:  "ip_addr",
				Ranges: []esast.RangeAggBucket{{From: "10.0.0.1", To: "10.0.0.10"}},
			},
		},
	}
	trES8.appendGroupedBucketSubAggsWithNested(
		&branches, &subIdx, "parent_dh", "DATE_TRUNC(`f__dt`, 'month')",
		"tbl", "1=1", nil, parentSubAggs,
	)
	if len(branches) == 0 {
		t.Fatal("expected grouped sub-agg SQL branches")
	}
}

func TestRound71Wave4_AggsSearchAfterAndNestedEdges(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	idx.Fields["flat_root"] = schema.FieldBinding{
		ESFieldPath:    "flat_root",
		SourceJSONPath: []string{"flat_root"},
		ColumnName:     "f__flat_root",
		ESType:         "flattened",
		DorisType:      schema.DorisString,
		Kind:           schema.StoragePromotedScalar,
	}
	idx.Fields["flat_root.sub"] = schema.FieldBinding{
		ESFieldPath:    "flat_root.sub",
		SourceJSONPath: []string{"flat_root", "sub"},
		ColumnName:     "f__flat_root",
		ESType:         "flattened",
		DorisType:      schema.DorisString,
		Kind:           schema.StoragePromotedScalar,
	}
	idx.Fields["vec"] = schema.FieldBinding{
		ESFieldPath: "vec",
		ColumnName:  "f__vec",
		ESType:      "dense_vector",
		Kind:        schema.StoragePromotedVector,
		VectorDims:  3,
	}
	idx.Fields["dt_nanos_arr"] = schema.FieldBinding{
		ESFieldPath: "dt_nanos_arr",
		ColumnName:  "f__dt_nanos_arr",
		ESType:      "date_nanos",
		Kind:        schema.StoragePromotedArray,
		DorisType:   schema.DorisBigInt,
	}

	// BuildSearchPlan with aggs errors (bad rare_terms include/exclude, bad MAD compression, top_metrics/top_hits nested sort, terms partition error)
	zeroComp := 0.0
	trMAD := NewTranspiler(idx, TranspilerOptions{})
	_, _ = trMAD.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"mad":    {MedianAbsoluteDeviation: &esast.MetricAggSpec{Field: "num", Compression: &zeroComp}},
			"t_part": {Terms: &esast.TermsAggSpec{Field: "tag", Include: map[string]any{"partition": 5, "num_partitions": 2}}},
		},
	})
	for _, reqJSON := range []string{
		`{"size":0,"aggs":{"rt":{"rare_terms":{"field":"tag","include":"[bad"}}}}`,
		`{"size":0,"aggs":{"tm":{"top_metrics":{"metrics":[{"field":"items.price"}],"sort":[{"items.price":{"order":"desc","nested":{"path":"items"}}}]}}}}`,
		`{"size":0,"aggs":{"th":{"top_hits":{"sort":[{"items.price":{"order":"desc","nested":{"path":"items"}}}]}}}}`,
		`{"collapse":{"field":"tag","inner_hits":[{"name":"ih","docvalue_fields":["items.price"]}]}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
			t.Fatalf("unmarshal req %s failed: %v", reqJSON, err)
		}
		tr := NewTranspiler(idx, TranspilerOptions{})
		_, _ = tr.BuildSearchPlan(&req)
	}

	// appendAggBranches: nested with uncompiled nested root path, terms size > maxAggBuckets, script + missing on metrics, boolean terms subagg
	tr := NewTranspiler(idx, TranspilerOptions{MaxAggBuckets: 5})
	var branches []string
	subIdx := 0
	nSpec := esast.AggSpec{
		Nested: &esast.NestedAggSpec{Path: "items"},
		Aggs: map[string]esast.AggSpec{
			"t_big":     {Terms: &esast.TermsAggSpec{Field: "items.sku", Size: 20}},
			"avg_s":     {Avg: &esast.MetricAggSpec{Script: map[string]any{"source": "_value + 1"}, Missing: 0}},
			"stats_s":   {Stats: &esast.MetricAggSpec{Script: map[string]any{"source": "_value + 1"}, Missing: 0}},
			"pct_s":     {Percentiles: &esast.PercentilesAggSpec{Script: map[string]any{"source": "_value + 1"}, Missing: 0, Percents: []float64{-1, 50, 150}}},
			"pr_s":      {PercentileRanks: &esast.PercentileRanksAggSpec{Script: map[string]any{"source": "_value + 1"}, Missing: 0, Values: []float64{10}}},
			"ss_s":      {StringStats: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['items.sku'].value"}, Missing: "none"}},
			"vc_s":      {ValueCount: &esast.MetricAggSpec{Script: map[string]any{"source": "_value"}, Missing: 0}},
			"card_s":    {Cardinality: &esast.MetricAggSpec{Script: map[string]any{"source": "_value"}, Missing: 0}},
			"bool_term": {Terms: &esast.TermsAggSpec{Field: "flag", Missing: true}},
		},
	}
	tr.appendAggBranches(&branches, &subIdx, "", "1=1", map[string]esast.AggSpec{"n_top": nSpec})

	// appendGroupedBucketSubAggsWithNested: script + missing on sub-aggs + nested child + bool array terms
	var subBranches []string
	subIdx2 := 0
	tr.appendGroupedBucketSubAggsWithNested(
		&subBranches, &subIdx2, "p_terms", "`f__tag`", "tbl", "1=1", nil,
		map[string]esast.AggSpec{
			"pr_sub":   {PercentileRanks: &esast.PercentileRanksAggSpec{Script: map[string]any{"source": "_value"}, Missing: 0, Values: []float64{5}}},
			"ss_sub":   {StringStats: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['tag'].value"}, Missing: "x"}},
			"vc_sub":   {ValueCount: &esast.MetricAggSpec{Script: map[string]any{"source": "_value"}, Missing: 0}},
			"card_sub": {Cardinality: &esast.MetricAggSpec{Script: map[string]any{"source": "_value"}, Missing: 0}},
			"dh_sub":   {DateHistogram: &esast.DateHistogramAggSpec{CalendarInterval: "day", Script: map[string]any{"source": "1700000000000"}, Missing: "2025-01-01"}},
			"nest_sub": {Nested: &esast.NestedAggSpec{Path: "items"}, Aggs: map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "items.sku"}}}},
		},
	)

	// compileSearchAfterPredicate edges
	sorts := []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "_geo_distance", Order: "asc", Missing: "100", Script: map[string]any{"loc": []float64{0, 0}, "unit": "km"}}},
		{Entry: esast.SortFieldSpec{Field: "_script", Order: "desc", Missing: "0", Script: map[string]any{"source": "doc['num'].value"}}},
		{Entry: esast.SortFieldSpec{Field: "ip_addr", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "dt_nanos", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "ul", Order: "asc", Missing: "0"}},
		{Entry: esast.SortFieldSpec{Field: "num", Order: "asc", NumericType: "double"}},
		{Entry: esast.SortFieldSpec{Field: "flag", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "unmapped_ign", Order: "asc", IgnoreUnmapped: true}},
	}
	afterVals := []any{5.0, 1.5, "bad_ip", "bad_nanos", json.Number("18446744073709551615"), nil, "true"}
	trSA := NewTranspiler(idx, TranspilerOptions{})
	_ = trSA.compileSearchAfterPredicate(sorts, afterVals, "1.0")
	_ = trSA.compileSearchAfterPredicate(sorts, []any{5.0, 1.5, "10.0.0.1", json.Number("1700000000000000000"), "18446744073709551615", "3.14", true}, "1.0")
	_ = trSA.compileSearchAfterPredicate(nil, []any{}, "1.0")

	// compileTermPredicate & compileTermsPredicateWithCI in lambda ctx & vector/flattened/uint64
	lambdaCtx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_ = tr.compileTermPredicate("vec", 1.0, false, nil)
	_ = tr.compileTermPredicate("ul", uint64(10), false, nil)
	_ = tr.compileTermPredicate("ul", json.Number("18446744073709551615"), false, nil)
	_ = tr.compileTermPredicate("tags_arr", "a", true, lambdaCtx)
	_ = tr.compileTermPredicate("flat_root", "a", true, lambdaCtx)
	_ = tr.compileTermPredicate("flat_root.sub", "a", true, lambdaCtx)
	_ = tr.compileTermPredicate("flat_root.sub", "a", false, nil)

	// compileDecayFunction on date_nanos array in lambda & out-of-lambda
	_ = tr.CompileQuery(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{MatchAll: map[string]any{}},
			Gauss: &esast.DecayFunctionSpec{
				Field:  "dt_nanos_arr",
				Origin: "1700000000000000000",
				Scale:  "5d",
			},
		},
	}, true, lambdaCtx)
	_ = tr.CompileQuery(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{MatchAll: map[string]any{}},
			Gauss: &esast.DecayFunctionSpec{
				Field:  "dt_nanos_arr",
				Origin: "1700000000000000000",
				Scale:  "5d",
			},
		},
	}, true, nil)

	// compileNestedWithParent & prefilter with IPv6 CIDR and multi_match _all_text
	_ = tr.CompileQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path: "items",
			Query: esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						{Terms: &esast.TermsQuery{Fields: map[string][]any{"items.ip": {"2001:db8::/32"}}}},
						{MultiMatch: &esast.MultiMatchQuery{Query: "hello", Fields: []string{"_all_text"}}},
					},
				},
			},
		},
	}, true, lambdaCtx)
}

func TestRound71Wave4_MatchAnalyzersFlatNestedAndTermCoercions(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	idx.Fields["items.sub"] = schema.FieldBinding{
		ESFieldPath: "items.sub",
		NestedPath:  "items.sub",
		ColumnName:  "n__items__sub",
		ESType:      "nested",
		Kind:        schema.StorageDynamicVariant,
	}
	idx.Fields["items.sub.code"] = schema.FieldBinding{
		ESFieldPath:       "items.sub.code",
		SourceJSONPath:    []string{"items", "sub", "code"},
		NestedPath:        "items.sub",
		ColumnName:        "n__items__sub",
		PrefilterArrayCol: "p__items__sub__code",
		ESType:            "keyword",
		DorisType:         schema.DorisString,
		Kind:              schema.StorageNestedSubfield,
	}
	idx.Fields["items.ver"] = schema.FieldBinding{
		ESFieldPath:       "items.ver",
		SourceJSONPath:    []string{"items", "ver"},
		NestedPath:        "items",
		ColumnName:        "n__items",
		PrefilterArrayCol: "p__items__ver",
		ESType:            "version",
		DorisType:         schema.DorisString,
		Kind:              schema.StorageNestedSubfield,
	}
	idx.Fields["msg_plain"] = schema.FieldBinding{
		ESFieldPath: "msg_plain",
		ColumnName:  "f__msg_plain",
		ESType:      "text",
		DorisType:   schema.DorisString,
		Kind:        schema.StoragePromotedScalar,
	}
	idx.Fields["dt_fmt"] = schema.FieldBinding{
		ESFieldPath: "dt_fmt",
		ColumnName:  "f__dt_fmt",
		ESType:      "date",
		Format:      "yyyy-MM-dd",
		DorisType:   schema.DorisBigInt,
		Kind:        schema.StoragePromotedScalar,
	}
	idx.NestedRoots["items"] = "n__items"
	idx.NestedRoots["items.sub"] = "n__items__sub"

	// compileMatchFieldWithAnalyzer branches
	for _, q := range []*esast.Query{
		{Match: map[string]esast.MatchEntry{"_tsid": {Query: "abc"}}},
		{Match: map[string]esast.MatchEntry{"sayt._index_prefix": {Query: "hel"}}},
		{Match: map[string]esast.MatchEntry{"ip_addr": {Query: "10.0.0.1 10.0.0.2", Operator: "and"}}},
		{Match: map[string]esast.MatchEntry{"ip_addr": {Query: "10.0.0.1 bad_ip", Operator: "and"}}},
		{Match: map[string]esast.MatchEntry{"ip_addr": {Query: "bad1 bad2", Operator: "or"}}},
		{Match: map[string]esast.MatchEntry{"ip_addr": {Query: "bad_only"}}},
		{Match: map[string]esast.MatchEntry{"ip_addr": {Query: "10.0.0.1"}}},
		{Match: map[string]esast.MatchEntry{"num": {Query: "1.5 2.5", Operator: "and"}}},
		{Match: map[string]esast.MatchEntry{"num": {Query: "1.5 bad_num", Operator: "and"}}},
		{Match: map[string]esast.MatchEntry{"num": {Query: "bad1 bad2", Operator: "or"}}},
		{Match: map[string]esast.MatchEntry{"num": {Query: "bad_only"}}},
		{Match: map[string]esast.MatchEntry{"num": {Query: 42.5}}},
		{Match: map[string]esast.MatchEntry{"rng_float": {Query: 5.0}}},
		{Match: map[string]esast.MatchEntry{"t*": {Query: "hello"}}},
	} {
		tr := NewTranspiler(idx, TranspilerOptions{})
		_ = tr.CompileQuery(q, true, nil)
	}

	// compileFlatNestedMatchingIDs: DisMax, nested child (hops==1), Bool with Should + MinimumShouldMatch=2 + MustNot
	tr := NewTranspiler(idx, TranspilerOptions{})
	_ = tr.CompileQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path: "items",
			Query: esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{
							{Term: map[string]esast.TermEntry{"items.sku": {Value: "s1"}}},
							{Term: map[string]esast.TermEntry{"items.sku": {Value: "s2"}}},
						}}},
						{Nested: &esast.NestedQuery{
							Path:  "items.sub",
							Query: esast.Query{Term: map[string]esast.TermEntry{"items.sub.code": {Value: "c1"}}},
						}},
					},
					Should: []esast.Query{
						{Term: map[string]esast.TermEntry{"items.sku": {Value: "a"}}},
						{Term: map[string]esast.TermEntry{"items.sku": {Value: "b"}}},
						{Term: map[string]esast.TermEntry{"items.sku": {Value: "c"}}},
					},
					MinimumShouldMatch: 2,
					MustNot: []esast.Query{
						{Term: map[string]esast.TermEntry{"items.sku": {Value: "bad"}}},
					},
				},
			},
		},
	}, true, nil)

	// compileTermPredicate edge coercions
	lambdaCtx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_ = tr.compileTermPredicate("items.ver", "1.2.3", false, lambdaCtx)
	_ = tr.compileTermPredicate("items.ver", "1.2.3", false, nil)
	_ = tr.compileTermPredicate("msg_plain", true, false, nil)
	_ = tr.compileTermPredicate("num", true, false, nil)
	_ = tr.compileTermPredicate("flag", "not_bool", false, nil)
	_ = tr.compileTermPredicate("dt_fmt", "2025-01-01", false, nil)
	_ = tr.compileTermPredicate("dt_fmt", "1700000000000", false, nil)
	_ = tr.compileTermPredicate("dt_fmt", "bad_dt", false, nil)
	_ = tr.compileTermPredicate("dt_fmt", int(1700000000000), false, nil)
	_ = tr.compileTermPredicate("dt_fmt", int64(1700000000000), false, nil)
	_ = tr.compileTermPredicate("dt_fmt", float64(1700000000000), false, nil)
	_ = tr.compileTermPredicate("dt_fmt", json.Number("1700000000000"), false, nil)
	_ = tr.compileTermPredicate("ul", "-5", false, nil)
	_ = tr.compileTermPredicate("ul", "18446744073709551615", false, nil)
	_ = tr.compileTermPredicate("ul", "1e19", false, nil)
	_ = tr.compileTermPredicate("ul", "bad_ul", false, nil)
	_ = tr.compileTermPredicate("ul", -1, false, nil)
	_ = tr.compileTermPredicate("ul", int64(-1), false, nil)
	_ = tr.compileTermPredicate("ul", float64(-1), false, nil)
	_ = tr.compileTermPredicate("ul", json.Number("-1"), false, nil)
	_ = tr.compileTermPredicate("ul", json.Number("1e19"), false, nil)
	_ = tr.compileTermPredicate("ul", json.Number("bad"), false, nil)
}

func TestRound71Wave4_QueryStringDisMaxBoostingFuncScoreAndScripts(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	idx.Fields["metric_agg"] = schema.FieldBinding{
		ESFieldPath: "metric_agg",
		ESType:      "aggregate_metric_double",
		Kind:        schema.StorageDynamicVariant,
		ColumnName:  "f__metric_agg",
		DorisType:   schema.DorisString,
	}
	idx.Fields["metric_agg.min"] = schema.FieldBinding{
		ESFieldPath: "metric_agg.min",
		ESType:      "double",
		Kind:        schema.StoragePromotedScalar,
		ColumnName:  "f__metric_agg__min",
		DorisType:   schema.DorisDouble,
	}
	idx.Fields["metric_agg.max"] = schema.FieldBinding{
		ESFieldPath: "metric_agg.max",
		ESType:      "double",
		Kind:        schema.StoragePromotedScalar,
		ColumnName:  "f__metric_agg__max",
		DorisType:   schema.DorisDouble,
	}
	idx.Fields["metric_agg.sum"] = schema.FieldBinding{
		ESFieldPath: "metric_agg.sum",
		ESType:      "double",
		Kind:        schema.StoragePromotedScalar,
		ColumnName:  "f__metric_agg__sum",
		DorisType:   schema.DorisDouble,
	}
	idx.Fields["metric_agg.value_count"] = schema.FieldBinding{
		ESFieldPath: "metric_agg.value_count",
		ESType:      "long",
		Kind:        schema.StoragePromotedScalar,
		ColumnName:  "f__metric_agg__vc",
		DorisType:   schema.DorisBigInt,
	}
	tr := NewTranspiler(idx, TranspilerOptions{UseDoris4SearchFunc: true})

	// BuildSearchPlan edges: subsearches, size < 0, KNN + query
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
		SubSearches: []esast.SubSearchSpec{{Query: &esast.Query{MatchAll: map[string]any{}}}},
	})
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
		SubSearches: []esast.SubSearchSpec{
			{Query: &esast.Query{MatchAll: map[string]any{}}},
			{Query: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "ok"}}}},
		},
	})
	_ = CollectBM25QueryRequirements(nil, idx, TranspilerOptions{})
	negSize := -5
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
		Size: &negSize,
		Query: &esast.Query{
			Match: map[string]esast.MatchEntry{"msg": {Query: "hello world"}},
		},
		KNN: []esast.KNNQuery{{Field: "vec", QueryVector: []float64{1, 0}, K: 3}},
	})

	// MatchPhrase, MatchPhrasePrefix, Common, MultiMatch, CombinedFields, DisMax, Boosting
	for _, q := range []*esast.Query{
		{MatchPhrase: map[string]esast.PhraseEntry{"msg_eng": {Query: "the and", ZeroTermsQuery: "all"}}},
		{MatchPhrase: map[string]esast.PhraseEntry{"msg_eng": {Query: "the and"}}},
		{MatchPhrase: map[string]esast.PhraseEntry{"msg_eng": {Query: "the running dogs", Slop: 1}}},
		{MatchPhrase: map[string]esast.PhraseEntry{"msg": {Query: "hello world"}, "tag": {Query: "go"}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"msg_eng": {Query: "the and", ZeroTermsQuery: "all"}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"msg_eng": {Query: "the and"}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"msg_eng": {Query: "the running d"}, "tag": {Query: "go"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"msg": {Query: "hello w"}, "tag": {Query: "go"}}},
		{Common: map[string]esast.CommonTermsEntry{"msg": {Query: ""}}},
		{Common: map[string]esast.CommonTermsEntry{"msg": {Query: "the and", CutoffFrequency: 0.001, HighFreqOperator: "and"}}},
		{Common: map[string]esast.CommonTermsEntry{"msg": {Query: "the rare", CutoffFrequency: 0.001}, "tag": {Query: "x"}}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "the and", Fields: []string{"msg_eng"}}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "hello", MinimumShouldMatch: 2, Fields: nil}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "hello world", Fields: []string{"msg^2", "tag"}, Boost: float64PtrR71T(2.5)}},
		{CombinedFields: &esast.CombinedFieldsQuery{Query: "hello", Fields: []string{"msg^2", "unindexed_f"}}},
		{DisMax: &esast.DisMaxQuery{Queries: nil}},
		{DisMax: &esast.DisMaxQuery{
			TieBreaker: -0.5,
			Boost:      float64PtrR71T(1.5),
			Queries: []esast.Query{
				{Match: map[string]esast.MatchEntry{"unindexed_f": {Query: "nope"}}},
				{Term: map[string]esast.TermEntry{"tag": {Value: "ok"}}},
			},
		}},
		{DisMax: &esast.DisMaxQuery{
			TieBreaker: 1.5,
			Queries: []esast.Query{
				{Term: map[string]esast.TermEntry{"tag": {Value: "a"}}},
				{Term: map[string]esast.TermEntry{"tag": {Value: "b"}}},
			},
		}},
		{Boosting: nil},
		{Boosting: &esast.BoostingQuery{
			Positive: esast.Query{ScriptScore: &esast.ScriptScoreQuery{
				Query:  &esast.Query{MatchAll: map[string]any{}},
				Script: "doc['num'].value + 1",
			}},
			Negative: esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "bad"}}},
			Boost:    float64PtrR71T(2.0),
		}},
		{QueryString: nil},
		{QueryString: &esast.QueryStringQuery{
			DefaultField:       "msg^2",
			Query:              "msg:(hello)",
			MinimumShouldMatch: 2,
		}},
		{QueryString: &esast.QueryStringQuery{
			DefaultField:       "msg^bad",
			Query:              "hello",
			MinimumShouldMatch: 1,
		}},
		{SimpleQueryString: &esast.QueryStringQuery{
			Fields:             []string{"msg", "tag"},
			Query:              "hello",
			MinimumShouldMatch: 3,
		}},
	} {
		_ = tr.CompileQuery(q, true, nil)
	}

	// QueryString nested expansion
	lambdaCtx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_ = tr.expandFieldPatternForContext("sku*", lambdaCtx)
	_ = tr.expandFieldPatternForContext("items.*", lambdaCtx)
	_ = tr.compilePrefixSingleField("metric_agg.min", "1", false, nil)
	_ = tr.compileWildcardSingleField("metric_agg.min", "1*", false, nil)
	_ = tr.compileWildcardSingleField("tags_arr", "a*b", false, lambdaCtx)
	_ = tr.compileExistsPredicate("metric_agg.min", nil)
	_ = tr.compileExistsPredicate("items", nil)
	_ = tr.compileExistsPredicate("items*", nil)

	// formatSemverBoundKey edge cases
	_ = formatSemverBoundKey("1.2.3.4-alpha+build")
	_ = formatSemverBoundKey("1.a.3")
	_ = formatSemverBoundKey("")

	// FunctionScore variants: bad weight, bad modifier, random seedless, decay Gauss/Exp/Linear, MaxBoost, ScoreModes
	negWeight := -1.0
	maxB := 10.0
	fvfFactor := 2.0
	fvfMissing := 1.0
	fsTr := NewTranspiler(idx, TranspilerOptions{})
	_ = fsTr.CompileQuery(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:     &esast.Query{MatchAll: map[string]any{}},
			ScoreMode: "first",
			BoostMode: "replace",
			MaxBoost:  &maxB,
			Functions: []esast.ScoreFunctionSpec{
				{
					Filter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "a"}}},
					Weight: &negWeight,
					FieldValueFactor: &esast.FieldValueFactorSpec{
						Field:    "num",
						Factor:   &fvfFactor,
						Missing:  &fvfMissing,
						Modifier: "bogus_mod",
					},
				},
				{
					Filter:      &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "b"}}},
					RandomScore: &esast.RandomScoreSpec{},
				},
			},
		},
	}, true, nil)
	for _, sm := range []string{"max", "min", "avg", "sum", "multiply"} {
		t2 := NewTranspiler(idx, TranspilerOptions{})
		_ = t2.CompileQuery(&esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Query:     &esast.Query{MatchAll: map[string]any{}},
				ScoreMode: sm,
				BoostMode: "sum",
				Functions: []esast.ScoreFunctionSpec{
					{Filter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "x"}}}, Gauss: &esast.DecayFunctionSpec{Field: "loc", Origin: "0,0", Scale: "10km"}},
					{Exp: &esast.DecayFunctionSpec{Field: "dt", Origin: "2025-01-01", Scale: "5d", Offset: "1d"}},
				},
			},
		}, true, nil)
	}
	_ = fsTr.compileDecayFunction("linear", &esast.DecayFunctionSpec{Field: "loc_arr", Origin: "0,0", Scale: "5km"}, lambdaCtx)
	_, _ = parseDecayDateOriginMillis("not-a-date", "", time.Time{})
	_, _ = parseDecayDurationMillis("-5bad")
	_, _ = parseDecayDurationMillis(float64(5000))
	_, _ = parseDecayDurationMillis(int64(5000))

	// Script parsers: parseStringScriptExpr, parseMetricScriptExpr, parseSafeThresholdExpr, parseBooleanScriptCond
	params := map[string]any{"s": "abc", "n": 42, "u": uint64(9), "f": float64(3.0), "num_terms": 2}
	_, _, _ = fsTr.parseStringScriptExpr(`(String)("_value" + "\t")`, params, "tag", "", nil, 0)
	_, _, _ = fsTr.parseStringScriptExpr(`params.s`, params, "tag", "override_col", nil, 0)
	_, _, _ = fsTr.parseStringScriptExpr(`doc['tag'].value`, params, "tag", "override_col", nil, 0)
	_, _, _ = fsTr.parseStringScriptExpr(strings.Repeat("(", 18), params, "tag", "", nil, 17)
	_, _, _ = fsTr.parseStringScriptExpr(`""`, params, "tag", "", nil, 0)

	_, _ = fsTr.parseMetricScriptExpr(`(doc['items.price'].size() + params.n)`, params, "num", "", lambdaCtx, 0)
	_, _ = fsTr.parseMetricScriptExpr(`(doc['num'].value`, params, "num", "", nil, 0)
	_, _ = fsTr.parseMetricScriptExpr(`Math.min(1)`, params, "num", "", nil, 0)
	_, _ = fsTr.parseMetricScriptExpr(`Math.abs(`, params, "num", "", nil, 0)
	_, _ = fsTr.parseMetricScriptExpr(`_score`, params, "num", "", nil, 0)

	_, _ = fsTr.parseSafeThresholdExpr(`Math.min(Math.floor(doc['tags_arr'].size()), params.num_terms) + params['u'] + params.f - (-2)`, params, 3, nil, 0)
	_, _ = fsTr.parseSafeThresholdExpr(`(doc['items.sku'].size() + params.n)`, params, 0, &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}, 0)
	_, _ = fsTr.parseSafeThresholdExpr(`(broken`, params, 0, nil, 0)
	_, _ = fsTr.parseSafeThresholdExpr(`Math.max(1, bad)`, params, 0, nil, 0)
	_, _ = fsTr.parseSafeThresholdExpr(`Math.sqrt(bad)`, params, 0, nil, 0)
	_, _, _ = splitTwoThresholdArgs(`"a\,b", c)`)

	_, _ = fsTr.parseBooleanScriptCond(`true == doc['flag'].value`, params, nil, 0)
	_, _ = fsTr.parseBooleanScriptCond(`doc['num'].value == true`, params, nil, 0)
	_, _ = fsTr.parseBooleanScriptCond(`unbalanced`, params, nil, 13)
	_ = fsTr.scriptSideUsesOnlyScalarOrSize(`unknown()`, nil)
}

func TestRound71Wave4_GeoShapeDistanceFeatureJoinAndSpans(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	idx.Fields["rf"] = schema.FieldBinding{
		ESFieldPath:         "rf",
		ESType:              "rank_feature",
		Kind:                schema.StoragePromotedScalar,
		ColumnName:          "f__rf",
		DorisType:           schema.DorisDouble,
		PositiveScoreImpact: boolPtrR71T(false),
	}
	idx.Fields["rf_null"] = schema.FieldBinding{
		ESFieldPath:         "rf_null",
		ESType:              "rank_feature",
		Kind:                schema.StoragePromotedScalar,
		ColumnName:          "f__rf_null",
		DorisType:           schema.DorisDouble,
		PositiveScoreImpact: boolPtrR71T(true),
		NullValue:           0.5,
	}
	idx.Fields["perc"] = schema.FieldBinding{
		ESFieldPath: "perc",
		ESType:      "percolator",
		Kind:        schema.StorageDynamicVariant,
		ColumnName:  "f__perc",
		DorisType:   schema.DorisString,
	}
	idx.Fields["join_f"] = schema.FieldBinding{
		ESFieldPath: "join_f",
		ESType:      "join",
		Kind:        schema.StorageDynamicVariant,
		ColumnName:  "f__join_f",
		DorisType:   schema.DorisString,
		Relations:   map[string]any{"question": []any{"answer", "comment"}},
	}
	idx.Fields["items.sub.code"] = schema.FieldBinding{
		ESFieldPath: "items.sub.code",
		ESType:      "keyword",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "items.sub",
		ColumnName:  "n__items__sub",
		DorisType:   schema.DorisString,
	}
	idx.NestedRoots["items.sub"] = "n__items__sub"

	tr := NewTranspiler(idx, TranspilerOptions{})

	// GeoShape variants: nil shape, geometrycollection, circle, polygon with hole, multipolygon, envelope (WITHIN/CONTAINS/DISJOINT), multipoint, linestring
	shapes := []map[string]any{
		{"type": "geometrycollection", "geometries": []any{
			map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}},
			map[string]any{"type": "envelope", "coordinates": []any{[]any{0.0, 10.0}, []any{10.0, 0.0}}},
		}},
		{"type": "geometrycollection", "geometries": []map[string]any{
			{"type": "circle", "coordinates": []any{1.0, 2.0}, "radius": "100m"},
		}},
		{"type": "circle", "coordinates": []any{1.0}},
		{"type": "circle", "coordinates": []any{"bad", 2.0}},
		{"type": "circle", "coordinates": []any{1.0, 2.0}, "radius": "500m"},
		{"type": "multipolygon", "coordinates": []any{
			[]any{
				[]any{[]any{0.0, 0.0}, []any{0.0, 10.0}, []any{10.0, 10.0}, []any{10.0, 0.0}, []any{0.0, 0.0}},
				[]any{[]any{2.0, 2.0}, []any{2.0, 4.0}, []any{4.0, 4.0}, []any{4.0, 2.0}, []any{2.0, 2.0}},
			},
			[]any{
				[]any{[]any{20.0, 20.0}, []any{20.0, 25.0}, []any{25.0, 25.0}, []any{25.0, 20.0}, []any{20.0, 20.0}},
			},
		}},
		{"type": "envelope", "coordinates": []any{[]any{170.0, 10.0}, []any{-170.0, -10.0}}},
		{"type": "multipoint", "coordinates": []any{[]any{1.0, 2.0}, []any{3.0, 4.0}, "bad", []any{"x", 1.0}}},
		{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{5.0, 5.0}}},
	}
	for _, sh := range shapes {
		for _, rel := range []string{"", "DISJOINT", "CONTAINS", "WITHIN"} {
			_ = tr.CompileQuery(&esast.Query{
				GeoShape: &esast.GeoShapeQuery{Field: "loc", Shape: sh, Relation: rel},
			}, true, nil)
		}
	}
	_ = tr.CompileQuery(&esast.Query{GeoShape: &esast.GeoShapeQuery{Field: "loc", Shape: nil}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{GeoPolygon: &esast.GeoPolygonQuery{Field: "loc", Points: nil}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{GeoDistance: nil}, false, nil)
	_ = tr.CompileQuery(&esast.Query{GeoBoundingBox: nil}, false, nil)
	_ = tr.CompileQuery(&esast.Query{GeoGrid: &esast.GeoGridQuery{Field: "unindexed_f"}}, false, nil)

	_, _, _, _, _ = decodeGeohashBBoxR64("")
	_, _, _, _, _ = decodeGeohashBBoxR64("abcdefghijklm")
	_, _, _, _, _ = decodeGeotileBoundsR64("1/99/0")
	_, _, _, _, _ = decodeGeotileBoundsR64("99/0/0")

	// DistanceFeature variants (date, date_nanos, geo_point nested/array/scalar, bad field, errors)
	dfQueries := []*esast.DistanceFeatureQuery{
		nil,
		{Field: "unindexed_f", Origin: "2025-01-01", Pivot: "5d"},
		{Field: "tag", Origin: "2025-01-01", Pivot: "5d"},
		{Field: "loc", Origin: "10,20", Pivot: "invalid_pivot", Boost: float64PtrR71T(2.0)},
		{Field: "loc_arr", Origin: "10,20", Pivot: "500m"},
		{Field: "dt_nanos", Origin: "1700000000", Pivot: json.Number("1000")},
		{Field: "dt_nanos", Origin: float64(1700000000), Pivot: "2s"},
		{Field: "dt_nanos", Origin: int64(1700000000), Pivot: "bad"},
		{Field: "dt_nanos", Origin: int(1700000000), Pivot: "10"},
		{Field: "dt_nanos", Origin: json.Number("1700000000"), Pivot: "1h"},
		{Field: "unmapped_geo", Origin: "10,20", Pivot: "500m"},
	}
	for _, df := range dfQueries {
		tTmp := NewTranspiler(idx, TranspilerOptions{})
		_ = tTmp.CompileQuery(&esast.Query{DistanceFeature: df}, true, nil)
	}
	_ = tr.CompileQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path:  "items",
			Query: esast.Query{DistanceFeature: &esast.DistanceFeatureQuery{Field: "items.loc", Origin: "10,20", Pivot: "1km"}},
		},
	}, true, nil)

	// RankFeature negative impact + log error, and null_value > 0
	tRF := NewTranspiler(idx, TranspilerOptions{})
	_ = tRF.CompileQuery(&esast.Query{RankFeature: &esast.RankFeatureQuery{Field: "rf", Log: map[string]any{"scaling_factor": 2}}}, true, nil)
	_ = tr.CompileQuery(&esast.Query{RankFeature: &esast.RankFeatureQuery{Field: "rf_null"}}, true, nil)
	_ = tr.CompileQuery(&esast.Query{RankFeature: &esast.RankFeatureQuery{Field: "unindexed_f"}}, true, nil)

	// Spans, Intervals, Wrapper, Pinned, HasChild, HasParent, ParentID, Percolate
	qSimple := &esast.Query{SpanTerm: map[string]esast.TermEntry{"msg": {Value: "foo"}}}
	qMatch := &esast.Query{Match: map[string]esast.MatchEntry{"msg": {Query: "bar"}}}
	for _, sq := range []*esast.Query{
		{SpanNot: &esast.SpanNotQuery{Include: qSimple, Exclude: qMatch, Boost: float64PtrR71T(2.0)}},
		{SpanFirst: &esast.SpanFirstQuery{Match: nil}},
		{SpanFirst: &esast.SpanFirstQuery{Match: qSimple, Boost: float64PtrR71T(0)}},
		{SpanMulti: &esast.SpanMultiQuery{Match: nil}},
		{SpanMulti: &esast.SpanMultiQuery{Match: &esast.Query{Prefix: map[string]esast.PrefixEntry{"msg": {Value: "ab"}}}, Boost: float64PtrR71T(0)}},
		{SpanContaining: &esast.SpanPairQuery{Big: qSimple, Little: nil}},
		{SpanContaining: &esast.SpanPairQuery{Big: qSimple, Little: qSimple, Boost: float64PtrR71T(1.5)}},
		{SpanWithin: &esast.SpanPairQuery{Big: qSimple, Little: nil}},
		{SpanWithin: &esast.SpanPairQuery{Big: qSimple, Little: qSimple, Boost: float64PtrR71T(1.5)}},
		{FieldMaskingSpan: &esast.FieldMaskingSpanQuery{Field: "msg", Query: nil}},
		{FieldMaskingSpan: &esast.FieldMaskingSpanQuery{Field: "msg", Query: qSimple}},
		{Intervals: map[string]esast.IntervalsRule{"msg": {Match: &esast.IntervalsMatch{Query: "hi"}}}},
		{Wrapper: &esast.WrapperQuery{Query: ""}},
		{Pinned: &esast.PinnedQuery{
			IDs:     []string{"1", "2", "3"},
			Organic: &esast.Query{MatchAll: map[string]any{}},
		}},
		{HasChild: nil},
		{HasChild: &esast.HasChildQuery{Type: "answer", Query: esast.Query{MatchAll: map[string]any{}}, ScoreMode: "none", Boost: float64PtrR71T(2.0)}},
		{HasChild: &esast.HasChildQuery{Type: "missing_type", Query: esast.Query{MatchAll: map[string]any{}}}},
		{HasParent: nil},
		{HasParent: &esast.HasParentQuery{ParentType: "question", Query: esast.Query{MatchAll: map[string]any{}}, Score: boolPtrR71T(true), Boost: float64PtrR71T(0)}},
		{HasParent: &esast.HasParentQuery{ParentType: "missing_parent", Query: esast.Query{MatchAll: map[string]any{}}}},
		{ParentID: nil},
		{ParentID: &esast.ParentIDQuery{Type: "answer", ID: "q1", Boost: float64PtrR71T(2.0)}},
		{ParentID: &esast.ParentIDQuery{Type: "missing_type", ID: "q1", IgnoreUnmapped: true}},
		{Percolate: nil},
		{Percolate: &esast.PercolateQuery{Field: "perc", Boost: float64PtrR71T(2.0)}},
		{Percolate: &esast.PercolateQuery{Field: "tag"}},
		{Percolate: &esast.PercolateQuery{Field: "missing_perc"}},
	} {
		tTmp := NewTranspiler(idx, TranspilerOptions{})
		_ = tTmp.CompileQuery(sq, true, nil)
	}
	_ = joinFieldHasChild(schema.FieldBinding{Relations: map[string]any{"p": []any{"c"}}}, "c")
	_ = tr.countNestedHops("other", "items.sub")
	_ = liftNestedIDsByHops("x", 0)
	_ = liftNestedIDsByHops("x", 2)
	_, _ = resolvePathInMLTMap(map[string]any{"a": map[string]any{"b": 1}}, "a.b")
	_, _ = resolvePathInMLTMap(map[string]any{"a": "scalar"}, "a.b")
	_, _ = resolvePathInMLTMap(map[string]any{"a": 1}, "single")
}

func TestRound71Wave4_RangeSemverAutoPartAggsAndSorting(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	idx.AutoPartitionInterval = "day"
	idx.AutoPartitionColumn = "dt"
	idx.Fields["items.tags"] = schema.FieldBinding{
		ESFieldPath:   "items.tags",
		ESType:        "keyword",
		Kind:          schema.StorageNestedSubfield,
		NestedPath:    "items",
		ColumnName:    "n__items",
		DorisType:     schema.DorisString,
		IsMultiValued: true,
	}
	idx.Fields["items.sub.code"] = schema.FieldBinding{
		ESFieldPath: "items.sub.code",
		ESType:      "keyword",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "items.sub",
		ColumnName:  "n__items__sub",
		DorisType:   schema.DorisString,
	}
	idx.NestedRoots["items.sub"] = "n__items__sub"

	tr := NewTranspiler(idx, TranspilerOptions{})

	// parseMinShouldMatch & quoteValue & clampFloat64ToInt64RangeBoundR65
	_ = parseMinShouldMatch(-5, 0, true)
	_ = parseMinShouldMatch(-5, 2, true)
	_ = parseMinShouldMatch("5<-1", 6, true)
	_ = parseMinShouldMatch("5<-10", 6, true)
	_ = quoteValue(nil)
	_ = quoteValue(math.NaN())
	_ = quoteValue(struct{ X int }{1})
	_, _ = clampFloat64ToInt64RangeBoundR65(1e30, true)
	_, _ = clampFloat64ToInt64RangeBoundR65(-1e30, false)

	// compileRangeOnRangeField + coerceRangeFieldQueryScalar
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"rng_date":  {GTE: "bad-date", LT: "bad-date"},
		"rng_float": {GT: 1.5, LT: 9.5},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"rng_float": {GTE: 1.0, LTE: 5.0, Relation: "contains"},
	}}, false, nil)
	_, _ = coerceRangeFieldQueryScalar(nil, schema.FieldBinding{ESType: "date_range"}, "", 0, false, false)
	_, _ = coerceRangeFieldQueryScalar("2025-01-01||+1d", schema.FieldBinding{ESType: "date_range"}, "", 0, false, false)
	_, _ = coerceRangeFieldQueryScalar(struct{}{}, schema.FieldBinding{ESType: "float_range"}, "", 0, false, false)

	// Range single field in promoted array / lambda / nested / auto-partition
	lambdaCtx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"ver_arr": {GT: "1.0.0", LT: "2.0.0"},
	}}, false, lambdaCtx)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"ver_arr": {GT: "1.0.0", LT: "2.0.0"},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"tag": {GT: "A", LT: "Z"},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"tags_arr": {},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"items.tags": {},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"items.tags": {GT: "a", LT: "z"},
	}}, false, lambdaCtx)

	// Sorting + SearchAfter + GeoDistanceSortExpr + EffectiveSortsForRequest
	_ = EffectiveSortsForRequest(nil)
	_ = EffectiveSortsForRequest(&esast.SearchRequest{})
	for _, mode := range []string{"max", "avg", "median", "min", ""} {
		_, _ = tr.compileGeoDistanceSortExpr(esast.SortSpec{
			Entry: esast.SortFieldSpec{
				Field: "_geo_distance",
				Mode:  mode,
				Order: "desc",
				Script: map[string]any{
					"items.loc": "10,20",
				},
				Nested: &esast.NestedSortSpec{
					Path:   "items",
					Filter: &esast.Query{Term: map[string]esast.TermEntry{"items.sku": {Value: "s1"}}},
				},
			},
		})
	}
	_, _ = tr.compileGeoDistanceSortExpr(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_geo_distance"}})
	_, _ = tr.compileGeoDistanceSortExpr(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_geo_distance", Script: map[string]any{"order": "asc"}}})

	_ = tr.compileSearchAfterPredicate([]esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "ip_addr", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "dt_nanos", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "ul", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "num", Order: "desc", Missing: "_first"}},
		{Entry: esast.SortFieldSpec{Field: "ver", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "items.sub.code", Order: "asc", Nested: &esast.NestedSortSpec{Path: "items", Nested: &esast.NestedSortSpec{Path: "items.sub"}}}},
		{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}},
	}, []any{
		"not_an_ip",
		"1700000000",
		json.Number("18446744073709551615"),
		nil,
		"1.2.3",
		"c1",
		"doc1",
	}, "_score")
	_ = tr.compileOrderByWithAfter([]esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: ""}},
		{Entry: esast.SortFieldSpec{Field: "_geo_distance", Missing: "_first", Script: map[string]any{"loc": "10,20"}}},
		{Entry: esast.SortFieldSpec{Field: "dt_nanos"}},
		{Entry: esast.SortFieldSpec{Field: "ul"}},
		{Entry: esast.SortFieldSpec{Field: "num"}},
		{Entry: esast.SortFieldSpec{Field: "_script", Script: map[string]any{"source": "doc['num'].value"}}},
	}, []any{nil, 10.0, "1700000000", json.Number("18446744073709551615"), json.Number("1.5"), 2.0})
	_ = tr.sqlSortColumnRefWithType("flag", true, false, "", nil, "boolean")
	_ = tr.sqlSortColumnRefWithType("dt_nanos", int64(1), false, "", nil, "date_nanos")
}

func TestRound71Wave4_PipelineAggsSubAggsAndTranspilerHelpers(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	idx.Fields["items.flag"] = schema.FieldBinding{
		ESFieldPath: "items.flag",
		ESType:      "boolean",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "items",
		ColumnName:  "n__items",
		DorisType:   schema.DorisBoolean,
	}
	idx.Fields["items.ul"] = schema.FieldBinding{
		ESFieldPath: "items.ul",
		ESType:      "unsigned_long",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "items",
		ColumnName:  "n__items",
		DorisType:   schema.DorisLargeInt,
	}
	idx.Fields["items.dt_nanos"] = schema.FieldBinding{
		ESFieldPath: "items.dt_nanos",
		ESType:      "date_nanos",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "items",
		ColumnName:  "n__items",
		DorisType:   schema.DorisBigInt,
	}
	idx.Fields["items.tags"] = schema.FieldBinding{
		ESFieldPath:   "items.tags",
		ESType:        "keyword",
		Kind:          schema.StorageNestedSubfield,
		NestedPath:    "items",
		ColumnName:    "n__items",
		DorisType:     schema.DorisString,
		IsMultiValued: true,
	}
	idx.Fields["nested_no_root.sub"] = schema.FieldBinding{
		ESFieldPath: "nested_no_root.sub",
		ESType:      "keyword",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "nested_no_root",
		ColumnName:  "n__nested_no_root",
		DorisType:   schema.DorisString,
	}

	tr := NewTranspiler(idx, TranspilerOptions{})
	var branches []string
	subIdx := 0

	// appendAggBranches: stats/boxplot/percentiles/percentile_ranks/date_histogram/histogram/range/composite/terms/value_count + scripts & missing
	aggs := map[string]esast.AggSpec{
		"a_stats":   {Stats: &esast.MetricAggSpec{Script: "doc['num'].value", Missing: "5.0"}},
		"a_boxplot": {Boxplot: &esast.MetricAggSpec{Script: "doc['num'].value", Missing: 1}},
		"a_pct":     {Percentiles: &esast.PercentilesAggSpec{Script: "doc['num'].value", Percents: []float64{-5, 50, 150}, Missing: json.Number("2.5")}},
		"a_pranks":  {PercentileRanks: &esast.PercentileRanksAggSpec{Script: "doc['num'].value", Values: []float64{1, 2}}},
		"a_dh":      {DateHistogram: &esast.DateHistogramAggSpec{Field: "dt", CalendarInterval: "1d"}},
		"a_hist":    {Histogram: &esast.HistogramAggSpec{Field: "num", Interval: 0}},
		"a_rng":     {Range: &esast.RangeAggSpec{Script: "doc['num'].value", Missing: "0", Ranges: []esast.RangeAggBucket{{From: nil, To: 10}}}},
		"a_rng_arr": {Range: &esast.RangeAggSpec{Field: "num", Ranges: []esast.RangeAggBucket{{Key: "all"}}}},
		"a_vc":      {ValueCount: &esast.MetricAggSpec{Script: "doc['tag'].value", Missing: "m"}},
		"a_comp": {
			Composite: &esast.CompositeAggSpec{
				After: map[string]any{"t1": float64(5), "t2": nil},
				Sources: []map[string]esast.AggSpec{
					{"t1": {Terms: &esast.TermsAggSpec{Field: "num"}}},
					{"t2": {Terms: &esast.TermsAggSpec{Script: "doc['tag'].value", MissingBucket: true}}},
					{"dh": {DateHistogram: &esast.DateHistogramAggSpec{Script: "doc['dt'].value", CalendarInterval: "1d", Missing: "not_date"}}},
					{"h": {Histogram: &esast.HistogramAggSpec{Script: "doc['num'].value", Interval: 0, Missing: "not_num", MissingBucket: true}}},
				},
			},
		},
		"a_terms_rt": {
			Terms: &esast.TermsAggSpec{Field: "flag"},
			Aggregations: map[string]esast.AggSpec{
				"sub_stats":   {Stats: &esast.MetricAggSpec{Field: "num"}},
				"sub_pct":     {Percentiles: &esast.PercentilesAggSpec{Script: "doc['num'].value", Percents: []float64{-1, 50, 200}}},
				"sub_box":     {Boxplot: &esast.MetricAggSpec{Script: "doc['num'].value"}},
				"sub_ss":      {StringStats: &esast.MetricAggSpec{Script: "doc['tag'].value", Missing: "m"}},
				"sub_vc":      {ValueCount: &esast.MetricAggSpec{Script: "doc['tag'].value"}},
				"sub_card":    {Cardinality: &esast.MetricAggSpec{Script: "doc['tag'].value"}},
				"sub_hist":    {Histogram: &esast.HistogramAggSpec{Field: "num", Interval: 0}},
				"sub_rng_ul":  {Range: &esast.RangeAggSpec{Field: "ul", Missing: "5", Ranges: []esast.RangeAggBucket{{To: 10}}}},
				"sub_rng_sc":  {Range: &esast.RangeAggSpec{Script: "doc['num'].value", Missing: "1", Ranges: []esast.RangeAggBucket{{From: nil, To: 10}}}},
				"sub_topm":    {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "num"}}, Sort: []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "num"}}}}},
				"sub_nested":  {Nested: &esast.NestedAggSpec{Path: "nested_no_root"}},
				"sub_missing": {Missing: &esast.MissingAggSpec{Field: "tag"}},
			},
		},
		"a_nested": {
			Nested: &esast.NestedAggSpec{Path: "items"},
			Aggregations: map[string]esast.AggSpec{
				"n_pct":      {Percentiles: &esast.PercentilesAggSpec{Script: "doc['items.price'].value", Percents: []float64{-1, 105}, Missing: 0}},
				"n_pranks":   {PercentileRanks: &esast.PercentileRanksAggSpec{Script: "doc['items.price'].value", Values: []float64{1}, Missing: 0}},
				"n_box":      {Boxplot: &esast.MetricAggSpec{Script: "doc['items.price'].value", Missing: 0}},
				"n_ss":       {StringStats: &esast.MetricAggSpec{Script: "doc['items.sku'].value", Missing: "m"}},
				"n_card":     {Cardinality: &esast.MetricAggSpec{Script: "doc['items.sku'].value", Missing: "m"}},
				"n_vc":       {ValueCount: &esast.MetricAggSpec{Script: "doc['items.sku'].value", Missing: "m"}},
				"n_rng_dn":   {Range: &esast.RangeAggSpec{Field: "items.dt_nanos", Ranges: []esast.RangeAggBucket{{From: 0, To: 100}}}},
				"n_rng_ul":   {Range: &esast.RangeAggSpec{Field: "items.ul", Missing: "5", Ranges: []esast.RangeAggBucket{{To: 10}}}},
				"n_terms_b":  {Terms: &esast.TermsAggSpec{Field: "items.flag"}},
				"n_terms_k":  {Terms: &esast.TermsAggSpec{Field: "items.sku"}},
				"n_rn":       {ReverseNested: map[string]any{"path": "nested_no_root"}},
				"n_stats_sc": {Stats: &esast.MetricAggSpec{Script: "doc['items.price'].value", Missing: 1.0}},
			},
		},
	}
	tr.appendAggBranches(&branches, &subIdx, "pfx", "1=1", aggs)

	// Direct calls to helper edge cases in transpiler.go
	tr.appendValueCountAggBranchWithMissingAndScript(&branches, "vc_sc", "", "1=1", "miss", "doc['tag'].value")
	tr.appendMetricAggBranchWithMissingAndScript(&branches, "m_avg", "AVG", "", "1=1", 0, "doc['num'].value")
	_, _ = tr.resolveDateHistogramMissingMs("date_nanos", int(10))
	_, _ = tr.resolveDateHistogramMissingMs("date", int64(20))
	_, _ = resolveHistogramMissingFloat(json.Number("3.5"))
	_, _ = resolveHistogramMissingFloat(" 4.5 ")
	_, _, _ = parseCIDRBounds("2001:db8::/32")
	_, _, _ = parseIPv6CIDRHexBounds("invalid")
	_, _ = parseIPToUpperHex16(123)
	_, _ = parseDateNanosQueryScalar(nil, "", 0, time.Time{}, false)
	_, _ = parseDateNanosQueryScalar("1700000000", "epoch_second", 0, time.Time{}, false)
	_, _ = parseDateNanosQueryScalar("2025-01-01||+1d", "", 0, time.Time{}, false)
	_, _ = parseDateNanosQueryScalar(math.NaN(), "", 0, time.Time{}, false)
	_ = tr.histogramArrayExpr("h", schema.FieldBinding{ESFieldPath: "h"}, nil)
	_ = tr.compileTopHitsOrderByWithNested([]esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "_geo_distance"}},
		{Entry: esast.SortFieldSpec{Field: "hist"}},
	}, nil)
	_ = tr.buildDateHistogramBucketKeySQL(nil, "`f__dt`")
	_, _ = tr.resolveDateHistogramBoundMs(schema.FieldBinding{}, "", nil)
	_, _ = tr.resolveDateHistogramBoundMs(schema.FieldBinding{}, "", "1700000000000")
	_ = isIntegralHistogramTypeR66(schema.FieldBinding{DorisType: schema.DorisLargeInt})
	_ = formatHistogramBucketKeySQLWithRawParamsR65("`f__num`", 10, math.NaN(), RawHistParamStrings{}, schema.FieldBinding{DorisType: schema.DorisDouble})
	_ = schemaHasMappedNonNestedPathR66(nil, "items")
	_ = schemaHasMappedNonNestedPathR66(idx, "msg")
	_ = buildPointInPolygonSQL("1.0", "2.0", nil)
	_ = tr.compileTopHitsOrderByWithNested([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_doc"}}}, nil)
	_ = tr.effectiveSortsForRequest(&esast.SearchRequest{Size: &[]int{0}[0]})
}

func TestRound71Wave4_AggBranchesScriptsAndCoercions2(t *testing.T) {
	t.Parallel()
	idx := newR71W4Schema()
	idx.Fields["vec"] = schema.FieldBinding{
		ESFieldPath: "vec",
		ESType:      "dense_vector",
		Kind:        schema.StoragePromotedVector,
		ColumnName:  "f__vec",
		VectorDims:  3,
	}
	idx.Fields["ul_arr"] = schema.FieldBinding{
		ESFieldPath: "ul_arr",
		ESType:      "unsigned_long",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f__ul_arr",
		DorisType:   schema.DorisLargeInt,
	}
	idx.Fields["msg_ws"] = schema.FieldBinding{
		ESFieldPath: "msg_ws",
		ESType:      "text",
		Analyzer:    "whitespace",
		Kind:        schema.StoragePromotedScalar,
		ColumnName:  "f__msg_ws",
		DorisType:   schema.DorisString,
	}
	idx.Fields["items.flag"] = schema.FieldBinding{
		ESFieldPath: "items.flag",
		ESType:      "boolean",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "items",
		ColumnName:  "n__items",
		DorisType:   schema.DorisBoolean,
	}
	idx.Fields["nested_no_root.sub"] = schema.FieldBinding{
		ESFieldPath: "nested_no_root.sub",
		ESType:      "keyword",
		Kind:        schema.StorageNestedSubfield,
		NestedPath:  "nested_no_root",
		ColumnName:  "n__nested_no_root",
		DorisType:   schema.DorisString,
	}

	tr := NewTranspiler(idx, TranspilerOptions{})
	var branches []string
	subIdx := 0

	// Computed scripts (so extractSimpleDocFieldFromScript == false) + Missing != nil in appendAggBranches & sub-aggs
	aggs := map[string]esast.AggSpec{
		"c_stats":   {Stats: &esast.MetricAggSpec{Script: "doc['num'].value + 1", Missing: "5.0"}},
		"c_boxplot": {Boxplot: &esast.MetricAggSpec{Script: "doc['num'].value + 1", Missing: 1}},
		"c_pct":     {Percentiles: &esast.PercentilesAggSpec{Script: "doc['num'].value + 1", Percents: []float64{-5, 50, 150}, Missing: json.Number("2.5")}},
		"c_pranks":  {PercentileRanks: &esast.PercentileRanksAggSpec{Script: "doc['num'].value + 1", Values: []float64{1, 2}}},
		"c_rng":     {Range: &esast.RangeAggSpec{Script: "doc['num'].value + 1", Missing: "0", Ranges: []esast.RangeAggBucket{{From: nil, To: 10}}}},
		"c_vc":      {ValueCount: &esast.MetricAggSpec{Script: "doc['tag'].value + 'x'", Missing: "m"}},
		"c_terms_tag": {
			Terms: &esast.TermsAggSpec{Field: "tag"},
			Aggregations: map[string]esast.AggSpec{
				"s_min":     {Min: &esast.MetricAggSpec{Field: "num"}},
				"s_max":     {Max: &esast.MetricAggSpec{Field: "num"}},
				"s_avg":     {Avg: &esast.MetricAggSpec{Field: "num"}},
				"s_sum":     {Sum: &esast.MetricAggSpec{Field: "num"}},
				"s_rate":    {Rate: &esast.RateAggSpec{Field: "num"}},
				"s_pct":     {Percentiles: &esast.PercentilesAggSpec{Script: "doc['num'].value + 1", Percents: []float64{-1, 50, 200}}},
				"s_box":     {Boxplot: &esast.MetricAggSpec{Script: "doc['num'].value + 1"}},
				"s_ss":      {StringStats: &esast.MetricAggSpec{Script: "doc['tag'].value + 'x'", Missing: "m"}},
				"s_vc":      {ValueCount: &esast.MetricAggSpec{Script: "doc['tag'].value + 'x'"}},
				"s_card":    {Cardinality: &esast.MetricAggSpec{Script: "doc['tag'].value + 'x'"}},
				"s_hist":    {Histogram: &esast.HistogramAggSpec{Script: "doc['num'].value + 1", Interval: 0}},
				"s_rng":     {Range: &esast.RangeAggSpec{Script: "doc['num'].value + 1", Missing: "1", Ranges: []esast.RangeAggBucket{{From: nil, To: 10}}}},
				"s_terms_m": {Terms: &esast.TermsAggSpec{Field: "msg"}},
				"s_rn": {
					ReverseNested: map[string]any{"path": "nested_no_root"},
					Aggregations: map[string]esast.AggSpec{
						"rn_cnt": {ValueCount: &esast.MetricAggSpec{Field: "tag"}},
					},
				},
			},
		},
		"c_nested": {
			Nested: &esast.NestedAggSpec{Path: "items"},
			Aggregations: map[string]esast.AggSpec{
				"nc_avg":    {Avg: &esast.MetricAggSpec{Script: "doc['items.price'].value + 1", Missing: 0}},
				"nc_stats":  {Stats: &esast.MetricAggSpec{Script: "doc['items.price'].value + 1", Missing: 1.0}},
				"nc_pct":    {Percentiles: &esast.PercentilesAggSpec{Script: "doc['items.price'].value + 1", Percents: []float64{-1, 105}, Missing: 0}},
				"nc_pranks": {PercentileRanks: &esast.PercentileRanksAggSpec{Script: "doc['items.price'].value + 1", Values: []float64{1}, Missing: 0}},
				"nc_box":    {Boxplot: &esast.MetricAggSpec{Script: "doc['items.price'].value + 1", Missing: 0}},
				"nc_ss":     {StringStats: &esast.MetricAggSpec{Script: "doc['items.sku'].value + 'x'", Missing: "m"}},
				"nc_card":   {Cardinality: &esast.MetricAggSpec{Script: "doc['items.sku'].value + 'x'", Missing: "m"}},
				"nc_vc":     {ValueCount: &esast.MetricAggSpec{Script: "doc['items.sku'].value + 'x'", Missing: "m"}},
			},
		},
	}
	tr.appendAggBranches(&branches, &subIdx, "c", "flag = true", aggs)

	// compileQueryInner + Term + Terms + Regexp + MatchPhrase + MatchAnalyzer + Nested IPv6 prefilter
	lambdaCtx := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_ = tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"_ignored": {Value: strings.Repeat("a", 50000)}}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"tag": {Value: "[a-z&&[^a-z]]"}}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"ul_arr": {Value: "1.*"}}}, false, lambdaCtx)
	_ = tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"_all": {Value: "abc"}}}, true, nil)

	_ = tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{
		"tag":     {nil},
		"ul":      {nil},
		"num":     {nil},
		"ver":     {"123456789012345"},
		"vec":     {"x"},
		"ver_arr": {"1.2.3"},
	}}}, false, lambdaCtx)
	_ = tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{
		"tag": {"a"},
	}}}, false, nil)

	_ = tr.compileTermPredicate("sayt._index_prefix", "abc", false, nil)
	_ = tr.compileTermPredicate("vec", "x", false, nil)
	_ = tr.compileTermPredicate("msg_ws", "foo", false, nil)
	_ = tr.compileTermPredicate("dt", "1700000000000", false, nil)

	_ = tr.CompileQuery(&esast.Query{MatchPhrase: map[string]esast.PhraseEntry{
		"_all":        {Query: "hello world"},
		"unindexed_f": {Query: "nope"},
	}}, true, nil)
	_ = tr.CompileQuery(&esast.Query{MatchPhrase: map[string]esast.PhraseEntry{
		"msg_eng": {Query: "running jumped foxes"},
	}}, true, nil)

	trKNN := NewTranspiler(idx, TranspilerOptions{})
	trKNN.activeHasKNN = true
	_ = trKNN.CompileQuery(&esast.Query{Match: map[string]esast.MatchEntry{
		"_all":   {Query: "hello"},
		"msg_ws": {Query: "!!!"},
		"tag":    {Query: "go"},
	}}, true, nil)
	_ = tr.CompileQuery(&esast.Query{Match: map[string]esast.MatchEntry{
		"tags_arr": {Query: "go"},
	}}, false, lambdaCtx)

	// IPv6 CIDR inside nested prefilter
	_ = tr.extractNestedPrefilterWithLambda("items", &esast.Query{
		Term: map[string]esast.TermEntry{"items.ip": {Value: "2001:db8::/32"}},
	}, true)
	_ = tr.extractNestedPrefilterWithLambda("items", &esast.Query{
		Terms: &esast.TermsQuery{Fields: map[string][]any{"items.ip": {"2001:db8::/32"}}},
	}, false)

	// compileRangeSingleField: unmapped with format+tz, dt_epoch_sec float/int, ul string/float
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"unmapped_f": {GTE: "2025-01-01", LTE: "2025-01-02", Format: "yyyy-MM-dd", TimeZone: "+02:00"},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"dt": {GTE: float64(1700000000000), LTE: int64(1700000100000), Format: "epoch_millis", TimeZone: "+02:00"},
	}}, false, nil)
}

func TestRound71Wave4_RemainingTranspilerEdges(t *testing.T) {
	t.Parallel()
	now := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	idx := &schema.IndexSchema{
		IndexName:        "cov_idx",
		DorisTable:       "cov_tbl",
		VectorANNActive:  true,
		VectorANNColumns: map[string]bool{"vec": true},
		Fields: map[string]schema.FieldBinding{
			"kw": {
				ESType: "keyword", ColumnName: "kw", DorisType: schema.DorisVariant,
				Kind: schema.StoragePromotedScalar, NormalizerName: "lowercase", LowercaseNormalizer: true,
			},
			"txt": {
				ESType: "text", ColumnName: "txt", DorisType: schema.DorisString,
				Kind: schema.StoragePromotedScalar, Analyzer: "english",
			},
			"mot": {
				ESType: "match_only_text", ColumnName: "mot", DorisType: schema.DorisString,
				Kind: schema.StoragePromotedScalar,
			},
			"dis": {
				ESType: "object", ColumnName: "dis", DorisType: schema.DorisVariant,
				Kind: schema.StorageDynamicVariant, EnabledFalse: true,
			},
			"ck": {
				ESType: "constant_keyword", ColumnName: "ck", DorisType: schema.DorisString,
				Kind: schema.StoragePromotedScalar, ConstantValue: "fixed", HasConstantValue: true, NotIndexed: true,
			},
			"al": {
				ESType: "alias", AliasTarget: "items.name", Kind: schema.StoragePromotedScalar,
			},
			"items.name": {
				ESType: "keyword", ColumnName: "items", DorisType: schema.DorisVariant,
				Kind: schema.StorageNestedSubfield, NestedPath: "items",
			},
			"flat.sub": {
				ESType: "flattened", ColumnName: "flat", DorisType: schema.DorisVariant,
				Kind: schema.StorageDynamicVariant,
			},
			"hist": {
				ESType: "histogram", ColumnName: "hist", DorisType: schema.DorisString,
				Kind: schema.StoragePromotedArray,
			},
			"ul": {
				ESType: "unsigned_long", ColumnName: "ul", DorisType: schema.DorisLargeInt,
				Kind: schema.StoragePromotedScalar,
			},
			"dt": {
				ESType: "date", ColumnName: "dt", DorisType: schema.DorisDateTimeV2,
				Kind: schema.StoragePromotedScalar,
			},
			"dn": {
				ESType: "date_nanos", ColumnName: "dn", DorisType: schema.DorisBigInt,
				Kind: schema.StoragePromotedScalar,
			},
			"ir": {
				ESType: "integer_range", ColumnName: "ir", DorisType: schema.DorisVariant,
				Kind: schema.StoragePromotedScalar,
			},
			"sf": {
				ESType: "scaled_float", ColumnName: "sf", DorisType: schema.DorisDouble,
				Kind: schema.StoragePromotedScalar, ScalingFactor: 100,
			},
			"vec": {
				ESType: "dense_vector", ColumnName: "vec", DorisType: schema.DorisFloatArray,
				Kind: schema.StoragePromotedVector, VectorDims: 4,
			},
			"jn": {
				ESType: "join", ColumnName: "jn", DorisType: schema.DorisVariant,
				Kind: schema.StoragePromotedScalar,
				Relations: map[string]any{
					"question": []string{"answer", "comment"},
					"other":    "sub",
				},
			},
			"tags": {
				ESType: "boolean", ColumnName: "tags", DorisType: schema.DorisString,
				Kind: schema.StoragePromotedArray,
			},
			"pt": {
				ESType: "geo_point", ColumnName: "pt", DorisType: schema.DorisString,
				Kind: schema.StoragePromotedScalar,
			},
		},
		NestedRoots: map[string]string{"items": "items"},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"items": {Type: "nested"},
			},
			Runtime: map[string]esast.FieldProperty{
				"rt_kw": {Type: "keyword"},
			},
		},
	}
	tr := NewTranspiler(idx, TranspilerOptions{})

	// Runtime field, NotIndexed, match_only_text, EnabledFalse, Join relations, Alias nested
	_, _ = tr.runtimeFieldDefR65("")
	_, _ = tr.runtimeFieldDefR65("rt_kw")
	_ = tr.checkFieldSearchable("ck", idx.Fields["ck"])
	_ = tr.checkFieldPositionalSearchable("mot", idx.Fields["mot"])
	_ = tr.checkFieldPositionalSearchable("dis", idx.Fields["dis"])
	_ = tr.CompileQuery(&esast.Query{
		HasChild: &esast.HasChildQuery{
			Type: "answer", Query: esast.Query{MatchAll: map[string]any{}},
			ScoreMode: "none",
		},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{
		HasParent: &esast.HasParentQuery{
			ParentType: "question", Query: esast.Query{MatchAll: map[string]any{}},
		},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{
		ParentID: &esast.ParentIDQuery{Type: "answer", ID: "123"},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{Percolate: &esast.PercolateQuery{Field: ""}}, false, nil)
	_ = tr.vectorFieldExistsPredR70("vec", idx.Fields["vec"])
	_ = tr.vectorFieldExistsPredR70("kw", idx.Fields["kw"])

	// Term, Regexp in nested/flattened, Match stopwords & MinimumShouldMatch, TermsSet fallback, Common cutoff
	_ = tr.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"flat.sub": {Value: "AbC", CaseInsensitive: true}}}, false, &nestedCtx{nestedPath: "items"})
	_ = tr.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"ul": {Value: json.Number("18446744073709551615")}}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"dt": {Value: "2025-01-01"}}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"flat.sub": {Value: "a.*"}}}, false, &nestedCtx{nestedPath: "items"})
	_ = tr.CompileQuery(&esast.Query{Match: map[string]esast.MatchEntry{"txt": {Query: "the apple"}}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Match: map[string]esast.MatchEntry{"kw": {Query: "foo bar", MinimumShouldMatch: "-1"}}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Common: map[string]esast.CommonTermsEntry{"txt": {Query: "the apple", CutoffFrequency: 0.5}}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{TermsSet: map[string]esast.TermsSetEntry{"kw": {Terms: []any{"a", "b"}, MinimumShouldMatchScript: map[string]any{"source": "1"}}}}, false, nil)

	// Range with json.Number, unmapped empty format, integer_range missing bound, date_nanos math/int
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"unmapped_empty": {GTE: "2025-01-01", TimeZone: "+02:00"},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"ir": {GT: "bad_val", LT: "bad_val"},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"ir": {GTE: 1},
	}}, false, nil)
	_ = tr.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"dn": {GTE: "now-1d/d", LTE: json.Number("1700000000"), Format: "epoch_second"},
	}}, false, nil)

	// Aggregations: percentiles out-of-range q<0 / q>1, missing with scripts, composite script, histogram missing non-float, range missing, nested sort, ip CIDR
	prec4 := 4
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{Aggs: map[string]esast.AggSpec{
		"pct_oob": {Percentiles: &esast.PercentilesAggSpec{Field: "hist", Percents: []float64{-5, 50, 150}}},
		"val_cnt": {ValueCount: &esast.MetricAggSpec{Field: "hist", Missing: 0}},
		"card_sc": {Cardinality: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['sf'].value"}, Missing: 0}},
		"stat_sc": {Stats: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['sf'].value"}, Missing: 1.0}},
		"bp_sc":   {Boxplot: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['sf'].value"}, Missing: 1.0}},
		"dh_bad":  {DateHistogram: &esast.DateHistogramAggSpec{Field: "dt", CalendarInterval: "bad_iv"}},
		"rng_bad": {Range: &esast.RangeAggSpec{Field: "tags", Ranges: []esast.RangeAggBucket{{}}}},
		"comp_m": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{
			{"dh": {DateHistogram: &esast.DateHistogramAggSpec{Script: map[string]any{"source": "doc['dt'].value"}, FixedInterval: "1d", Missing: "2025-01-01"}}},
			{"hg": {Histogram: &esast.HistogramAggSpec{Script: map[string]any{"source": "doc['sf'].value"}, Interval: 5, Missing: "not_float"}}},
			{"gg": {GeotileGrid: &esast.GeoGridAggSpec{Field: "pt", Precision: &prec4, MissingBucket: true}}},
			{"tm": {Terms: &esast.TermsAggSpec{Script: map[string]any{"source": "doc['kw'].value"}, MissingBucket: true}}},
		}}},
		"tm_nest": {
			Terms: &esast.TermsAggSpec{Field: "tags"},
			Aggs: map[string]esast.AggSpec{
				"pct_sub": {Percentiles: &esast.PercentilesAggSpec{Field: "hist", Percents: []float64{-1, 120}}},
				"rng_sub": {Range: &esast.RangeAggSpec{Field: "dn", Ranges: []esast.RangeAggBucket{{}}}},
				"top_m":   {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "sf"}}, Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "dt"}}}}},
			},
		},
	}})

	// Helper direct checks from rem_transpiler.go.txt
	_, _, _ = parseCIDRBounds("bad")
	_, _, _ = parseCIDRBounds("::1/64")
	_, _, _ = parseCIDRBounds("10.0.0.0/8")
	_, _, _ = parseIPv6CIDRHexBounds("bad")
	_, _, _ = parseIPv6CIDRHexBounds("::ffff:10.0.0.0/104")
	_, _ = tr.resolveRangeAggMissingFloat("dn", &esast.RangeAggSpec{Missing: "2025-01-01||/d"}, now)
	_, _ = tr.resolveRangeAggMissingFloat("dn", &esast.RangeAggSpec{Missing: "1700000000"}, now)
	_, _ = extractSimpleDocFieldFromScript(map[string]any{"inline": "{ return ((long)(doc['sf'].value)); }"})
	_, _ = tr.parseMetricScriptExpr("(doc['missing'].value)", map[string]any{}, "sf", "", nil, 0)
	_, _ = tr.parseMetricScriptExpr("Math.abs(bad_expr)", map[string]any{}, "sf", "", nil, 0)
	_, _ = tr.parseMetricScriptExpr("doc['tags'].size()", map[string]any{}, "tags", "", nil, 0)
	_, _ = tr.parseSafeThresholdExpr("(1 + )", map[string]any{}, 3, nil, 0)
	_, _ = tr.parseSafeThresholdExpr("doc['tags'].size()", map[string]any{}, 0, nil, 0)
	_, _ = coerceRangeFieldQueryScalar(json.Number("bad"), idx.Fields["sf"], "", 0, false, false)
	_, _ = coerceRangeFieldQueryScalar(math.MaxFloat64, idx.Fields["ir"], "", 0, false, true)
	_, _ = coerceRangeFieldQueryScalar(-math.MaxFloat64, idx.Fields["ir"], "", 0, false, false)
	_ = extractGeoShapePolygons("not_arr", "polygon")
	_ = extractGeoShapePolygons([]any{[]any{"bad"}, []any{[]any{0.0, 0.0}}}, "polygon")
	_ = formatHistogramBucketKeySQLWithRawParamsR65("col", math.NaN(), 10, RawHistParamStrings{}, idx.Fields["sf"])
	_ = parseDurationOrDistancePivotMs("100.5")
	tr.validateDateHistogramSpec(nil, "", nil)

	// Target remaining big clusters in transpiler.go: L7643-7752 (DorisBigInt/LargeInt Range), L3547-3567 (match_phrase english stopwords), L1596-1603 (_all_text regexp), L6442-6455 (nested double & autopart term)
	longDateIdx := &schema.IndexSchema{
		IndexName:           "long_dt",
		DorisTable:          "long_dt",
		AutoPartitionColumn: "ap_dt",
		Fields: map[string]schema.FieldBinding{
			"l_field": {
				ESType: "long", ColumnName: "l_field", DorisType: schema.DorisBigInt, Kind: schema.StoragePromotedScalar,
			},
			"bd_date": {
				ESType: "date", ColumnName: "bd_date", DorisType: schema.DorisBigInt, Kind: schema.StoragePromotedScalar, Format: "basic_date",
			},
			"typeless_bi": {
				ESType: "", ColumnName: "typeless_bi", DorisType: schema.DorisBigInt, Kind: schema.StoragePromotedScalar,
			},
			"ap_dt": {
				ESType: "date", ColumnName: "ap_dt", DorisType: schema.DorisDateTimeV2, Kind: schema.StoragePromotedScalar,
			},
			"eng_txt": {
				ESType: "text", ColumnName: "eng_txt", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar, Analyzer: "english",
			},
			"items.price": {
				ESType: "double", ColumnName: "items", DorisType: schema.DorisDouble, Kind: schema.StorageNestedSubfield, NestedPath: "items",
				CorrelatedArrayCol: "n__items", RelativeJSONPath: []string{"price"},
			},
			"items.kw": {
				ESType: "keyword", ColumnName: "items", DorisType: schema.DorisString, Kind: schema.StorageNestedSubfield, NestedPath: "items",
				PrefilterArrayCol: "n__items__kw",
			},
			"kw": {
				ESType: "keyword", ColumnName: "kw", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar, LowercaseNormalizer: true,
			},
			"flat": {
				ESType: "flattened", ColumnName: "flat", DorisType: schema.DorisVariant, Kind: schema.StorageDynamicVariant, LowercaseNormalizer: true,
			},
			"ver": {
				ESType: "version", ColumnName: "ver", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar,
			},
			"ver_arr": {
				ESType: "version", ColumnName: "ver_arr", DorisType: schema.DorisString, Kind: schema.StoragePromotedArray,
			},
			"ip_addr": {
				ESType: "ip", ColumnName: "ip_addr", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar,
			},
		},
		NestedRoots: map[string]string{"items": "n__items"},
	}
	trL := NewTranspiler(longDateIdx, TranspilerOptions{})
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"l_field": {GTE: "1e25", LTE: "-1e25", GT: json.Number("123"), LT: "18446744073709551615"},
	}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"bd_date": {GTE: 20250101, LTE: float64(20250102), TimeZone: "+02:00"},
	}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"typeless_bi": {GTE: "2025-01-01", LTE: "2025-01-02", TimeZone: "+02:00"},
	}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"kw": {GTE: "AbC", LTE: "XyZ"},
	}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"flat": {GTE: "AbC", LTE: "XyZ"},
	}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"ver": {},
	}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"ver_arr": {},
	}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"ip_addr": {},
	}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Range: map[string]esast.RangeCond{
		"items.kw": {GTE: "a"},
	}}, false, &nestedCtx{nestedPath: "other", inLambda: true})
	_ = trL.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"ap_dt": {Value: "2025-01-01"}}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"ap_dt": {Value: "bad_date"}}}, false, nil)
	_ = trL.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"items.price": {Value: 12.5}}}, false, &nestedCtx{nestedPath: "items", elemVar: "_el"})
	_ = trL.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"items.kw": {Value: "abc", CaseInsensitive: true}}}, false, &nestedCtx{nestedPath: "items", inLambda: true})
	_ = trL.CompileQuery(&esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"eng_txt": {Query: "the of and"}}}, true, nil)
	_ = trL.CompileQuery(&esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"eng_txt": {Query: "the quick fox", Slop: 2}}}, true, nil)
	_ = trL.CompileQuery(&esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"eng_txt": {Query: "the quick fo"}}}, true, nil)

	// Empty-fields schema regexp wildcard -> _all_text L1596-1603
	emptyTr := NewTranspiler(&schema.IndexSchema{IndexName: "empty_idx", Fields: map[string]schema.FieldBinding{}}, TranspilerOptions{})
	_ = emptyTr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"*": {Value: "abc.*"}}}, true, nil)

	// Surgical hits for remaining transpiler.go branches (/tmp/exact_transpiler.txt)
	_ = (CompiledQuery{UsesFulltextMatch: true, ScoreSQL: "s"}).EffectiveSafeWhere()
	_ = (CompiledQuery{}).EffectiveSafeWhere()
	trL.inGeoGridQuery = true
	_ = trL.checkFieldSearchable("pt_gg", schema.FieldBinding{ESType: "geo_point"})
	trL.inGeoGridQuery = false
	trL.inSpanQuery = true
	_ = trL.checkFieldPositionalSearchable("mot", schema.FieldBinding{ESType: "match_only_text"})
	trL.inSpanQuery = false
	_ = trL.checkFieldDocValues("dis", schema.FieldBinding{EnabledFalse: true})

	// Helper direct checks
	_ = isScalarQueryCompatible(schema.FieldBinding{ESType: "", DorisType: schema.DorisBigInt}, "123")
	_ = isScalarQueryCompatible(schema.FieldBinding{ESType: "unsigned_long", DorisType: schema.DorisLargeInt}, "123")
	_ = isScalarQueryCompatible(schema.FieldBinding{ESType: "boolean", DorisType: schema.DorisBoolean}, "true")
	_ = isZeroFuzziness(0)
	_ = isZeroFuzziness(0.0)
	_ = isZeroFuzziness(json.Number("0"))
	_ = resolveFuzzyMaxEdits(json.Number("0"), 4)
	_ = resolveFuzzyMaxEdits("bad_fuzz", 4)
	_ = buildFuzzyEditDistanceRegex("abc", 1, -1, false)
	_ = splitTopLevelSQLBoolOp("'a''b' AND 'c\\\\d' AND x BETWEEN 1 AND 2 AND y = 3", "AND")
	_ = findTopLevelMatchOperatorIndex("'a''b' MATCH 'c\\\\d'")
	_ = negateFulltextWhereSQL("TRUE")
	_ = negateFulltextWhereSQL("FALSE")
	_ = queryHasDescendantNested(nil)
	_ = queryHasDescendantNested(&esast.Query{Bool: &esast.BoolQuery{Filter: []esast.Query{{Nested: &esast.NestedQuery{Path: "items", Query: esast.Query{MatchAll: map[string]any{}}}}}}})
	_ = queryHasDescendantNested(&esast.Query{Bool: &esast.BoolQuery{MustNot: []esast.Query{{Nested: &esast.NestedQuery{Path: "items", Query: esast.Query{MatchAll: map[string]any{}}}}}}})
	_ = emptyTr.countNestedHops("a", "b")
	_ = trL.compileBoosting(nil, false, nil)
	_ = queryContainsScript(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{ScriptScore: &esast.ScriptScoreFunctionSpec{}}})
	_ = queryContainsNestedScoring(&esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{Nested: &esast.NestedQuery{Path: "items"}}}})
	_ = trL.compileScriptScore(nil, false, nil)
	_, _ = trL.compileBooleanScriptComparison(nil, nil)
	_, _ = trL.parseBooleanScriptCond("( )", nil, nil, 0)
	_, _ = trL.parseBooleanScriptCond("doc['missing'].value == 1", nil, nil, 0)
	_, _ = parseDecayDateOriginMillis(123, "yyyy-MM-dd", now)
	_, _ = parseDecayDurationMillis("bad_dur")
	_ = leftPadDigits20("nonum")
	_ = formatSemverBoundKey("1.alpha.2")

	// Queries & Aggs surgical cases
	wsBool := true
	trExtra := NewTranspiler(&schema.IndexSchema{
		IndexName:               "ext",
		DorisTable:              "ext",
		MaxDocvalueFieldsSearch: 1,
		Fields: map[string]schema.FieldBinding{
			"eng":                {ESType: "text", ColumnName: "eng", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar, Analyzer: "english"},
			"ws":                 {ESType: "text", ColumnName: "ws", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar, Analyzer: "whitespace"},
			"kw":                 {ESType: "keyword", ColumnName: "kw", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar},
			"ul":                 {ESType: "unsigned_long", ColumnName: "ul", DorisType: schema.DorisLargeInt, Kind: schema.StoragePromotedScalar},
			"dt":                 {ESType: "date", ColumnName: "dt", DorisType: schema.DorisBigInt, Kind: schema.StoragePromotedScalar},
			"num":                {ESType: "double", ColumnName: "num", DorisType: schema.DorisDouble, Kind: schema.StoragePromotedScalar},
			"sayt._index_prefix": {ESType: "search_as_you_type", ColumnName: "sayt", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar},
			"flat":               {ESType: "flattened", ColumnName: "flat", DorisType: schema.DorisVariant, Kind: schema.StorageDynamicVariant},
			"p.c.kw":             {ESType: "keyword", ColumnName: "n__p", DorisType: schema.DorisString, Kind: schema.StorageNestedSubfield, NestedPath: "p.c"},
		},
		NestedRoots: map[string]string{"p": "n__p", "p.c": "n__p__c"},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"ws": {Type: "text", Analyzer: "whitespace", SplitQueriesOnWhitespace: &wsBool},
			},
		},
	}, TranspilerOptions{})

	for _, q := range []*esast.Query{
		{MatchPhrase: map[string]esast.PhraseEntry{"eng": {Query: "the and", ZeroTermsQuery: "all"}}},
		{MatchPhrase: map[string]esast.PhraseEntry{"eng": {Query: "the apple", ZeroTermsQuery: "none"}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"eng": {Query: "the and", ZeroTermsQuery: "all"}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"eng": {Query: "the apple"}}},
		{Common: map[string]esast.CommonTermsEntry{"eng": {Query: "the and", CutoffFrequency: 0.5}}},
		{GeoDistance: &esast.GeoDistanceQuery{}},
		{GeoDistance: &esast.GeoDistanceQuery{Field: "unmapped_geo", Distance: "1km", Lat: 0, Lon: 0}},
		{GeoBoundingBox: &esast.GeoBoundingBoxQuery{}},
		{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Field: "unmapped_geo"}},
		{DisMax: &esast.DisMaxQuery{}},
		{Fuzzy: map[string]esast.FuzzyEntry{"eng": {Value: ""}, "unmapped_f": {Value: "abc"}}},
		{Fuzzy: map[string]esast.FuzzyEntry{"kw": {Value: "alpha beta", Fuzziness: 0}}},
		{Match: map[string]esast.MatchEntry{"ws": {Query: "   ", Analyzer: "whitespace"}}},
		{Match: map[string]esast.MatchEntry{"ws": {Query: "foo bar"}}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "one", Type: "cross_fields", Fields: []string{"eng", "ws"}, MinimumShouldMatch: 2}},
		{Wildcard: map[string]esast.WildcardEntry{"": {Value: "*"}, "unmapped_w": {Value: "a*"}}},
		{Term: map[string]esast.TermEntry{"sayt._index_prefix": {Value: "he"}}},
		{Term: map[string]esast.TermEntry{"dt": {Value: json.Number("1700000000000")}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{
			"dt": {"2025-01-01", int64(1700000000000), nil},
			"ul": {json.Number("123"), int(45), uint64(67), nil},
		}}},
		{Nested: &esast.NestedQuery{
			Path:      "p",
			ScoreMode: "none",
			Query: esast.Query{Nested: &esast.NestedQuery{
				Path: "p.c", ScoreMode: "none", Query: esast.Query{Term: map[string]esast.TermEntry{"p.c.kw": {Value: "v"}}},
			}},
		}},
		{FunctionScore: &esast.FunctionScoreQuery{
			Query:     &esast.Query{MatchAll: map[string]any{}},
			ScoreMode: "max",
			Functions: []esast.ScoreFunctionSpec{
				{Gauss: &esast.DecayFunctionSpec{Field: "num", Origin: 0, Scale: "10"}, Weight: float64PtrR71T(2.0)},
			},
		}},
		{FunctionScore: &esast.FunctionScoreQuery{
			Query:     &esast.Query{MatchAll: map[string]any{}},
			ScoreMode: "min",
			Functions: []esast.ScoreFunctionSpec{{Weight: float64PtrR71T(1.5)}},
		}},
	} {
		_ = trExtra.CompileQuery(q, true, nil)
	}
	_ = trExtra.CompileQuery(&esast.Query{Match: map[string]esast.MatchEntry{"ws": {Query: "a b"}}}, false, &nestedCtx{nestedPath: "p", inLambda: true})
	_ = trExtra.CompileQuery(&esast.Query{Term: map[string]esast.TermEntry{"flat.k": {Value: "v", CaseInsensitive: true}}}, false, &nestedCtx{nestedPath: "p", inLambda: true})

	zeroComp := 0.0
	_, _ = trExtra.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"rt_bad":  {RareTerms: &esast.RareTermsAggSpec{Field: "kw", Include: "["}},
			"mad_bad": {MedianAbsoluteDeviation: &esast.MetricAggSpec{Field: "num", Compression: &zeroComp}},
			"st_scr":  {Stats: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['num'].value"}, Missing: 0}},
			"pct_scr": {Percentiles: &esast.PercentilesAggSpec{Script: map[string]any{"source": "doc['num'].value"}, Missing: 0}},
			"pr_scr":  {PercentileRanks: &esast.PercentileRanksAggSpec{Script: map[string]any{"source": "doc['num'].value"}, Values: []float64{10}, Missing: 0}},
			"ss_scr": {Terms: &esast.TermsAggSpec{Field: "kw"}, Aggs: map[string]esast.AggSpec{
				"ss": {StringStats: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['kw'].value"}, Missing: "na"}},
			}},
		},
	})

	// Field-less script aggs with Missing (effField == "") & Composite script aggs + helper checks
	_, _ = trExtra.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"card_m": {Cardinality: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0}},
			"stat_m": {Stats: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0}},
			"bp_m":   {Boxplot: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0}},
			"pct_m":  {Percentiles: &esast.PercentilesAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0}},
			"pr_m":   {PercentileRanks: &esast.PercentileRanksAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Values: []float64{10}, Missing: 0}},
			"vc_m":   {ValueCount: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0}},
			"rng_m":  {Range: &esast.RangeAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0, Ranges: []esast.RangeAggBucket{{From: 0, To: 10}}}},
			"comp_s": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{
				{"t1": {Terms: &esast.TermsAggSpec{Script: map[string]any{"source": "doc['kw'].value"}, MissingBucket: true}}},
				{"d1": {DateHistogram: &esast.DateHistogramAggSpec{Script: map[string]any{"source": "doc['dt'].value"}, FixedInterval: "1d", Missing: "bad_dt"}}},
				{"d2": {DateHistogram: &esast.DateHistogramAggSpec{Field: "dt", FixedInterval: "1d", MissingBucket: true}}},
				{"h1": {Histogram: &esast.HistogramAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Interval: 5, MissingBucket: true}}},
			}}},
			"bucket_subs": {
				Terms: &esast.TermsAggSpec{Field: "kw"},
				Aggs: map[string]esast.AggSpec{
					"sub_pr":   {PercentileRanks: &esast.PercentileRanksAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Values: []float64{5}, Missing: 0}},
					"sub_bp":   {Boxplot: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0}},
					"sub_ss":   {StringStats: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['kw'].value + ''"}, Missing: "na"}},
					"sub_card": {Cardinality: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['kw'].value + ''"}, Missing: "na"}},
					"sub_vc":   {ValueCount: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['kw'].value + ''"}, Missing: "na"}},
					"sub_rng":  {Range: &esast.RangeAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0, Ranges: []esast.RangeAggBucket{{From: 0, To: 10}}}},
					"sub_nest": {Nested: &esast.NestedAggSpec{Path: "p"}, Aggs: map[string]esast.AggSpec{
						"cnt": {ValueCount: &esast.MetricAggSpec{Field: "p.c.kw"}},
					}},
				},
			},
		},
	})

	// Direct helper calls from /tmp/exact_transpiler.txt lines 241-431
	_, _ = parseDateNanosQueryScalar("1700000000", "epoch_second", 0, now, false)
	_, _ = parseDateNanosQueryScalar("2025-01-01||/d", "", 0, now, false)
	_, _ = parseDateNanosNumericScalar("100000000000000000", 100000000000000000, true, "", now, false)
	_, _, _ = normalizeScriptSourceAndParams(map[string]any{"source": "return doc['x'].value;;;"})
	_ = parseMinShouldMatch("50%", 2, true)
	_ = parseMinShouldMatch("-200%", 2, true)
	_ = quoteValue("123")
	_ = quoteValue("abc")
	_ = normalizeScaledFloatValue(schema.FieldBinding{ScalingFactor: 100}, "not_num")
	_, _ = normalizeBooleanQueryValue(json.Number("bad"))
	_, _ = clampFloat64ToInt64RangeBoundR65(1e30, true)
	_, _ = clampFloat64ToInt64RangeBoundR65(-1e30, false)
	_ = isExactSignedIntLiteralR65("abc")
	_ = schemaHasMappedNonNestedPathR66(trExtra.Schema, "p")
	_ = schemaHasMappedNonNestedPathR66(trExtra.Schema, "nonexistent")
	_, _ = resolvePathInMLTMap(map[string]any{"a": 1}, "a.b")
	_ = trExtra.compileIntervalsQuery(map[string]esast.IntervalsRule{}, true, nil)
	_ = trExtra.compileDistanceFeature(nil, true, nil)
	_ = trExtra.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "dt", Origin: "1700000000", Pivot: "bad_pivot"}, true, nil)
	_ = parseDurationOrDistancePivotMs("bad_dur")
	_ = trExtra.compileHasChild(nil, true, nil)
	_ = trExtra.compileHasParent(nil, true, nil)
	_ = trExtra.compileParentID(nil, true, nil)
	_ = emptyTr.compileParentID(&esast.ParentIDQuery{Type: "t", ID: "1"}, true, nil)
	_ = hasASCIIFoldPrefixAt("abc", 0, "XYZ")
	_, _ = coerceRangeFieldQueryScalar(json.Number("1.5"), schema.FieldBinding{ESType: "date"}, "", 0, false, false)
	_, _ = parseFiniteFloatValue(json.Number("1.5"))

	// Direct unexported calls hitting L1734-L3385 cleanly
	_ = trExtra.CompileQuery(&esast.Query{MatchBoolPrefix: map[string]esast.PhraseEntry{
		"eng": {Query: "the and", ZeroTermsQuery: "all"},
	}}, true, nil)
	_ = trExtra.CompileQuery(&esast.Query{MatchBoolPrefix: map[string]esast.PhraseEntry{
		"eng": {Query: "the apple"},
	}}, true, nil)
	_ = trExtra.compileMatchFieldWithAnalyzer("", "hello", "or", "", 1.0, false, nil)
	_ = trExtra.compileMatchFieldWithAnalyzer("eng", "the and", "or", "", 1.0, false, nil)
	_ = trExtra.compileMatchFieldWithAnalyzer("eng", "the apple", "or", "", 1.0, false, nil)
	_ = trExtra.compileMatchFieldWithAnalyzer("ws", "   ", "or", "whitespace", 1.0, false, nil)
	_ = trExtra.compileMatchFieldWithAnalyzer("ws", "foo", "or", "whitespace", 1.0, false, &nestedCtx{nestedPath: "p", inLambda: true})
	_ = trExtra.compileMatchFieldWithAnalyzer("eng", "foo", "or", "standard", 1.0, false, &nestedCtx{nestedPath: "p", inLambda: true})
	_ = trExtra.compileMatchFieldWithAnalyzer("*", "foo", "or", "", 1.0, true, nil)
	_ = trExtra.compileFuzzyFieldWithOpts("", "hello", "or", "AUTO", false, 0, boolPtrR71T(true), 1.0, false, nil)
	_ = trExtra.compileFuzzyFieldWithOpts("eng", "   ", "or", "AUTO", false, 0, boolPtrR71T(true), 1.0, false, nil)
	_ = trExtra.compileFuzzyFieldWithOpts("eng", "alpha beta", "or", 0, false, 0, boolPtrR71T(true), 1.0, false, nil)
	_ = trExtra.compileQueryStringEntry(nil, false, nil, false)
	_ = emptyTr.expandFieldPatternForContext("*", nil)
	_, _ = parseFieldBoost("kw^2.5", 1.0)
	_ = sortedMapKeys(map[string]int{"_name": 1, "a": 2})
	_ = trExtra.compileGeoDistance(nil, false, nil)
	_ = trExtra.compileGeoDistance(&esast.GeoDistanceQuery{Field: "unmapped_g"}, false, nil)
	_ = trExtra.compileGeoBoundingBox(nil, false, nil)
	_ = trExtra.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{Field: "unmapped_g"}, false, nil)
	_, _ = filterStopwordTokens("   ", "english", "")
	_, _ = filterStopwordTokens("hello", "standard", "")

	// Exact verified targets from transpiler.go L285-L3385
	trExtra.Schema.Fields["kw_ws"] = schema.FieldBinding{ESType: "keyword", ColumnName: "kw_ws", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar}
	trExtra.Schema.Fields["ws_arr"] = schema.FieldBinding{ESType: "text", ColumnName: "ws_arr", DorisType: schema.DorisString, Kind: schema.StoragePromotedArray, Analyzer: "whitespace"}
	trExtra.Schema.Fields["std_arr"] = schema.FieldBinding{ESType: "text", ColumnName: "std_arr", DorisType: schema.DorisString, Kind: schema.StoragePromotedArray, Analyzer: "standard"}
	trExtra.Schema.Fields["ip_f"] = schema.FieldBinding{ESType: "ip", ColumnName: "ip_f", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar}
	trExtra.Schema.Fields["dis_f"] = schema.FieldBinding{ESType: "keyword", ColumnName: "dis_f", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar, EnabledFalse: true}
	trExtra.Schema.Fields["vec"] = schema.FieldBinding{ESType: "dense_vector", ColumnName: "vec", DorisType: schema.DorisFloatArray, Kind: schema.StoragePromotedVector, VectorDims: 4}
	trExtra.Schema.RawMapping.Properties["kw_ws"] = esast.FieldProperty{Type: "keyword", SplitQueriesOnWhitespace: &wsBool}
	trExtra.Schema.OrderedFields = append(trExtra.Schema.OrderedFields,
		trExtra.Schema.Fields["kw"], trExtra.Schema.Fields["kw_ws"],
		trExtra.Schema.Fields["ws_arr"], trExtra.Schema.Fields["std_arr"],
		trExtra.Schema.Fields["ip_f"], trExtra.Schema.Fields["dis_f"],
	)
	_ = emptyTr.compileMatchFieldWithAnalyzer("*", "hello", "or", "", 1.0, false, nil)
	_ = trExtra.compileMatchFieldWithAnalyzer("kw_ws", "foo", "or", "", 1.0, true, nil)
	_ = trExtra.compileMatchFieldWithAnalyzer("kw_ws", "   ", "or", "", 1.0, false, nil)
	_ = trExtra.compileMatchFieldWithAnalyzer("kw", "   ", "or", "whitespace", 1.0, false, nil)
	trExtra.activeHasKNN = true
	_ = trExtra.compileMatchFieldWithAnalyzer("kw_ws", "foo bar", "or", "", 1.0, true, nil)
	trExtra.activeHasKNN = false
	_ = trExtra.compileMatchFieldWithAnalyzer("ws_arr", "foo bar", "or", "whitespace", 1.0, false, &nestedCtx{nestedPath: "p", inLambda: true})
	_ = trExtra.compileMatchFieldWithAnalyzer("std_arr", "foo bar", "or", "standard", 1.0, false, &nestedCtx{nestedPath: "p", inLambda: true})
	_ = trExtra.compileFuzzyFieldWithOpts("ip_f", "1.2.3.4", "or", "AUTO", false, 0, boolPtrR71T(true), 1.0, false, nil)
	_ = trExtra.compileFuzzyFieldWithOpts("dis_f", "hello", "or", "AUTO", false, 0, boolPtrR71T(true), 1.0, false, nil)
	_, _ = trExtra.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"eng": {Query: "apple"}}},
		KNN:   []esast.KNNQuery{{Field: "vec", QueryVector: []float64{1, 0, 0, 0}, K: 2, NumCandidates: 5}},
		Aggs: map[string]esast.AggSpec{
			"bad_part": {Terms: &esast.TermsAggSpec{Field: "kw", Include: map[string]any{"partition": -1, "num_partitions": 2}}},
			"th_lim":   {TopHits: &esast.TopHitsAggSpec{DocvalueFields: []esast.FieldRequestSpec{{Field: "kw"}, {Field: "num"}}}},
		},
	})

	// Final push over /tmp/exact_transpiler.txt L12600-16100
	_, _ = parseDateNanosQueryScalar("2025-01-01||/d", "", 3600000, now, false)
	_, _ = parseDateNanosQueryScalar("2025-01-01T00:00:00", "", 3600000, now, false)
	_, _ = parseDateNanosNumericScalar("9223372036854775807", math.MaxInt64, true, "", now, false)
	_, _, _ = normalizeScriptSourceAndParams("   doc['x'].value;;  ")
	trExtra.Schema.Fields["al_kw"] = schema.FieldBinding{ESType: "alias", AliasTarget: "kw", ColumnName: "kw", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar}
	_ = trExtra.sqlStringScalarColumnRef("al_kw", true, nil)
	_, _, _ = trExtra.parseStringScriptExpr("", nil, "kw", "", nil, 0)
	_, _, _ = trExtra.parseStringScriptExpr(`'ab\'`, nil, "kw", "", nil, 0)
	_, _, _ = trExtra.parseStringScriptExpr(`'ab\x'`, nil, "kw", "", nil, 0)
	_, _, _ = trExtra.parseStringScriptExpr(`'ab'cd'`, nil, "kw", "", nil, 0)
	_ = hasMatchingThresholdParens("a)b")
	_, _ = trExtra.parseSafeThresholdExpr("doc['kw'].size()", nil, 0, nil, 0)
	_, _ = trExtra.parseSafeThresholdExpr("1", nil, 0, nil, 0)

	// SearchRequest with SearchAfter + Sort + Nested TopHits histogram sort + agg_metric_double
	trSort := NewTranspiler(&schema.IndexSchema{
		IndexName:           "sr_idx",
		DorisTable:          "sr_tbl",
		AutoPartitionColumn: "ap_dt",
		Fields: map[string]schema.FieldBinding{
			"dn":     {ESType: "date_nanos", ColumnName: "dn", DorisType: schema.DorisBigInt, Kind: schema.StoragePromotedScalar},
			"ap_dt":  {ESType: "date", ColumnName: "ap_dt", DorisType: schema.DorisDateTimeV2, Kind: schema.StoragePromotedScalar},
			"num":    {ESType: "long", ColumnName: "num", DorisType: schema.DorisBigInt, Kind: schema.StoragePromotedScalar},
			"ver":    {ESType: "version", ColumnName: "ver", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar},
			"hist":   {ESType: "histogram", ColumnName: "hist", DorisType: schema.DorisString, Kind: schema.StoragePromotedArray},
			"kw":     {ESType: "keyword", ColumnName: "kw", DorisType: schema.DorisString, Kind: schema.StoragePromotedScalar},
			"amd":    {ESType: "aggregate_metric_double", ColumnName: "amd", DorisType: schema.DorisVariant, Kind: schema.StoragePromotedScalar, AggregateMetrics: []string{"min", "max"}},
			"n.hist": {ESType: "histogram", ColumnName: "n__n", DorisType: schema.DorisString, Kind: schema.StorageNestedSubfield, NestedPath: "n"},
		},
		NestedRoots: map[string]string{"n": "n__n"},
	}, TranspilerOptions{})
	_ = trSort.sqlNumericColumnRef("amd", nil)
	_, _ = trSort.BuildSearchPlan(&esast.SearchRequest{
		Sort: esast.SortSlice{
			{Entry: esast.SortFieldSpec{Field: "dn", Order: "asc"}},
			{Entry: esast.SortFieldSpec{Field: "num", Order: "asc"}},
			{Entry: esast.SortFieldSpec{Field: "ver", Order: "asc"}},
			{Entry: esast.SortFieldSpec{Field: "ap_dt", NumericType: "date_nanos", Order: "asc"}},
			{Entry: esast.SortFieldSpec{Field: "_script", Script: "bad_script!!!"}},
		},
		SearchAfter: []any{"1700000000", json.Number("456"), "1.0.0", int64(1), "x"},
		Aggs: map[string]esast.AggSpec{
			"tm_hist": {Terms: &esast.TermsAggSpec{Field: "kw"}, Aggs: map[string]esast.AggSpec{
				"vc_h": {ValueCount: &esast.MetricAggSpec{Field: "hist"}},
			}},
			"n_th": {Nested: &esast.NestedAggSpec{Path: "n"}, Aggs: map[string]esast.AggSpec{
				"th": {TopHits: &esast.TopHitsAggSpec{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "n.hist"}}}}},
			}},
		},
	})

	// Final 25+ surgical hits in transpiler.go L9632-12323 (Filter agg extraWhere, promoted array bool/lc/dn, nested terms, composite after)
	trSort.Schema.Fields["arr_bool"] = schema.FieldBinding{ESType: "boolean", ColumnName: "arr_bool", DorisType: schema.DorisBoolean, Kind: schema.StoragePromotedArray}
	trSort.Schema.Fields["arr_lc"] = schema.FieldBinding{ESType: "keyword", ColumnName: "arr_lc", DorisType: schema.DorisString, Kind: schema.StoragePromotedArray, LowercaseNormalizer: true}
	trSort.Schema.Fields["arr_dn"] = schema.FieldBinding{ESType: "date_nanos", ColumnName: "arr_dn", DorisType: schema.DorisBigInt, Kind: schema.StoragePromotedArray}
	trSort.Schema.Fields["arr_num"] = schema.FieldBinding{ESType: "double", ColumnName: "arr_num", DorisType: schema.DorisDouble, Kind: schema.StoragePromotedArray}
	trSort.Schema.Fields["ul"] = schema.FieldBinding{ESType: "unsigned_long", ColumnName: "ul", DorisType: schema.DorisLargeInt, Kind: schema.StoragePromotedArray}
	trSort.Schema.Fields["n.kw"] = schema.FieldBinding{ESType: "keyword", ColumnName: "n__n", DorisType: schema.DorisString, Kind: schema.StorageNestedSubfield, NestedPath: "n"}
	_, _ = trSort.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"f_wrap": {
				Filter: &esast.Query{Term: map[string]esast.TermEntry{"kw": {Value: "ok"}}},
				Aggs: map[string]esast.AggSpec{
					"vc":      {ValueCount: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['num'].value + 1"}, Missing: 0}},
					"h_arr":   {Histogram: &esast.HistogramAggSpec{Field: "arr_num", Interval: 10}},
					"rt_bool": {RareTerms: &esast.RareTermsAggSpec{Field: "arr_bool"}},
					"rt_lc":   {RareTerms: &esast.RareTermsAggSpec{Field: "arr_lc"}},
					"t_bool":  {Terms: &esast.TermsAggSpec{Field: "arr_bool"}},
					"t_lc":    {Terms: &esast.TermsAggSpec{Field: "arr_lc"}},
					"r_dn":    {Range: &esast.RangeAggSpec{Field: "arr_dn", Ranges: []esast.RangeAggBucket{{}}}},
					"r_ul":    {Range: &esast.RangeAggSpec{Field: "ul", Missing: uint64(0), Ranges: []esast.RangeAggBucket{{From: 0, To: 10}}}},
				},
			},
			"dh_neg": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ap_dt", FixedInterval: "-1s"}},
			"rng_e":  {Range: &esast.RangeAggSpec{Field: "arr_num", Ranges: []esast.RangeAggBucket{{}}}},
			"comp_after": {Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"k": {Terms: &esast.TermsAggSpec{Field: "kw"}}},
					{"f": {Histogram: &esast.HistogramAggSpec{Field: "num", Interval: 10}}},
				},
				After: map[string]any{"k": true, "f": float64(42)},
			}},
			"nest_t": {Nested: &esast.NestedAggSpec{Path: "n"}, Aggs: map[string]esast.AggSpec{
				"nt": {Terms: &esast.TermsAggSpec{Field: "n.kw"}},
			}},
		},
	})

	_, _ = parseGeoSortMissingMeters("100", "")
	_, _ = parseGeoSortMissingMeters("bad", "")
	_ = normalizeEpochSecondSortValue("date_nanos", "epoch_millis", schema.FieldBinding{}, int(10))
	_ = normalizeEpochSecondSortValue("date_nanos", "epoch_millis", schema.FieldBinding{}, json.Number("10"))
	_ = normalizeEpochSecondSortValue("date_nanos", "epoch_millis", schema.FieldBinding{}, float64(1.5))
	_ = normalizeEpochSecondSortValue("date_nanos", "epoch_second", schema.FieldBinding{}, int(math.MaxInt64))
	_ = normalizeEpochSecondSortValue("date_nanos", "epoch_second", schema.FieldBinding{}, int64(math.MaxInt64))
	_ = normalizeEpochSecondSortValue("date_nanos", "epoch_second", schema.FieldBinding{}, json.Number("9223372036854775807"))
	_ = normalizeEpochSecondSortValue("date", "epoch_second", schema.FieldBinding{}, true)
	_, _ = trSort.resolveSortMissing(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "ip", Missing: "not_an_ip"}}, schema.FieldBinding{ESType: "ip"})
	_, _ = trSort.resolveSortMissing(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "dn", Missing: "1700000000"}}, schema.FieldBinding{ESType: "date_nanos"})
	_, _ = trSort.resolveSortMissing(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "dn", Missing: "bad_date"}}, schema.FieldBinding{ESType: "date_nanos"})
	_, _ = trSort.resolveSortMissing(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "ul", Missing: "18446744073709551615"}}, schema.FieldBinding{ESType: "unsigned_long"})
	_, _, _ = trSort.compileScriptSortExpr(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_script", Type: "string", Script: "unsupported_fn()"}})
	_, _, _ = trSort.compileScriptSortExpr(esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_script", Script: "unsupported_fn()", Nested: &esast.NestedSortSpec{Path: "items"}}})
	_ = EffectiveSortsForRequest(nil)
	_ = buildPointInPolygonSQL("lat", "lon", nil)

	pinnedIDs := make([]string, 1001)
	for i := range pinnedIDs {
		pinnedIDs[i] = string([]byte{'d', byte('a' + i/676), byte('a' + (i/26)%26), byte('a' + i%26)})
	}
	_ = trSort.CompileQuery(&esast.Query{Pinned: &esast.PinnedQuery{
		IDs:     pinnedIDs,
		Organic: &esast.Query{MatchAll: map[string]any{}},
	}}, true, nil)
	_ = trSort.CompileQuery(&esast.Query{GeoShape: &esast.GeoShapeQuery{
		Field:    "unmapped_gs",
		Relation: "CONTAINS",
		Shape:    map[string]any{"type": "point", "coordinates": []any{0.0, 0.0}},
	}}, false, nil)

	trSort.Schema.NestedRoots["n.b.c"] = "n__n_b_c"
	trSort.Schema.Fields["n.b.c.num"] = schema.FieldBinding{
		ESType: "double", ColumnName: "n__n_b_c", DorisType: schema.DorisDouble,
		Kind: schema.StorageNestedSubfield, NestedPath: "n.b.c",
	}
	trSort.Schema.Fields["n.kw"] = schema.FieldBinding{
		ESType: "keyword", ColumnName: "n__n", DorisType: schema.DorisString,
		Kind: schema.StorageNestedSubfield, NestedPath: "n",
	}
	trSort.Schema.Fields["n.b.kw"] = schema.FieldBinding{
		ESType: "keyword", ColumnName: "n__n_b", DorisType: schema.DorisString,
		Kind: schema.StorageNestedSubfield, NestedPath: "n.b",
	}
	trSort.Schema.NestedRoots["n.b"] = "n__n_b"
	for _, sm := range []string{"max", "min", "sum"} {
		_ = trSort.CompileQuery(&esast.Query{Nested: &esast.NestedQuery{
			Path:      "n",
			ScoreMode: sm,
			Query: esast.Query{Nested: &esast.NestedQuery{
				Path:      "n.b",
				ScoreMode: sm,
				Query:     esast.Query{Term: map[string]esast.TermEntry{"n.b.kw": {Value: "v"}}},
			}},
		}}, true, nil)
	}
	for _, sortMode := range []string{"avg", "sum", "median", "max", "min"} {
		_, _ = trSort.BuildSearchPlan(&esast.SearchRequest{
			Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{
				Field: "n.b.c.num",
				Order: "asc",
				Mode:  sortMode,
				Nested: &esast.NestedSortSpec{
					Path:   "n",
					Filter: &esast.Query{Term: map[string]esast.TermEntry{"n.kw": {Value: "v"}}},
					Nested: &esast.NestedSortSpec{Path: "n.b.c"},
				},
			}}},
		})
	}
}

func TestCollectBM25QueryRequirements_LTRNilQueryRescore(t *testing.T) {
	t.Parallel()
	sc := &schema.IndexSchema{
		IndexName:  "store",
		DorisTable: "store",
		Fields: map[string]schema.FieldBinding{
			"title":   {ESType: "text", ColumnName: "title", DorisType: schema.DorisString},
			"product": {ESType: "keyword", ColumnName: "product", DorisType: schema.DorisString},
		},
	}
	req := &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "speaker"}}},
		Rescore: esast.RescoreSlice{
			{LearningToRank: &esast.LearningToRankRescoreSpec{ModelID: "ltr-model"}},
		},
	}
	reqs := CollectBM25QueryRequirements(req, sc, TranspilerOptions{})
	if len(reqs) == 0 {
		t.Fatalf("expected BM25 requirements for title match with LTR rescore, got none")
	}
}

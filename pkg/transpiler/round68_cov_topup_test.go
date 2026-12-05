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

func TestRound68Topup_AggBranchesAndGroupedSubAggs(t *testing.T) {
	t.Parallel()
	sch := buildRound67RichSchemaR67(t)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})

	// Build a schema with promoted array fields and additional scalar types (boolean, date_nanos, unsigned_long)
	// so both array-exploded and scalar branches in appendAggBranches and appendGroupedBucketSubAggsWithNested fire.
	schArr := compileRound68Schema(t, `{
		"properties": {
			"status": {"type": "keyword"},
			"flag": {"type": "boolean"},
			"tags": {"type": "keyword"},
			"nums": {"type": "double"},
			"price": {"type": "double"},
			"count": {"type": "integer"},
			"ul": {"type": "unsigned_long"},
			"dn": {"type": "date_nanos"},
			"dt": {"type": "date"},
			"geo_pt": {"type": "geo_point"},
			"hist": {"type": "histogram"},
			"items": {
				"type": "nested",
				"properties": {
					"name": {"type": "keyword"},
					"price": {"type": "double"},
					"flag": {"type": "boolean"},
					"loc": {"type": "geo_point"}
				}
			}
		}
	}`)
	for _, arrField := range []string{"tags", "nums", "dn"} {
		if b, ok := schArr.Fields[arrField]; ok {
			b.Kind = schema.StoragePromotedArray
			b.ColumnName = "arr__" + arrField
			schArr.Fields[arrField] = b
		}
	}
	trArr := NewTranspiler(schArr, TranspilerOptions{ES8Compat: true})

	// 1. Top-level appendAggBranches across filter (extraWhere), global, reverse_nested, missing, script,
	// histogram, promoted arrays, weighted_avg, mad, rare_terms, multi_terms, auto_date_histogram,
	// variable_width_histogram, adjacency_matrix, geo_bounds, geo_centroid, geo_distance, geohash_grid, geotile_grid, composite.
	reqTop := mustUnmarshalSearchReqR62(t, `{
		"size": 0,
		"aggs": {
			"flt": {
				"filter": {"term": {"status": "ok"}},
				"aggs": {
					"card_arr_miss": {"cardinality": {"field": "tags", "missing": "none", "script": {"source": "_value"}}},
					"card_scr_miss": {"cardinality": {"script": {"source": "doc['status'].value"}, "missing": "NA"}},
					"stats_arr_miss": {"extended_stats": {"field": "nums", "missing": 0.0, "script": {"source": "_value * 2"}}},
					"stats_dn_arr": {"stats": {"field": "dn"}},
					"stats_scr_miss": {"stats": {"script": {"source": "doc['price'].value"}, "missing": 1.0}},
					"ss_arr_miss": {"string_stats": {"field": "tags", "missing": "empty", "script": {"source": "_value"}}},
					"ss_scr_miss": {"string_stats": {"script": {"source": "doc['status'].value"}, "missing": "empty"}},
					"bp_arr_miss": {"boxplot": {"field": "nums", "missing": 0.0, "script": {"source": "_value"}}},
					"bp_scr_miss": {"boxplot": {"script": {"source": "doc['price'].value"}, "missing": 1.0}},
					"pct_arr_miss": {"percentiles": {"field": "nums", "percents": [25, 50, 95], "missing": 0.0, "script": {"source": "_value"}}},
					"pct_scr_miss": {"percentiles": {"script": {"source": "doc['price'].value"}, "percents": [10, 50, 90], "missing": 2.0}},
					"pr_scr_miss": {"percentile_ranks": {"script": {"source": "doc['price'].value"}, "values": [10, 20], "missing": 0.0}},
					"rate_no_field": {"rate": {"unit": "hour"}},
					"rate_vc": {"rate": {"field": "price", "mode": "value_count"}},
					"wavg": {"weighted_avg": {"value": {"field": "price", "missing": 1.0, "script": {"source": "_value + 1"}}, "weight": {"field": "count", "missing": 1.0, "script": {"source": "_value + 1"}}}},
					"mad": {"median_absolute_deviation": {"script": {"source": "doc['price'].value"}, "missing": 0.0}},
					"rare_arr": {"rare_terms": {"field": "tags", "missing": "none"}, "aggs": {"cnt": {"value_count": {"field": "price"}}}},
					"rare_bool": {"rare_terms": {"field": "flag", "max_doc_count": 2, "missing": "false"}, "aggs": {"cnt": {"value_count": {"field": "price"}}}},
					"adh": {"auto_date_histogram": {"field": "dt", "buckets": 5}, "aggs": {"avg_p": {"avg": {"field": "price"}}}},
					"vwh": {"variable_width_histogram": {"script": {"source": "doc['price'].value"}, "buckets": 4}, "aggs": {"avg_p": {"avg": {"field": "price"}}}},
					"adj": {"adjacency_matrix": {"filters": {"f1": {"term": {"status": "a"}}, "f2": {"term": {"status": "b"}}}}, "aggs": {"cnt": {"value_count": {"field": "price"}}}},
					"gb": {"geo_bounds": {"field": "geo_pt"}},
					"gc": {"geo_centroid": {"field": "geo_pt"}},
					"gd": {"geo_distance": {"field": "geo_pt", "origin": "37.77,-122.41", "unit": "km", "ranges": [{"from": 1, "to": 10}]}, "aggs": {"avg_p": {"avg": {"field": "price"}}}},
					"ghg": {"geohash_grid": {"field": "geo_pt", "precision": 5}, "aggs": {"avg_p": {"avg": {"field": "price"}}}},
					"gtg": {"geotile_grid": {"field": "geo_pt", "precision": 6}, "aggs": {"avg_p": {"avg": {"field": "price"}}}}
				}
			},
			"comp_arr": {
				"composite": {
					"sources": [
						{"t_arr": {"terms": {"field": "tags", "missing_bucket": true}}},
						{"b_s": {"terms": {"field": "flag"}}},
						{"dh_dn": {"date_histogram": {"field": "dn", "fixed_interval": "1h", "missing": "never"}}},
						{"h_scr": {"histogram": {"script": {"source": "doc['price'].value"}, "interval": 10, "missing": "none"}}}
					]
				},
				"aggs": {"avg_p": {"avg": {"field": "price"}}}
			},
			"glob": {"global": {}, "aggs": {"c": {"value_count": {"field": "price"}}}},
			"rn": {"reverse_nested": {}, "aggs": {"c": {"value_count": {"field": "price"}}}},
			"hist_stats": {"stats": {"field": "hist"}},
			"hist_bp": {"boxplot": {"field": "hist"}},
			"hist_pct": {"percentiles": {"field": "hist", "percents": [10, 50, 90]}},
			"terms_arr_miss": {"terms": {"field": "tags", "missing": "none"}, "aggs": {"c": {"value_count": {"field": "price"}}}}
		}
	}`)
	planTop, err := trArr.BuildSearchPlan(reqTop)
	if err != nil {
		t.Fatalf("BuildSearchPlan reqTop failed: %v", err)
	}
	if !strings.Contains(planTop.AggsSQL, "ST_Distance_Sphere") || !strings.Contains(planTop.AggsSQL, "STDDEV_POP") {
		t.Fatalf("expected geo_distance and extended_stats in AggsSQL, got:\n%s", planTop.AggsSQL)
	}

	// Composite top-level with After cursors (json.Number, float64 integer, uint64-range float64, fractional float64, missing key).
	var branches []string
	subIdx := 0
	trArr.appendAggBranches(&branches, &subIdx, "", "1=1", map[string]esast.AggSpec{
		"comp_after": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"s_num": {Terms: &esast.TermsAggSpec{Field: "status"}}},
					{"s_i64": {Terms: &esast.TermsAggSpec{Field: "count"}}},
					{"s_u64": {Terms: &esast.TermsAggSpec{Field: "ul"}}},
					{"s_flt": {Terms: &esast.TermsAggSpec{Field: "price"}}},
					{"s_miss": {Terms: &esast.TermsAggSpec{Field: "flag", MissingBucket: true}}},
				},
				After: map[string]any{
					"s_num": json.Number("42"),
					"s_i64": float64(100),
					"s_u64": float64(1e19),
					"s_flt": float64(3.25),
				},
			},
			Aggs: map[string]esast.AggSpec{
				"cnt": {ValueCount: &esast.MetricAggSpec{Field: "price"}},
			},
		},
		"rng_arr": {
			Range: &esast.RangeAggSpec{
				Field:   "dn",
				Missing: float64(0),
				Ranges:  []esast.RangeAggBucket{{Key: "all"}},
			},
		},
	})
	if len(branches) == 0 {
		t.Fatalf("expected branches from appendAggBranches comp_after/rng_arr")
	}

	// 2. Grouped sub-aggs via appendGroupedBucketSubAggsWithNested covering all sub-agg types inside a bucket!
	reqGrouped := mustUnmarshalSearchReqR62(t, `{
		"size": 0,
		"aggs": {
			"by_status": {
				"terms": {"field": "status"},
				"aggs": {
					"sub_sum_scr": {"sum": {"script": {"source": "doc['price'].value"}, "missing": 1.0}},
					"sub_min_scr": {"min": {"script": {"source": "doc['price'].value"}, "missing": 1.0}},
					"sub_max_scr": {"max": {"script": {"source": "doc['price'].value"}, "missing": 1.0}},
					"sub_stats_scr": {"stats": {"script": {"source": "doc['price'].value"}, "missing": 2.0}},
					"sub_pct_scr": {"percentiles": {"script": {"source": "doc['price'].value"}, "percents": [10, 50, 99], "missing": 1.0}},
					"sub_pr_scr": {"percentile_ranks": {"script": {"source": "doc['price'].value"}, "values": [5], "missing": 1.0}},
					"sub_bp_scr": {"boxplot": {"script": {"source": "doc['price'].value"}, "missing": 1.0}},
					"sub_ss_scr": {"string_stats": {"script": {"source": "doc['status'].value"}, "missing": "none"}},
					"sub_vc_scr": {"value_count": {"script": {"source": "doc['price'].value"}, "missing": 1.0}},
					"sub_card_scr": {"cardinality": {"script": {"source": "doc['status'].value"}, "missing": "none"}},
					"sub_wavg": {"weighted_avg": {"value": {"field": "price", "missing": 1.0, "script": {"source": "_value + 1"}}, "weight": {"field": "count", "missing": 1.0, "script": {"source": "_value + 1"}}}},
					"sub_rare_arr": {"rare_terms": {"field": "tags", "missing": "none"}, "aggs": {"c": {"value_count": {"field": "price"}}}},
					"sub_rare_bool": {"rare_terms": {"field": "flag", "max_doc_count": 3, "missing": "false"}, "aggs": {"c": {"value_count": {"field": "price"}}}},
					"sub_mt": {"multi_terms": {"terms": [{"field": "tags"}, {"field": "flag"}], "min_doc_count": 2}, "aggs": {"c": {"value_count": {"field": "price"}}}},
					"sub_adh": {"auto_date_histogram": {"script": {"source": "doc['dt'].value"}}, "aggs": {"c": {"value_count": {"field": "price"}}}},
					"sub_vwh": {"variable_width_histogram": {"script": {"source": "doc['price'].value"}}, "aggs": {"c": {"value_count": {"field": "price"}}}},
					"sub_adj": {"adjacency_matrix": {"filters": {"a": {"term": {"flag": true}}, "b": {"term": {"status": "ok"}}}}, "aggs": {"c": {"value_count": {"field": "price"}}}},
					"sub_gb": {"geo_bounds": {"field": "geo_pt"}},
					"sub_gc": {"geo_centroid": {"field": "geo_pt"}},
					"sub_gd": {"geo_distance": {"field": "geo_pt", "origin": "37.77,-122.41", "unit": "km", "ranges": [{"from": 1, "to": 10}]}, "aggs": {"c": {"value_count": {"field": "price"}}}},
					"sub_ghg": {"geohash_grid": {"field": "geo_pt", "precision": 5}, "aggs": {"c": {"value_count": {"field": "price"}}}}
				}
			},
			"top_comp": {
				"composite": {
					"sources": [
						{"t_arr": {"terms": {"field": "tags", "missing_bucket": true}}},
						{"b_s": {"terms": {"field": "flag"}}},
						{"dh_dn": {"date_histogram": {"field": "dn", "fixed_interval": "1h", "missing": "none"}}},
						{"h_s": {"histogram": {"field": "price", "interval": 10, "missing": "none"}}},
						{"g_s": {"geotile_grid": {"field": "geo_pt", "precision": 5}}}
					]
				},
				"aggs": {"c": {"value_count": {"field": "price"}}}
			}
		}
	}`)
	planGrouped, err := trArr.BuildSearchPlan(reqGrouped)
	if err != nil {
		t.Fatalf("BuildSearchPlan reqGrouped failed: %v", err)
	}
	if !strings.Contains(planGrouped.AggsSQL, "CONCAT_WS") || !strings.Contains(planGrouped.AggsSQL, "ST_Distance_Sphere") {
		t.Fatalf("expected composite/geo_distance sub-aggs in AggsSQL, got:\n%s", planGrouped.AggsSQL)
	}
	_ = tr
}

func TestRound68Topup_RangePredicateAllBranches(t *testing.T) {
	t.Parallel()
	sch := compileRound68Schema(t, `{
		"runtime": {
			"rt_long": {"type": "long"},
			"rt_dbl": {"type": "double"},
			"rt_bool": {"type": "boolean"},
			"rt_kw": {"type": "keyword"}
		},
		"properties": {
			"ver": {"type": "version"},
			"ver_arr": {"type": "version"},
			"ip": {"type": "ip"},
			"ip_arr": {"type": "ip"},
			"dn": {"type": "date_nanos"},
			"ul": {"type": "unsigned_long"},
			"dt": {"type": "date", "format": "strict_date_optional_time||epoch_millis"},
			"dt_sec": {"type": "date", "format": "epoch_second"},
			"flag": {"type": "boolean"},
			"price": {"type": "double"},
			"cnt": {"type": "integer"},
			"flat": {"type": "flattened"},
			"items": {
				"type": "nested",
				"properties": {
					"ver": {"type": "version"},
					"ip": {"type": "ip"},
					"price": {"type": "double"},
					"cnt": {"type": "integer"},
					"flat": {"type": "flattened"}
				}
			}
		}
	}`)
	for _, f := range []string{"ver_arr", "ip_arr"} {
		if b, ok := sch.Fields[f]; ok {
			b.Kind = schema.StoragePromotedArray
			b.ColumnName = "arr__" + f
			sch.Fields[f] = b
		}
	}
	for _, nf := range []string{"items.ver", "items.ip", "items.price"} {
		if b, ok := sch.Fields[nf]; ok {
			b.IsMultiValued = true
			sch.Fields[nf] = b
		}
	}
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	inItemsLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	inItemsNonLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: false}

	// Version bounds (scalar, array, nested multi-val, lambda, invalid).
	for _, tc := range []struct {
		field string
		rc    esast.RangeCond
		nctx  *nestedCtx
	}{
		{"ver", esast.RangeCond{GT: "1.0.0", LT: "2.0.0"}, nil},
		{"ver", esast.RangeCond{GT: "bad!!ver"}, nil},
		{"ver", esast.RangeCond{GTE: "bad!!ver"}, nil},
		{"ver", esast.RangeCond{LT: "bad!!ver"}, nil},
		{"ver", esast.RangeCond{LTE: "bad!!ver"}, nil},
		{"ver_arr", esast.RangeCond{GT: "1.0.0", LTE: "2.0.0"}, nil},
		{"ver_arr", esast.RangeCond{GT: "1.0.0", LT: "2.0.0"}, inItemsLam},
		{"items.ver", esast.RangeCond{GT: "1.0.0", LTE: "2.0.0"}, inItemsNonLam},
		// IP bounds.
		{"ip", esast.RangeCond{GT: "10.0.0.1", LT: "10.0.0.255"}, nil},
		{"ip", esast.RangeCond{GT: "not-an-ip"}, nil},
		{"ip_arr", esast.RangeCond{GT: "10.0.0.1", LT: "10.0.0.255"}, nil},
		{"ip_arr", esast.RangeCond{GTE: "10.0.0.1", LTE: "10.0.0.255"}, inItemsLam},
		{"items.ip", esast.RangeCond{GT: "10.0.0.1", LT: "10.0.0.255"}, inItemsNonLam},
		// date_nanos invalid bounds.
		{"dn", esast.RangeCond{GT: "not-a-date"}, nil},
		{"dn", esast.RangeCond{LT: "not-a-date"}, nil},
		{"dn", esast.RangeCond{LTE: "not-a-date"}, nil},
		// date + time_zone + epoch_second + float/int/json.Number.
		{"cnt", esast.RangeCond{GTE: 1, TimeZone: "+02:00"}, nil},
		{"dt", esast.RangeCond{GTE: 1700000000000, LTE: float64(1700086400000), TimeZone: "+02:00", Format: "epoch_millis"}, nil},
		{"dt", esast.RangeCond{GTE: "2024-03-15||+1d", LTE: "2024-03-20", TimeZone: "+02:00", Format: "strict_date_optional_time"}, nil},
		{"dt_sec", esast.RangeCond{GTE: "1700000000.5", LTE: json.Number("1700001000")}, nil},
		{"dt_sec", esast.RangeCond{GT: int(1700000000), GTE: int64(1700000001), LT: float64(1700002000), LTE: json.Number("1700003000.5")}, nil},
		{"ul", esast.RangeCond{GTE: "10000000000000000000", LTE: "18446744073709551615"}, nil},
		{"ul", esast.RangeCond{GTE: "1e20", LTE: json.Number("100")}, nil},
		{"unmapped_dt", esast.RangeCond{GTE: "2024-03-15||+1h", TimeZone: "+02:00"}, nil},
		// boolean range bounds (valid & invalid).
		{"flag", esast.RangeCond{GT: "bad_bool"}, nil},
		{"flag", esast.RangeCond{LT: "bad_bool"}, nil},
		{"flag", esast.RangeCond{LTE: "bad_bool"}, nil},
		{"flag", esast.RangeCond{GTE: true, LTE: false}, nil},
		// runtime fields.
		{"rt_long", esast.RangeCond{GT: 1, GTE: 2, LT: 10, LTE: 9}, nil},
		{"rt_dbl", esast.RangeCond{GT: 1.5, LTE: 9.5}, nil},
		{"rt_bool", esast.RangeCond{GTE: true, LTE: true}, nil},
		// flattened root & subkey (lambda and non-lambda).
		{"flat", esast.RangeCond{GT: "a", LTE: "z"}, nil},
		{"flat.sub", esast.RangeCond{GT: "a", GTE: "b", LT: "y", LTE: "z"}, nil},
		{"flat.sub", esast.RangeCond{GT: "a", LTE: "z"}, inItemsLam},
		// dynamic/lambda array sampleBound branches.
		{"items.dyn", esast.RangeCond{GTE: true}, inItemsLam},
		{"items.dyn", esast.RangeCond{GTE: uint64(5)}, inItemsLam},
		{"items.dyn", esast.RangeCond{GTE: int64(5)}, inItemsLam},
		{"items.dyn", esast.RangeCond{GTE: float64(5.0)}, inItemsLam},
		{"items.dyn", esast.RangeCond{GTE: float64(5.5)}, inItemsLam},
		{"items.dyn", esast.RangeCond{GTE: json.Number("5")}, inItemsLam},
		{"items.dyn", esast.RangeCond{GTE: json.Number("10000000000000000000")}, inItemsLam},
		{"items.dyn", esast.RangeCond{GTE: json.Number("5.5")}, inItemsLam},
		{"items.price", esast.RangeCond{GT: 1.5, LT: 9.5}, inItemsNonLam},
	} {
		out := tr.compileRangeSingleField(tc.field, tc.rc, tc.nctx)
		if out == "" {
			t.Fatalf("empty SQL for range on %s (%+v)", tc.field, tc.rc)
		}
	}
	var _ uint64 = math.MaxUint64
}

func TestRound68Topup_MatchBoolPrefixCommonMLTGeoAndTermPredicates(t *testing.T) {
	t.Parallel()
	sch := compileRound68Schema(t, `{
		"settings": {
			"analysis": {
				"filter": {
					"syn_mw": {"type": "synonym_graph", "synonyms": ["ny, new york"]},
					"stop_f": {"type": "stop", "stopwords": ["the", "and"]}
				},
				"analyzer": {
					"mw_syn": {"tokenizer": "standard", "filter": ["lowercase", "stop_f", "syn_mw"]},
					"custom_no_syn": {"tokenizer": "standard", "filter": ["lowercase", "stop_f"]},
					"bad_an": {"tokenizer": "nonexistent_tok_r68"}
				}
			}
		},
		"runtime": {
			"rt_kw": {"type": "keyword"}
		},
		"properties": {
			"title": {"type": "text", "analyzer": "mw_syn"},
			"plain": {"type": "text", "analyzer": "custom_no_syn"},
			"eng": {"type": "text", "analyzer": "english"},
			"stop_f": {"type": "text", "analyzer": "stop"},
			"body": {"type": "text"},
			"kw": {"type": "keyword"},
			"sayt": {"type": "search_as_you_type"},
			"sayt_ws": {"type": "search_as_you_type", "analyzer": "whitespace"},
			"cnt": {"type": "integer"},
			"mur": {"type": "murmur3"},
			"sv": {"type": "sparse_vector"},
			"lr": {"type": "long_range"},
			"ir": {"type": "integer_range"},
			"ip": {"type": "ip"},
			"ver": {"type": "version"},
			"dn": {"type": "date_nanos"},
			"dt": {"type": "date", "format": "yyyy-MM-dd"},
			"flat": {"type": "flattened"},
			"geo_pt": {"type": "geo_point"},
			"shape_geo": {"type": "geo_shape"},
			"items": {
				"type": "nested",
				"properties": {
					"ip": {"type": "ip"},
					"ver": {"type": "version"},
					"txt": {"type": "text"}
				}
			}
		}
	}`)
	for _, nf := range []string{"items.ip", "items.ver", "items.txt"} {
		if b, ok := sch.Fields[nf]; ok {
			b.IsMultiValued = true
			sch.Fields[nf] = b
		}
	}
	if b, ok := sch.Fields["sayt._4gram"]; ok {
		b.Kind = schema.StoragePromotedArray
		b.ColumnName = "arr__sayt4"
		sch.Fields["sayt._4gram"] = b
	}
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	inItemsLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	inItemsNonLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: false}

	// 1. compileMatchBoolPrefixRound62Opts branches.
	autoFalse := false
	cpNum := tr.compileMatchBoolPrefixRound62Opts("cnt", esast.PhraseEntry{Query: "12"}, nil, false, nil)
	if cpNum.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for numeric match_bool_prefix, got %+v", cpNum)
	}
	tr.searchErr = nil
	tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "ny", Operator: "and", Fuzziness: "1", Boost: 1.0}, &autoFalse, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "alpha ny", Operator: "or", Boost: 1.0, MinimumShouldMatch: "10"}, &autoFalse, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("plain", esast.PhraseEntry{Query: "alpha beta", Boost: 1.0}, nil, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("stop_f", esast.PhraseEntry{Query: "the", ZeroTermsQuery: "all", Boost: 1.0}, nil, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("stop_f", esast.PhraseEntry{Query: "hello world", Boost: 1.0}, nil, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("sayt._4gram", esast.PhraseEntry{Query: "too short", Boost: 1.0}, nil, false, nil)
	tr.compileMatchBoolPrefixRound62Opts("sayt._4gram", esast.PhraseEntry{Query: "one two three four five", Boost: 1.0}, nil, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("sayt", esast.PhraseEntry{Query: "one two", Boost: 1.0}, nil, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("kw", esast.PhraseEntry{Query: "one two", Boost: 1.0, MinimumShouldMatch: "5"}, nil, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("body", esast.PhraseEntry{Query: "alpha beta", Analyzer: "bad_an", Boost: 1.0}, nil, false, nil)
	tr.searchErr = nil

	// 2. compileCommonTermsQueryR64 with TermDocFreqFn and without.
	trCDF := NewTranspiler(sch, TranspilerOptions{
		ES8Compat: true,
		TermDocFreqFn: func(_ string, terms []string, _ bool) (int, map[string]int) {
			dfs := make(map[string]int, len(terms))
			for _, tk := range terms {
				if tk == "the" || tk == "common" {
					dfs[tk] = 80
				} else {
					dfs[tk] = 2
				}
			}
			return 100, dfs
		},
	})
	trCDF.compileCommonTermsQueryR64("body", "the common", "or", "or", 0.5, map[string]any{"high_freq": "2"}, "", "", 2.0, true, nil, true)
	trCDF.compileCommonTermsQueryR64("body", "rare common", "and", "and", 0.5, nil, "", "", 2.0, true, nil, true)
	trCDF.compileCommonTermsQueryR64("body", "rare common", "and", "or", 0.5, nil, "", "", 1.5, true, nil, true)
	trCDF.compileCommonTermsQueryR64("body", "rare common", "or", "and", 0.5, nil, "", "", 1.5, true, nil, true)
	trCDF.compileCommonTermsQueryR64("body", "rare common", "or", "or", 0.5, nil, "", "", 1.5, true, nil, true)
	trCDF.compileCommonTermsQueryR64("body", "rare1 rare2", "or", "or", 0.5, "5", "", "", 2.0, true, nil, false)
	trCDF.compileCommonTermsQueryR64("body", "", "or", "or", 0.5, nil, "", "all", 2.0, true, nil, true)

	// 3. compileMoreLikeThisRound61.
	failFalse := false
	boost2 := 2.0
	tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:                 []string{"cnt", "body^2"},
		FailOnUnsupportedField: &failFalse,
		LikeText:               "alpha beta gamma delta",
		Unlike:                 "gamma",
		StopWords:              []string{"delta"},
		BoostTerms:             1.5,
		Boost:                  &boost2,
		MinimumShouldMatch:     "2",
		Ids:                    []string{"doc1"},
		Include:                false,
	}, true, nil)
	tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:  []string{"body"},
		Ids:     []string{"doc1"},
		Include: false,
	}, false, nil)
	tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:  []string{"body"},
		Ids:     []string{"doc1"},
		Include: true,
	}, false, nil)

	// 4. compileGeoShape (circle, polygon with hole, envelope WITHIN/antimeridian/DISJOINT, multipoint, linestring fallback).
	for _, gsq := range []*esast.GeoShapeQuery{
		{Field: "geo_pt", Relation: "DISJOINT", Shape: map[string]any{"type": "circle", "coordinates": []any{-122.41, 37.77}, "radius": "1km"}},
		{Field: "geo_pt", Relation: "INTERSECTS", Shape: map[string]any{"type": "polygon", "coordinates": []any{
			[]any{[]any{-10.0, -10.0}, []any{10.0, -10.0}, []any{10.0, 10.0}, []any{-10.0, 10.0}, []any{-10.0, -10.0}},
			[]any{[]any{-2.0, -2.0}, []any{2.0, -2.0}, []any{2.0, 2.0}, []any{-2.0, 2.0}, []any{-2.0, -2.0}},
		}}},
		{Field: "geo_pt", Relation: "WITHIN", Shape: map[string]any{"type": "envelope", "coordinates": []any{[]any{170.0, 20.0}, []any{-170.0, 10.0}}}},
		{Field: "geo_pt", Relation: "DISJOINT", Shape: map[string]any{"type": "envelope", "coordinates": []any{[]any{-10.0, 10.0}, []any{10.0, -10.0}}}},
		{Field: "geo_pt", Relation: "DISJOINT", Shape: map[string]any{"type": "multipoint", "coordinates": []any{[]any{1.0, 2.0}, []any{3.0, 4.0}}}},
		{Field: "geo_pt", Relation: "DISJOINT", Shape: map[string]any{"type": "linestring", "coordinates": []any{[]any{1.0, 2.0}, []any{3.0, 4.0}}}},
	} {
		if cp := tr.compileGeoShape(gsq, true, nil); cp.WhereSQL == "" {
			t.Fatalf("empty SQL for geo_shape %+v", gsq)
		}
	}

	// 5. compileTermPredicate, compileTermsPredicateWithCI, compileWildcardSingleField, compileMatchPhraseField, CompileQuery.
	tr.compileTermsPredicateWithCI("*", []any{"a", "b"}, true, nil)
	tr.compileTermsPredicateWithCI("_ignored", []any{"a", "b"}, true, nil)
	tr.compileTermsPredicateWithCI("_ignored", []any{"a", "b"}, false, nil)
	tr.compileTermsPredicateWithCI("rt_kw", []any{"a", "b"}, true, nil)
	tr.compileTermsPredicateWithCI("rt_kw", []any{"a", "b"}, false, nil)
	tr.compileTermsPredicateWithCI("kw", []any{"a", nil}, false, nil)
	tr.searchErr = nil

	tr.compileTermPredicate("_ignored", "foo", true, nil)
	tr.compileTermPredicate("_ignored", "foo", false, nil)
	tr.compileTermPredicate("mur", "abc", false, nil)
	tr.compileTermPredicate("sayt._index_prefix", "ab", true, nil)
	tr.compileTermPredicate("sayt._4gram", "a b c d", true, nil)
	tr.compileTermPredicate("sayt", "hello", false, nil)
	tr.compileTermPredicate("rt_kw", "v", true, nil)
	tr.compileTermPredicate("lr", 5, false, nil)
	tr.compileTermPredicate("ir", 5, false, nil)
	tr.compileTermPredicate("ip", "10.0.0.0/24", false, nil)
	tr.compileTermPredicate("items.ip", "10.0.0.0/24", false, inItemsNonLam)
	tr.compileTermPredicate("items.ip", "10.0.0.0/24", false, inItemsLam)
	tr.compileTermPredicate("ver", "1.2.3+build", false, nil)
	tr.compileTermPredicate("items.ver", "1.2.3", false, inItemsNonLam)
	tr.compileTermPredicate("items.ver", "1.2.3", false, inItemsLam)
	tr.compileTermPredicate("dn", "2024-03-15T00:00:00Z", false, nil)
	tr.compileTermPredicate("dt", "2024-03-15", false, nil)

	tr.compileWildcardSingleField("_ignored", "f*", true, nil)
	tr.compileWildcardSingleField("_ignored", "f*", false, nil)
	tr.compileWildcardSingleField("rt_kw", "f*", true, nil)
	tr.compileWildcardSingleField("rt_kw", "f*", false, nil)
	tr.compileWildcardSingleField("items.txt", "f*", false, inItemsNonLam)
	tr.compileWildcardSingleField("flat", "a*", true, nil)
	tr.compileWildcardSingleField("flat.sub", "a*", true, nil)
	tr.compileWildcardSingleField("flat.sub", "a*", false, inItemsLam)

	tr.compileMatchPhraseField("*", "hello world", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("ip", "10.0.0.1", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("cnt", "42", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("kw", "hello", 0, 1.0, true, true, nil)
	tr.compileMatchPhraseField("eng", "the quick running", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("body", "hello world", 2, 1.5, true, true, nil)

	tr.CompileQuery(&esast.Query{Ids: &esast.IdsQuery{}}, false, nil)
	tr.CompileQuery(&esast.Query{Terms: &esast.TermsQuery{}}, false, nil)
	tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"_ignored": {Value: "foo.*"}, "_all_text": {Value: "bar.*"}}}, true, nil)
}

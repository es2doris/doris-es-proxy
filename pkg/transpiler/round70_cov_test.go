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

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func boolPtrTR70(b bool) *bool { return &b }

func newR70TranspilerSchema() *schema.IndexSchema {
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg":          {Type: "text", Analyzer: "standard"},
			"msg_ws":       {Type: "text", Analyzer: "whitespace"},
			"msg_syn":      {Type: "text", Analyzer: "syn_analyzer"},
			"msg_stem":     {Type: "text", Analyzer: "stem_analyzer"},
			"sayt":         {Type: "search_as_you_type"},
			"sayt_ws":      {Type: "search_as_you_type", Analyzer: "whitespace"},
			"tag":          {Type: "keyword", Normalizer: "lower_norm"},
			"flag":         {Type: "boolean"},
			"ip_addr":      {Type: "ip"},
			"ip_arr":       {Type: "ip"},
			"ver":          {Type: "version", IgnoreAbove: 10},
			"dt":           {Type: "date", Format: "yyyy-MM-dd"},
			"dt_epoch_sec": {Type: "date", Format: "epoch_second"},
			"dt_nanos":     {Type: "date_nanos"},
			"ul":           {Type: "unsigned_long"},
			"num":          {Type: "double"},
			"hist":         {Type: "histogram"},
			"rng_int":      {Type: "integer_range"},
			"rng_long":     {Type: "long_range"},
			"flat":         {Type: "flattened"},
			"vec":          {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"sku":    {Type: "keyword"},
					"ip":     {Type: "ip"},
					"ver":    {Type: "version"},
					"price":  {Type: "double"},
					"active": {Type: "boolean"},
					"tags":   {Type: "keyword"},
				},
			},
		},
	}
	idx := schema.CompileIndexSchema("es_db", "r70_tr", spec)
	idx.Fields["ip_arr"] = schema.FieldBinding{
		ESFieldPath: "ip_arr",
		ESType:      "ip",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f__ip_arr",
		DorisType:   schema.DorisString,
	}
	idx.Fields["ul_arr"] = schema.FieldBinding{
		ESFieldPath: "ul_arr",
		ESType:      "unsigned_long",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f__ul_arr",
		DorisType:   schema.DorisLargeIntArray,
	}
	idx.Fields["num_arr"] = schema.FieldBinding{
		ESFieldPath: "num_arr",
		ESType:      "double",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f__num_arr",
		DorisType:   schema.DorisDouble,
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

func newR70AnalysisConfig() *analysis.IndexAnalysisConfig {
	cfg, _ := analysis.ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"my_syn": map[string]any{
					"type":     "synonym_graph",
					"synonyms": []any{"fast, quick => speedy", "big => large, huge"},
				},
				"my_stem": map[string]any{
					"type": "porter_stem",
				},
			},
			"analyzer": map[string]any{
				"syn_analyzer": map[string]any{
					"type":      "custom",
					"tokenizer": "standard",
					"filter":    []any{"lowercase", "my_syn"},
				},
				"stem_analyzer": map[string]any{
					"type":      "custom",
					"tokenizer": "standard",
					"filter":    []any{"lowercase", "my_stem"},
				},
			},
			"normalizer": map[string]any{
				"lower_norm": map[string]any{
					"type":   "custom",
					"filter": []any{"lowercase"},
				},
			},
		},
	}, analysis.Options{})
	return cfg
}

func TestRound70Cov_FormatAutoPartitionDateLiteral_And_Range_And_Term(t *testing.T) {
	t.Parallel()
	// formatAutoPartitionDateLiteral branches
	bMillis := schema.FieldBinding{ESType: "date"}
	bNanos := schema.FieldBinding{ESType: "date_nanos"}
	if _, _, ok := formatAutoPartitionDateLiteral(bMillis, uint64(math.MaxUint64)); ok {
		t.Fatalf("expected false for uint64 overflow")
	}
	if _, _, ok := formatAutoPartitionDateLiteral(bMillis, uint64(1700000000000)); !ok {
		t.Fatalf("expected true for valid uint64")
	}
	if _, _, ok := formatAutoPartitionDateLiteral(bMillis, math.NaN()); ok {
		t.Fatalf("expected false for NaN")
	}
	if _, _, ok := formatAutoPartitionDateLiteral(bMillis, float64(1700000000000)); !ok {
		t.Fatalf("expected true for float64 millis")
	}
	if _, _, ok := formatAutoPartitionDateLiteral(bMillis, json.Number("1700000000000.0")); !ok {
		t.Fatalf("expected true for float json.Number")
	}
	if _, _, ok := formatAutoPartitionDateLiteral(bMillis, json.Number("bad")); ok {
		t.Fatalf("expected false for invalid json.Number")
	}
	if _, _, ok := formatAutoPartitionDateLiteral(bMillis, struct{}{}); ok {
		t.Fatalf("expected false for unsupported type")
	}
	if lit, _, ok := formatAutoPartitionDateLiteral(bNanos, int64(1700000000123000000)); !ok || !strings.Contains(lit, "2023-11-14") {
		t.Fatalf("expected date_nanos formatted literal, got %q ok=%v", lit, ok)
	}

	idx := newR70TranspilerSchema()
	tr := NewTranspiler(idx, TranspilerOptions{
		AnalysisConfig: newR70AnalysisConfig(),
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_kw": {Type: "keyword"},
		},
	})

	// compileRangeSingleField branches
	rangeQueries := []string{
		`{"query":{"range":{"dt":{"gte":1700000000000,"lte":1700086400000,"time_zone":"+02:00"}}}}`,
		`{"query":{"range":{"dt":{"gte":1700000000000.0,"lte":"2024-01-01","time_zone":"-05:00"}}}}`,
		`{"query":{"range":{"dt_epoch_sec":{"gte":"1700000000.5","lte":1700000100}}}}`,
		`{"query":{"range":{"ul":{"gte":"10000000000000000000","lte":"18446744073709551615"}}}}`,
		`{"query":{"range":{"ul":{"gte":"1e25"}}}}`,
		`{"query":{"range":{"unmapped_dt":{"gte":"2024-01-01","lte":"2024-01-02","time_zone":"+01:00"}}}}`,
	}
	for _, q := range rangeQueries {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(q), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", q, err)
		}
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan(%s) failed: %v", q, err)
		}
	}

	// compileTermPredicate branches
	termQueries := []string{
		`{"query":{"term":{"_ignored":{"value":"field_a","case_insensitive":true}}}}`,
		`{"query":{"term":{"_ignored":{"value":"field_a"}}}}`,
		`{"query":{"term":{"sayt._2gram":{"value":"hello"}}}}`,
		`{"query":{"term":{"sayt_ws._3gram":{"value":"hello","case_insensitive":true}}}}`,
		`{"query":{"term":{"sayt._index_prefix":{"value":"hel"}}}}`,
		`{"query":{"term":{"sayt":{"value":"two words"}}}}`,
		`{"query":{"term":{"rt_kw":{"value":"val","case_insensitive":true}}}}`,
		`{"query":{"term":{"rng_long":{"value":42}}}}`,
		`{"query":{"term":{"rng_int":{"value":"not_int"}}}}`,
		`{"query":{"term":{"ip_arr":{"value":"10.0.0.0/24"}}}}`,
		`{"query":{"term":{"ip_addr":{"value":"not-an-ip"}}}}`,
		`{"query":{"term":{"ver":{"value":"1.2.3+build1"}}}}`,
		`{"query":{"term":{"ver":{"value":"1.2.3.4.5.6.7.8"}}}}`,
		`{"query":{"term":{"msg":{"value":true}}}}`,
		`{"query":{"term":{"dt":{"value":20240101}}}}`,
		`{"query":{"term":{"dt":{"value":"bad_date"}}}}`,
		`{"query":{"term":{"dt_nanos":{"value":"bad_nanos"}}}}`,
		`{"query":{"term":{"ul":{"value":"-5"}}}}`,
		`{"query":{"nested":{"path":"items","query":{"bool":{"must":[{"term":{"items.ip":"10.0.0.0/24"}},{"term":{"items.ver":"1.0.0"}}]}}}}}`,
	}
	for _, q := range termQueries {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(q), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", q, err)
		}
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan(%s) failed: %v", q, err)
		}
	}

	// compileQueryInner regexp branches
	regexpQueries := []string{
		`{"query":{"regexp":{"_ignored":{"value":"f.*","case_insensitive":true}}}}`,
		`{"query":{"regexp":{"ip_arr":{"value":"10\\..*"}}}}`,
		`{"query":{"regexp":{"ul_arr":{"value":"12.*"}}}}`,
		`{"query":{"regexp":{"flat.sub":{"value":"val.*"}}}}`,
		`{"query":{"regexp":{"flat":{"value":"val.*"}}}}`,
		`{"query":{"regexp":{"unknown_*":{"value":"abc.*"}}}}`,
		`{"query":{"regexp":{"*":{"value":"abc.*"}}}}`,
	}
	for _, q := range regexpQueries {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(q), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", q, err)
		}
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan(%s) failed: %v", q, err)
		}
	}
}

func TestRound70Cov_AggBranches_And_GroupedSubAggs(t *testing.T) {
	t.Parallel()
	idx := newR70TranspilerSchema()
	tr := NewTranspiler(idx, TranspilerOptions{AnalysisConfig: newR70AnalysisConfig()})

	// Nested agg on non-nested field -> searchErr
	var badNested esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"size":0,"aggs":{"bad":{"nested":{"path":"msg"}}}}`), &badNested)
	if _, err := tr.BuildSearchPlan(&badNested); err == nil {
		t.Fatalf("expected error for nested agg on non-nested path")
	}

	// Nested agg on unmapped path on non-empty schema -> empty nested explode branch
	var unmappedNested esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"size":0,"aggs":{"unm":{"nested":{"path":"ghost_nested"}}}}`), &unmappedNested)
	if _, err := tr.BuildSearchPlan(&unmappedNested); err != nil {
		t.Fatalf("unexpected error for unmapped nested agg: %v", err)
	}

	// Rich nested agg with reverse_nested (with path & without path), terms (missing + boolean + script), min/max/avg/sum/extended_stats/percentiles (missing + script)
	aggJSON := `{
		"size": 0,
		"aggs": {
			"by_nested": {
				"nested": {"path": "items"},
				"aggs": {
					"t_bool": {"terms": {"field": "items.active", "size": 500, "missing": false}},
					"t_script": {"terms": {"script": {"source": "doc['items.sku'].value"}, "missing": "none"}},
					"m_min": {"min": {"field": "items.price", "missing": 0}},
					"m_max": {"max": {"script": {"source": "doc['items.price'].value * 2"}, "missing": 1}},
					"es": {"extended_stats": {"script": {"source": "doc['items.price'].value"}, "missing": 0}},
					"pct": {"percentiles": {"script": {"source": "doc['items.price'].value"}, "missing": 0, "percents": [10, 50, 90]}},
					"rn_root": {
						"reverse_nested": {},
						"aggs": {"c": {"sum": {"field": "num"}}}
					},
					"rn_path": {
						"reverse_nested": {"path": "items"},
						"aggs": {"c": {"min": {"field": "items.price"}}}
					}
				}
			},
			"grouped": {
				"terms": {"field": "tag"},
				"aggs": {
					"pct_arr": {"percentiles": {"field": "num_arr", "missing": 0, "script": {"source": "_value + 1"}, "percents": [10, 50, 90]}},
					"pct_script": {"percentiles": {"script": {"source": "doc['num'].value"}, "missing": 1, "percents": [25, 75]}},
					"pct_hist": {"percentiles": {"field": "hist", "percents": [10, 50, 90]}},
					"bp_arr": {"boxplot": {"field": "num_arr", "missing": 0, "script": {"source": "_value + 1"}}},
					"bp_script": {"boxplot": {"script": {"source": "doc['num'].value"}, "missing": 2}},
					"bp_hist": {"boxplot": {"field": "hist"}},
					"pr_arr": {"percentile_ranks": {"field": "num_arr", "values": [10, 50], "missing": 0, "script": {"source": "_value + 1"}}},
					"pr_script": {"percentile_ranks": {"script": {"source": "doc['num'].value"}, "values": [10], "missing": 1}},
					"pr_hist": {"percentile_ranks": {"field": "hist", "values": [10, 20]}},
					"mad": {"median_absolute_deviation": {"field": "num", "missing": 0, "script": {"source": "doc['num'].value"}}},
					"ss_arr": {"string_stats": {"field": "tags_arr", "missing": "none", "script": {"source": "_value"}}},
					"ss_script": {"string_stats": {"script": {"source": "doc['tag'].value"}, "missing": "none"}},
					"samp": {
						"sampler": {"shard_size": 10},
						"aggs": {"s": {"sum": {"field": "num"}}}
					}
				}
			}
		}
	}`
	var aggReq esast.SearchRequest
	if err := json.Unmarshal([]byte(aggJSON), &aggReq); err != nil {
		t.Fatalf("unmarshal aggJSON: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&aggReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan aggJSON failed: %v", err)
	}
	if plan.AggsSQL == "" {
		t.Fatalf("expected non-empty AggsSQL")
	}

	// reverse_nested inside nested terms bucket
	rnBucketJSON := `{
		"size": 0,
		"aggs": {
			"by_nested": {
				"nested": {"path": "items"},
				"aggs": {
					"by_sku": {
						"terms": {"field": "items.sku"},
						"aggs": {
							"rn": {"reverse_nested": {"path": "items"}}
						}
					}
				}
			}
		}
	}`
	var rnReq esast.SearchRequest
	_ = json.Unmarshal([]byte(rnBucketJSON), &rnReq)
	if _, err := tr.BuildSearchPlan(&rnReq); err != nil {
		t.Fatalf("BuildSearchPlan reverse_nested in nested bucket failed: %v", err)
	}
}

func TestRound70Cov_MatchBoolPrefix_CommonTerms_And_Lucene(t *testing.T) {
	t.Parallel()
	idx := newR70TranspilerSchema()
	tr := NewTranspiler(idx, TranspilerOptions{
		AnalysisConfig: newR70AnalysisConfig(),
		TermDocFreqFn: func(_ string, terms []string, _ bool) (int, map[string]int) {
			dfs := map[string]int{}
			for _, tk := range terms {
				if tk == "common" || tk == "the" {
					dfs[tk] = 90
				} else {
					dfs[tk] = 2
				}
			}
			return 100, dfs
		},
	})

	// compileMatchBoolPrefixRound62Opts branches
	mbpQueries := []string{
		`{"query":{"match_bool_prefix":{"vec":"hello"}}}`,
		`{"query":{"match_bool_prefix":{"num":{"query":"123","lenient":true}}}}`,
		`{"query":{"match_bool_prefix":{"msg_syn":{"query":"   ","zero_terms_query":"all"}}}}`,
		`{"query":{"match_bool_prefix":{"msg_syn":{"query":"speedy world","operator":"and","fuzziness":"AUTO"}}}}`,
		`{"query":{"match_bool_prefix":{"msg_syn":{"query":"big speedy","operator":"and"}}}}`,
		`{"query":{"match_bool_prefix":{"msg_stem":{"query":"running fast"}}}}`,
		`{"query":{"match_bool_prefix":{"tag":{"query":"Alpha"}}}}`,
		`{"query":{"match_bool_prefix":{"msg":{"query":"hello","analyzer":"keyword"}}}}`,
		`{"query":{"match_bool_prefix":{"msg":{"query":"one","minimum_should_match":5}}}}`,
		`{"query":{"match_bool_prefix":{"sayt_ws":{"query":"alpha beta"}}}}`,
	}
	for _, q := range mbpQueries {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(q), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", q, err)
		}
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan(%s) failed: %v", q, err)
		}
	}
	// Numeric non-lenient match_bool_prefix -> searchErr
	var mbpNumErr esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"match_bool_prefix":{"num":"123"}}}`), &mbpNumErr)
	if _, err := tr.BuildSearchPlan(&mbpNumErr); err == nil {
		t.Fatalf("expected error for non-lenient numeric match_bool_prefix")
	}

	// compileCommonTermsQueryR64 & compileMatchGraphToSQLR64 branches
	commonQueries := []string{
		`{"query":{"common":{"msg":{"query":"common","cutoff_frequency":0.5,"minimum_should_match":{"high_freq":1}}}}}`,
		`{"query":{"common":{"msg":{"query":"rare common","cutoff_frequency":0.5,"low_freq_operator":"and","high_freq_operator":"or"}}}}`,
		`{"query":{"common":{"msg":{"query":"rare common","cutoff_frequency":0.5,"low_freq_operator":"or","high_freq_operator":"and"}}}}`,
		`{"query":{"common":{"msg":{"query":"rare common","cutoff_frequency":0.5,"low_freq_operator":"and","high_freq_operator":"and"}}}}`,
		`{"query":{"common":{"msg_syn":{"query":"big rare","cutoff_frequency":0.5,"minimum_should_match":3}}}}`,
		`{"query":{"match":{"msg":{"query":"   ","cutoff_frequency":0.5,"zero_terms_query":"all"}}}}`,
		`{"query":{"common":{"vec":{"query":"abc"}}}}`,
	}
	for _, q := range commonQueries {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(q), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", q, err)
		}
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan(%s) failed: %v", q, err)
		}
	}

	// buildLuceneAtomQueryWithFlags & compileQueryStringWithMode branches
	qsQueries := []string{
		`{"query":{"query_string":{"query":"*:*","fields":["msg^2"]}}}`,
		`{"query":{"query_string":{"query":"ghost_*:true"}}}`,
		`{"query":{"query_string":{"query":"m*:true"}}}`,
		`{"query":{"query_string":{"query":"msg*:\"hello world\"","quote_field_suffix":".keyword","quote_analyzer":"whitespace","phrase_slop":2,"type":"most_fields"}}}`,
		`{"query":{"query_string":{"query":"m*:*","boost":2.5}}}`,
		`{"query":{"query_string":{"query":"ghost_*:*","boost":2.5}}}`,
		`{"query":{"query_string":{"query":"msg:*","boost":2.0}}}`,
		`{"query":{"query_string":{"query":"m*:foo*","boost":1.5}}}`,
		`{"query":{"query_string":{"query":"m*:\"\"","boost":1.5}}}`,
		`{"query":{"query_string":{"query":"msg:\"\"","boost":1.5}}}`,
		`{"query":{"query_string":{"query":"msg~0","fuzziness":1,"fuzzy_prefix_length":1,"fuzzy_max_expansions":10,"fuzzy_transpositions":false,"lenient":true}}}`,
		`{"query":{"query_string":{"query":"-(msg:foo)^2.0","default_operator":"AND"}}}`,
	}
	for _, q := range qsQueries {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(q), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", q, err)
		}
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan(%s) failed: %v", q, err)
		}
	}

	// Leading wildcard rejection
	var qsLeadErr esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"query_string":{"query":"msg:*foo","allow_leading_wildcard":false}}}`), &qsLeadErr)
	if _, err := tr.BuildSearchPlan(&qsLeadErr); err == nil {
		t.Fatalf("expected leading wildcard error when allow_leading_wildcard=false")
	}

	// validateRound62AggTree edge cases
	tr.validateRound62AggTree(map[string]esast.AggSpec{
		"a": {
			Nested: &esast.NestedAggSpec{Path: "items"},
			Aggs:   map[string]esast.AggSpec{"sub": {Terms: &esast.TermsAggSpec{Field: "items.sku"}}},
		},
	}, nil, nil)
}

func TestRound70Cov_GeoShape_Threshold_Sort_RareTerms_And_TimeSeries(t *testing.T) {
	t.Parallel()
	idx := newR70TranspilerSchema()
	idx.Fields["msg_eng"] = schema.FieldBinding{ESFieldPath: "msg_eng", ESType: "text", Analyzer: "english", ColumnName: "f__msg_eng", DorisType: schema.DorisString}
	idx.Fields["loc"] = schema.FieldBinding{ESFieldPath: "loc", ESType: "geo_point", ColumnName: "f__loc", DorisType: schema.DorisString}
	idx.Fields["ts_part"] = schema.FieldBinding{ESFieldPath: "ts_part", ESType: "date", ColumnName: "f__ts_part", DorisType: schema.DorisDateTimeV2}
	idx.AutoPartitionInterval = "day"
	idx.AutoPartitionColumn = "ts_part"
	idx.NestedRoots["items.sub"] = "n__items_sub"
	idx.Fields["items.sub.val"] = schema.FieldBinding{ESFieldPath: "items.sub.val", ESType: "double", Kind: schema.StorageNestedSubfield, NestedPath: "items.sub"}

	tr := NewTranspiler(idx, TranspilerOptions{
		AnalysisConfig:             newR70AnalysisConfig(),
		DisableSynonymsPhraseQuery: true,
	})

	// 1. epochZeroMatchesAutoPartRange
	zero := int64(0)
	pos := int64(5)
	neg := int64(-5)
	if epochZeroMatchesAutoPartRange(&zero, nil, nil, nil) {
		t.Fatalf("expected false for gt=0")
	}
	if epochZeroMatchesAutoPartRange(nil, &pos, nil, nil) {
		t.Fatalf("expected false for gte=5")
	}
	if epochZeroMatchesAutoPartRange(nil, nil, &zero, nil) {
		t.Fatalf("expected false for lt=0")
	}
	if epochZeroMatchesAutoPartRange(nil, nil, nil, &neg) {
		t.Fatalf("expected false for lte=-5")
	}
	if !epochZeroMatchesAutoPartRange(&neg, &neg, &pos, &pos) {
		t.Fatalf("expected true when 0 is within range")
	}

	// 2. compileMatchPhraseField with english stopword gap
	cpPhrase := tr.compileMatchPhraseField("msg_eng", "the quick and brown fox", 1, 1.0, false, true, nil)
	if cpPhrase.WhereSQL == "" {
		t.Fatalf("expected non-empty phrase SQL")
	}

	// 3. compileGeoShape branches (geometrycollection, circle, polygon with hole, envelope, multipoint)
	geoQueries := []string{
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"geometrycollection","geometries":[{"type":"point","coordinates":[10,20]},{"type":"point","coordinates":[11,21]}]},"relation":"CONTAINS"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"geometrycollection","geometries":[{"type":"point","coordinates":[10,20]}]},"relation":"DISJOINT"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"geometrycollection","geometries":[]}}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"circle","coordinates":[10],"radius":"10km"}}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"circle","coordinates":[10,20],"radius":"10km"},"relation":"CONTAINS"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"circle","coordinates":[10,20],"radius":"10km"},"relation":"DISJOINT"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]],[[2,2],[4,2],[4,4],[2,4],[2,2]]]},"relation":"DISJOINT"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]]]},"relation":"CONTAINS"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"envelope","coordinates":[[10,20],[20,10]]},"relation":"CONTAINS"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"envelope","coordinates":[[170,20],[-170,10]]},"relation":"WITHIN"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"envelope","coordinates":[[10,20],[20,10]]},"relation":"DISJOINT"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"multipoint","coordinates":[[10,20],[30,40]]},"relation":"CONTAINS"}}}}`,
		`{"query":{"geo_shape":{"loc":{"shape":{"type":"multipoint","coordinates":[[10,20],[30,40]]},"relation":"DISJOINT"}}}}`,
	}
	for _, q := range geoQueries {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(q), &req); err != nil {
			t.Fatalf("unmarshal geo %s: %v", q, err)
		}
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan geo %s: %v", q, err)
		}
	}

	// 4. parseSafeThresholdExpr branches
	thParams := map[string]any{
		"num_terms": 3,
		"f":         float64(2.5),
		"jn":        json.Number("42"),
		"jn_f":      json.Number("3.25"),
	}
	for _, expr := range []string{
		"+1",
		"-2",
		"Math.min(1, 2) + Math.max(3, 4) * Math.pow(2, 3)",
		"Math.floor(1.5) + Math.ceil(1.2) + Math.abs(-3) + Math.round(2.4) + Math.sqrt(9) + Math.log(2) + Math.log10(10) + Math.exp(1)",
		"doc['tags_arr'].size() + doc['num'].value + params.num_terms + params.f + params.jn + params.jn_f",
		"doc['items.sku'].size()",
	} {
		if _, ok := tr.parseSafeThresholdExpr(expr, thParams, 2, nil, 0); !ok {
			t.Fatalf("parseSafeThresholdExpr(%q) failed", expr)
		}
	}
	if _, ok := tr.parseSafeThresholdExpr("Math.min(1)", thParams, 2, nil, 0); ok {
		t.Fatalf("expected parseSafeThresholdExpr error for wrong arg count")
	}

	// 5. sqlSortColumnRefWithType nested ancestor+leaf filters & modes & unsigned_long & auto_partition
	sortReqJSON := `{
		"sort": [
			{"items.sub.val": {"order": "asc", "mode": "avg", "nested": {"path": "items", "filter": {"term": {"items.sku": "a"}}, "nested": {"path": "items.sub", "filter": {"range": {"items.sub.val": {"gte": 1}}}}}}},
			{"items.price": {"order": "desc", "mode": "median", "nested": {"path": "items"}}},
			{"items.price": {"order": "asc", "mode": "sum", "nested": {"path": "items"}}},
			{"ul": {"order": "desc"}},
			{"ts_part": {"order": "asc"}}
		]
	}`
	var sortReq esast.SearchRequest
	if err := json.Unmarshal([]byte(sortReqJSON), &sortReq); err != nil {
		t.Fatalf("unmarshal sortReq: %v", err)
	}
	if _, err := tr.BuildSearchPlan(&sortReq); err != nil {
		t.Fatalf("BuildSearchPlan sortReq failed: %v", err)
	}

	// 6. appendGroupedBucketSubAggsWithNested: rare_terms, filter, missing, value_count, cardinality
	subAggJSON := `{
		"size": 0,
		"aggs": {
			"g": {
				"terms": {"field": "tag"},
				"aggs": {
					"rt_arr": {"rare_terms": {"field": "tags_arr", "max_doc_count": 2, "missing": "none"}},
					"rt_scalar": {"rare_terms": {"field": "flag", "max_doc_count": 1}},
					"flt": {
						"filter": {"term": {"flag": true}},
						"aggs": {"s": {"sum": {"field": "num"}}}
					},
					"miss": {
						"missing": {"field": "num"},
						"aggs": {"c": {"value_count": {"script": {"source": "doc['num'].value"}, "missing": 0}}}
					},
					"vc_arr": {"value_count": {"field": "num_arr", "missing": 0, "script": {"source": "_value + 1"}}},
					"card_arr": {"cardinality": {"field": "tags_arr", "missing": "none", "script": {"source": "_value"}}}
				}
			}
		}
	}`
	var subAggReq esast.SearchRequest
	if err := json.Unmarshal([]byte(subAggJSON), &subAggReq); err != nil {
		t.Fatalf("unmarshal subAggJSON: %v", err)
	}
	if _, err := tr.BuildSearchPlan(&subAggReq); err != nil {
		t.Fatalf("BuildSearchPlan subAggJSON failed: %v", err)
	}

	// 7. compileMatchBoolPrefixRound62Opts with DisableSynonymsPhraseQuery=true & compiled AnalysisConfig
	mbpSyn := esast.PhraseEntry{Query: "big speedy", Operator: "and", Boost: 1.5, HasBoost: true}
	_ = tr.compileMatchBoolPrefixRound62Opts("msg_syn", mbpSyn, boolPtrTR70(false), true, nil)
	_ = tr.compileMatchBoolPrefixRound62Opts("msg_syn", esast.PhraseEntry{Query: "big speedy", Fuzziness: "AUTO"}, boolPtrTR70(true), true, nil)

	// 8. validateRound62AggTree time_series rate inside bucket agg
	tsIdx := newR70TranspilerSchema()
	tsIdx.IndexMode = "time_series"
	tsTr := NewTranspiler(tsIdx, TranspilerOptions{})
	tsTr.validateRound62AggTree(map[string]esast.AggSpec{
		"adh": {
			AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "dt"},
			Aggs: map[string]esast.AggSpec{
				"ts": {
					TimeSeries: &esast.TimeSeriesAggSpec{},
					Aggs: map[string]esast.AggSpec{
						"r": {Rate: &esast.RateAggSpec{Field: "num"}},
					},
				},
			},
		},
	}, nil, nil)
	if tsTr.searchErr == nil {
		t.Fatalf("expected error for rate agg inside DeferableBucketAggregator in time_series mode")
	}

	// 9. Lucene leading wildcard inside parens
	var leadParensReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"query_string":{"query":"(msg:*foo)","allow_leading_wildcard":false}}}`), &leadParensReq)
	if _, err := tr.BuildSearchPlan(&leadParensReq); err == nil {
		t.Fatalf("expected leading wildcard error inside parens")
	}
}

func TestRound70Cov_Wave2_Phrase_AutoPart_Round62_Lucene(t *testing.T) {
	t.Parallel()
	idx := newR70TranspilerSchema()
	idx.Fields["msg_eng"] = schema.FieldBinding{ESFieldPath: "msg_eng", ESType: "text", Analyzer: "english", ColumnName: "f__msg_eng", DorisType: schema.DorisString}
	idx.Fields["ap_dbl"] = schema.FieldBinding{ESFieldPath: "ap_dbl", ESType: "date", ColumnName: "f__ap_dbl", DorisType: schema.DorisDouble}
	idx.Fields["items.plain"] = schema.FieldBinding{ESFieldPath: "items.plain", ESType: "keyword", Kind: schema.StorageNestedSubfield, NestedPath: "items"}
	idx.AutoPartitionInterval = "day"
	idx.AutoPartitionColumn = "ap_dbl"

	// Transpiler with AnalysisConfig == nil to hit english builtin graph in compileMatchPhraseField
	trPlain := NewTranspiler(idx, TranspilerOptions{
		DisallowExpensiveQueries: true,
	})
	_ = trPlain.compileMatchPhraseField("msg_eng", "the and", 0, 1.0, false, true, nil)
	_ = trPlain.compileMatchPhraseField("msg_eng", "the quick and brown fox", 1, 1.0, false, true, nil)

	// compileTermPredicate & range on auto_partition DorisDouble field
	_ = trPlain.compileTermPredicate("ap_dbl", int64(1700000000000), false, nil)
	_ = trPlain.compileTermPredicate("ap_dbl", int64(0), false, nil)
	_ = trPlain.compileTermPredicate("ap_dbl", "bad_obj", false, nil)
	var apRngReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"range":{"ap_dbl":{"gt":1000,"lt":2000}}}}`), &apRngReq)
	_, _ = trPlain.BuildSearchPlan(&apRngReq)
	var apBadRng esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"range":{"ap_dbl":{"gt":"not_a_num"}}}}`), &apBadRng)
	_, _ = trPlain.BuildSearchPlan(&apBadRng)

	// sqlSortColumnRefWithType on nested field without PrefilterArrayCol
	_ = trPlain.sqlSortColumnRefWithType("items.plain", nil, false, "", &esast.NestedSortSpec{Path: "items"}, "")

	// compileGeoShape geometrycollection with failing child (circle missing lat/lon) under CONTAINS and DISJOINT
	for _, rel := range []string{"CONTAINS", "DISJOINT", "INTERSECTS"} {
		_ = trPlain.compileGeoShape(&esast.GeoShapeQuery{
			Field:    "loc",
			Relation: rel,
			Shape: map[string]any{
				"type": "geometrycollection",
				"geometries": []any{
					map[string]any{"type": "circle", "coordinates": []any{10}},
				},
			},
		}, true, nil)
	}

	// checkExpensiveQueryNode on filters agg with AnonymousFilters
	var expFiltersReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"aggs":{"flts":{"filters":{"filters":[{"wildcard":{"tag":"*abc"}}]}}}}`), &expFiltersReq)
	_, _ = trPlain.BuildSearchPlan(&expFiltersReq)

	// round62_transpiler: custom analyzer with MaxTokenCount=1 error in match_bool_prefix
	limitedCfg, _ := analysis.ParseIndexAnalysisConfig(map[string]any{
		"index.analyze.max_token_count": 1,
		"analysis": map[string]any{
			"analyzer": map[string]any{
				"lim_an": map[string]any{"type": "custom", "tokenizer": "standard", "filter": []any{"lowercase"}},
			},
		},
	}, analysis.Options{})
	idx.Fields["msg_lim"] = schema.FieldBinding{ESFieldPath: "msg_lim", ESType: "text", Analyzer: "lim_an", ColumnName: "f__msg_lim", DorisType: schema.DorisString}
	trLim := NewTranspiler(idx, TranspilerOptions{AnalysisConfig: limitedCfg})
	_ = trLim.compileMatchBoolPrefixRound62Opts("msg_lim", esast.PhraseEntry{Query: "one two three", Analyzer: "lim_an"}, nil, true, nil)
	_ = trLim.compileMatchBoolPrefixRound62Opts("msg", esast.PhraseEntry{Query: "one two", Analyzer: "keyword"}, nil, true, nil)
	_ = trLim.compileAnalyzedTokenOrPhrasePrefixRegex("msg_ws", idx.Fields["msg_ws"], "foo", false, nil)
	_, _ = trLim.compileAnalyzedFieldPrefix("msg", "foo", false, nil)
	_, _ = trLim.compileAnalyzedFieldPrefix("msg", "", false, nil)
	_, _ = trLim.compileAnalyzedFieldPrefix("vec", "foo", false, nil)
	_ = formatAnalyzedBoolPrefixLuceneExplain("msg_syn", "big speedy", "and", "syn_analyzer", newR70AnalysisConfig(), analysis.Options{})

	// lucene.go: parseSimpleQueryFlags, isAtomicRE2Unit, buildLuceneAtomQueryWithFlags multi-field wildcard
	_ = parseSimpleQueryFlags("PREFIX|PRECEDENCE|FUZZY|SLOP|NEAR|ESCAPE|WHITESPACE", true)
	_ = parseSimpleQueryFlags("ALL", true)
	_ = isAtomicRE2Unit("[abc]")
	_ = isAtomicRE2Unit(`a\b`)
	for _, q := range []string{
		`{"query":{"query_string":{"query":"*","fields":["m*"]}}}`,
		`{"query":{"query_string":{"query":"\"\"","fields":["m*"]}}}`,
		`{"query":{"query_string":{"query":"true","fields":["m*"]}}}`,
		`{"query":{"query_string":{"query":"foo*","fields":["m*"]}}}`,
		`{"query":{"regexp":{"msg":{"value":"[a-z]+"}}}}`,
	} {
		var req esast.SearchRequest
		_ = json.Unmarshal([]byte(q), &req)
		_, _ = trLim.BuildSearchPlan(&req)
	}
}

func TestRound70Cov_Wave3_Aggs_Range_Queries_And_Lucene(t *testing.T) {
	t.Parallel()
	sc := newR70TranspilerSchema()
	cfg := newR70AnalysisConfig()
	tr := NewTranspiler(sc, TranspilerOptions{
		AnalysisConfig: cfg,
		MaxRegexLength: 64,
	})

	// 1. transpiler.go: composite (date_histogram with script/missing + histogram), ip_range (CIDR, bad CIDR, bounds),
	//    nested agg (valid with reverse_nested + mapped non-nested error), percentile_ranks with script & missing.
	aggRequests := []string{
		`{
			"size": 0,
			"aggs": {
				"comp": {
					"composite": {
						"sources": [
							{"dt": {"date_histogram": {"field": "created_at", "calendar_interval": "day", "script": {"source": "doc['created_at'].value"}, "missing": "2025-01-01T00:00:00Z"}}},
							{"dt_miss_b": {"date_histogram": {"field": "created_at", "fixed_interval": "1h", "missing_bucket": true}}},
							{"h": {"histogram": {"field": "qty", "interval": 10, "missing": 0}}}
						]
					}
				},
				"by_tag": {
					"terms": {"field": "tag"},
					"aggs": {
						"ips": {"ip_range": {"field": "ip", "ranges": [{"mask": "10.0.0.0/24"}, {"mask": "not-cidr"}, {"from": "10.0.0.1", "to": "10.0.0.10"}, {"from": "bad-ip"}]}},
						"pr": {"percentile_ranks": {"field": "qty", "values": [10, 50], "script": {"source": "doc['qty'].value + 1"}, "missing": 0}},
						"dh_sub": {"date_histogram": {"field": "created_at", "calendar_interval": "day", "script": {"source": "doc['created_at'].value"}, "missing": "2025-01-01"}}
					}
				},
				"items_nested": {
					"nested": {"path": "items"},
					"aggs": {
						"back_to_root": {"reverse_nested": {}}
					}
				},
				"filt": {
					"filter": {"term": {"tag": "a"}},
					"aggs": {
						"nested_in_filt": {"nested": {"path": "items"}, "aggs": {"rev": {"reverse_nested": {}}}}
					}
				}
			}
		}`,
		`{"size":0,"aggs":{"bad_nested":{"nested":{"path":"tag"}}}}`,
	}
	for _, raw := range aggRequests {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatalf("unmarshal agg req: %v", err)
		}
		_, _ = tr.BuildSearchPlan(&req)
	}

	// 2. transpiler.go: range edge cases (unsigned_long overflow/float, unmapped date+tz+format, epoch_second float),
	//    case_insensitive term/terms, fuzzy, multi_match types, function_score, search_after.
	queryRequests := []string{
		`{"query":{"range":{"u64":{"gte":"18446744073709551615","lte":"1e30"}}}}`,
		`{"query":{"range":{"u64":{"gt":9223372036854775809.0,"lt":18446744073709551616.0}}}}`,
		`{"query":{"range":{"unmapped_dt":{"gte":"2025-01-01","lte":"2025-01-02||/d","time_zone":"+02:00","format":"yyyy-MM-dd"}}}}`,
		`{"query":{"range":{"sec_dt":{"gte":"1700000000.5"}}}}`,
		`{"query":{"term":{"tag":{"value":"Foo","case_insensitive":true}}}}`,
		`{"query":{"term":{"msg":{"value":"Bar","case_insensitive":true}}}}`,
		`{"query":{"terms":{"tag":["A","b"],"case_insensitive":true}}}`,
		`{"query":{"terms":{"tag":[]}}}`,
		`{"query":{"fuzzy":{"msg":{"value":"speed","fuzziness":"AUTO","prefix_length":1,"transpositions":false}}}}`,
		`{"query":{"multi_match":{"query":"big speedy","fields":["msg","msg_syn"],"type":"cross_fields","operator":"and"}}}`,
		`{"query":{"multi_match":{"query":"big speedy","fields":["msg^2","tag"],"type":"most_fields"}}}`,
		`{"query":{"multi_match":{"query":"big speedy","fields":["msg"],"type":"phrase_prefix"}}}`,
		`{"query":{"function_score":{"query":{"match":{"msg":"fast"}},"functions":[{"gauss":{"created_at":{"origin":"2025-01-01","scale":"10d"}}},{"field_value_factor":{"field":"qty","modifier":"log1p"}},{"random_score":{"seed":42}}],"score_mode":"sum","boost_mode":"multiply"}}}`,
		`{"query":{"match_all":{}},"sort":[{"qty":"desc"},{"_id":"asc"}],"search_after":[100,"doc1"]}`,
	}
	for _, raw := range queryRequests {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatalf("unmarshal query req %s: %v", raw, err)
		}
		_, _ = tr.BuildSearchPlan(&req)
	}

	// 3. round62_transpiler.go: match_bool_prefix across analyzers/fuzziness/sayt, common_terms, synonym graph
	r62Queries := []string{
		`{"query":{"match_bool_prefix":{"msg_syn":{"query":"big speedy","operator":"and"}}}}`,
		`{"query":{"match_bool_prefix":{"msg":{"query":"the a of","analyzer":"stop","zero_terms_query":"all"}}}}`,
		`{"query":{"match_bool_prefix":{"msg":{"query":"the a of","analyzer":"english","zero_terms_query":"none"}}}}`,
		`{"query":{"match_bool_prefix":{"tag":{"query":"exact val","fuzziness":"AUTO"}}}}`,
		`{"query":{"match_bool_prefix":{"msg._2gram":{"query":"hello world foo"}}}}`,
		`{"query":{"match_bool_prefix":{"msg._3gram":{"query":"hi"}}}}`,
		`{"query":{"common":{"msg":{"query":"the quick brown fox","cutoff_frequency":0.001,"low_freq_operator":"and","high_freq_operator":"or","minimum_should_match":{"low_freq":2,"high_freq":1},"boost":1.5}}}}`,
		`{"query":{"common":{"msg":{"query":"the and of","cutoff_frequency":0.001,"high_freq_operator":"and"}}}}`,
		`{"query":{"common":{"msg":{"query":"rare1 rare2","cutoff_frequency":0.9,"minimum_should_match":5}}}}`,
		`{"query":{"match":{"msg_syn":{"query":"big","fuzziness":"1","auto_generate_synonyms_phrase_query":true,"zero_terms_query":"all"}}}}`,
	}
	for _, raw := range r62Queries {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatalf("unmarshal r62 req %s: %v", raw, err)
		}
		_, _ = tr.BuildSearchPlan(&req)
	}

	// 4. lucene.go: validateStrictLuceneQuery, buildNumericIntervalRE2, query_string / simple_query_string flags & intervals
	for _, raw := range []string{
		`{"query":{"query_string":{"query":"msg:(+big -tiny \"speedy car\" foo~2 [12 TO 345])","default_operator":"AND","analyze_wildcard":true}}}`,
		`{"query":{"query_string":{"query":"*lead","allow_leading_wildcard":false,"lenient":true}}}`,
		`{"query":{"query_string":{"query":"msg^","lenient":false}}}`,
		`{"query":{"simple_query_string":{"query":"big + speedy | (car -slow) ~2","flags":"ALL","fields":["msg^2","tag"]}}}`,
		`{"query":{"regexp":{"msg":{"value":"(abc|[0-9]+)\\d"}}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatalf("unmarshal lucene req: %v", err)
		}
		_, _ = tr.BuildSearchPlan(&req)
	}
	_ = validateStrictLuceneQuery("foo^&")
	_ = validateStrictLuceneQuery("foo^abc")
	_ = validateStrictLuceneQuery("(foo")
	_ = buildNumericIntervalRE2(7, 345, 4)
	_ = isAtomicRE2Unit("([a-z]|[0-9])")
	_ = isAtomicRE2Unit("(a)b")
}

func TestRound70Cov_Wave4_Math_RangeFolding_KNN_MLT(t *testing.T) {
	t.Parallel()
	// 1. round61_transpiler.go: MAD, VectorScore, foldNumericRangeBoundsOutOfBounds
	_ = ComputeESMedianAbsoluteDeviationWithVersion(nil, 100, true)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4, 10}, 100, false)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4, 10}, 100, true)

	_, _ = ComputeESVectorScore([]float64{1}, []float64{1, 2}, "cosine", "float")
	_, _ = ComputeESVectorScore([]float64{1, 2}, []float64{1, 2}, "", "bit")
	_, _ = ComputeESVectorScore([]float64{-128, -128}, []float64{127, 127}, "dot_product", "byte")
	_, _ = ComputeESVectorScore([]float64{-10, -10}, []float64{10, 10}, "dot_product", "float")
	_, _ = ComputeESVectorScore([]float64{0, 0}, []float64{1, 1}, "cosine", "float")
	_, _ = ComputeESVectorScore([]float64{1, 0}, []float64{-1, 0}, "cosine", "float")

	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(schema.FieldBinding{ESType: "float"}, "10.0", nil, "5.0", nil)
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(schema.FieldBinding{ESType: "float"}, nil, nil, float64(-1e40), nil)
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(schema.FieldBinding{ESType: "float"}, nil, nil, nil, float64(-3.5e38))
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(schema.FieldBinding{ESType: "double"}, nil, nil, nil, math.Inf(-1))
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(schema.FieldBinding{ESType: "float"}, float64(-1e40), nil, float64(1e40), nil)
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(schema.FieldBinding{ESType: "scaled_float", ScalingFactor: 100}, float64(1e307), float64(1e307), float64(-1e307), float64(-1e307))
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(schema.FieldBinding{ESType: "scaled_float", ScalingFactor: 1e308}, float64(1.0), nil, nil, float64(10.0))

	// 2. round63_transpiler.go: NormalizeUnsignedLongRangeBoundsExactR63, sortedRangeAggIndicesAscR63
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "0", nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, uint64(10), uint64(8))
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63("18446744073709551615", nil, nil, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, "99999999999999999999999999", nil, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, "10.5", nil, "20.5")
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(uint64(5), uint64(10), nil, nil)

	// 3. transpiler.go + round61/round63: KNN, nested KNN, MLT, english phrase stopwords, wildcard regexp, distance_feature
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg_eng": {Type: "text", Analyzer: "english"},
			"msg_syn": {Type: "text", Analyzer: "syn_analyzer"},
			"tag":     {Type: "keyword"},
			"dt_ns":   {Type: "date_nanos"},
			"vec":     {Type: "dense_vector", Dims: 2},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ivec": {Type: "dense_vector", Dims: 2},
					"name": {Type: "keyword"},
				},
			},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_w4", spec)
	tr := NewTranspiler(sc, TranspilerOptions{AnalysisConfig: newR70AnalysisConfig()})

	_ = tr.sortedRangeAggIndicesAscR63("dt_ns", nil, time.Now())
	_ = tr.sortedRangeAggIndicesAscR63("dt_ns", &esast.RangeAggSpec{
		Field: "dt_ns",
		Ranges: []esast.RangeAggBucket{
			{From: float64(100)},
			{To: float64(50)},
			{},
		},
	}, time.Now())

	for _, raw := range []string{
		`{"query":{"match_phrase":{"msg_eng":{"query":"the running foxes in the forest"}}}}`,
		`{"query":{"match_phrase":{"msg_eng":{"query":"the and of"}}}}`,
		`{"query":{"regexp":{"_all_text":{"value":"fast.*"}}}}`,
		`{"query":{"regexp":{"msg_*":{"value":"fast.*"}}}}`,
		`{"query":{"distance_feature":{"field":"dt_ns","origin":"1700000000000","pivot":"1d"}}}`,
		`{"query":{"distance_feature":{"field":"dt_ns","origin":1700000000,"pivot":"1d"}}}`,
		`{"knn":{"field":"vec","query_vector":[0.1,0.2],"k":5,"num_candidates":10,"filter":{"term":{"tag":"a"}},"similarity":0.5}}`,
		`{"knn":{"field":"items.ivec","query_vector":[0.1,0.2],"k":3,"num_candidates":6,"inner_hits":{"size":2}}}`,
		`{"knn":{"field":"missing_vec","query_vector":[0.1,0.2],"k":3,"num_candidates":6}}`,
		`{"query":{"more_like_this":{"fields":["*"],"like":"fast car","fail_on_unsupported_field":false}}}`,
		`{"query":{"more_like_this":{"fields":["*"],"like":"fast car","fail_on_unsupported_field":true}}}`,
		`{"query":{"intervals":{"msg_syn":{"match":{"query":"big speedy","ordered":false,"max_gaps":1}}}}}`,
		`{"query":{"intervals":{"msg_eng":{"all_of":{"intervals":[{"prefix":{"prefix":"run"}},{"wildcard":{"pattern":"f*"}},{"fuzzy":{"term":"fast"}}]}}}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatalf("unmarshal w4 req %s: %v", raw, err)
		}
		_, _ = tr.BuildSearchPlan(&req)
	}
}

func TestRound70Cov_Wave5_DeepPredicates_Scripts_KNN_Intervals(t *testing.T) {
	t.Parallel()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg":      {Type: "text", Analyzer: "standard"},
			"msg_syn":  {Type: "text", Analyzer: "syn_analyzer"},
			"msg_sayt": {Type: "search_as_you_type"},
			"tag":      {Type: "keyword"},
			"qty":      {Type: "integer"},
			"sv":       {Type: "version"},
			"flat":     {Type: "flattened"},
			"vec":      {Type: "dense_vector", Dims: 2},
			"bvec":     {Type: "dense_vector", Dims: 8, ElementType: "bit"},
			"am":       {Type: "aggregate_metric_double", Metrics: []string{"min", "max", "sum", "value_count"}},
			"dt":       {Type: "date"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ivec": {Type: "dense_vector", Dims: 2},
					"sv":   {Type: "version"},
					"sub":  {Type: "keyword"},
				},
			},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_w5", spec)
	sc.AutoPartitionColumn = "dt"
	sc.AutoPartitionInterval = "day"
	tr := NewTranspiler(sc, TranspilerOptions{AnalysisConfig: newR70AnalysisConfig()})

	// 1. transpiler.go: parseMetricScriptExpr & parseSafeThresholdExpr direct + pipeline agg branches
	_ = tr.compileExistsPredicate("tag", nil)
	_, _ = tr.parseMetricScriptExpr("", nil, "qty", "", nil, 17)
	_, _ = tr.parseMetricScriptExpr("(doc['qty'].value + params.k) * 2 - 'quoted\\'x'", map[string]any{"k": 3}, "qty", "`f__qty`", nil, 0)
	_, _ = tr.parseMetricScriptExpr("(bad_expr", nil, "qty", "", nil, 0)
	_, _ = tr.parseSafeThresholdExpr("", nil, 2, nil, 17)
	_, _ = tr.parseSafeThresholdExpr("(params.a + 1) * 2 - (params.b / 1)", map[string]any{"a": 2, "b": 4}, 3, nil, 0)
	_, _ = tr.parseSafeThresholdExpr("(bad +", nil, 1, nil, 0)

	// 2. transpiler.go: compileTermPredicate & compileTermsPredicateWithCI edge branches
	_ = tr.compileTermPredicate("_ignored", "msg", false, nil)
	_ = tr.compileTermPredicate("_ignored", nil, false, nil)
	_ = tr.compileTermPredicate("msg_sayt._2gram", nil, false, nil)
	_ = tr.compileTermPredicate("msg_sayt._index_prefix", "hel", false, nil)
	_ = tr.compileTermPredicate("msg_sayt", "hello", false, nil)
	_ = tr.compileTermPredicate("msg_sayt", nil, false, nil)
	_ = tr.compileTermPredicate("vec", 0.5, false, nil)
	_ = tr.compileTermPredicate("qty", true, false, nil)
	_ = tr.compileTermPredicate("dt", "1970-01-01T00:00:00Z", false, nil)
	_ = tr.compileTermPredicate("flat.subkey", "val", false, nil)

	_ = tr.compileTermsPredicateWithCI("tag", []any{"only_one"}, false, nil)
	_ = tr.compileTermsPredicateWithCI("am.min", []any{1.0, 2.0}, false, nil)
	_ = tr.compileTermsPredicateWithCI("tag", []any{nil}, false, nil)
	_ = tr.compileTermsPredicateWithCI("tag", []any{"a", nil}, false, nil)
	_ = tr.compileTermsPredicateWithCI("qty", []any{nil}, false, nil)
	_ = tr.compileTermsPredicateWithCI("qty", []any{int64(1), nil}, false, nil)

	// 3. round63_transpiler.go: compileNestedKNNQueryR63 via SearchRequest + bool/boost/filter/must_not
	nestedKNNReq := `{
		"query": {
			"nested": {
				"path": "items",
				"boost": 1.5,
				"query": {
					"bool": {
						"boost": 1.2,
						"filter": [{"term": {"tag": "root_ok"}}],
						"must": [{"knn": {"field": "items.ivec", "query_vector": [0.1, 0.2], "k": 3, "num_candidates": 6, "boost": 2.0}}],
						"must_not": [{"term": {"items.sub": "skip"}}]
					}
				}
			}
		}
	}`
	var reqNK esast.SearchRequest
	if err := json.Unmarshal([]byte(nestedKNNReq), &reqNK); err != nil {
		t.Fatalf("unmarshal nestedKNNReq: %v", err)
	}
	_, _ = tr.BuildSearchPlan(&reqNK)
	_, _ = tr.compileNestedKNNQueryR63(nil, true)

	// 4. round61_transpiler.go: compileKNNRound61 with bit vector + EvaluateIntervalsRuleWithAnalysis edges
	var reqBitKNN esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"knn":{"field":"bvec","query_vector":[1,0,1,0,1,0,1,0],"k":2,"num_candidates":4,"similarity":0.5}}`), &reqBitKNN)
	_, _ = tr.BuildSearchPlan(&reqBitKNN)

	docLookup := func(field string) ([]string, string) {
		if field == "alt" {
			return []string{"speedy quick fox"}, "syn_analyzer"
		}
		return []string{"big speedy running foxes"}, "english"
	}
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("msg", nil, nil, newR70AnalysisConfig(), analysis.Options{}, nil)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("msg", &esast.IntervalsRule{
		AllOf: &esast.IntervalsAllOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "big", UseField: "alt"}},
				{Prefix: &esast.IntervalsPrefix{Prefix: "sp", UseField: "alt"}},
				{Wildcard: &esast.IntervalsWildcard{Pattern: "q*", UseField: "alt"}},
				{Fuzzy: &esast.IntervalsFuzzy{Term: "quik", UseField: "alt", Transpositions: boolPtrTR70(false)}},
			},
			Filter: &esast.IntervalsFilter{
				NotContaining:  &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "missing"}},
				NotContainedBy: &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "missing"}},
			},
		},
	}, docLookup, newR70AnalysisConfig(), analysis.Options{}, nil)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("msg", &esast.IntervalsRule{
		AnyOf: &esast.IntervalsAnyOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "fox"}},
				{AllOf: &esast.IntervalsAllOf{}},
			},
		},
	}, docLookup, newR70AnalysisConfig(), analysis.Options{}, nil)
}

func TestRound70Cov_Wave6_CompositeScripts_RangeLambda_And_BoolPrefix(t *testing.T) {
	t.Parallel()
	cfg := newR70AnalysisConfig()
	cfg.AnalyzerDefs["custom_std"] = map[string]any{
		"type":      "custom",
		"tokenizer": "standard",
		"filter":    []any{"lowercase"},
	}
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg_cust": {Type: "text", Analyzer: "custom_std"},
			"msg_ws":   {Type: "text", Analyzer: "whitespace"},
			"msg_sayt": {Type: "search_as_you_type", Analyzer: "standard"},
			"tag":      {Type: "keyword", Normalizer: "lowercase"},
			"qty":      {Type: "integer"},
			"u64":      {Type: "unsigned_long"},
			"dt":       {Type: "date"},
			"created":  {Type: "date"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"nqty": {Type: "integer"},
					"nu64": {Type: "unsigned_long"},
					"ntag": {Type: "keyword", Normalizer: "lowercase"},
					"ndt":  {Type: "date"},
				},
			},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_w6", spec)
	sc.AutoPartitionColumn = "dt"
	sc.AutoPartitionInterval = "day"
	tr := NewTranspiler(sc, TranspilerOptions{AnalysisConfig: cfg})

	// 1. round62_transpiler.go: compileMatchBoolPrefixRound62Opts non-synonym custom analyzer, whitespace, exact keyword without fuzziness, SAYT _2gram/_3gram/_4gram
	for _, raw := range []string{
		`{"query":{"match_bool_prefix":{"msg_cust":{"query":"Hello World"}}}}`,
		`{"query":{"match_bool_prefix":{"msg_ws":{"query":"Hello World"}}}}`,
		`{"query":{"match_bool_prefix":{"tag":{"query":"Hello World"}}}}`,
		`{"query":{"match_bool_prefix":{"msg_sayt._2gram":{"query":"Hello World Foo"}}}}`,
		`{"query":{"match_bool_prefix":{"msg_sayt._3gram":{"query":"Hi"}}}}`,
		`{"query":{"match_bool_prefix":{"msg_sayt._4gram":{"query":"A B C D E"}}}}`,
		`{"query":{"match_bool_prefix":{"msg_cust":{"query":"OnlyStop","analyzer":"missing_custom_bad"}}}}`,
	} {
		var req esast.SearchRequest
		_ = json.Unmarshal([]byte(raw), &req)
		_, _ = tr.BuildSearchPlan(&req)
	}

	// 2. transpiler.go: composite with script-only sources (effField==""), nested top_metrics, nested range with script+missing, unmapped/lowercase/lambda range
	aggReqJSON := `{
		"size": 0,
		"aggs": {
			"comp": {
				"composite": {
					"sources": [
						{"t_script": {"terms": {"script": {"source": "doc['tag'].value"}}}},
						{"dh_script": {"date_histogram": {"calendar_interval": "day", "script": {"source": "doc['created'].value"}, "missing": "2025-01-01T00:00:00Z"}}}
					]
				}
			},
			"items_nested": {
				"nested": {"path": "items"},
				"aggs": {
					"tm": {"top_metrics": {"metrics": [{"field": "items.nqty"}], "sort": [{"items.nqty": "desc"}], "size": 3}},
					"r_script": {"range": {"script": {"source": "doc['items.nqty'].value + 1"}, "missing": 0, "ranges": [{"from": 0, "to": 10}]}},
					"r_field": {"range": {"field": "items.nqty", "ranges": [{"from": 1, "to": 5}]}}
				}
			}
		}
	}`
	var reqAgg esast.SearchRequest
	_ = json.Unmarshal([]byte(aggReqJSON), &reqAgg)
	_, _ = tr.BuildSearchPlan(&reqAgg)

	// 3. Direct compileRangeSingleField edge branches: lambda ctx, lowercase normalizer, json.Number uint64, unmapped date+tz, invalid auto-partition literal
	nctxLambda := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: true}
	_ = tr.compileRangeSingleField("items.nqty", esast.RangeCond{GT: 1, LT: 10}, nctxLambda)
	_ = tr.compileRangeSingleField("items.nu64", esast.RangeCond{GT: uint64(1), LT: uint64(10)}, nctxLambda)
	_ = tr.compileRangeSingleField("items.ntag", esast.RangeCond{GT: "A", LT: "Z"}, nctxLambda)
	_ = tr.compileRangeSingleField("tag", esast.RangeCond{GT: "Abc", LT: "Xyz"}, nil)
	_ = tr.compileRangeSingleField("u64", esast.RangeCond{GT: json.Number("18446744073709551615"), LT: json.Number("10")}, nil)
	_ = tr.compileRangeSingleField("unmapped_f", esast.RangeCond{GTE: "2025-01-01", LTE: "2025-01-02||/d", Format: "yyyy-MM-dd", TimeZone: "+02:00"}, nil)
	_ = tr.compileRangeSingleField("dt", esast.RangeCond{GT: "bad-date"}, nil)
	_ = tr.compileRangeSingleField("dt", esast.RangeCond{GTE: "bad-date"}, nil)
	_ = tr.compileRangeSingleField("dt", esast.RangeCond{LT: "bad-date"}, nil)
	_ = tr.compileRangeSingleField("dt", esast.RangeCond{LTE: "bad-date"}, nil)
	_ = tr.compileRangeSingleField("dt", esast.RangeCond{GT: 1700000000, LT: 1700001000}, nil)
}

func TestRound70Cov_Wave7_Doris4Search_And_NestedScriptAggs(t *testing.T) {
	t.Parallel()
	cfg := newR70AnalysisConfig()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg":    {Type: "text", Analyzer: "standard"},
			"msg_ws": {Type: "text", Analyzer: "whitespace"},
			"tag":    {Type: "keyword", IgnoreAbove: 5},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"val": {Type: "double"},
					"kw":  {Type: "keyword"},
				},
			},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_w7", spec)

	// 1. lucene.go: UseDoris4SearchFunc rewrites, wildcard default_field/fields="*", whitespace analyzer, IgnoreAbove rewrite skip
	trD4 := NewTranspiler(sc, TranspilerOptions{
		AnalysisConfig:      cfg,
		UseDoris4SearchFunc: true,
	})
	for _, raw := range []string{
		`{"query":{"query_string":{"query":"hello AND world","fields":["*"],"default_operator":"AND"}}}`,
		`{"query":{"query_string":{"query":"*","fields":["*"]}}}`,
		`{"query":{"query_string":{"query":"fast","default_field":"*"}}}`,
		`{"query":{"query_string":{"query":"hello world","default_field":"msg_ws","analyzer":"whitespace"}}}`,
		`{"query":{"query_string":{"query":"tag:toolongkeyword","fields":["tag^2","msg"]}}}`,
		`{"query":{"query_string":{"query":"((hello))","fields":["msg^2"]}}}`,
		`{"query":{"query_string":{"query":"   ","default_field":"*"}}}`,
	} {
		var req esast.SearchRequest
		_ = json.Unmarshal([]byte(raw), &req)
		_, _ = trD4.BuildSearchPlan(&req)
	}
	_, _ = trD4.rewriteDoris4SearchQueryDepth("fast", esast.MaxQueryStringDepth+1)
	_ = hasOnlyFieldedDoris4ClausesDepth("msg:a", esast.MaxQueryStringDepth+1)
	_ = hasOnlyFieldedDoris4ClausesDepth("(msg:a)", 0)
	_ = hasLeadingLuceneWildcardDepth("*a", allSimpleQueryFlags(), esast.MaxQueryStringDepth+1)

	// Also test nil Schema guard in isDoris4SearchableField & depth guard in canEmitMultiFieldDoris4SearchDisjunctionDepth
	trNil := NewTranspiler(nil, TranspilerOptions{UseDoris4SearchFunc: true})
	_ = trNil.isDoris4SearchableField("msg")
	_ = canEmitMultiFieldDoris4SearchDisjunctionDepth("(msg)", "AND", esast.MaxQueryStringDepth+1)
	_ = canEmitMultiFieldDoris4SearchDisjunctionDepth("(a b)", "AND", 0)

	// 2. transpiler.go: appendAggBranches nested metric sub-aggs WITHOUT field (script-only + missing) + percentiles clamping
	tr := NewTranspiler(sc, TranspilerOptions{AnalysisConfig: cfg})
	nestedScriptAggJSON := `{
		"size": 0,
		"aggs": {
			"nested_metrics": {
				"nested": {"path": "items"},
				"aggs": {
					"s_sum":   {"sum": {"script": {"source": "doc['items.val'].value * 2"}, "missing": 0}},
					"s_stats": {"stats": {"script": {"source": "doc['items.val'].value + 1"}, "missing": 1}},
					"s_pct":   {"percentiles": {"script": {"source": "doc['items.val'].value"}, "percents": [5, 50, 95], "missing": 0}},
					"s_pr":    {"percentile_ranks": {"script": {"source": "doc['items.val'].value"}, "values": [1, 10], "missing": 0}},
					"s_box":   {"boxplot": {"script": {"source": "doc['items.val'].value"}, "missing": 0}},
					"s_ss":    {"string_stats": {"script": {"source": "doc['items.kw'].value"}, "missing": "none"}},
					"s_card":  {"cardinality": {"script": {"source": "doc['items.kw'].value"}, "missing": "none"}}
				}
			}
		}
	}`
	var reqNA esast.SearchRequest
	if err := json.Unmarshal([]byte(nestedScriptAggJSON), &reqNA); err != nil {
		t.Fatalf("unmarshal nestedScriptAggJSON: %v", err)
	}
	_, _ = tr.BuildSearchPlan(&reqNA)
}

func TestRound70Cov_Wave8_Round60_Round63_Helpers(t *testing.T) {
	t.Parallel()
	// 1. round60_transpiler.go: TypedAggKeyPrefix, FormatESDateWithNamedOrJavaPattern, newHDRDoubleHistogram, validateCollapseRequest
	_ = TypedAggKeyPrefix(&esast.AggSpec{TimeSeries: &esast.TimeSeriesAggSpec{}}, nil)
	_ = TypedAggKeyPrefix(&esast.AggSpec{Children: &esast.ChildrenAggSpec{Type: "c"}}, nil)
	_ = TypedAggKeyPrefix(&esast.AggSpec{Parent: &esast.ParentAggSpec{Type: "p"}}, nil)

	sundayMs := time.Date(2025, 1, 5, 12, 0, 0, 0, time.UTC).UnixMilli()
	_ = FormatESDateWithNamedOrJavaPattern(sundayMs, 0, "e c XXXXX", time.UTC)
	_ = FormatESDateWithNamedOrJavaPattern(sundayMs, 0, "XXXXX", time.FixedZone("IST", 5*3600+30*60))

	_, _ = newHDRDoubleHistogram(1, []float64{math.NaN(), 0.25, 0.75})

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tag": {Type: "keyword"},
			"qty": {Type: "integer"},
			"msg": {Type: "text"},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_w8", spec)
	tr := NewTranspiler(sc, TranspilerOptions{})
	var reqCollapse esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"collapse":{"field":"tag"},"sort":[{"qty":"asc"}]}`), &reqCollapse)
	_ = tr.validateCollapseRequest(&reqCollapse)

	// 2. round63_transpiler.go: TranslateBase64URLOrderR63, BuildIPv6PrefixMaskWhereSQL, hasTopLevelOrderByInUnionBranchR64, lookupRawFieldPropertyR63, resolveBM25FieldParamsR63, recordBM25RequirementR66, lookupBM25FieldStatsR66
	_ = TranslateBase64URLOrderR63("AZaz09-_!=")
	_, _ = BuildIPv6PrefixMaskWhereSQL("`f__ip`", "10.0.0.0/24")
	_, _ = BuildIPv6PrefixMaskWhereSQL("`f__ip`", "2001:db8::/32")
	_, _ = BuildIPv6PrefixMaskWhereSQL("`f__ip`", "bad-cidr")
	_ = hasTopLevelOrderByInUnionBranchR64("   ")
	_, _ = tr.lookupRawFieldPropertyR63("   ")
	_, _, _ = tr.resolveBM25FieldParamsR63("_tsid", schema.FieldBinding{ESFieldPath: "_tsid"})
	_, _, _ = tr.resolveBM25FieldParamsR63("_field_names", schema.FieldBinding{ESFieldPath: "_field_names"})
	tr.recordBM25RequirementR66("msg", "`f__msg`", false, nil)
	_ = tr.lookupBM25FieldStatsR66("", "msg", "msg")

	// 3. transpiler.go: extended_stats with script+missing inside nested agg
	var reqExt esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"size":0,"aggs":{"nested_ext":{"nested":{"path":"tag"},"aggs":{"es":{"extended_stats":{"script":{"source":"1"},"missing":0}}}}}}`), &reqExt)
	_, _ = tr.BuildSearchPlan(&reqExt)
}

func TestRound70Cov_Wave9_Round61_Round63_BoostAndHash(t *testing.T) {
	t.Parallel()
	// 1. round61_transpiler.go: LuceneMurmurHash3X8632 tail cases, PassesESVectorSimilarity bit metric, ParseCollectedFloatValues, ComputeESBoxplotWithVersion
	_ = LuceneMurmurHash3X8632([]byte{1, 2, 3}, 0)
	_ = LuceneMurmurHash3X8632([]byte{1, 2}, 0)
	_ = LuceneMurmurHash3X8632([]byte{1}, 0)
	_ = PassesESVectorSimilarity([]float64{1, 0, 1, 0}, []float64{1, 0, 1, 0}, "", "bit", 0.5)
	_, _, _ = ParseCollectedFloatValues("1.5, , 2.5")
	_ = ComputeESBoxplotWithVersion([]float64{1, 2, 3, 4, 5}, 100, true)

	// 2. round63_transpiler.go: buildBM25ClauseWithStatsR66 boost==0 & short pattern
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg": {Type: "text"},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_w9", spec)
	tr := NewTranspiler(sc, TranspilerOptions{})
	_ = tr.buildBM25ClauseWithStatsR66("msg", "msg", "`f__msg`", "", false, 1.2, 0.75, 0.0, "TRUE")
}

func TestRound70Cov_Wave10_HDR_Collapse_DatePatterns(t *testing.T) {
	t.Parallel()
	if h, err := newHDRDoubleHistogram(1, []float64{0.0, 1e200}); err == nil && h != nil {
		_ = h.bucketShift(0)
		_ = h.percentileAtOrBelow(1e200)
	}
	sunUTC := time.Date(2025, 1, 5, 12, 0, 0, 0, time.UTC).UnixMilli()
	_ = FormatESDateWithNamedOrJavaPattern(sunUTC, 0, "ccccc XXXXX", time.UTC)
	_ = FormatESDateWithNamedOrJavaPattern(sunUTC, 0, "XXXXX", time.FixedZone("IST", 5*3600+30*60))

	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tag": {Type: "keyword"},
			"qty": {Type: "integer"},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_w10", spec)
	tr := NewTranspiler(sc, TranspilerOptions{})
	var reqCollapse esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"collapse":{"field":"tag","inner_hits":{"name":"ih"}},"sort":[{"tag":"asc"},{"qty":"asc"}]}`), &reqCollapse)
	_ = tr.validateCollapseRequest(&reqCollapse)
}

func TestRound70Cov_Wave11_BM25_Round63(t *testing.T) {
	t.Parallel()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg": {Type: "text"},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r70_w11", spec)
	tr := NewTranspiler(sc, TranspilerOptions{
		CorpusBM25Stats: map[string]*BM25FieldTermStats{
			"msg": {
				TotalDocs:   10,
				AvgDL:       0,
				TermDocFreq: map[string]int64{"fast": 50},
			},
		},
	})
	_ = tr.buildBM25ClauseWithStatsR66("msg", "msg", "`f__msg`", "fast", false, 1.2, 0.75, 1.0, "TRUE")
	_ = tr.buildBM25ClauseWithStatsR66("msg", "msg", "`f__msg`", "", false, 1.2, 0.75, 1.0, "TRUE")
	_ = buildBM25ClauseFromColAndPatternR63("`f__msg`", "", false, 1.2, 0.75, 1.0, "TRUE")
	tr.recordBM25RequirementR66("msg", "`f__msg`", false, []string{"  ", ""})
	_ = tr.lookupBM25FieldStatsR66("col", "res", "")
	_, _, _ = tr.resolveBM25FieldParamsR63("_id", schema.FieldBinding{ESFieldPath: "_id"})
}

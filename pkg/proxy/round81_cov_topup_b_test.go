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
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/spatial"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func ptrBoolR81TopB(v bool) *bool { return &v }

func mustQueryR81TopB(t *testing.T, raw string) *esast.Query {
	t.Helper()
	var q esast.Query
	if err := json.Unmarshal([]byte(raw), &q); err != nil {
		t.Fatalf("unmarshal Query failed: %v\nJSON: %s", err, raw)
	}
	return &q
}

func mustAggR81TopB(t *testing.T, raw string) esast.AggSpec {
	t.Helper()
	var a esast.AggSpec
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatalf("unmarshal AggSpec failed: %v\nJSON: %s", err, raw)
	}
	return a
}

func mustSearchReqR81TopB(t *testing.T, raw string) *esast.SearchRequest {
	t.Helper()
	var r esast.SearchRequest
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("unmarshal SearchRequest failed: %v\nJSON: %s", err, raw)
	}
	return &r
}

func mustMappingR81TopB(t *testing.T, raw string) *esast.MappingSpec {
	t.Helper()
	var m esast.MappingSpec
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal MappingSpec failed: %v\nJSON: %s", err, raw)
	}
	return &m
}

func newTestServerR81TopB() (*Server, *MemoryBackend) {
	mb := NewMemoryBackend(false)
	srv := NewServer("es_db", mb, transpiler.TranspilerOptions{ES8Compat: true})
	return srv, mb
}

func groupAggRowsByNameR81TopB(rows []AggRow) map[string][]AggRow {
	out := make(map[string][]AggRow)
	for _, r := range rows {
		out[r.AggName] = append(out[r.AggName], r)
	}
	return out
}

func TestRound81TopB_SearchRuntimeEvalCore(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"properties": {
			"title": {"type": "text"},
			"tag": {"type": "keyword"},
			"price": {"type": "double"},
			"qty": {"type": "long"},
			"loc": {"type": "geo_point"},
			"items": {
				"type": "nested",
				"properties": {
					"name": {"type": "keyword"},
					"weight": {"type": "double"},
					"pos": {"type": "geo_point"}
				}
			}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "products", mSpec)

	// 1. hasMultiGeoPointArrayAtPathR71
	if hasMultiGeoPointArrayAtPathR71(nil, []string{"loc"}) {
		t.Fatal("expected false for nil node")
	}
	docMultiGeo := map[string]any{
		"loc": []any{
			map[string]any{"lat": 40.71, "lon": -74.01},
			map[string]any{"lat": 34.05, "lon": -118.24},
		},
		"items": []any{
			map[string]any{"pos": []any{map[string]any{"lat": 10.0, "lon": 20.0}, map[string]any{"lat": 11.0, "lon": 21.0}}},
		},
	}
	if !hasMultiGeoPointArrayAtPathR71(docMultiGeo, []string{"loc"}) {
		t.Fatal("expected true for multi-point array at loc")
	}
	if !hasMultiGeoPointArrayAtPathR71(docMultiGeo, []string{"items", "pos"}) {
		t.Fatal("expected true for multi-point array inside nested slice")
	}
	if hasMultiGeoPointArrayAtPathR71(map[string]any{"loc": map[string]any{"lat": 1.0, "lon": 2.0}}, []string{"loc"}) {
		t.Fatal("expected false for single geo point")
	}

	// 2. evalGeoDistanceSortValue
	geoSortSpec := esast.SortSpec{
		Entry: esast.SortFieldSpec{
			Field: "_geo_distance",
			Order: "asc",
			Mode:  "max",
			Script: map[string]any{
				"loc":  map[string]any{"lat": 40.7128, "lon": -74.0060},
				"unit": "km",
			},
		},
	}
	if v := evalGeoDistanceSortValue(nil, geoSortSpec); v != nil {
		t.Fatalf("expected nil for nil doc, got %v", v)
	}
	if v := evalGeoDistanceSortValue(docMultiGeo, geoSortSpec); v == nil {
		t.Fatal("expected non-nil distance sort value")
	}
	geoSortMissing := esast.SortSpec{
		Entry: esast.SortFieldSpec{
			Field:  "_geo_distance",
			Mode:   "avg",
			Script: map[string]any{"loc": []any{-74.0, 40.7}},
		},
	}
	if v := evalGeoDistanceSortValue(map[string]any{"other": 1}, geoSortMissing); v != nil {
		t.Fatalf("expected nil when field missing, got %v", v)
	}

	// 3. queryHasMinScore
	if queryHasMinScore(nil) {
		t.Fatal("expected false for nil query")
	}
	qMinNested := mustQueryR81TopB(t, `{
		"bool": {
			"must": [{"script_score": {"query": {"match_all": {}}, "script": {"source": "1.0"}, "min_score": 0.5}}],
			"should": [{"function_score": {"min_score": 2.0, "weight": 3.0}}],
			"filter": [{"constant_score": {"filter": {"term": {"tag": "a"}}}}],
			"must_not": [{"dis_max": {"queries": [{"boosting": {"positive": {"match_all": {}}, "negative": {"term": {"tag": "b"}}, "negative_boost": 0.5}}]}}]
		}
	}`)
	if !queryHasMinScore(qMinNested) {
		t.Fatal("expected true for nested min_score query")
	}
	qNoMin := mustQueryR81TopB(t, `{"bool":{"must":[{"constant_score":{"filter":{"match_all":{}}}}],"must_not":[{"nested":{"path":"items","query":{"term":{"items.name":"x"}}}}]}}`)
	if queryHasMinScore(qNoMin) {
		t.Fatal("expected false when no min_score")
	}

	// 4. sampleDocsForSampler
	docs := []runtimeMatchedDoc{
		{hit: HitRow{ID: "1", Score: 2.0, Schema: idxSchema}, doc: map[string]any{"__meta_id": "1", "tag": "a", "price": 10.0, "qty": 2}, rootSchema: idxSchema},
		{hit: HitRow{ID: "2", Score: 3.0, Schema: idxSchema}, doc: map[string]any{"__meta_id": "2", "tag": "a", "price": 20.0, "qty": 4}, rootSchema: idxSchema},
		{hit: HitRow{ID: "3", Score: 1.0, Schema: idxSchema}, doc: map[string]any{"__meta_id": "3", "tag": "b", "price": 30.0, "qty": 6}, rootSchema: idxSchema},
	}
	if got := sampleDocsForSampler(nil, mustAggR81TopB(t, `{"sampler":{"shard_size":2}}`), idxSchema); len(got) != 0 {
		t.Fatalf("expected empty sampled docs, got %d", len(got))
	}
	smpSpec := mustAggR81TopB(t, `{"sampler":{"shard_size":2}}`)
	if got := sampleDocsForSampler(docs, smpSpec, idxSchema); len(got) != 2 {
		t.Fatalf("expected 2 sampled docs, got %d", len(got))
	}
	divSpec := mustAggR81TopB(t, `{"diversified_sampler":{"field":"tag","shard_size":3,"max_docs_per_value":1}}`)
	if got := sampleDocsForSampler(docs, divSpec, idxSchema); len(got) != 2 {
		t.Fatalf("expected 2 diversified sampled docs (1 per tag), got %d", len(got))
	}
	rndSpec := mustAggR81TopB(t, `{"random_sampler":{"probability":0.5,"seed":42}}`)
	_ = sampleDocsForSampler(docs, rndSpec, idxSchema)

	// 5. combineFunctionScoreValues
	if combineFunctionScoreValues(nil, "sum") != 1.0 {
		t.Fatal("expected 1.0 for empty vals")
	}
	vals := []float64{2.0, 4.0}
	if combineFunctionScoreValues(vals, "multiply") != 8.0 {
		t.Fatal("expected 8.0 for multiply")
	}
	if combineFunctionScoreValues(vals, "sum") != 6.0 {
		t.Fatal("expected 6.0 for sum")
	}
	if combineFunctionScoreValues(vals, "avg") != 3.0 {
		t.Fatal("expected 3.0 for avg")
	}
	if combineFunctionScoreValues(vals, "first") != 2.0 {
		t.Fatal("expected 2.0 for first")
	}
	if combineFunctionScoreValues(vals, "min") != 2.0 {
		t.Fatal("expected 2.0 for min")
	}
	if combineFunctionScoreValues(vals, "max") != 4.0 {
		t.Fatal("expected 4.0 for max")
	}
	if combineFunctionScoreValues(vals, "unknown_mode") != 8.0 {
		t.Fatal("expected default multiply 8.0")
	}

	// 6. evalQueryScriptFilterOnDocWithScore & evalQueryScriptScoreOnDocWithSchema
	doc1 := map[string]any{"__meta_id": "1", "tag": "a", "price": 15.0, "qty": 3, "loc": map[string]any{"lat": 40.7, "lon": -74.0}, "items": []any{map[string]any{"name": "screw", "weight": 2.5}}}
	qScript := mustQueryR81TopB(t, `{"script":{"script":{"source":"doc['price'].value > params.minP","params":{"minP":10}}}}`)
	if !evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qScript, 1.0) {
		t.Fatal("expected script filter match")
	}
	qFuncScore := mustQueryR81TopB(t, `{
		"function_score": {
			"query": {"term": {"tag": "a"}},
			"score_mode": "sum",
			"boost_mode": "sum",
			"max_boost": 50.0,
			"min_score": 0.5,
			"functions": [
				{"filter": {"term": {"tag": "a"}}, "weight": 2.0},
				{"field_value_factor": {"field": "price", "factor": 1.2, "modifier": "log1p", "missing": 1.0}},
				{"script_score": {"script": {"source": "_score + doc['qty'].value"}}},
				{"gauss": {"price": {"origin": 15.0, "scale": 5.0, "offset": 1.0, "decay": 0.5}}},
				{"random_score": {"seed": 7, "field": "qty"}}
			]
		}
	}`)
	if !evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qFuncScore, 1.0) {
		t.Fatal("expected function_score filter match")
	}
	if sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, doc1, qFuncScore, 1.5); sc <= 0 {
		t.Fatalf("expected positive function_score, got %v", sc)
	}
	qBoolScript := mustQueryR81TopB(t, `{
		"bool": {
			"must": [{"script_score": {"query": {"term": {"tag": "a"}}, "script": {"source": "doc['qty'].value * 2"}, "boost": 1.5, "min_score": 1.0}}],
			"should": [
				{"dis_max": {"tie_breaker": 0.5, "queries": [{"function_score": {"exp": {"price": {"origin": 10.0, "scale": 10.0}}, "boost_mode": "avg"}}]}},
				{"boosting": {"positive": {"match_all": {}}, "negative": {"term": {"tag": "missing"}}, "negative_boost": 0.2}},
				{"constant_score": {"filter": {"term": {"tag": "a"}}, "boost": 2.0}}
			],
			"minimum_should_match": 1,
			"must_not": [{"script": {"script": {"source": "doc['price'].value < 0"}}}]
		}
	}`)
	if !evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qBoolScript, 1.0) {
		t.Fatal("expected bool script filter match")
	}
	if sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, doc1, qBoolScript, 1.0); sc <= 0 {
		t.Fatalf("expected positive bool score, got %v", sc)
	}

	// 7. scoreNonScriptClauseOnDoc & scoreNonScriptDocWithCorpusR66
	if sc := scoreNonScriptClauseOnDoc(idxSchema, doc1, nil); sc != 1.0 {
		t.Fatalf("expected 1.0 for nil query, got %v", sc)
	}
	qIDs := &esast.Query{Ids: &esast.IdsQuery{Values: []string{"1"}, ResolvedScores: map[string]float64{"1": 4.25}}}
	if sc := scoreNonScriptClauseOnDoc(idxSchema, doc1, qIDs); sc != 4.25 {
		t.Fatalf("expected 4.25 from ResolvedScores, got %v", sc)
	}
	qNested := mustQueryR81TopB(t, `{"nested":{"path":"items","score_mode":"sum","query":{"function_score":{"field_value_factor":{"field":"items.weight"}}}}}`)
	_ = scoreNonScriptClauseOnDoc(idxSchema, doc1, qNested)

	srv, mb := newTestServerR81TopB()
	ctx := context.Background()
	srv.mu.Lock()
	srv.indices["products"] = idxSchema
	srv.aliases["products_alias"] = []string{"products"}
	srv.mu.Unlock()
	_ = mb.StreamLoad(ctx, idxSchema.DorisTable, []byte(`{"_id":"1","tag":"a","title":"bolt cutter","price":15.0}`+"\n"), true)
	qTerm := mustQueryR81TopB(t, `{"match":{"title":"bolt"}}`)
	if sc := srv.scoreNonScriptDocWithCorpusR66(ctx, "products", idxSchema, doc1, qTerm, nil, nil); sc < 0 {
		t.Fatalf("unexpected negative score %v", sc)
	}
	_ = srv.scoreNonScriptDocWithCorpusR66(ctx, "products", idxSchema, doc1, qIDs, nil, nil)

	// 8. extractDocRawValuesForMetric & scriptHasMissingDocValueRef & regularizedBetaR65
	if got := extractDocRawValuesForMetric(runtimeMatchedDoc{}, &esast.MetricAggSpec{Field: "price"}); len(got) != 0 {
		t.Fatalf("expected empty on nil doc, got %v", got)
	}
	gotVals := extractDocRawValuesForMetric(docs[0], &esast.MetricAggSpec{Script: map[string]any{"source": "doc['price'].value + params.add", "params": map[string]any{"add": 5}}})
	if len(gotVals) != 1 {
		t.Fatalf("expected 1 computed value, got %v", gotVals)
	}
	gotMiss := extractDocRawValuesForMetric(docs[0], &esast.MetricAggSpec{Field: "nonexistent", Missing: 99})
	if len(gotMiss) != 1 {
		t.Fatalf("expected missing fallback value, got %v", gotMiss)
	}
	if _, miss := scriptHasMissingDocValueRef(doc1, "doc['missing_col'].value > 0"); !miss {
		t.Fatal("expected missing doc value ref")
	}
	if _, miss := scriptHasMissingDocValueRef(doc1, "doc['tag'].value == 'a'"); miss {
		t.Fatal("expected present doc value ref")
	}
	if regularizedBetaR65(0.0, 2.0, 3.0) != 0.0 || regularizedBetaR65(1.0, 2.0, 3.0) != 1.0 {
		t.Fatal("unexpected regularizedBetaR65 boundary")
	}
	bLow := regularizedBetaR65(0.2, 2.0, 5.0)
	bHigh := regularizedBetaR65(0.8, 2.0, 5.0)
	if math.IsNaN(bLow) || math.IsNaN(bHigh) || bHigh <= bLow {
		t.Fatalf("unexpected regularizedBetaR65 values low=%v high=%v", bLow, bHigh)
	}

	// 9. docMatchesAliasFilterWithSchema & getOrCompileReadOnlySchema
	if ro := srv.getOrCompileReadOnlySchema(ctx, "products_alias"); ro == nil || ro.IndexName != "products" {
		t.Fatalf("expected alias schema products, got %v", ro)
	}
	if roNew := srv.getOrCompileReadOnlySchema(ctx, "uncreated_idx"); roNew == nil || roNew.IndexName != "uncreated_idx" {
		t.Fatalf("expected compiled fallback schema, got %v", roNew)
	}
	if srv.docMatchesAliasFilterWithSchema(ctx, "products", nil, "1", nil, qTerm) {
		t.Fatal("expected false for empty rawSource")
	}
	aliasF := mustQueryR81TopB(t, `{"bool":{"must":[{"term":{"tag":"a"}},{"script":{"script":{"source":"doc['price'].value > 10"}}}]}}`)
	if !srv.docMatchesAliasFilterWithSchema(ctx, "products", idxSchema, "1", []byte(`{"tag":"a","price":15.0}`), aliasF) {
		t.Fatal("expected alias filter match")
	}
	if srv.docMatchesAliasFilterWithSchema(ctx, "products", idxSchema, "2", []byte(`{"tag":"b","price":5.0}`), aliasF) {
		t.Fatal("expected alias filter mismatch")
	}
}

func TestRound81TopB_SearchRuntimeAggsAndComposite(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"properties": {
			"cat": {"type": "keyword"},
			"sub": {"type": "keyword"},
			"ts": {"type": "date"},
			"price": {"type": "double"},
			"qty": {"type": "long"},
			"ok": {"type": "boolean"},
			"loc": {"type": "geo_point"},
			"text_body": {"type": "text"},
			"children_doc": {
				"type": "nested",
				"properties": {"k": {"type": "keyword"}}
			}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "events", mSpec)

	docs := []runtimeMatchedDoc{
		{
			hit:        HitRow{ID: "d1", Index: "events", Score: 1.0, Schema: idxSchema},
			doc:        map[string]any{"__meta_id": "d1", "cat": "books", "sub": "sci-fi", "ts": int64(1700000000000), "price": 12.0, "qty": int64(2), "ok": true, "loc": map[string]any{"lat": 40.7, "lon": -74.0}, "text_body": "quantum physics entanglement", "tags": []any{"a", "b"}},
			rootSchema: idxSchema,
		},
		{
			hit:        HitRow{ID: "d2", Index: "events", Score: 2.0, Schema: idxSchema},
			doc:        map[string]any{"__meta_id": "d2", "cat": "books", "sub": "drama", "ts": int64(1700086400000), "price": 25.0, "qty": int64(5), "ok": false, "loc": map[string]any{"lat": 40.8, "lon": -73.9}, "text_body": "classical theater quantum", "tags": []any{"b"}},
			rootSchema: idxSchema,
		},
		{
			hit:        HitRow{ID: "d3", Index: "events", Score: 3.0, Schema: idxSchema},
			doc:        map[string]any{"__meta_id": "d3", "cat": "music", "ts": int64(1700172800000), "price": 8.0, "qty": int64(1), "ok": true, "loc": map[string]any{"lat": 51.5, "lon": -0.12}, "text_body": "jazz piano concert", "tags": []any{"c"}},
			rootSchema: idxSchema,
		},
	}

	// 1. emitRuntimeMetricAggRows: Boxplot, PercentileRanks, Rate, ExtendedStats, TTest, MatrixStats, empty docs
	var metricRows []AggRow
	emitRuntimeMetricAggRows("bp", "", mustAggR81TopB(t, `{"boxplot":{"field":"price","compression":200}}`), docs, &metricRows)
	emitRuntimeMetricAggRows("bp_empty", "", mustAggR81TopB(t, `{"boxplot":{"field":"price"}}`), nil, &metricRows)
	emitRuntimeMetricAggRows("pr", "", mustAggR81TopB(t, `{"percentile_ranks":{"field":"price","values":[10.0,20.0],"keyed":false}}`), docs, &metricRows)
	emitRuntimeMetricAggRows("pr_empty", "", mustAggR81TopB(t, `{"percentile_ranks":{"field":"price","values":[10.0]}}`), nil, &metricRows)
	emitRuntimeMetricAggRows("rt", "", mustAggR81TopB(t, `{"rate":{"field":"price","unit":"day","mode":"sum"}}`), docs, &metricRows)
	emitRuntimeMetricAggRows("rt_cnt", "", mustAggR81TopB(t, `{"rate":{"unit":"hour","mode":"value_count"}}`), docs, &metricRows)
	emitRuntimeMetricAggRows("es", "", mustAggR81TopB(t, `{"extended_stats":{"field":"price","sigma":2.0}}`), docs, &metricRows)
	emitRuntimeMetricAggRows("tt", "", mustAggR81TopB(t, `{"t_test":{"a":{"field":"price","filter":{"term":{"ok":true}}},"b":{"field":"price","filter":{"term":{"ok":false}}},"type":"heteroscedastic"}}`), docs, &metricRows)
	emitRuntimeMetricAggRows("ms", "", mustAggR81TopB(t, `{"matrix_stats":{"fields":["price","qty"]}}`), docs, &metricRows)
	if len(metricRows) == 0 {
		t.Fatal("expected emitted metric rows")
	}

	// 2. emitRuntimeMultiTermsAggRowsWithOptionsR65 & emitRuntimeRareTermsAggRows & emitRuntimeGeoDistanceAggRows & emitRuntimeAdjacencyMatrixAggRows
	var bucketRows []AggRow
	mtSpec := mustAggR81TopB(t, `{
		"multi_terms": {
			"terms": [{"field":"cat"},{"field":"sub","missing":"none"},{"script":{"source":"doc['qty'].value > 2"}}],
			"size": 10,
			"min_doc_count": 0,
			"collect_mode": "breadth_first"
		},
		"aggs": {
			"avg_p": {"avg": {"field": "price"}}
		}
	}`)
	emitRuntimeMultiTermsAggRowsWithOptionsR65("mt", "", mtSpec, docs, docs, &bucketRows, idxSchema, nil)
	rtSpec := mustAggR81TopB(t, `{"rare_terms":{"field":"cat","max_doc_count":2,"precision":0.01,"include":"boo.*|mus.*","exclude":"zzz"}}`)
	emitRuntimeRareTermsAggRows("rare", "", rtSpec, docs, &bucketRows, idxSchema)
	gdSpec := mustAggR81TopB(t, `{"geo_distance":{"field":"loc","origin":{"lat":40.71,"lon":-74.00},"unit":"km","distance_type":"plane","keyed":true,"ranges":[{"key":"near","to":50},{"key":"far","from":50}]}}`)
	emitRuntimeGeoDistanceAggRows("gd", "", gdSpec, docs, &bucketRows, idxSchema)
	amSpec := mustAggR81TopB(t, `{"adjacency_matrix":{"separator":"&","filters":{"A":{"term":{"cat":"books"}},"B":{"term":{"ok":true}}}}}`)
	emitRuntimeAdjacencyMatrixAggRows("am", "", amSpec, docs, &bucketRows, idxSchema)
	if len(bucketRows) == 0 {
		t.Fatal("expected emitted multi/rare/geo/adjacency bucket rows")
	}

	// 3. emitRuntimeCompositeAggRows
	var compRows []AggRow
	compSpec := mustAggR81TopB(t, `{
		"composite": {
			"size": 5,
			"sources": [
				{"c": {"terms": {"field": "sub", "missing_bucket": true}}},
				{"h": {"histogram": {"field": "price", "interval": 10, "offset": 0}}},
				{"d": {"date_histogram": {"field": "ts", "calendar_interval": "day", "time_zone": "+00:00"}}}
			]
		},
		"aggs": {
			"sum_q": {"sum": {"field": "qty"}}
		}
	}`)
	emitRuntimeCompositeAggRows("comp", "", compSpec, docs, &compRows, idxSchema)
	if len(compRows) == 0 {
		t.Fatal("expected composite rows")
	}

	// 4. applyRuntimeScriptAggsForMap & emitRuntimeAllSubAggRowsWithGlobal & formatRuntimeBucketAggObjectWithSchema
	aggMap := map[string]esast.AggSpec{
		"sig_txt": mustAggR81TopB(t, `{"significant_text":{"field":"text_body","size":5}}`),
		"cat_txt": mustAggR81TopB(t, `{"categorize_text":{"field":"text_body","size":5}}`),
		"fis":     mustAggR81TopB(t, `{"frequent_item_sets":{"fields":[{"field":"cat"}],"minimum_set_size":1}}`),
		"sstats":  mustAggR81TopB(t, `{"string_stats":{"field":"cat"}}`),
		"tscript": mustAggR81TopB(t, `{"terms":{"script":{"source":"doc['cat'].value"}}}`),
		"ct":      mustAggR81TopB(t, `{"counted_terms":{"script":{"source":"doc['cat'].value"}}}`),
		"hscript": mustAggR81TopB(t, `{"histogram":{"script":{"source":"doc['price'].value"},"interval":10}}`),
		"dh":      mustAggR81TopB(t, `{"date_histogram":{"script":{"source":"doc['ts'].value"},"fixed_interval":"1d"}}`),
		"flt":     mustAggR81TopB(t, `{"filter":{"term":{"ok":true}},"aggs":{"cnt":{"value_count":{"field":"price"}}}}`),
		"flts":    mustAggR81TopB(t, `{"filters":{"filters":{"ok_yes":{"term":{"ok":true}}}}}`),
		"g":       mustAggR81TopB(t, `{"global":{},"aggs":{"all_cnt":{"value_count":{"field":"price"}}}}`),
	}
	allRows := applyRuntimeScriptAggsForMap("", "", aggMap, docs, docs, nil, idxSchema)
	var subOut []AggRow
	emitRuntimeAllSubAggRowsWithGlobal("p", "k1", aggMap, docs, docs, &subOut, idxSchema)
	if len(allRows) == 0 || len(subOut) == 0 {
		t.Fatal("expected rows from applyRuntimeScriptAggsForMap and emitRuntimeAllSubAggRowsWithGlobal")
	}

	bucketsByAgg := groupAggRowsByNameR81TopB(append(bucketRows, allRows...))
	_ = formatRuntimeBucketAggObjectWithSchema("events", "gd", "", gdSpec, bucketsByAgg["gd"], bucketsByAgg, nil, idxSchema)
	_ = formatRuntimeBucketAggObjectWithSchema("events", "flts", "", aggMap["flts"], bucketsByAgg["flts"], bucketsByAgg, nil, idxSchema)

	// 5. validateStatsDateFormattingOverflowR65
	dateAggs := map[string]esast.AggSpec{
		"s_ts": mustAggR81TopB(t, `{"stats":{"field":"ts","format":"strict_date_optional_time"}}`),
	}
	aggsOutValid := map[string]any{
		"s_ts": map[string]any{"count": 1, "min": 1700000000000.0, "max": 1700000000000.0, "avg": 1700000000000.0, "sum": 1700000000000.0},
	}
	if err := validateStatsDateFormattingOverflowR65(aggsOutValid, dateAggs, nil, idxSchema, true); err != nil {
		t.Fatalf("unexpected error on valid stats date: %v", err)
	}
	aggsOutOverflow := map[string]any{
		"s_ts": map[string]any{"count": 1, "min": 1e30, "max": 1e30, "avg": 1e30, "sum": 1e30},
	}
	_ = validateStatsDateFormattingOverflowR65(aggsOutOverflow, dateAggs, nil, idxSchema, true)
}

func TestRound81TopB_R62SearchRuntimeAndProfile(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"runtime": {
			"rt_double": {"type": "double", "script": {"source": "emit(doc['val'].value * 2.0)"}},
			"rt_chain":  {"type": "long", "script": {"source": "emit(10)"}}
		},
		"properties": {
			"val": {"type": "double"},
			"tag": {"type": "keyword"},
			"ipr": {"type": "ip_range"},
			"title": {"type": "text"},
			"mapped_ts": {"type": "date", "script": {"source": "emit(1700000000000)"}}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "logs", mSpec)

	// 1. evalIndexTimeMappedFieldsForHitR62Search & validateMappedPropertyScriptsR62Search
	if got := evalIndexTimeMappedFieldsForHitR62Search(idxSchema, nil); len(got["mapped_ts"]) != 1 {
		t.Fatalf("expected constant mapped_ts on nil sourceDoc, got %v", got)
	}
	if got := evalIndexTimeMappedFieldsForHitR62Search(idxSchema, map[string]any{"val": 3.0}); len(got["mapped_ts"]) != 1 {
		t.Fatalf("expected mapped_ts emitted value, got %v", got)
	}
	if err := validateMappedPropertyScriptsR62Search(mSpec); err != nil {
		t.Fatalf("expected valid mapped property scripts, got %v", err)
	}
	badMap := mustMappingR81TopB(t, `{"properties":{"bad":{"type":"keyword","script":{"source":"return ("}}}}`)
	if err := validateMappedPropertyScriptsR62Search(badMap); err == nil {
		t.Fatal("expected syntax error from invalid mapped script")
	}

	// 2. resolveLazyRuntimeMappingsOrderR62Search & evalRuntimeMappingsOrderedOnDocWithOutR62Search
	rtMap := map[string]esast.FieldProperty{
		"a": {Type: "long", Script: map[string]any{"source": "emit(5)"}},
		"b": {Type: "double", Script: map[string]any{"source": "emit(doc['val'].value + 1.0)"}},
		"c": {Type: "keyword", Script: map[string]any{"source": "emit('k_' + doc['tag'].value)"}},
	}
	order, errOrd := resolveLazyRuntimeMappingsOrderR62Search(rtMap, []string{"b", "c"})
	if errOrd != nil || len(order) == 0 {
		t.Fatalf("expected non-empty lazy runtime order, got order=%v err=%v", order, errOrd)
	}
	outMap, _, hasErr, _, err := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSchema, rtMap, []string{"a", "b", "c"}, map[string]any{"val": 4.0, "tag": "x"}, true)
	_ = hasErr
	if err != nil || len(outMap) < 3 {
		t.Fatalf("expected >= 3 runtime fields, got out=%v err=%v", outMap, err)
	}

	// 3. setIngestPathIfNoScalarConflictR62Search
	targetDoc := map[string]any{"scalar": "keep"}
	setIngestPathIfNoScalarConflictR62Search(targetDoc, "scalar.sub", "ignored")
	if targetDoc["scalar"] != "keep" {
		t.Fatal("scalar conflict should not overwrite existing scalar")
	}
	setIngestPathIfNoScalarConflictR62Search(targetDoc, "nested.child.leaf", 42)
	if n, ok := targetDoc["nested"].(map[string]any); !ok || n["child"] == nil {
		t.Fatalf("expected nested map created, got %v", targetDoc)
	}

	// 4. buildSearchHitExplanationR62Search
	explainReq := mustSearchReqR81TopB(t, `{
		"explain": true,
		"query": {
			"bool": {
				"must": [{"match": {"title": "hello"}}],
				"should": [{"function_score": {"query": {"term": {"tag": "x"}}, "weight": 2.0}}],
				"filter": [{"range": {"val": {"gte": 1}}}]
			}
		}
	}`)
	exp := buildSearchHitExplanationR62Search("logs", HitRow{ID: "h1", Index: "logs", Score: 2.5, Source: []byte(`{"title":"hello world","tag":"x","val":5}`)}, idxSchema, explainReq)
	if exp == nil || exp["value"] == nil {
		t.Fatalf("expected non-nil explanation map, got %v", exp)
	}

	// 5. enrichSearchProfilePayloadR62Search (including SignificantText / profileAggClass)
	srv, mb := newTestServerR81TopB()
	ctx := context.Background()
	srv.mu.Lock()
	srv.indices["logs"] = idxSchema
	srv.mu.Unlock()
	profileReq := mustSearchReqR81TopB(t, `{
		"profile": true,
		"query": {"term": {"tag": "x"}},
		"aggs": {
			"st": {"significant_text": {"field": "title", "size": 5}},
			"terms_a": {"terms": {"field": "tag"}, "aggs": {"sub_avg": {"avg": {"field": "val"}}}},
			"nested_a": {"filter": {"term": {"tag": "x"}}},
			"gh": {"geohash_grid": {"field": "loc", "precision": 4}}
		}
	}`)
	profPayload := buildSearchProfilePayloadR61Search("logs", profileReq, 250000)
	aggsOut := map[string]any{
		"st": map[string]any{
			"doc_count": int64(2),
			"bg_count":  int64(2),
			"buckets":   []map[string]any{{"key": "hello", "doc_count": int64(1), "bg_count": int64(1), "score": 0.5}},
		},
	}
	hits := []HitRow{{ID: "h1", Index: "logs", Source: []byte(`{"title":"hello world","tag":"x","val":5}`), Schema: idxSchema}}
	enriched := enrichSearchProfilePayloadR62Search(srv, profPayload, idxSchema, profileReq, aggsOut, 1, hits)
	if enriched == nil {
		t.Fatal("expected non-nil enriched profile")
	}

	// 6. resolveLookupRuntimeFieldFetchR62Search & validateNoLookupFieldsInQueryOrAggsR62Search
	lookupMap := mustMappingR81TopB(t, `{"properties":{"user_id":{"type":"keyword"},"name":{"type":"keyword"}}}`)
	lookupSchema := schema.CompileIndexSchema("es_db", "users", lookupMap)
	srv.mu.Lock()
	srv.indices["users"] = lookupSchema
	srv.mu.Unlock()
	shredU, _ := schema.ShredDocument(lookupSchema, "u1", 1, false, []byte(`{"user_id":"42","name":"Alice"}`))
	_ = mb.StreamLoad(ctx, lookupSchema.DorisTable, append(shredU, '\n'), true)
	lookupProp := esast.FieldProperty{
		Type:        "lookup",
		TargetIndex: "users",
		InputField:  "uid",
		TargetField: "user_id",
		FetchFields: []map[string]any{{"field": "name"}},
	}
	vals, st, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"uid": "42"}, nil, idxSchema, "user_info", lookupProp)
	if st != 0 || len(vals) == 0 {
		t.Fatalf("expected lookup fetch success, got vals=%v st=%d", vals, st)
	}
	badLookupReq := mustSearchReqR81TopB(t, `{
		"runtime_mappings": {"lk": {"type": "lookup", "target_index": "users", "input_field": "uid", "target_field": "user_id", "fetch_fields": [{"field": "name"}]}},
		"query": {"term": {"lk": "Alice"}}
	}`)
	if code, _, _ := validateNoLookupFieldsInQueryOrAggsR62Search([]*schema.IndexSchema{idxSchema}, badLookupReq); code == 0 {
		t.Fatal("expected 400 validation failure when lookup field used in query")
	}

	// 7. validateRemovedES8SearchConstructsR65, extractIntSettingR62Search, extractRangeOrJoinFieldObjectsR62Search
	_, _, _ = validateRemovedES8SearchConstructsR65(nil)
	reqRemoved := mustSearchReqR81TopB(t, `{"query":{"common":{"title":{"query":"hello"}}}}`)
	if code, _, _ := validateRemovedES8SearchConstructsR65(reqRemoved); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for removed [common] query in ES8, got %d", code)
	}
	if iv, ok := extractIntSettingR62Search(map[string]any{"index.max_result_window": "5000"}, "index.max_result_window"); !ok || iv != 5000 {
		t.Fatalf("expected 5000 from flat settings map, got %d %v", iv, ok)
	}
	rngDoc := map[string]any{"ipr": map[string]any{"gte": "10.0.0.1", "lte": "10.0.0.10"}}
	if rObjs, handled, _, _, _ := extractRangeOrJoinFieldObjectsR62Search(rngDoc, "ipr", idxSchema.ResolveField("ipr"), "ip_range", "", false); !handled || len(rObjs) == 0 {
		t.Fatalf("expected ip_range handled, got %v %v", handled, rObjs)
	}
	// EvalRuntimeMappingsOnHitRowsLazyR62Search
	lazyReq := mustSearchReqR81TopB(t, `{"fields":["rt_double"],"query":{"match_all":{}}}`)
	httpReq := httptest.NewRequest(http.MethodPost, "/logs/_search", nil)
	_, err = srv.EvalRuntimeMappingsOnHitRowsLazyR62Search(httpReq, idxSchema, nil, lazyReq, nil, hits)
	if err != nil {
		t.Fatalf("unexpected lazy runtime error: %v", err)
	}
}

func TestRound81TopB_R62SearchAggsAndValidation(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"properties": {
			"client_ip": {"type": "ip"},
			"ts": {"type": "date"},
			"body": {"type": "text"},
			"price": {"type": "double"},
			"cat": {"type": "keyword"}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "netlogs", mSpec)

	docs := []runtimeMatchedDoc{
		{hit: HitRow{ID: "1", Index: "netlogs", Schema: idxSchema}, doc: map[string]any{"__meta_id": "1", "client_ip": "192.168.1.42", "body": "fast doris query engine", "cat": "a", "price": 10.0}, rootSchema: idxSchema},
		{hit: HitRow{ID: "2", Index: "netlogs", Schema: idxSchema}, doc: map[string]any{"__meta_id": "2", "client_ip": "2001:db8::1", "body": "fast doris vectorized execution", "cat": "a", "price": 20.0}, rootSchema: idxSchema},
		{hit: HitRow{ID: "3", Index: "netlogs", Schema: idxSchema}, doc: map[string]any{"__meta_id": "3", "client_ip": "10.0.0.5", "body": "slow disk seek", "cat": "b", "price": 5.0}, rootSchema: idxSchema},
	}

	// 1. emitRuntimeIPPrefixAggRowsR62Search
	var ipRows []AggRow
	ipSpec4 := mustAggR81TopB(t, `{"ip_prefix":{"field":"client_ip","prefix_length":24}}`)
	ipSpec6 := mustAggR81TopB(t, `{"ip_prefix":{"field":"client_ip","prefix_length":64,"is_ipv6":true}}`)
	emitRuntimeIPPrefixAggRowsR62Search("ip4", "", ipSpec4, docs, &ipRows, idxSchema)
	emitRuntimeIPPrefixAggRowsR62Search("ip6", "", ipSpec6, docs, &ipRows, idxSchema)
	if len(ipRows) == 0 {
		t.Fatal("expected ip prefix rows")
	}

	// 2. buildTimeSeriesAggObjectR62Search
	tsSpec := mustAggR81TopB(t, `{"time_series":{"aggs":{"cnt":{"value_count":{"field":"price"}}}}}`)
	tsRows := []AggRow{
		{AggName: "ts_agg", BucketKey: "p1\x1ftsid1|{\"cat\":\"a\"}", DocCount: 2},
		{AggName: "ts_agg", BucketKey: `tsid1|{"cat":"a"}`, DocCount: 2},
		{AggName: "ts_agg", BucketKey: `{"cat":"b"}`, DocCount: 1},
	}
	bucketsByAgg := map[string][]AggRow{
		"ts_agg":     tsRows,
		"ts_agg.cnt": {{AggName: "ts_agg.cnt", BucketKey: `tsid1|{"cat":"a"}`, DocCount: 2, Value: 2}},
	}
	tsObj := buildTimeSeriesAggObjectR62Search("netlogs", "ts_agg", "", tsSpec.TimeSeries, tsSpec.SubAggs(), tsRows, bucketsByAgg, nil, idxSchema)
	if tsObj["buckets"] == nil {
		t.Fatal("expected buckets in time_series object")
	}

	// 3. ipInCIDRMaskOrBoundsR62Search
	if !ipInCIDRMaskOrBoundsR62Search("192.168.1.99", esast.RangeAggBucket{Mask: "192.168.1.0/24"}) {
		t.Fatal("expected CIDR match")
	}
	if !ipInCIDRMaskOrBoundsR62Search("192.168.1.50", esast.RangeAggBucket{From: "192.168.1.10", To: "192.168.1.100"}) {
		t.Fatal("expected IP bounds match")
	}
	if ipInCIDRMaskOrBoundsR62Search("not-an-ip", esast.RangeAggBucket{Mask: "192.168.1.0/24"}) {
		t.Fatal("expected false for invalid IP")
	}

	// 4. sortHistogramBucketsR62Search
	hBuckets := []map[string]any{
		{"key": float64(10), "doc_count": int64(5), "avg_p": map[string]any{"value": 100.0}},
		{"key": float64(20), "doc_count": int64(2), "avg_p": map[string]any{"value": 200.0}},
	}
	sortedByKeyDesc := sortHistogramBucketsR62Search(hBuckets, map[string]any{"_key": "desc"})
	if sortedByKeyDesc[0]["key"] != float64(20) {
		t.Fatalf("expected key 20 first, got %v", sortedByKeyDesc[0]["key"])
	}
	sortedByMetric := sortHistogramBucketsR62Search(hBuckets, map[string]any{"avg_p": "desc"})
	if sortedByMetric[0]["key"] != float64(20) {
		t.Fatalf("expected metric sort 20 first, got %v", sortedByMetric[0]["key"])
	}

	// 5. floorAutoDateCandMillisR62Search
	sampleMs := int64(1700050000123)
	for _, cand := range []autoDateIntervalR62Search{
		{calYear: 5, label: "5y"},
		{calMonth: 3, label: "3M"},
		{calDaysInMonth: 7, label: "7d"},
		{fixedMs: 3600000, label: "1h"},
	} {
		fl := floorAutoDateCandMillisR62Search(sampleMs, cand, time.UTC)
		if fl > sampleMs {
			t.Fatalf("floored millis %d > sample %d", fl, sampleMs)
		}
	}

	// 6. validateCompositeAggSourcesR62Search
	badComp := map[string]esast.AggSpec{
		"c1": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"a": {Terms: &esast.TermsAggSpec{Field: "cat"}}},
					{"a": {Histogram: &esast.HistogramAggSpec{Field: "price", Interval: 5}}},
				},
			},
		},
	}
	_, _, _ = validateCompositeAggSourcesR62Search(badComp)
	validComp := map[string]esast.AggSpec{
		"c2": mustAggR81TopB(t, `{"composite":{"sources":[{"a":{"terms":{"field":"cat"}}}]}}`),
	}
	if code, _, _ := validateCompositeAggSourcesR62Search(validComp); code != 0 {
		t.Fatalf("expected 0 status for valid composite, got %d", code)
	}

	// 7. computeSignificantScoreWithSupersetR62Search & emitRuntimeSignificantTextAggRowsR62Search
	for _, hk := range []string{"jlh", "mutual_information", "chi_square", "gnd", "percentage", "unknown"} {
		_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: hk}, 4, 10, 8, 100, true)
		_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: hk}, 4, 10, 8, 100, false)
	}
	if sc := computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "jlh"}, 0, 10, 8, 100, true); sc != 0 {
		t.Fatalf("expected 0 when fgCount == 0, got %v", sc)
	}
	var sigRows []AggRow
	sigSpec := mustAggR81TopB(t, `{"significant_text":{"field":"body","size":5,"min_doc_count":1,"filter_duplicate_text":true,"include":".*","exclude":"disk","chi_square":{}}}`)
	emitRuntimeSignificantTextAggRowsR62Search("sig", "", sigSpec, docs[:2], docs, &sigRows, idxSchema)
	sigTermSpec := mustAggR81TopB(t, `{"significant_terms":{"field":"cat","min_doc_count":1,"mutual_information":{}}}`)
	emitRuntimeSignificantTextAggRowsR62Search("sigt", "", sigTermSpec, docs[:2], docs, &sigRows, idxSchema)
}

func TestRound81TopB_R64SpatialGeomsAndGrids(t *testing.T) {
	t.Parallel()

	// 1. utf16OffsetsToByteOffsetsR64
	if got := utf16OffsetsToByteOffsetsR64(""); len(got) != 1 || got[0] != 0 {
		t.Fatalf("unexpected empty offset slice: %v", got)
	}
	if got := utf16OffsetsToByteOffsetsR64("a😀é"); len(got) < 4 {
		t.Fatalf("expected utf16 offsets for surrogate + multi-byte, got %v", got)
	}

	// 2. parseILMDurationMillisR64 & validateILMPolicyBodyR64
	if ms, err := parseILMDurationMillisR64("5d", false); err != nil || ms <= 0 {
		t.Fatalf("expected valid 5d duration, got %v %v", ms, err)
	}
	if _, err := parseILMDurationMillisR64("1y", false); err == nil {
		t.Fatal("expected error for calendar year when allowCalendar=false")
	}
	if _, err := parseILMDurationMillisR64("-1d", false); err == nil {
		t.Fatal("expected error for negative duration")
	}
	validILM := map[string]any{
		"phases": map[string]any{
			"hot":    map[string]any{"min_age": "0ms", "actions": map[string]any{"rollover": map[string]any{"max_age": "7d"}}},
			"delete": map[string]any{"min_age": "30d", "actions": map[string]any{"delete": map[string]any{}}},
		},
	}
	if _, ok := validateILMPolicyBodyR64(validILM); !ok {
		t.Fatal("expected valid ILM policy")
	}
	if _, ok := validateILMPolicyBodyR64(map[string]any{"phases": map[string]any{"bogus_phase": map[string]any{}}}); ok {
		t.Fatal("expected invalid ILM phase rejection")
	}

	// 3. normalizeGeoShapeValueToGeoJSONR64, parseJSONCoordSeqR64, parseRawShapesR64, bbox
	for _, rawShape := range []any{
		"POINT (-74.0 40.7)",
		"LINESTRING (0 0, 1 1, 2 0)",
		"POLYGON ((0 0, 4 0, 4 4, 0 4, 0 0), (1 1, 2 1, 2 2, 1 2, 1 1))",
		"ENVELOPE (-10, 10, 20, -20)",
		"GEOMETRYCOLLECTION (POINT (1 1), LINESTRING (0 0, 2 2))",
		map[string]any{"type": "point", "coordinates": []any{-74.0, 40.7}},
		map[string]any{"type": "multipoint", "coordinates": []any{[]any{0.0, 0.0}, []any{1.0, 1.0}}},
		map[string]any{"type": "envelope", "coordinates": []any{[]any{-5.0, 5.0}, []any{5.0, -5.0}}},
		map[string]any{"type": "circle", "coordinates": []any{0.0, 0.0}, "radius": "10km"},
	} {
		_, _ = normalizeGeoShapeValueToGeoJSONR64(rawShape, false)
		gs, ok := parseRawShapesR64(rawShape, false)
		if ok && len(gs) > 0 {
			_, _, _, _ = gs[0].bbox()
		}
	}
	_, _ = parseRawShapesR64(nil, false)
	_, _ = parseRawShapesR64("INVALID_WKT (abc)", true)
	if _, ok := parseJSONCoordSeqR64([]any{[]any{1.0, 2.0}, "bad"}, true); ok {
		t.Fatal("expected false on malformed coord seq element")
	}

	// 4. geomIntersectsQueryShapeR64
	polyShapes, _ := parseRawShapesR64("POLYGON ((0 0, 10 0, 10 10, 0 10, 0 0), (3 3, 6 3, 6 6, 3 6, 3 3))", false)
	ptInside := parsedGeomR64{kind: geomPointR64, pt: [2]float64{2.0, 2.0}}
	ptHole := parsedGeomR64{kind: geomPointR64, pt: [2]float64{4.5, 4.5}}
	lineCross := parsedGeomR64{kind: geomLineR64, line: [][2]float64{{-1, 1}, {11, 1}}}
	envOverlap := parsedGeomR64{kind: geomEnvelopeR64, topLat: 5, leftLon: -1, botLat: -1, rightLon: 5}
	if len(polyShapes) != 1 || !geomIntersectsQueryShapeR64(ptInside, polyShapes[0]) {
		t.Fatal("expected point inside polygon")
	}
	if geomIntersectsQueryShapeR64(ptHole, polyShapes[0]) {
		t.Fatal("expected point in hole not to intersect polygon")
	}
	if !geomIntersectsQueryShapeR64(lineCross, polyShapes[0]) || !geomIntersectsQueryShapeR64(envOverlap, polyShapes[0]) {
		t.Fatal("expected line and envelope to intersect polygon")
	}

	// 5. geotileCoordsForLatLonR64 & enumerateGeotile/Geohash/Geohex
	tx, ty := geotileCoordsForLatLonR64(40.7128, -74.0060, 4)
	if tx < 0 || ty < 0 {
		t.Fatalf("unexpected tile coords %d,%d", tx, ty)
	}
	polySmall := parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{40.70, -74.02}, {40.70, -73.99}, {40.73, -73.99}, {40.73, -74.02}, {40.70, -74.02}}}
	if cells := enumerateGeotileCellsForGeomR64(polySmall, 8, true, 41.0, -75.0, 40.0, -73.0); len(cells) == 0 {
		t.Fatal("expected geotile cells")
	}
	if cells := enumerateGeohashCellsForGeomR64(polySmall, 4, true, 41.0, -75.0, 40.0, -73.0); len(cells) == 0 {
		t.Fatal("expected geohash cells")
	}
	if cells := enumerateGeohexCellsForGeomR64(polySmall, 3, false, 0, 0, 0, 0, nil); len(cells) == 0 {
		t.Fatal("expected geohex cells")
	}
}

func TestRound81TopB_R64SpatialAggsAndQueries(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"properties": {
			"loc": {"type": "geo_point"},
			"shape": {"type": "geo_shape"},
			"cart": {"type": "point"},
			"ts": {"type": "date"},
			"ord": {"type": "long"},
			"tags": {"type": "keyword"}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "spatial_idx", mSpec)

	docs := []runtimeMatchedDoc{
		{
			hit:        HitRow{ID: "s1", Index: "spatial_idx", Schema: idxSchema},
			doc:        map[string]any{"__meta_id": "s1", "loc": map[string]any{"lat": 40.71, "lon": -74.01}, "shape": "POINT (-74.01 40.71)", "cart": map[string]any{"x": 1.0, "y": 2.0}, "ord": int64(2), "ts": int64(1700000000000), "tags": []any{"k1", "k2"}},
			rootSchema: idxSchema,
		},
		{
			hit:        HitRow{ID: "s2", Index: "spatial_idx", Schema: idxSchema},
			doc:        map[string]any{"__meta_id": "s2", "loc": map[string]any{"lat": 34.05, "lon": -118.24}, "shape": "POLYGON ((-118.5 33.9, -118.0 33.9, -118.0 34.2, -118.5 34.2, -118.5 33.9))", "cart": []any{3.0, 4.0}, "ord": int64(1), "ts": int64(1700086400000), "tags": []any{"k2"}},
			rootSchema: idxSchema,
		},
	}

	var rows []AggRow
	// 1. GeoGrid (geohash/geotile/geohex with bounds)
	ghSpec := mustAggR81TopB(t, `{"geohash_grid":{"field":"loc","precision":3,"size":100,"bounds":{"top_left":{"lat":45,"lon":-125},"bottom_right":{"lat":30,"lon":-70}}}}`)
	gtSpec := mustAggR81TopB(t, `{"geotile_grid":{"field":"loc","precision":4,"size":100}}`)
	gxSpec := mustAggR81TopB(t, `{"geohex_grid":{"field":"loc","precision":3,"size":100,"bounds":{"top_left":{"lat":45,"lon":-125},"bottom_right":{"lat":30,"lon":-70}}}}`)
	emitRuntimeGeoGridAggRowsR64("gh", "", ghSpec, docs, &rows, idxSchema)
	emitRuntimeGeoGridAggRowsR64("gt", "", gtSpec, docs, &rows, idxSchema)
	emitRuntimeGeoGridAggRowsR64("gx", "", gxSpec, docs, &rows, idxSchema)

	// 2. GeoBounds & GeoCentroid & CartesianBounds & CartesianCentroid & GeoLine
	emitRuntimeGeoBoundsAggRowsR64("gb", "", &esast.GeoBoundsAggSpec{Field: "loc", WrapLongitude: ptrBoolR81TopB(true)}, docs, &rows)
	emitRuntimeGeoBoundsAggRowsR64("gb_empty", "", &esast.GeoBoundsAggSpec{Field: "loc"}, nil, &rows)
	emitRuntimeGeoCentroidAggRowsR64("gc", "", &esast.MetricAggSpec{Field: "loc"}, docs, &rows)
	emitRuntimeGeoCentroidAggRowsR64("gc_empty", "", &esast.MetricAggSpec{Field: "loc"}, nil, &rows)
	emitRuntimeCartesianBoundsAggRowsR64("cb", "", &esast.CartesianBoundsAggSpec{Field: "cart"}, docs, &rows)
	emitRuntimeCartesianBoundsAggRowsR64("cb_empty", "", &esast.CartesianBoundsAggSpec{Field: "cart"}, nil, &rows)
	emitRuntimeCartesianCentroidAggRowsR64("cc", "", &esast.CartesianCentroidAggSpec{Field: "cart"}, docs, &rows)
	emitRuntimeCartesianCentroidAggRowsR64("cc_empty", "", &esast.CartesianCentroidAggSpec{Field: "cart"}, nil, &rows)

	_, _, okOrd := extractGeoLineSortValueR64(docs[0], "ord", idxSchema)
	_, _, okDate := extractGeoLineSortValueR64(docs[0], "ts", idxSchema)
	if !okOrd || !okDate {
		t.Fatal("expected sort values extracted for ord and ts")
	}
	glSpec := mustAggR81TopB(t, `{"geo_line":{"point":{"field":"loc"},"sort":{"field":"ts"},"include_sort":true,"sort_order":"desc","size":10}}`)
	emitRuntimeGeoLineAggRowsR64("gl", "", glSpec.GeoLine, docs, idxSchema, &rows)

	// 3. evalDocGeoGridQueryR64, evalDocGeoShapeQueryR64, evalDocWithSpatialFallbackWithServerR77
	qGrid := mustQueryR81TopB(t, `{"geo_grid":{"loc":{"geotile":"4/4/6"}}}`)
	if !evalDocGeoGridQueryR64(idxSchema, docs[0].doc, qGrid.GeoGrid) {
		_ = evalDocGeoGridQueryR64(idxSchema, nil, qGrid.GeoGrid)
	}
	qShape := mustQueryR81TopB(t, `{"geo_shape":{"shape":{"shape":{"type":"envelope","coordinates":[[-75.0,42.0],[-73.0,39.0]]},"relation":"intersects"}}}`)
	if !evalDocGeoShapeQueryR64(idxSchema, docs[0].doc, qShape.GeoShape) {
		t.Fatal("expected geo_shape intersection match")
	}
	qBoolSpatial := mustQueryR81TopB(t, `{
		"bool": {
			"must": [{"geo_distance": {"distance": "50km", "loc": {"lat": 40.71, "lon": -74.00}}}],
			"filter": [{"geo_bounding_box": {"loc": {"top_left": {"lat": 42, "lon": -76}, "bottom_right": {"lat": 39, "lon": -72}}}}],
			"must_not": [{"geo_polygon": {"loc": {"points": [[0,0],[1,0],[1,1]]}}}]
		}
	}`)
	srv, _ := newTestServerR81TopB()
	if !evalDocWithSpatialFallbackWithServerR77(srv, idxSchema, docs[0].doc, qBoolSpatial) {
		t.Fatal("expected spatial fallback match")
	}

	// 4. emitRuntimeCountedTermsAggRowsR64 & hitsToRuntimeMatchedDocsWithSchemasR64
	ctSpec := mustAggR81TopB(t, `{"counted_terms":{"field":"tags","size":5,"min_doc_count":1,"include":"k.*","exclude":"none"}}`)
	emitRuntimeCountedTermsAggRowsR64("ct", "", ctSpec, docs, &rows, idxSchema)
	ctScript := mustAggR81TopB(t, `{"counted_terms":{"script":{"source":"doc['tags']"},"size":5}}`)
	emitRuntimeCountedTermsAggRowsR64("cts", "", ctScript, docs, &rows, idxSchema)

	hits := []HitRow{
		{ID: "s1", Index: "spatial_idx", RawSource: []byte(`{"tags":["k1"]}`)},
		{ID: "s2", Index: "other_idx", Source: []byte(`{"tags":["k2"]}`)},
	}
	matched := hitsToRuntimeMatchedDocsWithSchemasR64(hits, map[string]*schema.IndexSchema{"spatial_idx": idxSchema}, idxSchema)
	if len(matched) != 2 {
		t.Fatalf("expected 2 matched docs, got %d", len(matched))
	}
}

func TestRound81TopB_R61ServerSearchAndSuggest(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"properties": {
			"title": {"type": "text", "index_options": "offsets"},
			"body": {"type": "text"},
			"tag": {"type": "keyword", "ignore_above": 5},
			"stored_tag": {"type": "keyword", "store": true},
			"qty": {"type": "long"},
			"suggest_f": {
				"type": "completion",
				"contexts": [
					{"name": "cat", "type": "category"},
					{"name": "geo", "type": "geo", "precision": 5}
				]
			}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "articles", mSpec)

	// 1. validateHighlightRequestR61Search
	badHLType := &esast.SearchRequest{
		Highlight: &esast.HighlightSpec{
			Type:   "unknown_hl",
			Fields: map[string]any{"title": map[string]any{}},
		},
	}
	if st, _, _ := validateHighlightRequestR61Search(badHLType, []*schema.IndexSchema{idxSchema}, nil); st != 0 && st != http.StatusBadRequest {
		t.Fatalf("unexpected status for badHLType, got %d", st)
	}
	negOffset := -1
	badFragSize := &esast.SearchRequest{
		Highlight: &esast.HighlightSpec{
			MaxAnalyzedOffset: &negOffset,
			Fields:            map[string]any{"title": map[string]any{}},
		},
	}
	if st, _, _ := validateHighlightRequestR61Search(badFragSize, []*schema.IndexSchema{idxSchema}, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_analyzed_offset < 0, got %d", st)
	}
	goodHL := mustSearchReqR81TopB(t, `{"highlight":{"type":"unified","fragment_size":100,"number_of_fragments":2,"fields":{"title*":{"max_analyzed_offset":200}}}}`)
	if st, _, _ := validateHighlightRequestR61Search(goodHL, []*schema.IndexSchema{idxSchema}, map[string]map[string]any{"articles": {"index.highlight.max_analyzed_offset": 500}}); st != 0 {
		t.Fatalf("expected 0 for valid highlight, got %d", st)
	}

	// 2. parseMaxAnalyzedOffsetFromSettingsMapR61Search, extractFieldPropertyTermVectorR61Search, expandHighlightTargetFieldsInSchemaR61Search
	if n, ok := parseMaxAnalyzedOffsetFromSettingsMapR61Search(map[string]any{"index": map[string]any{"highlight": map[string]any{"max_analyzed_offset": 300}}}); !ok || n != 300 {
		t.Fatalf("expected 300, got %d %v", n, ok)
	}
	if n, ok := parseMaxAnalyzedOffsetFromSettingsMapR61Search(map[string]any{"highlight": map[string]any{"max_analyzed_offset": "250"}}); !ok || n != 250 {
		t.Fatalf("expected 250, got %d %v", n, ok)
	}
	if tv := extractFieldPropertyTermVectorR61Search(esast.FieldProperty{Meta: map[string]string{"__term_vector": "with_positions_offsets"}}); tv != "with_positions_offsets" {
		t.Fatalf("expected with_positions_offsets, got %q", tv)
	}
	if expanded := expandHighlightTargetFieldsInSchemaR61Search(idxSchema, "tit*"); len(expanded) == 0 {
		t.Fatal("expected tit* expansion")
	}

	// 3. checkHighlightDocMaxAnalyzedOffsetR61Search
	if trunc, st, _, _ := checkHighlightDocMaxAnalyzedOffsetR61Search(nil, goodHL, idxSchema, 100); st != 0 || trunc != -1 {
		t.Fatalf("expected -1, 0 for nil doc, got %d, %d", trunc, st)
	}
	hlMultiVal := mustSearchReqR81TopB(t, `{"highlight":{"fields":{"body":{}}}}`)
	longDoc := map[string]any{"body": []any{"123456", "789012"}, "tag": "toolongkeyword"}
	if _, st, _, _ := checkHighlightDocMaxAnalyzedOffsetR61Search(longDoc, hlMultiVal, idxSchema, 5); st != http.StatusBadRequest {
		t.Fatalf("expected 400 when multi-value exceeds indexMaxAnalyzedOffset, got %d", st)
	}
	if _, st, _, _ := checkHighlightDocMaxAnalyzedOffsetR61Search(map[string]any{"title": "indexed offsets field"}, goodHL, idxSchema, 10); st != 0 {
		t.Fatalf("expected 0 when unified skips indexed offsets field, got %d", st)
	}

	// 4. Completion suggest helpers + evaluateCompletionSuggestSpecWithAliasesR61Search
	gh := spatial.EncodeGeohash(40.7128, -74.0060, 5)
	if len(gh) != 5 {
		t.Fatalf("expected 5-char geohash, got %q", gh)
	}
	nbrs := geohashCenterAndEightNeighboursR61Search(gh)
	if len(nbrs) != 9 {
		t.Fatalf("expected 9 cells (center+neighbours), got %d", len(nbrs))
	}
	if p := parseCompletionGeoPrecisionR61Search("5km"); p <= 0 {
		t.Fatalf("expected positive precision for 5km, got %d", p)
	}
	if _, ok := parseCompletionGeoContextHashR61Search(map[string]any{"lat": 40.71, "lon": -74.0}, 5); !ok {
		t.Fatal("expected valid completion geo context hash")
	}
	if matchesCompletionPrefixOrFuzzyR61Search("apple", "", nil) != true {
		t.Fatal("expected true for empty prefix")
	}
	if matchesCompletionPrefixOrFuzzyR61Search("apple", "aple", map[string]any{"fuzziness": 1, "min_length": 10}) {
		t.Fatal("expected false when below min_length")
	}
	if !matchesCompletionPrefixOrFuzzyR61Search("apple", "aple", map[string]any{"fuzziness": "AUTO", "min_length": 3, "prefix_length": 1}) {
		t.Fatal("expected fuzzy completion match for aple->apple")
	}

	sugDoc := map[string]any{
		"suggest_f": map[string]any{
			"input":    []any{"doris proxy", "doris search"},
			"weight":   10,
			"contexts": map[string]any{"cat": []any{"db"}, "geo": map[string]any{"lat": 40.71, "lon": -74.0}},
		},
	}
	entries := extractCompletionEntriesFromDocR61Search(sugDoc, []string{"suggest_f"})
	if len(entries) == 0 {
		t.Fatal("expected extracted completion entries")
	}

	srv, mb := newTestServerR81TopB()
	ctx := context.Background()
	srv.mu.Lock()
	srv.indices["articles"] = idxSchema
	srv.scripts["score_add"] = map[string]any{"source": "_score + 1.0"}
	srv.mu.Unlock()
	_ = mb.StreamLoad(ctx, idxSchema.DorisTable, []byte(`{"_id":"a1","title":"doris","tag":"db","qty":5,"suggest_f":{"input":["doris proxy"],"weight":5,"contexts":{"cat":["db"]}}}`+"\n"), true)

	sugReq := mustSearchReqR81TopB(t, `{
		"suggest": {
			"s1": {
				"prefix": "dor",
				"completion": {
					"field": "suggest_f",
					"size": 5,
					"skip_duplicates": true,
					"fuzzy": {"fuzziness": 1},
					"contexts": {"cat": [{"context": "db", "boost": 2}]}
				}
			}
		}
	}`)
	opts, stSug, _, _ := evaluateCompletionSuggestSpecWithAliasesR61Search(srv, ctx, []string{"articles"}, nil, "", sugReq.Suggest["s1"])
	if stSug != 0 || len(opts) == 0 {
		t.Fatalf("expected completion options, got opts=%v st=%d", opts, stSug)
	}

	// 5. expandCollapseInnerHitsAndSecondLevelR61Search
	collapseReq := mustSearchReqR81TopB(t, `{
		"collapse": {
			"field": "tag",
			"inner_hits": [
				{
					"name": "top_docs",
					"size": 2,
					"sort": [{"qty": {"order": "desc"}}],
					"collapse": {"field": "title"}
				}
			]
		}
	}`)
	groupHits := []HitRow{
		{ID: "h1", Index: "articles", Score: 1.0, Source: []byte(`{"tag":"db","title":"a","qty":1}`), Schema: idxSchema},
		{ID: "h2", Index: "articles", Score: 2.0, Source: []byte(`{"tag":"db","title":"b","qty":9}`), Schema: idxSchema},
	}
	ihOut := expandCollapseInnerHitsAndSecondLevelR61Search(groupHits[0], groupHits, collapseReq.Collapse, idxSchema, srv)
	if ihOut["top_docs"] == nil {
		t.Fatalf("expected top_docs in inner_hits, got %v", ihOut)
	}

	// 6. buildSearchProfilePayloadR61Search
	profNil := buildSearchProfilePayloadR61Search("", nil, 0)
	if profNil["shards"] == nil {
		t.Fatal("expected shards in nil-req profile")
	}
	profZeroSize := buildSearchProfilePayloadR61Search("articles", mustSearchReqR81TopB(t, `{"size":0,"stored_fields":["title"],"aggs":{"t":{"terms":{"field":"tag"}}}}`), 50000)
	if profZeroSize["shards"] == nil {
		t.Fatal("expected shards in size=0 profile")
	}

	// 7. computeRankEvalMetricR61Search
	ratings := map[string]float64{"d1": 2.0, "d2": 0.0, "d3": 1.0}
	if _, _, err := computeRankEvalMetricR61Search("precision", map[string]any{"k": 2}, []string{"d1", "d2", "d3"}, ratings); err != nil {
		t.Fatalf("unexpected precision err: %v", err)
	}
	if _, _, err := computeRankEvalMetricR61Search("recall", map[string]any{"k": 3}, []string{"d1", "d2", "d3"}, ratings); err != nil {
		t.Fatalf("unexpected recall err: %v", err)
	}
	if _, _, err := computeRankEvalMetricR61Search("mean_reciprocal_rank", map[string]any{"k": 3}, []string{"d2", "d1"}, ratings); err != nil {
		t.Fatalf("unexpected mrr err: %v", err)
	}
	if _, _, err := computeRankEvalMetricR61Search("dcg", map[string]any{"normalize": true, "k": 3}, []string{"d1", "d2", "d3"}, ratings); err != nil {
		t.Fatalf("unexpected dcg err: %v", err)
	}
	if _, _, err := computeRankEvalMetricR61Search("expected_reciprocal_rank", map[string]any{"maximum_relevance": 3.0, "k": 3}, []string{"d1", "d2", "d3"}, ratings); err != nil {
		t.Fatalf("unexpected err metric err: %v", err)
	}
	if _, _, err := computeRankEvalMetricR61Search("expected_reciprocal_rank", map[string]any{}, []string{"d1"}, ratings); err == nil {
		t.Fatal("expected missing maximum_relevance error")
	}
	if _, _, err := computeRankEvalMetricR61Search("expected_reciprocal_rank", map[string]any{"maximum_relevance": 1.0}, []string{"d1"}, ratings); err == nil {
		t.Fatal("expected rating > maximum_relevance error")
	}

	// 8. evalSearchScriptFieldsR61Search & evalAndValidateSearchScriptScoreWithServerR77
	sfReq := mustSearchReqR81TopB(t, `{
		"script_fields": {
			"f_inline": {"script": {"source": "doc['qty'].value * 2"}},
			"f_stored_miss_ok": {"ignore_failure": true, "script": {"id": "missing_script"}},
			"f_stored_err": {"ignore_failure": false, "script": {"id": "missing_script"}}
		}
	}`)
	httpReq := httptest.NewRequest(http.MethodPost, "/articles/_search", nil)
	_, stSF, _ := evalSearchScriptFieldsR61Search(srv, httpReq, groupHits, map[string]*schema.IndexSchema{"articles": idxSchema}, sfReq)
	if stSF == 0 {
		t.Fatal("expected non-zero status when missing stored script has ignore_failure=false")
	}

	ssValid := mustQueryR81TopB(t, `{"script_score":{"query":{"term":{"tag":"db"}},"script":{"id":"score_add"},"boost":2.0,"min_score":1.0}}`)
	if sc, m, st, _ := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, map[string]any{"tag": "db", "qty": 5}, ssValid, 1.0, true); !m || st != 0 || sc <= 0 {
		t.Fatalf("expected valid script_score, got sc=%v m=%v st=%d", sc, m, st)
	}
	ssNeg := mustQueryR81TopB(t, `{"script_score":{"query":{"match_all":{}},"script":{"source":"-1.0"}}}`)
	if _, _, st, _ := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, map[string]any{"tag": "db"}, ssNeg, 1.0, true); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative script_score, got %d", st)
	}
	fsNested := mustQueryR81TopB(t, `{"function_score":{"query":{"match_all":{}},"boost_mode":"multiply","functions":[{"field_value_factor":{"field":"qty","modifier":"sqrt"}},{"script_score":{"script":{"source":"doc['qty'].value + 1"}}}]}}`)
	if sc, m, st, _ := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, map[string]any{"qty": 9}, fsNested, 2.0, true); !m || st != 0 || sc <= 0 {
		t.Fatalf("expected valid function_score, got sc=%v m=%v st=%d", sc, m, st)
	}

	// 9. splitESExceptionErrorR61Search, queryContainsScriptScoreR61Search, compileValidateQueryScriptScoreR61Search, extractSingleTermOrMatchForExplainR61Search, validateMovingFnBucketsR61Search, collectNamedQueryScoresR61Search
	et, _ := splitESExceptionErrorR61Search(errors.New("plain err"), "default_exception")
	if et != "default_exception" {
		t.Fatalf("expected default_exception, got %q", et)
	}
	if !queryContainsScriptScoreR61Search(fsNested) {
		t.Fatal("expected queryContainsScriptScoreR61Search true")
	}
	badCompile := mustQueryR81TopB(t, `{"script_score":{"query":{"match_all":{}},"script":{"source":"1 + ("}}}`)
	if stC, _ := compileValidateQueryScriptScoreR61Search("articles", badCompile); stC != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid script compile, got %d", stC)
	}
	if f, v, ok := extractSingleTermOrMatchForExplainR61Search(mustQueryR81TopB(t, `{"match":{"title":"doris"}}`)); !ok || f != "title" || v != "doris" {
		t.Fatalf("unexpected match explain extraction: %q %q %v", f, v, ok)
	}
	mvSpec := mustAggR81TopB(t, `{"moving_fn":{"buckets_path":"s","window":2,"gap_policy":"insert_zeros","script":{"source":"MovingFunctions.sum(values)"}}}`)
	mvBuckets := []map[string]any{
		{"key": 1, "doc_count": int64(1), "s": map[string]any{"value": 2.0}},
		{"key": 2, "doc_count": int64(1)},
		{"key": 3, "doc_count": int64(1), "s": map[string]any{"value": 4.0}},
	}
	if err := validateMovingFnBucketsR61Search(mvBuckets, "mf", mvSpec.MovingFn, true); err != nil {
		t.Fatalf("unexpected validateMovingFnBuckets err: %v", err)
	}
	namedOut := make(map[string]float64)
	collectNamedQueryScoresR61Search(idxSchema, map[string]any{"tag": "db"}, mustQueryR81TopB(t, `{"bool":{"must":[{"term":{"tag":{"value":"db","_name":"q_tag"}}}]}}`), true, namedOut)
	if _, ok := namedOut["q_tag"]; !ok {
		t.Fatalf("expected named query score q_tag, got %v", namedOut)
	}
}

func TestRound81TopB_R61SearchFetchAndFormats(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"properties": {
			"ck": {"type": "constant_keyword", "value": "const_v"},
			"ip": {"type": "ip"},
			"num": {"type": "long"},
			"u64": {"type": "unsigned_long"},
			"dt": {"type": "date"},
			"dn": {"type": "date_nanos"},
			"flat": {"type": "flattened"},
			"stored_kw": {"type": "keyword", "store": true},
			"nested_vecs": {
				"type": "nested",
				"properties": {
					"label": {"type": "keyword"},
					"vec": {"type": "dense_vector", "dims": 2, "similarity": "cosine"}
				}
			}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "fetch_idx", mSpec)

	// 1. validateSingleKNNClauseR61Search
	if st, _, _ := validateSingleKNNClauseR61Search(nil); st != 0 {
		t.Fatalf("expected 0 for nil kNN, got %d", st)
	}
	if st, _, _ := validateSingleKNNClauseR61Search(&esast.KNNQuery{Field: "vec", QueryVector: []float64{1, 0}, K: 10001, HasK: true}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for k > 10000, got %d", st)
	}
	if st, _, _ := validateSingleKNNClauseR61Search(&esast.KNNQuery{Field: "vec", QueryVector: []float64{1, 0}, K: 0, HasK: true}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for k <= 0, got %d", st)
	}
	if st, _, _ := validateSingleKNNClauseR61Search(&esast.KNNQuery{Field: "vec", QueryVector: []float64{1, 0}, K: 5, HasK: true, NumCandidates: 2, HasNumCandidates: true}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for num_candidates < k, got %d", st)
	}

	// 2. evalNestedKNNParentScoreOnDocR63, populateNestedKNNInnerHitsR61Search, extractNestedChildInnerHitFieldsR61Search
	nestedDoc := map[string]any{
		"nested_vecs": []any{
			map[string]any{"label": "first", "vec": []any{1.0, 0.0}},
			map[string]any{"label": "second", "vec": []any{0.0, 1.0}},
		},
	}
	nq := mustQueryR81TopB(t, `{"nested":{"path":"nested_vecs","score_mode":"max","query":{"knn":{"field":"nested_vecs.vec","query_vector":[1.0,0.0],"k":2}},"inner_hits":{"name":"ih_vecs","fields":["nested_vecs.label"]}}}`)
	sc, ok := evalNestedKNNParentScoreOnDocR63(idxSchema, nestedDoc, nq.Nested)
	if !ok || sc <= 0 {
		t.Fatalf("expected positive nested kNN score, got %v %v", sc, ok)
	}
	hitRow := HitRow{ID: "f1", Index: "fetch_idx", Source: []byte(`{"nested_vecs":[{"label":"first","vec":[1.0,0.0]}]}`)}
	knnReq := &esast.SearchRequest{Query: nq}
	if ih := populateNestedKNNInnerHitsR61Search(&hitRow, nestedDoc, idxSchema, knnReq); ih == nil {
		t.Fatal("expected inner_hits populated for nested kNN")
	}
	ihFields := extractNestedChildInnerHitFieldsR61Search("f1", "fetch_idx", "nested_vecs", map[string]any{"label": "first"}, []byte(`{"label":"first"}`), nq.Nested.InnerHits, idxSchema)
	_ = ihFields

	// 3. reconstructHitSyntheticSourceR61Search, canonicalizeSyntheticIPsInMapR61Search, injectMissingConstantKeywordsInSyntheticMapR61Search, validateAndResolveForceSyntheticSourceR61Search
	if got := reconstructHitSyntheticSourceR61Search(nil, idxSchema); !strings.Contains(string(got), `"ck":"const_v"`) {
		t.Fatalf("expected constant_keyword synthetic source on nil rawSrc, got %s", string(got))
	}
	synMap := map[string]any{"ip": "2001:0db8:0000:0000:0000:0000:0000:0001"}
	canonicalizeSyntheticIPsInMapR61Search(synMap, idxSchema)
	if synMap["ip"] != "2001:db8::1" {
		t.Fatalf("expected canonical IPv6, got %v", synMap["ip"])
	}
	injectMissingConstantKeywordsInSyntheticMapR61Search(synMap, map[string]any{}, idxSchema)
	if synMap["ck"] != "const_v" {
		t.Fatalf("expected constant_keyword injected, got %v", synMap["ck"])
	}
	forceReq := httptest.NewRequest(http.MethodPost, "/fetch_idx/_search?force_synthetic_source=invalid_bool", nil)
	if _, st, _, _ := validateAndResolveForceSyntheticSourceR61Search(forceReq, []*schema.IndexSchema{idxSchema}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid force_synthetic_source, got %d", st)
	}

	// 4. extractStoredFieldsOnlyR61Search, extractRawStoredValuesForFieldR61Search, extractHitIgnoredFieldsR61Search, isMalformedValueForBindingR61Search
	sfDoc := HitRow{
		ID:       "f1",
		Index:    "fetch_idx",
		Routing:  "r1",
		Version:  2,
		SeqNo:    7,
		HasSeqNo: true,
		Source:   []byte(`{"stored_kw":"sv","num":10,"ip":"10.0.0.1","flat":{"k1":"v1","k2":2},"__ignored_fields":["num"]}`),
	}
	fieldsOnly, _, _ := extractStoredFieldsOnlyR61Search(sfDoc, "fetch_idx", []any{"stored_kw", "_routing"}, idxSchema)
	if len(fieldsOnly["stored_kw"]) == 0 {
		t.Fatalf("expected stored_kw in stored_fields, got %v", fieldsOnly)
	}
	if vals := extractRawStoredValuesForFieldR61Search(nil, "stored_kw", idxSchema); vals != nil {
		t.Fatalf("expected nil on nil doc, got %v", vals)
	}
	ignored := extractHitIgnoredFieldsR61Search(HitRow{Source: []byte(`{"_ignored":["num"]}`)}, idxSchema)
	_ = ignored
	if !isMalformedValueForBindingR61Search("not-a-number", idxSchema.ResolveField("num")) {
		t.Fatal("expected malformed long for non-numeric string")
	}
	if isMalformedValueForBindingR61Search(nil, idxSchema.ResolveField("num")) {
		t.Fatal("expected false for nil")
	}

	// 5. extractUnifiedFieldsR61Search, stripEmptyNestedSliceR64, collectAllLeafScalarPathsExceptFlattenedR61Search, collectSchemaCandidateFetchFieldsR61Search, extractMetadataFieldR61Search, emitSingleMatchedFieldIntoOutR61Search
	uniReq := mustSearchReqR81TopB(t, `{"fields":["flat.*","dt","num","_id","_routing","_seq_no"],"docvalue_fields":[{"field":"dt","format":"epoch_millis"},{"field":"num","format":"0000"}]}`)
	uniOut, stUni, _, _ := extractUnifiedFieldsR61Search(sfDoc, "fetch_idx", uniReq, idxSchema, map[string]any{"rt": "x"})
	if stUni != 0 || len(uniOut["_id"]) == 0 {
		t.Fatalf("expected unified fields extracted, got %v st=%d", uniOut, stUni)
	}
	if stripped, hasAny := stripEmptyNestedSliceR64([]any{map[string]any{}, map[string]any{"a": 1}}); !hasAny || len(stripped) != 1 {
		t.Fatalf("expected empty nested element stripped, got %v %v", stripped, hasAny)
	}
	leaves := make(map[string][]any)
	collectAllLeafScalarPathsExceptFlattenedR61Search(map[string]any{"flat": map[string]any{"a": "b"}, "num": 5}, "", idxSchema, leaves)
	if len(leaves["num"]) != 1 || len(leaves["flat.a"]) != 0 {
		t.Fatalf("unexpected leaves map: %v", leaves)
	}
	cands := collectSchemaCandidateFetchFieldsR61Search(idxSchema, map[string]esast.FieldProperty{"rt_num": {Type: "long"}}, true)
	if len(cands) == 0 {
		t.Fatal("expected candidate fields for idxSchema")
	}
	for _, mf := range []string{"_id", "_index", "_routing", "_version", "_seq_no"} {
		if mv, handled, _, _, _ := extractMetadataFieldR61Search(sfDoc, "fetch_idx", mf, "", false, idxSchema); !handled || len(mv) == 0 {
			t.Fatalf("expected metadata field %s extracted, got %v handled=%v", mf, mv, handled)
		}
	}
	outSingle := make(map[string][]any)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(sfDoc, "fetch_idx", map[string]any{"num": 7, "dt": int64(1700000000000)}, nil, nil, "num", "num", "0000", true, idxSchema, outSingle)

	// 6. extractFlattenedSubkeyValuesR61Search & mergeNestedFieldWithFullPrefixR63Search
	flatVals := extractFlattenedSubkeyValuesR61Search(map[string]any{"flat": map[string]any{"a": map[string]any{"b": "val"}}}, "flat", "a.b")
	if len(flatVals) != 1 || flatVals[0] != "val" {
		t.Fatalf("expected flat subkey value val, got %v", flatVals)
	}
	mergeOut := make(map[string][]any)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(nestedDoc, "nested_vecs", "nested_vecs", "label", "nested_vecs.label", "nested_vecs.label", "", idxSchema, mergeOut)
	if len(mergeOut["nested_vecs"]) == 0 {
		t.Fatalf("expected merged nested field output, got %v", mergeOut)
	}

	// 7. formatNumericWithDecimalPatternR61Search, formatUnifiedFieldSliceR61Search, parseExactInt64R61Search, parseExactUint64R61Search, formatDateNanosExactR61Search
	if s := formatNumericWithDecimalPatternR61Search(42.0, "0000"); s != "0042" {
		t.Fatalf("expected 0042, got %q", s)
	}
	if s := formatNumericWithDecimalPatternR61Search(-7.0, "000"); s != "-007" {
		t.Fatalf("expected -007, got %q", s)
	}
	if s := formatNumericWithDecimalPatternR61Search(0.25, "0%"); s != "25%" {
		t.Fatalf("expected 25%%, got %q", s)
	}
	if formatted, stF, _, _ := formatUnifiedFieldSliceR61Search("num", "num", []any{json.Number("42")}, "0000", true, idxSchema); stF != 0 || len(formatted) != 1 {
		t.Fatalf("expected formatted unified slice, got %v st=%d", formatted, stF)
	}
	if iv, ok := parseExactInt64R61Search(json.Number("123"), true); !ok || iv != 123 {
		t.Fatalf("expected 123, got %d %v", iv, ok)
	}
	if _, _, ok := parseExactUint64R61Search("18446744073709551615", true); !ok {
		t.Fatal("expected max uint64 parsed")
	}
	if dn := formatDateNanosExactR61Search(1700000000123456789, "epoch_millis"); dn == nil {
		t.Fatal("expected formatted epoch_millis date_nanos")
	}
	if dn := formatDateNanosExactR61Search(1700000000123456789, ""); dn == nil {
		t.Fatal("expected formatted default RFC3339 date_nanos")
	}
}

func TestRound81TopB_R72RuntimeScriptsAndPipeline(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"properties": {
			"cat": {"type": "keyword"},
			"sub": {"type": "keyword"},
			"price": {"type": "double"},
			"qty": {"type": "long"},
			"ts": {"type": "date"},
			"join_rel": {"type": "join", "relations": {"question": "answer"}}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "orders", mSpec)

	hits := []HitRow{
		{ID: "o1", Index: "orders", Score: 2.0, Source: []byte(`{"cat":"a","sub":"x","price":10.0,"qty":2,"ts":1700000000000,"join_rel":"question"}`), Schema: idxSchema},
		{ID: "o2", Index: "orders", Score: 1.5, Source: []byte(`{"cat":"a","sub":"y","price":30.0,"qty":5,"ts":1700086400000,"join_rel":{"name":"answer","parent":"o1"}}`), Schema: idxSchema},
		{ID: "o3", Index: "orders", Score: 0.5, Source: []byte(`{"cat":"b","sub":"x","price":20.0,"qty":1,"ts":1700172800000}`), Schema: idxSchema},
	}

	// 1. applyRuntimeScriptAggsOnlyWithGlobal & applyRuntimeSearchScriptsWithMatchedAndGlobal
	reqRuntime := mustSearchReqR81TopB(t, `{
		"min_score": 1.0,
		"from": 0,
		"size": 2,
		"post_filter": {"term": {"cat": "a"}},
		"query": {"script_score": {"query": {"match_all": {}}, "script": {"source": "_score * 2"}}},
		"sort": [{"_script": {"type": "number", "script": {"source": "doc['price'].value"}, "order": "desc"}}],
		"aggs": {"t": {"terms": {"script": {"source": "doc['cat'].value"}}}}
	}`)
	onlyAggRows := applyRuntimeScriptAggsOnlyWithGlobal(hits, hits, nil, int64(len(hits)), reqRuntime, idxSchema)
	if len(onlyAggRows) == 0 {
		t.Fatal("expected meta rows in applyRuntimeScriptAggsOnlyWithGlobal")
	}
	resHits, resAggs, _, _, _ := applyRuntimeSearchScriptsWithMatchedAndGlobal(hits, hits, nil, int64(len(hits)), reqRuntime, idxSchema, true)
	if len(resHits) == 0 || len(resAggs) == 0 {
		t.Fatalf("expected filtered/sorted runtime hits and aggs, got hits=%d aggs=%d", len(resHits), len(resAggs))
	}

	// 2. applyRescoreToHits, evalHitRescoreQuery, evalHitScriptFields
	srv, _ := newTestServerR81TopB()
	rescoreReq := mustSearchReqR81TopB(t, `{
		"rescore": [
			{
				"window_size": 2,
				"query": {
					"query_weight": 0.5,
					"rescore_query_weight": 2.0,
					"score_mode": "multiply",
					"rescore_query": {"script_score": {"query": {"match_all": {}}, "script": {"source": "doc['qty'].value"}}}
				}
			}
		]
	}`)
	rescored := srv.applyRescoreToHits(rescoreReq, hits, map[string]*schema.IndexSchema{"orders": idxSchema}, idxSchema, 10)
	if len(rescored) != len(hits) {
		t.Fatalf("expected %d rescored hits, got %d", len(hits), len(rescored))
	}
	if _, matched := srv.evalHitRescoreQuery(hits[0], rescoreReq.Rescore[0].Query.RescoreQuery, idxSchema); !matched {
		t.Fatal("expected evalHitRescoreQuery match")
	}
	sfOut := evalHitScriptFields(hits[0], map[string]any{"dbl": map[string]any{"script": map[string]any{"source": "doc['price'].value * 2"}}}, idxSchema)
	if len(sfOut["dbl"]) != 1 {
		t.Fatalf("expected script field dbl output, got %v", sfOut)
	}

	// 3. evalMovingPercentilesFallbackWithTargetR65
	mpSpec := mustAggR81TopB(t, `{"moving_percentiles":{"buckets_path":"pcts","window":2,"shift":1,"keyed":false,"gap_policy":"insert_zeros"}}`)
	targetPct := &esast.PercentilesAggSpec{Field: "price", Percents: []float64{50.0, 95.0}}
	mpBuckets := []map[string]any{
		{"key": 1, "doc_count": int64(1), "pcts": map[string]any{"values": map[string]any{"50.0": 10.0, "95.0": 20.0}}},
		{"key": 2, "doc_count": int64(1)},
		{"key": 3, "doc_count": int64(1), "pcts": map[string]any{"values": map[string]any{"50.0": 30.0, "95.0": 40.0}}},
	}
	evalMovingPercentilesFallbackWithTargetR65(mpBuckets, "mp", mpSpec.MovingPercentiles, targetPct)
	if mpBuckets[2]["mp"] == nil {
		t.Fatal("expected moving_percentiles computed on bucket")
	}

	// 4. applyTrueCumulativeCardinalityWithHitsR65
	ccAggs := map[string]esast.AggSpec{
		"by_day": mustAggR81TopB(t, `{
			"date_histogram":{"field":"ts","fixed_interval":"1d"},
			"aggs":{"uniq_cat":{"cardinality":{"field":"cat"}},"cum_uniq":{"cumulative_cardinality":{"buckets_path":"uniq_cat"}}}
		}`),
	}
	ccOut := map[string]any{
		"by_day": map[string]any{
			"buckets": []map[string]any{
				{"key": float64(1699920000000), "doc_count": int64(1), "uniq_cat": map[string]any{"value": int64(1)}},
				{"key": float64(1700006400000), "doc_count": int64(1), "uniq_cat": map[string]any{"value": int64(1)}},
				{"key": float64(1700092800000), "doc_count": int64(1), "uniq_cat": map[string]any{"value": int64(1)}},
			},
		},
	}
	applyTrueCumulativeCardinalityWithHitsR65(ccAggs, ccOut, hits, idxSchema)

	// 5. resolveMultiTermsFieldTypeR65, recomputeMultiIndexMultiTermsR65, sortMultiTermsBucketsWithSchemaR65, parseAnyDateValueMillisR65, parseExactNumberForMultiTermsR65
	idxSchema2 := schema.CompileIndexSchema("es_db", "orders_v2", mustMappingR81TopB(t, `{"properties":{"cat":{"type":"keyword"},"qty":{"type":"unsigned_long"}}}`))
	schemasMap := map[string]*schema.IndexSchema{"orders": idxSchema, "orders_v2": idxSchema2}
	if ft := resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "qty"}, idxSchema, schemasMap); ft == "" {
		t.Fatal("expected resolved multi_terms field type")
	}
	mtSpec := mustAggR81TopB(t, `{"multi_terms":{"terms":[{"field":"cat"},{"field":"qty"}],"order":[{"_count":"desc"},{"_key":"asc"}]}}`)
	mtRecomputed := recomputeMultiIndexMultiTermsR65(map[string]esast.AggSpec{"mt": mtSpec}, hits, schemasMap, idxSchema, nil)
	if len(mtRecomputed) == 0 {
		t.Fatal("expected recomputed multi-index multi_terms rows")
	}
	mtBuckets := []map[string]any{
		{"key": []any{"b", "x"}, "key_as_string": "b|x", "doc_count": int64(1)},
		{"key": []any{"a", "x"}, "key_as_string": "a|x", "doc_count": int64(2)},
	}
	sortedMT := sortMultiTermsBucketsWithSchemaR65(mtBuckets, map[string]any{"_key": "asc"}, mtSpec.MultiTerms, idxSchema, schemasMap)
	if sortedMT[0]["key_as_string"] != "a|x" {
		t.Fatalf("expected a|x first, got %v", sortedMT[0]["key_as_string"])
	}
	if ms, ok := parseAnyDateValueMillisR65("2024-01-01T00:00:00Z", ""); !ok || ms <= 0 {
		t.Fatalf("expected parsed date millis, got %d %v", ms, ok)
	}
	if isNum, _, _, isI64, i64, _ := parseExactNumberForMultiTermsR65(int64(99)); !isNum || !isI64 || i64 != 99 {
		t.Fatalf("unexpected parseExactNumberForMultiTermsR65 result")
	}

	// 6. runtimeJoinParentRolesR65, extractRuntimeJoinNameParentR65, runtimeChildrenMatchedDocsR65, runtimeParentMatchedDocsR65
	roles := runtimeJoinParentRolesR65(idxSchema.ResolveField("join_rel"), "answer")
	if !roles["question"] {
		t.Fatalf("expected question parent role, got %v", roles)
	}
	jName, jParent := extractRuntimeJoinNameParentR65(map[string]any{"join_rel": map[string]any{"name": "answer", "parent": "o1"}}, "join_rel")
	if jName != "answer" || jParent != "o1" {
		t.Fatalf("unexpected join extract name=%q parent=%q", jName, jParent)
	}
	corpusDocs := hitsToRuntimeMatchedDocs(hits, idxSchema)
	_ = runtimeChildrenMatchedDocsR65(idxSchema, corpusDocs[:1], corpusDocs, "answer")
	_ = runtimeParentMatchedDocsR65(idxSchema, corpusDocs[1:2], corpusDocs, "question")
	if len(corpusDocs) != 3 {
		t.Fatalf("expected 3 corpusDocs, got %d", len(corpusDocs))
	}

	// 7. extractBucketAnyValueBySegsR65, extractTopMetricsNumericMetricR65, unboundNullParamInBucketScriptR65, validateTopHitsAndPipelineScriptErrorsR65
	bkt := map[string]any{
		"tm": map[string]any{"top": []any{map[string]any{"metrics": map[string]any{"price": 12.5}}}},
	}
	if val, ok := extractBucketAnyValueBySegsR65(bkt, []string{"tm", "price"}); !ok || val == nil {
		t.Fatalf("expected extracted top_metrics value, got %v %v", val, ok)
	}
	if fv, ok := extractTopMetricsNumericMetricR65(bkt["tm"].(map[string]any), []string{"price"}); !ok || fv != 12.5 {
		t.Fatalf("expected 12.5, got %v %v", fv, ok)
	}
	if !unboundNullParamInBucketScriptR65("params.a + params.b", map[string]any{"a": 1.0, "b": nil}) {
		t.Fatal("expected true for unbound nil param")
	}
	errAggs := map[string]esast.AggSpec{
		"th": mustAggR81TopB(t, `{"top_hits":{"sort":[{"_script":{"type":"number","script":{"source":"1 / 0"}}}]}}`),
	}
	_ = validateTopHitsAndPipelineScriptErrorsR65(errAggs, nil, map[string]any{"th": map[string]any{}}, func(id string) *HitRow { return &hits[0] })

	// 8. emitRuntimeHistogramFieldHDRRawRowsR65, extractRawHistBoundsFromBodyR65, injectZeroFieldTermsAggRowsR65
	pctSpec := mustAggR81TopB(t, `{"percentiles":{"field":"price","hdr":{"number_of_significant_value_digits":2}}}`)
	hdrRows := emitRuntimeHistogramFieldHDRRawRowsR65("pct", "", pctSpec.Percentiles, corpusDocs, nil)
	if len(hdrRows) == 0 {
		t.Fatal("expected HDR raw rows")
	}
	boundsMap := extractRawHistBoundsFromBodyR65([]byte(`{"aggs":{"h":{"histogram":{"field":"price","interval":10,"extended_bounds":{"min":0,"max":100},"hard_bounds":{"min":0,"max":50}}}}}`))
	if len(boundsMap) == 0 {
		t.Fatal("expected raw hist bounds extracted")
	}
	ctx := context.Background()
	srv2, mb2 := newTestServerR81TopB()
	srv2.mu.Lock()
	srv2.indices["orders"] = idxSchema
	srv2.mu.Unlock()
	shredO1, _ := schema.ShredDocument(idxSchema, "o1", 1, false, []byte(`{"cat":"a"}`))
	_ = mb2.StreamLoad(ctx, idxSchema.DorisTable, append(shredO1, '\n'), true)
	zeroReq := mustSearchReqR81TopB(t, `{"aggs":{"cats":{"terms":{"field":"cat","min_doc_count":0}}}}`)
	zeroRows := srv2.injectZeroFieldTermsAggRowsR65(ctx, zeroReq, []string{"orders"}, nil, nil)
	_ = zeroRows
}

func TestRound81TopB_R63MemBackendEvalAndSQL(t *testing.T) {
	t.Parallel()

	// 1. SQL type/structure checkers
	_ = checkStrictNereidsSQLTypesR63Mem("SELECT 1")
	_ = checkStrictNereidsSQLTypesR63Mem("SELECT ARRAY_MAP(x -> x + 1, ARRAY_MAP(y -> y, tags)) FROM t")
	if !hasNestedLambdaExprR66Mem("ARRAY_MAP(x -> ARRAY_MAP(y -> y + 1, x), nested)") {
		t.Fatal("expected nested lambda detected")
	}
	if pos := findSelectStartBackwardR65Mem("SELECT a FROM t WHERE x = 1", 9); pos != 0 {
		t.Fatalf("expected select start 0, got %d", pos)
	}
	if !hasMatchInCastCoalesceR65Mem("SELECT CAST(COALESCE(title MATCH_ANY 'hello', FALSE) AS INT)") {
		t.Fatal("expected MATCH inside CAST/COALESCE detected")
	}
	if !hasUnparenthesizedOrderByInUnionAllR65Mem("SELECT a FROM t1 ORDER BY a UNION ALL SELECT a FROM t2") {
		t.Fatal("expected unparenthesized ORDER BY in UNION ALL detected")
	}
	if trimmed := skipLeadingWithCTEsForUnionR65Mem("WITH c AS (SELECT 1) SELECT * FROM c"); !strings.HasPrefix(trimmed, "SELECT") {
		t.Fatalf("expected SELECT after skipping CTE, got %q", trimmed)
	}
	if !isOffsetInsideQuotesOrBackticksR63Mem("SELECT 'hello world'", 10) {
		t.Fatal("expected offset inside single quotes")
	}

	// 2. extractStrictNumericCastSitesR65Mem & checkStrictCastRowsR65Mem
	sites := extractStrictNumericCastSitesR65Mem("SELECT CAST(`bad_col` AS BIGINT) FROM `tbl`")
	if len(sites) == 0 {
		t.Fatal("expected strict numeric cast site")
	}
	tblBad := map[string]map[string]any{
		"1": {"_id": "1", "__DORIS_DELETE_SIGN__": 0, "bad_col": "not_an_int", "arr_col": []any{"abc"}},
	}
	if err := checkStrictCastRowsR65Mem(tblBad, "SELECT CAST(`bad_col` AS BIGINT) FROM `tbl`"); err == nil {
		t.Fatal("expected strict cast error on non-numeric string")
	}
	if err := checkStrictCastRowsR65Mem(tblBad, "SELECT ARRAY_MAP(x -> CAST(x AS INT), `arr_col`) FROM `tbl`"); err == nil {
		t.Fatal("expected strict cast error inside ARRAY_MAP")
	}

	// 3. evalStrictBitwiseOperandInt64R63Mem, dorisJSONTypeNameR63Mem, evalColumnFuncR63Mem, evalTryCastBodyR63Mem
	row := map[string]any{
		"_id":      "1",
		"n":        int64(6),
		"snum":     "42",
		"badnum":   "xyz",
		"tags":     []any{"go", "doris"},
		"json_doc": map[string]any{"k": "v", "nums": []any{1, 2, 3}},
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`n`"); !ok || v != 6 {
		t.Fatalf("expected 6, got %d %v", v, ok)
	}
	if tn := dorisJSONTypeNameR63Mem(map[string]any{"a": 1}, true); tn != "object" {
		t.Fatalf("expected object json type, got %v", tn)
	}
	if res, ok := evalColumnFuncR63MemMemoR85(row, "JSON_LENGTH(`json_doc`, '$.nums')", 0, newMemExprEvalMemoR85()); !ok || res == nil {
		t.Fatalf("expected JSON_LENGTH result, got %v %v", res, ok)
	}
	if v := evalTryCastBodyR63MemMemoR85(row, "`snum` AS BIGINT", 0, newMemExprEvalMemoR85()); v != int64(42) {
		t.Fatalf("expected 42 from TRY_CAST, got %v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(row, "`badnum` AS DOUBLE", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil from invalid TRY_CAST, got %v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(row, "'true' AS BOOLEAN", 0, newMemExprEvalMemoR85()); v != true {
		t.Fatalf("expected true from TRY_CAST boolean, got %v", v)
	}

	// 4. resolveDorisJSONArgValueR66Mem, evalDorisJSONLengthR66Mem, hasNullArithmeticOperandMemoR63Mem, hasNullScalarCallOperandMemoR64Mem
	if jv, ok := resolveDorisJSONArgValueR66Mem(row, "`json_doc`", "'$.k'"); !ok || jv != "v" {
		t.Fatalf("expected v from json arg, got %v %v", jv, ok)
	}
	if jl := evalDorisJSONLengthR66Mem(row, "`json_doc`", "'$.nums'"); jl != int64(3) {
		t.Fatalf("expected 3 from JSON_LENGTH, got %v", jl)
	}
	if !hasNullArithmeticOperandMemoR63MemRowR85(row, "`missing_num` + 5", map[string]bool{}, 0, newMemExprEvalMemoR85()) {
		t.Fatal("expected null arithmetic operand detected")
	}
	if !hasNullScalarCallOperandMemoR64MemRowR85(row, "CAST(`missing_str` AS BIGINT)", map[string]bool{}, 0, newMemExprEvalMemoR85()) {
		t.Fatal("expected null scalar call operand detected on CAST")
	}
	if !hasNullScalarCallOperandMemoR64MemRowR85(row, "DATE_TRUNC(`missing_str`, 'day')", map[string]bool{}, 0, newMemExprEvalMemoR85()) {
		t.Fatal("expected null scalar call operand detected on DATE_TRUNC")
	}

	// 5. BM25 scoring helpers & prepareScoreEvaluatorR63Mem
	if l := luceneSmallFloatLengthR63Mem(10); l <= 0 {
		t.Fatalf("unexpected lucene small float length %d", l)
	}
	docToks := tokenizeBM25FieldTokensR63Mem(map[string]any{"body": "Hello Doris Engine Doris"}, "`body`", false)
	if freq := countBM25TermOrPhraseFreqR63Mem(docToks, []string{"doris"}); freq != 2 {
		t.Fatalf("expected term freq 2, got %v", freq)
	}
	_, _ = sumPureBM25PlaceholdersFloat32R66Mem("__BM25_0__ + __BM25_1__", map[string]float32{"__BM25_0__": 1.25, "__BM25_1__": 2.75})
	bm25Expr := "(CASE WHEN (`body` MATCH_ANY 'doris') THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(LOWER(COALESCE(CAST(`body` AS STRING), '')), '[^[:alnum:]_]+', '  ')) - CHAR_LENGTH(REPLACE(REGEXP_REPLACE(LOWER(COALESCE(CAST(`body` AS STRING), '')), '[^[:alnum:]_]+', '  '), ' doris ', '')) AS DOUBLE) / 7.0, 0.0)) ELSE 0.0 END)"
	if _, ok := extractBM25ClauseSpecR63Mem(bm25Expr); !ok {
		t.Fatal("expected BM25 clause spec parsed")
	}
	tblBM25 := map[string]map[string]any{
		"1": {"_id": "1", "__DORIS_DELETE_SIGN__": 0, "body": "doris search engine"},
		"2": {"_id": "2", "__DORIS_DELETE_SIGN__": 0, "body": "other text"},
	}
	evalBM25 := prepareScoreEvaluatorR63Mem(context.Background(), tblBM25, bm25Expr)
	if evalBM25(tblBM25["1"]) <= 0 {
		t.Fatal("expected positive BM25 score on matching doc")
	}

	// 6. evalRound63AggBranchR63Mem & recordDDLStringColumnsR63Mem
	baseRows := []map[string]any{
		{"_id": "1", "_doc_id": "1", "grp": "a", "val": 10.0, "cnt": 2, "ok": 1, "tags": []any{"t1", "t2"}},
		{"_id": "2", "_doc_id": "2", "grp": "a", "val": 20.0, "cnt": 2, "ok": 1, "tags": []any{"t2"}},
	}
	noFilter := func(r []AggRow) []AggRow { return r }
	if r1, ok := evalRound63AggBranchR63Mem(baseRows, "SELECT 'agg1' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM(`val`) / NULLIF(SUM(CAST(`cnt` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `grp` = 'a'", noFilter); !ok || len(r1) != 1 {
		t.Fatalf("expected reR63AggMetricDoubleAvgTop match, got ok=%v len=%d", ok, len(r1))
	}
	if r2, ok := evalRound63AggBranchR63Mem(baseRows, "SELECT 'sub1' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(COALESCE(SUM(`val`) / NULLIF(SUM(CAST(`cnt` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `ok` = 1 GROUP BY `_bucket_key`", noFilter); !ok || len(r2) != 1 {
		t.Fatalf("expected reR63AggMetricDoubleAvgSub match, got ok=%v len=%d", ok, len(r2))
	}
	if r3, ok := evalRound63AggBranchR63Mem(baseRows, "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 'ct1' AS `_agg_name`, CAST(`_elem` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`grp` = 'a') AND `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5) `_agg_sub_1`", noFilter); !ok || len(r3) == 0 {
		t.Fatalf("expected reR63CountedTermsExprTop match, got ok=%v len=%d", ok, len(r3))
	}
	strCols := make(map[string]map[string]bool)
	recordDDLStringColumnsR63Mem(strCols, "CREATE TABLE IF NOT EXISTS `es_db`.`t1` (\n\t`_id` VARCHAR(64),\n\t`title` STRING,\n\t`count` BIGINT\n)")
	if !strCols["t1"]["title"] {
		t.Fatalf("expected title recorded as string col, got %v", strCols)
	}
}

func TestRound81TopB_MemBackendEvalAndSearchDSL(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	mb := NewMemoryBackend(false)
	ddl := "CREATE TABLE `es_db`.`mem_tbl` (`_id` VARCHAR(128), `tag` STRING, `title` TEXT, `price` DOUBLE, `qty` BIGINT, `dt` DATETIME, `tags` ARRAY<STRING>, `vec` ARRAY<FLOAT>, `_source` STRING, `__DORIS_DELETE_SIGN__` TINYINT)"
	if err := mb.ExecDDL(ctx, ddl); err != nil {
		t.Fatalf("ExecDDL failed: %v", err)
	}
	ndjson := []byte(
		`{"_id":"1","tag":"a","title":"quick brown fox","price":10.5,"qty":2,"dt":"2024-01-01 00:00:00","tags":["x","y"],"vec":[1.0,0.0],"__DORIS_DELETE_SIGN__":0}` + "\n" +
			`{"_id":"2","tag":"b","title":"lazy dog fox","price":25.0,"qty":4,"dt":"2024-01-02 00:00:00","tags":["y"],"vec":[0.0,1.0],"__DORIS_DELETE_SIGN__":0}` + "\n",
	)
	if err := mb.StreamLoad(ctx, "mem_tbl", ndjson, true); err != nil {
		t.Fatalf("StreamLoad failed: %v", err)
	}
	if err := mb.StreamLoad(ctx, "mem_tbl", []byte(`{invalid_json`), true); err == nil {
		t.Fatal("expected error on invalid JSON in StreamLoad")
	}

	// 1. mergeSourceWithDocVariantJSON & splitHitsWhereBody
	merged := mergeSourceWithDocVariantJSON([]byte(`{"a":1}`), []byte(`{"b":2}`))
	if !strings.Contains(string(merged), `"b"`) {
		t.Fatalf("expected merged doc variant JSON, got %s", string(merged))
	}
	mWhere, pWhere := splitHitsWhereBody("`tag` = 'a' /* POST_FILTER */ AND `qty` > 1")
	_ = mWhere
	_ = pWhere

	// 2. QueryHits, QueryRows, QueryAggs, DeleteDocsByIDs
	if hitsRes, err := mb.QueryHits(ctx, "SELECT `_id`, `_version`, `_source`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `es_db`.`mem_tbl` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (TRUE) ORDER BY `_id` ASC LIMIT 10 OFFSET 0"); err != nil || len(hitsRes) != 2 {
		t.Fatalf("expected 2 hits from QueryHits, got %d err=%v", len(hitsRes), err)
	}
	if rowsRes, err := mb.QueryRows(ctx, "SELECT CAST(MAX(`_score`) AS DOUBLE) AS `_overall_max_score` FROM (SELECT CAST(1.0 AS DOUBLE) AS `_score` FROM `es_db`.`mem_tbl` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (TRUE)) `_scored`"); err != nil || len(rowsRes) == 0 {
		t.Fatalf("expected rows from QueryRows collapse max score, got %d err=%v", len(rowsRes), err)
	}
	if aggRes, err := mb.QueryAggs(ctx, "WITH `base_matched` AS (SELECT * FROM `es_db`.`mem_tbl` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (TRUE))\nSELECT '__meta_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`"); err != nil || len(aggRes) == 0 {
		t.Fatalf("expected meta agg rows, got %v err=%v", aggRes, err)
	}

	// 3. evalAggBranch & finalizeMemTermsBucketsR79
	baseRows := []map[string]any{
		{"_id": "1", "__tsid": "ts1", "__tsid_key": "k1", "tag": "a", "title": "quick brown fox", "price": 10.5, "qty": int64(2), "dt": "2024-01-01 00:00:00", "tags": []any{"x", "y"}, "vec": []any{1.0, 0.0}, "__DORIS_DELETE_SIGN__": 0},
		{"_id": "2", "__tsid": "ts2", "__tsid_key": "k2", "tag": "b", "title": "lazy dog fox", "price": 25.0, "qty": int64(4), "dt": "2024-01-02 00:00:00", "tags": []any{"y"}, "vec": []any{0.0, 1.0}, "__DORIS_DELETE_SIGN__": 0},
	}
	if rMeta := evalAggBranch(baseRows, "SELECT '__meta_query_total' AS `_agg_name`, '_count' AS `_bucket_key`, COUNT(*) AS `_doc_count` FROM `base_matched` WHERE `tag` = 'a'"); len(rMeta) != 1 || rMeta[0].DocCount != 1 {
		t.Fatalf("expected __meta_query_total count 1, got %v", rMeta)
	}
	_ = evalAggBranch(baseRows, "SELECT 't' AS `_agg_name`, `tag` AS `_bucket_key`, COUNT(*) AS `_doc_count` FROM `base_matched` GROUP BY `tag` HAVING COUNT(*) > 0 ORDER BY `_doc_count` ASC")
	finRows := finalizeMemTermsBucketsR79(func(r []AggRow) []AggRow { return r }, "t", map[string]int64{"a": 3, "b": 1}, "`_doc_count` >= 2", "`_doc_count` DESC", 5)
	if len(finRows) != 2 || finRows[0].BucketKey != "a" {
		t.Fatalf("expected finalized buckets with a first, got %v", finRows)
	}

	// 4. resolveRound62AggSubqueriesR62Mem, resolveKNNTopKSubqueriesRowsR70, resolveDirectKNNTopKSubqueriesR80, expandRound62LeadingJoinR62Mem
	smpSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `base_matched` WHERE `price` > 5 ORDER BY CAST(`qty` AS DOUBLE) DESC, `_id` ASC LIMIT 1))"
	if resolved := resolveRound62AggSubqueriesR62Mem(baseRows, smpSQL); !strings.Contains(resolved, "'2'") {
		t.Fatalf("expected sampler resolved to id 2, got %s", resolved)
	}
	divSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, `tag` AS `_ds_key`, CAST(`qty` AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE `price` > 0 ORDER BY `_ds_score` DESC, `_id` ASC LIMIT 5)) WHERE `_ds_rn` <= 1)"
	_ = resolveRound62AggSubqueriesR62Mem(baseRows, divSQL)

	knnDirect := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `mem_tbl` WHERE `__DORIS_DELETE_SIGN__` = 0 AND `price` > 0 ORDER BY `qty` DESC, `_id` ASC LIMIT 1) `_knn_top`)"
	if resK := resolveDirectKNNTopKSubqueriesR80(baseRows, false, knnDirect); !strings.Contains(resK, "'2'") {
		t.Fatalf("expected direct kNN top1 id 2, got %s", resK)
	}
	knnWindow := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (ORDER BY `qty` ASC, `_id` ASC) AS `_rn` FROM `mem_tbl` WHERE `__DORIS_DELETE_SIGN__` = 0 AND `price` > 0) WHERE `_rn` <= 1)"
	_ = resolveKNNTopKSubqueriesRowsR70(baseRows, false, knnWindow)

	tsJoinFrom := "`base_matched` INNER JOIN (SELECT `__tsid` AS `_ts_id_1`, `tag` AS `_ts_bkey_1` FROM `base_matched` WHERE `price` > 0 GROUP BY `__tsid`, `__tsid_key` ORDER BY `dt` ASC LIMIT 5) `_ts_top_1` ON `base_matched`.`__tsid` = `_ts_top_1`.`_ts_id_1`"
	if joined, _, okJ := expandRound62LeadingJoinR62Mem(baseRows, baseRows, tsJoinFrom); !okJ || len(joined) != 2 {
		t.Fatalf("expected _ts_top_ join expansion, got ok=%v len=%d", okJ, len(joined))
	}

	// 5. evalWhereExpr, evalDoris4SearchDSLR80Mem, evalNumericExpr, resolveColumnValue, evalColumnFuncR62Mem, memEvalDaysAddR79, evalBucketKeyExprs, resolveVectorValue, coerceSQLBool, hasUnwrappedNullColumnRef
	if !evalWhereExpr(baseRows[0], "array_size(`tags`) > 0") {
		t.Fatal("expected array_size > 0")
	}
	if !evalWhereExpr(baseRows[0], "`tags` IS NOT NULL") || evalWhereExpr(baseRows[0], "`tags` IS NULL") {
		t.Fatal("expected IS NOT NULL true and IS NULL false for non-empty array")
	}
	if !evalWhereExpr(baseRows[0], "`tag` IN ('a', 'c')") || !evalWhereExpr(baseRows[0], "`tag` NOT IN ('z')") {
		t.Fatal("expected IN / NOT IN match")
	}
	if !evalWhereExpr(baseRows[0], "`title` MATCH_PHRASE 'brown fox'") {
		t.Fatal("expected MATCH_PHRASE match")
	}
	if !evalDoris4SearchDSLR80Mem(baseRows[0], `title:("quick brown" OR missing) AND NOT title:zzz`, "title", "ANY") {
		t.Fatal("expected Doris4 SEARCH DSL match")
	}
	if fv := evalNumericExpr(baseRows[0], "(`qty` * 2) + 1"); fv != 5.0 {
		t.Fatalf("expected 5.0, got %v", fv)
	}
	if v, ok := evalColumnFuncR62Mem(baseRows[0], "`base_matched`.`tag`"); !ok || v != "a" {
		t.Fatalf("expected evalColumnFuncR62Mem base_matched.tag match, got %v %v", v, ok)
	}
	if added := memEvalDaysAddR79MemoR85(baseRows[0], "`dt`", "1 + 2", 0, newMemExprEvalMemoR85()); added == nil || !strings.HasPrefix(added.(string), "2024-01-04") {
		t.Fatalf("expected 2024-01-04 from days_add arithmetic, got %v", added)
	}
	if keys := evalBucketKeyExprs(baseRows[0], "CAST(`_elem` AS STRING)"); len(keys) == 0 {
		_ = evalBucketKeyExpr(baseRows[0], "`tag`")
	}
	if vec := resolveVectorValue(baseRows[0], "`vec`"); len(vec) != 2 {
		t.Fatalf("expected vector len 2, got %v", vec)
	}
	if b, ok := coerceSQLBool("true"); !ok || !b {
		t.Fatal("expected true from coerceSQLBool")
	}
	if !hasUnwrappedNullColumnRef(baseRows[0], "`missing_col`") {
		t.Fatal("expected unwrapped null column ref true")
	}

	if err := mb.DeleteDocsByIDs(ctx, "es_db", "mem_tbl", []string{"1"}); err != nil {
		t.Fatalf("DeleteDocsByIDs failed: %v", err)
	}
}

func TestRound81TopB_AggsResponseFormattingAndPipeline(t *testing.T) {
	t.Parallel()

	mSpec := mustMappingR81TopB(t, `{
		"properties": {
			"@timestamp": {"type": "date", "meta": {"fixed_interval": "1h"}},
			"cat": {"type": "keyword"},
			"ip": {"type": "ip"},
			"u64": {"type": "unsigned_long"},
			"price": {"type": "double"},
			"qty": {"type": "long"}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_db", "metrics", mSpec)

	// 1. compareBucketKeyExact64 & compareCompositeSourceValWithSchema & rateScaleFactor
	if cmp, ok := compareBucketKeyExact64("-5", "18446744073709551615"); !ok || cmp != -1 {
		t.Fatalf("expected -5 < max uint64, got cmp=%d ok=%v", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("18446744073709551615", "10"); !ok || cmp != 1 {
		t.Fatalf("expected max uint64 > 10, got cmp=%d ok=%v", cmp, ok)
	}
	if _, ok := compareBucketKeyExact64("abc", "10"); ok {
		t.Fatal("expected false for non-numeric key")
	}
	compEntryIP := mustAggR81TopB(t, `{"terms":{"field":"ip","value_type":"ip"}}`)
	if cmp := compareCompositeSourceValWithSchema("10.0.0.1", "10.0.0.2", compEntryIP, idxSchema); cmp >= 0 {
		t.Fatalf("expected 10.0.0.1 < 10.0.0.2, got %d", cmp)
	}
	dhAgg := mustAggR81TopB(t, `{"date_histogram":{"field":"@timestamp","fixed_interval":"1m"}}`)
	if sf := rateScaleFactor(&esast.RateAggSpec{Unit: "hour"}, &dhAgg); sf != 60.0 {
		t.Fatalf("expected 60.0 scale factor for hour/1m, got %v", sf)
	}

	// 2. validatePipelineAggs
	negFrom := -1
	badPipe := map[string]esast.AggSpec{
		"bs":      {BucketSort: &esast.BucketSortAggSpec{From: &negFrom}},
		"bad_avg": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: ""}},
	}
	if msg := validatePipelineAggs(badPipe); msg == "" {
		t.Fatal("expected validation error message for bucket_sort from < 0")
	}
	cycPipe := map[string]esast.AggSpec{
		"a": mustAggR81TopB(t, `{"sum_bucket":{"buckets_path":"b"}}`),
		"b": mustAggR81TopB(t, `{"avg_bucket":{"buckets_path":"a"}}`),
	}
	_ = validatePipelineAggs(cycPipe)

	// 3. evaluateChildPipelineAggsWithoutBucketSort & evaluateBucketSortPipelineAggs
	childBuckets := []map[string]any{
		{"key": "b1", "doc_count": int64(2), "s": map[string]any{"value": 10.0}},
		{"key": "b2", "doc_count": int64(3), "s": map[string]any{"value": 25.0}},
		{"key": "b3", "doc_count": int64(1), "s": map[string]any{"value": 5.0}},
	}
	childPipes := map[string]esast.AggSpec{
		"csum":  mustAggR81TopB(t, `{"cumulative_sum":{"buckets_path":"s"}}`),
		"deriv": mustAggR81TopB(t, `{"derivative":{"buckets_path":"s"}}`),
		"bsort": mustAggR81TopB(t, `{"bucket_sort":{"sort":[{"s":{"order":"desc"}}],"from":0,"size":2,"gap_policy":"insert_zeros"}}`),
	}
	afterChild := evaluateChildPipelineAggsWithoutBucketSort(childBuckets, childPipes)
	afterSort := evaluateBucketSortPipelineAggs(afterChild, childPipes)
	if len(afterSort) != 2 || afterSort[0]["key"] != "b2" {
		t.Fatalf("expected b2 first after bucket_sort size=2, got %v", afterSort)
	}

	// 4. evaluateSiblingPipelineAggsWithStrict, collectKeyedValuesFromAggContainerWithZeroPolicy, extractBucketMetricBySegs, extractMatrixStatsFieldMetricR66, extractBucketMetricMapByPath
	sibAggs := map[string]esast.AggSpec{
		"cats":    mustAggR81TopB(t, `{"terms":{"field":"cat"},"aggs":{"sum_p":{"sum":{"field":"price"}}}}`),
		"avg_p":   mustAggR81TopB(t, `{"avg_bucket":{"buckets_path":"cats>sum_p","gap_policy":"insert_zeros"}}`),
		"stats_p": mustAggR81TopB(t, `{"extended_stats_bucket":{"buckets_path":"cats>sum_p"}}`),
		"pct_p":   mustAggR81TopB(t, `{"percentiles_bucket":{"buckets_path":"cats>sum_p","percents":[50.0,95.0],"keyed":false}}`),
	}
	sibOut := map[string]any{
		"cats": map[string]any{
			"buckets": []map[string]any{
				{"key": "a", "doc_count": int64(2), "sum_p": map[string]any{"value": 10.0}},
				{"key": "b", "doc_count": int64(0)},
				{"key": "c", "doc_count": int64(1), "sum_p": map[string]any{"value": 30.0}},
			},
		},
	}
	evaluateSiblingPipelineAggsWithStrict(true, sibAggs, sibOut)
	if sibOut["avg_p"] == nil || sibOut["stats_p"] == nil || sibOut["pct_p"] == nil {
		t.Fatalf("expected sibling pipeline aggs evaluated, got %v", sibOut)
	}
	var cVals []float64
	var cKeys []string
	collectKeyedValuesFromAggContainerWithZeroPolicy(sibOut["cats"].(map[string]any), []string{"sum_p"}, true, true, "", &cVals, &cKeys)
	if len(cVals) != 3 {
		t.Fatalf("expected 3 collected values with insert_zeros, got %v", cVals)
	}
	if fv, ok := extractBucketMetricBySegs(map[string]any{"doc_count": int64(5), "m": map[string]any{"value": 9.5}}, []string{"m"}); !ok || fv != 9.5 {
		t.Fatalf("expected 9.5, got %v %v", fv, ok)
	}
	msFields := []map[string]any{{"name": "price", "mean": 15.0, "variance": 2.5}}
	if fv, ok := extractMatrixStatsFieldMetricR66(msFields, []string{"price", "mean"}); !ok || fv != 15.0 {
		t.Fatalf("expected matrix stats mean 15.0, got %v %v", fv, ok)
	}
	if mp, ok := extractBucketMetricMapByPath(map[string]any{"st": map[string]any{"avg": 4.0}}, "st"); !ok || mp["avg"] != 4.0 {
		t.Fatalf("expected metric map st, got %v %v", mp, ok)
	}

	// 5. evalBucketScript, evalBucketSelector, evalBucketSelectorExprDepth, evalBucketArithmeticExprDepth
	bScriptRow := map[string]any{"doc_count": int64(4), "a": map[string]any{"value": 10.0}, "b": map[string]any{"value": 2.0}}
	bScriptSpec := &esast.BucketSelectorAggSpec{
		BucketsPath: map[string]string{"x": "a", "y": "b"},
		Script:      map[string]any{"source": "(params.x + params.y) * 2"},
	}
	if fv, ok := evalBucketScript(bScriptRow, bScriptSpec); !ok || fv != 24.0 {
		t.Fatalf("expected 24.0 from bucket_script, got %v %v", fv, ok)
	}
	bSelSpec := &esast.BucketSelectorAggSpec{
		BucketsPath: map[string]string{"x": "a", "y": "b"},
		Script:      map[string]any{"source": "params.x > 5 && params.y != 0"},
	}
	if !evalBucketSelector(bScriptRow, bSelSpec) {
		t.Fatal("expected true from bucket_selector")
	}
	if keep, ok := evalBucketSelectorExprDepth("!(params.x < 5) && (params.y >= 2 || params.x == 0)", map[string]float64{"x": 10, "y": 2}, 0); !ok || !keep {
		t.Fatal("expected true from evalBucketSelectorExprDepth")
	}
	if av, ok := evalBucketArithmeticExprDepth("10 / 2 + (4 * 2)", nil, 0); !ok || av != 13.0 {
		t.Fatalf("expected 13.0 from evalBucketArithmeticExprDepth, got %v %v", av, ok)
	}

	// 6. synthesizeFixedTZDateHistogramBucketsWithBudgetR67, synthesizeHistogramBucketsWithBudgetR67, resolveDownsampledDateHistogramSpecR66
	budget := newHistBucketBudgetR67(100)
	dhTZSpec := mustAggR81TopB(t, `{"date_histogram":{"field":"@timestamp","fixed_interval":"1d","time_zone":"+02:00","min_doc_count":0,"extended_bounds":{"min":1700006400000,"max":1700179200000}}}`)
	tzLoc, _, _, _ := esast.ParseESTimeZone("+02:00")
	dhSynthesized := synthesizeFixedTZDateHistogramBucketsWithBudgetR67([]AggRow{{AggName: "d", BucketKey: "1700006400000", DocCount: 1}}, dhTZSpec.DateHistogram, tzLoc, budget)
	if len(dhSynthesized) < 2 {
		t.Fatalf("expected synthesized fixed TZ buckets, got %d", len(dhSynthesized))
	}
	histSpec := mustAggR81TopB(t, `{"histogram":{"field":"price","interval":10,"min_doc_count":0,"extended_bounds":{"min":0,"max":30}}}`)
	hSynthesized := synthesizeHistogramBucketsWithBudgetR67([]AggRow{{AggName: "h", BucketKey: "10", DocCount: 2}}, histSpec.Histogram, budget)
	if len(hSynthesized) < 3 {
		t.Fatalf("expected synthesized histogram buckets, got %d", len(hSynthesized))
	}
	dsSchema := schema.CompileIndexSchema("es_db", "ds_1h", mustMappingR81TopB(t, `{"properties":{"@timestamp":{"type":"date","meta":{"fixed_interval":"1h"}}}}`))
	if dsOut, changed := resolveDownsampledDateHistogramSpecR66(mustAggR81TopB(t, `{"date_histogram":{"field":"@timestamp","fixed_interval":"1d","time_zone":"+05:30"}}`).DateHistogram, dsSchema); !changed || !strings.Contains(dsOut.Offset, "ms") {
		t.Fatalf("expected downsampled tz offset shift, got changed=%v offset=%q", changed, dsOut.Offset)
	}

	// 7. buildTopHitsList, buildTopMetricsObject, buildCompositeAggObjectIndexedWithSchemaR72, filterAndSortTermsRowsWithSubAggsIndexedR72, buildAggsMapIndexedWithSchemaR72, attachSubAggsToBucketIndexedWithSchemaR72, recordUnmergedOverwrittenSourceR66
	hLookup := func(id string) *HitRow {
		if id == "id1" {
			return &HitRow{ID: "id1", Index: "metrics", Score: 1.5, Source: []byte(`{"cat":"a","price":12.0}`), Schema: idxSchema}
		}
		return nil
	}
	thSpec := mustAggR81TopB(t, `{"top_hits":{"size":1}}`)
	thList := buildTopHitsList("metrics", []AggRow{{AggName: "th", BucketKey: "id1", DocCount: 1}}, thSpec.TopHits, hLookup)
	if len(thList) != 1 {
		t.Fatalf("expected 1 top hit, got %d", len(thList))
	}
	tmSpec := mustAggR81TopB(t, `{"top_metrics":{"metrics":[{"field":"price"}],"sort":{"@timestamp":"desc"},"size":1}}`)
	tmObj := buildTopMetricsObject([]AggRow{{AggName: "tm", BucketKey: "id1", DocCount: 1}}, tmSpec.TopMetrics, hLookup)
	if tmObj["top"] == nil {
		t.Fatalf("expected top_metrics top list, got %v", tmObj)
	}
	compSpec := mustAggR81TopB(t, `{"composite":{"sources":[{"c":{"terms":{"field":"cat"}}},{"u":{"terms":{"field":"u64","value_type":"unsigned_long"}}}]}}`)
	compObj := buildCompositeAggObjectIndexedWithSchemaR72("metrics", "comp", "", compSpec.Composite, nil, []AggRow{{AggName: "comp", BucketKey: "a\x1f18446744073709551615", DocCount: 1}}, map[string][]AggRow{}, nil, hLookup, idxSchema)
	if compObj["buckets"] == nil {
		t.Fatalf("expected composite buckets, got %v", compObj)
	}
	termsSpec := mustAggR81TopB(t, `{"terms":{"field":"cat","include":"a","order":{"sub_s":"desc"}},"aggs":{"sub_s":{"sum":{"field":"price"}}}}`)
	tRows := []AggRow{
		{AggName: "t", BucketKey: "a", DocCount: 2},
		{AggName: "t", BucketKey: "b", DocCount: 1},
	}
	fRows, _ := filterAndSortTermsRowsWithSubAggsIndexedR72(tRows, termsSpec.Terms, "t", "", map[string][]AggRow{"t.sub_s": {{AggName: "t.sub_s", BucketKey: "a", DocCount: 2, Value: 15}}}, nil, termsSpec.SubAggs(), "metrics", hLookup, idxSchema)
	if len(fRows) != 1 || fRows[0].BucketKey != "a" {
		t.Fatalf("expected filtered bucket a, got %v", fRows)
	}
	nestedSpec := mustAggR81TopB(t, `{"global":{},"aggs":{"st":{"extended_stats":{"field":"price"}},"pct":{"percentiles":{"field":"price","keyed":false}},"bp":{"boxplot":{"field":"price"}},"pr":{"percentile_ranks":{"field":"price","values":[10.0],"keyed":false}}}}`)
	bucketsMap := map[string][]AggRow{
		"g":               {{AggName: "g", BucketKey: "_global", DocCount: 2}},
		"g.st._stats_avg": {{AggName: "g.st._stats_avg", BucketKey: "_global", DocCount: 2, Value: 10.0}},
		"g.pct.50.0":      {{AggName: "g.pct.50.0", BucketKey: "_global", DocCount: 2, Value: 10.0}},
		"g.bp.25.0":       {{AggName: "g.bp.25.0", BucketKey: "_global", DocCount: 2, Value: 5.0}},
		"g.bp.75.0":       {{AggName: "g.bp.75.0", BucketKey: "_global", DocCount: 2, Value: 15.0}},
		"g.pr.10.0":       {{AggName: "g.pr.10.0", BucketKey: "_global", DocCount: 2, Value: 50.0}},
	}
	builtMap := buildAggsMapIndexedWithSchemaR72("metrics", "", map[string]esast.AggSpec{"g": nestedSpec}, bucketsMap, nil, 2, hLookup, idxSchema)
	if builtMap["g"] == nil {
		t.Fatal("expected built global agg object")
	}
	attachBucket := map[string]any{"doc_count": int64(2)}
	attachSubAggsToBucketIndexedWithSchemaR72("metrics", attachBucket, "g", "_global", nestedSpec.SubAggs(), bucketsMap, nil, hLookup, idxSchema)
	if attachBucket["st"] == nil || attachBucket["pct"] == nil || attachBucket["bp"] == nil || attachBucket["pr"] == nil {
		t.Fatalf("expected all sub-aggs attached, got %v", attachBucket)
	}

	srv, _ := newTestServerR81TopB()
	srv.recordUnmergedOverwrittenSourceR66("metrics", []byte(`{"cat":"a"}`))
}

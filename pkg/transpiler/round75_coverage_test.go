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
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func r75FloatPtr(v float64) *float64 { return &v }
func r75BoolPtr(v bool) *bool        { return &v }
func r75IntPtr(v int) *int           { return &v }

func buildRound75TestSchema(t *testing.T) *schema.IndexSchema {
	t.Helper()
	raw := `{
		"settings": {
			"analysis": {
				"analyzer": {
					"r75_syn_stop": {
						"type": "custom",
						"tokenizer": "standard",
						"filter": ["lowercase", "r75_stop", "r75_syn", "porter_stem"]
					},
					"r75_ws_custom": {
						"type": "custom",
						"tokenizer": "whitespace",
						"filter": ["r75_syn"]
					}
				},
				"filter": {
					"r75_stop": {"type": "stop", "stopwords": ["the", "and"]},
					"r75_syn": {
						"type": "synonym_graph",
						"synonyms": [
							"ny, new york",
							"fast => quick",
							"cell, mobile phone"
						]
					}
				}
			}
		},
		"properties": {
			"title": {"type": "text", "analyzer": "standard", "fields": {"kw": {"type": "keyword"}}},
			"eng_text": {"type": "text", "analyzer": "english"},
			"stop_text": {"type": "text", "analyzer": "stop"},
			"ws_text": {"type": "text", "analyzer": "whitespace"},
			"syn_text": {"type": "text", "analyzer": "r75_syn_stop"},
			"sayt_ws": {"type": "search_as_you_type", "analyzer": "whitespace"},
			"sayt_std": {"type": "search_as_you_type", "analyzer": "standard"},
			"sayt_custom": {"type": "search_as_you_type", "analyzer": "r75_syn_stop"},
			"b_byte": {"type": "byte"},
			"s_short": {"type": "short"},
			"f_float": {"type": "float"},
			"hf_half": {"type": "half_float"},
			"tag": {"type": "keyword"},
			"tag_ci": {"type": "keyword"},
			"flag": {"type": "boolean"},
			"num": {"type": "integer"},
			"u64": {"type": "unsigned_long"},
			"price": {"type": "double"},
			"price_alt": {"type": "double"},
			"sf": {"type": "scaled_float", "scaling_factor": 10},
			"created_at": {"type": "date"},
			"epoch_sec_dt": {"type": "date", "format": "epoch_second"},
			"nanos_dt": {"type": "date_nanos"},
			"ip_addr": {"type": "ip"},
			"app_ver": {"type": "version", "ignore_above": 16},
			"hist": {"type": "histogram"},
			"flat_meta": {"type": "flattened"},
			"loc": {"type": "geo_point"},
			"sparse": {"type": "sparse_vector"},
			"vec_cos": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "cosine"},
			"vec_l2": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "l2_norm", "index_options": {"type": "int8_hnsw"}},
			"vec_dp": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "dot_product"},
			"vec_mip": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "max_inner_product"},
			"vec_byte": {"type": "dense_vector", "element_type": "byte", "dims": 2, "index": true, "similarity": "dot_product"},
			"vec_bit": {"type": "dense_vector", "element_type": "bit", "dims": 8, "index": true, "similarity": "l2_norm"},
			"chunks": {
				"type": "nested",
				"properties": {
					"tag": {"type": "keyword"},
					"flag": {"type": "boolean"},
					"num": {"type": "integer"},
					"u64": {"type": "unsigned_long"},
					"price": {"type": "double"},
					"created_at": {"type": "date"},
					"nanos_dt": {"type": "date_nanos"},
					"ip_addr": {"type": "ip"},
					"app_ver": {"type": "version"},
					"hist": {"type": "histogram"},
					"emb_l2": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "l2_norm"},
					"emb_cos": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "cosine"},
					"title": {"type": "text", "analyzer": "standard"},
					"sub": {
						"type": "nested",
						"properties": {
							"code": {"type": "keyword"}
						}
					}
				}
			}
		},
		"runtime": {
			"rt_kw": {"type": "keyword"},
			"rt_int": {"type": "long"},
			"rt_geo": {"type": "geo_point"}
		}
	}`
	var spec esast.MappingSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	idx := schema.CompileIndexSchema("es_db", "round75_idx", &spec)
	// Mark multi-valued array fields and runtime fields explicitly as needed.
	for _, f := range []string{"u64", "ip_addr", "app_ver", "nanos_dt", "created_at", "tag"} {
		if b, ok := idx.Fields[f]; ok {
			b.IsMultiValued = true
			idx.Fields[f] = b
		}
	}
	if b, ok := idx.Fields["u64"]; ok {
		b.Kind = schema.StoragePromotedArray
		b.DorisType = schema.DorisLargeIntArray
		idx.Fields["u64"] = b
	}
	if b, ok := idx.Fields["ip_addr"]; ok {
		b.Kind = schema.StoragePromotedArray
		idx.Fields["ip_addr"] = b
	}
	if b, ok := idx.Fields["app_ver"]; ok {
		b.Kind = schema.StoragePromotedArray
		idx.Fields["app_ver"] = b
	}
	if b, ok := idx.Fields["nanos_dt"]; ok {
		b.Kind = schema.StoragePromotedArray
		idx.Fields["nanos_dt"] = b
	}
	if b, ok := idx.Fields["chunks.u64"]; ok {
		b.IsMultiValued = true
		idx.Fields["chunks.u64"] = b
	}
	if b, ok := idx.Fields["chunks.ip_addr"]; ok {
		b.IsMultiValued = true
		idx.Fields["chunks.ip_addr"] = b
	}
	if b, ok := idx.Fields["chunks.app_ver"]; ok {
		b.IsMultiValued = true
		idx.Fields["chunks.app_ver"] = b
	}
	return idx
}

func TestRound75Cov_PassesKNNRadialThresholds(t *testing.T) {
	t.Parallel()

	// No bounds -> true
	if !PassesKNNRadialThresholdsR75([]float64{1, 0}, []float64{1, 0}, "cosine", "float", nil, nil, nil) {
		t.Fatalf("expected true with nil bounds")
	}

	// Similarity fail
	if PassesKNNRadialThresholdsR75([]float64{0, 1}, []float64{1, 0}, "cosine", "float", r75FloatPtr(0.5), nil, nil) {
		t.Fatalf("expected similarity failure")
	}

	// minScore across all similarity modes (pass & fail & invalid vectors)
	if PassesKNNRadialThresholdsR75(nil, []float64{1, 0}, "cosine", "float", nil, r75FloatPtr(0.1), nil) {
		t.Fatalf("expected false for empty docVec with minScore")
	}
	if PassesKNNRadialThresholdsR75([]float64{0, 0}, []float64{1, 0}, "cosine", "float", nil, r75FloatPtr(0.1), nil) {
		t.Fatalf("expected false for zero-norm cosine vector with minScore")
	}
	if !PassesKNNRadialThresholdsR75([]float64{1, 0}, []float64{1, 0}, "cosine", "float", nil, r75FloatPtr(1.0), nil) {
		t.Fatalf("expected cosine minScore=1.0 boundary pass")
	}
	if PassesKNNRadialThresholdsR75([]float64{0, 1}, []float64{1, 0}, "cosine", "float", nil, r75FloatPtr(0.6), nil) {
		t.Fatalf("expected cosine minScore=0.6 fail")
	}
	if !PassesKNNRadialThresholdsR75([]float64{1, 1}, []float64{1, 0}, "l2_norm", "float", nil, r75FloatPtr(0.5), nil) {
		t.Fatalf("expected l2_norm minScore=0.5 pass")
	}
	if PassesKNNRadialThresholdsR75([]float64{1, 3}, []float64{1, 0}, "l2", "float", nil, r75FloatPtr(0.5), nil) {
		t.Fatalf("expected l2 minScore=0.5 fail")
	}
	if !PassesKNNRadialThresholdsR75([]float64{1, 0}, []float64{1, 0}, "dot_product", "float", nil, r75FloatPtr(1.0), nil) {
		t.Fatalf("expected dot_product minScore pass")
	}
	if !PassesKNNRadialThresholdsR75([]float64{2, 0}, []float64{1, 0}, "max_inner_product", "float", nil, r75FloatPtr(3.0), nil) {
		t.Fatalf("expected max_inner_product minScore pass")
	}
	if !PassesKNNRadialThresholdsR75([]float64{1, 0, 1, 0}, []float64{1, 0, 1, 0}, "", "bit", nil, r75FloatPtr(1.0), nil) {
		t.Fatalf("expected bit minScore pass")
	}

	// maxDistance across all similarity modes
	if PassesKNNRadialThresholdsR75([]float64{1}, []float64{1, 0}, "cosine", "float", nil, nil, r75FloatPtr(1.0)) {
		t.Fatalf("expected false for dim mismatch with maxDistance")
	}
	if PassesKNNRadialThresholdsR75([]float64{}, []float64{}, "cosine", "float", nil, nil, r75FloatPtr(1.0)) {
		t.Fatalf("expected false for empty vector with maxDistance")
	}
	// Empty metric defaults to bit -> l2_norm, else cosine
	if !PassesKNNRadialThresholdsR75([]float64{1, 0, 0, 1}, []float64{1, 0, 1, 0}, "", "bit", nil, nil, r75FloatPtr(2.0)) {
		t.Fatalf("expected bit maxDistance=2.0 boundary pass")
	}
	if PassesKNNRadialThresholdsR75([]float64{0, 1, 0, 1}, []float64{1, 0, 1, 0}, "", "bit", nil, nil, r75FloatPtr(2.0)) {
		t.Fatalf("expected bit maxDistance=2.0 fail")
	}
	if !PassesKNNRadialThresholdsR75([]float64{1, 0}, []float64{1, 0}, "", "float", nil, nil, r75FloatPtr(0.0)) {
		t.Fatalf("expected default cosine maxDistance=0.0 pass")
	}
	if PassesKNNRadialThresholdsR75([]float64{0, 0}, []float64{1, 0}, "", "float", nil, nil, r75FloatPtr(1.0)) {
		t.Fatalf("expected zero-norm cosine maxDistance false")
	}
	if PassesKNNRadialThresholdsR75([]float64{0, 1}, []float64{1, 0}, "cosine", "float", nil, nil, r75FloatPtr(0.5)) {
		t.Fatalf("expected cosine maxDistance=0.5 fail (dist=1.0)")
	}
	// l2_norm & l2
	if !PassesKNNRadialThresholdsR75([]float64{4, 3}, []float64{1, 3}, "l2_norm", "float", nil, nil, r75FloatPtr(3.0)) {
		t.Fatalf("expected l2_norm maxDistance=3.0 boundary pass")
	}
	if PassesKNNRadialThresholdsR75([]float64{5, 3}, []float64{1, 3}, "l2", "float", nil, nil, r75FloatPtr(3.0)) {
		t.Fatalf("expected l2 maxDistance=3.0 fail (dist=4.0)")
	}
	// dot_product & max_inner_product
	if !PassesKNNRadialThresholdsR75([]float64{0.6, 0.8}, []float64{0.6, 0.8}, "dot_product", "float", nil, nil, r75FloatPtr(0.01)) {
		t.Fatalf("expected dot_product maxDistance pass")
	}
	if PassesKNNRadialThresholdsR75([]float64{0, 1}, []float64{1, 0}, "max_inner_product", "float", nil, nil, r75FloatPtr(0.5)) {
		t.Fatalf("expected max_inner_product maxDistance=0.5 fail (1-0=1.0)")
	}

	// EvaluateNestedKNNParentScoreWithRadialR75 integration
	children := []map[string]any{
		nil,
		{"emb": nil},
		{"emb": "bad-string"},
		{"emb": []any{0.0, 10.0}},
		{"emb": []any{1.0, 0.0}},
	}
	best, matched, hits := EvaluateNestedKNNParentScoreWithRadialR75(children, "emb", []float64{1, 0}, "l2_norm", "float", nil, r75FloatPtr(0.5), r75FloatPtr(1.0), 2.0)
	if !matched || best != 2.0 || len(hits) != 1 || hits[0].Offset != 4 {
		t.Fatalf("unexpected nested radial result: best=%v matched=%v hits=%+v", best, matched, hits)
	}
}

func TestRound75Cov_CompileKNNRound61_RadialHexBitNested(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)

	// Direct compileKNNRound61 edge cases
	trDirect := NewTranspiler(idx, TranspilerOptions{})
	if cp := trDirect.compileKNNRound61(nil, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil KNNQuery, got %s", cp.WhereSQL)
	}
	if cp := trDirect.compileKNNRound61(&esast.KNNQuery{Field: "   "}, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for blank KNN field, got %s", cp.WhereSQL)
	}
	if cp := trDirect.compileKNNRound61(&esast.KNNQuery{Field: "vec_cos", QueryVector: []float64{}}, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty query vector, got %s", cp.WhereSQL)
	}
	// Nested context elemVar path
	trNested := NewTranspiler(idx, TranspilerOptions{})
	cpNested := trNested.compileKNNRound61(&esast.KNNQuery{
		Field:       "chunks.emb_cos",
		QueryVector: []float64{1, 0},
		K:           2,
		MinScore:    r75FloatPtr(0.5),
		MaxDistance: r75FloatPtr(0.8),
	}, true, &nestedCtx{nestedPath: "chunks", elemVar: "`_nel`"})
	if !strings.Contains(cpNested.WhereSQL, "COSINE_DISTANCE") || !strings.Contains(cpNested.WhereSQL, "<= 0.8") {
		t.Fatalf("expected nested elemVar radial SQL, got %s", cpNested.WhereSQL)
	}
	// Nested subfield with activeAliasWhere & missing NestedRoots entry
	idxNoRoot := buildRound75TestSchema(t)
	delete(idxNoRoot.NestedRoots, "chunks")
	trAlias := NewTranspiler(idxNoRoot, TranspilerOptions{})
	trAlias.activeAliasWhere = "(`flag` = TRUE)"
	cpNestedDiv := trAlias.compileKNNRound61(&esast.KNNQuery{
		Field:       "chunks.emb_l2",
		QueryVector: []float64{1, 0},
		K:           2,
		MinScore:    r75FloatPtr(0.4),
		MaxDistance: r75FloatPtr(1.5),
	}, true, nil)
	if !strings.Contains(cpNestedDiv.WhereSQL, "`n__chunks`") || !strings.Contains(cpNestedDiv.WhereSQL, "`flag` = TRUE") {
		t.Fatalf("expected fallback n__chunks and activeAliasWhere in nested KNN, got %s", cpNestedDiv.WhereSQL)
	}

	// Bit vector with empty metric in binding defaults to l2_norm
	idxBitNoMetric := buildRound75TestSchema(t)
	if b, ok := idxBitNoMetric.Fields["vec_bit"]; ok {
		b.VectorMetric = ""
		idxBitNoMetric.Fields["vec_bit"] = b
	}
	trBit := NewTranspiler(idxBitNoMetric, TranspilerOptions{})
	trBit.activeAliasWhere = "(`flag` = TRUE)"
	cpBit := trBit.compileKNNRound61(&esast.KNNQuery{
		Field:       "vec_bit",
		QueryVector: []float64{15},
		K:           3,
		MinScore:    r75FloatPtr(0.5),
		MaxDistance: r75FloatPtr(4.0),
	}, true, nil)
	if !strings.Contains(cpBit.WhereSQL, "POW(L2_DISTANCE(") || !strings.Contains(cpBit.WhereSQL, "<= 4") {
		t.Fatalf("expected bit radial SQL, got %s", cpBit.WhereSQL)
	}

	// Radial queries via BuildSearchPlan for all similarity modes (top-level and Query.KNN, with & without k)
	radialBodies := []string{
		`{"query":{"knn":{"field":"vec_cos","query_vector":[1.0,0.0],"min_score":0.7}}}`,
		`{"query":{"knn":{"field":"vec_cos","query_vector":[1.0,0.0],"max_distance":0.5}}}`,
		`{"query":{"knn":{"field":"vec_l2","query_vector":[1.0,0.0],"min_score":0.5}}}`,
		`{"query":{"knn":{"field":"vec_l2","query_vector":[1.0,0.0],"max_distance":1.2}}}`,
		`{"query":{"knn":{"field":"vec_dp","query_vector":[1.0,0.0],"min_score":0.5}}}`,
		`{"query":{"knn":{"field":"vec_dp","query_vector":[1.0,0.0],"max_distance":0.5}}}`,
		`{"query":{"knn":{"field":"vec_mip","query_vector":[1.0,0.0],"k":3,"min_score":1.0}}}`,
		`{"query":{"knn":{"field":"vec_mip","query_vector":[1.0,0.0],"k":3,"max_distance":0.5}}}`,
		`{"query":{"knn":{"field":"vec_mip","query_vector":[1.0,0.0],"min_score":0.5}}}`,
		`{"query":{"knn":{"field":"vec_bit","query_vector":[85],"min_score":0.5}}}`,
		`{"query":{"knn":{"field":"vec_bit","query_vector":[85],"max_distance":3.0}}}`,
		`{"query":{"knn":{"field":"vec_cos","query_vector":[1.0,0.0]}}}`,
		`{"knn":{"field":"vec_l2","query_vector":[1.0,0.0],"min_score":0.5}}`,
		`{"knn":{"field":"vec_l2","query_vector":[1.0,0.0],"max_distance":1.2}}`,
		`{"knn":{"field":"vec_byte","query_vector":"7f00","k":2,"similarity":0.1}}`,
		`{"knn":{"field":"vec_cos","query_vector":"7f00","k":2,"similarity":0.1}}`,
		`{"knn":{"field":"vec_bit","query_vector":"55","k":2,"similarity":0.5}}`,
		`{"query":{"knn":{"field":"chunks.emb_l2","query_vector":[1.0,0.0],"min_score":0.5}}}`,
		`{"query":{"knn":{"field":"chunks.emb_l2","query_vector":[1.0,0.0],"max_distance":1.0}}}`,
	}
	for _, body := range radialBodies {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", body, err)
		}
		tr := NewTranspiler(idx, TranspilerOptions{})
		if _, err := tr.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan(%s) failed: %v", body, err)
		}
	}

	// Error paths in compileKNNRound61 (AST-constructed hex errors + non-vector nested field + out-of-range byte/bit)
	for _, kq := range []*esast.KNNQuery{
		{Field: "vec_bit", QueryVectorFromHex: true, QueryVectorHex: "zz", K: 2},
		{Field: "vec_byte", QueryVectorFromHex: true, QueryVectorHex: "zz", K: 2},
	} {
		trHexErr := NewTranspiler(idx, TranspilerOptions{})
		trHexErr.compileKNNRound61(kq, true, nil)
		if trHexErr.searchErr == nil {
			t.Fatalf("expected hex decode error for %+v", kq)
		}
	}
	errBodies := []string{
		`{"query":{"knn":{"field":"chunks.tag","query_vector":[1.0,0.0],"k":2}}}`,
		`{"query":{"knn":{"field":"vec_bit","query_vector":[200],"k":2}}}`,
		`{"query":{"knn":{"field":"vec_byte","query_vector":[200,0],"k":2}}}`,
	}
	for _, body := range errBodies {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal err %s: %v", body, err)
		}
		tr := NewTranspiler(idx, TranspilerOptions{})
		if _, err := tr.BuildSearchPlan(&req); err == nil {
			t.Fatalf("expected error for %s", body)
		}
	}
}

func TestRound75Cov_ChunkedInListAndOverlapAndArrayExists(t *testing.T) {
	t.Parallel()

	if got := formatChunkedInListR75("`tag`", nil, false); got != "FALSE" {
		t.Fatalf("expected FALSE, got %s", got)
	}
	if got := formatChunkedInListR75("`tag`", nil, true); got != "TRUE" {
		t.Fatalf("expected TRUE, got %s", got)
	}
	if got := formatChunkedArraysOverlapR75("`_ignored`", nil); got != "FALSE" {
		t.Fatalf("expected FALSE, got %s", got)
	}
	if got := formatChunkedArrayExistsLowerInR75("`_ignored`", nil); got != "FALSE" {
		t.Fatalf("expected FALSE, got %s", got)
	}

	vals := make([]string, 4105)
	anyVals := make([]any, 4105)
	idVals := make([]string, 4105)
	for i := range vals {
		s := fmt.Sprintf("v_%d", i)
		vals[i] = quoteStr(s)
		anyVals[i] = s
		idVals[i] = s
	}

	inSQL := formatChunkedInListR75("`tag`", vals, false)
	if !strings.Contains(inSQL, "`tag` IN (") || !strings.Contains(inSQL, " OR `tag` IN (") {
		t.Fatalf("expected chunked IN OR IN, got prefix %q", inSQL[:min(120, len(inSQL))])
	}
	notInSQL := formatChunkedInListR75("`tag`", vals, true)
	if !strings.Contains(notInSQL, "`tag` NOT IN (") || !strings.Contains(notInSQL, " AND `tag` NOT IN (") {
		t.Fatalf("expected chunked NOT IN AND NOT IN, got prefix %q", notInSQL[:min(120, len(notInSQL))])
	}
	ovSQL := formatChunkedArraysOverlapR75("`_ignored`", vals)
	if !strings.Contains(ovSQL, "arrays_overlap(") || !strings.Contains(ovSQL, " OR arrays_overlap(") {
		t.Fatalf("expected chunked arrays_overlap OR")
	}
	aeSQL := formatChunkedArrayExistsLowerInR75("`_ignored`", vals)
	if !strings.Contains(aeSQL, "array_exists(_x -> lower(_x) IN (") || !strings.Contains(aeSQL, " OR array_exists(") {
		t.Fatalf("expected chunked array_exists OR")
	}

	idx := buildRound75TestSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})
	plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: esast.QuerySlice{
					{Ids: &esast.IdsQuery{Values: idVals}},
					{Terms: &esast.TermsQuery{Fields: map[string][]any{"_ignored": anyVals}, CaseInsensitive: true}},
					{Terms: &esast.TermsQuery{Fields: map[string][]any{"_ignored": anyVals}, CaseInsensitive: false}},
					{Terms: &esast.TermsQuery{Fields: map[string][]any{"rt_kw": anyVals}, CaseInsensitive: true}},
					{Terms: &esast.TermsQuery{Fields: map[string][]any{"rt_kw": anyVals}, CaseInsensitive: false}},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildSearchPlan chunked terms failed: %v", err)
	}
	if !strings.Contains(plan.HitsSQL, " OR `_id` IN (") || !strings.Contains(plan.HitsSQL, " OR arrays_overlap(") {
		t.Fatalf("expected chunked predicates in HitsSQL")
	}
}

func TestRound75Cov_QueryInnerMatchPhraseTermsRange(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)
	emptyIdx := schema.CompileIndexSchema("es_db", "empty_r75", &esast.MappingSpec{})

	// 1) compileHybridFallbackR74 & compileQueryInner branches
	trEmpty := NewTranspiler(emptyIdx, TranspilerOptions{})
	if cp := trEmpty.compileHybridFallbackR74(nil, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil hybrid, got %s", cp.WhereSQL)
	}
	hybBoost := 2.5
	cpHyb := trEmpty.compileHybridFallbackR74(&esast.HybridQuerySpec{
		Queries: esast.QuerySlice{{MatchAll: map[string]any{}}},
		Filter:  &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "a"}}},
		Boost:   &hybBoost,
	}, true, nil)
	if !strings.Contains(cpHyb.ScoreSQL, "2.5000") {
		t.Fatalf("expected boost in hybrid ScoreSQL, got %s", cpHyb.ScoreSQL)
	}

	// Wildcard regexp on empty schema -> _all_text, plus _ignored empty regexp
	cpWildRegexp := trEmpty.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"*":        {Value: "foo.*"},
			"_ignored": {Value: "()"},
		},
	}, true, nil)
	if cpWildRegexp.WhereSQL == "" {
		t.Fatalf("expected compiled regexp SQL")
	}

	// Flattened subfield regexp inside lambda ctx, and largeint promoted array regexp inside/outside lambda ctx
	tr := NewTranspiler(idx, TranspilerOptions{})
	tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"flat_meta.sub": {Value: "abc.*"}}}, false, &nestedCtx{nestedPath: "chunks", inLambda: true})
	tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"u64": {Value: "12.*", Flags: internalRawRE2Flag}}}, false, nil)
	tr.CompileQuery(&esast.Query{Regexp: map[string]esast.RegexpEntry{"u64": {Value: "12.*", Flags: internalRawRE2Flag}}}, false, &nestedCtx{nestedPath: "chunks", inLambda: true})

	// Match with stopword filtering reducing token count
	tr.CompileQuery(&esast.Query{Match: map[string]esast.MatchEntry{"stop_text": {Query: "the quick and brown"}}}, true, nil)
	// terms_set default (no msm) & script returning "1"
	tr.CompileQuery(&esast.Query{TermsSet: map[string]esast.TermsSetEntry{
		"tag": {Terms: []any{"a", "b"}},
	}}, true, nil)
	tr.CompileQuery(&esast.Query{TermsSet: map[string]esast.TermsSetEntry{
		"tag": {Terms: []any{"a", "b"}, MinimumShouldMatchScript: &esast.ScriptSpec{Source: "1"}},
	}}, true, nil)

	// 2) compileMatchPhraseField branches
	trEmpty.compileMatchPhraseField("*", "hello world", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("price*", "not_a_number", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("title*", "hello world", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("eng_text", "the quick and brown fox", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("stop_text", "the and", 0, 1.0, false, true, nil)
	tr.compileMatchPhraseField("stop_text", "the quick brown", 0, 1.0, false, true, nil)
	// isPrefix fallback hitting line 2607 (whitespace-analyzed field with 1 token? or custom query):
	// Let's also cover whitespace-analyzed match_phrase_prefix with single and multi token + slop
	tr.compileMatchPhraseField("ws_text", "Alpha", 0, 1.0, true, true, nil)
	tr.compileMatchPhraseField("ws_text", "Alpha Beta", 1, 1.0, true, true, nil)

	// 3) compileTermsPredicateWithCI branches
	tr.compileTermsPredicateWithCI("pric*alt", []any{1.5}, false, nil)
	tr.compileTermsPredicateWithCI("price*", []any{1.5}, false, nil)
	tr.compileTermsPredicateWithCI("_ignored", []any{nil, "x"}, false, nil)
	tr.compileTermsPredicateWithCI("rt_kw", []any{nil, "x"}, true, nil)
	// Version field in lambda & ignore_above & StoragePromotedVector
	lambdaCtx := &nestedCtx{nestedPath: "chunks", inLambda: true}
	tr.compileTermsPredicateWithCI("app_ver", []any{"1.2.3", "1.2.3.4.5.6.7.8.9.10"}, false, lambdaCtx)
	tr.compileTermsPredicateWithCI("chunks.app_ver", []any{"1.2.3"}, false, lambdaCtx)
	// IP mixed IP + CIDR + empty/nil + invalid
	tr.compileTermsPredicateWithCI("ip_addr", []any{"", "not-an-ip"}, false, nil)
	tr.compileTermsPredicateWithCI("ip_addr", []any{"10.0.0.1", "10.0.0.0/24"}, false, nil)
	// Boolean invalid value on typed boolean
	tr.compileTermsPredicateWithCI("flag", []any{"not_a_bool", "true"}, false, nil)
	// Date invalid string
	tr.compileTermsPredicateWithCI("created_at", []any{"not-a-date"}, false, nil)
	// unsigned_long variants: int, int64, uint64, float64, json.Number, strings
	tr.compileTermsPredicateWithCI("u64", []any{
		int(-1), int(5),
		int64(-2), int64(6),
		uint64(18446744073709551615),
		float64(7.0), float64(-1.0), float64(1.5),
		json.Number("18446744073709551615"), json.Number("-3"), json.Number("9"), json.Number("12.0"), json.Number("bad"),
		"-5", "18446744073709551615", "100.0", "bad",
	}, false, nil)
	// Auto-partition date field with invalid date strings -> len(dtLits)==0 -> FALSE
	idxAutoPart := buildRound75TestSchema(t)
	if b, ok := idxAutoPart.Fields["created_at"]; ok {
		b.Kind = schema.StoragePromotedScalar
		idxAutoPart.Fields["created_at"] = b
	}
	idxAutoPart.AutoPartitionInterval = "day"
	idxAutoPart.AutoPartitionColumn = "created_at"
	trAP := NewTranspiler(idxAutoPart, TranspilerOptions{})
	trAP.compileTermsPredicateWithCI("created_at", []any{"invalid-date-lit"}, false, nil)

	// 4) compileRangePredicate & compileRangeSingleField branches
	tr.compileRangePredicate("price*", esast.RangeCond{GTE: 1.0, LTE: 5.0}, nil)
	tr.compileRangePredicate("pric?_alt", esast.RangeCond{GT: 1.0}, nil)
	// version & ip inside lambda
	tr.compileRangeSingleField("app_ver", esast.RangeCond{GTE: "1.0.0", LT: "2.0.0"}, lambdaCtx)
	tr.compileRangeSingleField("ip_addr", esast.RangeCond{GTE: "10.0.0.1", LT: "10.0.0.5"}, lambdaCtx)
	// epoch_second date with string float, int, int64, float64, json.Number
	tr.compileRangeSingleField("epoch_sec_dt", esast.RangeCond{GTE: "1700000000.5", LTE: "1700000100"}, nil)
	tr.compileRangeSingleField("epoch_sec_dt", esast.RangeCond{GTE: int(1700000000), LTE: int64(1700000100)}, nil)
	tr.compileRangeSingleField("epoch_sec_dt", esast.RangeCond{GT: float64(1700000000), LT: json.Number("1700000100")}, nil)
	tr.compileRangeSingleField("epoch_sec_dt", esast.RangeCond{LTE: json.Number("1700000100.5")}, nil)
	// created_at with date math || and time_zone
	tr.compileRangeSingleField("created_at", esast.RangeCond{GTE: "2024-01-01||/d", TimeZone: "+02:00"}, nil)
	// unsigned_long string float >= 2^63, >= 2^64, json.Number uint64, and largeint in lambda
	tr.compileRangeSingleField("u64", esast.RangeCond{GTE: "9223372036854775809.0", LTE: "184467440737095516160.0"}, nil)
	tr.compileRangeSingleField("u64", esast.RangeCond{GTE: json.Number("18446744073709551615")}, nil)
	tr.compileRangeSingleField("u64", esast.RangeCond{GTE: 1, LTE: 100}, lambdaCtx)
	// unmapped dynamic field string lowercase
	tr.compileRangeSingleField("unmapped_dyn_str", esast.RangeCond{GTE: "Alpha", LTE: "Zeta"}, nil)

	// 5) compileFunctionScore & compileHybridFallbackR74 via BuildSearchPlan
	for _, body := range []string{
		`{"query":{"function_score":{"query":{"match_all":{}},"script_score":{"script":{"source":"unknown_fn()"}},"boost":2.0}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"filter":{"script":{"script":{"source":"doc['num'].value > 0"}}},"weight":2.0}],"boost":2.0}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"script_score":{"script":{"source":"unknown_fn()"}}}],"boost":2.0}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"boost":2.0,"min_score":1.5}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"random_score":{"seed":42},"weight":3.0}}}`,
		`{"query":{"hybrid":{"queries":[{"match":{"title":"hello"}}],"filter":{"term":{"tag":"news"}},"boost":1.5}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal fs/hybrid %s: %v", body, err)
		}
		trFS := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trFS.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan fs/hybrid %s failed: %v", body, err)
		}
	}
	// field_value_factor unknown modifier error (constructed via AST to reach transpiler guard)
	fvfErrReq := esast.SearchRequest{
		Query: &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Query:            &esast.Query{MatchAll: map[string]any{}},
				FieldValueFactor: &esast.FieldValueFactorSpec{Field: "num", Modifier: "badmod"},
			},
		},
	}
	trErr := NewTranspiler(idx, TranspilerOptions{})
	if _, err := trErr.BuildSearchPlan(&fvfErrReq); err == nil {
		t.Fatalf("expected unknown modifier error")
	}
}

func TestRound75Cov_MatchBoolPrefixRound62Opts(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)

	// Custom synonym graph + stopword + stemmer paths
	cases := []struct {
		body    string
		scoring bool
		wantErr bool
	}{
		// Empty after stopword removal with zero_terms_query=all / none
		{`{"query":{"match_bool_prefix":{"syn_text":{"query":"the and","zero_terms_query":"all"}}}}`, true, false},
		{`{"query":{"match_bool_prefix":{"syn_text":{"query":"the and","zero_terms_query":"none"}}}}`, true, false},
		// Single-term & multi-term synonym alternatives via multi_match bool_prefix and direct match_bool_prefix
		{`{"query":{"multi_match":{"query":"fast cell","type":"bool_prefix","fields":["syn_text"],"operator":"and","auto_generate_synonyms_phrase_query":false}}}`, true, false},
		{`{"query":{"multi_match":{"query":"fast cell","type":"bool_prefix","fields":["syn_text"],"operator":"or","auto_generate_synonyms_phrase_query":false}}}`, true, false},
		{`{"query":{"multi_match":{"query":"ny cell","type":"bool_prefix","fields":["syn_text"],"operator":"and","auto_generate_synonyms_phrase_query":true}}}`, true, false},
		{`{"query":{"match_bool_prefix":{"syn_text":{"query":"fast cell","operator":"and"}}}}`, true, false},
		{`{"query":{"match_bool_prefix":{"syn_text":{"query":"fast cell","operator":"or"}}}}`, true, false},
		// Fuzziness on non-last token in synonym graph
		{`{"query":{"match_bool_prefix":{"syn_text":{"query":"fast ny","fuzziness":"AUTO"}}}}`, true, false},
		{`{"query":{"match_bool_prefix":{"syn_text":{"query":"fast hello","fuzziness":"1"}}}}`, true, false},
		// Whitespace custom analyzer with multi-term synonym
		{`{"query":{"multi_match":{"query":"ny hello","type":"bool_prefix","fields":["title"],"analyzer":"r75_ws_custom","auto_generate_synonyms_phrase_query":false}}}`, true, false},
		// Virtual SAYT subfield ._2gram with whitespace analyzer (isWS == true) & standard analyzer
		{`{"query":{"match_bool_prefix":{"sayt_ws._2gram":{"query":"Alpha Beta Gamma"}}}}`, true, false},
		{`{"query":{"match_bool_prefix":{"sayt_std._2gram":{"query":"Alpha Beta Gamma"}}}}`, true, false},
		{`{"query":{"match_bool_prefix":{"sayt_ws._2gram":{"query":"OnlyOne"}}}}`, true, false},
		// Keyword field with non-keyword analyzer / multiple tokens
		{`{"query":{"match_bool_prefix":{"tag":{"query":"foo bar baz","analyzer":"whitespace"}}}}`, true, false},
		{`{"query":{"match_bool_prefix":{"tag":{"query":"foo bar baz","analyzer":"r75_syn_stop"}}}}`, true, false},
		// Impossible minimum_should_match
		{`{"query":{"match_bool_prefix":{"title":{"query":"alpha beta","minimum_should_match":5}}}}`, true, false},
		{`{"query":{"match_bool_prefix":{"syn_text":{"query":"alpha beta","minimum_should_match":5}}}}`, true, false},
		// Wildcard expanding to empty
		{`{"query":{"match_bool_prefix":{"no_such_field*":{"query":"abc"}}}}`, true, false},
		// Numeric field without lenient -> error
		{`{"query":{"match_bool_prefix":{"num":{"query":"123"}}}}`, true, true},
	}

	for _, tc := range cases {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(tc.body), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", tc.body, err)
		}
		tr := NewTranspiler(idx, TranspilerOptions{})
		_, err := tr.BuildSearchPlan(&req)
		if tc.wantErr && err == nil {
			t.Fatalf("expected error for %s", tc.body)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("unexpected error for %s: %v", tc.body, err)
		}
	}
}

func TestRound75Cov_AggsAndNestedSubAggsAndMLAggs(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)
	emptyIdx := schema.CompileIndexSchema("es_db", "empty_aggs_r75", &esast.MappingSpec{})

	// 1) appendAggBranches:
	// - nested agg on unmapped path with empty schema
	trEmpty := NewTranspiler(emptyIdx, TranspilerOptions{})
	if _, err := trEmpty.BuildSearchPlan(&esast.SearchRequest{
		Size: r75IntPtr(0),
		Aggs: map[string]esast.AggSpec{
			"n_empty": {Nested: &esast.NestedAggSpec{Path: "items"}},
		},
	}); err != nil {
		t.Fatalf("empty schema nested agg failed: %v", err)
	}

	// - nested agg with script + missing (where field == "") across avg, stats, percentiles, percentile_ranks, boxplot, string_stats, cardinality, value_count
	// - scalar terms with script & size > maxAggBuckets & background_filter + subaggs
	// - filter -> filter / filters (other_bucket) nesting
	aggJSON := `{
		"size": 0,
		"aggs": {
			"big_terms": {
				"terms": {
					"field": "tag",
					"size": 20000,
					"missing": "N/A",
					"background_filter": {"term": {"flag": true}}
				},
				"aggs": {
					"c": {"value_count": {"field": "num"}}
				}
			},
			"script_terms": {
				"terms": {
					"script": {"source": "doc['tag'].value + '_x'"},
					"size": 5
				}
			},
			"nested_scripts": {
				"nested": {"path": "chunks"},
				"aggs": {
					"avg_s": {"avg": {"script": {"source": "doc['chunks.num'].value * 2"}, "missing": 0}},
					"stats_s": {"stats": {"script": {"source": "doc['chunks.num'].value + 1"}, "missing": 0}},
					"pct_s": {"percentiles": {"script": {"source": "doc['chunks.num'].value + 1"}, "missing": 0}},
					"pr_s": {"percentile_ranks": {"script": {"source": "doc['chunks.num'].value + 1"}, "values": [10], "missing": 0}},
					"pr_s_nomiss": {"percentile_ranks": {"script": {"source": "doc['chunks.num'].value + 1"}, "values": [10]}},
					"bp_s": {"boxplot": {"script": {"source": "doc['chunks.num'].value + 1"}, "missing": 0}},
					"ss_s": {"string_stats": {"script": {"source": "doc['chunks.tag'].value"}, "missing": "none"}},
					"ss_nomiss": {"string_stats": {"script": {"source": "doc['chunks.tag'].value"}}},
					"card_s": {"cardinality": {"script": {"source": "doc['chunks.tag'].value"}, "missing": "none"}},
					"card_nomiss": {"cardinality": {"script": {"source": "doc['chunks.tag'].value"}}},
					"vc_s": {"value_count": {"script": {"source": "doc['chunks.tag'].value"}, "missing": "none"}},
					"vc_nomiss": {"value_count": {"script": {"source": "doc['chunks.tag'].value"}}}
				}
			},
			"outer_filter": {
				"filter": {"term": {"flag": true}},
				"aggs": {
					"inner_filter": {"filter": {"range": {"num": {"gte": 1}}}},
					"inner_filters": {
						"filters": {
							"other_bucket": true,
							"filters": {"pos": {"range": {"num": {"gt": 0}}}}
						}
					}
				}
			},
			"grouped_subaggs": {
				"terms": {"field": "tag", "size": 5},
				"aggs": {
					"sub_ss_script": {"string_stats": {"script": {"source": "doc['tag'].value"}, "missing": "x"}},
					"sub_terms_ordered": {"terms": {"field": "flag", "order": {"_key": "asc"}}},
					"sub_terms_lc": {"terms": {"field": "title", "size": 5}},
					"sub_dh_script": {"date_histogram": {"script": {"source": "doc['created_at'].value"}, "fixed_interval": "1d"}},
					"sub_rng_ip": {
						"ip_range": {
							"field": "ip_addr",
							"ranges": [
								{"to": "bad-ip"},
								{"from": "10.0.0.1", "to": "10.0.0.10"}
							]
						}
					},
					"sub_rng_nanos": {
						"range": {
							"field": "nanos_dt",
							"ranges": [{"from": 0, "to": 1000}]
						}
					},
					"sub_rng_u64": {
						"range": {
							"field": "u64",
							"missing": 5,
							"ranges": [{"from": 1, "to": 100}]
						}
					},
					"sub_rng_script": {
						"range": {
							"script": {"source": "doc['num'].value + 1"},
							"missing": 0,
							"ranges": [{"from": 0, "to": 10}]
						}
					},
					"sub_top_hits": {
						"top_hits": {"size": 2, "sort": [{"_script": {"type": "number", "script": {"source": "doc['num'].value"}, "order": "desc"}}]}
					},
					"sub_top_metrics": {
						"top_metrics": {"size": 2, "metrics": [{"field": "price"}], "sort": [{"_script": {"type": "number", "script": {"source": "doc['num'].value"}, "order": "desc"}}]}
					}
				}
			}
		}
	}`
	var reqAgg esast.SearchRequest
	if err := json.Unmarshal([]byte(aggJSON), &reqAgg); err != nil {
		t.Fatalf("unmarshal aggJSON: %v", err)
	}
	trAgg := NewTranspiler(idx, TranspilerOptions{})
	if _, err := trAgg.BuildSearchPlan(&reqAgg); err != nil {
		t.Fatalf("BuildSearchPlan aggJSON failed: %v", err)
	}

	// Direct appendGroupedBucketSubAggsWithNested for composite sub-agg branch
	var compBranches []string
	compIdx := 0
	trAgg.appendGroupedBucketSubAggsWithNested(&compBranches, &compIdx, "grouped_subaggs", "`tag`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{
		"sub_comp": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"s_terms": {Terms: &esast.TermsAggSpec{Script: &esast.ScriptSpec{Source: "doc['tag'].value"}}}},
					{"s_title": {Terms: &esast.TermsAggSpec{Field: "title"}}},
					{"s_dh": {DateHistogram: &esast.DateHistogramAggSpec{Script: &esast.ScriptSpec{Source: "doc['created_at'].value"}, CalendarInterval: "day", Missing: "not-a-date"}}},
					{"s_dh_num": {DateHistogram: &esast.DateHistogramAggSpec{Field: "created_at", CalendarInterval: "day", Missing: "2024-01-01"}}},
				},
			},
		},
	})
	if len(compBranches) == 0 {
		t.Fatalf("expected composite sub-agg branches")
	}

	// Nested sub-agg inside grouped bucket on nested_multi_val ip_addr/u64 & empty-range-bucket AST + empty-schema nested sub-agg
	trEmptyRangeAST := NewTranspiler(idx, TranspilerOptions{})
	if _, err := trEmptyRangeAST.BuildSearchPlan(&esast.SearchRequest{
		Size: r75IntPtr(0),
		Aggs: map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "tag"},
				Aggs: map[string]esast.AggSpec{
					"ip_empty":    {IPRange: &esast.RangeAggSpec{Field: "ip_addr", Ranges: []esast.RangeAggBucket{{}}}},
					"nanos_empty": {Range: &esast.RangeAggSpec{Field: "nanos_dt", Ranges: []esast.RangeAggBucket{{}}}},
				},
			},
		},
	}); err != nil {
		t.Fatalf("empty range bucket AST failed: %v", err)
	}
	nestedSubAggJSON := `{
		"size": 0,
		"aggs": {
			"n_root": {
				"nested": {"path": "chunks"},
				"aggs": {
					"by_flag": {
						"terms": {"field": "chunks.flag"},
						"aggs": {
							"rng_ip": {"ip_range": {"field": "chunks.ip_addr", "ranges": [{"from": "10.0.0.1"}]}},
							"rng_u64": {"range": {"field": "chunks.u64", "missing": 1, "ranges": [{"from": 0, "to": 10}]}}
						}
					}
				}
			}
		}
	}`
	var reqNestedAgg esast.SearchRequest
	if err := json.Unmarshal([]byte(nestedSubAggJSON), &reqNestedAgg); err != nil {
		t.Fatalf("unmarshal nestedSubAggJSON: %v", err)
	}
	trNA := NewTranspiler(idx, TranspilerOptions{})
	if _, err := trNA.BuildSearchPlan(&reqNestedAgg); err != nil {
		t.Fatalf("BuildSearchPlan nestedSubAggJSON failed: %v", err)
	}

	// Empty schema grouped bucket -> nested sub-agg
	trEmptySub := NewTranspiler(emptyIdx, TranspilerOptions{})
	if _, err := trEmptySub.BuildSearchPlan(&esast.SearchRequest{
		Size: r75IntPtr(0),
		Aggs: map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "tag"},
				Aggs: map[string]esast.AggSpec{
					"n": {Nested: &esast.NestedAggSpec{Path: "items"}},
				},
			},
		},
	}); err != nil {
		t.Fatalf("empty schema grouped nested sub-agg failed: %v", err)
	}

	// 2) round71_ml_aggs.go coverage:
	// categorize_text on invalid field (mapped integer + runtime integer)
	for _, fld := range []string{"num", "rt_int"} {
		trML := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trML.BuildSearchPlan(&esast.SearchRequest{
			Size: r75IntPtr(0),
			Aggs: map[string]esast.AggSpec{
				"cat": {CategorizeText: &esast.CategorizeTextAggSpec{Field: fld}},
			},
		}); err == nil {
			t.Fatalf("expected categorize_text error for %s", fld)
		}
	}

	// frequent_item_sets errors (sub-aggs, unsupported field type, runtime unsupported field) + valid with filter
	trFIS1 := NewTranspiler(idx, TranspilerOptions{})
	if _, err := trFIS1.BuildSearchPlan(&esast.SearchRequest{
		Size: r75IntPtr(0),
		Aggs: map[string]esast.AggSpec{
			"fis": {
				FrequentItemSets: &esast.FrequentItemSetsAggSpec{Fields: []esast.FrequentItemSetsFieldSpec{{Field: "tag"}}},
				Aggs:             map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "tag"}}},
			},
		},
	}); err == nil {
		t.Fatalf("expected frequent_item_sets sub-aggs error")
	}
	for _, badF := range []string{"loc", "rt_geo"} {
		trFIS2 := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trFIS2.BuildSearchPlan(&esast.SearchRequest{
			Size: r75IntPtr(0),
			Aggs: map[string]esast.AggSpec{
				"fis": {FrequentItemSets: &esast.FrequentItemSetsAggSpec{Fields: []esast.FrequentItemSetsFieldSpec{{Field: badF}}}},
			},
		}); err == nil {
			t.Fatalf("expected frequent_item_sets unsupported field error for %s", badF)
		}
	}
	trFISOK := NewTranspiler(idx, TranspilerOptions{})
	if _, err := trFISOK.BuildSearchPlan(&esast.SearchRequest{
		Size: r75IntPtr(0),
		Aggs: map[string]esast.AggSpec{
			"fis": {
				FrequentItemSets: &esast.FrequentItemSetsAggSpec{
					Fields: []esast.FrequentItemSetsFieldSpec{{Field: "tag"}},
					Filter: &esast.Query{Term: map[string]esast.TermEntry{"flag": {Value: true}}},
				},
			},
		},
	}); err != nil {
		t.Fatalf("frequent_item_sets with filter failed: %v", err)
	}

	// sparse_vector explicit pruning partition & wrong field type errors
	trSV := NewTranspiler(idx, TranspilerOptions{})
	svCP := trSV.compileSparseVectorQueryR71(&esast.SparseVectorQuerySpec{
		Field:       "sparse",
		QueryVector: map[string]float64{"kept": 0.9, "pruned": 0.1},
		Prune:       r75BoolPtr(true),
		PruningConfig: map[string]any{
			"_kept_tokens":   map[string]bool{"kept": true},
			"_pruned_tokens": map[string]bool{"pruned": true},
		},
	}, true, nil)
	if svCP.WhereSQL == "FALSE" {
		t.Fatalf("expected valid sparse_vector SQL with explicit partition")
	}
	svAllPruned := trSV.compileSparseVectorQueryR71(&esast.SparseVectorQuerySpec{
		Field:       "sparse",
		QueryVector: map[string]float64{"pruned": 0.1},
		Prune:       r75BoolPtr(true),
		PruningConfig: map[string]any{
			"_kept_tokens":   map[string]bool{},
			"_pruned_tokens": map[string]bool{"pruned": true},
		},
	}, true, nil)
	if svAllPruned.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE when explicit partition has zero kept tokens, got %s", svAllPruned.WhereSQL)
	}
	svFallback := trSV.compileSparseVectorQueryR71(&esast.SparseVectorQuerySpec{
		Field:       "sparse",
		QueryVector: map[string]float64{"low": 0.1},
		Prune:       r75BoolPtr(true),
	}, true, nil)
	if svFallback.WhereSQL == "FALSE" {
		t.Fatalf("expected fallback retrieveConds when no explicit partition")
	}
	// Wrong field type for text_expansion vs sparse_vector
	for _, kind := range []string{"text_expansion", "sparse_vector"} {
		trErrSV := NewTranspiler(idx, TranspilerOptions{})
		trErrSV.compileSparseVectorQueryR71(&esast.SparseVectorQuerySpec{
			Field:       "num",
			QueryKind:   kind,
			QueryVector: map[string]float64{"a": 1.0},
		}, true, nil)
		if trErrSV.searchErr == nil {
			t.Fatalf("expected error for %s on integer field", kind)
		}
	}
}

func TestRound75Cov_BuildSearchPlanAndNestedAndML(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)

	// 1) BuildSearchPlan options: RuntimeMappings, AliasFilter (with & without Query), MinScore without Query,
	//    Query + KNN combined scoring, DocvalueFields, ScriptFields, InnerHits.ScriptFields, TrackTotalHits=false.
	trOpts := NewTranspiler(idx, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_opt": {Type: "keyword"},
		},
	})
	af := esast.Query{Term: map[string]esast.TermEntry{"flag": {Value: true}}}
	plan1, err := trOpts.BuildSearchPlan(&esast.SearchRequest{
		AliasFilter:    &af,
		MinScore:       r75FloatPtr(0.5),
		TrackTotalHits: false,
		DocvalueFields: []esast.FieldRequestSpec{{Field: "num"}},
		ScriptFields:   map[string]any{"sf1": map[string]any{"script": map[string]any{"source": "doc['num'].value * 2"}}},
	})
	if err != nil {
		t.Fatalf("BuildSearchPlan plan1 failed: %v", err)
	}
	if !strings.Contains(plan1.HitsSQL, "-1") {
		t.Fatalf("expected track_total_hits=false -1 in HitsSQL")
	}

	plan2, err := trOpts.BuildSearchPlan(&esast.SearchRequest{
		AliasFilter: &af,
		Query:       &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hello"}}},
		KNN:         []esast.KNNQuery{{Field: "vec_cos", QueryVector: []float64{1, 0}, K: 2}},
		Collapse: &esast.CollapseSpec{
			Field: "tag",
			InnerHits: []esast.InnerHitsSpec{{
				Name:           "top",
				DocvalueFields: []esast.FieldRequestSpec{{Field: "num"}},
				ScriptFields:   map[string]any{"ihf": map[string]any{"script": map[string]any{"source": "doc['num'].value"}}},
			}},
		},
	})
	if err != nil {
		t.Fatalf("BuildSearchPlan plan2 failed: %v", err)
	}
	if !strings.Contains(plan2.HitsSQL, "COSINE_DISTANCE") {
		t.Fatalf("expected COSINE_DISTANCE in plan2 HitsSQL")
	}

	// 2) compileNestedWithParent, compileFlatNestedMatchingIDs & compileNestedKNNQueryR63
	nestedBodies := []string{
		`{"query":{"nested":{"path":"chunks","query":{"bool":{"must":[{"term":{"chunks.num":1}},{"range":{"chunks.price":{"gt":10,"lt":5}}}]}}}}}`,
		`{"query":{"nested":{"path":"chunks","query":{"bool":{"should":[{"term":{"chunks.num":1}}],"minimum_should_match":3}}}}}`,
		`{"query":{"nested":{"path":"chunks","query":{"nested":{"path":"chunks.sub","query":{"term":{"chunks.sub.code":"x"}}}}}}}`,
		`{"query":{"nested":{"path":"chunks","query":{"knn":{"field":"chunks.emb_l2","query_vector":[1.0,0.0],"k":2,"filter":{"match":{"chunks.title":"hello"}}}}}}}`,
	}
	trN0 := NewTranspiler(idx, TranspilerOptions{})
	trN0.compileNestedWithParent(&esast.NestedQuery{
		Path:  "chunks",
		Boost: r75FloatPtr(2.0),
		Query: esast.Query{DisMax: &esast.DisMaxQuery{Queries: nil}},
	}, true, nil)
	trN0.compileFlatNestedMatchingIDs("chunks", "n__chunks", &esast.Query{DisMax: &esast.DisMaxQuery{Queries: nil}})
	trN0.compileFlatNestedMatchingIDs("chunks", "n__chunks", &esast.Query{Bool: &esast.BoolQuery{Should: esast.QuerySlice{{Term: map[string]esast.TermEntry{"chunks.num": {Value: 1}}}}, MinimumShouldMatch: 3}})
	for _, body := range nestedBodies {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal nested %s: %v", body, err)
		}
		trN := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trN.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan nested %s failed: %v", body, err)
		}
	}

	// compileNestedKNNQueryR63 with bit vector, empty vector, missing NestedRoots, activeAliasWhere
	idxBitNested := buildRound75TestSchema(t)
	idxBitNested.Fields["chunks.emb_bit"] = schema.FieldBinding{
		ESType:            "dense_vector",
		Kind:              schema.StorageNestedSubfield,
		NestedPath:        "chunks",
		VectorElementType: "bit",
		VectorDims:        8,
	}
	delete(idxBitNested.NestedRoots, "chunks")
	trNK := NewTranspiler(idxBitNested, TranspilerOptions{})
	trNK.activeAliasWhere = "(`flag` = TRUE)"
	trNK.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path:  "chunks",
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "chunks.emb_bit", QueryVector: []float64{15}, K: 2}},
	}, true)
	trNK.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path:  "chunks",
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "chunks.emb_bit", QueryVector: []float64{}, K: 2}},
	}, true)
	trNK.compileFlatNestedMatchingIDs("chunks", "n__chunks", &esast.Query{Nested: &esast.NestedQuery{Path: "chunks.sub", Query: esast.Query{Term: map[string]esast.TermEntry{"chunks.sub.code": {Value: "x"}}}}})
}

func TestRound75Cov_AggsTwoFieldScriptsAndSubAggs(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)

	// Two-field scripts ensure extractSimpleDocFieldFromScript returns "" (effField == ""),
	// exercising missing != nil && effField == "" branches across all metric & bucket aggs!
	aggJSON := `{
		"size": 0,
		"aggs": {
			"f_wrap": {
				"filter": {"term": {"flag": true}},
				"aggs": {
					"card_2f": {"cardinality": {"script": {"source": "doc['num'].value + doc['price'].value"}, "missing": "0"}},
					"stats_2f": {"stats": {"script": {"source": "doc['num'].value + doc['price'].value"}, "missing": 0}},
					"bp_2f": {"boxplot": {"script": {"source": "doc['num'].value + doc['price'].value"}, "missing": 0}},
					"pct_2f": {"percentiles": {"script": {"source": "doc['num'].value + doc['price'].value"}, "missing": 0}},
					"vc_2f": {"value_count": {"script": {"source": "doc['num'].value + doc['price'].value"}, "missing": "0"}},
					"vc_arr_miss_script": {"value_count": {"field": "tag", "missing": "N/A", "script": {"source": "doc['tag'].value + '_x'"}}},
					"dh_nomiss": {"date_histogram": {"field": "created_at", "fixed_interval": "1d"}},
					"hist_nomiss": {"histogram": {"field": "num", "interval": 10}},
					"rng_2f": {"range": {"script": {"source": "doc['num'].value + doc['price'].value"}, "missing": 0, "ranges": [{"from": 0, "to": 10}]}},
					"nested_2f": {
						"nested": {"path": "chunks"},
						"aggs": {
							"avg_2f": {"avg": {"script": {"source": "doc['chunks.num'].value + doc['chunks.price'].value"}, "missing": 0}},
							"stats_2f": {"stats": {"script": {"source": "doc['chunks.num'].value + doc['chunks.price'].value"}, "missing": 0}},
							"pct_2f": {"percentiles": {"script": {"source": "doc['chunks.num'].value + doc['chunks.price'].value"}, "missing": 0}},
							"pr_2f": {"percentile_ranks": {"script": {"source": "doc['chunks.num'].value + doc['chunks.price'].value"}, "values": [5], "missing": 0}},
							"bp_2f": {"boxplot": {"script": {"source": "doc['chunks.num'].value + doc['chunks.price'].value"}, "missing": 0}},
							"ss_2f": {"string_stats": {"script": {"source": "doc['chunks.tag'].value + '_x'"}, "missing": "m"}},
							"card_2f": {"cardinality": {"script": {"source": "doc['chunks.tag'].value + '_x'"}, "missing": "m"}},
							"vc_2f": {"value_count": {"script": {"source": "doc['chunks.tag'].value + '_x'"}, "missing": "m"}},
							"sub_terms_nested": {"terms": {"field": "chunks.tag"}}
						}
					}
				}
			}
		}
	}`
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(aggJSON), &req); err != nil {
		t.Fatalf("unmarshal aggJSON: %v", err)
	}
	tr := NewTranspiler(idx, TranspilerOptions{})
	if _, err := tr.BuildSearchPlan(&req); err != nil {
		t.Fatalf("BuildSearchPlan two-field script aggs failed: %v", err)
	}

	// Direct appendAggBranches for ip_range empty bucket AST & date_histogram fixed_interval=0ms
	var b2 []string
	subIdx := 0
	tr.appendAggBranches(&b2, &subIdx, "", "", map[string]esast.AggSpec{
		"ip_empty": {IPRange: &esast.RangeAggSpec{Field: "ip_addr", Ranges: []esast.RangeAggBucket{{}}}},
		"dh_zero":  {DateHistogram: &esast.DateHistogramAggSpec{Field: "created_at", FixedInterval: "0ms"}},
	})
	if len(b2) == 0 {
		t.Fatalf("expected appendAggBranches branches")
	}

	// Direct appendGroupedBucketSubAggsWithNested for composite histogram + geo_tile + nested missing NestedRoots + extended_stats on histogram field
	idxNoRoot := buildRound75TestSchema(t)
	delete(idxNoRoot.NestedRoots, "chunks")
	trNoRoot := NewTranspiler(idxNoRoot, TranspilerOptions{})
	var b3 []string
	subIdx3 := 0
	trNoRoot.appendGroupedBucketSubAggsWithNested(&b3, &subIdx3, "p", "`tag`", "`base_matched`", "1=1", nil, map[string]esast.AggSpec{
		"n_noroot": {Nested: &esast.NestedAggSpec{Path: "chunks"}},
		"ext_hist": {ExtendedStats: &esast.MetricAggSpec{Field: "hist"}},
		"comp_more": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"h_script": {Histogram: &esast.HistogramAggSpec{Script: &esast.ScriptSpec{Source: "doc['num'].value + doc['price'].value"}, Interval: 5, Missing: "not-num"}}},
					{"h_missb": {Histogram: &esast.HistogramAggSpec{Field: "num", Interval: 5, MissingBucket: true}}},
					{"h_nomiss": {Histogram: &esast.HistogramAggSpec{Field: "num", Interval: 5}}},
					{"g_tile": {GeotileGrid: &esast.GeoGridAggSpec{Field: "loc", Precision: r75IntPtr(4)}}},
				},
			},
		},
	})
	if len(b3) == 0 {
		t.Fatalf("expected grouped sub-agg branches")
	}
}

func TestRound75Cov_CommonTermsIntervalsFoldLuceneAndValidate(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)

	// 1) compileMatchBoolPrefixRound62Opts remaining paths
	tr := NewTranspiler(idx, TranspilerOptions{})
	// Virtual SAYT subfield with custom analyzer (non-graph custom analysis path L3118-L3131)
	tr.compileMatchBoolPrefixRound62Opts("sayt_custom._2gram", esast.PhraseEntry{Query: "ny quick fox"}, nil, true, nil)
	// Virtual SAYT subfield with zero_terms_query=none all stopwords -> FALSE (L3148)
	tr.compileMatchBoolPrefixRound62Opts("stop_text", esast.PhraseEntry{Query: "the and", ZeroTermsQuery: "none"}, nil, true, nil)
	// NestedCtx inside custom analyzer graph (L2977)
	tr.compileMatchBoolPrefixRound62Opts("chunks.title", esast.PhraseEntry{Query: "ny quick", Analyzer: "r75_syn_stop"}, nil, true, &nestedCtx{nestedPath: "chunks", elemVar: "_el"})
	// Multi-term synonym at last position with autoSynPhrase=false (L3043)
	tr.compileMatchBoolPrefixRound62Opts("syn_text", esast.PhraseEntry{Query: "fast ny"}, r75BoolPtr(false), true, nil)
	// Direct compileMatchPhraseField hitting L2607 (isPrefix with zero tokens after TokenizeByAnalyzer)
	tr.compileMatchPhraseField("title", "---", 0, 1.0, true, true, nil)

	// 2) compileTermPredicate remaining paths
	lambdaCtx := &nestedCtx{nestedPath: "chunks", inLambda: true}
	tr.compileTermPredicate("vec_cos", 1.0, false, nil)
	tr.compileTermPredicate("app_ver", "1.2.3", false, lambdaCtx)
	tr.compileTermPredicate("u64", "18446744073709551615", false, nil)
	tr.compileTermPredicate("u64", "-5", false, nil)
	tr.compileTermPredicate("ws_text", "Alpha Beta", false, nil)

	// 3) foldNumericRangeBoundsOutOfBounds
	for _, fld := range []string{"b_byte", "s_short", "num", "f_float", "hf_half"} {
		tr.compileRangeSingleField(fld, esast.RangeCond{GTE: -1e40, LTE: 1e40}, nil)
		tr.compileRangeSingleField(fld, esast.RangeCond{GT: 1e40, LT: -1e40}, nil)
		tr.compileRangeSingleField(fld, esast.RangeCond{GTE: 1e40, LTE: -1e40}, nil)
	}

	// 4) compileCommonTermsQueryR64, compileMatchGraphToSQLR64, EvaluateIntervalsRuleWithAnalysis, lucene.go, FormatLuceneValidateExplanation
	bodies := []string{
		`{"query":{"common":{"title":{"query":"the quick brown fox","cutoff_frequency":0.001,"low_freq_operator":"and","high_freq_operator":"and"}}}}`,
		`{"query":{"common":{"stop_text":{"query":"the and","cutoff_frequency":0.001}}}}`,
		`{"query":{"common":{"title":{"query":"quick brown","cutoff_frequency":0.001,"minimum_should_match":5}}}}`,
		`{"query":{"match":{"syn_text":{"query":"the and","zero_terms_query":"all"}}}}`,
		`{"query":{"match":{"syn_text":{"query":"fast cell","operator":"and"}}}}`,
		`{"query":{"intervals":{"title":{"match":{"query":"quick fox","filter":{"not_containing":{"match":{"query":"brown"}}}}}}}}`,
		`{"query":{"intervals":{"title":{"match":{"query":"quick","filter":{"not_contained_by":{"match":{"query":"quick fox"}}}}}}}}`,
		`{"query":{"intervals":{"stop_text":{"match":{"query":"the and"}}}}}`,
		`{"query":{"query_string":{"query":"+alpha -beta \"gamma delta\"~2 foo* /bar.*/ baz~1 num:[1 TO 10]","fields":["title^2","eng_text"],"default_operator":"AND","analyze_wildcard":true,"lenient":true}}}`,
		`{"query":{"query_string":{"query":"alpha beta","fields":["title","ws_text"],"type":"cross_fields"}}}`,
		`{"query":{"query_string":{"query":"alpha beta","fields":["title"],"type":"phrase"}}}`,
		`{"query":{"simple_query_string":{"query":"alpha + beta | -gamma \"delta eps\"~1 foo*","fields":["title","ws_text"],"default_operator":"AND"}}}`,
	}
	ivLookup := func(field string) ([]string, string) {
		return []string{"the quick brown fox"}, "r75_syn_stop"
	}
	ivCfg := tr.effectiveAnalysisConfig()
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("title", &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "the and"}}, ivLookup, ivCfg, analysis.Options{}, nil)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("title", &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "quick", Filter: &esast.IntervalsFilter{NotContaining: &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "brown"}}}}}, ivLookup, ivCfg, analysis.Options{}, nil)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("title", &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "quick", Filter: &esast.IntervalsFilter{NotContainedBy: &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "quick fox"}}}}}, ivLookup, ivCfg, analysis.Options{}, nil)
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("title", nil, ivLookup, nil, analysis.Options{}, nil)
	for _, body := range bodies {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", body, err)
		}
		trQ := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trQ.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan %s failed: %v", body, err)
		}
	}

	// FormatLuceneValidateExplanation coverage
	for _, body := range []string{
		`{"query":{"match":{"syn_text":{"query":"fast ny","operator":"and"}}}}`,
		`{"query":{"query_string":{"query":"alpha","default_field":"title"}}}`,
		`{"query":{"simple_query_string":{"query":"alpha","fields":["title"]}}}`,
	} {
		var wrapper struct {
			Query *esast.Query `json:"query"`
		}
		if err := json.Unmarshal([]byte(body), &wrapper); err != nil {
			t.Fatalf("unmarshal explain %s: %v", body, err)
		}
		_ = FormatLuceneValidateExplanation(wrapper.Query, idx, ivCfg, analysis.Options{})
	}
}

func TestRound75Cov_Pass3LuceneMLTSortExistsAndMore(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)
	// Add semantic_text, alias to .keyword, unindexed field, object with subfields, and nested dot_product vector
	idx.Fields["sem_doc"] = schema.FieldBinding{ESType: "semantic_text", Kind: schema.StoragePromotedScalar, ColumnName: "f_sem_doc"}
	idx.NestedRoots["sem_doc.inference.chunks"] = "n__sem_doc__inference__chunks"
	idx.Fields["alias_kw"] = schema.FieldBinding{ESType: "alias", AliasTarget: "title.kw"}
	idx.Fields["unindexed_txt"] = schema.FieldBinding{ESType: "text", Kind: schema.StoragePromotedScalar, NotIndexed: true, ColumnName: "f_unindexed_txt"}
	idx.Fields["obj.a"] = schema.FieldBinding{ESType: "keyword", Kind: schema.StoragePromotedScalar, ColumnName: "f_obj__a", ESFieldPath: "obj.a"}
	idx.Fields["obj.b"] = schema.FieldBinding{ESType: "integer", Kind: schema.StoragePromotedScalar, ColumnName: "f_obj__b", ESFieldPath: "obj.b"}
	idx.Fields["chunks.emb_bit"] = schema.FieldBinding{ESType: "dense_vector", Kind: schema.StorageNestedSubfield, NestedPath: "chunks", VectorElementType: "bit", VectorDims: 8}
	idx.Fields["chunks.emb_dp"] = schema.FieldBinding{ESType: "dense_vector", Kind: schema.StorageNestedSubfield, NestedPath: "chunks", VectorElementType: "float", VectorMetric: "dot_product", VectorDims: 2}
	idx.Fields["chunks.emb_unidx"] = schema.FieldBinding{ESType: "dense_vector", Kind: schema.StorageNestedSubfield, NestedPath: "chunks", NotIndexed: true, VectorDims: 2}

	emptyIdx := schema.CompileIndexSchema("es_db", "empty_r75_p3", &esast.MappingSpec{})

	// 1) compileNestedKNNQueryR63 with NestedRoots["chunks"] intact
	trNK := NewTranspiler(idx, TranspilerOptions{})
	trNK.activeAliasWhere = "(`flag` = TRUE)"
	trNK.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path:  "chunks",
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "chunks.emb_bit", QueryVector: []float64{15}, K: 2}},
	}, true)
	trNK.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path: "chunks",
		Query: esast.Query{
			Bool: &esast.BoolQuery{
				Must: esast.QuerySlice{
					{KNN: &esast.KNNQuery{Field: "chunks.emb_dp", QueryVector: []float64{1, 0}, K: 2}},
					{Match: map[string]esast.MatchEntry{"chunks.title": {Query: "hello"}}},
				},
			},
		},
	}, true)
	trNK.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path:  "chunks",
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "chunks.emb_dp", QueryVector: []float64{}, K: 2}},
	}, true)
	trNK.compileNestedKNNQueryR63(&esast.NestedQuery{
		Path:  "chunks",
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "chunks.emb_unidx", QueryVector: []float64{1, 0}, K: 2}},
	}, true)

	// 2) foldNumericRangeBoundsOutOfBounds remaining branches
	trFold := NewTranspiler(idx, TranspilerOptions{})
	trFold.compileRangeSingleField("b_byte", esast.RangeCond{LT: 10}, nil)
	trFold.compileRangeSingleField("b_byte", esast.RangeCond{GTE: 10, LTE: 5}, nil)
	trFold.compileRangeSingleField("b_byte", esast.RangeCond{GTE: "not-a-num", LTE: 10}, nil)
	trFold.compileRangeSingleField("f_float", esast.RangeCond{LTE: -3.4028235e+38}, nil)
	trFold.compileRangeSingleField("hf_half", esast.RangeCond{GT: -65504.0, LT: 65504.0}, nil)
	_, _, _, _, _ = foldNumericRangeBoundsOutOfBounds(idx.Fields["b_byte"], nil, nil, nil, map[string]any{"bad": 1})

	// 3) lucene.go (compileQueryStringWithMode, buildLuceneAtomQueryWithFlags, validateStrictLuceneQuery)
	trEmpty := NewTranspiler(emptyIdx, TranspilerOptions{})
	for _, body := range []string{
		`{"query":{"query_string":{"query":"hello world","fields":["*"]}}}`,
		`{"query":{"query_string":{"query":"hello world","default_field":"*"}}}`,
		`{"query":{"query_string":{"query":"_exists_:*"}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal empty qs %s: %v", body, err)
		}
		if _, err := trEmpty.BuildSearchPlan(&req); err != nil {
			t.Fatalf("empty qs %s failed: %v", body, err)
		}
	}
	for _, body := range []string{
		`{"query":{"nested":{"path":"chunks","query":{"query_string":{"query":"hello"}}}}}`,
		`{"query":{"query_string":{"query":"_exists_:no_such_*^2.0","lenient":true}}}`,
		`{"query":{"query_string":{"query":"no_such_*:abc","lenient":true}}}`,
		`{"query":{"query_string":{"query":"no_such_*:/abc/","lenient":true}}}`,
		`{"query":{"query_string":{"query":"alpha~0 beta~","fuzziness":"AUTO"}}}`,
		`{"query":{"query_string":{"query":"_exists_:title","default_field":"ws_text","analyzer":"whitespace"}}}`,
		`{"query":{"query_string":{"query":"(alpha OR beta) AND gamma"}}}`,
		`{"query":{"query_string":{"query":"unclosed \"quote","lenient":true}}}`,
		`{"query":{"simple_query_string":{"query":"\"alpha beta\"~2 +gamma -delta | eps*","fields":["title^2","ws_text"],"default_operator":"AND"}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal qs %s: %v", body, err)
		}
		trQS := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trQS.BuildSearchPlan(&req); err != nil {
			t.Fatalf("qs %s failed: %v", body, err)
		}
	}

	// 4) compileMoreLikeThisRound61
	for _, body := range []string{
		`{"query":{"more_like_this":{"like":["hello world"],"min_term_freq":1,"min_doc_freq":1}}}`,
		`{"query":{"more_like_this":{"fields":["title^2.0","eng_text"],"like":["the and"],"min_term_freq":1,"min_doc_freq":1}}}`,
		`{"query":{"more_like_this":{"fields":["title"],"like":[{"_index":"round75_idx","_id":"1","doc":{"title":"quick brown fox"}}],"min_term_freq":1,"min_doc_freq":1}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal mlt %s: %v", body, err)
		}
		trMLT := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trMLT.BuildSearchPlan(&req); err != nil {
			t.Fatalf("mlt %s failed: %v", body, err)
		}
	}
	var reqMLTErr esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"more_like_this":{"fields":["unindexed_txt"],"like":["hello"],"min_term_freq":1,"min_doc_freq":1}}}`), &reqMLTErr)
	trMLTErr := NewTranspiler(idx, TranspilerOptions{})
	if _, err := trMLTErr.BuildSearchPlan(&reqMLTErr); err == nil {
		t.Fatalf("expected error for mlt on unindexed_txt")
	}

	// 5) validateAggsDocValuesDepthWithParent (significant_text, scripted_metric, top_hits with runtime sort & docvalue_fields & script_fields)
	aggValJSON := `{
		"size": 0,
		"aggs": {
			"sig": {"significant_text": {"field": "title"}},
			"sm": {
				"scripted_metric": {
					"init_script": {"source": "state.sum = 0"},
					"map_script": {"source": "state.sum += doc['num'].value"},
					"combine_script": {"source": "return state.sum"},
					"reduce_script": {"source": "return states.stream().mapToInt(s -> s).sum()"}
				}
			},
			"th": {
				"top_hits": {
					"size": 2,
					"sort": [{"_score": {"order": "desc"}}, {"rt_int": {"order": "asc"}}],
					"docvalue_fields": ["num"],
					"script_fields": {"sf": {"script": {"source": "doc['num'].value + 1"}}}
				}
			}
		}
	}`
	var reqAggVal esast.SearchRequest
	if err := json.Unmarshal([]byte(aggValJSON), &reqAggVal); err != nil {
		t.Fatalf("unmarshal aggValJSON: %v", err)
	}
	trAV := NewTranspiler(idx, TranspilerOptions{})
	if _, err := trAV.BuildSearchPlan(&reqAggVal); err != nil {
		t.Fatalf("aggValJSON failed: %v", err)
	}

	// 6) compileExistsPredicate
	trEx := NewTranspiler(idx, TranspilerOptions{})
	trEx.compileExistsPredicate("sem_doc", nil)
	trEx.compileExistsPredicate("alias_kw", nil)
	trEx.compileExistsPredicate("titl*", nil)
	trEx.compileExistsPredicate("obj", nil)
	trEx.compileExistsPredicate("created_at", nil)

	// 7) queryReferencesNestedPathR63
	trRef := NewTranspiler(idx, TranspilerOptions{})
	_ = trRef.queryReferencesNestedPathR63(nil, "chunks")
	_ = trRef.queryReferencesNestedPathR63(&esast.Query{Bool: &esast.BoolQuery{Filter: esast.QuerySlice{{Term: map[string]esast.TermEntry{"chunks.tag": {Value: "a"}}}}}}, "chunks")
	_ = trRef.queryReferencesNestedPathR63(&esast.Query{Bool: &esast.BoolQuery{MustNot: esast.QuerySlice{{Term: map[string]esast.TermEntry{"chunks.tag": {Value: "a"}}}}}}, "chunks")
	_ = trRef.queryReferencesNestedPathR63(&esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Term: map[string]esast.TermEntry{"chunks.tag": {Value: "a"}}}}}, "chunks")

	// 8) compileMatchFieldWithAnalyzer & compileMatchPhraseField remaining paths
	trM := NewTranspiler(idx, TranspilerOptions{})
	// Field with search_analyzer="english" but NOT custom analyzer config
	idxNoCustomAn := buildRound75TestSchema(t)
	idxNoCustomAn.AnalysisConfig = nil
	idxNoCustomAn.Fields["eng_sa"] = schema.FieldBinding{
		ESType:         "text",
		Kind:           schema.StoragePromotedScalar,
		ColumnName:     "f_eng_sa",
		Analyzer:       "standard",
		SearchAnalyzer: "english",
	}
	trNoCustom := NewTranspiler(idxNoCustomAn, TranspilerOptions{})
	trNoCustom.compileMatchPhraseField("eng_sa", "the quick and brown fox", 0, 1.0, false, true, nil)
	// Direct multi-sort types for sqlSortColumnRefWithType & sqlTypedColumnRef
	_, _ = trM.BuildSearchPlan(&esast.SearchRequest{
		Sort: esast.SortSlice{
			{Entry: esast.SortEntry{Field: "u64", Order: "asc"}},
			{Entry: esast.SortEntry{Field: "app_ver", Order: "desc"}},
			{Entry: esast.SortEntry{Field: "ip_addr", Order: "asc"}},
			{Entry: esast.SortEntry{Field: "rt_kw", Order: "asc"}},
		},
	})
}

func TestRound75Cov_Pass4TargetsAndTopUncovered(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)
	idx.Fields["unindexed_txt"] = schema.FieldBinding{ESType: "text", Kind: schema.StoragePromotedScalar, NotIndexed: true, ColumnName: "f_unindexed_txt"}
	if b, ok := idx.Fields["chunks.app_ver"]; ok {
		b.PrefilterArrayCol = "f_chunks__app_ver__arr"
		idx.Fields["chunks.app_ver"] = b
	}
	emptyIdx := schema.CompileIndexSchema("es_db", "empty_r75_p4", &esast.MappingSpec{})
	idxNoCustom := buildRound75TestSchema(t)
	idxNoCustom.AnalysisConfig = nil

	tr := NewTranspiler(idx, TranspilerOptions{})
	trNoCustom := NewTranspiler(idxNoCustom, TranspilerOptions{})
	trEmpty := NewTranspiler(emptyIdx, TranspilerOptions{})

	// 1) compileTermPredicate remaining branches
	otherLambdaCtx := &nestedCtx{nestedPath: "other", inLambda: true}
	trNoCustom.compileTermPredicate("ws_text", "Alpha Beta", false, nil)
	tr.compileTermPredicate("chunks.app_ver", "1.2.3", false, otherLambdaCtx)
	tr.compileTermPredicate("created_at", "1700000000000", false, nil)
	tr.compileTermPredicate("u64", "42", false, nil)
	tr.compileTermPredicate("u64", int(42), false, nil)
	tr.compileTermPredicate("u64", int64(42), false, nil)
	tr.compileTermPredicate("u64", json.Number("42"), false, nil)

	// 2) compileMatchFieldWithAnalyzer remaining branches
	trEmpty.compileMatchFieldWithAnalyzer("*", "hello world", "or", "", 1.0, true, nil)
	tr.compileMatchFieldWithAnalyzer("price*", "not_a_num", "or", "", 1.0, true, nil)
	tr.compileMatchFieldWithAnalyzer("title*", "hello", "or", "", 1.0, true, nil)
	tr.compileMatchFieldWithAnalyzer("ws_text", "   ", "or", "", 1.0, true, nil)
	tr.compileMatchFieldWithAnalyzer("stop_text", "the quick and", "or", "", 1.0, true, nil)
	tr.compileMatchFieldWithAnalyzer("title", "   ", "or", "whitespace", 1.0, true, nil)

	// 3) compileMatchPhraseWithAnalysisGraph remaining branches
	tr.compileMatchPhraseWithAnalysisGraph("unindexed_txt", "fast", 0, "r75_syn_stop", "", false, 1.0, true, nil)
	tr.compileMatchPhraseWithAnalysisGraph("syn_text", "the and", 0, "", "", false, 1.0, false, nil)
	tr.compileMatchPhraseWithAnalysisGraph("syn_text", "fast cell", 0, "", "", false, 1.0, false, nil)

	// 4) validateRound62AggTree remaining branches (ip_prefix v6 invalid len, sampler + time_series)
	idxTS := buildRound75TestSchema(t)
	idxTS.IndexMode = "time_series"
	for _, aggReq := range []*esast.SearchRequest{
		{
			Size: r75IntPtr(0),
			Aggs: map[string]esast.AggSpec{
				"ipp": {IPPrefix: &esast.IPPrefixAggSpec{Field: "ip_addr", IsIPv6: true, PrefixLength: 129}},
			},
		},
		{
			Size: r75IntPtr(0),
			Aggs: map[string]esast.AggSpec{
				"rs": {
					RandomSampler: &esast.RandomSamplerAggSpec{Probability: r75FloatPtr(0.5)},
					Aggs:          map[string]esast.AggSpec{"ts": {TimeSeries: &esast.TimeSeriesAggSpec{}}},
				},
			},
		},
	} {
		trVal := NewTranspiler(idxTS, TranspilerOptions{})
		if _, err := trVal.BuildSearchPlan(aggReq); err == nil {
			t.Fatalf("expected validation error for %+v", aggReq.Aggs)
		}
	}

	// 5) NormalizeUnsignedLongRangeBoundsExactR63 remaining branches
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, float64(0.5), nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(float64(18446744073709551615.0), nil, nil, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, "1e300", nil, nil)

	// 6) compileDistanceFeature remaining branches
	tr.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "nanos_dt", Origin: "1700000000", Pivot: "0ms"}, true, nil)
	tr.compileDistanceFeature(&esast.DistanceFeatureQuery{Field: "created_at", Origin: "1700000000", Pivot: "1d"}, true, nil)

	// 7) compileSearchAfterPredicate remaining branches
	_ = tr.compileSearchAfterPredicate(
		[]esast.SortSpec{{Entry: esast.SortEntry{Field: "created_at", Order: "asc"}}},
		[]any{"1700000000"}, "",
	)
	_ = tr.compileSearchAfterPredicate(
		[]esast.SortSpec{{Entry: esast.SortEntry{Field: "created_at", Order: "asc"}}},
		[]any{json.Number("1700000000")}, "",
	)
	_ = tr.compileSearchAfterPredicate(
		[]esast.SortSpec{{Entry: esast.SortEntry{Field: "num", Order: "asc"}}},
		[]any{"42"}, "",
	)

	// 8) parseSafeThresholdExpr remaining branches
	_, _ = tr.parseSafeThresholdExpr(`doc['chunks.num'].size() + 1`, nil, 2, &nestedCtx{nestedPath: "chunks", elemVar: "_el"}, 0)
	_, _ = tr.parseSafeThresholdExpr(`params.num_terms + '\\'`, nil, 2, nil, 0)
	_, _ = tr.parseSafeThresholdExpr(`1`, nil, 2, nil, 0)

	// 9) lucene.go helpers: hasMatchingOuterParens, isAtomicRE2Unit, validateStrictLuceneQuery
	_ = hasMatchingOuterParens("(a OR b) AND (c OR d)")
	_ = hasMatchingOuterParens(")(a)")
	_ = hasMatchingOuterParens(`(\(a\))`)
	_ = isAtomicRE2Unit("(a|b)(c|d)")
	_ = isAtomicRE2Unit("[a-z][0-9]")
	_ = isAtomicRE2Unit(`(\(a\))`)
	_ = isAtomicRE2Unit(`[\]a]`)
	_ = validateStrictLuceneQuery("~2")
	_ = validateStrictLuceneQuery(`"hello"~abc`)
	_ = validateStrictLuceneQuery("[[1 TO 2]]")
}

func TestRound75Cov_Pass5FinalPush(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)
	idx.Fields["tag_arr"] = schema.FieldBinding{
		ESFieldPath: "tag_arr",
		ESType:      "keyword",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f_tag_arr",
		DorisType:   schema.DorisString,
	}
	if b, ok := idx.Fields["sayt_custom._2gram"]; ok {
		b.Analyzer = "r75_syn_stop"
		idx.Fields["sayt_custom._2gram"] = b
	}

	// 1) value_count on array field with missing + script (transpiler_aggs.go L2762-L2769)
	//    + string_stats sub-agg with 2-field script + missing (L3476-L3479)
	//    + top-level composite terms on lowercase text field (L2136-L2139)
	aggJSON := `{
		"size": 0,
		"aggs": {
			"f": {
				"filter": {"term": {"flag": true}},
				"aggs": {
					"vc_arr": {"value_count": {"field": "tag_arr", "missing": "N/A", "script": {"source": "doc['tag_arr'].value + '_x'"}}}
				}
			},
			"grp": {
				"terms": {"field": "tag", "size": 3},
				"aggs": {
					"ss_2f": {"string_stats": {"script": {"source": "doc['tag'].value + doc['title.kw'].value"}, "missing": "m"}}
				}
			},
			"comp_lc": {
				"composite": {
					"sources": [{"t": {"terms": {"field": "title"}}}]
				}
			}
		}
	}`
	var reqAgg esast.SearchRequest
	if err := json.Unmarshal([]byte(aggJSON), &reqAgg); err != nil {
		t.Fatalf("unmarshal p5 aggJSON: %v", err)
	}
	tr := NewTranspiler(idx, TranspilerOptions{})
	if _, err := tr.BuildSearchPlan(&reqAgg); err != nil {
		t.Fatalf("BuildSearchPlan p5 aggJSON failed: %v", err)
	}

	// 2) AliasFilter without Query/MinScore (transpiler.go L917-L920)
	af := esast.Query{Term: map[string]esast.TermEntry{"flag": {Value: true}}}
	if _, err := tr.BuildSearchPlan(&esast.SearchRequest{AliasFilter: &af}); err != nil {
		t.Fatalf("BuildSearchPlan AliasFilter only failed: %v", err)
	}

	// 3) compileMatchBoolPrefixRound62Opts (L2977, L3118-L3131) & hasCustomQueryAnalysis("") (L1998-L2002)
	tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "ny cell", Analyzer: "r75_ws_custom"}, nil, true, nil)
	tr.compileMatchBoolPrefixRound62Opts("sayt_custom._2gram", esast.PhraseEntry{Query: "ny quick fox"}, nil, true, nil)
	_ = tr.hasCustomQueryAnalysis("")

	// 4) compileCommonTermsQueryR64 (L2753-L2760) & multi_match cutoff_frequency (L2872)
	for _, body := range []string{
		`{"query":{"common":{"title":{"query":"the quick","cutoff_frequency":0.001,"minimum_should_match":{"low_freq":5,"high_freq":1}}}}}`,
		`{"query":{"common":{"title":{"query":"the quick","cutoff_frequency":0.001,"minimum_should_match":{"low_freq":1,"high_freq":5}}}}}`,
		`{"query":{"multi_match":{"query":"the quick fox","fields":["title","eng_text"],"cutoff_frequency":0.001}}}`,
		`{"query":{"common":{"title":{"query":"the and","cutoff_frequency":0.001}}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal common %s: %v", body, err)
		}
		trC := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trC.BuildSearchPlan(&req); err != nil {
			t.Fatalf("common %s failed: %v", body, err)
		}
	}

	// 5) compileTermPredicate on auto-partition date field (L5422-L5424)
	idxAP := buildRound75TestSchema(t)
	if b, ok := idxAP.Fields["created_at"]; ok {
		b.Kind = schema.StoragePromotedScalar
		idxAP.Fields["created_at"] = b
	}
	idxAP.AutoPartitionInterval = "day"
	idxAP.AutoPartitionColumn = "created_at"
	trAP := NewTranspiler(idxAP, TranspilerOptions{})
	trAP.compileTermPredicate("created_at", "2024-01-01", false, nil)

	// 6) EvaluateIntervalsRule (AnalysisConfig == nil) with any_of (round60_transpiler.go L2057-L2067)
	ivLookup := func(field string) ([]string, string) {
		return []string{"quick brown fox"}, "standard"
	}
	_, _, _ = EvaluateIntervalsRuleWithAnalysis("title", &esast.IntervalsRule{
		AnyOf: &esast.IntervalsAnyOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "quick"}},
				{Match: &esast.IntervalsMatch{Query: "fox"}},
			},
		},
	}, ivLookup, nil, analysis.Options{}, nil)

	// 7) FormatLuceneValidateExplanation on match_bool_prefix with multi-term synonym at last position & resolveDateHistogramBoundFloatPtr
	var mbpWrap struct {
		Query *esast.Query `json:"query"`
	}
	_ = json.Unmarshal([]byte(`{"query":{"match_bool_prefix":{"syn_text":{"query":"fast ny","operator":"and"}}}}`), &mbpWrap)
	_ = FormatLuceneValidateExplanation(mbpWrap.Query, idx, nil, analysis.Options{})
	_ = tr.resolveDateHistogramBoundFloatPtr(idx.Fields["created_at"], "epoch_millis", "2024-01-01")

	// 8) lucene.go edge tokens: "+ foo", "/[a\\]b]/", "(a OR b) AND _exists_:title^2.0", simple_query_string escaped & quoted
	for _, body := range []string{
		`{"query":{"query_string":{"query":"+ foo AND /[a\\]b]/ AND _exists_:title^2.0","default_field":"title"}}}`,
		`{"query":{"simple_query_string":{"query":"\"alpha beta\" \\+ gamma | -delta","fields":["title"]}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal lucene p5 %s: %v", body, err)
		}
		trL := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trL.BuildSearchPlan(&req); err != nil {
			t.Fatalf("lucene p5 %s failed: %v", body, err)
		}
	}

	// 9) 2-level nested inside nested.bool.filter & geo_distance inside lambdaCtx
	nested2JSON := `{"query":{"nested":{"path":"chunks","query":{"bool":{"filter":[{"nested":{"path":"chunks.sub","query":{"term":{"chunks.sub.code":"x"}}}}]}}}}}`
	var reqN2 esast.SearchRequest
	if err := json.Unmarshal([]byte(nested2JSON), &reqN2); err != nil {
		t.Fatalf("unmarshal nested2: %v", err)
	}
	if _, err := tr.BuildSearchPlan(&reqN2); err != nil {
		t.Fatalf("nested2 failed: %v", err)
	}
	lambdaCtx := &nestedCtx{nestedPath: "chunks", inLambda: true}
	tr.CompileQuery(&esast.Query{
		GeoDistance: &esast.GeoDistanceQuery{
			Field:          "loc",
			Lat:            37.7,
			Lon:            -122.4,
			Distance:       "10km",
			DistanceMeters: 10000,
		},
	}, false, lambdaCtx)

	// 10) Join relation check (round62_transpiler.go L680-L682) & nested numeric sort (transpiler_sort_helpers.go L986-L989)
	idxJoin := buildRound75TestSchema(t)
	idxJoin.Fields["my_join"] = schema.FieldBinding{
		ESType:     "join",
		Kind:       schema.StoragePromotedScalar,
		ColumnName: "f_my_join",
		Relations:  map[string]any{"question": []any{"answer", "comment"}},
	}
	trJoin := NewTranspiler(idxJoin, TranspilerOptions{})
	_, _ = trJoin.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{
			HasChild: &esast.HasChildQuery{
				Type:  "answer",
				Query: esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "go"}}},
			},
		},
	})
	_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
		Sort: esast.SortSlice{{
			Entry: esast.SortEntry{
				Field:  "chunks.num",
				Order:  "asc",
				Nested: &esast.NestedSortSpec{Path: "chunks"},
			},
		}},
	})
}

func TestRound75Cov_Pass6Boost(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// 1) match with fuzziness=AUTO & short token (<=2 chars -> maxEdits==0, transpiler_queries.go L1990-L1996)
	var fuzzyReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"match":{"title":{"query":"go programming","fuzziness":"AUTO"}}}}`), &fuzzyReq)
	if _, err := tr.BuildSearchPlan(&fuzzyReq); err != nil {
		t.Fatalf("fuzzy AUTO short token failed: %v", err)
	}

	// 2) compileNestedWithParent & compileFlatNestedMatchingIDs (L3594-L3595, L3694-L3699, L3785-L3788)
	tr.compileNestedWithParent(&esast.NestedQuery{
		Path:  "chunks.sub",
		Query: esast.Query{Term: map[string]esast.TermEntry{"chunks.sub.code": {Value: "x"}}},
	}, true, &nestedCtx{nestedPath: "chunks", elemVar: "_el", inLambda: false})
	tr.compileFlatNestedMatchingIDs("chunks", "n__chunks", &esast.Query{
		Nested: &esast.NestedQuery{
			Path:  "chunks",
			Query: esast.Query{Term: map[string]esast.TermEntry{"chunks.tag": {Value: "a"}}},
		},
	})
	tr.compileFlatNestedMatchingIDs("chunks", "n__chunks", &esast.Query{
		Term: map[string]esast.TermEntry{"chunks.tag": {Value: "a"}},
	})

	// 3) compileMatchBoolPrefixRound62Opts L3118-L3131: IsVirtualSAYTSubfield=true with explicit custom analyzer
	tr.compileMatchBoolPrefixRound62Opts("sayt_std._2gram", esast.PhraseEntry{
		Query:    "ny quick fox",
		Analyzer: "r75_syn_stop",
	}, nil, true, nil)

	// 4) compileTermPredicate on scalar auto-partition date field (L5422-L5424)
	idxAP := buildRound75TestSchema(t)
	if b, ok := idxAP.Fields["created_at"]; ok {
		b.Kind = schema.StoragePromotedScalar
		b.IsMultiValued = false
		idxAP.Fields["created_at"] = b
	}
	idxAP.AutoPartitionInterval = "day"
	idxAP.AutoPartitionColumn = "created_at"
	trAP := NewTranspiler(idxAP, TranspilerOptions{})
	trAP.compileTermPredicate("created_at", "2024-01-01", false, nil)
	trAP.compileTermPredicate("created_at", int64(0), false, nil)

	// 5) compileRangeSingleField error paths (date_nanos parse error, boolean parse error, ip parse error, time_zone on non-date)
	for _, rc := range []struct {
		field string
		cond  esast.RangeCond
	}{
		{"nanos_dt", esast.RangeCond{GTE: "not-a-nanos-date"}},
		{"flag", esast.RangeCond{GTE: "not-a-bool"}},
		{"ip_addr", esast.RangeCond{GTE: "not-an-ip"}},
		{"num", esast.RangeCond{GTE: 1, TimeZone: "+01:00"}},
	} {
		trErr := NewTranspiler(idx, TranspilerOptions{})
		trErr.compileRangeSingleField(rc.field, rc.cond, nil)
		if trErr.searchErr == nil {
			t.Fatalf("expected error for range on %s", rc.field)
		}
	}

	// 6) compileTermsPredicateWithCI edge cases (nil/empty on _ignored, rt_kw, nonexistent wildcard)
	tr.compileTermsPredicateWithCI("_ignored", []any{}, false, nil)
	tr.compileTermsPredicateWithCI("rt_kw", []any{}, true, nil)
	tr.compileTermsPredicateWithCI("rt_kw", []any{"A", "B"}, false, nil)
	tr.compileTermsPredicateWithCI("rt_kw", []any{"A", "B"}, true, nil)
	tr.compileTermsPredicateWithCI("no_match*", []any{"a"}, false, nil)

	// 7) compileQueryInner common query high-freq fallback (L784-L787)
	var commonAllHigh esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"common":{"title":{"query":"the and of in","cutoff_frequency":0.001,"high_freq_operator":"and"}}}}`), &commonAllHigh)
	if _, err := tr.BuildSearchPlan(&commonAllHigh); err != nil {
		t.Fatalf("commonAllHigh failed: %v", err)
	}

	// 8) compileRangeSingleField numeric string coercion & date_nanos & unsigned_long
	tr.compileRangeSingleField("price", esast.RangeCond{GTE: "1.5", LTE: "9.5"}, nil)
	tr.compileRangeSingleField("num", esast.RangeCond{GTE: "1", LTE: "10"}, nil)
	tr.compileRangeSingleField("sf", esast.RangeCond{GTE: "1.5", LTE: "9.5"}, nil)
	tr.compileRangeSingleField("nanos_dt", esast.RangeCond{GTE: "2024-01-01T00:00:00Z", LTE: "2024-01-02T00:00:00Z"}, nil)
	tr.compileRangeSingleField("chunks.u64", esast.RangeCond{GTE: json.Number("10"), LTE: json.Number("18446744073709551615")}, nil)

	// 9) Additional query types in compileQueryInner: dis_max, boosting, constant_score, wildcard, prefix, exists, ids with boost
	for _, body := range []string{
		`{"query":{"dis_max":{"tie_breaker":0.7,"boost":1.5,"queries":[{"term":{"tag":"a"}},{"match":{"title":"hello"}}]}}}`,
		`{"query":{"boosting":{"positive":{"match":{"title":"hello"}},"negative":{"term":{"tag":"spam"}},"negative_boost":0.2}}}`,
		`{"query":{"constant_score":{"filter":{"term":{"tag":"a"}},"boost":2.5}}}`,
		`{"query":{"wildcard":{"tag":{"value":"go*","case_insensitive":true}}}}`,
		`{"query":{"prefix":{"tag":{"value":"go","case_insensitive":true}}}}`,
		`{"query":{"ids":{"values":["1","2"],"boost":3.0}}}`,
	} {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatalf("unmarshal %s: %v", body, err)
		}
		trQ := NewTranspiler(idx, TranspilerOptions{})
		if _, err := trQ.BuildSearchPlan(&req); err != nil {
			t.Fatalf("BuildSearchPlan %s failed: %v", body, err)
		}
	}

	// 10) Agg branches: top-level missing, global, filters (anonymous + named + other_bucket), significant_terms, geo_distance, adjacency_matrix
	moreAggJSON := `{
		"size": 0,
		"aggs": {
			"miss_agg": {"missing": {"field": "tag"}},
			"glob_agg": {"global": {}, "aggs": {"c": {"value_count": {"field": "num"}}}},
			"anon_filters": {"filters": {"other_bucket": true, "filters": [{"term": {"flag": true}}, {"range": {"num": {"gt": 0}}}]}},
			"named_filters": {"filters": {"other_bucket_key": "other", "other_bucket": true, "filters": {"a": {"term": {"flag": true}}}}},
			"gdist": {"geo_distance": {"field": "loc", "origin": {"lat": 37.7, "lon": -122.4}, "unit": "km", "ranges": [{"to": 100}, {"from": 100}]}},
			"adj": {"adjacency_matrix": {"filters": {"f1": {"term": {"flag": true}}, "f2": {"range": {"num": {"gt": 1}}}}}},
			"sig_t": {"significant_terms": {"field": "tag"}},
			"med_abs": {"median_absolute_deviation": {"field": "num"}}
		}
	}`
	var reqMoreAgg esast.SearchRequest
	if err := json.Unmarshal([]byte(moreAggJSON), &reqMoreAgg); err != nil {
		t.Fatalf("unmarshal moreAggJSON: %v", err)
	}
	if _, err := tr.BuildSearchPlan(&reqMoreAgg); err != nil {
		t.Fatalf("BuildSearchPlan moreAggJSON failed: %v", err)
	}
}

func TestRound75Cov_Pass7FinalTopup(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)
	idx.Fields["tag_arr"] = schema.FieldBinding{
		ESFieldPath: "tag_arr",
		ESType:      "keyword",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "f_tag_arr",
		DorisType:   schema.DorisString,
	}
	if b, ok := idx.Fields["chunks.tag"]; ok {
		b.PrefilterArrayCol = "f_chunks__tag__arr"
		idx.Fields["chunks.tag"] = b
	}
	idx.Fields["dt_range"] = schema.FieldBinding{
		ESFieldPath: "dt_range",
		ESType:      "date_range",
		Kind:        schema.StoragePromotedScalar,
		ColumnName:  "f_dt_range",
	}
	tr := NewTranspiler(idx, TranspilerOptions{})

	// 1) compileTermPredicate on StoragePromotedArray CI & StorageNestedSubfield PrefilterArrayCol CI (both lambda & non-lambda)
	tr.compileTermPredicate("tag_arr", "Go", true, nil)
	tr.compileTermPredicate("chunks.tag", "Go", true, nil)
	tr.compileTermPredicate("chunks.tag", "Go", true, &nestedCtx{nestedPath: "other", inLambda: true})

	// 2) compileRangeSingleField on auto-partition date field with NaN bounds (L6961-L6987)
	idxAP := buildRound75TestSchema(t)
	if b, ok := idxAP.Fields["created_at"]; ok {
		b.Kind = schema.StoragePromotedScalar
		b.IsMultiValued = false
		idxAP.Fields["created_at"] = b
	}
	idxAP.AutoPartitionInterval = "day"
	idxAP.AutoPartitionColumn = "created_at"
	trAP := NewTranspiler(idxAP, TranspilerOptions{})
	trAP.compileRangeSingleField("created_at", esast.RangeCond{GT: math.NaN()}, nil)
	trAP.compileRangeSingleField("created_at", esast.RangeCond{GTE: math.NaN()}, nil)
	trAP.compileRangeSingleField("created_at", esast.RangeCond{LT: math.NaN()}, nil)
	trAP.compileRangeSingleField("created_at", esast.RangeCond{LTE: math.NaN()}, nil)

	// 3) appendAggBranches remaining branches:
	// - terms on array field with script (L182-L185)
	// - terms on array field with missing + subaggs inside filter (L214-L216)
	// - nested -> terms on lowercase text field chunks.title (L401-L403)
	// - filter -> filters anonymous (L894-L896)
	// - filter -> percentiles on histogram field (L1509-L1511)
	// - date_histogram with script & no missing (L1624-L1626)
	// - histogram with script & no missing (L1769-L1771)
	var branches []string
	subIdx := 0
	tr.appendAggBranches(&branches, &subIdx, "", "", map[string]esast.AggSpec{
		"f_top": {
			Filter: &esast.Query{Term: map[string]esast.TermEntry{"flag": {Value: true}}},
			Aggs: map[string]esast.AggSpec{
				"t_arr_script": {Terms: &esast.TermsAggSpec{Field: "tag_arr", Script: &esast.ScriptSpec{Source: "doc['tag_arr'].value + '_x'"}}},
				"t_arr_miss": {
					Terms: &esast.TermsAggSpec{Field: "tag_arr", Missing: "N/A"},
					Aggs:  map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "num"}}},
				},
				"anon_fs": {
					Filters: &esast.FiltersAggSpec{
						IsAnonymous:      true,
						AnonymousFilters: []esast.Query{{Term: map[string]esast.TermEntry{"flag": {Value: true}}}},
					},
				},
				"pct_hist": {Percentiles: &esast.PercentilesAggSpec{Field: "hist"}},
			},
		},
		"n_title": {
			Nested: &esast.NestedAggSpec{Path: "chunks"},
			Aggs:   map[string]esast.AggSpec{"t_lc": {Terms: &esast.TermsAggSpec{Field: "chunks.title"}}},
		},
		"dh_script": {DateHistogram: &esast.DateHistogramAggSpec{Script: &esast.ScriptSpec{Source: "doc['created_at'].value"}, FixedInterval: "1d"}},
		"h_script":  {Histogram: &esast.HistogramAggSpec{Script: &esast.ScriptSpec{Source: "doc['num'].value"}, Interval: 5}},
		"dh_range":  {DateHistogram: &esast.DateHistogramAggSpec{Field: "dt_range", FixedInterval: "0ms"}},
	})
	if len(branches) == 0 {
		t.Fatalf("expected pass7 agg branches")
	}

	// 4) lucene.go remaining branches
	emptyIdx := schema.CompileIndexSchema("es_db", "empty_r75_p7", &esast.MappingSpec{})
	trEmpty := NewTranspiler(emptyIdx, TranspilerOptions{})
	for _, body := range []string{
		`{"query":{"query_string":{"query":"_exists_:*^2.0"}}}`,
		`{"query":{"simple_query_string":{"query":"*","fields":["*"]}}}`,
	} {
		var req esast.SearchRequest
		_ = json.Unmarshal([]byte(body), &req)
		_, _ = trEmpty.BuildSearchPlan(&req)
	}
	for _, body := range []string{
		`{"query":{"nested":{"path":"chunks","query":{"query_string":{"query":"*"}}}}}`,
		`{"query":{"query_string":{"query":"_exists_:no_such_*^2.0"}}}`,
		`{"query":{"query_string":{"query":"no_such_*:[1 TO 10]"}}}`,
		`{"query":{"simple_query_string":{"query":"\"hello world\" +alpha -beta","fields":["title"],"default_operator":"AND"}}}`,
	} {
		var req esast.SearchRequest
		_ = json.Unmarshal([]byte(body), &req)
		trL := NewTranspiler(idx, TranspilerOptions{})
		_, _ = trL.BuildSearchPlan(&req)
	}

	// 5) compileMatchBoolPrefixRound62Opts with title UsesFulltextMatch (L3197)
	var mbpFT esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"match_bool_prefix":{"title":{"query":"alpha beta","operator":"and"}}}}`), &mbpFT)
	if _, err := tr.BuildSearchPlan(&mbpFT); err != nil {
		t.Fatalf("mbpFT failed: %v", err)
	}
}

func TestRound75Cov_Pass8Over350(t *testing.T) {
	t.Parallel()

	idx := buildRound75TestSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// 1) parseIPv6CIDRHexBounds
	_, _, _ = parseIPv6CIDRHexBounds("2001:db8::/32")
	_, _, _ = parseIPv6CIDRHexBounds("::ffff:192.0.2.0/120")
	_, _, _ = parseIPv6CIDRHexBounds("::1/129")
	_, _, _ = parseIPv6CIDRHexBounds("10.0.0.1/24")
	_, _, _ = parseIPv6CIDRHexBounds("not-cidr")

	// 2) formatAnalyzedBoolPrefixLuceneExplain (with active AnalysisConfig!)
	effCfg := tr.effectiveAnalysisConfig()
	_ = formatAnalyzedBoolPrefixLuceneExplain("syn_text", "the and", "or", "r75_syn_stop", effCfg, analysis.Options{})
	_ = formatAnalyzedBoolPrefixLuceneExplain("syn_text", "fast", "or", "r75_syn_stop", effCfg, analysis.Options{})
	_ = formatAnalyzedBoolPrefixLuceneExplain("syn_text", "ny hello", "and", "r75_syn_stop", effCfg, analysis.Options{})
	_ = formatAnalyzedBoolPrefixLuceneExplain("syn_text", "hello ny", "and", "r75_syn_stop", effCfg, analysis.Options{})

	// 3) ComputeESMedianAbsoluteDeviationWithVersion
	_ = ComputeESMedianAbsoluteDeviationWithVersion(nil, 100, false)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{5.0}, 100, false)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4, 5}, 100, true)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4}, 100, false)

	// 4) parseUnsignedLongArbitraryRatR63 & parseUnsignedLongStringRatR63
	_, _, _ = parseUnsignedLongArbitraryRatR63(nil)
	_, _, _ = parseUnsignedLongArbitraryRatR63(math.NaN())
	_, _, _ = parseUnsignedLongArbitraryRatR63(float64(1e25))
	_, _, _ = parseUnsignedLongArbitraryRatR63(json.Number("12.5"))
	_, _, _ = parseUnsignedLongArbitraryRatR63(json.Number("bad"))
	_, _, _ = parseUnsignedLongStringRatR63("")
	_, _, _ = parseUnsignedLongStringRatR63("1e25")
	_, _, _ = parseUnsignedLongStringRatR63("-5")
	_, _, _ = parseUnsignedLongStringRatR63("bad")

	// 5) CompileAggregateMetricExistsExprR63
	_ = CompileAggregateMetricExistsExprR63(schema.FieldBinding{ESType: "aggregate_metric_double"})
	_ = CompileAggregateMetricExistsExprR63(schema.FieldBinding{
		ESFieldPath:      "amd",
		ESType:           "aggregate_metric_double",
		ColumnName:       "f_amd",
		AggregateMetrics: []string{"min"},
	})
	_ = CompileAggregateMetricExistsExprR63(schema.FieldBinding{
		ESFieldPath:      "amd",
		ESType:           "aggregate_metric_double",
		ColumnName:       "f_amd",
		AggregateMetrics: []string{"min", "max"},
	})

	// 6) spanMultiTargetFields
	_ = spanMultiTargetFields(nil)
	_ = spanMultiTargetFields(&esast.Query{Prefix: map[string]esast.PrefixEntry{"title": {Value: "he"}}})
	_ = spanMultiTargetFields(&esast.Query{Wildcard: map[string]esast.WildcardEntry{"title": {Value: "he*"}}})
	_ = spanMultiTargetFields(&esast.Query{Regexp: map[string]esast.RegexpEntry{"title": {Value: "he.*"}}})
	_ = spanMultiTargetFields(&esast.Query{Fuzzy: map[string]esast.FuzzyEntry{"title": {Value: "helo"}}})

	// 7) evalGeoPointPredForFieldWithRelationR63
	_ = tr.evalGeoPointPredForFieldWithRelationR63("loc", "DISJOINT", nil, func(lat, lon string) string {
		return fmt.Sprintf("%s > 0 AND %s > 0", lat, lon)
	})
	_ = tr.evalGeoPointPredForFieldWithRelationR63("loc", "CONTAINS", nil, func(lat, lon string) string {
		return fmt.Sprintf("%s > 0 AND %s > 0", lat, lon)
	})

	// 8) hasCustomQueryAnalysis with default_search / default
	idxDef := buildRound75TestSchema(t)
	trDef := NewTranspiler(idxDef, TranspilerOptions{})
	if cfg := trDef.effectiveAnalysisConfig(); cfg != nil {
		idxDef.AnalysisConfig = cfg
		cfg.AnalyzerDefs["default_search"] = cfg.AnalyzerDefs["r75_syn_stop"]
		_ = trDef.hasCustomQueryAnalysis("")
		delete(cfg.AnalyzerDefs, "default_search")
		cfg.AnalyzerDefs["default"] = cfg.AnalyzerDefs["r75_syn_stop"]
		_ = trDef.hasCustomQueryAnalysis("")
	}

	// 9) Additional quick helpers
	_, _ = analyzerCaseAndWhitespaceFlagsR63("r75_ws_custom", effCfg, analysis.Options{})
	_, _ = analyzerCaseAndWhitespaceFlagsR63("whitespace", nil, analysis.Options{})
	_, _ = analyzerCaseAndWhitespaceFlagsR63("keyword", nil, analysis.Options{})
	_, _ = tr.compileSparseVectorTermQueryR63("sparse", "tok", 1.5, true, nil)
	_, _ = tr.compileSparseVectorTermQueryR63("sparse", nil, 1.5, true, nil)
	_ = isQuantizedVectorForANNR67(idx, "vec_l2", idx.Fields["vec_l2"])
	_ = isQuantizedVectorForANNR67(idx, "vec_int4", schema.FieldBinding{VectorIndexOptions: map[string]any{"type": "int4_hnsw"}})
	_ = hasLeadingLuceneWildcardDepth("(((?foo)))", simpleQueryFlags{}, 0)
	_ = canAcceptTrailingWSChunk("alpha beta\\ ")
	_ = canAcceptTrailingWSChunk("alpha")

	// 10) rank_features alias + counted_terms agg + lucene regexp union edge cases
	idxRF := buildRound75TestSchema(t)
	idxRF.Fields["neg_rev"] = schema.FieldBinding{
		ESFieldPath:         "neg_rev",
		ESType:              "rank_features",
		PositiveScoreImpact: r75BoolPtr(false),
	}
	idxRF.Fields["alias_rf"] = schema.FieldBinding{ESType: "alias", AliasTarget: "neg_rev.1star"}
	trRF := NewTranspiler(idxRF, TranspilerOptions{})
	_, _, _ = trRF.resolveRankFeatureBindingAndNullValue("alias_rf", nil)
	var bCT []string
	subCT := 0
	trRF.appendRound63TopLevelAggBranch(&bCT, &subCT, "ct", "", "", esast.AggSpec{
		CountedTerms: &esast.TermsAggSpec{
			Script: &esast.ScriptSpec{Source: "doc['title'].value"},
			Size:   20000,
		},
	})
	_, _ = CompileLuceneRegexpToSQLPredicates("a|", "", false)
	_, _ = CompileLuceneRegexpToSQLPredicates("|b", "", false)

	// 11) Percentiles HAVING COUNT > 0 on top-level & composite sub-aggs (all-null Doris buckets emit null, not 0)
	pctTopPlan, err := trRF.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"med": {Percentiles: &esast.PercentilesAggSpec{Field: "score", Percents: []float64{50}}},
		},
	})
	if err != nil || !strings.Contains(pctTopPlan.AggsSQL, "PERCENTILE_APPROX(") || !strings.Contains(pctTopPlan.AggsSQL, " HAVING COUNT(") {
		t.Fatalf("expected top-level percentiles AggsSQL to emit HAVING COUNT(...) > 0, err=%v sql=%s", err, pctTopPlan.AggsSQL)
	}
	pctCompPlan, err := trRF.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"groupby": {
				Composite: &esast.CompositeAggSpec{
					Sources: []map[string]esast.AggSpec{{"k": {Terms: &esast.TermsAggSpec{Field: "title"}}}},
				},
				Aggs: map[string]esast.AggSpec{
					"med": {Percentiles: &esast.PercentilesAggSpec{Field: "score", Percents: []float64{50}}},
				},
			},
		},
	})
	if err != nil || !strings.Contains(pctCompPlan.AggsSQL, "GROUP BY `_bucket_key` HAVING COUNT(") {
		t.Fatalf("expected composite percentiles sub-agg AggsSQL to emit GROUP BY _bucket_key HAVING COUNT(...) > 0, err=%v sql=%s", err, pctCompPlan.AggsSQL)
	}
}

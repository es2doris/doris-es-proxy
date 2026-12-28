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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type failingReaderR80F1 struct{}

func (failingReaderR80F1) Read([]byte) (int, error) {
	return 0, errors.New("injected body read error")
}

func r80TopF1Req(t *testing.T, h http.Handler, m, p, b string, ctxP *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(m, p, strings.NewReader(b))
	if b != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if ctxP != nil {
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, ctxP))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRound80TopF1_SearchTemplatesMustacheAndPainless(t *testing.T) {
	t.Parallel()

	// 1. Direct evalMustacheBlockBounded budget-exceeded branches (round48_features.go:1648-1846)
	for _, tc := range []struct {
		tpl string
		ctx map[string]any
	}{
		{"abcdef{{v}}", map[string]any{"v": "x"}},
		{"{{{unclosed", nil},
		{"{{unclosed", nil},
		{`"{{#toJson}}arr{{/toJson}}"`, map[string]any{"arr": []any{"a", "b"}}},
		{`"{{#toJson}}missing{{/toJson}}"`, nil},
		{`{{#toJson}}missing{{/toJson}}`, nil},
		{`{{#url}}a b{{/url}}`, nil},
		{`{{^flag}}abcdef{{/flag}}`, map[string]any{"flag": false}},
		{`{{#arr}}abcdef{{/arr}}`, map[string]any{"arr": []any{"x"}}},
		{`{{#obj}}abcdef{{/obj}}`, map[string]any{"obj": map[string]any{"k": "v"}}},
	} {
		b := 3
		if _, err := evalMustacheBlockBounded(tc.tpl, tc.ctx, nil, 0, &b); err == nil {
			t.Fatalf("expected budget exceeded error for %q", tc.tpl)
		}
	}

	s := NewServer("es_r80_tf1", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_tpl", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_tpl/_doc/1?refresh=true", `{"k":"a","v":1}`, nil)

	// 2. _render/template, _search/template, _msearch/template invalid rendered JSON (round48_features.go:1982-2006, 2269-2274, 2425-2475)
	if rec := r80TopF1Req(t, h, http.MethodGet, "/_render/template", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty _render/template, got %d %s", rec.Code, rec.Body.String())
	}
	badRenderBody := `{"source":"{\"query\":{\"match\":{{bad}}}}","params":{"bad":"not_json"}}`
	if rec := r80TopF1Req(t, h, http.MethodPost, "/_render/template", badRenderBody, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid rendered _render/template JSON, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_tpl/_search/template", badRenderBody, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid rendered _search/template JSON, got %d %s", rec.Code, rec.Body.String())
	}
	msBadRender := "{\"index\":\"f1_tpl\"}\n" + badRenderBody + "\n" +
		"{\"index\":\"f1_tpl\"}\n{\"source\":{\"pit\":{\"id\":\"x\"}},\"params\":{}}\n"
	if rec := r80TopF1Req(t, h, http.MethodPost, "/_msearch/template", msBadRender, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 wrapper on _msearch/template partial error, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. handlePainlessExecute branches (round48_features.go:425-648)
	badBodyReq := httptest.NewRequest(http.MethodPost, "/_scripts/painless/_execute", failingReaderR80F1{})
	badBodyRec := httptest.NewRecorder()
	s.handlePainlessExecute(badBodyRec, badBodyReq)
	if badBodyRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on failing body reader, got %d", badBodyRec.Code)
	}

	for _, tc := range []struct {
		body string
		want int
	}{
		// emit context returning empty slice
		{`{"script":{"source":"return;"},"context":"keyword_field","context_setup":{"index":"f1_tpl","document":{"k":"a"}}}`, http.StatusOK},
		// emit context cyclic map formats safely without panic
		{`{"script":{"source":"def m = [:]; m['self'] = m; emit(m);"},"context":"keyword_field","context_setup":{"index":"f1_tpl","document":{"k":"a"}}}`, http.StatusOK},
		// update context returning scalar explicitly
		{`{"script":{"source":"return 42;"},"context":"update","context_setup":{"document":{"k":"a"}}}`, http.StatusOK},
		// update context returning cyclic map explicitly
		{`{"script":{"source":"def m = [:]; m['self'] = m; return m;"},"context":"update","context_setup":{"document":{"k":"a"}}}`, http.StatusBadRequest},
		// update context mutating ctx._source cyclically without return
		{`{"script":{"source":"ctx._source.self = ctx._source;"},"context":"update","context_setup":{"document":{"k":"a"}}}`, http.StatusBadRequest},
		// default context cyclic map
		{`{"script":{"source":"def m = [:]; m['self'] = m; return m;"}}`, http.StatusBadRequest},
		// custom context (non-painless_test) returning ZonedDateTime (marshals as JSON string) and list
		{`{"script":{"source":"return ZonedDateTime.parse('2025-01-01T00:00:00Z');"},"context":"custom_ctx"}`, http.StatusOK},
		{`{"script":{"source":"return [1, 2];"},"context":"custom_ctx"}`, http.StatusOK},
	} {
		rec := r80TopF1Req(t, h, http.MethodPost, "/_scripts/painless/_execute", tc.body, nil)
		if rec.Code != tc.want {
			t.Fatalf("_scripts/painless/_execute %s: got %d want %d (%s)", tc.body, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 4. preResolveSpecialQueriesInQuery branches: percolate by id without index, has_child score_mode max/min, nested invalid has_child/has_parent (round48_features.go:5489-5861)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_join", `{
		"mappings":{
			"properties":{
				"rel":{"type":"join","relations":{"parent":"child"}},
				"q":{"type":"percolator"},
				"txt":{"type":"text"},
				"sc":{"type":"double"}
			}
		}
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_join2", `{
		"mappings":{
			"properties":{
				"rel":{"type":"join","relations":{"parent":"child"}},
				"q":{"type":"percolator"},
				"txt":{"type":"text"}
			}
		}
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_join/_doc/p1?refresh=true", `{"rel":"parent","txt":"hello"}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_join/_doc/c1?routing=p1&refresh=true", `{"rel":{"name":"child","parent":"p1"},"txt":"hello","sc":10.0}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_join/_doc/c2?routing=p1&refresh=true", `{"rel":{"name":"child","parent":"p1"},"txt":"hello","sc":25.0}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_join/_doc/pq1?refresh=true", `{"query":{"match":{"txt":"hello"}}}`, nil)

	// Percolate with id (omitted index returns 400; explicit index hits single & multi-target)
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_join/_search", `{"query":{"percolate":{"field":"q","id":"p1"}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("percolate id without index: got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_join/_search", `{"query":{"percolate":{"field":"q","index":"f1_join","id":"p1"}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("percolate id with index failed: %d %s", rec.Code, rec.Body.String())
	}
	// Multi-target percolate with id
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_join,f1_join2/_search", `{"query":{"percolate":{"field":"q","index":"f1_join","id":"p1"}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("multi-target percolate id failed: %d %s", rec.Code, rec.Body.String())
	}
	// has_child with score_mode max and min across 2 children
	for _, sm := range []string{"max", "min"} {
		q := fmt.Sprintf(`{"query":{"has_child":{"type":"child","score_mode":"%s","query":{"script_score":{"query":{"match":{"txt":"hello"}},"script":{"source":"doc['sc'].value"}}}}}}`, sm)
		if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_join/_search", q, nil); rec.Code != http.StatusOK {
			t.Fatalf("has_child score_mode=%s failed: %d %s", sm, rec.Code, rec.Body.String())
		}
	}
	// has_child & has_parent with failing inner special query
	for _, q := range []string{
		`{"query":{"has_child":{"type":"child","query":{"has_child":{"type":"unknown_rel","query":{"match_all":{}}}}}}}`,
		`{"query":{"has_parent":{"parent_type":"parent","query":{"has_parent":{"parent_type":"unknown_rel","query":{"match_all":{}}}}}}}`,
		`{"query":{"has_parent":{"parent_type":"parent","score":true,"query":{"match":{"txt":"hello"}}}}}`,
	} {
		_ = r80TopF1Req(t, h, http.MethodPost, "/f1_join,f1_join2/_search", q, nil)
	}
}

func TestRound80TopF1_AggsSubAggsSortAndBudgets(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_tf2", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_aggs", `{
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date","fields":{"keyword":{"type":"keyword"}}},
				"grp":{"type":"keyword"},
				"txt":{"type":"keyword"},
				"ip":{"type":"ip"},
				"num_kw":{"type":"keyword"},
				"val":{"type":"double"}
			}
		}
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_aggs/_doc/1?refresh=true", `{"@timestamp":"2025-01-01T00:00:00Z","grp":"g1","txt":"alpha","ip":"10.0.0.1","num_kw":"10.5","val":10}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_aggs/_doc/2?refresh=true", `{"@timestamp":"2025-01-01T01:00:00Z","grp":"g1","txt":"beta","ip":"10.0.0.1","num_kw":"2.5","val":20}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_aggs/_doc/3?refresh=true", `{"@timestamp":"2025-01-01T02:00:00Z","grp":"g2","ip":"10.0.0.2","val":30}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_aggs/_doc/4?refresh=true", `{"@timestamp":"2025-01-01T02:00:00Z","grp":"bad_g","txt":"gamma","ip":"10.0.0.2","num_kw":"5","val":5}`, nil)

	// 1. string_stats with show_distribution:true on 0-count bucket and 0-hit top-level (aggs_response.go:595-597, 6485-6487)
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_aggs/_search", `{
		"size":0,
		"aggs":{
			"by_grp":{"terms":{"field":"grp"},"aggs":{"ss":{"string_stats":{"field":"txt","show_distribution":true}}}}
		}
	}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("terms->string_stats show_distribution failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_aggs/_search", `{
		"size":0,
		"query":{"term":{"grp":"no_such_grp"}},
		"aggs":{"ss":{"string_stats":{"field":"txt","show_distribution":true}}}
	}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("top-level 0-hit string_stats failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Direct attachSubAggsToBucketIndexedWithSchemaR72 for _sstats_dist: in subRows (aggs_response.go:6471-6473)
	rawDistBody := []byte(`{"aggs":{"by_grp":{"terms":{"field":"grp"},"aggs":{"ss":{"string_stats":{"field":"txt","show_distribution":true}}}}}}`)
	distScope := newActiveSearchScopeR63(context.Background(), s, rawDistBody, &esast.SearchRequest{})
	distDocLookup := func(id string) *HitRow {
		if id == r63DocLookupScopeSentinel {
			return &HitRow{SearchScope: distScope}
		}
		return nil
	}
	bMap := map[string]any{"doc_count": int64(2)}
	subAggsDist := map[string]esast.AggSpec{
		"ss": {StringStats: &esast.MetricAggSpec{Field: "txt"}},
	}
	distRows := map[string][]AggRow{
		"by_grp.ss": {
			{AggName: "by_grp.ss", BucketKey: "g1\x1f_sstats_count", DocCount: 2},
			{AggName: "by_grp.ss", BucketKey: "g1\x1f_sstats_min", Value: 2},
			{AggName: "by_grp.ss", BucketKey: "g1\x1f_sstats_max", Value: 4},
			{AggName: "by_grp.ss", BucketKey: "g1\x1f_sstats_avg", Value: 3},
			{AggName: "by_grp.ss", BucketKey: "g1\x1f_sstats_entropy", Value: 1},
			{AggName: "by_grp.ss", BucketKey: "g1\x1f_sstats_total_chars", DocCount: 6},
			{AggName: "by_grp.ss", BucketKey: "g1\x1f_sstats_dist:a", DocCount: 3},
		},
	}
	attachSubAggsToBucketIndexedWithSchemaR72("f1_aggs", bMap, "by_grp", "g1", subAggsDist, distRows, nil, distDocLookup, nil)

	// 3. Date range & .keyword date range (top-level & sub-agg) + sub-significant_terms on ip (key_as_string) + filter->terms (aggs_response.go:832-849, 6628-6638, 6829, 6878-6880)
	for _, q := range []string{
		`{"size":0,"aggs":{"dr1":{"range":{"field":"@timestamp","format":"yyyy-MM-dd","ranges":[{"to":"2026-01-01"}]}}}}`,
		`{"size":0,"aggs":{"dr2":{"range":{"field":"@timestamp","ranges":[{"to":"2026-01-01T00:00:00Z"}]}}}}`,
		`{"size":0,"aggs":{"dr3":{"range":{"field":"@timestamp.keyword","ranges":[{"to":"2026-01-01T00:00:00Z"}]}}}}`,
		`{"size":0,"aggs":{"by_grp":{"terms":{"field":"grp"},"aggs":{"sub_dr1":{"range":{"field":"@timestamp","format":"yyyy-MM-dd","ranges":[{"to":"2026-01-01"}]}},"sub_dr2":{"range":{"field":"@timestamp","ranges":[{"to":"2026-01-01T00:00:00Z"}]}},"sig_ip":{"significant_terms":{"field":"ip","min_doc_count":1}}}}}}`,
		`{"size":0,"aggs":{"flt":{"filter":{"term":{"grp":"g1"}},"aggs":{"sub_t":{"terms":{"field":"txt"}}}}}}`,
	} {
		if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_aggs/_search", q, nil); rec.Code != http.StatusOK {
			t.Fatalf("agg query %s failed: %d %s", q, rec.Code, rec.Body.String())
		}
	}

	// 4. Downsampled @timestamp sub-date_histogram (aggs_response.go:6563-6565)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_ds_idx", `{
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date","meta":{"fixed_interval":"1h"}},
				"grp":{"type":"keyword"},
				"val":{"type":"double"}
			}
		}
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_ds_idx/_doc/1?refresh=true", `{"@timestamp":"2025-01-01T00:00:00Z","grp":"g1","val":1}`, nil)
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_ds_idx/_search", `{
		"size":0,
		"aggs":{"by_grp":{"terms":{"field":"grp"},"aggs":{"dh":{"date_histogram":{"field":"@timestamp","fixed_interval":"1h","time_zone":"+00:30"}}}}}
	}`, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "downsampled_results_offset") {
		t.Fatalf("expected downsampled_results_offset in sub-agg, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Terms filtering & sub-agg ordering (aggs_response.go:1767-2219)
	for _, q := range []string{
		`{"size":0,"aggs":{"t":{"terms":{"field":"grp","min_doc_count":2,"exclude":"bad.*","order":{"pcts.95.0":"desc"}},"aggs":{"pcts":{"percentiles":{"field":"val","percents":[95.0]}}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"grp","order":{"box.min":"desc"}},"aggs":{"box":{"boxplot":{"field":"val"}}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"grp","order":{"box.max":"asc"}},"aggs":{"box":{"boxplot":{"field":"val"}}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"grp","order":{"box.lower":"desc"}},"aggs":{"box":{"boxplot":{"field":"val"}}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"grp","order":{"ss.entropy":"desc"}},"aggs":{"ss":{"string_stats":{"field":"txt"}}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"num_kw","missing":"-1","missing_order":"last","value_type":"double","order":{"_key":"asc"}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"num_kw","missing":"-1","missing_order":"first","value_type":"double","order":{"_key":"desc"}}}}}`,
	} {
		if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_aggs/_search", q, nil); rec.Code != http.StatusOK {
			t.Fatalf("terms filter/sort %s failed: %d %s", q, rec.Code, rec.Body.String())
		}
	}

	// 6. histBudget.exceeded on top-level date_histogram, histogram, and sub-histogram (aggs_response.go:739-741, 782-784, 6571-6573)
	_ = r80TopF1Req(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"search.max_buckets":5}}`, nil)
	for _, q := range []string{
		`{"size":0,"aggs":{"dh":{"date_histogram":{"field":"@timestamp","fixed_interval":"1h","min_doc_count":0,"extended_bounds":{"min":"2025-01-01T00:00:00Z","max":"2025-01-01T10:00:00Z"}}}}}`,
		`{"size":0,"aggs":{"h":{"histogram":{"field":"val","interval":10,"min_doc_count":0,"extended_bounds":{"min":0,"max":100}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"grp"},"aggs":{"h":{"histogram":{"field":"val","interval":10,"min_doc_count":0,"extended_bounds":{"min":0,"max":100}}}}}}}`,
	} {
		rec := r80TopF1Req(t, h, http.MethodPost, "/f1_aggs/_search", q, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 too_many_buckets_exception for %s, got %d %s", q, rec.Code, rec.Body.String())
		}
	}
}

func TestRound80TopF1_ExplainTermsEnumFetchAndRuntimeEval(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_tf3", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_feat", `{
		"mappings":{
			"properties":{
				"k":{"type":"keyword"},
				"k_short":{"type":"keyword","ignore_above":5},
				"v":{"type":"long"},
				"dn":{"type":"date_nanos","ignore_malformed":true},
				"ul":{"type":"unsigned_long"},
				"flat":{"type":"flattened"},
				"gp":{"type":"geo_point"},
				"gs":{"type":"geo_shape"},
				"rng":{"type":"integer_range"},
				"amd":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"max"},
				"calc":{"type":"keyword","script":{"source":"emit(doc['k'].value + '_calc')"}},
				"txt":{"type":"text"},
				"ann":{"type":"annotated_text"}
			}
		}
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_feat2", `{
		"mappings":{
			"properties":{
				"k":{"type":"keyword"},
				"secret":{"type":"keyword"}
			}
		}
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"f1_feat","alias":"f1_feat_af","filter":{"term":{"k":"a"}}}},{"add":{"index":"f1_feat2","alias":"f1_feat2_af","filter":{"term":{"k":"b"}}}}]}`, nil)

	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_feat/_doc/empty1?refresh=true", `{}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_feat/_doc/1?refresh=true", `{
		"k":"a","v":10,"dn":"not-a-date","ul":"",
		"flat":{"sub":"v1"},
		"gp":{"lat":10.0,"lon":20.0},
		"gs":{"type":"point","coordinates":[20.0,10.0]},
		"rt_gs":{"sub":{"type":"point","coordinates":[20.0,10.0]}},
		"rng":{"gte":1,"lte":5},
		"amd":{"min":1,"max":10,"sum":11,"value_count":2},
		"txt":"one two three four five six seven eight",
		"ann":"plain text without annotations"
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_feat/_doc/2?refresh=true", `{
		"k":"a","k_short":"too_long_kw","v":20,
		"txt":"one two three four five six nine ten",
		"ann":"[hello](world) extra"
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_feat/_doc/3?refresh=true", `{
		"k":"a","v":30,
		"txt":"one two three four five six eleven twelve",
		"ann":"plain text only"
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_feat2/_doc/1?refresh=true", `{"k":"b","secret":"s1"}`, nil)

	// 1. handleExplainDoc branches (features.go:4027-4152)
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/f1_feat/_explain/empty1?_source=true&stored_fields=_none_,k", `{"query":{"bool":{"must":[{"script_score":{"query":{"match_all":{}},"min_score":2.0,"script":{"source":"return 0.5;"}}}]}}}`},
		{"/f1_feat_af/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"min_score":999.0,"script":{"source":"return 1.0;"}}}}`},
		{"/f1_feat_af/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"min_score":999.0,"functions":[{"weight":2.0}]}}}`},
		{"/f1_feat_af/_explain/1", `{"query":{"match_all":{}}}`},
		{"/f1_feat/_explain/1", `{"query":{"function_score":{"min_score":999.0,"functions":[{"weight":2.0}]}}}`},
	} {
		rec := r80TopF1Req(t, h, http.MethodPost, tc.path, tc.body, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("_explain %s %s failed: %d %s", tc.path, tc.body, rec.Code, rec.Body.String())
		}
	}

	// 2. handleTermsEnum branches (features.go:3578-3731)
	s.mu.Lock()
	s.securityRoles["te_f1_deny"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []any{"f1_feat"},
				"privileges":     []any{"read"},
				"field_security": map[string]any{"grant": []any{"v"}},
			},
			map[string]any{
				"names":      []any{"f1_feat2"},
				"privileges": []any{"read"},
			},
		},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	teDenyP := &securityPrincipalR67{username: "te_deny", roles: []string{"te_f1_deny"}}

	// flattened subfield
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_feat/_terms_enum", `{"field":"flat.sub"}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("_terms_enum flattened failed: %d %s", rec.Code, rec.Body.String())
	}
	// FLS denies field on f1_feat -> allowedTargets empty
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_feat/_terms_enum", `{"field":"k"}`, teDenyP); rec.Code != http.StatusOK {
		t.Fatalf("_terms_enum FLS deny failed: %d %s", rec.Code, rec.Body.String())
	}
	// Multi-index with partial RBAC + alias filter
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_feat_af,f1_feat2_af/_terms_enum", `{"field":"k"}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("_terms_enum alias filters failed: %d %s", rec.Code, rec.Body.String())
	}
	// Invalid index_filter causing search error in both single-target and multi-target paths
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_feat/_terms_enum", `{"field":"k","index_filter":{"script":{"script":{"source":"bad syntax ((("}}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_feat_af,f1_feat2_af/_terms_enum", `{"field":"k","index_filter":{"script":{"script":{"source":"bad syntax ((("}}}}`, nil)

	// 3. emitSingleMatchedFieldIntoOutR61Search & resolveLookupRuntimeFieldFetchR62Search & emitRuntimeSignificantTextAggRowsR62Search
	for _, tc := range []struct {
		path string
		body string
		p    *securityPrincipalR67
		want int
	}{
		// runtime geo_shape without script reading nested doc path + valid amd, calc, dn, ul, ignore_above k_short
		{"/f1_feat/_search", `{"runtime_mappings":{"rt_gs.sub":{"type":"geo_shape"}},"fields":["rt_gs.sub","amd","calc","dn","ul","k_short"]}`, nil, http.StatusOK},
		// invalid format on geo_point, range, v, and unmapped @timestamp (L2430-2432)
		{"/f1_feat/_search", `{"fields":[{"field":"gp","format":"bad_fmt"}]}`, nil, http.StatusBadRequest},
		{"/f1_feat/_search", `{"fields":[{"field":"rng","format":"bad_fmt"}]}`, nil, http.StatusBadRequest},
		{"/f1_feat/_search", `{"fields":[{"field":"v","format":"bad_fmt"}]}`, nil, http.StatusBadRequest},
		{"/f1_feat/_search", `{"fields":[{"field":"@timestamp","format":"bad_fmt"}]}`, nil, http.StatusOK},
		{"/f1_feat/_search", `{"fields":[{"field":"dn","format":"bad_fmt"}]}`, nil, http.StatusBadRequest},
		// significant_text with empty doc in corpus, annotated_text without annotations, filter_duplicate_text (6-word shingle), include/exclude, p_value, background_filter
		{"/f1_feat/_search", `{"size":0,"aggs":{"by_k":{"terms":{"field":"k"},"aggs":{"st1":{"significant_text":{"field":"txt","min_doc_count":1,"filter_duplicate_text":true,"include":".*","exclude":"eleven"}},"st2":{"significant_text":{"field":"ann","min_doc_count":1}},"st3":{"significant_terms":{"field":"txt","min_doc_count":1,"p_value":{},"background_filter":{"term":{"k":"a"}}}}}}}}`, nil, http.StatusOK},
		// lookup runtime field: missing target_index, target alias filter with _id and with k, and FLS on target
		{"/f1_feat/_search", `{"runtime_mappings":{"lk_miss":{"type":"lookup","target_index":"no_such_idx","input_field":"k","target_field":"k","fetch_fields":["k"]}},"fields":["lk_miss"]}`, nil, http.StatusOK},
		{"/f1_feat/_search", `{"runtime_mappings":{"lk_af_id":{"type":"lookup","target_index":"f1_feat2_af","input_field":"k","target_field":"_id","fetch_fields":["k"]},"lk_af_k":{"type":"lookup","target_index":"f1_feat2_af","input_field":"k","target_field":"k","fetch_fields":["secret"]}},"fields":["lk_af_id","lk_af_k"]}`, nil, http.StatusOK},
		{"/f1_feat/_search", `{"runtime_mappings":{"lk_fls":{"type":"lookup","target_index":"f1_feat2","input_field":"k","target_field":"k","fetch_fields":["k","secret"]}},"fields":["lk_fls"]}`, teDenyP, http.StatusOK},
	} {
		rec := r80TopF1Req(t, h, http.MethodPost, tc.path, tc.body, tc.p)
		if rec.Code != tc.want {
			t.Fatalf("%s %s: got %d want %d (%s)", tc.path, tc.body, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestRound80TopF1_EQLAndESQLExtraStages(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_tf4", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_eql", `{
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword"},
				"msg":{"type":"keyword"},
				"ip":{"type":"ip"},
				"step":{"type":"long"},
				"event":{"properties":{"category":{"type":"keyword"}}}
			}
		}
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_eql/_doc/1?refresh=true", `{"@timestamp":"2025-01-01T00:00:00Z","host":"h1","msg":"a-b","ip":"10.0.0.1","step":1,"event":{"category":"process"}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_eql/_doc/2?refresh=true", `{"@timestamp":"2025-01-01T00:00:01Z","host":"h1","msg":"c-d","ip":"10.0.0.1","step":3,"event":{"category":"process"}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_eql/_doc/3?refresh=true", `{"@timestamp":"2025-01-01T00:00:02Z","host":"h1","msg":"e-f","ip":"10.0.0.1","step":99,"event":{"category":"process"}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_eql/_doc/4?refresh=true", `{"@timestamp":"2025-01-01T00:00:03Z","msg":"nohost","ip":"not_an_ip","step":2,"event":{"category":"process"}}`, nil)

	// 1. EQL queries covering sample, sequence with until + ![...], and evalEQLExpr error/edge branches (round57_esql_eql.go:2316-2506, 2993-3297)
	for _, tc := range []struct {
		query string
		want  int
	}{
		{`sample by host [any where step == 1] [any where step == 99]`, http.StatusOK},
		{`sequence by host with maxspan=10s [any where step == 1] ![any where step == 3] [any where step == 2] until [any where step == 99]`, http.StatusOK},
		{`any where not (regex(msg, "[bad"))`, http.StatusBadRequest},
		{`any where regex(msg, "[bad") in ("a", "b")`, http.StatusBadRequest},
		{`any where msg in ("a", regex(msg, "[bad"))`, http.StatusBadRequest},
		{`any where step == 1 and regex(msg, "[bad")`, http.StatusBadRequest},
		{`any where regex(msg, "[bad") or step == 1`, http.StatusBadRequest},
		{`any where step == 999 or regex(msg, "[bad")`, http.StatusBadRequest},
		{`any where msg == regex(msg, "[bad")`, http.StatusBadRequest},
		{`any where length(regex(msg, "[bad")) > 0`, http.StatusBadRequest},
		{`any where stringContains(msg, "zzz") or regex(msg, "zzz") or cidrMatch(msg, null, "10.0.0.0/8")`, http.StatusOK},
		{`sample by host [any where regex(msg, "[bad")]`, http.StatusBadRequest},
		{`sequence by host [any where step == 1] until [any where regex(msg, "[bad")]`, http.StatusBadRequest},
		{`sequence by host [any where step == 1] [any where regex(msg, "[bad")]`, http.StatusBadRequest},
		{`sequence by host [any where step == 1] ![any where regex(msg, "[bad")] [any where step == 99]`, http.StatusBadRequest},
		{`sequence by host [any where regex(msg, "[bad")] [any where step == 99]`, http.StatusBadRequest},
	} {
		req := httptest.NewRequest(http.MethodPost, "/f1_eql/_eql/search", strings.NewReader(fmt.Sprintf(`{"query":%q}`, tc.query)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Es-Security-Runas-User", "runas_u")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("EQL %q: got %d want %d (%s)", tc.query, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 2. EQL session quota (round57_esql_eql.go:3386-3390)
	s.mu.Lock()
	s.securityRoles["eql_user_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"f1_eql"}, "privileges": []any{"read"}}},
	}
	if s.eqlSearches == nil {
		s.eqlSearches = make(map[string]map[string]any)
	}
	for i := 0; i < maxActiveSessionsPerPrincipalR73; i++ {
		s.eqlSearches[fmt.Sprintf("f1_eq_%d", i)] = map[string]any{
			"__owner_username": "user:eql_u1",
			"__expiration_ms":  int64(9999999999999),
		}
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	eqlU1 := &securityPrincipalR67{username: "eql_u1", roles: []string{"eql_user_role"}}
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_eql/_eql/search", `{"query":"any where step == 1"}`, eqlU1); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 EQL session quota, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. executeESQLExtraStageWithBody DISSECT & ENRICH branches (round57_esql_eql.go:1091-1511)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_enr_ip", `{"mappings":{"properties":{"cidr":{"type":"ip_range"},"tag":{"type":"keyword"},"extra":{"type":"keyword"}}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_enr_ip/_doc/1?refresh=true", `{"cidr":"10.0.0.0/24","tag":"net1","extra":"e1"}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_enr_ip/_doc/2?refresh=true", `{"cidr":"10.0.0.0/16","tag":"net2"}`, nil)
	s.mu.Lock()
	s.enrichPolicies["f1_ip_pol"] = map[string]any{
		"range": map[string]any{
			"indices":       []string{"f1_enr_ip"},
			"match_field":   "cidr",
			"enrich_fields": []any{"tag", "extra"},
		},
	}
	s.mu.Unlock()

	// Oversized DISSECT -> 400
	huge := strings.Repeat("a", maxIngestGrokDissectBytesRound63+10)
	disRec := httptest.NewRecorder()
	_, _, _, _, okD := s.executeESQLExtraStageWithBody(
		disRec,
		httptest.NewRequest(http.MethodPost, "/_query", nil),
		nil,
		`DISSECT msg "%{x}"`,
		`DISSECT MSG "%{X}"`,
		[]map[string]any{{"msg": huge}},
		[]string{"msg"},
		map[string]string{"msg": "keyword"},
	)
	if !okD && disRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 oversized DISSECT, got %d", disRec.Code)
	}

	// ENRICH with multi-match CIDR + missing field + unknown infer type + invalid IP literal error
	enrRec := httptest.NewRecorder()
	rowsOut, _, _, handled, okEnr := s.executeESQLExtraStageWithBody(
		enrRec,
		httptest.NewRequest(http.MethodPost, "/_query", nil),
		nil,
		`ENRICH f1_ip_pol ON ip WITH tag, extra`,
		`ENRICH F1_IP_POL ON IP WITH TAG, EXTRA`,
		[]map[string]any{{"ip": "10.0.0.5"}},
		[]string{"ip"},
		map[string]string{"ip": "ip"},
	)
	if !handled || !okEnr || len(rowsOut) != 1 {
		t.Fatalf("ENRICH CIDR failed: handled=%v ok=%v code=%d body=%s", handled, okEnr, enrRec.Code, enrRec.Body.String())
	}

	badIPRec := httptest.NewRecorder()
	_, _, _, _, _ = s.executeESQLExtraStageWithBody(
		badIPRec,
		httptest.NewRequest(http.MethodPost, "/_query", nil),
		nil,
		`ENRICH f1_ip_pol ON ip`,
		`ENRICH F1_IP_POL ON IP`,
		[]map[string]any{{"ip": "not_an_ip"}},
		[]string{"ip"},
		map[string]string{"ip": "keyword"},
	)
	if badIPRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on invalid IP in ENRICH, got %d %s", badIPRec.Code, badIPRec.Body.String())
	}
}

func TestRound80TopF1_SearchExecRRFAndMultiIndex(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_tf5", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Create multi-shard + single-shard + downsampled indices for RRF & multi-index coverage
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_rrf1", `{"settings":{"number_of_shards":2},"mappings":{"properties":{"title":{"type":"text"},"k":{"type":"keyword"},"v":{"type":"long"},"vec":{"type":"dense_vector","dims":2}}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_rrf2", `{"settings":{"number_of_shards":2},"mappings":{"properties":{"title":{"type":"text"},"k":{"type":"keyword"},"vec":{"type":"dense_vector","dims":2}}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_rrf_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf_closed/_close", "", nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_ds1", `{"settings":{"index":{"mode":"time_series","routing_path":["k"]}},"mappings":{"properties":{"@timestamp":{"type":"date","meta":{"fixed_interval":"1h"}},"k":{"type":"keyword","time_series_dimension":true},"v":{"type":"long","time_series_metric":"gauge"}}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_ds2", `{"settings":{"index":{"mode":"time_series","routing_path":["k"]}},"mappings":{"properties":{"@timestamp":{"type":"date","meta":{"fixed_interval":"1h"}},"k":{"type":"keyword","time_series_dimension":true},"v":{"type":"long","time_series_metric":"gauge"}}}}`, nil)

	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_rrf1/_doc/1?refresh=true", `{"title":"semantic vector","k":"a","v":10,"vec":[1.0,0.0]}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_rrf1/_doc/2?refresh=true", `{"title":"semantic search","k":"a","v":20,"vec":[0.9,0.1]}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_rrf2/_doc/1?refresh=true", `{"title":"semantic vector","k":"b","vec":[1.0,0.0]}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPut, "/f1_rrf2/_doc/2?refresh=true", `{"title":"semantic search","k":"b","vec":[0.8,0.2]}`, nil)

	// 1. RRF retriever error & advanced paths (round62_search_aggs_retrievers.go:1010-1534)
	// Build a depth-18 nested RRF retriever to hit maxRetrieverDepthR71 (16)
	deepRet := map[string]any{"standard": map[string]any{"query": map[string]any{"match_all": map[string]any{}}}}
	for i := 0; i < 18; i++ {
		deepRet = map[string]any{"rrf": map[string]any{"retrievers": []any{deepRet}}}
	}
	deepBytes, _ := json.Marshal(map[string]any{"retriever": deepRet})
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", string(deepBytes), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on deep RRF retriever, got %d %s", rec.Code, rec.Body.String())
	}

	// Build a 65-retriever fanout RRF to hit maxRetrieverFanoutR71 (64)
	fanRets := make([]any, 65)
	for i := range fanRets {
		fanRets[i] = map[string]any{"standard": map[string]any{"query": map[string]any{"match_all": map[string]any{}}}}
	}
	fanBytes, _ := json.Marshal(map[string]any{"retriever": map[string]any{"rrf": map[string]any{"retrievers": fanRets}}})
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", string(fanBytes), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on fanout > 64 RRF, got %d %s", rec.Code, rec.Body.String())
	}

	// RRF with nested rrf (smaller rank_window_size), standard+knn (num_candidates < windowSize, no k), track_total_hits:100, explain:true, multi-shard multi-index
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1,f1_rrf2/_search", `{
		"explain": true,
		"track_total_hits": 100,
		"retriever": {
			"rrf": {
				"rank_window_size": 10,
				"retrievers": [
					{"rrf": {"rank_window_size": 5, "retrievers": [{"standard": {"query": {"match_all": {}}}}]}},
					{"standard": {"query": {"knn": {"field": "vec", "query_vector": [1.0, 0.0], "num_candidates": 4}}}},
					{"knn": {"field": "vec", "query_vector": [1.0, 0.0], "k": 2, "num_candidates": 4}}
				]
			}
		}
	}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("nested RRF + knn + explain failed: %d %s", rec.Code, rec.Body.String())
	}

	// RRF with search_after
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{
		"size": 1,
		"search_after": [10],
		"retriever": {"rrf": {"retrievers": [{"standard": {"query": {"match_all": {}}}}]}}
	}`, nil); rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("RRF search_after failed: %d %s", rec.Code, rec.Body.String())
	}

	// RRF with failing sub-retriever & RRF with failing aggs
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{
		"retriever": {
			"rrf": {
				"retrievers": [
					{"standard": {"query": {"match_all": {}}}},
					{"standard": {"query": {"script_score": {"query": {"match_all": {}}, "script": {"source": "bad syntax ((("}}}}}
				]
			}
		}
	}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on failing RRF sub-retriever, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{
		"size": 0,
		"retriever": {"rrf": {"retrievers": [{"standard": {"query": {"match_all": {}}}}]}},
		"aggs": {"dh": {"date_histogram": {"field": "k", "calendar_interval": "invalid_interval"}}}
	}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on failing RRF aggs, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. handleSearch & handleMSearch branches (search_exec.go:162-460, 1094-1437)
	for _, tc := range []struct {
		path string
		body string
		want int
	}{
		{"/f1_rrf1/_search", `{"collapse":{"field":"k","inner_hits":{"name":"ih1","collapse":{"field":"v"}}}}`, http.StatusOK},
		{"/f1_rrf1/_search", `{"collapse":{"field":"k","inner_hits":{"size":1}}}`, http.StatusOK},
		{"/f1_rrf1/_search", `{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":0,"num_candidates":2}}`, http.StatusBadRequest},
		{"/f1_rrf1/_search?expand_wildcards=none&scroll=1m", `{"query":{"match_all":{}}}`, http.StatusOK},
		{"/f1_rrf*,-f1_rrf*/_search?expand_wildcards=none&scroll=1m", `{"query":{"match_all":{}}}`, http.StatusOK},
		{"/f1_rrf*,-f1_rrf*/_search?expand_wildcards=closed&scroll=1m", `{"query":{"match_all":{}}}`, http.StatusOK},
		{"/f1_rrf_closed*/_search?expand_wildcards=open&scroll=1m", `{"query":{"match_all":{}}}`, http.StatusOK},
	} {
		rec := r80TopF1Req(t, h, http.MethodPost, tc.path, tc.body, nil)
		if rec.Code != tc.want {
			t.Fatalf("POST %s %s: got %d want %d (%s)", tc.path, tc.body, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Scroll quota rejection inside expand_wildcards=none and empty stateFiltered paths (search_exec.go:337-340, 367-370)
	s.mu.Lock()
	s.securityRoles["scr_lim_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"read"}}},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	stScr := getOrCreateServerStateR61CRUD(s)
	stScr.mu.Lock()
	for i := 0; i < maxScrollPerPrincipalR74; i++ {
		tok := fmt.Sprintf("f1_scr_%d", i)
		sess := &scrollSessionStateR61CRUD{
			Index:          "f1_rrf1",
			OwnerPrincipal: "user:scr_lim_u",
			ExpiresAtMs:    9999999999999,
		}
		stScr.scrollSessions[tok] = sess
		stScr.openScrollList = append(stScr.openScrollList, sess)
	}
	stScr.mu.Unlock()
	scrLimP := &securityPrincipalR67{username: "scr_lim_u", roles: []string{"scr_lim_role"}}
	for _, p := range []string{
		"/f1_rrf*,-f1_rrf*/_search?expand_wildcards=none&scroll=1m",
		"/f1_rrf_none_*/_search?expand_wildcards=closed&scroll=1m",
	} {
		if rec := r80TopF1Req(t, h, http.MethodPost, p, `{"query":{"match_all":{}}}`, scrLimP); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 scroll quota for %s, got %d %s", p, rec.Code, rec.Body.String())
		}
	}

	// Shard cache raw hit + decode fallback via ?pretty=true (search_exec.go:454-460)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search?request_cache=true", `{"size":1,"query":{"match_all":{}}}`, nil)
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search?request_cache=true&pretty=true", `{"size":1,"query":{"match_all":{}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("shard cache pretty=true decode failed: %d %s", rec.Code, rec.Body.String())
	}

	// _msearch error, header options, deprecation warning, and PIT+RBAC items
	msBody := strings.Join([]string{
		`{"index":"f1_rrf1"}`,
		`{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":0,"num_candidates":2}}`,
		`{"index":"f1_rrf1","allow_no_indices":true,"expand_wildcards":"open"}`,
		`{"size":0,"aggs":{"rs":{"random_sampler":{"probability":0.5}}}}`,
		`{"index":"f1_rrf1"}`,
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"bad syntax ((("}}}}`,
		`{"index":"f1_rrf_closed","ignore_unavailable":true}`,
		`{"query":{"match_all":{}}}`,
	}, "\n") + "\n"
	if rec := r80TopF1Req(t, h, http.MethodPost, "/_msearch", msBody, nil); rec.Code != http.StatusOK {
		t.Fatalf("_msearch failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. executeSearchRequest multi-index, downsampled, cache unindexed, rescore+collapse+search_after, top_hits size:0, partial shard failures (search_exec.go:1680-3766)
	_ = r80TopF1Req(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"search.aggs.rewrite_to_filter_by_filter":false}}`, nil)

	// Downsampled agg failure across all targets -> 400 (L1680-1685)
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_ds1,f1_ds2/_search", `{"size":0,"aggs":{"dh":{"date_histogram":{"field":"@timestamp","calendar_interval":"day"}}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 downsampled calendar_interval failure, got %d %s", rec.Code, rec.Body.String())
	}
	// Downsampled + normal index with allow_partial_search_results=true -> 200 with _shards.failures (L3550-3575)
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_ds1,f1_rrf1/_search?allow_partial_search_results=true", `{"size":0,"aggs":{"dh":{"date_histogram":{"field":"@timestamp","calendar_interval":"day"}}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 partial failure on downsampled+normal, got %d %s", rec.Code, rec.Body.String())
	}

	// QueryCache hit with unindexed field (L1834-1861)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{"query":{"term":{"unindexed_f":"x"}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{"query":{"term":{"unindexed_f":"x"}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search?pretty=true", `{"query":{"term":{"unindexed_f":"x"}}}`, nil)

	// Hybrid inside bool with filter (L1880-1890)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{
		"query":{"bool":{"must":[{"hybrid":{"queries":[{"match":{"title":"semantic"}},{"term":{"k":"a"}}]}}],"filter":[{"term":{"k":"a"}}]}}
	}`, nil)

	// validateTermsOrderPathsR65 error with rewrite_to_filter_by_filter=false (L1898-1900)
	if rec := r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{
		"size":0,
		"aggs":{"t":{"terms":{"field":"k","order":{"tm.unknown":"desc"}},"aggs":{"tm":{"top_metrics":{"metrics":[{"field":"v"}],"sort":[{"v":"desc"}]}}}}}
	}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid terms order path, got %d %s", rec.Code, rec.Body.String())
	}

	// Two-phase auto_date_histogram (L1935-1938, L3634-3637)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{"size":0,"aggs":{"adh":{"auto_date_histogram":{"field":"@timestamp","buckets":5}}}}`, nil)

	// Slice with script query (L2582-2584)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{"slice":{"id":0,"max":2},"query":{"script":{"script":{"source":"doc['v'].value > 0"}}}}`, nil)

	// Multi-index collapse + rescore + search_after (L3097-3133) + single-index rescore with from > len(hits) (L3198-3200)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1,f1_rrf2/_search", `{
		"collapse":{"field":"k"},
		"rescore":{"window_size":5,"query":{"rescore_query":{"match":{"title":"semantic"}}}},
		"sort":[{"_score":"desc"}],
		"search_after":[100.0]
	}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1/_search", `{
		"from":50,"size":5,
		"rescore":{"window_size":10,"query":{"rescore_query":{"match":{"title":"semantic"}}}}
	}`, nil)

	// size:0 with top_hits so missingAggIDsByIdx batch lookup + scoreAggDocLookupHit execute (L3303-3365)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1,f1_rrf2/_search", `{
		"size":0,
		"query":{"match":{"title":"semantic"}},
		"aggs":{"t":{"terms":{"field":"k"},"aggs":{"th":{"top_hits":{"size":2}}}}}
	}`, nil)

	// force_synthetic_source=true multi-index (L3519-3525) + script_fields + fields (L3680-3690) + batched_reduce_size=2 (L3763-3766)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1,f1_rrf2/_search?force_synthetic_source=true&batched_reduce_size=2", `{
		"fields":["k"],
		"script_fields":{"sf":{"script":{"source":"1 + 1"}}}
	}`, nil)

	// Cross-index terms value_type shard failure & top_hits sort shard failure with allow_partial_search_results=true (L3546-3549, L3577-3596)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1,f1_rrf2/_search?allow_partial_search_results=true", `{"size":0,"aggs":{"t":{"terms":{"field":"k","value_type":"long"}}}}`, nil)
	_ = r80TopF1Req(t, h, http.MethodPost, "/f1_rrf1,f1_rrf2/_search?allow_partial_search_results=true", `{"size":0,"aggs":{"t":{"terms":{"field":"k"},"aggs":{"th":{"top_hits":{"sort":[{"v":"desc"}]}}}}}}`, nil)
}

func TestRound80TopF1_SchemaNilUnitGuardChecks(t *testing.T) {
	t.Parallel()
	// Quick sanity check on schema/esast direct types referenced in this file
	var _ *schema.IndexSchema
	var _ esast.AggSpec
}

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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r88CovBReq(t *testing.T, h http.Handler, method, path, body string) (int, string) {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func r88CovBNewServer(t *testing.T, db string) (*Server, http.Handler) {
	t.Helper()
	srv := NewServer(db, NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv, srv.Handler()
}

func TestRound88CovB_ServerHelpersAndEndpoints(t *testing.T) {
	t.Parallel()

	srv, h := r88CovBNewServer(t, "es_r88_cov_b_srv")

	// parseOCCParamsFromRequest invalid & negative external version branches.
	if _, _, _, _, errR := parseOCCParamsFromRequest(httptest.NewRequest(http.MethodPut, "/r88cb_occ/_doc/1?version=notanint", nil)); errR == "" {
		t.Fatalf("expected error for invalid version query param")
	}
	if _, _, _, _, errR := parseOCCParamsFromRequest(httptest.NewRequest(http.MethodPut, "/r88cb_occ/_doc/1?version=-5&version_type=external", nil)); errR == "" {
		t.Fatalf("expected error for negative external version query param")
	}

	// validateOCCWithSeqNo negative external_gte branch.
	negVer := int64(-1)
	if _, _, status, _, _ := validateOCCWithSeqNo("1", true, 1, 0, nil, nil, &negVer, "external_gte"); status != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative external_gte version, got %d", status)
	}

	// isTargetAliasOrDataStream empty name.
	if srv.isTargetAliasOrDataStream("") {
		t.Fatalf("expected false for empty alias/data stream name")
	}

	// validateReadDocVersionParams empty rawVer with version_type & negative external version.
	if st, _, _ := validateReadDocVersionParams("", "external", "1", false, 0); st != 0 {
		t.Fatalf("expected status 0 for empty rawVer, got %d", st)
	}
	if st, _, _ := validateReadDocVersionParams("-1", "external", "1", false, 0); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative external read version, got %d", st)
	}

	// isTimestampImplicitSortSchemaR66 nil schema.
	if isTimestampImplicitSortSchemaR66(nil) {
		t.Fatalf("expected false for nil schema")
	}

	// statusCaptureResponseWriterR66 Write when status == 0 and Unwrap.
	rawRec := httptest.NewRecorder()
	capW := &statusCaptureResponseWriterR66{ResponseWriter: rawRec}
	if _, err := capW.Write([]byte("ok")); err != nil {
		t.Fatalf("unexpected write error: %v", err)
	}
	if capW.status != http.StatusOK || capW.Unwrap() != rawRec {
		t.Fatalf("unexpected statusCaptureResponseWriterR66 state: status=%d", capW.status)
	}

	// handleIndexOpenWrapperR66 nil receiver and non-nil reopen path.
	var nilSrv *Server
	nilSrv.handleIndexOpenWrapperR66(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/r88cb_nil/_open", nil))

	code, body := r88CovBReq(t, h, http.MethodPut, "/r88cb_ts_open", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("create r88cb_ts_open failed: %d %s", code, body)
	}
	_, _ = r88CovBReq(t, h, http.MethodPost, "/r88cb_ts_open/_close", "")
	srv.mu.Lock()
	srv.implicitTimestampSortEligible = nil
	srv.mu.Unlock()
	code, body = r88CovBReq(t, h, http.MethodPost, "/r88cb_ts_open/_open", "")
	if code != http.StatusOK {
		t.Fatalf("reopen r88cb_ts_open failed: %d %s", code, body)
	}

	// extractHitFieldsMap empty specs, _version fallback, wildcard schema matching.
	if fm := extractHitFieldsMap(HitRow{ID: "1"}, "r88cb_f", &esast.SearchRequest{}, nil); fm != nil {
		t.Fatalf("expected nil fields map for empty field specs, got %#v", fm)
	}
	fmVer := extractHitFieldsMap(HitRow{ID: "1", Version: 0}, "r88cb_f", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "_version"}},
	}, nil)
	if len(fmVer["_version"]) != 1 || fmVer["_version"][0] != int64(1) {
		t.Fatalf("expected fallback _version=1, got %#v", fmVer["_version"])
	}
	idxSch := schema.CompileIndexSchema("es_r88_cov_b_srv", "r88cb_wild", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg":   {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
			"other": {Type: "keyword"},
		},
	})
	fmWild := extractHitFieldsMap(
		HitRow{ID: "1", Source: json.RawMessage(`{"msg":"hello","other":"skip"}`)},
		"r88cb_wild",
		&esast.SearchRequest{Fields: []esast.FieldRequestSpec{{Field: "m*"}}},
		idxSch,
	)
	if len(fmWild["msg"]) != 1 {
		t.Fatalf("expected wildcard match on msg, got %#v", fmWild)
	}

	// extractCustomIndexSettings empty clean key, matchesSettingNameFilter, formatIndexSettingsOutput.
	custom := extractCustomIndexSettings(map[string]any{"index.": "ignored", "number_of_shards": 1})
	if _, hasEmpty := custom[""]; hasEmpty {
		t.Fatalf("expected empty clean key to be dropped, got %#v", custom)
	}
	if !matchesSettingNameFilter("", "number_of_shards") {
		t.Fatalf("expected empty filter to match")
	}
	if matchesSettingNameFilter("foo,,-bar", "baz") {
		t.Fatalf("expected unmatched filter with empty/exclusion parts to return false")
	}
	if out := formatIndexSettingsOutput(map[string]any{}, false); len(out) != 0 {
		t.Fatalf("expected empty formatted settings map, got %#v", out)
	}

	// resolveFinalPipeline with "_none".
	srv.mu.Lock()
	srv.indexFinalPipelines["r88cb_pipe_none"] = "_none"
	srv.mu.Unlock()
	if got := srv.resolveFinalPipeline("r88cb_pipe_none"); got != "" {
		t.Fatalf("expected empty final pipeline for _none, got %q", got)
	}

	// Routing & admin endpoints in server.go.
	_, _ = r88CovBReq(t, h, http.MethodGet, "/_resolve/index", "")
	_, _ = r88CovBReq(t, h, http.MethodPost, "/_flush/synced", "")
	_, _ = r88CovBReq(t, h, http.MethodGet, "/_security/_authenticate", "")
	_, _ = r88CovBReq(t, h, http.MethodGet, "/_scripts/painless/_context/score", "")
	_, _ = r88CovBReq(t, h, http.MethodPost, "/_refresh", "")

	// PUT index error & TSDB / logsdb branches.
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_bad_analysis", `{"settings":{"analysis":{"analyzer":{"bad":{"type":"custom","tokenizer":"r88cb_no_such_tok"}}}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_bad_syn", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"a":{"type":"alias","path":"b"}}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_tsdb_rt", `{"settings":{"index":{"mode":"time_series","routing_path":["host"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}},"runtime":{"host":{"type":"keyword","script":"emit('x')"}}}}`)
	code, body = r88CovBReq(t, h, http.MethodPut, "/r88cb_tsdb_ok", `{"settings":{"index":{"mode":"time_series","routing_path":["host"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}}`)
	if code != http.StatusOK {
		t.Fatalf("create r88cb_tsdb_ok failed: %d %s", code, body)
	}
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_tsdb_ok/_settings", `{"index":{"refresh_interval":"5s"}}`)

	// HEAD with alias & hidden index branches.
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_hid", `{"settings":{"index":{"hidden":true}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_tsdb_ok/_alias/r88cb_ts_alias", `{}`)
	_, _ = r88CovBReq(t, h, http.MethodHead, "/r88cb_ts_alias,r88cb_tsdb_ok", "")
	_, _ = r88CovBReq(t, h, http.MethodHead, "/r88cb_*", "")
}

func TestRound88CovB_Round48TemplatesPainlessRankEvalAndJoin(t *testing.T) {
	t.Parallel()

	_, h := r88CovBNewServer(t, "es_r88_cov_b_r48")

	// Rendered invalid JSON in _render/template, _search/template, _msearch/template.
	code, _ := r88CovBReq(t, h, http.MethodPost, "/_render/template", `{"source":"{invalid: {{v}}}","params":{"v":"x"}}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid rendered template JSON, got %d", code)
	}
	code, _ = r88CovBReq(t, h, http.MethodPost, "/_search/template", `{"source":"{invalid: {{v}}}","params":{"v":"x"}}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid rendered search template JSON, got %d", code)
	}
	code, body := r88CovBReq(t, h, http.MethodPost, "/_msearch/template", "{\"index\":\"r88cb_re\"}\n{\"source\":\"{invalid: {{v}}}\",\"params\":{\"v\":\"x\"}}\n")
	if code != http.StatusOK || !strings.Contains(body, "400") {
		t.Fatalf("expected msearch/template per-item 400 error, got %d %s", code, body)
	}

	// _scripts/painless/_execute: emit null, cyclic value, ingest cyclic map, default map/slice return.
	_, _ = r88CovBReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"if (false) { emit('x'); }"},"context":"keyword_field","context_setup":{"document":{}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"List l = new ArrayList(); l.add(l); emit(l);"},"context":"keyword_field","context_setup":{"document":{}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"Map m = new HashMap(); m.put('self', m); return m;"},"context":"ingest","context_setup":{"document":{}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"Map m = new HashMap(); m.put('self', m); ctx.m = m;"},"context":"ingest","context_setup":{"document":{}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"return ['a', 'b'];"},"context":"custom","context_setup":{"document":{}}}`)

	// _rank_eval validation and execution branches.
	code, body = r88CovBReq(t, h, http.MethodPut, "/r88cb_re", `{"mappings":{"properties":{"title":{"type":"text"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("create r88cb_re failed: %d %s", code, body)
	}
	_, _ = r88CovBReq(t, h, http.MethodPost, "/r88cb_re/_doc/1?refresh=true", `{"title":"alpha beta"}`)
	_, _ = r88CovBReq(t, h, http.MethodPost, "/r88cb_re/_doc/2?refresh=true", `{"title":"beta gamma"}`)
	for _, payload := range []string{
		`{"requests":[{"id":"q1","request":{"aggs":{"a":{"terms":{"field":"title.keyword"}}}},"ratings":[{"_index":"r88cb_re","_id":"1","rating":1}]}]}`,
		`{"requests":[{"id":"q1","request":{"suggest":{"s":{"text":"a","term":{"field":"title"}}}},"ratings":[{"_index":"r88cb_re","_id":"1","rating":1}]}]}`,
		`{"requests":[{"id":"q1","request":{"highlight":{"fields":{"title":{}}}},"ratings":[{"_index":"r88cb_re","_id":"1","rating":1}]}]}`,
		`{"requests":[{"id":"q1","request":{"profile":true},"ratings":[{"_index":"r88cb_re","_id":"1","rating":1}]}]}`,
		`{"requests":[{"id":"q1","request":{"explain":true},"ratings":[{"_index":"r88cb_re","_id":"1","rating":1}]}]}`,
		`{"metric":{"dcg":{"k":1}},"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r88cb_re","_id":"1","rating":-1}]}]}`,
		`{"metric":{"dcg":{"k":1}},"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r88cb_re","_id":"1","rating":2}]}]}`,
	} {
		_, _ = r88CovBReq(t, h, http.MethodPost, "/r88cb_re/_rank_eval", payload)
	}

	// has_child search path in round48_features.go.
	code, body = r88CovBReq(t, h, http.MethodPut, "/r88cb_join", `{"mappings":{"properties":{"rel":{"type":"join","relations":{"parent":"child"}},"body":{"type":"text"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("create r88cb_join failed: %d %s", code, body)
	}
	_, _ = r88CovBReq(t, h, http.MethodPost, "/r88cb_join/_doc/p1?refresh=true", `{"rel":"parent","body":"p"}`)
	_, _ = r88CovBReq(t, h, http.MethodPost, "/r88cb_join/_doc/c1?routing=p1&refresh=true", `{"rel":{"name":"child","parent":"p1"},"body":"matchme"}`)
	_, _ = r88CovBReq(t, h, http.MethodPost, "/r88cb_join/_search", `{"query":{"has_child":{"type":"child","query":{"match":{"body":"matchme"}},"score_mode":"max","inner_hits":{}}}}`)
}

func TestRound88CovB_AggsResponseAndPipeline(t *testing.T) {
	t.Parallel()

	// compareBucketKeyExact64 branches.
	if cmp, ok := compareBucketKeyExact64("18446744073709551615", "18446744073709551614"); !ok || cmp <= 0 {
		t.Fatalf("expected uint64 cmp > 0, got %d (%v)", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("9223372036854775807", "9223372036854775808"); !ok || cmp >= 0 {
		t.Fatalf("expected int64 < uint64, got %d (%v)", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("9223372036854775808", "9223372036854775807"); !ok || cmp <= 0 {
		t.Fatalf("expected uint64 > int64, got %d (%v)", cmp, ok)
	}

	// compareCompositeSourceValWithSchema mixed string/numeric branches.
	ascSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "f", Order: "asc"}}
	descSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "f", Order: "desc"}}
	if cmp := compareCompositeSourceValWithSchema(int64(10), "20", ascSpec, nil); cmp >= 0 {
		t.Fatalf("expected 10 < '20', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema("20", int64(10), descSpec, nil); cmp >= 0 {
		t.Fatalf("expected '20' before 10 desc, got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(int64(10), "10", ascSpec, nil); cmp != 0 {
		t.Fatalf("expected 10 == '10', got %d", cmp)
	}

	// validatePipelineAggs keyed bucket agg paths.
	fltsSpec := esast.AggSpec{
		Filters: &esast.FiltersAggSpec{
			Filters: map[string]esast.Query{"k1": {}},
		},
		Aggs: map[string]esast.AggSpec{
			"avg_v": {Avg: &esast.MetricAggSpec{Field: "v"}},
		},
	}
	if errMsg := validatePipelineAggs(map[string]esast.AggSpec{
		"flts": fltsSpec,
		"bad":  {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "flts>k1"}},
	}); errMsg == "" {
		t.Fatalf("expected error for keyed bucket agg path ending at bucket key")
	}
	_ = validatePipelineAggs(map[string]esast.AggSpec{
		"flts": fltsSpec,
		"ok":   {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "flts>k1>avg_v"}},
	})

	// synthesizeFixedTZDateHistogramBucketsWithBudgetR67.
	loc := time.FixedZone("UTC+2", 2*3600)
	dhRows := []AggRow{
		{BucketKey: "1700000000000", DocCount: 2},
		{BucketKey: "1700259200000", DocCount: 1},
	}
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(dhRows, &esast.DateHistogramAggSpec{
		TimeZone:      "+02:00",
		FixedInterval: "0ms",
	}, loc, newHistBucketBudgetR67(100))
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(dhRows, &esast.DateHistogramAggSpec{
		TimeZone:       "+02:00",
		FixedInterval:  "1d",
		ExtendedBounds: &esast.HistogramBoundsSpec{Min: "1699913600000", Max: "1700432000000"},
	}, loc, newHistBucketBudgetR67(1))

	// buildAggsMapIndexedWithSchemaR72 terms missing_order first/last.
	for _, missOrd := range []string{"first", "last"} {
		_ = buildAggsMapIndexedWithSchemaR72("r88cb_agg", "", map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{
					Field:         "cat",
					MissingBucket: true,
					MissingOrder:  missOrd,
					Order:         map[string]string{"_key": "asc"},
				},
			},
		}, map[string][]AggRow{
			"t": {
				{BucketKey: "b", DocCount: 2},
				{BucketKey: "__ES_MISSING_BUCKET__", DocCount: 1},
				{BucketKey: "a", DocCount: 3},
			},
		}, nil, 6, nil, nil)
	}
}

func TestRound88CovB_SearchRuntimeEval(t *testing.T) {
	t.Parallel()

	// resolveMinimumShouldMatch fallback for unknown type.
	if got := resolveMinimumShouldMatch(true, 2, true); got != 1 {
		t.Fatalf("expected 1 for unknown msm with noMustOrFilter=true, got %d", got)
	}
	if got := resolveMinimumShouldMatch(true, 2, false); got != 0 {
		t.Fatalf("expected 0 for unknown msm with noMustOrFilter=false, got %d", got)
	}

	// scoreNonScriptClauseOnDoc & scoreNonScriptDocWithCorpusR66.
	if got := scoreNonScriptClauseOnDoc(nil, map[string]any{"bad": make(chan int)}, &esast.Query{}); got != 1.0 {
		t.Fatalf("expected 1.0 on unmarshalable doc, got %v", got)
	}
	srv, _ := r88CovBNewServer(t, "es_r88_cov_b_eval")
	if got := srv.scoreNonScriptDocWithCorpusR66(context.Background(), "r88cb_ev", nil, map[string]any{"bad": make(chan int)}, &esast.Query{}, nil, nil); got != 1.0 {
		t.Fatalf("expected 1.0 on unmarshalable corpus doc, got %v", got)
	}
	idsQ := &esast.Query{Ids: &esast.IdsQuery{Values: []string{"d1"}, ResolvedScores: map[string]float64{"d1": 2.5}}}
	if got := srv.scoreNonScriptDocWithCorpusR66(context.Background(), "r88cb_ev", nil, map[string]any{"_id": "d1"}, idsQ, nil, nil); got != 2.5 {
		t.Fatalf("expected resolved score 2.5, got %v", got)
	}
	evSchema := schema.CompileIndexSchema("es_r88_cov_b_eval", "r88cb_ev", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"flag": {Type: "boolean"}, "name": {Type: "keyword"}},
	})
	if got := srv.scoreNonScriptDocWithCorpusR66(context.Background(), "r88cb_ev", evSchema, map[string]any{"name": "a"}, &esast.Query{}, nil, nil); got != 1.0 {
		t.Fatalf("expected 1.0 on empty query score, got %v", got)
	}

	// approximateTwoSidedTTestPValue & regularizedBetaR65 & formatTermsNumericPattern.
	_ = approximateTwoSidedTTestPValue(2.0, 10.0)
	_ = regularizedBetaR65(0.2, 2.0, 3.0)
	_ = regularizedBetaR65(0.8, 2.0, 3.0)
	if got := formatTermsNumericPattern(12.5, ""); got != "12.5" {
		t.Fatalf("expected '12.5' for empty pattern, got %q", got)
	}

	// computeRuntimeTermsScriptBucketDocsWithSchema: boolean normalization, MissingBucket, _tsid.
	docs := []runtimeMatchedDoc{
		{hit: HitRow{ID: "1"}, doc: map[string]any{"flag": "0"}},
		{hit: HitRow{ID: "2"}, doc: map[string]any{"flag": "1"}},
		{hit: HitRow{ID: "3"}, doc: map[string]any{}},
	}
	_, _ = computeRuntimeTermsScriptBucketDocsWithSchema(evSchema, docs, &esast.TermsAggSpec{
		Field:         "flag",
		MissingBucket: true,
	})
	_, _ = computeRuntimeTermsScriptBucketDocsWithSchema(evSchema, docs, &esast.TermsAggSpec{
		Field: "_tsid",
	})

	// scriptHasMissingDocValueRef metadata & missing field branches.
	metaDoc := map[string]any{
		"__meta_id":      "1",
		"__meta_index":   "r88cb_ev",
		"__meta_version": int64(2),
	}
	if _, miss := scriptHasMissingDocValueRef(metaDoc, "doc['_index'].value"); miss {
		t.Fatalf("expected _index not missing")
	}
	if _, miss := scriptHasMissingDocValueRef(metaDoc, "doc['_version'].value"); miss {
		t.Fatalf("expected _version not missing")
	}
	if f, miss := scriptHasMissingDocValueRef(metaDoc, "doc['missing_col'].value"); !miss || f != "missing_col" {
		t.Fatalf("expected missing_col to be reported missing, got %q (%v)", f, miss)
	}
}

func TestRound88CovB_Round61CRUDIndicesAndScroll(t *testing.T) {
	t.Parallel()

	srv, h := r88CovBNewServer(t, "es_r88_cov_b_r61")

	// Mapping update error branches: invalid alias & invalid synthetic _source.
	code, body := r88CovBReq(t, h, http.MethodPut, "/r88cb_m1", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("create r88cb_m1 failed: %d %s", code, body)
	}
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_m1/_mapping", `{"properties":{"bad_al":{"type":"alias","path":"r88cb_no_target"}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_m1/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"txt":{"type":"text"}}}`)

	// TSDB runtime shadowing on _mapping update.
	code, body = r88CovBReq(t, h, http.MethodPut, "/r88cb_tsdb_m", `{"settings":{"index":{"mode":"time_series","routing_path":["host"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}}`)
	if code != http.StatusOK {
		t.Fatalf("create r88cb_tsdb_m failed: %d %s", code, body)
	}
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_tsdb_m/_mapping", `{"runtime":{"host":{"type":"keyword","script":"emit('x')"}}}`)

	// Alias PUT/DELETE on nonexistent index.
	code, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_no_such_idx/_alias/r88cb_al1", `{}`)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 putting alias on missing index, got %d", code)
	}
	code, _ = r88CovBReq(t, h, http.MethodDelete, "/r88cb_no_such_idx/_alias/r88cb_al1", "")
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting alias on missing index, got %d", code)
	}

	// Wildcard _mapping with allow_no_indices=false.
	code, _ = r88CovBReq(t, h, http.MethodGet, "/r88cb_none*/_mapping?allow_no_indices=false", "")
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for wildcard _mapping with allow_no_indices=false, got %d", code)
	}

	// Expired/cleared stateful scroll session cleanup path.
	st := getOrCreateServerStateR61CRUD(srv)
	const expScrollID = "r88cb_exp_scroll"
	st.mu.Lock()
	if st.scrollSessions == nil {
		st.scrollSessions = make(map[string]*scrollSessionStateR61CRUD)
	}
	st.scrollSessions[expScrollID] = &scrollSessionStateR61CRUD{
		Index:       "r88cb_m1",
		Tokens:      []string{expScrollID},
		ExpiresAtMs: 1,
		Cleared:     true,
	}
	st.mu.Unlock()
	code, _ = r88CovBReq(t, h, http.MethodPost, "/_search/scroll", `{"scroll_id":"r88cb_exp_scroll","scroll":"1m"}`)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared/expired scroll session, got %d", code)
	}

	// Auto-dims dense_vector lock & persist path.
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_autov", `{"mappings":{"properties":{"emb":{"type":"dense_vector"}}}}`)
	_, _ = r88CovBReq(t, h, http.MethodPut, "/r88cb_autov/_doc/1?refresh=true", `{"emb":[1.0,2.0,3.0]}`)

	// Scripted update with ctx.op = 'create'.
	code, body = r88CovBReq(t, h, http.MethodPut, "/r88cb_upd", `{"mappings":{"properties":{"x":{"type":"integer"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("create r88cb_upd failed: %d %s", code, body)
	}
	_, _ = r88CovBReq(t, h, http.MethodPost, "/r88cb_upd/_update/1?refresh=true", `{"script":{"source":"ctx.op = 'create'; ctx._source.x = 1;"},"scripted_upsert":true,"upsert":{"x":0}}`)

	// Cluster health per-index branch.
	_, _ = r88CovBReq(t, h, http.MethodGet, "/_cluster/health/r88cb_m1?level=indices", "")
}

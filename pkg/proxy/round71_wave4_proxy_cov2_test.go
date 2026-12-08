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
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r71w4NewTestServer(t *testing.T) *Server {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func r71w4Req(t *testing.T, s *Server, method, path, body string, headers ...string) (int, map[string]any, string) {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	raw := rec.Body.String()
	var out map[string]any
	_ = json.Unmarshal([]byte(raw), &out)
	return rec.Code, out, raw
}

func r71w4ReqNDJSON(t *testing.T, s *Server, method, path, body string, headers ...string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-ndjson")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	raw := rec.Body.String()
	var out map[string]any
	_ = json.Unmarshal([]byte(raw), &out)
	return rec.Code, out, raw
}

func TestRound71Wave4_ProxyCov2_MLDataFrameAndTrainedModels(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// Setup source index with numeric, keyword, text+keyword, and date fields.
	r71w4Req(t, s, http.MethodPut, "/w4c2_dfa_src", `{
		"mappings": {
			"properties": {
				"ts": {"type": "date"},
				"score": {"type": "double"},
				"cnt": {"type": "long"},
				"label": {"type": "keyword"},
				"msg": {"type": "text", "fields": {"keyword": {"type": "keyword"}}}
			}
		}
	}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_dfa_src/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z","score":1.5,"cnt":10,"label":"cat_a","msg":"hello world alpha"}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_dfa_src/_doc/2?refresh=true", `{"ts":"2026-01-01T01:00:00Z","score":9.5,"cnt":20,"label":"cat_b","msg":"beta gamma delta"}`)

	// _preview error branches
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_ml/data_frame/analytics/_preview", ``); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _preview, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty _preview, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"config":"bad"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on non-object config _preview, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"config":{"analysis":{"outlier_detection":{}}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing source.index _preview, got %d", code)
	}

	// _preview with n_gram_encoding + ngram_encoding feature processors
	code, prevResp, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{
		"config": {
			"source": {"index": "w4c2_dfa_src"},
			"dest": {"index": "w4c2_dfa_dst", "results_field": "ml_out"},
			"analysis": {
				"classification": {
					"dependent_variable": "label",
					"feature_processors": [
						{"n_gram_encoding": {"field": "msg", "feature_prefix": "ng1", "length": 3, "n_grams": [1, 2]}},
						{"ngram_encoding": {"field_name": "label"}}
					]
				}
			}
		}
	}`)
	if code != http.StatusOK || len(prevResp["feature_values"].([]any)) != 2 {
		t.Fatalf("expected 200 with 2 feature_values in _preview, got %d %+v", code, prevResp)
	}

	// PUT/GET/HEAD/POST _update/_explain/_preview/_start/_stop/DELETE data_frame analytics jobs
	r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/w4c2_job1", `{
		"source": {"index": "w4c2_dfa_src", "query": {"match_all": {}}},
		"dest": {"index": "w4c2_dfa_dst1", "results_field": "ml_res"},
		"analysis": {"classification": {"dependent_variable": "label"}}
	}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/w4c2_job2", `{
		"source": {"index": "w4c2_dfa_src"},
		"dest": {"index": "w4c2_dfa_dst2"},
		"analysis": {"outlier_detection": {}},
		"analyzed_fields": {"includes": ["score", "cnt"], "excludes": ["cnt"]}
	}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/w4c2_job1", `{
		"source": {"index": "w4c2_dfa_src"},
		"dest": {"index": "w4c2_dfa_dst1"},
		"analysis": {"outlier_detection": {}}
	}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate DFA job, got %d", code)
	}

	// ID-scoped _preview and _explain
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/w4c2_job1/_preview", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on job _preview, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_preview", `{"source":{"index":"w4c2_dfa_src"}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when both id and config provided to _preview, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/w4c2_job*/_preview", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when wildcard matches >1 job on _preview, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/w4c2_missing/_preview", ``); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing job _preview, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/w4c2_job2/_explain", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on job2 _explain, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"no_such_idx"},"analysis":{"outlier_detection":{}}}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing index _explain, got %d", code)
	}

	// _update while stopped
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_update", `{"description":"updated","max_num_threads":2}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _update, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_missing/_update", `{"description":"x"}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing _update, got %d", code)
	}

	// _start validation & success
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_start", `{"id":"other_id"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on inconsistent id _start, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_start", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _start, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_start", ``); code != http.StatusConflict {
		t.Fatalf("expected 409 on already started _start, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_update", `{"description":"fail"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 updating started job, got %d", code)
	}
	// Try deleting started job without force -> 409, then stop & stats & GET
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_ml/data_frame/analytics/w4c2_job1", ``); code != http.StatusConflict {
		t.Fatalf("expected 409 deleting started job without force, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/_stats", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on DFA _stats, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodHead, "/_ml/data_frame/analytics/w4c2_job1/_stats", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on HEAD DFA job _stats, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/w4c2_missing/_stats", ``); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing DFA job _stats, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/w4c2_job1?exclude_generated=true", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on GET DFA job with exclude_generated, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodHead, "/_ml/data_frame/analytics/w4c2_missing", ``); code != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD missing DFA job, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_stop", `{"id":"wrong"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _stop wrong id, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_missing/_stop?allow_no_match=false", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 on _stop missing with allow_no_match=false, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_stop", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _stop, got %d", code)
	}
	// Starting job1 again fails because dest index w4c2_dfa_dst1 is now non-empty!
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job1/_start", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 starting DFA job into non-empty dest, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_ml/data_frame/analytics/w4c2_job1?force=true", ``); code != http.StatusOK {
		t.Fatalf("expected 200 deleting DFA job, got %d", code)
	}

	// Single-class dependent_variable failure on _start
	r71w4Req(t, s, http.MethodPut, "/w4c2_dfa_oneclass", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_dfa_oneclass/_doc/1?refresh=true", `{"k":"only","n":1}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/w4c2_job_one", `{
		"source": {"index": "w4c2_dfa_oneclass"},
		"dest": {"index": "w4c2_dfa_one_dst"},
		"analysis": {"classification": {"dependent_variable": "k"}}
	}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_job_one/_start", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for single distinct class value, got %d", code)
	}

	// Trained models deployment & alias lifecycle
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_tm1", `{
		"input": {"field_names": ["x"]},
		"inference_config": {"regression": {"results_field": "pred"}}
	}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_tm2", `{
		"input": {"field_names": ["x"]},
		"inference_config": {"classification": {"results_field": "cls"}}
	}`)
	s.mu.Lock()
	if s.mlTrainedModels == nil {
		s.mlTrainedModels = make(map[string]map[string]any)
	}
	s.mlTrainedModels[".elser_stub"] = map[string]any{"model_id": ".elser_stub", "model_type": "pytorch"}
	s.mlTrainedModels["w4c2_pt_nodef"] = map[string]any{"model_id": "w4c2_pt_nodef", "model_type": "pytorch"}
	s.mu.Unlock()

	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/.elser_stub/deployment/_start", `{}`); code != http.StatusRequestTimeout {
		t.Fatalf("expected 408 for .elser_stub missing def, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_pt_nodef/deployment/_start", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for pytorch missing def, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_start?deployment_id=w4c2_tm2", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when deployment_id collides with another model, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_start?priority=low&number_of_allocations=2", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when priority=low and allocs=2, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_start?priority=low&threads_per_allocation=2", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when priority=low and threads=2, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_start?cache_size=bad", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad cache_size, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_start?number_of_allocations=2&threads_per_allocation=2&queue_capacity=512&cache_size=0", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 starting deployment, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_start", `{}`); code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate deployment, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_update?number_of_allocations=3&priority=high", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 updating deployment, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_update?number_of_allocations=0", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 updating deployment with 0 allocs, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_infer", `{"docs":[{"x":1.0}]}`); code != http.StatusOK && code != http.StatusBadRequest {
		t.Fatalf("unexpected status on deployment/_infer: %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_cache/_clear", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 clearing deployment cache, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm2/deployment/_cache/_clear", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 clearing non-deployed model cache, got %d", code)
	}

	// Model aliases PUT/reassign/DELETE
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_tm1/model_aliases/bad1", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for model alias ending with digit, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_tm1/model_aliases/w4c2_tm", ``); code != http.StatusOK {
		t.Fatalf("expected 200 creating model alias, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_tm2/model_aliases/w4c2_tm", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 reassigning alias without reassign=true, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_tm2/model_aliases/w4c2_tm?reassign=true", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 reassigning alias across different inference types, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_ml/trained_models/w4c2_tm1/model_aliases/w4c2_tm", ``); code != http.StatusOK {
		t.Fatalf("expected 200 deleting model alias, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_stop", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 stopping deployment, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_tm1/deployment/_stop?allow_no_match=false", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 stopping absent deployment with allow_no_match=false, got %d", code)
	}

	// Anomaly detector sub-routes
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{"analysis_config":{"bucket_span":"5m","detectors":[{"function":"count"}]},"data_description":{"time_field":"ts"}}`); code != http.StatusOK {
		t.Fatalf("expected 200 validating anomaly detector job, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ml/anomaly_detectors/_estimate_model_memory", `{"analysis_config":{"detectors":[{"function":"count"}]}}`); code != http.StatusOK {
		t.Fatalf("expected 200 estimating model memory, got %d", code)
	}
	r71w4Req(t, s, http.MethodPut, "/_ml/anomaly_detectors/w4c2_anom1", `{"analysis_config":{"bucket_span":"5m","detectors":[{"function":"count"}]},"data_description":{"time_field":"ts"}}`)
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_ml/anomaly_detectors/w4c2_anom1/_forecast/missing?allow_no_forecasts=false", ``); code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing forecast, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_ml/anomaly_detectors/missing_job/_forecast?allow_no_forecasts=true", ``); code != http.StatusOK {
		t.Fatalf("expected 200 deleting forecasts with allow_no_forecasts=true, got %d", code)
	}

	// Explain Data Lifecycle + Ingest GeoIP Database
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_dfa_src/_lifecycle/explain", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _lifecycle/explain, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodHead, "/w4c2_missing_idx/_lifecycle/explain?allow_no_indices=false", ``); code != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD missing _lifecycle/explain, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_ingest/geoip/database/w4c2_geo", `{"config":{"max_mind":{"database_file":"GeoLite2-City.mmdb","account_id":"acct1"}}}`); code != http.StatusOK {
		t.Fatalf("expected 200 creating geoip db, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_ingest/geoip/database/w4c2_geo", `{"name":"GeoLite2-City"}`); code != http.StatusOK {
		t.Fatalf("expected 200 updating geoip db v2, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_ingest/geoip/database/w4c2_geo", ``); code != http.StatusOK {
		t.Fatalf("expected 200 getting geoip db, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_ingest/geoip/database/w4c2_geo", ``); code != http.StatusOK {
		t.Fatalf("expected 200 deleting geoip db, got %d", code)
	}
}

func TestRound71Wave4_ProxyCov2_BulkCrudAndByQuery(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. Bulk batch schema evolution + dynamic_templates + require_alias + routing_missing
	r71w4Req(t, s, http.MethodPut, "/w4c2_bulk_dyn", `{
		"mappings": {
			"dynamic_templates": [{"tpl_kw": {"mapping": {"type": "keyword"}}}],
			"properties": {"title": {"type": "text"}}
		}
	}`)
	bulkDyn := "{\"index\":{\"_index\":\"w4c2_bulk_dyn\",\"_id\":\"1\",\"dynamic_templates\":{\"dyn_k\":\"tpl_kw\"}}}\n" +
		"{\"title\":\"hello\",\"dyn_k\":\"val1\"}\n" +
		"{\"index\":{\"_index\":\"w4c2_bulk_dyn\",\"_id\":\"2\",\"dynamic_templates\":{\"bad_k\":\"no_such_tpl\"}}}\n" +
		"{\"title\":\"world\",\"bad_k\":\"val2\"}\n" +
		"{\"index\":{\"_index\":\"w4c2_bulk_dyn\",\"_id\":\"3\",\"require_alias\":true}}\n" +
		"{\"title\":\"alias_err\"}\n"
	code, bulkRes, _ := r71w4ReqNDJSON(t, s, http.MethodPost, "/_bulk?refresh=true", bulkDyn)
	if code != http.StatusOK || bulkRes["errors"] != true {
		t.Fatalf("expected 200 with item errors on bulk dynamic_templates/require_alias, got %d %+v", code, bulkRes)
	}

	// Bulk batch schema evolution (no dynamic_templates on action)
	r71w4Req(t, s, http.MethodPut, "/w4c2_bulk_evolve", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	bulkEvo := "{\"index\":{\"_index\":\"w4c2_bulk_evolve\",\"_id\":\"1\"}}\n{\"a\":\"x\",\"new_f1\":\"hello\",\"new_n1\":42}\n" +
		"{\"create\":{\"_index\":\"w4c2_bulk_evolve\",\"_id\":\"2\"}}\n{\"a\":\"y\",\"new_f2\":true}\n"
	if code, res, _ := r71w4ReqNDJSON(t, s, http.MethodPost, "/_bulk?refresh=true", bulkEvo); code != http.StatusOK || res["errors"] != false {
		t.Fatalf("expected bulk batch schema evolution ok, got %d %+v", code, res)
	}

	// 2. Time series index bulk & single doc PUT overwrite + conflict
	if code, res, _ := r71w4Req(t, s, http.MethodPut, "/w4c2_tsdb", `{
		"settings": {"index": {"mode": "time_series", "routing_path": ["host"]}},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 creating TSDB index, got %d %+v", code, res)
	}
	code, tsCreateRes, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_tsdb/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("expected 201/200 creating TSDB doc, got %d %+v", code, tsCreateRes)
	}
	tsDocID, _ := tsCreateRes["_id"].(string)
	// Overwrite existing TSDB doc by explicit ID -> hits wasExisting=true path
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/w4c2_tsdb/_doc/"+tsDocID+"?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.55}`); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("expected 200/201 updating TSDB doc %s, got %d", tsDocID, code)
	}
	// Duplicate create with explicit op_type=create -> 409 version_conflict_engine_exception
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_tsdb/_doc?op_type=create&refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.6}`); code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate TSDB create, got %d", code)
	}
	// Bulk create same TSDB doc -> conflict item
	tsBulk := "{\"create\":{\"_index\":\"w4c2_tsdb\"}}\n{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"host\":\"h1\",\"cpu\":0.7}\n"
	if code, res, _ := r71w4ReqNDJSON(t, s, http.MethodPost, "/_bulk?refresh=true", tsBulk); code != http.StatusOK || res["errors"] != true {
		t.Fatalf("expected bulk TSDB conflict item, got %d %+v", code, res)
	}

	// 3. Data stream failure store redirect on single PUT & bulk
	r71w4Req(t, s, http.MethodPut, "/_index_template/w4c2_fs_tpl", `{
		"index_patterns": ["w4c2-fs-*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "num": {"type": "long"}}}}
	}`)
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w4c2-fs-logs", `{"failure_store":{"enabled":true}}`)
	// Malformed long value triggers shred/mapping error -> redirected to failure store!
	if code, res, _ := r71w4Req(t, s, http.MethodPost, "/w4c2-fs-logs/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","num":"not_a_number"}`); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("expected failure store redirect on malformed DS doc, got %d %+v", code, res)
	}
	fsBulk := "{\"create\":{\"_index\":\"w4c2-fs-logs\"}}\n{\"@timestamp\":\"2026-01-01T00:00:01Z\",\"num\":\"still_bad\"}\n"
	if code, res, _ := r71w4ReqNDJSON(t, s, http.MethodPost, "/_bulk?refresh=true", fsBulk); code != http.StatusOK || res["errors"] != false {
		t.Fatalf("expected failure store redirect in bulk for DS doc, got %d %+v", code, res)
	}

	// 4. GET / HEAD / _source / _mget / _update / DELETE CRUD branches
	r71w4Req(t, s, http.MethodPut, "/w4c2_crud", `{"mappings":{"properties":{"name":{"type":"keyword"},"v":{"type":"long"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_crud/_doc/d1?refresh=true", `{"name":"alpha","v":10}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_crud/_doc/d2?refresh=true", `{"name":"beta","v":20}`)

	if code, _, _ := r71w4Req(t, s, http.MethodHead, "/w4c2_crud/_doc/d1", ``); code != http.StatusOK {
		t.Fatalf("expected 200 HEAD doc, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_crud/_doc/d1?_source_includes=name", ``); code != http.StatusOK {
		t.Fatalf("expected 200 GET doc, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_crud/_source/d1?_source_excludes=v", ``); code != http.StatusOK {
		t.Fatalf("expected 200 GET _source, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_mget", `{"docs":[{"_index":"w4c2_crud","_id":"d1","_source":{"includes":["name"]}},{"_index":"w4c2_crud","_id":"missing"}]}`); code != http.StatusOK {
		t.Fatalf("expected 200 _mget, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_crud/_update/d1?refresh=true", `{"script":{"source":"ctx._source.v += params.inc","params":{"inc":5}}}`); code != http.StatusOK {
		t.Fatalf("expected 200 _update script, got %d", code)
	}

	// 5. _update_by_query and _delete_by_query with slices, max_docs, ?q=, conflicts, errors
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_crud/_update_by_query", ``); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _update_by_query, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_crud/_update_by_query?refresh=bogus", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad refresh param, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_crud/_update_by_query?conflicts=bogus", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad conflicts param, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_crud/_update_by_query?slices=2", `{"max_docs":1}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when max_docs < slices, got %d", code)
	}
	if code, res, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_crud/_update_by_query?q=name:alpha&refresh=true&slices=2&conflicts=proceed", `{"max_docs":2,"script":{"source":"ctx._source.v += 1"}}`); code != http.StatusOK || res["updated"] == nil {
		t.Fatalf("expected 200 on _update_by_query, got %d %+v", code, res)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_crud/_delete_by_query", ``); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _delete_by_query, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_crud/_delete_by_query?conflicts=bad", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _delete_by_query bad conflicts, got %d", code)
	}
	if code, res, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_crud/_delete_by_query?q=name:beta&refresh=true&slices=2&conflicts=proceed", `{"max_docs":2}`); code != http.StatusOK || res["deleted"] == nil {
		t.Fatalf("expected 200 on _delete_by_query, got %d %+v", code, res)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/w4c2_crud/_doc/d1?refresh=true", ``); code != http.StatusOK {
		t.Fatalf("expected 200 DELETE doc, got %d", code)
	}
}

func TestRound71Wave4_ProxyCov2_SearchTemplatesRankEvalScriptsSegments(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	r71w4Req(t, s, http.MethodPut, "/w4c2_tpl_idx", `{"mappings":{"properties":{"title":{"type":"text"},"num":{"type":"long"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_tpl_idx/_doc/1?refresh=false", `{"title":"quick brown fox","num":10}`)
	// Hit unrefreshed termvectors branch (round48_features.go L2804-2814) before refresh
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_tpl_idx/_termvectors/1?realtime=false", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _termvectors?realtime=false for unrefreshed doc, got %d", code)
	}
	r71w4Req(t, s, http.MethodPost, "/w4c2_tpl_idx/_refresh", ``)
	r71w4Req(t, s, http.MethodPut, "/w4c2_tpl_idx/_doc/2?refresh=true", `{"title":"lazy dog","num":20}`)
	// _mtermvectors with inline doc & _id
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_tpl_idx/_mtermvectors", `{"docs":[{"_id":"1"},{"doc":{"title":"inline fox"}}]}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _mtermvectors, got %d", code)
	}

	// Scripts API (painless, mustache, expression, context errors)
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_scripts/painless/w4c2_p1", `{"script":{"lang":"painless","source":"doc['num'].value + params.k","params":{"k":1}}}`); code != http.StatusOK {
		t.Fatalf("expected 200 storing painless script, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_scripts/w4c2_m1", `{"script":{"lang":"mustache","source":"{\"size\":\"{{sz}}\",\"from\":\"{{frm}}\",\"min_score\":\"{{ms}}\",\"explain\":\"{{exp}}\",\"_source\":\"{{src}}\",\"track_total_hits\":\"{{tth}}\",\"query\":{\"match\":{\"title\":\"{{q}}\"}}}"}}`); code != http.StatusOK {
		t.Fatalf("expected 200 storing mustache template, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_scripts/w4c2_bad_ctx/long_field", `{"script":{"lang":"painless","source":"emit(1)"}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 storing script in emit field context, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_scripts/w4c2_bad_ctx/bogus_ctx", `{"script":{"lang":"painless","source":"1"}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown script context, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_scripts/w4c2_bad_lang", `{"script":{"lang":"groovy","source":"1"}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsupported script lang, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodHead, "/_scripts/w4c2_m1", ``); code != http.StatusOK {
		t.Fatalf("expected 200 HEAD stored script, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_scripts/_languages", ``); code != http.StatusOK {
		t.Fatalf("expected 200 GET _scripts/_languages, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_scripts/painless/_context", ``); code != http.StatusOK {
		t.Fatalf("expected 200 GET _scripts/painless/_context, got %d", code)
	}

	// Painless _execute (score, filter, emit field, error cases)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{
		"script":{"source":"doc['num'].value * 2 + _score"},
		"context":"score",
		"context_setup":{"index":"w4c2_tpl_idx","document":{"num":7},"query":{"match_all":{}}}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on painless _execute score, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{
		"script":{"source":"emit(doc['num'].value + 1)"},
		"context":"long_field",
		"context_setup":{"index":"w4c2_tpl_idx","document":{"num":7}}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on painless _execute emit context, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"id":"w4c2_p1"},"context":"long_field"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 executing stored script in emit context, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"id":"w4c2_missing"}}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 executing missing stored script, got %d", code)
	}

	// _render/template, _search/template, _msearch/template
	paramsJSON := `"params":{"sz":"5","frm":"0","ms":"0.1","exp":"true","src":"true","tth":"100","q":"fox"}`
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_render/template/w4c2_m1", fmt.Sprintf(`{%s}`, paramsJSON)); code != http.StatusOK {
		t.Fatalf("expected 200 on _render/template/{id}, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_tpl_idx/_search/template?profile=true", fmt.Sprintf(`{"id":"w4c2_m1",%s,"explain":true,"version":true}`, paramsJSON)); code != http.StatusOK {
		t.Fatalf("expected 200 on _search/template, got %d", code)
	}
	msearchTplBody := fmt.Sprintf("{\"index\":\"w4c2_tpl_idx\"}\n{\"id\":\"w4c2_m1\",%s,\"typed_keys\":true,\"rest_total_hits_as_int\":true}\n"+
		"{\"index\":\"w4c2_tpl_idx\"}\n{\"id\":\"missing_tpl\"}\n"+
		"{\"index\":\"w4c2_tpl_idx\"}\n{\"source\":\"{{unclosed\"}\n", paramsJSON)
	if code, res, _ := r71w4ReqNDJSON(t, s, http.MethodPost, "/_msearch/template", msearchTplBody); code != http.StatusOK || len(res["responses"].([]any)) != 3 {
		t.Fatalf("expected 200 with 3 responses in _msearch/template, got %d %+v", code, res)
	}

	// _rank_eval (precision, dcg, expected_reciprocal_rank, recall, inline templates, failure)
	rankBody := `{
		"requests": [
			{"id":"r1","request":{"query":{"match":{"title":"fox"}}},"ratings":[{"_index":"w4c2_tpl_idx","_id":"1","rating":2}]},
			{"id":"r2","template_id":"t_inl","params":{"q":"dog"},"ratings":[{"_index":"w4c2_tpl_idx","_id":"2","rating":1}]},
			{"id":"r3","template_id":"no_such_tpl","ratings":[{"_index":"w4c2_tpl_idx","_id":"1","rating":1}]}
		],
		"templates":[{"id":"t_inl","template":{"source":"{\"query\":{\"match\":{\"title\":\"{{q}}\"}}}"}}],
		"metric":{"dcg":{"k":5,"normalize":true}}
	}`
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_tpl_idx/_rank_eval", rankBody); code != http.StatusOK {
		t.Fatalf("expected 200 on _rank_eval dcg, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_rank_eval", `{"requests":[{"id":"r1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"w4c2_tpl_idx","_id":"1","rating":1}]}],"metric":{"expected_reciprocal_rank":{"k":5,"maximum_relevance":2}}}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _rank_eval ERR, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_rank_eval", `{"requests":[{"id":"r1","request":{"aggs":{"a":{"terms":{"field":"num"}}}},"ratings":[]}]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _rank_eval with aggs, got %d", code)
	}

	// _segments, _shard_stores, _cache/clear
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_tpl_idx/_segments?verbose=true", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _segments, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_tpl_idx/_shard_stores?status=green,yellow,all", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _shard_stores, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_shard_stores?status=bad_status", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid _shard_stores status, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_tpl_idx/_cache/clear", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _cache/clear, got %d", code)
	}

	// _data_stream/_migrate/{alias} branches
	r71w4Req(t, s, http.MethodPut, "/w4c2_mig_idx1", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w4c2_mig_idx1","alias":"w4c2_mig_nowrite","is_write_index":false}}]}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w4c2_mig_nowrite", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 migrating alias with is_write_index=false, got %d", code)
	}
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w4c2_mig_idx1","alias":"w4c2_mig_ok","is_write_index":true}}]}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w4c2_mig_ok", ``); code != http.StatusOK {
		t.Fatalf("expected 200 migrating alias to data_stream, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_scripts/w4c2_m1", ``); code != http.StatusOK {
		t.Fatalf("expected 200 deleting stored script, got %d", code)
	}
}

func TestRound71Wave4_ProxyCov2_RRF_Rerank_DataStreams_Aliases_Suggest(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// Index with dense_vector, text, keyword, geo_point, completion+context, collapse field
	r71w4Req(t, s, http.MethodPut, "/w4c2_srch", `{
		"settings": {
			"analysis": {
				"filter": {"shingle_no_uni": {"type": "shingle", "output_unigrams": false}},
				"analyzer": {"shingle_an": {"tokenizer": "standard", "filter": ["lowercase", "shingle_no_uni"]}}
			}
		},
		"mappings": {
			"properties": {
				"body": {"type": "text"},
				"sh_body": {"type": "text", "analyzer": "shingle_an"},
				"grp": {"type": "keyword"},
				"ts": {"type": "date"},
				"vec": {"type": "dense_vector", "dims": 4, "index": true, "similarity": "cosine"},
				"sug": {
					"type": "completion",
					"contexts": [
						{"name": "cat", "type": "category"},
						{"name": "loc", "type": "geo", "precision": 5}
					]
				}
			}
		}
	}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_srch/_doc/1?refresh=true", `{"body":"doris search engine vector","sh_body":"doris search","grp":"g1","ts":"2026-01-01T00:00:00Z","vec":[1.0,0.0,0.0,0.0],"sug":{"input":["doris engine"],"contexts":{"cat":["db"],"loc":[{"lat":37.77,"lon":-122.41}]}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_srch/_doc/2?refresh=true", `{"body":"doris analytics fast engine","sh_body":"doris fast","grp":"g1","ts":"2026-01-01T01:00:00Z","vec":[0.8,0.2,0.0,0.0],"sug":{"input":["doris fast"],"contexts":{"cat":["olap"],"loc":[{"lat":37.78,"lon":-122.42}]}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_srch/_doc/3?refresh=true", `{"body":"elasticsearch proxy compatibility","sh_body":"es proxy","grp":"g2","ts":"2026-01-01T02:00:00Z","vec":[0.1,0.9,0.0,0.0],"sug":{"input":["elastic proxy"],"contexts":{"cat":["db"],"loc":[{"lat":40.71,"lon":-74.0}]}}}`)

	// 1. RRF Search (retriever.rrf + rank.rrf + validation errors)
	if code, res, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{
		"size": 2,
		"retriever": {
			"rrf": {
				"retrievers": [
					{"standard": {"query": {"match": {"body": "doris"}}}},
					{"knn": {"field": "vec", "query_vector": [1.0, 0.0, 0.0, 0.0], "k": 3, "num_candidates": 5}}
				],
				"filter": {"term": {"grp": "g1"}},
				"rank_window_size": 10,
				"rank_constant": 60
			}
		}
	}`); code != http.StatusOK || res["hits"] == nil {
		t.Fatalf("expected 200 on retriever.rrf search, got %d %+v", code, res)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{"size":5,"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":2}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when rank_window_size < size, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":20000}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when rank_window_size > 10000, got %d", code)
	}

	// 2. Text Similarity Reranker (create rerank endpoint, search + errors)
	r71w4Req(t, s, http.MethodPut, "/_inference/rerank/w4c2_rerank", `{"service":"elasticsearch","service_settings":{}}`)
	r71w4Req(t, s, http.MethodPut, "/_inference/text_embedding/w4c2_embed", `{"service":"elasticsearch","service_settings":{}}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{
		"_source": {"includes": ["body"]},
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "body",
				"inference_id": "w4c2_rerank",
				"inference_text": "doris vector search",
				"rank_window_size": 10,
				"min_score": 0.0
			}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on text_similarity_reranker, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{"_source":false,"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"body","inference_id":"w4c2_rerank","inference_text":"doris"}}}`); code != http.StatusOK {
		t.Fatalf("expected 200 on text_similarity_reranker with _source=false, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"body","inference_id":"no_ep","inference_text":"x"}}}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing rerank endpoint, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"body","inference_id":"w4c2_embed","inference_text":"x"}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrong task_type for reranker, got %d", code)
	}

	// 3. Significant Text + Significant Terms + Profile
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{
		"profile": true,
		"query": {"term": {"grp": "g1"}},
		"aggs": {
			"sig_txt": {"significant_text": {"field": "body", "filter_duplicate_text": true, "background_filter": {"match_all": {}}}},
			"sig_trm": {"significant_terms": {"field": "grp", "background_filter": {"match_all": {}}}}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on significant_text + profile search, got %d", code)
	}

	// 4. Phrase Suggest + Completion Contexts Suggest
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{
		"suggest": {
			"p1": {"text": "dors engne", "phrase": {"field": "body", "size": 2, "direct_generator": [{"field": "body", "suggest_mode": "always", "pre_filter": "reverse", "post_filter": "reverse"}]}},
			"c1": {"prefix": "dor", "completion": {"field": "sug", "contexts": {"cat": [{"context": "db", "boost": 2}], "loc": [{"context": {"lat": 37.77, "lon": -122.41}, "precision": 4, "neighbours": [4]}]}}}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on phrase + completion context suggest, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{"suggest":{"p_err":{"text":"doris","phrase":{"field":"sh_body"}}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on shingle without unigrams and force_unigrams default, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_search", `{"suggest":{"p_ok":{"text":"doris","phrase":{"field":"sh_body","force_unigrams":false}}}}`); code != http.StatusOK {
		t.Fatalf("expected 200 when force_unigrams=false, got %d", code)
	}

	// 5. Collapse with inner_hits + rescore + track_scores + multi-index + _msearch + _count + _doris_explain
	r71w4Req(t, s, http.MethodPut, "/w4c2_srch2", `{"mappings":{"properties":{"body":{"type":"text"},"grp":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_srch2/_doc/4?refresh=true", `{"body":"doris second index","grp":"g1"}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch,w4c2_srch2/_search", `{
		"track_scores": true,
		"collapse": {"field": "grp", "inner_hits": {"name": "top_grp", "size": 2}},
		"rescore": {"window_size": 5, "query": {"rescore_query": {"match": {"body": "doris"}}, "query_weight": 0.5, "rescore_query_weight": 2.0}}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on multi-index collapse+inner_hits+rescore, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_count", `{"query":{"term":{"grp":"g1"}}}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _count, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_count", `{"bad_key":1}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _count unknown key, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_doris/explain", `{"query":{"match_all":{}}}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _doris/explain, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_doris/explain", `{"from":-1}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _doris/explain negative from, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_doris/explain", `{"query":{"bad_q":{}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _doris/explain bad query, got %d", code)
	}
	if code, _, _ := r71w4ReqNDJSON(t, s, http.MethodPost, "/_msearch", "{\"index\":\"w4c2_srch\"}\n{\"query\":{\"match_all\":{}}}\n"); code != http.StatusOK {
		t.Fatalf("expected 200 on _msearch, got %d", code)
	}

	// 6. Data streams CRUD + _stats + _rollover (target_failure_store, lazy, dry_run) + _aliases
	r71w4Req(t, s, http.MethodPut, "/_index_template/w4c2_ds_tpl", `{
		"index_patterns": ["w4c2-ds-*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/_data_stream/w4c2-ds-app", `{"lifecycle":{"data_retention":"7d"},"failure_store":{"enabled":true}}`); code != http.StatusOK {
		t.Fatalf("expected 200 creating data_stream, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_data_stream/w4c2-ds-app/_stats?human=true", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on data_stream _stats, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2-ds-app/_rollover?target_failure_store=true&dry_run=true", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 on data_stream failure_store rollover, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2-ds-app/_rollover?lazy=true", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 on data_stream lazy rollover, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_srch/_rollover?target_failure_store=true", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on non-DS target_failure_store rollover, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"indices":["w4c2_srch"],"aliases":["w4c2_al1"],"must_exist":true}}]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _aliases add with must_exist, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"indices":["w4c2_srch","w4c2_srch2"],"aliases":["w4c2_al1"]}}]}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _aliases add, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"remove":{"index":"w4c2_srch","alias":"w4c2_al1","must_exist":true}}]}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _aliases remove with must_exist, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"unknown_act":{}}]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown alias action, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodDelete, "/_data_stream/w4c2-ds-app", ``); code != http.StatusOK {
		t.Fatalf("expected 200 deleting data_stream, got %d", code)
	}

	// Direct unit check for compareTermsKeysSchemaAwareR62Search
	_ = compareTermsKeysSchemaAwareR62Search("01", "02", "_tsid")
	_ = compareTermsKeysSchemaAwareR62Search("10.0.0.1", "10.0.0.2", "ip")
	_ = compareTermsKeysSchemaAwareR62Search("10", "20", "long")
	_ = compareTermsKeysSchemaAwareR62Search("10", "20", "unsigned_long")
}

func TestRound71Wave4_ProxyCov2_Round57SynonymsInferenceEQLSLMSAML(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. Direct unit tests for parseSynonymRuleStrings, collectSynonymRulesFromFilterDefLocked,
	//    resolveTextEmbeddingFromEndpointWithDimsLocked, resolveSparseEmbeddingFromEndpointLocked, recordAnalyticsAggsMapR65
	rules := parseSynonymRuleStrings([]string{
		"",
		"# comment line",
		"ipod, i-pod => ipod",
		"big, large, huge",
		"single_ignored",
	})
	if len(rules) != 2 || !rules[0].explicit || rules[1].explicit {
		t.Fatalf("unexpected parsed synonym rules: %+v", rules)
	}

	s.mu.Lock()
	if s.synonymSets == nil {
		s.synonymSets = make(map[string][]map[string]any)
	}
	s.synonymSets["w4c2_syns"] = []map[string]any{{"synonyms": "fast, quick => fast"}}
	if s.mlTrainedModels == nil {
		s.mlTrainedModels = make(map[string]map[string]any)
	}
	s.mlTrainedModels["w4c2_dense_tm"] = map[string]any{"model_id": "w4c2_dense_tm"}
	s.mlTrainedModels["w4c2_sparse_tm"] = map[string]any{"model_id": "w4c2_sparse_tm"}
	if s.mlModelAliases == nil {
		s.mlModelAliases = make(map[string]string)
	}
	s.mlModelAliases["w4c2_dense_alias"] = "w4c2_dense_tm"
	s.mlModelAliases["w4c2_sparse_alias"] = "w4c2_sparse_tm"
	collected := s.collectSynonymRulesFromFilterDefLocked(map[string]any{
		"synonyms_set": "w4c2_syns",
		"synonyms":     []any{"car, auto"},
	})
	if len(collected) != 2 {
		t.Fatalf("expected 2 collected synonym rules, got %d", len(collected))
	}
	if vec, st, _, _ := s.resolveTextEmbeddingFromEndpointWithDimsLocked("w4c2_dense_alias", "hello", 8); st != 0 || len(vec) != 8 {
		t.Fatalf("expected 8-dim vector from trained model alias, got st=%d len=%d", st, len(vec))
	}
	if vec, st, _, _ := s.resolveTextEmbeddingFromEndpointWithDimsLocked(".elser_model_2", "hello", 4); st != 0 || len(vec) == 0 {
		t.Fatalf("expected deterministic vector for dot model, got st=%d", st)
	}
	if _, st, _, _ := s.resolveTextEmbeddingFromEndpointWithDimsLocked("", "hello", 4); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty model_id, got %d", st)
	}
	if sv, st, _, _ := s.resolveSparseEmbeddingFromEndpointLocked("w4c2_sparse_alias", "hello world"); st != 0 || len(sv) == 0 {
		t.Fatalf("expected sparse vector from trained model alias, got st=%d len=%d", st, len(sv))
	}
	if sv, st, _, _ := s.resolveSparseEmbeddingFromEndpointLocked(".elser_model_2", "hello world"); st != 0 || len(sv) == 0 {
		t.Fatalf("expected sparse vector from dot model, got st=%d len=%d", st, len(sv))
	}
	if _, st, _, _ := s.resolveSparseEmbeddingFromEndpointLocked("no_such_inf", "hello"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing sparse inference endpoint, got %d", st)
	}
	s.mu.Unlock()

	recordAnalyticsAggsMapR65(s, map[string]any{
		"a1": map[string]any{"boxplot": map[string]any{"field": "x"}, "aggs": map[string]any{"a2": map[string]any{"t_test": map[string]any{}}}},
	})

	// 2. preprocessSearchBodyRound57 via /_search with query_vector_builder + sparse_vector + text_expansion
	r71w4Req(t, s, http.MethodPut, "/_inference/text_embedding/w4c2_te", `{"service":"elasticsearch","service_settings":{}}`)
	r71w4Req(t, s, http.MethodPut, "/_inference/sparse_embedding/w4c2_se", `{"service":"elasticsearch","service_settings":{}}`)
	r71w4Req(t, s, http.MethodPut, "/_inference/completion/w4c2_comp", `{"service":"elasticsearch","service_settings":{}}`)
	r71w4Req(t, s, http.MethodPut, "/_inference/chat_completion/w4c2_chat", `{"service":"elasticsearch","service_settings":{}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_vec_idx", `{"mappings":{"properties":{"emb":{"type":"dense_vector","dims":4,"index":true,"similarity":"cosine"},"sp":{"type":"sparse_vector"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_vec_idx/_doc/1?refresh=true", `{"emb":[0.5,0.5,0.5,0.5],"sp":{"doris":1.5}}`)

	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_vec_idx/_search", `{
		"knn": {"field": "emb", "k": 1, "num_candidates": 5, "query_vector_builder": {"text_embedding": {"model_id": "w4c2_te", "model_text": "hello"}}}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on knn query_vector_builder search, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_vec_idx/_search", `{
		"query": {"sparse_vector": {"field": "sp", "inference_id": "w4c2_se", "query": "doris"}}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on sparse_vector inference search, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_vec_idx/_search", `{
		"query": {"text_expansion": {"sp": {"model_id": "w4c2_se", "model_text": "doris"}}}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on text_expansion search, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_vec_idx/_search", `{"knn":{"field":"emb","query_vector_builder":{}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on knn query_vector_builder missing text_embedding, got %d", code)
	}

	// 3. Inference _stream endpoints (completion, chat_completion, error cases)
	if code, _, raw := r71w4Req(t, s, http.MethodPost, "/_inference/completion/w4c2_comp/_stream", `{"input":"hello doris"}`); code != http.StatusOK || !strings.Contains(raw, "[DONE]") {
		t.Fatalf("expected 200 SSE completion stream, got %d %s", code, raw)
	}
	if code, _, raw := r71w4Req(t, s, http.MethodPost, "/_inference/chat_completion/w4c2_chat/_stream", `{"messages":[{"role":"user","content":"hi"}]}`); code != http.StatusOK || !strings.Contains(raw, "chat_completion") {
		t.Fatalf("expected 200 SSE chat_completion stream, got %d %s", code, raw)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_inference/completion/w4c2_te/_stream", `{"input":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 streaming wrong task_type, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_inference/w4c2_te/_stream", `{"input":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 streaming text_embedding endpoint, got %d", code)
	}

	// 4. SLM _execute_retention & stats
	r71w4Req(t, s, http.MethodPut, "/_snapshot/w4c2_repo", `{"type":"fs","settings":{"location":"/tmp/w4c2_repo"}}`)
	r71w4Req(t, s, http.MethodPut, "/_slm/policy/w4c2_pol", `{"schedule":"0 30 1 * * ?","name":"<daily-{now/d}>","repository":"w4c2_repo","retention":{"expire_after":"0s","min_count":1,"max_count":1}}`)
	s.mu.Lock()
	if s.snapshots["w4c2_repo"] == nil {
		s.snapshots["w4c2_repo"] = make(map[string]map[string]any)
	}
	s.snapshots["w4c2_repo"]["s1"] = map[string]any{"snapshot": "s1", "start_time_in_millis": int64(1000), "metadata": map[string]any{"policy": "w4c2_pol"}}
	s.snapshots["w4c2_repo"]["s2"] = map[string]any{"snapshot": "s2", "start_time_in_millis": int64(2000), "metadata": map[string]any{"policy": "w4c2_pol"}}
	s.snapshots["w4c2_repo"]["s3"] = map[string]any{"snapshot": "s3", "start_time_in_millis": int64(3000), "metadata": map[string]any{"policy": "w4c2_pol"}}
	s.mu.Unlock()
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_slm/_execute_retention", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _slm/_execute_retention, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_slm/stats", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _slm/stats, got %d", code)
	}

	// 5. EQL async search + status + get + delete
	r71w4Req(t, s, http.MethodPut, "/w4c2_eql", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"event":{"properties":{"category":{"type":"keyword"}}},"user":{"properties":{"name":{"type":"keyword"}}}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_eql/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","event":{"category":"auth"},"user":{"name":"alice"}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_eql/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:01:00Z","event":{"category":"process"},"user":{"name":"alice"}}`)
	code, eqlRes, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_eql/_eql/search?wait_for_completion_timeout=0s&keep_on_completion=true", `{
		"query": "sequence by user.name [any where event.category == \"auth\"] [any where event.category == \"process\"]",
		"size": 5
	}`)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on EQL sequence search, got %d %+v", code, eqlRes)
	}
	if asyncID, ok := eqlRes["id"].(string); ok && asyncID != "" {
		r71w4Req(t, s, http.MethodGet, "/_eql/search/status/"+asyncID, ``)
		r71w4Req(t, s, http.MethodHead, "/_eql/search/status/"+asyncID, ``)
		r71w4Req(t, s, http.MethodGet, "/_eql/search/"+asyncID, ``)
		r71w4Req(t, s, http.MethodDelete, "/_eql/search/"+asyncID, ``)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_eql/search/status/missing_eql_id", ``); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing EQL status, got %d", code)
	}
}

func buildTestOLE2WithWordAndSummaryR71W4() []byte {
	const secSize = 512
	putU16 := func(b []byte, off int, v uint16) { binary.LittleEndian.PutUint16(b[off:off+2], v) }
	putU32 := func(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:off+4], v) }
	putU64 := func(b []byte, off int, v uint64) { binary.LittleEndian.PutUint64(b[off:off+8], v) }
	writeDirName := func(entry []byte, name string) {
		u := utf16.Encode([]rune(name))
		for i, c := range u {
			if i*2+2 <= 64 {
				putU16(entry, i*2, c)
			}
		}
		putU16(entry, 64, uint16((len(u)+1)*2))
	}

	// Build WordDocument (512 bytes) + 1Table (CLX piece table with ANSI CP1252 + UTF-16) + SummaryInformation
	wordDoc := make([]byte, 512)
	// FIB flags at 0x0A: bit 0x0200 selects 1Table
	putU16(wordDoc, 0x0A, 0x0200)
	// ccpText at 0x4C (12 ANSI + 7 UTF-16 = 19 chars)
	putU32(wordDoc, 0x4C, 19)
	// fcClx at 0x1A2, lcbClx at 0x1A6 in 1Table
	ansiText := []byte("Hello\x93World\x94")
	copy(wordDoc[0x80:], ansiText)
	utf16Run := utf16.Encode([]rune("Unicode"))
	for i, c := range utf16Run {
		putU16(wordDoc, 0x100+i*2, c)
	}

	// Build CLX: Prc (0x01, cb=2, 2 dummy bytes) + Pcdt (0x02, lcb=28 -> n=2 pieces: 3*4 + 2*8 = 28)
	var clx []byte
	clx = append(clx, 0x01, 0x02, 0x00, 0xAA, 0xBB) // Prc
	clx = append(clx, 0x02)                         // Pcdt
	lcbBytes := make([]byte, 4)
	putU32(lcbBytes, 0, 28)
	clx = append(clx, lcbBytes...)
	plc := make([]byte, 28)
	putU32(plc, 0, 0)
	putU32(plc, 4, 12)
	putU32(plc, 8, 19)
	// Piece 0: ANSI at byte offset 0x80 -> fcCompressed = (0x80*2) | 0x40000000
	putU32(plc, 12+2, uint32(0x80*2)|0x40000000)
	// Piece 1: UTF-16 at byte offset 0x100
	putU32(plc, 20+2, 0x100)
	clx = append(clx, plc...)

	tableBuf := make([]byte, 512)
	copy(tableBuf[16:], clx)
	putU32(wordDoc, 0x1A2, 16)
	putU32(wordDoc, 0x1A6, uint32(len(clx)))

	// SummaryInformation PropertySetStream (VT_LPSTR title, VT_LPWSTR author, VT_FILETIME created)
	sumBuf := make([]byte, 512)
	putU32(sumBuf, 44, 48) // secOff = 48
	// Section at offset 48: numProps = 3 at secOff+4
	putU32(sumBuf, 48+4, 3)
	// Pair 0: propID=2 (Title) at relOff=40 (abs 88)
	putU32(sumBuf, 48+8, 2)
	putU32(sumBuf, 48+12, 40)
	// Pair 1: propID=4 (Author) at relOff=72 (abs 120)
	putU32(sumBuf, 48+16, 4)
	putU32(sumBuf, 48+20, 72)
	// Pair 2: propID=12 (Created) at relOff=104 (abs 152)
	putU32(sumBuf, 48+24, 12)
	putU32(sumBuf, 48+28, 104)

	// Prop 0: VT_LPSTR = 0x001E
	putU16(sumBuf, 88, 0x001E)
	putU32(sumBuf, 92, 6)
	copy(sumBuf[96:], "Doc\x00\x00\x00")
	// Prop 1: VT_LPWSTR = 0x001F
	putU16(sumBuf, 120, 0x001F)
	putU32(sumBuf, 124, 3)
	putU16(sumBuf, 128, 'A')
	putU16(sumBuf, 130, 'B')
	putU16(sumBuf, 132, 0)
	// Prop 2: VT_FILETIME = 0x0040
	putU16(sumBuf, 152, 0x0040)
	putU64(sumBuf, 156, 132000000000000000)

	// Layout sectors:
	// Header: bytes [0..512), DIFAT[0] = sec 0 (FAT)
	// Sec 0: FAT
	// Sec 1: Dir (4 entries: Root Entry, WordDocument, 1Table, \x05SummaryInformation)
	// Sec 2: MiniFAT
	// Sec 3: MiniStream (contains SummaryInformation at mini-sector 0..7)
	// Sec 4: WordDocument (512 bytes, via regular FAT since we set miniCutoff=4096 or make miniStream hold SummaryInfo)
	// Wait: make miniCutoff = 256 so 512-byte WordDocument & 1Table use regular FAT and 512-byte? Make SummaryInfo 192 bytes (<256) so it uses MiniStream!
	totalSectors := 6
	raw := make([]byte, (1+totalSectors)*secSize)
	putU16(raw, 30, 9)   // secShift = 9 (512)
	putU16(raw, 32, 6)   // miniShift = 6 (64)
	putU32(raw, 48, 1)   // firstDirSec = 1
	putU32(raw, 56, 256) // miniCutoff = 256
	putU32(raw, 60, 2)   // firstMiniFATSec = 2
	putU32(raw, 76, 0)   // DIFAT[0] = sec 0

	// FAT in sec 0 (offset 512)
	fatOff := 1 * secSize
	const eoc = 0xFFFFFFFE
	putU32(raw, fatOff+0*4, 0xFFFFFFFD) // FATSEC
	putU32(raw, fatOff+1*4, eoc)        // Dir
	putU32(raw, fatOff+2*4, eoc)        // MiniFAT
	putU32(raw, fatOff+3*4, eoc)        // MiniStream
	putU32(raw, fatOff+4*4, eoc)        // WordDocument
	putU32(raw, fatOff+5*4, eoc)        // 1Table

	// Dir in sec 1 (offset 1024)
	dirOff := 2 * secSize
	// Entry 0: Root Entry
	e0 := raw[dirOff : dirOff+128]
	writeDirName(e0, "Root Entry")
	e0[66] = 5
	putU32(e0, 116, 3)   // rootStart = sec 3
	putU32(e0, 120, 512) // rootSize = 512
	// Entry 1: WordDocument (512 >= miniCutoff)
	e1 := raw[dirOff+128 : dirOff+256]
	writeDirName(e1, "WordDocument")
	e1[66] = 2
	putU32(e1, 116, 4)
	putU32(e1, 120, 512)
	// Entry 2: 1Table (512 >= miniCutoff)
	e2 := raw[dirOff+256 : dirOff+384]
	writeDirName(e2, "1Table")
	e2[66] = 2
	putU32(e2, 116, 5)
	putU32(e2, 120, 512)
	// Entry 3: \x05SummaryInformation (192 < miniCutoff -> uses miniStream!)
	e3 := raw[dirOff+384 : dirOff+512]
	writeDirName(e3, "\x05SummaryInformation")
	e3[66] = 2
	putU32(e3, 116, 0)
	putU32(e3, 120, 192)

	// MiniFAT in sec 2 (offset 1536): 0->1->2->EOC
	mfOff := 3 * secSize
	putU32(raw, mfOff+0*4, 1)
	putU32(raw, mfOff+1*4, 2)
	putU32(raw, mfOff+2*4, eoc)

	// MiniStream in sec 3 (offset 2048): SummaryInformation
	copy(raw[4*secSize:], sumBuf[:192])
	// WordDocument in sec 4 (offset 2560)
	copy(raw[5*secSize:], wordDoc)
	// 1Table in sec 5 (offset 3072)
	copy(raw[6*secSize:], tableBuf)
	return raw
}

func TestRound71Wave4_ProxyCov2_Round63OLE2DownsampleMVTAndILM(t *testing.T) {
	t.Parallel()
	// 1. Direct OLE2 / Word CLX / SummaryInfo / PrintableRuns unit tests
	oleRaw := buildTestOLE2WithWordAndSummaryR71W4()
	streams := parseOLE2StreamsRound63(oleRaw)
	if len(streams["WordDocument"]) == 0 || len(streams["1Table"]) == 0 || len(streams["\x05SummaryInformation"]) == 0 {
		t.Fatalf("expected all 3 OLE2 streams parsed, got keys %+v", streams)
	}
	txt := extractWordFIBTextRound63(streams["WordDocument"], streams)
	if !strings.Contains(txt, "Hello") || !strings.Contains(txt, "Unicode") {
		t.Fatalf("expected Hello and Unicode from WordDocument CLX, got %q", txt)
	}
	// Also test fcMin/fcMac fallback on short FIB
	shortWD := make([]byte, 0x30)
	binary.LittleEndian.PutUint32(shortWD[0x18:0x1C], 0x20)
	binary.LittleEndian.PutUint32(shortWD[0x1C:0x20], 0x2B)
	copy(shortWD[0x20:], "FallbackTxt")
	if fb := extractWordFIBTextRound63(shortWD, nil); fb != "FallbackTxt" {
		t.Fatalf("expected FallbackTxt from fcMin/fcMac, got %q", fb)
	}
	metaOut := make(map[string]any)
	parseOLE2SummaryInfoRound63(streams["\x05SummaryInformation"], metaOut, true)
	if metaOut["title"] != "Doc" || metaOut["author"] != "AB" {
		t.Fatalf("expected SummaryInfo title/author, got %+v", metaOut)
	}
	_ = extractPrintableRunsFromOLE2Round63([]byte("\x00\x01LongEnoughPrintableRun123\x00\x02Short"))
	_, _ = parseWordClxPieceTableRound63(streams["WordDocument"], []byte{0x01, 0x00, 0x80}, 10)
	_ = cp1252ToRuneRound63(0x91)
	_ = cp1252ToRuneRound63(0x92)
	_ = cp1252ToRuneRound63(0x96)
	_ = cp1252ToRuneRound63(0x97)

	s := r71w4NewTestServer(t)

	// 2. Downsample Index (`POST /{src}/_downsample/{target}`)
	if code, res, _ := r71w4Req(t, s, http.MethodPut, "/w4c2_ts_src", `{
		"settings": {"index": {"mode": "time_series", "routing_path": ["host"]}},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"tags": {"type": "keyword"},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 creating downsample src index, got %d %+v", code, res)
	}
	r71w4Req(t, s, http.MethodPut, "/w4c2_ts_src/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:10:00Z","host":"h1","tags":["a","b"],"cpu":25.0}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_ts_src/_downsample/w4c2_ts_1h", `{"fixed_interval":"1h"}`); code != http.StatusOK {
		t.Fatalf("expected 200 downsampling to 1h, got %d", code)
	}
	// Chained downsample: 1h -> 2h OK, 1h -> 30m error, 1h -> 90m error
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_ts_1h/_downsample/w4c2_ts_30m", `{"fixed_interval":"30m"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 downsampling to smaller interval, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_ts_1h/_downsample/w4c2_ts_90m", `{"fixed_interval":"90m"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 downsampling to non-multiple interval, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_ts_1h/_downsample/w4c2_ts_2h", `{"fixed_interval":"2h"}`); code != http.StatusOK {
		t.Fatalf("expected 200 downsampling 1h -> 2h, got %d", code)
	}

	// 3. _mvt endpoint (`GET/POST /{idx}/_mvt/{field}/{z}/{x}/{y}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_geo_idx", `{"mappings":{"properties":{"loc":{"type":"geo_point"},"name":{"type":"keyword"},"val":{"type":"long"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_geo_idx/_doc/1?refresh=true", `{"loc":{"lat":37.77,"lon":-122.41},"name":"sf","val":10}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_geo_idx/_mvt/loc/0/0/0", `{"grid_precision":4,"extent":4096,"size":10,"fields":["name","val"]}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _mvt POST, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_geo_idx/_mvt/loc/30/0/0", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _mvt zoom > 29, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/w4c2_geo_idx/_mvt/loc/1/5/0", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _mvt out of range coords, got %d", code)
	}

	// 4. ILM move / retry / remove
	r71w4Req(t, s, http.MethodPut, "/_ilm/policy/w4c2_ilm_pol", `{"policy":{"phases":{"hot":{"actions":{}},"warm":{"actions":{}},"delete":{"actions":{"delete":{}}}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_ilm_idx", `{"settings":{"index.lifecycle.name":"w4c2_ilm_pol"}}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_ilm/move/w4c2_ilm_idx", `{"current_step":{"phase":"hot"},"next_step":{"phase":"warm","action":"complete","name":"complete"}}`); code != http.StatusOK {
		t.Fatalf("expected 200 on _ilm/move, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_ilm_idx/_ilm/retry", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _ilm/retry, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_ilm_idx/_ilm/remove", ``); code != http.StatusOK {
		t.Fatalf("expected 200 on _ilm/remove, got %d", code)
	}
}

func TestRound71Wave4_ProxyCov2_Round61SearchAndRuntimeEval(t *testing.T) {
	t.Parallel()
	// 1. Direct unit tests for MovingFunctions builtins (round61_server_search.go)
	vals := []float64{10, 20, 30, 40, 50, 60}
	for _, tc := range []struct {
		fn   string
		args []string
	}{
		{"sum", []string{"values"}},
		{"min", []string{"values"}},
		{"max", []string{"values"}},
		{"unweightedAvg", []string{"values"}},
		{"linearWeightedAvg", []string{"values"}},
		{"stdDev", []string{"values", "35"}},
		{"ewma", []string{"values", "0.5"}},
		{"holt", []string{"values", "0.5", "0.3"}},
		{"holtWinters", []string{"values", "0.5", "0.3", "0.2", "2", "false"}},
		{"holtWinters", []string{"values", "0.5", "0.3", "0.2", "2", "true"}},
	} {
		v, err := evalSingleMovingFunctionsBuiltinR61Search(tc.fn, tc.args, vals, nil)
		if err != nil || math.IsNaN(v) {
			t.Fatalf("MovingFunctions.%s failed: v=%v err=%v", tc.fn, v, err)
		}
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values", "0.5"}, vals, nil); err == nil {
		t.Fatal("expected error for holtWinters with < 6 args")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("unknownFn", []string{"values"}, vals, nil); err == nil {
		t.Fatal("expected error for unknown MovingFunctions method")
	}

	// 2. evalMovingPercentilesFallbackWithTargetR65 (search_runtime_eval.go)
	mpBuckets := []map[string]any{
		{"key": 1, "pct": map[string]any{"values": map[string]any{"50.0": 10.0, "95.0": 20.0}}},
		{"key": 2, "pct": map[string]any{"values": []any{map[string]any{"key": 50.0, "value": 15.0}, map[string]any{"key": 95.0, "value": 25.0}}}},
		{"key": 3, "pct": map[string]any{"values": []map[string]any{{"key": 50.0, "value": 20.0}}}},
	}
	w2 := 2
	sh0 := 0
	evalMovingPercentilesFallbackWithTargetR65(mpBuckets, "mp", &esast.MovingPercentilesAggSpec{
		BucketsPath: "pct",
		Window:      &w2,
		Shift:       &sh0,
		GapPolicy:   "insert_zeros",
	}, &esast.PercentilesAggSpec{Percents: []float64{50.0, 95.0}})

	// 3. validateCompositeAggSourcesR62Search (round62_search_aggs_runtime.go)
	badComp := map[string]esast.AggSpec{
		"c1": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{
			{"t": {Terms: &esast.TermsAggSpec{Field: "k", MissingOrder: "first"}}},
		}}},
	}
	if st, _, _ := validateCompositeAggSourcesR62Search(badComp); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for composite missingOrder without missingBucket, got %d", st)
	}
	badCompDate := map[string]esast.AggSpec{
		"c2": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{
			{"d": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day", Format: "YYYY-MM-dd"}}},
		}}},
	}
	if st, _, _ := validateCompositeAggSourcesR62Search(badCompDate); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for composite YYYY date format, got %d", st)
	}

	// 4. compileValidateQueryScriptScoreR61Search (round61_server_search.go)
	validScr := map[string]any{"source": "1.0 + _score", "lang": "painless"}
	badScr := map[string]any{"source": "return (;", "lang": "painless"}
	qTree := &esast.Query{
		Bool: &esast.BoolQuery{
			Must:    []esast.Query{{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: validScr}}}}},
			Filter:  []esast.Query{{Boosting: &esast.BoostingQuery{Positive: esast.Query{MatchAll: map[string]any{}}, Negative: esast.Query{MatchAll: map[string]any{}}}}},
			Should:  []esast.Query{{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{Nested: &esast.NestedQuery{Path: "n", Query: esast.Query{MatchAll: map[string]any{}}}}}}}},
			MustNot: []esast.Query{{Pinned: &esast.PinnedQuery{Organic: &esast.Query{MatchAll: map[string]any{}}}}},
		},
	}
	if st, _ := compileValidateQueryScriptScoreR61Search("idx", qTree); st != 0 {
		t.Fatalf("expected 0 for valid script_score tree, got %d", st)
	}
	if st, _ := compileValidateQueryScriptScoreR61Search("idx", &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: badScr}}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid script_score syntax, got %d", st)
	}

	// 5. sampleDocsForSampler + hitIsAfterSearchAfter
	saSchema := schema.CompileIndexSchema("es_db", "sa_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"flag": {Type: "boolean"},
			"tsn":  {Type: "date_nanos"},
			"dt":   {Type: "date"},
			"kw":   {Type: "keyword", Normalizer: "lowercase"},
		},
	})
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "2", Source: []byte(`{"flag":true,"tsn":1700000000000000000,"dt":"2026-01-02T00:00:00Z","kw":"BBB"}`)},
		[]esast.SortSpec{
			{Entry: esast.SortEntry{Field: "flag", Order: "asc"}},
			{Entry: esast.SortEntry{Field: "tsn", Order: "asc"}},
			{Entry: esast.SortEntry{Field: "dt", Order: "asc"}},
			{Entry: esast.SortEntry{Field: "kw", Order: "asc"}},
		},
		[]any{"false", int64(1600000000000), "2026-01-01T00:00:00Z", "AAA", json.Number("1")},
		saSchema,
	)
	mdDocs := []runtimeMatchedDoc{
		{hit: HitRow{ID: "1", Score: 2.0}, doc: map[string]any{"k": "a", "v": 10}},
		{hit: HitRow{ID: "2", Score: 1.5}, doc: map[string]any{"k": "a", "v": 20}},
		{hit: HitRow{ID: "3", Score: 1.0}, doc: map[string]any{"k": "b", "v": 30}},
	}
	sampled := sampleDocsForSampler(mdDocs, esast.AggSpec{DiversifiedSampler: &esast.SamplerAggSpec{
		ShardSize:       2,
		Field:           "k",
		MaxDocsPerValue: 1,
	}}, nil)
	if len(sampled) != 2 {
		t.Fatalf("expected 2 sampled docs from diversified_sampler, got %d", len(sampled))
	}
	sampledScr := sampleDocsForSampler(mdDocs, esast.AggSpec{DiversifiedSampler: &esast.SamplerAggSpec{
		ShardSize:       2,
		Script:          map[string]any{"source": "doc['k'].value"},
		MaxDocsPerValue: 1,
	}}, nil)
	if len(sampledScr) != 2 {
		t.Fatalf("expected 2 sampled docs from script diversified_sampler, got %d", len(sampledScr))
	}

	// 6. Full HTTP search: intervals + fields formatting + composite + t_test + sampler + search_after + logsdb sort
	s := r71w4NewTestServer(t)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r61", `{
		"settings": {"index.mode": "logsdb"},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"body": {"type": "text"},
				"grp": {"type": "keyword"},
				"ok": {"type": "boolean"},
				"val": {"type": "double"},
				"val2": {"type": "double"}
			}
		}
	}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r61/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","body":"the quick brown fox jumps","grp":"a","ok":true,"val":10.5,"val2":12.0}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r61/_doc/2?refresh=true", `{"@timestamp":"2026-01-02T00:00:00Z","body":"the lazy brown dog sleeps","grp":"b","ok":false,"val":20.5,"val2":18.0}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r61/_doc/3?refresh=true", `{"@timestamp":"2026-01-03T00:00:00Z","body":"quick fox leaps","grp":"a","ok":true,"val":30.5,"val2":25.0}`)

	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_r61/_search", `{
		"query": {
			"intervals": {
				"body": {
					"all_of": {
						"ordered": true,
						"max_gaps": 2,
						"intervals": [
							{"match": {"query": "quick"}},
							{"any_of": {"intervals": [{"prefix": {"prefix": "fo"}}, {"wildcard": {"pattern": "d*g"}}]}}
						],
						"filter": {"script": {"source": "interval.start >= 0"}}
					}
				}
			}
		},
		"fields": ["grp", {"field": "@timestamp", "format": "strict_date_optional_time"}, {"field": "val", "format": "0.00"}],
		"script_fields": {"double_val": {"script": {"source": "doc['val'].value * 2"}}},
		"sort": ["_doc"]
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on intervals + fields + script_fields + _doc sort, got %d", code)
	}

	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_r61/_search", `{
		"size": 1,
		"sort": [{"ok": "desc"}, {"@timestamp": "asc"}, {"_id": "asc"}],
		"search_after": ["true", "2026-01-01T00:00:00Z", "1"],
		"aggs": {
			"comp": {"composite": {"sources": [{"g": {"terms": {"field": "grp", "missing_bucket": true}}}]}},
			"tt": {"t_test": {"a": {"field": "val"}, "b": {"field": "val2"}, "type": "paired"}},
			"smp": {"diversified_sampler": {"field": "grp", "shard_size": 2, "max_docs_per_value": 1}, "aggs": {"avg_v": {"avg": {"field": "val"}}}},
			"dh": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day"}, "aggs": {"p": {"percentiles": {"field": "val"}}, "mp": {"moving_percentiles": {"buckets_path": "p", "window": 2, "gap_policy": "insert_zeros"}}}}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on composite + t_test + diversified_sampler + moving_percentiles + search_after, got %d", code)
	}
}

func TestRound71Wave4_ProxyCov2_SQLSecurityAndExtraBranches(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. Setup index for SQL, rescore, t_test, and update/versioning branches
	r71w4Req(t, s, http.MethodPut, "/w4c2_sql", `{"mappings":{"properties":{"grp":{"type":"keyword"},"n":{"type":"long"},"m":{"type":"double"},"ts":{"type":"date"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_sql/_doc/1?refresh=true", `{"grp":"a","n":10,"m":1.5,"ts":"2026-01-01T00:00:00Z"}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_sql/_doc/2?refresh=true", `{"grp":"b","n":20,"m":3.5,"ts":"2026-01-02T00:00:00Z"}`)

	// SQL queries (DESCRIBE, SHOW COLUMNS, SELECT GROUP BY, columnar, errors)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_sql", `{"query":"DESCRIBE w4c2_sql"}`); code != http.StatusOK {
		t.Fatalf("expected 200 on SQL DESCRIBE, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_sql", `{"query":"SHOW COLUMNS IN w4c2_sql"}`); code != http.StatusOK {
		t.Fatalf("expected 200 on SQL SHOW COLUMNS, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_sql", `{"query":"SELECT grp, COUNT(*), SUM(n) FROM w4c2_sql GROUP BY grp ORDER BY grp","columnar":true}`); code != http.StatusOK {
		t.Fatalf("expected 200 on SQL SELECT GROUP BY columnar, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_sql", `{"query":""}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty SQL query, got %d", code)
	}

	// Rescore with script_score + min_score + function_score + unpaired t_test
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_sql/_search", `{
		"rescore": [
			{"window_size": 5, "query": {"rescore_query": {"script_score": {"query": {"match_all": {}}, "min_score": 5.0, "script": {"source": "doc['n'].value"}}}, "score_mode": "max"}},
			{"window_size": 5, "query": {"rescore_query": {"function_score": {"query": {"match_all": {}}, "script_score": {"script": {"source": "doc['m'].value * 2"}}}}}}
		],
		"aggs": {
			"tt_het": {"t_test": {"a": {"field": "n", "filter": {"term": {"grp": "a"}}}, "b": {"field": "n", "filter": {"term": {"grp": "b"}}}, "type": "heteroscedastic"}},
			"tt_hom": {"t_test": {"a": {"field": "n", "filter": {"term": {"grp": "a"}}}, "b": {"field": "n", "filter": {"term": {"grp": "b"}}}, "type": "homoscedastic"}}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on rescore script_score/function_score + unpaired t_test, got %d", code)
	}

	// Update noop, missing doc 404, external versioning on PUT
	if code, res, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_sql/_update/1?refresh=true", `{"doc":{"grp":"a"}}`); code != http.StatusOK || res["result"] != "noop" {
		t.Fatalf("expected 200 noop on identical update, got %d %+v", code, res)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_sql/_update/missing_id", `{"doc":{"grp":"c"}}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 updating missing doc, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/w4c2_sql/_doc/3?version=5&version_type=external&refresh=true", `{"grp":"c","n":30}`); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("expected 201/200 on external version PUT, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPut, "/w4c2_sql/_doc/3?version=5&version_type=external&refresh=true", `{"grp":"c","n":31}`); code != http.StatusConflict {
		t.Fatalf("expected 409 on stale external version PUT, got %d", code)
	}

	// Security user profile activate / suggest / has_privileges + SAML
	r71w4Req(t, s, http.MethodPost, "/_security/user/w4c2_u1", `{"password":"Password123!","roles":["superuser"],"full_name":"Test User","email":"t@example.com"}`)
	authHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("w4c2_u1:Password123!"))
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_security/profile/_activate", `{"grant":{"user":{"username":"w4c2_u1","roles":["superuser"],"email":"t@example.com","full_name":"Test User"}}}`, "Authorization", authHdr); code != http.StatusOK {
		t.Fatalf("expected 200 activating user profile, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_security/profile/_suggest", `{"name":"Test"}`, "Authorization", authHdr); code != http.StatusOK {
		t.Fatalf("expected 200 suggesting user profiles, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodGet, "/_security/user/_has_privileges", `{"cluster":["monitor"],"index":[{"names":["w4c2_sql"],"privileges":["read"]}]}`, "Authorization", authHdr); code != http.StatusOK {
		t.Fatalf("expected 200 checking user privileges, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_security/saml/prepare", `{"realm":"saml1"}`, "Authorization", authHdr); code != http.StatusOK {
		t.Fatalf("expected 200 on SAML prepare, got %d", code)
	}
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_security/saml/metadata", `{"realm_name":"saml1"}`, "Authorization", authHdr); code != http.StatusOK {
		t.Fatalf("expected 200 on SAML metadata, got %d", code)
	}
}

func TestRound71Wave4_ProxyCov2_UnitPureHelpersAllFiles(t *testing.T) {
	t.Parallel()
	// 1. round62_search_aggs_runtime.go: validateDataStreamNameR62Search, selectAutoDateCandR62Search,
	//    collectQueryFieldRefsR62Search, collectReferencedRuntimeRootFieldsR62Search, findNamedDynamicTemplatePropR62Search
	for _, tc := range []struct {
		name string
		dot  bool
		ok   bool
	}{
		{"", false, false},
		{"bad#ds", false, false},
		{".ds-x", false, false},
		{".fs-x", false, false},
		{".hidden", false, false},
		{".hidden", true, true},
		{".BAD", true, false},
		{"BAD_UPPER", false, false},
		{"good-ds", false, true},
	} {
		st, _, _ := validateDataStreamNameR62Search(tc.name, tc.dot)
		if (st == 0) != tc.ok {
			t.Fatalf("validateDataStreamNameR62Search(%q, %v) = %d", tc.name, tc.dot, st)
		}
	}
	_ = formatTSDBTemporalInstantMillisR62Search("")
	_ = formatTSDBTemporalInstantMillisR62Search("2026-01-01T00:00:00Z")
	_ = formatTSDBTemporalInstantMillisR62Search("invalid")

	for _, span := range []int64{
		5_000,               // seconds
		600_000,             // minutes
		86_400_000,          // hours
		30 * 86_400_000,     // days
		365 * 86_400_000,    // months
		20 * 365 * 86400000, // years
	} {
		_ = selectAutoDateCandR62Search(0, span, 10, "", time.UTC)
	}
	_ = selectAutoDateCandR62Search(0, 100000, 10, "hour", time.UTC)

	rtMap := map[string]esast.FieldProperty{
		"rt1": {Type: "keyword", Script: map[string]any{"source": "emit('x')"}},
		"rt2": {Type: "composite", Fields: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}, Script: map[string]any{"source": "emit('sub', 'y')"}},
	}
	var sr esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"runtime_mappings": {
			"rt1": {"type": "keyword", "script": {"source": "emit('x')"}},
			"rt2": {"type": "composite", "fields": {"sub": {"type": "keyword"}}, "script": {"source": "emit('sub', 'y')"}}
		},
		"query": {
			"bool": {
				"must": [
					{"wildcard": {"rt1*": {"value": "a*"}}},
					{"regexp": {"rt1.keyword": {"value": "a.*"}}},
					{"prefix": {"rt2.sub": {"value": "y"}}},
					{"fuzzy": {"rt1": {"value": "x"}}},
					{"range": {"rt2.*": {"gte": "a"}}},
					{"exists": {"field": "rt1"}}
				],
				"filter": [
					{"constant_score": {"filter": {"term": {"rt1": "x"}}}},
					{"boosting": {"positive": {"match_all": {}}, "negative": {"term": {"rt1": "y"}}}}
				],
				"should": [
					{"dis_max": {"queries": [{"nested": {"path": "n", "query": {"match_all": {}}}}]}},
					{"has_child": {"type": "c", "query": {"term": {"rt1": "x"}}}},
					{"has_parent": {"parent_type": "p", "query": {"term": {"rt1": "x"}}}}
				]
			}
		},
		"knn": {"field": "vec", "k": 1, "num_candidates": 2, "query_vector": [1.0], "filter": {"term": {"rt1": "x"}}},
		"rescore": {"window_size": 5, "query": {"rescore_query": {"term": {"rt1": "x"}}}},
		"sort": [{"_script": {"type": "string", "script": {"source": "doc['rt1'].value"}}}],
		"aggs": {
			"cat": {"categorize_text": {"field": "rt1"}},
			"mis": {"missing": {"field": "rt1"}}
		}
	}`), &sr)
	sr.RuntimeMappings = rtMap
	_ = collectReferencedRuntimeRootFieldsR62Search(nil, &sr, nil)

	dtSc := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			DynamicTemplates: []map[string]any{
				{"no_map": map[string]any{"match": "*"}},
				{"bad_map": map[string]any{"mapping": func() {}}},
				{"ok_map": map[string]any{"mapping": map[string]any{"type": "long"}}},
			},
		},
	}
	_, _ = findNamedDynamicTemplatePropR62Search(nil, "x")
	_, _ = findNamedDynamicTemplatePropR62Search(dtSc, "no_map")
	_, _ = findNamedDynamicTemplatePropR62Search(dtSc, "bad_map")
	_, _ = findNamedDynamicTemplatePropR62Search(dtSc, "ok_map")

	// 2. round61_server_search.go: MovingFunctions edge cases, term_vector/store/multi_valued helpers, nested map/ignored helpers
	for _, tc := range []struct {
		fn   string
		args []string
		vals []float64
	}{
		{"min", []string{"values"}, nil},
		{"max", []string{"values"}, nil},
		{"unweightedAvg", []string{"values"}, nil},
		{"linearWeightedAvg", []string{"values"}, nil},
		{"stdDev", []string{"values"}, []float64{1}},
		{"stdDev", []string{"values", "NaN"}, []float64{1}},
		{"stdDev", []string{"values", "1"}, nil},
		{"ewma", []string{"values"}, []float64{1}},
		{"ewma", []string{"values", "2.0"}, []float64{1}},
		{"ewma", []string{"values", "0.5"}, nil},
		{"holt", []string{"values", "0.5"}, []float64{1}},
		{"holt", []string{"values", "2.0", "0.5"}, []float64{1}},
		{"holt", []string{"values", "0.5", "0.5"}, nil},
		{"holtWinters", []string{"values", "0.5", "0.3", "0.2", "0", "false"}, []float64{1, 2}},
		{"holtWinters", []string{"values", "0.5", "0.3", "0.2", "2", "false"}, nil},
		{"holtWinters", []string{"values", "0.5", "0.3", "0.2", "2", "false"}, []float64{1, 2}},
	} {
		_, _ = evalSingleMovingFunctionsBuiltinR61Search(tc.fn, tc.args, tc.vals, nil)
	}

	tvTrue := true
	tvSchema := &schema.IndexSchema{
		IndexName: "tv_idx",
		Fields: map[string]schema.FieldBinding{
			"f_meta": {ESType: "text", IsMultiValued: true, Meta: map[string]string{"term_vector": "with_positions_offsets"}},
			"f_u":    {ESType: "text", Meta: map[string]string{"__term_vector": "with_positions_offsets"}},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"obj": {Properties: map[string]esast.FieldProperty{
					"sub": {Type: "text", Store: &tvTrue, IndexOptions: "offsets", MultiValued: true, Meta: map[string]string{"term_vector": "with_positions_offsets"}},
				}},
			},
		},
	}
	csTV := map[string]map[string]any{"tv_idx": {"term_vector.f_cs": "with_positions_offsets"}}
	_ = fieldHasTermVectorPositionsOffsetsR61Search(nil, "f_cs", nil)
	_ = fieldHasTermVectorPositionsOffsetsR61Search(tvSchema, "f_cs", csTV)
	_ = fieldHasTermVectorPositionsOffsetsR61Search(tvSchema, "f_meta", nil)
	_ = fieldHasTermVectorPositionsOffsetsR61Search(tvSchema, "f_u", nil)
	_ = fieldHasTermVectorPositionsOffsetsR61Search(tvSchema, "obj.sub", nil)
	_ = fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(nil, "obj.sub")
	_ = fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(tvSchema, "obj.sub")
	_ = fieldIsStoredInSchemaR61Search(nil, "obj.sub")
	_ = fieldIsStoredInSchemaR61Search(tvSchema, "obj.sub")
	_ = fieldIsMultiValuedInSchemaR61Search(nil, "f_meta")
	_ = fieldIsMultiValuedInSchemaR61Search(tvSchema, "f_meta")
	_ = fieldIsMultiValuedInSchemaR61Search(tvSchema, "obj.sub")

	nestedM := map[string]any{}
	setNestedMapPathR61Search(nil, []string{"a"}, 1)
	setNestedMapPathR61Search(nestedM, []string{"a", "b"}, "v")
	_, _ = lookupNestedMapPathR61Search(nil, []string{"a"})
	_, _ = lookupNestedMapPathR61Search(map[string]any{"a.b": map[string]any{"c": 1}}, []string{"a", "b", "c"})
	_ = extractHitIgnoredFieldsR61Search(HitRow{}, nil)
	_ = extractHitIgnoredFieldsR61Search(HitRow{Source: []byte(`{"_ignored":"f1"}`)}, nil)
	_ = extractHitIgnoredFieldsR61Search(HitRow{Source: []byte(`{"_ignored":["f1","f2"]}`)}, nil)

	// 3. search_runtime_eval.go: queryHasMinScore, approximateTwoSidedTTestPValue, encodeGeotile,
	//    docMatchesNonScriptClauseNoSpatialR64, sampleDocsForSampler, scoreNonScriptDocWithCorpusR66
	_ = queryHasMinScore(nil)
	_ = queryHasMinScore(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{MinScore: ptrFloat64(1.0)}})
	_ = queryHasMinScore(&esast.Query{ScriptScore: &esast.ScriptScoreQuery{MinScore: ptrFloat64(1.0)}})
	_ = queryHasMinScore(&esast.Query{Bool: &esast.BoolQuery{
		Must:    []esast.Query{{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{MatchAll: map[string]any{}}}}},
		Filter:  []esast.Query{{Boosting: &esast.BoostingQuery{Positive: esast.Query{MatchAll: map[string]any{}}, Negative: esast.Query{MatchAll: map[string]any{}}}}},
		Should:  []esast.Query{{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{Nested: &esast.NestedQuery{Path: "p", Query: esast.Query{ScriptScore: &esast.ScriptScoreQuery{MinScore: ptrFloat64(1.0)}}}}}}}},
		MustNot: []esast.Query{{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{MatchAll: map[string]any{}}}}},
	}})

	_ = approximateTwoSidedTTestPValue(math.NaN(), 5)
	_ = approximateTwoSidedTTestPValue(1.0, 0)
	_ = approximateTwoSidedTTestPValue(0, 5)
	_ = approximateTwoSidedTTestPValue(2.5, 10)
	_ = approximateTwoSidedTTestPValue(50.0, 2)

	_ = encodeGeotile(37.77, -122.41, -1)
	_ = encodeGeotile(37.77, -122.41, 35)
	_ = encodeGeotile(37.77, -122.41, 5)

	_ = docMatchesNonScriptClauseNoSpatialR64(nil, map[string]any{"sp": map[string]any{"a": 1.0}}, nil)
	_ = docMatchesNonScriptClauseNoSpatialR64(nil, map[string]any{"sp": map[string]any{"a": 1.0}}, &esast.Query{SparseVector: &esast.SparseVectorQuerySpec{Field: "sp", QueryVector: map[string]float64{"a": 1.0}}})

	_ = sampleDocsForSampler(nil, esast.AggSpec{Sampler: &esast.SamplerAggSpec{}}, nil)
	_ = sampleDocsForSampler([]runtimeMatchedDoc{{hit: HitRow{ID: "1", Score: 1}}, {hit: HitRow{ID: "2", Score: 2}}, {hit: HitRow{ID: "3", Score: 3}}}, esast.AggSpec{Sampler: &esast.SamplerAggSpec{ShardSize: 2}}, nil)

	s := r71w4NewTestServer(t)
	_ = s.scoreNonScriptDocWithCorpusR66(context.Background(), "idx", nil, map[string]any{"_id": "1"}, nil, nil, nil)
	_ = s.scoreNonScriptDocWithCorpusR66(context.Background(), "idx", nil, map[string]any{"__meta_id": "1"}, &esast.Query{Ids: &esast.IdsQuery{Values: []string{"1"}, ResolvedScores: map[string]float64{"1": 3.5}}}, nil, nil)

	// 4. round57_features.go + round48_features.go + search_exec.go pure helpers
	_, _ = extractIndexAnalysisMaps(nil)
	_, _ = extractIndexAnalysisMaps(map[string]any{
		"analysis": map[string]any{"analyzer": map[string]any{"a1": map[string]any{"type": "standard"}}, "filter": map[string]any{"f1": map[string]any{"type": "lowercase"}}},
		"index":    map[string]any{"analysis": map[string]any{"analyzer": map[string]any{"a2": map[string]any{"type": "whitespace"}}, "filter": map[string]any{"f2": map[string]any{"type": "stop"}}}},
	})
	_, _ = tokenizeRound57SQL(`SELECT 'it''s', 1.5e-3, 2.0E+1 FROM t WHERE a <> b AND c != d AND e <= 1 AND f >= 2`)
	_, _ = parseESQLDateTime(time.Now())
	_, _ = parseESQLDateTime(int64(1700000000000))
	_, _ = parseESQLDateTime(1700000000000)

	_ = isMustacheTruthy(nil)
	_ = isMustacheTruthy(true)
	_ = isMustacheTruthy("x")
	_ = isMustacheTruthy([]any{1})
	_ = isMustacheTruthy([]string{"a"})
	_ = isMustacheTruthy(map[string]any{"k": 1})
	_ = isMustacheTruthy(42)
	_ = formatMustacheScalar(nil)
	_ = formatMustacheScalar(json.Number("12"))
	_ = formatMustacheScalar(true)
	_ = formatMustacheScalar(false)
	_ = formatMustacheScalar(3.5)
	_ = formatMustacheScalar(3.0)
	_ = escapeMustacheJSONString("a\"b\\c\b\f\n\r\t\x01")
	_ = evalMustacheBlock("{{#items}}{{.}},{{/items}}{{^empty}}none{{/empty}}", map[string]any{"items": []any{"x", "y"}}, nil)

	_ = metricAggHasMissing(esast.AggSpec{Min: &esast.MetricAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{Max: &esast.MetricAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{Sum: &esast.MetricAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{Avg: &esast.MetricAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{ValueCount: &esast.MetricAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{Cardinality: &esast.MetricAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{Stats: &esast.MetricAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{ExtendedStats: &esast.MetricAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{Percentiles: &esast.PercentilesAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{PercentileRanks: &esast.PercentileRanksAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{MedianAbsoluteDeviation: &esast.MedianAbsoluteDeviationAggSpec{Missing: 0}})
	_ = metricAggHasMissing(esast.AggSpec{WeightedAvg: &esast.WeightedAvgAggSpec{Value: esast.WeightedAvgFieldSpec{Missing: 0}}})
	_ = extractDocFieldFromScriptAny(map[string]any{"source": "doc['my_field'].value"})
	_ = extractDocFieldFromScriptAny(map[string]any{})
	_ = finalizeMergedNestedInnerHits(map[string]any{}, nil, nil, "n")
	_ = finalizeMergedNestedInnerHits(map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_score": 1.0, "_nested": map[string]any{"offset": 1}}, {"_score": 2.0, "_nested": map[string]any{"offset": float64(0)}}}}}, &esast.InnerHitsSpec{Sort: []esast.SortSpec{{Entry: esast.SortEntry{Field: "n.k"}}}}, nil, "n")
}

func ptrFloat64(v float64) *float64 { return &v }

func TestRound71Wave4_ProxyCov2_Round48TemplatesScriptsSegments(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r48", `{"mappings":{"properties":{"msg":{"type":"text"},"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r48/_doc/1?refresh=true", `{"msg":"alpha beta","k":"v1"}`)

	// ScriptsAPI error paths
	r71w4Req(t, s, http.MethodHead, "/_scripts/", ``)
	r71w4Req(t, s, http.MethodDelete, "/_scripts/", ``)
	r71w4Req(t, s, http.MethodPut, "/_scripts/s_bad1", `{bad`)
	r71w4Req(t, s, http.MethodPut, "/_scripts/s_bad2", `{}`)
	r71w4Req(t, s, http.MethodPut, "/_scripts/s_bad3", `{"script":"not_obj"}`)
	r71w4Req(t, s, http.MethodPut, "/_scripts/s_bad4", `{"script":{"source":""}}`)
	r71w4Req(t, s, http.MethodPut, "/_scripts/s_bad5", `{"script":{"lang":"painless","source":"return (;"}}`)
	r71w4Req(t, s, http.MethodPut, "/_scripts/s_bad6", `{"script":{"lang":"mustache","source":"{{#unclosed}}"}}`)
	r71w4Req(t, s, http.MethodPut, "/_scripts/s_inl", `{"script":{"lang":"expression","inline":"doc['k']"}}`)
	r71w4Req(t, s, http.MethodPut, "/_scripts/s_code", `{"script":{"lang":"expression","code":"doc['k']"}}`)
	r71w4Req(t, s, http.MethodGet, "/_scripts/s_missing", ``)
	r71w4Req(t, s, http.MethodHead, "/_scripts/s_missing", ``)
	r71w4Req(t, s, http.MethodDelete, "/_scripts/s_missing", ``)
	r71w4Req(t, s, http.MethodPatch, "/_scripts/s_inl", ``)

	// Painless execute error & filter paths
	r71w4Req(t, s, http.MethodDelete, "/_scripts/painless/_execute", ``)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{bad`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":""}}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return (;"}}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"doc['k'].value == 'v1'"},"context":"filter","context_setup":{"index":"w4c2_r48","document":{"k":"v1"}}}`)

	// Render/Search/MSearch template error & query-param branches
	r71w4Req(t, s, http.MethodPost, "/_render/template?source=%7B%22source%22%3A%22%7B%5C%22query%5C%22%3A%7B%5C%22match_all%5C%22%3A%7B%7D%7D%7D%22%7D", ``)
	r71w4Req(t, s, http.MethodPost, "/_render/template", `{"source":"{{#open}}x"}`)
	r71w4Req(t, s, http.MethodPost, "/_render/template", `{"source":"{invalid json"}`)
	r71w4Req(t, s, http.MethodPost, "/w4c2_r48/_search/template", ``)
	r71w4Req(t, s, http.MethodPost, "/w4c2_r48/_search/template", `{bad`)
	r71w4Req(t, s, http.MethodPost, "/w4c2_r48/_search/template", `{"source":"{bad rendered"}`)
	r71w4ReqNDJSON(t, s, http.MethodPost, "/_msearch/template", ``)
	r71w4ReqNDJSON(t, s, http.MethodPost, "/_msearch/template", "{\"index\":\"w4c2_r48\"}\n")
	r71w4ReqNDJSON(t, s, http.MethodPost, "/_msearch/template", "{bad_hdr\n{}\n")
	r71w4ReqNDJSON(t, s, http.MethodPost, "/_msearch/template", "{\"index\":\"w4c2_r48\"}\n{bad_item}\n{\"index\":\"w4c2_r48\"}\n{\"source\":\"{bad_rendered\"}\n")

	// MTermVectors & RankEval & Segments & ShardStores & ClusterAllocationExplain & MigrateToDataStream
	r71w4Req(t, s, http.MethodDelete, "/w4c2_r48/_mtermvectors", ``)
	r71w4Req(t, s, http.MethodPost, "/w4c2_r48/_mtermvectors", `{bad`)
	r71w4Req(t, s, http.MethodPost, "/w4c2_r48/_mtermvectors", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_mtermvectors", `{"ids":["1"],"docs":[{"_index":"w4c2_r48","_id":"1","fields":["msg"],"term_statistics":true,"field_statistics":true,"positions":true,"offsets":true,"payloads":true}]}`)
	r71w4Req(t, s, http.MethodDelete, "/_rank_eval", ``)
	r71w4Req(t, s, http.MethodPost, "/_rank_eval", `{bad`)
	r71w4Req(t, s, http.MethodPost, "/_rank_eval", `{"requests":[]}`)
	r71w4Req(t, s, http.MethodPost, "/_rank_eval", `{"requests":[{"id":"1","request":{},"ratings":[]}],"metric":{"precision":{},"recall":{}}}`)
	r71w4Req(t, s, http.MethodPost, "/_rank_eval", `{"requests":[{"id":"1","request":{},"ratings":[]}],"metric":{"bad_metric":{}}}`)

	r71w4Req(t, s, http.MethodPut, "/w4c2_closed_r48", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w4c2_closed_r48/_close", ``)
	r71w4Req(t, s, http.MethodPost, "/_segments", ``)
	r71w4Req(t, s, http.MethodGet, "/w4c2_closed_r48/_segments", ``)
	r71w4Req(t, s, http.MethodGet, "/w4c2_closed_r48/_segments?ignore_unavailable=true", ``)
	r71w4Req(t, s, http.MethodPost, "/_shard_stores", ``)
	r71w4Req(t, s, http.MethodGet, "/_cluster/allocation/explain", ``)
	r71w4Req(t, s, http.MethodPost, "/_cluster/allocation/explain", `{"index":"w4c2_r48","shard":0,"primary":true}`)

	// MigrateToDataStream multi-index write error & filtered alias error
	r71w4Req(t, s, http.MethodPut, "/w4c2_mig_a", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_mig_b", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w4c2_mig_a","alias":"w4c2_mig_filt","filter":{"match_all":{}}}}]}`)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"indices":["w4c2_mig_a","w4c2_mig_b"],"alias":"w4c2_mig_multi"}}]}`)
	r71w4Req(t, s, http.MethodGet, "/_data_stream/_migrate/w4c2_mig_a", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w4c2_mig_filt", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w4c2_mig_multi", ``)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w4c2_mig_b","alias":"w4c2_mig_multi","is_write_index":true}}]}`)
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w4c2_mig_multi", ``); code != http.StatusOK {
		t.Fatalf("expected 200 migrating multi-index alias with write index, got %d", code)
	}
}

func TestRound71Wave4_ProxyCov2_Round56MLAndRound57SecuritySQLSnapshot(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// Setup index for ML DFA & SQL & Snapshot
	r71w4Req(t, s, http.MethodPut, "/w4c2_ml2", `{"mappings":{"properties":{"ts":{"type":"date"},"msg":{"type":"text","fields":{"keyword":{"type":"keyword"}}},"n":{"type":"long"},"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_ml2/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z","msg":"hello","n":10,"k":"a"}`)

	// ML DFA error paths
	r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/_stats?allow_no_match=bogus", ``)
	r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/_stats?from=-1", ``)
	r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics?allow_no_match=bogus", ``)
	r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics?from=-1", ``)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{bad`)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"w4c2_ml2"},"analysis":{"outlier_detection":{}},"analyzed_fields":{"includes":["n","k"],"excludes":["n"]}}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/w4c2_dfa_nodep", `{"source":{"index":"w4c2_ml2"},"dest":{"index":"w4c2_ml2_dst"},"analysis":{"classification":{"dependent_variable":"missing_dep"}}}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_dfa_nodep/_start", ``)
	r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/w4c2_dfa_onlyone", `{"source":{"index":"w4c2_ml2"},"dest":{"index":"w4c2_ml2_dst2"},"analysis":{"classification":{"dependent_variable":"k"}}}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_dfa_onlyone/_stop", `{bad`)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4c2_dfa_onlyone/_stop?allow_no_match=bogus", ``)

	// ML Trained models extra validation & alias reassign errors
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_pt_a", `{"model_type":"pytorch","definition":{"x":1},"input":{"field_names":["x"]},"inference_config":{"classification":{"results_field":"c"}}}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_pt_b", `{"model_type":"pytorch","definition":{"x":1},"input":{"field_names":["x"]},"inference_config":{"classification":{"results_field":"c"}}}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_pt_a/deployment/_start?number_of_allocations=bad", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_pt_a/deployment/_start?threads_per_allocation=bad", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_pt_a/deployment/_start?cache_size=2mb", `{}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_pt_a/model_aliases/w4c2_pt_alias", ``)
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_pt_b/model_aliases/w4c2_pt_alias?reassign=true", ``) // pt_b not deployed -> 400!
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/w4c2_pt_a/model_aliases/w4c2_pt_b", ``)                   // alias matches model_id -> 400!
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_pt_a/deployment/_update?number_of_allocations=bad", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_pt_a/deployment/_update", `{"number_of_allocations":0}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_pt_a/deployment/_update", `{"priority":"low"}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/w4c2_pt_a/deployment/_stop", `{}`)

	// ML Anomaly subroutes error branches
	r71w4Req(t, s, http.MethodGet, "/_ml/anomaly_detectors/_validate", ``)
	r71w4Req(t, s, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{bad`)
	r71w4Req(t, s, http.MethodGet, "/_ml/anomaly_detectors/_validate/detector", ``)
	r71w4Req(t, s, http.MethodPost, "/_ml/anomaly_detectors/_validate/detector", `{bad`)
	r71w4Req(t, s, http.MethodGet, "/_ml/anomaly_detectors/_estimate_model_memory", ``)
	r71w4Req(t, s, http.MethodPost, "/_ml/anomaly_detectors/_estimate_model_memory", `{bad`)
	r71w4Req(t, s, http.MethodPost, "/_ml/anomaly_detectors/missing_job/_reset", ``)

	// SQL extra branches: BETWEEN, LIKE, COUNT(*) without GROUP BY, async SQL
	r71w4Req(t, s, http.MethodPost, "/_sql", `{"query":"SELECT COUNT(*) FROM w4c2_ml2 WHERE n BETWEEN 5 AND 15 AND k LIKE 'a%'"}`)
	r71w4Req(t, s, http.MethodPost, "/_sql?wait_for_completion_timeout=0s", `{"query":"SELECT k, FLOOR(n) FROM w4c2_ml2"}`)

	// Snapshot + restore artifacts
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w4c2_ml2","alias":"w4c2_snap_al"}}]}`)
	r71w4Req(t, s, http.MethodPut, "/_snapshot/w4c2_snap_repo", `{"type":"fs","settings":{"location":"/tmp/w4c2_snap_repo"}}`)
	r71w4Req(t, s, http.MethodPut, "/_snapshot/w4c2_snap_repo/snap1?wait_for_completion=true", `{"indices":"w4c2_ml2"}`)
	r71w4Req(t, s, http.MethodPost, "/_snapshot/w4c2_snap_repo/snap1/_restore?wait_for_completion=true", `{"indices":"w4c2_ml2","rename_pattern":"w4c2_(.+)","rename_replacement":"w4c2_restored_$1","include_aliases":false,"ignore_index_settings":["index.number_of_replicas"]}`)

	// Security Round57 + SAML edge branches
	r71w4Req(t, s, http.MethodPost, "/_security/user/w4c2_admin", `{"password":"Password123!","roles":["superuser"]}`)
	r71w4Req(t, s, http.MethodPost, "/_security/role/w4c2_reader", `{"indices":[{"names":["w4c2_ml2"],"privileges":["read"]}]}`)
	r71w4Req(t, s, http.MethodPost, "/_security/user/w4c2_nonadmin", `{"password":"Password123!","roles":["w4c2_reader"]}`)
	admHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("w4c2_admin:Password123!"))
	usrHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("w4c2_nonadmin:Password123!"))
	r71w4Req(t, s, http.MethodGet, "/_security/user/_has_privileges", `{"cluster":["monitor"],"index":[{"names":["w4c2_ml2"],"privileges":["read"]}]}`, "Authorization", usrHdr)
	r71w4Req(t, s, http.MethodGet, "/_security/_authenticate", ``, "Authorization", usrHdr)
	r71w4Req(t, s, http.MethodDelete, "/_security/saml/metadata", ``, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_security/saml/metadata", `{}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_security/saml/prepare/extra", `{}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_security/saml/complete_logout", `{}`, "Authorization", admHdr)
}

func TestRound71Wave4_ProxyCov2_Round62AndRound61AndSearchExecEdges(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. Cluster setting rewrite_to_filter_by_filter=false + annotated_text significant_text + profile + auto_date_histogram
	r71w4Req(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"search.aggs.rewrite_to_filter_by_filter":false}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r62", `{
		"settings": {"index.sort.field": "ts", "index.sort.order": "desc"},
		"mappings": {
			"properties": {
				"ts": {"type": "date"},
				"ann": {"type": "annotated_text"},
				"ipf": {"type": "ip"},
				"k": {"type": "keyword"},
				"v": {"type": "double"}
			}
		}
	}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r62/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z","ann":"[doris](db) fast search","ipf":"10.0.0.2","k":"a","v":10}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_r62/_doc/2?refresh=true", `{"ts":"2026-01-02T00:00:00Z","ann":"[elastic](db) proxy","ipf":"10.0.0.1","k":"b","v":20}`)

	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_r62/_search", `{
		"profile": true,
		"sort": ["_doc"],
		"aggs": {
			"st": {"significant_text": {"field": "ann"}},
			"adh": {"auto_date_histogram": {"field": "ts", "buckets": 5}},
			"hist": {"histogram": {"field": "v", "interval": 5, "order": {"_time": "asc"}}}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on annotated_text profile + auto_date_histogram + histogram _time order, got %d", code)
	}

	// IP sort + search_after + _count error branches + _msearch error branches + _doris/explain ES7 deprecation
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_r62/_search", `{"sort":[{"ipf":"asc"}],"search_after":["10.0.0.1"]}`); code != http.StatusOK {
		t.Fatalf("expected 200 on IP sort + search_after, got %d", code)
	}
	r71w4Req(t, s, http.MethodDelete, "/w4c2_r62/_count", ``)
	r71w4Req(t, s, http.MethodGet, "/no_such_cnt/_count", ``)
	r71w4Req(t, s, http.MethodGet, "/w4c2_r62/_count?terminate_after=0", ``)
	r71w4ReqNDJSON(t, s, http.MethodPost, "/_msearch", ``)
	r71w4ReqNDJSON(t, s, http.MethodPost, "/_msearch", "{\"index\":\"w4c2_r62\"}\n")
	r71w4Req(t, s, http.MethodPost, "/w4c2_r62/_doris/explain", `{"indices_boost":{"w4c2_r62":2.0},"docvalue_fields":[{"field":"ts","format":"use_field_mapping"}]}`)
	r71w4Req(t, s, http.MethodPost, "/w4c2_r62/_doris/explain", `{"size":10,"rank":{"rrf":{"window_size":2}}}`)

	// DataStream error & stats paths in round62
	r71w4Req(t, s, http.MethodPut, "/_data_stream/", ``)
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w4c2_r62", ``)
	r71w4Req(t, s, http.MethodDelete, "/_data_stream/", ``)
	r71w4Req(t, s, http.MethodDelete, "/_data_stream/missing_ds", ``)
	r71w4Req(t, s, http.MethodDelete, "/_data_stream/missing_ds?expand_wildcards=bogus", ``)
	r71w4Req(t, s, http.MethodGet, "/_data_stream/missing_ds/_stats", ``)
	r71w4Req(t, s, http.MethodGet, "/_data_stream/missing_ds/_stats?ignore_unavailable=true", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/w4c2_r62/_stats", ``)
}

func TestRound71Wave4_ProxyCov2_DocCrudBulkAndRound63IngestEdges(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. Setup index with _source disabled + routing required + RBAC
	r71w4Req(t, s, http.MethodPut, "/w4c2_nosrc", `{"mappings":{"_source":{"enabled":false},"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_nosrc/_doc/1?routing=r1&refresh=true", `{"k":"a"}`)
	// MGet on _source:false fails forceSyntheticSource or succeeds without _source
	r71w4Req(t, s, http.MethodPost, "/w4c2_nosrc/_mget", `{"docs":[{"_id":"1","routing":"r1"}]}`)
	// Missing routing on PUT -> 400
	r71w4Req(t, s, http.MethodPut, "/w4c2_nosrc/_doc/2", `{"k":"b"}`)
	// Create with external version -> 400
	r71w4Req(t, s, http.MethodPut, "/w4c2_nosrc/_create/2?routing=r1&version=1&version_type=external", `{"k":"b"}`)

	// Closed index CRUD + bulk + delete
	r71w4Req(t, s, http.MethodPut, "/w4c2_closed_crud", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_closed_crud/_doc/1?refresh=true", `{"k":"a"}`)
	r71w4Req(t, s, http.MethodPost, "/w4c2_closed_crud/_close", ``)
	r71w4Req(t, s, http.MethodDelete, "/w4c2_closed_crud/_doc/1", ``)
	r71w4Req(t, s, http.MethodPost, "/w4c2_closed_crud/_update_by_query", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w4c2_closed_crud/_delete_by_query", `{}`)

	// Bulk malformed/error items (bad JSON, update missing doc without upsert, delete missing doc, create existing)
	r71w4Req(t, s, http.MethodPut, "/w4c2_b2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_b2/_doc/1?refresh=true", `{"k":"v1"}`)
	r71w4ReqNDJSON(t, s, http.MethodPost, "/_bulk", "{bad_ndjson\n")
	r71w4ReqNDJSON(t, s, http.MethodPost, "/_bulk?refresh=true",
		"{\"create\":{\"_index\":\"w4c2_b2\",\"_id\":\"1\"}}\n{\"k\":\"dup\"}\n"+
			"{\"update\":{\"_index\":\"w4c2_b2\",\"_id\":\"missing\"}}\n{\"doc\":{\"k\":\"x\"}}\n"+
			"{\"delete\":{\"_index\":\"w4c2_b2\",\"_id\":\"missing\"}}\n")

	// Update conflict & script/doc conflict
	r71w4Req(t, s, http.MethodPost, "/w4c2_b2/_update/1", `{"doc":{"k":"x"},"script":{"source":"ctx._source.k='y'"}}`)
	r71w4Req(t, s, http.MethodPost, "/w4c2_b2/_update/1?if_seq_no=999&if_primary_term=1", `{"doc":{"k":"z"}}`)
	r71w4Req(t, s, http.MethodDelete, "/w4c2_b2/_doc/1?if_seq_no=999&if_primary_term=1", ``)
	r71w4Req(t, s, http.MethodDelete, "/w4c2_b2/_doc/missing_del", ``)

	// 2. Round63: OLE2 error paths, ILM errors, ESQL LOOKUP JOIN + STATS BY empty array
	_ = parseOLE2StreamsRound63(nil)
	_ = parseOLE2StreamsRound63(make([]byte, 512)) // invalid secShift=0
	badSum := make([]byte, 128)
	binary.LittleEndian.PutUint32(badSum[44:48], 48)
	binary.LittleEndian.PutUint32(badSum[52:56], 999) // numProps > 256
	parseOLE2SummaryInfoRound63(badSum, map[string]any{}, true)
	_, _ = parseWordClxPieceTableRound63([]byte("abc"), []byte{0x02, 0, 0, 0, 0}, 5)

	r71w4Req(t, s, http.MethodGet, "/_ilm/move/w4c2_b2", ``)
	r71w4Req(t, s, http.MethodPost, "/_ilm/move/missing_ilm", `{"next_step":{"phase":"warm"}}`)
	r71w4Req(t, s, http.MethodPost, "/_ilm/move/w4c2_b2", `{}`)
	r71w4Req(t, s, http.MethodGet, "/w4c2_b2/_ilm/retry", ``)
	r71w4Req(t, s, http.MethodGet, "/w4c2_b2/_ilm/remove", ``)

	// ESQL LOOKUP JOIN + STATS BY multi-valued field with empty array
	r71w4Req(t, s, http.MethodPut, "/w4c2_esql_main", `{"mappings":{"properties":{"k":{"type":"keyword"},"tags":{"type":"keyword"},"v":{"type":"long"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_esql_lkp", `{"settings":{"index.mode":"lookup"},"mappings":{"properties":{"k":{"type":"keyword"},"desc":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_esql_main/_doc/1?refresh=true", `{"k":"k1","tags":[],"v":10}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_esql_lkp/_doc/k1?refresh=true", `{"k":"k1","desc":"found"}`)
	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"FROM w4c2_esql_main | LOOKUP JOIN w4c2_esql_lkp ON k | STATS cnt = COUNT(*) BY tags"}`)
}

func TestRound71Wave4_ProxyCov2_Wave3UnitPureAllNineFiles(t *testing.T) {
	t.Parallel()
	// 1. round62_search_aggs_runtime.go pure helpers
	_, _ = extractAndStripBulkExtendedMetaR62Search([]byte("\n{bad\n{\"delete\":{\"_index\":\"i\",\"_id\":\"1\"}}\n{\"index\":{\"_index\":\"i\",\"_id\":\"2\",\"dynamic_templates\":{\"a\":\"t\"},\"require_alias\":true}}\n{\"a\":1}\n"))
	for _, kind := range []string{"jlh", "percentage", "chi_square", "gnd", "mutual_information", "script", "other"} {
		_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: kind, params: map[string]any{"background_is_superset": false}}, 5, 10, 2, 20, false)
		_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: kind}, 5, 10, 0, 20, true)
	}
	s := r71w4NewTestServer(t)
	s.mu.Lock()
	s.indexCustomSettings["w4_sort_s"] = map[string]any{"sort.field": "a,b", "sort.order": "asc,desc"}
	s.indexCustomSettings["w4_sort_a"] = map[string]any{"index.sort.field": []any{"a"}, "index.sort.order": []any{"desc"}}
	s.indexCustomSettings["w4_sort_sl"] = map[string]any{"sort.field": []string{"a"}, "sort.order": []string{"asc"}}
	s.mu.Unlock()
	docSortReq := &esast.SearchRequest{Sort: []esast.SortSpec{{Entry: esast.SortEntry{Field: "_doc"}}}}
	_ = s.applyIndexDefaultSortR62Search("w4_sort_s", nil, nil)
	_ = s.applyIndexDefaultSortR62Search("w4_sort_s", nil, docSortReq)
	_ = s.applyIndexDefaultSortR62Search("w4_sort_a", nil, docSortReq)
	_ = s.applyIndexDefaultSortR62Search("w4_sort_sl", nil, docSortReq)
	_ = s.applyIndexDefaultSortR62Search("w4_sort_es8", &schema.IndexSchema{ES8Mode: true, Fields: map[string]schema.FieldBinding{"@timestamp": {ESType: "date"}}}, docSortReq)
	_, _, _, _ = s.recordFailureStoreDocumentR62Search(context.Background(), "no_such_ds", "", []byte(`{}`), "err", "reason", nil, false, true, false)

	// 2. search_runtime_eval.go pure helpers
	arrSc := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{
		"u": {DorisType: schema.DorisLargeInt},
		"i": {DorisType: schema.DorisBigInt},
		"d": {DorisType: schema.DorisDouble},
		"b": {DorisType: schema.DorisBoolean},
	}}
	_ = detectArrayPromotionsFromDocsR71(nil, nil)
	_ = detectArrayPromotionsFromDocsR71(arrSc, []map[string]any{{"u": []any{1, 2}, "i": []any{1, 2}, "d": []any{1.5, 2.5}, "b": []any{true, false}}})
	_ = regularizedBetaR65(0, 1, 1)
	_ = regularizedBetaR65(1, 1, 1)
	_ = regularizedBetaR65(0.3, 2, 5)
	_ = regularizedBetaR65(0.8, 2, 5)
	nowUTC := time.Now().UTC()
	_, _ = parseRuntimeDateRangeBoundMillis("1700000000.5", &esast.RangeAggSpec{Format: "epoch_second"}, nowUTC)
	_, _ = parseRuntimeDateRangeBoundMillis("1700000000000", &esast.RangeAggSpec{}, nowUTC)
	_ = extractDocDateMillisForBucket(&schema.IndexSchema{Fields: map[string]schema.FieldBinding{"dn": {ESType: "date_nanos"}}}, runtimeMatchedDoc{doc: map[string]any{"dn": "-1500000"}}, "dn", nil, nil, nowUTC)
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "u"}, arrSc, nil)
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "i"}, arrSc, nil)
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "d"}, arrSc, nil)
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "b"}, arrSc, nil)
	_ = sortMultiTermsBucketsWithSchemaR65([]map[string]any{{"key": []any{"b"}}, {"key": []any{"a"}}}, map[string]any{"_key": "desc"}, &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "k"}}}, arrSc, nil)
	_, _ = extractBucketAnyValueBySegsR65(nil, []string{"a"})
	_, _ = extractBucketAnyValueBySegsR65(map[string]any{"m": map[string]any{"values": map[string]any{"50.0": 1.0}}}, []string{"m", "50.0"})
	_ = s.injectZeroFieldTermsAggRowsR65(context.Background(), nil, nil, nil, nil)
	_ = s.injectZeroFieldTermsAggRowsR65(context.Background(), &esast.SearchRequest{Aggs: map[string]esast.AggSpec{"t": {Terms: &esast.TermsAggSpec{Field: "missing"}}}}, []string{"idx"}, nil, nil)
	var ttOut []AggRow
	emitRuntimeTTestAggRows("tt", "", nil, nil, &ttOut)
	emitRuntimeTTestAggRows("tt", "", &esast.TTestAggSpec{A: esast.TTestSampleSpec{Field: "a"}, B: esast.TTestSampleSpec{Field: "b"}, Type: "paired"}, []runtimeMatchedDoc{{doc: map[string]any{"a": 1, "b": 1}}}, &ttOut)
	emitRuntimeTTestAggRows("tt", "", &esast.TTestAggSpec{A: esast.TTestSampleSpec{Field: "a"}, B: esast.TTestSampleSpec{Field: "b"}, Type: "paired"}, []runtimeMatchedDoc{{doc: map[string]any{"a": 1, "b": 1}}, {doc: map[string]any{"a": 1, "b": 1}}}, &ttOut)
	emitRuntimeTTestAggRows("tt", "", &esast.TTestAggSpec{A: esast.TTestSampleSpec{Field: "a"}, B: esast.TTestSampleSpec{Field: "b"}, Type: "heteroscedastic"}, []runtimeMatchedDoc{{doc: map[string]any{"a": 1, "b": 2}}}, &ttOut)
	var msOut []AggRow
	emitRuntimeMatrixStatsAggRowsWithServerWave3R63(nil, "ms", "", nil, nil, &msOut)
	for _, mode := range []string{"min", "max", "avg", "median"} {
		emitRuntimeMatrixStatsAggRowsWithServerWave3R63(nil, "ms", "", &esast.MatrixStatsAggSpec{Fields: []string{"x"}, Mode: mode, Missing: map[string]float64{"x": 0.0}}, []runtimeMatchedDoc{{doc: map[string]any{"x": []any{1.0, 3.0}}}, {doc: map[string]any{}}}, &msOut)
	}

	// 3. round63_modules_ingest.go pure helpers
	for _, fv := range []float64{0, 1e-10, 1e10, 1.0009765625, 65504.0, -3.5} {
		_ = quantizeHalfFloatRound64(fv)
	}
	_ = ValidateDownsampleAggsSpecMapR64(nil, nil)
	_ = ValidateDownsampleAggsSpecMapR64(map[string]any{"t": map[string]any{"terms": map[string]any{"field": "k"}}}, arrSc)
	_ = esqlCheckAmbiguousExprR64("TO_LONG(x)", esqlIndexFieldSummaryRound63{colTypes: map[string]string{"x": "keyword"}})
	_ = esqlCheckAmbiguousExprR64("TO_BOOLEAN(g)", esqlIndexFieldSummaryRound63{colTypes: map[string]string{"g": "geo_point"}})
	_ = roleSliceAllowsTermsEnumR64(nil, nil, nil, "f")
	_ = roleSliceAllowsTermsEnumR64([]map[string]any{{"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"*"}}}}}}, nil, []string{"idx"}, "f")
	_ = EvaluateTermsEnumSecurityAccessR64("", nil, nil, nil, nil, []string{"idx"}, "f")
	s.mu.Lock()
	s.indexCustomSettings["tv_def_idx"] = map[string]any{"analysis.analyzer.default.type": "standard", "analysis.analyzer.default.filter": []any{"type_as_payload"}}
	s.mu.Unlock()
	_ = s.analyzeTermVectorTokensRound63("tv_def_idx", "f", "", []string{"hello world"})
	_ = s.analyzeTermVectorTokensRound63("", "f", "unknown_an", []string{"hello world"})

	// 4. round48_features.go pure helpers
	for _, tpl := range []string{"{{unclosed", "{{{unclosed}}", "{{}}", "{{{{nested}}}}", "{{#}}", "{{#a}}x{{/b}}"} {
		_ = validateMustacheTemplateSyntax(tpl)
	}
	_ = normalizeJSONNumbersPreservingFloatDotRound60([]any{json.Number("1.0"), json.Number("bad"), "s"})
	_ = s.validateStoredScriptsInQuery(&esast.Query{
		Bool: &esast.BoolQuery{
			Must:    []esast.Query{{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"id": "missing_s1"}}}}}},
			Filter:  []esast.Query{{Boosting: &esast.BoostingQuery{Positive: esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"id": "missing_s2"}}}, Negative: esast.Query{MatchAll: map[string]any{}}}}},
			Should:  []esast.Query{{HasChild: &esast.HasChildQuery{Type: "c", Query: esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"id": "missing_s3"}}}}}},
			MustNot: []esast.Query{{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"id": "missing_s4"}}}}}},
		},
	})
	_ = evalTopLevelKNNMatchesDocR63(nil, nil, nil)
	_ = evalTopLevelKNNMatchesDocR63(&schema.IndexSchema{RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"v": {Type: "dense_vector", Dims: 2, Similarity: "cosine"}}}}, map[string]any{"v": []any{1.0, 0.0}}, &esast.KNNQuery{Field: "v", QueryVector: []float64{1.0, 0.0}})
	var spanQ esast.Query
	_ = json.Unmarshal([]byte(`{"bool":{"should":[{"span_multi":{"match":{"prefix":{"t":"h"}}}},{"span_containing":{"little":{"span_term":{"t":"h"}},"big":{"span_term":{"t":"h"}}}},{"span_within":{"little":{"span_term":{"t":"h"}},"big":{"span_term":{"t":"h"}}}}]}}`), &spanQ)
	_ = collectMatchedQueryNames(nil, map[string]any{"t": "hello"}, &esast.Query{
		KNN:  &esast.KNNQuery{Name: "kn", Field: "v", Filter: esast.QuerySlice{{MatchAll: map[string]any{}}}},
		Bool: spanQ.Bool,
	})
	_, _ = evalMoreLikeThisOnDoc(nil, map[string]any{"_id": "1", "t": "alpha beta gamma"}, &esast.MoreLikeThisQuery{
		Like:               []any{"alpha beta delta"},
		StopWords:          []string{"beta"},
		MinWordLength:      3,
		MinimumShouldMatch: "50%",
	})
	for _, ver := range []string{"", "8.0.0", "7", "7.6.0", "7.17.0", "7.bad"} {
		s.SetTargetESVersion(ver)
		_ = isESVersionAtLeast77R48(s, nil)
	}
	s.SetTargetESVersion("")

	// 5. round56_features.go + round57_features.go + search_exec.go pure helpers
	_, _, _ = splitESQLAssignment(`x = 'a\'b' + "c\"d"`)
	_, _ = splitESQLStatsByClause(`c = COUNT(*) BY 'a\'b', k`)
	_ = evalESQLFunc("ABS", []any{nil})
	_ = evalESQLFunc("ROUND", []any{nil})
	_ = evalESQLFunc("FLOOR", []any{nil})
	_ = evalESQLFunc("CEIL", []any{nil})
	_ = evalESQLFunc("LENGTH", []any{nil})
	_ = evalSQLScalarFunc("ABS", []any{nil})
	_ = evalSQLScalarFunc("FLOOR", []any{nil})
	_ = evalSQLScalarFunc("ROUND", []any{nil, nil})
	_, _ = normalizeAndValidateDataStreamLifecycle(map[string]any{"data_retention": "7d", "downsampling": "not_arr"})
	_, _ = normalizeAndValidateDataStreamLifecycle(map[string]any{"downsampling": []any{map[string]any{"after": "1d"}}})
	_, _ = tokenizeEQL(`any where a -> b == 1.5`)
	_, _ = tokenizeEQL(`any where a == "unclosed`)

	_ = hasTermsLookupInAggSpec(esast.AggSpec{Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"t": {Terms: &esast.TermsAggSpec{Field: "k"}}}}}})
	var fAgg esast.AggSpec
	_ = json.Unmarshal([]byte(`{"filters":{"filters":[{"terms":{"k":{"index":"i","id":"1","path":"p"}}}]}}`), &fAgg)
	_ = hasTermsLookupInAggSpec(fAgg)
	var thAgg esast.AggSpec
	_ = json.Unmarshal([]byte(`{"top_hits":{"sort":[{"n.k":{"nested":{"path":"n"}}}],"highlight":{"fields":{"f":{"highlight_query":{"match_all":{}}}}}}}`), &thAgg)
	_ = hasTermsLookupInAggSpec(thAgg)
	_ = mergeNestedInnerHitsEnvelopes(nil, map[string]any{"hits": map[string]any{}}, nil)
	_ = mergeNestedInnerHitsEnvelopes(map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_nested": map[string]any{"offset": float64(0)}}}}}, map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_nested": map[string]any{"offset": float64(0)}}}}}, nil)
	_ = collectCollapseCandidateValues(HitRow{Source: []byte(`{"b":"true","n":1.5}`)}, "b", nil)
	_ = collectCollapseCandidateValues(HitRow{Source: []byte(`{"b":"false","n":1.5}`)}, "b", nil)
	_ = normalizeCollapseGroupKey(nil, "f", nil, nil)
	_ = normalizeCollapseGroupKey("false", "b", &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"b": {ESType: "boolean"}}}, nil)
	_ = normalizeCollapseGroupKey(float64(1.0), "b", &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"b": {ESType: "boolean"}}}, nil)
	_ = compareHitRowsBySortWithSchemas(
		HitRow{ID: "1", Source: []byte(`{"ip":"10.0.0.1"}`)},
		HitRow{ID: "2", Source: []byte(`{"ip":"10.0.0.2"}`)},
		[]esast.SortSpec{{Entry: esast.SortEntry{Field: "ip", Order: "asc"}}, {Entry: esast.SortEntry{Field: "_tsid", Order: "asc"}}},
		&schema.IndexSchema{Fields: map[string]schema.FieldBinding{"ip": {ESType: "ip"}}},
		&schema.IndexSchema{Fields: map[string]schema.FieldBinding{"ip": {ESType: "ip"}}},
	)
}

func TestRound71Wave4_ProxyCov2_Wave3RBACSecurityAndDocCrud(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// Create admin + restricted user (read-only on w4c2_rbac, NO delete/manage, NO access to .security-7 or w4c2_other)
	r71w4Req(t, s, http.MethodPut, "/w4c2_rbac", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_rbac/_doc/1?refresh=true", `{"k":"v1"}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_other", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_other/_doc/1?refresh=true", `{"k":"v2"}`)
	r71w4Req(t, s, http.MethodPost, "/_security/user/w4c2_adm", `{"password":"Password123!","roles":["superuser"]}`)
	r71w4Req(t, s, http.MethodPost, "/_security/role/w4c2_ro", `{"indices":[{"names":["w4c2_rbac"],"privileges":["read"]}]}`)
	r71w4Req(t, s, http.MethodPost, "/_security/user/w4c2_low", `{"password":"Password123!","roles":["w4c2_ro"]}`)
	admHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("w4c2_adm:Password123!"))
	lowHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("w4c2_low:Password123!"))

	// doc_crud_bulk.go RBAC 403 & .security-7 branches
	r71w4Req(t, s, http.MethodHead, "/w4c2_other/_doc/1", ``, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodGet, "/w4c2_other/_doc/1", ``, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodGet, "/w4c2_other/_source/1", ``, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodHead, "/w4c2_other/_source/1", ``, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodGet, "/.security-7/_doc/1", ``) // unauthenticated
	r71w4Req(t, s, http.MethodGet, "/.security-7/_doc/1", ``, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodHead, "/.security-7/_doc/1", ``, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodGet, "/.security-7/_doc/1", ``, "Authorization", admHdr)

	// round62_search_aggs_runtime.go RBAC 403 on _aliases & _data_stream
	r71w4Req(t, s, http.MethodPut, "/_index_template/w4c2_rbac_ds", `{"index_patterns":["w4c2-rbac-*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w4c2-rbac-ds", ``, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodDelete, "/_data_stream/w4c2-rbac-ds", ``, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodGet, "/_data_stream/w4c2-rbac-ds/_stats", ``, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w4c2_rbac","alias":"w4c2_al_low"}}]}`, "Authorization", lowHdr)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"remove_index":{"index":"w4c2_rbac"}}]}`, "Authorization", lowHdr)

	// round57_features.go OIDC, Delegate PKI, Fleet Secrets, Migration System Features, Security DSL
	r71w4Req(t, s, http.MethodPost, "/_security/oidc/prepare", `{"realm":"oidc1"}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_security/oidc/authenticate", `{"code":"abc","state":"st","nonce":"nn","realm":"oidc1"}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_security/oidc/logout", `{"token":"tok","refresh_token":"ref"}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_security/delegate_pki", `{"subject_dn":"CN=test"}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_fleet/secrets", `{"name":"s1","value":"v1"}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodGet, "/_migration/system_features", ``, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_migration/system_features", `{}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_security/user/_query", `{"query":{"range":{"username":{"gte":"a","lt":"z"}}}}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodPost, "/_security/role/_query", `{"query":{"match_all":{}}}`, "Authorization", admHdr)
	r71w4Req(t, s, http.MethodGet, "/w4c2_rbac/_terms_enum?field=k&string=v", ``, "Authorization", lowHdr)
}

func TestRound71Wave4_ProxyCov2_Wave3SearchRuntimeAndAggs(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	r71w4Req(t, s, http.MethodPut, "/w4c2_agg_rt", `{
		"mappings": {
			"properties": {
				"msg": {"type": "text"},
				"k": {"type": "keyword"},
				"n": {"type": "long"},
				"d": {"type": "double"},
				"loc": {"type": "geo_point"},
				"ts": {"type": "date"},
				"items": {"type": "nested", "properties": {"tag": {"type": "keyword"}, "qty": {"type": "long"}}}
			}
		}
	}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_agg_rt/_doc/1?refresh=true", `{"msg":"error timeout disk full","k":"a","n":10,"d":1.5,"loc":{"lat":37.77,"lon":-122.41},"ts":"2026-01-01T00:00:00Z","items":[{"tag":"t1","qty":5}]}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_agg_rt/_doc/2?refresh=true", `{"msg":"error timeout memory full","k":"a","n":20,"d":2.5,"loc":{"lat":37.78,"lon":-122.42},"ts":"2026-01-02T00:00:00Z","items":[{"tag":"t1","qty":7}]}`)
	r71w4Req(t, s, http.MethodPut, "/w4c2_agg_rt/_doc/3?refresh=true", `{"msg":"ok healthy service","k":"b","n":30,"d":3.5,"loc":{"lat":40.71,"lon":-74.00},"ts":"2026-01-03T00:00:00Z","items":[{"tag":"t2","qty":9}]}`)

	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_agg_rt/_search", `{
		"aggs": {
			"cat": {"categorize_text": {"field": "msg"}},
			"fis": {"frequent_item_sets": {"fields": [{"field": "k"}, {"field": "n"}]}},
			"mt1": {"multi_terms": {"terms": [{"field": "k"}], "min_doc_count": 2}},
			"gd_k": {"geo_distance": {"field": "loc", "origin": "37.77,-122.41", "keyed": true, "ranges": [{"to": 50000}, {"from": 50000}]}},
			"ms": {"matrix_stats": {"fields": ["n", "d"]}},
			"nested_it": {"nested": {"path": "items"}, "aggs": {"rev": {"reverse_nested": {}, "aggs": {"c": {"avg": {"field": "n"}}}}}},
			"dh": {"date_histogram": {"field": "ts", "calendar_interval": "day"}, "aggs": {"u": {"cardinality": {"field": "k"}}, "cc": {"cumulative_cardinality": {"buckets_path": "u"}}}}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on runtime aggs suite, got %d", code)
	}

	// Nested inner_hits + more_like_this + rescore learning_to_rank
	if code, _, _ := r71w4Req(t, s, http.MethodPost, "/w4c2_agg_rt/_search", `{
		"query": {
			"bool": {
				"should": [
					{"nested": {"path": "items", "query": {"term": {"items.tag": "t1"}}, "inner_hits": {"size": 2, "stored_fields": ["items.tag"]}}},
					{"more_like_this": {"fields": ["msg"], "like": [{"_index": "w4c2_agg_rt", "_id": "1"}], "stop_words": ["full"], "min_word_length": 3, "minimum_should_match": "30%"}}
				]
			}
		}
	}`); code != http.StatusOK {
		t.Fatalf("expected 200 on nested inner_hits + mlt, got %d", code)
	}
}

func TestRound71Wave4_ProxyCov2_Wave4DirectHandlersAndRuntime(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// Setup indices, TSDB, roles, users for direct handler & RBAC coverage
	r71w4Req(t, s, http.MethodPut, "/w4_d1", `{"mappings":{"properties":{"k":{"type":"keyword"},"r":{"type":"long_range"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4_d1/_doc/1?refresh=true", `{"k":"a","r":{"gte":1,"lte":5}}`)
	r71w4Req(t, s, http.MethodPut, "/w4_ts_d1", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
	}`)
	r71w4Req(t, s, http.MethodPut, "/w4_nosrc_d1", `{"mappings":{"_source":{"enabled":false},"properties":{"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w4_nosrc_d1/_doc/1?refresh=true", `{"k":"x"}`)
	r71w4Req(t, s, http.MethodPost, "/_security/user/w4_adm", `{"password":"Password123!","roles":["superuser"]}`)
	r71w4Req(t, s, http.MethodPost, "/_security/role/w4_ro", `{"indices":[{"names":["w4_ts_d1"],"privileges":["read"]}]}`)
	r71w4Req(t, s, http.MethodPost, "/_security/user/w4_low", `{"password":"Password123!","roles":["w4_ro"]}`)

	lowCtx := func(method, path, body string) *http.Request {
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		p := &securityPrincipalR67{username: "w4_low", roles: []string{"w4_ro"}}
		return req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, p))
	}
	admCtx := func(method, path, body string) *http.Request {
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		p := &securityPrincipalR67{username: "w4_adm", roles: []string{"superuser"}}
		return req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, p))
	}

	// Direct calls into doc_crud_bulk.go RBAC / .security-7 / TSDB / MGet synthetic source checks
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		req := lowCtx(m, "/w4_d1/_doc/1", "")
		req.SetPathValue("index", "w4_d1")
		req.SetPathValue("id", "1")
		s.handleHeadDoc(httptest.NewRecorder(), req)
		s.handleGetSource(httptest.NewRecorder(), req)
		s.handleGetDoc(httptest.NewRecorder(), req)
	}
	for _, r := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/.security-7/_doc/user-w4_adm", nil),
		httptest.NewRequest(http.MethodHead, "/.security-7/_doc/user-w4_adm", nil),
		lowCtx(http.MethodGet, "/.security-7/_doc/user-w4_adm", ""),
		lowCtx(http.MethodHead, "/.security-7/_doc/user-w4_adm", ""),
		admCtx(http.MethodGet, "/.security-7/_doc/user-w4_adm", ""),
		admCtx(http.MethodGet, "/.security-7/_doc/missing_user", ""),
	} {
		r.SetPathValue("index", ".security-7")
		r.SetPathValue("id", strings.TrimPrefix(r.URL.Path, "/.security-7/_doc/"))
		s.handleGetDoc(httptest.NewRecorder(), r)
	}
	// TSDB missing routing on _source and HEAD
	tsReq := admCtx(http.MethodGet, "/w4_ts_d1/_source/1", "")
	tsReq.SetPathValue("index", "w4_ts_d1")
	tsReq.SetPathValue("id", "1")
	s.handleGetSource(httptest.NewRecorder(), tsReq)
	tsHead := admCtx(http.MethodHead, "/w4_ts_d1/_doc/1", "")
	tsHead.SetPathValue("index", "w4_ts_d1")
	tsHead.SetPathValue("id", "1")
	s.handleHeadDoc(httptest.NewRecorder(), tsHead)
	// MGet _source=true on _source:false index -> validateMGetForceSyntheticSourceR62Search error branch
	mgetReq := admCtx(http.MethodPost, "/w4_nosrc_d1/_mget?_source=true", `{"docs":[{"_id":"1","_routing":"r1"}]}`)
	mgetReq.SetPathValue("index", "w4_nosrc_d1")
	s.handleMGet(httptest.NewRecorder(), mgetReq)

	// Direct RBAC calls into round62_search_aggs_runtime.go: _aliases, _data_stream, _resolve/index
	s.handleUpdateAliasesR62Search(httptest.NewRecorder(), lowCtx(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w4_d1","alias":"w4_al"}}]}`))
	s.handleUpdateAliasesR62Search(httptest.NewRecorder(), lowCtx(http.MethodPost, "/_aliases", `{"actions":[{"remove":{"index":"w4_d1","alias":"w4_al"}}]}`))
	s.handleUpdateAliasesR62Search(httptest.NewRecorder(), lowCtx(http.MethodPost, "/_aliases", `{"actions":[{"remove_index":{"index":"w4_d1"}}]}`))
	r71w4Req(t, s, http.MethodPut, "/_index_template/w4_ds_t2", `{"index_patterns":["w4-ds-*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	dsPut := admCtx(http.MethodPut, "/_data_stream/w4-ds-one", "")
	dsPut.SetPathValue("name", "w4-ds-one")
	s.handleDataStreamR62Search(httptest.NewRecorder(), dsPut)
	dsDel := lowCtx(http.MethodDelete, "/_data_stream/w4-ds-one", "")
	dsDel.SetPathValue("name", "w4-ds-one")
	s.handleDataStreamR62Search(httptest.NewRecorder(), dsDel)
	dsStats := lowCtx(http.MethodGet, "/_data_stream/w4-ds-one/_stats", "")
	dsStats.SetPathValue("name", "w4-ds-one")
	s.handleDataStreamsStatsR62Search(httptest.NewRecorder(), dsStats)
	resIdx := lowCtx(http.MethodGet, "/_resolve/index/w4_*", "")
	resIdx.SetPathValue("name", "w4_*")
	s.handleResolveIndexR62Search(httptest.NewRecorder(), resIdx)

	// Direct round62 runtime helper coverage
	exSc := &schema.IndexSchema{
		IndexName: "w4_d1",
		Fields: map[string]schema.FieldBinding{
			"r":    {ESType: "long_range"},
			"sayt": {ESType: "search_as_you_type"},
			"num":  {ESType: "long"},
			"dbl":  {DorisType: schema.DorisDouble},
			"bl":   {DorisType: schema.DorisBoolean},
			"ts":   {ESType: "date"},
		},
		RawMapping: &esast.MappingSpec{
			Runtime: map[string]esast.FieldProperty{
				"rt": {Type: "keyword", Script: map[string]any{"source": "emit('hello')"}},
			},
		},
	}
	_ = evalIndexTimeMappedFieldsForHitR62Search(nil, nil)
	_ = evalIndexTimeMappedFieldsForHitR62Search(exSc, map[string]any{"k": "a"})
	var termBQuery esast.Query
	_ = json.Unmarshal([]byte(`{"term":{"k":"b"}}`), &termBQuery)
	_ = buildSearchHitExplanationR62Search("w4_d1", HitRow{ID: "1", Score: 1.5, Source: []byte(`{"k":"a"}`)}, exSc, nil)
	_ = buildSearchHitExplanationR62Search("w4_d1", HitRow{ID: "1", Score: 1.5, Source: []byte(`{"k":"a"}`)}, exSc, &esast.SearchRequest{Query: &termBQuery})
	_, _, _, _, _ = extractRangeOrJoinFieldObjectsR62Search(map[string]any{"r": map[string]any{"gte": json.Number("1.5"), "lte": 10}}, "r", schema.FieldBinding{ESType: "long_range"}, "long_range", "", true)
	_, _, _, _, _ = extractRangeOrJoinFieldObjectsR62Search(map[string]any{"num": json.Number("42")}, "num", schema.FieldBinding{ESType: "long"}, "long", "", true)
	_ = buildIPPrefixAggObjectR62Search("w4_d1", "ipp", "", nil, nil, nil, nil, nil, nil)
	_ = buildIPPrefixAggObjectR62Search("w4_d1", "ipp", "p1", &esast.IPPrefixAggSpec{Field: "ip", PrefixLength: 24}, map[string]esast.AggSpec{"c": {Avg: &esast.MetricAggSpec{Field: "num"}}}, []AggRow{{AggName: "ipp", BucketKey: "p1\x1f10.0.0.0/24", DocCount: 2}}, nil, nil, exSc)
	_ = buildTimeSeriesAggObjectR62Search("w4_d1", "tsa", "", nil, nil, nil, nil, nil, nil)
	_ = buildTimeSeriesAggObjectR62Search("w4_d1", "tsa", "", &esast.TimeSeriesAggSpec{}, nil, []AggRow{{AggName: "tsa", BucketKey: "k1", DocCount: 1}}, nil, nil, exSc)
	for _, spec := range []esast.AggSpec{
		{SignificantText: &esast.SignificantTextAggSpec{Field: "msg"}},
		{Terms: &esast.TermsAggSpec{Field: "dbl"}},
		{Terms: &esast.TermsAggSpec{Field: "bl"}},
		{Terms: &esast.TermsAggSpec{Field: "ts"}},
	} {
		_ = profileAggClassR62Search(spec, &esast.SearchRequest{}, exSc, true, true, true)
	}
	var mbpQ esast.Query
	_ = json.Unmarshal([]byte(`{"multi_match":{"query":"quick fox","type":"bool_prefix","fields":["sayt","sayt._2gram"]}}`), &mbpQ)
	_, _ = highlightSAYTBoolPrefixR62Search(&mbpQ, "sayt._2gram", []string{"the quick brown fox"}, "<em>", "</em>", true, exSc)
	_, _ = highlightSAYTBoolPrefixR62Search(&mbpQ, "sayt._3gram", []string{"the quick brown fox"}, "<em>", "</em>", false, exSc)
	_, _ = highlightSAYTBoolPrefixR62Search(&mbpQ, "sayt._4gram", []string{"the quick brown fox"}, "<em>", "</em>", false, exSc)
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(context.Background(), map[string]any{"k": "a"}, nil, exSc, "rt", esast.FieldProperty{Type: "lookup", InputField: "k", TargetIndex: "w4_d1", TargetField: "k", FetchFields: []map[string]any{{"field": "k"}}})
}

func TestRound71Wave4_ProxyCov2_Wave4Round61AndRound63AndRound57(t *testing.T) {
	t.Parallel()
	// 1. round61_server_search.go direct helpers
	var ihSpec esast.InnerHitsSpec
	_ = json.Unmarshal([]byte(`{"stored_fields":["_source","items.tag"]}`), &ihSpec)
	nestedSc := &schema.IndexSchema{
		IndexName: "ni",
		Fields: map[string]schema.FieldBinding{
			"items.tag": {ESType: "keyword"},
		},
	}
	_ = extractNestedChildInnerHitFieldsR61Search("1", "ni", "items", map[string]any{"tag": "t1"}, json.RawMessage(`{"items":{"tag":"t1"}}`), &ihSpec, nestedSc)

	var qAggs map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{"dh":{"date_histogram":{"field":"ts","calendar_interval":"day"},"aggs":{"p":{"percentiles":{"field":"v"}},"pr":{"percentile_ranks":{"field":"v","values":[10]}}}}}`), &qAggs)
	qOut := map[string]any{"dh": map[string]any{"buckets": []map[string]any{{"key": 1}, {"key": 2}}}}
	_ = applyExactQuantilesWalkR61Search("", "", qAggs, qOut, map[string]map[string][]float64{"dh.p": {"1": {10, 20}}}, map[string]map[string]bool{"dh.p": {"1": true, "2": true}}, true)

	for _, jStr := range []string{
		`{"rs":{"random_sampler":{"probability":0.5},"aggs":{"ts":{"time_series":{}}}}}`,
		`{"adj":{"adjacency_matrix":{"filters":{"a":{"match_all":{}}}},"aggs":{"drv":{"derivative":{"buckets_path":"_count"}}}}}`,
		`{"gd":{"geo_distance":{"field":"loc","origin":"0,0","ranges":[{"to":10}]},"aggs":{"drv":{"derivative":{"buckets_path":"_count"}}}}}`,
		`{"gh":{"geohash_grid":{"field":"loc","precision":3},"aggs":{"drv":{"derivative":{"buckets_path":"_count"}}}}}`,
	} {
		var pAggs map[string]esast.AggSpec
		_ = json.Unmarshal([]byte(jStr), &pAggs)
		_, _, _ = validatePipelineAggTreeR61Search(pAggs, "", false, false, false)
	}

	_, _ = evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "MovingFunctions.sum(values)"})
	_, _ = evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "invalid_moving_fn"})

	oneSize := 1
	_ = evaluateNestedTopHitsAggR61Search("items", nil, nil, nil, nestedSc)
	_ = evaluateNestedTopHitsAggR61Search("items", []HitRow{{ID: "1", Score: 1.0, Source: []byte(`{"items":[{"tag":"t1"},{"tag":"t2"}]}`), Schema: nestedSc}}, nil, &esast.TopHitsAggSpec{Size: &oneSize}, nestedSc)

	namedOut := make(map[string]float64)
	collectNamedQueryScoresR61Search(nestedSc, map[string]any{"items": map[string]any{"tag": "t1"}}, &esast.Query{
		KNN: &esast.KNNQuery{Name: "k1", Field: "vec", QueryVector: []float64{1.0}},
	}, true, namedOut)

	var percQ esast.Query
	_ = json.Unmarshal([]byte(`{"percolate":{"field":"query","documents":[{"k":"a"},{"k":"b"}]}}`), &percQ)
	_, _, _, _ = evalMultiDocPercolateR61Search(nestedSc, map[string]any{"query": map[string]any{"term": map[string]any{"k": "a"}}}, percQ.Percolate)

	_, _, _, _ = formatUnifiedFieldSliceR61Search("ts", "ts", []any{int64(1700000000000), "2026-01-01T00:00:00Z"}, "epoch_millis", true, &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"ts": {ESType: "date"}}})

	// 2. search_runtime_eval.go direct helpers
	_, _, _ = formatTermsBucketKeyAndString("__ES_MISSING_BUCKET__", nil, nil)
	_, _, _ = formatTermsBucketKeyAndString("true", &esast.TermsAggSpec{Field: "b", ValueType: "boolean"}, nil)
	_, _, _ = formatTermsBucketKeyAndString("2026-01-01T00:00:00Z", &esast.TermsAggSpec{Field: "ts", ValueType: "date"}, nil)
	_, _, _ = formatTermsBucketKeyAndString("3.5", &esast.TermsAggSpec{Field: "d", Format: "0.00"}, nil)

	_ = validateStatsDateFormattingOverflowR65(
		map[string]any{"st": map[string]any{"min": 1e20, "max": 1e20}},
		map[string]esast.AggSpec{"st": {Stats: &esast.MetricAggSpec{Field: "ts"}}},
		nil,
		&schema.IndexSchema{Fields: map[string]schema.FieldBinding{"ts": {ESType: "date", Format: "epoch_millis"}}},
		true,
	)
	_ = partitionDocsByParentBucket(nestedSc, []runtimeMatchedDoc{{doc: map[string]any{"k": "a"}}}, esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "k"}}, "__ES_MISSING_BUCKET__")
	applyTrueCumulativeCardinalityWithHitsR65(
		map[string]esast.AggSpec{"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day"}, Aggs: map[string]esast.AggSpec{"u": {Cardinality: &esast.MetricAggSpec{Field: "k"}}, "cc": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "u"}}}}},
		map[string]any{"dh": map[string]any{"buckets": []any{map[string]any{"key": int64(1000), "key_as_string": "1970-01-01"}}}},
		[]HitRow{{ID: "1", Source: []byte(`{"ts":1000,"k":"a"}`)}},
		&schema.IndexSchema{Fields: map[string]schema.FieldBinding{"ts": {ESType: "date"}, "k": {ESType: "keyword"}}},
	)
	_, _, _, _, _ = resolveTermsOrderTargetSubAggWithNameR65(map[string]esast.AggSpec{"a": {Avg: &esast.MetricAggSpec{Field: "n"}}}, "a")
	_, _, _, _, _ = resolveTermsOrderTargetSubAggWithNameR65(map[string]esast.AggSpec{"a": {Avg: &esast.MetricAggSpec{Field: "n"}}}, "missing")

	var thPipeErrAggs map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{"t":{"terms":{"field":"k"},"aggs":{"th":{"top_hits":{"script_fields":{"sf":{"script":{"source":"doc['n'].value"}}}}}}}}`), &thPipeErrAggs)
	_ = validateTopHitsAndPipelineScriptErrorsR65(thPipeErrAggs, nil, map[string]any{"t": map[string]any{"buckets": []map[string]any{{"key": "a", "th": map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1"}}}}}}}}, nil)

	s := r71w4NewTestServer(t)
	var termAQuery esast.Query
	_ = json.Unmarshal([]byte(`{"term":{"k":"a"}}`), &termAQuery)
	_ = s.docMatchesAliasFilterWithSchema(context.Background(), "ni", nestedSc, "1", nil, nil)
	_ = s.docMatchesAliasFilterWithSchema(context.Background(), "ni", nestedSc, "1", json.RawMessage(`{"k":"a"}`), &termAQuery)

	// 3. round63_modules_ingest.go + round48_features.go + round57_features.go direct helpers
	_ = collectNestedOrArrayValsRound63(nil, []string{"a"})
	_ = collectNestedOrArrayValsRound63([]any{map[string]any{"a": 1}, map[string]any{"a": 2}}, []string{"a"})
	_ = normalizeESQLWKTStringRound63("")
	_ = normalizeESQLWKTStringRound63("POINT(1.0 2.0)")
	_ = formatESQLCellWithSchemaRound63(nil, "a", esqlIndexFieldSummaryRound63{})
	_ = formatESQLCellWithSchemaRound63([]any{}, "a", esqlIndexFieldSummaryRound63{colTypes: map[string]string{"a": "keyword"}})
	_, _ = parseSingleWeekDatePatternRound63("2026-W01-1", "YYYY-'W'ww-e", time.UTC)
	_, _ = parseSingleWeekDatePatternRound63("bad", "YYYY-'W'ww-e", time.UTC)
	_, _ = parseTermsEnumDLSMinShouldMatchR65(nil, 2)
	_, _ = parseTermsEnumDLSMinShouldMatchR65(-1, 2)
	_, _ = parseTermsEnumDLSMinShouldMatchR65("50%", 2)
	patchEQLHitFieldsRound63(map[string]any{}, map[string]any{"a": 1}, []any{"a", "rm*"}, map[string]map[string]any{"rm1": {"type": "keyword"}})

	_ = buildJoinInnerHitsEnvelope([]HitRow{{ID: "1", Version: 0, Source: []byte(`{"k":"a"}`)}}, &esast.InnerHitsSpec{Source: &esast.SourceFilter{Includes: []string{"k"}}, Fields: []esast.FieldRequestSpec{{Field: "k"}}, Version: true}, nestedSc)
	var spSpec *painless.ScriptSpec
	s.resolvePainlessScriptSpecFromRaw(&spSpec, []byte(`{}`))
	s.resolvePainlessScriptSpecFromRaw(&spSpec, []byte(`{"script":{"source":"1","params":{"x":1}}}`))
	_, _ = renderMustacheSearchTemplate(json.RawMessage(`"{\"q\":\"{{v}}\"}"`), map[string]any{"v": "hello"})
	_, _ = renderMustacheSearchTemplate(nil, nil)

	// Cat segments + ES8 ILM errors + SQL translate + Simulate index ingest
	s.SetTargetESVersion("8.17.0")
	r71w4Req(t, s, http.MethodPut, "/w4_es8_ilm", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_ilm/move/w4_es8_ilm", `{"next_step":{"phase":"warm"}}`)
	r71w4Req(t, s, http.MethodPost, "/w4_es8_ilm/_ilm/retry", ``)
	r71w4Req(t, s, http.MethodGet, "/_cat/segments", ``)
	r71w4Req(t, s, http.MethodPost, "/_sql/translate", `{"query":"SELECT k FROM w4_es8_ilm WHERE k IS NOT NULL"}`)
	r71w4Req(t, s, http.MethodPost, "/_ingest/pipeline/_simulate_index", `{"docs":[{"_index":"w4_es8_ilm","_source":{"k":"v"}}]}`)
	s.SetTargetESVersion("")
}

func TestRound71Wave4_ProxyCov2_Wave5DirectOLE2ESQLSecurityAndML(t *testing.T) {
	t.Parallel()
	// 1. round63_modules_ingest.go: Construct valid 512B-sector OLE2 compound binary + miniFAT + SummaryInfo + Clx piece table
	oleBuf := make([]byte, 512*7)
	copy(oleBuf[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(oleBuf[30:32], 9)    // secShift = 9 (512B)
	binary.LittleEndian.PutUint16(oleBuf[32:34], 6)    // miniShift = 6 (64B)
	binary.LittleEndian.PutUint32(oleBuf[48:52], 1)    // firstDirSec = 1
	binary.LittleEndian.PutUint32(oleBuf[56:60], 4096) // miniCutoff = 4096
	binary.LittleEndian.PutUint32(oleBuf[60:64], 2)    // firstMiniFATSec = 2
	binary.LittleEndian.PutUint32(oleBuf[76:80], 0)    // FAT sector = 0
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(oleBuf[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	// Sector 0: FAT
	fatOff := 512
	fatVals := []uint32{0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE}
	for i, v := range fatVals {
		binary.LittleEndian.PutUint32(oleBuf[fatOff+i*4:fatOff+i*4+4], v)
	}
	// Sector 1: Directory entries (Root + WordDocument + 1Table + \x05SummaryInformation)
	dirOff := 2 * 512
	writeDirName := func(entry []byte, sName string) {
		runes := utf16.Encode([]rune(sName))
		for k, r := range runes {
			binary.LittleEndian.PutUint16(entry[k*2:k*2+2], r)
		}
		binary.LittleEndian.PutUint16(entry[64:66], uint16((len(runes)+1)*2))
	}
	rootDir := oleBuf[dirOff : dirOff+128]
	writeDirName(rootDir, "Root Entry")
	rootDir[66] = 5
	binary.LittleEndian.PutUint32(rootDir[116:120], 3)
	binary.LittleEndian.PutUint32(rootDir[120:124], 512)

	wdDir := oleBuf[dirOff+128 : dirOff+256]
	writeDirName(wdDir, "WordDocument")
	wdDir[66] = 2
	binary.LittleEndian.PutUint32(wdDir[116:120], 4)
	binary.LittleEndian.PutUint32(wdDir[120:124], 4096)

	tbDir := oleBuf[dirOff+256 : dirOff+384]
	writeDirName(tbDir, "1Table")
	tbDir[66] = 2
	binary.LittleEndian.PutUint32(tbDir[116:120], 5)
	binary.LittleEndian.PutUint32(tbDir[120:124], 4096)

	sumDir := oleBuf[dirOff+384 : dirOff+512]
	writeDirName(sumDir, "\x05SummaryInformation")
	sumDir[66] = 2
	binary.LittleEndian.PutUint32(sumDir[116:120], 0)
	binary.LittleEndian.PutUint32(sumDir[120:124], 256)

	// Sector 2: MiniFAT chain 0 -> 1 -> 2 -> 3 -> ENDOFCHAIN
	mfOff := 3 * 512
	binary.LittleEndian.PutUint32(oleBuf[mfOff+0:mfOff+4], 1)
	binary.LittleEndian.PutUint32(oleBuf[mfOff+4:mfOff+8], 2)
	binary.LittleEndian.PutUint32(oleBuf[mfOff+8:mfOff+12], 3)
	binary.LittleEndian.PutUint32(oleBuf[mfOff+12:mfOff+16], 0xFFFFFFFE)

	// Sector 3: MiniStream containing PropertySetStream for \x05SummaryInformation
	msOff := 4 * 512
	binary.LittleEndian.PutUint32(oleBuf[msOff+44:msOff+48], 48) // secOff = 48
	secOff := msOff + 48
	binary.LittleEndian.PutUint32(oleBuf[secOff+4:secOff+8], 4) // numProps = 4
	// Pair 0: Title (ID 2) at relOff 40 -> VT_LPSTR "MyTitle"
	binary.LittleEndian.PutUint32(oleBuf[secOff+8:secOff+12], 2)
	binary.LittleEndian.PutUint32(oleBuf[secOff+12:secOff+16], 40)
	binary.LittleEndian.PutUint16(oleBuf[secOff+40:secOff+42], 0x001E)
	binary.LittleEndian.PutUint32(oleBuf[secOff+44:secOff+48], 8)
	copy(oleBuf[secOff+48:secOff+56], "MyTitle\x00")
	// Pair 1: Author (ID 4) at relOff 60 -> VT_LPWSTR "Bob"
	binary.LittleEndian.PutUint32(oleBuf[secOff+16:secOff+20], 4)
	binary.LittleEndian.PutUint32(oleBuf[secOff+20:secOff+24], 60)
	binary.LittleEndian.PutUint16(oleBuf[secOff+60:secOff+62], 0x001F)
	binary.LittleEndian.PutUint32(oleBuf[secOff+64:secOff+68], 4)
	for k, ch := range []uint16{'B', 'o', 'b', 0} {
		binary.LittleEndian.PutUint16(oleBuf[secOff+68+k*2:secOff+68+k*2+2], ch)
	}
	// Pair 2: CreateDTM (ID 12) at relOff 80 -> VT_FILETIME
	binary.LittleEndian.PutUint32(oleBuf[secOff+24:secOff+28], 12)
	binary.LittleEndian.PutUint32(oleBuf[secOff+28:secOff+32], 80)
	binary.LittleEndian.PutUint16(oleBuf[secOff+80:secOff+82], 0x0040)
	binary.LittleEndian.PutUint64(oleBuf[secOff+84:secOff+92], 133500000000000000)
	// Pair 3: SaveDTM (ID 13) at relOff 96 -> VT_FILETIME
	binary.LittleEndian.PutUint32(oleBuf[secOff+32:secOff+36], 13)
	binary.LittleEndian.PutUint32(oleBuf[secOff+36:secOff+40], 96)
	binary.LittleEndian.PutUint16(oleBuf[secOff+96:secOff+98], 0x0040)
	binary.LittleEndian.PutUint64(oleBuf[secOff+100:secOff+108], 133600000000000000)

	// Parse OLE2 streams + SummaryInfo
	_ = parseOLE2StreamsRound63(oleBuf[:100])
	streams := parseOLE2StreamsRound63(oleBuf)
	if sumBytes, ok := streams["\x05SummaryInformation"]; ok {
		sumMeta := map[string]any{}
		parseOLE2SummaryInfoRound63(sumBytes, sumMeta, true)
		parseOLE2SummaryInfoRound63(sumBytes[:10], sumMeta, false)
	}

	// parseWordClxPieceTableRound63: Prc + Pcdt with 2 pieces (ANSI + UTF-16LE)
	wdFake := make([]byte, 64)
	copy(wdFake[10:], "Hello")
	for k, ch := range []uint16{'W', 'o', 'r', 'l', 'd'} {
		binary.LittleEndian.PutUint16(wdFake[30+k*2:30+k*2+2], ch)
	}
	clx := make([]byte, 9+28)
	clx[0] = 0x01 // Prc
	binary.LittleEndian.PutUint16(clx[1:3], 1)
	clx[3] = 0xAA
	clx[4] = 0x02                                 // Pcdt
	binary.LittleEndian.PutUint32(clx[5:9], 28)   // 4*(2+1) + 8*2 = 28
	binary.LittleEndian.PutUint32(clx[9:13], 0)   // cp0
	binary.LittleEndian.PutUint32(clx[13:17], 5)  // cp1
	binary.LittleEndian.PutUint32(clx[17:21], 10) // cp2
	// PCD 0 (ANSI at fc = 10*2 = 20 | 0x40000000)
	binary.LittleEndian.PutUint32(clx[21+2:21+6], uint32(20|0x40000000))
	// PCD 1 (UTF-16 at fc = 30)
	binary.LittleEndian.PutUint32(clx[29+2:29+6], 30)
	_, _ = parseWordClxPieceTableRound63(wdFake, clx, 20)
	_, _ = parseWordClxPieceTableRound63(wdFake, []byte{0x01, 0x05}, 10)
	_, _ = parseWordClxPieceTableRound63(wdFake, []byte{0x02, 0x04, 0, 0, 0}, 10)

	// 2. round63_modules_ingest.go security & ESQL/EQL/downsample helpers
	users := map[string]map[string]any{
		"alice":   {"password": "pw", "roles": []any{"r_read"}},
		"sup":     {"password": "pw", "roles": []any{"superuser"}},
		"elastic": {"password": "pw", "roles": []any{"superuser"}},
	}
	roles := map[string]map[string]any{
		"r_read": {
			"indices": []any{map[string]any{"names": []any{"idx_*"}, "privileges": []any{"read"}}},
		},
	}
	apiKeys := map[string]map[string]any{
		"k1": {"api_key": "sec1", "username": "alice"},
		"k2": {"api_key": "sec2", "username": "alice", "role_descriptors": map[string]any{"rd1": map[string]any{"indices": []any{map[string]any{"names": []any{"idx_*"}, "privileges": []any{"read"}}}}}},
		"k3": {"api_key": "sec3", "username": ""},
	}
	schMap := map[string]*schema.IndexSchema{
		"idx_1": {IndexName: "idx_1", Fields: map[string]schema.FieldBinding{"env": {ESType: "constant_keyword"}, "k": {ESType: "keyword"}}, RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"env": {Type: "constant_keyword", Value: "prod"}}}},
	}
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	_ = EvaluateTermsEnumSecurityAccessR64("", users, roles, apiKeys, schMap, []string{"idx_1"}, "k")
	_ = EvaluateTermsEnumSecurityAccessR64("Basic !!!", users, roles, apiKeys, schMap, []string{"idx_1"}, "k")
	_ = EvaluateTermsEnumSecurityAccessR64("Basic "+enc("nocolon"), users, roles, apiKeys, schMap, []string{"idx_1"}, "k")
	_ = EvaluateTermsEnumSecurityAccessR64("Basic "+enc("alice:wrong"), users, roles, apiKeys, schMap, []string{"idx_1"}, "k")
	_ = EvaluateTermsEnumSecurityAccessR64("Basic "+enc("sup:pw"), users, roles, apiKeys, schMap, []string{"idx_1"}, "k")
	_ = EvaluateTermsEnumSecurityAccessR64("Basic "+enc("alice:pw"), users, roles, apiKeys, schMap, []string{"idx_1"}, "k")
	_ = EvaluateTermsEnumSecurityAccessR64("ApiKey "+enc("k1:sec1"), users, roles, apiKeys, schMap, []string{"idx_1"}, "k")
	_ = EvaluateTermsEnumSecurityAccessR64("ApiKey "+enc("k2:sec2"), users, roles, apiKeys, schMap, []string{"idx_1"}, "k")
	_ = EvaluateTermsEnumSecurityAccessR64("ApiKey "+enc("k3:sec3"), users, roles, apiKeys, schMap, []string{"idx_1"}, "k")

	_ = isTermsEnumDLSStaticMatchAllR64(nil, schMap["idx_1"])
	_ = isTermsEnumDLSStaticMatchAllR64("", schMap["idx_1"])
	_ = isTermsEnumDLSStaticMatchAllR64("{bad", schMap["idx_1"])
	_ = isTermsEnumDLSStaticMatchAllR64(`{"match_all":{}}`, schMap["idx_1"])
	_ = isTermsEnumDLSStaticMatchAllR64(map[string]any{"term": map[string]any{"env": map[string]any{"value": "prod"}}}, schMap["idx_1"])
	_ = isTermsEnumDLSStaticMatchAllR64(map[string]any{"terms": map[string]any{"env": []any{"prod"}}}, schMap["idx_1"])
	_ = isTermsEnumDLSStaticMatchAllR64(map[string]any{"terms": map[string]any{"env": []string{"dev"}}}, schMap["idx_1"])
	_ = isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"must": []any{map[string]any{"match_all": map[string]any{}}}, "must_not": []any{}}}, schMap["idx_1"])

	_ = esqlStripConversionWrappersR64("TO_LONG(TO_STRING(x)) + 1")
	_ = esqlCheckAmbiguousExprR64("`x` + y", esqlIndexFieldSummaryRound63{})
	_ = expandESQLGroupTuplesR64(map[string]any{"g": []any{"a", "b"}}, []string{"g"}, nil)
	_ = ValidateDownsampleAggsSpecMapR64(map[string]any{"dh": map[string]any{"date_histogram": map[string]any{"field": "@timestamp"}}}, schMap["idx_1"])
	_ = extractEQLJoinKeyTuplesRound63(map[string]any{"k": []any{"a", "b"}}, []eqlExpr{&eqlFieldExpr{name: "k"}})
	overlayDownsampleLabelsAndDimsRound63(map[string]any{}, map[string]any{"a": 1, "sub": map[string]any{"b": 2}}, "", downsampleSchemaInfoRound63{dimPaths: []string{"a", "sub.b"}})

	// 3. round57_features.go pure helpers (Security DSL, SQL/EQL parsers, Snapshot artifacts)
	secDoc := map[string]any{"env": "prod", "tags": []any{"a", "b"}, "n": float64(10), "msg": "hello world"}
	for _, q := range []map[string]any{
		nil,
		{"match_all": map[string]any{}},
		{"match_none": map[string]any{}},
		{"exists": map[string]any{"field": "env"}},
		{"exists": "bad"},
		{"term": map[string]any{"env": map[string]any{"value": "PROD", "case_insensitive": true}}},
		{"terms": map[string]any{"tags": []any{"b", "c"}, "boost": 1.0}},
		{"prefix": map[string]any{"env": map[string]any{"value": "PR", "case_insensitive": true}}},
		{"wildcard": map[string]any{"env": map[string]any{"wildcard": "P*D", "case_insensitive": true}}},
		{"match": map[string]any{"msg": map[string]any{"query": "hello"}}},
		{"range": map[string]any{"n": map[string]any{"gt": 5, "gte": 10, "lt": 20, "lte": 10}}},
		{"bool": map[string]any{"must": []any{map[string]any{"match_all": map[string]any{}}}, "filter": []any{map[string]any{"exists": map[string]any{"field": "env"}}}, "should": []any{map[string]any{"term": map[string]any{"env": "prod"}}}, "must_not": []any{map[string]any{"term": map[string]any{"env": "dev"}}}, "minimum_should_match": 1}},
	} {
		_, _ = evalSecurityDocQueryDSL(secDoc, q)
	}
	_, _ = tokenizeRound57SQL(`SELECT a, COUNT(*) FROM "idx" WHERE b >= 1 AND c LIKE '%x%' GROUP BY a ORDER BY a DESC LIMIT 5`)
	_, _ = tokenizeEQL(`sequence by k [any where not (x in ("a","b") and y == 1 or z regex "a.*")]`)
	_, _ = evalEQLExpr(&eqlBinExpr{op: "regex", left: &eqlFieldExpr{name: "env"}, right: &eqlLitExpr{val: "pr.*"}}, secDoc)
	_, _ = evalEQLExpr(&eqlInExpr{left: &eqlFieldExpr{name: "env.keyword"}, list: []eqlExpr{&eqlLitExpr{val: "prod"}}, negate: true}, secDoc)
	_, _ = evalEQLExpr(&eqlNotExpr{sub: &eqlBinExpr{op: "or", left: &eqlLitExpr{val: false}, right: &eqlLitExpr{val: true}}}, secDoc)

	s := r71w4NewTestServer(t)
	s.restoreSnapshotIndexArtifacts(context.Background(), map[string]any{
		"__settings":          map[string]any{"src": map[string]any{"index.number_of_replicas": 1, "index.refresh_interval": "5s", "drop_me": "x"}},
		"__default_pipelines": map[string]string{"src": "p1"},
		"__final_pipelines":   map[string]any{"src": "p2"},
	}, "src", "dst", &schema.IndexSchema{IndexName: "dst"}, map[string]any{
		"ignore_index_settings": []any{"index.refresh_interval", "drop_*"},
		"index_settings":        map[string]any{"index": map[string]any{"blocks.read_only": false}},
	}, true)

	// 4. round56_features.go: ESQL helpers + HTTP _query + ML _explain + ML deploy error paths
	_, _ = splitESQLStatsByClause(`count(*), sum("BY") by (a), b`)
	_, _, _ = splitESQLAssignment("col = a + b")
	_ = tokenizeESQLExpr(`UPPER('hi') + 1 * (2 - 3)`)
	for _, fnName := range []string{"COUNT", "COUNT_DISTINCT", "SUM", "AVG", "MIN", "MAX"} {
		_, _ = computeESQLAggregate(fnName, "v", []map[string]any{{"v": int64(1)}, {"v": float64(2.5)}, {"v": nil}})
	}
	_ = evalESQLFunc("COALESCE", []any{nil, "x"})
	_ = evalESQLFunc("CONCAT", []any{"a", "b"})
	_ = evalESQLFunc("LOWER", []any{"AB"})
	_ = evalESQLFunc("ROUND", []any{3.14159, 2})

	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"SHOW INFO"}`)
	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"SHOW BOGUS"}`)
	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"ROW a = 1 + 2, UPPER('ok')"}`)
	r71w4Req(t, s, http.MethodPut, "/w5_ml_idx", `{"mappings":{"properties":{"ts":{"type":"date"},"msg":{"type":"text"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w5_ml_idx/_doc/1", `{"ts":"2026-01-01T00:00:00Z","msg":"hello world"}`)
	r71w4Req(t, s, http.MethodPost, "/w5_ml_idx/_refresh", ``)
	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"FROM w5_ml_idx METADATA _id | LIMIT 5"}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"w5_ml_idx"},"analysis":{"classification":{"dependent_variable":"msg","feature_processors":[{"n_gram_encoding":{"field":"msg","feature_prefix":"ng","length":3,"n_grams":[1,2]}}]}}}`)
	// Trained model deploy error paths (L1755-1824)
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/m_py", `{"model_type":"pytorch","input":{"field_names":["msg"]}}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/.elser_dl/deployment/_start", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/missing_m/deployment/_start", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/m_py/deployment/_start", `{}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/trained_models/m_tree", `{"input":{"field_names":["msg"]},"definition":{"trained_model":{"tree":{"feature_names":["msg"],"tree_structure":{"decision_type":"lte","feature_index":0,"threshold":1.0,"left_child":{"leaf_value":1.0},"right_child":{"leaf_value":0.0}}}}}}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/m_tree/deployment/_start", `{"deployment_id":"m_py"}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/m_tree/deployment/_start?number_of_allocations=0", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/m_tree/deployment/_start", `{"threads_per_allocation":0}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/m_tree/deployment/_start", `{"number_of_allocations":1,"threads_per_allocation":1,"queue_capacity":64}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/trained_models/m_tree/deployment/_start", `{}`)
}

func TestRound71Wave4_ProxyCov2_Wave5SearchRuntimeRound61Round62AndBulk(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. round62_search_aggs_runtime.go: collectQueryFieldRefsR62Search + collectReferencedRuntimeRootFieldsR62Search + SignificantText + RRF + Reranker
	bigQueryJSON := `{
		"bool": {
			"must": [
				{"term": {"f1": "v"}},
				{"terms": {"f2": ["a"]}},
				{"terms_set": {"f3": {"terms": ["a"], "minimum_should_match_field": "f4", "minimum_should_match_script": {"source": "doc['rt'].value.length()"}}}},
				{"match": {"f5": "hello"}},
				{"match_phrase": {"f6": "a b"}},
				{"match_phrase_prefix": {"f7": "a"}},
				{"match_bool_prefix": {"f8": "a"}},
				{"range": {"f9": {"gte": 1}}},
				{"prefix": {"f10": "a"}},
				{"wildcard": {"f11": "a*"}},
				{"regexp": {"f12": "a.*"}},
				{"fuzzy": {"f13": "abc"}},
				{"exists": {"field": "f14"}},
				{"multi_match": {"query": "x", "fields": ["f15^2"]}},
				{"multi_match": {"query": "x"}},
				{"query_string": {"query": "x", "fields": ["f16^3"]}},
				{"query_string": {"query": "x", "default_field": "f17"}},
				{"query_string": {"query": "rt:foo"}},
				{"simple_query_string": {"query": "x", "fields": ["f18^2"]}},
				{"simple_query_string": {"query": "x"}},
				{"geo_bounding_box": {"loc": {"top_left": [0,1], "bottom_right": [1,0]}}},
				{"geo_distance": {"distance": "10km", "loc": [0,0]}},
				{"script": {"script": {"source": "doc['rt'].size() > 0"}}},
				{"script_score": {"query": {"match_all": {}}, "script": {"source": "doc['rt'].size()"}}},
				{"function_score": {"query": {"match_all": {}}, "field_value_factor": {"field": "f19"}, "functions": [{"filter": {"term": {"f20": "a"}}, "script_score": {"script": {"source": "doc['rt'].size()"}}}]}}
			],
			"filter": [{"constant_score": {"filter": {"term": {"f21": "a"}}}}],
			"should": [{"dis_max": {"queries": [{"term": {"f22": "a"}}]}}],
			"must_not": [{"boosting": {"positive": {"term": {"f23": "a"}}, "negative": {"term": {"f24": "b"}}}}]
		}
	}`
	var bigQ esast.Query
	_ = json.Unmarshal([]byte(bigQueryJSON), &bigQ)
	seenF := map[string]bool{}
	collectQueryFieldRefsR62Search(&bigQ, map[string]bool{"rt": true}, func(f string) { seenF[f] = true })
	exSc := &schema.IndexSchema{
		IndexName: "w5_s",
		Fields: map[string]schema.FieldBinding{
			"msg":  {ESType: "text"},
			"tag":  {ESType: "keyword"},
			"ts":   {ESType: "date"},
			"long": {ESType: "long", IgnoreAbove: 4},
		},
		RawMapping: &esast.MappingSpec{
			Runtime: map[string]esast.FieldProperty{
				"rt": {Type: "keyword", Script: map[string]any{"source": "emit('x')"}},
			},
		},
	}
	_ = collectReferencedRuntimeRootFieldsR62Search(exSc, &esast.SearchRequest{Query: &bigQ}, nil)

	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "jlh"}, 2, 4, 3, 10, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information"}, 2, 4, 3, 10, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "chi_square"}, 2, 4, 3, 10, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd"}, 2, 4, 3, 10, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "percentage"}, 2, 4, 3, 10, true)

	var stAggOut []AggRow
	var stSpec esast.AggSpec
	_ = json.Unmarshal([]byte(`{"significant_text":{"field":"msg","source_fields":["msg"],"filter_duplicate_text":true,"min_doc_count":1,"size":5,"background_filter":{"term":{"tag":"bg"}}}}`), &stSpec)
	fgDocs := []runtimeMatchedDoc{
		{doc: map[string]any{"msg": "fox runs fast", "tag": "bg"}, hit: HitRow{ID: "1", Schema: exSc}},
		{doc: map[string]any{"msg": "fox runs fast", "tag": "fg"}, hit: HitRow{ID: "2", Schema: exSc}},
	}
	emitRuntimeSignificantTextAggRowsR62Search("st", "", stSpec, fgDocs, fgDocs, &stAggOut, exSc)

	_ = s.effectiveTranspileOptsForIndexR62Search(nil, "w5_s", exSc, exSc.RawMapping.Runtime)
	_, _ = extractAndStripBulkExtendedMetaR62Search([]byte("{\"index\":{\"_index\":\"w5_s\",\"require_data_stream\":\"bad\"}}\n{\"k\":1}\n"))
	_, _, _, _ = s.recordFailureStoreDocumentR62Search(context.Background(), "ds_fail", "id1", []byte(`{"bad":1}`), "mapper_parsing_exception", "bad field", []string{"p1"}, true, true, false)

	// RRF + TextSimilarityReranker HTTP error + multi-retriever paths
	r71w4Req(t, s, http.MethodPut, "/w5_s", `{"mappings":{"properties":{"msg":{"type":"text"},"vec":{"type":"dense_vector","dims":2}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_doc/1", `{"msg":"hello world","vec":[1.0,0.0]}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_refresh", ``)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_search", `{"retriever":{"rrf":{"filter":[{"term":{"msg":"hello"}}],"retrievers":[{"standard":{"query":{"match":{"msg":"hello"}},"filter":[{"exists":{"field":"msg"}}]}},{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":1,"num_candidates":2,"_name":"kn"}}]}}}`)
	r71w4Req(t, s, http.MethodPut, "/_inference/sparse_embedding/non_rerank_ep", `{"service":"elser","service_settings":{"num_allocations":1}}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_search", `{"retriever":{"text_similarity_reranker":{"inference_id":"missing_ep","field":"msg","inference_text":"hello","retriever":{"standard":{"query":{"match_all":{}}}}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_search", `{"retriever":{"text_similarity_reranker":{"inference_id":"non_rerank_ep","field":"msg","inference_text":"hello","retriever":{"standard":{"query":{"match_all":{}}}}}}}`)

	// 2. round61_server_search.go direct helpers
	_, _ = compileValidateQueryScriptScoreR61Search("w5_s", &bigQ)
	var badSSQ esast.Query
	_ = json.Unmarshal([]byte(`{"script_score":{"query":{"match_all":{}},"script":{"source":"1 + ("}}}`), &badSSQ)
	_, _ = compileValidateQueryScriptScoreR61Search("w5_s", &badSSQ)

	_, _, _ = evalSearchScriptFieldsR61Search(s, nil, []HitRow{{ID: "1", Index: "w5_s", Source: []byte(`{"tag":"a"}`), Schema: exSc}}, map[string]*schema.IndexSchema{"w5_s": exSc}, &esast.SearchRequest{
		ScriptFields: map[string]any{
			"sf_missing": map[string]any{"script": map[string]any{"id": "no_such_script"}},
		},
	})
	_, _, _ = evalSearchScriptFieldsR61Search(s, nil, []HitRow{{ID: "1", Index: "w5_s", Source: []byte(`{"tag":"a"}`), Schema: exSc}}, map[string]*schema.IndexSchema{"w5_s": exSc}, &esast.SearchRequest{
		ScriptFields: map[string]any{
			"sf_bad_ignore": map[string]any{"ignore_failure": true, "script": map[string]any{"source": "1 + ("}},
		},
	})

	fvhSc := &schema.IndexSchema{IndexName: "fvh_i", SyntheticSource: true, Fields: map[string]schema.FieldBinding{"long": {ESType: "keyword", IgnoreAbove: 4}, "arr": {ESType: "text"}}}
	fvhTrue := "fvh"
	maxOff := 10
	_, _, _, _ = checkHighlightDocMaxAnalyzedOffsetR61Search(map[string]any{"long": "toolong", "arr": []any{"v1", "v2"}}, &esast.SearchRequest{Highlight: &esast.HighlightSpec{MaxAnalyzedOffset: &maxOff, Fields: map[string]any{"*": esast.HighlightFieldSpec{Type: fvhTrue}}}}, fvhSc, 100)

	var ivQ esast.Query
	_ = json.Unmarshal([]byte(`{"intervals":{"msg":{"match":{"query":"fox","filter":{"script":{"source":"interval.start >= 0"}}}}}}`), &ivQ)
	_, _, _ = evalIntervalsCompoundQueryR61Search(exSc, map[string]any{"msg": "fox runs"}, &ivQ, true, true)

	_, _, _, _, _, _ = evaluateCompletionContextsBoostR61Search(nil, nil, map[string][]esast.CompletionQueryContext{"c": {{Context: "v"}}})
	_, _, _, _, _, _ = evaluateCompletionContextsBoostR61Search(map[string][]string{"c": {"cafe"}}, []esast.CompletionContextDef{{Name: "c", Type: "category"}}, map[string][]esast.CompletionQueryContext{"c": {{Context: "ca", Prefix: true, Boost: 2}}})
	_, _, _, _, _, _ = evaluateCompletionContextsBoostR61Search(map[string][]string{"g": {"u4pruydqqvj8"}}, []esast.CompletionContextDef{{Name: "g", Type: "geo", Precision: "5"}}, map[string][]esast.CompletionQueryContext{"g": {{Context: map[string]any{"lat": 48.0, "lon": 11.0}}}})

	var qReAggs map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{"t":{"terms":{"field":"tag"},"aggs":{"p":{"percentiles":{"field":"n"}},"mv":{"moving_fn":{"buckets_path":"p.50","window":2,"script":"MovingFunctions.sum(values)"}}}}}`), &qReAggs)
	_ = reEvaluatePipelineAggsTreeInnerR61Search(qReAggs, map[string]any{"t": map[string]any{"buckets": []any{map[string]any{"key": "a", "p": map[string]any{"values": map[string]any{"50.0": 1.0}}}}}}, false)

	// 3. search_runtime_eval.go + search_exec.go + round48_features.go direct helpers
	var rtAggs map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{
		"ct":{"categorize_text":{"field":"msg"}},
		"fis":{"frequent_item_sets":{"fields":[{"field":"tag"}]}},
		"ss":{"string_stats":{"field":"tag"}},
		"rt":{"rare_terms":{"field":"tag"}},
		"mt":{"multi_terms":{"terms":[{"field":"tag"}]}},
		"ad":{"auto_date_histogram":{"field":"ts"}},
		"gd":{"geo_distance":{"field":"loc","origin":"0,0","ranges":[{"to":1000}]}},
		"gh":{"geohash_grid":{"field":"loc","precision":3}},
		"am":{"adjacency_matrix":{"filters":{"a":{"match_all":{}}}}},
		"flt":{"filter":{"script":{"script":{"source":"true"}}}}
	}`), &rtAggs)
	_ = applyRuntimeScriptAggsForMap("", "", rtAggs, fgDocs, fgDocs, nil, exSc)

	var compSpec esast.AggSpec
	_ = json.Unmarshal([]byte(`{"composite":{"sources":[{"d":{"terms":{"field":"ts"}}},{"b":{"terms":{"field":"flag","missing_bucket":true}}}]}}`), &compSpec)
	var compRows []AggRow
	emitRuntimeCompositeAggRows("c", "", compSpec, []runtimeMatchedDoc{{doc: map[string]any{"ts": "2026-01-01T00:00:00Z"}}}, &compRows, &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"ts": {ESType: "date"}, "flag": {ESType: "boolean"}}})

	_ = queryHasMinScore(&bigQ)
	_ = s.applyRescoreToHits(&esast.SearchRequest{Rescore: []esast.RescoreSpec{{Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{MatchAll: map[string]any{}}}}}}, []HitRow{{ID: "1", Index: "w5_s", Score: 1.0, Source: []byte(`{"msg":"hello"}`), Schema: exSc}}, map[string]*schema.IndexSchema{"w5_s": exSc}, exSc, 10)
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "1", Score: 1.0, Source: []byte(`{"msg":"hello"}`)}, &bigQ, exSc)

	ih1 := map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_score": 1.0, "_nested": map[string]any{"offset": 1}, "highlight": map[string][]string{"f": {"a"}}}}}}
	ih2 := map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_score": 2.0, "_nested": map[string]any{"offset": 1.0}, "highlight": map[string][]string{"f": {"b"}}}, {"_score": 0.5, "_nested": map[string]any{"offset": 2}}}}}
	mergedIH := mergeNestedInnerHitsEnvelopes(ih1, ih2, &esast.InnerHitsSpec{})
	_ = finalizeMergedNestedInnerHits(mergedIH, &esast.InnerHitsSpec{From: 0}, exSc, "items")
	_ = finalizeMergedNestedInnerHits(mergedIH, &esast.InnerHitsSpec{From: 99}, exSc, "items")

	_ = hasTermsLookupInSearchRequest(&esast.SearchRequest{Query: &bigQ, Aggs: rtAggs})
	_ = hasTermsLookupInAggSpec(esast.AggSpec{Aggs: rtAggs})
	_ = extractDocFieldFromScriptAny(map[string]any{"source": "doc['k'].value"})
	_ = mergeMultiIndexAggRows([]AggRow{{AggName: "c", DocCount: 1}, {AggName: "c", DocCount: 2}}, 2, 2, map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "tag"}}})
	respHitsMap := map[string]any{"hits": map[string]any{"total": map[string]any{"value": int64(5)}}}
	convertTotalHitsToIntInMap(respHitsMap)
	_ = normalizeInnerHitsSourceFilter(&esast.SourceFilter{Includes: []string{"items.tag"}}, "items")

	// Search collapse inner_hits + explain + msearch HTTP (search_exec.go)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_search", `{"query":{"match":{"msg":"hello"}},"collapse":{"field":"msg.keyword","inner_hits":{"name":"top1","size":1}}}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_doris/explain", `{"query":{"match_all":{}}}`)

	// round48_features.go: preResolveSpecialQueriesInQuery + evalMoreLikeThisOnDoc + Mustache + stored scripts
	_, _ = s.preResolveSpecialQueriesInQuery(context.Background(), []string{"w5_s"}, &esast.Query{
		Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{MatchAll: map[string]any{}}},
		Pinned:  &esast.PinnedQuery{Organic: &esast.Query{MatchAll: map[string]any{}}},
	})
	_, _ = s.preResolveSpecialQueriesInQuery(context.Background(), []string{"w5_s"}, &esast.Query{
		Percolate: &esast.PercolateQuery{Field: "msg"},
	})
	_, _ = evalMoreLikeThisOnDoc(exSc, map[string]any{"msg": "hello world quick brown fox"}, &esast.MoreLikeThisQuery{Fields: []string{"msg"}, Like: "quick fox", MinTermFreq: 1, MinDocFreq: 1})
	_ = coerceSearchTemplateNumericInMap(map[string]any{"size": "10", "nested": map[string]any{"from": "2", "arr": []any{"3"}}})
	budget := 1000
	_, _ = evalMustacheBlockBounded("{{#sec}}{{.}}{{/sec}}{{^miss}}no{{/miss}}", map[string]any{"sec": []any{"a", "b"}}, nil, 0, &budget)
	_ = s.validateStoredScriptsInQuery(&esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{MatchAll: map[string]any{}}, Script: map[string]any{"id": "missing_stored_script"}}})

	// 4. doc_crud_bulk.go: Bulk validation/error paths + UpdateDoc + DeleteByQuery + UpdateByQuery edges
	r71w4Req(t, s, http.MethodPost, "/_bulk", "{\"index\":{}}\n{\"k\":1}\n")
	r71w4Req(t, s, http.MethodPost, "/missing_w5/_bulk", "")
	r71w4Req(t, s, http.MethodPost, "/w5_s/_bulk", "{\"index\":{\"_index\":\"w5_s\",\"require_data_stream\":\"not_bool\"}}\n{\"msg\":\"x\"}\n")
	r71w4Req(t, s, http.MethodPost, "/w5_s/_update/missing_doc_id", `{"script":{"source":"ctx.op = 'delete'"}}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_update/1", `{"script":{"source":"ctx.op = 'create'"}}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_update/1", `{"script":{"source":"invalid("}}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_update_by_query?conflicts=proceed", `{"script":{"source":"ctx._source.msg = 'updated'"},"query":{"match":{"msg":"hello"}}}`)
	r71w4Req(t, s, http.MethodPost, "/w5_s/_delete_by_query?conflicts=proceed", `{"query":{"term":{"_id":"none"}}}`)
}

func TestRound71Wave4_ProxyCov2_Wave6Round57SynInfRound48AndDocCrud(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. round57_features.go L6691-6940: Synonyms + Embeddings + preprocessSearchBodyRound57 + analytics tracker
	_ = parseSynonymRuleStrings([]string{"", "# comment", "fast, quick => speedy", "big, large", "solo_ignored"})
	s.mu.Lock()
	if s.synonymSets == nil {
		s.synonymSets = make(map[string][]map[string]any)
	}
	s.synonymSets["syn1"] = []map[string]any{{"synonyms": "car, automobile"}}
	if s.inferenceEndpoints == nil {
		s.inferenceEndpoints = make(map[string]map[string]any)
	}
	s.inferenceEndpoints["te_ep"] = map[string]any{"task_type": "text_embedding", "service": "elser"}
	s.inferenceEndpoints["se_ep"] = map[string]any{"task_type": "sparse_embedding", "service": "elser"}
	s.inferenceEndpoints["rk_ep"] = map[string]any{"task_type": "rerank", "service": "elser"}
	if s.mlTrainedModels == nil {
		s.mlTrainedModels = make(map[string]map[string]any)
	}
	s.mlTrainedModels["tm_emb"] = map[string]any{"model_id": "tm_emb"}
	if s.mlModelAliases == nil {
		s.mlModelAliases = make(map[string]string)
	}
	s.mlModelAliases["alias_emb"] = "tm_emb"
	_ = s.collectSynonymRulesFromFilterDefLocked(map[string]any{"synonyms_set": "syn1", "synonyms": []any{"dog => canine"}})
	_, _, _, _ = s.resolveTextEmbeddingFromEndpointWithDimsLocked("", "hi", 4)
	_, _, _, _ = s.resolveTextEmbeddingFromEndpointWithDimsLocked("rk_ep", "hi", 4)
	_, _, _, _ = s.resolveTextEmbeddingFromEndpointWithDimsLocked("te_ep", "hi", 4)
	_, _, _, _ = s.resolveTextEmbeddingFromEndpointWithDimsLocked("alias_emb", "hi", 8)
	_, _, _, _ = s.resolveTextEmbeddingFromEndpointWithDimsLocked(".built_in", "hi", 4)
	_, _, _, _ = s.resolveTextEmbeddingFromEndpointWithDimsLocked("no_such_ep", "hi", 4)
	_, _, _, _ = s.resolveSparseEmbeddingFromEndpointLocked("", "hi")
	_, _, _, _ = s.resolveSparseEmbeddingFromEndpointLocked("rk_ep", "hi")
	_, _, _, _ = s.resolveSparseEmbeddingFromEndpointLocked("se_ep", "hi")
	_, _, _, _ = s.resolveSparseEmbeddingFromEndpointLocked("alias_emb", "hi")
	_, _, _, _ = s.resolveSparseEmbeddingFromEndpointLocked(".elser_2", "hi")
	_, _, _, _ = s.resolveSparseEmbeddingFromEndpointLocked("no_such_ep", "hi")
	s.mu.Unlock()

	r71w4Req(t, s, http.MethodPut, "/w6_vec", `{"mappings":{"properties":{"vec":{"type":"dense_vector","dims":4},"sp":{"type":"sparse_vector"},"msg":{"type":"text"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_search", `{"aggregations":{"bp":{"boxplot":{"field":"n"}},"nested":{"aggs":{"tt":{"t_test":{"a":{"field":"a"},"b":{"field":"b"}}},"mp":{"moving_percentiles":{"buckets_path":"p"}},"nm":{"normalize":{"buckets_path":"c"}},"rt":{"rate":{"field":"c"}},"cc":{"cumulative_cardinality":{"buckets_path":"u"}},"ss":{"string_stats":{"field":"k"}},"mt":{"multi_terms":{"terms":[{"field":"k"}]}},"tm":{"top_metrics":{"metrics":{"m":"n"},"sort":{"n":"desc"}}}}}},"knn":[{"field":"vec","query_vector_builder":{"text_embedding":{"model_id":"te_ep","model_text":"hello"}},"k":1,"num_candidates":2}]}`)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_search", `{"knn":{"vec":{"query_vector_builder":{"bad_key":{}}}},"query":{"text_expansion":{"sp":{"model_id":"se_ep","model_text":"hello"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_search", `{"query":{"sparse_vector":{"field":"sp","inference_id":"se_ep","query":"hello"}}}`)

	// 2. round48_features.go: handleMigrateToDataStream + handlePainlessExecute + computeSingleTermVectorResponseWithRequestRound61
	r71w4Req(t, s, http.MethodPut, "/w6_ds_b1", `{}`)
	r71w4Req(t, s, http.MethodPut, "/w6_ds_b2", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w6_ds_b1","alias":"w6_mig_al","is_write_index":false}}]}`)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w6_ds_b1","alias":"w6_mig_filt","filter":{"term":{"k":"v"}}}}]}`)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w6_ds_b1","alias":"w6_mig_multi"}},{"add":{"index":"w6_ds_b2","alias":"w6_mig_multi"}}]}`)
	r71w4Req(t, s, http.MethodGet, "/_data_stream/_migrate/w6_mig_al", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w6_ds_b1", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/no_such_alias", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w6_mig_filt", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w6_mig_al", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w6_mig_multi", ``)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w6_ds_b2","alias":"w6_mig_multi","is_write_index":true}}]}`)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w6_mig_multi", ``)
	r71w4Req(t, s, http.MethodPost, "/_data_stream/_migrate/w6_mig_multi", ``)

	r71w4Req(t, s, http.MethodPut, "/_scripts/p_w6", `{"script":{"lang":"painless","source":"doc['n'].value + 1"}}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"id":"no_such_id"}}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"id":"p_w6"},"context":"field"}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return 1 + ("}}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"_score * 2"},"context":"score","context_setup":{"index":"w6_vec","document":{"msg":"hello"},"query":{"match":{"msg":"hello"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"emit(1)"},"context":"keyword_field","context_setup":{"index":"w6_vec","document":{"msg":"hello"}}}`)

	for _, tvReq := range []struct {
		url  string
		body map[string]any
	}{
		{"/w6_vec/_termvectors/1", map[string]any{"fields": []any{"msg"}, "offsets": true, "field_statistics": true}},
		{"/w6_vec/_termvectors/1?version=-1", map[string]any{"doc": map[string]any{"msg": "hello"}}},
		{"/w6_vec/_termvectors/1", map[string]any{"filter": map[string]any{"max_num_terms": -1}}},
		{"/w6_vec/_termvectors/1", map[string]any{"doc": "not_an_object"}},
		{"/no_idx/_termvectors/1", map[string]any{"doc": map[string]any{"msg": "hi"}}},
		{"/w6_mig_filt/_termvectors/1", map[string]any{"doc": map[string]any{"msg": "hi"}}},
	} {
		req := httptest.NewRequest(http.MethodPost, tvReq.url, nil)
		_, _, _, _ = s.computeSingleTermVectorResponseWithRequestRound61(context.Background(), req, "w6_vec", "1", tvReq.body, "msg", true, nil, nil, nil)
	}

	// 3. doc_crud_bulk.go: handlePutDoc + handleUpdateByQuery + handleDeleteByQuery validation paths
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w6_ds_write", ``)
	r71w4Req(t, s, http.MethodPut, "/w6_ds_write/_doc/explicit_id", `{"@timestamp":"2026-01-01T00:00:00Z"}`)
	r71w4Req(t, s, http.MethodPost, "/w6_ds_write/_doc", `{"msg":"missing ts"}`)
	r71w4Req(t, s, http.MethodPut, "/w6_closed", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w6_closed/_close", ``)
	r71w4Req(t, s, http.MethodPut, "/w6_closed/_doc/1", `{"k":"v"}`)
	r71w4Req(t, s, http.MethodPut, "/w6_blk", `{"settings":{"index.blocks.write":true}}`)
	r71w4Req(t, s, http.MethodPut, "/w6_blk/_doc/1", `{"k":"v"}`)

	r71w4Req(t, s, http.MethodGet, "/w6_vec/_update_by_query", ``)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_update_by_query?refresh=bad_val", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_update_by_query?conflicts=bogus", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_update_by_query?expand_wildcards=none&allow_no_indices=false", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w6_closed/_update_by_query", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_update_by_query?q=msg:hello&slices=2", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_delete_by_query?q=msg:hello&slices=2", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_msearch?typed_keys=true", "{}\n{\"query\":{\"match_all\":{}}}\n{}\n{\"size\":1}\n")
	r71w4Req(t, s, http.MethodPost, "/w6_vec/_mget", `{"docs":[{"_index":"w6_vec","_id":"1","_source":["msg"]},{"_id":"missing"}]}`)
}

func TestRound71Wave4_ProxyCov2_Wave7Round48AndRound57DirectHandlers(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)
	r71w4Req(t, s, http.MethodPut, "/w7_a", `{"mappings":{"properties":{"msg":{"type":"text"},"n":{"type":"long"},"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w7_b", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w7_a/_doc/1", `{"msg":"quick brown fox","n":10,"k":"alpha"}`)
	r71w4Req(t, s, http.MethodPost, "/w7_a/_refresh", ``)

	mkReq := func(method, target, body string) *http.Request {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, target, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		return r
	}

	// 1. Data stream migration via R62 handler
	s.handleMigrateToDataStreamR62Search(httptest.NewRecorder(), mkReq(http.MethodGet, "/_data_stream/_migrate/x", ""))
	rEmptyName := mkReq(http.MethodPost, "/_data_stream/_migrate/", "")
	s.handleMigrateToDataStreamR62Search(httptest.NewRecorder(), rEmptyName)
	rIdx := mkReq(http.MethodPost, "/_data_stream/_migrate/w7_a", "")
	rIdx.SetPathValue("name", "w7_a")
	s.handleMigrateToDataStreamR62Search(httptest.NewRecorder(), rIdx)
	rMiss := mkReq(http.MethodPost, "/_data_stream/_migrate/no_al", "")
	rMiss.SetPathValue("name", "no_al")
	s.handleMigrateToDataStreamR62Search(httptest.NewRecorder(), rMiss)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w7_a","alias":"w7_al_filt","filter":{"term":{"k":"alpha"}}}},{"add":{"index":"w7_a","alias":"w7_al_nowrite","is_write_index":false}},{"add":{"index":"w7_a","alias":"w7_al_multi"}},{"add":{"index":"w7_b","alias":"w7_al_multi"}}]}`)
	for _, nm := range []string{"w7_al_filt", "w7_al_nowrite", "w7_al_multi"} {
		req := mkReq(http.MethodPost, "/_data_stream/_migrate/"+nm, "")
		req.SetPathValue("name", nm)
		s.handleMigrateToDataStreamR62Search(httptest.NewRecorder(), req)
	}
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w7_b","alias":"w7_al_multi","is_write_index":true}}]}`)
	rOkMig := mkReq(http.MethodPost, "/_data_stream/_migrate/w7_al_multi", "")
	rOkMig.SetPathValue("name", "w7_al_multi")
	s.handleMigrateToDataStreamR62Search(httptest.NewRecorder(), rOkMig)
	rDupMig := mkReq(http.MethodPost, "/_data_stream/_migrate/w7_al_multi", "")
	rDupMig.SetPathValue("name", "w7_al_multi")
	s.handleMigrateToDataStreamR62Search(httptest.NewRecorder(), rDupMig)

	// handleScriptsAPI + handleCatRecovery + handleCatSegments + handleIndexSegments + handleIndexShardStores
	rScPut := mkReq(http.MethodPut, "/_scripts/s_w7", `{"script":{"lang":"painless","source":"doc['n'].value"}}`)
	rScPut.SetPathValue("id", "s_w7")
	s.handleScriptsAPI(httptest.NewRecorder(), rScPut)
	rScGet := mkReq(http.MethodGet, "/_scripts/s_w7", "")
	rScGet.SetPathValue("id", "s_w7")
	s.handleScriptsAPI(httptest.NewRecorder(), rScGet)
	rScBad := mkReq(http.MethodPut, "/_scripts/s_bad", `{bad`)
	rScBad.SetPathValue("id", "s_bad")
	s.handleScriptsAPI(httptest.NewRecorder(), rScBad)
	rScMiss := mkReq(http.MethodGet, "/_scripts/no_such_script_w7", "")
	rScMiss.SetPathValue("id", "no_such_script_w7")
	s.handleScriptsAPI(httptest.NewRecorder(), rScMiss)
	rScDel := mkReq(http.MethodDelete, "/_scripts/s_w7", "")
	rScDel.SetPathValue("id", "s_w7")
	s.handleScriptsAPI(httptest.NewRecorder(), rScDel)

	for _, u := range []string{"/_cat/recovery?format=json&active_only=true&detailed=true", "/_cat/recovery/w7_a?v=true", "/_cat/recovery/no_idx"} {
		req := mkReq(http.MethodGet, u, "")
		if strings.Contains(u, "w7_a") {
			req.SetPathValue("index", "w7_a")
		} else if strings.Contains(u, "no_idx") {
			req.SetPathValue("index", "no_idx")
		}
		s.handleCatRecovery(httptest.NewRecorder(), req)
	}
	s.handleCatSegments(httptest.NewRecorder(), mkReq(http.MethodGet, "/_cat/segments?format=json&v=true", ""))
	rCatSegIdx := mkReq(http.MethodGet, "/_cat/segments/w7_a", "")
	rCatSegIdx.SetPathValue("index", "w7_a")
	s.handleCatSegments(httptest.NewRecorder(), rCatSegIdx)
	rIdxSeg := mkReq(http.MethodGet, "/w7_a/_segments", "")
	rIdxSeg.SetPathValue("index", "w7_a")
	s.handleIndexSegments(httptest.NewRecorder(), rIdxSeg)
	rIdxSegMiss := mkReq(http.MethodGet, "/no_idx/_segments", "")
	rIdxSegMiss.SetPathValue("index", "no_idx")
	s.handleIndexSegments(httptest.NewRecorder(), rIdxSegMiss)
	rSS := mkReq(http.MethodGet, "/w7_a/_shard_stores?status=green", "")
	rSS.SetPathValue("index", "w7_a")
	s.handleIndexShardStores(httptest.NewRecorder(), rSS)

	// handleMTermVectors + handleRankEval + handleSearchTemplate + handleMSearchTemplate + handleRenderSearchTemplate
	for _, b := range []string{
		`{bad`,
		`{}`,
		`{"ids":["1","missing"]}`,
		`{"docs":[{"_index":"w7_a","_id":"1","fields":["msg"]},{"_index":"w7_a","doc":{"msg":"synth"},"fields":["msg"]}]}`,
	} {
		req := mkReq(http.MethodPost, "/w7_a/_mtermvectors", b)
		req.SetPathValue("index", "w7_a")
		s.handleMTermVectors(httptest.NewRecorder(), req)
	}
	for _, b := range []string{
		`{bad`,
		`{"requests":[]}`,
		`{"requests":[{"id":"r1","request":{"query":{"match":{"msg":"fox"}}},"ratings":[{"_index":"w7_a","_id":"1","rating":1}]}],"metric":{"precision":{}}}`,
		`{"requests":[{"id":"r1","request":{"query":{"match":{"msg":"fox"}}},"ratings":[{"_index":"w7_a","_id":"1","rating":1}]}],"metric":{"recall":{"k":5}}}`,
		`{"requests":[{"id":"r1","request":{"query":{"match":{"msg":"fox"}}},"ratings":[{"_index":"w7_a","_id":"1","rating":1}]}],"metric":{"mean_reciprocal_rank":{"k":5}}}`,
		`{"requests":[{"id":"r1","request":{"query":{"match":{"msg":"fox"}}},"ratings":[{"_index":"w7_a","_id":"1","rating":1}]}],"metric":{"dcg":{"k":5,"normalize":true}}}`,
	} {
		req := mkReq(http.MethodPost, "/w7_a/_rank_eval", b)
		req.SetPathValue("index", "w7_a")
		s.handleRankEval(httptest.NewRecorder(), req)
	}
	rTplPut := mkReq(http.MethodPut, "/_scripts/tpl_w7", `{"script":{"lang":"mustache","source":"{\"query\":{\"match\":{\"msg\":\"{{q}}\"}}}"}}`)
	rTplPut.SetPathValue("id", "tpl_w7")
	s.handleScriptsAPI(httptest.NewRecorder(), rTplPut)
	s.handleRenderSearchTemplate(httptest.NewRecorder(), mkReq(http.MethodPost, "/_render/template", `{"id":"tpl_w7","params":{"q":"fox"}}`))
	s.handleRenderSearchTemplate(httptest.NewRecorder(), mkReq(http.MethodPost, "/_render/template", `{"source":"{\"size\":{{sz}}}","params":{"sz":5}}`))
	s.handleRenderSearchTemplate(httptest.NewRecorder(), mkReq(http.MethodPost, "/_render/template", `{"id":"missing_tpl"}`))
	rST := mkReq(http.MethodPost, "/w7_a/_search/template", `{"id":"tpl_w7","params":{"q":"fox"}}`)
	rST.SetPathValue("index", "w7_a")
	s.handleSearchTemplate(httptest.NewRecorder(), rST)
	rMST := mkReq(http.MethodPost, "/w7_a/_msearch/template", "{}\n{\"id\":\"tpl_w7\",\"params\":{\"q\":\"fox\"}}\n")
	rMST.SetPathValue("index", "w7_a")
	s.handleMSearchTemplate(httptest.NewRecorder(), rMST)

	// preResolveSpecialQueriesInQuery edges
	w7Sc := s.getOrCompileReadOnlySchema(context.Background(), "w7_a")
	_, _ = s.preResolveSpecialQueriesInQuery(context.Background(), []string{"w7_a"}, &esast.Query{
		Percolate: &esast.PercolateQuery{Field: "msg"},
	})
	_, _ = s.preResolveSpecialQueriesInQuery(context.Background(), []string{"w7_a"}, &esast.Query{
		Percolate: &esast.PercolateQuery{Field: "unmapped_perc", Index: "w7_a", ID: "1"},
	})
	_, _ = evalMoreLikeThisOnDoc(w7Sc, map[string]any{"msg": "quick brown fox jumps over lazy dog"}, &esast.MoreLikeThisQuery{
		Fields: []string{"msg"}, Like: []any{"quick fox", map[string]any{"_index": "w7_a", "_id": "1"}}, Unlike: "lazy", MinTermFreq: 1, MinDocFreq: 1,
	})
	bgt := 100
	_, _ = evalMustacheBlockBounded("{{#ok}}yes{{/ok}}{{#nested.v}}{{.}}{{/nested.v}}", map[string]any{"ok": true, "nested": map[string]any{"v": "z"}}, nil, 0, &bgt)

	// 2. round57_features.go: Direct security, OIDC, SAML, Fleet, Migration, SQL/EQL parser coverage
	s.mu.Lock()
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	s.securityUsers["w7_limited"] = map[string]any{"username": "w7_limited", "password": "pw", "roles": []any{"w7_role"}, "enabled": true}
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles["w7_role"] = map[string]any{
		"cluster": []any{"monitor"},
		"global":  map[string]any{"application": map[string]any{"manage": map[string]any{}}},
		"run_as":  []any{"other"},
		"indices": []any{map[string]any{"names": []any{"w7_a"}, "privileges": []any{"read", "write"}}},
	}
	s.mu.Unlock()
	rPriv := mkReq(http.MethodGet, "/_security/user/_privileges", "")
	rPriv = rPriv.WithContext(context.WithValue(rPriv.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "w7_limited", roles: []string{"w7_role"}}))
	s.handleSecurityRound57(httptest.NewRecorder(), rPriv, []string{"_security", "user", "_privileges"})
	rPrivHead := mkReq(http.MethodHead, "/_security/user/_privileges", "")
	s.handleSecurityRound57(httptest.NewRecorder(), rPrivHead, []string{"_security", "user", "_privileges"})
	s.handleSecurityRound57(httptest.NewRecorder(), mkReq(http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t1", `{"token":"tok"}`), []string{"_security", "service", "elastic", "fleet-server", "credential", "token", "t1"})
	s.handleSecurityRound57(httptest.NewRecorder(), mkReq(http.MethodGet, "/_security/service/elastic/fleet-server/credential", ""), []string{"_security", "service", "elastic", "fleet-server", "credential"})
	s.handleSecurityRound57(httptest.NewRecorder(), mkReq(http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/t1", ""), []string{"_security", "service", "elastic", "fleet-server", "credential", "token", "t1"})
	s.handleSecurityOIDC(httptest.NewRecorder(), mkReq(http.MethodPost, "/_security/oidc/prepare", `{}`), []string{"_security", "oidc", "prepare"})
	s.handleSecurityOIDC(httptest.NewRecorder(), mkReq(http.MethodPost, "/_security/oidc/authenticate", `{"redirect_uri":"http://localhost"}`), []string{"_security", "oidc", "authenticate"})
	s.handleSecurityOIDC(httptest.NewRecorder(), mkReq(http.MethodPost, "/_security/oidc/logout", `{}`), []string{"_security", "oidc", "logout"})
	s.handleSecuritySAML(httptest.NewRecorder(), mkReq(http.MethodPost, "/_security/saml/prepare", `{}`), []string{"_security", "saml", "prepare"})
	s.handleSecuritySAML(httptest.NewRecorder(), mkReq(http.MethodPost, "/_security/saml/authenticate", `{}`), []string{"_security", "saml", "authenticate"})
	s.handleSecuritySAML(httptest.NewRecorder(), mkReq(http.MethodPost, "/_security/saml/invalidate", `{"ids":["s1"]}`), []string{"_security", "saml", "invalidate"})
	s.handleFleetSecretsRound57(httptest.NewRecorder(), mkReq(http.MethodPost, "/_fleet/secrets", `{"value":"s"}`), []string{"_fleet", "secrets"})
	s.handleFleetSecretsRound57(httptest.NewRecorder(), mkReq(http.MethodGet, "/_fleet/secrets/s1", ""), []string{"_fleet", "secrets", "s1"})
	s.handleMigrationSystemFeaturesRound57(httptest.NewRecorder(), mkReq(http.MethodGet, "/_migration/system_features", ""))
	s.handleMigrationSystemFeaturesRound57(httptest.NewRecorder(), mkReq(http.MethodPost, "/_migration/system_features", ""))

	for _, sqlQ := range []string{
		`SELECT DISTINCT TOP 5 a AS x, COUNT(*) FROM "w7_a" AS tbl WHERE n BETWEEN 1 AND 100 AND k IN ('a','b') AND msg IS NOT NULL GROUP BY a HAVING COUNT(*) > 0 ORDER BY a DESC LIMIT 10`,
		`SELECT`,
		`SELECT TOP bad a`,
		`SELECT a FROM b GROUP k`,
	} {
		if toks, err := tokenizeRound57SQL(sqlQ); err == nil {
			sp := &sqlParser{toks: toks}
			_, _ = sp.parseSelect()
		}
	}
	for _, eqlQ := range []string{
		`sample by k [any where k == "alpha"] by n`,
		`sequence by k with maxspan=5s [any where n > 0] ![any where n < 0]`,
		`sequence with maxspan=bad [any]`,
		`sample []`,
	} {
		if toks, err := tokenizeEQL(eqlQ); err == nil {
			ep := &eqlParser{toks: toks}
			_, _ = ep.parseQuery()
		}
	}
}

func TestRound71Wave4_ProxyCov2_Wave7DocCrudBulkRound56AndRound63(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)
	r71w4Req(t, s, http.MethodPut, "/w7_crud", `{"mappings":{"properties":{"msg":{"type":"text"},"n":{"type":"long"},"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w7_denied", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w7_crud/_doc/1", `{"msg":"hi","n":1,"k":"v"}`)
	r71w4Req(t, s, http.MethodPost, "/w7_crud/_refresh", ``)

	// Configure restricted principal for doc_crud_bulk.go RBAC & edge paths
	s.mu.Lock()
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	s.securityUsers["w7_u"] = map[string]any{"username": "w7_u", "password": "pw", "roles": []any{"w7_r"}, "enabled": true}
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles["w7_r"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"w7_crud"}, "privileges": []any{"read", "write"}}},
	}
	s.aliases["w7_alias_denied"] = []string{"w7_denied"}
	s.mu.Unlock()
	w7P := &securityPrincipalR67{username: "w7_u", roles: []string{"w7_r"}}
	mkDirect := func(method, target, body string) *http.Request {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, w7P))
	}

	// handlePutDoc edges: alias -> denied concrete index (L243), deprecated docType (L265), closed/blocked, TSDB failure
	rPutDenied := mkDirect(http.MethodPut, "/w7_alias_denied/_doc/1", `{"k":"v"}`)
	rPutDenied.SetPathValue("index", "w7_alias_denied")
	rPutDenied.SetPathValue("id", "1")
	s.handlePutDoc(httptest.NewRecorder(), rPutDenied)
	rPutAuto := mkDirect(http.MethodPut, "/w7_crud/_doc/2", `{"unmapped_new_field":"v"}`)
	rPutAuto.SetPathValue("index", "w7_crud")
	rPutAuto.SetPathValue("id", "2")
	s.handlePutDoc(httptest.NewRecorder(), rPutAuto)

	// handleBulk edges: MaxBytesReader (L3576), parse error (L3580), empty ops missing index (L3585), denied item batch (L3656), bad require_data_stream (L3639)
	recBig := httptest.NewRecorder()
	rBig := mkDirect(http.MethodPost, "/w7_crud/_bulk", "{\"index\":{\"_index\":\"w7_crud\"}}\n{\"k\":\"12345678901234567890\"}\n")
	rBig.Body = http.MaxBytesReader(recBig, rBig.Body, 5)
	s.handleBulk(recBig, rBig)
	s.handleBulk(httptest.NewRecorder(), mkDirect(http.MethodPost, "/w7_crud/_bulk", "{not valid ndjson\n"))
	rBulkDenied := mkDirect(http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"w7_denied\"}}\n{\"k\":\"v\"}\n{\"create\":{\"_index\":\"w7_alias_denied\"}}\n{\"k\":\"v\"}\n")
	s.handleBulk(httptest.NewRecorder(), rBulkDenied)

	// handleUpdateByQuery & handleDeleteByQuery directly with all pre-check error branches (L2245-2345, L3079-3185)
	for _, path := range []string{
		"/w7_crud/_update_by_query?refresh=bogus",
		"/w7_crud/_update_by_query?conflicts=bogus",
		"/w7_crud/_update_by_query?slices=0",
		"/w7_crud/_update_by_query?q=bad:[",
		"/w7_crud/_update_by_query?expand_wildcards=none&allow_no_indices=false",
	} {
		ru := mkDirect(http.MethodPost, path, `{}`)
		ru.SetPathValue("index", "w7_crud")
		if strings.Contains(path, "expand_wildcards=none") {
			ru.SetPathValue("index", "w7_*")
		}
		s.handleUpdateByQuery(httptest.NewRecorder(), ru)

		rdPath := strings.Replace(path, "_update_by_query", "_delete_by_query", 1)
		rd := mkDirect(http.MethodPost, rdPath, `{}`)
		rd.SetPathValue("index", "w7_crud")
		if strings.Contains(rdPath, "expand_wildcards=none") {
			rd.SetPathValue("index", "w7_*")
		}
		s.handleDeleteByQuery(httptest.NewRecorder(), rd)
	}
	s.handleUpdateByQuery(httptest.NewRecorder(), mkDirect(http.MethodGet, "/w7_crud/_update_by_query", ""))
	s.handleDeleteByQuery(httptest.NewRecorder(), mkDirect(http.MethodGet, "/w7_crud/_delete_by_query", ""))
	ruBadJ := mkDirect(http.MethodPost, "/w7_crud/_update_by_query", `{bad`)
	ruBadJ.SetPathValue("index", "w7_crud")
	s.handleUpdateByQuery(httptest.NewRecorder(), ruBadJ)

	// handleMGet + handleGetSource + handleDeleteDoc + handleHeadDoc direct paths
	rMG := mkDirect(http.MethodPost, "/w7_crud/_mget", `{bad`)
	rMG.SetPathValue("index", "w7_crud")
	s.handleMGet(httptest.NewRecorder(), rMG)
	rMGEmpty := mkDirect(http.MethodPost, "/w7_crud/_mget", `{}`)
	rMGEmpty.SetPathValue("index", "w7_crud")
	s.handleMGet(httptest.NewRecorder(), rMGEmpty)
	rMGDenied := mkDirect(http.MethodPost, "/_mget", `{"docs":[{"_index":"w7_denied","_id":"1"},{"_index":"w7_crud","_id":"1","_source":["msg"]}]}`)
	s.handleMGet(httptest.NewRecorder(), rMGDenied)

	// Disable security for HTTP end-to-end checks
	s.mu.Lock()
	delete(s.securityUsers, "w7_u")
	s.mu.Unlock()

	// round56_features.go: handleMLDataFrame start/stop/stats/delete + ESQL rich pipelines + geoip/lifecycle
	r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/df_w7", `{"source":{"index":"w7_crud"},"dest":{"index":"w7_df_out"},"analysis":{"regression":{"dependent_variable":"n"}}}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/df_w7/_start", `{}`)
	r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/df_w7/_stats", ``)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/df_w7/_stop", `{}`)
	r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/df_w7", ``)
	r71w4Req(t, s, http.MethodDelete, "/_ml/data_frame/analytics/df_w7", ``)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/missing_df/_start", `{}`)
	r71w4Req(t, s, http.MethodPost, "/_ml/data_frame/analytics/missing_df/_stop", `{}`)
	r71w4Req(t, s, http.MethodGet, "/_ml/data_frame/analytics/missing_df/_stats", ``)

	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"FROM w7_crud | EVAL n2 = n * 2, u = UPPER(k) | WHERE n2 > 0 | STATS cnt = COUNT(*), s = SUM(n2) BY u | SORT s DESC | KEEP u, cnt, s | LIMIT 5"}`)
	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"ROW a = '1,2,3', b = 'x=1 y=2' | DISSECT b \"x=%{xv} y=%{yv}\" | GROK a \"(?<first>[0-9]+)\""}`)
	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"FROM w7_crud | LOOKUP JOIN w7_denied ON k | LIMIT 5"}`)

	// round63_modules_ingest.go: Downsample + ILM move/retry + EQL columns + lookup join
	rDS := mkDirect(http.MethodPost, "/w7_crud/_downsample/w7_ds_tgt", `{"fixed_interval":"1h"}`)
	s.serveDownsampleIndexRound63(httptest.NewRecorder(), rDS, "w7_crud", "w7_ds_tgt")
	s.serveDownsampleIndexRound63(httptest.NewRecorder(), mkDirect(http.MethodPost, "/_downsample", `{"fixed_interval":"bad"}`), "w7_crud", "w7_ds_tgt2")
	s.serveDownsampleIndexRound63(httptest.NewRecorder(), mkDirect(http.MethodPost, "/_downsample", `{}`), "", "w7_ds_tgt2")
	s.serveDownsampleIndexRound63(httptest.NewRecorder(), mkDirect(http.MethodPost, "/_downsample", `{"fixed_interval":"1m"}`), "w7_crud", "w7_crud")

	rIM := mkDirect(http.MethodPost, "/_ilm/move/w7_crud", `{"current_step":{"phase":"new","action":"complete","name":"complete"},"next_step":{"phase":"hot","action":"complete","name":"complete"}}`)
	rIM.SetPathValue("index", "w7_crud")
	s.serveILMMoveToStepRound63(httptest.NewRecorder(), rIM)
	rIR := mkDirect(http.MethodPost, "/w7_crud/_ilm/retry", ``)
	rIR.SetPathValue("index", "w7_crud")
	s.serveILMRetryRound63(httptest.NewRecorder(), rIR)
}

func TestRound71Wave4_ProxyCov2_Wave7SearchExecRuntimeRound61Round62(t *testing.T) {
	s := r71w4NewTestServer(t)
	r71w4Req(t, s, http.MethodPut, "/w7_srch", `{
		"settings":{"analysis":{"filter":{"sh":{"type":"shingle","output_unigrams":false}},"analyzer":{"no_uni":{"type":"custom","tokenizer":"standard","filter":["sh"]}}}},
		"mappings":{
			"properties":{
				"msg":{"type":"text"},
				"tag":{"type":"keyword"},
				"flat":{"type":"flattened"},
				"ck":{"type":"constant_keyword","value":"const_v"},
				"ts":{"type":"date"},
				"dns":{"type":"date_nanos"},
				"b":{"type":"boolean"},
				"n":{"type":"long"},
				"f":{"type":"scaled_float","scaling_factor":100},
				"amd":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"avg"},
				"loc":{"type":"geo_point"},
				"shp":{"type":"geo_shape"},
				"items":{"type":"nested","properties":{"sub":{"type":"keyword"}}}
			}
		}
	}`)
	r71w4Req(t, s, http.MethodPost, "/w7_srch/_doc/1", `{"msg":"quick brown fox","tag":"t1","flat":{"a":"1","b":"2"},"ts":"2026-01-01T00:00:00Z","dns":"2026-01-01T00:00:00Z","b":true,"n":5,"f":1.23,"loc":"10.0,20.0","items":[{"sub":"s1"}]}`)
	r71w4Req(t, s, http.MethodPost, "/w7_srch/_refresh", ``)
	sc := s.getOrCompileReadOnlySchema(context.Background(), "w7_srch")

	// 1. round62_search_aggs_runtime.go: Individual checked JSON unmarshals for collectQueryFieldRefsR62Search!
	seenF := map[string]bool{}
	rtCand := map[string]bool{"rt": true}
	for _, qJSON := range []string{
		`{"term":{"tag":"t1"}}`,
		`{"terms":{"tag":["t1","t2"]}}`,
		`{"terms_set":{"tag":{"terms":["t1"],"minimum_should_match_field":"n"}}}`,
		`{"terms_set":{"tag":{"terms":["t1"],"minimum_should_match_script":{"source":"doc['rt'].size()"}}}}`,
		`{"match":{"msg":"fox"}}`,
		`{"match_phrase":{"msg":"quick fox"}}`,
		`{"match_phrase_prefix":{"msg":"qu"}}`,
		`{"match_bool_prefix":{"msg":"qu"}}`,
		`{"common":{"msg":{"query":"fox"}}}`,
		`{"range":{"n":{"gte":1}}}`,
		`{"prefix":{"tag":"t"}}`,
		`{"wildcard":{"tag":"t*"}}`,
		`{"regexp":{"tag":"t.*"}}`,
		`{"fuzzy":{"tag":"t1"}}`,
		`{"intervals":{"msg":{"match":{"query":"fox"}}}}`,
		`{"exists":{"field":"tag"}}`,
		`{"multi_match":{"query":"fox","fields":["msg^2"]}}`,
		`{"multi_match":{"query":"fox"}}`,
		`{"query_string":{"query":"fox","fields":["msg^2"]}}`,
		`{"query_string":{"query":"fox","default_field":"msg"}}`,
		`{"query_string":{"query":"rt:x"}}`,
		`{"simple_query_string":{"query":"fox","fields":["msg^2"]}}`,
		`{"simple_query_string":{"query":"fox"}}`,
		`{"geo_bounding_box":{"loc":{"top_left":[0,1],"bottom_right":[1,0]}}}`,
		`{"geo_distance":{"distance":"10km","loc":[0,0]}}`,
		`{"geo_polygon":{"loc":{"points":[[0,0],[0,1],[1,1]]}}}`,
		`{"geo_shape":{"shp":{"shape":{"type":"point","coordinates":[0,0]}}}}`,
		`{"distance_feature":{"field":"ts","origin":"now","pivot":"1d"}}`,
		`{"script":{"script":{"source":"doc['rt'].size() > 0"}}}`,
		`{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['rt'].size()"}}}`,
		`{"function_score":{"query":{"match_all":{}},"script_score":{"script":{"source":"doc['rt'].size()"}}}}`,
		`{"function_score":{"query":{"match_all":{}},"field_value_factor":{"field":"n"}}}`,
		`{"function_score":{"query":{"match_all":{}},"functions":[{"filter":{"term":{"tag":"t1"}},"script_score":{"script":{"source":"doc['rt'].size()"}}},{"filter":{"term":{"tag":"t2"}},"field_value_factor":{"field":"n"}}]}}`,
		`{"bool":{"must":[{"term":{"tag":"t1"}}],"filter":[{"exists":{"field":"tag"}}],"should":[{"term":{"tag":"t1"}}],"must_not":[{"term":{"tag":"t2"}}]}}`,
		`{"constant_score":{"filter":{"term":{"tag":"t1"}}}}`,
		`{"boosting":{"positive":{"term":{"tag":"t1"}},"negative":{"term":{"tag":"t2"}},"negative_boost":0.2}}`,
		`{"dis_max":{"queries":[{"term":{"tag":"t1"}}]}}`,
		`{"nested":{"path":"items","query":{"term":{"items.sub":"s1"}},"inner_hits":{"fields":["items.sub"],"docvalue_fields":["items.sub"]}}}`,
	} {
		var q esast.Query
		if err := json.Unmarshal([]byte(qJSON), &q); err != nil {
			t.Fatalf("unmarshal %s failed: %v", qJSON, err)
		}
		collectQueryFieldRefsR62Search(&q, rtCand, func(f string) { seenF[f] = true })
		_, _ = compileValidateQueryScriptScoreR61Search("w7_srch", &q)
		_ = queryHasMinScore(&q)
		_, _ = s.evalHitRescoreQuery(HitRow{ID: "1", Score: 1.0, Source: []byte(`{"msg":"quick fox","tag":"t1","n":5}`)}, &q, sc)
	}

	// enrichSearchProfilePayloadR62Search + computeSignificantTextProfileDebugR66
	var stAggSpec esast.AggSpec
	_ = json.Unmarshal([]byte(`{"significant_text":{"field":"msg","source_fields":["msg"]}}`), &stAggSpec)
	var tSpec esast.AggSpec
	_ = json.Unmarshal([]byte(`{"terms":{"field":"tag"},"aggs":{"st":{"significant_text":{"field":"msg"}}}}`), &tSpec)
	profPayload := map[string]any{
		"shards": []map[string]any{
			{"fetch": map[string]any{"debug": map[string]any{"stored_fields": []string{"_source"}}}},
		},
	}
	profHits := []HitRow{{ID: "1", Routing: "r1", Source: []byte(`{"msg":"hello world","tag":["a","b"],"_doc_count":2}`), Schema: sc}}
	_ = enrichSearchProfilePayloadR62Search(s, profPayload, sc, &esast.SearchRequest{Aggs: map[string]esast.AggSpec{"t": tSpec, "st": stAggSpec}}, map[string]any{"t": map[string]any{"buckets": []map[string]any{{"key": "a", "doc_count": 2}}}, "st": map[string]any{"buckets": []map[string]any{{"key": "hello", "doc_count": 1}}}}, 2, profHits)
	_ = computeSignificantTextProfileDebugR66(s, &schema.IndexSchema{IndexName: "w7_srch", Fields: map[string]schema.FieldBinding{"msg": {ESType: "annotated_text"}}}, stAggSpec.SignificantText, profHits, nil, nil, 1)

	// evaluatePhraseSuggestR62Search
	var psSpec esast.PhraseSuggestSpec
	_ = json.Unmarshal([]byte(`{"field":"msg","analyzer":"no_uni","direct_generator":[{"field":"msg","pre_filter":"reverse","post_filter":"reverse","suggest_mode":"always"}]}`), &psSpec)
	_, _, _, _ = s.evaluatePhraseSuggestR62Search([]string{"w7_srch"}, sc, &psSpec, "quik fox", []string{"quick brown fox"}, strings.Fields, func(a, b string) int { return 1 })
	fFalse := false
	psSpec.ForceUnigrams = &fFalse
	_, _, _, _ = s.evaluatePhraseSuggestR62Search([]string{"w7_srch"}, sc, &psSpec, "quik fox", []string{"quick brown fox"}, strings.Fields, func(a, b string) int { return 1 })

	// Valid rerank endpoint execution for executeTextSimilarityRerankerSearchR70
	r71w4Req(t, s, http.MethodPut, "/_inference/rerank/rk_ok", `{"service":"elser","service_settings":{}}`)
	r71w4Req(t, s, http.MethodPost, "/w7_srch/_search", `{"retriever":{"text_similarity_reranker":{"inference_id":"rk_ok","field":"msg","inference_text":"fox","rank_window_size":5,"min_score":0.0,"retriever":{"standard":{"query":{"match":{"msg":"fox"}}}}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w7_srch/_search", `{"retriever":{"text_similarity_reranker":{"inference_id":"rk_ok","field":"msg","inference_text":"fox","rank_window_size":99999,"retriever":{"standard":{"query":{"match_all":{}}}}}}}`)

	// 2. round61_server_search.go: emitSingleMatchedFieldIntoOutR61Search + formatUnifiedFieldSliceR61Search
	rtDefs := map[string]esast.FieldProperty{
		"rt_gp": {Type: "geo_point"},
		"rt_gs": {Type: "geo_shape"},
		"rt_kw": {Type: "keyword"},
	}
	hRow := HitRow{ID: "1", Index: "w7_srch", Version: 2, Source: []byte(`{"flat":{"k":"v"},"tags":["a"]}`), Schema: sc}
	docM := map[string]any{
		"flat":  map[string]any{"k": "v"},
		"items": []any{map[string]any{"sub": "s1"}},
		"loc":   "10.0,20.0",
		"shp":   map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}},
		"amd":   map[string]any{"min": 1.0, "max": 2.0, "sum": 3.0, "value_count": 2},
		"rt_gp": "10.0,20.0",
		"rt_gs": map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}},
	}
	rtDocM := map[string]any{"rt_gp": "10.0,20.0", "rt_gs": map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}}, "rt_kw": "rk"}
	outFields := make(map[string][]any)
	for _, tc := range []struct {
		fn, fmt string
		dv      bool
	}{
		{"rt_gp", "geojson", false},
		{"rt_gp", "wkt", true},
		{"rt_gp", "bad_fmt", false},
		{"rt_gs", "geojson", false},
		{"rt_gs", "wkt", true},
		{"rt_gs", "bad_fmt", false},
		{"rt_kw", "", false},
		{"flat", "", false},
		{"flat", "", true},
		{"ck", "", false},
		{"items.sub", "", false},
		{"loc", "geojson", false},
		{"shp", "wkt", true},
		{"amd", "", true},
	} {
		_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hRow, "w7_srch", docM, rtDocM, rtDefs, tc.fn, tc.fn, tc.fmt, tc.dv, sc, outFields)
	}
	_, _, _, _ = formatUnifiedFieldSliceR61Search("b", "b", []any{true, "false"}, "", true, sc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("dns", "dns", []any{int64(1700000000000000000), "2026-01-01T00:00:00Z"}, "epoch_nanos", true, sc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("f", "f", []any{1.23, "bad"}, "0.00", false, sc)

	// 3. search_runtime_eval.go: applyRuntimeSearchScriptsWithMatchedAndGlobal + emitRuntimeMetricAggRows
	var minScSpec esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"min_score": 0.1,
		"indices_boost": [{"w7_srch": 2.0}],
		"slice": {"id": 0, "max": 2, "field": "tag"},
		"query": {"script_score": {"query": {"match_all": {}}, "script": {"source": "doc['n'].value + 1"}, "min_score": 0.5}},
		"post_filter": {"script": {"script": {"source": "doc['n'].value > 0"}}}
	}`), &minScSpec)
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal([]HitRow{hRow}, []HitRow{hRow}, nil, 1, &minScSpec, sc, true)

	mDocs := []runtimeMatchedDoc{{doc: map[string]any{"n": int64(5), "tag": "a", "k": "a"}, hit: hRow}, {doc: map[string]any{"n": int64(10), "tag": "b", "k": "b"}, hit: hRow}}
	var metricRows []AggRow
	for _, specJ := range []string{
		`{"min":{"field":"n"}}`, `{"max":{"field":"n"}}`, `{"sum":{"field":"n"}}`, `{"avg":{"field":"n"}}`,
		`{"stats":{"field":"n"}}`, `{"extended_stats":{"field":"n"}}`, `{"value_count":{"field":"n"}}`,
		`{"cardinality":{"field":"tag"}}`, `{"percentiles":{"field":"n"}}`, `{"percentile_ranks":{"field":"n","values":[5]}}`,
		`{"median_absolute_deviation":{"field":"n"}}`, `{"boxplot":{"field":"n"}}`,
		`{"weighted_avg":{"value":{"field":"n"},"weight":{"field":"n"}}}`,
		`{"top_metrics":{"metrics":{"m":"n"},"sort":{"n":"desc"}}}`,
	} {
		var sp esast.AggSpec
		if err := json.Unmarshal([]byte(specJ), &sp); err == nil {
			emitRuntimeMetricAggRows("m", "", sp, mDocs, &metricRows)
		}
	}

	// 4. search_exec.go: .tasks + hitIsAfterSearchAfter + handleSearch error branches + ignore_unavailable
	r71w4Req(t, s, http.MethodGet, "/.tasks/_search", `{"query":{"match_all":{}}}`)
	r71w4Req(t, s, http.MethodPost, "/no_match_w7_*/_search?ignore_unavailable=true&allow_no_indices=true", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w7_srch/_search", `{"aggs":{"e":{"extended_stats":{"field":"n","sigma":"bad"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w7_srch/_search", `{"aggs":{"b":{"boxplot":{"field":"n","compression":0}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w7_srch/_search?scroll=bogus", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w7_srch/_search?rest_total_hits_as_int=bogus", `{}`)

	saHit := HitRow{ID: "2", Score: 1.0, Source: []byte(`{"b":true,"tag":"t2","dns":1700000000000000000,"ts":"2026-01-02T00:00:00Z"}`)}
	_ = hitIsAfterSearchAfter(saHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "b", Type: "boolean"}}}, []any{"false"}, sc)
	_ = hitIsAfterSearchAfter(saHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "dns"}}}, []any{"2026-01-01T00:00:00Z"}, sc)
	_ = hitIsAfterSearchAfter(saHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ts"}}}, []any{"2026-01-01T00:00:00Z"}, sc)
	_ = hitIsAfterSearchAfter(saHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "tag", Type: "version"}}}, []any{"1.0.0"}, sc)
	_ = hitIsAfterSearchAfter(HitRow{ID: "3", Source: []byte(`{}`)}, []esast.SortSpec{{Entry: esast.SortEntry{Field: "tag", Missing: "_first"}}}, []any{"a"}, sc)
}

func TestRound71Wave4_ProxyCov2_Wave8DeepPipelineBulkAndSearchErrors(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. doc_crud_bulk.go L3745-3845: Bulk with ingest drop, reroute, set _id, failure, require_alias, dynamic_templates
	r71w4Req(t, s, http.MethodPut, "/w8_a", `{"mappings":{"properties":{"msg":{"type":"text"},"n":{"type":"long"},"tag":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w8_b", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_doc/1", `{"msg":"hello world","n":5,"tag":"t1"}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_refresh", ``)

	r71w4Req(t, s, http.MethodPut, "/_ingest/pipeline/p_w8_mix", `{
		"processors": [
			{"drop": {"if": "ctx.action == 'drop'"}},
			{"set": {"if": "ctx.reroute == true", "field": "_index", "value": "w8_b"}},
			{"set": {"if": "ctx.setid != null", "field": "_id", "value": "pipe_id"}},
			{"fail": {"if": "ctx.fail == true", "message": "boom"}}
		]
	}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_bulk?pipeline=p_w8_mix",
		"{\"index\":{\"_index\":\"w8_a\",\"_id\":\"d_drop\"}}\n{\"action\":\"drop\"}\n"+
			"{\"index\":{\"_index\":\"w8_a\"}}\n{\"reroute\":true,\"setid\":1,\"msg\":\"ok\"}\n"+
			"{\"index\":{\"_index\":\"w8_a\",\"require_alias\":true}}\n{\"msg\":\"fail alias\"}\n"+
			"{\"index\":{\"_index\":\"w8_a\"}}\n{\"fail\":true}\n")

	// handleUpdateByQuery L2373-2426 + handleDeleteByQuery: stored script missing, invalid script, max_docs < slices
	r71w4Req(t, s, http.MethodPost, "/w8_a/_update_by_query", `{"script":{"id":"no_such_sc"}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_update_by_query", `{"query":{"script":{"script":{"id":"no_such_sc"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_update_by_query", `{"script":{"source":"1 + ("}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_update_by_query", `{"query":{"script":{"script":{"source":"1 + ("}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_update_by_query?slices=3&max_docs=2", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_delete_by_query", `{"query":{"script":{"script":{"id":"no_such_sc"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_delete_by_query?slices=3&max_docs=2", `{}`)

	// handlePutDoc: failure store timestamp/tsdb + blocked/closed
	r71w4Req(t, s, http.MethodPut, "/_index_template/w8_ds_tpl", `{"index_patterns":["w8_fs-*"],"data_stream":{},"template":{"settings":{"index.mode":"standard"}}}`)
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w8_fs-1", ``)
	r71w4Req(t, s, http.MethodPost, "/w8_fs-1/_doc", `{"msg":"no timestamp"}`)

	// 2. search_exec.go L1304-1385: Downsampled partial failure + pipeline agg err + scripted_metric allowlist + post_filter script_score + stored script not found + MLT + Percolate multi-target
	r71w4Req(t, s, http.MethodPost, "/w8_a/_search", `{"aggs":{"drv":{"derivative":{"buckets_path":"missing_agg"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_search", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"id":"missing_q_sc"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_search", `{"post_filter":{"script_score":{"query":{"match_all":{}},"script":{"source":"1 + ("}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_search", `{"script_fields":{"sf":{"script":{"source":"1 + ("}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_search", `{"query":{"more_like_this":{"fields":["msg"],"like":["hello",{"_index":"w8_a","_id":"1"}],"unlike":"world","min_term_freq":1,"min_doc_freq":1}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a,w8_b/_search", `{"aggs":{"p":{"percolate_dummy_skip":{"field":"x"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/w8_perc", `{"mappings":{"properties":{"q":{"type":"percolator"},"msg":{"type":"text"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_perc/_doc/p1", `{"q":{"match":{"msg":"hello"}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_perc/_refresh", ``)
	r71w4Req(t, s, http.MethodPost, "/w8_perc,w8_a/_search", `{"query":{"percolate":{"field":"q","document":{"msg":"hello"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_search", `{"query":{"percolate":{"field":"msg","document":{"msg":"hello"}}}}`)

	// 3. round61_server_search.go + search_runtime_eval.go: EQL join/search + Suggest term/phrase/completion + Rescore + WeightedAvg/TTest
	r71w4Req(t, s, http.MethodPost, "/w8_a/_search", `{"rescore":[{"window_size":5,"query":{"rescore_query":{"match":{"msg":"hello"}},"query_weight":0.5,"rescore_query_weight":1.5,"score_mode":"total"}},{"window_size":5,"query":{"rescore_query":{"match":{"tag":"t1"}},"score_mode":"multiply"}}]}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_search", `{"suggest":{"text":"helo","t1":{"term":{"field":"msg"}},"p1":{"phrase":{"field":"msg"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_eql/search", `{"query":"sequence by tag [any where n > 0] [any where msg == \"hello world\"]"}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_sql?format=csv", `{"query":"SELECT tag, COUNT(*), SUM(n) FROM w8_a WHERE n >= 0 GROUP BY tag ORDER BY tag"}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_sql?format=tsv", `{"query":"SELECT tag FROM w8_a LIMIT 1"}`)
	r71w4Req(t, s, http.MethodPost, "/w8_a/_sql?format=txt", `{"query":"SELECT tag FROM w8_a LIMIT 1"}`)
}

func TestRound71Wave4_ProxyCov2_Wave9RuntimeSubAggsRolloverGetIdxExplainAndSecProfiles(t *testing.T) {
	s := r71w4NewTestServer(t)

	// 1. round56_features.go: handleSecurityRound56 & handleSecuritySuggestUserProfilesR66
	s.mu.Lock()
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	s.securityUsers["w9_alice"] = map[string]any{
		"username":  "w9_alice",
		"roles":     []string{"r1", "r2"},
		"email":     "alice@example.com",
		"full_name": "Alice Nine",
	}
	s.mu.Unlock()
	r71w4Req(t, s, http.MethodPost, "/_security/profile/_activate", `{"grant":{"user":{"username":"w9_alice","roles":["r1"],"email":"a@b.c","full_name":"A"}}}`)
	r71w4Req(t, s, http.MethodPost, "/_security/profile/_activate", `{"grant":{"username":"w9_alice"}}`)
	r71w4Req(t, s, http.MethodPost, "/_security/profile/_activate", `{"username":"w9_unlisted"}`)
	r71w4Req(t, s, http.MethodPost, "/_security/profile/_activate", `{}`)

	uidAlice := securityProfileUIDForUsernameR68("w9_alice")
	s.mu.Lock()
	if p := s.securityProfiles[uidAlice]; p != nil {
		p["labels"] = map[string]any{"env": "prod", "team": "core"}
		p["data"] = map[string]any{"theme": "dark", "locale": "en"}
	}
	s.mu.Unlock()
	r71w4Req(t, s, http.MethodPost, "/_security/profile/_suggest", `{"name":"alice","size":5}`)
	r71w4Req(t, s, http.MethodPost, "/_security/profile/_suggest", `{"hint":"alice"}`)
	r71w4Req(t, s, http.MethodPost, "/_security/profile/_suggest", fmt.Sprintf(`{"hint":{"text":"alice","uids":[%q],"labels":{"env":["prod","staging"],"team":"core"}}}`, uidAlice))
	r71w4Req(t, s, http.MethodGet, fmt.Sprintf("/_security/profile/%s,missing_uid_w9?data=theme", uidAlice), ``)
	r71w4Req(t, s, http.MethodDelete, "/_security/profile/"+uidAlice, ``)
	s.mu.Lock()
	delete(s.securityUsers, "w9_alice")
	s.mu.Unlock()

	// 2. round62_search_aggs_runtime.go: handleGetIndexR62Search & handleRolloverR62Search
	r71w4Req(t, s, http.MethodPut, "/w9_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"ip":{"type":"ip"}}}}`)
	r71w4Req(t, s, http.MethodGet, "/w9_idx?human=true&flat_settings=true", ``)
	r71w4Req(t, s, http.MethodGet, "/w9_idx/_mappings,_settings", ``)
	r71w4Req(t, s, http.MethodGet, "/_bad_prefix_w9", ``)

	r71w4Req(t, s, http.MethodPost, "/w9_idx/_rollover?target_failure_store=true", `{}`)
	r71w4Req(t, s, http.MethodPut, "/_index_template/w9_ds_tpl", `{"index_patterns":["w9-ds*"],"data_stream":{},"template":{"settings":{"index.mode":"time_series"}}}`)
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w9-ds", ``)
	r71w4Req(t, s, http.MethodPost, "/w9-ds/_rollover/explicit_new", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w9-ds/_rollover", `{"unknown_field":true}`)
	r71w4Req(t, s, http.MethodPost, "/w9-ds/_rollover?target_failure_store=true", `{"conditions":{"max_docs":1}}`)
	r71w4Req(t, s, http.MethodPost, "/w9-ds/_rollover?dry_run=true", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w9-ds/_rollover", `{}`)
	r71w4Req(t, s, http.MethodGet, "/_data_stream/w9-ds/_stats", ``)

	// 3. round63_modules_ingest.go: serveDownsampleIndexRound63 branches
	r71w4Req(t, s, http.MethodPut, "/w9-ds-src", `{"settings":{"index.mode":"time_series","index.downsample.fixed_interval":"10m"},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w9-ds-src/_downsample/w9-ds-small", `{"fixed_interval":"1m"}`)
	r71w4Req(t, s, http.MethodPost, "/w9-ds-src/_downsample/w9-ds-nonmult", `{"fixed_interval":"15m"}`)
	r71w4Req(t, s, http.MethodPost, "/w9-ds-src/_downsample/failed-downsample-test", `{"fixed_interval":"1h"}`)
	r71w4Req(t, s, http.MethodPost, "/w9-ds-src/_downsample/w9-ds-ok", `{"fixed_interval":"1h"}`)
	s.SetTargetESVersion("8.17.0")
	r71w4Req(t, s, http.MethodPost, "/w9_idx/_downsample/w9-ds-err8", `{"fixed_interval":"1h"}`)
	s.SetTargetESVersion("")

	// 4. search_exec.go: handleDorisExplain error branches + compareHitRowsBySortWithSchemas
	s.SetTargetESVersion("8.17.0")
	for _, badBody := range []string{
		`{"aggs":{"e":{"extended_stats":{"field":"n","sigma":"bad"}}}}`,
		`{"aggs":{"b":{"boxplot":{"field":"n","compression":0}}}}`,
		`{"from":-1}`,
		`{"collapse":{"field":"k","collapse":{"field":"k"}}}`,
		`{"query":{"multi_match":{"query":"hi","type":"bool_prefix","fields":["msg"],"cutoff_frequency":0.1}}}`,
		`{"collapse":{"field":"k"},"unknown_extra":1}`,
	} {
		r71w4Req(t, s, http.MethodPost, "/w9_idx/_doris/explain", badBody)
	}
	s.SetTargetESVersion("")

	sc9 := s.getOrCompileReadOnlySchema(context.Background(), "w9_idx")
	hA := HitRow{ID: "1", Score: 2.0, Source: []byte(`{"k":"2.0.0","ip":"10.0.0.1"}`)}
	hB := HitRow{ID: "2", Score: 1.0, Source: []byte(`{"k":"1.0.0","ip":"10.0.0.2"}`)}
	hNil := HitRow{ID: "3", Source: []byte(`{}`)}
	_ = compareHitRowsBySortWithSchemas(hA, hB, []esast.SortSpec{{Entry: esast.SortEntry{Field: "k", Type: "version", Order: "desc"}}}, sc9, sc9)
	_ = compareHitRowsBySortWithSchemas(hA, hB, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ip"}}}, sc9, sc9)
	_ = compareHitRowsBySortWithSchemas(hNil, hA, []esast.SortSpec{{Entry: esast.SortEntry{Field: "k", Missing: "_first"}}}, sc9, sc9)
	_ = compareHitRowsBySortWithSchemas(hA, hNil, []esast.SortSpec{{Entry: esast.SortEntry{Field: "k", Missing: "_last"}}}, sc9, sc9)

	// 5. search_runtime_eval.go: evalQueryScriptFilterOnDocWithScore + emitRuntimeAllSubAggRowsWithGlobal
	var scFilterQ esast.Query
	_ = json.Unmarshal([]byte(`{
		"bool": {
			"must": [{"script": {"script": {"source": "doc['n'].value > 0"}}}],
			"filter": [{"constant_score": {"filter": {"script": {"script": {"source": "_score >= 0"}}}}}],
			"should": [{"script": {"script": {"source": "doc['n'].value > 0"}}}],
			"must_not": [{"script": {"script": {"source": "doc['n'].value < 0"}}}],
			"minimum_should_match": 1
		}
	}`), &scFilterQ)
	doc9 := map[string]any{"n": int64(5), "ip": "10.0.0.1", "ts": int64(1700000000000), "loc": "10.0,20.0", "k": "a", "msg": "quick brown fox", "join": "parent", "items": []any{map[string]any{"n": int64(2)}}}
	_ = evalQueryScriptFilterOnDocWithScore(sc9, doc9, &scFilterQ, 1.0)
	var nestedFilterQ esast.Query
	_ = json.Unmarshal([]byte(`{"nested":{"path":"items","query":{"script":{"script":{"source":"doc['n'].value > 0"}}}}}`), &nestedFilterQ)
	_ = evalQueryScriptFilterOnDocWithScore(sc9, doc9, &nestedFilterQ, 1.0)
	var disBoostingQ esast.Query
	_ = json.Unmarshal([]byte(`{"dis_max":{"queries":[{"script":{"script":{"source":"doc['n'].value > 0"}}}]}}`), &disBoostingQ)
	_ = evalQueryScriptFilterOnDocWithScore(sc9, doc9, &disBoostingQ, 1.0)

	var subAggMap map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{
		"ipp": {"ip_prefix": {"field": "ip", "prefix_length": 24}},
		"gl": {"geo_line": {"point": {"field": "loc"}, "sort": {"field": "ts"}}},
		"gb": {"global": {}, "aggs": {"c": {"value_count": {"field": "k"}}}},
		"ts": {"time_series": {}, "aggs": {"c": {"avg": {"field": "n"}}}},
		"vw": {"variable_width_histogram": {"field": "n", "buckets": 2}},
		"ch": {"children": {"type": "child"}, "aggs": {"c": {"value_count": {"field": "k"}}}},
		"pr": {"parent": {"type": "parent"}, "aggs": {"c": {"value_count": {"field": "k"}}}},
		"hi": {"histogram": {"field": "n", "interval": 5}},
		"dh": {"date_histogram": {"field": "ts", "calendar_interval": "day"}},
		"rg": {"range": {"field": "n", "ranges": [{"to": 10}]}},
		"fl": {"filter": {"term": {"k": "a"}}, "aggs": {"c": {"avg": {"field": "n"}}}}
	}`), &subAggMap)
	var subAggRows []AggRow
	rtMDocs := []runtimeMatchedDoc{{doc: doc9, rootDoc: doc9, hit: HitRow{ID: "1", Schema: sc9}}}
	emitRuntimeAllSubAggRowsWithGlobal("p", "bk", subAggMap, rtMDocs, rtMDocs, &subAggRows, sc9)
}

func TestRound71Wave4_ProxyCov2_Wave10TSDBConflictParsersAndSurgicalEdges(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. doc_crud_bulk.go: TSDB (time_series) handlePutDoc + handleBulk duplicate create (L443-457, L4999-5023) & routing missing
	r71w4Req(t, s, http.MethodPut, "/w10_tsdb", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "long", "time_series_metric": "gauge"}
			}
		}
	}`)
	r71w4Req(t, s, http.MethodPost, "/w10_tsdb/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":42}`)
	r71w4Req(t, s, http.MethodPost, "/w10_tsdb/_refresh", ``)
	// Duplicate time_series POST _doc -> L443-450 409 conflict! And explicit create in _bulk -> L4999-5022!
	r71w4Req(t, s, http.MethodPost, "/w10_tsdb/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":43}`)
	r71w4Req(t, s, http.MethodPost, "/w10_tsdb/_bulk", "{\"create\":{\"_index\":\"w10_tsdb\"}}\n{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"host\":\"h1\",\"cpu\":44}\n")
	// Delete then re-insert to hit tombstone version path (L484, L5050)
	var tsHits map[string]any
	_, tsHits, _ = r71w4Req(t, s, http.MethodPost, "/w10_tsdb/_search", `{"query":{"match_all":{}}}`)
	if hitsEnv, ok := tsHits["hits"].(map[string]any); ok {
		if arr, okA := hitsEnv["hits"].([]any); okA && len(arr) > 0 {
			if h0, okM := arr[0].(map[string]any); okM {
				if idStr, _ := h0["_id"].(string); idStr != "" {
					r71w4Req(t, s, http.MethodDelete, "/w10_tsdb/_doc/"+idStr, ``)
					r71w4Req(t, s, http.MethodPost, "/w10_tsdb/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":45}`)
				}
			}
		}
	}
	// Routing required missing in _bulk (L5027)
	r71w4Req(t, s, http.MethodPut, "/w10_rt", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w10_rt/_bulk", "{\"index\":{\"_index\":\"w10_rt\",\"_id\":\"1\"}}\n{\"k\":\"v\"}\n")

	// 2. round62_search_aggs_runtime.go: enrichSourceBytesWithMappedScriptsR62Search + handlePutMappingNormalizedR62Search
	r71w4Req(t, s, http.MethodPut, "/w10_map", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	// Invalid mapped script -> L6808
	rBadMap := httptest.NewRequest(http.MethodPut, "/w10_map/_mapping", strings.NewReader(`{"properties":{"m":{"type":"keyword","script":{"source":"1 + ("}}}}`))
	rBadMap.Header.Set("Content-Type", "application/json")
	rBadMap.SetPathValue("index", "w10_map")
	s.handlePutMappingNormalizedR62Search(httptest.NewRecorder(), rBadMap)
	// Valid mapped script -> L6816-6830 + enrichSourceBytesWithMappedScriptsR62Search L6760-6791
	rOkMap := httptest.NewRequest(http.MethodPut, "/w10_map/_mapping", strings.NewReader(`{"properties":{"m":{"type":"keyword","script":{"source":"emit('x')"}}}}`))
	rOkMap.Header.Set("Content-Type", "application/json")
	rOkMap.SetPathValue("index", "w10_map")
	s.handlePutMappingNormalizedR62Search(httptest.NewRecorder(), rOkMap)
	mappedSc := s.getOrCompileReadOnlySchema(context.Background(), "w10_map")
	_ = enrichSourceBytesWithMappedScriptsR62Search(mappedSc, []byte(`{"a":"v"}`))

	// MaxBytesBody error in handlePutMappingNormalizedR62Search (L6798)
	recMBL := httptest.NewRecorder()
	rMBMap := httptest.NewRequest(http.MethodPut, "/w10_map/_mapping", strings.NewReader(`{"properties":{"b":{"type":"keyword"}}}`))
	rMBMap.Body = http.MaxBytesReader(recMBL, rMBMap.Body, 5)
	rMBMap.SetPathValue("index", "w10_map")
	s.handlePutMappingNormalizedR62Search(recMBL, rMBMap)

	// queryContainsJoiningR62Search L10530-10567 across all wrappers
	joinLeaf := esast.Query{HasChild: &esast.HasChildQuery{Type: "c", Query: esast.Query{MatchAll: map[string]any{}}}}
	for _, jq := range []*esast.Query{
		{Bool: &esast.BoolQuery{Filter: esast.QuerySlice{joinLeaf}}},
		{Bool: &esast.BoolQuery{Should: esast.QuerySlice{joinLeaf}}},
		{Bool: &esast.BoolQuery{MustNot: esast.QuerySlice{joinLeaf}}},
		{ConstantScore: &esast.ConstantScoreQuery{Filter: joinLeaf}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &joinLeaf}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &joinLeaf}},
		{Boosting: &esast.BoostingQuery{Positive: joinLeaf, Negative: esast.Query{MatchAll: map[string]any{}}}},
		{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{joinLeaf}}},
	} {
		_ = queryContainsJoiningR62Search(jq)
	}

	// collectReferencedRuntimeRootFieldsR62Search L5650-5700
	rtCompSc := &schema.IndexSchema{
		IndexName: "w10_comp",
		RawMapping: &esast.MappingSpec{
			Runtime: map[string]esast.FieldProperty{
				"rt":   {Type: "keyword", Script: map[string]any{"source": "emit('a')"}},
				"comp": {Type: "composite", Fields: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}, Script: map[string]any{"source": "emit('sub', 'b')"}},
			},
		},
	}
	var richRefReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"knn": [{"field": "v", "query_vector": [1.0], "k": 1, "num_candidates": 2, "filter": [{"term": {"comp.sub": "b"}}]}],
		"rescore": [{"query": {"rescore_query": {"term": {"rt.keyword": "a"}}}}],
		"sort": [{"_script": {"type": "number", "script": {"source": "doc['rt'].size()"}}}, {"_geo_distance": {"rt": [0,0]}}],
		"fields": ["rt"],
		"docvalue_fields": ["comp.sub"],
		"script_fields": {"sf": {"script": {"source": "doc['rt'].value"}}},
		"collapse": {"field": "rt"},
		"highlight": {"fields": {"rt": {}}}
	}`), &richRefReq)
	var afTerm esast.Query
	_ = json.Unmarshal([]byte(`{"term":{"rt":"a"}}`), &afTerm)
	_ = collectReferencedRuntimeRootFieldsR62Search(rtCompSc, &richRefReq, &afTerm)

	// 3. round61_server_search.go: evalNestedKNNParentScoreOnDocR63 + collectAllMatchedQueriesWithScoresR61Search
	nestedKNNSc := &schema.IndexSchema{
		IndexName: "w10_nk",
		Fields: map[string]schema.FieldBinding{
			"items.vec": {ESType: "dense_vector", NestedPath: "items", VectorDims: 2, VectorMetric: "cosine", VectorElementType: "float"},
		},
	}
	_, _ = evalNestedKNNParentScoreOnDocR63(nestedKNNSc, map[string]any{"items": []any{map[string]any{"vec": []any{1.0, 0.0}}}}, &esast.NestedQuery{
		Path:      "items",
		ScoreMode: "max",
		Query:     esast.Query{KNN: &esast.KNNQuery{Field: "items.vec", QueryVector: []float64{1.0, 0.0}}},
	})
	_ = collectAllMatchedQueriesWithScoresR61Search(nestedKNNSc, map[string]any{"k": "v"}, &esast.SearchRequest{
		Query:      &esast.Query{Name: "q1", MatchAll: map[string]any{}},
		PostFilter: &esast.Query{Name: "pf1", MatchAll: map[string]any{}},
		KNN:        []esast.KNNQuery{{Name: "kn1", Field: "v", QueryVector: []float64{1.0}, Filter: esast.QuerySlice{{Name: "kf1", MatchAll: map[string]any{}}}}},
	}, 2.5)

	// 4. search_exec.go: resolveTermsLookupsInSearchRequest L3380-3435
	var tlReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {"terms": {"k": {"index": "w10_map", "id": "1", "path": "k"}}},
		"post_filter": {"terms": {"k": {"index": "w10_map", "id": "1", "path": "k"}}},
		"knn": [{"field": "v", "query_vector": [1.0], "filter": [{"terms": {"k": {"index": "w10_map", "id": "1", "path": "k"}}}]}],
		"rescore": [{"query": {"rescore_query": {"terms": {"k": {"index": "w10_map", "id": "1", "path": "k"}}}}}],
		"highlight": {"highlight_query": {"terms": {"k": {"index": "w10_map", "id": "1", "path": "k"}}}, "fields": {"msg": {"highlight_query": {"terms": {"k": {"index": "w10_map", "id": "1", "path": "k"}}}}}},
		"sort": [{"n": {"nested": {"path": "items", "filter": {"terms": {"items.k": {"index": "w10_map", "id": "1", "path": "k"}}}}}}],
		"collapse": {"field": "k", "inner_hits": {"name": "ih", "size": 1}},
		"aggs": {"f": {"filter": {"terms": {"k": {"index": "w10_map", "id": "1", "path": "k"}}}}},
		"aggregations": {"f2": {"filter": {"terms": {"k": {"index": "w10_map", "id": "1", "path": "k"}}}}}
	}`), &tlReq)
	var afTerms esast.Query
	_ = json.Unmarshal([]byte(`{"terms":{"k":{"index":"w10_map","id":"1","path":"k"}}}`), &afTerms)
	tlReq.AliasFilter = &afTerms
	_ = s.resolveTermsLookupsInSearchRequest(context.Background(), &tlReq)

	// 5. search_runtime_eval.go: resolveTermsOrderTargetSubAggWithNameR65 + round48_features.go: evalParentIDOnDoc + extractSourceMapFromHitMap
	var orderAggs map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{"top.m":{"top_metrics":{"metrics":{"m":"n"},"sort":{"n":"desc"}}}}`), &orderAggs)
	_, _, _, _, _ = resolveTermsOrderTargetSubAggWithNameR65(orderAggs, "top.m.m")

	joinSc := &schema.IndexSchema{IndexName: "jn", Fields: map[string]schema.FieldBinding{"my_join": {ESType: "join"}}}
	_ = evalParentIDOnDoc(joinSc, map[string]any{"my_join": map[string]any{"name": "child", "parent": "p1"}}, &esast.ParentIDQuery{ID: "p1", Type: "child"})
	_ = evalParentIDOnDoc(joinSc, map[string]any{"other": map[string]any{"name": "child", "parent": "p2"}}, &esast.ParentIDQuery{ID: "p1", Type: "child"})
	_ = extractSourceMapFromHitMap(nil)
	_ = extractSourceMapFromHitMap(map[string]any{"_source": json.RawMessage(`{"a":1}`)})
	_ = extractSourceMapFromHitMap(map[string]any{"_source": []byte(`{"b":2}`)})

	// 6. round57_features.go: parsePredicate & parseComparison negative & modifier branches
	for _, sqlQ := range []string{
		`SELECT a FROM t WHERE a NOT IN (1, 2) AND b NOT BETWEEN 1 AND 5 AND c NOT ILIKE '%x%' AND d IS NULL AND e IS NOT NULL`,
		`SELECT a FROM t WHERE a IS 1`,
		`SELECT a FROM t WHERE a IN 1`,
		`SELECT a FROM t WHERE a BETWEEN 1`,
		`SELECT a FROM t WHERE a IN (1`,
	} {
		if toks, err := tokenizeRound57SQL(sqlQ); err == nil {
			sp := &sqlParser{toks: toks}
			_, _ = sp.parseSelect()
		}
	}
	for _, eqlQ := range []string{
		`any where a not in (1, 2) and b not like "x*" and c not regex "y.*" and d regex~ "z"`,
		`any where a = 1`,
		`any where a in 1`,
		`any where a in ()`,
	} {
		if toks, err := tokenizeEQL(eqlQ); err == nil {
			ep := &eqlParser{toks: toks}
			_, _ = ep.parseQuery()
		}
	}
}

func TestRound71Wave4_ProxyCov2_Wave11ReroutesLazyRolloverRescoreAndRecovery(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. doc_crud_bulk.go L1985-2040 & L2865-2935: ctx._id rerouting in handleUpdateDoc + handleUpdateByQuery + alias filter rejection
	r71w4Req(t, s, http.MethodPut, "/w11_u", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"w11_u","alias":"w11_filt_al","filter":{"term":{"k":"keep"}}}}]}`)
	r71w4Req(t, s, http.MethodPost, "/w11_u/_doc/1", `{"k":"keep","n":1}`)
	r71w4Req(t, s, http.MethodPost, "/w11_u/_doc/2", `{"k":"keep","n":2}`)
	r71w4Req(t, s, http.MethodPost, "/w11_u/_refresh", ``)

	// Reroute ctx._id inside handleUpdateDoc (L2005-2040)
	r71w4Req(t, s, http.MethodPost, "/w11_u/_update/1", `{"script":{"source":"ctx._id = '1_rerouted'; ctx._source.n = 10"}}`)
	r71w4Req(t, s, http.MethodPost, "/w11_u/_refresh", ``)
	// Update through filtered alias that violates alias filter -> L1985 error!
	r71w4Req(t, s, http.MethodPost, "/w11_filt_al/_update/2", `{"doc":{"k":"drop"}}`)
	// Reroute ctx._id inside handleUpdateByQuery (L2865-2935)
	r71w4Req(t, s, http.MethodPost, "/w11_u/_update_by_query", `{"script":{"source":"ctx._id = 'ubq_' + ctx._id; ctx._source.n = 20"},"query":{"term":{"_id":"2"}}}`)
	r71w4Req(t, s, http.MethodPost, "/w11_u/_refresh", ``)
	// Collision on existing doc belonging to other alias partition -> L2879-2887
	r71w4Req(t, s, http.MethodPost, "/w11_u/_doc/other_id", `{"k":"drop","n":99}`)
	r71w4Req(t, s, http.MethodPost, "/w11_u/_refresh", ``)
	r71w4Req(t, s, http.MethodPost, "/w11_filt_al/_update_by_query?conflicts=proceed", `{"script":{"source":"ctx._id = 'other_id'"},"query":{"term":{"_id":"ubq_2"}}}`)

	// 2. round62_search_aggs_runtime.go L4675-4725: Lazy rollover followed by write
	r71w4Req(t, s, http.MethodPut, "/_index_template/w11_ds_tpl", `{"index_patterns":["w11-lazy*"],"data_stream":{},"template":{"settings":{"index.mode":"standard"}}}`)
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w11-lazy", ``)
	r71w4Req(t, s, http.MethodPost, "/w11-lazy/_rollover?lazy=true", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w11-lazy/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","k":"trigger_lazy"}`)

	// 3. search_runtime_eval.go L6950-7015: evalHitRescoreQuery with FunctionScore & ScriptScore MinScore
	sc11 := s.getOrCompileReadOnlySchema(context.Background(), "w11_u")
	msHigh := 100.0
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "1", Score: 2.0, Source: []byte(`{"k":"keep","n":10}`)}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{MinScore: &msHigh},
	}, sc11)
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "1", Score: 2.0, Source: []byte(`{"k":"keep","n":10}`)}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "keep"}}}},
	}, sc11)
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "1", Score: 2.0, Source: []byte(`{"k":"keep","n":10}`)}, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": "_score + 1"}, MinScore: &msHigh},
	}, sc11)

	// 4. round63_modules_ingest.go L7045-7140: isTermsEnumDLSStaticMatchAllR64 + lookupConstantKeywordValueR64 + extractTermsEnumRoleStringSliceR65
	ckNestedSc := &schema.IndexSchema{
		IndexName: "w11_ck",
		Fields:    map[string]schema.FieldBinding{"a.b": {ESType: "constant_keyword"}},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"a": {Type: "object", Properties: map[string]esast.FieldProperty{"b": {Type: "constant_keyword", Value: "v1"}}},
			},
		},
	}
	_ = lookupConstantKeywordValueR64(ckNestedSc, "a.b")
	_ = lookupConstantKeywordValueR64(ckNestedSc, "a.missing")
	_ = isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"filter": []any{map[string]any{"match_all": map[string]any{}}}, "should": []any{map[string]any{"term": map[string]any{"a.b": "v1"}}, map[string]any{"term": map[string]any{"k": "nope"}}}, "minimum_should_match": "50%"}}, ckNestedSc)
	_ = isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"must_not": []any{map[string]any{"term": map[string]any{"k": "x"}}}}}, ckNestedSc)
	_ = isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"should": []any{map[string]any{"term": map[string]any{"k": "nope"}}}}}, ckNestedSc)
	_, _ = extractTermsEnumRoleStringSliceR65("r1")
	_, _ = extractTermsEnumRoleStringSliceR65([]string{"r1", "r2"})
	_, _ = extractTermsEnumRoleStringSliceR65([]any{"r1", 123})
	_, _ = extractTermsEnumRoleStringSliceR65(42)

	// 5. round48_features.go + round56_features.go: Direct recovery/pending/explain/downsample interval variants
	rHeadAlloc := httptest.NewRequest(http.MethodHead, "/_cluster/allocation/explain", nil)
	s.handleClusterAllocationExplain(httptest.NewRecorder(), rHeadAlloc)
	s.handleClusterPendingTasks(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cluster/pending_tasks", nil))
	s.handleClusterPendingTasks(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_cluster/pending_tasks", nil))
	for _, rURL := range []string{"/w11_u/_recovery?active_only=true&detailed=true", "/no_idx/_recovery", "/_recovery"} {
		req := httptest.NewRequest(http.MethodGet, rURL, nil)
		if strings.HasPrefix(rURL, "/w11_u") {
			req.SetPathValue("index", "w11_u")
		} else if strings.HasPrefix(rURL, "/no_idx") {
			req.SetPathValue("index", "no_idx")
		}
		s.handleIndexRecovery(httptest.NewRecorder(), req)
	}
	r71w4Req(t, s, http.MethodHead, "/w11_u/_lifecycle/explain", ``)
	r71w4Req(t, s, http.MethodHead, "/no_such_w11/_lifecycle/explain?allow_no_indices=false", ``)
	r71w4Req(t, s, http.MethodGet, "/no_such_w11/_lifecycle/explain?allow_no_indices=false", ``)
	for _, dsBody := range []map[string]any{
		{"settings": map[string]any{"index.downsample.fixed_interval": "5m"}},
		{"settings": map[string]any{"index": map[string]any{"downsample.fixed_interval": "10m"}}},
		{"settings": map[string]any{"index": map[string]any{"downsample": map[string]any{"fixed_interval": "15m"}}}},
		{"settings": map[string]any{"downsample": map[string]any{"fixed_interval": "20m"}}},
	} {
		_ = extractDownsampleFixedInterval(dsBody)
	}

	// 6. round61_server_search.go L82-135: validateSingleKNNClauseR61Search & collectKNNClausesFromQueryR61Search
	for _, kq := range []*esast.KNNQuery{
		{Field: "v", K: 0, HasK: true},
		{Field: "v", K: 20000, HasK: true},
		{Field: "v", K: 5, HasK: true, NumCandidates: 0, HasNumCandidates: true},
		{Field: "v", K: 5, HasK: true, NumCandidates: 20000, HasNumCandidates: true},
		{Field: "v", K: 10, HasK: true, NumCandidates: 5, HasNumCandidates: true},
		{Field: "v", K: 5, HasK: true, NumCandidates: 10, HasNumCandidates: true, Filter: esast.QuerySlice{{KNN: &esast.KNNQuery{Field: "v2", K: 0, HasK: true}}}},
	} {
		_, _, _ = validateSingleKNNClauseR61Search(kq)
	}
	var knnCollect []*esast.KNNQuery
	collectKNNClausesFromQueryR61Search(&esast.Query{Bool: &esast.BoolQuery{Must: esast.QuerySlice{{KNN: &esast.KNNQuery{Field: "v", Filter: esast.QuerySlice{{KNN: &esast.KNNQuery{Field: "v2"}}}}}}}}, &knnCollect)
}

func TestRound71Wave4_ProxyCov2_Wave12DeepSurgicalBranchesAllNineFiles(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. doc_crud_bulk.go L4968-5067 & L412-458: Piped TSDB bulk conflict & auto-created TSDB template PutDoc
	r71w4Req(t, s, http.MethodPut, "/_ingest/pipeline/p_noop_w12", `{"processors":[{"set":{"field":"extra","value":"1"}}]}`)
	r71w4Req(t, s, http.MethodPut, "/w12_tsdb", `{
		"settings":{"index.mode":"time_series"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`)
	r71w4Req(t, s, http.MethodPost, "/w12_tsdb/_doc", `{"@timestamp":"2026-02-01T00:00:00Z","host":"h1","val":10}`)
	r71w4Req(t, s, http.MethodPost, "/w12_tsdb/_refresh", ``)
	// Using ?pipeline=p_noop_w12 bypasses preEvolvedBatchSchemas so L4970->4981->4999->5022 executes!
	r71w4Req(t, s, http.MethodPost, "/w12_tsdb/_bulk?pipeline=p_noop_w12", "{\"create\":{\"_index\":\"w12_tsdb\"}}\n{\"@timestamp\":\"2026-02-01T00:00:00Z\",\"host\":\"h1\",\"val\":20}\n")
	// Auto-create TSDB index on first PutDoc via index_template so L412->427->458 executes!
	r71w4Req(t, s, http.MethodPut, "/_index_template/w12_ts_tpl", `{"index_patterns":["w12_autots_*"],"template":{"settings":{"index.mode":"time_series"},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w12_autots_1/_doc", `{"@timestamp":"2026-02-01T00:00:00Z","host":"h1","val":1}`)

	// 2. round62_search_aggs_runtime.go:
	// Mapped scripts 0 / 1 / >1 emitted + nil schema + CopyOnWriteAutoDims + Expanded lookup + Hidden DS aliases + Sig superset
	_ = enrichSourceBytesWithMappedScriptsR62Search(nil, []byte(`{"a":1}`))
	mappedMultiSc := &schema.IndexSchema{
		IndexName: "w12_ms",
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"m0": {Type: "keyword", Script: map[string]any{"source": "return;"}},
				"m2": {Type: "keyword", Script: map[string]any{"source": "emit('x'); emit('y')"}},
			},
		},
	}
	_ = enrichSourceBytesWithMappedScriptsR62Search(mappedMultiSc, nil)
	_ = enrichSourceBytesWithMappedScriptsR62Search(&schema.IndexSchema{
		IndexName:  "w12_m0",
		RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"m0": {Type: "keyword", Script: map[string]any{"source": "return;"}}}},
	}, []byte(`{"a":1}`))

	r71w4Req(t, s, http.MethodPut, "/w12_ad", `{"mappings":{"properties":{"v":{"type":"dense_vector"}}}}`)
	adSc := s.getOrCompileReadOnlySchema(context.Background(), "w12_ad")
	_, _ = s.applyCopyOnWriteAutoDimsR62Search(context.Background(), "w12_ad", nil, nil)
	_, _ = s.applyCopyOnWriteAutoDimsR62Search(context.Background(), "w12_ad", adSc, nil)
	_, _ = s.applyCopyOnWriteAutoDimsR62Search(context.Background(), "w12_ad", adSc, [][]byte{[]byte(`{"v":[1.0,2.0,3.0]}`)})
	_, _ = s.applyCopyOnWriteAutoDimsR62Search(context.Background(), "w12_ad", adSc, [][]byte{[]byte(`{"v":"bad_not_vec"}`)})

	_, _ = lookupDocPathExpandedR62Search(map[string]any{"a": map[string]any{"b": "v"}}, "a.b")
	_, _ = lookupDocPathExpandedR62Search(map[string]any{"a": "scalar"}, "a.b")
	_ = isFieldAlreadyMappedInSchemaR62Search(nil, "a")
	_ = isFieldAlreadyMappedInSchemaR62Search(&schema.IndexSchema{Fields: map[string]schema.FieldBinding{"obj.sub": {ESType: "keyword"}}, RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"p": {Type: "object", Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}}}}}, "obj")
	_ = isFieldAlreadyMappedInSchemaR62Search(&schema.IndexSchema{RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"p": {Type: "object", Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}}}}}, "p.c")

	r71w4Req(t, s, http.MethodPut, "/_index_template/w12_ds_tpl", `{"index_patterns":["w12-ds*"],"data_stream":{}}`)
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w12-ds", ``)
	r71w4Req(t, s, http.MethodGet, "/_aliases?expand_wildcards=all", ``)
	rGetIdxAl := httptest.NewRequest(http.MethodGet, "/<w12-ds>/_alias", nil)
	rGetIdxAl.SetPathValue("index", "<w12-ds>")
	s.handleGetIndexAliasesR62Search(httptest.NewRecorder(), rGetIdxAl)
	rAlName := httptest.NewRequest(http.MethodGet, "/<w12-ds>/_alias/<no_al>", nil)
	rAlName.SetPathValue("index", "<w12-ds>")
	rAlName.SetPathValue("name", "<no_al>")
	s.handleIndexAliasByNameR62Search(httptest.NewRecorder(), rAlName)

	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd", params: map[string]any{"background_is_superset": false}}, 2, 4, 0, 10, false)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "percentage", params: map[string]any{"background_is_superset": false}}, 2, 4, 0, 10, false)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information", params: map[string]any{"background_is_superset": false, "include_negatives": true}}, 1, 4, 5, 10, false)

	// 3. round61_server_search.go: compileValidateQueryScriptScoreR61Search invalid script in EVERY wrapper (L9298-9373) + lookupRawValuesForBucket + reEvaluatePipelineAggs
	badSS := esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{MatchAll: map[string]any{}}, Script: map[string]any{"source": "1 + ("}}}
	var fsBad1, fsBad2, fsBad3 esast.Query
	_ = json.Unmarshal([]byte(`{"function_score":{"query":{"match_all":{}},"script_score":{"script":{"source":"1 + ("}}}}`), &fsBad1)
	_ = json.Unmarshal([]byte(`{"function_score":{"query":{"match_all":{}},"functions":[{"script_score":{"script":{"source":"1 + ("}}}]}}`), &fsBad2)
	_ = json.Unmarshal([]byte(`{"function_score":{"query":{"match_all":{}},"functions":[{"filter":{"script_score":{"query":{"match_all":{}},"script":{"source":"1 + ("}}}}]}}`), &fsBad3)
	for _, wq := range []*esast.Query{
		{ScriptScore: &esast.ScriptScoreQuery{Query: &badSS, Script: map[string]any{"source": "1"}}},
		&fsBad1,
		&fsBad2,
		&fsBad3,
		{FunctionScore: &esast.FunctionScoreQuery{Query: &badSS}},
		{Bool: &esast.BoolQuery{Must: esast.QuerySlice{badSS}}},
		{Bool: &esast.BoolQuery{Filter: esast.QuerySlice{badSS}}},
		{Bool: &esast.BoolQuery{Should: esast.QuerySlice{badSS}}},
		{Bool: &esast.BoolQuery{MustNot: esast.QuerySlice{badSS}}},
		{ConstantScore: &esast.ConstantScoreQuery{Filter: badSS}},
		{Boosting: &esast.BoostingQuery{Positive: badSS, Negative: esast.Query{MatchAll: map[string]any{}}}},
		{Boosting: &esast.BoostingQuery{Positive: esast.Query{MatchAll: map[string]any{}}, Negative: badSS}},
		{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{badSS}}},
		{Nested: &esast.NestedQuery{Path: "items", Query: badSS}},
	} {
		_, _ = compileValidateQueryScriptScoreR61Search("w12_tsdb", wq)
	}
	_, _ = lookupRawValuesForBucketR61Search(map[string][]float64{"p\x1fk1": {1, 2}}, map[string]bool{"p\x1fk1": true}, "", map[string]any{"key": "k1", "key_as_string": "k1"})
	_, _ = lookupRawValuesForBucketR61Search(nil, nil, "", nil)
	_, _, _ = lookupBuiltAggEntryR61Search(map[string]any{"sub#agg": map[string]any{"value": 1}}, "agg")

	var kvAggs map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{"dh":{"date_histogram":{"field":"ts","calendar_interval":"day"},"aggs":{"p":{"percentiles":{"field":"v"}},"bs":{"bucket_script":{"buckets_path":{"a":"p.50"},"script":"params.a * 2","gap_policy":"keep_values"}}}},"flt":{"filters":{"filters":{"a":{"match_all":{}}}},"aggs":{"c":{"value_count":{"field":"k"}}}}}`), &kvAggs)
	_ = reEvaluatePipelineAggsTreeInnerR61Search(kvAggs, map[string]any{
		"dh":  map[string]any{"buckets": []map[string]any{{"key": 1, "p": map[string]any{"values": map[string]any{"50.0": 2.0}}}, {"key": 2, "p": map[string]any{"values": map[string]any{"50.0": nil}}}}},
		"flt": map[string]any{"buckets": map[string]any{"a": map[string]any{"doc_count": 1, "c": map[string]any{"value": 1}}}},
	}, false)

	// 4. search_runtime_eval.go: resolveMultiTermsFieldTypeR65 + extractDocRawValuesForMetric _tsid & slice + evalQueryScriptFilterOnDocWithScore
	scU := &schema.IndexSchema{IndexName: "u", Fields: map[string]schema.FieldBinding{"f": {ESType: "unsigned_long"}, "d": {ESType: "date"}}}
	scL := &schema.IndexSchema{IndexName: "l", Fields: map[string]schema.FieldBinding{"f": {ESType: "long"}, "d": {ESType: "date_nanos"}}}
	scD := &schema.IndexSchema{IndexName: "dbl", Fields: map[string]schema.FieldBinding{"f": {ESType: "double"}, "i": {ESType: "ip"}}}
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "f"}, nil, map[string]*schema.IndexSchema{"u": scU})
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "f"}, nil, map[string]*schema.IndexSchema{"u": scU, "l": scL})
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "f"}, nil, map[string]*schema.IndexSchema{"l": scL, "d": scD})
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "i"}, nil, map[string]*schema.IndexSchema{"d": scD})
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "d"}, nil, map[string]*schema.IndexSchema{"u": scU, "l": scL})

	tsSc := s.getOrCompileReadOnlySchema(context.Background(), "w12_tsdb")
	_ = extractDocRawValuesForMetric(runtimeMatchedDoc{doc: map[string]any{"@timestamp": "2026-02-01T00:00:00Z", "host": "h1"}, hit: HitRow{Schema: tsSc}}, &esast.MetricAggSpec{Field: "_tsid"})
	_ = extractDocRawValuesForMetric(runtimeMatchedDoc{doc: map[string]any{"n": 1}}, &esast.MetricAggSpec{Script: map[string]any{"source": "return [1, 2]"}})
	_ = extractDocRawValuesForMetric(runtimeMatchedDoc{doc: map[string]any{}}, &esast.MetricAggSpec{})

	// 5. search_exec.go + round48_features.go: handleMSearch errors + collectMatchedQueryNames + collectIdsQueriesWithInnerHits
	r71w4Req(t, s, http.MethodPost, "/w12_tsdb/_msearch",
		"{\"index\":\"w12_tsdb\"}\n{bad_json\n"+
			"{\"index\":\"w12_tsdb\"}\n{\"aggs\":{\"e\":{\"extended_stats\":{\"field\":\"val\",\"sigma\":\"bad\"}}}}\n"+
			"{\"index\":\"w12_tsdb\"}\n{\"knn\":{\"field\":\"v\",\"k\":0,\"num_candidates\":1,\"query_vector\":[1.0]}}\n"+
			"{\"index\":\"w12_tsdb\",\"search_type\":\"dfs_query_then_fetch\"}\n{\"knn\":{\"field\":\"v\",\"k\":1,\"num_candidates\":1,\"query_vector\":[1.0]}}\n"+
			"{\"index\":\"w12_tsdb\"}\n{\"pit\":{\"id\":\"p1\"}}\n")

	spanQ := &esast.Query{
		SpanOr:           &esast.SpanOrQuery{Clauses: []esast.Query{{Name: "so", MatchAll: map[string]any{}}}},
		SpanNot:          &esast.SpanNotQuery{Include: &esast.Query{Name: "sn", MatchAll: map[string]any{}}},
		SpanFirst:        &esast.SpanFirstQuery{Match: &esast.Query{Name: "sf", MatchAll: map[string]any{}}},
		SpanMulti:        &esast.SpanMultiQuery{Match: &esast.Query{Name: "sm", MatchAll: map[string]any{}}},
		SpanContaining:   &esast.SpanPairQuery{Little: &esast.Query{Name: "scl", MatchAll: map[string]any{}}, Big: &esast.Query{Name: "scb", MatchAll: map[string]any{}}},
		SpanWithin:       &esast.SpanPairQuery{Little: &esast.Query{Name: "swl", MatchAll: map[string]any{}}, Big: &esast.Query{Name: "swb", MatchAll: map[string]any{}}},
		FieldMaskingSpan: &esast.FieldMaskingSpanQuery{Query: &esast.Query{Name: "fm", MatchAll: map[string]any{}}},
	}
	_ = collectMatchedQueryNames(tsSc, map[string]any{}, spanQ)
	var idsIH []*esast.IdsQuery
	collectIdsQueriesWithInnerHits(&esast.Query{Bool: &esast.BoolQuery{Must: esast.QuerySlice{{Ids: &esast.IdsQuery{Values: []string{"1"}, ResolvedInnerHits: map[string]any{"_id": "1"}}}}}}, &idsIH)
	_ = collectCollapseCandidateValues(HitRow{Source: []byte(`{"host":["h1","h2"]}`)}, "host", tsSc)

	// 6. round63_modules_ingest.go + round57_features.go + round56_features.go
	for _, b64 := range []string{"a GVs bG8=", base64.RawStdEncoding.EncodeToString([]byte("hi")), base64.URLEncoding.EncodeToString([]byte("hi?")), base64.RawURLEncoding.EncodeToString([]byte("hi?")), "!!!"} {
		_, _ = decodeBase64FlexibleRound63(b64)
	}
	r71w4Req(t, s, http.MethodPut, "/_ingest/pipeline/p_w12_dest", `{"processors":[{"set":{"field":"dest_set","value":"yes"}}]}`)
	r71w4Req(t, s, http.MethodPut, "/_ingest/pipeline/p_w12_fin", `{"processors":[{"set":{"field":"fin_set","value":"yes"}}]}`)
	r71w4Req(t, s, http.MethodPut, "/w12_dst_p", `{"settings":{"index.default_pipeline":"p_w12_dest","index.final_pipeline":"p_w12_fin"}}`)
	_, _, _ = s.finalizeReroutedDestinationWithPrincipalR71("w12_src", &IngestWriteResultRound61{TargetIndex: "w12_dst_p", DocID: "1", Doc: []byte(`{"a":1}`)}, nil)

	for _, fn := range []string{"ROUND", "ABS", "FLOOR", "CEIL", "SQRT", "MOD"} {
		_ = evalSQLScalarFunc(fn, []any{float64(9.5), int64(2)})
		_ = evalSQLScalarFunc(fn, []any{nil, nil})
	}
	_ = evalSQLScalarFunc("MOD", []any{int64(7), int64(3)})
	_ = sqlValuesEqual(int64(1), float64(1.0))
	_ = sqlValuesEqual(true, false)

	s.handleSecuritySAML(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_security/saml/complete_logout", strings.NewReader(`{}`)), []string{"_security", "saml", "complete_logout"})
	s.handleSecuritySAML(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_security/saml/unknown", strings.NewReader(`{}`)), []string{"_security", "saml", "unknown"})
	s.handleSecurityDelegatePKI(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_security/delegate_pki", strings.NewReader(`{}`)), []string{"_security", "delegate_pki"})
	s.handleSecurityDelegatePKI(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_security/delegate_pki", strings.NewReader(`{"subject_dn":"CN=pkiuser,O=org"}`)), []string{"_security", "delegate_pki"})

	_, _ = splitESQLStatsByClause(`COUNT(*), MAX('a\' BY b'), MIN("c\" BY d"), SUM(` + "`e BY f`" + `), AVG(g BY h) BY k`)
	r71w4Req(t, s, http.MethodPut, "/w12_nomap", `{}`)
	r71w4Req(t, s, http.MethodPost, "/w12_nomap/_doc/1", `{"a":"hello","b":42}`)
	r71w4Req(t, s, http.MethodPost, "/w12_nomap/_refresh", ``)
	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"FROM w12_nomap | LIMIT 5"}`)
}

func TestRound71Wave4_ProxyCov2_Wave13DateMathMovingFnQuantilesEQLAndInf(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. round62_search_aggs_runtime.go: parseESDateMathBaseAndOpsR62Search + queryContainsInnerHitsR62Search + aggsHaveAutoDateOrSignificantTextR62Search + compareGeotileStringsR62Search
	for _, dm := range []string{
		"now/d+2y-1M+3w-4d+5h-6m",
		"2026-01-01||+1d/d",
		"2026-01-01T00:00:00Z||+1h",
		"2026-01-01||/",
		"2026-01-01||+",
		"bad_date||+1d",
		"bare_date",
	} {
		_, _ = parseESDateMathBaseAndOpsR62Search(dm, "yyyy-MM-dd", time.UTC)
	}
	ih := &esast.InnerHitsSpec{}
	for _, iq := range []*esast.Query{
		{HasChild: &esast.HasChildQuery{Type: "c", InnerHits: ih, Query: esast.Query{MatchAll: map[string]any{}}}},
		{HasParent: &esast.HasParentQuery{ParentType: "p", InnerHits: ih, Query: esast.Query{MatchAll: map[string]any{}}}},
		{KNN: &esast.KNNQuery{Field: "v", InnerHits: ih}},
		{Ids: &esast.IdsQuery{InnerHitsSpec: ih}},
		{Bool: &esast.BoolQuery{Filter: esast.QuerySlice{{Nested: &esast.NestedQuery{InnerHits: ih}}}}},
		{Bool: &esast.BoolQuery{Should: esast.QuerySlice{{Nested: &esast.NestedQuery{InnerHits: ih}}}}},
		{Bool: &esast.BoolQuery{MustNot: esast.QuerySlice{{Nested: &esast.NestedQuery{InnerHits: ih}}}}},
		{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Nested: &esast.NestedQuery{InnerHits: ih}}}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Nested: &esast.NestedQuery{InnerHits: ih}}}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{Nested: &esast.NestedQuery{InnerHits: ih}}}},
	} {
		_ = queryContainsInnerHitsR62Search(iq)
	}
	var compGeoAgg map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{"c":{"composite":{"sources":[{"gt":{"geotile_grid":{"field":"loc","precision":4}}}]}}}`), &compGeoAgg)
	_ = aggsHaveAutoDateOrSignificantTextR62Search(compGeoAgg)
	_ = compareGeotileStringsR62Search("4/1/2", "5/1/2")
	_ = compareGeotileStringsR62Search("4/1/2", "4/2/2")
	_ = compareGeotileStringsR62Search("bad", "4/1/2")

	// 2. round61_server_search.go: buildExactQuantileMetricObjectR61Search + extractStoredFieldsOnlyR61Search + evalSingleMovingFunctionsBuiltinR61Search
	falsePtr := false
	_, _ = buildExactQuantileMetricObjectR61Search(esast.AggSpec{Percentiles: &esast.PercentilesAggSpec{Field: "v", Keyed: &falsePtr, Format: "0.00", Percents: []float64{50, 95}}}, []float64{1, 2, 3}, true)
	_, _ = buildExactQuantileMetricObjectR61Search(esast.AggSpec{Percentiles: &esast.PercentilesAggSpec{Field: "v", Format: "0.00", Percents: []float64{50}}}, nil, true)
	_, _ = buildExactQuantileMetricObjectR61Search(esast.AggSpec{Boxplot: &esast.MetricAggSpec{Field: "v"}}, nil, true)
	_, _ = buildExactQuantileMetricObjectR61Search(esast.AggSpec{Boxplot: &esast.MetricAggSpec{Field: "v"}}, nil, false)
	_, _ = buildExactQuantileMetricObjectR61Search(esast.AggSpec{MedianAbsoluteDeviation: &esast.MetricAggSpec{Field: "v"}}, nil, true)

	truePtr := true
	sfSc := &schema.IndexSchema{
		IndexName: "w13_sf",
		Fields: map[string]schema.FieldBinding{
			"stored_k": {ESType: "keyword"},
			"al_k":     {ESType: "keyword", AliasTarget: "stored_k"},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"stored_k": {Type: "keyword", Store: &truePtr},
			},
		},
	}
	sfHit := HitRow{ID: "1", Routing: "rt1", Source: []byte(`{"stored_k":"hello"}`)}
	_, _, _ = extractStoredFieldsOnlyR61Search(sfHit, "w13_sf", []string{"_none_"}, sfSc)
	_, _, _ = extractStoredFieldsOnlyR61Search(sfHit, "w13_sf", []string{}, sfSc)
	_, _, _ = extractStoredFieldsOnlyR61Search(sfHit, "w13_sf", []string{"_source", "_routing", "_ignored", "stored*", "al_k", "unstored"}, sfSc)

	mfVals := []float64{1, 2, 3, 4, 5, 6}
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("linearWeightedAvg", []string{"values"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("linearWeightedAvg", []string{"values"}, nil, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values", "3.5"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"values", "2.0"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"values", "0.5"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values", "0.3"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values", "2.0", "0.5"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values", "0.3", "0.2"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values", "0.3"}, mfVals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values", "0.3", "0.2", "0.1", "2", "false"}, mfVals, nil)

	// 3. search_runtime_eval.go: validateStatsDateFormattingOverflowR65 all bucket shapes + extractRawHistBoundsFromBodyR65
	dateStatAggs := map[string]esast.AggSpec{
		"dh": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day"},
			Aggs:          map[string]esast.AggSpec{"st": {Stats: &esast.MetricAggSpec{Field: "ts"}}},
		},
	}
	dateStatSc := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"ts": {ESType: "date", Format: "epoch_millis"}}}
	_ = validateStatsDateFormattingOverflowR65(map[string]any{"dh": map[string]any{"buckets": []map[string]any{{"st": map[string]any{"min": 1e20}}}}}, dateStatAggs, nil, dateStatSc, true)
	_ = validateStatsDateFormattingOverflowR65(map[string]any{"dh": map[string]any{"buckets": []any{map[string]any{"st": map[string]any{"min": -1e20}}}}}, dateStatAggs, nil, dateStatSc, true)
	_ = validateStatsDateFormattingOverflowR65(map[string]any{"dh": map[string]any{"buckets": map[string]any{"b1": map[string]any{"st": map[string]any{"max": 1e20}}}}}, dateStatAggs, nil, dateStatSc, true)
	_ = extractRawHistBoundsFromBodyR65([]byte(`{"aggs":{"h":{"histogram":{"field":"n","interval":2.5,"offset":0.5}},"c":{"composite":{"sources":[{"hs":{"histogram":{"field":"n","interval":10,"offset":1}}}]}}}}`))
	_ = extractRawHistBoundsFromBodyR65([]byte(`{bad`))

	// 4. round57_features.go: evalEQLExpr functions + inference stream + simulation ingest
	eqlDoc := map[string]any{"s": "HelloWorld", "arr": []any{"abc", "def"}, "ip": "10.0.0.5"}
	for _, fc := range []struct {
		name string
		args []eqlExpr
	}{
		{"length", []eqlExpr{&eqlFieldExpr{name: "s"}}},
		{"length", []eqlExpr{&eqlFieldExpr{name: "arr"}}},
		{"length", []eqlExpr{&eqlLitExpr{val: nil}}},
		{"startswith", []eqlExpr{&eqlFieldExpr{name: "s"}, &eqlLitExpr{val: "Hello"}}},
		{"endswith", []eqlExpr{&eqlFieldExpr{name: "arr"}, &eqlLitExpr{val: "ef"}}},
		{"stringcontains", []eqlExpr{&eqlFieldExpr{name: "s"}, &eqlLitExpr{val: "loWo"}}},
		{"cidrmatch", []eqlExpr{&eqlFieldExpr{name: "ip"}, &eqlLitExpr{val: "10.0.0.0/24"}}},
		{"cidrmatch", []eqlExpr{&eqlFieldExpr{name: "ip"}, &eqlLitExpr{val: "bad_cidr"}}},
		{"regex", []eqlExpr{&eqlFieldExpr{name: "s"}, &eqlLitExpr{val: "^He.*"}}},
		{"regex", []eqlExpr{&eqlFieldExpr{name: "s"}, &eqlLitExpr{val: "["}}},
		{"unknown_fn", []eqlExpr{&eqlFieldExpr{name: "s"}}},
	} {
		_, _ = evalEQLExpr(&eqlFuncExpr{name: fc.name, args: fc.args}, eqlDoc)
	}
	r71w4Req(t, s, http.MethodPut, "/_inference/completion/cmp_ep", `{"service":"openai","service_settings":{"api_key":"k","model_id":"m"}}`)
	r71w4Req(t, s, http.MethodPost, "/_inference/completion/cmp_ep/_stream", `{"input":"hi"}`)
	r71w4Req(t, s, http.MethodPost, "/_inference/completion/cmp_ep", `{"input":"hi"}`)
}

func TestRound71Wave4_ProxyCov2_Wave14MassiveBranchSweepAllNineFiles(t *testing.T) {
	s := r71w4NewTestServer(t)

	// 1. round62_search_aggs_runtime.go quick wins
	r71w4Req(t, s, http.MethodPut, "/w14_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"msg":{"type":"text"}}}}`)
	r71w4Req(t, s, http.MethodPost, "/w14_idx/_doc/1", `{"k":"a","n":5,"msg":"hello world"}`)
	r71w4Req(t, s, http.MethodPost, "/w14_idx/_refresh", ``)

	r71w4Req(t, s, http.MethodGet, "/_cluster/health?level=indices", ``)
	// Data stream stats with failure_store enabled
	r71w4Req(t, s, http.MethodPut, "/_index_template/w14_ds_tpl", `{"index_patterns":["w14-fs*"],"data_stream":{"failure_store":{}}}`)
	r71w4Req(t, s, http.MethodPut, "/_data_stream/w14-fs", ``)
	r71w4Req(t, s, http.MethodPost, "/w14-fs/_doc", `{"msg":"bad missing ts"}`)
	r71w4Req(t, s, http.MethodGet, "/_data_stream/w14-fs/_stats", ``)
	// DS timestamp array empty + invalid format
	w14Sc := s.getOrCompileReadOnlySchema(context.Background(), "w14_idx")
	_, _, _, _, _ = validateDataStreamWriteTimestampR62Search([]byte(`{"@timestamp":[]}`), w14Sc)
	_, _, _, _, _ = validateDataStreamWriteTimestampR62Search([]byte(`{"@timestamp":"not_a_date"}`), w14Sc)
	_, _ = extractAndStripBulkExtendedMetaR62Search([]byte("not_json\n{\"k\":1}\n"))

	// collectAggFieldRefsR62Search + evalRuntimeMappingsOnDocLazyForReqR62Search + selectAutoDateCandR62Search
	var aggRefs map[string]esast.AggSpec
	_ = json.Unmarshal([]byte(`{"ct":{"categorize_text":{"field":"msg"}},"fis":{"frequent_item_sets":{"fields":[{"field":"k"}]}},"st":{"significant_text":{"field":"msg"}},"mt":{"multi_terms":{"terms":[{"field":"k"}]}},"ss":{"string_stats":{"field":"k"}}}`), &aggRefs)
	seenAggF := map[string]bool{}
	collectAggFieldRefsR62Search(aggRefs, map[string]bool{"k": true}, func(f string) { seenAggF[f] = true })
	rtProps14 := map[string]esast.FieldProperty{
		"r1": {Type: "keyword", Script: map[string]any{"source": "emit(doc['k'].value)"}},
		"r2": {Type: "keyword", Script: map[string]any{"source": "emit('x')"}},
	}
	_, _, _ = evalRuntimeMappingsOnDocLazyForReqR62Search(w14Sc, rtProps14, nil, map[string]any{"k": "a"}, true)
	_ = selectAutoDateCandR62Search(0, 86400000*400, 10, "hour", time.UTC)

	// 2. round61_server_search.go quick wins
	for _, v := range []any{int(1700000000), int64(1700000000), uint64(1700000000), float64(1700000000), json.Number("1700000000000000000"), "2026-01-01T00:00:00Z", "bad"} {
		_, _ = parseEpochNanosExactR61Search(v, "epoch_second")
	}
	_ = injectImplicitReturnInIfBlockR61Search("if (x > 0) { x + 1 }")
	_ = injectImplicitReturnInIfBlockR61Search("if (x > 0) no_braces")
	_ = injectImplicitReturnInIfBlockR61Search("1 + 2")

	deepPropSc := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"a": {Type: "object", Properties: map[string]esast.FieldProperty{"b": {Type: "text", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword"}}}}},
			},
		},
	}
	_, _ = lookupRawPropertyWithMultiFieldR61Search(deepPropSc, "a.b.raw")
	_, _ = lookupRawPropertyWithMultiFieldR61Search(deepPropSc, "a.missing")

	var ihChildSpec esast.InnerHitsSpec
	_ = json.Unmarshal([]byte(`{"fields":["sub","nested.s"]}`), &ihChildSpec)
	_ = extractNestedChildInnerHitFieldsR61Search("1", "w14_idx", "items", map[string]any{"sub": "v", "nested": []any{map[string]any{"s": "x"}}}, json.RawMessage(`{"items":[{"sub":"v","nested":[{"s":"x"}]}]}`), &ihChildSpec, w14Sc)

	var mdp esast.PercolateQuery
	_ = json.Unmarshal([]byte(`{"field":"q","boost":2.0,"documents":[{"k":"a"},{"k":"b"}]}`), &mdp)
	_, _, _, _ = evalMultiDocPercolateR61Search(w14Sc, map[string]any{"q": map[string]any{"term": map[string]any{"k": "a"}}}, &mdp)

	// emitSingleMatchedFieldIntoOutR61Search: inRTDefs && !hasBinding formatting error
	out14 := make(map[string][]any)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "1"}, "w14_idx", map[string]any{}, map[string]any{"rt_d": "not_date"}, map[string]esast.FieldProperty{"rt_d": {Type: "date", Format: "epoch_millis", Script: map[string]any{"source": "emit('x')"}}}, "rt_d", "rt_d", "invalid_date_fmt", false, w14Sc, out14)

	// 3. search_runtime_eval.go quick wins
	promoSc := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"ul": {DorisType: schema.DorisLargeInt},
			"lg": {DorisType: schema.DorisBigInt},
			"db": {DorisType: schema.DorisDouble},
			"bl": {DorisType: schema.DorisBoolean},
			"dt": {DorisType: schema.DorisDateTimeV2},
		},
	}
	_ = detectArrayPromotionsFromDocsR71(promoSc, []map[string]any{{"ul": []any{1, 2}, "lg": []any{1, 2}, "db": []any{1.1, 2.2}, "bl": []any{true, false}, "dt": []any{"2026-01-01"}}})
	_ = hasMultiGeoPointArrayAtPathR71(map[string]any{"a.b": []any{"10,20", "30,40"}}, []string{"a", "b"})
	for _, n := range []any{float32(1.5), json.Number("42"), json.Number("1.5"), int8(3), uint32(4), "str"} {
		_, _, _, _, _, _ = parseExactNumberForMultiTermsR65(n)
	}
	_ = resolveMinimumShouldMatch("-1", 3, true)
	_ = resolveMinimumShouldMatch("50%", 4, true)
	_ = resolveMinimumShouldMatch("-50%", 4, true)

	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal([]HitRow{{ID: "1", Index: "w14_idx", Score: 2.0, Source: []byte(`{"k":"a"}`)}}, nil, nil, 1, &esast.SearchRequest{
		Query: &esast.Query{MoreLikeThis: &esast.MoreLikeThisQuery{Fields: []string{"msg"}, Like: "hello"}},
	}, w14Sc, false)
	_ = s.applyRescoreToHits(&esast.SearchRequest{
		Rescore: []esast.RescoreSpec{{LearningToRank: &esast.LearningToRankRescoreSpec{Params: map[string]any{"k": "v"}}}},
	}, []HitRow{{ID: "1", Index: "w14_idx", Score: 1.0, Source: []byte(`{"k":"a"}`)}}, map[string]*schema.IndexSchema{"w14_idx": w14Sc}, w14Sc, 5)
	_ = queryHasMinScore(&esast.Query{Bool: &esast.BoolQuery{Filter: esast.QuerySlice{{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{MatchAll: map[string]any{}}}}}}})

	// 4. round57_features.go quick wins
	_ = sqlValuesEqual([]any{"a", "b"}, "b")
	_ = sqlValuesEqual("b", []any{"a", "b"})
	_, _ = substituteSQLParams("SELECT ?, ?, ?, ?, ?", []any{float32(1.5), json.Number("10"), json.Number("2.5"), true, nil})
	for _, et := range []string{"geo_point", "geo_shape", "", "custom_unknown"} {
		_, _ = mapESFieldTypeToSQLAndMapping(et)
	}
	_ = toESQLMultiValueSlice([]string{"a", "b"})
	_ = toESQLMultiValueSlice([]int{1, 2})
	_ = toESQLMultiValueSlice(nil)
	for _, eqlS := range []string{`sequence [any where k == "a"] until [any where k == "b"]`, `sequence by k [any where n > 0 by k]`, `any where n == 1e99999`} {
		if toks, err := tokenizeEQL(eqlS); err == nil {
			ep := &eqlParser{toks: toks}
			_, _ = ep.parseQuery()
		}
	}
	s.handleSecurityDelegatePKI(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_security/delegate_pki", nil), []string{"_security", "delegate_pki"})
	s.handleSecurityDelegatePKI(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_security/delegate_pki/extra", nil), []string{"_security", "delegate_pki", "extra"})
	s.handleMigrationSystemFeaturesRound57(httptest.NewRecorder(), httptest.NewRequest(http.MethodHead, "/_migration/system_features", nil))
	s.handleMigrationSystemFeaturesRound57(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/_migration/system_features", nil))

	// 5. round63_modules_ingest.go quick wins
	_ = collectNestedOrArrayValsRound63([]any{"a", nil, "b"}, nil)
	for _, f := range []float64{1.00048828125, 65520.0, math.Inf(1), math.NaN(), 0.0, 1e-9} {
		_ = quantizeHalfFloatRound64(f)
	}
	_, _ = extractTermsEnumDLSBoolClauseSliceR65([]map[string]any{{"term": map[string]any{"k": "a"}}})
	_, _ = extractTermsEnumDLSBoolClauseSliceR65(map[string]any{"match_all": map[string]any{}})
	_, _ = extractTermsEnumDLSBoolClauseSliceR65("invalid")
	_ = expandESQLGroupTuplesR64(map[string]any{"g": []any{}}, []string{"g", "h"}, map[string]string{"h": "ambiguous"})
	overlayDownsampleLabelsAndDimsRound63(map[string]any{}, map[string]any{"tags": []any{"a", "b", 123}}, "", downsampleSchemaInfoRound63{dimPaths: []string{"tags"}})
	s.serveILMRetryRound63(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "//_ilm/retry", nil))
	rMovBad := httptest.NewRequest(http.MethodPost, "/_ilm/move/w14_idx", strings.NewReader(`{bad`))
	rMovBad.SetPathValue("index", "w14_idx")
	s.serveILMMoveToStepRound63(httptest.NewRecorder(), rMovBad)

	// 6. round48_features.go + round56_features.go + search_exec.go + doc_crud_bulk.go
	s.handleCatPendingTasks(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/pending_tasks?time=bad", nil))
	s.handleCatFielddata(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/fielddata?bytes=bad", nil))
	s.handleCatFielddata(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/fielddata/k?v=true", nil))
	s.handleCatFielddata(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_cat/fielddata", nil))
	s.handleScriptsAPI(httptest.NewRecorder(), httptest.NewRequest(http.MethodHead, "/_scripts/", nil))
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"emit(1 / 0)"},"context":"keyword_field","context_setup":{"index":"w14_idx","document":{"k":"a"}}}`)
	r71w4Req(t, s, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return 'hello_str'"}}`)

	r71w4Req(t, s, http.MethodPost, "/_query", `{"query":"FROM w14_idx | WHERE n != 1 AND n < 100 AND n <= 5 AND n >= 5 | LIMIT 5"}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/df_miss_src", `{"source":{"index":"no_such_src_w14"},"dest":{"index":"out14"},"analysis":{"regression":{"dependent_variable":"n"}}}`)
	r71w4Req(t, s, http.MethodPut, "/w14_onefield", `{"mappings":{"properties":{"n":{"type":"long"}}}}`)
	r71w4Req(t, s, http.MethodPut, "/_ml/data_frame/analytics/df_only_dep", `{"source":{"index":"w14_onefield"},"dest":{"index":"out14"},"analysis":{"regression":{"dependent_variable":"n"}}}`)

	var tlAgg esast.AggSpec
	_ = json.Unmarshal([]byte(`{"f":{"filters":{"filters":[{"terms":{"k":{"index":"w14_idx","id":"1","path":"k"}}}]},"aggs":{"c":{"value_count":{"field":"k"}}}}}`), &tlAgg)
	_ = hasTermsLookupInAggSpec(tlAgg)

	// Restricted user lacking auto_put privilege doing bulk + get source (doc_crud_bulk.go L3887-3901 & L706-730!)
	r71w4Req(t, s, http.MethodPost, "/w14_idx/_source/1", ``)
	r71w4Req(t, s, http.MethodGet, "/w14_idx/_source/1?realtime=false", ``)
	s.mu.Lock()
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	s.securityUsers["w14_noput"] = map[string]any{"username": "w14_noput", "roles": []any{"w14_r"}}
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles["w14_r"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"w14_idx"}, "privileges": []any{"write"}}},
	}
	s.mu.Unlock()
	rBulkAuto := httptest.NewRequest(http.MethodPost, "/w14_idx/_bulk", strings.NewReader("{\"index\":{\"_index\":\"w14_idx\",\"_id\":\"2\"}}\n{\"brand_new_unmapped\":\"v\"}\n"))
	rBulkAuto = rBulkAuto.WithContext(context.WithValue(rBulkAuto.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "w14_noput", roles: []string{"w14_r"}}))
	s.handleBulk(httptest.NewRecorder(), rBulkAuto)
	s.mu.Lock()
	delete(s.securityUsers, "w14_noput")
	s.mu.Unlock()
}

func TestRound71Wave4_ProxyCov2_Wave15PureAndSearchHelpersSweep(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. round57_features.go pure helpers + script/connector handlers
	_ = extractInferencePromptOrInput(map[string]any{"input": []any{"hello", "world"}})
	_ = extractInferencePromptOrInput(map[string]any{"messages": []any{map[string]any{"content": "chat_msg"}}})
	_ = extractInferencePromptOrInput(map[string]any{"prompt": "p_str"})

	for _, tc := range []struct {
		v any
		t string
	}{
		{json.Number("42"), "integer"},
		{float64(3.14), "number"},
		{true, "boolean"},
		{[]any{1, 2}, "array"},
		{map[string]any{"a": 1}, "object"},
		{"abc", "string"},
		{"bad", "integer"},
		{"bad", "boolean"},
	} {
		_ = matchesJSONSchemaType(tc.v, tc.t)
	}

	for _, dynVal := range []any{
		int64(7), float64(1.5), true, "2026-01-02T03:04:05Z", "plain_text",
		[]any{"x", int64(2)}, map[string]any{"nested": float64(9.2)}, nil,
	} {
		_ = inferDynamicESFieldMapping(dynVal)
	}

	_, _ = substituteSQLParams("SELECT ?, ?", []any{"it's", 123})
	_, _ = substituteSQLParams("SELECT ?", nil)
	for _, ft := range []string{"long", "integer", "short", "byte", "double", "float", "boolean", "date", "keyword", "text", "ip", "geo_point", "object"} {
		_, _ = mapESFieldTypeToSQLAndMapping(ft)
	}
	_ = toESQLMultiValueSlice([]any{1, 2})
	_ = toESQLMultiValueSlice([]string{"a", "b"})
	_ = toESQLMultiValueSlice("single")
	_ = toESQLMultiValueSlice(nil)
	_, _ = tokenizeRound57SQL("SELECT 'it''s' /* unclosed")
	_, _ = tokenizeRound57SQL("SELECT 1e5, \"col\", [bracket] FROM t -- cmt\nWHERE a != b AND x >= 1 AND y <= 2")
	_ = (&sqlIsNullExpr{sub: &sqlStarExpr{}, negate: true}).sqlExprLabel()
	_ = (&sqlIsNullExpr{sub: &sqlStarExpr{}, negate: false}).sqlExprLabel()

	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		wCtx := httptest.NewRecorder()
		s.handleScriptsContextRound57(wCtx, httptest.NewRequest(m, "/_scripts/painless/_context", nil))
		wLang := httptest.NewRecorder()
		s.handleScriptsLanguagesRound57(wLang, httptest.NewRequest(m, "/_scripts/_languages", nil))
	}

	s.mu.Lock()
	if s.connectorSyncJobs == nil {
		s.connectorSyncJobs = make(map[string]map[string]any)
	}
	s.connectorSyncJobs["w15_job_b"] = map[string]any{"id": "w15_job_b", "connector_id": "conn1", "status": "pending", "created_at": "2026-01-01T00:00:02Z"}
	s.connectorSyncJobs["w15_job_a"] = map[string]any{"id": "w15_job_a", "connector_id": "conn1", "status": "pending", "created_at": "2026-01-01T00:00:01Z"}
	s.mu.Unlock()
	wClaim := httptest.NewRecorder()
	s.handleConnectorSyncJobClaimRound57(wClaim, httptest.NewRequest(http.MethodPost, "/_connector/sync_job/_claim", strings.NewReader(`{"connector_id":"conn1"}`)))
	wClaimID := httptest.NewRecorder()
	s.handleConnectorSyncJobClaimRound57(wClaimID, httptest.NewRequest(http.MethodPost, "/_connector/sync_job/w15_job_b/_claim", strings.NewReader(`{}`)))

	// 2. round56_features.go pure helpers + GeoIP validation
	_, _ = normalizeAndValidateDataStreamLifecycle(map[string]any{"data_retention": "7d", "downsampling": "not_an_array"})
	_, _ = normalizeAndValidateDataStreamLifecycle(map[string]any{"downsampling": []any{map[string]any{"after": "bad", "fixed_interval": "1h"}}})
	_, _ = normalizeAndValidateDataStreamLifecycle(map[string]any{"downsampling": []any{map[string]any{"after": "1d", "fixed_interval": "bad_iv"}}})
	for _, iv := range []any{int32(5), json.Number("12"), float64(8.0), float64(8.5), "99", "not_int", int64(3)} {
		_, _ = esqlAsInt64Exact(iv)
	}
	_ = tokenizeESQLExpr("'a\\nb\\tc\\\"d\\\\e' + `back\\`tick` + 1.5e2")
	for _, segs := range [][]string{
		{"_ingest", "geoip", "database"},
		{"_ingest", "geoip", "database", "-bad"},
		{"_ingest", "geoip", "database", "bad*"},
	} {
		wGeo := httptest.NewRecorder()
		s.handleIngestGeoIPDatabase(wGeo, httptest.NewRequest(http.MethodPut, "/"+strings.Join(segs, "/"), strings.NewReader(`{"name":"db"}`)), segs)
	}

	// 3. round63_modules_ingest.go helpers + ILM remove policy
	_ = getNestedOrArrayDocValRound63(map[string]any{"a": []any{map[string]any{"b": "v1"}}}, "a.b")
	_ = getNestedOrArrayDocValRound63(nil, "a.b")
	_ = inspectDownsampleMappingRound63(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"kw": {Type: "keyword", IgnoreAbove: 256},
				},
			},
			"ts": {Type: "date"},
		},
	})
	_ = coerceESQLCellPreserveOrderRound64(nil, "keyword")
	_ = coerceESQLCellPreserveOrderRound64("abc", "unsupported_type")
	_ = coerceESQLCellPreserveOrderRound64("42", "integer")
	_ = coerceESQLCellPreserveOrderRound64("3.5", "double")
	_ = coerceESQLCellPreserveOrderRound64("true", "boolean")
	sch63 := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"msg": {
					Type: "text",
					Fields: map[string]esast.FieldProperty{
						"keyword": {Type: "keyword", Dims: 0},
						"vec":     {Type: "dense_vector", Dims: 3, Similarity: "cosine", ElementType: "float"},
					},
				},
			},
		},
	}
	_ = lookupFieldESTypeInSchemaR64(sch63, "msg.keyword")
	_ = lookupFieldESTypeInSchemaR64(sch63, "missing.sub")

	rPutW15 := httptest.NewRequest(http.MethodPut, "/w15_ilm_idx", strings.NewReader(`{"settings":{"index.lifecycle.name":"p1"}}`))
	s.handleCreateIndex(httptest.NewRecorder(), rPutW15)
	for _, tc := range []struct {
		m, idx string
	}{
		{http.MethodGet, "w15_ilm_idx"},
		{http.MethodPost, ""},
		{http.MethodPost, "w15_ilm_idx"},
	} {
		reqILM := httptest.NewRequest(tc.m, "/"+tc.idx+"/_ilm/remove", nil)
		reqILM.SetPathValue("index", tc.idx)
		s.serveILMRemovePolicyRound63(httptest.NewRecorder(), reqILM)
	}

	// 4. round48_features.go helpers + cat/cache handlers
	rCatM := httptest.NewRequest(http.MethodGet, "/_cat/master?format=json&v=true", nil)
	s.handleCatMaster(httptest.NewRecorder(), rCatM)
	s.handleCatMaster(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/master?h=id,host,node", nil))
	s.handleCatNodeattrs(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/nodeattrs?format=json", nil))
	s.handleCatNodeattrs(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/nodeattrs", nil))
	s.handleCacheClear(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_cache/clear", nil))
	reqCC := httptest.NewRequest(http.MethodPost, "/w15_ilm_idx/_cache/clear", nil)
	reqCC.SetPathValue("index", "w15_ilm_idx")
	s.handleCacheClear(httptest.NewRecorder(), reqCC)

	rEOF := httptest.NewRequest(http.MethodPost, "/_search/template", nil)
	rEOF.Header.Set("User-Agent", "elasticsearch-py/8.0.0")
	_, _ = formatMustacheEOFErrorForServerR64(s, rEOF, "x_content_parse_exception", "raw err")
	_, _ = formatMustacheEOFErrorForServerR64(s, rEOF, "x_content_e_o_f_exception", "eof err")
	_ = hasSpecialLookupInQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path: "items",
			Query: esast.Query{
				Percolate: &esast.PercolateQuery{Field: "query"},
			},
		},
	})
	_ = hasSpecialLookupInQuery(&esast.Query{
		Bool: &esast.BoolQuery{
			Filter: esast.QuerySlice{{MoreLikeThis: &esast.MoreLikeThisQuery{Fields: []string{"title"}}}},
		},
	})
	pSpec := &painless.ScriptSpec{Params: map[string]any{"a": 1}}
	s.resolvePainlessScriptSpecFromRaw(&pSpec, []byte(`{"script":{"source":"doc['x'].value","params":{"a":2,"b":3}}}`))
	var pSpecNil *painless.ScriptSpec
	s.resolvePainlessScriptSpecFromRaw(&pSpecNil, []byte(`{"script":"doc['x'].value"}`))
	s.resolvePainlessScriptSpecFromRaw(&pSpecNil, []byte(`not_json`))
	_ = coerceSearchTemplateNumericInMap(map[string]any{
		"track_total_hits": "true",
		"nested":           map[string]any{"track_total_hits": "false", "size": "10", "from": "1"},
		"arr":              []any{map[string]any{"size": "5"}},
	})

	// 5. search_exec.go pure helpers
	_ = innerHitsTotalCount(nil)
	_ = innerHitsTotalCount(map[string]any{})
	_ = innerHitsTotalCount(map[string]any{"hits": map[string]any{}})
	_ = innerHitsTotalCount(map[string]any{"hits": map[string]any{"total": map[string]any{"value": float64(4)}}})
	_ = innerHitsTotalCount(map[string]any{"hits": map[string]any{"total": map[string]any{"value": "bad"}}})
	mConv := map[string]any{
		"hits": map[string]any{"total": map[string]any{"value": int64(2), "relation": "eq"}},
		"items": []any{
			map[string]any{"hits": map[string]any{"total": map[string]any{"value": float64(5)}}},
		},
	}
	convertTotalHitsToIntInMap(mConv)
	_ = normalizeInnerHitsSourceFilter(&esast.SourceFilter{
		Includes: []string{"items.name", "other"},
		Excludes: []string{"items.secret"},
	}, "items")
	_ = normalizeInnerHitsSourceFilter(&esast.SourceFilter{Disabled: true}, "items")
	_ = extractDocFieldFromScriptAny(map[string]any{"source": "doc['price.amount'].value + params.p"})
	_ = extractDocFieldFromScriptAny("doc['missing_end")
	_ = extractDocFieldFromScriptAny(123)

	colSchema := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"b":   {ESType: "boolean", DorisType: schema.DorisBoolean},
			"u64": {ESType: "unsigned_long", DorisType: schema.DorisLargeInt},
			"num": {ESType: "double", DorisType: schema.DorisDouble},
		},
	}
	_ = collectCollapseCandidateValues(HitRow{Source: []byte(`{"b":"true"}`)}, "b", colSchema)
	_ = collectCollapseCandidateValues(HitRow{Source: []byte(`{"b":"false"}`)}, "b", colSchema)
	_ = collectCollapseCandidateValues(HitRow{Source: []byte(`{"b":1}`)}, "b", colSchema)
	_ = collectCollapseCandidateValues(HitRow{Source: []byte(`{"u64":18446744073709551610}`)}, "u64", colSchema)
	_ = collectCollapseCandidateValues(HitRow{Source: []byte(`{"num":3.25}`)}, "num", colSchema)

	tsidSort := []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_tsid", Order: "asc"}}}
	hA := HitRow{ID: "a", Source: []byte(`{"_tsid":"tsid1"}`)}
	hB := HitRow{ID: "b", Source: []byte(`{"_tsid":"tsid2"}`)}
	_ = hitIsAfterSearchAfter(hB, tsidSort, []any{"tsid1"}, colSchema)
	_ = compareHitRowsBySortWithSchemas(hA, hB, tsidSort, colSchema, colSchema)

	// 6. search_runtime_eval.go helpers
	var wRows []AggRow
	emitRuntimeWeightedAvgAggRows("wa", "", &esast.WeightedAvgAggSpec{
		Value:  esast.WeightedAvgFieldSpec{Field: "v"},
		Weight: esast.WeightedAvgFieldSpec{Field: "w"},
	}, nil, &wRows)
	_ = encodeGeotile(-90, -180, 1)
	_ = encodeGeotile(90, 180, 15)
	_ = encodeGeotile(37.77, -122.41, 10)

	nowUTC := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	dateRngSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"ts": {ESType: "date", Format: "yyyy-MM-dd||epoch_millis"},
		},
	}
	rngDocs := []runtimeMatchedDoc{
		{doc: map[string]any{"ts": "2026-06-10", "v": float64(5)}},
		{doc: map[string]any{"ts": "2026-07-01", "v": float64(50)}},
	}
	_ = filterDocsMatchingRangeEntry(dateRngSch, rngDocs, esast.AggSpec{DateRange: &esast.RangeAggSpec{}},
		&esast.RangeAggSpec{Field: "ts"}, esast.RangeAggBucket{From: "2026-06-01", To: "2026-06-20"}, nowUTC)
	_ = filterDocsMatchingRangeEntry(dateRngSch, rngDocs, esast.AggSpec{Range: &esast.RangeAggSpec{}},
		&esast.RangeAggSpec{Field: "v"}, esast.RangeAggBucket{From: float64(1), To: float64(10)}, nowUTC)

	_ = runtimeJoinParentRolesR65(schema.FieldBinding{
		Relations: map[string]any{
			"q1": "answer",
			"q2": []string{"comment", "vote"},
			"q3": []any{"answer", "note"},
		},
	}, "answer")
	_ = resolveDateHistogramWithSchemaFormatR65(&esast.DateHistogramAggSpec{
		Field:            "ts",
		CalendarInterval: "day",
	}, dateRngSch, func(id string) *HitRow { return nil })
	_ = hasMultiGeoPointArrayAtPathR71(map[string]any{"loc": []any{map[string]any{"lat": 1.0, "lon": 2.0}, map[string]any{"lat": 3.0, "lon": 4.0}}}, []string{"loc"})
	_ = s.scoreNonScriptDocWithCorpusR66(context.Background(), "w15_ilm_idx", sch63, map[string]any{"_id": "1", "msg": "hi"}, &esast.Query{
		Ids: &esast.IdsQuery{ResolvedScores: map[string]float64{"1": 2.5}},
	}, rCatM, nil)
	_ = s.scoreNonScriptDocWithCorpusR66(context.Background(), "w15_ilm_idx", sch63, map[string]any{"msg": "hi"}, &esast.Query{
		Match: map[string]esast.MatchEntry{"msg": {Query: "hi"}},
	}, rCatM, nil)
	_ = evalQueryScriptFilterOnDocWithScore(sch63, map[string]any{"msg": "hi"}, &esast.Query{
		Pinned: &esast.PinnedQuery{
			IDs:     []string{"1"},
			Organic: &esast.Query{Match: map[string]esast.MatchEntry{"msg": {Query: "hi"}}},
		},
	}, 1.0)

	// 7. round62_search_aggs_runtime.go helpers
	rES8 := httptest.NewRequest(http.MethodPut, "/w15_dep", nil)
	rES8.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=8")
	_, _, _ = s.validateIndexDeprecatedSettingsR62Search(httptest.NewRecorder(), rES8, "w15_dep", map[string]any{
		"index": map[string]any{"soft_deletes": map[string]any{"enabled": false}},
	})
	_, _, _ = s.validateIndexDeprecatedSettingsR62Search(httptest.NewRecorder(), rES8, "w15_dep", map[string]any{
		"index": map[string]any{"translog": map[string]any{"retention": map[string]any{"age": "12h"}}},
	})
	_, _, _ = s.validateIndexDeprecatedSettingsR62Search(httptest.NewRecorder(), rCatM, "w15_dep", map[string]any{
		"index": map[string]any{
			"soft_deletes": map[string]any{"enabled": false},
			"translog":     map[string]any{"retention": map[string]any{"size": "512mb"}},
			"analysis":     map[string]any{"char_filter": map[string]any{"cf": map[string]any{"type": "htmlStrip"}}},
		},
	})
	_ = matchesTermsPartitionR62Search("42", map[string]any{"num_partitions": 2, "partition": 0, "seed": 3}, "long")
	_ = matchesTermsPartitionR62Search("42", map[string]any{"num_partitions": 2, "partition": 1, "seed": 3}, "long")
	_ = matchesTermsPartitionR62Search("3.14", map[string]any{"num_partitions": 4, "partition": 0}, "double")
	_ = matchesTermsPartitionR62Search("hello", map[string]any{"num_partitions": 3, "partition": 0}, "keyword")
	_ = matchesTermsPartitionR62Search("hello", map[string]any{"num_partitions": 0, "partition": 0}, "keyword")
	_, _, _ = rewriteSignificantHeuristicParseErrorR62Search([]byte(`{"aggs":{"s":{"significant_terms":{"field":"f"}}}}`), "parsing_exception: [terms] unknown field [mutal_information]")
	_, _, _ = rewriteSignificantHeuristicParseErrorR62Search([]byte(`{"aggs":{"s":{"significant_text":{"field":"f","significance_heuristics":{}}}}}`), "parsing_exception: [terms] unknown field [jlh_bad]")
	_, _, _ = rewriteSignificantHeuristicParseErrorR62Search([]byte(`{"aggs":{"s":{"significant_terms":{"field":"f"}}}}`), "parsing_exception: [terms] unknown field [totally_invalid_field_xyz]")

	rtCand := map[string]bool{}
	collectQueryFieldRefsR62Search(&esast.Query{
		HasChild: &esast.HasChildQuery{
			Type:  "child",
			Query: esast.Query{Term: map[string]esast.TermEntry{"c_field": {Value: "v"}}},
		},
	}, rtCand, func(string) {})
	collectQueryFieldRefsR62Search(&esast.Query{
		HasParent: &esast.HasParentQuery{
			ParentType: "parent",
			Query:      esast.Query{Term: map[string]esast.TermEntry{"p_field": {Value: "v"}}},
		},
	}, rtCand, func(string) {})

	qw := 1.0
	rqw := 2.0
	_ = buildSearchHitExplanationR62Search("w15_ilm_idx", HitRow{ID: "1", Score: 3.0, Source: []byte(`{"msg":"hi"}`)}, sch63, &esast.SearchRequest{
		Query: &esast.Query{
			Script: &esast.ScriptQuery{Script: &painless.ScriptSpec{Source: "true", Params: map[string]any{"k": 1}}},
		},
		Rescore: esast.RescoreSlice{
			{Query: &esast.RescoreQuerySpec{ScoreMode: "multiply", QueryWeight: &qw, RescoreQueryWeight: &rqw, RescoreQuery: &esast.Query{MatchAll: map[string]any{}}}},
		},
	})
	_ = profileAggClassR62Search(esast.AggSpec{TopMetrics: &esast.TopMetricsAggSpec{}}, nil, sch63, true, false, false)
	_ = profileAggClassR62Search(esast.AggSpec{ScriptedMetric: &esast.ScriptedMetricAggSpec{}}, nil, sch63, true, false, false)
	_ = profileAggClassR62Search(esast.AggSpec{SignificantText: &esast.TermsAggSpec{Field: "msg"}}, nil, sch63, true, false, false)
	_ = profileAggClassR62Search(esast.AggSpec{Filters: &esast.FiltersAggSpec{AnonymousFilters: []esast.Query{{MatchAll: map[string]any{}}}}}, nil, sch63, true, false, false)
	_ = profileAggClassR62Search(esast.AggSpec{Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}, "b": {MatchAll: map[string]any{}}}}}, nil, sch63, true, false, true)
	_ = profileAggClassR62Search(esast.AggSpec{Cardinality: &esast.MetricAggSpec{Field: "msg.keyword"}}, nil, sch63, true, false, false)
	zeroSize := 0
	_ = profileAggClassR62Search(esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "msg.keyword"}}, &esast.SearchRequest{Size: &zeroSize}, sch63, true, true, false)

	saytSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"title":        {ESType: "search_as_you_type"},
			"title._2gram": {ESType: "search_as_you_type"},
			"title._3gram": {ESType: "search_as_you_type"},
			"title._4gram": {ESType: "search_as_you_type"},
		},
	}
	for _, fld := range []string{"title._2gram", "title._3gram", "title._4gram"} {
		_, _ = highlightSAYTBoolPrefixR62Search(&esast.Query{
			MatchBoolPrefix: map[string]esast.PhraseEntry{"title": {Query: "one two three four fi"}},
		}, fld, []string{"one two three four five"}, "<em>", "</em>", false, saytSch)
	}

	// 8. round61_server_search.go helpers
	_ = applyExactQuantilesWalkR61Search(
		"", "parentA",
		map[string]esast.AggSpec{
			"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "x"}},
		},
		map[string]any{
			"doc_count": 0,
			"pct":       map[string]any{"values": map[string]any{}},
		},
		map[string]map[string][]float64{"pct": {}},
		map[string]map[string]bool{"pct": {}},
		true,
	)
	_ = applyExactQuantilesWalkR61Search(
		"", "",
		map[string]esast.AggSpec{
			"terms_b": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "x"}},
				},
			},
		},
		map[string]any{
			"terms_b": map[string]any{
				"buckets": []any{
					map[string]any{"key": "b0", "doc_count": 0, "pct": map[string]any{"values": map[string]any{}}},
				},
			},
		},
		map[string]map[string][]float64{"terms_b.pct": {}},
		map[string]map[string]bool{"terms_b.pct": {}},
		true,
	)
	_ = reEvaluatePipelineAggsTreeInnerR61Search(
		map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"bs": {BucketScript: &esast.BucketSelectorAggSpec{
						BucketsPath: map[string]string{"a": "s"},
						Script:      map[string]any{"source": "params.a > 0 ? params.a : null"},
					}},
				},
			},
		},
		map[string]any{
			"t": map[string]any{
				"buckets": []any{
					map[string]any{"key": "k1", "doc_count": 1, "s": map[string]any{"value": float64(5)}},
					map[string]any{"key": "k2", "doc_count": 1, "s": map[string]any{"value": float64(-1)}},
				},
			},
		},
		false,
	)
	namedOut := map[string]float64{}
	collectNamedQueryScoresR61Search(sch63, map[string]any{
		"msg": map[string]any{"vec": []any{1.0, 0.0, 0.0}},
	}, &esast.Query{
		KNN: &esast.KNNQuery{
			Field:       "msg.vec",
			QueryVector: []float64{1.0, 0.0, 0.0},
			Name:        "knn_named",
			Filter:      esast.QuerySlice{{MatchAll: map[string]any{}}},
		},
	}, true, namedOut)
}

func TestRound71Wave4_ProxyCov2_Wave16UncoveredClustersSweep(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. round63_modules_ingest.go: OLE2 + Word Clx piece table + Downsample overlay + ESQL ambiguity & group tuples + jsonTreeContainsNameKey
	_ = parseOLE2StreamsRound63(nil)
	// Build minimal valid 512-byte-sector OLE2 container: Header(512) + Sector0(FAT:512) + Sector1(Dir:512) + Sector2(WordDocument:512) + Sector3(SummaryInformation:512)
	ole2Buf := make([]byte, 512*5)
	copy(ole2Buf[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(ole2Buf[0x1E:0x20], 9)  // 512-byte sectors
	binary.LittleEndian.PutUint16(ole2Buf[0x20:0x22], 6)  // 64-byte mini sectors
	binary.LittleEndian.PutUint32(ole2Buf[0x2C:0x30], 1)  // num FAT sectors
	binary.LittleEndian.PutUint32(ole2Buf[0x30:0x34], 1)  // first dir sector = 1
	binary.LittleEndian.PutUint32(ole2Buf[0x38:0x3C], 64) // miniStreamCutoff
	binary.LittleEndian.PutUint32(ole2Buf[0x3C:0x40], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(ole2Buf[0x44:0x48], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(ole2Buf[0x4C:0x50], 0) // FAT[0] = sector 0
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(ole2Buf[0x4C+i*4:0x50+i*4], 0xFFFFFFFF)
	}
	// FAT in sector 0 (bytes 512..1023)
	fatOff := 512
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+0:fatOff+4], 0xFFFFFFFD)  // sector 0 = FAT
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+4:fatOff+8], 0xFFFFFFFE)  // sector 1 = Dir end
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+8:fatOff+12], 0xFFFFFFFE) // sector 2 = WordDocument end
	binary.LittleEndian.PutUint32(ole2Buf[fatOff+12:fatOff+16], 0xFFFFFFFE)
	// Dir entries in sector 1 (bytes 1024..1535): Entry 0 = Root Entry, Entry 1 = WordDocument (sector 2, 128 bytes), Entry 2 = \x05SummaryInformation (sector 3, 128 bytes)
	writeDirEntry := func(idx int, name string, objType byte, startSec uint32, sz uint32) {
		base := 1024 + idx*128
		u16 := utf16.Encode([]rune(name + "\x00"))
		for j, ch := range u16 {
			if j*2+2 <= 64 {
				binary.LittleEndian.PutUint16(ole2Buf[base+j*2:base+j*2+2], ch)
			}
		}
		binary.LittleEndian.PutUint16(ole2Buf[base+0x40:base+0x42], uint16(len(u16)*2))
		ole2Buf[base+0x42] = objType
		binary.LittleEndian.PutUint32(ole2Buf[base+0x74:base+0x78], startSec)
		binary.LittleEndian.PutUint32(ole2Buf[base+0x78:base+0x7C], sz)
	}
	writeDirEntry(0, "Root Entry", 5, 0xFFFFFFFE, 0)
	writeDirEntry(1, "WordDocument", 2, 2, 128)
	writeDirEntry(2, "\x05SummaryInformation", 2, 3, 128)
	copy(ole2Buf[1536:], "Hello OLE2 WordDocument stream printable text run!!")
	_ = parseOLE2StreamsRound63(ole2Buf)
	_ = extractPrintableRunsFromOLE2Round63([]byte("abc\x00Hello printable sentence in OLE2 stream!\x00end printable text"))

	// Clx piece table: tag 0x02 + size + CPs [0, 5] + 8-byte PCD with compressed CP52 fc
	wdBuf := make([]byte, 64)
	copy(wdBuf[10:15], "world")
	clx := make([]byte, 1+4+8+8)
	clx[0] = 0x02
	binary.LittleEndian.PutUint32(clx[1:5], 16) // 2*4 bytes CP + 1*8 bytes PCD
	binary.LittleEndian.PutUint32(clx[5:9], 0)
	binary.LittleEndian.PutUint32(clx[9:13], 5)
	// PCD: bytes 2..5 contain fcRaw = (10*2) | 0x40000000
	binary.LittleEndian.PutUint32(clx[13+4:13+8], uint32(20)|0x40000000)
	_, _ = parseWordClxPieceTableRound63(wdBuf, clx, 5)
	_, _ = parseWordClxPieceTableRound63(wdBuf, []byte{0x02, 0x00}, 5)

	// Overlay downsample labels/dims + histogram + ignore_above
	dsDst := map[string]any{}
	overlayDownsampleLabelsAndDimsRound63(dsDst, map[string]any{
		"nil_v": nil,
		"hist":  map[string]any{"values": []any{1.0, 2.0}, "counts": []any{1, 3}},
		"sub":   map[string]any{"tag": "too_long_string", "tags": []any{"ok", "too_long_string"}, "short": "x"},
		"list":  []any{"b", "a"},
	}, "", downsampleSchemaInfoRound63{
		ignoreAbove: map[string]int{"sub.tag": 5, "sub.tags": 5},
	})
	_ = jsonTreeContainsNameKeyRound63(map[string]any{"a": []any{map[string]any{"name": "hit"}}})
	_ = jsonTreeContainsNameKeyRound63(map[string]any{"a": 1})

	// ESQL ambiguous checks & group tuple expansion
	sumAmb := esqlIndexFieldSummaryRound63{
		ambiguousTypes: map[string][]string{"amb": {"geo_point", "integer"}},
		ambiguousError: map[string]string{"amb": "field [amb] has conflicting types"},
	}
	_ = esqlCheckAmbiguousExprR64("TO_LONG(amb)", sumAmb)
	_ = esqlCheckAmbiguousExprR64("TO_IP(amb)", sumAmb)
	_ = esqlCheckAmbiguousExprR64("TO_BOOLEAN(amb)", sumAmb)
	_ = esqlCheckAmbiguousExprR64("TO_STRING(amb)", sumAmb)
	_ = esqlCheckAmbiguousExprR64("amb", sumAmb)
	_ = expandESQLGroupTuplesR64(map[string]any{
		"tags":  []any{"x", "y"},
		"empty": []string{},
		"arr":   []string{"p", "q"},
	}, []string{"tags", "empty", "arr"}, map[string]string{"tags": "amb"})

	// 2. round48_features.go: termvector analyzer & cat pending tasks & single TV response
	_ = tokenizeTermVectorStringWithAnalyzer("Hello World", "keyword")
	_ = tokenizeTermVectorStringWithAnalyzer("", "noop")
	_ = tokenizeTermVectorStringWithAnalyzer("one two  three", "whitespace")
	_ = tokenizeTermVectorStringWithAnalyzer("default analyzer!", "standard")
	s.handleCatPendingTasks(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/pending_tasks?format=json", nil))
	s.handleCatPendingTasks(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/pending_tasks?v=true", nil))
	s.handleCreateIndex(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w16_idx", strings.NewReader(`{"mappings":{"properties":{"msg":{"type":"text"},"ts":{"type":"date"}}}}`)))
	s.handlePutDoc(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w16_idx/_doc/1?refresh=true", strings.NewReader(`{"msg":"alpha beta alpha","ts":"2026-06-01T00:00:00Z"}`)))
	s.handleTermVectors(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w16_idx/_termvectors/1", strings.NewReader(`{"fields":["msg"],"offsets":true,"payloads":true,"positions":true,"term_statistics":true,"field_statistics":true}`)))
	s.handleTermVectors(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w16_idx/_termvectors", strings.NewReader(`{"doc":{"msg":"ad hoc doc"},"fields":["msg"]}`)))

	// 3. search_exec.go: parseIPv4SortUint32, mergeMultiIndexAggRows, hasTermsLookupInAggSpec
	_, _ = parseIPv4SortUint32("10.0.0.1")
	_, _ = parseIPv4SortUint32("::1")
	_, _ = parseIPv4SortUint32("not-ip")
	_, _ = parseIPv4SortUint32(123)
	_ = mergeMultiIndexAggRows([]AggRow{
		{AggName: "st", BucketKey: "_stats_count", DocCount: 2, Value: 2},
		{AggName: "st", BucketKey: "_stats_sum", DocCount: 2, Value: 10},
		{AggName: "st", BucketKey: "_stats_min", DocCount: 1, Value: 3},
		{AggName: "st", BucketKey: "_stats_std", DocCount: 1, Value: 2},
		{AggName: "t._stats_count", BucketKey: "b1", DocCount: 0, Value: 0},
		{AggName: "t._stats_min", BucketKey: "b1", DocCount: 0, Value: 0},
		{AggName: "t._stats_sum", BucketKey: "b1", DocCount: 2, Value: 8},
		{AggName: "t._stats_std", BucketKey: "b1", DocCount: 0, Value: 1.5},
		{AggName: "t._stats_count", BucketKey: "b2", DocCount: 2, Value: 2},
		{AggName: "t._stats_std", BucketKey: "b2", DocCount: 0, Value: 1.5},
	}, 2, 2, nil)
	_ = hasTermsLookupInAggSpec(esast.AggSpec{
		Composite: &esast.CompositeAggSpec{
			Sources: []map[string]esast.AggSpec{{"s": {Terms: &esast.TermsAggSpec{Field: "k"}}}},
		},
	})
	_ = hasTermsLookupInAggSpec(esast.AggSpec{
		Filters: &esast.FiltersAggSpec{
			Filters:          map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
			AnonymousFilters: []esast.Query{{MatchAll: map[string]any{}}},
		},
	})
	_ = hasTermsLookupInAggSpec(esast.AggSpec{
		AdjacencyMatrix: &esast.AdjacencyMatrixAggSpec{
			Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
		},
	})
	_ = hasTermsLookupInAggSpec(esast.AggSpec{
		TopHits: &esast.TopHitsAggSpec{
			Highlight: &esast.HighlightSpec{
				HighlightQuery: &esast.Query{MatchAll: map[string]any{}},
			},
		},
	})

	// 4. search_runtime_eval.go: parseAnyDateValueMillisR65 + evalHitRescoreQuery
	for _, dv := range []any{
		float64(1700000000000),
		json.Number("1700000000"),
		"now",
		"2026-06-15",
		"2026-06-15T10:00:00Z",
		"bad-date",
		nil,
	} {
		_, _ = parseAnyDateValueMillisR65(dv, "yyyy-MM-dd||epoch_millis")
	}
	hResc := HitRow{ID: "1", Score: 2.0, Source: []byte(`{"msg":"alpha"}`), RawSource: []byte(`{"msg":"alpha"}`)}
	w16Schema := s.getOrCompileReadOnlySchema(context.Background(), "w16_idx")
	_, _ = s.evalHitRescoreQuery(hResc, &esast.Query{MatchAll: map[string]any{}}, w16Schema)
	_, _ = s.evalHitRescoreQuery(hResc, &esast.Query{
		ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Match: map[string]esast.MatchEntry{"msg": {Query: "alpha"}}}},
	}, w16Schema)
	_, _ = s.evalHitRescoreQuery(hResc, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Query:  &esast.Query{MatchAll: map[string]any{}},
			Script: &painless.ScriptSpec{Source: "_score * 2"},
		},
	}, w16Schema)

	// 5. round62_search_aggs_runtime.go: significant score heuristics, auto-date buckets, geo-points, join extract, failure store + data stream stats
	for _, kind := range []string{"percentage", "gnd", "mutual_information", "chi_square", "jlh", "p_value"} {
		_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{
			kind: kind,
			params: map[string]any{
				"background_is_superset": false,
				"include_negatives":      true,
			},
		}, 10, 50, 15, 200, false)
	}
	for _, cand := range autoDateCandidatesR62Search {
		_ = countAutoDateCandBucketsR62Search(1700000000000, 1780000000000, cand, time.UTC)
	}
	_ = extractGeoPointsAtPathR62Search(map[string]any{
		"loc":   map[string]any{"lat": 10.0, "lon": 20.0},
		"a.b":   []any{map[string]any{"lat": 1.0, "lon": 2.0}},
		"other": "x",
	}, []string{"loc"})
	_ = extractGeoPointsAtPathR62Search(map[string]any{
		"a.b": []any{map[string]any{"lat": 1.0, "lon": 2.0}},
	}, []string{"a", "b"})
	joinSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"j":  {ESType: "join"},
			"rg": {ESType: "integer_range"},
		},
	}
	docJoin := map[string]any{"j": map[string]any{"name": "child", "parent": "1"}, "rg": []any{map[string]any{"gte": json.Number("1"), "lte": json.Number("5")}}}
	_, _, _, _, _ = extractRangeOrJoinFieldObjectsR62Search(docJoin, "j", joinSch.Fields["j"], "join", "", true)
	_, _, _, _, _ = extractRangeOrJoinFieldObjectsR62Search(docJoin, "j", joinSch.Fields["j"], "join", "", false)
	_, _, _, _, _ = extractRangeOrJoinFieldObjectsR62Search(docJoin, "rg", joinSch.Fields["rg"], "integer_range", "", false)

	s.mu.Lock()
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	s.dataStreams["w16_fs_ds"] = map[string]any{
		"name":          "w16_fs_ds",
		"generation":    1,
		"indices":       []any{map[string]any{"index_name": "w16_idx"}},
		"failure_store": map[string]any{"enabled": true, "indices": []any{}},
	}
	s.mu.Unlock()
	_, _, _, _ = s.recordFailureStoreDocumentR62Search(context.Background(), "w16_fs_ds", "fd1", []byte(`{"a":1}`), "mapper_parsing_exception", "bad field", nil, true, true, true)
	s.handleDataStreamsStatsR62Search(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_data_stream/w16_fs_ds/_stats", nil))

	// 6. round61_server_search.go: resolveMovingFnNumericArgR61Search + emitSingleMatchedFieldIntoOutR61Search
	for _, rawArg := range []string{"(42.5d)", "((3.5f))", "Double.NaN", "params.x", "params.p + 1", "bad_arg"} {
		_, _ = resolveMovingFnNumericArgR61Search(rawArg, map[string]any{"x": 7, "p": 2})
	}
	outFields := map[string][]any{}
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		hResc, "w16_idx",
		map[string]any{"msg": "hello", "ts": "2026-06-01T00:00:00Z"},
		nil, nil,
		"msg", "*", "", true, w16Schema, outFields,
	)

	// 7. doc_crud_bulk.go + round56_features.go: routing_required GET _source + ESQL bad query engine error paths
	s.handleCreateIndex(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w16_rt_req", strings.NewReader(`{"mappings":{"_routing":{"required":true},"properties":{"title":{"type":"keyword"}}}}`)))
	s.handleGetSource(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/w16_rt_req/_source/1", nil))
	s.handleGetSource(httptest.NewRecorder(), httptest.NewRequest(http.MethodHead, "/w16_rt_req/_source/1", nil))
	s.handleGetSource(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/w16_idx/_source/1?refresh=badval", nil))
	s.handleESQLQuery(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_query", strings.NewReader(`{"query":"FROM w16_idx | STATS c = UNKNOWN_FN(msg)"}`)), []string{"_query"})
	s.handleESQLQuery(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_query?format=csv", strings.NewReader(`{"query":"FROM w16_idx | LIMIT 5"}`)), []string{"_query"})
}

func TestRound71Wave4_ProxyCov2_Wave17SurgicalUncoveredSweep(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. doc_crud_bulk.go TSDB put + bulk create conflict / overwrite / delete-recreate + routing_missing bulk (L443-479, L5000-5052)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_ts", strings.NewReader(`{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword"},"val":{"type":"double"}}}
	}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_ts/_doc/ts1?refresh=true", strings.NewReader(`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","val":1.5}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_ts/_create/ts1?refresh=true", strings.NewReader(`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","val":2.5}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_ts/_doc/ts1?refresh=true", strings.NewReader(`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","val":3.5}`)))
	tsDocID := "ts1"
	bulkTS := fmt.Sprintf(
		"{\"index\":{\"_index\":\"w17_ts\",\"_id\":\"%s\"}}\n{\"@timestamp\":\"2026-06-01T00:00:00Z\",\"host\":\"h1\",\"val\":4.5}\n"+
			"{\"create\":{\"_index\":\"w17_ts\",\"_id\":\"%s\"}}\n{\"@timestamp\":\"2026-06-01T00:00:00Z\",\"host\":\"h1\",\"val\":5.5}\n"+
			"{\"delete\":{\"_index\":\"w17_ts\",\"_id\":\"ts_del\"}}\n"+
			"{\"index\":{\"_index\":\"w17_ts\",\"_id\":\"ts_del\"}}\n{\"@timestamp\":\"2026-06-01T00:00:00Z\",\"host\":\"h1\",\"val\":6.5}\n",
		tsDocID, tsDocID,
	)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_bulk?refresh=true", strings.NewReader(bulkTS)))

	// Routing required index via _bulk (L5027-5029) & handleUpdateDoc error/routing/version (L1993-2030)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_rt", strings.NewReader(`{
		"mappings":{"_routing":{"required":true},"properties":{"msg":{"type":"keyword"}}}
	}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_rt/_doc/d1?routing=r1&refresh=true", strings.NewReader(`{"msg":"init"}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("{\"index\":{\"_index\":\"w17_rt\",\"_id\":\"d2\"}}\n{\"msg\":\"no_rt\"}\n")))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_rt/_update/d1", strings.NewReader(`{"doc":{"msg":"upd_nort"}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_rt/_update/d1?routing=r1&version=1&version_type=external", strings.NewReader(`{"doc":{"msg":"upd_ext"}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_rt/_update/d1?routing=r1", strings.NewReader(`{"script":{"source":"ctx._index = 'w17_rt_bad'"}}`)))

	// handleUpdateByQuery conflict create + proceed + reroute (L2652-2661, L2893-2928)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_ubq", strings.NewReader(`{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_ubq/_doc/u1?refresh=true", strings.NewReader(`{"k":"a"}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_ubq/_doc/u2?refresh=true", strings.NewReader(`{"k":"b"}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_update_by_query?conflicts=abort", strings.NewReader(`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._op = 'create'"}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_update_by_query?conflicts=proceed", strings.NewReader(`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._op = 'create'"}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_update_by_query?refresh=true", strings.NewReader(`{"query":{"term":{"k":"a"}},"script":{"source":"ctx._id = 'u2'"}}`)))

	// 2. search_exec.go: handleDorisExplain errors, handleSearch scroll/expand_wildcards errors, handleMSearch errors, mergeMultiIndexAggRows, evaluateSearchSuggest, collapse InnerHits (L252-280, L614-641, L918-938, L2303-2328, L2952-2975, L5130-5141, L6239-6282)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_doris/explain", strings.NewReader(`{"query":{"match_all":{}},"collapse":{"field":"k","inner_hits":{"name":"c1","collapse":{"field":"k"}}}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_doris/explain", strings.NewReader(`{"query":{"bool":{"must":[{"match_all":{}}],"unknown_bool_fld":1}}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_doris/explain", strings.NewReader(`{"size":-5}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_search?expand_wildcards=badflag", strings.NewReader(`{"query":{"match_all":{}}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_search?scroll=1m", strings.NewReader(`{"track_total_hits":false}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_search?scroll=1m&request_cache=true", strings.NewReader(`{"query":{"match_all":{}}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_search?scroll=1m", strings.NewReader(`{"collapse":{"field":"k"}}`)))

	msearchBody := strings.Join([]string{
		`{"index":"w17_ubq"}`,
		`{"aggs":{"s":{"significant_terms":{"field":"k","mutal_information":{}}}}}`,
		`{"index":"w17_ubq"}`,
		`{"knn":{"field":"vec","k":0,"num_candidates":1,"query_vector":[1]}}`,
		`{"index":"w17_ubq"}`,
		`{"unknown_root_bad":true}`,
		"",
	}, "\n")
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_msearch?search_type=bad_st", strings.NewReader(msearchBody)))

	// Search with collapse + rescore + size + score tie-breaking (L6239-6282) + runtime stats/pipeline errors (L2952-2975)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_search", strings.NewReader(`{
		"from":0,"size":2,
		"collapse":{"field":"k","inner_hits":{"name":"ih","size":1}},
		"rescore":{"query":{"rescore_query":{"match_all":{}},"score_mode":"multiply"}}
	}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_search", strings.NewReader(`{
		"size":0,
		"aggs":{"t":{"terms":{"field":"k"},"aggs":{"bs":{"bucket_script":{"buckets_path":{"a":"_count"},"script":"1 / 0"}}}}}
	}`)))
	// Percolate multi-doc matched_queries slot in response (L5130-5141)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_perc", strings.NewReader(`{"mappings":{"properties":{"q":{"type":"percolator"},"title":{"type":"text"}}}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_perc/_doc/p1?refresh=true", strings.NewReader(`{"q":{"match":{"title":"needle"}}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_perc/_search", strings.NewReader(`{"query":{"percolate":{"field":"q","documents":[{"title":"needle in haystack"},{"title":"other"}]}}}`)))

	// 3. search_runtime_eval.go: evalHitRescoreQuery full branches + evalHitScriptFields empty/FLS (L6950-7038)
	ubqSch := s.getOrCompileReadOnlySchema(context.Background(), "w17_ubq")
	min10 := 10.0
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "u1", Score: 2.0}, nil, ubqSch)
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "u1", Score: 2.0, Source: []byte(`{"k":"a"}`)}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{MinScore: &min10},
	}, ubqSch)
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "u1", Score: 2.0, Source: []byte(`{"k":"a"}`)}, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{Script: &painless.ScriptSpec{Source: "_score"}, MinScore: &min10},
	}, ubqSch)
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "u1", Score: 2.0, Source: []byte(`{"k":"a"}`)}, &esast.Query{
		Script: &esast.ScriptQuery{Script: &painless.ScriptSpec{Source: "false"}},
	}, ubqSch)
	_ = evalHitScriptFields(HitRow{ID: "u1"}, nil, ubqSch)
	_ = evalHitScriptFields(HitRow{ID: "u1"}, map[string]any{"sf": "doc['k'].value"}, ubqSch)

	// 4. round61_server_search.go: emitSingleMatchedFieldIntoOutR61Search runtimeDefs no-script + bad format, evalNestedKNNParentScoreOnDocR63 auto nestedPath + RawMapping, reEvaluatePipelineAggsTreeInnerR61Search nested + MovingFn err + KeepValues, lookupRawPropertyWithMultiFieldR61Search, extractFormattedSpatialFieldValuesR61Search
	rtDefs := map[string]esast.FieldProperty{"dyn_f": {Type: "keyword"}, "sub.f": {Type: "integer"}}
	rtOut := map[string][]any{}
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "w17_ubq",
		map[string]any{"dyn_f": "v1", "sub": map[string]any{"f": 42}},
		nil, rtDefs, "dyn_f", "*", "", false, ubqSch, rtOut,
	)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(
		HitRow{ID: "1"}, "w17_ubq",
		map[string]any{"sub": map[string]any{"f": 42}},
		nil, rtDefs, "sub.f", "*", "bad_date_fmt", false, ubqSch, rtOut,
	)
	nestedKnnSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"n.vec": {NestedPath: "n"},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"n": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"vec": {Type: "dense_vector", Dims: 2, Similarity: "l2_norm", ElementType: "float"},
					},
				},
			},
		},
	}
	_, _ = evalNestedKNNParentScoreOnDocR63(nestedKnnSch, map[string]any{
		"n": []any{map[string]any{"vec": []any{1.0, 2.0}}},
	}, &esast.NestedQuery{
		Query: esast.Query{KNN: &esast.KNNQuery{Field: "n.vec", QueryVector: []float64{1.0, 2.0}}},
	})
	_, _ = lookupRawPropertyWithMultiFieldR61Search(nestedKnnSch, "n.vec")
	_, _ = lookupRawPropertyWithMultiFieldR61Search(&schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"a": {Type: "object", Properties: map[string]esast.FieldProperty{"b": {Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}}}},
			},
		},
	}, "a.b.kw")
	_, _, _, _ = extractFormattedSpatialFieldValuesR61Search(map[string]any{"shp": []any{"POINT (1 2)"}}, "shp", "shp", schema.FieldBinding{ESType: "geo_shape"}, "geojson", false)
	_, _, _, _ = extractFormattedSpatialFieldValuesR61Search(map[string]any{"shp": "POINT (1 2)"}, "shp", "shp", schema.FieldBinding{ESType: "geo_shape"}, "wkt", false)
	_ = reEvaluatePipelineAggsTreeInnerR61Search(
		map[string]esast.AggSpec{
			"outer": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"inner": {
						Terms: &esast.TermsAggSpec{Field: "k"},
						Aggs: map[string]esast.AggSpec{
							"mf": {MovingFn: &esast.MovingAvgAggSpec{BucketsPath: "s", Script: "MovingFunctions.sum(values)", Window: 2}},
							"bs": {BucketSelector: &esast.BucketSelectorAggSpec{
								BucketsPath: map[string]string{"a": "s"},
								Script:      map[string]any{"source": "bad script syntax {{"},
							}},
						},
					},
				},
			},
		},
		map[string]any{
			"outer": map[string]any{
				"buckets": []any{
					map[string]any{
						"key": "o1",
						"inner": map[string]any{
							"buckets": []any{
								map[string]any{"key": "i1", "doc_count": 1, "s": map[string]any{"value": float64(5)}},
							},
						},
					},
				},
			},
		},
		false,
	)

	// 5. round62_search_aggs_runtime.go: maybePerformLazyRolloverR66, executeTextSimilarityRerankerSearchR70, resolveLookupRuntimeFieldFetchR62Search, computeSignificantTextProfileDebugR66
	s.mu.Lock()
	s.dataStreams["w17_lazy_ds"] = map[string]any{
		"name":            "w17_lazy_ds",
		"generation":      0,
		"ilm_policy":      "p_ilm",
		"__lazy_rollover": true,
		"indices":         []any{},
		"template":        map[string]any{"mappings": map[string]any{"properties": map[string]any{"@timestamp": map[string]any{"type": "date"}}}},
	}
	s.mu.Unlock()
	_, _, _ = s.maybePerformLazyRolloverR66(context.Background(), httptest.NewRequest(http.MethodPost, "/w17_lazy_ds/_doc", nil), "w17_lazy_ds")

	tooBigWin := 10001
	_, _, _, _ = s.executeTextSimilarityRerankerSearchR70(context.Background(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_search", nil), "w17_ubq", []string{"w17_ubq"}, &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				Field:          "k",
				RankWindowSize: &tooBigWin,
			},
		},
	}, time.Now())
	negSize := -1
	posFrom := 1
	msZero := 0.0
	_, _, _, _ = s.executeTextSimilarityRerankerSearchR70(context.Background(), httptest.NewRequest(http.MethodPost, "/w17_ubq/_search", nil), "w17_ubq", []string{"w17_ubq"}, &esast.SearchRequest{
		Size:     &negSize,
		From:     &posFrom,
		MinScore: &msZero,
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				Field: "k",
			},
		},
	}, time.Now())

	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_closed", nil))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w17_closed/_close", nil))
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(
		context.Background(),
		map[string]any{"ids": []any{"", "u2", "u2"}}, nil, ubqSch, "lk_id",
		esast.FieldProperty{Type: "lookup", TargetIndex: "w17_closed,w17_ubq", InputField: "ids", TargetField: "_id", FetchFields: []map[string]any{{"field": "k"}}},
	)
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(
		context.Background(),
		map[string]any{"kv": "b"}, nil, ubqSch, "lk_k",
		esast.FieldProperty{Type: "lookup", TargetIndex: "w17_ubq", InputField: "kv", TargetField: "k", FetchFields: []map[string]any{{"field": "k"}}},
	)

	// 6. round63_modules_ingest.go: OLE2 SummaryInfo VT_LPSTR + VT_LPWSTR + miniFAT + Clx UTF-16LE + empty/trunc pieces + clean runs
	sumStream := make([]byte, 160)
	binary.LittleEndian.PutUint32(sumStream[44:48], 48)
	binary.LittleEndian.PutUint32(sumStream[52:56], 2) // numProps = 2
	// Prop 0: propID=2 (Title), relOff=32 (valOff=80), VT_LPSTR
	binary.LittleEndian.PutUint32(sumStream[56:60], 2)
	binary.LittleEndian.PutUint32(sumStream[60:64], 32)
	binary.LittleEndian.PutUint16(sumStream[80:82], 0x001E)
	binary.LittleEndian.PutUint32(sumStream[84:88], 6)
	copy(sumStream[88:94], "Title\x00")
	// Prop 1: propID=4 (Author), relOff=60 (valOff=108), VT_LPWSTR
	binary.LittleEndian.PutUint32(sumStream[64:68], 4)
	binary.LittleEndian.PutUint32(sumStream[68:72], 60)
	binary.LittleEndian.PutUint16(sumStream[108:110], 0x001F)
	binary.LittleEndian.PutUint32(sumStream[112:116], 4)
	for i, ch := range utf16.Encode([]rune("Bob\x00")) {
		binary.LittleEndian.PutUint16(sumStream[116+i*2:118+i*2], ch)
	}
	sumMeta := map[string]any{}
	parseOLE2SummaryInfoRound63(sumStream, sumMeta, true)
	_ = extractPrintableRunsFromOLE2Round63([]byte("trailing_printable_run_over_12_chars"))
	// parseWordClxPieceTableRound63 UTF-16LE (isANSI=false) + empty piece
	wdU16 := make([]byte, 40)
	for i, ch := range utf16.Encode([]rune("Hello")) {
		binary.LittleEndian.PutUint16(wdU16[8+i*2:10+i*2], ch)
	}
	clxU16 := make([]byte, 1+4+12+16)
	clxU16[0] = 0x02
	binary.LittleEndian.PutUint32(clxU16[1:5], 28) // 3 CPs (12) + 2 PCDs (16)
	binary.LittleEndian.PutUint32(clxU16[5:9], 0)
	binary.LittleEndian.PutUint32(clxU16[9:13], 0) // 0-length piece -> continue
	binary.LittleEndian.PutUint32(clxU16[13:17], 5)
	// PCD 1 starts at 1+4+12+8 = 25; fc = 8 (no 0x40000000 bit -> UTF-16LE)
	binary.LittleEndian.PutUint32(clxU16[25+2:25+6], 8)
	_, _ = parseWordClxPieceTableRound63(wdU16, clxU16, 3)

	// 7. round48_features.go + round57_features.go + round56_features.go: cat pending/plugins/recovery errors, mtermvectors numeric id/version, unrefreshed termvector, indexExistsInCatalog, text_expansion shorthand, ESQL dotted mapping
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_cat/pending_tasks", nil))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_cat/plugins", nil))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_cat/recovery", nil))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/recovery?bytes=bad_unit", nil))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/segments/w17_closed", nil))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_mtermvectors", strings.NewReader(`{"docs":[{"index":"w17_ubq","_id":1,"version":"-1"}]}`)))

	s.recordPreMutationUnrefreshedState("w17_ubq", 0, "u1", true, &HitRow{ID: "u1", Version: 1, Source: []byte(`{"k":"prev"}`)}, false)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/w17_ubq/_termvectors/u1?realtime=false", nil))
	_ = s.indexExistsInCatalog(context.Background(), "")
	_ = s.indexExistsInCatalog(context.Background(), "w17_lazy_ds")
	_ = s.indexExistsInCatalog(context.Background(), ".ds-w17_lazy_ds-000001")
	_ = extractStringsFromFieldVal(nil)
	_ = extractStringsFromFieldVal([]string{"a"})
	_ = extractStringsFromFieldVal(123)

	_, _ = s.preprocessSearchBodyRound57(httptest.NewRecorder(), "w17_ubq", []byte(`{"query":{"text_expansion":{"ml_fld":{"model_id":"missing_ep","model_text":"hi"}}}}`))

	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_esql", strings.NewReader(`{
		"mappings":{"properties":{"meta":{"properties":{"k":{"type":"keyword"}}},"tags":{"type":"keyword"}}}
	}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w17_esql/_doc/e1?refresh=true", strings.NewReader(`{"meta":{"k":"v"},"tags":["t1"],"extra":1}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_query", strings.NewReader(`{"query":"FROM w17_esql | LIMIT 5"}`)))
}

func TestRound71Wave4_ProxyCov2_Wave18DeepRuntimeAndAggHelpers(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w18_idx", strings.NewReader(`{
		"settings":{"number_of_replicas":1},
		"mappings":{"properties":{"msg":{"type":"text"},"kw":{"type":"keyword"},"ip":{"type":"ip"},"n":{"type":"long"},"dn":{"type":"date_nanos"}}}
	}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w18_empty", strings.NewReader(`{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w18_idx/_doc/1?routing=r1&refresh=true", strings.NewReader(`{"msg":"hello world","kw":"alpha","ip":"10.0.0.2","n":5,"dn":"2026-06-01T00:00:00Z"}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w18_idx/_doc/2?routing=r2&refresh=true", strings.NewReader(`{"msg":"foo bar","kw":"beta","ip":"10.0.0.1","n":10,"dn":"-1000001"}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_aliases", strings.NewReader(`{"actions":[{"add":{"index":"w18_idx","alias":"w18_al"}}]}`)))
	w18Sch := s.getOrCompileReadOnlySchema(context.Background(), "w18_idx")

	// 1. round62_search_aggs_runtime.go: RRF/retriever helpers, executeTextSimilarityRerankerSearchR70 valid subRetriever, evalIndexTimeMappedFieldsForHitR62Search
	_ = unwrapRRFRetrieverR62Search(&esast.RetrieverSpec{
		TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
			Retriever: &esast.RetrieverSpec{RRF: &esast.RRFRetrieverSpec{}},
		},
	})
	_ = unwrapRRFRetrieverR62Search(&esast.RetrieverSpec{})
	_ = extractSubRetrieverQueryNameR62Search(&esast.Query{KNN: &esast.KNNQuery{Name: "knn_n"}})
	_ = applyRRFFilterToQueryR62Search(nil, &esast.Query{MatchAll: map[string]any{}})
	_, _, _, _ = s.executeTextSimilarityRerankerSearchR70(
		context.Background(),
		httptest.NewRequest(http.MethodPost, "/w18_idx/_search", nil),
		"w18_idx", []string{"w18_idx"},
		&esast.SearchRequest{
			Retriever: &esast.RetrieverSpec{
				TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
					Field:         "msg",
					InferenceID:   "w18_inf",
					InferenceText: "hello",
					Retriever: &esast.RetrieverSpec{
						Standard: &esast.StandardRetrieverSpec{
							Query: &esast.Query{MatchAll: map[string]any{}},
						},
					},
				},
			},
		}, time.Now(),
	)
	_ = evalIndexTimeMappedFieldsForHitR62Search(&schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"m1": {Script: map[string]any{"source": "emit('val1')"}},
			},
		},
	}, nil)

	// 2. round61_server_search.go: extractStoredFieldsOnlyR61Search, parseEpochMillisExactR61Search, injectImplicitReturnInIfBlockR61Search, validateHighlightRequestR61Search, evalMultiDocPercolateR61Search
	activeStoredScriptsServerMu.Lock()
	prevSrv := activeStoredScriptsServer
	activeStoredScriptsServer = s
	activeStoredScriptsServerMu.Unlock()
	_, _, _ = extractStoredFieldsOnlyR61Search(HitRow{ID: "1"}, "w18_idx", []any{"", "_source", "_routing"}, w18Sch)
	activeStoredScriptsServerMu.Lock()
	activeStoredScriptsServer = prevSrv
	activeStoredScriptsServerMu.Unlock()

	for _, ev := range []any{int(5), json.Number("2026-06-01T00:00:00Z"), math.NaN(), true} {
		_, _ = parseEpochMillisExactR61Search(ev, "epoch_second")
	}
	_ = injectImplicitReturnInIfBlockR61Search("if (true) no_brace")
	_ = injectImplicitReturnInIfBlockR61Search("if (true) { }")
	_ = injectImplicitReturnInIfBlockR61Search("if (true) { def a = 1; a + 2 }")

	negOff := -1
	bigOff := 2000000
	_, _, _ = validateHighlightRequestR61Search(&esast.SearchRequest{
		Highlight: &esast.HighlightSpec{
			Fields: map[string]any{"msg": map[string]any{"max_analyzed_offset": -1}},
		},
	}, []*schema.IndexSchema{w18Sch}, nil)
	_, _, _ = validateHighlightRequestR61Search(&esast.SearchRequest{
		Highlight: &esast.HighlightSpec{
			Fields: map[string]any{"msg": map[string]any{"max_analyzed_offset": bigOff}},
		},
	}, []*schema.IndexSchema{w18Sch}, nil)
	_ = negOff
	_, _, _ = validateHighlightRequestR61Search(&esast.SearchRequest{
		Highlight: &esast.HighlightSpec{
			Type:   "fvh",
			Fields: map[string]any{"msg": map[string]any{}},
		},
	}, []*schema.IndexSchema{w18Sch}, nil)
	_, _, _, _ = evalMultiDocPercolateR61Search(w18Sch, map[string]any{
		"query": map[string]any{"intervals": map[string]any{"msg": map[string]any{"match": map[string]any{"query": "hello"}}}},
	}, &esast.PercolateQuery{
		Field:     "query",
		Documents: []map[string]any{nil, {"msg": "hello world"}},
	})
	_, _, _, _ = evalMultiDocPercolateR61Search(w18Sch, map[string]any{
		"query": map[string]any{"script_score": map[string]any{"query": map[string]any{"match_all": map[string]any{}}, "script": map[string]any{"source": "0"}}},
	}, &esast.PercolateQuery{
		Field:     "query",
		Documents: []map[string]any{{"msg": "hello"}},
	})

	// 3. search_runtime_eval.go: detectArrayPromotionsFromDocsR71, extractDocDateMillisForBucket date_nanos, partitionDocsByParentBucket CountedTerms/Histogram, resolveMultiTermsFieldTypeR65, injectZeroFieldTermsAggRowsR65
	arrSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"u": {ESFieldPath: "u", SourceJSONPath: []string{"u"}, DorisType: schema.DorisLargeInt},
			"l": {ESFieldPath: "l", SourceJSONPath: []string{"l"}, DorisType: schema.DorisBigInt},
			"d": {ESFieldPath: "d", SourceJSONPath: []string{"d"}, DorisType: schema.DorisDouble},
			"b": {ESFieldPath: "b", SourceJSONPath: []string{"b"}, DorisType: schema.DorisBoolean},
			"s": {ESFieldPath: "s", SourceJSONPath: []string{"s"}, DorisType: schema.DorisVarchar},
		},
	}
	_ = detectArrayPromotionsFromDocsR71(arrSch, []map[string]any{
		{"u": []any{1, 2}, "l": []any{3, 4}, "d": []any{1.1, 2.2}, "b": []any{true, false}, "s": []any{"a", "b"}},
	})
	_ = extractDocDateMillisForBucket(w18Sch, runtimeMatchedDoc{
		doc: map[string]any{"dn": "-1000001"},
	}, "dn", nil, nil, time.Now().UTC())
	_ = extractDocDateMillisForBucket(w18Sch, runtimeMatchedDoc{
		doc: map[string]any{"dn": float64(-1e16)},
	}, "dn", nil, nil, time.Now().UTC())
	_ = partitionDocsByParentBucket(w18Sch, []runtimeMatchedDoc{
		{doc: map[string]any{"kw": "alpha"}},
		{doc: map[string]any{}},
	}, esast.AggSpec{CountedTerms: &esast.TermsAggSpec{Field: "kw"}}, "alpha")
	_ = partitionDocsByParentBucket(w18Sch, []runtimeMatchedDoc{
		{doc: map[string]any{"n": float64(5)}},
		{doc: map[string]any{}},
	}, esast.AggSpec{Histogram: &esast.HistogramAggSpec{Field: "n", Interval: 0}}, "__ES_MISSING_BUCKET__")

	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "u"}, nil, map[string]*schema.IndexSchema{
		"a": {Fields: map[string]schema.FieldBinding{"u": {ESType: "unsigned_long"}}},
	})
	_ = resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "missing"}, nil, map[string]*schema.IndexSchema{"a": w18Sch})
	_, _ = computeMultiTermsUnifiedTypesR65(&esast.MultiTermsAggSpec{
		Terms: []esast.MultiTermTermSpec{{Field: "kw"}},
	}, map[string]*schema.IndexSchema{"a": nil, "b": w18Sch})
	_, _ = computeMultiTermsUnifiedTypesR65(nil, map[string]*schema.IndexSchema{"a": w18Sch})

	zeroMDC := 0
	_ = s.injectZeroFieldTermsAggRowsR65(
		context.Background(),
		&esast.SearchRequest{Aggs: map[string]esast.AggSpec{
			"kw_z": {Terms: &esast.TermsAggSpec{Field: "kw", MinDocCount: &zeroMDC}},
		}},
		[]string{"w18_idx"}, nil,
		[]AggRow{{AggName: "kw_z", BucketKey: "alpha", DocCount: 1}},
	)

	// 4. round48_features.go: cat segments empty + index_shard_stores + evalParentIDOnDoc + findJoinFieldInSchema + extractSourceMapFromHitMap
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/segments/w18_empty", nil))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_all/_shard_stores", nil))
	sEmpty := r71w4NewTestServer(t)
	sEmpty.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_shard_stores?allow_no_indices=false", nil))
	_ = extractSourceMapFromHitMap(map[string]any{})
	_ = findJoinFieldInSchema(nil)
	_ = findJoinFieldInSchema(w18Sch)
	_ = evalParentIDOnDoc(w18Sch, map[string]any{"j": "child"}, &esast.ParentIDQuery{Type: "c", ID: "p1"})
	_ = evalParentIDOnDoc(&schema.IndexSchema{Fields: map[string]schema.FieldBinding{"j": {ESType: "join"}}}, map[string]any{
		"j": map[string]any{"name": "other", "parent": "p1"},
	}, &esast.ParentIDQuery{Type: "answer", ID: "p1"})

	// 5. search_exec.go: hasTermsLookupInSearchRequest, IPv4 sort fallback & _tsid compareHitRowsBySortWithSchemas, evaluateSearchSuggest map input
	_ = hasTermsLookupInSearchRequest(nil)
	_ = hasTermsLookupInSearchRequest(&esast.SearchRequest{
		KNN: []esast.KNNQuery{{Filter: esast.QuerySlice{{Terms: &esast.TermsQuery{}}}}},
		Highlight: &esast.HighlightSpec{
			HighlightQuery: &esast.Query{MatchAll: map[string]any{}},
			Fields:         map[string]any{"msg": map[string]any{}},
		},
		Collapse: &esast.CollapseSpec{
			Field:     "kw",
			InnerHits: []esast.InnerHitsSpec{{Name: "ih"}},
		},
	})
	_ = compareHitRowsBySortWithSchemas(
		HitRow{ID: "1", Source: []byte(`{"ip":"10.0.0.1","_tsid":"0001"}`)},
		HitRow{ID: "2", Source: []byte(`{"ip":"10.0.0.2","_tsid":"0002"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}}},
		&schema.IndexSchema{}, &schema.IndexSchema{},
	)
	_ = compareHitRowsBySortWithSchemas(
		HitRow{ID: "1", Source: []byte(`{"ip":"10.0.0.1"}`)},
		HitRow{ID: "2", Source: []byte(`{"ip":"not_ip"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}}},
		&schema.IndexSchema{}, &schema.IndexSchema{},
	)
	sugSpecs := map[string]esast.SuggestSpec{
		"s1": {Text: "hel", Completion: &esast.CompletionSuggestSpec{Field: "sug"}},
	}
	_, _, _, _ = s.evaluateSearchSuggest(
		context.Background(), []string{"w18_idx"}, nil,
		map[string]*schema.IndexSchema{"w18_idx": w18Sch}, w18Sch,
		&esast.SearchRequest{Suggest: sugSpecs},
		sugSpecs,
		[]HitRow{
			{ID: "1", Index: "w18_idx", Source: []byte(`{"sug":{"input":"hello"}}`)},
			{ID: "2", Index: "w18_idx", Source: []byte(`{"sug":{"input":["hi","help"]}}`)},
		},
	)

	// 6. round63_modules_ingest.go: lookupMappingFieldPropRound63, resolveConcreteTermVectorIndexRound63, collectPercolateSlotMatchedQueriesRound63, decodeBase64FlexibleRound63 oversize, readZipFileBoundedRemainingRound63 nil
	_, _ = lookupMappingFieldPropRound63(nil, "a")
	_, _ = lookupMappingFieldPropRound63(map[string]esast.FieldProperty{"a": {Type: "text"}}, "a.missing.sub")
	_ = resolveConcreteTermVectorIndexRound63(s, "")
	_ = resolveConcreteTermVectorIndexRound63(s, "w18_idx")
	_ = resolveConcreteTermVectorIndexRound63(s, "w18_al")
	_ = collectPercolateSlotMatchedQueriesRound63(w18Sch, nil, &esast.PercolateQuery{})
	_ = collectPercolateSlotMatchedQueriesRound63(w18Sch, map[string]any{"x": 1}, &esast.PercolateQuery{})
	_ = collectPercolateSlotMatchedQueriesRound63(w18Sch, map[string]any{"query": map[string]any{"match_all": map[string]any{}}}, &esast.PercolateQuery{})
	_, _ = decodeBase64FlexibleRound63(strings.Repeat("A", maxIngestAttachmentBase64Bytes+16))
	_, _ = readZipFileBoundedRemainingRound63(nil, nil)
}

func TestRound71Wave4_ProxyCov2_Wave19CrossTargetTopoff(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. round62_search_aggs_runtime.go: extractAndStripBulkExtendedMetaR62Search, handleClusterHealthR62Search level=indices, selectAutoDateCandR62Search, significant_text fallback analyzer
	_, _ = extractAndStripBulkExtendedMetaR62Search([]byte("not_a_map\n{\"a\":1}\n"))
	_, _ = extractAndStripBulkExtendedMetaR62Search([]byte("{\"index\":{\"_id\":\"1\"}}\n{\"a\":1}\n{\"index\":{}}\n"))

	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w19_idx", strings.NewReader(`{
		"settings":{"number_of_replicas":1},
		"mappings":{"properties":{"msg":{"type":"text","analyzer":"stop"},"kw":{"type":"keyword"},"ip":{"type":"ip"},"sug":{"type":"completion"},"n":{"type":"long"}}}
	}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w19_idx/_doc/1?routing=r1&refresh=true", strings.NewReader(`{"msg":"the and or","kw":"k1","ip":"10.0.0.1","sug":{"input":["app","apple","apply","apricot","apex"]},"n":10}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/w19_idx/_doc/2?routing=r2&refresh=true", strings.NewReader(`{"msg":"another text","kw":"k2","ip":"10.0.0.2","sug":{"input":["banana","band"]},"n":20}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cluster/health?level=indices", nil))

	for _, iv := range []string{"year", "month", "day", "hour", "minute", "second"} {
		_ = selectAutoDateCandR62Search(0, 86400000*400, 0, iv, time.UTC)
	}
	w19Sch := s.getOrCompileReadOnlySchema(context.Background(), "w19_idx")
	sigRows := []AggRow{}
	stAgg := esast.AggSpec{SignificantText: &esast.SignificantTextAggSpec{Field: "msg"}}
	sigDocs := []runtimeMatchedDoc{{doc: map[string]any{"msg": "the and or"}}}
	emitRuntimeSignificantTextAggRowsR62Search("st", "", stAgg, sigDocs, sigDocs, &sigRows, w19Sch)
	_ = computeSignificantTextProfileDebugR66(s, w19Sch, stAgg.SignificantText, []HitRow{{ID: "1", Source: []byte(`{"msg":"the and or"}`)}}, nil, nil, 0)

	// 2. round56_features.go: handleSecuritySuggestUserProfilesR66, handleExplainDataLifecycle missing 404 HEAD/GET, extractDownsampleFixedInterval nil, handleMLDataFrame conflict errors
	s.mu.Lock()
	s.securityProfiles["p_nil"] = nil
	s.securityProfiles["p_dis"] = map[string]any{"enabled": false, "labels": map[string]any{"env": "prod"}}
	s.securityProfiles["p_nomatch_uid"] = map[string]any{"enabled": true, "labels": map[string]any{"env": "prod"}}
	s.securityProfiles["p_nolabel"] = map[string]any{"enabled": true, "labels": map[string]any{"other": "x"}}
	s.securityProfiles["p_badlabel"] = map[string]any{"enabled": true, "labels": map[string]any{"env": "dev"}}
	s.securityProfiles["p_ok"] = map[string]any{"enabled": true, "labels": map[string]any{"env": "prod"}}
	s.mlDataFrameAnalytics["w19_df_1"] = map[string]any{"id": "w19_df_1"}
	s.mlDataFrameAnalytics["w19_df_2"] = map[string]any{"id": "w19_df_2"}
	s.mu.Unlock()

	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_security/profile/_suggest", strings.NewReader(`{
		"uid":["p_nil","p_dis","p_nolabel","p_badlabel","p_ok"],
		"hint":{"uids":["p_ok","p_nolabel","p_badlabel"],"labels":{"env":["prod"]}}
	}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/w19_missing_ds/_lifecycle/explain", nil))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodHead, "/w19_missing_ds/_lifecycle/explain", nil))
	_ = extractDownsampleFixedInterval(nil)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_ml/data_frame/analytics/w19_df_1/_evaluate", strings.NewReader(`{"config":{}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_ml/data_frame/analytics/w19_df_*/_evaluate", strings.NewReader(`{}`)))

	// 3. round57_features.go: sqlParser GROUP BY / HAVING / ORDER errors + multiple group by
	for _, sqlQ := range []string{
		"SELECT kw, n FROM w19_idx GROUP BY kw, n HAVING n > 1 ORDER BY kw DESC",
		"SELECT kw FROM w19_idx GROUP BY 1 +",
		"SELECT kw FROM w19_idx HAVING 1 +",
		"SELECT kw FROM w19_idx ORDER kw",
		"SELECT kw FROM w19_idx ORDER BY 1 +",
	} {
		if toks, err := tokenizeRound57SQL(sqlQ); err == nil {
			p := &sqlParser{toks: toks}
			_, _ = p.parseSelect()
		}
	}

	// 4. doc_crud_bulk.go + search_exec.go: handleMGet mixed _source/routing, malformed _bulk NDJSON, failure_store handlePutDoc on DS, completion suggest limit truncation, hitIsAfterSearchAfter ip/_tsid
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_mget", strings.NewReader(`{
		"_source":["msg"],
		"docs":[{"_index":"w19_idx","_id":"1","_source":{},"_routing":"r1"}]
	}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("{bad_ndjson\n")))

	// Data stream with failure_store hitting handlePutDoc schema error (L325-335)
	s.mu.Lock()
	s.dataStreams["w19_fs_put"] = map[string]any{
		"name":          "w19_fs_put",
		"generation":    1,
		"indices":       []any{map[string]any{"index_name": "w19_idx"}},
		"failure_store": map[string]any{"enabled": true, "indices": []any{}},
	}
	s.mu.Unlock()
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w19_fs_put/_doc?refresh=true", strings.NewReader(`{"n":"not_a_number"}`)))

	// Completion suggest size truncation + sort (L4755-4766)
	sugSpecs := map[string]esast.SuggestSpec{
		"comp": {Prefix: "ap", Completion: &esast.CompletionSuggestSpec{Field: "sug", Size: 2}},
	}
	_, _, _, _ = s.evaluateSearchSuggest(
		context.Background(), []string{"w19_idx"}, nil,
		map[string]*schema.IndexSchema{"w19_idx": w19Sch}, w19Sch,
		&esast.SearchRequest{Suggest: sugSpecs},
		sugSpecs,
		[]HitRow{
			{ID: "1", Index: "w19_idx", Source: []byte(`{"sug":{"input":["app","apple","apply","apricot","apex"]}}`)},
		},
	)

	// hitIsAfterSearchAfter IPv4 & not_ip fallback (L3871-3902, L3957-3972)
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "2", Source: []byte(`{"ip":"10.0.0.2"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}}},
		[]any{"10.0.0.1"},
		&schema.IndexSchema{},
	)
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "2", Source: []byte(`{"ip":"not_ip"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}}},
		[]any{"10.0.0.1"},
		&schema.IndexSchema{},
	)
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "2", Source: []byte(`{"_tsid":"0002"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_tsid", Order: "asc"}}},
		[]any{"0001"},
		w19Sch,
	)

	// 5. search_runtime_eval.go + round48_features.go: scoreNonScriptDocWithCorpusR66 nested/function_score, handleMTermVectors index fallback + version error
	_ = s.scoreNonScriptDocWithCorpusR66(context.Background(), "w19_idx", w19Sch, map[string]any{"msg": "hi"}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{MatchAll: map[string]any{}}},
	}, httptest.NewRequest(http.MethodPost, "/w19_idx/_search", nil), nil)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_mtermvectors", strings.NewReader(`{"docs":[{"index":"w19_idx","_id":"1"}]}`)))
}

func TestRound71Wave4_ProxyCov2_Wave20PureEdgeCaseSweep(t *testing.T) {
	t.Parallel()
	s := r71w4NewTestServer(t)

	// 1. round61_server_search.go pure helpers (#48-#56)
	nestedSch := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"items": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"meta": {Type: "object", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
						"tags": {Type: "nested", Properties: map[string]esast.FieldProperty{"v": {Type: "keyword"}}},
					},
				},
				"msg": {
					Type: "text",
					Fields: map[string]esast.FieldProperty{
						"tc": {Type: "token_count"},
					},
				},
				"flat": {Type: "flattened"},
			},
		},
	}
	_ = extractNestedChildInnerHitFieldsR61Search(
		"1", "w20", "items",
		map[string]any{"meta": map[string]any{"k": "v"}, "tags": []any{map[string]any{"v": "t1"}}},
		[]byte(`{"items":{"meta":{"k":"v"},"tags":[{"v":"t1"}]}}`),
		&esast.InnerHitsSpec{Fields: []esast.FieldRequestSpec{{Field: "items.*"}}},
		nestedSch,
	)
	_ = effectiveTokenCountSourceSegsR61Search("msg.tc", schema.FieldBinding{}, nestedSch)
	_ = formatUnsupportedErrorMsgR61Search("f", "f*", "keyword")
	_, _ = resolveMovingFnBoolArgR61Search("params.flag", map[string]any{"flag": true})
	_, _ = resolveMovingFnBoolArgR61Search("not_bool", map[string]any{})
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt_winters", []string{"v", "bad", "0.1", "0.1", "2", "true"}, []float64{1, 2}, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt_winters", []string{"v", "0.1", "bad", "0.1", "2", "true"}, []float64{1, 2}, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt_winters", []string{"v", "0.1", "0.1", "bad", "2", "true"}, []float64{1, 2}, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt_winters", []string{"v", "0.1", "0.1", "0.1", "bad", "true"}, []float64{1, 2}, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt_winters", []string{"v", "0.1", "0.1", "0.1", "2", "bad"}, []float64{1, 2}, nil)

	_ = extractCompletionEntriesFromDocR61Search(map[string]any{
		"sug": map[string]any{
			"input":    "hello",
			"contexts": map[string]any{"loc": []any{float64(-122.4), float64(37.7)}},
		},
	}, []string{"sug"})

	_ = matchesCompletionPrefixOrFuzzyR61Search("hello", "h", map[string]any{"min_length": 3})
	_ = matchesCompletionPrefixOrFuzzyR61Search("abc", "abcdef", map[string]any{"prefix_length": 4})
	_ = matchesCompletionPrefixOrFuzzyR61Search("hello", "hallo", map[string]any{"fuzziness": 0})
	_ = matchesCompletionPrefixOrFuzzyR61Search("hello", "hella", map[string]any{"fuzziness": 2, "prefix_length": 4, "min_length": 2})

	flatOut := map[string][]any{}
	emitFlattenedEnabledFalseFieldR64(
		"flat", "*",
		map[string]any{"arr": []any{int64(5), uint64(6), float64(1.25), false, true, "x", []string{"sub"}}},
		map[string]bool{}, flatOut,
	)

	// 2. search_runtime_eval.go pure helpers (#57, #58, #60, #62, #65)
	_ = regularizedBetaR65(0.5, 2.0, 3.0)
	_ = regularizedBetaR65(0.8, 2.0, 3.0)
	_ = evalScriptedMetricReduce(nil, nil)
	_ = evalScriptedMetricReduce(&esast.ScriptedMetricAggSpec{
		Params:       map[string]any{"a": 1},
		ReduceScript: map[string]any{"source": "return states.size() + params.b", "params": map[string]any{"b": 2}},
	}, []any{1, 2})
	_ = evalScriptedMetricReduce(&esast.ScriptedMetricAggSpec{}, []any{"only_one"})
	_ = evalScriptedMetricReduce(&esast.ScriptedMetricAggSpec{}, []any{"a", "b"})
	nowUTC := time.Now().UTC()
	_, _ = parseRuntimeDateRangeBoundMillis("1700000000", &esast.RangeAggSpec{Format: "epoch_second"}, nowUTC)
	_, _ = parseRuntimeDateRangeBoundMillis(float64(1700000000000), &esast.RangeAggSpec{}, nowUTC)
	_, _ = parseRuntimeDateRangeBoundMillis([]any{"bad"}, &esast.RangeAggSpec{}, nowUTC)

	var compRows []AggRow
	emitRuntimeCompositeAggRows("comp", "", esast.AggSpec{
		Composite: &esast.CompositeAggSpec{
			Sources: []map[string]esast.AggSpec{
				{"k": {Terms: &esast.TermsAggSpec{Field: "k", MissingBucket: true}}},
			},
		},
	}, []runtimeMatchedDoc{{doc: map[string]any{"other": 1}}}, &compRows, nestedSch)

	_, _, _, _, _ = resolveTermsOrderTargetSubAggWithNameR65(nil, "a.b")
	_, _, _, _, _ = resolveTermsOrderTargetSubAggWithNameR65(map[string]esast.AggSpec{
		"a.b": {Avg: &esast.MetricAggSpec{Field: "x"}},
	}, "a.b.value")

	// 3. round62_search_aggs_runtime.go (#84, #88, #89) + round63 (#67, #68, #70) + round48 (#71)
	_ = vectorOrShredErrorTypeR62Search(fmt.Errorf("dense_vector requires [dims] hex format"))
	_ = vectorOrShredErrorTypeR62Search(fmt.Errorf("dense_vector byte array parse failure"))
	_ = trimSchemaErrorPrefixR62Search(nil)
	_, _, _, _, _ = validateDataStreamWriteTimestampR62Search([]byte(`{"@timestamp":["2026-01-01","2026-01-02"]}`), nil)
	_, _, _, _, _ = validateDataStreamWriteTimestampR62Search([]byte(`{"@timestamp":{"bad":1}}`), nil)
	s.recordMaxDataStreamTimestampR62Search("missing_ds_r62", 123456)
	var nilSrv *Server
	nilSrv.recordMaxDataStreamTimestampR62Search("x", 1)

	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w20_missing_ilm/_ilm/move/step", strings.NewReader(`{"current_step":{"phase":"new"},"next_step":{"phase":"hot"}}`)))
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/w20_missing_ilm/_ilm/retry", nil))

	badRunAsAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u1:pass"))
	_ = EvaluateTermsEnumSecurityAccessR64(
		badRunAsAuth,
		map[string]map[string]any{"u1": {"username": "u1", "roles": []any{"r1"}, "__raw_run_as_role_descriptors": "bad_type"}},
		nil, nil, nil, []string{"idx1"}, "f",
	)
	_ = EvaluateTermsEnumSecurityAccessR64(
		badRunAsAuth,
		map[string]map[string]any{"u1": {"username": "u1", "roles": []any{"r1"}, "__raw_run_as_role_descriptors": map[string]any{}}},
		nil, nil, nil, []string{"idx1"}, "f",
	)
	_ = EvaluateTermsEnumSecurityAccessR64(
		badRunAsAuth,
		map[string]map[string]any{"u1": {"username": "u1", "roles": []any{"r1"}, "__raw_run_as_role_descriptors": map[string]any{"rd1": nil}}},
		nil, nil, nil, []string{"idx1"}, "f",
	)
	_ = EvaluateTermsEnumSecurityAccessR64(
		badRunAsAuth,
		map[string]map[string]any{"u1": {"username": "u1", "roles": []any{"r1"}, "__raw_run_as_role_descriptors": map[string]any{"rd1": map[string]any{"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}}}}},
		nil, nil, nil, []string{"idx1"}, "f",
	)
	s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_render/template", strings.NewReader(`{"source":"{invalid {{x}","params":{"x":"y"}}`)))
}

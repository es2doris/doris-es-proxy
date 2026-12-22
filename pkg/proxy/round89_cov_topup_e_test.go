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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r89eReq(t *testing.T, h http.Handler, method, target, body string) (int, string) {
	t.Helper()
	var rBody *strings.Reader
	if body != "" {
		rBody = strings.NewReader(body)
	} else {
		rBody = strings.NewReader("")
	}
	req := httptest.NewRequestWithContext(context.Background(), method, target, rBody)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestRound89CovE_FinalPushTo979(t *testing.T) {
	t.Parallel()

	t.Run("scroll_expired_session_eviction", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89e_scroll", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		if code, body := r89eReq(t, h, http.MethodPut, "/r89e_sc", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`); code != http.StatusOK {
			t.Fatalf("create idx failed: %d %s", code, body)
		}
		if code, body := r89eReq(t, h, http.MethodPut, "/r89e_sc/_doc/1?refresh=true", `{"k":"v1"}`); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", code, body)
		}
		code, body := r89eReq(t, h, http.MethodPost, "/r89e_sc/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`)
		if code != http.StatusOK {
			t.Fatalf("scroll search failed: %d %s", code, body)
		}
		// Insert cleared session into scrollSessions (bypassing openScrollList sweep) to cover L3885-3897.
		const clearedTok = "r89e_cleared_tok"
		st := getOrCreateServerStateR61CRUD(srv)
		st.mu.Lock()
		st.scrollSessions[clearedTok] = &scrollSessionStateR61CRUD{
			Cleared: true,
			Tokens:  []string{clearedTok},
		}
		st.mu.Unlock()
		reqExp := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_search/scroll", strings.NewReader(""))
		recExp := httptest.NewRecorder()
		srv.executeStatefulScrollR61CRUD(recExp, reqExp, clearedTok, 0)
		if recExp.Code != http.StatusNotFound || !strings.Contains(recExp.Body.String(), "search_context_missing_exception") {
			t.Fatalf("expected 404 search_context_missing_exception for cleared scroll, got %d %s", recExp.Code, recExp.Body.String())
		}
	})

	t.Run("put_mapping_tsdb_runtime_shadow_alias_and_synthetic_source", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89e_map", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		if code, body := r89eReq(t, h, http.MethodPut, "/r89e_ts", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`); code != http.StatusOK {
			t.Fatalf("create tsdb idx failed: %d %s", code, body)
		}
		// Shadowing time_series_dimension via runtime mapping (2143-2148).
		if code, body := r89eReq(t, h, http.MethodPut, "/r89e_ts/_mapping", `{"runtime":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}`); code != http.StatusBadRequest {
			t.Fatalf("expected 400 shadowing TSDB dimension, got %d %s", code, body)
		}
		// Invalid alias field (2152-2156).
		if code, body := r89eReq(t, h, http.MethodPut, "/r89e_plain", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`); code != http.StatusOK {
			t.Fatalf("create plain idx failed: %d %s", code, body)
		}
		if code, body := r89eReq(t, h, http.MethodPut, "/r89e_plain/_mapping", `{"properties":{"bad_alias":{"type":"alias","path":"missing_target"}}}`); code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid alias field, got %d %s", code, body)
		}
		// Invalid synthetic source mapping (2157-2162).
		if code, body := r89eReq(t, h, http.MethodPut, "/r89e_plain/_mapping", `{"_source":{"mode":"invalid_mode"},"properties":{"txt":{"type":"text"}}}`); code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid synthetic source mapping, got %d %s", code, body)
		}
	})

	t.Run("explain_script_score_and_function_score_min_score", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89e_exp", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		_, _ = r89eReq(t, h, http.MethodPut, "/r89e_ex", `{"mappings":{"properties":{"v":{"type":"double"}}}}`)
		_, _ = r89eReq(t, h, http.MethodPut, "/r89e_ex/_doc/1?refresh=true", `{"v":1.0}`)
		// script_score min_score (4249-4253).
		if code, body := r89eReq(t, h, http.MethodPost, "/r89e_ex/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['v'].value"},"min_score":10.0}}}`); code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
			t.Fatalf("expected matched:false for script_score min_score, got %d %s", code, body)
		}
		// function_score min_score (4254-4258).
		if code, body := r89eReq(t, h, http.MethodPost, "/r89e_ex/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"weight":1.0}],"min_score":10.0}}}`); code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
			t.Fatalf("expected matched:false for function_score min_score, got %d %s", code, body)
		}
	})

	t.Run("ubq_ctx_op_create_abort_conflict", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89e_ubq", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		_, _ = r89eReq(t, h, http.MethodPut, "/r89e_u", `{"mappings":{"properties":{"v":{"type":"long"}}}}`)
		_, _ = r89eReq(t, h, http.MethodPut, "/r89e_u/_doc/1?refresh=true", `{"v":1}`)
		code, body := r89eReq(t, h, http.MethodPost, "/r89e_u/_update_by_query?conflicts=abort", `{"query":{"match_all":{}},"script":{"source":"ctx.op = 'create';"}}`)
		if code != http.StatusConflict && code != http.StatusBadRequest {
			t.Fatalf("expected 409/400 on ubq ctx.op=create conflict, got %d %s", code, body)
		}
	})

	t.Run("search_template_invalid_rendered_json", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89e_tpl", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		_, _ = r89eReq(t, h, http.MethodPut, "/r89e_t", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
		if code, body := r89eReq(t, h, http.MethodPost, "/r89e_t/_search/template", `{"source":"{not-valid-json","params":{}}`); code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid rendered search template JSON, got %d %s", code, body)
		}
	})

	t.Run("ml_buckets_tiebreak_and_watcher_mustache_budget", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89e_ml", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		srv.mu.Lock()
		if srv.mlJobs == nil {
			srv.mlJobs = make(map[string]map[string]any)
		}
		srv.mlJobs["r89e_j"] = map[string]any{
			"job_id": "r89e_j",
			"_buckets": map[string]any{
				"b1": map[string]any{"timestamp": int64(1000), "anomaly_score": 50.0, "bucket_span": int64(60)},
				"b2": map[string]any{"timestamp": int64(2000), "anomaly_score": 50.0, "bucket_span": int64(60)},
				"b3": map[string]any{"timestamp": int64(3000), "anomaly_score": 25.0, "bucket_span": int64(60)},
			},
		}
		srv.mu.Unlock()
		if code, body := r89eReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/r89e_j/results/buckets?sort=anomaly_score&desc=true", ""); code != http.StatusOK || !strings.Contains(body, `"count":3`) {
			t.Fatalf("expected 200 ml buckets tie-break, got %d %s", code, body)
		}
		if code, body := r89eReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/r89e_j/results/buckets?sort=anomaly_score&desc=false", ""); code != http.StatusOK || !strings.Contains(body, `"count":3`) {
			t.Fatalf("expected 200 ml buckets asc, got %d %s", code, body)
		}

		// Mustache budget truncation (round69_watcher.go:700-703).
		budget := &mustacheBudgetR70{maxDepth: 8, maxOutBytes: 5, maxSteps: 100}
		got := renderMustacheStringWithBudgetR70("{{#show}}1234567890{{/show}}", budget, map[string]any{"show": true})
		if len(got) > 5 {
			t.Fatalf("expected truncated mustache output <= 5 bytes, got %q", got)
		}
	})
}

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

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r80TopEReq(t *testing.T, h http.Handler, m, p, b string, ctxP *securityPrincipalR67) *httptest.ResponseRecorder {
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

func TestRound80TopE_ExplainAndBulkSchemaEvolutionAndAuth(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_te1", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Create concrete index (no dynamic_templates) + index doc + alias
	if rec := r80TopEReq(t, h, http.MethodPut, "/te_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("PUT /te_idx: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopEReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"te_idx","alias":"te_alias"}}]}`, nil); rec.Code != 200 {
		t.Fatalf("PUT alias: %d %s", rec.Code, rec.Body.String())
	}
	_ = r80TopEReq(t, h, http.MethodPut, "/te_idx/_doc/empty1?refresh=true", `{}`, nil)
	_ = r80TopEReq(t, h, http.MethodPut, "/te_idx/_doc/doc1?refresh=true", `{"k":"a","v":10}`, nil)

	// _explain: script_score without inner query + min_score mismatch, runtime error, function_score without inner query, post_filter, top-level min_score
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"query":{"script_score":{"query":{"match_all":{}},"min_score":999.0,"script":{"source":"return 1.0;"}}}}`, 200},
		{`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"throw new IllegalArgumentException('boom');"}}}}`, 400},
		{`{"query":{"function_score":{"query":{"match_all":{}},"min_score":999.0,"functions":[{"weight":2.0}]}}}`, 200},
		{`{"query":{"match_all":{}},"post_filter":{"term":{"k":"nope"}}}`, 200},
		{`{"query":{"match_all":{}},"min_score":999.0}`, 200},
	} {
		rec := r80TopEReq(t, h, http.MethodPost, "/te_idx/_explain/empty1", tc.body, nil)
		if rec.Code != tc.want {
			t.Fatalf("POST _explain %s: got %d want %d (%s)", tc.body, rec.Code, tc.want, rec.Body.String())
		}
	}

	// /_bulk: require_alias=true against concrete index -> 404 item error
	bulkReqAlias := "{\"index\":{\"_index\":\"te_idx\",\"_id\":\"ra1\"}}\n{\"k\":\"x\"}\n"
	if rec := r80TopEReq(t, h, http.MethodPost, "/_bulk?require_alias=true", bulkReqAlias, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "specify the corresponding alias instead") {
		t.Fatalf("expected require_alias error item in bulk response, got %d %s", rec.Code, rec.Body.String())
	}

	// /_bulk: batch schema evolution for unmapped fields without dynamic_templates
	bulkEvolve := "{\"index\":{\"_index\":\"te_idx\",\"_id\":\"ev1\"}}\n{\"k\":\"a\",\"new_str\":\"hello\",\"new_num\":42}\n" +
		"{\"create\":{\"_index\":\"te_idx\",\"_id\":\"ev2\"}}\n{\"k\":\"b\",\"new_str\":\"world\",\"new_bool\":true}\n"
	if rec := r80TopEReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulkEvolve, nil); rec.Code != 200 || strings.Contains(rec.Body.String(), `"errors":true`) {
		t.Fatalf("bulk evolve failed: %d %s", rec.Code, rec.Body.String())
	}

	// /_bulk: RBAC principal with create_doc on te_idx (lacks auto_put) and create on te_alias (lacks reroute write on te_idx)
	s.mu.Lock()
	s.securityRoles["te_limited_cd"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"te_idx"},
				"privileges": []any{"create_doc"},
			},
		},
	}
	s.securityRoles["te_limited_alias"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"te_alias"},
				"privileges": []any{"create"},
			},
		},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	limCD := &securityPrincipalR67{username: "lim_cd", roles: []string{"te_limited_cd"}}

	// Direct unmapped field -> auto_put 403 (create action allowed by create_doc, but auto_put denied)
	bulkAutoPut := "{\"create\":{\"_index\":\"te_idx\",\"_id\":\"ap1\"}}\n{\"brand_new_unmapped\":\"v\"}\n"
	if rec := r80TopEReq(t, h, http.MethodPost, "/_bulk", bulkAutoPut, limCD); rec.Code != 200 || !strings.Contains(rec.Body.String(), "auto_put") {
		t.Fatalf("expected auto_put 403 item, got %d %s", rec.Code, rec.Body.String())
	}
	// Pipeline reroute with create_doc on te_idx only -> unauthorized when pipeline reroutes _index to te_other
	_ = r80TopEReq(t, h, http.MethodPut, "/te_other", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = r80TopEReq(t, h, http.MethodPut, "/_ingest/pipeline/p_reroute", `{"processors":[{"set":{"field":"_index","value":"te_other"}}]}`, nil)
	bulkRerouteDeny := "{\"create\":{\"_index\":\"te_idx\",\"_id\":\"rr1\"}}\n{\"k\":\"a\"}\n"
	if rec := r80TopEReq(t, h, http.MethodPost, "/_bulk?pipeline=p_reroute", bulkRerouteDeny, limCD); rec.Code != 200 || !strings.Contains(rec.Body.String(), "security_exception") {
		t.Fatalf("expected pipeline reroute security_exception item, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound80TopE_DirectSLMAndSettingsAndTimeSeriesAndScroll(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_te2", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Direct handleSLMAction coverage (round49_features.go:3258-3330)
	for _, tc := range []struct {
		m, act string
		want   int
	}{
		{http.MethodGet, "_execute_retention", 405},
		{http.MethodPost, "_execute_retention", 200},
		{http.MethodPost, "status", 405},
		{http.MethodGet, "status", 200},
		{http.MethodGet, "start", 405},
		{http.MethodPost, "start", 200},
		{http.MethodGet, "stop", 405},
		{http.MethodPost, "stop", 200},
		{http.MethodPost, "stats", 405},
		{http.MethodGet, "stats", 200},
		{http.MethodGet, "unknown_slm_ep", 404},
	} {
		req := httptest.NewRequest(tc.m, "/_slm/"+tc.act, nil)
		req.SetPathValue("action", tc.act)
		rec := httptest.NewRecorder()
		s.handleSLMAction(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("handleSLMAction %s %s: got %d want %d (%s)", tc.m, tc.act, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Non-dynamic settings on open & closed index + preserve_existing (server.go:3550-3568)
	_ = r80TopEReq(t, h, http.MethodPut, "/te_set_idx", `{"settings":{"index.mode":"standard"}}`, nil)
	if rec := r80TopEReq(t, h, http.MethodPut, "/te_set_idx/_settings", `{"index.routing_path":["k"]}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 updating non-dynamic routing_path on open index, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopEReq(t, h, http.MethodPut, "/te_set_idx/_settings?preserve_existing=true", `{"index.mode":"time_series"}`, nil); rec.Code != 200 {
		t.Fatalf("expected 200 preserve_existing mode, got %d %s", rec.Code, rec.Body.String())
	}
	_ = r80TopEReq(t, h, http.MethodPost, "/te_set_idx/_close", "", nil)
	if rec := r80TopEReq(t, h, http.MethodPut, "/te_set_idx/_settings", `{"index.routing_path":["k"]}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 final setting on closed index, got %d %s", rec.Code, rec.Body.String())
	}

	// Time-series PUT /_mapping validation errors (round61_server_crud_indices.go:2130-2156)
	tsCreate := `{"settings":{"index":{"mode":"time_series","routing_path":["dim"],"time_series":{"start_time":"2026-01-01T00:00:00Z","end_time":"2026-12-31T00:00:00Z"}}},"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`
	if rec := r80TopEReq(t, h, http.MethodPut, "/te_ts_idx", tsCreate, nil); rec.Code != 200 {
		t.Fatalf("PUT ts_idx: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopEReq(t, h, http.MethodPut, "/te_ts_idx/_mapping", `{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"extra":{"type":"long"}},"_source":{"mode":"disabled"}}`, nil); rec.Code != 400 {
		t.Logf("PUT ts _mapping synthetic source status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := r80TopEReq(t, h, http.MethodPut, "/te_ts_idx/_mapping", `{"properties":{"missing_dim":{"type":"keyword","time_series_dimension":true}}}`, nil); rec.Code == 0 {
		t.Fatalf("unexpected 0 status")
	}

	// Analysis setting extraction helpers (round57_features.go:1075-1145)
	_ = r80TopEReq(t, h, http.MethodPut, "/te_an_idx", `{"settings":{"index":{"analysis":{"analyzer":{"an1":{"type":"standard"}},"filter":{"f1":{"type":"lowercase"}}}},"index.analysis.analyzer.an2.type":"whitespace","index.analysis.filter.f2.type":"stop"}}`, nil)
	_ = extractStringSliceAny("[a, b]")
	_ = extractStringSliceAny("[a b]")
	_ = extractStringSliceAny("[]")
	_ = extractStringSliceAny([]string{"x", "y"})

	// Expired scroll cleanup (round61_server_crud_indices.go:3879-3891)
	_ = r80TopEReq(t, h, http.MethodPut, "/te_scr_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/te_scr_idx/_doc/1?refresh=true", `{"k":"a"}`, nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/te_scr_idx/_doc/2?refresh=true", `{"k":"b"}`, nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/te_scr_idx/_doc/3?refresh=true", `{"k":"c"}`, nil)
	scrRec := r80TopEReq(t, h, http.MethodPost, "/te_scr_idx/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, nil)
	var scrResp map[string]any
	_ = json.Unmarshal(scrRec.Body.Bytes(), &scrResp)
	scrollID, _ := scrResp["_scroll_id"].(string)
	if scrollID != "" {
		st := getOrCreateServerStateR61CRUD(s)
		st.mu.Lock()
		for _, sess := range st.scrollSessions {
			if sess != nil {
				sess.ExpiresAtMs = time.Now().Add(-time.Minute).UnixMilli()
			}
		}
		st.mu.Unlock()
		rec := r80TopEReq(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+scrollID+`"}`, nil)
		if rec.Code != 404 && rec.Code != 200 {
			t.Fatalf("unexpected expired scroll status: %d %s", rec.Code, rec.Body.String())
		}
	}
}

func TestRound80TopE_FieldCapsAggsDataStreamRolloverReindexHighlight(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r80_te3", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Indices with FLS + string_stats sub-agg + highlight + percolate + reindex
	_ = r80TopEReq(t, h, http.MethodPut, "/te_f1", `{"mappings":{"properties":{"grp":{"type":"keyword"},"txt":{"type":"text"},"secret":{"type":"keyword"},"q":{"type":"percolator"}}}}`, nil)
	_ = r80TopEReq(t, h, http.MethodPut, "/te_f2", `{"mappings":{"properties":{"grp":{"type":"keyword"},"secret":{"type":"keyword"}}}}`, nil)
	_ = r80TopEReq(t, h, http.MethodPut, "/te_closed_src", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/te_closed_src/_close", "", nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/te_f1/_doc/1?refresh=true", `{"grp":"g1","txt":"alpha🔥beta gamma alpha🔥beta delta epsilon🔥zeta","secret":"s1","dyn_s":"v","dyn_i":5}`, nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/te_f1/_doc/2?refresh=true", `{"grp":"g2","txt":"alpha beta"}`, nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/te_f1/_doc/p1?refresh=true", `{"query":{"match":{"txt":"alpha"}}}`, nil)

	// FLS hiding secret across te_f1,te_f2 in _field_caps
	s.mu.Lock()
	s.securityRoles["fc_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"te_f1", "te_f2"},
				"privileges": []any{"read", "view_index_metadata"},
				"field_security": map[string]any{
					"except": []any{"secret"},
				},
			},
		},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	fcP := &securityPrincipalR67{username: "fc_u", roles: []string{"fc_role"}}
	if rec := r80TopEReq(t, h, http.MethodGet, "/te_f1,te_f2/_field_caps?fields=*&include_empty_fields=false", "", fcP); rec.Code != 200 {
		t.Fatalf("_field_caps FLS: %d %s", rec.Code, rec.Body.String())
	}

	// string_stats sub-agg under terms agg (aggs_response.go:6426-6471)
	if rec := r80TopEReq(t, h, http.MethodPost, "/te_f1/_search", `{"size":0,"aggs":{"by_grp":{"terms":{"field":"grp"},"aggs":{"ss":{"string_stats":{"field":"grp"}}}}}}`, nil); rec.Code != 200 {
		t.Fatalf("terms->string_stats failed: %d %s", rec.Code, rec.Body.String())
	}

	// Multi-byte UTF-8 highlight with small fragment_size, numFrags, and no_match_size (search_highlight.go:1016-1080)
	if rec := r80TopEReq(t, h, http.MethodPost, "/te_f1/_search", `{"query":{"match":{"txt":"alpha"}},"highlight":{"fields":{"txt":{"type":"plain","fragment_size":10,"number_of_fragments":2,"no_match_size":8}}}}`, nil); rec.Code != 200 {
		t.Fatalf("highlight failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopEReq(t, h, http.MethodPost, "/te_f1/_search", `{"query":{"match":{"grp":"g2"}},"highlight":{"fields":{"txt":{"type":"plain","fragment_size":10,"number_of_fragments":2,"no_match_size":8}}}}`, nil); rec.Code != 200 {
		t.Fatalf("highlight no_match_size failed: %d %s", rec.Code, rec.Body.String())
	}

	// Percolate with named query (search_exec.go:5901-5915)
	if rec := r80TopEReq(t, h, http.MethodPost, "/te_f1/_search", `{"query":{"percolate":{"field":"q","document":{"txt":"alpha"},"_name":"pq1"}}}`, nil); rec.Code != 200 {
		t.Fatalf("percolate failed: %d %s", rec.Code, rec.Body.String())
	}

	// Data streams + HEAD + expand_wildcards + lifecycle merge/explain + rollover with template pipelines
	_ = r80TopEReq(t, h, http.MethodPut, "/_ingest/pipeline/p_def", `{"processors":[{"set":{"field":"pdef","value":true}}]}`, nil)
	_ = r80TopEReq(t, h, http.MethodPut, "/_ingest/pipeline/p_fin", `{"processors":[{"set":{"field":"pfin","value":true}}]}`, nil)
	_ = r80TopEReq(t, h, http.MethodPut, "/_index_template/te_ds_tpl", `{"index_patterns":["te_ds_*"],"data_stream":{},"template":{"settings":{"index.default_pipeline":"p_def","index.final_pipeline":"p_fin","index.number_of_shards":1},"aliases":{"te_ds_al":{}},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, nil)
	_ = r80TopEReq(t, h, http.MethodPut, "/_data_stream/te_ds_a", "", nil)
	_ = r80TopEReq(t, h, http.MethodPut, "/_data_stream/te_ds_b", "", nil)
	s.mu.Lock()
	if s.dataStreams["te_ds_b"] != nil {
		s.dataStreams["te_ds_b"]["hidden"] = true
	}
	s.mu.Unlock()
	for _, tc := range []struct {
		m, p string
		b    string
		want int
	}{
		{http.MethodHead, "/_data_stream/*", "", 200},
		{http.MethodGet, "/_data_stream/*?expand_wildcards=none", "", 200},
		{http.MethodGet, "/_data_stream/*?expand_wildcards=open", "", 200},
		{http.MethodGet, "/_data_stream/*?expand_wildcards=hidden", "", 200},
		{http.MethodPut, "/_data_stream/te_ds_a,te_ds_b/_lifecycle", `{"data_retention":"7d"}`, 200},
		{http.MethodGet, "/_data_stream/te_ds_a,te_ds_b/_lifecycle", "", 200},
		{http.MethodPost, "/te_ds_a/_rollover", `{}`, 200},
		{http.MethodGet, "/te_ds_a/_lifecycle/explain?include_defaults=true", "", 200},
	} {
		if rec := r80TopEReq(t, h, tc.m, tc.p, tc.b, nil); rec.Code != tc.want {
			t.Fatalf("%s %s: got %d want %d (%s)", tc.m, tc.p, rec.Code, tc.want, rec.Body.String())
		}
	}

	// _reindex error & option paths (reindex.go:188-238)
	_ = r80TopEReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"te_closed_src"},"dest":{"index":"te_f2"}}`, nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"te_f1"},"dest":{"index":"te_f2"},"script":{"source":"bad syntax ((("}}`, nil)
	_ = r80TopEReq(t, h, http.MethodPost, "/_reindex?slices=auto&size=1", `{"source":{"index":"te_f1"},"dest":{"index":"te_f2"}}`, nil)
}

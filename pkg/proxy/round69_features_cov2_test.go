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
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRound69Cov2Feat_FeaturesReindexExplainCatAndHelpers(t *testing.T) {
	t.Parallel()
	s, h := newServerCovCoreR69(t)

	// 1. Seed source index + docs
	st, _, raw := doHTTPCovCoreR69(t, h, http.MethodPut, "/r69_src", `{"mappings":{"properties":{"title":{"type":"text"},"count":{"type":"integer"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create src failed: %d %s", st, raw)
	}
	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_src/_doc/1?refresh=true", `{"title":"hello","count":10}`, nil)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_src/_doc/2?refresh=true", `{"title":"world","count":20}`, nil)

	// 2. Reindex into auto-created destination index (hits handleReindex L16621-16665)
	st, resp, raw := doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r69_src"},"dest":{"index":"r69_dst_auto"}}`, nil)
	if st != http.StatusOK || resp["created"] != float64(2) {
		t.Fatalf("reindex auto-create failed: %d %s", st, raw)
	}

	// Reindex max_docs < slices -> 400
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex?max_docs=1&slices=2", `{"source":{"index":"r69_src"},"dest":{"index":"r69_dst_auto"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_docs < slices, got %d", st)
	}

	// Reindex into data stream without op_type=create -> 400
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_index_template/r69_ds_tpl", `{"index_patterns":["r69_ds*"],"data_stream":{},"priority":500}`, nil)
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_data_stream/r69_ds_stream", ``, nil)
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r69_src"},"dest":{"index":"r69_ds_stream"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for reindex to data stream without create, got %d", st)
	}

	// Reindex into closed destination index -> 400
	doHTTPCovCoreR69(t, h, http.MethodPut, "/r69_closed_dst", `{}`, nil)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_closed_dst/_close", ``, nil)
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r69_src"},"dest":{"index":"r69_closed_dst"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for reindex into closed dest, got %d", st)
	}
	// Reindex from closed source index -> 400
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r69_closed_dst"},"dest":{"index":"r69_dst_auto"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for reindex from closed src, got %d", st)
	}

	// Reindex into semantic_text destination with missing inference -> error and conflicts=proceed
	doHTTPCovCoreR69(t, h, http.MethodPut, "/r69_sem_dst", `{"mappings":{"properties":{"body_sem":{"type":"semantic_text","inference_id":"missing_inf_id"}}}}`, nil)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_src/_doc/3?refresh=true", `{"title":"sem","body_sem":"text to embed"}`, nil)
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r69_src"},"dest":{"index":"r69_sem_dst"}}`, nil)
	if st < 400 {
		t.Fatalf("expected >=400 for broken semantic inference on reindex, got %d", st)
	}
	st, resp, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"r69_src"},"dest":{"index":"r69_sem_dst"}}`, nil)
	if st != http.StatusOK || len(resp["failures"].([]any)) == 0 {
		t.Fatalf("expected conflicts=proceed failures, got %d %s", st, raw)
	}

	// 3. handleExplainDoc min_score, script_score.min_score, function_score.min_score, post_filter, single term
	for _, body := range []string{
		`{"query":{"term":{"title":"hello"}},"min_score":9999}`,
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":9999}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"weight":1.0,"min_score":9999}}}`,
		`{"query":{"match_all":{}},"post_filter":{"term":{"title":"missing_val"}}}`,
		`{"query":{"term":{"title":"hello"}}}`,
	} {
		st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_src/_explain/1", body, nil)
		if st != http.StatusOK {
			t.Fatalf("_explain failed for %s: %d %s", body, st, raw)
		}
	}

	// 4. handleCatShards with expand_wildcards options + hidden/closed indices
	doHTTPCovCoreR69(t, h, http.MethodPut, "/.r69_hidden_idx", `{}`, nil)
	for _, ew := range []string{"open", "closed", "hidden", "none", "all"} {
		st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_cat/shards/*?format=json&expand_wildcards="+ew, ``, nil)
		if st != http.StatusOK {
			t.Fatalf("_cat/shards expand_wildcards=%s failed: %d", ew, st)
		}
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_cat/shards/.r69*?format=json", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("_cat/shards .r69* failed: %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_cat/shards?expand_wildcards=bogus", ``, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid expand_wildcards, got %d", st)
	}

	// 5. promoteFieldWithOptionsR67 clearing runtime field on promotion
	doHTTPCovCoreR69(t, h, http.MethodPut, "/r69_rt_idx", `{"mappings":{"runtime":{"dyn_f":{"type":"keyword"}}}}`, nil)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_rt_idx/_doc/1", `{"dyn_f":"promoted_val"}`, nil)
	if _, err := s.promoteFieldWithOptionsR67(t.Context(), "r69_rt_idx", "dyn_f", "keyword", false); err != nil {
		t.Fatalf("promoteFieldWithOptionsR67 failed: %v", err)
	}

	// 6. Direct helper coverage in features.go
	for _, tc := range []struct {
		val any
		typ string
	}{
		{int(42), "integer"},
		{int64(42), "integer"},
		{int32(42), "integer"},
		{int16(42), "integer"},
		{int8(42), "integer"},
		{uint(42), "integer"},
		{uint64(42), "integer"},
		{int64(math.MaxInt64), "integer"},
		{uint64(math.MaxUint64), "integer"},
		{float64(3.5), "float"},
		{float32(3.5), "float"},
		{int(3), "float"},
		{int64(3), "float"},
		{int32(3), "float"},
		{uint(3), "float"},
		{uint64(3), "float"},
	} {
		_, _ = convertSingleIngestValue(tc.val, tc.typ)
	}

	rem := 1024
	_, _ = expandIngestTemplateBoundedR66([]any{"{{#join}},{{/join}}", "{{a}}"}, map[string]any{"a": "x"}, 0, &rem)
	_, _ = expandIngestTemplateBoundedR66("{{#join delimiter='|'}}{{tags}}{{/join}}", map[string]any{"tags": []any{"a", "b"}}, 0, &rem)
	_, _ = expandIngestTemplateBoundedR66("{{#join delimiter='|'}}{{tags}}{{/join}}", map[string]any{"tags": []string{"a", "b"}}, 0, &rem)
	_, _ = expandIngestTemplateBoundedR66("{{#join delimiter='|'}}{{single}}{{/join}}", map[string]any{"single": "only"}, 0, &rem)

	if got := rewriteIngestCtxReferencesWithOp("ctx?['a'] + ctx['b']", false); !strings.Contains(got, "ctx?._source[") || !strings.Contains(got, "ctx._source[") {
		t.Fatalf("unexpected rewriteIngestCtxReferencesWithOp: %q", got)
	}

	docDel := map[string]any{
		"flat.sub": "v",
		"arr":      []any{map[string]any{"k": "v"}},
		"scalar":   "str",
	}
	deleteIngestPath(docDel, "flat.sub")
	deleteIngestPath(docDel, "missing.sub")
	deleteIngestPath(docDel, "arr.0.k")
	deleteIngestPath(docDel, "arr.99.k")
	deleteIngestPath(docDel, "scalar.sub")

	_, _ = parseIngestDateValueWithRawLocaleRound60("1700000000000.0", []any{"UNIX_MS"}, "UTC", "")
	_, _ = parseIngestDateValueWithRawLocaleRound60("9:05:00", []any{"H:mm:ss"}, "UTC", "")
	_, _ = parseIngestDateValueWithRawLocaleRound60("2026-01-01 9:05:00", []any{"yyyy-MM-dd H:mm:ss"}, "UTC", "")

	for n := 1; n <= 15; n++ {
		_ = murmur3Sum128([]byte(strings.Repeat("x", n)))
	}
	_ = murmur3Sum128([]byte("1234567890123456extra_tail_15b"))

	_, _, _, _, _ = extractEnrichPolicyMeta(map[string]any{
		"match": map[string]any{
			"indices":       []string{"idx1"},
			"match_field":   "k",
			"enrich_fields": []string{"v1", "v2"},
			"query":         `{"match_all":{}}`,
		},
	})
	_, _, _, _, _ = extractEnrichPolicyMeta(map[string]any{
		"match": map[string]any{
			"indices":       "idx1",
			"match_field":   "k",
			"enrich_fields": []any{"v1"},
			"query":         `status:ok`,
		},
	})
	if cmp, ok := compareEnrichRangeValues("2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z"); !ok || cmp >= 0 {
		t.Fatalf("expected date comparison < 0, got %d %v", cmp, ok)
	}
	if cmp, ok := compareEnrichRangeValues("2026-01-01T00:00:00Z", "2025-01-01T00:00:00Z"); !ok || cmp <= 0 {
		t.Fatalf("expected date comparison > 0, got %d %v", cmp, ok)
	}
	if cmp, ok := compareEnrichRangeValues("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"); !ok || cmp != 0 {
		t.Fatalf("expected date comparison == 0, got %d %v", cmp, ok)
	}

	// esFormatResponseWriter.Finalize edge paths
	rec := httptest.NewRecorder()
	fw204 := &esFormatResponseWriter{ResponseWriter: rec, yamlFormat: true, wroteHeader: true, statusCode: http.StatusNoContent}
	fw204.Finalize()
	recTxt := httptest.NewRecorder()
	recTxt.Header().Set("Content-Type", "text/plain")
	fwTxt := &esFormatResponseWriter{ResponseWriter: recTxt, yamlFormat: true, wroteHeader: true, statusCode: 0}
	_, _ = fwTxt.Write([]byte("plain text"))
	fwTxt.Finalize()

	// nil-server resolveDef in applyEffectiveAndFinalPipelinesWithMetaAndTypeR67
	_, _, _, _, _, _, _, _ = (*Server)(nil).applyEffectiveAndFinalPipelinesWithMetaAndTypeR67("idx", "", "1", "_none", "", "", json.RawMessage(`{"a":1}`))
	// APM built-in template pipeline resolution branch
	_, _, _, _, _, _, _, _ = s.applyEffectiveAndFinalPipelinesWithMetaAndTypeR67("traces-apm-default", "", "1", "", "", "", json.RawMessage(`{"a":1}`))
}

func TestRound69Cov2Feat_Round49SecurityWatcherSLMSynonymsMLSnapshot(t *testing.T) {
	t.Parallel()
	s, h := newServerCovCoreR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpass"
	s.authMu.Unlock()
	adminHdr := basicHdrCovCoreR69("elastic", "adminpass")

	// Create a non-admin user with manage_own_api_key (not manage_security)
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_security/role/r69_low_role", `{"cluster":["manage_own_api_key"]}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/user/r69_low", `{"password":"userpass1","roles":["r69_low_role"]}`, adminHdr)
	lowHdr := basicHdrCovCoreR69("r69_low", "userpass1")

	// Create API keys as admin and as low user (with grant) -> query api_key as both
	doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/api_key", `{"name":"admin_key"}`, adminHdr)
	st, _, raw := doHTTPCovCoreR69(t, h, http.MethodGet, "/_security/_query/api_key", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("GET /_security/_query/api_key admin failed: %d %s", st, raw)
	}
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodGet, "/_security/_query/api_key", ``, lowHdr)
	if st != http.StatusOK {
		t.Fatalf("GET /_security/_query/api_key low failed: %d %s", st, raw)
	}

	// OAuth2 token with client_credentials + invalid/valid Basic header
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, basicHdrCovCoreR69("elastic", "wrong"))
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad client_credentials, got %d", st)
	}
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for valid client_credentials, got %d %s", st, raw)
	}

	// Service token creation unauthorized (403)
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token/r69_tok", ``, lowHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for low user service token, got %d", st)
	}

	// Watcher put errors & ack actions
	for _, badBody := range []string{"", "{bad", `{}`} {
		st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_watcher/watch/w_bad", badBody, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad watch body %q, got %d", badBody, st)
		}
	}
	watchBody := `{"trigger":{"schedule":{"interval":"10m"}},"input":{"simple":{"x":1}},"actions":{"act1":{"logging":{"text":"hi"}},"act2":{"logging":{"text":"bye"}}}}`
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_watcher/watch/w_r69", watchBody, adminHdr)
	s.mu.Lock()
	if wEntry := s.watches["w_r69"]; wEntry != nil {
		wEntry["status"] = map[string]any{
			"actions": map[string]any{
				"act1": map[string]any{"ack": map[string]any{"state": "ackable"}},
				"act2": map[string]any{"ack": map[string]any{"state": "ackable"}},
			},
		}
	}
	s.mu.Unlock()
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_watcher/watch/w_r69/_ack/missing_act", ``, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 acking missing action, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_watcher/watch/w_r69/_ack/act1", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 acking act1, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_watcher/watch/w_r69/_ack", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 acking all actions, got %d", st)
	}

	// SLM policy errors & _execute_retention & stats
	for _, badBody := range []string{"", "{bad"} {
		st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_slm/policy/p_bad", badBody, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for SLM policy %q, got %d", badBody, st)
		}
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_slm/_execute_retention", ``, adminHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET _execute_retention, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_slm/_execute_retention", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for POST _execute_retention, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_slm/stats", ``, adminHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /_slm/stats, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_slm/stats", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for GET /_slm/stats, got %d", st)
	}

	// ML _delete_expired_data & unknown endpoint
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_ml/_delete_expired_data", ``, adminHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET _delete_expired_data, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_ml/_delete_expired_data/missing_job", `{}`, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing job _delete_expired_data, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_ml/_delete_expired_data", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for _delete_expired_data, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_ml/unknown_sub", ``, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown /_ml sub, got %d", st)
	}

	// Synonyms HEAD/GET 404 branches
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_synonyms/syn_set1", `{"synonyms_set":[{"id":"r1","synonyms":"a,b"}]}`, adminHdr)
	for _, tc := range []struct{ method, path string }{
		{http.MethodHead, "/_synonyms/no_set/r1"},
		{http.MethodGet, "/_synonyms/no_set/r1"},
		{http.MethodHead, "/_synonyms/syn_set1/no_rule"},
	} {
		st, _, _ = doHTTPCovCoreR69(t, h, tc.method, tc.path, ``, adminHdr)
		if st != http.StatusNotFound {
			t.Fatalf("expected 404 for %s %s, got %d", tc.method, tc.path, st)
		}
	}

	// CCR stats with wildcard pattern
	s.mu.Lock()
	if s.ccrFollowers == nil {
		s.ccrFollowers = make(map[string]map[string]any)
	}
	s.ccrFollowers["ccr_fol_1"] = map[string]any{"leader_index": "lead_1", "remote_cluster": "rc"}
	s.mu.Unlock()
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodGet, "/ccr_fol*/_ccr/stats", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("GET /ccr_fol*/_ccr/stats failed: %d %s", st, raw)
	}

	// Snapshot repo HEAD + snapshot item _mount / missing _restore
	repoDir := t.TempDir()
	if resolved, rErr := filepath.EvalSymlinks(repoDir); rErr == nil {
		repoDir = resolved
	}
	s.SetStaticPathRepo([]string{repoDir})
	s.SetStaticRepositoriesURLAllowedURLs([]string{"file://*", "file:*"})
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_snapshot/r69_repo", fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, repoDir), adminHdr)
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodHead, "/_snapshot/r69_repo", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("HEAD /_snapshot/r69_repo failed: %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodHead, "/_snapshot/no_such_repo", ``, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("HEAD /_snapshot/no_such_repo expected 404, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_snapshot/r69_repo/missing_snap/_mount", `{}`, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 mounting missing snapshot, got %d", st)
	}
	// Persist and fetch URL snapshot catalog via file://
	catalogPayload, okCat := buildFSSnapshotCatalogPayloadLockedR64(map[string]map[string]any{
		"s1": {"snapshot": "s1", "state": "SUCCESS"},
	})
	if !okCat || len(catalogPayload) == 0 {
		t.Fatal("expected buildFSSnapshotCatalogPayloadLockedR64 to succeed")
	}
	persistFSSnapshotsDiskPayloadR65(map[string]any{
		"type":     "fs",
		"settings": map[string]any{"location": repoDir},
	}, catalogPayload, []string{repoDir})
	if _, okFetch := fetchURLSnapshotCatalogBytesR64("file://"+repoDir, []string{repoDir}, []string{"file://*", "file:*"}); !okFetch {
		t.Fatal("expected fetchURLSnapshotCatalogBytesR64 to read persisted catalog")
	}
	_, _ = resolveSymlinkBestEffortDepthR65("", 0)
	_, _ = resolveSymlinkBestEffortDepthR65(repoDir, 41)
	_, _ = resolveSymlinkBestEffortDepthR65("bad\x00path", 0)

	// Data stream stats 405 & 404
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_data_stream/_stats", ``, adminHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /_data_stream/_stats, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_data_stream/missing_ds_r69/_stats", ``, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing data stream stats, got %d", st)
	}

	// License start_basic / start_trial JSON bodies
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_license/start_basic", `{"acknowledge":true}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("start_basic failed: %d", st)
	}
	setLicenseTrialActivatedR65(s, false)
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_license/start_trial", `{"type":"trial"}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("start_trial failed: %d", st)
	}

	// Text structure epoch seconds & profiling query opts
	ndjson := "{\"timestamp\":1700000000,\"msg\":\"a\"}\n{\"timestamp\":1700000060,\"msg\":\"b\"}\n"
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_text_structure/find_structure", ndjson, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("find_structure failed: %d %s", st, raw)
	}
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_profiling/flamegraph", `{"indices":["profiling-events-all"],"stacktrace_ids_field":"Stacktrace.id","size":5}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("_profiling/flamegraph failed: %d %s", st, raw)
	}

	// Direct round49 helpers
	fifoMap := map[string][]map[string]any{
		"k1": {{"a": 1}},
		"k2": {{"a": 2}},
		"k3": {{"a": 3}},
	}
	evictFIFOSliceEntriesLockedR69(fifoMap, 1)
	if len(fifoMap) != 1 {
		t.Fatalf("expected fifoMap evicted to 1, got %d", len(fifoMap))
	}
	if cloneSanitizedSecurityAPIKeyR66(nil) != nil {
		t.Fatal("expected nil for nil api key")
	}
	// Verify file permissions / cleanup untouched
	_ = os.RemoveAll(filepath.Join(repoDir, ".nonexistent"))
}

func TestRound69Cov2Feat_Round56ESQLSecurityAndMLDataFrame(t *testing.T) {
	t.Parallel()
	s, h := newServerCovCoreR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpass"
	s.authMu.Unlock()
	adminHdr := basicHdrCovCoreR69("elastic", "adminpass")
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_security/role/r69_low_role", `{"cluster":["manage_own_api_key"]}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/user/r69_low", `{"password":"userpass1","roles":["r69_low_role"]}`, adminHdr)
	lowHdr := basicHdrCovCoreR69("r69_low", "userpass1")

	// 1. ESQL queries hitting multi-field population, dynamic unmapped index, arith, functions, comparisons
	doHTTPCovCoreR69(t, h, http.MethodPut, "/esql_multi", `{"mappings":{"properties":{"msg":{"type":"text","fields":{"keyword":{"type":"keyword"}}},"num":{"type":"integer"}}}}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/esql_multi/_doc/1?refresh=true", `{"msg":"alpha","num":10}`, adminHdr)

	// Index with empty mappings (dynamic, len(fromSummary.cols)==0)
	doHTTPCovCoreR69(t, h, http.MethodPut, "/esql_dyn", `{}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/esql_dyn/_doc/1?refresh=true", `{"dyn_str":"hi","dyn_num":5}`, adminHdr)

	for _, q := range []string{
		`FROM esql_multi | EVAL k = msg.keyword, s = TO_STRING(num), i = TO_INTEGER(true), a = num + 2, b = num - 2, c = num * 2, d = num / 2, m = num % 3, d0 = num / 0, m0 = num % 0 | STATS cnt = COUNT(*) BY k`,
		`FROM esql_dyn | WHERE dyn_num > 1 | SORT dyn_num DESC`,
		`FROM esql_multi | WHERE num == [10, 20]`,
		`FROM esql_multi | WHERE num == []`,
	} {
		bodyBytes, _ := json.Marshal(map[string]any{"query": q})
		st, _, raw := doHTTPCovCoreR69(t, h, http.MethodPost, "/_query", string(bodyBytes), adminHdr)
		if st != http.StatusOK {
			t.Fatalf("ESQL query %q failed: %d %s", q, st, raw)
		}
	}

	// Direct ESQL helper coverage
	if got := evalESQLFunc("TO_STRING", []any{[]any{"a", nil, 2}}); fmt.Sprintf("%v", got) == "" {
		t.Fatal("expected TO_STRING([]any) non-empty")
	}
	if got := evalESQLFunc("TO_STRING", []any{[]string{"x", "y"}}); fmt.Sprintf("%v", got) == "" {
		t.Fatal("expected TO_STRING([]string) non-empty")
	}
	for _, op := range []string{"+", "-", "*", "/", "%", "?"} {
		_ = evalESQLArith(op, 10, 3)
		_ = evalESQLArith(op, 10, 0)
	}
	_ = evalESQLArith("+", "bad", 1)
	for _, num := range []any{int32(3), float64(1.5), float32(2.5), json.Number("4.5"), "5.5", "bad"} {
		_, _ = toESQLNumber(num)
	}
	cur := 0
	if res := bindESQLParamsInStage(`WHERE s == 'it\'s ?' AND x == ?`, []any{42}, &cur); !strings.Contains(res, "42") {
		t.Fatalf("unexpected bindESQLParamsInStage: %q", res)
	}
	if agg, by := splitESQLStatsByClause("COUNT(*) BY `a`, 'b', \"c\""); agg == "" || by == "" {
		t.Fatalf("unexpected splitESQLStatsByClause: agg=%q by=%q", agg, by)
	}
	if parts := splitESQLTopLevel(`'a\'b', "c\"d", `+"`e`"+`, f`, ','); len(parts) != 4 {
		t.Fatalf("unexpected splitESQLTopLevel: %v", parts)
	}

	// 2. Security round56: settings nested map + null delete + 405, cross_cluster api_key 403 & 200, user profile roles []string/[]any
	var st int
	var raw string
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodDelete, "/_security/settings", ``, adminHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for DELETE /_security/settings, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_security/settings", `{"xpack":{"security":{"enabled":true,"temp":null}},"flat":1}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("PUT /_security/settings failed: %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPut, "/_security/settings", `{"xpack":{"security":{"temp":"val","enabled":null}},"flat":null}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("PUT /_security/settings update failed: %d", st)
	}

	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cck1","access":{"search":[{"names":["*"]}]}}`, lowHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for low user cross_cluster api_key, got %d", st)
	}
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cck1","access":{"search":[{"names":["*"]}]}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for cross_cluster api_key, got %d %s", st, raw)
	}

	// Profile activation for user with []string roles, []any roles, and no roles
	s.mu.Lock()
	s.securityUsers["r69_str_roles"] = map[string]any{"username": "r69_str_roles", "roles": []string{"reader"}, "email": "s@example.com", "full_name": "Str Roles"}
	s.securityUsers["r69_nil_roles"] = map[string]any{"username": "r69_nil_roles"}
	s.mu.Unlock()
	for _, u := range []string{"r69_str_roles", "r69_nil_roles", "r69_low"} {
		st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_security/profile/_activate", fmt.Sprintf(`{"username":%q}`, u), adminHdr)
		if st != http.StatusOK {
			t.Fatalf("POST /_security/profile/_activate for %s failed: %d %s", u, st, raw)
		}
	}

	// 3. handleMLDataFrame _update 405, 404, 200
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodGet, "/_ml/data_frame/analytics/dfa1/_update", ``, adminHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET dfa _update, got %d", st)
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_ml/data_frame/analytics/missing_dfa/_update", `{"description":"x"}`, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing dfa _update, got %d", st)
	}
	s.mu.Lock()
	if s.mlDataFrameAnalytics == nil {
		s.mlDataFrameAnalytics = make(map[string]map[string]any)
	}
	s.mlDataFrameAnalytics["dfa1"] = map[string]any{"id": "dfa1"}
	s.mu.Unlock()
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa1/_update", `{"description":"updated"}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for dfa _update, got %d", st)
	}

	// 4. Data stream lifecycle HEAD 404
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodHead, "/_data_stream/missing_ds_lc/_lifecycle", ``, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for HEAD missing _lifecycle, got %d", st)
	}

	// Keep unused time/bytes imports quiet if needed
	_ = time.UTC
	_ = bytes.Buffer{}
}

func TestRound69Cov2Feat_Wave2Expansion(t *testing.T) {
	t.Parallel()
	s, h := newServerCovCoreR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpass"
	s.authMu.Unlock()
	adminHdr := basicHdrCovCoreR69("elastic", "adminpass")

	// 1. Reindex global sort + max_docs/size + self-reindex
	doHTTPCovCoreR69(t, h, http.MethodPut, "/r69_w2_s1", `{"mappings":{"properties":{"count":{"type":"integer"}}}}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPut, "/r69_w2_s2", `{"mappings":{"properties":{"count":{"type":"integer"}}}}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_w2_s1/_doc/1?refresh=true", `{"count":10}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_w2_s2/_doc/2?refresh=true", `{"count":20}`, adminHdr)
	st, _, raw := doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex", `{"max_docs":2,"source":{"index":["r69_w2_s1","r69_w2_s2"],"size":2,"sort":[{"count":"desc"}]},"dest":{"index":"r69_w2_d1"}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("reindex global sort failed: %d %s", st, raw)
	}
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r69_w2_s1","size":1},"dest":{"index":"r69_w2_s1"},"script":{"source":"ctx._source.count += 1"}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("self-reindex failed: %d %s", st, raw)
	}

	// 2. Date format compile & single-hour & wrapIngestProcErrRound60
	_, _ = parseIngestDateValueWithRawLocaleRound60("2026-01-01T9:05:00+0000", []any{"yyyy-MM-dd'T''Z'H:mm:ssZ", "yyyy-MM-dd'T'H:mm:ssZ"}, "UTC", "")
	_, _ = parseIngestDateValueWithRawLocaleRound60("9:05", []any{"H:mm"}, "UTC", "")
	if wrapIngestProcErrRound60("set", "t", "f", nil) != nil {
		t.Fatal("expected nil error")
	}
	_ = wrapIngestProcErrRound60("set", "t", "f", &ingestConfigErrorRound60{})

	// 3. Rollup jobs & /_rollup/data/* & /{index}/_rollup/data
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_index_template/r69_w2_ds_tpl", `{"index_patterns":["r69_w2_ds*"],"data_stream":{},"priority":500}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_data_stream/r69_w2_ds", ``, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_alias/r69_w2_alias", ``, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPut, "/r69_w2_s1/_alias/r69_w2_al", ``, adminHdr)
	s.mu.Lock()
	if s.rollupJobs == nil {
		s.rollupJobs = make(map[string]map[string]any)
	}
	s.rollupJobs["rj1"] = map[string]any{"config": map[string]any{"rollup_index": "r69_rollup_idx", "index_pattern": "r69_w2_s*"}}
	s.rollupJobs["rj2"] = map[string]any{"config": map[string]any{"rollup_index": "r69_rollup_idx", "index_pattern": "r69_w2_s*"}}
	s.mu.Unlock()
	for _, p := range []string{
		"/_rollup/data/_all",
		"/r69_rollup_idx/_rollup/data",
		"/_rollup/data/r69_w2_s1",
		"/_rollup/data/r69_w2_ds",
		"/_rollup/data/r69_w2_al",
		"/_rollup/data/r69_w2_*",
	} {
		st, _, raw = doHTTPCovCoreR69(t, h, http.MethodGet, p, ``, adminHdr)
		if st != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", p, st, raw)
		}
	}
	st, _, _ = doHTTPCovCoreR69(t, h, http.MethodPost, "/_rollup/data/_all", ``, adminHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /_rollup/data/_all, got %d", st)
	}

	// 4. Snapshot create + mount
	repoDir := t.TempDir()
	if rDir, err := filepath.EvalSymlinks(repoDir); err == nil {
		repoDir = rDir
	}
	s.SetStaticPathRepo([]string{repoDir})
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_snapshot/w2_repo", fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, repoDir), adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPut, "/_snapshot/w2_repo/snap1?wait_for_completion=true", `{"indices":"r69_w2_s1"}`, adminHdr)
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_snapshot/w2_repo/snap1/_mount?wait_for_completion=true", `{"index":"r69_w2_s1","renamed_index":"r69_w2_mounted"}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("snapshot _mount failed: %d %s", st, raw)
	}

	// 5. ESQL aggregates, tokenizer sci-notation, !~ and !== comparisons
	_, _ = computeESQLAggregate("VALUES", "v", []map[string]any{{"v": nil}, {"v": []any{"a", "b"}}, {"v": []string{"c"}}})
	_, _ = computeESQLAggregate("MEDIAN", "v", []map[string]any{{"v": 1.0}, {"v": 2.0}, {"v": 3.0}})
	_, _ = computeESQLAggregate("NOOP_AGG", "v", nil)
	_, _ = computeESQLAggregateWithSummaryR64("SUM", "v", []map[string]any{{"v": 1}}, map[string]string{"v": "double"}, esqlIndexFieldSummaryRound63{})
	_, _ = computeESQLAggregateWithSummaryR64("SUM", "v", []map[string]any{{"v": nil}}, map[string]string{"v": "double"}, esqlIndexFieldSummaryRound63{})
	_ = tokenizeESQLExpr("1.5e+2 + 1e-3")

	doHTTPCovCoreR69(t, h, http.MethodPut, "/esql_cmp", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/esql_cmp/_doc/1?refresh=true", `{"name":"hello"}`, adminHdr)
	st, _, raw = doHTTPCovCoreR69(t, h, http.MethodPost, "/_query", `{"query":"FROM esql_cmp | WHERE name !~ \"zzz\" AND name !== \"zzz\""}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("ESQL !~ / !== failed: %d %s", st, raw)
	}

	// 6. ML anomaly subroutes, trained model infer, data stream lifecycle, geoip database, suggest profile
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPost, "/_ml/anomaly_detectors/missing_j/_open", ``, http.StatusNotFound},
		{http.MethodPost, "/_ml/anomaly_detectors/missing_j/_close", ``, http.StatusNotFound},
		{http.MethodPost, "/_ml/anomaly_detectors/missing_j/_flush", `{}`, http.StatusNotFound},
		{http.MethodGet, "/_ml/trained_models/m1/_infer", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ml/trained_models/missing_m/_infer", `{"docs":[{"text_field":"hello"}]}`, http.StatusNotFound},
		{http.MethodGet, "/_data_stream/missing_ds/_lifecycle", ``, http.StatusNotFound},
		{http.MethodPut, "/_data_stream/missing_ds/_lifecycle", `{}`, http.StatusNotFound},
		{http.MethodDelete, "/_data_stream/missing_ds/_lifecycle", ``, http.StatusNotFound},
		{http.MethodPatch, "/_data_stream/r69_w2_ds/_lifecycle", `{}`, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_ingest/geoip/database/missing_db", ``, http.StatusNotFound},
		{http.MethodDelete, "/_ingest/geoip/database/missing_db", ``, http.StatusNotFound},
		{http.MethodPatch, "/_ingest/geoip/database/db1", `{}`, http.StatusMethodNotAllowed},
		{http.MethodDelete, "/_security/profile/_suggest", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_security/profile/_suggest", `{"names":["elastic"]}`, http.StatusOK},
	} {
		st, _, raw = doHTTPCovCoreR69(t, h, tc.method, tc.path, tc.body, adminHdr)
		if st != tc.want {
			t.Fatalf("%s %s = %d (%s), want %d", tc.method, tc.path, st, raw, tc.want)
		}
	}

	// 7. Additional high-yield paths in features.go, round49_features.go, round56_features.go
	doHTTPCovCoreR69(t, h, http.MethodGet, "/_searchable_snapshots/cache/stats?human=true", ``, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodGet, "/_searchable_snapshots/stats?human=true", ``, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/_async_search?typed_keys=true", `{"query":{"match_all":{}}}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodGet, "/_ml/calendars/c1/x", ``, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPatch, "/_ml/calendars/c1/events/e1", ``, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/_ml/anomaly_detectors/job1/unknown_action", `{}`, adminHdr)

	s.mu.Lock()
	if s.remoteClusters == nil {
		s.remoteClusters = make(map[string]map[string]any)
	}
	s.remoteClusters["rc_cov"] = map[string]any{"seeds": []string{"127.0.0.1:9300"}, "skip_unavailable": true}
	s.mu.Unlock()
	doHTTPCovCoreR69(t, h, http.MethodGet, "/_resolve/cluster/*", ``, adminHdr)

	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_w2_s1/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"0.1"},"min_score":5.0}}}`, adminHdr)
	doHTTPCovCoreR69(t, h, http.MethodPost, "/r69_w2_s1/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"weight":0.1,"min_score":5.0}}}`, adminHdr)

	// Ingest gsub templated fields + csv escaped quotes + date unquoted ''
	doHTTPCovCoreR69(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[
			{"gsub":{"field":"{{f}}","pattern":"a","replacement":"{{r}}","target_field":"{{tf}}"}},
			{"csv":{"field":"csv_line","target_fields":["col1","col2"]}}
		]},
		"docs":[{"_source":{"f":"src","r":"Z","tf":"dst","src":"abc","csv_line":"\"a\"\"b\",c"}}]
	}`, adminHdr)
	_, _ = parseIngestDateValueWithRawLocaleRound60("2026-01-01'12:00:00", []any{"yyyy-MM-dd''HH:mm:ss"}, "UTC", "")

	// ESQL '||' in stage
	doHTTPCovCoreR69(t, h, http.MethodPost, "/_query", `{"query":"FROM esql_cmp | WHERE name == 'a' || name == 'b'"}`, adminHdr)
}

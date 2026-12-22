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
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r89dRoundTripFunc func(*http.Request) (*http.Response, error)

func (f r89dRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type r89dFaultBackend struct {
	*MemoryBackend
	mu         sync.Mutex
	failDDL    bool
	failDelete bool
}

func (b *r89dFaultBackend) ExecDDL(ctx context.Context, ddl string) error {
	b.mu.Lock()
	fail := b.failDDL
	b.mu.Unlock()
	if fail {
		return errors.New("injected ddl error r89d")
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *r89dFaultBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	b.mu.Lock()
	fail := b.failDelete
	b.mu.Unlock()
	if fail {
		return errors.New("injected delete error r89d")
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

type r89dErrReader struct{}

func (r89dErrReader) Read([]byte) (int, error) { return 0, errors.New("injected read error r89d") }
func (r89dErrReader) Close() error             { return nil }

type r89dLimitByteReader struct {
	remaining int64
}

func (r *r89dLimitByteReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > r.remaining {
		n = r.remaining
	}
	for i := int64(0); i < n; i++ {
		p[i] = 'x'
	}
	r.remaining -= n
	return int(n), nil
}

func (r *r89dLimitByteReader) Close() error { return nil }

func r89dNewServer(t *testing.T, db string, backend DorisBackend) (*Server, http.Handler) {
	t.Helper()
	if backend == nil {
		backend = NewMemoryBackend(false)
	}
	srv := NewServer(db, backend, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv, srv.Handler()
}

func r89dNewAuthServer(t *testing.T, db string) (*Server, http.Handler) {
	t.Helper()
	srv, h := r89dNewServer(t, db, nil)
	srv.SetAuth("elastic", "AdminPass1!", "")
	return srv, h
}

func r89dDo(t *testing.T, h http.Handler, method, target, body, user, pass string) (int, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, target, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// ============================================================================
// Group D: pkg/proxy/server.go
// ============================================================================

func TestRound89CovD_Server(t *testing.T) {
	t.Parallel()

	t.Run("close_canceled_ctx_with_pending_seq", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89d_srv_close", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		srv.mu.Lock()
		srv.indexNextSeqNo["seq_idx"] = 5
		srv.mu.Unlock()
		srv.seqStateMu.Lock()
		srv.dirtyIndexSeqs = map[string]int64{"seq_idx": 5}
		srv.seqStateMu.Unlock()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_ = srv.Close(ctx)
	})

	t.Run("route_resolve_flush_synced_and_painless_context", func(t *testing.T) {
		t.Parallel()
		_, h := r89dNewServer(t, "es_r89d_srv_routes", nil)

		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, "", ""); code != http.StatusOK {
			t.Fatalf("create idx failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodGet, "/_resolve/index", "", "", ""); code != http.StatusOK {
			t.Fatalf("GET /_resolve/index failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodPost, "/r89d_idx/_flush/synced", "", "", ""); code != http.StatusOK {
			t.Fatalf("POST /r89d_idx/_flush/synced failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodGet, "/_scripts/painless/_context/score", "", "", ""); code != http.StatusOK {
			t.Fatalf("GET /_scripts/painless/_context/score failed: %d %s", code, body)
		}
	})

	t.Run("cat_indices_explicit_named_hidden", func(t *testing.T) {
		t.Parallel()
		_, h := r89dNewServer(t, "es_r89d_srv_cat", nil)

		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_vis", `{}`, "", ""); code != http.StatusOK {
			t.Fatalf("create vis failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_hid", `{"settings":{"index":{"hidden":true}}}`, "", ""); code != http.StatusOK {
			t.Fatalf("create hid failed: %d %s", code, body)
		}
		code, body := r89dDo(t, h, http.MethodGet, "/_cat/indices/r89d_vis,r89d_hid?expand_wildcards=open", "", "", "")
		if code != http.StatusOK || !strings.Contains(body, "r89d_hid") {
			t.Fatalf("expected 200 containing r89d_hid, got %d %s", code, body)
		}
	})

	t.Run("refresh_rbac_non_manage_user", func(t *testing.T) {
		t.Parallel()
		_, h := r89dNewAuthServer(t, "es_r89d_srv_ref")

		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_ref", `{}`, "elastic", "AdminPass1!"); code != http.StatusOK {
			t.Fatalf("create r89d_ref failed: %d %s", code, body)
		}
		_, _ = r89dDo(t, h, http.MethodPut, "/_security/role/r89d_reader", `{"indices":[{"names":["r89d_ref"],"privileges":["read"]}]}`, "elastic", "AdminPass1!")
		_, _ = r89dDo(t, h, http.MethodPost, "/_security/user/r89d_read_u", `{"password":"UserPass1!","roles":["r89d_reader"]}`, "elastic", "AdminPass1!")

		if code, body := r89dDo(t, h, http.MethodPost, "/r89d_ref/_refresh", "", "r89d_read_u", "UserPass1!"); code != http.StatusForbidden {
			t.Fatalf("expected 403 for refresh without write/manage, got %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodHead, "/r89d_ref", "", "r89d_read_u", "UserPass1!"); code != http.StatusOK {
			t.Fatalf("expected 200 for HEAD with read priv, got %d %s", code, body)
		}
	})

	t.Run("head_index_rbac_forbidden", func(t *testing.T) {
		t.Parallel()
		_, h := r89dNewAuthServer(t, "es_r89d_srv_head")

		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_priv", `{}`, "elastic", "AdminPass1!"); code != http.StatusOK {
			t.Fatalf("create r89d_priv failed: %d %s", code, body)
		}
		_, _ = r89dDo(t, h, http.MethodPut, "/_security/role/r89d_other_role", `{"indices":[{"names":["other_idx"],"privileges":["read"]}]}`, "elastic", "AdminPass1!")
		_, _ = r89dDo(t, h, http.MethodPost, "/_security/user/r89d_other_u", `{"password":"UserPass1!","roles":["r89d_other_role"]}`, "elastic", "AdminPass1!")

		if code, _ := r89dDo(t, h, http.MethodHead, "/r89d_priv", "", "r89d_other_u", "UserPass1!"); code != http.StatusForbidden {
			t.Fatalf("expected 403 for HEAD unauthorized index, got %d", code)
		}
	})

	t.Run("create_index_synthetic_tsdb_shadow_and_analysis_errors", func(t *testing.T) {
		t.Parallel()
		_, h := r89dNewServer(t, "es_r89d_srv_idxerr", nil)

		// Invalid synthetic_source_keep value on multi-field -> ValidateSyntheticSourceMapping error.
		code, body := r89dDo(t, h, http.MethodPut, "/r89d_bad_synth", `{
			"mappings": {
				"_source": {"mode": "synthetic"},
				"properties": {
					"msg": {
						"type": "text",
						"fields": {
							"raw": {"type": "keyword", "synthetic_source_keep": "bogus"}
						}
					}
				}
			}
		}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid synthetic source mapping, got %d %s", code, body)
		}

		// TSDB runtime field shadowing a dimension -> ValidateTSDBRuntimeShadowing error.
		code, body = r89dDo(t, h, http.MethodPut, "/r89d_bad_tsdb", `{
			"settings": {"index": {"mode": "time_series", "routing_path": ["host"]}},
			"mappings": {
				"properties": {
					"@timestamp": {"type": "date"},
					"host": {"type": "keyword", "time_series_dimension": true}
				},
				"runtime": {
					"host": {"type": "keyword"}
				}
			}
		}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for TSDB runtime shadowing, got %d %s", code, body)
		}

		// Invalid analysis settings -> SetAnalysisSettings error.
		code, body = r89dDo(t, h, http.MethodPut, "/r89d_bad_analysis", `{
			"settings": {
				"index": {
					"analysis": {
						"analyzer": {
							"bad_a": {"type": "custom", "tokenizer": "missing"}
						}
					}
				}
			}
		}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid analysis settings, got %d %s", code, body)
		}
	})

	t.Run("sort_filter_histogram_json_runtime_and_pit_helpers", func(t *testing.T) {
		t.Parallel()
		srv, _ := r89dNewServer(t, "es_r89d_srv_hlp", nil)

		// extractHitSortValues: NestedEvalRoot fallback to RelativeJSONPath & date string int fallback.
		idxSchema := &schema.IndexSchema{
			NestedEvalRoot: "items",
			Fields: map[string]schema.FieldBinding{
				"items.name": {
					ESFieldPath:      "items.name",
					NestedPath:       "items",
					RelativeJSONPath: []string{"alt"},
					ESType:           "keyword",
					DorisType:        schema.DorisString,
				},
				"ts": {
					ESFieldPath: "ts",
					ESType:      "date",
					DorisType:   schema.DorisBigInt,
				},
			},
		}
		hNested := HitRow{ID: "1", Source: json.RawMessage(`{"alt":"found_rel"}`)}
		gotNested := extractHitSortValues(hNested, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "items.name"}}}, idxSchema)
		if len(gotNested) != 1 || gotNested[0] != "found_rel" {
			t.Fatalf("expected RelativeJSONPath fallback 'found_rel', got %#v", gotNested)
		}
		hDate := HitRow{ID: "2", Source: json.RawMessage(`{"ts":"notadate_fallback_123"}`)}
		gotDate := extractHitSortValues(hDate, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ts"}}}, idxSchema)
		if len(gotDate) != 1 || gotDate[0] != "notadate_fallback_123" {
			t.Fatalf("unexpected date sort val: %#v", gotDate)
		}
		// Numeric-only non-date string hits strconv.ParseInt fallback when ParseESDateToEpochMillis returns false.
		hDateNum := HitRow{ID: "3", Source: json.RawMessage(`{"ts":"+42"}`)}
		_ = extractHitSortValues(hDateNum, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ts"}}}, idxSchema)

		// reduceSortFieldValues: numeric min & string median.
		if got := reduceSortFieldValues([]any{int64(5), int64(2), int64(9)}, "min", "asc"); got != int64(2) {
			t.Fatalf("expected min int64(2), got %#v", got)
		}
		if got := reduceSortFieldValues([]any{"c", "a", "b"}, "median", "asc"); got != "b" {
			t.Fatalf("expected median 'b', got %#v", got)
		}

		// filterSourceJSON: disabled & marshal check.
		if got := filterSourceJSON(json.RawMessage(`{"a":1}`), &esast.SourceFilter{Disabled: true}); got != nil {
			t.Fatalf("expected nil for disabled source filter, got %s", string(got))
		}

		// hasWildcardChildInclude: longer incSegs matching prefix without '*'.
		if !hasWildcardChildInclude("a", []string{"?.b"}) {
			t.Fatal("expected hasWildcardChildInclude('a', ['?.b']) to be true")
		}

		// sortHistogramBuckets: missing metric on first bucket (!okI).
		buckets := []map[string]any{
			{"key": float64(1), "doc_count": int64(1)},
			{"key": float64(2), "doc_count": int64(1), "m": map[string]any{"value": float64(10)}},
		}
		sorted := sortHistogramBuckets(buckets, map[string]any{"m": "asc"})
		if sorted[0]["key"] != float64(2) {
			t.Fatalf("expected bucket with metric first, got %#v", sorted)
		}

		// jsonStructurallyEqual: invalid JSON in second arg.
		if jsonStructurallyEqual(json.RawMessage(`{"a":1}`), json.RawMessage(`{invalid`)) {
			t.Fatal("expected false for invalid second JSON")
		}

		// augmentSchemaWithRuntimeMappings: empty Type defaults to keyword.
		aug := srv.augmentSchemaWithRuntimeMappings(idxSchema, map[string]esast.FieldProperty{
			"rt_empty": {},
		})
		if aug == nil || aug.Fields["rt_empty"].ESType != "keyword" {
			t.Fatalf("expected rt_empty to default to keyword, got %#v", aug)
		}

		// decodePITIndex: invalid base64.
		if _, ok := decodePITIndex("%%%invalid%%%"); ok {
			t.Fatal("expected false for invalid base64 PIT id")
		}
	})
}

// ============================================================================
// Group D: pkg/proxy/round58_features.go
// ============================================================================

func TestRound89CovD_Round58(t *testing.T) {
	t.Parallel()

	t.Run("pit_closed_index_returns_400", func(t *testing.T) {
		t.Parallel()
		_, h := r89dNewServer(t, "es_r89d_r58_pit", nil)

		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_closed", `{}`, "", ""); code != http.StatusOK {
			t.Fatalf("create idx failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodPost, "/r89d_closed/_close", "", "", ""); code != http.StatusOK {
			t.Fatalf("close idx failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodPost, "/r89d_closed/_pit?keep_alive=1m", "", "", ""); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for PIT on closed index, got %d %s", code, body)
		}
	})

	t.Run("auto_create_data_stream_store_limit", func(t *testing.T) {
		t.Parallel()
		srv, _ := r89dNewServer(t, "es_r89d_r58_ds", nil)

		intPtr := func(v int) *int { return &v }
		srv.mu.Lock()
		srv.templates["r89d_ds_tpl"] = esast.IndexTemplateRequest{
			IndexPatterns: []string{"r89d-ds-*"},
			Priority:      intPtr(100),
			DataStream:    map[string]any{},
		}
		if srv.dataStreams == nil {
			srv.dataStreams = make(map[string]map[string]any)
		}
		for i := 0; i < maxAdminStoreEntriesR67; i++ {
			srv.dataStreams[fmt.Sprintf("fill-%d", i)] = map[string]any{"name": fmt.Sprintf("fill-%d", i)}
		}
		srv.mu.Unlock()

		status, _, _ := srv.prepareAutoCreateTargetRound58(t.Context(), "r89d-ds-overflow", true)
		if status != http.StatusTooManyRequests {
			t.Fatalf("expected 429 when data stream limit exceeded, got %d", status)
		}
	})

	t.Run("transform_exec_errors_and_routing", func(t *testing.T) {
		t.Parallel()
		fb := &r89dFaultBackend{MemoryBackend: NewMemoryBackend(false)}
		srv, h := r89dNewServer(t, "es_r89d_r58_tr", fb)

		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_tr_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"double"}}}}`, "", ""); code != http.StatusOK {
			t.Fatalf("create src failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodPost, "/r89d_tr_src/_doc/1?refresh=true", `{"k":"a","v":10}`, "", ""); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", code, body)
		}
		srv.mu.Lock()
		srv.transforms["r89d_tr_ddl"] = map[string]any{
			"id":     "r89d_tr_ddl",
			"source": map[string]any{"index": []any{"r89d_tr_src"}},
			"dest":   map[string]any{"index": "r89d_tr_dst_fail"},
			"pivot": map[string]any{
				"group_by":     map[string]any{"k": map[string]any{"terms": map[string]any{"field": "k"}}},
				"aggregations": map[string]any{"s": map[string]any{"sum": map[string]any{"field": "v"}}},
			},
		}
		srv.mu.Unlock()

		fb.mu.Lock()
		fb.failDDL = true
		fb.mu.Unlock()
		if err := srv.executeTransformStartRound58(t.Context(), "r89d_tr_ddl"); err == nil {
			t.Fatal("expected ExecDDL error from executeTransformStartRound58")
		}
		fb.mu.Lock()
		fb.failDDL = false
		fb.mu.Unlock()

		// Success with pipeline setting _routing & leaving _id empty (falls back to md.ID).
		srv.mu.Lock()
		srv.pipelines["r89d_tr_pipe"] = map[string]any{
			"processors": []any{
				map[string]any{"set": map[string]any{"field": "_routing", "value": "rt1"}},
			},
		}
		srv.transforms["r89d_tr_ddl"]["dest"] = map[string]any{
			"index":    "r89d_tr_dst_ok",
			"pipeline": "r89d_tr_pipe",
		}
		srv.mu.Unlock()
		if err := srv.executeTransformStartRound58(t.Context(), "r89d_tr_ddl"); err != nil {
			t.Fatalf("unexpected transform start error: %v", err)
		}
	})

	t.Run("rollup_histogram_skip_selection_and_agg_helpers", func(t *testing.T) {
		t.Parallel()
		srv, h := r89dNewServer(t, "es_r89d_r58_ru", nil)

		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_ru_src", `{"mappings":{"properties":{"grp":{"type":"keyword"},"val":{"type":"keyword"},"ts":{"type":"date"}}}}`, "", ""); code != http.StatusOK {
			t.Fatalf("create ru src failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodPost, "/r89d_ru_src/_doc/1?refresh=true", `{"grp":"a","val":"not_num","ts":"2024-01-01T00:00:00Z"}`, "", ""); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", code, body)
		}
		srv.mu.Lock()
		srv.rollupJobs["r89d_rj_skip"] = map[string]any{
			"config": map[string]any{
				"index_pattern": "r89d_ru_src",
				"rollup_index":  "r89d_ru_out",
				"groups": map[string]any{
					"histogram": map[string]any{"fields": []any{"val"}, "interval": 10},
				},
				"metrics": []any{
					map[string]any{"field": "val", "metrics": []any{"value_count"}},
				},
			},
			"status": map[string]any{"job_state": "stopped"},
			"stats":  map[string]any{},
		}
		srv.mu.Unlock()
		if err := srv.executeRollupStartRound58(t.Context(), "r89d_rj_skip"); err != nil {
			t.Fatalf("unexpected rollup start error: %v", err)
		}

		// tryEvaluateRollupSearchAggs when selectedRollupDocs is empty.
		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_ru_raw", `{"mappings":{"_meta":{"_rollup":{"ver":2}},"properties":{"msg":{"type":"keyword"}}}}`, "", ""); code != http.StatusOK {
			t.Fatalf("create ru_raw failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodPost, "/r89d_ru_raw/_doc/1?refresh=true", `{"msg":"plain"}`, "", ""); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index ru_raw doc failed: %d %s", code, body)
		}
		if _, ok := srv.tryEvaluateRollupSearchAggs(t.Context(), "r89d_ru_raw", &esast.SearchRequest{
			Aggs: map[string]esast.AggSpec{"t": {Terms: &esast.TermsAggSpec{Field: "msg"}}},
		}); ok {
			t.Fatal("expected false when no _rollup bucket docs exist")
		}

		// matchesRollupBucketQuery: terms mismatch returns false.
		doc := map[string]any{
			"env": map[string]any{"terms": map[string]any{"value": "prod", "_count": float64(3)}},
		}
		if matchesRollupBucketQuery(doc, &esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"env": {"dev"}}}}) {
			t.Fatal("expected false for mismatched rollup terms query")
		}

		// selectSingleRollupJobDocsR65: covers, exactIv, and cand.ivMs < best.ivMs.
		srv.mu.Lock()
		srv.rollupJobs["j_nocov"] = map[string]any{"config": map[string]any{"groups": map[string]any{"date_histogram": map[string]any{"field": "@timestamp", "calendar_interval": "1d"}}}}
		srv.rollupJobs["j_big"] = map[string]any{"config": map[string]any{"groups": map[string]any{"date_histogram": map[string]any{"field": "@timestamp", "calendar_interval": "10m"}}}}
		srv.rollupJobs["j_small"] = map[string]any{"config": map[string]any{"groups": map[string]any{"date_histogram": map[string]any{"field": "@timestamp", "calendar_interval": "5m"}}}}
		srv.rollupJobs["j_exact"] = map[string]any{"config": map[string]any{"groups": map[string]any{"date_histogram": map[string]any{"field": "@timestamp", "calendar_interval": "1h"}}}}
		srv.mu.Unlock()
		mkRollupDoc := func(id string, withHost bool) map[string]any {
			d := map[string]any{
				"_rollup":    map[string]any{"id": id, "version": 2},
				"@timestamp": map[string]any{"date_histogram": map[string]any{"timestamp": float64(1700000000000), "_count": float64(1)}},
			}
			if withHost {
				d["host"] = map[string]any{"terms": map[string]any{"value": "h1", "_count": float64(1)}}
			}
			return d
		}
		multiDocs := []map[string]any{
			mkRollupDoc("j_nocov", false),
			mkRollupDoc("j_big", true),
			mkRollupDoc("j_small", true),
		}
		aggsDH := map[string]esast.AggSpec{
			"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp", CalendarInterval: "1h"}},
			"t":  {Terms: &esast.TermsAggSpec{Field: "host"}},
		}
		chosen := srv.selectSingleRollupJobDocsR65(multiDocs, nil, aggsDH)
		if len(chosen) != 1 || chosen[0]["_rollup"].(map[string]any)["id"] != "j_small" {
			t.Fatalf("expected j_small to win cand.ivMs < best.ivMs, got %#v", chosen)
		}
		// Exact interval wins over non-exact.
		chosenExact := srv.selectSingleRollupJobDocsR65(append(multiDocs, mkRollupDoc("j_exact", true)), nil, aggsDH)
		if len(chosenExact) != 1 || chosenExact[0]["_rollup"].(map[string]any)["id"] != "j_exact" {
			t.Fatalf("expected j_exact to win exactIv, got %#v", chosenExact)
		}
		// Empty reqDims path.
		if c := srv.selectSingleRollupJobDocsR65(multiDocs, nil, nil); len(c) == 0 {
			t.Fatal("expected non-empty docs for empty reqDims")
		}

		// Timezone alias & default interval fallback helpers.
		loc := loadRollupTimeZoneR65("Canada/Mountain")
		if loc == nil {
			t.Fatal("expected non-nil location for Canada/Mountain")
		}
		_ = floorRollupDateMillisR65(1700000000000, map[string]any{}, loc)
		if got := nextRollupDateBucketMillisR65(1000, map[string]any{}, time.UTC); got != 3601000 {
			t.Fatalf("expected default 1h step 3601000, got %d", got)
		}

		// evalRollupAggMap: terms count sort & date_histogram unparseable timestamp skip.
		aggDocs := []map[string]any{
			{
				"env":        map[string]any{"terms": map[string]any{"value": "a", "_count": float64(2)}},
				"@timestamp": map[string]any{"date_histogram": map[string]any{"timestamp": "not-a-timestamp", "_count": float64(1)}},
			},
			{
				"env": map[string]any{"terms": map[string]any{"value": "b", "_count": float64(5)}},
			},
		}
		out := evalRollupAggMap(aggDocs, map[string]esast.AggSpec{
			"envs": {Terms: &esast.TermsAggSpec{Field: "env"}},
			"ts":   {DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp", CalendarInterval: "1h"}},
		})
		bList := out["envs"].(map[string]any)["buckets"].([]any)
		if bList[0].(map[string]any)["key"] != "b" {
			t.Fatalf("expected bucket 'b' (count 5) first, got %#v", bList)
		}
	})
}

// ============================================================================
// Group D: pkg/proxy/round63_modules_ingest.go
// ============================================================================

func TestRound89CovD_Round63(t *testing.T) {
	t.Parallel()

	t.Run("finalize_rerouted_destination_fallback_resolve", func(t *testing.T) {
		t.Parallel()
		srv, _ := r89dNewServer(t, "es_r89d_r63_rr", nil)

		// Alias with multiple indices and no write index triggers resolveWriteIndexWithFilter error -> fallback resolveIndexName.
		srv.mu.Lock()
		srv.aliases["r89d_multi_alias"] = []string{"idx_1", "idx_2"}
		srv.mu.Unlock()
		res := &IngestWriteResultRound61{
			TargetIndex: "r89d_reroute_target",
			Doc:         json.RawMessage(`{"msg":"hi"}`),
		}
		srv.mu.Lock()
		srv.pipelines["r89d_rr_pipe"] = map[string]any{
			"processors": []any{
				map[string]any{"set": map[string]any{"field": "_index", "value": "r89d_multi_alias"}},
			},
		}
		srv.indexDefaultPipelines["r89d_reroute_target"] = "r89d_rr_pipe"
		srv.mu.Unlock()

		_, _, _ = srv.finalizeReroutedDestinationWithPrincipalR71("orig_idx", res, nil)
		if res.ResolvedWriteIdx == "" {
			t.Fatal("expected ResolvedWriteIdx to be populated")
		}
	})

	t.Run("eql_join_key_tuples_nil_and_cap", func(t *testing.T) {
		t.Parallel()
		// Failing/nil expression returns nil.
		if got := extractEQLJoinKeyTuplesRound63(map[string]any{}, []eqlExpr{&eqlFieldExpr{name: "missing"}}); got != nil {
			t.Fatalf("expected nil tuples for missing field, got %#v", got)
		}
		// Cartesian product cap > maxEQLJoinTuplesPerDoc (40*40 = 1600 > 1024).
		arr := make([]any, 40)
		for i := range arr {
			arr[i] = i
		}
		doc := map[string]any{"a": arr, "b": arr}
		got := extractEQLJoinKeyTuplesRound63(doc, []eqlExpr{
			&eqlFieldExpr{name: "a"},
			&eqlFieldExpr{name: "b"},
		})
		if len(got) != maxEQLJoinTuplesPerDoc {
			t.Fatalf("expected capped %d tuples, got %d", maxEQLJoinTuplesPerDoc, len(got))
		}
	})

	t.Run("downsample_aggs_and_geo_grid_errors", func(t *testing.T) {
		t.Parallel()
		sch := &schema.IndexSchema{
			RawMapping: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": "1h"}},
				},
			},
		}
		err := ValidateDownsampleAggsSpecMapR64(map[string]any{
			"dh": map[string]any{
				"date_histogram": map[string]any{"calendar_interval": "1d"},
			},
		}, sch)
		if err == nil {
			t.Fatal("expected downsample validation error for calendar_interval")
		}

		// Invalid geohash and geohex.
		if err := ApplyGeoGridProcessorR64(map[string]any{"g": "!!!"}, map[string]any{"field": "g", "tile_type": "geohash"}); err == nil {
			t.Fatal("expected invalid geohash error")
		}
		if err := ApplyGeoGridProcessorR64(map[string]any{"g": "invalid_hex"}, map[string]any{"field": "g", "tile_type": "geohex"}); err == nil {
			t.Fatal("expected invalid geohex error")
		}
	})

	t.Run("terms_enum_auth_helpers", func(t *testing.T) {
		t.Parallel()
		srv, _ := r89dNewServer(t, "es_r89d_r63_te", nil)

		if got := cloneAliasFiltersMapR66(map[string]*esast.Query{"a": nil}); got != nil {
			t.Fatalf("expected nil for all-nil alias filter map, got %#v", got)
		}
		srv.SetAllowTestFixtureAuth(true)
		srv.mu.RLock()
		if srv.matchesTestFixtureAdminLockedR66("wrong:x-pack-test-password", "", "") {
			srv.mu.RUnlock()
			t.Fatal("expected false for non-fixture username")
		}
		srv.mu.RUnlock()

		// Superuser via role map.
		srv.mu.Lock()
		srv.securityRoles["r89d_super"] = map[string]any{
			"cluster": []any{"all"},
			"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
		}
		srv.mu.Unlock()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_terms_enum", nil)
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "su",
			roles:    []string{"r89d_super"},
		}))
		allowed, _ := srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(req, "idx1", []string{"idx1"}, nil, "f")
		if len(allowed) != 1 || allowed[0] != "idx1" {
			t.Fatalf("expected superuser to be allowed, got %#v", allowed)
		}

		// Non-empty roles with no securityRoles / dynamic security / roleDescriptors.
		srv2, _ := r89dNewServer(t, "es_r89d_r63_te2", nil)
		req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_terms_enum", nil)
		req2 = req2.WithContext(context.WithValue(req2.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "u1",
			roles:    []string{"some_role"},
		}))
		allowed2, _ := srv2.resolveAuthorizedTermsEnumTargetsAndFiltersR66(req2, "idx1", []string{"idx1"}, nil, "f")
		if len(allowed2) != 1 {
			t.Fatalf("expected allowed2 len 1, got %#v", allowed2)
		}

		// Multiple authorized filtered aliases -> merged should query.
		srv3, _ := r89dNewServer(t, "es_r89d_r63_te3", nil)
		srv3.mu.Lock()
		srv3.indices["idx_f"] = &schema.IndexSchema{IndexName: "idx_f"}
		f1 := &esast.Query{MatchAll: map[string]any{}}
		f2 := &esast.Query{MatchAll: map[string]any{}}
		srv3.aliases["al_1"] = []string{"idx_f"}
		srv3.aliases["al_2"] = []string{"idx_f"}
		srv3.aliasMeta["al_1"] = map[string]AliasMetadata{"idx_f": {Filter: f1}}
		srv3.aliasMeta["al_2"] = map[string]AliasMetadata{"idx_f": {Filter: f2}}
		srv3.securityRoles["r_al"] = map[string]any{
			"indices": []any{
				map[string]any{"names": []any{"al_1", "al_2"}, "privileges": []any{"read"}},
			},
		}
		srv3.mu.Unlock()
		req3 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_terms_enum", nil)
		req3 = req3.WithContext(context.WithValue(req3.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "u_al",
			roles:    []string{"r_al"},
		}))
		// Empty rawIndex exercises len(inclPats)==0; exclusion pattern exercises exclPats branch.
		_, _ = srv3.resolveAuthorizedTermsEnumTargetsAndFiltersR66(req3, "", []string{"idx_f"}, nil, "f")
		_, _ = srv3.resolveAuthorizedTermsEnumTargetsAndFiltersR66(req3, "al_*,-al_1", []string{"idx_f"}, nil, "f")
		al3, ef3 := srv3.resolveAuthorizedTermsEnumTargetsAndFiltersR66(req3, "al_*", []string{"idx_f"}, nil, "f")
		if len(al3) != 1 || ef3["idx_f"] == nil {
			t.Fatalf("expected merged filtered alias, got %#v %#v", al3, ef3)
		}

		// isTermsEnumDLSStaticMatchAllR64 with constant_keyword nil value.
		ckSch := &schema.IndexSchema{
			RawMapping: &esast.MappingSpec{
				Properties: map[string]esast.FieldProperty{
					"ck": {Type: "constant_keyword"},
				},
			},
		}
		if isTermsEnumDLSStaticMatchAllR64(map[string]any{"terms": map[string]any{"ck": []any{"a"}}}, ckSch) {
			t.Fatal("expected false for constant_keyword with nil value")
		}

		// entryPrivilegesAllowTermsEnumR65 with empty privileges.
		if entryPrivilegesAllowTermsEnumR65(map[string]any{"privileges": []any{}}) {
			t.Fatal("expected false for empty privileges")
		}
	})

	t.Run("esql_ambiguous_and_group_tuples_cap", func(t *testing.T) {
		t.Parallel()
		sum := esqlIndexFieldSummaryRound63{
			ambiguousError: map[string]string{"colA": "ambig err"},
			ambiguousTypes: map[string][]string{"colA": nil},
		}
		if got := esqlCheckAmbiguousExprR64("TO_LONG(colA)", sum); got != "" {
			t.Fatalf("expected empty error for empty ambiguousTypes, got %q", got)
		}
		row := map[string]any{"x": 1}
		if got := esqlRowWithRawAmbiguousForExprR64("TO_LONG(other)", row, sum.ambiguousError); got["x"] != 1 {
			t.Fatalf("expected unchanged row, got %#v", got)
		}
		arr := make([]any, 40)
		for i := range arr {
			arr[i] = i
		}
		tuples := expandESQLGroupTuplesR64(map[string]any{"a": arr, "b": arr}, []string{"a", "b"}, nil)
		if len(tuples) != 1024 {
			t.Fatalf("expected capped 1024 group tuples, got %d", len(tuples))
		}
	})
}

// ============================================================================
// Group D: pkg/proxy/round61_tasks_ingest.go
// ============================================================================

func TestRound89CovD_Round61(t *testing.T) {
	t.Parallel()

	t.Run("regex_cache_double_check_hit", func(t *testing.T) {
		t.Parallel()
		pat := "^r89d_race_hit_unique_pattern$"
		t.Cleanup(func() {
			globalIngestRegexCacheRound61.mu.Lock()
			if el, ok := globalIngestRegexCacheRound61.items[pat]; ok {
				globalIngestRegexCacheRound61.ll.Remove(el)
				delete(globalIngestRegexCacheRound61.items, pat)
			}
			globalIngestRegexCacheRound61.mu.Unlock()
		})
		compiled, err := getOrCompileCachedIngestRegexRound61(pat, func(p string) (*regexp.Regexp, error) {
			re := regexp.MustCompile(p)
			globalIngestRegexCacheRound61.mu.Lock()
			el := globalIngestRegexCacheRound61.ll.PushFront(&regexLRUEntryRound61{key: p, re: re})
			globalIngestRegexCacheRound61.items[p] = el
			globalIngestRegexCacheRound61.mu.Unlock()
			return re, nil
		})
		if err != nil || compiled == nil {
			t.Fatalf("expected compiled regex on cache double-check hit, got (%v, %v)", compiled, err)
		}
	})

	t.Run("probe_runtime_and_snapshot_nil_server", func(t *testing.T) {
		t.Parallel()
		var nilSrv *Server
		if got := nilSrv.snapshotIndexDocVersionsRound61([]string{"x"}); len(got) != 0 {
			t.Fatalf("expected empty snapshot on nil server, got %#v", got)
		}
		if got := nilSrv.snapshotLiveIndexDocVersionsRound61([]string{"x"}); len(got) != 0 {
			t.Fatalf("expected empty live snapshot on nil server, got %#v", got)
		}

		srv, h := r89dNewServer(t, "es_r89d_r61_probe", nil)
		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_p_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, "", ""); code != http.StatusOK {
			t.Fatalf("create idx failed: %d %s", code, body)
		}
		if code, body := r89dDo(t, h, http.MethodPost, "/r89d_p_idx/_doc/1?refresh=true", `{"a":"v"}`, "", ""); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", code, body)
		}
		srv.mu.RLock()
		sch := srv.indices["r89d_p_idx"]
		srv.mu.RUnlock()
		tr := transpiler.NewTranspiler(sch, transpiler.TranspilerOptions{ES8Compat: true})
		if err := srv.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(t.Context(), "r89d_p_idx", sch, tr, nil, &esast.Query{MatchAll: map[string]any{}}); err != nil {
			t.Fatalf("unexpected probe error: %v", err)
		}
	})

	t.Run("remote_reindex_dialer_and_client_timeouts", func(t *testing.T) {
		t.Parallel()
		srv, _ := r89dNewServer(t, "es_r89d_r61_dial", nil)
		srv.setRemoteReindexLookupNetIPForTestRound62(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return nil, nil
		})
		dialFn := srv.buildRemoteReindexDialContextRound62(time.Second)
		if _, err := dialFn(t.Context(), "tcp", "empty.example:9200"); err == nil {
			t.Fatal("expected error for empty resolved IP list")
		}

		// socket_timeout < connect_timeout and capped max timeout.
		client, cleanup := srv.buildRemoteReindexHTTPClientRound61(map[string]any{
			"socket_timeout":  "1s",
			"connect_timeout": "5s",
		})
		defer cleanup()
		if client.Timeout != 2*time.Second {
			t.Fatalf("expected 2s total timeout when socket < connect, got %v", client.Timeout)
		}
		client2, cleanup2 := srv.buildRemoteReindexHTTPClientRound61(map[string]any{
			"socket_timeout":  "999h",
			"connect_timeout": "999h",
		})
		defer cleanup2()
		if client2.Timeout != 2*maxRemoteReindexTimeout {
			t.Fatalf("expected capped timeout %v, got %v", 2*maxRemoteReindexTimeout, client2.Timeout)
		}
	})

	t.Run("execute_remote_reindex_response_and_delete_errors", func(t *testing.T) {
		t.Parallel()

		// 1. Read error from remote body.
		srv1, _ := r89dNewServer(t, "es_r89d_r61_rem1", nil)
		srv1.SetRemoteReindexTransport(r89dRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       r89dErrReader{},
				Header:     make(http.Header),
			}, nil
		}))
		rec1 := httptest.NewRecorder()
		body1 := []byte(`{"source":{"remote":{"host":"https://remote.example:9200"},"index":"s"},"dest":{"index":"d1"}}`)
		req1 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_reindex", strings.NewReader(string(body1)))
		srv1.executeRemoteReindexRound61(rec1, req1, time.Now(), body1, map[string]any{"host": "https://remote.example:9200"}, 0, true, 0)
		if rec1.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 on remote body read error, got %d %s", rec1.Code, rec1.Body.String())
		}

		// 2. Oversized remote body.
		srv2, _ := r89dNewServer(t, "es_r89d_r61_rem2", nil)
		srv2.SetRemoteReindexTransport(r89dRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       &r89dLimitByteReader{remaining: maxRemoteReindexResponseBytes + 2},
				Header:     make(http.Header),
			}, nil
		}))
		rec2 := httptest.NewRecorder()
		body2 := []byte(`{"source":{"remote":{"host":"https://remote.example:9200"},"index":"s"},"dest":{"index":"d2"}}`)
		req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_reindex", strings.NewReader(string(body2)))
		srv2.executeRemoteReindexRound61(rec2, req2, time.Now(), body2, map[string]any{"host": "https://remote.example:9200"}, 0, true, 0)
		if rec2.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 on oversized remote response, got %d", rec2.Code)
		}

		// 3. Non-map hit element + canceled context throttle error.
		srv3, _ := r89dNewServer(t, "es_r89d_r61_rem3", nil)
		srv3.SetRemoteReindexTransport(r89dRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			respJSON := `{"_scroll_id":"sc1","hits":{"hits":["not_a_map",{"_id":"1","_source":{"a":"b"}}]}}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(respJSON)),
				Header:     http.Header{"Content-Type": {"application/json"}},
			}, nil
		}))
		rec3 := httptest.NewRecorder()
		body3 := []byte(`{"source":{"remote":{"host":"https://remote.example:9200"},"index":"s"},"dest":{"index":""}}`)
		req3 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_reindex", strings.NewReader(string(body3)))
		srv3.executeRemoteReindexRound61(rec3, req3, time.Now(), body3, map[string]any{"host": "https://remote.example:9200"}, 0, true, 0)
		if rec3.Code != http.StatusBadRequest && rec3.Code != http.StatusOK {
			t.Fatalf("unexpected code for remote reindex non-map hit: %d %s", rec3.Code, rec3.Body.String())
		}

		// 4. Physical delete failure on overwrite in duplicate-key table.
		fb4 := &r89dFaultBackend{MemoryBackend: NewMemoryBackend(false)}
		srv4, h4 := r89dNewServer(t, "es_r89d_r61_rem4", fb4)
		_, _ = r89dDo(t, h4, http.MethodPut, "/r89d_rdst", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, "", "")
		srv4.mu.Lock()
		srv4.indices["r89d_rdst"].TableKeyModel = "duplicate"
		srv4.mu.Unlock()
		_, _ = r89dDo(t, h4, http.MethodPost, "/r89d_rdst/_doc/1?refresh=true", `{"a":"old"}`, "", "")
		fb4.mu.Lock()
		fb4.failDelete = true
		fb4.mu.Unlock()
		srv4.SetRemoteReindexTransport(r89dRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			respJSON := `{"hits":{"hits":[{"_id":"1","_source":{"a":"new"}}]}}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(respJSON)),
				Header:     http.Header{"Content-Type": {"application/json"}},
			}, nil
		}))
		rec4 := httptest.NewRecorder()
		body4 := []byte(`{"source":{"remote":{"host":"https://remote.example:9200"},"index":"s"},"dest":{"index":"r89d_rdst"}}`)
		req4 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_reindex", strings.NewReader(string(body4)))
		srv4.executeRemoteReindexRound61(rec4, req4, time.Now(), body4, map[string]any{"host": "https://remote.example:9200"}, 0, true, 0)
		// Response is either 200 (if write-before-prune used) or 500 (if physicalDeleteDocs hit).
		if rec4.Code != http.StatusOK && rec4.Code != http.StatusInternalServerError {
			t.Fatalf("unexpected code for remote reindex overwrite: %d %s", rec4.Code, rec4.Body.String())
		}
	})
}

// ============================================================================
// Group D: pkg/proxy/round49_features.go
// ============================================================================

func TestRound89CovD_Round49(t *testing.T) {
	t.Parallel()

	t.Run("snapshot_exclusions_dup_and_restore_custom_settings", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		srv, h := r89dNewServer(t, "es_r89d_r49_snap", nil)
		srv.SetStaticPathRepo([]string{repoDir})

		_, _ = r89dDo(t, h, http.MethodPut, "/r89d_s1", `{}`, "", "")
		_, _ = r89dDo(t, h, http.MethodPut, "/r89d_s2", `{}`, "", "")
		_, _ = r89dDo(t, h, http.MethodPut, "/_snapshot/r89d_repo", fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, repoDir), "", "")

		// Negative exclusion pattern.
		if code, body := r89dDo(t, h, http.MethodPut, "/_snapshot/r89d_repo/snap_1?wait_for_completion=true", `{"indices":"r89d_s*,-r89d_s2"}`, "", ""); code != http.StatusOK {
			t.Fatalf("expected 200 for snapshot create with exclusion, got %d %s", code, body)
		}
		// Duplicate snapshot name -> 400.
		if code, body := r89dDo(t, h, http.MethodPut, "/_snapshot/r89d_repo/snap_1?wait_for_completion=true", `{"indices":"r89d_s1"}`, "", ""); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for duplicate snapshot name, got %d %s", code, body)
		}
		// Restore with indexCustomSettings initialized but missing target entry.
		srv.mu.Lock()
		srv.indexCustomSettings = map[string]map[string]any{"other": {"k": "v"}}
		srv.mu.Unlock()
		if code, body := r89dDo(t, h, http.MethodPost, "/_snapshot/r89d_repo/snap_1/_restore", `{"indices":"r89d_s1","rename_pattern":"r89d_s1","rename_replacement":"r89d_s1_rst"}`, "", ""); code != http.StatusOK {
			t.Fatalf("expected 200 for snapshot restore, got %d %s", code, body)
		}

		// persistFSSnapshotsDiskPayloadR65: non-dir or read-only path returns early without panic.
		fakeFile := filepath.Join(repoDir, "not_a_dir")
		_ = os.WriteFile(fakeFile, []byte("x"), 0o600)
		persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": fakeFile}}, []byte(`{}`), []string{repoDir})
	})

	t.Run("template_merge_and_simulate_helpers", func(t *testing.T) {
		t.Parallel()
		srv, _ := r89dNewServer(t, "es_r89d_r49_tpl", nil)

		base := esast.IndexTemplateRequest{
			IndexPatterns: []string{"r89d-*"},
			Template:      &esast.IndexCreateRequest{},
		}
		override := esast.IndexTemplateRequest{
			Template: &esast.IndexCreateRequest{
				Settings: map[string]any{"number_of_shards": 1},
				Aliases:  map[string]map[string]any{"a1": {}},
			},
		}
		rawBody := map[string]any{
			"template": map[string]any{
				"settings": map[string]any{"number_of_shards": 1},
				"aliases":  map[string]any{"a1": map[string]any{}},
			},
		}
		merged := mergeSimulatedIndexTemplateOverrideRound61(base, override, rawBody)
		if merged.Template == nil || len(merged.Template.Settings) == 0 || len(merged.Template.Aliases) == 0 {
			t.Fatalf("expected merged settings and aliases, got %#v", merged.Template)
		}

		// Component template without outer "template" wrapper.
		srv.mu.Lock()
		srv.componentTemplates["flat_comp"] = map[string]any{
			"settings": map[string]any{"number_of_replicas": 0},
			"mappings": map[string]any{"properties": map[string]any{"f": map[string]any{"type": "keyword"}}},
		}
		resolved, _ := srv.simulateTemplateConfigLocked("", esast.IndexTemplateRequest{
			IndexPatterns: []string{"flat-*"},
			ComposedOf:    []string{"flat_comp"},
		})
		srv.mu.Unlock()
		if resolved == nil {
			t.Fatal("expected resolved simulated template")
		}
	})

	t.Run("blocks_downgrade_slm_watcher_and_transform", func(t *testing.T) {
		t.Parallel()
		_, h := r89dNewAuthServer(t, "es_r89d_r49_adm")
		srv, hNoAuth := r89dNewServer(t, "es_r89d_r49_noauth", nil)

		if code, body := r89dDo(t, h, http.MethodPut, "/r89d_blk", `{}`, "elastic", "AdminPass1!"); code != http.StatusOK {
			t.Fatalf("create blk failed: %d %s", code, body)
		}
		_, _ = r89dDo(t, h, http.MethodPut, "/_security/role/r89d_ro", `{"indices":[{"names":["r89d_blk"],"privileges":["read"]}]}`, "elastic", "AdminPass1!")
		_, _ = r89dDo(t, h, http.MethodPost, "/_security/user/r89d_ro_u", `{"password":"UserPass1!","roles":["r89d_ro"]}`, "elastic", "AdminPass1!")

		// Auth denied on _block and _downgrade.
		if code, _ := r89dDo(t, h, http.MethodPut, "/r89d_blk/_block/read", "", "r89d_ro_u", "UserPass1!"); code != http.StatusForbidden {
			t.Fatalf("expected 403 for _block unauthorized, got %d", code)
		}
		if code, _ := r89dDo(t, h, http.MethodPost, "/r89d_blk/_downgrade", "", "r89d_ro_u", "UserPass1!"); code != http.StatusForbidden {
			t.Fatalf("expected 403 for _downgrade unauthorized, got %d", code)
		}

		// isIndexSettingTrueLocked with nil map & findReadBlockedTargetIndex for missing index.
		srv.mu.Lock()
		srv.indexCustomSettings = nil
		if srv.isIndexSettingTrueLocked("r89d_blk", "blocks.read") {
			srv.mu.Unlock()
			t.Fatal("expected false for nil indexCustomSettings")
		}
		srv.mu.Unlock()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/missing/_search", nil)
		_, _ = srv.findReadBlockedTargetIndex(req, "missing_concrete_r89d")

		// SLM status default RUNNING.
		if code, body := r89dDo(t, hNoAuth, http.MethodGet, "/_slm/status", "", "", ""); code != http.StatusOK || !strings.Contains(body, "RUNNING") {
			t.Fatalf("expected 200 RUNNING from /_slm/status, got %d %s", code, body)
		}

		// Watcher create (s.watches == nil), update with existing secret, stats default state, settings invalid JSON + init.
		srv.mu.Lock()
		srv.watches = nil
		srv.watcherState = ""
		srv.watcherSettings = nil
		srv.mu.Unlock()
		if code, body := r89dDo(t, hNoAuth, http.MethodPut, "/_watcher/watch/r89d_w1", `{"trigger":{"schedule":{"interval":"10s"}},"input":{"simple":{}},"actions":{}}`, "", ""); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("create watch failed: %d %s", code, body)
		}
		srv.mu.Lock()
		srv.watches["r89d_w1"]["__raw_watch"] = nil
		srv.mu.Unlock()
		_, _ = r89dDo(t, hNoAuth, http.MethodPut, "/_watcher/watch/r89d_w1", `{"trigger":{"schedule":{"interval":"10s"}},"input":{"simple":{}},"actions":{"a":{"webhook":{"auth":{"basic":{"password":"<redacted>"}}}}}}`, "", "")
		if code, body := r89dDo(t, hNoAuth, http.MethodGet, "/_watcher/stats", "", "", ""); code != http.StatusOK || !strings.Contains(body, "started") {
			t.Fatalf("expected 200 started from /_watcher/stats, got %d %s", code, body)
		}
		if code, _ := r89dDo(t, hNoAuth, http.MethodPut, "/_watcher/settings", `{invalid`, "", ""); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid watcher settings JSON, got %d", code)
		}
		if code, _ := r89dDo(t, hNoAuth, http.MethodPut, "/_watcher/settings", `{"watcher.actions.bulk.default_timeout":"10s"}`, "", ""); code != http.StatusOK {
			t.Fatalf("expected 200 for valid watcher settings, got %d", code)
		}

		// Transform validation with agg meta key skipped.
		_, _ = r89dDo(t, hNoAuth, http.MethodPut, "/_transform/r89d_t_meta", `{
			"source": {"index": "missing_idx"},
			"dest": {"index": "dst"},
			"pivot": {
				"group_by": {"k": {"terms": {"field": "k"}}},
				"aggregations": {"a": {"meta": {"note": "ok"}, "avg": {"field": "v"}}}
			}
		}`, "", "")

		// dropSingleIndexIfExistsR65 with blank name.
		srv.dropSingleIndexIfExistsR65(t.Context(), "   ")
	})
}

// ============================================================================
// Group D: pkg/proxy/membackend.go
// ============================================================================

func TestRound89CovD_MemBackend(t *testing.T) {
	t.Parallel()

	t.Run("from_unixtime_and_days_add_arith", func(t *testing.T) {
		t.Parallel()
		// Exercise rounding boundary in memEvalFromUnixtime.
		if got := memEvalFromUnixtime(map[string]any{"t": float64(100.9999999999)}, "t"); got == nil {
			t.Fatal("expected non-nil timestamp")
		}
		if got := memEvalFromUnixtime(map[string]any{"t": float64(-1.0000000004)}, "t"); got == nil {
			t.Fatal("expected non-nil negative timestamp")
		}
		// memEvalDaysAddR79MemoR85 arithmetic expression branch.
		got := memEvalDaysAddR79MemoR85(map[string]any{"d": "2024-01-01 00:00:00"}, "d", "1 + 2", 0, nil)
		if got != "2024-01-04 00:00:00.000000" {
			t.Fatalf("expected 2024-01-04 00:00:00.000000, got %#v", got)
		}
	})

	t.Run("agg_subqueries_and_find_lhs_start", func(t *testing.T) {
		t.Parallel()
		// Unclosed diversified_sampler inner paren.
		badDiv := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, a"
		_ = resolveRound62AggSubqueriesR62Mem(nil, badDiv)
		// Unclosed parent subquery.
		badParent := "`_id` IN (SELECT DISTINCT `pid` FROM `base_matched` WHERE a = 1"
		_ = resolveRound62AggSubqueriesR62Mem(nil, badParent)
		// Parent subquery missing FROM `base_matched` WHERE.
		badParentNoFrom := "`_id` IN (SELECT DISTINCT `pid` FROM `other` WHERE a = 1)"
		_ = resolveRound62AggSubqueriesR62Mem(nil, badParentNoFrom)

		if got := findComparisonLHSStartR62Mem("(a = 1)", 3); got != 1 {
			t.Fatalf("expected lhs start 1 after '(', got %d", got)
		}
	})

	t.Run("eval_r62_agg_branches_and_joins", func(t *testing.T) {
		t.Parallel()
		noopFilter := func(r []AggRow) []AggRow { return r }
		rows := []map[string]any{
			{"_id": "1", "k": "", "ord": "a"},
			{"_id": "2", "k": "x", "ord": "b"},
			{"_id": "3", "k": "y", "ord": "c"},
		}
		branchOrd := "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 'myagg' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `k` ORDER BY `ord` DESC LIMIT 10) `_agg_sub_1`"
		gotOrd, okOrd := evalRound62AggBranchR62Mem(rows, branchOrd, noopFilter)
		if !okOrd || len(gotOrd) != 2 || gotOrd[0].BucketKey != "y" {
			t.Fatalf("expected DESC ordered buckets starting with 'y', got (%v, %#v)", okOrd, gotOrd)
		}

		joinRows := []map[string]any{
			{"_id": "1", "_jp_1._jp_bkey_1": "", "_jp_bkey_1": ""},
			{"_id": "1", "_jp_1._jp_bkey_1": "alpha", "_jp_bkey_1": "alpha"},
			{"_id": "1", "_jp_1._jp_bkey_1": "alpha", "_jp_bkey_1": "alpha"},
		}
		branchJoin := "SELECT 'jagg' AS `_agg_name`, `_jp_1`.`_jp_bkey_1` AS `_bucket_key`, CAST(COUNT(DISTINCT `base_matched`.`_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `_bucket_key`"
		gotJoin, okJoin := evalRound62AggBranchR62Mem(joinRows, branchJoin, noopFilter)
		if !okJoin || len(gotJoin) != 1 || gotJoin[0].DocCount != 1 {
			t.Fatalf("expected deduplicated join count 1 for 'alpha', got (%v, %#v)", okJoin, gotJoin)
		}

		// matchJPJoinTailR62Mem unclosed paren.
		if _, _, _, ok := matchJPJoinTailR62Mem(" `_jp_1` ON (unclosed"); ok {
			t.Fatal("expected false for unclosed ON paren")
		}
		// expandRound62LeadingJoinR62Mem unclosed paren.
		if _, _, ok := expandRound62LeadingJoinR62Mem(rows, rows, "`base_matched` INNER JOIN (SELECT 1"); ok {
			t.Fatal("expected false for unclosed leading join paren")
		}
		// expandRound62LeadingJoinR62Mem _ts_top_1 with wCond filtering out a row.
		tsRows := []map[string]any{
			{"_id": "1", "__tsid": "ts1", "__tsid_key": "k1", "f": "skip"},
			{"_id": "2", "__tsid": "ts2", "__tsid_key": "k2", "f": "keep"},
		}
		tsFrom := "`base_matched` INNER JOIN (SELECT `__tsid` AS `_ts_id_1`, `f` AS `_ts_bkey_1` FROM `base_matched` WHERE `f` = 'keep' GROUP BY `__tsid`, `__tsid_key` ORDER BY `f` ASC LIMIT 5) `_ts_top_1` ON `base_matched`.`__tsid` = `_ts_top_1`.`_ts_id_1`"
		expanded, _, okTS := expandRound62LeadingJoinR62Mem(tsRows, tsRows, tsFrom)
		if !okTS || len(expanded) != 1 {
			t.Fatalf("expected 1 expanded ts_top row, got (%v, %#v)", okTS, expanded)
		}
	})

	t.Run("column_func_ipv4_and_finalize_buckets", func(t *testing.T) {
		t.Parallel()
		gotIP, okIP := evalColumnFuncR62Mem(map[string]any{}, "IPV4_NUM_TO_STRING(1 + 2)")
		if !okIP || gotIP != "0.0.0.3" {
			t.Fatalf("expected 0.0.0.3, got (%#v, %v)", gotIP, okIP)
		}

		noopFilter := func(r []AggRow) []AggRow { return r }
		counts := map[string]int64{"alpha": 1, "beta": 1, "gamma": 1}
		res := finalizeMemTermsBucketsR79(
			noopFilter,
			"agg",
			counts,
			"`_bucket_key` IN ('alpha', 'beta')",
			"`_bucket_key` ASC",
			10,
		)
		if len(res) != 3 || res[0].BucketKey != "alpha" {
			t.Fatalf("expected [alpha, beta, gamma], got %#v", res)
		}
		// Numeric order fallback when keys are non-numeric strings.
		resNum := finalizeMemTermsBucketsR79(
			noopFilter,
			"agg",
			map[string]int64{"z": 1, "a": 1},
			"",
			"CAST(`_bucket_key` AS DOUBLE) ASC",
			10,
		)
		if len(resNum) != 2 || resNum[0].BucketKey != "a" {
			t.Fatalf("expected fallback string order [a, z], got %#v", resNum)
		}
	})

	t.Run("search_dsl_depth_and_group_branches", func(t *testing.T) {
		t.Parallel()
		row := map[string]any{"msg": "hello world", "tag": "alpha"}
		// -( :( ... ) ) empty field prefix falls back to curDefaultCol.
		if evalDoris4SearchDSLR80Mem(row, "-:(hello)", "msg", "OR") {
			t.Fatal("expected negated default-field group to be false")
		}
		// Unexpected ')' / 'AND' / 'OR' in parseNot.
		_ = evalDoris4SearchDSLR80Mem(row, ") OR AND hello", "msg", "OR")
		// Deeply nested parens trigger depth > 64 guard in parseOr.
		deep := strings.Repeat("(", 70) + "hello" + strings.Repeat(")", 70)
		_ = evalDoris4SearchDSLR80Mem(row, deep, "msg", "OR")
	})
}

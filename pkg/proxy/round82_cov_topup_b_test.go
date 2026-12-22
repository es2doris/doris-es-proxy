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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r82tbBackend struct {
	*MemoryBackend
	queryHitsFn   func(ctx context.Context, sql string) ([]HitRow, error)
	getDocByIDFn  func(ctx context.Context, db, table, id string) (*HitRow, bool, error)
	getDocsByIDFn func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error)
}

func (b *r82tbBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.queryHitsFn != nil {
		return b.queryHitsFn(ctx, sql)
	}
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func (b *r82tbBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if b.getDocByIDFn != nil {
		return b.getDocByIDFn(ctx, db, table, id)
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *r82tbBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if b.getDocsByIDFn != nil {
		return b.getDocsByIDFn(ctx, db, table, ids)
	}
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

type r82tbCloser struct {
	closed bool
}

func (c *r82tbCloser) Close() error {
	c.closed = true
	return nil
}

func r82tbNewServer(t *testing.T, es8 bool) (*Server, *MemoryBackend) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("testdb", mb, transpiler.TranspilerOptions{ES8Compat: es8})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, mb
}

func r82tbNewWrappedServer(t *testing.T, es8 bool) (*Server, *r82tbBackend) {
	t.Helper()
	wb := &r82tbBackend{MemoryBackend: NewMemoryBackend(false)}
	s := NewServer("testdb", wb, transpiler.TranspilerOptions{ES8Compat: es8})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, wb
}

func r82tbReq(method, target, body string, hdrs map[string]string, sp *securityPrincipalR67) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if sp != nil {
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, sp))
	}
	return req
}

func r82tbDo(s *Server, method, target, body string, hdrs map[string]string, sp *securityPrincipalR67) (int, map[string]any, string) {
	req := r82tbReq(method, target, body, hdrs, sp)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	raw := rec.Body.String()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&doc)
	return rec.Code, doc, raw
}

// ============================================================================
// 1. round61_admin_cat_stats.go
// ============================================================================

func TestRound82TopupB_AdminHelpers(t *testing.T) {
	t.Parallel()
	s, _ := r82tbNewServer(t, true)

	// Nil / empty guards
	setSyncedFlushIDR63Admin(nil, "a", "1")
	setSyncedFlushIDR63Admin(s, "", "1")
	st := getOrCreateRound61AdminState(s)
	st.mu.Lock()
	st.syncedFlushIDs = nil
	st.mu.Unlock()
	setSyncedFlushIDR63Admin(s, "idx1", "sync1")
	if got := getSyncedFlushIDR63Admin(s, "idx1"); got != "sync1" {
		t.Fatalf("expected sync1, got %q", got)
	}
	if got := getSyncedFlushIDR63Admin(nil, "a"); got != "" {
		t.Fatalf("expected empty sync id for nil server, got %q", got)
	}
	if got := getSyncedFlushIDR63Admin(s, ""); got != "" {
		t.Fatalf("expected empty sync id for empty index, got %q", got)
	}
	resetRound61AdminState(nil)

	if extractSearchStatsGroupsFromBodyRound61([]byte("{bad")) != nil {
		t.Fatalf("expected nil for invalid json")
	}
	if extractSearchStatsGroupsFromBodyRound61([]byte(`{"stats":123}`)) != nil {
		t.Fatalf("expected nil for non-string/slice stats")
	}

	recordFieldUsageAccessRound61(s, []string{""}, []string{"f"})
	recordIndexDocTypeStatsRound61(nil, "a", "_doc", false)
	recordIndexDocTypeStatsRound61(s, "idx1", "   ", false)
	markIndexFlushedRound61(nil, "a")
	if d, rt := isIndexSoftDeletesDisabledR62Admin(nil, "a"); d || rt {
		t.Fatalf("expected false,false for nil server")
	}

	// Negative uncommitted translog clamp
	live := s.getOrCreateIndexLiveStats("idx_clamp")
	st.mu.Lock()
	st.flushedOps["idx_clamp"] = round61TranslogFlushMark{flushGen: 2, opsAtFlush: 100}
	st.mu.Unlock()
	_, uncomm, _, _ := computeIndexUncommittedTranslogRound61(s, "idx_clamp", live)
	if uncomm != 0 {
		t.Fatalf("expected uncommitted ops clamped to 0, got %d", uncomm)
	}

	// Empty URI in recordHTTPClientRequestRound61
	emptyReq := &http.Request{URL: &url.URL{}, Header: http.Header{}}
	recordHTTPClientRequestRound61(s, emptyReq, 0)

	// Hot threads POST (405) and HEAD (200 empty)
	recPost := httptest.NewRecorder()
	s.serveNodesHotThreadsRound61(recPost, httptest.NewRequest(http.MethodPost, "/_nodes/hot_threads", nil), "")
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST hot_threads, got %d", recPost.Code)
	}
	recHead := httptest.NewRecorder()
	s.serveNodesHotThreadsRound61(recHead, httptest.NewRequest(http.MethodHead, "/_nodes/hot_threads", nil), "")
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("expected 200 empty body for HEAD hot_threads, got %d len=%d", recHead.Code, recHead.Body.Len())
	}

	// lookupIndexRoutingAllocationEnableLocked with nil transient/persistent settings
	s.mu.Lock()
	s.clusterTransientSettings = nil
	s.clusterPersistentSettings = nil
	_ = lookupIndexRoutingAllocationEnableLocked(s, "idx1")
	s.mu.Unlock()

	// isIndexSourceDisabledLocked true branch
	disabledSrc := &schema.IndexSchema{RawMapping: &esast.MappingSpec{Source: map[string]any{"enabled": false}}}
	if !isIndexSourceDisabledLocked(disabledSrc) {
		t.Fatalf("expected source disabled true")
	}

	// countIndexMappingMappersRound61 nil guard
	if countIndexMappingMappersRound61(nil) != 0 {
		t.Fatalf("expected 0 mappers for nil schema")
	}

	// applyFilterPathRound61 marshal error fallback
	ch := make(chan int)
	if got := applyFilterPathRound61(ch, []string{"a"}); got == nil {
		t.Fatalf("expected original value on marshal failure")
	}

	// filterExcludeNodeRound61 branches: slice emptied, matchedLeaf, unmatched elemPatterns
	node := map[string]any{
		"arr": []any{"drop", "keep"},
		"obj": map[string]any{"nested": []any{map[string]any{"x": 1}}},
	}
	_ = filterExcludeNodeRound61(node, [][]string{{"arr", "0"}})
	_ = filterExcludeNodeRound61(map[string]any{"items": []any{map[string]any{"a": 1}}}, [][]string{{"items", "a"}})
	_ = filterExcludeNodeRound61(map[string]any{"a": []any{1, 2}}, [][]string{{"a", "sub"}})

	// validateDeleteComponentTemplatesRound61Locked
	s.mu.Lock()
	if s.componentTemplates == nil {
		s.componentTemplates = make(map[string]map[string]any)
	}
	s.componentTemplates["ct_exists"] = map[string]any{"template": map[string]any{}}
	if _, stCode, _, _ := s.validateDeleteComponentTemplatesRound61Locked("   "); stCode != http.StatusBadRequest {
		s.mu.Unlock()
		t.Fatalf("expected 400 for empty component template name, got %d", stCode)
	}
	if _, stCode, _, _ := s.validateDeleteComponentTemplatesRound61Locked("ct_exists,ct_missing"); stCode != http.StatusNotFound {
		s.mu.Unlock()
		t.Fatalf("expected 404 for missing component template in list, got %d", stCode)
	}
	s.closedIndices["idx_closed_reload"] = true
	_, _ = s.buildAllIndexReloadAnalyzersDetailsRound61Locked([]string{"idx_closed_reload"})
	delete(s.closedIndices, "idx_closed_reload")
	s.mu.Unlock()

	if isES8DocValuesSearchableTypeRound61("text") {
		t.Fatalf("expected text not doc values searchable")
	}
	if got := normalizeIndexFilterRangeBoundRound61(json.Number("2025")); got != "2025" {
		t.Fatalf("expected string 2025, got %#v", got)
	}
	normalizeIndexFilterQueryNumbersRound61(nil)
	preserveEmptyFilterMapsRound64(nil, nil)

	if isValidMonitoringSystemIDR66("") || isValidMonitoringSystemIDR66(strings.Repeat("a", 65)) {
		t.Fatalf("expected invalid monitoring system ids")
	}
	if isValidMonitoringSystemAPIVersionR66("") || isValidMonitoringSystemAPIVersionR66("1.2.3.4") || isValidMonitoringSystemAPIVersionR66("1.2$") {
		t.Fatalf("expected invalid monitoring api versions")
	}
}

func TestRound82TopupB_AdminFieldCapsAndDiskUsage(t *testing.T) {
	t.Parallel()
	s, wb := r82tbNewWrappedServer(t, true)
	s.SetTargetESVersion("8.15.0")

	// Create two indices so multi-index FLS / unmapped / dynamic field paths trigger.
	if code, _, raw := r82tbDo(s, http.MethodPut, "/idx_a", `{
		"settings": {"number_of_shards": 2, "number_of_replicas": 0},
		"mappings": {
			"properties": {
				"title": {"type": "text", "term_vector": "yes", "fields": {"keyword": {"type": "keyword", "enabled": false}}},
				"sayt": {"type": "search_as_you_type"},
				"secret": {"type": "keyword"},
				"alias_title": {"type": "alias", "path": "title"},
				"comp_f": {"type": "aggregate_metric_double", "metrics": ["min", "max"], "default_metric": "min"}
			}
		}
	}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create idx_a failed: %d %s", code, raw)
	}
	if code, _, raw := r82tbDo(s, http.MethodPut, "/idx_b", `{
		"settings": {"number_of_shards": 1, "number_of_replicas": 0},
		"mappings": {
			"properties": {
				"other": {"type": "keyword"},
				"secret": {"type": "keyword"}
			}
		}
	}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create idx_b failed: %d %s", code, raw)
	}
	if code, _, raw := r82tbDo(s, http.MethodPost, "/idx_a/_doc/1?refresh=true", `{"title":"hello world","flag":true,"score":1.5,"num":7}`, nil, nil); code != http.StatusCreated {
		t.Fatalf("index doc failed: %d %s", code, raw)
	}

	// Augment idx_a schema directly for composite, nested root, and unmapped alias edge cases.
	s.mu.Lock()
	schA := s.indices["idx_a"]
	if schA != nil {
		if schA.Fields == nil {
			schA.Fields = make(map[string]schema.FieldBinding)
		}
		schA.Fields["r82_comp"] = schema.FieldBinding{ESFieldPath: "r82_comp", ESType: "composite"}
		schA.Fields["r82_alias_ok"] = schema.FieldBinding{ESFieldPath: "r82_alias_ok", ESType: "alias", AliasTarget: "title"}
		schA.Fields["r82_nested.sub"] = schema.FieldBinding{ESFieldPath: "r82_nested.sub", ESType: "keyword"}
		schA.Fields["r82_dyn_kw"] = schema.FieldBinding{ESFieldPath: "r82_dyn_kw", ESType: "keyword"}
		schA.Fields["r82_sayt"] = schema.FieldBinding{ESFieldPath: "r82_sayt", ESType: "search_as_you_type"}
		if kwB, ok := schA.Fields["title.keyword"]; ok {
			kwB.EnabledFalse = true
			schA.Fields["title.keyword"] = kwB
		} else {
			schA.Fields["title.keyword"] = schema.FieldBinding{ESFieldPath: "title.keyword", ESType: "keyword", EnabledFalse: true}
		}
		if tb, ok := schA.Fields["title"]; ok && tb.KeywordCompanion == "" {
			tb.KeywordCompanion = "title.keyword"
			schA.Fields["title"] = tb
		}
		if schA.NestedRoots == nil {
			schA.NestedRoots = make(map[string]string)
		}
		schA.NestedRoots["r82_nested"] = "n__r82_nested"
	}
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	s.dataStreams["ds_r82"] = map[string]any{"name": "ds_r82", "indices": []any{map[string]any{"index_name": ".ds-ds_r82-000001"}}}
	s.mu.Unlock()

	// Disk usage and field usage (2 shards hits sh > 0 branch).
	_ = s.computeIndexDiskUsageWithRequestR84(context.Background(), nil, "idx_a", true)
	recordFieldUsageAccessRound61(s, []string{"idx_a"}, []string{"title"})
	fu := s.computeIndexFieldUsageStatsRound61(context.Background(), "idx_a")
	if fu == nil {
		t.Fatalf("expected non-nil field usage stats")
	}

	// Adjusted live doc count with rawBytes == 0 && adjCount > 0 path.
	origQH := wb.queryHitsFn
	wb.queryHitsFn = func(ctx context.Context, sql string) ([]HitRow, error) {
		return nil, errors.New("force fallback search")
	}
	_ = s.collectIndexedDocsWithIDsRound61(context.Background(), "idx_a", nil)
	wb.queryHitsFn = origQH

	// Field caps with multi-index + types filter + FLS hiding "secret" everywhere.
	s.mu.Lock()
	s.securityRoles["r82_fls_hide_secret"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"idx_a", "idx_b"},
				"privileges": []any{"read"},
				"field_security": map[string]any{
					"except": []any{"secret"},
				},
			},
		},
	}
	s.mu.Unlock()
	spFLS := &securityPrincipalR67{
		username: "r82_fls_user",
		roles:    []string{"r82_fls_hide_secret"},
	}
	code, _, _ := r82tbDo(s, http.MethodGet, "/idx_a,idx_b/_field_caps?fields=*&types=keyword,text,date,long&include_unmapped=true", "", nil, spFLS)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for field_caps, got %d", code)
	}
	// Field caps including a data stream backing index not in s.indices with include_empty_fields=false.
	code, _, _ = r82tbDo(s, http.MethodGet, "/.ds-ds_r82-000001/_field_caps?fields=*&include_empty_fields=false", "", nil, nil)
	if code != http.StatusOK && code != http.StatusNotFound {
		t.Fatalf("unexpected status for ds field_caps: %d", code)
	}
}

func TestRound82TopupB_AdminMonitoringAuthAndBulk(t *testing.T) {
	t.Parallel()
	s, _ := r82tbNewServer(t, true)
	s.SetAuth("admin", "adminpass", "proxy-master-key")

	// Principal with inline empty roleDescriptors (api_key + superuser owner -> 403).
	spEmptyRD := &securityPrincipalR67{
		username:           "elastic",
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors:    map[string]any{},
	}
	s.mu.RLock()
	stCode, _, _ := s.authorizeMonitoringBulkPrincipalLockedR79(spEmptyRD)
	s.mu.RUnlock()
	if stCode != http.StatusForbidden {
		t.Fatalf("expected 403 for empty api_key roleDescriptors, got %d", stCode)
	}

	// ApiKey matching proxy master key.
	reqAK := r82tbReq(http.MethodPost, "/_monitoring/bulk?system_id=es1&system_api_version=8&interval=10s", "", map[string]string{
		"Authorization": "ApiKey proxy-master-key",
	}, nil)
	if code, _, _ := s.authorizeMonitoringBulkRequestR66(reqAK); code != 0 {
		t.Fatalf("expected proxy api key allowed, got %d", code)
	}

	// Bearer matching proxy master key.
	reqBr := r82tbReq(http.MethodPost, "/_monitoring/bulk?system_id=es1&system_api_version=8&interval=10s", "", map[string]string{
		"Authorization": "Bearer proxy-master-key",
	}, nil)
	if code, _, _ := s.authorizeMonitoringBulkRequestR66(reqBr); code != 0 {
		t.Fatalf("expected bearer proxy key allowed, got %d", code)
	}

	// ApiKey with bad secret against stored key in s.securityAPIKeys.
	s.mu.Lock()
	if s.securityAPIKeys == nil {
		s.securityAPIKeys = make(map[string]map[string]any)
	}
	s.securityAPIKeys["r82kid"] = map[string]any{
		"username": "elastic",
		"api_key":  "right-secret",
	}
	s.mu.Unlock()
	badTok := base64.StdEncoding.EncodeToString([]byte("r82kid:wrong-secret"))
	reqBadAK := r82tbReq(http.MethodPost, "/_monitoring/bulk?system_id=es1&system_api_version=8&interval=10s", "", map[string]string{
		"Authorization": "ApiKey " + badTok,
	}, nil)
	if code, _, _ := s.authorizeMonitoringBulkRequestR66(reqBadAK); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad api key secret, got %d", code)
	}

	// Direct call to handleMonitoringBulkR65 without PathValue("type") to cover URL seg parsing.
	rec1 := httptest.NewRecorder()
	s.handleMonitoringBulkR65(rec1, r82tbReq(http.MethodPost, "/_monitoring/metrics/bulk?system_id=es1&system_api_version=8&interval=10s", "", map[string]string{
		"Authorization": "ApiKey proxy-master-key",
	}, nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 for /_monitoring/metrics/bulk, got %d %s", rec1.Code, rec1.Body.String())
	}
	rec2 := httptest.NewRecorder()
	s.handleMonitoringBulkR65(rec2, r82tbReq(http.MethodPost, "/_xpack/monitoring/metrics/bulk?system_id=es1&system_api_version=8&interval=10s", "", map[string]string{
		"Authorization": "ApiKey proxy-master-key",
	}, nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for /_xpack/monitoring/metrics/bulk, got %d %s", rec2.Code, rec2.Body.String())
	}
}

// ============================================================================
// 2. reindex.go
// ============================================================================

func TestRound82TopupB_ReindexValidationAndErrors(t *testing.T) {
	t.Parallel()
	s, _ := r82tbNewServer(t, true)

	if code, _, _ := r82tbDo(s, http.MethodPut, "/r82_src", `{"mappings":{"properties":{"name":{"type":"keyword"},"n":{"type":"long"}}}}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create r82_src failed: %d", code)
	}
	if code, _, _ := r82tbDo(s, http.MethodPost, "/r82_src/_doc/1?refresh=true", `{"name":"a","n":1}`, nil, nil); code != http.StatusCreated {
		t.Fatalf("index doc failed: %d", code)
	}

	cases := []struct {
		name string
		url  string
		body string
		want int
	}{
		{"invalid_conflicts", "/_reindex", `{"conflicts":"bogus","source":{"index":"r82_src"},"dest":{"index":"r82_dst"}}`, http.StatusBadRequest},
		{"invalid_op_type", "/_reindex", `{"source":{"index":"r82_src"},"dest":{"index":"r82_dst","op_type":"upsert"}}`, http.StatusBadRequest},
		{"invalid_version_type", "/_reindex", `{"source":{"index":"r82_src"},"dest":{"index":"r82_dst","version_type":"bogus"}}`, http.StatusBadRequest},
		{"missing_src_dst", "/_reindex", `{"source":{},"dest":{}}`, http.StatusBadRequest},
		{"max_docs_lt_slices_body", "/_reindex?slices=2", `{"max_docs":1,"source":{"index":"r82_src"},"dest":{"index":"r82_dst"}}`, http.StatusBadRequest},
		{"max_docs_lt_slices_query", "/_reindex?max_docs=1&slices=2", `{"source":{"index":"r82_src"},"dest":{"index":"r82_dst"}}`, http.StatusBadRequest},
		{"size_lt_slices_query", "/_reindex?size=1&slices=2", `{"source":{"index":"r82_src"},"dest":{"index":"r82_dst"}}`, http.StatusBadRequest},
		{"body_size_lt_slices", "/_reindex?slices=2", `{"size":1,"source":{"index":"r82_src"},"dest":{"index":"r82_dst"}}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		code, _, raw := r82tbDo(s, http.MethodPost, tc.url, tc.body, nil, nil)
		if code != tc.want {
			t.Errorf("%s: expected %d, got %d (%s)", tc.name, tc.want, code, raw)
		}
	}

	// Nonexistent concrete source index.
	code, _, _ := r82tbDo(s, http.MethodPost, "/_reindex", `{"source":{"index":"r82_no_such_src"},"dest":{"index":"r82_dst_missing"}}`, nil, nil)
	if code != http.StatusNotFound && code != http.StatusOK && code != http.StatusBadRequest {
		t.Fatalf("unexpected status for missing src: %d", code)
	}

	// Read-blocked source index.
	s.mu.Lock()
	if s.indexCustomSettings["r82_src"] == nil {
		s.indexCustomSettings["r82_src"] = make(map[string]any)
	}
	s.indexCustomSettings["r82_src"]["blocks.read"] = true
	s.mu.Unlock()
	if code, _, raw := r82tbDo(s, http.MethodPost, "/_reindex", `{"source":{"index":"r82_src"},"dest":{"index":"r82_dst_blk"}}`, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-blocked source, got %d %s", code, raw)
	}
	s.mu.Lock()
	delete(s.indexCustomSettings["r82_src"], "blocks.read")
	s.mu.Unlock()

	// Data stream destination with op_type != create.
	s.mu.Lock()
	s.dataStreams["r82_ds"] = map[string]any{"name": "r82_ds"}
	s.mu.Unlock()
	if code, _, raw := r82tbDo(s, http.MethodPost, "/_reindex", `{"source":{"index":"r82_src"},"dest":{"index":"r82_ds","op_type":"index"}}`, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for data stream non-create reindex, got %d %s", code, raw)
	}

	// Destination auto-create disabled.
	s.mu.Lock()
	s.clusterPersistentSettings["action.auto_create_index"] = "false"
	s.mu.Unlock()
	if code, _, raw := r82tbDo(s, http.MethodPost, "/_reindex", `{"source":{"index":"r82_src"},"dest":{"index":"r82_no_autocreate"}}`, nil, nil); code != http.StatusBadRequest && code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("unexpected status for auto_create_index=false: %d %s", code, raw)
	}
	s.mu.Lock()
	delete(s.clusterPersistentSettings, "action.auto_create_index")
	s.mu.Unlock()
}

func TestRound82TopupB_ReindexExecutionPaths(t *testing.T) {
	t.Parallel()
	s, wb := r82tbNewWrappedServer(t, true)

	for _, idx := range []string{"r82_s1", "r82_s2", "r82_d1"} {
		if code, _, raw := r82tbDo(s, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"name":{"type":"keyword"},"n":{"type":"long"}}}}`, nil, nil); code != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, code, raw)
		}
	}
	_, _, _ = r82tbDo(s, http.MethodPost, "/r82_s1/_doc/1?refresh=true", `{"name":"a","n":1}`, nil, nil)
	_, _, _ = r82tbDo(s, http.MethodPost, "/r82_s2/_doc/1?refresh=true", `{"name":"b","n":1}`, nil, nil)
	_, _, _ = r82tbDo(s, http.MethodPost, "/r82_d1/_doc/1?refresh=true", `{"name":"existing","n":9}`, nil, nil)

	// Global sort tie-break across two sources + source._source excluding everything.
	if code, _, raw := r82tbDo(s, http.MethodPost, "/_reindex", `{
		"source":{"index":["r82_s1","r82_s2"],"_source":{"excludes":["*"]},"sort":[{"n":"asc"}]},
		"dest":{"index":"r82_d1"}
	}`, nil, nil); code != http.StatusOK {
		t.Fatalf("global sort reindex failed: %d %s", code, raw)
	}

	// FLS principal: can read r82_s1 (with except) and write r82_d1.
	s.mu.Lock()
	s.securityRoles["r82_reindex_fls"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r82_s1", "r82_s2"},
				"privileges": []any{"read"},
				"field_security": map[string]any{
					"except": []any{"name"},
				},
			},
			map[string]any{
				"names":      []any{"r82_d1"},
				"privileges": []any{"write", "index", "create_index", "manage"},
			},
		},
	}
	s.mu.Unlock()
	sp := &securityPrincipalR67{username: "u_fls", roles: []string{"r82_reindex_fls"}}
	if code, _, raw := r82tbDo(s, http.MethodPost, "/_reindex", `{
		"source":{"index":["r82_s1","r82_s2"],"query":{"match_all":{}},"sort":[{"n":"asc"}]},
		"dest":{"index":"r82_d1"}
	}`, nil, sp); code != http.StatusOK {
		t.Fatalf("FLS reindex failed: %d %s", code, raw)
	}
	// FLS principal denied write on new destination index.
	if code, _, raw := r82tbDo(s, http.MethodPost, "/_reindex", `{
		"source":{"index":"r82_s1"},
		"dest":{"index":"r82_forbidden_dst"}
	}`, nil, sp); code != http.StatusForbidden {
		t.Fatalf("expected 403 for forbidden dest, got %d %s", code, raw)
	}

	// External version conflict with tombstone.
	s.mu.Lock()
	if s.docExtTombstones["r82_d2"] == nil {
		s.docExtTombstones["r82_d2"] = make(map[string]int64)
	}
	s.docExtTombstones["r82_d2"]["1"] = 999
	s.mu.Unlock()
	if code, _, raw := r82tbDo(s, http.MethodPut, "/r82_d2", `{"mappings":{"properties":{"name":{"type":"keyword"},"n":{"type":"long"}}}}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create r82_d2 failed: %d %s", code, raw)
	}
	if code, _, _ := r82tbDo(s, http.MethodPost, "/_reindex", `{
		"conflicts":"proceed",
		"source":{"index":"r82_s1"},
		"dest":{"index":"r82_d2","version_type":"external"}
	}`, nil, nil); code != http.StatusOK {
		t.Fatalf("external tombstone reindex failed: %d", code)
	}

	// GetDocsByIDs returning nil map.
	wb.getDocsByIDFn = func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
		return nil, nil
	}
	if code, _, raw := r82tbDo(s, http.MethodPost, "/_reindex", `{
		"source":{"index":"r82_s1"},
		"dest":{"index":"r82_d1"}
	}`, nil, nil); code != http.StatusOK {
		t.Fatalf("nil GetDocsByIDs reindex failed: %d %s", code, raw)
	}
	wb.getDocsByIDFn = nil
}

// ============================================================================
// 3. round69_watcher.go
// ============================================================================

func TestRound82TopupB_WatcherHelpers(t *testing.T) {
	t.Parallel()
	s, _ := r82tbNewServer(t, true)

	if watcherSecretDestinationMatchesR70(nil, map[string]any{}) {
		t.Fatalf("expected false for nil dstMap")
	}
	if watcherSecretDestinationMatchesR70(map[string]any{"host": "a"}, map[string]any{}) {
		t.Fatalf("expected false when key presence differs")
	}
	restoreWatcherRedactedSecretsR69([]any{"a"}, "not-slice")
	restoreWatcherRedactedSecretsR69(map[string]any{"a": 1}, "not-map")

	var sb strings.Builder
	var nilBudget *mustacheBudgetR70
	if !nilBudget.writeCapped(&sb, "hi") || sb.String() != "hi" {
		t.Fatalf("expected nil budget writeCapped to succeed")
	}
	fullBudget := &mustacheBudgetR70{maxOutBytes: 2, outBytes: 2}
	if fullBudget.writeCapped(&sb, "x") {
		t.Fatalf("expected exhausted budget writeCapped to return false")
	}
	tinyBudget := &mustacheBudgetR70{maxOutBytes: 4, maxDepth: 4, maxSteps: 10}
	_ = renderMustacheStringWithBudgetR70("{{a}}{{b}}", tinyBudget, map[string]any{"a": "12345", "b": "67890"})

	// boundedResponseRecorderR70 truncation & overflow
	rw := newBoundedResponseRecorderR70(3)
	if _, err := rw.Write([]byte("abcdef")); err != nil || !rw.truncated || rw.body.Len() != 3 {
		t.Fatalf("expected truncated write to 3 bytes, got len=%d trunc=%v err=%v", rw.body.Len(), rw.truncated, err)
	}
	if _, err := rw.Write([]byte("z")); err != nil || !rw.truncated {
		t.Fatalf("expected overflow write to mark truncated")
	}

	if isValidWatcherHTTPMethodR70("") {
		t.Fatalf("expected empty method invalid")
	}

	// doWatcherInProcessHTTPR69 empty method + relative path without leading slash
	stCode, _, _ := s.doWatcherInProcessHTTPR69(nil, "", "_cluster/health", nil, nil)
	if stCode != http.StatusOK {
		t.Fatalf("expected 200 from in-process _cluster/health, got %d", stCode)
	}

	// executeWatcherSearchReqR69 invalid string and array index tokens
	if _, _, err := s.executeWatcherSearchReqR69(nil, map[string]any{"indices": "bad/idx", "body": map[string]any{}}, map[string]any{}); err == nil {
		t.Fatalf("expected error for invalid watcher string index")
	}
	if _, _, err := s.executeWatcherSearchReqR69(nil, map[string]any{"indices": []any{"bad..idx"}, "body": map[string]any{}}, map[string]any{}); err == nil {
		t.Fatalf("expected error for invalid watcher array index")
	}

	// executeWatcherHTTPR69 non-JSON response (hot_threads returns text/plain)
	if _, _, err := s.executeWatcherHTTPR69(nil, map[string]any{"request": map[string]any{"method": "GET", "path": "/_nodes/hot_threads"}}, map[string]any{}); err != nil {
		t.Fatalf("unexpected error executing watcher http hot_threads: %v", err)
	}

	// Chain depth & step limits on input and transform
	if _, _, err := s.executeWatcherInputWithDepthR70(nil, map[string]any{}, nil, map[string]any{}, maxWatcherChainDepthR70+1); err == nil {
		t.Fatalf("expected input depth limit error")
	}
	tooManyInputs := make([]any, maxWatcherChainStepsR70+1)
	for i := range tooManyInputs {
		tooManyInputs[i] = map[string]any{"s": map[string]any{"simple": map[string]any{}}}
	}
	if _, _, err := s.executeWatcherInputWithDepthR70(nil, map[string]any{"chain": map[string]any{"inputs": tooManyInputs}}, nil, map[string]any{}, 0); err == nil {
		t.Fatalf("expected input chain steps error")
	}
	bigStep := make(map[string]any, maxWatcherChainStepsR70+1)
	for i := 0; i <= maxWatcherChainStepsR70; i++ {
		bigStep["k"+string(rune('a'+(i%26)))+string(rune('0'+(i/26)))] = map[string]any{"simple": map[string]any{}}
	}
	if _, _, err := s.executeWatcherInputWithDepthR70(nil, map[string]any{"chain": map[string]any{"inputs": []any{bigStep}}}, nil, map[string]any{}, 0); err == nil {
		t.Fatalf("expected input chain map step count error")
	}

	if _, _, err := s.executeWatcherTransformWithDepthR70(nil, map[string]any{}, map[string]any{}, maxWatcherChainDepthR70+1); err == nil {
		t.Fatalf("expected transform depth limit error")
	}
	tooManyTr := make([]any, maxWatcherChainStepsR70+1)
	if _, _, err := s.executeWatcherTransformWithDepthR70(nil, map[string]any{"chain": tooManyTr}, map[string]any{}, 0); err == nil {
		t.Fatalf("expected transform chain steps error")
	}

	// Stored script with params merged when inline params is nil
	s.mu.Lock()
	if s.scripts == nil {
		s.scripts = make(map[string]map[string]any)
	}
	s.scripts["r82_watch_tmpl"] = map[string]any{
		"lang":   "mustache",
		"source": "hello {{who}}",
		"params": map[string]any{"who": "world"},
	}
	s.mu.Unlock()
	txt, err := s.evalOrRenderWatcherTextR69(map[string]any{"id": "r82_watch_tmpl"}, map[string]any{})
	if err != nil || txt != "hello world" {
		t.Fatalf("expected 'hello world', got %q err=%v", txt, err)
	}

	// executeWatcherWatchR69 with watch lacking __raw_watch and nil status.actions
	s.mu.Lock()
	s.watches["r82_w1"] = map[string]any{
		"watch": map[string]any{
			"input":     map[string]any{"simple": map[string]any{"k": "v"}},
			"condition": map[string]any{"always": map[string]any{}},
			"transform": map[string]any{"script": map[string]any{"source": "return ['out': 1]"}},
			"actions": map[string]any{
				"log1": map[string]any{"logging": map[string]any{"text": "hi"}},
			},
		},
		"status": map[string]any{},
	}
	s.watches["r82_w2"] = map[string]any{
		"watch": map[string]any{
			"input":     map[string]any{"simple": map[string]any{"k": "v"}},
			"condition": map[string]any{"never": map[string]any{}},
			"actions": map[string]any{
				"log2": map[string]any{"logging": map[string]any{"text": "hi"}},
			},
		},
		"status": map[string]any{
			"actions": map[string]any{
				"log2": map[string]any{},
			},
		},
	}
	s.mu.Unlock()

	recW1 := httptest.NewRecorder()
	s.executeWatcherWatchR69(recW1, r82tbReq(http.MethodPost, "/_watcher/watch/r82_w1/_execute", "", nil, nil), "r82_w1", "2026-01-01T00:00:00Z")
	if recW1.Code != http.StatusOK {
		t.Fatalf("expected 200 executing r82_w1, got %d %s", recW1.Code, recW1.Body.String())
	}
	recW2 := httptest.NewRecorder()
	s.executeWatcherWatchR69(recW2, r82tbReq(http.MethodPost, "/_watcher/watch/r82_w2/_execute", "", nil, nil), "r82_w2", "2026-01-01T00:00:00Z")
	if recW2.Code != http.StatusOK {
		t.Fatalf("expected 200 executing r82_w2, got %d %s", recW2.Code, recW2.Body.String())
	}
}

// ============================================================================
// 4. round72_esql_sql_pushdown.go
// ============================================================================

func TestRound82TopupB_ESQLPushdownHelpers(t *testing.T) {
	t.Parallel()
	s, _ := r82tbNewServer(t, true)

	if combineESQueryANDR72(nil, false) != nil {
		t.Fatalf("expected nil when no clauses and no matchAllFallback")
	}
	if f, ok := resolvePushdownStringFieldR72("x.keyword", map[string]string{"a": "long"}); !ok || f != "x.keyword" {
		t.Fatalf("expected x.keyword accepted, got %q %v", f, ok)
	}
	if _, ok := resolvePushdownRangeFieldR72("", 1, nil); ok {
		t.Fatalf("expected empty col rejected")
	}
	if _, ok := resolvePushdownRangeFieldR72("msg", 1, map[string]string{"msg": "text"}); ok {
		t.Fatalf("expected bare text col rejected for range")
	}

	_ = convertLikeToLuceneWildcardR72(`\* \? \\ abc\`, true)
	_ = convertLikeToLuceneWildcardR72(`\* \? \\ abc\`, false)
	_ = convertKQLToLuceneQueryR72(`"" "a\"b" foo>=1`)

	// Depth limit guards
	deepP := &esqlPushdownParserR72{depth: maxESQLWhereParserDepthR73, toks: tokenizeESQLExpr("1")}
	if _, ok := deepP.parseScalarLiteral(); ok {
		t.Fatalf("expected parseScalarLiteral depth failure")
	}
	if _, ok := deepP.parseAnd(); ok {
		t.Fatalf("expected parseAnd depth failure")
	}
	if _, ok := deepP.parsePredicate(); ok {
		t.Fatalf("expected parsePredicate depth failure")
	}

	// parseSimpleIdentOrLit + parseOr + parseAnd + parsePredicate + parseFullTextCall
	sum := esqlIndexFieldSummaryRound63{
		cols:        []string{"a", "b", "n", "ts"},
		colTypes:    map[string]string{"a": "keyword", "b": "text", "n": "long", "ts": "datetime"},
		hasMappings: true,
	}
	for _, expr := range []string{
		"a + 1 == 2",
		"foo(1) == 2",
		"a == \"x\" OR )",
		"a == \"x\" && b == \"y\"",
		"a LIKE +",
		"a RLIKE +",
		"(a) LIKE +",
		"(a) RLIKE +",
		"1 == unmapped_col",
		"MATCH(a, +)",
	} {
		p := &esqlPushdownParserR72{toks: tokenizeESQLExpr(expr), summary: sum}
		_, _ = p.parseWhereExpr()
	}

	if _, ok := buildInDSLPredicateR72("unknown", []any{"x"}, false, map[string]string{"a": "keyword"}); ok {
		t.Fatalf("expected unmapped string IN rejected")
	}
	if _, ok := buildInDSLPredicateR72("msg", []any{1}, false, map[string]string{"msg": "text"}); ok {
		t.Fatalf("expected text numeric IN rejected")
	}
	if _, ok := buildRegexDSLPredicateR77("a", `foo\S`, false, map[string]string{"a": "keyword"}); ok {
		t.Fatalf("expected \\S regex rejected")
	}
	if _, ok := buildRegexDSLPredicateR77("a", `\bfoo`, false, map[string]string{"a": "keyword"}); ok {
		t.Fatalf("expected \\b regex rejected")
	}
	if _, ok := buildComparisonDSLPredicateR72("msg", "<", 1, map[string]string{"msg": "text"}); ok {
		t.Fatalf("expected text range rejected")
	}
	if _, ok := buildComparisonDSLPredicateR72("a", "~=", 1, map[string]string{"a": "keyword"}); ok {
		t.Fatalf("expected unknown op rejected")
	}

	// buildESQLSearchPushdownR72 branches
	_ = buildESQLSearchPushdownR72([]string{"SORT , a"}, map[string]any{}, 0, sum, nil)
	_ = buildESQLSearchPushdownR72([]string{"LIMIT 5", "KEEP a"}, map[string]any{}, 0, sum, nil)
	_ = buildESQLSearchPushdownR72([]string{"LIMIT 5", "DROP a"}, map[string]any{}, 0, sum, nil)
	_ = buildESQLSearchPushdownR72([]string{"LIMIT -1"}, map[string]any{}, 0, sum, nil)

	// buildESQLSortPushdownR72 branches
	if _, ok := buildESQLSortPushdownR72("", sum); ok {
		t.Fatalf("expected empty sort rejected")
	}
	if _, ok := buildESQLSortPushdownR72("unmapped_col", sum); ok {
		t.Fatalf("expected unmapped sort rejected")
	}
	_, _ = buildESQLSortPushdownR72("ts ASC", sum)

	// resolveAggTermOrMetricFieldR73
	if f, ft, ok := resolveAggTermOrMetricFieldR73("_id", nil, true); !ok || f != "_id" || ft != "keyword" {
		t.Fatalf("expected _id keyword, got %q %q %v", f, ft, ok)
	}
	if _, _, ok := resolveAggTermOrMetricFieldR73("b", sum.colTypes, true); ok {
		t.Fatalf("expected text rejected for group agg")
	}
	if k, v, ok := parseBucketDateIntervalR74("month"); !ok || k != "calendar_interval" || v != "month" {
		t.Fatalf("expected calendar_interval month, got %q %v %v", k, v, ok)
	}
	if _, _, ok := buildCompositeGroupSourceFromSpecR74("g0", "BUCKET", "b", "10", sum.colTypes); ok {
		t.Fatalf("expected text rejected for bucket group source")
	}
	if _, ok := buildSQLGroupSourceEntryR74("g0", &sqlFuncExpr{name: "BUCKET", args: []sqlExpr{&sqlLitExpr{val: "x"}, &sqlLitExpr{val: 10}}}, sum.colTypes); ok {
		t.Fatalf("expected literal col rejected in buildSQLGroupSourceEntryR74")
	}
	if _, _, _, ok := parseBucketOrDateTruncCallStrR74("BUCKET(a)"); ok {
		t.Fatalf("expected 1-arg BUCKET rejected")
	}
	if _, _, _, ok := parseBucketOrDateTruncCallStrR74("BUCKET(a+b, 10)"); ok {
		t.Fatalf("expected expr col BUCKET rejected")
	}
	if hasESQLBoolKeywordAtR81("aANDb", 1, "AND") || hasESQLBoolKeywordAtR81("ANDb", 0, "AND") {
		t.Fatalf("expected embedded AND not treated as keyword")
	}

	// resolveSQLTopNGroupOrderR80
	if key, _, ok := resolveSQLTopNGroupOrderR80(
		sqlOrderItem{expr: &sqlColExpr{name: "a"}, desc: true},
		"g_other", "g_key",
		[]sqlSelectItem{{alias: "a", expr: &sqlColExpr{name: "g_other"}}},
		nil,
	); !ok || key != "_key" {
		t.Fatalf("expected _key, got %q %v", key, ok)
	}
	if key, _, ok := resolveSQLTopNGroupOrderR80(
		sqlOrderItem{expr: &sqlColExpr{name: "cnt"}, desc: true},
		"a", "a",
		nil,
		[]pushdownAggMetricSpecR73{{fn: "COUNT_STAR", outCol: "cnt"}},
	); !ok || key != "_count" {
		t.Fatalf("expected _count, got %q %v", key, ok)
	}

	// extractMetricValueFromESAggsR73
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{}}, 1, 0, pushdownAggMetricSpecR73{fn: "PERCENTILE", percentilePct: 95}); got != nil {
		t.Fatalf("expected nil for missing percentile values, got %#v", got)
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{}}, 1, 0, pushdownAggMetricSpecR73{fn: "SUM"}); got != nil {
		t.Fatalf("expected nil for missing SUM value, got %#v", got)
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"value": float64(4.5)}}, 1, 0, pushdownAggMetricSpecR73{fn: "AVG"}); got != float64(4.5) {
		t.Fatalf("expected 4.5 for AVG, got %#v", got)
	}

	// materializeESQLStatsPushdownRowsR73 nil bucket and null sentinel
	rows, _, _ := materializeESQLStatsPushdownRowsR73(
		esqlStatsPushdownPlanR73{
			ok:            true,
			usesTopNTerms: true,
			groupCols:     []string{"a"},
			groupTypes:    map[string]string{"a": "keyword"},
		},
		map[string]any{
			"aggregations": map[string]any{
				"_grp": map[string]any{
					"buckets": []any{
						nil,
						map[string]any{"key": esqlTopNNullSentinelR78, "doc_count": int64(2)},
					},
				},
			},
		},
		sum,
	)
	if len(rows) != 1 || rows[0]["a"] != nil {
		t.Fatalf("expected 1 row with nil sentinel key, got %#v", rows)
	}

	// extractSQLAggFuncCallR73
	if _, ok := extractSQLAggFuncCallR73(&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlLitExpr{val: 1}, &sqlLitExpr{val: 50}}}, nil, sum.colTypes); ok {
		t.Fatalf("expected non-col PERCENTILE rejected")
	}
	if _, ok := extractSQLAggFuncCallR73(&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlColExpr{name: "b"}, &sqlLitExpr{val: 50}}}, nil, sum.colTypes); ok {
		t.Fatalf("expected non-numeric PERCENTILE rejected")
	}
	if _, ok := extractSQLAggFuncCallR73(&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "unknown"}}}, nil, sum.colTypes); ok {
		t.Fatalf("expected unknown SUM rejected")
	}
	if _, ok := extractSQLAggFuncCallR73(&sqlFuncExpr{name: "COUNT", args: []sqlExpr{&sqlColExpr{name: "mappedOnly"}}}, map[string]string{"mappedOnly": "keyword"}, nil); ok {
		t.Fatalf("expected COUNT with !okF rejected")
	}

	// sqlExprReferencesOnlyPushedR73 unknown expr type
	var mSlice []pushdownAggMetricSpecR73
	if sqlExprReferencesOnlyPushedR73(&sqlStarExpr{}, nil, nil, nil, &mSlice, map[string]bool{}) {
		t.Fatalf("expected star expr rejected")
	}

	// buildSQLGroupedPushdownR73 branches
	mapped := map[string]string{"a": "keyword", "n": "long"}
	_ = buildSQLGroupedPushdownR73(&sqlSelectStmt{items: []sqlSelectItem{{star: true}}, groupBy: []sqlExpr{&sqlColExpr{name: "a"}}}, map[string]any{}, mapped, mapped)
	_ = buildSQLGroupedPushdownR73(&sqlSelectStmt{items: []sqlSelectItem{{expr: &sqlColExpr{name: "a"}}}, groupBy: []sqlExpr{&sqlColExpr{name: "a"}}, having: &sqlStarExpr{}}, map[string]any{}, mapped, mapped)
	_ = buildSQLGroupedPushdownR73(&sqlSelectStmt{
		top:     5,
		limit:   10,
		items:   []sqlSelectItem{{expr: &sqlColExpr{name: "a"}}, {expr: &sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "n"}}}}},
		where:   &sqlBinaryExpr{op: "AND", left: &sqlIsNullExpr{sub: &sqlColExpr{name: "a"}, negate: true}, right: &sqlIsNullExpr{sub: &sqlColExpr{name: "n"}, negate: true}},
		groupBy: []sqlExpr{&sqlColExpr{name: "a"}},
		orderBy: []sqlOrderItem{{expr: &sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "n"}}}, desc: true}},
	}, map[string]any{}, mapped, mapped)

	// bindSQLPushedMetricsWithRepR74 unmatched col
	if got := bindSQLPushedMetricsWithRepR74(&sqlColExpr{name: "missing"}, nil, nil); got == nil {
		t.Fatalf("expected original col expr returned")
	}
	if materializeSQLGroupedBucketsR73(nil, nil) != nil {
		t.Fatalf("expected nil for nil inputs")
	}

	// splitESQLFromMetadataClauseR73 edge cases
	_, _ = splitESQLFromMetadataClauseR73("idxMETADATA _id")
	_, _ = splitESQLFromMetadataClauseR73("idx METADATA_id")
	_, _ = splitESQLFromMetadataClauseR73("   ")

	// translateSQLExprToESDSLDepthR74 IN non-literal
	if _, ok := translateSQLExprToESDSLDepthR74(&sqlInExpr{left: &sqlColExpr{name: "a"}, list: []sqlExpr{&sqlColExpr{name: "b"}}}, mapped, 0); ok {
		t.Fatalf("expected non-literal IN rejected")
	}
	// negateSQLExpr3VLR79 with non-negatable expr
	_, _ = negateSQLExpr3VLR79(&sqlUnaryExpr{op: "NOT", sub: &sqlStarExpr{}}, mapped, 0)

	// executeESQLDescribeR73 with an index having un-listed col in colTypes
	if code, _, raw := r82tbDo(s, http.MethodPut, "/r82_esql_desc", `{"mappings":{"properties":{"a":{"type":"keyword"},"n":{"type":"long"}}}}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create r82_esql_desc failed: %d %s", code, raw)
	}
	descRows, _, _ := executeESQLDescribeR73(s, r82tbReq(http.MethodPost, "/_query", "", nil, nil), "r82_esql_desc")
	if len(descRows) == 0 {
		t.Fatalf("expected describe rows")
	}
}

// ============================================================================
// 5. round57_sql_engine.go
// ============================================================================

func TestRound82TopupB_SQLEngine(t *testing.T) {
	t.Parallel()
	s, _ := r82tbNewServer(t, true)

	// Tokenizer edge cases
	if _, err := tokenizeRound57SQL("SELECT 1;"); err != nil {
		t.Fatalf("expected trailing semicolon accepted, got %v", err)
	}
	if _, err := tokenizeRound57SQL(`SELECT "a""b" FROM t`); err != nil {
		t.Fatalf("expected escaped double-quoted ident accepted, got %v", err)
	}
	if _, err := tokenizeRound57SQL(`SELECT "unclosed`); err == nil {
		t.Fatalf("expected unclosed quoted ident error")
	}
	if _, err := tokenizeRound57SQL(`SELECT a ! b`); err == nil {
		t.Fatalf("expected unexpected '!' error")
	}

	// substituteSQLParams uint64 overflow of int64
	if out, err := substituteSQLParams("SELECT ?", []any{json.Number("18446744073709551615")}); err != nil || !strings.Contains(out, "18446744073709551615") {
		t.Fatalf("expected uint64 substitution, got %q err=%v", out, err)
	}

	// sqlLikeExpr label with isRegex
	lbl := (&sqlLikeExpr{left: &sqlColExpr{name: "a"}, pattern: &sqlLitExpr{val: "x"}, isRegex: true}).sqlExprLabel()
	if !strings.Contains(lbl, "RLIKE") {
		t.Fatalf("expected RLIKE label, got %q", lbl)
	}

	// Parser error branches
	for _, badSQL := range []string{
		"SELECT TOP -1 a FROM t",
		"SELECT a FROM t LIMIT -1",
		"SELECT a FROM t OFFSET -1",
		"SELECT a FROM t FETCH FIRST -1 ROWS ONLY",
		"SELECT a FROM t WHERE x = 1 OR )",
		"SELECT a FROM t WHERE x = 1 AND )",
	} {
		toks, err := tokenizeRound57SQL(badSQL)
		if err != nil {
			continue
		}
		p := &sqlParser{toks: toks}
		if _, err := p.parseSelect(); err == nil {
			t.Errorf("expected parse error for %q", badSQL)
		}
	}

	// sqlExprHasAggregate on CASE
	aggFn := &sqlFuncExpr{name: "COUNT", starArg: true}
	if !sqlExprHasAggregate(&sqlCaseExpr{subject: aggFn}) {
		t.Fatalf("expected CASE subject aggregate detected")
	}
	if !sqlExprHasAggregate(&sqlCaseExpr{whens: []sqlCaseWhen{{cond: &sqlLitExpr{val: true}, result: aggFn}}}) {
		t.Fatalf("expected CASE when result aggregate detected")
	}

	// 3VL AND / OR returning nil / false
	if v := evalSQLExprOnRowDepthR74(&sqlBinaryExpr{op: "AND", left: &sqlLitExpr{val: nil}, right: &sqlLitExpr{val: true}}, nil, nil, 0); v != nil {
		t.Fatalf("expected NULL AND TRUE == nil, got %#v", v)
	}
	if v := evalSQLExprOnRowDepthR74(&sqlBinaryExpr{op: "OR", left: &sqlLitExpr{val: false}, right: &sqlLitExpr{val: false}}, nil, nil, 0); v != false {
		t.Fatalf("expected FALSE OR FALSE == false, got %#v", v)
	}
	if v := evalSQLExprOnRowDepthR74(&sqlBinaryExpr{op: "OR", left: &sqlLitExpr{val: false}, right: &sqlLitExpr{val: nil}}, nil, nil, 0); v != nil {
		t.Fatalf("expected FALSE OR NULL == nil, got %#v", v)
	}

	// evalSQLScalarFunc
	if evalSQLScalarFunc("FLOOR", []any{"abc"}) != nil {
		t.Fatalf("expected nil for FLOOR('abc')")
	}
	if evalSQLScalarFunc("CEIL", []any{"abc"}) != nil {
		t.Fatalf("expected nil for CEIL('abc')")
	}
	_ = evalSQLScalarFunc("BUCKET", []any{15, 10})
	_ = evalSQLScalarFunc("STARTS_WITH", []any{"abc", "a"})

	// normalizeBucketDateUnitR74
	if got := normalizeBucketDateUnitR74("2 quarters"); got != "2q" {
		t.Fatalf("expected 2q, got %q", got)
	}
	if got := normalizeBucketDateUnitR74("3 months"); got != "3month" {
		t.Fatalf("expected 3month, got %q", got)
	}

	// sqlValuesEqual slice mismatch
	if sqlValuesEqual([]any{1}, []any{2}) {
		t.Fatalf("expected slices unequal")
	}

	// matchSQLLikeWithCaseR75 escape char
	if !matchSQLLikeWithCaseR75("a%b", `a\%b`, false) {
		t.Fatalf("expected escaped percent match")
	}

	// evalSQLCastValueR75
	if got := evalSQLCastValueR75("42", "INT"); got != int64(42) {
		t.Fatalf("expected 42, got %#v", got)
	}
	if got := evalSQLCastValueR75("3.9", "INT"); got != int64(3) {
		t.Fatalf("expected 3, got %#v", got)
	}
	if got := evalSQLCastValueR75("3.14", "DOUBLE"); got != float64(3.14) {
		t.Fatalf("expected 3.14, got %#v", got)
	}

	// evalSQLQueryStringOnRowR75 empty AND term
	_ = evalSQLQueryStringOnRowR75("a:1 AND ", map[string]any{"a": 1})

	// translateSQLWhereToDSL
	if m := translateSQLWhereToDSL(nil); m["match_all"] == nil {
		t.Fatalf("expected match_all for nil expr")
	}
	_ = translateSQLWhereToDSL(&sqlBinaryExpr{op: ">", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: 1}})
	_ = translateSQLWhereToDSL(&sqlBinaryExpr{op: ">=", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: 1}})
	_ = translateSQLWhereToDSL(&sqlLikeExpr{left: &sqlColExpr{name: "a"}, pattern: &sqlLitExpr{val: "x.*"}, isRegex: true})
	_ = translateSQLWhereToDSL(&sqlFuncExpr{name: "MATCH", args: []sqlExpr{&sqlLitExpr{val: "hello"}}})
	_ = translateSQLWhereToDSL(&sqlFuncExpr{name: "MATCH", args: []sqlExpr{&sqlLitExpr{val: "body"}, &sqlLitExpr{val: "hello"}}})

	// HTTP /_sql/translate and /_sql branches
	if code, _, raw := r82tbDo(s, http.MethodPut, "/r82_sql", `{"mappings":{"properties":{"a":{"type":"keyword"},"n":{"type":"long"}}}}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create r82_sql failed: %d %s", code, raw)
	}
	_, _, _ = r82tbDo(s, http.MethodPost, "/r82_sql/_doc/1?refresh=true", `{"a":"x","n":10}`, nil, nil)
	_, _, _ = r82tbDo(s, http.MethodPost, "/r82_sql/_doc/2?refresh=true", `{"a":"y","n":20}`, nil, nil)

	if code, _, _ := r82tbDo(s, http.MethodPost, "/_sql/translate", `{"query":"SELECT a ! b FROM r82_sql"}`, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for lex error in translate, got %d", code)
	}
	_, _, _ = r82tbDo(s, http.MethodPost, "/_sql/translate", `{"query":"SELECT a FROM r82_missing_sql"}`, nil, nil)
	_, _, _ = r82tbDo(s, http.MethodPost, "/_sql/translate", `{"query":"SELECT COUNT(*) FROM r82_sql"}`, nil, nil)
	_, _, _ = r82tbDo(s, http.MethodPost, "/_sql/translate", `{"query":"SELECT HISTOGRAM(n, 10) AS h, COUNT(*) FROM r82_sql GROUP BY HISTOGRAM(n, 10)"}`, nil, nil)

	// Force s.sqlAsyncSearches = nil before async SQL query.
	s.mu.Lock()
	s.sqlAsyncSearches = nil
	s.mu.Unlock()
	if code, _, raw := r82tbDo(s, http.MethodPost, "/_sql", `{"query":"SELECT a FROM r82_sql ORDER BY n ASC OFFSET 1","fetch_size":1}`, nil, nil); code != http.StatusOK {
		t.Fatalf("sql query failed: %d %s", code, raw)
	}

	// Unauthenticated direct handleSQLQueryRound57 when server auth is enabled.
	sAuth, _ := r82tbNewServer(t, true)
	sAuth.SetAuth("admin", "secret", "")
	_, _, _ = r82tbDo(sAuth, http.MethodPut, "/r82_sql_auth", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret")),
	}, nil)
	recUnauth := httptest.NewRecorder()
	sAuth.handleSQLQueryRound57(recUnauth, r82tbReq(http.MethodPost, "/_sql", "", nil, nil), map[string]any{"query": "SELECT a FROM r82_sql_auth"})
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated SQL query, got %d %s", recUnauth.Code, recUnauth.Body.String())
	}
}

// ============================================================================
// 6. round59_features.go
// ============================================================================

func TestRound82TopupB_FeaturesHelpers(t *testing.T) {
	t.Parallel()
	s, _ := r82tbNewServer(t, true)
	ctx := context.Background()

	// indexExistsInCatalogLocked / indexExistsRound59 / ensureConcreteIndexExists
	s.mu.Lock()
	s.dataStreams["r82_f_ds"] = map[string]any{"name": "r82_f_ds"}
	if s.indexExistsInCatalogLocked("") {
		s.mu.Unlock()
		t.Fatalf("expected empty index not in catalog")
	}
	if !s.indexExistsInCatalogLocked("r82_f_ds") {
		s.mu.Unlock()
		t.Fatalf("expected data stream in catalog")
	}
	s.mu.Unlock()
	if s.indexExistsRound59(ctx, "") {
		t.Fatalf("expected empty indexExistsRound59 false")
	}
	recExist := httptest.NewRecorder()
	if s.ensureConcreteIndexExists(recExist, r82tbReq(http.MethodGet, "/", "", nil, nil), "", "r82_nope") {
		t.Fatalf("expected ensureConcreteIndexExists false for missing index")
	}

	// validateAndParseUpdateDocRound59
	var upd painless.UpdateRequest
	if _, ok := validateAndParseUpdateDocRound59(httptest.NewRecorder(), r82tbReq(http.MethodPost, "/i/_update/1", "", nil, nil), []byte("{bad"), &upd); ok {
		t.Fatalf("expected invalid json rejected")
	}
	if _, ok := validateAndParseUpdateDocRound59(httptest.NewRecorder(), r82tbReq(http.MethodPost, "/i/_update/1?doc_as_upsert=true&scripted_upsert=true", "", nil, nil), []byte(`{"doc":{"a":1}}`), &upd); !ok || !upd.DocAsUpsert || !upd.ScriptedUpsert {
		t.Fatalf("expected query bool flags applied, ok=%v upd=%+v", ok, upd)
	}

	// withDefaultExpandWildcardsRound59 nil guard
	if withDefaultExpandWildcardsRound59(nil, "open") != nil {
		t.Fatalf("expected nil returned for nil request")
	}

	// ensureNoExplicitClosedTargetRound59 HEAD on closed index
	s.mu.Lock()
	s.closedIndices["r82_closed"] = true
	s.indices["r82_closed"] = &schema.IndexSchema{IndexName: "r82_closed", DorisDB: "testdb", DorisTable: "es_r82_closed"}
	s.indexCustomSettings = nil
	s.mu.Unlock()
	recClosed := httptest.NewRecorder()
	if s.ensureNoExplicitClosedTargetRound59(recClosed, r82tbReq(http.MethodHead, "/r82_closed", "", nil, nil), "r82_closed") {
		t.Fatalf("expected closed target false")
	}
	if recClosed.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for HEAD closed index, got %d", recClosed.Code)
	}

	// Creation date helpers
	s.mu.Lock()
	s.ensureIndexCreationDateLocked("")
	s.setFreshIndexCreationDateLocked("")
	s.setFreshIndexCreationDateLocked("r82_fresh")
	s.mu.Unlock()

	// parseESDurationMillisRound59 overflow
	if _, err := parseESDurationMillisRound59("999999999999999999d"); err == nil {
		t.Fatalf("expected duration overflow error")
	}

	// evaluateRolloverConditionsRound59 errors & future creation_date clamp
	if _, _, err := s.evaluateRolloverConditionsRound59(ctx, "r82_fresh", map[string]any{"max_age": 123}); err == nil {
		t.Fatalf("expected max_age non-string error")
	}
	if _, _, err := s.evaluateRolloverConditionsRound59(ctx, "r82_fresh", map[string]any{"max_size": 123}); err == nil {
		t.Fatalf("expected max_size non-string error")
	}
	s.mu.Lock()
	s.indexCustomSettings["r82_future"] = map[string]any{"creation_date": "9999999999999"}
	s.mu.Unlock()
	_, _, _ = s.evaluateRolloverConditionsRound59(ctx, "r82_future", map[string]any{"max_age": "1d"})

	// validateIndexCreateOrResizeSettingsRound59
	if _, _, err := s.validateIndexCreateOrResizeSettingsRound59(map[string]any{"index.final_pipeline": "missing_pipe"}); err == nil {
		t.Fatalf("expected missing final_pipeline error")
	}
	if _, _, err := s.validateIndexCreateOrResizeSettingsRound59(map[string]any{"number_of_replicas": -1}); err == nil {
		t.Fatalf("expected negative replicas error")
	}
	if err := validateResizeShardFactorRound59("/src/_clone/tgt", 2, 1, true); err == nil {
		t.Fatalf("expected clone shard mismatch error")
	}

	// copyAndOverlayResizeIndexSettingsLocked nil indexCustomSettings + blocks.write: nil
	s.mu.Lock()
	s.indexCustomSettings = nil
	s.copyAndOverlayResizeIndexSettingsLocked("r82_src_none", "r82_tgt_none", map[string]any{"index": map[string]any{"blocks.write": nil}})
	s.mu.Unlock()

	// Geo helpers
	box := makeBoxPolygonRound59(10, 20, 0, 5)
	if box.minLon != 0 || box.minLat != 5 {
		t.Fatalf("expected swapped box bounds, got %+v", box)
	}
	if _, ok := parseRingCoordsRound59([]any{"bad"}); ok {
		t.Fatalf("expected bad ring rejected")
	}
	if _, ok := parseEnrichGeoShapeRound59("   "); ok {
		t.Fatalf("expected empty string shape rejected")
	}
	if pointInShapeRound59(50, 50, box) {
		t.Fatalf("expected point outside box")
	}
	if !segmentsIntersectRound59(0, 0, 1, 0, 1, -1, 1, 1) {
		t.Fatalf("expected endpoint bx,by on segment cd")
	}
	inner := makeBoxPolygonRound59(2, 7, 5, 10)
	far := makeBoxPolygonRound59(50, 50, 60, 60)
	if !geoShapesIntersectRound59(inner, box) {
		t.Fatalf("expected inner polygon intersects outer box")
	}
	if geoShapesIntersectRound59(box, far) {
		t.Fatalf("expected disjoint boxes not intersecting")
	}
	// Concave polygon test for edge midpoint outside b
	uShape := enrichGeoShapeRound59{
		polygons: [][][2]float64{{{0, 0}, {10, 0}, {10, 10}, {7, 10}, {7, 3}, {3, 3}, {3, 10}, {0, 10}}},
		minLon:   0, maxLon: 10, minLat: 0, maxLat: 10,
	}
	topBridge := makeBoxPolygonRound59(0, 0, 10, 10)
	if geoShapeWithinRound59(topBridge, uShape) {
		t.Fatalf("expected bridge midpoint outside U-shape")
	}
	if enrichDocMatchesGeoValueRound59(map[string]any{}, "loc", map[string]any{"type": "Point", "coordinates": []any{0, 0}}, "intersects") {
		t.Fatalf("expected missing field false")
	}
	if enrichDocMatchesGeoValueRound59(map[string]any{"loc": "not-a-shape"}, "loc", map[string]any{"type": "Point", "coordinates": []any{0, 0}}, "") {
		t.Fatalf("expected invalid doc shape false")
	}
	if enrichDocMatchesGeoValueRound59(
		map[string]any{"loc": map[string]any{"type": "Point", "coordinates": []any{1, 1}}},
		"loc",
		map[string]any{"type": "Point", "coordinates": []any{1, 1}},
		"bogus_rel",
	) {
		t.Fatalf("expected unknown relation false")
	}
	if docs, ok := extractEnrichSnapshotDocsRound59(nil); docs != nil || ok {
		t.Fatalf("expected nil,false for nil policy")
	}

	// Restore target validation and closed target reset sharing alias
	if _, stCode, _, _ := s.preValidateAndResolveRestoreTargetsRound59(ctx, "repo", "snap", []string{"BAD/NAME"}, nil, ""); stCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid restore target name, got %d", stCode)
	}
	s.mu.Lock()
	s.aliases["r82_shared_alias"] = []string{"r82_closed", "r82_other_alive"}
	s.aliasMeta["r82_shared_alias"] = map[string]AliasMetadata{"r82_closed": {}, "r82_other_alive": {}}
	s.mu.Unlock()
	s.dropAndResetClosedTargetIndexForRestoreRound59(ctx, "r82_closed")

	// restoreSnapshotExtraGlobalStateRound59 nil and map init paths
	s.restoreSnapshotExtraGlobalStateRound59(ctx, nil)
	s.mu.Lock()
	s.templates = nil
	s.legacyTemplates = nil
	s.clusterPersistentSettings = nil
	s.mu.Unlock()
	s.restoreSnapshotExtraGlobalStateRound59(ctx, map[string]any{
		"__composable_templates": map[string]esast.IndexTemplateRequest{},
		"__legacy_templates":     map[string]esast.IndexTemplateRequest{},
		"__cluster_persistent_settings": map[string]any{
			"indices": map[string]any{"breaker": map[string]any{}},
		},
	})
	s.mu.Lock()
	s.templates = nil
	s.legacyTemplates = nil
	s.mu.Unlock()
	s.restoreSnapshotExtraGlobalStateRound59(ctx, map[string]any{
		"__composable_templates": map[string]any{},
		"__legacy_templates":     map[string]any{},
	})

	// stripStaticOnlyClusterSettingsValueR66 & mergeRestoredClusterPersistentSettingsR66
	if _, keep := stripStaticOnlyClusterSettingsValueR66("a", map[string]any{}); !keep {
		t.Fatalf("expected empty map kept")
	}
	if _, keep := stripStaticOnlyClusterSettingsValueR66("x", map[string]any{"custom": "val"}); !keep {
		t.Fatalf("expected non-static nested map kept")
	}
	mergeRestoredClusterPersistentSettingsR66(nil, nil)

	// prependedBodyReadCloserRound59 Close with closer and nil closer
	cl := &r82tbCloser{}
	p1 := &prependedBodyReadCloserRound59{Reader: strings.NewReader("a"), closer: cl}
	_ = p1.Close()
	if !cl.closed {
		t.Fatalf("expected underlying closer closed")
	}
	p2 := &prependedBodyReadCloserRound59{Reader: strings.NewReader("b")}
	if err := p2.Close(); err != nil {
		t.Fatalf("expected nil Close error, got %v", err)
	}

	// validateRequestContentTypeRound59 with bad CT and http.NoBody
	noBodyReq := httptest.NewRequest(http.MethodPost, "/_search", http.NoBody)
	noBodyReq.Header.Set("Content-Type", "application/xml")
	if !validateRequestContentTypeRound59(httptest.NewRecorder(), noBodyReq) {
		t.Fatalf("expected NoBody allowed even with bad Content-Type")
	}

	// Ingest set & media type validators
	if err := validateIngestSetSpecRound59(map[string]any{"copy_from": 123}); err == nil {
		t.Fatalf("expected non-string copy_from error")
	}
	if err := validateIngestSetSpecRound59(map[string]any{}); err == nil {
		t.Fatalf("expected missing value/copy_from error")
	}
	if err := validateIngestSetSpecRound59(map[string]any{"value": "x", "media_type": 123}); err == nil {
		t.Fatalf("expected non-string media_type error")
	}
	if v, err := decodeIngestSetMediaTypeValueRound59("raw", ""); err != nil || v != "raw" {
		t.Fatalf("expected passthrough for empty media_type")
	}
	if v, err := decodeIngestSetMediaTypeValueRound59(42, "application/json"); err != nil || v != 42 {
		t.Fatalf("expected passthrough for non-string value")
	}
	if _, err := decodeIngestSetMediaTypeValueRound59("%zz", "application/x-www-form-urlencoded"); err == nil {
		t.Fatalf("expected urlencoded parse error")
	}
	if _, err := decodeIngestSetMediaTypeValueRound59("x", "application/xml"); err == nil {
		t.Fatalf("expected unsupported media_type error")
	}
	if got := normalizeJSONNumbersForIngestRound59(json.Number("notanumber")); got != "notanumber" {
		t.Fatalf("expected raw string fallback, got %#v", got)
	}

	// buildEffectiveGrokDefs
	if _, err := buildEffectiveGrokDefs("grok", map[string]any{"ignore_missing": "yes"}); err == nil {
		t.Fatalf("expected non-bool ignore_missing error")
	}
	if _, err := buildEffectiveGrokDefs("grok", map[string]any{"pattern_definitions": "bad"}); err == nil {
		t.Fatalf("expected non-map pattern_definitions error")
	}
	if _, err := buildEffectiveGrokDefs("grok", map[string]any{"pattern_definitions": map[string]any{"P": 123}}); err == nil {
		t.Fatalf("expected non-string pattern_definitions entry error")
	}

	// Locale and date format validators
	if _, err := validateAndExtractIngestLocaleLangRound59("en-US-x-a-b"); err == nil {
		t.Fatalf("expected >4 subtags error")
	}
	if _, err := validateAndExtractIngestLocaleLangRound59("en-123456789"); err == nil {
		t.Fatalf("expected long subtag error")
	}
	if _, err := validateAndExtractIngestLocaleLangRound59("en-U$"); err == nil {
		t.Fatalf("expected punctuation subtag error")
	}
	if err := validateESDateFormatPatternRound59(""); err == nil {
		t.Fatalf("expected empty date format error")
	}
	if err := validateESDateFormatPatternRound59("'unterminated"); err == nil {
		t.Fatalf("expected unterminated quote error")
	}
	if err := validateIngestDateCommonOptionsRound59(map[string]any{"ignore_missing": "no"}, "output_format"); err == nil {
		t.Fatalf("expected non-bool ignore_missing error")
	}
	if err := validateIngestDateCommonOptionsRound59(map[string]any{"locale": ""}, "output_format"); err == nil {
		t.Fatalf("expected empty locale error")
	}
	if err := validateIngestDateCommonOptionsRound59(map[string]any{"output_format": ""}, "output_format"); err == nil {
		t.Fatalf("expected empty output_format error")
	}

	if replaceCaseInsensitiveWordRound59("abc", "", "x") != "abc" {
		t.Fatalf("expected unchanged for empty target")
	}
	if replaceCaseInsensitiveWordRound59("ab", "abcdef", "x") != "ab" {
		t.Fatalf("expected unchanged for shorter input")
	}
	if normalizeLocalizedDateInputToEnglishRound59("foo", "zz") != "foo" {
		t.Fatalf("expected unchanged for unknown locale")
	}
	if localizeFormattedDateOutputRound59("foo", "MMM", "zz", time.Now()) != "foo" {
		t.Fatalf("expected unchanged for unknown locale")
	}
	if got, err := parseStrictIngestBytesElementRound59("sz", json.Number("10kb")); err != nil || got <= 0 {
		t.Fatalf("expected positive byte size for 10kb, got %d err=%v", got, err)
	}
}

func TestRound82TopupB_MPercolateEdgeCases(t *testing.T) {
	t.Parallel()
	s, wb := r82tbNewWrappedServer(t, true)

	if code, _, raw := r82tbDo(s, http.MethodPut, "/r82_perc_docs", `{"mappings":{"properties":{"msg":{"type":"text"},"q":{"type":"percolator"}}}}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create r82_perc_docs failed: %d %s", code, raw)
	}
	if code, _, raw := r82tbDo(s, http.MethodPost, "/r82_perc_docs/_doc/d1?refresh=true", `{"msg":"hello world"}`, nil, nil); code != http.StatusCreated {
		t.Fatalf("index d1 failed: %d %s", code, raw)
	}

	// Set an alias filter on r82_perc_docs that does not match d1.
	s.mu.Lock()
	s.aliases["r82_perc_alias"] = []string{"r82_perc_docs"}
	s.aliasMeta["r82_perc_alias"] = map[string]AliasMetadata{
		"r82_perc_docs": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"msg": {Value: "nomatch"}}}},
	}
	s.mu.Unlock()

	ndjson := strings.Join([]string{
		`{"percolate":{"index":"r82_perc_docs","routing":"shard1"}}`,
		`{"doc":{"msg":"hi"}}`,
		`{"percolate":{"index":"r82_perc_alias","id":"d1"}}`,
		`{}`,
		`{"percolate":{"index":"r82_perc_docs,other","id":"d1"}}`,
		`{}`,
	}, "\n") + "\n"
	rec := httptest.NewRecorder()
	s.handleMPercolate(rec, r82tbReq(http.MethodPost, "/_mpercolate", ndjson, nil, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for _mpercolate, got %d %s", rec.Code, rec.Body.String())
	}

	// Corrupt JSON source returned by backend for doc lookup.
	wb.getDocByIDFn = func(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
		return &HitRow{ID: id, Source: json.RawMessage(`{corrupt`)}, true, nil
	}
	ndjson2 := `{"percolate":{"index":"r82_perc_docs","id":"d1"}}` + "\n" + `{}` + "\n"
	rec2 := httptest.NewRecorder()
	s.handleMPercolate(rec2, r82tbReq(http.MethodPost, "/_mpercolate", ndjson2, nil, nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for corrupt doc _mpercolate, got %d %s", rec2.Code, rec2.Body.String())
	}
	wb.getDocByIDFn = nil
}

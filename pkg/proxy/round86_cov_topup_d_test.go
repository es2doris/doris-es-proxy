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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newRound86CovDServer() (*Server, *MemoryBackend) {
	mem := NewMemoryBackend(false)
	srv := NewServer("es_compat", mem, transpiler.TranspilerOptions{ES8Compat: true})
	return srv, mem
}

func doRound86CovDReq(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doRound86CovDAuthReq(h http.Handler, method, path, body, user, pass string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestRound86CovDR61MappingAliasesScroll covers uncovered branches in
// round61_server_crud_indices.go: mapping validations (TSDB runtime shadowing,
// merged alias validation, synthetic source validation), missing-index alias
// PUT/DELETE, GET _mapping expand_wildcards=none&allow_no_indices=false,
// cleared/expired scroll sessions, ensureWritableIndexSchemaWithDocsErrR61CRUD,
// shredDocumentAndPersistAutoDimsR61CRUD, and applyUpdateDocWithFieldsAPIR61CRUD create op.
func TestRound86CovDR61MappingAliasesScroll(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovDServer()
	h := srv.Handler()
	ctx := context.Background()

	// 1. handleGetMappingsWithTypesR61CRUD: expand_wildcards=none&allow_no_indices=false (1757-1758)
	rec := doRound86CovDReq(h, http.MethodGet, "/r86d_none*/_mapping?expand_wildcards=none&allow_no_indices=false", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expand_wildcards=none&allow_no_indices=false, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. handleIndexAliasByNameR61CRUD: PUT & DELETE on non-existent index (3031-3035, 3071-3075)
	rec = doRound86CovDReq(h, http.MethodPut, "/r86d_missing_idx/_alias/r86d_al", `{}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for PUT alias on missing index, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDReq(h, http.MethodDelete, "/r86d_missing_idx/_alias/r86d_al", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for DELETE alias on missing index, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. handlePutMappingR61CRUD: TSDB runtime shadowing on metric not in routing_path (2143-2148)
	rec = doRound86CovDReq(h, http.MethodPut, "/r86d_ts", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create TSDB index failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDReq(h, http.MethodPut, "/r86d_ts/_mapping", `{"runtime":{"cpu":{"type":"double"}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for TSDB runtime shadowing metric, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. handlePutMappingR61CRUD: mergedPreview alias validation (2152-2156)
	rec = doRound86CovDReq(h, http.MethodPut, "/r86d_almap", `{"mappings":{"properties":{"target":{"type":"keyword"},"a":{"type":"alias","path":"b"}}}}`)
	if rec.Code == http.StatusOK {
		rec = doRound86CovDReq(h, http.MethodPut, "/r86d_almap/_mapping", `{"properties":{"b":{"type":"alias","path":"a"}}}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for merged alias cycle, got %d: %s", rec.Code, rec.Body.String())
		}
	} else {
		// Fall back to pre-validating index with plain keyword and adding alias chaining via merge.
		rec = doRound86CovDReq(h, http.MethodPut, "/r86d_almap2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("create r86d_almap2 failed: %d %s", rec.Code, rec.Body.String())
		}
		srv.mu.Lock()
		if idx := srv.indices["r86d_almap2"]; idx != nil && idx.RawMapping != nil {
			idx.RawMapping.Properties["a"] = esast.FieldProperty{Type: "alias", Path: "b"}
		}
		srv.mu.Unlock()
		rec = doRound86CovDReq(h, http.MethodPut, "/r86d_almap2/_mapping", `{"properties":{"b":{"type":"alias","path":"a"}}}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for merged alias cycle (fallback), got %d: %s", rec.Code, rec.Body.String())
		}
	}

	// 5. handlePutMappingR61CRUD: mergedPreview synthetic source validation (2157-2162)
	rec = doRound86CovDReq(h, http.MethodPut, "/r86d_syn", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"title":{"type":"text"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create r86d_syn failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDReq(h, http.MethodPut, "/r86d_syn/_mapping", `{"properties":{"title":{"type":"text","fields":{"kw":{"type":"keyword","synthetic_source_keep":"all"}}}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid synthetic_source_keep on keyword subfield, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. executeStatefulScrollR61CRUD: cleared/expired session cleanup (3885-3897)
	st := getOrCreateServerStateR61CRUD(srv)
	expScrollID := "r86d_expired_scroll_tok"
	expSess := &scrollSessionStateR61CRUD{
		Index:       "r86d_ts",
		Tokens:      []string{expScrollID},
		ExpiresAtMs: time.Now().Add(-10 * time.Second).UnixMilli(),
		Cleared:     true,
	}
	st.mu.Lock()
	st.scrollSessions[expScrollID] = expSess
	st.mu.Unlock()

	scrollReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/_search/scroll", nil)
	scrollRec := httptest.NewRecorder()
	srv.executeStatefulScrollR61CRUD(scrollRec, scrollReq, expScrollID, time.Minute)
	if scrollRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared/expired scroll session, got %d: %s", scrollRec.Code, scrollRec.Body.String())
	}

	// 7. executeStatefulScrollR61CRUD: EOF when executeSearchRequest returns empty? Also test non-cleared ExpiredAtMs branch via direct ExpiredAtMs.
	expScrollID2 := "r86d_past_ttl_scroll_tok"
	expSess2 := &scrollSessionStateR61CRUD{
		Index:       "r86d_ts",
		Tokens:      []string{expScrollID2},
		ExpiresAtMs: time.Now().Add(-5 * time.Second).UnixMilli(),
		Cleared:     false,
	}
	st.mu.Lock()
	st.scrollSessions[expScrollID2] = expSess2
	st.mu.Unlock()
	scrollRec2 := httptest.NewRecorder()
	srv.executeStatefulScrollR61CRUD(scrollRec2, scrollReq, expScrollID2, time.Minute)
	if scrollRec2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for past-TTL scroll session, got %d: %s", scrollRec2.Code, scrollRec2.Body.String())
	}

	// 8. ensureWritableIndexSchemaWithDocsErrR61CRUD existing index with fields (4494-4498)
	rec = doRound86CovDReq(h, http.MethodPut, "/r86d_ew", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create r86d_ew failed: %d %s", rec.Code, rec.Body.String())
	}
	ewReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/r86d_ew/_doc", nil)
	ewSchema, ewErr := srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(ctx, ewReq, "r86d_ew", []json.RawMessage{json.RawMessage(`{"name":"alpha"}`)})
	if ewErr != nil || ewSchema == nil {
		t.Fatalf("ensureWritableIndexSchemaWithDocsErrR61CRUD failed: schema=%v err=%v", ewSchema, ewErr)
	}

	// 9. shredDocumentAndPersistAutoDimsR61CRUD locking AutoDims vector field (4763-4771)
	rec = doRound86CovDReq(h, http.MethodPut, "/r86d_vec", `{"mappings":{"properties":{"emb":{"type":"dense_vector"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create r86d_vec failed: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.RLock()
	vecSchema := srv.indices["r86d_vec"]
	srv.mu.RUnlock()
	if vecSchema != nil {
		if _, _, err := srv.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(ctx, "r86d_vec", vecSchema, "v1", 1, false, json.RawMessage(`{"emb":[0.1,0.2,0.3]}`), ""); err != nil {
			t.Fatalf("shredDocumentCopyOnWriteAutoDimsWithRoutingR71 failed: %v", err)
		}
	}
}

// TestRound86CovDAggsResponseNoIndex covers uncovered non-indexed fallback branches
// in aggs_response.go: attachSubAggsToBucketIndexedWithSchemaR72 (subIdx == nil),
// buildAggsMapIndexedWithSchemaR72 nested/reverse_nested prefix scan,
// compareCompositeSourceValWithSchema mixed numeric/string comparison, and
// filterAndSortTermsRowsWithSubAggsIndexedR72 multi-segment numeric order key.
func TestRound86CovDAggsResponseNoIndex(t *testing.T) {
	t.Parallel()

	parentBucket := "g1"
	aggRows := map[string][]AggRow{
		// Nested / reverse_nested prefix scan in buildAggsMapIndexedWithSchemaR72 (351-357)
		"flt_n.sub_n": {
			{AggName: "flt_n.sub_n", BucketKey: "_nested_doc_count\x1fchild", DocCount: 2},
		},
		"flt_n.sub_rn": {
			{AggName: "flt_n.sub_rn", BucketKey: "_reverse_nested\x1froot", DocCount: 1},
		},
		// Stats (6230-6234)
		"top.st._stats_count": {{AggName: "top.st._stats_count", BucketKey: parentBucket, DocCount: 2, Value: 2}},
		"top.st._stats_min":   {{AggName: "top.st._stats_min", BucketKey: parentBucket, DocCount: 2, Value: 1}},
		"top.st._stats_max":   {{AggName: "top.st._stats_max", BucketKey: parentBucket, DocCount: 2, Value: 5}},
		"top.st._stats_sum":   {{AggName: "top.st._stats_sum", BucketKey: parentBucket, DocCount: 2, Value: 6}},
		"top.st._stats_avg":   {{AggName: "top.st._stats_avg", BucketKey: parentBucket, DocCount: 2, Value: 3}},
		// Percentiles (6260-6265)
		"top.pct.50.0": {{AggName: "top.pct.50.0", BucketKey: parentBucket, DocCount: 2, Value: 3, Weight: 2}},
		"top.pct.95.0": {{AggName: "top.pct.95.0", BucketKey: parentBucket, DocCount: 2, Value: 5, Weight: 2}},
		// Boxplot (6311-6315)
		"top.box.0.0":   {{AggName: "top.box.0.0", BucketKey: parentBucket, DocCount: 2, Value: 1, Weight: 2}},
		"top.box.25.0":  {{AggName: "top.box.25.0", BucketKey: parentBucket, DocCount: 2, Value: 2, Weight: 2}},
		"top.box.50.0":  {{AggName: "top.box.50.0", BucketKey: parentBucket, DocCount: 2, Value: 3, Weight: 2}},
		"top.box.75.0":  {{AggName: "top.box.75.0", BucketKey: parentBucket, DocCount: 2, Value: 4, Weight: 2}},
		"top.box.100.0": {{AggName: "top.box.100.0", BucketKey: parentBucket, DocCount: 2, Value: 5, Weight: 2}},
		// PercentileRanks (6374-6379)
		"top.pr.2.0": {{AggName: "top.pr.2.0", BucketKey: parentBucket, DocCount: 2, Value: 50, Weight: 2}},
		"top.pr.4.0": {{AggName: "top.pr.4.0", BucketKey: parentBucket, DocCount: 2, Value: 80, Weight: 2}},
		// StringStats + _sstats_dist (6424-6428, 6438-6446)
		"top.ss._sstats_count":       {{AggName: "top.ss._sstats_count", BucketKey: parentBucket, DocCount: 2, Value: 2}},
		"top.ss._sstats_min":         {{AggName: "top.ss._sstats_min", BucketKey: parentBucket, DocCount: 2, Value: 3}},
		"top.ss._sstats_max":         {{AggName: "top.ss._sstats_max", BucketKey: parentBucket, DocCount: 2, Value: 5}},
		"top.ss._sstats_avg":         {{AggName: "top.ss._sstats_avg", BucketKey: parentBucket, DocCount: 2, Value: 4}},
		"top.ss._sstats_total_chars": {{AggName: "top.ss._sstats_total_chars", BucketKey: parentBucket, DocCount: 2, Value: 8}},
		"top.ss._sstats_dist:a":      {{AggName: "top.ss._sstats_dist:a", BucketKey: parentBucket, DocCount: 3, Value: 3}},
		// Nested terms sub-agg with parent prefix (6822-6826)
		"top.sub_terms": {
			{AggName: "top.sub_terms", BucketKey: parentBucket + "\x1fchild_a", DocCount: 2},
			{AggName: "top.sub_terms", BucketKey: parentBucket + "\x1fchild_b", DocCount: 1},
		},
		// For filterAndSortTermsRowsWithSubAggsIndexedR72 (1847-1850)
		"t.p.50.0": {
			{AggName: "t.p.50.0", BucketKey: "a", DocCount: 1, Value: 10},
			{AggName: "t.p.50.0", BucketKey: "b", DocCount: 1, Value: 20},
		},
	}

	subAggs := map[string]esast.AggSpec{
		"st":  {Stats: &esast.MetricAggSpec{Field: "v"}},
		"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "v", Percents: []float64{50.0, 95.0}}},
		"box": {Boxplot: &esast.MetricAggSpec{Field: "v"}},
		"pr":  {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "v", Values: []float64{2.0, 4.0}}},
		"ss":  {StringStats: &esast.MetricAggSpec{Field: "s"}},
		"sub_terms": {
			Terms: &esast.TermsAggSpec{Field: "child"},
		},
	}

	bucketMap := map[string]any{"key": parentBucket, "doc_count": int64(2)}
	attachSubAggsToBucketIndexedWithSchemaR72("r86d_idx", bucketMap, "top", parentBucket, subAggs, aggRows, nil, nil, nil)
	for _, k := range []string{"st", "pct", "box", "pr", "ss", "sub_terms"} {
		if _, ok := bucketMap[k]; !ok {
			t.Fatalf("expected sub-agg %q in bucketMap, got %v", k, bucketMap)
		}
	}

	// buildAggsMapIndexedWithSchemaR72 with subIdx == nil and nested/reverse_nested child rows (351-357)
	topAggs := map[string]esast.AggSpec{
		"flt_n": {
			Filter: &esast.Query{MatchAll: map[string]any{}},
			Aggs: map[string]esast.AggSpec{
				"sub_n":  {Nested: &esast.NestedAggSpec{Path: "items"}},
				"sub_rn": {ReverseNested: map[string]any{}},
			},
		},
	}
	aggRows["flt_n"] = []AggRow{{AggName: "flt_n", BucketKey: "_filter", DocCount: 2}}
	resMap := buildAggsMapIndexedWithSchemaR72("r86d_idx", "", topAggs, aggRows, nil, 2, nil, nil)
	if _, ok := resMap["flt_n"]; !ok {
		t.Fatalf("expected flt_n in buildAggsMapIndexedWithSchemaR72 result, got %v", resMap)
	}

	// compareCompositeSourceValWithSchema mixed numeric vs numeric string (1338-1344)
	compSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "asc"}}
	if cmp := compareCompositeSourceValWithSchema(float64(1), "2", compSpec, nil); cmp >= 0 {
		t.Fatalf("expected 1 < '2', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(float64(3), "2", compSpec, nil); cmp <= 0 {
		t.Fatalf("expected 3 > '2', got %d", cmp)
	}

	// filterAndSortTermsRowsWithSubAggsIndexedR72 with `p.50.0` numeric property suffix (1847-1850)
	tRows := []AggRow{
		{AggName: "t", BucketKey: "a", DocCount: 1},
		{AggName: "t", BucketKey: "b", DocCount: 1},
	}
	tSpec := &esast.TermsAggSpec{
		Field: "g",
		Order: map[string]string{"p.50.0": "desc"},
	}
	sorted, _ := filterAndSortTermsRowsWithSubAggsIndexedR72(
		tRows, tSpec, "t", "", aggRows, nil,
		map[string]esast.AggSpec{"p": {Percentiles: &esast.PercentilesAggSpec{Field: "v", Percents: []float64{50.0}}}},
		"r86d_idx", nil, nil,
	)
	if len(sorted) != 2 {
		t.Fatalf("expected 2 sorted terms rows, got %d", len(sorted))
	}
}

// TestRound86CovDSearchExec covers uncovered error-prefix, cached raw JSON,
// msearch KNN/RBAC, and mergeMultiIndexAggRows paths in search_exec.go.
func TestRound86CovDSearchExec(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovDServer()
	h := srv.Handler()

	rec := doRound86CovDReq(h, http.MethodPut, "/r86d_s", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"double"},"vec":{"type":"dense_vector","dims":2}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create r86d_s failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDReq(h, http.MethodPost, "/r86d_s/_doc/1", `{"k":"a","v":10,"vec":[1,0]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("index doc failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. action_request_validation_exception prefix in handleSearch (156-158) and handleDorisExplain (636-638)
	badPipeAgg := `{"size":0,"aggs":{"t":{"date_histogram":{"field":"@timestamp","fixed_interval":"1d"},"aggs":{"ks":{"bucket_count_ks_test":{"buckets_path":"_count","alternative":{}}}}}}}`
	rec = doRound86CovDReq(h, http.MethodPost, "/r86d_s/_search", badPipeAgg)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for handleSearch action_request_validation_exception, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	reqExp := httptest.NewRequest(http.MethodPost, "/r86d_s/_doris_explain", strings.NewReader(badPipeAgg))
	reqExp.SetPathValue("index", "r86d_s")
	srv.handleDorisExplain(rec, reqExp)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for handleDorisExplain action_request_validation_exception, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. handleMSearch: KNN validation failure (1113-1115)
	msBody := "{\"index\":\"r86d_s\"}\n{\"knn\":{\"field\":\"vec\",\"query_vector\":[1,0],\"k\":0,\"num_candidates\":1}}\n"
	rec = doRound86CovDReq(h, http.MethodPost, "/_msearch", msBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 wrapper for msearch knn error item, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. handleSearch raw cache hit with unindexed fields (1875-1883) AND corrupt cache entry fallback
	srv.queryCache.mu.Lock()
	srv.queryCache.ttl = time.Minute
	srv.queryCache.mu.Unlock()
	var sReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"query":{"match_all":{}}}`), &sReq)
	authScope := srv.buildQueryCacheAuthScopeR66(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r86d_s/_search", nil))
	dk := srv.queryCache.BuildKeyDigestForAuthWithParams([]string{"r86d_s"}, &sReq, authScope, nil)
	if dk.Valid {
		srv.queryCache.mu.Lock()
		srv.queryCache.entries[dk.Digest] = queryCacheEntry{
			raw:             []byte(`{"took":1,"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"hits":{"total":{"value":1,"relation":"eq"},"max_score":1.0,"hits":[]}}`),
			unindexedFields: []string{"unidx_f"},
			targets:         []string{"r86d_s"},
			expiresAt:       time.Now().Add(time.Minute),
		}
		srv.queryCache.mu.Unlock()
		// canServeRaw=true hits lines 1875-1883 (cachedUnindexed auto-promote tracker)
		rec = doRound86CovDReq(h, http.MethodPost, "/r86d_s/_search", `{"query":{"match_all":{}}}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for raw cache hit, got %d: %s", rec.Code, rec.Body.String())
		}
		// typed_keys=true forces canServeRaw=false and exercises cached decoded path
		rec = doRound86CovDReq(h, http.MethodPost, "/r86d_s/_search?typed_keys=true", `{"query":{"match_all":{}}}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for decoded cache hit, got %d: %s", rec.Code, rec.Body.String())
		}
	}

	// 4. handleMSearch RBAC failure on PIT target (1179-1181) and wildcard target (1234-1236)
	authSrv, _ := newRound86CovDServer()
	authSrv.SetAuth("elastic", "testpw123", "")
	ah := authSrv.Handler()
	_ = doRound86CovDAuthReq(ah, http.MethodPut, "/r86d_auth_ok", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, "elastic", "testpw123")
	_ = doRound86CovDAuthReq(ah, http.MethodPut, "/r86d_auth_no", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, "elastic", "testpw123")
	_ = doRound86CovDAuthReq(ah, http.MethodPost, "/_security/role/r86d_ro", `{"indices":[{"names":["r86d_auth_ok"],"privileges":["read"]}]}`, "elastic", "testpw123")
	_ = doRound86CovDAuthReq(ah, http.MethodPost, "/_security/user/r86d_u", `{"password":"userpw123","roles":["r86d_ro"]}`, "elastic", "testpw123")

	pitRec := doRound86CovDAuthReq(ah, http.MethodPost, "/r86d_auth_no/_pit?keep_alive=1m", "", "elastic", "testpw123")
	var pitResp map[string]any
	_ = json.Unmarshal(pitRec.Body.Bytes(), &pitResp)
	if pitID, _ := pitResp["id"].(string); pitID != "" {
		pitMS := fmt.Sprintf("{}\n{\"pit\":{\"id\":%q}}\n", pitID)
		rec = doRound86CovDAuthReq(ah, http.MethodPost, "/_msearch", pitMS, "r86d_u", "userpw123")
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 wrapper for msearch PIT RBAC denial, got %d: %s", rec.Code, rec.Body.String())
		}
	}
	wildMS := "{\"index\":\"r86d_auth_*\",\"expand_wildcards\":\"open\"}\n{\"query\":{\"match_all\":{}}}\n"
	rec = doRound86CovDAuthReq(ah, http.MethodPost, "/_msearch", wildMS, "r86d_u", "userpw123")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 wrapper for msearch wildcard RBAC check, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. mergeMultiIndexAggRows avg-like with acc.count > 1 and weightSum == 0 (5149-5152)
	rows := []AggRow{
		{AggName: "avg_v", BucketKey: "_avg", DocCount: 0, Value: 10, Weight: 0},
		{AggName: "avg_v", BucketKey: "_avg", DocCount: 0, Value: 20, Weight: 0},
	}
	aggs := map[string]esast.AggSpec{
		"avg_v": {Avg: &esast.MetricAggSpec{Field: "v"}},
	}
	merged := mergeMultiIndexAggRows(rows, 2, 2, aggs)
	foundAvg := false
	for _, mr := range merged {
		if mr.AggName == "avg_v" && mr.Value == 15 {
			foundAvg = true
		}
	}
	if !foundAvg {
		t.Fatalf("expected merged avg_v value 15, got %v", merged)
	}
}

// TestRound86CovDSearchRuntimeEval covers uncovered branches in
// search_runtime_eval.go: getOrCompileReadOnlySchema post-sync hit,
// applyArrayPromotionDelta when index deleted, T-test se<=0, multi_terms tuple
// cap per doc, and applyRuntimeScriptAggsForMap ReverseNested case.
func TestRound86CovDSearchRuntimeEval(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv, _ := newRound86CovDServer()
	h := srv.Handler()

	// 1. getOrCompileReadOnlySchema hitting s.indices after syncCatalogFromBackend (383-386)
	rec := doRound86CovDReq(h, http.MethodPut, "/r86d_sync", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create r86d_sync failed: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	delete(srv.indices, "r86d_sync")
	srv.mu.Unlock()
	if got := srv.getOrCompileReadOnlySchema(ctx, "r86d_sync"); got == nil {
		t.Fatalf("expected schema after syncCatalogFromBackend")
	}

	// 2. applyArrayPromotionDelta when index no longer exists in s.indices (440-443)
	oldSc := schema.CompileIndexSchema(srv.dorisDB, "r86d_gone", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	delta := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"extra": {Type: "keyword"}},
	}
	if got := srv.applyArrayPromotionDelta(ctx, "r86d_gone", oldSc, delta); got != oldSc {
		t.Fatalf("expected oldSchema returned when index missing")
	}

	// 3. emitRuntimeTTestAggRows with se <= 0 (constant identical values -> varA=varB=0) (3594-3597)
	ttDocs := []runtimeMatchedDoc{
		{doc: map[string]any{"g": "a", "v": float64(5)}},
		{doc: map[string]any{"g": "a", "v": float64(5)}},
		{doc: map[string]any{"g": "b", "v": float64(5)}},
		{doc: map[string]any{"g": "b", "v": float64(5)}},
	}
	ttSpec := &esast.TTestAggSpec{
		A: esast.TTestSampleSpec{Field: "v", Filter: &esast.Query{Term: map[string]esast.TermEntry{"g": {Value: "a"}}}},
		B: esast.TTestSampleSpec{Field: "v", Filter: &esast.Query{Term: map[string]esast.TermEntry{"g": {Value: "b"}}}},
	}
	var ttOut []AggRow
	emitRuntimeTTestAggRows("tt", "_ttest", ttSpec, ttDocs, &ttOut)
	if len(ttOut) == 0 {
		t.Fatalf("expected t_test output row for se<=0")
	}

	// 4. emitRuntimeMultiTermsAggRowsWithOptionsR65 hitting tuple cap (101*101 > 10_000) (3868-3884)
	aVals := make([]any, 101)
	bVals := make([]any, 101)
	for i := range aVals {
		aVals[i] = fmt.Sprintf("a%d", i)
		bVals[i] = fmt.Sprintf("b%d", i)
	}
	mtDocs := []runtimeMatchedDoc{{doc: map[string]any{"a": aVals, "b": bVals}}}
	mtSpec := esast.AggSpec{
		MultiTerms: &esast.MultiTermsAggSpec{
			Terms: []esast.MultiTermTermSpec{{Field: "a"}, {Field: "b"}},
			Size:  5,
		},
	}
	var mtOut []AggRow
	emitRuntimeMultiTermsAggRowsWithOptionsR65("mt", "", mtSpec, mtDocs, mtDocs, &mtOut, nil, nil)
	if len(mtOut) == 0 {
		t.Fatalf("expected multi_terms rows even when tuple cap hit")
	}

	// 5. applyRuntimeScriptAggsForMap ReverseNested case (6321-6323)
	rootDoc := map[string]any{"cat": "books", "items": []any{map[string]any{"sku": "x1"}}}
	nestedDocs := []runtimeMatchedDoc{{doc: map[string]any{"sku": "x1"}, rootDoc: rootDoc}}
	rnAggs := map[string]esast.AggSpec{
		"rn": {
			ReverseNested: map[string]any{},
			Aggs: map[string]esast.AggSpec{
				"s": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "1"}}},
			},
		},
	}
	rnRows := applyRuntimeScriptAggsForMap("", "", rnAggs, nestedDocs, nestedDocs, nil, nil)
	if len(rnRows) == 0 {
		t.Fatalf("expected reverse_nested script agg rows")
	}
}

// TestRound86CovDR62SearchAggsEval covers uncovered branches in
// round62_search_aggs_eval.go: emitRuntimeSignificantTextAggRowsR62Search on
// annotated_text with empty segments and fallback tokenizer,
// enrichSearchProfilePayloadR62Search rewrite_to_filter_by_filter setting,
// StringTermsAggregatorFromFilters empty buckets fallback, CardinalityAggregator
// default collector, and computeSignificantTextProfileDebugR66 empty segments &
// .keyword parent fallback.
func TestRound86CovDR62SearchAggsEval(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovDServer()
	srv.mu.Lock()
	srv.clusterTransientSettings = map[string]any{"search.aggs.rewrite_to_filter_by_filter": true}
	srv.mu.Unlock()

	idxSchema := schema.CompileIndexSchema(srv.dorisDB, "r86d_sig", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "annotated_text", Analyzer: "unknown_r86d_an"},
			"tag":  {Type: "keyword", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}},
			"cat":  {Type: "keyword"},
		},
	})

	// 1. emitRuntimeSignificantTextAggRowsR62Search with annotated_text empty-seg text (3456-3458)
	// and non-standard analyzer fallback tokenization (3489-3492).
	docs := []runtimeMatchedDoc{
		{doc: map[string]any{"body": "plain text alpha beta", "tag": "t1"}},
		{doc: map[string]any{"body": "plain text alpha gamma", "tag": "t1"}},
	}
	stSpec := esast.AggSpec{
		SignificantText: &esast.TermsAggSpec{Field: "body", Size: 5},
	}
	var stOut []AggRow
	emitRuntimeSignificantTextAggRowsR62Search("st", "", stSpec, docs, docs, &stOut, idxSchema)

	// 2. enrichSearchProfilePayloadR62Search: rewrite_to_filter_by_filter (4635-4637),
	// StringTermsAggregatorFromFilters empty buckets (4702-4708), CardinalityAggregator default collector (4826-4829).
	zero := 0
	profReq := &esast.SearchRequest{
		Size: &zero,
		Aggs: map[string]esast.AggSpec{
			"terms_ff": {Terms: &esast.TermsAggSpec{Field: "cat", CollectMode: "breadth_first"}},
			"card_def": {Cardinality: &esast.MetricAggSpec{Field: "tag"}},
		},
	}
	allHits := []HitRow{
		{Index: "r86d_sig", ID: "1", Schema: idxSchema, Source: json.RawMessage(`{"body":"plain text","cat":"c1","tag":"t1"}`)},
		{Index: "r86d_sig", ID: "2", Schema: idxSchema, Source: json.RawMessage(`{"body":"more text","cat":"c2","tag":"t2"}`)},
	}
	aggsOut := map[string]any{
		"terms_ff": map[string]any{"buckets": []any{}},
		"card_def": map[string]any{"value": 2},
	}
	payload := map[string]any{"shards": []any{}}
	enriched := enrichSearchProfilePayloadR62Search(srv, payload, idxSchema, profReq, aggsOut, 2, allHits)
	if enriched == nil {
		t.Fatalf("expected non-nil enriched profile payload")
	}

	// 3. computeSignificantTextProfileDebugR66: annotated_text empty segs (5002-5004)
	// and parent Terms field with .keyword suffix (5092-5094).
	parentSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "cat.keyword"}}
	parentOut := map[string]any{
		"buckets": []map[string]any{{"key": "c1", "doc_count": int64(1)}},
	}
	dbg := computeSignificantTextProfileDebugR66(srv, idxSchema, &esast.TermsAggSpec{Field: "body"}, allHits, &parentSpec, parentOut, 1)
	if dbg == nil {
		t.Fatalf("expected non-nil significant_text profile debug map")
	}
}

// TestRound86CovDR72ESQLPushdown covers uncovered branches in
// round72_esql_sql_pushdown.go: executeESQLDescribeR73 colTypes-only column,
// parsePredicate non-literal LIKE/RLIKE and unpushable lit-op-col,
// buildESQLSearchPushdownR72 empty sort item after KEEP,
// buildESQLSortPushdownR72 empty clause and datetime->date unmapped_type,
// and resolveAggTermOrMetricFieldR73 default rejection.
func TestRound86CovDR72ESQLPushdown(t *testing.T) {
	t.Parallel()

	// 1. parsePredicate: NOT LIKE / NOT RLIKE with non-literal, lit op unpushable col (487-489, 498-500, 558-560)
	sum := esqlIndexFieldSummaryRound63{
		cols:        []string{"msg", "ts"},
		colTypes:    map[string]string{"msg": "keyword", "ts": "datetime"},
		hasMappings: true,
	}
	for _, expr := range []string{
		`msg NOT LIKE`,
		`msg NOT RLIKE`,
		`1 == _score`,
	} {
		p := &esqlPushdownParserR72{toks: tokenizeESQLExpr(expr), summary: sum}
		if _, ok := p.parseWhereExpr(); ok {
			t.Fatalf("expected pushdown rejection for %q", expr)
		}
	}

	// 2. buildESQLSearchPushdownR72: empty sort item after KEEP (861-863)
	_ = buildESQLSearchPushdownR72([]string{"KEEP msg", "SORT ,"}, map[string]any{}, 0, sum, nil)

	// 3. buildESQLSortPushdownR72: empty clause (992-994) and datetime->date (1062-1064)
	if _, ok := buildESQLSortPushdownR72("", sum); ok {
		t.Fatalf("expected false for empty sort clause")
	}
	_, _ = buildESQLSortPushdownR72("ts DESC", sum)

	// 4. resolveAggTermOrMetricFieldR73 default unmapped/text type (1511-1512)
	if _, _, ok := resolveAggTermOrMetricFieldR73("geo_f", map[string]string{"geo_f": "geo_point"}, true); ok {
		t.Fatalf("expected geo_point group field to be rejected")
	}

	// 5. executeESQLDescribeR73: colTypes-only column included (3182-3185) and empty type -> keyword (3191-3193)
	srv, _ := newRound86CovDServer()
	h := srv.Handler()
	rec := doRound86CovDReq(h, http.MethodPut, "/r86d_esql", `{"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"integer"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create r86d_esql failed: %d %s", rec.Code, rec.Body.String())
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_query", strings.NewReader(`{"query":"FROM r86d_esql"}`))
	rows, _, _ := executeESQLDescribeR73(srv, req, "r86d_esql")
	if len(rows) == 0 {
		t.Fatalf("expected describe rows for r86d_esql")
	}
}

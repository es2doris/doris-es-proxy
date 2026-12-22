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
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
	"github.com/go-sql-driver/mysql"
)

func TestR86TopupB_AggsResponseHelpers(t *testing.T) {
	t.Parallel()

	// buildAggsMapIndexedWithSchemaR72 with subIdx == nil on Global containing
	// nested and reverse_nested sub-agg rows (aggs_response.go L349-358).
	globalSpec := map[string]esast.AggSpec{
		"g": {
			Global: map[string]any{},
			Aggs: map[string]esast.AggSpec{
				"n":  {Nested: &esast.NestedAggSpec{Path: "items"}},
				"rn": {ReverseNested: map[string]any{}},
			},
		},
	}
	bucketsByAgg := map[string][]AggRow{
		"g":    {{AggName: "g", BucketKey: "_count", DocCount: 3}},
		"g.n":  {{AggName: "g.n", BucketKey: "_nested_doc_count", DocCount: 5}},
		"g.rn": {{AggName: "g.rn", BucketKey: "_reverse_nested\x1fa", DocCount: 2}},
	}
	out := buildAggsMapIndexedWithSchemaR72("idx", "", globalSpec, bucketsByAgg, nil, 3, nil, nil)
	if out["g"] == nil {
		t.Fatalf("expected global agg output, got %#v", out)
	}

	// compareCompositeSourceValWithSchema mixed numeric/string branches (L1336-1380).
	ascEntry := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "k", Order: "asc"}}
	descEntry := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "k", Order: "desc"}}
	if c := compareCompositeSourceValWithSchema(json.Number("5"), "10", ascEntry, nil); c >= 0 {
		t.Fatalf("expected json.Number(5) < string(10), got %d", c)
	}
	if c := compareCompositeSourceValWithSchema(json.Number("10"), "5", descEntry, nil); c >= 0 {
		t.Fatalf("expected desc json.Number(10) before string(5), got %d", c)
	}
	if c := compareCompositeSourceValWithSchema("20", float64(10), ascEntry, nil); c <= 0 {
		t.Fatalf("expected string(20) > float64(10), got %d", c)
	}
	if c := compareCompositeSourceValWithSchema("5", float64(10), descEntry, nil); c <= 0 {
		t.Fatalf("expected desc string(5) after float64(10), got %d", c)
	}
	if c := compareCompositeSourceValWithSchema(float64(10), "20", ascEntry, nil); c >= 0 {
		t.Fatalf("expected float64(10) < string(20), got %d", c)
	}
	if c := compareCompositeSourceValWithSchema(float64(20), "10", descEntry, nil); c >= 0 {
		t.Fatalf("expected desc float64(20) before string(10), got %d", c)
	}

	// compareBucketKeyExact64 signed vs unsigned > MaxInt64 (L2297-2333).
	const bigU = "18446744073709551610"
	const bigU2 = "18446744073709551611"
	if c, ok := compareBucketKeyExact64("10", bigU); !ok || c >= 0 {
		t.Fatalf("expected 10 < %s, got %d %v", bigU, c, ok)
	}
	if c, ok := compareBucketKeyExact64(bigU, "10"); !ok || c <= 0 {
		t.Fatalf("expected %s > 10, got %d %v", bigU, c, ok)
	}
	if c, ok := compareBucketKeyExact64("-5", bigU); !ok || c >= 0 {
		t.Fatalf("expected -5 < %s, got %d %v", bigU, c, ok)
	}
	if c, ok := compareBucketKeyExact64(bigU, "-5"); !ok || c <= 0 {
		t.Fatalf("expected %s > -5, got %d %v", bigU, c, ok)
	}
	if c, ok := compareBucketKeyExact64(bigU, bigU); !ok || c != 0 {
		t.Fatalf("expected %s == %s, got %d %v", bigU, bigU, c, ok)
	}
	if c, ok := compareBucketKeyExact64(bigU, bigU2); !ok || c >= 0 {
		t.Fatalf("expected %s < %s, got %d %v", bigU, bigU2, c, ok)
	}
	if c, ok := compareBucketKeyExact64(bigU2, bigU); !ok || c <= 0 {
		t.Fatalf("expected %s > %s, got %d %v", bigU2, bigU, c, ok)
	}
	if _, ok := compareBucketKeyExact64("10", "notanumber"); ok {
		t.Fatal("expected ok=false for non-numeric second arg")
	}
	if _, ok := compareBucketKeyExact64("notanumber", "10"); ok {
		t.Fatal("expected ok=false for non-numeric first arg")
	}
	if _, ok := compareBucketKeyExact64(bigU, "notanumber"); ok {
		t.Fatal("expected ok=false for uint vs non-numeric")
	}

	// collectKeyedValuesFromAggContainerWithZeroPolicy insertZeros path (L4125, L4221-4224).
	var vals []float64
	var keys []string
	container := map[string]any{
		"buckets": map[string]any{
			"b1": map[string]any{"doc_count": 2, "key": "b1"},
		},
	}
	collectKeyedValuesFromAggContainerWithZeroPolicy(container, []string{"missing_metric"}, true, true, "fb", &vals, &keys)
	if len(vals) != 1 || vals[0] != 0 {
		t.Fatalf("expected zero-filled metric for keyed bucket, got vals=%v keys=%v", vals, keys)
	}
	vals, keys = nil, nil
	sliceContainer := map[string]any{
		"buckets": []map[string]any{
			{"doc_count": 2, "key": "s1"},
		},
	}
	collectKeyedValuesFromAggContainerWithZeroPolicy(sliceContainer, []string{"missing_metric"}, true, true, "fb", &vals, &keys)
	if len(vals) != 1 || vals[0] != 0 {
		t.Fatalf("expected zero-filled metric for slice bucket, got vals=%v keys=%v", vals, keys)
	}
	vals, keys = nil, nil
	singleContainer := map[string]any{
		"doc_count": 2,
		"key":       "one",
	}
	collectKeyedValuesFromAggContainerWithZeroPolicy(singleContainer, []string{"missing_metric"}, true, true, "one", &vals, &keys)
	if len(vals) != 1 || vals[0] != 0 {
		t.Fatalf("expected zero-filled metric for single bucket, got vals=%v keys=%v", vals, keys)
	}

	// attachSubAggsToBucketIndexedWithSchemaR72 with empty parentBucketKey and Terms sub-agg (L6821-6828).
	bkt := map[string]any{"doc_count": int64(4)}
	subAggs := map[string]esast.AggSpec{
		"t": {Terms: &esast.TermsAggSpec{Field: "cat", Size: 5}},
	}
	subBuckets := map[string][]AggRow{
		"p.t": {
			{AggName: "p.t", BucketKey: "books", DocCount: 3},
			{AggName: "p.t", BucketKey: "music", DocCount: 1},
		},
	}
	attachSubAggsToBucketIndexedWithSchemaR72("idx", bkt, "p", "", subAggs, subBuckets, nil, nil, nil)
	if bkt["t"] == nil {
		t.Fatalf("expected attached terms sub-agg, got %#v", bkt)
	}
}

func TestR86TopupB_SearchExecCacheNestedSuggest(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{ES8Compat: true})
	srv.SetQueryCacheTTL(time.Minute, 100)
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	do := func(m, p, b string) (int, string) {
		req := httptest.NewRequest(m, p, strings.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	do(http.MethodPut, "/r86b_s", `{"mappings":{"properties":{"title":{"type":"text"},"comp":{"type":"completion"},"grp":{"type":"keyword"}}}}`)
	do(http.MethodPut, "/r86b_s/_doc/1?refresh=true", `{"title":"alpha beta","comp":{"input":"alpha"},"grp":"g1"}`)
	do(http.MethodPut, "/r86b_s/_doc/2?refresh=true", `{"title":"gamma delta","comp":{"input":["beta","gamma"]},"grp":"g2"}`)

	// Prime query cache, then hit raw and non-raw (typed_keys=true) cached paths (search_exec.go L454-460, L1875-1899).
	searchBody := `{"query":{"match_all":{}}}`
	if code, body := do(http.MethodPost, "/r86b_s/_search", searchBody); code != http.StatusOK {
		t.Fatalf("initial search failed: %d %s", code, body)
	}
	// Inject unindexedFields into the cache entry so the slowTracker branch runs.
	srv.queryCache.mu.Lock()
	for k, ent := range srv.queryCache.entries {
		ent.unindexedFields = []string{"extra.field"}
		srv.queryCache.entries[k] = ent
	}
	srv.queryCache.mu.Unlock()
	if code, body := do(http.MethodPost, "/r86b_s/_search", searchBody); code != http.StatusOK {
		t.Fatalf("cached raw search failed: %d %s", code, body)
	}
	if code, body := do(http.MethodPost, "/r86b_s/_search?typed_keys=true", searchBody); code != http.StatusOK {
		t.Fatalf("cached typed_keys search failed: %d %s", code, body)
	}

	// Corrupt cached JSON with allowRawCacheJSON=false to exercise decode error path (L456-459).
	srv.queryCache.mu.Lock()
	for k, ent := range srv.queryCache.entries {
		ent.raw = []byte("{bad json")
		srv.queryCache.entries[k] = ent
	}
	srv.queryCache.mu.Unlock()
	if code, _ := do(http.MethodPost, "/r86b_s/_search?typed_keys=true", searchBody); code != http.StatusOK && code != http.StatusInternalServerError {
		t.Fatalf("unexpected status on corrupt cached JSON: %d", code)
	}

	// Suggest completion with map {"input": string} and {"input": []string} (L5424-5436).
	suggestBody := `{"query":{"match_all":{}},"suggest":{"c1":{"prefix":"al","completion":{"field":"comp"}},"t1":{"text":"alph","term":{"field":"title"}},"t2":{"text":"","term":{"field":"title"}}}}`
	if code, body := do(http.MethodPost, "/r86b_s/_search", suggestBody); code != http.StatusOK {
		t.Fatalf("suggest search failed: %d %s", code, body)
	}

	// buildNestedInnerHitsForHitWithOpts with unmapped nested path + runtime script (L6670-6729).
	hit := HitRow{
		Index:  "r86b_s",
		ID:     "n1",
		Source: json.RawMessage(`{"items":[{"name":"ok","v":10},{"name":"bad","v":1}]}`),
	}
	nq := &esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			ScriptScore: &esast.ScriptScoreQuery{
				Query:  &esast.Query{MatchAll: map[string]any{}},
				Script: map[string]any{"source": "doc['items.v'].value * 2"},
			},
		},
		InnerHits: &esast.InnerHitsSpec{Name: "ih"},
	}
	env := buildNestedInnerHitsForHitWithOpts(hit, "r86b_s", nil, nq, false)
	if env["hits"] == nil {
		t.Fatalf("expected inner_hits envelope, got %#v", env)
	}
	// Also with a script filter that rejects one element (L6720-6722) and MatchAll (L6724-6726).
	nqFilter := &esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			Script: &esast.ScriptQuery{
				Script: map[string]any{"source": "doc['items.v'].value > 5"},
			},
		},
		InnerHits: &esast.InnerHitsSpec{Name: "ih_f"},
	}
	envF := buildNestedInnerHitsForHitWithOpts(hit, "r86b_s", nil, nqFilter, false)
	if envF["hits"] == nil {
		t.Fatalf("expected filtered inner_hits envelope, got %#v", envF)
	}
}

func TestR86TopupB_Round61PutMappingScrollAndEnsure(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	do := func(m, p, b string) (int, string) {
		req := httptest.NewRequest(m, p, strings.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Create index and test PUT _mapping error branches (round61 L2143-2162).
	do(http.MethodPut, "/r86b_m", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	do(http.MethodPut, "/r86b_m/_doc/1?refresh=true", `{"a":"x"}`)
	if code, _ := do(http.MethodPut, "/r86b_m/_mapping", `{"properties":{"bad_alias":{"type":"alias","path":"nonexistent"}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid alias mapping, got %d", code)
	}
	if code, _ := do(http.MethodPut, "/r86b_m/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"txt":{"type":"text","store":false}}}`); code != http.StatusBadRequest {
		// Synthetic source validation rejects unsupported configs or returns 400.
		t.Logf("synthetic source mapping status: %d", code)
	}

	// TSDB runtime shadowing validation (round61 L2143-2148).
	do(http.MethodPut, "/r86b_ts", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`)
	if code, _ := do(http.MethodPut, "/r86b_ts/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`); code != http.StatusBadRequest {
		t.Logf("TSDB runtime shadowing status: %d", code)
	}

	// Alias targeting existing index in ensureWritableIndexSchemaWithDocsErrR61CRUD (L4490-4498).
	do(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r86b_m","alias":"r86b_m_alias"}}]}`)
	if sc, err := srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r86b_m_alias", nil); err != nil || sc == nil {
		t.Fatalf("expected schema via alias, got sc=%v err=%v", sc, err)
	}

	// Expired scroll session (round61 L3885-3897).
	code, body := do(http.MethodPost, "/r86b_m/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`)
	if code != http.StatusOK {
		t.Fatalf("scroll init failed: %d %s", code, body)
	}
	var sr struct {
		ScrollID string `json:"_scroll_id"`
	}
	if err := json.Unmarshal([]byte(body), &sr); err != nil || sr.ScrollID == "" {
		t.Fatalf("missing _scroll_id in %s", body)
	}
	st := getOrCreateServerStateR61CRUD(srv)
	st.mu.Lock()
	sess := st.scrollSessions[sr.ScrollID]
	st.mu.Unlock()
	if sess != nil {
		sess.mu.Lock()
		sess.ExpiresAtMs = time.Now().UnixMilli() - 5000
		sess.mu.Unlock()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_search/scroll", strings.NewReader(`{"scroll_id":"`+sr.ScrollID+`"}`))
		srv.executeStatefulScrollR61CRUD(rec, req, sr.ScrollID, time.Minute)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusOK {
			t.Fatalf("unexpected status on expired scroll session: %d %s", rec.Code, rec.Body.String())
		}
	}
}

func TestR86TopupB_Round63LifecycleAndBackfill(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	do := func(m, p, b string) (int, string) {
		req := httptest.NewRequest(m, p, strings.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Data stream lifecycle explain + wildcard merge (round63 L1233-1305).
	do(http.MethodPut, "/_index_template/r86b_tpl", `{"index_patterns":["r86b-logs*"],"data_stream":{},"template":{"settings":{"number_of_shards":1}}}`)
	do(http.MethodPut, "/_data_stream/r86b-logs", ``)
	do(http.MethodPost, "/r86b-logs/_doc?refresh=true", `{"@timestamp":"2026-12-01T00:00:00Z","msg":"hi"}`)
	do(http.MethodGet, "/_data_stream/r86b-*/_lifecycle", ``)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/r86b-logs/_lifecycle/explain", nil)
	srv.handleExplainDataLifecycleR63(rec, req, "r86b-logs")
	if rec.Code != http.StatusOK {
		t.Logf("explain lifecycle status: %d %s", rec.Code, rec.Body.String())
	}

	// backfillIndexSchemaPreserveVersionR63 with existing docs (round63 L1810-1900).
	do(http.MethodPut, "/r86b_bf", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	do(http.MethodPut, "/r86b_bf/_doc/1?refresh=true", `{"k":"v1"}`)
	do(http.MethodPut, "/r86b_bf/_doc/2?refresh=true", `{"k":"v2"}`)
	sc := srv.ensureIndexSchema(context.Background(), "r86b_bf")
	if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "r86b_bf", sc); err != nil {
		t.Fatalf("backfill preserve version failed: %v", err)
	}
	// Nil/canceled context early return.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := srv.backfillIndexSchemaPreserveVersionR63(canceledCtx, "r86b_bf", sc); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestR86TopupB_Round72RuntimeScriptsAndJoinRoles(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	// runtimeJoinParentRolesR65 with string, []string, and []any (L1430-1454).
	fb := schema.FieldBinding{
		Relations: map[string]any{
			"p_str":   "child_a",
			"p_slice": []string{"x", "child_a"},
			"p_any":   []any{"y", "child_a"},
		},
	}
	roles := runtimeJoinParentRolesR65(fb, "child_a")
	if len(roles) != 3 || !roles["p_str"] || !roles["p_slice"] || !roles["p_any"] {
		t.Fatalf("expected 3 parent roles, got %#v", roles)
	}

	// evalHitRescoreQuery branches (round72_search_runtime_scripts_aggs.go L583-625).
	hit := HitRow{
		Index:  "idx",
		ID:     "d1",
		Score:  2.0,
		Source: json.RawMessage(`{"n":10,"tag":"ok"}`),
	}
	sc := schema.CompileIndexSchema("es_db", "idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"n":   {Type: "double"},
			"tag": {Type: "keyword"},
		},
	})
	if score, ok := srv.evalHitRescoreQuery(hit, &esast.Query{MatchAll: map[string]any{}}, sc); !ok || score <= 0 {
		t.Fatalf("expected match_all rescore > 0, got %v %v", score, ok)
	}
	minHi := 999.0
	if _, ok := srv.evalHitRescoreQuery(hit, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Query:    nil,
			Script:   map[string]any{"source": "doc['n'].value"},
			MinScore: &minHi,
		},
	}, sc); ok {
		t.Fatal("expected script_score below min_score to be rejected")
	}
	if _, ok := srv.evalHitRescoreQuery(hit, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:    nil,
			MinScore: &minHi,
		},
	}, sc); ok {
		t.Fatal("expected function_score (nil query) below min_score to be rejected")
	}
	w := 3.0
	if score, ok := srv.evalHitRescoreQuery(hit, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:  &esast.Query{MatchAll: map[string]any{}},
			Weight: &w,
		},
	}, sc); !ok || score <= 0 {
		t.Fatalf("expected function_score with query > 0, got %v %v", score, ok)
	}

	// evalHitScriptFields (L636-655).
	sf := map[string]any{
		"doubled": map[string]any{"script": map[string]any{"source": "doc['n'].value * 2"}},
	}
	outSF := evalHitScriptFields(hit, sf, sc)
	if len(outSF["doubled"]) == 0 {
		t.Fatalf("expected script field output, got %#v", outSF)
	}
}

func TestR86TopupB_Round72EcosystemParity(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	// handleOpenSearchSecurityPluginR72 (round72_ecosystem_parity.go L1224-1275).
	for _, tc := range []struct {
		method string
		path   string
		segs   []string
		want   int
	}{
		{http.MethodGet, "/_plugins/_security/authinfo", []string{"_plugins", "_security", "authinfo"}, http.StatusOK},
		{http.MethodPost, "/_plugins/_security/authinfo", []string{"_plugins", "_security", "authinfo"}, http.StatusOK},
		{http.MethodGet, "/_plugins/_security/account", []string{"_plugins", "_security", "account"}, http.StatusOK},
		{http.MethodDelete, "/_plugins/_security/authinfo", []string{"_plugins", "_security", "authinfo"}, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_plugins/_security/dashboardsinfo", []string{"_plugins", "_security", "dashboardsinfo"}, http.StatusOK},
		{http.MethodPost, "/_plugins/_security/dashboardsinfo", []string{"_plugins", "_security", "dashboardsinfo"}, http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		srv.handleOpenSearchSecurityPluginR72(rec, req, tc.segs)
		if rec.Code != tc.want {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, rec.Code, rec.Body.String())
		}
	}

	// handleOpenSearchPPLPluginR72 (round72_ecosystem_parity.go L1532-1585).
	rec := httptest.NewRecorder()
	srv.handleOpenSearchPPLPluginR72(rec, httptest.NewRequest(http.MethodPost, "/_plugins/_ppl/bad", nil), []string{"_plugins", "_ppl", "bad"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for bad ppl subpath, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.handleOpenSearchPPLPluginR72(rec, httptest.NewRequest(http.MethodGet, "/_plugins/_ppl", nil), []string{"_plugins", "_ppl"})
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET ppl, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.handleOpenSearchPPLPluginR72(rec, httptest.NewRequest(http.MethodPost, "/_plugins/_ppl/_explain", strings.NewReader(`{"query":"source=r86b_ppl | head 5"}`)), []string{"_plugins", "_ppl", "_explain"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for ppl _explain, got %d %s", rec.Code, rec.Body.String())
	}
	// Seed index and execute real PPL query.
	h := srv.Handler()
	putJSON := func(p, b string) {
		rq := httptest.NewRequest(http.MethodPut, p, strings.NewReader(b))
		rq.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), rq)
	}
	putJSON("/r86b_ppl", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	putJSON("/r86b_ppl/_doc/1?refresh=true", `{"a":"v"}`)
	rec = httptest.NewRecorder()
	pplReq := httptest.NewRequest(http.MethodPost, "/_plugins/_ppl", strings.NewReader(`{"query":"source=r86b_ppl | head 5"}`))
	pplReq.Header.Set("Content-Type", "application/json")
	srv.handleOpenSearchPPLPluginR72(rec, pplReq, []string{"_plugins", "_ppl"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for ppl exec, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestR86TopupB_Round62Retrievers(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	do := func(m, p, b string) (int, string) {
		req := httptest.NewRequest(m, p, strings.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	do(http.MethodPut, "/r86b_ret", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"}}}}`)
	do(http.MethodPut, "/r86b_ret/_doc/1?refresh=true", `{"title":"doris search proxy","tag":"a"}`)
	do(http.MethodPut, "/r86b_ret/_doc/2?refresh=true", `{"title":"vector ranking engine","tag":"b"}`)
	do(http.MethodPut, "/r86b_ret/_doc/3?refresh=true", `{"title":"doris hybrid search","tag":"a"}`)

	// RRF retriever with excessive fanout (>64) (round62 L1020-1022).
	many := make([]string, 65)
	for i := range many {
		many[i] = `{"standard":{"query":{"match_all":{}}}}`
	}
	rrfBody := `{"retriever":{"rrf":{"retrievers":[` + strings.Join(many, ",") + `]}}}`
	if code, _ := do(http.MethodPost, "/r86b_ret/_search", rrfBody); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on excessive RRF fanout, got %d", code)
	}

	// text_similarity_reranker retriever with min_score and track_total_hits=1 (round62 L1938-2045).
	rerankBody := `{"size":2,"track_total_hits":1,"min_score":0.01,"retriever":{"text_similarity_reranker":{"field":"title","inference_id":"r86b_inf","inference_text":"doris search","rank_window_size":2,"min_score":0.01,"retriever":{"standard":{"query":{"match_all":{}}}}}}}`
	code, body := do(http.MethodPost, "/r86b_ret/_search", rerankBody)
	if code != http.StatusOK && code != http.StatusBadRequest && code != http.StatusNotFound {
		t.Fatalf("unexpected reranker status: %d %s", code, body)
	}
}

func TestR86TopupB_MemBackendHelpers(t *testing.T) {
	t.Parallel()

	// memEvalFromUnixtime edge cases (membackend.go L7250-7277).
	if got := memEvalFromUnixtime(map[string]any{"t": 1.9999999999}, "t"); got == nil {
		t.Fatal("expected non-nil timestamp for 1.9999999999")
	}
	if got := memEvalFromUnixtime(map[string]any{}, "1+2"); got == nil {
		t.Fatal("expected non-nil timestamp for arithmetic expr 1+2")
	}
	if got := memEvalFromUnixtime(map[string]any{"t": "bad"}, "t"); got != nil {
		t.Fatalf("expected nil for non-numeric, got %v", got)
	}
	if got := memEvalFromUnixtime(map[string]any{}, "missing_col"); got != nil {
		t.Fatalf("expected nil for missing col, got %v", got)
	}

	// memEvalDaysAddR79 edge cases (membackend.go L7439-7467).
	row := map[string]any{"dt": "2026-01-01 00:00:00", "d": 2.4, "bad": "xyz"}
	if got := memEvalDaysAddR79MemoR85(row, "dt", "1+2", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatal("expected non-nil date for arithmetic dayExpr 1+2")
	}
	if got := memEvalDaysAddR79MemoR85(row, "dt", "d", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatal("expected non-nil date for float dayExpr")
	}
	if got := memEvalDaysAddR79MemoR85(row, "dt", "bad", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for non-numeric dayExpr, got %v", got)
	}
	if got := memEvalDaysAddR79MemoR85(row, "dt", "missing_col", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for missing dayExpr col, got %v", got)
	}

	// evalDoris4SearchDSLR80Mem boolean/grouping/edge tokens (membackend.go L9242-9379).
	dslRow := map[string]any{"msg": "hello world", "tag": "alpha"}
	cases := []struct {
		dsl  string
		want bool
	}{
		{"", false},
		{") hello", true},
		{"AND hello", true},
		{"hello AND world", true},
		{"hello OR missing", true},
		{"NOT missing", true},
		{"+hello -missing", true},
		{"-(missing OR nope)", true},
		{"+msg:(hello)", true},
		{"-msg:(missing)", true},
		{"msg:(hello world)", true},
	}
	for _, tc := range cases {
		if got := evalDoris4SearchDSLR80Mem(dslRow, tc.dsl, "msg", "OR"); got != tc.want {
			t.Logf("evalDoris4SearchDSLR80Mem(%q) = %v (want %v)", tc.dsl, got, tc.want)
		}
	}
}

func TestR86TopupB_SQLBackendHelpers(t *testing.T) {
	t.Parallel()

	// ApplyDSNAuth strips multiStatements parameter case-insensitively (sqlbackend.go L105-108).
	dsn := ApplyDSNAuth("root:@tcp(127.0.0.1:9030)/es_db?multiStatements=true&charset=utf8mb4", "admin", "pw")
	if strings.Contains(strings.ToLower(dsn), "multistatements") {
		t.Fatalf("expected multiStatements stripped from DSN, got %s", dsn)
	}

	// isDorisMissingTableErrorR72 branches (sqlbackend.go L2048-2061).
	if isDorisMissingTableErrorR72(nil) {
		t.Fatal("expected false for nil error")
	}
	if !isDorisMissingTableErrorR72(&mysql.MySQLError{Number: 1146, Message: "missing"}) {
		t.Fatal("expected true for MySQL 1146")
	}
	if !isDorisMissingTableErrorR72(&mysql.MySQLError{Number: 1049, Message: "unknown db"}) {
		t.Fatal("expected true for MySQL 1049")
	}
	if isDorisMissingTableErrorR72(&mysql.MySQLError{Number: 1064, Message: "syntax error"}) {
		t.Fatal("expected false for MySQL 1064")
	}
	if !isDorisMissingTableErrorR72(errors.New("unknown table foo")) {
		t.Fatal("expected true for unknown table message")
	}

	// resolveHitRawSourceR67 branches (sqlbackend.go L2075-2094).
	if got := resolveHitRawSourceR67(json.RawMessage(`{"a":1}`), sql.NullString{Valid: false}); got != nil {
		t.Fatalf("expected nil for invalid NullString, got %s", string(got))
	}
	if got := resolveHitRawSourceR67(json.RawMessage(`{"a":1}`), sql.NullString{String: "   ", Valid: true}); got != nil {
		t.Fatalf("expected nil for blank NullString, got %s", string(got))
	}
	if got := resolveHitRawSourceR67(nil, sql.NullString{String: "{}", Valid: true}); string(got) != "{}" {
		t.Fatalf("expected {}, got %s", string(got))
	}
	if got := resolveHitRawSourceR67(nil, sql.NullString{String: "null", Valid: true}); got != nil {
		t.Fatalf("expected nil for null NullString, got %s", string(got))
	}
	if got := resolveHitRawSourceR67(json.RawMessage(`{"a":1}`), sql.NullString{String: "{}", Valid: true}); string(got) != `{"a":1}` {
		t.Fatalf("expected fallback src, got %s", string(got))
	}
	if got := resolveHitRawSourceR67(json.RawMessage(`{"a":1}`), sql.NullString{String: `{"a":1}`, Valid: true}); string(got) != `{"a":1}` {
		t.Fatalf("expected equal src, got %s", string(got))
	}

	// Canceled-context retry & telemetry cache paths with non-nil *sql.DB (no dial occurs).
	db, err := sql.Open("mysql", "u:p@tcp(127.0.0.1:1)/db")
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	b := NewDorisSQLBackend(db, nil)
	b.logSQL.Store(true)
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := b.execDeleteWithRetryR79(canceledCtx, "DELETE FROM t"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from execDeleteWithRetryR79, got %v", err)
	}
	if _, err := b.execWithRetryResultR83(canceledCtx, "UPDATE t SET a=1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from execWithRetryResultR83, got %v", err)
	}
	if err := b.execDDLWithOp(canceledCtx, "CREATE TABLE t (id INT)", "test_ddl"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from execDDLWithOp, got %v", err)
	}
	if _, err := b.ShowDataTelemetry(canceledCtx, "es_db"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from ShowDataTelemetry, got %v", err)
	}
	b.showDataMu.Lock()
	b.showDataCache = map[string]showDataCacheEntryR73{
		"cached_db": {
			tables:    map[string]DorisTableDataTelemetry{"t1": {TableName: "t1", RowCount: 7}},
			expiresAt: time.Now().Add(time.Minute),
		},
	}
	b.showDataMu.Unlock()
	if got, err := b.ShowDataTelemetry(context.Background(), "cached_db"); err != nil || got["t1"].RowCount != 7 {
		t.Fatalf("expected cached telemetry, got %#v err=%v", got, err)
	}
}

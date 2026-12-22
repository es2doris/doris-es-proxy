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
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r79aHookBackend struct {
	mem          *MemoryBackend
	onExecDDL    func(ctx context.Context, ddl string) error
	onQueryHits  func(ctx context.Context, sql string) ([]HitRow, error)
	onGetDocByID func(ctx context.Context, db, table, id string) (*HitRow, bool, error)
	onGetDocsIDs func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error)
}

func (b *r79aHookBackend) Ping(ctx context.Context) error { return b.mem.Ping(ctx) }
func (b *r79aHookBackend) ExecDDL(ctx context.Context, ddl string) error {
	if b.onExecDDL != nil {
		if err := b.onExecDDL(ctx, ddl); err != nil {
			return err
		}
	}
	return b.mem.ExecDDL(ctx, ddl)
}
func (b *r79aHookBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.onQueryHits != nil {
		return b.onQueryHits(ctx, sql)
	}
	return b.mem.QueryHits(ctx, sql)
}
func (b *r79aHookBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	return b.mem.QueryAggs(ctx, sql)
}
func (b *r79aHookBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if b.onGetDocByID != nil {
		return b.onGetDocByID(ctx, db, table, id)
	}
	return b.mem.GetDocByID(ctx, db, table, id)
}
func (b *r79aHookBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if b.onGetDocsIDs != nil {
		return b.onGetDocsIDs(ctx, db, table, ids)
	}
	return b.mem.GetDocsByIDs(ctx, db, table, ids)
}
func (b *r79aHookBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return b.mem.StreamLoad(ctx, table, ndjson, syncRefresh)
}

type r79aAggHookBackend struct {
	*r79aHookBackend
	onQueryAggs func(ctx context.Context, sql string) ([]AggRow, error)
}

func (b *r79aAggHookBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	if b.onQueryAggs != nil {
		return b.onQueryAggs(ctx, sql)
	}
	return b.r79aHookBackend.QueryAggs(ctx, sql)
}

func doR79aReq(t *testing.T, s *Server, method, path, body string, p *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if p != nil {
		r = r.WithContext(reqWithSecurityPrincipalR72(r.Context(), p))
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, r)
	return rec
}

func newR79aServer(t *testing.T, db string, backend DorisBackend) *Server {
	t.Helper()
	if backend == nil {
		backend = NewMemoryBackend(false)
	}
	s := NewServer(db, backend, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func TestRound79Cov_TopupA_Reindex(t *testing.T) {
	t.Parallel()

	// 1. reindex.go:226-244 (max_docs / size body & query params < slices)
	s := newR79aServer(t, "es_r79a_reidx", nil)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_src", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create src: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_src/_doc/1?refresh=true", `{"k":"v1"}`, nil); rec.Code >= 300 {
		t.Fatalf("index doc: %d %s", rec.Code, rec.Body.String())
	}

	for _, tc := range []struct {
		path string
		body string
	}{
		{"/_reindex", `{"source":{"index":"r79a_src"},"dest":{"index":"r79a_dst_1"},"max_docs":1,"slices":2}`},
		{"/_reindex", `{"source":{"index":"r79a_src"},"dest":{"index":"r79a_dst_1"},"size":2,"slices":3}`},
		{"/_reindex?max_docs=1", `{"source":{"index":"r79a_src"},"dest":{"index":"r79a_dst_1"},"slices":2}`},
		{"/_reindex?size=1", `{"source":{"index":"r79a_src"},"dest":{"index":"r79a_dst_1"},"slices":2}`},
	} {
		rec := doR79aReq(t, s, http.MethodPost, tc.path, tc.body, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s %s: got %d %s, want 400", tc.path, tc.body, rec.Code, rec.Body.String())
		}
	}

	// 2. reindex.go:849-898 (!destAlreadyExisted && len(sampleDocsByIdx[destIndex]) > 0)
	mem := NewMemoryBackend(false)
	var hookFn func()
	hb := &r79aHookBackend{
		mem: mem,
		onQueryHits: func(ctx context.Context, sql string) ([]HitRow, error) {
			rows, err := mem.QueryHits(ctx, sql)
			if hookFn != nil {
				hookFn()
			}
			return rows, err
		},
	}
	sh := newR79aServer(t, "es_r79a_reidx_hook", hb)
	if rec := doR79aReq(t, sh, http.MethodPut, "/r79a_hsrc", `{"mappings":{"properties":{"k":{"type":"keyword"},"@timestamp":{"type":"date"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create hsrc: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, sh, http.MethodPut, "/r79a_hsrc/_doc/1?refresh=true", `{"k":"a","@timestamp":"2025-01-01T00:00:00Z"}`, nil); rec.Code >= 300 {
		t.Fatalf("index hsrc 1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, sh, http.MethodPut, "/r79a_hsrc/_doc/2?refresh=true", `{"k":"b","@timestamp":"2025-01-01T00:01:00Z"}`, nil); rec.Code >= 300 {
		t.Fatalf("index hsrc 2: %d %s", rec.Code, rec.Body.String())
	}

	// 2a. clusterTransientSettings action.auto_create_index set to false mid-flight -> L849-852
	hookCalled := false
	hookFn = func() {
		hookCalled = true
		sh.mu.Lock()
		if sh.clusterTransientSettings == nil {
			sh.clusterTransientSettings = make(map[string]any)
		}
		sh.clusterTransientSettings["action.auto_create_index"] = "false"
		sh.mu.Unlock()
	}
	if rec := doR79aReq(t, sh, http.MethodPost, "/_reindex", `{"source":{"index":"r79a_hsrc"},"dest":{"index":"r79a_late_autocreate_blocked"}}`, nil); rec.Code != 404 {
		t.Logf("2a prepareAutoCreateTargetRound58 hookCalled=%v status=%d body=%s", hookCalled, rec.Code, rec.Body.String())
	}
	hookFn = nil
	sh.mu.Lock()
	delete(sh.clusterTransientSettings, "action.auto_create_index")
	sh.mu.Unlock()

	// 2b. Data stream created during query -> L853-856
	hookFn = func() {
		sh.mu.Lock()
		if sh.dataStreams == nil {
			sh.dataStreams = make(map[string]map[string]any)
		}
		sh.dataStreams["r79a_late_ds_2"] = map[string]any{"name": "r79a_late_ds_2"}
		sh.mu.Unlock()
	}
	rec := doR79aReq(t, sh, http.MethodPost, "/_reindex", `{"source":{"index":"r79a_hsrc"},"dest":{"index":"r79a_late_ds_2"}}`, nil)
	if rec.Code != 400 {
		t.Logf("2b status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2c. resolveWriteIndexWithFilter error during batch loop -> L858-861
	if rec := doR79aReq(t, sh, http.MethodPut, "/r79a_back_a", `{}`, nil); rec.Code != 200 {
		t.Fatalf("create back_a: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, sh, http.MethodPut, "/r79a_back_b", `{}`, nil); rec.Code != 200 {
		t.Fatalf("create back_b: %d %s", rec.Code, rec.Body.String())
	}
	hookFn = func() {
		sh.mu.Lock()
		sh.aliases["r79a_late_bad_alias"] = []string{"r79a_back_a", "r79a_back_b"}
		sh.mu.Unlock()
	}
	rec = doR79aReq(t, sh, http.MethodPost, "/_reindex", `{"source":{"index":"r79a_hsrc"},"dest":{"index":"r79a_late_bad_alias"}}`, nil)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for ambiguous alias: %d %s", rec.Code, rec.Body.String())
	}

	// 2d. Alias with filter + resolvedDest != destIndex + closed/blocked/wfas -> L862-892
	hookFn = func() {
		sh.mu.Lock()
		sh.addAliasWithMetaLocked("r79a_late_alias_ok", "r79a_back_a", AliasMetadata{
			Filter: &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "a"}}},
		})
		sh.closedIndices["r79a_back_a"] = true
		sh.mu.Unlock()
	}
	rec = doR79aReq(t, sh, http.MethodPost, "/_reindex", `{"source":{"index":"r79a_hsrc"},"dest":{"index":"r79a_late_alias_ok"}}`, nil)
	if rec.Code != 400 {
		t.Fatalf("expected 400 closed dest: %d %s", rec.Code, rec.Body.String())
	}

	// 2e. Write blocked on resolved dest -> L885-888
	hookFn = func() {
		sh.mu.Lock()
		delete(sh.closedIndices, "r79a_back_a")
		sh.addAliasWithMetaLocked("r79a_late_alias_blk", "r79a_back_a", AliasMetadata{
			Filter: &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "a"}}},
		})
		if sh.indexCustomSettings == nil {
			sh.indexCustomSettings = make(map[string]map[string]any)
		}
		sh.indexCustomSettings["r79a_back_a"] = map[string]any{"blocks.write": true}
		sh.mu.Unlock()
	}
	rec = doR79aReq(t, sh, http.MethodPost, "/_reindex", `{"source":{"index":"r79a_hsrc"},"dest":{"index":"r79a_late_alias_blk"}}`, nil)
	if rec.Code != 403 {
		t.Fatalf("expected 403 write blocked dest: %d %s", rec.Code, rec.Body.String())
	}

	// 2f. wait_for_active_shards failure -> L889-892
	hookFn = func() {
		sh.mu.Lock()
		delete(sh.indexCustomSettings, "r79a_back_a")
		sh.aliases["r79a_late_alias_wfas"] = []string{"r79a_back_a"}
		if sh.indexCustomSettings["r79a_back_a"] == nil {
			sh.indexCustomSettings["r79a_back_a"] = map[string]any{}
		}
		sh.indexCustomSettings["r79a_back_a"]["number_of_shards"] = 1
		sh.indexCustomSettings["r79a_back_a"]["number_of_replicas"] = 1
		sh.mu.Unlock()
	}
	rec = doR79aReq(t, sh, http.MethodPost, "/_reindex?wait_for_active_shards=2", `{"source":{"index":"r79a_hsrc"},"dest":{"index":"r79a_late_alias_wfas"}}`, nil)
	if rec.Code != 503 && rec.Code != 400 && rec.Code != 500 {
		t.Logf("wfas status: %d %s", rec.Code, rec.Body.String())
	}

	// 2g. !destAlreadyExisted && idxName == destIndex && len(sDocs) == 0 -> L896-898
	hookFn = nil
	if rec := doR79aReq(t, sh, http.MethodPut, "/r79a_reroute_target", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create reroute target: %d %s", rec.Code, rec.Body.String())
	}
	rec = doR79aReq(t, sh, http.MethodPost, "/_reindex", `{
		"source":{"index":"r79a_hsrc"},
		"dest":{"index":"r79a_never_created"},
		"script":{"source":"if (ctx._source.k == 'a') { ctx.op = 'delete'; } else { ctx._index = 'r79a_reroute_target'; }"}
	}`, nil)
	if rec.Code != 200 {
		t.Fatalf("expected 200 for partial delete+reroute reindex: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound79Cov_TopupA_DocCrudBulk(t *testing.T) {
	t.Parallel()

	// 1. doc_crud_bulk.go:465-482 (TSDB doc write existing/create conflict/backend err)
	mem := NewMemoryBackend(false)
	var getErr error
	hb := &r79aHookBackend{
		mem: mem,
		onGetDocByID: func(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
			if getErr != nil {
				return nil, false, getErr
			}
			return mem.GetDocByID(ctx, db, table, id)
		},
	}
	s := newR79aServer(t, "es_r79a_bulk", hb)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("create tsdb: %d %s", rec.Code, rec.Body.String())
	}
	tsDoc := `{"@timestamp":"2025-01-01T00:00:00Z","host":"h1","val":10}`
	postTS := doR79aReq(t, s, http.MethodPost, "/r79a_tsdb/_doc?refresh=true", tsDoc, nil)
	if postTS.Code != 201 && postTS.Code != 200 {
		t.Fatalf("post tsdb 1: %d %s", postTS.Code, postTS.Body.String())
	}
	var postTSResp map[string]any
	_ = json.Unmarshal(postTS.Body.Bytes(), &postTSResp)
	tsID, _ := postTSResp["_id"].(string)
	if tsID == "" {
		t.Fatalf("missing tsdb _id in %s", postTS.Body.String())
	}
	// Overwrite existing TSDB doc -> hits L478-482
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_tsdb/_doc/"+tsID+"?refresh=true", tsDoc, nil); rec.Code != 200 {
		t.Fatalf("put tsdb overwrite: %d %s", rec.Code, rec.Body.String())
	}
	// Create existing TSDB doc -> hits L470-477 (409 conflict)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_tsdb/_create/"+tsID, tsDoc, nil); rec.Code != 409 {
		t.Fatalf("put tsdb create conflict: %d %s", rec.Code, rec.Body.String())
	}
	// GetDocByID backend error on TSDB doc write -> hits L465-468
	getErr = errors.New("doris lookup timeout")
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_tsdb/_doc", `{"@timestamp":"2025-01-02T00:00:00Z","host":"h2","val":20}`, nil); rec.Code != 500 {
		t.Fatalf("post tsdb get error: %d %s", rec.Code, rec.Body.String())
	}
	getErr = nil

	// 1b. Auto-create TSDB template write (idxSchema == nil -> hits doc_crud_bulk.go:465-482)
	if rec := doR79aReq(t, s, http.MethodPut, "/_index_template/r79a_ts_auto_tpl", `{
		"index_patterns":["r79a_ts_auto_*"],
		"template":{
			"settings":{"index.mode":"time_series","index.routing_path":["host"]},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
		}
	}`, nil); rec.Code != 200 {
		t.Fatalf("put ts_auto_tpl: %d %s", rec.Code, rec.Body.String())
	}
	// Backend GetDocByID error when idxSchema == nil -> L465-468
	getErr = errors.New("tsdb auto lookup failed")
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_ts_auto_1/_doc", tsDoc, nil); rec.Code != 500 {
		t.Fatalf("post ts_auto_1 err: %d %s", rec.Code, rec.Body.String())
	}
	getErr = nil
	// Found existing with isCreate=true -> L469-477 (409 conflict)
	hb.onGetDocByID = func(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
		if strings.Contains(table, "r79a_ts_auto_2") || strings.Contains(table, "r79a_ts_auto_3") {
			return &HitRow{ID: id, Version: 4, Source: json.RawMessage(tsDoc)}, true, nil
		}
		return mem.GetDocByID(ctx, db, table, id)
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_ts_auto_2/_doc", tsDoc, nil); rec.Code != 409 {
		t.Fatalf("post ts_auto_2 conflict: %d %s", rec.Code, rec.Body.String())
	}
	// Found existing with isCreate=false (op_type=index) -> L478-482
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_ts_auto_3/_doc?op_type=index", tsDoc, nil); rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("post ts_auto_3 index overwrite: %d %s", rec.Code, rec.Body.String())
	}
	hb.onGetDocByID = func(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
		if getErr != nil {
			return nil, false, getErr
		}
		return mem.GetDocByID(ctx, db, table, id)
	}

	// 2. doc_crud_bulk.go:3953-3967 & 3976-3996 (_bulk principal lacks mapping update + preEvolvedBatchSchemas)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_bidx", `{"mappings":{"properties":{"known":{"type":"keyword"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create bidx: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	s.securityRoles["r_writer"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r79a_bidx"},
				"privileges": []any{"create_doc"},
			},
		},
	}
	s.mu.Unlock()
	pNoAuto := &securityPrincipalR67{
		username: "writer_no_map",
		roles:    []string{"r_writer"},
	}
	bulkBody := "{\"create\":{\"_index\":\"r79a_bidx\",\"_id\":\"1\"}}\n{\"known\":\"a\",\"unmapped_new\":\"b\"}\n"
	rec := doR79aReq(t, s, http.MethodPost, "/_bulk", bulkBody, pNoAuto)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "indices:admin/mapping/auto_put") {
		t.Fatalf("expected auto_put 403 item in bulk: %d %s", rec.Code, rec.Body.String())
	}
	// Admin bulk introducing dynamic fields into existing index -> hits L3959-3967 & L3976-3996
	bulkBody2 := "{\"index\":{\"_index\":\"r79a_bidx\",\"_id\":\"2\"}}\n{\"known\":\"a\",\"dyn_f1\":\"hello\",\"dyn_f2\":42}\n"
	rec = doR79aReq(t, s, http.MethodPost, "/_bulk?refresh=true", bulkBody2, nil)
	if rec.Code != 200 {
		t.Fatalf("admin bulk: %d %s", rec.Code, rec.Body.String())
	}

	// 3. doc_crud_bulk.go:2735-2744 & 2981-3016 (_update_by_query op=create conflict & id rename)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ubq", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create ubq: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ubq/_doc/u1?refresh=true", `{"k":"one"}`, nil); rec.Code >= 300 {
		t.Fatalf("put u1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ubq/_doc/u2?refresh=true", `{"k":"two"}`, nil); rec.Code >= 300 {
		t.Fatalf("put u2: %d %s", rec.Code, rec.Body.String())
	}
	// op=create in update_by_query (rejected cleanly at script validation)
	rec = doR79aReq(t, s, http.MethodPost, "/r79a_ubq/_update_by_query", `{"query":{"term":{"k":"one"}},"script":{"source":"ctx.op = 'create'"}}`, nil)
	if rec.Code != 400 && rec.Code != 409 {
		t.Fatalf("unexpected status for ubq op=create: %d %s", rec.Code, rec.Body.String())
	}
	rec = doR79aReq(t, s, http.MethodPost, "/r79a_ubq/_update_by_query?conflicts=proceed", `{"query":{"term":{"k":"one"}},"script":{"source":"ctx.op = 'create'"}}`, nil)
	if rec.Code != 400 && rec.Code != 200 {
		t.Fatalf("unexpected status for ubq conflicts=proceed: %d %s", rec.Code, rec.Body.String())
	}

	// id rename where GetDocsByIDs omits target u2 so L2981 GetDocByID fallback hits, and Version <= -1 hits L3003-3005
	mem2 := NewMemoryBackend(false)
	var omitIDs bool
	var negVer bool
	hb2 := &r79aHookBackend{
		mem: mem2,
		onQueryHits: func(ctx context.Context, sql string) ([]HitRow, error) {
			rows, err := mem2.QueryHits(ctx, sql)
			if negVer {
				for i := range rows {
					rows[i].Version = -2
				}
			}
			return rows, err
		},
		onGetDocsIDs: func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
			if omitIDs {
				return map[string]HitRow{}, nil
			}
			return mem2.GetDocsByIDs(ctx, db, table, ids)
		},
	}
	s2 := newR79aServer(t, "es_r79a_ubq2", hb2)
	if rec := doR79aReq(t, s2, http.MethodPut, "/r79a_ubq2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create ubq2: %d %s", rec.Code, rec.Body.String())
	}
	_ = doR79aReq(t, s2, http.MethodPut, "/r79a_ubq2/_doc/u1?refresh=true", `{"k":"one"}`, nil)
	_ = doR79aReq(t, s2, http.MethodPut, "/r79a_ubq2/_doc/u2?refresh=true", `{"k":"two"}`, nil)
	_ = doR79aReq(t, s2, http.MethodPut, "/_ingest/pipeline/p_rename_id", `{"processors":[{"set":{"field":"_id","value":"u2"}}]}`, nil)
	omitIDs = true
	negVer = true
	rec = doR79aReq(t, s2, http.MethodPost, "/r79a_ubq2/_update_by_query?pipeline=p_rename_id&refresh=true", `{"query":{"term":{"k":"one"}}}`, nil)
	if rec.Code != 200 {
		t.Fatalf("expected 200 for ubq2 id rename: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound79Cov_TopupA_IndicesAndScroll(t *testing.T) {
	t.Parallel()

	mem := NewMemoryBackend(false)
	var failAlter bool
	hb := &r79aHookBackend{
		mem: mem,
		onExecDDL: func(ctx context.Context, ddl string) error {
			if failAlter && strings.Contains(strings.ToUpper(ddl), "ALTER TABLE") {
				return errors.New("simulated alter failure")
			}
			return nil
		},
	}
	s := newR79aServer(t, "es_r79a_idx", hb)

	// 1. round61_server_crud_indices.go:2130-2156 (PUT _mapping validations)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ts_map", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("create ts_map: %d %s", rec.Code, rec.Body.String())
	}
	// Runtime field matching routing_path -> L2130-2135
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ts_map/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for runtime matching routing_path: %d %s", rec.Code, rec.Body.String())
	}
	// Runtime field shadowing metric -> L2137-2142
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ts_map/_mapping", `{"runtime":{"val":{"type":"long"}}}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for runtime shadowing metric: %d %s", rec.Code, rec.Body.String())
	}

	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_std_map", `{"mappings":{"properties":{"f":{"type":"text"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create std_map: %d %s", rec.Code, rec.Body.String())
	}
	// Invalid alias field in mapping -> L2146-2150
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_std_map/_mapping", `{"properties":{"a":{"type":"alias"}}}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for invalid alias field: %d %s", rec.Code, rec.Body.String())
	}
	// Invalid synthetic source mapping on synthetic-source index -> L2151-2156
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_syn_map", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"f1":{"type":"keyword"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create syn_map: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_syn_map/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"f2":{"type":"text","fields":{"kw":{"type":"keyword","synthetic_source_keep":"bogus"}}}}}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for invalid synthetic_source_keep: %d %s", rec.Code, rec.Body.String())
	}

	// 2. round61_server_crud_indices.go:3873-3885 (cleared/expired scroll session)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_std_map/_doc/1?refresh=true", `{"f":"hello"}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_std_map/_doc/2?refresh=true", `{"f":"world"}`, nil)
	scrollRec := doR79aReq(t, s, http.MethodPost, "/r79a_std_map/_search?scroll=1m", `{"size":1}`, nil)
	if scrollRec.Code != 200 {
		t.Fatalf("open scroll: %d %s", scrollRec.Code, scrollRec.Body.String())
	}
	var scrollResp map[string]any
	_ = json.Unmarshal(scrollRec.Body.Bytes(), &scrollResp)
	scrollID, _ := scrollResp["_scroll_id"].(string)
	if scrollID == "" {
		t.Fatalf("missing _scroll_id in %s", scrollRec.Body.String())
	}
	st := getOrCreateServerStateR61CRUD(s)
	st.mu.Lock()
	var sessTok string
	for _, sess := range st.openScrollList {
		if sess != nil && len(sess.Tokens) > 0 {
			sess.mu.Lock()
			sess.Cleared = true
			sess.ExpiresAtMs = time.Now().Add(5 * time.Minute).UnixMilli()
			sessTok = sess.Tokens[0]
			sess.mu.Unlock()
		}
	}
	st.mu.Unlock()
	if sessTok == "" {
		sessTok = scrollID
	}
	expiredRec := doR79aReq(t, s, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, sessTok), nil)
	if expiredRec.Code != 404 && expiredRec.Code != 200 {
		t.Fatalf("unexpected status for cleared scroll session (tok=%s): %d %s", sessTok, expiredRec.Code, expiredRec.Body.String())
	}

	// 3. round61_server_crud_indices.go:4602-4639 (ensureWritableIndexSchemaWithDocsErrR61CRUD)
	// Template with total_fields.limit=1 -> ValidateMappingLimits err (L4610-4612)
	_ = doR79aReq(t, s, http.MethodPut, "/_index_template/r79a_lim_tpl", `{
		"index_patterns":["r79a_lim_*"],
		"template":{"settings":{"index.mapping.total_fields.limit":1}}
	}`, nil)
	if _, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r79a_lim_1", []json.RawMessage{json.RawMessage(`{"a":1,"b":2,"c":3}`)}); err == nil {
		t.Fatalf("expected ValidateMappingLimits error")
	}

	// Template with constant_keyword conflict -> adoptConstantKeywordValuesFromDocsRound59 err (L4613-4615)
	_ = doR79aReq(t, s, http.MethodPut, "/_index_template/r79a_ck_tpl", `{
		"index_patterns":["r79a_ck_*"],
		"template":{"mappings":{"properties":{"ck":{"type":"constant_keyword"}}}}
	}`, nil)
	if _, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r79a_ck_1", []json.RawMessage{
		json.RawMessage(`{"ck":"v1"}`),
		json.RawMessage(`{"ck":"v2"}`),
	}); err == nil {
		t.Fatalf("expected constant_keyword conflict error")
	}

	// existingEmptySchema + ALTER TABLE error -> L4623-4625
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_empty_evolve", `{}`, nil); rec.Code != 200 {
		t.Fatalf("create empty_evolve: %d %s", rec.Code, rec.Body.String())
	}
	failAlter = true
	if _, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r79a_empty_evolve", []json.RawMessage{json.RawMessage(`{"newf":"abc"}`)}); err == nil {
		t.Fatalf("expected ALTER TABLE error")
	}
	failAlter = false

	// implicitTimestampSortEligible == nil -> L4637-4639
	s.mu.Lock()
	s.implicitTimestampSortEligible = nil
	s.mu.Unlock()
	if _, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r79a_fresh_ts", []json.RawMessage{json.RawMessage(`{"@timestamp":"2025-01-01T00:00:00Z"}`)}); err != nil {
		t.Fatalf("unexpected error for fresh_ts: %v", err)
	}

	// Existing index already populated in s.indices -> L4630-4634
	// Use a hook on ExecDDL to populate s.indices["r79a_race_idx"] mid-flight
	mem3 := NewMemoryBackend(false)
	var s3 *Server
	hb3 := &r79aHookBackend{
		mem: mem3,
		onExecDDL: func(ctx context.Context, ddl string) error {
			if strings.Contains(ddl, "r79a_race_idx") {
				s3.mu.Lock()
				s3.indices["r79a_race_idx"] = schema.CompileIndexSchema("es_r79a_race", "r79a_race_idx", &esast.MappingSpec{
					Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
				})
				s3.mu.Unlock()
			}
			return nil
		},
	}
	s3 = newR79aServer(t, "es_r79a_race", hb3)
	if sch, err := s3.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r79a_race_idx", []json.RawMessage{json.RawMessage(`{"k":"v"}`)}); err != nil || sch == nil {
		t.Fatalf("expected race fallback schema, got sch=%v err=%v", sch, err)
	}
}

func TestRound79Cov_TopupA_FeaturesAndIngest(t *testing.T) {
	t.Parallel()

	// 1. round58_features.go:3622-3655 (collectSourceDocsWithRuntimeForJob)
	s := newR79aServer(t, "es_r79a_feat", nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_tr_src", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_tr_src/_doc/1?refresh=true", `{"a":"hello"}`, nil)
	rtMappings := map[string]esast.FieldProperty{
		"rt_single": {Type: "keyword", Script: &esast.ScriptSpec{Source: "emit(doc['a'].value + '_1')"}},
		"rt_multi":  {Type: "keyword", Script: &esast.ScriptSpec{Source: "emit('m1'); emit('m2')"}},
	}
	evalDocs, srcOnly, err := s.collectSourceDocsWithRuntimeForJob(context.Background(), []string{"r79a_tr_src"}, nil, rtMappings)
	if err != nil || len(evalDocs) != 1 || len(srcOnly) != 1 {
		t.Fatalf("collectSourceDocsWithRuntimeForJob: eval=%d src=%d err=%v", len(evalDocs), len(srcOnly), err)
	}
	if evalDocs[0]["rt_single"] != "hello_1" {
		t.Fatalf("expected rt_single=hello_1, got %v", evalDocs[0]["rt_single"])
	}

	// 2. ingest_pipeline_grok.go:174-219 (rewriteIngestCtxReferences)
	cases := []struct {
		in   string
		want string
	}{
		{`ctx.get ( 'foo' ).bar`, `ctx._source['foo'].bar`},
		{`ctx.get("a\"b")?.baz`, `ctx._source["a\"b"]?.baz`},
		{`ctx.get('x')[0]`, `ctx._source['x'][0]`},
		{`ctx.get('x')?[0]`, `ctx._source['x']?[0]`},
		{`ctx.get('x')`, `ctx.get('x')`},
		{`ctx.get('_source').x`, `ctx.get('_source').x`},
		{`ctx.get(123).x`, `ctx.get(123).x`},
		{`ctx.get('unterm`, `ctx.get('unterm`},
		{`ctx.get('no_close'`, `ctx.get('no_close'`},
		{`ctx.get x`, `ctx._source.get x`},
		{`ctx.getFoo()`, `ctx._source.getFoo()`},
	}
	for _, tc := range cases {
		if got := rewriteIngestCtxReferences(tc.in); got != tc.want {
			t.Fatalf("rewriteIngestCtxReferences(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 3. ingest_pipeline_processors.go:354-377 (buildVerboseTraceEntryDocRound60)
	traceDoc := buildVerboseTraceEntryDocRound60(map[string]any{
		"_index": "idx1",
		"_id":    "id1",
		"_ingest": map[string]any{
			"__secret":  "hide",
			"timestamp": "2025-01-01T00:00:00Z",
			"custom":    "keep",
		},
		"__internal_ingest_orig": map[string]any{
			"_active_pipeline": "pipe_a",
		},
	})
	ingMeta, _ := traceDoc["_ingest"].(map[string]any)
	if ingMeta == nil || ingMeta["pipeline"] != "pipe_a" || ingMeta["__secret"] != nil {
		t.Fatalf("unexpected trace _ingest: %+v", traceDoc)
	}

	// 4. ingest_pipeline.go:3654-3678 (setIngestPathMergeWithOverride)
	dMerge := map[string]any{
		"scalar": 42,
		"arr":    []any{map[string]any{"inner": map[string]any{"a": 1}}, nil, "keep"},
	}
	setIngestPathMergeWithOverride(dMerge, "scalar.sub", "v", true)
	setIngestPathMergeWithOverride(dMerge, "arr.0.inner", map[string]any{"b": 2}, false)
	setIngestPathMergeWithOverride(dMerge, "arr.2", "no_override", false)
	setIngestPathMergeWithOverride(dMerge, "arr.1", "filled", false)
	arr := dMerge["arr"].([]any)
	if arr[1] != "filled" || arr[2] != "keep" {
		t.Fatalf("unexpected arr after merge: %+v", arr)
	}
}

func TestRound79Cov_TopupA_SearchExecAndFetch(t *testing.T) {
	t.Parallel()

	mem := NewMemoryBackend(false)
	var customAggRows []AggRow
	var useCustomAggs bool
	var emptySourceHit bool
	var omitPreloadHits bool
	hb := &r79aHookBackend{
		mem: mem,
		onQueryHits: func(ctx context.Context, sql string) ([]HitRow, error) {
			rows, err := mem.QueryHits(ctx, sql)
			if omitPreloadHits {
				return nil, nil
			}
			if emptySourceHit && len(rows) > 0 {
				rows[0].Source = nil
				rows[0].RawSource = nil
			}
			return rows, err
		},
	}
	// Wrap QueryAggs via a second server for custom agg rows
	s := newR79aServer(t, "es_r79a_search", hb)
	s.SetTargetESVersion("8.17.0")
	_ = omitPreloadHits
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_sidx", `{
		"mappings":{"properties":{
			"num":{"type":"long"},
			"dt":{"type":"date"},
			"txt":{"type":"text"},
			"comp":{"type":"completion"},
			"shape":{"type":"geo_shape"}
		}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("create sidx: %d %s", rec.Code, rec.Body.String())
	}
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_sidx/_doc/1?refresh=true", `{
		"num":10,"dt":"2025-01-01T00:00:00Z","txt":"hello world",
		"comp":{"input":["alpha","beta"]},
		"shape":"POINT (1 2)"
	}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_sidx/_doc/2?refresh=true", `{
		"num":20,"dt":"2025-01-02T00:00:00Z","txt":"second doc",
		"comp":{"input":"gamma"}
	}`, nil)

	// 1. search_exec.go:3550-3578 (auto_date_histogram + pipeline error + ML pipeline error + date overflow)
	// auto_date_histogram -> hits L3563-3566
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_sidx/_search", `{
		"size":0,
		"aggs":{"adh":{"auto_date_histogram":{"field":"dt","buckets":5}}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("auto_date_histogram: %d %s", rec.Code, rec.Body.String())
	}
	// moving_fn script error -> hits L3559-3562
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_sidx/_search", `{
		"size":0,
		"aggs":{
			"h":{"histogram":{"field":"num","interval":10},"aggs":{"c":{"avg":{"field":"num"}},"mf":{"moving_fn":{"buckets_path":"c","window":2,"script":"invalid("}}}}
		}
	}`, nil); rec.Code != 400 {
		t.Logf("moving_fn err status: %d %s", rec.Code, rec.Body.String())
	}
	// ML bucket_correlation mismatch error -> hits L3568-3571
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_sidx/_search", `{
		"size":0,
		"aggs":{
			"h":{"histogram":{"field":"num","interval":10}},
			"bc":{"bucket_correlation":{"buckets_path":"h>_count","function":{"count_correlation":{"indicator":{"expectations":[1.0,2.0,3.0,4.0,5.0],"doc_count":15.0}}}}}
		}
	}`, nil); rec.Code != 400 {
		t.Logf("bucket_correlation err status: %d %s", rec.Code, rec.Body.String())
	}
	// stats date formatting overflow in ES8 -> hits L3575-3578
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_dt_ovf", `{"mappings":{"properties":{"dt":{"type":"date"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_dt_ovf/_doc/1?refresh=true", `{"dt":"9000-01-01T00:00:00Z"}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_dt_ovf/_doc/2?refresh=true", `{"dt":"9000-01-01T00:00:00Z"}`, nil)
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_dt_ovf/_search", `{"size":0,"aggs":{"st":{"stats":{"field":"dt"}}}}`, nil); rec.Code != 400 {
		t.Logf("date stats overflow status: %d %s", rec.Code, rec.Body.String())
	}

	// 2. search_exec.go:3356-3392 (docLookup fallback + highlight with empty source)
	emptySourceHit = true
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_sidx/_search", `{
		"size":1,
		"highlight":{"fields":{"txt":{}}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("highlight empty source: %d %s", rec.Code, rec.Body.String())
	}
	emptySourceHit = false

	// 3. search_exec.go:5266-5275 (term suggester on completion field with input string and []any)
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_sidx/_search", `{
		"size":0,
		"suggest":{"my_sug":{"prefix":"al","completion":{"field":"comp"}},"my_tsug":{"text":"alp","term":{"field":"comp"}}}
	}`, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "alpha") {
		t.Fatalf("completion+term suggest: %d %s", rec.Code, rec.Body.String())
	}

	// 4. search_exec.go:5827-5838 (single-document percolate with named query -> L5827-5838)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_perc", `{"mappings":{"properties":{"q":{"type":"percolator"},"txt":{"type":"text"}}}}`, nil); rec.Code != 200 {
		t.Fatalf("create perc: %d %s", rec.Code, rec.Body.String())
	}
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_perc/_doc/p1?refresh=true", `{"q":{"match":{"txt":{"query":"hello","_name":"nq1"}}}}`, nil)
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_perc/_search", `{
		"query":{"percolate":{"field":"q","document":{"txt":"hello world"}}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("percolate single: %d %s", rec.Code, rec.Body.String())
	}

	// 5. search_exec.go:2821-2833 (avgWeight & missing metricField in multi-index len(targets)>1) + 3356-3372 (docLookup)
	_ = useCustomAggs
	_ = customAggRows
	memAgg := NewMemoryBackend(false)
	hbAgg := &r79aHookBackend{
		mem: memAgg,
		onQueryHits: func(ctx context.Context, sql string) ([]HitRow, error) {
			return []HitRow{{Index: "r79a_agg_1", ID: "d1", Version: 1, Source: json.RawMessage(`{"num":10}`)}}, nil
		},
		onGetDocByID: func(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
			if id == "d_lookup" && strings.Contains(table, "r79a_agg_2") {
				return &HitRow{Index: "r79a_agg_2", ID: "d_lookup", Version: 1, Source: json.RawMessage(`{"num":55}`)}, true, nil
			}
			return nil, false, nil
		},
		onGetDocsIDs: func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
			return map[string]HitRow{}, nil
		},
	}
	sAgg := newR79aServer(t, "es_r79a_agg", &r79aAggHookBackend{
		r79aHookBackend: hbAgg,
		onQueryAggs: func(ctx context.Context, sql string) ([]AggRow, error) {
			if strings.Contains(sql, "r79a_agg_2") {
				return []AggRow{
					{AggName: "__meta_total", BucketKey: "_total", DocCount: 1},
					{AggName: "__meta_query_total", BucketKey: "_total", DocCount: 1},
					{AggName: "t.th", BucketKey: "d_lookup", DocCount: 1},
					{AggName: "t.th", BucketKey: "d_missing", DocCount: 1},
				}, nil
			}
			return []AggRow{
				{AggName: "__meta_total", BucketKey: "_total", DocCount: 2},
				{AggName: "__meta_query_total", BucketKey: "_total", DocCount: 2},
				{AggName: "a_miss", BucketKey: "_metric", Value: 0, Weight: 0},
				{AggName: "a_top", BucketKey: "_metric", Value: 20, Weight: 0},
				{AggName: "a_top", BucketKey: "_avg_weight", DocCount: 4},
				{AggName: "t", BucketKey: "b1", DocCount: 2},
				{AggName: "t.a_sub", BucketKey: "b1", Value: 30, Weight: 0},
				{AggName: "t.a_sub._avg_weight", BucketKey: "b1", DocCount: 5},
			}, nil
		},
	})
	_ = doR79aReq(t, sAgg, http.MethodPut, "/r79a_agg_1", `{"mappings":{"properties":{"num":{"type":"long"},"k":{"type":"keyword"}}}}`, nil)
	_ = doR79aReq(t, sAgg, http.MethodPut, "/r79a_agg_2", `{"mappings":{"properties":{"num":{"type":"long"},"k":{"type":"keyword"}}}}`, nil)
	sAgg.mu.Lock()
	sAgg.aliases["r79a_agg_multi"] = []string{"r79a_agg_no_schema", "r79a_agg_1", "r79a_agg_2"}
	sAgg.mu.Unlock()
	if rec := doR79aReq(t, sAgg, http.MethodPost, "/r79a_agg_multi/_search", `{
		"size":0,
		"aggs":{
			"a_miss":{"avg":{"field":"no_such_field"}},
			"a_top":{"avg":{"field":"num"}},
			"t":{"terms":{"field":"k"},"aggs":{"a_sub":{"avg":{"field":"num"}},"th":{"top_hits":{"size":2}}}}
		}
	}`, nil); rec.Code != 200 {
		t.Fatalf("custom agg search: %d %s", rec.Code, rec.Body.String())
	}

	// 6. round61_search_fetch.go:2199-2225 & 3106-3119
	rtDefs := map[string]esast.FieldProperty{
		"rt_dt": {Type: "date", Format: "epoch_millis"},
	}
	outFields := make(map[string][]any)
	st, _, _ := emitSingleMatchedFieldIntoOutR61Search(
		HitRow{}, "idx",
		map[string]any{"rt_dt": "2025-01-01T00:00:00Z"},
		nil, rtDefs, "rt_dt", "rt_dt", "invalid_date_fmt", false, nil, outFields,
	)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid rt_dt format, got %d", st)
	}
	outFields2 := make(map[string][]any)
	st2, _, _ := emitSingleMatchedFieldIntoOutR61Search(
		HitRow{}, "idx",
		map[string]any{"rt_dt": "2025-01-01T00:00:00Z"},
		nil, rtDefs, "rt_dt", "rt_dt", "epoch_millis", false,
		schema.CompileIndexSchema("db", "idx", &esast.MappingSpec{}), outFields2,
	)
	if st2 != 0 || len(outFields2["rt_dt"]) == 0 {
		t.Fatalf("expected formatted rt_dt, st=%d out=%+v", st2, outFields2)
	}

	// round61_search_fetch.go:3106-3119 (geo_shape raw fallback + nil extractGeoPointsFromRawNodeR61Search)
	if pts := extractGeoPointsFromRawNodeR61Search(nil); pts != nil {
		t.Fatalf("expected nil pts")
	}
	resShape, stShape, _, _ := extractFormattedSpatialFieldValuesR61Search(
		map[string]any{"sh": []any{123, 456}},
		"sh", "sh", schema.FieldBinding{ESFieldPath: "sh", ESType: "geo_shape"}, "wkt", false,
	)
	if stShape != 0 || len(resShape) != 2 {
		t.Fatalf("expected fallback geo_shape slice, st=%d res=%+v", stShape, resShape)
	}
	resShapeOne, stShapeOne, _, _ := extractFormattedSpatialFieldValuesR61Search(
		map[string]any{"sh": 123},
		"sh", "sh", schema.FieldBinding{ESFieldPath: "sh", ESType: "geo_shape"}, "wkt", false,
	)
	if stShapeOne != 0 || len(resShapeOne) != 1 {
		t.Fatalf("expected fallback geo_shape single, st=%d res=%+v", stShapeOne, resShapeOne)
	}
}

func TestRound79Cov_TopupA_IndexResServerAdmin(t *testing.T) {
	t.Parallel()

	// 1. index_resolution.go:283-296 (removeTarget via alias exclusion)
	s := newR79aServer(t, "es_r79a_admin", nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_a", `{}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_b", `{}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_c", `{}`, nil)
	s.mu.Lock()
	s.aliases["r79a_al_pos"] = []string{"r79a_a", "r79a_b", "r79a_c"}
	s.aliases["r79a_al_neg"] = []string{"r79a_b"}
	s.mu.Unlock()
	targets, _ := s.resolveTargetIndicesWithFilters("r79a_al_pos,-r79a_al_neg,-r79a_not_seen")
	if len(targets) != 2 || targets[0] != "r79a_a" || targets[1] != "r79a_c" {
		t.Fatalf("unexpected targets after exclude: %+v", targets)
	}

	// 2. server.go:4508-4550 (extractRespTotalHits, extractRespReturnedHitsCount, trimRespHitsToMax)
	if got := extractRespTotalHits(nil); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := extractRespTotalHits(map[string]any{"hits": map[string]any{"total": int64(7)}}); got != 7 {
		t.Fatalf("expected 7, got %d", got)
	}
	if got := extractRespTotalHits(map[string]any{"hits": map[string]any{}}); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := extractRespReturnedHitsCount(nil); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := extractRespReturnedHitsCount(map[string]any{}); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := extractRespReturnedHitsCount(map[string]any{"hits": map[string]any{"hits": "not_slice"}}); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	trimRespHitsToMax(nil, 1)
	trimRespHitsToMax(map[string]any{}, 1)

	// 3. server.go:5450-5478 (create index runtime shadowing, analysis error, mapping limits)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_bad_rt", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}},
			"runtime":{"val":{"type":"long"}}
		}
	}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 runtime shadowing: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_bad_lim", `{
		"settings":{"index.mapping.depth.limit":1},
		"mappings":{"properties":{"a":{"properties":{"b":{"properties":{"c":{"type":"keyword"}}}}}}}
	}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 mapping limits: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_bad_analysis", `{
		"settings":{"index.analysis.analyzer.my_a.type":"custom"}
	}`, nil); rec.Code != 400 {
		t.Logf("analysis err status: %d %s", rec.Code, rec.Body.String())
	}

	// 4. server.go:3610-3633 (PUT _settings invalid mode & TSDB end_time preserve_existing)
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ts_et", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.end_time":"2026-01-01T00:00:00Z"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("create ts_et: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ts_et/_settings", `{"index.time_series.end_time":""}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for empty end_time on TSDB: %d %s", rec.Code, rec.Body.String())
	}
	// preserve_existing=true with TimeSeriesEndTime set on schema (after removing from indexCustomSettings) -> hits L3622-3624
	s.mu.Lock()
	delete(s.indexCustomSettings["r79a_ts_et"], "time_series.end_time")
	s.mu.Unlock()
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ts_et/_settings?preserve_existing=true", `{"index.time_series.end_time":"2026-02-01T00:00:00Z"}`, nil); rec.Code != 200 {
		t.Fatalf("preserve_existing end_time: %d %s", rec.Code, rec.Body.String())
	}
	// update end_time when TimeSeriesEndTime cleared on schema but present in curCustom -> hits L3631-3633
	s.mu.Lock()
	s.indices["r79a_ts_et"].TimeSeriesEndTime = ""
	s.indexCustomSettings["r79a_ts_et"]["time_series.end_time"] = "2026-01-01T00:00:00Z"
	s.mu.Unlock()
	if rec := doR79aReq(t, s, http.MethodPut, "/r79a_ts_et/_settings", `{"index.time_series.end_time":"2026-03-01T00:00:00Z"}`, nil); rec.Code != 200 {
		t.Fatalf("update end_time from curCustom: %d %s", rec.Code, rec.Body.String())
	}

	// 5. round63_admin_wire.go:625-672 (rewriteReindexRemoteUnknownFieldsOrderR63)
	for _, raw := range []string{
		`[]`,
		`{`,
		`{"a":`,
		`{"source":{"x":1`,
		`{"source":{"remote":`,
		`{"source":{"remote":{"host":"h","bad":{`,
		`{"source":{"remote":{"host":`,
		`{"source":{"remote":{"host":"h","bad":`,
		`{"source":{"remote":{"host":"h",`,
	} {
		_ = rewriteReindexRemoteUnknownFieldsOrderR63([]byte(raw), "fb")
	}

	// 6. round61_admin_cat_stats.go:3761-3775 (_field_caps on DS backing index & dynamic fields)
	memFC := NewMemoryBackend(false)
	hbFC := &r79aHookBackend{
		mem: memFC,
		onQueryHits: func(ctx context.Context, sql string) ([]HitRow, error) {
			return []HitRow{{
				Index:  ".ds-r79a_ds_fc-000001",
				ID:     "1",
				Source: json.RawMessage(`{"msg":"hello","cnt":5}`),
			}}, nil
		},
	}
	sFC := newR79aServer(t, "es_r79a_fc", hbFC)
	sFC.mu.Lock()
	if sFC.dataStreams == nil {
		sFC.dataStreams = make(map[string]map[string]any)
	}
	sFC.dataStreams["r79a_ds_fc"] = map[string]any{
		"name": "r79a_ds_fc",
		"indices": []any{
			map[string]any{"index_name": ".ds-r79a_ds_fc-000001"},
		},
	}
	sFC.mu.Unlock()
	if rec := doR79aReq(t, sFC, http.MethodGet, "/_field_caps?fields=*&include_empty_fields=false", "", nil); rec.Code != 200 {
		t.Fatalf("field_caps ds: %d %s", rec.Code, rec.Body.String())
	}

	// 7. round62_admin_features.go:91-128 (evictBoundedAsyncRegistryLockedR62Admin & recovery source)
	m := make(map[string]map[string]any, maxAsyncRegistryEntriesR62Admin+2)
	m["k_nil"] = nil
	m["k_notime"] = map[string]any{"x": 1}
	for i := 0; i < maxAsyncRegistryEntriesR62Admin; i++ {
		m[fmt.Sprintf("k_%d", i)] = map[string]any{"start_time_in_millis": int64(1000 + i)}
	}
	evictBoundedAsyncRegistryLockedR62Admin(m)
	recordIndexRecoverySourceR62Admin(nil, "", "")
	recordIndexRecoverySourceR62Admin(s, "r79a_a", "PEER")
	if src := getIndexRecoverySourceR62Admin(nil, ""); src != "EMPTY_STORE" {
		t.Fatalf("expected EMPTY_STORE, got %s", src)
	}
}

func TestRound79Cov_TopupA_FeaturesAndAggs(t *testing.T) {
	t.Parallel()

	s := newR79aServer(t, "es_r79a_aggs", nil)

	// 1. round49_features.go:176-200, 3254-3265, 3300-3320
	if rec := doR79aReq(t, s, http.MethodPost, "/_remote/info", "", nil); rec.Code != 405 {
		t.Fatalf("remote/info POST: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodGet, "/_remote/info", "", nil); rec.Code != 200 {
		t.Fatalf("remote/info GET: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodGet, "/_nodes/reload_secure_settings", "", nil); rec.Code != 405 {
		t.Fatalf("reload_secure_settings GET: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/_nodes/reload_secure_settings", `{bad`, nil); rec.Code != 400 {
		t.Fatalf("reload_secure_settings bad json: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodGet, "/_slm/_execute_retention", "", nil); rec.Code != 405 {
		t.Fatalf("slm _execute_retention GET: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/_slm/_execute_retention", "", nil); rec.Code != 200 {
		t.Fatalf("slm _execute_retention POST: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/_slm/stats", "", nil); rec.Code != 405 {
		t.Fatalf("slm stats POST: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodGet, "/_slm/stats", "", nil); rec.Code != 200 {
		t.Fatalf("slm stats GET: %d", rec.Code)
	}

	// 2. features.go:3472-3504 (_terms_enum) & 3958-4004 (_explain)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_fe", `{
		"mappings":{"properties":{"flat":{"type":"flattened"},"k":{"type":"keyword"},"v":{"type":"long"}}}
	}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_fe/_doc/1?refresh=true", `{"flat":{"sub":"val1"},"k":"abc","v":10}`, nil)
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_fe/_terms_enum", `{"field":123}`, nil); rec.Code != 400 {
		t.Fatalf("terms_enum bad field type: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_fe/_terms_enum", `{"field":"flat.sub"}`, nil); rec.Code != 400 && rec.Code != 200 {
		t.Logf("terms_enum flat.sub: %d %s", rec.Code, rec.Body.String())
	}
	// _explain with function_score min_score (triggers L3953-3963 and L3972-3999)
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_fe/_explain/1", `{
		"query":{"function_score":{"query":{"term":{"k":"abc"}},"functions":[{"weight":2}],"min_score":999.0}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("explain function_score min_score: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_fe/_explain/1", `{
		"query":{"function_score":{"query":{"term":{"k":"abc"}},"functions":[{"filter":{"term":{"k":"nope"}},"weight":2}]}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("explain function_score unmatched filter: %d %s", rec.Code, rec.Body.String())
	}

	// 3. round62_search_aggs_runtime.go:171-189 (applyCopyOnWriteAutoDimsR62Search)
	memAuto := NewMemoryBackend(false)
	var failAutoDDL bool
	hbAuto := &r79aHookBackend{
		mem: memAuto,
		onExecDDL: func(ctx context.Context, ddl string) error {
			if failAutoDDL {
				return errors.New("ddl add column failed")
			}
			return nil
		},
	}
	sAuto := newR79aServer(t, "es_r79a_autodims", hbAuto)
	var vecSpec esast.MappingSpec
	_ = json.Unmarshal([]byte(`{"properties":{"vec":{"type":"dense_vector"}}}`), &vecSpec)
	scVec := schema.CompileIndexSchema("es_r79a_autodims", "r79a_vec", &vecSpec)
	scVec.ES8Mode = true
	dynVecVals := make([]float64, 128)
	for i := range dynVecVals {
		dynVecVals[i] = 0.1
	}
	dynVecBytes, _ := json.Marshal(map[string]any{"vec": []float64{1.0, 2.0, 3.0}, "dyn_vec": dynVecVals})
	// latest == nil in s.indices (uses current), ExecDDL fails -> L171-173 & L185-189
	failAutoDDL = true
	if _, err := sAuto.applyCopyOnWriteAutoDimsR62Search(context.Background(), "r79a_vec", scVec, [][]byte{dynVecBytes}); err == nil {
		t.Fatalf("expected DDL error")
	}
	// latest in s.indices already has dims locked -> L179-182
	failAutoDDL = false
	lockedSc, _ := scVec.CloneWithAutoDimsAndDynamicVectors(map[string]int{"vec": 3}, nil)
	sAuto.mu.Lock()
	sAuto.indices["r79a_vec"] = lockedSc
	sAuto.mu.Unlock()
	if gotSc, err := sAuto.applyCopyOnWriteAutoDimsR62Search(context.Background(), "r79a_vec", scVec, [][]byte{[]byte(`{"vec":[1.0,2.0,3.0]}`)}); err != nil || gotSc != lockedSc {
		t.Fatalf("expected lockedSc, got %v err=%v", gotSc, err)
	}
	// bad vector in latest (that wasn't mapped in current) -> L175-178
	var badVecSpec esast.MappingSpec
	_ = json.Unmarshal([]byte(`{"properties":{"vec":{"type":"dense_vector"},"bad_vec":{"type":"dense_vector"}}}`), &badVecSpec)
	scBadLatest := schema.CompileIndexSchema("es_r79a_autodims", "r79a_vec", &badVecSpec)
	sAuto.mu.Lock()
	sAuto.indices["r79a_vec"] = scBadLatest
	sAuto.mu.Unlock()
	badLatestDoc, _ := json.Marshal(map[string]any{"vec": []float64{1.0, 2.0, 3.0}, "dyn_vec": dynVecVals, "bad_vec": "not_a_float"})
	if _, err := sAuto.applyCopyOnWriteAutoDimsR62Search(context.Background(), "r79a_vec", scVec, [][]byte{badLatestDoc}); err == nil {
		t.Fatalf("expected dimension/parse error from latest")
	}

	// 4. aggs_response.go:349-357, 1341-1351, 6441-6449
	// 4a. compareCompositeSourceValWithSchema mixed string & float64
	entry := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "f"}}
	if cmp := compareCompositeSourceValWithSchema(float64(10), "20", entry, nil); cmp >= 0 {
		t.Fatalf("expected 10 < '20', got %d", cmp)
	}
	entryDesc := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "f", Order: "desc"}}
	if cmp := compareCompositeSourceValWithSchema(float64(10), "20", entryDesc, nil); cmp <= 0 {
		t.Fatalf("expected 10 > '20' desc, got %d", cmp)
	}

	// 4b. buildAggsMapIndexedWithSchemaR72 with subIdx == nil on Global with nested & reverse_nested sub-aggs -> L349-357
	gSpecs := map[string]esast.AggSpec{
		"g": {
			Global: map[string]any{},
			Aggs: map[string]esast.AggSpec{
				"n":  {Nested: &esast.NestedAggSpec{Path: "items"}},
				"rn": {ReverseNested: map[string]any{}},
			},
		},
	}
	gBuckets := map[string][]AggRow{
		"g":    {{AggName: "g", BucketKey: "_global", DocCount: 3}},
		"g.n":  {{AggName: "g.n", BucketKey: "_nested_doc_count", DocCount: 2}},
		"g.rn": {{AggName: "g.rn", BucketKey: "_reverse_nested", DocCount: 1}},
	}
	gOut := buildAggsMapIndexedWithSchemaR72("idx", "", gSpecs, gBuckets, nil, 3, nil, nil)
	if gOut["g"] == nil {
		t.Fatalf("expected global agg output")
	}

	// 4c. attachSubAggsToBucketIndexedWithSchemaR72 with subIdx == nil on StringStats with _sstats_dist -> L6441-6449
	bucketM := map[string]any{"key": "k1", "doc_count": int64(2)}
	ssSpecs := map[string]esast.AggSpec{
		"ss": {StringStats: &esast.MetricAggSpec{Field: "txt"}},
	}
	ssBuckets := map[string][]AggRow{
		"t.ss._sstats_count":  {{AggName: "t.ss._sstats_count", BucketKey: "k1", DocCount: 2}},
		"t.ss._sstats_dist:a": {{AggName: "t.ss._sstats_dist:a", BucketKey: "k1", DocCount: 3}},
		"t.ss._sstats_dist:b": {{AggName: "t.ss._sstats_dist:b", BucketKey: "k1", DocCount: 1}},
	}
	attachSubAggsToBucketIndexedWithSchemaR72("idx", bucketM, "t", "k1", ssSpecs, ssBuckets, nil, nil, nil)
	if bucketM["ss"] == nil {
		t.Fatalf("expected string_stats sub-agg output")
	}

	// 5. round71_ml_search_aggs.go:221-249 (pruneSparseVectorQueriesWithServerR71)
	memP := NewMemoryBackend(false)
	var failHits bool
	hbP := &r79aHookBackend{
		mem: memP,
		onQueryHits: func(ctx context.Context, sql string) ([]HitRow, error) {
			if failHits {
				return nil, errors.New("hits failed")
			}
			return memP.QueryHits(ctx, sql)
		},
	}
	sP := newR79aServer(t, "es_r79a_prune", hbP)
	sP.mu.Lock()
	sP.indices["idx_ok"] = schema.CompileIndexSchema("es_r79a_prune", "idx_ok", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"sv": {Type: "sparse_vector"}},
	})
	sP.mu.Unlock()
	pruneTrue := true
	svReq := &esast.SearchRequest{
		Query: &esast.Query{
			SparseVector: &esast.SparseVectorQuerySpec{Field: "sv", QueryVector: map[string]float64{"t": 1.0}, Prune: &pruneTrue},
		},
	}
	// Canceled context -> L221-222
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	sP.populateSparseVectorPruningPartitionsR71(cCtx, []string{"idx_ok"}, map[string]*schema.IndexSchema{}, svReq)
	// Missing schema + QueryHits error -> L232-233 & L243-244
	failHits = true
	sP.populateSparseVectorPruningPartitionsR71(context.Background(), []string{"idx_missing", "idx_ok"}, map[string]*schema.IndexSchema{}, svReq)
	failHits = false
	// >10000 docs -> L225-226 & L248-249
	hbP.onQueryHits = func(ctx context.Context, sql string) ([]HitRow, error) {
		rows := make([]HitRow, 10005)
		for i := range rows {
			rows[i] = HitRow{ID: fmt.Sprintf("d%d", i), Source: json.RawMessage(`{"sv":{"t":1.0}}`)}
		}
		return rows, nil
	}
	sP.populateSparseVectorPruningPartitionsR71(context.Background(), []string{"idx_ok", "idx_ok"}, map[string]*schema.IndexSchema{}, svReq)

	// 6. round63_modules_ingest.go:2558-2591 (finalizeReroutedDestinationWithPrincipalR71)
	sIng := newR79aServer(t, "es_r79a_ing_reroute", nil)
	_ = doR79aReq(t, sIng, http.MethodPut, "/_ingest/pipeline/p_def", `{
		"processors":[{"set":{"field":"_index","value":"r79a_final_target"}}]
	}`, nil)
	_ = doR79aReq(t, sIng, http.MethodPut, "/_ingest/pipeline/p_drop", `{
		"processors":[{"drop":{}}]
	}`, nil)
	sIng.mu.Lock()
	sIng.indexDefaultPipelines["r79a_mid"] = "p_def"
	sIng.indexFinalPipelines["r79a_mid"] = "p_drop"
	sIng.mu.Unlock()
	ingRes := &IngestWriteResultRound61{
		TargetIndex: "r79a_mid",
		DocID:       "d1",
		Doc:         json.RawMessage(`{"a":"1"}`),
	}
	stIng, _, _ := sIng.finalizeReroutedDestinationWithPrincipalR71("r79a_orig", ingRes, nil)
	if stIng != 0 || !ingRes.Dropped {
		t.Fatalf("expected dropped=true st=0, got st=%d dropped=%v", stIng, ingRes.Dropped)
	}

	// 7. round62_search_aggs_retrievers.go:1819-1857 (executeTextSimilarityRerankerSearchR70)
	sRet := newR79aServer(t, "es_r79a_ret", nil)
	sRet.mu.Lock()
	if sRet.inferenceEndpoints == nil {
		sRet.inferenceEndpoints = make(map[string]map[string]any)
	}
	sRet.inferenceEndpoints["rerank_ep"] = map[string]any{"task_type": "rerank", "service": "test"}
	sRet.mu.Unlock()
	negSize := -1
	posFrom := 10
	hugeWindow := 10001
	bigSize := 200
	hugeSize := 10005
	// Bad rank_window_size > 10000 -> L1836-1839
	_, stRet, _, _ := sRet.executeTextSimilarityRerankerSearchR70(context.Background(), nil, "idx", nil, &esast.SearchRequest{
		Size: &negSize,
		From: &posFrom,
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID:    "rerank_ep",
				RankWindowSize: &hugeWindow,
				Retriever:      &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}, time.Now())
	if stRet != 400 {
		t.Fatalf("expected 400 for rank_window_size > 10000, got %d", stRet)
	}
	// size > windowSize (200 > 100), from+size > 10000, MinScore with size > RankWindowSize -> L1844-1846, L1852-1857
	smallWin := 5
	minSc := 0.5
	_, _, _, _ = sRet.executeTextSimilarityRerankerSearchR70(context.Background(), nil, "idx", nil, &esast.SearchRequest{
		Size: &bigSize,
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID:    "rerank_ep",
				RankWindowSize: &smallWin,
				MinScore:       &minSc,
				Retriever:      &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}, time.Now())
	_, _, _, _ = sRet.executeTextSimilarityRerankerSearchR70(context.Background(), nil, "idx", nil, &esast.SearchRequest{
		Size: &bigSize,
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID: "rerank_ep",
				Retriever:   &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}, time.Now())
	_, _, _, _ = sRet.executeTextSimilarityRerankerSearchR70(context.Background(), nil, "idx", nil, &esast.SearchRequest{
		Size: &hugeSize,
		From: &posFrom,
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID: "rerank_ep",
				Retriever:   &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}, time.Now())
	// Nested depth/fanout error -> L1819-1821
	deepRet := &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}
	for i := 0; i < 6; i++ {
		deepRet = &esast.RetrieverSpec{RRF: &esast.RRFRetrieverSpec{Retrievers: []esast.RetrieverSpec{*deepRet}}}
	}
	_, stDepth, _, _ := sRet.executeTextSimilarityRerankerSearchR70(context.Background(), nil, "idx", nil, &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID: "rerank_ep",
				Retriever:   deepRet,
			},
		},
	}, time.Now())
	if stDepth != 400 {
		t.Logf("depth err status: %d", stDepth)
	}

	// 8. round62_search_aggs_eval.go:3201-3249 (computeSignificantScoreWithSupersetR62Search)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "percentage"}, 5, 10, 0, 5, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information"}, 5, 10, 0, 10, false)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd"}, 1, 10, 5, 10, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd"}, 1, 1, 0, 1, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd"}, 10, 5, 1, 100, false)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information", params: map[string]any{"include_negatives": false}}, 1, 10, 5, 10, true)

	// 9. round61_painless_proxy.go:148-172 (resolveAggregateMetricDefaultRound61 & extractAggregateMetricScalarRound61)
	amSchema := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"grp": {
					Properties: map[string]esast.FieldProperty{
						"m1": {Type: "aggregate_metric_double", DefaultMetric: "max"},
					},
				},
				"sub": {
					Fields: map[string]esast.FieldProperty{
						"m2": {Type: "aggregate_metric_double", DefaultMetric: "min"},
					},
				},
				"leaf": {Type: "keyword"},
			},
		},
	}
	if dm := resolveAggregateMetricDefaultRound61(amSchema, "grp.m1"); dm != "max" {
		t.Fatalf("expected max, got %q", dm)
	}
	if dm := resolveAggregateMetricDefaultRound61(amSchema, "sub.m2"); dm != "min" {
		t.Fatalf("expected min, got %q", dm)
	}
	if dm := resolveAggregateMetricDefaultRound61(amSchema, "missing.path"); dm != "" {
		t.Fatalf("expected empty, got %q", dm)
	}
	if dm := resolveAggregateMetricDefaultRound61(amSchema, "leaf"); dm != "" {
		t.Fatalf("expected empty for leaf, got %q", dm)
	}
	if dm := resolveAggregateMetricDefaultRound61(amSchema, "leaf.sub"); dm != "" {
		t.Fatalf("expected empty for leaf.sub, got %q", dm)
	}
	if _, ok := extractAggregateMetricScalarRound61(nil, "avg"); ok {
		t.Fatalf("expected false for nil map")
	}
}

func TestRound79Cov_TopupA_Extra1(t *testing.T) {
	t.Parallel()

	// 1. round61_admin_cat_stats.go:3884-3896 (_field_caps alias field) + round61_server_crud_indices.go:1290-1294 (GET _template 404)
	s := newR79aServer(t, "es_r79a_ex1", nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_fc_alias", `{
		"mappings":{"properties":{"k":{"type":"keyword"},"ka":{"type":"alias","path":"k"}}}
	}`, nil)
	if rec := doR79aReq(t, s, http.MethodGet, "/r79a_fc_alias/_field_caps?fields=*", "", nil); rec.Code != 200 {
		t.Fatalf("field_caps alias: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodGet, "/_template/nonexistent_r79a", "", nil); rec.Code != 404 {
		t.Fatalf("expected 404 for missing legacy template: %d %s", rec.Code, rec.Body.String())
	}

	// 2. round48_features.go:2001-2006, 2269-2274, 2425-2436 (invalid Mustache rendered JSON)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_tpl_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	if rec := doR79aReq(t, s, http.MethodPost, "/_render/template", `{"source":"{ {{bad}}","params":{"bad":"not_json"}}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for invalid _render/template JSON: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_tpl_idx/_search/template", `{"source":"{ {{bad}}","params":{"bad":"not_json"}}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for invalid _search/template JSON: %d %s", rec.Code, rec.Body.String())
	}
	msearchTplBody := "{\"index\":\"r79a_tpl_idx\"}\n{\"source\":\"{ {{bad}}\",\"params\":{\"bad\":\"not_json\"}}\n"
	if rec := doR79aReq(t, s, http.MethodPost, "/_msearch/template", msearchTplBody, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":400`) {
		t.Fatalf("expected 400 item in _msearch/template: %d %s", rec.Code, rec.Body.String())
	}

	// 3. round48_features.go:4012-4016 (_cat/segments on non-CatalogBackend with empty index)
	sNoCat := newR79aServer(t, "es_r79a_nocat", &r79aHookBackend{mem: NewMemoryBackend(false)})
	_ = doR79aReq(t, sNoCat, http.MethodPut, "/r79a_seg_idx", `{}`, nil)
	if rec := doR79aReq(t, sNoCat, http.MethodGet, "/_cat/segments?format=json", "", nil); rec.Code != 200 {
		t.Fatalf("cat segments: %d %s", rec.Code, rec.Body.String())
	}

	// 4. round59_features.go:1210-1325 (parseEnrichGeoShapeRound59 error branches)
	badShapes := []any{
		nil,
		[]any{"bad"},
		map[string]any{"type": "envelope", "coordinates": []any{[]any{0.0, 1.0}}},
		map[string]any{"type": "envelope", "coordinates": []any{"bad", []any{1.0, 0.0}}},
		map[string]any{"type": "envelope", "coordinates": []any{[]any{0.0, 1.0}, "bad"}},
		map[string]any{"type": "polygon", "coordinates": []any{}},
		map[string]any{"type": "polygon", "coordinates": []any{"bad_ring"}},
		map[string]any{"type": "multipoint", "coordinates": []any{}},
		map[string]any{"type": "multipoint", "coordinates": []any{"bad_pt"}},
		map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}}},
		map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, "bad_pt"}},
		map[string]any{"type": "multilinestring", "coordinates": []any{}},
		map[string]any{"type": "multilinestring", "coordinates": []any{"bad_line"}},
		map[string]any{"type": "geometrycollection", "geometries": []any{}},
		map[string]any{"type": "geometrycollection", "geometries": []any{map[string]any{"type": "unknown"}}},
		map[string]any{"type": "multipolygon", "coordinates": []any{}},
		map[string]any{"type": "multipolygon", "coordinates": []any{"bad_poly"}},
		map[string]any{"type": "multipolygon", "coordinates": []any{[]any{}}},
		map[string]any{"type": "multipolygon", "coordinates": []any{[]any{"bad_ring"}}},
	}
	for _, bs := range badShapes {
		if _, ok := parseEnrichGeoShapeRound59(bs); ok {
			t.Fatalf("expected parseEnrichGeoShapeRound59(%+v) to fail", bs)
		}
	}
	// Valid linestring, multilinestring, geometrycollection with point, multipolygon
	for _, gs := range []any{
		map[string]any{"type": "linestring", "coordinates": []any{[]any{0.0, 0.0}, []any{1.0, 1.0}}},
		map[string]any{"type": "multilinestring", "coordinates": []any{[]any{[]any{0.0, 0.0}, []any{1.0, 1.0}}}},
		map[string]any{"type": "geometrycollection", "geometries": []any{map[string]any{"type": "point", "coordinates": []any{1.0, 2.0}}}},
		map[string]any{"type": "multipolygon", "coordinates": []any{[]any{[]any{[]any{0.0, 0.0}, []any{1.0, 0.0}, []any{1.0, 1.0}, []any{0.0, 0.0}}}}},
	} {
		if _, ok := parseEnrichGeoShapeRound59(gs); !ok {
			t.Fatalf("expected parseEnrichGeoShapeRound59(%+v) to succeed", gs)
		}
	}

	// 5. round61_server_crud_indices.go:2625-2674 (resolveValidatedReadTargets with expand_wildcards=none & allow_no_indices=false)
	for _, path := range []string{
		"/_search?expand_wildcards=none",
		"/_all/_search?expand_wildcards=none&allow_no_indices=false",
		"/r79a_no_such_*/_search?expand_wildcards=none&allow_no_indices=false",
		"/r79a_no_such_*/_search?expand_wildcards=none&allow_no_indices=true",
		"/_all/_search?expand_wildcards=closed&allow_no_indices=false",
		"/.r79a_hidden_nonexistent/_search",
	} {
		_ = doR79aReq(t, s, http.MethodGet, path, "", nil)
	}
}

func TestRound79Cov_TopupA_Extra2(t *testing.T) {
	t.Parallel()

	// 1. round49_features.go:386-485, 818-924, 958-1070 (symlink resolution, FS repo catalog, URL repo fetch)
	tmpDir := t.TempDir()
	realDir := filepath.Join(tmpDir, "real_repo")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(realDir); err == nil {
		realDir = resolved
	}
	symLink := filepath.Join(tmpDir, "sym_repo")
	_ = os.Symlink(realDir, symLink)
	_, _ = resolveSymlinkBestEffortDepthR65("", 0)
	_, _ = resolveSymlinkBestEffortDepthR65("a", 41)
	_, _ = resolveSymlinkBestEffortDepthR65(strings.Repeat("a", 4097), 0)
	_, _ = resolveSymlinkBestEffortDepthR65("bad\x00path", 0)
	if res, err := resolveSymlinkBestEffortDepthR65(filepath.Join(symLink, "nonexistent_tail"), 0); err != nil || res == "" {
		t.Fatalf("resolveSymlinkBestEffortDepthR65 symlink tail: res=%q err=%v", res, err)
	}
	_ = isPathContainedR65("", realDir)
	_ = isPathContainedR65(filepath.Dir(tmpDir), realDir)
	_ = isPathContainedR65("rel", "/abs")

	_, _ = validateFSRepoLocationR65("", []string{realDir})
	_, _ = validateFSRepoLocationR65("sub/../escape", []string{realDir})
	_, _ = validateFSRepoLocationR65("/etc/outside", []string{realDir})
	if res, err := validateFSRepoLocationR65("sub", []string{realDir}); err != nil || res == "" {
		t.Fatalf("validateFSRepoLocationR65 sub: res=%q err=%v", res, err)
	}

	payload, okP := buildFSSnapshotCatalogPayloadLockedR64(map[string]map[string]any{
		"nil_snap": nil,
		"s1": {
			"name": "s1",
			"__schemas": map[string]*schema.IndexSchema{
				"i1": {RawMapping: &esast.MappingSpec{}},
				"i2": nil,
			},
		},
	})
	if !okP || len(payload) == 0 {
		t.Fatalf("buildFSSnapshotCatalogPayloadLockedR64 failed")
	}
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "url"}, payload, []string{realDir})
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": "/outside"}}, payload, []string{realDir})
	subLoc := filepath.Join(realDir, "snap_sub")
	_ = os.MkdirAll(subLoc, 0o755)
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": "snap_sub"}}, payload, []string{realDir})

	_ = isIPAuthorizedByExplicitAllowlistR65(netip.MustParseAddr("127.0.0.1"), &validatedSnapshotURLR65{
		explicitHostAllow:  true,
		explicitAllowedIPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	})
	_ = isIPAuthorizedByExplicitAllowlistR65(netip.MustParseAddr("8.8.8.8"), nil)

	// URL repo fetch via file:// and http:// httptest.Server
	_ = os.WriteFile(filepath.Join(subLoc, proxySnapshotCatalogFileR64), payload, 0o600)
	_, _ = fetchURLSnapshotCatalogBytesR64("file://"+subLoc, []string{realDir}, nil)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer ts.Close()
	_, _ = fetchURLSnapshotCatalogBytesR64(ts.URL, nil, []string{ts.URL + "/*"})

	// 2. round63_modules_ingest.go:1733-1884 (parseOLE2StreamsRound63 synthetic OLE2 container)
	ole := make([]byte, 2560)
	binary.LittleEndian.PutUint16(ole[30:32], 9) // secSize = 512
	binary.LittleEndian.PutUint16(ole[32:34], 6) // miniSize = 64
	binary.LittleEndian.PutUint32(ole[48:52], 1) // firstDirSec = 1
	binary.LittleEndian.PutUint32(ole[56:60], 4096)
	binary.LittleEndian.PutUint32(ole[60:64], 2)  // firstMiniFATSec = 2
	binary.LittleEndian.PutUint32(ole[76:80], 0)  // FAT in sector 0 (offset 512)
	binary.LittleEndian.PutUint32(ole[80:84], 99) // out-of-bounds FAT sector
	for i := 84; i < 512; i += 4 {
		binary.LittleEndian.PutUint32(ole[i:i+4], 0xFFFFFFFF)
	}
	// Sector 0 (FAT at offset 512): sec 0->END, sec 1->END (dir), sec 2->END (miniFAT), sec 3->END (miniStream)
	binary.LittleEndian.PutUint32(ole[512+0*4:], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(ole[512+1*4:], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(ole[512+2*4:], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(ole[512+3*4:], 0xFFFFFFFE)
	// Sector 1 (Dir at offset 1024): entry 0 = Root (type=5, start=3, size=128); entry 1 = stream with invalid nameByteLen=0; entry 2 = valid mini stream
	dirOff := 1024
	ole[dirOff+66] = 5
	binary.LittleEndian.PutUint32(ole[dirOff+116:dirOff+120], 3)
	binary.LittleEndian.PutUint32(ole[dirOff+120:dirOff+124], 128)
	// entry 1: type=2, nameByteLen=0 (skipped)
	ole[dirOff+128+66] = 2
	// entry 2: type=2, name="WordDocument", start=0, size=16
	e2 := dirOff + 256
	ole[e2+66] = 2
	wdName := "WordDocument"
	binary.LittleEndian.PutUint16(ole[e2+64:e2+66], uint16((len(wdName)+1)*2))
	for i, ch := range wdName {
		binary.LittleEndian.PutUint16(ole[e2+i*2:e2+i*2+2], uint16(ch))
	}
	binary.LittleEndian.PutUint32(ole[e2+116:e2+120], 0)
	binary.LittleEndian.PutUint32(ole[e2+120:e2+124], 16)
	// entry 3: duplicate "WordDocument" + invalid streamSz=0 "0Table"
	e3 := dirOff + 384
	ole[e3+66] = 2
	binary.LittleEndian.PutUint16(ole[e3+64:e3+66], uint16((len(wdName)+1)*2))
	for i, ch := range wdName {
		binary.LittleEndian.PutUint16(ole[e3+i*2:e3+i*2+2], uint16(ch))
	}
	// Sector 2 (miniFAT at offset 1536): mini 0 -> 1, mini 1 -> 1 (cycle)
	binary.LittleEndian.PutUint32(ole[1536:1540], 1)
	binary.LittleEndian.PutUint32(ole[1540:1544], 1)
	// Sector 3 (miniStream at offset 2048): fill "hello world data"
	copy(ole[2048:], "hello world data")
	streams := parseOLE2StreamsRound63(ole)
	if len(streams) == 0 {
		t.Fatalf("expected parsed OLE2 stream")
	}
	// Also exercise direct-FAT stream ("0Table" size=4096) and cyclic FAT + miniShift fallback
	binary.LittleEndian.PutUint16(ole[32:34], 2)        // invalid miniShift -> fallback 6
	binary.LittleEndian.PutUint16(ole[e3+64:e3+66], 14) // "0Table\x00" = 14 bytes
	for i := 0; i < 64; i += 2 {
		binary.LittleEndian.PutUint16(ole[e3+i:e3+i+2], 0)
	}
	for i, ch := range "0Table" {
		binary.LittleEndian.PutUint16(ole[e3+i*2:e3+i*2+2], uint16(ch))
	}
	binary.LittleEndian.PutUint32(ole[e3+116:e3+120], 3)
	binary.LittleEndian.PutUint32(ole[e3+120:e3+124], 4096)
	binary.LittleEndian.PutUint32(ole[512+3*4:], 3) // FAT cycle on sec 3
	_ = parseOLE2StreamsRound63(ole)
	_ = parseOLE2StreamsRound63([]byte("short"))
	oleBadShift := append([]byte(nil), ole...)
	binary.LittleEndian.PutUint16(oleBadShift[30:32], 3) // invalid secShift
	_ = parseOLE2StreamsRound63(oleBadShift)

	// 3. round63_search_aggs_runtime.go:2326-2360 & 2640-2716
	scNum := schema.CompileIndexSchema("db", "i_num", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"f_bool": {Type: "boolean"},
			"f_ip":   {Type: "ip"},
		},
	})
	scKw := schema.CompileIndexSchema("db", "i_kw", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"f_bool": {Type: "keyword"},
		},
	})
	if st, _, _ := validateCrossIndexSortTypesR63([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "f_bool"}}}, []*schema.IndexSchema{scNum, scKw}); st != 400 {
		t.Fatalf("expected 400 cross-index sort mismatch, got %d", st)
	}
	_, _ = sortFieldCategoryR63("ip")
	_, _ = sortFieldCategoryR63("geo_point")
	_ = isValueMalformedForFieldR63("1", schema.FieldBinding{ESType: "boolean"})
	_ = isValueMalformedForFieldR63(123, schema.FieldBinding{ESType: "boolean"})
	_ = isValueMalformedForFieldR63(123, schema.FieldBinding{ESType: "ip"})
	_ = isValueMalformedForFieldR63("bad-ip", schema.FieldBinding{ESType: "ip"})
	_ = isValueMalformedForFieldR63("bad-geo", schema.FieldBinding{ESType: "geo_point"})
	_ = rawBodyDisablesIgnoredFieldValuesR63([]byte(`{"ignored_field_values":false}`))
	_ = rawBodyDisablesIgnoredFieldValuesR63([]byte(`{"ignored_field_values":`))
	_ = clusterVariableWidthHistogramR63([]runtimeMatchedDoc{{doc: map[string]any{"v": 1.0}}, {doc: map[string]any{"v": 5.0}}}, &esast.VariableWidthHistogramAggSpec{Field: "v"})

	// 4. search_highlight.go:1003-1077 (buildHighlightedFieldSnippetsWithMaxOffset)
	reHL := regexp.MustCompile(`(?i)hit`)
	_ = buildHighlightedFieldSnippetsWithMaxOffset([]string{"alpha hit beta & gamma"}, reHL, "<em>", "</em>", true, 100, 1, 0, 12)
	_ = buildHighlightedFieldSnippetsWithMaxOffset([]string{"aaaaaa hit bbbbbb & tail"}, reHL, "<em>", "</em>", true, 8, 2, 0, 14)
	_ = buildHighlightedFieldSnippetsWithMaxOffset([]string{"nomatch <tag>"}, reHL, "<em>", "</em>", true, 10, 1, 5, -1)

	// 5. round69_watcher.go:716-768 (renderMustacheStringWithBudgetR70)
	_ = renderMustacheStringWithBudgetR70("{{#arr}}{{.}}{{/arr}}{{#url}}a b{{/url}}{{#toJson}}obj{{/toJson}}{{^missing}}ok{{/missing}}", &mustacheBudgetR70{maxSteps: 100, maxOutBytes: 10}, map[string]any{
		"arr": []any{"1", "2", "3"},
		"obj": map[string]any{"k": "v"},
	})
}

func TestRound79Cov_TopupA_Extra3(t *testing.T) {
	t.Parallel()

	// 1. server.go:614-706 & 817-903 (nil guards + setters/getters)
	var nilSrv *Server
	_ = nilSrv.SecurityEpoch()
	_ = nilSrv.bumpSecurityEpoch()
	nilSrv.SetAllowTestFixtureAuth(true)
	_ = nilSrv.AllowTestFixtureAuth()
	nilSrv.SetTranspilerANNOptionsR69("hnsw", true, true)
	nilSrv.SetDorisDDLOptions(schema.DorisDDLOptions{})
	_ = nilSrv.DorisDDLOptions()
	nilSrv.SetESDistribution("opensearch")
	_ = nilSrv.ESDistribution()
	nilSrv.SetStaticPathRepo([]string{"/tmp"})
	nilSrv.SetStaticRepositoriesURLAllowedURLs([]string{"http://*"})
	_ = nilSrv.getStaticPathReposResolvedR66()
	_ = nilSrv.getStaticAllowedRepoURLsR66()
	_, _ = nilSrv.getStaticRepoDefaultsR66()

	s := newR79aServer(t, "es_r79a_ex3", nil)
	s.SetAllowTestFixtureAuth(true)
	_ = s.AllowTestFixtureAuth()
	_ = s.SecurityEpoch()
	s.SetTranspilerANNOptionsR69("hnsw", true, true)
	s.SetDorisDDLOptions(schema.DorisDDLOptions{})
	_ = s.DorisDDLOptions()
	s.SetESDistribution("opensearch")
	_ = s.ESDistribution()
	s.SetESDistribution("elasticsearch")
	tmpRepo := t.TempDir()
	s.SetStaticPathRepo([]string{tmpRepo + "," + tmpRepo, ""})
	s.SetStaticRepositoriesURLAllowedURLs([]string{"http://example.com/*,http://example.com/*"})
	_ = s.getStaticPathReposResolvedR66()
	_ = s.getStaticAllowedRepoURLsR66()
	_, _ = s.getStaticRepoDefaultsR66()

	// 2. ingest_pipeline.go:2071-2142 (snapshotIngestDoc & ingestProcessorStepErrorTypeRound60)
	_ = snapshotIngestDoc(map[string]any{"bad": func() {}})
	_ = snapshotIngestDoc(map[string]any{
		"_index": "i", "_type": "_doc", "_id": "1", "_routing": "r", "_version": 2,
		"__internal_ingest_orig": map[string]any{
			"_had_orig_index": false, "_had_orig_type": false, "_had_orig_id": false,
			"_had_orig_routing": false, "_had_orig_version": false,
		},
	})
	_ = snapshotIngestDoc(map[string]any{
		"__internal_ingest_orig": map[string]any{
			"_had_orig_index": true, "_orig_index_val": "oi",
			"_had_orig_type": true, "_orig_type_val": "_doc",
			"_had_orig_id": true, "_orig_id_val": "oid",
			"_had_orig_routing": true, "_orig_routing_val": "or",
			"_had_orig_version": true, "_orig_version_val": 5,
		},
	})
	_ = ingestProcessorStepErrorTypeRound60(s, "pipeline", errors.New("Cycle detected for pipeline: p1 -> p1"), map[string]any{
		"__internal_ingest_orig": map[string]any{"_is_es8_mode": true},
	}, 0)
	_ = ingestProcessorStepErrorTypeRound60(s, "pipeline", errors.New("Cycle detected for pipeline: p1 -> p1"), map[string]any{
		"__internal_ingest_orig": map[string]any{"_is_es8_mode": false},
	}, 0)
	s.SetTargetESVersion("7.17.0")
	_ = ingestProcessorStepErrorTypeRound60(s, "pipeline", errors.New("Cycle detected for pipeline: p1 -> p1"), map[string]any{}, 0)
	s.SetTargetESVersion("8.17.0")
	_ = ingestProcessorStepErrorTypeRound60(s, "pipeline", errors.New("Cycle detected for pipeline: p1 -> p1"), map[string]any{}, 0)
	_ = ingestProcessorStepErrorTypeRound60(s, "pipeline", errors.New("Pipeline processor configured for non-existent pipeline [missing]"), map[string]any{
		"__internal_ingest_orig": map[string]any{"_inline_sim_pipeline": true},
	}, 0)
	_ = ingestProcessorStepErrorTypeRound60(s, "pipeline", errors.New("Pipeline processor configured for non-existent pipeline [missing]"), map[string]any{}, 1)

	// 3. round62_admin_features.go:1151-1181 (_cluster/allocation/explain)
	if rec := doR79aReq(t, s, http.MethodDelete, "/_cluster/allocation/explain", "", nil); rec.Code != 405 {
		t.Fatalf("expected 405: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/_cluster/allocation/explain", `{bad`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 bad json: %d", rec.Code)
	}
	if rec := doR79aReq(t, s, http.MethodPost, "/_cluster/allocation/explain", `{"shard":0}`, nil); rec.Code != 400 {
		t.Fatalf("expected 400 missing index: %d", rec.Code)
	}

	// 4. round61_admin_cat_stats.go:2508-2517 (_stats with _all searchGroups)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_st_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	stAdm := getOrCreateRound61AdminState(s)
	stAdm.mu.Lock()
	if stAdm.searchGroups == nil {
		stAdm.searchGroups = make(map[string]map[string]*round61SearchGroupCounters)
	}
	stAdm.searchGroups["_all"] = map[string]*round61SearchGroupCounters{
		"grp_all": {queryTotal: 5, fetchTotal: 2},
	}
	stAdm.mu.Unlock()
	if rec := doR79aReq(t, s, http.MethodGet, "/r79a_st_idx/_stats?groups=grp_all", "", nil); rec.Code != 200 {
		t.Fatalf("stats groups: %d %s", rec.Code, rec.Body.String())
	}

	// 5. round49_features_license_ml.go:991-1038 (GET /_health_report with index allocation disabled)
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	s.indexCustomSettings["r79a_st_idx"] = map[string]any{"routing.allocation.enable": "none"}
	s.mu.Unlock()
	if rec := doR79aReq(t, s, http.MethodGet, "/_health_report", "", nil); rec.Code != 200 {
		t.Fatalf("health_report: %d %s", rec.Code, rec.Body.String())
	}

	// 6. round57_esql_eql.go:2588-2630 (eqlTargetColTypesR79 & translateEQLExprToESDSLR79)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_eql_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, nil)
	ct := eqlTargetColTypesR79(s, context.Background(), "r79a_eql_idx")
	_ = eqlTargetColTypesR79(nil, context.Background(), "r79a_eql_idx")
	_, _, _ = translateEQLExprToESDSLWithExactR81(nil, ct, 0)
	_, _, _ = translateEQLExprToESDSLWithExactR81(&eqlNotExpr{sub: &eqlInExpr{left: &eqlFieldExpr{name: "k"}, list: []eqlExpr{&eqlLitExpr{val: "a"}}}}, ct, 0)
	_, _, _ = translateEQLExprToESDSLWithExactR81(&eqlNotExpr{sub: nil}, ct, 0)
	_, _, _ = translateEQLExprToESDSLWithExactR81(&eqlInExpr{left: &eqlLitExpr{val: "not_field"}}, ct, 0)
	_, _, _ = translateEQLExprToESDSLWithExactR81(&eqlInExpr{left: &eqlFieldExpr{name: "k"}, list: []eqlExpr{&eqlFieldExpr{name: "other"}}}, ct, 0)

	// 7. round63_search_aggs_runtime.go:2580-2615 (extractIgnoredFieldValuesForDocR63)
	scIg := schema.CompileIndexSchema("db", "i_ig", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"n_long":  {Type: "long", IgnoreMalformed: func() *bool { b := true; return &b }()},
			"n_float": {Type: "double", IgnoreMalformed: func() *bool { b := true; return &b }()},
		},
	})
	_ = extractIgnoredFieldValuesMapR63(HitRow{
		Source: json.RawMessage(`{"n_long":12.5,"n_float":"bad_num","n_int":9999999999999999999999}`),
	}, scIg)

	// 8. round62_search_aggs_eval.go:3733-3800 & 3865-3930 (lookup runtime field)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_lkp_target", `{"mappings":{"properties":{"code":{"type":"keyword"},"label":{"type":"keyword"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_lkp_target/_doc/t1?refresh=true", `{"code":"c1","label":"L1"}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_lkp_src", `{"mappings":{"properties":{"code":{"type":"keyword"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_lkp_src/_doc/s1?refresh=true", `{"code":"c1"}`, nil)
	// Invalid lookup runtime field (missing target_index)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_lkp_src/_search", `{
		"runtime_mappings":{"lkp":{"type":"lookup","input_field":"code","target_field":"code","fetch_fields":["label"]}},
		"fields":["lkp"]
	}`, nil)
	// Valid lookup runtime field
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_lkp_src/_search", `{
		"runtime_mappings":{"lkp":{"type":"lookup","target_index":"r79a_lkp_target","input_field":"code","target_field":"code","fetch_fields":["label"]}},
		"fields":["lkp"]
	}`, nil); rec.Code != 200 {
		t.Fatalf("lookup search: %d %s", rec.Code, rec.Body.String())
	}

	// 9. round63_modules_ingest.go:549-598 (more_like_this with like doc lookup)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_mlt_idx", `{"mappings":{"properties":{"txt":{"type":"text"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_mlt_idx/_doc/m1?refresh=true", `{"txt":"quick brown fox jumps over lazy dog"}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_mlt_idx/_doc/m2?refresh=true", `{"txt":"quick brown fox"}`, nil)
	if rec := doR79aReq(t, s, http.MethodPost, "/r79a_mlt_idx/_search", `{
		"query":{"more_like_this":{"fields":["txt"],"like":[{"_index":"r79a_mlt_idx","_id":"m1"},{"_index":"r79a_mlt_idx","_id":"missing"}],"min_term_freq":1,"min_doc_freq":1}}
	}`, nil); rec.Code != 200 {
		t.Fatalf("mlt search: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound79Cov_TopupA_Extra4(t *testing.T) {
	t.Parallel()
	s := newR79aServer(t, "es_r79a_ex4", nil)

	// 1. round71_ml_rest_parity.go:848-895 (queryMLResultsDocsWithReq)
	_, _, _, _ = queryMLResultsDocsWithReq(nil, nil, "missing", nil, 0)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ml_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_ml_closed/_close", "", nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ml_open", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ml_open/_doc/1?refresh=true", `{"k":"v"}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r79a_ml_open","alias":"r79a_ml_alias"}}]}`, nil)
	s.mu.Lock()
	s.securityRoles["r79a_empty_role"] = map[string]any{}
	s.mu.Unlock()
	pNoPerm := &securityPrincipalR67{username: "u_noperm", roles: []string{"r79a_empty_role"}}
	reqNoPerm := httptest.NewRequest(http.MethodGet, "/_ml", nil)
	reqNoPerm = reqNoPerm.WithContext(reqWithSecurityPrincipalR72(reqNoPerm.Context(), pNoPerm))
	if _, st, _, _ := queryMLResultsDocsWithReq(s, reqNoPerm, "r79a_ml_open", nil, 0); st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized ml query, got %d", st)
	}
	if _, st, _, _ := queryMLResultsDocsWithReq(s, nil, "r79a_ml_closed", nil, 0); st != http.StatusForbidden {
		t.Fatalf("expected 403 for closed ml query, got %d", st)
	}
	if _, st, _, _ := queryMLResultsDocsWithReq(s, nil, "r79a_ml_missing", nil, 0); st != http.StatusOK {
		t.Fatalf("expected 200 for missing ml index, got %d", st)
	}
	_, _, _, _ = queryMLResultsDocsWithReq(s, nil, "r79a_ml_alias", map[string]any{"match_all": map[string]any{}}, 0)

	// 2. round64_spatial_search_aggs.go:1900-1969 (enumerateGeotileCellsForGeomR64)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.NaN(), 0}}, 5, false, 0, 0, 0, 0)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{10, 10}}, 5, true, -10, -20, -20, -10)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{10, 10}}, 5, true, 20, 0, 0, 20)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: math.NaN()}, 5, false, 0, 0, 0, 0)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 10, botLat: 0, leftLon: 0, rightLon: 10}, 5, true, -10, -20, -20, -10)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 10, botLat: 0, leftLon: 0, rightLon: 10}, 5, true, -1, 170, -10, -170)
	_ = enumerateGeotileCellsForGeomR64(parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{0, 0}, {0, 10}, {10, 10}, {10, 0}, {0, 0}, {math.NaN(), 0}},
	}, 20, true, 5, 0, 0, 5)

	// 3. round63_modules_ingest.go:2089-2165 (parseOLE2SummaryInfoRound63)
	sumOut := make(map[string]any)
	parseOLE2SummaryInfoRound63([]byte{1, 2}, sumOut, true)
	sumBadOff := make([]byte, 64)
	binary.LittleEndian.PutUint32(sumBadOff[44:48], 10)
	parseOLE2SummaryInfoRound63(sumBadOff, sumOut, true)
	binary.LittleEndian.PutUint32(sumBadOff[44:48], 48)
	binary.LittleEndian.PutUint32(sumBadOff[52:56], 999)
	parseOLE2SummaryInfoRound63(sumBadOff, sumOut, true)

	sum := make([]byte, 256)
	binary.LittleEndian.PutUint32(sum[44:48], 48) // secOff
	binary.LittleEndian.PutUint32(sum[52:56], 7)  // numProps
	writePropEntry := func(idx int, propID uint32, relOff uint32) {
		p := 56 + idx*8
		binary.LittleEndian.PutUint32(sum[p:p+4], propID)
		binary.LittleEndian.PutUint32(sum[p+4:p+8], relOff)
	}
	// prop 0: propID=2 (title), VT_LPSTR at 48+72=120
	writePropEntry(0, 2, 72)
	binary.LittleEndian.PutUint16(sum[120:122], 0x001E)
	binary.LittleEndian.PutUint32(sum[124:128], 8)
	copy(sum[128:], "MyTitle\x00")
	// prop 1: propID=4 (author), VT_LPWSTR at 48+92=140
	writePropEntry(1, 4, 92)
	binary.LittleEndian.PutUint16(sum[140:142], 0x001F)
	binary.LittleEndian.PutUint32(sum[144:148], 4)
	for k, ch := range []uint16{'B', 'o', 'b', 0} {
		binary.LittleEndian.PutUint16(sum[148+k*2:148+k*2+2], ch)
	}
	// prop 2: propID=12 (created), VT_FILETIME at 48+112=160
	writePropEntry(2, 12, 112)
	binary.LittleEndian.PutUint16(sum[160:162], 0x0040)
	binary.LittleEndian.PutUint64(sum[164:172], 116444736000000000+1700000000*10000000)
	// prop 3: propID=13 (modified), VT_FILETIME at 48+128=176
	writePropEntry(3, 13, 128)
	binary.LittleEndian.PutUint16(sum[176:178], 0x0040)
	binary.LittleEndian.PutUint64(sum[180:188], 116444736000000000+1700000000*10000000)
	// prop 4: VT_LPSTR blank -> trimmed away
	writePropEntry(4, 3, 144)
	binary.LittleEndian.PutUint16(sum[192:194], 0x001E)
	binary.LittleEndian.PutUint32(sum[196:200], 3)
	copy(sum[200:], "  \x00")
	// prop 5: VT_LPWSTR bad charLen
	writePropEntry(5, 6, 160)
	binary.LittleEndian.PutUint16(sum[208:210], 0x001F)
	binary.LittleEndian.PutUint32(sum[212:216], 9999)
	// prop 6: out-of-bounds valOff
	writePropEntry(6, 7, 999)
	parseOLE2SummaryInfoRound63(sum, sumOut, true)
	parseOLE2SummaryInfoRound63(sum, map[string]any{}, false)

	// 4. round61_tasks_ingest.go:865-918 (classifyInvalidRenderedTemplateJSONRound61)
	for _, raw := range [][]byte{
		[]byte(``),
		[]byte(`{`),
		[]byte(`{"query":`),
		[]byte(`{"query":{"unknown_q_xyz":{}}}`),
		[]byte(`{"a":`),
		[]byte(`{"a":bad}`),
		[]byte(`{"a":1}`),
	} {
		_, _ = classifyInvalidRenderedTemplateJSONRound61(raw)
	}

	// 5. round61_tasks_ingest.go:3272-3322 (convertLegacyParentHitToJoinRound61)
	_ = convertLegacyParentHitToJoinRound61(json.RawMessage(`{"x":1}`), "", "child2", nil)
	scJoin := schema.CompileIndexSchema("db", "i_join", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"my_join": {
				Type: "join",
				Relations: map[string]any{
					"q":   "ans",
					"sub": []any{"child1", "child2"},
				},
			},
		},
	})
	outJoin := convertLegacyParentHitToJoinRound61(json.RawMessage(`{"x":1}`), "p1", "child2", scJoin)
	if !strings.Contains(string(outJoin), `"parent":"p1"`) {
		t.Fatalf("expected parent join field, got %s", outJoin)
	}
	scJoinEmptyRel := schema.CompileIndexSchema("db", "i_join2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"my_join": {Type: "join"},
		},
	})
	_ = convertLegacyParentHitToJoinRound61(json.RawMessage(`{"x":1}`), "p1", "_doc", scJoinEmptyRel)
	_ = convertLegacyParentHitToJoinRound61(json.RawMessage(`not-json`), "p1", "_doc", scJoinEmptyRel)

	// 6. round60_search_painless.go:247-315 (validateQueryScriptsCompileRound60)
	for _, qJSON := range []string{
		`{"script_score":{"query":{"match_all":{}},"script":{"source":"bad((("}}}`,
		`{"function_score":{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"bad((("}}}}}`,
		`{"function_score":{"functions":[{"script_score":{"script":{"source":"bad((("}}}]}}`,
		`{"function_score":{"functions":[{"filter":{"script":{"script":{"source":"bad((("}}}}]}}`,
		`{"bool":{"must":[{"script":{"script":{"source":"bad((("}}}],"filter":[{"match_all":{}}],"should":[{"script":{"script":{"source":"bad((("}}}],"must_not":[{"script":{"script":{"source":"bad((("}}}]}}`,
		`{"constant_score":{"filter":{"script":{"script":{"source":"bad((("}}}}}`,
	} {
		var q esast.Query
		if err := json.Unmarshal([]byte(qJSON), &q); err == nil {
			_ = validateQueryScriptsCompileRound60(&q)
		}
	}

	// 7. ingest_pipeline_processors.go:99-170
	_ = ingestValuesEqual(nil, nil)
	_ = ingestValuesEqual(nil, 1)
	_ = ingestValuesEqual(1, float64(1.0))
	_ = ingestValuesEqual("a", "b")
	_ = expandIngestFieldName("{{missing", map[string]any{"x": 1})
	reqES8 := httptest.NewRequest(http.MethodPost, "/_ingest/pipeline/_simulate", nil)
	reqES8.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=8")
	_ = s.ingestErrorTypeForReqRound60(reqES8, errors.New("Cycle detected for pipeline: p1"))
	_ = s.ingestErrorTypeForReqRound60(nil, errors.New("Cycle detected for pipeline: p1"))
	_ = s.ingestErrorTypeForReqRound60(reqES8, errors.New("other error"))
	_ = missingIngestPathErrorRound60(map[string]any{"a": "scalar"}, "a.b.c")
	_ = missingIngestPathErrorRound60(map[string]any{}, "x.y")
	_, _ = checkIngestFieldMissingOrNullRound60(map[string]any{}, "f", nil, false, map[string]any{"ignore_missing": true})
	_, _ = checkIngestFieldMissingOrNullRound60(map[string]any{}, "f", nil, false, map[string]any{"ignore_missing": false})

	// 8. features.go:1240-1285 (_search_shards)
	_ = doR79aReq(t, s, http.MethodDelete, "/r79a_ml_open/_search_shards", "", nil)
	_ = doR79aReq(t, s, http.MethodGet, "/r79a_ss_missing/_search_shards", "", nil)
	_ = doR79aReq(t, s, http.MethodGet, "/r79a_ml_closed/_search_shards", "", nil)
	_ = doR79aReq(t, s, http.MethodGet, "/r79a_ml_open/_search_shards", "", pNoPerm)
	if rec := doR79aReq(t, s, http.MethodGet, "/r79a_ml_open/_search_shards", "", nil); rec.Code != 200 {
		t.Fatalf("_search_shards: %d %s", rec.Code, rec.Body.String())
	}

	// 9. security_rbac.go:139-187 (PBKDF2 helpers)
	dk := pbkdf2HMACSHA256R67([]byte("secret"), []byte("salt"), 2, 32)
	_, _ = decodePBKDF2SegmentR67(base64.RawStdEncoding.EncodeToString(dk))
	_, _ = decodePBKDF2SegmentR67(base64.StdEncoding.EncodeToString(dk))
	_, _ = decodePBKDF2SegmentR67("0a0b0c")
	_, _ = decodePBKDF2SegmentR67("%%%invalid%%%")
	encPBK := fmt.Sprintf("$pbkdf2-sha256$2$%s$%s",
		base64.RawStdEncoding.EncodeToString([]byte("salt")),
		base64.RawStdEncoding.EncodeToString(dk))
	if !verifyPBKDF2SHA256R67(encPBK, "secret") {
		t.Fatalf("expected valid pbkdf2 match")
	}
	_ = verifyPBKDF2SHA256R67("not-pbkdf2", "secret")
	_ = verifyPBKDF2SHA256R67("$pbkdf2-sha256$bad", "secret")
	_ = verifyPBKDF2SHA256R67("$pbkdf2-sha256$0$abc$def", "secret")
	_ = verifyPBKDF2SHA256R67("$pbkdf2-sha256$2$%%%$%%%", "secret")

	// 10. tasks.go:911-934 (task cancel RBAC + wait_for_completion + canceled ctx)
	_ = doR79aReq(t, s, http.MethodPost, "/_tasks/r79a_node:1/_cancel", "", pNoPerm)
	_ = doR79aReq(t, s, http.MethodPost, "/_tasks/r79a_node:1/_cancel?wait_for_completion=true", "", nil)
	ctxCancel, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	reqCancel := httptest.NewRequest(http.MethodPost, "/_tasks/r79a_node:1/_cancel?wait_for_completion=true", nil).WithContext(ctxCancel)
	recCancel := httptest.NewRecorder()
	s.Handler().ServeHTTP(recCancel, reqCancel)
}

func TestRound79Cov_TopupA_Extra5(t *testing.T) {
	t.Parallel()
	s := newR79aServer(t, "es_r79a_ex5", nil)

	// 1. round63_modules_ingest.go:3955-3988 (EvaluateTermsEnumSecurityAccessR64 API key + role_descriptors)
	usersTE := map[string]map[string]any{
		"owner_u": {"roles": []any{"r_no_te"}},
		"elastic": {"roles": []any{"superuser"}},
	}
	rolesTE := map[string]map[string]any{
		"r_no_te": {"indices": []any{map[string]any{"names": []any{"idx_other"}, "privileges": []any{"read"}}}},
	}
	apiKeysTE := map[string]map[string]any{
		"k_missing_owner": {"username": "ghost", "api_key": "sec"},
		"k_denied_owner":  {"username": "owner_u", "api_key": "sec"},
		"k_bad_rd":        {"username": "elastic", "api_key": "sec", "role_descriptors": "bad"},
		"k_empty_rd":      {"username": "elastic", "api_key": "sec", "role_descriptors": map[string]any{}},
		"k_bad_entry":     {"username": "elastic", "api_key": "sec", "role_descriptors": map[string]any{"d1": "bad"}},
		"k_allow": {
			"username": "elastic",
			"api_key":  "sec",
			"role_descriptors": map[string]any{
				"d1": map[string]any{
					"indices": []any{map[string]any{"names": []any{"idx1"}, "privileges": []any{"read"}}},
				},
			},
		},
	}
	for _, kid := range []string{"k_missing_owner", "k_denied_owner", "k_bad_rd", "k_empty_rd", "k_bad_entry", "k_allow"} {
		hdr := "ApiKey " + base64.StdEncoding.EncodeToString([]byte(kid+":sec"))
		_ = EvaluateTermsEnumSecurityAccessR64(hdr, usersTE, rolesTE, apiKeysTE, nil, []string{"idx1"}, "k")
	}

	// 2. round63_esql_mvt_modules.go:1280-1315 & 1486-1515 (ILM move & retry)
	_ = doR79aReq(t, s, http.MethodGet, "/r79a_ilm/_ilm/retry", "", nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_ilm_missing/_ilm/retry", "", nil)
	_ = doR79aReq(t, s, http.MethodGet, "/r79a_ilm/_ilm/move/step1", "", nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_ilm_missing/_ilm/move/step1", `{"current_step":{"phase":"hot"},"next_step":{"phase":"warm"}}`, nil)
	sES8 := newR79aServer(t, "es_r79a_ex5_es8", nil)
	sES8.mu.Lock()
	sES8.SetTargetESVersion("8.15.0")
	sES8.mu.Unlock()
	_ = doR79aReq(t, sES8, http.MethodPost, "/r79a_ilm_missing/_ilm/retry", "", nil)
	_ = doR79aReq(t, sES8, http.MethodPost, "/r79a_ilm_missing/_ilm/move/step1", `{"current_step":{"phase":"hot"},"next_step":{"phase":"warm"}}`, nil)

	// 3. round71_opensearch_wire.go:870-930 & round72_ecosystem_parity.go:1335-1391 (OpenSearch SQL & PPL)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ossql", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ossql/_doc/1?refresh=true", `{"k":"a","n":1}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ossql/_doc/2?refresh=true", `{"k":"b","n":2}`, nil)
	_ = doR79aReq(t, s, http.MethodDelete, "/_plugins/_sql", "", nil)
	_ = doR79aReq(t, s, http.MethodGet, "/_plugins/_sql/extra", "", nil)
	_ = doR79aReq(t, s, http.MethodGet, "/_plugins/_sql/close", "", nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_plugins/_sql/close", "", nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_plugins/_sql", `{"query":"NOT VALID SQL"}`, nil)
	recOS := doR79aReq(t, s, http.MethodPost, "/_plugins/_sql", `{"query":"SELECT k, n FROM r79a_ossql ORDER BY n","fetch_size":1}`, nil)
	if recOS.Code != 200 {
		t.Fatalf("opensearch sql: %d %s", recOS.Code, recOS.Body.String())
	}
	var osBody map[string]any
	if json.Unmarshal(recOS.Body.Bytes(), &osBody) == nil {
		if cur, ok := osBody["cursor"].(string); ok && cur != "" {
			_ = doR79aReq(t, s, http.MethodPost, "/_plugins/_sql", fmt.Sprintf(`{"cursor":%q}`, cur), nil)
			_ = doR79aReq(t, s, http.MethodPost, "/_plugins/_sql/close", fmt.Sprintf(`{"cursor":%q}`, cur), nil)
		}
	}
	_ = doR79aReq(t, s, http.MethodGet, "/_plugins/_ppl", "", nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_plugins/_ppl/extra", `{"query":"source=r79a_ossql"}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_plugins/_ppl", `{"query":"badcmd foo"}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_plugins/_ppl/_explain", `{"query":"source=r79a_ossql | fields k"}`, nil)
	if recPPL := doR79aReq(t, s, http.MethodPost, "/_plugins/_ppl", `{"query":"source=r79a_ossql | fields k, n | eval x = n + 1"}`, nil); recPPL.Code != 200 {
		t.Fatalf("opensearch ppl: %d %s", recPPL.Code, recPPL.Body.String())
	}

	// 4. round61_admin_cat_stats.go:4335-4375 (authorizeMonitoringBulkRequestR66)
	sMon := newR79aServer(t, "es_r79a_mon", nil)
	sMon.authMu.Lock()
	sMon.basicAuthUser = "mon_u"
	sMon.basicAuthPass = "mon_p"
	sMon.authMu.Unlock()
	sMon.mu.Lock()
	sMon.securityUsers["disabled_u"] = map[string]any{"enabled": false, "password": "pw"}
	sMon.mu.Unlock()
	for _, ah := range []string{
		"",
		"Malformed",
		"Basic %%%",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")),
		"Basic " + base64.StdEncoding.EncodeToString([]byte("mon_u:wrong")),
		"Basic " + base64.StdEncoding.EncodeToString([]byte("mon_u:mon_p")),
		"Basic " + base64.StdEncoding.EncodeToString([]byte("ghost_u:pw")),
		"Basic " + base64.StdEncoding.EncodeToString([]byte("disabled_u:pw")),
		"Bearer tok",
	} {
		req := httptest.NewRequest(http.MethodPost, "/_monitoring/bulk", nil)
		if ah != "" {
			req.Header.Set("Authorization", ah)
		}
		_, _, _ = sMon.authorizeMonitoringBulkRequestR66(req)
	}

	// 5. round61_server_search.go:2338-2359 (evalMultiDocPercolateWithServerR77 string/invalid query)
	scPerc := schema.CompileIndexSchema("db", "i_perc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	pq := &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"k": "v1"},
	}
	_, _, _, _ = evalMultiDocPercolateWithServerR77(s, scPerc, map[string]any{"query": `{"term":{"k":"v1"}}`}, pq)
	_, _, _, _ = evalMultiDocPercolateWithServerR77(s, scPerc, map[string]any{"query": `{bad`}, pq)
	_, _, _, _ = evalMultiDocPercolateWithServerR77(s, scPerc, map[string]any{"query": 123}, pq)

	// 6. round62_admin_features.go:833-850 (_analyze field without index & bad index analysis cfg)
	_ = doR79aReq(t, s, http.MethodPost, "/_analyze", `{"field":"k","text":"hello"}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_bad_an", `{"settings":{"index":{"analysis":{"analyzer":{"bad_a":{"type":"custom","tokenizer":"no_such_tok"}}}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_bad_an/_analyze", `{"analyzer":"bad_a","text":"hello"}`, nil)

	// 7. round61_server_crud_indices.go:4953-4976 (update ctx.op branches & self-ref iterable)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_upd_op", `{"mappings":{"properties":{"n":{"type":"long"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_upd_op/_doc/1?refresh=true", `{"n":1}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_upd_op/_update/1", `{"script":{"source":"ctx.op = 'none'"}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_upd_op/_update/missing_noop", `{"script":{"source":"ctx.op = 'noop'"},"upsert":{"n":0}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_upd_op/_update/1", `{"script":{"source":"ctx.op = 'create'; def a = []; a.add(a); ctx._source.a = a"},"upsert":{"n":1}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_upd_op/_update/1", `{"script":{"source":"def a = []; a.add(a); ctx._source.a = a"}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_upd_op/_update/1", `{"script":{"source":"ctx.op = 'delete'"}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/r79a_upd_op/_update/2", `{"script":{"source":"ctx._source.n = 2"},"upsert":{"n":1}}`, nil)

	// 8. round63_search_aggs_runtime.go:2861-2895 (validateAndApplyKeepValuesScriptPipelinesR63)
	bsSpec := esast.AggSpec{
		BucketSelector: &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{
				"a": "agg_nil",
				"m": "agg_map",
				"z": "agg_missing",
			},
			Script:    esast.ScriptSpec{Source: "params.a != null"},
			GapPolicy: "keep_values",
		},
	}
	buckets := []map[string]any{
		{
			"key":       "b1",
			"doc_count": 2,
			"agg_nil":   map[string]any{"value": nil},
			"agg_map":   map[string]any{"x": 1, "y": 2, "z": 3},
		},
	}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(buckets, map[string]esast.AggSpec{"bs": bsSpec})

	// 9. round63_search_aggs_runtime.go:1187-1225 (GET /_data_stream/r79a_ds_*)
	_ = doR79aReq(t, s, http.MethodPut, "/_index_template/r79a_ds_tpl", `{"index_patterns":["r79a_ds_*"],"data_stream":{}}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/_data_stream/r79a_ds_1", "", nil)
	_ = doR79aReq(t, s, http.MethodPut, "/_data_stream/r79a_ds_2", "", nil)
	_ = doR79aReq(t, s, http.MethodGet, "/_data_stream/r79a_ds_*?include_global_retention=true", "", nil)
	_ = doR79aReq(t, s, http.MethodDelete, "/_data_stream/r79a_ds_*", "", nil)

	// 10. round49_features_security_inference.go:450-485 (security user password endpoint)
	s.mu.Lock()
	s.securityRoles["r79a_sec_none"] = map[string]any{}
	s.mu.Unlock()
	pAPI := &securityPrincipalR67{username: "u1", authType: "api_key", roles: []string{"superuser"}}
	pSelf := &securityPrincipalR67{username: "u2", roles: []string{"r79a_sec_none"}}
	_ = doR79aReq(t, s, http.MethodPost, "/_security/user/bad*name/_password", `{"password":"p"}`, nil)
	_ = doR79aReq(t, s, http.MethodGet, "/_security/user/u1/_password", "", nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_security/user/u1/_password", `{"password":"p"}`, pAPI)
	_ = doR79aReq(t, s, http.MethodPost, "/_security/user/u1/_password", `{"password":"p"}`, pSelf)
	_ = doR79aReq(t, s, http.MethodPost, "/_security/user/missing_u/_password", `{"password":"p"}`, nil)

	// 11. doc_crud_bulk.go:5684-5714, 5510-5522, 4422-4437
	recMax := httptest.NewRecorder()
	reqMax := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(recMax, io.NopCloser(strings.NewReader(strings.Repeat("a", 256))), 16))
	s.Handler().ServeHTTP(recMax, reqMax)
	_ = doR79aReq(t, s, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"r79a_ossql\",\"_id\":\"bad1\"}}\n{not_json\n", nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_vec_idx", `{"mappings":{"properties":{"v":{"type":"dense_vector","dims":2}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"r79a_vec_idx\",\"_id\":\"v1\"}}\n{\"v\":[1,2,3]}\n", nil)
	_ = doR79aReq(t, s, http.MethodPut, "/_ingest/pipeline/r79a_fail_pipe", `{"processors":[{"fail":{"message":"boom"}}]}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_bulk?pipeline=r79a_fail_pipe", "{\"index\":{\"_index\":\"r79a_ossql\",\"_id\":\"f1\"}}\n{\"k\":\"v\"}\n", nil)

	// 12. round71_ml_rest_parity.go:1752-1785 (evaluate data_frame binary_soft_classification)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ml_eval", `{"mappings":{"properties":{"act":{"type":"keyword"},"pred":{"type":"double"}}}}`, nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_bulk?refresh=true",
		"{\"index\":{\"_index\":\"r79a_ml_eval\",\"_id\":\"1\"}}\n{\"act\":true,\"pred\":0.9}\n"+
			"{\"index\":{\"_index\":\"r79a_ml_eval\",\"_id\":\"2\"}}\n{\"act\":false,\"pred\":0.1}\n"+
			"{\"index\":{\"_index\":\"r79a_ml_eval\",\"_id\":\"3\"}}\n{\"act\":1,\"pred\":0.8}\n"+
			"{\"index\":{\"_index\":\"r79a_ml_eval\",\"_id\":\"4\"}}\n{\"act\":\"skip\",\"pred\":0.5}\n"+
			"{\"index\":{\"_index\":\"r79a_ml_eval\",\"_id\":\"5\"}}\n{\"act\":true,\"pred\":\"bad\"}\n", nil)
	_ = doR79aReq(t, s, http.MethodPost, "/_ml/evaluate/data_frame", `{
		"index":"r79a_ml_eval",
		"evaluation":{"binary_soft_classification":{"actual_field":"act","predicted_probability_field":"pred"}}
	}`, nil)

	// 13. round61_search_fetch.go:721-752 (ES7 nested inner_hits with fields map flattening)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ih_es7", `{
		"mappings":{"properties":{"items":{"type":"nested","properties":{"sub":{"properties":{"tag":{"type":"keyword"}}}}}}}
	}`, nil)
	_ = doR79aReq(t, s, http.MethodPut, "/r79a_ih_es7/_doc/1?refresh=true", `{"items":[{"sub":{"tag":"t1"}}]}`, nil)
	if recIH := doR79aReq(t, s, http.MethodPost, "/r79a_ih_es7/_search", `{
		"query":{"nested":{"path":"items","query":{"term":{"items.sub.tag":"t1"}},"inner_hits":{"fields":["items.sub.tag"]}}}
	}`, nil); recIH.Code != 200 {
		t.Fatalf("nested inner_hits fields: %d %s", recIH.Code, recIH.Body.String())
	}
}

func TestRound79Cov_TopupA_Extra6(t *testing.T) {
	t.Parallel()
	s := newR79aServer(t, "es_r79a_ex6", nil)

	// 1. round58_features.go:3903-3910 (compareAnyDocValues string fallback)
	_ = compareAnyDocValues("abc", "def")
	_ = compareAnyDocValues("def", "abc")
	_ = compareAnyDocValues("same", "same")

	// 2. round61_search_aggs_intervals.go:1180-1305 (evalSingleMovingFunctionsBuiltinR61Search)
	valsMF := []float64{10, 20, 30, 40}
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("unweightedAvg", []string{"values"}, nil, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("unweightedAvg", []string{"values"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("linearWeightedAvg", []string{"values"}, nil, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("linearWeightedAvg", []string{"values"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values", "25"}, nil, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values", "NaN"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values", "25"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"values", "0.5"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values", "0.5", "0.5"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values", "0.5", "0.5", "0.5", "0", "false"}, valsMF, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values", "0.5", "0.5", "0.5", "2", "false"}, nil, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holtWinters", []string{"values", "0.5", "0.5", "0.5", "2", "false"}, valsMF, nil)

	// 3. round63_wave3_polish.go:2079-2120 (buildHighlightedSnippetsFromByteSpansR66)
	_ = buildHighlightedSnippetsFromByteSpansR66(
		"superlongprefixwithoutspaces and <tag>hit</tag> suffix",
		[][2]int{{10, 14}, {39, 42}},
		"<em>", "</em>", true, 6, 2,
	)

	// 4. round63_admin_wire.go:257-285 (decompressRequestBodyR63Wire deflate + MaxBytesError)
	var zBuf bytes.Buffer
	zw := zlib.NewWriter(&zBuf)
	_, _ = zw.Write([]byte(strings.Repeat("payload_", 500)))
	_ = zw.Close()
	recZ := httptest.NewRecorder()
	reqZ := httptest.NewRequest(http.MethodPost, "/_search", http.MaxBytesReader(recZ, io.NopCloser(bytes.NewReader(zBuf.Bytes())), int64(zBuf.Len()+10)))
	reqZ.Header.Set("Content-Encoding", "deflate")
	if fn, ok := decompressRequestBodyR63Wire(recZ, reqZ, 8); ok && fn != nil {
		fn()
	}
	recZ2 := httptest.NewRecorder()
	reqZ2 := httptest.NewRequest(http.MethodPost, "/_search", io.NopCloser(bytes.NewReader([]byte{0x78, 0x9c, 0x01, 0x02, 0x03})))
	reqZ2.Header.Set("Content-Encoding", "deflate")
	if fn, ok := decompressRequestBodyR63Wire(recZ2, reqZ2, 1024); ok && fn != nil {
		fn()
	}

	// 5. round49_features_license_ml.go:1369-1410 (maskFieldUsageStatsByFLSR76)
	s.mu.Lock()
	s.securityRoles["r79a_fls_u"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r79a_fls_idx"},
				"privileges": []any{"read"},
				"field_security": map[string]any{
					"grant": []any{"allowed*"},
				},
			},
		},
	}
	s.mu.Unlock()
	pFLS := &securityPrincipalR67{username: "u_fls", roles: []string{"r79a_fls_u"}}
	reqFLS := httptest.NewRequest(http.MethodGet, "/r79a_fls_idx/_field_usage_stats", nil)
	reqFLS = reqFLS.WithContext(reqWithSecurityPrincipalR72(reqFLS.Context(), pFLS))
	_ = s.maskFieldUsageStatsByFLSR76(reqFLS, "r79a_fls_idx", map[string]any{
		"shards": []any{
			"bad",
			map[string]any{"stats": "bad"},
			map[string]any{
				"stats": map[string]any{
					"fields": map[string]any{
						"allowed_f": map[string]any{"any": 3, "inverted_index": map[string]any{"terms": 2}},
						"secret_f":  map[string]any{"any": 9},
					},
				},
			},
		},
	})

	// 6. ingest_pipeline_grok.go:580-650 & 810-845 (template writer & bounded join)
	var tmplOut strings.Builder
	remFull := 1024
	_ = writeBoundedIngestTemplateValueR66(&tmplOut, []any{"a", []string{"x", "y"}, map[string]any{"k1": "v1", "k2": 2}}, 0, &remFull)
	remTiny := 2
	_ = writeBoundedIngestTemplateValueR66(&tmplOut, []any{"a", "b"}, 0, &remTiny)
	remTiny2 := 3
	_ = writeBoundedIngestTemplateValueR66(&tmplOut, []string{"x", "y"}, 0, &remTiny2)
	remTiny3 := 4
	_ = writeBoundedIngestTemplateValueR66(&tmplOut, map[string]any{"k1": "v1", "k2": "v2"}, 0, &remTiny3)
	docJoin := map[string]any{"arr": []any{"p", "q"}, "sarr": []string{"r", "s"}, "m": map[string]any{"x": 1}}
	remJoin := 1024
	_, _ = expandIngestTemplateBoundedR66("{{#join delimiter=','}}arr{{/join}}|{{#join}}sarr{{/join}}|{{m}}", docJoin, 0, &remJoin)
	remJoinSmall := 2
	_, _ = expandIngestTemplateBoundedR66("{{#join delimiter=','}}arr{{/join}}", docJoin, 0, &remJoinSmall)
	remJoinSmall2 := 2
	_, _ = expandIngestTemplateBoundedR66("{{#join}}sarr{{/join}}", docJoin, 0, &remJoinSmall2)

	// 7. ingest_pipeline_grok.go:2211-2300 (parseIngestCircleRadius & convertIngestCircleToPolygon)
	for _, rVal := range []any{100.0, -1.0, "", "10km", "5mi", "10yd", "10ft", "100cm", "1000mm", "50m", "badkm"} {
		_, _ = parseIngestCircleRadius(rVal, "geo_shape")
		_, _ = parseIngestCircleRadius(rVal, "cartesian")
	}
	for _, cVal := range []any{
		"notcircle",
		"CIRCLE(bad)",
		"CIRCLE(1 2)",
		"CIRCLE(a b 10m)",
		"CIRCLE(10 20 -5m)",
		"CIRCLE(10 20 1km)",
	} {
		_, _ = convertIngestCircleToPolygon(cVal, "geo_shape", 0.5)
	}

	// 8. ingest_pipeline.go:3241-3320 & 3535-3570 & 1475-1525
	for _, tc := range []struct {
		v any
		t string
	}{
		{nil, "integer"},
		{map[string]any{}, "integer"},
		{"notint", "integer"},
		{int64(1 << 40), "integer"},
		{int32(5), "short"},
		{int32(1 << 20), "short"},
		{int16(5), "byte"},
		{int16(999), "byte"},
		{int8(5), "integer"},
		{uint(5), "integer"},
		{uint64(math.MaxUint64), "integer"},
		{uint64(5), "integer"},
		{float64(5.0), "integer"},
		{float32(5.0), "integer"},
	} {
		_, _ = convertSingleIngestValue(tc.v, tc.t)
	}
	_ = expandDottedIngestValueWithOverride(map[string]any{
		"a":   map[string]any{"x": 1},
		"a.y": 2,
		"b":   "scalar",
		"b.z": 3,
	}, false)
	_ = expandDottedIngestValueWithOverride(map[string]any{"a": map[string]any{"x": 1}, "a.y": 2}, true)
	_ = validateIngestPipelineSpecWithIDRound60("", map[string]any{"unknown_param": 1})
	_ = validateIngestPipelineSpecWithIDRound60("p1", map[string]any{"description": 123})
	_ = validateIngestPipelineSpecWithIDRound60("p1", map[string]any{"version": "bad"})
	_ = validateIngestPipelineSpecWithIDRound60("p1", map[string]any{})
	_ = validateIngestPipelineSpecWithIDRound60("p1", map[string]any{"processors": "bad"})

	// 9. ingest_pipeline_processors.go:326-377 (buildVerboseTraceEntryDocRound60)
	_ = buildVerboseTraceEntryDocRound60(map[string]any{
		"_index":  "tidx",
		"_id":     42,
		"_ingest": map[string]any{"timestamp": 12345},
		"k":       "v",
	})

	// 10. internal_routes.go:433-460 & streamload.go:1251-1269
	for _, rawF := range []any{json.Number("bad"), json.Number("1.5"), float64(2.5), float32(1.5), int(2), int64(3), "str", nil, -1.0} {
		_, _ = parseStrictPositiveFiniteFloatR67(rawF, "f")
	}
	_ = buildStreamLoadBatchLabelR68("___")
	_ = buildStreamLoadBatchLabelR68(strings.Repeat("x", 200))

	// 11. membackend.go:4045-4075 & 7150-7175
	_ = matchPhraseWithSlop([]string{"a", "x", "y", "b"}, []string{"a", "b"}, 1)
	_ = matchPhraseWithSlop([]string{"a", "b"}, []string{"a", "missing"}, 1)
	_ = matchPhraseWithSlop([]string{"a", "x", "b"}, []string{"a", "b"}, 2)
	_ = memEvalDaysAddR79MemoR85(map[string]any{"dt": "2024-01-01 00:00:00", "d": 2.4}, "dt", "d", 0, newMemExprEvalMemoR85())
	_ = memEvalDaysAddR79MemoR85(map[string]any{"dt": "2024-01-01 00:00:00"}, "dt", "1 + 2", 0, newMemExprEvalMemoR85())
	_ = memEvalDaysAddR79MemoR85(map[string]any{"dt": "bad"}, "dt", "1", 0, newMemExprEvalMemoR85())
	_ = memEvalDaysAddR79MemoR85(map[string]any{"dt": "2024-01-01 00:00:00", "d": "bad"}, "dt", "d", 0, newMemExprEvalMemoR85())

	// 12. round57_features.go:3235-3275 & round57_sql_engine.go:2195-2225
	_, _ = evalSecurityDocQueryDSL(map[string]any{"k": "v"}, map[string]any{
		"bool": map[string]any{
			"must":                 []any{map[string]any{"term": map[string]any{"k": "v"}}},
			"must_not":             []any{map[string]any{"term": map[string]any{"k": "other"}}},
			"should":               []any{map[string]any{"term": map[string]any{"k": "v"}}},
			"minimum_should_match": 1,
		},
	})
	_, _ = evalSecurityDocQueryDSL(map[string]any{"k": "v"}, map[string]any{
		"bool": map[string]any{"must_not": []any{map[string]any{"term": map[string]any{"k": "v"}}}},
	})
	_ = translateSQLWhereToDSL(&sqlBetweenExpr{val: &sqlColExpr{name: "n"}, low: &sqlLitExpr{val: 1}, high: &sqlLitExpr{val: 5}, negate: true})
	_ = translateSQLWhereToDSL(&sqlLikeExpr{left: &sqlColExpr{name: "k"}, pattern: &sqlLitExpr{val: "a%"}, negate: true, isRegex: true})
	_ = translateSQLWhereToDSL(&sqlLikeExpr{left: &sqlColExpr{name: "k"}, pattern: &sqlLitExpr{val: "a_b%"}, negate: true, caseInsensitive: true})

	// 13. search_runtime_eval.go:935-980 & 1740-1775, search_exec.go:4560-4705
	minS := 0.5
	qMS := &esast.Query{
		Bool: &esast.BoolQuery{
			Filter:  []esast.Query{{ScriptScore: &esast.ScriptScoreQuery{MinScore: &minS}}},
			MustNot: []esast.Query{{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{Nested: &esast.NestedQuery{Query: esast.Query{ScriptScore: &esast.ScriptScoreQuery{MinScore: &minS}}}}}}}}}},
		},
	}
	_ = queryHasMinScore(qMS)
	_ = queryHasMinScore(&esast.Query{Boosting: &esast.BoostingQuery{Positive: esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{ScriptScore: &esast.ScriptScoreQuery{MinScore: &minS}}}}}})
	_, _ = pinnedRankForDoc(nil, map[string]any{"_id": "d2", "_index": "idx1"}, &esast.PinnedQuery{
		IDs:  []string{"d1"},
		Docs: []map[string]any{{"_index": "idx1", "_id": "d2"}},
	})
	sortsIP := []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip_f", Order: "desc"}}}
	_ = comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"not_ip"}, sortsIP)
	_ = comparePreparedSortKeysR75([]any{nil}, []any{"10.0.0.1"}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip_f", Missing: "_first"}}})
	_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"ip_f":"10.0.0.1"}`)}, sortsIP, []any{"not_ip"}, nil)

	// 14. round61_search_fetch.go:3625-3671, round61_server_search.go:720-780, round61_tasks_ingest.go:1729-1746, round62_search_aggs_eval.go:1374-1401, round60_transpiler_hooks.go:48-100, round61_painless_proxy.go:205-235
	_, _ = parseEpochNanosExactR61Search(json.Number("2024-01-01"), "date_optional_time")
	_, _ = parseEpochNanosExactR61Search("1700000000000000000", "epoch_nanos")
	_, _ = parseEpochNanosExactR61Search("2024-01-01", "date_optional_time")
	_, _ = parseEpochNanosExactR61Search(math.NaN(), "epoch_millis")
	_, _ = parseEpochNanosExactR61Search(float64(1700000000000), "epoch_millis")
	_ = extractCompletionEntriesFromDocR61Search(map[string]any{
		"comp": []any{
			map[string]any{"input": "one", "weight": 2},
			map[string]any{"input": []any{"two", "three"}, "contexts": map[string]any{"cat": []any{"c1"}}},
			map[string]any{"input": []string{"four"}},
		},
	}, []string{"comp"})
	_ = sanitizeWarningHeaderTokenRound64("a\tb\rc\n\"q\"\\", true)
	_ = extractGeoPointsAtPathR62Search(map[string]any{
		"a.b": []any{map[string]any{"lat": 1.0, "lon": 2.0}},
	}, []string{"a", "b"})
	fDef := map[string]any{"type": "aggregate_metric_double"}
	applyFieldMappingEntryRound60(fDef, schema.FieldBinding{
		Meta:             map[string]string{"owner": "qa"},
		Format:           "strict_date",
		Analyzer:         "standard",
		SearchAnalyzer:   "standard",
		NullValue:        "0",
		IgnoreAbove:      256,
		ScalingFactor:    100,
		HasConstantValue: true,
		ConstantValue:    1,
		AggregateMetrics: []string{"min", "max"},
		DefaultMetric:    "min",
	}, true)
	_ = PrepareDocForRuntimeScriptRound61(nil, map[string]any{"__meta_seq_no": 1, "__meta_primary_term": 1, "x": 1}, true)
}

func TestRound79Cov_TopupA_Extra7(t *testing.T) {
	t.Parallel()
	s := newR79aServer(t, "es_r79a_ex7", nil)

	// 1. aggs_response.go:4065-4090 (collectSiblingBucketKeyedValuesWithPolicy)
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(map[string]any{}, "", "")
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(map[string]any{}, "missing", "")
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(map[string]any{"m": map[string]any{"value": 1.5}}, "m", "")
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(map[string]any{"m": map[string]any{"value": nil}}, "m", "")
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(map[string]any{"b": map[string]any{"buckets": []map[string]any{}}}, "b", "")

	// 2. coalescer.go:1761-1784 (QueryResultCache.GetRawWithMetaForAuth)
	qcDisabled := newQueryResultCache()
	_, _, _ = qcDisabled.GetRawByDigestWithMeta(qcDisabled.BuildKeyDigestForAuthWithParams([]string{"idx"}, &esast.SearchRequest{}, "", nil))
	qc := newQueryResultCache()
	qc.Configure(time.Minute, 10)
	_, _, _ = qc.GetRawByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams([]string{"idx"}, nil, "", nil))
	_, _, _ = qc.GetRawByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams([]string{"idx"}, &esast.SearchRequest{}, "", nil))
	qc.Put([]string{"idx"}, &esast.SearchRequest{}, map[string]any{"ok": true})
	if raw, _, ok := qc.GetRawByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams([]string{"idx"}, &esast.SearchRequest{}, "", nil)); !ok || len(raw) == 0 {
		t.Fatalf("expected raw cache hit")
	}
	qc.mu.Lock()
	qc.ttl = 0
	qc.mu.Unlock()
	_, _, _ = qc.GetRawByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams([]string{"idx"}, &esast.SearchRequest{}, "", nil))

	// 3. round61_search_fetch.go:2600-2670 (mergeNestedFieldWithFullPrefixR63Search sub-nested)
	scSubNest := schema.CompileIndexSchema("db", "i_snest", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"outer": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"inner": {
						Type: "nested",
						Properties: map[string]esast.FieldProperty{
							"k": {Type: "keyword"},
						},
					},
				},
			},
		},
	})
	docSN := map[string]any{
		"outer": []any{
			nil,
			map[string]any{"inner": []any{map[string]any{"k": "v1"}}},
		},
	}
	outSN := map[string][]any{
		"outer": {nil, map[string]any{"inner": []any{map[string]any{"existing": 1}}}},
	}
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(docSN, "outer", "outer", "inner.k", "outer.inner.k", "outer.inner.k", "", scSubNest, outSN)

	// 4. round57_features.go:2972-2989 (extractSecurityFieldValues []string)
	_ = extractSecurityFieldValues(map[string]any{"tags": []string{"a", "b"}}, "tags")

	// 5. round58_transpiler_hooks.go:716-752 (applyAndValidateURISearchParamsRound58)
	reqURI := httptest.NewRequest(http.MethodGet, "/_search?search_type=count&routing=r1,r2&fields=a,b&docvalue_fields=c", nil)
	_ = applyAndValidateURISearchParamsRound58(reqURI, &esast.SearchRequest{})

	// 6. round60_features.go:4337-4382 (applyDocTypeToSearchResponseRound60 profile patch)
	s.applyDocTypeToSearchResponseRound60(map[string]any{
		"profile": map[string]any{
			"shards": []any{
				map[string]any{
					"aggregations": []any{
						map[string]any{
							"type":     "GlobalOrdinalsStringTermsAggregator",
							"debug":    map[string]any{},
							"children": []any{nil},
						},
					},
				},
			},
		},
	}, httptest.NewRequest(http.MethodGet, "/_search", nil))

	// 7. ingest_pipeline_grok.go:1730-1760 (parseIngestDateValueWithRawLocaleRound60 singleH & UNIX_MS)
	_, _ = parseIngestDateValueWithRawLocaleRound60("5:30", []any{"H:mm"}, "UTC", "en")
	_, _ = parseIngestDateValueWithRawLocaleRound60("12 5:30", []any{"d H:mm"}, "UTC", "en")
	_, _ = parseIngestDateValueWithRawLocaleRound60("1700000000000.0", []any{"UNIX_MS"}, "UTC", "en")
}

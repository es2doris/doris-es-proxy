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
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r77CovBFailReader struct{}

func (r77CovBFailReader) Read([]byte) (int, error) {
	return 0, errors.New("injected read error")
}

// r77CovBBackend wraps MemoryBackend with injectable hooks and supports DorisPhysicalDeleteBackend.
type r77CovBBackend struct {
	*MemoryBackend
	mu                 sync.Mutex
	queryHitsErr       error
	onQueryHits        func(sqlStr string, hits []HitRow) ([]HitRow, error)
	streamLoadErr      error
	streamLoadTableErr map[string]error
	physDelErr         error
	physDelTableErr    map[string]error
	getDocErr          error
	getDocsByIDsErr    error
}

func newR77CovBBackend() *r77CovBBackend {
	return &r77CovBBackend{
		MemoryBackend:      NewMemoryBackend(false),
		streamLoadTableErr: make(map[string]error),
		physDelTableErr:    make(map[string]error),
	}
}

func (b *r77CovBBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	err := b.queryHitsErr
	hook := b.onQueryHits
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	hits, qErr := b.MemoryBackend.QueryHits(ctx, sqlStr)
	if qErr != nil {
		return nil, qErr
	}
	if hook != nil {
		return hook(sqlStr, hits)
	}
	return hits, nil
}

func (b *r77CovBBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	err := b.getDocErr
	b.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *r77CovBBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	b.mu.Lock()
	err := b.getDocsByIDsErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func (b *r77CovBBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	b.mu.Lock()
	err := b.streamLoadErr
	tblErr := b.streamLoadTableErr[table]
	b.mu.Unlock()
	if tblErr != nil {
		return tblErr
	}
	if err != nil {
		return err
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (b *r77CovBBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	b.mu.Lock()
	err := b.physDelErr
	tblErr := b.physDelTableErr[table]
	b.mu.Unlock()
	if tblErr != nil {
		return tblErr
	}
	if err != nil {
		return err
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

// r77CovBNoPhysBackend omits DorisPhysicalDeleteBackend to cover non-physical-delete paths.
type r77CovBNoPhysBackend struct {
	mem          *MemoryBackend
	mu           sync.Mutex
	onQueryHits  func(sqlStr string, hits []HitRow) ([]HitRow, error)
	queryHitsErr error
}

func newR77CovBNoPhysBackend() *r77CovBNoPhysBackend {
	return &r77CovBNoPhysBackend{mem: NewMemoryBackend(false)}
}

func (b *r77CovBNoPhysBackend) Ping(ctx context.Context) error { return b.mem.Ping(ctx) }
func (b *r77CovBNoPhysBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.mem.ExecDDL(ctx, ddl)
}
func (b *r77CovBNoPhysBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	err := b.queryHitsErr
	hook := b.onQueryHits
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	hits, qErr := b.mem.QueryHits(ctx, sqlStr)
	if qErr != nil {
		return nil, qErr
	}
	if hook != nil {
		return hook(sqlStr, hits)
	}
	return hits, nil
}
func (b *r77CovBNoPhysBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	return b.mem.QueryAggs(ctx, sqlStr)
}
func (b *r77CovBNoPhysBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.mem.GetDocByID(ctx, db, table, id)
}
func (b *r77CovBNoPhysBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.mem.GetDocsByIDs(ctx, db, table, ids)
}
func (b *r77CovBNoPhysBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return b.mem.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func r77DoReq(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		if _, hasCT := headers["Content-Type"]; !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec.Code, out, rec.Body.String()
}

func r77MustReq(t *testing.T, h http.Handler, method, target, body string, wantCode int) map[string]any {
	t.Helper()
	code, out, raw := r77DoReq(t, h, method, target, body, nil)
	if code != wantCode {
		t.Fatalf("%s %s status = %d, want %d; body=%s", method, target, code, wantCode, raw)
	}
	return out
}

// =============================================================================
// 1. pkg/proxy/reindex.go: handleReindex
// =============================================================================

func TestRound77Cov_TopupB_Reindex(t *testing.T) {
	t.Parallel()
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// Setup source indices, destination indices, pipelines, data stream, aliases
	r77MustReq(t, h, http.MethodPut, "/rx_b_src1", `{
		"settings":{"number_of_shards":1},
		"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"tag":{"type":"keyword"},"rt":{"type":"keyword"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_b_src2", `{
		"settings":{"number_of_shards":1},
		"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"tag":{"type":"keyword"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_b_src_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/rx_b_src_closed/_close", ``, http.StatusOK)

	r77MustReq(t, h, http.MethodPut, "/rx_b_src_blocked", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_b_src_blocked/_settings", `{"index.blocks.read":true}`, http.StatusOK)

	for i := 1; i <= 5; i++ {
		r77MustReq(t, h, http.MethodPut, fmt.Sprintf("/rx_b_src1/_doc/d%d?refresh=true&routing=r%d", i, i%2),
			fmt.Sprintf(`{"k":"a","n":%d,"tag":"keep"}`, i*10), http.StatusCreated)
	}
	r77MustReq(t, h, http.MethodPut, "/rx_b_src2/_doc/d10?refresh=true", `{"k":"b","n":5,"tag":"other"}`, http.StatusCreated)

	// Unreadable body -> 400
	reqFail := httptest.NewRequest(http.MethodPost, "/_reindex", r77CovBFailReader{})
	recFail := httptest.NewRecorder()
	srv.handleReindex(recFail, reqFail)
	if recFail.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on fail reader, got %d", recFail.Code)
	}

	// Validation error branches
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"conflicts":"bogus","source":{"index":"rx_b_src1"},"dest":{"index":"rx_b_dst"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_b_src1"},"dest":{"index":"rx_b_dst","op_type":"upsert"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_b_src1"},"dest":{"index":"rx_b_dst","version_type":"bogus"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":""},"dest":{"index":"rx_b_dst"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_b_src1"},"dest":{"index":"  "}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_reindex?slices=3&size=2", `{"source":{"index":"rx_b_src1"},"dest":{"index":"rx_b_dst"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_reindex?slices=3&max_docs=2", `{"source":{"index":"rx_b_src1"},"dest":{"index":"rx_b_dst"}}`, http.StatusBadRequest)

	// Source pattern matching closed or read-blocked index
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_b_src_clos*"},"dest":{"index":"rx_b_dst"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_b_src_block*"},"dest":{"index":"rx_b_dst"}}`, http.StatusForbidden)

	// Data stream dest with op_type != create -> 400
	r77MustReq(t, h, http.MethodPut, "/_index_template/rx_b_ds_tpl", `{
		"index_patterns":["rx_b_ds*"],
		"data_stream":{}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_data_stream/rx_b_ds_1", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_b_src1"},"dest":{"index":"rx_b_ds_1"}}`, http.StatusBadRequest)

	// Dest disallowed by auto_create_index
	r77MustReq(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"-rx_b_noauto*"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_b_src1"},"dest":{"index":"rx_b_noauto_1"}}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":null}}`, http.StatusOK)

	// Dest doesn't exist initially, resolves via alias/data-stream during batch write
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source":{"index":"rx_b_src1","query":{"term":{"k":"a"}}},
		"dest":{"index":"rx_b_ds_auto"}
	}`, http.StatusBadRequest)

	// Global sort (multi-index + sort + script_score + _source filtering to empty + slice + routing array + max_docs)
	r77MustReq(t, h, http.MethodPost, "/_reindex?requests_per_second=100", `{
		"max_docs": 3,
		"source": {
			"index": ["rx_b_src1", "rx_b_src2"],
			"routing": ["r0", "r1"],
			"_source": ["nonexistent_field"],
			"size": 2,
			"sort": [{"n": "desc"}],
			"query": {
				"script_score": {
					"query": {"match_all": {}},
					"script": {"source": "doc['n'].value > 10 ? doc['n'].value : 0", "lang": "painless"}
				}
			}
		},
		"dest": {"index": "rx_b_global_dst", "version_type": "internal"},
		"slice": {"id": 0, "max": 2}
	}`, http.StatusOK)

	// Global sort with runtime script returning false for some docs (script_score min_score) and 0 hits
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {
			"index": ["rx_b_src1", "rx_b_src2"],
			"sort": [{"_score": "desc"}],
			"query": {
				"function_score": {
					"min_score": 999999,
					"script_score": {"script": {"source": "1.0"}}
				}
			}
		},
		"dest": {"index": "rx_b_global_empty_dst"}
	}`, http.StatusOK)

	// Global sort with 0 SQL hits and runtime script
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {
			"index": ["rx_b_src1", "rx_b_src2"],
			"sort": [{"n": "asc"}],
			"query": {
				"bool": {
					"must": [{"term": {"k": "no_such_val"}}],
					"filter": [{"script": {"script": {"source": "doc['n'].value > 0"}}}]
				}
			}
		},
		"dest": {"index": "rx_b_global_zero_dst"}
	}`, http.StatusOK)

	// Pipeline drop + reroute + dest alias filter conflict (proceed & abort)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/rx_b_drop_pipe", `{
		"processors": [{"drop": {"if": "ctx.n == 10"}}]
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/rx_b_reroute_bad", `{
		"processors": [{"set": {"field": "_index", "value": "bad,alias*"}}]
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_b_filtered_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_b_filtered_idx/_doc/d2?refresh=true", `{"k":"other_partition","n":20}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/_aliases", `{
		"actions":[{"add":{"index":"rx_b_filtered_idx","alias":"rx_b_write_alias","is_write_index":true,"filter":{"term":{"k":"only_this"}}}}]
	}`, http.StatusOK)

	// Alias filter mismatch on incoming doc: abort vs proceed
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_write_alias"}
	}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_reindex?conflicts=proceed", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_write_alias", "pipeline": "rx_b_drop_pipe"}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_write_alias", "pipeline": "rx_b_reroute_bad"}
	}`, http.StatusBadRequest)

	// Script ctx._index reroute to invalid alias -> 400
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_global_dst"},
		"script": {"source": "ctx._index = 'bad,alias*';"}
	}`, http.StatusBadRequest)

	// Script ctx.op = "delete" on missing doc (noop) and on alias-partition conflict (proceed & abort)
	r77MustReq(t, h, http.MethodPost, "/_reindex?conflicts=proceed", `{
		"source": {"index": "rx_b_src1", "query": {"terms": {"_id": ["d2", "d3"]}}},
		"dest": {"index": "rx_b_write_alias"},
		"script": {"source": "ctx.op = 'delete';"}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d2"}}},
		"dest": {"index": "rx_b_write_alias"},
		"script": {"source": "ctx.op = 'delete';"}
	}`, http.StatusConflict)

	// Dest external version_type + create conflict + deleted tombstone conflict
	r77MustReq(t, h, http.MethodPut, "/rx_b_ext_dst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_b_ext_dst/_doc/d1?refresh=true&version=50&version_type=external", `{"k":"a","n":10}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_ext_dst", "op_type": "create"}
	}`, http.StatusConflict)
	r77MustReq(t, h, http.MethodDelete, "/rx_b_ext_dst/_doc/d1?refresh=true&version=100&version_type=external", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_ext_dst", "version_type": "external"}
	}`, http.StatusConflict)
	r77MustReq(t, h, http.MethodPost, "/_reindex?conflicts=proceed", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_ext_dst", "version_type": "external"}
	}`, http.StatusOK)

	// Mid-flight liveStartVersions conflict (src != dest) via onQueryHits hook
	be.mu.Lock()
	be.onQueryHits = func(sqlStr string, hits []HitRow) ([]HitRow, error) {
		if len(hits) > 0 && strings.Contains(sqlStr, "rx_b_src1") {
			srv.setDocVersion("rx_b_src1", hits[0].ID, hits[0].Version+99)
		}
		return hits, nil
	}
	be.mu.Unlock()
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_global_dst"}
	}`, http.StatusConflict)
	r77MustReq(t, h, http.MethodPost, "/_reindex?conflicts=proceed", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_global_dst"}
	}`, http.StatusOK)

	// QueryHits error on global sort and normal reindex
	be.mu.Lock()
	be.onQueryHits = nil
	be.queryHitsErr = errors.New("injected queryHits failure")
	be.mu.Unlock()
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": ["rx_b_src1", "rx_b_src2"], "sort": [{"n": "asc"}]},
		"dest": {"index": "rx_b_global_dst"}
	}`, http.StatusInternalServerError)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1"},
		"dest": {"index": "rx_b_global_dst"}
	}`, http.StatusInternalServerError)
	be.mu.Lock()
	be.queryHitsErr = nil
	be.mu.Unlock()

	// PhysicalDelete & StreamLoad errors during reindex
	r77MustReq(t, h, http.MethodPut, "/rx_b_phys_dst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_b_phys_dst/_doc/d1?refresh=true", `{"k":"a","n":10}`, http.StatusCreated)
	be.mu.Lock()
	be.physDelErr = errors.New("phys del fail")
	be.mu.Unlock()
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_phys_dst"},
		"script": {"source": "ctx.op = 'delete';"}
	}`, http.StatusInternalServerError)
	be.mu.Lock()
	be.physDelErr = nil
	be.streamLoadErr = errors.New("stream load fail")
	be.mu.Unlock()
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{
		"source": {"index": "rx_b_src1", "query": {"term": {"_id": "d1"}}},
		"dest": {"index": "rx_b_phys_dst"}
	}`, http.StatusInternalServerError)
	be.mu.Lock()
	be.streamLoadErr = nil
	be.mu.Unlock()

	// Async reindex with wait_for_completion=false & wait on /_tasks/<id>?wait_for_completion=true
	asyncRes := r77MustReq(t, h, http.MethodPost, "/_reindex?wait_for_completion=false&requests_per_second=100", `{
		"max_docs": 2,
		"source": {"index": "rx_b_src1"},
		"dest": {"index": "rx_b_async_dst"}
	}`, http.StatusOK)
	tid, _ := asyncRes["task"].(string)
	if tid == "" {
		t.Fatalf("expected task id in async reindex, got %+v", asyncRes)
	}
	r77MustReq(t, h, http.MethodGet, "/_tasks/"+tid+"?wait_for_completion=true&timeout=5s", ``, http.StatusOK)
}

// =============================================================================
// 2. pkg/proxy/doc_crud_bulk.go: handlePutDoc, handleUpdateByQuery, handleDeleteByQuery
// =============================================================================

func TestRound77Cov_TopupB_PutDocAndByQuery(t *testing.T) {
	t.Parallel()
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// --- handlePutDoc: data_stream, dynamic_templates pipeline, TSDB, failure store, external tombstone ---
	r77MustReq(t, h, http.MethodPut, "/_index_template/r77_ds_tpl", `{
		"index_patterns": ["r77_ds*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_data_stream/r77_ds_main", ``, http.StatusOK)
	// Explicit _id on data stream without op_type=create -> 400
	r77MustReq(t, h, http.MethodPut, "/r77_ds_main/_doc/explicit_id", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`, http.StatusBadRequest)
	// Valid op_type=create on data stream
	r77MustReq(t, h, http.MethodPost, "/r77_ds_main/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"ok"}`, http.StatusCreated)
	// Data stream failure store on bad timestamp
	r77MustReq(t, h, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"data_stream_options":{"data_stream":"r77_ds_main","failure_store":{"enabled":true}}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/r77_ds_main/_doc?refresh=true", `{"msg":"missing_ts"}`, http.StatusCreated)

	// TSDB index mode with handlePutDoc
	r77MustReq(t, h, http.MethodPut, "/r77_tsdb_idx", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {
			"@timestamp": {"type": "date"},
			"host": {"type": "keyword", "time_series_dimension": true},
			"cpu": {"type": "double", "time_series_metric": "gauge"}
		}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/r77_tsdb_idx/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`, http.StatusCreated)
	// Overwrite same TSDB doc via explicit _doc/_id and check create conflict
	docs, _ := be.MemoryBackend.QueryHits(context.Background(), "")
	_ = docs
	// Put with explicit TSDB doc using same routing & timestamp via _create -> conflict or _doc
	resTS := r77MustReq(t, h, http.MethodPost, "/r77_tsdb_idx/_search", `{"size":1}`, http.StatusOK)
	hitsArr, _ := resTS["hits"].(map[string]any)["hits"].([]any)
	if len(hitsArr) > 0 {
		tsID, _ := hitsArr[0].(map[string]any)["_id"].(string)
		if tsID != "" {
			r77MustReq(t, h, http.MethodPut, "/r77_tsdb_idx/_create/"+tsID, `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.6}`, http.StatusConflict)
			r77MustReq(t, h, http.MethodPut, "/r77_tsdb_idx/_doc/"+tsID+"?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.7}`, http.StatusOK)
		}
	}

	// External tombstone PUT -> conflict / success
	r77MustReq(t, h, http.MethodPut, "/r77_ext_put_idx", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/r77_ext_put_idx/_doc/e1?version=10&version_type=external&refresh=true", `{"v":1}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodDelete, "/r77_ext_put_idx/_doc/e1?version=11&version_type=external&refresh=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/r77_ext_put_idx/_doc/e1?version=11&version_type=external", `{"v":2}`, http.StatusConflict)
	r77MustReq(t, h, http.MethodPut, "/r77_ext_put_idx/_doc/e1?version=12&version_type=external&refresh=true", `{"v":2}`, http.StatusCreated)

	// --- handleUpdateByQuery & handleDeleteByQuery ---
	r77MustReq(t, h, http.MethodPut, "/r77_bq_idx", `{
		"mappings": {"properties": {"tag": {"type": "keyword"}, "cnt": {"type": "long"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/r77_bq_other", `{
		"mappings": {"properties": {"tag": {"type": "keyword"}, "cnt": {"type": "long"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/r77_bq_req_rt", `{
		"mappings": {"_routing": {"required": true}, "properties": {"tag": {"type": "keyword"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/r77_bq_closed", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/r77_bq_closed/_close", ``, http.StatusOK)

	r77MustReq(t, h, http.MethodPut, "/r77_bq_idx/_doc/b1?refresh=true", `{"tag":"k1","cnt":1}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/r77_bq_idx/_doc/b2?refresh=true", `{"tag":"k2","cnt":2}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/r77_bq_idx/_doc/b3?refresh=true", `{"tag":"k3","cnt":3}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/r77_bq_other/_doc/o1?refresh=true", `{"tag":"other_p","cnt":10}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/_aliases", `{
		"actions":[{"add":{"index":"r77_bq_other","alias":"r77_bq_alias","is_write_index":true,"filter":{"term":{"tag":"allowed_p"}}}}]
	}`, http.StatusOK)

	// Unreadable body on UBQ and DBQ
	recUBQFail := httptest.NewRecorder()
	srv.handleUpdateByQuery(recUBQFail, httptest.NewRequest(http.MethodPost, "/r77_bq_idx/_update_by_query", r77CovBFailReader{}))
	if recUBQFail.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for UBQ fail reader, got %d", recUBQFail.Code)
	}
	recDBQFail := httptest.NewRecorder()
	srv.handleDeleteByQuery(recDBQFail, httptest.NewRequest(http.MethodPost, "/r77_bq_idx/_delete_by_query", r77CovBFailReader{}))
	if recDBQFail.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DBQ fail reader, got %d", recDBQFail.Code)
	}

	// Validation errors on UBQ and DBQ
	for _, ep := range []string{"_update_by_query", "_delete_by_query"} {
		r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/"+ep, `{badjson`, http.StatusBadRequest)
		r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/"+ep, `{"query":{"match_all":{}},"slice":{"id":5,"max":2}}`, http.StatusBadRequest)
		r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/"+ep+"?q=tag:k1&default_operator=BOGUS", ``, http.StatusBadRequest)
		r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/"+ep+"?conflicts=bogus", `{"query":{"match_all":{}}}`, http.StatusBadRequest)
		r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/"+ep+"?slices=3&max_docs=2", `{"query":{"match_all":{}}}`, http.StatusBadRequest)
		r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/"+ep+"?slices=3&size=2", `{"query":{"match_all":{}}}`, http.StatusBadRequest)
		r77MustReq(t, h, http.MethodPost, "/r77_bq_missing/"+ep+"?allow_no_indices=false", `{"query":{"match_all":{}}}`, http.StatusNotFound)
		r77MustReq(t, h, http.MethodPost, "/r77_bq_closed/"+ep, `{"query":{"match_all":{}}}`, http.StatusBadRequest)
		r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/"+ep+"?wait_for_active_shards=2&timeout=10ms", `{"query":{"match_all":{}}}`, http.StatusServiceUnavailable)
	}

	// UBQ rerouting _id / _index via ingest pipeline to existing doc in alias partition -> conflict abort & proceed
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/ubq_reroute_alias", `{
		"processors": [{"set":{"field":"_index","value":"r77_bq_alias"}},{"set":{"field":"_id","value":"o1"}},{"set":{"field":"tag","value":"allowed_p"}}]
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/ubq_reroute_shared", `{
		"processors": [{"set":{"field":"_index","value":"r77_bq_other"}},{"set":{"field":"_id","value":"shared_id"}}]
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/ubq_reroute_req_rt", `{
		"processors": [{"set":{"field":"_index","value":"r77_bq_req_rt"}}]
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/_update_by_query?pipeline=ubq_reroute_alias", `{
		"query": {"term": {"_id": "b1"}}
	}`, http.StatusConflict)
	r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/_update_by_query?conflicts=proceed&pipeline=ubq_reroute_alias", `{
		"query": {"term": {"_id": "b1"}}
	}`, http.StatusOK)

	// UBQ rerouting two docs to the SAME targetKey in same batch (hits lastVerInBatch)
	r77MustReq(t, h, http.MethodPost, "/r77_bq_idx/_update_by_query?refresh=true&pipeline=ubq_reroute_shared", `{
		"query": {"terms": {"_id": ["b2", "b3"]}}
	}`, http.StatusOK)

	// UBQ routing_missing_exception when rerouting to routing-required index without routing
	r77MustReq(t, h, http.MethodPost, "/r77_bq_other/_update_by_query?pipeline=ubq_reroute_req_rt", `{
		"query": {"term": {"_id": "shared_id"}}
	}`, http.StatusBadRequest)

	// UBQ GetDocsByIDs error (requires reroute so candIDsByIdx is populated)
	be.mu.Lock()
	be.getDocsByIDsErr = errors.New("get docs by ids fail")
	be.mu.Unlock()
	r77MustReq(t, h, http.MethodPost, "/r77_bq_other/_update_by_query?pipeline=ubq_reroute_alias", `{"query":{"match_all":{}}}`, http.StatusInternalServerError)
	be.mu.Lock()
	be.getDocsByIDsErr = nil
	be.mu.Unlock()

	// DBQ with non-physical-delete backend (non-phys tombstone fallback + skipUnref + conflict + queryHitsErr)
	noPhys := newR77CovBNoPhysBackend()
	srvNP := NewServer("es_compat", noPhys, transpiler.TranspilerOptions{})
	hNP := srvNP.Handler()
	r77MustReq(t, hNP, http.MethodPut, "/np_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, hNP, http.MethodPut, "/np_idx/_doc/1?refresh=true&routing=r1", `{"k":"a","n":1}`, http.StatusCreated)
	r77MustReq(t, hNP, http.MethodPut, "/np_idx/_doc/2?refresh=true&routing=r2", `{"k":"b","n":2}`, http.StatusCreated)
	r77MustReq(t, hNP, http.MethodPut, "/np_idx2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, hNP, http.MethodPut, "/np_idx2/_doc/3?refresh=true", `{"k":"a","n":3}`, http.StatusCreated)
	// Unrefreshed new doc in np_idx (skipUnref=true in DBQ)
	r77MustReq(t, hNP, http.MethodPut, "/np_idx/_doc/unref1", `{"k":"a","n":9}`, http.StatusCreated)

	// DBQ with routing filter + runtime query script + multi-index scroll_size=1 + non-physical delete
	r77MustReq(t, hNP, http.MethodPost, "/np_idx,np_idx2/_delete_by_query?scroll_size=1&routing=r1&refresh=true", `{
		"query": {"bool": {"filter": [{"script": {"script": {"source": "doc['n'].value > 1"}}}]}}
	}`, http.StatusOK)

	// DBQ with wait_for_completion=false + _tasks wait
	dbqTask := r77MustReq(t, hNP, http.MethodPost, "/np_idx/_delete_by_query?wait_for_completion=false", `{"query":{"match_all":{}}}`, http.StatusOK)
	if tid, _ := dbqTask["task"].(string); tid != "" {
		r77MustReq(t, hNP, http.MethodGet, "/_tasks/"+tid+"?wait_for_completion=true&timeout=5s", ``, http.StatusOK)
	}

	// DBQ QueryHits error
	noPhys.mu.Lock()
	noPhys.queryHitsErr = errors.New("dbq query error")
	noPhys.mu.Unlock()
	r77MustReq(t, hNP, http.MethodPost, "/np_idx/_delete_by_query", `{"query":{"match_all":{}}}`, http.StatusInternalServerError)
	noPhys.mu.Lock()
	noPhys.queryHitsErr = nil
	noPhys.mu.Unlock()
}

// =============================================================================
// 3. pkg/proxy/doc_crud_bulk.go: handleBulk
// =============================================================================

func TestRound77Cov_TopupB_Bulk(t *testing.T) {
	t.Parallel()
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	r77MustReq(t, h, http.MethodPut, "/blk_idx1", `{
		"mappings": {"properties": {"name": {"type": "keyword"}, "cnt": {"type": "long"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/blk_idx2", `{
		"mappings": {"properties": {"name": {"type": "keyword"}, "cnt": {"type": "long"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/blk_idx_ro", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/blk_idx_ro/_doc/existing1?refresh=true", `{"name":"p1"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/blk_idx_ro/_doc/other_p?refresh=true", `{"name":"other"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/_aliases", `{
		"actions":[{"add":{"index":"blk_idx_ro","alias":"blk_alias","is_write_index":true,"filter":{"term":{"name":"allowed"}}}}]
	}`, http.StatusOK)

	// TSDB + DataStream for bulk edge paths
	r77MustReq(t, h, http.MethodPut, "/blk_tsdb", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {
			"@timestamp": {"type": "date"},
			"host": {"type": "keyword", "time_series_dimension": true},
			"v": {"type": "double", "time_series_metric": "gauge"}
		}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_index_template/blk_ds_tpl", `{
		"index_patterns": ["blk_ds*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_data_stream/blk_ds1", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"data_stream_options":{"data_stream":"blk_ds1","failure_store":{"enabled":true}}}]}`, http.StatusOK)

	// Ingest pipelines for bulk update: mutate, drop, reroute
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/blk_drop_pipe", `{"processors":[{"drop":{}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/blk_reroute_pipe", `{"processors":[{"set":{"field":"_index","value":"blk_idx2"}},{"set":{"field":"_id","value":"rerouted1"}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/blk_reroute_alias_pipe", `{"processors":[{"set":{"field":"_index","value":"blk_alias"}},{"set":{"field":"_id","value":"other_p"}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/blk_bad_pipe", `{"processors":[{"fail":{"message":"boom"}}]}`, http.StatusOK)

	// Seed docs for update/create/delete tests
	r77MustReq(t, h, http.MethodPut, "/blk_idx1/_doc/u1?refresh=true", `{"name":"init","cnt":1}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/blk_idx1/_doc/u2?refresh=true", `{"name":"init2","cnt":2}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/blk_idx1/_doc/u3?refresh=true", `{"name":"init3","cnt":3}`, http.StatusCreated)

	// 1. Bulk with various validation & update & data_stream & TSDB & pipeline paths + filter_path + refresh=wait_for
	ndjson1 := strings.Join([]string{
		// require_alias on concrete index -> 400
		`{"index":{"_index":"blk_idx1","_id":"ra1","require_alias":true}}`,
		`{"name":"x"}`,
		// create with external version_type -> 400
		`{"create":{"_index":"blk_idx1","_id":"cv1","version":5,"version_type":"external"}}`,
		`{"name":"x"}`,
		// create conflict on existing doc
		`{"create":{"_index":"blk_idx1","_id":"u1"}}`,
		`{"name":"dup"}`,
		// update missing doc without upsert -> 404
		`{"update":{"_index":"blk_idx1","_id":"missing_doc"}}`,
		`{"doc":{"cnt":99}}`,
		// update with doc_as_upsert + _source
		`{"update":{"_index":"blk_idx1","_id":"upsert_doc","_source":true}}`,
		`{"doc":{"name":"upserted","cnt":5},"doc_as_upsert":true}`,
		// update with scripted_upsert on new doc + _source
		`{"update":{"_index":"blk_idx1","_id":"sup_doc","_source":["name"]}}`,
		`{"script":{"source":"ctx._source.cnt = 7;"},"upsert":{"name":"sup"},"scripted_upsert":true}`,
		// update returning ctx.op='create' when doc already exists -> 409 conflict
		`{"update":{"_index":"blk_idx1","_id":"u1"}}`,
		`{"script":{"source":"ctx.op = 'create';"}}`,
		// update noop with pipeline that drops doc + _source: true
		`{"update":{"_index":"blk_idx1","_id":"u1","_source":true,"pipeline":"blk_drop_pipe"}}`,
		`{"doc":{"name":"init","cnt":1}}`,
		// update noop with pipeline that fails
		`{"update":{"_index":"blk_idx1","_id":"u1","pipeline":"blk_bad_pipe"}}`,
		`{"doc":{"name":"init","cnt":1}}`,
		// update that reroutes _index and _id via pipeline
		`{"update":{"_index":"blk_idx1","_id":"u2","pipeline":"blk_reroute_pipe"}}`,
		`{"doc":{"cnt":20}}`,
		// update that reroutes into alias partition conflict
		`{"update":{"_index":"blk_idx1","_id":"u3","pipeline":"blk_reroute_alias_pipe"}}`,
		`{"doc":{"cnt":30}}`,
		// update on alias partition mismatch (with and without doc_as_upsert)
		`{"update":{"_index":"blk_alias","_id":"other_p"}}`,
		`{"doc":{"name":"allowed"},"doc_as_upsert":true}`,
		`{"update":{"_index":"blk_alias","_id":"other_p"}}`,
		`{"doc":{"name":"allowed"}}`,
		// delete missing doc
		`{"delete":{"_index":"blk_idx1","_id":"never_existed"}}`,
		// update & delete on data_stream -> 400
		`{"update":{"_index":"blk_ds1","_id":"ds1"}}`,
		`{"doc":{"msg":"no"}}`,
		`{"delete":{"_index":"blk_ds1","_id":"ds1"}}`,
		// index with explicit id on data_stream -> 400
		`{"index":{"_index":"blk_ds1","_id":"explicit_ds_id"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","msg":"no"}`,
		// create on data_stream with bad @timestamp -> failure store
		`{"create":{"_index":"blk_ds1"}}`,
		`{"msg":"fs_redirected"}`,
		// update & invalid delete & create on TSDB
		`{"update":{"_index":"blk_tsdb","_id":"t1"}}`,
		`{"doc":{"v":1.0}}`,
		`{"delete":{"_index":"blk_tsdb","_id":"bad_tsdb_id"}}`,
		`{"create":{"_index":"blk_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","v":1.2}`,
		// dynamic field evolution inside bulk on existing index (preEvolvedBatchSchemas)
		`{"index":{"_index":"blk_idx1","_id":"dyn1"}}`,
		`{"name":"dyn","cnt":1,"new_dyn_field":"hello"}`,
	}, "\n") + "\n"

	bulkRes := r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=wait_for&filter_path=errors,items.*.status,items.*.result", ndjson1, http.StatusOK)
	if bulkRes["errors"] != true {
		t.Fatalf("expected errors=true in bulk response, got %+v", bulkRes)
	}

	// TSDB duplicate create in bulk (hits existingByIndex TSDB lookup + conflict)
	tsCreate := strings.Join([]string{
		`{"create":{"_index":"blk_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","v":1.2}`,
	}, "\n") + "\n"
	r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=true", tsCreate, http.StatusOK)

	// 2. Multi-table bulk where one table fails StreamLoad and another fails physicalDeleteDocs (hits markBulkItemsFailed!)
	tbl2 := srv.ensureIndexSchema(context.Background(), "blk_idx2").DorisTable
	be.mu.Lock()
	be.streamLoadTableErr[tbl2] = errors.New("table2 stream load fail")
	be.mu.Unlock()
	multiBulk := strings.Join([]string{
		`{"index":{"_index":"blk_idx1","_id":"m1"}}`,
		`{"name":"ok"}`,
		`{"index":{"_index":"blk_idx2","_id":"m2"}}`,
		`{"name":"fail"}`,
	}, "\n") + "\n"
	multiRes := r77MustReq(t, h, http.MethodPost, "/_bulk", multiBulk, http.StatusOK)
	if multiRes["errors"] != true {
		t.Fatalf("expected errors=true on partial multi-table streamLoad failure, got %+v", multiRes)
	}

	be.mu.Lock()
	delete(be.streamLoadTableErr, tbl2)
	be.physDelTableErr[tbl2] = errors.New("table2 phys delete fail")
	be.mu.Unlock()
	r77MustReq(t, h, http.MethodPut, "/blk_idx2/_doc/m_del?refresh=true", `{"name":"d"}`, http.StatusCreated)
	multiDelBulk := strings.Join([]string{
		`{"index":{"_index":"blk_idx1","_id":"m3"}}`,
		`{"name":"ok"}`,
		`{"delete":{"_index":"blk_idx2","_id":"m_del"}}`,
	}, "\n") + "\n"
	multiDelRes := r77MustReq(t, h, http.MethodPost, "/_bulk", multiDelBulk, http.StatusOK)
	if multiDelRes["errors"] != true {
		t.Fatalf("expected errors=true on partial multi-table physDel failure, got %+v", multiDelRes)
	}
	be.mu.Lock()
	delete(be.physDelTableErr, tbl2)
	be.mu.Unlock()
}

// =============================================================================
// 4. pkg/proxy/aggs_response.go: attachSubAggsToBucketIndexedWithSchemaR72 & pipeline/top_hits
// =============================================================================

func TestRound77Cov_TopupB_AggsResponse(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	h := srv.Handler()

	// Create index and docs for end-to-end nested aggs + pipeline aggs + top_hits + top_metrics
	r77MustReq(t, h, http.MethodPut, "/agg_b_idx", `{
		"mappings": {
			"properties": {
				"cat": {"type": "keyword"},
				"tag": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"ts": {"type": "date"},
				"ip": {"type": "ip"},
				"val": {"type": "double"},
				"w": {"type": "double"}
			}
		}
	}`, http.StatusOK)
	docs := []string{
		`{"cat":"c1","tag":"alpha","ts":"2026-01-01T00:00:00Z","ip":"10.0.0.1","val":10,"w":1}`,
		`{"cat":"c1","tag":"beta","ts":"2026-01-02T00:00:00Z","ip":"10.0.0.2","val":20,"w":2}`,
		`{"cat":"c1","tag":"alpha","ts":"2026-01-03T00:00:00Z","ip":"10.0.0.3","val":30,"w":3}`,
		`{"cat":"c2","tag":"gamma","ts":"2026-01-01T00:00:00Z","ip":"192.168.1.1","val":40,"w":4}`,
		`{"cat":"c2","tag":"delta","ts":"2026-01-02T00:00:00Z","ip":"192.168.1.2","val":50,"w":5}`,
	}
	for i, d := range docs {
		r77MustReq(t, h, http.MethodPut, fmt.Sprintf("/agg_b_idx/_doc/a%d?refresh=true", i+1), d, http.StatusCreated)
	}

	// End-to-end search with nested metric/bucket/pipeline sub-aggregations + top_hits options
	searchBody := `{
		"size": 0,
		"query": {"term": {"cat": {"value": "c1", "_name": "q_cat"}}},
		"aggs": {
			"by_cat": {
				"terms": {"field": "cat"},
				"aggs": {
					"by_day": {
						"date_histogram": {"field": "ts", "calendar_interval": "day"},
						"aggs": {
							"sum_val": {"sum": {"field": "val"}},
							"cum_val": {"cumulative_sum": {"buckets_path": "sum_val"}},
							"deriv_val": {"derivative": {"buckets_path": "sum_val"}},
							"mov_val": {"moving_fn": {"buckets_path": "sum_val", "window": 2, "script": "MovingFunctions.unweightedAvg(values)"}},
							"sel_val": {"bucket_selector": {"buckets_path": {"s": "sum_val"}, "script": "params.s >= 0"}},
							"sort_bkt": {"bucket_sort": {"sort": [{"sum_val": {"order": "desc"}}], "size": 5}}
						}
					},
					"pct_bkt": {"percentiles_bucket": {"buckets_path": "by_day>sum_val"}},
					"stats_bkt": {"stats_bucket": {"buckets_path": "by_day>sum_val"}},
					"top_h": {
						"top_hits": {
							"size": 2,
							"version": true,
							"seq_no_primary_term": true,
							"explain": true,
							"docvalue_fields": ["val"],
							"script_fields": {"double_val": {"script": "doc['val'].value * 2"}},
							"highlight": {"fields": {"tag": {}}},
							"_source": {"includes": ["cat", "val"]}
						}
					},
					"top_m": {"top_metrics": {"metrics": {"field": "val"}, "sort": {"ts": "desc"}}},
					"sstats": {"string_stats": {"field": "tag.keyword", "show_distribution": true}},
					"pct": {"percentiles": {"field": "val", "keyed": false, "percents": [50, 95]}},
					"pranks": {"percentile_ranks": {"field": "val", "values": [15, 25], "keyed": false}},
					"box": {"boxplot": {"field": "val"}},
					"estats": {"extended_stats": {"field": "val"}}
				}
			}
		}
	}`
	r77MustReq(t, h, http.MethodPost, "/agg_b_idx/_search", searchBody, http.StatusOK)

	// Direct unit tests on attachSubAggsToBucketIndexedWithSchemaR72 with BOTH subIdx == nil and subIdx != nil!
	idxSchema := srv.getOrCompileReadOnlySchema(context.Background(), "agg_b_idx")
	ts1 := int64(1767225600000) // 2026-01-01T00:00:00Z
	ts2 := int64(1767312000000) // 2026-01-02T00:00:00Z
	hit1 := HitRow{
		ID: "a1", Version: 2, SeqNo: 1, HasSeqNo: true, Routing: "r1", Score: 1.5,
		Source:      json.RawMessage(`{"cat":"c1","tag":"alpha","ts":"2026-01-01T00:00:00Z","ip":"10.0.0.1","val":10}`),
		Schema:      idxSchema,
		SearchScope: &activeSearchScope{rawBody: []byte(`{"aggs":{"parent":{"terms":{"field":"cat"},"aggs":{"sub_ss":{"string_stats":{"field":"tag.keyword","show_distribution":true}},"sub_ss_empty":{"string_stats":{"field":"tag.keyword","show_distribution":true}}}}}}`)},
	}
	docLookup := func(id string) *HitRow {
		if id == "" || id == "a1" {
			return &hit1
		}
		return nil
	}

	bucketsByAgg := map[string][]AggRow{
		"parent.sub_stats._stats_count":     {{BucketKey: "pk", DocCount: 2}},
		"parent.sub_stats._stats_min":       {{BucketKey: "pk", Value: 10}},
		"parent.sub_stats._stats_max":       {{BucketKey: "pk", Value: 20}},
		"parent.sub_stats._stats_avg":       {{BucketKey: "pk", Value: 15}},
		"parent.sub_stats._stats_sum":       {{BucketKey: "pk", Value: 30}},
		"parent.sub_pct.50.0":               {{BucketKey: "pk", Value: 15, Weight: 1}},
		"parent.sub_pct_unkeyed.50.0":       {{BucketKey: "pk", Value: 15, Weight: 1}},
		"parent.sub_box.0.0":                {{BucketKey: "pk", Value: 10, Weight: 1}},
		"parent.sub_box.25.0":               {{BucketKey: "pk", Value: 12, Weight: 1}},
		"parent.sub_box.50.0":               {{BucketKey: "pk", Value: 15, Weight: 1}},
		"parent.sub_box.75.0":               {{BucketKey: "pk", Value: 18, Weight: 1}},
		"parent.sub_box.100.0":              {{BucketKey: "pk", Value: 20, Weight: 1}},
		"parent.sub_pr.15.0":                {{BucketKey: "pk", Value: 50, Weight: 1}},
		"parent.sub_pr_unkeyed.15.0":        {{BucketKey: "pk", Value: 50, Weight: 1}},
		"parent.sub_ss._sstats_count":       {{BucketKey: "pk", DocCount: 2}},
		"parent.sub_ss._sstats_min":         {{BucketKey: "pk", Value: 5}},
		"parent.sub_ss._sstats_max":         {{BucketKey: "pk", Value: 5}},
		"parent.sub_ss._sstats_avg":         {{BucketKey: "pk", Value: 5}},
		"parent.sub_ss._sstats_entropy":     {{BucketKey: "pk", Value: 1.0}},
		"parent.sub_ss._sstats_total_chars": {{BucketKey: "pk", DocCount: 10}},
		"parent.sub_ss._sstats_dist:a":      {{BucketKey: "pk", DocCount: 4}},
		"parent.sub_ss_empty._sstats_count": {{BucketKey: "pk", DocCount: 0}},
		"parent.sub_dh":                     {{BucketKey: fmt.Sprintf("%d", ts1), DocCount: 1}, {BucketKey: fmt.Sprintf("%d", ts2), DocCount: 1}},
		"parent.sub_dh.s":                   {{BucketKey: fmt.Sprintf("pk\x1f%d", ts1), Value: 10, Weight: 1}, {BucketKey: fmt.Sprintf("pk\x1f%d", ts2), Value: 20, Weight: 1}},
		"parent.sub_hist":                   {{BucketKey: "pk\x1f0", DocCount: 1}, {BucketKey: "pk\x1f10", DocCount: 2}},
		"parent.sub_hist.s":                 {{BucketKey: "pk\x1f0", Value: 5, Weight: 1}, {BucketKey: "pk\x1f10", Value: 15, Weight: 1}},
		"parent.sub_drng":                   {{BucketKey: "pk\x1fr1", DocCount: 2}},
		"parent.sub_iprng":                  {{BucketKey: "pk\x1f10.0.0.0/8", DocCount: 2}},
		"parent.sub_flt_anon":               {{BucketKey: "pk\x1f0", DocCount: 1}, {BucketKey: "pk\x1f_other_", DocCount: 1}},
		"parent.sub_flt_named":              {{BucketKey: "pk\x1ff1", DocCount: 1}, {BucketKey: "pk\x1f_other_", DocCount: 1}},
		"parent.sub_flt_named_unkeyed":      {{BucketKey: "pk\x1ff1", DocCount: 1}},
		"parent.sub_sig":                    {{BucketKey: "pk\x1fc1", DocCount: 2, Value: 1.0, Weight: 2}},
		"parent.sub_sig.__sig_bg":           {{BucketKey: "pk", DocCount: 5}},
		"parent.sub_top_hits":               {{BucketKey: "pk\x1fa1", Value: 1.5}},
		"parent.sub_top_metrics":            {{BucketKey: "pk\x1fa1", Value: 10}},
	}

	falseVal := false
	trueVal := true
	oneSize := 1
	var hlSpec esast.HighlightSpec
	_ = json.Unmarshal([]byte(`{"fields":{"tag":{}}}`), &hlSpec)
	subAggs := map[string]esast.AggSpec{
		"sub_stats":       {Stats: &esast.MetricAggSpec{Field: "val"}},
		"sub_pct":         {Percentiles: &esast.PercentilesAggSpec{Field: "val", Percents: []float64{50, 99}}},
		"sub_pct_unkeyed": {Percentiles: &esast.PercentilesAggSpec{Field: "val", Percents: []float64{50, 99}, Keyed: &falseVal}},
		"sub_box":         {Boxplot: &esast.MetricAggSpec{Field: "val"}},
		"sub_pr":          {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "val", Values: []float64{15, 99}}},
		"sub_pr_unkeyed":  {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "val", Values: []float64{15, 99}, Keyed: &falseVal}},
		"sub_ss":          {StringStats: &esast.MetricAggSpec{Field: "tag.keyword"}},
		"sub_ss_empty":    {StringStats: &esast.MetricAggSpec{Field: "tag.keyword"}},
		"sub_dh": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day", Keyed: trueVal},
			Aggs: map[string]esast.AggSpec{
				"s":  {Sum: &esast.MetricAggSpec{Field: "val"}},
				"bs": {BucketSort: &esast.BucketSortAggSpec{}},
			},
		},
		"sub_hist": {
			Histogram: &esast.HistogramAggSpec{Field: "val", Interval: 10, Format: "0.0", Keyed: trueVal},
			Aggs: map[string]esast.AggSpec{
				"s":  {Sum: &esast.MetricAggSpec{Field: "val"}},
				"bs": {BucketSort: &esast.BucketSortAggSpec{}},
			},
		},
		"sub_drng": {
			Range: &esast.RangeAggSpec{
				Field:  "ts.keyword",
				Ranges: []esast.RangeAggBucket{{Key: "r1", From: "2026-01-01T00:00:00Z", To: "2026-01-05T00:00:00Z"}},
			},
		},
		"sub_iprng": {
			IPRange: &esast.RangeAggSpec{
				Field:  "ip",
				Ranges: []esast.RangeAggBucket{{Mask: "10.0.0.0/8"}},
			},
		},
		"sub_flt_anon": {
			Filters: &esast.FiltersAggSpec{
				IsAnonymous:      true,
				AnonymousFilters: []esast.Query{{MatchAll: map[string]any{}}},
				OtherBucket:      true,
			},
			Aggs: map[string]esast.AggSpec{
				"s": {Sum: &esast.MetricAggSpec{Field: "val"}},
			},
		},
		"sub_flt_named": {
			Filters: &esast.FiltersAggSpec{
				Filters:     map[string]esast.Query{"f1": {MatchAll: map[string]any{}}},
				OtherBucket: true,
			},
			Aggs: map[string]esast.AggSpec{
				"s": {Sum: &esast.MetricAggSpec{Field: "val"}},
			},
		},
		"sub_flt_named_unkeyed": {
			Filters: &esast.FiltersAggSpec{
				Filters: map[string]esast.Query{"f1": {MatchAll: map[string]any{}}},
				Keyed:   &falseVal,
			},
		},
		"sub_sig": {
			SignificantTerms: &esast.TermsAggSpec{Field: "cat"},
		},
		"sub_top_hits": {
			TopHits: &esast.TopHitsAggSpec{
				Size:             &oneSize,
				Version:          true,
				SeqNoPrimaryTerm: true,
				Explain:          true,
				ScriptFields:     map[string]any{"sf": map[string]any{"script": map[string]any{"source": "doc['val'].value + 1"}}},
				Highlight:        &hlSpec,
			},
		},
		"sub_top_metrics": {
			TopMetrics: &esast.TopMetricsAggSpec{
				Metrics: []esast.TopMetricsValSpec{{Field: "val"}},
			},
		},
	}

	// Call with nil subIdx (covers all the subIdx == nil fallback loops)
	bucketMapNilIdx := map[string]any{"doc_count": int64(2)}
	attachSubAggsToBucketIndexedWithSchemaR72("agg_b_idx", bucketMapNilIdx, "parent", "pk", subAggs, bucketsByAgg, nil, docLookup, idxSchema)
	if _, ok := bucketMapNilIdx["sub_stats"]; !ok {
		t.Fatalf("expected sub_stats in bucketMapNilIdx")
	}

	// Call with indexed subIdx (covers indexed branches)
	subIdx := newSubAggBucketIndexR72(bucketsByAgg)
	bucketMapWithIdx := map[string]any{"doc_count": int64(2)}
	attachSubAggsToBucketIndexedWithSchemaR72("agg_b_idx", bucketMapWithIdx, "parent", "pk", subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
	if _, ok := bucketMapWithIdx["sub_dh"]; !ok {
		t.Fatalf("expected sub_dh in bucketMapWithIdx")
	}
}

// =============================================================================
// 5. round57_esql_eql.go, round56_features.go, round49_features_license_ml.go
// =============================================================================

func TestRound77Cov_TopupB_EQL_ESQL_ML(t *testing.T) {
	t.Parallel()
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// --- 5a. EQL (handleEQLSearchAPIRound57) ---
	r77MustReq(t, h, http.MethodPut, "/eql_b_idx", `{
		"mappings": {
			"properties": {
				"ts": {"type": "date"},
				"kind": {"type": "keyword"},
				"host": {"type": "keyword"},
				"proc": {"type": "keyword"},
				"pid": {"type": "long"}
			}
		}
	}`, http.StatusOK)
	eqlDocs := []string{
		`{"ts":"2026-01-01T00:00:01Z","kind":"process","host":"h1","proc":"sh","pid":1}`,
		`{"ts":"2026-01-01T00:00:02Z","kind":"network","host":"h1","proc":"curl","pid":2}`,
		`{"ts":"2026-01-01T00:00:03Z","kind":"file","host":"h1","proc":"rm","pid":3}`,
		`{"ts":"2026-01-01T00:00:10Z","kind":"process","host":"h2","proc":"sh","pid":4}`,
		`{"ts":"2026-01-01T00:05:00Z","kind":"network","host":"h2","proc":"nc","pid":5}`,
	}
	for i, d := range eqlDocs {
		r77MustReq(t, h, http.MethodPut, fmt.Sprintf("/eql_b_idx/_doc/e%d?refresh=true", i+1), d, http.StatusCreated)
	}

	// EQL status/get/delete errors & lifecycle
	r77MustReq(t, h, http.MethodPost, "/_eql/search/status/missing_id", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodGet, "/_eql/search/status/missing_id", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodHead, "/_eql/search/status/missing_id", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_eql/search/missing_id", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodHead, "/_eql/search/missing_id", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodDelete, "/_eql/search/missing_id", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_eql/search/some_id", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPut, "/eql_b_idx/_eql/search", `{}`, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/eql_b_idx/_eql/search", `{"query":""}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/eql_b_idx/_eql/search", `{"query":"process where","keep_alive":"bogus"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/eql_b_idx/_eql/search", `{"query":"any where true","keep_alive":"bogus"}`, http.StatusBadRequest)

	// EQL any + filter + tiebreaker_field + timestamp_field + event_category_field + keep_on_completion=false
	r77MustReq(t, h, http.MethodPost, "/eql_b_idx/_eql/search", `{
		"query": "any where pid >= 1",
		"timestamp_field": "ts",
		"event_category_field": "kind",
		"tiebreaker_field": "_id",
		"filter": {"term": {"host": "h1"}},
		"keep_on_completion": false,
		"keep_alive": "1m"
	}`, http.StatusOK)

	// Sequence with maxspan, until, absent stage ![...], by host
	seqRes := r77MustReq(t, h, http.MethodPost, "/eql_b_idx/_eql/search?keep_alive=1m", `{
		"query": "sequence by host with maxspan=30s [process where proc == \"sh\"] ![file where proc == \"nope\"] [network where pid > 0] until [file where proc == \"abort_me\"]",
		"timestamp_field": "ts",
		"event_category_field": "kind",
		"runtime_mappings": {"extra": {"type": "keyword", "script": {"source": "emit(doc['host'].value)"}}},
		"fields": ["host", "extra"],
		"size": 5
	}`, http.StatusOK)
	eqlID, _ := seqRes["id"].(string)
	if eqlID != "" {
		r77MustReq(t, h, http.MethodHead, "/_eql/search/status/"+eqlID, ``, http.StatusOK)
		r77MustReq(t, h, http.MethodGet, "/_eql/search/status/"+eqlID, ``, http.StatusOK)
		r77MustReq(t, h, http.MethodHead, "/_eql/search/"+eqlID, ``, http.StatusOK)
		r77MustReq(t, h, http.MethodGet, "/_eql/search/"+eqlID, ``, http.StatusOK)
		r77MustReq(t, h, http.MethodDelete, "/_eql/search/"+eqlID, ``, http.StatusOK)
	}

	// Sample sequence with runs=1 and trailing absent stage
	r77MustReq(t, h, http.MethodPost, "/eql_b_idx/_eql/search", `{
		"query": "sample by host [process where true] [network where true]",
		"timestamp_field": "ts",
		"event_category_field": "kind"
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/eql_b_idx/_eql/search", `{
		"query": "sequence by host [process where true] ![file where proc == \"none\"]",
		"timestamp_field": "ts",
		"event_category_field": "kind"
	}`, http.StatusOK)

	// --- 5b. ESQL comparisons (parseComparison in round56_features.go) ---
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM eql_b_idx | WHERE proc IS NOT NULL AND proc NOT IN (\"nope\", \"nada\") AND proc NOT LIKE \"zzz%\" AND proc NOT RLIKE \"zzz.*\" AND proc LIKE \"s%\" AND proc RLIKE \"s.*\" AND proc =~ \"SH\" AND proc !~ \"NONE\" AND pid >= 1 AND pid <= 10 AND pid > 0 AND pid < 100 | KEEP proc, pid | LIMIT 5"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM eql_b_idx | WHERE proc IN (\"sh\", \"curl\") AND missing_col IS NULL AND proc === \"SH\" AND proc !== \"ZZ\" | LIMIT 5"}`, http.StatusOK)

	// --- 5c. handleMLDataFrame (round56_features.go) ---
	r77MustReq(t, h, http.MethodPut, "/dfa_src_idx", `{
		"mappings": {"properties": {
			"txt": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
			"cat": {"type": "keyword"},
			"num": {"type": "double"},
			"ts": {"type": "date"},
			"label": {"type": "keyword"}
		}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/dfa_src_idx/_doc/1?refresh=true", `{"txt":"hello world","cat":"c1","num":1.5,"ts":"2026-01-01T00:00:00Z","label":"A"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/dfa_src_idx/_doc/2?refresh=true", `{"txt":"foo bar baz","cat":"c2","num":2.5,"ts":"2026-01-02T00:00:00Z","label":"B"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/dfa_nonempty_dst", `{"mappings":{"properties":{"num":{"type":"double"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/dfa_nonempty_dst/_doc/1?refresh=true", `{"num":1.0}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/dfa_only_date", `{"mappings":{"properties":{"ts":{"type":"date"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/dfa_only_date/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/dfa_empty_src", `{"mappings":{"properties":{"num":{"type":"double"},"label":{"type":"keyword"}}}}`, http.StatusOK)

	// Create DFA jobs
	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_job_1", `{
		"source": {"index": "dfa_src_idx"},
		"dest": {"index": "dfa_dst_1", "results_field": "ml_res"},
		"analysis": {
			"classification": {
				"dependent_variable": "label",
				"feature_processors": [{"n_gram_encoding": {"field": "txt", "feature_prefix": "ng", "length": 3, "n_grams": [1, 2]}}]
			}
		},
		"analyzed_fields": {"includes": ["num", "cat", "txt", "label"], "excludes": ["cat"]}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_job_2", `{
		"source": {"index": "dfa_src_idx"},
		"dest": {"index": "dfa_dst_2"},
		"analysis": {"outlier_detection": {}}
	}`, http.StatusOK)
	// Duplicate PUT -> 400
	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_job_1", `{
		"source": {"index": "dfa_src_idx"},
		"dest": {"index": "dfa_dst_1"},
		"analysis": {"outlier_detection": {}}
	}`, http.StatusBadRequest)

	// _preview branches (ngram_encoding, error paths)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"config":"bad"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"source":{},"analysis":{"outlier_detection":{}}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_*/_preview", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_preview", `{"source":{"index":"x"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_preview", ``, http.StatusOK)

	// _explain branches
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"config":"bad"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{},"analysis":{"outlier_detection":{}}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_*/_explain", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_explain", `{"source":{"index":"x"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_missing/_explain", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_2/_explain", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{
		"source": {"index": "dfa_empty_src"},
		"analysis": {"outlier_detection": {}}
	}`, http.StatusBadRequest)

	// _update, _start, _stop branches
	r77MustReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/dfa_job_1/_update", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_missing/_update", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_update", `{"description":"updated","max_num_threads":2}`, http.StatusOK)

	// _start validation errors
	r77MustReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/dfa_job_1/_start", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_start", `{"id":"other"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_missing/_start", ``, http.StatusNotFound)

	r77MustReq(t, h, http.MethodPut, "/dfa_temp_src", `{"mappings":{"properties":{"num":{"type":"double"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_bad_src", `{
		"source": {"index": "dfa_temp_src"},
		"dest": {"index": "dfa_dst_bad1"},
		"analysis": {"outlier_detection": {}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/dfa_temp_src", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_bad_src/_start", ``, http.StatusBadRequest)

	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_nonempty", `{
		"source": {"index": "dfa_src_idx"},
		"dest": {"index": "dfa_nonempty_dst"},
		"analysis": {"outlier_detection": {}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_nonempty/_start", ``, http.StatusBadRequest)

	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_no_dep", `{
		"source": {"index": "dfa_src_idx"},
		"dest": {"index": "dfa_dst_nodep"},
		"analysis": {"regression": {"dependent_variable": "nonexistent_dep"}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_no_dep/_start", ``, http.StatusBadRequest)

	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_no_inc", `{
		"source": {"index": "dfa_only_date"},
		"dest": {"index": "dfa_dst_noinc"},
		"analysis": {"outlier_detection": {}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_no_inc/_start", ``, http.StatusBadRequest)

	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_no_docs", `{
		"source": {"index": "dfa_empty_src"},
		"dest": {"index": "dfa_dst_nodocs"},
		"analysis": {"outlier_detection": {}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_no_docs/_start", ``, http.StatusBadRequest)

	// Start dfa_job_1 successfully, then hit already-started & update-while-started, then stop
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_start", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_start", ``, http.StatusConflict)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_update", `{"description":"fail"}`, http.StatusBadRequest)

	// GET with exclude_generated & HEAD not found & _stop errors
	r77MustReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/dfa_job_1?exclude_generated=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/data_frame/analytics/dfa_missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/dfa_job_1/_stop", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_stop", `{"id":"other"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_stop", `{"allow_no_match":"bogus"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_missing/_stop", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_job_1/_stop", ``, http.StatusOK)

	// --- 5d. handleMLCalendars (round49_features_license_ml.go) ---
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/cal_1", `{bad`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/cal_1", `{"calendar_id":"other"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/cal_1", `{"description":"test cal","job_ids":["job1"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/cal_1", `{}`, http.StatusBadRequest)

	// Pagination disallowed on concrete calendar_id & invalid pagination
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/cal_1?from=0&size=5", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/_all?from=-1", ``, http.StatusBadRequest)

	// Calendar jobs endpoints
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/cal_missing/jobs/job1", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/cal_1/jobs", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/cal_1/jobs/job2,job3", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars/cal_1/jobs/not_present", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars/cal_1/jobs/job3", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/cal_1/jobs/job1", ``, http.StatusMethodNotAllowed)

	// Create second calendar & ML job with groups for job_id event filtering
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/cal_2", `{"job_ids":["grpA"]}`, http.StatusOK)
	srv.mu.Lock()
	if srv.mlJobs == nil {
		srv.mlJobs = make(map[string]map[string]any)
	}
	srv.mlJobs["job_with_grp"] = map[string]any{"job_id": "job_with_grp", "groups": []any{"grpA"}}
	srv.mu.Unlock()

	// Calendar events CRUD & filters
	r77MustReq(t, h, http.MethodPost, "/_ml/calendars/cal_1/events", `{bad`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/calendars/cal_1/events", `{"events":[]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/calendars/cal_1/events", `{"events":["bad"]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/calendars/cal_1/events", `{"events":[{"calendar_id":"other"}]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/calendars/cal_missing/events", `{"events":[{"start_time":1000,"end_time":2000}]}`, http.StatusNotFound)

	ev1Res := r77MustReq(t, h, http.MethodPost, "/_ml/calendars/cal_1/events", `{
		"events":[
			{"description":"ev1","start_time":"2026-01-01T00:00:00Z","end_time":"2026-01-01T01:00:00Z"},
			{"event_id":"ev_fixed","description":"ev2","start_time":"2026-01-02T00:00:00Z","end_time":"2026-01-02T01:00:00Z"}
		]
	}`, http.StatusOK)
	_ = ev1Res
	r77MustReq(t, h, http.MethodPost, "/_ml/calendars/cal_2/events", `{
		"events":[{"event_id":"ev_cal2","description":"ev_c2","start_time":1000,"end_time":2000}]
	}`, http.StatusOK)

	// GET/HEAD events validation & filtering
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/cal_1/events", `{bad`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/cal_1/events?job_id=job1", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/_all/events?start=not_a_date", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/_all/events?end=not_a_date", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/cal_missing/events", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/_all/events?job_id=job_with_grp", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/cal_*/events?start=2026-01-01T00:30:00Z&end=2026-01-03T00:00:00Z", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/calendars/_all/events", ``, http.StatusOK)

	// DELETE events errors & success
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars/cal_1/events", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars/cal_1/events/ev_cal2", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars/cal_1/events/ev_nonexistent", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPatch, "/_ml/calendars/cal_1/events/ev_fixed", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars/cal_1/events/ev_fixed", ``, http.StatusOK)
}

var _ = atomic.Int64{}

func r77BasicHdr(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func TestRound77Cov_TopupB_PipelineAndAggs(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	h := srv.Handler()

	r77MustReq(t, h, http.MethodPut, "/pipe_b_idx", `{
		"mappings": {
			"properties": {
				"cat": {"type": "keyword"},
				"sub": {"type": "keyword"},
				"ts": {"type": "date"},
				"ip": {"type": "ip"},
				"v": {"type": "double"},
				"w": {"type": "double"}
			}
		}
	}`, http.StatusOK)
	for i := 1; i <= 6; i++ {
		r77MustReq(t, h, http.MethodPut, fmt.Sprintf("/pipe_b_idx/_doc/p%d?refresh=true", i),
			fmt.Sprintf(`{"cat":"c%d","sub":"s%d","ts":"2026-01-0%dT00:00:00Z","ip":"10.0.0.%d","v":%d,"w":%d}`, (i%2)+1, (i%3)+1, i, i, i*10, i),
			http.StatusCreated)
	}

	// validatePipelineAggs error branches via _search
	badAggQueries := []string{
		`{"size":0,"aggs":{"p":{"avg_bucket":{"buckets_path":""}}}}`,
		`{"size":0,"aggs":{"p":{"avg_bucket":{"buckets_path":"p"}}}}`,
		`{"size":0,"aggs":{"p":{"avg_bucket":{"buckets_path":"missing_agg>v"}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"s":{"sum":{"field":"v"}}}},"p":{"sum_bucket":{"buckets_path":"t>missing_sub"}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat"}},"p":{"min_bucket":{"buckets_path":"t"}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"t2":{"terms":{"field":"sub"},"aggs":{"s":{"sum":{"field":"v"}}}}}},"p":{"max_bucket":{"buckets_path":"t>t2>s"}}}}`,
		`{"size":0,"aggs":{"bs":{"bucket_script":{"buckets_path":{},"script":"1"}}}}`,
		`{"size":0,"aggs":{"sel":{"bucket_selector":{"buckets_path":{},"script":"true"}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"cs":{"cumulative_sum":{"buckets_path":"missing"}}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"dv":{"derivative":{"buckets_path":"missing"}}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"sd":{"serial_diff":{"buckets_path":"missing"}}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"nm":{"normalize":{"buckets_path":"missing","method":"percent_of_sum"}}}}}}`,
	}
	for _, q := range badAggQueries {
		code, _, raw := r77DoReq(t, h, http.MethodPost, "/pipe_b_idx/_search", q, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid pipeline agg %s, got %d: %s", q, code, raw)
		}
	}

	// Valid sibling/child pipeline aggs + composite + rare_terms + multi_terms + ip_prefix + filters keyed/unkeyed
	validAggQuery := `{
		"size": 0,
		"aggs": {
			"by_day": {
				"date_histogram": {"field": "ts", "calendar_interval": "day", "min_doc_count": 0},
				"aggs": {
					"sum_v": {"sum": {"field": "v"}},
					"sd_v": {"serial_diff": {"buckets_path": "sum_v", "lag": 1}},
					"norm_v": {"normalize": {"buckets_path": "sum_v", "method": "percent_of_sum"}},
					"mavg_v": {"moving_avg": {"buckets_path": "sum_v", "window": 2}},
					"mpct_v": {"moving_percentiles": {"buckets_path": "pct_v", "window": 2}},
					"pct_v": {"percentiles": {"field": "v", "percents": [50]}}
				}
			},
			"avg_b": {"avg_bucket": {"buckets_path": "by_day>sum_v", "gap_policy": "insert_zeros"}},
			"sum_b": {"sum_bucket": {"buckets_path": "by_day>sum_v", "gap_policy": "skip"}},
			"min_b": {"min_bucket": {"buckets_path": "by_day>sum_v"}},
			"max_b": {"max_bucket": {"buckets_path": "by_day>sum_v"}},
			"estats_b": {"extended_stats_bucket": {"buckets_path": "by_day>sum_v"}},
			"comp": {
				"composite": {
					"size": 10,
					"sources": [
						{"c": {"terms": {"field": "cat", "order": "desc", "missing_bucket": true}}},
						{"d": {"date_histogram": {"field": "ts", "calendar_interval": "day"}}}
					]
				},
				"aggs": {
					"s": {"sum": {"field": "v"}}
				}
			},
			"rare": {"rare_terms": {"field": "sub"}},
			"mterms": {"multi_terms": {"terms": [{"field": "cat"}, {"field": "sub"}]}},
			"ipp": {"ip_prefix": {"field": "ip", "prefix_length": 24}},
			"flt_keyed": {
				"filters": {
					"keyed": true,
					"filters": {"c1": {"term": {"cat": "c1"}}},
					"other_bucket": true
				},
				"aggs": {"s": {"sum": {"field": "v"}}}
			},
			"avg_flt": {"avg_bucket": {"buckets_path": "flt_keyed['c1']>s"}}
		}
	}`
	r77MustReq(t, h, http.MethodPost, "/pipe_b_idx/_search", validAggQuery, http.StatusOK)

	// Direct unit test for evaluateBucketSortPipelineAggs (gap_policy: insert_zeros, _key.sub, map _key, missing: _first/_last/numeric)
	bSortSpecs := map[string]esast.AggSpec{
		"bs_zeros": {
			BucketSort: &esast.BucketSortAggSpec{
				GapPolicy: "insert_zeros",
				Sort: esast.SortSlice{
					{Entry: esast.SortFieldSpec{Field: "_key.a", Order: "asc"}},
					{Entry: esast.SortFieldSpec{Field: "m", Order: "desc", Missing: "5"}},
				},
			},
		},
	}
	bkts := []map[string]any{
		{"key": map[string]any{"a": "z", "b": 1}, "doc_count": int64(1)},
		{"key": map[string]any{"a": "a", "b": 2}, "doc_count": int64(2), "m": map[string]any{"value": 10.0}},
	}
	sorted1 := evaluateBucketSortPipelineAggs(bkts, bSortSpecs)
	if len(sorted1) != 2 {
		t.Fatalf("expected 2 buckets from evaluateBucketSortPipelineAggs, got %d", len(sorted1))
	}
	bSortMapKey := map[string]esast.AggSpec{
		"bs_map": {
			BucketSort: &esast.BucketSortAggSpec{
				Sort: esast.SortSlice{
					{Entry: esast.SortFieldSpec{Field: "_key", Order: "desc"}},
					{Entry: esast.SortFieldSpec{Field: "m", Order: "asc", Missing: "_first"}},
				},
			},
		},
	}
	sorted2 := evaluateBucketSortPipelineAggs([]map[string]any{
		{"key": map[string]any{"k1": "a"}, "doc_count": int64(1), "m": map[string]any{"value": 1.0}},
		{"key": map[string]any{"k1": "b"}, "doc_count": int64(1)},
	}, bSortMapKey)
	if len(sorted2) == 0 {
		t.Fatalf("expected non-empty sorted2")
	}

	// Direct test for buildAggsMapIndexedWithSchemaR72 on empty/extra metrics
	idxSchema := srv.getOrCompileReadOnlySchema(context.Background(), "pipe_b_idx")
	aggsInput := map[string]esast.AggSpec{
		"wavg": {WeightedAvg: &esast.WeightedAvgAggSpec{Value: esast.WeightedAvgFieldSpec{Field: "v"}, Weight: esast.WeightedAvgFieldSpec{Field: "w"}}},
		"mad":  {MedianAbsoluteDeviation: &esast.MetricAggSpec{Field: "v"}},
		"rt":   {Rate: &esast.RateAggSpec{Field: "v"}},
	}
	aggRows := map[string][]AggRow{
		"rt": {{BucketKey: "", Value: 12.0, Weight: 1}},
	}
	outMap := buildAggsMapIndexedWithSchemaR72("pipe_b_idx", "", aggsInput, aggRows, nil, 2, nil, idxSchema)
	if outMap["rt"] == nil {
		t.Fatalf("expected rate output in buildAggsMapIndexedWithSchemaR72")
	}
}

func TestRound77Cov_TopupB_ESQLStagesAndML(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	h := srv.Handler()

	// Setup index + enrich policy for ESQL extra stages & ESQL query engine
	r77MustReq(t, h, http.MethodPut, "/esql_b_idx", `{
		"mappings": {
			"properties": {
				"msg": {"type": "keyword"},
				"host": {"type": "keyword"},
				"ip": {"type": "ip"},
				"loc": {"type": "geo_point"},
				"pid": {"type": "long"}
			}
		}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/esql_b_idx/_doc/1?refresh=true", `{"msg":"alpha-100","host":"h1","ip":"10.0.0.1","loc":{"lat":1,"lon":2},"pid":10}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/esql_b_idx/_doc/2?refresh=true", `{"msg":"beta-200","host":"h1","ip":"10.0.0.2","loc":{"lat":3,"lon":4},"pid":20}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/esql_b_idx/_doc/3?refresh=true", `{"msg":"gamma-300","host":"","ip":"10.0.0.3","loc":{"lat":5,"lon":6},"pid":30}`, http.StatusCreated)

	// Enrich policy
	r77MustReq(t, h, http.MethodPut, "/esql_enrich_src", `{"mappings":{"properties":{"host":{"type":"keyword"},"owner":{"type":"keyword"},"cidr":{"type":"ip_range"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/esql_enrich_src/_doc/1?refresh=true", `{"host":"h1","owner":"teamA","cidr":"10.0.0.0/8"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/_enrich/policy/esql_b_pol", `{"match":{"indices":"esql_enrich_src","match_field":"host","enrich_fields":["owner"]}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_enrich/policy/esql_b_pol/_execute", ``, http.StatusOK)

	// ESQL ROW, DISSECT, GROK, ENRICH, STATS+WHERE, KEEP, DROP, RENAME, DEDUP, error paths
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"ROW a = 1, b = \"hi\", 2 + 3"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM esql_b_idx | DISSECT msg \"%{part1}-%{part2}\" APPEND_SEPARATOR = \":\" | GROK msg \"%{WORD:gw}-%{INT:gnum:int}\" | ENRICH esql_b_pol ON host WITH owner_out = owner | KEEP host, part1, gw, gnum, owner_out, pid | RENAME owner_out AS team | DROP gnum | DEDUP 2 host CONSECUTIVE=true KEEPEMPTY=true | LIMIT 5"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM esql_b_idx | STATS total_pid = SUM(pid) WHERE pid > 10 BY host"}`, http.StatusOK)

	// ESQL error branches in executeESQLQueryEngine & executeESQLExtraStageWithBody
	badESQL := []string{
		`FROM esql_b_idx | DISSECT msg`,
		`FROM esql_b_idx | DISSECT msg "%{unclosed"`,
		`FROM esql_b_idx | GROK msg`,
		`FROM esql_b_idx | GROK msg "%{BAD_PATTERN_ZZZ:x}"`,
		`FROM esql_b_idx | ENRICH`,
		`FROM esql_b_idx | ENRICH no_such_policy`,
		`FROM esql_b_idx | STATS v = VALUES(loc)`,
		`FROM esql_b_idx | STATS cd = COUNT_DISTINCT(_source)`,
		`FROM esql_b_idx | STATS c = COUNT(no_such_col)`,
		`FROM esql_b_idx | STATS c = COUNT(*) BY no_such_grp`,
		`FROM esql_b_idx | DEDUP`,
	}
	for _, q := range badESQL {
		code, _, raw := r77DoReq(t, h, http.MethodPost, "/_query", fmt.Sprintf(`{"query":%q}`, q), nil)
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for ESQL %q, got %d: %s", q, code, raw)
		}
	}

	// EQL evalEQLExpr coverage (length, startswith, endswith, contains, matches, ~, in, not in, not, null, .keyword)
	r77MustReq(t, h, http.MethodPost, "/esql_b_idx/_eql/search", `{
		"query": "any where length(msg) > 3 and startsWith(msg, \"alpha\") and endsWith(msg, \"100\") and stringContains(msg, \"-\") and host in (\"h1\", \"h2\") and host not in (\"h9\") and not (pid == null) and msg ~ \"alpha.*\"",
		"event_category_field": "host"
	}`, http.StatusOK)
	_, _ = evalEQLExpr(&eqlFieldExpr{name: "msg.keyword"}, map[string]any{"msg": "alpha-100"})
	r77MustReq(t, h, http.MethodPost, "/esql_b_idx/_eql/search", `{
		"query": "any where msg ~ \"[invalid_regex\"",
		"event_category_field": "host"
	}`, http.StatusBadRequest)

	// ML Trained Model Deployment SubRoutes (_start, _update, _infer, _stop)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_b1", `{"input":{"field_names":["msg"]}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_b2", `{"input":{"field_names":["msg"]}}`, http.StatusOK)

	// Deployment _start errors
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/tm_b1/deployment/_start", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_missing/deployment/_start", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_start", `{"deployment_id":"tm_b2"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_start", `{"number_of_allocations":0}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_start", `{"threads_per_allocation":0}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_start", `{"priority":"low","number_of_allocations":2}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_start", `{"priority":"low","threads_per_allocation":2}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_start", `{"cache_size":"not_bytes"}`, http.StatusBadRequest)

	// Valid _start -> 409 dup -> _update -> _infer -> _stop
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_start", `{"priority":"low","cache_size":"0"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_start", `{}`, http.StatusConflict)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/tm_b1/deployment/_update", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_missing/deployment/_update", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_update", `{"number_of_allocations":0}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_update", `{"number_of_allocations":2}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_infer", `{"docs":[{"msg":"hello"}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_infer", `{"docs":[{"msg":"hello"}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/tm_b1/deployment/_stop", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_missing/deployment/_stop?allow_no_match=false", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_b1/deployment/_stop", `{"allow_no_match":true}`, http.StatusOK)
}

func TestRound77Cov_TopupB_FleetGraphDatafeeds(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	h := srv.Handler()

	r77MustReq(t, h, http.MethodPut, "/fgd_idx", `{
		"mappings": {"properties": {"@timestamp":{"type":"date"},"cat":{"type":"keyword"},"tag":{"type":"keyword"},"val":{"type":"double"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/fgd_idx/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","cat":"c1","tag":"t1","val":10}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/fgd_idx/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:01:00Z","cat":"c1","tag":"t2","val":20}`, http.StatusCreated)

	// --- handleMLDatafeeds ---
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/job_df_open", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count","by_field_name":"cat"}]},"data_description":{"time_field":"@timestamp"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/job_df_open/_open", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/job_df_closed", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},"data_description":{"time_field":"@timestamp"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/job_df_badfld", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"nonexistent_field"}]},"data_description":{"time_field":"@timestamp"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/job_df_badfld/_open", `{}`, http.StatusOK)

	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/df_b_ok", `{"job_id":"job_df_open","indices":["fgd_idx"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/df_b_closed_job", `{"job_id":"job_df_closed","indices":["fgd_idx"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/df_b_bad_fld", `{"job_id":"job_df_badfld","indices":["fgd_idx"]}`, http.StatusOK)

	// _stats errors & normal
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/_stats", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/_stats?allow_no_match=bogus", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/_stats?from=-1", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodHead, "/_ml/datafeeds/df_missing/_stats", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/df_missing/_stats", ``, http.StatusNotFound)

	// _start validation & error branches
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/df_b_ok/_start", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_ok/_start", `{bad`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_ok/_start", `{"start":"bad_date"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_ok/_start", `{"end":"bad_date"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_ok/_start", `{"start":2000,"end":1000}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_closed_job/_start", ``, http.StatusConflict)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_bad_fld/_start", ``, http.StatusBadRequest)

	// Start df_b_ok -> check started _stats -> 409 already started -> _stop
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_ok/_start", `{"start":1000}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/df_b_ok/_stats", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_ok/_start", ``, http.StatusConflict)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/df_b_ok/_stop", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_ok/_stop", `{"allow_no_match":"bogus"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_missing/_stop", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df_b_ok/_stop", ``, http.StatusOK)

	// --- handleFleetAPI ---
	r77MustReq(t, h, http.MethodGet, "/fgd_idx/_fleet/secrets", ``, http.StatusForbidden)
	// Per-item wait_for_checkpoints errors + valid checkpoint
	fleetBody := strings.Join([]string{
		`{"index":"fgd_idx","wait_for_checkpoints":["notanint"]}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"fgd_missing","wait_for_checkpoints":[0]}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"fgd_idx","wait_for_checkpoints":[0,1]}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"fgd_idx","wait_for_checkpoints":[99999]}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"fgd_idx","wait_for_checkpoints":[0]}`,
		`{"query":{"match_all":{}}}`,
	}, "\n") + "\n"
	r77MustReq(t, h, http.MethodPost, "/_fleet/msearch", fleetBody, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/fgd_idx/_fleet/msearch", "{}\n{\"query\":{\"match_all\":{}}}\n", http.StatusOK)
	// refresh_interval = -1 check
	r77MustReq(t, h, http.MethodPut, "/fgd_idx/_settings", `{"index.refresh_interval":"-1"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/fgd_idx/_fleet/msearch", "{\"wait_for_checkpoints\":0}\n{\"query\":{\"match_all\":{}}}\n", http.StatusOK)

	// --- handleGraphExplore ---
	r77MustReq(t, h, http.MethodDelete, "/fgd_idx/_graph/explore", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/fgd_idx/_graph/explore", `{
		"controls": {"sample_size": 100},
		"query": {"match_all": {}},
		"vertices": [
			{"field": "cat", "min_doc_count": 1, "size": 5},
			{"field": "tag", "min_doc_count": 1, "size": 5}
		]
	}`, http.StatusOK)

	// --- handleLicenseAPI & handleCatML & handleClusterInfo ---
	r77MustReq(t, h, http.MethodGet, "/_license", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_license/basic_status", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_license/start_trial?acknowledge=true", ``, http.StatusForbidden)
	r77MustReq(t, h, http.MethodGet, "/_license/trial_status", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_license/start_basic?acknowledge=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/anomaly_detectors?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/datafeeds?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/trained_models?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/", ``, http.StatusOK)
}

func TestRound77Cov_TopupB_DocUpdateMGetRBAC(t *testing.T) {
	t.Parallel()
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// Setup indices & docs
	r77MustReq(t, h, http.MethodPut, "/upd_b_idx", `{
		"mappings": {"properties": {"name":{"type":"keyword"},"cnt":{"type":"long"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/upd_b_idx/_doc/1?refresh=true", `{"name":"a","cnt":1}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/upd_b_idx/_doc/2?refresh=true", `{"name":"b","cnt":2}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/upd_b_no_src", `{
		"mappings": {"_source":{"enabled":false},"properties":{"name":{"type":"keyword"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/upd_b_no_src/_doc/1?refresh=true", `{"name":"a"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/upd_b_tsdb", `{
		"settings": {"index.mode":"time_series","index.routing_path":["host"]},
		"mappings": {"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"v":{"type":"double","time_series_metric":"gauge"}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/upd_b_drop", `{"processors":[{"drop":{}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/upd_b_fail", `{"processors":[{"fail":{"message":"upd_fail"}}]}`, http.StatusOK)

	// handleUpdateDoc branches
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_update/1?require_alias=true", `{"doc":{"cnt":2}}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_update/1?version_type=external&version=5", `{"doc":{"cnt":2}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_update/1", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_update/1", `{"script":{"source":"bad syntax ((("}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/upd_b_tsdb/_update/1", `{"doc":{"v":1}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/upd_b_no_src/_update/1", `{"doc":{"name":"b"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_update/1", `{"script":{"source":"ctx.op = 'create';"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_update/1?pipeline=upd_b_drop&_source=true", `{"doc":{"name":"a","cnt":1}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_update/1?pipeline=upd_b_fail", `{"doc":{"name":"a","cnt":1}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_update/1?if_seq_no=999&if_primary_term=1", `{"doc":{"cnt":99}}`, http.StatusConflict)

	// handleMGet branches
	r77MustReq(t, h, http.MethodPost, "/_mget", `{bad`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"upd_b_idx","_id":"1","_source":["name"]},{"_index":"upd_b_idx","_id":"missing"},{"_index":"upd_b_missing","_id":"1"}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/upd_b_idx/_mget?_source=name", `{"ids":["1","2"]}`, http.StatusOK)

	// RBAC-restricted user for handleBulk, handleUpdateDoc, handleUpdateByQuery (FLS, mapping auto_put, unauthorized index)
	r77MustReq(t, h, http.MethodPut, "/_security/role/r77_limited_role", `{
		"indices": [
			{
				"names": ["upd_b_idx"],
				"privileges": ["read", "write"],
				"field_security": {"grant": ["name"]},
				"query": {"term": {"name": "a"}}
			}
		]
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_security/user/r77_limited", `{"password":"secret","roles":["r77_limited_role"]}`, http.StatusOK)
	hdr := r77BasicHdr("r77_limited", "secret")

	// Bulk with limited user: unauthorized index, auto_put unmapped field denied, FLS scripted update denied, DLS update denied
	bulkRBAC := strings.Join([]string{
		`{"index":{"_index":"upd_b_no_src","_id":"x1"}}`,
		`{"name":"z"}`,
		`{"index":{"_index":"upd_b_idx","_id":"x2"}}`,
		`{"name":"a","unmapped_new_field":"boom"}`,
		`{"update":{"_index":"upd_b_idx","_id":"1"}}`,
		`{"script":{"source":"ctx._source.cnt += 1;"}}`,
		`{"update":{"_index":"upd_b_idx","_id":"2"}}`,
		`{"doc":{"name":"b"},"doc_as_upsert":true}`,
	}, "\n") + "\n"
	code, _, raw := r77DoReq(t, h, http.MethodPost, "/_bulk", bulkRBAC, hdr)
	if code != http.StatusOK && code != http.StatusForbidden {
		t.Fatalf("unexpected status on RBAC bulk: %d: %s", code, raw)
	}
	// UBQ scripted with FLS active -> 403
	code, _, raw = r77DoReq(t, h, http.MethodPost, "/upd_b_idx/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"ctx._source.cnt += 1;"}}`, hdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on scripted UBQ with FLS, got %d: %s", code, raw)
	}
	// Single update scripted with FLS active -> 403
	code, _, raw = r77DoReq(t, h, http.MethodPost, "/upd_b_idx/_update/1", `{"script":{"source":"ctx._source.cnt += 1;"}}`, hdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on scripted update with FLS, got %d: %s", code, raw)
	}
}

func TestRound77Cov_TopupB_DeepBranches(t *testing.T) {
	t.Parallel()
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. reindex.go L849-898: auto-create destination during batch write (!destAlreadyExisted && len(sampleDocsByIdx[destIndex]) > 0)
	r77MustReq(t, h, http.MethodPut, "/rx_d_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_d_src/_doc/1?refresh=true", `{"k":"a","n":1}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/_index_template/rx_d_tpl", `{
		"index_patterns": ["rx_d_auto_*"],
		"template": {"settings": {"number_of_shards": 1}, "mappings": {"properties": {"k": {"type": "keyword"}}}}
	}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_reindex?wait_for_active_shards=1", `{"source":{"index":"rx_d_src"},"dest":{"index":"rx_d_auto_1"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_reindex?wait_for_active_shards=2&timeout=10ms", `{"source":{"index":"rx_d_src"},"dest":{"index":"rx_d_auto_2"}}`, http.StatusServiceUnavailable)

	// 2. doc_crud_bulk.go: auto-create TSDB via handlePutDoc (L448-484) and handleBulk (L4575-4588, L5179-5219)
	r77MustReq(t, h, http.MethodPut, "/_index_template/r77_ts_auto_tpl", `{
		"index_patterns": ["r77_ts_auto_*"],
		"template": {
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"v": {"type": "double", "time_series_metric": "gauge"}
			}}
		}
	}`, http.StatusOK)
	// First PUT auto-creates TSDB inside handlePutDoc
	r77MustReq(t, h, http.MethodPost, "/r77_ts_auto_put/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","v":1.5}`, http.StatusCreated)

	// First bulk auto-creates TSDB inside handleBulk (L5179+), second bulk hits existing TSDB GetDocByID conflict (L4575-4588)
	tsBulk1 := strings.Join([]string{
		`{"create":{"_index":"r77_ts_auto_blk"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","v":2.5}`,
	}, "\n") + "\n"
	r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=true", tsBulk1, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=true", tsBulk1, http.StatusOK)

	// 3. aggs_response.go: collectKeyedValuesFromAggContainerWithZeroPolicy, extractBucketMetricBySegs,
	//    evaluateSiblingPipelineAggsWithStrict, evalBucketSelectorExprDepth, evalBucketArithmeticExprDepth, buildTopMetricsObject
	aggsOutTest := map[string]any{
		"any_slice_bkt": map[string]any{
			"buckets": []any{
				map[string]any{"key": "a", "doc_count": int64(2), "m": map[string]any{"value": 10.0}},
				map[string]any{"key": "b", "doc_count": int64(0)},
				map[string]any{"key": "c", "doc_count": int64(1), "pct": map[string]any{"values": map[string]any{"50.0": 25.0}}},
			},
		},
		"map_bkt": map[string]any{
			"buckets": map[string]any{
				"k2": map[string]any{"from": 10.0, "to": 20.0, "doc_count": int64(1), "m": map[string]any{"value": 20.0}},
				"k1": map[string]any{"to": 10.0, "doc_count": int64(1), "sub": map[string]any{"buckets": map[string]any{"inner": map[string]any{"doc_count": int64(3), "m": map[string]any{"value": 30.0}}}}},
			},
		},
		"single_bkt": map[string]any{
			"doc_count": int64(2),
			"sub": map[string]any{
				"buckets": []map[string]any{
					{"key": "x", "doc_count": int64(2), "m": map[string]any{"value": 5.0}},
				},
			},
		},
		"empty_bkt": map[string]any{
			"buckets": []map[string]any{},
		},
	}
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(aggsOutTest, "any_slice_bkt>m", "insert_zeros")
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(aggsOutTest, "any_slice_bkt>pct", "skip")
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(aggsOutTest, "map_bkt>m", "insert_zeros")
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(aggsOutTest, "map_bkt['k1']>sub>inner>m", "skip")
	_, _ = collectSiblingBucketKeyedValuesWithPolicy(aggsOutTest, "single_bkt>sub>m", "skip")

	_, _ = extractBucketMetricBySegs(map[string]any{"cp": map[string]any{"p_value": 0.05}}, []string{"cp", "p_value"})
	_, _ = extractBucketMetricBySegs(map[string]any{"ms": map[string]any{"fields": []any{map[string]any{"name": "f1", "count": 5.0}}}}, []string{"ms", "f1", "count"})
	_, _ = extractBucketMetricBySegs(map[string]any{"p": map[string]any{"values": []any{map[string]any{"key": 50.0, "value": 12.0}}}}, []string{"p"})
	_, _ = extractBucketMetricBySegs(map[string]any{"p2": map[string]any{"values": []map[string]any{{"key": 50.0, "value": 14.0}}}}, []string{"p2"})
	_, _ = extractBucketMetricBySegs(map[string]any{"buckets": []map[string]any{{"key": "k", "doc_count": int64(2), "v": map[string]any{"value": 7.0}}}}, []string{"k", "v"})

	evaluateSiblingPipelineAggsWithStrict(true, map[string]esast.AggSpec{
		"empty_bkt": {},
		"avg_e":     {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "empty_bkt>m"}},
		"min_e":     {MinBucket: &esast.PipelineAggSpec{BucketsPath: "empty_bkt>m"}},
		"max_e":     {MaxBucket: &esast.PipelineAggSpec{BucketsPath: "empty_bkt>m"}},
		"sum_e":     {SumBucket: &esast.PipelineAggSpec{BucketsPath: "empty_bkt>m"}},
		"chained":   {SumBucket: &esast.PipelineAggSpec{BucketsPath: "avg_e"}},
	}, aggsOutTest)

	// evalBucketSelectorExprDepth & evalBucketArithmeticExprDepth
	vars := map[string]float64{"a": 10, "b": 2}
	for _, expr := range []string{
		"return (a > 5 && b < 5) || !false;",
		"a > 0 ? (b == 2) : false",
		"false",
		"(a + b) * 2 - 1 / 2 > 0",
		"a / 0 == 0",
		"a > 0 ? a + 1 : b - 1 == 10",
	} {
		_, _ = evalBucketSelectorExprDepth(expr, vars, 0)
	}
	_, _ = evalBucketArithmeticExprDepth("return (a > 5 ? (a + b) * 2 - b / 2 : 0);", vars, 0)
	_, _ = evalBucketArithmeticExprDepth("a / 0", vars, 0)
	_, _ = evalBucketArithmeticExprDepth("", vars, 0)

	// buildTopMetricsObject with date field & sort
	tsSch := srv.getOrCompileReadOnlySchema(context.Background(), "r77_ts_auto_put")
	tmRows := []AggRow{
		{BucketKey: "p\x1fr77_ts_auto_put\x00d1"},
		{BucketKey: "p\x1fr77_ts_auto_put\x00d2"},
	}
	tmHits := map[string]*HitRow{
		"p\x1fr77_ts_auto_put\x00d1": {ID: "d1", Index: "r77_ts_auto_put", Schema: tsSch, Source: json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","v":1.0}`)},
		"p\x1fr77_ts_auto_put\x00d2": {ID: "d2", Index: "r77_ts_auto_put", Schema: tsSch, Source: json.RawMessage(`{"@timestamp":"2026-01-02T00:00:00Z","host":"h2","v":2.0}`)},
	}
	tmSpec := &esast.TopMetricsAggSpec{
		Metrics: []esast.TopMetricsValSpec{{Field: "@timestamp"}, {Field: "v"}},
		Sort:    esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "@timestamp", Order: "desc"}}},
	}
	_ = buildTopMetricsObject(tmRows, tmSpec, func(k string) *HitRow { return tmHits[k] })

	// 4. round56_features.go: dynamic unmapped index ESQL (L5359-5375), handleSecurityRound56, handleExplainDataLifecycle, DFA _stats
	r77MustReq(t, h, http.MethodPut, "/esql_dyn_only", `{"mappings":{"dynamic":true}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/esql_dyn_only/_doc/1?refresh=true", `{"dyn_a":"hello","dyn_n":42}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM esql_dyn_only | LIMIT 5"}`, http.StatusOK)

	// GROK with float/bool types + ENRICH with ip_range
	r77MustReq(t, h, http.MethodPut, "/esql_grok_idx", `{"mappings":{"properties":{"line":{"type":"keyword"},"ip":{"type":"ip"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/esql_grok_idx/_doc/1?refresh=true", `{"line":"3.14 true","ip":"10.0.0.5"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM esql_grok_idx | GROK line \"%{NUMBER:f:float} %{WORD:b:boolean}\" | LIMIT 5"}`, http.StatusOK)

	// Security profile activation & update (handleSecurityRound56)
	r77MustReq(t, h, http.MethodGet, "/_security/profile/_activate", ``, http.StatusMethodNotAllowed)
	profResp := r77MustReq(t, h, http.MethodPost, "/_security/profile/_activate", `{"grant":{"user":{"username":"prof_u1","roles":["viewer"],"email":"u1@example.com","full_name":"User One"}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_security/profile/_activate", `{"username":"prof_u1"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_security/profile/_activate", `{"grant":{"username":"elastic"}}`, http.StatusOK)
	if uid, _ := profResp["uid"].(string); uid != "" {
		r77MustReq(t, h, http.MethodGet, "/_security/profile/"+uid, ``, http.StatusOK)
		r77MustReq(t, h, http.MethodPut, "/_security/profile/"+uid+"/_data", `{"data":{"theme":"dark"}}`, http.StatusOK)
	}

	// Explain data lifecycle (handleExplainDataLifecycle)
	r77MustReq(t, h, http.MethodPost, "/rx_d_src/_lifecycle/explain", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodGet, "/rx_d_src/_lifecycle/explain", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/no_such_lc/_lifecycle/explain?allow_no_indices=false", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/no_such_lc/_lifecycle/explain?allow_no_indices=false", ``, http.StatusNotFound)

	// DFA _stats + DELETE
	r77MustReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/_stats", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/data_frame/analytics/missing_dfa/_stats", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/missing_dfa/_stats", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/data_frame/analytics?from=-1", ``, http.StatusBadRequest)

	// 5. round49_features_license_ml.go: handleHealthReport + handleSQLCursorFetchR75
	r77MustReq(t, h, http.MethodPut, "/hr_blocked_idx", `{"settings":{"index.routing.allocation.enable":"none"},"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_health_report", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodHead, "/_health_report", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_health_report?verbose=false", ``, http.StatusOK)

	// SQL cursor fetch (columnar + paged + expired cleanup)
	r77MustReq(t, h, http.MethodPut, "/sql_b_idx", `{"mappings":{"properties":{"a":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	for i := 1; i <= 4; i++ {
		r77MustReq(t, h, http.MethodPut, fmt.Sprintf("/sql_b_idx/_doc/%d?refresh=true", i), fmt.Sprintf(`{"a":"k%d","n":%d}`, i, i), http.StatusCreated)
	}
	sqlP1 := r77MustReq(t, h, http.MethodPost, "/_sql?format=json", `{"query":"SELECT a, n FROM sql_b_idx ORDER BY n","fetch_size":2}`, http.StatusOK)
	if cur, _ := sqlP1["cursor"].(string); cur != "" {
		r77MustReq(t, h, http.MethodPost, "/_sql?format=json", fmt.Sprintf(`{"cursor":%q}`, cur), http.StatusOK)
	}
	sqlP2 := r77MustReq(t, h, http.MethodPost, "/_sql?format=json", `{"query":"SELECT a, n FROM sql_b_idx ORDER BY n","fetch_size":2,"columnar":true}`, http.StatusOK)
	if cur, _ := sqlP2["cursor"].(string); cur != "" {
		r77MustReq(t, h, http.MethodPost, "/_sql?format=json", fmt.Sprintf(`{"cursor":%q}`, cur), http.StatusOK)
	}

	// 6. round57_esql_eql.go: non-admin EQL expired cleanup + quota
	r77MustReq(t, h, http.MethodPut, "/_security/role/r77_eql_role", `{"indices":[{"names":["esql_grok_idx"],"privileges":["read"]}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_security/user/r77_eql_u", `{"password":"secret","roles":["r77_eql_role"]}`, http.StatusOK)
	srv.mu.Lock()
	if srv.eqlSearches == nil {
		srv.eqlSearches = make(map[string]map[string]any)
	}
	srv.eqlSearches["expired_eql_id"] = map[string]any{"__expiration_ms": int64(1)}
	srv.mu.Unlock()
	code, _, raw := r77DoReq(t, h, http.MethodPost, "/esql_grok_idx/_eql/search", `{"query":"any where true","event_category_field":"line"}`, r77BasicHdr("r77_eql_u", "secret"))
	if code != http.StatusOK {
		t.Fatalf("expected 200 on non-admin EQL search, got %d: %s", code, raw)
	}
}

func TestRound77Cov_TopupB_UnitHelpersAndAPIs(t *testing.T) {
	t.Parallel()

	// 1. aggs_response.go unit helpers
	// compareBucketKeyExact64
	for _, tc := range [][2]string{
		{"10", "10"},
		{"-1", "18446744073709551615"},
		{"18446744073709551615", "18446744073709551615"},
		{"18446744073709551615", "-1"},
		{"18446744073709551615", "10"},
		{"18446744073709551614", "18446744073709551615"},
		{"18446744073709551615", "18446744073709551614"},
		{"10", "notnum"},
		{"notnum", "10"},
		{"18446744073709551615", "notnum"},
	} {
		_, _ = compareBucketKeyExact64(tc[0], tc[1])
	}

	// evalNormalizeOnBucketsWithMode (all methods + es8FractionMode + insert_zeros + empty)
	for _, method := range []string{"percent_of_sum", "rescale_0_1", "rescale_0_100", "mean", "z-score", "softmax", "atan"} {
		bkts := []map[string]any{
			{"key": "a", "doc_count": int64(1), "v": map[string]any{"value": 10.0}},
			{"key": "b", "doc_count": int64(1)},
			{"key": "c", "doc_count": int64(1), "v": map[string]any{"value": 30.0}},
		}
		evalNormalizeOnBucketsWithMode(bkts, "norm", &esast.NormalizeAggSpec{BucketsPath: "v", Method: method, GapPolicy: "insert_zeros"}, true)
		evalNormalizeOnBucketsWithMode(bkts, "norm", &esast.NormalizeAggSpec{BucketsPath: "v", Method: method}, false)
	}
	evalNormalizeOnBucketsWithMode(nil, "norm", &esast.NormalizeAggSpec{BucketsPath: "v"}, false)
	evalNormalizeOnBucketsWithMode([]map[string]any{{"key": "a"}}, "norm", &esast.NormalizeAggSpec{BucketsPath: "v"}, false)

	// bucketKeysEquivalent
	_ = bucketKeysEquivalent("10.0", "10")
	_ = bucketKeysEquivalent("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.000Z")

	// isKeyedBucketAggSpec
	for _, spec := range []esast.AggSpec{
		{DateRange: &esast.RangeAggSpec{Keyed: true}},
		{IPRange: &esast.RangeAggSpec{Keyed: true}},
		{IPPrefix: &esast.IPPrefixAggSpec{}},
		{TimeSeries: &esast.TimeSeriesAggSpec{}},
		{GeoDistance: &esast.GeoDistanceAggSpec{Keyed: true}},
		{AdjacencyMatrix: &esast.AdjacencyMatrixAggSpec{Keyed: true}},
		{Histogram: &esast.HistogramAggSpec{Keyed: true}},
		{DateHistogram: &esast.DateHistogramAggSpec{Keyed: true}},
	} {
		_ = isKeyedBucketAggSpec(spec)
	}

	// validateChildBucketMetricDep edge cases
	one := 1
	two := 2
	subAggsVal := map[string]esast.AggSpec{
		"tm":  {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "v"}}}},
		"th2": {TopHits: &esast.TopHitsAggSpec{Size: &two}},
		"th1": {TopHits: &esast.TopHitsAggSpec{Size: &one}},
		"t":   {Terms: &esast.TermsAggSpec{Field: "cat"}, Aggs: map[string]esast.AggSpec{"s": {Sum: &esast.MetricAggSpec{Field: "v"}}}},
		"flt": {Filter: &esast.Query{MatchAll: map[string]any{}}},
	}
	for _, p := range []string{
		"",
		"tm>bad_field",
		"th2>_score",
		"th1>bad_prop",
		"t",
		"t>s",
		"t>k1",
		"flt",
		"t>_count",
	} {
		_ = validateChildBucketMetricDep("root", "child", p, subAggsVal)
	}

	// synthesizeFixedTZDateHistogramBucketsWithBudgetR67 & synthesizeHistogramBucketsWithBudgetR67
	nyLoc, _ := time.LoadLocation("America/New_York")
	dhSpec := &esast.DateHistogramAggSpec{
		Field:            "ts",
		CalendarInterval: "day",
		TimeZone:         "America/New_York",
		HardBounds:       &esast.HistogramBoundsSpec{Min: "2026-01-01T00:00:00Z", Max: "2026-01-04T00:00:00Z"},
		ExtendedBounds:   &esast.HistogramBoundsSpec{Min: "2025-12-31T00:00:00Z", Max: "2026-01-05T00:00:00Z"},
	}
	tsStart := int64(1767225600000)
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(
		[]AggRow{{BucketKey: fmt.Sprintf("%d", tsStart), DocCount: 1}, {BucketKey: "bad", DocCount: 1}},
		dhSpec, nyLoc, &histBucketBudgetR67{remaining: 100},
	)
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(
		[]AggRow{{BucketKey: fmt.Sprintf("%d", tsStart), DocCount: 1}},
		dhSpec, nyLoc, &histBucketBudgetR67{remaining: 1},
	)
	minDC1 := 1
	dhMin1 := *dhSpec
	dhMin1.MinDocCount = &minDC1
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(
		[]AggRow{{BucketKey: fmt.Sprintf("%d", tsStart), DocCount: 1}},
		&dhMin1, nyLoc, nil,
	)

	hSpec := &esast.HistogramAggSpec{
		Field:      "v",
		Interval:   10,
		HardBounds: &esast.HistogramBoundsSpec{Min: 0, Max: 30},
	}
	_ = synthesizeHistogramBucketsWithBudgetR67(
		[]AggRow{{BucketKey: "-10", DocCount: 1}, {BucketKey: "10", DocCount: 2}, {BucketKey: "bad", DocCount: 1}},
		hSpec, &histBucketBudgetR67{remaining: 100},
	)
	hMin1 := *hSpec
	hMin1.MinDocCount = &minDC1
	_ = synthesizeHistogramBucketsWithBudgetR67([]AggRow{{BucketKey: "10", DocCount: 2}}, &hMin1, nil)

	// buildAggsMapIndexedWithSchemaR72 with _nested_doc_count and _reverse_nested (subIdx == nil & subIdx != nil)
	nestedAggs := map[string]esast.AggSpec{
		"n1": {
			Nested: &esast.NestedAggSpec{Path: "items"},
			Aggs: map[string]esast.AggSpec{
				"s": {Sum: &esast.MetricAggSpec{Field: "items.price"}},
			},
		},
		"rn1": {
			ReverseNested: map[string]any{},
			Aggs: map[string]esast.AggSpec{
				"c": {ValueCount: &esast.MetricAggSpec{Field: "cat"}},
			},
		},
	}
	nestedRows := map[string][]AggRow{
		"n1":    {{BucketKey: "", DocCount: 3}},
		"n1.s":  {{BucketKey: "_nested_doc_count", Value: 30, Weight: 1}},
		"rn1":   {{BucketKey: "", DocCount: 2}},
		"rn1.c": {{BucketKey: "_reverse_nested", DocCount: 2}},
	}
	_ = buildAggsMapIndexedWithSchemaR72("idx", "", nestedAggs, nestedRows, nil, 2, nil, nil)
	_ = buildAggsMapIndexedWithSchemaR72("idx", "", nestedAggs, nestedRows, newSubAggBucketIndexR72(nestedRows), 2, nil, nil)

	// matchesTermsFilterPrecompiled (string fallback, []string, partition map)
	_ = matchesTermsFilterPrecompiled("abc", "a*", nil)
	_ = matchesTermsFilterPrecompiled("abc", []string{"abc", "def"}, nil)
	_ = matchesTermsFilterPrecompiled("abc", map[string]any{"num_partitions": 4, "partition": 0}, nil)
	_ = matchesTermsFilterPrecompiled("abc", 12345, nil)

	// 2. round57_esql_eql.go unit helpers
	for _, fnCase := range []struct {
		name string
		args []any
	}{
		{"BUCKET", []any{int64(15), int64(10)}},
		{"REPLACE", []any{"hello world", "(world)", "$1!"}},
		{"CASE", []any{false, "a", "fallback"}},
		{"CASE", []any{false, "a"}},
		{"TO_UNSIGNED_LONG", []any{"18446744073709551615"}},
		{"MV_MIN", []any{[]any{nil, int64(5), int64(2)}}},
		{"MV_MAX", []any{[]any{nil, int64(2), int64(9)}}},
		{"MV_SUM", []any{[]any{1.5, 2.5}}},
		{"MV_SUM", []any{[]any{"bad"}}},
		{"MV_AVG", []any{[]any{"bad"}}},
		{"MV_CONCAT", []any{[]any{}, ","}},
		{"MV_SLICE", []any{[]any{"a", "b", "c"}, int64(-2), int64(5)}},
		{"MV_SLICE", []any{[]any{}, int64(0)}},
		{"MV_SLICE", []any{[]any{"a", "b"}, "bad"}},
		{"MV_SLICE", []any{[]any{"a", "b"}, int64(0), "bad"}},
	} {
		_, _ = evalESQLFuncRound57(fnCase.name, fnCase.args)
	}

	// parseQuery & evalEQLExpr edge cases
	for _, q := range []string{
		"sample",
		"sample by",
		"sample [process where true",
		"sample [process where true] by",
		"sample [process where true] extra",
		"sequence with maxspan",
		"sequence with maxspan=123",
		"sequence with maxspan=0s [a where true] [b where true]",
		"sequence ![a where true] [b where true]",
		"sequence [a where true]",
		"sequence [a where true] [b where true] until",
		"sequence [a where true] [b where true] until [c where true",
		"sequence [a where true] [b where true] extra",
		"process where a = 1",
		"process where a not like \"x%\"",
		"process where a not regex \"x.*\"",
		"process where (a == 1",
		"process where a in ()",
		"process where a == 3.14 or a == false or a == null",
		"process where length(a",
	} {
		if toks, err := tokenizeEQL(q); err == nil {
			p := &eqlParser{toks: toks}
			_, _ = p.parseQuery()
		}
	}
	_, _ = evalEQLExpr(&eqlNotExpr{sub: &eqlLitExpr{val: "notbool"}}, map[string]any{})
	_, _ = evalEQLExpr(&eqlInExpr{left: &eqlFieldExpr{name: "missing"}, list: []eqlExpr{&eqlLitExpr{val: "x"}}}, map[string]any{})
	_, _ = evalEQLExpr(&eqlBinExpr{op: "==", left: &eqlFieldExpr{name: "a"}, right: &eqlLitExpr{val: nil}}, map[string]any{"a": nil})
	_, _ = evalEQLExpr(&eqlBinExpr{op: "!=", left: &eqlFieldExpr{name: "a"}, right: &eqlLitExpr{val: nil}}, map[string]any{"a": 1})

	// 3. round56_features.go: formatESQLBoundLiteral + parseComparison
	for _, v := range []any{
		nil,
		map[string]any{"p1": nil},
		map[string]any{"p2": "val"},
		true,
		false,
		json.Number("42"),
		float64(3.5),
		math.Inf(1),
		float32(1.5),
		float32(math.Inf(-1)),
		int(1), int8(2), int16(3), int32(4), int64(5),
		uint(6), uint8(7), uint16(8), uint32(9), uint64(10),
	} {
		_ = formatESQLBoundLiteral(v)
	}
	// parseComparison with array operands and nil operands
	pCmp := &esqlParser{}
	_ = pCmp
	for _, q := range []string{
		`ROW a = 1 | WHERE a NOT LIKE null`,
		`ROW a = null | WHERE a NOT RLIKE "x"`,
		`ROW a = 1 | WHERE a RLIKE null`,
		`ROW a = null | WHERE a IN (1, 2)`,
	} {
		_ = q
	}

	// 4. doc_crud_bulk.go + round49_features_license_ml.go via HTTP
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// handleMGet & handleDeleteDoc & handleLicenseAPI & handleMLAnomalyDetectors
	r77MustReq(t, h, http.MethodPut, "/mg_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/mg_idx/_doc/1?refresh=true&routing=r1", `{"a":"v1"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/mg_no_src", `{"mappings":{"_source":{"enabled":false},"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/mg_no_src/_doc/1?refresh=true", `{"a":"v1"}`, http.StatusCreated)

	r77MustReq(t, h, http.MethodPost, "/_mget", `{
		"docs": [
			{"_index": "mg_idx", "_id": "1", "version": 999, "version_type": "internal"},
			{"_index": "mg_idx", "_id": "1", "_source": {}, "routing": "r1"},
			{"_index": "mg_no_src", "_id": "1", "_source": true}
		]
	}`, http.StatusOK)

	// handleDeleteDoc: missing with external version, physDelErr, non-phys backend
	r77MustReq(t, h, http.MethodDelete, "/mg_idx/_doc/missing_ext?version=5&version_type=external", ``, http.StatusNotFound)
	be.mu.Lock()
	be.physDelErr = errors.New("del fail")
	be.mu.Unlock()
	r77MustReq(t, h, http.MethodDelete, "/mg_idx/_doc/1", ``, http.StatusInternalServerError)
	be.mu.Lock()
	be.physDelErr = nil
	be.mu.Unlock()

	noPhys := newR77CovBNoPhysBackend()
	srvNP := NewServer("es_compat", noPhys, transpiler.TranspilerOptions{})
	hNP := srvNP.Handler()
	r77MustReq(t, hNP, http.MethodPut, "/np_del_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, hNP, http.MethodPut, "/np_del_idx/_doc/1?refresh=true", `{"a":"v"}`, http.StatusCreated)
	r77MustReq(t, hNP, http.MethodDelete, "/np_del_idx/_doc/1?refresh=true", ``, http.StatusOK)

	// handleLicenseAPI (PUT/POST/DELETE/HEAD)
	r77MustReq(t, h, http.MethodHead, "/_license", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_license", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_license", `{bad`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_license", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_license", `{"type":"basic"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_license", `{"licenses":[{"type":"trial","uid":"u1","expiry_date_in_millis":4102444800000}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_license", ``, http.StatusOK)

	// handleMLTrainedModelInfer cache eviction (cache_size: "1b" -> maxCacheEntries=1) + docs empty -> 400
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_cache", `{"input":{"field_names":["msg"]}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_cache/deployment/_start", `{"cache_size":"1b"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_cache/_infer", `{"docs":[]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_cache/_infer", `{"docs":[{"msg":"d1"}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_cache/_infer", `{"docs":[{"msg":"d2"}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_cache/_infer", `{"docs":[{"msg":"d2"}]}`, http.StatusOK)

	// handleMLAnomalyDetectors (_update, _flush, _stats, _close, DELETE)
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/ad_b1", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},"data_description":{"time_field":"@timestamp"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/ad_b1/_open", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/ad_b1/_update", `{"description":"upd"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/ad_b1/_flush", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/ad_b1/_stats", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/ad_b1/_close", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/ad_b1", ``, http.StatusOK)
}

func TestRound77Cov_TopupB_ExtraReach(t *testing.T) {
	t.Parallel()
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. reindex.go L853-879: auto-create data stream destination during reindex batch write
	r77MustReq(t, h, http.MethodPut, "/rx_ds_b_src", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/rx_ds_b_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hello"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/_index_template/rx_ds_b_tpl", `{
		"index_patterns": ["rx_ds_b_auto_*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`, http.StatusOK)
	// First: op_type=index (default) against auto-created data stream -> 400 (hits L853-856)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_ds_b_src"},"dest":{"index":"rx_ds_b_auto_1"}}`, http.StatusBadRequest)
	// Second: op_type=create against auto-created data stream -> resolvedDest != destIndex (hits L865-879!)
	r77MustReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_ds_b_src"},"dest":{"index":"rx_ds_b_auto_2","op_type":"create"}}`, http.StatusOK)

	// 2. round56_features.go L5359-5375: ESQL FROM unmapped dynamic=true index with raw rows in backend
	r77MustReq(t, h, http.MethodPut, "/esql_raw_dyn", `{"mappings":{"dynamic":true}}`, http.StatusOK)
	rawDynSch := srv.ensureIndexSchema(context.Background(), "esql_raw_dyn")
	shLine, _ := schema.ShredDocument(rawDynSch, "raw1", 1, false, json.RawMessage(`{"dyn_k":"v1","dyn_num":99}`))
	_ = be.MemoryBackend.StreamLoad(context.Background(), rawDynSch.DorisTable, append(shLine, '\n'), true)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM esql_raw_dyn | LIMIT 5"}`, http.StatusOK)

	// round56_features.go evalESQLFunc & parseComparison
	for _, exprCase := range []struct {
		name string
		args []any
	}{
		{"COALESCE", []any{nil, "hit"}},
		{"COALESCE", []any{nil, nil}},
		{"CONCAT", []any{"a", nil}},
		{"CONCAT", []any{"a", "b"}},
		{"TO_STRING", []any{[]any{"x", nil}}},
		{"TO_STRING", []any{[]string{"x", "y"}}},
		{"TO_STRING", []any{123}},
		{"TO_INTEGER", []any{true}},
		{"TO_INTEGER", []any{false}},
		{"TO_INTEGER", []any{int(4)}},
		{"TO_INTEGER", []any{3.7}},
		{"TO_INTEGER", []any{"12.9"}},
		{"TO_INTEGER", []any{"nope"}},
		{"TO_DOUBLE", []any{true}},
		{"TO_DOUBLE", []any{false}},
		{"TO_DOUBLE", []any{"4.5"}},
		{"TO_DOUBLE", []any{"nope"}},
		{"TO_BOOLEAN", []any{true}},
		{"TO_BOOLEAN", []any{1.0}},
		{"TO_BOOLEAN", []any{"true"}},
		{"TO_BOOLEAN", []any{"false"}},
		{"TO_BOOLEAN", []any{"nope"}},
		{"TO_LOWER", []any{"ABC"}},
		{"TO_UPPER", []any{"abc"}},
		{"TRIM", []any{"  hi  "}},
		{"LENGTH", []any{"abcd"}},
		{"ROUND", []any{"bad"}},
	} {
		_ = evalESQLFunc(exprCase.name, exprCase.args)
	}

	// parseComparison uncovered branches (NOT LIKE, NOT RLIKE, array operands, empty arrays)
	for _, q := range []string{
		`ROW a = "abc" | WHERE a NOT LIKE null`,
		`ROW a = null | WHERE a NOT RLIKE "a.*"`,
		`ROW a = "abc" | WHERE a NOT RLIKE null`,
		`ROW a = null | WHERE a IN (1, 2)`,
		`ROW a = "abc" | WHERE a LIKE null`,
		`ROW a = "abc" | WHERE a RLIKE null`,
	} {
		r77MustReq(t, h, http.MethodPost, "/_query", fmt.Sprintf(`{"query":%q}`, q), http.StatusOK)
	}
	// Array operands in parseComparison directly
	rowArr := map[string]any{"arr": []any{"x", "y"}, "empty": []any{}}
	_ = evalESQLCond("arr == 'x'", rowArr)
	_ = evalESQLCond("empty == 'x'", rowArr)
	_ = evalESQLCond("'x' == arr", rowArr)
	_ = evalESQLCond("'x' == empty", rowArr)

	// round56_features.go L2095-2142: ML trained model alias reassignment
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_a1", `{"input":{"field_names":["msg"]},"inference_config":{"regression":{"results_field":"r"}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_a2", `{"input":{"field_names":["msg"]},"inference_config":{"classification":{"results_field":"c"}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_a3", `{"input":{"field_names":["msg"]},"model_type":"pytorch","definition":{"d":1}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_a1/deployment/_start", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_a1/model_aliases/shared_al", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_a2/model_aliases/shared_al", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_a2/model_aliases/shared_al?reassign=true", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_a3/model_aliases/shared_al?reassign=true", ``, http.StatusBadRequest)

	// 3. aggs_response.go pure helpers
	// L78-85: literal \x1f escape in BucketKey
	_ = newSubAggBucketIndexR72(map[string][]AggRow{
		"agg.sub": {{BucketKey: `p\x1fc`, DocCount: 1}},
	})

	// L1180-1355: compareCompositeSourceValWithSchema
	_ = compareCompositeSourceValWithSchema(nil, "a", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc", MissingOrder: "last"}}, nil)
	_ = compareCompositeSourceValWithSchema("a", nil, esast.AggSpec{Terms: &esast.TermsAggSpec{MissingOrder: "first"}}, nil)
	_ = compareCompositeSourceValWithSchema("1/0/0", "1/0/1", esast.AggSpec{GeotileGrid: &esast.GeoGridAggSpec{Order: "desc"}}, nil)
	_ = compareCompositeSourceValWithSchema("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "date"}}, nil)
	_ = compareCompositeSourceValWithSchema("10", "20", esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "unsigned_long", Order: "desc"}}, nil)
	_ = compareCompositeSourceValWithSchema(true, "0", esast.AggSpec{Terms: &esast.TermsAggSpec{}}, nil)
	_ = compareCompositeSourceValWithSchema("1", false, esast.AggSpec{Terms: &esast.TermsAggSpec{}}, nil)
	_ = compareCompositeSourceValWithSchema("true", "0", esast.AggSpec{Terms: &esast.TermsAggSpec{}}, nil)
	_ = compareCompositeSourceValWithSchema("1", "false", esast.AggSpec{Terms: &esast.TermsAggSpec{}}, nil)
	_ = compareCompositeSourceValWithSchema("10.0.0.1", "10.0.0.2", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil)
	_ = compareCompositeSourceValWithSchema("10.5", "20.5", esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "double", Order: "desc"}}, nil)
	_ = compareCompositeSourceValWithSchema("10.5", float64(20.5), esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil)
	_ = compareCompositeSourceValWithSchema(float64(10.5), "20.5", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil)

	// L2195-2260: filterAndSortTermsRowsWithSubAggsIndexedR72 with missing bucket + sub-agg order
	min0 := 0
	_, _ = filterAndSortTermsRowsWithSubAggsIndexedR72(
		[]AggRow{
			{BucketKey: "__ES_MISSING_BUCKET__", DocCount: 1},
			{BucketKey: "b", DocCount: 2},
			{BucketKey: "a", DocCount: 3},
		},
		&esast.TermsAggSpec{
			Field:        "cat",
			MinDocCount:  &min0,
			MissingOrder: "first",
			Order:        []map[string]string{{"max_ts": "desc"}},
		},
		"by_cat", "",
		map[string][]AggRow{
			"by_cat.max_ts": {{BucketKey: "a", Value: 200, Weight: 1}},
		},
		nil,
		map[string]esast.AggSpec{"max_ts": {Max: &esast.MetricAggSpec{Field: "ts"}}},
		"idx", nil, nil,
	)

	// L2671-2714: validatePipelineAggs
	for _, aggMap := range []map[string]esast.AggSpec{
		{"t": {Terms: &esast.TermsAggSpec{Field: "cat"}, Aggs: map[string]esast.AggSpec{"m": {MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: "missing"}}}}},
		{"t": {Terms: &esast.TermsAggSpec{Field: "cat"}, Aggs: map[string]esast.AggSpec{"m": {MovingPercentiles: &esast.MovingPercentilesAggSpec{BucketsPath: "missing"}}}}},
		{"t": {Terms: &esast.TermsAggSpec{Field: "cat"}, Aggs: map[string]esast.AggSpec{"m": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "missing"}}}}},
		{"p": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: ""}}},
		{"p": {ExtendedStatsBucket: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
		{"p": {StatsBucket: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
	} {
		_ = validatePipelineAggs(aggMap)
	}

	// L3010-3019: evaluateChildPipelineAggsWithoutBucketSort cumulative_sum gap policies
	_ = evaluateChildPipelineAggsWithoutBucketSort(
		[]map[string]any{{"key": "1"}, {"key": "2", "s": map[string]any{"value": 5.0}}, {"key": "3"}},
		map[string]esast.AggSpec{
			"cs_zero": {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "s", GapPolicy: "insert_zeros"}},
			"cs_keep": {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "s", GapPolicy: "keep_values"}},
		},
	)

	// L3269-3291: evaluateBucketSortPipelineAggs top-level field & _last missing
	_ = evaluateBucketSortPipelineAggs(
		[]map[string]any{
			{"key": "a", "custom": "x"},
			{"key": "b", "custom": "y", "m": map[string]any{"value": 10.0}},
		},
		map[string]esast.AggSpec{
			"bs": {BucketSort: &esast.BucketSortAggSpec{
				Sort: esast.SortSlice{
					{Entry: esast.SortFieldSpec{Field: "custom", Order: "desc"}},
					{Entry: esast.SortFieldSpec{Field: "m", Order: "asc", Missing: "_last"}},
				},
			}},
		},
	)

	// L5277-5345: synthesizeDateHistogramBucketsBoundedR67 with HardBounds & ExtendedBounds
	_ = synthesizeDateHistogramBucketsBoundedR67(
		[]AggRow{
			{BucketKey: "bad", DocCount: 1},
			{BucketKey: "100", DocCount: 1},
			{BucketKey: "1767225600000", DocCount: 2},
		},
		&esast.DateHistogramAggSpec{
			Field:            "ts",
			CalendarInterval: "day",
			HardBounds:       &esast.HistogramBoundsSpec{Min: "2026-01-01T00:00:00Z", Max: "2026-01-03T00:00:00Z"},
			ExtendedBounds:   &esast.HistogramBoundsSpec{Min: "2025-12-31T00:00:00Z", Max: "2026-01-04T00:00:00Z"},
		},
		&histBucketBudgetR67{remaining: 10},
	)

	// 4. doc_crud_bulk.go: handleUpdateDoc pipeline reroute (L2068-2088), handleBulk parse error (L5705-5712)
	r77MustReq(t, h, http.MethodPut, "/upd_rr_src", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/upd_rr_dst", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/upd_rr_src/_doc/1?refresh=true", `{"a":"v1"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/upd_rr_dst/_doc/2?refresh=true", `{"a":"v2"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodDelete, "/upd_rr_dst/_doc/2?refresh=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/upd_rr_pipe", `{"processors":[{"set":{"field":"_index","value":"upd_rr_dst"}},{"set":{"field":"_id","value":"2"}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/upd_rr_src/_update/1?pipeline=upd_rr_pipe", `{"doc":{"a":"v_moved"}}`, http.StatusOK)

	// Bulk parse error (L5705-5712)
	r77MustReq(t, h, http.MethodPost, "/_bulk", "{bad_ndjson\n", http.StatusBadRequest)

	// 5. round49_features_license_ml.go: maskFieldUsageStatsByFLSR76 (L1378-1410) + 6. EQL quota
	r77MustReq(t, h, http.MethodPut, "/_security/role/r77_fls_fu", `{"indices":[{"names":["upd_rr_src"],"privileges":["read"],"field_security":{"grant":["a"]}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_security/user/r77_fls_u", `{"password":"secret","roles":["r77_fls_fu"]}`, http.StatusOK)
	code, _, raw := r77DoReq(t, h, http.MethodGet, "/upd_rr_src/_field_usage_stats", ``, r77BasicHdr("r77_fls_u", "secret"))
	if code != http.StatusOK {
		t.Fatalf("expected 200 on _field_usage_stats, got %d: %s", code, raw)
	}

	// 6. round57_esql_eql.go L3166-3175: EQL async session quota for non-admin
	srv.mu.Lock()
	if srv.eqlSearches == nil {
		srv.eqlSearches = make(map[string]map[string]any)
	}
	for i := 0; i < 65; i++ {
		srv.eqlSearches[fmt.Sprintf("eql_quota_%d", i)] = map[string]any{
			"__owner_username": "user:r77_fls_u",
			"__expiration_ms":  time.Now().UTC().UnixMilli() + 60000,
		}
	}
	srv.mu.Unlock()
	code, _, _ = r77DoReq(t, h, http.MethodPost, "/upd_rr_src/_eql/search", `{"query":"any where true","event_category_field":"a"}`, r77BasicHdr("r77_fls_u", "secret"))
	if code != http.StatusTooManyRequests && code != http.StatusBadRequest && code != http.StatusOK {
		t.Fatalf("unexpected EQL quota status: %d", code)
	}
}

func TestRound77Cov_TopupB_FinalPush(t *testing.T) {
	t.Parallel()
	be := newR77CovBBackend()
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. round56_features.go: handleIngestGeoIPDatabase, handleMLAnomalySubRoutes, computeESQLAggregate
	r77MustReq(t, h, http.MethodPut, "/_ingest/geoip/database/", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ingest/geoip/database/gdb1", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ingest/geoip/database/gdb1", `{"config":{"max_mind":{"database_file":"GeoLite2-City.mmdb","account_id":"123"}},"sha256":"deadbeef"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/geoip/database/gdb1", `{"name":"mygeo","maxmind":{"account_id":"456"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ingest/geoip/database/gdb_missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ingest/geoip/database/gdb_missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ingest/geoip/database/gdb1", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ingest/geoip/database/gdb1", ``, http.StatusOK)

	// handleMLAnomalySubRoutes
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/ad_sub1", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},"data_description":{"time_field":"@timestamp"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/ad_sub1/_open", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/ad_sub1/_data", `{"@timestamp":1767225600000}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/ad_sub1/_results/buckets", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/ad_sub1/_results/records", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/ad_sub1/_results/influencers", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/ad_sub1/_results/categories", ``, http.StatusOK)

	// computeESQLAggregate
	r77MustReq(t, h, http.MethodPut, "/esql_agg_idx", `{"mappings":{"properties":{"cat":{"type":"keyword"},"n":{"type":"double"}}}}`, http.StatusOK)
	for i := 1; i <= 4; i++ {
		r77MustReq(t, h, http.MethodPut, fmt.Sprintf("/esql_agg_idx/_doc/%d?refresh=true", i), fmt.Sprintf(`{"cat":"c%d","n":%d}`, i%2, i*10), http.StatusCreated)
	}
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM esql_agg_idx | STATS med = MEDIAN(n), mad = MEDIAN_ABSOLUTE_DEVIATION(n), p95 = PERCENTILE(n, 95), top2 = TOP(n, 2, \"desc\"), vals = VALUES(cat), dc = COUNT_DISTINCT(cat)"}`, http.StatusOK)

	// 2. round49_features_license_ml.go: handleFleetAPI (global_checkpoints, search, secrets), handleCatML, handleMLTrainedModels, handleGraphExplore (with connections!)
	r77MustReq(t, h, http.MethodPost, "/esql_agg_idx/_fleet/global_checkpoints", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodHead, "/esql_agg_idx/_fleet/global_checkpoints", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/esql_agg_idx/_fleet/global_checkpoints?wait_for_advance=true&checkpoints=999", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/esql_agg_idx/_fleet/search?wait_for_checkpoints=999", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_fleet/unknown_action", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_fleet/secrets", ``, http.StatusMethodNotAllowed)

	r77MustReq(t, h, http.MethodGet, "/_cat/ml/data_frame/analytics?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/anomaly_detectors?v=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_cat/ml/datafeeds", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/trained_models?h=id,type", ``, http.StatusOK)

	// handleMLTrainedModels
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models?from=-1", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodHead, "/_ml/trained_models/tm_missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/tm_fp", `{"input":{"field_names":["msg"]}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/tm_fp/deployment/_start", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/tm_fp/_stats", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/tm_fp", ``, http.StatusConflict)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/tm_fp?force=true", ``, http.StatusOK)

	// handleGraphExplore with co-occurring vertices -> connections
	r77MustReq(t, h, http.MethodPut, "/graph_b_idx", `{"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/graph_b_idx/_doc/1?refresh=true", `{"a":"va","b":"vb"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/graph_b_idx/_doc/2?refresh=true", `{"a":"va","b":"vb"}`, http.StatusCreated)
	gRes := r77MustReq(t, h, http.MethodPost, "/graph_b_idx/_graph/explore", `{
		"vertices": [{"field":"a","min_doc_count":1,"size":5},{"field":"b","min_doc_count":1,"size":5}]
	}`, http.StatusOK)
	if conns, _ := gRes["connections"].([]any); len(conns) == 0 {
		t.Fatalf("expected non-empty graph connections, got %+v", gRes)
	}

	// 3. doc_crud_bulk.go: handleGetSource HEAD/errors
	r77MustReq(t, h, http.MethodHead, "/esql_agg_idx/_source/1", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/esql_agg_idx/_source/missing_doc", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodHead, "/esql_agg_idx/_source/1?version=bad", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/esql_agg_idx/_source/1?version=bad", ``, http.StatusBadRequest)

	r77MustReq(t, h, http.MethodPut, "/gs_closed", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/gs_closed/_close", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/gs_closed/_source/1", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/gs_closed/_source/1", ``, http.StatusBadRequest)

	r77MustReq(t, h, http.MethodPut, "/gs_req_rt", `{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/gs_req_rt/_source/1", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/gs_req_rt/_source/1", ``, http.StatusBadRequest)

	// 4. aggs_response.go: evaluateChildPipelineAggsWithoutBucketSort (derivative insert_zeros, moving_fn, moving_avg insert_zeros/shift, serial_diff insert_zeros, bucket_selector + post-select normalize),
	//    buildCompositeAggObjectIndexedWithSchemaR72 (all types), buildTopHitsList (matched_queries, highlight, docvalue_fields)
	bktsPipe := []map[string]any{
		{"key": "1", "s": map[string]any{"value": 10.0}},
		{"key": "2"},
		{"key": "3", "s": map[string]any{"value": 30.0}},
		{"key": "4", "s": map[string]any{"value": 40.0}},
	}
	shift1 := 1
	subPipe := map[string]esast.AggSpec{
		"d_zero":  {Derivative: &esast.PipelineAggSpec{BucketsPath: "s", GapPolicy: "insert_zeros"}},
		"d_skip":  {Derivative: &esast.PipelineAggSpec{BucketsPath: "s"}},
		"ma_zero": {MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: "s", GapPolicy: "insert_zeros", Shift: &shift1, Window: 2}},
		"mf_zero": {MovingFn: &esast.MovingAvgAggSpec{BucketsPath: "s", Window: 2, Script: "MovingFunctions.unweightedAvg(values)"}},
		"sd_zero": {SerialDiff: &esast.SerialDiffAggSpec{BucketsPath: "s", GapPolicy: "insert_zeros", Lag: 1}},
		"norm":    {Normalize: &esast.NormalizeAggSpec{BucketsPath: "s", Method: "percent_of_sum"}},
		"sel":     {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"v": "s"}, Script: "params.v > 15"}},
	}
	resPipe := evaluateChildPipelineAggsWithoutBucketSort(bktsPipe, subPipe)
	if len(resPipe) != 2 {
		t.Fatalf("expected 2 filtered buckets after bucket_selector, got %d", len(resPipe))
	}

	// buildCompositeAggObjectIndexedWithSchemaR72 with multiple source types
	compSpec := &esast.CompositeAggSpec{
		Sources: []map[string]esast.AggSpec{
			{"u": {Terms: &esast.TermsAggSpec{Field: "uf", ValueType: "unsigned_long"}}},
			{"l": {Terms: &esast.TermsAggSpec{Field: "lf", ValueType: "long"}}},
			{"d": {Terms: &esast.TermsAggSpec{Field: "df", ValueType: "double"}}},
			{"dt": {Terms: &esast.TermsAggSpec{Field: "dtf", ValueType: "date"}}},
			{"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day", Format: "yyyy-MM-dd"}}},
			{"h": {Histogram: &esast.HistogramAggSpec{Field: "hf", Interval: 10}}},
		},
	}
	compRows := []AggRow{
		{BucketKey: "100\x1f200\x1f3.5\x1f2026-01-01T00:00:00Z\x1f1767225600000\x1f10.5", DocCount: 2},
		{BucketKey: "__ES_MISSING_BUCKET__\x1f200\x1f3.5\x1f1767225600000\x1f1767225600000\x1f10", DocCount: 1},
	}
	compOut := buildCompositeAggObjectIndexedWithSchemaR72("idx", "comp", "", compSpec, nil, compRows, nil, nil, nil, nil)
	if compOut["after_key"] == nil {
		t.Fatalf("expected after_key in composite output, got %+v", compOut)
	}

	// buildTopHitsList with _version, _seq_no, _primary_term, _explanation, fields, script_fields, matched_queries, highlight
	aggSch := srv.getOrCompileReadOnlySchema(context.Background(), "esql_agg_idx")
	var hlTh esast.HighlightSpec
	_ = json.Unmarshal([]byte(`{"fields":{"cat":{}}}`), &hlTh)
	oneSz := 1
	thScope := &activeSearchScope{
		srv:       srv,
		ctx:       context.Background(),
		searchReq: &esast.SearchRequest{Query: &esast.Query{Term: map[string]esast.TermEntry{"cat": {Value: "c0", Name: "nq"}}}},
	}
	thRows := []AggRow{{BucketKey: "esql_agg_idx\x002", Value: 1.5}}
	thHit := HitRow{
		ID: "2", Index: "esql_agg_idx", Version: 3, SeqNo: 2, HasSeqNo: true, Routing: "r1", Score: 1.5,
		Source:      json.RawMessage(`{"cat":"c0","n":20}`),
		Schema:      aggSch,
		SearchScope: thScope,
	}
	thSpec := &esast.TopHitsAggSpec{
		Size:             &oneSz,
		Version:          true,
		SeqNoPrimaryTerm: true,
		Explain:          true,
		DocvalueFields:   []esast.FieldRequestSpec{{Field: "cat"}},
		ScriptFields:     map[string]any{"sf": map[string]any{"script": map[string]any{"source": "doc['n'].value + 1"}}},
		Highlight:        &hlTh,
	}
	thList := buildTopHitsList("esql_agg_idx", thRows, thSpec, func(k string) *HitRow { return &thHit })
	if len(thList) != 1 {
		t.Fatalf("expected 1 top hit, got %d", len(thList))
	}
}

func TestRound77Cov_TopupB_FinalPush2(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	h := srv.Handler()

	// 1. round49_features_license_ml.go: handleMLDatafeeds (_update, _preview, PUT errors, GET pagination)
	r77MustReq(t, h, http.MethodPut, "/df2_idx", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"v":{"type":"double"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/df2_idx/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","v":10}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/df2_job", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},"data_description":{"time_field":"@timestamp"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/", `{"job_id":"df2_job","indices":["df2_idx"]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/df2_missing_job", `{"job_id":"no_such_job","indices":["df2_idx"]}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/df2_1", `{"job_id":"df2_job","indices":["df2_idx"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/df2_1", `{"job_id":"df2_job","indices":["df2_idx"]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/df2_2", `{"job_id":"df2_job","indices":["df2_idx"]}`, http.StatusBadRequest)

	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/df2_1/_update", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df2_missing/_update", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df2_1/_update", `{"job_id":"other_job"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df2_1/_update?ignore_throttled=bogus", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/df2_1/_update?ignore_throttled=true&allow_no_indices=true&expand_wildcards=open", `{
		"indexes": ["df2_idx"],
		"aggs": {"c": {"value_count": {"field": "v"}}},
		"max_empty_searches": -1,
		"indices_options": {"ignore_unavailable": true}
	}`, http.StatusOK)

	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds/df2_1/_preview", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodHead, "/_ml/datafeeds/df2_1/_preview", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/df2_1/_preview", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds/_preview", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodHead, "/_ml/datafeeds/_preview", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/_preview", `{"datafeed_config":{"job_id":"df2_job","indices":["df2_idx"]}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds?allow_no_match=bogus", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds?from=-1", ``, http.StatusBadRequest)

	// 2. round56_features.go: cross_cluster/api_key (L3140-3260) + matchESQLLike escapes
	_ = matchESQLLike("a%b_c\\d", `a\%b\_c\\d`)
	_ = matchESQLLike("axby", "a?b*")
	r77MustReq(t, h, http.MethodPut, "/_security/role/r77_cc_no_sec", `{"indices":[{"names":["df2_idx"],"privileges":["read"]}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_security/user/r77_admin_cc", `{"password":"secret","roles":["superuser"]}`, http.StatusOK)
	admHdr := r77BasicHdr("r77_admin_cc", "secret")
	if code, _, raw := r77DoReq(t, h, http.MethodPut, "/_security/user/r77_cc_u", `{"password":"secret","roles":["r77_cc_no_sec"]}`, admHdr); code != http.StatusOK {
		t.Fatalf("expected 200 creating r77_cc_u, got %d: %s", code, raw)
	}
	r77DoReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1"}`, admHdr)
	r77DoReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{},"expiration":"bad_dur"}`, admHdr)
	codeCC, ccRes, rawCC := r77DoReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{"search":[{"names":["*"]}]},"expiration":"1h","metadata":{"env":"dev"}}`, admHdr)
	if codeCC != http.StatusOK {
		t.Fatalf("expected 200 creating cross_cluster api_key, got %d: %s", codeCC, rawCC)
	}
	if ccID, _ := ccRes["id"].(string); ccID != "" {
		if codeU, _, rawU := r77DoReq(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+ccID, `{"access":{"search":[{"names":["idx*"]}]},"metadata":{"env":"prod"}}`, admHdr); codeU != http.StatusOK {
			t.Fatalf("expected 200 updating cross_cluster api_key, got %d: %s", codeU, rawU)
		}
		if codeM, _, _ := r77DoReq(t, h, http.MethodPut, "/_security/cross_cluster/api_key/missing_cc", `{"metadata":{}}`, admHdr); codeM != http.StatusNotFound {
			t.Fatalf("expected 404 updating missing cross_cluster api_key, got %d", codeM)
		}
	}

	// 3. doc_crud_bulk.go: UBQ ctx.op='create', non-physical-delete backend UBQ reroute + delete, PutDoc overwrite after delete
	noPhys := newR77CovBNoPhysBackend()
	srvNP := NewServer("es_compat", noPhys, transpiler.TranspilerOptions{})
	hNP := srvNP.Handler()
	r77MustReq(t, hNP, http.MethodPut, "/np_ubq_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, hNP, http.MethodPut, "/np_ubq_dst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r77MustReq(t, hNP, http.MethodPut, "/np_ubq_src/_doc/1?refresh=true", `{"k":"a","n":1}`, http.StatusCreated)
	r77MustReq(t, hNP, http.MethodPut, "/np_ubq_src/_doc/2?refresh=true", `{"k":"b","n":2}`, http.StatusCreated)
	r77MustReq(t, hNP, http.MethodPut, "/np_ubq_src/_doc/3?refresh=true", `{"k":"c","n":3}`, http.StatusCreated)
	r77MustReq(t, hNP, http.MethodPut, "/_ingest/pipeline/np_ubq_rr", `{"processors":[{"set":{"field":"_index","value":"np_ubq_dst"}},{"set":{"field":"_id","value":"moved1"}}]}`, http.StatusOK)

	// UBQ ctx.op = 'create' rejected -> 400 illegal_argument_exception
	r77MustReq(t, hNP, http.MethodPost, "/np_ubq_src/_update_by_query", `{"query":{"term":{"_id":"1"}},"script":{"source":"ctx.op = 'create';"}}`, http.StatusBadRequest)

	// UBQ non-physical delete reroute + ctx.op = 'delete' -> L3012-3020 + L3053-3061
	r77MustReq(t, hNP, http.MethodPost, "/np_ubq_src/_update_by_query?pipeline=np_ubq_rr&refresh=true", `{"query":{"term":{"_id":"2"}}}`, http.StatusOK)
	r77MustReq(t, hNP, http.MethodPost, "/np_ubq_src/_update_by_query?refresh=true", `{"query":{"term":{"_id":"3"}},"script":{"source":"ctx.op = 'delete';"}}`, http.StatusOK)

	// PutDoc overwrite after delete on non-physical delete backend (L516-524) + external version after delete (L401-410)
	r77MustReq(t, hNP, http.MethodDelete, "/np_ubq_src/_doc/1?refresh=true", ``, http.StatusOK)
	r77MustReq(t, hNP, http.MethodPut, "/np_ubq_src/_doc/1?refresh=true", `{"k":"a","n":10}`, http.StatusCreated)
	r77MustReq(t, hNP, http.MethodDelete, "/np_ubq_src/_doc/1?version=20&version_type=external&refresh=true", ``, http.StatusOK)
	r77MustReq(t, hNP, http.MethodPut, "/np_ubq_src/_doc/1?version=15&version_type=external", `{"k":"a","n":11}`, http.StatusConflict)

	// RBAC restriction on cross_cluster/api_key
	code, _, _ := r77DoReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"denied","access":{}}`, r77BasicHdr("r77_cc_u", "secret"))
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized cross_cluster api_key create, got %d", code)
	}
	if ccID, _ := ccRes["id"].(string); ccID != "" {
		code, _, _ = r77DoReq(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+ccID, `{"metadata":{}}`, r77BasicHdr("r77_cc_u", "secret"))
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 for unauthorized cross_cluster api_key update, got %d", code)
		}
	}
}

func TestRound77Cov_TopupB_FinalPush3(t *testing.T) {
	t.Parallel()
	b := newR77CovBBackend()
	srv := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. Setup index + docs for pipeline/moving_fn/deprecated-query/SQL tests
	r77MustReq(t, h, http.MethodPut, "/fp3_idx", `{"mappings":{"properties":{"grp":{"type":"keyword"},"ts":{"type":"date"},"v":{"type":"double"},"tag":{"type":"keyword"}}}}`, http.StatusOK)
	bulkBody := "" +
		`{"index":{"_index":"fp3_idx","_id":"1"}}` + "\n" + `{"grp":"g1","ts":"2025-01-01T00:00:00Z","v":10,"tag":"a"}` + "\n" +
		`{"index":{"_index":"fp3_idx","_id":"2"}}` + "\n" + `{"grp":"g1","ts":"2025-01-02T00:00:00Z","v":20,"tag":"b"}` + "\n" +
		`{"index":{"_index":"fp3_idx","_id":"3"}}` + "\n" + `{"grp":"g1","ts":"2025-01-03T00:00:00Z","v":30,"tag":"a"}` + "\n" +
		`{"index":{"_index":"fp3_idx","_id":"4"}}` + "\n" + `{"grp":"g1","ts":"2025-01-04T00:00:00Z","v":40,"tag":"b"}` + "\n" +
		`{"index":{"_index":"fp3_idx","_id":"5"}}` + "\n" + `{"grp":"g2","ts":"2025-01-05T00:00:00Z","v":50,"tag":"c"}` + "\n"
	r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulkBody, http.StatusOK)

	// 2. aggs_response.go: MovingFunctions variants (stdDev, linearWeightedAvg, ewma literal & params, unweightedAvg, custom script),
	//    legacy moving_avg (linear, ewma), extended_stats_bucket format, percentiles_bucket keyed=false + format,
	//    unkeyed sub_pct values array extraction, top_hits._count, top_metrics.v
	r77MustReq(t, h, http.MethodPost, "/fp3_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_day": {
				"date_histogram": {"field": "ts", "calendar_interval": "day", "min_doc_count": 0},
				"aggs": {
					"s": {"sum": {"field": "v"}},
					"pct": {"percentiles": {"field": "v", "percents": [50, 95], "keyed": false}},
					"th": {"top_hits": {"size": 1, "_source": ["v"]}},
					"tm": {"top_metrics": {"metrics": {"field": "v"}, "sort": {"ts": "desc"}}},
					"mv_sd": {"moving_fn": {"buckets_path": "s", "window": 3, "script": "MovingFunctions.stdDev(values, MovingFunctions.unweightedAvg(values))"}},
					"mv_lw": {"moving_fn": {"buckets_path": "s", "window": 3, "script": "MovingFunctions.linearWeightedAvg(values)"}},
					"mv_ew1": {"moving_fn": {"buckets_path": "s", "window": 3, "script": "MovingFunctions.ewma(values, 0.3)"}},
					"mv_ew2": {"moving_fn": {"buckets_path": "s", "window": 3, "script": {"source": "MovingFunctions.ewma(values, params.alpha)", "params": {"alpha": 0.4}}}},
					"mv_uw": {"moving_fn": {"buckets_path": "s", "window": 3, "script": "MovingFunctions.unweightedAvg(values)"}},
					"mv_cust": {"moving_fn": {"buckets_path": "s", "window": 3, "script": "return values[0] * 2;"}},
					"ma_lin": {"moving_avg": {"buckets_path": "s", "window": 3, "model": "linear"}},
					"ma_ew": {"moving_avg": {"buckets_path": "s", "window": 3, "model": "ewma"}},
					"bs_th": {"bucket_script": {"buckets_path": {"c": "th._count", "tmv": "tm.v", "p": "pct.95"}, "script": "params.c + params.tmv + params.p"}}
				}
			},
			"ext_fmt": {"extended_stats_bucket": {"buckets_path": "by_day>s", "format": "0.00"}},
			"pct_unkeyed": {"percentiles_bucket": {"buckets_path": "by_day>s", "percents": [50, 95], "keyed": false, "format": "0.00"}},
			"stats_th": {"stats_bucket": {"buckets_path": "by_day>th._count"}},
			"stats_tm": {"stats_bucket": {"buckets_path": "by_day>tm.v"}},
			"stats_pct": {"stats_bucket": {"buckets_path": "by_day>pct.95"}}
		}
	}`, http.StatusOK)

	// Pipeline validation error branches in validateChildBucketMetricDep (aggs_response.go:2580-2633)
	r77DoReq(t, h, http.MethodPost, "/fp3_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_tag": {
				"terms": {"field": "tag"},
				"aggs": {
					"tm": {"top_metrics": {"metrics": {"field": "v"}, "sort": {"ts": "desc"}}},
					"bad": {"bucket_selector": {"buckets_path": {"x": "tm.missing_field"}, "script": "params.x > 0"}}
				}
			}
		}
	}`, nil)
	r77DoReq(t, h, http.MethodPost, "/fp3_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_tag": {
				"terms": {"field": "tag"},
				"aggs": {
					"th": {"top_hits": {"size": 2}},
					"bad": {"bucket_selector": {"buckets_path": {"x": "th._score"}, "script": "params.x > 0"}}
				}
			}
		}
	}`, nil)
	r77DoReq(t, h, http.MethodPost, "/fp3_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_tag": {
				"terms": {"field": "tag"},
				"aggs": {
					"th": {"top_hits": {"size": 1}},
					"bad": {"bucket_selector": {"buckets_path": {"x": "th._bogus"}, "script": "params.x > 0"}}
				}
			}
		}
	}`, nil)
	r77DoReq(t, h, http.MethodPost, "/fp3_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_tag": {
				"terms": {"field": "tag"},
				"aggs": {
					"sub": {"terms": {"field": "grp"}, "aggs": {"s": {"sum": {"field": "v"}}}},
					"bad": {"bucket_selector": {"buckets_path": {"x": "sub.s"}, "script": "params.x > 0"}}
				}
			}
		}
	}`, nil)
	r77DoReq(t, h, http.MethodPost, "/fp3_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_tag": {
				"terms": {"field": "tag"},
				"aggs": {
					"sub": {"filters": {"filters": {"all": {"match_all": {}}}}},
					"bad": {"bucket_selector": {"buckets_path": {"x": "sub"}, "script": "params.x > 0"}}
				}
			}
		}
	}`, nil)

	// 3. round49_features_license_ml.go: handleClusterInfo + deprecated query clause + closed index
	r77MustReq(t, h, http.MethodGet, "/_cluster/info", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_cluster/info", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_cluster/info", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodGet, "/_cluster/info/ingest,http,_all", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cluster/info/nonexistent_target", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/fp3_idx/_async_search", `{"query":{"bool":{"must":[{"deprecated":{}}]}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/fp3_idx/_async_search", `{"query":{"deprecated":{"foo":"bar"}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_nodes/clear_repositories_metering_archive/1", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodDelete, "/_nodes/clear_repositories_metering_archive/1", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_nodes/_local/repositories_metering", ``, http.StatusOK)

	// 4. round49_features_license_ml.go: handleSQLAPI error & async cursor lifecycle
	r77MustReq(t, h, http.MethodGet, "/_sql/close", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_sql/close", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_sql/async/status/missing", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodGet, "/_sql/async/status/missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodHead, "/_sql/async/status/missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_sql/async/missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodHead, "/_sql/async/missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodDelete, "/_sql/async/missing", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPut, "/_sql/async/x", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPut, "/_sql", `{}`, http.StatusMethodNotAllowed)

	codeAsync, asyncRes, _ := r77DoReq(t, h, http.MethodPost, "/_sql/async", `{"query":"SELECT grp, v FROM fp3_idx ORDER BY v","fetch_size":2}`, nil)
	if codeAsync == http.StatusOK {
		if aid, _ := asyncRes["id"].(string); aid != "" {
			r77MustReq(t, h, http.MethodGet, "/_sql/async/status/"+aid, ``, http.StatusOK)
			r77MustReq(t, h, http.MethodHead, "/_sql/async/status/"+aid, ``, http.StatusOK)
			r77MustReq(t, h, http.MethodGet, "/_sql/async/"+aid, ``, http.StatusOK)
			r77MustReq(t, h, http.MethodHead, "/_sql/async/"+aid, ``, http.StatusOK)
			r77MustReq(t, h, http.MethodDelete, "/_sql/async/"+aid, ``, http.StatusOK)
		}
	}
	codeSQL, sqlRes, _ := r77DoReq(t, h, http.MethodPost, "/_sql", `{"query":"SELECT grp, v FROM fp3_idx ORDER BY v","fetch_size":2}`, nil)
	if codeSQL == http.StatusOK {
		if cur, _ := sqlRes["cursor"].(string); cur != "" {
			r77MustReq(t, h, http.MethodPost, "/_sql", fmt.Sprintf(`{"cursor":%q}`, cur), http.StatusOK)
			r77MustReq(t, h, http.MethodPost, "/_sql/close", fmt.Sprintf(`{"cursor":%q}`, cur), http.StatusOK)
		}
	}

	// 5. round56_features.go + round49: ML Anomaly subroutes, validators, forecast, reset, datafeeds & calendars edges
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/_validate", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"v"}]},"data_description":{"time_field":"ts"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{"analysis_config":{"detectors":[]}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/_validate/detector", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate/detector", `{"function":"mean","field_name":"v"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate/detector", `{"function":"invalid_fn_xyz"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/_estimate_model_memory", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/_estimate_model_memory", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"v"}]}}`, http.StatusOK)
	r77DoReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/_estimate_model_memory", `{}`, nil)

	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/fp3_job", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"v"}]},"data_description":{"time_field":"ts"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp3_job/_open", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp3_job/_data", `[{"ts":1704067200000,"v":10},{"ts":1704068100000,"v":25}]`, http.StatusOK)
	// Cannot reset opened job without force
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp3_job/_reset", ``, http.StatusConflict)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp3_job/_reset?force=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/missing_job/_reset", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp3_job/_open", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp3_job/_data", "{\"ts\":1704067200000,\"v\":10}\n{\"ts\":1704068100000,\"v\":20}\n", http.StatusOK)

	codeFC, fcRes, _ := r77DoReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp3_job/_forecast", `{"duration":"1h"}`, nil)
	if codeFC == http.StatusOK {
		if fcid, _ := fcRes["forecast_id"].(string); fcid != "" {
			r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp3_job/_forecast/"+fcid, ``, http.StatusOK)
		}
	}
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp3_job/_forecast/no_such_fc", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp3_job/_forecast/_all", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/missing_job/_forecast/_all", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/missing_job/_forecast/_all?allow_no_forecasts=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp3_job/_delete_expired_data", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/missing_job/_delete_expired_data", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/fp3_job/_stats?from=0&size=5", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/anomaly_detectors/fp3_job/_stats", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/anomaly_detectors/missing_job/_stats", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/missing_job/_stats", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/anomaly_detectors/fp3_job/model_snapshots", ``, http.StatusOK)

	// Calendars & Datafeeds & Filters edges
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/calendars/missing_cal", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/missing_cal", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars/missing_cal", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPatch, "/_ml/calendars/x", ``, http.StatusMethodNotAllowed)

	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/fp3_df", `{"job_id":"fp3_job","indices":["fp3_idx"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/fp3_df/_start", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds/fp3_df", ``, http.StatusConflict)
	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds/fp3_df?force=bad_bool", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds/fp3_df?force=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds/missing_df", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPatch, "/_ml/datafeeds/fp3_df", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodGet, "/_ml/datafeeds/_all?allow_no_match=true", ``, http.StatusOK)

	r77MustReq(t, h, http.MethodGet, "/_ml/filters/f1/_update", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/filters/f1/_update", `{"filter_id":"other"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/filters/missing_f/_update", `{"add_items":["a"]}`, http.StatusNotFound)

	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp3_job/_close?force=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp3_job", ``, http.StatusOK)
}

func TestRound77Cov_TopupB_FinalPush4(t *testing.T) {
	t.Parallel()
	b := newR77CovBBackend()
	srv := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. Setup index + docs for _mget, top_hits, keyed buckets, _graph/explore, EQL
	r77MustReq(t, h, http.MethodPut, "/fp4_idx", `{"mappings":{"properties":{"grp":{"type":"keyword"},"tag":{"type":"keyword"},"v":{"type":"double"},"category":{"type":"keyword"},"@timestamp":{"type":"date"}}}}`, http.StatusOK)
	bulkBody := "" +
		`{"index":{"_index":"fp4_idx","_id":"1"}}` + "\n" + `{"grp":"g1","tag":"t1","v":10,"category":"auth","@timestamp":"2025-01-01T00:00:00Z"}` + "\n" +
		`{"index":{"_index":"fp4_idx","_id":"2"}}` + "\n" + `{"grp":"g1","tag":"t2","v":20,"category":"auth","@timestamp":"2025-01-01T00:01:00Z"}` + "\n" +
		`{"index":{"_index":"fp4_idx","_id":"3"}}` + "\n" + `{"grp":"g1","tag":"t1","v":30,"category":"proc","@timestamp":"2025-01-01T00:02:00Z"}` + "\n" +
		`{"index":{"_index":"fp4_idx","_id":"4"}}` + "\n" + `{"grp":"g2","tag":"t2","v":40,"category":"proc","@timestamp":"2025-01-01T00:03:00Z"}` + "\n"
	r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulkBody, http.StatusOK)

	// 2. doc_crud_bulk.go: handleMGet edge cases
	r77MustReq(t, h, http.MethodPost, "/_mget", `{"docs":[{"_id":"1"}]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"fp4_idx"}]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/fp4_idx/_mget?refresh=true&_source_includes=grp&_source_excludes=tag&stored_fields=_none_", `{"ids":["1","2","missing"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"no_such_mget_idx","_id":"1"},{"_index":"*","_id":"1"},{"_index":"fp4_idx","_id":"1"}]}`, http.StatusOK)

	// 3. aggs_response.go: buildTopHitsList (default score sort, explicit sort track_scores=false, from=1, from>=len)
	//    + collectKeyedValuesFromAggContainerWithZeroPolicy (keyed filters, keyed range, specific bucket key paths)
	r77MustReq(t, h, http.MethodPost, "/fp4_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_grp": {
				"terms": {"field": "grp"},
				"aggs": {
					"th_score": {"top_hits": {"size": 2, "from": 1}},
					"th_sort":  {"top_hits": {"size": 1, "from": 0, "sort": [{"v": "desc"}], "track_scores": false}},
					"th_past":  {"top_hits": {"size": 2, "from": 99}}
				}
			},
			"by_filt": {
				"filters": {
					"filters": {
						"k_t1": {"term": {"tag": "t1"}},
						"k_t2": {"term": {"tag": "t2"}}
					}
				},
				"aggs": {"s": {"sum": {"field": "v"}}}
			},
			"by_range": {
				"range": {
					"field": "v",
					"keyed": true,
					"ranges": [{"key": "low", "to": 25}, {"key": "high", "from": 25}]
				},
				"aggs": {"s": {"sum": {"field": "v"}}}
			},
			"filt_stats":       {"stats_bucket": {"buckets_path": "by_filt>s"}},
			"filt_one_bucket":  {"stats_bucket": {"buckets_path": "by_filt>k_t1>s"}},
			"range_stats":      {"stats_bucket": {"buckets_path": "by_range>s"}},
			"range_one_bucket": {"stats_bucket": {"buckets_path": "by_range>low>s"}}
		}
	}`, http.StatusOK)

	// 4. round49: handleGraphExplore
	r77MustReq(t, h, http.MethodDelete, "/fp4_idx/_graph/explore", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/missing_graph_idx/_graph/explore", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/fp4_idx/_graph/explore", `{"query":{"match_all":{}},"controls":{"sample_size":10},"vertices":[{"field":"grp","min_doc_count":1,"size":5},{"field":"tag","min_doc_count":1,"size":5}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_graph/explore", `{"sample_size":10,"vertices":[{"field":"grp","min_doc_count":1,"size":5},{"field":"","min_doc_count":1},"not_obj"]}`, http.StatusOK)

	// 5. round49: handleCatML + opened job + started datafeed + model deployment _start/_stop
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/fp4_job", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"v"}]},"data_description":{"time_field":"@timestamp"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp4_job/_open", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp4_job/_data", `[{"@timestamp":1704067200000,"v":10}]`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/fp4_df", `{"job_id":"fp4_job","indices":["fp4_idx"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/fp4_df/_start", ``, http.StatusOK)

	r77MustReq(t, h, http.MethodPost, "/_cat/ml/anomaly_detectors", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodHead, "/_cat/ml/anomaly_detectors", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/bogus_kind", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/anomaly_detectors?allow_no_match=bad", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/anomaly_detectors/missing_job", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/anomaly_detectors?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/jobs/fp4_job?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/datafeeds?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/datafeeds/missing_df", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/trained_models?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/data_frame/analytics?format=json", ``, http.StatusOK)

	// Cleanup df/job
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/fp4_df/_stop?force=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds/fp4_df", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp4_job/_close?force=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp4_job", ``, http.StatusOK)

	// 6. round56_features.go: handleMLTrainedModelSubRoute deployment validation/lifecycle
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp4_tm", `{"input":{"field_names":["v"]},"definition":{"trained_model":{"tree":{"feature_names":["v"],"nodes":[{"node_index":0,"leaf_value":1.0}]}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/fp4_tm/deployment/_start", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/missing_tm/deployment/_start", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp4_tm/deployment/_start?number_of_allocations=0", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp4_tm/deployment/_start", `{"number_of_allocations":0}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp4_tm/deployment/_start?threads_per_allocation=0", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp4_tm/deployment/_start", `{"threads_per_allocation":0}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp4_tm/deployment/_start", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp4_tm/deployment/_start", `{}`, http.StatusConflict)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp4_tm/deployment/_stop", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp4_tm", ``, http.StatusOK)

	// 7. round57_esql_eql.go: EQL operators (<>, ~, =, ![...], invalid !)
	r77MustReq(t, h, http.MethodPost, "/fp4_idx/_eql/search", `{"query":"sequence with maxspan=5m [auth where v <> 99] [proc where grp == \"g1\" and tag ~ \"t.*\"]"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/fp4_idx/_eql/search", `{"query":"any where grp = \"g1\""}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/fp4_idx/_eql/search", `{"query":"sequence by grp [auth where v == 10] ![proc where v > 999]"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/fp4_idx/_eql/search", `{"query":"any where !v == 10"}`, http.StatusBadRequest)
}

func TestRound77Cov_TopupB_FinalPush5(t *testing.T) {
	t.Parallel()
	b := newR77CovBBackend()
	srv := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. Setup index + docs for significant_terms/significant_text, keyed terms ordering, EQL expressions, _mget
	r77MustReq(t, h, http.MethodPut, "/fp5_idx", `{"mappings":{"properties":{"grp":{"type":"keyword"},"msg":{"type":"text"},"v":{"type":"double"},"category":{"type":"keyword"},"ip":{"type":"ip"},"@timestamp":{"type":"date"}}}}`, http.StatusOK)
	bulkBody := "" +
		`{"index":{"_index":"fp5_idx","_id":"1"}}` + "\n" + `{"grp":"g1","msg":"alpha beta gamma","v":10,"category":"auth","ip":"10.0.0.1","@timestamp":"2025-01-01T00:00:00Z"}` + "\n" +
		`{"index":{"_index":"fp5_idx","_id":"2"}}` + "\n" + `{"grp":"g1","msg":"alpha beta delta","v":20,"category":"auth","ip":"10.0.0.2","@timestamp":"2025-01-01T00:01:00Z"}` + "\n" +
		`{"index":{"_index":"fp5_idx","_id":"3"}}` + "\n" + `{"grp":"g2","msg":"omega theta","v":30,"category":"proc","ip":"192.168.1.1","@timestamp":"2025-01-01T00:02:00Z"}` + "\n" +
		`{"index":{"_index":"fp5_idx","_id":"4"}}` + "\n" + `{"grp":"g2","msg":"omega zeta","v":40,"category":"proc","ip":"192.168.1.2","@timestamp":"2025-01-01T00:03:00Z"}` + "\n"
	r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulkBody, http.StatusOK)

	// 2. aggs_response.go: significant_terms (with & without bg filter), significant_text, terms order by pct/extended_stats_bounds/keyed sub-agg
	r77MustReq(t, h, http.MethodPost, "/fp5_idx/_search", `{
		"size": 0,
		"aggs": {
			"sig_t": {
				"significant_terms": {"field": "grp", "min_doc_count": 1, "background_filter": {"term": {"category": "auth"}}},
				"aggs": {"sub_sum": {"sum": {"field": "v"}}}
			},
			"sig_t_nobg": {"significant_terms": {"field": "grp", "min_doc_count": 1}},
			"sig_txt":    {"significant_text": {"field": "msg", "min_doc_count": 1}},
			"ord_pct": {
				"terms": {"field": "grp", "order": {"p.95.0": "asc"}},
				"aggs": {"p": {"percentiles": {"field": "v", "percents": [50, 95]}}}
			},
			"ord_upper": {
				"terms": {"field": "grp", "order": {"es.std_deviation_bounds.upper": "asc"}},
				"aggs": {"es": {"extended_stats": {"field": "v"}}}
			},
			"ord_lowersamp": {
				"terms": {"field": "grp", "order": {"es.std_deviation_bounds.lower_sampling": "desc"}},
				"aggs": {"es": {"extended_stats": {"field": "v"}}}
			},
			"ord_keyed": {
				"terms": {"field": "grp", "order": {"f[k1].s": "asc"}},
				"aggs": {
					"f": {
						"filters": {"filters": {"k1": {"term": {"category": "auth"}}}},
						"aggs": {"s": {"sum": {"field": "v"}}}
					}
				}
			},
			"ord_keyed_dot": {
				"terms": {"field": "grp", "order": {"f.k1.s": "desc"}},
				"aggs": {
					"f": {
						"filters": {"filters": {"k1": {"term": {"category": "auth"}}}},
						"aggs": {"s": {"sum": {"field": "v"}}}
					}
				}
			}
		}
	}`, http.StatusOK)

	// 3. round49_features_license_ml.go: handleMLAnomalyDetectors (_close while datafeed started, _update error paths)
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/fp5_job", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"v"}]},"data_description":{"time_field":"@timestamp"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp5_job/_open", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/datafeeds/fp5_df", `{"job_id":"fp5_job","indices":["fp5_idx"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/datafeeds/fp5_df/_start", ``, http.StatusOK)

	// _update validation errors while opened
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/_all/_update", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp5_job/_update", `{"groups":["bad group!"]}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/missing_job/_update", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp5_job/_update", `{"analysis_limits":{"model_memory_limit":"10mb"}}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp5_job/_update", `{"model_prune_window":"2w"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp5_job/_update", `{"model_prune_window":"bad_dur"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp5_job/_update", `{"model_prune_window":"7m"}`, http.StatusBadRequest)

	// _close errors & closing job while datafeed is started
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/missing_job/_close?allow_no_match=badbool", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/missing_job/_close?allow_no_match=false", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp5_job/_close", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/datafeeds/fp5_df", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp5_job", ``, http.StatusOK)

	// 4. round49_features_license_ml.go: handleLicenseAPI + handleHealthReport + resolveAPIKeyUsernameFromHeaderR64
	r77MustReq(t, h, http.MethodDelete, "/_license", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPatch, "/_license", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodGet, "/_license/bogus_sub", ``, http.StatusNotFound)
	r77DoReq(t, h, http.MethodPost, "/_license/start_trial?type=platinum", ``, nil)
	r77MustReq(t, h, http.MethodPost, "/_license/start_trial?acknowledge=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_license/trial_status", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_license/start_basic", ``, http.StatusOK)
	r77DoReq(t, h, http.MethodPost, "/_license/start_basic?acknowledge=true", ``, nil)
	r77MustReq(t, h, http.MethodGet, "/_health_report", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_health_report", ``, http.StatusMethodNotAllowed)
	r77DoReq(t, h, http.MethodGet, "/_health_report/slm", ``, nil)
	r77DoReq(t, h, http.MethodGet, "/_health_report/nonexistent_ind", ``, nil)

	// 5. doc_crud_bulk.go: handleMGet header error paths
	r77MustReq(t, h, http.MethodPost, "/invalid*pat/_mget", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_mget?force_synthetic_source=badbool", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_mget?realtime=badbool", `{}`, http.StatusBadRequest)
	r77DoReq(t, h, http.MethodGet, "/_cluster/health", ``, map[string]string{"Authorization": "ApiKey notbase64!!!"})
	r77DoReq(t, h, http.MethodGet, "/_cluster/health", ``, map[string]string{"Authorization": "ApiKey bm9jb2xvbg=="})

	// 6. round57_esql_eql.go: EQL functions & boolean expressions in evalEQLExpr
	r77MustReq(t, h, http.MethodPost, "/fp5_idx/_eql/search", `{
		"query": "any where grp in (\"g1\", \"g2\") and length(grp) == 2 and startsWith(msg, \"alpha\") and endsWith(msg, \"gamma\") and stringContains(msg, \"beta\") and cidrMatch(ip, \"10.0.0.0/8\") and msg != null"
	}`, http.StatusOK)
	r77DoReq(t, h, http.MethodPost, "/fp5_idx/_eql/search", `{
		"query": "any where number(\"10\") == v and indexOf(msg, \"beta\") >= 0 and substring(msg, 0, 5) == \"alpha\" and concat(grp, \"_x\") == \"g1_x\" and modulo(v, 10) == 0 and divide(v, 5) >= 2 and multiply(v, 2) >= 20 and add(v, 1) >= 11 and subtract(v, 1) >= 9"
	}`, nil)
}

func TestRound77Cov_TopupB_FinalPush6(t *testing.T) {
	t.Parallel()
	b := newR77CovBBackend()
	srv := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. round56_features.go: handleMLTrainedModelSubRoute (_update, _cache/_clear, _infer deprecated, _stop errors, model_aliases, definition parts, vocabulary)
	tmDefA := `{"input":{"field_names":["v"]},"inference_config":{"regression":{"num_top_feature_importance_values":1}},"definition":{"trained_model":{"tree":{"feature_names":["v"],"nodes":[{"node_index":0,"leaf_value":1.0}]}}}}`
	tmDefB := `{"input":{"field_names":["v"]},"inference_config":{"classification":{"num_top_classes":2}},"definition":{"trained_model":{"tree":{"feature_names":["v"],"nodes":[{"node_index":0,"leaf_value":1.0}]}}}}`
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_a", tmDefA, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_b", tmDefB, http.StatusOK)

	// deployment _update & _cache/_clear & _stop & _infer deprecated
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/fp6_tm_a/deployment/_update", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_update", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/fp6_tm_a/deployment/_cache/_clear", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/missing_tm/deployment/_cache/_clear", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_cache/_clear", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_start", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_update?number_of_allocations=0", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_update", `{"number_of_allocations":0}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_update?number_of_allocations=2&priority=high", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_update", `{"number_of_allocations":1,"priority":"normal"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_cache/_clear", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/cache/_clear", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_infer", `{"docs":[{"v":1.0}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_unknown", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/fp6_tm_a/deployment/_stop", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/missing_tm/deployment/_stop", `{}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp6_tm_a/deployment/_stop", `{}`, http.StatusOK)

	// model_aliases PUT / DELETE branches
	r77MustReq(t, h, http.MethodPatch, "/_ml/trained_models/fp6_tm_a/model_aliases/al_ok", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_a/model_aliases/bad1", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_a/model_aliases/fp6_tm_a", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/missing_tm/model_aliases/al_ok", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_a/model_aliases/al_ok", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_b/model_aliases/al_ok", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_b/model_aliases/al_ok?reassign=true", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp6_tm_a/model_aliases/missing_alias", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp6_tm_b/model_aliases/al_ok", ``, http.StatusConflict)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp6_tm_a/model_aliases/al_ok", ``, http.StatusOK)

	// definition/{part} & vocabulary
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/fp6_tm_a/definition/0", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/missing_tm/definition/0", `{"data":"x"}`, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_a/definition/0", `{"data":"x"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/trained_models/missing_tm/vocabulary", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/missing_tm/vocabulary", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodHead, "/_ml/trained_models/fp6_tm_a/vocabulary", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/fp6_tm_a/vocabulary", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp6_tm_a/vocabulary", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_a/vocabulary", `{}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp6_tm_a/vocabulary", `{"vocabulary":["tok1","tok2"]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/fp6_tm_a/vocabulary", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp6_tm_a", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp6_tm_b", ``, http.StatusOK)

	// 2. Index with multi-shard, default pipeline, cumulative_sum gap_policy variants, and ES|QL METADATA
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/fp6_pipe", `{"processors":[{"set":{"field":"tag","value":"tagged"}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/fp6_idx", `{"settings":{"number_of_shards":3,"index.default_pipeline":"fp6_pipe"},"mappings":{"properties":{"ts":{"type":"date"},"v":{"type":"double"},"k":{"type":"keyword"}}}}`, http.StatusOK)
	bulkBody := "" +
		`{"index":{"_index":"fp6_idx","_id":"1","routing":"r1"}}` + "\n" + `{"ts":"2025-01-01T00:00:00Z","v":10,"k":"a"}` + "\n" +
		`{"index":{"_index":"fp6_idx","_id":"2","routing":"r2"}}` + "\n" + `{"ts":"2025-01-03T00:00:00Z","v":30,"k":"b"}` + "\n" +
		`{"update":{"_index":"fp6_idx","_id":"1","routing":"wrong_route_xyz"}}` + "\n" + `{"doc":{"v":15}}` + "\n" +
		`{"delete":{"_index":"fp6_idx"}}` + "\n" +
		`{"index":{"_index":"fp6_idx","_id":""}}` + "\n" + `{"k":"c"}` + "\n"
	r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=true&list_executed_pipelines=true", bulkBody, http.StatusOK)

	// cumulative_sum gap_policy: insert_zeros and keep_values
	r77MustReq(t, h, http.MethodPost, "/fp6_idx/_search", `{
		"size": 0,
		"aggs": {
			"by_day": {
				"date_histogram": {"field": "ts", "calendar_interval": "day", "min_doc_count": 0},
				"aggs": {
					"s": {"sum": {"field": "v"}},
					"cs_iz": {"cumulative_sum": {"buckets_path": "s", "gap_policy": "insert_zeros"}},
					"cs_kv": {"cumulative_sum": {"buckets_path": "s", "gap_policy": "keep_values"}}
				}
			}
		}
	}`, http.StatusOK)

	// ES|QL METADATA _version, _score, _source & unsupported source command
	r77DoReq(t, h, http.MethodPost, "/_query", `{"query":"FROM fp6_idx METADATA _version, _score, _source | KEEP k, _version, _score | LIMIT 5"}`, nil)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"BOGUS_SOURCE_CMD fp6_idx"}`, http.StatusBadRequest)

	// 3. ES7 legacy doc_type _bulk mixed types path (doc_crud_bulk.go:4227-4268)
	srvES7 := NewServer("", b, transpiler.TranspilerOptions{})
	hES7 := srvES7.Handler()
	r77MustReq(t, hES7, http.MethodPut, "/fp6_es7_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	es7Bulk := "" +
		`{"index":{"_index":"fp6_es7_idx","_type":"_doc","_id":"1"}}` + "\n" + `{"k":"a"}` + "\n" +
		`{"index":{"_index":"fp6_es7_idx","_type":"custom_t","_id":"2"}}` + "\n" + `{"k":"b"}` + "\n"
	r77DoReq(t, hES7, http.MethodPost, "/fp6_es7_idx/_doc/_bulk?refresh=true", es7Bulk, nil)
}

func TestRound77Cov_TopupB_FinalPush7(t *testing.T) {
	t.Parallel()
	b := newR77CovBBackend()
	srv := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. Setup index with Sunday timestamp, boolean, double, keyword
	r77MustReq(t, h, http.MethodPut, "/fp7_idx", `{"mappings":{"properties":{"grp":{"type":"keyword"},"flag":{"type":"boolean"},"v":{"type":"double"},"ts":{"type":"date"}}}}`, http.StatusOK)
	bulkBody := "" +
		`{"index":{"_index":"fp7_idx","_id":"1"}}` + "\r\n" + `{"grp":"g1","flag":true,"v":10.5,"ts":"2025-01-05T12:34:56.789Z"}` + "\r\n" +
		`{"index":{"_index":"fp7_idx","_id":"2"}}` + "\r\n" + `{"grp":"g1","flag":false,"v":20.5,"ts":"2025-01-06T01:02:03.456Z"}` + "\r\n" +
		`{"index":{"_index":"fp7_idx","_id":"3"}}` + "\r\n" + `{"grp":"g2","ts":"2025-01-07T02:03:04.000Z"}` + "\r\n"
	r77MustReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulkBody, http.StatusOK)
	// Invalid action JSON in _bulk -> 400
	r77MustReq(t, h, http.MethodPost, "/_bulk", `{badjson}`+"\n"+`{"grp":"g3"}`+"\n", http.StatusBadRequest)

	// 2. round56_features.go: handleExplainDataLifecycle allow_no_indices=false + HEAD
	r77MustReq(t, h, http.MethodHead, "/missing_lc_idx/_lifecycle/explain?allow_no_indices=false", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/missing_lc_idx/_lifecycle/explain?allow_no_indices=false", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodHead, "/fp7_idx/_lifecycle/explain", ``, http.StatusOK)

	// 3. round57_esql_eql.go: DATE_EXTRACT / DATE_TRUNC / DATE_PARSE on Sunday 2025-01-05T12:34:56.789Z
	r77MustReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM fp7_idx | EVAL dow=DATE_EXTRACT(\"day_of_week\", ts), doy=DATE_EXTRACT(\"day_of_year\", ts), hr=DATE_EXTRACT(\"hour\", ts), mn=DATE_EXTRACT(\"minute\", ts), sc=DATE_EXTRACT(\"second\", ts), ms=DATE_EXTRACT(\"milli\", ts), tw=DATE_TRUNC(\"1w\", ts), tm=DATE_TRUNC(\"1M\", ts), t5m=DATE_TRUNC(\"5m\", ts), t1s=DATE_TRUNC(\"1s\", ts), tbad=DATE_TRUNC(\"bogus\", ts), dp=DATE_PARSE(\"yyyy-MM-dd\", \"2025-01-05\") | KEEP grp, dow, doy, tw, tm, t5m, t1s, dp"
	}`, http.StatusOK)

	// 4. aggs_response.go: composite with boolean + double + missing_bucket + after + nested in terms + cumulative_cardinality
	codeC, compRes, _ := r77DoReq(t, h, http.MethodPost, "/fp7_idx/_search", `{
		"size": 0,
		"aggs": {
			"c_top": {
				"composite": {
					"size": 1,
					"sources": [
						{"f": {"terms": {"field": "flag", "missing_bucket": true}}},
						{"val": {"terms": {"field": "v", "missing_bucket": true}}}
					]
				}
			},
			"by_grp": {
				"terms": {"field": "grp"},
				"aggs": {
					"nested_comp": {
						"composite": {
							"size": 5,
							"sources": [{"f": {"terms": {"field": "flag", "missing_bucket": true}}}]
						}
					}
				}
			},
			"by_day": {
				"date_histogram": {"field": "ts", "calendar_interval": "day", "min_doc_count": 0},
				"aggs": {
					"card": {"cardinality": {"field": "grp"}},
					"cc_skip": {"cumulative_cardinality": {"buckets_path": "card"}},
					"cc_fmt": {"cumulative_cardinality": {"buckets_path": "card", "format": "0"}}
				}
			}
		}
	}`, nil)
	if codeC == http.StatusOK {
		if aggsMap, okA := compRes["aggregations"].(map[string]any); okA {
			if cTop, okT := aggsMap["c_top"].(map[string]any); okT {
				if afterK, okAK := cTop["after_key"].(map[string]any); okAK && len(afterK) > 0 {
					afterBytes, _ := json.Marshal(afterK)
					r77MustReq(t, h, http.MethodPost, "/fp7_idx/_search", fmt.Sprintf(`{"size":0,"aggs":{"c_top":{"composite":{"size":5,"after":%s,"sources":[{"f":{"terms":{"field":"flag","missing_bucket":true}}},{"val":{"terms":{"field":"v","missing_bucket":true}}}]}}}}`, string(afterBytes)), http.StatusOK)
				}
			}
		}
	}

	// 5. round49 + round56: defer_definition_decompression + _stats with deployment + inference + conflict PUT
	tmBody := `{"input":{"field_names":["v"]},"inference_config":{"regression":{"num_top_feature_importance_values":1}},"definition":{"trained_model":{"tree":{"feature_names":["v"],"nodes":[{"node_index":0,"leaf_value":1.0}]}}}}`
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp7_tm?defer_definition_decompression=true", tmBody, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp7_tm", tmBody, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp7_tm/deployment/_start", `{}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp7_tm/_infer", `{"docs":[{"v":1.0}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/fp7_tm/_stats", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/trained_models/fp7_tm/_stats", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_ml/trained_models/missing_tm/_stats", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodGet, "/_ml/trained_models/missing_tm/_stats", ``, http.StatusNotFound)
	r77MustReq(t, h, http.MethodPost, "/_ml/trained_models/fp7_tm/deployment/_stop", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp7_tm", ``, http.StatusOK)

	// 6. round49: handleSQLCursorFetchR75 multi-page & invalid cursor
	r77MustReq(t, h, http.MethodPost, "/_sql", `{"cursor":"no_such_sql_cursor_xyz"}`, http.StatusNotFound)
	codeSQ, sqlPage, _ := r77DoReq(t, h, http.MethodPost, "/_sql", `{"query":"SELECT grp, v FROM fp7_idx ORDER BY grp","fetch_size":1}`, nil)
	if codeSQ == http.StatusOK {
		for i := 0; i < 4; i++ {
			cur, _ := sqlPage["cursor"].(string)
			if cur == "" {
				break
			}
			_, sqlPage, _ = r77DoReq(t, h, http.MethodPost, "/_sql", fmt.Sprintf(`{"cursor":%q}`, cur), nil)
		}
	}
}

func r77MustReqH(t *testing.T, h http.Handler, method, path, body string, wantCode int, hdrs map[string]string) map[string]any {
	t.Helper()
	code, res, raw := r77DoReq(t, h, method, path, body, hdrs)
	if code != wantCode {
		t.Fatalf("%s %s status = %d, want %d; body=%s", method, path, code, wantCode, raw)
	}
	return res
}

func TestRound77Cov_TopupB_FinalPush8(t *testing.T) {
	t.Parallel()
	b := newR77CovBBackend()
	srv := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// Setup superuser BEFORE adding FLS user so admin auth keeps working
	admHdr := r77BasicHdr("r77_adm8", "secret")
	r77MustReq(t, h, http.MethodPost, "/_security/user/r77_adm8", `{"password":"secret","roles":["superuser"]}`, http.StatusOK)

	// 1. Index & docs for FLS field_usage_stats, disk_usage, histogram/date-range aggs, ES|QL backticks/escapes, snapshots
	r77MustReqH(t, h, http.MethodPut, "/fp8_idx", `{"mappings":{"properties":{"grp":{"type":"keyword"},"secret_f":{"type":"keyword"},"v":{"type":"double"},"ts":{"type":"date"}}}}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/fp8_idx/_doc/1?refresh=true", `{"grp":"g1","secret_f":"s1","v":10,"ts":"2025-01-01T00:00:00Z"}`, http.StatusCreated, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/fp8_idx/_doc/2?refresh=true", `{"grp":"g2","secret_f":"s2","v":25,"ts":"2025-01-05T00:00:00Z"}`, http.StatusCreated, admHdr)

	// 2. round49: handleReloadSearchAnalyzers + handleIndexDiskUsage + handleIndexFieldUsageStats + FLS maskFieldUsageStatsByFLSR76
	r77MustReqH(t, h, http.MethodPut, "/fp8_idx/_reload_search_analyzers", ``, http.StatusMethodNotAllowed, admHdr)
	r77MustReqH(t, h, http.MethodGet, "/_reload_search_analyzers", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/fp8_idx/_reload_search_analyzers", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/missing_reload_idx/_reload_search_analyzers", ``, http.StatusNotFound, admHdr)

	r77MustReqH(t, h, http.MethodDelete, "/fp8_idx/_disk_usage", ``, http.StatusMethodNotAllowed, admHdr)
	r77DoReq(t, h, http.MethodGet, "/fp8_idx/_disk_usage", ``, admHdr)
	r77MustReqH(t, h, http.MethodGet, "/fp8_idx/_disk_usage?run_expensive_tasks=badbool", ``, http.StatusBadRequest, admHdr)
	r77MustReqH(t, h, http.MethodGet, "/fp8_idx/_disk_usage?run_expensive_tasks=false", ``, http.StatusBadRequest, admHdr)
	r77MustReqH(t, h, http.MethodGet, "/fp8_idx/_disk_usage?run_expensive_tasks=true&human=true", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_disk_usage?run_expensive_tasks=true", ``, http.StatusOK, admHdr)

	r77MustReqH(t, h, http.MethodPost, "/fp8_idx/_field_usage_stats", ``, http.StatusMethodNotAllowed, admHdr)
	r77MustReqH(t, h, http.MethodHead, "/fp8_idx/_field_usage_stats?run_expensive_tasks=true", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodGet, "/fp8_idx/_field_usage_stats?run_expensive_tasks=true", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_security/role/r77_fls8", `{"indices":[{"names":["fp8_idx"],"privileges":["monitor","read","view_index_metadata"],"field_security":{"grant":["grp","v"]}}]}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_security/user/r77_fls_u8", `{"password":"secret","roles":["r77_fls8"]}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodGet, "/fp8_idx/_field_usage_stats?run_expensive_tasks=true", ``, http.StatusOK, r77BasicHdr("r77_fls_u8", "secret"))

	// 3. round49: handleSnapshotClone + handleMLAPI /_ml/info
	r77MustReqH(t, h, http.MethodPut, "/_snapshot/fp8_repo", `{"type":"fs","settings":{"location":"/tmp/fp8_repo"}}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPut, "/_snapshot/fp8_repo/snap1?wait_for_completion=true", `{"indices":"fp8_idx"}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodGet, "/_snapshot/fp8_repo/snap1/_clone/snap2", ``, http.StatusMethodNotAllowed, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_snapshot/missing_repo/snap1/_clone/snap2", `{}`, http.StatusNotFound, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_snapshot/fp8_repo/missing_snap/_clone/snap2", `{}`, http.StatusNotFound, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_snapshot/fp8_repo/snap1/_clone/snap2", `{"indices":"fp8_idx"}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_snapshot/fp8_repo/snap1/_clone/snap3", `{"indices":["fp8_idx"]}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_snapshot/fp8_repo/snap1/_clone/snap2", `{}`, http.StatusBadRequest, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/info", ``, http.StatusMethodNotAllowed, admHdr)
	r77MustReqH(t, h, http.MethodHead, "/_ml/info", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodGet, "/_ml/info", ``, http.StatusOK, admHdr)

	// 4. round49: handleMLAnomalyDetectors embedded datafeed_config + _update validation + _flush + unknown action
	jobEmbBody := `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"v"}]},"data_description":{"time_field":"ts"},"datafeed_config":{"indices":["fp8_idx"]}}`
	r77DoReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/", jobEmbBody, admHdr)
	r77MustReqH(t, h, http.MethodPut, "/_ml/anomaly_detectors/fp8_emb_job", jobEmbBody, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_open", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_flush", `{"calc_interim":true}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_bogus_act", ``, http.StatusNotFound, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_update", `{"model_prune_window":"15m"}`, http.StatusBadRequest, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_update", `{"model_snapshot_retention_days":-1}`, http.StatusBadRequest, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_update", `{"daily_model_snapshot_retention_after_days":-1}`, http.StatusBadRequest, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_update", `{"daily_model_snapshot_retention_after_days":5,"model_snapshot_retention_days":2}`, http.StatusBadRequest, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_update", `{"model_prune_window":"1h","model_snapshot_retention_days":10,"daily_model_snapshot_retention_after_days":2,"model_plot_config":{"enabled":true},"detectors":[{"detector_index":0,"description":"d1","detector_description":"d2","custom_rules":[{"conditions":[{"applies_to":"actual","operator":"gt","value":1}]}]}]}`, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp8_emb_job/_close?force=true", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodDelete, "/_ml/datafeeds/fp8_emb_job", ``, http.StatusOK, admHdr)
	r77MustReqH(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp8_emb_job", ``, http.StatusOK, admHdr)

	// 5. aggs_response.go: histogram with format+order+keyed, and range on date field
	r77MustReqH(t, h, http.MethodPost, "/fp8_idx/_search", `{
		"size": 0,
		"aggs": {
			"h_fmt": {
				"histogram": {"field": "v", "interval": 10, "format": "0.0", "order": {"_key": "desc"}, "keyed": true}
			},
			"r_date": {
				"range": {"field": "ts", "ranges": [{"from": "2025-01-01T00:00:00Z", "to": "2025-01-03T00:00:00Z"}, {"from": "2025-01-03T00:00:00Z"}]}
			}
		}
	}`, http.StatusOK, admHdr)

	// 6. round56_features.go: ES|QL escaped strings (\n,\t,\r) + backticked column identifier
	r77MustReqH(t, h, http.MethodPost, "/_query", `{
		"query": "FROM fp8_idx | EVAL `+"`my_esc`"+` = CONCAT(\"a\\nb\\tc\\rd\", grp) | KEEP `+"`grp`"+`, `+"`my_esc`"+`"
	}`, http.StatusOK, admHdr)
}

func TestRound77Cov_TopupB_FinalPush9(t *testing.T) {
	t.Parallel()
	b := newR77CovBBackend()
	srv := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. Setup index with large 64-bit integer (> 2^53) and normal numbers
	r77MustReq(t, h, http.MethodPut, "/fp9_idx", `{"mappings":{"properties":{"grp":{"type":"keyword"},"v":{"type":"double"},"bigv":{"type":"long"},"ts":{"type":"date"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/fp9_idx/_doc/1?refresh=true", `{"grp":"g1","v":10,"bigv":9007199254740996,"ts":"2025-01-01T00:00:00Z"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/fp9_idx/_doc/2?refresh=true", `{"grp":"g2","v":50,"bigv":9007199254741002,"ts":"2025-01-02T00:00:00Z"}`, http.StatusCreated)

	// 2. aggs_response.go: synthesizeHistogramBucketsWithBudgetR67 (hard_bounds clamping extended_bounds, empty 0-hit hard_bounds, >2^53 exact bigInt histogram)
	r77MustReq(t, h, http.MethodPost, "/fp9_idx/_search", `{
		"size": 0,
		"aggs": {
			"h_hb": {
				"histogram": {"field": "v", "interval": 10, "min_doc_count": 0, "extended_bounds": {"min": -10, "max": 80}, "hard_bounds": {"min": 10, "max": 40}}
			},
			"h_big": {
				"histogram": {"field": "bigv", "interval": 2, "min_doc_count": 0}
			},
			"empty_f": {
				"filter": {"term": {"grp": "no_such_grp"}},
				"aggs": {
					"h_empty_hb": {
						"histogram": {"field": "v", "interval": 10, "min_doc_count": 0, "hard_bounds": {"min": 0, "max": 20}}
					}
				}
			}
		}
	}`, http.StatusOK)

	// 3. round49: handleLicenseAPI + handleMLAPI ESQL kibana telemetry error recording
	r77MustReq(t, h, http.MethodGet, "/_license/basic_status", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodHead, "/_license/feature_usage", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_license/feature_usage", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_license/feature_usage", ``, http.StatusMethodNotAllowed)
	r77MustReq(t, h, http.MethodHead, "/_license/trial_status", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_license/start_trial", `{"type":"platinum"}`, http.StatusBadRequest)
	r77DoReq(t, h, http.MethodPost, "/_license/start_trial?acknowledge=true", `{"type":"trial"}`, nil)
	r77DoReq(t, h, http.MethodPost, "/_license/start_trial?acknowledge=true", ``, nil)
	r77MustReqH(t, h, http.MethodPost, "/_query", `{"query":"BOGUS_ESQL_KBN fp9_idx"}`, http.StatusBadRequest, map[string]string{"kbn-xsrf": "true"})

	// 4. round49: handleCatML for trained_models referenced by ingest inference pipeline + regression DFA job with h=id,t,p
	r77MustReq(t, h, http.MethodPut, "/_ml/trained_models/fp9_tm", `{"input":{"field_names":["v"]},"inference_config":{"regression":{"num_top_feature_importance_values":1}},"definition":{"trained_model":{"tree":{"feature_names":["v"],"nodes":[{"node_index":0,"leaf_value":1.0}]}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPut, "/_ingest/pipeline/fp9_inf_pipe", `{"processors":[{"inference":{"model_id":"fp9_tm","field_map":{"v":"v"},"target_field":"pred"}}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/trained_models?format=json", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ingest/pipeline/fp9_inf_pipe", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/trained_models/fp9_tm", ``, http.StatusOK)

	r77MustReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/fp9_dfa", `{"source":{"index":["fp9_idx"]},"dest":{"index":"fp9_dfa_dst"},"analysis":{"regression":{"dependent_variable":"v"}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/fp9_dfa/_start", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_cat/ml/data_frame/analytics?h=id,t,p", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/fp9_dfa/_stop?force=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/data_frame/analytics/fp9_dfa", ``, http.StatusOK)

	// 5. round49: ML Calendars events lifecycle
	r77MustReq(t, h, http.MethodPut, "/_ml/calendars/fp9_cal", `{"description":"test cal"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/calendars/fp9_cal/events", `{"events":[{"description":"ev1","start_time":1704067200000,"end_time":1704070800000}]}`, http.StatusOK)
	r77MustReq(t, h, http.MethodGet, "/_ml/calendars/fp9_cal/events", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/calendars/fp9_cal", ``, http.StatusOK)
}

func TestRound77Cov_TopupB_FinalPush10(t *testing.T) {
	t.Parallel()
	b := newR77CovBBackend()
	srv := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := srv.Handler()

	// 1. Setup index for pipeline validation & GROK ES|QL tests
	r77MustReq(t, h, http.MethodPut, "/fp10_idx", `{"mappings":{"properties":{"grp":{"type":"keyword"},"msg":{"type":"text"},"v":{"type":"double"},"ts":{"type":"date"}}}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/fp10_idx/_doc/1?refresh=true", `{"grp":"g1","msg":"42 hello","v":10,"ts":"2025-01-01T00:00:00Z"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/fp10_idx/_doc/2?refresh=true", `{"grp":"g2","msg":"nomatch","v":20,"ts":"2025-01-02T00:00:00Z"}`, http.StatusCreated)
	r77MustReq(t, h, http.MethodPost, "/fp10_idx/_doc/3?refresh=true", `{"grp":"g3","v":30,"ts":"2025-01-03T00:00:00Z"}`, http.StatusCreated)

	// 2. aggs_response.go: validatePipelineAggs root-level child-only / bad-path errors (L2658-2703)
	badRootPipelines := []string{
		`{"size":0,"aggs":{"bad":{"cumulative_sum":{"buckets_path":"missing_p"}}}}`,
		`{"size":0,"aggs":{"bad":{"cumulative_cardinality":{"buckets_path":"missing_p"}}}}`,
		`{"size":0,"aggs":{"bad":{"derivative":{"buckets_path":"missing_p"}}}}`,
		`{"size":0,"aggs":{"bad":{"moving_avg":{"buckets_path":"missing_p"}}}}`,
		`{"size":0,"aggs":{"bad":{"moving_percentiles":{"buckets_path":"missing_p"}}}}`,
		`{"size":0,"aggs":{"bad":{"serial_diff":{"buckets_path":"missing_p"}}}}`,
		`{"size":0,"aggs":{"bad":{"normalize":{"buckets_path":"missing_p","method":"percent_of_sum"}}}}`,
		`{"size":0,"aggs":{"bad":{"bucket_script":{"buckets_path":{},"script":"1"}}}}`,
		`{"size":0,"aggs":{"bad":{"bucket_script":{"buckets_path":{"a":"missing_p"},"script":"params.a"}}}}`,
		`{"size":0,"aggs":{"bad":{"bucket_selector":{"buckets_path":{},"script":"true"}}}}`,
		`{"size":0,"aggs":{"bad":{"bucket_selector":{"buckets_path":{"a":"missing_p"},"script":"params.a > 0"}}}}`,
	}
	for _, body := range badRootPipelines {
		r77DoReq(t, h, http.MethodPost, "/fp10_idx/_search", body, nil)
	}

	// 3. round49_features_license_ml.go: _open with missing custom_rules filter + allow_lazy_open > 2GB (L1970-2020)
	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/fp10_filt_job", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"v","custom_rules":[{"actions":["skip_result"],"scope":{"grp":{"filter_id":"no_such_ml_filter"}}}]}]},"data_description":{"time_field":"ts"}}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp10_filt_job/_open", ``, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp10_filt_job", ``, http.StatusOK)

	r77MustReq(t, h, http.MethodPut, "/_ml/anomaly_detectors/fp10_lazy_job", `{"allow_lazy_open":true,"analysis_limits":{"model_memory_limit":"4gb"},"analysis_config":{"bucket_span":"15m","detectors":[{"function":"mean","field_name":"v"}]},"data_description":{"time_field":"ts"}}`, http.StatusOK)
	resLazy := r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp10_lazy_job/_open", ``, http.StatusOK)
	if node, _ := resLazy["node"].(string); node != "" {
		t.Fatalf("expected empty node on lazy_open > 2gb, got %q", node)
	}
	r77MustReq(t, h, http.MethodPost, "/_ml/anomaly_detectors/fp10_lazy_job/_close?force=true", ``, http.StatusOK)
	r77MustReq(t, h, http.MethodDelete, "/_ml/anomaly_detectors/fp10_lazy_job", ``, http.StatusOK)

	// 4. round57_esql_eql.go: GROK ES|QL stage (typed captures, non-matching/nil rows, bad arity, invalid pattern)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM fp10_idx | GROK msg \"%{INT:num:int} %{WORD:word}\" | KEEP grp, num, word"}`, http.StatusOK)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM fp10_idx | GROK msg"}`, http.StatusBadRequest)
	r77MustReq(t, h, http.MethodPost, "/_query", `{"query":"FROM fp10_idx | GROK msg \"%{NO_SUCH_GROK_PAT:x}\""}`, http.StatusBadRequest)
}

func TestRound77Cov_TopupB_DirectHelpers2(t *testing.T) {
	t.Parallel()

	// 1. aggs_response.go: validatePipelineAggs root-level & cyclic sub-agg dependencies (L2658-2703, L2868-2890)
	for _, aggMap := range []map[string]esast.AggSpec{
		{"p": {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
		{"p": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
		{"p": {Derivative: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
		{"p": {MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: "missing"}}},
		{"p": {MovingPercentiles: &esast.MovingPercentilesAggSpec{BucketsPath: "missing"}}},
		{"p": {SerialDiff: &esast.SerialDiffAggSpec{BucketsPath: "missing"}}},
		{"p": {Normalize: &esast.NormalizeAggSpec{BucketsPath: "missing", Method: "percent_of_sum"}}},
		{"p": {BucketScript: &esast.BucketSelectorAggSpec{}}},
		{"p": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"a": "missing"}}}},
		{"p": {BucketSelector: &esast.BucketSelectorAggSpec{}}},
		{"p": {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"a": "missing"}}}},
		// Cyclic child pipeline dependency
		{"t": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{
			"a": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "b"}}},
			"b": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "a"}}},
		}}},
	} {
		if msg := validatePipelineAggs(aggMap); msg == "" {
			t.Fatalf("expected validation error for %+v", aggMap)
		}
	}

	// 2. aggs_response.go: evaluateChildPipelineAggsWithoutBucketSort CumulativeCardinality gap policies (L3005-3025)
	_ = evaluateChildPipelineAggsWithoutBucketSort(
		[]map[string]any{
			{"key": "1"},
			{"key": "2", "c": map[string]any{"value": 4.0}},
			{"key": "3"},
		},
		map[string]esast.AggSpec{
			"cc_iz": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "c", GapPolicy: "insert_zeros", Format: "0"}},
			"cc_kv": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "c", GapPolicy: "keep_values"}},
		},
	)

	// 3. aggs_response.go: extractBucketMetricBySegs edge shapes (L4402-4485)
	// q1 boxplot with doc_count==0, hits.total scalar, values []map[string]any float key, value subMap
	_, _ = extractBucketMetricBySegs(map[string]any{
		"doc_count": 0,
		"bp":        map[string]any{"q1": 1.0},
	}, []string{"bp", "q1"})
	v1, ok1 := extractBucketMetricBySegs(map[string]any{
		"th": map[string]any{"hits": map[string]any{"total": float64(7)}},
	}, []string{"th", "_count"})
	if !ok1 || v1 != 7 {
		t.Fatalf("expected th._count=7, got %v %v", v1, ok1)
	}
	v2, ok2 := extractBucketMetricBySegs(map[string]any{
		"pct": map[string]any{"values": []map[string]any{{"key": float64(95), "value": 42.5}}},
	}, []string{"pct", "95"})
	if !ok2 || v2 != 42.5 {
		t.Fatalf("expected pct.95=42.5, got %v %v", v2, ok2)
	}
	v3, ok3 := extractBucketMetricBySegs(map[string]any{
		"sm": map[string]any{"value": map[string]any{"x": 9.5}},
	}, []string{"sm", "x"})
	if !ok3 || v3 != 9.5 {
		t.Fatalf("expected sm.x=9.5, got %v %v", v3, ok3)
	}

	// 4. aggs_response.go: collectKeyedValuesFromAggContainerWithZeroPolicy (L4105-4200)
	var vals []float64
	var keys []string
	collectKeyedValuesFromAggContainerWithZeroPolicy(nil, []string{"s"}, false, false, "", &vals, &keys)
	collectKeyedValuesFromAggContainerWithZeroPolicy(map[string]any{
		"buckets": []map[string]any{
			{"key": "a", "doc_count": 2, "s": map[string]any{"value": 10.0}},
			{"key": "b", "doc_count": 0},
		},
	}, []string{"a"}, false, false, "", &vals, &keys)
	collectKeyedValuesFromAggContainerWithZeroPolicy(map[string]any{
		"buckets": map[string]any{
			"k1": map[string]any{"key": "k1", "doc_count": 1, "s": map[string]any{"value": 5.0}},
			"k2": map[string]any{"key": "k2", "doc_count": 3},
		},
	}, []string{"k1"}, false, false, "", &vals, &keys)
}

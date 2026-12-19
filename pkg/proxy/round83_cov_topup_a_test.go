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
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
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

func r83taServe(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	req := r83taReq(method, target, body)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r83taReq(method, target, body string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	return req
}

func r83taWithPrincipal(r *http.Request, p *securityPrincipalR67) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, p))
}

func r83taNoPrivReq(method, target, body string) *http.Request {
	req := r83taReq(method, target, body)
	return r83taWithPrincipal(req, &securityPrincipalR67{
		username:           "r83ta_limited",
		authType:           "api_key",
		roles:              []string{"r83ta_limited_role"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"limited": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{"r83ta_only_allowed"},
						"privileges": []any{"read"},
					},
				},
			},
		},
	})
}

func r83taBoolPtr(v bool) *bool { return &v }

type r83taErrCloser struct {
	err error
}

func (c r83taErrCloser) Close() error { return c.err }

type r83taTSDBHitBackend struct {
	*MemoryBackend
	getHit  *HitRow
	pingErr error
}

func (b *r83taTSDBHitBackend) Ping(ctx context.Context) error {
	if b.pingErr != nil {
		return b.pingErr
	}
	return b.MemoryBackend.Ping(ctx)
}

func (b *r83taTSDBHitBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if b.getHit != nil {
		cp := *b.getHit
		cp.ID = id
		return &cp, true, nil
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

type r83taFailCatalogBackend struct {
	*MemoryBackend
	deleteErr error
}

func (b *r83taFailCatalogBackend) InitCatalog(ctx context.Context, db string) error {
	return b.MemoryBackend.InitCatalog(ctx, db)
}

func (b *r83taFailCatalogBackend) UpsertCatalogEntry(ctx context.Context, db string, entry CatalogEntry) error {
	return b.MemoryBackend.UpsertCatalogEntry(ctx, db, entry)
}

func (b *r83taFailCatalogBackend) DeleteCatalogEntry(ctx context.Context, db, entityType, entityKey string) error {
	if b.deleteErr != nil {
		return b.deleteErr
	}
	return b.MemoryBackend.DeleteCatalogEntry(ctx, db, entityType, entityKey)
}

func (b *r83taFailCatalogBackend) LoadCatalogEntries(ctx context.Context, db string) ([]CatalogEntry, error) {
	return b.MemoryBackend.LoadCatalogEntries(ctx, db)
}

type r83taPlainOnlyBackend struct {
	pingErr error
}

func (b *r83taPlainOnlyBackend) Ping(context.Context) error            { return b.pingErr }
func (b *r83taPlainOnlyBackend) ExecDDL(context.Context, string) error { return nil }
func (b *r83taPlainOnlyBackend) QueryHits(context.Context, string) ([]HitRow, error) {
	return nil, nil
}
func (b *r83taPlainOnlyBackend) QueryAggs(context.Context, string) ([]AggRow, error) {
	return nil, nil
}
func (b *r83taPlainOnlyBackend) GetDocByID(context.Context, string, string, string) (*HitRow, bool, error) {
	return nil, false, nil
}
func (b *r83taPlainOnlyBackend) GetDocsByIDs(context.Context, string, string, []string) (map[string]HitRow, error) {
	return map[string]HitRow{}, nil
}
func (b *r83taPlainOnlyBackend) StreamLoad(context.Context, string, []byte, bool) error { return nil }

type r83taSQLConnector struct {
	execErr   error
	execCount int
	rowsErr   error
	queryErr  error
}

func (c *r83taSQLConnector) Connect(context.Context) (driver.Conn, error) {
	return &r83taSQLConn{c: c}, nil
}

func (c *r83taSQLConnector) Driver() driver.Driver { return r83taSQLDriver{} }

type r83taSQLDriver struct{}

func (r83taSQLDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unsupported") }

type r83taSQLConn struct {
	c *r83taSQLConnector
}

func (c *r83taSQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *r83taSQLConn) Close() error                        { return nil }
func (c *r83taSQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }
func (c *r83taSQLConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	c.c.execCount++
	if c.c.execErr != nil {
		return nil, c.c.execErr
	}
	return driver.RowsAffected(1), nil
}
func (c *r83taSQLConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	if c.c.queryErr != nil {
		return nil, c.c.queryErr
	}
	return &r83taSQLRows{nextErr: c.c.rowsErr}, nil
}

type r83taSQLRows struct {
	done    bool
	nextErr error
}

func (r *r83taSQLRows) Columns() []string { return []string{"tablename", "size", "rowcount"} }
func (r *r83taSQLRows) Close() error      { return nil }
func (r *r83taSQLRows) Next(dest []driver.Value) error {
	if r.nextErr != nil {
		return r.nextErr
	}
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = "tbl_a"
	dest[1] = "1024"
	dest[2] = "5"
	return nil
}

// ============================================================================
// 1. pkg/proxy/doc_crud_bulk.go
// ============================================================================

func TestRound83TopupA_DocCrudBulk(t *testing.T) {
	t.Parallel()
	srv, mem := newTestServer()

	// Create normal index, closed index, routing-required index, and TSDB index.
	doJSON(t, srv, http.MethodPut, "/r83ta_idx", `{"mappings":{"properties":{"tag":{"type":"keyword"},"num":{"type":"long"}}}}`)
	doJSON(t, srv, http.MethodPut, "/r83ta_idx/_doc/d1?refresh=true", `{"tag":"a","num":1}`)

	doJSON(t, srv, http.MethodPut, "/r83ta_closed", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r83ta_closed/_close", ``)

	doJSON(t, srv, http.MethodPut, "/r83ta_rt", `{"mappings":{"_routing":{"required":true},"properties":{"tag":{"type":"keyword"}}}}`)

	doJSON(t, srv, http.MethodPut, "/_index_template/r83ta_ds_tpl", `{
		"index_patterns": ["r83ta-ds*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "num": {"type": "long"}, "msg": {"type": "keyword"}}}}
	}`)
	doJSON(t, srv, http.MethodPut, "/_data_stream/r83ta-ds1", ``)

	// PutDoc: data stream explicit non-create PUT with id -> 400 (L259-262)
	if rec := r83taServe(srv, http.MethodPut, "/r83ta-ds1/_doc/explicit1", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DS explicit PUT, got %d: %s", rec.Code, rec.Body.String())
	}

	// PutDoc: data stream mapping conflict redirected to failure store (L440-443)
	if rec := r83taServe(srv, http.MethodPost, "/r83ta-ds1/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","num":"not_a_number"}`); rec.Code >= 500 {
		t.Fatalf("unexpected 5xx on DS mapping conflict: %d %s", rec.Code, rec.Body.String())
	}

	// PutDoc: TSDB data stream mapping conflict -> failure store and non-DS 400 (L326-336)
	doJSON(t, srv, http.MethodPut, "/_index_template/r83ta_tsds_tpl", `{
		"index_patterns": ["metrics-r83ta*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword", "time_series_dimension": true}, "val": {"type": "long", "time_series_metric": "gauge"}}}
		}
	}`)
	doJSON(t, srv, http.MethodPut, "/_data_stream/metrics-r83ta-1", ``)
	_ = r83taServe(srv, http.MethodPost, "/metrics-r83ta-1/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":"not_long"}`)

	doJSON(t, srv, http.MethodPut, "/r83ta_tsdb", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword", "time_series_dimension": true}, "val": {"type": "long", "time_series_metric": "gauge"}}}
	}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_tsdb/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":"not_long"}`)

	// MGet: invalid force_synthetic_source (L1076-1079), invalid JSON body (L1111-1114), _routing meta field (L1443-1446)
	if rec := r83taServe(srv, http.MethodPost, "/r83ta_idx/_mget?force_synthetic_source=maybe", `{"ids":["d1"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid force_synthetic_source, got %d", rec.Code)
	}
	if rec := r83taServe(srv, http.MethodPost, "/r83ta_idx/_mget", `{bad`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad mget json, got %d", rec.Code)
	}
	_ = r83taServe(srv, http.MethodPost, "/_mget", `{"docs":[{"_index":"r83ta_idx","_id":"d1","_routing":"rt1"}]}`)

	// UpdateDoc: script setting ctx.op='create' on existing doc -> 400 invalid ctx.op
	if rec := r83taServe(srv, http.MethodPost, "/r83ta_idx/_update/d1", `{"script":{"source":"ctx.op = 'create'"}}`); rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
		t.Fatalf("expected 400/409 on update op=create existing, got %d: %s", rec.Code, rec.Body.String())
	}
	// UpdateDoc: mapping conflict -> 400 (L2090-2093)
	if rec := r83taServe(srv, http.MethodPost, "/r83ta_idx/_update/d1", `{"doc":{"num":"bad_long"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on update mapping conflict, got %d: %s", rec.Code, rec.Body.String())
	}

	// UpdateByQuery error branches (L2404-2407, L2424-2428, L2477-2480, L2513-2516, L2548-2551)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_idx/_update_by_query?slices=0", `{}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_idx/_update_by_query?conflicts=weird", `{}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_closed/_update_by_query", `{}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_idx/_update_by_query", `{"script":{"source":"def x = ("}}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_idx/_update_by_query?slices=4&max_docs=2", `{}`)

	// UpdateByQuery: script ctx.op='create' is rejected as illegal_argument_exception (400)
	if rec := r83taServe(srv, http.MethodPost, "/r83ta_idx/_update_by_query?refresh=true", `{"query":{"match_all":{}},"script":{"source":"ctx.op = 'create'"}}`); rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
		t.Fatalf("expected 400/409 on ubq op=create abort, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := r83taServe(srv, http.MethodPost, "/r83ta_idx/_update_by_query?conflicts=proceed&refresh=true", `{"query":{"match_all":{}},"script":{"source":"ctx.op = 'create'"}}`); rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK {
		t.Fatalf("expected 400/200 on ubq op=create proceed, got %d: %s", rec.Code, rec.Body.String())
	}
	// UpdateByQuery: mapping conflict on pending docs (L2969-2973)
	if rec := r83taServe(srv, http.MethodPost, "/r83ta_idx/_update_by_query?refresh=true", `{"query":{"match_all":{}},"script":{"source":"ctx._source.num = 'not_a_long'"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ubq mapping conflict, got %d: %s", rec.Code, rec.Body.String())
	}

	// DeleteByQuery error branches (L3260-3263, L3280-3284, L3329-3332, L3385-3388)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_idx/_delete_by_query?slices=0", `{"query":{"match_all":{}}}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_idx/_delete_by_query?conflicts=weird", `{"query":{"match_all":{}}}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_closed/_delete_by_query", `{"query":{"match_all":{}}}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_idx/_delete_by_query?slices=4&max_docs=2", `{"query":{"match_all":{}}}`)

	// Bulk error branches: require_alias (L4437-4439), pipeline fail (L4492-4494),
	// writeErr (L4504-4506), DS explicit index (L4532-4534), update missing (L4898-4900),
	// update op=create existing (L4943-4945), ensureWritable error (L5245-5247),
	// routing missing (L5295-5297), parse error (L5831-5832).
	doJSON(t, srv, http.MethodPut, "/_ingest/pipeline/r83ta_fail", `{"processors":[{"fail":{"message":"boom"}}]}`)
	doJSON(t, srv, http.MethodPut, "/r83ta_al_1", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPut, "/r83ta_al_2", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r83ta_al_1","alias":"r83ta_multi_al"}},{"add":{"index":"r83ta_al_2","alias":"r83ta_multi_al"}}]}`)

	bulkBody := strings.Join([]string{
		`{"index":{"_index":"r83ta_idx","_id":"b1","require_alias":true}}`,
		`{"tag":"x"}`,
		`{"index":{"_index":"r83ta_idx","_id":"b2","pipeline":"r83ta_fail"}}`,
		`{"tag":"x"}`,
		`{"index":{"_index":"r83ta_multi_al","_id":"b3"}}`,
		`{"tag":"x"}`,
		`{"index":{"_index":"r83ta-ds1","_id":"b4"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`,
		`{"update":{"_index":"r83ta_idx","_id":"missing_doc"}}`,
		`{"doc":{"tag":"z"}}`,
		`{"update":{"_index":"r83ta_idx","_id":"d1"}}`,
		`{"script":{"source":"ctx.op = 'create'"}}`,
		`{"index":{"_index":"r83ta_rt","_id":"rt1"}}`,
		`{"tag":"no_routing"}`,
		`{"index":{"_index":"r83ta_idx","_id":"badm","pipeline":"_none"}}`,
		`{"num":"not_a_long"}`,
		``,
	}, "\n")
	if rec := r83taServe(srv, http.MethodPost, "/_bulk?refresh=true", bulkBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on bulk with item errors, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := r83taServe(srv, http.MethodPost, "/_bulk", `not-valid-ndjson`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad bulk ndjson, got %d", rec.Code)
	}

	// Bulk TSDB existing doc lookup hit (L5278-5283) + create conflict (L5286-5289)
	wrapSrv := NewServer("es_proxy", &r83taTSDBHitBackend{
		MemoryBackend: mem,
		getHit: &HitRow{
			Index:   "r83ta_tsdb",
			Version: 3,
			Source:  json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":10}`),
		},
	}, transpiler.TranspilerOptions{})
	doJSON(t, wrapSrv, http.MethodPut, "/r83ta_tsdb_hit", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword", "time_series_dimension": true}, "val": {"type": "long", "time_series_metric": "gauge"}}}
	}`)
	doJSON(t, wrapSrv, http.MethodPut, "/_ingest/pipeline/r83ta_noop_pipe", `{"processors":[{"set":{"field":"extra","value":"1"}}]}`)
	wrapSrv.setDocRouting("r83ta_tsdb_hit", "h1", "r_hit")
	tsdbBulk := strings.Join([]string{
		`{"create":{"_index":"r83ta_tsdb_hit","pipeline":"r83ta_noop_pipe"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":11}`,
		``,
	}, "\n")
	recTSDB := r83taServe(wrapSrv, http.MethodPost, "/_bulk?refresh=true", tsdbBulk)
	if recTSDB.Code != http.StatusOK {
		t.Fatalf("expected 200 on TSDB bulk, got %d: %s", recTSDB.Code, recTSDB.Body.String())
	}
}

// ============================================================================
// 2. pkg/proxy/round61_server_crud_indices.go
// ============================================================================

func TestRound83TopupA_ServerCrudIndices(t *testing.T) {
	t.Parallel()
	srv, mem := newTestServer()

	// Direct helper edge branches (L76-83, L108-110, L144-146, L1117-1119, L1146-1148, L1157-1159, L1169)
	_ = getOrCreateServerStateR61CRUD(nil)
	var nilSrv *Server
	nilSrv.SetRemoteReindexWhitelistForTest("127.0.0.1:9200")
	if isIdempotentDorisDDLErrorR69(nil) {
		t.Fatal("expected false for nil error")
	}
	if err := validateTSDBSyntheticTextFieldsR61CRUD(nil); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	_ = validateTSDBSyntheticTextFieldsR61CRUD(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"txt": {Type: "text", Store: r83taBoolPtr(false)},
				},
			},
		},
	})
	_, _ = splitSchemaErrorPrefixR61CRUD(nil, "fb")
	_, _ = splitSchemaErrorPrefixR61CRUD(errors.New("plain message"), "fb")

	// matchingLegacyTemplateTypeLockedR61CRUD tie-breaker and default _doc (L1101, L1108-1110)
	ord0 := 0
	st := getOrCreateServerStateR61CRUD(srv)
	srv.mu.Lock()
	srv.legacyTemplates["r83ta_lt_b"] = esast.IndexTemplateRequest{IndexPatterns: []string{"r83ta_lt_*"}, Order: &ord0}
	srv.legacyTemplates["r83ta_lt_a"] = esast.IndexTemplateRequest{IndexPatterns: []string{"r83ta_lt_*"}, Order: &ord0}
	srv.mu.Unlock()
	st.mu.Lock()
	st.legacyTemplateHasMappings["r83ta_lt_a"] = true
	st.legacyTemplateHasMappings["r83ta_lt_b"] = true
	st.legacyTemplateTypes["r83ta_lt_a"] = ""
	st.legacyTemplateTypes["r83ta_lt_b"] = ""
	st.mu.Unlock()
	srv.mu.RLock()
	_, _ = srv.matchingLegacyTemplateTypeLockedR61CRUD("r83ta_lt_1")
	srv.mu.RUnlock()

	// handlePutMappingR61CRUD: TSDB runtime shadowing (L2143-2148), alias error (L2152-2156), synthetic source error (L2157-2162)
	doJSON(t, srv, http.MethodPut, "/r83ta_tsdb_m", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword", "time_series_dimension": true}, "val": {"type": "long", "time_series_metric": "gauge"}}}
	}`)
	_ = r83taServe(srv, http.MethodPut, "/r83ta_tsdb_m/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`)
	_ = r83taServe(srv, http.MethodPut, "/r83ta_tsdb_m/_mapping", `{"properties":{"a1":{"type":"alias","path":"missing_path"}}}`)
	_ = r83taServe(srv, http.MethodPut, "/r83ta_tsdb_m/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"bad_syn":{"type":"text","store":false}}}`)

	// handleIndexAliasByNameR61CRUD: PUT/DELETE missing index (L3031-3035, L3071-3075)
	if rec := r83taServe(srv, http.MethodPut, "/r83ta_no_such_idx/_alias/al1", `{}`); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 PUT alias missing index, got %d", rec.Code)
	}
	if rec := r83taServe(srv, http.MethodDelete, "/r83ta_no_such_idx/_alias/al1", ``); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE alias missing index, got %d", rec.Code)
	}

	// executeStatefulScrollR61CRUD: expired scroll session (L3885-3890, L3895-3897)
	expSess := &scrollSessionStateR61CRUD{
		Index:       "r83ta_tsdb_m",
		Tokens:      []string{"r83ta_tok_exp"},
		ExpiresAtMs: time.Now().Add(-time.Minute).UnixMilli(),
	}
	st.mu.Lock()
	st.scrollSessions["r83ta_tok_exp"] = expSess
	st.mu.Unlock()
	recExp := httptest.NewRecorder()
	srv.executeStatefulScrollR61CRUD(recExp, r83taReq(http.MethodPost, "/_search/scroll", `{}`), "r83ta_tok_exp", time.Minute)
	if recExp.Code != http.StatusNotFound {
		t.Fatalf("expected 404 expired scroll, got %d", recExp.Code)
	}

	// shredDocumentAndPersistAutoDimsR61CRUD: auto dims locked & persisted (L4763-4771)
	vecSchema := schema.CompileIndexSchema("es_proxy", "r83ta_vec", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"emb": {Type: "dense_vector"},
		},
	})
	if fb, ok := vecSchema.Fields["emb"]; ok {
		fb.AutoDims = true
		fb.VectorDims = 0
		vecSchema.Fields["emb"] = fb
	}
	_, _ = srv.shredDocumentAndPersistAutoDimsR61CRUD(context.Background(), "r83ta_vec", vecSchema, "v1", 1, false, json.RawMessage(`{"emb":[1.0,2.0]}`))

	// applyUpdateDocWithFieldsAPIR61CRUD: self-ref map with op=create (L4990-4992)
	_, _, _ = applyUpdateDocWithFieldsAPIR61CRUD(
		json.RawMessage(`{"a":1}`),
		&painless.UpdateRequest{
			Script: &painless.ScriptSpec{Source: `def m = [:]; m.self = m; ctx._source.m = m; ctx.op = 'create';`},
			MetaID: "1",
		},
		false, false, false, true,
	)

	// handleClusterHealth branches (L690-692, L699-700, L703-704, L710-711, L754-759, L767-769)
	healthSrv := NewServer("es_proxy", &r83taTSDBHitBackend{MemoryBackend: mem}, transpiler.TranspilerOptions{})
	doJSON(t, healthSrv, http.MethodPut, "/r83ta_h1", `{"settings":{"number_of_shards":1,"number_of_replicas":2}}`)
	doJSON(t, healthSrv, http.MethodPut, "/.r83ta_hidden", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	doJSON(t, healthSrv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r83ta_h1","alias":"r83ta_h_alias"}}]}`)
	healthSrv.mu.Lock()
	healthSrv.indexCustomSettings["r83ta_h1"] = map[string]any{"index.number_of_shards": 0, "index.number_of_replicas": -1}
	healthSrv.mu.Unlock()
	_ = r83taServe(healthSrv, http.MethodGet, "/_cluster/health/r83ta_h_alias,r83ta_*?expand_wildcards=open", ``)
	_ = r83taServe(healthSrv, http.MethodGet, "/_cluster/health/r83ta_*?expand_wildcards=none", ``)

	// handleFieldMapping & handleGetMapping unauthorized & allow_no_indices=false (L1466-1468, L1474-1476, L1757-1758, L1783-1785)
	recFM := httptest.NewRecorder()
	srv.handleGetFieldMappingR61CRUD(recFM, r83taNoPrivReq(http.MethodGet, "/r83ta_h1/_mapping/field/", ``))
	_ = r83taServe(healthSrv, http.MethodGet, "/r83ta_missing_*/_mapping?allow_no_indices=false", ``)
	reqGM := r83taNoPrivReq(http.MethodGet, "/r83ta_h1/_mapping", ``)
	recGM := httptest.NewRecorder()
	healthSrv.Handler().ServeHTTP(recGM, reqGM)
}

// ============================================================================
// 3. pkg/proxy/server.go
// ============================================================================

func TestRound83TopupA_Server(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, mem := newTestServer()

	// HTTP routes (L2345-2347, L2357-2358, L2361-2362, L2579-2582, L2906-2910, L2976-2978, L2990-2992)
	_ = r83taServe(srv, http.MethodGet, "/_scripts/painless/_context/score", ``)
	_ = r83taServe(srv, http.MethodGet, "/_resolve/index", ``)
	_ = r83taServe(srv, http.MethodPost, "/_flush/synced", ``)
	_ = r83taServe(srv, http.MethodGet, "/_security/_authenticate", ``)
	doJSON(t, srv, http.MethodPut, "/r83ta_srv_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	_ = r83taServe(srv, http.MethodPost, "/r83ta_srv_idx/_flush/synced", ``)
	_ = r83taServe(srv, http.MethodDelete, "/r83ta_srv_idx/_doc/1/_update", ``)
	_ = r83taServe(srv, http.MethodDelete, "/r83ta_srv_idx/_doc/1/_create", ``)

	// handleCreateIndex error branches (L5354-5358, L5475-5479, L5490-5493, L5500-5503)
	_ = r83taServe(srv, http.MethodPut, "/r83ta_ci_syn", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"bad":{"type":"text","store":false}}}}`)
	_ = r83taServe(srv, http.MethodPut, "/r83ta_ci_rt", `{
		"settings":{"index.mode":"time_series"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"h":{"type":"keyword","time_series_dimension":true}},"runtime":{"h":{"type":"keyword"}}}
	}`)
	_ = r83taServe(srv, http.MethodPut, "/r83ta_ci_an", `{"settings":{"analysis":{"analyzer":{"bad":{"type":"custom","tokenizer":"missing"}}}}}`)
	// Mapping limits exceeded
	props := make(map[string]any, 1005)
	for i := 0; i < 1005; i++ {
		props["f"+itoaR83TA(i)] = map[string]any{"type": "keyword"}
	}
	limBody, _ := json.Marshal(map[string]any{"mappings": map[string]any{"properties": props}})
	_ = r83taServe(srv, http.MethodPut, "/r83ta_ci_lim", string(limBody))

	// handleFlushOrRefresh zero shards without authoritative catalog (L4506-4509)
	plainSrv := NewServer("es_proxy", &r83taPlainOnlyBackend{}, transpiler.TranspilerOptions{})
	_ = r83taServe(plainSrv, http.MethodPost, "/_refresh", ``)

	// Direct helper edge branches
	_, _ = sqlRowValToFloat64R66(float32(1.5))
	_ = AliasMetadata{Filter: &esast.Query{MatchAll: map[string]any{}}}.toMap()
	_ = needsPhysicalDeleteBeforeOverwriteR70(nil)

	var nilSrv *Server
	_ = nilSrv.tableKeyModelForTableR68("t")
	srv.mu.Lock()
	srv.tableKeyModels = nil
	srv.indices["r83ta_km_idx"] = &schema.IndexSchema{IndexName: "r83ta_km_idx", DorisTable: "tbl_r83ta_km", TableKeyModel: "duplicate"}
	srv.mu.Unlock()
	_ = srv.tableKeyModelForTableR68("tbl_r83ta_km")

	nilSrv.waitAsyncTasksDrainR68(ctx)
	_ = splitStaticRepoSettingListR66(nil)
	nilSrv.SetCoalescerFlushTimeout(time.Second)
	srv.setDocRouting("", "1", "r")
	_ = plainSrv.BootstrapCatalog(ctx)
	_ = cloneMapExcludingKeysR71(nil)
	nilSrv.logCatalogErrorR73("op", "t", "k", nil)
	srv.upsertCatalogEntryCheckedR73(ctx, nil, "", "", "")
	nilSrv.persistSecurityUserCatalogR71(ctx, "", nil)
	nilSrv.persistSecurityAPIKeyCatalogR71(ctx, "", nil)
	nilSrv.persistClusterSettingsCatalogR71(ctx)
	nilSrv.upsertCatalogJSONEntityR72(ctx, "", "", nil)
	nilSrv.persistSynonymSetCatalogR73(ctx, "", nil)
	nilSrv.persistQueryRulesetCatalogR73(ctx, "", nil)
	nilSrv.persistSecurityPrivilegeAppCatalogR73(ctx, "", nil)

	// deleteCatalogEntity error logging (L1802-1804)
	failCatSrv := NewServer("es_proxy", &r83taFailCatalogBackend{MemoryBackend: mem, deleteErr: errors.New("del boom")}, transpiler.TranspilerOptions{})
	failCatSrv.deleteCatalogEntity(ctx, "idx", "k1")

	// applyFlatSettingsToStore branches (L3118-3120, L3141-3143, L3151-3153)
	store := map[string]any{"a.b": "1", "a.c": "2"}
	applyFlatSettingsToStore(store, map[string]any{
		"a":   map[string]any{},
		"arr": []any{"x", "y"},
		"sa":  []string{"p", "q"},
	})

	// allocVersion minFloor branch (L1121-1123) on isolated server
	verSrv, _ := newTestServer()
	_ = verSrv.allocVersion(math.MaxInt64 - 10)

	// Close(nil) (L935-937) + Close with canceled ctx and pending indexNextSeqNo (L1001-1005)
	closeSrv1, _ := newTestServer()
	var nilCtx context.Context
	_ = closeSrv1.Close(nilCtx)
	closeSrv2, _ := newTestServer()
	closeSrv2.mu.Lock()
	closeSrv2.indexNextSeqNo["r83ta_seq"] = 42
	closeSrv2.mu.Unlock()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	_ = closeSrv2.Close(canceledCtx)
}

func itoaR83TA(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// ============================================================================
// 4. pkg/proxy/security_rbac.go
// ============================================================================

func TestRound83TopupA_SecurityRBAC(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	srv.SetAuth("admin", "secret", "r83ta-key")

	// parseRequestRouteSegsR75 (L51-53)
	u := &url.URL{Path: "/a/b"}
	_ = parseRequestRouteSegsR75(&http.Request{URL: u})

	// matchConfiguredAPIKey (L98-100, L107-109)
	_ = matchConfiguredAPIKey("", "r83ta-key")
	_ = matchConfiguredAPIKey(base64.StdEncoding.EncodeToString([]byte("r83ta-key")), "r83ta-key")

	// decodePBKDF2SegmentR67 (L152-154, L161-163)
	_, _ = decodePBKDF2SegmentR67("")
	_, _ = decodePBKDF2SegmentR67("deadbeef")

	// deepCloneAnyR68 typed nils (L280-282, L289-291, L307-309, L314-316)
	_ = deepCloneAnyR68(map[string]any(nil))
	_ = deepCloneAnyR68(map[string]string(nil))
	_ = deepCloneAnyR68([]string(nil))
	_ = deepCloneAnyR68([]map[string]any(nil))
	_ = cloneSecretFieldsMapR68(nil, "a")

	// normalizeRoleDescriptorEntryR68 restriction (L931-933)
	_ = normalizeRoleDescriptorEntryR68(map[string]any{"restriction": map[string]any{"workflows": []string{"search"}}})

	// normalizeCrossClusterAccessAndDescriptorsR68 (L968-970, L974-975, L979-981)
	_, _ = normalizeCrossClusterAccessAndDescriptorsR68(map[string]any{
		"search":      "not-a-slice",
		"replication": []any{"not-a-map", map[string]any{}},
	})

	// resolveLiveAPIKeyOwnerRolesLockedR80 & computeAPIKeyOwnerLimitedByLockedR68 (L1114-1116, L1122-1124, L1145-1147)
	srv.mu.Lock()
	srv.securityUsers["r83ta_nilroles"] = map[string]any{"enabled": true}
	srv.securityRoles["r83ta_super_role"] = map[string]any{"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}}
	srv.securityRoles["r83ta_manage_role"] = map[string]any{"cluster": []any{"manage"}}
	srv.securityRoles["r83ta_bad_fls"] = map[string]any{"indices": []any{map[string]any{"names": []any{"r83ta_idx_s"}, "privileges": []any{"read"}, "field_security": "not-a-map"}}}
	srv.securityRoles["r83ta_limited"] = map[string]any{"indices": []any{map[string]any{"names": []any{"r83ta_allow"}, "privileges": []any{"read"}}}}
	srv.aliases["r83ta_bad_al"] = []string{"r83ta_denied"}
	srv.mu.Unlock()

	srv.mu.RLock()
	_, _ = srv.resolveLiveAPIKeyOwnerRolesLockedR80("", "admin")
	_, _ = srv.resolveLiveAPIKeyOwnerRolesLockedR80("r83ta_nilroles", "admin")
	_, _ = srv.computeAPIKeyOwnerLimitedByLockedR68("")
	// roleDescriptorsExceedRoleMapsLockedR69 (L1698-1700)
	ownerRM := []map[string]any{{"indices": []any{map[string]any{"names": []any{"r83ta_bad_al"}, "privileges": []any{"read"}}}}}
	desc := map[string]any{"d": map[string]any{"indices": []any{map[string]any{"names": []any{"r83ta_bad_al"}, "privileges": []any{"read"}}}}}
	_ = srv.roleDescriptorsExceedRoleMapsLockedR69(desc, ownerRM)
	// resolveFLSRulesByTargetForRawWithSearchAppLockedR76 non-map field_security (L3312-3314)
	_ = srv.resolveFLSRulesByTargetForRawWithSearchAppLockedR76([]map[string]any{srv.securityRoles["r83ta_bad_fls"]}, []string{"r83ta_idx_s"}, "r83ta_idx_s", "")
	srv.mu.RUnlock()

	// canonicalizeWildcardPatternR69 & wildcardPatternSubsumesR69 (L1196-1198, L1222-1224, L1241-1243)
	_ = canonicalizeWildcardPatternR69("a?*b")
	_ = wildcardPatternSubsumesR69("a*", "_all")
	_ = wildcardPatternSubsumesR69("a*b*c", "axbycz")

	// checkDynamicRBACR67 superuser role map (L2419-2422), manage cluster priv (L2926-2929), wildcard alias denied (L3143-3145)
	pSuper := &securityPrincipalR67{username: "u_sup", authType: "basic", roles: []string{"r83ta_super_role"}}
	_ = srv.checkDynamicRBACR67(httptest.NewRecorder(), r83taReq(http.MethodGet, "/_cluster/health", ``), pSuper)

	pMgr := &securityPrincipalR67{username: "u_mgr", authType: "basic", roles: []string{"r83ta_manage_role"}}
	_ = srv.checkDynamicRBACR67(httptest.NewRecorder(), r83taReq(http.MethodPost, "/_security/role/foo", `{}`), pMgr)

	pLim := &securityPrincipalR67{username: "u_lim", authType: "basic", roles: []string{"r83ta_limited"}}
	_ = srv.checkDynamicRBACR67(httptest.NewRecorder(), r83taReq(http.MethodGet, "/r83ta_bad_al,r83ta_allow*/_search", `{}`), pLim)

	// filterAuthorizedTargetsStatusR68 (L3441-3444, L3497-3501)
	_, _, _, _ = srv.filterAuthorizedTargetsStatusR68(r83taWithPrincipal(r83taReq(http.MethodGet, "/x", ``), pSuper), "x", []string{"x"}, []string{"read"})
	_, _, _, _ = srv.filterAuthorizedTargetsStatusR68(r83taWithPrincipal(r83taReq(http.MethodGet, "/x", ``), pLim), "x", nil, []string{"read"})

	// applyDynamicFLSOnHitMapR68 & applyDynamicFLSOnResponseWithSortAndAggsR69 (L3952-3955, L4662-4665)
	srv.applyDynamicFLSOnHitMapR68(r83taWithPrincipal(r83taReq(http.MethodGet, "/x", ``), pSuper), []string{"x"}, map[string]any{"_source": map[string]any{"a": 1}})
	srv.applyDynamicFLSOnResponseWithSortAndAggsR69(r83taWithPrincipal(r83taReq(http.MethodGet, "/x", ``), pSuper), []string{"x"}, map[string]any{}, nil, nil)

	// isCallerUnauthorizedForSearchAppIndicesR81 (L5008-5010)
	_ = srv.isCallerUnauthorizedForSearchAppIndicesR81(r83taWithPrincipal(r83taReq(http.MethodGet, "/x", ``), pLim), "app1", []string{"r83ta_denied"})

	// checkInboundAuthWithRequestR67 run_as by API key caller targeting basicUser with no securityUsers entry (L4782-4787)
	runAsReq := r83taReq(http.MethodGet, "/_cluster/health", ``)
	runAsReq.Header.Set("es-security-runas-user", "admin")
	runAsReq = r83taWithPrincipal(runAsReq, &securityPrincipalR67{
		username:   "r83ta_ak_user",
		authType:   "api_key",
		apiKeyID:   "ak1",
		apiKeyName: "ak1_name",
		roles:      []string{"superuser"},
	})
	_, _ = srv.checkInboundAuthWithRequestR67(httptest.NewRecorder(), runAsReq)
}

// ============================================================================
// 5. pkg/proxy/sqlbackend.go
// ============================================================================

func TestRound83TopupA_SQLBackend(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// ApplyDSNAuth (L103-106)
	gotDSN := ApplyDSNAuth("root:@tcp(127.0.0.1:9030)/db?multiStatements=true", "u", "p")
	if strings.Contains(strings.ToLower(gotDSN), "multistatements") {
		t.Fatalf("expected multiStatements stripped, got %s", gotDSN)
	}

	// Context & nil receiver helpers (L172-174, L179-181, L188-190, L197-199)
	var nilCtx context.Context
	_ = WithPointLookupMultiRowDedup(nilCtx, true)
	_ = pointLookupMultiRowDedupFromContext(nilCtx)
	var nilB *DorisSQLBackend
	nilB.SetDefaultDB("es_proxy")
	_ = nilB.defaultDBName()

	// execDeleteWithRetryR79 & execWithRetryResultR83 (L418-420, L445-459, L466-468, L473-475)
	_ = (&DorisSQLBackend{}).execDeleteWithRetryR79(ctx, "DELETE FROM t")
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	conn := &r83taSQLConnector{execErr: errors.New("schema_change")}
	db := sql.OpenDB(conn)
	defer func() { _ = db.Close() }()
	b := NewDorisSQLBackend(db, nil)

	_, _ = (&DorisSQLBackend{}).execWithRetryResultR83(ctx, "DELETE FROM t")
	_, _ = b.execWithRetryResultR83(canceledCtx, "DELETE FROM t")
	// Non-retryable error
	connNonRetry := &r83taSQLConnector{execErr: errors.New("syntax error")}
	dbNonRetry := sql.OpenDB(connNonRetry)
	defer func() { _ = dbNonRetry.Close() }()
	_, _ = NewDorisSQLBackend(dbNonRetry, nil).execWithRetryResultR83(ctx, "DELETE FROM t")
	// Retryable error with short deadline so timer select hits ctx.Done() cleanly
	shortCtx, shortCancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer shortCancel()
	_, _ = b.execWithRetryResultR83(shortCtx, "DELETE FROM t")

	// extractDDLDBAndTableR71 edge cases (L925-927, L929-931, L942-944, L947-949, L956-958)
	for _, ddl := range []string{
		"SELECT 1",
		"SHOW TABLES FROM db",
		"CREATE TABLE IF NOT EXISTS",
		"CREATE TABLE no_dot",
		"CREATE TABLE ``.``",
	} {
		_, _, _ = extractDDLDBAndTableR71(ddl)
	}

	// detectDorisLambdaCastArrayType escaped backslash in single quotes (L1310-1312)
	_, _ = detectDorisLambdaCastArrayType(`x -> concat(x, '\'abc')`)

	// injectHitsSelectColumns unterminated block comment (L1620-1622)
	_, _ = injectHitsSelectColumns(`SELECT _id FROM t /* unterminated`, true, true)

	// ShowDataTelemetry cache hit (L3420-3424)
	b.showDataMu.Lock()
	b.showDataCache = map[string]showDataCacheEntryR73{
		"es_proxy": {
			tables:    map[string]DorisTableDataTelemetry{"t1": {TableName: "t1", SizeBytes: 123, RowCount: 4}},
			expiresAt: time.Now().Add(time.Minute),
		},
	}
	b.showDataMu.Unlock()
	if got, err := b.ShowDataTelemetry(ctx, "es_proxy"); err != nil || got["t1"].SizeBytes != 123 {
		t.Fatalf("expected cached show data telemetry, got %#v err=%v", got, err)
	}

	// ShowDataTelemetry scan error branch (L3495-3497)
	errConn := &r83taSQLConnector{rowsErr: errors.New("scan boom")}
	errDB := sql.OpenDB(errConn)
	defer func() { _ = errDB.Close() }()
	_, _ = NewDorisSQLBackend(errDB, nil).ShowDataTelemetry(ctx, "other_db")
}

// ============================================================================
// 6. pkg/proxy/round61_admin_cat_stats.go
// ============================================================================

func TestRound83TopupA_AdminCatStats(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, _ := newTestServer()

	// extractSearchStatsGroupsFromBodyRound61 invalid JSON (L297-299)
	_ = extractSearchStatsGroupsFromBodyRound61([]byte(`{"stats":bad}`))

	// buildNodeIngestStatsRound61 with ingestPipelines (L2222-2225)
	st := getOrCreateRound61AdminState(srv)
	st.mu.Lock()
	st.ingestTotal.count = 2
	st.ingestPipelines["r83ta_p"] = &round61PipelineStats{
		counters: round61IngestCounters{count: 2},
		processors: []*round61ProcessorStat{
			{procType: "set", stats: round61IngestCounters{count: 2}},
		},
	}
	st.mu.Unlock()
	_ = srv.buildNodeIngestStatsRound61(true, true)

	// computeIndexDiskUsageRound61 branches (L1888-1890, L1902-1905, L1940-1942, L1962-1964, L1969-1970)
	doJSON(t, srv, http.MethodPut, "/r83ta_du", `{
		"mappings": {"properties": {
			"txt": {"type": "text", "fields": {"raw": {"type": "keyword"}}},
			"flag": {"type": "boolean"},
			"nobj": {"type": "nested", "properties": {"k": {"type": "keyword"}}}
		}}
	}`)
	doJSON(t, srv, http.MethodPut, "/r83ta_du/_doc/1?refresh=true", `{"txt":"hello","flag":true,"nobj":[{"k":"v"}],"dyn_f":1.5,"dyn_i":2}`)
	_ = srv.computeIndexDiskUsageRound61(ctx, "r83ta_du", true)

	// handleFieldCapsRound61:
	// - dynamic float64 int vs fractional (L3567-3573)
	// - FLS denying field across targets (L3653-3664)
	// - missing index with dynamic text field (L3768-3769, L3774-3777)
	// - nested root field (L3916-3918)
	// - explicit ES version dynamic text field (L4032-4038)
	srv.SetTargetESVersion("8.15.0")
	doJSON(t, srv, http.MethodPut, "/r83ta_fc", `{
		"mappings": {"properties": {
			"nobj": {"type": "nested", "properties": {"k": {"type": "keyword"}}}
		}}
	}`)
	doJSON(t, srv, http.MethodPut, "/r83ta_fc/_doc/1?refresh=true", `{"nobj":[{"k":"v"}],"dyn_int":5,"dyn_flt":1.25,"dyn_str":"abc","secret_f":"hidden"}`)

	fcReq := r83taReq(http.MethodGet, "/r83ta_fc/_field_caps?fields=*&include_unmapped=false", ``)
	fcReq = r83taWithPrincipal(fcReq, &securityPrincipalR67{
		username:           "r83ta_fls_u",
		authType:           "api_key",
		roles:              []string{"r83ta_fls_role"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"fls_r": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{"r83ta_fc"},
						"privileges": []any{"read"},
						"field_security": map[string]any{
							"grant":  []any{"*"},
							"except": []any{"secret_f"},
						},
					},
				},
			},
		},
	})
	recFC := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recFC, fcReq)
}

// ============================================================================
// 7. pkg/proxy/round63_admin_wire.go
// ============================================================================

func TestRound83TopupA_AdminWire(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// deflateReadCloserR63.Close (L61-63, L66-68)
	d := &deflateReadCloserR63{closer: r83taErrCloser{err: errors.New("c1")}, body: r83taErrCloser{err: errors.New("c2")}}
	_ = d.Close()

	// parseMediaQualityWeightR63 (L109-111, L112-114) & acceptsGzipEncodingR63Wire (L134-135)
	_ = parseMediaQualityWeightR63([]string{"q=-1"})
	_ = parseMediaQualityWeightR63([]string{"q=2"})
	_ = acceptsGzipEncodingR63Wire(",gzip")

	// resolveSniffPublishAddressR63Wire (L358-360, L364-366, L395-397)
	_, _, _ = resolveSniffPublishAddressR63Wire(nil)
	_, _, _ = resolveSniffPublishAddressR63Wire(&http.Request{Host: ":9200"})
	_, _, _ = resolveSniffPublishAddressR63Wire(&http.Request{Host: "10.0.0.1"})

	// serveNodesUsageRound63 (L431-434, L452-454, L462-464)
	reqNU := r83taReq(http.MethodGet, "/_nodes/usage/_all?since=9999999999999", ``)
	srv.serveNodesUsageRound63(httptest.NewRecorder(), reqNU, "", "_all")

	// normalizeCanonicalESQueryNodeR63 (L510-515, L533-534)
	_ = normalizeCanonicalESQueryNodeR63(map[string]any{
		"bool": map[string]any{
			"must": map[string]any{
				"term": map[string]any{"status": "ok"},
			},
		},
	})

	// formatSearchShardsAliasFilterR63 (L553-555)
	_ = formatSearchShardsAliasFilterR63([]*esast.Query{nil})

	// rewriteReindexRemoteUnknownFieldsOrderR63 truncated JSON (L625-627, L634-636, L641-643, L650-652)
	_ = rewriteReindexRemoteUnknownFieldsOrderR63([]byte(`{"source":`), "fb")
	_ = rewriteReindexRemoteUnknownFieldsOrderR63([]byte(`{"other":[1`), "fb")
	_ = rewriteReindexRemoteUnknownFieldsOrderR63([]byte(`{"source":{"other":`), "fb")
	_ = rewriteReindexRemoteUnknownFieldsOrderR63([]byte(`{"source":{"other":[1`), "fb")

	// serveSyncedFlushR63Admin: 405 (L790-793) and unauthorized concrete (L816-821)
	doJSON(t, srv, http.MethodPut, "/r83ta_sf_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	recSF405 := httptest.NewRecorder()
	srv.serveSyncedFlushR63Admin(recSF405, r83taReq(http.MethodDelete, "/r83ta_sf_idx/_flush/synced", ``), "r83ta_sf_idx")
	if recSF405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 synced flush DELETE, got %d", recSF405.Code)
	}
	recSF403 := httptest.NewRecorder()
	srv.serveSyncedFlushR63Admin(recSF403, r83taNoPrivReq(http.MethodPost, "/r83ta_sf_idx/_flush/synced", ``), "r83ta_sf_idx")

	// enrichSimulateTemplateLifecycleDefaultsR63 (L938-941)
	_ = enrichSimulateTemplateLifecycleDefaultsR63(map[string]any{
		"template": map[string]any{
			"lifecycle": map[string]any{},
		},
	}, nil, true, true)

	// tryHandleAdminWireR63: GET /{alias}/_mapping?expand_wildcards=none (L1386-1388)
	doJSON(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r83ta_sf_idx","alias":"r83ta_sf_alias"}}]}`)
	recAW := httptest.NewRecorder()
	_ = srv.tryHandleAdminWireR63(recAW, r83taReq(http.MethodGet, "/r83ta_sf_alias/_mapping?expand_wildcards=none", ``), http.NotFoundHandler())
}

// ============================================================================
// 8. pkg/proxy/tasks.go
// ============================================================================

func TestRound83TopupA_Tasks(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// notifyRethrottle fallback rethrottleNotify (L92-94)
	entry := &taskEntry{
		rethrottleNotify: make(chan struct{}),
		startTime:        time.Now().Add(time.Minute),
	}
	entry.notifyRethrottle(5)
	// toTaskInfoMap runNanos < 1000 (L162-164)
	_ = entry.toTaskInfoMap(true)

	// nil taskRegistry & nil ctx (L341-343, L403-405)
	var nilReg *taskRegistry
	nilReg.cancelAllActiveR75()
	var nilCtx context.Context
	_ = taskFromContextRound60(nilCtx)

	// applyTaskThrottleAndProgressRound60 rps == 0 fallback (L433-435)
	_, cancelT := context.WithCancel(context.Background())
	reg := srv.getTaskRegistry()
	tEntry := reg.registerWithOwner("indices:data/write/update/byquery", "r83ta", 0, nil, cancelT, "owner_u")
	tCtx := context.WithValue(context.Background(), taskEntryContextKey{}, tEntry)
	_ = applyTaskThrottleAndProgressRound60(tCtx, 1, 1_000_000_000)

	// handleTasksCancel unauthorized (L911-919)
	otherReq := r83taNoPrivReq(http.MethodPost, "/_tasks/"+tEntry.fullID+"/_cancel", ``)
	otherReq.SetPathValue("task_id", tEntry.fullID)
	recTC := httptest.NewRecorder()
	srv.handleTasksCancel(recTC, otherReq)
	if recTC.Code != http.StatusForbidden {
		t.Fatalf("expected 403 canceling other user's task, got %d", recTC.Code)
	}
	tEntry.markDone(nil, nil)

	// parseStrictRequestsPerSecondRound60 edge cases (L989-991, L1014-1019, L1036-1041, L1050)
	_, _ = parseStrictRequestsPerSecondRound60(nil, false)
	_, _ = parseStrictRequestsPerSecondRound60(json.Number("bad"), true)
	_, _ = parseStrictRequestsPerSecondRound60(json.Number("-1"), true)
	_, _ = parseStrictRequestsPerSecondRound60(-1, true)
	_, _ = parseStrictRequestsPerSecondRound60(0, true)
	_, _ = parseStrictRequestsPerSecondRound60(int64(5), true)

	// handleTaskRethrottleRound60 missing index (L1077-1079) & unauthorized (L1080-1082)
	doJSON(t, srv, http.MethodPut, "/r83ta_rt_task", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	srv.handleTaskRethrottleRound60(httptest.NewRecorder(), r83taReq(http.MethodPost, "/r83ta_no_idx/_rethrottle?task_id="+tEntry.fullID, ``), "r83ta_no_idx", tEntry.fullID)
	srv.handleTaskRethrottleRound60(httptest.NewRecorder(), r83taNoPrivReq(http.MethodPost, "/r83ta_rt_task/_rethrottle?task_id="+tEntry.fullID, ``), "r83ta_rt_task", tEntry.fullID)

	// parseSlicesCountRound60 query param (L1113-1115)
	_, _ = parseSlicesCountRound60(r83taReq(http.MethodPost, "/_update_by_query?slices=2", ``), nil)

	// ValidateDynamicClusterSettingsSectionRound62 empty tier (L1260-1262) & validateReindexRemoteWhitelistRound60(nil) (L1291-1293)
	_, _, _ = ValidateDynamicClusterSettingsSectionRound62("", map[string]any{"reindex.remote.whitelist": "127.0.0.1:9200"})
	_, _, _ = srv.validateReindexRemoteWhitelistRound60(nil)
}

// ============================================================================
// 9. pkg/proxy/round74_security.go
// ============================================================================

func TestRound83TopupA_Round74Security(t *testing.T) {
	t.Parallel()
	rule := flsRuleR68{
		hasGrant: true,
		grants:   []string{"*"},
		excepts:  []string{"secret"},
	}

	// globPatternsIntersectR76 memo cache hit (L148-150)
	_ = globPatternsIntersectR76("a*b*c", "a?b*d")

	// flsRuleAllowsFieldR74 denying base of .keyword (L281-283)
	if flsRuleAllowsFieldR74("secret.keyword", rule) {
		t.Fatal("expected secret.keyword denied")
	}

	// redactSearchRequestForFLSR74: allowed Slice.Field (L356-358) & Highlight matched_fields []string + non-map (L445-452)
	req := &esast.SearchRequest{
		Slice: &esast.SliceSpec{ID: 0, Max: 2, Field: "allowed"},
		Highlight: &esast.HighlightSpec{
			Fields: map[string]any{
				"allowed": map[string]any{"matched_fields": []string{"allowed", "secret"}},
				"plain":   "not-a-map",
			},
		},
	}
	_ = redactSearchRequestForFLSR74(req, "idx1", map[string]flsRuleR68{"idx1": rule}, []string{"idx1"})

	// queryStringHasDeniedFieldR75 (L1235-1239, L1280-1284, L1349-1351, L1373-1377)
	_ = queryStringHasDeniedFieldR75(`foo"bar`, rule)
	_ = queryStringHasDeniedFieldR75(`foo'bar`, rule)
	_ = queryStringHasDeniedFieldR75(`_exists_:(allowed)`, rule)
	_ = queryStringHasDeniedFieldR75(`_exists_:"secret`, rule)

	// queryStringAllTermsExplicitlyFieldedR76 (L1409-1411, L1450-1452, L1484-1486, L1511-1513, L1538-1540, L1551-1553)
	for _, q := range []string{
		`a:b"c"`,
		`\a:b`,
		`bad"q"`,
		`bad[1 TO 2]`,
		`bad(x)`,
		`(bad)`,
	} {
		_ = queryStringAllTermsExplicitlyFieldedR76(q)
	}

	// rewriteQueryForFLSR74: HasChild & HasParent with InnerHits (L1686-1690, L1697-1701)
	hcQ := &esast.Query{
		HasChild: &esast.HasChildQuery{
			Type:      "child",
			Query:     esast.Query{MatchAll: map[string]any{}},
			InnerHits: &esast.InnerHitsSpec{Name: "ch"},
		},
	}
	_ = rewriteQueryForFLSR74(hcQ, rule, 0)

	hpQ := &esast.Query{
		HasParent: &esast.HasParentQuery{
			ParentType: "parent",
			Query:      esast.Query{MatchAll: map[string]any{}},
			InnerHits:  &esast.InnerHitsSpec{Name: "pa"},
		},
	}
	_ = rewriteQueryForFLSR74(hpQ, rule, 0)
}

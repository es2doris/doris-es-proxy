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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// r88CovANonPhysBackend wraps *MemoryBackend without exposing
// DorisPhysicalDeleteBackend so tombstone-based delete/reroute paths run.
type r88CovANonPhysBackend struct {
	inner     *MemoryBackend
	failLoad  error
	failQuery error
}

func (b *r88CovANonPhysBackend) Ping(ctx context.Context) error {
	return b.inner.Ping(ctx)
}

func (b *r88CovANonPhysBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.inner.ExecDDL(ctx, ddl)
}

func (b *r88CovANonPhysBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.failQuery != nil {
		return nil, b.failQuery
	}
	return b.inner.QueryHits(ctx, sql)
}

func (b *r88CovANonPhysBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	return b.inner.QueryAggs(ctx, sql)
}

func (b *r88CovANonPhysBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.inner.GetDocByID(ctx, db, table, id)
}

func (b *r88CovANonPhysBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.inner.GetDocsByIDs(ctx, db, table, ids)
}

func (b *r88CovANonPhysBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if b.failLoad != nil {
		return b.failLoad
	}
	return b.inner.StreamLoad(ctx, table, ndjson, syncRefresh)
}

// r88CovAFailBackend embeds *MemoryBackend to inject selective DDL/delete failures.
type r88CovAFailBackend struct {
	*MemoryBackend
	failDel error
	failDDL error
}

func (b *r88CovAFailBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	if b.failDel != nil {
		return b.failDel
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

func (b *r88CovAFailBackend) ExecDDL(ctx context.Context, ddl string) error {
	if b.failDDL != nil {
		return b.failDDL
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func r88CovAReq(t *testing.T, h http.Handler, method, target, body, user, pass string) (int, string) {
	t.Helper()
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequestWithContext(context.Background(), method, target, reader)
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

func r88CovANewAuthServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	s := NewServer("es_r88ca", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.mu.Lock()
	s.securityUsers["elastic"] = map[string]any{
		"username":          "elastic",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	return s, s.Handler()
}

func TestRound88CovA_DocCrudBulk(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r88ca_crud", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// Data stream non-create write with explicit ID (doc_crud_bulk.go:259-262).
	code, body := r88CovAReq(t, h, http.MethodPut, "/_index_template/r88ca_ds_tpl",
		`{"index_patterns":["r88ca_ds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}}`, "", "")
	if code != http.StatusOK {
		t.Fatalf("create ds template failed: %d %s", code, body)
	}
	code, body = r88CovAReq(t, h, http.MethodPut, "/_data_stream/r88ca_ds1", "", "", "")
	if code != http.StatusOK {
		t.Fatalf("create ds failed: %d %s", code, body)
	}
	code, body = r88CovAReq(t, h, http.MethodPut, "/r88ca_ds1/_doc/explicit-1", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`, "", "")
	if code != http.StatusBadRequest || !strings.Contains(body, "illegal_argument_exception") {
		t.Fatalf("expected 400 on non-create ds write, got %d %s", code, body)
	}

	// _mget invalid force_synthetic_source & invalid JSON (doc_crud_bulk.go:1069-1072, 1104-1107).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/_mget?force_synthetic_source=maybe", `{"ids":["1"]}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid force_synthetic_source, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/_mget", `{not-json`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid _mget JSON, got %d", code)
	}

	// Setup index for _update, _update_by_query, _delete_by_query.
	_, _ = r88CovAReq(t, h, http.MethodPut, "/r88ca_upd", `{"mappings":{"properties":{"v":{"type":"long"},"tag":{"type":"keyword"}}}}`, "", "")
	_, _ = r88CovAReq(t, h, http.MethodPut, "/r88ca_upd2", `{"mappings":{"properties":{"v":{"type":"long"},"tag":{"type":"keyword"}}}}`, "", "")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_doc/1?refresh=true", `{"v":1,"tag":"a"}`, "", "")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_doc/2?refresh=true", `{"v":2,"tag":"b"}`, "", "")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd2/_doc/existing_dest?refresh=true", `{"v":9,"tag":"dest"}`, "", "")

	// Pipelines for noop+pipeline modification and drop (doc_crud_bulk.go:1952-2062).
	_, _ = r88CovAReq(t, h, http.MethodPut, "/_ingest/pipeline/r88ca_p_set", `{"processors":[{"set":{"field":"p","value":"1"}}]}`, "", "")
	_, _ = r88CovAReq(t, h, http.MethodPut, "/_ingest/pipeline/r88ca_p_drop", `{"processors":[{"drop":{}}]}`, "", "")
	_, _ = r88CovAReq(t, h, http.MethodPut, "/_ingest/pipeline/r88ca_p_reroute", `{"processors":[{"set":{"field":"_index","value":"r88ca_upd2"}},{"set":{"field":"_id","value":"existing_dest"}}]}`, "", "")

	// _update script returning ctx.op='create' on existing doc -> 400 (Round 88 P1-1 DisallowUpdateCreateOp).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update/1?refresh=true", `{"script":{"source":"ctx.op = 'create'"}}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ctx.op=create on existing doc, got %d", code)
	}
	// _update noop + pipeline that modifies doc -> updated (1950-1975).
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update/1?pipeline=r88ca_p_set&refresh=true", `{"script":{"source":"ctx.op = 'noop'"}}`, "", "")
	if code != http.StatusOK || !strings.Contains(body, `"updated"`) {
		t.Fatalf("expected 200 updated for noop+set pipeline, got %d %s", code, body)
	}
	// _update noop + drop pipeline -> noop (2004-2031).
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update/1?pipeline=r88ca_p_drop&_source=true", `{"script":{"source":"ctx.op = 'noop'"}}`, "", "")
	if code != http.StatusOK || !strings.Contains(body, `"noop"`) {
		t.Fatalf("expected 200 noop for drop pipeline, got %d %s", code, body)
	}
	// _update rerouting to existing doc in another index via pipeline (2036-2063, 2095-2103).
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update/1?pipeline=r88ca_p_reroute&refresh=true", `{"doc":{"v":5}}`, "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for rerouted update, got %d %s", code, body)
	}
	// Re-index doc 1 for further update-by-query checks.
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_doc/1?refresh=true", `{"v":1,"tag":"a"}`, "", "")

	// _update_by_query validation errors (2392-2395, 2412-2416, 2465-2468, 2536-2539).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update_by_query?conflicts=invalid", `{}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid conflicts, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update_by_query?slices=2&max_docs=1", `{}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_docs < slices, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update_by_query", `{"slice":{"id":5,"max":2}}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid slice, got %d", code)
	}

	// _update_by_query rejects ctx.op='create' with 400 (illegal_argument_exception).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update_by_query?refresh=true", `{"query":{"term":{"tag":"a"}},"script":{"source":"ctx.op = 'create'"}}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for UBQ ctx.op=create, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update_by_query?conflicts=proceed&refresh=true", `{"query":{"term":{"tag":"a"}},"script":{"source":"ctx.op = 'create'"}}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for UBQ ctx.op=create with conflicts=proceed, got %d", code)
	}

	// _update_by_query reroute & delete via script (2941-2977, 3063-3165).
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update_by_query?refresh=true",
		`{"query":{"term":{"tag":"a"}},"script":{"source":"ctx._index = 'r88ca_upd2'; ctx._source.v = 11"}}`, "", "")
	if code != http.StatusOK || !strings.Contains(body, `"updated":1`) {
		t.Fatalf("expected 200 updated:1 for UBQ reroute, got %d %s", code, body)
	}

	// Closed index errors on _update_by_query & _delete_by_query (2465-2468, 3345-3348).
	_, _ = r88CovAReq(t, h, http.MethodPut, "/r88ca_closed", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_closed/_close", "", "", "")
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_closed/_update_by_query", `{}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on closed index UBQ, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_closed/_delete_by_query", `{}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on closed index DBQ, got %d", code)
	}

	// _delete_by_query validation errors (3276-3279, 3296-3300, 3401-3404).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_delete_by_query", `{"slice":{"id":5,"max":2}}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid DBQ slice, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_delete_by_query?conflicts=bogus", `{}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid DBQ conflicts, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_delete_by_query?slices=3&max_docs=1", `{}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DBQ max_docs < slices, got %d", code)
	}

	// Alias filter mismatch on UBQ reroute (2945-2953, 3041-3055).
	_, _ = r88CovAReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r88ca_upd2","alias":"r88ca_al2","is_write_index":true,"filter":{"term":{"tag":"only_this"}}}}]}`, "", "")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_doc/3?refresh=true", `{"v":3,"tag":"mv"}`, "", "")
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update_by_query?refresh=true",
		`{"query":{"term":{"tag":"mv"}},"script":{"source":"ctx._index = 'r88ca_al2'"}}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on alias filter mismatch during UBQ reroute, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_upd/_update_by_query?conflicts=proceed&refresh=true",
		`{"query":{"term":{"tag":"mv"}},"script":{"source":"ctx._index = 'r88ca_al2'"}}`, "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 on alias filter mismatch with conflicts=proceed, got %d", code)
	}

	// Non-physical backend tombstone paths on _update delete, _update reroute, UBQ reroute/delete, DBQ delete
	// (doc_crud_bulk.go:2136-2145, 2207-2214, 3080-3088, 3121-3129, 3613-3619).
	np := &r88CovANonPhysBackend{inner: NewMemoryBackend(false)}
	npSrv := NewServer("es_r88ca_np", np, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = npSrv.Close(context.Background()) })
	nph := npSrv.Handler()
	_, _ = r88CovAReq(t, nph, http.MethodPut, "/r88ca_np1", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
	_, _ = r88CovAReq(t, nph, http.MethodPut, "/r88ca_np2", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
	_, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_doc/d1?refresh=true", `{"v":1}`, "", "")
	_, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_doc/d2?refresh=true", `{"v":2}`, "", "")
	_, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_doc/d3?refresh=true", `{"v":3}`, "", "")
	_, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_doc/d4?refresh=true", `{"v":4}`, "", "")
	_, _ = r88CovAReq(t, nph, http.MethodPut, "/_ingest/pipeline/r88ca_np_mv", `{"processors":[{"set":{"field":"_index","value":"r88ca_np2"}}]}`, "", "")
	code, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_update/d1?refresh=true", `{"script":{"source":"ctx.op = 'delete'"}}`, "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for non-phys update delete, got %d", code)
	}
	code, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_update/d2?pipeline=r88ca_np_mv&refresh=true", `{"doc":{"v":20}}`, "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for non-phys update reroute, got %d", code)
	}
	code, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_update_by_query?refresh=true",
		`{"query":{"ids":{"values":["d3"]}},"script":{"source":"ctx._index = 'r88ca_np2'"}}`, "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for non-phys UBQ reroute, got %d", code)
	}
	code, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_update_by_query?refresh=true",
		`{"query":{"ids":{"values":["d4"]}},"script":{"source":"ctx.op = 'delete'"}}`, "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for non-phys UBQ delete, got %d", code)
	}
	_, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np2/_doc/d5?refresh=true", `{"v":5}`, "", "")
	code, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np2/_delete_by_query?refresh=true", `{"query":{"ids":{"values":["d5"]}}}`, "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for non-phys DBQ delete, got %d", code)
	}

	// StreamLoad error on non-phys update delete & reroute (2141-2145, 2209-2213).
	_, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_doc/err1?refresh=true", `{"v":1}`, "", "")
	np.failLoad = errors.New("load boom")
	code, _ = r88CovAReq(t, nph, http.MethodPost, "/r88ca_np1/_update/err1?refresh=true", `{"script":{"source":"ctx.op = 'delete'"}}`, "", "")
	if code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on StreamLoad fail during update delete, got %d", code)
	}
	np.failLoad = nil

	// Failing DeleteDocsByIDs on rerouted _update (2202-2206).
	fb := &r88CovAFailBackend{MemoryBackend: NewMemoryBackend(false)}
	fbSrv := NewServer("es_r88ca_fb", fb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = fbSrv.Close(context.Background()) })
	fbh := fbSrv.Handler()
	_, _ = r88CovAReq(t, fbh, http.MethodPut, "/r88ca_fb1", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
	_, _ = r88CovAReq(t, fbh, http.MethodPut, "/r88ca_fb2", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
	_, _ = r88CovAReq(t, fbh, http.MethodPost, "/r88ca_fb1/_doc/f1?refresh=true", `{"v":1}`, "", "")
	_, _ = r88CovAReq(t, fbh, http.MethodPut, "/_ingest/pipeline/r88ca_fb_mv", `{"processors":[{"set":{"field":"_index","value":"r88ca_fb2"}}]}`, "", "")
	fb.failDel = errors.New("delete boom")
	code, _ = r88CovAReq(t, fbh, http.MethodPost, "/r88ca_fb1/_update/f1?pipeline=r88ca_fb_mv&refresh=true", `{"doc":{"v":2}}`, "", "")
	if code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on DeleteDocsByIDs fail during rerouted update, got %d", code)
	}
	fb.failDel = nil

	// RBAC denials on rerouted _update and UBQ reroute/delete (2042-2046, 2855-2863, 2915-2919).
	_, ah := r88CovANewAuthServer(t)
	_, _ = r88CovAReq(t, ah, http.MethodPut, "/r88ca_sec1", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, ah, http.MethodPut, "/r88ca_sec2", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, ah, http.MethodPost, "/r88ca_sec1/_doc/s1?refresh=true", `{"v":1}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, ah, http.MethodPut, "/_ingest/pipeline/r88ca_sec_mv", `{"processors":[{"set":{"field":"_index","value":"r88ca_sec2"}}]}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, ah, http.MethodPut, "/_security/role/r88ca_role1", `{"indices":[{"names":["r88ca_sec1"],"privileges":["read","write","index","delete"]}]}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, ah, http.MethodPost, "/_security/user/r88ca_u1", `{"password":"UserPass1!","roles":["r88ca_role1"]}`, "elastic", "AdminPass1!")
	code, _ = r88CovAReq(t, ah, http.MethodPost, "/r88ca_sec1/_update/s1?pipeline=r88ca_sec_mv", `{"doc":{"v":2}}`, "r88ca_u1", "UserPass1!")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized rerouted update, got %d", code)
	}
	code, _ = r88CovAReq(t, ah, http.MethodPost, "/r88ca_sec1/_update_by_query", `{"script":{"source":"ctx._index = 'r88ca_sec2'; ctx.op = 'delete'"}}`, "r88ca_u1", "UserPass1!")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized UBQ delete reroute, got %d", code)
	}
	code, _ = r88CovAReq(t, ah, http.MethodPost, "/r88ca_sec1/_update_by_query?pipeline=r88ca_sec_mv", `{"script":{"source":"ctx._source.v = 9"}}`, "r88ca_u1", "UserPass1!")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized UBQ pipeline reroute, got %d", code)
	}
}

func TestRound88CovA_SearchExec(t *testing.T) {
	t.Parallel()

	srv, h := r88CovANewAuthServer(t)
	srv.queryCache.Configure(time.Minute, 64)

	_, _ = r88CovAReq(t, h, http.MethodPut, "/r88ca_s1", `{"mappings":{"properties":{"msg":{"type":"text"},"tag":{"type":"keyword"},"n":{"type":"long"},"loc":{"type":"geo_point"}}}}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_s1/_doc/1?refresh=true", `{"msg":"hello world","tag":"t1","n":10,"loc":{"lat":1,"lon":2}}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_s1/_doc/2?refresh=true", `{"msg":"hello again","tag":"t2","n":20,"loc":{"lat":3,"lon":4}}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r88ca_s1","alias":"r88ca_sa","filter":{"term":{"tag":"t1"}}}}]}`, "elastic", "AdminPass1!")

	// Low-priv user for RBAC branches.
	_, _ = r88CovAReq(t, h, http.MethodPut, "/_security/role/r88ca_srole", `{"indices":[{"names":["r88ca_s_other"],"privileges":["read"]}]}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/_security/user/r88ca_su", `{"password":"UserPass1!","roles":["r88ca_srole"]}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, h, http.MethodPut, "/r88ca_s_other", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`, "elastic", "AdminPass1!")

	// _msearch with invalid terminate_after, count search_type, routing array, expand_wildcards RBAC denial, PIT RBAC denial
	// (search_exec.go:1113-1236).
	msearchBody := strings.Join([]string{
		`{"index":"r88ca_s1","terminate_after":0}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r88ca_s1","search_type":"count","routing":["r1","r2"]}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r88ca_s1*","expand_wildcards":"open"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r88ca_missing_idx"}`,
		`{"query":{"match_all":{}}}`,
		"",
	}, "\n")
	code, body := r88CovAReq(t, h, http.MethodPost, "/_msearch", msearchBody, "r88ca_su", "UserPass1!")
	if code != http.StatusOK || !strings.Contains(body, `"responses"`) {
		t.Fatalf("expected 200 for _msearch, got %d %s", code, body)
	}

	// _msearch error with errIdx for closed index (1364-1368).
	_, _ = r88CovAReq(t, h, http.MethodPut, "/r88ca_s_closed", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_s_closed/_close", "", "elastic", "AdminPass1!")
	code, body = r88CovAReq(t, h, http.MethodPost, "/_msearch", "{\"index\":\"r88ca_s_closed\"}\n{\"query\":{\"match_all\":{}}}\n", "elastic", "AdminPass1!")
	if code != http.StatusOK || !strings.Contains(body, "index_closed_exception") {
		t.Fatalf("expected closed index item in _msearch, got %d %s", code, body)
	}

	// Search error formatting branches (search_exec.go:156-167, 636-647).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_s1/_search", `{"collapse":{"field":"tag","inner_hits":{"name":"ih","collapse":{"field":"n","inner_hits":{"name":"ih2"}}}}}`, "elastic", "AdminPass1!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for nested collapse, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_s1/_search", `{"from":-1}`, "elastic", "AdminPass1!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative from, got %d", code)
	}

	// buildDorisExplainObject with nonexistent target & aliasFilter & bad query (758-760, 780-782, 850-852).
	explObj := srv.buildDorisExplainObject(context.Background(), "r88ca_ghost", &esast.SearchRequest{
		Query: &esast.Query{
			Match: map[string]esast.MatchEntry{"msg": {Query: "hello"}},
		},
	})
	if explObj == nil {
		t.Fatalf("expected non-nil explain object")
	}

	// executeSearchRequest ignore_unavailable RBAC denial (1549-1551).
	uPrincipal := &securityPrincipalR67{username: "r88ca_su", roles: []string{"r88ca_srole"}}
	uReq := httptest.NewRequestWithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, uPrincipal), http.MethodGet, "/r88ca_s1/_search?ignore_unavailable=true", nil)
	ctxU := withSearchExecMetaR61Search(uReq.Context(), &searchExecMetaR61Search{httpReq: uReq, isES8: true})
	_, stU, _, _ := srv.executeSearchRequest(ctxU, "r88ca_nomatch*", &esast.SearchRequest{})
	if stU != http.StatusOK && stU != http.StatusForbidden {
		t.Fatalf("unexpected status for ignore_unavailable wildcard search: %d", stU)
	}

	// executeSearchRequest .tasks search (1505-1518).
	tPrincipal := &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}
	tReq := httptest.NewRequestWithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, tPrincipal), http.MethodGet, "/.tasks/_search", nil)
	ctxT := withSearchExecMetaR61Search(tReq.Context(), &searchExecMetaR61Search{httpReq: tReq, isES8: true})
	_, stT, _, _ := srv.executeSearchRequest(ctxT, ".tasks", &esast.SearchRequest{})
	if stT != http.StatusOK {
		t.Fatalf("expected 200 for .tasks search, got %d", stT)
	}

	// QueryCache hit with unindexedVariantFields (1875-1904) and invalid cachedRawJSON (454-460).
	cReq := &esast.SearchRequest{}
	dk := srv.queryCache.BuildKeyDigestForAuthWithParams([]string{"r88ca_s1"}, cReq, "", nil)
	srv.queryCache.PutWithMetaByDigest(dk, []string{"r88ca_s1"}, map[string]any{
		"took": 2,
		"hits": map[string]any{"total": map[string]any{"value": 1, "relation": "eq"}, "hits": []any{}},
	}, []string{"dyn_unindexed"})
	ctxSkipRBAC := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{skipTargetRBAC: true})
	if resp, st, _, _ := srv.executeSearchRequest(ctxSkipRBAC, "r88ca_s1", cReq); st != http.StatusOK || resp == nil {
		t.Fatalf("expected cache hit 200, got %d", st)
	}
	// QueryCache hit with allowRawCacheJSON & unindexedVariantFields (1875-1904) and handleSearch path.
	rawMeta := &searchExecMetaR61Search{allowRawCacheJSON: true, isES8: true, skipTargetRBAC: true}
	ctxRaw := withSearchExecMetaR61Search(context.Background(), rawMeta)
	if _, st, _, _ := srv.executeSearchRequest(ctxRaw, "r88ca_s1", cReq); st != http.StatusOK || len(rawMeta.cachedRawJSON) == 0 {
		t.Fatalf("expected raw cache hit 200, got %d (rawLen=%d)", st, len(rawMeta.cachedRawJSON))
	}
	cRawReq := httptest.NewRequestWithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, tPrincipal), http.MethodPost, "/r88ca_s1/_search", strings.NewReader(`{}`))
	cRawReq.SetPathValue("index", "r88ca_s1")
	recRaw := httptest.NewRecorder()
	srv.handleSearch(recRaw, cRawReq)
	if recRaw.Code != http.StatusOK {
		t.Fatalf("expected 200 for handleSearch cache path, got %d", recRaw.Code)
	}

	// Global agg + aliasFilter runtime script + top_hits aggregation lookup (2599-2653, 2938-2944, 3382-3522).
	_, _ = r88CovAReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r88ca_s1","alias":"r88ca_sa_rt","filter":{"script":{"script":{"source":"doc['n'].value >= 10"}}}}}]}`, "elastic", "AdminPass1!")
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_sa_rt/_search",
		`{"size":0,"aggs":{"g":{"global":{},"aggs":{"th":{"top_hits":{"size":1}},"tags":{"terms":{"field":"tag"},"aggs":{"top":{"top_hits":{"size":1}}}}}}}}`, "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for global+runtime-alias+top_hits search, got %d %s", code, body)
	}

	// Runtime mappings + invalid painless error & collapse/search_after (2075-2077, 3176-3206).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_s1/_search",
		`{"runtime_mappings":{"bad":{"type":"long","script":{"source":"def x = ;"}}},"query":{"match_all":{}}}`, "elastic", "AdminPass1!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid runtime mapping script, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_s1/_search",
		`{"collapse":{"field":"tag"},"sort":[{"tag":"asc"}],"search_after":["t1"]}`, "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for collapse + search_after, got %d", code)
	}
}

func TestRound88CovA_Features(t *testing.T) {
	t.Parallel()

	// writeYAMLValueWireR64 fallback marshal error branch (features.go:480-482).
	var yb strings.Builder
	writeYAMLValueWireR64(&yb, func() {}, 0, false)
	if yb.Len() == 0 {
		t.Fatalf("expected non-empty YAML output")
	}

	// anyMapHasKeyRecursiveR64 helper (features.go:3115-3134).
	if !anyMapHasKeyRecursiveR64(map[string]any{"arr": []any{map[string]any{"x.unicodeSetFilter": true}}}, "unicodeSetFilter") {
		t.Fatalf("expected nested unicodeSetFilter match")
	}

	// Auth server for _upgrade, _explain, _enrich, _terms_enum.
	srv, h := r88CovANewAuthServer(t)
	srv.SetTargetESVersion("8.15.5")
	code, body := r88CovAReq(t, h, http.MethodPut, "/r88ca_feat", `{"settings":{"analysis":{"filter":{"my_usf":{"type":"pattern_replace","pattern":"a","replacement":"b","unicodeSetFilter":"x"}}}},"mappings":{"properties":{"kw":{"type":"keyword"},"ver":{"type":"version"},"v":{"type":"double"},"tag":{"type":"keyword"}},"runtime":{"rt_keep":{"type":"keyword"},"rt_prom":{"type":"keyword"}}}}`, "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("PUT /r88ca_feat failed: %d %s", code, body)
	}
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_doc/1?refresh=true", `{"kw":"alpha","ver":"1.2.3","v":2.5,"tag":"t1"}`, "elastic", "AdminPass1!")
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("POST /r88ca_feat/_doc/1 failed: %d %s", code, body)
	}
	_, _ = r88CovAReq(t, h, http.MethodPut, "/_security/role/r88ca_frole", `{"indices":[{"names":["r88ca_other"],"privileges":["read"]}]}`, "elastic", "AdminPass1!")
	_, _ = r88CovAReq(t, h, http.MethodPost, "/_security/user/r88ca_fu", `{"password":"UserPass1!","roles":["r88ca_frole"]}`, "elastic", "AdminPass1!")

	// _upgrade POST/GET RBAC denied (features.go:2142-2146, 2206-2210).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_nope/_upgrade", "", "r88ca_fu", "UserPass1!")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized POST _upgrade, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodGet, "/r88ca_nope/_upgrade", "", "r88ca_fu", "UserPass1!")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized GET _upgrade, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodGet, "/r88ca_feat/_upgrade", "", "elastic", "AdminPass1!")
	if code != http.StatusOK && code != http.StatusBadRequest {
		t.Fatalf("unexpected GET _upgrade status: %d", code)
	}

	// _analyze with unicodeSetFilter in body and in index custom settings (features.go:3141-3165).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/_analyze", `{"text":"hello","filter":[{"type":"pattern_replace","unicodeSetFilter":"a"}]}`, "elastic", "AdminPass1!")
	if code != http.StatusOK && code != http.StatusBadRequest {
		t.Fatalf("unexpected _analyze body status: %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_analyze", `{"text":"hello"}`, "elastic", "AdminPass1!")
	if code != http.StatusOK && code != http.StatusBadRequest {
		t.Fatalf("unexpected _analyze index status: %d", code)
	}

	// _terms_enum validation, version field, unsupported type (features.go:3717-3806).
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_terms_enum", fmt.Sprintf(`{"field":"kw","size":%d}`, maxTermsEnumSize+1), "elastic", "AdminPass1!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized _terms_enum, got %d", code)
	}
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_terms_enum", `{"field":"ver"}`, "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for version _terms_enum, got %d %s", code, body)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_terms_enum", `{"field":"v"}`, "elastic", "AdminPass1!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported _terms_enum field type, got %d", code)
	}

	// _explain with script_score, function_score, post_filter, _source, stored_fields (features.go:4187-4320).
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_explain/1?_source=true&stored_fields=kw,tag",
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"params.x","params":{"x":1.0}},"min_score":5.0}},"post_filter":{"term":{"tag":"nope"}}}`, "elastic", "AdminPass1!")
	if code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
		t.Fatalf("expected 200 matched:false for _explain script_score, got %d %s", code, body)
	}
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_explain/1?_source=true&stored_fields=kw",
		`{"query":{"match":{"kw":"alpha"}},"post_filter":{"term":{"tag":"nope"}}}`, "elastic", "AdminPass1!")
	if code != http.StatusOK || !strings.Contains(body, "no match on post_filter") {
		t.Fatalf("expected 200 post_filter explain, got %d %s", code, body)
	}
	code, body = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_explain/1?_source=true&stored_fields=kw",
		`{"query":{"function_score":{"weight":1.0,"min_score":5.0}}}`, "elastic", "AdminPass1!")
	if code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
		t.Fatalf("expected 200 matched:false for _explain function_score, got %d %s", code, body)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/r88ca_feat/_explain/1?_source=true&stored_fields=kw",
		`{"query":{"term":{"kw":"alpha"}},"min_score":99.0}`, "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 for _explain min_score, got %d", code)
	}

	// _enrich/_stats (GET/HEAD/POST) and _enrich/policy/{name}/_execute (404/405/403/200) (features.go:4965-5070).
	code, _ = r88CovAReq(t, h, http.MethodGet, "/_enrich/_stats", "", "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 GET _enrich/_stats, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodHead, "/_enrich/_stats", "", "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 HEAD _enrich/_stats, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/_enrich/_stats", "", "elastic", "AdminPass1!")
	if code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST _enrich/_stats, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPut, "/_enrich/policy/r88ca_pol", `{"match":{"indices":"r88ca_feat","match_field":"kw","enrich_fields":["tag"]}}`, "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 creating enrich policy, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodGet, "/_enrich/policy/r88ca_pol/_execute", "", "elastic", "AdminPass1!")
	if code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _execute, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/_enrich/policy/r88ca_missing/_execute", "", "elastic", "AdminPass1!")
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 missing enrich policy, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/_enrich/policy/r88ca_pol/_execute", "", "r88ca_fu", "UserPass1!")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized enrich execute, got %d", code)
	}
	code, _ = r88CovAReq(t, h, http.MethodPost, "/_enrich/policy/r88ca_pol/_execute", "", "elastic", "AdminPass1!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 enrich execute, got %d", code)
	}

	// promoteFieldWithOptionsR67: runtime field cleanup, unsupported type, requireSamplePresence=false (features.go:2344-2526).
	if docMapHasFieldPathR67(map[string]any{"a": "scalar"}, []string{"a", "b"}) {
		t.Fatalf("expected false for scalar nested path")
	}
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "r88ca_feat", "rt_prom", "dense_vector", false); err == nil {
		t.Fatalf("expected error promoting dense_vector")
	}
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "r88ca_feat", "rt_prom", "keyword", false); err != nil {
		t.Fatalf("expected promoteFieldWithOptionsR67 success: %v", err)
	}
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "r88ca_feat", "missing_f", "keyword", true); err != nil {
		t.Fatalf("expected no error when requireSamplePresence finds no field: %v", err)
	}
}

func TestRound88CovA_MemBackend(t *testing.T) {
	t.Parallel()

	row := map[string]any{
		"a":       int64(10),
		"b":       "hi",
		"vec_str": []string{"1.0", "2.0"},
		"vec_emp": []string{},
	}

	// splitTopLevelMulDivModR86 escaped double quote (membackend.go:4273-4275).
	if ops, parts, ok := splitTopLevelMulDivModR86(`"a\"b" * 2`); !ok || len(ops) != 1 || len(parts) != 2 {
		t.Fatalf("unexpected splitTopLevelMulDivModR86: ops=%v parts=%v ok=%v", ops, parts, ok)
	}

	// evalNumericExpr COALESCE last-arg fallback (4614-4616).
	if got := evalNumericExpr(row, "COALESCE(NULL, 99)"); got != 99 {
		t.Fatalf("expected 99 from COALESCE numeric, got %v", got)
	}

	// resolveColumnValueMemoR85 max depth & GREATEST NaN/Inf (4662-4664, 4685).
	if got := resolveColumnValueMemoR85(row, "a", maxMemExprDepthR85+1, nil); got != nil {
		t.Fatalf("expected nil at max depth, got %v", got)
	}
	if got := resolveColumnValue(row, "GREATEST(SQRT(-1))"); got != nil {
		t.Fatalf("expected nil for GREATEST(SQRT(-1)), got %v", got)
	}

	// COALESCE digits & float (5073-5079).
	if got := resolveColumnValue(row, "COALESCE(NULL, 42)"); got != int64(42) {
		t.Fatalf("expected int64(42), got %T(%v)", got, got)
	}
	if got := resolveColumnValue(row, "COALESCE(NULL, 3.14)"); got != 3.14 {
		t.Fatalf("expected 3.14, got %T(%v)", got, got)
	}

	// DATE_FORMAT arithmetic arg (5658-5660) & CHAR_LENGTH (5735-5741).
	if got := resolveColumnValue(row, "DATE_FORMAT(1 + 2, '%Y')"); got != "1970" {
		t.Fatalf("expected 1970 from DATE_FORMAT(1+2), got %v", got)
	}
	if got := resolveColumnValue(row, "CHAR_LENGTH('héllo')"); got != int64(5) {
		t.Fatalf("expected 5 from CHAR_LENGTH, got %v", got)
	}

	// CASE WHEN max depth & missing THEN (6041-6043, 6063-6065, 6076-6078).
	if got := evalCaseWhenBranchValMemoR85(row, "1", maxMemExprDepthR85+1, nil); got != nil {
		t.Fatalf("expected nil branch at max depth, got %v", got)
	}
	if got := evalCaseWhenValueMemoR85(row, "CASE WHEN a = 10 THEN 1 END", maxMemExprDepthR85+1, nil); got != nil {
		t.Fatalf("expected nil case at max depth, got %v", got)
	}
	if got := evalCaseWhenValueMemoR85(row, "CASE WHEN a = 10 END", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil malformed case, got %v", got)
	}

	// hasUnwrappedNullColumnRefMemoR85 max depth, unclosed ST_Distance_Sphere, nil call (6139-6141, 6190-6196).
	if hasUnwrappedNullColumnRefMemoR85(row, "a", maxMemExprDepthR85+1, nil) {
		t.Fatalf("expected false at max depth")
	}
	_ = hasUnwrappedNullColumnRef(row, "ST_Distance_Sphere(1, 2")
	_ = hasUnwrappedNullColumnRef(row, "ST_Distance_Sphere(missing_col, 1, 2, 3)")

	// memArrayMapCastType empty args (6754-6756).
	if ok, _ := memArrayMapCastType("ARRAY_MAP()"); ok {
		t.Fatalf("expected false for empty ARRAY_MAP()")
	}

	// resolveVectorValue malformed IF & memCoerceArrayOfFloat []string vectors (6797-6798, 7683-7695).
	_ = resolveVectorValue(row, "IF(1=1, [1])")
	if v := memCoerceArrayOfFloat(row["vec_str"]); len(v) != 2 || v[0] != 1 || v[1] != 2 {
		t.Fatalf("expected [1 2] from vec_str, got %v", v)
	}
	if v := memCoerceArrayOfFloat(row["vec_emp"]); v != nil {
		t.Fatalf("expected nil from empty []string, got %v", v)
	}

	// memEvalDaysAddR79 arithmetic expr & NaN/Inf (7473-7478).
	if got := memEvalDaysAddR79MemoR85(row, "'2025-01-01 00:00:00'", "1 + 2", 0, newMemExprEvalMemoR85()); got != "2025-01-04 00:00:00.000000" {
		t.Fatalf("unexpected DaysAdd arithmetic: %v", got)
	}
	if got := memEvalDaysAddR79MemoR85(row, "'2025-01-01 00:00:00'", "SQRT(-1)", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil DaysAdd SQRT(-1), got %v", got)
	}

	// memEvalSecondsAdd arithmetic expr NaN/Inf (7582-7584).
	if got := memEvalSecondsAddMemoR85(row, "'2025-01-01 00:00:00'", "SQRT(-1)", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil SecondsAdd SQRT(-1), got %v", got)
	}

	// memEvalTimestampDiff fast-path nil startExpr (7616-7618).
	if got := memEvalTimestampDiffMemoR85(row, "'HOUR'", "missing_ts", "CONVERT_TZ(missing_ts, '+00:00', '+02:00')", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil TimestampDiff missing_ts, got %v", got)
	}

	// resolveTopTermsSemiJoinR80Mem malformed parens (7909-7910).
	inSQL := "x IN (SELECT `_bucket_key` FROM (SELECT 1)"
	if got := resolveTopTermsSemiJoinR80Mem(nil, inSQL); got != inSQL {
		t.Fatalf("expected unchanged SQL on malformed semi-join, got %q", got)
	}
}

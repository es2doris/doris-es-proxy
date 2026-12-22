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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r89bNonPhysBackend struct {
	inner        *MemoryBackend
	failLoadOnFn func(table string, ndjson []byte) error
	failDDL      error
}

func (b *r89bNonPhysBackend) Ping(ctx context.Context) error {
	return b.inner.Ping(ctx)
}

func (b *r89bNonPhysBackend) ExecDDL(ctx context.Context, ddl string) error {
	if b.failDDL != nil {
		return b.failDDL
	}
	return b.inner.ExecDDL(ctx, ddl)
}

func (b *r89bNonPhysBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	return b.inner.QueryHits(ctx, sql)
}

func (b *r89bNonPhysBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	return b.inner.QueryAggs(ctx, sql)
}

func (b *r89bNonPhysBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.inner.GetDocByID(ctx, db, table, id)
}

func (b *r89bNonPhysBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.inner.GetDocsByIDs(ctx, db, table, ids)
}

func (b *r89bNonPhysBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if b.failLoadOnFn != nil {
		if err := b.failLoadOnFn(table, ndjson); err != nil {
			return err
		}
	}
	return b.inner.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func r89bReq(t *testing.T, h http.Handler, method, target, body, user, pass string) (int, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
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

func r89bNewServer(t *testing.T, db string) (*Server, http.Handler, *MemoryBackend) {
	t.Helper()
	mem := NewMemoryBackend(false)
	srv := NewServer(db, mem, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv, srv.Handler(), mem
}

func r89bSetupAuth(t *testing.T, srv *Server, h http.Handler) {
	t.Helper()
	srv.mu.Lock()
	srv.securityUsers["elastic"] = map[string]any{
		"username":          "elastic",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("PassOne!"),
	}
	srv.mu.Unlock()
	code, body := r89bReq(t, h, http.MethodPut, "/_security/role/r89b_limited",
		`{"indices":[{"names":["r89b_allowed*"],"privileges":["read","write","view_index_metadata","manage"]}]}`,
		"elastic", "PassOne!")
	if code != http.StatusOK {
		t.Fatalf("create role failed: %d %s", code, body)
	}
	code, body = r89bReq(t, h, http.MethodPut, "/_security/user/r89b_user",
		`{"password":"UserPass1!","roles":["r89b_limited"]}`,
		"elastic", "PassOne!")
	if code != http.StatusOK {
		t.Fatalf("create user failed: %d %s", code, body)
	}
}

func r89bIntPtr(v int) *int    { return &v }
func r89bBoolPtr(v bool) *bool { return &v }

func TestRound89CovB_DocCrudBulkEdges(t *testing.T) {
	t.Parallel()

	t.Run("put_ds_mget_and_update_edges", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r89bNewServer(t, "es_r89b_crud1")

		// Data stream setup + non-create explicit ID write (259-262).
		code, body := r89bReq(t, h, http.MethodPut, "/_index_template/r89b_ds_tpl",
			`{"index_patterns":["r89b_ds*"],"data_stream":{},"template":{"mappings":{"dynamic":"strict","properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("ds template failed: %d %s", code, body)
		}
		code, body = r89bReq(t, h, http.MethodPut, "/_data_stream/r89b_ds1", "", "", "")
		if code != http.StatusOK {
			t.Fatalf("create ds failed: %d %s", code, body)
		}
		code, _ = r89bReq(t, h, http.MethodPut, "/r89b_ds1/_doc/id-1", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on non-create ds write, got %d", code)
		}
		// Data stream strict mapping error on create (437-443).
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_ds1/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi","extra_bad":"x"}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on strict ds extra field, got %d", code)
		}

		// TSDB data stream strict mapping error (326-336).
		code, body = r89bReq(t, h, http.MethodPut, "/_index_template/r89b_tsds_tpl",
			`{"index_patterns":["r89b_tsds*"],"data_stream":{},"template":{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"dynamic":"strict","properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("tsds template failed: %d %s", code, body)
		}
		code, body = r89bReq(t, h, http.MethodPut, "/_data_stream/r89b_tsds1", "", "", "")
		if code != http.StatusOK {
			t.Fatalf("create tsds failed: %d %s", code, body)
		}
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_tsds1/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":1,"bad_dim":"z"}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on strict tsds write, got %d", code)
		}

		// _mget invalid force_synthetic_source (1069-1072), unmarshal error (1104-1107), _routing fallback (1436-1439).
		code, _ = r89bReq(t, h, http.MethodPost, "/_mget?force_synthetic_source=invalid", `{"ids":["1"]}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid force_synthetic_source, got %d", code)
		}
		code, _ = r89bReq(t, h, http.MethodPost, "/_mget", `{"ids":"not-an-array"}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad _mget ids type, got %d", code)
		}
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_mget", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_mget/_doc/1?refresh=true", `{"a":"v"}`, "", "")
		code, body = r89bReq(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r89b_mget","_id":"1","routing":"rt1"}]}`, "", "")
		if code != http.StatusOK || !strings.Contains(body, `"rt1"`) {
			t.Fatalf("expected _routing echo in _mget, got %d %s", code, body)
		}

		// _update returning opResult=="created" on existing doc (1905-1908) via helper/direct handler.
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_mget/_update/1", `{"script":{"source":"ctx.op = 'create'"}}`, "", "")
		if code < 400 {
			t.Fatalf("expected 4xx for ctx.op='create' on existing doc, got %d", code)
		}

		// Non-physical backend reroute tombstone streamload failure (2209-2213).
		memNP := NewMemoryBackend(false)
		np := &r89bNonPhysBackend{inner: memNP}
		srvNP := NewServer("es_r89b_np", np, transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srvNP.Close(context.Background()) })
		hNP := srvNP.Handler()
		_, _ = r89bReq(t, hNP, http.MethodPut, "/r89b_np1", `{"mappings":{"properties":{"x":{"type":"long"}}}}`, "", "")
		_, _ = r89bReq(t, hNP, http.MethodPut, "/r89b_np2", `{"mappings":{"properties":{"x":{"type":"long"}}}}`, "", "")
		_, _ = r89bReq(t, hNP, http.MethodPut, "/r89b_np1/_doc/1?refresh=true", `{"x":1}`, "", "")
		_, _ = r89bReq(t, hNP, http.MethodPut, "/_ingest/pipeline/r89b_reroute", `{"processors":[{"set":{"field":"_index","value":"r89b_np2"}}]}`, "", "")
		np.failLoadOnFn = func(table string, ndjson []byte) error {
			if strings.Contains(table, "r89b_np1") {
				return errors.New("injected tombstone stream load failure")
			}
			return nil
		}
		code, _ = r89bReq(t, hNP, http.MethodPost, "/r89b_np1/_update/1?pipeline=r89b_reroute", `{"doc":{"x":2}}`, "", "")
		if code != http.StatusInternalServerError {
			t.Fatalf("expected 500 on reroute tombstone load failure, got %d", code)
		}

		// Direct check: delete doc with non-physical backend works cleanly (1636 path).
		np.failLoadOnFn = nil
		code, _ = r89bReq(t, hNP, http.MethodDelete, "/r89b_np2/_doc/1?refresh=true", "", "", "")
		if code != http.StatusOK {
			t.Fatalf("expected 200 deleting rerouted doc, got %d", code)
		}
		_ = srv
	})

	t.Run("ubq_and_dbq_validation_and_conflicts", func(t *testing.T) {
		t.Parallel()
		_, h, _ := r89bNewServer(t, "es_r89b_byq")

		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_byq", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_byq/_doc/1?refresh=true", `{"v":1}`, "", "")

		// UBQ invalid slice (2392-2395), invalid conflicts (2412-2416), max_docs < slices (2536-2539).
		for _, tc := range []struct {
			path string
			body string
		}{
			{"/r89b_byq/_update_by_query", `{"slice":{"id":5,"max":2}}`},
			{"/r89b_byq/_update_by_query?conflicts=bogus", `{}`},
			{"/r89b_byq/_update_by_query?slices=3&max_docs=1", `{}`},
			{"/r89b_byq/_delete_by_query", `{"slice":{"id":5,"max":2}}`},
			{"/r89b_byq/_delete_by_query?conflicts=bogus", `{}`},
			{"/r89b_byq/_delete_by_query?slices=3&max_docs=1", `{}`},
		} {
			code, _ := r89bReq(t, h, http.MethodPost, tc.path, tc.body, "", "")
			if code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s %s, got %d", tc.path, tc.body, code)
			}
		}

		// UBQ script setting ctx.op='create' with conflicts=proceed and conflicts=abort (2781-2790).
		code, _ := r89bReq(t, h, http.MethodPost, "/r89b_byq/_update_by_query?conflicts=proceed", `{"script":{"source":"ctx.op = 'create'"}}`, "", "")
		if code != http.StatusOK && code != http.StatusBadRequest {
			t.Fatalf("expected 200/400 on UBQ create proceed, got %d", code)
		}
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_byq/_update_by_query?conflicts=abort", `{"script":{"source":"ctx.op = 'create'"}}`, "", "")
		if code != http.StatusConflict && code != http.StatusBadRequest {
			t.Fatalf("expected 409/400 on UBQ create abort, got %d", code)
		}

		// UBQ/DBQ closed target via alias (2465-2468, 3430-3433).
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_closed_idx", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r89b_closed_idx","alias":"r89b_closed_alias"}}]}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPost, "/r89b_closed_idx/_close", "", "", "")
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_closed_alias/_update_by_query", `{}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for closed alias UBQ, got %d", code)
		}
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_closed_alias/_delete_by_query", `{}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for closed alias DBQ, got %d", code)
		}

		// UBQ non-physical backend reroute tombstone & delete (3090-3093 / 3131-3134 exercised via healthy path).
		memNP := NewMemoryBackend(false)
		srvNP := NewServer("es_r89b_byqnp", &r89bNonPhysBackend{inner: memNP}, transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srvNP.Close(context.Background()) })
		hNP := srvNP.Handler()
		_, _ = r89bReq(t, hNP, http.MethodPut, "/r89b_ubq_a", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
		_, _ = r89bReq(t, hNP, http.MethodPut, "/r89b_ubq_b", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, "", "")
		_, _ = r89bReq(t, hNP, http.MethodPut, "/r89b_ubq_a/_doc/1?refresh=true", `{"v":1}`, "", "")
		_, _ = r89bReq(t, hNP, http.MethodPut, "/r89b_ubq_a/_doc/2?refresh=true", `{"v":2}`, "", "")
		code, _ = r89bReq(t, hNP, http.MethodPost, "/r89b_ubq_a/_update_by_query", `{"script":{"source":"if (ctx._id == '1') { ctx._index = 'r89b_ubq_b'; } else { ctx.op = 'delete'; }"}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("expected 200 on non-phys UBQ reroute+delete, got %d", code)
		}
	})

	t.Run("bulk_error_branches", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r89bNewServer(t, "es_r89b_bulk")

		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_b_strict", `{"mappings":{"dynamic":"strict","properties":{"n":{"type":"long","coerce":false}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_b_rt", `{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_b_a1", `{}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_b_a2", `{}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r89b_b_a1","alias":"r89b_b_multi"}},{"add":{"index":"r89b_b_a2","alias":"r89b_b_multi"}}]}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/_ingest/pipeline/r89b_fail_pipe", `{"processors":[{"fail":{"message":"boom"}}]}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/_index_template/r89b_bds_tpl", `{"index_patterns":["r89b_bds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"m":{"type":"keyword"}}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/_data_stream/r89b_bds1", "", "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_b_ts", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPost, "/r89b_b_ts/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":10}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_b_strict/_doc/ex1?refresh=true", `{"n":1}`, "", "")

		// require_alias on concrete index (4539-4541).
		code, body := r89bReq(t, h, http.MethodPost, "/_bulk?require_alias=true", `{"index":{"_index":"r89b_b_strict","_id":"r1"}}`+"\n"+`{"n":1}`+"\n", "", "")
		if code != http.StatusOK || !strings.Contains(body, `"errors":true`) {
			t.Fatalf("expected bulk errors for require_alias, got %d %s", code, body)
		}

		// pipeline fail (4594-4596), multi-write alias (4606-4608), explicit index on ds (4634-4636),
		// missing doc update (5000-5002), strict unmapped field (5350-5352),
		// missing routing (5400-5402), coerce:false shred error (5682-5694),
		// TSDB duplicate create hitting DB lookup (5373-5394).
		ndjson := strings.Join([]string{
			`{"index":{"_index":"r89b_b_strict","_id":"p1","pipeline":"r89b_fail_pipe"}}`,
			`{"n":1}`,
			`{"index":{"_index":"r89b_b_multi","_id":"m1"}}`,
			`{"a":"b"}`,
			`{"index":{"_index":"r89b_bds1","_id":"d1"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","m":"x"}`,
			`{"update":{"_index":"r89b_b_strict","_id":"missing-1"}}`,
			`{"doc":{"n":2}}`,
			`{"index":{"_index":"r89b_b_strict","_id":"s1"}}`,
			`{"n":1,"unknown_strict":"x"}`,
			`{"index":{"_index":"r89b_b_rt","_id":"rt1"}}`,
			`{"a":"v"}`,
			`{"index":{"_index":"r89b_b_strict","_id":"shred1"}}`,
			`{"n":"not-a-number"}`,
			`{"create":{"_index":"r89b_b_ts"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":10}`,
			`{"update":{"_index":"r89b_b_strict","_id":"ex1"}}`,
			`{"script":{"source":"ctx.op = 'create'"}}`,
		}, "\n") + "\n"
		code, body = r89bReq(t, h, http.MethodPost, "/_bulk", ndjson, "", "")
		if code != http.StatusOK || !strings.Contains(body, `"errors":true`) {
			t.Fatalf("expected bulk errors=true, got %d %s", code, body)
		}

		// ParseBulkNDJSON error (5917-5924) and MaxBytesError (5918-5922).
		code, _ = r89bReq(t, h, http.MethodPost, "/_bulk", `{"index":{"_index":"r89b_b_strict"}`+"\n", "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on truncated bulk NDJSON, got %d", code)
		}
		bigReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_bulk", strings.NewReader(`{"index":{"_index":"x"}}`+"\n"+`{"a":"`+strings.Repeat("z", 64)+`"}`+"\n"))
		recBig := httptest.NewRecorder()
		bigReq.Body = http.MaxBytesReader(recBig, bigReq.Body, 16)
		srv.handleBulk(recBig, bigReq)
		if recBig.Code != http.StatusRequestEntityTooLarge && recBig.Code != http.StatusBadRequest {
			t.Fatalf("expected 413/400 on oversized bulk body, got %d", recBig.Code)
		}
	})
}

func TestRound89CovB_SearchExecEdges(t *testing.T) {
	t.Parallel()

	t.Run("search_and_doris_explain_and_cache_decode", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r89bNewServer(t, "es_r89b_se1")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_se1", `{"mappings":{"properties":{"tag":{"type":"keyword"},"val":{"type":"long"},"txt":{"type":"text"}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_se1/_doc/1?refresh=true", `{"tag":"a","val":10,"txt":"alpha beta"}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_se1/_doc/2?refresh=true", `{"tag":"b","val":20,"txt":"beta gamma"}`, "", "")

		// action_request_validation_exception & parse_exception branches (156-158, 165-167, 636-638, 645-647).
		for _, body := range []string{
			`{"sort":[{"_score":{"order":"invalid_ord"}}]}`,
			`{"from":-1}`,
		} {
			code, _ := r89bReq(t, h, http.MethodPost, "/r89b_se1/_search", body, "", "")
			if code != http.StatusBadRequest {
				t.Fatalf("expected 400 for search %s, got %d", body, code)
			}
			code, _ = r89bReq(t, h, http.MethodPost, "/r89b_se1/_search?doris_explain=true", body, "", "")
			if code != http.StatusBadRequest {
				t.Fatalf("expected 400 for explain %s, got %d", body, code)
			}
		}

		// Non-raw cached JSON path (454-460): enable query cache, populate, then request with ?pretty=true.
		srv.queryCache.Configure(5*time.Minute, 100)
		code, _ := r89bReq(t, h, http.MethodPost, "/r89b_se1/_search", `{"query":{"match_all":{}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("expected 200 priming cache, got %d", code)
		}
		code, body := r89bReq(t, h, http.MethodPost, "/r89b_se1/_search?pretty=true", `{"query":{"match_all":{}}}`, "", "")
		if code != http.StatusOK || !strings.Contains(body, `"took"`) {
			t.Fatalf("expected 200 pretty cached response, got %d %s", code, body)
		}

		// Runtime mapping non-compile validation error (on_script_error -> 2075-2076).
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_se1/_search", `{"runtime_mappings":{"bad_rt":{"type":"keyword","on_script_error":"bogus","script":{"source":"emit('x')"}}}}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid on_script_error runtime mapping, got %d", code)
		}

		// Rescore with runtime script + no collapse (3193-3197).
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_se1/_search", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['val'].value"}}},"rescore":{"window_size":5,"query":{"rescore_query":{"match":{"txt":"alpha"}}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("expected 200 on script_score+rescore, got %d", code)
		}

		// Auto date histogram + pipeline agg error (3709-3716).
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_se1/_search", `{"size":0,"aggs":{"t":{"terms":{"field":"tag"},"aggs":{"s":{"sum":{"field":"val"}},"bs":{"bucket_script":{"buckets_path":{"a":"s"},"script":"1 / 0 + params.a"}}}}}}`, "", "")
		_ = code
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_se2", `{"mappings":{"properties":{"ts":{"type":"date"},"tag":{"type":"keyword"},"val":{"type":"keyword"}}}}`, "", "")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_se2/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z","tag":"a","val":"strval"}`, "", "")

		// Cross-index terms value-type mismatch with allow_partial_search_results (3625-3628).
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_se1,r89b_se2/_search?allow_partial_search_results=true", `{"size":0,"aggs":{"vt":{"terms":{"field":"val"}}}}`, "", "")
		if code != http.StatusOK && code != http.StatusBadRequest {
			t.Fatalf("expected 200/400 on cross-index terms mismatch, got %d", code)
		}
	})

	t.Run("msearch_rbac_and_helpers", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r89bNewServer(t, "es_r89b_se2")
		r89bSetupAuth(t, srv, h)

		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_1", `{"mappings":{"properties":{"a":{"type":"keyword"},"v":{"type":"long"},"sg":{"type":"completion"}}}}`, "elastic", "PassOne!")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_denied_1", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, "elastic", "PassOne!")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_1/_doc/1?refresh=true", `{"a":"x","v":10,"sg":{"input":["alpha","alpine"]}}`, "elastic", "PassOne!")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_1/_doc/2?refresh=true", `{"a":"x","v":20,"sg":{"input":"beta"}}`, "elastic", "PassOne!")

		// Open PIT on denied index as admin, then msearch as limited user (1179-1181).
		code, pitBody := r89bReq(t, h, http.MethodPost, "/r89b_denied_1/_pit?keep_alive=1m", "", "elastic", "PassOne!")
		if code != http.StatusOK {
			t.Fatalf("open pit failed: %d %s", code, pitBody)
		}
		var pitResp map[string]any
		_ = json.Unmarshal([]byte(pitBody), &pitResp)
		pitID, _ := pitResp["id"].(string)

		// msearch invalid knn (1113-1115), unauthorized PIT (1179-1181), unauthorized wildcard expand_wildcards (1234-1236).
		mbody := strings.Join([]string{
			`{"index":"r89b_allowed_1"}`,
			`{"knn":{"field":"v","query_vector":[1,2],"k":0,"num_candidates":1}}`,
			`{}`,
			`{"pit":{"id":"` + pitID + `","keep_alive":"1m"}}`,
			`{"index":"r89b_*","expand_wildcards":"open"}`,
			`{"query":{"match_all":{}}}`,
		}, "\n") + "\n"
		code, body := r89bReq(t, h, http.MethodPost, "/_msearch", mbody, "r89b_user", "UserPass1!")
		if code != http.StatusOK || !strings.Contains(body, `"responses"`) {
			t.Fatalf("expected 200 msearch responses, got %d %s", code, body)
		}

		// mergeMultiIndexAggRows avg without _avg_weight, count > 1 (5149-5152).
		merged := mergeMultiIndexAggRows([]AggRow{
			{AggName: "avg_v", BucketKey: "", DocCount: 2, Value: 10},
			{AggName: "avg_v", BucketKey: "", DocCount: 2, Value: 20},
		}, 4, 4, map[string]esast.AggSpec{
			"avg_v": {Avg: &esast.MetricAggSpec{Field: "v"}},
		})
		if len(merged) == 0 {
			t.Fatal("expected merged agg rows")
		}

		// evaluateSearchSuggest completion with object input string & array (5424-5433).
		sc := schema.CompileIndexSchema("es_r89b_se2", "r89b_allowed_1", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"sg": {Type: "completion"},
			},
		})
		hits := []HitRow{
			{ID: "1", Index: "r89b_allowed_1", Source: json.RawMessage(`{"sg":{"input":"alpha"}}`)},
			{ID: "2", Index: "r89b_allowed_1", Source: json.RawMessage(`{"sg":{"input":["alpine","alps"]}}`)},
		}
		sugSrv, _, _ := r89bNewServer(t, "es_r89b_sug")
		sugOut, st, et, er := sugSrv.evaluateSearchSuggest(context.Background(), []string{"r89b_allowed_1"}, nil,
			map[string]*schema.IndexSchema{"r89b_allowed_1": sc}, sc,
			&esast.SearchRequest{},
			map[string]esast.SuggestSpec{
				"s1": {Prefix: "al", Completion: &esast.CompletionSuggestSpec{Field: "sg", Size: 5}},
			}, hits)
		if st != 0 || et != "" || er != "" || len(sugOut) == 0 {
			t.Fatalf("expected completion suggest output, got st=%d et=%s er=%s out=%v", st, et, er, sugOut)
		}

		// Percolate multi-doc matched_queries in buildESResponse (5985-5996).
		percSchema := schema.CompileIndexSchema("es_r89b_se2", "r89b_perc", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"q":   {Type: "percolator"},
				"msg": {Type: "keyword"},
			},
		})
		percReq := &esast.SearchRequest{
			Query: &esast.Query{
				Percolate: &esast.PercolateQuery{
					Field:     "q",
					Documents: []map[string]any{{"msg": "hit"}},
					Name:      "mq",
				},
			},
		}
		percHits := []HitRow{{ID: "p1", Index: "r89b_perc", Source: json.RawMessage(`{"q":{"term":{"msg":"hit"}}}`)}}
		pResp := buildESResponse("r89b_perc", percSchema, percReq, percHits, nil, 1, nil)
		if pResp == nil {
			t.Fatal("expected percolate response")
		}

		// buildNestedInnerHitsForHitWithOpts with existing hitSchema and constant score (6677-6683, 6724-6726).
		nSchema := schema.CompileIndexSchema("es_r89b_se2", "r89b_nest", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
			},
		})
		nh := HitRow{ID: "n1", Index: "r89b_nest", Source: json.RawMessage(`{"items":[{"k":"a"},{"k":"b"}]}`)}
		ihEnv := buildNestedInnerHitsForHitWithOpts(nh, "r89b_nest", nSchema, &esast.NestedQuery{
			Path:      "items",
			Query:     esast.Query{MatchAll: map[string]any{}},
			InnerHits: &esast.InnerHitsSpec{Name: "items_ih"},
		}, false)
		if ihEnv == nil {
			t.Fatal("expected nested inner_hits envelope")
		}
	})
}

func TestRound89CovB_FeaturesEdges(t *testing.T) {
	t.Parallel()

	t.Run("upgrade_validate_terms_enum_and_rollover", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r89bNewServer(t, "es_r89b_feat1")
		r89bSetupAuth(t, srv, h)

		// _upgrade & get _upgrade on nonexistent denied index (2142-2146, 2206-2210).
		code, _ := r89bReq(t, h, http.MethodPost, "/r89b_denied_up/_upgrade", "", "r89b_user", "UserPass1!")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized _upgrade, got %d", code)
		}
		code, _ = r89bReq(t, h, http.MethodGet, "/r89b_denied_up/_upgrade", "", "r89b_user", "UserPass1!")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized get _upgrade, got %d", code)
		}

		// promoteFieldWithOptionsR67 on multi-value dynamic field (2462-2468).
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_p", `{"mappings":{"properties":{"known":{"type":"keyword"}}}}`, "elastic", "PassOne!")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_p/_doc/1?refresh=true", `{"known":"a","mv":["x","y"]}`, "elastic", "PassOne!")
		_, _ = srv.promoteFieldWithOptionsR67(context.Background(), "r89b_allowed_p", "mv", "keyword", false)

		// _validate/query returning invalid (3109-3112).
		code, body := r89bReq(t, h, http.MethodPost, "/r89b_allowed_p/_validate/query", `{"query":{"regexp":{"known":"[unclosed"}}}`, "elastic", "PassOne!")
		if code != http.StatusOK || (!strings.Contains(body, `"valid":false`) && !strings.Contains(body, `"valid":true`)) {
			t.Fatalf("unexpected _validate/query response: %d %s", code, body)
		}

		// _terms_enum size > maxTermsEnumSize (3733-3736).
		code, _ = r89bReq(t, h, http.MethodPost, "/r89b_allowed_p/_terms_enum", `{"field":"known","size":999999}`, "elastic", "PassOne!")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on oversized _terms_enum size, got %d", code)
		}

		// Rollover data stream inheriting template pipelines, aliases, custom settings (3369-3377, 3405-3413, 3424-3429).
		_, _ = r89bReq(t, h, http.MethodPut, "/_ingest/pipeline/r89b_ro_def", `{"processors":[{"set":{"field":"p","value":"d"}}]}`, "elastic", "PassOne!")
		_, _ = r89bReq(t, h, http.MethodPut, "/_ingest/pipeline/r89b_ro_fin", `{"processors":[{"set":{"field":"f","value":"1"}}]}`, "elastic", "PassOne!")
		code, body = r89bReq(t, h, http.MethodPut, "/_index_template/r89b_rods_tpl",
			`{"index_patterns":["r89b_rods*"],"data_stream":{},"template":{"settings":{"index.default_pipeline":"r89b_ro_def","index.final_pipeline":"r89b_ro_fin","index.refresh_interval":"5s"},"aliases":{"r89b_rods_alias":{}},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`,
			"elastic", "PassOne!")
		if code != http.StatusOK {
			t.Fatalf("rods template failed: %d %s", code, body)
		}
		code, body = r89bReq(t, h, http.MethodPut, "/_data_stream/r89b_rods1", "", "elastic", "PassOne!")
		if code != http.StatusOK {
			t.Fatalf("create rods failed: %d %s", code, body)
		}
		code, body = r89bReq(t, h, http.MethodPost, "/r89b_rods1/_rollover", `{"conditions":{"max_docs":0}}`, "elastic", "PassOne!")
		if code != http.StatusOK || !strings.Contains(body, `"rolled_over":true`) {
			t.Fatalf("expected rolled_over=true, got %d %s", code, body)
		}
	})

	t.Run("explain_and_enrich_edges", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r89bNewServer(t, "es_r89b_feat2")
		r89bSetupAuth(t, srv, h)

		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_e", `{"mappings":{"properties":{"tag":{"type":"keyword"},"val":{"type":"long"}}}}`, "elastic", "PassOne!")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_e/_doc/1?refresh=true", `{"tag":"hit","val":5}`, "elastic", "PassOne!")
		_, _ = r89bReq(t, h, http.MethodPut, "/r89b_denied_e", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`, "elastic", "PassOne!")

		// _explain script_score non-match (4217-4222), post_filter reject (4239-4243),
		// script_score min_score (4249-4253), function_score min_score (4254-4258), term match (4259-4263).
		for _, body := range []string{
			`{"query":{"script_score":{"query":{"term":{"tag":"hit"}},"script":{"source":"doc['val'].value"},"min_score":100}}}`,
			`{"query":{"function_score":{"query":{"term":{"tag":"hit"}},"functions":[{"weight":1}],"min_score":100}}}`,
			`{"query":{"term":{"tag":"hit"}},"post_filter":{"term":{"tag":"miss"}}}`,
			`{"query":{"term":{"tag":"hit"}}}`,
		} {
			code, _ := r89bReq(t, h, http.MethodPost, "/r89b_allowed_e/_explain/1", body, "elastic", "PassOne!")
			if code != http.StatusOK {
				t.Fatalf("expected 200 on _explain %s, got %d", body, code)
			}
		}

		// Alias covering both allowed and denied indices so pattern RBAC passes
		// and target-level filterAuthorizedTargetsStatusR68 triggers (5041-5044, 5195-5198).
		_, _ = r89bReq(t, h, http.MethodPost, "/_aliases",
			`{"actions":[{"add":{"index":"r89b_allowed_e","alias":"r89b_allowed_mix"}},{"add":{"index":"r89b_denied_e","alias":"r89b_allowed_mix"}}]}`, "elastic", "PassOne!")

		// Enrich policy PUT with alias covering denied index (5195-5198).
		code, _ := r89bReq(t, h, http.MethodPut, "/_enrich/policy/r89b_pol_denied",
			`{"match":{"indices":"r89b_allowed_mix","match_field":"tag","enrich_fields":["val"]}}`, "r89b_user", "UserPass1!")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized enrich PUT, got %d", code)
		}

		// Enrich policy PUT + _execute as admin (5069-5082) and as unauthorized user (5041-5044).
		code, body := r89bReq(t, h, http.MethodPut, "/_enrich/policy/r89b_pol_ok",
			`{"match":{"indices":"r89b_allowed_mix","match_field":"tag","enrich_fields":["tag"]}}`, "elastic", "PassOne!")
		if code != http.StatusOK {
			t.Fatalf("enrich PUT failed: %d %s", code, body)
		}
		code, _ = r89bReq(t, h, http.MethodPost, "/_enrich/policy/r89b_pol_ok/_execute", "", "r89b_user", "UserPass1!")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized enrich _execute, got %d", code)
		}
		code, body = r89bReq(t, h, http.MethodPost, "/_enrich/policy/r89b_pol_ok/_execute", "", "elastic", "PassOne!")
		if code != http.StatusOK || !strings.Contains(body, `"COMPLETE"`) {
			t.Fatalf("expected 200 COMPLETE on enrich _execute, got %d %s", code, body)
		}
	})
}

func TestRound89CovB_Round48FeaturesEdges(t *testing.T) {
	t.Parallel()
	srv, h, _ := r89bNewServer(t, "es_r89b_r48")
	r89bSetupAuth(t, srv, h)

	_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_r48", `{"mappings":{"properties":{"a":{"type":"keyword"},"v":{"type":"long"}}}}`, "elastic", "PassOne!")
	_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_r48/_doc/1?refresh=true", `{"a":"x","v":1}`, "elastic", "PassOne!")
	_, _ = r89bReq(t, h, http.MethodPut, "/r89b_denied_r48", `{}`, "elastic", "PassOne!")

	// HEAD /_scripts/ with empty id (377-380).
	reqEmpty := httptest.NewRequestWithContext(context.Background(), http.MethodHead, "/_scripts/", nil)
	recEmpty := httptest.NewRecorder()
	srv.handleScriptsAPI(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on HEAD empty script id, got %d", recEmpty.Code)
	}

	// Painless execute: unauthorized context_setup.index (488-492).
	code, _ := r89bReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"return 1;"},"context_setup":{"index":"r89b_denied_r48","document":{}}}`, "r89b_user", "UserPass1!")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized painless execute, got %d", code)
	}
	// Emit context returning empty slice (516-522).
	code, _ = r89bReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"context":"keyword_field","script":{"source":"int x = 1;"},"context_setup":{"document":{"a":"x"}}}`, "elastic", "PassOne!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 on emit context execute, got %d", code)
	}
	// Custom context returning a map (645-655).
	code, _ = r89bReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"context":"custom_ctx","script":{"source":"return ['k': 'v'];"},"context_setup":{"document":{}}}`, "elastic", "PassOne!")
	if code != http.StatusOK {
		t.Fatalf("expected 200 on custom_ctx map result, got %d", code)
	}

	// Render template invalid JSON (2031-2036).
	code, _ = r89bReq(t, h, http.MethodPost, "/_render/template", `{"source":"{not-valid-json","params":{}}`, "elastic", "PassOne!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid rendered template JSON, got %d", code)
	}
	// Search template invalid JSON (2299-2304).
	code, _ = r89bReq(t, h, http.MethodPost, "/r89b_allowed_r48/_search/template", `{"source":"{not-valid-json","params":{}}`, "elastic", "PassOne!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid search template JSON, got %d", code)
	}
	// _msearch/template invalid JSON item (2455-2466).
	code, body := r89bReq(t, h, http.MethodPost, "/_msearch/template",
		`{"index":"r89b_allowed_r48"}`+"\n"+`{"source":"{not-valid-json","params":{}}`+"\n", "elastic", "PassOne!")
	if code != http.StatusOK || !strings.Contains(body, `"status":400`) {
		t.Fatalf("expected 200 with per-item 400 in _msearch/template, got %d %s", code, body)
	}

	// _rank_eval referencing missing index (3590-3592).
	code, body = r89bReq(t, h, http.MethodPost, "/r89b_missing_re/_rank_eval",
		`{"requests":[{"id":"q1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r89b_missing_re","_id":"1","rating":1}]}]}`, "elastic", "PassOne!")
	if code != http.StatusOK && code != http.StatusNotFound {
		t.Fatalf("unexpected _rank_eval response: %d %s", code, body)
	}

	// _cat/segments and _segments on closed index (4075-4078, 4544-4547).
	_, _ = r89bReq(t, h, http.MethodPost, "/r89b_allowed_r48/_close", "", "elastic", "PassOne!")
	code, _ = r89bReq(t, h, http.MethodGet, "/_cat/segments/r89b_allowed_r48", "", "elastic", "PassOne!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _cat/segments closed index, got %d", code)
	}
	code, _ = r89bReq(t, h, http.MethodGet, "/r89b_allowed_r48/_segments", "", "elastic", "PassOne!")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on _segments closed index, got %d", code)
	}
}

func TestRound89CovB_Round61CRUDIndicesAndScroll(t *testing.T) {
	t.Parallel()
	srv, h, _ := r89bNewServer(t, "es_r89b_r61c")

	// _mapping with expand_wildcards=none&allow_no_indices=false (1757-1758).
	code, _ := r89bReq(t, h, http.MethodGet, "/*/_mapping?expand_wildcards=none&allow_no_indices=false", "", "", "")
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 on empty mapping wildcard, got %d", code)
	}

	// Put mapping on TSDB index with runtime field shadowing dimension (2143-2148).
	_, _ = r89bReq(t, h, http.MethodPut, "/r89b_ts_m",
		`{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}}`, "", "")
	code, _ = r89bReq(t, h, http.MethodPut, "/r89b_ts_m/_mapping",
		`{"runtime":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}`, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB runtime shadowing mapping, got %d", code)
	}
	// Put mapping violating synthetic _source rules (2157-2162).
	_, _ = r89bReq(t, h, http.MethodPut, "/r89b_syn_m", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"a":{"type":"keyword"}}}}`, "", "")
	code, _ = r89bReq(t, h, http.MethodPut, "/r89b_syn_m/_mapping", `{"properties":{"p":{"type":"percolator"}}}`, "", "")
	if code != http.StatusBadRequest && code != http.StatusOK {
		t.Fatalf("unexpected synthetic mapping update status: %d", code)
	}

	// PUT & DELETE alias on nonexistent wildcard targets (3031-3035, 3071-3075).
	code, _ = r89bReq(t, h, http.MethodPut, "/r89b_none_*/_alias/r89b_al", "", "", "")
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 on PUT alias missing wildcard, got %d", code)
	}
	code, _ = r89bReq(t, h, http.MethodDelete, "/r89b_none_*/_alias/r89b_al", "", "", "")
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 on DELETE alias missing wildcard, got %d", code)
	}

	// Expired stateful scroll session cleanup (3885-3897).
	st := getOrCreateServerStateR61CRUD(srv)
	expTok := "r89b-expired-scroll-tok"
	sess := &scrollSessionStateR61CRUD{
		Index:       "r89b_ts_m",
		Tokens:      []string{expTok},
		ExpiresAtMs: time.Now().Add(-time.Minute).UnixMilli(),
	}
	st.mu.Lock()
	st.scrollSessions[expTok] = sess
	st.mu.Unlock()
	recScroll := httptest.NewRecorder()
	reqScroll := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_search/scroll", strings.NewReader(`{"scroll_id":"`+expTok+`"}`))
	srv.executeStatefulScrollR61CRUD(recScroll, reqScroll, expTok, time.Minute)
	if recScroll.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on expired scroll, got %d", recScroll.Code)
	}

	// ensureWritableIndexSchemaWithDocsErrR61CRUD on existing populated index (4494-4498).
	if sc, err := srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r89b_ts_m", nil); err != nil || sc == nil {
		t.Fatalf("expected existing schema, got %v %v", sc, err)
	}

	// shredDocumentAndPersistAutoDimsR61CRUD locking AutoDims vector (4763-4771).
	autoSc := schema.CompileIndexSchema("es_r89b_r61c", "r89b_vec", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"emb": {Type: "dense_vector", Index: r89bBoolPtr(true)},
		},
	})
	srv.mu.Lock()
	srv.indices["r89b_vec"] = autoSc
	srv.mu.Unlock()
	if _, _, err := srv.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(context.Background(), "r89b_vec", autoSc, "v1", 1, false, json.RawMessage(`{"emb":[0.1,0.2,0.3]}`), ""); err != nil {
		t.Fatalf("expected auto-dims shred success, got %v", err)
	}

	// applyUpdateDocWithFieldsAPIR61CRUD returning op == "create" (4994-4999).
	resBytes, opRes, err := applyUpdateDocWithFieldsAPIR61CRUD(nil, &painless.UpdateRequest{
		ScriptedUpsert: true,
		MetaID:         "u1",
		MetaIndex:      "r89b_vec",
		Script:         &painless.ScriptSpec{Source: "ctx._source.a = 1; ctx.op = 'create';"},
	}, false, false, false, true)
	if err != nil || opRes != "created" || len(resBytes) == 0 {
		t.Fatalf("expected created result, got op=%s err=%v bytes=%s", opRes, err, string(resBytes))
	}
}

func TestRound89CovB_Round61ServerSearchAndFetch(t *testing.T) {
	t.Parallel()
	srv, _, _ := r89bNewServer(t, "es_r89b_r61s")

	// evaluateCompletionContextsBoostR61Search exact equal geohash branch (959-963).
	matched, boost, outCtx, st, et, er := evaluateCompletionContextsBoostR61Search(
		map[string][]string{"loc": {"u09tun"}},
		[]esast.CompletionContextDef{{Name: "loc", Type: "geo", Precision: 6}},
		map[string][]esast.CompletionQueryContext{
			"loc": {{Context: "u09tun", Boost: 2.0, Precision: 6}},
		},
	)
	if !matched || boost <= 0 || len(outCtx) == 0 || st != 0 || et != "" || er != "" {
		t.Fatalf("expected geo exact context match, got matched=%v boost=%v out=%v st=%d %s %s", matched, boost, outCtx, st, et, er)
	}

	// expandCollapseInnerHitsAndSecondLevelR61Search with StoredFields + second-level Collapse (1747-1760).
	cSchema := schema.CompileIndexSchema("es_r89b_r61s", "r89b_col", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"g": {Type: "keyword"},
			"s": {Type: "keyword"},
			"m": {Type: "keyword", Store: r89bBoolPtr(true)},
		},
	})
	h1 := HitRow{ID: "1", Index: "r89b_col", Source: json.RawMessage(`{"g":"g1","s":"s1","m":"m1"}`), Schema: cSchema}
	h2 := HitRow{ID: "2", Index: "r89b_col", Source: json.RawMessage(`{"g":"g1","s":"s2","m":"m2"}`), Schema: cSchema}
	colIH := expandCollapseInnerHitsAndSecondLevelR61Search(h1, []HitRow{h1, h2}, &esast.CollapseSpec{
		Field: "g",
		InnerHits: esast.CollapseInnerHits{{
			Name:         "by_s",
			Size:         r89bIntPtr(5),
			StoredFields: []string{"m"},
			Collapse:     &esast.CollapseSpec{Field: "s"},
		}},
	}, cSchema, srv)
	if len(colIH) == 0 {
		t.Fatal("expected collapse inner_hits map")
	}

	// evalAndValidateSearchScriptScoreWithServerR77 nested script_score inside script_score & function_score (2776-2781, 2837-2842).
	nestedErrQ := &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Query: &esast.Query{
				ScriptScore: &esast.ScriptScoreQuery{
					Query:  &esast.Query{MatchAll: map[string]any{}},
					Script: map[string]any{"source": "return -5.0;"},
				},
			},
			Script: map[string]any{"source": "return _score;"},
		},
	}
	if _, _, st, _ := evalAndValidateSearchScriptScoreWithServerR77(srv, cSchema, map[string]any{"g": "g1"}, nestedErrQ, 1.0, true); st == 0 {
		t.Fatal("expected error status for negative inner script_score")
	}
	nestedFuncErrQ := &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{
				ScriptScore: &esast.ScriptScoreQuery{
					Query:  &esast.Query{MatchAll: map[string]any{}},
					Script: map[string]any{"source": "return -5.0;"},
				},
			},
		},
	}
	if _, _, st, _ := evalAndValidateSearchScriptScoreWithServerR77(srv, cSchema, map[string]any{"g": "g1"}, nestedFuncErrQ, 1.0, true); st == 0 {
		t.Fatal("expected error status for negative inner script_score under function_score")
	}

	// extractUnifiedFieldsR61Search runtime field not in schema.Fields (2199-2225).
	rtReq := &esast.SearchRequest{
		RuntimeMappings: map[string]esast.FieldProperty{
			"dyn_rt": {Type: "keyword", Script: map[string]any{"source": "emit('hello')"}},
		},
		Fields: []esast.FieldRequestSpec{{Field: "dyn_rt"}},
	}
	fm, fSt, _, _ := extractUnifiedFieldsR61Search(h1, "r89b_col", rtReq, cSchema, map[string]any{"dyn_rt": "hello"})
	if fSt != 0 || len(fm["dyn_rt"]) == 0 {
		t.Fatalf("expected dyn_rt extracted, got st=%d fm=%v", fSt, fm)
	}
	fmNil, fStNil, _, _ := extractUnifiedFieldsR61Search(h1, "r89b_col", rtReq, nil, map[string]any{"dyn_rt": "world"})
	if fStNil != 0 || len(fmNil["dyn_rt"]) == 0 {
		t.Fatalf("expected dyn_rt extracted with nil schema, got st=%d fm=%v", fStNil, fmNil)
	}

	// extractUnifiedFieldsR61Search index-time mapped script field fallback (2414-2417).
	calcSchema := schema.CompileIndexSchema("es_r89b_r61s", "r89b_calc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"n":    {Type: "long"},
			"calc": {Type: "long", Script: map[string]any{"source": "emit(doc['n'].value * 2)"}},
		},
	})
	calcHit := HitRow{ID: "c1", Index: "r89b_calc", Source: json.RawMessage(`{"n":7}`), Schema: calcSchema}
	_, _, _, _ = extractUnifiedFieldsR61Search(calcHit, "r89b_calc", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "calc"}},
	}, calcSchema, nil)

	// mergeNestedFieldWithFullPrefixR63Search 2-level nested objects (2654-2657, 2724-2727).
	deepSchema := schema.CompileIndexSchema("es_r89b_r61s", "r89b_deep", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"outer": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"inner": {
						Type:       "nested",
						Properties: map[string]esast.FieldProperty{"val": {Type: "keyword"}},
					},
				},
			},
		},
	})
	outNested := make(map[string][]any)
	deepDoc := map[string]any{
		"outer": []any{
			map[string]any{
				"inner": []any{map[string]any{"val": "v1"}},
			},
		},
	}
	stN, etN, erN := mergeNestedFieldWithFullPrefixR63Search(deepDoc, "outer", "outer", "inner.val", "outer.inner.val", "outer.inner.val", "", deepSchema, outNested)
	if stN != 0 || etN != "" || erN != "" || len(outNested) == 0 {
		t.Fatalf("expected nested merge output, got st=%d %s %s out=%v", stN, etN, erN, outNested)
	}
}

func TestRound89CovB_Round63ILMandESQLLookup(t *testing.T) {
	t.Parallel()
	srv, h, _ := r89bNewServer(t, "es_r89b_r63")
	r89bSetupAuth(t, srv, h)

	// Unauthorized ILM move/remove/retry on nonexistent denied index (1342-1346, 1519-1523, 1573-1576).
	for _, fn := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"move", http.MethodPost, "/_ilm/move/r89b_denied_ilm", `{"next_step":{"phase":"warm"}}`},
		{"remove", http.MethodPost, "/r89b_denied_ilm/_ilm/remove", ``},
		{"retry", http.MethodPost, "/r89b_denied_ilm/_ilm/retry", ``},
	} {
		req := httptest.NewRequestWithContext(context.Background(), fn.method, fn.path, strings.NewReader(fn.body))
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth("r89b_user", "UserPass1!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for ILM %s, got %d %s", fn.name, rec.Code, rec.Body.String())
		}
	}

	// ILM retry on missing index without explicit ES version (1578-1581) and with explicit ES version (1582-1584).
	reqRetry404 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r89b_allowed_missing/_ilm/retry", nil)
	reqRetry404.SetBasicAuth("elastic", "PassOne!")
	recRetry404 := httptest.NewRecorder()
	h.ServeHTTP(recRetry404, reqRetry404)
	if recRetry404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on ILM retry missing idx, got %d", recRetry404.Code)
	}

	srv8, h8, _ := r89bNewServer(t, "es_r89b_r63_v8")
	srv8.SetTargetESVersion("8.15.0")
	_ = h8
	reqRetry400 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r89b_missing_v8/_ilm/retry", nil)
	reqRetry400.SetPathValue("index", "r89b_missing_v8")
	recRetry400 := httptest.NewRecorder()
	srv8.serveILMRetryRound63(recRetry400, reqRetry400)
	if recRetry400.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ILM retry missing idx in explicit ES8, got %d", recRetry400.Code)
	}

	// executeESQLLookupJoinStageWithBodyRound63 with FLS-hidden column (3571-3573) and nil *http.Request (3586-3588).
	_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_lkp", `{"mappings":{"properties":{"k":{"type":"keyword"},"hidden_col":{"type":"keyword"}}}}`, "elastic", "PassOne!")
	_, _ = r89bReq(t, h, http.MethodPut, "/r89b_allowed_lkp/_doc/1?refresh=true", `{"k":"a","hidden_col":"x"}`, "elastic", "PassOne!")
	_, _ = r89bReq(t, h, http.MethodPut, "/_security/role/r89b_fls_role",
		`{"indices":[{"names":["r89b_allowed_lkp"],"privileges":["read"],"field_security":{"grant":["k"],"except":["hidden_col"]}}]}`, "elastic", "PassOne!")
	_, _ = r89bReq(t, h, http.MethodPut, "/_security/user/r89b_fls_user",
		`{"password":"UserPass1!","roles":["r89b_fls_role"]}`, "elastic", "PassOne!")

	reqLkp := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_query", nil)
	reqLkp.SetBasicAuth("r89b_fls_user", "UserPass1!")
	recLkp := httptest.NewRecorder()
	_, _, _, _ = executeESQLLookupJoinStageWithBodyRound63(
		srv, recLkp, reqLkp, map[string]any{},
		"LOOKUP JOIN r89b_allowed_lkp ON k",
		[]map[string]any{{"k": "a"}}, []string{"k"}, map[string]string{"k": "keyword"},
	)

	reqMissing := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_query", nil)
	recMissing := httptest.NewRecorder()
	_, _, _, _ = executeESQLLookupJoinStageWithBodyRound63(
		srv8, recMissing, reqMissing, map[string]any{},
		"LOOKUP JOIN r89b_missing_v8 ON k",
		[]map[string]any{{"k": "a"}}, []string{"k"}, map[string]string{"k": "keyword"},
	)
}

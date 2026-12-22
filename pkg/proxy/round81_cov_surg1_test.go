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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type errBodyReaderR81S1 struct {
	err error
}

func (r *errBodyReaderR81S1) Read(_ []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	return 0, errors.New("forced read error r81s1")
}

func (r *errBodyReaderR81S1) Close() error { return nil }

type faultBackendR81S1 struct {
	*MemoryBackend
	mu               sync.Mutex
	failPing         bool
	failExecDDL      bool
	failStreamLoad   bool
	failGetDoc       bool
	failGetDocs      bool
	failQueryHits    bool
	failQueryAggs    bool
	failDeleteBefore bool
	queryHitsFn      func(sqlStr string) ([]HitRow, error)
}

func (b *faultBackendR81S1) Ping(ctx context.Context) error {
	b.mu.Lock()
	fail := b.failPing
	b.mu.Unlock()
	if fail {
		return errors.New("injected ping error r81s1")
	}
	return b.MemoryBackend.Ping(ctx)
}

func (b *faultBackendR81S1) ExecDDL(ctx context.Context, ddl string) error {
	b.mu.Lock()
	fail := b.failExecDDL
	b.mu.Unlock()
	if fail {
		return errors.New("injected exec ddl error r81s1")
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *faultBackendR81S1) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	b.mu.Lock()
	fail := b.failStreamLoad
	b.mu.Unlock()
	if fail {
		return errors.New("injected stream load error r81s1")
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (b *faultBackendR81S1) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	fail := b.failGetDoc
	b.mu.Unlock()
	if fail {
		return nil, false, errors.New("injected get doc error r81s1")
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *faultBackendR81S1) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	b.mu.Lock()
	fail := b.failGetDocs
	b.mu.Unlock()
	if fail {
		return nil, errors.New("injected get docs error r81s1")
	}
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func (b *faultBackendR81S1) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	fn := b.queryHitsFn
	fail := b.failQueryHits
	b.mu.Unlock()
	if fn != nil {
		return fn(sqlStr)
	}
	if fail {
		return nil, errors.New("injected query hits error r81s1")
	}
	return b.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (b *faultBackendR81S1) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	b.mu.Lock()
	fail := b.failQueryAggs
	b.mu.Unlock()
	if fail {
		return nil, errors.New("injected query aggs error r81s1")
	}
	return b.MemoryBackend.QueryAggs(ctx, sqlStr)
}

func (b *faultBackendR81S1) DeleteDocsByIDsBeforeR79(ctx context.Context, db, table string, ids []string, cutoff time.Time) error {
	b.mu.Lock()
	fail := b.failDeleteBefore
	b.mu.Unlock()
	if fail {
		return errors.New("injected delete before error r81s1")
	}
	return b.MemoryBackend.DeleteDocsByIDsBeforeR79(ctx, db, table, ids, cutoff)
}

type mockShadowRoundTripperR81S1 func(*http.Request) (*http.Response, error)

func (f mockShadowRoundTripperR81S1) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type trackingRespWriterR81S1 struct {
	hdr    http.Header
	code   int
	body   bytes.Buffer
	writes int
}

func newTrackingRespWriterR81S1() *trackingRespWriterR81S1 {
	return &trackingRespWriterR81S1{hdr: make(http.Header)}
}

func (w *trackingRespWriterR81S1) Header() http.Header { return w.hdr }

func (w *trackingRespWriterR81S1) WriteHeader(statusCode int) {
	if w.code == 0 {
		w.code = statusCode
	}
}

func (w *trackingRespWriterR81S1) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	w.writes++
	return w.body.Write(b)
}

func basicHdrR81S1(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func doHTTPR81S1(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&doc)
	return rec.Code, doc, raw
}

func doDirectR81S1(
	t *testing.T,
	fn http.HandlerFunc,
	method, path string,
	body io.Reader,
	pathVals map[string]string,
	hdrs map[string]string,
	principal *securityPrincipalR67,
) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if principal != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), principal))
	}
	rec := httptest.NewRecorder()
	fn(rec, req)
	raw := rec.Body.String()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&doc)
	return rec.Code, doc, raw
}

func TestRound81S1_BulkValidationAndPaths(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	bk := &faultBackendR81S1{MemoryBackend: mb}
	srv := NewServer("es_r81s1_bulk", bk, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.SetAuth("elastic", "AdminPass1!", "")
	h := srv.Handler()
	adminHdr := basicHdrR81S1("elastic", "AdminPass1!")

	// 1. parseBulkRequestPayloadR74 MaxBytesError & ParseBulkNDJSON error
	recMax := httptest.NewRecorder()
	reqMax := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(recMax, io.NopCloser(strings.NewReader(`{"index":{"_index":"r81_b"}}`+"\n"+`{"a":"longvalue"}`+"\n")), 8))
	reqMax = reqMax.WithContext(reqWithSecurityPrincipalR72(reqMax.Context(), &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}))
	if _, _, _, ok := srv.parseBulkRequestPayloadR74(recMax, reqMax, ""); ok || recMax.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on MaxBytesReader bulk payload, got %d %s", recMax.Code, recMax.Body.String())
	}

	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_bulk", "{bad_action_json\n", adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed bulk line, got %d %s", code, raw)
	}

	// Setup indices, pipelines, aliases, data stream, and restricted RBAC user
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_idx", `{
		"mappings":{
			"properties":{
				"title":{"type":"keyword"},
				"tag":{"type":"keyword"},
				"n":{"type":"long"}
			}
		}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_b_idx: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_dst", `{"mappings":{"properties":{"title":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_b_dst: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_closed", `{"mappings":{"properties":{"title":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_b_closed: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_b_closed/_close", "", adminHdr); code != http.StatusOK {
		t.Fatalf("close r81_b_closed: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_blocked", `{"mappings":{"properties":{"title":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_b_blocked: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_blocked/_settings", `{"index.blocks.write":true}`, adminHdr); code != http.StatusOK {
		t.Fatalf("block write r81_b_blocked: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_nosrc", `{"mappings":{"_source":{"enabled":false},"properties":{"title":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_b_nosrc: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_rtreq", `{"mappings":{"_routing":{"required":true},"properties":{"title":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_b_rtreq: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_b_tsdb: %d %s", code, raw)
	}

	// Alias with filter
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_idx/_alias/r81_b_al", `{"filter":{"term":{"tag":"keep"}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create alias: %d %s", code, raw)
	}

	// Data stream with failure store enabled
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_index_template/r81_b_ds_tpl", `{
		"index_patterns":["r81_b_ds*"],
		"data_stream":{"failure_store":{"enabled":true}},
		"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create ds tpl: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_data_stream/r81_b_ds1", "", adminHdr); code != http.StatusOK {
		t.Fatalf("create ds: %d %s", code, raw)
	}

	// Pipelines: dynamic_templates, drop, reroute
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_ingest/pipeline/r81_dt_pipe", `{"processors":[{"set":{"field":"_dynamic_templates","value":{"dyn_f":"keyword"}}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create dt pipe: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_ingest/pipeline/r81_drop_pipe", `{"processors":[{"drop":{}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create drop pipe: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_ingest/pipeline/r81_reroute_pipe", `{"processors":[{"set":{"field":"_index","value":"r81_b_dst"}},{"set":{"field":"_id","value":"rerouted1"}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create reroute pipe: %d %s", code, raw)
	}

	// Role without auto_put_mapping (create_doc only, no write/index/create/manage/auto_configure)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/role/r81_no_autput", `{"indices":[{"names":["r81_b_*"],"privileges":["create_doc","read"],"allow_restricted_indices":false}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create no_autput role: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/user/r81_noaut", `{"password":"UserPass1!","roles":["r81_no_autput"]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create noaut user: %d %s", code, raw)
	}

	// Seed documents
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_idx/_doc/seed1?refresh=true", `{"title":"s1","tag":"keep","n":1}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed1: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_idx/_doc/other_part?refresh=true", `{"title":"s2","tag":"drop","n":2}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed other_part: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_b_idx/_doc/reroute_src?refresh=true", `{"title":"rr","tag":"keep","n":3}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed reroute_src: %d %s", code, raw)
	}

	// Bulk with no_autput user introducing an unmapped field (hits L4016-4020)
	noAutHdr := basicHdrR81S1("r81_noaut", "UserPass1!")
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_b_idx/_bulk?refresh=true",
		`{"create":{"_index":"r81_b_idx","_id":"na1"}}`+"\n"+`{"title":"ok","brand_new_unmapped_field":"x"}`+"\n",
		noAutHdr); code != http.StatusOK || doc["errors"] != true {
		t.Fatalf("expected auto_put unauthorized item error, got %d %s", code, raw)
	}

	// Multi-item bulk exercising batch evolution, pipeline _dynamic_templates, TSDB, drop, reroute, alias filter, errors
	longID := strings.Repeat("x", 600)
	bulkPayload := strings.Join([]string{
		// pipeline setting _dynamic_templates (L3931-3942)
		`{"index":{"_index":"r81_b_idx","_id":"dt1","pipeline":"r81_dt_pipe"}}`,
		`{"title":"dt","tag":"keep","dyn_f":"v"}`,
		// batch sample docs on r81_b_idx (L4022-4030, L4052-4072)
		`{"index":{"_index":"r81_b_idx","_id":"ev1"}}`,
		`{"title":"e1","tag":"keep","extra_num":10}`,
		`{"index":{"_index":"r81_b_idx","_id":"ev2"}}`,
		`{"title":"e2","tag":"keep","extra_num":20}`,
		// TSDB multiple ops (L4168-4169, L4242-4261, L4603-4618)
		`{"create":{"_index":"r81_b_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":1}`,
		`{"create":{"_index":"r81_b_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:01:00Z","host":"h2","val":2}`,
		`{"update":{"_index":"r81_b_tsdb","_id":"bad"}}`,
		`{"doc":{"val":3}}`,
		`{"delete":{"_index":"r81_b_tsdb","_id":"bad_tsdb_id"}}`,
		// require_alias=true on concrete index (L4442-4447)
		`{"index":{"_index":"r81_b_idx","_id":"ra1","require_alias":true}}`,
		`{"title":"ra"}`,
		// doc ID > 512 bytes (L4449-4452)
		fmt.Sprintf(`{"index":{"_index":"r81_b_idx","_id":%q}}`, longID),
		`{"title":"long"}`,
		// create with external version_type (L4455-4459)
		`{"create":{"_index":"r81_b_idx","_id":"ext1","version":5,"version_type":"external"}}`,
		`{"title":"ext"}`,
		// closed index & write-blocked index (L4464-4471)
		`{"index":{"_index":"r81_b_closed","_id":"c1"}}`,
		`{"title":"closed"}`,
		`{"index":{"_index":"r81_b_blocked","_id":"bl1"}}`,
		`{"title":"blocked"}`,
		// dropped by pipeline (L4515-4532)
		`{"index":{"_index":"r81_b_idx","_id":"dr1","pipeline":"r81_drop_pipe"}}`,
		`{"title":"dropped"}`,
		// data stream errors & failure store (L4537-4588)
		`{"index":{"_index":"r81_b_ds1","_id":"explicit_ds"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","msg":"x"}`,
		`{"update":{"_index":"r81_b_ds1","_id":"u_ds"}}`,
		`{"doc":{"msg":"y"}}`,
		`{"create":{"_index":"r81_b_ds1"}}`,
		`{"msg":"missing_timestamp_goes_to_failure_store"}`,
		// routing required missing (L4676-4679)
		`{"index":{"_index":"r81_b_rtreq","_id":"rt1"}}`,
		`{"title":"no_routing"}`,
		// update with external version_type (L4735-4739)
		`{"update":{"_index":"r81_b_idx","_id":"seed1","version":2,"version_type":"external"}}`,
		`{"doc":{"title":"s1b"}}`,
		// alias filter mismatch on existing doc & new doc (L4748-4756)
		`{"index":{"_index":"r81_b_al","_id":"other_part"}}`,
		`{"title":"s2","tag":"keep"}`,
		`{"index":{"_index":"r81_b_al","_id":"bad_al_doc"}}`,
		`{"title":"s3","tag":"drop"}`,
		// update on _source disabled index (L4833-4836)
		`{"update":{"_index":"r81_b_nosrc","_id":"ns1"}}`,
		`{"doc":{"title":"x"}}`,
		// update with empty body (L4859-4862)
		`{"update":{"_index":"r81_b_idx","_id":"seed1"}}`,
		`{}`,
		// update script error (L4935-4939)
		`{"update":{"_index":"r81_b_idx","_id":"seed1"}}`,
		`{"script":{"source":"ctx._id = 'forbidden_change'"}}`,
		// update noop with _source=true (L5028-5062)
		`{"update":{"_index":"r81_b_idx","_id":"seed1","_source":true}}`,
		`{"doc":{"title":"s1","tag":"keep"}}`,
		// update post-pipeline drop (L5100-5135)
		`{"update":{"_index":"r81_b_idx","_id":"seed1","pipeline":"r81_drop_pipe","_source":true}}`,
		`{"doc":{"title":"s1_drop_upd"}}`,
		// update post-pipeline reroute (L5140-5209)
		`{"update":{"_index":"r81_b_idx","_id":"reroute_src","pipeline":"r81_reroute_pipe"}}`,
		`{"doc":{"title":"rerouted_title"}}`,
	}, "\n") + "\n"

	code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/_bulk?refresh=true&list_executed_pipelines=true", bulkPayload, adminHdr)
	if code != http.StatusOK || doc["errors"] != true {
		t.Fatalf("expected 200 with mixed item errors, got %d %s", code, raw)
	}

	// Bulk GetDocsByIDs error (L4477-4480)
	bk.mu.Lock()
	bk.failGetDocs = true
	bk.mu.Unlock()
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/_bulk", `{"update":{"_index":"r81_b_idx","_id":"seed1"}}`+"\n"+`{"doc":{"title":"failget"}}`+"\n", adminHdr); code != http.StatusOK || doc["errors"] != true {
		t.Fatalf("expected 200 with item error on GetDocsByIDs failure, got %d %s", code, raw)
	}
	bk.mu.Lock()
	bk.failGetDocs = false
	bk.mu.Unlock()

	// Bulk update with ctx.op = 'create' on existing doc -> 409 conflict (L4949-4952)
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/_bulk", `{"update":{"_index":"r81_b_idx","_id":"seed1"}}`+"\n"+`{"script":{"source":"ctx.op = 'create'"}}`+"\n", adminHdr); code != http.StatusOK || doc["errors"] != true {
		t.Fatalf("expected 200 with conflict item on bulk update ctx.op=create, got %d %s", code, raw)
	}
}

func TestRound81S1_DocCRUDAndByQuery(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	bk := &faultBackendR81S1{MemoryBackend: mb}
	srv := NewServer("es_r81s1_crud", bk, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.SetAuth("elastic", "AdminPass1!", "")
	h := srv.Handler()
	adminHdr := basicHdrR81S1("elastic", "AdminPass1!")
	adminP := &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}

	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_idx", `{"mappings":{"properties":{"title":{"type":"keyword"},"n":{"type":"long"},"secret":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_c_idx: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_dst", `{"mappings":{"properties":{"title":{"type":"keyword"},"n":{"type":"long"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_c_dst: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_rtreq", `{"mappings":{"_routing":{"required":true},"properties":{"title":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_c_rtreq: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_closed", `{"mappings":{"properties":{"title":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_c_closed: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_closed/_close", "", adminHdr); code != http.StatusOK {
		t.Fatalf("close r81_c_closed: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"v":{"type":"long","time_series_metric":"gauge"}}}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create tsdb: %d %s", code, raw)
	}

	// Data stream for PutDoc errors & failure store
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_index_template/r81_c_ds_tpl", `{
		"index_patterns":["r81_c_ds*"],
		"data_stream":{"failure_store":{"enabled":true}},
		"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"v":{"type":"long"}}}}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create ds tpl: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_data_stream/r81_c_ds1", "", adminHdr); code != http.StatusOK {
		t.Fatalf("create ds1: %d %s", code, raw)
	}
	// Data stream PutDoc with explicit ID without op_type=create -> 400 (L259-262)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_ds1/_doc/bad_id", `{"@timestamp":"2026-01-01T00:00:00Z","v":1}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on PutDoc to data stream with explicit ID, got %d %s", code, raw)
	}
	// Data stream PutDoc with mapping error redirected to failure store (L437-443)
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_ds1/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","v":"not_a_long"}`, adminHdr); code != http.StatusCreated || !strings.HasPrefix(fmt.Sprintf("%v", doc["_index"]), ".fs-") {
		t.Fatalf("expected failure store redirect on PutDoc mapping error, got %d %s", code, raw)
	}

	// PutDoc with pipeline setting _dynamic_templates on brand new index matching index template (roSchema == nil -> L295-297)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_index_template/r81_c_dt_tpl", `{"index_patterns":["r81_c_new_*"],"template":{"mappings":{"dynamic_templates":[{"kw":{"match":"*","mapping":{"type":"keyword"}}}]}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create dt tpl: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_ingest/pipeline/r81_c_dt_pipe", `{"processors":[{"set":{"field":"_dynamic_templates","value":{"k":"kw"}}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create dt pipe: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_new_dt/_doc/1?pipeline=r81_c_dt_pipe&refresh=true", `{"k":"hello"}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("PutDoc new index with dt pipe: %d %s", code, raw)
	}

	// Seed doc on r81_c_idx + r81_c_rtreq
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_idx/_doc/d1?refresh=true", `{"title":"v1","n":10,"secret":"s"}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed d1: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_idx/_doc/d2?refresh=true", `{"title":"v2","n":20,"secret":"s"}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed d2: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_c_rtreq/_doc/r1?routing=rk1&refresh=true", `{"title":"rv1"}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed r1: %d %s", code, raw)
	}

	// UpdateDoc: errBodyReader (L1753-1755)
	if code, _, _ := doDirectR81S1(t, srv.handleUpdateDoc, http.MethodPost, "/r81_c_idx/_update/d1", &errBodyReaderR81S1{}, map[string]string{"index": "r81_c_idx", "id": "d1"}, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UpdateDoc body read error, got %d", code)
	}
	// UpdateDoc: noop with pipeline mutating doc (L1962-1984) & rerouting pipeline (L2046-2074)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_ingest/pipeline/r81_c_mut_pipe", `{"processors":[{"set":{"field":"title","value":"piped_mut"}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create mut pipe: %d %s", code, raw)
	}
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update/d1?pipeline=r81_c_mut_pipe&refresh=true", `{"doc":{"title":"v1"}}`, adminHdr); code != http.StatusOK || doc["result"] != "updated" {
		t.Fatalf("expected UpdateDoc noop promoted by pipeline, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_ingest/pipeline/r81_c_rr_pipe", `{"processors":[{"set":{"field":"_index","value":"r81_c_dst"}},{"set":{"field":"_id","value":"rr_d2"}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create rr pipe: %d %s", code, raw)
	}
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update/d2?pipeline=r81_c_rr_pipe&refresh=true", `{"doc":{"title":"moved"}}`, adminHdr); code != http.StatusOK || doc["_index"] != "r81_c_dst" {
		t.Fatalf("expected UpdateDoc reroute to r81_c_dst, got %d %s", code, raw)
	}
	// UpdateDoc: mapping error on ensureWritableIndexSchemaWithDocsErrR61CRUD (L2090-2093)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update/d1", `{"doc":{"n":"bad_long"}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UpdateDoc mapping error, got %d %s", code, raw)
	}
	// UpdateDoc: script clearing routing on routing-required index -> 400 routing_missing_exception (L2094-2097)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_rtreq/_update/r1?routing=rk1", `{"script":{"source":"ctx._routing = ''"}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UpdateDoc clearing required routing, got %d %s", code, raw)
	}

	// MGet: errBodyReader (L1062-1064), force_synthetic_source=bad (L1076-1079), _version/_version_type/_routing (L1359-1367, L1443-1446), ES7 _type:nil (L1397-1399)
	if code, _, _ := doDirectR81S1(t, srv.handleMGet, http.MethodPost, "/_mget", &errBodyReaderR81S1{}, nil, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on MGet body read error, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_mget?force_synthetic_source=badbool", `{"docs":[{"_index":"r81_c_idx","_id":"d1"}]}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on MGet bad force_synthetic_source, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r81_c_idx","_id":"d1","_version":999,"_version_type":"external","_routing":"r1"}]}`, adminHdr); code != http.StatusBadRequest || !strings.Contains(raw, "unknown field") {
		t.Fatalf("expected 400 on deprecated _mget _routing/_version/_version_type, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r81_c_idx","_id":"d1","version":999,"version_type":"external"}]}`, adminHdr); code != http.StatusOK || !strings.Contains(raw, "version_conflict_engine_exception") {
		t.Fatalf("expected MGet version/version_type conflict item, got %d %s", code, raw)
	}
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r81_c_idx","_id":"missing_id"}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("expected MGet 200 for ES7 not found, got %d %s", code, raw)
	} else if docs, _ := doc["docs"].([]any); len(docs) != 1 {
		t.Fatalf("expected 1 doc in mget response, got %s", raw)
	}

	// DeleteDoc: RBAC 403 (L1520-1524), TSDB invalid id (L1552-1555)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/role/r81_c_ro", `{"indices":[{"names":["r81_c_*"],"privileges":["read"]}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create ro role: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/user/r81_c_u", `{"password":"UserPass1!","roles":["r81_c_ro"]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create ro user: %d %s", code, raw)
	}
	roHdr := basicHdrR81S1("r81_c_u", "UserPass1!")
	if code, _, raw := doHTTPR81S1(t, h, http.MethodDelete, "/r81_c_idx/_doc/d1", "", roHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 on DeleteDoc unauthorized, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodDelete, "/r81_c_tsdb/_doc/bad_id?routing=r1", "", adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB DeleteDoc with routing, got %d %s", code, raw)
	}

	// HeadDoc & GetSource & GetDoc (.security-7 user)
	if code, _, _ := doHTTPR81S1(t, h, http.MethodHead, "/r81_c_tsdb/_doc/bad?routing=r1", "", adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB HeadDoc with routing, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodHead, "/r81_c_idx/_doc/d1?realtime=badbool", "", adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on HeadDoc bad realtime, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodGet, "/r81_c_idx/_source/d1?realtime=badbool", "", adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on GetSource bad realtime, got %d %s", code, raw)
	}
	// GetSource with DLS filtering out doc (L789-791)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/role/r81_c_dls", `{"indices":[{"names":["r81_c_*"],"privileges":["read"],"query":{"term":{"title":"never_matches"}}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create dls role: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/user/r81_c_dls_u", `{"password":"UserPass1!","roles":["r81_c_dls"]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create dls user: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodGet, "/r81_c_idx/_source/d1", "", basicHdrR81S1("r81_c_dls_u", "UserPass1!")); code != http.StatusNotFound {
		t.Fatalf("expected 404 on GetSource filtered by DLS, got %d %s", code, raw)
	}
	// GetDoc .security-7 missing user (L916) & sha256 user (L897-899)
	srv.mu.Lock()
	srv.securityUsers["r81_sha_u"] = map[string]any{
		"username":          "r81_sha_u",
		"roles":             []string{"r81_c_ro"},
		"__password_sha256": "deadbeef",
	}
	srv.mu.Unlock()
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodGet, "/.security-7/_doc/user-r81_sha_u", "", adminHdr); code != http.StatusOK || doc["found"] != true {
		t.Fatalf("expected 200 on .security-7 sha256 user, got %d %s", code, raw)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodGet, "/.security-7/_doc/user-does_not_exist", "", adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 on .security-7 missing user, got %d", code)
	}

	// UpdateByQuery & DeleteByQuery validation & edge paths
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update_by_query", `{bad`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 UBQ bad json, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update_by_query?slices=0", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 UBQ slices=0, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update_by_query?conflicts=bogus", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 UBQ bogus conflicts, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_closed/_update_by_query", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 UBQ closed index, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update_by_query?slices=4&max_docs=2", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 UBQ max_docs < slices, got %d", code)
	}
	// UBQ without script/pipeline -> exercises noop & preserved routing (L2928-2930)
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update_by_query?refresh=true", `{"query":{"match_all":{}}}`, adminHdr); code != http.StatusOK || doc["updated"] == nil {
		t.Fatalf("expected 200 UBQ without script, got %d %s", code, raw)
	}
	// UBQ with runtime script filtering out doc (L2741-2743) & FLS active on query (L2629-2631)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/role/r81_c_fls_w", `{"indices":[{"names":["r81_c_*"],"privileges":["write","read"],"field_security":{"grant":["title","n"]}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create fls_w role: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/user/r81_c_flsw_u", `{"password":"UserPass1!","roles":["r81_c_fls_w"]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create fls_w user: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_update_by_query?refresh=true", `{"query":{"term":{"secret":"s"}}}`, basicHdrR81S1("r81_c_flsw_u", "UserPass1!")); code != http.StatusOK {
		t.Fatalf("expected 200 UBQ FLS query redaction, got %d %s", code, raw)
	}

	// DeleteByQuery validation & edge paths
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_delete_by_query", `{bad`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 DBQ bad json, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_delete_by_query?slices=0", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 DBQ slices=0, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_delete_by_query?conflicts=bogus", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 DBQ bogus conflicts, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_closed/_delete_by_query", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 DBQ closed index, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_delete_by_query?slices=4&max_docs=2", `{}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 DBQ max_docs < slices, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_c_idx/_delete_by_query?scroll_size=1&refresh=true", `{"query":{"script":{"script":{"source":"doc['n'].value > 99999"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 DBQ script filter non-matching, got %d %s", code, raw)
	}

	// Direct applyUpdateDocWithFieldsAPIR61CRUD edge paths (L4937-4939, L4986-4991)
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD([]byte(`{"a":1}`), &painless.UpdateRequest{
		MetaID:    "1",
		MetaIndex: "idx",
		Script:    &painless.ScriptSpec{Source: "ctx._id = '2'"},
	}, true, false, false, true); err == nil {
		t.Fatalf("expected error modifying _id in non-UBQ update script")
	}
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD([]byte(`{"a":1}`), &painless.UpdateRequest{
		MetaID:    "1",
		MetaIndex: "idx",
		Script:    &painless.ScriptSpec{Source: "ctx.op = 'create'"},
	}, true, false, false, true); err == nil {
		t.Fatalf("expected error on ctx.op=create in non-UBQ update")
	}
	if _, opRes, err := applyUpdateDocWithFieldsAPIR61CRUD(nil, &painless.UpdateRequest{
		MetaID:    "1",
		MetaIndex: "idx",
		Upsert:    map[string]any{"a": 1},
	}, false, false, false, true); err != nil || opRes != "created" {
		t.Fatalf("expected opRes=created on direct applyUpdateDoc upsert, got opRes=%q err=%v", opRes, err)
	}
}

func TestRound81S1_SearchExecAndHelpers(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	bk := &faultBackendR81S1{MemoryBackend: mb}
	srv := NewServer("es_r81s1_search", bk, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.queryCache.Configure(time.Minute, 32)
	srv.SetAuth("elastic", "AdminPass1!", "")
	h := srv.Handler()
	adminHdr := basicHdrR81S1("elastic", "AdminPass1!")
	adminP := &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}

	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_s_a", `{
		"mappings":{
			"properties":{
				"title":{"type":"text"},
				"tag":{"type":"keyword"},
				"ip":{"type":"ip"},
				"num":{"type":"long"},
				"vec":{"type":"dense_vector","dims":2},
				"items":{"type":"nested","properties":{"name":{"type":"text"},"score":{"type":"long"}}}
			}
		}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_s_a: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_s_a/_doc/1?refresh=true", `{"title":"apple banana","tag":"t1","ip":"10.0.0.1","num":10,"vec":[1,0],"items":[{"name":"alpha","score":5},{"name":"beta","score":8}]}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed 1: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_s_a/_doc/2?refresh=true", `{"title":"apple orange","tag":"t2","ip":"10.0.0.2","num":20,"vec":[0,1],"items":[{"name":"alpha","score":3}]}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed 2: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_s_closed", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create closed: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_closed/_close", "", adminHdr); code != http.StatusOK {
		t.Fatalf("close: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/role/r81_s_denied", `{"indices":[{"names":["other_*"],"privileges":["read"]}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create denied role: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/user/r81_s_u", `{"password":"UserPass1!","roles":["r81_s_denied"]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create denied user: %d %s", code, raw)
	}
	deniedHdr := basicHdrR81S1("r81_s_u", "UserPass1!")

	// 1. handleSearch error classification + knn + cachedRawJSON decode (L156-167, L239-242, L454-460)
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_a/_search", `{"collapse":{"field":"tag","collapse":{"field":"tag"}}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on second level collapse, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_a/_search?search_type=dfs_query_then_fetch", `{"knn":{"field":"vec","query_vector":[1,0],"k":2,"num_candidates":5}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on knn with search_type, got %d", code)
	}
	// Warm queryCache then hit with ?filter_path=took (canServeRaw=false -> L454-460)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_a/_search", `{"query":{"match":{"title":"apple"}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("warm cache search: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_a/_search?filter_path=took", `{"query":{"match":{"title":"apple"}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("cached filter_path search: %d %s", code, raw)
	}

	// 2. handleMSearch branches (L1105-1107, L1168-1173, L1226-1228, L1357-1359, L1446-1448)
	pitCode, pitDoc, pitRaw := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_a/_pit?keep_alive=1m", "", adminHdr)
	if pitCode != http.StatusOK {
		t.Fatalf("create pit: %d %s", pitCode, pitRaw)
	}
	pitID, _ := pitDoc["id"].(string)
	msearchBody := strings.Join([]string{
		`{"index":"r81_s_a","search_type":"dfs_query_then_fetch"}`,
		`{"knn":{"field":"vec","query_vector":[1,0],"k":2,"num_candidates":5}}`,
		`{}`,
		fmt.Sprintf(`{"pit":{"id":%q},"query":{"match_all":{}}}`, pitID),
		`{"index":"r81_s_*","expand_wildcards":"open"}`,
		`{"query":{"match_all":{}}}`,
	}, "\n") + "\n"
	_, _, _ = doHTTPR81S1(t, h, http.MethodPut, "/_security/role/r81_s_partial", `{"indices":[{"names":["r81_s_a"],"privileges":["read"]}]}`, adminHdr)
	_, _, _ = doHTTPR81S1(t, h, http.MethodPut, "/_security/user/r81_s_u_part", `{"password":"pw","roles":["r81_s_partial"]}`, adminHdr)
	partHdr := basicHdrR81S1("r81_s_u_part", "pw")
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_msearch", msearchBody, partHdr); code != http.StatusOK {
		t.Fatalf("expected 200 msearch with unauthorized items, got %d %s", code, raw)
	}
	// msearch with closed index & agg deprecation warning
	msearchWarn := strings.Join([]string{
		`{"index":"r81_s_closed","ignore_unavailable":true}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r81_s_a"}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"tag"}}}}`,
	}, "\n") + "\n"
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_msearch", msearchWarn, adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 msearch closed/agg, got %d %s", code, raw)
	}

	// 3. handleCount (L5109-5111, L5128-5131, L5176-5178)
	if code, _, _ := doDirectR81S1(t, srv.handleCount, http.MethodPost, "/r81_s_a/_count", &errBodyReaderR81S1{}, map[string]string{"index": "r81_s_a"}, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on count body read error, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_a/_count", `{"query":123}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on count invalid query type, got %d", code)
	}

	// 4. handleDorisExplain & buildDorisExplainObject (L636-647, L758-844)
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_a/_search?doris_explain=true", `{"collapse":{"field":"tag","collapse":{"field":"tag"}}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on doris_explain invalid body, got %d", code)
	}
	explObj := srv.buildDorisExplainObject(context.Background(), "r81_s_nonexistent", &esast.SearchRequest{
		Query: &esast.Query{
			Terms: &esast.TermsQuery{
				Lookups: map[string]esast.TermsLookupSpec{
					"tag": {Index: "r81_s_a", ID: "1", Path: "tag"},
				},
			},
		},
	})
	if explObj["plans"] == nil {
		t.Fatalf("expected plans in buildDorisExplainObject")
	}

	// 5. executeSearchRequest branches (L1521-1523, L1891-1898, L2045-2046, L2131-2137)
	// Round 89: unauthorized wildcard search returns 200 OK (0 hits) to eliminate existence oracle.
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_nomatch_*/_search", `{"query":{"match_all":{}}}`, deniedHdr); code != http.StatusOK {
		t.Fatalf("expected 200 on unauthorized empty wildcard search, got %d", code)
	}
	// Hybrid inside bool.filter (L1891-1898)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_s_a/_search", `{
		"query":{"bool":{"filter":[{"term":{"tag":"t1"}},{"hybrid":{"queries":[{"match":{"title":"apple"}}],"filter":{"term":{"num":10}}}}]}}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 on bool-wrapped hybrid query, got %d %s", code, raw)
	}

	// 6. Direct pure helpers in search_exec.go
	// hitIsAfterSearchAfter (L4592-4594, L4603-4604, L4668-4670, L4675-4680)
	sortsWithID := []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}},
	}
	hitIP := HitRow{ID: "2", Source: json.RawMessage(`{"ip":"10.0.0.5"}`)}
	if !hitIsAfterSearchAfter(hitIP, sortsWithID, []any{"10.0.0.2", "1", "extra"}, nil) {
		t.Fatalf("expected hitIP > searchAfter IPv4")
	}
	if hitIsAfterSearchAfter(hitIP, sortsWithID, []any{"10.0.0.5", "2"}, nil) {
		t.Fatalf("expected equal hitIP not after searchAfter")
	}
	_ = hitIsAfterSearchAfter(HitRow{ID: "1", Source: json.RawMessage(`{}`)}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_tsid", Order: "asc"}}}, []any{"0000"}, nil)

	// comparePreparedSortKeysR75 (L4759-4760, L4787-4792)
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2"}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}}}); cmp >= 0 {
		t.Fatalf("expected 10.0.0.1 < 10.0.0.2, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2"}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip"}}, {Entry: esast.SortFieldSpec{Field: "_id"}}}); cmp >= 0 {
		t.Fatalf("expected shortened valsA compare < 0, got %d", cmp)
	}

	// mergeMultiIndexAggRows (L4856-4858, L4964-4966, L4976-4978, L4986-4988, L5071-5073, L5093-5096)
	aggRows := []AggRow{
		{AggName: "st", BucketKey: "_stats_count", DocCount: 0, Value: 0},
		{AggName: "st", BucketKey: "_stats_min", DocCount: 0, Value: 0},
		{AggName: "st", BucketKey: "_stats_std", DocCount: 0, Value: 0},
		{AggName: "t.st._stats_count", BucketKey: "k1", DocCount: 2, Value: 2},
		{AggName: "t.st._stats_sum", BucketKey: "k1", DocCount: 10, Value: 10},
		{AggName: "t.st._stats_sum_sq", BucketKey: "k1", DocCount: 10, Value: 10},
		{AggName: "t.st._stats_avg", BucketKey: "k1", DocCount: 5, Value: 5},
		{AggName: "t.st._stats_std", BucketKey: "k1", DocCount: 0, Value: 0},
		{AggName: "av", BucketKey: "_avg", DocCount: 1, Value: 4, Weight: 0},
		{AggName: "av", BucketKey: "_avg", DocCount: 1, Value: 8, Weight: 0},
	}
	mergedAggs := mergeMultiIndexAggRows(aggRows, 2, 2, map[string]esast.AggSpec{
		"st": {Stats: &esast.MetricAggSpec{Field: "num"}},
		"av": {Avg: &esast.MetricAggSpec{Field: "num"}},
	})
	if len(mergedAggs) == 0 {
		t.Fatalf("expected non-empty mergedAggs")
	}

	// evaluateSearchSuggest (L5273-5275, L5368-5377, L5393-5398, L5555-5561)
	sugHits := []HitRow{
		{Index: "r81_s_a", ID: "s1", Source: json.RawMessage(`{"title":{"input":["alpha","alps"]},"tag":{"input":"beta"}}`)},
		{Index: "r81_s_a", ID: "s2", Source: json.RawMessage(`{"title":"alpa"}`)},
	}
	sugCtx := withHTTPRequestCtxR69(context.Background(), syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/r81_s_a/_search", adminP))
	sugOut, sugSt, _, _ := srv.evaluateSearchSuggest(sugCtx, []string{"r81_s_a"}, nil, map[string]*schema.IndexSchema{}, nil, &esast.SearchRequest{}, map[string]esast.SuggestSpec{
		"my_sug": {
			Text: "alpx",
			Term: &esast.TermSuggestSpec{Field: "title", Size: 2, MaxEdits: 2},
		},
	}, sugHits)
	if sugSt != 0 || sugOut["my_sug"] == nil {
		t.Fatalf("expected suggest result, got st=%d out=%v", sugSt, sugOut)
	}

	// buildESResponseWithSchemasAndBudgetR67 (L5609, L5674-5676, L5894-5896, L5929-5940)
	scA := srv.getOrCompileReadOnlySchema(context.Background(), "r81_s_a")
	respMap, respErr := buildESResponseWithSchemasAndBudgetR67("r81_s_a", scA, nil, &esast.SearchRequest{
		SeqNoPrimaryTerm: true,
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:     "query",
				Documents: []map[string]any{{"title": "apple"}},
			},
		},
	}, []HitRow{
		{Index: "r81_s_a", ID: "1", Version: 3, HasSeqNo: false, Source: json.RawMessage(`{"title":"apple"}`)},
	}, nil, 1, nil, 10)
	if respErr != nil || respMap == nil {
		t.Fatalf("expected buildESResponseWithSchemasAndBudgetR67 success, got %v", respErr)
	}

	// mergeNestedInnerHitsEnvelopes (L6103-6105, L6140-6142)
	prevIH := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{
				{"_nested": map[string]any{"field": "items", "offset": 0}, "_score": 1.0, "highlight": map[string][]string{"items.name": {"<em>a</em>"}}},
			},
		},
	}
	nextIH := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{
				{"_nested": map[string]any{"field": "items", "offset": 0}, "_score": 2.0, "highlight": map[string][]string{"items.name": {"<em>a</em>", "<em>b</em>"}}},
			},
		},
	}
	if mIH := mergeNestedInnerHitsEnvelopes(prevIH, map[string]any{}, nil); mIH["hits"] == nil {
		t.Fatalf("expected prevIH returned when nextHitsEnv is nil")
	}
	if mIH := mergeNestedInnerHitsEnvelopes(prevIH, nextIH, nil); mIH["hits"] == nil {
		t.Fatalf("expected merged inner_hits envelope")
	}

	// populateCollapseInnerHits early returns (L6940-6946, L7102-7104)
	srv.populateCollapseInnerHits(context.Background(), []string{"r81_s_a"}, nil, nil, scA, &esast.SearchRequest{}, nil, map[string]any{})
	srv.populateCollapseInnerHits(context.Background(), []string{"r81_s_a"}, nil, nil, scA, &esast.SearchRequest{}, nil, map[string]any{"hits": map[string]any{"hits": []map[string]any{}}})

	// resolveTermsLookupsInQuery (L4280-4282, L4301-4303, L4334-4336, L4357-4359)
	deepCtx := context.WithValue(context.Background(), termsLookupDepthKey{}, 4)
	srv.resolveTermsLookupsInQuery(deepCtx, &esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"tag": {Index: "r81_s_a", ID: "1", Path: "tag"}}}})
	srv.resolveTermsLookupsInQuery(context.Background(), &esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"tag": {Index: "r81_s_a", ID: "1", Path: "tag"}}}})

	// Overflow json.Number in terms lookup (use dynamic:false index so raw large JSON number is stored in _source)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_s_bignum", `{"mappings":{"dynamic":false,"properties":{"tag":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create bignum idx: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_s_bignum/_doc/bignum?refresh=true", `{"big":`+strings.Repeat("9", 400)+`}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed bignum: %d %s", code, raw)
	}
	reqWithAdmin := httptest.NewRequest(http.MethodPost, "/r81_s_a/_search", nil).WithContext(reqWithSecurityPrincipalR72(context.Background(), adminP))
	srv.resolveTermsLookupsInQuery(withHTTPRequestCtxR69(context.Background(), reqWithAdmin), &esast.Query{
		Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"tag": {Index: "r81_s_bignum", ID: "bignum", Path: "big"}}},
	})
}

func TestRound81S1_IndicesCRUDAndScroll(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	bk := &faultBackendR81S1{MemoryBackend: mb}
	srv := NewServer("es_r81s1_idx", bk, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.SetAuth("elastic", "AdminPass1!", "")
	h := srv.Handler()
	adminHdr := basicHdrR81S1("elastic", "AdminPass1!")
	adminP := &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}

	// 1. handleCreateIndex validation branches (L5341-5490)
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_bad_syn", `{"mappings":{"_source":{"mode":"bogus"},"properties":{"a":{"type":"text"}}}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on synthetic source validation, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_logsdb", `{"settings":{"index.mode":"logsdb"},"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 on logsdb index create, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_tsdb_rt", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}},"runtime":{"host":{"type":"keyword"}}}
	}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB runtime shadowing routing_path, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_tsdb_ok", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2026-01-01T00:00:00Z","index.time_series.end_time":"2026-01-02T00:00:00Z"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_tsdb_ok: %d %s", code, raw)
	}

	// 2. handlePutMappingR61CRUD & applyPutMappingTargetR67 (L2132-2158, L2224-2251)
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_tsdb_ok/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB put mapping runtime routing_path, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_tsdb_ok/_mapping", `{"runtime":{"val":{"type":"long"}}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB put mapping runtime shadowing, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_logsdb/_mapping", `{"properties":{"bad_al":{"type":"alias","path":"missing_target"}}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid alias field in put mapping, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_logsdb/_mapping", `{"_source":{"mode":"bogus"},"properties":{"t":{"type":"text"}}}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on synthetic source validation in put mapping, got %d", code)
	}
	if st, _, _ := srv.applyPutMappingTargetR67(context.Background(), "r81_fresh_pm", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}}, true, ""); st != 0 {
		t.Fatalf("expected 0 on applyPutMappingTargetR67 fresh index, got %d", st)
	}
	if st, _, _ := srv.applyPutMappingTargetR67(context.Background(), "r81_fresh_pm", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"k": {Type: "long"}}}, true, ""); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on incompatible field type in applyPutMappingTargetR67, got %d", st)
	}

	// 3. handleIndexSettings (L3462-3663)
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_tsdb_ok/_settings", `{"index.mode":"standard"}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on non-dynamic index.mode update, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/r81_tsdb_ok/_settings", `{"index.time_series.end_time":"2020-01-01T00:00:00Z"}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid TSDB end_time update, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_tsdb_ok/_settings?preserve_existing=true", `{"index.time_series.end_time":"2026-01-03T00:00:00Z","index.blocks.write":false}`, adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 on preserve_existing settings update, got %d %s", code, raw)
	}

	// 4. handleGetMappingsWithTypesR61CRUD & handleGetFieldMappingR61CRUD (L1466-1629, L1757-1830)
	if code, _, _ := doHTTPR81S1(t, h, http.MethodHead, "/r81_missing_*/_mapping?expand_wildcards=none&allow_no_indices=false", "", adminHdr); code != http.StatusMethodNotAllowed && code != http.StatusNotFound {
		t.Fatalf("expected 405 or 404 HEAD mapping expand_wildcards=none, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodGet, "/r81_missing_*/_mapping?expand_wildcards=none&allow_no_indices=false", "", adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 GET mapping expand_wildcards=none, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_fm_idx", `{
		"mappings":{"properties":{"sayt":{"type":"search_as_you_type"},"txt":{"type":"text","fields":{"keyword":{"type":"keyword"}}}}}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create r81_fm_idx: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodGet, "/r81_fm_idx/_mapping/field/*?include_defaults=true", "", adminHdr); code != http.StatusOK {
		t.Fatalf("get field mapping: %d %s", code, raw)
	}

	// 5. handleIndexAliasByNameR61CRUD & resolveGetAliasTargetIndicesR61CRUD & executeGetAliasesCoreR61CRUD
	if code, _, _ := doHTTPR81S1(t, h, http.MethodGet, "/r81_fm_idx/_alias/missing_al", "", adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 missing alias, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodHead, "/r81_fm_idx/_alias", "", adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD _alias with no aliases, got %d", code)
	}
	if code, _, _ := doDirectR81S1(t, srv.handleIndexAliasByNameR61CRUD, http.MethodPut, "/r81_fm_idx/_alias/al1", &errBodyReaderR81S1{}, map[string]string{"index": "r81_fm_idx", "name": "al1"}, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 PUT alias errBodyReader, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodDelete, "/r81_fm_idx/_alias/al_missing", "", adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing alias, got %d", code)
	}

	// 6. handleDeleteIndexR61CRUD & handleHeadIndex & handleClusterSettings & handleScroll
	if code, _, _ := doHTTPR81S1(t, h, http.MethodHead, "/", "", adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 HEAD /, got %d", code)
	}
	if code, _, _ := doDirectR81S1(t, srv.handleHeadIndex, http.MethodHead, "/", nil, nil, nil, adminP); code != http.StatusNotFound {
		t.Fatalf("expected 404 handleHeadIndex empty index, got %d", code)
	}
	if code, _, _ := doDirectR81S1(t, srv.handleClusterSettings, http.MethodPut, "/_cluster/settings", &errBodyReaderR81S1{}, nil, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 cluster settings errBodyReader, got %d", code)
	}
	if code, _, _ := doDirectR81S1(t, srv.handleScroll, http.MethodPost, "/_search/scroll", &errBodyReaderR81S1{}, nil, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 scroll errBodyReader, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodDelete, "/_search/scroll", `"nonexistent_scroll"`, adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE scroll raw string, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/_search/scroll", `"nonexistent_scroll"`, adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 POST scroll raw string, got %d", code)
	}

	// 7. registerStatefulScrollForRequestR69 & executeStatefulScrollR61CRUD (L3601-3665, L3881-4040)
	if st, _, _ := srv.registerStatefulScrollForRequestR69(nil, "", "r81_fm_idx", nil, nil, 0, 0, false, time.Minute); st != 0 {
		t.Fatalf("expected 0 on empty initialToken, got %d", st)
	}
	userReq := httptest.NewRequest(http.MethodPost, "/r81_fm_idx/_search", nil).WithContext(
		reqWithSecurityPrincipalR72(context.Background(), &securityPrincipalR67{username: "scroll_u", roles: []string{"user"}}),
	)
	for i := 0; i < maxScrollPerPrincipalR74; i++ {
		st, _, _ := srv.registerStatefulScrollForRequestR69(userReq, fmt.Sprintf("tok_%d", i), "r81_fm_idx", &esast.SearchRequest{}, nil, 0, 0, true, time.Minute)
		if st != 0 {
			t.Fatalf("register scroll %d failed: %d", i, st)
		}
	}
	if st, _, _ := srv.registerStatefulScrollForRequestR69(userReq, "tok_overflow", "r81_fm_idx", &esast.SearchRequest{}, nil, 0, 0, true, time.Minute); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 per-principal scroll limit, got %d", st)
	}
	// Execute scroll on an exhausted session twice to hit EOFScrollID != "" branch (L3931-3933)
	stState := getOrCreateServerStateR61CRUD(srv)
	stState.mu.Lock()
	var sampleTok string
	for tk := range stState.scrollSessions {
		sampleTok = tk
		break
	}
	stState.mu.Unlock()
	if sampleTok != "" {
		if code, _, raw := doDirectR81S1(t, func(w http.ResponseWriter, r *http.Request) {
			srv.executeStatefulScrollR61CRUD(w, r, sampleTok, time.Minute)
		}, http.MethodPost, "/_search/scroll", nil, nil, nil, adminP); code != http.StatusOK {
			t.Fatalf("first EOF scroll failed: %d %s", code, raw)
		}
		if code, _, raw := doDirectR81S1(t, func(w http.ResponseWriter, r *http.Request) {
			srv.executeStatefulScrollR61CRUD(w, r, sampleTok, time.Minute)
		}, http.MethodPost, "/_search/scroll", nil, nil, nil, adminP); code != http.StatusOK {
			t.Fatalf("second EOF scroll failed: %d %s", code, raw)
		}
	}

	// 8. Delete index with allow_no_indices=false & hidden index check
	if code, _, _ := doHTTPR81S1(t, h, http.MethodDelete, "/r81_nope_*?allow_no_indices=false", "", adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 delete wildcard allow_no_indices=false, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodDelete, "/r81_fm_idx", "", adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 delete index, got %d", code)
	}

	// 9. prepareDocForRuntimeScript & extractHitSortValues (server.go L6515-6599, L6736-6827)
	strictSchema := schema.CompileIndexSchema("es_r81s1_idx", "strict_idx", &esast.MappingSpec{
		Dynamic: false,
		Properties: map[string]esast.FieldProperty{
			"k":  {Type: "keyword", IgnoreAbove: 4},
			"b":  {Type: "boolean"},
			"dn": {Type: "date_nanos"},
			"dt": {Type: "date"},
			"ul": {Type: "unsigned_long"},
			"df": {Type: "double"},
		},
	})
	prep := prepareDocForRuntimeScript(strictSchema, map[string]any{"k": "toolongstring"})
	if prep["__strict_doc_fields"] == nil {
		t.Fatalf("expected __strict_doc_fields on dynamic:false schema")
	}
	sortVals := extractHitSortValues(HitRow{
		ID:     "1",
		Source: json.RawMessage(`{"b":"true","dn":"2026-01-01T00:00:00.123456789Z","dt":"2026-01-01T00:00:00Z","ul":"42","df":"3.14"}`),
	}, []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "b"}},
		{Entry: esast.SortFieldSpec{Field: "dn"}},
		{Entry: esast.SortFieldSpec{Field: "dt"}},
		{Entry: esast.SortFieldSpec{Field: "ul"}},
		{Entry: esast.SortFieldSpec{Field: "df"}},
	}, strictSchema)
	if len(sortVals) != 5 {
		t.Fatalf("expected 5 sort values, got %d", len(sortVals))
	}
}

func TestRound81S1_FeaturesEnrichExplainRolloverAndFormat(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	bk := &faultBackendR81S1{MemoryBackend: mb}
	srv := NewServer("es_r81s1_feat", bk, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.SetAuth("elastic", "AdminPass1!", "")
	h := srv.Handler()
	adminHdr := basicHdrR81S1("elastic", "AdminPass1!")
	adminP := &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}

	// Seed enrich source index
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_enr_src", `{
		"mappings":{"properties":{"key":{"type":"keyword"},"val":{"type":"keyword"},"num":{"type":"long"},"loc":{"type":"geo_shape"}}}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create enr_src: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_enr_src/_doc/1?refresh=true", `{"key":"k1","val":"v1","num":10}`, adminHdr); code != http.StatusCreated {
		t.Fatalf("seed enr_src 1: %d %s", code, raw)
	}

	// 1. handleEnrichAPI (L4882-4929, L4968-5083)
	if code, _, _ := doHTTPR81S1(t, h, http.MethodHead, "/_enrich/policy/*", "", adminHdr); code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD /_enrich/policy/* when empty, got %d", code)
	}
	if code, _, _ := doDirectR81S1(t, srv.handleEnrichAPI, http.MethodPut, "/_enrich/policy/p_err", &errBodyReaderR81S1{}, map[string]string{"name": "p_err"}, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 PUT enrich errBodyReader, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/role/r81_enr_no_read", `{"indices":[{"names":["other_*"],"privileges":["read"]}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create no_read role: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/user/r81_enr_u", `{"password":"UserPass1!","roles":["r81_enr_no_read"]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create no_read user: %d %s", code, raw)
	}
	enrDeniedHdr := basicHdrR81S1("r81_enr_u", "UserPass1!")
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPut, "/_enrich/policy/p_unauth", `{"match":{"indices":"r81_enr_src","match_field":"key","enrich_fields":["val"]}}`, enrDeniedHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 PUT enrich policy unauthorized, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_enrich/policy/p_match", `{"match":{"indices":"r81_enr_src","match_field":"key","enrich_fields":["val"]}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create p_match: %d %s", code, raw)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/_enrich/policy/p_match/_execute", "", enrDeniedHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 _execute enrich policy unauthorized, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_enrich/policy/p_match/_execute", "", adminHdr); code != http.StatusOK {
		t.Fatalf("execute p_match: %d %s", code, raw)
	}

	// 2. executeEnrichProcessor (L5587-5748)
	// Role with DLS on r81_enr_src so snapshotDocs falls back to live search!
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPost, "/_security/role/r81_enr_dls", `{"indices":[{"names":["r81_enr_src"],"privileges":["read"],"query":{"term":{"val":"v1"}}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create enr_dls role: %d %s", code, raw)
	}
	dlsP := &securityPrincipalR67{username: "enr_dls_u", roles: []string{"r81_enr_dls"}}
	docDLS := map[string]any{
		"key":                    "k1",
		"__internal_ingest_orig": map[string]any{"_security_principal": dlsP},
	}
	if ok, err := executeEnrichProcessor(srv, docDLS, map[string]any{
		"policy_name":  "p_match",
		"field":        "key",
		"target_field": "enriched",
		"max_matches":  2,
	}); err != nil || !ok {
		t.Fatalf("expected DLS live enrich fallback success, got ok=%v err=%v", ok, err)
	}
	// Unauthorized enrich processor call
	deniedP := &securityPrincipalR67{username: "r81_enr_u", roles: []string{"r81_enr_no_read"}}
	if _, err := executeEnrichProcessor(srv, map[string]any{
		"key":                    "k1",
		"__internal_ingest_orig": map[string]any{"_security_principal": deniedP},
	}, map[string]any{"policy_name": "p_match", "field": "key", "target_field": "enriched"}); err == nil {
		t.Fatalf("expected security_exception from executeEnrichProcessor")
	}
	// Range policy live search (unexecuted)
	srv.mu.Lock()
	srv.enrichPolicies["p_range_live"] = map[string]any{
		"range": map[string]any{
			"indices":       []any{"", "r81_enr_missing", "r81_enr_src"},
			"match_field":   "num",
			"enrich_fields": []any{"val"},
		},
	}
	srv.mu.Unlock()
	if _, err := executeEnrichProcessor(srv, map[string]any{
		"num":                    10,
		"__internal_ingest_orig": map[string]any{"_security_principal": adminP},
	}, map[string]any{"policy_name": "p_range_live", "field": "num", "target_field": "enriched"}); err != nil {
		t.Fatalf("expected range live enrich success, got %v", err)
	}

	// 3. handleExplainDoc (L4050-4175)
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_enr_src/_explain/1?_source_includes=nonexistent&stored_fields=_none_", `{
		"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.5"},"min_score":10.0}}
	}`, adminHdr); code != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected 200 matched=false on explain min_score fail, got %d %s", code, raw)
	}
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_enr_src/_explain/1", `{
		"query":{"function_score":{"query":{"match":{"key":"k1"}},"min_score":100.0}}
	}`, adminHdr); code != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected 200 matched=false on function_score min_score fail, got %d %s", code, raw)
	}

	// 4. handleRollover (L3101-3333)
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_ingest/pipeline/r81_ro_def", `{"processors":[{"set":{"field":"p","value":1}}]}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create ro def pipe: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_index_template/r81_ro_ds_tpl", `{
		"index_patterns":["r81_ro_ds*"],
		"data_stream":{},
		"template":{
			"settings":{"index.default_pipeline":"r81_ro_def","index.final_pipeline":"r81_ro_def","index.number_of_replicas":0},
			"mappings":{"properties":{"@timestamp":{"type":"date"}}},
			"aliases":{"r81_ro_extra_al":{}}
		}
	}`, adminHdr); code != http.StatusOK {
		t.Fatalf("create ro ds tpl: %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/_data_stream/r81_ro_ds1", "", adminHdr); code != http.StatusOK {
		t.Fatalf("create ro ds1: %d %s", code, raw)
	}
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_ro_ds1/_rollover", `{}`, adminHdr); code != http.StatusOK || doc["rolled_over"] != true {
		t.Fatalf("expected rollover success, got %d %s", code, raw)
	}

	// 5. handleTermsEnum & handleValidateQuery & handleResizeOrCloneIndex
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_enr_src/_terms_enum", `{"field":"key"}`, enrDeniedHdr); code != http.StatusOK {
		t.Fatalf("expected 200 empty terms_enum for unauthorized user, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_enr_src/_terms_enum", `{"field":"key","size":999999}`, adminHdr); code != http.StatusBadRequest {
		t.Fatalf("expected 400 terms_enum oversized size, got %d", code)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodPost, "/r81_enr_src/_validate/query", `{"query":{"match_all":{}}}`, enrDeniedHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 validate/query unauthorized, got %d", code)
	}
	if code, _, _ := doDirectR81S1(t, srv.handleValidateQuery, http.MethodPost, "/r81_enr_src/_validate/query", &errBodyReaderR81S1{}, map[string]string{"index": "r81_enr_src"}, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 validate/query errBodyReader, got %d", code)
	}
	if code, doc, raw := doHTTPR81S1(t, h, http.MethodPost, "/r81_enr_src/_validate/query?explain=true", `{"aggs":{"m":{"avg_bucket":{"buckets_path":"missing"}}}}`, adminHdr); code != http.StatusOK || doc["valid"] != false {
		t.Fatalf("expected 200 valid=false on invalid pipeline agg, got %d %s", code, raw)
	}
	if code, _, _ := doHTTPR81S1(t, h, http.MethodGet, "/r81_enr_src/_clone/r81_enr_clone", "", adminHdr); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _clone, got %d", code)
	}
	if code, _, _ := doDirectR81S1(t, srv.handleResizeOrCloneIndex, http.MethodPut, "/r81_enr_src/_clone/r81_enr_clone", &errBodyReaderR81S1{}, map[string]string{"index": "r81_enr_src", "target": "r81_enr_clone"}, nil, adminP); code != http.StatusBadRequest {
		t.Fatalf("expected 400 clone errBodyReader, got %d", code)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodPut, "/r81_enr_src/_clone/r81_enr_clone", `{"settings":{"index.final_pipeline":"r81_ro_def"}}`, adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 clone with final_pipeline, got %d %s", code, raw)
	}

	// 6. promoteFieldWithOptionsR67, backfillIndexSchema, stampIndexedAtOnShreddedRowR79
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "r81_enr_src", "dyn_prom", "", true); err != nil {
		t.Fatalf("promoteFieldWithOptionsR67 requireSamplePresence failed: %v", err)
	}
	// Backfill with cancelled context & erroring DeleteDocsByIDsBeforeR79
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	scEnr := srv.getOrCompileReadOnlySchema(context.Background(), "r81_enr_src")
	srv.backfillIndexSchema(cancelCtx, scEnr)
	stamped := stampIndexedAtOnShreddedRowR79([]byte(`{"_id":"1","_indexed_at":"2020-01-01 00:00:00.000"}`), "2026-01-01 00:00:00.000")
	if !strings.Contains(string(stamped), "2026-01-01 00:00:00.000") {
		t.Fatalf("expected updated _indexed_at in shredded row, got %s", string(stamped))
	}

	// 7. esFormatResponseWriter.Write, writeYAMLValueWireR64, setESCompatHeadersWireR64, executeShadowComparison, handleResolveCluster
	rawRec := newTrackingRespWriterR81S1()
	fw := &esFormatResponseWriter{
		ResponseWriter:     rawRec,
		yamlFormat:         true,
		maxYAMLBufferBytes: 4,
	}
	// Write without prior WriteHeader, exceeding maxYAMLBufferBytes -> passThrough flush!
	if _, err := fw.Write([]byte(`{"hello":"world"}`)); err != nil {
		t.Fatalf("esFormatResponseWriter.Write failed: %v", err)
	}
	fwHead := &esFormatResponseWriter{
		ResponseWriter: newTrackingRespWriterR81S1(),
		yamlFormat:     true,
		isHead:         true,
	}
	fwHead.WriteHeader(http.StatusNoContent)
	if n, err := fwHead.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("expected 204 no-op write, got n=%d err=%v", n, err)
	}

	var yBuf strings.Builder
	writeYAMLValueWireR64(&yBuf, map[string]any{}, 0, false)
	writeYAMLValueWireR64(&yBuf, func() {}, maxYAMLMarshalDepth+1, false)
	writeYAMLValueWireR64(&yBuf, struct{ A int }{A: 7}, 0, false)
	if yBuf.Len() == 0 {
		t.Fatalf("expected YAML output")
	}

	setESCompatHeadersWireR64(nil, nil)
	hdrRec := httptest.NewRecorder()
	setESCompatHeadersWireR64(hdrRec, nil)
	reqHdr := httptest.NewRequest(http.MethodGet, "/", nil)
	reqHdr.Header.Set("Accept", " ;q=1, application/vnd.opensearch+json;compatible-with=2")
	reqHdr.Header.Set("Content-Type", "application/vnd.opensearch+json")
	setESCompatHeadersWireR64(hdrRec, reqHdr)

	// executeShadowComparison error & ring-buffer paths
	srv.shadowVerifier.client = &http.Client{
		Transport: mockShadowRoundTripperR81S1(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"took":5,"hits":{"total":{"value":99},"hits":[]}}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	srv.executeShadowComparison("://bad-url", "r81_enr_src", []byte(`{}`), 1, nil, 1)
	for i := 0; i < shadowDiffRingCapacity+2; i++ {
		srv.executeShadowComparison("http://shadow.local", "r81_enr_src", []byte(`{}`), 1, []string{"1"}, 1)
	}

	// handleResolveCluster (L1596-1753)
	srv.mu.Lock()
	if srv.clusterPersistentSettings == nil {
		srv.clusterPersistentSettings = make(map[string]any)
	}
	srv.clusterPersistentSettings["cluster.remote.rem1.skip_unavailable"] = "true"
	srv.clusterPersistentSettings["cluster"] = map[string]any{
		"remote": map[string]any{
			"rem2": map[string]any{"skip_unavailable": true, "connected": false},
		},
	}
	srv.mu.Unlock()
	if code, _, raw := doDirectR81S1(t, srv.handleResolveCluster, http.MethodGet, "/_resolve/cluster/*", nil, map[string]string{"name": ""}, nil, adminP); code != http.StatusOK {
		t.Fatalf("expected 200 handleResolveCluster empty name, got %d %s", code, raw)
	}
	if code, _, raw := doHTTPR81S1(t, h, http.MethodGet, "/_resolve/cluster/rem1:*,r81_ro_ds1,,-missing", "", adminHdr); code != http.StatusOK {
		t.Fatalf("expected 200 handleResolveCluster multi-token, got %d %s", code, raw)
	}
}

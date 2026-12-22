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
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type errBodyReaderR81CovFeat struct {
	err error
}

func (r *errBodyReaderR81CovFeat) Read(_ []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	return 0, errors.New("forced read error r81covfeat")
}

func (r *errBodyReaderR81CovFeat) Close() error { return nil }

type mockErrBackendR81CovFeat struct {
	*MemoryBackend
	execDDLErr    error
	streamLoadErr error
	getDocErr     error
	queryHitsErr  error
	queryAggsErr  error
}

func (m *mockErrBackendR81CovFeat) ExecDDL(ctx context.Context, ddl string) error {
	if m.execDDLErr != nil {
		return m.execDDLErr
	}
	return m.MemoryBackend.ExecDDL(ctx, ddl)
}

func (m *mockErrBackendR81CovFeat) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if m.streamLoadErr != nil {
		return m.streamLoadErr
	}
	return m.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (m *mockErrBackendR81CovFeat) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if m.getDocErr != nil {
		return nil, false, m.getDocErr
	}
	return m.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (m *mockErrBackendR81CovFeat) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	if m.queryHitsErr != nil {
		return nil, m.queryHitsErr
	}
	return m.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (m *mockErrBackendR81CovFeat) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	if m.queryAggsErr != nil {
		return nil, m.queryAggsErr
	}
	return m.MemoryBackend.QueryAggs(ctx, sqlStr)
}

func doR81CovFeatReq(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	var rdr io.Reader = strings.NewReader(body)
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

func doR81CovFeatDirect(t *testing.T, fn http.HandlerFunc, method, path string, body io.Reader, pathVals map[string]string, hdrs map[string]string, principal *securityPrincipalR67) (int, map[string]any, string) {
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

func basicHdrR81CovFeat(u, p string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)),
	}
}

func apiKeyHdrR81CovFeat(id, secret string) map[string]string {
	return map[string]string{
		"Authorization": "ApiKey " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret)),
	}
}

func boolPtrR81CovFeat(v bool) *bool          { return &v }
func float64PtrR81CovFeat(v float64) *float64 { return &v }

func TestRound81CovFeat_SecurityAndConnectorAPI(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("elastic", "AdminPass1!", "")
	h := s.Handler()
	adminHdr := basicHdrR81CovFeat("elastic", "AdminPass1!")

	// Setup low-priv role + two users
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPost, "/_security/role/r81_ro", `{"indices":[{"names":["r81_*"],"privileges":["read"]}]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create role: %d %s", c, raw)
	}
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPost, "/_security/user/r81_u1", `{"password":"UserPass1!","roles":["r81_ro"]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create u1: %d %s", c, raw)
	}
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPost, "/_security/user/r81_u2", `{"password":"UserPass1!","roles":["r81_ro"]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create u2: %d %s", c, raw)
	}
	u1Hdr := basicHdrR81CovFeat("r81_u1", "UserPass1!")

	// Direct handleSecurityAPI calls to exercise internal auth & validation branches
	// 1. callerHasSecurityManagePrivR75 unauth (L250-255) via PUT/DELETE role, _clear_cache, user action
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "role", "r81_ro"})
	}, http.MethodPut, "/_security/role/r81_ro", strings.NewReader(`{"cluster":["all"]}`), nil, nil, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth role put, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "role", "r81_ro", "_clear_cache"})
	}, http.MethodPost, "/_security/role/r81_ro/_clear_cache", nil, nil, nil, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth clear_cache, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "role", "r81_ro", "_clear_cache"})
	}, http.MethodPost, "/_security/role/r81_ro/_clear_cache", nil, nil, u1Hdr, nil); c != http.StatusForbidden {
		t.Fatalf("expected 403 non-admin clear_cache, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "role", "bad*role", "_clear_cache"})
	}, http.MethodPost, "/_security/role/bad*role/_clear_cache", nil, nil, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid role in clear_cache, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "role", "r81_ro", "_clear_cache"})
	}, http.MethodGet, "/_security/role/r81_ro/_clear_cache", nil, nil, adminHdr, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET clear_cache, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "role", "r81_ro"})
	}, http.MethodDelete, "/_security/role/r81_ro", nil, nil, u1Hdr, nil); c != http.StatusForbidden {
		t.Fatalf("expected 403 non-admin delete role, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "role", "bad*role"})
	}, http.MethodDelete, "/_security/role/bad*role", nil, nil, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid role delete, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "role"})
	}, http.MethodPost, "/_security/role", strings.NewReader(`{"roles":"bad"}`), nil, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-object roles bulk, got %d", c)
	}

	// 2. User 4-segment action unauth + non-admin targeting another user + missing user
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "user", "r81_u2", "_disable"})
	}, http.MethodPut, "/_security/user/r81_u2/_disable", nil, nil, nil, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth user disable, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "user", "r81_u2", "_password"})
	}, http.MethodPut, "/_security/user/r81_u2/_password", strings.NewReader(`{"password":"OtherPass1!"}`), nil, u1Hdr, nil); c != http.StatusForbidden {
		t.Fatalf("expected 403 changing other user password, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "user", "r81_missing", "_password"})
	}, http.MethodPut, "/_security/user/r81_missing/_password", strings.NewReader(`{"password":"OtherPass1!"}`), nil, adminHdr, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing user password, got %d", c)
	}

	// 3. Direct api_key POST/GET/DELETE unauthenticated
	for _, m := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
			s.handleSecurityAPI(w, r, []string{"_security", "api_key"})
		}, m, "/_security/api_key", strings.NewReader(`{"name":"k1"}`), nil, nil, nil); c != http.StatusUnauthorized {
			t.Fatalf("expected 401 unauth api_key %s, got %d", m, c)
		}
	}

	// 4. Service token unauthenticated + unsupported method + GET list
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "service", "elastic", "kibana", "credential", "token", "tok1"})
	}, http.MethodPost, "/_security/service/elastic/kibana/credential/token/tok1", nil, nil, nil, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth service token, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPut, "/_security/service/elastic/kibana/credential/token/tok1", "", adminHdr); c != http.StatusOK {
		t.Fatalf("create service token: %d", c)
	}
	if c, doc, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_security/service/elastic/kibana/credential/token", "", adminHdr); c != http.StatusOK || doc["count"] == nil {
		t.Fatalf("list service tokens: %d %v", c, doc)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPatch, "/_security/service/elastic/kibana/credential/token/tok1", "", adminHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PATCH service token, got %d", c)
	}

	// 5. Logstash pipeline + Inference empty ID + Async query delete owner mismatch
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleLogstashPipeline(w, r, []string{"_logstash", "pipeline", "p1"})
	}, http.MethodPut, "/_logstash/pipeline/p1", strings.NewReader(`{bad`), nil, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json logstash, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleLogstashPipeline(w, r, []string{"_logstash", "pipeline", "nope*"})
	}, http.MethodHead, "/_logstash/pipeline/nope*", nil, nil, nil, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD wildcard logstash, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleLogstashPipeline(w, r, []string{"_logstash", "pipeline"})
	}, http.MethodDelete, "/_logstash/pipeline", nil, nil, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 DELETE missing id logstash, got %d", c)
	}
	for _, m := range []string{http.MethodPut, http.MethodPost, http.MethodDelete} {
		if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
			s.handleInferenceAPI(w, r, []string{"_inference"})
		}, m, "/_inference", strings.NewReader(`{}`), nil, nil, nil); c != http.StatusBadRequest {
			t.Fatalf("expected 400 empty inferenceID %s, got %d", m, c)
		}
	}

	// ESQL async query owner mismatch on DELETE
	s.mu.Lock()
	if s.esqlAsyncQueries == nil {
		s.esqlAsyncQueries = make(map[string]map[string]any)
	}
	s.esqlAsyncQueries["q_owned_u2"] = map[string]any{
		"id":               "q_owned_u2",
		"is_running":       true,
		"__owner_username": "r81_u2",
	}
	s.mu.Unlock()
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodDelete, "/_query/async/q_owned_u2", "", u1Hdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 deleting other user esql async query, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_query/async/q_owned_u2/_stop", "", u1Hdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 stopping other user esql async query, got %d", c)
	}

	// 6. Connector API branches: __secrets__ in body["id"], secrets, sync jobs
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector", `{"id":"__secrets__","index_name":"r81_cidx","service_type":"s3"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 connector id __secrets__, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_secret", `{"id":"__secrets__","value":"s"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 secret id __secrets__, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_secret", `{"id":"sec1","value":"secretval"}`, adminHdr); c != http.StatusCreated {
		t.Fatalf("create connector secret: %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_secret", `{"id":"sec1","value":"secretval"}`, adminHdr); c != http.StatusConflict {
		t.Fatalf("expected 409 dup connector secret, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPut, "/_connector/c_nosvc", `{"index_name":"r81_cidx"}`, adminHdr); c != http.StatusOK && c != http.StatusCreated {
		t.Fatalf("create connector without service_type: %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c_nosvc"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 sync job missing service_type, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPut, "/_connector/c_ok", `{"index_name":"r81_cidx2","service_type":"mysql","name":"MySQL Conn","description":"desc"}`, adminHdr); c != http.StatusOK && c != http.StatusCreated {
		t.Fatalf("create valid connector: %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c_ok","job_type":"bad_type"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid job_type, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c_ok","trigger_method":"bad_tm"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid trigger_method, got %d", c)
	}
	cSJ, docSJ, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"c_ok","job_type":"access_control","trigger_method":"scheduled"}`, adminHdr)
	if cSJ != http.StatusCreated {
		t.Fatalf("create sync job: %d", cSJ)
	}
	sjID, _ := docSJ["id"].(string)
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job/"+sjID+"/_error", `{"error":"boom"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 _error from pending, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job/"+sjID+"/_check_in", `{}`, adminHdr); c != http.StatusOK {
		t.Fatalf("_check_in failed: %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job/"+sjID+"/_stats", `{"indexed_document_count":-1}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 negative stats, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job/"+sjID+"/_stats", `{"metadata":"bad"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad metadata stats, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job/"+sjID+"/_stats", `{"last_seen":"not-a-date"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad last_seen stats, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job/"+sjID+"/_stats", `{"indexed_document_count":5,"metadata":{"a":1}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("valid _stats failed: %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job/"+sjID+"/_cancel", `{}`, adminHdr); c != http.StatusOK {
		t.Fatalf("_cancel failed: %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_connector/_sync_job/"+sjID+"/_cancel", `{}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 double _cancel, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_connector?index_name=r81_cidx2&connector_name=MySQL%20Conn&service_type=mysql&query=desc&from=0&size=5", "", adminHdr); c != http.StatusOK {
		t.Fatalf("GET /_connector filtered failed: %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_connector/_sync_job?job_type=access_control&status=canceled&from=0&size=5", "", adminHdr); c != http.StatusOK {
		t.Fatalf("GET /_connector/_sync_job filtered failed: %d", c)
	}
}

func TestRound81CovFeat_FieldCapsAndMonitoringBulk(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_fc", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetTargetESVersion("8.15.0")
	h := s.Handler()

	// Create index with alias field, keyword companion with enabled:false, search_as_you_type, and time_series
	createBody := `{
		"mappings": {
			"properties": {
				"msg": {"type": "text", "fields": {"keyword": {"type": "keyword", "index": false, "doc_values": false}}},
				"msg_disabled": {"type": "text", "fields": {"keyword": {"type": "keyword", "enabled": false}}},
				"msg_alias": {"type": "alias", "path": "msg"},
				"sayt": {"type": "search_as_you_type"},
				"obj": {"type": "object", "properties": {"sub": {"type": "long"}}}
			}
		}
	}`
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPut, "/r81_fc_idx", createBody, nil); c != http.StatusOK {
		t.Fatalf("create fc idx: %d %s", c, raw)
	}
	// Inject a dangling alias binding after creation so handleFieldCapsRound61 hits broken alias fallback
	s.mu.Lock()
	if s.indices["r81_fc_idx"] != nil && s.indices["r81_fc_idx"].Fields != nil {
		s.indices["r81_fc_idx"].Fields["broken_alias"] = schema.FieldBinding{
			ESFieldPath: "broken_alias",
			ESType:      "alias",
			AliasTarget: "missing_target",
		}
	}
	s.mu.Unlock()
	// Index a doc with dynamic text/float/long/bool fields + unmapped data stream backing index
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPut, "/r81_fc_idx/_doc/1?refresh=true", `{"msg":"hi","dyn_str":"hello","dyn_int":42,"dyn_flt":3.14,"dyn_bool":true,"obj":{"sub":7}}`, nil); c != http.StatusCreated && c != http.StatusOK {
		t.Fatalf("index doc: %d %s", c, raw)
	}
	// Unmapped index in s.indices? Add a doc to a data stream backing index not in s.indices
	s.mu.Lock()
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	s.dataStreams["r81_ds_fc"] = map[string]any{
		"name":    "r81_ds_fc",
		"indices": []any{map[string]any{"index_name": ".ds-r81_ds_fc-000001"}},
	}
	s.mu.Unlock()

	// Call handleFieldCapsRound61 with read error body, include_empty_fields=false & types & filters
	if c, _, _ := doR81CovFeatDirect(t, s.handleFieldCapsRound61, http.MethodPost, "/r81_fc_idx/_field_caps", &errBodyReaderR81CovFeat{}, map[string]string{"index": "r81_fc_idx"}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 on errBodyReaderR81CovFeat field_caps, got %d", c)
	}
	if c, doc, raw := doR81CovFeatDirect(t, s.handleFieldCapsRound61, http.MethodPost, "/r81_fc_idx/_field_caps?include_empty_fields=false", strings.NewReader(`{"fields":["*"],"types":["text","keyword","long","float","boolean","search_as_you_type","object"],"include_unmapped":true}`), map[string]string{"index": "r81_fc_idx"}, nil, nil); c != http.StatusOK {
		t.Fatalf("field_caps failed: %d %s", c, raw)
	} else if doc["fields"] == nil {
		t.Fatalf("expected fields in field_caps: %s", raw)
	}
	// With FLS + dynamic index filter
	flsP := &securityPrincipalR67{
		username:           "fc_fls",
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"fc_fls_role": map[string]any{
				"indices": []any{
					map[string]any{
						"names":          []any{"r81_fc_*"},
						"privileges":     []any{"read", "view_index_metadata"},
						"field_security": map[string]any{"grant": []any{"msg", "obj.*"}},
					},
				},
			},
		},
	}
	if c, _, raw := doR81CovFeatDirect(t, s.handleFieldCapsRound61, http.MethodPost, "/r81_fc_idx/_field_caps", strings.NewReader(`{"index_filter":{"range":{"obj.sub":{"gte":1}}}}`), map[string]string{"index": "r81_fc_idx"}, nil, flsP); c != http.StatusOK {
		t.Fatalf("field_caps fls + index_filter failed: %d %s", c, raw)
	}

	// Nodes hot_threads uncovered branches (L945-960)
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_nodes/hot_threads", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST hot_threads, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_nodes/hot_threads?type=mem&sort=bad", "", nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad sort hot_threads, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_nodes/hot_threads?type=bogus", "", nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad type hot_threads, got %d", c)
	}

	// Monitoring bulk auth + malformed NDJSON (L4353-4447, L4552-4571)
	sMon := NewServer("es_r81_mon", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = sMon.Close(context.Background()) })
	sMon.SetAllowTestFixtureAuth(true)
	sMon.mu.Lock()
	sMon.securityUsers["mon_owner"] = map[string]any{
		"username":          "mon_owner",
		"roles":             []string{"mon_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass1!"),
	}
	sMon.securityRoles["mon_role"] = map[string]any{
		"cluster": []any{"manage"},
	}
	sMon.securityAPIKeys["mon_k1"] = map[string]any{
		"id":              "mon_k1",
		"username":        "mon_owner",
		"invalidated":     false,
		"__secret_pbkdf2": hashSecuritySecretPBKDF2R67("sec1"),
		"role_descriptors": map[string]any{
			"rd1": map[string]any{"cluster": []any{"manage"}},
		},
	}
	sMon.mu.Unlock()
	monQ := "?system_id=kibana&system_api_version=8&interval=10s"
	if c, _, _ := doR81CovFeatDirect(t, sMon.handleMonitoringBulkR65, http.MethodPost, "/_monitoring/bulk"+monQ, strings.NewReader("{bad\n{}\n"), nil, basicHdrR81CovFeat("test_admin", "x-pack-test-password"), nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 malformed action line with fixture admin, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, sMon.handleMonitoringBulkR65, http.MethodPost, "/_monitoring/bulk"+monQ, strings.NewReader("{\"index\":{}}\n{bad_doc\n"), nil, apiKeyHdrR81CovFeat("mon_k1", "sec1"), nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 malformed doc line with apiKey, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, sMon.handleMonitoringBulkR65, http.MethodPost, "/_monitoring/bulk"+monQ, strings.NewReader("{\"index\":{}}\n{}\n"), nil, apiKeyHdrR81CovFeat("unknown_kid", "sec1"), nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unknown apiKey on monitoring bulk, got %d", c)
	}
}

func TestRound81CovFeat_AttachSubAggsToBucketIndexed(t *testing.T) {
	t.Parallel()

	idxSchema := schema.CompileIndexSchema("es_r81_agg", "idx_agg", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts":   {Type: "date", Format: "strict_date_optional_time"},
			"val":  {Type: "double"},
			"tag":  {Type: "keyword"},
			"body": {Type: "text"},
		},
	})
	parentFullKey := "by_tag"
	parentBucketKey := "alpha"

	subAggs := map[string]esast.AggSpec{
		"avg_ts":    {Avg: &esast.MetricAggSpec{Field: "ts"}},
		"sum_v":     {Sum: &esast.MetricAggSpec{Field: "val", Format: "0.00"}},
		"min_null":  {Min: &esast.MetricAggSpec{Field: "val"}},
		"rate_null": {Rate: &esast.RateAggSpec{}},
		"card_v":    {Cardinality: &esast.MetricAggSpec{Field: "tag"}},
		"sm_miss": {ScriptedMetric: &esast.ScriptedMetricAggSpec{
			InitScript:    "state.c = 0;",
			MapScript:     "state.c += 1;",
			CombineScript: "return state.c;",
			ReduceScript:  "long t = 0; for (s : states) { t += s; } return t;",
		}},
		"sm_hit": {ScriptedMetric: &esast.ScriptedMetricAggSpec{
			MapScript: "return 1;",
		}},
		"ext_stats": {ExtendedStats: &esast.MetricAggSpec{Field: "val"}},
		"pct_arr":   {Percentiles: &esast.PercentilesAggSpec{Field: "val", Percents: []float64{50, 99}, Keyed: boolPtrR81CovFeat(false)}},
		"pct_map":   {Percentiles: &esast.PercentilesAggSpec{Field: "val", Percents: []float64{25, 75}, Keyed: boolPtrR81CovFeat(true)}},
		"box_ok":    {Boxplot: &esast.MetricAggSpec{Field: "val"}},
		"box_empty": {Boxplot: &esast.MetricAggSpec{Field: "val"}},
		"pr_arr":    {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "val", Values: []float64{10, 50}, Keyed: boolPtrR81CovFeat(false)}},
		"pr_map":    {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "val", Values: []float64{20, 80}, Keyed: boolPtrR81CovFeat(true)}},
		"sstats":    {StringStats: &esast.MetricAggSpec{Field: "tag"}},
		"sub_terms": {Terms: &esast.TermsAggSpec{Field: "tag", Size: 5}},
	}

	bucketsByAgg := map[string][]AggRow{
		"by_tag.avg_ts":                  {{BucketKey: "alpha", DocCount: 1, Value: 1700000000000, Weight: 1}},
		"by_tag.sum_v":                   {{BucketKey: "alpha", DocCount: 2, Value: 12.5, Weight: 2}},
		"by_tag.min_null":                {{BucketKey: "alpha", DocCount: 0, Value: 0, Weight: -1}},
		"by_tag.rate_null":               {{BucketKey: "alpha", DocCount: 0, Value: 0, Weight: -1}},
		"by_tag.card_v":                  {{BucketKey: "alpha", DocCount: 3}},
		"by_tag.sm_hit":                  {{BucketKey: "alpha\x1f99", DocCount: 1, Value: 99, Weight: 1}},
		"by_tag.ext_stats._stats_count":  {{BucketKey: "alpha", DocCount: 2, Value: 2}},
		"by_tag.ext_stats._stats_min":    {{BucketKey: "alpha", Value: 2}},
		"by_tag.ext_stats._stats_max":    {{BucketKey: "alpha", Value: 8}},
		"by_tag.ext_stats._stats_avg":    {{BucketKey: "alpha", Value: 5}},
		"by_tag.ext_stats._stats_sum":    {{BucketKey: "alpha", Value: 10}},
		"by_tag.ext_stats._stats_sum_sq": {{BucketKey: "alpha", Value: 68}},
		"by_tag.ext_stats._stats_std":    {{BucketKey: "alpha", Value: 3}},
		"by_tag.pct_arr.50.0":            {{BucketKey: "alpha", Value: 5.0, Weight: 1}},
		"by_tag.pct_map.25.0":            {{BucketKey: "alpha", Value: 2.5, Weight: 1}},
		"by_tag.box_ok.0.0":              {{BucketKey: "alpha", Value: 1.0, Weight: 1}},
		"by_tag.box_ok.25.0":             {{BucketKey: "alpha", Value: 2.0, Weight: 1}},
		"by_tag.box_ok.50.0":             {{BucketKey: "alpha", Value: 5.0, Weight: 1}},
		"by_tag.box_ok.75.0":             {{BucketKey: "alpha", Value: 8.0, Weight: 1}},
		"by_tag.box_ok.100.0":            {{BucketKey: "alpha", Value: 10.0, Weight: 1}},
		"by_tag.box_empty.0.0":           {{BucketKey: "alpha", Value: 0, Weight: -1}},
		"by_tag.pr_arr.10.0":             {{BucketKey: "alpha", Value: 45.0, Weight: 1}},
		"by_tag.pr_map.20.0":             {{BucketKey: "alpha", Value: 55.0, Weight: 1}},
		"by_tag.sstats._sstats_count":    {{BucketKey: "alpha", DocCount: 2}},
		"by_tag.sstats._sstats_min":      {{BucketKey: "alpha", Value: 3}},
		"by_tag.sstats._sstats_max":      {{BucketKey: "alpha", Value: 5}},
		"by_tag.sstats._sstats_avg":      {{BucketKey: "alpha", Value: 4}},
		"by_tag.sstats._sstats_entropy":  {{BucketKey: "alpha", Value: 1.5}},
		"by_tag.sstats._sstats_dist:a":   {{BucketKey: "alpha", DocCount: 3}},
		"by_tag.sub_terms":               {{BucketKey: "alpha\x1fchild1", DocCount: 2}},
	}

	// Pass 1: subIdx != nil (indexed path)
	b1 := map[string]any{"key": "alpha", "doc_count": int64(2)}
	idx := newSubAggBucketIndexR72(bucketsByAgg)
	attachSubAggsToBucketIndexedWithSchemaR72("idx_agg", b1, parentFullKey, parentBucketKey, subAggs, bucketsByAgg, idx, nil, idxSchema)
	if b1["avg_ts"] == nil || b1["box_ok"] == nil || b1["sstats"] == nil {
		t.Fatalf("missing sub-agg outputs with subIdx: %v", b1)
	}

	// Pass 2: subIdx == nil (linear scan path inside attachSubAggsToBucketIndexedWithSchemaR72 when bucketsByAgg has prefix-scan branches)
	// Pass a separate subAggs without calling newSubAggBucketIndexR72? Note L6148 creates subIdx when subIdx == nil!
	// Also test bucketDocCount == 0 for percentiles/boxplot/percentile_ranks empty fill!
	b0 := map[string]any{"key": "alpha", "doc_count": int64(0)}
	attachSubAggsToBucketIndexedWithSchemaR72("idx_agg", b0, parentFullKey, parentBucketKey, subAggs, bucketsByAgg, nil, nil, idxSchema)
	if boxMap, ok := b0["box_ok"].(map[string]any); !ok || boxMap["min"] != nil {
		t.Fatalf("expected nil min on empty bucket boxplot, got %v", b0["box_ok"])
	}
}

func TestRound81CovFeat_FeaturesRolloverExplainEnrichResize(t *testing.T) {
	t.Parallel()

	mb := &mockErrBackendR81CovFeat{MemoryBackend: NewMemoryBackend(false)}
	s := NewServer("es_r81_feat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// 1. Rollover validation + data stream rollover + ExecDDL error
	if c, _, _ := doR81CovFeatDirect(t, s.handleRollover, http.MethodPost, "/my_alias/_rollover", &errBodyReaderR81CovFeat{}, map[string]string{"alias": "my_alias"}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 read error rollover, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/my_alias/_rollover", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET rollover, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/my_alias/_rollover", `{bad`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json rollover, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/my_alias/_rollover?dry_run=bogus", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad dry_run rollover, got %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, s.handleRollover, http.MethodPost, "/_rollover", nil, map[string]string{"alias": ""}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty alias rollover, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/my_alias/_rollover/BAD_NAME", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad new_index rollover, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/missing_alias/_rollover", `{}`, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing alias rollover, got %d", c)
	}

	// Concrete index -> 400; alias with 2 indices and no write index -> 400
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_ro_idx1-000001", `{"aliases":{"r81_ro_al":{"is_write_index":false}}}`, nil)
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_ro_idx1-000001/_rollover", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 concrete index rollover, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_ro_al/_rollover", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 alias with is_write_index=false, got %d", c)
	}

	// Data stream rollover with template, custom settings, aliases, and ExecDDL error
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/_index_template/r81_ds_tpl", `{
		"index_patterns":["r81_ds_ro*"],
		"data_stream":{},
		"template":{
			"settings":{"index.default_pipeline":"_none","number_of_shards":1},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"v":{"type":"long"}}},
			"aliases":{"r81_ds_extra_al":{}}
		}
	}`, nil)
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPut, "/_data_stream/r81_ds_ro", "", nil); c != http.StatusOK {
		t.Fatalf("create ds: %d %s", c, raw)
	}
	mb.execDDLErr = errors.New("ddl fail r81")
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_ds_ro/_rollover", `{}`, nil); c != http.StatusInternalServerError {
		t.Fatalf("expected 500 on rollover ExecDDL error, got %d", c)
	}
	mb.execDDLErr = nil
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_ds_ro/_rollover", `{}`, nil); c != http.StatusOK || doc["rolled_over"] != true {
		t.Fatalf("ds rollover failed: %d %s", c, raw)
	}
	// Extra alias collisions on regular alias rollover
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_ro_al-000001", `{"aliases":{"r81_ro_al_wr":{"is_write_index":true}}}`, nil)
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_ro_al_wr/_rollover", `{"aliases":{"r81_ds_ro":{}}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 extra alias collides with ds, got %d", c)
	}

	// 2. handleExplainDoc branches
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_exp_idx", `{"mappings":{"_routing":{"required":true},"properties":{"title":{"type":"text"},"score":{"type":"long"}}}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_exp_idx/_doc/d1?routing=rt1&refresh=true", `{"title":"hello world","score":10}`, nil)
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodDelete, "/r81_exp_idx/_explain/d1", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE explain, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_exp_missing/_explain/d1", `{}`, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing explain index, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_exp_idx/_explain/d1", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing routing explain, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_exp_idx/_explain/d1?routing=rt1", `{"unknown_key":{}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown key explain, got %d", c)
	}
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_exp_idx/_explain/d1?routing=rt1", `{"query":{"match":{"title":"hello"}},"post_filter":{"term":{"score":999}}}`, nil); c != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected matched=false on post_filter mismatch, got %d %s", c, raw)
	}
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_exp_idx/_explain/d1?routing=rt1", `{"query":{"match":{"title":"hello"}},"min_score":9999}`, nil); c != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected matched=false on min_score mismatch, got %d %s", c, raw)
	}
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_exp_idx/_explain/d1?routing=rt1", `{"query":{"script_score":{"query":{"match":{"title":"hello"}},"script":{"source":"doc['score'].value * 2"},"min_score":1000}}}`, nil); c != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected matched=false on script_score min_score, got %d %s", c, raw)
	}
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_exp_idx/_explain/d1?routing=rt1", `{"query":{"function_score":{"query":{"match":{"title":"hello"}},"script_score":{"script":{"source":"return 2.0;"}},"min_score":1000}}}`, nil); c != http.StatusOK || doc["matched"] != false {
		t.Fatalf("expected matched=false on function_score min_score, got %d %s", c, raw)
	}
	mb.getDocErr = errors.New("getdoc boom")
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_exp_idx/_explain/d1?routing=rt1", `{"query":{"match_all":{}}}`, nil); c != http.StatusInternalServerError {
		t.Fatalf("expected 500 GetDocByID err, got %d", c)
	}
	mb.getDocErr = nil

	// 3. handleEnrichAPI + executeEnrichProcessor
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_enrich/_stats", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST _enrich/_stats, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodHead, "/_enrich/_stats", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD _enrich/_stats, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_enrich/_stats", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 GET _enrich/_stats, got %d", c)
	}
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_enr_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"ip_range":{"type":"ip_range"},"geo":{"type":"geo_shape"},"extra":{"type":"keyword"}}}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_enr_src/_doc/1?refresh=true", `{"k":"v1","ip_range":{"gte":"10.0.0.0","lte":"10.0.0.255"},"extra":"e1"}`, nil)

	// Invalid PUT enrich policies
	for _, badBody := range []string{
		`{}`,
		`{"match":{},"range":{}}`,
		`{"match":"bad"}`,
		`{"match":{},"extra_bad":1}`,
		`{"geo_match":{"shape_relation":123}}`,
		`{"geo_match":{"shape_relation":"BAD_REL"}}`,
		`{"match":{"indices":[]}}`,
		`{"match":{"indices":["r81_enr_src"],"match_field":""}}`,
		`{"match":{"indices":["r81_enr_src"],"match_field":"k","enrich_fields":[]}}`,
	} {
		if c, _, _ := doR81CovFeatReq(t, h, http.MethodPut, "/_enrich/policy/bad_pol", badBody, nil); c != http.StatusBadRequest {
			t.Fatalf("expected 400 on bad enrich policy %s, got %d", badBody, c)
		}
	}
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPut, "/_enrich/policy/r81_pol", `{"elasticsearch_version":"7.17.0","match":{"indices":["r81_enr_src"],"match_field":"k","enrich_fields":["extra"]}}`, nil); c != http.StatusOK {
		t.Fatalf("create enrich policy: %d %s", c, raw)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPut, "/_enrich/policy/r81_pol", `{"match":{"indices":["r81_enr_src"],"match_field":"k","enrich_fields":["extra"]}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 immutable enrich policy update, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_enrich/policy/r81_pol/_execute", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _execute, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_enrich/policy/missing_pol/_execute", "", nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing policy _execute, got %d", c)
	}
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPost, "/_enrich/policy/r81_pol/_execute", "", nil); c != http.StatusOK {
		t.Fatalf("execute enrich policy: %d %s", c, raw)
	}

	// executeEnrichProcessor edge/error branches
	if _, err := executeEnrichProcessor(s, map[string]any{"k": "v1"}, map[string]any{"field": "k", "target_field": "out", "max_matches": 0}); err == nil {
		t.Fatalf("expected error on max_matches=0")
	}
	if _, err := executeEnrichProcessor(s, map[string]any{}, map[string]any{"field": "k", "target_field": "out", "ignore_missing": false}); err == nil {
		t.Fatalf("expected error on missing field with ignore_missing=false")
	}
	if ok, err := executeEnrichProcessor(s, map[string]any{"k": "v1", "out": "keep"}, map[string]any{"field": "k", "target_field": "out", "override": false}); err != nil || ok {
		t.Fatalf("expected no-op on override=false, got ok=%v err=%v", ok, err)
	}
	if _, err := executeEnrichProcessor(s, map[string]any{"k": "v1"}, map[string]any{"field": "k", "target_field": "out", "shape_relation": 99}); err == nil {
		t.Fatalf("expected error on non-string shape_relation")
	}
	docMatch := map[string]any{"k": "v1"}
	if ok, err := executeEnrichProcessor(s, docMatch, map[string]any{"field": "k", "target_field": "out", "policy_name": "r81_pol", "max_matches": 2}); err != nil || !ok {
		t.Fatalf("expected enrich match on executed snapshot policy, got ok=%v err=%v", ok, err)
	}
	docInline := map[string]any{"k": []any{"a"}}
	if ok, err := executeEnrichProcessor(s, docInline, map[string]any{"field": "k", "target_field": "out", "lookup": map[string]any{"a": map[string]any{"x": 1}}}); err != nil || !ok {
		t.Fatalf("expected enrich lookup match, got ok=%v err=%v", ok, err)
	}

	// 4. handleResizeOrCloneIndex error branches
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_src_clone", `{"settings":{"number_of_shards":2},"mappings":{"properties":{"a":{"type":"keyword"}}}}`, nil)
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/r81_src_clone/_clone/r81_dst_clone", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET clone, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_src_clone/_clone/r81_dst_clone?copy_settings=true", `{}`, map[string]string{"Accept": "application/vnd.elasticsearch+json;compatible-with=8"}); c != http.StatusBadRequest {
		t.Fatalf("expected 400 copy_settings in ES8, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_src_clone/_clone/r81_dst_clone?copy_settings=false", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 copy_settings=false in ES7, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_src_clone/_clone/BAD_TARGET", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid target name, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_ds_ro/_clone/r81_dst_clone", `{}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 clone data stream, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_missing_src/_clone/r81_dst_clone", `{}`, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 clone missing src, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_src_clone/_split/r81_dst_split", `{"settings":{"number_of_routing_shards":4}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 split changing routing shards, got %d", c)
	}
	mb.execDDLErr = errors.New("clone ddl fail")
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_src_clone/_clone/r81_dst_clone", `{}`, nil); c != http.StatusInternalServerError {
		t.Fatalf("expected 500 clone ExecDDL fail, got %d", c)
	}
	mb.execDDLErr = nil
}

func TestRound81CovFeat_DataStreamLifecycleAndSearchRuntime(t *testing.T) {
	t.Parallel()

	mb := &mockErrBackendR81CovFeat{MemoryBackend: NewMemoryBackend(false)}
	s := NewServer("es_r81_dsl", mb, transpiler.TranspilerOptions{ES8Compat: false})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Create normal & hidden data streams
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/_index_template/r81_dsl_tpl", `{"index_patterns":["r81_dsl_*",".r81_hidden_*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"loc":{"type":"geo_point","time_series_metric":"position"}}}}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/_data_stream/r81_dsl_a", "", nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/_data_stream/r81_dsl_b", "", nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/_data_stream/.r81_hidden_c", "", nil)

	// normalizeAndValidateDataStreamLifecycle error branches via PUT /_data_stream/{name}/_lifecycle
	for _, badLC := range []string{
		`{"data_retention":123}`,
		`{"data_retention":"invalid"}`,
		`{"enabled":"yes"}`,
		`{"downsampling":"bad"}`,
		`{"downsampling":["bad"]}`,
		`{"downsampling":[{"fixed_interval":99}]}`,
		`{"downsampling":[{"fixed_interval":"bad"}]}`,
	} {
		if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
			s.handleDataStreamLifecycleR63(w, r, "r81_dsl_*")
		}, http.MethodPut, "/_data_stream/r81_dsl_*/_lifecycle", strings.NewReader(badLC), nil, nil, nil); c != http.StatusBadRequest {
			t.Fatalf("expected 400 on lifecycle %s, got %d", badLC, c)
		}
	}

	// Valid wildcard PUT, GET (hidden & include_defaults), missing concrete + ignore_unavailable, DELETE
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleDataStreamLifecycleR63(w, r, "r81_dsl_*")
	}, http.MethodPut, "/_data_stream/r81_dsl_*/_lifecycle", strings.NewReader(`{"data_retention":"7d","downsampling":[{"after":"1d","fixed_interval":"1h"}]}`), nil, nil, nil); c != http.StatusOK {
		t.Fatalf("wildcard PUT lifecycle failed: %d", c)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleDataStreamLifecycleR63(w, r, "r81_dsl_a,r81_missing_ds")
	}, http.MethodGet, "/_data_stream/r81_dsl_a,r81_missing_ds/_lifecycle", nil, nil, nil, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing concrete ds lifecycle, got %d", c)
	}
	if c, doc, raw := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleDataStreamLifecycleR63(w, r, "r81_dsl_*,r81_missing_ds")
	}, http.MethodGet, "/_data_stream/r81_dsl_*,r81_missing_ds/_lifecycle?ignore_unavailable=true&include_defaults=true&expand_wildcards=hidden", nil, nil, nil, nil); c != http.StatusOK {
		t.Fatalf("wildcard GET lifecycle failed: %d %s", c, raw)
	} else if doc["global_retention"] == nil {
		t.Fatalf("expected global_retention in GET lifecycle: %s", raw)
	}
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleDataStreamLifecycleR63(w, r, "r81_dsl_*")
	}, http.MethodDelete, "/_data_stream/r81_dsl_*/_lifecycle", nil, nil, nil, nil); c != http.StatusOK {
		t.Fatalf("wildcard DELETE lifecycle failed: %d", c)
	}

	// RBAC check on handleDataStreamLifecycleR63 (enable basicAuth so hasAuthConfiguredR68() is true)
	s.authMu.Lock()
	s.basicAuthUser = "admin"
	s.basicAuthPass = "secret"
	s.authMu.Unlock()
	denyP := r80SBLimitedPrincipalForR81CovFeat("dsl_deny", "other_*", []string{"read"})
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleDataStreamLifecycleR63(w, r, "r81_dsl_a,r81_dsl_b")
	}, http.MethodPut, "/_data_stream/r81_dsl_a,r81_dsl_b/_lifecycle", strings.NewReader(`{}`), nil, nil, denyP); c != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized ds lifecycle, got %d", c)
	}
	s.authMu.Lock()
	s.basicAuthUser = ""
	s.basicAuthPass = ""
	s.authMu.Unlock()

	// handleReindexR63 on data stream without op_type=create -> 400
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r81_dsl_a"},"dest":{"index":"r81_dsl_b"}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 reindex into ds without op_type=create, got %d", c)
	}

	// validateTSDBPositionMetricAggsR63 + backfillIndexSchemaPreserveVersionR63 error paths + emitRawBodyDeprecationWarningsR63
	tsSchema := schema.CompileIndexSchema("es_r81_dsl", "ts_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point", TimeSeriesMetric: "position"},
		},
	})
	if err := validateTSDBPositionMetricAggsR63(tsSchema, map[string]esast.AggSpec{
		"wrap": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs:  map[string]esast.AggSpec{"bad_avg": {Avg: &esast.MetricAggSpec{Field: "loc"}}},
		},
	}); err == nil {
		t.Fatalf("expected error on avg over geo_point position metric")
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.backfillIndexSchemaPreserveVersionR63(cancelledCtx, "ts_idx", tsSchema); err == nil {
		t.Fatalf("expected context canceled error on backfillIndexSchemaPreserveVersionR63")
	}
	mb.queryHitsErr = errors.New("hits fail")
	if err := s.backfillIndexSchemaPreserveVersionR63(context.Background(), "ts_idx", tsSchema); err == nil {
		t.Fatalf("expected QueryHits error on backfillIndexSchemaPreserveVersionR63")
	}
	mb.queryHitsErr = nil

	// emitRawBodyDeprecationWarningsR63 (ES7 mode)
	s.SetTargetESVersion("7.10.2")
	recWarn := httptest.NewRecorder()
	reqWarn := httptest.NewRequest(http.MethodPost, "/_search", nil)
	emitRawBodyDeprecationWarningsR63(recWarn, s, reqWarn, []byte(`{"query":{"geo_bounding_box":{"loc":{"type":"envelope"}}},"aggs":{"d":{"date_histogram":{"field":"@timestamp","interval":"1h"}}}}`))
	if len(recWarn.Header()["Warning"]) == 0 {
		t.Fatalf("expected deprecation warnings from emitRawBodyDeprecationWarningsR63")
	}
}

func r80SBLimitedPrincipalForR81CovFeat(name, idxPattern string, privs []string) *securityPrincipalR67 {
	pAny := make([]any, 0, len(privs))
	for _, pr := range privs {
		pAny = append(pAny, pr)
	}
	return &securityPrincipalR67{
		username:           name,
		roles:              []string{name + "_role"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			name + "_role": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{idxPattern},
						"privileges": pAny,
					},
				},
			},
		},
	}
}

func TestRound81CovFeat_MLResultsAndDataFrame(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_ml", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("elastic", "AdminPass1!", "")
	h := s.Handler()
	adminHdr := basicHdrR81CovFeat("elastic", "AdminPass1!")

	// Seed an ML job with in-memory _buckets and a datafeed
	s.mu.Lock()
	if s.mlJobs == nil {
		s.mlJobs = make(map[string]map[string]any)
	}
	s.mlJobs["r81_job"] = map[string]any{
		"job_id": "r81_job",
		"state":  "opened",
		"_buckets": map[string]any{
			"1700000000000": map[string]any{
				"job_id":        "r81_job",
				"result_type":   "bucket",
				"timestamp":     int64(1700000000000),
				"anomaly_score": 85.0,
				"is_interim":    false,
			},
			"1700000300000": map[string]any{
				"job_id":        "r81_job",
				"result_type":   "bucket",
				"timestamp":     int64(1700000300000),
				"anomaly_score": 15.0,
				"is_interim":    true,
			},
		},
	}
	if s.mlDatafeeds == nil {
		s.mlDatafeeds = make(map[string]map[string]any)
	}
	s.mlDatafeeds["r81_df"] = map[string]any{
		"datafeed_id": "r81_df",
		"job_id":      "r81_job",
		"indices":     []any{"r81_ml_src"},
	}
	s.mu.Unlock()

	// mlHandleJobResultsRoute validation + in-memory bucket fallback
	for _, tc := range []struct {
		segs []string
		url  string
		want int
	}{
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets"}, "/_ml/anomaly_detectors/r81_job/results/buckets?allow_no_match=bogus", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "missing_job", "results", "buckets"}, "/_ml/anomaly_detectors/missing_job/results/buckets", http.StatusNotFound},
		{[]string{"_ml", "anomaly_detectors", "miss_*", "results", "buckets"}, "/_ml/anomaly_detectors/miss_*/results/buckets?allow_no_match=false", http.StatusNotFound},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets"}, "/_ml/anomaly_detectors/r81_job/results/buckets?start=bad_date", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets"}, "/_ml/anomaly_detectors/r81_job/results/buckets?end=bad_date", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets"}, "/_ml/anomaly_detectors/r81_job/results/buckets?exclude_interim=bogus", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets"}, "/_ml/anomaly_detectors/r81_job/results/buckets?desc=bogus", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets"}, "/_ml/anomaly_detectors/r81_job/results/buckets?from=-1", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets"}, "/_ml/anomaly_detectors/r81_job/results/buckets?anomaly_score=nan_xyz", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets", "1700000000000"}, "/_ml/anomaly_detectors/r81_job/results/buckets/1700000000000?start=1", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets", "bad_ts"}, "/_ml/anomaly_detectors/r81_job/results/buckets/bad_ts", http.StatusBadRequest},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets", "1700000999000"}, "/_ml/anomaly_detectors/r81_job/results/buckets/1700000999000", http.StatusNotFound},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets", "1700000000000"}, "/_ml/anomaly_detectors/r81_job/results/buckets/1700000000000", http.StatusOK},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "buckets"}, "/_ml/anomaly_detectors/r81_job/results/buckets?start=1699999999000&end=1700000400000&exclude_interim=true&anomaly_score=50&sort=anomaly_score&desc=true", http.StatusOK},
		{[]string{"_ml", "anomaly_detectors", "r81_job", "results", "overall_buckets"}, "/_ml/anomaly_detectors/r81_job/results/overall_buckets?top_n=0", http.StatusBadRequest},
	} {
		c, _, raw := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
			mlHandleJobResultsRoute(s, w, r, tc.segs, nil)
		}, http.MethodGet, tc.url, nil, nil, adminHdr, &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}})
		if c != tc.want {
			t.Fatalf("mlHandleJobResultsRoute %s: expected %d, got %d (%s)", tc.url, tc.want, c, raw)
		}
	}

	// previewMLDatafeed validation branches
	if _, st, _, _ := previewMLDatafeed(s, nil, "r81_df", map[string]any{"datafeed_config": map[string]any{}}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 passing datafeed_config with dfID, got %d", st)
	}
	if _, st, _, _ := previewMLDatafeed(s, nil, "missing_df", nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 unknown dfID, got %d", st)
	}
	if _, st, _, _ := previewMLDatafeed(s, nil, "", nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 nil body previewMLDatafeed, got %d", st)
	}
	if _, st, _, _ := previewMLDatafeed(s, nil, "", map[string]any{
		"datafeed_config": map[string]any{"indices": []any{"x"}},
		"job_config":      map[string]any{"datafeed_config": map[string]any{"indices": []any{"y"}}},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 both datafeed_configs, got %d", st)
	}

	// handleMLDataFrame (_stats, _preview, _update, _start, bad routes)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_dfa_src", `{"mappings":{"properties":{"f1":{"type":"double"},"txt":{"type":"text"},"dt":{"type":"date"},"lbl":{"type":"keyword"}}}}`, adminHdr)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_dfa_src/_doc/1?refresh=true", `{"f1":1.5,"txt":"hello world test","dt":"2026-01-01T00:00:00Z","lbl":"a"}`, adminHdr)

	for _, p := range []string{"/_ml/data_frame", "/_ml/data_frame/not_analytics"} {
		if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, p, "", adminHdr); c != http.StatusNotFound {
			t.Fatalf("expected 404 on %s, got %d", p, c)
		}
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_stats", "", adminHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST _stats, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/_stats?allow_no_match=bogus", "", adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad allow_no_match _stats, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/missing_dfa/_stats", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing dfa _stats, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodHead, "/_ml/data_frame/analytics/_stats", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD _stats, got %d", c)
	}

	// Create 2 DFA jobs
	dfaBody := `{"source":{"index":"r81_dfa_src"},"dest":{"index":"r81_dfa_dst"},"analysis":{"classification":{"dependent_variable":"lbl","feature_processors":[{"n_gram_encoding":{"field":"txt","length":2,"n_grams":[1,2]}}]}},"allow_lazy_start":false}`
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_1", dfaBody, adminHdr); c != http.StatusOK {
		t.Fatalf("create dfa_1: %d %s", c, raw)
	}
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_2", dfaBody, adminHdr); c != http.StatusOK {
		t.Fatalf("create dfa_2: %d %s", c, raw)
	}

	// _preview branches
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/_preview", `{}`, adminHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PUT _preview, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_1/_preview", `{"config":{}}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 both id and config _preview, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_*/_preview", "", adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 wildcard matching >1 _preview, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_missing/_preview", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 unknown id _preview, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty _preview, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"config":"bad"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 non-object config _preview, got %d", c)
	}
	if c, _, raw := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_1/_preview", "", adminHdr); c != http.StatusOK {
		t.Fatalf("dfa_1 _preview failed: %d %s", c, raw)
	}

	// _update & _start branches (classification < 2 distinct values -> 400)
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodGet, "/_ml/data_frame/analytics/dfa_1/_update", "", adminHdr); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _update, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_missing/_update", `{}`, adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 missing _update, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_1/_start", `{"id":"other_id"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 inconsistent id _start, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_1/_start", "", adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 < 2 distinct classes _start, got %d", c)
	}

	// cross_cluster/api_key (round56_features.go L3184+)
	if c, _, _ := doR81CovFeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityAPI(w, r, []string{"_security", "cross_cluster", "api_key"})
	}, http.MethodPost, "/_security/cross_cluster/api_key", strings.NewReader(`{"name":"cc1","access":{}}`), nil, nil, nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth cross_cluster api_key, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":""}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty name cross_cluster api_key, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing access cross_cluster api_key, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{},"expiration":"bad"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad expiration cross_cluster api_key, got %d", c)
	}
	cCC, docCC, rawCC := doR81CovFeatReq(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{"search":[{"names":["logs-*"]}]},"expiration":"1d","metadata":{"env":"dev"}}`, adminHdr)
	if cCC != http.StatusOK {
		t.Fatalf("create cross_cluster api_key: %d %s", cCC, rawCC)
	}
	ccID, _ := docCC["id"].(string)
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+ccID, `{"access":{"search":[{"names":["metrics-*"]}]}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("update cross_cluster api_key: %d", c)
	}
}

func TestRound81CovFeat_ESQLExtraStages(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_esql", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Seed index + enrich policy for ES|QL ENRICH / DISSECT / GROK
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_enr_esql", `{"mappings":{"properties":{"key":{"type":"keyword"},"ip":{"type":"ip"},"dept":{"type":"keyword"}}}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_enr_esql/_doc/1?refresh=true", `{"key":"u1","ip":"10.1.0.1","dept":"eng"}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/_enrich/policy/r81_esql_pol", `{"match":{"indices":["r81_enr_esql"],"match_field":"key","enrich_fields":["dept"]}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPost, "/_enrich/policy/r81_esql_pol/_execute", "", nil)

	// DISSECT error & success branches
	req := httptest.NewRequest(http.MethodPost, "/_query", nil)
	recErr := httptest.NewRecorder()
	_, _, _, handled, ok := s.executeESQLExtraStageWithBody(recErr, req, nil, "DISSECT msg", "DISSECT MSG", nil, nil, map[string]string{})
	if !handled || ok || recErr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 DISSECT <2 tokens, got code=%d handled=%v ok=%v", recErr.Code, handled, ok)
	}

	recErr2 := httptest.NewRecorder()
	_, _, _, _, ok2 := s.executeESQLExtraStageWithBody(recErr2, req, nil, `DISSECT msg "%{unclosed"`, `DISSECT MSG "%{UNCLOSED"`, nil, nil, map[string]string{})
	if ok2 || recErr2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 unclosed DISSECT pattern, got %d", recErr2.Code)
	}

	recErrBig := httptest.NewRecorder()
	bigRows := []map[string]any{{"msg": strings.Repeat("a", maxIngestGrokDissectBytesRound63+10)}}
	_, _, _, _, okBig := s.executeESQLExtraStageWithBody(recErrBig, req, nil, `DISSECT msg "%{a}"`, `DISSECT MSG "%{A}"`, bigRows, []string{"msg"}, map[string]string{"msg": "keyword"})
	if okBig || recErrBig.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 oversized DISSECT msg, got %d", recErrBig.Code)
	}

	dissectRows := []map[string]any{{"msg": "alpha-beta"}, {"msg": nil}}
	outD, colsD, _, _, okD := s.executeESQLExtraStageWithBody(httptest.NewRecorder(), req, nil, `DISSECT msg "%{p1}-%{p2}" APPEND_SEPARATOR = ","`, `DISSECT MSG "%{P1}-%{P2}" APPEND_SEPARATOR = ","`, dissectRows, []string{"msg"}, map[string]string{"msg": "keyword"})
	if !okD || len(colsD) < 3 || outD[0]["p1"] != "alpha" {
		t.Fatalf("DISSECT failed: ok=%v cols=%v rows=%v", okD, colsD, outD)
	}

	// GROK error & typed capture branches
	recG1 := httptest.NewRecorder()
	if _, _, _, _, okG1 := s.executeESQLExtraStageWithBody(recG1, req, nil, "GROK msg", "GROK MSG", nil, nil, map[string]string{}); okG1 || recG1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 GROK <2 tokens, got %d", recG1.Code)
	}
	recG2 := httptest.NewRecorder()
	if _, _, _, _, okG2 := s.executeESQLExtraStageWithBody(recG2, req, nil, `GROK msg "%{NO_SUCH_GROK_PAT:x}"`, `GROK MSG "%{NO_SUCH_GROK_PAT:X}"`, nil, nil, map[string]string{}); okG2 || recG2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid GROK pattern, got %d", recG2.Code)
	}
	recGBig := httptest.NewRecorder()
	if _, _, _, _, okGBig := s.executeESQLExtraStageWithBody(recGBig, req, nil, `GROK msg "%{DATA:x}"`, `GROK MSG "%{DATA:X}"`, bigRows, []string{"msg"}, map[string]string{"msg": "keyword"}); okGBig || recGBig.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 oversized GROK msg, got %d", recGBig.Code)
	}
	grokRows := []map[string]any{{"msg": "42 3.5 true hello"}, {"msg": "no-match"}, {"msg": nil}}
	outG, _, typesG, _, okG := s.executeESQLExtraStageWithBody(httptest.NewRecorder(), req, nil, `GROK msg "%{INT:n:int} %{NUMBER:f:double} %{WORD:b:boolean} %{WORD:w}"`, `GROK MSG "%{INT:N:INT} %{NUMBER:F:DOUBLE} %{WORD:B:BOOLEAN} %{WORD:W}"`, grokRows, []string{"msg"}, map[string]string{"msg": "keyword"})
	if !okG || typesG["n"] != "long" || typesG["f"] != "double" || typesG["b"] != "boolean" || outG[0]["w"] != "hello" {
		t.Fatalf("GROK typed extraction failed: ok=%v types=%v rows=%v", okG, typesG, outG)
	}

	// ENRICH error & WITH/ON branches
	recE1 := httptest.NewRecorder()
	if _, _, _, _, okE1 := s.executeESQLExtraStageWithBody(recE1, req, nil, "ENRICH", "ENRICH", nil, nil, map[string]string{}); okE1 || recE1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 ENRICH missing policy, got %d", recE1.Code)
	}
	recE2 := httptest.NewRecorder()
	if _, _, _, _, okE2 := s.executeESQLExtraStageWithBody(recE2, req, nil, "ENRICH missing_pol", "ENRICH MISSING_POL", nil, nil, map[string]string{}); okE2 || recE2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 ENRICH unknown policy, got %d", recE2.Code)
	}
	enrRows := []map[string]any{{"uid": "u1"}}
	outE, colsE, _, _, okE := s.executeESQLExtraStageWithBody(httptest.NewRecorder(), req, nil, "ENRICH r81_esql_pol ON uid WITH out_dept = dept", "ENRICH R81_ESQL_POL ON UID WITH OUT_DEPT = DEPT", enrRows, []string{"uid"}, map[string]string{"uid": "keyword"})
	if !okE || len(colsE) < 2 || outE[0]["out_dept"] != "eng" {
		t.Fatalf("ENRICH failed: ok=%v cols=%v rows=%v", okE, colsE, outE)
	}

	// EQL sequence + until + sample
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_eql_seq", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword"},"event":{"properties":{"category":{"type":"keyword"}}}}}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_eql_seq/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:01Z","host":"h1","event":{"category":"process"}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_eql_seq/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:00:02Z","host":"h1","event":{"category":"file"}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_eql_seq/_doc/3?refresh=true", `{"@timestamp":"2026-01-01T00:00:03Z","host":"h1","event":{"category":"network"}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_eql_seq/_doc/4?refresh=true", `{"@timestamp":"2026-01-01T00:00:04Z","host":"h2","event":{"category":"process"}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_eql_seq/_doc/5?refresh=true", `{"@timestamp":"2026-01-01T00:00:05Z","host":"h2","event":{"category":"network"}}`, nil)
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_eql_seq/_eql/search", `{"query":"sequence by host [process where true] [network where true] until [file where true]"}`, nil); c != http.StatusOK || doc["hits"] == nil {
		t.Fatalf("EQL sequence until failed: %d %s", c, raw)
	}
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_eql_seq/_eql/search", `{"query":"sample by host [process where true] [network where true]"}`, nil); c != http.StatusOK || doc["hits"] == nil {
		t.Fatalf("EQL sample failed: %d %s", c, raw)
	}
}

func TestRound81CovFeat_SearchTemplatesAndMTermVectors(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_tpl", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_tpl_idx", `{"mappings":{"properties":{"title":{"type":"text"},"cnt":{"type":"long"}}}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_tpl_idx/_doc/1?refresh=true", `{"title":"search template test","cnt":5}`, nil)

	// Render template invalid JSON / mustache error / invalid rendered JSON / valid coercion
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_render/template", `{bad`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json render template, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_render/template", `{"source":"{\"query\":{\"match\":{\"title\":\"{{q\"}","params":{"q":"x"}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 mustache error render template, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/_render/template", `{"source":"{\"size\": }","params":{}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid rendered json, got %d", c)
	}
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/_render/template", `{"source":"{\"size\":\"{{sz}}\",\"min_score\":\"{{ms}}\",\"explain\":\"{{ex}}\",\"_source\":\"{{src}}\"}","params":{"sz":"5","ms":"0.5","ex":"true","src":"false"}}`, nil); c != http.StatusOK || doc["template_output"] == nil {
		t.Fatalf("render template failed: %d %s", c, raw)
	}

	// _search/template
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_search/template?source_content_type=application/json", `{"source":"{\"size\":\"1\",\"query\":{\"match\":{\"title\":\"{{q}}\"}}}","params":{"q":"template"},"typed_keys":true}`, nil); c != http.StatusOK {
		t.Fatalf("_search/template failed: %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_search/template", `{"source":"{\"size\": ","params":{}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid rendered json in _search/template, got %d", c)
	}

	// _msearch/template
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_msearch/template", "", nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty _msearch/template, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_msearch/template", "{}\n", nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 odd lines _msearch/template, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_msearch/template", "{bad\n{}\n", nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad header _msearch/template, got %d", c)
	}
	// Mixed valid + per-item errors (missing template id & mustache error & invalid rendered json)
	msearchBody := "{}\n{\"source\":{\"size\":1}}\n{}\n{\"id\":\"missing_stored_tpl\"}\n{}\n{\"source\":\"{{bad\"}\n{}\n{\"source\":\"{\\\"size\\\": }\"}\n"
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_msearch/template", msearchBody, nil); c != http.StatusOK || doc["responses"] == nil {
		t.Fatalf("_msearch/template mixed failed: %d %s", c, raw)
	}

	// _mtermvectors branches
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodDelete, "/r81_tpl_idx/_mtermvectors", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 DELETE _mtermvectors, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_mtermvectors", `{bad`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json _mtermvectors, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_mtermvectors", `{"bad_param":1}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 unsupported key _mtermvectors, got %d", c)
	}
	if c, _, _ := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_mtermvectors", `{"version":0,"ids":["1"]}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 version<=0 _mtermvectors, got %d", c)
	}
	if c, doc, raw := doR81CovFeatReq(t, h, http.MethodPost, "/r81_tpl_idx/_mtermvectors?field_statistics=true&positions=true&offsets=true", `{"ids":["1"]}`, nil); c != http.StatusOK || doc["docs"] == nil {
		t.Fatalf("_mtermvectors failed: %d %s", c, raw)
	}
}

func buildOLE2FixtureR81CovFeat() []byte {
	const secSize = 512
	const totalSectors = 7 // header (1) + 6 data sectors (0..5)
	buf := make([]byte, totalSectors*secSize)

	// OLE2 header
	copy(buf[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(buf[30:32], 9)   // secShift = 9 (512)
	binary.LittleEndian.PutUint16(buf[32:34], 6)   // miniShift = 6 (64)
	binary.LittleEndian.PutUint32(buf[48:52], 1)   // firstDirSec = 1
	binary.LittleEndian.PutUint32(buf[56:60], 256) // miniCutoff = 256
	binary.LittleEndian.PutUint32(buf[60:64], 2)   // firstMiniFATSec = 2
	binary.LittleEndian.PutUint32(buf[72:76], 0)   // numDIFAT
	binary.LittleEndian.PutUint32(buf[76:80], 0)   // DIFAT[0] = sector 0 (FAT)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(buf[76+i*4:80+i*4], 0xFFFFFFFF)
	}

	writeSec := func(sec uint32) []byte {
		off := int(sec+1) * secSize
		return buf[off : off+secSize]
	}

	// Sector 0: FAT
	fatSec := writeSec(0)
	for i := 0; i < 128; i++ {
		binary.LittleEndian.PutUint32(fatSec[i*4:i*4+4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(fatSec[0*4:1*4], 0xFFFFFFFD) // FATSECT
	binary.LittleEndian.PutUint32(fatSec[1*4:2*4], 0xFFFFFFFE) // Dir end
	binary.LittleEndian.PutUint32(fatSec[2*4:3*4], 0xFFFFFFFE) // MiniFAT end
	binary.LittleEndian.PutUint32(fatSec[3*4:4*4], 0xFFFFFFFE) // Root mini-stream end
	binary.LittleEndian.PutUint32(fatSec[4*4:5*4], 5)          // WordDocument sector 4 -> 5
	binary.LittleEndian.PutUint32(fatSec[5*4:6*4], 0xFFFFFFFE) // WordDocument end

	// Sector 2: MiniFAT
	mfSec := writeSec(2)
	for i := 0; i < 128; i++ {
		binary.LittleEndian.PutUint32(mfSec[i*4:i*4+4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(mfSec[0*4:1*4], 1)          // mini-sector 0 -> 1 ("0Table")
	binary.LittleEndian.PutUint32(mfSec[1*4:2*4], 0xFFFFFFFE) // end

	// Sector 3: Root mini-stream data
	rootStream := writeSec(3)
	copy(rootStream[0:64], bytes.Repeat([]byte("T"), 64))
	copy(rootStream[64:128], bytes.Repeat([]byte("U"), 64))

	// Sectors 4..5: WordDocument data
	copy(writeSec(4), bytes.Repeat([]byte("W"), 512))
	copy(writeSec(5), bytes.Repeat([]byte("D"), 512))

	// Sector 1: Directory (4 entries of 128 bytes)
	dirSec := writeSec(1)
	putDirEntry := func(idx int, name string, objType byte, startSec uint32, sz uint32) {
		ent := dirSec[idx*128 : (idx+1)*128]
		u16 := utf16.Encode([]rune(name))
		for i, ch := range u16 {
			binary.LittleEndian.PutUint16(ent[i*2:i*2+2], ch)
		}
		binary.LittleEndian.PutUint16(ent[64:66], uint16((len(u16)+1)*2))
		ent[66] = objType
		binary.LittleEndian.PutUint32(ent[116:120], startSec)
		binary.LittleEndian.PutUint32(ent[120:124], sz)
	}
	putDirEntry(0, "Root Entry", 5, 3, 512)
	putDirEntry(1, "WordDocument", 2, 4, 600) // >= 256 -> FAT chain
	putDirEntry(2, "0Table", 2, 0, 100)       // < 256 -> MiniFAT chain
	putDirEntry(3, "IgnoredStream", 2, 0, 10) // skipped by switch default

	return buf
}

func TestRound81CovFeat_MoreLikeThisAndOLE2(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_mlt", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_mlt_idx", `{"mappings":{"properties":{"title":{"type":"text"},"body":{"type":"text"}}}}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_mlt_idx/_doc/d1?refresh=true", `{"title":"distributed search engine","body":"apache doris inverted index"}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_mlt_idx/_doc/d2?refresh=true", `{"title":"distributed query planner","body":"vectorized execution"}`, nil)
	_, _, _ = doR81CovFeatReq(t, h, http.MethodPut, "/r81_mlt_idx/_doc/d3?refresh=true", `{"title":"unrelated topic","body":"banana"}`, nil)

	// preResolveMoreLikeThisQueryRound63 with doc ref, inline doc, unlike, stop_words, minimum_should_match
	mlt := &esast.MoreLikeThisQuery{
		Fields: []string{"title", "body"},
		Like: []any{
			map[string]any{"_index": "r81_mlt_idx", "_id": "d1"},
			map[string]any{"doc": map[string]any{"title": "search engine"}},
			"distributed",
		},
		Unlike:             []any{"banana"},
		StopWords:          []string{"topic"},
		MinWordLength:      3,
		MaxWordLength:      20,
		MinTermFreq:        1,
		MinDocFreq:         1,
		MaxDocFreq:         10,
		MaxQueryTerms:      10,
		MinimumShouldMatch: "50%",
		Boost:              float64PtrR81CovFeat(1.5),
		Include:            false,
	}
	qRes, err := s.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r81_mlt_idx"}, mlt)
	if err != nil || qRes == nil {
		t.Fatalf("preResolveMoreLikeThisQueryRound63 failed: err=%v q=%v", err, qRes)
	}
	// MinimumShouldMatch integer + empty candidateTerms after unlike -> MatchNone
	mltNone := &esast.MoreLikeThisQuery{
		Fields:             []string{"title"},
		Like:               []any{"banana"},
		Unlike:             []any{"banana"},
		MinimumShouldMatch: "2",
	}
	qNone, err := s.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r81_mlt_idx"}, mltNone)
	if err != nil || qNone == nil || qNone.MatchNone == nil {
		t.Fatalf("expected MatchNone when all like terms unliked, got %v err=%v", qNone, err)
	}

	// parseOLE2StreamsRound63: short, invalid secShift, and valid synthetic OLE2 with FAT + MiniFAT
	if m := parseOLE2StreamsRound63([]byte("short")); len(m) != 0 {
		t.Fatalf("expected empty map for short OLE2, got %v", m)
	}
	badShift := make([]byte, 512)
	binary.LittleEndian.PutUint16(badShift[30:32], 3) // < 7
	if m := parseOLE2StreamsRound63(badShift); len(m) != 0 {
		t.Fatalf("expected empty map for bad secShift, got %v", m)
	}
	oleRaw := buildOLE2FixtureR81CovFeat()
	streams := parseOLE2StreamsRound63(oleRaw)
	if len(streams["WordDocument"]) != 600 || len(streams["0Table"]) != 100 {
		t.Fatalf("unexpected parsed OLE2 streams: wd=%d 0t=%d", len(streams["WordDocument"]), len(streams["0Table"]))
	}
	if _, hasIgnored := streams["IgnoredStream"]; hasIgnored {
		t.Fatalf("expected IgnoredStream to be filtered out")
	}
}

func TestRound81CovFeat_MemBackendAggBranchAndDates(t *testing.T) {
	t.Parallel()

	baseRows := []map[string]any{
		{"_id": "1", "grp": "a", "val": 10.0, "tags": []any{"x", "y"}},
		{"_id": "2", "grp": "a", "val": 20.0, "tags": []any{"x"}},
		{"_id": "3", "grp": "b", "val": 5.0, "tags": []any{"z"}},
	}

	// HAVING COUNT > 0, HAVING SUM > 0, HAVING _doc_count > 1, __meta_total, __meta_query_total
	if rows := evalAggBranch(baseRows, "SELECT 't' AS `_agg_name`, CAST(`grp` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `grp` IS NOT NULL GROUP BY `_bucket_key` HAVING `_doc_count` > 1 ORDER BY `_doc_count` ASC LIMIT 5"); len(rows) != 1 || rows[0].BucketKey != "a" {
		t.Fatalf("unexpected HAVING _doc_count result: %v", rows)
	}
	if rows := evalAggBranch(baseRows, "SELECT '__meta_total' AS `_agg_name`, '_count' AS `_bucket_key`, COUNT(*) AS `_doc_count` FROM `base_matched` WHERE `grp` = 'a'"); len(rows) != 1 || rows[0].DocCount != 2 {
		t.Fatalf("unexpected __meta_total filtered result: %v", rows)
	}
	if rows := evalAggBranch(baseRows, "SELECT '__meta_query_total' AS `_agg_name`, '_count' AS `_bucket_key`, COUNT(*) AS `_doc_count` FROM `base_matched`"); len(rows) != 1 || rows[0].DocCount != 3 {
		t.Fatalf("unexpected __meta_query_total result: %v", rows)
	}
	if rows := evalAggBranch(baseRows, "SELECT '__raw_vals__p' AS `_agg_name`, CONCAT(CAST(`grp` AS STRING), '\\x1f_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(CAST(`val` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(`val`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `grp` HAVING COUNT(`val`) > 0"); len(rows) != 2 {
		t.Fatalf("unexpected sub raw values result: %v", rows)
	}
	if rows := evalAggBranch(baseRows, "SELECT '__raw_vals__p' AS `_agg_name`, CONCAT('_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(CAST(`val` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(`val`) AS DOUBLE) AS `_doc_count` FROM `base_matched` HAVING SUM(1) > 0"); len(rows) != 1 || rows[0].DocCount != 3 {
		t.Fatalf("unexpected raw values result: %v", rows)
	}
	if rows := evalAggBranch(baseRows, "SELECT 'arr' AS `_agg_name`, CAST(`_elem` AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC LIMIT 5"); len(rows) != 3 {
		t.Fatalf("unexpected array explode result: %v", rows)
	}

	// Date & TZ helpers
	row := map[string]any{
		"dt":    "2026-03-08 02:30:00.123456", // US spring-forward DST gap
		"day":   int64(2),
		"fday":  2.4,
		"bad":   "not-a-number",
		"nullc": nil,
	}
	if v := memEvalConvertTZMemoR85(row, "dt", "'America/New_York'", "'UTC'", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected non-nil DST spring-forward memEvalConvertTZ")
	}
	if v := memEvalConvertTZMemoR85(row, "dt", "'Bad/Zone'", "'UTC'", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on invalid timezone")
	}
	for _, unit := range []string{"'second'", "'minute'", "'hour'", "'day'", "'week'", "'month'", "'quarter'", "'year'"} {
		if v := memEvalDateTruncMemoR85(row, "dt", unit, 0, newMemExprEvalMemoR85()); v == nil {
			t.Fatalf("expected non-nil memEvalDateTrunc for %s", unit)
		}
	}
	if v := memEvalDateTruncMemoR85(row, "'day'", "dt", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected swapped-arg memEvalDateTrunc to work")
	}
	if v := memEvalDateTruncMemoR85(row, "dt", "'bogus'", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil for invalid DateTrunc unit")
	}
	if v := memEvalMicrosecondMemoR85(row, "dt", 0, newMemExprEvalMemoR85()); v != int64(123456) {
		t.Fatalf("expected 123456 microseconds, got %v", v)
	}
	if v := memEvalUnixTimestampMemoR85(row, "dt", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected non-nil unix timestamp")
	}
	if v := memEvalDaysAddR79MemoR85(row, "dt", "day", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected non-nil DaysAdd")
	}
	if v := memEvalDaysAddR79MemoR85(row, "dt", "fday", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected non-nil float DaysAdd")
	}
	if v := memEvalDaysAddR79MemoR85(row, "dt", "1 + 2", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected non-nil arith DaysAdd")
	}
	if v := memEvalDaysAddR79MemoR85(row, "dt", "bad", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on bad DaysAdd")
	}
	for _, expr := range []string{
		"CAST(`ts` AS DATETIME)",
		"CAST(`ts` AS DATETIMEV2)",
		"CAST(`ts` AS DATETIMEV2(6))",
	} {
		if inner, ok := trimDateTimeCastInnerR64Mem(expr, len("CAST(")); !ok || inner != "`ts`" {
			t.Fatalf("trimDateTimeCastInnerR64Mem(%s) failed: inner=%q ok=%v", expr, inner, ok)
		}
	}
	if _, ok := trimDateTimeCastInnerR64Mem("CAST(`ts` AS DATETIMEV2(abc))", len("CAST(")); ok {
		t.Fatalf("expected false for non-digit DATETIMEV2 scale")
	}
}

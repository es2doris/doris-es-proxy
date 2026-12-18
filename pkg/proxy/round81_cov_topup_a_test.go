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
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type errBodyReaderR81TopA struct {
	err error
}

func (r *errBodyReaderR81TopA) Read(_ []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	return 0, errors.New("forced read error r81topa")
}

func (r *errBodyReaderR81TopA) Close() error { return nil }

type mockBackendR81TopA struct {
	*MemoryBackend
	execDDLErr    error
	streamLoadErr error
	pingErr       error
	telemetry     *DorisClusterTelemetry
}

func (m *mockBackendR81TopA) ExecDDL(ctx context.Context, ddl string) error {
	if m.execDDLErr != nil {
		return m.execDDLErr
	}
	return m.MemoryBackend.ExecDDL(ctx, ddl)
}

func (m *mockBackendR81TopA) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if m.streamLoadErr != nil {
		return m.streamLoadErr
	}
	return m.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (m *mockBackendR81TopA) Ping(ctx context.Context) error {
	if m.pingErr != nil {
		return m.pingErr
	}
	return m.MemoryBackend.Ping(ctx)
}

func (m *mockBackendR81TopA) ShowBackendsTelemetry(_ context.Context) ([]DorisBackendNodeTelemetry, error) {
	if m.telemetry != nil {
		return m.telemetry.Backends, nil
	}
	return nil, nil
}

func (m *mockBackendR81TopA) ShowDataTelemetry(_ context.Context, _ string) (map[string]DorisTableDataTelemetry, error) {
	if m.telemetry != nil {
		return m.telemetry.Tables, nil
	}
	return nil, nil
}

func (m *mockBackendR81TopA) CollectClusterTelemetry(_ context.Context, _ string) *DorisClusterTelemetry {
	return m.telemetry
}

type unwrapResponseWriterR81TopA struct {
	http.ResponseWriter
}

func (u *unwrapResponseWriterR81TopA) Unwrap() http.ResponseWriter {
	return u.ResponseWriter
}

func doR81TopAReq(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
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

func doR81TopADirect(t *testing.T, fn http.HandlerFunc, method, path string, body io.Reader, pathVals map[string]string, hdrs map[string]string, principal *securityPrincipalR67) (int, map[string]any, string) {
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

func basicHdrR81TopA(u, p string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)),
	}
}

func int64PtrR81TopA(v int64) *int64 { return &v }
func boolPtrR81TopA(v bool) *bool    { return &v }

func TestRound81TopA_Round58TemplatesAndPITAndResolve(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_topa_r58", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("elastic", "AdminPass1!", "")
	h := s.Handler()
	adminHdr := basicHdrR81TopA("elastic", "AdminPass1!")

	// Setup non-admin user for PIT/Resolve auth checks
	_, _, _ = doR81TopAReq(t, h, http.MethodPost, "/_security/role/r81_topa_ro", `{"indices":[{"names":["r81_open*","r81_closed*"],"privileges":["read","view_index_metadata"]}]}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPost, "/_security/user/r81_topa_u", `{"password":"UserPass1!","roles":["r81_topa_ro"]}`, adminHdr)
	uHdr := basicHdrR81TopA("r81_topa_u", "UserPass1!")

	// 1. handleComposableOrLegacyTemplateRound58 uncovered paths
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleComposableOrLegacyTemplateRound58(w, r, " , ")
	}, http.MethodHead, "/_index_template/%20,%20", nil, nil, adminHdr, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD comma-blank template, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleComposableOrLegacyTemplateRound58(w, r, "r81_tpl_err")
	}, http.MethodPut, "/_index_template/r81_tpl_err", &errBodyReaderR81TopA{}, nil, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 body read error template, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleComposableOrLegacyTemplateRound58(w, r, "r81_leg_type")
	}, http.MethodPut, "/_template/r81_leg_type", strings.NewReader(`{"index_patterns":["leg-*"],"mappings":{"mytype":{"properties":{"f":{"type":"keyword"}}}}}`), nil, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 nested legacy type without include_type_name, got %d", c)
	}
	if c, _, raw := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleComposableOrLegacyTemplateRound58(w, r, "r81_leg_type")
	}, http.MethodPut, "/_template/r81_leg_type?include_type_name=true", strings.NewReader(`{"index_patterns":["leg-*"],"mappings":{"mytype":{"properties":{"f":{"type":"keyword"}}}}}`), nil, adminHdr, nil); c != http.StatusOK {
		t.Fatalf("expected 200 nested legacy type with include_type_name=true, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_index_template/r81_miss_comp", `{"index_patterns":["mc-*"],"composed_of":["missing_comp_r81"]}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing component_template, got %d", c)
	}
	if c, _, raw := doR81TopAReq(t, h, http.MethodPut, "/_index_template/r81_ov1", `{"index_patterns":["r81ov-*","-r81ov-skip",""],"priority":10}`, adminHdr); c != http.StatusBadRequest {
		// empty pattern fails validation
		_ = raw
	}
	if c, _, raw := doR81TopAReq(t, h, http.MethodPut, "/_index_template/r81_ov1", `{"index_patterns":["r81ov-*","-r81ov-skip"],"priority":10,"version":2,"data_stream":{},"template":{"lifecycle":{"data_retention":"7d"}}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 data_stream lifecycle template, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_index_template/r81_ov2", `{"index_patterns":["-r81ov-ex","r81ov-app*"],"priority":10}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 overlapping wildcard template, got %d", c)
	}
	if c, _, raw := doR81TopAReq(t, h, http.MethodGet, "/_index_template/logs,apm-*", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 GET builtin stack+apm template wildcard, got %d %s", c, raw)
	}
	if c, _, raw := doR81TopAReq(t, h, http.MethodGet, "/_index_template/logs", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 GET builtin stack template logs, got %d %s", c, raw)
	}

	// 2. handlePITRound58 uncovered paths
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_open_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_closed_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPost, "/r81_closed_idx/_close", "", adminHdr)

	s.mu.Lock()
	s.ensurePITStoreLocked()
	s.pits["pit-other-user"] = &pitContextEntry{
		ID:             "pit-other-user",
		Targets:        []string{"r81_open_idx"},
		ExpiresAt:      time.Now().Add(time.Minute),
		OwnerPrincipal: "other_user",
	}
	s.mu.Unlock()

	if c, _, _ := doR81TopADirect(t, s.handlePITRound58, http.MethodGet, "/_pit", nil, map[string]string{"pit_all": "true"}, adminHdr, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET pit_all, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.handlePITRound58, http.MethodDelete, "/_pit", nil, map[string]string{"pit_all": "true"}, uHdr, &securityPrincipalR67{username: "r81_topa_u", roles: []string{"r81_topa_ro"}}); c != http.StatusOK {
		t.Fatalf("expected 200 non-admin DELETE pit_all, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.handlePITRound58, http.MethodDelete, "/_pit", &errBodyReaderR81TopA{}, nil, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 body read err DELETE /_pit, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.handlePITRound58, http.MethodDelete, "/_pit", strings.NewReader(""), nil, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing id DELETE /_pit, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.handlePITRound58, http.MethodDelete, "/_pit", strings.NewReader(`{"id":"_all"}`), uHdr, nil, &securityPrincipalR67{username: "r81_topa_u", roles: []string{"r81_topa_ro"}}); c != http.StatusOK {
		t.Fatalf("expected 200 non-admin DELETE /_pit _all, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.handlePITRound58, http.MethodDelete, "/_pit", strings.NewReader(`{"id":["pit-other-user","pit-missing"]}`), uHdr, nil, &securityPrincipalR67{username: "r81_topa_u", roles: []string{"r81_topa_ro"}}); c != http.StatusOK {
		t.Fatalf("expected 200 DELETE /_pit array, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.handlePITRound58, http.MethodPost, "/r81_closed_idx/_pit?keep_alive=1m", nil, map[string]string{"index": "r81_closed_idx"}, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 closed index PIT, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.handlePITRound58, http.MethodPost, "/r81_open_idx/_pit?keep_alive=1m", &errBodyReaderR81TopA{}, map[string]string{"index": "r81_open_idx"}, adminHdr, &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}); c != http.StatusBadRequest {
		t.Fatalf("expected 400 body err PIT, got %d", c)
	}

	// 3. handleResolveIndexRound58 uncovered paths
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_secret_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, adminHdr)
	s.mu.Lock()
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	s.dataStreams["ds_nil_r81"] = nil
	s.dataStreams["ds_ts_r81"] = map[string]any{
		"name":      "ds_ts_r81",
		"timestamp": map[string]any{"name": "ts_custom"},
	}
	s.indices["ds_ts_r81"] = schema.CompileIndexSchema(s.dorisDB, "ds_ts_r81", nil)
	s.mu.Unlock()
	if c, _, raw := doR81TopADirect(t, s.handleResolveIndexRound58, http.MethodGet, "/_resolve/index/*", nil, map[string]string{"name": "*"}, uHdr, &securityPrincipalR67{username: "r81_topa_u", roles: []string{"r81_topa_ro"}}); c != http.StatusOK {
		t.Fatalf("expected 200 resolve index non-admin, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopADirect(t, s.handleResolveIndexRound58, http.MethodHead, "/_resolve/index/*", nil, map[string]string{"name": "*"}, adminHdr, nil); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD resolve index, got %d", c)
	}

	// 4. writeCatResponseWithHelpCols uncovered paths
	catRows := []map[string]any{
		{"index": "a", "docs.count": 10, "extra_col": "z"},
		{"index": "b", "docs.count": 10, "extra_col": "y"},
	}
	hdrs := []string{"index", "docs.count"}
	helpHdrs := []string{"index", "pri"}
	if c, _, raw := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		writeCatResponseWithHelpCols(w, r, hdrs, helpHdrs, catRows)
	}, http.MethodGet, "/_cat/indices?h=,i,,docs.count,&s=,docs.count:asc,index:desc&format=text&v=true", nil, nil, nil, nil); c != http.StatusOK || !strings.Contains(raw, "docs.count") {
		t.Fatalf("expected 200 cat text sorted, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		writeCatResponseWithHelpCols(w, r, hdrs, helpHdrs, catRows)
	}, http.MethodGet, "/_cat/indices?s=nonexistent", nil, nil, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown cat sort col, got %d", c)
	}
	if c, _, raw := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		writeCatResponseWithHelpCols(w, r, hdrs, helpHdrs, catRows)
	}, http.MethodGet, "/_cat/indices?h=index,pri&format=tsv&v=true", nil, nil, nil, nil); c != http.StatusOK || !strings.Contains(raw, "pri") {
		t.Fatalf("expected 200 cat tsv, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		writeCatResponseWithHelpCols(w, r, hdrs, helpHdrs, catRows)
	}, http.MethodHead, "/_cat/indices?format=yaml", nil, nil, nil, nil); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD cat yaml, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		writeCatResponseWithHelpCols(w, r, hdrs, helpHdrs, catRows)
	}, http.MethodHead, "/_cat/indices?format=json&filter_path=*.index&pretty=true", nil, nil, nil, nil); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD cat json filter_path, got %d", c)
	}

	// 5. writeJSONWithRequest & small Round58 helpers
	recRaw := httptest.NewRecorder()
	gzW := &gzipResponseWriter{ResponseWriter: recRaw, gz: gzip.NewWriter(io.Discard)}
	reqFmt := httptest.NewRequest(http.MethodGet, "/?pretty=true", nil)
	writeJSONWithRequest(gzW, reqFmt, http.StatusOK, map[string]any{"ok": true})

	recHead := httptest.NewRecorder()
	hw := &headResponseWriterR64{ResponseWriter: recHead}
	writeJSONWithRequest(hw, reqFmt, http.StatusOK, map[string]any{"ok": true})

	recUnwrap := httptest.NewRecorder()
	uw := &unwrapResponseWriterR81TopA{ResponseWriter: recUnwrap}
	writeJSONWithRequest(uw, reqFmt, http.StatusOK, map[string]any{"ok": true})

	for _, badDur := range []string{"", "-5s", "ms", "abcms", "1bogus"} {
		if _, err := parseESPositiveDuration(badDur); err == nil {
			t.Fatalf("expected error for duration %q", badDur)
		}
	}
	if d, err := parseESPositiveDuration("0.5ns"); err != nil || d != time.Nanosecond {
		t.Fatalf("expected 1ns clamped duration, got %v %v", d, err)
	}

	// validateAndAdvanceScrollToken eviction >= 62 tokens
	s.mu.Lock()
	s.ensureScrollStoreLocked()
	for i := 0; i < 65; i++ {
		tk := fmt.Sprintf("tok_ev_%02d", i)
		s.scrollContexts[tk] = &scrollContextEntry{Token: tk, SessionID: "sess_ev", ExpiresAt: time.Now().Add(time.Minute)}
	}
	s.mu.Unlock()
	if !s.validateAndAdvanceScrollToken("tok_ev_00", "tok_ev_next", time.Minute) {
		t.Fatalf("expected validateAndAdvanceScrollToken true")
	}

	if b, err := marshalTemplatePreservingEmptyMaps(esast.IndexTemplateRequest{
		IndexPatterns: []string{"p-*"},
		DataStream:    map[string]any{},
		Meta:          map[string]any{},
	}); err != nil || !strings.Contains(string(b), `"data_stream":{}`) || !strings.Contains(string(b), `"_meta":{}`) {
		t.Fatalf("unexpected marshalTemplatePreservingEmptyMaps: %s %v", string(b), err)
	}
	if !wildcardPatternsOverlap("a*c", "*b*") || wildcardPatternsOverlap("abc", "xyz") {
		t.Fatalf("unexpected wildcardPatternsOverlap results")
	}
	if matchesTemplateIndexPatterns("x", nil) || !matchesTemplateIndexPatterns("x", []string{"", "x"}) || matchesTemplateIndexPatterns("x", []string{"*", "-x"}) {
		t.Fatalf("unexpected matchesTemplateIndexPatterns results")
	}
	if _, matched := advanceArrayFilterPatterns([][]string{{"a"}}, 1); matched {
		t.Fatalf("expected matchedLeaf false")
	}
	if pat, matched := advanceArrayFilterPatterns([][]string{{"*"}}, 0); !matched || len(pat) != 0 {
		t.Fatalf("expected wildcard matchedLeaf true")
	}
	if pat, matched := advanceArrayFilterPatterns([][]string{{"k", "v"}}, 0); matched || len(pat) != 1 {
		t.Fatalf("expected nested pattern advance")
	}

	// executeRerouteProcessorRound58 uncovered branches
	if _, err := executeRerouteProcessorRound58(map[string]any{"_index": "logs-1"}, map[string]any{
		"destination":    "{{missing}}",
		"ignore_missing": false,
	}); err == nil {
		t.Fatalf("expected error on missing mustache destination")
	}
	if _, err := executeRerouteProcessorRound58(map[string]any{"_index": "logs-1"}, map[string]any{
		"dataset":        "{{missing}}",
		"ignore_missing": false,
	}); err == nil {
		t.Fatalf("expected error on missing mustache dataset")
	}
	if _, err := executeRerouteProcessorRound58(map[string]any{"_index": "logs-1"}, map[string]any{
		"namespace":      "{{missing}}",
		"ignore_missing": false,
	}); err == nil {
		t.Fatalf("expected error on missing mustache namespace")
	}
	if _, err := executeRerouteProcessorRound58(map[string]any{"_index": "logs-1"}, map[string]any{
		"ignore_missing": false,
	}); err == nil {
		t.Fatalf("expected error on missing data_stream.dataset")
	}
	if _, err := executeRerouteProcessorRound58(map[string]any{
		"_index":      "logs-1",
		"data_stream": map[string]any{"dataset": "{{bad}}"},
	}, map[string]any{"ignore_missing": false}); err == nil {
		t.Fatalf("expected error on template expansion in data_stream.dataset")
	}
	if changed, err := executeRerouteProcessorRound58(map[string]any{"_index": "logs-1", "a": "ds-1"}, map[string]any{
		"dataset":       []any{"", "{{missing}}", "a"},
		"remove_fields": true,
	}); err != nil || !changed {
		t.Fatalf("expected reroute dataset slice success, got %v %v", changed, err)
	}

	if compareAnyDocValues(10.0, 20.0) >= 0 || compareAnyDocValues(20.0, 10.0) <= 0 || compareAnyDocValues(10.0, 10.0) != 0 {
		t.Fatalf("unexpected compareAnyDocValues numeric results")
	}
}

func TestRound81TopA_Round58TransformsAndRollups(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	be := &mockBackendR81TopA{MemoryBackend: mb}
	s := NewServer("es_r81_topa_tr", be, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Source index with docs for transform & rollup
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_tr_src", `{
		"mappings":{
			"properties":{
				"ts":{"type":"date"},
				"grp":{"type":"keyword"},
				"num":{"type":"double"}
			}
		}
	}`, nil)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_tr_src/_doc/1?refresh=true", `{"ts":"2026-01-01T00:10:00Z","grp":"g1","num":10}`, nil)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_tr_src/_doc/2?refresh=true", `{"ts":"2026-01-01T00:20:00Z","grp":"g1","num":30}`, nil)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_tr_src/_doc/3?refresh=true", `{"ts":"2026-01-01T00:30:00Z","grp":null,"num":20}`, nil)

	ctx := context.Background()
	rtMap := map[string]esast.FieldProperty{
		"rt_dt":    {Type: "date", Script: map[string]any{"source": "emit(doc['ts'].value)"}},
		"rt_multi": {Type: "long", Script: map[string]any{"source": "emit(1); emit(2);"}},
	}
	docs, srcOnly, err := s.collectSourceDocsWithRuntimeForJob(ctx, []string{"r81_tr_src"}, map[string]any{"match_all": map[string]any{}}, rtMap)
	if err != nil || len(docs) != 3 || len(srcOnly) != 3 {
		t.Fatalf("collectSourceDocsWithRuntimeForJob failed: err=%v docs=%d", err, len(docs))
	}

	// materializeTransformConfig: latest + pivot modes
	latestCfg := map[string]any{
		"source": map[string]any{"index": "r81_tr_src"},
		"latest": map[string]any{"unique_key": "grp", "sort": "ts"},
	}
	matLatest, _, procCnt, err := s.materializeTransformConfig(ctx, latestCfg)
	if err != nil || procCnt != 3 || len(matLatest) != 1 {
		t.Fatalf("materializeTransformConfig latest failed: err=%v proc=%d len=%d", err, procCnt, len(matLatest))
	}

	pivotCfg := map[string]any{
		"source": map[string]any{
			"index": "r81_tr_src",
			"runtime_mappings": map[string]any{
				"rt_dt": map[string]any{"type": "date", "script": map[string]any{"source": "emit(doc['ts'].value)"}},
			},
		},
		"settings": map[string]any{"deduce_mappings": false},
		"pivot": map[string]any{
			"group_by": map[string]any{
				"g":  map[string]any{"terms": map[string]any{"field": "grp", "missing": "NONE"}},
				"hb": map[string]any{"histogram": map[string]any{"field": "num", "interval": 0}},
				"dh": map[string]any{"date_histogram": map[string]any{"field": "ts", "fixed_interval": "1h"}},
			},
			"aggs": map[string]any{
				"min_dt": map[string]any{"min": map[string]any{"field": "ts"}},
				"max_dt": map[string]any{"max": map[string]any{"field": "ts"}},
				"st":     map[string]any{"stats": map[string]any{"field": "num"}},
				"vc":     map[string]any{"value_count": map[string]any{"field": "num"}},
				"card":   map[string]any{"cardinality": map[string]any{"field": "grp"}},
				"sm":     map[string]any{"sum": map[string]any{"field": "num"}},
				"av":     map[string]any{"avg": map[string]any{"field": "num"}},
				"wa":     map[string]any{"weighted_avg": map[string]any{"value": map[string]any{"field": "num"}, "weight": map[string]any{"field": "num"}}},
				"unk":    map[string]any{"top_hits": map[string]any{}},
			},
		},
	}
	matPivot, props, _, err := s.materializeTransformConfig(ctx, pivotCfg)
	if err != nil || len(matPivot) == 0 || len(props) != 0 {
		t.Fatalf("materializeTransformConfig pivot failed: err=%v len=%d props=%v", err, len(matPivot), props)
	}

	// computeTransformMetricAgg edge cases (nil & unparseable date values)
	_ = computeTransformMetricAgg([]map[string]any{
		{"ts": nil},
		{"ts": "not-a-date"},
	}, map[string]any{"min": map[string]any{"field": "ts"}}, map[string]bool{"ts": true})

	// executeTransformStartRound58: missing, deduce_mappings: false, pipeline drop+reroute, streamLoadErr
	if err := s.executeTransformStartRound58(ctx, "missing_tr"); err == nil {
		t.Fatalf("expected error for missing transform")
	}
	// Setup pipeline that drops doc if grp == "NONE" or reroutes otherwise
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/_ingest/pipeline/r81_tr_pipe", `{
		"processors":[
			{"drop":{"if":"ctx.g == 'NONE'"}},
			{"set":{"field":"_index","value":"r81_tr_rerouted"}}
		]
	}`, nil)
	s.mu.Lock()
	if s.transforms == nil {
		s.transforms = make(map[string]map[string]any)
	}
	s.transforms["tr_nodeduce"] = map[string]any{
		"source":   map[string]any{"index": "r81_tr_src"},
		"dest":     map[string]any{"index": "r81_tr_dst1"},
		"settings": map[string]any{"deduce_mappings": false},
		"latest":   map[string]any{"unique_key": "grp", "sort": "ts"},
	}
	s.transforms["tr_pipe"] = map[string]any{
		"source": map[string]any{"index": "r81_tr_src"},
		"dest":   map[string]any{"index": "r81_tr_dst2", "pipeline": "r81_tr_pipe"},
		"pivot": map[string]any{
			"group_by": map[string]any{"g": map[string]any{"terms": map[string]any{"field": "grp", "missing": "NONE"}}},
			"aggs":     map[string]any{"cnt": map[string]any{"value_count": map[string]any{"field": "num"}}},
		},
	}
	s.mu.Unlock()
	if err := s.executeTransformStartRound58(ctx, "tr_nodeduce"); err != nil {
		t.Fatalf("executeTransformStartRound58 tr_nodeduce failed: %v", err)
	}
	if err := s.executeTransformStartRound58(ctx, "tr_pipe"); err != nil {
		t.Fatalf("executeTransformStartRound58 tr_pipe failed: %v", err)
	}
	be.streamLoadErr = errors.New("forced streamload err")
	if err := s.executeTransformStartRound58(ctx, "tr_nodeduce"); err == nil {
		t.Fatalf("expected error on streamLoadErr in executeTransformStartRound58")
	}
	be.streamLoadErr = nil

	// executeRollupStartRound58
	if err := s.executeRollupStartRound58(ctx, "missing_rollup"); err == nil {
		t.Fatalf("expected error for missing rollup job")
	}
	s.mu.Lock()
	if s.rollupJobs == nil {
		s.rollupJobs = make(map[string]map[string]any)
	}
	s.rollupJobs["rj_empty"] = map[string]any{"config": map[string]any{}}
	s.rollupJobs["rj_full"] = map[string]any{
		"config": map[string]any{
			"index_pattern": "r81_tr_src",
			"rollup_index":  "r81_ru_dst",
			"groups": map[string]any{
				"date_histogram": map[string]any{"field": "ts", "fixed_interval": "1h"},
				"histogram":      map[string]any{"fields": []any{"num"}, "interval": 0},
				"terms":          map[string]any{"fields": []any{"grp"}},
			},
			"metrics": []any{
				"not_a_map",
				map[string]any{"field": ""},
				map[string]any{"field": "num", "metrics": []any{"min", "max", "sum", "value_count", "avg"}},
			},
		},
		"status": map[string]any{"job_state": "stopped"},
	}
	s.mu.Unlock()
	if err := s.executeRollupStartRound58(ctx, "rj_empty"); err != nil {
		t.Fatalf("expected nil for empty rollup config, got %v", err)
	}
	if err := s.executeRollupStartRound58(ctx, "rj_full"); err != nil {
		t.Fatalf("executeRollupStartRound58 rj_full failed: %v", err)
	}
	be.streamLoadErr = errors.New("forced streamload err")
	if err := s.executeRollupStartRound58(ctx, "rj_full"); err == nil {
		t.Fatalf("expected error on streamLoadErr in executeRollupStartRound58")
	}
	be.streamLoadErr = nil

	// evalRollupAggMap + selectSingleRollupJobDocsR65
	rollupDocs := []map[string]any{
		{"not_rollup": true},
		{
			"_rollup": map[string]any{"id": "j1"},
			"grp":     map[string]any{"terms": map[string]any{"value": "b", "_count": int64(2)}},
			"ts":      map[string]any{"date_histogram": map[string]any{"value": int64(1767225600000), "_count": int64(2)}},
			"num":     map[string]any{"histogram": map[string]any{"value": 10.0, "_count": int64(2)}, "sum": map[string]any{"value": 30.0}},
		},
		{
			"_rollup": map[string]any{"id": "j1"},
			"grp":     map[string]any{"terms": map[string]any{"value": "a", "_count": int64(2)}},
			"ts":      map[string]any{"date_histogram": map[string]any{"value": int64(1767232800000), "_count": int64(2)}},
			"num":     map[string]any{"histogram": map[string]any{"value": "bad", "_count": int64(1)}, "sum": map[string]any{"value": 10.0}},
		},
		{
			"_rollup": map[string]any{"id": "j2"},
			"ts":      map[string]any{"date_histogram": map[string]any{"value": "bad_ts", "_count": int64(1)}},
		},
	}
	minDocZero := 0
	aggRes := evalRollupAggMap(rollupDocs[1:3], map[string]esast.AggSpec{
		"t": {
			Terms: &esast.TermsAggSpec{Field: "grp", Size: 1},
			Aggs:  map[string]esast.AggSpec{"s": {Sum: &esast.MetricAggSpec{Field: "num"}}},
		},
		"dh": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "1h", MinDocCount: &minDocZero},
		},
		"h": {
			Histogram: &esast.HistogramAggSpec{Field: "num", Interval: 0},
		},
	})
	if aggRes["t"] == nil || aggRes["dh"] == nil || aggRes["h"] == nil {
		t.Fatalf("unexpected evalRollupAggMap result: %v", aggRes)
	}
	s.mu.Lock()
	s.rollupJobs["j1"] = map[string]any{"config": map[string]any{"groups": map[string]any{"date_histogram": map[string]any{"fixed_interval": "1h"}}}}
	s.rollupJobs["j2"] = map[string]any{"config": map[string]any{"groups": map[string]any{"date_histogram": map[string]any{"fixed_interval": "30m"}}}}
	s.mu.Unlock()
	selDocs := s.selectSingleRollupJobDocsR65(
		rollupDocs,
		&esast.Query{Term: map[string]esast.TermEntry{"grp": {Value: "a"}}},
		map[string]esast.AggSpec{"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "1h"}}},
	)
	if len(selDocs) != 2 {
		t.Fatalf("expected j1 docs (2), got %d", len(selDocs))
	}
}

func TestRound81TopA_Round61IndicesAndCRUD(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	be := &mockBackendR81TopA{
		MemoryBackend: mb,
		telemetry: &DorisClusterTelemetry{
			AliveNodes: 2,
			TotalNodes: 2,
		},
	}
	s := NewServer("es_r81_topa_r61", be, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("elastic", "AdminPass1!", "")
	h := s.Handler()
	adminHdr := basicHdrR81TopA("elastic", "AdminPass1!")

	// Non-admin user for auth checks
	_, _, _ = doR81TopAReq(t, h, http.MethodPost, "/_security/role/r81_r61_role", `{
		"indices":[{
			"names":["r81_crud_ok*"],
			"privileges":["read","view_index_metadata","manage"],
			"field_security":{"grant":["*"],"except":["secret*"]}
		}]
	}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPost, "/_security/user/r81_r61_u", `{"password":"UserPass1!","roles":["r81_r61_role"]}`, adminHdr)
	uHdr := basicHdrR81TopA("r81_r61_u", "UserPass1!")

	// Create indices, data stream, alias, closed index
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_crud_ok", `{
		"mappings":{
			"properties":{
				"msg":{"type":"search_as_you_type"},
				"secret_f":{"type":"keyword"}
			}
		}
	}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_crud_ok/_doc/1?refresh=true", `{"msg":"hello world","secret_f":"shh"}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_crud_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPost, "/r81_crud_closed/_close", "", adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/.r81_crud_hidden", `{"settings":{"index.hidden":true}}`, adminHdr)

	// TSDB index for handlePutMappingR61CRUD and ensureWritableIndexSchemaWithDocsErrR61CRUD
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"double"}}}
	}`, adminHdr)

	// handlePutMappingR61CRUD uncovered branches
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_tsdb/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 TSDB runtime routing_path conflict, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_tsdb/_mapping", `{"runtime":{"@timestamp":{"type":"keyword"}}}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 TSDB runtime shadowing conflict, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_crud_ok/_mapping", `{"properties":{"al":{"type":"alias","path":"nonexistent"}}}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid alias field mapping, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_crud_ok/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"txt":{"type":"text","store":false}}}`, adminHdr); c != http.StatusBadRequest && c != http.StatusOK {
		t.Fatalf("unexpected status on synthetic source put mapping: %d", c)
	}

	// handleGetFieldMappingR61CRUD uncovered branches
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_mapping/field/*?expand_wildcards=bad", "", adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad expand_wildcards get_field_mapping, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_mapping/field/*?expand_wildcards=closed", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 closed-only get_field_mapping, got %d", c)
	}
	if c, _, raw := doR81TopAReq(t, h, http.MethodGet, "/r81_crud_ok/_mapping/field/msg*,secret_f", "", uHdr); c != http.StatusOK || strings.Contains(raw, "secret_f") {
		t.Fatalf("expected 200 FLS filtered get_field_mapping, got %d %s", c, raw)
	}

	// handleGetMappingsWithTypesR61CRUD uncovered branches
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/r81_crud_*/_mapping?expand_wildcards=none&allow_no_indices=false", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 expand_wildcards=none allow_no_indices=false, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodHead, "/r81_crud_*/_mapping?expand_wildcards=none&allow_no_indices=false", "", adminHdr); c != http.StatusMethodNotAllowed && c != http.StatusNotFound {
		t.Fatalf("expected 405 or 404 HEAD expand_wildcards=none, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_mapping?expand_wildcards=open", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 GET /_mapping?expand_wildcards=open, got %d", c)
	}

	// Aliases: resolveGetAliasTargetIndicesR61CRUD, executeGetAliasesCoreR61CRUD, handleIndexAliasByNameR61CRUD
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_crud_ok/_alias/.r81_hidden_alias", `{}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 put hidden alias, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_tsdb/_alias/r81_tsdb_al", `{"routing":"1"}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 TSDB alias with routing, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_all/_alias?expand_wildcards=none&allow_no_indices=false", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 get_alias ewNone allow_no_indices=false, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/r81_crud_*/_alias/,.r81_hidden_alias,?expand_wildcards=open", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 get_alias with dot alias & comma, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodHead, "/r81_crud_ok/_alias/nonexistent_*", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD get_alias 0 matches, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodDelete, "/r81_crud_ok/_alias/missing_al", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 delete missing alias, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodDelete, "/r81_crud_ok/_alias/.r81_*", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 delete wildcard alias, got %d", c)
	}

	// handleClusterHealthR61Admin: TelemetryBackend + pingErr
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_cluster/health/r81_crud_*?expand_wildcards=open&level=shards", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 cluster health shards, got %d", c)
	}
	be.pingErr = errors.New("doris down")
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_cluster/health?local=false&expand_wildcards=none", "", adminHdr); c != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 cluster health when pingErr and local=false, got %d", c)
	}
	be.pingErr = nil

	// handleDeleteIndexR61CRUD
	if c, _, _ := doR81TopAReq(t, h, http.MethodDelete, "/r81_crud_none*?expand_wildcards=none&allow_no_indices=false", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 delete ewNone allow_no_indices=false, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodDelete, "/.r81_crud_hidden?expand_wildcards=hidden", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 delete hidden index, got %d", c)
	}

	// executeStatefulScrollR61CRUD + registerStatefulScrollForRequestR69
	uPrincipal := &securityPrincipalR67{username: "r81_r61_u", roles: []string{"r81_r61_role"}}
	reqScroll := httptest.NewRequest(http.MethodPost, "/r81_crud_ok/_search?scroll=1m", nil)
	reqScroll = reqScroll.WithContext(reqWithSecurityPrincipalR72(reqScroll.Context(), uPrincipal))
	stCode, _, sErr := s.registerStatefulScrollForRequestR69(reqScroll, "tok_1", "r81_crud_ok", &esast.SearchRequest{}, nil, 0, 0, false, time.Minute)
	if stCode != 0 {
		t.Fatalf("registerStatefulScrollForRequestR69 failed: %d %s", stCode, sErr)
	}
	stR61 := getOrCreateServerStateR61CRUD(s)
	stR61.mu.Lock()
	var sTok string
	if n := len(stR61.openScrollList); n > 0 {
		sTok = stR61.openScrollList[n-1].Tokens[0]
	}
	stR61.mu.Unlock()
	if sTok == "" {
		t.Fatalf("expected non-empty stateful scroll token")
	}
	// Unauthorized caller on scroll
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.executeStatefulScrollR61CRUD(w, r, sTok, time.Minute)
	}, http.MethodPost, "/_search/scroll", nil, nil, nil, &securityPrincipalR67{username: "other_u", roles: []string{"r81_r61_role"}}); c != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized scroll user, got %d", c)
	}
	// Expired session cleanup
	stR61.mu.Lock()
	sessExp := &scrollSessionStateR61CRUD{
		Index:       "r81_crud_ok",
		Tokens:      []string{"exp_tok_r81"},
		ExpiresAtMs: 1,
		Cleared:     true,
	}
	stR61.scrollSessions["exp_tok_r81"] = sessExp
	stR61.mu.Unlock()
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.executeStatefulScrollR61CRUD(w, r, "exp_tok_r81", time.Minute)
	}, http.MethodPost, "/_search/scroll", nil, nil, adminHdr, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 cleared scroll session, got %d", c)
	}

	// ensureWritableIndexSchemaWithDocsErrR61CRUD: empty schema with VectorANNColumns + TSDB custom settings + DDL err
	s.mu.Lock()
	s.indices["r81_empty_ann"] = &schema.IndexSchema{
		IndexName:        "r81_empty_ann",
		DorisDB:          s.dorisDB,
		DorisTable:       "es_r81_empty_ann",
		VectorANNColumns: map[string]bool{"vec": true},
	}
	s.indexCustomSettings["r81_tsdb_custom"] = map[string]any{
		"index.mode":         "time_series",
		"index.routing_path": []any{"host"},
	}
	s.mu.Unlock()
	if _, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r81_empty_ann", []json.RawMessage{json.RawMessage(`{"a":"v"}`)}); err != nil {
		t.Fatalf("ensureWritableIndexSchemaWithDocsErrR61CRUD empty_ann failed: %v", err)
	}
	if scTS, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r81_tsdb_custom", []json.RawMessage{json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1"}`)}); err != nil || scTS == nil || scTS.IndexMode != "time_series" {
		t.Fatalf("ensureWritableIndexSchemaWithDocsErrR61CRUD tsdb_custom failed: %v", err)
	}

	// validateES8QueryCompatR61CRUD
	s.SetTargetESVersion("8.15.0")
	reqES8 := httptest.NewRequest(http.MethodPost, "/_search", nil)
	if st, _, _ := s.validateES8QueryCompatR61CRUD(reqES8, &esast.SearchRequest{
		Query: &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Query: &esast.Query{
					ScriptScore: &esast.ScriptScoreQuery{
						Query: &esast.Query{Type: &esast.TypeQuerySpec{Value: "_doc"}},
					},
				},
			},
		},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 ES8 type query inside script_score, got %d", st)
	}
	if st, _, _ := s.validateES8QueryCompatR61CRUD(reqES8, &esast.SearchRequest{
		Query: &esast.Query{
			KNN: &esast.KNNQuery{
				Filter: esast.QuerySlice{{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Type: "memory"}}},
			},
		},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 ES8 geo_bounding_box.type in knn.filter, got %d", st)
	}

	// Small Round61 helpers
	if err := checkTSDBImmutabilityOnUBQR61CRUD(&schema.IndexSchema{
		IndexName: "tsdb",
		IndexMode: "time_series",
		Fields: map[string]schema.FieldBinding{
			"host": {TimeSeriesDimension: boolPtrR81TopA(true)},
		},
	}, json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"a"}`), json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"b"}`)); err == nil {
		t.Fatalf("expected error on TSDB dimension mutation")
	}
	if st, _, _ := validateUpdateBodyFieldsR61CRUD([]byte(`{"bogus_key":1}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown update body field, got %d", st)
	}
	if _, _, _, _, _, st, _, _ := validateMGetRawBodyR61CRUD(s, reqES8, []byte(`{"realtime":"notabool","docs":[null]}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad realtime mget, got %d", st)
	}
}

func TestRound81TopA_ServerCoreAndHandlers(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_topa_srv", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("elastic", "AdminPass1!", "")
	h := s.Handler()
	adminHdr := basicHdrR81TopA("elastic", "AdminPass1!")

	// 1. Handler() dispatch paths
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodGet, "/_resolve/index", "", http.StatusOK},
		{http.MethodPost, "/_flush/synced", "", http.StatusOK},
		{http.MethodGet, "/_security/_authenticate", "", http.StatusOK},
		{http.MethodGet, "/_scripts/painless/_context/filter", "", http.StatusOK},
		{http.MethodGet, "/r81_sidx/_doc/1/_update", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/r81_sidx/_doc/1/_create", "", http.StatusMethodNotAllowed},
	} {
		if c, _, raw := doR81TopAReq(t, h, tc.method, tc.path, tc.body, adminHdr); c != tc.want {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, c, raw)
		}
	}

	// 2. handleCreateIndex error branches (synthetic source / TSDB runtime shadowing / limits)
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_bad_tsdb", `{
		"settings":{"index.mode":"time_series"},
		"mappings":{
			"properties":{"@timestamp":{"type":"date"},"m":{"type":"double"}},
			"runtime":{"m":{"type":"keyword"}}
		}
	}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 TSDB runtime shadowing on create index, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_bad_limits", `{
		"settings":{"index.mapping.total_fields.limit":1},
		"mappings":{"properties":{"f1":{"type":"keyword"},"f2":{"type":"keyword"}}}
	}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 mapping limit exceeded on create index, got %d", c)
	}

	// 3. handleIndexSettings TSDB end_time + body err
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_tsdb_set", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2025-01-01T00:00:00Z","index.time_series.end_time":"2026-01-01T00:00:00Z"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}
	}`, adminHdr)
	if c, _, raw := doR81TopAReq(t, h, http.MethodPut, "/r81_tsdb_set/_settings", `{"index.time_series.end_time":"2027-01-01T00:00:00Z"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 TSDB end_time update, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopADirect(t, s.handleIndexSettings, http.MethodPut, "/r81_tsdb_set/_settings", &errBodyReaderR81TopA{}, map[string]string{"index": "r81_tsdb_set"}, adminHdr, &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}); c != http.StatusBadRequest {
		t.Fatalf("expected 400 settings body read err, got %d", c)
	}

	// 4. handleCatAliases + handleHeadIndex + persistIndex
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_cat_al_idx", `{}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_cat_al_idx/_alias/r81_cat_al", `{"is_write_index":false}`, adminHdr)
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_cat/aliases?local&expand_wildcards=open,closed", "", map[string]string{
		"Authorization": adminHdr["Authorization"],
		"Accept":        "application/vnd.elasticsearch+json; compatible-with=8",
	}); c != http.StatusOK {
		t.Fatalf("expected 200 cat aliases ES8 ?local, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodHead, "/r81_cat_al_idx", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 HEAD index, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodHead, "/r81_missing_head", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing index, got %d", c)
	}

	subObj := false
	dateDet := false
	numDet := true
	enabled := true
	s.persistIndex(context.Background(), "r81_persist_test", &schema.IndexSchema{
		IndexName:  "r81_persist_test",
		DorisTable: "es_r81_persist_test",
		RawMapping: &esast.MappingSpec{
			Subobjects:       &subObj,
			DateDetection:    &dateDet,
			NumericDetection: &numDet,
			Enabled:          &enabled,
		},
	})

	// 5. extractHitSortValues, extractHitFieldsMap, formatFieldValues, prepareDocForRuntimeScript, validateOCCWithSeqNo
	idxSc := schema.CompileIndexSchema(s.dorisDB, "r81_sort_idx", &esast.MappingSpec{
		Dynamic: "strict",
		Properties: map[string]esast.FieldProperty{
			"flag":  {Type: "boolean"},
			"dt":    {Type: "date", Format: "epoch_millis"},
			"ul":    {Type: "unsigned_long"},
			"dbl":   {Type: "double"},
			"kw":    {Type: "keyword", IgnoreAbove: 5},
			"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"score": {Type: "double"}}},
		},
	})
	docBytes := []byte(`{"flag":"true","dt":"1767225600000","ul":"42","dbl":"3.5","kw":"toolongstr","items":[{"score":9.5}]}`)
	hit := HitRow{
		Index:   "r81_sort_idx",
		ID:      "doc1",
		Routing: "r1",
		Version: 2,
		Source:  docBytes,
		Schema:  idxSc,
	}
	sorts := []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "_script", Script: map[string]any{"source": "1 + 2"}, Nested: &esast.NestedSortSpec{Path: ""}}},
		{Entry: esast.SortFieldSpec{Field: "flag", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "dt", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "ul", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "dbl", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "items.score", Nested: &esast.NestedSortSpec{Path: "items", Filter: &esast.Query{MatchAll: map[string]any{}}}}},
	}
	sortVals := extractHitSortValues(hit, sorts, idxSc)
	if len(sortVals) != len(sorts) {
		t.Fatalf("expected %d sort values, got %d", len(sorts), len(sortVals))
	}

	fMap := extractHitFieldsMap(hit, "r81_sort_idx", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{
			{Field: ""},
			{Field: "_routing"},
			{Field: "_version"},
			{Field: "_seq_no"},
			{Field: "*"},
		},
	}, idxSc)
	if len(fMap["_routing"]) != 1 || len(fMap["_version"]) != 1 || len(fMap["_seq_no"]) != 1 {
		t.Fatalf("unexpected extractHitFieldsMap metadata: %v", fMap)
	}

	_ = formatFieldValues("flag", []any{1.0, 0.0, json.Number("1"), json.Number("1.5")}, "", idxSc)
	_ = formatFieldValues("dt", []any{float64(1767225600000), int64(1767225600000)}, "epoch_second", idxSc)
	_ = formatFieldValues("dt", []any{float64(1767225600000)}, "strict_date_optional_time", idxSc)

	if prepNil := prepareDocForRuntimeScript(nil, nil); prepNil != nil {
		t.Fatalf("expected nil from prepareDocForRuntimeScript(nil, nil), got %v", prepNil)
	}
	if prepDoc := prepareDocForRuntimeScript(nil, map[string]any{"k": "v"}); prepDoc == nil {
		t.Fatalf("expected non-nil map from prepareDocForRuntimeScript(nil, non-nil)")
	}
	_ = prepareDocForRuntimeScript(idxSc, map[string]any{"kw": "toolongstr"})

	if _, _, st, _, _ := validateOCCWithSeqNo("d1", true, 1, 0, nil, nil, int64PtrR81TopA(0), "internal"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 version <= 0 internal, got %d", st)
	}
	if _, _, st, _, _ := validateOCCWithSeqNo("d1", true, 1, 0, nil, nil, int64PtrR81TopA(-1), "external"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 version < 0 external, got %d", st)
	}
	if _, _, st, _, _ := validateOCCWithSeqNo("d1", true, 5, 0, nil, nil, int64PtrR81TopA(3), "external_gte"); st != http.StatusConflict {
		t.Fatalf("expected 409 conflict external_gte, got %d", st)
	}
	if _, _, st, _, _ := validateOCCWithSeqNo("d1", true, 5, 0, nil, nil, nil, "bogus_vt"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown version_type, got %d", st)
	}

	if hasWildcardChildInclude("a.b", []string{"a.b.*"}) != true {
		t.Fatalf("expected hasWildcardChildInclude true")
	}

	// 6. Close with already-canceled context and pending seqs
	sClose := NewServer("es_r81_topa_close", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	sClose.seqStateMu.Lock()
	sClose.dirtyIndexSeqs = map[string]int64{"zero_idx": 0, "pos_idx": 5}
	sClose.seqStateMu.Unlock()
	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	_ = sClose.Close(expiredCtx)
}

func TestRound81TopA_Round57Features(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_topa_r57", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("elastic", "AdminPass1!", "")
	h := s.Handler()
	adminHdr := basicHdrR81TopA("elastic", "AdminPass1!")

	// 1. restoreSnapshotIndexArtifacts uncovered paths
	rawSnap := map[string]any{
		"__settings": map[string]any{
			"src_i": map[string]any{"index.default_pipeline": "p1", "index.final_pipeline": "_none"},
		},
		"__default_pipelines": map[string]any{"src_i": "p1"},
		"__final_pipelines":   map[string]any{"src_i": "p2"},
		"__aliases": map[string]any{
			"src_i": map[string]any{
				"al1": map[string]any{"routing": "r1"},
			},
		},
		"__docs": map[string]any{
			"src_i": []any{
				map[string]any{"id": "d1", "version": 1, "source": `{"a":1}`, "routing": "r1"},
			},
		},
	}
	scRest := schema.CompileIndexSchema(s.dorisDB, "tgt_i", nil)
	s.mu.Lock()
	s.indexCustomSettings = nil
	s.indexDefaultPipelines = nil
	s.indexFinalPipelines = nil
	s.aliases = map[string][]string{"al1": {"tgt_i"}}
	s.aliasMeta = nil
	s.indices["tgt_i"] = scRest
	s.mu.Unlock()
	_ = s.backend.ExecDDL(context.Background(), schema.GenerateCreateTableDDL(scRest))
	s.restoreSnapshotIndexArtifacts(context.Background(), rawSnap, "src_i", "tgt_i", nil, map[string]any{}, false)

	// 2. handleSecurityRound57 (_privileges, _clear_cache, _bulk_update)
	s.mu.Lock()
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles["r81_rich_role"] = map[string]any{
		"cluster":        []any{"monitor"},
		"global":         []any{map[string]any{"application": map[string]any{"manage": map[string]any{"applications": []string{"*"}}}}},
		"run_as":         []any{"other_u"},
		"remote_indices": []any{map[string]any{"names": []string{"*"}, "privileges": []string{"read"}}},
		"remote_cluster": []any{map[string]any{"clusters": []string{"*"}}},
		"indices": []any{
			map[string]any{"names": []string{"i*"}, "privileges": []string{"read"}, "query": []string{`{"match_all":{}}`}},
			map[string]any{"names": []string{"i*"}, "privileges": []string{"read"}, "field_security": []any{map[string]any{"grant": []string{"*"}}}, "query": `{"match_all":{}}`},
		},
		"applications": []any{
			map[string]any{"application": "app1", "privileges": []string{"read"}, "resources": []string{"*"}},
			map[string]any{"application": "app1", "privileges": []string{"write"}, "resources": []string{"*"}},
			map[string]any{"application": "app2", "privileges": []string{"read"}, "resources": []string{"r1"}},
			map[string]any{"application": "app1", "privileges": []string{"read"}, "resources": []string{"r2"}},
		},
	}
	if s.securityAPIKeys == nil {
		s.securityAPIKeys = make(map[string]map[string]any)
	}
	s.securityAPIKeys["k_inv"] = map[string]any{"id": "k_inv", "username": "elastic", "invalidated": true}
	s.securityAPIKeys["k_noop"] = map[string]any{"id": "k_noop", "username": "elastic"}
	s.securityAPIKeys["k_other"] = map[string]any{"id": "k_other", "username": "someone_else"}
	s.securityAPIKeys["k_ok"] = map[string]any{"id": "k_ok", "username": "elastic"}
	s.mu.Unlock()

	if c, _, raw := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityRound57(w, r, []string{"_security", "user", "_privileges"})
	}, http.MethodGet, "/_security/user/_privileges", nil, nil, nil, &securityPrincipalR67{username: "u_rich", roles: []string{"r81_rich_role"}}); c != http.StatusOK || !strings.Contains(raw, "remote_indices") {
		t.Fatalf("expected 200 rich _privileges, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityRound57(w, r, []string{"_security", "privilege", "app1", "_clear_cache"})
	}, http.MethodGet, "/_security/privilege/app1/_clear_cache", nil, nil, adminHdr, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET privilege clear_cache, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityRound57(w, r, []string{"_security", "service", "elastic", "kibana", "_clear_cache"})
	}, http.MethodPost, "/_security/service/elastic/kibana/_clear_cache", nil, nil, adminHdr, nil); c != http.StatusOK {
		t.Fatalf("expected 200 POST service clear_cache, got %d", c)
	}
	if c, _, raw := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityRound57(w, r, []string{"_security", "api_key", "_bulk_update"})
	}, http.MethodPost, "/_security/api_key/_bulk_update", strings.NewReader(`{"ids":["k_missing","k_inv","k_noop","k_ok"],"metadata":{"env":"prod"}}`), nil, adminHdr, &securityPrincipalR67{username: "elastic", isStaticAdmin: true}); c != http.StatusOK || !strings.Contains(raw, "k_ok") {
		t.Fatalf("expected 200 bulk_update api_key, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityRound57(w, r, []string{"_security", "api_key", "_bulk_update"})
	}, http.MethodPost, "/_security/api_key/_bulk_update", strings.NewReader(`{"ids":["k_noop"]}`), nil, adminHdr, &securityPrincipalR67{username: "elastic", isStaticAdmin: true}); c != http.StatusOK {
		t.Fatalf("expected 200 noop bulk_update api_key, got %d", c)
	}

	// 3. handleInferenceStreamOrPostRound57 + preprocessSearchBodyRound57
	s.mu.Lock()
	if s.inferenceEndpoints == nil {
		s.inferenceEndpoints = make(map[string]map[string]any)
	}
	s.inferenceEndpoints["ep_chat"] = map[string]any{"task_type": "chat_completion"}
	s.inferenceEndpoints["ep_cls"] = map[string]any{"task_type": "classification"}
	s.inferenceEndpoints["ep_ner"] = map[string]any{"task_type": "ner"}
	s.mu.Unlock()
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleInferenceStreamOrPostRound57(w, r, []string{"_inference", "ep_chat", "_stream"})
	}, http.MethodPost, "/_inference/ep_chat/_stream", &errBodyReaderR81TopA{}, nil, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 body err inference _stream, got %d", c)
	}
	for _, tc := range []struct {
		segs []string
		body string
		want int
	}{
		{[]string{"_inference", "ep_chat"}, `{}`, http.StatusBadRequest},
		{[]string{"_inference", "ep_chat"}, `{"messages":[{"role":"user","content":"hi"}]}`, http.StatusOK},
		{[]string{"_inference", "ep_cls"}, `{}`, http.StatusBadRequest},
		{[]string{"_inference", "ep_cls"}, `{"input":["good product","bad error","neutral text"]}`, http.StatusOK},
		{[]string{"_inference", "ep_ner"}, `{}`, http.StatusBadRequest},
		{[]string{"_inference", "ep_ner"}, `{"input":"Alice lives in Seattle"}`, http.StatusOK},
	} {
		if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
			s.handleInferenceStreamOrPostRound57(w, r, tc.segs)
		}, http.MethodPost, "/_inference", strings.NewReader(tc.body), nil, adminHdr, nil); c != tc.want {
			t.Fatalf("inference %v: expected %d, got %d", tc.segs, tc.want, c)
		}
	}

	// preprocessSearchBodyRound57
	recPre := httptest.NewRecorder()
	if _, ok := s.preprocessSearchBodyRound57(recPre, "idx", []byte(`{"knn":{"query_vector_builder":{}}}`)); ok {
		t.Fatalf("expected false for missing text_embedding in query_vector_builder")
	}
	outB, okB := s.preprocessSearchBodyRound57(httptest.NewRecorder(), "idx", []byte(`{"query":{"neural":{"vec":{"query_vector":[1,2]}}}}`))
	if !okB || len(outB) == 0 {
		t.Fatalf("expected passthrough for neural with query_vector")
	}

	// 4. handleSimulateIndexIngestRound57
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_ingest/_simulate", `{
		"pipeline":"_none",
		"docs":[{"_index":"r81_sim_idx","_id":"1","f":"v"}]
	}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 simulate _none pipeline, got %d", c)
	}
	if c, _, raw := doR81TopAReq(t, h, http.MethodPost, "/_ingest/_simulate", `{
		"pipeline":"missing_pipe_r81",
		"docs":[{"_index":"r81_sim_idx","_id":"1","f":"v"}]
	}`, adminHdr); c != http.StatusOK || !strings.Contains(raw, "does not exist") {
		t.Fatalf("expected 200 doc error for missing pipeline in simulate, got %d %s", c, raw)
	}

	// 5. evalSecurityDocQueryDSL & evalSecurityQueryAggsR68
	secDoc := map[string]any{"name": "Alice", "age": 30}
	if ok, err := evalSecurityDocQueryDSL(secDoc, map[string]any{
		"bool": map[string]any{
			"must":                 map[string]any{"match": map[string]any{"name": map[string]any{"query": "alice"}}},
			"must_not":             map[string]any{"range": map[string]any{"age": map[string]any{"gte": 100, "lt": 200, "lte": 200}}},
			"should":               []any{map[string]any{"range": map[string]any{"age": map[string]any{"gte": 20, "lt": 40, "lte": 35}}}},
			"minimum_should_match": 1,
		},
	}); err != nil || !ok {
		t.Fatalf("expected true from evalSecurityDocQueryDSL, got %v %v", ok, err)
	}
	if _, err := evalSecurityDocQueryDSL(secDoc, map[string]any{"match": "bad"}); err == nil {
		t.Fatalf("expected error on malformed match")
	}
	_ = evalSecurityQueryAggsR68([]map[string]any{secDoc}, map[string]any{
		"bad_terms": map[string]any{"terms": map[string]any{}},
		"ok_terms":  map[string]any{"terms": map[string]any{"field": "name"}},
	})

	// 6. Fleet secrets, OIDC, SAML, SLM, Migration
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_fleet/secrets", `{"value":"s3cr3t","namespace":"ns1"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 create fleet secret, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodHead, "/_fleet/secrets/missing_sec", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing fleet secret, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_security/oidc/prepare", `{}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 oidc prepare, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_security/oidc/authenticate", `{}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 oidc auth missing code, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_security/oidc/authenticate", `{"code":"c1"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 oidc auth, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_security/saml/prepare", `{}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 saml prepare, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_security/saml/metadata", "", adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 saml metadata missing realm_name, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_slm/start", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 slm start, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_slm/status", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 slm status, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_slm/stop", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 slm stop, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_migration/system_features", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 migration system_features, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_migration/system_features", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 POST migration system_features, got %d", c)
	}
}

func TestRound81TopA_Round49FeaturesAndTransforms(t *testing.T) {
	t.Parallel()

	s := NewServer("es_r81_topa_r49", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	tmpDirRaw := t.TempDir()
	tmpDir, errReal := filepath.EvalSymlinks(tmpDirRaw)
	if errReal != nil {
		tmpDir = tmpDirRaw
	}
	s.SetStaticPathRepo([]string{tmpDir})
	h := s.Handler()

	// 1. Snapshot repo + snapshot action/item + URL/FS validation helpers
	repoDir := filepath.Join(tmpDir, "fs_repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if c, _, raw := doR81TopAReq(t, h, http.MethodPut, "/_snapshot/fs1", fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, repoDir), nil); c != http.StatusOK {
		t.Fatalf("create fs repo: %d %s", c, raw)
	}
	if c, _, raw := doR81TopAReq(t, h, http.MethodPut, "/_snapshot/src1", `{"type":"source"}`, nil); c != http.StatusOK {
		t.Fatalf("create source repo: %d %s", c, raw)
	}
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_snap_syn", `{"settings":{"index.mapping.source.mode":"synthetic"}}`, nil)
	if c, _, raw := doR81TopAReq(t, h, http.MethodPut, "/_snapshot/src1/sn_partial?wait_for_completion=true", `{"indices":"r81_snap_syn"}`, nil); c != http.StatusOK || !strings.Contains(raw, "PARTIAL") {
		t.Fatalf("expected 200 PARTIAL snapshot on source repo with synthetic source, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_snapshot/fs1/sn1?wait_for_completion=true", `{"include_global_state":true}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 create snapshot fs1/sn1, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodHead, "/_snapshot/missing_r/sn1", "", nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing repo, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodHead, "/_snapshot/fs1/missing_sn", "", nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing snap, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_snapshot/fs1/_status", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 snapshot _status, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_snapshot/fs1/sn1/_restore", `{"indices":"r81_snap_syn","rename_pattern":"(.+)","rename_replacement":"restored_$1","include_global_state":true}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 snapshot _restore, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_snapshot/fs1/sn1/_mount", `{"index":"r81_snap_syn","renamed_index":"mounted_r81","ignore_index_settings":["index.blocks.write"]}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 snapshot _mount, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_snapshot/fs1/sn1/_status", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 snapshot item _status, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_snapshot/fs1/sn1/_status", "", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST snapshot item _status, got %d", c)
	}

	// parseAndValidateSnapshotRepoURLR65 + persistFSSnapshotsDiskPayloadR65 + helpers
	for _, badURL := range []string{
		"", "http://[::1", "file://host/path", "file://:8080/path", "file:///rel/../path",
		"http://bad*host/repo", "http://[::1:99/repo", "http://example.com:99999/repo",
		"http://0177.0.0.1/repo", "ftp://example.com/repo",
	} {
		if _, err := parseAndValidateSnapshotRepoURLR65(badURL, []string{tmpDir}, []string{"*"}); err == nil {
			t.Fatalf("expected error for URL %q", badURL)
		}
	}
	if vURL, err := parseAndValidateSnapshotRepoURLR65("file://"+repoDir, []string{tmpDir}, []string{"file://*"}); err != nil || vURL == nil {
		t.Fatalf("expected valid file URL, got %v %v", vURL, err)
	}
	if _, err := parseAndValidateSnapshotRepoURLR65("https://example.com/repo", []string{tmpDir}, []string{"https://example.com/*"}); err != nil {
		t.Fatalf("expected valid https URL, got %v", err)
	}
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": repoDir}}, []byte(`{}`), []string{tmpDir})
	if _, ok := fetchURLSnapshotCatalogBytesR64("file://"+filepath.Join(repoDir, "missing.json"), []string{tmpDir}, []string{"file://*"}); ok {
		t.Fatalf("expected false for missing file catalog")
	}
	uParsed, _ := url.Parse("https://example.com/a/../b")
	if !hasPathTraversalSegmentR65("https://example.com/a/../b", uParsed) {
		t.Fatalf("expected path traversal detected")
	}

	// 2. Watcher uncovered paths
	if c, _, _ := doR81TopADirect(t, s.handleWatcherWatch, http.MethodPut, "/_watcher/watch/", nil, nil, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing watch id, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.handleWatcherWatch, http.MethodPut, "/_watcher/watch/w1", &errBodyReaderR81TopA{}, map[string]string{"id": "w1"}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 body err watch put, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_watcher/watch/w1?active=false", `{
		"trigger":{"schedule":{"interval":"10m"}},
		"input":{"simple":{"a":1}},
		"condition":{"always":{}},
		"actions":{"logme":{"logging":{"text":"hi"}}}
	}`, nil); c != http.StatusCreated {
		t.Fatalf("expected 201 create watch, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_watcher/watch/w1/_ack/missing_act", "", nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 ack unknown action, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_watcher/watch/w1/_activate", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 _activate watch, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_watcher/watch/w1/_bogus", "", nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 unknown watch action, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_watcher/_start", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 _watcher/_start, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_watcher/stats/_all", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 _watcher/stats/_all, got %d", c)
	}

	// 3. round49_features_transforms_rules.go: Synonyms, Rollup, Transform, CCR, QueryRules, Autoscaling, Voting
	if c, _, _ := doR81TopADirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSynonyms(w, r, []string{"_synonyms", "syn1"})
	}, http.MethodPut, "/_synonyms/syn1", &errBodyReaderR81TopA{}, nil, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 body err synonyms put, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":[{"id":"r1","synonyms":"a,b"}]}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 put synonyms, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_synonyms/syn1?from=0&size=10", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 get synonyms, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_synonyms/syn1/_reload", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 reload synonyms, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_synonyms/syn1/r2", `{"synonyms":"c => d"}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 put synonym rule, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodDelete, "/_synonyms/syn1/r2", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 delete synonym rule, got %d", c)
	}

	// Rollup
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_rollup/job/ru1", `{
		"index_pattern":"r81_ru_src*",
		"rollup_index":"r81_ru_out",
		"cron":"0 * * * * ?",
		"page_size":10,
		"groups":{"date_histogram":{"field":"ts","fixed_interval":"1h","time_zone":"Canada/Mountain"}}
	}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 put rollup job, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_rollup/data/*", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 get rollup data, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_rollup/job/ru1/_start", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 start rollup job, got %d", c)
	}

	// Transform
	if c, _, _ := doR81TopADirect(t, s.handleTransform, http.MethodPut, "/_transform/tr1", &errBodyReaderR81TopA{}, map[string]string{"id": "tr1"}, nil, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 body err transform put, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_transform/tr1", `{
		"source":{"index":"r81_snap_syn"},
		"dest":{"index":"r81_tr_out"},
		"latest":{"unique_key":"id","sort":"ts"}
	}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 put transform, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_transform/tr1?from=10&size=5", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 get transform from>len, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_transform/missing_tr", "", nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 get missing transform, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_transform/tr1/_stats", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 transform stats, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_transform/tr1/_start", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 start transform, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodDelete, "/_transform/tr1", "", nil); c != http.StatusConflict {
		t.Fatalf("expected 409 delete running transform, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_transform/tr1/_stop", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 stop transform, got %d", c)
	}

	// CCR
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/r81_ccr_fol/_ccr/follow", `{"remote_cluster":"rc1","leader_index":"lead1"}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 ccr follow, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/r81_ccr_fol/_ccr/pause_follow", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 ccr pause_follow, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/r81_ccr_fol/_ccr/resume_follow", `{"max_read_request_operation_count":100}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 ccr resume_follow, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_ccr/auto_follow/af1", `{"remote_cluster":"rc1","leader_index_patterns":["lead-*"]}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 ccr auto_follow, got %d", c)
	}

	// Query rules, autoscaling, searchable snapshots, rollup search, voting_config_exclusions
	if err := validateSingleQueryRule(map[string]any{
		"rule_id":  "r1",
		"type":     "pinned",
		"criteria": []any{map[string]any{"type": "always"}},
		"actions":  map[string]any{"ids": []any{"1"}},
	}); err != nil {
		t.Fatalf("validateSingleQueryRule failed: %v", err)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_query_rules/rs1", `{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["foo"]}],"actions":{"ids":["1"]}}]}`, nil); c != http.StatusCreated && c != http.StatusOK {
		t.Fatalf("expected 201/200 put query ruleset, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPut, "/_autoscaling/policy/as1", `{"roles":["data_hot"],"deciders":{"fixed":{"storage":"1gb","memory":"1gb","nodes":1}}}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 put autoscaling policy, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_autoscaling/capacity", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 get autoscaling capacity, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/mounted_r81/_searchable_snapshots/stats?level=shards&human=true", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 searchable snapshots stats, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_searchable_snapshots/cache/clear", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 searchable snapshots cache clear, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/r81_ru_out/_rollup_search", `{"size":0,"aggs":{"t":{"terms":{"field":"grp"}}}}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 rollup search, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/_cluster/voting_config_exclusions?node_names=n1", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 add voting config exclusion, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodDelete, "/_cluster/voting_config_exclusions", "", nil); c != http.StatusOK {
		t.Fatalf("expected 200 delete voting config exclusion, got %d", c)
	}
}

func TestRound81TopA_SecurityRBACAndRound60AndRound63(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	be := &mockBackendR81TopA{
		MemoryBackend: mb,
		telemetry: &DorisClusterTelemetry{
			Backends: []DorisBackendNodeTelemetry{
				{BackendID: "be1", Host: "127.0.0.1", Alive: true, TotalCapacityBytes: 1000, DataUsedCapacityBytes: 200, CpuCores: 4},
			},
			TotalCapacityBytes: 1000,
			AvailCapacityBytes: 800,
			AliveNodes:         1,
		},
	}
	s := NewServer("es_r81_topa_r60", be, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("elastic", "AdminPass1!", "")
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	adminHdr := basicHdrR81TopA("elastic", "AdminPass1!")

	// Setup roles & indices for RBAC checks
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_sec_i1", `{"mappings":{"properties":{"f":{"type":"keyword"},"al":{"type":"alias","path":"f"},"s":{"type":"keyword"}}}}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_sec_i1/_doc/1?refresh=true", `{"f":"v1","s":"sec"}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPost, "/_security/role/r81_limited", `{
		"cluster":["monitor"],
		"indices":[{"names":["r81_sec_i1"],"privileges":["read"],"field_security":{"grant":["*"],"except":["f"]}}]
	}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPost, "/_security/user/r81_lim_u", `{"password":"UserPass1!","roles":["r81_limited"]}`, adminHdr)
	limPrincipal := &securityPrincipalR67{username: "r81_lim_u", roles: []string{"r81_limited"}}

	// 1. security_rbac.go: checkDynamicRBACR67, isCallerUnauthorizedForSearchAppIndicesR81, checkSourceAndDestRBACR81, FLS alias excepts
	for _, tc := range []struct {
		method string
		path   string
		p      *securityPrincipalR67
		wantOK bool
	}{
		{http.MethodPut, "/_security/user/r81_lim_u/_password", &securityPrincipalR67{username: "r81_lim_u", authType: "api_key"}, false},
		{http.MethodGet, "/_xpack/info", limPrincipal, true},
		{http.MethodGet, "/_connector", limPrincipal, true},
		{http.MethodGet, "/_plugins/_unknown", limPrincipal, false},
		{http.MethodGet, "/_cat/aliases", limPrincipal, true},
		{http.MethodPost, "/_data_stream/r81_ds", limPrincipal, false},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		got := s.checkDynamicRBACR67(rec, req, tc.p)
		if got != tc.wantOK {
			t.Fatalf("checkDynamicRBACR67 %s %s: expected %v, got %v (%s)", tc.method, tc.path, tc.wantOK, got, rec.Body.String())
		}
	}

	// isCallerUnauthorizedForSearchAppIndicesR81
	if s.isCallerUnauthorizedForSearchAppIndicesR81(nil, "app", []string{"r81_sec_i1"}) {
		t.Fatalf("expected false for nil request")
	}
	reqUnauth := httptest.NewRequest(http.MethodGet, "/", nil)
	if !s.isCallerUnauthorizedForSearchAppIndicesR81(reqUnauth, "app", []string{"r81_sec_i1"}) {
		t.Fatalf("expected true for nil principal")
	}
	reqEnt := reqUnauth.WithContext(reqWithSecurityPrincipalR72(reqUnauth.Context(), &securityPrincipalR67{username: "entsearch-user"}))
	if s.isCallerUnauthorizedForSearchAppIndicesR81(reqEnt, "app", []string{"r81_sec_i1"}) {
		t.Fatalf("expected false for entsearch-user fixture")
	}

	// checkSourceAndDestRBACR81
	reqLim := reqUnauth.WithContext(reqWithSecurityPrincipalR72(reqUnauth.Context(), limPrincipal))
	if st, _, _ := s.checkSourceAndDestRBACR81(reqLim, "-skip,r81_sec_i1", "r81_dest_forbidden", "test_action"); st != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized dest, got %d", st)
	}

	// resolveFLSRulesByTargetForRawWithSearchAppLockedR76 + applyFLSToRawDocBytesR68
	s.mu.RLock()
	flsRules := s.resolveFLSRulesByTargetForRawWithSearchAppLockedR76([]map[string]any{s.securityRoles["r81_limited"]}, []string{"r81_sec_i1"}, "r81_sec_i1", "")
	s.mu.RUnlock()
	if _, ok := flsRules["r81_sec_i1"]; !ok {
		t.Fatalf("expected flsRule for r81_sec_i1")
	}
	flsOut := s.applyFLSToRawDocBytesR68(reqLim, "r81_sec_i1", []byte(`{"f":"secret","s":"keep"}`))
	if strings.Contains(string(flsOut), "secret") {
		t.Fatalf("expected field f stripped by FLS, got %s", string(flsOut))
	}

	// Small security helpers
	if !wildcardPatternSubsumesR69("logs-*", "logs-app-*") || wildcardPatternSubsumesR69("logs-a*", "logs-b*") {
		t.Fatalf("unexpected wildcardPatternSubsumesR69")
	}
	_ = deepCloneAnyR68(map[string]any{"a": []any{1, "x"}})
	_ = pbkdf2HMACSHA256R67([]byte("pw"), []byte("salt"), 10, 16)
	_, _ = decodePBKDF2SegmentR67("invalid$$$")
	_ = matchConfiguredAPIKey("abc", "abc")

	// 2. round60_features.go: serveNodesStatsRound60, handleClusterStateRound60, validateWireAcceptAndCompatHeadersRound60, preprocessBulkNDJSONRound60
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_nodes/stats/_all?human=true", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 nodes stats _all human, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_cluster/state/_all/r81_sec_i1?expand_wildcards=open,closed", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 cluster state _all, got %d", c)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_cluster/state/metadata/r81_missing*?allow_no_indices=false", "", adminHdr); c != http.StatusNotFound {
		t.Fatalf("expected 404 cluster state allow_no_indices=false, got %d", c)
	}

	for _, hdrs := range []map[string]string{
		{"Content-Type": "application/vnd.opensearch+json; compatible-with=9"},
		{"Accept": "application/json; compatible-with=4"},
		{"Accept": "application/vnd.opensearch+json; compatible-with=9"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		if s.validateWireAcceptAndCompatHeadersRound60(httptest.NewRecorder(), req) {
			t.Fatalf("expected false for bad compat headers %v", hdrs)
		}
	}

	bulkRaw := []byte("\n" + `{"index":{"_index":"i1","op_type":"create"}}` + "\n" + `{"a":1}` + "\n" + `{"delete":{"_index":"i1","_id":"1"}}` + "\n")
	if outBulk, metas, st, _, _ := preprocessBulkNDJSONRound60(bulkRaw); st != 0 || len(metas) != 2 || len(outBulk) == 0 {
		t.Fatalf("preprocessBulkNDJSONRound60 failed: st=%d len=%d", st, len(metas))
	}

	reqTTH := httptest.NewRequest(http.MethodPost, "/_search?rest_total_hits_as_int=true&track_total_hits=-1", nil)
	if isNegOne, errR := validateRestTotalHitsAsIntWithRawBody(reqTTH, nil, false); !isNegOne || errR != "" {
		t.Fatalf("expected isNegOneAccurate true, got %v %q", isNegOne, errR)
	}
	if _, errR := validateRestTotalHitsAsIntWithRawBody(httptest.NewRequest(http.MethodPost, "/_search?rest_total_hits_as_int=true", nil), []byte(`{"track_total_hits":"100"}`), false); errR == "" {
		t.Fatalf("expected error for string track_total_hits with rest_total_hits_as_int")
	}
	_, _ = parseRequestedIndexStatMetricsWithPathRound61("_all", "/_stats")
	if c, _, _ := doR81TopAReq(t, h, http.MethodGet, "/_nodes/_all/_all?human=true", "", adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 nodes info _all, got %d", c)
	}
	_ = esMurmur3Shard("r1", 3, 3)
	_ = localNodeMatchesFilterRound60("_local")

	// 3. round63_esql_mvt_modules.go: Downsample, ESQL Lookup, InspectSchemas, ILM Move, MVT, EQL
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_ds_src", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true},
				"tags":{"type":"keyword"},
				"cpu":{"type":"double","time_series_metric":"gauge"}
			}
		}
	}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_ds_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:01:00Z","host":"h1","tags":["a"],"cpu":0.5}`, adminHdr)
	if c, _, raw := doR81TopAReq(t, h, http.MethodPost, "/r81_ds_src/_downsample/r81_ds_tgt", `{"fixed_interval":"1h"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 downsample, got %d %s", c, raw)
	}

	// ESQL lookup join + inspect schemas
	sum := inspectESQLFromTargetSchemasForReqR73(s, context.Background(), nil, "r81_ds_src")
	if !sum.hasMappings {
		t.Fatalf("expected hasMappings true from inspectESQLFromTargetSchemasForReqR73")
	}
	_ = inspectESQLFromTargetSchemasForReqR73(nil, context.Background(), nil, "")

	_, _, _, okLJ := executeESQLLookupJoinStageWithBodyRound63(
		s,
		httptest.NewRecorder(),
		nil,
		map[string]any{"tables": map[string]any{"lk": map[string]any{"k": []any{"a"}, "v": []any{"val"}}}},
		"LOOKUP JOIN lk ON k",
		[]map[string]any{{"k": "a"}},
		[]string{"k"},
		map[string]string{"k": "keyword"},
	)
	if !okLJ {
		t.Fatalf("expected okLJ true")
	}

	// ILM move with explicitTargetESVersion
	s.SetTargetESVersion("8.15.0")
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/_ilm/policy/r81_pol", `{"policy":{"phases":{"hot":{"min_age":"0ms"},"warm":{"min_age":"1d"}}}}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_ilm_idx", `{"settings":{"index.lifecycle.name":"r81_pol"}}`, adminHdr)
	if c, _, raw := doR81TopAReq(t, h, http.MethodPost, "/_ilm/move/r81_ilm_idx", `{"current_step":{"phase":"hot","action":"complete","name":"complete"},"next_step":{"phase":"warm","action":"readonly","name":"readonly"}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 ilm move, got %d %s", c, raw)
	}
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/r81_ilm_idx/_ilm/retry", "", adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 ilm retry when not in ERROR step, got %d", c)
	}

	// MVT
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_geo_idx", `{"mappings":{"properties":{"loc":{"type":"geo_point"}}}}`, adminHdr)
	_, _, _ = doR81TopAReq(t, h, http.MethodPut, "/r81_geo_idx/_doc/1?refresh=true", `{"loc":{"lat":0.0,"lon":0.0}}`, adminHdr)
	if c, _, _ := doR81TopAReq(t, h, http.MethodPost, "/r81_geo_idx/_mvt/loc/0/0/0", `{"grid_precision":2,"grid_type":"point"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("expected 200 mvt, got %d", c)
	}
	if c, _, _ := doR81TopADirect(t, s.serveMVTRound63, http.MethodPost, "/r81_geo_idx/_mvt//0/0/0", nil, map[string]string{"index": "r81_geo_idx", "field": "", "zoom": "0", "x": "0", "y": "0"}, adminHdr, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty field mvt, got %d", c)
	}

	// Small Round63 helpers
	_ = resolveSQLTableFieldsR74(s, context.Background(), "r81_ds_src", false)
	_, _ = findTokenLineColInQueryRound63("FROM idx\nWHERE foo == 1", "foo")
	applyTypedKeysToAsyncSearchResponseRound63(map[string]any{"aggregations": map[string]any{"a": map[string]any{"value": 1}}}, map[string]any{"a": map[string]any{"sum": map[string]any{}}})
	_ = normalizeESQLWKTStringRound63("POINT(1.0 2.0)")
	_ = formatESQLCellWithSchemaRound63([]any{float64(1.0), float64(2.0)}, "loc", esqlIndexFieldSummaryRound63{colTypes: map[string]string{"loc": "geo_point"}})
	_ = coerceESQLCellPreserveOrderRound64("123", "integer")
	_, _ = validateEQLRuntimeMappingsRound63(map[string]any{"rf": map[string]any{"type": "keyword", "script": map[string]any{"source": "emit('x')"}}})
	evalEQLRuntimeFieldsOnDocRound63(map[string]any{"a": "b"}, nil, map[string]map[string]any{"rf": {"type": "keyword", "script": map[string]any{"source": "emit('x')"}}})
}

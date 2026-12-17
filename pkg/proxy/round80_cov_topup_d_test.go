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
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r80TopDReq(t *testing.T, h http.Handler, m, p, b string, ctxP *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(m, p, strings.NewReader(b))
	if b != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if ctxP != nil {
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, ctxP))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRound80TopD_SLMClusterStateFieldCapsAndAlias(t *testing.T) {
	t.Parallel()
	s := NewServer("es_r80_td1", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Create normal, closed, and hidden indices
	for _, path := range []string{"/td_open", "/td_closed", "/.td_hidden"} {
		if rec := r80TopDReq(t, h, http.MethodPut, path, `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil); rec.Code != 200 {
			t.Fatalf("PUT %s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	_ = r80TopDReq(t, h, http.MethodPost, "/td_closed/_close", "", nil)
	_ = r80TopDReq(t, h, http.MethodPost, "/td_open/_doc/1?refresh=true", `{"k":"v","f_int_flt":1.0,"f_real_flt":1.5,"f_bool":true,"f_str":"s"}`, nil)
	_ = r80TopDReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"td_open","alias":"td_al"}}]}`, nil)

	// 1. handleSLMAction via HTTP router
	for _, tc := range []struct {
		m, p string
		want int
	}{
		{http.MethodGet, "/_slm/_execute_retention", 405},
		{http.MethodPost, "/_slm/_execute_retention", 200},
		{http.MethodPost, "/_slm/stats", 405},
		{http.MethodGet, "/_slm/stats", 200},
		{http.MethodGet, "/_slm/status", 200},
		{http.MethodPost, "/_slm/stop", 200},
		{http.MethodPost, "/_slm/start", 200},
	} {
		if rec := r80TopDReq(t, h, tc.m, tc.p, "", nil); rec.Code != tc.want {
			t.Fatalf("%s %s: got %d want %d (%s)", tc.m, tc.p, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 2. handleClusterStateRound60 uncovered branches
	for _, tc := range []struct {
		p    string
		want int
	}{
		{"/_cluster/state/_all/td_*?expand_wildcards=bad_val", 400},
		{"/_cluster/state/_all/td_*,td_al,-td_closed?expand_wildcards=open,hidden", 200},
		{"/_cluster/state/metadata/td_does_not_exist?allow_no_indices=false", 404},
	} {
		if rec := r80TopDReq(t, h, http.MethodGet, tc.p, "", nil); rec.Code != tc.want {
			t.Fatalf("GET %s: got %d want %d (%s)", tc.p, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 3. handleFieldCapsRound61 dynamic float-as-long vs float & FLS filtering
	s.mu.Lock()
	s.securityRoles["td_fls_role"] = map[string]any{
		"indices": []any{map[string]any{
			"names":      []string{"td_open"},
			"privileges": []string{"read"},
			"field_security": map[string]any{
				"grant": []string{"k"},
			},
		}},
	}
	s.mu.Unlock()
	flsP := &securityPrincipalR67{username: "td_u", roles: []string{"td_fls_role"}}
	if rec := r80TopDReq(t, h, http.MethodPost, "/td_open/_field_caps", `{"fields":["*"]}`, flsP); rec.Code != 200 {
		t.Fatalf("field_caps with FLS: %d %s", rec.Code, rec.Body.String())
	}

	// 4. handlePainlessExecute nil doc & cyclic guard
	if rec := r80TopDReq(t, h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"1+1"}}`, nil); rec.Code != 200 {
		t.Fatalf("painless _execute: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopDReq(t, h, http.MethodPost, "/_scripts/painless/_execute", `{"context":"filter","script":{"source":"return null;"}}`, nil); rec.Code != 200 {
		t.Fatalf("painless _execute filter nil: %d %s", rec.Code, rec.Body.String())
	}

	// 5. handleIndexAliasByNameR61CRUD errors
	if rec := r80TopDReq(t, h, http.MethodPut, "/td_missing_idx/_alias/a1", `{}`, nil); rec.Code != 404 {
		t.Fatalf("expected 404 PUT missing index alias, got %d", rec.Code)
	}
	if rec := r80TopDReq(t, h, http.MethodDelete, "/td_missing_idx/_alias/a1", ``, nil); rec.Code != 404 {
		t.Fatalf("expected 404 DELETE missing index alias, got %d", rec.Code)
	}
}

func TestRound80TopD_OLE2MLTLookupAndTransformDocs(t *testing.T) {
	t.Parallel()
	s := NewServer("es_r80_td2", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// 1. parseOLE2StreamsRound63 truncated & valid-header CFB buffer
	hdr := make([]byte, 1024)
	copy(hdr[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(hdr[30:32], 9) // sector shift = 512B
	binary.LittleEndian.PutUint16(hdr[32:34], 6) // mini shift = 64B
	binary.LittleEndian.PutUint32(hdr[44:48], 1) // 1 FAT sector
	binary.LittleEndian.PutUint32(hdr[48:52], 0) // dir start = sector 0
	binary.LittleEndian.PutUint32(hdr[76:80], 0) // DIFAT[0] = sector 0
	_ = parseOLE2StreamsRound63(hdr)
	_ = parseOLE2StreamsRound63(make([]byte, 200))

	// 2. preResolveMoreLikeThisQueryRound63 missing idx/id & auth-blocked nil req
	s.mu.Lock()
	s.securityUsers["u1"] = map[string]any{"roles": []string{"superuser"}}
	s.mu.Unlock()
	if qRes, err := s.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"idx1"}, &esast.MoreLikeThisQuery{
		Fields: []string{"msg"},
		Like:   []any{map[string]any{"_index": "idx1", "_id": "1"}},
	}); err != nil || qRes == nil {
		t.Fatalf("expected match_none fallback when auth configured and nil httpReq: %+v err=%v", qRes, err)
	}
	if _, err := s.preResolveMoreLikeThisQueryRound63(context.Background(), nil, &esast.MoreLikeThisQuery{
		Fields: []string{"msg"},
		Like:   []any{map[string]any{"_index": "", "_id": ""}},
	}); err != nil {
		t.Fatalf("unexpected error on empty idx/id: %v", err)
	}

	// 3. s.collectSourceDocsWithRuntimeForJob with runtime_mappings including date format
	s.mu.Lock()
	delete(s.securityUsers, "u1")
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	h := s.Handler()
	_ = r80TopDReq(t, h, http.MethodPut, "/r80_rt_td", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = r80TopDReq(t, h, http.MethodPost, "/r80_rt_td/_doc/1?refresh=true", `{"k":"a"}`, nil)
	rtDefs := map[string]esast.FieldProperty{
		"rt_dt": {Type: "date", Script: map[string]any{"source": "emit(1700000000000L)"}},
		"rt1":   {Type: "keyword", Script: map[string]any{"source": "emit('v1')"}},
	}
	evalDocs, srcDocs, err := s.collectSourceDocsWithRuntimeForJob(context.Background(), []string{"r80_rt_td"}, map[string]any{"match_all": map[string]any{}}, rtDefs)
	if err != nil || len(evalDocs) != 1 || len(srcDocs) != 1 {
		t.Fatalf("expected 1 eval/src doc, got eval=%d src=%d err=%v", len(evalDocs), len(srcDocs), err)
	}

	// 4. resolveLookupRuntimeFieldFetchR62Search FLS source blocking via /_search
	_ = r80TopDReq(t, h, http.MethodPut, "/lk_src", `{"mappings":{"properties":{"join_k":{"type":"keyword"}}}}`, nil)
	_ = r80TopDReq(t, h, http.MethodPut, "/lk_tgt", `{"mappings":{"properties":{"join_k":{"type":"keyword"},"val":{"type":"keyword"}}}}`, nil)
	_ = r80TopDReq(t, h, http.MethodPost, "/lk_src/_doc/1?refresh=true", `{"join_k":"x"}`, nil)
	_ = r80TopDReq(t, h, http.MethodPost, "/lk_tgt/_doc/1?refresh=true", `{"join_k":"x","val":"secret_v"}`, nil)
	s.mu.Lock()
	s.securityRoles["lk_src_deny"] = map[string]any{
		"indices": []any{map[string]any{
			"names":      []string{"lk_src", "lk_tgt"},
			"privileges": []string{"read"},
			"field_security": map[string]any{
				"grant": []string{"val"},
			},
		}},
	}
	s.mu.Unlock()
	s.bumpSecurityEpoch()
	flsLkP := &securityPrincipalR67{username: "u_lk", roles: []string{"lk_src_deny"}}
	recLk := r80TopDReq(t, h, http.MethodPost, "/lk_src/_search", `{
		"fields":["lkp"],
		"runtime_mappings":{
			"lkp":{"type":"lookup","input_field":"join_k","target_index":"lk_tgt","target_field":"join_k","fetch_fields":["val"]}
		}
	}`, flsLkP)
	if recLk.Code != 200 {
		t.Fatalf("expected 200 lookup search with FLS, got %d %s", recLk.Code, recLk.Body.String())
	}
}

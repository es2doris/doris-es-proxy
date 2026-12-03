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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzTextSimilarityRerankerAndRetrieverBoundsR71(f *testing.F) {
	f.Add("alpha beta gamma", "alpha document", uint8(3), 100)
	f.Add(strings.Repeat("word ", 400), strings.Repeat("word ", 50), uint8(20), 50000)

	f.Fuzz(func(t *testing.T, queryStr, docText string, depth uint8, window int) {
		if len(queryStr) > 8192 {
			queryStr = queryStr[:8192]
		}
		if len(docText) > 8192 {
			docText = docText[:8192]
		}
		_ = scoreRerankDocumentR70("test_reranking_service", queryStr, docText, 0)
		_ = scoreRerankDocumentR70("other_service", queryStr, docText, 1)

		d := int(depth % 24)
		ret := &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}
		for range d {
			ret = &esast.RetrieverSpec{RRF: &esast.RRFRetrieverSpec{Retrievers: []esast.RetrieverSpec{*ret}}}
		}
		err := validateRetrieverDepthAndFanoutR71(ret, 1)
		if d > 16 && err == nil {
			t.Fatalf("expected retriever depth > 16 (%d) to fail", d)
		}
		if d <= 15 && err != nil {
			t.Fatalf("unexpected error for shallow retriever depth %d: %v", d, err)
		}
		payload, _ := json.Marshal(map[string]any{
			"retriever": map[string]any{
				"text_similarity_reranker": map[string]any{
					"field":            "title",
					"inference_id":     "m1",
					"inference_text":   queryStr,
					"rank_window_size": window,
					"retriever":        map[string]any{"standard": map[string]any{"query": map[string]any{"match_all": map[string]any{}}}},
				},
			},
		})
		var req esast.SearchRequest
		if window > 10000 {
			if err := json.Unmarshal(payload, &req); err == nil {
				t.Fatalf("expected rank_window_size %d > 10000 to be rejected", window)
			}
		}
	})
}

func FuzzDLSTemplateAndAliasRoleIsolationR71(f *testing.F) {
	f.Add("r71_idx", "r71_idx", "tenant")
	f.Add("r71_alias_a", "r71_idx", "missing_var")
	f.Add("r71_idx", "r71_alias_unrestricted", "org")

	f.Fuzz(func(t *testing.T, reqTarget, roleTarget, tplVar string) {
		if len(reqTarget) > 64 || len(roleTarget) > 64 || len(tplVar) > 64 {
			return
		}
		if strings.ContainsAny(reqTarget, "\r\n \t\\/*?#,") || strings.ContainsAny(roleTarget, "\r\n \t\\/") {
			return
		}
		mb := NewMemoryBackend(false)
		s := NewServer("es_fuzz_dls_r71", mb, transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()

		s.mu.Lock()
		s.aliases["r71_alias_a"] = []string{"r71_idx"}
		s.aliases["r71_alias_unrestricted"] = []string{"r71_idx"}
		s.mu.Unlock()

		role := map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{roleTarget},
					"privileges": []any{"read"},
					"query": map[string]any{
						"template": map[string]any{
							"source": `{"term":{"dept":"{{#toJson}}_user.metadata.` + tplVar + `{{/toJson}}"}}`,
						},
					},
				},
			},
		}
		s.mu.RLock()
		_, _ = s.roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(role, "r71_idx", reqTarget, []string{"read"})
		s.mu.RUnlock()

		if reqTarget == "r71_idx" && roleTarget == "r71_alias_unrestricted" {
			s.mu.RLock()
			_, ok := s.roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(role, "r71_idx", reqTarget, []string{"read"})
			s.mu.RUnlock()
			if ok {
				t.Fatalf("direct backing index request inherited sibling alias role")
			}
		}
	})
}

func FuzzSecondaryEndpointsRBACDLSFLSAndRerouteR71(f *testing.F) {
	f.Add("/.security-7,public-idx", "POST", "idx_a", "_alias")
	f.Add("/idx_a/_clone/idx_b", "POST", ".tasks", "_msearch")

	f.Fuzz(func(t *testing.T, rawPath, method, targetIdx, op string) {
		if len(rawPath) > 128 || len(targetIdx) > 64 || len(op) > 32 {
			return
		}
		_ = isRestrictedSecurityIndexR69(rawPath)
		_ = isRestrictedSecurityIndexR69(targetIdx)
		mb := NewMemoryBackend(false)
		s := NewServer("es_fuzz_rbac_r71", mb, transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()
		s.SetAuth("admin", "AdminPass1!", "")

		p := &securityPrincipalR67{username: "writer", roles: []string{"w_role"}, roleDescriptors: map[string]any{
			"w_role": map[string]any{"indices": []any{map[string]any{"names": []any{"idx_*"}, "privileges": []any{"write", "create_doc"}}}},
		}}
		safeOp := strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r == '_' {
				return r
			}
			return '_'
		}, op)
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1/idx_a/"+safeOp+"/a1", nil)
		if err != nil {
			return
		}
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, p))
		rec := httptest.NewRecorder()
		allowed := s.checkDynamicRBACR67(rec, req, p)
		if safeOp == "_alias" && allowed {
			t.Fatalf("write-only principal must not be authorized for _alias")
		}
	})
}

func FuzzWatcherInProcessPathAndAuthIsolationR71(f *testing.F) {
	f.Add("/%5fwatcher/watch/w1", "idx_a")
	f.Add("/_xpack/watcher/_execute", "../secret")
	f.Add("/%255fwatcher/stats", "a?b=c")

	f.Fuzz(func(t *testing.T, rawPath, rawIdx string) {
		if len(rawPath) > 256 || len(rawIdx) > 256 {
			return
		}
		_ = isRestrictedWatcherSelfPathR70(rawPath)
		mb := NewMemoryBackend(false)
		s := NewServer("es_fuzz_watch_r71", mb, transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()
		callerCtx := context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "admin",
			roles:    []string{"superuser"},
		})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/_watcher/watch/x/_execute", nil).WithContext(callerCtx)
		code, _, _ := s.doWatcherInProcessHTTPR69(req, http.MethodGet, rawPath, nil, nil)
		if code == 0 {
			t.Fatalf("unexpected zero status code")
		}
	})
}

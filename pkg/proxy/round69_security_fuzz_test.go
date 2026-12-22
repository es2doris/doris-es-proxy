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
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzWildcardPatternSubsumptionAndAPIKeyScope(f *testing.F) {
	f.Add("logs-*", "logs-2026-*", "logs-2026-01")
	f.Add("logs-?", "logs-*", "logs-123")
	f.Add("?*", "*", "abc")
	f.Add("a??*", "a*??", "abcd")
	f.Add("a*b*c", "a*c", "axc")
	f.Add("\x9b", "\xff", "\xff")
	f.Add("?", "é", "é")
	f.Fuzz(func(t *testing.T, sup, sub, witness string) {
		if len(sup) > 48 || len(sub) > 48 || len(witness) > 48 {
			return
		}
		if wildcardPatternSubsumesR69(sup, sub) && sub != "_all" {
			if matchWildcardPattern(sub, witness) && !matchWildcardPattern(sup, witness) {
				t.Fatalf("subsumption soundness violation: subsumes(%q, %q)=true, witness=%q matched sub but not sup", sup, sub, witness)
			}
		}
	})
}

func FuzzRouterVsRBACPathEquivalence(f *testing.F) {
	f.Add("GET", "/_xpack/security/user")
	f.Add("GET", "/metrics")
	f.Add("DELETE", "/logs-1")
	f.Add("POST", "/logs-1/_search")
	f.Add("PUT", "/_cluster/settings")
	f.Fuzz(func(t *testing.T, method, rawPath string) {
		if len(rawPath) > 96 || strings.ContainsAny(rawPath, "\r\n\x00?# ") {
			return
		}
		for i := 0; i < len(rawPath); i++ {
			if rawPath[i] <= 0x20 || rawPath[i] >= 0x7f {
				return
			}
		}
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead:
		default:
			method = http.MethodGet
		}
		if !strings.HasPrefix(rawPath, "/") {
			rawPath = "/" + rawPath
		}
		probeReq, ok := newFuzzServerRequestR80(method, rawPath, "")
		if !ok {
			return
		}
		mb := NewMemoryBackend(false)
		s := NewServer("es_fuzz_rbac", mb, transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()
		s.mu.Lock()
		s.securityUsers["u"] = map[string]any{"username": "u", "roles": []string{"meta"}}
		s.securityRoles["meta"] = map[string]any{
			"indices": []any{map[string]any{"names": []string{"logs-*"}, "privileges": []string{"view_index_metadata"}}},
		}
		s.mu.Unlock()
		rec := httptest.NewRecorder()
		p := &securityPrincipalR67{username: "u", roles: []string{"meta"}, authType: "REALM"}
		allowed := s.checkDynamicRBACR67(rec, probeReq, p)
		if !allowed && rec.Code != http.StatusForbidden {
			t.Fatalf("denied RBAC check for %s %s returned status %d, want 403", method, rawPath, rec.Code)
		}
		if allowed {
			if strings.HasPrefix(rawPath, "/_security/") || strings.HasPrefix(rawPath, "/_xpack/security/") ||
				rawPath == "/_cluster/settings" || rawPath == "/metrics" ||
				(method == http.MethodDelete && rawPath == "/logs-1") ||
				(method == http.MethodPost && rawPath == "/logs-1/_search") {
				t.Fatalf("view_index_metadata-only role unexpectedly allowed on %s %s", method, rawPath)
			}
		}
	})
}

func FuzzFLSNestedArraysExceptAndAggRedaction(f *testing.F) {
	f.Add("user", "secret", "items.ssn", "ok")
	f.Add("profile.ssn", "*", "profile", "public")
	f.Fuzz(func(t *testing.T, ex1, ex2, gr1, gr2 string) {
		if len(ex1) > 24 || len(ex2) > 24 || len(gr1) > 24 || len(gr2) > 24 {
			return
		}
		doc := map[string]any{
			"user":    map[string]any{"ssn": "999", "ok": "v"},
			"secret":  "top",
			"profile": map[string]any{"ssn": "888", "public": "p"},
			"items":   []any{map[string]any{"ssn": "777", "ok": "x"}},
		}
		excepts := []string{ex1, ex2}
		grants := []string{gr1, gr2}
		res := filterMapByFLSR67(doc, "", grants, excepts)
		b, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("failed to marshal FLS-filtered doc: %v", err)
		}
		var roundTrip map[string]any
		if err := json.Unmarshal(b, &roundTrip); err != nil {
			t.Fatalf("failed to round-trip FLS-filtered doc: %v", err)
		}
		// Explicitly excepted top-level "secret" must never survive when not re-granted narrowly.
		if ex1 == "secret" && gr1 == "*" && gr2 == "*" {
			if _, leaked := roundTrip["secret"]; leaked {
				t.Fatalf("FLS leaked excepted field secret: %#v", roundTrip)
			}
		}
		aggOut := map[string]any{
			"a1": map[string]any{
				"top": []any{map[string]any{"metrics": map[string]any{"secret": "s", "public": "p"}}},
			},
		}
		redactAggsTreeWithFLSRulesR68(aggOut, []string{"idx"}, map[string]flsRuleR68{"idx": {grants: grants, excepts: excepts}})
	})
}

func FuzzCrossEndpointRBACDLSFLSMatrix(f *testing.F) {
	f.Add(`{"term":{"tenant":"a"}}`, `user.ssn`, `idx_a`)
	f.Add(`not-json`, `secret`, `idx_b`)
	f.Fuzz(func(t *testing.T, dlsJSON, flsExcept, targetIdx string) {
		if len(dlsJSON) > 128 || len(flsExcept) > 32 || len(targetIdx) > 32 {
			return
		}
		mb := NewMemoryBackend(false)
		s := NewServer("es_fuzz_cross", mb, transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()
		s.mu.Lock()
		s.securityRoles["r"] = map[string]any{
			"indices": []any{map[string]any{
				"names":          []string{"idx_a"},
				"privileges":     []string{"read"},
				"query":          dlsJSON,
				"field_security": map[string]any{"grant": []string{"*"}, "except": []string{flsExcept}},
			}},
		}
		s.mu.Unlock()
		p := &securityPrincipalR67{username: "u", roles: []string{"r"}}
		req := httptest.NewRequest(http.MethodPost, "/_search", nil)
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, p))
		dls := s.applyDynamicDLSFiltersR67(req, []string{"idx_a"}, nil)
		_ = dls["idx_a"]
		filtered := s.applyFLSToRawDocBytesR68(req, targetIdx, []byte(`{"secret":"v","user":{"ssn":"123","name":"alice"}}`))
		if len(filtered) > 0 && !json.Valid(filtered) {
			t.Fatalf("applyFLSToRawDocBytesR68 returned invalid JSON: %q", string(filtered))
		}
		if targetIdx == "idx_a" && flsExcept == "secret" && strings.Contains(string(filtered), `"secret"`) {
			t.Fatalf("applyFLSToRawDocBytesR68 leaked excepted field secret: %s", string(filtered))
		}
	})
}

func FuzzEntSearchConnectorsAndAPIKeyRestrictions(f *testing.F) {
	f.Add("GET", "/_connector/_sync_job", "search_application_query")
	f.Add("POST", "/_application/search_application/app1/_search", "unknown_wf")
	f.Fuzz(func(t *testing.T, method, p1, wf string) {
		if len(p1) > 80 || len(wf) > 40 || strings.ContainsAny(p1, "\r\n\x00 ") {
			return
		}
		for i := 0; i < len(p1); i++ {
			if p1[i] <= 0x20 || p1[i] >= 0x7f {
				return
			}
		}
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete:
		default:
			method = http.MethodPost
		}
		if !strings.HasPrefix(p1, "/") {
			p1 = "/" + p1
		}
		req, ok := newFuzzServerRequestR80(method, p1, "")
		if !ok {
			return
		}
		p := &securityPrincipalR67{
			username:        "u",
			authType:        "api_key",
			roleDescriptors: map[string]any{"r": map[string]any{"restriction": map[string]any{"workflows": []string{wf}}}},
		}
		_ = apiKeyRestrictionDeniesRequestR68(httptest.NewRecorder(), req, p)
	})
}

func FuzzCoalescerAndScrollRaceSafety(f *testing.F) {
	f.Add("idx1", 4)
	f.Add("idx2", 8)
	f.Fuzz(func(t *testing.T, tbl string, nOps int) {
		if len(tbl) == 0 || len(tbl) > 24 || strings.ContainsAny(tbl, "\x00/") {
			tbl = "tbl_f"
		}
		if nOps <= 0 || nOps > 25 {
			nOps = 5
		}
		c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
			return nil
		})
		c.Configure(time.Hour, 4096)
		defer func() { _ = c.Close(context.Background()) }()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < nOps; i++ {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				_ = c.Submit(ctx, tbl, []byte(`{"k":1}`), false)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < nOps; i++ {
				_ = c.FlushTable(context.Background(), tbl)
				c.PruneIdleShards(time.Nanosecond)
			}
		}()
		wg.Wait()
	})
}

func newFuzzServerRequestR80(method, rawPath, body string) (*http.Request, bool) {
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	var bodyReader *strings.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	} else {
		bodyReader = strings.NewReader("")
	}
	probeReq, err := http.NewRequest(method, "http://example.com"+rawPath, bodyReader)
	if err != nil || probeReq.URL == nil {
		return nil, false
	}
	reqURI := probeReq.URL.RequestURI()
	if strings.ContainsAny(reqURI, "\r\n\x00") {
		return nil, false
	}
	out := httptest.NewRequest(method, reqURI, strings.NewReader(body))
	if body != "" {
		out.Header.Set("Content-Type", "application/json")
	}
	return out, true
}

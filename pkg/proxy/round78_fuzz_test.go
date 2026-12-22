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

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound78ESQLTopNKeepDropPushdown(f *testing.F) {
	f.Add("FROM r78_fz | KEEP grp, score | WHERE score > 10 | STATS cnt = COUNT(*) BY grp | SORT cnt DESC | LIMIT 2", "alpha|beta", uint8(0))
	f.Add("FROM r78_fz | DROP title | WHERE grp == \"a\" | STATS s = SUM(score) BY grp | SORT grp ASC | LIMIT 5", `^foo$`, uint8(1))
	f.Add("FROM r78_fz | WHERE title RLIKE \"doris.*\"", `(a|b).*^c`, uint8(0))

	srv := NewServer("es_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	initReq := httptest.NewRequest(http.MethodPut, "/r78_fz", strings.NewReader(`{"mappings":{"properties":{"grp":{"type":"keyword"},"title":{"type":"text"},"score":{"type":"integer"}}}}`))
	initRec := httptest.NewRecorder()
	h.ServeHTTP(initRec, initReq)
	colTypes := map[string]string{"grp": "keyword", "title": "text", "score": "integer"}

	f.Fuzz(func(t *testing.T, esql, regexPat string, mode uint8) {
		if len(esql) > 1024 || len(regexPat) > 256 {
			return
		}
		_, _ = buildRegexDSLPredicateR77("grp", regexPat, mode%2 == 1, colTypes)
		payload, _ := json.Marshal(map[string]any{"query": esql})
		req := httptest.NewRequest(http.MethodPost, "/_query", strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	})
}

func FuzzRound78OpenSearchHybridJSONDecode(f *testing.F) {
	f.Add([]byte(`{"query":{"hybrid":{"queries":[{"match":{"title":"hybrid"}},{"term":{"tag":"x"}}]}}}`))
	f.Add([]byte(`{"query":{"match":{"title":"literal hybrid query"}},"from":0,"size":10,"big":9223372036854775807}`))
	f.Add([]byte(`{"aggs":{"a":{"terms":{"field":"tag"}}}}`))

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 4096 {
			return
		}
		_ = requestBodyHasHybridQueryR78(body)
		if m, ok := decodeJSONMapWithNumbersR78(body); ok && m != nil {
			_, _ = json.Marshal(m)
		}
	})
}

func FuzzRound78SecurityFLSAPIKeyPrivileges(f *testing.F) {
	f.Add(`{"public":"v","secret":"s","nested":[{"label":"ok","secret":"hidden"}]}`, "public", "secret", "alice", uint8(0))
	f.Add(`{"a":{"b":{"c":"deep"}}}`, "a.*", "a.b.*", "bob", uint8(1))

	srv := NewServer("es_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	f.Fuzz(func(t *testing.T, docJSON, grantPat, exceptPat, callerName string, mode uint8) {
		if len(docJSON) > 4096 || len(grantPat) > 128 || len(exceptPat) > 128 || len(callerName) > 64 {
			return
		}
		var doc map[string]any
		if json.Unmarshal([]byte(docJSON), &doc) == nil && doc != nil {
			rules := map[string]flsRuleR68{
				"sec_idx": {
					hasGrant: grantPat != "",
					grants:   []string{grantPat},
					excepts:  []string{exceptPat},
				},
			}
			redacted := redactDocMapForFLSR70(doc, "sec_idx", []string{"sec_idx"}, rules)
			if exceptPat == "secret" && grantPat != "" {
				if _, leaked := redacted["secret"]; leaked {
					t.Fatalf("FLS except=secret failed to strip top-level secret field: %+v", redacted)
				}
			}
		}
		srv.mu.RLock()
		defer srv.mu.RUnlock()
		callerP := &securityPrincipalR67{
			username:           callerName,
			authType:           "api_key",
			hasRoleDescriptors: mode%2 == 1,
		}
		okUpd, _ := srv.authorizeAPIKeyUpdateLockedR78(callerP, "alice", true, map[string]any{
			"r": map[string]any{
				"cluster": []any{"monitor"},
				"indices": []any{map[string]any{"names": []any{grantPat}, "privileges": []any{"read"}}},
			},
		})
		if callerName != "alice" && okUpd {
			t.Fatalf("expected authorizeAPIKeyUpdateLockedR78 to deny unprivileged caller %q updating alice's key", callerName)
		}
	})
}

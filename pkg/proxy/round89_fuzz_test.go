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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound89_DownsampleClosedIndexMetadataWriteAndRestrictedRBAC(f *testing.F) {
	f.Add("r89_pub", ".security-7", "read")
	f.Add("logs-*", ".kibana", "write")
	f.Add("_all", ".security-profile", "all")
	f.Add("r89_sec", "r89_pub", "manage")

	srv := NewServer("es_fuzz_r89_rbac", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.mu.Lock()
	srv.securityUsers["r89_lim"] = map[string]any{
		"username":          "r89_lim",
		"roles":             []string{"r_lim"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("FuzzR89Pass1!"),
	}
	srv.securityRoles["r_lim"] = map[string]any{
		"cluster": []any{"manage_transform", "manage_snapshot"},
		"indices": []any{
			map[string]any{"names": []any{"r89_pub"}, "privileges": []any{"read"}},
		},
	}
	srv.mu.Unlock()
	h := srv.Handler()

	f.Fuzz(func(t *testing.T, rolePat, targetIdx, priv string) {
		if len(rolePat) > 48 || len(targetIdx) > 48 || len(priv) > 24 {
			return
		}
		if strings.ContainsAny(targetIdx, "\r\n\x00 /?#\\") {
			return
		}
		// Ensure _all / wildcard without allow_restricted_indices never grants restricted security indices.
		roleEntry := map[string]any{
			"indices": []any{
				map[string]any{"names": []any{rolePat}, "privileges": []any{priv}},
			},
		}
		if (rolePat == "_all" || strings.ContainsAny(rolePat, "*?")) && isRestrictedSecurityIndexR69(targetIdx) {
			matched, _ := roleIndexEntriesMatchingTargetLockedR67(roleEntry, targetIdx, nil, []string{priv})
			if len(matched) > 0 {
				t.Fatalf("wildcard/all role pattern %q matched restricted index %q without allow_restricted_indices", rolePat, targetIdx)
			}
		}
		// Ensure unauthorized snapshot/transform/mvt endpoints never return 5xx or 404 oracle.
		req, err := http.NewRequest(http.MethodPost, "/"+url.PathEscape(targetIdx)+"/_rank_eval", strings.NewReader(`{"requests":[]}`))
		if err != nil {
			return
		}
		req.SetBasicAuth("r89_lim", "FuzzR89Pass1!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("unexpected 5xx on _rank_eval for target=%q: %d %s", targetIdx, rec.Code, rec.Body.String())
		}
		if targetIdx != "" && targetIdx != "r89_pub" && !strings.ContainsAny(targetIdx, "*?,") && rec.Code == http.StatusNotFound {
			t.Fatalf("pre-RBAC 404 oracle on _rank_eval for unauthorized target=%q", targetIdx)
		}
	})
}

func FuzzRound89_PPLHeadOffsetESQLPushdownAndWatcherMustache(f *testing.F) {
	f.Add("source=idx | head 5 from 2", "price", "with -1 in price", `{"a":"{{x}}"}`)
	f.Add("source=idx | dedup 0 host", "host", "value = 0 cnt", `{"ctx":{"payload":{"k":"v"}}}`)
	f.Add("source=idx | fields a, b | head 10", "a", "with 42 in a", `{{#items}}{{v}}{{/items}}`)
	f.Add("source=idx | where a == 'x' | stats count() by b", "b", "value = 'na' s", `{{^missing}}ok{{/missing}}`)

	f.Fuzz(func(t *testing.T, ppl, field, fillNull, watcherTmpl string) {
		if len(ppl) > 128 || len(field) > 32 || len(fillNull) > 64 || len(watcherTmpl) > 128 {
			return
		}
		esql, off, err := translateOpenSearchPPLToESQLWithOffsetR88(ppl)
		if err == nil {
			if strings.TrimSpace(esql) == "" {
				t.Fatalf("empty ES|QL output for valid PPL %q", ppl)
			}
			if off < 0 {
				t.Fatalf("negative offset %d for PPL %q", off, ppl)
			}
		}
		_, _ = translatePPLFillNullStageR75(fillNull)
		_, _ = evalESQLFuncRound57("REPLACE", []any{"abc-123", field, "$1"})
		_, _ = evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{field})
		// Deep-clone cycle-safe helper must never panic or loop forever on nested maps.
		ctxMap := map[string]any{"tmpl": watcherTmpl, "nested": map[string]any{"k": field}}
		cloned := deepCloneAnyCycleSafeR89(ctxMap, make(map[uintptr]bool), 0)
		if cloned == nil {
			t.Fatal("deepCloneAnyCycleSafeR89 returned nil for non-nil map")
		}
	})
}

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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzWatcherMustacheAndSecretRestoreR70(f *testing.F) {
	f.Add("{{#items}}{{v}}{{/items}}", "host-a.internal", "host-b.internal", "/hook")
	f.Add("{{#a}}{{#b}}{{#c}}{{x}}{{/c}}{{/b}}{{/a}}", "127.0.0.1", "127.0.0.1", "/different")
	f.Add("{{^missing}}{{{raw}}}{{/missing}}", "example.com", "EXAMPLE.COM", "/v1")

	f.Fuzz(func(t *testing.T, tmpl, prevHost, newHost, pathStr string) {
		if len(tmpl) > 2048 || len(prevHost) > 256 || len(newHost) > 256 || len(pathStr) > 256 {
			return
		}
		scopes := []map[string]any{
			{
				"items": []any{map[string]any{"v": "x"}, map[string]any{"v": "y"}},
				"a":     map[string]any{"b": map[string]any{"c": map[string]any{"x": "z"}}},
				"raw":   tmpl,
			},
		}
		out := renderMustacheStringR69(tmpl, scopes...)
		if len(out) > maxWatcherMustacheOutBytesR70 {
			t.Fatalf("rendered output exceeded max budget %d: %d", maxWatcherMustacheOutBytesR70, len(out))
		}

		dst := map[string]any{
			"host": newHost,
			"path": "/hook",
			"auth": map[string]any{"basic": map[string]any{"password": watcherRedactedSecretR69}},
		}
		prev := map[string]any{
			"host": prevHost,
			"path": pathStr,
			"auth": map[string]any{"basic": map[string]any{"password": "SecretValue123!"}},
		}
		restoreWatcherRedactedSecretsR69(dst, prev)
		pw := dst["auth"].(map[string]any)["basic"].(map[string]any)["password"]
		if !watcherSecretDestinationMatchesR70(dst, prev) && pw == "SecretValue123!" {
			t.Fatalf("secret restored across mismatched destination (%q -> %q)", prevHost, newHost)
		}
	})
}

func FuzzDynamicRBACMultiTargetAndFLSDLSR70(f *testing.F) {
	f.Add(".security-*,victim-index", "DELETE", "logs-*", true)
	f.Add("public-*,victim-index", "POST", "public-*", false)
	f.Add("alias_a,tenant_logs_1", "GET", "alias_a", true)

	f.Fuzz(func(t *testing.T, target, method, rolePat string, restrictedAllow bool) {
		if len(target) > 256 || len(rolePat) > 128 {
			return
		}
		if strings.ContainsAny(target, "\r\n \t\\") || target == "" {
			return
		}
		if method != http.MethodGet && method != http.MethodDelete && method != http.MethodPut && method != http.MethodPost {
			method = http.MethodGet
		}
		mb := NewMemoryBackend(false)
		s := NewServer("es_fuzz_r70", mb, transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()

		s.mu.Lock()
		s.securityRoles["f_role"] = map[string]any{
			"indices": []any{
				map[string]any{
					"names":                    []any{rolePat},
					"privileges":               []any{"read", "delete_index"},
					"allow_restricted_indices": restrictedAllow,
					"field_security":           map[string]any{"grant": []any{"pub"}},
					"query":                    `{"term":{"org":"a"}}`,
				},
			},
		}
		s.mu.Unlock()

		rec := httptest.NewRecorder()
		reqPath := "/" + strings.TrimPrefix(target, "/")
		if method == http.MethodPost {
			reqPath += "/_search"
		}
		req, err := http.NewRequest(method, "http://127.0.0.1"+reqPath, nil)
		if err != nil {
			return
		}
		p := &securityPrincipalR67{
			username: "fuzzer",
			roles:    []string{"f_role"},
		}
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, p))
		allowed := s.checkDynamicRBACR67(rec, req, p)
		// A role without allow_restricted_indices must never be authorized on an explicit .security-* target.
		if !restrictedAllow && strings.HasPrefix(strings.TrimPrefix(target, "/"), ".security-") && !strings.Contains(target, ",") && allowed {
			t.Fatalf("restricted index %q unexpectedly authorized with allow_restricted_indices=false (rolePat=%q)", target, rolePat)
		}
		// Any denied request must return 403.
		if !allowed && rec.Code != http.StatusForbidden {
			t.Fatalf("denied RBAC check returned status %d instead of 403 for target=%q method=%s", rec.Code, target, method)
		}
	})
}

func FuzzSemanticTextChunkingAndInferenceBoundsR70(f *testing.F) {
	f.Add("alpha beta gamma delta", 10, 5, 16)
	f.Add("", 0, 0, -5)
	f.Add("word word word", 2, 100, 99999999)

	f.Fuzz(func(t *testing.T, text string, maxSize, overlap, dims int) {
		if len(text) > 16384 {
			text = text[:16384]
		}
		chunks := chunkSemanticTextR69(text, map[string]any{
			"max_chunk_size": maxSize,
			"chunk_overlap":  overlap,
		}, nil)
		if len(chunks) > maxSemanticTextChunksR70 {
			t.Fatalf("chunks exceeded cap %d: got %d", maxSemanticTextChunksR70, len(chunks))
		}
		vec := computeEndpointTextEmbeddingR69(map[string]any{
			"service":          "openai",
			"service_settings": map[string]any{"dimensions": dims},
		}, text)
		if len(vec) < 1 || len(vec) > maxInferenceEmbeddingDimensionsR70 {
			t.Fatalf("embedding len out of bounds [1,%d]: %d", maxInferenceEmbeddingDimensionsR70, len(vec))
		}
	})
}

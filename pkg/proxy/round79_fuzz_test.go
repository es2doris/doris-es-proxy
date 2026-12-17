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
	"net/url"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound79EQLAnd3VLPushdown(f *testing.F) {
	f.Add(`any where event.action == "login" and num >= 5`, `FROM r79_fz | WHERE NOT (cat == "a") | LIMIT 5`, `SELECT cat FROM r79_fz WHERE NOT (num = 10) LIMIT 5`)
	f.Add(`process where host.name != null`, `FROM r79_fz | WHERE NOT (flag) OR num IS NULL`, `SELECT COUNT(*) FROM r79_fz WHERE NOT (flag)`)

	srv := NewServer("es_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	initReq := httptest.NewRequest(http.MethodPut, "/r79_fz", strings.NewReader(`{
		"mappings": {
			"properties": {
				"cat": {"type": "keyword"},
				"num": {"type": "long"},
				"flag": {"type": "boolean"},
				"@timestamp": {"type": "date"},
				"event": {"properties": {"action": {"type": "keyword"}}},
				"host": {"properties": {"name": {"type": "keyword"}}}
			}
		}
	}`))
	initReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), initReq)

	bulkBody := "{\"index\":{\"_id\":\"1\"}}\n{\"cat\":\"a\",\"num\":10,\"flag\":true,\"@timestamp\":\"2026-03-09T10:00:00Z\",\"event\":{\"action\":\"login\"},\"host\":{\"name\":\"h1\"}}\n{\"index\":{\"_id\":\"2\"}}\n{\"cat\":null,\"num\":5,\"@timestamp\":\"2026-03-09T10:01:00Z\",\"event\":{\"action\":\"logout\"}}\n"
	bReq := httptest.NewRequest(http.MethodPost, "/r79_fz/_bulk?refresh=true", strings.NewReader(bulkBody))
	bReq.Header.Set("Content-Type", "application/x-ndjson")
	h.ServeHTTP(httptest.NewRecorder(), bReq)

	f.Fuzz(func(t *testing.T, eqlQuery, esqlQuery, sqlQuery string) {
		if len(eqlQuery) > 1024 || len(esqlQuery) > 1024 || len(sqlQuery) > 1024 {
			return
		}
		if eqlBody, err := json.Marshal(map[string]any{"query": eqlQuery}); err == nil {
			req := httptest.NewRequest(http.MethodPost, "/r79_fz/_eql/search", strings.NewReader(string(eqlBody)))
			req.Header.Set("Content-Type", "application/json")
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
		if esqlBody, err := json.Marshal(map[string]any{"query": esqlQuery}); err == nil {
			req := httptest.NewRequest(http.MethodPost, "/_query", strings.NewReader(string(esqlBody)))
			req.Header.Set("Content-Type", "application/json")
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
		if sqlBody, err := json.Marshal(map[string]any{"query": sqlQuery}); err == nil {
			req := httptest.NewRequest(http.MethodPost, "/_sql", strings.NewReader(string(sqlBody)))
			req.Header.Set("Content-Type", "application/json")
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
	})
}

func FuzzRound79MSearchOpaqueIDAndAuthHeaders(f *testing.F) {
	f.Add("{}\n{\"query\":{\"match_all\":{}}}\n", "trace-79\r\nInjected: 1\x00", "Bearer dG9rZW4=", "4")
	f.Add("{\"index\":\"r79_ms\"}\n{\"query\":{\"term\":{\"cat\":\"a\"}}}\n{}\n{\"size\":1}\n", "req-abc-123", "ApiKey YWsxOnNlYw==", "0")
	f.Add("{bad}\n", "\x7fbad", "Basic invalid===", "-1")

	srv := NewServer("es_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	initReq := httptest.NewRequest(http.MethodPut, "/r79_ms", strings.NewReader(`{"mappings":{"properties":{"cat":{"type":"keyword"}}}}`))
	initReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), initReq)

	f.Fuzz(func(t *testing.T, ndjsonBody, opaqueID, authHdr, maxConc string) {
		if len(ndjsonBody) > 2048 || len(opaqueID) > 256 || len(authHdr) > 512 || len(maxConc) > 16 {
			return
		}
		sanitized := sanitizeRequestIDR67(opaqueID)
		if strings.ContainsAny(sanitized, "\r\n\x00") {
			t.Fatalf("sanitizeRequestIDR67 leaked control characters: %q", sanitized)
		}

		target := "/r79_ms/_msearch"
		if maxConc != "" {
			target += "?max_concurrent_searches=" + url.QueryEscape(maxConc)
		}
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(ndjsonBody))
		req.Header.Set("Content-Type", "application/x-ndjson")
		if opaqueID != "" && !strings.ContainsAny(opaqueID, "\r\n\x00") {
			req.Header.Set("X-Opaque-Id", opaqueID)
		}
		if authHdr != "" && !strings.ContainsAny(authHdr, "\r\n\x00") {
			req.Header.Set("Authorization", authHdr)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if echoed := rec.Header().Get("X-Opaque-Id"); strings.ContainsAny(echoed, "\r\n\x00") {
			t.Fatalf("echoed X-Opaque-Id contains control characters: %q", echoed)
		}
	})
}

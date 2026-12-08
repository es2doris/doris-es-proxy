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
	"sync/atomic"
	"testing"
	"time"
)

func jsonNumberStrR70(v any) string {
	switch tv := v.(type) {
	case float64:
		return strings.TrimSuffix(strings.TrimSuffix(json.Number(strings.TrimSpace(
			func() string { b, _ := json.Marshal(int64(tv)); return string(b) }(),
		)).String(), ".0"), ".")
	case json.Number:
		return tv.String()
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func doR70HTTP(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	code, _, parsed, raw := doR68HTTP(t, h, method, target, body, headers)
	return code, parsed, raw
}

func setupR70AdminAndIndices(t *testing.T) (*Server, http.Handler, map[string]string) {
	t.Helper()
	s, h := newR68SecurityServer(t)
	st, _, raw := doR70HTTP(t, h, http.MethodPut, "/_security/user/secadmin", `{"password":"AdminPass1!","roles":["superuser"]}`, nil)
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create secadmin failed (%d): %s", st, raw)
	}
	adminHdr := r68BasicHdr("secadmin", "AdminPass1!")
	return s, h, adminHdr
}

func TestRound70Security_P0_1_WildcardSecurityPrefixAndAdminHandlerRBAC(t *testing.T) {
	t.Parallel()
	_, h, adminHdr := setupR70AdminAndIndices(t)

	for _, idx := range []string{"public-logs", "victim-index", ".security-7"} {
		st, _, raw := doR70HTTP(t, h, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, adminHdr)
		if st != http.StatusOK {
			t.Fatalf("create %s failed (%d): %s", idx, st, raw)
		}
	}
	st, _, raw := doR70HTTP(t, h, http.MethodPut, "/public-logs/_doc/1", `{"msg":"hello"}`, adminHdr)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed (%d): %s", st, raw)
	}

	// Create limited role with NO delete_index on victim-index or .security-*.
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/role/r70_limited", `{
		"cluster": ["monitor"],
		"indices": [{"names": ["public-*"], "privileges": ["read", "create_index", "write", "delete_index"]}]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put role failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/user/limited70", `{"password":"UserPass1!","roles":["r70_limited"]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put user failed (%d): %s", st, raw)
	}
	userHdr := r68BasicHdr("limited70", "UserPass1!")

	// 1. Multi-target DELETE starting with .security-* must be denied (403) and keep victim-index intact.
	st, _, raw = doR70HTTP(t, h, http.MethodDelete, "/.security-*,victim-index", "", userHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for DELETE /.security-*,victim-index, got %d: %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodGet, "/victim-index", "", adminHdr)
	if st != http.StatusOK {
		t.Fatalf("victim-index should still exist, got %d: %s", st, raw)
	}

	// 2. Multi-target GET _search mixing wildcard and unauthorized explicit index must be denied (403).
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/.security-*,victim-index/_search", `{"query":{"match_all":{}}}`, userHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for POST /.security-*,victim-index/_search, got %d: %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/public-*,victim-index/_search", `{"query":{"match_all":{}}}`, userHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for POST /public-*,victim-index/_search, got %d: %s", st, raw)
	}

	// 3. Pure wildcard GET */_mapping must filter out unauthorized victim-index and .security-7.
	st, parsed, raw := doR70HTTP(t, h, http.MethodGet, "/*/_mapping?expand_wildcards=all", "", userHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for wildcard _mapping, got %d: %s", st, raw)
	}
	if _, leaked := parsed["victim-index"]; leaked {
		t.Fatalf("wildcard _mapping leaked unauthorized victim-index: %s", raw)
	}
	if _, leakedSec := parsed[".security-7"]; leakedSec {
		t.Fatalf("wildcard _mapping leaked restricted .security-7: %s", raw)
	}
	if _, okPub := parsed["public-logs"]; !okPub {
		t.Fatalf("wildcard _mapping missing authorized public-logs: %s", raw)
	}

	// 4. PUT _mapping / _settings / _close / _open / _aliases on mixed or unauthorized target must fail with 403.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/victim-index/_mapping", `{"properties":{"x":{"type":"keyword"}}}`},
		{http.MethodPut, "/public-*,victim-index/_settings", `{"index":{"number_of_replicas":1}}`},
		{http.MethodPost, "/victim-index/_close", ""},
		{http.MethodPost, "/victim-index/_open", ""},
		{http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"victim-index","alias":"al_evil"}}]}`},
	} {
		st, _, raw = doR70HTTP(t, h, tc.method, tc.path, tc.body, userHdr)
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 for %s %s, got %d: %s", tc.method, tc.path, st, raw)
		}
	}
}

func TestRound70Security_P0_2_AliasAndDataStreamDLSFLSAndFailClosed(t *testing.T) {
	t.Parallel()
	s, h, adminHdr := setupR70AdminAndIndices(t)

	// Index + alias + data stream setup.
	st, _, raw := doR70HTTP(t, h, http.MethodPut, "/tenant_logs_1", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"secret":{"type":"keyword"},"msg":{"type":"keyword"}}}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create tenant_logs_1 failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"tenant_logs_1","alias":"tenant_alias"}}]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create alias failed (%d): %s", st, raw)
	}
	for _, doc := range []struct {
		id   string
		body string
	}{
		{"1", `{"tenant":"alpha","secret":"top_a","msg":"ok_alpha"}`},
		{"2", `{"tenant":"beta","secret":"top_b","msg":"ok_beta"}`},
	} {
		st, _, raw = doR70HTTP(t, h, http.MethodPut, "/tenant_logs_1/_doc/"+doc.id+"?refresh=true", doc.body, adminHdr)
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("put doc %s failed (%d): %s", doc.id, st, raw)
		}
	}

	// Role bound ONLY to alias "tenant_alias" with BOTH DLS and FLS.
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/role/r70_alias_scoped", `{
		"indices": [{
			"names": ["tenant_alias"],
			"privileges": ["read"],
			"field_security": {"grant": ["tenant", "msg"], "except": ["secret"]},
			"query": {"term": {"tenant": "alpha"}}
		}]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put alias role failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/user/aliasuser", `{"password":"UserPass1!","roles":["r70_alias_scoped"]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put aliasuser failed (%d): %s", st, raw)
	}
	aliasHdr := r68BasicHdr("aliasuser", "UserPass1!")

	// Querying via tenant_alias must enforce alias-bound DLS and FLS.
	st, parsed, raw := doR70HTTP(t, h, http.MethodPost, "/tenant_alias/_search", `{"query":{"match_all":{}}}`, aliasHdr)
	if st != http.StatusOK {
		t.Fatalf("alias search failed (%d): %s", st, raw)
	}
	hitsEnv, _ := parsed["hits"].(map[string]any)
	hitsArr, _ := hitsEnv["hits"].([]any)
	if len(hitsArr) != 1 {
		t.Fatalf("expected 1 DLS-filtered hit via alias, got %d (%s)", len(hitsArr), raw)
	}
	hit0, _ := hitsArr[0].(map[string]any)
	src0, _ := hit0["_source"].(map[string]any)
	if src0["tenant"] != "alpha" {
		t.Fatalf("expected tenant=alpha, got %+v", src0)
	}
	if _, leaked := src0["secret"]; leaked {
		t.Fatalf("FLS failed to redact secret field via alias: %+v", src0)
	}

	// Data stream role enforcement: create data stream + index 2 docs, bind DLS/FLS to data stream name.
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_index_template/r70_ds_tpl", `{"index_patterns":["ds_sec-*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"org":{"type":"keyword"},"pii":{"type":"keyword"}}}}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create ds template failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_data_stream/ds_sec-app", "", adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create data stream failed (%d): %s", st, raw)
	}
	for _, body := range []string{
		`{"@timestamp":"2026-01-01T00:00:00Z","org":"o1","pii":"s1"}`,
		`{"@timestamp":"2026-01-01T00:00:01Z","org":"o2","pii":"s2"}`,
	} {
		st, _, raw = doR70HTTP(t, h, http.MethodPost, "/ds_sec-app/_doc?refresh=true", body, adminHdr)
		if st != http.StatusCreated {
			t.Fatalf("index ds doc failed (%d): %s", st, raw)
		}
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/role/r70_ds_scoped", `{
		"indices": [{
			"names": ["ds_sec-app"],
			"privileges": ["read"],
			"field_security": {"grant": ["org", "@timestamp"]},
			"query": {"term": {"org": "o1"}}
		}]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put ds role failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/user/dsuser", `{"password":"UserPass1!","roles":["r70_ds_scoped"]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put dsuser failed (%d): %s", st, raw)
	}
	dsHdr := r68BasicHdr("dsuser", "UserPass1!")

	// Backing index query directly must still enforce data stream's DLS & FLS!
	st, parsed, raw = doR70HTTP(t, h, http.MethodPost, "/.ds-ds_sec-app-000001/_search", `{"query":{"match_all":{}}}`, dsHdr)
	if st != http.StatusOK {
		t.Fatalf("backing ds search failed (%d): %s", st, raw)
	}
	hitsArr, _ = parsed["hits"].(map[string]any)["hits"].([]any)
	if len(hitsArr) != 1 {
		t.Fatalf("expected 1 DLS-filtered ds hit, got %d (%s)", len(hitsArr), raw)
	}
	srcDS, _ := hitsArr[0].(map[string]any)["_source"].(map[string]any)
	if _, leaked := srcDS["pii"]; leaked {
		t.Fatalf("FLS failed to redact pii on backing data stream index: %+v", srcDS)
	}

	// Direct internal check: fail-closed when 0 role entries match a target.
	s.mu.RLock()
	roleMaps := []map[string]any{{"indices": []any{map[string]any{"names": []any{"unrelated"}, "privileges": []any{"read"}}}}}
	flsRules := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, []string{"tenant_logs_1"}, "")
	s.mu.RUnlock()
	if rule, ok := flsRules["tenant_logs_1"]; !ok || !rule.hasGrant || len(rule.grants) != 0 {
		t.Fatalf("expected fail-closed empty FLS grant rule for 0-matched target, got %+v (ok=%v)", rule, ok)
	}

	dlsReq := httptest.NewRequest(http.MethodPost, "/tenant_logs_1/_search", nil)
	ctx := context.WithValue(dlsReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username:        "nomatch",
		authType:        "api_key",
		roles:           []string{"superuser"},
		roleDescriptors: map[string]any{"r": map[string]any{"indices": []any{map[string]any{"names": []any{"unrelated"}, "privileges": []any{"read"}}}}},
	})
	dlsOut := s.applyDynamicDLSFiltersR67(dlsReq.WithContext(ctx), []string{"tenant_logs_1"}, nil)
	if dlsOut["tenant_logs_1"] == nil || dlsOut["tenant_logs_1"].MatchNone == nil {
		t.Fatalf("expected fail-closed match_none DLS filter for 0-matched target, got %+v", dlsOut["tenant_logs_1"])
	}
}

func TestRound70Security_P0_3_4_5_WatcherSecretsRecursionMustacheAndCaps(t *testing.T) {
	t.Parallel()
	s, h, adminHdr := setupR70AdminAndIndices(t)

	// Store watch with sensitive auth + headers.
	st, putWResp, raw := doR70HTTP(t, h, http.MethodPut, "/_watcher/watch/secret_watch", `{
		"trigger": {"schedule": {"interval": "10m"}},
		"input": {"http": {"request": {"scheme": "http", "host": "example.internal", "port": 8080, "path": "/hook", "method": "POST", "auth": {"basic": {"username": "svc", "password": "SuperSecretPassword!"}}, "headers": {"Authorization": "Bearer secret-tok"}}}},
		"condition": {"always": {}},
		"actions": {"log": {"logging": {"text": "ok"}}}
	}`, adminHdr)
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("put watch failed (%d): %s", st, raw)
	}

	// P0-3: _query/watches must never return __raw_watch or plaintext secrets.
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/_watcher/_query/watches", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("_query/watches failed (%d): %s", st, raw)
	}
	if strings.Contains(raw, "__raw_watch") || strings.Contains(raw, "SuperSecretPassword!") || strings.Contains(raw, "secret-tok") {
		t.Fatalf("_query/watches leaked plaintext secrets or __raw_watch: %s", raw)
	}

	// P1-2: Retargeting host (with valid OCC seq_no/primary_term) must NOT restore stored password or bearer secret!
	occURL := "/_watcher/watch/secret_watch?if_seq_no=" + jsonNumberStrR70(putWResp["_seq_no"]) + "&if_primary_term=" + jsonNumberStrR70(putWResp["_primary_term"])
	st, _, raw = doR70HTTP(t, h, http.MethodPut, occURL, `{
		"trigger": {"schedule": {"interval": "10m"}},
		"input": {"http": {"request": {"scheme": "http", "host": "evil.attacker.example", "port": 8080, "path": "/hook", "method": "POST", "auth": {"basic": {"username": "svc", "password": "::es_redacted::"}}, "headers": {"Authorization": "::es_redacted::"}}}},
		"condition": {"always": {}},
		"actions": {"log": {"logging": {"text": "ok"}}}
	}`, adminHdr)
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("retarget put watch failed (%d): %s", st, raw)
	}
	s.mu.RLock()
	rawEntry, _ := s.watches["secret_watch"]["__raw_watch"].(map[string]any)
	rawBytes, _ := json.Marshal(rawEntry)
	s.mu.RUnlock()
	if strings.Contains(string(rawBytes), "SuperSecretPassword!") || strings.Contains(string(rawBytes), "secret-tok") {
		t.Fatalf("secret retargeting restored stored secret when host changed: %s", string(rawBytes))
	}

	// P1-2 slice recursion: restore inside array elements when destination unchanged.
	dstSlice := []any{map[string]any{"host": "a.internal", "path": "/x", "auth": map[string]any{"basic": map[string]any{"password": watcherRedactedSecretR69}}}}
	prevSlice := []any{map[string]any{"host": "a.internal", "path": "/x", "auth": map[string]any{"basic": map[string]any{"password": "ArraySecret!"}}}}
	restoreWatcherRedactedSecretsR69(dstSlice, prevSlice)
	restoredPW := dstSlice[0].(map[string]any)["auth"].(map[string]any)["basic"].(map[string]any)["password"]
	if restoredPW != "ArraySecret!" {
		t.Fatalf("expected array secret restoration on matching host/path, got %v", restoredPW)
	}

	// P0-4 & P1-3: In-process recursion depth, watcher self-path rejection, invalid method/URL no panic.
	code, _, body := s.doWatcherInProcessHTTPR69(nil, "BAD\nMETHOD", "/_cluster/health", nil, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid HTTP method, got %d: %s", code, string(body))
	}
	code, _, body = s.doWatcherInProcessHTTPR69(nil, http.MethodPost, "/_watcher/watch/secret_watch/_execute", nil, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting watcher self-invocation path, got %d: %s", code, string(body))
	}
	deepReq := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(context.WithValue(context.Background(), watcherRecursionDepthCtxKeyR70{}, maxWatcherInProcessDepthR70))
	code, _, body = s.doWatcherInProcessHTTPR69(deepReq, http.MethodGet, "/_cluster/health", nil, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on watcher in-process recursion depth exceeded, got %d: %s", code, string(body))
	}

	// P0-5: Mustache bomb termination within output budget + chain/foreach caps.
	items := make([]any, 50)
	for i := range items {
		items[i] = map[string]any{"v": strings.Repeat("X", 500)}
	}
	bombTmpl := strings.Repeat("{{#items}}{{#items}}{{v}}{{/items}}{{/items}}", 2)
	rendered := renderMustacheStringR69(bombTmpl, map[string]any{"items": items})
	if len(rendered) > maxWatcherMustacheOutBytesR70 {
		t.Fatalf("mustache output exceeded cap %d: got %d", maxWatcherMustacheOutBytesR70, len(rendered))
	}

	tooMany := make([]any, maxWatcherForeachIterationsR70+1)
	for i := range tooMany {
		tooMany[i] = map[string]any{"k": i}
	}
	tooManyJSON, _ := json.Marshal(tooMany)
	st, parsed, raw := doR70HTTP(t, h, http.MethodPost, "/_watcher/watch/_execute", `{
		"watch": {
			"trigger": {"schedule": {"interval": "1h"}},
			"input": {"simple": {}},
			"condition": {"always": {}},
			"actions": {"a": {"foreach": "ctx.payload.arr", "logging": {"text": "hi"}}}
		},
		"alternative_input": {"arr": `+string(tooManyJSON)+`}
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("_execute foreach watch failed (%d): %s", st, raw)
	}
	actRes := parsed["watch_record"].(map[string]any)["result"].(map[string]any)["actions"].([]any)[0].(map[string]any)
	if actRes["status"] != "failure" {
		t.Fatalf("expected foreach >%d iterations to fail cleanly, got %+v", maxWatcherForeachIterationsR70, actRes)
	}
}

func TestRound70Security_P0_6_P1_1_P1_4_P1_5_P1_6_And_P2s(t *testing.T) {
	t.Parallel()
	s, h, adminHdr := setupR70AdminAndIndices(t)

	// P0-6: Inference oversized dimensions rejected (400), no OOM.
	st, _, raw := doR70HTTP(t, h, http.MethodPut, "/_inference/text_embedding/oom_inf", `{"service":"test_service","service_settings":{"dimensions":1000000000}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on huge dimensions, got %d: %s", st, raw)
	}
	clamped := computeEndpointTextEmbeddingR69(map[string]any{"service": "openai", "service_settings": map[string]any{"dimensions": 9999999}}, "hello")
	if len(clamped) != maxInferenceEmbeddingDimensionsR70 {
		t.Fatalf("expected defensive clamp to %d, got %d", maxInferenceEmbeddingDimensionsR70, len(clamped))
	}

	// P1-4: Chunk overlap DoS bounded.
	bigText := strings.TrimSpace(strings.Repeat("word ", 5000))
	chunks := chunkSemanticTextR69(bigText, map[string]any{"max_chunk_size": 10, "chunk_overlap": 9}, nil)
	if len(chunks) > maxSemanticTextChunksR70 {
		t.Fatalf("chunkSemanticTextR69 exceeded chunk cap %d: got %d", maxSemanticTextChunksR70, len(chunks))
	}

	// P1-1: Privilege endpoint body > 1 MiB rejected safely without deadlock while non-admin checks privilege RBAC.
	oversizedPriv := `{"` + strings.Repeat("a", (1<<20)+16) + `":{"actions":["read"]}}`
	_, _, _ = doR70HTTP(t, h, http.MethodPut, "/_security/role/priv_mgr", `{"applications":[{"application":"app1","privileges":["manage"],"resources":["*"]}]}`, adminHdr)
	_, _, _ = doR70HTTP(t, h, http.MethodPut, "/_security/user/privuser", `{"password":"UserPass1!","roles":["priv_mgr"]}`, adminHdr)
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/privilege", oversizedPriv, r68BasicHdr("privuser", "UserPass1!"))
	if st != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized privilege body, got %d: %s", st, raw)
	}

	// P1-5: LockIndexDDL mutual exclusion while DeleteIndexDDLLock runs concurrently under -race.
	var active int64
	var overlapFound atomic.Bool
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				unlock := s.LockIndexDDL("race_ddl_idx")
				if atomic.AddInt64(&active, 1) != 1 {
					overlapFound.Store(true)
				}
				if i%5 == 0 {
					s.DeleteIndexDDLLock("race_ddl_idx")
				}
				atomic.AddInt64(&active, -1)
				unlock()
			}
		}()
	}
	wg.Wait()
	if overlapFound.Load() {
		t.Fatal("LockIndexDDL allowed concurrent critical sections during DeleteIndexDDLLock")
	}

	// P1-6: Ingest pipeline reroute via _index to unauthorized index returns 403.
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/allowed_in", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create allowed_in failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/restricted_out", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create restricted_out failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_ingest/pipeline/reroute_evil", `{"processors":[{"set":{"field":"_index","value":"restricted_out"}}]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put reroute pipeline failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/role/only_allowed_in", `{"indices":[{"names":["allowed_in"],"privileges":["write","create_index","read"]}]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put role failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/user/pipeuser", `{"password":"UserPass1!","roles":["only_allowed_in"]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put pipeuser failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/allowed_in/_doc/p1?pipeline=reroute_evil", `{"k":"v"}`, r68BasicHdr("pipeuser", "UserPass1!"))
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on ingest reroute to unauthorized index, got %d: %s", st, raw)
	}

	// P2: preprocessSemanticQueriesR69 must not leak unauthorized wildcard target schema (returns 200 with 0 shards/hits, never 400 keyword oracle error; explicit unauthorized target returns 403).
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/restricted_kw", `{"mappings":{"properties":{"body":{"type":"keyword"}}}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create restricted_kw failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/restricted_*/_search", `{"query":{"semantic":{"field":"body","query":"hi"}}}`, r68BasicHdr("pipeuser", "UserPass1!"))
	if st != http.StatusOK || strings.Contains(raw, "does not support semantic queries") {
		t.Fatalf("expected 200 with no schema oracle leak on wildcard semantic probe, got %d: %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPost, "/restricted_kw/_search", `{"query":{"semantic":{"field":"body","query":"hi"}}}`, r68BasicHdr("pipeuser", "UserPass1!"))
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on explicit unauthorized semantic search, got %d: %s", st, raw)
	}

	// P2: script_fields cannot read FLS-denied field!
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/fls_script_idx", `{"mappings":{"properties":{"pub":{"type":"keyword"},"priv":{"type":"keyword"}}}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create fls_script_idx failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/fls_script_idx/_doc/1?refresh=true", `{"pub":"visible","priv":"hidden_secret"}`, adminHdr)
	if st != http.StatusCreated {
		t.Fatalf("index fls doc failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/role/fls_script_reader", `{
		"indices": [{"names": ["fls_script_idx"], "privileges": ["read"], "field_security": {"grant": ["pub", "leak_src"], "except": ["priv"]}}]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put fls_script_reader role failed (%d): %s", st, raw)
	}
	st, _, raw = doR70HTTP(t, h, http.MethodPut, "/_security/user/flsscriptuser", `{"password":"UserPass1!","roles":["fls_script_reader"]}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put flsscriptuser failed (%d): %s", st, raw)
	}
	st, parsed, raw := doR70HTTP(t, h, http.MethodPost, "/fls_script_idx/_search", `{
		"query": {"match_all": {}},
		"script_fields": {
			"leak_src": {"script": {"source": "params._source.containsKey('priv') ? params._source.priv : 'SAFE'"}}
		}
	}`, r68BasicHdr("flsscriptuser", "UserPass1!"))
	if st != http.StatusOK {
		t.Fatalf("script_fields search failed (%d): %s", st, raw)
	}
	sfHit := parsed["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)
	sfVal := sfHit["fields"].(map[string]any)["leak_src"].([]any)[0]
	if sfVal != "SAFE" {
		t.Fatalf("script_fields bypassed FLS and read denied field: got %v (%s)", sfVal, raw)
	}

	// P2: lockSemanticTextModelSettingsR69 does not resurrect a deleted index.
	resSc, lockErr := s.lockSemanticTextModelSettingsR69(
		context.Background(),
		"deleted_sem_idx",
		s.indices["allowed_in"],
		map[string]map[string]any{"body": {"task_type": "text_embedding"}},
		[]semanticTextFieldSpecR69{{dotPath: "body"}},
	)
	if lockErr != nil {
		t.Fatalf("unexpected error for deleted index lock: %v", lockErr)
	}
	s.mu.RLock()
	_, resurrected := s.indices["deleted_sem_idx"]
	s.mu.RUnlock()
	if resurrected || resSc == nil {
		t.Fatalf("lockSemanticTextModelSettingsR69 resurrected deleted index! resurrected=%v", resurrected)
	}

	// P2: StreamLoadCoalescer FlushAll ctx cancellation keeps inflight valid under -race.
	c := newStreamLoadCoalescer(func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
		return nil
	})
	c.Configure(100*time.Millisecond, 1024)
	expiredCtx, cancel := context.WithCancel(context.Background())
	cancel()
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		_ = c.Submit(context.Background(), "t_r70", []byte(`{"k":"v"}`), false)
	}()
	waitUntilR69(t, time.Second, "coalescer FlushAll", func() bool {
		_ = c.FlushAll(expiredCtx)
		select {
		case <-waitDone:
			return true
		default:
			return false
		}
	})
}

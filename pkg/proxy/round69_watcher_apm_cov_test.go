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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound69CovWatcher_SettingsValidationThrottleAndSecrets(t *testing.T) {
	t.Parallel()
	// 1. buildNestedSettingsMapR69 & applyWatcherSettingsUpdateR69
	flat := map[string]any{
		"a.b.c":       123,
		"a.b":         "overwrite_non_map",
		"a.b.d":       "after_non_map",
		"nil_ignored": nil,
		"top":         true,
	}
	nested := buildNestedSettingsMapR69(flat)
	if nested["top"] != "true" {
		t.Fatalf("expected top=true, got %v", nested)
	}
	if _, hasNil := nested["nil_ignored"]; hasNil {
		t.Fatalf("expected nil_ignored skipped")
	}

	target := map[string]any{"remove.me": "old", "keep": "1"}
	applyWatcherSettingsUpdateR69(target, "", map[string]any{
		"persistent": map[string]any{
			"xpack.watcher": map[string]any{"enabled": true},
			"remove":        map[string]any{"me": nil},
		},
		"settings": map[string]any{
			"nested": map[string]any{"k": 42},
		},
		"transient": map[string]any{
			"tkey": "tval",
		},
	})
	if _, ok := target["remove.me"]; ok {
		t.Fatalf("expected remove.me deleted, got %v", target)
	}
	if target["xpack.watcher.enabled"] != "true" || target["nested.k"] != "42" || target["tkey"] != "tval" {
		t.Fatalf("unexpected settings target: %v", target)
	}

	// 2. validateWatcherPutBodyR69
	if msg, typ := validateWatcherPutBodyR69(map[string]any{
		"actions": map[string]any{
			"no_email": map[string]any{"logging": map[string]any{"text": "hi"}},
			"empty_att": map[string]any{
				"email": map[string]any{
					"attachments": map[string]any{
						"a1": map[string]any{"http": map[string]any{}},
						"a2": map[string]any{"http": map[string]any{"request": map[string]any{"method": "GET"}}},
					},
				},
			},
		},
	}); msg != "" || typ != "" {
		t.Fatalf("expected valid body, got %s %s", typ, msg)
	}
	if msg, typ := validateWatcherPutBodyR69(map[string]any{
		"actions": map[string]any{
			"e1": map[string]any{
				"email": map[string]any{
					"attachments": map[string]any{
						"a1": map[string]any{"http": map[string]any{"request": map[string]any{"url": "   "}}},
					},
				},
			},
		},
	}); typ != "illegal_argument_exception" || !strings.Contains(msg, "empty") {
		t.Fatalf("expected empty URL error, got %s %s", typ, msg)
	}
	if msg, typ := validateWatcherPutBodyR69(map[string]any{
		"actions": map[string]any{
			"e1": map[string]any{
				"email": map[string]any{
					"attachments": map[string]any{
						"a1": map[string]any{"http": map[string]any{"request": map[string]any{"url": "relative/only"}}},
					},
				},
			},
		},
	}); typ != "illegal_argument_exception" || !strings.Contains(msg, "Malformed URL") {
		t.Fatalf("expected malformed URL error, got %s %s", typ, msg)
	}

	// 3. normalizeWatcherThrottlePeriodsR69
	normBody := map[string]any{
		"throttle_period": "2m",
		"actions": map[string]any{
			"bad_act": nil,
			"a1":      map[string]any{"throttle_period": "30s"},
			"a2":      map[string]any{"throttle_period": "10s", "throttle_period_in_millis": int64(5000)},
		},
	}
	normalizeWatcherThrottlePeriodsR69(normBody)
	if normBody["throttle_period_in_millis"] != int64(120000) {
		t.Fatalf("expected 120000ms, got %v", normBody["throttle_period_in_millis"])
	}
	acts := normBody["actions"].(map[string]any)
	if acts["a1"].(map[string]any)["throttle_period_in_millis"] != int64(30000) {
		t.Fatalf("expected 30000ms, got %v", acts["a1"])
	}
	if acts["a2"].(map[string]any)["throttle_period_in_millis"] != int64(5000) {
		t.Fatalf("expected preserved 5000ms, got %v", acts["a2"])
	}

	// 4. watchContainsIndicesOptionsR69
	if watchContainsIndicesOptionsR69(map[string]any{"a": []any{map[string]any{"b": 1}}}) {
		t.Fatalf("expected false when indices_options absent")
	}
	if !watchContainsIndicesOptionsR69(map[string]any{
		"input": map[string]any{
			"chain": map[string]any{
				"inputs": []any{
					map[string]any{"s": map[string]any{"search": map[string]any{"request": map[string]any{"indices_options": map[string]any{}}}}},
				},
			},
		},
	}) {
		t.Fatalf("expected true when indices_options nested in slice/map")
	}

	// 5. Secrets: watchContainsRedactedSecretR69, redactWatcherSecretsR69, restoreWatcherRedactedSecretsR69
	secretDoc := map[string]any{
		"input": map[string]any{
			"chain": map[string]any{
				"inputs": []any{
					map[string]any{
						"h": map[string]any{
							"http": map[string]any{
								"request": map[string]any{
									"auth":    map[string]any{"basic": map[string]any{"username": "u1", "password": "secret-pw"}},
									"headers": map[string]any{"Authorization": "Bearer secret-tok", "X-Other": "ok"},
								},
							},
						},
					},
				},
			},
		},
	}
	if watchContainsRedactedSecretR69(secretDoc) {
		t.Fatalf("did not expect redacted secret before redaction")
	}
	origDoc := deepCloneDocMap(secretDoc)
	redactWatcherSecretsR69(secretDoc)
	if !watchContainsRedactedSecretR69(secretDoc) {
		t.Fatalf("expected watchContainsRedactedSecretR69=true after redaction")
	}
	// Check headers-only redacted detection inside slice
	hdrOnly := []any{map[string]any{"headers": map[string]any{"authorization": watcherRedactedSecretR69}}}
	if !watchContainsRedactedSecretR69(hdrOnly) {
		t.Fatalf("expected redacted authorization header inside slice detected")
	}

	// Restore with different header casing
	restoreDst := deepCloneDocMap(secretDoc)
	restoreDst["input"].(map[string]any)["chain"].(map[string]any)["inputs"].([]any)[0].(map[string]any)["h"].(map[string]any)["http"].(map[string]any)["request"].(map[string]any)["headers"] = map[string]any{
		"authorization": watcherRedactedSecretR69,
	}
	// Non-map guard
	restoreWatcherRedactedSecretsR69("not-a-map", origDoc)
	// Slice elements aren't walked directly by restoreWatcherRedactedSecretsR69 unless in map, test direct map restore:
	dstReq := map[string]any{
		"auth":    map[string]any{"basic": map[string]any{"username": "u1", "password": watcherRedactedSecretR69}},
		"headers": map[string]any{"authorization": watcherRedactedSecretR69},
		"nested":  map[string]any{"headers": map[string]any{"Authorization": watcherRedactedSecretR69}},
	}
	prevReq := map[string]any{
		"auth":    map[string]any{"basic": map[string]any{"username": "u1", "password": "secret-pw"}},
		"headers": map[string]any{"Authorization": "Bearer secret-tok"},
		"nested":  map[string]any{"headers": map[string]any{"authorization": "Bearer nested-tok"}},
	}
	restoreWatcherRedactedSecretsR69(dstReq, prevReq)
	if dstReq["auth"].(map[string]any)["basic"].(map[string]any)["password"] != "secret-pw" {
		t.Fatalf("expected password restored, got %v", dstReq)
	}
	if dstReq["headers"].(map[string]any)["authorization"] != "Bearer secret-tok" {
		t.Fatalf("expected authorization header restored, got %v", dstReq["headers"])
	}
	if dstReq["nested"].(map[string]any)["headers"].(map[string]any)["Authorization"] != "Bearer nested-tok" {
		t.Fatalf("expected nested Authorization header restored, got %v", dstReq["nested"])
	}
}

func TestRound69CovWatcher_ScriptValidationAndTimeHelpers(t *testing.T) {
	t.Parallel()
	srv, _ := newRound61AdminTestServer(t, "8.15.5")

	// collectWatcherInlineScriptsR69 + validateWatcherScriptsAtPutR69
	validBody := map[string]any{
		"condition": map[string]any{"script": "return true;"},
		"transform": map[string]any{"script": map[string]any{"lang": "mustache", "source": "{{ctx.id}}"}},
		"input": map[string]any{
			"chain": map[string]any{
				"inputs": []any{
					map[string]any{
						"first": map[string]any{
							"transform": map[string]any{
								"script": map[string]any{"inline": "return ['ok': 1];"},
							},
						},
					},
				},
			},
		},
		"actions": map[string]any{
			"a1": map[string]any{
				"condition": map[string]any{"script": map[string]any{"source": ""}},
				"transform": map[string]any{"script": map[string]any{"lang": "painless", "source": "return ctx.payload;"}},
			},
		},
	}
	scripts := collectWatcherInlineScriptsR69(validBody)
	if len(scripts) != 5 {
		t.Fatalf("expected 5 scripts collected, got %d", len(scripts))
	}
	recOK := httptest.NewRecorder()
	if !srv.validateWatcherScriptsAtPutR69(recOK, validBody) {
		t.Fatalf("expected valid scripts to pass, got %s", recOK.Body.String())
	}

	// Syntax compile error
	recBadSyntax := httptest.NewRecorder()
	if srv.validateWatcherScriptsAtPutR69(recBadSyntax, map[string]any{
		"condition": map[string]any{"script": map[string]any{"source": "return (;"}},
	}) {
		t.Fatalf("expected syntax compile error")
	}
	if recBadSyntax.Code != http.StatusBadRequest || !strings.Contains(recBadSyntax.Body.String(), "script_exception") {
		t.Fatalf("expected 400 script_exception, got %d %s", recBadSyntax.Code, recBadSyntax.Body.String())
	}

	// Undefined uppercase symbol (`FOO == 1`)
	recUndef := httptest.NewRecorder()
	if srv.validateWatcherScriptsAtPutR69(recUndef, map[string]any{
		"condition": map[string]any{"script": map[string]any{"source": "FOO == 1"}},
	}) {
		t.Fatalf("expected undefined symbol compile error")
	}
	if recUndef.Code != http.StatusBadRequest || !strings.Contains(recUndef.Body.String(), "Variable [FOO] is not defined.") {
		t.Fatalf("expected Variable [FOO] is not defined error, got %d %s", recUndef.Code, recUndef.Body.String())
	}

	// parseWatcherISOTimeR69, formatWatcherEventISO, formatWatcherCtxISO
	if _, ok := parseWatcherISOTimeR69("   "); ok {
		t.Fatalf("expected empty string to fail time parse")
	}
	if _, ok := parseWatcherISOTimeR69("not-a-time"); ok {
		t.Fatalf("expected invalid string to fail time parse")
	}
	for _, raw := range []string{
		"2026-01-02T03:04:05.123456Z",
		"2026-01-02T03:04:05Z",
		"2026-01-02T03:04:05.000Z",
		"2026-01-02T03:04:05",
		"2026-01-02T03:04",
	} {
		parsed, ok := parseWatcherISOTimeR69(raw)
		if !ok {
			t.Fatalf("expected %q to parse", raw)
		}
		_ = formatWatcherEventISO(parsed)
		_ = formatWatcherCtxISO(parsed)
	}
	if got := formatWatcherCtxISO(time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)); got != "2026-01-02T03:04Z" {
		t.Fatalf("expected 2026-01-02T03:04Z, got %s", got)
	}
	if got := formatWatcherCtxISO(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); got != "2026-01-02T03:04:05.000Z" {
		t.Fatalf("expected 2026-01-02T03:04:05.000Z, got %s", got)
	}
}

func TestRound69CovWatcher_MustacheRendering(t *testing.T) {
	t.Parallel()
	// Direct helper checks
	if _, ok := resolveMustachePathR69(nil, "."); ok {
		t.Fatalf("expected nil scope to return false")
	}
	if v, ok := resolveMustachePathR69(map[string]any{".": "dotval"}, "."); !ok || v != "dotval" {
		t.Fatalf("expected dotval, got %v %v", v, ok)
	}
	if v, ok := resolveMustachePathR69([]any{"x", "y"}, "1"); !ok || v != "y" {
		t.Fatalf("expected y, got %v %v", v, ok)
	}
	if _, ok := resolveMustachePathR69([]any{"x"}, "bad"); ok {
		t.Fatalf("expected non-int index to fail")
	}
	if _, ok := resolveMustachePathR69([]any{"x"}, "5"); ok {
		t.Fatalf("expected out-of-bounds index to fail")
	}
	if v, ok := resolveMustachePathR69([]map[string]any{{"k": "v"}}, "0.k"); !ok || v != "v" {
		t.Fatalf("expected v from []map[string]any, got %v %v", v, ok)
	}
	if _, ok := resolveMustachePathR69([]map[string]any{{"k": "v"}}, "9"); ok {
		t.Fatalf("expected out-of-bounds []map[string]any to fail")
	}
	if _, ok := resolveMustachePathR69(42, "foo"); ok {
		t.Fatalf("expected scalar traversal to fail")
	}
	if _, ok := resolveMustachePathR69(map[string]any{"a": 1}, "a..b"); ok {
		t.Fatalf("expected missing b to fail")
	}

	// isMustacheTruthy (unified from isMustacheTruthyR69)
	for _, falsy := range []any{nil, false, "", []any{}, map[string]any{}} {
		if isMustacheTruthy(falsy) {
			t.Fatalf("expected %#v to be falsy", falsy)
		}
	}
	for _, truthy := range []any{true, "hi", []any{1}, map[string]any{"k": 1}, 123} {
		if !isMustacheTruthy(truthy) {
			t.Fatalf("expected %#v to be truthy", truthy)
		}
	}

	// formatMustacheScalarR69
	if formatMustacheScalarR69(nil) != "" {
		t.Fatalf("expected empty for nil")
	}
	if formatMustacheScalarR69(map[string]any{"a": 1}) != `{"a":1}` {
		t.Fatalf("expected JSON for map")
	}
	if formatMustacheScalarR69([]any{1, 2}) != `[1,2]` {
		t.Fatalf("expected JSON for slice")
	}
	if formatMustacheScalarR69(99) != "99" {
		t.Fatalf("expected 99")
	}

	// renderMustacheStringR69 & replaceMustacheSectionsR69 & renderMustacheAnyR69
	scope := map[string]any{
		"name":   "a b/c",
		"empty":  "",
		"flag":   true,
		"nested": map[string]any{"inner": "val"},
		"items": []any{
			map[string]any{"id": "1"},
			map[string]any{"id": "2"},
		},
		"scalars": []any{"s1", "s2"},
		"same":    map[string]any{"same": "deep"},
	}
	tmpl := `{{#flag}}ok{{/flag}}{{^empty}}noempty{{/empty}}{{^flag}}hidden{{/flag}}{{#empty}}never{{/empty}}` +
		`{{#nested}}{{inner}}{{/nested}}` +
		`{{#items}}[{{id}}]{{/items}}{{#scalars}}({{.}}/{{_value}}){{/scalars}}` +
		`{{#same}}{{#same}}{{same}}{{/same}}{{/same}}` +
		`{{#url}}{{name}}{{/url}}|{{#toJson}}nested{{/toJson}}|{{#toJson}}missing{{/toJson}}|` +
		`{{{name}}}|{{{missing}}}|{{missing}}|{{#unclosed}}raw`
	rendered := renderMustacheStringR69(tmpl, nil, scope)
	if !strings.Contains(rendered, "oknoemptyval[1][2](s1/s1)(s2/s2)deep") {
		t.Fatalf("unexpected mustache render: %s", rendered)
	}
	if !strings.Contains(rendered, `a%20b%2Fc|{"inner":"val"}|null|a b/c|||{{#unclosed}}raw`) {
		t.Fatalf("unexpected mustache tag render: %s", rendered)
	}

	anyOut := renderMustacheAnyR69(map[string]any{
		"s": "{{nested.inner}}",
		"a": []any{"{{flag}}", 7},
		"n": 10,
	}, scope).(map[string]any)
	if anyOut["s"] != "val" || anyOut["a"].([]any)[0] != "true" || anyOut["n"] != 10 {
		t.Fatalf("unexpected renderMustacheAnyR69: %v", anyOut)
	}
}

func TestRound69CovWatcher_HTTPTransformScriptAndConditions(t *testing.T) {
	t.Parallel()
	srv, h := newRound61AdminTestServer(t, "8.15.5")

	// Prepare index and stored script
	code, _, _, raw := doRound61AdminReq(t, h, http.MethodPut, "/w_cov_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"},"count":{"type":"long"}}}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", code, raw)
	}
	code, _, _, raw = doRound61AdminReq(t, h, http.MethodPut, "/w_cov_idx/_doc/1?refresh=true", `{"msg":"hello","count":10}`, nil)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", code, raw)
	}
	// Stored painless script & mustache search template
	srv.mu.Lock()
	if srv.scripts == nil {
		srv.scripts = make(map[string]map[string]any)
	}
	srv.scripts["w_stored_painless"] = map[string]any{
		"lang":   "painless",
		"source": "return params.base + params.extra;",
		"params": map[string]any{"base": 10, "extra": 1},
	}
	srv.scripts["w_stored_tpl"] = map[string]any{
		"lang":   "mustache",
		"source": `{"query":{"term":{"msg":"{{termVal}}"}}}`,
	}
	srv.mu.Unlock()

	parentReq := httptest.NewRequest(http.MethodPost, "/_watcher/watch/w1/_execute", nil)
	parentReq.Header.Set("Authorization", "Bearer parent-auth")
	ctx := map[string]any{
		"watch_id": "w_cov",
		"payload": map[string]any{
			"val":   5,
			"word":  "beta",
			"items": []any{map[string]any{"n": 2}, map[string]any{"n": 8}},
		},
	}

	// 1. executeWatcherHTTPR69 branches
	if p, _, err := srv.executeWatcherHTTPR69(parentReq, map[string]any{}, ctx); err != nil || len(p) != 0 {
		t.Fatalf("expected empty request to return empty maps, got %v %v", p, err)
	}
	if _, _, err := srv.executeWatcherHTTPR69(parentReq, map[string]any{
		"request": map[string]any{"url": "://bad-url"},
	}, ctx); err == nil {
		t.Fatalf("expected invalid URL error")
	}

	// URL with query + params + auth.basic + headers + body variants + extract
	payload, redReq, err := srv.executeWatcherHTTPR69(parentReq, map[string]any{
		"request": map[string]any{
			"method": "POST",
			"url":    "http://example.local:9200/w_cov_idx/_search?typed_keys=true",
			"params": map[string]any{"size": "1"},
			"headers": map[string]any{
				"X-Test": "1",
			},
			"auth": map[string]any{
				"basic": map[string]any{"username": "u", "password": "secret"},
			},
			"body": map[string]any{
				"source": `{"query":{"match_all":{}}}`,
			},
		},
		"extract": []any{"hits", "timed_out"},
	}, ctx)
	if err != nil {
		t.Fatalf("executeWatcherHTTPR69 failed: %v", err)
	}
	if payload["_status_code"] != http.StatusOK || payload["hits"] == nil {
		t.Fatalf("expected extracted hits and status 200, got %v", payload)
	}
	if redReq["auth"].(map[string]any)["basic"].(map[string]any)["password"] != watcherRedactedSecretR69 {
		t.Fatalf("expected redacted password in redReq, got %v", redReq)
	}

	// Path without leading slash + inline non-string body + slice body + plain map body
	for _, bodySpec := range []any{
		`{"query":{"match_all":{}}}`,
		map[string]any{"inline": map[string]any{"query": map[string]any{"match_all": map[string]any{}}}},
		map[string]any{"query": map[string]any{"match_all": map[string]any{}}},
		[]any{"raw"},
	} {
		p2, _, err2 := srv.executeWatcherHTTPR69(parentReq, map[string]any{
			"request": map[string]any{
				"path":   "w_cov_idx/_search",
				"params": map[string]any{"size": "1"},
				"body":   bodySpec,
			},
		}, ctx)
		if err2 != nil || p2["_status_code"] == nil {
			t.Fatalf("executeWatcherHTTPR69 body %T failed: %v", bodySpec, err2)
		}
	}

	// 2. resolveWatcherSearchTemplateR69 & executeWatcherSearchReqR69
	if _, _, err := srv.executeWatcherSearchReqR69(parentReq, map[string]any{
		"template": map[string]any{"id": "missing_tpl"},
	}, ctx); err == nil {
		t.Fatalf("expected missing template error")
	}
	if _, _, err := srv.executeWatcherSearchReqR69(parentReq, map[string]any{
		"template": map[string]any{"source": "{bad json"},
	}, ctx); err == nil {
		t.Fatalf("expected bad JSON template error")
	}
	sPay, sReq, err := srv.executeWatcherSearchReqR69(parentReq, map[string]any{
		"indices":                []any{"w_cov_idx"},
		"rest_total_hits_as_int": true,
		"search_type":            "query_then_fetch",
		"template": map[string]any{
			"id":     "w_stored_tpl",
			"params": map[string]any{"termVal": "hello"},
		},
	}, ctx)
	if err != nil || sPay["hits"] == nil || sReq["template"].(map[string]any)["lang"] != "mustache" {
		t.Fatalf("stored search template failed: err=%v pay=%v req=%v", err, sPay, sReq)
	}
	// Body as JSON string + string index + error 4xx response
	if _, _, err := srv.executeWatcherSearchReqR69(parentReq, map[string]any{
		"indices": "w_cov_idx",
		"body":    `{"query":{"unknown_clause_r69":{}}}`,
	}, ctx); err == nil {
		t.Fatalf("expected 400 search error")
	}
	// Empty reqMap + body map + inline template
	if _, _, err := srv.executeWatcherSearchReqR69(parentReq, map[string]any{}, ctx); err != nil {
		t.Fatalf("empty reqMap search failed: %v", err)
	}
	if _, _, err := srv.executeWatcherSearchReqR69(parentReq, map[string]any{
		"body": map[string]any{"query": map[string]any{"match_all": map[string]any{}}},
	}, ctx); err != nil {
		t.Fatalf("body map search failed: %v", err)
	}
	if _, _, err := srv.executeWatcherSearchReqR69(parentReq, map[string]any{
		"template": map[string]any{"inline": map[string]any{"query": map[string]any{"match_all": map[string]any{}}}},
	}, ctx); err != nil {
		t.Fatalf("inline map template search failed: %v", err)
	}

	// 3. evalWatcherScriptR69
	if res, err := srv.evalWatcherScriptR69("return 7;", ctx); err != nil || res != int64(7) && res != 7 {
		t.Fatalf("string script failed: res=%v err=%v", res, err)
	}
	if res, err := srv.evalWatcherScriptR69(map[string]any{"inline": "return params.v;", "params": map[string]any{"v": 8}}, ctx); err != nil || res == nil {
		t.Fatalf("inline script failed: res=%v err=%v", res, err)
	}
	if res, err := srv.evalWatcherScriptR69(map[string]any{
		"id":     "w_stored_painless",
		"params": map[string]any{"extra": 5},
	}, ctx); err != nil || res != int64(15) {
		t.Fatalf("stored script failed: res=%v err=%v", res, err)
	}
	if _, err := srv.evalWatcherScriptR69(map[string]any{"id": "missing_script"}, ctx); err == nil {
		t.Fatalf("expected missing stored script error")
	}
	if _, err := srv.evalWatcherScriptR69(map[string]any{"source": "def m = [:]; m.self = m; return m;"}, ctx); err == nil {
		t.Fatalf("expected cycle error from evalWatcherScriptR69")
	}

	// 4. compareWatcherOpR69 & evalWatcherConditionSpecR69
	if !compareWatcherOpR69(nil, "eq", nil) || compareWatcherOpR69(nil, "not_eq", nil) || compareWatcherOpR69(nil, "gt", 1) {
		t.Fatalf("unexpected nil compareWatcherOpR69 result")
	}
	for _, op := range []string{"eq", "not_eq", "gt", "gte", "lt", "lte"} {
		_ = compareWatcherOpR69(5, op, 5)
		_ = compareWatcherOpR69("b", op, "a")
	}
	if compareWatcherOpR69("a", "unknown_op", "b") {
		t.Fatalf("expected unknown_op to return false")
	}
	// evalWatcherConditionSpecR69
	if ct, met, _ := evalWatcherConditionSpecR69(srv, nil, ctx); ct != "always" || !met {
		t.Fatalf("expected empty cond always=true")
	}
	if ct, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{"always": map[string]any{}}, ctx); ct != "always" || !met {
		t.Fatalf("expected explicit always=true")
	}
	if ct, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{"never": map[string]any{}}, ctx); ct != "never" || met {
		t.Fatalf("expected never=false")
	}
	if ct, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{"unknown_cond": map[string]any{}}, ctx); ct != "always" || !met {
		t.Fatalf("expected fallback always=true")
	}
	if _, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{
		"compare": map[string]any{"ctx.payload.val": map[string]any{"gte": 5, "lt": 10}},
	}, ctx); !met {
		t.Fatalf("expected compare to pass")
	}
	if _, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{
		"compare": map[string]any{"ctx.payload.val": map[string]any{"gt": 99}},
	}, ctx); met {
		t.Fatalf("expected compare to fail")
	}
	if _, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{
		"array_compare": map[string]any{
			"ctx.payload.missing_arr": map[string]any{"path": "n", "gt": map[string]any{"value": 1}},
		},
	}, ctx); met {
		t.Fatalf("expected non-slice array_compare to fail")
	}
	if _, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{
		"array_compare": map[string]any{
			"ctx.payload.items": map[string]any{
				"path":    "n",
				"ignored": "not-a-map",
				"gte":     map[string]any{"value": 2, "quantifier": "all"},
				"gt":      map[string]any{"value": 5, "quantifier": "some"},
			},
		},
	}, ctx); !met {
		t.Fatalf("expected array_compare all/some to pass")
	}
	if _, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{
		"array_compare": map[string]any{
			"ctx.payload.items": map[string]any{"path": "n", "gt": map[string]any{"value": 5, "quantifier": "all"}},
		},
	}, ctx); met {
		t.Fatalf("expected array_compare all to fail")
	}
	if _, met, _ := evalWatcherConditionSpecR69(srv, map[string]any{
		"array_compare": map[string]any{
			"ctx.payload.items": map[string]any{"path": "n", "gt": map[string]any{"value": 99}},
		},
	}, ctx); met {
		t.Fatalf("expected array_compare some to fail")
	}
	if _, met, err := evalWatcherConditionSpecR69(srv, map[string]any{"script": "return ctx.payload.val > 1;"}, ctx); err != nil || !met {
		t.Fatalf("expected script condition true, got %v %v", met, err)
	}
	if _, _, err := evalWatcherConditionSpecR69(srv, map[string]any{"script": "throw new IllegalArgumentException('boom');"}, ctx); err == nil {
		t.Fatalf("expected script condition error")
	}

	// 5. executeWatcherInputR69
	if _, res, _ := srv.executeWatcherInputR69(parentReq, nil, nil, ctx); res["type"] != "none" {
		t.Fatalf("expected none input, got %v", res)
	}
	if _, res, _ := srv.executeWatcherInputR69(parentReq, map[string]any{"none": map[string]any{}}, nil, ctx); res["type"] != "none" {
		t.Fatalf("expected explicit none input, got %v", res)
	}
	if _, res, _ := srv.executeWatcherInputR69(parentReq, map[string]any{"unknown": map[string]any{}}, nil, ctx); res["type"] != "simple" {
		t.Fatalf("expected fallback simple input, got %v", res)
	}
	if _, res, err := srv.executeWatcherInputR69(parentReq, map[string]any{
		"search": map[string]any{"request": map[string]any{"indices": []any{"w_cov_idx"}, "body": map[string]any{"query": map[string]any{"match_all": map[string]any{}}}}},
	}, nil, ctx); err != nil || res["status"] != "success" {
		t.Fatalf("expected search input success, got %v %v", res, err)
	}
	if _, res, err := srv.executeWatcherInputR69(parentReq, map[string]any{
		"search": map[string]any{"request": map[string]any{"template": map[string]any{"id": "missing"}}},
	}, nil, ctx); err == nil || res["status"] != "failure" {
		t.Fatalf("expected search input failure, got %v %v", res, err)
	}
	if _, res, err := srv.executeWatcherInputR69(parentReq, map[string]any{
		"http": map[string]any{"request": map[string]any{"path": "/_cluster/health"}},
	}, nil, ctx); err != nil || res["status"] != "success" {
		t.Fatalf("expected http input success, got %v %v", res, err)
	}
	if _, res, err := srv.executeWatcherInputR69(parentReq, map[string]any{
		"http": map[string]any{"request": map[string]any{"url": "://bad"}},
	}, nil, ctx); err == nil || res["status"] != "failure" {
		t.Fatalf("expected http input failure, got %v %v", res, err)
	}
	if pay, res, err := srv.executeWatcherInputR69(parentReq, map[string]any{
		"chain": map[string]any{
			"inputs": []any{
				"skip_non_map",
				map[string]any{"a": map[string]any{"simple": map[string]any{"n": 3}}},
				map[string]any{"b": map[string]any{"transform": map[string]any{"script": "return ['doubled': ctx.payload.a.n * 2];"}}},
			},
		},
	}, nil, ctx); err != nil || res["status"] != "success" || pay["b"] == nil {
		t.Fatalf("expected chain input success, got err=%v res=%v pay=%v", err, res, pay)
	}
	if _, res, err := srv.executeWatcherInputR69(parentReq, map[string]any{
		"chain": map[string]any{
			"inputs": []any{
				map[string]any{"b": map[string]any{"transform": map[string]any{"script": "throw new IllegalArgumentException('boom');"}}},
			},
		},
	}, nil, ctx); err == nil || res["status"] != "failure" {
		t.Fatalf("expected chain transform failure, got err=%v res=%v", err, res)
	}
	if _, res, err := srv.executeWatcherInputR69(parentReq, map[string]any{
		"chain": map[string]any{
			"inputs": []any{
				map[string]any{"b": map[string]any{"http": map[string]any{"request": map[string]any{"url": "://bad"}}}},
			},
		},
	}, nil, ctx); err == nil || res["status"] != "failure" {
		t.Fatalf("expected chain sub-input failure, got err=%v res=%v", err, res)
	}

	// 6. executeWatcherTransformR69
	if _, res, err := srv.executeWatcherTransformR69(parentReq, map[string]any{
		"search": map[string]any{"request": map[string]any{"indices": "w_cov_idx"}},
	}, ctx); err != nil || res["status"] != "success" {
		t.Fatalf("expected search transform success, got %v %v", res, err)
	}
	if _, res, err := srv.executeWatcherTransformR69(parentReq, map[string]any{
		"search": map[string]any{"request": map[string]any{"template": map[string]any{"id": "missing"}}},
	}, ctx); err == nil || res["status"] != "failure" {
		t.Fatalf("expected search transform failure, got %v %v", res, err)
	}
	if pay, res, err := srv.executeWatcherTransformR69(parentReq, map[string]any{
		"script": "return 42;",
	}, ctx); err != nil || pay["_value"] != int64(42) || res["status"] != "success" {
		t.Fatalf("expected scalar script transform _value=42, got pay=%v res=%v err=%v", pay, res, err)
	}
	if _, res, err := srv.executeWatcherTransformR69(parentReq, map[string]any{
		"script": "def m = [:]; m.self = m; return m;",
	}, ctx); err == nil || res["error"].(map[string]any)["type"] != "illegal_argument_exception" {
		t.Fatalf("expected self-referencing iterable error in transform, got %v %v", res, err)
	}
	if pay, res, err := srv.executeWatcherTransformR69(parentReq, map[string]any{
		"chain": []any{
			map[string]any{"script": "return ['x': 2];"},
			map[string]any{"script": "return ['y': ctx.payload.x + 3];"},
		},
	}, ctx); err != nil || pay["y"] != int64(5) || res["type"] != "chain" {
		t.Fatalf("expected chain transform y=5, got pay=%v res=%v err=%v", pay, res, err)
	}
	if _, _, err := srv.executeWatcherTransformR69(parentReq, map[string]any{
		"chain": []any{map[string]any{"script": "throw new IllegalArgumentException('boom');"}},
	}, ctx); err == nil {
		t.Fatalf("expected chain transform failure")
	}
	if _, res, err := srv.executeWatcherTransformR69(parentReq, map[string]any{}, ctx); err != nil || res["type"] != "simple" {
		t.Fatalf("expected fallback simple transform, got %v %v", res, err)
	}

	// 7. evalOrRenderWatcherTextR69
	if txt, err := srv.evalOrRenderWatcherTextR69(nil, ctx); err != nil || txt != "" {
		t.Fatalf("expected empty for nil")
	}
	if txt, err := srv.evalOrRenderWatcherTextR69(123, ctx); err != nil || txt != "123" {
		t.Fatalf("expected 123, got %s %v", txt, err)
	}
	if txt, err := srv.evalOrRenderWatcherTextR69(map[string]any{
		"inline": "hi {{p1}}",
		"params": map[string]any{"p1": "world"},
	}, ctx); err != nil || txt != "hi world" {
		t.Fatalf("expected hi world, got %s %v", txt, err)
	}
	if txt, err := srv.evalOrRenderWatcherTextR69(map[string]any{
		"id":     "w_stored_painless",
		"params": map[string]any{"extra": 2},
	}, ctx); err != nil || txt != "12" {
		t.Fatalf("expected 12 from stored painless script, got %s %v", txt, err)
	}
	if txt, err := srv.evalOrRenderWatcherTextR69(map[string]any{
		"lang":   "painless",
		"source": "return null;",
	}, ctx); err != nil || txt != "" {
		t.Fatalf("expected empty for painless null, got %s %v", txt, err)
	}
	if _, err := srv.evalOrRenderWatcherTextR69(map[string]any{
		"lang":   "painless",
		"source": "throw new IllegalArgumentException('boom');",
	}, ctx); err == nil {
		t.Fatalf("expected error from painless text eval")
	}
}

func TestRound69CovWatcher_ActionsAndExecutionLifecycle(t *testing.T) {
	t.Parallel()
	srv, h := newRound61AdminTestServer(t, "8.15.5")

	// Create target index for index action
	code, _, _, raw := doRound61AdminReq(t, h, http.MethodPut, "/w_act_out", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", code, raw)
	}

	// Direct unit coverage for executeSingleWatcherActionR69 branches
	ctx := map[string]any{"payload": map[string]any{"msg": "alert"}}
	if st, res := srv.executeSingleWatcherActionR69(nil, "log_err", map[string]any{
		"logging": map[string]any{"text": map[string]any{"lang": "painless", "source": "throw new IllegalArgumentException('boom');"}},
	}, "execute", ctx); st != "failure" || res["status"] != "failure" {
		t.Fatalf("expected logging failure, got %s %v", st, res)
	}
	if st, res := srv.executeSingleWatcherActionR69(nil, "email_ok", map[string]any{
		"email": map[string]any{"to": []any{"a@example.com"}, "subject": "S {{payload.msg}}", "body": map[string]any{"text": "B"}},
	}, "simulate", ctx); st != "simulated" || res["email"].(map[string]any)["message"].(map[string]any)["subject"] != "S alert" {
		t.Fatalf("expected email simulated, got %s %v", st, res)
	}
	if st, _ := srv.executeSingleWatcherActionR69(nil, "email_err", map[string]any{
		"email": map[string]any{"subject": map[string]any{"lang": "painless", "source": "throw new IllegalArgumentException('boom');"}},
	}, "execute", ctx); st != "failure" {
		t.Fatalf("expected email failure, got %s", st)
	}
	if st, res := srv.executeSingleWatcherActionR69(nil, "idx_sim", map[string]any{
		"index": map[string]any{"index": "w_act_out", "doc_id": "d1"},
	}, "simulate", map[string]any{"payload": map[string]any{"_doc": []any{map[string]any{"msg": "m1"}, map[string]any{"msg": "m2", "_id": "d2", "_index": "w_act_out"}}}}); st != "simulated" || res["index"] == nil {
		t.Fatalf("expected simulated multi index, got %s %v", st, res)
	}
	if st, res := srv.executeSingleWatcherActionR69(nil, "idx_real_multi", map[string]any{
		"index": map[string]any{"index": "w_act_out", "doc_id": "d_def"},
	}, "execute", map[string]any{"payload": map[string]any{"_doc": []any{map[string]any{"msg": "m1"}, map[string]any{"msg": "m2", "_id": "d2", "_index": "w_act_out"}}}}); st != "success" || res["index"] == nil {
		t.Fatalf("expected real multi index success, got %s %v", st, res)
	}
	if st, res := srv.executeSingleWatcherActionR69(nil, "idx_real_single", map[string]any{
		"index": map[string]any{"index": "w_act_out"},
	}, "execute", map[string]any{"payload": nil}); st != "success" || res["index"] == nil {
		t.Fatalf("expected real single index with nil payload, got %s %v", st, res)
	}
	if st, _ := srv.executeSingleWatcherActionR69(nil, "wh_sim", map[string]any{
		"webhook": map[string]any{"path": "/_cluster/health"},
	}, "simulate", ctx); st != "simulated" {
		t.Fatalf("expected webhook simulated, got %s", st)
	}
	if st, res := srv.executeSingleWatcherActionR69(nil, "wh_ok", map[string]any{
		"webhook": map[string]any{"path": "/_cluster/health"},
	}, "execute", ctx); st != "success" || res["webhook"] == nil {
		t.Fatalf("expected webhook success, got %s %v", st, res)
	}
	if st, _ := srv.executeSingleWatcherActionR69(nil, "wh_err", map[string]any{
		"webhook": map[string]any{"url": "://bad"},
	}, "execute", ctx); st != "failure" {
		t.Fatalf("expected webhook failure, got %s", st)
	}
	if st, res := srv.executeSingleWatcherActionR69(nil, "unknown_act", map[string]any{
		"slack": map[string]any{},
	}, "execute", ctx); st != "success" || res["type"] != "logging" {
		t.Fatalf("expected unknown action fallback, got %s %v", st, res)
	}

	// handleWatcherWatch PUT/GET/HEAD/DELETE edge cases (OCC, redacted secrets, deprecation warning, validation)
	code, _, _, raw = doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/", `{}`, nil)
	if code != http.StatusBadRequest && code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Fatalf("unexpected status on missing id: %d %s", code, raw)
	}
	code, _, _, _ = doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/w_bad_url", `{"trigger":{"schedule":{"interval":"1m"}},"actions":{"e":{"email":{"attachments":{"a":{"http":{"request":{"url":""}}}}}}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty attachment url, got %d", code)
	}
	code, _, _, _ = doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/w_bad_scr", `{"trigger":{"schedule":{"interval":"1m"}},"condition":{"script":{"source":"return (;"}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad script at put, got %d", code)
	}
	code, _, _, _ = doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/w_red_no_occ", `{"trigger":{"schedule":{"interval":"1m"}},"input":{"http":{"request":{"path":"/_cluster/health","auth":{"basic":{"password":"::es_redacted::"}}}}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for redacted secret without OCC, got %d", code)
	}
	code, _, _, _ = doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/w_occ?if_seq_no=bad&if_primary_term=1", `{"trigger":{"schedule":{"interval":"1m"}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad OCC params, got %d", code)
	}
	code, _, _, _ = doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/w_occ?if_seq_no=1&if_primary_term=1", `{"trigger":{"schedule":{"interval":"1m"}}}`, nil)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 for OCC on non-existent watch, got %d", code)
	}

	// Put watch with secret + indices_options + active=false
	putWatchBody := `{
		"active": false,
		"throttle_period": "10m",
		"trigger": {"schedule": {"interval": "1m"}},
		"input": {
			"http": {
				"request": {
					"path": "/_cluster/health",
					"indices_options": {"ignore_unavailable": true},
					"auth": {"basic": {"username": "elastic", "password": "real-password"}}
				}
			}
		},
		"transform": {"script": "return ['items': [['k': 'v1'], ['k': 'v2']], 'extra': 'scalar'];"},
		"actions": {
			"act_skip_cond": {
				"condition": {"never": {}},
				"logging": {"text": "never"}
			},
			"act_bad_tr": {
				"transform": {"script": "throw new IllegalArgumentException('boom');"},
				"logging": {"text": "nope"}
			},
			"act_fe_map": {
				"foreach": "ctx.payload.items",
				"transform": {"script": "return ctx.payload;"},
				"logging": {"text": "item={{payload.k}}"}
			},
			"act_fe_scalar": {
				"foreach": "ctx.payload.items",
				"transform": {"script": "return ['arr': ['s1', 's2']];"},
				"logging": {"text": "ok"}
			},
			"act_idx": {
				"throttle_period": "5m",
				"index": {"index": "w_act_out", "doc_id": "w_doc_1"}
			}
		}
	}`
	code, _, putResp, raw := doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/w_full", putWatchBody, nil)
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating w_full, got %d %s", code, raw)
	}
	// Conflict with wrong seq_no
	code, _, _, _ = doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/w_full?if_seq_no=99&if_primary_term=1", `{"trigger":{"schedule":{"interval":"1m"}}}`, nil)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 OCC mismatch, got %d", code)
	}
	// GET watch checks deprecation header & redacted secret
	code, hdr, getResp, raw := doRound61AdminReq(t, h, http.MethodGet, "/_watcher/watch/w_full", "", nil)
	if code != http.StatusOK || hdr.Get("Warning") == "" {
		t.Fatalf("expected 200 with deprecation Warning header, got %d hdr=%v body=%s", code, hdr, raw)
	}
	// Update watch using redacted secret + valid OCC
	seqNo := putResp["_seq_no"]
	pTerm := putResp["_primary_term"]
	_ = getResp
	updBody := strings.ReplaceAll(putWatchBody, "real-password", watcherRedactedSecretR69)
	code, _, _, raw = doRound61AdminReq(t, h, http.MethodPut, "/_watcher/watch/w_full?if_seq_no="+jsonNumberStr(seqNo)+"&if_primary_term="+jsonNumberStr(pTerm), updBody, nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 updating w_full with OCC & redacted secret, got %d %s", code, raw)
	}

	// Execute stored watch with record_execution=true, trigger_data, action_modes
	code, _, execResp, raw := doRound61AdminReq(t, h, http.MethodPost, "/_watcher/watch/w_full/_execute", `{
		"record_execution": true,
		"ignore_condition": true,
		"trigger_data": {
			"triggered_time": "2026-01-02T03:04:05.000Z",
			"scheduled_time": "2026-01-02T03:04:00.000Z"
		},
		"action_modes": {
			"act_fe_map": "simulate",
			"act_idx": "execute"
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 executing w_full, got %d %s", code, raw)
	}
	if execResp["watch_record"].(map[string]any)["state"] != "executed" {
		t.Fatalf("expected executed state, got %s", raw)
	}

	// Execute again within throttle window (both watch-level and action-level) -> throttled
	code, _, thrResp, raw := doRound61AdminReq(t, h, http.MethodPost, "/_watcher/watch/w_full/_execute", `{
		"trigger_data": {"triggered_time": "2026-01-02T03:04:30.000Z"}
	}`, nil)
	if code != http.StatusOK || thrResp["watch_record"].(map[string]any)["state"] != "throttled" {
		t.Fatalf("expected throttled state, got %d %s", code, raw)
	}

	// Execute with action_modes._all = "skip" and "force_execute"
	code, _, _, raw = doRound61AdminReq(t, h, http.MethodPost, "/_watcher/watch/w_full/_execute", `{
		"trigger_data": {"triggered_time": "2026-01-02T03:04:40.000Z"},
		"action_modes": {"_all": "skip"}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on _all=skip, got %d %s", code, raw)
	}
	code, _, _, raw = doRound61AdminReq(t, h, http.MethodPost, "/_watcher/watch/w_full/_execute", `{
		"trigger_data": {"triggered_time": "2026-01-02T03:04:45.000Z"},
		"action_modes": {"_all": "force_execute"}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on _all=force_execute, got %d %s", code, raw)
	}

	// Execute with alternative_input and unmet condition -> execution_not_needed
	code, _, _, _ = doRound61AdminReq(t, h, http.MethodPost, "/_watcher/watch/_execute", `{
		"watch": {
			"trigger": {"schedule": {"interval": "1m"}},
			"input": {"simple": {"a": 1}},
			"condition": {"script": "throw new IllegalArgumentException('boom');"},
			"actions": {"l": {"logging": {"text": "hi"}}}
		},
		"alternative_input": {"b": 2}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on script condition failure execute, got %d", code)
	}

	// Execute inline errors
	for _, tc := range []struct {
		path string
		body string
		want int
	}{
		{"/_watcher/watch/_execute", `{"trigger":{"schedule":{"interval":"1m"}}}`, http.StatusBadRequest},
		{"/_watcher/watch/_execute", `{}`, http.StatusBadRequest},
		{"/_watcher/watch/missing_w/_execute", `{}`, http.StatusNotFound},
	} {
		c, _, _, r := doRound61AdminReq(t, h, http.MethodPost, tc.path, tc.body, nil)
		if c != tc.want {
			t.Fatalf("path %s body %s: want %d got %d %s", tc.path, tc.body, tc.want, c, r)
		}
	}

	// Execute foreach with scalar slice + inline watch
	code, _, _, raw = doRound61AdminReq(t, h, http.MethodPost, "/_watcher/watch/_execute", `{
		"watch": {
			"trigger": {"schedule": {"interval": "1m"}},
			"input": {"simple": {"arr": ["x", "y"]}},
			"actions": {
				"fe": {
					"foreach": "ctx.payload.arr",
					"logging": {"text": "{{payload._value}}"}
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on scalar foreach, got %d %s", code, raw)
	}
}

func jsonNumberStr(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestRound69CovAPM_DataStreamsTemplatesAndPipelines(t *testing.T) {
	t.Parallel()
	srv, _ := newRound61AdminTestServer(t, "8.15.5")

	// 1. builtinAPMIndexTemplatesR69 & builtinAPMIndexTemplateR69 & buildAPMMappingForSpecR69
	all := builtinAPMIndexTemplatesR69()
	if len(all) == 0 {
		t.Fatalf("expected non-empty builtin APM templates")
	}
	for _, name := range []string{
		"traces-apm@template",
		"logs-apm.error@template",
		"logs-apm.app@template",
		"metrics-apm.app@template",
		"metrics-apm.internal@template",
		"metrics-apm.transaction.1m@template",
	} {
		tpl, ok := builtinAPMIndexTemplateR69(name)
		if !ok || tpl.Template == nil || tpl.Template.Mappings == nil {
			t.Fatalf("expected template %s to exist with mappings", name)
		}
	}
	if _, ok := builtinAPMIndexTemplateR69("nonexistent@template"); ok {
		t.Fatalf("expected false for nonexistent template")
	}

	// 2. matchAPMTemplateSpecR69 & splitAnyDataStreamTripletR69
	if sp, ok := matchAPMTemplateSpecR69("logs-apm.app.myservice-default"); !ok || sp.name != "logs-apm.app@template" {
		t.Fatalf("expected glob match logs-apm.app@template, got %+v %v", sp, ok)
	}
	if _, ok := matchAPMTemplateSpecR69("unmatched-index"); ok {
		t.Fatalf("expected no match for unmatched-index")
	}
	if dt, ds, ns, ok := splitAnyDataStreamTripletR69("traces-apm-default"); !ok || dt != "traces" || ds != "apm" || ns != "default" {
		t.Fatalf("unexpected traces triplet: %s %s %s %v", dt, ds, ns, ok)
	}
	if dt, ds, ns, ok := splitAnyDataStreamTripletR69("logs-apm.app.svc-prod"); !ok || dt != "logs" || ds != "apm.app.svc" || ns != "prod" {
		t.Fatalf("unexpected logs triplet: %s %s %s %v", dt, ds, ns, ok)
	}
	if _, _, _, ok := splitAnyDataStreamTripletR69("traces-only"); ok {
		t.Fatalf("expected false for traces-only")
	}

	// 3. builtinAPMDataStreamTemplateForTargetR69 & matchingBuiltinAPMOrStackTemplate* with componentTemplates
	srv.mu.Lock()
	if srv.componentTemplates == nil {
		srv.componentTemplates = make(map[string]map[string]any)
	}
	srv.componentTemplates["traces@custom"] = map[string]any{
		"template": map[string]any{
			"settings": map[string]any{
				"index": map[string]any{"number_of_replicas": 0},
			},
			"mappings": map[string]any{
				"properties": map[string]any{
					"custom_trace_field": map[string]any{"type": "keyword"},
				},
			},
		},
	}
	srv.componentTemplates["traces-apm@custom"] = map[string]any{
		"bad_unmarshal": make(chan int), // triggers json.Marshal error branch cleanly
	}
	srv.mu.Unlock()
	_, _, _, _ = matchingBuiltinAPMOrStackTemplateR69(srv, "traces-apm-default")
	srv.mu.Lock()
	srv.componentTemplates["traces-apm@custom"] = map[string]any{
		"template": "not-an-object", // triggers json.Unmarshal error branch cleanly
	}
	srv.mu.Unlock()

	name, tpl, _, ok := matchingBuiltinAPMOrStackTemplateR69(srv, "traces-apm-default")
	if !ok || name != "traces-apm@template" {
		t.Fatalf("expected traces-apm@template, got %s %v", name, ok)
	}
	if _, hasCustom := tpl.Template.Mappings.Properties["custom_trace_field"]; !hasCustom {
		t.Fatalf("expected custom_trace_field merged from component template")
	}
	dsProps := tpl.Template.Mappings.Properties["data_stream"].Properties
	if dsProps["type"].Value != "traces" || dsProps["dataset"].Value != "apm" || dsProps["namespace"].Value != "default" {
		t.Fatalf("expected constant_keyword data_stream fields populated, got %+v", dsProps)
	}

	srv.mu.RLock()
	name2, _, _, ok2 := matchingBuiltinAPMOrStackTemplateLockedR69(srv, "logs-apm.error-prod")
	_, _, _, _ = matchingBuiltinAPMOrStackTemplateLockedR69(srv, "logs-generic-default")
	srv.mu.RUnlock()
	if !ok2 || name2 != "logs-apm.error@template" {
		t.Fatalf("expected logs-apm.error@template, got %s %v", name2, ok2)
	}
	if _, _, _, ok3 := matchingBuiltinAPMOrStackTemplateR69(srv, "not-a-datastream"); ok3 {
		t.Fatalf("expected false for non-datastream")
	}

	// 4. builtinAPMIngestPipelineR69
	for _, pid := range []string{
		"traces-apm@pipeline",
		"traces-apm.rum@pipeline",
		"traces-apm.sampled@pipeline",
		"logs-apm.error@pipeline",
		"logs-apm.app@pipeline",
		"metrics-apm.app@pipeline",
		"metrics-apm.internal@pipeline",
		"metrics-apm.service_destination@pipeline",
		"metrics-apm.service_summary@pipeline",
		"metrics-apm.service_transaction@pipeline",
		"metrics-apm.transaction@pipeline",
	} {
		pl, ok := builtinAPMIngestPipelineR69(pid)
		if !ok || pl["processors"] == nil {
			t.Fatalf("expected builtin pipeline %s, got ok=%v", pid, ok)
		}
	}
	if _, ok := builtinAPMIngestPipelineR69("missing@pipeline"); ok {
		t.Fatalf("expected false for missing pipeline")
	}

	// 5. appendMatchingBuiltinAPMTemplatesR69
	namesNoAPM := appendMatchingBuiltinAPMTemplatesR69("logs-*", nil, nil, []string{"existing"})
	if len(namesNoAPM) != 1 {
		t.Fatalf("expected unchanged names for non-apm pattern")
	}
	extra := make(map[string]esast.IndexTemplateRequest)
	existingStore := map[string]esast.IndexTemplateRequest{
		"traces-apm@template": all["traces-apm@template"],
	}
	outNames := appendMatchingBuiltinAPMTemplatesR69("*apm*", existingStore, extra, []string{"logs-apm.app@template"})
	if len(extra) == 0 || len(outNames) <= 1 {
		t.Fatalf("expected matching apm templates appended, got len(extra)=%d outNames=%v", len(extra), outNames)
	}
	if _, skipped := extra["traces-apm@template"]; skipped {
		t.Fatalf("expected stored template not duplicated in extra")
	}
}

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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newAdminOpsTestServerR70(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_r70_admin_ops", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doAdminOpsHTTPR70(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, http.Header, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, rec.Header(), parsed, raw
}

func basicAuthHdrR70(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

// ============================================================================
// 1. round57_features.go: unquoteESQLStringToken, executeESQLExtraStageWithBody,
//    parseQuery, eqlCompareAny, handleEQLSearchAPIRound57
// ============================================================================

func TestRound70Cov_AdminOps_EQLAndESQLStages(t *testing.T) {
	// unquoteESQLStringToken
	if got := unquoteESQLStringToken(`  "a\nb\tc\rd\\e"  `); got != "a\nb\tc\rd\\e" {
		t.Fatalf("unexpected unquoted double-quoted string: %q", got)
	}
	if got := unquoteESQLStringToken(`'hello\'world'`); got != "hello'world" {
		t.Fatalf("unexpected unquoted single-quoted string: %q", got)
	}
	if got := unquoteESQLStringToken("`raw\\ntoken`"); got != `raw\ntoken` {
		t.Fatalf("unexpected backtick string: %q", got)
	}
	if got := unquoteESQLStringToken("  plain  "); got != "plain" {
		t.Fatalf("unexpected plain string: %q", got)
	}

	// eqlCompareAny branches
	arr := []any{"alpha", "beta", float64(10)}
	if !eqlCompareAny(arr, "gamma", "!=") {
		t.Fatalf("expected slice != gamma to be true")
	}
	if eqlCompareAny(arr, "alpha", "!=") {
		t.Fatalf("expected slice != alpha to be false")
	}
	if eqlCompareAny([]any{}, "x", "!=") {
		t.Fatalf("expected empty slice != x to be false")
	}
	if !eqlCompareAny(arr, "bet*", "like") {
		t.Fatalf("expected slice like bet* to be true")
	}
	if eqlCompareAny(arr, "zzz", "==") {
		t.Fatalf("expected slice == zzz to be false")
	}
	if !eqlCompareAny(float64(5), float64(10), "<") || !eqlCompareAny(float64(5), float64(5), "<=") {
		t.Fatalf("expected < and <= comparisons to succeed")
	}
	if !eqlCompareAny(float64(10), float64(5), ">") || !eqlCompareAny(float64(5), float64(5), ">=") {
		t.Fatalf("expected > and >= comparisons to succeed")
	}
	if !eqlCompareAny("HelloWorld", "hello*", ":") {
		t.Fatalf("expected wildcard : comparison to succeed")
	}
	if eqlCompareAny("a", "a", "unknown_op") {
		t.Fatalf("expected unknown_op to return false")
	}

	// parseQuery branches (sample, sequence, errors)
	parseErrCases := []string{
		`sample by`,
		`sample [process where x == 1`,
		`sample [process] by`,
		`sample`,
		`sample [process] trailing`,
		`sequence by`,
		`sequence with maxspan 5s [process] [process]`,
		`sequence with maxspan=123 [process] [process]`,
		`sequence with maxspan=-5s [process] [process]`,
		`sequence !process [process]`,
		`sequence [process where x == 1`,
		`sequence [process] [process`,
		`sequence [process] by`,
		`sequence ![process] [process]`,
		`sequence [process]`,
		`sequence [process] [process] until process`,
		`sequence [process] [process] until [process`,
		`sequence [process] [process] until [process] extra`,
		`sequence [process] [process] extra`,
		`process trailing_tok`,
	}
	for _, q := range parseErrCases {
		toks, err := tokenizeEQL(q)
		if err != nil {
			continue
		}
		p := &eqlParser{toks: toks}
		if _, pErr := p.parseQuery(); pErr == nil {
			t.Fatalf("expected parseQuery error for %q", q)
		}
	}
	toksOK, err := tokenizeEQL(`sample by user.name [process where pid > 0] by host.name`)
	if err != nil {
		t.Fatalf("tokenize sample failed: %v", err)
	}
	astSample, err := (&eqlParser{toks: toksOK}).parseQuery()
	if err != nil || !astSample.isSample || len(astSample.stages) != 1 || len(astSample.byKeys) != 1 {
		t.Fatalf("unexpected sample AST: %+v err=%v", astSample, err)
	}
	toksSeq, err := tokenizeEQL(`sequence by host with maxspan=10s, unknown_opt=foo [process] ![file] by pid [network] until [process where exit == 0]`)
	if err != nil {
		t.Fatalf("tokenize sequence failed: %v", err)
	}
	astSeq, err := (&eqlParser{toks: toksSeq, allowImplicitWhere: true}).parseQuery()
	if err != nil || !astSeq.hasMaxspan || astSeq.untilStage == nil || len(astSeq.absentAfter) == 0 {
		t.Fatalf("unexpected sequence AST: %+v err=%v", astSeq, err)
	}

	s, h := newAdminOpsTestServerR70(t)

	// Setup indices & enrich policies for executeESQLExtraStageWithBody
	st, _, _, raw := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_enrich_src", `{
		"mappings":{"properties":{
			"ip":{"type":"ip"},
			"cidr":{"type":"ip_range"},
			"role":{"type":"keyword"},
			"score":{"type":"long"},
			"tags":{"type":"keyword"}
		}}
	}`, nil)
	if st != 200 {
		t.Fatalf("create r70_enrich_src failed: %d %s", st, raw)
	}
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_enrich_src/_doc/1?refresh=true", `{"ip":"10.0.0.1","role":"admin","score":42,"tags":["t1","t2"]}`, nil)
	if st >= 300 {
		t.Fatalf("index enrich doc 1 failed: %d %s", st, raw)
	}
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_enrich_src/_doc/2?refresh=true", `{"ip":"10.0.0.1","role":"operator","score":99,"tags":["t3"]}`, nil)
	if st >= 300 {
		t.Fatalf("index enrich doc 2 failed: %d %s", st, raw)
	}

	// Register flat, nested-config, and IP enrich policies directly in s.enrichPolicies
	s.mu.Lock()
	if s.enrichPolicies == nil {
		s.enrichPolicies = make(map[string]map[string]any)
	}
	s.enrichPolicies["pol_nested_cfg"] = map[string]any{
		"config": map[string]any{
			"match": map[string]any{
				"indices":       []string{"r70_enrich_src"},
				"match_field":   "ip",
				"enrich_fields": []any{"role", "score", "tags"},
			},
		},
	}
	s.enrichPolicies["pol_flat_cidr"] = map[string]any{
		"indices":       []any{"r70_enrich_src"},
		"match_field":   "cidr",
		"enrich_fields": []any{"role"},
		"_docs": []any{
			map[string]any{"cidr": "192.168.1.0/24", "role": "lan"},
			map[string]any{"cidr": "10.1.2.3", "role": "host"},
		},
	}
	s.mu.Unlock()

	callExtra := func(stStr string, rows []map[string]any, colOrder []string, colTypes map[string]string) (int, []map[string]any, []string, map[string]string, bool, bool) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_query", nil)
		upper := strings.ToUpper(strings.TrimSpace(stStr))
		outRows, outOrder, outTypes, handled, ok := s.executeESQLExtraStageWithBody(rec, req, map[string]any{}, stStr, upper, rows, colOrder, colTypes)
		return rec.Code, outRows, outOrder, outTypes, handled, ok
	}

	// DISSECT errors & success
	if code, _, _, _, _, ok := callExtra(`DISSECT msg`, nil, nil, map[string]string{}); ok || code != 400 {
		t.Fatalf("expected 400 for short DISSECT, got %d ok=%v", code, ok)
	}
	if code, _, _, _, _, ok := callExtra(`DISSECT msg "%{unclosed"`, nil, nil, map[string]string{}); ok || code != 400 {
		t.Fatalf("expected 400 for unclosed DISSECT pattern, got %d ok=%v", code, ok)
	}
	huge := strings.Repeat("x", maxIngestGrokDissectBytesRound63+10)
	if code, _, _, _, _, ok := callExtra(`DISSECT msg "%{a} %{b}"`, []map[string]any{{"msg": huge}}, []string{"msg"}, map[string]string{"msg": "keyword"}); ok || code != 400 {
		t.Fatalf("expected 400 for huge DISSECT input, got %d ok=%v", code, ok)
	}
	code, outR, outOrd, outTypes, handled, ok := callExtra(
		`DISSECT msg "%{a} %{+a}" APPEND_SEPARATOR = ","`,
		[]map[string]any{{"other": 1}, {"msg": "foo bar"}},
		[]string{"msg"},
		map[string]string{"msg": "keyword"},
	)
	if !handled || !ok || code != 200 || outR[1]["a"] != "foo,bar" || outTypes["a"] != "keyword" || len(outOrd) < 2 {
		t.Fatalf("unexpected DISSECT result: code=%d ok=%v rows=%v types=%v", code, ok, outR, outTypes)
	}

	// GROK errors & typed captures
	if code, _, _, _, _, ok := callExtra(`GROK msg`, nil, nil, map[string]string{}); ok || code != 400 {
		t.Fatalf("expected 400 for short GROK, got %d", code)
	}
	if code, _, _, _, _, ok := callExtra(`GROK msg "%{NO_SUCH_GROK_PATTERN_R70:x}"`, nil, nil, map[string]string{}); ok || code != 400 {
		t.Fatalf("expected 400 for invalid GROK pattern, got %d", code)
	}
	if code, _, _, _, _, ok := callExtra(`GROK msg "%{INT:cnt:int}"`, []map[string]any{{"msg": huge}}, []string{"msg"}, map[string]string{"msg": "keyword"}); ok || code != 400 {
		t.Fatalf("expected 400 for huge GROK input, got %d", code)
	}
	code, outR, _, outTypes, _, ok = callExtra(
		`GROK msg "%{INT:cnt:int} %{NUMBER:ratio:float} %{WORD:flag:boolean} %{WORD:tag}"`,
		[]map[string]any{{"other": 1}, {"msg": "no-match-here"}, {"msg": "7 1.5 true ok"}},
		[]string{"msg"},
		map[string]string{"msg": "keyword"},
	)
	if !ok || code != 200 || outTypes["cnt"] != "long" || outTypes["ratio"] != "double" || outTypes["flag"] != "boolean" || outTypes["tag"] != "keyword" {
		t.Fatalf("unexpected GROK result: code=%d ok=%v types=%v rows=%v", code, ok, outTypes, outR)
	}

	// ENRICH missing policy, invalid IP, multi-match, CIDR match, MV_EXPAND, LOOKUP
	if code, _, _, _, _, ok := callExtra(`ENRICH`, nil, nil, map[string]string{}); ok || code != 400 {
		t.Fatalf("expected 400 for empty ENRICH, got %d", code)
	}
	if code, _, _, _, _, ok := callExtra(`ENRICH does_not_exist`, nil, nil, map[string]string{}); ok || code != 400 {
		t.Fatalf("expected 400 for missing enrich policy, got %d", code)
	}
	if code, _, _, _, _, ok := callExtra(`ENRICH pol_nested_cfg ON client_ip`, []map[string]any{{"client_ip": "not-an-ip"}}, []string{"client_ip"}, map[string]string{"client_ip": "keyword"}); ok || code != 500 {
		t.Fatalf("expected 500 for non-IP literal on IP policy field, got %d", code)
	}
	code, outR, _, outTypes, _, ok = callExtra(
		`ENRICH pol_nested_cfg ON client_ip WITH role, sc = score, tags`,
		[]map[string]any{
			{"other": 1},
			{"client_ip": "10.0.0.99"},
			{"client_ip": "10.0.0.1"},
		},
		[]string{"client_ip"},
		map[string]string{"client_ip": "ip"},
	)
	if !ok || code != 200 || outR[0]["role"] != nil || outR[1]["role"] != nil || outR[2]["role"] == nil {
		t.Fatalf("unexpected ENRICH nested_cfg result: code=%d ok=%v rows=%v types=%v", code, ok, outR, outTypes)
	}
	code, outR, _, _, _, ok = callExtra(
		`ENRICH pol_flat_cidr ON ip_val`,
		[]map[string]any{
			{"ip_val": "192.168.1.55"},
			{"ip_val": "10.1.2.3"},
		},
		[]string{"ip_val"},
		map[string]string{"ip_val": "ip"},
	)
	if !ok || code != 200 || outR[0]["role"] != "lan" || outR[1]["role"] != "host" {
		t.Fatalf("unexpected ENRICH cidr result: code=%d ok=%v rows=%v", code, ok, outR)
	}

	// MV_EXPAND
	if code, _, _, _, _, ok := callExtra(`MV_EXPAND`, nil, nil, map[string]string{}); ok || code != 400 {
		t.Fatalf("expected 400 for empty MV_EXPAND, got %d", code)
	}
	code, outR, _, outTypes, _, ok = callExtra(
		`MV_EXPAND tags`,
		[]map[string]any{
			{"id": 1},
			{"id": 2, "tags": []any{}},
			{"id": 3, "tags": []any{nil, json.Number("12")}},
			{"id": 4, "tags": "single"},
		},
		[]string{"id", "tags"},
		map[string]string{"id": "long"},
	)
	if !ok || code != 200 || len(outR) != 2 || outTypes["tags"] != "long" {
		t.Fatalf("unexpected MV_EXPAND result: code=%d ok=%v rows=%v types=%v", code, ok, outR, outTypes)
	}

	// LOOKUP stage missing index -> handled=true, ok=false
	if code, _, _, _, handled, ok := callExtra(`LOOKUP missing_lookup_idx ON k`, []map[string]any{{"k": "v"}}, []string{"k"}, map[string]string{"k": "keyword"}); !handled || ok || code < 400 {
		t.Fatalf("expected handled=true ok=false error for missing LOOKUP index, got code=%d handled=%v ok=%v", code, handled, ok)
	}

	// handleEQLSearchAPIRound57: setup EQL events index + RBAC users
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_eql_evts", `{
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"event":{"properties":{"category":{"type":"keyword"}}},
			"host":{"type":"keyword"},
			"pid":{"type":"long"},
			"exit":{"type":"long"}
		}}
	}`, nil)
	if st != 200 {
		t.Fatalf("create r70_eql_evts failed: %d %s", st, raw)
	}
	eqlDocs := []string{
		`{"@timestamp":"2026-01-01T00:00:01Z","event":{"category":"process"},"host":"h1","pid":1}`,
		`{"@timestamp":"2026-01-01T00:00:02Z","event":{"category":"file"},"host":"h1","pid":1}`,
		`{"@timestamp":"2026-01-01T00:00:03Z","event":{"category":"network"},"host":"h1","pid":1}`,
		`{"@timestamp":"2026-01-01T00:00:05Z","event":{"category":"process"},"host":"h2","pid":2}`,
		`{"@timestamp":"2026-01-01T00:00:06Z","event":{"category":"process"},"host":"h2","pid":2,"exit":0}`,
		`{"@timestamp":"2026-01-01T00:00:25Z","event":{"category":"network"},"host":"h2","pid":2}`,
		`{"@timestamp":"2026-01-01T00:00:30Z","event":{"category":"process"},"host":"h3","pid":3}`,
		`{"@timestamp":"2026-01-01T00:00:31Z","event":{"category":"network"},"host":"h3","pid":3}`,
	}
	for i, d := range eqlDocs {
		st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPut, fmt.Sprintf("/r70_eql_evts/_doc/%d?refresh=true", i+1), d, nil)
		if st >= 300 {
			t.Fatalf("index eql doc %d failed: %d %s", i+1, st, raw)
		}
	}

	// EQL error cases + query params forwarding
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/r70_eql_evts/_eql/search", `{"query":"process"}`, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _eql/search, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_eql/search", `{"query":""}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty EQL query, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_eql/search", `{"query":"process","runtime_mappings":{"bad":{"type":"invalid_rt_type_r70"}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid runtime_mappings, got %d", st)
	}
	// sample query
	st, _, parsed, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_eql_evts/_eql/search?ignore_unavailable=true&allow_no_indices=true", `{"query":"sample by host [process where true] [network where true]","size":5}`, nil)
	if st != http.StatusOK || parsed == nil {
		t.Fatalf("expected 200 on EQL sample, got %d: %s", st, raw)
	}
	// sequence with maxspan, ![...], until [...], and keep_on_completion=false + wait_for_completion_timeout
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_eql_evts/_eql/search?keep_on_completion=false&wait_for_completion_timeout=5s", `{"query":"sequence by host with maxspan=5s [process where true] ![file where true] [network where true] until [process where exit == 0]"}`, nil)
	if st != http.StatusOK || parsed == nil {
		t.Fatalf("expected 200 on EQL sequence, got %d: %s", st, raw)
	}
	eqlID, _ := parsed["id"].(string)
	if eqlID == "" {
		t.Fatalf("expected eql search id, got %v", parsed)
	}
	// Trailing absent stage `[process] ![file]`
	st, _, parsedTrail, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_eql_evts/_eql/search", `{"query":"sequence by host [process where true] ![file where true]"}`, nil)
	if st != http.StatusOK || parsedTrail == nil {
		t.Fatalf("expected 200 on EQL trailing absent stage, got %d: %s", st, raw)
	}
	// Status & async get/head/delete with owner authorization
	s.mu.Lock()
	if s.eqlSearches[eqlID] != nil {
		s.eqlSearches[eqlID]["__owner_username"] = "alice"
	}
	s.mu.Unlock()
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "pw"
	s.authMu.Unlock()
	s.mu.Lock()
	s.securityUsers = map[string]map[string]any{
		"alice": {"password": "pw", "roles": []any{"reader"}},
		"bob":   {"password": "pw", "roles": []any{"reader"}},
	}
	s.securityRoles = map[string]map[string]any{
		"reader": {"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}},
	}
	s.mu.Unlock()

	bobHdr := basicAuthHdrR70("bob", "pw")
	aliceHdr := basicAuthHdrR70("alice", "pw")

	// Status endpoints
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_eql/search/status/"+eqlID, ``, aliceHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST _eql/search/status, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_eql/search/status/"+eqlID, ``, bobHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for bob on alice's eql status, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodHead, "/_eql/search/status/no_such_id", ``, aliceHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD status missing, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_eql/search/status/no_such_id", ``, aliceHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 GET status missing, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodHead, "/_eql/search/status/"+eqlID, ``, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 HEAD status for owner, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_eql/search/status/"+eqlID, ``, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 GET status for owner, got %d", st)
	}

	// Get/Head/Delete async EQL search endpoints
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodHead, "/_eql/search/"+eqlID, ``, bobHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 HEAD _eql/search/{id} for bob, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_eql/search/"+eqlID, ``, bobHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 GET _eql/search/{id} for bob, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_eql/search/delete/"+eqlID, ``, bobHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 DELETE _eql/search/delete/{id} for bob, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_eql/search/"+eqlID, ``, aliceHdr)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 PUT _eql/search/{id}, got %d", st)
	}
	// GET with keep_on_completion=false deletes on get
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_eql/search/"+eqlID, ``, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 GET _eql/search/{id}, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodHead, "/_eql/search/"+eqlID, ``, aliceHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD after delete-on-get, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_eql/search/"+eqlID, ``, aliceHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 GET after delete-on-get, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_eql/search/"+eqlID, ``, aliceHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE missing eql id, got %d", st)
	}
}

// ============================================================================
// 2. round57_features.go: handleSQLQueryRound57, handleFreezeIndexRound57
// ============================================================================

func TestRound70Cov_AdminOps_SQLQueryAndFreeze(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)
	st, _, _, raw := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_sql_idx", `{
		"aliases":{"r70_sql_alias":{}},
		"mappings":{"properties":{
			"dept":{"type":"keyword"},
			"val":{"type":"integer"},
			"note":{"type":"text"}
		}}
	}`, nil)
	if st != 200 {
		t.Fatalf("create r70_sql_idx failed: %d %s", st, raw)
	}
	docs := []string{
		`{"dept":"eng","val":10,"note":"a"}`,
		`{"dept":"eng","val":20,"note":"b"}`,
		`{"dept":"sales","note":"c"}`,
		`{"dept":"hr","val":5}`,
	}
	for i, d := range docs {
		st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPut, fmt.Sprintf("/r70_sql_idx/_doc/%d?refresh=true", i+1), d, nil)
		if st >= 300 {
			t.Fatalf("index sql doc %d failed: %d %s", i+1, st, raw)
		}
	}

	// SQL query branches
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{"query":"123"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-ident SQL start, got %d", st)
	}
	// DESCRIBE alias and wildcard
	st, _, parsed, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{"query":"DESCRIBE r70_sql_alias"}`, nil)
	if st != http.StatusOK || parsed == nil {
		t.Fatalf("DESCRIBE alias failed: %d %s", st, raw)
	}
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{"query":"SHOW COLUMNS IN \"r70_sql_*\""}`, nil)
	if st != http.StatusOK {
		t.Fatalf("SHOW COLUMNS wildcard failed: %d %s", st, raw)
	}
	// SHOW TABLES with LIKE & bad LIKE
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{"query":"SHOW TABLES LIKE 123"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on SHOW TABLES LIKE non-string, got %d", st)
	}
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{"query":"SHOW TABLES LIKE 'r70_sql%'"}`, nil)
	if st != http.StatusOK || parsed == nil {
		t.Fatalf("SHOW TABLES LIKE failed: %d %s", st, raw)
	}
	// SHOW FUNCTIONS with LIKE & bad LIKE
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{"query":"SHOW FUNCTIONS LIKE 123"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on SHOW FUNCTIONS LIKE non-string, got %d", st)
	}
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{"query":"SHOW FUNCTIONS LIKE 'ABS'"}`, nil)
	if st != http.StatusOK {
		t.Fatalf("SHOW FUNCTIONS LIKE failed: %d %s", st, raw)
	}
	// SELECT * with ORDER BY NULLS FIRST / LAST, fetch_size pagination, columnar=true, format=txt/csv/tsv
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{
		"query":"SELECT *, val AS v FROM r70_sql_idx WHERE dept IS NOT NULL ORDER BY val DESC NULLS FIRST, dept ASC LIMIT 10",
		"fetch_size": 1,
		"columnar": true,
		"filter": {"match_all": {}}
	}`, nil)
	if st != http.StatusOK || parsed["cursor"] == nil || parsed["values"] == nil {
		t.Fatalf("SELECT * columnar paged failed: %d %s", st, raw)
	}
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql", `{
		"query":"SELECT dept, COUNT(*) AS cnt FROM r70_sql_idx GROUP BY dept HAVING COUNT(*) >= 1 ORDER BY cnt DESC",
		"fetch_size": 1
	}`, nil)
	if st != http.StatusOK || parsed["cursor"] == nil {
		t.Fatalf("SELECT GROUP BY paged failed: %d %s", st, raw)
	}
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql?format=txt", `{"query":"SELECT dept, val FROM r70_sql_idx ORDER BY val ASC NULLS LAST"}`, nil)
	if st != http.StatusOK || !strings.Contains(raw, "dept") {
		t.Fatalf("SELECT format=txt failed: %d %s", st, raw)
	}
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql?format=csv", `{"query":"SELECT dept, val FROM r70_sql_idx"}`, nil)
	if st != http.StatusOK || !strings.Contains(raw, "dept,val") {
		t.Fatalf("SELECT format=csv failed: %d %s", st, raw)
	}
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql?format=tsv", `{"query":"SELECT dept, val FROM r70_sql_idx"}`, nil)
	if st != http.StatusOK || !strings.Contains(raw, "dept\tval") {
		t.Fatalf("SELECT format=tsv failed: %d %s", st, raw)
	}

	// handleFreezeIndexRound57
	callFreeze := func(method, accept, ct, rawIdx string, freeze bool) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/"+rawIdx+"/_freeze", nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		s.handleFreezeIndexRound57(rec, req, rawIdx, freeze)
		return rec.Code
	}
	if code := callFreeze(http.MethodGet, "", "", "r70_sql_idx", true); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _freeze, got %d", code)
	}
	if code := callFreeze(http.MethodPost, "application/vnd.elasticsearch+json; compatible-with=7", "", "r70_sql_idx", true); code != http.StatusGone {
		t.Fatalf("expected 410 Gone with compatible-with=7 Accept, got %d", code)
	}
	if code := callFreeze(http.MethodPost, "", "application/vnd.elasticsearch+json; compatible-with=7", "r70_sql_idx", true); code != http.StatusGone {
		t.Fatalf("expected 410 Gone with compatible-with=7 Content-Type, got %d", code)
	}
	s.SetTargetESVersion("8.15.0")
	if code := callFreeze(http.MethodPost, "", "", "r70_sql_idx", true); code != http.StatusBadRequest {
		t.Fatalf("expected 400 in ES8 mode for _freeze, got %d", code)
	}
	s.SetTargetESVersion("7.17.0")
	if code := callFreeze(http.MethodPost, "", "", "r70_sql_idx", true); code != http.StatusOK {
		t.Fatalf("expected 200 in ES7 mode for _freeze, got %d", code)
	}
	if code := callFreeze(http.MethodPost, "", "", "r70_sql_idx", false); code != http.StatusOK {
		t.Fatalf("expected 200 for _unfreeze, got %d", code)
	}
}

// ============================================================================
// 3. round63_modules_ingest.go: adjustSynonymReloadShardsLockedRound63,
//    serveDownsampleIndexRound63, parseOLE2StreamsRound63,
//    resolveAuthorizedTermsEnumTargetsAndFiltersR66
// ============================================================================

func buildMinimalOLE2BytesR70(wordDocData, summaryData []byte) []byte {
	// 512-byte sectors (secShift=9), 64-byte mini sectors (miniShift=6)
	// Sector 0: FAT
	// Sector 1: Directory (Root Entry + WordDocument + \x05SummaryInformation)
	// Sector 2: MiniFAT
	// Sector 3: MiniStream container (holding SummaryInformation)
	// Sector 4+: WordDocument stream (must be >= 4096 bytes so >= miniCutoff)
	const secSize = 512
	const miniCutoff = 4096
	wdSectors := (len(wordDocData) + secSize - 1) / secSize
	if wdSectors < 1 {
		wdSectors = 1
	}
	totalSectors := 4 + wdSectors
	buf := make([]byte, (1+totalSectors)*secSize)

	// Header
	copy(buf[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(buf[30:32], 9)          // secShift = 9 (512B)
	binary.LittleEndian.PutUint16(buf[32:34], 6)          // miniShift = 6 (64B)
	binary.LittleEndian.PutUint32(buf[48:52], 1)          // firstDirSec = 1
	binary.LittleEndian.PutUint32(buf[56:60], miniCutoff) // miniCutoff = 4096
	binary.LittleEndian.PutUint32(buf[60:64], 2)          // firstMiniFATSec = 2
	binary.LittleEndian.PutUint32(buf[72:76], 0)          // numDIFAT
	binary.LittleEndian.PutUint32(buf[76:80], 0)          // DIFAT[0] = sector 0
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(buf[76+i*4:80+i*4], 0xFFFFFFFF)
	}

	writeDirEntry := func(slot int, name string, objType byte, startSec uint32, sz uint32) {
		base := (1+1)*secSize + slot*128
		u16 := utf16.Encode([]rune(name + "\x00"))
		for i, c := range u16 {
			binary.LittleEndian.PutUint16(buf[base+i*2:base+i*2+2], c)
		}
		binary.LittleEndian.PutUint16(buf[base+64:base+66], uint16(len(u16)*2))
		buf[base+66] = objType
		binary.LittleEndian.PutUint32(buf[base+116:base+120], startSec)
		binary.LittleEndian.PutUint32(buf[base+120:base+124], sz)
	}

	// FAT sector 0
	fatOff := (1 + 0) * secSize
	fatWrite := func(sec int, next uint32) {
		binary.LittleEndian.PutUint32(buf[fatOff+sec*4:fatOff+sec*4+4], next)
	}
	fatWrite(0, 0xFFFFFFFD) // FATSECT
	fatWrite(1, 0xFFFFFFFE) // ENDOFCHAIN (dir)
	fatWrite(2, 0xFFFFFFFE) // ENDOFCHAIN (miniFAT)
	fatWrite(3, 0xFFFFFFFE) // ENDOFCHAIN (miniStream)
	for i := 0; i < wdSectors; i++ {
		if i == wdSectors-1 {
			fatWrite(4+i, 0xFFFFFFFE)
		} else {
			fatWrite(4+i, uint32(4+i+1))
		}
	}

	// MiniFAT sector 2 (for 2 mini-sectors)
	mfOff := (1 + 2) * secSize
	binary.LittleEndian.PutUint32(buf[mfOff+0:mfOff+4], 1)
	binary.LittleEndian.PutUint32(buf[mfOff+4:mfOff+8], 0xFFFFFFFE)

	// MiniStream in sector 3
	msOff := (1 + 3) * secSize
	copy(buf[msOff:msOff+len(summaryData)], summaryData)

	// WordDocument in sectors 4..
	wdOff := (1 + 4) * secSize
	copy(buf[wdOff:wdOff+len(wordDocData)], wordDocData)

	// Directory entries in sector 1
	writeDirEntry(0, "Root Entry", 5, 3, uint32(secSize))
	writeDirEntry(1, "WordDocument", 2, 4, uint32(len(wordDocData)))
	writeDirEntry(2, "\x05SummaryInformation", 2, 0, uint32(len(summaryData)))
	writeDirEntry(3, "IgnoredStream", 2, 0, 10)

	return buf
}

func TestRound70Cov_AdminOps_ModulesIngest(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. adjustSynonymReloadShardsLockedRound63
	var nilSrv *Server
	nilSrv.adjustSynonymReloadShardsLockedRound63("s1", nil)
	s.mu.Lock()
	s.indices[".hidden_sys"] = schema.CompileIndexSchema(s.dorisDB, ".hidden_sys", nil)
	s.indices["closed_syn"] = schema.CompileIndexSchema(s.dorisDB, "closed_syn", nil)
	s.closedIndices["closed_syn"] = true
	s.indices["open_syn"] = schema.CompileIndexSchema(s.dorisDB, "open_syn", nil)
	detailsAny := map[string]any{
		"reload_details": []any{
			nil,
			map[string]any{"index": "open_syn"},
			map[string]any{"index": "extra_syn_a"},
		},
	}
	s.adjustSynonymReloadShardsLockedRound63("s1", detailsAny)
	if detailsAny["_shards"] == nil {
		t.Fatalf("expected _shards populated on detailsAny")
	}
	detailsTyped := map[string]any{
		"reload_details": []map[string]any{
			{"index": ""},
			{"index": "extra_syn_b"},
		},
	}
	s.adjustSynonymReloadShardsLockedRound63("s1", detailsTyped)
	if detailsTyped["_shards"] == nil {
		t.Fatalf("expected _shards populated on detailsTyped")
	}
	s.mu.Unlock()

	// 2. parseOLE2StreamsRound63
	if len(parseOLE2StreamsRound63([]byte("short"))) != 0 {
		t.Fatalf("expected empty map for short OLE2 buffer")
	}
	badShift := make([]byte, 512)
	binary.LittleEndian.PutUint16(badShift[30:32], 3) // invalid secShift < 7
	if len(parseOLE2StreamsRound63(badShift)) != 0 {
		t.Fatalf("expected empty map for bad secShift")
	}
	noFAT := make([]byte, 512)
	binary.LittleEndian.PutUint16(noFAT[30:32], 9)
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(noFAT[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	if len(parseOLE2StreamsRound63(noFAT)) != 0 {
		t.Fatalf("expected empty map for empty FAT")
	}
	wdBytes := bytes.Repeat([]byte("W"), 4200)
	sumBytes := []byte("summary-meta-bytes-r70")
	oleRaw := buildMinimalOLE2BytesR70(wdBytes, sumBytes)
	streams := parseOLE2StreamsRound63(oleRaw)
	if !bytes.Equal(streams["WordDocument"], wdBytes) {
		t.Fatalf("WordDocument mismatch: got len %d, want %d", len(streams["WordDocument"]), len(wdBytes))
	}
	if !bytes.Equal(streams["\x05SummaryInformation"], sumBytes) {
		t.Fatalf("SummaryInformation mismatch: got %q, want %q", streams["\x05SummaryInformation"], sumBytes)
	}

	// 3. serveDownsampleIndexRound63
	callDS := func(method, src, dst, body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/"+src+"/_downsample/"+dst, strings.NewReader(body))
		s.serveDownsampleIndexRound63(rec, req, src, dst)
		return rec.Code
	}
	if code := callDS(http.MethodGet, "a", "b", `{}`); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _downsample, got %d", code)
	}
	if code := callDS(http.MethodPost, "a", "", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty target, got %d", code)
	}
	if code := callDS(http.MethodPost, "a", "INVALID_UPPER", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid target name, got %d", code)
	}
	if code := callDS(http.MethodPost, "a", "dst_1", `{"fixed_interval":"0s"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on zero fixed_interval, got %d", code)
	}
	if code := callDS(http.MethodPost, "missing_src_ds", "dst_1", `{"fixed_interval":"1m"}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing source, got %d", code)
	}

	// Create TSDB source index for downsample
	st, _, _, raw := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_src", `{
		"settings":{
			"index.mode":"time_series",
			"index.routing_path":["host"],
			"index.lifecycle.name":"keep_it",
			"index":{"mode":"time_series","number_of_shards":1,"blocks.write":false}
		},
		"mappings":{"properties":{
			"@timestamp":{"type":"date","meta":{"fixed_interval":"1m"}},
			"host":{"type":"keyword","time_series_dimension":true},
			"env":{"type":"keyword","time_series_dimension":true},
			"cpu":{"type":"double","time_series_metric":"gauge"},
			"reqs":{"type":"long","time_series_metric":"counter"},
			"region":{"type":"keyword"}
		}}
	}`, nil)
	if st != 200 {
		t.Fatalf("create r70_ds_src failed: %d %s", st, raw)
	}
	dsDocs := []string{
		`{"@timestamp":"2026-01-01T00:01:00Z","host":"h1","cpu":10.5,"reqs":100,"region":"us"}`,
		`{"@timestamp":"2026-01-01T00:02:00Z","host":"h1","cpu":20.5,"reqs":150,"region":"eu","_doc_count":2}`,
	}
	for i, d := range dsDocs {
		st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_ds_src/_doc?refresh=true", d, nil)
		if st >= 300 {
			t.Fatalf("index ds doc %d failed: %d %s", i, st, raw)
		}
	}
	// Collision with existing index
	if code := callDS(http.MethodPost, "r70_ds_src", "r70_ds_src", `{"fixed_interval":"5m"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on target == src, got %d", code)
	}
	// Interval <= source prevFixedInterval (1m) and non-multiple (90s)
	if code := callDS(http.MethodPost, "r70_ds_src", "r70_ds_dst_bad1", `{"fixed_interval":"1m"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when interval <= prev, got %d", code)
	}
	if code := callDS(http.MethodPost, "r70_ds_src", "r70_ds_dst_bad2", `{"fixed_interval":"90s"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when interval not multiple of prev, got %d", code)
	}
	// Failed-downsample fixture
	if code := callDS(http.MethodPost, "r70_ds_src", "failed-downsample-dst", `{"fixed_interval":"5m"}`); code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on failed-downsample fixture, got %d", code)
	}
	// Valid downsample!
	if code := callDS(http.MethodPost, "r70_ds_src", "r70_ds_dst_5m", `{"fixed_interval":"5m"}`); code != http.StatusOK {
		t.Fatalf("expected 200 on valid downsample, got %d", code)
	}
	// Second-level downsample on r70_ds_dst_5m (exercises pre-aggregated gauge min/max/sum/value_count merging!)
	if code := callDS(http.MethodPost, "r70_ds_dst_5m", "r70_ds_dst_15m", `{"fixed_interval":"15m"}`); code != http.StatusOK {
		t.Fatalf("expected 200 on second-level downsample, got %d", code)
	}
	// Non-TSDB index in ES 8 mode
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_non_tsdb", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, nil)
	s.SetTargetESVersion("8.15.0")
	if code := callDS(http.MethodPost, "r70_non_tsdb", "r70_non_tsdb_dst", `{"fixed_interval":"5m"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-TSDB index in ES8 mode, got %d", code)
	}
	s.explicitTargetESVerAtomic.Store(false)
	s.explicitTargetESVersion = false

	// 4. resolveAuthorizedTermsEnumTargetsAndFiltersR66
	if tgts, _ := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(nil, "", nil, nil, "f"); tgts != nil {
		t.Fatalf("expected nil on nil req")
	}
	// Setup proxy auth + security users/roles + filtered aliases
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpw"
	s.apiKey = "testkey"
	s.authMu.Unlock()
	s.mu.Lock()
	s.indices["r70_te_1"] = schema.CompileIndexSchema(s.dorisDB, "r70_te_1", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}},
	})
	s.aliases["r70_al_a"] = []string{"r70_te_1"}
	s.aliases["r70_al_b"] = []string{"r70_te_1"}
	s.aliases["r70_al_unfiltered"] = []string{"r70_te_1"}
	s.aliasMeta["r70_al_a"] = map[string]AliasMetadata{"r70_te_1": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "a"}}}}}
	s.aliasMeta["r70_al_b"] = map[string]AliasMetadata{"r70_te_1": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "b"}}}}}
	s.securityUsers = map[string]map[string]any{
		"te_user": {"password": "pw", "roles": []any{"te_role"}},
	}
	s.securityRoles = map[string]map[string]any{
		"te_role": {
			"indices": []any{
				map[string]any{
					"names":      []any{"r70_al_a", "r70_al_b"},
					"privileges": []any{"read"},
				},
			},
		},
	}
	s.mu.Unlock()

	// No auth header with inbound proxy auth configured -> nil
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/r70_te_1/_terms_enum", nil)
	if tgts, _ := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(reqNoAuth, "r70_te_1", []string{"r70_te_1"}, nil, "tag"); tgts != nil {
		t.Fatalf("expected nil when no auth header and proxy auth enabled")
	}
	// Basic auth matching proxy basicAuthUser (not in securityUsers)
	reqProxyBasic := httptest.NewRequest(http.MethodPost, "/r70_te_1/_terms_enum", nil)
	reqProxyBasic.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("elastic:adminpw")))
	if tgts, _ := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(reqProxyBasic, "r70_te_1", []string{"r70_te_1"}, nil, "tag"); len(tgts) != 1 {
		t.Fatalf("expected 1 target for proxy basic auth, got %v", tgts)
	}
	// Bearer/ApiKey matching s.apiKey
	reqApiKey := httptest.NewRequest(http.MethodPost, "/r70_te_1/_terms_enum", nil)
	reqApiKey.Header.Set("Authorization", "ApiKey testkey")
	if tgts, _ := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(reqApiKey, "r70_te_1", []string{"r70_te_1"}, nil, "tag"); len(tgts) != 1 {
		t.Fatalf("expected 1 target for proxy ApiKey auth, got %v", tgts)
	}
	// User authorized only via filtered aliases `r70_al_*,-r70_al_excl` -> combines Bool.Should filter!
	reqAliasUser := httptest.NewRequest(http.MethodPost, "/r70_al_*,-r70_al_excl/_terms_enum", nil)
	reqAliasUser.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("te_user:pw")))
	tgts, flts := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(reqAliasUser, "r70_al_*,-r70_al_excl", []string{"r70_te_1"}, nil, "tag")
	if len(tgts) != 1 || flts["r70_te_1"] == nil || flts["r70_te_1"].Bool == nil || len(flts["r70_te_1"].Bool.Should) != 2 {
		t.Fatalf("expected combined Bool.Should filter for two filtered aliases, got tgts=%v flts=%v", tgts, flts)
	}
	// Pre-resolved principal via context
	ctxSuper := context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "super_u",
		roles:    []string{"superuser"},
	})
	reqSuper := httptest.NewRequest(http.MethodPost, "/r70_te_1/_terms_enum", nil).WithContext(ctxSuper)
	if tgts, _ := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(reqSuper, "r70_te_1", []string{"r70_te_1"}, nil, "tag"); len(tgts) != 1 {
		t.Fatalf("expected superuser principal allowed, got %v", tgts)
	}
}

// ============================================================================
// 4. round61_server_crud_indices.go: probeEndpointCapabilityR61Admin,
//    handlePutMappingR61CRUD, handleDeleteIndexR61CRUD,
//    handleIndexAliasByNameR61CRUD, filterScrollHitsBySnapshotSeqNoR61CRUD,
//    ensureWritableIndexSchemaWithDocsErrR61CRUD,
//    shredDocumentAndPersistAutoDimsR61CRUD, checkByQueryConflictSafeR61CRUD,
//    aggsReferenceIDFieldR61CRUD
// ============================================================================

func TestRound70Cov_AdminOps_CRUDAndIndices(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. probeEndpointCapabilityR61Admin
	if s.probeEndpointCapabilityR61Admin("GET", "/", nil, []string{"serverless"}) {
		t.Fatalf("expected false for unsupported cap")
	}
	if !s.probeEndpointCapabilityR61Admin("", "", nil, nil) {
		t.Fatalf("expected true for empty method/path")
	}
	if s.probeEndpointCapabilityR61Admin("PATCH", "/", nil, nil) {
		t.Fatalf("expected false for PATCH method")
	}
	if s.probeEndpointCapabilityR61Admin("DELETE", "/_capabilities", nil, nil) {
		t.Fatalf("expected false for DELETE /_capabilities")
	}
	if s.probeEndpointCapabilityR61Admin("GET", "/_capabilities", []string{"bad_param_r70"}, nil) {
		t.Fatalf("expected false for disallowed /_capabilities param")
	}
	if !s.probeEndpointCapabilityR61Admin("GET", "_capabilities", nil, nil) {
		t.Fatalf("expected true for valid _capabilities")
	}
	if s.probeEndpointCapabilityR61Admin("GET", "/_search", []string{"unknown"}, nil) {
		t.Fatalf("expected false for unknown param")
	}
	s.SetTargetESVersion("8.15.0")
	if s.probeEndpointCapabilityR61Admin("GET", "/_search", []string{"include_type_name"}, nil) {
		t.Fatalf("expected false for include_type_name in ES8 mode")
	}

	// 2. handlePutMappingR61CRUD
	st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, nil)
	if st != 200 {
		t.Fatalf("create r70_crud_1 failed: %d", st)
	}
	// ES8 path type rejected
	reqPathType := httptest.NewRequest(http.MethodPut, "/r70_crud_1/_mapping/mytype", strings.NewReader(`{}`))
	reqPathType.SetPathValue("index", "r70_crud_1")
	reqPathType.SetPathValue("type", "mytype")
	recPT := httptest.NewRecorder()
	s.handlePutMappingR61CRUD(recPT, reqPathType)
	if recPT.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ES8 path type, got %d", recPT.Code)
	}
	// ES7 include_type_name=true edge cases
	s.SetTargetESVersion("7.17.0")
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping?include_type_name=true", ``, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty body with include_type_name=true, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping?include_type_name=true", `{bad-json`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad json, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping?include_type_name=true", `{"_badtype":{"properties":{"x":{"type":"keyword"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _badtype, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping?include_type_name=true", `{"_doc":"not_a_map"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on non-map type wrapper, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping?include_type_name=true", `{"properties":{"x":{"type":"keyword"}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 when mapping type is missing, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping?include_type_name=true", `{"_doc":null}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on {_doc: null}, got %d", st)
	}
	// ES7 without include_type_name wrapping _doc
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping", `{"_doc":{"properties":{"y":{"type":"keyword"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on ES7 _doc without include_type_name, got %d", st)
	}
	// Reset to ES8 mode
	s.SetTargetESVersion("8.15.0")
	// Wildcard matching 0 indices with allow_no_indices=true -> 200
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/nonexistent_wild_*/_mapping?allow_no_indices=true", `{"properties":{"x":{"type":"keyword"}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on allow_no_indices=true empty wildcard, got %d", st)
	}
	// Unknown index -> 404
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/missing_put_map/_mapping", `{"properties":{"x":{"type":"keyword"}}}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing index put mapping, got %d", st)
	}
	// Metadata-blocked index -> 403
	s.mu.Lock()
	if s.indexCustomSettings["r70_crud_1"] == nil {
		s.indexCustomSettings["r70_crud_1"] = make(map[string]any)
	}
	s.indexCustomSettings["r70_crud_1"]["blocks.metadata"] = "true"
	s.mu.Unlock()
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping", `{"properties":{"x":{"type":"keyword"}}}`, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on metadata-blocked put mapping, got %d", st)
	}
	s.mu.Lock()
	delete(s.indexCustomSettings["r70_crud_1"], "blocks.metadata")
	s.mu.Unlock()
	// Alias field pointing to missing target -> 400
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_mapping", `{"properties":{"al_bad":{"type":"alias","path":"no_such_target"}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid alias field target, got %d", st)
	}
	// TSDB mapping put errors (runtime shadowing, routing_path runtime, routing disabled, synthetic text)
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}
	}`, nil)
	if st != 200 {
		t.Fatalf("create r70_crud_tsdb failed: %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_tsdb/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB runtime shadowing routing_path, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_tsdb/_mapping", `{"_routing":{"required":true}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB _routing, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_tsdb/_mapping", `{"properties":{"msg":{"type":"text","store":false}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB unstored text without keyword subfield, got %d", st)
	}

	// 3. handleIndexAliasByNameR61CRUD
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_alias/r70_al_ok?expand_wildcards=badflag", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad expand_wildcards, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/missing_idx_r70/_alias/r70_al_ok", `{}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing index for alias, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_alias/INVALID_ALIAS", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid alias name, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_alias/r70_al_ok", `{bad`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid alias JSON, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_1/_alias/r70_crud_1", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 when alias name collides with index, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_tsdb/_alias/r70_tsdb_al", `{"routing":"r1"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB alias routing, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_crud_*/_alias/r70_al_ok", `{}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on PUT alias wildcard, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_crud_1/_alias/r70_al_ok", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on GET alias by name, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/r70_crud_1/_alias/no_such_alias", ``, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on DELETE missing alias, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/r70_crud_1/_alias/r70_al_*", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on DELETE alias wildcard, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPatch, "/r70_crud_1/_alias/r70_al_ok", ``, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH alias, got %d", st)
	}

	// 4. handleDeleteIndexR61CRUD
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/r70_crud_1?expand_wildcards=bad", ``, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad expand_wildcards in delete, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/r70_crud_1?allow_no_indices=notbool", ``, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad allow_no_indices in delete, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_all?expand_wildcards=none&allow_no_indices=false", ``, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on _all expand_wildcards=none allow_no_indices=false, got %d", st)
	}
	// Data stream active write index cannot be deleted directly
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/r70_ds_tpl", `{"index_patterns":["r70_del_ds*"],"data_stream":{}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_data_stream/r70_del_ds", ``, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/.ds-r70_del_ds-2026*", ``, nil)
	// Rollover or test non-write index deletion + hidden index deletion
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/r70_crud_1,-missing_excl", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 deleting r70_crud_1, got %d", st)
	}

	// 5. filterScrollHitsBySnapshotSeqNoR61CRUD
	if cnt, _ := s.filterScrollHitsBySnapshotSeqNoR61CRUD(nil, nil); cnt != 0 {
		t.Fatalf("expected 0 for nil resp")
	}
	if cnt, _ := s.filterScrollHitsBySnapshotSeqNoR61CRUD(map[string]any{}, nil); cnt != 0 {
		t.Fatalf("expected 0 for missing hits")
	}
	s.mu.Lock()
	if s.docSeqNos["idx_snap"] == nil {
		s.docSeqNos["idx_snap"] = make(map[string]int64)
	}
	s.docSeqNos["idx_snap"]["d1"] = 5
	s.docSeqNos["idx_snap"]["d2"] = 15
	s.mu.Unlock()
	respSliceMap := map[string]any{
		"hits": map[string]any{
			"max_score": 1.0,
			"hits": []map[string]any{
				{"_index": "idx_snap", "_id": "d1", "_version": 1},
				{"_index": "idx_snap", "_id": "d2", "_version": 1},
				{"_index": "untracked", "_id": "d3"},
				nil,
			},
		},
	}
	cnt, _ := s.filterScrollHitsBySnapshotSeqNoR61CRUD(respSliceMap, map[string]int64{"idx_snap": 10})
	if cnt != 1 {
		t.Fatalf("expected 1 kept hit for []map, got %d", cnt)
	}
	respSliceAny := map[string]any{
		"hits": map[string]any{
			"max_score": 1.0,
			"hits": []any{
				map[string]any{"_index": "idx_snap", "_id": "d2", "_version": 1},
			},
		},
	}
	cnt2, _ := s.filterScrollHitsBySnapshotSeqNoR61CRUD(respSliceAny, map[string]int64{"idx_snap": 10})
	if cnt2 != 0 || respSliceAny["hits"].(map[string]any)["max_score"] != nil {
		t.Fatalf("expected 0 kept hits and nil max_score, got cnt=%d", cnt2)
	}

	// 6. ensureWritableIndexSchemaWithDocsErrR61CRUD
	s.mu.Lock()
	s.indices["r70_empty_evolve"] = schema.CompileIndexSchema(s.dorisDB, "r70_empty_evolve", nil)
	s.indexCustomSettings["r70_empty_evolve"] = map[string]any{
		"index.mode":         "time_series",
		"index.routing_path": []any{"host"},
	}
	s.mu.Unlock()
	evolved, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r70_empty_evolve", []json.RawMessage{
		json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","tags":["a","b"]}`),
	})
	if err != nil || evolved == nil || evolved.IndexMode != "time_series" {
		t.Fatalf("expected evolved TSDB schema, got %+v err=%v", evolved, err)
	}
	// Dynamic runtime template + pipelines + aliases
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/r70_dyn_rt_tpl", `{
		"index_patterns":["r70_dyn_rt_*"],
		"template":{
			"settings":{"index.default_pipeline":"_none","index.final_pipeline":"_none","index.number_of_shards":1},
			"aliases":{"r70_dyn_rt_alias":{}},
			"mappings":{"dynamic":"runtime"}
		}
	}`, nil)
	dynRT, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r70_dyn_rt_1", []json.RawMessage{
		json.RawMessage(`{"dyn_f":"hello"}`),
	})
	if err != nil || dynRT == nil {
		t.Fatalf("expected dyn runtime schema, got err=%v", err)
	}

	// 7. shredDocumentAndPersistAutoDimsR61CRUD
	autoSch := schema.CompileIndexSchema(s.dorisDB, "r70_autodims", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector"},
		},
	})
	s.mu.Lock()
	s.indices["r70_autodims"] = autoSch
	s.mu.Unlock()
	if _, err := s.shredDocumentAndPersistAutoDimsR61CRUD(context.Background(), "r70_autodims", autoSch, "1", 1, false, json.RawMessage(`{bad`)); err == nil {
		t.Fatalf("expected error on bad JSON payload")
	}
	shredded, err := s.shredDocumentAndPersistAutoDimsR61CRUD(context.Background(), "r70_autodims", autoSch, "1", 1, false, json.RawMessage(`{"vec":[0.1,0.2,0.3]}`))
	if err != nil || len(shredded) == 0 {
		t.Fatalf("unexpected shredDocumentAndPersistAutoDimsR61CRUD err=%v len=%d", err, len(shredded))
	}

	// 8. checkByQueryConflictSafeR61CRUD
	if skip, conf, _ := (*Server)(nil).checkByQueryConflictSafeR61CRUD("x", "1", nil, nil); skip || conf {
		t.Fatalf("expected false,false for nil server")
	}
	if skip, conf, _ := s.checkByQueryConflictSafeR61CRUD("no_idx", "1", nil, nil); skip || conf {
		t.Fatalf("expected false,false for untracked doc")
	}
	s.mu.Lock()
	s.docVersions["r70_byq"] = map[string]int64{"d_unref": 1, "d_live": 2}
	s.unrefreshedDocs["r70_byq"] = map[int]map[string]unrefreshedDocState{
		0: {
			"d_unref": {existedBefore: false},
			"d_live":  {existedBefore: true},
		},
	}
	s.indexCustomSettings["r70_byq"] = map[string]any{"index.refresh_interval": "-1"}
	s.mu.Unlock()
	skip, conf, _ := s.checkByQueryConflictSafeR61CRUD("r70_byq", "d_unref", nil, nil)
	if !skip || conf {
		t.Fatalf("expected skip=true, conf=false for refresh_interval=-1 unrefreshed new doc, got %v,%v", skip, conf)
	}
	s.mu.Lock()
	delete(s.indexCustomSettings["r70_byq"], "index.refresh_interval")
	s.mu.Unlock()
	skip, conf, _ = s.checkByQueryConflictSafeR61CRUD("r70_byq", "d_unref", nil, map[string]map[string]int64{"r70_byq": {"d_unref": 1}})
	if skip || conf {
		t.Fatalf("expected false,false when liveSnapVersions matches, got %v,%v", skip, conf)
	}

	// 9. aggsReferenceIDFieldR61CRUD
	if !aggsReferenceIDFieldR61CRUD(map[string]esast.AggSpec{
		"a": {RareTerms: &esast.RareTermsAggSpec{Field: "_id"}},
	}) {
		t.Fatalf("expected true for RareTerms on _id")
	}
	if !aggsReferenceIDFieldR61CRUD(map[string]esast.AggSpec{
		"a": {MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "_id"}}}},
	}) {
		t.Fatalf("expected true for MultiTerms on _id")
	}
	if !aggsReferenceIDFieldR61CRUD(map[string]esast.AggSpec{
		"a": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"s": {Terms: &esast.TermsAggSpec{Field: "_id"}}}}}},
	}) {
		t.Fatalf("expected true for Composite on _id")
	}
	if !aggsReferenceIDFieldR61CRUD(map[string]esast.AggSpec{
		"a": {Filter: &esast.Query{}, Aggs: map[string]esast.AggSpec{"sub": {Terms: &esast.TermsAggSpec{Field: "_id"}}}},
	}) {
		t.Fatalf("expected true for SubAggs on _id")
	}
	if aggsReferenceIDFieldR61CRUD(map[string]esast.AggSpec{
		"a": {Terms: &esast.TermsAggSpec{Field: "status"}},
	}) {
		t.Fatalf("expected false when _id is not referenced")
	}
}

// ============================================================================
// 5. round61_tasks_ingest.go: validateBulkDeprecatedParamsRound61,
//    validateReindexPreflightRound61, executeRemoteReindexRound61
// ============================================================================

func TestRound70Cov_AdminOps_TasksReindexAndBulk(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. validateBulkDeprecatedParamsRound61
	s.SetTargetESVersion("7.17.0")
	if st, _, _ := s.validateBulkDeprecatedParamsRound61(httptest.NewRequest(http.MethodPost, "/idx/mytype/_bulk", nil), []byte("")); st != 0 {
		t.Fatalf("expected 0 in ES7 mode, got %d", st)
	}
	s.SetTargetESVersion("8.15.0")
	if st, _, _ := s.validateBulkDeprecatedParamsRound61(httptest.NewRequest(http.MethodPost, "/idx/mytype/_bulk", nil), []byte("")); st != 400 {
		t.Fatalf("expected 400 for /{idx}/{type}/_bulk in ES8, got %d", st)
	}
	if st, _, _ := s.validateBulkDeprecatedParamsRound61(httptest.NewRequest(http.MethodPost, "/_bulk?type=_doc", nil), []byte("")); st != 400 {
		t.Fatalf("expected 400 for ?type= in ES8, got %d", st)
	}
	if st, _, _ := s.validateBulkDeprecatedParamsRound61(httptest.NewRequest(http.MethodPost, "/_bulk", nil), []byte("{\"index\":{\"retry_on_conflict\":2}}\n{\"a\":1}\n")); st != 400 {
		t.Fatalf("expected 400 for retry_on_conflict on index op, got %d", st)
	}
	if st, _, _ := s.validateBulkDeprecatedParamsRound61(httptest.NewRequest(http.MethodPost, "/_bulk", nil), []byte("{\"index\":{\"bad_key\":1}}\n{\"a\":1}\n")); st != 400 {
		t.Fatalf("expected 400 for unknown action key, got %d", st)
	}
	validBulk := "{\"delete\":{\"_index\":\"i\",\"_id\":\"1\"}}\n\n{not-json\n{\"update\":{\"_index\":\"i\",\"_id\":\"2\",\"retry_on_conflict\":3}}\n\n{\"doc\":{\"a\":1}}\n"
	if st, _, _ := s.validateBulkDeprecatedParamsRound61(httptest.NewRequest(http.MethodPost, "/_bulk", nil), []byte(validBulk)); st != 0 {
		t.Fatalf("expected 0 for valid bulk lines, got %d", st)
	}

	// 2. validateReindexPreflightRound61
	preflightCases := []struct {
		query string
		body  string
	}{
		{"?wait_for_completion=maybe", `{"source":{"index":"a"},"dest":{"index":"b"}}`},
		{"?scroll=bad_dur", `{"source":{"index":"a"},"dest":{"index":"b"}}`},
		{"?timeout=bad_dur", `{"source":{"index":"a"},"dest":{"index":"b"}}`},
		{"?conflicts=invalid", `{"source":{"index":"a"},"dest":{"index":"b"}}`},
		{"?scroll_size=abc", `{"source":{"index":"a"},"dest":{"index":"b"}}`},
		{"?scroll_size=0", `{"source":{"index":"a"},"dest":{"index":"b"}}`},
		{"", ""},
		{"", "null"},
		{"", "{bad"},
		{"", `{"unknown_top":1}`},
		{"", `{"conflicts":123,"source":{"index":"a"},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","from":0},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","stored_fields":["x"]},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","bad_src_key":1},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","_source":false},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","size":1.5},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","size":"abc"},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","size":0},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a"},"dest":{"index":"b","bad_dst":1}}`},
		{"", `{"source":{"index":"a"},"dest":{"index":"b","op_type":"bad"}}`},
		{"", `{"source":{"index":"a"},"dest":{"index":"b","version_type":"bad"}}`},
		{"", `{"source":{"index":"a"}}`},
		{"", `{"source":{"index":"a"},"dest":{}}`},
		{"", `{"dest":{"index":"b"}}`},
		{"", `{"source":{},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","remote":"not_obj"},"dest":{"index":"b"}}`},
		{"", `{"slices":2,"source":{"index":"a","remote":{"host":"http://127.0.0.1:9200"}},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","remote":{"host":""}},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","remote":{"host":"http://127.0.0.1:9200","bad_rem":1}},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","remote":{"host":"http://127.0.0.1:9200","socket_timeout":"not_dur"}},"dest":{"index":"b"}}`},
		{"", `{"source":{"index":"a","remote":{"host":"http://unlisted.example.com:9200"}},"dest":{"index":"b"}}`},
	}
	for i, tc := range preflightCases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_reindex"+tc.query, nil)
		_, _, _, _, _, _, st, _, _ := s.validateReindexPreflightRound61(rec, req, []byte(tc.body))
		if st == 0 {
			t.Fatalf("case %d expected non-zero preflight error for query=%q body=%q", i, tc.query, tc.body)
		}
	}
	// Valid preflight with source.sort deprecation warning
	s.SetRemoteReindexWhitelistForTest("127.0.0.1:*")
	s.SetRemoteReindexAllowPrivateIPs(true)
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "/_reindex", nil)
	_, _, _, _, _, _, st, _, _ := s.validateReindexPreflightRound61(recOK, reqOK, []byte(`{
		"source":{"index":["a"],"sort":{"@timestamp":"desc"},"size":"10","remote":{"host":"http://127.0.0.1:9200","socket_timeout":"5s"}},
		"dest":{"index":"b"}
	}`))
	if st != 0 || recOK.Header().Get("Warning") == "" {
		t.Fatalf("expected valid preflight with Warning header, got st=%d warn=%q", st, recOK.Header().Get("Warning"))
	}

	// 3. executeRemoteReindexRound61 using httptest.NewServer
	var remoteMode atomic.Int32 // 0=multi-page docs, 1=empty hits, 2=http500, 3=redirect, 4=badjson
	var pageNum atomic.Int32
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/_search/scroll":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"succeeded":true}`))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			pageNum.Store(1)
			switch remoteMode.Load() {
			case 1:
				_, _ = w.Write([]byte(`{"_scroll_id":"sc1","hits":{"hits":[]}}`))
			case 2:
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":{"type":"remote_err","reason":"upstream failed"}}`))
			case 3:
				w.Header().Set("Location", "http://127.0.0.1:1/redir")
				w.WriteHeader(http.StatusFound)
			case 4:
				_, _ = w.Write([]byte(`{not-json`))
			default:
				_, _ = w.Write([]byte(`{"_scroll_id":"sc1","hits":{"hits":[
					{"_id":"d1","_version":2,"_routing":"r1","_source":{"msg":"one"}},
					{"_id":"d2","_version":2,"_parent":"p1","_source":{"msg":"noop_me"}},
					{"_id":"d3","_version":2,"_source":{"msg":"del_me"}}
				]}}`))
			}
		case r.URL.Path == "/_search/scroll":
			if pageNum.Add(1) == 2 {
				_, _ = w.Write([]byte(`{"_scroll_id":"sc2","hits":{"hits":[
					{"_id":"d4","_version":1,"_source":{"msg":"page2"}}
				]}}`))
			} else {
				_, _ = w.Write([]byte(`{"_scroll_id":"sc2","hits":{"hits":[]}}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer remoteSrv.Close()

	// Create dest pipeline & closed index check
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_ingest/pipeline/r70_rem_pipe", `{"processors":[{"set":{"field":"piped","value":true}}]}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_rem_closed", `{}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_rem_closed/_close", ``, nil)

	// Closed dest -> 400
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_rem_closed"}}`, remoteSrv.URL), nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on closed dest, got %d", st)
	}
	// Remote error propagation (502, redirect, bad json)
	remoteMode.Store(2)
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_rem_err"}}`, remoteSrv.URL), nil)
	if st != http.StatusBadGateway {
		t.Fatalf("expected 502 from remote error, got %d", st)
	}
	remoteMode.Store(3)
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_rem_err"}}`, remoteSrv.URL), nil)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on remote redirect, got %d", st)
	}
	remoteMode.Store(4)
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q}},"dest":{"index":"r70_rem_err"}}`, remoteSrv.URL), nil)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on remote bad json, got %d", st)
	}

	// Empty remote hits creates dest schema
	remoteMode.Store(1)
	st, _, parsed, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"index":"src","remote":{"host":%q,"username":"u","password":"p","headers":{"X-Custom":"v","Host":"blocked"}}},"dest":{"index":"r70_rem_empty"}}`, remoteSrv.URL), nil)
	if st != http.StatusOK || parsed == nil {
		t.Fatalf("expected 200 on empty remote reindex, got %d %s", st, raw)
	}

	// Multi-page remote reindex with script (noop, delete, update), pipeline, dest.routing
	remoteMode.Store(0)
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{
		"source":{"index":"src","size":3,"routing":"sr","query":{"match_all":{}},"_source":true,"remote":{"host":%q}},
		"dest":{"index":"r70_rem_dest","pipeline":"r70_rem_pipe","routing":"=fixed_r","version_type":"external"},
		"script":{"source":"if (ctx._source.msg == 'noop_me') { ctx.op = 'noop'; } else if (ctx._source.msg == 'del_me') { ctx.op = 'delete'; } else { ctx._source.extra = 'yes'; }"}
	}`, remoteSrv.URL), nil)
	if st != http.StatusOK || parsed == nil {
		t.Fatalf("expected 200 on multi-page scripted remote reindex, got %d %s", st, raw)
	}
	// Version conflict abort on op_type=create and version_type=external
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{
		"source":{"index":"src","size":3,"remote":{"host":%q}},
		"dest":{"index":"r70_rem_dest","op_type":"create"}
	}`, remoteSrv.URL), nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 conflict on op_type=create, got %d %s", st, raw)
	}
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{
		"source":{"index":"src","size":3,"remote":{"host":%q}},
		"dest":{"index":"r70_rem_dest","version_type":"external"}
	}`, remoteSrv.URL), nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 conflict on version_type=external, got %d %s", st, raw)
	}
	// wait_for_completion=false launches async task
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex?wait_for_completion=false", fmt.Sprintf(`{
		"conflicts":"proceed",
		"max_docs":2,
		"source":{"index":"src","remote":{"host":%q}},
		"dest":{"index":"r70_rem_dest","routing":"discard"}
	}`, remoteSrv.URL), nil)
	if st != http.StatusOK || parsed["task"] == nil {
		t.Fatalf("expected 200 async task on remote reindex, got %d %s", st, raw)
	}
	if taskID, _ := parsed["task"].(string); taskID != "" {
		// Poll async task completion without sleeping
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			stT, _, pT, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_tasks/"+taskID, ``, nil)
			if stT == 200 {
				if done, _ := pT["completed"].(bool); done {
					break
				}
			}
		}
	}
}

// ============================================================================
// 6. round61_admin_cat_stats.go, round58_features.go, round62_admin_features.go
// ============================================================================

func TestRound70Cov_AdminOps_CatStatsTemplatesAndAdmin(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. computeIndexUncommittedTranslogRound61
	if _, _, sb, ub := computeIndexUncommittedTranslogRound61(s, "missing", nil); sb != 55 || ub != 55 {
		t.Fatalf("expected 55,55 for nil liveStats, got %d,%d", sb, ub)
	}
	live := &indexLiveStats{}
	live.indexTotal.Store(3)
	live.flushTotal.Store(2)
	s.mu.Lock()
	s.indexCustomSettings["r70_sd_off"] = map[string]any{
		"soft_deletes.enabled":    "false",
		"translog.retention.size": "-1",
	}
	s.mu.Unlock()
	ops, uncomm, sb, ub := computeIndexUncommittedTranslogRound61(s, "r70_sd_off", live)
	if ops != 0 || uncomm != 0 || sb != 55 || ub != 19 {
		t.Fatalf("expected 0,0,55,19 for trimmed soft_deletes, got %d,%d,%d,%d", ops, uncomm, sb, ub)
	}
	live.indexTotal.Store(5)
	ops, uncomm, _, _ = computeIndexUncommittedTranslogRound61(s, "r70_sd_off", live)
	if ops != 5 || uncomm != 2 {
		t.Fatalf("expected 5,2 after additional writes, got %d,%d", ops, uncomm)
	}
	live.flushTotal.Store(3)
	s.mu.Lock()
	delete(s.indexCustomSettings["r70_sd_off"], "translog.retention.size")
	s.mu.Unlock()
	ops, uncomm, _, ub = computeIndexUncommittedTranslogRound61(s, "r70_sd_off", live)
	if ops != 5 || uncomm != 0 || ub != 19 {
		t.Fatalf("expected 5,0,19 after flush without trim, got %d,%d,%d", ops, uncomm, ub)
	}

	// 2. handleFieldCapsRound61
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_fc_1", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"runtime":{"rt_comp":{"type":"composite","fields":{"sub_kw":{"type":"keyword"},"sub_txt":{"type":"text"}}}},
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true,"meta":{"unit":"name"}},
				"cpu":{"type":"double","time_series_metric":"gauge"},
				"msg":{"type":"match_only_text"},
				"sug":{"type":"search_as_you_type"},
				"host_alias":{"type":"alias","path":"host"},
				"bad_alias":{"type":"alias","path":""},
				"nested_grp":{"type":"nested","properties":{"n_id":{"type":"keyword"}}},
				"obj_grp":{"type":"object","properties":{"o_num":{"type":"long"}}}
			}
		}
	}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_fc_2", `{
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"type":"keyword"},
			"cpu":{"type":"double"},
			"extra_bool":{"type":"boolean"},
			"extra_f":{"type":"float"}
		}}
	}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_1/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0,"msg":"hi","nested_grp":{"n_id":"n1"},"obj_grp":{"o_num":5}}`, nil)

	// HEAD & bad params & errors
	st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodHead, "/r70_fc_1/_field_caps", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD _field_caps, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_1/_field_caps?include_empty_fields=bad", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad include_empty_fields, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_1/_field_caps", `{"runtime_mappings":{"bad":{"type":"keyword","script":{"lang":"js","source":"1"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsupported script lang, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_1/_field_caps", `{"runtime_mappings":{"bad":{"type":"keyword","script":{"source":"emit(;;;"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid painless script, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_1/_field_caps?types=bogus_type", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bogus type filter, got %d", st)
	}
	// Rich query: negative-only pattern, include_empty_fields=false, include_unmapped=true, index_filter, runtime_mappings
	st, _, parsed, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_1,r70_fc_2/_field_caps", `{
		"fields":["*","completely_unmapped_field"],
		"include_empty_fields":false,
		"include_unmapped":true,
		"index_filter":{"range":{"@timestamp":{"gte":"2026-01-01T00:00:00Z"}}},
		"runtime_mappings":{"rt_req":{"type":"composite","fields":{"k":{"type":"keyword"}}}}
	}`, nil)
	if st != http.StatusOK || parsed["fields"] == nil {
		t.Fatalf("expected 200 on rich _field_caps, got %d %s", st, raw)
	}
	// With include_empty_fields=true & types/filters
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/-r70_fc_2/_field_caps?fields=*&types=keyword,double,%2Bmetadata,-runtime", `{
		"include_empty_fields":true,
		"include_unmapped":true
	}`, nil)
	if st != http.StatusOK || parsed == nil {
		t.Fatalf("expected 200 on negative-only _field_caps, got %d %s", st, raw)
	}

	// 3. ensureESCompatHeaders
	var nilW http.ResponseWriter
	ensureESCompatHeaders(nilW, nil)
	hdrCases := []struct {
		accept string
		ct     string
		wantCT string
	}{
		{"application/vnd.opensearch+json; compatible-with=2", "", "application/vnd.opensearch+json; compatible-with=2"},
		{"application/vnd.opensearch+json", "", "application/vnd.opensearch+json; charset=UTF-8"},
		{"application/vnd.elasticsearch+json; compatible-with=8", "", "application/vnd.elasticsearch+json; compatible-with=8"},
		{"application/json", "", "application/json; charset=UTF-8"},
		{"", "application/vnd.opensearch+json; compatible-with=2", "application/vnd.opensearch+json; compatible-with=2"},
		{"", "application/vnd.opensearch+json", "application/vnd.opensearch+json; charset=UTF-8"},
		{"", "application/vnd.elasticsearch+json; compatible-with=9", "application/vnd.elasticsearch+json; compatible-with=9"},
		{"", "application/vnd.elasticsearch+json; compatible-with=8", "application/vnd.elasticsearch+json; compatible-with=8"},
		{"", "application/vnd.elasticsearch+json; compatible-with=7", "application/vnd.elasticsearch+json; compatible-with=7"},
	}
	for _, hc := range hdrCases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Opaque-Id", "op1")
		req.Header.Set("X-Request-ID", "rq1")
		req.Header.Set("traceparent", "00-abc-def-01")
		if hc.accept != "" {
			req.Header.Set("Accept", hc.accept)
		}
		if hc.ct != "" {
			req.Header.Set("Content-Type", hc.ct)
		}
		ensureESCompatHeaders(rec, req)
		if got := rec.Header().Get("Content-Type"); got != hc.wantCT {
			t.Fatalf("ensureESCompatHeaders(%q, %q) = %q, want %q", hc.accept, hc.ct, got, hc.wantCT)
		}
	}

	// 4. sweepScrollStoreLockedR62Admin
	s.mu.Lock()
	now := time.Now()
	s.scrollContexts = make(map[string]*scrollContextEntry, maxScrollContextEntriesR64+5)
	for i := 0; i < maxScrollContextEntriesR64+2; i++ {
		tok := fmt.Sprintf("tok_%05d", i)
		s.scrollContexts[tok] = &scrollContextEntry{
			Token:     tok,
			SessionID: fmt.Sprintf("sess_%d", i),
			ExpiresAt: now.Add(time.Minute),
		}
	}
	s.scrollContexts["tok_expired"] = &scrollContextEntry{
		Token:     "tok_expired",
		SessionID: "sess_exp",
		ExpiresAt: now.Add(-time.Minute),
	}
	s.invalidatedScrollSessions = make(map[string]bool, 600)
	for i := 0; i < 600; i++ {
		s.invalidatedScrollSessions[fmt.Sprintf("dead_sess_%d", i)] = true
	}
	s.sweepScrollStoreLockedR62Admin(now)
	if len(s.scrollContexts) >= maxScrollContextEntriesR64 {
		t.Fatalf("expected scrollContexts trimmed below %d, got %d", maxScrollContextEntriesR64, len(s.scrollContexts))
	}
	if len(s.invalidatedScrollSessions) > 512 {
		t.Fatalf("expected dead invalidatedScrollSessions pruned, got %d", len(s.invalidatedScrollSessions))
	}
	s.scrollContexts = make(map[string]*scrollContextEntry)
	s.mu.Unlock()

	// 5. handleComposableOrLegacyTemplateRound58
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/", `{"index_patterns":["x*"]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty template name, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/bad*name", `{"index_patterns":["x*"]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for wildcard template name, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/no_comp", `{"index_patterns":["x*"],"composed_of":["missing_comp_r70"]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing component template, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/bad_lc", `{"index_patterns":["x*"],"template":{"lifecycle":{"data_retention":"invalid_dur"}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid template lifecycle, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/r70_t1", `{"index_patterns":["r70_t_*"],"data_stream":{},"priority":10,"version":2,"template":{"lifecycle":{"data_retention":"7d"}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 creating r70_t1, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/r70_t2", `{"index_patterns":["r70_t_sub*"],"priority":10}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on overlapping pattern same priority, got %d", st)
	}
	// Legacy template with ?template= and type-wrapped mappings
	st, hdrs, _, raw := doAdminOpsHTTPR70(t, h, http.MethodPut, "/_template/r70_leg1?template=r70_leg_*&include_type_name=true", `{"mappings":{"mytype":{"properties":{"a":{"type":"keyword"}}}}}`, nil)
	if st != http.StatusOK || hdrs.Get("Warning") == "" {
		t.Fatalf("expected 200 with Warning on legacy template, got %d %s", st, raw)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_template/r70_leg1?create=true", `{"index_patterns":["r70_leg_*"]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on legacy create=true conflict, got %d", st)
	}
	// HEAD / GET / DELETE composable & legacy + builtin stack/APM templates
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodHead, "/_index_template/logs", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 HEAD builtin logs template, got %d", st)
	}
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodHead, "/_index_template/traces-apm@template", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 HEAD builtin traces-apm@template template, got %d", st)
	}
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodHead, "/_index_template/no_such_tpl", ``, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing template, got %d", st)
	}
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_index_template/r70_t1,logs,traces-apm@template?flat_settings=true", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 GET multi template with builtins, got %d", st)
	}
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_index_template/r70_t1,missing_tpl", ``, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 GET missing template in list, got %d", st)
	}
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_template/r70_leg1?flat_settings=true", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 GET legacy template, got %d", st)
	}
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_index_template/traces-apm@template", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 DELETE builtin APM template, got %d", st)
	}
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_index_template/no_such_wild_*", ``, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 DELETE unmatched wildcard template, got %d", st)
	}
	if st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_template/r70_leg1", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 DELETE legacy template, got %d", st)
	}

	// 6. lookupFieldPropertyInRawMappingR62Admin
	rawMap := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {
				Type:   "text",
				Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}},
			},
			"nested_obj": {
				Type:       "object",
				Properties: map[string]esast.FieldProperty{"inner": {Type: "long"}},
			},
		},
	}
	if _, ok := lookupFieldPropertyInRawMappingR62Admin(nil, "a"); ok {
		t.Fatalf("expected false for nil mapping")
	}
	if p, ok := lookupFieldPropertyInRawMappingR62Admin(rawMap, "title.keyword"); !ok || p.Type != "keyword" {
		t.Fatalf("expected title.keyword -> keyword, got %+v ok=%v", p, ok)
	}
	if p, ok := lookupFieldPropertyInRawMappingR62Admin(rawMap, "nested_obj.inner"); !ok || p.Type != "long" {
		t.Fatalf("expected nested_obj.inner -> long, got %+v ok=%v", p, ok)
	}
	if _, ok := lookupFieldPropertyInRawMappingR62Admin(rawMap, "title.keyword.deep"); ok {
		t.Fatalf("expected false for deep path under leaf")
	}

	// 7. validateGetMGetForceSyntheticSourceR62Admin
	boolTrue := true
	boolFalse := false
	if err := validateGetMGetForceSyntheticSourceR62Admin(&schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"ok_stored": {Type: "text", Store: &boolTrue},
				"ok_kw_sub": {Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword"}}},
				"obj": {Properties: map[string]esast.FieldProperty{
					"bad_txt": {Type: "match_only_text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword", DocValues: &boolFalse}}},
				}},
			},
		},
	}); err == nil {
		t.Fatalf("expected error for nested match_only_text without doc_values/store")
	}
}

// ============================================================================
// 7. catalog_syncer.go (syncOnce), streamload.go (pollLoadStateUntilVisible),
//    observability.go (probeReadyzOnceR67)
// ============================================================================

type r70CatalogOnlyBackend struct {
	*MemoryBackend
	pingErr       error
	loadEntries   []CatalogEntry
	loadErr       error
	failDeleteKey string
}

func (b *r70CatalogOnlyBackend) Ping(ctx context.Context) error {
	if b.pingErr != nil {
		return b.pingErr
	}
	return b.MemoryBackend.Ping(ctx)
}

func (b *r70CatalogOnlyBackend) LoadCatalogEntries(ctx context.Context, db string) ([]CatalogEntry, error) {
	if b.loadErr != nil {
		return nil, b.loadErr
	}
	if b.loadEntries != nil {
		return b.loadEntries, nil
	}
	return b.MemoryBackend.LoadCatalogEntries(ctx, db)
}

func (b *r70CatalogOnlyBackend) DeleteCatalogEntry(ctx context.Context, db, entityType, entityKey string) error {
	if b.failDeleteKey != "" && entityKey == b.failDeleteKey {
		return errors.New("delete failed")
	}
	return b.MemoryBackend.DeleteCatalogEntry(ctx, db, entityType, entityKey)
}

type r70FullMockBackend struct {
	*r70CatalogOnlyBackend
	aliveBEs   int
	feHTTPOK   bool
	healthErr  error
	sinceErr   error
	purgeErr   error
	purgeCalls int
	lastSince  int64
}

func (b *r70FullMockBackend) CheckClusterHealth(context.Context) (int, bool, error) {
	return b.aliveBEs, b.feHTTPOK, b.healthErr
}

func (b *r70FullMockBackend) LoadCatalogEntriesSince(ctx context.Context, db string, sinceEpochMs int64) ([]CatalogEntry, error) {
	b.lastSince = sinceEpochMs
	if b.sinceErr != nil {
		return nil, b.sinceErr
	}
	return b.LoadCatalogEntries(ctx, db)
}

func (b *r70FullMockBackend) PurgeCatalogTombstones(_ context.Context, _ string, _ int64) (int64, error) {
	b.purgeCalls++
	if b.purgeErr != nil {
		return 0, b.purgeErr
	}
	return 1, nil
}

func TestRound70Cov_AdminOps_CatalogSyncerStreamLoadAndReadyz(t *testing.T) {
	// 1. probeReadyzOnceR67
	if st, _ := probeReadyzOnceR67(nil, nil); st != http.StatusServiceUnavailable { //nolint:staticcheck // deliberately exercising nil-context guard
		t.Fatalf("expected 503 for nil server, got %d", st)
	}
	catOnly := &r70CatalogOnlyBackend{MemoryBackend: NewMemoryBackend(false)}
	sCat := NewServer("db_cat", catOnly, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sCat.Close(context.Background()) })

	// CatalogBackend fallback success -> 200
	if st, _ := probeReadyzOnceR67(nil, sCat); st != http.StatusOK { //nolint:staticcheck // deliberately exercising nil-context guard
		t.Fatalf("expected 200 for CatalogBackend success, got %d", st)
	}
	// CatalogBackend error -> 503
	catOnly.loadErr = errors.New("cat fail")
	if st, _ := probeReadyzOnceR67(context.Background(), sCat); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for CatalogBackend error, got %d", st)
	}
	catOnly.loadErr = nil
	// Ping error -> 503
	catOnly.pingErr = errors.New("ping fail")
	if st, _ := probeReadyzOnceR67(context.Background(), sCat); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for Ping error, got %d", st)
	}

	fullB := &r70FullMockBackend{
		r70CatalogOnlyBackend: &r70CatalogOnlyBackend{MemoryBackend: NewMemoryBackend(false)},
		aliveBEs:              2,
		feHTTPOK:              true,
	}
	sFull := NewServer("db_full", fullB, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sFull.Close(context.Background()) })

	fullB.healthErr = errors.New("health err")
	if st, _ := probeReadyzOnceR67(context.Background(), sFull); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on CheckClusterHealth error, got %d", st)
	}
	fullB.healthErr = nil
	fullB.feHTTPOK = false
	if st, _ := probeReadyzOnceR67(context.Background(), sFull); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when feHTTPOK=false, got %d", st)
	}
	fullB.feHTTPOK = true
	fullB.sinceErr = errors.New("since err")
	if st, _ := probeReadyzOnceR67(context.Background(), sFull); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on LoadCatalogEntriesSince error, got %d", st)
	}
	fullB.sinceErr = nil
	if st, _ := probeReadyzOnceR67(context.Background(), sFull); st != http.StatusOK {
		t.Fatalf("expected 200 on full readyz pass, got %d", st)
	}

	// 2. CatalogSyncer.syncOnce
	cs := sFull.catalogSyncer
	// Error path
	fullB.loadErr = errors.New("sync load fail")
	if err := cs.syncOnce(context.Background(), fullB); err == nil {
		t.Fatalf("expected error from syncOnce")
	}
	fullB.loadErr = nil

	// Empty entries with stale tombstone in seenDigests + PurgeCatalogTombstones error then success
	cs.stateMu.Lock()
	cs.tombstoneRetent = 0 // triggers default retention branch
	cs.lastPurgeAt = time.Now().Add(-2 * minCatalogTombstonePurgeIntervalR67)
	cs.seenDigests["index\x00old_tomb"] = catalogEntryDigestR67{
		epochMs:     time.Now().Add(-48 * time.Hour).UnixMilli(),
		payloadHash: deletedCatalogPayloadHashR68,
	}
	cs.stateMu.Unlock()
	fullB.loadEntries = []CatalogEntry{}
	fullB.purgeErr = errors.New("purge err")
	if err := cs.syncOnce(context.Background(), fullB); err != nil {
		t.Fatalf("unexpected syncOnce err: %v", err)
	}
	fullB.purgeErr = nil
	if err := cs.syncOnce(context.Background(), fullB); err != nil {
		t.Fatalf("unexpected syncOnce err on purge retry: %v", err)
	}

	// Non-empty entries exercising all entity types + incremental lookback with >1e14 epoch + ANN/AutoPartition metadata
	nowMs := time.Now().UnixMilli()
	oldTombMs := time.Now().Add(-48 * time.Hour).UnixMilli()
	sFull.mu.Lock()
	sFull.indices["idx_keep"] = schema.CompileIndexSchema(sFull.dorisDB, "idx_keep", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "constant_keyword", Value: "v"}},
	})
	sFull.indices["idx_keep"].TableKeyModel = "unique"
	sFull.indices["idx_keep"].AutoPartitionInterval = "day"
	sFull.indices["idx_keep"].AutoPartitionColumn = "ts"
	sFull.indices["idx_keep"].VectorANNActive = true
	sFull.indices["idx_keep"].VectorNormalizeCosine = true
	sFull.indices["idx_keep"].VectorANNMode = "ivf"
	sFull.indices["idx_keep"].VectorANNNList = 32
	sFull.indices["idx_keep"].AllowUniqueKeyANN = true
	sFull.indices["idx_keep"].VectorANNColumns = map[string]bool{"vec": true}
	sFull.indices["idx_keep"].FieldAddedAtSeqNo = map[string]int64{"k": 1}
	if fb, ok := sFull.indices["idx_keep"].Fields["k"]; ok {
		fb.AdoptedConstantValue = true
		sFull.indices["idx_keep"].Fields["k"] = fb
	}
	sFull.indices["idx_del"] = schema.CompileIndexSchema(sFull.dorisDB, "idx_del", nil)
	sFull.indexNextSeqNo["seq_del"] = 10
	sFull.dataStreams["ds_del"] = map[string]any{"name": "ds_del"}
	sFull.mu.Unlock()

	fullB.loadEntries = []CatalogEntry{
		{EntityType: "legacy_template", EntityKey: "lt1", PayloadJSON: `{"index_patterns":["lt*"]}`, UpdatedEpochMs: nowMs},
		{EntityType: "component_template", EntityKey: "ct1", PayloadJSON: `{"template":{}}`, UpdatedEpochMs: nowMs},
		{EntityType: "component_template", EntityKey: "ct_bad", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "index", EntityKey: "idx_keep", PayloadJSON: `{"properties":{"k":{"type":"constant_keyword","value":"v"}},"_adopted_constant_fields":["k"],"_field_added_seq_no":{"k":2},"_doris_vector_ann_columns":["vec"]}`, UpdatedEpochMs: nowMs},
		{EntityType: "index", EntityKey: "idx_del", PayloadJSON: `__DELETED__`, UpdatedEpochMs: oldTombMs},
		{EntityType: "index", EntityKey: "idx_bad", PayloadJSON: `__DELETED__`, UpdatedEpochMs: nowMs},
		{EntityType: "pipeline", EntityKey: "p1", PayloadJSON: `{"processors":[]}`, UpdatedEpochMs: nowMs},
		{EntityType: "enrich_policy", EntityKey: "ep1", PayloadJSON: `{"match":{}}`, UpdatedEpochMs: nowMs},
		{EntityType: "alias", EntityKey: "al1", PayloadJSON: `{"targets":["idx_keep"],"meta":{"idx_keep":{"is_write_index":true}}}`, UpdatedEpochMs: nowMs},
		{EntityType: "alias", EntityKey: "al_bad", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "data_stream", EntityKey: "ds1", PayloadJSON: `{"name":"ds1"}`, UpdatedEpochMs: nowMs},
		{EntityType: "data_stream", EntityKey: "ds_del", PayloadJSON: `__DELETED__`, UpdatedEpochMs: nowMs},
		{EntityType: "ilm_policy", EntityKey: "ilm1", PayloadJSON: `{"phases":{}}`, UpdatedEpochMs: nowMs},
		{EntityType: "script", EntityKey: "sc1", PayloadJSON: `{"script":{"source":"1"}}`, UpdatedEpochMs: nowMs},
		{EntityType: "index_seq_state", EntityKey: "idx_keep", PayloadJSON: `{"next_seq_no":99}`, UpdatedEpochMs: nowMs},
		{EntityType: "index_seq_state", EntityKey: "seq_del", PayloadJSON: `__DELETED__`, UpdatedEpochMs: nowMs},
		{EntityType: "unknown_ent", EntityKey: "u1", PayloadJSON: `{}`, UpdatedEpochMs: nowMs},
	}
	cs.stateMu.Lock()
	cs.lastPurgeAt = time.Now().Add(-2 * minCatalogTombstonePurgeIntervalR67)
	cs.seenDigests["index\x00stale_tomb"] = catalogEntryDigestR67{
		epochMs:     oldTombMs,
		payloadHash: deletedCatalogPayloadHashR68,
	}
	cs.stateMu.Unlock()
	if err := cs.syncOnce(context.Background(), fullB); err != nil {
		t.Fatalf("syncOnce full apply failed: %v", err)
	}
	// Trigger incremental path (with >1e14 epoch + querySince<1 clamping + no changes noop)
	cs.lastEpochMs.Store(10) // small epoch so querySince clamps to 1
	cs.lastFullReconcileAt.Store(time.Now().UnixNano())
	fullB.loadEntries = []CatalogEntry{
		{EntityType: "legacy_template", EntityKey: "lt1", PayloadJSON: `{"index_patterns":["lt*"]}`, UpdatedEpochMs: nowMs},
	}
	if err := cs.syncOnce(context.Background(), fullB); err != nil {
		t.Fatalf("syncOnce incremental failed: %v", err)
	}
	if fullB.lastSince != 1 {
		t.Fatalf("expected querySince clamped to 1, got %d", fullB.lastSince)
	}
	cs.lastEpochMs.Store(2e14)
	if err := cs.syncOnce(context.Background(), fullB); err != nil {
		t.Fatalf("syncOnce >1e14 lookback failed: %v", err)
	}
	// Fallback DeleteCatalogEntry purge path on CatalogOnlyBackend (not CatalogTombstonePurger)
	csCat := sCat.catalogSyncer
	catOnly.failDeleteKey = "tomb_fail"
	catOnly.loadEntries = []CatalogEntry{
		{EntityType: "index", EntityKey: "tomb_fail", PayloadJSON: `__DELETED__`, UpdatedEpochMs: oldTombMs},
		{EntityType: "index", EntityKey: "tomb_ok", PayloadJSON: `__DELETED__`, UpdatedEpochMs: oldTombMs},
	}
	csCat.stateMu.Lock()
	csCat.lastPurgeAt = time.Now().Add(-2 * minCatalogTombstonePurgeIntervalR67)
	csCat.stateMu.Unlock()
	if err := csCat.syncOnce(context.Background(), catOnly); err != nil {
		t.Fatalf("syncOnce fallback DeleteCatalogEntry failed: %v", err)
	}

	// 3. StreamLoadClient.pollLoadStateUntilVisible
	var slMode atomic.Int32
	var slPolls atomic.Int32
	feSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := slPolls.Add(1)
		switch slMode.Load() {
		case 0: // poll 1 = PREPARE (string data), poll 2 = VISIBLE (obj data)
			if n == 1 {
				_, _ = w.Write([]byte(`{"data":"PREPARE"}`))
			} else {
				_, _ = w.Write([]byte(`{"data":{"state":"VISIBLE"}}`))
			}
		case 1: // ABORTED
			_, _ = w.Write([]byte(`{"state":"CANCELLED"}`))
		case 2: // 404
			w.WriteHeader(http.StatusNotFound)
		case 3: // invalid JSON
			_, _ = w.Write([]byte(`{bad`))
		case 4: // empty state
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer feSrv.Close()

	slClient := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feSrv.URL,
		User:           "root",
		Database:       "db1",
		BaseBackoff:    time.Millisecond,
	})
	if got := (*StreamLoadClient)(nil).pollLoadStateUntilVisible(context.Background(), []string{feSrv.URL}, "db1", "lbl"); got != "" {
		t.Fatalf("expected empty on nil client")
	}
	if got := slClient.pollLoadStateUntilVisible(context.Background(), []string{feSrv.URL}, "db1", "lbl"); got != "VISIBLE" {
		t.Fatalf("expected VISIBLE, got %q", got)
	}
	slMode.Store(1)
	if got := slClient.pollLoadStateUntilVisible(context.Background(), []string{feSrv.URL}, "db1", "lbl"); got != "ABORTED" {
		t.Fatalf("expected ABORTED, got %q", got)
	}
	slMode.Store(2)
	if got := slClient.pollLoadStateUntilVisible(context.Background(), []string{feSrv.URL}, "db1", "lbl"); got != "" {
		t.Fatalf("expected empty on 404, got %q", got)
	}
	slMode.Store(3)
	if got := slClient.pollLoadStateUntilVisible(context.Background(), []string{feSrv.URL}, "db1", "lbl"); got != "" {
		t.Fatalf("expected empty on invalid JSON, got %q", got)
	}
	slMode.Store(4)
	if got := slClient.pollLoadStateUntilVisible(context.Background(), []string{feSrv.URL}, "db1", "lbl"); got != "" {
		t.Fatalf("expected empty on empty state, got %q", got)
	}
	// Cancelled context
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := slClient.pollLoadStateUntilVisible(cctx, []string{feSrv.URL}, "db1", "lbl"); got != "" {
		t.Fatalf("expected empty on cancelled ctx, got %q", got)
	}
	// Zero BaseBackoff triggers default 10ms branch, network error retries
	slClientZero := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feSrv.URL,
		User:           "root",
		Database:       "db1",
	})
	if got := slClientZero.pollLoadStateUntilVisible(context.Background(), []string{"http://127.0.0.1:1"}, "db1", "lbl"); got != "" {
		t.Fatalf("expected empty on unreachable port, got %q", got)
	}
}

// ============================================================================
// 8. round57_features.go: handleSQLTranslateRound57, evalEQLExpr,
//    preprocessSearchBodyRound57, handleInferenceStreamOrPostRound57,
//    handleSLMExecutePolicyRound57
// ============================================================================

func TestRound70Cov_AdminOps_SQLTranslatePreprocessInferenceSLM(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_tr_idx", `{
		"mappings":{"properties":{"dept":{"type":"keyword"},"salary":{"type":"double"},"name":{"type":"text"}}}
	}`, nil)

	// 1. handleSQLTranslateRound57
	st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_sql/translate", `{}`, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _sql/translate, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql/translate", `{"query":""}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty _sql/translate query, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql/translate", `{"query":"SELECT ? FROM r70_tr_idx","params":[]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unbound SQL param, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql/translate", `{"query":"SELECT a FROM r70_tr_idx WHERE ("}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid SQL syntax, got %d", st)
	}
	// Aggregations + GROUP BY + filter + fetch_size
	st, _, parsed, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql/translate", `{
		"query":"SELECT dept, COUNT(DISTINCT name) AS dcnt, COUNT(name) AS cnt, SUM(salary) AS s, AVG(salary) AS a, MIN(salary) AS mn, MAX(salary) AS mx FROM r70_tr_idx WHERE salary > 10 GROUP BY dept",
		"fetch_size": 25,
		"filter": {"term": {"dept": "eng"}}
	}`, nil)
	if st != http.StatusOK || parsed["aggs"] == nil {
		t.Fatalf("expected 200 with aggs on _sql/translate, got %d %s", st, raw)
	}
	// SELECT * with ORDER BY NULLS FIRST / LAST + LIMIT
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_sql/translate", `{
		"query":"SELECT TOP 5 * FROM r70_tr_idx ORDER BY salary DESC NULLS LAST, dept ASC NULLS FIRST LIMIT 3"
	}`, nil)
	if st != http.StatusOK || parsed["fields"] == nil {
		t.Fatalf("expected 200 with fields on SELECT * _sql/translate, got %d %s", st, raw)
	}

	// 2. evalEQLExpr
	doc := map[string]any{
		"name":   "Alice",
		"tags":   []any{"alpha", "beta"},
		"score":  float64(10),
		"nested": map[string]any{"k": "v"},
	}
	exprCases := []string{
		`not (name == "Bob")`,
		`name in ("Alice", "Bob")`,
		`name not in ("Bob", "Carol")`,
		`not (missing in ("a"))`,
		`name == "Alice" and score >= 10`,
		`name == "Bob" or score == 10`,
		`missing == null`,
		`name != null`,
		`name regex "Ali.*"`,
		`name ~ "^A.*"`,
		`length(name) == 5`,
		`length(tags) == 2`,
		`startsWith(name, "Al")`,
		`endsWith(name, "ce")`,
		`stringContains(name, "lic")`,
	}
	for _, exprStr := range exprCases {
		toks, err := tokenizeEQL("process where " + exprStr)
		if err != nil {
			t.Fatalf("tokenize EQL %q failed: %v", exprStr, err)
		}
		ast, err := (&eqlParser{toks: toks}).parseQuery()
		if err != nil {
			t.Fatalf("parse EQL %q failed: %v", exprStr, err)
		}
		res, err := evalEQLExpr(ast.single.where, doc)
		if err != nil {
			t.Fatalf("evalEQLExpr %q failed: %v", exprStr, err)
		}
		if b, ok := res.(bool); !ok || !b {
			t.Fatalf("expected true for %q, got %v", exprStr, res)
		}
	}
	// Invalid regex error branch
	tokBadRe, _ := tokenizeEQL(`process where name regex "[unclosed"`)
	astBadRe, _ := (&eqlParser{toks: tokBadRe}).parseQuery()
	if _, err := evalEQLExpr(astBadRe.single.where, doc); err == nil {
		t.Fatalf("expected error on invalid EQL regex")
	}

	// 3. preprocessSearchBodyRound57 + handleInferenceStreamOrPostRound57
	s.mu.Lock()
	if s.inferenceEndpoints == nil {
		s.inferenceEndpoints = make(map[string]map[string]any)
	}
	s.inferenceEndpoints["ep_chat"] = map[string]any{"task_type": "chat_completion"}
	s.inferenceEndpoints["ep_comp"] = map[string]any{"task_type": "completion"}
	s.inferenceEndpoints["ep_cls"] = map[string]any{"task_type": "classification"}
	s.inferenceEndpoints["ep_ner"] = map[string]any{"task_type": "ner"}
	s.inferenceEndpoints["ep_emb"] = map[string]any{"task_type": "text_embedding", "service": "elasticsearch"}
	s.inferenceEndpoints["ep_sp"] = map[string]any{"task_type": "sparse_embedding", "service": "elasticsearch"}
	s.mu.Unlock()

	// preprocessSearchBodyRound57: empty, aggs/aggregations, bad query_vector_builder, knn array, sparse_vector
	recPre := httptest.NewRecorder()
	if out, ok := s.preprocessSearchBodyRound57(recPre, "idx", []byte("")); !ok || len(out) != 0 {
		t.Fatalf("expected empty body passthrough")
	}
	recPre = httptest.NewRecorder()
	if _, ok := s.preprocessSearchBodyRound57(recPre, "idx", []byte(`{"knn":{"field":"v","query_vector_builder":{}}}`)); ok || recPre.Code != 400 {
		t.Fatalf("expected 400 on missing text_embedding in query_vector_builder, got code=%d ok=%v", recPre.Code, ok)
	}
	recPre = httptest.NewRecorder()
	_, ok := s.preprocessSearchBodyRound57(recPre, "idx", []byte(`{
		"aggregations":{"g":{"terms":{"field":"dept"}}},
		"knn":[{"field":"v","query_vector_builder":{"text_embedding":{"model_id":"ep_emb","model_text":"hello"}}}],
		"query":{"sparse_vector":{"inference_id":"ep_sp","query":"hello world"}}
	}`))
	if !ok {
		t.Fatalf("expected preprocessSearchBodyRound57 success, got %d %s", recPre.Code, recPre.Body.String())
	}

	// handleInferenceStreamOrPostRound57: _stream and non-stream POST
	callInf := func(method, path, body string) (int, string, bool) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		segs := strings.Split(strings.Trim(path, "/"), "/")
		handled := s.handleInferenceStreamOrPostRound57(rec, req, segs)
		return rec.Code, rec.Body.String(), handled
	}
	if _, _, handled := callInf(http.MethodGet, "/_inference/ep_chat/_stream", `{}`); handled {
		t.Fatalf("expected false for GET")
	}
	if code, _, handled := callInf(http.MethodPost, "/_inference//_stream", `{}`); !handled || code != 400 {
		t.Fatalf("expected 400 for empty inference_id, got %d handled=%v", code, handled)
	}
	if code, _, _ := callInf(http.MethodPost, "/_inference/missing_ep/_stream", `{}`); code != 404 {
		t.Fatalf("expected 404 for missing endpoint, got %d", code)
	}
	if code, _, _ := callInf(http.MethodPost, "/_inference/completion/ep_chat/_stream", `{"input":"hi"}`); code != 400 {
		t.Fatalf("expected 400 on task mismatch, got %d", code)
	}
	if code, _, _ := callInf(http.MethodPost, "/_inference/ep_cls/_stream", `{"input":"hi"}`); code != 400 {
		t.Fatalf("expected 400 on streaming unsupported task, got %d", code)
	}
	if code, _, _ := callInf(http.MethodPost, "/_inference/ep_chat/_stream", `{}`); code != 400 {
		t.Fatalf("expected 400 on missing prompt, got %d", code)
	}
	if code, bodyStr, _ := callInf(http.MethodPost, "/_inference/ep_chat/_stream", `{"messages":[{"role":"user","content":"hello world"}]}`); code != 200 || !strings.Contains(bodyStr, "[DONE]") {
		t.Fatalf("expected 200 SSE chat_completion, got %d %s", code, bodyStr)
	}
	if code, bodyStr, _ := callInf(http.MethodPost, "/_inference/ep_comp/_stream", `{"input":"hello world"}`); code != 200 || !strings.Contains(bodyStr, "[DONE]") {
		t.Fatalf("expected 200 SSE completion, got %d %s", code, bodyStr)
	}
	if code, _, _ := callInf(http.MethodPost, "/_inference/ep_chat", `{"input":"hello"}`); code != 200 {
		t.Fatalf("expected 200 non-stream chat_completion, got %d", code)
	}
	if code, bodyStr, _ := callInf(http.MethodPost, "/_inference/classification/ep_cls", `{"input":["very good","bad error","neutral"]}`); code != 200 || !strings.Contains(bodyStr, "POSITIVE") {
		t.Fatalf("expected 200 classification, got %d %s", code, bodyStr)
	}
	if code, _, _ := callInf(http.MethodPost, "/_inference/ep_ner", `{"input":["Alice works at Google in Seattle"]}`); code != 200 {
		t.Fatalf("expected 200 ner, got %d", code)
	}

	// 4. handleSLMExecutePolicyRound57
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/_slm/policy/p1/_execute", ``, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _slm/policy/_execute, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_slm/policy/missing_pol/_execute", ``, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing SLM policy, got %d", st)
	}
	s.mu.Lock()
	if s.slmPolicies == nil {
		s.slmPolicies = make(map[string]map[string]any)
	}
	if s.snapshotRepos == nil {
		s.snapshotRepos = make(map[string]map[string]any)
	}
	s.slmPolicies["pol_no_repo"] = map[string]any{
		"policy": map[string]any{"repository": "missing_repo", "name": "<snap-{now/d}>"},
	}
	s.snapshotRepos["repo_r70"] = map[string]any{"type": "fs", "settings": map[string]any{"location": t.TempDir()}}
	s.slmPolicies["pol_ok"] = map[string]any{
		"policy": map[string]any{
			"repository": "repo_r70",
			"config": map[string]any{
				"indices":              []any{"r70_tr_*"},
				"include_global_state": false,
			},
		},
	}
	s.mu.Unlock()
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_slm/policy/pol_no_repo/_execute", ``, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on SLM missing repo, got %d", st)
	}
	st, _, parsed, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_slm/policy/pol_ok/_execute", ``, nil)
	if st != http.StatusOK || parsed["snapshot_name"] == nil {
		t.Fatalf("expected 200 on SLM execute, got %d %s", st, raw)
	}
}

// ============================================================================
// 9. round63_modules_ingest.go: serveMVTRound63, serveILMMoveToStepRound63,
//    serveILMRetryRound63, parseSingleWeekDatePatternRound63,
//    executeESQLLookupJoinStageWithBodyRound63
// ============================================================================

func TestRound70Cov_AdminOps_MVTILMLookupAndWeekDates(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. serveMVTRound63
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_geo_idx", `{
		"mappings":{"properties":{"loc":{"type":"geo_point"},"name":{"type":"keyword"}}}
	}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_geo_idx/_doc?refresh=true", `{"loc":{"lat":37.77,"lon":-122.41},"name":"sf"}`, nil)

	st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/r70_geo_idx/_mvt/loc/0/0/0", ``, nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _mvt, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_geo_idx/_mvt/loc/30/0/0", ``, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on zoom 30, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_geo_idx/_mvt/loc/1/5/0", ``, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on out-of-range x, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_geo_idx/_mvt/loc/1/0/0", `{bad`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad json in _mvt, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_geo_idx/_mvt/loc/1/0/0", `{"grid_precision":9}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on grid_precision=9, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_geo_idx/_mvt/loc/1/0/0", `{"grid_type":"bogus"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad grid_type, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodHead, "/r70_geo_idx/_mvt/loc/0/0/0", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD _mvt, got %d", st)
	}
	st, hdrs, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_geo_idx/_mvt/loc/0/0/0?extent=4096&buffer=5&size=100&fields=name", `{
		"extent":4096,"buffer":5,"size":100,"grid_precision":2,"grid_type":"centroid","fields":["name",{"field":"loc"}]
	}`, nil)
	if st != http.StatusOK || hdrs.Get("Content-Type") != "application/vnd.mapbox-vector-tile" {
		t.Fatalf("expected 200 MVT response, got %d ct=%q", st, hdrs.Get("Content-Type"))
	}

	// 2. serveILMMoveToStepRound63 & serveILMRetryRound63
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ilm_idx", `{
		"settings":{"index.lifecycle.name":"r70_ilm_pol"},
		"mappings":{"properties":{"a":{"type":"keyword"}}}
	}`, nil)
	s.mu.Lock()
	if s.ilmPolicies == nil {
		s.ilmPolicies = make(map[string]map[string]any)
	}
	s.ilmPolicies["r70_ilm_pol"] = map[string]any{
		"policy": map[string]any{
			"phases": map[string]any{
				"hot":    map[string]any{"min_age": "0ms"},
				"delete": map[string]any{"min_age": "30d"},
			},
		},
	}
	s.mu.Unlock()

	s.SetTargetESVersion("8.15.0")
	// Missing index -> 400 in ES8 explicit mode
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_ilm/move/no_such_ilm", `{"next_step":{"phase":"delete"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing index in ES8 ILM move, got %d", st)
	}
	// Unknown phase -> 400
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_ilm/move/r70_ilm_idx", `{"next_step":{"phase":"warm"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for undefined phase in ILM policy, got %d", st)
	}
	// Mismatched current_step -> 400
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/_ilm/move/r70_ilm_idx", `{"current_step":{"phase":"delete","action":"delete","name":"delete"},"next_step":{"phase":"delete"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched current_step, got %d", st)
	}
	// Valid ILM move -> 200
	st, _, _, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_ilm/move/r70_ilm_idx", `{"current_step":{"phase":"hot","action":"complete","name":"complete"},"next_step":{"phase":"delete","action":"delete","name":"delete"}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on ILM move, got %d %s", st, raw)
	}
	// Retry when not in ERROR -> 400
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_ilm_idx/_ilm/retry", ``, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on ILM retry when not in ERROR, got %d", st)
	}
	// Retry when in ERROR -> 200
	s.mu.Lock()
	s.indexCustomSettings["r70_ilm_idx"]["__ilm_step"] = "ERROR"
	s.mu.Unlock()
	st, _, _, raw = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_ilm_idx/_ilm/retry", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on ILM retry from ERROR, got %d %s", st, raw)
	}
	// Non-explicit mode ILM retry & move
	s.explicitTargetESVerAtomic.Store(false)
	s.explicitTargetESVersion = false
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/no_such_ilm/_ilm/retry", ``, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing index ILM retry in default mode, got %d", st)
	}
	st, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_ilm_idx/_ilm/retry", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on ILM retry in default mode, got %d", st)
	}

	// 3. parseSingleWeekDatePatternRound63
	weekTests := []struct {
		input string
		pat   string
		ok    bool
	}{
		{"2026-01-Mon 12:30:45.123 +00:00", "YYYY-ww-EEE HH:mm:ss.SSS XXX", true},
		{"26-W05-3", "YY-'W'ww-e", true},
		{"95-02-Tue", "YY-ww-EEE", true},
		{"2026-01-Sun", "YYYY-ww-EEE", true},
		{"2026-01-Wed", "YYYY-ww-EEE", true},
		{"2026-01-Thu", "YYYY-ww-EEE", true},
		{"2026-01-Fri", "YYYY-ww-EEE", true},
		{"2026-01-Sat", "YYYY-ww-EEE", true},
		{"2026-01-01", "yyyy-MM-dd", false}, // no week tokens
		{"2026-99-Mon", "YYYY-ww-EEE", false},
		{"2026-01-Foo", "YYYY-ww-EEE", false},
		{"2026-01", "YYYY-'unclosed", false},
	}
	for _, tc := range weekTests {
		_, gotOK := parseSingleWeekDatePatternRound63(tc.input, tc.pat, nil)
		if gotOK != tc.ok {
			t.Fatalf("parseSingleWeekDatePatternRound63(%q, %q) ok=%v, want %v", tc.input, tc.pat, gotOK, tc.ok)
		}
	}

	// 4. executeESQLLookupJoinStageWithBodyRound63
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_lj_dim", `{"mappings":{"properties":{"k":{"type":"keyword"},"val":{"type":"long"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_lj_dim/_doc/1?refresh=true", `{"k":"a","val":10}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_lj_dim/_doc/2?refresh=true", `{"k":"b","val":20}`, nil)

	callLJ := func(stStr string, rows []map[string]any) (int, []map[string]any, bool) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_query", nil)
		outR, _, _, ok := executeESQLLookupJoinStageWithBodyRound63(s, rec, req, map[string]any{}, stStr, rows, []string{"k"}, map[string]string{"k": "keyword"})
		return rec.Code, outR, ok
	}
	if code, _, ok := callLJ(`LOOKUP JOIN r70_lj_dim(k)`, nil); ok || code != 400 {
		t.Fatalf("expected 400 on parens in LOOKUP JOIN, got %d", code)
	}
	if code, _, ok := callLJ(`LOOKUP JOIN r70_lj_dim`, nil); ok || code != 400 {
		t.Fatalf("expected 400 on short LOOKUP JOIN, got %d", code)
	}
	if code, _, ok := callLJ(`LOOKUP JOIN r70_lj_dim IN k`, nil); ok || code != 400 {
		t.Fatalf("expected 400 on missing ON in LOOKUP JOIN, got %d", code)
	}
	code, outR, ok := callLJ(`LOOKUP JOIN r70_lj_dim ON k`, []map[string]any{
		{"k": "a"},
		{"k": nil},
		{"k": "missing"},
	})
	if !ok || code != 200 || outR[0]["val"] != int64(10) || outR[1]["val"] != nil || outR[2]["val"] != nil {
		t.Fatalf("unexpected LOOKUP JOIN result: code=%d ok=%v rows=%v", code, ok, outR)
	}
	// Duplicate key error
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_lj_dim/_doc/3?refresh=true", `{"k":"a","val":30}`, nil)
	if code, _, ok := callLJ(`LOOKUP JOIN r70_lj_dim ON k`, []map[string]any{{"k": "a"}}); ok || code != 500 {
		t.Fatalf("expected 500 on duplicate key in LOOKUP JOIN, got %d ok=%v", code, ok)
	}
}

// ============================================================================
// 10. round61_server_crud_indices.go, round58_features.go,
//     round62_admin_features.go, streamload.go, observability.go
// ============================================================================

func TestRound70Cov_AdminOps_CapabilitiesScrollPITAndReadyzCache(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. handleCapabilitiesR61Admin
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_capabilities", ``, nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _capabilities, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_capabilities?bad_p=1", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad param _capabilities, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodHead, "/_capabilities", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD _capabilities, got %d", st)
	}
	if st, _, parsed, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_capabilities", `{"method":"GET","path":"/_search","parameters":["size"],"capabilities":["knn"]}`, nil); st != http.StatusOK || parsed["supported"] != true {
		t.Fatalf("expected supported=true on POST _capabilities probe, got %d %v", st, parsed)
	}
	if st, _, parsed, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_capabilities", ``, nil); st != http.StatusOK || parsed["capabilities"] == nil {
		t.Fatalf("expected full capabilities map on GET _capabilities, got %d %v", st, parsed)
	}

	// 2. applyUpdateDocWithFieldsAPIR61CRUD & validateES8QueryCompatR61CRUD
	if out, res, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{}, true, false, true, true); err != nil || res != "updated" || len(out) == 0 {
		t.Fatalf("unexpected UBQ no-script update: res=%s err=%v", res, err)
	}
	if out, res, err := applyUpdateDocWithFieldsAPIR61CRUD(nil, &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Source: "ctx._source.a = 2"},
		Upsert: map[string]any{"a": 1},
	}, false, false, false, true); err != nil || res != "created" || !strings.Contains(string(out), `"a":1`) {
		t.Fatalf("unexpected non-scripted upsert: res=%s out=%s err=%v", res, out, err)
	}
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Lang: "mustache", Source: "1"},
	}, true, false, false, true); err == nil {
		t.Fatalf("expected error on unsupported script lang")
	}
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Source: "ctx._id = 'new_id'"},
		MetaID: "orig",
	}, true, false, false, true); err == nil {
		t.Fatalf("expected error mutating _id in non-UBQ update")
	}
	if _, res, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Source: "ctx.op = 'noop'"},
		MetaID: "d1",
	}, true, false, false, true); err != nil || res != "noop" {
		t.Fatalf("expected noop result, got res=%s err=%v", res, err)
	}

	s.SetTargetESVersion("8.15.0")
	reqES8 := httptest.NewRequest(http.MethodPost, "/_search", nil)
	compatChecks := []*esast.SearchRequest{
		{Query: &esast.Query{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Type: "indexed"}}},
		{Query: &esast.Query{Type: &esast.TypeQuerySpec{Value: "_doc"}}},
		{Query: &esast.Query{Common: map[string]esast.CommonTermsEntry{"body": {Query: "x"}}}},
		{Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "x", CutoffFrequency: 0.1}}}},
		{PostFilter: &esast.Query{Bool: &esast.BoolQuery{MustNot: []esast.Query{{Type: &esast.TypeQuerySpec{Value: "_doc"}}}}}},
		{Rescore: esast.RescoreSlice{{Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{Nested: &esast.NestedQuery{Query: esast.Query{Type: &esast.TypeQuerySpec{Value: "_doc"}}}}}}}},
		{KNN: []esast.KNNQuery{{Filter: []esast.Query{{Type: &esast.TypeQuerySpec{Value: "_doc"}}}}}},
	}
	for i, sr := range compatChecks {
		if st, _, _ := s.validateES8QueryCompatR61CRUD(reqES8, sr); st != http.StatusBadRequest {
			t.Fatalf("compat case %d expected 400, got %d", i, st)
		}
	}

	// 3. handlePITRound58 + validateDissectPatternGrammar + sweepExpiredScrollSessionsLockedR62Admin + serveClusterAllocationExplainR62Admin + validateRolloverBodyAndTypeR62Admin
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_pit_idx", `{"settings":{"number_of_replicas":1},"mappings":{"properties":{"a":{"type":"keyword"}}}}`, nil)
	st, _, parsed, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_pit_idx/_pit?keep_alive=1m", `{}`, nil)
	if st != http.StatusOK || parsed["id"] == nil {
		t.Fatalf("expected 200 creating PIT, got %d %s", st, raw)
	}
	pitID, _ := parsed["id"].(string)
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_pit", fmt.Sprintf(`{"id":[%q,"missing_pit"]}`, pitID), nil); st != http.StatusOK {
		t.Fatalf("expected 200 deleting PIT list, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_pit", `{"id":"_all"}`, nil); st != http.StatusOK {
		t.Fatalf("expected 200 deleting _all PITs, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_pit/_all", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 DELETE /_pit/_all, got %d", st)
	}

	// validateDissectPatternGrammar
	for _, badPat := range []string{"", "no_tokens", "%{unclosed", "%{%{nested}}", "%{?skip/1}", "%{*}", "%{*ref/1}", "%{+}", "%{&x/1}", "%{+x/0}"} {
		if err := validateDissectPatternGrammar(badPat); err == nil {
			t.Fatalf("expected validateDissectPatternGrammar error for %q", badPat)
		}
	}
	if err := validateDissectPatternGrammar("%{} %{?sk} %{*r1} %{+&r1/1} %{a->} tail"); err != nil {
		t.Fatalf("unexpected validateDissectPatternGrammar err: %v", err)
	}

	// sweepExpiredScrollSessionsLockedR62Admin
	stState := getOrCreateServerStateR61CRUD(s)
	nowMs := time.Now().UnixMilli()
	expSess := &scrollSessionStateR61CRUD{ExpiresAtMs: nowMs - 1000, Tokens: []string{"t_exp"}}
	clrSess := &scrollSessionStateR61CRUD{Cleared: true, Tokens: []string{"t_clr"}}
	actSess := &scrollSessionStateR61CRUD{ExpiresAtMs: nowMs + 60000, Tokens: []string{"t_act"}}
	stState.mu.Lock()
	stState.openScrollList = []*scrollSessionStateR61CRUD{nil, expSess, expSess, clrSess, actSess}
	stState.scrollSessions["t_nil"] = nil
	stState.scrollSessions["t_exp"] = expSess
	stState.scrollSessions["t_clr"] = clrSess
	stState.scrollSessions["t_act"] = actSess
	if active := sweepExpiredScrollSessionsLockedR62Admin(stState, nowMs); active != 1 {
		t.Fatalf("expected 1 active scroll session, got %d", active)
	}
	stState.mu.Unlock()

	// serveClusterAllocationExplainR62Admin + validateRolloverBodyAndTypeR62Admin
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_cluster/allocation/explain", `{"index":"r70_pit_idx","shard":0,"primary":false}`, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on _cluster/allocation/explain, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_cluster/allocation/explain", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on body-less _cluster/allocation/explain, got %d", st)
	}
	recRoll := httptest.NewRecorder()
	if validateRolloverBodyAndTypeR62Admin(recRoll, s, httptest.NewRequest(http.MethodPost, "/_rollover", nil), []byte(`{"mappings":{"_doc":{"properties":{}}}}`), nil) {
		t.Fatalf("expected false for typed mapping in rollover ES8")
	}
	s.SetTargetESVersion("7.17.0")
	recRoll7 := httptest.NewRecorder()
	if validateRolloverBodyAndTypeR62Admin(recRoll7, s, httptest.NewRequest(http.MethodPost, "/_rollover", nil), []byte(`{"mappings":{"_doc":{"properties":{}}}}`), nil) {
		t.Fatalf("expected false for typed mapping in rollover ES7 without include_type_name")
	}

	// 4. streamload.go: SetDiscoveredBEs, isKnownBackendHostForAuthR69, parseConfiguredFEURLs, ProbeFEHealth, fetchErrorURLDetail
	beSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/bootstrap":
			_, _ = w.Write([]byte(`{"status":"OK","msg":"Success"}`))
		case "/api/_load_error_log":
			_, _ = w.Write([]byte("reason: line 1 error"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer beSrv.Close()

	slcBad := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: beSrv.URL + ",not_a_url,ftp://bad-scheme:80",
		User:           "root",
		Database:       "db1",
	})
	if slcBad.ProbeFEHealth(context.Background()) {
		t.Fatalf("expected ProbeFEHealth false with invalid FE URL")
	}
	slc := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: beSrv.URL,
		User:           "root",
		Database:       "db1",
		BaseBackoff:    time.Millisecond,
	})
	slc.SetDiscoveredBEs([]string{beSrv.URL, beSrv.URL, "http://169.254.169.254:80"})
	beParsedURL, _ := url.Parse(beSrv.URL)
	if !slc.isKnownBackendHostForAuthR69(beParsedURL) {
		t.Fatalf("expected discovered BE host to be known")
	}
	if !slc.ProbeFEHealth(context.Background()) {
		t.Fatalf("expected ProbeFEHealth success")
	}
	if detail := slc.fetchErrorURLDetail(context.Background(), beSrv.URL+"/api/_load_error_log"); !strings.Contains(detail, "line 1 error") {
		t.Fatalf("unexpected error detail: %q", detail)
	}

	// 5. observability.go: readyzCache.check, sfGroupR67.Do, metrics helpers
	var sf sfGroupR67
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = sf.Do("k1", func() (any, error) {
				return "ok", nil
			})
		}()
	}
	wg.Wait()

	s.SetReadyzCacheTTL(5 * time.Second)
	if stRC, _ := s.readyzCache.check(context.Background(), s); stRC != http.StatusOK {
		t.Fatalf("expected 200 from readyzCache.check, got %d", stRC)
	}
	// Cache hit
	if stRC, _ := s.readyzCache.check(context.Background(), s); stRC != http.StatusOK {
		t.Fatalf("expected 200 from cached readyzCache.check, got %d", stRC)
	}
	s.MarkReadyzDraining()
	if stRC, _ := s.readyzCache.check(context.Background(), s); stRC != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when draining, got %d", stRC)
	}
	s.metrics.RecordHTTPRequest("GET", "/_search", 200, 5*time.Millisecond)
	s.metrics.RecordHTTPRequest("GET", "/_search", 500, 5*time.Millisecond)
	s.metrics.RecordBM25Scan("ok")
	s.metrics.RecordCatalogSync("applied")
	var promSB strings.Builder
	s.metrics.WritePrometheusMetrics(&promSB, nil)
	if !strings.Contains(promSB.String(), "doris_es_proxy") {
		t.Fatalf("expected prometheus metrics output")
	}
}

// ============================================================================
// 11. Additional high-yield coverage across the 10 target files
// ============================================================================

func TestRound70Cov_AdminOps_ExtraHighYieldBranches(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. round57_features.go: handleSnapshotRepoAnalyzeRound57, handleConnectorSyncJobClaimRound57
	s.mu.Lock()
	if s.snapshotRepos == nil {
		s.snapshotRepos = make(map[string]map[string]any)
	}
	s.snapshotRepos["repo_ro"] = map[string]any{"type": "fs", "settings": map[string]any{"readonly": "true"}}
	s.snapshotRepos["repo_slow"] = map[string]any{"type": "fs", "settings": map[string]any{"max_snapshot_bytes_per_sec": "10b"}}
	s.snapshotRepos["repo_fast"] = map[string]any{"type": "fs", "settings": map[string]any{"max_snapshot_bytes_per_sec": "10mb"}}
	if s.connectorSyncJobs == nil {
		s.connectorSyncJobs = make(map[string]map[string]any)
	}
	s.connectorSyncJobs["job_1"] = map[string]any{
		"id":           "job_1",
		"connector_id": "conn_1",
		"job_type":     "full",
		"status":       "pending",
		"created_at":   "2026-01-01T00:00:00Z",
		"connector":    map[string]any{},
	}
	s.connectorSyncJobs["job_2"] = map[string]any{
		"id":           "job_2",
		"connector_id": "conn_1",
		"job_type":     "incremental",
		"status":       "pending",
		"created_at":   "2026-01-01T00:00:01Z",
		"connector":    map[string]any{},
	}
	s.mu.Unlock()

	callRepoAnalyze := func(method, repo, query, body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/_snapshot/"+repo+"/_analyze"+query, strings.NewReader(body))
		s.handleSnapshotRepoAnalyzeRound57(rec, req, repo)
		return rec.Code
	}
	if code := callRepoAnalyze(http.MethodDelete, "repo_fast", "", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", code)
	}
	if code := callRepoAnalyze(http.MethodPost, "repo_fast", "?blob_count=-1", ""); code != http.StatusBadRequest {
		t.Fatalf("expected 400 negative blob_count, got %d", code)
	}
	if code := callRepoAnalyze(http.MethodPost, "missing_repo", "", ""); code != http.StatusNotFound {
		t.Fatalf("expected 404 missing repo, got %d", code)
	}
	if code := callRepoAnalyze(http.MethodPost, "repo_ro", "", ""); code != http.StatusBadRequest {
		t.Fatalf("expected 400 readonly repo, got %d", code)
	}
	if code := callRepoAnalyze(http.MethodPost, "repo_slow", "?max_blob_size=10kb&timeout=1ms", ""); code != http.StatusInternalServerError {
		t.Fatalf("expected 500 timeout repo analyze, got %d", code)
	}
	if code := callRepoAnalyze(http.MethodPost, "repo_fast", "?blob_count=2&concurrency=2&read_node_count=1&early_read_node_count=1&rare_action_probability=0.1&max_blob_size=2kb&max_total_data_size=4kb&detailed=true&human=false", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 repo analyze, got %d", code)
	}

	callJobClaim := func(method, path, body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		s.handleConnectorSyncJobClaimRound57(rec, req)
		return rec.Code
	}
	if code := callJobClaim(http.MethodGet, "/_connector/_sync_job/_claim", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", code)
	}
	if code := callJobClaim(http.MethodPost, "/_connector/_sync_job/job_1/_claim", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing worker_hostname, got %d", code)
	}
	if code := callJobClaim(http.MethodPost, "/_connector/_sync_job/no_job/_claim", `{"worker_hostname":"w1"}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 missing job, got %d", code)
	}
	if code := callJobClaim(http.MethodPost, "/_connector/_sync_job/job_1/_claim", `{"worker_hostname":"w1","sync_cursor":{"c":1}}`); code != http.StatusOK {
		t.Fatalf("expected 200 claiming job_1, got %d", code)
	}
	if code := callJobClaim(http.MethodPost, "/_connector/_sync_job/job_1/_claim", `{"worker_hostname":"w1"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 re-claiming in_progress job_1, got %d", code)
	}
	if code := callJobClaim(http.MethodPost, "/_connector/_sync_job/_claim", `{"connector_id":"conn_1","job_types":["incremental"],"sync_cursor":{"c":2}}`); code != http.StatusOK {
		t.Fatalf("expected 200 polling job_2, got %d", code)
	}
	if code := callJobClaim(http.MethodPost, "/_connector/_sync_job/_claim", `{}`); code != http.StatusNoContent {
		t.Fatalf("expected 204 when no pending jobs remain, got %d", code)
	}

	// 2. round63_modules_ingest.go: parseOLE2SummaryInfoRound63 & isTermsEnumDLSStaticMatchAllR64
	// Build synthetic OLE2 PropertySetStream with VT_LPSTR (propID=2 title), VT_LPWSTR (propID=4 author), VT_FILETIME (propID=13 lastsave)
	sumBuf := make([]byte, 256)
	binary.LittleEndian.PutUint32(sumBuf[44:48], 48) // secOff
	binary.LittleEndian.PutUint32(sumBuf[52:56], 3)  // numProps
	// Prop 0: ID=2 (title), relOff=32 (abs 80)
	binary.LittleEndian.PutUint32(sumBuf[56:60], 2)
	binary.LittleEndian.PutUint32(sumBuf[60:64], 32)
	// Prop 1: ID=4 (author), relOff=64 (abs 112)
	binary.LittleEndian.PutUint32(sumBuf[64:68], 4)
	binary.LittleEndian.PutUint32(sumBuf[68:72], 64)
	// Prop 2: ID=13 (lastsave), relOff=104 (abs 152)
	binary.LittleEndian.PutUint32(sumBuf[72:76], 13)
	binary.LittleEndian.PutUint32(sumBuf[76:80], 104)
	// Abs 80: VT_LPSTR (0x001E), len=6, "Title\x00"
	binary.LittleEndian.PutUint16(sumBuf[80:82], 0x001E)
	binary.LittleEndian.PutUint32(sumBuf[84:88], 6)
	copy(sumBuf[88:94], []byte("Title\x00"))
	// Abs 112: VT_LPWSTR (0x001F), charLen=4, "Bob\x00"
	binary.LittleEndian.PutUint16(sumBuf[112:114], 0x001F)
	binary.LittleEndian.PutUint32(sumBuf[116:120], 4)
	for i, ch := range utf16.Encode([]rune("Bob\x00")) {
		binary.LittleEndian.PutUint16(sumBuf[120+i*2:122+i*2], ch)
	}
	// Abs 152: VT_FILETIME (0x0040)
	binary.LittleEndian.PutUint16(sumBuf[152:154], 0x0040)
	binary.LittleEndian.PutUint64(sumBuf[156:164], 133000000000000000)
	sumOut := make(map[string]any)
	parseOLE2SummaryInfoRound63(sumBuf, sumOut, true)
	if sumOut["title"] != "Title" || sumOut["author"] != "Bob" || sumOut["modified"] == nil {
		t.Fatalf("unexpected parseOLE2SummaryInfoRound63 output: %+v", sumOut)
	}

	ckSch := schema.CompileIndexSchema(s.dorisDB, "ck_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"env": {Type: "constant_keyword", Value: "prod"},
		},
	})
	if !isTermsEnumDLSStaticMatchAllR64(nil, ckSch) ||
		!isTermsEnumDLSStaticMatchAllR64(`{"match_all":{}}`, ckSch) ||
		!isTermsEnumDLSStaticMatchAllR64(map[string]any{"term": map[string]any{"env": map[string]any{"value": "prod"}}}, ckSch) ||
		!isTermsEnumDLSStaticMatchAllR64(map[string]any{"terms": map[string]any{"env": []string{"dev", "prod"}}}, ckSch) ||
		!isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"filter": []any{map[string]any{"match_all": map[string]any{}}}}}, ckSch) {
		t.Fatalf("expected isTermsEnumDLSStaticMatchAllR64 true for matching constant_keyword/match_all queries")
	}
	if isTermsEnumDLSStaticMatchAllR64(`{bad`, ckSch) ||
		isTermsEnumDLSStaticMatchAllR64(123, ckSch) ||
		isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"must_not": []any{map[string]any{"match_all": map[string]any{}}}}}, ckSch) {
		t.Fatalf("expected isTermsEnumDLSStaticMatchAllR64 false for invalid/non-match_all queries")
	}

	// 3. round58_features.go: executeRerouteProcessorRound58, handleResolveIndexRound58
	if _, err := executeRerouteProcessorRound58(map[string]any{}, map[string]any{"destination": "{{missing}}", "ignore_missing": false}); err == nil {
		t.Fatalf("expected error on missing template destination")
	}
	rerouteDoc := map[string]any{
		"_index":      "logs-app-default",
		"data_stream": map[string]any{"type": "metrics", "dataset": "nginx", "namespace": "prod"},
	}
	if _, err := executeRerouteProcessorRound58(rerouteDoc, map[string]any{"dataset": []any{"{{missing}}", "data_stream.dataset"}, "remove_fields": true}); err != nil {
		t.Fatalf("unexpected reroute err: %v", err)
	}
	if rerouteDoc["_index"] != "metrics-nginx-prod" {
		t.Fatalf("expected rerouted _index metrics-nginx-prod, got %v", rerouteDoc["_index"])
	}

	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_index_template/r70_res_ds_tpl", `{"index_patterns":["r70_res_ds*"],"data_stream":{}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/_data_stream/r70_res_ds", ``, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_res_open", `{"aliases":{"r70_res_al":{}}}`, nil)
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_resolve/index/r70_res_*?expand_wildcards=open,hidden", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on _resolve/index, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodHead, "/_resolve/index/r70_res_*", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD _resolve/index, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_resolve/index/*", ``, nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST _resolve/index, got %d", st)
	}

	// 4. round61_admin_cat_stats.go: handleClusterInfoRound61, computeIndexDiskUsageRound61, validateAndRewriteStandardRetrieverRound61, authorizeMonitoringBulkRequestR66
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_info", ``, nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST _info, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_info/bad_target", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad target _info, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_info/_all,http", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _all,http _info, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodHead, "/_info/_all", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD _info/_all, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_info/http,ingest,thread_pool", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on GET _info/http,ingest,thread_pool, got %d", st)
	}

	boolStore := true
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_du_idx", `{
		"mappings":{"properties":{
			"t":{"type":"text","store":true,"fields":{"keyword":{"type":"keyword"}}},
			"n":{"type":"long","store":true},
			"v":{"type":"dense_vector","dims":2}
		}}
	}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_du_idx/_doc?refresh=true", `{"t":"hello","n":42,"v":[0.5,0.5]}`, nil)
	_ = boolStore
	du := s.computeIndexDiskUsageRound61(context.Background(), "r70_du_idx", true)
	if du == nil {
		t.Fatalf("expected non-nil disk usage map")
	}

	if _, stR, _, _ := s.validateAndRewriteStandardRetrieverRound61([]byte(`{"retriever":{"standard":{"query":{"match_all":{}},"filter":{"term":{"a":"b"}},"sort":["_doc"]}}}`)); stR != 0 {
		t.Fatalf("expected 0 rewriting valid standard retriever, got %d", stR)
	}
	if _, stR, _, _ := s.validateAndRewriteStandardRetrieverRound61([]byte(`{"retriever":{"a":{},"b":{}}}`)); stR != 400 {
		t.Fatalf("expected 400 for >1 retriever keys, got %d", stR)
	}
	if _, stR, _, _ := s.validateAndRewriteStandardRetrieverRound61([]byte(`{"query":{},"retriever":{"standard":{}}}`)); stR != 400 {
		t.Fatalf("expected 400 for query+retriever, got %d", stR)
	}
	if _, stR, _, _ := s.validateAndRewriteStandardRetrieverRound61([]byte(`{"retriever":{"standard":{"bad":1}}}`)); stR != 400 {
		t.Fatalf("expected 400 for bad standard key, got %d", stR)
	}

	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "pw"
	s.authMu.Unlock()
	s.mu.Lock()
	s.securityUsers = map[string]map[string]any{
		"mon_u": {"password": "pw", "roles": []any{"mon_role"}},
		"bad_u": {"password": "pw", "enabled": false, "roles": []any{"mon_role"}},
	}
	s.securityRoles = map[string]map[string]any{
		"mon_role": {"cluster": []any{"manage"}},
	}
	s.mu.Unlock()
	if stM, _, _ := s.authorizeMonitoringBulkRequestR66(httptest.NewRequest(http.MethodPost, "/_monitoring/bulk", nil)); stM != 401 {
		t.Fatalf("expected 401 without auth, got %d", stM)
	}
	reqMonOK := httptest.NewRequest(http.MethodPost, "/_monitoring/bulk", nil)
	reqMonOK.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("mon_u:pw")))
	if stM, _, _ := s.authorizeMonitoringBulkRequestR66(reqMonOK); stM != 0 {
		t.Fatalf("expected 0 for authorized mon_u, got %d", stM)
	}
	reqMonDis := httptest.NewRequest(http.MethodPost, "/_monitoring/bulk", nil)
	reqMonDis.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("bad_u:pw")))
	if stM, _, _ := s.authorizeMonitoringBulkRequestR66(reqMonDis); stM != 401 {
		t.Fatalf("expected 401 for disabled user, got %d", stM)
	}

	// 5. round62_admin_features.go: countDocVectorFieldPresenceR63Admin + round61_tasks_ingest.go: scoreDocAgainstESQueryRound61, classifyInvalidRenderedTemplateJSONRound61, validateUpdateRequestUnknownFieldsRound61
	vecDoc := map[string]any{
		"arr": []any{
			map[string]any{"v": []any{[]any{float64(1), float64(2)}, []float64{3, 4}}},
			map[string]any{"m": map[string]any{"k": 1}},
		},
	}
	if cnt := countDocVectorFieldPresenceR63Admin(vecDoc, "arr.v", false); cnt != 2 {
		t.Fatalf("expected vector presence count 2, got %d", cnt)
	}
	if cnt := countDocVectorFieldPresenceR63Admin(vecDoc, "arr.m", true); cnt != 1 {
		t.Fatalf("expected map presence count 1, got %d", cnt)
	}

	scoreDoc := map[string]any{"title": "hello world", "cnt": float64(5)}
	if sc, ok := scoreDocAgainstESQueryRound61(scoreDoc, &esast.Query{
		Bool: &esast.BoolQuery{
			Must:    []esast.Query{{Match: map[string]esast.MatchEntry{"title": {Query: "hello world", Operator: "and"}}}},
			Filter:  []esast.Query{{Range: map[string]esast.RangeCond{"cnt": {GTE: float64(1), LTE: float64(10)}}}},
			MustNot: []esast.Query{{Term: map[string]esast.TermEntry{"title": {Value: "absent"}}}},
			Should:  []esast.Query{{Exists: &esast.ExistsQuery{Field: "title"}}},
		},
	}); !ok || sc <= 0 {
		t.Fatalf("expected positive score from scoreDocAgainstESQueryRound61, got %v %v", sc, ok)
	}
	if et, _ := classifyInvalidRenderedTemplateJSONRound61([]byte(`{"query":{"bogus_q":{}}}`)); et != "parsing_exception" {
		t.Fatalf("expected parsing_exception for unknown query, got %s", et)
	}
	if et, _ := classifyInvalidRenderedTemplateJSONRound61([]byte(`{"query":`)); et != "x_content_e_o_f_exception" {
		t.Fatalf("expected x_content_e_o_f_exception, got %s", et)
	}
	if stU, _, msgU := validateUpdateRequestUnknownFieldsRound61([]byte(`{"docs":{"a":1}}`)); stU != 400 || !strings.Contains(msgU, "did you mean") {
		t.Fatalf("expected 400 suggestion for 'docs', got %d %s", stU, msgU)
	}
}

// ============================================================================
// 12. Analyze, HealthReport, Synonyms, Cat Help/Sort, BoundMaps & PreResolve
// ============================================================================

func TestRound70Cov_AdminOps_AnalyzeHealthCatSynonymsAndBounds(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. round62_admin_features.go: boundInt64DocMapLockedR62Admin, boundBoolDocMapLockedR62Admin, boundStringDocMapLockedR62Admin
	mI := make(map[string]int64, maxDocMetaPerIndexR62Admin+5)
	mB := make(map[string]bool, maxDocMetaPerIndexR62Admin+5)
	mS := make(map[string]string, maxDocMetaPerIndexR62Admin+5)
	for i := 0; i < maxDocMetaPerIndexR62Admin+5; i++ {
		k := fmt.Sprintf("k_%d", i)
		mI[k] = int64(i)
		mB[k] = true
		mS[k] = k
	}
	boundInt64DocMapLockedR62Admin(mI, "k_0")
	boundBoolDocMapLockedR62Admin(mB, "k_0")
	boundStringDocMapLockedR62Admin(mS, "k_0")
	if len(mI) > maxDocMetaPerIndexR62Admin || len(mB) > maxDocMetaPerIndexR62Admin || len(mS) > maxDocMetaPerIndexR62Admin {
		t.Fatalf("expected bounded maps <= %d", maxDocMetaPerIndexR62Admin)
	}

	// 2. round62_admin_features.go: serveAnalyzeR62Admin
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_an_idx", `{
		"settings":{"analysis":{"analyzer":{"html_an":{"tokenizer":"standard","char_filter":["htmlStrip"]}}}},
		"mappings":{"properties":{"body":{"type":"text","analyzer":"html_an"}}}
	}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_an_idx2", `{"aliases":{"r70_an_multi":{"is_write_index":false}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_an_idx/_alias/r70_an_multi", `{}`, nil)

	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_analyze", ``, nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _analyze, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_an_multi/_analyze", `{"text":"hi"}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on multi-index alias _analyze, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/missing_an_idx/_analyze", `{"text":"hi"}`, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing index _analyze, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_analyze", `{"text":"hi","bad_key":1}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsupported _analyze key, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_analyze?text=a&text=b&filter=lowercase&char_filter=htmlStrip&attributes=term&explain=true", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on GET _analyze with query params, got %d", st)
	}
	s.SetTargetESVersion("7.17.0")
	st, hdrs, _, raw := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_an_idx/_analyze", `{"field":"body","text":"<b>Hi</b>","explain":"true","attributes":"term"}`, nil)
	if st != http.StatusOK || hdrs.Get("Warning") == "" {
		t.Fatalf("expected 200 with htmlStrip deprecation warning, got %d %s", st, raw)
	}
	s.SetTargetESVersion("8.15.0")

	// 3. round61_admin_cat_stats.go: buildHealthReportResponseRound61 & expandSearchBodySynonymsRound61
	s.mu.Lock()
	s.indices["r70_hr_red"] = schema.CompileIndexSchema(s.dorisDB, "r70_hr_red", nil)
	s.indexCustomSettings["r70_hr_red"] = map[string]any{
		"index.number_of_shards":          "1",
		"index.number_of_replicas":        "0",
		"index.routing.allocation.enable": "none",
	}
	s.indices["r70_hr_yellow"] = schema.CompileIndexSchema(s.dorisDB, "r70_hr_yellow", nil)
	s.indexCustomSettings["r70_hr_yellow"] = map[string]any{
		"index.number_of_shards":          "1",
		"index.number_of_replicas":        "1",
		"index.routing.allocation.enable": "primaries",
	}
	s.mu.Unlock()
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_health_report?verbose=bad", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid verbose param, got %d", st)
	}
	if st, _, parsed, raw := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_health_report?verbose=true", ``, nil); st != http.StatusOK || parsed["status"] == nil {
		t.Fatalf("expected 200 on _health_report, got %d %s", st, raw)
	}

	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_syn_idx", `{
		"settings":{"analysis":{
			"filter":{"my_syn":{"type":"synonym","synonyms":["quick,fast","big => large"]}},
			"analyzer":{"my_syn_an":{"tokenizer":"standard","filter":["lowercase","my_syn"]}}
		}},
		"mappings":{"properties":{"msg":{"type":"text","analyzer":"my_syn_an"}}}
	}`, nil)
	rewritten := expandSearchBodySynonymsRound61(s, []string{"r70_syn_idx"}, []byte(`{
		"query":{"bool":{"must":[{"match":{"msg":"quick fox"}},{"match_phrase":{"msg":"big dog"}}]}}
	}`))
	if !strings.Contains(string(rewritten), "fast fox") || !strings.Contains(string(rewritten), "large dog") {
		t.Fatalf("expected expanded synonyms in query, got %s", string(rewritten))
	}

	// 4. round58_features.go: writeCatResponseWithHelpCols
	catRows := []map[string]any{
		{"index": "b_idx", "docs.count": "10", "extra_col": "x"},
		{"index": "a_idx", "docs.count": "2", "extra_col": "y"},
	}
	recCatHelp := httptest.NewRecorder()
	writeCatResponseWithHelpCols(recCatHelp, httptest.NewRequest(http.MethodGet, "/_cat/indices?help=true", nil), []string{"index", "docs.count"}, []string{"index", "docs.count"}, catRows)
	if recCatHelp.Code != http.StatusOK || !strings.Contains(recCatHelp.Body.String(), "docs.count") {
		t.Fatalf("expected 200 cat help output, got %d", recCatHelp.Code)
	}
	recCatSort := httptest.NewRecorder()
	writeCatResponseWithHelpCols(recCatSort, httptest.NewRequest(http.MethodGet, "/_cat/indices?h=index,docs*&s=docs.count:desc&format=json", nil), []string{"index", "docs.count"}, nil, catRows)
	if recCatSort.Code != http.StatusOK {
		t.Fatalf("expected 200 cat sort json, got %d: %s", recCatSort.Code, recCatSort.Body.String())
	}
	recCatBadSort := httptest.NewRecorder()
	writeCatResponseWithHelpCols(recCatBadSort, httptest.NewRequest(http.MethodGet, "/_cat/indices?s=index:invalid_dir", nil), []string{"index"}, nil, catRows)
	if recCatBadSort.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad cat sort dir, got %d", recCatBadSort.Code)
	}

	// 5. round61_tasks_ingest.go: validateMaxDocsAndSizePreflightRound61, writeByQuerySearchPhaseFailureRound61, formatIngestDateWithWeekYearRound61
	if _, stMD, _, _ := validateMaxDocsAndSizePreflightRound61(httptest.NewRecorder(), s, httptest.NewRequest(http.MethodPost, "/_reindex", nil), true, map[string]any{"max_docs": "not_int"}, 1, false, false); stMD != 400 {
		t.Fatalf("expected 400 on invalid max_docs string, got %d", stMD)
	}
	if _, stMD, _, _ := validateMaxDocsAndSizePreflightRound61(httptest.NewRecorder(), s, httptest.NewRequest(http.MethodPost, "/_reindex", nil), true, map[string]any{"max_docs": float64(-1)}, 1, false, false); stMD != 400 {
		t.Fatalf("expected 400 on negative max_docs, got %d", stMD)
	}
	recFail := httptest.NewRecorder()
	s.writeByQuerySearchPhaseFailureRound61(recFail, httptest.NewRequest(http.MethodPost, "/_delete_by_query", nil), "r70_syn_idx", errors.New("bad search query"))
	if recFail.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 search_phase_execution_exception, got %d", recFail.Code)
	}
	if outDate, okDate := formatIngestDateWithWeekYearRound61(time.Date(2026, 1, 5, 12, 30, 0, 0, time.UTC), "YYYY-'W'ww-e HH:mm:ss"); !okDate || !strings.Contains(outDate, "2026-W02-1") {
		t.Fatalf("unexpected formatIngestDateWithWeekYearRound61 result: %q ok=%v", outDate, okDate)
	}
}

// ============================================================================
// 13. SnapshotRestoreArtifacts, SAML, MLT, ClusterHealth, GetFieldMapping,
//     Transform & Rollup execution
// ============================================================================

func TestRound70Cov_AdminOps_SnapshotRestoreSAMLMLTHealthFieldMap(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. round57_features.go: restoreSnapshotIndexArtifacts
	rawSnap := map[string]any{
		"__settings": map[string]any{
			"src_idx": map[string]any{
				"index.number_of_shards": "2",
				"index.ignore_me":        "x",
				"index.prefix_ignored":   "y",
			},
		},
		"__default_pipelines": map[string]any{"src_idx": "dp1"},
		"__final_pipelines":   map[string]any{"src_idx": "fp1"},
		"__aliases": map[string]any{
			"src_idx": map[string]any{
				"al_restored": map[string]any{
					"filter":         map[string]any{"term": map[string]any{"k": "v"}},
					"index_routing":  "ir",
					"search_routing": "sr",
					"routing":        "r",
					"is_write_index": true,
				},
			},
		},
	}
	reqSnapMap := map[string]any{
		"ignore_index_settings": []any{"ignore_me", "prefix_*"},
		"index_settings":        map[string]any{"index": map[string]any{"refresh_interval": "5s"}, "final_pipeline": "_none"},
		"include_aliases":       true,
	}
	s.restoreSnapshotIndexArtifacts(context.Background(), rawSnap, "src_idx", "dst_restored", schema.CompileIndexSchema(s.dorisDB, "dst_restored", nil), reqSnapMap, true)
	s.mu.RLock()
	if s.indexCustomSettings["dst_restored"]["store.type"] != "snapshot" || len(s.aliases["al_restored"]) == 0 {
		s.mu.RUnlock()
		t.Fatalf("expected restored settings and aliases")
	}
	s.mu.RUnlock()

	// 2. round57_features.go: handleSecuritySAML
	callSAML := func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		segs := strings.Split(strings.Trim(path, "/"), "/")
		s.handleSecuritySAML(rec, req, segs)
		return rec.Code, rec.Body.String()
	}
	if code, _ := callSAML(http.MethodDelete, "/_security/saml/metadata", ``); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE saml metadata, got %d", code)
	}
	if code, _ := callSAML(http.MethodPost, "/_security/saml/metadata", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing realm_name, got %d", code)
	}
	if code, b := callSAML(http.MethodGet, "/_security/saml/metadata/r1", ``); code != http.StatusOK || !strings.Contains(b, "EntityDescriptor") {
		t.Fatalf("expected 200 GET saml metadata, got %d %s", code, b)
	}
	if code, b := callSAML(http.MethodPost, "/_security/saml/metadata", `{"realm_name":"r1"}`); code != http.StatusOK || !strings.Contains(b, "<md:EntityDescriptor") {
		t.Fatalf("expected 200 POST saml metadata XML, got %d %s", code, b)
	}
	if code, b := callSAML(http.MethodPost, "/_security/saml/prepare", `{"realm":"r1"}`); code != http.StatusOK || !strings.Contains(b, "SAMLRequest") {
		t.Fatalf("expected 200 saml prepare, got %d %s", code, b)
	}
	if code, _ := callSAML(http.MethodPost, "/_security/saml/authenticate", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 saml authenticate missing content, got %d", code)
	}
	code, authBody := callSAML(http.MethodPost, "/_security/saml/authenticate", `{"content":"resp","realm":"r1"}`)
	if code != http.StatusOK {
		t.Fatalf("expected 200 saml authenticate, got %d", code)
	}
	var authParsed map[string]any
	_ = json.Unmarshal([]byte(authBody), &authParsed)
	tok, _ := authParsed["access_token"].(string)
	if code, _ := callSAML(http.MethodPost, "/_security/saml/logout", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 saml logout missing token, got %d", code)
	}
	if code, _ := callSAML(http.MethodPost, "/_security/saml/logout", fmt.Sprintf(`{"token":%q}`, tok)); code != http.StatusOK {
		t.Fatalf("expected 200 saml logout, got %d", code)
	}
	if code, _ := callSAML(http.MethodPost, "/_security/saml/invalidate", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 saml invalidate missing args, got %d", code)
	}
	if code, _ := callSAML(http.MethodPost, "/_security/saml/invalidate", `{"query_string":"SAMLResponse=x"}`); code != http.StatusOK {
		t.Fatalf("expected 200 saml invalidate, got %d", code)
	}

	// 3. round63_modules_ingest.go: preResolveMoreLikeThisQueryRound63
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_mlt_idx", `{"mappings":{"properties":{"body":{"type":"text"},"tag":{"type":"keyword"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_mlt_idx/_doc/1?refresh=true", `{"body":"quick brown fox jumps","tag":"animal"}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_mlt_idx/_doc/2?refresh=true", `{"body":"lazy brown fox sleeps","tag":"animal"}`, nil)
	mltQ, mltErr := s.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r70_mlt_idx"}, &esast.MoreLikeThisQuery{
		Fields:        []string{"body"},
		Like:          []any{map[string]any{"_index": "r70_mlt_idx", "_id": "1"}, "extra quick term"},
		Unlike:        []any{"sleeps"},
		StopWords:     []string{"the"},
		MinTermFreq:   1,
		MinDocFreq:    1,
		MinWordLength: 3,
		MaxWordLength: 20,
	})
	if mltErr != nil || mltQ == nil {
		t.Fatalf("expected resolved MLT query, got %+v err=%v", mltQ, mltErr)
	}

	// 4. round61_server_crud_indices.go: handleClusterHealthR61Admin & handleGetFieldMappingR61CRUD
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_cluster/health", ``, nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _cluster/health, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_cluster/health?level=bad", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad level, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_cluster/health?wait_for_status=bad", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad wait_for_status, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_cluster/health?wait_for_events=bad", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad wait_for_events, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_cluster/health?wait_for_active_shards=bad", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad wait_for_active_shards, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_cluster/health/r70_mlt_idx?level=shards&wait_for_active_shards=all&wait_for_nodes=>=1&timeout=1s", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on _cluster/health level=shards, got %d", st)
	}

	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_fm_idx", `{
		"mappings":{"properties":{
			"txt":{"type":"text","fields":{"keyword":{"type":"keyword"}}},
			"sug":{"type":"search_as_you_type"}
		}}
	}`, nil)
	s.SetTargetESVersion("7.17.0")
	if st, hdrs, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_fm_idx/_mapping/field/txt*,sug*,_id?local=true&include_defaults=true", ``, nil); st != http.StatusOK || hdrs.Get("Warning") == "" {
		t.Fatalf("expected 200 with Warning on ES7 _mapping/field?local=true, got %d", st)
	}
	s.SetTargetESVersion("8.15.0")
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_fm_idx/_mapping/field/txt?local=true", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on ES8 _mapping/field?local=true, got %d", st)
	}

	// 5. round58_features.go: executeTransformStartRound58 & executeRollupStartRound58
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_xfm_src", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword"},"val":{"type":"double"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_xfm_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":10}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_xfm_src/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:01:00Z","host":"h1","val":20}`, nil)

	s.mu.Lock()
	if s.transforms == nil {
		s.transforms = make(map[string]map[string]any)
	}
	s.transforms["xfm_1"] = map[string]any{
		"source": map[string]any{"index": "r70_xfm_src"},
		"dest":   map[string]any{"index": "r70_xfm_dst"},
		"pivot": map[string]any{
			"group_by": map[string]any{"host": map[string]any{"terms": map[string]any{"field": "host"}}},
			"aggregations": map[string]any{
				"sum_val": map[string]any{"sum": map[string]any{"field": "val"}},
			},
		},
	}
	if s.rollupJobs == nil {
		s.rollupJobs = make(map[string]map[string]any)
	}
	s.rollupJobs["rup_1"] = map[string]any{
		"config": map[string]any{
			"index_pattern": "r70_xfm_src",
			"rollup_index":  "r70_rup_dst",
			"groups": map[string]any{
				"date_histogram": map[string]any{"field": "@timestamp", "calendar_interval": "1h"},
				"histogram":      map[string]any{"fields": []any{"val"}, "interval": 10},
				"terms":          map[string]any{"fields": []any{"host"}},
			},
			"metrics": []any{
				map[string]any{"field": "val", "metrics": []any{"min", "max", "sum", "avg", "value_count"}},
			},
		},
	}
	s.mu.Unlock()

	if err := s.executeTransformStartRound58(context.Background(), "missing_xfm"); err == nil {
		t.Fatalf("expected error on missing transform")
	}
	if err := s.executeTransformStartRound58(context.Background(), "xfm_1"); err != nil {
		t.Fatalf("executeTransformStartRound58 failed: %v", err)
	}
	if err := s.executeRollupStartRound58(context.Background(), "missing_rup"); err == nil {
		t.Fatalf("expected error on missing rollup job")
	}
	if err := s.executeRollupStartRound58(context.Background(), "rup_1"); err != nil {
		t.Fatalf("executeRollupStartRound58 failed: %v", err)
	}
}

func TestRound70Cov_AdminOps_StreamLoadRetryAndSQLEval(t *testing.T) {
	// 1. streamload.go: loadSingleNDJSONBatchWithOptions
	var mode atomic.Int32
	var hits atomic.Int32
	var beURL string
	beSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/err":
			_, _ = w.Write([]byte("filtered detail"))
		default:
			_, _ = w.Write([]byte(`{"Status":"Success"}`))
		}
	}))
	defer beSrv.Close()
	beURL = beSrv.URL

	feSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/get_load_state") {
			if mode.Load() == 5 {
				_, _ = w.Write([]byte(`{"data":{"state":"VISIBLE"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"state":"ABORTED"}}`))
			return
		}
		n := hits.Add(1)
		switch mode.Load() {
		case 0: // 307 redirect to BE -> Success
			http.Redirect(w, r, beURL+r.URL.Path, http.StatusTemporaryRedirect)
		case 1: // 503 then Label Already Exists VISIBLE (attempt > 1 returns nil)
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`busy`))
				return
			}
			_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"VISIBLE"}`))
		case 2: // COMMITTED twice (!syncRefresh && attempt > 1 returns nil)
			_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"COMMITTED"}`))
		case 3: // PREPARE -> ABORTED -> Fail with ErrorURL
			if n == 1 {
				_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"PREPARE"}`))
				return
			}
			if n == 2 {
				_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"ABORTED"}`))
				return
			}
			_, _ = w.Write([]byte(`{"Status":"Fail","Message":"perm","ErrorURL":"` + beURL + `/err"}`))
		case 4: // Filtered rows > 0
			_, _ = w.Write([]byte(`{"Status":"Success","NumberFilteredRows":2,"NumberTotalRows":5,"Message":"filtered","ErrorURL":"` + beURL + `/err"}`))
		case 5: // Publish Timeout + syncRefresh=true -> VISIBLE
			_, _ = w.Write([]byte(`{"Status":"Publish Timeout","Message":"pt"}`))
		case 6: // Publish Timeout + syncRefresh=true -> ABORTED -> retry -> Fail
			if n == 1 {
				_, _ = w.Write([]byte(`{"Status":"Publish Timeout","Message":"pt","ErrorURL":"` + beURL + `/err"}`))
				return
			}
			_, _ = w.Write([]byte(`{"Status":"Publish Timeout","Message":"pt2","ErrorURL":"` + beURL + `/err"}`))
		}
	}))
	defer feSrv.Close()

	var loadedCount atomic.Int32
	c := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feSrv.URL,
		User:           "root",
		Password:       "pw",
		Database:       "db1",
		MaxRetries:     2,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     2 * time.Millisecond,
		OnLoadComplete: func(time.Duration, int64, int, error) { loadedCount.Add(1) },
	})
	if err := c.loadSingleNDJSONBatchWithOptions(context.Background(), "tbl", []byte("  \n"), false, StreamLoadOptions{}); err != nil {
		t.Fatalf("empty payload should succeed: %v", err)
	}
	badC := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: "http://169.254.169.254:8030", Database: "db1"})
	if err := badC.loadSingleNDJSONBatchWithOptions(context.Background(), "tbl", []byte(`{"a":1}`), false, StreamLoadOptions{}); err == nil {
		t.Fatalf("expected blocked host error")
	}

	traceCtx := WithTraceMeta(context.Background(), TraceMeta{
		Traceparent: "00-1234-5678-01",
		RequestID:   "req-1",
		OpaqueID:    "opq-1",
	})
	mode.Store(0)
	if err := c.loadSingleNDJSONBatchWithOptions(traceCtx, "tbl", []byte(`{"a":1}`), false, StreamLoadOptions{TableKeyModel: "duplicate"}); err != nil {
		t.Fatalf("duplicate model redirect load failed: %v", err)
	}

	// Reset BE cache so FE server is hit directly for remaining cases
	c.evictBEBase(beURL)
	for _, tc := range []struct {
		m       int32
		syncRef bool
		wantErr bool
	}{
		{1, false, false},
		{2, false, false},
		{3, false, true},
		{4, false, true},
		{5, true, false},
		{6, true, true},
	} {
		c.evictBEBase(beURL)
		mode.Store(tc.m)
		hits.Store(0)
		err := c.loadSingleNDJSONBatchWithOptions(traceCtx, "tbl", []byte(`{"a":1}`), tc.syncRef, StreamLoadOptions{})
		if (err != nil) != tc.wantErr {
			t.Fatalf("mode %d wantErr=%v got %v", tc.m, tc.wantErr, err)
		}
	}
	if loadedCount.Load() == 0 {
		t.Fatalf("expected OnLoadComplete callback to fire")
	}

	// 2. round57_features.go: evalSQLExprOnRow
	row := map[string]any{"n": int64(10), "f": 2.5, "s": "Hello", "z": int64(0), "flag": true}
	grp := []map[string]any{
		{"n": int64(10), "f": 2.5, "s": "Hello"},
		{"n": int64(20), "f": 5.5, "s": "World"},
		{"n": nil, "f": nil, "s": nil},
	}
	exprs := []sqlExpr{
		nil,
		&sqlUnaryExpr{op: "NOT", sub: &sqlColExpr{name: "flag"}},
		&sqlUnaryExpr{op: "NOT", sub: &sqlColExpr{name: "missing"}},
		&sqlUnaryExpr{op: "NOT", sub: &sqlLitExpr{val: "not_bool"}},
		&sqlUnaryExpr{op: "-", sub: &sqlColExpr{name: "n"}},
		&sqlUnaryExpr{op: "-", sub: &sqlColExpr{name: "f"}},
		&sqlUnaryExpr{op: "-", sub: &sqlColExpr{name: "s"}},
		&sqlUnaryExpr{op: "+", sub: &sqlColExpr{name: "n"}},
		&sqlIsNullExpr{sub: &sqlColExpr{name: "missing"}},
		&sqlIsNullExpr{sub: &sqlColExpr{name: "n"}, negate: true},
		&sqlInExpr{left: &sqlColExpr{name: "n"}, list: []sqlExpr{&sqlLitExpr{val: int64(5)}, &sqlLitExpr{val: int64(10)}}},
		&sqlInExpr{left: &sqlColExpr{name: "n"}, list: []sqlExpr{&sqlLitExpr{val: int64(5)}}, negate: true},
		&sqlInExpr{left: &sqlColExpr{name: "missing"}, list: []sqlExpr{&sqlLitExpr{val: int64(10)}}},
		&sqlBetweenExpr{val: &sqlColExpr{name: "n"}, low: &sqlLitExpr{val: int64(5)}, high: &sqlLitExpr{val: int64(15)}},
		&sqlBetweenExpr{val: &sqlColExpr{name: "n"}, low: &sqlLitExpr{val: int64(1)}, high: &sqlLitExpr{val: int64(5)}, negate: true},
		&sqlBetweenExpr{val: &sqlColExpr{name: "missing"}, low: &sqlLitExpr{val: int64(1)}, high: &sqlLitExpr{val: int64(5)}},
		&sqlLikeExpr{left: &sqlColExpr{name: "s"}, pattern: &sqlLitExpr{val: "Hel%"}},
		&sqlLikeExpr{left: &sqlColExpr{name: "s"}, pattern: &sqlLitExpr{val: "Foo%"}, negate: true},
		&sqlLikeExpr{left: &sqlColExpr{name: "missing"}, pattern: &sqlLitExpr{val: "x"}},
		&sqlBinaryExpr{op: "AND", left: &sqlLitExpr{val: false}, right: &sqlLitExpr{val: true}},
		&sqlBinaryExpr{op: "AND", left: &sqlLitExpr{val: true}, right: &sqlLitExpr{val: false}},
		&sqlBinaryExpr{op: "OR", left: &sqlLitExpr{val: true}, right: &sqlLitExpr{val: false}},
		&sqlBinaryExpr{op: "OR", left: &sqlLitExpr{val: false}, right: &sqlLitExpr{val: true}},
		&sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(10)}},
		&sqlBinaryExpr{op: "!=", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(11)}},
		&sqlBinaryExpr{op: "<", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(20)}},
		&sqlBinaryExpr{op: "<=", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(10)}},
		&sqlBinaryExpr{op: ">", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(5)}},
		&sqlBinaryExpr{op: ">=", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(10)}},
		&sqlBinaryExpr{op: "+", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(2)}},
		&sqlBinaryExpr{op: "-", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(2)}},
		&sqlBinaryExpr{op: "*", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(2)}},
		&sqlBinaryExpr{op: "%", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(3)}},
		&sqlBinaryExpr{op: "%", left: &sqlColExpr{name: "n"}, right: &sqlColExpr{name: "z"}},
		&sqlBinaryExpr{op: "/", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(2)}},
		&sqlBinaryExpr{op: "/", left: &sqlColExpr{name: "n"}, right: &sqlLitExpr{val: int64(3)}},
		&sqlBinaryExpr{op: "/", left: &sqlColExpr{name: "n"}, right: &sqlColExpr{name: "z"}},
		&sqlBinaryExpr{op: "+", left: &sqlColExpr{name: "n"}, right: &sqlColExpr{name: "f"}},
		&sqlBinaryExpr{op: "-", left: &sqlColExpr{name: "n"}, right: &sqlColExpr{name: "f"}},
		&sqlBinaryExpr{op: "*", left: &sqlColExpr{name: "n"}, right: &sqlColExpr{name: "f"}},
		&sqlBinaryExpr{op: "%", left: &sqlColExpr{name: "f"}, right: &sqlLitExpr{val: 1.5}},
		&sqlBinaryExpr{op: "%", left: &sqlColExpr{name: "f"}, right: &sqlLitExpr{val: 0.0}},
		&sqlFuncExpr{name: "COUNT", starArg: true},
		&sqlFuncExpr{name: "COUNT"},
		&sqlFuncExpr{name: "COUNT", distinct: true, args: []sqlExpr{&sqlColExpr{name: "n"}}},
		&sqlFuncExpr{name: "COUNT", args: []sqlExpr{&sqlColExpr{name: "n"}}},
		&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "n"}}},
		&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "f"}}},
		&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "missing"}}},
		&sqlFuncExpr{name: "AVG", args: []sqlExpr{&sqlColExpr{name: "n"}}},
		&sqlFuncExpr{name: "AVG", args: []sqlExpr{&sqlColExpr{name: "missing"}}},
		&sqlFuncExpr{name: "MIN", args: []sqlExpr{&sqlColExpr{name: "n"}}},
		&sqlFuncExpr{name: "MAX", args: []sqlExpr{&sqlColExpr{name: "n"}}},
		&sqlFuncExpr{name: "LOWER", args: []sqlExpr{&sqlColExpr{name: "s"}}},
	}
	for _, ex := range exprs {
		_ = evalSQLExprOnRow(ex, row, grp)
	}

	// 3. round58_features.go: collectSourceDocsWithRuntimeForJob
	s, h := newAdminOpsTestServerR70(t)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_csrc", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_csrc/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`, nil)
	if _, _, err := s.collectSourceDocsWithRuntimeForJob(context.Background(), nil, nil, nil); err != nil {
		t.Fatalf("empty srcIndices should not err: %v", err)
	}
	rtMap := map[string]esast.FieldProperty{
		"rt_d": {Type: "date", Script: map[string]any{"source": "emit(doc['@timestamp'].value.toInstant().toEpochMilli())"}},
		"rt_k": {Type: "keyword", Script: map[string]any{"source": "emit(doc['msg'].value + '_rt')"}},
	}
	evalDocs, srcDocs, err := s.collectSourceDocsWithRuntimeForJob(context.Background(), []string{"r70_csrc"}, map[string]any{"match_all": map[string]any{}}, rtMap)
	if err != nil || len(evalDocs) != 1 || len(srcDocs) != 1 {
		t.Fatalf("collectSourceDocsWithRuntimeForJob failed: len=%d/%d err=%v", len(evalDocs), len(srcDocs), err)
	}
}

func TestRound70Cov_AdminOps_FieldCapsPITWordClxAndMappings(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. round61_admin_cat_stats.go: handleFieldCapsRound61 (time_series, composite runtime, dynamic fields, search_as_you_type)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_fc_ts", `{
		"settings":{"index.mode":"time_series"},
		"mappings":{
			"runtime":{"comp_rt":{"type":"composite","fields":{"sub_l":{"type":"long"},"sub_t":{"type":"text"}}}},
			"properties":{
				"host":{"type":"keyword","time_series_dimension":true,"fields":{"raw":{"type":"keyword","doc_values":false}}},
				"cpu":{"type":"double","time_series_metric":"gauge","fields":{"avg":{"type":"double","time_series_metric":"gauge"}}},
				"sug":{"type":"search_as_you_type"},
				"nested_obj":{"type":"object","properties":{"dim":{"type":"keyword","time_series_dimension":true}}}
			}
		}
	}`, nil)
	s.mu.Lock()
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	s.dataStreams["ds_r70_fc"] = map[string]any{
		"name":    "ds_r70_fc",
		"indices": []any{map[string]any{"index_name": ".ds-ds_r70_fc-000001"}},
	}
	if s.indexCustomSettings["r70_fc_ts"] == nil {
		s.indexCustomSettings["r70_fc_ts"] = make(map[string]any)
	}
	s.indexCustomSettings["r70_fc_ts"]["index.mode"] = "time_series"
	s.mu.Unlock()
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_fc_ts/_doc/1?refresh=true", `{"host":"h1","cpu":1.5,"dyn_str":"abc","dyn_num":42,"createdAt":1700000000000}`, nil)
	s.SetTargetESVersion("8.15.0")
	if st, _, body, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_ts,.ds-ds_r70_fc-000001/_field_caps?fields=*&include_unmapped=true&include_empty_fields=false", `{
		"runtime_mappings":{"req_comp":{"type":"composite","fields":{"k":{"type":"keyword"},"bad":{}}}},
		"index_filter":{"term":{"host":"h1"}}
	}`, nil); st != http.StatusOK || body["fields"] == nil {
		t.Fatalf("expected 200 on complex _field_caps, got %d %v", st, body)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_fc_ts/_field_caps?fields=host,unmapped_f&include_unmapped=true&types=keyword,unmapped", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on _field_caps with type filter, got %d", st)
	}

	// 2. round58_features.go: handlePITRound58 branches
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_fc_ts/_pit", ``, nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _pit, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_ts/_pit?keep_alive=bad", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad keep_alive, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_ts/_pit?keep_alive=1m", `{"unknown_key":1}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown key in PIT body, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/missing_pit_idx/_pit?keep_alive=1m", ``, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing index PIT, got %d", st)
	}
	stPit, _, pitResp, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_fc_ts/_pit?keep_alive=1m", `{"index_filter":{"term":{"host":"h1"}}}`, nil)
	if stPit != http.StatusOK || pitResp["id"] == "" {
		t.Fatalf("expected 200 on POST _pit with index_filter, got %d %v", stPit, pitResp)
	}
	pitID, _ := pitResp["id"].(string)
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_pit", fmt.Sprintf(`{"id":%q}`, pitID), nil); st != http.StatusOK {
		t.Fatalf("expected 200 on DELETE _pit, got %d", st)
	}

	// 3. round63_modules_ingest.go: parseWordClxPieceTableRound63 & preResolveMultiTargetPercolateRound63
	// WordDocument + Table CLX with Prc(0x01) + Pcdt(0x02) containing ANSI piece + UTF-16 piece
	wd := make([]byte, 64)
	copy(wd[10:], []byte("ABC"))
	u16 := utf16.Encode([]rune("XY"))
	binary.LittleEndian.PutUint16(wd[32:], u16[0])
	binary.LittleEndian.PutUint16(wd[34:], u16[1])

	var clxBuf bytes.Buffer
	clxBuf.WriteByte(0x01) // Prc
	_ = binary.Write(&clxBuf, binary.LittleEndian, uint16(1))
	clxBuf.WriteByte(0x99)
	clxBuf.WriteByte(0x02) // Pcdt
	// 2 pieces => 4*(2+1) + 8*2 = 28 bytes
	_ = binary.Write(&clxBuf, binary.LittleEndian, uint32(28))
	_ = binary.Write(&clxBuf, binary.LittleEndian, uint32(0)) // cp0
	_ = binary.Write(&clxBuf, binary.LittleEndian, uint32(3)) // cp1 (3 chars ANSI)
	_ = binary.Write(&clxBuf, binary.LittleEndian, uint32(5)) // cp2 (2 chars UTF16)
	// PCD 0: ANSI offset 10 => fc = 20 | 0x40000000
	var pcd0 [8]byte
	binary.LittleEndian.PutUint32(pcd0[2:6], uint32(20)|0x40000000)
	clxBuf.Write(pcd0[:])
	// PCD 1: UTF-16 offset 32 => fc = 32
	var pcd1 [8]byte
	binary.LittleEndian.PutUint32(pcd1[2:6], uint32(32))
	clxBuf.Write(pcd1[:])

	if txt, ok := parseWordClxPieceTableRound63(wd, clxBuf.Bytes(), 5); !ok || txt != "ABCXY" {
		t.Fatalf("expected 'ABCXY', got %q ok=%v", txt, ok)
	}
	if _, ok := parseWordClxPieceTableRound63(wd, []byte{0x02, 4, 0, 0, 0}, 0); ok {
		t.Fatalf("expected false on short plcPcd")
	}

	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_perc_only", `{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_non_perc", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_perc_only/_doc/p1?refresh=true", `{"query":{"match":{"msg":"hello"}}}`, nil)
	pq := &esast.PercolateQuery{Field: "query", Document: map[string]any{"msg": "hello world"}}
	if resQ, handled, err := s.preResolveMultiTargetPercolateRound63(context.Background(), []string{"r70_perc_only", "r70_non_perc"}, pq); err != nil || !handled || resQ == nil {
		t.Fatalf("expected multi-target percolate match, handled=%v err=%v", handled, err)
	}
	pqNo := &esast.PercolateQuery{Field: "query", Document: map[string]any{"msg": "nomatch"}}
	if resQ, handled, err := s.preResolveMultiTargetPercolateRound63(context.Background(), []string{"r70_perc_only", "r70_non_perc"}, pqNo); err != nil || !handled || resQ == nil || resQ.MatchNone == nil {
		t.Fatalf("expected MatchNone on unmatched multi-target percolate, got %+v handled=%v err=%v", resQ, handled, err)
	}

	// 4. round61_server_crud_indices.go: resolveGetAliasTargetIndicesR61CRUD & handleGetMappingsWithTypesR61CRUD
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodHead, "/nonexist_alias_idx/_alias?allow_no_indices=false", ``, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD missing concrete _alias, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_missing*/_alias?expand_wildcards=none&allow_no_indices=false", ``, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 on wildcard expand_wildcards=none _alias, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodHead, "/*/_alias?expand_wildcards=none&allow_no_indices=false", ``, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD * expand_wildcards=none _alias, got %d", st)
	}
	s.SetTargetESVersion("7.17.0")
	if st, hdrs, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_fc_ts/_mapping/_doc", ``, nil); st != http.StatusOK || hdrs.Get("Warning") == "" {
		t.Fatalf("expected 200 with Warning on ES7 _mapping/_doc, got %d", st)
	}
	s.SetTargetESVersion("8.15.0")
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_fc_ts/_mapping/_doc", ``, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on ES8 _mapping/_doc, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/r70_missing*/_mapping?expand_wildcards=none&allow_no_indices=false", ``, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 on expand_wildcards=none _mapping, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, "/_all/_mapping", ``, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on _all/_mapping, got %d", st)
	}
}

func TestRound70Cov_AdminOps_RemoteReindexScriptDownsampleAndHooks(t *testing.T) {
	s, h := newAdminOpsTestServerR70(t)

	// 1. round61_tasks_ingest.go: executeRemoteReindexRound61 with script (noop, delete, mutate index/id) & routing variants
	s.SetRemoteReindexWhitelistForTest("127.0.0.1:*")
	s.SetRemoteReindexAllowPrivateIPs(true)
	t.Cleanup(func() { s.SetRemoteReindexAllowPrivateIPs(false) })

	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_rem_dst", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_rem_alt", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil)

	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/_search/scroll"):
			_, _ = w.Write([]byte(`{"_scroll_id":"sc1","hits":{"total":{"value":3},"hits":[]}}`))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			_, _ = w.Write([]byte(`{
				"_scroll_id":"sc1",
				"hits":{
					"total":{"value":3},
					"hits":[
						{"_id":"d1","_routing":"rt1","_version":2,"_source":{"msg":"keep","act":"mut"}},
						{"_id":"d2","_parent":"p1","_version":1,"_source":{"msg":"skip","act":"noop"}},
						{"_id":"d3","_version":1,"_source":{"msg":"gone","act":"del"}}
					]
				}
			}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer remoteSrv.Close()

	reidxBody := fmt.Sprintf(`{
		"source":{"remote":{"host":%q},"index":"remote_src"},
		"dest":{"index":"r70_rem_dst","routing":"=fixed_rt"},
		"script":{"source":"if (ctx._source.act == 'noop') { ctx.op = 'noop'; } else if (ctx._source.act == 'del') { ctx.op = 'delete'; } else { ctx._index = 'r70_rem_alt'; ctx._id = ''; ctx._routing = 'rt2'; }"}
	}`, remoteSrv.URL)
	if st, _, resp, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", reidxBody, nil); st != http.StatusOK || resp["deleted"] == nil {
		t.Fatalf("expected 200 on remote reindex with script, got %d %v", st, resp)
	}
	// Also routing=discard without script
	reidxDiscard := fmt.Sprintf(`{"source":{"remote":{"host":%q},"index":"remote_src"},"dest":{"index":"r70_rem_dst","routing":"discard"}}`, remoteSrv.URL)
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_reindex", reidxDiscard, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on remote reindex routing=discard, got %d", st)
	}

	// 2. round63_modules_ingest.go: collectPipelineHooksForWriteRound63 & finalizeReroutedDestinationRound63
	s.mu.Lock()
	if s.pipelines == nil {
		s.pipelines = make(map[string]map[string]any)
	}
	s.pipelines["r70_sub_pipe"] = map[string]any{
		"processors": []any{
			map[string]any{"attachment": map[string]any{
				"field":         "raw_b64",
				"target_field":  "att",
				"indexed_chars": 500,
				"properties":    []any{"content"},
				"remove_binary": true,
			}},
			map[string]any{"user_agent": map[string]any{"field": "ua"}},
		},
	}
	s.pipelines["r70_main_pipe"] = map[string]any{
		"processors": []any{
			map[string]any{"pipeline": map[string]any{"name": "r70_sub_pipe"}},
		},
	}
	s.pipelines["r70_grok_pipe"] = map[string]any{
		"processors": []any{
			map[string]any{"grok": map[string]any{"field": "big", "patterns": []any{"%{DATA:x}"}}},
		},
	}
	s.pipelines["r70_dissect_pipe"] = map[string]any{
		"processors": []any{
			map[string]any{"dissect": map[string]any{"field": "big", "pattern": "%{a}"}},
		},
	}
	s.pipelines["r70_reroute_def"] = map[string]any{
		"processors": []any{map[string]any{"set": map[string]any{"field": "via_def", "value": true}}},
	}
	s.pipelines["r70_reroute_fin"] = map[string]any{
		"processors": []any{map[string]any{"set": map[string]any{"field": "via_fin", "value": true}}},
	}
	s.indexDefaultPipelines["r70_hook_idx"] = "r70_main_pipe"
	s.indexDefaultPipelines["r70_reroute_dst"] = "r70_reroute_def"
	s.indexFinalPipelines["r70_reroute_dst"] = "r70_reroute_fin"
	s.mu.Unlock()

	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_reroute_dst", `{"mappings":{"properties":{"via_def":{"type":"boolean"}}}}`, nil)
	okDoc := json.RawMessage(`{"raw_b64":"aGVsbG8=","ua":"Mozilla/5.0"}`)
	attList, uaList, hookErr := s.collectPipelineHooksForWriteRound63("r70_hook_idx", "", "", okDoc)
	if hookErr != nil || len(attList) != 1 || len(uaList) != 1 {
		t.Fatalf("expected attachment + ua hooks, got att=%d ua=%d err=%v", len(attList), len(uaList), hookErr)
	}
	oversized := json.RawMessage(fmt.Sprintf(`{"big":%q}`, strings.Repeat("x", maxIngestGrokDissectBytesRound63+16)))
	if _, _, err := s.collectPipelineHooksForWriteRound63("r70_hook_idx", "r70_grok_pipe", "", oversized); err == nil {
		t.Fatalf("expected oversized grok error")
	}
	if _, _, err := s.collectPipelineHooksForWriteRound63("r70_hook_idx", "r70_dissect_pipe", "", oversized); err == nil {
		t.Fatalf("expected oversized dissect error")
	}

	rerRes := &IngestWriteResultRound61{
		TargetIndex: "r70_reroute_dst",
		DocID:       "doc1",
		Doc:         json.RawMessage(`{"x":1}`),
	}
	if st, et, er := s.finalizeReroutedDestinationRound63("r70_orig_idx", rerRes); st != 0 {
		t.Fatalf("expected finalizeReroutedDestinationRound63 ok, got %d %s %s", st, et, er)
	}

	// 3. round63_modules_ingest.go: serveDownsampleIndexRound63 with nested index settings + gauge aggregate map
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_rich_src", `{
		"settings":{"index.mode":"time_series"},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"type":"keyword","time_series_dimension":true},
			"cpu":{"type":"double","time_series_metric":"gauge"},
			"reqs":{"type":"long","time_series_metric":"counter"}
		}}
	}`, nil)
	s.mu.Lock()
	if s.indexCustomSettings["r70_ds_rich_src"] == nil {
		s.indexCustomSettings["r70_ds_rich_src"] = make(map[string]any)
	}
	s.indexCustomSettings["r70_ds_rich_src"]["index.mode"] = "time_series"
	s.indexCustomSettings["r70_ds_rich_src"]["index"] = map[string]any{"number_of_replicas": 0, "default_pipeline": "skip_me"}
	s.mu.Unlock()
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_rich_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:10Z","host":"h1","cpu":{"min":1.0,"max":5.0,"sum":6.0,"value_count":2},"reqs":10}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_rich_src/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:00:20Z","host":"h1","cpu":4.0,"reqs":15}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_rich_src/_doc/bad_ts?refresh=true", `{"host":"h1","cpu":1.0}`, nil)
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_ds_rich_src/_downsample/r70_ds_rich_out", `{"fixed_interval":"1m"}`, nil); st != http.StatusOK {
		t.Fatalf("expected 200 on rich _downsample, got %d", st)
	}

	// 4. round61_server_crud_indices.go: handlePutMappingR61CRUD error branches
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_rem_dst/_mapping", `{"properties":{"bad_alias":{"type":"alias","path":"missing_target"}}}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid alias path in mapping, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_rem_dst/_mapping", `{"runtime":{"r1":{"type":"keyword","script":{"source":"syntax error ((("}}}}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid runtime painless script, got %d", st)
	}
	s.mu.Lock()
	if tsSch := s.indices["r70_ds_rich_src"]; tsSch != nil {
		tsSch.RoutingPath = []string{"host"}
		if cpuFB, okCPU := tsSch.Fields["cpu"]; okCPU {
			cpuFB.TimeSeriesMetric = "gauge"
			tsSch.Fields["cpu"] = cpuFB
		}
	}
	s.mu.Unlock()
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_rich_src/_mapping", `{"_routing":{"required":true}}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for routing on time_series index, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_rich_src/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for TSDB runtime field on routing_path, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_rich_src/_mapping", `{"runtime":{"cpu":{"type":"double"}}}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for TSDB runtime field shadowing time_series_metric, got %d", st)
	}
	if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_ds_rich_src/_mapping", `{"properties":{"nest_bad":{"type":"nested"}}}`, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for nested field in TSDB index, got %d", st)
	}

	// 5. round57_features.go: handleEQLSearchAPIRound57 sequence with absent `![...]` stage
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_eql_abs", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"event.category":{"type":"keyword"},"pid":{"type":"long"},"msg":{"type":"keyword"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_eql_abs/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:01Z","event.category":"proc","pid":1,"msg":"start"}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_eql_abs/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:00:02Z","event.category":"proc","pid":1,"msg":"kill"}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_eql_abs/_doc/3?refresh=true", `{"@timestamp":"2026-01-01T00:00:03Z","event.category":"proc","pid":1,"msg":"done"}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_eql_abs/_doc/4?refresh=true", `{"@timestamp":"2026-01-01T00:00:04Z","event.category":"proc","pid":2,"msg":"start"}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_eql_abs/_doc/5?refresh=true", `{"@timestamp":"2026-01-01T00:00:05Z","event.category":"proc","pid":2,"msg":"done"}`, nil)
	if st, _, eqlBody, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_eql_abs/_eql/search", `{"query":"sequence by pid with maxspan=10s [proc where msg == \"start\"] ![proc where msg == \"kill\"] [proc where msg == \"done\"]"}`, nil); st != http.StatusOK || eqlBody["hits"] == nil {
		t.Fatalf("expected 200 on EQL absent stage sequence, got %d %v", st, eqlBody)
	}
}

func TestRound70Cov_AdminOps_ScrollPaginationCatAndAnalyze(t *testing.T) {
	_, h := newAdminOpsTestServerR70(t)

	// 1. round61_server_crud_indices.go: executeStatefulScrollR61CRUD multi-page & EOF
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_scr_idx", `{"mappings":{"properties":{"n":{"type":"long"}}}}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_scr_idx/_doc/1?refresh=true", `{"n":1}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_scr_idx/_doc/2?refresh=true", `{"n":2}`, nil)
	_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodPut, "/r70_scr_idx/_doc/3?refresh=true", `{"n":3}`, nil)

	st1, _, s1, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/r70_scr_idx/_search?scroll=1m", `{"size":1,"track_total_hits":true,"sort":[{"n":"asc"}]}`, nil)
	if st1 != http.StatusOK {
		t.Fatalf("expected 200 initial scroll, got %d %v", st1, s1)
	}
	scID, _ := s1["_scroll_id"].(string)
	for i := 0; i < 4 && scID != ""; i++ {
		stp, _, sp, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_search/scroll?rest_total_hits_as_int=true", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scID), nil)
		if stp != http.StatusOK {
			t.Fatalf("expected 200 scroll page %d, got %d %v", i, stp, sp)
		}
		if next, _ := sp["_scroll_id"].(string); next != "" {
			scID = next
		}
	}
	if scID != "" {
		_, _, _, _ = doAdminOpsHTTPR70(t, h, http.MethodDelete, "/_search/scroll", fmt.Sprintf(`{"scroll_id":%q}`, scID), nil)
		if stDel, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scID), nil); stDel != http.StatusNotFound {
			t.Fatalf("expected 404 on cleared scroll_id, got %d", stDel)
		}
	}

	// 2. round58_features.go: writeCatResponseWithHelpCols text verbose, sort, yaml, help
	for _, u := range []string{
		"/_cat/indices?v=true&s=index:desc&h=index,docs.count,store.size&format=text",
		"/_cat/indices?v=true&h=index,docs.count&format=yaml",
		"/_cat/indices?help=true",
		"/_cat/indices?format=csv",
	} {
		if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodGet, u, ``, nil); st != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d", u, st)
		}
	}

	// 3. round62_admin_features.go: serveAnalyzeR62Admin explain/char_filter/filter/tokenizer
	for _, body := range []string{
		`{"explain":true,"char_filter":["html_strip"],"tokenizer":{"type":"ngram","min_gram":2,"max_gram":3},"filter":["lowercase",{"type":"stop","stopwords":["the"]}],"text":"<b>The Cat</b>"}`,
		`{"explain":true,"analyzer":"whitespace","text":"one two"}`,
	} {
		if st, _, _, _ := doAdminOpsHTTPR70(t, h, http.MethodPost, "/_analyze", body, nil); st != http.StatusOK {
			t.Fatalf("expected 200 on _analyze %s, got %d", body, st)
		}
	}
}

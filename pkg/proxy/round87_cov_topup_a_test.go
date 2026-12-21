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
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR87CovAServer() (*Server, *MemoryBackend) {
	mem := NewMemoryBackend(false)
	srv := NewServer("es_compat", mem, transpiler.TranspilerOptions{ES8Compat: true})
	return srv, mem
}

func doR87CovAReq(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doR87CovAAuthReq(h http.Handler, method, path, body, user, pass string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func addR87CovAUser(s *Server, username, pass string, roles []string, enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	s.securityUsers[username] = map[string]any{
		"username":          username,
		"roles":             roles,
		"enabled":           enabled,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(pass),
	}
}

func addR87CovARole(s *Server, roleName string, role map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles[roleName] = role
}

func withR87CovAPrincipal(r *http.Request, p *securityPrincipalR67) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, p))
}

func TestRound87CovA_Round56ESQLCompareAndNumbers(t *testing.T) {
	t.Parallel()

	// compareInt64Float64ExactR87 branches
	if compareInt64Float64ExactR87(5, math.NaN()) != -1 {
		t.Fatal("expected -1 for NaN")
	}
	if compareInt64Float64ExactR87(5, math.Inf(1)) != -1 {
		t.Fatal("expected -1 for +Inf")
	}
	if compareInt64Float64ExactR87(5, 9223372036854775808.0) != -1 {
		t.Fatal("expected -1 for >= 2^63")
	}
	if compareInt64Float64ExactR87(5, math.Inf(-1)) != 1 {
		t.Fatal("expected 1 for -Inf")
	}
	if compareInt64Float64ExactR87(5, -9223372036854775809.0-1e10) != 1 {
		t.Fatal("expected 1 for < -2^63")
	}
	if compareInt64Float64ExactR87(5, 5.5) != -1 {
		t.Fatal("expected -1 for 5 vs 5.5")
	}
	if compareInt64Float64ExactR87(-5, -5.5) != 1 {
		t.Fatal("expected 1 for -5 vs -5.5")
	}

	// compareUint64Float64ExactR87 branches
	if compareUint64Float64ExactR87(5, math.NaN()) != -1 {
		t.Fatal("expected -1 for NaN")
	}
	if compareUint64Float64ExactR87(5, math.Inf(1)) != -1 {
		t.Fatal("expected -1 for +Inf")
	}
	if compareUint64Float64ExactR87(5, 18446744073709551616.0) != -1 {
		t.Fatal("expected -1 for >= 2^64")
	}
	if compareUint64Float64ExactR87(5, math.Inf(-1)) != 1 {
		t.Fatal("expected 1 for -Inf")
	}
	if compareUint64Float64ExactR87(5, -1.0) != 1 {
		t.Fatal("expected 1 for < 0")
	}
	if compareUint64Float64ExactR87(3, 5.0) != -1 {
		t.Fatal("expected -1 for 3 vs 5.0")
	}
	if compareUint64Float64ExactR87(7, 5.0) != 1 {
		t.Fatal("expected 1 for 7 vs 5.0")
	}
	if compareUint64Float64ExactR87(5, 5.5) != -1 {
		t.Fatal("expected -1 for 5 vs 5.5")
	}
	if compareUint64Float64ExactR87(5, 5.0) != 0 {
		t.Fatal("expected 0 for 5 vs 5.0")
	}
	// Trigger f < trunc branch with a negative zero-ish float? trunc(-0.5) is -0 which is <0 caught above,
	// so only non-negative floats reach line 5038 where f >= trunc. Still good to cover the rest.

	// compareESQLValues int64 vs uint64, uint64 vs uint64, uint64 vs int64, NaN, fallback
	if compareESQLValues(int64(-1), uint64(5)) != -1 {
		t.Fatal("expected -1")
	}
	if compareESQLValues(int64(10), uint64(5)) != 1 {
		t.Fatal("expected 1")
	}
	if compareESQLValues(uint64(2), uint64(5)) != -1 {
		t.Fatal("expected -1")
	}
	if compareESQLValues(uint64(8), uint64(5)) != 1 {
		t.Fatal("expected 1")
	}
	if compareESQLValues(uint64(5), uint64(5)) != 0 {
		t.Fatal("expected 0")
	}
	if compareESQLValues(uint64(5), int64(-2)) != 1 {
		t.Fatal("expected 1")
	}
	if compareESQLValues(uint64(2), int64(5)) != -1 {
		t.Fatal("expected -1")
	}
	if compareESQLValues(math.NaN(), math.NaN()) != 0 {
		t.Fatal("expected 0 for NaN vs NaN")
	}
	if compareESQLValues(float32(1.0), math.NaN()) != -1 {
		t.Fatal("expected -1 for 1.0 vs NaN")
	}
	if compareESQLValues(struct{ x int }{1}, struct{ x int }{2}) >= 0 {
		t.Fatal("expected string fallback comparison < 0")
	}

	// toESQLNumber uint64
	if fv, ok := toESQLNumber(uint64(42)); !ok || fv != 42.0 {
		t.Fatalf("unexpected toESQLNumber(uint64): %v %v", fv, ok)
	}
}

func TestRound87CovA_Round56ESQLParsingAndAggs(t *testing.T) {
	t.Parallel()

	// splitESQLAssignment with escaped single and double quotes
	lhs, rhs, ok := splitESQLAssignment(`x = 'it\'s' + "a\"b"`)
	if !ok || lhs != "x" || !strings.Contains(rhs, "it") {
		t.Fatalf("unexpected splitESQLAssignment: %q %q %v", lhs, rhs, ok)
	}

	// bindESQLParamsInStage with missing param leaves '?'
	cur := 0
	bound := bindESQLParamsInStage("a == ? AND b == ?", []any{int64(1)}, &cur)
	if !strings.Contains(bound, "?") {
		t.Fatalf("expected unbound placeholder, got %q", bound)
	}

	// tokenizeESQLExpr stops ident on hyphen
	toks := tokenizeESQLExpr("foo-bar")
	if len(toks) < 3 {
		t.Fatalf("expected foo - bar tokens, got %+v", toks)
	}

	// splitESQLStatsItemAssignmentR75 rejects unaliased call/WHERE lhs with space/parens
	if _, _, has := splitESQLStatsItemAssignmentR75("COUNT(x) WHERE a = 1"); has {
		t.Fatal("expected false for unaliased agg WHERE clause")
	}

	// parseESQLAggCall bare field -> VALUES
	if fn, arg := parseESQLAggCall("host"); fn != "VALUES" || arg != "host" {
		t.Fatalf("unexpected parseESQLAggCall: %q %q", fn, arg)
	}

	// evalESQLMultiPatternMatchR85 with nil element and all-nil slice
	if res := evalESQLMultiPatternMatchR85([]any{nil, nil}, false, func(any) bool { return false }); res != nil {
		t.Fatalf("expected nil for all-nil slice, got %v", res)
	}

	// evalESQLFunc LOWER with empty/nil args
	if evalESQLFunc("LOWER", nil) != nil {
		t.Fatal("expected nil for LOWER()")
	}
	if evalESQLFunc("LOWER", []any{nil}) != nil {
		t.Fatal("expected nil for LOWER(nil)")
	}

	// parseComparison edge cases via evalESQLExpr
	_ = evalESQLExpr(`"abc" RLIKE "[unclosed"`, nil)
	_ = evalESQLExpr(`arr == empty`, map[string]any{"arr": []any{1, 2}, "empty": []any{}})
	_ = evalESQLExpr(`arr == rarr`, map[string]any{"arr": []any{nil, nil}, "rarr": []any{nil, "x"}})
	_ = evalESQLExpr(`arr == rarr`, map[string]any{"arr": []any{1, 2}, "rarr": []any{3, 4}})
	_ = evalESQLExpr(`x == rarr`, map[string]any{"x": "a", "rarr": []any{nil, nil}})

	// parseUnary with non-numeric operand
	if v := evalESQLExpr(`-s`, map[string]any{"s": "notnum"}); v != nil {
		t.Fatalf("expected nil for unary minus on string, got %v", v)
	}

	// parseComparison via esqlParser directly (array/scalar edge)
	p := &esqlParser{toks: []esqlTok{{kind: esqlTokLit, val: int64(1)}, {kind: esqlTokOp, str: "=="}, {kind: esqlTokLit, val: int64(2)}}}
	_ = p.parseComparison()

	// computeESQLAggregate COUNT([]string) and VALUES(nil)
	rows := []map[string]any{
		{"tags": []string{"a", "b"}},
		{"v": nil},
		{"v": "hello"},
	}
	if cnt, tp := computeESQLAggregate("COUNT", "tags", rows); cnt != int64(2) || tp != "long" {
		t.Fatalf("unexpected COUNT([]string): %v %s", cnt, tp)
	}
	if vals, _ := computeESQLAggregate("VALUES", "v", rows); vals == nil {
		t.Fatal("expected non-nil VALUES result")
	}

	// computeESQLAggregateWithSummaryR64 branches
	summary := esqlIndexFieldSummaryRound63{}
	if _, tp := computeESQLAggregateWithSummaryR64("SUM", "bad", []map[string]any{{"bad": "notnum"}}, map[string]string{"bad": "double"}, summary); tp != "double" {
		t.Fatalf("expected double, got %s", tp)
	}
	if _, tp := computeESQLAggregateWithSummaryR64("SUM", "kw", []map[string]any{{"kw": int64(3)}}, map[string]string{"kw": "keyword"}, summary); tp == "" {
		t.Fatal("expected non-empty type")
	}
	if val, tp := computeESQLAggregateWithSummaryR64("MIN", "missing", []map[string]any{}, map[string]string{}, summary); val != nil || tp != "keyword" {
		t.Fatalf("expected nil/keyword, got %v/%s", val, tp)
	}

	// extractSearchResponseHitItems & extractHitSourceMap default/nil
	if items := extractSearchResponseHitItems(map[string]any{"hits": map[string]any{"hits": "bad"}}); items != nil {
		t.Fatalf("expected nil hit items, got %v", items)
	}
	if src := extractHitSourceMap(map[string]any{"_source": "not-a-map"}); src != nil {
		t.Fatalf("expected nil source map, got %v", src)
	}
}

func TestRound87CovA_Round56HandlersAndTemplates(t *testing.T) {
	t.Parallel()

	// enrichMLDataFrameSource with empty resultsField
	enriched := enrichMLDataFrameSource(map[string]any{"a": 1}, "outlier_detection", "")
	if enriched["ml"] == nil {
		t.Fatal("expected default ml results field")
	}

	srv, _ := newR87CovAServer()
	prio := 10
	srv.mu.Lock()
	srv.componentTemplates["comp-lc"] = map[string]any{
		"template": map[string]any{
			"lifecycle": map[string]any{"data_retention": "7d"},
		},
	}
	srv.templates["tpl-lc"] = esast.IndexTemplateRequest{
		IndexPatterns: []string{"logs-*"},
		Priority:      &prio,
		ComposedOf:    []string{"comp-lc"},
	}
	lc := srv.extractMatchingTemplateLifecycleLocked("logs-app")
	srv.dataStreams["logs-app"] = map[string]any{"name": "logs-app"}
	srv.geoipDatabases = nil
	srv.mlModelDeployments = nil
	srv.mlModelAliases = nil
	srv.mlTrainedModels["m1"] = map[string]any{"model_id": "m1", "model_type": "pytorch"}
	srv.securitySettings = nil
	srv.securityAPIKeys = nil
	srv.securityProfiles["u1"] = map[string]any{
		"uid":     "u1",
		"enabled": true,
		"user":    map[string]any{"username": "disabled_u", "roles": []string{"reader"}},
	}
	srv.mu.Unlock()
	if lc == nil || lc["enabled"] != true {
		t.Fatalf("expected enabled lifecycle, got %v", lc)
	}

	addR87CovAUser(srv, "disabled_u", "pw1", []string{"reader"}, false)
	addR87CovAUser(srv, "limited", "pw2", []string{"reader"}, true)
	addR87CovARole(srv, "reader", map[string]any{
		"indices": []any{map[string]any{"names": []string{"allowed-*"}, "privileges": []string{"read"}}},
	})

	// handleDataStreamLifecycle: wildcard skipped + forbidden
	rec := doR87CovAAuthReq(srv.Handler(), http.MethodGet, "/_data_stream/*,logs-app/_lifecycle", "", "limited", "pw2")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleIngestGeoIPDatabase initializes nil map
	rec = doR87CovAReq(srv.Handler(), http.MethodPut, "/_ingest/geoip/database/my_db", `{"type":"city"}`)
	if rec.Code >= 500 {
		t.Fatalf("unexpected geoip status %d: %s", rec.Code, rec.Body.String())
	}

	// handleMLTrainedModelSubRoute: deploy, alias, stop
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/_ml/trained_models/m1/deployment/_start", `{}`)
	if rec.Code >= 500 {
		t.Fatalf("unexpected deploy status %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPut, "/_ml/trained_models/m1/model_aliases/ma1", `{}`)
	if rec.Code >= 500 {
		t.Fatalf("unexpected alias status %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/_ml/trained_models/ma1/deployment/_stop", `{}`)
	if rec.Code >= 500 {
		t.Fatalf("unexpected stop status %d: %s", rec.Code, rec.Body.String())
	}

	// handleSecurityRound56 & profile helpers (use admin auth)
	addR87CovAUser(srv, "admin_u", "pw3", []string{"superuser"}, true)
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/profile/u1/_has_privileges", "", "admin_u", "pw3")
	if rec.Code >= 500 {
		t.Fatalf("unexpected profile _has_privileges status %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/profile/_has_privileges", "", "admin_u", "pw3")
	if rec.Code >= 500 {
		t.Fatalf("unexpected profiles _has_privileges status %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/_suggest_profiles", "", "admin_u", "pw3")
	if rec.Code >= 500 {
		t.Fatalf("unexpected _suggest_profiles status %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPut, "/_security/settings", `{"xpack.security.audit.enabled":true}`, "admin_u", "pw3")
	if rec.Code >= 500 {
		t.Fatalf("unexpected settings status %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"ck1","access":{"indices":[{"names":["logs-*"],"privileges":["read"]}]}}`, "admin_u", "pw3")
	if rec.Code >= 500 {
		t.Fatalf("unexpected cross_cluster api_key status %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRound87CovA_Round57HelpersAndValidators(t *testing.T) {
	t.Parallel()

	// validateSynonymRuleString
	if err := validateSynonymRuleString("=> rhs"); err == nil {
		t.Fatal("expected error for empty lhs synonym rule")
	}

	// normalizeCustomSettingValue []string
	cp := normalizeCustomSettingValue([]string{"a", "b"})
	if sl, ok := cp.([]string); !ok || len(sl) != 2 {
		t.Fatalf("unexpected normalized slice: %#v", cp)
	}

	// extractStringSliceAny
	if extractStringSliceAny("   ") != nil {
		t.Fatal("expected nil for blank string")
	}
	if out := extractStringSliceAny("one"); len(out) != 1 || out[0] != "one" {
		t.Fatalf("unexpected extractStringSliceAny: %v", out)
	}

	// recordAnalyticsAggsMapR65
	recordAnalyticsAggsMapR65(nil, nil)
	srv, _ := newR87CovAServer()
	recordAnalyticsAggsMapR65(srv, map[string]any{"bad": "not-a-map"})

	// extractInferencePromptOrInput
	if extractInferencePromptOrInput(nil) != "" {
		t.Fatal("expected empty string for nil body")
	}
	if extractInferencePromptOrInput(map[string]any{"input": 123}) != "123" {
		t.Fatal("expected stringified numeric input")
	}

	// validateSearchApplicationParams
	if err := validateSearchApplicationParams(map[string]any{
		"dictionary": map[string]any{
			"required": []any{"q"},
		},
	}, map[string]any{}); err == nil {
		t.Fatal("expected missing required param error")
	}
	if err := validateSearchApplicationParams(map[string]any{
		"dictionary": map[string]any{
			"properties": map[string]any{"p": "not-a-schema"},
		},
	}, map[string]any{"p": "val"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// matchesJSONSchemaType & reflectSameJSONKind
	if matchesJSONSchemaType("x", "number") {
		t.Fatal("expected false for string as number")
	}
	if !matchesJSONSchemaType(int64(7), "integer") {
		t.Fatal("expected true for int64 as integer")
	}
	if !matchesJSONSchemaType("any", "unknown_type") {
		t.Fatal("expected true for unknown schema type")
	}
	if reflectSameJSONKind("a", 1) {
		t.Fatal("expected false for string vs int")
	}

	// lookupSecurityDocField non-map intermediate
	if lookupSecurityDocField(map[string]any{"a": "scalar"}, "a.b") != nil {
		t.Fatal("expected nil for non-map intermediate")
	}

	// evalSecurityDocQueryDSL branches
	doc := map[string]any{"title": "hello world", "n": int64(5)}
	if ok, err := evalSecurityDocQueryDSL(doc, map[string]any{"match": map[string]any{"title": 123}}); err != nil || ok {
		t.Fatalf("unexpected match result: %v %v", ok, err)
	}
	if ok, err := evalSecurityDocQueryDSL(doc, map[string]any{"range": map[string]any{"n": map[string]any{"lt": int64(3)}}}); err != nil || ok {
		t.Fatalf("unexpected range lt result: %v %v", ok, err)
	}
	if ok, err := evalSecurityDocQueryDSL(doc, map[string]any{"range": map[string]any{"n": map[string]any{"lte": int64(3)}}}); err != nil || ok {
		t.Fatalf("unexpected range lte result: %v %v", ok, err)
	}
	if _, err := evalSecurityDocQueryDSL(doc, map[string]any{"bool": map[string]any{"must_not": 123}}); err == nil {
		t.Fatal("expected must_not error")
	}
	if _, err := evalSecurityDocQueryDSL(doc, map[string]any{"bool": map[string]any{"must_not": map[string]any{"bad_clause": 1}}}); err == nil {
		t.Fatal("expected must_not subclause error")
	}
	if _, err := evalSecurityDocQueryDSL(doc, map[string]any{"bool": map[string]any{"should": 123}}); err == nil {
		t.Fatal("expected should error")
	}
	if _, err := evalSecurityDocQueryDSL(doc, map[string]any{"bool": map[string]any{"should": map[string]any{"bad_clause": 1}}}); err == nil {
		t.Fatal("expected should subclause error")
	}

	// inferSimulateMappingAdditions & inferDynamicESFieldMapping
	additions := map[string]any{
		"existing": "already",
		"nested":   map[string]any{"properties": map[string]any{"k": map[string]any{"type": "keyword"}}},
	}
	declared := map[string]esast.FieldProperty{
		"nested": {Type: "object", Properties: map[string]esast.FieldProperty{}},
	}
	inferSimulateMappingAdditions(map[string]any{
		"nilf":     nil,
		"existing": "v",
		"nested":   map[string]any{"extra": float64(42)},
	}, declared, additions)
	if m := inferDynamicESFieldMapping(float64(10)); m["type"] != "long" {
		t.Fatalf("expected long for integer float64, got %v", m)
	}
}

func TestRound87CovA_Round57HandlersAndAuth(t *testing.T) {
	t.Parallel()

	srv, _ := newR87CovAServer()
	srv.mu.Lock()
	srv.securitySessions = nil
	srv.fleetSecrets = nil
	srv.indexCustomSettings = nil
	srv.migrationSystemFeatures = nil
	srv.indices["idx1"] = schema.CompileIndexSchema("es_compat", "idx1", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"x": {Type: "integer"}},
	})
	srv.mu.Unlock()

	addR87CovAUser(srv, "admin_u", "pw1", []string{"superuser"}, true)
	addR87CovAUser(srv, "reader_u", "pw2", []string{"reader_r"}, true)
	addR87CovARole(srv, "reader_r", map[string]any{
		"indices": []any{map[string]any{"names": []string{"other-*"}, "privileges": []string{"read"}}},
	})

	// preprocessSearchBodyRound57 invalid JSON & nil qvb
	if _, ok := srv.preprocessSearchBodyRound57(httptest.NewRecorder(), "idx1", []byte("{invalid")); !ok {
		t.Fatal("expected passthrough for invalid json")
	}

	// handleSecurityOIDC
	rec := doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/oidc/prepare", `{"realm":"oidc1"}`, "admin_u", "pw1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 oidc prepare, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/oidc/authenticate", `{"code":"c1"}`, "admin_u", "pw1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 oidc authenticate, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/oidc/unknown", `{}`, "admin_u", "pw1")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 oidc unknown, got %d", rec.Code)
	}

	// handleSecuritySAML
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/saml/metadata/r1", `{bad`, "admin_u", "pw1")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 saml metadata bad json, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/saml/prepare", `{bad`, "admin_u", "pw1")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 saml prepare bad json, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/saml/prepare", `{"realm":"s1"}`, "admin_u", "pw1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 saml prepare, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/saml/authenticate", `{"content":"xml"}`, "admin_u", "pw1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 saml auth, got %d", rec.Code)
	}

	// handleSecurityDelegatePKI bad JSON
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_security/delegate_pki", `{bad`, "admin_u", "pw1")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 delegate_pki bad json, got %d", rec.Code)
	}

	// handleFleetSecretsRound57
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_fleet/secrets", `{bad`, "admin_u", "pw1")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 fleet secret bad json, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_fleet/secrets", `{"value":"val-a","id":"sec1"}`, "admin_u", "pw1")
	if rec.Code >= 500 {
		t.Fatalf("unexpected fleet secret create status %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPut, "/_fleet/secrets/sec1", `{}`, "admin_u", "pw1")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 fleet secret PUT, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodGet, "/_fleet/secrets/a/b", ``, "admin_u", "pw1")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 fleet secret bad path, got %d", rec.Code)
	}

	// handleMigrationSystemFeaturesRound57
	srv.mu.Lock()
	srv.migrationSystemFeatures = map[string]bool{"kibana": false, "security": false}
	srv.mu.Unlock()
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodGet, "/_migration/system_features", ``, "admin_u", "pw1")
	if !strings.Contains(rec.Body.String(), "MIGRATION_NEEDED") {
		t.Fatalf("expected MIGRATION_NEEDED, got %s", rec.Body.String())
	}
	srv.mu.Lock()
	srv.migrationSystemFeatures = nil
	srv.mu.Unlock()
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_migration/system_features", `{bad`, "admin_u", "pw1")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 migration bad json, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/_migration/system_features", `{"feature_name":"kibana"}`, "admin_u", "pw1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 migration post, got %d", rec.Code)
	}

	// handleFreezeIndexRound57
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/idx1/_freeze", ``, "reader_u", "pw2")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 freeze unauthorized, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/idx1/_freeze", ``, "admin_u", "pw1")
	if rec.Code >= 500 {
		t.Fatalf("unexpected freeze status %d", rec.Code)
	}

	// handleFlushSyncedRound57 unauthorized
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/idx1/_flush/synced", ``, "reader_u", "pw2")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 flush synced, got %d", rec.Code)
	}

	// handleSimulateIndexIngestRound57 final pipeline missing & shred error
	srv.mu.Lock()
	srv.indexFinalPipelines["idx1"] = "missing_final_pipe"
	srv.mu.Unlock()
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/idx1/_ingest/_simulate", `{"docs":[{"_source":{"x":1}}]}`, "admin_u", "pw1")
	if rec.Code >= 500 {
		t.Fatalf("unexpected simulate status %d: %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	delete(srv.indexFinalPipelines, "idx1")
	srv.mu.Unlock()
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/idx1/_ingest/_simulate", `{"docs":[{"_source":{"x":"not-an-int"}}]}`, "admin_u", "pw1")
	if rec.Code >= 500 {
		t.Fatalf("unexpected simulate shred status %d: %s", rec.Code, rec.Body.String())
	}

	// handleSecurityRound57 superuser /_security/user/_privileges
	addR87CovARole(srv, "sup_role", map[string]any{"cluster": []string{"all"}})
	addR87CovAUser(srv, "sup_u", "pw4", []string{"sup_role"}, true)
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodGet, "/_security/user/_privileges", ``, "sup_u", "pw4")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 user _privileges, got %d", rec.Code)
	}

	// handleInferenceStreamOrPostRound57 empty id
	if srv.handleInferenceStreamOrPostRound57(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_inference", nil), []string{"_inference", "text_embedding", ""}) {
		t.Fatal("expected false for empty inference id")
	}

	// handleMLDataFrameEvaluate invalid body
	rec = httptest.NewRecorder()
	srv.handleMLDataFrameEvaluate(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_ml/data_frame/analytics/_evaluate", strings.NewReader("{bad")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 evaluate bad json, got %d", rec.Code)
	}
}

func TestRound87CovA_SecurityRBACCoreHelpers(t *testing.T) {
	t.Parallel()

	// parseRequestRouteSegsR75 fallback to URL.Path
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/idx1/_search", nil)
	req.URL.RawPath = ""
	if segs := parseRequestRouteSegsR75(req); len(segs) != 2 {
		t.Fatalf("unexpected segs: %v", segs)
	}

	// pbkdf2HMACSHA256R67 invalid params
	if pbkdf2HMACSHA256R67([]byte("p"), []byte("s"), 0, 16) != nil {
		t.Fatal("expected nil for iter=0")
	}

	// decodePBKDF2SegmentR67 base64/hex fallback
	if b, ok := decodePBKDF2SegmentR67("0a0b"); !ok || len(b) == 0 {
		t.Fatalf("expected decoded bytes, got %v %v", b, ok)
	}
	if b, ok := decodePBKDF2SegmentR67("0a0b0c"); !ok || len(b) == 0 {
		t.Fatalf("expected decoded bytes for 6-char hex, got %v %v", b, ok)
	}

	// verifyESNativePBKDF2R68 mismatch
	if verifyESNativePBKDF2R68("{PBKDF2}100$YWJj$ZGVm", "wrong") {
		t.Fatal("expected false for wrong pbkdf2")
	}

	srv, _ := newR87CovAServer()
	srv.SetAllowTestFixtureAuth(true)
	srv.mu.Lock()
	defer srv.mu.Unlock()

	if srv.principalIsSuperuserLockedR67(nil) {
		t.Fatal("expected false for nil principal")
	}
	supRole := map[string]any{"cluster": []string{"all"}}
	srv.securityRoles["my_super"] = supRole
	pSup := &securityPrincipalR67{username: "u_sup", roles: []string{"my_super"}}
	if !srv.callerCanManageAllAPIKeysLockedR68(pSup) {
		t.Fatal("expected manage all api keys for superuser role")
	}
	if !srv.callerCanReadAllAPIKeysLockedR79(pSup) {
		t.Fatal("expected read all api keys for superuser role")
	}

	// computeAPIKeyOwnerLimitedByLockedR68 with unknown role
	srv.securityUsers["u_unk"] = map[string]any{"username": "u_unk", "roles": []string{"no_such_role"}, "enabled": true}
	if out, _ := srv.computeAPIKeyOwnerLimitedByLockedR68("u_unk", ""); len(out) != 1 {
		t.Fatalf("expected 1 limited_by entry, got %v", out)
	}

	// wildcardPatternSubsumesR69 memo hit
	if !wildcardPatternSubsumesR69("a*b*c*d", "axbyczd") {
		t.Fatal("expected wildcard subsumption")
	}

	// mergeIntersectedDLSQueryR68 qB == nil
	if mergeIntersectedDLSQueryR68(map[string]any{"match_all": map[string]any{}}, nil) == nil {
		t.Fatal("expected cloned qA")
	}

	// intersectRoleDescriptorMapWithMapsLockedR85 empty args
	if len(srv.intersectRoleDescriptorMapWithMapsLockedR85(nil, nil)) != 0 {
		t.Fatal("expected empty map")
	}

	// roleDescriptorsExceedOwnerLockedR68 & roleDescriptorsExceedRoleMapsLockedR69
	descs := map[string]any{
		"r1": map[string]any{
			"indices": []any{
				map[string]any{
					"names":                    []string{".security-7"},
					"privileges":               []string{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	ownerRM := map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []string{".security-7"},
				"privileges": []string{"read"},
			},
		},
	}
	_ = srv.roleDescriptorsExceedOwnerLockedR68(descs, []string{"viewer"})
	_ = srv.roleDescriptorsExceedRoleMapsLockedR69(descs, []map[string]any{ownerRM})
	ownerWCRM := map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []string{".sec*"},
				"privileges": []string{"read"},
			},
		},
	}
	_ = srv.roleDescriptorsExceedRoleMapsLockedR69(descs, []map[string]any{ownerWCRM})

	// collectEffectiveRoleMapsLockedR67 fixture fallback
	_, _ = srv.collectEffectiveRoleMapsLockedR67(&securityPrincipalR67{username: "fv", roles: []string{"viewer"}})
}

func TestRound87CovA_SecurityRBACTargetAndFLSHelpers(t *testing.T) {
	t.Parallel()

	if roleHasClusterPrivilegeR67(nil, []string{"all"}) {
		t.Fatal("expected false")
	}
	if _, ok := roleIndexEntriesMatchingTargetLockedR67(nil, "i", nil, nil); ok {
		t.Fatal("expected false")
	}
	_, _ = roleIndexEntriesMatchingTargetLockedR67(map[string]any{"indices": []any{nil}}, "i", nil, nil)

	if out := resolveRBACTargetsLockedR67(nil, nil, ""); len(out) != 0 {
		t.Fatalf("expected empty targets, got %v", out)
	}
	if !roleHasAnyIndexPrivilegeLockedR68(map[string]any{
		"indices": []any{
			map[string]any{"names": []string{}, "privileges": []string{"read"}},
			map[string]any{"names": []string{"a*"}, "privileges": []string{"all"}},
		},
	}, nil, nil, []string{"read"}) {
		t.Fatal("expected true for all privilege")
	}

	if requestedRawTargetFromHTTPRequestR71(nil) != "" {
		t.Fatal("expected empty target for nil req")
	}

	srv, _ := newR87CovAServer()
	var nilSrv *Server
	if nilSrv.hasStaticAuthConfiguredR69() || nilSrv.hasAuthConfiguredLockedR69() || nilSrv.hasAuthConfiguredR68() {
		t.Fatal("expected false for nil server")
	}
	if !nilSrv.checkItemRBACR68(nil, "i", nil) {
		t.Fatal("expected true for nil server")
	}
	if nilSrv.redactDocumentByFLSR68(nil, "i", nil) != nil {
		t.Fatal("expected nil doc")
	}

	srv.mu.Lock()
	srv.securityRoles["sup_r"] = map[string]any{"cluster": []string{"all"}}
	srv.securityRoles["mgr_r"] = map[string]any{"cluster": []string{"manage"}}
	srv.securityRoles["fls_r"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []string{"idx1"},
				"privileges":     []string{"read"},
				"field_security": map[string]any{"grant": []string{"a"}, "except": []string{"b"}},
			},
		},
	}
	srv.dataStreams["ds1"] = map[string]any{"name": "ds1"}
	if srv.requestedAliasesForTargetLockedR71("", "idx1", "") != nil {
		t.Fatal("expected nil aliases")
	}
	if !srv.roleHasAnyIndexPrivilegeForServerLockedR69(map[string]any{
		"indices": []any{map[string]any{"names": []string{"ds1"}, "privileges": []string{"read"}}},
	}, []string{"read"}) {
		t.Fatal("expected true for data stream privilege")
	}

	pSup := &securityPrincipalR67{username: "s", roles: []string{"superuser"}}
	pMgr := &securityPrincipalR67{username: "m", roles: []string{"mgr_r"}}
	pUnk := &securityPrincipalR67{username: "u", roles: []string{"fls_r"}}
	reqSup := withR87CovAPrincipal(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/idx1/_search", nil), pSup)
	reqMgr := withR87CovAPrincipal(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/idx1/_search", nil), pMgr)
	reqFLS := withR87CovAPrincipal(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/idx1/_search", nil), pUnk)

	if ok, _ := srv.callerAuthorizedForTargetLockedR69(reqSup, "idx1", []string{"read"}, false); !ok {
		t.Fatal("expected authorized for superuser")
	}
	if ok, _ := srv.callerAuthorizedForTargetLockedR69(reqMgr, "idx1", []string{"read"}, true); !ok {
		t.Fatal("expected authorized for manage cluster priv")
	}
	if srv.callerHasDLSOrFLSOnIndexLockedR82(nil, "") {
		t.Fatal("expected false for nil req")
	}
	if srv.callerHasDLSOrFLSOnIndexLockedR82(reqSup, "idx1") {
		t.Fatal("expected false for superuser")
	}
	if srv.principalLacksMappingUpdatePrivR69(nil, "", "") {
		t.Fatal("expected false for nil req")
	}
	srv.mu.Unlock()
	if srv.isCallerUnauthorizedForSearchAppIndicesR81(reqSup, "app1", []string{"idx1"}) {
		t.Fatal("expected false for superuser")
	}
	_ = srv.isCallerUnauthorizedForSearchAppIndicesR81(reqFLS, "app1", []string{"missing_idx"})
	_ = srv.isCallerUnauthorizedForSearchAppIndicesR81(reqMgr, "app1", []string{"missing_idx"})

	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(reqSup, "idx1", []string{"idx1"}, []string{"read"}); st != 0 {
		t.Fatalf("expected status 0, got %d", st)
	}
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(reqFLS, ",idx1", []string{"idx1"}, []string{"read"}); st != 0 {
		t.Fatalf("expected status 0 for empty token skipped, got %d", st)
	}
	if srv.checkItemRBACR68(reqSup, "idx1", []string{"read"}) != true {
		t.Fatal("expected true")
	}
	if raw := srv.applyFLSToRawDocBytesR68(reqFLS, "idx1", []byte("not-json")); string(raw) != "not-json" {
		t.Fatalf("expected untouched invalid json, got %s", raw)
	}
	if fieldOrBaseAllowedByFLSR68("secret.keyword", nil, []string{"secret"}) {
		t.Fatal("expected false for excluded base field")
	}
	redactHitsEnvelopeWithFLSRulesR68(nil, nil, nil, nil)
	redactAggsTreeWithFLSRulesR68(nil, nil, nil)
	if out := redactDocMapForFLSR70(map[string]any{"b": 1}, "idx1", []string{"idx1"}, map[string]flsRuleR68{"idx1": {excepts: []string{"b"}}}); out == nil {
		t.Fatal("expected non-nil map")
	}
	srv.applyDynamicFLSOnHitMapR68(reqSup, []string{"idx1"}, map[string]any{})
	srv.applyDynamicFLSOnResponseWithSortAndAggsR69(reqSup, []string{"idx1"}, map[string]any{}, nil, nil)
	if aggFieldDeniedByFLSRulesR69("", nil, nil) {
		t.Fatal("expected false")
	}
	redactAggsWithSpecsR69(nil, nil, nil, nil)
	_, _ = renderDLSRoleQueryJSONWithScriptsR71(map[string]any{"source": "{{#bad}}"}, pSup, nil)
	if st, _, _ := srv.checkTransformConfigRBACR81(reqSup, nil); st != 0 {
		t.Fatalf("expected 0, got %d", st)
	}
	if schemaHasFieldPathR69(&schema.IndexSchema{Fields: map[string]schema.FieldBinding{}}, "a") {
		t.Fatal("expected false")
	}
	addR87CovAUser(srv, "u", "pw1", []string{"fls_r"}, true)
	srv.mu.Lock()
	srv.indices["idx1"] = schema.CompileIndexSchema("es_compat", "idx1", nil)
	srv.mu.Unlock()
	if st, _, _ := srv.checkSourceAndDestRBACR81(reqFLS, "idx1", "dst", "transform"); st != 0 {
		t.Logf("source/dest RBAC status=%d", st)
	}
}

func TestRound87CovA_FeaturesWireAndSlowlog(t *testing.T) {
	t.Parallel()

	// esFormatResponseWriter edge cases
	rec := httptest.NewRecorder()
	fw := &esFormatResponseWriter{ResponseWriter: rec, yamlFormat: true, isHead: true}
	fw.WriteHeader(http.StatusNoContent)
	if n, err := fw.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("unexpected 204 write: %d %v", n, err)
	}
	fw2 := &esFormatResponseWriter{ResponseWriter: httptest.NewRecorder(), yamlFormat: true, maxYAMLBufferBytes: 2}
	fw2.wroteHeader = true
	_, _ = fw2.Write([]byte("overflow"))
	rec3 := httptest.NewRecorder()
	rec3.Header().Set("Content-Encoding", "gzip")
	fw3 := &esFormatResponseWriter{ResponseWriter: rec3, yamlFormat: true, statusCode: http.StatusOK, wroteHeader: true}
	_, _ = fw3.Write([]byte(`{"ok":true}`))
	fw3.Finalize()

	// setESCompatHeadersWireR64 opensearch without compatible-with
	hRec := httptest.NewRecorder()
	hReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	hReq.Header.Set("Content-Type", "application/vnd.opensearch+json")
	setESCompatHeadersWireR64(hRec, hReq)
	if !strings.Contains(hRec.Header().Get("Content-Type"), "vnd.opensearch+json") {
		t.Fatalf("unexpected content-type: %s", hRec.Header().Get("Content-Type"))
	}

	// filterIncludeNode empty elemPatterns
	_, _ = filterIncludeNode([]any{map[string]any{"x": 1}}, [][]string{{"y"}})

	// withWireMiddleware maxBytes <= 0
	srv, _ := newR87CovAServer()
	srv.maxBodyBytes = 0
	_ = doR87CovAReq(srv.Handler(), http.MethodGet, "/", "")

	// handleDorisSlowlog with indexFilter mismatch
	srv.slowTracker.mu.Lock()
	srv.slowTracker.unindexedFreq["other_idx"] = map[string]int64{"f": 2}
	srv.slowTracker.mu.Unlock()
	rSL := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/_doris/slowlog", nil)
	rSL.SetPathValue("index", "my_idx")
	srv.handleDorisSlowlog(httptest.NewRecorder(), rSL)

	// newShadowVerifier redirect check + executeShadowComparison bad url + helpers
	sv := newShadowVerifier("http://127.0.0.1:0")
	if err := sv.client.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("expected ErrUseLastResponse, got %v", err)
	}
	srv.shadowVerifier = sv
	srv.executeShadowComparison("http://127.0.0.1:0", "idx1", []byte(`{}`), 0, nil, 1)
	badJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not-json"))
	}))
	defer badJSONSrv.Close()
	srv.executeShadowComparison(badJSONSrv.URL, "idx1", []byte(`{}`), 0, nil, 1)
	if total, ids := extractTotalAndHitIDs(map[string]any{}); total != 0 || ids != nil {
		t.Fatalf("unexpected extractTotalAndHitIDs: %d %v", total, ids)
	}
	if j := computeJaccard(nil, nil); j != 1.0 {
		t.Fatalf("expected 1.0 jaccard, got %v", j)
	}

	// docMapHasFieldPathR67 & stampIndexedAtOnShreddedRowR79
	if docMapHasFieldPathR67(map[string]any{}, nil) {
		t.Fatal("expected false for empty segs")
	}
	if out := stampIndexedAtOnShreddedRowR79([]byte("invalid"), "2026-01-01T00:00:00Z"); string(out) != "invalid" {
		t.Fatalf("expected untouched bytes, got %s", out)
	}

	// executeCommunityIDProcessor invalid icmp code
	if _, err := executeCommunityIDProcessor(map[string]any{
		"source":      map[string]any{"ip": "10.0.0.1"},
		"destination": map[string]any{"ip": "10.0.0.2"},
		"network":     map[string]any{"transport": "icmp"},
		"icmp":        map[string]any{"type": 8, "code": 999},
	}, map[string]any{}); err == nil {
		t.Fatal("expected icmp code error")
	}

	// executeGeoIPProcessor missing field (no error) & unmapped loopback IP
	if ok, err := executeGeoIPProcessor(map[string]any{}, map[string]any{"field": "src_ip"}); ok || err != nil {
		t.Fatalf("expected false/nil, got %v %v", ok, err)
	}
	if ok, err := executeGeoIPProcessor(map[string]any{"ips": []any{"127.0.0.1"}}, map[string]any{"field": "ips"}); err != nil {
		t.Fatalf("unexpected geoip array error: %v", err)
	} else {
		_ = ok
	}
	if ok, err := executeGeoIPProcessor(map[string]any{"ip": "127.0.0.1"}, map[string]any{"field": "ip"}); err != nil {
		t.Fatalf("unexpected geoip scalar error: %v", err)
	} else {
		_ = ok
	}

	// enrichDocMatchesRangeValue non-matching slice
	if enrichDocMatchesRangeValue(map[string]any{"r": map[string]any{"gte": 10, "lte": 20}}, "r", []any{1, 2}) {
		t.Fatal("expected false for non-matching range slice")
	}
}

func TestRound87CovA_FeaturesHandlersAndRBAC(t *testing.T) {
	t.Parallel()

	srv, _ := newR87CovAServer()
	srv.mu.Lock()
	srv.indices[".hidden"] = schema.CompileIndexSchema("es_compat", ".hidden", nil)
	srv.indices["src_idx"] = schema.CompileIndexSchema("es_compat", "src_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text"}, "num": {Type: "integer"}},
	})
	srv.indices["flat_idx"] = schema.CompileIndexSchema("es_compat", "flat_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"meta": {Type: "flattened"}},
	})
	srv.docRouting = nil
	srv.docVersions = nil
	srv.mu.Unlock()

	addR87CovAUser(srv, "admin_u", "pw1", []string{"superuser"}, true)
	addR87CovAUser(srv, "lim_u", "pw2", []string{"lim_r"}, true)
	addR87CovARole(srv, "lim_r", map[string]any{
		"indices": []any{map[string]any{"names": []string{"src_idx"}, "privileges": []string{"manage", "create_index", "read"}}},
	})

	// Index one doc for explain
	_ = doR87CovAAuthReq(srv.Handler(), http.MethodPut, "/src_idx/_doc/1?refresh=true", `{"title":"alpha","num":10}`, "admin_u", "pw1")

	// handleCatShards skips hidden index by default
	rec := doR87CovAAuthReq(srv.Handler(), http.MethodGet, "/_cat/shards?format=json", ``, "admin_u", "pw1")
	if strings.Contains(rec.Body.String(), ".hidden") {
		t.Fatalf("expected .hidden skipped, got %s", rec.Body.String())
	}

	// handleUpgrade / handleGetUpgrade forbidden on unknown index
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/no_such/_upgrade", ``, "lim_u", "pw2")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 upgrade, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodGet, "/no_such/_upgrade", ``, "lim_u", "pw2")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 get upgrade, got %d", rec.Code)
	}

	// handleTermsEnum size > max and flattened sub-field
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/flat_idx/_terms_enum", `{"field":"meta.k","size":999999}`, "admin_u", "pw1")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 terms_enum size, got %d", rec.Code)
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/flat_idx/_terms_enum", `{"field":"meta.k","size":5}`, "admin_u", "pw1")
	if rec.Code >= 500 {
		t.Fatalf("unexpected terms_enum flattened status %d", rec.Code)
	}

	// handleExplainDoc script_score / function_score min_score
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/src_idx/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":5.0}}}`, "admin_u", "pw1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 explain script_score, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/src_idx/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"weight":1.0,"min_score":5.0}}}`, "admin_u", "pw1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 explain function_score, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAAuthReq(srv.Handler(), http.MethodPost, "/src_idx/_explain/1", `{"query":{"term":{"title":"alpha"}}}`, "admin_u", "pw1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 explain term, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleResizeOrCloneIndex unauthorized alias
	reqClone := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/src_idx/_clone/dst_idx", strings.NewReader(`{"aliases":{"forbidden_alias":{}}}`))
	reqClone.Header.Set("Content-Type", "application/json")
	reqClone.SetPathValue("index", "src_idx")
	reqClone.SetPathValue("target", "dst_idx")
	reqClone.SetBasicAuth("lim_u", "pw2")
	recClone := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recClone, reqClone)
	if recClone.Code != http.StatusForbidden {
		t.Fatalf("expected 403 clone unauthorized alias, got %d: %s", recClone.Code, recClone.Body.String())
	}
}

func TestRound87CovA_DocCrudBulkErrorsAndPaths(t *testing.T) {
	t.Parallel()

	srv, _ := newR87CovAServer()
	srv.mu.Lock()
	srv.dataStreams["ds_logs"] = map[string]any{"name": "ds_logs", "indices": []string{".ds-ds_logs-000001"}}
	srv.indices[".ds-ds_logs-000001"] = schema.CompileIndexSchema("es_compat", ".ds-ds_logs-000001", nil)
	srv.indices["closed_idx"] = schema.CompileIndexSchema("es_compat", "closed_idx", nil)
	srv.closedIndices["closed_idx"] = true
	srv.indices["normal_idx"] = schema.CompileIndexSchema("es_compat", "normal_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"x": {Type: "integer"}},
	})
	srv.indices["req_rt_idx"] = schema.CompileIndexSchema("es_compat", "req_rt_idx", &esast.MappingSpec{
		Routing: &esast.RoutingMetaSpec{Required: true},
	})
	srv.mu.Unlock()

	// handlePutDoc: non-create with explicit id on data stream -> 400
	rec := doR87CovAReq(srv.Handler(), http.MethodPut, "/ds_logs/_doc/1", `{"@timestamp":"2026-01-01T00:00:00Z"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for data stream PUT with id, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleMGet: bad force_synthetic_source, bad JSON, meta fields (_version, _version_type, _routing)
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/_mget?force_synthetic_source=notbool", `{"ids":["1"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 force_synthetic_source, got %d", rec.Code)
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/_mget", `{bad`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 mget bad json, got %d", rec.Code)
	}
	_ = doR87CovAReq(srv.Handler(), http.MethodPut, "/normal_idx/_doc/1?routing=r1&refresh=true", `{"x":1}`)
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/normal_idx/_mget", `{"docs":[{"_id":"1","routing":"r1"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 mget meta fields, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleUpdateByQuery validation paths
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/normal_idx/_update_by_query?slices=bad", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq bad slices, got %d", rec.Code)
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/normal_idx/_update_by_query?conflicts=invalid", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq bad conflicts, got %d", rec.Code)
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/closed_idx/_update_by_query", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq closed idx, got %d", rec.Code)
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/normal_idx/_update_by_query?slices=4&max_docs=2", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 ubq max_docs < slices, got %d", rec.Code)
	}

	// handleDeleteByQuery validation paths
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/normal_idx/_delete_by_query?slices=bad", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq bad slices, got %d", rec.Code)
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/normal_idx/_delete_by_query?conflicts=invalid", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq bad conflicts, got %d", rec.Code)
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/closed_idx/_delete_by_query", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq closed idx, got %d", rec.Code)
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/normal_idx/_delete_by_query?slices=4&max_docs=2", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 dbq max_docs < slices, got %d", rec.Code)
	}

	// handleBulk paths: require_alias, data stream explicit index, update missing, routing required
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"normal_idx","_id":"a1"}}`,
		`{"x":1}`,
		`{"index":{"_index":"ds_logs","_id":"d1"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z"}`,
		`{"update":{"_index":"normal_idx","_id":"missing_id"}}`,
		`{"doc":{"x":2}}`,
		`{"index":{"_index":"req_rt_idx","_id":"rt1"}}`,
		`{"x":3}`,
		``,
	}, "\n")
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/_bulk?require_alias=true", bulkBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 bulk require_alias, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87CovAReq(srv.Handler(), http.MethodPost, "/_bulk", bulkBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 bulk mixed, got %d: %s", rec.Code, rec.Body.String())
	}
	var bulkResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &bulkResp); err != nil {
		t.Fatalf("invalid bulk resp json: %v", err)
	}

	// parseBulkRequestPayloadR74 MaxBytesError -> 413
	reqBig := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_bulk", nil)
	recBig := httptest.NewRecorder()
	reqBig.Body = http.MaxBytesReader(recBig, io.NopCloser(bytes.NewReader([]byte(strings.Repeat("x", 1024)))), 10)
	if _, _, _, ok := srv.parseBulkRequestPayloadR74(recBig, reqBig, ""); ok || recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized bulk body, got ok=%v code=%d", ok, recBig.Code)
	}
}

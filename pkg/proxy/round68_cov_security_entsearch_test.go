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
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR68CovSecServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_r68_cov_sec", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv, srv.Handler()
}

func doR68CovSecHTTP(t *testing.T, h http.Handler, method, target, body string, headers ...[2]string) (int, http.Header, map[string]any, string) {
	t.Helper()
	var bodyReader *bytes.Reader
	if body != "" {
		bodyReader = bytes.NewReader([]byte(body))
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	if body != "" {
		hasCT := false
		for _, hdr := range headers {
			if strings.EqualFold(hdr[0], "Content-Type") {
				hasCT = true
				break
			}
		}
		if !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for _, hdr := range headers {
		req.Header.Set(hdr[0], hdr[1])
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

func r68CovBasicHeader(user, pass string) [2]string {
	return [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))}
}

func r68CovBearerHeader(tok string) [2]string {
	return [2]string{"Authorization", "Bearer " + tok}
}

func r68CovAPIKeyHeader(encoded string) [2]string {
	return [2]string{"Authorization", "ApiKey " + encoded}
}

func TestRound68Cov_FeaturesPBKDF2AndAuthResolution(t *testing.T) {
	// 1. verifyESNativePBKDF2R68 branches
	salt := []byte("0123456789abcdef")
	dk, err := pbkdf2.Key(sha512.New, "my-secret-pw", salt, 100, 64)
	if err != nil {
		t.Fatalf("pbkdf2.Key failed: %v", err)
	}
	validStd := fmt.Sprintf("{PBKDF2}100$%s$%s", base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(dk))
	validRaw := fmt.Sprintf("{PBKDF2}100$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(dk))
	if !verifyESNativePBKDF2R68(validStd, "my-secret-pw") {
		t.Fatalf("expected validStd PBKDF2 match")
	}
	if !verifyESNativePBKDF2R68(validRaw, "my-secret-pw") {
		t.Fatalf("expected validRaw PBKDF2 match")
	}
	for _, bad := range []struct {
		enc  string
		cand string
	}{
		{validStd, ""},
		{validStd, "wrong-pw"},
		{"{MD5}abc", "my-secret-pw"},
		{"{PBKDF2}100$onlytwo", "my-secret-pw"},
		{"{PBKDF2}0$AA==$AA==", "my-secret-pw"},
		{"{PBKDF2}notanint$AA==$AA==", "my-secret-pw"},
		{"{PBKDF2}5000001$AA==$AA==", "my-secret-pw"},
		{"{PBKDF2}10$!!!$AA==", "my-secret-pw"},
		{"{PBKDF2}10$AA==$!!!", "my-secret-pw"},
		{"{PBKDF2}10$$AA==", "my-secret-pw"},
		{"{PBKDF2}10$AA==$", "my-secret-pw"},
		{fmt.Sprintf("{PBKDF2}10$AA==$%s", base64.StdEncoding.EncodeToString(make([]byte, 1025))), "my-secret-pw"},
	} {
		if verifyESNativePBKDF2R68(bad.enc, bad.cand) {
			t.Fatalf("expected verifyESNativePBKDF2R68(%q, %q) == false", bad.enc, bad.cand)
		}
	}

	// 2. verifyStoredSecretR67 branches
	if verifyStoredSecretR67(nil, "__password_pbkdf2", "", nil, "x") {
		t.Fatal("nil rec must return false")
	}
	if verifyStoredSecretR67(map[string]any{"__password_pbkdf2": validStd}, "__password_pbkdf2", "", nil, "") {
		t.Fatal("empty candidate must return false")
	}
	if !verifyStoredSecretR67(map[string]any{"__password_pbkdf2": validStd}, "__password_pbkdf2", "", nil, "my-secret-pw") {
		t.Fatal("expected {PBKDF2} match via verifyStoredSecretR67")
	}
	shaPBKDF2 := hashSecuritySecretPBKDF2R67("pw2")
	if !verifyStoredSecretR67(map[string]any{"__password_sha256": shaPBKDF2}, "__password_pbkdf2", "__password_sha256", nil, "pw2") {
		t.Fatal("expected $pbkdf2-sha256$ in sha256 field to verify")
	}
	if !verifyStoredSecretR67(map[string]any{"__password_sha256": sha256HexStrR67("pw3")}, "", "__password_sha256", nil, "pw3") {
		t.Fatal("expected hex sha256 match")
	}
	if !verifyStoredSecretR67(map[string]any{"password": shaPBKDF2}, "", "", []string{"password"}, "pw2") {
		t.Fatal("expected $pbkdf2-sha256$ in plain field to verify")
	}
	if !verifyStoredSecretR67(map[string]any{"password": "plain"}, "", "", []string{"password"}, "plain") {
		t.Fatal("expected plain password match")
	}
	if verifyStoredSecretR67(map[string]any{}, "__password_pbkdf2", "__password_sha256", []string{"password"}, "plain") {
		t.Fatal("expected empty rec to fail")
	}

	// 3. resolveDynamicPrincipalUnlockedR68 branches
	s, h := newR68CovSecServer(t)
	if _, ok, st, _ := (*Server)(nil).resolveDynamicPrincipalUnlockedR68(nil, "", "", ""); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected nil server/req to return 401")
	}
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/_search", nil)
	if _, ok, st, _ := s.resolveDynamicPrincipalUnlockedR68(reqNoAuth, "", "", ""); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected missing auth to return 401")
	}
	reqBadFmt := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqBadFmt.Header.Set("Authorization", "BasicNoSpace")
	if _, ok, st, _ := s.resolveDynamicPrincipalUnlockedR68(reqBadFmt, "", "", ""); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected malformed auth header to return 401")
	}
	reqDigest := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqDigest.Header.Set("Authorization", "Digest abc")
	if _, ok, st, _ := s.resolveDynamicPrincipalUnlockedR68(reqDigest, "", "", ""); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected unsupported scheme to return 401")
	}

	// Basic edge cases
	for _, hdr := range []string{
		"Basic !!!not-b64",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")),
		"Basic " + base64.StdEncoding.EncodeToString([]byte(":pass")),
	} {
		req := httptest.NewRequest(http.MethodGet, "/_search", nil)
		req.Header.Set("Authorization", hdr)
		if _, ok, st, _ := s.resolveDynamicPrincipalUnlockedR68(req, "elastic", "pass", ""); ok || st != http.StatusUnauthorized {
			t.Fatalf("expected 401 for basic %q", hdr)
		}
	}

	// Static basicUser match & wrong pass
	reqStaticOK := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqStaticOK.Header.Set("Authorization", r68CovBasicHeader("elastic", "s3cr3t")[1])
	if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqStaticOK, "elastic", "s3cr3t", ""); !ok || p == nil || !p.isStaticAdmin {
		t.Fatalf("expected static basic admin match, got ok=%v p=%+v", ok, p)
	}
	reqStaticBad := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqStaticBad.Header.Set("Authorization", r68CovBasicHeader("elastic", "wrong")[1])
	if _, ok, st, _ := s.resolveDynamicPrincipalUnlockedR68(reqStaticBad, "elastic", "s3cr3t", ""); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong static basic password")
	}

	// AllowTestFixtureAuth fixture users (valid & wrong passwords)
	s.SetAllowTestFixtureAuth(true)
	for _, fx := range []struct {
		u, p, role string
	}{
		{"fleet_unprivileged_secrets", "password", "fleet_unprivileged"},
		{"entsearch-superuser", "entsearch-superuser-password", "superuser"},
		{"entsearch-admin", "entsearch-admin-password", "entsearch_admin"},
		{"entsearch-user", "entsearch-user-password", "entsearch_user"},
		{"entsearch-unprivileged", "entsearch-unprivileged-password", "entsearch_unprivileged"},
		{"test_admin", "x-pack-test-password", "superuser"},
		{"x_pack_rest_user", "x-pack-test-password", "superuser"},
	} {
		reqOK := httptest.NewRequest(http.MethodGet, "/_search", nil)
		reqOK.Header.Set("Authorization", r68CovBasicHeader(fx.u, fx.p)[1])
		p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqOK, "", "", "")
		if !ok || p == nil || len(p.roles) == 0 || p.roles[0] != fx.role {
			t.Fatalf("fixture user %q failed: ok=%v p=%+v", fx.u, ok, p)
		}
		reqBad := httptest.NewRequest(http.MethodGet, "/_search", nil)
		reqBad.Header.Set("Authorization", r68CovBasicHeader(fx.u, "wrong-pass")[1])
		if _, okB, stB, _ := s.resolveDynamicPrincipalUnlockedR68(reqBad, "", "", ""); okB || stB != http.StatusUnauthorized {
			t.Fatalf("fixture user %q with wrong pass should fail 401, got ok=%v st=%d", fx.u, okB, stB)
		}
	}
	// checkInboundAuthWithRequestR67 when AllowTestFixtureAuth is true & no static/dynamic auth & entsearch fixture bad pass
	reqFixBad := httptest.NewRequest(http.MethodGet, "/_application/search_application", nil)
	reqFixBad.Header.Set("Authorization", r68CovBasicHeader("entsearch-admin", "badpass")[1])
	recFixBad := httptest.NewRecorder()
	if _, ok := s.checkInboundAuthWithRequestR67(recFixBad, reqFixBad); ok || recFixBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for entsearch-admin bad pass in open fixture mode, got ok=%v code=%d", ok, recFixBad.Code)
	}
	s.SetAllowTestFixtureAuth(false)

	// Dynamic user, API keys, OAuth2, Service Tokens
	nowMS := time.Now().UTC().UnixMilli()
	s.mu.Lock()
	s.securityUsers["disabled_u"] = map[string]any{
		"username":          "disabled_u",
		"roles":             []string{"reader"},
		"enabled":           false,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass1!"),
	}
	s.securityUsers["dyn_u"] = map[string]any{
		"username":          "dyn_u",
		"full_name":         "Dynamic User",
		"email":             "dyn@example.com",
		"metadata":          map[string]any{"dept": "sec"},
		"enabled":           true,
		"__password_pbkdf2": validStd,
	}
	s.securityUsers["runas_admin"] = map[string]any{
		"username":          "runas_admin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("RunAsAdmin1!"),
	}
	s.securityAPIKeys["inv_k"] = map[string]any{"id": "inv_k", "invalidated": true, "__secret_pbkdf2": hashSecuritySecretPBKDF2R67("sec")}
	s.securityAPIKeys["cc_k"] = map[string]any{"id": "cc_k", "type": "cross_cluster", "__secret_pbkdf2": hashSecuritySecretPBKDF2R67("sec")}
	s.securityAPIKeys["exp_k"] = map[string]any{"id": "exp_k", "expiration": nowMS - 1000, "__secret_pbkdf2": hashSecuritySecretPBKDF2R67("sec")}
	s.securityAPIKeys["dis_owner_k"] = map[string]any{"id": "dis_owner_k", "username": "disabled_u", "__secret_pbkdf2": hashSecuritySecretPBKDF2R67("sec")}
	s.securityAPIKeys["dyn_k"] = map[string]any{
		"id":              "dyn_k",
		"name":            "dyn-key",
		"username":        "dyn_u",
		"metadata":        map[string]any{"env": "prod"},
		"__secret_pbkdf2": hashSecuritySecretPBKDF2R67("dyn-sec"),
	}
	s.securityAPIKeys["fx_owner_k"] = map[string]any{
		"id":              "fx_owner_k",
		"name":            "fx-key",
		"username":        "entsearch-admin",
		"__secret_pbkdf2": hashSecuritySecretPBKDF2R67("fx-sec"),
	}
	s.securitySessions["oauth2_valid"] = map[string]any{
		"type":        "oauth2_token",
		"access_hash": sha256HexStrR67("valid-oauth-tok"),
		"expires_at":  nowMS + 60000,
		"username":    "dyn_u",
		"full_name":   "Dyn OAuth",
		"email":       "o@example.com",
		"metadata":    map[string]any{"m": 1},
	}
	s.securitySessions["oauth2_exp"] = map[string]any{
		"type":        "oauth2_token",
		"access_hash": sha256HexStrR67("exp-oauth-tok"),
		"expires_at":  nowMS - 1000,
		"username":    "dyn_u",
	}
	s.securitySessions["oauth2_dis"] = map[string]any{
		"type":        "oauth2_token",
		"access_hash": sha256HexStrR67("dis-oauth-tok"),
		"expires_at":  nowMS + 60000,
		"username":    "disabled_u",
	}
	s.securityServiceTokens["elastic/kibana/unindexed"] = map[string]any{
		"__token_pbkdf2": hashSecuritySecretPBKDF2R67("unidx-tok"),
	}
	s.mu.Unlock()

	// Disabled & valid dynamic user
	reqDis := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqDis.Header.Set("Authorization", r68CovBasicHeader("disabled_u", "Pass1!")[1])
	if _, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqDis, "", "", ""); ok {
		t.Fatal("disabled_u should not authenticate")
	}
	reqDynBad := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqDynBad.Header.Set("Authorization", r68CovBasicHeader("dyn_u", "wrong")[1])
	if _, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqDynBad, "", "", ""); ok {
		t.Fatal("dyn_u wrong pass should not authenticate")
	}
	reqDynOK := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqDynOK.Header.Set("Authorization", r68CovBasicHeader("dyn_u", "my-secret-pw")[1])
	if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqDynOK, "", "", ""); !ok || p.fullName != "Dynamic User" || p.email != "dyn@example.com" {
		t.Fatalf("dyn_u auth mismatch: ok=%v p=%+v", ok, p)
	}

	// APIKey branches
	reqStaticAK := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqStaticAK.Header.Set("Authorization", r68CovAPIKeyHeader("static-api-key")[1])
	if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqStaticAK, "", "", "static-api-key"); !ok || !p.isStaticAdmin {
		t.Fatalf("expected static API key match")
	}
	for _, akHdr := range []string{
		"ApiKey !!!notb64",
		"ApiKey " + base64.StdEncoding.EncodeToString([]byte("nocolon")),
		"ApiKey " + base64.StdEncoding.EncodeToString([]byte("missing_id:sec")),
		"ApiKey " + base64.StdEncoding.EncodeToString([]byte("inv_k:sec")),
		"ApiKey " + base64.StdEncoding.EncodeToString([]byte("cc_k:sec")),
		"ApiKey " + base64.StdEncoding.EncodeToString([]byte("exp_k:sec")),
		"ApiKey " + base64.StdEncoding.EncodeToString([]byte("dis_owner_k:sec")),
		"ApiKey " + base64.StdEncoding.EncodeToString([]byte("dyn_k:wrong-sec")),
	} {
		req := httptest.NewRequest(http.MethodGet, "/_search", nil)
		req.Header.Set("Authorization", akHdr)
		if _, ok, st, _ := s.resolveDynamicPrincipalUnlockedR68(req, "", "", ""); ok || st != http.StatusUnauthorized {
			t.Fatalf("expected 401 for %q, got ok=%v st=%d", akHdr, ok, st)
		}
	}
	reqDynAK := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqDynAK.Header.Set("Authorization", r68CovAPIKeyHeader(base64.RawStdEncoding.EncodeToString([]byte("dyn_k:dyn-sec")))[1])
	if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqDynAK, "", "", ""); !ok || p.username != "dyn_u" || p.apiKeyName != "dyn-key" {
		t.Fatalf("expected dyn_k auth, got ok=%v p=%+v", ok, p)
	}
	s.SetAllowTestFixtureAuth(true)
	reqFxAK := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqFxAK.Header.Set("Authorization", r68CovAPIKeyHeader(base64.StdEncoding.EncodeToString([]byte("fx_owner_k:fx-sec")))[1])
	if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqFxAK, "", "", ""); !ok || len(p.roles) == 0 || p.roles[0] != "entsearch_admin" {
		t.Fatalf("expected fx_owner_k entsearch_admin roles, got ok=%v p=%+v", ok, p)
	}
	s.SetAllowTestFixtureAuth(false)

	// Bearer branches
	reqStaticBearer := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqStaticBearer.Header.Set("Authorization", r68CovBearerHeader("static-api-key")[1])
	if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqStaticBearer, "", "", "static-api-key"); !ok || !p.isStaticAdmin {
		t.Fatalf("expected static Bearer api key match")
	}
	reqOAuthOK := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqOAuthOK.Header.Set("Authorization", r68CovBearerHeader("valid-oauth-tok")[1])
	if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqOAuthOK, "", "", ""); !ok || p.username != "dyn_u" || p.authType != "token" {
		t.Fatalf("expected oauth2 token auth, got ok=%v p=%+v", ok, p)
	}
	for _, tok := range []string{"exp-oauth-tok", "dis-oauth-tok", "bad-tok"} {
		req := httptest.NewRequest(http.MethodGet, "/_search", nil)
		req.Header.Set("Authorization", r68CovBearerHeader(tok)[1])
		if _, ok, st, _ := s.resolveDynamicPrincipalUnlockedR68(req, "", "", ""); ok || st != http.StatusUnauthorized {
			t.Fatalf("expected 401 for bearer %q", tok)
		}
	}
	reqUnidxSvc := httptest.NewRequest(http.MethodGet, "/_search", nil)
	reqUnidxSvc.Header.Set("Authorization", r68CovBearerHeader("unidx-tok")[1])
	if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(reqUnidxSvc, "", "", ""); !ok || !p.isServiceToken || p.tokenName != "unindexed" {
		t.Fatalf("expected unindexed service token auth, got ok=%v p=%+v", ok, p)
	}

	// RunAs disabled user & static admin target via checkInboundAuthWithRequestR67
	s.SetAuth("static_super", "StaticPass1!", "")
	defer s.SetAuth("", "", "")
	code, _, _, raw := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/_authenticate", "",
		r68CovBasicHeader("runas_admin", "RunAsAdmin1!"),
		[2]string{"es-security-runas-user", "disabled_u"})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 run_as disabled_u, got %d (%s)", code, raw)
	}
	code, _, resAuth, raw := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/_authenticate", "",
		r68CovBasicHeader("runas_admin", "RunAsAdmin1!"),
		[2]string{"es-security-runas-user", "static_super"})
	if code != http.StatusOK || resAuth["username"] != "static_super" {
		t.Fatalf("expected 200 run_as static_super, got %d (%s)", code, raw)
	}
	code, _, resDyn, raw := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/_authenticate", "",
		r68CovBasicHeader("runas_admin", "RunAsAdmin1!"),
		[2]string{"es-security-runas-user", "dyn_u"})
	if code != http.StatusOK || resDyn["username"] != "dyn_u" || resDyn["full_name"] != "Dynamic User" {
		t.Fatalf("expected 200 run_as dyn_u, got %d (%s)", code, raw)
	}

	// handleSecurityAuthenticateR67 direct coverage (POST 405, HEAD, APIKey, service_account, open)
	rec405 := httptest.NewRecorder()
	s.handleSecurityAuthenticateR67(rec405, httptest.NewRequest(http.MethodPost, "/_security/_authenticate", nil))
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST _authenticate, got %d", rec405.Code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_security/_authenticate", "",
		r68CovAPIKeyHeader(base64.StdEncoding.EncodeToString([]byte("dyn_k:dyn-sec"))))
	if code != http.StatusOK {
		t.Fatalf("expected 200 on _authenticate with APIKey, got %d", code)
	}
	code, _, svcAuthRes, raw := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/_authenticate", "",
		r68CovBearerHeader("unidx-tok"))
	if code != http.StatusOK || svcAuthRes["username"] != "elastic/kibana" {
		t.Fatalf("expected 200 on _authenticate with service token, got %d (%s)", code, raw)
	}
	sOpen, _ := newR68CovSecServer(t)
	recOpen := httptest.NewRecorder()
	sOpen.handleSecurityAuthenticateR67(recOpen, httptest.NewRequest(http.MethodGet, "/_security/_authenticate", nil))
	if recOpen.Code != http.StatusOK || !strings.Contains(recOpen.Body.String(), `"elastic"`) {
		t.Fatalf("expected open _authenticate 200, got %d %s", recOpen.Code, recOpen.Body.String())
	}
}

func TestRound68Cov_FeaturesRBACIntersectionAndFLS(t *testing.T) {
	s, h := newR68CovSecServer(t)

	// 1. extractIndexEntriesSliceR68
	if extractIndexEntriesSliceR68(nil) != nil {
		t.Fatal("nil role should return nil")
	}
	ents := extractIndexEntriesSliceR68(map[string]any{
		"indices": []map[string]any{{"names": []string{"a"}}},
		"index":   []any{map[string]any{"names": []string{"b"}}},
	})
	if len(ents) != 2 {
		t.Fatalf("expected 2 index entries, got %d", len(ents))
	}

	// 2. intersectPatternNamesLockedR68
	idxMap := map[string]*schema.IndexSchema{
		"logs-2026-01": {},
		"metrics-01":   {},
	}
	aliasMap := map[string][]string{
		"logs-alias": {"logs-2026-01"},
	}
	if len(intersectPatternNamesLockedR68("", "a", idxMap, aliasMap)) != 0 {
		t.Fatal("empty pattern should return nil")
	}
	if got := intersectPatternNamesLockedR68("*", "logs-*", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-*" {
		t.Fatalf("expected [logs-*], got %v", got)
	}
	if got := intersectPatternNamesLockedR68("logs-*", "_all", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-*" {
		t.Fatalf("expected [logs-*], got %v", got)
	}
	if got := intersectPatternNamesLockedR68("logs-a", "logs-a", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-a" {
		t.Fatalf("expected [logs-a], got %v", got)
	}
	if got := intersectPatternNamesLockedR68("logs-2026-01", "logs-*", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-2026-01" {
		t.Fatalf("expected literal matching wildcard, got %v", got)
	}
	if got := intersectPatternNamesLockedR68("logs-*", "logs-2026-01", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-2026-01" {
		t.Fatalf("expected wildcard matching literal, got %v", got)
	}
	if got := intersectPatternNamesLockedR68("logs-*-01", "logs-*", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-2026-01" {
		t.Fatalf("expected [logs-2026-01] intersection against concrete index, got %v", got)
	}
	if got := intersectPatternNamesLockedR68("other-*-01", "other-*", map[string]*schema.IndexSchema{}, map[string][]string{}); len(got) != 0 {
		t.Fatalf("expected empty slice when no concrete indices match, got %v", got)
	}
	if got := intersectPatternNamesLockedR68("other-*-01", "other-*", map[string]*schema.IndexSchema{"other-a-01": {}}, map[string][]string{}); len(got) != 1 || got[0] != "other-a-01" {
		t.Fatalf("expected [other-a-01] intersection against concrete index, got %v", got)
	}
	if got := intersectPatternNamesLockedR68("logs-*", "logs-*-01", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-2026-01" {
		t.Fatalf("expected [logs-2026-01] reversed against concrete index, got %v", got)
	}
	if got := intersectPatternNamesLockedR68("logs-*", "*-alias", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-alias" {
		t.Fatalf("expected alias intersection [logs-alias], got %v", got)
	}
	if got := intersectPatternNamesLockedR68("logs-*", "*-2026-*", idxMap, aliasMap); len(got) != 1 || got[0] != "logs-2026-01" {
		t.Fatalf("expected index intersection [logs-2026-01], got %v", got)
	}

	// 3. mergeIntersectedFLSR68
	if mergeIntersectedFLSR68(nil, map[string]any{"grant": []string{"a"}}) == nil {
		t.Fatal("expected non-nil clone when fsA nil")
	}
	if mergeIntersectedFLSR68(map[string]any{"grant": []string{"a"}}, nil) == nil {
		t.Fatal("expected non-nil clone when fsB nil")
	}
	if mBad := mergeIntersectedFLSR68("bad", "bad").(map[string]any); len(mBad["grant"].([]any)) != 0 {
		t.Fatalf("expected empty grant on non-map FLS, got %+v", mBad)
	}
	mergedFLS := mergeIntersectedFLSR68(
		map[string]any{"grant": []string{"pub_*", "extra"}, "except": []string{"sec_a"}},
		map[string]any{"grant": []string{"pub_msg"}, "except": []string{"sec_b"}},
	).(map[string]any)
	if len(mergedFLS["except"].([]any)) != 2 || len(mergedFLS["grant"].([]any)) != 1 {
		t.Fatalf("unexpected mergedFLS: %+v", mergedFLS)
	}
	mergedDisjoint := mergeIntersectedFLSR68(
		map[string]any{"grant": []string{"a"}},
		map[string]any{"grant": []string{"b"}},
	).(map[string]any)
	if len(mergedDisjoint["grant"].([]any)) != 0 {
		t.Fatalf("expected empty grant on disjoint grants, got %+v", mergedDisjoint)
	}
	mergedOneGrant := mergeIntersectedFLSR68(
		map[string]any{"grant": []string{"a"}},
		map[string]any{"except": []string{"b"}},
	).(map[string]any)
	if mergedOneGrant["grant"] == nil || mergedOneGrant["except"] == nil {
		t.Fatalf("expected both grant and except preserved: %+v", mergedOneGrant)
	}

	// 4. intersectRoleDescriptorsWithOwnerLockedR68 & roleDescriptorsExceedOwnerLockedR68 & callerCanManageAllAPIKeysLockedR68
	s.mu.Lock()
	s.indices["logs-2026-01"] = &schema.IndexSchema{IndexName: "logs-2026-01"}
	s.aliases["logs-alias"] = []string{"logs-2026-01"}
	s.securityRoles["owner_role"] = map[string]any{
		"cluster": []string{"monitor", "manage_ingest_pipelines"},
		"run_as":  []string{"svc_*"},
		"indices": []any{
			map[string]any{
				"names":          []string{"logs-*"},
				"privileges":     []string{"read", "write"},
				"query":          map[string]any{"term": map[string]any{"env": "prod"}},
				"field_security": map[string]any{"grant": []string{"pub_*"}, "except": []string{"secret_owner"}},
			},
		},
		"applications": []any{
			map[string]any{
				"application": "kibana",
				"privileges":  []string{"read"},
				"resources":   []string{"space-*"},
			},
		},
	}
	s.securityRoles["apikey_mgr"] = map[string]any{
		"cluster": []string{"manage_api_key"},
	}
	s.securityRoles["plain_reader"] = map[string]any{
		"cluster": []string{"monitor"},
	}
	s.mu.Unlock()

	s.mu.RLock()
	if !s.callerCanManageAllAPIKeysLockedR68(nil) ||
		!s.callerCanManageAllAPIKeysLockedR68(&securityPrincipalR67{roles: []string{"superuser"}}) ||
		!s.callerCanManageAllAPIKeysLockedR68(&securityPrincipalR67{roles: []string{"apikey_mgr"}}) ||
		s.callerCanManageAllAPIKeysLockedR68(&securityPrincipalR67{roles: []string{"plain_reader"}}) {
		s.mu.RUnlock()
		t.Fatal("callerCanManageAllAPIKeysLockedR68 failed")
	}

	ownerMaps := []map[string]any{s.securityRoles["owner_role"]}
	descs := map[string]any{
		"d1": map[string]any{
			"cluster": []string{"all", "monitor", "manage_security"},
			"run_as":  []string{"*", "svc_worker", "other_*"},
			"indices": []any{
				map[string]any{
					"names":          []string{"logs-2026-01", "secrets-*"},
					"privileges":     []string{"all"},
					"query":          map[string]any{"term": map[string]any{"team": "core"}},
					"field_security": map[string]any{"grant": []string{"pub_msg"}, "except": []string{"secret_desc"}},
				},
			},
			"applications": []any{
				map[string]any{"application": "kibana", "privileges": []string{"read"}, "resources": []string{"space-a"}},
				map[string]any{"application": "kibana", "privileges": []string{"all"}, "resources": []string{"space-a"}},
			},
		},
	}
	inter := s.intersectRoleDescriptorsWithOwnerLockedR68(descs, ownerMaps)
	if len(inter) != 1 || inter[0]["cluster"] == nil || inter[0]["run_as"] == nil || inter[0]["indices"] == nil || inter[0]["applications"] == nil {
		s.mu.RUnlock()
		t.Fatalf("unexpected intersection result: %+v", inter)
	}
	if s.intersectRoleDescriptorsWithOwnerLockedR68(nil, ownerMaps) != nil {
		s.mu.RUnlock()
		t.Fatal("expected nil on empty descs")
	}

	// roleDescriptorsExceedOwnerLockedR68 cases
	if s.roleDescriptorsExceedOwnerLockedR68(nil, []string{"owner_role"}) {
		t.Fatal("empty descs should not exceed")
	}
	if s.roleDescriptorsExceedOwnerLockedR68(descs, []string{"superuser"}) {
		t.Fatal("superuser should not exceed")
	}
	if s.roleDescriptorsExceedOwnerLockedR68(descs, []string{"apikey_mgr"}) {
		t.Fatal("manage_api_key should allow role_descriptors")
	}
	if !s.roleDescriptorsExceedOwnerLockedR68(descs, []string{"nonexistent_role"}) {
		t.Fatal("no ownerRoleMaps should exceed")
	}
	if !s.roleDescriptorsExceedOwnerLockedR68(map[string]any{"r": map[string]any{"cluster": []string{"all"}}}, []string{"owner_role"}) {
		t.Fatal("cluster all should exceed owner_role")
	}
	if !s.roleDescriptorsExceedOwnerLockedR68(map[string]any{"r": map[string]any{"cluster": []string{"manage_security"}}}, []string{"owner_role"}) {
		t.Fatal("manage_security should exceed owner_role")
	}
	if !s.roleDescriptorsExceedOwnerLockedR68(map[string]any{"r": map[string]any{"run_as": []string{"admin_*"}}}, []string{"owner_role"}) {
		t.Fatal("run_as admin_* should exceed owner_role")
	}
	if !s.roleDescriptorsExceedOwnerLockedR68(map[string]any{"r": map[string]any{"indices": []any{map[string]any{"names": []string{"secrets-*"}, "privileges": []string{"read"}}}}}, []string{"owner_role"}) {
		t.Fatal("secrets-* should exceed owner_role")
	}
	if s.roleDescriptorsExceedOwnerLockedR68(map[string]any{"r": map[string]any{"indices": []any{map[string]any{"names": []string{"logs-alias"}, "privileges": []string{"read"}}}}}, []string{"owner_role"}) {
		t.Fatal("logs-alias resolving to logs-2026-01 should be allowed for owner_role")
	}
	if !s.roleDescriptorsExceedOwnerLockedR68(map[string]any{"r": map[string]any{"applications": []any{map[string]any{"application": "kibana", "privileges": []string{"all"}}}}}, []string{"owner_role"}) {
		t.Fatal("kibana all app priv should exceed owner_role")
	}
	if s.roleDescriptorsExceedOwnerLockedR68(map[string]any{"r": map[string]any{"applications": []any{map[string]any{"application": "kibana", "privileges": []string{"read"}, "resources": []string{"space-1"}}}}}, []string{"owner_role"}) {
		t.Fatal("kibana read space-1 should be allowed for owner_role")
	}
	s.mu.RUnlock()

	// 5. checkDynamicRBACR67 extensive branch coverage
	s.mu.Lock()
	s.securityRoles["conn_reader"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{".elastic-connectors-v1"}, "privileges": []string{"read"}}},
	}
	s.securityRoles["app_reader"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{"my-app"}, "privileges": []string{"read"}}},
	}
	s.securityRoles["task_canceler"] = map[string]any{
		"cluster": []string{"cancel"},
	}
	s.securityRoles["idx_mgr"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{"logs-*"}, "privileges": []string{"manage", "read", "write"}}},
	}
	s.securityRoles["grant_key_role"] = map[string]any{
		"cluster": []string{"grant_api_key"},
	}
	s.searchApplications["my-app"] = map[string]any{"name": "my-app", "indices": []any{"logs-2026-01"}}
	s.mu.Unlock()

	checkRBAC := func(p *securityPrincipalR67, method, path string) int {
		req := httptest.NewRequest(method, path, nil)
		rec := httptest.NewRecorder()
		_ = s.checkDynamicRBACR67(rec, req, p)
		return rec.Code
	}

	// Restricted API key workflow
	restrAK := &securityPrincipalR67{
		username: "alice",
		roles:    []string{"superuser"},
		authType: "api_key",
		apiKeyID: "ak1",
		roleDescriptors: map[string]any{
			"sa": map[string]any{
				"indices":     []any{map[string]any{"names": []string{"my-app"}, "privileges": []string{"read"}}},
				"restriction": map[string]any{"workflows": []string{"search_application_query"}},
			},
		},
	}
	if c := checkRBAC(restrAK, http.MethodPost, "/_application/search_application/my-app/_search"); c != http.StatusOK {
		t.Fatalf("expected 200 for allowed workflow search_application_query, got %d", c)
	}
	if c := checkRBAC(restrAK, http.MethodPost, "/_search"); c != http.StatusForbidden {
		t.Fatalf("expected 403 for restricted workflow on /_search, got %d", c)
	}

	// Self-allowed & token password change deny & no roles
	if c := checkRBAC(&securityPrincipalR67{username: "alice", roles: []string{"plain_reader"}}, http.MethodGet, "/_security/user/alice"); c != http.StatusOK {
		t.Fatalf("expected 200 GET own user, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "alice", authType: "token", roles: []string{"plain_reader"}}, http.MethodPost, "/_security/user/_password"); c != http.StatusForbidden {
		t.Fatalf("expected 403 token changing password, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "alice", authType: "REALM", roles: []string{"plain_reader"}}, http.MethodPost, "/_security/user/_password"); c != http.StatusOK {
		t.Fatalf("expected 200 non-token changing own password, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "norole"}, http.MethodGet, "/_cat/indices"); c != http.StatusForbidden {
		t.Fatalf("expected 403 for user with no roles, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "fleet_unprivileged_secrets", roles: []string{"fleet_unprivileged"}}, http.MethodGet, "/_fleet/secrets/s1"); c != http.StatusForbidden {
		t.Fatalf("expected 403 for fleet_unprivileged_secrets, got %d", c)
	}

	// Service token delete user -> 403 specific message; fleet-server token -> manage_fleet
	svcTokP := &securityPrincipalR67{username: "elastic/fleet-server", authType: "token", isServiceToken: true}
	if c := checkRBAC(svcTokP, http.MethodDelete, "/_security/user/alice"); c != http.StatusForbidden {
		t.Fatalf("expected 403 for service token deleting user, got %d", c)
	}
	if c := checkRBAC(svcTokP, http.MethodPost, "/_fleet/secrets"); c != http.StatusOK {
		t.Fatalf("expected 200 for elastic/fleet-server on _fleet/secrets, got %d", c)
	}

	// _security/api_key grant vs deny
	if c := checkRBAC(&securityPrincipalR67{username: "gk", roles: []string{"grant_key_role"}}, http.MethodPost, "/_security/api_key/grant"); c != http.StatusOK {
		t.Fatalf("expected 200 for grant_api_key, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "pr", roles: []string{"plain_reader"}}, http.MethodPost, "/_security/api_key/grant"); c != http.StatusForbidden {
		t.Fatalf("expected 403 for plain_reader api_key/grant, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "pr", roles: []string{"plain_reader"}}, http.MethodDelete, "/_security/api_key"); c != http.StatusForbidden {
		t.Fatalf("expected 403 for plain_reader DELETE api_key, got %d", c)
	}

	// _xpack, _connector, _application, _tasks, _analyze, _mapping, _cache, _all
	plainP := &securityPrincipalR67{username: "pr", roles: []string{"plain_reader"}}
	if c := checkRBAC(plainP, http.MethodGet, "/_xpack"); c != http.StatusOK {
		t.Fatalf("expected 200 monitor GET /_xpack, got %d", c)
	}
	if c := checkRBAC(plainP, http.MethodGet, "/_xpack/security/user"); c != http.StatusForbidden {
		t.Fatalf("expected 403 monitor GET /_xpack/security/user, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "cr", roles: []string{"conn_reader"}}, http.MethodGet, "/_connector"); c != http.StatusOK {
		t.Fatalf("expected 200 conn_reader GET /_connector, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "cr", roles: []string{"conn_reader"}}, http.MethodGet, "/_connector/_secret/s1"); c != http.StatusForbidden {
		t.Fatalf("expected 403 conn_reader GET /_connector/_secret/s1, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "ar", roles: []string{"app_reader"}}, http.MethodPost, "/_application/search_application/my-app/_search"); c != http.StatusOK {
		t.Fatalf("expected 200 app_reader search_application/_search, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "ak_noapp", authType: "api_key", apiKeyID: "k9", roles: []string{"plain_reader"}}, http.MethodPost, "/_application/search_application/my-app/_search"); c != http.StatusForbidden {
		t.Fatalf("expected 403 api_key unauthorized search_application/_search, got %d", c)
	}
	if c := checkRBAC(&securityPrincipalR67{username: "tc", roles: []string{"task_canceler"}}, http.MethodPost, "/_tasks/t1/_cancel"); c != http.StatusOK {
		t.Fatalf("expected 200 task_canceler POST /_tasks/t1/_cancel, got %d", c)
	}
	if c := checkRBAC(plainP, http.MethodPost, "/_tasks/t1/_cancel"); c != http.StatusForbidden {
		t.Fatalf("expected 403 plain_reader POST /_tasks/t1/_cancel, got %d", c)
	}
	if c := checkRBAC(plainP, http.MethodPost, "/_analyze"); c != http.StatusOK {
		t.Fatalf("expected 200 monitor POST /_analyze, got %d", c)
	}
	idxMgrP := &securityPrincipalR67{username: "im", roles: []string{"idx_mgr"}}
	if c := checkRBAC(idxMgrP, http.MethodPut, "/_mapping"); c != http.StatusOK {
		t.Fatalf("expected 200 idx_mgr PUT /_mapping, got %d", c)
	}
	if c := checkRBAC(idxMgrP, http.MethodPost, "/_cache/clear"); c != http.StatusOK {
		t.Fatalf("expected 200 idx_mgr POST /_cache/clear, got %d", c)
	}
	if c := checkRBAC(idxMgrP, http.MethodGet, "/_all/_search"); c != http.StatusOK {
		t.Fatalf("expected 200 idx_mgr GET /_all/_search, got %d", c)
	}
	if c := checkRBAC(plainP, http.MethodGet, "/_all/_search"); c != http.StatusForbidden {
		t.Fatalf("expected 403 plain_reader GET /_all/_search, got %d", c)
	}

	// 6. FLS & DLS helpers: applyDynamicFLSOnResponseWithSortR68, applyDynamicFLSOnHitMapR68, applyFLSToRawDocBytesR68, enforceDLSOnQueryR68
	s.mu.Lock()
	s.securityRoles["fls_dls_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []string{"logs-*"},
				"privileges":     []string{"read"},
				"query":          map[string]any{"term": map[string]any{"tenant": "t1"}},
				"field_security": map[string]any{"grant": []string{"pub_*", "tenant", "nested.ok"}, "except": []string{"secret_*"}},
			},
		},
	}
	s.securityRoles["fls_dls_role2"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []string{"logs-*"},
				"privileges": []string{"read"},
				"query":      map[string]any{"term": map[string]any{"tenant": "t2"}},
			},
		},
	}
	s.mu.Unlock()

	flsReq := httptest.NewRequest(http.MethodPost, "/logs-2026-01/_search", nil)
	flsReq = flsReq.WithContext(context.WithValue(flsReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "fls_u",
		roles:    []string{"fls_dls_role"},
	}))
	rawBytes := s.applyFLSToRawDocBytesR68(flsReq, "logs-2026-01", []byte(`{"pub_a":1,"secret_x":"hidden","nested":{"ok":"y","nope":"z"}}`))
	if strings.Contains(string(rawBytes), "hidden") || strings.Contains(string(rawBytes), `"nope"`) || !strings.Contains(string(rawBytes), `"ok"`) {
		t.Fatalf("unexpected applyFLSToRawDocBytesR68 output: %s", string(rawBytes))
	}
	if gotNil := s.enforceDLSOnQueryR68(flsReq, "logs-2026-01", nil); gotNil == nil || len(gotNil.Term) == 0 {
		t.Fatalf("expected DLS query when base query is nil, got %+v", gotNil)
	}
	multiDLSReq := httptest.NewRequest(http.MethodPost, "/logs-2026-01/_search", nil)
	multiDLSReq = multiDLSReq.WithContext(context.WithValue(multiDLSReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "dls_u2",
		roles:    []string{"fls_dls_role", "fls_dls_role2"},
	}))
	aliasMapQ := map[string]*esast.Query{"logs-2026-01": {MatchAll: map[string]any{}}}
	dlsMerged := s.applyDynamicDLSFiltersR67(multiDLSReq, []string{"logs-2026-01"}, aliasMapQ)
	if dlsMerged["logs-2026-01"] == nil {
		t.Fatal("expected DLS filter merged with alias filter")
	}

	hitMap := map[string]any{
		"_source":   json.RawMessage(`{"pub_x":"v1","secret_y":"leak1"}`),
		"fields":    map[string][]any{"pub_x": {"v1"}, "secret_y": {"leak2"}},
		"highlight": map[string]any{"pub_x": []string{"v1"}, "secret_y": []string{"leak3"}},
		"sort":      []any{"leak_kw", "ok_score", "v1"},
	}
	s.applyDynamicFLSOnHitMapR68(flsReq, []string{"logs-2026-01"}, hitMap)
	if strings.Contains(string(hitMap["_source"].(json.RawMessage)), "leak1") {
		t.Fatalf("applyDynamicFLSOnHitMapR68 leaked json.RawMessage field")
	}

	respFLS := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{
				{
					"_source": []byte(`{"pub_x":"ok_b","secret_z":"leak_b"}`),
					"sort":    []any{"leak_sort", 1.0, "ok_v"},
				},
			},
		},
		"aggregations": map[string]any{
			"by_k": map[string]any{
				"buckets": map[string]any{
					"b1": map[string]any{
						"top": map[string]any{
							"hits": map[string]any{
								"hits": []any{
									map[string]any{
										"_index":  "logs-2026-01",
										"_source": map[string]any{"pub_x": "ok_agg", "secret_z": "leak_agg"},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	s.applyDynamicFLSOnResponseWithSortR68(flsReq, []string{"logs-2026-01"}, respFLS, []string{"secret_z.keyword", "_score", "pub_x"})
	bFLS, _ := json.Marshal(respFLS)
	sFLS := string(bFLS)
	for _, leak := range []string{"leak_b", "leak_sort", "leak_agg"} {
		if strings.Contains(sFLS, leak) {
			t.Fatalf("FLS leaked %q: %s", leak, sFLS)
		}
	}
	if !strings.Contains(sFLS, "ok_b") || !strings.Contains(sFLS, "ok_agg") {
		t.Fatalf("FLS stripped allowed fields: %s", sFLS)
	}
	_ = h
}

func TestRound68Cov_EntsearchHelpersAndBehavioralAnalytics(t *testing.T) {
	// 1. Monotonic millis & timestamps
	m1 := nextEntsearchMillisR68()
	m2 := nextEntsearchMillisR68()
	if m2 <= m1 {
		t.Fatalf("expected monotonic millis: m1=%d m2=%d", m1, m2)
	}
	ts1 := nextEntsearchTimestampR68()
	ts2 := nextEntsearchTimestampR68()
	if ts2 <= ts1 {
		t.Fatalf("expected monotonic timestamps: ts1=%s ts2=%s", ts1, ts2)
	}

	// 2. validateConnectorIndexNameR68
	for _, bad := range []string{"", ".", "..", "-bad", "_bad", "+bad", "UpperCase", "bad space", "bad/slash"} {
		if validateConnectorIndexNameR68(bad) == nil {
			t.Fatalf("expected invalid index name error for %q", bad)
		}
	}
	if err := validateConnectorIndexNameR68("valid-index_1"); err != nil {
		t.Fatalf("expected valid index name, got %v", err)
	}

	// 3. ensureConnectorDefaultDomainFilteringR68 & extractConnectorActiveFilteringR68
	connEmpty := map[string]any{"filtering": []any{"bad-entry"}}
	dom := ensureConnectorDefaultDomainFilteringR68(connEmpty, ts1)
	if dom["domain"] != "DEFAULT" {
		t.Fatalf("expected DEFAULT domain, got %+v", dom)
	}
	actEmpty := extractConnectorActiveFilteringR68(map[string]any{})
	if actEmpty["validation"] == nil {
		t.Fatalf("expected fallback active filtering, got %+v", actEmpty)
	}
	actFound := extractConnectorActiveFilteringR68(connEmpty)
	if actFound["rules"] == nil {
		t.Fatalf("expected extracted active rules, got %+v", actFound)
	}

	// 4. validateISO8601R68
	for _, okTS := range []string{"2026-01-02T15:04:05Z", "2026-01-02T15:04:05.123456Z", "2026-01-02 15:04:05"} {
		if err := validateISO8601R68(okTS); err != nil {
			t.Fatalf("expected valid ISO8601 %q, got %v", okTS, err)
		}
	}
	for _, badTS := range []string{"", "not-a-timestamp"} {
		if validateISO8601R68(badTS) == nil {
			t.Fatalf("expected invalid ISO8601 error for %q", badTS)
		}
	}

	// 5. validateQuartzCronR68 (5, 6, 7 fields + invalid bounds)
	for _, okCron := range []string{
		"*/5 * * * *",
		"0 0 12 * * ?",
		"0 15 10 ? * 1-5 2026",
		"0,30 1-10/2 * 1-12 ? *",
	} {
		if err := validateQuartzCronR68(okCron); err != nil {
			t.Fatalf("expected valid cron %q, got %v", okCron, err)
		}
	}
	for _, badCron := range []string{
		"* * *",
		"* * * * * * * *",
		"60 * * * *",
		"*/0 * * * *",
		"*/abc * * * *",
		"10-5 * * * *",
		"1,,2 * * * *",
	} {
		if validateQuartzCronR68(badCron) == nil {
			t.Fatalf("expected invalid cron error for %q", badCron)
		}
	}

	// 6. validateConnectorConfigSchemaR68
	for _, okDisp := range []string{"text", "textbox", "textarea", "toggle", "select", "numeric", "list", "trigger"} {
		cfg := map[string]any{
			"nextSyncConfig": map[string]any{},
			"f1": map[string]any{
				"label": "F1", "type": "str", "sensitive": false, "required": true,
				"display":     okDisp,
				"validations": []any{map[string]any{"type": "required"}},
			},
		}
		if err := validateConnectorConfigSchemaR68(cfg); err != nil {
			t.Fatalf("expected valid config schema for display=%s: %v", okDisp, err)
		}
	}
	for _, badCfg := range []map[string]any{
		{"f": "not-obj"},
		{"f": map[string]any{"type": "str", "sensitive": false, "required": true}},
		{"f": map[string]any{"label": "L", "sensitive": false, "required": true}},
		{"f": map[string]any{"label": "L", "type": "str", "required": true}},
		{"f": map[string]any{"label": "L", "type": "str", "sensitive": false}},
		{"f": map[string]any{"label": "L", "type": "str", "sensitive": false, "required": true, "display": "bad_disp"}},
		{"f": map[string]any{"label": "L", "type": "str", "sensitive": false, "required": true, "validations": "not-arr"}},
		{"f": map[string]any{"label": "L", "type": "str", "sensitive": false, "required": true, "validations": []any{"bad"}}},
		{"f": map[string]any{"label": "L", "type": "str", "sensitive": false, "required": true, "validations": []any{map[string]any{"type": "unknown_val"}}}},
	} {
		if validateConnectorConfigSchemaR68(badCfg) == nil {
			t.Fatalf("expected error for bad config schema %+v", badCfg)
		}
	}

	// 7. normalizeConnectorFilteringDraftRulesR68
	if _, err := normalizeConnectorFilteringDraftRulesR68([]any{"bad"}, ts1); err == nil {
		t.Fatal("expected error for non-object rule")
	}
	if _, err := normalizeConnectorFilteringDraftRulesR68([]any{map[string]any{"created_at": "bad-ts"}}, ts1); err == nil {
		t.Fatal("expected error for bad created_at")
	}
	normRules, err := normalizeConnectorFilteringDraftRulesR68([]any{
		map[string]any{"id": "r2", "order": 5, "created_at": ts1},
		map[string]any{"id": "r1", "order": 1},
	}, ts1)
	if err != nil || len(normRules) != 3 {
		t.Fatalf("expected 3 normalized rules with auto DEFAULT, got err=%v len=%d", err, len(normRules))
	}
	if normRules[2].(map[string]any)["id"] != "DEFAULT" || normRules[2].(map[string]any)["order"] != int64(6) {
		t.Fatalf("unexpected DEFAULT rule order: %+v", normRules[2])
	}

	// 8. deepMergeMapsR68, builtinFixtureUserRolesR68, isEntsearchFixtureBasicUserR68, apiKeyWorkflowRestrictionsR68
	dst := map[string]any{"a": map[string]any{"x": 1}, "b": 2}
	deepMergeMapsR68(dst, map[string]any{"a": map[string]any{"y": 3}, "c": 4})
	if dst["a"].(map[string]any)["x"] != 1 || dst["a"].(map[string]any)["y"] != 3 || dst["c"] != 4 {
		t.Fatalf("unexpected deepMergeMapsR68: %+v", dst)
	}
	for _, u := range []string{"entsearch-superuser", "entsearch-admin", "entsearch-user", "entsearch-unprivileged"} {
		if len(builtinFixtureUserRolesR68(u)) != 1 {
			t.Fatalf("expected builtinFixtureUserRolesR68(%q) non-empty", u)
		}
	}
	if builtinFixtureUserRolesR68("other") != nil {
		t.Fatal("expected nil for unknown fixture user")
	}
	if entsearchAdminFixtureAllowsSearchAppR68("prod-app", []string{"test-1"}) || entsearchAdminFixtureAllowsSearchAppR68("test-app", []string{"prod-1"}) {
		t.Fatal("expected entsearchAdminFixtureAllowsSearchAppR68 false for prod names")
	}
	reqFix := httptest.NewRequest(http.MethodGet, "/", nil)
	reqFix.Header.Set("Authorization", r68CovBasicHeader("entsearch-user", "p")[1])
	if !isEntsearchFixtureBasicUserR68(reqFix) {
		t.Fatal("expected isEntsearchFixtureBasicUserR68 true")
	}
	reqNonFix := httptest.NewRequest(http.MethodGet, "/", nil)
	reqNonFix.Header.Set("Authorization", r68CovBasicHeader("bob", "p")[1])
	if isEntsearchFixtureBasicUserR68(reqNonFix) || isEntsearchFixtureBasicUserR68(nil) {
		t.Fatal("expected isEntsearchFixtureBasicUserR68 false")
	}
	reqBadB64 := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBadB64.Header.Set("Authorization", "Basic !!!")
	if isEntsearchFixtureBasicUserR68(reqBadB64) {
		t.Fatal("expected false on bad base64")
	}

	// apiKeyWorkflowRestrictionsR68 & apiKeyRestrictionDeniesRequestR68
	akWFP := &securityPrincipalR67{
		authType: "api_key",
		roleDescriptors: map[string]any{
			"bad": "not-map",
			"d1":  map[string]any{"restriction": map[string]any{"workflows": []string{"search_application_query", "search_application_query"}}},
		},
	}
	if wfs := apiKeyWorkflowRestrictionsR68(akWFP); len(wfs) != 1 || wfs[0] != "search_application_query" {
		t.Fatalf("unexpected workflows: %v", wfs)
	}
	recDeny := httptest.NewRecorder()
	if !apiKeyRestrictionDeniesRequestR68(recDeny, httptest.NewRequest(http.MethodGet, "/_cat/indices", nil), akWFP) || recDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from apiKeyRestrictionDeniesRequestR68")
	}
	akOtherWF := &securityPrincipalR67{
		authType:        "api_key",
		roleDescriptors: map[string]any{"d1": map[string]any{"restriction": map[string]any{"workflows": []string{"other_wf"}}}},
	}
	if apiKeyRestrictionDeniesRequestR68(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_cat/indices", nil), akOtherWF) {
		t.Fatal("expected non-search_application_query workflow to be allowed")
	}

	// 9. normalizeSingleOrSliceObjectsR68, sortQueryRulesByPriorityR68, validateRuleQueryTargetsExistR68
	if sObj, ok := normalizeSingleOrSliceObjectsR68(map[string]any{"k": 1}); !ok || len(sObj) != 1 {
		t.Fatal("expected single map normalized to slice")
	}
	if _, ok := normalizeSingleOrSliceObjectsR68("bad"); ok {
		t.Fatal("expected false for string")
	}
	qRules := []map[string]any{{"id": "no-prio"}, {"id": "p2", "priority": 2}, {"id": "p1", "priority": 1}}
	sortQueryRulesByPriorityR68(qRules)
	if qRules[0]["id"] != "p1" || qRules[2]["id"] != "no-prio" {
		t.Fatalf("unexpected sortQueryRulesByPriorityR68: %+v", qRules)
	}

	s, h := newR68CovSecServer(t)
	s.mu.Lock()
	s.queryRulesets["rs-ok"] = []map[string]any{{"ruleset_id": "rs-ok"}}
	s.mu.Unlock()
	if st, _, _ := s.validateRuleQueryTargetsExistR68([]byte(`{"query":{"bool":{"must":[{"rule":{"ruleset_id":"rs-ok"}}]}}}`)); st != 0 {
		t.Fatalf("expected 0 for existing ruleset, got %d", st)
	}
	if st, _, _ := s.validateRuleQueryTargetsExistR68([]byte(`{"query":{"rule":{"ruleset_id":"missing-rs"}}}`)); st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing ruleset, got %d", st)
	}
	if st, _, _ := s.validateRuleQueryTargetsExistR68([]byte(`{"query":{"rule_query":{"ruleset_ids":["1","2","3","4","5","6","7","8","9","10","11"]}}}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for >10 rulesets, got %d", st)
	}

	// 10. validateSearchAppDictionarySchemaR68 & normalizeSearchAppRenderOutputR68
	if validateSearchAppDictionarySchemaR68("not-obj") == nil {
		t.Fatal("expected error for non-object dictionary")
	}
	if validateSearchAppDictionarySchemaR68(map[string]any{"q": map[string]any{"type": "bogus"}}) == nil {
		t.Fatal("expected error for invalid dictionary type")
	}
	if err := validateSearchAppDictionarySchemaR68(map[string]any{"properties": map[string]any{"q": map[string]any{"type": "string"}}}); err != nil {
		t.Fatalf("expected valid dictionary schema, got %v", err)
	}
	renderTree := map[string]any{
		"query": map[string]any{
			"bool": map[string]any{
				"must": []any{
					map[string]any{"term": map[string]any{"status": "ok"}},
					map[string]any{"multi_match": map[string]any{"query": "hi", "fields": []any{"title^3", "body"}}},
				},
			},
		},
	}
	normalizeSearchAppRenderOutputR68(renderTree)
	mustArr := renderTree["query"].(map[string]any)["bool"].(map[string]any)["must"].([]any)
	if mustArr[0].(map[string]any)["term"].(map[string]any)["status"].(map[string]any)["value"] != "ok" {
		t.Fatalf("expected normalized term object, got %+v", mustArr[0])
	}
	if mustArr[1].(map[string]any)["multi_match"].(map[string]any)["fields"].([]any)[0] != "title^3.0" {
		t.Fatalf("expected normalized boost float, got %+v", mustArr[1])
	}

	// 11. Behavioral Analytics collection CRUD & handleBehavioralAnalyticsEventPostR68
	code, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_application/analytics/c1/event/page_view", `{}`)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing collection, got %d", code)
	}
	code, _, _, raw := doR68CovSecHTTP(t, h, http.MethodPut, "/_application/analytics/c1", ``)
	if code != http.StatusOK {
		t.Fatalf("create analytics collection failed: %d %s", code, raw)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPut, "/_application/analytics/c1", ``)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate analytics collection, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_application/analytics", ``)
	if code != http.StatusOK {
		t.Fatalf("list analytics failed: %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodHead, "/_application/analytics/c1", ``)
	if code != http.StatusOK {
		t.Fatalf("HEAD analytics c1 failed: %d", code)
	}
	// Event validation errors
	for _, tc := range []struct {
		ev   string
		body string
	}{
		{"unknown_ev", `{}`},
		{"page_view", `{"bogus":1}`},
		{"page_view", `{"user":{"id":"u1"}}`},
		{"page_view", `{"session":{"id":"s1"}}`},
		{"page_view", `{"session":{"id":"s1"},"user":{"id":"u1"}}`},
		{"search", `{"session":{"id":"s1"},"user":{"id":"u1"}}`},
		{"search_click", `{"session":{"id":"s1"},"user":{"id":"u1"}}`},
		{"search_click", `{"session":{"id":"s1"},"user":{"id":"u1"},"search":{"query":"shoes"}}`},
	} {
		c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPost, "/_application/analytics/c1/event/"+tc.ev, tc.body)
		if c != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s body=%s, got %d (%s)", tc.ev, tc.body, c, r)
		}
	}
	// Valid page_view, search (?debug=true), search_click
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_application/analytics/c1/event/page_view",
		`{"session":{"id":"s1"},"user":{"id":"u1"},"page":{"url":"https://example.com"}}`)
	if code != http.StatusOK {
		t.Fatalf("valid page_view failed: %d", code)
	}
	code, _, dbgRes, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_application/analytics/c1/event/search?debug=true",
		`{"session":{"id":"s1"},"user":{"id":"u1"},"page":{"url":"https://example.com"},"document":{"id":"d1"},"search":{"query":"shoes","filters":{"cat":"a","tags":["x","y"]}}}`,
		[2]string{"User-Agent", "test-ua/1.0"}, [2]string{"X-Forwarded-For", "10.1.2.3, 10.1.2.4"})
	if code != http.StatusOK || dbgRes["event"] == nil {
		t.Fatalf("valid search ?debug=true failed: %d (%s)", code, raw)
	}
	evSess := dbgRes["event"].(map[string]any)["session"].(map[string]any)
	if evSess["user_agent"] != "test-ua/1.0" || evSess["ip"] != "10.1.2.3" {
		t.Fatalf("unexpected debug session enrichment: %+v", evSess)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_application/analytics/c1/event/search_click",
		`{"session":{"id":"s1"},"user":{"id":"u1"},"search":{"query":"shoes"},"document":{"id":"d1"}}`)
	if code != http.StatusOK {
		t.Fatalf("valid search_click failed: %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodDelete, "/_application/analytics/c1", ``)
	if code != http.StatusOK {
		t.Fatalf("delete analytics c1 failed: %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_application/analytics/c1", ``)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete analytics c1, got %d", code)
	}
}

func TestRound68Cov_StackBuiltinsAndDateRangeAST(t *testing.T) {
	s, _ := newR68CovSecServer(t)

	dateSchema := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"@timestamp": {ESFieldPath: "@timestamp", ESType: "date"},
			"ts_nanos":   {ESFieldPath: "ts_nanos", ESType: "date_nanos"},
			"title":      {ESFieldPath: "title", ESType: "keyword"},
		},
	}
	nonDateSchema := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"@timestamp": {ESFieldPath: "@timestamp", ESType: "keyword"},
		},
	}

	s.mu.Lock()
	s.indexCustomSettings["snap_idx"] = map[string]any{"store.type": "snapshot"}
	s.indexCustomSettings["reg_idx"] = map[string]any{"store.type": "fs"}
	s.mu.Unlock()

	// 1. isSnapshotIndexWithDateTimestampR68 & anySnapshotTargetR68
	if (*Server)(nil).isSnapshotIndexWithDateTimestampR68("snap_idx", dateSchema) {
		t.Fatal("nil server must return false")
	}
	if s.isSnapshotIndexWithDateTimestampR68("snap_idx", nonDateSchema) {
		t.Fatal("non-date @timestamp must return false")
	}
	if !s.isSnapshotIndexWithDateTimestampR68("snap_idx", dateSchema) || s.isSnapshotIndexWithDateTimestampR68("reg_idx", dateSchema) {
		t.Fatal("unexpected isSnapshotIndexWithDateTimestampR68 result")
	}
	if s.anySnapshotTargetR68(nil) || s.anySnapshotTargetR68([]string{"reg_idx"}) || !s.anySnapshotTargetR68([]string{"reg_idx", "snap_idx"}) {
		t.Fatal("unexpected anySnapshotTargetR68 result")
	}

	// 2. isDateFieldInSchemasR68 & queryHasDateRangeOnMappedDateR68
	schemasMap := map[string]*schema.IndexSchema{"nil_s": nil, "d": dateSchema}
	if !isDateFieldInSchemasR68("@timestamp.keyword", schemasMap, nil) ||
		!isDateFieldInSchemasR68("ts_nanos", nil, dateSchema) ||
		isDateFieldInSchemasR68("title", schemasMap, dateSchema) {
		t.Fatal("unexpected isDateFieldInSchemasR68 result")
	}

	dateRangeQ := esast.Query{Range: map[string]esast.RangeCond{"@timestamp": {GTE: "2026-01-01"}}}
	nonDateRangeQ := esast.Query{Range: map[string]esast.RangeCond{"title": {GTE: "a"}}}

	if queryHasDateRangeOnMappedDateR68(nil, schemasMap, dateSchema) {
		t.Fatal("nil query must return false")
	}
	if queryHasDateRangeOnMappedDateR68(&nonDateRangeQ, schemasMap, dateSchema) {
		t.Fatal("non-date range must return false")
	}
	cases := []*esast.Query{
		&dateRangeQ,
		{Bool: &esast.BoolQuery{Must: esast.QuerySlice{dateRangeQ}}},
		{Bool: &esast.BoolQuery{Filter: esast.QuerySlice{dateRangeQ}}},
		{Bool: &esast.BoolQuery{Should: esast.QuerySlice{dateRangeQ}}},
		{Bool: &esast.BoolQuery{MustNot: esast.QuerySlice{dateRangeQ}}},
		{ConstantScore: &esast.ConstantScoreQuery{Filter: dateRangeQ}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &dateRangeQ}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &dateRangeQ}},
		{Nested: &esast.NestedQuery{Path: "n", Query: dateRangeQ}},
		{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{dateRangeQ}}},
		{Boosting: &esast.BoostingQuery{Positive: dateRangeQ, Negative: nonDateRangeQ}},
		{Boosting: &esast.BoostingQuery{Positive: nonDateRangeQ, Negative: dateRangeQ}},
	}
	for i, q := range cases {
		if !queryHasDateRangeOnMappedDateR68(q, schemasMap, dateSchema) {
			t.Fatalf("case %d expected true for queryHasDateRangeOnMappedDateR68", i)
		}
	}

	// 3. Builtin stack ILM / Component / Index templates / DataStream triplet
	for _, n := range []string{"logs", "logs@lifecycle", "metrics", "metrics@lifecycle", "synthetics", "synthetics@lifecycle"} {
		if _, ok := builtinStackILMPolicyR68(n); !ok {
			t.Fatalf("expected builtinStackILMPolicyR68(%q) true", n)
		}
	}
	if _, ok := builtinStackILMPolicyR68("unknown"); ok {
		t.Fatal("expected unknown ILM policy false")
	}

	for _, n := range []string{
		"data-streams-mappings", "data-streams@mappings",
		"logs-mappings", "logs@mappings",
		"logs-settings", "logs@settings",
		"metrics-mappings", "metrics@mappings",
		"synthetics-mappings", "synthetics@mappings",
		"metrics-settings", "metrics@settings",
		"metrics-tsdb-settings", "metrics@tsdb-settings",
		"synthetics-settings", "synthetics@settings",
	} {
		if _, ok := builtinStackComponentTemplateR68(n); !ok {
			t.Fatalf("expected builtinStackComponentTemplateR68(%q) true", n)
		}
	}
	if _, ok := builtinStackComponentTemplateR68("unknown"); ok {
		t.Fatal("expected unknown component template false")
	}

	for _, n := range []string{"logs", "metrics", "synthetics", ".kibana-reporting"} {
		if _, _, ok := builtinStackIndexTemplateR68(n); !ok {
			t.Fatalf("expected builtinStackIndexTemplateR68(%q) true", n)
		}
	}
	if _, _, ok := builtinStackIndexTemplateR68("unknown"); ok {
		t.Fatal("expected unknown index template false")
	}

	for _, tgt := range []string{"logs-app-default", "metrics-sys-prod", "synthetics-http-1", ".kibana-reporting-space1"} {
		if _, _, _, ok := builtinStackDataStreamTemplateForTargetR68(tgt); !ok {
			t.Fatalf("expected builtinStackDataStreamTemplateForTargetR68(%q) true", tgt)
		}
	}
	if _, _, _, ok := builtinStackDataStreamTemplateForTargetR68("logs-nodash"); ok {
		t.Fatal("expected logs-nodash false")
	}

	// 4. validateBuiltinStackDataStreamTypeR68
	if st, _, _ := validateBuiltinStackDataStreamTypeR68("logs-app-default", []byte(`{"data_stream":{"type":"metrics"}}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on nested data_stream.type mismatch, got %d", st)
	}
	if st, _, _ := validateBuiltinStackDataStreamTypeR68("logs-app-default", []byte(`{"data_stream.type":"metrics"}`)); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on dotted data_stream.type mismatch, got %d", st)
	}
	if st, _, _ := validateBuiltinStackDataStreamTypeR68("logs-app-default", []byte(`{"data_stream":{"type":"logs"}}`)); st != 0 {
		t.Fatalf("expected 0 on matching data_stream.type, got %d", st)
	}
	if st, _, _ := validateBuiltinStackDataStreamTypeR68("logs-app-default", []byte(`{invalid-json`)); st != 0 {
		t.Fatalf("expected 0 on invalid JSON, got %d", st)
	}

	// 5. emitESDeprecationWarningRound61
	emitESDeprecationWarningRound61(nil, s, nil, "ignored")
	recW := httptest.NewRecorder()
	reqW := httptest.NewRequest(http.MethodGet, "/", nil)
	emitESDeprecationWarningRound61(recW, s, reqW, "")
	emitESDeprecationWarningRound61(recW, s, reqW, "test deprecation warning")
	emitESDeprecationWarningRound61(recW, s, reqW, "test deprecation warning")
	if vals := recW.Header().Values("Warning"); len(vals) != 1 || !strings.Contains(vals[0], "test deprecation warning") {
		t.Fatalf("expected single deduplicated Warning header, got %v", vals)
	}
}

func TestRound68Cov_ConnectorSyncJobFleetAndSearchApp(t *testing.T) {
	s, h := newR68CovSecServer(t)

	// 1. Connector CRUD, filtering, pagination, actions, and cascade delete
	code, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_connector", `{"index_name":"InvalidUpper"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid index_name, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/conn-reserved", `{"index_name":"_invalid"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on leading-underscore connector index_name, got %d", code)
	}
	code, _, c1Res, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_connector",
		`{"name":"Conn Alpha","description":"alpha desc","service_type":"s3","index_name":"conn-alpha","language":"python","sync_cursor":{"page":1}}`)
	if code != http.StatusCreated {
		t.Fatalf("create conn alpha failed: %d %s", code, raw)
	}
	c1ID := c1Res["id"].(string)
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/conn-beta",
		`{"name":"Conn Beta","service_type":"mysql","index_name":"conn-alpha"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate index_name, got %d", code)
	}
	code, _, _, raw = doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/conn-beta",
		`{"name":"Conn Beta","service_type":"mysql","index_name":"conn-beta","is_native":true}`)
	if code != http.StatusCreated {
		t.Fatalf("create conn-beta failed: %d %s", code, raw)
	}
	// List filters & pagination
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_connector?index_name=BadUpper", ``)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid index_name query filter, got %d", code)
	}
	code, _, listRes, raw := doR68CovSecHTTP(t, h, http.MethodGet, "/_connector?index_name=conn-alpha&name=Conn+Alpha&service_type=s3&query=alpha&from=0&size=5", ``)
	if code != http.StatusOK || listRes["count"] != float64(1) {
		t.Fatalf("expected 1 filtered connector, got %d (%s)", code, raw)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodHead, "/_connector/"+c1ID, ``)
	if code != http.StatusOK {
		t.Fatalf("HEAD connector failed: %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_connector/missing-conn", ``)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 missing connector, got %d", code)
	}

	// Connector sub-actions on c1ID
	for _, tc := range []struct {
		path string
		body string
		want int
	}{
		{"/_connector/" + c1ID + "/_name", `{"name":123}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_name", `{"name":"Conn Alpha 2","description":"updated"}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_index_name", `{}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_index_name", `{"index_name":"conn-beta"}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_index_name", `{"index_name":"conn-alpha"}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_index_name", `{"index_name":null}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_index_name", `{"index_name":"conn-alpha"}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_scheduling", `{"scheduling":{"full":{"enabled":true,"interval":"bad cron"}}}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_scheduling", `{"scheduling":{"full":{"enabled":true,"interval":"0 */5 * * * ?"}}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_custom_scheduling", `{"custom_scheduling":{"foo":"bar"}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_api_key_id", `{"api_key_id":null,"api_key_secret_id":null}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_api_key_id", `{"api_key_id":"ak1","api_key_secret_id":"sec1"}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_native", `{"is_native":"nope"}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_native", `{"is_native":false}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_service_type", `{"service_type":""}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_service_type", `{"service_type":"gcs"}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_status", `{"status":"bogus"}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_status", `{"status":"connected"}`, http.StatusOK},
		{"/_connector/conn-beta/_status", `{"status":"paused"}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_error", `{}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_error", `{"error":"sync failed"}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_error", `{"error":null}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_filtering", `{}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_filtering", `{"rules":[{"id":"r1","order":1}],"advanced_snippet":{"value":{"a":1}}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_filtering/active", `{}`, http.StatusBadRequest}, // edited state cannot activate yet
		{"/_connector/" + c1ID + "/_filtering/_validation", `{"validation":{"state":"valid","errors":[]}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_filtering/active", `{}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_filtering/invalid", `{"error":"bad regex"}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_configuration", `{"configuration":{},"values":{}}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_configuration", `{}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_configuration", `{"configuration":{"bucket":{"label":"Bucket","type":"str","sensitive":false,"required":true,"display":"text"}}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_configuration", `{"values":{"unknown_field":"x"}}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_configuration", `{"values":{"bucket":"my-bucket"}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_pipeline", `{"pipeline":{"name":"p1"}}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_pipeline", `{"pipeline":{"name":"p1","extract_binary_content":true,"reduce_whitespace":false,"run_ml_inference":false}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_last_sync", `{"last_synced":"not-iso"}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_last_sync", `{"last_sync_status":"bad_status"}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_last_sync", `{"last_synced":"2026-01-01T00:00:00Z","last_sync_status":"completed","sync_cursor":{"offset":10}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_check_in", ``, http.StatusOK},
		{"/_connector/" + c1ID + "/_features", `{"extra":1}`, http.StatusBadRequest},
		{"/_connector/" + c1ID + "/_features", `{"features":{"sync_rules":{"enabled":true}}}`, http.StatusOK},
		{"/_connector/" + c1ID + "/_unknown_action", `{}`, http.StatusNotFound},
	} {
		c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPut, tc.path, tc.body)
		if c != tc.want {
			t.Fatalf("PUT %s body=%s: got %d, want %d (%s)", tc.path, tc.body, c, tc.want, r)
		}
	}
	// Created -> connected invalid transition check
	doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/conn-created", `{"name":"C","service_type":"s3"}`)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/conn-created/_status", `{"status":"connected"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 on created->connected transition, got %d", c)
	}

	// Connector secrets CRUD
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_secret", `{}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing secret value, got %d", code)
	}
	code, _, _, raw = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_secret", `{"id":"sec-1","name":"s1","value":"topsecret"}`)
	if code != http.StatusCreated {
		t.Fatalf("create secret failed: %d %s", code, raw)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_secret", `{"id":"sec-1","value":"dup"}`)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate secret, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/_secret/sec-1", `{"value":"updated-secret","name":"s1"}`)
	if code != http.StatusOK {
		t.Fatalf("update secret failed: %d", code)
	}
	code, _, secRes, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_connector/_secret/sec-1", ``)
	if code != http.StatusOK || secRes["value"] != "updated-secret" {
		t.Fatalf("get secret failed: %d %+v", code, secRes)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodDelete, "/_connector/_secret/sec-1", ``)
	if code != http.StatusOK {
		t.Fatalf("delete secret failed: %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_connector/_secret/sec-1", ``)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete secret, got %d", code)
	}

	// 2. Sync jobs lifecycle
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing connector_id, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"missing"}`)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 missing connector, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"`+c1ID+`","job_type":"bad_type"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad job_type, got %d", code)
	}
	code, _, j1Res, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job",
		`{"connector_id":"`+c1ID+`","job_type":"access_control","trigger_method":"scheduled"}`)
	if code != http.StatusCreated {
		t.Fatalf("create sync_job failed: %d %s", code, raw)
	}
	j1ID := j1Res["id"].(string)
	code, _, j2Res, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job", `{"connector_id":"`+c1ID+`","job_type":"full"}`)
	if code != http.StatusCreated {
		t.Fatalf("create sync_job 2 failed: %d", code)
	}
	j2ID := j2Res["id"].(string)

	// List, get, claim, check_in, stats, error, cancel, delete
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_connector/_sync_job?connector_id="+c1ID+"&job_type=access_control,full&status=pending&from=0&size=10", ``)
	if code != http.StatusOK {
		t.Fatalf("list sync_jobs failed: %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_connector/_sync_job?job_type=bad", ``)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad job_type filter, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_connector/_sync_job?status=bad", ``)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad status filter, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/_connector/_sync_job/"+j1ID, ``)
	if code != http.StatusOK {
		t.Fatalf("get sync_job failed: %d", code)
	}
	// Error on pending -> 400
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/"+j1ID+"/_error", `{"error":"boom"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 pending->error, got %d", code)
	}
	// Claim oldest pending via /_claim
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/_claim", `{"connector_id":"`+c1ID+`","job_types":["access_control"]}`)
	if code != http.StatusOK {
		t.Fatalf("claim sync_job failed: %d", code)
	}
	// Explicit claim j2 missing worker_hostname -> 400, then valid
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/"+j2ID+"/_claim", `{}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing worker_hostname, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/"+j2ID+"/_claim", `{"worker_hostname":"w1","sync_cursor":{"p":2}}`)
	if code != http.StatusOK {
		t.Fatalf("explicit claim failed: %d", code)
	}
	// No pending left -> 204
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/_claim", `{}`)
	if code != http.StatusNoContent {
		t.Fatalf("expected 204 when no pending jobs, got %d", code)
	}
	// Check-in, stats (invalid & valid), error, cancel
	doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/"+j1ID+"/_check_in", `{}`)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/_sync_job/"+j1ID+"/_stats", `{"indexed_document_count":-1}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 negative stat, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/_sync_job/"+j1ID+"/_stats", `{"last_seen":"bad"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 bad last_seen, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_connector/_sync_job/"+j1ID+"/_stats", `{"indexed_document_count":5,"metadata":{"k":"v"}}`); c != http.StatusOK {
		t.Fatalf("valid stats failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/"+j1ID+"/_error", `{"error":"failed"}`); c != http.StatusOK {
		t.Fatalf("valid _error failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/"+j2ID+"/_cancel", `{}`); c != http.StatusOK {
		t.Fatalf("valid _cancel failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_connector/_sync_job/"+j2ID+"/_cancel", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 double cancel, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_connector/_sync_job/"+j2ID, ``); c != http.StatusOK {
		t.Fatalf("delete sync_job failed: %d", c)
	}
	// Cascade delete connector -> j1ID removed
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_connector/"+c1ID, ``); c != http.StatusOK {
		t.Fatalf("delete connector failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_connector/_sync_job/"+j1ID, ``); c != http.StatusNotFound {
		t.Fatalf("expected j1ID cascade deleted, got %d", c)
	}

	// 3. Fleet API (global_checkpoints, wait_for_checkpoints, msearch, secrets)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/fleet_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`); c != http.StatusOK {
		t.Fatalf("create fleet_idx failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/fleet_idx/_doc/1?refresh=true", `{"msg":"hi"}`); c != http.StatusCreated && c != http.StatusOK {
		t.Fatalf("index doc in fleet_idx failed: %d", c)
	}
	code, _, cpRes, raw := doR68CovSecHTTP(t, h, http.MethodGet, "/fleet_idx/_fleet/global_checkpoints?wait_for_advance=true&checkpoints=999", ``)
	if code != http.StatusOK || cpRes["timed_out"] != true {
		t.Fatalf("expected timed_out=true for future checkpoint, got %d (%s)", code, raw)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodHead, "/fleet_idx/_fleet/global_checkpoints", ``)
	if code != http.StatusOK {
		t.Fatalf("HEAD global_checkpoints failed: %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/fleet_idx/_fleet/search?wait_for_checkpoints=bad", ``)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad wait_for_checkpoints, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/fleet_idx/_fleet/search?wait_for_checkpoints=999", ``)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 exceeded checkpoint, got %d", code)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodGet, "/fleet_idx/_fleet/search?wait_for_checkpoints=0", ``)
	if code != http.StatusOK {
		t.Fatalf("expected 200 valid checkpoint search, got %d", code)
	}
	msearchBody := `{"index":"fleet_idx","wait_for_checkpoints":[0]}` + "\n" + `{"query":{"match_all":{}}}` + "\n" +
		`{"index":"fleet_idx","wait_for_checkpoints":999}` + "\n" + `{"query":{"match_all":{}}}` + "\n"
	code, _, msRes, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/fleet_idx/_fleet/msearch", msearchBody)
	if code != http.StatusOK || msRes["docs"] == nil {
		t.Fatalf("fleet msearch with checkpoints failed: %d (%s)", code, raw)
	}
	// Fleet msearch passthrough (no checkpoints)
	code, _, msPass, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/fleet_idx/_fleet/msearch", `{}`+"\n"+`{"query":{"match_all":{}}}`+"\n")
	if code != http.StatusOK || msPass["docs"] == nil {
		t.Fatalf("fleet msearch passthrough failed: %d", code)
	}
	// Fleet secrets CRUD
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_fleet/secrets", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing fleet secret value, got %d", c)
	}
	code, _, fsRes, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_fleet/secrets", `{"id":"fsec1","value":"v1","namespace":"default"}`)
	if code != http.StatusOK || fsRes["id"] != "fsec1" {
		t.Fatalf("create fleet secret failed: %d %+v", code, fsRes)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_fleet/secrets/fsec1", ``); c != http.StatusOK {
		t.Fatalf("get fleet secret failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_fleet/secrets/fsec1", ``); c != http.StatusOK {
		t.Fatalf("delete fleet secret failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_fleet/secrets/fsec1", ``); c != http.StatusNotFound {
		t.Fatalf("expected 404 after delete fleet secret, got %d", c)
	}

	// 4. Search Applications CRUD, dictionary validation, render, search, fixture auth & API key workflow restriction
	s.mu.Lock()
	s.indices["test-sa-idx"] = s.indices["fleet_idx"]
	s.mu.Unlock()
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_application/search_application/test-app-bad", `{}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 empty indices, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_application/search_application/test-app-bad", `{"indices":["test-sa-idx"],"template":{"script":{"id":"stored"}}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 stored script rejected, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_application/search_application/test-app-bad", `{"indices":["test-sa-idx"],"template":{"script":{"lang":"painless","source":"{}"}}}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 unsupported lang, got %d", c)
	}
	// Default template emits Warning header
	code, hdrDef, _, raw := doR68CovSecHTTP(t, h, http.MethodPut, "/_application/search_application/test-app-def", `{"indices":["test-sa-idx"]}`)
	if code != http.StatusOK || len(hdrDef.Values("Warning")) == 0 {
		t.Fatalf("expected 200 and Warning header for default template, got %d hdr=%v raw=%s", code, hdrDef, raw)
	}
	code, _, _, _ = doR68CovSecHTTP(t, h, http.MethodPut, "/_application/search_application/test-app-def?create=true", `{"indices":["test-sa-idx"]}`)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 on create=true duplicate, got %d", code)
	}
	// Template with dictionary (required, enum, type, additionalProperties) & JSON object source
	appBody := `{
		"indices": ["test-sa-idx"],
		"analytics_collection_name": "c1",
		"template": {
			"script": {
				"source": {"query": {"term": {"msg": "{{q}}"}}},
				"params": {"q": "hi"}
			},
			"dictionary": {
				"required": ["q"],
				"additionalProperties": false,
				"properties": {
					"q": {"type": "string", "enum": ["hi", "bye"]},
					"n": {"type": "integer"}
				}
			}
		}
	}`
	code, _, _, raw = doR68CovSecHTTP(t, h, http.MethodPut, "/_application/search_application/test-app-dict", appBody)
	if code != http.StatusOK {
		t.Fatalf("create test-app-dict failed: %d %s", code, raw)
	}
	// Missing required param, bad enum, bad type, additionalProperties
	for _, badParams := range []string{
		`{"params":{}}`,
		`{"params":{"q":"other"}}`,
		`{"params":{"q":123}}`,
		`{"params":{"q":"hi","extra":"nope"}}`,
	} {
		if c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPost, "/_application/search_application/test-app-dict/_render_query", badParams); c != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", badParams, c, r)
		}
	}
	code, _, rendRes, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_application/search_application/test-app-dict/_render_query", `{"params":{"q":"hi"}}`)
	if code != http.StatusOK || rendRes["query"] == nil {
		t.Fatalf("_render_query failed: %d %s", code, raw)
	}
	code, _, _, raw = doR68CovSecHTTP(t, h, http.MethodPost, "/_application/search_application/test-app-dict/_search", `{"params":{"q":"hi"}}`)
	if code != http.StatusOK {
		t.Fatalf("search_application _search failed: %d %s", code, raw)
	}
	code, _, listApps, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_application/search_application?query=test-app-*&from=0&size=10", ``)
	if code != http.StatusOK || listApps["count"] != float64(2) {
		t.Fatalf("list search applications failed: %d %+v", code, listApps)
	}
	code, hdrGetDef, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_application/search_application/test-app-def", ``)
	if code != http.StatusOK || len(hdrGetDef.Values("Warning")) == 0 {
		t.Fatalf("GET default template search app expected Warning header")
	}
	// Fixture auth entsearch-admin vs entsearch-superuser
	s.SetAllowTestFixtureAuth(true)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_application/search_application/prod-app", `{"indices":["test-sa-idx"]}`,
		r68CovBasicHeader("entsearch-admin", "entsearch-admin-password")); c != http.StatusForbidden {
		t.Fatalf("expected 403 for entsearch-admin on prod-app, got %d", c)
	}
	if c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPut, "/_application/search_application/prod-app", `{"indices":["test-sa-idx"]}`,
		r68CovBasicHeader("entsearch-superuser", "entsearch-superuser-password")); c != http.StatusOK {
		t.Fatalf("expected 200 for entsearch-superuser on prod-app, got %d (%s)", c, r)
	}
	s.SetAllowTestFixtureAuth(false)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_application/search_application/test-app-def", ``); c != http.StatusOK {
		t.Fatalf("delete search_application failed: %d", c)
	}
}

func TestRound68Cov_SecurityAPIsRound49Round56Round57(t *testing.T) {
	s, h := newR68CovSecServer(t)

	// 1. Users CRUD, password, enable/disable, privileges
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"username":"other","roles":["r1"],"password":"p1"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 username mismatch, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"password":"p1"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing roles, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"roles":["r1"]}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing password on create, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"roles":["r1"],"password_hash":"not-a-hash"}`); c != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid password_hash, got %d", c)
	}
	if c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/user/secadmin", `{"roles":["superuser"],"password":"AdminPass1!","full_name":"Sec Admin"}`); c != http.StatusOK {
		t.Fatalf("create secadmin failed: %d %s", c, r)
	}
	adminHdr := r68CovBasicHeader("secadmin", "AdminPass1!")
	if c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"roles":["r1"],"password":"U1Pass!","email":"u1@example.com"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create u1 failed: %d %s", c, r)
	}
	// Update u1 without password (preserves hash)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"roles":["r1"],"full_name":"U1"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("update u1 failed: %d", c)
	}
	if c, _, uGet, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/user/u1,elastic?with_profile_uid=true", ``, adminHdr); c != http.StatusOK || uGet["u1"] == nil || uGet["elastic"] == nil {
		t.Fatalf("GET multi users failed: %d %+v", c, uGet)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/user", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("GET all users failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/user/secadmin/_disable", ``, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 self-disable, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/user/u1/_disable", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("disable u1 failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/user/u1/_enable", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("enable u1 failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/user/u1/_password", `{"password":"U1NewPass!"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("change u1 password failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/user/u1/_clear_cache", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("clear user cache failed: %d", c)
	}

	// 2. Roles, bulk roles, role_mapping, privileges
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/role/bad_terms",
		`{"indices":[{"names":["*"],"privileges":["read"],"query":{"terms":{"dept":{"index":"depts","id":"1","path":"ids"}}}}]}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 terms lookup in role query, got %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/role/r1",
		`{"cluster":["monitor"],"global":{"application":{"manage":["*"]}},"run_as":["u*"],"indices":[{"names":["logs-*"],"privileges":["read"],"field_security":{"grant":["*"]},"query":{"match_all":{}}}],"applications":[{"application":"kibana","privileges":["read"],"resources":["*"]}],"remote_indices":[{"names":["*"],"privileges":["read"]}],"remote_cluster":[{"clusters":["*"],"privileges":["monitor"]}]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create role r1 failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/role/r2",
		`{"cluster":["manage_api_key"],"global":[{"application":{"read":["*"]}}],"indices":[{"names":["logs-*"],"privileges":["read"],"field_security":[{"grant":["pub"]}],"query":"{\"match_all\":{}}"}],"applications":[{"application":"kibana","privileges":["write"],"resources":["*"]}]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("create role r2 failed: %d", c)
	}
	// Bulk POST /_security/role (created, updated, noop, error details)
	code, _, bulkRoleRes, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/role",
		`{"roles":{"r1":{"cluster":["monitor"]},"r3":{"cluster":["read_security"]},"bad_r":"not-obj"}}`, adminHdr)
	if code != http.StatusOK || bulkRoleRes["errors"] == nil {
		t.Fatalf("bulk POST roles failed: %d %s", code, raw)
	}
	// Restore r1 & r2 full defs for _privileges test
	doR68CovSecHTTP(t, h, http.MethodPut, "/_security/role/r1",
		`{"cluster":["monitor"],"global":{"application":{"manage":["*"]}},"run_as":["u*"],"indices":[{"names":["logs-*"],"privileges":["read"],"field_security":{"grant":["*"]},"query":{"match_all":{}}}],"applications":[{"application":"kibana","privileges":["read"],"resources":["*"]}],"remote_indices":[{"names":["*"],"privileges":["read"]}],"remote_cluster":[{"clusters":["*"],"privileges":["monitor"]}]}`, adminHdr)
	doR68CovSecHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"roles":["r1","r2"],"password":"U1NewPass!"}`, adminHdr)
	// GET /_security/user/_privileges (Round 57) for u1 and secadmin
	code, _, uPrivs, raw := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/user/_privileges", ``, r68CovBasicHeader("u1", "U1NewPass!"))
	if code != http.StatusOK || uPrivs["remote_indices"] == nil || uPrivs["remote_cluster"] == nil {
		t.Fatalf("GET /_security/user/_privileges for u1 failed: %d %s", code, raw)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/user/_privileges", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("GET /_security/user/_privileges for secadmin failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/user/u1/_has_privileges",
		`{"cluster":["monitor"],"index":[{"names":["logs-1"],"privileges":["read"]}],"application":[{"application":"kibana","privileges":["read"],"resources":["*"]}]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("POST /_security/user/u1/_has_privileges failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/role/r3/_clear_cache", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("clear role cache failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_security/role?names=r3,missing_r", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("bulk DELETE roles failed: %d", c)
	}
	// Role mapping
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/role_mapping/rm1",
		`{"roles":["r1"],"rules":{"field":{"username":"*"}},"role_templates":[{"template":{"source":"{{username}}"}}]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("put role_mapping failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/role_mapping/rm*", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("get wildcard role_mapping failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_security/role_mapping/rm1", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("delete role_mapping failed: %d", c)
	}
	// Privileges
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/privilege/_builtin", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("get builtin privileges failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/privilege", `{"myapp":{"read":{"actions":["data:read/*"]}}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("put app privilege failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/privilege/myapp/read", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("get app privilege failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/privilege/myapp/_clear_cache", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("clear app privilege cache failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_security/privilege/myapp/read", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("delete app privilege failed: %d", c)
	}

	// 3. API keys, grant, update, bulk_update, _query DSL + evalSecurityQueryAggsR68, invalidate
	code, _, k1Res, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/api_key",
		`{"name":"key-alpha","expiration":"1h","metadata":{"team":"search","score":10}}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create api_key failed: %d %s", code, raw)
	}
	k1ID := k1Res["id"].(string)
	code, _, k2Res, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/api_key/grant",
		`{"grant_type":"password","username":"u1","password":"U1NewPass!","api_key":{"name":"key-beta","metadata":{"team":"ops","score":20}}}`)
	if code != http.StatusOK {
		t.Fatalf("grant api_key failed: %d", code)
	}
	k2ID := k2Res["id"].(string)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/api_key?with_limited_by=true&active_only=true", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("GET api_key failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/api_key/"+k1ID, `{"metadata":{"team":"search","score":15}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("PUT api_key/{id} failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/api_key/_bulk_update",
		fmt.Sprintf(`{"ids":[%q,%q,"missing_ak"],"metadata":{"bulk":true}}`, k1ID, k2ID), adminHdr); c != http.StatusOK {
		t.Fatalf("POST api_key/_bulk_update failed: %d", c)
	}
	// _query DSL + composite aggregations on api_key, user, role!
	queryAKBody := `{
		"from": 0,
		"size": 10,
		"with_limited_by": true,
		"query": {
			"bool": {
				"must": [{"exists": {"field": "name"}}],
				"filter": [{"wildcard": {"name": {"value": "key-*", "case_insensitive": true}}}],
				"should": [
					{"term": {"username": {"value": "SECADMIN", "case_insensitive": true}}},
					{"prefix": {"name": "key-"}}
				],
				"minimum_should_match": 1,
				"must_not": [{"match_none": {}}]
			}
		},
		"sort": [{"creation": "desc"}, "id"],
		"aggs": {
			"by_user": {
				"composite": {
					"size": 5,
					"sources": [{"user": {"terms": {"field": "username"}}}]
				}
			}
		}
	}`
	code, _, qAKRes, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/_query/api_key", queryAKBody, adminHdr)
	if code != http.StatusOK || qAKRes["aggregations"] == nil {
		t.Fatalf("POST /_security/_query/api_key failed: %d %s", code, raw)
	}
	if c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/_query/user?with_profile_uid=true",
		`{"query":{"bool":{"filter":[{"match":{"username":"u1"}},{"terms":{"roles":["r1","superuser"]}}]}},"sort":"username","aggs":{"u":{"composite":{"sources":[{"en":{"terms":{"field":"enabled"}}}]}}}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("POST /_security/_query/user failed: %d %s", c, r)
	}
	if c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/_query/role",
		`{"query":{"match_all":{}},"sort":[{"name":{"order":"desc"}}],"aggs":{"r":{"composite":{"size":1,"sources":[{"rn":{"terms":{"field":"name"}}}]}}}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("POST /_security/_query/role failed: %d %s", c, r)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/api_key/"+k1ID+"/_clear_cache", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("clear api_key cache failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_security/api_key", fmt.Sprintf(`{"ids":[%q]}`, k1ID), adminHdr); c != http.StatusOK {
		t.Fatalf("invalidate api_key failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/api_key/"+k1ID, `{"metadata":{}}`, adminHdr); c != http.StatusBadRequest {
		t.Fatalf("expected 400 updating invalidated api_key, got %d", c)
	}

	// 4. OAuth2 tokens, Service accounts, Profiles (Round 56), Cross-cluster API keys, OIDC/SAML/Delegate-PKI/SSL
	code, _, tokRes, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"password","username":"u1","password":"U1NewPass!"}`)
	if code != http.StatusOK || tokRes["access_token"] == nil {
		t.Fatalf("oauth2 password token failed: %d %s", code, raw)
	}
	refTok := tokRes["refresh_token"].(string)
	code, _, tokRef, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":%q}`, refTok))
	if code != http.StatusOK || tokRef["access_token"] == nil {
		t.Fatalf("oauth2 refresh_token failed: %d %s", code, raw)
	}
	accTok2 := tokRef["access_token"].(string)
	if c, _, _, r := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"client_credentials","client_id":"u1","client_secret":"U1NewPass!"}`); c != http.StatusOK {
		t.Fatalf("oauth2 client_credentials failed: %d %s", c, r)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", fmt.Sprintf(`{"token":%q}`, accTok2), adminHdr); c != http.StatusOK {
		t.Fatalf("delete oauth2 token failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{"username":"u1"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("delete oauth2 tokens by username failed: %d", c)
	}

	// Service accounts
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/service/elastic/fleet-server", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("GET service account failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/tk1", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("create service token failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/service/elastic/fleet-server/credential/token", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("list service tokens failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/tk1/_clear_cache", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("clear service token cache failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/tk1", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("delete service token failed: %d", c)
	}

	// Security Profiles (Round 56)
	code, _, profRes, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{"grant":{"username":"u1"}}`, adminHdr)
	if code != http.StatusOK || profRes["uid"] == nil {
		t.Fatalf("activate profile failed: %d %s", code, raw)
	}
	uid := profRes["uid"].(string)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/profile/"+uid+"/_data",
		`{"labels":{"team":"search"},"data":{"theme":"dark"},"application":{"kibana":{"space":"default"}}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("update profile data failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/profile/"+uid+",missing_uid?data=theme", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("get profile failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/profile/"+uid+"/_has_privileges", `{"cluster":["monitor"]}`, adminHdr); c != http.StatusOK {
		t.Fatalf("profile _has_privileges failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/profile/_has_privileges",
		fmt.Sprintf(`{"uids":[%q,"missing_uid"],"privileges":{"cluster":["monitor"]}}`, uid), adminHdr); c != http.StatusOK {
		t.Fatalf("bulk profile _has_privileges failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/profile/_suggest",
		fmt.Sprintf(`{"hint":{"text":"u1","uids":[%q],"labels":{"team":"search"}},"size":5}`, uid), adminHdr); c != http.StatusOK {
		t.Fatalf("suggest profiles failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/profile/"+uid+"/_disable", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("disable profile failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/profile/"+uid+"/_enable", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("enable profile failed: %d", c)
	}

	// Security settings & Cross-cluster API keys
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/settings", `{"tokens":{"enabled":true}}`, adminHdr); c != http.StatusOK {
		t.Fatalf("put security settings failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/settings", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("get security settings failed: %d", c)
	}
	code, _, cckRes, raw := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key",
		`{"name":"cc-1","expiration":"1d","access":{"search":[{"names":["logs-*"]}],"replication":[{"names":["rep-*"]}]}}`, adminHdr)
	if code != http.StatusOK || cckRes["id"] == nil {
		t.Fatalf("create cross_cluster api_key failed: %d %s", code, raw)
	}
	cckID := cckRes["id"].(string)
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+cckID,
		`{"access":{"search":[{"names":["logs-2*"]}]},"metadata":{"env":"stage"},"expiration":"2d"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("update cross_cluster api_key failed: %d", c)
	}

	// OIDC, SAML, Delegate-PKI, Enroll, Realm, SSL Certificates
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/oidc/prepare", `{"realm":"oidc1"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("oidc prepare failed: %d", c)
	}
	code, _, oidcAuth, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/oidc/authenticate", `{"redirect_uri":"https://kibana/cb?code=abc","state":"s"}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("oidc authenticate failed: %d", code)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/oidc/logout", fmt.Sprintf(`{"token":%q}`, oidcAuth["access_token"]), adminHdr); c != http.StatusOK {
		t.Fatalf("oidc logout failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/saml/metadata/saml1", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("saml metadata GET failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/saml/metadata?realm_name=saml1", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("saml metadata POST failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/saml/prepare", `{"realm":"saml1"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("saml prepare failed: %d", c)
	}
	code, _, samlAuth, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/saml/authenticate", `{"content":"base64saml"}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("saml authenticate failed: %d", code)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/saml/logout", fmt.Sprintf(`{"token":%q}`, samlAuth["access_token"]), adminHdr); c != http.StatusOK {
		t.Fatalf("saml logout failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/saml/invalidate", `{"query_string":"SAMLRequest=abc"}`, adminHdr); c != http.StatusOK {
		t.Fatalf("saml invalidate failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/saml/complete_logout", `{}`, adminHdr); c != http.StatusOK {
		t.Fatalf("saml complete_logout failed: %d", c)
	}
	if c, _, pkiRes, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/delegate_pki", `{"subject_dn":"CN=alice,OU=eng"}`, adminHdr); c != http.StatusOK || pkiRes["username"] != "alice" {
		t.Fatalf("delegate_pki failed: %d %+v", c, pkiRes)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/enroll/kibana", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("enroll kibana failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/enroll/node", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("enroll node failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodPost, "/_security/realm/native/_clear_cache", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("realm clear_cache failed: %d", c)
	}
	if c, _, _, _ := doR68CovSecHTTP(t, h, http.MethodGet, "/_security/ssl/certificates", ``, adminHdr); c != http.StatusOK {
		t.Fatalf("ssl certificates failed: %d", c)
	}
	_ = s
}

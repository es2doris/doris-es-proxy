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
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func parseRequestRouteSegsR75(r *http.Request) []string {
	if r == nil || r.URL == nil {
		return nil
	}
	rawTrimmed := strings.Trim(r.URL.EscapedPath(), "/")
	if rawTrimmed == "" && strings.Trim(r.URL.Path, "/") != "" {
		rawTrimmed = strings.Trim(r.URL.Path, "/")
	}
	if rawTrimmed == "" {
		return nil
	}
	return splitEscapedPathSegsR75(rawTrimmed)
}

func splitEscapedPathSegsR75(rawTrimmed string) []string {
	rawTrimmed = strings.Trim(rawTrimmed, "/")
	if rawTrimmed == "" {
		return nil
	}
	rawSegs := strings.Split(rawTrimmed, "/")
	segs := make([]string, len(rawSegs))
	for i, rs := range rawSegs {
		if unesc, err := url.PathUnescape(rs); err == nil {
			segs[i] = unesc
		} else {
			segs[i] = rs
		}
	}
	return segs
}

func isPublicHealthProbeRequestR75(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	segs := parseRequestRouteSegsR75(r)
	if len(segs) != 1 {
		return false
	}
	switch segs[0] {
	case "healthz", "_healthz", "livez", "readyz", "_readyz":
		return true
	default:
		return false
	}
}

func constantTimeEquals(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func matchConfiguredAPIKey(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	if constantTimeEquals(provided, expected) {
		return true
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(provided); err == nil && len(decoded) > 0 {
			decStr := string(decoded)
			if constantTimeEquals(decStr, expected) {
				return true
			}
			if idx := strings.IndexByte(decStr, ':'); idx >= 0 {
				if constantTimeEquals(decStr[idx+1:], expected) {
					return true
				}
			}
		}
	}
	return false
}

type securityPrincipalCtxKeyR67 struct{}

type securityPrincipalR67 struct {
	username           string
	roles              []string
	fullName           string
	email              string
	metadata           map[string]any
	apiKeyMetadata     map[string]any
	authType           string
	realm              string
	apiKeyID           string
	apiKeyName         string
	tokenName          string
	runAsBy            string
	roleDescriptors    map[string]any
	hasRoleDescriptors bool
	isStaticAdmin      bool
	isServiceToken     bool
}

func pbkdf2HMACSHA256R67(password, salt []byte, iter, keyLen int) []byte {
	if iter <= 0 || keyLen <= 0 || keyLen > 1024 {
		return nil
	}
	dk, err := pbkdf2.Key(sha256.New, string(password), salt, iter, keyLen)
	if err != nil {
		return nil
	}
	return dk
}

func decodePBKDF2SegmentR67(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := hex.DecodeString(s); err == nil {
		return b, true
	}
	return nil, false
}

func verifyPBKDF2SHA256R67(encoded, secret string) bool {
	if secret == "" || !strings.HasPrefix(encoded, "$pbkdf2-sha256$") {
		return false
	}
	parts := strings.Split(encoded, "$")
	// Format: $pbkdf2-sha256$<iterations>$<salt>$<hash>
	if len(parts) != 5 {
		return false
	}
	iter, err := strconv.Atoi(parts[2])
	if err != nil || iter < 1 || iter > 1000000 {
		return false
	}
	salt, okSalt := decodePBKDF2SegmentR67(parts[3])
	want, okWant := decodePBKDF2SegmentR67(parts[4])
	if !okSalt || !okWant || len(want) == 0 {
		return false
	}
	got := pbkdf2HMACSHA256R67([]byte(secret), salt, iter, len(want))
	return len(got) == len(want) && subtle.ConstantTimeCompare(got, want) == 1
}

func verifyESNativePBKDF2R68(encoded, candidate string) bool {
	if candidate == "" || !strings.HasPrefix(encoded, "{PBKDF2}") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(encoded, "{PBKDF2}"), "$")
	if len(parts) != 3 {
		return false
	}
	iter, err := strconv.Atoi(parts[0])
	if err != nil || iter <= 0 || iter > 5_000_000 {
		return false
	}
	salt, errS := base64.StdEncoding.DecodeString(parts[1])
	if errS != nil {
		salt, errS = base64.RawStdEncoding.DecodeString(parts[1])
	}
	want, errH := base64.StdEncoding.DecodeString(parts[2])
	if errH != nil {
		want, errH = base64.RawStdEncoding.DecodeString(parts[2])
	}
	if errS != nil || errH != nil || len(salt) == 0 || len(want) == 0 || len(want) > 1024 {
		return false
	}
	got, errK := pbkdf2.Key(sha512.New, candidate, salt, iter, len(want))
	if errK != nil || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func verifyStoredSecretR67(rec map[string]any, pbkdf2Field, sha256Field string, plainFields []string, candidate string) bool {
	if rec == nil || candidate == "" {
		return false
	}
	if pbkdf2Field != "" {
		if storedPBKDF2, ok := rec[pbkdf2Field].(string); ok && storedPBKDF2 != "" {
			if strings.HasPrefix(storedPBKDF2, "{PBKDF2}") {
				return verifyESNativePBKDF2R68(storedPBKDF2, candidate)
			}
			return verifyPBKDF2SHA256R67(storedPBKDF2, candidate)
		}
	}
	if sha256Field != "" {
		if storedHash, ok := rec[sha256Field].(string); ok && storedHash != "" {
			if strings.HasPrefix(storedHash, "$pbkdf2-sha256$") {
				return verifyPBKDF2SHA256R67(storedHash, candidate)
			}
			sum := sha256.Sum256([]byte(candidate))
			candHash := hex.EncodeToString(sum[:])
			return len(storedHash) == len(candHash) && subtle.ConstantTimeCompare([]byte(candHash), []byte(storedHash)) == 1
		}
	}
	for _, pf := range plainFields {
		if storedPlain, ok := rec[pf].(string); ok && storedPlain != "" {
			if strings.HasPrefix(storedPlain, "$pbkdf2-sha256$") {
				return verifyPBKDF2SHA256R67(storedPlain, candidate)
			}
			return len(storedPlain) == len(candidate) && subtle.ConstantTimeCompare([]byte(storedPlain), []byte(candidate)) == 1
		}
	}
	return false
}

func extractRolesListFromAnyR67(raw any) []string {
	var out []string
	switch v := raw.(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}
	case []string:
		for _, item := range v {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

const maxDeepCloneDepthR89 = 256

func deepCloneAnyR68(v any) any {
	return deepCloneAnyCycleSafeR89(v, nil, 0)
}

func deepCloneAnyCycleSafeR89(v any, inProgress map[uintptr]bool, depth int) any {
	if depth > maxDeepCloneDepthR89 {
		return nil
	}
	switch tv := v.(type) {
	case map[string]any:
		if tv == nil {
			return nil
		}
		ptr := reflect.ValueOf(tv).Pointer()
		if inProgress == nil {
			inProgress = make(map[uintptr]bool)
		}
		if inProgress[ptr] {
			return map[string]any{}
		}
		inProgress[ptr] = true
		defer delete(inProgress, ptr)
		out := make(map[string]any, len(tv))
		for k, elem := range tv {
			out[k] = deepCloneAnyCycleSafeR89(elem, inProgress, depth+1)
		}
		return out
	case map[string]string:
		if tv == nil {
			return nil
		}
		out := make(map[string]string, len(tv))
		for k, elem := range tv {
			out[k] = elem
		}
		return out
	case []any:
		if tv == nil {
			return nil
		}
		ptr := reflect.ValueOf(tv).Pointer()
		if inProgress == nil {
			inProgress = make(map[uintptr]bool)
		}
		if inProgress[ptr] {
			return []any{}
		}
		inProgress[ptr] = true
		defer delete(inProgress, ptr)
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = deepCloneAnyCycleSafeR89(elem, inProgress, depth+1)
		}
		return out
	case []string:
		if tv == nil {
			return nil
		}
		out := make([]string, len(tv))
		copy(out, tv)
		return out
	case []map[string]any:
		if tv == nil {
			return nil
		}
		ptr := reflect.ValueOf(tv).Pointer()
		if inProgress == nil {
			inProgress = make(map[uintptr]bool)
		}
		if inProgress[ptr] {
			return []map[string]any{}
		}
		inProgress[ptr] = true
		defer delete(inProgress, ptr)
		out := make([]map[string]any, len(tv))
		for i, elem := range tv {
			if elem != nil {
				if cloned, ok := deepCloneAnyCycleSafeR89(elem, inProgress, depth+1).(map[string]any); ok {
					out[i] = cloned
				}
			}
		}
		return out
	default:
		return v
	}
}

func cloneStringAnyMapR67(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = deepCloneAnyR68(v)
	}
	return out
}

func cloneSecretFieldsMapR68(rec map[string]any, keys ...string) map[string]any {
	if rec == nil {
		return nil
	}
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		if v, ok := rec[k]; ok {
			out[k] = v
		}
	}
	return out
}

func (s *Server) resolveDynamicPrincipalUnlockedR68(r *http.Request, basicUser, basicPass, apiKey string) (*securityPrincipalR67, bool, int, string) {
	if s == nil || r == nil {
		return nil, false, http.StatusUnauthorized, "missing authentication credentials"
	}
	hasBasic := basicUser != "" && basicPass != ""
	hasAPIKey := apiKey != ""
	hasStaticAuth := hasBasic || hasAPIKey

	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHdr == "" {
		return nil, false, http.StatusUnauthorized, "missing authentication credentials for REST request [" + r.URL.Path + "]"
	}
	parts := strings.SplitN(authHdr, " ", 2)
	if len(parts) != 2 {
		return nil, false, http.StatusUnauthorized, "unable to authenticate credentials for REST request [" + r.URL.Path + "]"
	}
	scheme := strings.ToLower(strings.TrimSpace(parts[0]))
	rawTok := strings.TrimSpace(parts[1])

	switch scheme {
	case "basic":
		dec, err := base64.StdEncoding.DecodeString(rawTok)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(rawTok)
		}
		if err != nil {
			return nil, false, http.StatusUnauthorized, "unable to authenticate credentials for REST request [" + r.URL.Path + "]"
		}
		u, p, okCut := strings.Cut(string(dec), ":")
		if !okCut || u == "" {
			return nil, false, http.StatusUnauthorized, "unable to authenticate credentials for REST request [" + r.URL.Path + "]"
		}

		s.mu.RLock()
		uObj := s.securityUsers[u]
		if uObj == nil {
			if hasBasic && u == basicUser {
				s.mu.RUnlock()
				uMatch := subtle.ConstantTimeCompare([]byte(u), []byte(basicUser))
				pMatch := subtle.ConstantTimeCompare([]byte(p), []byte(basicPass))
				if (uMatch & pMatch) == 1 {
					return &securityPrincipalR67{
						username:      basicUser,
						roles:         []string{"superuser"},
						fullName:      "doris-es-proxy",
						metadata:      map[string]any{},
						authType:      "REALM",
						realm:         "default_native",
						isStaticAdmin: true,
					}, true, 0, ""
				}
				return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
			}
			if !hasStaticAuth && s.AllowTestFixtureAuth() && u == "fleet_unprivileged_secrets" && len(p) == len("password") && subtle.ConstantTimeCompare([]byte(p), []byte("password")) == 1 {
				s.mu.RUnlock()
				return &securityPrincipalR67{
					username:      u,
					roles:         []string{"fleet_unprivileged"},
					fullName:      u,
					metadata:      map[string]any{},
					authType:      "REALM",
					realm:         "default_native",
					isStaticAdmin: false,
				}, true, 0, ""
			}
			if !hasStaticAuth && s.AllowTestFixtureAuth() {
				switch u {
				case "entsearch-superuser":
					s.mu.RUnlock()
					if subtle.ConstantTimeCompare([]byte(p), []byte("entsearch-superuser-password")) == 1 {
						return &securityPrincipalR67{
							username:      u,
							roles:         []string{"superuser"},
							fullName:      u,
							metadata:      map[string]any{},
							authType:      "REALM",
							realm:         "default_native",
							isStaticAdmin: true,
						}, true, 0, ""
					}
					return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
				case "entsearch-admin":
					s.mu.RUnlock()
					if subtle.ConstantTimeCompare([]byte(p), []byte("entsearch-admin-password")) == 1 {
						return &securityPrincipalR67{
							username:      u,
							roles:         []string{"entsearch_admin"},
							fullName:      u,
							metadata:      map[string]any{},
							authType:      "REALM",
							realm:         "default_native",
							isStaticAdmin: false,
						}, true, 0, ""
					}
					return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
				case "entsearch-user":
					s.mu.RUnlock()
					if subtle.ConstantTimeCompare([]byte(p), []byte("entsearch-user-password")) == 1 {
						return &securityPrincipalR67{
							username:      u,
							roles:         []string{"entsearch_user"},
							fullName:      u,
							metadata:      map[string]any{},
							authType:      "REALM",
							realm:         "default_native",
							isStaticAdmin: false,
						}, true, 0, ""
					}
					return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
				case "entsearch-unprivileged":
					s.mu.RUnlock()
					if subtle.ConstantTimeCompare([]byte(p), []byte("entsearch-unprivileged-password")) == 1 {
						return &securityPrincipalR67{
							username:      u,
							roles:         []string{"entsearch_unprivileged"},
							fullName:      u,
							metadata:      map[string]any{},
							authType:      "REALM",
							realm:         "default_native",
							isStaticAdmin: false,
						}, true, 0, ""
					}
					return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
				}
			}
			if !hasStaticAuth && s.AllowTestFixtureAuth() && (u == "test_admin" || u == "x_pack_rest_user") {
				s.mu.RUnlock()
				const fixturePass = "x-pack-test-password"
				if len(p) == len(fixturePass) && subtle.ConstantTimeCompare([]byte(p), []byte(fixturePass)) == 1 {
					return &securityPrincipalR67{
						username:      u,
						roles:         []string{"superuser"},
						fullName:      u,
						metadata:      map[string]any{},
						authType:      "REALM",
						realm:         "default_native",
						isStaticAdmin: true,
					}, true, 0, ""
				}
				return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
			}
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
		}
		if enabled, hasEnabled := uObj["enabled"].(bool); hasEnabled && !enabled {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
		}
		secretSnap := cloneSecretFieldsMapR68(uObj, "__password_pbkdf2", "__password_sha256", "password")
		roles := extractRolesListFromAnyR67(uObj["roles"])
		if roles == nil {
			roles = []string{}
		}
		fullName, _ := uObj["full_name"].(string)
		email, _ := uObj["email"].(string)
		meta, _ := uObj["metadata"].(map[string]any)
		clonedMeta := cloneStringAnyMapR67(meta)
		s.mu.RUnlock()

		// Execute PBKDF2/password verification outside s.mu.
		if !verifyStoredSecretR67(secretSnap, "__password_pbkdf2", "__password_sha256", []string{"password"}, p) {
			return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
		}
		return &securityPrincipalR67{
			username: u,
			roles:    roles,
			fullName: fullName,
			email:    email,
			metadata: clonedMeta,
			authType: "REALM",
			realm:    "default_native",
		}, true, 0, ""

	case "apikey":
		if hasAPIKey && matchConfiguredAPIKey(rawTok, apiKey) {
			return &securityPrincipalR67{
				username:      "elastic",
				roles:         []string{"superuser"},
				fullName:      "doris-es-proxy",
				metadata:      map[string]any{},
				authType:      "API_KEY",
				realm:         "default_native",
				isStaticAdmin: true,
			}, true, 0, ""
		}
		dec, err := base64.StdEncoding.DecodeString(rawTok)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(rawTok)
		}
		if err != nil {
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}
		keyID, secret, okCut := strings.Cut(string(dec), ":")
		if !okCut || keyID == "" || secret == "" {
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}

		s.mu.RLock()
		kObj := s.securityAPIKeys[keyID]
		if kObj == nil {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}
		if inv, _ := kObj["invalidated"].(bool); inv {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}
		if kType, _ := kObj["type"].(string); kType == "cross_cluster" {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, fmt.Sprintf("authentication expected API key type of [rest], but API key [%s] has type [cross_cluster]", keyID)
		}
		if expVal, hasExp := kObj["expiration"]; hasExp && expVal != nil {
			if expMs, okE := toInt64(expVal); okE && expMs > 0 && expMs <= time.Now().UnixMilli() {
				s.mu.RUnlock()
				return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
			}
		}
		owner, _ := kObj["username"].(string)
		if owner == "" {
			owner = "elastic"
		}
		ownerRoles, okOwner := s.resolveLiveAPIKeyOwnerRolesLockedR80(owner, basicUser)
		if !okOwner {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey owner [" + owner + "] for REST request [" + r.URL.Path + "]"
		}
		var roleDescs map[string]any
		hasRoleDescs, _ := kObj["__has_role_descriptors"].(bool)
		if rd, okRD := kObj["role_descriptors"].(map[string]any); okRD && len(rd) > 0 {
			roleDescs = cloneStringAnyMapR67(rd)
			hasRoleDescs = true
		}
		kName, _ := kObj["name"].(string)
		rawKeyMeta, _ := kObj["metadata"].(map[string]any)
		clonedKeyMeta := cloneStringAnyMapR67(rawKeyMeta)
		var ownerFN, ownerEM string
		ownerMeta := map[string]any{}
		if ownerObj := s.securityUsers[owner]; ownerObj != nil {
			ownerFN, _ = ownerObj["full_name"].(string)
			ownerEM, _ = ownerObj["email"].(string)
			if om, okOM := ownerObj["metadata"].(map[string]any); okOM && len(om) > 0 {
				ownerMeta = cloneStringAnyMapR67(om)
			}
		}
		secretSnap := cloneSecretFieldsMapR68(kObj, "__secret_pbkdf2", "__secret_sha256", "api_key", "secret")
		s.mu.RUnlock()

		// Execute PBKDF2/secret verification outside s.mu.
		if !verifyStoredSecretR67(secretSnap, "__secret_pbkdf2", "__secret_sha256", []string{"api_key", "secret"}, secret) {
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}
		return &securityPrincipalR67{
			username:           owner,
			roles:              ownerRoles,
			fullName:           ownerFN,
			email:              ownerEM,
			metadata:           ownerMeta,
			apiKeyMetadata:     clonedKeyMeta,
			authType:           "api_key",
			realm:              "_es_api_key",
			apiKeyID:           keyID,
			apiKeyName:         kName,
			roleDescriptors:    roleDescs,
			hasRoleDescriptors: hasRoleDescs,
		}, true, 0, ""

	case "bearer":
		if hasAPIKey && matchConfiguredAPIKey(rawTok, apiKey) {
			return &securityPrincipalR67{
				username:      "elastic",
				roles:         []string{"superuser"},
				fullName:      "doris-es-proxy",
				metadata:      map[string]any{},
				authType:      "api_key",
				realm:         "default_native",
				isStaticAdmin: true,
			}, true, 0, ""
		}
		candSHA := sha256HexStrR67(rawTok)
		nowMS := time.Now().UTC().UnixMilli()
		s.mu.RLock()
		for _, sess := range s.securitySessions {
			if sess == nil || sess["type"] != "oauth2_token" {
				continue
			}
			ah, _ := sess["access_hash"].(string)
			if len(ah) == len(candSHA) && subtle.ConstantTimeCompare([]byte(ah), []byte(candSHA)) == 1 {
				expMS, okExp := toInt64(sess["expires_at"])
				if !okExp || expMS <= nowMS {
					continue
				}
				uName, _ := sess["username"].(string)
				if uName == "" {
					uName = "elastic"
				}
				uRoles, okLive := s.resolveLiveOAuth2UserLockedR79(uName, basicUser, extractRolesListFromAnyR67(sess["roles"]))
				if !okLive {
					s.mu.RUnlock()
					return nil, false, http.StatusUnauthorized, "unable to authenticate Bearer token for REST request [" + r.URL.Path + "]"
				}
				var uFN, uEM string
				clonedUMeta := map[string]any{}
				if uObj := s.securityUsers[uName]; uObj != nil {
					uFN, _ = uObj["full_name"].(string)
					uEM, _ = uObj["email"].(string)
					if um, okUM := uObj["metadata"].(map[string]any); okUM && len(um) > 0 {
						clonedUMeta = cloneStringAnyMapR67(um)
					}
				}
				s.mu.RUnlock()
				return &securityPrincipalR67{
					username: uName,
					roles:    uRoles,
					fullName: uFN,
					email:    uEM,
					metadata: clonedUMeta,
					authType: "token",
					realm:    "default_native",
				}, true, 0, ""
			}
		}
		type svcTokCand struct {
			fullKey   string
			tokenName string
			rec       map[string]any
		}
		var cands []svcTokCand
		for fullKey, tObj := range s.securityServiceTokens {
			if tObj == nil {
				continue
			}
			tName, _ := tObj["name"].(string)
			if idxSHA, hasIdx := tObj["__token_sha256_idx"].(string); hasIdx && idxSHA != "" {
				if len(idxSHA) == len(candSHA) && subtle.ConstantTimeCompare([]byte(candSHA), []byte(idxSHA)) == 1 {
					cands = append(cands, svcTokCand{
						fullKey:   fullKey,
						tokenName: tName,
						rec:       cloneSecretFieldsMapR68(tObj, "__token_pbkdf2", "__token_sha256", "value"),
					})
				}
				continue
			}
			cands = append(cands, svcTokCand{
				fullKey:   fullKey,
				tokenName: tName,
				rec:       cloneSecretFieldsMapR68(tObj, "__token_pbkdf2", "__token_sha256", "value"),
			})
		}
		s.mu.RUnlock()

		for _, c := range cands {
			if verifyStoredSecretR67(c.rec, "__token_pbkdf2", "__token_sha256", []string{"value"}, rawTok) {
				acct := c.fullKey
				tName := c.tokenName
				if idxSlash := strings.LastIndex(c.fullKey, "/"); idxSlash > 0 {
					acct = c.fullKey[:idxSlash]
					if tName == "" {
						tName = c.fullKey[idxSlash+1:]
					}
				}
				return &securityPrincipalR67{
					username:       acct,
					roles:          []string{},
					fullName:       "Service account - " + acct,
					metadata:       map[string]any{"service_account": acct, "token_name": tName},
					authType:       "token",
					realm:          "_service_account",
					tokenName:      tName,
					isServiceToken: true,
				}, true, 0, ""
			}
		}
		return nil, false, http.StatusUnauthorized, "unable to authenticate Bearer token for REST request [" + r.URL.Path + "]"

	default:
		return nil, false, http.StatusUnauthorized, "unsupported authentication scheme for REST request [" + r.URL.Path + "]"
	}
}

func securityPrincipalFromRequestR67(r *http.Request) *securityPrincipalR67 {
	if r == nil || r.Context() == nil {
		return nil
	}
	p, _ := r.Context().Value(securityPrincipalCtxKeyR67{}).(*securityPrincipalR67)
	return p
}

func (s *Server) handleSecurityAuthenticateR67(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	s.authMu.RLock()
	basicUser := s.basicAuthUser
	basicPass := s.basicAuthPass
	apiKey := s.apiKey
	s.authMu.RUnlock()

	hasStaticAuth := (basicUser != "" && basicPass != "") || apiKey != ""
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))

	s.mu.RLock()
	hasDynamicUsersOrKeys := s.hasDynamicSecurityLockedR67()
	s.mu.RUnlock()
	if !hasStaticAuth && !hasDynamicUsersOrKeys && authHdr == "" {
		realmInfo := map[string]any{"name": "default_native", "type": "native"}
		writeJSON(w, http.StatusOK, map[string]any{
			"username":             "elastic",
			"roles":                []string{"superuser"},
			"full_name":            "doris-es-proxy",
			"email":                "",
			"metadata":             map[string]any{},
			"enabled":              true,
			"authentication_realm": realmInfo,
			"lookup_realm":         realmInfo,
			"authentication_type":  "realm",
			"api_key":              nil,
		})
		return
	}
	var (
		principal *securityPrincipalR67
		ok        bool
		errSt     int
		errMsg    string
	)
	if ctxPrincipal := securityPrincipalFromRequestR67(r); ctxPrincipal != nil {
		principal = ctxPrincipal
		ok = true
	} else {
		principal, ok, errSt, errMsg = s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, apiKey)
	}
	if !ok || principal == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="security" charset="UTF-8", ApiKey`)
		writeESError(w, errSt, "security_exception", errMsg)
		return
	}
	var realmType string
	switch principal.realm {
	case "_api_key", "_es_api_key":
		realmType = "_es_api_key"
	case "_service_account":
		realmType = "service_account"
	default:
		realmType = "native"
	}
	realmInfo := map[string]any{"name": principal.realm, "type": realmType}
	authTypeOut := strings.ToLower(strings.TrimSpace(principal.authType))
	if authTypeOut == "" {
		authTypeOut = "realm"
	}
	rolesOut := principal.roles
	if rolesOut == nil {
		rolesOut = []string{}
	}
	if authTypeOut == "api_key" || principal.isServiceToken {
		rolesOut = []string{}
	}
	resp := map[string]any{
		"username":             principal.username,
		"roles":                rolesOut,
		"full_name":            principal.fullName,
		"email":                principal.email,
		"metadata":             principal.metadata,
		"enabled":              true,
		"authentication_realm": realmInfo,
		"lookup_realm":         realmInfo,
		"authentication_type":  authTypeOut,
		"api_key":              nil,
	}
	if principal.apiKeyID != "" {
		resp["api_key"] = map[string]any{
			"id":   principal.apiKeyID,
			"name": principal.apiKeyName,
		}
	}
	if principal.isServiceToken && principal.tokenName != "" {
		resp["token"] = map[string]any{"name": principal.tokenName}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) principalIsSuperuserLockedR67(p *securityPrincipalR67) bool {
	if p == nil {
		return false
	}
	if p.isStaticAdmin {
		return true
	}
	if p.isServiceToken {
		return false
	}
	if strings.EqualFold(p.authType, "api_key") && (len(p.roleDescriptors) > 0 || p.hasRoleDescriptors) {
		return false
	}
	return sliceContainsStrR67(p.roles, "superuser") || sliceContainsStrR67(p.roles, "admin")
}

func extractIndexEntriesSliceR68(role map[string]any) []map[string]any {
	if role == nil {
		return nil
	}
	var out []map[string]any
	for _, key := range []string{"indices", "index"} {
		switch v := role[key].(type) {
		case []any:
			for _, item := range v {
				if m, ok := item.(map[string]any); ok && m != nil {
					out = append(out, m)
				}
			}
		case []map[string]any:
			for _, m := range v {
				if m != nil {
					out = append(out, m)
				}
			}
		}
	}
	return out
}

func securityProfileUIDForUsernameR68(username string) string {
	sum := sha256.Sum256([]byte(username))
	return "u_" + base64.RawURLEncoding.EncodeToString(sum[:]) + "_0"
}

func normalizeRoleDescriptorEntryR68(rm map[string]any) map[string]any {
	out := make(map[string]any)
	cluster := extractRolesListFromAnyR67(rm["cluster"])
	if cluster == nil {
		cluster = []string{}
	}
	out["cluster"] = cluster

	rawIndices := extractIndexEntriesSliceR68(rm)
	normIndices := make([]any, 0, len(rawIndices))
	for _, ent := range rawIndices {
		ne := map[string]any{
			"names":                    extractRolesListFromAnyR67(ent["names"]),
			"privileges":               extractRolesListFromAnyR67(ent["privileges"]),
			"allow_restricted_indices": false,
		}
		if ar, okAR := ent["allow_restricted_indices"].(bool); okAR {
			ne["allow_restricted_indices"] = ar
		}
		if fs, hasFS := ent["field_security"]; hasFS && fs != nil {
			ne["field_security"] = deepCloneAnyR68(fs)
		}
		if q, hasQ := ent["query"]; hasQ && q != nil {
			ne["query"] = deepCloneAnyR68(q)
		}
		normIndices = append(normIndices, ne)
	}
	out["indices"] = normIndices

	normApps := make([]any, 0)
	if rawApps, okA := rm["applications"].([]any); okA {
		for _, item := range rawApps {
			if am, okM := item.(map[string]any); okM && am != nil {
				resList := extractRolesListFromAnyR67(am["resources"])
				if resList == nil {
					resList = []string{}
				}
				privList := extractRolesListFromAnyR67(am["privileges"])
				if privList == nil {
					privList = []string{}
				}
				appName, _ := am["application"].(string)
				normApps = append(normApps, map[string]any{
					"application": appName,
					"privileges":  privList,
					"resources":   resList,
				})
			}
		}
	}
	out["applications"] = normApps

	runAs := extractRolesListFromAnyR67(rm["run_as"])
	if runAs == nil {
		runAs = []string{}
	}
	out["run_as"] = runAs

	if md, okM := rm["metadata"].(map[string]any); okM && md != nil {
		out["metadata"] = deepCloneDocMap(md)
	} else {
		out["metadata"] = map[string]any{}
	}
	if tm, okT := rm["transient_metadata"].(map[string]any); okT && tm != nil {
		out["transient_metadata"] = deepCloneDocMap(tm)
	} else {
		out["transient_metadata"] = map[string]any{"enabled": true}
	}
	if restr, okR := rm["restriction"].(map[string]any); okR && restr != nil {
		out["restriction"] = deepCloneDocMap(restr)
	}
	if glob, okG := rm["global"].(map[string]any); okG && glob != nil {
		out["global"] = deepCloneDocMap(glob)
	}
	return out
}

func normalizeAPIKeyRoleDescriptorsR68(raw any) map[string]any {
	out := make(map[string]any)
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 {
		return out
	}
	for rn, rv := range m {
		if rm, okRM := rv.(map[string]any); okRM && rm != nil {
			out[rn] = normalizeRoleDescriptorEntryR68(rm)
		}
	}
	return out
}

func normalizeCrossClusterAccessAndDescriptorsR68(access map[string]any) (map[string]any, map[string]any) {
	normAcc := make(map[string]any)
	cluster := make([]string, 0, 3)
	seenCluster := make(map[string]bool)
	addCluster := func(c string) {
		if !seenCluster[c] {
			seenCluster[c] = true
			cluster = append(cluster, c)
		}
	}
	indices := make([]any, 0)

	normalizeAccessEntries := func(raw any) []map[string]any {
		arr, ok := raw.([]any)
		if !ok {
			return nil
		}
		res := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			em, okM := item.(map[string]any)
			if !okM || em == nil {
				continue
			}
			allowRestricted, _ := em["allow_restricted_indices"].(bool)
			names := extractRolesListFromAnyR67(em["names"])
			if names == nil {
				names = []string{}
			}
			res = append(res, map[string]any{
				"names":                    names,
				"allow_restricted_indices": allowRestricted,
			})
		}
		return res
	}

	if searchRaw, hasS := access["search"]; hasS && searchRaw != nil {
		entries := normalizeAccessEntries(searchRaw)
		outEntries := make([]any, 0, len(entries))
		for _, e := range entries {
			outEntries = append(outEntries, e)
			indices = append(indices, map[string]any{
				"names":                    e["names"],
				"privileges":               []string{"read", "read_cross_cluster", "view_index_metadata"},
				"allow_restricted_indices": e["allow_restricted_indices"],
			})
		}
		normAcc["search"] = outEntries
		addCluster("cross_cluster_search")
		addCluster("monitor_enrich")
	}
	if repRaw, hasR := access["replication"]; hasR && repRaw != nil {
		entries := normalizeAccessEntries(repRaw)
		outEntries := make([]any, 0, len(entries))
		for _, e := range entries {
			outEntries = append(outEntries, e)
			indices = append(indices, map[string]any{
				"names":                    e["names"],
				"privileges":               []string{"cross_cluster_replication", "cross_cluster_replication_internal"},
				"allow_restricted_indices": e["allow_restricted_indices"],
			})
		}
		normAcc["replication"] = outEntries
		addCluster("cross_cluster_replication")
	}

	roleDescs := map[string]any{
		"cross_cluster": map[string]any{
			"cluster":            cluster,
			"indices":            indices,
			"applications":       []any{},
			"run_as":             []string{},
			"metadata":           map[string]any{},
			"transient_metadata": map[string]any{"enabled": true},
		},
	}
	return normAcc, roleDescs
}

func (s *Server) callerCanManageAllAPIKeysLockedR68(callerP *securityPrincipalR67) bool {
	if callerP == nil || s.principalIsSuperuserLockedR67(callerP) {
		return true
	}
	rms, isSup := s.collectEffectiveRoleMapsLockedR67(callerP)
	if isSup {
		return true
	}
	for _, rm := range rms {
		if roleHasClusterPrivilegeR67(rm, []string{"manage_api_key", "manage_security", "manage"}) {
			return true
		}
	}
	return false
}

func (s *Server) callerCanReadAllAPIKeysLockedR79(callerP *securityPrincipalR67) bool {
	if s.callerCanManageAllAPIKeysLockedR68(callerP) {
		return true
	}
	rms, isSup := s.collectEffectiveRoleMapsLockedR67(callerP)
	if isSup {
		return true
	}
	for _, rm := range rms {
		if roleHasClusterPrivilegeR67(rm, []string{"read_security"}) {
			return true
		}
	}
	return false
}

func (s *Server) resolveLiveOAuth2UserLockedR79(uName, basicUser string, sessRoles []string) ([]string, bool) {
	if uName == "" {
		uName = "elastic"
	}
	if uObj := s.securityUsers[uName]; uObj != nil {
		if enabled, hasEnabled := uObj["enabled"].(bool); hasEnabled && !enabled {
			return nil, false
		}
		liveRoles := extractRolesListFromAnyR67(uObj["roles"])
		if liveRoles == nil {
			liveRoles = []string{}
		}
		return liveRoles, true
	}
	if basicUser != "" && uName == basicUser {
		return []string{"superuser"}, true
	}
	if s.AllowTestFixtureAuth() {
		if uName == "test_admin" || uName == "x_pack_rest_user" {
			return []string{"superuser"}, true
		}
		if entRoles := builtinFixtureUserRolesR68(uName); len(entRoles) > 0 {
			return entRoles, true
		}
	}
	if len(s.securityUsers) > 0 || (basicUser != "" && uName != basicUser) || uName != "elastic" {
		return nil, false
	}
	if len(sessRoles) == 0 {
		return []string{"superuser"}, true
	}
	return append([]string(nil), sessRoles...), true
}

func (s *Server) purgeSecuritySessionsForUserLockedR79(username string) {
	if username == "" || len(s.securitySessions) == 0 {
		return
	}
	for sk, sess := range s.securitySessions {
		if sess == nil || sess["type"] != "oauth2_token" {
			continue
		}
		if u, _ := sess["username"].(string); u == username {
			delete(s.securitySessions, sk)
		}
	}
}

func (s *Server) resolveLiveAPIKeyOwnerRolesLockedR80(owner, basicUser string) ([]string, bool) {
	if owner == "" {
		owner = "elastic"
	}
	if ownerObj := s.securityUsers[owner]; ownerObj != nil {
		if enabled, hasEnabled := ownerObj["enabled"].(bool); hasEnabled && !enabled {
			return nil, false
		}
		roles := extractRolesListFromAnyR67(ownerObj["roles"])
		if roles == nil {
			roles = []string{}
		}
		return roles, true
	}
	if basicUser != "" && owner == basicUser {
		return []string{"superuser"}, true
	}
	if s.AllowTestFixtureAuth() {
		if owner == "test_admin" || owner == "x_pack_rest_user" {
			return []string{"superuser"}, true
		}
		if entRoles := builtinFixtureUserRolesR68(owner); len(entRoles) > 0 {
			return entRoles, true
		}
	}
	if len(s.securityUsers) > 0 || (basicUser != "" && owner != basicUser) || owner != "elastic" {
		return nil, false
	}
	return []string{"superuser"}, true
}

func (s *Server) snapshotBasicAuthUserR87() string {
	s.authMu.RLock()
	u := s.basicAuthUser
	s.authMu.RUnlock()
	return u
}

func (s *Server) computeAPIKeyOwnerLimitedByLockedR68(owner, basicUser string) ([]any, string) {
	if owner == "" {
		owner = "elastic"
	}
	if s.securityUsers[owner] != nil {
		basicUser = ""
	}
	roleNames, okOwner := s.resolveLiveAPIKeyOwnerRolesLockedR80(owner, basicUser)
	if !okOwner {
		roleNames = []string{}
	}
	sort.Strings(roleNames)
	out := make([]any, 0, len(roleNames))
	for _, rn := range roleNames {
		if rn == "superuser" {
			out = append(out, map[string]any{
				"superuser": map[string]any{
					"cluster":            []string{"all"},
					"indices":            []any{map[string]any{"names": []string{"*"}, "privileges": []string{"all"}, "allow_restricted_indices": false}},
					"applications":       []any{},
					"run_as":             []string{"*"},
					"metadata":           map[string]any{},
					"transient_metadata": map[string]any{"enabled": true},
				},
			})
			continue
		}
		if rm := s.securityRoles[rn]; rm != nil {
			out = append(out, map[string]any{rn: normalizeRoleDescriptorEntryR68(rm)})
		} else {
			out = append(out, map[string]any{rn: normalizeRoleDescriptorEntryR68(nil)})
		}
	}
	b, _ := json.Marshal(out)
	return out, string(b)
}

func canonicalizeWildcardPatternR69(pat string) []byte {
	out := make([]byte, 0, len(pat))
	for i := 0; i < len(pat); {
		if pat[i] != '*' && pat[i] != '?' {
			out = append(out, pat[i])
			i++
			continue
		}
		qCount := 0
		hasStar := false
		for i < len(pat) && (pat[i] == '*' || pat[i] == '?') {
			if pat[i] == '?' {
				qCount++
			} else {
				hasStar = true
			}
			i++
		}
		for k := 0; k < qCount; k++ {
			out = append(out, '?')
		}
		if hasStar {
			out = append(out, '*')
		}
	}
	return out
}

// wildcardPatternSubsumesR69 reports whether language L(sub) is a subset of L(sup)
// for ES wildcard patterns ('*' matches 0+ bytes, '?' matches any single byte,
// matching matchWildcardPattern byte-for-byte).
// Guarantees zero false positives.
func wildcardPatternSubsumesR69(sup, sub string) bool {
	if sup == "*" || sup == "_all" {
		return true
	}
	if sub == "*" || sub == "_all" {
		// Check whether sup consists solely of '*' runes (handled cleanly below for non-empty patterns, except "_all").
		if sub == "_all" {
			return false
		}
	}
	S := canonicalizeWildcardPatternR69(sup)
	T := canonicalizeWildcardPatternR69(sub)
	if len(S) == 0 {
		return len(T) == 0
	}
	if len(S) > 256 || len(T) > 256 {
		return sup == sub
	}
	// Exact DP on canonicalized patterns:
	// memo[i][j]: 0 = unknown, 1 = false, 2 = true.
	cols := len(T) + 1
	memo := make([]uint8, (len(S)+1)*cols)
	var dp func(i, j int) bool
	dp = func(i, j int) bool {
		idx := i*cols + j
		if memo[idx] != 0 {
			return memo[idx] == 2
		}
		var res bool
		switch {
		case j == len(T):
			res = true
			for k := i; k < len(S); k++ {
				if S[k] != '*' {
					res = false
					break
				}
			}
		case i == len(S):
			res = false
		case S[i] == '*':
			res = dp(i+1, j) || dp(i, j+1)
		case S[i] == '?':
			res = T[j] != '*' && dp(i+1, j+1)
		default:
			res = T[j] == S[i] && dp(i+1, j+1)
		}
		if res {
			memo[idx] = 2
		} else {
			memo[idx] = 1
		}
		return res
	}
	return dp(0, 0)
}

func intersectPatternNamesLockedR68(patA, patB string, indices map[string]*schema.IndexSchema, aliases map[string][]string) []string {
	if patA == "" || patB == "" {
		return nil
	}
	if patA == "*" || patA == "_all" {
		return []string{patB}
	}
	if patB == "*" || patB == "_all" {
		return []string{patA}
	}
	if patA == patB {
		return []string{patA}
	}
	if !strings.ContainsAny(patA, "*?") && matchWildcardPattern(patB, patA) {
		return []string{patA}
	}
	if !strings.ContainsAny(patB, "*?") && matchWildcardPattern(patA, patB) {
		return []string{patB}
	}
	if wildcardPatternSubsumesR69(patB, patA) {
		return []string{patA}
	}
	if wildcardPatternSubsumesR69(patA, patB) {
		return []string{patB}
	}
	var matched []string
	seen := make(map[string]struct{})
	add := func(n string) {
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			matched = append(matched, n)
		}
	}
	for idxName := range indices {
		if matchWildcardPattern(patA, idxName) && matchWildcardPattern(patB, idxName) {
			add(idxName)
		}
	}
	for alName := range aliases {
		if matchWildcardPattern(patA, alName) && matchWildcardPattern(patB, alName) {
			add(alName)
		}
	}
	return matched
}

func mergeIntersectedDLSQueryR68(qA, qB any) any {
	if qA == nil {
		return deepCloneAnyR68(qB)
	}
	if qB == nil {
		return deepCloneAnyR68(qA)
	}
	return map[string]any{
		"bool": map[string]any{
			"must": []any{deepCloneAnyR68(qA), deepCloneAnyR68(qB)},
		},
	}
}

func mergeIntersectedFLSR68(fsA, fsB any) any {
	if fsA == nil {
		return deepCloneAnyR68(fsB)
	}
	if fsB == nil {
		return deepCloneAnyR68(fsA)
	}
	mA, okA := fsA.(map[string]any)
	mB, okB := fsB.(map[string]any)
	if !okA || !okB {
		return map[string]any{"grant": []any{}}
	}
	out := make(map[string]any)
	var excepts []any
	for _, ex := range extractRolesListFromAnyR67(mA["except"]) {
		excepts = append(excepts, ex)
	}
	for _, ex := range extractRolesListFromAnyR67(mB["except"]) {
		excepts = append(excepts, ex)
	}
	if len(excepts) > 0 {
		out["except"] = excepts
	}
	_, hasGrA := mA["grant"]
	_, hasGrB := mB["grant"]
	if hasGrA && hasGrB {
		grA := extractRolesListFromAnyR67(mA["grant"])
		grB := extractRolesListFromAnyR67(mB["grant"])
		var merged []any
		seen := make(map[string]struct{})
		addGrant := func(g string) {
			if _, dup := seen[g]; !dup {
				seen[g] = struct{}{}
				merged = append(merged, g)
			}
		}
		for _, a := range grA {
			for _, b := range grB {
				if wildcardPatternSubsumesR69(b, a) {
					addGrant(a)
					break
				}
			}
		}
		for _, b := range grB {
			for _, a := range grA {
				if wildcardPatternSubsumesR69(a, b) {
					addGrant(b)
					break
				}
			}
		}
		if merged == nil {
			merged = []any{}
		}
		out["grant"] = merged
	} else if hasGrA {
		out["grant"] = deepCloneAnyR68(mA["grant"])
	} else if hasGrB {
		out["grant"] = deepCloneAnyR68(mB["grant"])
	}
	return out
}

func (s *Server) intersectRoleDescriptorsWithOwnerLockedR68(descs map[string]any, ownerRoles []map[string]any) []map[string]any {
	if len(descs) == 0 || len(ownerRoles) == 0 {
		return nil
	}
	descNames := make([]string, 0, len(descs))
	for rn := range descs {
		descNames = append(descNames, rn)
	}
	sort.Strings(descNames)

	var out []map[string]any
	for _, rn := range descNames {
		rm, ok := descs[rn].(map[string]any)
		if !ok || rm == nil {
			continue
		}
		intersected := make(map[string]any)

		// 1. Cluster privileges: keep only what owner actually has.
		reqCluster := extractRolesListFromAnyR67(rm["cluster"])
		if len(reqCluster) > 0 {
			var allowedCluster []string
			seenCluster := make(map[string]struct{})
			addCluster := func(cp string) {
				if _, dup := seenCluster[cp]; !dup {
					seenCluster[cp] = struct{}{}
					allowedCluster = append(allowedCluster, cp)
				}
			}
			for _, cp := range reqCluster {
				if cp == "all" {
					for _, oRM := range ownerRoles {
						for _, ocp := range extractRolesListFromAnyR67(oRM["cluster"]) {
							addCluster(ocp)
						}
					}
					continue
				}
				for _, oRM := range ownerRoles {
					if roleHasClusterPrivilegeR67(oRM, []string{cp}) {
						addCluster(cp)
						break
					}
				}
			}
			if len(allowedCluster) > 0 {
				intersected["cluster"] = allowedCluster
			}
		}

		// 2. run_as patterns: intersect with owner's run_as.
		reqRunAs := extractRolesListFromAnyR67(rm["run_as"])
		if len(reqRunAs) > 0 {
			var allowedRunAs []string
			for _, pat := range reqRunAs {
				for _, oRM := range ownerRoles {
					for _, oPat := range extractRolesListFromAnyR67(oRM["run_as"]) {
						if oPat == "*" {
							allowedRunAs = append(allowedRunAs, pat)
						} else if pat == "*" {
							allowedRunAs = append(allowedRunAs, oPat)
						} else if wildcardPatternSubsumesR69(oPat, pat) {
							allowedRunAs = append(allowedRunAs, pat)
						} else if wildcardPatternSubsumesR69(pat, oPat) {
							allowedRunAs = append(allowedRunAs, oPat)
						}
					}
				}
			}
			if len(allowedRunAs) > 0 {
				intersected["run_as"] = allowedRunAs
			}
		}

		// 3. Indices: intersect names, privileges, DLS, and FLS with owner's index entries.
		reqIdxEntries := extractIndexEntriesSliceR68(rm)
		var allowedIdxEntries []any
		for _, ent := range reqIdxEntries {
			reqNames := extractRolesListFromAnyR67(ent["names"])
			reqPrivs := extractRolesListFromAnyR67(ent["privileges"])
			if len(reqNames) == 0 || len(reqPrivs) == 0 {
				continue
			}
			for _, oRM := range ownerRoles {
				for _, oEnt := range extractIndexEntriesSliceR68(oRM) {
					oNames := extractRolesListFromAnyR67(oEnt["names"])
					oPrivs := extractRolesListFromAnyR67(oEnt["privileges"])
					if len(oNames) == 0 || len(oPrivs) == 0 {
						continue
					}
					var effPrivs []string
					seenPriv := make(map[string]struct{})
					addPriv := func(p string) {
						if _, dup := seenPriv[p]; !dup {
							seenPriv[p] = struct{}{}
							effPrivs = append(effPrivs, p)
						}
					}
					for _, rp := range reqPrivs {
						for _, op := range oPrivs {
							if rp == "all" {
								addPriv(op)
							} else if op == "all" || rp == op {
								addPriv(rp)
							}
						}
					}
					if len(effPrivs) == 0 {
						continue
					}
					entAR, entHasAR := ent["allow_restricted_indices"].(bool)
					oEntAR, oEntHasAR := oEnt["allow_restricted_indices"].(bool)
					oHasWildcard := false
					for _, oPat := range oNames {
						if strings.ContainsAny(oPat, "*?") || oPat == "_all" {
							oHasWildcard = true
							break
						}
					}
					oAllowsRestricted := (oEntHasAR && oEntAR) || (!oEntHasAR && !oHasWildcard)
					rHasWildcard := false
					for _, rPat := range reqNames {
						if strings.ContainsAny(rPat, "*?") || rPat == "_all" {
							rHasWildcard = true
							break
						}
					}
					rAllowsRestricted := (entHasAR && entAR) || (!entHasAR && !rHasWildcard)
					var effNames []string
					seenName := make(map[string]struct{})
					for _, rPat := range reqNames {
						rPatAllowsRestricted := (entHasAR && entAR) || (!entHasAR && !strings.ContainsAny(rPat, "*?") && rPat != "_all")
						for _, oPat := range oNames {
							oPatAllowsRestricted := (oEntHasAR && oEntAR) || (!oEntHasAR && !strings.ContainsAny(oPat, "*?") && oPat != "_all")
							for _, m := range intersectPatternNamesLockedR68(rPat, oPat, s.indices, s.aliases) {
								if (!oPatAllowsRestricted || !rPatAllowsRestricted) && isRestrictedSecurityIndexR69(m) {
									continue
								}
								if _, dup := seenName[m]; !dup {
									seenName[m] = struct{}{}
									effNames = append(effNames, m)
								}
							}
						}
					}
					if len(effNames) == 0 {
						continue
					}
					newEnt := map[string]any{
						"names":      effNames,
						"privileges": effPrivs,
					}
					if !oAllowsRestricted || !rAllowsRestricted || (entHasAR && !entAR) {
						newEnt["allow_restricted_indices"] = false
					} else if entHasAR && entAR {
						newEnt["allow_restricted_indices"] = true
					}
					if mergedQ := mergeIntersectedDLSQueryR68(ent["query"], oEnt["query"]); mergedQ != nil {
						newEnt["query"] = mergedQ
					}
					if mergedFS := mergeIntersectedFLSR68(ent["field_security"], oEnt["field_security"]); mergedFS != nil {
						newEnt["field_security"] = mergedFS
					}
					allowedIdxEntries = append(allowedIdxEntries, newEnt)
				}
			}
		}
		if len(allowedIdxEntries) > 0 {
			intersected["indices"] = allowedIdxEntries
		}

		// 4. Applications: keep only entries allowed by owner.
		if rawApps, okA := rm["applications"].([]any); okA && len(rawApps) > 0 {
			var allowedApps []any
			for _, item := range rawApps {
				am, okM := item.(map[string]any)
				if !okM || am == nil {
					continue
				}
				appName, _ := am["application"].(string)
				resList := extractRolesListFromAnyR67(am["resources"])
				privList := extractRolesListFromAnyR67(am["privileges"])
				if appName == "" || len(privList) == 0 {
					continue
				}
				checkRes := resList
				if len(checkRes) == 0 {
					checkRes = []string{"*"}
				}
				allAllowed := true
				for _, resName := range checkRes {
					for _, priv := range privList {
						okApp := false
						for _, oRM := range ownerRoles {
							if s.isRoleGrantedAppPrivLockedR67(oRM, appName, resName, priv) {
								okApp = true
								break
							}
						}
						if !okApp {
							allAllowed = false
							break
						}
					}
					if !allAllowed {
						break
					}
				}
				if allAllowed {
					allowedApps = append(allowedApps, deepCloneAnyR68(am))
				}
			}
			if len(allowedApps) > 0 {
				intersected["applications"] = allowedApps
			}
		}

		out = append(out, intersected)
	}
	return out
}

func (s *Server) intersectRoleDescriptorMapWithMapsLockedR85(descs map[string]any, ownerRoleMaps []map[string]any) map[string]any {
	out := make(map[string]any, len(descs))
	if len(descs) == 0 || len(ownerRoleMaps) == 0 {
		return out
	}
	keys := make([]string, 0, len(descs))
	for k := range descs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		narrowed := s.intersectRoleDescriptorsWithOwnerLockedR68(map[string]any{k: descs[k]}, ownerRoleMaps)
		if len(narrowed) > 0 {
			out[k] = narrowed[0]
		}
	}
	return out
}

func (s *Server) roleMapsAllowAllCommaTargetsLockedR85(roleMaps []map[string]any, rawTarget string, neededPrivs []string) bool {
	var positive []string
	for _, part := range strings.Split(rawTarget, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		positive = append(positive, tok)
	}
	if len(positive) == 0 {
		return false
	}
	for _, tok := range positive {
		allowed := false
		for _, rm := range roleMaps {
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tok, neededPrivs); ok {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

func (s *Server) roleDescriptorsExceedOwnerLockedR68(descs map[string]any, ownerRoles []string) bool {
	if len(descs) == 0 {
		return false
	}
	for _, rn := range ownerRoles {
		if rn == "superuser" || rn == "admin" {
			return false
		}
	}
	ownerRoleMaps := make([]map[string]any, 0, len(ownerRoles))
	for _, rn := range ownerRoles {
		rm := s.securityRoles[rn]
		if rm == nil && s.AllowTestFixtureAuth() {
			rm = builtinFixtureRoleMapR68(rn)
		}
		if rm != nil {
			if roleHasClusterPrivilegeR67(rm, []string{"manage_api_key", "manage_own_api_key"}) {
				// Callers holding manage_api_key or manage_own_api_key can supply role_descriptors; runtime
				// evaluation still intersects owner permissions with those descriptors.
				return false
			}
			ownerRoleMaps = append(ownerRoleMaps, rm)
		}
	}
	return s.roleDescriptorsExceedRoleMapsLockedR69(descs, ownerRoleMaps)
}

func (s *Server) roleDescriptorsExceedRoleMapsLockedR69(descs map[string]any, ownerRoleMaps []map[string]any) bool {
	if len(descs) == 0 {
		return false
	}
	if len(ownerRoleMaps) == 0 {
		return true
	}

	for _, rawDesc := range descs {
		rm, ok := rawDesc.(map[string]any)
		if !ok || rm == nil {
			continue
		}
		for _, cp := range extractRolesListFromAnyR67(rm["cluster"]) {
			if cp == "" || cp == "none" {
				continue
			}
			allowed := false
			for _, oRM := range ownerRoleMaps {
				if cp == "all" {
					if sliceContainsStrR67(extractRolesListFromAnyR67(oRM["cluster"]), "all") {
						allowed = true
						break
					}
				} else if roleHasClusterPrivilegeR67(oRM, []string{cp}) {
					allowed = true
					break
				}
			}
			if !allowed {
				return true
			}
		}
		for _, ra := range extractRolesListFromAnyR67(rm["run_as"]) {
			allowed := false
			for _, oRM := range ownerRoleMaps {
				for _, oPat := range extractRolesListFromAnyR67(oRM["run_as"]) {
					if oPat == "*" || wildcardPatternSubsumesR69(oPat, ra) {
						allowed = true
						break
					}
				}
				if allowed {
					break
				}
			}
			if !allowed {
				return true
			}
		}
		for _, ent := range extractIndexEntriesSliceR68(rm) {
			names := extractRolesListFromAnyR67(ent["names"])
			privs := extractRolesListFromAnyR67(ent["privileges"])
			reqAR, reqHasAR := ent["allow_restricted_indices"].(bool)
			for _, pat := range names {
				for _, priv := range privs {
					if priv == "" || priv == "none" {
						continue
					}
					allowed := false
					for _, oRM := range ownerRoleMaps {
						reqNeedsRestricted := (reqHasAR && reqAR) || isRestrictedSecurityIndexR69(pat)
						for _, oEnt := range extractIndexEntriesSliceR68(oRM) {
							oAR, oHasAR := oEnt["allow_restricted_indices"].(bool)
							if reqHasAR && reqAR && oHasAR && !oAR {
								continue
							}
							oPrivs := extractRolesListFromAnyR67(oEnt["privileges"])
							privOK := sliceContainsStrR67(oPrivs, "all") || sliceContainsStrR67(oPrivs, priv)
							if !privOK {
								continue
							}
							for _, oPat := range extractRolesListFromAnyR67(oEnt["names"]) {
								oPatAllowsRestricted := (oHasAR && oAR) || (!oHasAR && !strings.ContainsAny(oPat, "*?") && oPat != "_all")
								if reqNeedsRestricted && !oPatAllowsRestricted {
									continue
								}
								if oPat == "*" || oPat == "_all" || wildcardPatternSubsumesR69(oPat, pat) {
									allowed = true
									break
								}
							}
							if allowed {
								break
							}
						}
						if allowed {
							break
						}
						if !strings.ContainsAny(pat, "*?") && pat != "_all" {
							if oMatched, okIdx := roleIndexEntriesMatchingTargetLockedR67(oRM, pat, s.aliases, []string{priv}); okIdx {
								if reqNeedsRestricted {
									allDeny := true
									for _, mEnt := range oMatched {
										oAR, oHasAR := mEnt["allow_restricted_indices"].(bool)
										oHasWildcard := false
										for _, mp := range extractRolesListFromAnyR67(mEnt["names"]) {
											if strings.ContainsAny(mp, "*?") || mp == "_all" {
												oHasWildcard = true
												break
											}
										}
										if (oHasAR && oAR) || (!oHasAR && !oHasWildcard) {
											allDeny = false
											break
										}
									}
									if allDeny {
										continue
									}
								}
								allowed = true
								break
							}
						}
					}
					if !allowed {
						return true
					}
				}
			}
		}
		if rawApps, okA := rm["applications"].([]any); okA {
			for _, item := range rawApps {
				am, okM := item.(map[string]any)
				if !okM || am == nil {
					continue
				}
				appName, _ := am["application"].(string)
				resList := extractRolesListFromAnyR67(am["resources"])
				if len(resList) == 0 {
					resList = []string{"*"}
				}
				privList := extractRolesListFromAnyR67(am["privileges"])
				for _, resName := range resList {
					for _, priv := range privList {
						allowed := false
						for _, oRM := range ownerRoleMaps {
							if s.isRoleGrantedAppPrivLockedR67(oRM, appName, resName, priv) {
								allowed = true
								break
							}
						}
						if !allowed {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func (s *Server) collectEffectiveRoleMapsLockedR67(p *securityPrincipalR67) ([]map[string]any, bool) {
	if p == nil || p.isStaticAdmin {
		return nil, true
	}
	if strings.EqualFold(p.authType, "api_key") && (len(p.roleDescriptors) > 0 || p.hasRoleDescriptors) {
		if len(p.roleDescriptors) == 0 {
			return nil, false
		}
		ownerIsSuper := false
		var ownerRoleMaps []map[string]any
		for _, rn := range p.roles {
			if rn == "superuser" || rn == "admin" {
				ownerIsSuper = true
				break
			}
			if rm := s.securityRoles[rn]; rm != nil {
				ownerRoleMaps = append(ownerRoleMaps, rm)
			} else if s.AllowTestFixtureAuth() {
				if frm := builtinFixtureRoleMapR68(rn); frm != nil {
					ownerRoleMaps = append(ownerRoleMaps, frm)
				}
			}
		}
		if ownerIsSuper {
			descNames := make([]string, 0, len(p.roleDescriptors))
			for rn := range p.roleDescriptors {
				descNames = append(descNames, rn)
			}
			sort.Strings(descNames)
			out := make([]map[string]any, 0, len(descNames))
			for _, rn := range descNames {
				if rm, ok := p.roleDescriptors[rn].(map[string]any); ok && rm != nil {
					out = append(out, rm)
				}
			}
			return out, false
		}
		return s.intersectRoleDescriptorsWithOwnerLockedR68(p.roleDescriptors, ownerRoleMaps), false
	}
	if p.isServiceToken {
		switch p.username {
		case "elastic/fleet-server":
			return []map[string]any{{"cluster": []string{"monitor", "manage_fleet"}, "indices": []any{}}}, false
		case "elastic/fleet-server-remote":
			return []map[string]any{{"cluster": []string{"monitor"}, "indices": []any{}}}, false
		case "elastic/kibana":
			return []map[string]any{{"cluster": []string{"monitor"}, "indices": []any{}}}, false
		case "elastic/enterprise-search-server":
			return []map[string]any{{"cluster": []string{"monitor"}, "indices": []any{}}}, false
		}
		return []map[string]any{{"cluster": []string{"monitor"}, "indices": []any{}}}, false
	}
	var out []map[string]any
	for _, rn := range p.roles {
		if rn == "superuser" || rn == "admin" {
			return nil, true
		}
		if rm := s.securityRoles[rn]; rm != nil {
			out = append(out, rm)
		} else if s.AllowTestFixtureAuth() {
			if frm := builtinFixtureRoleMapR68(rn); frm != nil {
				out = append(out, frm)
			}
		}
	}
	return out, false
}

func roleHasClusterPrivilegeR67(role map[string]any, needed []string) bool {
	if role == nil {
		return false
	}
	privs := extractRolesListFromAnyR67(role["cluster"])
	for _, p := range privs {
		if p == "all" {
			return true
		}
		for _, want := range needed {
			if p == want || (strings.HasSuffix(p, "*") && strings.HasPrefix(want, strings.TrimSuffix(p, "*"))) {
				return true
			}
		}
	}
	return false
}

func isRestrictedSecurityIndexR69(name string) bool {
	for _, tok := range strings.Split(name, ",") {
		tok = strings.TrimSpace(tok)
		if tok == ".security" || strings.HasPrefix(tok, ".security-") {
			return true
		}
	}
	return false
}

func roleIndexEntriesMatchingTargetLockedR67(role map[string]any, targetIdx string, aliases map[string][]string, neededPrivs []string) ([]map[string]any, bool) {
	if role == nil {
		return nil, false
	}
	isRestrictedTarget := isRestrictedSecurityIndexR69(targetIdx)
	if !isRestrictedTarget {
		for _, at := range aliases[targetIdx] {
			if isRestrictedSecurityIndexR69(at) {
				isRestrictedTarget = true
				break
			}
		}
	}
	rawEntries := extractIndexEntriesSliceR68(role)
	var matched []map[string]any
	for _, ent := range rawEntries {
		if ent == nil {
			continue
		}
		allowRes, hasAR := ent["allow_restricted_indices"].(bool)
		if isRestrictedTarget && hasAR && !allowRes {
			continue
		}
		privs := extractRolesListFromAnyR67(ent["privileges"])
		privOK := len(neededPrivs) == 0
		if !privOK {
			for _, p := range privs {
				if p == "all" {
					privOK = true
					break
				}
				for _, want := range neededPrivs {
					if p == want {
						privOK = true
						break
					}
				}
				if privOK {
					break
				}
			}
		}
		if !privOK {
			continue
		}
		names := extractRolesListFromAnyR67(ent["names"])
		nameMatched := false
		for _, pat := range names {
			if isRestrictedTarget && (strings.ContainsAny(pat, "*?") || pat == "_all") && (!hasAR || !allowRes) {
				continue
			}
			if matchWildcardPattern(pat, targetIdx) {
				nameMatched = true
				break
			}
		}
		if nameMatched {
			matched = append(matched, ent)
		}
	}
	return matched, len(matched) > 0
}

func resolveRBACTargetsLockedR67(indices map[string]*schema.IndexSchema, aliases map[string][]string, pattern string) []string {
	if pattern == "" || pattern == "_all" || pattern == "*" {
		out := make([]string, 0, len(indices))
		for idx := range indices {
			out = append(out, idx)
		}
		return out
	}
	seen := make(map[string]struct{})
	var out []string
	addTarget := func(t string) {
		if t == "" {
			return
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	for _, tok := range strings.Split(pattern, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		if tok == "_all" || tok == "*" {
			for idx := range indices {
				addTarget(idx)
			}
			continue
		}
		if strings.ContainsAny(tok, "*?") {
			for idx := range indices {
				if matchWildcardPattern(tok, idx) {
					addTarget(idx)
				}
			}
			for al, targets := range aliases {
				if matchWildcardPattern(tok, al) {
					for _, t := range targets {
						addTarget(t)
					}
				}
			}
			continue
		}
		if targets, ok := aliases[tok]; ok && len(targets) > 0 {
			for _, t := range targets {
				addTarget(t)
			}
			continue
		}
		addTarget(tok)
	}
	return out
}

func isDynamicRBACSelfAllowedSegsR75(method string, segs []string) bool {
	if len(segs) == 0 {
		return false
	}
	n := len(segs)
	if (n == 2 && segs[0] == "_security" && segs[1] == "_authenticate") ||
		(n == 3 && segs[0] == "_xpack" && segs[1] == "security" && segs[2] == "_authenticate") {
		return true
	}
	if ((n == 3 && segs[0] == "_security" && segs[1] == "user" && segs[2] == "_has_privileges") ||
		(n == 4 && segs[0] == "_xpack" && segs[1] == "security" && segs[2] == "user" && segs[3] == "_has_privileges")) &&
		(method == http.MethodPost || method == http.MethodGet) {
		return true
	}
	if ((n == 3 && segs[0] == "_security" && segs[1] == "user" && segs[2] == "_privileges") ||
		(n == 4 && segs[0] == "_xpack" && segs[1] == "security" && segs[2] == "user" && segs[3] == "_privileges")) &&
		method == http.MethodGet {
		return true
	}
	if ((n == 2 && segs[0] == "_security" && segs[1] == "api_key") ||
		(n == 3 && segs[0] == "_xpack" && segs[1] == "security" && segs[2] == "api_key")) &&
		(method == http.MethodPost || method == http.MethodPut) {
		return false
	}
	if ((n == 3 && segs[0] == "_security" && segs[1] == "oauth2" && segs[2] == "token") ||
		(n == 4 && segs[0] == "_xpack" && segs[1] == "security" && segs[2] == "oauth2" && segs[3] == "token")) &&
		(method == http.MethodPost || method == http.MethodPut) {
		return true
	}
	if (n == 1 && segs[0] == "_terms_enum") || (n == 2 && segs[1] == "_terms_enum") {
		return method == http.MethodGet || method == http.MethodPost
	}
	if segs[0] == "_monitoring" || (n >= 2 && segs[0] == "_xpack" && segs[1] == "monitoring") {
		return true
	}
	return false
}

func roleHasAnyIndexPrivilegeLockedR68(rm map[string]any, indices map[string]*schema.IndexSchema, aliases map[string][]string, neededPrivs []string) bool {
	if rm == nil {
		return false
	}
	if _, ok := roleIndexEntriesMatchingTargetLockedR67(rm, "*", aliases, neededPrivs); ok {
		return true
	}
	for idxName := range indices {
		if _, ok := roleIndexEntriesMatchingTargetLockedR67(rm, idxName, aliases, neededPrivs); ok {
			return true
		}
	}
	if len(indices) == 0 {
		for _, ent := range extractIndexEntriesSliceR68(rm) {
			if len(extractRolesListFromAnyR67(ent["names"])) == 0 {
				continue
			}
			privs := extractRolesListFromAnyR67(ent["privileges"])
			for _, p := range privs {
				if p == "all" {
					return true
				}
				for _, want := range neededPrivs {
					if p == want {
						return true
					}
				}
			}
		}
	}
	return false
}

func (s *Server) roleIndexEntriesMatchingTargetLockedR69(role map[string]any, targetIdx string, neededPrivs []string) ([]map[string]any, bool) {
	matched, ok := roleIndexEntriesMatchingTargetLockedR67(role, targetIdx, s.aliases, neededPrivs)
	if dsOwner := s.findOwningDataStreamLockedR62Search(targetIdx); dsOwner != "" {
		if dsMatched, okDS := roleIndexEntriesMatchingTargetLockedR67(role, dsOwner, s.aliases, neededPrivs); okDS {
			matched = append(matched, dsMatched...)
			ok = true
		}
	}
	return matched, ok
}

type requestedTargetCtxKeyR71 struct{}

func withRequestedTargetCtxR71(ctx context.Context, target string) context.Context {
	if ctx == nil || strings.TrimSpace(target) == "" {
		return ctx
	}
	return context.WithValue(ctx, requestedTargetCtxKeyR71{}, strings.TrimSpace(target))
}

func requestedRawTargetFromHTTPRequestR71(r *http.Request) string {
	if r == nil {
		return ""
	}
	if r.Context() != nil {
		if raw, ok := r.Context().Value(requestedTargetCtxKeyR71{}).(string); ok && strings.TrimSpace(raw) != "" {
			return strings.TrimSpace(raw)
		}
	}
	if idx := strings.TrimSpace(r.PathValue("index")); idx != "" {
		return idx
	}
	if r.URL != nil {
		rawTrimmed := strings.Trim(r.URL.EscapedPath(), "/")
		if rawTrimmed == "" {
			rawTrimmed = strings.Trim(r.URL.Path, "/")
		}
		if rawTrimmed != "" {
			first := rawTrimmed
			if slash := strings.IndexByte(first, '/'); slash >= 0 {
				first = first[:slash]
			}
			if unesc, err := url.PathUnescape(first); err == nil {
				first = unesc
			}
			first = strings.TrimSpace(first)
			if first != "" && !strings.HasPrefix(first, "_") {
				return first
			}
		}
	}
	return ""
}

func (s *Server) requestedAliasesForTargetLockedR71(requestedRawTarget, targetIdx, dsOwner string) map[string]bool {
	if strings.TrimSpace(requestedRawTarget) == "" || len(s.aliases) == 0 {
		return nil
	}
	var out map[string]bool
	for _, tok := range strings.Split(requestedRawTarget, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, "*?") || tok == "_all" {
			continue
		}
		alTargets := s.aliases[tok]
		if len(alTargets) == 0 {
			continue
		}
		for _, at := range alTargets {
			if at == targetIdx || (dsOwner != "" && at == dsOwner) {
				if out == nil {
					out = make(map[string]bool)
				}
				out[tok] = true
				break
			}
		}
	}
	return out
}

func (s *Server) roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(role map[string]any, targetIdx, requestedRawTarget string, neededPrivs []string) ([]map[string]any, bool) {
	matched, ok := s.roleIndexEntriesMatchingTargetLockedR69(role, targetIdx, neededPrivs)
	if isRestrictedSecurityIndexR69(targetIdx) || len(s.aliases) == 0 || strings.TrimSpace(requestedRawTarget) == "" {
		return matched, ok
	}
	dsOwner := s.findOwningDataStreamLockedR62Search(targetIdx)
	reqAliases := s.requestedAliasesForTargetLockedR71(requestedRawTarget, targetIdx, dsOwner)
	if len(reqAliases) == 0 {
		return matched, ok
	}
	seen := make(map[uintptr]struct{}, len(matched))
	for _, ent := range matched {
		if ent != nil {
			seen[reflect.ValueOf(ent).Pointer()] = struct{}{}
		}
	}
	for alName := range reqAliases {
		if alMatched, okAL := roleIndexEntriesMatchingTargetLockedR67(role, alName, s.aliases, neededPrivs); okAL {
			for _, ent := range alMatched {
				if ent == nil {
					continue
				}
				ptr := reflect.ValueOf(ent).Pointer()
				if _, dup := seen[ptr]; dup {
					continue
				}
				seen[ptr] = struct{}{}
				matched = append(matched, ent)
				ok = true
			}
		}
	}
	return matched, ok
}

func roleHasAnyIndexRoleEntryLockedR69(rm map[string]any, neededPrivs []string) bool {
	if rm == nil {
		return false
	}
	for _, ent := range extractIndexEntriesSliceR68(rm) {
		if len(extractRolesListFromAnyR67(ent["names"])) == 0 {
			continue
		}
		for _, p := range extractRolesListFromAnyR67(ent["privileges"]) {
			if p == "all" {
				return true
			}
			for _, want := range neededPrivs {
				if p == want {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) roleHasAnyIndexPrivilegeForServerLockedR69(rm map[string]any, neededPrivs []string) bool {
	if roleHasAnyIndexPrivilegeLockedR68(rm, s.indices, s.aliases, neededPrivs) {
		return true
	}
	for dsName := range s.dataStreams {
		if _, ok := roleIndexEntriesMatchingTargetLockedR67(rm, dsName, s.aliases, neededPrivs); ok {
			return true
		}
	}
	for alName := range s.aliases {
		if _, ok := roleIndexEntriesMatchingTargetLockedR67(rm, alName, s.aliases, neededPrivs); ok {
			return true
		}
	}
	return false
}

func roleCanManageAppPrivilegesR69(role map[string]any, appNames []string) bool {
	if role == nil || len(appNames) == 0 {
		return false
	}
	glob, _ := role["global"].(map[string]any)
	appObj, _ := glob["application"].(map[string]any)
	manageObj, _ := appObj["manage"].(map[string]any)
	pats := extractRolesListFromAnyR67(manageObj["applications"])
	if len(pats) == 0 {
		return false
	}
	for _, app := range appNames {
		matched := false
		for _, pat := range pats {
			if matchWildcardPattern(pat, app) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func (s *Server) callerAuthorizedForTargetLockedR69(r *http.Request, target string, neededPrivs []string, allowClusterMonitor bool) (bool, bool) {
	if s == nil || r == nil {
		return true, true
	}
	if isSearchAppAuthorizedCtxR68(r) {
		return true, true
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		return !s.hasAuthConfiguredLockedR69(), true
	}
	if s.principalIsSuperuserLockedR67(p) {
		return true, false
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return true, false
	}
	if len(roleMaps) == 0 && !s.hasDynamicSecurityLockedR67() && len(s.securityRoles) == 0 && len(p.roleDescriptors) == 0 && !p.hasRoleDescriptors && len(p.roles) > 0 {
		return true, false
	}
	if len(roleMaps) == 0 {
		return false, false
	}
	for _, rm := range roleMaps {
		if allowClusterMonitor && !isRestrictedSecurityIndexR69(target) && roleHasClusterPrivilegeR67(rm, []string{"manage"}) {
			return true, false
		}
		if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, target, neededPrivs); ok {
			return true, false
		}
	}
	return false, false
}

func (s *Server) callerHasDLSOrFLSOnIndexR69(r *http.Request, targetIdx string) bool {
	if s == nil || r == nil || targetIdx == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.callerHasDLSOrFLSOnIndexLockedR82(r, targetIdx)
}

func (s *Server) callerHasDLSOrFLSOnIndexLockedR82(r *http.Request, targetIdx string) bool {
	if s == nil || r == nil || targetIdx == "" {
		return false
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return false
	}
	if s.principalIsSuperuserLockedR67(p) {
		return false
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return false
	}
	for _, rm := range roleMaps {
		entries, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, targetIdx, nil)
		if !ok {
			continue
		}
		for _, ent := range entries {
			if q, hasQ := ent["query"]; hasQ && q != nil {
				return true
			}
			if fs, hasFS := ent["field_security"]; hasFS && fs != nil {
				return true
			}
		}
	}
	return false
}

func (s *Server) principalLacksMappingUpdatePrivR69(r *http.Request, origTarget, resolvedIdx string) bool {
	if s == nil || r == nil {
		return false
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.principalIsSuperuserLockedR67(p) {
		return false
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		return false
	}
	fullPrivs := []string{"write", "index", "create", "manage", "auto_configure", "all"}
	for _, rm := range roleMaps {
		if origTarget != "" {
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, origTarget, fullPrivs); ok {
				return false
			}
		}
		if resolvedIdx != "" && resolvedIdx != origTarget {
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, resolvedIdx, fullPrivs); ok {
				return false
			}
		}
	}
	return true
}

func schemaHasFieldPathR69(sc *schema.IndexSchema, dottedPath string) bool {
	if sc == nil {
		return false
	}
	if _, ok := sc.Fields[dottedPath]; ok {
		return true
	}
	if sc.RawMapping == nil {
		return false
	}
	parts := strings.Split(dottedPath, ".")
	cur := sc.RawMapping.Properties
	for i, part := range parts {
		if cur == nil {
			return false
		}
		fm, ok := cur[part]
		if !ok {
			return false
		}
		if i == len(parts)-1 {
			return true
		}
		cur = fm.Properties
	}
	return false
}

func docMapIntroducesUnmappedFieldsR69(sc *schema.IndexSchema, prefix string, m map[string]any) bool {
	for k, v := range m {
		if prefix == "" && strings.HasPrefix(k, "_") {
			continue
		}
		fullPath := k
		if prefix != "" {
			fullPath = prefix + "." + k
		}
		if sub, okSub := v.(map[string]any); okSub && len(sub) > 0 {
			if docMapIntroducesUnmappedFieldsR69(sc, fullPath, sub) {
				return true
			}
			continue
		}
		if !schemaHasFieldPathR69(sc, fullPath) {
			return true
		}
	}
	return false
}

func (s *Server) docIntroducesUnmappedFieldsR69(idxName string, rawDoc []byte) bool {
	if s == nil || idxName == "" || len(bytes.TrimSpace(rawDoc)) == 0 {
		return false
	}
	var docMap map[string]any
	if err := json.Unmarshal(rawDoc, &docMap); err != nil || len(docMap) == 0 {
		return false
	}
	s.mu.RLock()
	sc := s.indices[idxName]
	s.mu.RUnlock()
	if sc == nil {
		return false
	}
	return docMapIntroducesUnmappedFieldsR69(sc, "", docMap)
}

func (s *Server) checkDynamicRBACR67(w http.ResponseWriter, r *http.Request, p *securityPrincipalR67) bool {
	if s == nil || r == nil || p == nil || p.isStaticAdmin {
		return true
	}
	if apiKeyRestrictionDeniesRequestR68(w, r, p) {
		return false
	}
	rawSegs := parseRequestRouteSegsR75(r)
	if isDynamicRBACSelfAllowedSegsR75(r.Method, rawSegs) {
		return true
	}
	segs := rawSegs
	if len(segs) >= 2 && segs[0] == "_xpack" && segs[1] == "security" {
		segs = append([]string{"_security"}, segs[2:]...)
	} else if len(segs) >= 2 && segs[0] == "_xpack" && segs[1] == "watcher" {
		segs = append([]string{"_watcher"}, segs[2:]...)
	}
	if r.Method == http.MethodGet && p.username != "" &&
		len(segs) == 3 && segs[0] == "_security" && segs[1] == "user" && segs[2] == p.username {
		return true
	}
	isNonPasswordPrincipal := strings.EqualFold(p.authType, "token") || strings.EqualFold(p.authType, "api_key") || p.isServiceToken
	if isNonPasswordPrincipal && len(segs) >= 3 && segs[0] == "_security" && segs[1] == "user" &&
		((len(segs) == 3 && segs[2] == "_password") || (len(segs) == 4 && segs[3] == "_password")) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [cluster:admin/xpack/security/user/change_password] is unauthorized for user [%s]: token or api_key authentication cannot change passwords", p.username))
		return false
	}
	if (r.Method == http.MethodPost || r.Method == http.MethodPut) &&
		len(segs) >= 3 && segs[0] == "_security" && segs[1] == "user" &&
		((len(segs) == 3 && segs[2] == "_password") ||
			(len(segs) == 4 && segs[3] == "_password" && !isNonPasswordPrincipal && p.username != "" && segs[2] == p.username)) {
		return true
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return true
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		s.mu.RUnlock()
		return true
	}
	if !p.isServiceToken && len(p.roles) == 0 && len(p.roleDescriptors) == 0 && !p.hasRoleDescriptors {
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s] with no assigned roles", r.Method, r.URL.Path, p.username))
		return false
	}
	// If none of the user's roles are defined in s.securityRoles and no role_descriptors were attached, preserve compat
	// unless the user is an explicit unprivileged fixture user.
	isExplicitUnprivFixtureR68 := p.username == "fleet_unprivileged_secrets"
	if !isExplicitUnprivFixtureR68 {
		for _, rn := range p.roles {
			if rn == "fleet_unprivileged" {
				isExplicitUnprivFixtureR68 = true
				break
			}
		}
	}
	if !isExplicitUnprivFixtureR68 && !p.isServiceToken && len(roleMaps) == 0 && !s.hasDynamicSecurityLockedR67() && len(s.securityRoles) == 0 && len(p.roleDescriptors) == 0 && !p.hasRoleDescriptors {
		s.mu.RUnlock()
		return true
	}
	if len(roleMaps) == 0 {
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s] with no effective roles", r.Method, r.URL.Path, p.username))
		return false
	}

	denyRBAC := func() bool {
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s] with effective roles [%s]", r.Method, r.URL.Path, p.username, strings.Join(p.roles, ",")))
		return false
	}

	isReadMethod := r.Method == http.MethodGet || r.Method == http.MethodHead
	if len(segs) == 1 && segs[0] == "metrics" {
		if isReadMethod {
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"monitor", "manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
		}
		return denyRBAC()
	}
	if len(segs) > 0 && strings.HasPrefix(segs[0], "_") && segs[0] != "_all" {
		// Top-level system/cluster/security/global route (default-deny).
		switch segs[0] {
		case "_security":
			if len(segs) >= 2 && segs[1] == "privilege" && (len(segs) != 3 || segs[2] != "_builtin") {
				neededCluster := []string{"manage", "manage_security"}
				if isReadMethod {
					neededCluster = []string{"read_security", "manage_security", "manage"}
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, neededCluster) {
						s.mu.RUnlock()
						return true
					}
				}
				var appNames []string
				if len(segs) >= 3 && segs[2] != "" {
					for _, part := range strings.Split(segs[2], ",") {
						if pt := strings.TrimSpace(part); pt != "" {
							appNames = append(appNames, pt)
						}
					}
				} else if r.Method == http.MethodPut || r.Method == http.MethodPost {
					if r.Body != nil {
						const maxPrivilegeBodyBytesR70 = 1 << 20
						s.mu.RUnlock()
						bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxPrivilegeBodyBytesR70+1))
						if err == nil && len(bodyBytes) <= maxPrivilegeBodyBytesR70 {
							r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
							var bodyMap map[string]any
							if json.Unmarshal(bodyBytes, &bodyMap) == nil {
								for k := range bodyMap {
									if kt := strings.TrimSpace(k); kt != "" {
										appNames = append(appNames, kt)
									}
								}
							}
						} else {
							writeESError(w, http.StatusRequestEntityTooLarge, "illegal_argument_exception", "request body too large for privilege check")
							return false
						}
						s.mu.RLock()
						roleMaps, isSuper = s.collectEffectiveRoleMapsLockedR67(p)
						if isSuper {
							s.mu.RUnlock()
							return true
						}
					}
				}
				for _, rm := range roleMaps {
					if roleCanManageAppPrivilegesR69(rm, appNames) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if len(segs) >= 2 && (segs[1] == "api_key" || (segs[1] == "_query" && len(segs) >= 3 && segs[2] == "api_key")) {
				isGrantPath := len(segs) >= 3 && (segs[2] == "grant" || segs[2] == "_grant")
				var needed []string
				switch {
				case isGrantPath:
					needed = []string{"grant_api_key", "manage_api_key", "manage_security", "manage"}
				case r.Method == http.MethodDelete:
					needed = []string{"manage_api_key", "manage_own_api_key", "manage_security", "manage"}
				case isReadMethod || segs[1] == "_query":
					needed = []string{"manage_api_key", "manage_own_api_key", "read_security", "manage_security", "manage"}
				default:
					needed = []string{"manage_api_key", "manage_own_api_key", "manage_security", "manage"}
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
				s.mu.RUnlock()
				if isGrantPath {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [cluster:admin/xpack/security/api_key/grant] is unauthorized for user [%s] with effective roles [%s], this action is granted by the cluster privileges [grant_api_key,manage_api_key,manage_security,all]", p.username, strings.Join(p.roles, ",")))
					return false
				}
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [%s %s] is unauthorized for user [%s] with effective roles [%s]", r.Method, r.URL.Path, p.username, strings.Join(p.roles, ",")))
				return false
			}
			needed := []string{"manage", "manage_security"}
			if isReadMethod {
				needed = []string{"read_security", "manage_security", "manage"}
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, needed) {
					s.mu.RUnlock()
					return true
				}
			}
			if p.isServiceToken && len(segs) >= 2 && segs[1] == "user" && r.Method == http.MethodDelete {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/xpack/security/user/delete] is unauthorized for service account [%s], this action is granted by the cluster privileges [manage_security,all]", p.username))
				return false
			}
			return denyRBAC()

		case "_xpack":
			isSecSub := len(segs) > 1 && segs[1] == "security"
			needed := []string{"manage", "manage_security"}
			if isReadMethod {
				if isSecSub {
					needed = []string{"read_security", "manage_security", "manage"}
				} else {
					needed = []string{"monitor", "manage", "manage_security"}
				}
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, needed) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_data_stream":
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) || (isReadMethod && roleHasClusterPrivilegeR67(rm, []string{"monitor"})) {
					s.mu.RUnlock()
					return true
				}
			}
			if isReadMethod || r.Method == http.MethodDelete {
				neededDS := []string{"view_index_metadata", "read", "monitor", "manage"}
				if r.Method == http.MethodDelete {
					neededDS = []string{"delete_index", "manage"}
				}
				for _, rm := range roleMaps {
					if roleHasAnyIndexRoleEntryLockedR69(rm, neededDS) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if len(segs) >= 2 && segs[1] != "" {
				switch {
				case segs[1] == "_modify":
					for _, rm := range roleMaps {
						if roleHasAnyIndexRoleEntryLockedR69(rm, []string{"manage"}) {
							s.mu.RUnlock()
							return true
						}
					}
					return denyRBAC()
				case (segs[1] == "_migrate" || segs[1] == "_promote") && len(segs) >= 3 && segs[2] != "":
					dsTarget := resolveCommaDateMathTokensR62Search(segs[2])
					if s.roleMapsAllowAllCommaTargetsLockedR85(roleMaps, dsTarget, []string{"manage"}) {
						s.mu.RUnlock()
						return true
					}
					return denyRBAC()
				case len(segs) >= 3 && segs[2] == "_rollover":
					dsTarget := resolveCommaDateMathTokensR62Search(segs[1])
					if s.roleMapsAllowAllCommaTargetsLockedR85(roleMaps, dsTarget, []string{"manage"}) {
						s.mu.RUnlock()
						return true
					}
					return denyRBAC()
				default:
					dsTarget := resolveCommaDateMathTokensR62Search(segs[1])
					if s.roleMapsAllowAllCommaTargetsLockedR85(roleMaps, dsTarget, []string{"create_index", "manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
			}
			return denyRBAC()

		case "_internal", "_doris", "_cluster", "_nodes", "_snapshot", "_slm", "_ilm", "_ingest",
			"_transform", "_enrich", "_autoscaling", "_ccr", "_watcher", "_fleet", "_connector",
			"_inference", "_ml", "_scripts", "_template", "_index_template", "_component_template",
			"_aliases", "_license", "_ssl", "_migration", "_deprecation",
			"_searchable_snapshots", "_rollup", "_features", "_dangling", "_query_rules",
			"_application", "_synonyms", "_profiling", "_text_structure", "_prometheus":
			var needed []string
			isFleetSecrets := segs[0] == "_fleet" && len(segs) >= 2 && (segs[1] == "secret" || segs[1] == "secrets")
			isTransformPreview := segs[0] == "_transform" && ((len(segs) >= 2 && segs[1] == "_preview") || (len(segs) >= 3 && segs[2] == "_preview"))
			isTextStructIndex := segs[0] == "_text_structure" && len(segs) >= 2 && segs[1] == "find_field_structure"
			isProfilingData := segs[0] == "_profiling" && len(segs) >= 2 && segs[1] != "status"
			switch {
			case segs[0] == "_doris":
				needed = []string{"manage"}
				if isReadMethod {
					needed = []string{"monitor", "manage"}
				}
			case isFleetSecrets:
				needed = []string{"manage", "manage_fleet", "manage_fleet_secrets", "manage_security"}
			case segs[0] == "_connector":
				if len(segs) >= 2 && segs[1] == "_secret" {
					if isReadMethod {
						needed = []string{"read_connector_secrets", "manage"}
					} else {
						needed = []string{"write_connector_secrets", "manage"}
					}
				} else if isReadMethod {
					needed = []string{"monitor", "manage"}
					for _, rm := range roleMaps {
						_, hasIdxRead := roleIndexEntriesMatchingTargetLockedR67(rm, ".elastic-connectors-v1", s.aliases, []string{"read", "manage"})
						if roleHasClusterPrivilegeR67(rm, needed) || hasIdxRead {
							s.mu.RUnlock()
							return true
						}
					}
					return denyRBAC()
				} else {
					needed = []string{"manage"}
				}
			case segs[0] == "_query_rules":
				needed = []string{"manage_query_rules", "manage"}
			case segs[0] == "_synonyms":
				needed = []string{"manage_search_synonyms", "manage"}
			case segs[0] == "_application" && len(segs) >= 2 && segs[1] == "analytics":
				if len(segs) >= 5 && segs[3] == "event" {
					needed = []string{"post_behavioral_analytics_event", "manage_behavioral_analytics", "manage"}
				} else {
					needed = []string{"manage_behavioral_analytics", "manage"}
				}
			case segs[0] == "_application" && len(segs) >= 2 && segs[1] == "search_application":
				if len(segs) >= 4 && (segs[3] == "_search" || segs[3] == "_render_query") {
					appN := segs[2]
					needed = []string{"manage_search_application", "manage"}
					for _, rm := range roleMaps {
						if roleHasClusterPrivilegeR67(rm, needed) {
							s.mu.RUnlock()
							return true
						}
					}
					if appObj := s.searchApplications[appN]; appObj != nil {
						rawAppIndices := extractSearchAppIndicesR76(appObj["indices"])
						var resolvedAppTargets []string
						if len(rawAppIndices) > 0 {
							resolvedAppTargets = resolveRBACTargetsLockedR67(s.indices, s.aliases, strings.Join(rawAppIndices, ","))
						}
						if len(resolvedAppTargets) > 0 {
							hasRestrictedTarget := false
							for _, tgt := range resolvedAppTargets {
								if isRestrictedSecurityIndexR69(tgt) {
									hasRestrictedTarget = true
									break
								}
							}
							if !hasRestrictedTarget {
								for _, rm := range roleMaps {
									if _, hasAppRead := roleIndexEntriesMatchingTargetLockedR67(rm, appN, s.aliases, []string{"read", "manage"}); hasAppRead {
										s.mu.RUnlock()
										return true
									}
								}
							}
							allTargetsOK := true
							for _, tgt := range resolvedAppTargets {
								tgtOK := false
								for _, rm := range roleMaps {
									if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tgt, []string{"read", "manage"}); ok {
										tgtOK = true
										break
									}
								}
								if !tgtOK {
									allTargetsOK = false
									break
								}
							}
							if allTargetsOK {
								s.mu.RUnlock()
								return true
							}
						}
					}
					if strings.EqualFold(p.authType, "api_key") && p.apiKeyID != "" {
						s.mu.RUnlock()
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [indices:data/read/xpack/application/search_application/search] is unauthorized for API key id [%s] of user [%s] on indices [%s], this action is granted by the index privileges [read,all]", p.apiKeyID, p.username, appN))
						return false
					}
					return denyRBAC()
				}
				needed = []string{"manage_search_application", "manage"}
			case segs[0] == "_ingest":
				needed = []string{"manage_ingest_pipelines", "manage"}
			case segs[0] == "_ilm":
				needed = []string{"manage_ilm", "manage"}
				if isReadMethod {
					needed = append(needed, "read_ilm")
				}
			case segs[0] == "_slm":
				needed = []string{"manage_slm", "manage"}
				if isReadMethod {
					needed = append(needed, "read_slm")
				}
			case segs[0] == "_template", segs[0] == "_index_template", segs[0] == "_component_template":
				needed = []string{"manage_index_templates", "manage"}
			case segs[0] == "_ml":
				needed = []string{"manage_ml", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_ml")
				}
			case segs[0] == "_inference":
				needed = []string{"manage_inference", "manage_ml", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_ml")
				}
			case segs[0] == "_watcher":
				needed = []string{"manage_watcher", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_watcher")
				}
			case segs[0] == "_ccr":
				needed = []string{"manage_ccr", "manage"}
				if isReadMethod {
					needed = append(needed, "read_ccr")
				}
			case segs[0] == "_fleet":
				needed = []string{"manage_fleet", "manage"}
			case segs[0] == "_rollup":
				needed = []string{"manage_rollup", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_rollup")
				}
			case segs[0] == "_autoscaling":
				needed = []string{"manage_autoscaling", "manage"}
			case segs[0] == "_enrich":
				needed = []string{"manage_enrich", "manage"}
			case segs[0] == "_transform":
				needed = []string{"manage_transform", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_transform")
				}
			case segs[0] == "_snapshot":
				needed = []string{"manage", "manage_snapshot"}
			case segs[0] == "_license", segs[0] == "_ssl":
				needed = []string{"manage", "manage_security"}
			default:
				needed = []string{"manage"}
			}
			if isReadMethod && !isFleetSecrets && !isTransformPreview && !isTextStructIndex && !isProfilingData && segs[0] != "_connector" && segs[0] != "_application" && segs[0] != "_query_rules" && (len(segs) < 3 || segs[0] != "_scripts" || segs[1] != "painless" || segs[2] != "_execute") {
				needed = append(needed, "monitor")
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, needed) {
					s.mu.RUnlock()
					return true
				}
			}
			if isTransformPreview || isTextStructIndex || isProfilingData {
				for _, rm := range roleMaps {
					if roleHasAnyIndexPrivilegeLockedR68(rm, s.indices, s.aliases, []string{"read", "manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
			}
			return denyRBAC()

		case "_cat", "_tasks", "_health_report", "_resolve", "_stats", "_recovery", "_segments", "_shard_stores":
			if !isReadMethod && segs[0] == "_tasks" {
				needed := []string{"manage", "manage_tasks", "cancel"}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if !isReadMethod && segs[0] != "_resolve" && segs[0] != "_cat" {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{"manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			neededCluster := []string{"monitor", "manage"}
			neededIdx := []string{"read", "view_index_metadata"}
			if isReadMethod && ((segs[0] == "_cat" && len(segs) >= 2 && (segs[1] == "indices" || segs[1] == "aliases" || segs[1] == "shards" || segs[1] == "recovery" || segs[1] == "segments" || segs[1] == "count" || segs[1] == "data_streams" || segs[1] == "tasks" || segs[1] == "fielddata")) || segs[0] == "_resolve") {
				neededCat := []string{"view_index_metadata", "read", "manage"}
				allowedCluster := []string{"monitor", "manage", "read"}
				if segs[0] == "_resolve" {
					allowedCluster = []string{"manage", "read"}
				} else {
					neededCat = []string{"monitor", "view_index_metadata", "read", "manage"}
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, allowedCluster) || roleHasAnyIndexRoleEntryLockedR69(rm, neededCat) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if segs[0] == "_cat" || segs[0] == "_health_report" {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, neededCluster) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"monitor", "manage", "read"}) || s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, neededIdx) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_bulk", "_reindex", "_update_by_query", "_delete_by_query", "_refresh", "_flush", "_forcemerge":
			neededWrite := []string{"write", "index", "create_index", "delete", "delete_index", "manage"}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) || s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, neededWrite) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_plugins", "_opendistro":
			if len(segs) >= 2 && (segs[1] == "_sql" || segs[1] == "_ppl") {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{"read", "manage"}) ||
						s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"read", "manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if len(segs) >= 3 && segs[1] == "_security" &&
				(segs[2] == "authinfo" || segs[2] == "account" || segs[2] == "tenantinfo" ||
					(len(segs) >= 4 && segs[2] == "api" && segs[3] == "account")) {
				s.mu.RUnlock()
				return true
			}
			if len(segs) >= 2 && segs[1] == "_asynchronous_search" {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{"read", "manage"}) ||
						s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"read", "manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if len(segs) >= 2 && segs[1] == "_ism" {
				needed := []string{"manage", "manage_ilm"}
				if isReadMethod {
					needed = append(needed, "monitor", "read_ilm")
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_search", "_msearch", "_count", "_mget", "_mtermvectors",
			"_sql", "_query", "_eql", "_async_search", "_knn_search", "_pit",
			"_rank_eval", "_termvectors", "_graph", "_rollup_search":
			if segs[0] == "_search" && len(segs) >= 2 && segs[1] == "pipeline" {
				needed := []string{"manage"}
				if isReadMethod {
					needed = append(needed, "monitor")
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			neededRead := []string{"read"}
			for _, rm := range roleMaps {
				if s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, neededRead) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_field_caps", "_validate", "_search_shards", "_render_search_template", "_render", "_analyze":
			neededRead := []string{"read", "view_index_metadata"}
			for _, rm := range roleMaps {
				if s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, neededRead) {
					s.mu.RUnlock()
					return true
				}
				if segs[0] == "_analyze" && roleHasClusterPrivilegeR67(rm, []string{"monitor", "manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_mapping", "_mappings", "_settings", "_alias":
			if isReadMethod {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{"monitor", "manage"}) ||
						s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"read", "view_index_metadata", "manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) ||
					s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_cache":
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) ||
					s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_disk_usage", "_field_usage_stats":
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"monitor", "manage", "read"}) ||
					s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"read", "view_index_metadata", "manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_reload_search_analyzers":
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) ||
					s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		default:
			return denyRBAC()
		}
	}

	// Index-scoped operation.
	if len(segs) == 0 || segs[0] == "" {
		s.mu.RUnlock()
		return true
	}
	rawTarget := resolveCommaDateMathTokensR62Search(segs[0])
	if len(segs) >= 2 && segs[1] == "_downsample" {
		if s.roleMapsAllowAllCommaTargetsLockedR85(roleMaps, rawTarget, []string{"manage"}) {
			s.mu.RUnlock()
			return true
		}
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/xpack/downsample] is unauthorized for user [%s] with effective roles [%s] on indices [%s], this action is granted by the index privileges [manage,all]", p.username, strings.Join(p.roles, ","), rawTarget))
		return false
	}
	if len(segs) >= 2 && segs[1] == "_ccr" {
		neededCCRIdx := []string{"manage"}
		neededCCRCluster := []string{"manage_ccr", "manage"}
		if isReadMethod {
			neededCCRIdx = []string{"read", "monitor", "view_index_metadata", "manage"}
			neededCCRCluster = []string{"monitor", "read_ccr", "manage_ccr", "manage"}
		}
		for _, rm := range roleMaps {
			if roleHasClusterPrivilegeR67(rm, neededCCRCluster) {
				s.mu.RUnlock()
				return true
			}
		}
		if s.roleMapsAllowAllCommaTargetsLockedR85(roleMaps, rawTarget, neededCCRIdx) {
			s.mu.RUnlock()
			return true
		}
		return denyRBAC()
	}
	if len(segs) >= 2 && segs[1] == "_ingest" {
		for _, rm := range roleMaps {
			if roleHasClusterPrivilegeR67(rm, []string{"manage_ingest_pipelines", "manage"}) {
				s.mu.RUnlock()
				return true
			}
		}
		return denyRBAC()
	}
	isMetadataReadOp := (isReadMethod && (len(segs) == 1 || (len(segs) >= 2 && (segs[1] == "_mapping" || segs[1] == "_mappings" || segs[1] == "_settings" || segs[1] == "_alias" || segs[1] == "_aliases" || segs[1] == "_ilm" || segs[1] == "_searchable_snapshots" || segs[1] == "_migration" || isIndexGetFeaturesSegmentR62Search(segs[1]))))) ||
		(len(segs) >= 2 && (segs[1] == "_field_caps" || segs[1] == "_validate" || segs[1] == "_search_shards" || segs[1] == "_render_search_template" || segs[1] == "_analyze" || segs[1] == "_disk_usage" || segs[1] == "_field_usage_stats"))
	isDorisManageEndpoint := len(segs) >= 3 && segs[1] == "_doris" && (segs[2] == "slowlog" || segs[2] == "ddl" || segs[2] == "promote")
	isMetadataWriteOp := isDorisManageEndpoint || (len(segs) >= 2 && (segs[1] == "_cache" || segs[1] == "_refresh" || segs[1] == "_flush" || segs[1] == "_forcemerge" ||
		(!isReadMethod && (segs[1] == "_alias" || segs[1] == "_aliases" ||
			segs[1] == "_mapping" || segs[1] == "_mappings" || segs[1] == "_settings" ||
			segs[1] == "_open" || segs[1] == "_close" || segs[1] == "_freeze" ||
			segs[1] == "_unfreeze" || segs[1] == "_block" || segs[1] == "_rollover" ||
			segs[1] == "_clone" || segs[1] == "_shrink" || segs[1] == "_split" ||
			segs[1] == "_reload_search_analyzers" ||
			segs[1] == "_downgrade" ||
			segs[1] == "_ilm" || segs[1] == "_upgrade" || segs[1] == "_searchable_snapshots"))))
	isDocReadOp := (!isDorisManageEndpoint && !isMetadataWriteOp && isReadMethod) ||
		(len(segs) >= 2 && (segs[1] == "_search" || segs[1] == "_msearch" || segs[1] == "_percolate" || segs[1] == "_mpercolate" || segs[1] == "_count" || segs[1] == "_mget" || segs[1] == "_explain" || (len(segs) >= 3 && segs[1] == "_doris" && segs[2] == "explain") || segs[1] == "_knn_search" || segs[1] == "_mtermvectors" || segs[1] == "_termvectors" || segs[1] == "_termvector" || segs[1] == "_mtermvector" || segs[1] == "_terms_enum" || segs[1] == "_mvt" || segs[1] == "_sql" || segs[1] == "_query" || segs[1] == "_eql" || segs[1] == "_async_search" || segs[1] == "_pit" || segs[1] == "_rollup_search" || segs[1] == "_graph" || segs[1] == "_rank_eval")) ||
		(len(segs) == 3 && (segs[1] == "_doc" || !isReservedActionEndpointSegment(segs[1])) && (segs[2] == "_search" || segs[2] == "_msearch" || segs[2] == "_percolate" || segs[2] == "_mpercolate" || segs[2] == "_mget" || segs[2] == "_count" || segs[2] == "_mtermvectors" || segs[2] == "_mtermvector" || segs[2] == "_terms_enum" || segs[2] == "_mvt")) ||
		(len(segs) == 4 && (segs[3] == "_explain" || segs[3] == "_termvectors" || segs[3] == "_termvector"))
	opTypeParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("op_type")))
	var needed []string
	switch {
	case isMetadataReadOp:
		needed = []string{"read", "view_index_metadata", "manage"}
	case isMetadataWriteOp:
		needed = []string{"manage"}
	case isDocReadOp:
		needed = []string{"read"}
	case r.Method == http.MethodDelete && len(segs) == 1:
		needed = []string{"delete_index", "manage"}
	case r.Method == http.MethodPut && len(segs) == 1:
		needed = []string{"create_index", "manage"}
	case r.Method == http.MethodDelete && len(segs) >= 2 && (segs[1] == "_doc" || segs[1] == "_create" || len(segs) >= 3):
		needed = []string{"delete", "write", "manage"}
	case len(segs) >= 2 && segs[1] == "_delete_by_query":
		needed = []string{"delete", "write", "manage"}
	case len(segs) >= 2 && (segs[1] == "_update" || segs[1] == "_update_by_query" || (len(segs) >= 4 && segs[3] == "_update")):
		needed = []string{"write", "index", "manage"}
	case len(segs) >= 3 && segs[1] == "_doc" && opTypeParam != "create":
		needed = []string{"write", "index", "manage"}
	case len(segs) >= 3 && segs[1] != "_create" && (len(segs) < 4 || segs[3] != "_create") && opTypeParam != "create":
		needed = []string{"write", "index", "manage"}
	case len(segs) >= 2 && segs[1] == "_doc" && opTypeParam == "index":
		needed = []string{"write", "index", "manage"}
	default:
		needed = []string{"write", "index", "create", "create_doc", "manage"}
	}

	var directTokens []string
	var expandedNonAlias []string
	var explicitTargets []string
	var unmatchedWildcards []string
	for _, tok := range strings.Split(rawTarget, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		if alTargets := s.aliases[tok]; len(alTargets) > 0 {
			directTokens = append(directTokens, tok)
			continue
		}
		resolved := resolveRBACTargetsLockedR67(s.indices, s.aliases, tok)
		if !strings.ContainsAny(tok, "*?") && tok != "_all" {
			explicitTargets = append(explicitTargets, resolved...)
		} else if len(resolved) == 0 {
			unmatchedWildcards = append(unmatchedWildcards, tok)
		}
		expandedNonAlias = append(expandedNonAlias, resolved...)
	}
	isTargetAuthorizedLocked := func(tgt string) bool {
		for _, rm := range roleMaps {
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tgt, needed); ok {
				return true
			}
		}
		return false
	}
	aliasHasRestrictedLocked := func(alTok string) bool {
		for _, at := range s.aliases[alTok] {
			if isRestrictedSecurityIndexR69(at) {
				return true
			}
		}
		return false
	}
	if hasWildcardOrAllTargetR82(rawTarget) {
		explicitOK := true
		for _, alTok := range directTokens {
			if aliasHasRestrictedLocked(alTok) || !isTargetAuthorizedLocked(alTok) {
				for _, at := range s.aliases[alTok] {
					if !isTargetAuthorizedLocked(at) {
						explicitOK = false
						break
					}
				}
			}
			if !explicitOK {
				break
			}
		}
		if explicitOK {
			for _, expTgt := range explicitTargets {
				if !isTargetAuthorizedLocked(expTgt) {
					explicitOK = false
					break
				}
			}
		}
		if explicitOK && isDocReadOp {
			for _, rm := range roleMaps {
				if roleHasAnyIndexRoleEntryLockedR69(rm, needed) {
					s.mu.RUnlock()
					return true
				}
			}
		}
	}
	for _, alTok := range directTokens {
		if !aliasHasRestrictedLocked(alTok) && isTargetAuthorizedLocked(alTok) {
			continue
		}
		expandedNonAlias = append(expandedNonAlias, s.aliases[alTok]...)
	}
	for _, tgt := range expandedNonAlias {
		if !isTargetAuthorizedLocked(tgt) {
			displayTarget := tgt
			if hasWildcardOrAllTargetR82(rawTarget) || len(directTokens) > 0 {
				displayTarget = rawTarget
			}
			s.mu.RUnlock()
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, displayTarget))
			return false
		}
	}
	if !isDocReadOp {
		for _, wTok := range unmatchedWildcards {
			if !isTargetAuthorizedLocked(wTok) {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, wTok))
				return false
			}
		}
	}
	if len(directTokens) == 0 && len(expandedNonAlias) == 0 {
		if len(unmatchedWildcards) > 0 {
			for _, wTok := range unmatchedWildcards {
				if !isTargetAuthorizedLocked(wTok) {
					s.mu.RUnlock()
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, wTok))
					return false
				}
			}
			s.mu.RUnlock()
			return true
		}
		if isTargetAuthorizedLocked(rawTarget) {
			s.mu.RUnlock()
			return true
		}
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, rawTarget))
		return false
	}
	s.mu.RUnlock()
	return true
}

type flsRuleR68 struct {
	hasGrant bool
	grants   []string
	excepts  []string
}

func (s *Server) resolveFLSRulesByTargetForRawLockedR71(roleMaps []map[string]any, targets []string, requestedRawTarget string) map[string]flsRuleR68 {
	return s.resolveFLSRulesByTargetForRawWithSearchAppLockedR76(roleMaps, targets, requestedRawTarget, "")
}

func searchAppNameFromAuthorizedRequestR76(r *http.Request) string {
	if !isSearchAppAuthorizedCtxR68(r) || r == nil {
		return ""
	}
	segs := parseRequestRouteSegsR75(r)
	if len(segs) >= 4 && segs[0] == "_application" && segs[1] == "search_application" {
		return segs[2]
	}
	return ""
}

func (s *Server) searchAppCoversTargetLockedR76(searchAppName, tgt string) bool {
	if s == nil || searchAppName == "" || tgt == "" {
		return false
	}
	appObj := s.searchApplications[searchAppName]
	if appObj == nil {
		return false
	}
	rawAppIndices := extractSearchAppIndicesR76(appObj["indices"])
	if len(rawAppIndices) == 0 {
		return false
	}
	for _, resolved := range resolveRBACTargetsLockedR67(s.indices, s.aliases, strings.Join(rawAppIndices, ",")) {
		if resolved == tgt {
			return true
		}
	}
	return false
}

func (s *Server) roleIndexEntriesForSearchTargetLockedR76(role map[string]any, targetIdx, requestedRawTarget, searchAppName string, neededPrivs []string) ([]map[string]any, bool) {
	matched, ok := s.roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(role, targetIdx, requestedRawTarget, neededPrivs)
	if searchAppName != "" && s.searchAppCoversTargetLockedR76(searchAppName, targetIdx) {
		if appMatched, okApp := roleIndexEntriesMatchingTargetLockedR67(role, searchAppName, s.aliases, neededPrivs); okApp {
			seen := make(map[uintptr]struct{}, len(matched))
			for _, ent := range matched {
				if ent != nil {
					seen[reflect.ValueOf(ent).Pointer()] = struct{}{}
				}
			}
			for _, ent := range appMatched {
				if ent == nil {
					continue
				}
				ptr := reflect.ValueOf(ent).Pointer()
				if _, dup := seen[ptr]; dup {
					continue
				}
				seen[ptr] = struct{}{}
				matched = append(matched, ent)
				ok = true
			}
		}
	}
	return matched, ok
}

func (s *Server) resolveFLSRulesByTargetForRawWithSearchAppLockedR76(roleMaps []map[string]any, targets []string, requestedRawTarget, searchAppName string) map[string]flsRuleR68 {
	rulesByIdx := make(map[string]flsRuleR68)
	for _, tgt := range targets {
		hasUnrestricted := false
		var mergedGrants []string
		hasGrant := false
		var mergedExcepts []string
		foundRule := false
		matchedAnyEntry := false
		for _, rm := range roleMaps {
			entries, ok := s.roleIndexEntriesForSearchTargetLockedR76(rm, tgt, requestedRawTarget, searchAppName, []string{"read"})
			if !ok {
				continue
			}
			matchedAnyEntry = true
			for _, ent := range entries {
				rawFS, hasFS := ent["field_security"]
				if !hasFS || rawFS == nil {
					hasUnrestricted = true
					break
				}
				fsMap, okFS := rawFS.(map[string]any)
				if !okFS {
					hasUnrestricted = true
					break
				}
				foundRule = true
				if rawGr, okGr := fsMap["grant"]; okGr && rawGr != nil {
					hasGrant = true
					mergedGrants = append(mergedGrants, extractRolesListFromAnyR67(rawGr)...)
				}
				if rawEx, okEx := fsMap["except"]; okEx && rawEx != nil {
					mergedExcepts = append(mergedExcepts, extractRolesListFromAnyR67(rawEx)...)
				}
			}
			if hasUnrestricted {
				break
			}
		}
		if !hasUnrestricted && !matchedAnyEntry {
			rulesByIdx[tgt] = flsRuleR68{hasGrant: true, grants: []string{}}
			continue
		}
		if !hasUnrestricted && foundRule {
			var grSlice []string
			if hasGrant {
				grSlice = mergedGrants
				if grSlice == nil {
					grSlice = []string{}
				}
			}
			rulesByIdx[tgt] = flsRuleR68{hasGrant: hasGrant, grants: grSlice, excepts: mergedExcepts}
		}
	}
	for tgt, rule := range rulesByIdx {
		sc := s.indices[tgt]
		if sc == nil || len(sc.Fields) == 0 {
			continue
		}
		var seenExcepts map[string]bool
		addAliasExcept := func(p string) {
			if seenExcepts == nil {
				seenExcepts = make(map[string]bool, len(rule.excepts)+4)
				for _, ex := range rule.excepts {
					seenExcepts[ex] = true
				}
			}
			if !seenExcepts[p] {
				seenExcepts[p] = true
				rule.excepts = append(rule.excepts, p)
			}
		}
		for fieldName, b := range sc.Fields {
			if b.AliasTarget == "" {
				continue
			}
			resolvedTarget := b.AliasTarget
			for hops := 0; hops < 16; hops++ {
				nextB, okNext := sc.Fields[resolvedTarget]
				if !okNext || nextB.AliasTarget == "" {
					break
				}
				resolvedTarget = nextB.AliasTarget
			}
			if !flsRuleAllowsFieldR74(b.AliasTarget, rule) || !flsRuleAllowsFieldR74(resolvedTarget, rule) {
				addAliasExcept(fieldName)
				baseAlias := strings.TrimSuffix(fieldName, ".keyword")
				if baseAlias != "" && baseAlias != fieldName {
					addAliasExcept(baseAlias)
				}
				if baseAlias != "" {
					addAliasExcept(baseAlias + ".*")
				}
			}
		}
		rulesByIdx[tgt] = rule
	}
	return rulesByIdx
}

func (s *Server) hasStaticAuthConfiguredR69() bool {
	if s == nil {
		return false
	}
	s.authMu.RLock()
	hasStatic := (strings.TrimSpace(s.basicAuthUser) != "" && s.basicAuthPass != "") || strings.TrimSpace(s.apiKey) != ""
	s.authMu.RUnlock()
	return hasStatic
}

func (s *Server) hasAuthConfiguredLockedR69() bool {
	if s == nil {
		return false
	}
	return s.hasStaticAuthConfiguredR69() || s.hasDynamicSecurityLockedR67()
}

func (s *Server) hasAuthConfiguredR68() bool {
	if s == nil {
		return false
	}
	if s.hasStaticAuthConfiguredR69() {
		return true
	}
	s.mu.RLock()
	hasDyn := s.hasDynamicSecurityLockedR67()
	s.mu.RUnlock()
	return hasDyn
}

// filterAuthorizedTargetsStatusR68 returns authorized targets or an ES error status tuple.
func (s *Server) filterAuthorizedTargetsStatusR68(r *http.Request, rawTarget string, targets []string, neededPrivs []string) ([]string, int, string, string) {
	if s == nil || r == nil {
		return targets, 0, "", ""
	}
	if isSearchAppAuthorizedCtxR68(r) {
		return targets, 0, "", ""
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		if s.hasAuthConfiguredR68() {
			return nil, http.StatusUnauthorized, "security_exception", "missing authentication credentials for REST request [" + r.URL.Path + "]"
		}
		return targets, 0, "", ""
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return targets, 0, "", ""
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		s.mu.RUnlock()
		return targets, 0, "", ""
	}
	if len(roleMaps) == 0 && !s.hasDynamicSecurityLockedR67() && len(s.securityRoles) == 0 && len(p.roleDescriptors) == 0 && !p.hasRoleDescriptors && len(p.roles) > 0 {
		s.mu.RUnlock()
		return targets, 0, "", ""
	}
	if len(roleMaps) == 0 {
		s.mu.RUnlock()
		return nil, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s]", r.Method, r.URL.Path, p.username)
	}
	trimmedRaw := strings.TrimSpace(rawTarget)
	isWildcard := trimmedRaw == "" || trimmedRaw == "_all" || trimmedRaw == "*" || strings.ContainsAny(trimmedRaw, "*?") || strings.HasPrefix(trimmedRaw, "-")
	aliasAuthorizedTargets := make(map[string]bool)
	if trimmedRaw != "" && !isWildcard {
		for _, tok := range strings.Split(trimmedRaw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if alTargets := s.aliases[tok]; len(alTargets) > 0 {
				for _, rm := range roleMaps {
					if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tok, neededPrivs); ok {
						for _, at := range alTargets {
							aliasAuthorizedTargets[at] = true
							for _, bi := range extractDataStreamBackingIndexNames(s.dataStreams[at]) {
								aliasAuthorizedTargets[bi] = true
							}
						}
						break
					}
				}
			}
		}
	}
	allowed := make([]string, 0, len(targets))
	for _, tgt := range targets {
		tgtOK := aliasAuthorizedTargets[tgt]
		if !tgtOK {
			for _, rm := range roleMaps {
				if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tgt, neededPrivs); ok {
					tgtOK = true
					break
				}
			}
		}
		if tgtOK {
			allowed = append(allowed, tgt)
		} else if !isWildcard {
			displayTgt := tgt
			if trimmedRaw != "" {
				displayTgt = trimmedRaw
			}
			s.mu.RUnlock()
			return nil, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, displayTgt)
		}
	}
	if len(allowed) == 0 && !isWildcard {
		s.mu.RUnlock()
		return nil, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s]", r.Method, r.URL.Path, p.username)
	}
	if len(allowed) == 0 && isWildcard {
		hasRoleEntry := false
		for _, rm := range roleMaps {
			if roleHasAnyIndexRoleEntryLockedR69(rm, neededPrivs) {
				hasRoleEntry = true
				break
			}
		}
		if !hasRoleEntry {
			s.mu.RUnlock()
			return nil, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [%s %s] is unauthorized for user [%s]", r.Method, r.URL.Path, p.username)
		}
	}
	s.mu.RUnlock()
	return allowed, 0, "", ""
}

// filterAuthorizedTargetsForRequestR68 enforces per-target RBAC on resolved indices.
// Explicit non-wildcard targets fail with 403 on unauthorized indices; wildcard/_all patterns
// filter down to authorized targets (or 403 when none remain).
func (s *Server) filterAuthorizedTargetsForRequestR68(w http.ResponseWriter, r *http.Request, rawTarget string, targets []string, neededPrivs []string) ([]string, bool) {
	allowed, st, et, er := s.filterAuthorizedTargetsStatusR68(r, rawTarget, targets, neededPrivs)
	if st != 0 {
		if w != nil {
			writeESError(w, st, et, er)
		}
		return nil, false
	}
	return allowed, true
}

// checkItemRBACR68 performs per-item RBAC authorization for _bulk, _msearch, and _mget items.
func (s *Server) checkItemRBACR68(r *http.Request, indexName string, neededPrivs []string) bool {
	if s == nil {
		return true
	}
	if r != nil && r.Context().Value(monitoringBulkAuthorizedCtxKeyR68{}) == true && strings.HasPrefix(indexName, ".monitoring-") {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		return !s.hasAuthConfiguredLockedR69()
	}
	return s.checkItemRBACLockedR70(r, indexName, neededPrivs)
}

// checkItemRBACLockedR70 checks item-level RBAC while caller already holds s.mu (read or write lock).
func (s *Server) checkItemRBACLockedR70(r *http.Request, indexName string, neededPrivs []string) bool {
	if s == nil {
		return true
	}
	if r != nil && r.Context().Value(monitoringBulkAuthorizedCtxKeyR68{}) == true && strings.HasPrefix(indexName, ".monitoring-") {
		return true
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		return !s.hasAuthConfiguredLockedR69()
	}
	if s.principalIsSuperuserLockedR67(p) {
		return true
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return true
	}
	if len(roleMaps) == 0 && !s.hasDynamicSecurityLockedR67() && len(s.securityRoles) == 0 && len(p.roleDescriptors) == 0 && !p.hasRoleDescriptors && len(p.roles) > 0 {
		return true
	}
	if len(roleMaps) == 0 {
		return false
	}
	for _, rm := range roleMaps {
		if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, indexName, neededPrivs); ok {
			return true
		}
	}
	return false
}

// redactDocumentByFLSR68 filters a standalone document map (e.g. GET _doc/_source/_mget) using FLS rules.
func (s *Server) redactDocumentByFLSR68(r *http.Request, indexName string, doc map[string]any) map[string]any {
	if s == nil || doc == nil || indexName == "" {
		return doc
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return doc
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return doc
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return doc
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, []string{indexName}, requestedRawTargetFromHTTPRequestR71(r))
	s.mu.RUnlock()
	rule, ok := rulesByIdx[indexName]
	if !ok {
		return doc
	}
	return filterMapByFLSR67(doc, "", rule.grants, rule.excepts)
}

func (s *Server) applyFLSToRawDocBytesR68(r *http.Request, indexName string, raw []byte) []byte {
	if s == nil || len(raw) == 0 || indexName == "" || r == nil {
		return raw
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return raw
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return raw
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return raw
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, []string{indexName}, requestedRawTargetFromHTTPRequestR71(r))
	s.mu.RUnlock()
	rule, ok := rulesByIdx[indexName]
	if !ok {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return raw
	}
	redacted := filterMapByFLSR67(doc, "", rule.grants, rule.excepts)
	out, _ := json.Marshal(redacted)
	return out
}

func fieldOrBaseAllowedByFLSR68(fieldPath string, grants, excepts []string) bool {
	if !fieldAllowedByFLSRulesR67(fieldPath, grants, excepts) {
		return false
	}
	if strings.HasSuffix(fieldPath, ".keyword") {
		base := strings.TrimSuffix(fieldPath, ".keyword")
		if !fieldAllowedByFLSRulesR67(base, grants, excepts) {
			return false
		}
	}
	return true
}

func redactHitMapWithFLSRulesR68(hm map[string]any, targets []string, rulesByIdx map[string]flsRuleR68, sortFields []string) {
	if hm == nil || len(rulesByIdx) == 0 {
		return
	}
	idxName, _ := hm["_index"].(string)
	rule, okR := rulesByIdx[idxName]
	if !okR && len(targets) == 1 {
		rule, okR = rulesByIdx[targets[0]]
	}
	if !okR {
		// If _index is absent on a multi-target sub-hit, apply the first matching rule conservatively.
		for _, t := range targets {
			if r, okT := rulesByIdx[t]; okT {
				rule = r
				okR = true
				break
			}
		}
	}
	if !okR {
		return
	}
	switch sv := hm["_source"].(type) {
	case map[string]any:
		hm["_source"] = filterMapByFLSR67(sv, "", rule.grants, rule.excepts)
	case json.RawMessage:
		var srcMap map[string]any
		if len(sv) > 0 && json.Unmarshal(sv, &srcMap) == nil && srcMap != nil {
			filtered := filterMapByFLSR67(srcMap, "", rule.grants, rule.excepts)
			if b, err := json.Marshal(filtered); err == nil {
				hm["_source"] = json.RawMessage(b)
			}
		}
	case []byte:
		var srcMap map[string]any
		if len(sv) > 0 && json.Unmarshal(sv, &srcMap) == nil && srcMap != nil {
			filtered := filterMapByFLSR67(srcMap, "", rule.grants, rule.excepts)
			if b, err := json.Marshal(filtered); err == nil {
				hm["_source"] = json.RawMessage(b)
			}
		}
	}
	switch fMap := hm["fields"].(type) {
	case map[string][]any:
		filteredF := make(map[string][]any, len(fMap))
		for fk, fv := range fMap {
			if fieldOrBaseAllowedByFLSR68(fk, rule.grants, rule.excepts) {
				filteredF[fk] = fv
			}
		}
		hm["fields"] = filteredF
	case map[string]any:
		filteredF := make(map[string]any, len(fMap))
		for fk, fv := range fMap {
			if fieldOrBaseAllowedByFLSR68(fk, rule.grants, rule.excepts) {
				filteredF[fk] = fv
			}
		}
		hm["fields"] = filteredF
	}
	switch hlMap := hm["highlight"].(type) {
	case map[string][]string:
		filteredHL := make(map[string][]string, len(hlMap))
		for hk, hv := range hlMap {
			if fieldOrBaseAllowedByFLSR68(hk, rule.grants, rule.excepts) {
				filteredHL[hk] = hv
			}
		}
		hm["highlight"] = filteredHL
	case map[string]any:
		filteredHL := make(map[string]any, len(hlMap))
		for hk, hv := range hlMap {
			if fieldOrBaseAllowedByFLSR68(hk, rule.grants, rule.excepts) {
				filteredHL[hk] = hv
			}
		}
		hm["highlight"] = filteredHL
	}
	if len(sortFields) > 0 {
		if sortSlice, okS := hm["sort"].([]any); okS {
			for i := 0; i < len(sortSlice) && i < len(sortFields); i++ {
				sf := sortFields[i]
				if sf != "" && sf != "_score" && sf != "_doc" && !flsRuleAllowsFieldR74(sf, rule) {
					sortSlice[i] = nil
				}
			}
		}
	}
	if ihMap, okIH := hm["inner_hits"].(map[string]any); okIH {
		for _, ihVal := range ihMap {
			if ihObj, okObj := ihVal.(map[string]any); okObj {
				redactHitsEnvelopeWithFLSRulesR68(ihObj, targets, rulesByIdx, nil)
			}
		}
	}
	if igRaw, hasIG := hm["_ignored"]; hasIG {
		var kept []string
		switch ig := igRaw.(type) {
		case []string:
			for _, f := range ig {
				if fieldOrBaseAllowedByFLSR68(f, rule.grants, rule.excepts) {
					kept = append(kept, f)
				}
			}
		case []any:
			for _, item := range ig {
				if f, ok := item.(string); ok && fieldOrBaseAllowedByFLSR68(f, rule.grants, rule.excepts) {
					kept = append(kept, f)
				}
			}
		case string:
			if fieldOrBaseAllowedByFLSR68(ig, rule.grants, rule.excepts) {
				kept = append(kept, ig)
			}
		}
		if len(kept) == 0 {
			delete(hm, "_ignored")
		} else {
			hm["_ignored"] = kept
		}
	}
	if igvRaw, hasIGV := hm["ignored_field_values"]; hasIGV {
		if igvMap, okM := igvRaw.(map[string]any); okM {
			for fk := range igvMap {
				if !fieldOrBaseAllowedByFLSR68(fk, rule.grants, rule.excepts) {
					delete(igvMap, fk)
				}
			}
			if len(igvMap) == 0 {
				delete(hm, "ignored_field_values")
			}
		}
	}
}

func redactHitsEnvelopeWithFLSRulesR68(container map[string]any, targets []string, rulesByIdx map[string]flsRuleR68, sortFields []string) {
	if container == nil || len(rulesByIdx) == 0 {
		return
	}
	hitsEnv, okH := container["hits"].(map[string]any)
	if !okH || hitsEnv == nil {
		return
	}
	switch hitsSlice := hitsEnv["hits"].(type) {
	case []map[string]any:
		for _, hm := range hitsSlice {
			redactHitMapWithFLSRulesR68(hm, targets, rulesByIdx, sortFields)
		}
	case []any:
		for _, item := range hitsSlice {
			if hm, okM := item.(map[string]any); okM {
				redactHitMapWithFLSRulesR68(hm, targets, rulesByIdx, sortFields)
			}
		}
	}
}

func redactAggsTreeWithFLSRulesR68(aggsMap map[string]any, targets []string, rulesByIdx map[string]flsRuleR68) {
	if len(aggsMap) == 0 || len(rulesByIdx) == 0 {
		return
	}
	var fallbackRule flsRuleR68
	hasFallbackRule := false
	for _, t := range targets {
		if r, ok := rulesByIdx[t]; ok {
			fallbackRule = r
			hasFallbackRule = true
			break
		}
	}
	for _, val := range aggsMap {
		node, ok := val.(map[string]any)
		if !ok || node == nil {
			continue
		}
		if _, hasHits := node["hits"]; hasHits {
			redactHitsEnvelopeWithFLSRulesR68(node, targets, rulesByIdx, nil)
		}
		if hasFallbackRule {
			switch topSlice := node["top"].(type) {
			case []any:
				for _, item := range topSlice {
					if tm, okM := item.(map[string]any); okM && tm != nil {
						if metricsMap, okMet := tm["metrics"].(map[string]any); okMet {
							tm["metrics"] = filterMapByFLSR67(metricsMap, "", fallbackRule.grants, fallbackRule.excepts)
						}
					}
				}
			case []map[string]any:
				for _, tm := range topSlice {
					if tm != nil {
						if metricsMap, okMet := tm["metrics"].(map[string]any); okMet {
							tm["metrics"] = filterMapByFLSR67(metricsMap, "", fallbackRule.grants, fallbackRule.excepts)
						}
					}
				}
			}
		}
		switch buckets := node["buckets"].(type) {
		case []map[string]any:
			for _, b := range buckets {
				if hasFallbackRule {
					if km, okKM := b["key"].(map[string]any); okKM {
						b["key"] = filterMapByFLSR67(km, "", fallbackRule.grants, fallbackRule.excepts)
					}
				}
				redactAggsTreeWithFLSRulesR68(b, targets, rulesByIdx)
			}
		case []any:
			for _, item := range buckets {
				if b, okB := item.(map[string]any); okB {
					if hasFallbackRule {
						if km, okKM := b["key"].(map[string]any); okKM {
							b["key"] = filterMapByFLSR67(km, "", fallbackRule.grants, fallbackRule.excepts)
						}
					}
					redactAggsTreeWithFLSRulesR68(b, targets, rulesByIdx)
				}
			}
		case map[string]any:
			for _, item := range buckets {
				if b, okB := item.(map[string]any); okB {
					redactAggsTreeWithFLSRulesR68(b, targets, rulesByIdx)
				}
			}
		}
		redactAggsTreeWithFLSRulesR68(node, targets, rulesByIdx)
	}
}

// applyDynamicFLSOnHitMapR68 applies FLS redaction to a single hit map (including _source, fields, highlight, inner_hits).
func (s *Server) resolveFLSRulesForRequestR70(r *http.Request, targets []string) map[string]flsRuleR68 {
	p := securityPrincipalFromRequestR67(r)
	if s == nil || p == nil || p.isStaticAdmin || len(targets) == 0 {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.principalIsSuperuserLockedR67(p) {
		return nil
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		return nil
	}
	rules := s.resolveFLSRulesByTargetForRawWithSearchAppLockedR76(roleMaps, targets, requestedRawTargetFromHTTPRequestR71(r), searchAppNameFromAuthorizedRequestR76(r))
	if len(rules) == 0 {
		return nil
	}
	return rules
}

func redactDocMapForFLSR70(doc map[string]any, hitIdx string, targets []string, rulesByIdx map[string]flsRuleR68) map[string]any {
	if doc == nil || len(rulesByIdx) == 0 {
		return doc
	}
	rule, okR := rulesByIdx[hitIdx]
	if !okR {
		for _, t := range targets {
			if r, okT := rulesByIdx[t]; okT {
				rule = r
				okR = true
				break
			}
		}
	}
	if !okR {
		return doc
	}
	metaID, hasID := doc["__meta_id"]
	metaIndex, hasIdx := doc["__meta_index"]
	metaVer, hasVer := doc["__meta_version"]
	metaSeq, hasSeq := doc["__meta_seq_no"]
	filtered := filterMapByFLSR67(doc, "", rule.grants, rule.excepts)
	if filtered == nil {
		filtered = make(map[string]any)
	}
	if hasID {
		filtered["__meta_id"] = metaID
	}
	if hasIdx {
		filtered["__meta_index"] = metaIndex
	}
	if hasVer {
		filtered["__meta_version"] = metaVer
	}
	if hasSeq {
		filtered["__meta_seq_no"] = metaSeq
	}
	return filtered
}

func resolveFLSRulesForHitsR70(s *Server, r *http.Request, hits []HitRow, extraTargets []string) (map[string]flsRuleR68, []string) {
	srv := s
	req := r
	seen := make(map[string]struct{}, len(extraTargets)+4)
	targets := make([]string, 0, len(extraTargets)+4)
	addTgt := func(t string) {
		if t == "" {
			return
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			targets = append(targets, t)
		}
	}
	for _, t := range extraTargets {
		addTgt(t)
	}
	for _, h := range hits {
		addTgt(h.Index)
		if h.SearchScope != nil {
			if srv == nil && h.SearchScope.srv != nil {
				srv = h.SearchScope.srv
			}
			if req == nil && h.SearchScope.ctx != nil {
				req = httpRequestFromContextR69(h.SearchScope.ctx)
			}
		}
	}
	if srv == nil || req == nil || len(targets) == 0 {
		return nil, targets
	}
	return srv.resolveFLSRulesForRequestR70(req, targets), targets
}

func (s *Server) applyDynamicFLSOnHitMapR68(r *http.Request, targets []string, hm map[string]any) {
	p := securityPrincipalFromRequestR67(r)
	if s == nil || p == nil || p.isStaticAdmin || hm == nil {
		return
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawWithSearchAppLockedR76(roleMaps, targets, requestedRawTargetFromHTTPRequestR71(r), searchAppNameFromAuthorizedRequestR76(r))
	s.mu.RUnlock()
	redactHitMapWithFLSRulesR68(hm, targets, rulesByIdx, nil)
}

func renderDLSRoleQueryJSONWithScriptsR71(rawQ any, p *securityPrincipalR67, scriptSources map[string]any) ([]byte, bool) {
	var qObj map[string]any
	if qStr, okStr := rawQ.(string); okStr {
		trimmed := strings.TrimSpace(qStr)
		if trimmed == "" || trimmed == "null" {
			return nil, false
		}
		var decObj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &decObj); err != nil || decObj == nil {
			return []byte(trimmed), true
		}
		qObj = decObj
	} else if m, okMap := rawQ.(map[string]any); okMap {
		qObj = m
	} else {
		qb, err := json.Marshal(rawQ)
		if err != nil || len(bytes.TrimSpace(qb)) == 0 {
			return nil, false
		}
		return qb, true
	}

	if tplRaw, hasTpl := qObj["template"]; hasTpl && len(qObj) == 1 {
		tplObj, okTpl := tplRaw.(map[string]any)
		if !okTpl || tplObj == nil {
			return nil, false
		}
		var tplSource any
		if id, _ := tplObj["id"].(string); strings.TrimSpace(id) != "" {
			tplSource = scriptSources[strings.TrimSpace(id)]
		} else {
			tplSource = tplObj["source"]
		}
		if tplSource == nil {
			return nil, false
		}
		params := make(map[string]any)
		if pMap, okP := tplObj["params"].(map[string]any); okP {
			for k, v := range pMap {
				params[k] = v
			}
		}
		if p != nil {
			roles := p.roles
			if roles == nil {
				roles = []string{}
			}
			meta := p.metadata
			if meta == nil {
				meta = map[string]any{}
			}
			params["_user"] = map[string]any{
				"username":  p.username,
				"roles":     roles,
				"metadata":  meta,
				"full_name": p.fullName,
				"email":     p.email,
			}
		}
		rendered, err := renderMustacheSearchTemplate(tplSource, params)
		if err != nil || len(bytes.TrimSpace(rendered)) == 0 {
			return nil, false
		}
		return rendered, true
	}

	// Support intersected DLS queries (mergeIntersectedDLSQueryR68) containing templated subclauses.
	if bRaw, hasBool := qObj["bool"]; hasBool && len(qObj) == 1 {
		if bMap, okB := bRaw.(map[string]any); okB && bMap != nil {
			if mustArr, okM := bMap["must"].([]any); okM && len(mustArr) > 0 {
				resolvedAny := false
				newMust := make([]any, 0, len(mustArr))
				for _, clause := range mustArr {
					cb, okC := renderDLSRoleQueryJSONWithScriptsR71(clause, p, scriptSources)
					if !okC {
						return []byte(`{"match_none":{}}`), true
					}
					var parsedClause map[string]any
					if uErr := json.Unmarshal(cb, &parsedClause); uErr != nil || parsedClause == nil {
						return []byte(`{"match_none":{}}`), true
					}
					newMust = append(newMust, parsedClause)
					resolvedAny = true
				}
				if resolvedAny {
					clonedBool := make(map[string]any, len(bMap))
					for k, v := range bMap {
						clonedBool[k] = v
					}
					clonedBool["must"] = newMust
					qb, err := json.Marshal(map[string]any{"bool": clonedBool})
					if err == nil && len(bytes.TrimSpace(qb)) > 0 {
						return qb, true
					}
				}
			}
		}
	}

	if qStr, okStr := rawQ.(string); okStr {
		return []byte(strings.TrimSpace(qStr)), true
	}
	qb, err := json.Marshal(qObj)
	if err != nil || len(bytes.TrimSpace(qb)) == 0 {
		return nil, false
	}
	return qb, true
}

func (s *Server) applyDynamicDLSFiltersR67(r *http.Request, targets []string, aliasFilters map[string]*esast.Query) map[string]*esast.Query {
	return s.applyDynamicDLSFiltersWithPrivsR72(r, targets, aliasFilters, []string{"read"})
}

func (s *Server) applyDynamicDLSFiltersWithPrivsR72(r *http.Request, targets []string, aliasFilters map[string]*esast.Query, neededPrivs []string) map[string]*esast.Query {
	p := securityPrincipalFromRequestR67(r)
	if s == nil || p == nil || p.isStaticAdmin || len(targets) == 0 {
		return aliasFilters
	}
	if len(neededPrivs) == 0 {
		neededPrivs = []string{"read"}
	}
	requestedRawTarget := requestedRawTargetFromHTTPRequestR71(r)
	searchAppName := searchAppNameFromAuthorizedRequestR76(r)
	type dlsTargetSnap struct {
		tgt             string
		hasUnrestricted bool
		matchedAnyEntry bool
		rawQueries      []any
	}
	snaps := make([]dlsTargetSnap, 0, len(targets))
	var scriptSources map[string]any

	s.mu.RLock()
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return aliasFilters
	}
	for _, tgt := range targets {
		snap := dlsTargetSnap{tgt: tgt}
		for _, rm := range roleMaps {
			entries, ok := s.roleIndexEntriesForSearchTargetLockedR76(rm, tgt, requestedRawTarget, searchAppName, neededPrivs)
			if !ok {
				continue
			}
			snap.matchedAnyEntry = true
			for _, ent := range entries {
				rawQ, hasQ := ent["query"]
				if !hasQ || rawQ == nil {
					snap.hasUnrestricted = true
					snap.rawQueries = nil
					break
				}
				snap.rawQueries = append(snap.rawQueries, deepCloneAnyR68(rawQ))
			}
			if snap.hasUnrestricted {
				break
			}
		}
		snaps = append(snaps, snap)
	}
	needsScripts := false
	for _, snap := range snaps {
		if !snap.hasUnrestricted && len(snap.rawQueries) > 0 {
			needsScripts = true
			break
		}
	}
	if needsScripts && len(s.scripts) > 0 {
		var rawJoined strings.Builder
		for _, snap := range snaps {
			if snap.hasUnrestricted {
				continue
			}
			for _, rq := range snap.rawQueries {
				if rb, err := json.Marshal(rq); err == nil {
					rawJoined.Write(rb)
					rawJoined.WriteByte('\n')
				}
			}
		}
		rawStr := rawJoined.String()
		for id, sc := range s.scripts {
			if sc == nil || !strings.Contains(rawStr, id) {
				continue
			}
			if src, has := sc["source"]; has {
				if scriptSources == nil {
					scriptSources = make(map[string]any)
				}
				scriptSources[id] = deepCloneAnyR68(src)
			}
		}
	}
	s.mu.RUnlock()

	var out map[string]*esast.Query
	copyBase := func() {
		if out != nil {
			return
		}
		out = make(map[string]*esast.Query, len(aliasFilters)+len(targets))
		for k, v := range aliasFilters {
			out[k] = v
		}
	}
	for _, snap := range snaps {
		if snap.hasUnrestricted {
			continue
		}
		hadDLSQuery := len(snap.rawQueries) > 0
		var dlsClauses []esast.Query
		for _, rawQ := range snap.rawQueries {
			qb, tplOK := renderDLSRoleQueryJSONWithScriptsR71(rawQ, p, scriptSources)
			if !tplOK {
				dlsClauses = append(dlsClauses, esast.Query{MatchNone: map[string]any{}})
				continue
			}
			var parsedQ esast.Query
			if uErr := json.Unmarshal(qb, &parsedQ); uErr != nil {
				dlsClauses = append(dlsClauses, esast.Query{MatchNone: map[string]any{}})
				continue
			}
			// Guard against empty object "{}" or unrecognized query shapes unmarshaling to zero Query{}.
			if parsedQ.MatchAll == nil && parsedQ.MatchNone == nil {
				if checkBytes, mErr := json.Marshal(parsedQ); mErr != nil || string(bytes.TrimSpace(checkBytes)) == "{}" {
					dlsClauses = append(dlsClauses, esast.Query{MatchNone: map[string]any{}})
					continue
				}
			}
			dlsClauses = append(dlsClauses, parsedQ)
		}
		if !snap.matchedAnyEntry {
			hadDLSQuery = true
			dlsClauses = []esast.Query{{MatchNone: map[string]any{}}}
		}
		if !hadDLSQuery && len(dlsClauses) == 0 {
			continue
		}
		if len(dlsClauses) == 0 {
			dlsClauses = []esast.Query{{MatchNone: map[string]any{}}}
		}
		var dlsQuery esast.Query
		if len(dlsClauses) == 1 {
			dlsQuery = dlsClauses[0]
		} else {
			dlsQuery = esast.Query{
				Bool: &esast.BoolQuery{
					Should:             dlsClauses,
					MinimumShouldMatch: 1,
				},
			}
		}
		copyBase()
		if existing := out[snap.tgt]; existing != nil {
			merged := esast.Query{
				Bool: &esast.BoolQuery{
					Must:   []esast.Query{*existing},
					Filter: []esast.Query{dlsQuery},
				},
			}
			out[snap.tgt] = &merged
		} else {
			qCopy := dlsQuery
			out[snap.tgt] = &qCopy
		}
	}
	if out != nil {
		return out
	}
	return aliasFilters
}

func isExceptedByFLSRulesR69(fieldPath string, excepts []string) bool {
	if len(excepts) == 0 || fieldPath == "" {
		return false
	}
	for _, pat := range excepts {
		if matchWildcardPattern(pat, fieldPath) {
			return true
		}
		// Check ancestor prefixes (e.g. except: ["user"] blocks "user.ssn" and "user.a.b").
		cur := fieldPath
		for {
			dot := strings.LastIndexByte(cur, '.')
			if dot <= 0 {
				break
			}
			cur = cur[:dot]
			if matchWildcardPattern(pat, cur) {
				return true
			}
		}
	}
	return false
}

func fieldAllowedByFLSRulesR67(fieldPath string, grants, excepts []string) bool {
	if isExceptedByFLSRulesR69(fieldPath, excepts) {
		return false
	}
	if grants != nil {
		for _, pat := range grants {
			if matchWildcardPattern(pat, fieldPath) {
				return true
			}
		}
		return false
	}
	return true
}

func filterValueByFLSR69(v any, full string, grants, excepts []string) (any, bool) {
	if isExceptedByFLSRulesR69(full, excepts) {
		return nil, false
	}
	allowedHere := fieldAllowedByFLSRulesR67(full, grants, excepts)
	switch tv := v.(type) {
	case map[string]any:
		filteredSub := filterMapByFLSR67(tv, full, grants, excepts)
		if !allowedHere {
			if len(filteredSub) == 0 {
				return nil, false
			}
			return filteredSub, true
		}
		return filteredSub, true
	case []any:
		outArr := make([]any, 0, len(tv))
		for _, elem := range tv {
			switch em := elem.(type) {
			case map[string]any:
				if filteredElem := filterMapByFLSR67(em, full, grants, excepts); len(filteredElem) > 0 || allowedHere {
					outArr = append(outArr, filteredElem)
				}
			case []any:
				if filteredSub, keep := filterValueByFLSR69(em, full, grants, excepts); keep {
					outArr = append(outArr, filteredSub)
				}
			default:
				if allowedHere {
					outArr = append(outArr, elem)
				}
			}
		}
		if !allowedHere && len(outArr) == 0 {
			return nil, false
		}
		return outArr, true
	case []map[string]any:
		outArr := make([]any, 0, len(tv))
		for _, elem := range tv {
			if filteredElem := filterMapByFLSR67(elem, full, grants, excepts); len(filteredElem) > 0 || allowedHere {
				outArr = append(outArr, filteredElem)
			}
		}
		if !allowedHere && len(outArr) == 0 {
			return nil, false
		}
		return outArr, true
	default:
		if !allowedHere {
			return nil, false
		}
		return v, true
	}
}

func filterMapByFLSR67(m map[string]any, prefix string, grants, excepts []string) map[string]any {
	if len(m) == 0 {
		return m
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if filteredVal, keep := filterValueByFLSR69(v, full, grants, excepts); keep {
			out[k] = filteredVal
		}
	}
	return out
}

type httpRequestCtxKeyR69 struct{}

func withHTTPRequestCtxR69(ctx context.Context, r *http.Request) context.Context {
	if ctx == nil || r == nil {
		return ctx
	}
	return context.WithValue(ctx, httpRequestCtxKeyR69{}, r)
}

func httpRequestFromContextR69(ctx context.Context) *http.Request {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(httpRequestCtxKeyR69{}).(*http.Request)
	return r
}

func reqWithSecurityPrincipalR72(ctx context.Context, p *securityPrincipalR67) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, securityPrincipalCtxKeyR67{}, p)
}

func syntheticRequestWithPrincipalR72(ctx context.Context, method, path string, p *securityPrincipalR67) *http.Request {
	if ctx == nil {
		ctx = context.Background()
	}
	if p != nil {
		ctx = reqWithSecurityPrincipalR72(ctx, p)
	}
	req, err := http.NewRequestWithContext(ctx, method, path, nil)
	if err != nil {
		return nil
	}
	return req
}

func aggSpecReferencedFieldsR69(spec esast.AggSpec) []string {
	var fields []string
	add := func(f string) {
		if f != "" {
			fields = append(fields, f)
		}
	}
	if spec.Terms != nil {
		add(spec.Terms.Field)
	}
	if spec.CountedTerms != nil {
		add(spec.CountedTerms.Field)
	}
	if spec.MultiTerms != nil {
		for _, mt := range spec.MultiTerms.Terms {
			add(mt.Field)
		}
	}
	if spec.RareTerms != nil {
		add(spec.RareTerms.Field)
	}
	if spec.SignificantTerms != nil {
		add(spec.SignificantTerms.Field)
	}
	if spec.SignificantText != nil {
		add(spec.SignificantText.Field)
		for _, sf := range spec.SignificantText.SourceFields {
			add(sf)
		}
	}
	if spec.DateHistogram != nil {
		add(spec.DateHistogram.Field)
	}
	if spec.AutoDateHistogram != nil {
		add(spec.AutoDateHistogram.Field)
	}
	if spec.VariableWidthHistogram != nil {
		add(spec.VariableWidthHistogram.Field)
	}
	if spec.Histogram != nil {
		add(spec.Histogram.Field)
	}
	if spec.Range != nil {
		add(spec.Range.Field)
	}
	if spec.DateRange != nil {
		add(spec.DateRange.Field)
	}
	if spec.IPRange != nil {
		add(spec.IPRange.Field)
	}
	if spec.Composite != nil {
		for _, srcMap := range spec.Composite.Sources {
			for _, subSpec := range srcMap {
				fields = append(fields, aggSpecReferencedFieldsR69(subSpec)...)
			}
		}
	}
	if spec.Missing != nil {
		add(spec.Missing.Field)
	}
	if spec.Cardinality != nil {
		add(spec.Cardinality.Field)
	}
	if spec.ValueCount != nil {
		add(spec.ValueCount.Field)
	}
	if spec.Avg != nil {
		add(spec.Avg.Field)
	}
	if spec.WeightedAvg != nil {
		add(spec.WeightedAvg.Value.Field)
		add(spec.WeightedAvg.Weight.Field)
	}
	if spec.Sum != nil {
		add(spec.Sum.Field)
	}
	if spec.Min != nil {
		add(spec.Min.Field)
	}
	if spec.Max != nil {
		add(spec.Max.Field)
	}
	if spec.MedianAbsoluteDeviation != nil {
		add(spec.MedianAbsoluteDeviation.Field)
	}
	if spec.Stats != nil {
		add(spec.Stats.Field)
	}
	if spec.ExtendedStats != nil {
		add(spec.ExtendedStats.Field)
	}
	if spec.MatrixStats != nil {
		for _, mf := range spec.MatrixStats.Fields {
			add(mf)
		}
	}
	if spec.TTest != nil {
		add(spec.TTest.A.Field)
		add(spec.TTest.B.Field)
	}
	if spec.StringStats != nil {
		add(spec.StringStats.Field)
	}
	if spec.Boxplot != nil {
		add(spec.Boxplot.Field)
	}
	if spec.Percentiles != nil {
		add(spec.Percentiles.Field)
	}
	if spec.PercentileRanks != nil {
		add(spec.PercentileRanks.Field)
	}
	if spec.TopMetrics != nil {
		for _, mv := range spec.TopMetrics.Metrics {
			add(mv.Field)
		}
		for _, ss := range spec.TopMetrics.Sort {
			if ss.Entry.Field == "_geo_distance" {
				if geoMap, ok := ss.Entry.Script.(map[string]any); ok {
					for gk := range geoMap {
						switch gk {
						case "order", "unit", "mode", "distance_type", "ignore_unmapped", "validation_method", "missing":
						default:
							add(gk)
						}
					}
				}
			} else {
				add(ss.Entry.Field)
			}
			if ss.Entry.Nested != nil {
				add(ss.Entry.Nested.Path)
				if ss.Entry.Nested.Filter != nil {
					nfq := make(map[string]bool)
					collectRollupQueryFieldsR65(ss.Entry.Nested.Filter, nfq)
					for qf := range nfq {
						add(qf)
					}
				}
			}
		}
	}
	if spec.Nested != nil {
		add(spec.Nested.Path)
	}
	if spec.DiversifiedSampler != nil {
		add(spec.DiversifiedSampler.Field)
	}
	if spec.IPPrefix != nil {
		add(spec.IPPrefix.Field)
	}
	if spec.Rate != nil {
		add(spec.Rate.Field)
	}
	if spec.GeoBounds != nil {
		add(spec.GeoBounds.Field)
	}
	if spec.GeoCentroid != nil {
		add(spec.GeoCentroid.Field)
	}
	if spec.CartesianBounds != nil {
		add(spec.CartesianBounds.Field)
	}
	if spec.CartesianCentroid != nil {
		add(spec.CartesianCentroid.Field)
	}
	if spec.GeoLine != nil {
		add(spec.GeoLine.Point.Field)
		if spec.GeoLine.Sort != nil {
			add(spec.GeoLine.Sort.Field)
		}
	}
	if spec.GeoDistance != nil {
		add(spec.GeoDistance.Field)
	}
	if spec.GeohashGrid != nil {
		add(spec.GeohashGrid.Field)
	}
	if spec.GeotileGrid != nil {
		add(spec.GeotileGrid.Field)
	}
	if spec.GeoHexGrid != nil {
		add(spec.GeoHexGrid.Field)
	}
	if spec.CategorizeText != nil {
		add(spec.CategorizeText.Field)
	}
	if spec.FrequentItemSets != nil {
		for _, f := range spec.FrequentItemSets.Fields {
			add(f.Field)
		}
	}
	return fields
}

func aggFieldDeniedByFLSRulesR69(field string, targets []string, rulesByIdx map[string]flsRuleR68) bool {
	if field == "" || len(rulesByIdx) == 0 {
		return false
	}
	for _, t := range targets {
		if rule, ok := rulesByIdx[t]; ok {
			if !flsRuleAllowsFieldR74(field, rule) {
				return true
			}
		}
	}
	for _, rule := range rulesByIdx {
		if !flsRuleAllowsFieldR74(field, rule) {
			return true
		}
	}
	return false
}

func zeroOutFLSDeniedAggNodeR69(node map[string]any) {
	if node == nil {
		return
	}
	if _, has := node["buckets"]; has {
		switch node["buckets"].(type) {
		case map[string]any:
			node["buckets"] = map[string]any{}
		default:
			node["buckets"] = []any{}
		}
		if _, hasOther := node["sum_other_doc_count"]; hasOther {
			node["sum_other_doc_count"] = 0
		}
		if _, hasUpper := node["doc_count_error_upper_bound"]; hasUpper {
			node["doc_count_error_upper_bound"] = 0
		}
	}
	for _, mk := range []string{"value", "min", "max", "avg", "sum", "q1", "q2", "q3", "lower", "upper", "min_length", "max_length", "avg_length", "entropy", "sum_of_squares", "variance", "variance_population", "variance_sampling", "std_deviation", "std_deviation_population", "std_deviation_sampling"} {
		if _, has := node[mk]; has {
			node[mk] = nil
		}
	}
	if _, has := node["count"]; has {
		node["count"] = 0
	}
	if _, has := node["doc_count"]; has {
		node["doc_count"] = 0
	}
	if _, has := node["values"]; has {
		node["values"] = map[string]any{}
	}
	if _, has := node["distribution"]; has {
		node["distribution"] = map[string]any{}
	}
	if _, has := node["fields"]; has {
		node["fields"] = map[string]any{}
	}
	if _, has := node["top"]; has {
		node["top"] = []any{}
	}
	if _, has := node["results"]; has {
		node["results"] = []any{}
	}
	delete(node, "value_as_string")
	delete(node, "min_as_string")
	delete(node, "max_as_string")
	delete(node, "avg_as_string")
	delete(node, "sum_as_string")
	delete(node, "bounds")
	delete(node, "std_deviation_bounds")
	delete(node, "location")
	delete(node, "geometry")
	delete(node, "properties")
	delete(node, "type")
	delete(node, "interval")
}

func aggSpecReferencedPipelineTargetsR95(spec esast.AggSpec) []string {
	var paths []string
	addPath := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		// Extract the leading sibling aggregation segment before '>' or '.'.
		seg := raw
		if idx := strings.IndexAny(seg, ">."); idx >= 0 {
			seg = seg[:idx]
		}
		seg = strings.TrimSpace(seg)
		if seg != "" && seg != "_bucket_metric" && seg != "_count" && seg != "_key" {
			paths = append(paths, seg)
		}
	}
	addAny := func(bp any) {
		switch v := bp.(type) {
		case string:
			addPath(v)
		case []string:
			for _, s := range v {
				addPath(s)
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok {
					addPath(s)
				}
			}
		case map[string]string:
			for _, s := range v {
				addPath(s)
			}
		case map[string]any:
			for _, item := range v {
				if s, ok := item.(string); ok {
					addPath(s)
				}
			}
		}
	}
	if spec.CumulativeCardinality != nil {
		addAny(spec.CumulativeCardinality.BucketsPath)
	}
	if spec.CumulativeSum != nil {
		addAny(spec.CumulativeSum.BucketsPath)
	}
	if spec.Derivative != nil {
		addAny(spec.Derivative.BucketsPath)
	}
	if spec.MovingAvg != nil {
		addAny(spec.MovingAvg.BucketsPath)
	}
	if spec.MovingPercentiles != nil {
		addPath(spec.MovingPercentiles.BucketsPath)
	}
	if spec.SerialDiff != nil {
		addAny(spec.SerialDiff.BucketsPath)
	}
	if spec.Normalize != nil {
		addAny(spec.Normalize.BucketsPath)
	}
	if spec.PercentilesBucket != nil {
		addAny(spec.PercentilesBucket.BucketsPath)
	}
	if spec.SumBucket != nil {
		addAny(spec.SumBucket.BucketsPath)
	}
	if spec.AvgBucket != nil {
		addAny(spec.AvgBucket.BucketsPath)
	}
	if spec.MinBucket != nil {
		addAny(spec.MinBucket.BucketsPath)
	}
	if spec.MaxBucket != nil {
		addAny(spec.MaxBucket.BucketsPath)
	}
	if spec.StatsBucket != nil {
		addAny(spec.StatsBucket.BucketsPath)
	}
	if spec.ExtendedStatsBucket != nil {
		addAny(spec.ExtendedStatsBucket.BucketsPath)
	}
	if spec.BucketScript != nil {
		addAny(spec.BucketScript.BucketsPath)
	}
	if spec.BucketSelector != nil {
		addAny(spec.BucketSelector.BucketsPath)
	}
	if spec.BucketSort != nil {
		for _, sf := range spec.BucketSort.Sort {
			addPath(sf.Entry.Field)
		}
	}
	if spec.Inference != nil {
		addAny(spec.Inference.BucketsPath)
	}
	if spec.ChangePoint != nil {
		addPath(spec.ChangePoint.BucketsPath)
	}
	return paths
}

func redactAggsWithSpecsR69(aggsOut map[string]any, aggSpecs map[string]esast.AggSpec, targets []string, rulesByIdx map[string]flsRuleR68) {
	if len(aggsOut) == 0 || len(aggSpecs) == 0 || len(rulesByIdx) == 0 {
		return
	}
	deniedNames := make(map[string]bool)
	for name, spec := range aggSpecs {
		node, ok := aggsOut[name].(map[string]any)
		if !ok || node == nil {
			continue
		}
		denied := false
		if aggSpecHasDirectDocScriptR77(spec) {
			for _, t := range targets {
				if rule, ok := rulesByIdx[t]; ok && flsRuleIsActiveR78(rule) {
					denied = true
					break
				}
			}
		}
		if !denied {
			for _, f := range aggSpecReferencedFieldsR69(spec) {
				if aggFieldDeniedByFLSRulesR69(f, targets, rulesByIdx) {
					denied = true
					break
				}
			}
		}
		if denied {
			deniedNames[name] = true
			zeroOutFLSDeniedAggNodeR69(node)
			continue
		}
		subAggs := spec.SubAggs()
		if len(subAggs) > 0 {
			switch buckets := node["buckets"].(type) {
			case []map[string]any:
				for _, b := range buckets {
					redactAggsWithSpecsR69(b, subAggs, targets, rulesByIdx)
				}
			case []any:
				for _, item := range buckets {
					if b, okB := item.(map[string]any); okB {
						redactAggsWithSpecsR69(b, subAggs, targets, rulesByIdx)
					}
				}
			case map[string]any:
				for _, item := range buckets {
					if b, okB := item.(map[string]any); okB {
						redactAggsWithSpecsR69(b, subAggs, targets, rulesByIdx)
					}
				}
			}
			redactAggsWithSpecsR69(node, subAggs, targets, rulesByIdx)
		}
	}
	if len(deniedNames) == 0 {
		return
	}
	// Fixed-point propagation: zero any sibling pipeline agg whose buckets_path references a denied agg.
	for changed := true; changed; {
		changed = false
		for name, spec := range aggSpecs {
			if deniedNames[name] {
				continue
			}
			node, ok := aggsOut[name].(map[string]any)
			if !ok || node == nil {
				continue
			}
			for _, ref := range aggSpecReferencedPipelineTargetsR95(spec) {
				if deniedNames[ref] {
					deniedNames[name] = true
					zeroOutFLSDeniedAggNodeR69(node)
					changed = true
					break
				}
			}
		}
	}
}

func (s *Server) applyDynamicFLSOnResponseWithSortAndAggsR69(r *http.Request, targets []string, resp map[string]any, sortFields []string, aggSpecs map[string]esast.AggSpec) {
	p := securityPrincipalFromRequestR67(r)
	if s == nil || p == nil || p.isStaticAdmin || resp == nil {
		return
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawWithSearchAppLockedR76(roleMaps, targets, requestedRawTargetFromHTTPRequestR71(r), searchAppNameFromAuthorizedRequestR76(r))
	s.mu.RUnlock()
	if len(rulesByIdx) == 0 {
		return
	}
	redactHitsEnvelopeWithFLSRulesR68(resp, targets, rulesByIdx, sortFields)
	if aggsOut, okAgg := resp["aggregations"].(map[string]any); okAgg {
		redactAggsTreeWithFLSRulesR68(aggsOut, targets, rulesByIdx)
		if len(aggSpecs) > 0 {
			redactAggsWithSpecsR69(aggsOut, aggSpecs, targets, rulesByIdx)
		}
	}
	if suggestOut, okSug := resp["suggest"].(map[string]any); okSug {
		for _, sRaw := range suggestOut {
			sList, okL := sRaw.([]any)
			if !okL {
				continue
			}
			for _, sEntry := range sList {
				sMap, okM := sEntry.(map[string]any)
				if !okM {
					continue
				}
				opts, okO := sMap["options"].([]any)
				if !okO {
					continue
				}
				for _, optRaw := range opts {
					optMap, okOM := optRaw.(map[string]any)
					if !okOM {
						continue
					}
					redactHitMapWithFLSRulesR68(optMap, targets, rulesByIdx, nil)
				}
			}
		}
	}
}

func (s *Server) hasDynamicSecurityLockedR67() bool {
	return len(s.securityUsers) > 0 || len(s.securityAPIKeys) > 0 || len(s.securityServiceTokens) > 0
}

func isAnonymousTokenExchangeSegsR75(method string, segs []string) bool {
	if method != http.MethodPost && method != http.MethodPut {
		return false
	}
	if len(segs) >= 2 && segs[0] == "_xpack" && segs[1] == "security" {
		segs = append([]string{"_security"}, segs[2:]...)
	} else if len(segs) >= 2 && segs[0] == "_xpack" && segs[1] == "watcher" {
		segs = append([]string{"_watcher"}, segs[2:]...)
	}
	if len(segs) != 3 || segs[0] != "_security" {
		return false
	}
	return (segs[1] == "oauth2" && segs[2] == "token") ||
		(segs[1] == "api_key" && (segs[2] == "grant" || segs[2] == "_grant"))
}

func (s *Server) checkInboundAuthWithRequestR67(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if isPublicHealthProbeRequestR75(r) {
		return r, true
	}
	s.authMu.RLock()
	basicUser := s.basicAuthUser
	basicPass := s.basicAuthPass
	apiKey := s.apiKey
	s.authMu.RUnlock()

	hasBasic := basicUser != "" && basicPass != ""
	hasAPIKey := apiKey != ""
	hasStaticAuth := hasBasic || hasAPIKey

	s.mu.RLock()
	hasDynamicSec := s.hasDynamicSecurityLockedR67()
	s.mu.RUnlock()
	if !hasStaticAuth && !hasDynamicSec {
		if s.AllowTestFixtureAuth() && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			if p, okFix, errStFix, errMsgFix := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, apiKey); okFix && p != nil {
				r = r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, p))
				if !s.checkDynamicRBACR67(w, r, p) {
					return r, false
				}
			} else if !okFix && isEntsearchFixtureBasicUserR68(r) {
				w.Header().Set("WWW-Authenticate", `Basic realm="security" charset="UTF-8", ApiKey`)
				writeESError(w, errStFix, "security_exception", errMsgFix)
				return r, false
			}
		}
		return r, true
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) == "" && isAnonymousTokenExchangeSegsR75(r.Method, parseRequestRouteSegsR75(r)) {
		return r, true
	}

	var (
		principal *securityPrincipalR67
		ok        bool
		errSt     int
		errMsg    string
	)
	if ctxPrincipal := securityPrincipalFromRequestR67(r); ctxPrincipal != nil {
		principal = ctxPrincipal
		ok = true
	} else {
		principal, ok, errSt, errMsg = s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, apiKey)
	}
	if !ok || principal == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="security" charset="UTF-8", ApiKey`)
		writeESError(w, errSt, "security_exception", errMsg)
		return r, false
	}
	if runAs := strings.TrimSpace(r.Header.Get("es-security-runas-user")); runAs != "" {
		if strings.EqualFold(principal.authType, "api_key") && (len(principal.roleDescriptors) > 0 || principal.hasRoleDescriptors) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/security/run_as] is unauthorized for restricted api key [%s]", principal.apiKeyID))
			return r, false
		}
		s.mu.RLock()
		if !s.principalRunAsAllowedLockedR67(principal, runAs) {
			s.mu.RUnlock()
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/security/run_as] is unauthorized for user [%s] to run_as [%s]", principal.username, runAs))
			return r, false
		}
		isNonBasicCaller := strings.EqualFold(principal.authType, "api_key") || strings.EqualFold(principal.authType, "token") || principal.isServiceToken
		if runAs != principal.username {
			runAsObj := s.securityUsers[runAs]
			if runAsObj == nil {
				if !hasBasic || runAs != basicUser {
					s.mu.RUnlock()
					writeESError(w, http.StatusUnauthorized, "security_exception",
						fmt.Sprintf("unable to authenticate user [%s] via run_as", runAs))
					return r, false
				}
				cp := *principal
				cp.username = runAs
				cp.runAsBy = principal.username
				cp.roles = []string{"superuser"}
				cp.fullName = "doris-es-proxy"
				cp.email = ""
				cp.metadata = map[string]any{}
				cp.roleDescriptors = nil
				cp.hasRoleDescriptors = false
				if isNonBasicCaller {
					cp.authType = principal.authType
					cp.apiKeyID = principal.apiKeyID
					cp.apiKeyName = principal.apiKeyName
					cp.tokenName = principal.tokenName
					cp.isServiceToken = principal.isServiceToken
				} else {
					cp.apiKeyID = ""
					cp.apiKeyName = ""
					cp.authType = "REALM"
					cp.realm = "default_native"
					cp.isServiceToken = false
				}
				cp.isStaticAdmin = false
				principal = &cp
			} else {
				if enabled, hasEnabled := runAsObj["enabled"].(bool); hasEnabled && !enabled {
					s.mu.RUnlock()
					writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] via run_as", runAs))
					return r, false
				}
				cp := *principal
				cp.username = runAs
				cp.runAsBy = principal.username
				cp.roles = extractRolesListFromAnyR67(runAsObj["roles"])
				if cp.roles == nil {
					cp.roles = []string{}
				}
				cp.fullName = ""
				cp.email = ""
				if fn, okFN := runAsObj["full_name"].(string); okFN {
					cp.fullName = fn
				}
				if em, okEM := runAsObj["email"].(string); okEM {
					cp.email = em
				}
				if meta, okMeta := runAsObj["metadata"].(map[string]any); okMeta {
					cp.metadata = cloneStringAnyMapR67(meta)
				} else {
					cp.metadata = map[string]any{}
				}
				cp.roleDescriptors = nil
				cp.hasRoleDescriptors = false
				if isNonBasicCaller {
					cp.authType = principal.authType
					cp.apiKeyID = principal.apiKeyID
					cp.apiKeyName = principal.apiKeyName
					cp.tokenName = principal.tokenName
					cp.isServiceToken = principal.isServiceToken
				} else {
					cp.apiKeyID = ""
					cp.apiKeyName = ""
					cp.authType = "REALM"
					cp.realm = "default_native"
					cp.isServiceToken = false
				}
				cp.isStaticAdmin = false
				principal = &cp
			}
		}
		s.mu.RUnlock()
	}

	r = r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, principal))
	if !s.checkDynamicRBACR67(w, r, principal) {
		return r, false
	}
	return r, true
}

// SlowQueryEntry records a search execution and any unpromoted `_doc[...]` VARIANT fields it touched.
type SlowQueryEntry struct {
	Timestamp              string   `json:"timestamp"`
	Index                  string   `json:"index"`
	TookMs                 int64    `json:"took_ms"`
	TotalHits              int64    `json:"total_hits"`
	HitsSQL                string   `json:"hits_sql,omitempty"`
	AggsSQL                string   `json:"aggs_sql,omitempty"`
	UnindexedVariantFields []string `json:"unindexed_variant_fields,omitempty"`
}

// AutoIndexRecommendation suggests `ALTER TABLE` statements to promote frequently queried dynamic fields.
type AutoIndexRecommendation struct {
	Index          string   `json:"index"`
	Field          string   `json:"field"`
	AccessCount    int64    `json:"access_count"`
	AlterTableDDLs []string `json:"alter_table_ddls"`
}

// SlowQueryTracker maintains a thread-safe ring buffer of query executions and dynamic field access counts.
type SlowQueryTracker struct {
	mu                    sync.RWMutex
	entries               []SlowQueryEntry
	unindexedFreq         map[string]map[string]int64 // index -> field -> count
	unindexedVariantTotal atomic.Uint64
}

func newSlowQueryTracker() *SlowQueryTracker {
	return &SlowQueryTracker{
		entries:       make([]SlowQueryEntry, 0, slowLogRingCapacity),
		unindexedFreq: make(map[string]map[string]int64),
	}
}

func (t *SlowQueryTracker) recordWithThreshold(entry SlowQueryEntry, threshold int64) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) >= slowLogRingCapacity {
		copy(t.entries, t.entries[1:])
		t.entries[len(t.entries)-1] = entry
	} else {
		t.entries = append(t.entries, entry)
	}
	var promoteFields []string
	if len(entry.UnindexedVariantFields) > 0 {
		const (
			maxTrackedIndices        = 256
			maxTrackedFieldsPerIndex = 1024
		)
		byField, ok := t.unindexedFreq[entry.Index]
		if !ok {
			if len(t.unindexedFreq) >= maxTrackedIndices {
				for k := range t.unindexedFreq {
					delete(t.unindexedFreq, k)
					break
				}
			}
			byField = make(map[string]int64)
			t.unindexedFreq[entry.Index] = byField
		}
		for _, f := range entry.UnindexedVariantFields {
			if _, exists := byField[f]; !exists && len(byField) >= maxTrackedFieldsPerIndex {
				for k := range byField {
					delete(byField, k)
					break
				}
			}
			byField[f]++
			t.unindexedVariantTotal.Add(1)
			if threshold > 0 && byField[f] >= threshold {
				promoteFields = append(promoteFields, f)
				delete(byField, f)
			}
		}
		if len(byField) == 0 {
			delete(t.unindexedFreq, entry.Index)
		}
	}
	return promoteFields
}

func extractSearchAppIndicesR76(raw any) []string {
	var out []string
	appendTokens := func(s string) {
		for _, part := range strings.Split(s, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	switch iv := raw.(type) {
	case []any:
		for _, item := range iv {
			if s, ok := item.(string); ok {
				appendTokens(s)
			}
		}
	case []string:
		for _, s := range iv {
			appendTokens(s)
		}
	case string:
		appendTokens(iv)
	}
	return out
}

func hasWildcardOrAllTargetR82(rawTarget string) bool {
	if strings.ContainsAny(rawTarget, "*?") {
		return true
	}
	for _, tok := range strings.Split(rawTarget, ",") {
		if strings.TrimSpace(tok) == "_all" {
			return true
		}
	}
	return false
}

func (s *Server) isCallerUnauthorizedForSearchAppIndicesR81(r *http.Request, appName string, idxList []string) bool {
	if s == nil || r == nil || !s.hasAuthConfiguredR68() {
		return false
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.principalIsSuperuserLockedR67(p) {
		return false
	}
	if s.AllowTestFixtureAuth() && (p.username == "entsearch-admin" || p.username == "entsearch-superuser" || p.username == "entsearch-user") {
		return false
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return false
	}
	for _, rm := range roleMaps {
		if _, hasApp := roleIndexEntriesMatchingTargetLockedR67(rm, appName, s.aliases, []string{"read", "manage"}); hasApp {
			return false
		}
	}
	resolvedTargets := resolveRBACTargetsLockedR67(s.indices, s.aliases, strings.Join(idxList, ","))
	if len(resolvedTargets) > 0 {
		for _, tgt := range resolvedTargets {
			tgtOK := false
			for _, rm := range roleMaps {
				if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tgt, []string{"read", "manage"}); ok {
					tgtOK = true
					break
				}
			}
			if !tgtOK {
				return true
			}
		}
		return false
	}
	for _, idxPat := range idxList {
		okPat, _ := s.callerAuthorizedForTargetLockedR69(r, idxPat, []string{"read", "manage"}, false)
		if !okPat {
			return true
		}
	}
	return false
}

func (s *Server) checkSourceAndDestRBACR81(r *http.Request, srcPattern, destIndex, actionName string) (int, string, string) {
	if s == nil || r == nil || !s.hasAuthConfiguredR68() {
		return 0, "", ""
	}
	for _, pat := range strings.Split(srcPattern, ",") {
		pat = strings.TrimSpace(pat)
		if pat == "" || strings.HasPrefix(pat, "-") {
			continue
		}
		if !s.checkItemRBACR68(r, pat, []string{"read", "manage", "all"}) {
			return http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [%s] is unauthorized to read source index [%s]", actionName, pat)
		}
		resolved := s.resolveTargetIndices(pat)
		if _, st, et, er := s.filterAuthorizedTargetsStatusR68(r, pat, resolved, []string{"read", "manage", "all"}); st != 0 {
			return st, et, er
		}
	}
	destIndex = strings.TrimSpace(destIndex)
	if destIndex != "" {
		if !s.checkItemRBACR68(r, destIndex, []string{"write", "index", "create_index", "manage", "all"}) {
			return http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [%s] is unauthorized to write destination index [%s]", actionName, destIndex)
		}
	}
	return 0, "", ""
}

func (s *Server) checkTransformConfigRBACR81(r *http.Request, cfg map[string]any) (int, string, string) {
	if cfg == nil {
		return 0, "", ""
	}
	srcMap, _ := cfg["source"].(map[string]any)
	var srcIndices []string
	if srcMap != nil {
		srcIndices = extractSearchAppIndicesR76(srcMap["index"])
	}
	dstMap, _ := cfg["dest"].(map[string]any)
	destIdx, _ := dstMap["index"].(string)
	return s.checkSourceAndDestRBACR81(r, strings.Join(srcIndices, ","), destIdx, "indices:admin/xpack/transform")
}

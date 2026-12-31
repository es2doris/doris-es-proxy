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
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func resolveUserPasswordHashInputR68(body map[string]any) (string, bool, string) {
	if pw, hasPW := body["password"].(string); hasPW && pw != "" {
		return hashSecuritySecretPBKDF2R67(pw), true, ""
	}
	if phRaw, exists := body["password_hash"]; exists {
		ph, _ := phRaw.(string)
		trimmed := strings.TrimSpace(ph)
		if trimmed == "" {
			return "", false, "The provided password hash is not a hash or it could not be resolved to a supported hash algorithm"
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "$2a$") || strings.HasPrefix(trimmed, "$2b$") || strings.HasPrefix(trimmed, "$2y$") || strings.HasPrefix(trimmed, "$pbkdf2-") {
			return trimmed, true, ""
		}
		return "", false, "The provided password hash is not a hash or it could not be resolved to a supported hash algorithm"
	}
	return "", false, ""
}

func containsTermsLookupInRoleQueryR68(q any) bool {
	switch tv := q.(type) {
	case map[string]any:
		for k, v := range tv {
			if k == "terms" {
				if tm, ok := v.(map[string]any); ok {
					for _, fv := range tm {
						if lm, okL := fv.(map[string]any); okL {
							if _, hasIdx := lm["index"]; hasIdx {
								return true
							}
						}
					}
				}
			}
			if containsTermsLookupInRoleQueryR68(v) {
				return true
			}
		}
	case []any:
		for _, elem := range tv {
			if containsTermsLookupInRoleQueryR68(elem) {
				return true
			}
		}
	}
	return false
}

func normalizeAndValidateRoleDescriptorR68(desc map[string]any) (map[string]any, string) {
	out := deepCloneDocMap(desc)
	normalizeSliceEntries := func(key string) string {
		rawArr, ok := out[key].([]any)
		if !ok {
			return ""
		}
		for i, item := range rawArr {
			em, okM := item.(map[string]any)
			if !okM || em == nil {
				continue
			}
			for _, listKey := range []string{"names", "clusters", "privileges"} {
				if s, okS := em[listKey].(string); okS {
					em[listKey] = []any{s}
				}
			}
			if q, hasQ := em["query"]; hasQ && q != nil && containsTermsLookupInRoleQueryR68(q) {
				return "terms query with terms lookup isn't supported as part of a role query"
			}
			rawArr[i] = em
		}
		return ""
	}
	if errMsg := normalizeSliceEntries("indices"); errMsg != "" {
		return nil, errMsg
	}
	if errMsg := normalizeSliceEntries("remote_indices"); errMsg != "" {
		return nil, errMsg
	}
	if errMsg := normalizeSliceEntries("remote_cluster"); errMsg != "" {
		return nil, errMsg
	}
	return out, ""
}

func cloneSanitizedSecurityUserR66(u map[string]any) map[string]any {
	if u == nil {
		return nil
	}
	cp := deepCloneDocMap(u)
	delete(cp, "__password_pbkdf2")
	delete(cp, "__password_sha256")
	delete(cp, "password")
	return cp
}

func evictFIFOSliceEntriesLockedR69(m map[string][]map[string]any, limit int) {
	if limit <= 0 || len(m) <= limit {
		return
	}
	excess := len(m) - limit
	for k := range m {
		if excess <= 0 {
			break
		}
		delete(m, k)
		excess--
	}
}

func cloneSanitizedSecurityAPIKeyR66(k map[string]any) map[string]any {
	if k == nil {
		return nil
	}
	cp := deepCloneDocMap(k)
	delete(cp, "__secret_pbkdf2")
	delete(cp, "__secret_sha256")
	delete(cp, "__owner_roles_snapshot")
	delete(cp, "api_key")
	delete(cp, "secret")
	return cp
}

func sanitizeServiceTokenCopyR67(tObj map[string]any) map[string]any {
	if tObj == nil {
		return nil
	}
	cp := deepCloneDocMap(tObj)
	delete(cp, "__token_pbkdf2")
	delete(cp, "__token_sha256")
	delete(cp, "__token_sha256_idx")
	delete(cp, "value")
	delete(cp, "secret")
	return cp
}

func isSensitiveSettingKeyR67(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	switch lk {
	case "api_key", "secret_key", "access_key", "token", "password", "client_secret", "private_key", "secret",
		"session_token", "sas_token", "keystore_password", "truststore_password":
		return true
	}
	return false
}

func redactSensitiveAnyR67(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			if isSensitiveSettingKeyR67(k) {
				if val != nil && fmt.Sprintf("%v", val) != "" {
					out[k] = "****"
				} else {
					out[k] = ""
				}
			} else {
				out[k] = redactSensitiveAnyR67(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = redactSensitiveAnyR67(item)
		}
		return out
	default:
		return deepCloneIngestValue(v)
	}
}

func redactConnectorCopyR97(conn map[string]any) map[string]any {
	if conn == nil {
		return nil
	}
	cp := deepCloneDocMap(conn)
	if cfg, ok := cp["configuration"]; ok && cfg != nil {
		cp["configuration"] = redactSensitiveConfigTreeR97(cfg)
	}
	return cp
}

func redactSensitiveConfigTreeR97(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		redacted := redactSensitiveAnyR67(tv)
		if rm, ok := redacted.(map[string]any); ok {
			if sens, okS := tv["sensitive"].(bool); okS && sens {
				if val, hasVal := rm["value"]; hasVal && val != nil && fmt.Sprintf("%v", val) != "" {
					rm["value"] = "****"
				}
			}
			for k, val := range tv {
				if isSensitiveSettingKeyR67(k) {
					continue
				}
				switch val.(type) {
				case map[string]any, []any:
					rm[k] = redactSensitiveConfigTreeR97(val)
				}
			}
			return rm
		}
		return redacted
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = redactSensitiveConfigTreeR97(item)
		}
		return out
	default:
		return deepCloneIngestValue(v)
	}
}

func redactInferenceEndpointCopyR67(ep map[string]any) map[string]any {
	if ep == nil {
		return nil
	}
	cp := deepCloneDocMap(ep)
	if ss, ok := cp["service_settings"]; ok && ss != nil {
		cp["service_settings"] = redactSensitiveAnyR67(ss)
	}
	return cp
}

func validateSecurityEntityNameR75(kind, raw string) (string, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Sprintf("%s name must not be empty", kind)
	}
	if len(trimmed) > 256 || strings.HasPrefix(trimmed, "_") || strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, "/\\*\t\r\n ?,") {
		return "", fmt.Sprintf("invalid %s name [%s]", kind, trimmed)
	}
	return trimmed, ""
}

func (s *Server) callerHasSecurityManagePrivR75(r *http.Request) (bool, int, string) {
	callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
	if !configured {
		if authSt != 0 {
			return false, authSt, authReason
		}
		return true, 0, ""
	}
	if callerP == nil {
		if authSt == 0 {
			authSt = http.StatusUnauthorized
			authReason = "missing authentication credentials"
		}
		return false, authSt, authReason
	}
	if callerP.isStaticAdmin {
		return true, 0, ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.principalIsSuperuserLockedR67(callerP) {
		return true, 0, ""
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
	if isSuper {
		return true, 0, ""
	}
	needed := []string{"manage_security", "manage", "all"}
	for _, rm := range roleMaps {
		if roleHasClusterPrivilegeR67(rm, needed) {
			return true, 0, ""
		}
	}
	return false, http.StatusForbidden, fmt.Sprintf("action [cluster:admin/xpack/security] is unauthorized for user [%s]", callerP.username)
}

// handleSecurityAPI implements Elasticsearch `/_security/*` management endpoints (users, roles, privileges, API keys, OAuth2 tokens, service accounts) (F8).
func (s *Server) handleSecurityAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if s.handleSecurityRound57(w, r, segs) {
		return
	}
	if s.handleSecurityRound56(w, r, segs) {
		return
	}
	switch segs[1] {
	case "_authenticate":
		s.handleSecurityAuthenticate(w, r)

	case "user":
		if len(segs) == 2 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.RLock()
			out := make(map[string]any, len(s.securityUsers)+1)
			out["elastic"] = map[string]any{
				"username":  "elastic",
				"roles":     []string{"superuser"},
				"full_name": "Built-in Superuser",
				"email":     "",
				"metadata":  map[string]any{},
				"enabled":   true,
			}
			for u, info := range s.securityUsers {
				out[u] = cloneSanitizedSecurityUserR66(info)
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, out)
			return
		}
		target := strings.TrimSpace(segs[2])
		if target == "_password" && len(segs) == 3 {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			if callerP != nil && (strings.EqualFold(callerP.authType, "api_key") || strings.EqualFold(callerP.authType, "token") || callerP.isServiceToken) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/xpack/security/user/change_password] is unauthorized for user [%s]: token or api_key authentication cannot change passwords", callerP.username))
				return
			}
			if callerP != nil && callerP.runAsBy != "" {
				if okPriv, pSt, pReason := s.callerHasSecurityManagePrivR75(r); !okPriv {
					writeESError(w, pSt, "security_exception", pReason)
					return
				}
			}
			selfTarget := "elastic"
			if callerP != nil && callerP.username != "" {
				selfTarget = callerP.username
			}
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var body map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			pwHashVal, hasValidHash, hashErr := resolveUserPasswordHashInputR68(body)
			if hashErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", hashErr)
				return
			}
			if !hasValidHash {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[password] is required")
				return
			}
			s.mu.Lock()
			if s.securityUsers == nil {
				s.securityUsers = make(map[string]map[string]any)
			}
			var persistedUser map[string]any
			if cur, okU := s.securityUsers[selfTarget]; okU && cur != nil {
				cur["__password_pbkdf2"] = pwHashVal
				delete(cur, "__password_sha256")
				delete(cur, "password")
				persistedUser = deepCloneDocMap(cur)
			} else if selfTarget == "elastic" {
				s.securityUsers["elastic"] = map[string]any{
					"username":          "elastic",
					"roles":             []string{"superuser"},
					"full_name":         "Built-in Superuser",
					"email":             "",
					"metadata":          map[string]any{},
					"enabled":           true,
					"__password_pbkdf2": pwHashVal,
				}
				persistedUser = deepCloneDocMap(s.securityUsers["elastic"])
			}
			s.purgeSecuritySessionsForUserLockedR79(selfTarget)
			s.mu.Unlock()
			if persistedUser != nil {
				s.persistSecurityUserCatalogR71(r.Context(), selfTarget, persistedUser)
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{})
			return
		}
		if target == "_has_privileges" || (len(segs) == 4 && segs[3] == "_has_privileges") {
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var body map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			if body == nil {
				body = map[string]any{}
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}

			s.mu.RLock()
			evalName := "elastic"
			var evalPrincipal *securityPrincipalR67
			allowOpenDefault := false
			if len(segs) == 4 && segs[3] == "_has_privileges" && target != "" && target != "_has_privileges" {
				evalName = target
				if uObj := s.securityUsers[target]; uObj != nil {
					if en, hasEn := uObj["enabled"].(bool); !hasEn || en {
						evalPrincipal = &securityPrincipalR67{
							username: target,
							roles:    extractRolesListFromAnyR67(uObj["roles"]),
						}
					}
				} else if target == "elastic" {
					evalPrincipal = &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}
				}
			} else if callerP != nil {
				evalPrincipal = callerP
				evalName = callerP.username
				if evalName != "" && !callerP.isStaticAdmin && !callerP.isServiceToken && callerP.roleDescriptors == nil {
					if uObj := s.securityUsers[evalName]; uObj != nil {
						if en, hasEn := uObj["enabled"].(bool); hasEn && !en {
							evalPrincipal = nil
						}
					}
				}
			} else if !configured && len(s.securityRoles) == 0 && len(s.securityPrivileges) == 0 {
				allowOpenDefault = true
			}
			hasAll, clusterOut, indexOut, appOut := s.evaluatePrincipalPrivilegesLockedR67(evalPrincipal, allowOpenDefault, body)
			s.mu.RUnlock()

			writeJSON(w, http.StatusOK, map[string]any{
				"username":          evalName,
				"has_all_requested": hasAll,
				"cluster":           clusterOut,
				"index":             indexOut,
				"application":       appOut,
			})
			return
		}
		if len(segs) == 4 {
			action := strings.TrimSpace(segs[3])
			cleanTarget, nameErr := validateSecurityEntityNameR75("user", target)
			if nameErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", nameErr)
				return
			}
			target = cleanTarget
			if r.Method != http.MethodPut && r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			if action == "_password" && callerP != nil && (strings.EqualFold(callerP.authType, "api_key") || strings.EqualFold(callerP.authType, "token") || callerP.isServiceToken) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/xpack/security/user/change_password] is unauthorized for user [%s]: token or api_key authentication cannot change passwords", callerP.username))
				return
			}
			isSelfPassword := action == "_password" && callerP != nil && callerP.username == target && callerP.runAsBy == ""
			if !isSelfPassword {
				if okPriv, pSt, pReason := s.callerHasSecurityManagePrivR75(r); !okPriv {
					writeESError(w, pSt, "security_exception", pReason)
					return
				}
			}
			s.mu.Lock()
			userObj, exists := s.securityUsers[target]
			if !exists && target != "elastic" {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("user [%s] not found", target))
				return
			}
			switch action {
			case "_enable":
				var enabledUser map[string]any
				if userObj != nil {
					userObj["enabled"] = true
					enabledUser = deepCloneDocMap(userObj)
				}
				s.mu.Unlock()
				if enabledUser != nil {
					s.persistSecurityUserCatalogR71(r.Context(), target, enabledUser)
				}
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			case "_disable":
				if callerP != nil && callerP.username == target {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "users may not update the enabled status of their own account")
					return
				}
				var disabledUser map[string]any
				if userObj != nil {
					userObj["enabled"] = false
					disabledUser = deepCloneDocMap(userObj)
				}
				s.purgeSecuritySessionsForUserLockedR79(target)
				s.mu.Unlock()
				if disabledUser != nil {
					s.persistSecurityUserCatalogR71(r.Context(), target, disabledUser)
				}
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			case "_password":
				s.mu.Unlock()
				bodyBytes, ok := readRequestBody(w, r)
				if !ok {
					return
				}
				var body map[string]any
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
				pwHash, hasPWHash, hashErr := resolveUserPasswordHashInputR68(body)
				if hashErr != "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", hashErr)
					return
				}
				if !hasPWHash {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[password] is required")
					return
				}
				s.mu.Lock()
				if s.securityUsers == nil {
					s.securityUsers = make(map[string]map[string]any)
				}
				var pwUser map[string]any
				if cur, okU := s.securityUsers[target]; okU && cur != nil {
					cur["__password_pbkdf2"] = pwHash
					delete(cur, "__password_sha256")
					delete(cur, "password")
					pwUser = deepCloneDocMap(cur)
				} else if target == "elastic" {
					s.securityUsers["elastic"] = map[string]any{
						"username":          "elastic",
						"roles":             []string{"superuser"},
						"full_name":         "Built-in Superuser",
						"email":             "",
						"metadata":          map[string]any{},
						"enabled":           true,
						"__password_pbkdf2": pwHash,
					}
					pwUser = deepCloneDocMap(s.securityUsers["elastic"])
				}
				s.purgeSecuritySessionsForUserLockedR79(target)
				s.mu.Unlock()
				if pwUser != nil {
					s.persistSecurityUserCatalogR71(r.Context(), target, pwUser)
				}
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{})
			case "_clear_cache":
				s.mu.Unlock()
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{
					"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
					"cluster_name": "apache-doris-search-cluster",
					"nodes":        map[string]any{"doris-fe-1": map[string]any{"name": "doris-fe-1"}},
				})
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			}
			return
		}
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			if okPriv, pSt, pReason := s.callerHasSecurityManagePrivR75(r); !okPriv {
				writeESError(w, pSt, "security_exception", pReason)
				return
			}
			cleanTarget, nameErr := validateSecurityEntityNameR75("user", target)
			if nameErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", nameErr)
				return
			}
			target = cleanTarget
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var body map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			if bodyUser, okBU := body["username"].(string); okBU && strings.TrimSpace(bodyUser) != "" && strings.TrimSpace(bodyUser) != target {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("username [%s] in body does not match path parameter [%s]", bodyUser, target))
				return
			}
			roles, hasRoles := body["roles"].([]any)
			if !hasRoles || roles == nil {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: roles are missing;")
				return
			}
			pwPBKDF2, hasPWInput, hashErr := resolveUserPasswordHashInputR68(body)
			if hashErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", hashErr)
				return
			}
			s.mu.Lock()
			if s.securityUsers == nil {
				s.securityUsers = make(map[string]map[string]any)
			}
			_, existed := s.securityUsers[target]
			if !existed && !hasPWInput {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: password must be specified unless you are updating an existing user;")
				return
			}
			if !existed && len(s.securityUsers) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "security user store limit reached")
				return
			}
			enabled := true
			if b, ok := body["enabled"].(bool); ok {
				enabled = b
			}
			fullName, _ := body["full_name"].(string)
			email, _ := body["email"].(string)
			meta, _ := body["metadata"].(map[string]any)
			if meta == nil {
				meta = map[string]any{}
			}
			userRecord := map[string]any{
				"username":  target,
				"roles":     roles,
				"full_name": fullName,
				"email":     email,
				"metadata":  meta,
				"enabled":   enabled,
			}
			if pwPBKDF2 != "" {
				userRecord["__password_pbkdf2"] = pwPBKDF2
			} else if existed && s.securityUsers[target] != nil {
				if prevPB, okPB := s.securityUsers[target]["__password_pbkdf2"].(string); okPB && prevPB != "" {
					userRecord["__password_pbkdf2"] = prevPB
				} else if prevHash, okPH := s.securityUsers[target]["__password_sha256"].(string); okPH && prevHash != "" {
					userRecord["__password_sha256"] = prevHash
				}
			}
			s.securityUsers[target] = userRecord
			if !enabled {
				s.purgeSecuritySessionsForUserLockedR79(target)
			}
			persistedUser := deepCloneDocMap(userRecord)
			s.mu.Unlock()
			s.persistSecurityUserCatalogR71(r.Context(), target, persistedUser)
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"created": !existed,
				"user":    map[string]any{"created": !existed},
			})

		case http.MethodGet, http.MethodHead:
			withProfUID := isTruthyBoolQueryParam(r, "with_profile_uid")
			reqNames := strings.Split(target, ",")
			for _, rawN := range reqNames {
				if strings.TrimSpace(rawN) != "" {
					if _, nameErr := validateSecurityEntityNameR75("user", rawN); nameErr != "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", nameErr)
						return
					}
				}
			}
			s.mu.RLock()
			outUsers := make(map[string]any, len(reqNames))
			for _, rawN := range reqNames {
				uName := strings.TrimSpace(rawN)
				if uName == "" {
					continue
				}
				u, exists := s.securityUsers[uName]
				if !exists && uName == "elastic" {
					u = map[string]any{
						"username":  "elastic",
						"roles":     []string{"superuser"},
						"full_name": "Built-in Superuser",
						"email":     "",
						"metadata":  map[string]any{},
						"enabled":   true,
					}
					exists = true
				}
				if !exists {
					if len(reqNames) == 1 {
						s.mu.RUnlock()
						if r.Method == http.MethodHead {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("user [%s] not found", uName))
						return
					}
					continue
				}
				cp := cloneSanitizedSecurityUserR66(u)
				if withProfUID {
					cp["profile_uid"] = securityProfileUIDForUsernameR68(uName)
				}
				outUsers[uName] = cp
			}
			s.mu.RUnlock()
			if len(outUsers) == 0 {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("user [%s] not found", target))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, outUsers)

		case http.MethodDelete:
			if okPriv, pSt, pReason := s.callerHasSecurityManagePrivR75(r); !okPriv {
				writeESError(w, pSt, "security_exception", pReason)
				return
			}
			cleanTarget, nameErr := validateSecurityEntityNameR75("user", target)
			if nameErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", nameErr)
				return
			}
			target = cleanTarget
			s.mu.Lock()
			_, exists := s.securityUsers[target]
			var invalidatedKeys []map[string]any
			if exists {
				delete(s.securityUsers, target)
				s.purgeSecuritySessionsForUserLockedR79(target)
				for _, kObj := range s.securityAPIKeys {
					if kObj == nil {
						continue
					}
					owner, _ := kObj["username"].(string)
					if owner == "" {
						owner = "elastic"
					}
					if owner == target {
						kObj["invalidated"] = true
						invalidatedKeys = append(invalidatedKeys, deepCloneDocMap(kObj))
					}
				}
			}
			s.mu.Unlock()
			if exists {
				s.deleteSecurityUserCatalogR71(r.Context(), target)
				for _, ik := range invalidatedKeys {
					if kid, _ := ik["id"].(string); kid != "" {
						s.persistSecurityAPIKeyCatalogR71(r.Context(), kid, ik)
					}
				}
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{"found": exists})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "role":
		if len(segs) == 2 {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				s.mu.RLock()
				out := make(map[string]any, len(s.securityRoles))
				for k, v := range s.securityRoles {
					out[k] = deepCloneDocMap(v)
				}
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusOK)
					return
				}
				writeJSON(w, http.StatusOK, out)
				return

			case http.MethodPost:
				if okPriv, pSt, pReason := s.callerHasSecurityManagePrivR75(r); !okPriv {
					writeESError(w, pSt, "security_exception", pReason)
					return
				}
				body, ok := parseJSONBody(w, r)
				if !ok {
					return
				}
				var rolesMap map[string]any
				if rawRoles, hasRoles := body["roles"]; hasRoles {
					rm, okM := rawRoles.(map[string]any)
					if !okM {
						writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: roles must be an object;")
						return
					}
					rolesMap = rm
				} else if len(body) > 0 {
					allMaps := true
					for _, v := range body {
						if _, okM := v.(map[string]any); !okM {
							allMaps = false
							break
						}
					}
					if allMaps {
						rolesMap = body
					}
				}
				if len(rolesMap) == 0 {
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: roles are missing;")
					return
				}
				roleNames := make([]string, 0, len(rolesMap))
				for rn := range rolesMap {
					roleNames = append(roleNames, rn)
				}
				sort.Strings(roleNames)

				created := make([]string, 0)
				updated := make([]string, 0)
				noop := make([]string, 0)
				errDetails := make(map[string]any)

				s.mu.Lock()
				if s.securityRoles == nil {
					s.securityRoles = make(map[string]map[string]any)
				}
				for _, rn := range roleNames {
					trimmedRN := strings.TrimSpace(rn)
					descMap, okD := rolesMap[rn].(map[string]any)
					if trimmedRN == "" || !okD || descMap == nil {
						errDetails[rn] = map[string]any{
							"type":   "illegal_argument_exception",
							"reason": fmt.Sprintf("role [%s] descriptor must be an object", rn),
						}
						continue
					}
					cleanRN, nameErr := validateSecurityEntityNameR75("role", trimmedRN)
					if nameErr != "" {
						errDetails[rn] = map[string]any{
							"type":   "illegal_argument_exception",
							"reason": nameErr,
						}
						continue
					}
					trimmedRN = cleanRN
					nextObj, normErr := normalizeAndValidateRoleDescriptorR68(descMap)
					if normErr != "" {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", normErr)
						return
					}
					for _, arrKey := range []string{"cluster", "indices", "run_as", "applications"} {
						if nextObj[arrKey] == nil {
							nextObj[arrKey] = []any{}
						}
					}
					if nextObj["metadata"] == nil {
						nextObj["metadata"] = map[string]any{}
					}
					prevObj, existed := s.securityRoles[trimmedRN]
					if !existed {
						if len(s.securityRoles) >= maxAdminStoreEntriesR67 {
							s.mu.Unlock()
							writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "security role store limit reached")
							return
						}
						s.securityRoles[trimmedRN] = nextObj
						created = append(created, trimmedRN)
						continue
					}
					prevBytes, _ := json.Marshal(prevObj)
					nextBytes, _ := json.Marshal(nextObj)
					if bytes.Equal(prevBytes, nextBytes) {
						noop = append(noop, trimmedRN)
						continue
					}
					s.securityRoles[trimmedRN] = nextObj
					updated = append(updated, trimmedRN)
				}
				persistedRoles := make(map[string]map[string]any, len(created)+len(updated))
				for _, rn := range created {
					if rObj := s.securityRoles[rn]; rObj != nil {
						persistedRoles[rn] = deepCloneDocMap(rObj)
					}
				}
				for _, rn := range updated {
					if rObj := s.securityRoles[rn]; rObj != nil {
						persistedRoles[rn] = deepCloneDocMap(rObj)
					}
				}
				s.mu.Unlock()
				for rn, rObj := range persistedRoles {
					s.persistSecurityRoleCatalogR71(r.Context(), rn, rObj)
				}
				if len(created) > 0 || len(updated) > 0 {
					s.bumpSecurityEpoch()
				}
				resp := map[string]any{
					"created": created,
					"updated": updated,
					"noop":    noop,
				}
				if len(errDetails) > 0 {
					resp["errors"] = map[string]any{
						"count":   len(errDetails),
						"details": errDetails,
					}
				}
				writeJSON(w, http.StatusOK, resp)
				return

			case http.MethodDelete:
				var body map[string]any
				if r.ContentLength != 0 {
					var ok bool
					body, ok = parseJSONBody(w, r)
					if !ok {
						return
					}
				}
				var names []string
				seen := make(map[string]bool)
				addName := func(n string) {
					n = strings.TrimSpace(n)
					if n != "" && !seen[n] {
						seen[n] = true
						names = append(names, n)
					}
				}
				if body != nil {
					if rawNames, okN := body["names"].([]any); okN {
						for _, item := range rawNames {
							addName(fmt.Sprintf("%v", item))
						}
					}
				}
				if len(names) == 0 && r.URL != nil {
					if qNames := strings.TrimSpace(r.URL.Query().Get("names")); qNames != "" {
						for _, part := range strings.Split(qNames, ",") {
							addName(part)
						}
					}
				}
				if len(names) == 0 {
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: names are required;")
					return
				}
				deleted := make([]string, 0)
				notFound := make([]string, 0)
				s.mu.Lock()
				for _, rn := range names {
					if _, exists := s.securityRoles[rn]; exists {
						delete(s.securityRoles, rn)
						deleted = append(deleted, rn)
					} else {
						notFound = append(notFound, rn)
					}
				}
				s.mu.Unlock()
				for _, rn := range deleted {
					s.deleteSecurityRoleCatalogR71(r.Context(), rn)
				}
				if len(deleted) > 0 {
					s.bumpSecurityEpoch()
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"deleted":   deleted,
					"not_found": notFound,
				})
				return

			default:
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
		}
		roleName := strings.TrimSpace(segs[2])
		if len(segs) == 4 && segs[3] == "_clear_cache" {
			if okPriv, pSt, pReason := s.callerHasSecurityManagePrivR75(r); !okPriv {
				writeESError(w, pSt, "security_exception", pReason)
				return
			}
			for _, rawRN := range strings.Split(roleName, ",") {
				if strings.TrimSpace(rawRN) != "" {
					if _, nameErr := validateSecurityEntityNameR75("role", rawRN); nameErr != "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", nameErr)
						return
					}
				}
			}
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
				"cluster_name": "apache-doris-search-cluster",
				"nodes":        map[string]any{"doris-fe-1": map[string]any{"name": "doris-fe-1"}},
			})
			return
		}
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			cleanRole, nameErr := validateSecurityEntityNameR75("role", roleName)
			if nameErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", nameErr)
				return
			}
			roleName = cleanRole
			if okPriv, pSt, pReason := s.callerHasSecurityManagePrivR75(r); !okPriv {
				writeESError(w, pSt, "security_exception", pReason)
				return
			}
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var body map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			if body == nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", "role body is required")
				return
			}
			roleStore, normErr := normalizeAndValidateRoleDescriptorR68(body)
			if normErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", normErr)
				return
			}
			s.mu.Lock()
			if s.securityRoles == nil {
				s.securityRoles = make(map[string]map[string]any)
			}
			_, existed := s.securityRoles[roleName]
			if !existed && len(s.securityRoles) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "security role store limit reached")
				return
			}
			for _, arrKey := range []string{"cluster", "indices", "run_as", "applications"} {
				if roleStore[arrKey] == nil {
					roleStore[arrKey] = []any{}
				}
			}
			if roleStore["metadata"] == nil {
				roleStore["metadata"] = map[string]any{}
			}
			s.securityRoles[roleName] = roleStore
			persistedRole := deepCloneDocMap(roleStore)
			s.mu.Unlock()
			s.persistSecurityRoleCatalogR71(r.Context(), roleName, persistedRole)
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"role": map[string]any{"created": !existed},
			})

		case http.MethodGet, http.MethodHead:
			reqNames := strings.Split(roleName, ",")
			for _, rawRN := range reqNames {
				if strings.TrimSpace(rawRN) != "" {
					if _, nameErr := validateSecurityEntityNameR75("role", rawRN); nameErr != "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", nameErr)
						return
					}
				}
			}
			s.mu.RLock()
			outRoles := make(map[string]any, len(reqNames))
			for _, rawRN := range reqNames {
				rn := strings.TrimSpace(rawRN)
				if rn == "" {
					continue
				}
				roleObj, exists := s.securityRoles[rn]
				if !exists {
					if len(reqNames) == 1 {
						s.mu.RUnlock()
						if r.Method == http.MethodHead {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("role [%s] not found", rn))
						return
					}
					continue
				}
				cp := deepCloneDocMap(roleObj)
				for _, arrKey := range []string{"cluster", "indices", "run_as", "applications"} {
					if cp[arrKey] == nil {
						cp[arrKey] = []any{}
					}
				}
				if cp["metadata"] == nil {
					cp["metadata"] = map[string]any{}
				}
				outRoles[rn] = cp
			}
			s.mu.RUnlock()
			if len(outRoles) == 0 {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("role [%s] not found", roleName))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, outRoles)

		case http.MethodDelete:
			cleanRole, nameErr := validateSecurityEntityNameR75("role", roleName)
			if nameErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", nameErr)
				return
			}
			roleName = cleanRole
			if okPriv, pSt, pReason := s.callerHasSecurityManagePrivR75(r); !okPriv {
				writeESError(w, pSt, "security_exception", pReason)
				return
			}
			s.mu.Lock()
			_, exists := s.securityRoles[roleName]
			if exists {
				delete(s.securityRoles, roleName)
			}
			s.mu.Unlock()
			if exists {
				s.deleteSecurityRoleCatalogR71(r.Context(), roleName)
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{"found": exists})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "privilege":
		if len(segs) == 3 && segs[2] == "_builtin" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			clusterPrivs := []string{
				"all", "monitor", "manage", "manage_index_templates", "manage_ingest_pipelines",
				"manage_pipeline", "manage_rollup", "manage_ccr", "manage_ilm", "read_ilm",
				"manage_slm", "read_slm", "manage_security", "read_security", "manage_own_api_key",
				"manage_api_key", "grant_api_key", "manage_token", "manage_saml", "manage_oidc",
				"manage_user_profile", "manage_autoscaling", "manage_data_stream_lifecycle",
				"manage_enrich", "manage_transform", "manage_ml", "monitor_ml", "manage_watcher",
				"monitor_watcher", "manage_snapshot_notifications", "manage_fleet", "monitor_fleet",
				"manage_connector", "read_connector", "manage_behavioral_analytics",
				"read_behavioral_analytics", "manage_search_application", "read_search_application",
				"manage_query_rules", "read_query_rules", "manage_inference", "read_inference",
				"manage_searchable_snapshots", "manage_shutdown", "manage_service_account",
				"read_service_account", "manage_deprecation", "manage_async_search", "cancel_tasks",
				"monitor_snapshot", "create_snapshot", "restore_snapshot", "delete_snapshot",
				"manage_snapshot", "manage_logstash_pipelines", "read_logstash_pipelines",
				"manage_kibana_alerting", "transport_client", "cross_cluster_replication",
				"cluster:admin/xpack/deprecation/info/get",
				"cluster:monitor/xpack/migration/deprecations/get",
			}
			idxPrivs := []string{
				"all", "read", "write", "create", "create_doc", "create_index",
				"delete", "delete_index", "index", "manage", "manage_follow_index",
				"manage_leader_index", "manage_ilm", "manage_data_stream_lifecycle",
				"manage_searchable_snapshots", "monitor", "read_cross_cluster",
				"view_index_metadata", "auto_configure", "maintenance",
				"create_snapshot", "manage_tsid",
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"cluster": clusterPrivs,
				"index":   idxPrivs,
				"indices": idxPrivs,
			})
			return
		}
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var body map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			s.mu.Lock()
			if s.securityPrivileges == nil {
				s.securityPrivileges = make(map[string]map[string]map[string]any)
			}
			totalExistingPrivs := 0
			for _, ap := range s.securityPrivileges {
				totalExistingPrivs += len(ap)
			}
			for appName, privsAny := range body {
				privsMap, ok := privsAny.(map[string]any)
				if !ok {
					continue
				}
				existingApp := s.securityPrivileges[appName]
				if existingApp == nil && len(s.securityPrivileges) >= maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "privilege application store limit reached")
					return
				}
				newPrivCount := 0
				for privName := range privsMap {
					if existingApp == nil || existingApp[privName] == nil {
						newPrivCount++
					}
				}
				if totalExistingPrivs+newPrivCount > maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "privilege store limit reached")
					return
				}
				totalExistingPrivs += newPrivCount
			}
			out := make(map[string]any)
			for appName, privsAny := range body {
				privsMap, ok := privsAny.(map[string]any)
				if !ok || len(privsMap) == 0 {
					continue
				}
				if s.securityPrivileges[appName] == nil {
					if len(s.securityPrivileges) >= maxAdminStoreEntriesR67 {
						s.mu.Unlock()
						writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "privilege application store limit reached")
						return
					}
					s.securityPrivileges[appName] = make(map[string]map[string]any)
				}
				appRes := make(map[string]any)
				for privName, specAny := range privsMap {
					specMap := deepCloneDocMap(nil)
					if sm, okS := specAny.(map[string]any); okS && sm != nil {
						specMap = deepCloneDocMap(sm)
					}
					if _, hasApp := specMap["application"]; !hasApp {
						specMap["application"] = appName
					}
					if _, hasName := specMap["name"]; !hasName {
						specMap["name"] = privName
					}
					if _, hasMeta := specMap["metadata"]; !hasMeta {
						specMap["metadata"] = map[string]any{}
					}
					_, existed := s.securityPrivileges[appName][privName]
					s.securityPrivileges[appName][privName] = specMap
					appRes[privName] = map[string]any{"created": !existed}
				}
				out[appName] = appRes
			}
			appSnapshots := make(map[string]map[string]map[string]any, len(out))
			for appName := range out {
				appPrivs := s.securityPrivileges[appName]
				appCopy := make(map[string]map[string]any, len(appPrivs))
				for k, v := range appPrivs {
					appCopy[k] = deepCloneDocMap(v)
				}
				appSnapshots[appName] = appCopy
			}
			s.mu.Unlock()
			for appName, appSnap := range appSnapshots {
				s.persistSecurityPrivilegeAppCatalogR73(r.Context(), appName, appSnap)
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, out)

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			out := make(map[string]any)
			if len(segs) >= 3 {
				appName := segs[2]
				appPrivs, exists := s.securityPrivileges[appName]
				if !exists {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("application [%s] privileges not found", appName))
					return
				}
				if len(segs) >= 4 {
					rawPrivNames := strings.Split(segs[3], ",")
					foundPrivs := make(map[string]any)
					for _, rn := range rawPrivNames {
						pn := strings.TrimSpace(rn)
						if pn == "" {
							continue
						}
						if privSpec, pExists := appPrivs[pn]; pExists && privSpec != nil {
							foundPrivs[pn] = deepCloneDocMap(privSpec)
						}
					}
					if len(foundPrivs) == 0 {
						s.mu.RUnlock()
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("privilege [%s/%s] not found", appName, segs[3]))
						return
					}
					out[appName] = foundPrivs
				} else {
					appCopy := make(map[string]any, len(appPrivs))
					for k, v := range appPrivs {
						appCopy[k] = deepCloneDocMap(v)
					}
					out[appName] = appCopy
				}
			} else {
				for appName, appPrivs := range s.securityPrivileges {
					appCopy := make(map[string]any, len(appPrivs))
					for k, v := range appPrivs {
						appCopy[k] = deepCloneDocMap(v)
					}
					out[appName] = appCopy
				}
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, out)

		case http.MethodDelete:
			if len(segs) < 4 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "application and privilege name required")
				return
			}
			appName, rawNames := segs[2], segs[3]
			appRes := make(map[string]any)
			anyFound := false
			s.mu.Lock()
			for _, pn := range strings.Split(rawNames, ",") {
				privName := strings.TrimSpace(pn)
				if privName == "" {
					continue
				}
				found := false
				if s.securityPrivileges[appName] != nil {
					if _, exists := s.securityPrivileges[appName][privName]; exists {
						found = true
						anyFound = true
						delete(s.securityPrivileges[appName], privName)
					}
				}
				appRes[privName] = map[string]any{"found": found}
			}
			var appSnap map[string]map[string]any
			if anyFound {
				if len(s.securityPrivileges[appName]) == 0 {
					delete(s.securityPrivileges, appName)
				} else {
					appSnap = make(map[string]map[string]any, len(s.securityPrivileges[appName]))
					for k, v := range s.securityPrivileges[appName] {
						appSnap[k] = deepCloneDocMap(v)
					}
				}
			}
			s.mu.Unlock()
			if anyFound {
				s.persistSecurityPrivilegeAppCatalogR73(r.Context(), appName, appSnap)
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{
				appName: appRes,
			})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "api_key":
		if len(segs) == 4 && segs[3] == "_clear_cache" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, securityNodesCacheClearResponse())
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut:
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var body map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			if body == nil {
				body = map[string]any{}
			}
			isGrant := len(segs) == 3 && (segs[2] == "_grant" || segs[2] == "grant")
			grantType, _ := body["grant_type"].(string)
			grantType = strings.TrimSpace(grantType)
			grantUser, _ := body["username"].(string)
			grantUser = strings.TrimSpace(grantUser)
			grantPassword, _ := body["password"].(string)
			grantAccessToken, _ := body["access_token"].(string)
			grantAccessToken = strings.TrimSpace(grantAccessToken)
			grantRunAs, _ := body["run_as"].(string)
			grantRunAs = strings.TrimSpace(grantRunAs)

			if isGrant {
				switch grantType {
				case "password":
					if grantUser == "" || grantPassword == "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[username] and [password] are required for password grant")
						return
					}
				case "access_token":
					if grantAccessToken == "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[access_token] is required for access_token grant")
						return
					}
					if body["client_authentication"] != nil && strings.Count(grantAccessToken, ".") != 2 {
						writeESError(w, http.StatusBadRequest, "security_exception", "[client_authentication] not supported with the supplied access_token type")
						return
					}
				default:
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "unsupported grant_type ["+grantType+"]")
					return
				}
				if subKey, ok := body["api_key"].(map[string]any); ok && subKey != nil {
					body = subKey
				} else {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[api_key] object is required for grant")
					return
				}
			}

			name, _ := body["name"].(string)
			if strings.TrimSpace(name) == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "api_key [name] is required")
				return
			}
			nowMS := nextEntsearchMillisR68()
			var expVal any
			if expStr, okE := body["expiration"].(string); okE && strings.TrimSpace(expStr) != "" {
				durMS, valid := parsePositiveESDurationMillis(expStr)
				if !valid {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid [expiration] duration ["+expStr+"]")
					return
				}
				expVal = nowMS + durMS
			}

			s.authMu.RLock()
			basicUser := strings.TrimSpace(s.basicAuthUser)
			basicPass := s.basicAuthPass
			proxyAPIKey := strings.TrimSpace(s.apiKey)
			s.authMu.RUnlock()

			callerP := securityPrincipalFromRequestR67(r)
			if callerP == nil && !isGrant && r != nil && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
				dp, okDP, dpSt, dpReason := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, proxyAPIKey)
				if !okDP {
					if dpSt == 0 {
						dpSt = http.StatusUnauthorized
					}
					writeESError(w, dpSt, "security_exception", dpReason)
					return
				}
				callerP = dp
			}

			// Pre-verify grant credentials and generate/hash API key secret OUTSIDE s.mu.
			var grantPrincipal *securityPrincipalR67
			if isGrant {
				s.mu.RLock()
				hasDynamicSec := s.hasDynamicSecurityLockedR67()
				hasAnySecGrant := basicUser != "" || proxyAPIKey != "" || hasDynamicSec
				if grantType == "password" {
					if hasAnySecGrant {
						if basicUser != "" && grantUser == basicUser && s.securityUsers[basicUser] == nil {
							s.mu.RUnlock()
							if len(grantPassword) != len(basicPass) || subtle.ConstantTimeCompare([]byte(grantPassword), []byte(basicPass)) != 1 {
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", grantUser, r.URL.Path))
								return
							}
							grantPrincipal = &securityPrincipalR67{
								username:      grantUser,
								roles:         []string{"superuser"},
								isStaticAdmin: true,
							}
						} else {
							uObj := s.securityUsers[grantUser]
							if uObj == nil {
								s.mu.RUnlock()
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", grantUser, r.URL.Path))
								return
							}
							if en, hasEn := uObj["enabled"].(bool); hasEn && !en {
								s.mu.RUnlock()
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", grantUser, r.URL.Path))
								return
							}
							secretSnap := cloneSecretFieldsMapR68(uObj, "__password_pbkdf2", "__password_sha256", "password")
							uRoles := extractRolesListFromAnyR67(uObj["roles"])
							s.mu.RUnlock()
							if !verifySecurityUserPasswordR66(secretSnap, grantPassword) {
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", grantUser, r.URL.Path))
								return
							}
							grantPrincipal = &securityPrincipalR67{
								username: grantUser,
								roles:    uRoles,
							}
						}
					} else {
						s.mu.RUnlock()
						grantPrincipal = &securityPrincipalR67{
							username: grantUser,
							roles:    []string{"superuser"},
						}
					}
				} else {
					tokHash := sha256HexStrR67(grantAccessToken)
					for _, sess := range s.securitySessions {
						if sess == nil || sess["type"] != "oauth2_token" {
							continue
						}
						ah, _ := sess["access_hash"].(string)
						if len(ah) == len(tokHash) && subtle.ConstantTimeCompare([]byte(ah), []byte(tokHash)) == 1 {
							if expMS, okExp := toInt64(sess["expires_at"]); !okExp || expMS <= nowMS {
								continue
							}
							uName, _ := sess["username"].(string)
							if uName == "" {
								uName = "elastic"
							}
							liveRoles, okLive := s.resolveLiveOAuth2UserLockedR79(uName, basicUser, extractRolesListFromAnyR67(sess["roles"]))
							if !okLive {
								continue
							}
							grantPrincipal = &securityPrincipalR67{
								username: uName,
								roles:    liveRoles,
							}
							break
						}
					}
					type svcCand struct {
						fullKey string
						rec     map[string]any
					}
					var svcCands []svcCand
					if grantPrincipal == nil {
						for fullKey, tObj := range s.securityServiceTokens {
							if tObj == nil {
								continue
							}
							if idxSHA, hasIdx := tObj["__token_sha256_idx"].(string); hasIdx && idxSHA != "" {
								if len(idxSHA) == len(tokHash) && subtle.ConstantTimeCompare([]byte(tokHash), []byte(idxSHA)) == 1 {
									svcCands = append(svcCands, svcCand{
										fullKey: fullKey,
										rec:     cloneSecretFieldsMapR68(tObj, "__token_pbkdf2", "__token_sha256", "value"),
									})
								}
								continue
							}
							svcCands = append(svcCands, svcCand{
								fullKey: fullKey,
								rec:     cloneSecretFieldsMapR68(tObj, "__token_pbkdf2", "__token_sha256", "value"),
							})
						}
					}
					s.mu.RUnlock()
					if grantPrincipal == nil {
						for _, c := range svcCands {
							if verifyStoredSecretR67(c.rec, "__token_pbkdf2", "__token_sha256", []string{"value"}, grantAccessToken) {
								acct := c.fullKey
								if idxSlash := strings.LastIndex(c.fullKey, "/"); idxSlash > 0 {
									acct = c.fullKey[:idxSlash]
								}
								grantPrincipal = &securityPrincipalR67{
									username:       acct,
									roles:          []string{},
									isServiceToken: true,
								}
								break
							}
						}
					}
					if grantPrincipal == nil {
						writeESError(w, http.StatusUnauthorized, "security_exception", "unable to authenticate access_token for REST request ["+r.URL.Path+"]")
						return
					}
				}
			}

			secret := randomCryptoTokenB64R67(32)
			secretPBKDF2 := hashSecuritySecretPBKDF2R67(secret)

			basicUserCreate := s.snapshotBasicAuthUserR87()
			s.mu.Lock()
			if s.securityAPIKeys == nil {
				s.securityAPIKeys = make(map[string]map[string]any)
			}
			hasDynamicSecurity := len(s.securityUsers) > 0 || len(s.securityAPIKeys) > 0 || len(s.securityServiceTokens) > 0
			hasAnySecurity := basicUser != "" || proxyAPIKey != "" || hasDynamicSecurity

			ownerUsername := "elastic"
			var ownerRoles []string
			var ownerIsStatic bool
			if isGrant {
				ownerUsername = grantPrincipal.username
				ownerRoles = grantPrincipal.roles
				grantIsStatic := grantPrincipal.isStaticAdmin
				ownerIsStatic = grantIsStatic
				if hasAnySecurity && callerP == nil && !grantIsStatic {
					grantEffMaps, grantEffSuper := s.collectEffectiveRoleMapsLockedR67(grantPrincipal)
					hasGrantPriv := grantEffSuper
					if !hasGrantPriv {
						neededGrantPrivs := []string{"grant_api_key", "manage_api_key", "manage_own_api_key", "manage_security", "manage", "all"}
						for _, rm := range grantEffMaps {
							if roleHasClusterPrivilegeR67(rm, neededGrantPrivs) {
								hasGrantPriv = true
								break
							}
						}
					}
					if !hasGrantPriv {
						s.mu.Unlock()
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [cluster:admin/xpack/security/api_key/grant] is unauthorized for user [%s]", grantPrincipal.username))
						return
					}
				}
				if grantRunAs != "" && grantRunAs != grantPrincipal.username {
					if hasAnySecurity && !s.principalRunAsAllowedLockedR67(grantPrincipal, grantRunAs) {
						s.mu.Unlock()
						writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("user [%s] cannot run_as [%s]", grantPrincipal.username, grantRunAs))
						return
					}
					ownerUsername = grantRunAs
					ownerIsStatic = false
					if runAsObj := s.securityUsers[grantRunAs]; runAsObj != nil {
						if enabled, hasEnabled := runAsObj["enabled"].(bool); hasEnabled && !enabled {
							s.mu.Unlock()
							writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] via run_as", grantRunAs))
							return
						}
						ownerRoles = extractRolesListFromAnyR67(runAsObj["roles"])
					} else if grantRunAs == basicUser && basicUser != "" {
						ownerRoles = []string{"superuser"}
						ownerIsStatic = true
					} else if s.AllowTestFixtureAuth() {
						if grantRunAs == "test_admin" || grantRunAs == "x_pack_rest_user" {
							ownerRoles = []string{"superuser"}
						} else if entRoles := builtinFixtureUserRolesR68(grantRunAs); len(entRoles) > 0 {
							ownerRoles = entRoles
						} else {
							s.mu.Unlock()
							writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] via run_as", grantRunAs))
							return
						}
					} else {
						s.mu.Unlock()
						writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] via run_as", grantRunAs))
						return
					}
				}
			} else {
				if hasAnySecurity && callerP == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusUnauthorized, "security_exception", "missing authentication credentials for REST request ["+r.URL.Path+"]")
					return
				}
				if callerP != nil && callerP.username != "" {
					ownerUsername = callerP.username
					ownerRoles = callerP.roles
					ownerIsStatic = s.principalIsSuperuserLockedR67(callerP)
				}
			}

			rawRDVal, hasExplicitRDField := body["role_descriptors"]
			_, hasExplicitRDMap := rawRDVal.(map[string]any)
			hasRoleDescsFlag := hasExplicitRDField && hasExplicitRDMap
			if hasAnySecurity && !ownerIsStatic {
				callerEffMaps, callerEffSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
				hasAPIKeyPriv := callerEffSuper
				if !hasAPIKeyPriv && callerP != nil {
					neededAPIKeyPrivs := []string{"manage_api_key", "manage_own_api_key", "manage_security", "manage", "all"}
					for _, rm := range callerEffMaps {
						if roleHasClusterPrivilegeR67(rm, neededAPIKeyPrivs) {
							hasAPIKeyPriv = true
							break
						}
					}
				}
				if !isGrant && !hasAPIKeyPriv {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [cluster:admin/xpack/security/api_key/create] is unauthorized for user [%s]", ownerUsername))
					return
				}
				if isGrant && callerP == nil {
					grantEffMaps, grantEffSuper := s.collectEffectiveRoleMapsLockedR67(grantPrincipal)
					hasGrantPriv := grantEffSuper
					if !hasGrantPriv {
						neededGrantPrivs := []string{"grant_api_key", "manage_api_key", "manage_own_api_key", "manage_security", "manage", "all"}
						for _, rm := range grantEffMaps {
							if roleHasClusterPrivilegeR67(rm, neededGrantPrivs) {
								hasGrantPriv = true
								break
							}
						}
					}
					if !hasGrantPriv {
						s.mu.Unlock()
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [cluster:admin/xpack/security/api_key/grant] is unauthorized for user [%s]", grantPrincipal.username))
						return
					}
				}
				if callerP != nil && strings.EqualFold(callerP.authType, "api_key") && callerP.apiKeyID != "" {
					if parentKey := s.securityAPIKeys[callerP.apiKeyID]; parentKey != nil {
						if parentExp, okPE := toInt64(parentKey["expiration"]); okPE && parentExp > 0 {
							if expVal == nil {
								expVal = parentExp
							} else if reqExp, okRE := toInt64(expVal); okRE && reqExp > parentExp {
								expVal = parentExp
							}
						}
					}
				}
				isRestrictedKeyCaller := !isGrant && callerP != nil && strings.EqualFold(callerP.authType, "api_key") && (len(callerP.roleDescriptors) > 0 || callerP.hasRoleDescriptors)
				if isRestrictedKeyCaller {
					if !callerEffSuper {
						if rdMap, okRD := rawRDVal.(map[string]any); okRD && len(rdMap) > 0 {
							if s.roleDescriptorsExceedRoleMapsLockedR69(rdMap, callerEffMaps) {
								s.mu.Unlock()
								writeESError(w, http.StatusForbidden, "security_exception",
									fmt.Sprintf("action [cluster:admin/xpack/security/api_key/create] is unauthorized for user [%s]: requested role_descriptors exceed caller privileges", ownerUsername))
								return
							}
							body["role_descriptors"] = s.intersectRoleDescriptorMapWithMapsLockedR85(rdMap, callerEffMaps)
							hasRoleDescsFlag = true
						} else if !hasExplicitRDMap {
							body["role_descriptors"] = deepCloneAnyR68(callerP.roleDescriptors)
							hasRoleDescsFlag = len(callerP.roleDescriptors) > 0 || callerP.hasRoleDescriptors
						}
					}
				} else if rdMap, okRD := rawRDVal.(map[string]any); okRD && len(rdMap) > 0 {
					if s.roleDescriptorsExceedOwnerLockedR68(rdMap, ownerRoles) {
						s.mu.Unlock()
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [cluster:admin/xpack/security/api_key/create] is unauthorized for user [%s]: requested role_descriptors exceed caller privileges", ownerUsername))
						return
					}
				}
			}

			if len(s.securityAPIKeys) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "api_key store limit reached")
				return
			}
			keyID := "key_" + randomCryptoTokenB64R67(16)
			for s.securityAPIKeys[keyID] != nil {
				keyID = "key_" + randomCryptoTokenB64R67(16)
			}
			encoded := base64.StdEncoding.EncodeToString([]byte(keyID + ":" + secret))
			normRDs := normalizeAPIKeyRoleDescriptorsR68(body["role_descriptors"])
			_, ownerRolesSnap := s.computeAPIKeyOwnerLimitedByLockedR68(ownerUsername, basicUserCreate)
			s.securityAPIKeys[keyID] = map[string]any{
				"id":                     keyID,
				"name":                   name,
				"username":               ownerUsername,
				"realm":                  "default_native",
				"invalidated":            false,
				"creation":               nowMS,
				"expiration":             expVal,
				"metadata":               deepCloneIngestValue(body["metadata"]),
				"role_descriptors":       normRDs,
				"__has_role_descriptors": hasRoleDescsFlag,
				"__owner_roles_snapshot": ownerRolesSnap,
				"__secret_pbkdf2":        secretPBKDF2,
			}
			persistedKey := deepCloneDocMap(s.securityAPIKeys[keyID])
			s.mu.Unlock()
			s.persistSecurityAPIKeyCatalogR71(r.Context(), keyID, persistedKey)
			s.bumpSecurityEpoch()
			respObj := map[string]any{
				"id":      keyID,
				"name":    name,
				"api_key": secret,
				"encoded": encoded,
			}
			if expVal != nil {
				respObj["expiration"] = expVal
			}
			writeJSON(w, http.StatusOK, respObj)

		case http.MethodGet:
			qID := strings.TrimSpace(r.URL.Query().Get("id"))
			qName := strings.TrimSpace(r.URL.Query().Get("name"))
			qUser := strings.TrimSpace(r.URL.Query().Get("username"))
			qOwner := isTruthyBoolQueryParam(r, "owner")
			qActiveOnly := isTruthyBoolQueryParam(r, "active_only")
			qWithLimitedBy := isTruthyBoolQueryParam(r, "with_limited_by")

			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			nowMS := time.Now().UTC().UnixMilli()
			basicUserGet := s.snapshotBasicAuthUserR87()
			s.mu.RLock()
			canManageAll := s.callerCanReadAllAPIKeysLockedR79(callerP)
			if qWithLimitedBy && callerP != nil && strings.EqualFold(callerP.authType, "api_key") && !canManageAll {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/xpack/security/api_key/get] is unauthorized for api key [%s]", callerP.apiKeyID))
				return
			}
			keys := make([]any, 0, len(s.securityAPIKeys))
			for _, kObj := range s.securityAPIKeys {
				if qID != "" && kObj["id"] != qID {
					continue
				}
				if qName != "" && kObj["name"] != qName {
					continue
				}
				if qUser != "" && kObj["username"] != qUser {
					continue
				}
				if qOwner && callerP != nil && kObj["username"] != callerP.username {
					continue
				}
				if !canManageAll && callerP != nil && kObj["username"] != callerP.username {
					continue
				}
				if qActiveOnly {
					if inv, _ := kObj["invalidated"].(bool); inv {
						continue
					}
					if expV, hasE := kObj["expiration"]; hasE && expV != nil {
						if expMs, okE := toInt64(expV); okE && expMs > 0 && expMs <= nowMS {
							continue
						}
					}
				}
				san := cloneSanitizedSecurityAPIKeyR66(kObj)
				if _, hasRD := san["role_descriptors"]; !hasRD || san["role_descriptors"] == nil {
					san["role_descriptors"] = map[string]any{}
				}
				delete(san, "__owner_roles_snapshot")
				if qWithLimitedBy && kObj["type"] != "cross_cluster" {
					kOwner, _ := kObj["username"].(string)
					limBy, _ := s.computeAPIKeyOwnerLimitedByLockedR68(kOwner, basicUserGet)
					san["limited_by"] = limBy
				}
				keys = append(keys, san)
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{"api_keys": keys})

		case http.MethodDelete:
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var body map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			filterUsername, _ := body["username"].(string)
			filterRealm, _ := body["realm_name"].(string)
			filterUsername = strings.TrimSpace(filterUsername)
			filterRealm = strings.TrimSpace(filterRealm)

			var invalidated []string
			s.mu.Lock()
			canManageAll := callerP == nil || s.principalIsSuperuserLockedR67(callerP)
			if !canManageAll {
				if rms, isSup := s.collectEffectiveRoleMapsLockedR67(callerP); isSup {
					canManageAll = true
				} else {
					for _, rm := range rms {
						if roleHasClusterPrivilegeR67(rm, []string{"manage_api_key", "manage_security", "manage"}) {
							canManageAll = true
							break
						}
					}
				}
			}
			if !canManageAll && callerP != nil {
				if filterUsername != "" && filterUsername != callerP.username {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [cluster:admin/xpack/security/api_key/invalidate] is unauthorized for user [%s] with effective roles [%s], this action is granted by the cluster privileges [manage_api_key,manage_security,all]", callerP.username, strings.Join(callerP.roles, ",")))
					return
				}
				if filterRealm != "" {
					if ownerOnly, _ := body["owner"].(bool); !ownerOnly {
						s.mu.Unlock()
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [cluster:admin/xpack/security/api_key/invalidate] is unauthorized for user [%s] with effective roles [%s], this action is granted by the cluster privileges [manage_api_key,manage_security,all]", callerP.username, strings.Join(callerP.roles, ",")))
						return
					}
				}
			}
			if ids, ok := body["ids"].([]any); ok {
				for _, idAny := range ids {
					idStr := fmt.Sprintf("%v", idAny)
					if kObj, exists := s.securityAPIKeys[idStr]; exists {
						if !canManageAll && callerP != nil && kObj["username"] != callerP.username {
							s.mu.Unlock()
							writeESError(w, http.StatusForbidden, "security_exception",
								fmt.Sprintf("action [cluster:admin/xpack/security/api_key/invalidate] is unauthorized for user [%s] with effective roles [%s], this action is granted by the cluster privileges [manage_api_key,manage_security,all]", callerP.username, strings.Join(callerP.roles, ",")))
							return
						}
						kObj["invalidated"] = true
						invalidated = append(invalidated, idStr)
					}
				}
			} else if nameStr, ok := body["name"].(string); ok && nameStr != "" {
				for idStr, kObj := range s.securityAPIKeys {
					if kObj["name"] == nameStr && (canManageAll || callerP == nil || kObj["username"] == callerP.username) {
						kObj["invalidated"] = true
						invalidated = append(invalidated, idStr)
					}
				}
			} else if filterUsername != "" || filterRealm != "" {
				for idStr, kObj := range s.securityAPIKeys {
					uMatch := filterUsername == "" || kObj["username"] == filterUsername
					rMatch := filterRealm == "" || kObj["realm"] == filterRealm
					if uMatch && rMatch && (canManageAll || callerP == nil || kObj["username"] == callerP.username) {
						kObj["invalidated"] = true
						invalidated = append(invalidated, idStr)
					}
				}
			}
			persistedInvalidated := make(map[string]map[string]any, len(invalidated))
			for _, idStr := range invalidated {
				if kObj := s.securityAPIKeys[idStr]; kObj != nil {
					persistedInvalidated[idStr] = deepCloneDocMap(kObj)
				}
			}
			s.mu.Unlock()
			for idStr, kObj := range persistedInvalidated {
				s.persistSecurityAPIKeyCatalogR71(r.Context(), idStr, kObj)
			}
			if len(invalidated) > 0 {
				s.bumpSecurityEpoch()
			}
			if invalidated == nil {
				invalidated = []string{}
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"invalidated_api_keys":            invalidated,
				"previously_invalidated_api_keys": []string{},
				"error_count":                     0,
			})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "_query":
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

	case "_clear_api_key_cache":
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, securityNodesCacheClearResponse())

	case "oauth2":
		if len(segs) == 3 && segs[2] == "token" {
			switch r.Method {
			case http.MethodPost, http.MethodPut:
				bodyBytes, ok := readRequestBody(w, r)
				if !ok {
					return
				}
				var body map[string]any
				if len(bytes.TrimSpace(bodyBytes)) > 0 {
					if err := json.Unmarshal(bodyBytes, &body); err != nil {
						writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
						return
					}
				}
				if body == nil {
					body = map[string]any{}
				}
				grantType, _ := body["grant_type"].(string)
				grantType = strings.TrimSpace(grantType)
				if grantType == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[grant_type] is required")
					return
				}

				s.authMu.RLock()
				basicUser := strings.TrimSpace(s.basicAuthUser)
				basicPass := s.basicAuthPass
				proxyAPIKey := strings.TrimSpace(s.apiKey)
				s.authMu.RUnlock()

				callerP := securityPrincipalFromRequestR67(r)
				now := time.Now().UTC()
				nowMS := now.UnixMilli()

				authUser := "elastic"
				authRoles := []string{"superuser"}
				authFullName := "Built-in Superuser"
				authEmail := ""
				authMeta := map[string]any{}

				// Pre-verify password and client_credentials OUTSIDE s.mu so PBKDF2 never holds s.mu.
				if grantType == "client_credentials" && callerP == nil && r != nil && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
					dp, okDP, dpSt, dpReason := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, proxyAPIKey)
					if !okDP {
						if dpSt == 0 {
							dpSt = http.StatusUnauthorized
						}
						writeESError(w, dpSt, "security_exception", dpReason)
						return
					}
					callerP = dp
				}
				if grantType == "client_credentials" && callerP != nil && strings.EqualFold(callerP.authType, "api_key") {
					writeESError(w, http.StatusForbidden, "security_exception", "API keys cannot be used to obtain OAuth2 client_credentials tokens")
					return
				}

				switch grantType {
				case "password":
					u, _ := body["username"].(string)
					u = strings.TrimSpace(u)
					pw, _ := body["password"].(string)
					if u == "" || pw == "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[username] and [password] are required")
						return
					}
					s.mu.RLock()
					hasAnySec := basicUser != "" || proxyAPIKey != "" || s.hasDynamicSecurityLockedR67()
					uObj := s.securityUsers[u]
					if hasAnySec || uObj != nil {
						if basicUser != "" && u == basicUser && uObj == nil {
							s.mu.RUnlock()
							if len(pw) != len(basicPass) || subtle.ConstantTimeCompare([]byte(pw), []byte(basicPass)) != 1 {
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path))
								return
							}
						} else {
							if uObj == nil {
								s.mu.RUnlock()
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path))
								return
							}
							if en, hasEn := uObj["enabled"].(bool); hasEn && !en {
								s.mu.RUnlock()
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path))
								return
							}
							secretSnap := cloneSecretFieldsMapR68(uObj, "__password_pbkdf2", "__password_sha256", "password")
							uRoles := extractRolesListFromAnyR67(uObj["roles"])
							uFullName, _ := uObj["full_name"].(string)
							uEmail, _ := uObj["email"].(string)
							var uMeta map[string]any
							if m, okM := uObj["metadata"].(map[string]any); okM {
								uMeta = deepCloneDocMap(m)
							}
							s.mu.RUnlock()
							if !verifySecurityUserPasswordR66(secretSnap, pw) {
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path))
								return
							}
							authRoles = uRoles
							authFullName = uFullName
							authEmail = uEmail
							if uMeta != nil {
								authMeta = uMeta
							}
						}
					} else {
						s.mu.RUnlock()
					}
					authUser = u

				case "client_credentials":
					if callerP == nil {
						cid, _ := body["client_id"].(string)
						cid = strings.TrimSpace(cid)
						csec, _ := body["client_secret"].(string)
						if cid != "" && csec != "" {
							s.mu.RLock()
							uObj := s.securityUsers[cid]
							if basicUser != "" && cid == basicUser && uObj == nil {
								s.mu.RUnlock()
								if len(csec) == len(basicPass) && subtle.ConstantTimeCompare([]byte(csec), []byte(basicPass)) == 1 {
									callerP = &securityPrincipalR67{username: cid, roles: []string{"superuser"}, isStaticAdmin: true}
								}
							} else if uObj != nil {
								en, hasEn := uObj["enabled"].(bool)
								if !hasEn || en {
									secretSnap := cloneSecretFieldsMapR68(uObj, "__password_pbkdf2", "__password_sha256", "password")
									fn, _ := uObj["full_name"].(string)
									em, _ := uObj["email"].(string)
									cRoles := extractRolesListFromAnyR67(uObj["roles"])
									s.mu.RUnlock()
									if verifySecurityUserPasswordR66(secretSnap, csec) {
										callerP = &securityPrincipalR67{
											username: cid,
											roles:    cRoles,
											fullName: fn,
											email:    em,
										}
									}
								} else {
									s.mu.RUnlock()
								}
							} else {
								s.mu.RUnlock()
							}
						}
					}
					s.mu.RLock()
					hasAnySec := basicUser != "" || proxyAPIKey != "" || s.hasDynamicSecurityLockedR67()
					s.mu.RUnlock()
					if hasAnySec && callerP == nil {
						writeESError(w, http.StatusUnauthorized, "security_exception", "unable to authenticate client_credentials for REST request ["+r.URL.Path+"]")
						return
					}
					if callerP != nil {
						authUser = callerP.username
						if len(callerP.roles) > 0 {
							authRoles = append([]string(nil), callerP.roles...)
						} else {
							authRoles = []string{}
						}
						if callerP.fullName != "" {
							authFullName = callerP.fullName
						}
						authEmail = callerP.email
						if len(callerP.metadata) > 0 {
							authMeta = deepCloneDocMap(callerP.metadata)
						}
					}
				}

				s.mu.Lock()
				if s.securitySessions == nil {
					s.securitySessions = make(map[string]map[string]any)
				}

				switch grantType {
				case "password", "client_credentials":
					// Already verified outside s.mu.

				case "refresh_token":
					refTok, _ := body["refresh_token"].(string)
					refTok = strings.TrimSpace(refTok)
					if refTok == "" {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[refresh_token] is required")
						return
					}
					refHash := sha256HexStrR67(refTok)
					matchedKey := ""
					var matchedSess map[string]any
					for sk, sess := range s.securitySessions {
						if sess == nil || sess["type"] != "oauth2_token" {
							continue
						}
						rh, _ := sess["refresh_hash"].(string)
						if len(rh) == len(refHash) && subtle.ConstantTimeCompare([]byte(rh), []byte(refHash)) == 1 {
							if expMS, okExp := toInt64(sess["expires_at"]); okExp && expMS > nowMS {
								matchedKey = sk
								matchedSess = sess
							}
							break
						}
					}
					if matchedSess == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusUnauthorized, "security_exception", "invalid or expired [refresh_token]")
						return
					}
					delete(s.securitySessions, matchedKey)
					if u, _ := matchedSess["username"].(string); u != "" {
						authUser = u
					}
					liveRoles, okLive := s.resolveLiveOAuth2UserLockedR79(authUser, basicUser, extractRolesListFromAnyR67(matchedSess["roles"]))
					if !okLive {
						s.mu.Unlock()
						writeESError(w, http.StatusUnauthorized, "security_exception", "unable to refresh token for inactive user ["+authUser+"]")
						return
					}
					authRoles = liveRoles
					authFullName, _ = matchedSess["full_name"].(string)
					authEmail, _ = matchedSess["email"].(string)
					if m, okM := matchedSess["metadata"].(map[string]any); okM {
						authMeta = deepCloneDocMap(m)
					}

				default:
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "unsupported grant_type ["+grantType+"]")
					return
				}

				accessTok := "oauth2_" + randomCryptoTokenB64R67(32)
				refreshTok := "oauth2ref_" + randomCryptoTokenB64R67(32)
				accessHash := sha256HexStrR67(accessTok)
				refreshHash := sha256HexStrR67(refreshTok)
				evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
				s.securityTokensInitialized = true
				s.securitySessions["oauth2:"+accessHash] = map[string]any{
					"type":         "oauth2_token",
					"access_hash":  accessHash,
					"refresh_hash": refreshHash,
					"username":     authUser,
					"roles":        append([]string(nil), authRoles...),
					"full_name":    authFullName,
					"email":        authEmail,
					"metadata":     deepCloneDocMap(authMeta),
					"created_at":   now.Format("2006-01-02T15:04:05.000Z"),
					"expires_at":   nowMS + int64(1200*1000),
				}
				s.mu.Unlock()
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{
					"access_token":  accessTok,
					"type":          "Bearer",
					"expires_in":    1200,
					"refresh_token": refreshTok,
					"authentication": map[string]any{
						"username":             authUser,
						"roles":                authRoles,
						"full_name":            authFullName,
						"email":                authEmail,
						"metadata":             authMeta,
						"enabled":              true,
						"authentication_realm": map[string]any{"name": "default_native", "type": "native"},
						"lookup_realm":         map[string]any{"name": "default_native", "type": "native"},
						"authentication_type":  "token",
					},
				})
			case http.MethodDelete:
				bodyBytes, ok := readRequestBody(w, r)
				if !ok {
					return
				}
				var body map[string]any
				if len(bytes.TrimSpace(bodyBytes)) > 0 {
					if err := json.Unmarshal(bodyBytes, &body); err != nil {
						writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
						return
					}
				}
				rawTok, _ := body["token"].(string)
				rawRef, _ := body["refresh_token"].(string)
				rawUser, _ := body["username"].(string)
				rawRealm, _ := body["realm_name"].(string)
				rawTok = strings.TrimSpace(rawTok)
				rawRef = strings.TrimSpace(rawRef)
				rawUser = strings.TrimSpace(rawUser)
				rawRealm = strings.TrimSpace(rawRealm)
				if rawTok == "" && rawRef == "" && rawUser == "" && rawRealm == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[token], [refresh_token], [username], or [realm_name] is required")
					return
				}
				tokHash := ""
				if rawTok != "" {
					tokHash = sha256HexStrR67(rawTok)
				} else if rawRef != "" {
					tokHash = sha256HexStrR67(rawRef)
				}
				invCount := 0
				byUserOrRealm := (rawTok == "" && rawRef == "") && (rawUser != "" || rawRealm != "")
				s.mu.Lock()
				tokensReady := s.securityTokensInitialized
				if (rawTok != "" || rawRef != "") && !tokensReady {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "token could not be parsed")
					return
				}
				if s.securitySessions != nil {
					for sk, sess := range s.securitySessions {
						if sess == nil || sess["type"] != "oauth2_token" {
							continue
						}
						ah, _ := sess["access_hash"].(string)
						rh, _ := sess["refresh_hash"].(string)
						su, _ := sess["username"].(string)
						matched := false
						if tokHash != "" && ((len(ah) == len(tokHash) && subtle.ConstantTimeCompare([]byte(ah), []byte(tokHash)) == 1) ||
							(len(rh) == len(tokHash) && subtle.ConstantTimeCompare([]byte(rh), []byte(tokHash)) == 1)) {
							matched = true
						} else if rawUser != "" && su == rawUser {
							matched = true
						} else if rawRealm != "" && (rawRealm == "default_native" || rawRealm == "native") {
							matched = true
						}
						if matched {
							delete(s.securitySessions, sk)
							if byUserOrRealm {
								invCount += 2
							} else {
								invCount++
							}
						}
					}
				}
				s.mu.Unlock()
				if invCount > 0 {
					s.bumpSecurityEpoch()
				}
				respPayload := map[string]any{
					"invalidated_tokens":            invCount,
					"previously_invalidated_tokens": 0,
					"error_count":                   0,
				}
				if (rawTok != "" || rawRef != "") && invCount == 0 {
					writeJSON(w, http.StatusNotFound, respPayload)
					return
				}
				writeJSON(w, http.StatusOK, respPayload)
			default:
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			}
			return
		}
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

	case "service":
		builtinServiceAccounts := map[string]map[string]any{
			"elastic/enterprise-search-server": {
				"role_descriptor": map[string]any{
					"cluster": []string{"monitor"},
					"indices": []any{},
				},
			},
			"elastic/fleet-server": {
				"role_descriptor": map[string]any{
					"cluster": []string{"monitor", "manage_fleet"},
					"indices": []any{},
				},
			},
			"elastic/fleet-server-remote": {
				"role_descriptor": map[string]any{
					"cluster": []string{"monitor"},
					"indices": []any{},
				},
			},
			"elastic/kibana": {
				"role_descriptor": map[string]any{
					"cluster": []string{"monitor"},
					"indices": []any{},
				},
			},
		}
		if len(segs) == 2 || len(segs) == 3 || (len(segs) == 4 && segs[3] != "credential") {
			nsFilter := ""
			svcFilter := ""
			if len(segs) >= 3 {
				nsFilter = strings.TrimSpace(segs[2])
			}
			if len(segs) >= 4 {
				svcFilter = strings.TrimSpace(segs[3])
			}
			filtered := make(map[string]any)
			for k, v := range builtinServiceAccounts {
				parts := strings.SplitN(k, "/", 2)
				if nsFilter != "" && parts[0] != nsFilter {
					continue
				}
				if svcFilter != "" && parts[1] != svcFilter {
					continue
				}
				filtered[k] = v
			}
			writeJSON(w, http.StatusOK, filtered)
			return
		}
		if len(segs) >= 6 && segs[4] == "credential" && segs[5] == "token" {
			ns, svc := segs[2], segs[3]
			acct := ns + "/" + svc
			tokenName := ""
			if len(segs) >= 7 {
				tokenName = segs[6]
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			switch r.Method {
			case http.MethodPost, http.MethodPut:
				if tokenName == "" {
					tokenName = "token-" + randomCryptoTokenB64R67(8)
				}
				rawTokenVal := "aae_" + randomCryptoTokenB64R67(32)
				tokHash := hashSecuritySecretPBKDF2R67(rawTokenVal)
				tokIdxSHA := sha256HexStrR67(rawTokenVal)
				nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
				s.mu.Lock()
				if configured && !s.principalHasClusterPrivLockedR67(callerP, "manage_security", "manage") {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:admin/xpack/security/service/credential/token/create] is unauthorized for user [%s]", callerP.username))
					return
				}
				if s.securityServiceTokens == nil {
					s.securityServiceTokens = make(map[string]map[string]any)
				}
				fullKey := acct + "/" + tokenName
				if _, existed := s.securityServiceTokens[fullKey]; !existed && len(s.securityServiceTokens) >= maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "service token store limit reached")
					return
				}
				tokRec := map[string]any{
					"name":               tokenName,
					"created_at":         nowISO,
					"__token_pbkdf2":     tokHash,
					"__token_sha256_idx": tokIdxSHA,
				}
				s.securityServiceTokens[fullKey] = tokRec
				tokSnap := deepCloneDocMap(tokRec)
				s.mu.Unlock()
				s.persistSecurityServiceTokenCatalogR73(r.Context(), fullKey, tokSnap)
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{
					"created": true,
					"token": map[string]any{
						"name":  tokenName,
						"value": rawTokenVal,
					},
				})
			case http.MethodGet:
				s.mu.RLock()
				if configured && !s.principalHasClusterPrivLockedR67(callerP, "read_security", "manage_security", "manage") {
					s.mu.RUnlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:monitor/xpack/security/service/credential/token/get] is unauthorized for user [%s]", callerP.username))
					return
				}
				tokens := make(map[string]any)
				prefix := acct + "/"
				for k, v := range s.securityServiceTokens {
					if strings.HasPrefix(k, prefix) {
						tName := strings.TrimPrefix(k, prefix)
						tokens[tName] = sanitizeServiceTokenCopyR67(v)
					}
				}
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"service_account": acct,
					"count":           len(tokens),
					"tokens":          tokens,
				})
			case http.MethodDelete:
				s.mu.Lock()
				if configured && !s.principalHasClusterPrivLockedR67(callerP, "manage_security", "manage") {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:admin/xpack/security/service/credential/token/delete] is unauthorized for user [%s]", callerP.username))
					return
				}
				key := acct + "/" + tokenName
				_, existed := s.securityServiceTokens[key]
				delete(s.securityServiceTokens, key)
				s.mu.Unlock()
				if existed {
					s.deleteSecurityServiceTokenCatalogR73(r.Context(), key)
					s.bumpSecurityEpoch()
				}
				writeJSON(w, http.StatusOK, map[string]any{"found": existed})
			default:
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			}
			return
		}
		if len(segs) == 5 && segs[4] == "credential" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			ns, svc := segs[2], segs[3]
			acct := ns + "/" + svc
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			s.mu.RLock()
			if configured && !s.principalHasClusterPrivLockedR67(callerP, "read_security", "manage_security", "manage") {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:monitor/xpack/security/service/credential/get] is unauthorized for user [%s]", callerP.username))
				return
			}
			tokens := make(map[string]any)
			prefix := acct + "/"
			for k, v := range s.securityServiceTokens {
				if strings.HasPrefix(k, prefix) && v != nil {
					tName := strings.TrimPrefix(k, prefix)
					tokens[tName] = map[string]any{}
				}
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"service_account": acct,
				"count":           len(tokens) + 1,
				"tokens":          tokens,
				"nodes_credentials": map[string]any{
					"_nodes": map[string]any{"total": 1, "successful": 1, "failed": 0},
					"file_tokens": map[string]any{
						"token1": map[string]any{
							"nodes": []string{"yamlRestTest-0"},
						},
					},
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": strings.Join(segs[2:], "/")})

	case "role_mapping":
		if len(segs) == 2 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.RLock()
			out := make(map[string]any, len(s.securityRoleMappings))
			for k, v := range s.securityRoleMappings {
				out[k] = deepCloneDocMap(v)
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
		mappingName := strings.TrimSpace(segs[2])
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			roles, hasRoles := body["roles"].([]any)
			if !hasRoles || len(roles) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [roles] is required;")
				return
			}
			enabled := true
			if b, ok := body["enabled"].(bool); ok {
				enabled = b
			}
			rules, _ := body["rules"].(map[string]any)
			if rules == nil {
				rules = map[string]any{}
			}
			meta, _ := body["metadata"].(map[string]any)
			if meta == nil {
				meta = map[string]any{}
			}
			entry := map[string]any{
				"enabled":  enabled,
				"roles":    roles,
				"rules":    rules,
				"metadata": meta,
			}
			if rls, ok := body["role_templates"].([]any); ok {
				entry["role_templates"] = rls
			}
			s.mu.Lock()
			if s.securityRoleMappings == nil {
				s.securityRoleMappings = make(map[string]map[string]any)
			}
			_, existed := s.securityRoleMappings[mappingName]
			if !existed && len(s.securityRoleMappings) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "role_mapping store limit reached")
				return
			}
			mappingSnap := deepCloneDocMap(entry)
			mappingPersistCopy := deepCloneDocMap(mappingSnap)
			s.securityRoleMappings[mappingName] = mappingSnap
			s.mu.Unlock()
			s.persistSecurityRoleMappingCatalogR73(r.Context(), mappingName, mappingPersistCopy)
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"role_mapping": map[string]any{"created": !existed},
			})
		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			out := make(map[string]any)
			if mappingName == "_all" || mappingName == "*" {
				for k, v := range s.securityRoleMappings {
					out[k] = deepCloneDocMap(v)
				}
			} else {
				for _, pat := range strings.Split(mappingName, ",") {
					pat = strings.TrimSpace(pat)
					if pat == "" {
						continue
					}
					if strings.ContainsAny(pat, "*?") {
						for k, v := range s.securityRoleMappings {
							if matchWildcardPattern(pat, k) {
								out[k] = deepCloneDocMap(v)
							}
						}
					} else if v, exists := s.securityRoleMappings[pat]; exists {
						out[pat] = deepCloneDocMap(v)
					} else {
						s.mu.RUnlock()
						if r.Method == http.MethodHead {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("role_mapping [%s] not found", pat))
						return
					}
				}
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodDelete:
			s.mu.Lock()
			_, exists := s.securityRoleMappings[mappingName]
			if exists {
				delete(s.securityRoleMappings, mappingName)
			}
			s.mu.Unlock()
			if exists {
				s.deleteSecurityRoleMappingCatalogR73(r.Context(), mappingName)
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{"found": exists})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "enroll":
		if len(segs) == 3 && (segs[2] == "kibana" || segs[2] == "node") {
			if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			if segs[2] == "kibana" {
				writeJSON(w, http.StatusOK, map[string]any{
					"token": map[string]any{
						"name":  "doris-enrollment-kibana",
						"value": "doris-enrollment-token-kibana-" + randomCryptoTokenB64R67(16),
					},
					"http_ca": "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
				})
				return
			}
			// #nosec G101 -- synthetic enrollment certificate placeholders for Elasticsearch enroll/node REST compatibility
			writeJSON(w, http.StatusOK, map[string]any{
				"http_ca_key":       "doris-http-ca-key",
				"http_ca_cert":      "doris-http-ca-cert",
				"transport_ca_cert": "doris-transport-ca-cert",
				"transport_key":     "doris-transport-key",
				"transport_cert":    "doris-transport-cert",
				"nodes_addresses":   []string{"127.0.0.1:9300"},
			})
			return
		}
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

	case "realm":
		if len(segs) == 4 && segs[3] == "_clear_cache" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
				"cluster_name": "apache-doris-search-cluster",
				"nodes":        map[string]any{"doris-fe-1": map[string]any{"name": "doris-fe-1"}},
			})
			return
		}
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

// handleLogstashPipeline implements `PUT/GET/DELETE /_logstash/pipeline/{id}` and `GET /_logstash/pipeline` (F8).
func (s *Server) handleLogstashPipeline(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 || segs[1] != "pipeline" {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	id := ""
	if len(segs) >= 3 {
		id = strings.TrimSpace(segs[2])
	}
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var body map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
				return
			}
		}
		pipeStr, _ := body["pipeline"].(string)
		if strings.TrimSpace(pipeStr) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[pipeline] property is required")
			return
		}
		s.mu.Lock()
		if s.logstashPipelines == nil {
			s.logstashPipelines = make(map[string]map[string]any)
		}
		if _, exists := s.logstashPipelines[id]; !exists && len(s.logstashPipelines) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "logstash pipeline store limit reached")
			return
		}
		cp := deepCloneDocMap(body)
		cp["last_modified"] = "2026-01-01T00:00:00.000Z"
		if cp["username"] == nil {
			cp["username"] = "elastic"
		}
		if cp["description"] == nil {
			cp["description"] = ""
		}
		if cp["pipeline_metadata"] == nil {
			cp["pipeline_metadata"] = map[string]any{
				"type":    "logstash_pipeline",
				"version": "1",
			}
		}
		if cp["pipeline_settings"] == nil {
			cp["pipeline_settings"] = map[string]any{
				"pipeline.workers":        1,
				"pipeline.batch.size":     125,
				"pipeline.batch.delay":    50,
				"queue.type":              "memory",
				"queue.max_bytes.number":  1024,
				"queue.max_bytes.units":   "mb",
				"queue.checkpoint.writes": 1024,
			}
		}
		s.logstashPipelines[id] = cp
		s.mu.Unlock()
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		out := make(map[string]any)
		if id == "" || id == "_all" || id == "*" {
			for k, v := range s.logstashPipelines {
				out[k] = deepCloneDocMap(v)
			}
		} else {
			for _, pat := range strings.Split(id, ",") {
				pat = strings.TrimSpace(pat)
				if pat == "" {
					continue
				}
				if strings.ContainsAny(pat, "*?") {
					for k, v := range s.logstashPipelines {
						if matchWildcardPattern(pat, k) {
							out[k] = deepCloneDocMap(v)
						}
					}
				} else if v, exists := s.logstashPipelines[pat]; exists {
					out[pat] = deepCloneDocMap(v)
				} else {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("logstash pipeline [%s] not found", pat))
					return
				}
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			if id != "" && id != "_all" && id != "*" && len(out) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		s.mu.Lock()
		if _, exists := s.logstashPipelines[id]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("logstash pipeline [%s] not found", id))
			return
		}
		delete(s.logstashPipelines, id)
		s.mu.Unlock()
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func parseJSONBody(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return nil, false
	}
	body := make(map[string]any)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", "failed to parse request body: "+err.Error())
			return nil, false
		}
	}
	return body, true
}

var validInferenceTaskTypes = map[string]bool{
	"completion":       true,
	"text_embedding":   true,
	"sparse_embedding": true,
	"rerank":           true,
	"chat_completion":  true,
	"classification":   true,
	"ner":              true,
}

func tokenizeRerankAlphaNumR70(s string) []string {
	var tokens []string
	var cur strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func scoreRerankDocumentR70(service, queryStr, docText string, idx int) float64 {
	const maxRerankQueryTokensR71 = 256
	if strings.EqualFold(strings.TrimSpace(service), "test_reranking_service") {
		qSet := make(map[string]bool)
		for _, tok := range tokenizeRerankAlphaNumR70(queryStr) {
			if len([]rune(tok)) >= 4 {
				qSet[tok] = true
				if len(qSet) >= maxRerankQueryTokensR71 {
					break
				}
			}
		}
		var matches int
		if len(qSet) > 0 {
			for _, dt := range tokenizeRerankAlphaNumR70(docText) {
				if qSet[dt] {
					matches++
				}
			}
		}
		score := float64(matches) * 0.2
		if score > 1.0 {
			score = 1.0
		}
		return float64(int(math.Round(score*1000))) / 1000.0
	}
	rawWords := strings.Fields(strings.ToLower(queryStr))
	seenWords := make(map[string]struct{}, len(rawWords))
	qWords := make([]string, 0, min(len(rawWords), maxRerankQueryTokensR71))
	for _, qw := range rawWords {
		if qw == "" {
			continue
		}
		if _, dup := seenWords[qw]; dup {
			continue
		}
		seenWords[qw] = struct{}{}
		qWords = append(qWords, qw)
		if len(qWords) >= maxRerankQueryTokensR71 {
			break
		}
	}
	lowerInp := strings.ToLower(docText)
	var matches int
	for _, qw := range qWords {
		if strings.Contains(lowerInp, qw) {
			matches++
		}
	}
	score := float64(matches) + 1.0/float64(idx+2)
	return float64(int(score*1000)) / 1000.0
}

func computeDeterministicEmbedding(input string) []float64 {
	var h0, h1, h2, h3 uint32 = 2166136261, 2166136261 ^ 0x9e3779b9, 2166136261 ^ 0x85ebca6b, 2166136261 ^ 0xc2b2ae35
	for i := 0; i < len(input); i++ {
		b := uint32(input[i])
		h0 = (h0 ^ b) * 16777619
		h1 = (h1 ^ (b + 17)) * 16777619
		h2 = (h2 ^ (b + 31)) * 16777619
		h3 = (h3 ^ (b + 47)) * 16777619
	}
	norm := func(v uint32) float64 {
		val := float64(v%2000)/1000.0 - 1.0
		return float64(int(val*1000)) / 1000.0
	}
	return []float64{norm(h0), norm(h1), norm(h2), norm(h3)}
}

func computeDeterministicSparseEmbedding(input string) map[string]float64 {
	out := make(map[string]float64)
	words := strings.Fields(strings.ToLower(input))
	for idx, w := range words {
		clean := strings.Trim(w, ".,!?;:\"'()[]{}")
		if clean == "" {
			continue
		}
		weight := 1.0 + float64((len(clean)+idx)%10)*0.15
		out[clean] = float64(int(weight*100)) / 100.0
	}
	if len(out) == 0 {
		out["_empty"] = 0.1
	}
	return out
}

// handleInferenceAPI implements `/_inference` and `/_inference/*` (Round 54 F2).
func (s *Server) handleInferenceAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if s.handleInferenceStreamOrPostRound57(w, r, segs) {
		return
	}
	var taskType, inferenceID string
	if len(segs) == 2 {
		if validInferenceTaskTypes[segs[1]] && r.Method == http.MethodGet {
			taskType = segs[1]
		} else {
			inferenceID = segs[1]
		}
	} else if len(segs) >= 3 {
		taskType = segs[1]
		inferenceID = segs[2]
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		if inferenceID != "" && inferenceID != "_all" && !strings.Contains(inferenceID, "*") {
			ep, exists := s.inferenceEndpoints[inferenceID]
			if !exists && validInferenceTaskTypes[inferenceID] && taskType == "" {
				taskType = inferenceID
				inferenceID = ""
			} else if !exists || (taskType != "" && taskType != "_all" && !strings.Contains(taskType, "*") && ep["task_type"] != taskType) {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint not found [%s]", inferenceID))
				return
			} else {
				epCopy := redactInferenceEndpointCopyR67(ep)
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusOK)
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"endpoints": []any{epCopy}})
				return
			}
		}
		ids := make([]string, 0, len(s.inferenceEndpoints))
		for id := range s.inferenceEndpoints {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		endpoints := make([]any, 0, len(ids))
		for _, id := range ids {
			ep := s.inferenceEndpoints[id]
			if inferenceID != "" && !matchWildcardPattern(inferenceID, id) {
				continue
			}
			if taskType != "" && taskType != "_all" && !matchWildcardPattern(taskType, fmt.Sprintf("%v", ep["task_type"])) {
				continue
			}
			endpoints = append(endpoints, redactInferenceEndpointCopyR67(ep))
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"endpoints": endpoints})

	case http.MethodPut:
		if inferenceID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: inference_id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if taskType == "" {
			taskType, _ = body["task_type"].(string)
		}
		if !validInferenceTaskTypes[taskType] {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unknown task_type [%s]", taskType))
			return
		}
		service, _ := body["service"].(string)
		if strings.TrimSpace(service) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: service is missing;")
			return
		}
		serviceSettings, _ := body["service_settings"].(map[string]any)
		if serviceSettings == nil {
			serviceSettings = map[string]any{}
		}
		taskSettings, _ := body["task_settings"].(map[string]any)
		if taskSettings == nil {
			taskSettings = map[string]any{}
		}
		for _, sm := range []map[string]any{serviceSettings, taskSettings} {
			if rawDim, hasDim := sm["dimensions"]; hasDim && rawDim != nil {
				dims, okD := extractIntFromSettingMapR69(sm, "dimensions")
				if !okD || dims < 1 || dims > maxInferenceEmbeddingDimensionsR70 {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("[dimensions] must be between 1 and %d", maxInferenceEmbeddingDimensionsR70))
					return
				}
			}
		}
		ep := map[string]any{
			"inference_id":     inferenceID,
			"task_type":        taskType,
			"service":          service,
			"service_settings": deepCloneDocMap(serviceSettings),
			"task_settings":    deepCloneDocMap(taskSettings),
		}
		if chunking, hasChunk := body["chunking_settings"]; hasChunk && chunking != nil {
			ep["chunking_settings"] = deepCloneIngestValue(chunking)
		}
		s.mu.Lock()
		if s.inferenceEndpoints == nil {
			s.inferenceEndpoints = make(map[string]map[string]any)
		}
		if _, exists := s.inferenceEndpoints[inferenceID]; !exists && len(s.inferenceEndpoints) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "inference endpoint store limit reached")
			return
		}
		s.inferenceEndpoints[inferenceID] = ep
		epPersist := deepCloneDocMap(ep)
		epResp := redactInferenceEndpointCopyR67(ep)
		s.mu.Unlock()
		s.persistInferenceEndpointCatalogR72(r.Context(), inferenceID, epPersist)
		writeJSON(w, http.StatusOK, epResp)

	case http.MethodPost:
		if inferenceID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: inference_id is missing;")
			return
		}
		if taskType != "" && taskType != "chunking" && !validInferenceTaskTypes[taskType] {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unknown task_type [%s]", taskType))
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		s.mu.RLock()
		ep, exists := s.inferenceEndpoints[inferenceID]
		var epSnap map[string]any
		var epTaskType string
		if exists && ep != nil {
			epSnap = deepCloneDocMap(ep)
			epTaskType, _ = epSnap["task_type"].(string)
		}
		s.mu.RUnlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint not found [%s]", inferenceID))
			return
		}
		isChunkingAction := taskType == "chunking" && (epTaskType == "text_embedding" || epTaskType == "sparse_embedding")
		if taskType != "" && taskType != "_inference" && taskType != epTaskType && !isChunkingAction {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Inference endpoint [%s] is for task [%s], not [%s]", inferenceID, epTaskType, taskType))
			return
		}
		rawInput, hasInput := body["input"]
		if !hasInput || rawInput == nil {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input is missing;")
			return
		}
		var inputs []string
		switch iv := rawInput.(type) {
		case string:
			inputs = []string{iv}
		case []any:
			if len(iv) > 1024 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("inference input batch size [%d] exceeds maximum [1024]", len(iv)))
				return
			}
			for _, item := range iv {
				inputs = append(inputs, fmt.Sprintf("%v", item))
			}
		default:
			inputs = []string{fmt.Sprintf("%v", iv)}
		}
		if isChunkingAction {
			results := make([]any, 0, len(inputs))
			for _, inp := range inputs {
				var chunks []any
				for _, part := range strings.Split(strings.ReplaceAll(inp, "\n", ". "), ". ") {
					trimmed := strings.TrimSpace(part)
					if trimmed != "" {
						chunks = append(chunks, trimmed)
					}
				}
				if len(chunks) == 0 {
					chunks = []any{inp}
				}
				results = append(results, map[string]any{"chunks": chunks})
			}
			writeJSON(w, http.StatusOK, map[string]any{"results": results})
			return
		}
		switch epTaskType {
		case "text_embedding":
			embeddings := make([]any, 0, len(inputs))
			for _, inp := range inputs {
				embeddings = append(embeddings, map[string]any{
					"embedding": computeEndpointTextEmbeddingR69(epSnap, inp),
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"inference_id":   inferenceID,
				"task_type":      "text_embedding",
				"text_embedding": embeddings,
			})
		case "sparse_embedding":
			embeddings := make([]any, 0, len(inputs))
			for _, inp := range inputs {
				embeddings = append(embeddings, map[string]any{
					"is_truncated": false,
					"embedding":    computeEndpointSparseEmbeddingR69(epSnap, inp, false),
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"inference_id":     inferenceID,
				"task_type":        "sparse_embedding",
				"sparse_embedding": embeddings,
			})
		case "rerank":
			queryStr, _ := body["query"].(string)
			serviceName := fmt.Sprintf("%v", epSnap["service"])
			type rerankEntry struct {
				index int
				score float64
				text  string
			}
			entries := make([]rerankEntry, 0, len(inputs))
			for idx, inp := range inputs {
				score := scoreRerankDocumentR70(serviceName, queryStr, inp, idx)
				entries = append(entries, rerankEntry{index: idx, score: score, text: inp})
			}
			sort.SliceStable(entries, func(i, j int) bool {
				return entries[i].score > entries[j].score
			})
			results := make([]any, 0, len(entries))
			for _, e := range entries {
				results = append(results, map[string]any{
					"index": e.index,
					"score": e.score,
					"text":  e.text,
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"inference_id": inferenceID,
				"task_type":    "rerank",
				"rerank":       results,
			})
		default:
			completions := make([]any, 0, len(inputs))
			for _, inp := range inputs {
				completions = append(completions, map[string]any{
					"result": "completed: " + inp,
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"inference_id": inferenceID,
				"task_type":    epTaskType,
				"completion":   completions,
			})
		}

	case http.MethodDelete:
		if inferenceID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: inference_id is missing;")
			return
		}
		s.mu.Lock()
		ep, exists := s.inferenceEndpoints[inferenceID]
		if !exists || (taskType != "" && taskType != "_all" && !strings.Contains(taskType, "*") && ep["task_type"] != taskType) {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint not found [%s]", inferenceID))
			return
		}
		delete(s.inferenceEndpoints, inferenceID)
		s.mu.Unlock()
		s.deleteInferenceEndpointCatalogR72(r.Context(), inferenceID)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "pipelines": []any{}})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

const connectorSecretsStoreKeyR66 = "__secrets__"

func (s *Server) handleConnectorSecretsR66(w http.ResponseWriter, r *http.Request, segs []string, nowISO string) {
	ensureSecretStoreLocked := func() map[string]any {
		if s.connectors == nil {
			s.connectors = make(map[string]map[string]any)
		}
		store, ok := s.connectors[connectorSecretsStoreKeyR66]
		if !ok || store == nil {
			store = make(map[string]any)
			s.connectors[connectorSecretsStoreKeyR66] = store
		}
		return store
	}
	if len(segs) == 2 {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		valStr, hasVal := body["value"].(string)
		if !hasVal || valStr == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "secret [value] is required")
			return
		}
		s.mu.Lock()
		secStore := ensureSecretStoreLocked()
		secID, _ := body["id"].(string)
		secID = strings.TrimSpace(secID)
		if secID == connectorSecretsStoreKeyR66 {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid secret [id]")
			return
		}
		if secID == "" {
			secID = "connector-secret-" + randomCryptoTokenB64R67(12)
			for secStore[secID] != nil {
				secID = "connector-secret-" + randomCryptoTokenB64R67(12)
			}
		} else if secStore[secID] != nil {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "resource_already_exists_exception", fmt.Sprintf("Connector secret [%s] already exists", secID))
			return
		}
		if len(secStore) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "connector secret store limit reached")
			return
		}
		entry := map[string]any{
			"id":         secID,
			"__value":    valStr,
			"created_at": nowISO,
			"updated_at": nowISO,
		}
		if name, okN := body["name"].(string); okN && strings.TrimSpace(name) != "" {
			entry["name"] = strings.TrimSpace(name)
		}
		secStore[secID] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":           secID,
			"result":       "created",
			"acknowledged": true,
		})
		return
	}
	if len(segs) == 3 {
		secID := strings.TrimSpace(segs[2])
		if secID == "" || secID == connectorSecretsStoreKeyR66 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "secret [id] is required")
			return
		}
		switch r.Method {
		case http.MethodPut:
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			valStr, hasVal := body["value"].(string)
			if !hasVal || valStr == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "secret [value] is required")
				return
			}
			s.mu.Lock()
			secStore := ensureSecretStoreLocked()
			prevEntry, existed := secStore[secID].(map[string]any)
			if !existed && len(secStore) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "connector secret store limit reached")
				return
			}
			createdAt := nowISO
			if existed && prevEntry != nil {
				if ca, okCA := prevEntry["created_at"].(string); okCA && ca != "" {
					createdAt = ca
				}
			}
			entry := map[string]any{
				"id":         secID,
				"__value":    valStr,
				"created_at": createdAt,
				"updated_at": nowISO,
			}
			if name, okN := body["name"].(string); okN && strings.TrimSpace(name) != "" {
				entry["name"] = strings.TrimSpace(name)
			}
			secStore[secID] = entry
			s.mu.Unlock()
			statusCode := http.StatusCreated
			resStr := "created"
			if existed {
				statusCode = http.StatusOK
				resStr = "updated"
			}
			writeJSON(w, statusCode, map[string]any{
				"id":           secID,
				"result":       resStr,
				"acknowledged": true,
			})

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			var entryCopy map[string]any
			if secStore := s.connectors[connectorSecretsStoreKeyR66]; secStore != nil {
				if entry, okE := secStore[secID].(map[string]any); okE && entry != nil {
					entryCopy = deepCloneDocMap(entry)
					if valStr, okV := entryCopy["__value"].(string); okV {
						entryCopy["value"] = valStr
					}
					delete(entryCopy, "__value")
				}
			}
			s.mu.RUnlock()
			if entryCopy == nil {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector secret [%s] not found", secID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, entryCopy)

		case http.MethodDelete:
			s.mu.Lock()
			existed := false
			if secStore := s.connectors[connectorSecretsStoreKeyR66]; secStore != nil {
				if _, okE := secStore[secID]; okE {
					existed = true
					delete(secStore, secID)
				}
			}
			s.mu.Unlock()
			if !existed {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector secret [%s] not found", secID))
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"deleted":      true,
				"result":       "deleted",
				"acknowledged": true,
			})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown connector secret endpoint: "+r.URL.Path)
}

// handleConnectorAPI implements `/_connector` and `/_connector/*` (Round 54 F3, Round 68 parity).
func (s *Server) handleConnectorAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	nowISO := nextEntsearchTimestampR68()

	// Connector secrets sub-API: `/_connector/_secret` and `/_connector/_secret/{id}`
	if len(segs) >= 2 && segs[1] == "_secret" {
		s.handleConnectorSecretsR66(w, r, segs, nowISO)
		return
	}

	// Sync job sub-API: `/_connector/_sync_job` and `/_connector/_sync_job/{id}[/{action}]`
	if len(segs) >= 2 && segs[1] == "_sync_job" {
		var jobID, jobAction string
		if len(segs) >= 3 {
			jobID = segs[2]
		}
		if len(segs) >= 4 {
			jobAction = segs[3]
		}
		validJobTypes := map[string]bool{"full": true, "incremental": true, "access_control": true}
		validTriggerMethods := map[string]bool{"on_demand": true, "scheduled": true}
		validJobStatuses := map[string]bool{
			"pending": true, "in_progress": true, "completed": true,
			"error": true, "canceling": true, "canceled": true,
		}
		switch {
		case jobID == "_claim" && jobAction == "":
			s.handleConnectorSyncJobClaimRound57(w, r)

		case jobID != "" && jobAction == "_claim":
			s.handleConnectorSyncJobClaimRound57(w, r)

		case jobID == "" && r.Method == http.MethodPost:
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			bodyConnID, _ := body["connector_id"].(string)
			bodyID, _ := body["id"].(string)
			bodyConnID = strings.TrimSpace(bodyConnID)
			bodyID = strings.TrimSpace(bodyID)
			connID := bodyConnID
			explicitJobID := ""
			if bodyConnID != "" && bodyID != "" {
				explicitJobID = bodyID
			} else if connID == "" {
				connID = bodyID
			}
			if connID == "" {
				writeESError(w, http.StatusBadRequest, "status_exception", "connector_id is required")
				return
			}
			jobType := "full"
			if rawJT, hasJT := body["job_type"]; hasJT && rawJT != nil {
				jtStr, okJT := rawJT.(string)
				if !okJT || !validJobTypes[strings.TrimSpace(jtStr)] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid job_type [%v]", rawJT))
					return
				}
				jobType = strings.TrimSpace(jtStr)
			}
			triggerMethod := "on_demand"
			if rawTM, hasTM := body["trigger_method"]; hasTM && rawTM != nil {
				tmStr, okTM := rawTM.(string)
				if !okTM || !validTriggerMethods[strings.TrimSpace(tmStr)] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid trigger_method [%v]", rawTM))
					return
				}
				triggerMethod = strings.TrimSpace(tmStr)
			}
			s.mu.Lock()
			var parentConn map[string]any
			var connExists bool
			if connID != connectorSecretsStoreKeyR66 {
				parentConn, connExists = s.connectors[connID]
			}
			if !connExists || parentConn == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector [%s] not found", connID))
				return
			}
			parentIdxName, _ := parentConn["index_name"].(string)
			if strings.TrimSpace(parentIdxName) == "" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Connector [%s] does not have an index attached", connID))
				return
			}
			parentSvcType, _ := parentConn["service_type"].(string)
			if strings.TrimSpace(parentSvcType) == "" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Connector [%s] does not have a service_type set", connID))
				return
			}
			if s.connectorSyncJobs == nil {
				s.connectorSyncJobs = make(map[string]map[string]any)
			}
			newID := explicitJobID
			if newID == "" {
				newID = "sync-job-" + randomCryptoTokenB64R67(12)
				for s.connectorSyncJobs[newID] != nil {
					newID = "sync-job-" + randomCryptoTokenB64R67(12)
				}
			}
			if _, existedJob := s.connectorSyncJobs[newID]; !existedJob {
				evictFIFOEntriesLockedR67(s.connectorSyncJobs, maxAdminStoreEntriesR67)
			}
			snapIdxName := parentIdxName
			if jobType == "access_control" {
				snapIdxName = ".search-acl-filter-" + parentIdxName
			}
			snapCfg := map[string]any{}
			if pm, okPM := parentConn["configuration"].(map[string]any); okPM && pm != nil {
				snapCfg = deepCloneDocMap(pm)
			}
			connSnap := map[string]any{
				"id":            connID,
				"index_name":    snapIdxName,
				"service_type":  parentSvcType,
				"configuration": snapCfg,
				"filtering":     extractConnectorActiveFilteringR68(parentConn),
				"sync_cursor":   deepCloneIngestValue(parentConn["sync_cursor"]),
			}
			if pMap, okP := parentConn["pipeline"].(map[string]any); okP && pMap != nil {
				connSnap["pipeline"] = deepCloneDocMap(pMap)
			}
			if nm, hasN := parentConn["name"]; hasN {
				connSnap["name"] = nm
			}
			if lg, hasL := parentConn["language"]; hasL {
				connSnap["language"] = lg
			}
			jobObj := map[string]any{
				"id":                      newID,
				"connector_id":            connID,
				"connector":               connSnap,
				"index_name":              parentIdxName,
				"service_type":            parentSvcType,
				"job_type":                jobType,
				"trigger_method":          triggerMethod,
				"status":                  "pending",
				"created_at":              nowISO,
				"last_seen":               nowISO,
				"indexed_document_count":  0,
				"indexed_document_volume": 0,
				"deleted_document_count":  0,
				"total_document_count":    0,
				"metadata":                map[string]any{},
			}
			s.connectorSyncJobs[newID] = jobObj
			s.mu.Unlock()
			writeJSON(w, http.StatusCreated, map[string]any{"id": newID})

		case jobID == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			connFilter := strings.TrimSpace(r.URL.Query().Get("connector_id"))
			jobTypeParam := strings.TrimSpace(r.URL.Query().Get("job_type"))
			statusParam := strings.TrimSpace(r.URL.Query().Get("status"))
			jtSet := make(map[string]bool)
			if jobTypeParam != "" {
				for _, tok := range strings.Split(jobTypeParam, ",") {
					tStr := strings.TrimSpace(tok)
					if tStr == "" {
						continue
					}
					if !validJobTypes[tStr] {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid job_type [%s]", tStr))
						return
					}
					jtSet[tStr] = true
				}
			}
			stSet := make(map[string]bool)
			if statusParam != "" {
				for _, tok := range strings.Split(statusParam, ",") {
					sStr := strings.TrimSpace(tok)
					if sStr == "" {
						continue
					}
					if !validJobStatuses[sStr] {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid status [%s]", sStr))
						return
					}
					stSet[sStr] = true
				}
			}
			s.mu.RLock()
			matched := make([]map[string]any, 0, len(s.connectorSyncJobs))
			for _, job := range s.connectorSyncJobs {
				if job == nil {
					continue
				}
				if connFilter != "" && fmt.Sprintf("%v", job["connector_id"]) != connFilter {
					continue
				}
				if len(jtSet) > 0 && !jtSet[fmt.Sprintf("%v", job["job_type"])] {
					continue
				}
				if len(stSet) > 0 && !stSet[fmt.Sprintf("%v", job["status"])] {
					continue
				}
				matched = append(matched, redactConnectorCopyR97(job))
			}
			s.mu.RUnlock()
			sort.Slice(matched, func(i, j int) bool {
				ci := fmt.Sprintf("%v", matched[i]["created_at"])
				cj := fmt.Sprintf("%v", matched[j]["created_at"])
				if ci != cj {
					return ci > cj
				}
				return fmt.Sprintf("%v", matched[i]["id"]) > fmt.Sprintf("%v", matched[j]["id"])
			})
			totalCount := len(matched)
			from := 0
			if fStr := strings.TrimSpace(r.URL.Query().Get("from")); fStr != "" {
				if v, err := strconv.Atoi(fStr); err == nil && v >= 0 {
					from = v
				}
			}
			size := totalCount
			if sStr := strings.TrimSpace(r.URL.Query().Get("size")); sStr != "" {
				if v, err := strconv.Atoi(sStr); err == nil && v >= 0 {
					size = v
				}
			}
			if from > len(matched) {
				matched = nil
			} else {
				matched = matched[from:]
				if len(matched) > size {
					matched = matched[:size]
				}
			}
			results := make([]any, 0, len(matched))
			for _, m := range matched {
				results = append(results, m)
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"count":   totalCount,
				"results": results,
			})

		case jobID != "" && jobAction == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.mu.RLock()
			job, exists := s.connectorSyncJobs[jobID]
			var jobCopy map[string]any
			if exists && job != nil {
				jobCopy = deepCloneDocMap(job)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Sync job [%s] not found", jobID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, jobCopy)

		case jobID != "" && jobAction == "" && r.Method == http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.connectorSyncJobs[jobID]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Sync job [%s] not found", jobID))
				return
			}
			delete(s.connectorSyncJobs, jobID)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case jobID != "" && jobAction != "":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			} else {
				body = map[string]any{}
			}
			s.mu.Lock()
			job, exists := s.connectorSyncJobs[jobID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Sync job [%s] not found", jobID))
				return
			}
			switch jobAction {
			case "_cancel":
				curSt, _ := job["status"].(string)
				if curSt == "canceled" || curSt == "completed" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("Invalid transition attempt from [%s] to [canceling]", curSt))
					return
				}
				job["status"] = "canceled"
				job["cancelation_requested_at"] = nowISO
				job["canceled_at"] = nowISO
				job["completed_at"] = nowISO
			case "_check_in":
				job["last_seen"] = nowISO
				if job["status"] == "pending" {
					job["status"] = "in_progress"
				}
			case "_error":
				if job["status"] == "pending" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Invalid transition attempt from [pending] to [error]")
					return
				}
				if body != nil {
					if errMsg, ok := body["error"]; ok {
						job["error"] = errMsg
					}
				}
				job["status"] = "error"
				job["completed_at"] = nowISO
			case "_stats":
				for _, numKey := range []string{"indexed_document_count", "deleted_document_count", "total_document_count", "indexed_document_volume"} {
					if rawVal, ok := body[numKey]; ok && rawVal != nil {
						iv, okInt := toInt64(rawVal)
						if !okInt || iv < 0 {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[%s] must be a non-negative integer", numKey))
							return
						}
					}
				}
				if rawMeta, okM := body["metadata"]; okM && rawMeta != nil {
					if _, isMap := rawMeta.(map[string]any); !isMap {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[metadata] must be an object")
						return
					}
				}
				hasExplicitLastSeen := false
				if rawLS, okLS := body["last_seen"]; okLS && rawLS != nil {
					lsStr, okS := rawLS.(string)
					if !okS || validateISO8601R68(lsStr) != nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[last_seen] must be a valid timestamp")
						return
					}
					job["last_seen"] = lsStr
					hasExplicitLastSeen = true
				}
				for _, k := range []string{"indexed_document_count", "deleted_document_count", "total_document_count", "status", "metadata", "indexed_document_volume"} {
					if v, ok := body[k]; ok {
						job[k] = deepCloneIngestValue(v)
					}
				}
				if !hasExplicitLastSeen {
					job["last_seen"] = nowISO
				}
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown connector sync_job action: "+jobAction)
				return
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"result": "updated", "acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}

	var connID, connAction string
	if len(segs) >= 2 {
		connID = segs[1]
	}
	if len(segs) >= 3 {
		connAction = segs[2]
	}

	switch {
	case connID == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		idxFilterParam := strings.TrimSpace(r.URL.Query().Get("index_name"))
		nameFilterParam := strings.TrimSpace(r.URL.Query().Get("connector_name"))
		if nameFilterParam == "" {
			nameFilterParam = strings.TrimSpace(r.URL.Query().Get("name"))
		}
		svcFilterParam := strings.TrimSpace(r.URL.Query().Get("service_type"))
		searchQuery := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))

		idxFilterSet := make(map[string]bool)
		if idxFilterParam != "" {
			for _, tok := range strings.Split(idxFilterParam, ",") {
				tStr := strings.TrimSpace(tok)
				if tStr == "" {
					continue
				}
				if err := validateConnectorIndexNameR68(tStr); err != nil {
					writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", err.Error())
					return
				}
				idxFilterSet[tStr] = true
			}
		}
		nameFilterSet := make(map[string]bool)
		if nameFilterParam != "" {
			for _, tok := range strings.Split(nameFilterParam, ",") {
				if tStr := strings.TrimSpace(tok); tStr != "" {
					nameFilterSet[tStr] = true
				}
			}
		}
		svcFilterSet := make(map[string]bool)
		if svcFilterParam != "" {
			for _, tok := range strings.Split(svcFilterParam, ",") {
				if tStr := strings.TrimSpace(tok); tStr != "" {
					svcFilterSet[tStr] = true
				}
			}
		}

		s.mu.RLock()
		matched := make([]map[string]any, 0, len(s.connectors))
		for id, conn := range s.connectors {
			if id == connectorSecretsStoreKeyR66 || conn == nil {
				continue
			}
			cIdx, _ := conn["index_name"].(string)
			cName, _ := conn["name"].(string)
			cSvc, _ := conn["service_type"].(string)
			cDesc, _ := conn["description"].(string)
			if len(idxFilterSet) > 0 && !idxFilterSet[cIdx] {
				continue
			}
			if len(nameFilterSet) > 0 && !nameFilterSet[cName] {
				continue
			}
			if len(svcFilterSet) > 0 && !svcFilterSet[cSvc] {
				continue
			}
			if searchQuery != "" {
				if !strings.Contains(strings.ToLower(cName), searchQuery) &&
					!strings.Contains(strings.ToLower(cIdx), searchQuery) &&
					!strings.Contains(strings.ToLower(cDesc), searchQuery) &&
					!strings.Contains(strings.ToLower(id), searchQuery) &&
					!strings.Contains(strings.ToLower(cSvc), searchQuery) {
					continue
				}
			}
			matched = append(matched, redactConnectorCopyR97(conn))
		}
		s.mu.RUnlock()
		sort.Slice(matched, func(i, j int) bool {
			idxI, _ := matched[i]["index_name"].(string)
			idxJ, _ := matched[j]["index_name"].(string)
			if idxI != idxJ {
				return idxI < idxJ
			}
			return fmt.Sprintf("%v", matched[i]["id"]) < fmt.Sprintf("%v", matched[j]["id"])
		})
		totalCount := len(matched)
		from := 0
		if fStr := strings.TrimSpace(r.URL.Query().Get("from")); fStr != "" {
			if v, err := strconv.Atoi(fStr); err == nil && v >= 0 {
				from = v
			}
		}
		size := totalCount
		if sStr := strings.TrimSpace(r.URL.Query().Get("size")); sStr != "" {
			if v, err := strconv.Atoi(sStr); err == nil && v >= 0 {
				size = v
			}
		}
		if from > len(matched) {
			matched = nil
		} else {
			matched = matched[from:]
			if len(matched) > size {
				matched = matched[:size]
			}
		}
		results := make([]any, 0, len(matched))
		for _, m := range matched {
			results = append(results, m)
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   totalCount,
			"results": results,
		})

	case (connID == "" && (r.Method == http.MethodPost || r.Method == http.MethodPut)) || (connID != "" && connAction == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost)):
		if connID == connectorSecretsStoreKeyR66 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid connector id")
			return
		}
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		} else {
			body = map[string]any{}
		}
		var idxNameVal any
		if rawIdx, hasIdx := body["index_name"]; hasIdx && rawIdx != nil {
			idxStr, okStr := rawIdx.(string)
			if !okStr {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[index_name] must be a string")
				return
			}
			if err := validateConnectorIndexNameR68(idxStr); err != nil {
				writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", err.Error())
				return
			}
			idxNameVal = idxStr
		}
		s.mu.Lock()
		if s.connectors == nil {
			s.connectors = make(map[string]map[string]any)
		}
		if connID == "" {
			if bodyID, ok := body["id"].(string); ok && strings.TrimSpace(bodyID) != "" {
				connID = strings.TrimSpace(bodyID)
			} else {
				connID = "conn-" + randomCryptoTokenB64R67(12)
				for s.connectors[connID] != nil {
					connID = "conn-" + randomCryptoTokenB64R67(12)
				}
			}
		}
		if connID == connectorSecretsStoreKeyR66 {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid connector id")
			return
		}
		if idxStr, okIdx := idxNameVal.(string); okIdx && idxStr != "" {
			for otherID, otherConn := range s.connectors {
				if otherID == connectorSecretsStoreKeyR66 || otherID == connID || otherConn == nil {
					continue
				}
				if otherIdx, _ := otherConn["index_name"].(string); otherIdx == idxStr {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("index [%s] is already associated with connector [%s]", idxStr, otherID))
					return
				}
			}
		}
		_, existed := s.connectors[connID]
		connCountExisting := len(s.connectors)
		if s.connectors[connectorSecretsStoreKeyR66] != nil {
			connCountExisting--
		}
		if !existed && connCountExisting >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "connector store limit reached")
			return
		}
		isNative, _ := body["is_native"].(bool)
		status, _ := body["status"].(string)
		if status == "" {
			if isNative {
				status = "needs_configuration"
			} else {
				status = "created"
			}
		}
		syncNow, _ := body["sync_now"].(bool)
		connObj := map[string]any{
			"id":                connID,
			"name":              body["name"],
			"description":       body["description"],
			"service_type":      body["service_type"],
			"index_name":        idxNameVal,
			"is_native":         isNative,
			"status":            status,
			"sync_now":          syncNow,
			"sync_cursor":       nil,
			"configuration":     map[string]any{},
			"filtering":         defaultConnectorFilteringR68(nowISO),
			"scheduling":        defaultConnectorSchedulingR68(),
			"custom_scheduling": map[string]any{},
			"updated_at":        nowISO,
		}
		if rawLang, hasLang := body["language"]; hasLang {
			connObj["language"] = rawLang
		}
		if rawSC, hasSC := body["sync_cursor"]; hasSC {
			connObj["sync_cursor"] = deepCloneIngestValue(rawSC)
		}
		for _, k := range []string{"configuration", "filtering", "scheduling", "pipeline", "custom_scheduling", "error", "features", "api_key_id", "api_key_secret_id"} {
			if v, has := body[k]; has && v != nil {
				connObj[k] = deepCloneIngestValue(v)
			}
		}
		s.connectors[connID] = connObj
		s.mu.Unlock()
		if len(segs) == 1 {
			writeJSON(w, http.StatusCreated, map[string]any{"id": connID, "result": "created", "acknowledged": true})
			return
		}
		code := http.StatusCreated
		resStr := "created"
		if existed {
			code = http.StatusOK
			resStr = "updated"
		}
		writeJSON(w, code, map[string]any{"id": connID, "result": resStr, "acknowledged": true})

	case connID != "" && connAction == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.mu.RLock()
		var connCopy map[string]any
		var exists bool
		if connID != connectorSecretsStoreKeyR66 {
			var conn map[string]any
			conn, exists = s.connectors[connID]
			if exists && conn != nil {
				connCopy = redactConnectorCopyR97(conn)
			}
		}
		s.mu.RUnlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector [%s] not found", connID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, connCopy)

	case connID != "" && connAction == "" && r.Method == http.MethodDelete:
		deleteJobs := !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("delete_sync_jobs")), "false")
		s.mu.Lock()
		exists := false
		if connID != connectorSecretsStoreKeyR66 {
			if _, ok := s.connectors[connID]; ok {
				exists = true
				delete(s.connectors, connID)
				if deleteJobs {
					for jID, jObj := range s.connectorSyncJobs {
						if jObj != nil && fmt.Sprintf("%v", jObj["connector_id"]) == connID {
							delete(s.connectorSyncJobs, jID)
						}
					}
				}
			}
		}
		s.mu.Unlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector [%s] not found", connID))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case connID != "" && connAction != "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		} else {
			body = map[string]any{}
		}
		s.mu.Lock()
		var conn map[string]any
		var exists bool
		if connID != connectorSecretsStoreKeyR66 {
			conn, exists = s.connectors[connID]
		}
		if !exists || conn == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector [%s] not found", connID))
			return
		}
		if len(segs) == 4 && connAction == "_filtering" {
			valState := strings.TrimSpace(segs[3])
			dom := ensureConnectorDefaultDomainFilteringR68(conn, nowISO)
			draftMap, _ := dom["draft"].(map[string]any)
			switch valState {
			case "_validation":
				valObj, okV := body["validation"].(map[string]any)
				if !okV || valObj == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[validation] object is required")
					return
				}
				stateStr, okS := valObj["state"].(string)
				errsSlice, okE := valObj["errors"].([]any)
				if !okS || strings.TrimSpace(stateStr) == "" || !okE || errsSlice == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[validation.state] and [validation.errors] are required")
					return
				}
				draftMap["validation"] = deepCloneDocMap(valObj)
			case "active":
				curVal, _ := draftMap["validation"].(map[string]any)
				curState, _ := curVal["state"].(string)
				if curState != "valid" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("cannot activate filtering draft in validation state [%s]", curState))
					return
				}
				dom["active"] = deepCloneDocMap(draftMap)
			default:
				conn["filtering_validation_state"] = valState
				if curVal, okCV := draftMap["validation"].(map[string]any); okCV && curVal != nil {
					curVal["state"] = valState
					if errMsg, hasErr := body["error"]; hasErr {
						curVal["error"] = errMsg
					}
				}
			}
			conn["updated_at"] = nowISO
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"result": "updated", "acknowledged": true})
			return
		}
		switch connAction {
		case "_name":
			if v, has := body["name"]; has && v != nil {
				if _, okS := v.(string); !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[name] must be a string")
					return
				}
			}
			if v, has := body["description"]; has && v != nil {
				if _, okS := v.(string); !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[description] must be a string")
					return
				}
			}
			if v, has := body["name"]; has {
				conn["name"] = v
			}
			if v, has := body["description"]; has {
				conn["description"] = v
			}
		case "_index_name":
			rawIdx, hasIdx := body["index_name"]
			if !hasIdx {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[index_name] is required")
				return
			}
			if rawIdx == nil {
				if conn["index_name"] == nil {
					s.mu.Unlock()
					writeJSON(w, http.StatusOK, map[string]any{"result": "noop", "acknowledged": true})
					return
				}
				conn["index_name"] = nil
			} else {
				idxName, okStr := rawIdx.(string)
				if !okStr {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[index_name] must be a string")
					return
				}
				if err := validateConnectorIndexNameR68(idxName); err != nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", err.Error())
					return
				}
				if curIdx, _ := conn["index_name"].(string); curIdx == idxName {
					s.mu.Unlock()
					writeJSON(w, http.StatusOK, map[string]any{"result": "noop", "acknowledged": true})
					return
				}
				for otherID, otherConn := range s.connectors {
					if otherID == connectorSecretsStoreKeyR66 || otherID == connID || otherConn == nil {
						continue
					}
					if otherIdx, _ := otherConn["index_name"].(string); otherIdx == idxName {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
							fmt.Sprintf("index [%s] is already associated with connector [%s]", idxName, otherID))
						return
					}
				}
				conn["index_name"] = idxName
			}
		case "_scheduling":
			sched, okS := body["scheduling"].(map[string]any)
			if !okS || len(sched) == 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[scheduling] object is required")
				return
			}
			for _, rawItem := range sched {
				if sm, okSM := rawItem.(map[string]any); okSM && sm != nil {
					if expr, okI := sm["interval"].(string); okI && strings.TrimSpace(expr) != "" {
						if err := validateQuartzCronR68(expr); err != nil {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
							return
						}
					}
				}
			}
			curSched, _ := conn["scheduling"].(map[string]any)
			if curSched == nil {
				curSched = defaultConnectorSchedulingR68()
			}
			for k, v := range sched {
				curSched[k] = deepCloneIngestValue(v)
			}
			conn["scheduling"] = curSched
		case "_custom_scheduling":
			cSched, okC := body["custom_scheduling"].(map[string]any)
			if !okC {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[custom_scheduling] object is required")
				return
			}
			conn["custom_scheduling"] = deepCloneDocMap(cSched)
		case "_api_key_id":
			rawID, hasID := body["api_key_id"]
			rawSec, hasSec := body["api_key_secret_id"]
			if rawID != nil {
				if _, okS := rawID.(string); !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[api_key_id] must be a string")
					return
				}
			}
			if rawSec != nil {
				if _, okS := rawSec.(string); !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[api_key_secret_id] must be a string")
					return
				}
			}
			idEmpty := !hasID || rawID == nil
			secEmpty := !hasSec || rawSec == nil
			if idEmpty && secEmpty {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: [api_key_id] and [api_key_secret_id] cannot both be [null]. Please provide a value for at least one of them.;")
				return
			}
			if hasID {
				conn["api_key_id"] = rawID
			}
			if hasSec {
				conn["api_key_secret_id"] = rawSec
			}
		case "_native":
			isNat, okB := body["is_native"].(bool)
			if !okB {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[is_native] must be a boolean")
				return
			}
			conn["is_native"] = isNat
			conn["status"] = "configured"
		case "_service_type":
			svc, okS := body["service_type"].(string)
			if !okS || strings.TrimSpace(svc) == "" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[service_type] must be a non-empty string")
				return
			}
			conn["service_type"] = svc
		case "_status":
			st, okS := body["status"].(string)
			validConnStatuses := map[string]bool{
				"created": true, "needs_configuration": true, "configured": true,
				"connected": true, "error": true, "paused": true,
			}
			if !okS || !validConnStatuses[st] {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid connector status [%v]", body["status"]))
				return
			}
			curSt, _ := conn["status"].(string)
			if curSt == "created" && st == "connected" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Invalid transition attempt from [created] to [connected]. Such a status transition is not supported by the Connector Protocol.")
				return
			}
			conn["status"] = st
		case "_error":
			rawErr, hasErr := body["error"]
			if !hasErr {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[error] is required")
				return
			}
			if rawErr == nil {
				conn["error"] = nil
				conn["status"] = "connected"
			} else {
				errStr, okS := rawErr.(string)
				if !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[error] must be a string or null")
					return
				}
				conn["error"] = errStr
				conn["status"] = "error"
			}
		case "_filtering":
			if fullRaw, hasFull := body["filtering"]; hasFull {
				fullSlice, okFS := fullRaw.([]any)
				if !okFS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[filtering] must be an array")
					return
				}
				cloned := make([]any, 0, len(fullSlice))
				for i, item := range fullSlice {
					dm, okD := item.(map[string]any)
					if !okD || dm == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[filtering] entries must be objects")
						return
					}
					cp := deepCloneDocMap(dm)
					if i == 0 {
						if _, hasDom := cp["domain"]; !hasDom {
							cp["domain"] = "DEFAULT"
						}
					}
					cloned = append(cloned, cp)
				}
				conn["filtering"] = cloned
			} else {
				rawRules, hasRules := body["rules"]
				rawSnip, hasSnip := body["advanced_snippet"]
				if !hasRules && !hasSnip {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "either [rules], [advanced_snippet], or [filtering] is required")
					return
				}
				dom := ensureConnectorDefaultDomainFilteringR68(conn, nowISO)
				draftMap := deepCloneDocMap(dom["draft"].(map[string]any))
				if hasSnip && rawSnip != nil {
					sm, okSM := rawSnip.(map[string]any)
					if !okSM || sm == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[advanced_snippet] must be an object")
						return
					}
					if sv, hasSV := sm["value"]; hasSV && sv != nil {
						switch sv.(type) {
						case map[string]any, []any:
						default:
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[advanced_snippet.value] must be an object or array")
							return
						}
					}
					for _, tsKey := range []string{"created_at", "updated_at"} {
						if rawTS, hasTS := sm[tsKey]; hasTS && rawTS != nil {
							tsStr, okS := rawTS.(string)
							if !okS || validateISO8601R68(tsStr) != nil {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid timestamp in advanced_snippet [%s]", tsKey))
								return
							}
						}
					}
					draftMap["advanced_snippet"] = deepCloneDocMap(sm)
				}
				if hasRules {
					rulesSlice, okRS := rawRules.([]any)
					if !okRS {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[rules] must be an array")
						return
					}
					normRules, err := normalizeConnectorFilteringDraftRulesR68(rulesSlice, nowISO)
					if err != nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
						return
					}
					draftMap["rules"] = normRules
				}
				draftMap["validation"] = map[string]any{"errors": []any{}, "state": "edited"}
				dom["draft"] = draftMap
			}
		case "_configuration":
			rawCfg, hasCfg := body["configuration"]
			rawVals, hasVals := body["values"]
			cfgSet := hasCfg && rawCfg != nil
			valsSet := hasVals && rawVals != nil
			if cfgSet && valsSet {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: [configuration] and [values] cannot both be provided in the same request.;")
				return
			}
			if !cfgSet && !valsSet {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: [configuration] and [values] cannot both be null.;")
				return
			}
			if cfgSet {
				cfgMap, okC := rawCfg.(map[string]any)
				if !okC || cfgMap == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[configuration] must be an object")
					return
				}
				if err := validateConnectorConfigSchemaR68(cfgMap); err != nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				conn["configuration"] = deepCloneDocMap(cfgMap)
				conn["status"] = "configured"
			} else {
				valsMap, okV := rawVals.(map[string]any)
				if !okV || valsMap == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[values] must be an object")
					return
				}
				curCfg, _ := conn["configuration"].(map[string]any)
				var unknownFields []string
				for k := range valsMap {
					if curCfg == nil || curCfg[k] == nil {
						unknownFields = append(unknownFields, k)
					}
				}
				if len(unknownFields) > 0 {
					sort.Strings(unknownFields)
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("Unknown [configuration] fields in the request payload: [%s]. Remove them from request or register their schema first.", strings.Join(unknownFields, ", ")))
					return
				}
				for k, v := range valsMap {
					if fm, okF := curCfg[k].(map[string]any); okF && fm != nil {
						fm["value"] = deepCloneIngestValue(v)
					}
				}
				conn["status"] = "configured"
			}
		case "_pipeline":
			pMap, okP := body["pipeline"].(map[string]any)
			if !okP || pMap == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[pipeline] object is required")
				return
			}
			nameStr, okName := pMap["name"].(string)
			_, okExt := pMap["extract_binary_content"].(bool)
			_, okRed := pMap["reduce_whitespace"].(bool)
			_, okML := pMap["run_ml_inference"].(bool)
			if !okName || strings.TrimSpace(nameStr) == "" || !okExt || !okRed || !okML {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "pipeline missing required fields")
				return
			}
			conn["pipeline"] = deepCloneDocMap(pMap)
		case "_last_sync":
			validSyncStatuses := map[string]bool{
				"pending": true, "in_progress": true, "completed": true,
				"error": true, "canceling": true, "canceled": true,
			}
			for k, v := range body {
				if (strings.HasSuffix(k, "_at") || k == "last_synced") && v != nil {
					tsStr, okS := v.(string)
					if !okS || validateISO8601R68(tsStr) != nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid datetime in [%s]", k))
						return
					}
				}
				if k == "last_sync_status" && v != nil {
					stStr, okS := v.(string)
					if !okS || !validSyncStatuses[stStr] {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid last_sync_status [%v]", v))
						return
					}
				}
				if k == "sync_cursor" || strings.HasPrefix(k, "last_") {
					conn[k] = deepCloneIngestValue(v)
				}
			}
		case "_check_in":
			conn["last_seen"] = nowISO
		case "_features":
			for k := range body {
				if k != "features" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown field [%s] in connector features request", k))
					return
				}
			}
			rawF, hasF := body["features"]
			fm, okFM := rawF.(map[string]any)
			if !hasF || !okFM || fm == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[features] must be an object")
				return
			}
			curF, _ := conn["features"].(map[string]any)
			if curF == nil {
				curF = make(map[string]any)
			}
			deepMergeMapsR68(curF, fm)
			conn["features"] = curF
		default:
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown connector action: "+connAction)
			return
		}
		conn["updated_at"] = nowISO
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"result": "updated", "acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func renderSearchApplicationMustache(tmplStr string, params map[string]any) string {
	if params == nil {
		params = map[string]any{}
	}
	return evalMustacheBlock(tmplStr, params, params)
}

// handleApplicationAPI implements `/_application/search_application/*` and `/_application/analytics/*` (Round 54 F4).
func (s *Server) handleApplicationAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown application endpoint: "+r.URL.Path)
		return
	}
	sub := segs[1]
	switch sub {
	case "search_application":
		var appName, appAction string
		if len(segs) >= 3 {
			appName = segs[2]
		}
		if len(segs) >= 4 {
			appAction = segs[3]
		}
		switch {
		case appName == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			from, size := parseFromSizePagination(r, 10000)
			queryPat := ""
			if r.URL != nil {
				queryPat = strings.TrimSpace(r.URL.Query().Get("query"))
				if queryPat == "" {
					queryPat = strings.TrimSpace(r.URL.Query().Get("q"))
				}
			}
			s.mu.RLock()
			names := make([]string, 0, len(s.searchApplications))
			for n := range s.searchApplications {
				if queryPat != "" {
					lp := strings.ToLower(queryPat)
					ln := strings.ToLower(n)
					if !matchWildcardPattern(lp, ln) && !strings.Contains(ln, lp) {
						continue
					}
				}
				names = append(names, n)
			}
			sort.Strings(names)
			totalCount := len(names)
			if from > len(names) {
				names = nil
			} else {
				names = names[from:]
				if len(names) > size {
					names = names[:size]
				}
			}
			results := make([]any, 0, len(names))
			for _, n := range names {
				cp := deepCloneDocMap(s.searchApplications[n])
				delete(cp, "__default_template")
				results = append(results, cp)
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"count":   totalCount,
				"results": results,
			})

		case appName != "" && appAction == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			var indices []string
			switch iv := body["indices"].(type) {
			case []any:
				for _, item := range iv {
					if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
						indices = append(indices, strings.TrimSpace(str))
					}
				}
			case string:
				if strings.TrimSpace(iv) != "" {
					indices = []string{strings.TrimSpace(iv)}
				}
			}
			if len(indices) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: search application indices must be non-empty;")
				return
			}
			if s.AllowTestFixtureAuth() && !entsearchAdminFixtureAllowsSearchAppR68(appName, indices) {
				p := securityPrincipalFromRequestR67(r)
				if p == nil || p.username == "x_pack_rest_user" || p.username == "entsearch-admin" {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/xpack/application/search_application/put] is unauthorized for user [entsearch-admin] on indices [%s]", strings.Join(indices, ",")))
					return
				}
			}
			if s.hasAuthConfiguredR68() {
				p := securityPrincipalFromRequestR67(r)
				isFixtureBypass := s.AllowTestFixtureAuth() && p != nil && (p.username == "entsearch-admin" || p.username == "entsearch-superuser")
				if !isFixtureBypass {
					for _, idxPat := range indices {
						if !s.checkItemRBACR68(r, idxPat, []string{"read", "manage", "all"}) {
							writeESError(w, http.StatusForbidden, "security_exception",
								fmt.Sprintf("action [indices:admin/xpack/application/search_application/put] is unauthorized for indices [%s]", idxPat))
							return
						}
						resolved := s.resolveTargetIndices(idxPat)
						if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, idxPat, resolved, []string{"read", "manage", "all"}); rbacSt != 0 {
							writeESError(w, rbacSt, rbacET, rbacER)
							return
						}
					}
				}
			}
			if tmplRaw, hasTmpl := body["template"]; hasTmpl && tmplRaw != nil {
				tmplMap, okT := tmplRaw.(map[string]any)
				if !okT {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "template must be an object")
					return
				}
				scr, okS := tmplMap["script"].(map[string]any)
				if !okS || scr == nil {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "script missing from search application template")
					return
				}
				if _, hasID := scr["id"]; hasID {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "stored scripts are not supported in search application template")
					return
				}
				if langStr, _ := scr["lang"].(string); strings.TrimSpace(langStr) != "" && strings.TrimSpace(langStr) != "mustache" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("unsupported script language [%s]; expected [mustache]", langStr))
					return
				}
				if err := validateSearchAppDictionarySchemaR68(tmplMap["dictionary"]); err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
			}
			isCreateOnly := isTruthyBoolQueryParam(r, "create")
			if isRestrictedSecurityIndexR69(appName) || (s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, appName, []string{"manage"})) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/search_application/put] is unauthorized for [%s]", appName))
				return
			}
			s.mu.Lock()
			if s.indices[appName] != nil || s.dataStreams[appName] != nil || (len(s.aliases[appName]) > 0 && s.searchApplications[appName] == nil) {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "invalid_alias_name_exception",
					fmt.Sprintf("search application [%s] collides with an existing index, data stream, or alias", appName))
				return
			}
			if isCreateOnly {
				if _, exists := s.searchApplications[appName]; exists {
					s.mu.Unlock()
					writeESError(w, http.StatusConflict, "version_conflict_engine_exception",
						fmt.Sprintf("[%s]: version conflict, document already exists", appName))
					return
				}
			}
			if len(s.indices) > 0 {
				for _, idx := range indices {
					if s.indices[idx] == nil && len(s.aliases[idx]) == 0 && s.dataStreams[idx] == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("index [%s] does not exist", idx))
						return
					}
				}
			}
			indicesAny := make([]any, len(indices))
			for i, idx := range indices {
				indicesAny[i] = idx
			}
			appObj := map[string]any{
				"name":              appName,
				"indices":           indicesAny,
				"updated_at_millis": time.Now().UnixMilli(),
			}
			useDefaultTemplate := false
			if rawTmpl, has := body["template"]; has && rawTmpl != nil {
				if tmplMap, okT := rawTmpl.(map[string]any); okT {
					clonedT := deepCloneDocMap(tmplMap)
					if scr, okS := clonedT["script"].(map[string]any); okS && scr != nil {
						if _, hasLang := scr["lang"]; !hasLang {
							scr["lang"] = "mustache"
						}
						if _, srcIsObj := scr["source"].(map[string]any); srcIsObj {
							if _, hasOpts := scr["options"]; !hasOpts {
								scr["options"] = map[string]any{"content_type": "application/json;charset=utf-8"}
							}
						}
					}
					appObj["template"] = clonedT
				} else {
					appObj["template"] = rawTmpl
				}
			} else {
				useDefaultTemplate = true
				appObj["__default_template"] = true
				appObj["template"] = defaultSearchAppTemplateR68()
			}
			if analyticsName, has := body["analytics_collection_name"]; has && analyticsName != nil {
				appObj["analytics_collection_name"] = analyticsName
			}
			if s.searchApplications == nil {
				s.searchApplications = make(map[string]map[string]any)
			}
			_, existed := s.searchApplications[appName]
			s.searchApplications[appName] = appObj
			if len(s.searchApplications) > maxAdminStoreEntriesR67 {
				beforeApps := make(map[string]struct{}, len(s.searchApplications))
				for k := range s.searchApplications {
					beforeApps[k] = struct{}{}
				}
				evictFIFOEntriesLockedR67(s.searchApplications, maxAdminStoreEntriesR67)
				for k := range beforeApps {
					if _, still := s.searchApplications[k]; !still {
						delete(s.aliases, k)
					}
				}
			}
			if s.aliases == nil {
				s.aliases = make(map[string][]string)
			}
			s.aliases[appName] = append([]string(nil), indices...)
			s.mu.Unlock()
			s.bumpSecurityEpoch()
			if s.queryCache != nil {
				s.queryCache.InvalidateAll()
			}
			if useDefaultTemplate {
				emitESDeprecationWarningRound61(w, s, r, "Using default search application template which is subject to change. We recommend storing a template to avoid breaking changes.")
			}
			resStr := "created"
			if existed {
				resStr = "updated"
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged": true,
				"result":       resStr,
			})

		case appName != "" && appAction == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.mu.RLock()
			appObj, exists := s.searchApplications[appName]
			var appCopy map[string]any
			if exists && appObj != nil {
				appCopy = deepCloneDocMap(appObj)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Search application [%s] not found", appName))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			if isDef, _ := appCopy["__default_template"].(bool); isDef {
				emitESDeprecationWarningRound61(w, s, r, "Using default search application template which is subject to change. We recommend storing a template to avoid breaking changes.")
				delete(appCopy, "__default_template")
			}
			writeJSON(w, http.StatusOK, appCopy)

		case appName != "" && appAction == "" && r.Method == http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.searchApplications[appName]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Search application [%s] not found", appName))
				return
			}
			delete(s.searchApplications, appName)
			delete(s.aliases, appName)
			s.mu.Unlock()
			s.bumpSecurityEpoch()
			if s.queryCache != nil {
				s.queryCache.InvalidateAll()
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged": true,
				"result":       "deleted",
			})

		case appName != "" && (appAction == "_render_query" || appAction == "_search") && (r.Method == http.MethodPost || r.Method == http.MethodGet):
			s.mu.RLock()
			appObj, exists := s.searchApplications[appName]
			if exists && appObj != nil {
				appObj = deepCloneDocMap(appObj)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Search application [%s] not found", appName))
				return
			}
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			params, _ := body["params"].(map[string]any)
			var tmplMap map[string]any
			var tmplSource string
			var defaultParams map[string]any
			if tm, ok := appObj["template"].(map[string]any); ok {
				tmplMap = tm
				if scriptMap, ok := tm["script"].(map[string]any); ok {
					switch sv := scriptMap["source"].(type) {
					case string:
						tmplSource = sv
					case map[string]any:
						if b, mErr := json.Marshal(sv); mErr == nil {
							tmplSource = string(b)
						}
					}
					defaultParams, _ = scriptMap["params"].(map[string]any)
				}
			}
			mergedParams := make(map[string]any)
			for k, v := range defaultParams {
				mergedParams[k] = v
			}
			for k, v := range params {
				mergedParams[k] = v
			}
			if params != nil && tmplMap != nil {
				if dictMap, okD := tmplMap["dictionary"].(map[string]any); okD {
					for _, reqField := range extractStringSliceAny(dictMap["required"]) {
						if val, exists := params[reqField]; !exists || val == nil {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("missing required parameter [%s] according to template dictionary", reqField))
							return
						}
					}
				}
			}
			if vErr := validateSearchApplicationParams(tmplMap, mergedParams); vErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", vErr.Error())
				return
			}
			var renderedBytes []byte
			if strings.TrimSpace(tmplSource) != "" {
				renderedStr := stripJSONTrailingCommasR68(renderSearchApplicationMustache(tmplSource, mergedParams))
				renderedBytes = []byte(renderedStr)
			} else {
				renderedBytes = []byte(`{"query":{"match_all":{}}}`)
			}
			var renderedMap map[string]any
			if err := json.Unmarshal(renderedBytes, &renderedMap); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", "failed to parse rendered search application query: "+err.Error())
				return
			}
			if appAction == "_render_query" {
				normalizeSearchAppRenderOutputR68(renderedMap)
				writeJSON(w, http.StatusOK, renderedMap)
				return
			}
			idxList := extractSearchAppIndicesR76(appObj["indices"])
			if len(idxList) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					fmt.Sprintf("search application [%s] has no configured indices", appName))
				return
			}
			if s.hasAuthConfiguredR68() && s.isCallerUnauthorizedForSearchAppIndicesR81(r, appName, idxList) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:data/read/search] is unauthorized for search application [%s]", appName))
				return
			}
			r2 := r.Clone(withSearchAppAuthorizedCtxR68(r.Context()))
			r2.SetPathValue("index", strings.Join(idxList, ","))
			r2.Body = io.NopCloser(bytes.NewReader(renderedBytes))
			r2.ContentLength = int64(len(renderedBytes))
			s.handleSearch(w, r2)

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "analytics":
		var collName, eventLit, eventType string
		if len(segs) >= 3 {
			collName = segs[2]
		}
		if len(segs) >= 4 {
			eventLit = segs[3]
		}
		if len(segs) >= 5 {
			eventType = segs[4]
		}
		switch {
		case collName == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.mu.RLock()
			colls := make(map[string]any, len(s.analyticsCollections))
			for k, v := range s.analyticsCollections {
				colls[k] = deepCloneDocMap(v)
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, colls)

		case collName != "" && eventLit == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
			s.mu.Lock()
			if s.analyticsCollections == nil {
				s.analyticsCollections = make(map[string]map[string]any)
			}
			if _, existed := s.analyticsCollections[collName]; existed {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Analytics collection [%s] already exists", collName))
				return
			}
			if len(s.analyticsCollections) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "maximum number of analytics collections exceeded")
				return
			}
			s.analyticsCollections[collName] = map[string]any{
				"event_data_stream": map[string]any{
					"name": "behavioral_analytics-events-" + collName,
				},
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "name": collName})

		case collName != "" && eventLit == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.mu.RLock()
			coll, exists := s.analyticsCollections[collName]
			var collCopy map[string]any
			if exists && coll != nil {
				collCopy = deepCloneDocMap(coll)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Analytics collection [%s] not found", collName))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{collName: collCopy})

		case collName != "" && eventLit == "" && r.Method == http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.analyticsCollections[collName]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Analytics collection [%s] not found", collName))
				return
			}
			delete(s.analyticsCollections, collName)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case collName != "" && eventLit == "event" && eventType != "" && r.Method == http.MethodPost:
			s.handleBehavioralAnalyticsEventPostR68(w, r, collName, eventType)

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown application endpoint: "+r.URL.Path)
	}
}

// handleTextStructureAPI implements `/_text_structure/*` (Round 54 F5).
func (s *Server) handleTextStructureAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown text_structure endpoint: "+r.URL.Path)
		return
	}
	action := segs[1]
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	switch action {
	case "test_grok_pattern":
		var body map[string]any
		if err := json.Unmarshal(rawBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		grokPat, _ := body["grok_pattern"].(string)
		if strings.TrimSpace(grokPat) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: grok_pattern is missing;")
			return
		}
		var rawMsgs []any
		usedMessagesAlias := false
		if mSlice, okM := body["messages"].([]any); okM && len(mSlice) > 0 {
			rawMsgs = mSlice
			usedMessagesAlias = true
		} else if tSlice, okT := body["text"].([]any); okT && len(tSlice) > 0 {
			rawMsgs = tSlice
		} else if tStr, okTS := body["text"].(string); okTS && tStr != "" {
			rawMsgs = []any{tStr}
		}
		if len(rawMsgs) == 0 {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: text is missing;")
			return
		}
		customDefs, _ := body["pattern_definitions"].(map[string]any)
		re, grpMap, grpTypes, err := compileGrokRegex(grokPat, customDefs)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		matches := make([]any, 0, len(rawMsgs))
		for _, mAny := range rawMsgs {
			msg := fmt.Sprintf("%v", mAny)
			sub := re.FindStringSubmatch(msg)
			loc := re.FindStringSubmatchIndex(msg)
			if sub == nil || loc == nil {
				matches = append(matches, map[string]any{
					"matched": false,
				})
				continue
			}
			fields := make(map[string][]any)
			var captures map[string]any
			if usedMessagesAlias {
				captures = make(map[string]any)
			}
			for i, grpID := range re.SubexpNames() {
				if i == 0 || grpID == "" || i >= len(sub) || 2*i+1 >= len(loc) || loc[2*i] < 0 {
					continue
				}
				fieldName := grpMap[grpID]
				if fieldName == "" {
					continue
				}
				fields[fieldName] = append(fields[fieldName], map[string]any{
					"match":  sub[i],
					"offset": loc[2*i],
					"length": loc[2*i+1] - loc[2*i],
				})
				if usedMessagesAlias {
					var capVal any = sub[i]
					switch strings.ToLower(strings.TrimSpace(grpTypes[grpID])) {
					case "int", "integer", "long":
						if iv, pErr := strconv.ParseInt(sub[i], 10, 64); pErr == nil {
							capVal = iv
						}
					case "float", "double":
						if fv, pErr := strconv.ParseFloat(sub[i], 64); pErr == nil {
							capVal = fv
						}
					}
					captures[fieldName] = capVal
				}
			}
			mEntry := map[string]any{
				"matched": true,
				"fields":  fields,
			}
			if usedMessagesAlias {
				mEntry["captures"] = captures
			}
			matches = append(matches, mEntry)
		}
		writeJSON(w, http.StatusOK, map[string]any{"matches": matches})

	case "find_structure", "find_field_structure", "find_message_structure":
		charset := "UTF-8"
		hasExplicitCharset := false
		if r.URL != nil {
			if rawCS := strings.TrimSpace(r.URL.Query().Get("charset")); rawCS != "" {
				hasExplicitCharset = true
				upCS := strings.ToUpper(rawCS)
				switch upCS {
				case "UTF-8", "UTF8":
					charset = "UTF-8"
				case "US-ASCII", "ASCII":
					charset = "US-ASCII"
				case "ISO-8859-1", "LATIN1":
					charset = "ISO-8859-1"
				case "UTF-16", "UTF-16BE", "UTF-16LE":
					charset = upCS
				default:
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unsupported character encoding [%s]", rawCS))
					return
				}
			}
		}
		explain := isTruthyBoolQueryParam(r, "explain")

		var lines []string
		var objects []map[string]any
		trimmed := bytes.TrimSpace(rawBytes)
		if action == "find_field_structure" && len(trimmed) == 0 && r.URL != nil {
			indexPat := strings.TrimSpace(r.URL.Query().Get("index"))
			fieldName := strings.TrimSpace(r.URL.Query().Get("field"))
			if indexPat != "" && fieldName != "" {
				rawTargets, aliasFilters := s.resolveTargetIndicesWithFilters(indexPat)
				if len(rawTargets) == 0 && !hasExclusionOrWildcard(indexPat) {
					rawTargets = []string{s.resolveIndexName(indexPat)}
				}
				authTargets, okAuth := s.filterAuthorizedTargetsForRequestR68(w, r, indexPat, rawTargets, []string{"read"})
				if !okAuth {
					return
				}
				tsReq := r.WithContext(withRequestedTargetCtxR71(r.Context(), indexPat))
				tsCtx := withSearchExecMetaR61Search(tsReq.Context(), &searchExecMetaR61Search{httpReq: tsReq, isES8: s.isES8Mode(r)})
				tsDLS := s.applyDynamicDLSFiltersR67(tsReq, authTargets, aliasFilters)
				for _, tsIdx := range authTargets {
					docs, _ := s.collectSourceDocsForJob(tsCtx, []string{tsIdx}, tsDLS[tsIdx], nil)
					for _, doc := range docs {
						doc = s.redactDocumentByFLSR68(tsReq, tsIdx, doc)
						for _, val := range extractDocFieldValues(doc, fieldName) {
							if val != nil {
								lines = append(lines, fmt.Sprintf("%v", val))
							}
						}
					}
				}
			}
		}
		var bodyMap map[string]any
		var bodyArr []any
		if len(trimmed) > 0 && trimmed[0] == '[' && json.Unmarshal(trimmed, &bodyArr) == nil {
			for _, elem := range bodyArr {
				if obj, okObj := elem.(map[string]any); okObj {
					objects = append(objects, obj)
					if mb, errM := json.Marshal(obj); errM == nil {
						lines = append(lines, string(mb))
					}
				} else {
					lines = append(lines, fmt.Sprintf("%v", elem))
				}
			}
		} else if len(trimmed) > 0 && trimmed[0] == '{' && json.Unmarshal(trimmed, &bodyMap) == nil {
			if rawMsgs, ok := bodyMap["messages"].([]any); ok {
				for _, m := range rawMsgs {
					lines = append(lines, fmt.Sprintf("%v", m))
				}
			} else if rawLines, ok := bodyMap["lines"].([]any); ok {
				for _, l := range rawLines {
					lines = append(lines, fmt.Sprintf("%v", l))
				}
			} else if textStr, ok := bodyMap["text"].(string); ok {
				for _, l := range strings.Split(textStr, "\n") {
					if strings.TrimSpace(l) != "" {
						lines = append(lines, l)
					}
				}
			}
		}
		if len(lines) == 0 && len(trimmed) > 0 {
			for _, l := range strings.Split(string(trimmed), "\n") {
				if strings.TrimSpace(l) != "" {
					lines = append(lines, strings.TrimSpace(l))
				}
			}
		}

		physicalLines := 0
		if action == "find_message_structure" {
			for _, msg := range lines {
				if strings.TrimRight(msg, "\r\n") != "" {
					physicalLines++
				}
			}
		} else {
			for _, msg := range lines {
				msgTrim := strings.TrimRight(msg, "\r\n")
				if msgTrim == "" {
					continue
				}
				physicalLines += strings.Count(msgTrim, "\n") + 1
			}
		}
		if physicalLines == 0 && len(lines) > 0 {
			physicalLines = len(lines)
		}
		if len(objects) == 0 {
			for _, l := range lines {
				lt := strings.TrimSpace(l)
				var obj map[string]any
				if strings.HasPrefix(lt, "{") {
					dec := json.NewDecoder(strings.NewReader(lt))
					dec.UseNumber()
					if dec.Decode(&obj) == nil && obj != nil {
						objects = append(objects, obj)
					}
				}
			}
		}

		format := ""
		if r.URL != nil {
			format = r.URL.Query().Get("format")
		}
		props := make(map[string]any)
		fieldStats := make(map[string]any)
		var processors []any
		var tsField string
		var jodaFormats, javaFormats []string
		var explanations []any

		if len(objects) > 0 && len(objects) == len(lines) {
			if format == "" {
				format = "ndjson"
			}
			// Analyze per-field stats and types across all JSON objects.
			fieldOrder := make([]string, 0)
			fieldVals := make(map[string][]any)
			for _, obj := range objects {
				for k, v := range obj {
					if _, exists := fieldVals[k]; !exists {
						fieldOrder = append(fieldOrder, k)
					}
					fieldVals[k] = append(fieldVals[k], v)
				}
			}
			sort.Strings(fieldOrder)
			for _, fn := range fieldOrder {
				vals := fieldVals[fn]
				uniq := make(map[string]bool)
				var nums []float64
				allNums := true
				hasDecimal := false
				allEpochSec := (fn == "time" || fn == "@timestamp" || fn == "timestamp")
				for _, v := range vals {
					uniq[fmt.Sprintf("%v", v)] = true
					if f, okF := toFloat64(v); okF {
						nums = append(nums, f)
						sVal := fmt.Sprintf("%v", v)
						if strings.ContainsAny(sVal, ".eE") {
							hasDecimal = true
						}
						if f < 1_000_000_000 || f > 9_999_999_999 || hasDecimal {
							allEpochSec = false
						}
					} else {
						allNums = false
						allEpochSec = false
					}
				}
				if allEpochSec && len(nums) > 0 && tsField == "" {
					tsField = fn
					jodaFormats = []string{"UNIX"}
					javaFormats = []string{"UNIX"}
					props[fn] = map[string]any{"type": "date", "format": "epoch_second"}
					sort.Float64s(nums)
					fieldStats[fn] = map[string]any{
						"count":       len(vals),
						"cardinality": len(uniq),
						"earliest":    fmt.Sprintf("%.0f", nums[0]),
						"latest":      fmt.Sprintf("%.0f", nums[len(nums)-1]),
					}
					processors = append(processors, map[string]any{
						"date": map[string]any{
							"field":   fn,
							"formats": []string{"UNIX"},
						},
					})
				} else if allNums && len(nums) > 0 {
					sort.Float64s(nums)
					median := nums[len(nums)/2]
					if hasDecimal {
						props[fn] = map[string]any{"type": "double"}
					} else {
						props[fn] = map[string]any{"type": "long"}
					}
					fieldStats[fn] = map[string]any{
						"count":        len(vals),
						"cardinality":  len(uniq),
						"min_value":    nums[0],
						"max_value":    nums[len(nums)-1],
						"median_value": median,
					}
				} else {
					props[fn] = map[string]any{"type": "keyword"}
					fieldStats[fn] = map[string]any{
						"count":       len(vals),
						"cardinality": len(uniq),
					}
				}
			}
			if len(processors) == 0 {
				processors = append(processors, map[string]any{
					"json": map[string]any{"field": "message", "add_to_root": true},
				})
			}
		} else if len(lines) > 0 {
			first := strings.TrimSpace(lines[0])
			if strings.Contains(first, ",") && len(lines) >= 1 && !strings.Contains(first, "line 1") {
				if format == "" {
					format = "delimited"
				}
				cols := strings.Split(first, ",")
				targetFields := make([]any, 0, len(cols))
				for _, c := range cols {
					cn := strings.TrimSpace(c)
					if cn == "" {
						cn = "column"
					}
					targetFields = append(targetFields, cn)
					props[cn] = map[string]any{"type": "keyword"}
				}
				processors = append(processors, map[string]any{
					"csv": map[string]any{"field": "message", "target_fields": targetFields},
				})
			} else {
				if format == "" {
					format = "semi_structured_text"
				}
				props["message"] = map[string]any{"type": "text"}
				processors = append(processors, map[string]any{
					"grok": map[string]any{
						"field":    "message",
						"patterns": []any{"%{GREEDYDATA:message}"},
					},
				})
			}
		} else {
			if format == "" {
				format = "semi_structured_text"
			}
			props["message"] = map[string]any{"type": "text"}
		}

		var grokOut string
		if format == "semi_structured_text" {
			grokOut = "%{TIMESTAMP_ISO8601:timestamp} .*? %{INT:field} .*"
		}
		if explain && hasExplicitCharset {
			explanations = []any{fmt.Sprintf("Using specified character encoding [%s]", charset)}
		}
		resp := map[string]any{
			"num_lines_analyzed":    physicalLines,
			"num_messages_analyzed": len(lines),
			"num_messages":          len(lines),
			"charset":               charset,
			"need_client_timezone":  false,
			"format":                format,
			"mappings": map[string]any{
				"properties": props,
			},
			"ingest_pipeline": map[string]any{
				"description": "Ingest pipeline created by text structure finder",
				"processors":  processors,
			},
			"field_stats":  fieldStats,
			"sample_stats": fieldStats,
		}
		if action == "find_structure" {
			resp["has_byte_order_marker"] = false
			sampleStart := ""
			if len(lines) > 0 {
				sampleStart = lines[0]
				if len(sampleStart) > 256 {
					sampleStart = sampleStart[:256]
				}
			}
			resp["sample_start"] = sampleStart
		}
		if tsField != "" {
			resp["timestamp_field"] = tsField
		}
		if len(jodaFormats) > 0 {
			resp["joda_timestamp_formats"] = jodaFormats
		}
		if len(javaFormats) > 0 {
			resp["java_timestamp_formats"] = javaFormats
		}
		if grokOut != "" {
			resp["grok_pattern"] = grokOut
		}
		if len(explanations) > 0 {
			resp["explanation"] = explanations
		}
		writeJSON(w, http.StatusOK, resp)

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown text_structure endpoint: "+r.URL.Path)
	}
}

// handleProfilingAPI implements `/_profiling/*` (Round 54 F6).
func (s *Server) handleProfilingAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown profiling endpoint: "+r.URL.Path)
		return
	}
	action := segs[1]
	var rawBody []byte
	if r.ContentLength != 0 {
		var ok bool
		rawBody, ok = readRequestBody(w, r)
		if !ok {
			return
		}
	}
	var reqBody map[string]any
	if len(bytes.TrimSpace(rawBody)) > 0 {
		_ = json.Unmarshal(rawBody, &reqBody)
	}
	extractProfilingQueryOpts := func() ([]string, string, int) {
		targetIndices := []string{"profiling-events-all"}
		if reqBody != nil {
			if rawIdx, okI := reqBody["indices"].([]any); okI && len(rawIdx) > 0 {
				var custom []string
				for _, item := range rawIdx {
					if pat := strings.TrimSpace(fmt.Sprintf("%v", item)); pat != "" {
						custom = append(custom, pat)
					}
				}
				if len(custom) > 0 {
					targetIndices = custom
				}
			}
		}
		idsField := "Stacktrace.id"
		if reqBody != nil {
			if f, okF := reqBody["stacktrace_ids_field"].(string); okF && strings.TrimSpace(f) != "" {
				idsField = strings.TrimSpace(f)
			}
		}
		limit := 10
		if reqBody != nil {
			if lim, okL := toInt64(reqBody["limit"]); okL && lim > 0 {
				limit = int(lim)
			}
		}
		return targetIndices, idsField, limit
	}
	switch action {
	case "status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.RLock()
		templatesEnabled := strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", s.clusterPersistentSettings["xpack.profiling.templates.enabled"])), "true") ||
			strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", s.clusterTransientSettings["xpack.profiling.templates.enabled"])), "true")
		hasProfilingTpl := s.templates["profiling-events"].Template != nil
		s.mu.RUnlock()
		if (templatesEnabled || isTruthyBoolQueryParam(r, "wait_for_resources_created")) && !hasProfilingTpl &&
			(!s.hasAuthConfiguredR68() || s.callerHasClusterPrivilegeR78(r, []string{"manage_index_templates", "manage", "all"})) {
			prio := 500
			s.mu.Lock()
			if s.templates == nil {
				s.templates = make(map[string]esast.IndexTemplateRequest)
			}
			if _, exists := s.templates["profiling-events"]; !exists {
				s.templates["profiling-events"] = esast.IndexTemplateRequest{
					IndexPatterns: []string{"profiling-events-*", "profiling-executables*"},
					Priority:      &prio,
					Template: &esast.IndexCreateRequest{
						Mappings: &esast.MappingSpec{
							Properties: map[string]esast.FieldProperty{
								"@timestamp": {Type: "date", Format: "epoch_second"},
								"Stacktrace": {
									Properties: map[string]esast.FieldProperty{
										"count": {Type: "long"},
										"id":    {Type: "keyword"},
									},
								},
								"host": {
									Properties: map[string]esast.FieldProperty{
										"id": {Type: "keyword"},
									},
								},
								"profiling": {
									Properties: map[string]esast.FieldProperty{
										"project": {
											Properties: map[string]esast.FieldProperty{
												"id": {Type: "keyword"},
											},
										},
									},
								},
							},
						},
					},
				}
			}
			s.mu.Unlock()
		}
		s.mu.RLock()
		hasData := s.indices["profiling-events-all"] != nil || s.indices["profiling-stacktraces"] != nil || s.indices["profiling-stackframes"] != nil
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"profiling":           map[string]any{"enabled": true},
			"resource_management": map[string]any{"enabled": true},
			"resources": map[string]any{
				"created":        true,
				"pre_8_9_1_data": false,
				"has_data":       hasData,
			},
			"enabled": true,
			"status":  "ok",
		})
	case "flamegraph":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		rawPat := "profiling-stackframes"
		resolvedProfTargets, profAliasFilters := s.resolveTargetIndicesWithFilters(rawPat)
		if len(resolvedProfTargets) == 0 {
			resolvedProfTargets = []string{rawPat}
		}
		authProfTargets, okProf := s.filterAuthorizedTargetsForRequestR68(w, r, rawPat, resolvedProfTargets, []string{"read"})
		if !okProf {
			return
		}
		profReq := r.WithContext(withRequestedTargetCtxR71(r.Context(), rawPat))
		profCtx := withSearchExecMetaR61Search(profReq.Context(), &searchExecMetaR61Search{httpReq: profReq, isES8: s.isES8Mode(r)})
		profDLS := s.applyDynamicDLSFiltersR67(profReq, authProfTargets, profAliasFilters)
		// Compute node list from stackframes if present; default Size=47 matches standard 1-trace flamegraph tree.
		size := 47
		symbols := []any{"root"}
		types := []any{"kernel"}
		selfArr := []any{0}
		totalArr := []any{1}
		parentArr := []any{-1}
		for _, pIdx := range authProfTargets {
			if docs, dErr := s.collectSourceDocsForJob(profCtx, []string{pIdx}, profDLS[pIdx], nil); dErr == nil && len(docs) > 0 {
				for _, d := range docs {
					d = s.redactDocumentByFLSR68(profReq, pIdx, d)
					fn := ""
					if vals := extractDocFieldValues(d, "Stackframe.function.name"); len(vals) > 0 && vals[0] != nil {
						fn = fmt.Sprintf("%v", vals[0])
					}
					if fn != "" {
						symbols = append(symbols, fn)
						types = append(types, "native")
						selfArr = append(selfArr, 1)
						totalArr = append(totalArr, 1)
						parentArr = append(parentArr, 0)
					}
				}
			}
		}
		if len(symbols) > size {
			size = len(symbols)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"Size":       size,
			"unit":       "count",
			"Symbol":     symbols,
			"Type":       types,
			"Self":       selfArr,
			"Total":      totalArr,
			"Parent":     parentArr,
			"flamegraph": map[string]any{"name": "root", "value": 1, "children": []any{}},
		})
	case "stacktraces":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetIndices, idsField, _ := extractProfilingQueryOpts()
		rawPat := strings.Join(targetIndices, ",")
		resolvedTargets, profAliasFilters := s.resolveTargetIndicesWithFilters(rawPat)
		if len(resolvedTargets) == 0 && !hasExclusionOrWildcard(rawPat) {
			for _, ti := range targetIndices {
				for _, part := range strings.Split(ti, ",") {
					if p := strings.TrimSpace(part); p != "" {
						resolvedTargets = append(resolvedTargets, s.resolveIndexName(p))
					}
				}
			}
		}
		authTargets, okProf := s.filterAuthorizedTargetsForRequestR68(w, r, rawPat, resolvedTargets, []string{"read"})
		if !okProf {
			return
		}
		profReq := r.WithContext(withRequestedTargetCtxR71(r.Context(), rawPat))
		profCtx := withSearchExecMetaR61Search(profReq.Context(), &searchExecMetaR61Search{httpReq: profReq, isES8: s.isES8Mode(r)})
		profDLS := s.applyDynamicDLSFiltersR67(profReq, authTargets, profAliasFilters)
		stackTraces := make(map[string]any)
		frames := make(map[string]any)
		for _, pIdx := range authTargets {
			if docs, dErr := s.collectSourceDocsForJob(profCtx, []string{pIdx}, profDLS[pIdx], nil); dErr == nil {
				for _, d := range docs {
					d = s.redactDocumentByFLSR68(profReq, pIdx, d)
					cnt := int64(1)
					if cVals := extractDocFieldValues(d, "Stacktrace.count"); len(cVals) > 0 {
						if cf, okC := toInt64(cVals[0]); okC && cf > 0 {
							cnt = cf
						}
					}
					for _, sv := range extractDocFieldValues(d, idsField) {
						sid := strings.TrimSpace(fmt.Sprintf("%v", sv))
						if sid == "" || sid == "<nil>" {
							continue
						}
						existing, _ := stackTraces[sid].(map[string]any)
						prevCnt := int64(0)
						if existing != nil {
							prevCnt, _ = toInt64(existing["count"])
						}
						stackTraces[sid] = map[string]any{
							"count": prevCnt + cnt,
						}
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"stack_traces": stackTraces,
			"frames":       frames,
		})
	case "topn_functions":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		_, _, limit := extractProfilingQueryOpts()
		rawPat := "profiling-stackframes"
		resolvedTargets, profAliasFilters := s.resolveTargetIndicesWithFilters(rawPat)
		if len(resolvedTargets) == 0 {
			resolvedTargets = []string{rawPat}
		}
		authTargets, okProf := s.filterAuthorizedTargetsForRequestR68(w, r, rawPat, resolvedTargets, []string{"read"})
		if !okProf {
			return
		}
		profReq := r.WithContext(withRequestedTargetCtxR71(r.Context(), rawPat))
		profCtx := withSearchExecMetaR61Search(profReq.Context(), &searchExecMetaR61Search{httpReq: profReq, isES8: s.isES8Mode(r)})
		topn := buildProfilingTopNFunctionsR65(profCtx, profReq, s, authTargets, profAliasFilters, limit)
		writeJSON(w, http.StatusOK, map[string]any{
			"topn":           topn,
			"topn_functions": topn,
		})
	case "topn":
		if len(segs) < 3 || segs[2] != "functions" {
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown profiling endpoint: "+r.URL.Path)
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		_, _, limit := extractProfilingQueryOpts()
		rawPat := "profiling-stackframes"
		resolvedTargets, profAliasFilters := s.resolveTargetIndicesWithFilters(rawPat)
		if len(resolvedTargets) == 0 {
			resolvedTargets = []string{rawPat}
		}
		authTargets, okProf := s.filterAuthorizedTargetsForRequestR68(w, r, rawPat, resolvedTargets, []string{"read"})
		if !okProf {
			return
		}
		profReq := r.WithContext(withRequestedTargetCtxR71(r.Context(), rawPat))
		profCtx := withSearchExecMetaR61Search(profReq.Context(), &searchExecMetaR61Search{httpReq: profReq, isES8: s.isES8Mode(r)})
		topn := buildProfilingTopNFunctionsR65(profCtx, profReq, s, authTargets, profAliasFilters, limit)
		writeJSON(w, http.StatusOK, map[string]any{
			"topn":           topn,
			"topn_functions": topn,
		})
	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown profiling endpoint: "+r.URL.Path)
	}
}

func buildProfilingTopNFunctionsR65(ctx context.Context, r *http.Request, s *Server, targets []string, aliasFilters map[string]*esast.Query, limit int) []any {
	if limit <= 0 {
		limit = 10
	}
	seen := make(map[string]bool)
	var funcs []string
	profDLS := s.applyDynamicDLSFiltersR67(r, targets, aliasFilters)
	for _, pIdx := range targets {
		if docs, err := s.collectSourceDocsForJob(ctx, []string{pIdx}, profDLS[pIdx], nil); err == nil {
			for _, d := range docs {
				d = s.redactDocumentByFLSR68(r, pIdx, d)
				for _, v := range extractDocFieldValues(d, "Stackframe.function.name") {
					fn := strings.TrimSpace(fmt.Sprintf("%v", v))
					if fn != "" && fn != "<nil>" && !seen[fn] {
						seen[fn] = true
						funcs = append(funcs, fn)
					}
				}
			}
		}
	}
	sort.Strings(funcs)
	if len(funcs) > limit {
		funcs = funcs[:limit]
	}
	out := make([]any, 0, len(funcs))
	for _, fn := range funcs {
		out = append(out, map[string]any{
			"function_name": fn,
			"self_count":    1,
			"total_count":   1,
		})
	}
	return out
}

type asyncCaptureResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	code   int
}

func (rw *asyncCaptureResponseWriter) Header() http.Header {
	if rw.header == nil {
		rw.header = make(http.Header)
	}
	return rw.header
}

func (rw *asyncCaptureResponseWriter) WriteHeader(statusCode int) {
	if rw.code == 0 {
		rw.code = statusCode
	}
}

func (rw *asyncCaptureResponseWriter) Write(b []byte) (int, error) {
	if rw.code == 0 {
		rw.code = http.StatusOK
	}
	return rw.body.Write(b)
}

// handleAsyncSearch implements `/_async_search`, `/{index}/_async_search`, `/_async_search/{id}`, and `/_async_search/status/{id}` (Round 54 F7).
func (s *Server) handleAsyncSearch(w http.ResponseWriter, r *http.Request, segs []string) {
	caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
	if len(segs) >= 1 && segs[0] == "_async_search" && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodDelete) && len(segs) >= 2 {
		isStatus := segs[1] == "status" && len(segs) >= 3
		asyncID := segs[1]
		if isStatus {
			asyncID = segs[2]
		}
		if r.Method == http.MethodDelete {
			s.mu.Lock()
			nowMS := time.Now().UnixMilli()
			pruneExpiredAsyncSearchesLockedR72(s.asyncSearches, nowMS)
			entry, exists := s.asyncSearches[asyncID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("async_search [%s] not found", asyncID))
				return
			}
			if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("async_search [%s] not found", asyncID))
				return
			}
			delete(s.asyncSearches, asyncID)
			s.mu.Unlock()
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
			return
		}
		var extendTTL time.Duration
		hasExtendTTL := false
		if r.URL != nil && r.URL.Query().Has("keep_alive") {
			rawKA := strings.TrimSpace(r.URL.Query().Get("keep_alive"))
			dur, err := parseESPositiveDuration(rawKA)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("failed to parse setting [keep_alive] with value [%s] as a time value: %v", rawKA, err))
				return
			}
			if kaErr := validateKeepAliveAgainstClusterLimitR73(s, dur, rawKA, "async_search"); kaErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", kaErr.Error())
				return
			}
			extendTTL = dur
			hasExtendTTL = true
		}
		s.mu.Lock()
		nowMS := time.Now().UnixMilli()
		pruneExpiredAsyncSearchesLockedR72(s.asyncSearches, nowMS)
		entry, exists := s.asyncSearches[asyncID]
		var entryCopy map[string]any
		var owner string
		if exists && entry != nil {
			owner, _ = entry["__owner_username"].(string)
			if hasExtendTTL && (owner == "" || callerIsAdmin || caller == owner) {
				entry["expiration_time_in_millis"] = nowMS + extendTTL.Milliseconds()
			}
			entryCopy = deepCloneDocMap(entry)
		}
		s.mu.Unlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("async_search [%s] not found", asyncID))
			return
		}
		if owner != "" && !callerIsAdmin && caller != owner {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("async_search [%s] not found", asyncID))
			return
		}
		delete(entryCopy, "__owner_username")
		if savedWarns, okW := entryCopy["__warnings"].([]string); okW {
			for _, wh := range savedWarns {
				w.Header().Add("Warning", wh)
			}
		} else if savedWarnsAny, okWA := entryCopy["__warnings"].([]any); okWA {
			for _, wh := range savedWarnsAny {
				if ws, okS := wh.(string); okS {
					w.Header().Add("Warning", ws)
				}
			}
		}
		var savedAggDefs map[string]any
		if ad, okAD := entryCopy["__agg_defs"].(map[string]any); okAD {
			savedAggDefs = ad
		}
		delete(entryCopy, "__warnings")
		delete(entryCopy, "__agg_defs")
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		if isStatus {
			shardsStatus := map[string]any{
				"total":      1,
				"successful": 1,
				"skipped":    0,
				"failed":     0,
			}
			if respMap, okR := entryCopy["response"].(map[string]any); okR {
				if sh, okS := respMap["_shards"].(map[string]any); okS {
					shardsStatus = deepCloneDocMap(sh)
				}
			}
			statusObj := map[string]any{
				"id":                        entryCopy["id"],
				"is_running":                false,
				"is_partial":                false,
				"start_time_in_millis":      entryCopy["start_time_in_millis"],
				"expiration_time_in_millis": entryCopy["expiration_time_in_millis"],
				"completion_time_in_millis": entryCopy["completion_time_in_millis"],
				"completion_status":         200,
				"_shards":                   shardsStatus,
			}
			writeJSONWithRequest(w, r, http.StatusOK, statusObj)
			return
		}
		if isTruthyBoolQueryParam(r, "typed_keys") {
			applyTypedKeysToAsyncSearchResponseRound63(entryCopy, savedAggDefs)
		}
		writeJSONWithRequest(w, r, http.StatusOK, entryCopy)
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawBodyBytes, okBody := readRequestBody(w, r)
	if !okBody {
		return
	}
	var peekBody map[string]any
	if len(bytes.TrimSpace(rawBodyBytes)) > 0 {
		_ = json.Unmarshal(rawBodyBytes, &peekBody)
	}
	var aggDefs map[string]any
	if peekBody != nil {
		if a, okA := peekBody["aggs"].(map[string]any); okA {
			aggDefs = a
		} else if a2, okA2 := peekBody["aggregations"].(map[string]any); okA2 {
			aggDefs = a2
		}
	}
	keepOnCompletion := false
	if bKOC, hasK := peekBody["keep_on_completion"].(bool); hasK {
		keepOnCompletion = bKOC
	}
	if r.URL != nil && r.URL.Query().Has("keep_on_completion") {
		keepOnCompletion = isTruthyBoolQueryParam(r, "keep_on_completion")
	}
	waitTimeoutStr := ""
	if wt, okWT := peekBody["wait_for_completion_timeout"].(string); okWT {
		waitTimeoutStr = strings.TrimSpace(wt)
	}
	if r.URL != nil && r.URL.Query().Has("wait_for_completion_timeout") {
		waitTimeoutStr = strings.TrimSpace(r.URL.Query().Get("wait_for_completion_timeout"))
	}
	isZeroWait := waitTimeoutStr == "0" || waitTimeoutStr == "0s" || waitTimeoutStr == "0ms" || waitTimeoutStr == "0nanos"
	keepAliveTTL := 24 * time.Hour
	keepAliveRaw := ""
	if ka, okKA := peekBody["keep_alive"].(string); okKA && strings.TrimSpace(ka) != "" {
		keepAliveRaw = strings.TrimSpace(ka)
	}
	if r.URL != nil && r.URL.Query().Has("keep_alive") {
		keepAliveRaw = strings.TrimSpace(r.URL.Query().Get("keep_alive"))
	}
	if keepAliveRaw != "" {
		parsedKA, errKA := parseESPositiveDuration(keepAliveRaw)
		if errKA != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("failed to parse setting [keep_alive] with value [%s] as a time value: %v", keepAliveRaw, errKA))
			return
		}
		if kaErr := validateKeepAliveAgainstClusterLimitR73(s, parsedKA, keepAliveRaw, "async_search"); kaErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", kaErr.Error())
			return
		}
		keepAliveTTL = parsedKA
	}

	// Strip async-only body options before delegating to handleSearch
	searchBytes := rawBodyBytes
	hasDeprecatedQuery := false
	if peekBody != nil {
		cleaned := false
		for _, ak := range []string{"keep_on_completion", "wait_for_completion_timeout", "keep_alive"} {
			if _, exists := peekBody[ak]; exists {
				delete(peekBody, ak)
				cleaned = true
			}
		}
		if qVal, hasQ := peekBody["query"]; hasQ && rewriteDeprecatedQueryClauseR64(qVal) {
			hasDeprecatedQuery = true
			cleaned = true
		}
		if cleaned {
			if b, mErr := json.Marshal(peekBody); mErr == nil {
				searchBytes = b
			}
		}
	}
	subReq := r.Clone(r.Context())
	if subReq.URL != nil && (subReq.URL.Query().Has("typed_keys") || subReq.URL.Query().Has("keep_alive")) {
		q := subReq.URL.Query()
		q.Del("typed_keys")
		q.Del("keep_alive")
		subReq.URL.RawQuery = q.Encode()
	}
	subReq.Body = io.NopCloser(bytes.NewReader(searchBytes))
	subReq.ContentLength = int64(len(searchBytes))

	rec := &asyncCaptureResponseWriter{}
	if hasDeprecatedQuery {
		emitESDeprecationWarningRound61(rec, s, r, "[deprecated] query")
	}
	s.handleSearch(rec, subReq)
	var warnings []string
	for k, vals := range rec.Header() {
		if strings.EqualFold(k, "Warning") {
			for _, v := range vals {
				warnings = append(warnings, v)
				w.Header().Add("Warning", v)
			}
		} else if rec.code >= 400 {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
	}
	if rec.code >= 400 {
		w.WriteHeader(rec.code)
		_, _ = w.Write(rec.body.Bytes())
		return
	}
	var searchResp map[string]any
	dec := json.NewDecoder(bytes.NewReader(rec.body.Bytes()))
	dec.UseNumber()
	if err := dec.Decode(&searchResp); err != nil {
		searchResp = map[string]any{}
	}
	asyncIdxPat := ""
	if len(segs) >= 2 && segs[1] == "_async_search" {
		asyncIdxPat = segs[0]
	}
	if asyncShards := s.computeTargetsTotalShardsR64(asyncIdxPat); asyncShards > 0 {
		shMap, _ := searchResp["_shards"].(map[string]any)
		if shMap == nil {
			shMap = map[string]any{"skipped": 0, "failed": 0}
			searchResp["_shards"] = shMap
		}
		shMap["total"] = asyncShards
		shMap["successful"] = asyncShards
	}
	nowMS := time.Now().UnixMilli()
	outEnvelope := map[string]any{
		"is_partial":                false,
		"is_running":                false,
		"start_time_in_millis":      nowMS,
		"expiration_time_in_millis": nowMS + keepAliveTTL.Milliseconds(),
		"completion_time_in_millis": nowMS,
		"response":                  searchResp,
	}
	if keepOnCompletion || isZeroWait || !s.hasExplicitTargetESVersion() {
		s.mu.Lock()
		if s.asyncSearches == nil {
			s.asyncSearches = make(map[string]map[string]any)
		}
		pruneExpiredAsyncSearchesLockedR72(s.asyncSearches, nowMS)
		if caller != "" && !callerIsAdmin {
			ownedCount := 0
			for _, existing := range s.asyncSearches {
				if existing != nil && strVal(existing["__owner_username"]) == caller {
					ownedCount++
				}
			}
			if qSt, qET, qER := checkPrincipalSessionQuotaLockedR73(caller, callerIsAdmin, ownedCount, "async_search"); qSt != 0 {
				s.mu.Unlock()
				writeESError(w, qSt, qET, qER)
				return
			}
		}
		evictBoundedAsyncRegistryLockedR62Admin(s.asyncSearches)
		asyncID := nextAsyncSearchIDR62Admin()
		outEnvelope["id"] = asyncID
		stored := deepCloneDocMap(outEnvelope)
		if caller != "" {
			stored["__owner_username"] = caller
		}
		if len(warnings) > 0 {
			stored["__warnings"] = warnings
		}
		if len(aggDefs) > 0 {
			stored["__agg_defs"] = deepCloneDocMap(aggDefs)
		}
		s.asyncSearches[asyncID] = stored
		s.mu.Unlock()
	}
	if isTruthyBoolQueryParam(r, "typed_keys") {
		applyTypedKeysToAsyncSearchResponseRound63(outEnvelope, aggDefs)
	}
	writeJSONWithRequest(w, r, http.StatusOK, outEnvelope)
}

func inferESQLValueType(v any) string {
	switch v.(type) {
	case bool:
		return "boolean"
	case int, int64, int32:
		return "long"
	case float64, float32:
		return "double"
	case json.Number:
		s := fmt.Sprintf("%v", v)
		if strings.ContainsAny(s, ".eE") {
			return "double"
		}
		return "long"
	default:
		return "keyword"
	}
}

// handleESQLQuery implements `/_query` and `/_query/async*` (Round 54 F7).
func (s *Server) handleESQLQuery(w http.ResponseWriter, r *http.Request, segs []string) {
	caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
	if len(segs) >= 3 && segs[1] == "async" {
		queryID := segs[2]
		isStop := len(segs) >= 4 && segs[3] == "_stop"
		if r.Method == http.MethodDelete && !isStop {
			s.mu.Lock()
			pruneExpiredAsyncSearchesLockedR72(s.esqlAsyncQueries, time.Now().UnixMilli())
			entry, exists := s.esqlAsyncQueries[queryID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("esql async query [%s] not found", queryID))
				return
			}
			if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
				s.mu.Unlock()
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/esql/async/delete] is unauthorized for user [%s]", caller))
				return
			}
			delete(s.esqlAsyncQueries, queryID)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			return
		}
		if isStop && r.Method == http.MethodPost {
			s.mu.Lock()
			pruneExpiredAsyncSearchesLockedR72(s.esqlAsyncQueries, time.Now().UnixMilli())
			entry, exists := s.esqlAsyncQueries[queryID]
			var respCopy map[string]any
			var denied bool
			if exists && entry != nil {
				if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
					denied = true
				} else {
					entry["is_running"] = false
					respCopy = deepCloneDocMap(entry)
					delete(respCopy, "__delete_on_get")
					delete(respCopy, "__owner_username")
				}
			}
			s.mu.Unlock()
			if denied {
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/esql/async/stop] is unauthorized for user [%s]", caller))
				return
			}
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("esql async query [%s] not found", queryID))
				return
			}
			writeJSON(w, http.StatusOK, respCopy)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.mu.Lock()
			pruneExpiredAsyncSearchesLockedR72(s.esqlAsyncQueries, time.Now().UnixMilli())
			entry, exists := s.esqlAsyncQueries[queryID]
			var respCopy map[string]any
			var denied bool
			if exists && entry != nil {
				if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
					denied = true
				} else {
					respCopy = deepCloneDocMap(entry)
					if r.Method == http.MethodGet {
						isRunning, _ := entry["is_running"].(bool)
						dropOnGet, _ := entry["__delete_on_get"].(bool)
						if dropOnGet && !isRunning {
							delete(s.esqlAsyncQueries, queryID)
						}
					}
					delete(respCopy, "__delete_on_get")
					delete(respCopy, "__owner_username")
				}
			}
			s.mu.Unlock()
			if denied {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/esql/async/get] is unauthorized for user [%s]", caller))
				return
			}
			if !exists {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("esql async query [%s] not found", queryID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, respCopy)
			return
		}
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	esqlStart := time.Now()
	statusRec := &esqlStatusRecorderR64{ResponseWriter: w, code: http.StatusOK}
	queryStrForStats := ""
	defer func() {
		s.recordESQLTelemetryR64(r, queryStrForStats, statusRec.code < 400, time.Since(esqlStart).Milliseconds())
	}()
	rawBodyBytes, okBody := readRequestBody(statusRec, r)
	if !okBody {
		return
	}
	var body map[string]any
	if len(bytes.TrimSpace(rawBodyBytes)) > 0 {
		if err := json.Unmarshal(rawBodyBytes, &body); err != nil {
			writeESError(statusRec, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		var numParamsHolder struct {
			Params []any `json:"params"`
		}
		decP := json.NewDecoder(bytes.NewReader(rawBodyBytes))
		decP.UseNumber()
		if err := decP.Decode(&numParamsHolder); err == nil && len(numParamsHolder.Params) > 0 {
			body["params"] = numParamsHolder.Params
		}
	}
	if body == nil {
		body = make(map[string]any)
	}
	if badMsg, okFields := validateESQLBodyFieldsRound63(body); !okFields {
		writeESError(statusRec, http.StatusBadRequest, "parsing_exception", badMsg)
		return
	}
	queryStr, _ := body["query"].(string)
	if strings.TrimSpace(queryStr) == "" {
		writeESError(statusRec, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: [query] is required")
		return
	}
	queryStrForStats = queryStr

	s.executeESQLQueryEngine(statusRec, r, body, queryStr)
}

// handleWatcherQueryWatches implements `POST/GET /_watcher/_query/watches` (Round 54 F8).
func (s *Server) handleWatcherQueryWatches(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.ContentLength != 0 {
		if _, ok := readRequestBody(w, r); !ok {
			return
		}
	}
	s.mu.RLock()
	ids := make([]string, 0, len(s.watches))
	for id := range s.watches {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	hits := make([]any, 0, len(ids))
	watches := make([]any, 0, len(ids))
	for _, id := range ids {
		wObj := deepCloneDocMap(s.watches[id])
		delete(wObj, "__raw_watch")
		redactWatcherSecretsR69(wObj)
		hits = append(hits, map[string]any{
			"_index":  ".watches",
			"_id":     id,
			"_score":  1.0,
			"_source": wObj,
		})
		statusObj, _ := wObj["status"].(map[string]any)
		watchEntry := map[string]any{"_id": id}
		if statusObj != nil {
			watchEntry["status"] = statusObj
		}
		watchSpec := deepCloneDocMap(wObj)
		delete(watchSpec, "status")
		delete(watchSpec, "_id")
		redactWatcherSecretsR69(watchSpec)
		if watchSpec["actions"] == nil {
			watchSpec["actions"] = map[string]any{}
		}
		if watchSpec["condition"] == nil {
			watchSpec["condition"] = map[string]any{"always": map[string]any{}}
		}
		if watchSpec["input"] == nil {
			watchSpec["input"] = map[string]any{"none": map[string]any{}}
		}
		if watchSpec["trigger"] == nil {
			watchSpec["trigger"] = map[string]any{}
		}
		watchEntry["watch"] = watchSpec
		watches = append(watches, watchEntry)
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"took":      1,
		"timed_out": false,
		"_shards": map[string]any{
			"total":      1,
			"successful": 1,
			"skipped":    0,
			"failed":     0,
		},
		"count":   len(hits),
		"watches": watches,
		"hits": map[string]any{
			"total": map[string]any{
				"value":    len(hits),
				"relation": "eq",
			},
			"max_score": 1.0,
			"hits":      hits,
		},
	})
}

// handleCatTransforms implements `GET /_cat/transforms` and `GET /_cat/transforms/{transform_id}` (Round 54 F8).
func (s *Server) handleCatTransforms(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	transformID := strings.TrimSpace(r.PathValue("transform_id"))
	s.mu.RLock()
	if transformID != "" && transformID != "_all" && !strings.ContainsAny(transformID, "*?,") && !strings.HasPrefix(transformID, "-") {
		if _, exists := s.transforms[transformID]; !exists {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Transform [%s] not found", transformID))
			return
		}
	}
	ids := make([]string, 0, len(s.transforms))
	for id := range s.transforms {
		if transformID == "" || transformID == "_all" || matchMultiWildcardWithExclusions(transformID, id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	headers := []string{"id", "state", "checkpoint", "documents_processed", "checkpoint_progress", "last_search_time", "changes_last_detection_time"}
	rows := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		tr := s.transforms[id]
		srcIdx := ""
		if srcMap, ok := tr["source"].(map[string]any); ok {
			switch iv := srcMap["index"].(type) {
			case string:
				srcIdx = iv
			case []string:
				if len(iv) > 0 {
					srcIdx = iv[0]
				}
			case []any:
				if len(iv) > 0 {
					srcIdx = fmt.Sprintf("%v", iv[0])
				}
			}
		}
		destIdx := ""
		if dstMap, ok := tr["dest"].(map[string]any); ok {
			destIdx, _ = dstMap["index"].(string)
		}
		freq, _ := tr["frequency"].(string)
		if freq == "" {
			freq = "1m"
		}
		st, _ := tr["state"].(string)
		if st == "" {
			st = "stopped"
		}
		ver, _ := tr["version"].(string)
		if ver == "" {
			ver = "8.12.0"
		}
		desc, _ := tr["description"].(string)
		ctMs, _ := toInt64(tr["create_time"])
		docsProc, _ := toInt64(tr["documents_processed"])
		docsIdx, _ := toInt64(tr["documents_indexed"])
		pagesProc, _ := toInt64(tr["pages_processed"])
		trigCnt, _ := toInt64(tr["trigger_count"])
		cpProgress := ""
		if pagesProc > 0 || docsProc > 0 {
			cpProgress = "100.00"
		}
		rows = append(rows, map[string]any{
			"id":                               id,
			"state":                            st,
			"checkpoint":                       fmt.Sprintf("%d", pagesProc),
			"documents_processed":              fmt.Sprintf("%d", docsProc),
			"checkpoint_progress":              cpProgress,
			"last_search_time":                 "",
			"changes_last_detection_time":      "",
			"documents_indexed":                fmt.Sprintf("%d", docsIdx),
			"source_index":                     srcIdx,
			"dest_index":                       destIdx,
			"frequency":                        freq,
			"version":                          ver,
			"description":                      desc,
			"create_time":                      fmt.Sprintf("%d", ctMs),
			"pages_processed":                  fmt.Sprintf("%d", pagesProc),
			"trigger_count":                    fmt.Sprintf("%d", trigCnt),
			"search_total":                     fmt.Sprintf("%d", trigCnt),
			"search_time":                      "0",
			"search_failures":                  "0",
			"index_total":                      fmt.Sprintf("%d", docsIdx),
			"index_time":                       "0",
			"index_failures":                   "0",
			"processing_total":                 fmt.Sprintf("%d", trigCnt),
			"processing_time":                  "0",
			"checkpoint_duration_time_exp_avg": "0.00",
			"indexed_documents_exp_avg":        "0.00",
			"processed_documents_exp_avg":      "0.00",
		})
	}
	s.mu.RUnlock()
	writeCatResponse(w, r, headers, rows)
}

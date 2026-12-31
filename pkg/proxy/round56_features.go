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
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

// parsePositiveESDurationMillis parses positive Elasticsearch time units (`ms`, `s`, `m`, `h`, `d`, `w`, `M`, `y`).
func parsePositiveESDurationMillis(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, false
	}
	type unitSpec struct {
		suffix string
		mult   float64
	}
	units := []unitSpec{
		{"nanos", 1e-6},
		{"micros", 1e-3},
		{"ms", 1},
		{"ns", 1e-6},
		{"us", 1e-3},
		{"s", 1000},
		{"m", 60 * 1000},
		{"h", 3600 * 1000},
		{"d", 86400 * 1000},
		{"w", 7 * 86400 * 1000},
		{"M", 30 * 86400 * 1000},
		{"y", 365 * 86400 * 1000},
		{"Y", 365 * 86400 * 1000},
	}
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			numPart := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			if numPart == "" {
				return 0, false
			}
			val, err := strconv.ParseFloat(numPart, 64)
			if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
				return 0, false
			}
			scaled := val * u.mult
			if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled >= maxFloatInt64ExclusiveR66 {
				return 0, false
			}
			ms := int64(math.Round(scaled))
			if ms <= 0 {
				ms = 1
			}
			return ms, true
		}
	}
	return 0, false
}

func stripInternalUnderscoreKeys(m map[string]any) map[string]any {
	cp := deepCloneDocMap(m)
	for k := range cp {
		if strings.HasPrefix(k, "_") && k != "_meta" {
			delete(cp, k)
		}
	}
	return cp
}

// ============================================================================
// F2: Data Stream Lifecycle & Index Downsampling
// ============================================================================

func normalizeAndValidateDataStreamLifecycle(raw map[string]any) (map[string]any, error) {
	out := make(map[string]any)
	if raw != nil {
		out = deepCloneDocMap(raw)
	}
	if rawDR, hasDR := out["data_retention"]; hasDR && rawDR != nil {
		drStr, ok := rawDR.(string)
		if !ok {
			return nil, fmt.Errorf("[data_retention] must be a duration string")
		}
		drStr = strings.TrimSpace(drStr)
		if drStr != "" {
			if _, valid := parsePositiveESDurationMillis(drStr); !valid {
				return nil, fmt.Errorf("failed to parse setting [data_retention] with value [%s] as a time value: unit is missing or unrecognized, or value is non-positive", drStr)
			}
			out["data_retention"] = drStr
		}
	}
	if rawEn, hasEn := out["enabled"]; hasEn && rawEn != nil {
		if _, ok := rawEn.(bool); !ok {
			return nil, fmt.Errorf("[enabled] must be a boolean")
		}
	} else {
		out["enabled"] = true
	}
	if rawDS, hasDS := out["downsampling"]; hasDS && rawDS != nil {
		dsArr, ok := rawDS.([]any)
		if !ok {
			return nil, fmt.Errorf("[downsampling] must be an array of downsampling rounds")
		}
		for _, item := range dsArr {
			roundMap, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("[downsampling] entries must be objects")
			}
			if fi, hasFI := roundMap["fixed_interval"]; hasFI && fi != nil {
				fiStr, ok := fi.(string)
				if !ok {
					return nil, fmt.Errorf("[fixed_interval] must be a duration string")
				}
				if _, valid := parsePositiveESDurationMillis(fiStr); !valid {
					return nil, fmt.Errorf("invalid [fixed_interval] duration [%s]", fiStr)
				}
			}
		}
	}
	return out, nil
}

func (s *Server) extractMatchingTemplateLifecycleLocked(dsName string) map[string]any {
	bestPriority := -1
	bestName := ""
	for tplName, tpl := range s.templates {
		matched := false
		for _, pat := range tpl.EffectivePatterns() {
			if matchWildcardPattern(pat, dsName) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		prio := 0
		if tpl.Priority != nil {
			prio = *tpl.Priority
		}
		if bestName == "" || prio > bestPriority || (prio == bestPriority && tplName < bestName) {
			bestPriority = prio
			bestName = tplName
		}
	}
	if bestName == "" {
		return nil
	}
	bestTpl := s.templates[bestName]
	var merged map[string]any
	for _, compName := range bestTpl.ComposedOf {
		if comp, ok := s.componentTemplates[compName]; ok {
			if tplPart, ok := comp["template"].(map[string]any); ok {
				if lc, ok := tplPart["lifecycle"].(map[string]any); ok && len(lc) > 0 {
					merged = deepCloneDocMap(lc)
				}
			}
		}
	}
	if lc := s.templateLifecycles[bestName]; len(lc) > 0 {
		merged = deepCloneDocMap(lc)
	}
	if len(merged) == 0 {
		return nil
	}
	if _, hasEn := merged["enabled"]; !hasEn {
		merged["enabled"] = true
	}
	return merged
}

func (s *Server) handleDataStreamLifecycle(w http.ResponseWriter, r *http.Request, rawName string) {
	_ = s.syncCatalogFromBackend(r.Context())
	name := strings.TrimSpace(rawName)
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		lcMap, err := normalizeAndValidateDataStreamLifecycle(body)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		if s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, name, []string{"manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/data_stream/lifecycle/put] is unauthorized for data stream [%s]", name))
			return
		}
		s.mu.Lock()
		ds, exists := s.dataStreams[name]
		if !exists || ds == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_stream ["+name+"] missing")
			return
		}
		ds["lifecycle"] = lcMap
		dsCopy := deepCloneDocMap(ds)
		s.mu.Unlock()
		s.persistDataStream(r.Context(), name, dsCopy)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		expandWildcards := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("expand_wildcards")))
		includeDefaults := isTruthyBoolQueryParam(r, "include_defaults")
		if s.hasAuthConfiguredR68() && name != "" && name != "*" && name != "_all" {
			for _, part := range strings.Split(name, ",") {
				part = strings.TrimSpace(part)
				if part == "" || part == "_all" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") {
					continue
				}
				if !s.checkItemRBACR68(r, part, []string{"read", "view_index_metadata", "manage"}) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/data_stream/lifecycle/get] is unauthorized for data stream [%s]", part))
					return
				}
			}
		}
		s.mu.RLock()
		if expandWildcards != "none" && name != "" && name != "*" && name != "_all" {
			for _, part := range strings.Split(name, ",") {
				part = strings.TrimSpace(part)
				if part == "" || part == "_all" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") {
					continue
				}
				if _, exists := s.dataStreams[part]; !exists {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No matching data streams for ["+part+"]")
					return
				}
			}
		}
		var names []string
		for dsName := range s.dataStreams {
			if expandWildcards == "none" {
				for _, part := range strings.Split(name, ",") {
					if strings.TrimSpace(part) == dsName {
						names = append(names, dsName)
						break
					}
				}
				continue
			}
			if name == "" || name == "*" || name == "_all" || matchMultiWildcardWithExclusions(name, dsName) {
				names = append(names, dsName)
			}
		}
		sort.Strings(names)
		s.mu.RUnlock()
		if s.hasAuthConfiguredR68() {
			if name != "" && name != "*" && name != "_all" {
				for _, part := range strings.Split(name, ",") {
					part = strings.TrimSpace(part)
					if part == "" || part == "_all" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") {
						continue
					}
					if !s.checkItemRBACR68(r, part, []string{"read", "view_index_metadata", "manage"}) {
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [indices:admin/data_stream/lifecycle/get] is unauthorized for data stream [%s]", part))
						return
					}
				}
			}
			filteredNames := make([]string, 0, len(names))
			for _, dsName := range names {
				if s.checkItemRBACR68(r, dsName, []string{"read", "view_index_metadata", "manage"}) {
					filteredNames = append(filteredNames, dsName)
				}
			}
			names = filteredNames
		}
		s.mu.RLock()
		list := make([]any, 0, len(names))
		for _, dsName := range names {
			ds := s.dataStreams[dsName]
			lcMap := map[string]any{}
			hasLC := false
			if rawLC, ok := ds["lifecycle"].(map[string]any); ok && len(rawLC) > 0 {
				lcMap = deepCloneDocMap(rawLC)
				hasLC = true
			}
			entry := map[string]any{
				"name": dsName,
			}
			if hasLC || includeDefaults {
				entry["lifecycle"] = lcMap
			}
			if includeDefaults {
				if _, hasEn := lcMap["enabled"]; !hasEn {
					lcMap["enabled"] = hasLC
				}
				if hasLC {
					if _, hasRoll := lcMap["rollover"]; !hasRoll {
						lcMap["rollover"] = map[string]any{"max_age": "30d", "max_primary_shard_size": "50gb"}
					}
				}
				effRet := "infinite"
				if dr, ok := lcMap["data_retention"].(string); ok && dr != "" {
					effRet = dr
				}
				entry["global_retention"] = map[string]any{}
				entry["effective_retention"] = effRet
			}
			list = append(list, entry)
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		resp := map[string]any{"data_streams": list}
		if includeDefaults {
			resp["global_retention"] = map[string]any{}
		}
		writeJSON(w, http.StatusOK, resp)

	case http.MethodDelete:
		if s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, name, []string{"delete_index", "manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/data_stream/lifecycle/delete] is unauthorized for data stream [%s]", name))
			return
		}
		s.mu.Lock()
		ds, exists := s.dataStreams[name]
		if !exists || ds == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_stream ["+name+"] missing")
			return
		}
		delete(ds, "lifecycle")
		dsCopy := deepCloneDocMap(ds)
		s.mu.Unlock()
		s.persistDataStream(r.Context(), name, dsCopy)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleExplainDataLifecycle(w http.ResponseWriter, r *http.Request, rawTarget string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	target := strings.TrimSpace(rawTarget)
	allowNoIndices := true
	if r.URL.Query().Has("allow_no_indices") {
		allowNoIndices = isTruthyBoolQueryParam(r, "allow_no_indices")
	}

	s.mu.RLock()
	if target != "" && target != "*" && target != "_all" {
		for _, part := range strings.Split(target, ",") {
			part = strings.TrimSpace(part)
			if part == "" || part == "_all" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") {
				continue
			}
			if s.hasAuthConfiguredLockedR69() && !s.checkItemRBACLockedR70(r, part, []string{"read", "view_index_metadata", "monitor", "manage"}) {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/get] is unauthorized for index [%s]", part))
				return
			}
			_, inIdx := s.indices[part]
			_, inDS := s.dataStreams[part]
			inAlias := len(s.aliases[part]) > 0
			if !inIdx && !inDS && !inAlias && (!r.URL.Query().Has("allow_no_indices") || !allowNoIndices) {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+part+"]")
				return
			}
		}
	}

	seen := make(map[string]bool)
	var matchedIndices []string
	addIdx := func(idx string) {
		if idx != "" && !seen[idx] {
			seen[idx] = true
			matchedIndices = append(matchedIndices, idx)
		}
	}
	for dsName, ds := range s.dataStreams {
		if target == "" || target == "*" || target == "_all" || matchMultiWildcardWithExclusions(target, dsName) {
			addedBacking := false
			if rawArr, ok := ds["indices"].([]any); ok {
				for _, item := range rawArr {
					if m, ok := item.(map[string]any); ok {
						if bIdx, ok := m["index_name"].(string); ok && bIdx != "" {
							addIdx(bIdx)
							addedBacking = true
						}
					}
				}
			}
			if !addedBacking {
				addIdx(dsName)
			}
		}
	}
	for idxName := range s.indices {
		if target == "" || target == "*" || target == "_all" || matchMultiWildcardWithExclusions(target, idxName) {
			addIdx(idxName)
		}
	}
	for aliasName, aliasTargets := range s.aliases {
		if target != "" && matchMultiWildcardWithExclusions(target, aliasName) {
			for _, t := range aliasTargets {
				addIdx(t)
			}
		}
	}
	sort.Strings(matchedIndices)
	if s.hasAuthConfiguredLockedR69() {
		s.mu.RUnlock()
		authIndices, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, target, matchedIndices, []string{"read", "view_index_metadata", "manage"})
		if rbacSt != 0 {
			writeESError(w, rbacSt, rbacET, rbacER)
			return
		}
		matchedIndices = authIndices
		s.mu.RLock()
	}

	backingToLifecycle := make(map[string]map[string]any)
	for dsName, ds := range s.dataStreams {
		lc, _ := ds["lifecycle"].(map[string]any)
		if len(lc) == 0 {
			continue
		}
		backingToLifecycle[dsName] = deepCloneDocMap(lc)
		if rawArr, ok := ds["indices"].([]any); ok {
			for _, item := range rawArr {
				if m, ok := item.(map[string]any); ok {
					if bIdx, ok := m["index_name"].(string); ok && bIdx != "" {
						backingToLifecycle[bIdx] = deepCloneDocMap(lc)
					}
				}
			}
		}
	}

	indicesOut := make(map[string]any, len(matchedIndices))
	for _, idx := range matchedIndices {
		lcObj := map[string]any{}
		managed := false
		if lc := backingToLifecycle[idx]; len(lc) > 0 {
			lcObj = lc
			managed = true
			if en, ok := lc["enabled"].(bool); ok {
				managed = en
			}
		}
		indicesOut[idx] = map[string]any{
			"index":                     idx,
			"managed_by_lifecycle":      managed,
			"lifecycle":                 lcObj,
			"time_since_index_creation": "0ms",
		}
	}
	if !s.hasExplicitTargetESVersion() && target != "" {
		if _, isDS := s.dataStreams[target]; isDS && indicesOut[target] == nil {
			lcObj := map[string]any{}
			managed := false
			if lc := backingToLifecycle[target]; len(lc) > 0 {
				lcObj = lc
				managed = true
				if en, ok := lc["enabled"].(bool); ok {
					managed = en
				}
			}
			indicesOut[target] = map[string]any{
				"index":                     target,
				"managed_by_lifecycle":      managed,
				"lifecycle":                 lcObj,
				"time_since_index_creation": "0ms",
			}
		}
	}
	s.mu.RUnlock()

	if len(matchedIndices) == 0 && !allowNoIndices {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+target+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"indices": indicesOut})
}

func extractDownsampleFixedInterval(body map[string]any) string {
	if body == nil {
		return ""
	}
	if fi, ok := body["fixed_interval"].(string); ok && strings.TrimSpace(fi) != "" {
		return strings.TrimSpace(fi)
	}
	if settings, ok := body["settings"].(map[string]any); ok {
		for _, k := range []string{"index.downsample.fixed_interval", "downsample.fixed_interval"} {
			if fi, ok := settings[k].(string); ok && strings.TrimSpace(fi) != "" {
				return strings.TrimSpace(fi)
			}
		}
		if idxMap, ok := settings["index"].(map[string]any); ok {
			if fi, ok := idxMap["downsample.fixed_interval"].(string); ok && strings.TrimSpace(fi) != "" {
				return strings.TrimSpace(fi)
			}
			if dsMap, ok := idxMap["downsample"].(map[string]any); ok {
				if fi, ok := dsMap["fixed_interval"].(string); ok && strings.TrimSpace(fi) != "" {
					return strings.TrimSpace(fi)
				}
			}
		}
		if dsMap, ok := settings["downsample"].(map[string]any); ok {
			if fi, ok := dsMap["fixed_interval"].(string); ok && strings.TrimSpace(fi) != "" {
				return strings.TrimSpace(fi)
			}
		}
	}
	return ""
}

func (s *Server) handleDownsampleIndex(w http.ResponseWriter, r *http.Request, rawSrcIndex, rawTargetIndex string) {
	s.serveDownsampleIndexRound63(w, r, rawSrcIndex, rawTargetIndex)
}

// ============================================================================
// F8: Ingest GeoIP Database CRUD & ILM Migrate to Data Tiers
// ============================================================================

func (s *Server) handleIngestGeoIPDatabase(w http.ResponseWriter, r *http.Request, segs []string) {
	id := ""
	if len(segs) >= 4 {
		id = strings.TrimSpace(segs[3])
	}
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		dbFile, _ := body["database_file"].(string)
		if strings.TrimSpace(dbFile) == "" {
			if cfgMap, ok := body["config"].(map[string]any); ok {
				if mmMap, ok := cfgMap["max_mind"].(map[string]any); ok {
					dbFile, _ = mmMap["database_file"].(string)
				}
			}
		}
		nameStr, _ := body["name"].(string)
		if strings.TrimSpace(dbFile) == "" && strings.TrimSpace(nameStr) != "" {
			dbFile = strings.TrimSpace(nameStr) + ".mmdb"
		}
		if strings.TrimSpace(dbFile) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[database_file] is required")
			return
		}
		sum := sha256.Sum256([]byte(id + ":" + dbFile))
		shaHex := hex.EncodeToString(sum[:])
		if customSha, ok := body["sha256"].(string); ok && strings.TrimSpace(customSha) != "" {
			shaHex = strings.TrimSpace(customSha)
		}
		accountID := "0"
		if mmBody, okMM := body["maxmind"].(map[string]any); okMM && mmBody != nil {
			if acct, okA := mmBody["account_id"].(string); okA && strings.TrimSpace(acct) != "" {
				accountID = strings.TrimSpace(acct)
			}
		} else if cfgMap, okC := body["config"].(map[string]any); okC && cfgMap != nil {
			if mmMap, okMM := cfgMap["max_mind"].(map[string]any); okMM && mmMap != nil {
				if acct, okA := mmMap["account_id"].(string); okA && strings.TrimSpace(acct) != "" {
					accountID = strings.TrimSpace(acct)
				}
			}
		}
		displayName := strings.TrimSpace(nameStr)
		if displayName == "" {
			displayName = id
		}
		s.mu.Lock()
		if s.geoipDatabases == nil {
			s.geoipDatabases = make(map[string]map[string]any)
		}
		version := int64(1)
		prev, exists := s.geoipDatabases[id]
		if !exists && len(s.geoipDatabases) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("GeoIP database store limit (%d) reached", maxAdminStoreEntriesR67))
			return
		}
		if exists && prev != nil {
			if pv, okV := toInt64(prev["version"]); okV && pv > 0 {
				version = pv + 1
			}
		}
		entry := map[string]any{
			"id":                   id,
			"name":                 displayName,
			"version":              version,
			"database_file":        strings.TrimSpace(dbFile),
			"sha256":               shaHex,
			"modified_date_millis": time.Now().UTC().UnixMilli(),
			"database": map[string]any{
				"name": displayName,
				"maxmind": map[string]any{
					"account_id": accountID,
				},
			},
		}
		s.geoipDatabases[id] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		if id != "" && id != "*" && id != "_all" {
			for _, part := range strings.Split(id, ",") {
				part = strings.TrimSpace(part)
				if part == "" || part == "_all" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") {
					continue
				}
				if _, exists := s.geoipDatabases[part]; !exists {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "geoip database ["+part+"] does not exist")
					return
				}
			}
		}
		var ids []string
		for k := range s.geoipDatabases {
			if id == "" || id == "*" || id == "_all" || matchMultiWildcardWithExclusions(id, k) {
				ids = append(ids, k)
			}
		}
		sort.Strings(ids)
		list := make([]any, 0, len(ids))
		for _, k := range ids {
			list = append(list, deepCloneDocMap(s.geoipDatabases[k]))
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"databases": list})

	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		s.mu.Lock()
		if _, exists := s.geoipDatabases[id]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "geoip database ["+id+"] does not exist")
			return
		}
		delete(s.geoipDatabases, id)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleILMMigrateToDataTiers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	dryRun := isTruthyBoolQueryParam(r, "dry_run")
	removedTpl := ""
	if r.ContentLength != 0 {
		if b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)); err == nil && len(bytes.TrimSpace(b)) > 0 {
			var body map[string]any
			if json.Unmarshal(b, &body) == nil && body != nil {
				if lt, ok := body["legacy_template_to_delete"].(string); ok {
					removedTpl = strings.TrimSpace(lt)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged":                  true,
		"dry_run":                       dryRun,
		"removed_legacy_template":       removedTpl,
		"migrated_ilm_policies":         []any{},
		"migrated_indices":              []any{},
		"migrated_legacy_templates":     []any{},
		"migrated_composable_templates": []any{},
		"migrated_component_templates":  []any{},
	})
}

// ============================================================================
// F3: ML Data Frame Analytics & Evaluation
// ============================================================================

func extractMLSourceIndex(srcMap map[string]any) string {
	if srcMap == nil {
		return ""
	}
	switch v := srcMap["index"].(type) {
	case string:
		return strings.TrimSpace(v)
	case []any:
		var parts []string
		for _, el := range v {
			if s, ok := el.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}

func extractMLAnalysisType(analysis map[string]any) string {
	for _, t := range []string{"outlier_detection", "regression", "classification"} {
		if _, ok := analysis[t].(map[string]any); ok {
			return t
		}
	}
	return ""
}

func enrichMLDataFrameSource(src map[string]any, analysisType, resultsField string) map[string]any {
	cp := deepCloneDocMap(src)
	if resultsField == "" {
		resultsField = "ml"
	}
	switch analysisType {
	case "outlier_detection":
		cp[resultsField] = map[string]any{"outlier_score": 0.1}
	case "classification":
		cp[resultsField] = map[string]any{"predicted_value": "class_a", "prediction_probability": 0.95}
	default:
		cp[resultsField] = map[string]any{"predicted_value": 1.0}
	}
	return cp
}

func (s *Server) handleMLDataFrame(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 3 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if len(segs) == 3 && segs[2] == "_evaluate" {
		s.handleMLDataFrameEvaluate(w, r)
		return
	}
	if segs[2] != "analytics" {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}

	// Static or ID-scoped _stats / _preview / _explain
	if (len(segs) == 4 && segs[3] == "_stats") || (len(segs) == 5 && segs[4] == "_stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetID := "_all"
		if len(segs) == 5 {
			targetID = strings.TrimSpace(segs[3])
		}
		allowNoMatch := true
		if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
			b, err := parseMLBoolParam(rawANM, true)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoMatch = b
		}
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		var ids []string
		for id := range s.mlDataFrameAnalytics {
			if targetID == "_all" || targetID == "*" || matchMultiWildcardWithExclusions(targetID, id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		isConcrete := targetID != "_all" && targetID != "*" && !strings.ContainsAny(targetID, "*?,")
		if (isConcrete || !allowNoMatch) && targetID != "_all" && targetID != "*" && len(ids) == 0 {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+targetID+"]")
			return
		}
		list := make([]any, 0, len(ids))
		for _, id := range ids {
			job := s.mlDataFrameAnalytics[id]
			state, _ := job["_state"].(string)
			if state == "" {
				state = "stopped"
			}
			docsCount, _ := toInt64(job["_docs_count"])
			list = append(list, map[string]any{
				"id":       id,
				"state":    state,
				"progress": []any{map[string]any{"phase": "reindexing", "progress_percent": 100}},
				"data_counts": map[string]any{
					"training_docs_count": docsCount,
					"test_docs_count":     0,
					"skipped_docs_count":  0,
				},
				"memory_usage": map[string]any{
					"peak_usage_bytes": 0,
					"status":           "ok",
				},
			})
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalStats := len(list)
		paged := sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":                totalStats,
			"data_frame_analytics": paged,
		})
		return
	}

	if (len(segs) == 4 && segs[3] == "_preview") || (len(segs) == 5 && segs[4] == "_preview") {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		var cfg map[string]any
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		}
		if len(segs) == 5 && strings.TrimSpace(segs[3]) != "" {
			if body != nil && (body["config"] != nil || body["source"] != nil || body["analysis"] != nil) {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Please provide either a job [id] or the config object but not both")
				return
			}
			id := strings.TrimSpace(segs[3])
			s.mu.RLock()
			var matched []string
			for k := range s.mlDataFrameAnalytics {
				if matchMultiWildcardWithExclusions(id, k) {
					matched = append(matched, k)
				}
			}
			sort.Strings(matched)
			if len(matched) > 1 {
				s.mu.RUnlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("expected only one config but matched [%s]", strings.Join(matched, ", ")))
				return
			}
			if len(matched) == 1 {
				cfg = deepCloneDocMap(s.mlDataFrameAnalytics[matched[0]])
			}
			s.mu.RUnlock()
			if cfg == nil {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+id+"]")
				return
			}
		} else {
			if body == nil || (body["config"] == nil && body["source"] == nil && body["analysis"] == nil) {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Please provide a job [id] or the config object")
				return
			}
			if rawCfg, hasCfg := body["config"]; hasCfg && rawCfg != nil {
				subCfg, ok := rawCfg.(map[string]any)
				if !ok || subCfg == nil {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "[config] must be an object")
					return
				}
				cfg = subCfg
			} else {
				cfg = body
			}
		}
		srcMap, _ := cfg["source"].(map[string]any)
		destMap, _ := cfg["dest"].(map[string]any)
		analysisMap, _ := cfg["analysis"].(map[string]any)
		srcIdx := extractMLSourceIndex(srcMap)
		analysisType := extractMLAnalysisType(analysisMap)
		resultsField := "ml"
		if destMap != nil {
			if rf, ok := destMap["results_field"].(string); ok && strings.TrimSpace(rf) != "" {
				resultsField = strings.TrimSpace(rf)
			}
		}
		if srcIdx == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "[source.index] is required")
			return
		}
		type ngramSpec struct {
			field         string
			featurePrefix string
			length        int
			ngrams        []int
		}
		var ngramSpecs []ngramSpec
		ngramFieldSet := map[string]bool{}
		if fpRaw, ok := analysisMap[analysisType].(map[string]any); ok {
			if fpu, okU := fpRaw["feature_processors"].([]any); okU {
				for _, item := range fpu {
					pm, okM := item.(map[string]any)
					if !okM {
						continue
					}
					var ng map[string]any
					if m, ok1 := pm["n_gram_encoding"].(map[string]any); ok1 {
						ng = m
					} else if m, ok2 := pm["ngram_encoding"].(map[string]any); ok2 {
						ng = m
					}
					if ng == nil {
						continue
					}
					fn := strings.TrimSpace(strVal(ng["field"]))
					if fn == "" {
						fn = strings.TrimSpace(strVal(ng["field_name"]))
					}
					pref := strings.TrimSpace(strVal(ng["feature_prefix"]))
					if pref == "" {
						pref = fn
					}
					ngLen, _ := toInt(ng["length"])
					var ngs []int
					if arr, okA := ng["n_grams"].([]any); okA {
						for _, x := range arr {
							if xi, okI := toInt(x); okI {
								ngs = append(ngs, xi)
							}
						}
					}
					if len(ngs) == 0 {
						ngs = []int{1}
					}
					if fn != "" {
						ngramFieldSet[fn] = true
						if len(ngramSpecs) >= 32 {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "too many n_gram_encoding processors in preview")
							return
						}
						if len(ngs) > 16 {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "too many n_grams entries in n_gram_encoding processor")
							return
						}
						ngramSpecs = append(ngramSpecs, ngramSpec{field: fn, featurePrefix: pref, length: ngLen, ngrams: ngs})
					}
				}
			}
		}
		// Check excluded mapping types (e.g., date) for feature_values
		unsupportedFeatureFields := map[string]bool{}
		s.mu.RLock()
		for _, si := range splitMLCommaList(srcIdx) {
			if idxS := s.indices[si]; idxS != nil {
				for fname, fb := range idxS.Fields {
					if fb.ESType == "date" {
						unsupportedFeatureFields[fname] = true
					}
				}
			}
		}
		s.mu.RUnlock()

		previewDocs := []any{}
		featureValues := []any{}
		sz := 10
		dfCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
			httpReq: r,
			isES8:   s.isES8Mode(r),
		})
		if resp, st, errType, errRsn := s.executeSearchRequest(dfCtx, srcIdx, &esast.SearchRequest{Size: &sz}); errType != "" {
			writeESError(w, st, errType, errRsn)
			return
		} else if resp != nil {
			for _, hitItem := range extractSearchResponseHitItems(resp) {
				if srcDoc := extractHitSourceMap(hitItem); srcDoc != nil {
					enriched := enrichMLDataFrameSource(srcDoc, analysisType, resultsField)
					previewDocs = append(previewDocs, enriched)
					fv := make(map[string]any, len(srcDoc))
					for k, v := range srcDoc {
						if unsupportedFeatureFields[k] || ngramFieldSet[k] {
							continue
						}
						fv[k] = fmt.Sprintf("%v", v)
					}
					ngramTotalKeys := 0
					for _, spec := range ngramSpecs {
						rawText := strVal(srcDoc[spec.field])
						runes := []rune(rawText)
						for _, n := range spec.ngrams {
							if n <= 0 {
								continue
							}
							limit := spec.length
							if limit <= 0 || limit > len(runes)-n+1 {
								limit = len(runes) - n + 1
							}
							if limit > 0 && ngramTotalKeys+limit > 4096 {
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "n_gram_encoding preview key budget exceeded")
								return
							}
							for pos := 0; pos < limit; pos++ {
								key := fmt.Sprintf("%s.%d%d", spec.featurePrefix, n, pos)
								fv[key] = string(runes[pos : pos+n])
								ngramTotalKeys++
							}
						}
					}
					featureValues = append(featureValues, fv)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"preview":        previewDocs,
			"feature_values": featureValues,
		})
		return
	}

	if (len(segs) == 4 && segs[3] == "_explain") || (len(segs) == 5 && segs[4] == "_explain") {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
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
		var cfg map[string]any
		if len(segs) == 5 && strings.TrimSpace(segs[3]) != "" {
			if body != nil && (body["config"] != nil || body["source"] != nil || body["analysis"] != nil) {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Please provide either a job [id] or the config object but not both")
				return
			}
			id := strings.TrimSpace(segs[3])
			s.mu.RLock()
			var matched []string
			for k := range s.mlDataFrameAnalytics {
				if matchMultiWildcardWithExclusions(id, k) {
					matched = append(matched, k)
				}
			}
			sort.Strings(matched)
			if len(matched) > 1 {
				s.mu.RUnlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("expected only one config but matched [%s]", strings.Join(matched, ", ")))
				return
			}
			if len(matched) == 1 {
				cfg = deepCloneDocMap(s.mlDataFrameAnalytics[matched[0]])
			}
			s.mu.RUnlock()
			if cfg == nil {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+id+"]")
				return
			}
		} else {
			if body == nil || (body["config"] == nil && body["source"] == nil && body["analysis"] == nil) {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Please provide a job [id] or the config object")
				return
			}
			if rawCfg, hasCfg := body["config"]; hasCfg && rawCfg != nil {
				subCfg, ok := rawCfg.(map[string]any)
				if !ok || subCfg == nil {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "[config] must be an object")
					return
				}
				cfg = subCfg
			} else {
				cfg = body
			}
		}

		srcMap, _ := cfg["source"].(map[string]any)
		srcIdx := extractMLSourceIndex(srcMap)
		if srcIdx == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "[source.index] is required")
			return
		}
		analysisMap, _ := cfg["analysis"].(map[string]any)
		analysisType := extractMLAnalysisType(analysisMap)
		depVar := ""
		if subAn, ok := analysisMap[analysisType].(map[string]any); ok && subAn != nil {
			depVar = strings.TrimSpace(strVal(subAn["dependent_variable"]))
		}
		afNorm := normalizeMLDFAAnalyzedFields(cfg["analyzed_fields"])
		incFields := toStringSlice(afNorm["includes"])
		excFields := toStringSlice(afNorm["excludes"])

		supportedExplainTypes := map[string]string{
			"boolean": "categorical", "byte": "numerical", "double": "numerical",
			"float": "numerical", "half_float": "numerical", "integer": "numerical",
			"ip": "categorical", "keyword": "categorical", "long": "numerical",
			"scaled_float": "numerical", "short": "numerical", "text": "categorical",
			"unsigned_long": "numerical",
		}
		rawExplainSrcIndices := splitMLCommaList(srcIdx)
		if s.hasAuthConfiguredR68() {
			for _, si := range rawExplainSrcIndices {
				if si != "" && !strings.ContainsAny(si, "*?") && si != "_all" && !strings.HasPrefix(si, "-") {
					if !s.checkItemRBACR68(r, s.resolveIndexName(si), []string{"read", "view_index_metadata", "manage"}) {
						caller, _ := s.requestPrincipalIdentityR67(r)
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [indices:data/read/search] is unauthorized for user [%s] on indices [%s]", caller, si))
						return
					}
				}
			}
		}
		authExplainIndices, okAuth := s.filterAuthorizedTargetsForRequestR68(w, r, srcIdx, rawExplainSrcIndices, []string{"read", "view_index_metadata", "manage"})
		if !okAuth {
			return
		}
		for _, si := range authExplainIndices {
			s.mu.RLock()
			_, exists := s.indices[si]
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", si))
				return
			}
		}
		flsByIdxExplain := s.effectiveFLSRulesForTargetsR73(r, authExplainIndices, srcIdx)
		idxSel := map[string]any{}
		var fieldSelection []any
		var includedNames []string
		for _, si := range authExplainIndices {
			s.mu.RLock()
			idxS := s.indices[si]
			s.mu.RUnlock()
			flsRule, hasFLS := flsByIdxExplain[si]
			idxSel[si] = map[string]any{"included": true}
			if idxS != nil {
				var fNames []string
				for fname := range idxS.Fields {
					if strings.HasPrefix(fname, "_") {
						continue
					}
					if hasFLS && !flsRuleAllowsFieldR74(fname, flsRule) {
						continue
					}
					fNames = append(fNames, fname)
				}
				sort.Strings(fNames)
				for _, fn := range fNames {
					fb := idxS.Fields[fn]
					est := fb.ESType
					isReq := depVar != "" && fn == depVar
					inc := true
					reason := ""
					featType := supportedExplainTypes[est]
					if featType == "" {
						inc = false
						reason = "unsupported type; supported types are [boolean, byte, double, float, half_float, integer, ip, keyword, long, scaled_float, short, text, unsigned_long]"
					} else if est == "text" {
						if _, hasKW := idxS.Fields[fn+".keyword"]; hasKW {
							inc = false
							reason = fmt.Sprintf("[%s.keyword] is preferred because it is aggregatable", fn)
						}
					} else if analysisType == "outlier_detection" && featType != "numerical" {
						inc = false
						reason = "outlier_detection only supports numerical fields"
					}
					if inc && len(incFields) > 0 {
						matchedInc := false
						for _, p := range incFields {
							if matchWildcardPattern(p, fn) {
								matchedInc = true
								break
							}
						}
						if !matchedInc && !isReq {
							inc = false
							reason = "excluded by [analyzed_fields]"
						}
					}
					if inc {
						for _, p := range excFields {
							if matchWildcardPattern(p, fn) && !isReq {
								inc = false
								reason = "excluded by [analyzed_fields]"
								break
							}
						}
					}
					entry := map[string]any{
						"name":          fn,
						"mapping_types": []any{est},
						"is_included":   inc,
						"is_required":   isReq,
					}
					if inc {
						entry["feature_type"] = featType
						includedNames = append(includedNames, fn)
					} else if reason != "" {
						entry["reason"] = reason
					}
					fieldSelection = append(fieldSelection, entry)
				}
			}
		}
		if fieldSelection == nil {
			fieldSelection = []any{}
		}
		if len(includedNames) > 0 {
			// Check whether at least one document in source indices contains all included fields
			sz := 100
			dfCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
				httpReq: r,
				isES8:   s.isES8Mode(r),
			})
			validDocFound := false
			if resp, _, errType, _ := s.executeSearchRequest(dfCtx, srcIdx, &esast.SearchRequest{Size: &sz}); errType == "" && resp != nil {
				for _, hitItem := range extractSearchResponseHitItems(resp) {
					srcDoc := extractHitSourceMap(hitItem)
					if srcDoc == nil {
						continue
					}
					hasAll := true
					for _, reqF := range includedNames {
						if v, ok := lookupMLNestedField(srcDoc, reqF); !ok || v == nil {
							hasAll = false
							break
						}
					}
					if hasAll {
						validDocFound = true
						break
					}
				}
			}
			if !validDocFound {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Unable to estimate memory usage as no documents in the source indices [%s] contained all the fields selected for analysis", srcIdx))
				return
			}
		}
		memStr := "1mb"
		if len(includedNames) == 0 {
			memStr = "0"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"index_selection_explanation": idxSel,
			"field_selection":             fieldSelection,
			"memory_estimation": map[string]any{
				"expected_memory_without_disk": memStr,
				"expected_memory_with_disk":    memStr,
			},
		})
		return
	}

	if len(segs) == 5 {
		id := strings.TrimSpace(segs[3])
		action := strings.TrimSpace(segs[4])
		switch action {
		case "_update":
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			if rawDest, hasDest := body["dest"]; hasDest && rawDest != nil {
				s.mu.RLock()
				jobSnap, snapOK := s.mlDataFrameAnalytics[id]
				var curSrcIdx, curState string
				if snapOK && jobSnap != nil {
					curSrcIdx = extractMLSourceIndex(func() map[string]any { m, _ := jobSnap["source"].(map[string]any); return m }())
					curState = strVal(jobSnap["_state"])
				}
				s.mu.RUnlock()
				if !snapOK || jobSnap == nil {
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+id+"]")
					return
				}
				if curState == "started" {
					writeESError(w, http.StatusBadRequest, "status_exception", "Cannot update data_frame_analytics job ["+id+"] while running")
					return
				}
				dm, _ := rawDest.(map[string]any)
				newDestIdx := strings.TrimSpace(strVal(dm["index"]))
				if rbacSt, rbacET, rbacER := s.checkSourceAndDestRBACR81(r, curSrcIdx, newDestIdx, "ml/data_frame_analytics"); rbacSt != 0 {
					writeESError(w, rbacSt, rbacET, rbacER)
					return
				}
			}
			s.mu.Lock()
			job, exists := s.mlDataFrameAnalytics[id]
			if !exists || job == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+id+"]")
				return
			}
			if strVal(job["_state"]) == "started" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "status_exception", "Cannot update data_frame_analytics job ["+id+"] while running")
				return
			}
			for _, k := range []string{"description", "model_memory_limit", "max_num_threads", "dest", "allow_lazy_start"} {
				if v, has := body[k]; has {
					job[k] = v
				}
			}
			if _, hasLazy := job["allow_lazy_start"]; !hasLazy {
				job["allow_lazy_start"] = false
			}
			if _, hasThreads := job["max_num_threads"]; !hasThreads {
				job["max_num_threads"] = 1
			}
			clean := stripInternalUnderscoreKeys(job)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, clean)
			return

		case "_start":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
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
			if body != nil {
				if bID := strings.TrimSpace(strVal(body["id"])); bID != "" && bID != id {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Inconsistent id; '%s' specified in the body differs from '%s' specified as a URL argument", bID, id))
					return
				}
			}
			s.mu.RLock()
			job, exists := s.mlDataFrameAnalytics[id]
			var cfg map[string]any
			if exists && job != nil {
				cfg = deepCloneDocMap(job)
			}
			s.mu.RUnlock()
			if !exists || cfg == nil {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+id+"]")
				return
			}
			if strVal(cfg["_state"]) == "started" {
				writeESError(w, http.StatusConflict, "status_exception", "Data frame analytics job ["+id+"] is already started")
				return
			}
			srcMap, _ := cfg["source"].(map[string]any)
			destMap, _ := cfg["dest"].(map[string]any)
			analysisMap, _ := cfg["analysis"].(map[string]any)
			srcIdx := extractMLSourceIndex(srcMap)
			destIdx, _ := destMap["index"].(string)
			destIdx = strings.TrimSpace(destIdx)
			if rbacSt, rbacET, rbacER := s.checkSourceAndDestRBACR81(r, srcIdx, destIdx, "ml/data_frame_analytics"); rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}

			// Verify concrete source indices exist before start
			s.mu.RLock()
			for _, si := range splitMLCommaList(srcIdx) {
				if !strings.ContainsAny(si, "*?") && si != "_all" {
					if _, okIdx := s.indices[si]; !okIdx {
						if al, okA := s.aliases[si]; !okA || len(al) == 0 {
							s.mu.RUnlock()
							writeESError(w, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("Validation Failed: 1: no such index [%s];", si))
							return
						}
					}
				}
			}
			s.mu.RUnlock()

			// Check destination RBAC, closed/block status, and emptiness if it exists
			if destIdx != "" {
				if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, destIdx, []string{destIdx}, []string{"create_index", "index", "write", "manage", "all"}); rbacSt != 0 {
					writeESError(w, rbacSt, rbacET, rbacER)
					return
				}
				if s.isIndexClosed(destIdx) {
					writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", destIdx))
					return
				}
				if blocked, blockReason := s.isIndexWriteBlocked(destIdx); blocked {
					writeESError(w, http.StatusForbidden, "cluster_block_exception", blockReason)
					return
				}
				s.mu.RLock()
				_, destExists := s.indices[destIdx]
				s.mu.RUnlock()
				if destExists {
					dDocs, dSt, dET, dER := queryMLResultsDocsWithReq(s, r, destIdx, nil, 1)
					if dET != "" {
						writeESError(w, dSt, dET, dER)
						return
					}
					if len(dDocs) > 0 {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("dest index [%s] must be empty", destIdx))
						return
					}
				}
			}

			resultsField := "ml"
			if rf, ok := destMap["results_field"].(string); ok && strings.TrimSpace(rf) != "" {
				resultsField = strings.TrimSpace(rf)
			}
			analysisType := extractMLAnalysisType(analysisMap)
			depVar := ""
			if subAn, ok := analysisMap[analysisType].(map[string]any); ok && subAn != nil {
				depVar = strings.TrimSpace(strVal(subAn["dependent_variable"]))
			}

			// Validate field inclusion/mappings on source index
			if srcIdx != "" {
				s.mu.RLock()
				hasDepMapping := depVar == ""
				nonDepIncluded := 0
				totalMappedFields := 0
				srcListR92 := splitMLCommaList(srcIdx)
				flsByIdxStart := s.effectiveFLSRulesLockedR82(r, srcListR92, srcIdx)
				for _, si := range srcListR92 {
					if idxS := s.indices[si]; idxS != nil {
						flsRule := flsByIdxStart[si]
						flsActive := flsRuleIsActiveR78(flsRule)
						for fn, fb := range idxS.Fields {
							if strings.HasPrefix(fn, "_") {
								continue
							}
							if flsActive && !flsRuleAllowsFieldR74(fn, flsRule) {
								continue
							}
							totalMappedFields++
							if depVar != "" && fn == depVar {
								hasDepMapping = true
								continue
							}
							if analysisType == "outlier_detection" {
								switch fb.ESType {
								case "byte", "short", "integer", "long", "float", "double", "half_float", "scaled_float", "unsigned_long":
									nonDepIncluded++
								}
							} else {
								if fb.ESType != "date" {
									nonDepIncluded++
								}
							}
						}
					}
				}
				s.mu.RUnlock()
				if !hasDepMapping {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("no mappings could be found for field [%s]", depVar))
					return
				}
				if nonDepIncluded == 0 && (totalMappedFields > 0 || !strings.ContainsAny(srcIdx, "*?")) {
					if depVar != "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("at least one field must be included in the analysis (excluding fields [%s])", depVar))
					} else {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "at least one field must be included in the analysis")
					}
					return
				}
			}

			copiedCount := 0
			dfCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
				httpReq: r,
				isES8:   s.isES8Mode(r),
			})
			sz := 1000
			var srcDocs []map[string]any
			var srcHitItems []map[string]any
			if srcIdx != "" {
				var qObj esast.Query
				if qMap, ok := srcMap["query"].(map[string]any); ok && len(qMap) > 0 {
					qb, _ := json.Marshal(qMap)
					_ = json.Unmarshal(qb, &qObj)
				}
				searchReq := &esast.SearchRequest{Size: &sz}
				if srcMap["query"] != nil {
					searchReq.Query = &qObj
				}
				resp, st, errType, errRsn := s.executeSearchRequest(dfCtx, srcIdx, searchReq)
				if errType != "" {
					writeESError(w, st, errType, errRsn)
					return
				}
				if resp != nil {
					for _, hitItem := range extractSearchResponseHitItems(resp) {
						if sd := extractHitSourceMap(hitItem); sd != nil {
							srcDocs = append(srcDocs, sd)
							srcHitItems = append(srcHitItems, hitItem)
						}
					}
				}
			}
			if len(srcDocs) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unable to start %s as no documents in the source indices [%s] contained all the fields selected for analysis", id, srcIdx))
				return
			}
			// Check dependent_variable presence for supervised analytics when source has docs
			if (analysisType == "regression" || analysisType == "classification") && len(srcDocs) > 0 {
				if depVar != "" {
					hasDep := false
					distinctVals := map[string]bool{}
					for _, sd := range srcDocs {
						if v, ok := sd[depVar]; ok && v != nil {
							hasDep = true
							distinctVals[fmt.Sprintf("%v", v)] = true
						}
					}
					if !hasDep {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("no mappings could be found for field [%s]", depVar))
						return
					}
					if analysisType == "classification" && len(distinctVals) < 2 {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Field [%s] must have at least [2] distinct values but there were [%d]", depVar, len(distinctVals)))
						return
					}
				}
			}

			_ = body
			if destIdx != "" {
				_ = s.ensureIndexSchema(r.Context(), destIdx)
				s.mu.RLock()
				destSchema := s.indices[destIdx]
				s.mu.RUnlock()
				if destSchema != nil && len(srcHitItems) > 0 {
					var buf bytes.Buffer
					for _, hitItem := range srcHitItems {
						srcDoc := extractHitSourceMap(hitItem)
						docID, _ := hitItem["_id"].(string)
						if srcDoc != nil {
							enriched := enrichMLDataFrameSource(srcDoc, analysisType, resultsField)
							if rawEn, mErr := json.Marshal(enriched); mErr == nil {
								if shredded, sErr := schema.ShredDocument(destSchema, docID, s.allocVersion(0), false, rawEn); sErr == nil {
									buf.Write(shredded)
									buf.WriteByte('\n')
									copiedCount++
								}
							}
						}
					}
					if buf.Len() > 0 {
						_ = s.streamLoad(r.Context(), destSchema.DorisTable, buf.Bytes(), true)
					}
				}
			}
			s.mu.Lock()
			if curJob := s.mlDataFrameAnalytics[id]; curJob != nil {
				curJob["_state"] = "started"
				curJob["_docs_count"] = copiedCount
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "node": "doris-fe-1"})
			return

		case "_stop":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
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
			if body != nil {
				if bID := strings.TrimSpace(strVal(body["id"])); bID != "" && bID != id {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Inconsistent id; '%s' specified in the body differs from '%s' specified as a URL argument", bID, id))
					return
				}
			}
			allowNoMatch := true
			if rawANM, has := mlParamString(r, body, "allow_no_match"); has {
				b, err := parseMLBoolParam(rawANM, true)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				allowNoMatch = b
			}
			s.mu.Lock()
			matched := 0
			for k, job := range s.mlDataFrameAnalytics {
				if id == "_all" || id == "*" || matchMultiWildcardWithExclusions(id, k) {
					job["_state"] = "stopped"
					matched++
				}
			}
			s.mu.Unlock()
			isConcrete := id != "_all" && id != "*" && !strings.ContainsAny(id, "*?,")
			if (isConcrete || !allowNoMatch) && matched == 0 && id != "_all" && id != "*" {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+id+"]")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
			return
		}
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}

	id := ""
	if len(segs) >= 4 {
		id = strings.TrimSpace(segs[3])
	}
	switch r.Method {
	case http.MethodPut:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		entry, st, et, er := validateAndBuildMLDFAConfig(s, w, r, id, body)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		s.mu.Lock()
		if s.mlDataFrameAnalytics == nil {
			s.mlDataFrameAnalytics = make(map[string]map[string]any)
		}
		if _, exists := s.mlDataFrameAnalytics[id]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", "data_frame_analytics job ["+id+"] already exists")
			return
		}
		if len(s.mlDataFrameAnalytics) >= maxAdminStoreEntriesR67 {
			evictFIFOEntriesLockedR67(s.mlDataFrameAnalytics, maxAdminStoreEntriesR67)
		}
		s.mlDataFrameAnalytics[id] = entry
		clean := stripInternalUnderscoreKeys(entry)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, clean)

	case http.MethodGet, http.MethodHead:
		allowNoMatch := true
		if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
			b, err := parseMLBoolParam(rawANM, true)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoMatch = b
		}
		excludeGen := isTruthyBoolQueryParam(r, "exclude_generated")
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		var ids []string
		for k := range s.mlDataFrameAnalytics {
			if id == "" || id == "_all" || id == "*" || matchMultiWildcardWithExclusions(id, k) {
				ids = append(ids, k)
			}
		}
		sort.Strings(ids)
		isConcrete := id != "" && id != "_all" && id != "*" && !strings.ContainsAny(id, "*?,")
		if (isConcrete || !allowNoMatch) && id != "" && id != "_all" && id != "*" && len(ids) == 0 {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+id+"]")
			return
		}
		list := make([]any, 0, len(ids))
		for _, k := range ids {
			if excludeGen {
				list = append(list, stripMLDFAGeneratedFields(s.mlDataFrameAnalytics[k]))
			} else {
				list = append(list, stripInternalUnderscoreKeys(s.mlDataFrameAnalytics[k]))
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalStats := len(list)
		paged := sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":                totalStats,
			"data_frame_analytics": paged,
		})

	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		force := isTruthyBoolQueryParam(r, "force")
		s.mu.Lock()
		job, exists := s.mlDataFrameAnalytics[id]
		if !exists || job == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown data_frame_analytics job ["+id+"]")
			return
		}
		if st, _ := job["_state"].(string); st == "started" && !force {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "status_exception", "Cannot delete data_frame_analytics job ["+id+"] while started; stop first or use force=true")
			return
		}
		delete(s.mlDataFrameAnalytics, id)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleMLDataFrameEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	out, st, et, er := evaluateMLDataFrameWithReq(s, r, body)
	if et != "" {
		writeESError(w, st, et, er)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ============================================================================
// F4: ML Trained Model Deployments, Inference, Aliases, Definition & Vocabulary
// ============================================================================

func (s *Server) resolveTrainedModelLocked(idOrAlias string) (string, map[string]any, bool) {
	if m, ok := s.mlTrainedModels[idOrAlias]; ok && m != nil {
		return idOrAlias, m, true
	}
	if realID, ok := s.mlModelAliases[idOrAlias]; ok && realID != "" {
		if m, ok2 := s.mlTrainedModels[realID]; ok2 && m != nil {
			return realID, m, true
		}
	}
	return "", nil, false
}

func (s *Server) formatTrainedModelConfigLocked(modelID string, m map[string]any) map[string]any {
	cp := stripInternalUnderscoreKeys(m)
	aliases := []string{}
	for alias, target := range s.mlModelAliases {
		if target == modelID {
			aliases = append(aliases, alias)
		}
	}
	sort.Strings(aliases)
	meta, _ := cp["metadata"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
	} else {
		meta = deepCloneDocMap(meta)
	}
	meta["model_aliases"] = aliases
	cp["metadata"] = meta
	if cp["tags"] == nil {
		cp["tags"] = []string{}
	}
	if cp["input"] == nil {
		cp["input"] = map[string]any{"field_names": []string{}}
	}
	return cp
}

func (s *Server) findDeploymentForModelLocked(target string) (string, map[string]any) {
	if dep, ok := s.mlModelDeployments[target]; ok && dep != nil {
		return target, dep
	}
	realID := target
	if mapped, ok := s.mlModelAliases[target]; ok && mapped != "" {
		realID = mapped
	}
	for depID, dep := range s.mlModelDeployments {
		if mid, _ := dep["model_id"].(string); mid == realID {
			return depID, dep
		}
	}
	return "", nil
}

func buildDeploymentAssignment(modelID, depID string, allocs, threads, queueCap int64, priority, cacheSize string, startMS int64) map[string]any {
	if strings.TrimSpace(cacheSize) == "" {
		cacheSize = "1mb"
	}
	return map[string]any{
		"task_parameters": map[string]any{
			"model_id":               modelID,
			"deployment_id":          depID,
			"model_bytes":            int64(1024),
			"cache_size":             cacheSize,
			"threads_per_allocation": threads,
			"number_of_allocations":  allocs,
			"queue_capacity":         queueCap,
			"priority":               priority,
		},
		"routing_table": map[string]any{
			"local-node-1": map[string]any{
				"current_allocations": allocs,
				"target_allocations":  allocs,
				"routing_state":       "started",
				"reason":              "",
			},
		},
		"assignment_state":         "started",
		"start_time":               startMS,
		"max_assigned_allocations": allocs,
	}
}

func (s *Server) handleMLTrainedModelSubRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 4 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	rawTarget := strings.TrimSpace(segs[2])

	// POST /_ml/trained_models/{model_id}/deployment/_start|_stop|_update|_infer
	if len(segs) == 5 && segs[3] == "deployment" {
		subAct := strings.TrimSpace(segs[4])
		switch subAct {
		case "_start":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			s.mu.Lock()
			resolvedModelID, model, exists := s.resolveTrainedModelLocked(rawTarget)
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No known trained model with model_id ["+rawTarget+"]")
				return
			}
			if strings.HasPrefix(resolvedModelID, ".") && model["definition"] == nil && model["compressed_definition"] == nil && model["_definition_parts"] == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusRequestTimeout, "timeout_exception", fmt.Sprintf("Model download task is currently running. Wait for trained model [%s] download task to complete then try again", resolvedModelID))
				return
			}
			if strVal(model["model_type"]) == "pytorch" || model["defer_definition_decompression"] == true {
				if model["definition"] == nil && model["compressed_definition"] == nil && model["_definition_parts"] == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_state_exception", fmt.Sprintf("Could not find trained model definition [%s]", resolvedModelID))
					return
				}
			}
			depID := strings.TrimSpace(r.URL.Query().Get("deployment_id"))
			if depID == "" {
				if bd, ok := body["deployment_id"].(string); ok && strings.TrimSpace(bd) != "" {
					depID = strings.TrimSpace(bd)
				} else {
					depID = resolvedModelID
				}
			}
			if depID != resolvedModelID {
				if _, isOtherModel := s.mlTrainedModels[depID]; isOtherModel {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("Deployment id [%s] is the same as an another model which is not the model being deployed. Deployment id can be the same as the model being deployed but cannot match a different model", depID))
					return
				}
			}
			if s.mlModelDeployments == nil {
				s.mlModelDeployments = make(map[string]map[string]any)
			}
			if _, depExists := s.mlModelDeployments[depID]; depExists {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "resource_already_exists_exception", fmt.Sprintf("Could not start model deployment because an existing deployment with the same id [%s] exists", depID))
				return
			}
			allocs := int64(1)
			if q := strings.TrimSpace(r.URL.Query().Get("number_of_allocations")); q != "" {
				iv, err := strconv.ParseInt(q, 10, 64)
				if err != nil || iv <= 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[number_of_allocations] must be a positive integer")
					return
				}
				allocs = iv
			} else if rawA, has := body["number_of_allocations"]; has {
				iv, okI := toInt64(rawA)
				if !okI || iv <= 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[number_of_allocations] must be a positive integer")
					return
				}
				allocs = iv
			}
			threads := int64(1)
			if q := strings.TrimSpace(r.URL.Query().Get("threads_per_allocation")); q != "" {
				iv, err := strconv.ParseInt(q, 10, 64)
				if err != nil || iv <= 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[threads_per_allocation] must be positive")
					return
				}
				threads = iv
			} else if rawT, has := body["threads_per_allocation"]; has {
				iv, okI := toInt64(rawT)
				if !okI || iv <= 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[threads_per_allocation] must be positive")
					return
				}
				threads = iv
			}
			queueCap := int64(1024)
			if q := strings.TrimSpace(r.URL.Query().Get("queue_capacity")); q != "" {
				if iv, err := strconv.ParseInt(q, 10, 64); err == nil && iv > 0 {
					queueCap = iv
				}
			} else if iv, okI := toInt64(body["queue_capacity"]); okI && iv > 0 {
				queueCap = iv
			}
			priority := strings.TrimSpace(r.URL.Query().Get("priority"))
			if priority == "" {
				if bp, ok := body["priority"].(string); ok && strings.TrimSpace(bp) != "" {
					priority = strings.TrimSpace(bp)
				} else {
					priority = "normal"
				}
			}
			if priority == "low" {
				if allocs != 1 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[number_of_allocations] must be 1 when [priority] is low")
					return
				}
				if threads != 1 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[threads_per_allocation] must be 1 when [priority] is low")
					return
				}
			}
			cacheSizeStr := "1mb"
			cacheRaw := body["cache_size"]
			if qcs := strings.TrimSpace(r.URL.Query().Get("cache_size")); qcs != "" {
				cacheRaw = qcs
			}
			if cacheRaw != nil {
				cb, err := parseMLByteSize(cacheRaw)
				if err != nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				if cb == 0 {
					cacheSizeStr = "0"
				} else {
					cacheSizeStr = formatMLByteSizeCompact(cb)
				}
			}
			nowMS := time.Now().UTC().UnixMilli()
			assignment := buildDeploymentAssignment(resolvedModelID, depID, allocs, threads, queueCap, priority, cacheSizeStr, nowMS)
			if len(s.mlModelDeployments) >= maxAdminStoreEntriesR67 {
				evictFIFOEntriesLockedR67(s.mlModelDeployments, maxAdminStoreEntriesR67)
			}
			s.mlModelDeployments[depID] = map[string]any{
				"deployment_id":             depID,
				"model_id":                  resolvedModelID,
				"number_of_allocations":     allocs,
				"threads_per_allocation":    threads,
				"queue_capacity":            queueCap,
				"priority":                  priority,
				"cache_size":                cacheSizeStr,
				"start_time":                nowMS,
				"inference_count":           int64(0),
				"inference_cache_hit_count": int64(0),
				"assignment":                assignment,
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"assignment": assignment})
			return

		case "_stop":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			allowNoMatch := isTruthyBoolQueryParam(r, "allow_no_match")
			if body, ok := parseJSONBody(w, r); !ok {
				return
			} else if rawANM, has := body["allow_no_match"]; has {
				if b, err := parseMLBoolParam(strVal(rawANM), allowNoMatch); err == nil {
					allowNoMatch = b
				}
			}
			s.mu.Lock()
			resolvedID := rawTarget
			if mapped, ok := s.mlModelAliases[rawTarget]; ok && mapped != "" {
				resolvedID = mapped
			}
			var toRemove []string
			for depID, dep := range s.mlModelDeployments {
				mid, _ := dep["model_id"].(string)
				if rawTarget == "_all" || rawTarget == "*" || depID == rawTarget || mid == resolvedID || matchMultiWildcardWithExclusions(rawTarget, depID) {
					toRemove = append(toRemove, depID)
				}
			}
			for _, depID := range toRemove {
				delete(s.mlModelDeployments, depID)
				ex := getMLExtra(s)
				ex.mu.Lock()
				delete(ex.inferenceCacheHits, depID)
				ex.mu.Unlock()
			}
			s.mu.Unlock()
			if len(toRemove) == 0 && !allowNoMatch {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No known model deployment with id ["+rawTarget+"]")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
			return

		case "_update":
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			s.mu.Lock()
			depID, dep := s.findDeploymentForModelLocked(rawTarget)
			if dep == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No deployment matched ["+rawTarget+"]")
				return
			}
			allocs, _ := toInt64(dep["number_of_allocations"])
			if q := strings.TrimSpace(r.URL.Query().Get("number_of_allocations")); q != "" {
				iv, err := strconv.ParseInt(q, 10, 64)
				if err != nil || iv <= 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[number_of_allocations] must be a positive integer")
					return
				}
				allocs = iv
				dep["number_of_allocations"] = allocs
			} else if rawA, has := body["number_of_allocations"]; has {
				iv, okI := toInt64(rawA)
				if !okI || iv <= 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[number_of_allocations] must be a positive integer")
					return
				}
				allocs = iv
				dep["number_of_allocations"] = allocs
			}
			priority, _ := dep["priority"].(string)
			if q := strings.TrimSpace(r.URL.Query().Get("priority")); q != "" {
				priority = q
				dep["priority"] = priority
			} else if pStr, okP := body["priority"].(string); okP && strings.TrimSpace(pStr) != "" {
				priority = strings.TrimSpace(pStr)
				dep["priority"] = priority
			}
			threads, _ := toInt64(dep["threads_per_allocation"])
			queueCap, _ := toInt64(dep["queue_capacity"])
			startMS, _ := toInt64(dep["start_time"])
			modelID, _ := dep["model_id"].(string)
			cacheSizeStr := strVal(dep["cache_size"])
			assignment := buildDeploymentAssignment(modelID, depID, allocs, threads, queueCap, priority, cacheSizeStr, startMS)
			dep["assignment"] = assignment
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"assignment": assignment})
			return

		case "_infer":
			emitESDeprecationWarningRound61(w, s, r, "[POST /_ml/trained_models/{model_id}/deployment/_infer] is deprecated! Use [POST /_ml/trained_models/{model_id}/_infer] instead.")
			s.handleMLTrainedModelInfer(w, r, rawTarget, true)
			return
		}
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}

	// POST /_ml/trained_models/{model_id}/deployment/[_cache|cache]/_clear
	if len(segs) == 6 && segs[3] == "deployment" && (segs[4] == "_cache" || segs[4] == "cache") && segs[5] == "_clear" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.ContentLength != 0 {
			if _, ok := parseJSONBody(w, r); !ok {
				return
			}
		}
		s.mu.RLock()
		_, _, modelExists := s.resolveTrainedModelLocked(rawTarget)
		depID, dep := s.findDeploymentForModelLocked(rawTarget)
		s.mu.RUnlock()
		if !modelExists && dep == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No trained models matched ["+rawTarget+"]")
			return
		}
		if dep == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No deployment matched ["+rawTarget+"]")
			return
		}
		ex := getMLExtra(s)
		ex.mu.Lock()
		delete(ex.inferenceCacheHits, depID)
		ex.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"cleared": true, "acknowledged": true})
		return
	}

	// POST /_ml/trained_models/{model_id}/_infer
	if len(segs) == 4 && segs[3] == "_infer" {
		s.handleMLTrainedModelInfer(w, r, rawTarget, false)
		return
	}

	// PUT/DELETE /_ml/trained_models/{model_id}/model_aliases/{model_alias}
	if len(segs) == 5 && segs[3] == "model_aliases" {
		alias := strings.TrimSpace(segs[4])
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			// Validate alias name: must start with alphanumeric and cannot end with numbers
			if alias == "" || !isValidMLIdentifier(alias) || (alias[len(alias)-1] >= '0' && alias[len(alias)-1] <= '9') {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_alias [%s] must start with alphanumeric and cannot end with numbers", alias))
				return
			}
			reassign := isTruthyBoolQueryParam(r, "reassign")
			s.mu.Lock()
			if _, existingModelSameName := s.mlTrainedModels[alias]; existingModelSameName {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_alias [%s] matches an existing model_id", alias))
				return
			}
			newModel, exists := s.mlTrainedModels[rawTarget]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No trained models matched ["+rawTarget+"]")
				return
			}
			if s.mlModelAliases == nil {
				s.mlModelAliases = make(map[string]string)
			}
			if curTarget, has := s.mlModelAliases[alias]; has && curTarget != rawTarget {
				if !reassign {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("model_alias [%s] already refers to trained model [%s]; set reassign=true to move it", alias, curTarget))
					return
				}
				oldModel := s.mlTrainedModels[curTarget]
				if oldModel != nil && newModel != nil {
					oldInf, _ := oldModel["inference_config"].(map[string]any)
					newInf, _ := newModel["inference_config"].(map[string]any)
					oldT := getMLInferenceConfigType(oldInf)
					newT := getMLInferenceConfigType(newInf)
					if oldT != "" && newT != "" && oldT != newT {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
							fmt.Sprintf("cannot reassign model_alias [%s] from [%s] to [%s] with different inference types", alias, curTarget, rawTarget))
						return
					}
					if strVal(oldModel["model_type"]) == "pytorch" || strVal(newModel["model_type"]) == "pytorch" {
						_, oldDep := s.findDeploymentForModelLocked(curTarget)
						_, newDep := s.findDeploymentForModelLocked(rawTarget)
						if oldDep != nil && newDep == nil {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("cannot reassign model_alias [%s] to model [%s] from model [%s] as it is not yet deployed", alias, rawTarget, curTarget))
							return
						}
					}
				}
			}
			if _, existed := s.mlModelAliases[alias]; !existed && len(s.mlModelAliases) >= maxAdminStoreEntriesR67 {
				aliasKeys := make([]string, 0, len(s.mlModelAliases))
				for k := range s.mlModelAliases {
					aliasKeys = append(aliasKeys, k)
				}
				sort.Strings(aliasKeys)
				for i := 0; i <= len(s.mlModelAliases)-maxAdminStoreEntriesR67 && i < len(aliasKeys); i++ {
					delete(s.mlModelAliases, aliasKeys[i])
				}
			}
			s.mlModelAliases[alias] = rawTarget
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged": true,
				"model_id":     rawTarget,
				"model_alias":  alias,
			})
			return

		case http.MethodDelete:
			s.mu.Lock()
			curTarget, has := s.mlModelAliases[alias]
			if !has {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception",
					fmt.Sprintf("model_alias [%s] does not exist", alias))
				return
			}
			if curTarget != rawTarget {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "status_exception",
					fmt.Sprintf("model_alias [%s] is associated with trained model [%s], not [%s]", alias, curTarget, rawTarget))
				return
			}
			delete(s.mlModelAliases, alias)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			return

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
	}

	// PUT /_ml/trained_models/{model_id}/definition/{part}
	if len(segs) == 5 && segs[3] == "definition" {
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		part := strings.TrimSpace(segs[4])
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		s.mu.Lock()
		_, model, exists := s.resolveTrainedModelLocked(rawTarget)
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No trained models matched ["+rawTarget+"]")
			return
		}
		parts, _ := model["_definition_parts"].(map[string]any)
		if parts == nil {
			parts = make(map[string]any)
		}
		parts[part] = deepCloneDocMap(body)
		model["_definition_parts"] = parts
		model["fully_defined"] = true
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return
	}

	// PUT/GET /_ml/trained_models/{model_id}/vocabulary
	if len(segs) == 4 && segs[3] == "vocabulary" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.mu.RLock()
			_, model, exists := s.resolveTrainedModelLocked(rawTarget)
			var vocab []any
			if exists && model != nil {
				if v, okV := model["_vocabulary"].([]any); okV {
					vocab = append([]any(nil), v...)
				} else {
					vocab = []any{}
				}
			}
			s.mu.RUnlock()
			if !exists {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No trained models matched ["+rawTarget+"]")
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"vocabulary": vocab})
			return
		}
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		vocab, hasVocab := body["vocabulary"].([]any)
		if !hasVocab {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[vocabulary] array is required")
			return
		}
		s.mu.Lock()
		_, model, exists := s.resolveTrainedModelLocked(rawTarget)
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No trained models matched ["+rawTarget+"]")
			return
		}
		model["_vocabulary"] = vocab
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return
	}

	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

func (s *Server) handleMLTrainedModelInfer(w http.ResponseWriter, r *http.Request, rawTarget string, requireDeployment bool) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	docsArr, okDocs := body["docs"].([]any)
	if !okDocs || len(docsArr) == 0 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[docs] must be a non-empty array")
		return
	}

	s.mu.Lock()
	ensureMLPrepackagedModelsLocked(s)
	resolvedID, model, exists := s.resolveTrainedModelLocked(rawTarget)
	depID, dep := s.findDeploymentForModelLocked(rawTarget)
	if !exists && dep != nil {
		if mid, okM := dep["model_id"].(string); okM && mid != "" {
			resolvedID, model, exists = s.resolveTrainedModelLocked(mid)
		}
	}
	if !exists {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No trained models matched ["+rawTarget+"]")
		return
	}
	if dep == nil {
		depID, dep = s.findDeploymentForModelLocked(resolvedID)
	}
	if requireDeployment && dep == nil {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No deployment matched ["+rawTarget+"]")
		return
	}
	if dep != nil {
		curCnt, _ := toInt64(dep["inference_count"])
		dep["inference_count"] = curCnt + int64(len(docsArr))
		// Cache hit tracking when deployment has non-zero cache_size
		cacheDisabled := false
		maxCacheEntries := 4096
		if csRaw := dep["cache_size"]; csRaw != nil {
			if cb, err := parseMLByteSize(csRaw); err == nil {
				if cb == 0 {
					cacheDisabled = true
				} else {
					est := int(cb / 256)
					if est < 1 {
						est = 1
					} else if est > 10000 {
						est = 10000
					}
					maxCacheEntries = est
				}
			}
		}
		if !cacheDisabled {
			ex := getMLExtra(s)
			ex.mu.Lock()
			if len(ex.inferenceCacheHits) >= maxAdminStoreEntriesR67 && ex.inferenceCacheHits[depID] == nil {
				for k := range ex.inferenceCacheHits {
					delete(ex.inferenceCacheHits, k)
					delete(ex.inferenceCacheOrder, k)
					break
				}
			}
			if ex.inferenceCacheHits[depID] == nil {
				ex.inferenceCacheHits[depID] = map[string]bool{}
			}
			depCache := ex.inferenceCacheHits[depID]
			order := ex.inferenceCacheOrder[depID]
			hitsDelta := int64(0)
			for _, dAny := range docsArr {
				keyB, _ := json.Marshal(dAny)
				sum := sha256.Sum256(keyB)
				key := hex.EncodeToString(sum[:])
				if depCache[key] {
					hitsDelta++
				} else {
					for len(depCache) >= maxCacheEntries && len(order) > 0 {
						oldest := order[0]
						order = order[1:]
						delete(depCache, oldest)
					}
					if len(depCache) >= maxCacheEntries {
						for k := range depCache {
							delete(depCache, k)
							break
						}
					}
					depCache[key] = true
					order = append(order, key)
				}
			}
			ex.inferenceCacheOrder[depID] = order
			ex.mu.Unlock()
			prevHits, _ := toInt64(dep["inference_cache_hit_count"])
			dep["inference_cache_hit_count"] = prevHits + hitsDelta
		}
	}
	infCfg, _ := model["inference_config"].(map[string]any)
	infCfg = deepCloneDocMap(infCfg)
	s.mu.Unlock()

	results := make([]any, 0, len(docsArr))
	for _, dAny := range docsArr {
		var predVal any = "true"
		if infCfg != nil {
			if _, okTE := infCfg["text_embedding"]; okTE {
				predVal = []float64{0.1, 0.2, 0.3}
			} else if _, okReg := infCfg["regression"]; okReg {
				predVal = 1.0
			} else if _, okPT := infCfg["pass_through"]; okPT {
				if dMap, okM := dAny.(map[string]any); okM {
					for _, v := range dMap {
						predVal = v
						break
					}
				}
			}
		}
		results = append(results, map[string]any{
			"predicted_value":        predVal,
			"prediction_probability": 0.95,
			"prediction_score":       0.95,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"inference_results": results})
}

// ============================================================================
// F5: ML Anomaly Detection Sub-Actions
// ============================================================================

func (s *Server) handleMLAnomalySubRoutes(w http.ResponseWriter, r *http.Request, segs []string) bool {
	// Static routes before job-ID lookup
	if len(segs) == 3 && segs[2] == "_validate" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return true
		}
		if _, st, et, er := validateAndNormalizeMLJobConfig(s, w, r, "", body, true); et != "" {
			writeESError(w, st, et, er)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return true
	}
	if len(segs) == 4 && segs[2] == "_validate" && segs[3] == "detector" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return true
		}
		detCopy := deepCloneDocMap(body)
		if st, et, er := validateAndNormalizeMLDetector(detCopy); et != "" {
			writeESError(w, st, et, er)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return true
	}
	if len(segs) == 3 && segs[2] == "_estimate_model_memory" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return true
		}
		est, st, et, er := estimateMLModelMemory(body)
		if et != "" {
			writeESError(w, st, et, er)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"model_memory_estimate": est})
		return true
	}

	if len(segs) < 4 {
		return false
	}
	jobID := strings.TrimSpace(segs[2])
	sub := strings.TrimSpace(segs[3])

	// DELETE /_ml/anomaly_detectors/{job_id}/_forecast[/{forecast_id}]
	if (sub == "_forecast") && r.Method == http.MethodDelete {
		allowNoForecasts := isTruthyBoolQueryParam(r, "allow_no_forecasts")
		fcTarget := "_all"
		if len(segs) >= 5 {
			fcTarget = strings.TrimSpace(segs[4])
		}
		s.mu.Lock()
		job, exists := s.mlJobs[jobID]
		if !exists || job == nil {
			s.mu.Unlock()
			if allowNoForecasts && (fcTarget == "_all" || fcTarget == "*") {
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
				return true
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown job ["+jobID+"]")
			return true
		}
		fcs, _ := job["_forecasts"].(map[string]any)
		if fcs == nil {
			fcs = make(map[string]any)
		}
		if fcTarget == "_all" || fcTarget == "*" {
			job["_forecasts"] = make(map[string]any)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			return true
		}
		matched := 0
		for _, part := range strings.Split(fcTarget, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if _, ok := fcs[part]; ok {
				delete(fcs, part)
				matched++
			} else if !allowNoForecasts {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown forecast ["+part+"]")
				return true
			}
		}
		s.mu.Unlock()
		if matched == 0 && !allowNoForecasts {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown forecast ["+fcTarget+"]")
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return true
	}

	// 4-segment POST/DELETE actions not handled by legacy switch: _data, _reset, _forecast, _delete_expired_data
	if len(segs) == 4 && (sub == "_data" || sub == "_reset" || sub == "_forecast" || sub == "_delete_expired_data") {
		if r.Method != http.MethodPost && (sub != "_delete_expired_data" || r.Method != http.MethodDelete) {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		switch sub {
		case "_data":
			rawBytes, ok := readRequestBody(w, r)
			if !ok {
				return true
			}
			res, st, et, er := mlProcessPostData(s, r, w, jobID, rawBytes)
			if et != "" {
				writeESError(w, st, et, er)
				return true
			}
			writeJSON(w, st, res)
			return true

		case "_reset":
			force := isTruthyBoolQueryParam(r, "force")
			s.mu.Lock()
			job, exists := s.mlJobs[jobID]
			if !exists || job == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown job ["+jobID+"]")
				return true
			}
			if st, _ := job["state"].(string); st == "opened" && !force {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "status_exception", "Can only reset a job when it is closed")
				return true
			}
			delete(job, "_processed_record_count")
			delete(job, "_processed_field_count")
			delete(job, "_input_bytes")
			delete(job, "_bucket_count")
			delete(job, "_buckets")
			delete(job, "_records")
			delete(job, "_influencers")
			delete(job, "_forecasts")
			delete(job, "_snapshots")
			delete(job, "_earliest_record_timestamp")
			delete(job, "_latest_record_timestamp")
			delete(job, "_last_data_time")
			delete(job, "_invalid_date_count")
			delete(job, "_out_of_order_timestamp_count")
			job["state"] = "closed"
			syncMLJobTaskLocked(s, jobID, false)
			s.mu.Unlock()
			ex := getMLExtra(s)
			ex.mu.Lock()
			delete(ex.jobForecasts, jobID)
			delete(ex.jobSkipTime, jobID)
			delete(ex.jobLastDataTime, jobID)
			delete(ex.jobSnapshots, jobID)
			ex.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "reset": true})
			return true

		case "_forecast":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return true
				}
			}
			res, st, et, er := mlForecastJob(s, jobID, r, body)
			if et != "" {
				writeESError(w, st, et, er)
				return true
			}
			writeJSON(w, st, res)
			return true

		case "_delete_expired_data":
			if r.ContentLength != 0 {
				if _, ok := parseJSONBody(w, r); !ok {
					return true
				}
			}
			if jobID != "_all" && jobID != "*" && !strings.Contains(jobID, "*") {
				s.mu.RLock()
				ids, isMiss := findMatchingMLJobsLocked(s, jobID)
				s.mu.RUnlock()
				if isMiss || len(ids) == 0 {
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown job ["+jobID+"]")
					return true
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
			return true
		}
	}

	// Results endpoints: /_ml/anomaly_detectors/{job_id}/results/{buckets|overall_buckets|records|categories|influencers}[/{arg}]
	if len(segs) >= 5 && sub == "results" {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		var body map[string]any
		if r.Method == http.MethodPost && r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return true
			}
		}
		mlHandleJobResultsRoute(s, w, r, segs, body)
		return true
	}

	// Model snapshots: /_ml/anomaly_detectors/{job_id}/model_snapshots[/{snapshot_id}[/_update|_revert|_upgrade[/_stats]]]
	if len(segs) >= 4 && sub == "model_snapshots" {
		mlHandleModelSnapshotsRoute(s, w, r, segs)
		return true
	}

	return false
}

func parseMLAnomalyDataRecords(rawBytes []byte) ([]map[string]any, error) {
	trimmed := bytes.TrimSpace(rawBytes)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, err
		}
		return arr, nil
	}
	var out []map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for {
		var rec map[string]any
		err := dec.Decode(&rec)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if rec != nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

// ============================================================================
// F6: Security Profiles, Dynamic Settings & Cross-Cluster API Keys
// ============================================================================

func (s *Server) handleSecurityRound56(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) < 2 {
		return false
	}
	switch segs[1] {
	case "profile":
		// POST /_security/profile/_activate
		if len(segs) == 3 && segs[2] == "_activate" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return true
			}
			username := "elastic"
			roles := []any{"superuser"}
			email := ""
			fullName := "Built-in Superuser"
			if gMap, okG := body["grant"].(map[string]any); okG {
				if uStr, okU := gMap["username"].(string); okU && strings.TrimSpace(uStr) != "" {
					username = strings.TrimSpace(uStr)
				} else if uSub, okUS := gMap["user"].(map[string]any); okUS {
					if uStr, okU2 := uSub["username"].(string); okU2 && strings.TrimSpace(uStr) != "" {
						username = strings.TrimSpace(uStr)
					}
					if rArr, okR := uSub["roles"].([]any); okR {
						roles = rArr
					}
					if em, okE := uSub["email"].(string); okE {
						email = em
					}
					if fn, okF := uSub["full_name"].(string); okF {
						fullName = fn
					}
				}
			} else if uStr, okU := body["username"].(string); okU && strings.TrimSpace(uStr) != "" {
				username = strings.TrimSpace(uStr)
			}

			s.mu.Lock()
			if s.securityProfiles == nil {
				s.securityProfiles = make(map[string]map[string]any)
			}
			if username != "elastic" {
				if uInfo, okU := s.securityUsers[username]; okU {
					if rArr, okR := uInfo["roles"].([]any); okR {
						roles = rArr
					} else if rStrs, okRS := uInfo["roles"].([]string); okRS {
						roles = make([]any, 0, len(rStrs))
						for _, rs := range rStrs {
							roles = append(roles, rs)
						}
					} else {
						roles = []any{}
					}
					if em, okE := uInfo["email"].(string); okE {
						email = em
					}
					if fn, okF := uInfo["full_name"].(string); okF {
						fullName = fn
					} else {
						fullName = ""
					}
				} else if len(roles) == 1 && roles[0] == "superuser" {
					roles = []any{}
					fullName = ""
				}
			}
			uid := securityProfileUIDForUsernameR68(username)
			existing, exists := s.securityProfiles[uid]
			isNew := !exists
			userMap := map[string]any{
				"username":   username,
				"roles":      roles,
				"realm_name": "default_native",
				"email":      email,
				"full_name":  fullName,
			}
			nowMS := time.Now().UTC().UnixMilli()
			var prof map[string]any
			if isNew || existing == nil {
				if !exists && len(s.securityProfiles) >= maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "security profile store limit reached")
					return true
				}
				prof = map[string]any{
					"uid":               uid,
					"enabled":           true,
					"user":              userMap,
					"labels":            map[string]any{},
					"data":              map[string]any{},
					"last_synchronized": nowMS,
					"_doc": map[string]any{
						"_primary_term": int64(1),
						"_seq_no":       int64(0),
					},
				}
				s.securityProfiles[uid] = prof
			} else {
				existing["user"] = userMap
				existing["last_synchronized"] = nowMS
				if _, hasDoc := existing["_doc"]; !hasDoc {
					existing["_doc"] = map[string]any{
						"_primary_term": int64(1),
						"_seq_no":       int64(0),
					}
				}
				prof = existing
			}
			enabledBool, _ := prof["enabled"].(bool)
			resp := map[string]any{
				"uid":               uid,
				"username":          username,
				"enabled":           enabledBool,
				"was_activated":     isNew,
				"user":              deepCloneDocMap(userMap),
				"labels":            deepCloneIngestValue(prof["labels"]),
				"data":              deepCloneIngestValue(prof["data"]),
				"last_synchronized": nowMS,
				"_doc":              deepCloneDocMap(prof["_doc"].(map[string]any)),
			}
			s.mu.Unlock()
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, resp)
			return true
		}

		if len(segs) == 3 && segs[2] == "_has_privileges" {
			s.handleSecurityHasPrivilegesUserProfilesR66(w, r)
			return true
		}
		if len(segs) == 3 && segs[2] == "_suggest" {
			s.handleSecuritySuggestUserProfilesR66(w, r)
			return true
		}

		// GET /_security/profile/{uid}
		if len(segs) == 3 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			rawUIDs := strings.Split(segs[2], ",")
			dataFilterRaw := strings.TrimSpace(r.URL.Query().Get("data"))
			var dataFilterKeys map[string]bool
			if dataFilterRaw != "" && dataFilterRaw != "*" {
				dataFilterKeys = make(map[string]bool)
				for _, df := range strings.Split(dataFilterRaw, ",") {
					if trimmedDF := strings.TrimSpace(df); trimmedDF != "" {
						dataFilterKeys[trimmedDF] = true
					}
				}
			}
			s.mu.RLock()
			profiles := []any{}
			detailsMap := make(map[string]any)
			for _, rawU := range rawUIDs {
				u := strings.TrimSpace(rawU)
				if u == "" {
					continue
				}
				if p, exists := s.securityProfiles[u]; exists && p != nil {
					np := normalizeSecurityUserProfileR66(u, p)
					if dataFilterKeys != nil {
						filteredData := make(map[string]any)
						if dm, okD := np["data"].(map[string]any); okD {
							for dk, dv := range dm {
								if dataFilterKeys[dk] {
									filteredData[dk] = dv
								}
							}
						}
						np["data"] = filteredData
					}
					profiles = append(profiles, np)
				} else {
					detailsMap[u] = map[string]any{
						"type":   "resource_not_found_exception",
						"reason": fmt.Sprintf("profile [%s] not found", u),
					}
				}
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				if len(profiles) == 0 {
					w.WriteHeader(http.StatusNotFound)
					return true
				}
				w.WriteHeader(http.StatusOK)
				return true
			}
			resp := map[string]any{"profiles": profiles}
			if len(detailsMap) > 0 {
				resp["errors"] = map[string]any{
					"count":   len(detailsMap),
					"details": detailsMap,
				}
			}
			writeJSON(w, http.StatusOK, resp)
			return true
		}

		// Sub-actions on /_security/profile/{uid}/{action}
		if len(segs) == 4 {
			uid := strings.TrimSpace(segs[2])
			action := strings.TrimSpace(segs[3])
			switch action {
			case "_data":
				if r.Method != http.MethodPost && r.Method != http.MethodPut {
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
					return true
				}
				body, ok := parseJSONBody(w, r)
				if !ok {
					return true
				}
				s.mu.Lock()
				prof, exists := s.securityProfiles[uid]
				if !exists || prof == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "profile ["+uid+"] not found")
					return true
				}
				labelsMap, _ := prof["labels"].(map[string]any)
				if labelsMap == nil {
					labelsMap = make(map[string]any)
				}
				if inLabels, okL := body["labels"].(map[string]any); okL {
					for k, v := range inLabels {
						if v == nil {
							delete(labelsMap, k)
						} else {
							labelsMap[k] = v
						}
					}
				}
				prof["labels"] = labelsMap
				dataMap, _ := prof["data"].(map[string]any)
				if dataMap == nil {
					dataMap = make(map[string]any)
				}
				for _, dKey := range []string{"data", "application"} {
					if inData, okD := body[dKey].(map[string]any); okD {
						for k, v := range inData {
							if v == nil {
								delete(dataMap, k)
							} else {
								dataMap[k] = v
							}
						}
					}
				}
				prof["data"] = dataMap
				s.mu.Unlock()
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
				return true

			case "_enable", "_disable":
				if r.Method != http.MethodPut && r.Method != http.MethodPost {
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
					return true
				}
				s.mu.Lock()
				prof, exists := s.securityProfiles[uid]
				if !exists || prof == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "profile ["+uid+"] not found")
					return true
				}
				prof["enabled"] = (action == "_enable")
				s.mu.Unlock()
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
				return true

			case "_has_privileges":
				if r.Method != http.MethodGet && r.Method != http.MethodPost {
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
					return true
				}
				body, ok := parseJSONBody(w, r)
				if !ok {
					return true
				}
				if body == nil {
					body = map[string]any{}
				}
				s.authMu.RLock()
				basicUser := strings.TrimSpace(s.basicAuthUser)
				proxyAPIKey := strings.TrimSpace(s.apiKey)
				s.authMu.RUnlock()

				s.mu.RLock()
				prof, exists := s.securityProfiles[uid]
				if !exists || prof == nil {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "profile ["+uid+"] not found")
					return true
				}
				enabled, _ := prof["enabled"].(bool)
				uMap, _ := prof["user"].(map[string]any)
				username, _ := uMap["username"].(string)
				profRoles := extractRolesListFromAnyR67(uMap["roles"])
				userEnabled := enabled
				if uObj := s.securityUsers[username]; uObj != nil {
					if enU, hasEnU := uObj["enabled"].(bool); hasEnU && !enU {
						userEnabled = false
					}
					profRoles = extractRolesListFromAnyR67(uObj["roles"])
				}
				configured := basicUser != "" || proxyAPIKey != "" ||
					len(s.securityUsers) > 0 || len(s.securityAPIKeys) > 0 || len(s.securityServiceTokens) > 0
				var evalP *securityPrincipalR67
				if userEnabled {
					evalP = &securityPrincipalR67{
						username: username,
						roles:    profRoles,
					}
				}
				allowOpenDefault := userEnabled && !configured && len(s.securityRoles) == 0 && len(s.securityPrivileges) == 0
				hasAll, clusterRes, indexRes, appRes := s.evaluatePrincipalPrivilegesLockedR67(evalP, allowOpenDefault, body)
				s.mu.RUnlock()

				writeJSON(w, http.StatusOK, map[string]any{
					"username":          username,
					"uid":               uid,
					"has_all_requested": hasAll,
					"cluster":           clusterRes,
					"index":             indexRes,
					"application":       appRes,
				})
				return true
			}
		}

	case "_suggest_profiles":
		s.handleSecuritySuggestUserProfilesR66(w, r)
		return true

	case "settings":
		if len(segs) == 2 {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				s.mu.RLock()
				cp := deepCloneDocMap(s.securitySettings)
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusOK)
					return true
				}
				resp := map[string]any{
					"main":    cp,
					"tokens":  map[string]any{},
					"profile": map[string]any{},
				}
				flatSecSettings := isTruthyBoolQueryParam(r, "flat_settings")
				for _, secIdxKey := range []string{"security", "security-tokens", "security-profile"} {
					flatMap := map[string]any{
						"index.number_of_replicas":   "0",
						"index.auto_expand_replicas": "0-1",
					}
					if stored, ok := cp[secIdxKey].(map[string]any); ok {
						for sk, sv := range stored {
							flatMap[sk] = fmt.Sprint(sv)
						}
					}
					if flatSecSettings {
						resp[secIdxKey] = flatMap
					} else {
						nested := make(map[string]any)
						for sk, sv := range flatMap {
							parts := strings.Split(sk, ".")
							cur := nested
							for i := 0; i < len(parts)-1; i++ {
								sub, okS := cur[parts[i]].(map[string]any)
								if !okS {
									sub = make(map[string]any)
									cur[parts[i]] = sub
								}
								cur = sub
							}
							cur[parts[len(parts)-1]] = sv
						}
						resp[secIdxKey] = nested
					}
				}
				for k, v := range cp {
					if _, exists := resp[k]; !exists {
						resp[k] = v
					}
				}
				writeJSON(w, http.StatusOK, resp)
				return true
			case http.MethodPut, http.MethodPost:
				body, ok := parseJSONBody(w, r)
				if !ok {
					return true
				}
				s.mu.Lock()
				if s.securitySettings == nil {
					s.securitySettings = make(map[string]any)
				}
				for k, v := range body {
					if v == nil {
						delete(s.securitySettings, k)
						continue
					}
					if incomingMap, okMap := v.(map[string]any); okMap {
						existingMap, okEx := s.securitySettings[k].(map[string]any)
						if !okEx || existingMap == nil {
							existingMap = make(map[string]any)
						}
						for sk, sv := range incomingMap {
							if nestedSub, okSub := sv.(map[string]any); okSub {
								for nsk, nsv := range nestedSub {
									fullK := sk + "." + nsk
									if nsv == nil {
										delete(existingMap, fullK)
									} else {
										existingMap[fullK] = fmt.Sprint(nsv)
									}
								}
								continue
							}
							if sv == nil {
								delete(existingMap, sk)
							} else {
								existingMap[sk] = fmt.Sprint(sv)
							}
						}
						s.securitySettings[k] = existingMap
					} else {
						s.securitySettings[k] = v
					}
				}
				s.mu.Unlock()
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
				return true
			default:
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
		}

	case "cross_cluster":
		if len(segs) >= 3 && segs[2] == "api_key" {
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return true
			}
			if len(segs) == 3 && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
				body, ok := parseJSONBody(w, r)
				if !ok {
					return true
				}
				name, _ := body["name"].(string)
				name = strings.TrimSpace(name)
				if name == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[name] is required for cross_cluster api_key")
					return true
				}
				access, okAcc := body["access"].(map[string]any)
				if !okAcc || access == nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[access] object is required for cross_cluster api_key")
					return true
				}
				nowMS := time.Now().UTC().UnixMilli()
				var expVal any
				if expStr, okE := body["expiration"].(string); okE && strings.TrimSpace(expStr) != "" {
					durMS, valid := parsePositiveESDurationMillis(expStr)
					if !valid {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid [expiration] duration ["+expStr+"]")
						return true
					}
					expVal = nowMS + durMS
				}
				meta, _ := body["metadata"].(map[string]any)
				if meta == nil {
					meta = map[string]any{}
				}
				secret := randomCryptoTokenB64R67(32)
				secretHash := hashSecuritySecretPBKDF2R67(secret)
				s.mu.Lock()
				if configured && !s.principalHasClusterPrivLockedR67(callerP, "manage_security", "manage") {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:admin/xpack/security/cross_cluster/api_key/create] is unauthorized for user [%s]", callerP.username))
					return true
				}
				if s.securityAPIKeys == nil {
					s.securityAPIKeys = make(map[string]map[string]any)
				}
				if len(s.securityAPIKeys) >= maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "api_key store limit reached")
					return true
				}
				id := "cck_" + randomCryptoTokenB64R67(16)
				for s.securityAPIKeys[id] != nil {
					id = "cck_" + randomCryptoTokenB64R67(16)
				}
				encoded := base64.StdEncoding.EncodeToString([]byte(id + ":" + secret))
				ownerName := "elastic"
				if callerP != nil && callerP.username != "" {
					ownerName = callerP.username
				}
				if callerP != nil && strings.EqualFold(callerP.authType, "api_key") && callerP.apiKeyID != "" {
					if parentKey := s.securityAPIKeys[callerP.apiKeyID]; parentKey != nil {
						if pExp, hasPExp := toInt64(parentKey["expiration"]); hasPExp && pExp > 0 {
							curExp, hasCurExp := toInt64(expVal)
							if !hasCurExp || curExp <= 0 || curExp > pExp {
								expVal = pExp
							}
						}
					}
				}
				normAccess, ccRoleDescs := normalizeCrossClusterAccessAndDescriptorsR68(access)
				s.securityAPIKeys[id] = map[string]any{
					"id":                     id,
					"name":                   name,
					"username":               ownerName,
					"realm":                  "default_native",
					"type":                   "cross_cluster",
					"access":                 normAccess,
					"role_descriptors":       ccRoleDescs,
					"__has_role_descriptors": true,
					"metadata":               deepCloneDocMap(meta),
					"creation":               nowMS,
					"expiration":             expVal,
					"invalidated":            false,
					"__secret_pbkdf2":        secretHash,
				}
				persistedKey := deepCloneDocMap(s.securityAPIKeys[id])
				s.mu.Unlock()
				s.persistSecurityAPIKeyCatalogR71(r.Context(), id, persistedKey)
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{
					"id":         id,
					"name":       name,
					"expiration": expVal,
					"api_key":    secret,
					"encoded":    encoded,
				})
				return true
			}
			if len(segs) == 4 && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
				keyID := strings.TrimSpace(segs[3])
				body, ok := parseJSONBody(w, r)
				if !ok {
					return true
				}
				s.mu.Lock()
				if configured && !s.principalHasClusterPrivLockedR67(callerP, "manage_security", "manage") {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:admin/xpack/security/cross_cluster/api_key/update] is unauthorized for user [%s]", callerP.username))
					return true
				}
				keyObj, exists := s.securityAPIKeys[keyID]
				isCC := keyObj != nil && keyObj["type"] == "cross_cluster"
				isInv, _ := keyObj["invalidated"].(bool)
				if !exists || !isCC || isInv {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "cross_cluster api_key ["+keyID+"] not found")
					return true
				}
				if configured {
					_, callerEffSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
					if !callerEffSuper {
						if ownerStr, _ := keyObj["username"].(string); ownerStr != "" && callerP.username != ownerStr {
							s.mu.Unlock()
							// Return uniform 404 to prevent 403/404 existence oracle for other users' cross-cluster API keys.
							writeESError(w, http.StatusNotFound, "resource_not_found_exception", "cross_cluster api_key ["+keyID+"] not found")
							return true
						}
					}
				}
				updated := false
				if acc, okA := body["access"].(map[string]any); okA && acc != nil {
					normAcc, ccRoleDescs := normalizeCrossClusterAccessAndDescriptorsR68(acc)
					prevAccBytes, _ := json.Marshal(keyObj["access"])
					nextAccBytes, _ := json.Marshal(normAcc)
					if string(prevAccBytes) != string(nextAccBytes) {
						keyObj["access"] = normAcc
						keyObj["role_descriptors"] = ccRoleDescs
						updated = true
					}
				}
				if meta, okM := body["metadata"].(map[string]any); okM {
					nextMeta := deepCloneDocMap(meta)
					prevMetaBytes, _ := json.Marshal(keyObj["metadata"])
					nextMetaBytes, _ := json.Marshal(nextMeta)
					if string(prevMetaBytes) != string(nextMetaBytes) {
						keyObj["metadata"] = nextMeta
						updated = true
					}
				}
				if expStr, okE := body["expiration"].(string); okE && strings.TrimSpace(expStr) != "" {
					durMS, valid := parsePositiveESDurationMillis(expStr)
					if !valid {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid [expiration] duration ["+expStr+"]")
						return true
					}
					newExp := time.Now().UTC().UnixMilli() + durMS
					if callerP := securityPrincipalFromRequestR67(r); callerP != nil && strings.EqualFold(callerP.authType, "api_key") && callerP.apiKeyID != "" {
						if parentKey := s.securityAPIKeys[callerP.apiKeyID]; parentKey != nil {
							if parentExp, okPE := toInt64(parentKey["expiration"]); okPE && parentExp > 0 && newExp > parentExp {
								newExp = parentExp
							}
						}
					}
					keyObj["expiration"] = newExp
					updated = true
				}
				var persistedUpdated map[string]any
				if updated {
					persistedUpdated = deepCloneDocMap(keyObj)
				}
				s.mu.Unlock()
				if persistedUpdated != nil {
					s.persistSecurityAPIKeyCatalogR71(r.Context(), keyID, persistedUpdated)
				}
				if updated {
					s.bumpSecurityEpoch()
				}
				writeJSON(w, http.StatusOK, map[string]any{"updated": updated})
				return true
			}
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
	}
	return false
}

func normalizeSecurityUserProfileR66(uid string, raw map[string]any) map[string]any {
	cp := deepCloneDocMap(raw)
	if cp == nil {
		cp = make(map[string]any)
	}
	if _, hasUID := cp["uid"]; !hasUID || fmt.Sprintf("%v", cp["uid"]) == "" {
		cp["uid"] = uid
	}
	if _, hasData := cp["data"]; !hasData || cp["data"] == nil {
		cp["data"] = map[string]any{}
	}
	if _, hasLabels := cp["labels"]; !hasLabels || cp["labels"] == nil {
		cp["labels"] = map[string]any{}
	}
	userMap, okU := cp["user"].(map[string]any)
	if !okU || userMap == nil {
		userMap = make(map[string]any)
	}
	if rn, _ := userMap["realm_name"].(string); strings.TrimSpace(rn) == "" {
		userMap["realm_name"] = "default_native"
	}
	if _, hasRoles := userMap["roles"]; !hasRoles || userMap["roles"] == nil {
		userMap["roles"] = []string{}
	}
	if un, _ := userMap["username"].(string); strings.TrimSpace(un) == "" {
		userMap["username"] = "elastic"
	}
	cp["user"] = userMap
	if _, hasSync := cp["last_synchronized"]; !hasSync || cp["last_synchronized"] == nil {
		cp["last_synchronized"] = time.Now().UTC().UnixMilli()
	}
	if _, hasDoc := cp["_doc"]; !hasDoc || cp["_doc"] == nil {
		cp["_doc"] = map[string]any{
			"_primary_term": int64(1),
			"_seq_no":       int64(0),
		}
	}
	return cp
}

func (s *Server) handleSecurityHasPrivilegesUserProfilesR66(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	if body == nil {
		body = map[string]any{}
	}
	var uids []string
	seen := make(map[string]bool)
	addUID := func(u string) {
		u = strings.TrimSpace(u)
		if u != "" && !seen[u] {
			seen[u] = true
			uids = append(uids, u)
		}
	}
	switch uv := body["uids"].(type) {
	case []any:
		for _, item := range uv {
			addUID(fmt.Sprintf("%v", item))
		}
	case string:
		for _, part := range strings.Split(uv, ",") {
			addUID(part)
		}
	}
	if len(uids) == 0 {
		if uStr, ok := body["uid"].(string); ok {
			addUID(uStr)
		}
	}
	if len(uids) == 0 && r.URL != nil {
		if qUIDs := strings.TrimSpace(r.URL.Query().Get("uids")); qUIDs != "" {
			for _, part := range strings.Split(qUIDs, ",") {
				addUID(part)
			}
		}
	}

	hasPrivUIDs := make([]string, 0, len(uids))
	errDetails := make(map[string]any)
	privBody, _ := body["privileges"].(map[string]any)
	s.authMu.RLock()
	basicUser := strings.TrimSpace(s.basicAuthUser)
	proxyAPIKey := strings.TrimSpace(s.apiKey)
	s.authMu.RUnlock()

	s.mu.RLock()
	configured := basicUser != "" || proxyAPIKey != "" ||
		len(s.securityUsers) > 0 || len(s.securityAPIKeys) > 0 || len(s.securityServiceTokens) > 0
	for _, u := range uids {
		prof, exists := s.securityProfiles[u]
		if !exists || prof == nil {
			errDetails[u] = map[string]any{
				"type":   "resource_not_found_exception",
				"reason": fmt.Sprintf("profile [%s] not found", u),
			}
			continue
		}
		en, _ := prof["enabled"].(bool)
		if !en {
			continue
		}
		uMap, _ := prof["user"].(map[string]any)
		username, _ := uMap["username"].(string)
		profRoles := extractRolesListFromAnyR67(uMap["roles"])
		userEnabled := true
		if uObj := s.securityUsers[username]; uObj != nil {
			if enU, hasEnU := uObj["enabled"].(bool); hasEnU && !enU {
				userEnabled = false
			}
			profRoles = extractRolesListFromAnyR67(uObj["roles"])
		}
		if !userEnabled {
			continue
		}
		if len(privBody) > 0 {
			allowOpenDefault := !configured && len(s.securityRoles) == 0 && len(s.securityPrivileges) == 0
			evalP := &securityPrincipalR67{
				username: username,
				roles:    profRoles,
			}
			hasAll, _, _, _ := s.evaluatePrincipalPrivilegesLockedR67(evalP, allowOpenDefault, privBody)
			if !hasAll {
				continue
			}
		}
		hasPrivUIDs = append(hasPrivUIDs, u)
	}
	s.mu.RUnlock()

	resp := map[string]any{
		"has_privilege_uids": hasPrivUIDs,
	}
	if len(errDetails) > 0 {
		resp["errors"] = map[string]any{
			"count":   len(errDetails),
			"details": errDetails,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSecuritySuggestUserProfilesR66(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	if body == nil {
		body = map[string]any{}
	}
	needle := ""
	var hintUIDFilter map[string]bool
	var hintLabelFilter map[string][]string
	if nStr, okN := body["name"].(string); okN {
		needle = strings.ToLower(strings.TrimSpace(nStr))
	} else if hStr, okH := body["hint"].(string); okH {
		needle = strings.ToLower(strings.TrimSpace(hStr))
	} else if hMap, okHM := body["hint"].(map[string]any); okHM {
		if tStr, okT := hMap["text"].(string); okT {
			needle = strings.ToLower(strings.TrimSpace(tStr))
		}
		if rawUIDs, okU := hMap["uids"].([]any); okU && len(rawUIDs) > 0 {
			hintUIDFilter = make(map[string]bool, len(rawUIDs))
			for _, u := range rawUIDs {
				if us := strings.TrimSpace(fmt.Sprintf("%v", u)); us != "" {
					hintUIDFilter[us] = true
				}
			}
		}
		if rawLabels, okL := hMap["labels"].(map[string]any); okL && len(rawLabels) > 0 {
			hintLabelFilter = make(map[string][]string, len(rawLabels))
			for lk, lv := range rawLabels {
				switch lvt := lv.(type) {
				case []any:
					for _, x := range lvt {
						hintLabelFilter[lk] = append(hintLabelFilter[lk], fmt.Sprintf("%v", x))
					}
				default:
					hintLabelFilter[lk] = []string{fmt.Sprintf("%v", lv)}
				}
			}
		}
	}
	maxSize := 10
	if sz, okS := toInt64(body["size"]); okS && sz > 0 && sz <= 10000 {
		maxSize = int(sz)
	}
	s.mu.RLock()
	var uids []string
	for u := range s.securityProfiles {
		uids = append(uids, u)
	}
	sort.Strings(uids)
	matches := make([]any, 0)
	for _, u := range uids {
		p := s.securityProfiles[u]
		if p == nil {
			continue
		}
		if en, _ := p["enabled"].(bool); !en {
			continue
		}
		if len(hintUIDFilter) > 0 && !hintUIDFilter[u] {
			continue
		}
		if len(hintLabelFilter) > 0 {
			pLabels, _ := p["labels"].(map[string]any)
			labelMatch := true
			for lk, allowedVals := range hintLabelFilter {
				pv, hasL := pLabels[lk]
				if !hasL {
					labelMatch = false
					break
				}
				foundVal := false
				pvStr := fmt.Sprintf("%v", pv)
				for _, av := range allowedVals {
					if pvStr == av {
						foundVal = true
						break
					}
				}
				if !foundVal {
					labelMatch = false
					break
				}
			}
			if !labelMatch {
				continue
			}
		}
		if needle != "" {
			uMap, _ := p["user"].(map[string]any)
			un := strings.ToLower(fmt.Sprintf("%v", uMap["username"]))
			fn := strings.ToLower(fmt.Sprintf("%v", uMap["full_name"]))
			em := strings.ToLower(fmt.Sprintf("%v", uMap["email"]))
			if !strings.Contains(un, needle) && !strings.Contains(fn, needle) && !strings.Contains(em, needle) {
				continue
			}
		}
		matches = append(matches, normalizeSecurityUserProfileR66(u, p))
		if len(matches) >= maxSize {
			break
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"total":    map[string]any{"value": len(matches), "relation": "eq"},
		"took":     1,
		"count":    len(matches),
		"profiles": matches,
	})
}

// ============================================================================
// F7: ES|QL Execution Engine (Stage Splitter, Expression & Condition Evaluator)
// ============================================================================

func splitESQLStages(query string) []string {
	var stages []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if inSingle {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(query) {
				i++
				cur.WriteByte(query[i])
			} else if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(query) {
				i++
				cur.WriteByte(query[i])
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			cur.WriteByte(ch)
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		if ch == '/' && i+1 < len(query) && query[i+1] == '*' {
			end := strings.Index(query[i+2:], "*/")
			if end < 0 {
				break
			}
			cur.WriteByte(' ')
			i += 2 + end + 1
			continue
		}
		if ch == '/' && i+1 < len(query) && query[i+1] == '/' {
			nl := strings.IndexByte(query[i+2:], '\n')
			if nl < 0 {
				break
			}
			cur.WriteByte(' ')
			i += 2 + nl
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			cur.WriteByte(ch)
		case '"':
			inDouble = true
			cur.WriteByte(ch)
		case '`':
			inBacktick = true
			cur.WriteByte(ch)
		case '|':
			if i+1 < len(query) && query[i+1] == '|' {
				cur.WriteString("||")
				i++
				continue
			}
			stages = append(stages, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	stages = append(stages, cur.String())
	return stages
}

func splitESQLTopLevel(s string, sep byte) []string {
	var out []string
	var cur strings.Builder
	depth := 0
	inS, inD, inB := false, false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inS {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if ch == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if ch == '"' {
				inD = false
			}
			continue
		}
		if inB {
			cur.WriteByte(ch)
			if ch == '`' {
				inB = false
			}
			continue
		}
		switch ch {
		case '\'':
			inS = true
			cur.WriteByte(ch)
		case '"':
			inD = true
			cur.WriteByte(ch)
		case '`':
			inB = true
			cur.WriteByte(ch)
		case '(', '[':
			depth++
			cur.WriteByte(ch)
		case ')', ']':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(ch)
		default:
			if ch == sep && depth == 0 {
				out = append(out, cur.String())
				cur.Reset()
			} else {
				cur.WriteByte(ch)
			}
		}
	}
	out = append(out, cur.String())
	return out
}

func splitESQLAssignment(s string) (string, string, bool) {
	depth := 0
	inS, inD, inB := false, false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inS {
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if ch == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if ch == '"' {
				inD = false
			}
			continue
		}
		if inB {
			if ch == '`' {
				inB = false
			}
			continue
		}
		switch ch {
		case '\'':
			inS = true
		case '"':
			inD = true
		case '`':
			inB = true
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case '=':
			if depth == 0 {
				prev := byte(0)
				if i > 0 {
					prev = s[i-1]
				}
				next := byte(0)
				if i+1 < len(s) {
					next = s[i+1]
				}
				if prev != '=' && prev != '!' && prev != '<' && prev != '>' && next != '=' {
					lhs := unquoteESQLIdent(strings.TrimSpace(s[:i]))
					rhs := strings.TrimSpace(s[i+1:])
					return lhs, rhs, true
				}
			}
		}
	}
	return "", strings.TrimSpace(s), false
}

func unquoteESQLIdent(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '`' && s[len(s)-1] == '`' {
		return s[1 : len(s)-1]
	}
	return s
}

func bindESQLParamsInStage(stage string, params []any, cursor *int) string {
	if len(params) == 0 {
		return stage
	}
	var out strings.Builder
	inS, inD, inB := false, false, false
	for i := 0; i < len(stage); i++ {
		ch := stage[i]
		if inS {
			out.WriteByte(ch)
			if ch == '\\' && i+1 < len(stage) {
				i++
				out.WriteByte(stage[i])
			} else if ch == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			out.WriteByte(ch)
			if ch == '\\' && i+1 < len(stage) {
				i++
				out.WriteByte(stage[i])
			} else if ch == '"' {
				inD = false
			}
			continue
		}
		if inB {
			out.WriteByte(ch)
			if ch == '`' {
				inB = false
			}
			continue
		}
		switch ch {
		case '\'':
			inS = true
			out.WriteByte(ch)
		case '"':
			inD = true
			out.WriteByte(ch)
		case '`':
			inB = true
			out.WriteByte(ch)
		case '?':
			if *cursor < len(params) {
				val := params[*cursor]
				*cursor++
				out.WriteString(formatESQLBoundLiteral(val))
			} else {
				out.WriteByte('?')
			}
		default:
			out.WriteByte(ch)
		}
	}
	return out.String()
}

func formatESQLBoundLiteral(val any) string {
	if val == nil {
		return "null"
	}
	// Named parameters may be wrapped in single-entry objects like {"n1": "1"}.
	if m, ok := val.(map[string]any); ok && len(m) == 1 {
		for _, mv := range m {
			val = mv
		}
		if val == nil {
			return "null"
		}
	}
	switch v := val.(type) {
	case string:
		b, _ := json.Marshal(v)
		return string(b)
	case bool:
		if v {
			return "true"
		}
		return "false"
	case json.Number:
		return v.String()
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) && math.Abs(v) < 1e18 {
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		return strconv.FormatFloat(v, 'g', -1, 64)
	case float32:
		f64 := float64(v)
		if !math.IsNaN(f64) && !math.IsInf(f64, 0) && math.Abs(f64) < 1e18 {
			return strconv.FormatFloat(f64, 'f', -1, 32)
		}
		return strconv.FormatFloat(f64, 'g', -1, 32)
	case int:
		return strconv.Itoa(v)
	case int8:
		return strconv.FormatInt(int64(v), 10)
	case int16:
		return strconv.FormatInt(int64(v), 10)
	case int32:
		return strconv.FormatInt(int64(v), 10)
	case int64:
		return strconv.FormatInt(v, 10)
	case uint:
		return strconv.FormatUint(uint64(v), 10)
	case uint8:
		return strconv.FormatUint(uint64(v), 10)
	case uint16:
		return strconv.FormatUint(uint64(v), 10)
	case uint32:
		return strconv.FormatUint(uint64(v), 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	default:
		return sanitizeESQLBoundScalarFallbackR73(v)
	}
}

type esqlTokKind int

const (
	esqlTokEOF esqlTokKind = iota
	esqlTokIdent
	esqlTokLit
	esqlTokOp
	esqlTokLParen
	esqlTokRParen
	esqlTokLBracket
	esqlTokRBracket
	esqlTokComma
)

type esqlTok struct {
	kind esqlTokKind
	str  string
	val  any
}

func tokenizeESQLExpr(expr string) []esqlTok {
	var toks []esqlTok
	i := 0
	for i < len(expr) {
		r, w := utf8.DecodeRuneInString(expr[i:])
		if unicode.IsSpace(r) {
			i += w
			continue
		}
		ch := expr[i]
		if ch == '"' || ch == '\'' {
			quote := ch
			i++
			var sb strings.Builder
			for i < len(expr) {
				c := expr[i]
				if c == '\\' && i+1 < len(expr) {
					i++
					switch expr[i] {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					default:
						sb.WriteByte(expr[i])
					}
					i++
					continue
				}
				if c == quote {
					i++
					break
				}
				sb.WriteByte(c)
				i++
			}
			toks = append(toks, esqlTok{kind: esqlTokLit, val: sb.String()})
			continue
		}
		if ch == '`' {
			i++
			start := i
			for i < len(expr) && expr[i] != '`' {
				i++
			}
			id := expr[start:i]
			if i < len(expr) {
				i++
			}
			toks = append(toks, esqlTok{kind: esqlTokIdent, str: id})
			continue
		}
		if ch == '(' {
			toks = append(toks, esqlTok{kind: esqlTokLParen, str: "("})
			i++
			continue
		}
		if ch == ')' {
			toks = append(toks, esqlTok{kind: esqlTokRParen, str: ")"})
			i++
			continue
		}
		if ch == '[' {
			toks = append(toks, esqlTok{kind: esqlTokLBracket, str: "["})
			i++
			continue
		}
		if ch == ']' {
			toks = append(toks, esqlTok{kind: esqlTokRBracket, str: "]"})
			i++
			continue
		}
		if ch == ',' {
			toks = append(toks, esqlTok{kind: esqlTokComma, str: ","})
			i++
			continue
		}
		if i+2 < len(expr) {
			three := expr[i : i+3]
			if three == "===" || three == "!==" {
				toks = append(toks, esqlTok{kind: esqlTokOp, str: three})
				i += 3
				continue
			}
		}
		if i+1 < len(expr) {
			two := expr[i : i+2]
			if two == "==" || two == "!=" || two == "<=" || two == ">=" || two == "&&" || two == "||" || two == "=~" || two == "!~" {
				toks = append(toks, esqlTok{kind: esqlTokOp, str: two})
				i += 2
				continue
			}
		}
		if strings.ContainsRune("+-*/%<>=", rune(ch)) {
			toks = append(toks, esqlTok{kind: esqlTokOp, str: string(ch)})
			i++
			continue
		}
		if ch >= '0' && ch <= '9' {
			start := i
			hasDotOrExp := false
			for i < len(expr) {
				c := expr[i]
				if c >= '0' && c <= '9' {
					i++
				} else if c == '.' && !hasDotOrExp {
					hasDotOrExp = true
					i++
				} else if (c == 'e' || c == 'E') && i > start {
					hasDotOrExp = true
					i++
					if i < len(expr) && (expr[i] == '+' || expr[i] == '-') {
						i++
					}
				} else {
					break
				}
			}
			numStr := expr[start:i]
			if hasDotOrExp {
				fv, _ := strconv.ParseFloat(numStr, 64)
				toks = append(toks, esqlTok{kind: esqlTokLit, val: fv})
			} else {
				iv, _ := strconv.ParseInt(numStr, 10, 64)
				toks = append(toks, esqlTok{kind: esqlTokLit, val: iv})
			}
			continue
		}
		start := i
		for i < len(expr) {
			c := expr[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '@' || c == '-' {
				if c == '-' && i > start {
					// Keep hyphen only if part of field name? In ES|QL bare `-` is subtraction!
					break
				}
				i++
			} else {
				break
			}
		}
		if i == start {
			i++
			continue
		}
		word := expr[start:i]
		switch strings.ToUpper(word) {
		case "TRUE":
			toks = append(toks, esqlTok{kind: esqlTokLit, val: true})
		case "FALSE":
			toks = append(toks, esqlTok{kind: esqlTokLit, val: false})
		case "NULL":
			toks = append(toks, esqlTok{kind: esqlTokLit, val: nil})
		default:
			toks = append(toks, esqlTok{kind: esqlTokIdent, str: word})
		}
	}
	return toks
}

type esqlParser struct {
	toks    []esqlTok
	pos     int
	depth   int
	aborted bool
	row     map[string]any
}

func (p *esqlParser) enterDepth() bool {
	if p.aborted {
		return false
	}
	p.depth++
	if p.depth > maxExprDepthR74 {
		p.aborted = true
		return false
	}
	return true
}

func (p *esqlParser) leaveDepth() {
	if p.depth > 0 {
		p.depth--
	}
}

func (p *esqlParser) peek() esqlTok {
	if p.pos >= len(p.toks) {
		return esqlTok{kind: esqlTokEOF}
	}
	return p.toks[p.pos]
}

func (p *esqlParser) next() esqlTok {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func esqlMatchIdentCI(toks []esqlTok, pos *int, word string) bool {
	if *pos >= len(toks) {
		return false
	}
	t := toks[*pos]
	if t.kind == esqlTokIdent && strings.EqualFold(t.str, word) {
		*pos++
		return true
	}
	return false
}

func (p *esqlParser) matchIdentCI(word string) bool {
	return esqlMatchIdentCI(p.toks, &p.pos, word)
}

func getESQLFieldVal(row map[string]any, name string) any {
	if row == nil {
		return nil
	}
	if v, ok := row[name]; ok {
		return normalizeESQLNumber(v)
	}
	if v, ok := getIngestPath(row, name); ok {
		return normalizeESQLNumber(v)
	}
	return nil
}

func normalizeESQLNumber(v any) any {
	if jn, ok := v.(json.Number); ok {
		if iv, err := jn.Int64(); err == nil {
			return iv
		}
		if uv, err := strconv.ParseUint(jn.String(), 10, 64); err == nil {
			return uv
		}
		if fv, err := jn.Float64(); err == nil {
			return fv
		}
		return jn.String()
	}
	return v
}

func evalESQLExpr(expr string, row map[string]any) any {
	p := &esqlParser{toks: tokenizeESQLExpr(expr), row: row}
	return p.parseOr()
}

func evalESQLCond(expr string, row map[string]any) bool {
	res := evalESQLExpr(expr, row)
	if b, ok := res.(bool); ok {
		return b
	}
	return false
}

func (p *esqlParser) parseOr() any {
	if !p.enterDepth() {
		p.leaveDepth()
		return nil
	}
	defer p.leaveDepth()
	left := p.parseAnd()
	if p.aborted {
		return nil
	}
	for {
		if p.matchIdentCI("OR") || (p.peek().kind == esqlTokOp && p.peek().str == "||") {
			if p.peek().kind == esqlTokOp && p.peek().str == "||" {
				p.next()
			}
			right := p.parseAnd()
			lb, lok := left.(bool)
			rb, rok := right.(bool)
			if (lok && lb) || (rok && rb) {
				left = true
			} else if lok && rok && !lb && !rb {
				left = false
			} else {
				left = nil
			}
		} else {
			break
		}
	}
	return left
}

func (p *esqlParser) parseAnd() any {
	left := p.parseNot()
	for {
		if p.matchIdentCI("AND") || (p.peek().kind == esqlTokOp && p.peek().str == "&&") {
			if p.peek().kind == esqlTokOp && p.peek().str == "&&" {
				p.next()
			}
			right := p.parseNot()
			lb, lok := left.(bool)
			rb, rok := right.(bool)
			if (lok && !lb) || (rok && !rb) {
				left = false
			} else if lok && rok && lb && rb {
				left = true
			} else {
				left = nil
			}
		} else {
			break
		}
	}
	return left
}

func (p *esqlParser) parseNot() any {
	if p.aborted {
		return nil
	}
	if p.matchIdentCI("NOT") {
		if !p.enterDepth() {
			p.leaveDepth()
			return nil
		}
		defer p.leaveDepth()
		v := p.parseNot()
		if p.aborted {
			return nil
		}
		if v == nil {
			return nil
		}
		bv, okB := v.(bool)
		if !okB {
			return nil
		}
		return !bv
	}
	return p.parseComparison()
}

func (p *esqlParser) parseComparison() any {
	left := p.parseAddSub()
	if p.matchIdentCI("IS") {
		isNot := p.matchIdentCI("NOT")
		if p.peek().kind == esqlTokLit && p.peek().val == nil {
			p.next()
		} else {
			_ = p.matchIdentCI("NULL")
		}
		isNullVal := left == nil
		if !isNullVal {
			if arr, ok := esqlToSliceAnyR85(left); ok && len(arr) == 0 {
				isNullVal = true
			}
		}
		if isNot {
			return !isNullVal
		}
		return isNullVal
	}
	negIn := false
	savedPos := p.pos
	if p.matchIdentCI("NOT") {
		if p.matchIdentCI("IN") {
			negIn = true
		} else if p.matchIdentCI("LIKE") {
			pat := p.parseAddSub()
			if left == nil || pat == nil {
				return nil
			}
			patStr := fmt.Sprintf("%v", pat)
			if lArr, okL := esqlToSliceAnyR85(left); okL {
				return evalESQLMultiPatternMatchR85(lArr, true, func(el any) bool {
					return matchESQLLike(fmt.Sprintf("%v", el), patStr)
				})
			}
			return !matchESQLLike(fmt.Sprintf("%v", left), patStr)
		} else if p.matchIdentCI("RLIKE") {
			pat := p.parseAddSub()
			if left == nil || pat == nil {
				return nil
			}
			re, err := painless.CompileBoundedRawRegex(`\A(?:` + fmt.Sprintf("%v", pat) + `)\z`)
			if err != nil {
				return false
			}
			if lArr, okL := esqlToSliceAnyR85(left); okL {
				return evalESQLMultiPatternMatchR85(lArr, true, func(el any) bool {
					return re.MatchString(fmt.Sprintf("%v", el))
				})
			}
			return !re.MatchString(fmt.Sprintf("%v", left))
		} else {
			p.pos = savedPos
		}
	}
	if negIn || p.matchIdentCI("IN") {
		var items []any
		if p.peek().kind == esqlTokLParen {
			p.next()
			for p.peek().kind != esqlTokEOF && p.peek().kind != esqlTokRParen {
				items = append(items, p.parseOr())
				if p.peek().kind == esqlTokComma {
					p.next()
				} else {
					break
				}
			}
			if p.peek().kind == esqlTokRParen {
				p.next()
			}
		}
		if left == nil {
			return nil
		}
		var leftVals []any
		if mv, okMV := esqlToSliceAnyR85(left); okMV {
			leftVals = mv
		} else {
			leftVals = []any{left}
		}
		found := false
		sawNull := false
		for _, it := range items {
			if it == nil {
				sawNull = true
				continue
			}
			for _, lv := range leftVals {
				if lv == nil {
					sawNull = true
					continue
				}
				if compareESQLValues(lv, it) == 0 {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if found {
			return !negIn
		}
		if sawNull || len(leftVals) == 0 {
			return nil
		}
		return negIn
	}
	if p.matchIdentCI("LIKE") {
		pat := p.parseAddSub()
		if left == nil || pat == nil {
			return nil
		}
		patStr := fmt.Sprintf("%v", pat)
		if lArr, okL := esqlToSliceAnyR85(left); okL {
			return evalESQLMultiPatternMatchR85(lArr, false, func(el any) bool {
				return matchESQLLike(fmt.Sprintf("%v", el), patStr)
			})
		}
		return matchESQLLike(fmt.Sprintf("%v", left), patStr)
	}
	if p.matchIdentCI("RLIKE") {
		pat := p.parseAddSub()
		if left == nil || pat == nil {
			return nil
		}
		re, err := painless.CompileBoundedRawRegex(`\A(?:` + fmt.Sprintf("%v", pat) + `)\z`)
		if err != nil {
			return false
		}
		if lArr, okL := esqlToSliceAnyR85(left); okL {
			return evalESQLMultiPatternMatchR85(lArr, false, func(el any) bool {
				return re.MatchString(fmt.Sprintf("%v", el))
			})
		}
		return re.MatchString(fmt.Sprintf("%v", left))
	}
	t := p.peek()
	if t.kind == esqlTokOp && (t.str == "==" || t.str == "=" || t.str == "!=" || t.str == "<" || t.str == "<=" || t.str == ">" || t.str == ">=" || t.str == "=~" || t.str == "!~" || t.str == "===" || t.str == "!==") {
		p.next()
		right := p.parseAddSub()
		if left == nil || right == nil {
			return nil
		}
		evalScalarCmp := func(lv, rv any) bool {
			if t.str == "=~" || t.str == "===" {
				return strings.EqualFold(fmt.Sprintf("%v", lv), fmt.Sprintf("%v", rv))
			}
			if t.str == "!~" || t.str == "!==" {
				return !strings.EqualFold(fmt.Sprintf("%v", lv), fmt.Sprintf("%v", rv))
			}
			cmp := compareESQLValues(lv, rv)
			switch t.str {
			case "==", "=":
				return cmp == 0
			case "!=":
				return cmp != 0
			case "<":
				return cmp < 0
			case "<=":
				return cmp <= 0
			case ">":
				return cmp > 0
			case ">=":
				return cmp >= 0
			}
			return false
		}
		if lArr, okL := esqlToSliceAnyR85(left); okL {
			if len(lArr) == 0 {
				return nil
			}
			if rArr, okR := esqlToSliceAnyR85(right); okR {
				if len(rArr) == 0 {
					return nil
				}
				sawNonNil := false
				for _, le := range lArr {
					if le == nil {
						continue
					}
					for _, re := range rArr {
						if re == nil {
							continue
						}
						sawNonNil = true
						if evalScalarCmp(le, re) {
							return true
						}
					}
				}
				if !sawNonNil {
					return nil
				}
				return false
			}
			sawNonNil := false
			for _, el := range lArr {
				if el == nil {
					continue
				}
				sawNonNil = true
				if evalScalarCmp(el, right) {
					return true
				}
			}
			if !sawNonNil {
				return nil
			}
			return false
		}
		if rArr, okR := esqlToSliceAnyR85(right); okR {
			if len(rArr) == 0 {
				return nil
			}
			sawNonNil := false
			for _, el := range rArr {
				if el == nil {
					continue
				}
				sawNonNil = true
				if evalScalarCmp(left, el) {
					return true
				}
			}
			if !sawNonNil {
				return nil
			}
			return false
		}
		return evalScalarCmp(left, right)
	}
	return left
}

func esqlToSliceAnyR85(val any) ([]any, bool) {
	switch tv := val.(type) {
	case []any:
		return tv, true
	case []string:
		out := make([]any, len(tv))
		for i, s := range tv {
			out[i] = s
		}
		return out, true
	default:
		return nil, false
	}
}

func evalESQLMultiPatternMatchR85(vals []any, negate bool, matchFn func(el any) bool) any {
	if len(vals) == 0 {
		return nil
	}
	sawNonNil := false
	for _, el := range vals {
		if el == nil {
			continue
		}
		sawNonNil = true
		if matchFn(el) {
			return !negate
		}
	}
	if !sawNonNil {
		return nil
	}
	return negate
}

func (p *esqlParser) parseAddSub() any {
	left := p.parseMulDiv()
	for p.peek().kind == esqlTokOp && (p.peek().str == "+" || p.peek().str == "-") {
		op := p.next().str
		right := p.parseMulDiv()
		left = evalESQLArith(op, left, right)
	}
	return left
}

func (p *esqlParser) parseMulDiv() any {
	left := p.parseUnary()
	for p.peek().kind == esqlTokOp && (p.peek().str == "*" || p.peek().str == "/" || p.peek().str == "%") {
		op := p.next().str
		right := p.parseUnary()
		left = evalESQLArith(op, left, right)
	}
	return left
}

func (p *esqlParser) parseUnary() any {
	if p.peek().kind == esqlTokOp && (p.peek().str == "-" || p.peek().str == "+") {
		if !p.enterDepth() {
			p.leaveDepth()
			return nil
		}
		defer p.leaveDepth()
		op := p.next().str
		v := p.parseUnary()
		if v == nil {
			return nil
		}
		if op == "+" {
			if _, ok := esqlAsInt64Exact(v); ok {
				return v
			}
			if fv, ok := toFloat64(v); ok {
				return fv
			}
			return nil
		}
		if iv, ok := esqlAsInt64Exact(v); ok {
			if iv == math.MinInt64 {
				return nil
			}
			return -iv
		}
		if fv, ok := toFloat64(v); ok {
			return -fv
		}
		return nil
	}
	return p.parsePrimary()
}

func (p *esqlParser) parsePrimary() any {
	if !p.enterDepth() {
		p.leaveDepth()
		return nil
	}
	defer p.leaveDepth()
	t := p.peek()
	switch t.kind {
	case esqlTokLit:
		p.next()
		return t.val
	case esqlTokLParen:
		p.next()
		val := p.parseOr()
		if p.peek().kind == esqlTokRParen {
			p.next()
		}
		return val
	case esqlTokLBracket:
		p.next()
		items := make([]any, 0)
		for p.peek().kind != esqlTokEOF && p.peek().kind != esqlTokRBracket {
			items = append(items, p.parseOr())
			if p.peek().kind == esqlTokComma {
				p.next()
			} else {
				break
			}
		}
		if p.peek().kind == esqlTokRBracket {
			p.next()
		}
		return items
	case esqlTokIdent:
		p.next()
		if p.peek().kind == esqlTokLParen {
			p.next()
			var args []any
			for p.peek().kind != esqlTokEOF && p.peek().kind != esqlTokRParen {
				args = append(args, p.parseOr())
				if p.peek().kind == esqlTokComma {
					p.next()
				} else {
					break
				}
			}
			if p.peek().kind == esqlTokRParen {
				p.next()
			}
			if strings.EqualFold(t.str, "DATE_FORMAT") && p.row != nil {
				if loc, okL := p.row["__esql_locale"].(string); okL && loc != "" && len(args) == 2 {
					args = append(args, loc)
				}
			}
			return evalESQLFunc(t.str, args)
		}
		return getESQLFieldVal(p.row, t.str)
	default:
		p.next()
		return nil
	}
}

func esqlAsInt64Exact(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case json.Number:
		if iv, err := n.Int64(); err == nil {
			return iv, true
		}
	}
	return 0, false
}

func checkedAddInt64R94(a, b int64) (int64, bool) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, false
	}
	return a + b, true
}

func checkedSubInt64R94(a, b int64) (int64, bool) {
	if (b > 0 && a < math.MinInt64+b) || (b < 0 && a > math.MaxInt64+b) {
		return 0, false
	}
	return a - b, true
}

func checkedMulInt64R94(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if a == -1 && b == math.MinInt64 || b == -1 && a == math.MinInt64 {
		return 0, false
	}
	res := a * b
	if res/b != a {
		return 0, false
	}
	return res, true
}

func evalESQLArith(op string, a, b any) any {
	if a == nil || b == nil {
		return nil
	}
	ai, aIsInt := esqlAsInt64Exact(a)
	bi, bIsInt := esqlAsInt64Exact(b)
	if aIsInt && bIsInt {
		switch op {
		case "+":
			if res, ok := checkedAddInt64R94(ai, bi); ok {
				return res
			}
			return nil
		case "-":
			if res, ok := checkedSubInt64R94(ai, bi); ok {
				return res
			}
			return nil
		case "*":
			if res, ok := checkedMulInt64R94(ai, bi); ok {
				return res
			}
			return nil
		case "/":
			if bi == 0 || (ai == math.MinInt64 && bi == -1) {
				return nil
			}
			return ai / bi
		case "%":
			if bi == 0 {
				return nil
			}
			return ai % bi
		}
	}
	af, okA := toFloat64(a)
	bf, okB := toFloat64(b)
	if !okA || !okB {
		return nil
	}
	var fRes float64
	switch op {
	case "+":
		fRes = af + bf
	case "-":
		fRes = af - bf
	case "*":
		fRes = af * bf
	case "/":
		if bf == 0 {
			return nil
		}
		fRes = af / bf
	case "%":
		if bf == 0 {
			return nil
		}
		fRes = math.Mod(af, bf)
	default:
		return nil
	}
	if math.IsNaN(fRes) || math.IsInf(fRes, 0) {
		return nil
	}
	return fRes
}

func evalESQLFunc(name string, args []any) any {
	switch strings.ToUpper(name) {
	case "COALESCE":
		for _, a := range args {
			if a != nil {
				return a
			}
		}
		return nil
	case "CONCAT":
		var sb strings.Builder
		for _, a := range args {
			if a == nil {
				return nil
			}
			_, _ = fmt.Fprintf(&sb, "%v", a)
		}
		return sb.String()
	case "TO_STRING":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		switch arr := args[0].(type) {
		case []any:
			out := make([]any, len(arr))
			for i, el := range arr {
				if el != nil {
					out[i] = fmt.Sprintf("%v", el)
				}
			}
			return out
		case []string:
			out := make([]any, len(arr))
			for i, el := range arr {
				out[i] = el
			}
			return out
		}
		return fmt.Sprintf("%v", args[0])
	case "TO_INTEGER", "TO_INT", "TO_LONG":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		isInt32 := strings.EqualFold(name, "TO_INTEGER") || strings.EqualFold(name, "TO_INT")
		clampInt := func(iv int64) any {
			if isInt32 && (iv < math.MinInt32 || iv > math.MaxInt32) {
				return nil
			}
			return iv
		}
		switch v := args[0].(type) {
		case bool:
			if v {
				return int64(1)
			}
			return int64(0)
		case int64:
			return clampInt(v)
		case int:
			return clampInt(int64(v))
		case float64:
			if iv, ok := floatToFiniteInt64R92(v); ok {
				return clampInt(iv)
			}
			return nil
		default:
			s := strings.TrimSpace(fmt.Sprintf("%v", v))
			if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
				return clampInt(iv)
			}
			if fv, err := strconv.ParseFloat(s, 64); err == nil {
				if iv, ok := floatToFiniteInt64R92(fv); ok {
					return clampInt(iv)
				}
			}
			return nil
		}
	case "TO_DOUBLE", "TO_FLOAT":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		if b, ok := args[0].(bool); ok {
			if b {
				return 1.0
			}
			return 0.0
		}
		if fv, ok := toFloat64(args[0]); ok {
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil
			}
			return fv
		}
		if fv, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprintf("%v", args[0])), 64); err == nil {
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil
			}
			return fv
		}
		return nil
	case "LOWER":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.ToLower(fmt.Sprintf("%v", args[0]))
	case "UPPER":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.ToUpper(fmt.Sprintf("%v", args[0]))
	case "TO_BOOLEAN", "TO_BOOL":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		switch v := args[0].(type) {
		case bool:
			return v
		default:
			if fv, ok := toFloat64(v); ok {
				return fv != 0
			}
			s := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
			if s == "true" || s == "1" {
				return true
			}
			if s == "false" || s == "0" {
				return false
			}
			return nil
		}
	case "TO_LOWER":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.ToLower(fmt.Sprintf("%v", args[0]))
	case "TO_UPPER":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.ToUpper(fmt.Sprintf("%v", args[0]))
	case "TRIM":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.TrimSpace(fmt.Sprintf("%v", args[0]))
	case "LENGTH":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return int64(utf8.RuneCountInString(fmt.Sprintf("%v", args[0])))
	case "ROUND":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		prec := int64(0)
		if len(args) >= 2 {
			if args[1] == nil {
				return nil
			}
			p, okP := toInt64(args[1])
			if !okP {
				return nil
			}
			prec = p
		}
		if iv, wasInt := esqlAsInt64Exact(args[0]); wasInt {
			if prec >= 0 {
				return iv
			}
			if prec <= -19 {
				return int64(0)
			}
		}
		fv, ok := toFloat64(args[0])
		if !ok || math.IsNaN(fv) || math.IsInf(fv, 0) {
			return nil
		}
		if prec >= 0 && math.Trunc(fv) == fv {
			return fv
		}
		if prec > 308 {
			return fv
		}
		if prec < -308 {
			return 0.0
		}
		pow := math.Pow(10, float64(prec))
		res := math.Round(fv*pow) / pow
		if math.IsNaN(res) || math.IsInf(res, 0) {
			return nil
		}
		if _, wasInt := esqlAsInt64Exact(args[0]); wasInt && prec <= 0 {
			iv, okI := floatToFiniteInt64R92(res)
			if !okI {
				return nil
			}
			return iv
		}
		return res
	case "ABS":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		if iv, ok := esqlAsInt64Exact(args[0]); ok {
			if iv == math.MinInt64 {
				return nil
			}
			if iv < 0 {
				return -iv
			}
			return iv
		}
		if fv, ok := toFloat64(args[0]); ok {
			res := math.Abs(fv)
			if math.IsNaN(res) || math.IsInf(res, 0) {
				return nil
			}
			return res
		}
		return nil
	default:
		if v, ok := evalESQLFuncRound57(name, args); ok {
			return v
		}
	}
	return nil
}

func buildCompositeGroupKeyR95(vals []any) string {
	var kb strings.Builder
	for i, v := range vals {
		if i > 0 {
			kb.WriteByte('\x1f')
		}
		seg := canonicalGroupKeyR84(v)
		kb.WriteString(strconv.Itoa(len(seg)))
		kb.WriteByte(':')
		kb.WriteString(seg)
	}
	return kb.String()
}

func floatToFiniteInt64R92(f float64) (int64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f < -9223372036854775808.0 || f >= 9223372036854775808.0 {
		return 0, false
	}
	return int64(f), true
}

func compareInt64Float64ExactR87(i int64, f float64) int {
	if math.IsNaN(f) {
		return -1
	}
	if math.IsInf(f, 1) || f >= 9223372036854775808.0 {
		return -1
	}
	if math.IsInf(f, -1) || f < -9223372036854775808.0 {
		return 1
	}
	trunc := math.Trunc(f)
	fi := int64(trunc)
	if i < fi {
		return -1
	}
	if i > fi {
		return 1
	}
	if f > trunc {
		return -1
	}
	if f < trunc {
		return 1
	}
	return 0
}

func compareUint64Float64ExactR87(u uint64, f float64) int {
	if math.IsNaN(f) {
		return -1
	}
	if math.IsInf(f, 1) || f >= 18446744073709551616.0 {
		return -1
	}
	if math.IsInf(f, -1) || f < 0 {
		return 1
	}
	trunc := math.Trunc(f)
	fu := uint64(trunc)
	if u < fu {
		return -1
	}
	if u > fu {
		return 1
	}
	if f > trunc {
		return -1
	}
	if f < trunc {
		return 1
	}
	return 0
}

func esqlAsUint64ExactR88(v any) (uint64, bool) {
	switch n := v.(type) {
	case uint64:
		return n, true
	case json.Number:
		s := strings.TrimSpace(n.String())
		if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		u, err := strconv.ParseUint(s, 10, 64)
		return u, err == nil
	}
	return 0, false
}

func esqlAsFloat64ExactR88(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func compareESQLValues(a, b any) int {
	if as, okA := a.(string); okA {
		if bs, okB := b.(string); okB {
			return strings.Compare(as, bs)
		}
	}
	if ai, okA := esqlAsInt64Exact(a); okA {
		if bi, okB := esqlAsInt64Exact(b); okB {
			if ai < bi {
				return -1
			}
			if ai > bi {
				return 1
			}
			return 0
		}
		if bu, okB := esqlAsUint64ExactR88(b); okB {
			if ai < 0 {
				return -1
			}
			if uint64(ai) < bu {
				return -1
			}
			if uint64(ai) > bu {
				return 1
			}
			return 0
		}
		if bf, okB := esqlAsFloat64ExactR88(b); okB {
			return compareInt64Float64ExactR87(ai, bf)
		}
	}
	if au, okA := esqlAsUint64ExactR88(a); okA {
		if bu, okB := esqlAsUint64ExactR88(b); okB {
			if au < bu {
				return -1
			}
			if au > bu {
				return 1
			}
			return 0
		}
		if bi, okB := esqlAsInt64Exact(b); okB {
			if bi < 0 {
				return 1
			}
			if au < uint64(bi) {
				return -1
			}
			if au > uint64(bi) {
				return 1
			}
			return 0
		}
		if bf, okB := esqlAsFloat64ExactR88(b); okB {
			return compareUint64Float64ExactR87(au, bf)
		}
	}
	if af, okA := esqlAsFloat64ExactR88(a); okA {
		if bi, okB := esqlAsInt64Exact(b); okB {
			return -compareInt64Float64ExactR87(bi, af)
		}
		if bu, okB := esqlAsUint64ExactR88(b); okB {
			return -compareUint64Float64ExactR87(bu, af)
		}
	}
	af, okA := toESQLNumber(a)
	bf, okB := toESQLNumber(b)
	if okA && okB {
		aNaN, bNaN := math.IsNaN(af), math.IsNaN(bf)
		if aNaN || bNaN {
			if aNaN && bNaN {
				return 0
			}
			if aNaN {
				return 1
			}
			return -1
		}
		if af < bf {
			return -1
		}
		if af > bf {
			return 1
		}
		return 0
	}
	as := fmt.Sprintf("%v", a)
	bs := fmt.Sprintf("%v", b)
	return strings.Compare(as, bs)
}

func toESQLNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case json.Number:
		if fv, err := n.Float64(); err == nil {
			return fv, true
		}
	case string:
		s := strings.TrimSpace(n)
		if s != "" {
			if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return fv, true
			}
		}
	}
	return 0, false
}

func matchEQLWildcard(val, pattern string, caseInsensitive bool) bool {
	if caseInsensitive {
		val = strings.ToLower(val)
		pattern = strings.ToLower(pattern)
	}
	var rb strings.Builder
	rb.WriteString("^")
	for i := 0; i < len(pattern); {
		r, sz := utf8.DecodeRuneInString(pattern[i:])
		if r == '\\' && i+sz < len(pattern) {
			nr, nsz := utf8.DecodeRuneInString(pattern[i+sz:])
			rb.WriteString(regexp.QuoteMeta(string(nr)))
			i += sz + nsz
			continue
		}
		switch r {
		case '*':
			rb.WriteString(".*")
		case '?':
			rb.WriteString(".")
		default:
			rb.WriteString(regexp.QuoteMeta(string(r)))
		}
		i += sz
	}
	rb.WriteString("$")
	re, err := painless.CompileBoundedRawRegex("(?s)" + rb.String())
	return err == nil && re.MatchString(val)
}

func matchESQLLike(val, pattern string) bool {
	var rb strings.Builder
	rb.WriteString("^")
	for i := 0; i < len(pattern); {
		r, sz := utf8.DecodeRuneInString(pattern[i:])
		if r == '\\' && i+sz < len(pattern) {
			nr, nsz := utf8.DecodeRuneInString(pattern[i+sz:])
			rb.WriteString(regexp.QuoteMeta(string(nr)))
			i += sz + nsz
			continue
		}
		switch r {
		case '*', '%':
			rb.WriteString(".*")
		case '?', '_':
			rb.WriteString(".")
		default:
			rb.WriteString(regexp.QuoteMeta(string(r)))
		}
		i += sz
	}
	rb.WriteString("$")
	re, err := painless.CompileBoundedRawRegex("(?s)" + rb.String())
	return err == nil && re.MatchString(val)
}

type esqlAggSpec struct {
	outCol    string
	fn        string
	arg       string
	whereCond string
}

type esqlGroupSpec struct {
	outCol string
	expr   string
}

// splitESQLStatsAggWhereR75 separates `<aggExpr> WHERE <cond>` at top-level depth outside quotes.
func splitESQLStatsAggWhereR75(s string) (string, string) {
	depth := 0
	inS, inD, inB := false, false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inS {
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if ch == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if ch == '"' {
				inD = false
			}
			continue
		}
		if inB {
			if ch == '`' {
				inB = false
			}
			continue
		}
		switch ch {
		case '\'':
			inS = true
		case '"':
			inD = true
		case '`':
			inB = true
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && i+5 <= len(s) && strings.EqualFold(s[i:i+5], "WHERE") {
				prevOK := i == 0 || unicode.IsSpace(rune(s[i-1])) || s[i-1] == ')'
				nextOK := i+5 == len(s) || unicode.IsSpace(rune(s[i+5])) || s[i+5] == '('
				if prevOK && nextOK {
					return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+5:])
				}
			}
		}
	}
	return strings.TrimSpace(s), ""
}

func splitESQLStatsItemAssignmentR75(rawA string) (string, string, bool) {
	lhs, rhs, hasEq := splitESQLAssignment(rawA)
	if !hasEq || lhs == "" {
		return "", rawA, false
	}
	// Guard against unaliased `<agg> WHERE field = val`: an assignment LHS is a column name, not a call/WHERE clause.
	eqIdx := strings.IndexByte(rawA, '=')
	if eqIdx > 0 {
		rawLHS := strings.TrimSpace(rawA[:eqIdx])
		if len(rawLHS) > 0 && rawLHS[0] != '`' && rawLHS[0] != '"' && strings.ContainsAny(rawLHS, " \t\n\r()") {
			return "", rawA, false
		}
	}
	return lhs, rhs, true
}

func splitESQLStatsByClause(s string) (string, string) {
	depth := 0
	inS, inD, inB := false, false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inS {
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if ch == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if ch == '"' {
				inD = false
			}
			continue
		}
		if inB {
			if ch == '`' {
				inB = false
			}
			continue
		}
		switch ch {
		case '\'':
			inS = true
		case '"':
			inD = true
		case '`':
			inB = true
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && i+2 <= len(s) && strings.EqualFold(s[i:i+2], "BY") {
				prevOK := i == 0 || unicode.IsSpace(rune(s[i-1])) || s[i-1] == ')'
				nextOK := i+2 == len(s) || unicode.IsSpace(rune(s[i+2]))
				if prevOK && nextOK {
					return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+2:])
				}
			}
		}
	}
	return strings.TrimSpace(s), ""
}

func parseESQLAggCall(expr string) (string, string) {
	s := strings.TrimSpace(expr)
	lp := strings.IndexByte(s, '(')
	rp := strings.LastIndexByte(s, ')')
	if lp > 0 && rp > lp {
		fn := strings.ToUpper(strings.TrimSpace(s[:lp]))
		arg := strings.TrimSpace(s[lp+1 : rp])
		return fn, arg
	}
	return "VALUES", s
}

func computeESQLAggregate(fn, arg string, grpRows []map[string]any) (any, string) {
	switch fn {
	case "COUNT":
		if arg == "" || arg == "*" {
			return int64(len(grpRows)), "long"
		}
		cnt := int64(0)
		for _, r := range grpRows {
			v := evalESQLExpr(arg, r)
			if arr, okA := esqlToSliceAnyR85(v); okA {
				for _, el := range arr {
					if el != nil {
						cnt++
					}
				}
			} else if v != nil {
				cnt++
			}
		}
		return cnt, "long"

	case "COUNT_DISTINCT":
		seen := make(map[string]bool)
		addDistinct := func(val any) {
			if val != nil {
				seen[canonicalGroupKeyR84(val)] = true
			}
		}
		for _, r := range grpRows {
			v := evalESQLExpr(arg, r)
			if arr, okA := esqlToSliceAnyR85(v); okA {
				for _, el := range arr {
					addDistinct(el)
				}
			} else {
				addDistinct(v)
			}
		}
		return int64(len(seen)), "long"

	case "SUM":
		hasVal := false
		allInt := true
		sumInt := int64(0)
		sumFlt := 0.0
		addSumVal := func(val any) {
			if val == nil {
				return
			}
			if iv, ok := esqlAsInt64Exact(val); ok {
				hasVal = true
				if allInt {
					if next, okAdd := checkedAddInt64R94(sumInt, iv); okAdd {
						sumInt = next
					} else {
						allInt = false
					}
				}
				sumFlt += float64(iv)
			} else if fv, ok := toFloat64(val); ok {
				hasVal = true
				allInt = false
				sumFlt += fv
			}
		}
		for _, r := range grpRows {
			v := evalESQLExpr(arg, r)
			if arr, okA := esqlToSliceAnyR85(v); okA {
				for _, el := range arr {
					addSumVal(el)
				}
			} else {
				addSumVal(v)
			}
		}
		if !hasVal {
			return nil, "double"
		}
		if allInt {
			return sumInt, "long"
		}
		if math.IsNaN(sumFlt) || math.IsInf(sumFlt, 0) {
			return nil, "double"
		}
		return sumFlt, "double"

	case "AVG":
		cnt := 0
		sum := 0.0
		addAvgVal := func(val any) {
			if val == nil {
				return
			}
			if fv, ok := toFloat64(val); ok {
				sum += fv
				cnt++
			}
		}
		for _, r := range grpRows {
			v := evalESQLExpr(arg, r)
			if arr, okA := esqlToSliceAnyR85(v); okA {
				for _, el := range arr {
					addAvgVal(el)
				}
			} else {
				addAvgVal(v)
			}
		}
		if cnt == 0 {
			return nil, "double"
		}
		avg := sum / float64(cnt)
		if math.IsNaN(avg) || math.IsInf(avg, 0) {
			return nil, "double"
		}
		return avg, "double"

	case "MIN", "MAX":
		var best any
		addBestVal := func(val any) {
			if val == nil {
				return
			}
			if best == nil {
				best = val
				return
			}
			cmp := compareESQLValues(val, best)
			if (fn == "MIN" && cmp < 0) || (fn == "MAX" && cmp > 0) {
				best = val
			}
		}
		for _, r := range grpRows {
			v := evalESQLExpr(arg, r)
			if arr, okA := esqlToSliceAnyR85(v); okA {
				for _, el := range arr {
					addBestVal(el)
				}
			} else {
				addBestVal(v)
			}
		}
		if best == nil {
			return nil, "double"
		}
		return best, inferESQLValueType(best)

	case "VALUES":
		seen := make(map[string]bool)
		var vals []any
		elemType := "keyword"
		addVal := func(val any) {
			if val == nil {
				return
			}
			k := canonicalGroupKeyR84(val)
			if !seen[k] {
				seen[k] = true
				vals = append(vals, val)
				elemType = inferESQLValueType(val)
			}
		}
		for _, r := range grpRows {
			v := evalESQLExpr(arg, r)
			if arr, okA := esqlToSliceAnyR85(v); okA {
				for _, el := range arr {
					addVal(el)
				}
			} else {
				addVal(v)
			}
		}
		if len(vals) == 0 {
			return nil, elemType
		}
		return vals, elemType

	case "STD_DEV", "VARIANCE":
		var nums []float64
		for _, r := range grpRows {
			v := evalESQLExpr(arg, r)
			if arr, okA := esqlToSliceAnyR85(v); okA {
				for _, el := range arr {
					if fv, ok := toFloat64(el); ok {
						nums = append(nums, fv)
					}
				}
			} else if fv, ok := toFloat64(v); ok {
				nums = append(nums, fv)
			}
		}
		if len(nums) == 0 {
			return nil, "double"
		}
		var sum float64
		for _, x := range nums {
			sum += x
		}
		mean := sum / float64(len(nums))
		var m2 float64
		for _, x := range nums {
			d := x - mean
			m2 += d * d
		}
		variance := m2 / float64(len(nums))
		if math.IsNaN(variance) || math.IsInf(variance, 0) {
			return nil, "double"
		}
		if fn == "VARIANCE" {
			return variance, "double"
		}
		sd := math.Sqrt(variance)
		if math.IsNaN(sd) || math.IsInf(sd, 0) {
			return nil, "double"
		}
		return sd, "double"

	case "MEDIAN", "PERCENTILE", "MEDIAN_ABSOLUTE_DEVIATION":
		if v, t, ok := computeESQLMedianOrPercentile(fn, arg, grpRows); ok {
			return v, t
		}
	}
	return nil, "keyword"
}

func computeESQLAggregateWithSummaryR64(fn, arg string, grpRows []map[string]any, colTypes map[string]string, fromSummary esqlIndexFieldSummaryRound63) (any, string) {
	evalRows := grpRows
	if len(fromSummary.ambiguousError) > 0 && strings.Contains(strings.ToUpper(arg), "TO_") && len(grpRows) > 0 {
		evalRows = make([]map[string]any, len(grpRows))
		for i, r := range grpRows {
			evalRows[i] = esqlRowWithRawAmbiguousForExprR64(arg, r, fromSummary.ambiguousError)
		}
	}
	val, tName := computeESQLAggregate(fn, arg, evalRows)
	upFn := strings.ToUpper(strings.TrimSpace(fn))
	staticArgT := inferESQLExprStaticTypeRound63(arg, colTypes)
	switch upFn {
	case "COUNT", "COUNT_DISTINCT":
		return val, "long"
	case "SUM":
		wantT := esqlStaticSumTypeR64(arg, colTypes)
		if val == nil {
			return nil, wantT
		}
		if wantT == "double" {
			if fv, ok := toFloat64(val); ok {
				return fv, "double"
			}
			return val, "double"
		}
		if iv, ok := esqlAsInt64Exact(val); ok && wantT == "long" {
			return iv, "long"
		}
		if wantT == "unsigned_long" {
			return val, "unsigned_long"
		}
		return val, tName
	case "AVG", "STD_DEV", "VARIANCE", "MEDIAN", "PERCENTILE", "MEDIAN_ABSOLUTE_DEVIATION":
		return val, "double"
	case "VALUES", "MIN", "MAX":
		if staticArgT != "" && staticArgT != "null" && staticArgT != "unsupported" {
			return val, staticArgT
		}
		if val == nil {
			return nil, "keyword"
		}
	}
	return val, tName
}

func (s *Server) executeESQLQueryEngine(w http.ResponseWriter, r *http.Request, body map[string]any, queryStr string) {
	params, _ := body["params"].([]any)
	if err := validateESQLParamsR73(params); err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	paramCursor := 0
	stages := splitESQLStages(queryStr)
	if len(stages) > maxESQLStagesR73 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("ES|QL query stage count [%d] exceeds maximum allowed [%d]", len(stages), maxESQLStagesR73))
		return
	}

	var rows []map[string]any
	var colOrder []string
	colTypes := make(map[string]string)
	var fromSummary esqlIndexFieldSummaryRound63
	var pushedWhereStages map[int]bool
	pushedStatsStageIdx := -1
	limit := 1000
	hasExplicitLimit := false

	for idx, rawStage := range stages {
		st := strings.TrimSpace(rawStage)
		if st == "" {
			continue
		}
		st = bindESQLParamsInStage(st, params, &paramCursor)
		upper := strings.ToUpper(st)

		switch {
		case idx == 0 && esqlStageHasKeyword(upper, "SHOW"):
			if f := strings.Fields(upper); len(f) == 2 && f[0] == "SHOW" && f[1] == "INFO" {
				rows, colOrder, colTypes = executeESQLShowInfo()
			} else if len(f) >= 2 && f[0] == "SHOW" && f[1] == "FUNCTIONS" {
				rows, colOrder, colTypes = executeESQLShowFunctionsR73()
			} else {
				writeESError(w, http.StatusBadRequest, "verification_exception", fmt.Sprintf("Found 1 problem\nline 1:1: Unknown command [%s]", st))
				return
			}

		case idx == 0 && esqlStageHasKeyword(upper, "DESCRIBE") && len(st) > 8:
			rows, colOrder, colTypes = executeESQLDescribeR73(s, r, strings.TrimSpace(st[8:]))

		case idx == 0 && esqlStageHasKeyword(upper, "ROW"):
			rest := ""
			if len(st) > 3 {
				rest = strings.TrimSpace(st[3:])
			}
			assigns := splitESQLTopLevel(rest, ',')
			row := make(map[string]any)
			for _, a := range assigns {
				a = strings.TrimSpace(a)
				if a == "" {
					continue
				}
				if col, exprStr, hasEq := splitESQLAssignment(a); hasEq && col != "" {
					val := evalESQLExpr(exprStr, row)
					if arr, okA := val.([]any); okA && len(arr) == 1 {
						val = arr[0]
					}
					row[col] = val
					colOrder = append(colOrder, col)
					if stT := inferESQLExprStaticTypeRound63(exprStr, colTypes); stT != "" {
						colTypes[col] = stT
					} else {
						colTypes[col] = inferESQLValueType(val)
					}
				} else {
					val := evalESQLExpr(a, row)
					if arr, okA := val.([]any); okA && len(arr) == 1 {
						val = arr[0]
					}
					col := fmt.Sprintf("col_%d", len(colOrder)+1)
					row[col] = val
					colOrder = append(colOrder, col)
					if stT := inferESQLExprStaticTypeRound63(a, colTypes); stT != "" {
						colTypes[col] = stT
					} else {
						colTypes[col] = inferESQLValueType(val)
					}
				}
			}
			rows = []map[string]any{row}

		case idx == 0 && esqlStageHasKeyword(upper, "FROM") && len(st) > 4:
			rest := strings.TrimSpace(st[4:])
			idxTarget, metaCols := splitESQLFromMetadataClauseR73(rest)
			idxTarget = unquoteESQLIdent(idxTarget)
			fromSummary = inspectESQLFromTargetSchemasForReqR73(s, r.Context(), r, idxTarget)
			if statsPlan := buildESQLStatsPushdownR73(stages, body, paramCursor, fromSummary, metaCols); statsPlan.ok {
				sr, code, hdr, rawErr := executeCompositeSearchPagesR73(s, r, idxTarget, statsPlan.searchDSL)
				if code >= 400 {
					for k, vals := range hdr {
						for _, v := range vals {
							w.Header().Add(k, v)
						}
					}
					w.WriteHeader(code)
					_, _ = w.Write(rawErr)
					return
				}
				rows, colOrder, colTypes = materializeESQLStatsPushdownRowsR73(statsPlan, sr, fromSummary)
				pushedWhereStages = statsPlan.pushedWhereStages
				pushedStatsStageIdx = statsPlan.statsStageIdx
				fromSummary.ambiguousError = make(map[string]string)
				continue
			}
			pushPlan := buildESQLSearchPushdownR72(stages, body, paramCursor, fromSummary, metaCols)
			pushedWhereStages = pushPlan.pushedWhereStages
			searchPayload := map[string]any{
				"size":  pushPlan.size,
				"query": pushPlan.query,
			}
			if len(pushPlan.sort) > 0 {
				searchPayload["sort"] = pushPlan.sort
			}
			searchBody, _ := json.Marshal(searchPayload)
			r2 := r.Clone(r.Context())
			r2.Method = http.MethodPost
			r2.URL.RawQuery = ""
			r2.SetPathValue("index", idxTarget)
			r2.Body = io.NopCloser(bytes.NewReader(searchBody))
			r2.ContentLength = int64(len(searchBody))
			rec := &asyncCaptureResponseWriter{}
			s.handleSearch(rec, r2)
			if rec.code >= 400 {
				for k, vals := range rec.Header() {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.WriteHeader(rec.code)
				_, _ = w.Write(rec.body.Bytes())
				return
			}
			var sr map[string]any
			dec := json.NewDecoder(bytes.NewReader(rec.body.Bytes()))
			dec.UseNumber()
			_ = dec.Decode(&sr)

			for ck, ct := range fromSummary.colTypes {
				colTypes[ck] = ct
			}
			seenCols := make(map[string]bool)
			var srcCols []string
			for _, sc := range fromSummary.cols {
				if !seenCols[sc] {
					seenCols[sc] = true
					srcCols = append(srcCols, sc)
				}
			}
			reqLocale, _ := body["locale"].(string)
			if hitsMap, ok := sr["hits"].(map[string]any); ok {
				if hitList, ok := hitsMap["hits"].([]any); ok {
					for _, hAny := range hitList {
						if hMap, ok := hAny.(map[string]any); ok {
							srcMap, _ := hMap["_source"].(map[string]any)
							row := make(map[string]any, len(srcCols)+len(metaCols)+4)
							if reqLocale != "" {
								row["__esql_locale"] = reqLocale
							}
							ignoredSet := make(map[string]bool)
							switch igRaw := hMap["_ignored"].(type) {
							case []any:
								for _, igEl := range igRaw {
									if igS, okS := igEl.(string); okS {
										ignoredSet[igS] = true
									}
								}
							case []string:
								for _, igS := range igRaw {
									ignoredSet[igS] = true
								}
							}
							if len(fromSummary.cols) > 0 {
								for _, sc := range fromSummary.cols {
									if ignoredSet[sc] {
										row[sc] = nil
										continue
									}
									srcPath := sc
									if alTarget := fromSummary.aliasTargets[sc]; alTarget != "" {
										srcPath = alTarget
									}
									rawV := getNestedOrArrayDocValRound63(srcMap, srcPath)
									if rawV == nil {
										if cv, hasConst := fromSummary.constVals[sc]; hasConst {
											rawV = cv
										}
									}
									if fromSummary.ambiguousError[sc] != "" {
										row["__raw_"+sc] = rawV
										row[sc] = nil
									} else {
										row[sc] = formatESQLCellWithSchemaRound63(rawV, sc, fromSummary)
									}
								}
								// Also populate any multi-fields (e.g. `foo.keyword`, `foo.raw`) for downstream EVAL/SORT/WHERE
								for subK := range fromSummary.colTypes {
									if strings.Contains(subK, ".") && !seenCols[subK] {
										if ignoredSet[subK] {
											row[subK] = nil
											continue
										}
										dotIdx := strings.LastIndexByte(subK, '.')
										parentPath := subK[:dotIdx]
										if rawV := getNestedOrArrayDocValRound63(srcMap, parentPath); rawV != nil {
											row[subK] = formatESQLCellWithSchemaRound63(rawV, subK, fromSummary)
										}
									}
								}
							} else if !fromSummary.dynamicFalse {
								for k, v := range srcMap {
									if !fromSummary.allowsFieldR73(k) {
										continue
									}
									nv := normalizeESQLNumber(v)
									if arr, okA := nv.([]any); okA && len(arr) == 1 {
										nv = arr[0]
									}
									row[k] = nv
									if !seenCols[k] {
										seenCols[k] = true
										srcCols = append(srcCols, k)
									}
									if nv != nil && (colTypes[k] == "" || colTypes[k] == "keyword") {
										colTypes[k] = inferESQLValueType(nv)
									}
								}
							}
							for _, mc := range metaCols {
								switch mc {
								case "_source":
									row["_source"] = hMap["_source"]
								case "_ignored":
									row["_ignored"] = coerceESQLCellForColumnTypeRound63(hMap["_ignored"], "keyword")
								default:
									row[mc] = normalizeESQLNumber(hMap[mc])
								}
							}
							rows = append(rows, row)
						}
					}
				}
			}
			sort.Strings(srcCols)
			colOrder = append(colOrder, srcCols...)
			for _, mc := range metaCols {
				if !seenCols[mc] {
					seenCols[mc] = true
					colOrder = append(colOrder, mc)
				}
				switch mc {
				case "_version":
					colTypes[mc] = "long"
				case "_score":
					colTypes[mc] = "double"
				case "_source":
					colTypes[mc] = "_source"
				default:
					colTypes[mc] = "keyword"
				}
			}

		case idx == 0:
			writeESError(w, http.StatusBadRequest, "verification_exception", fmt.Sprintf("Found 1 problem\nline 1:1: unsupported ES|QL source command [%s]", st))
			return

		case esqlStageHasKeyword(upper, "LIMIT") && len(st) > 5:
			limFields := strings.Fields(strings.TrimSpace(st[5:]))
			if len(limFields) == 1 {
				if n, err := strconv.ParseInt(limFields[0], 10, 64); err == nil && n >= 0 {
					if n > int64(math.MaxInt) {
						n = int64(math.MaxInt)
					}
					limit = int(n)
					hasExplicitLimit = true
					if int64(len(rows)) > n {
						rows = rows[:int(n)]
					}
				}
			} else if len(limFields) == 3 && strings.EqualFold(limFields[1], "OFFSET") {
				n, errN := strconv.ParseInt(limFields[0], 10, 64)
				off, errO := strconv.ParseInt(limFields[2], 10, 64)
				if errN == nil && n >= 0 && errO == nil && off >= 0 {
					if off >= int64(len(rows)) {
						rows = rows[:0]
					} else if off > 0 {
						rows = rows[int(off):]
					}
					if n > int64(math.MaxInt) {
						n = int64(math.MaxInt)
					}
					limit = int(n)
					hasExplicitLimit = true
					if int64(len(rows)) > n {
						rows = rows[:int(n)]
					}
				}
			}

		case esqlStageHasKeyword(upper, "WHERE") && len(st) > 5:
			cond := rewriteESQLDoubleColonCastsRound63(strings.TrimSpace(st[5:]))
			if ambMsg := esqlCheckAmbiguousExprR64(cond, fromSummary); ambMsg != "" {
				writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+ambMsg)
				return
			}
			if cntMsg := esqlFindBareCounterColumnR64(cond, colTypes); cntMsg != "" {
				writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+cntMsg)
				return
			}
			if !pushedWhereStages[idx] {
				filtered := make([]map[string]any, 0, len(rows))
				for _, row := range rows {
					evalRow := esqlRowWithRawAmbiguousForExprR64(cond, row, fromSummary.ambiguousError)
					if evalESQLCond(cond, evalRow) {
						filtered = append(filtered, row)
					}
				}
				rows = filtered
			}

		case esqlStageHasKeyword(upper, "EVAL") && len(st) > 4:
			assigns := splitESQLTopLevel(strings.TrimSpace(st[4:]), ',')
			for _, a := range assigns {
				a = strings.TrimSpace(a)
				if a == "" {
					continue
				}
				col, exprStr, hasEq := splitESQLAssignment(a)
				if !hasEq || col == "" {
					col = unquoteESQLIdent(a)
					exprStr = a
				}
				exprStr = rewriteESQLDoubleColonCastsRound63(exprStr)
				if ambMsg := esqlCheckAmbiguousExprR64(exprStr, fromSummary); ambMsg != "" {
					writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+ambMsg)
					return
				}
				if cntMsg := esqlFindBareCounterColumnR64(exprStr, colTypes); cntMsg != "" {
					writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+cntMsg)
					return
				}
				staticT := inferESQLExprStaticTypeRound63(exprStr, colTypes)
				inferred := ""
				for _, row := range rows {
					evalRow := esqlRowWithRawAmbiguousForExprR64(exprStr, row, fromSummary.ambiguousError)
					val := evalESQLExpr(exprStr, evalRow)
					if arr, okA := val.([]any); okA && len(arr) == 1 {
						val = arr[0]
					}
					row[col] = val
					if val != nil && inferred == "" {
						inferred = inferESQLValueType(val)
					}
				}
				if col == exprStr || unquoteESQLIdent(exprStr) != col {
					delete(fromSummary.ambiguousError, col)
				}
				existingIdx := -1
				for idxC, c := range colOrder {
					if c == col {
						existingIdx = idxC
						break
					}
				}
				if existingIdx >= 0 {
					colOrder = append(colOrder[:existingIdx], colOrder[existingIdx+1:]...)
				}
				colOrder = append(colOrder, col)
				if staticT != "" {
					colTypes[col] = staticT
				} else if inferred != "" {
					colTypes[col] = inferred
				} else if colTypes[col] == "" {
					colTypes[col] = "keyword"
				}
			}

		case esqlStageHasKeyword(upper, "STATS"):
			if idx == pushedStatsStageIdx {
				fromSummary.ambiguousError = make(map[string]string)
				continue
			}
			statsRest := ""
			if len(st) > 5 {
				statsRest = strings.TrimSpace(st[5:])
			}
			aggPart, byPart := splitESQLStatsByClause(statsRest)
			var aggSpecs []esqlAggSpec
			if aggPart != "" {
				for _, rawA := range splitESQLTopLevel(aggPart, ',') {
					rawA = strings.TrimSpace(rawA)
					if rawA == "" {
						continue
					}
					outCol, callStr, hasEq := splitESQLStatsItemAssignmentR75(rawA)
					if !hasEq || outCol == "" {
						outCol = rawA
						callStr = rawA
					}
					aggExprStr, whereCond := splitESQLStatsAggWhereR75(callStr)
					if whereCond != "" {
						whereCond = rewriteESQLDoubleColonCastsRound63(whereCond)
						if ambMsg := esqlCheckAmbiguousExprR64(whereCond, fromSummary); ambMsg != "" {
							writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+ambMsg)
							return
						}
						if cntMsg := esqlFindBareCounterColumnR64(whereCond, colTypes); cntMsg != "" {
							writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+cntMsg)
							return
						}
					}
					fn, arg := parseESQLAggCall(aggExprStr)
					arg = rewriteESQLDoubleColonCastsRound63(arg)
					argClean := unquoteESQLIdent(arg)
					if argClean == "_source" && strings.EqualFold(fn, "COUNT_DISTINCT") {
						writeESError(w, http.StatusBadRequest, "verification_exception",
							"Found 1 problem\nline 1:1: COUNT_DISTINCT(_source) is not supported")
						return
					}
					if arg != "" && arg != "*" {
						if ambMsg := esqlCheckAmbiguousExprR64(arg, fromSummary); ambMsg != "" {
							writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+ambMsg)
							return
						}
						if !strings.EqualFold(fn, "SUM") && !strings.EqualFold(fn, "COUNT") && !strings.EqualFold(fn, "COUNT_DISTINCT") {
							if cntMsg := esqlFindBareCounterColumnR64(arg, colTypes); cntMsg != "" {
								writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+cntMsg)
								return
							}
						}
					}
					if strings.EqualFold(fn, "VALUES") {
						switch colTypes[argClean] {
						case "geo_point", "cartesian_point", "geo_shape", "cartesian_shape", "unsupported", "_source":
							writeESError(w, http.StatusBadRequest, "verification_exception",
								fmt.Sprintf("Found 1 problem\nline 1:1: 1st argument of [VALUES(%s)] must be [boolean, date, double, integer, ip, keyword, long, null, text, unsigned_long or version], found value [%s] of type [%s]", arg, arg, colTypes[argClean]))
							return
						}
					}
					if strings.HasPrefix(colTypes[argClean], "aggregate_metric") || (colTypes[argClean] == "unsupported" && argClean != "*") {
						writeESError(w, http.StatusBadRequest, "verification_exception",
							fmt.Sprintf("Found 1 problem\nline 1:1: Cannot use field [%s] with unsupported type [aggregate_metric_double] or [%s] in [%s]", argClean, colTypes[argClean], fn))
						return
					}
					if argClean != "" && argClean != "*" && !strings.ContainsAny(arg, "()+-*/'\"0123456789") && fromSummary.hasMappings && colTypes[argClean] == "" {
						writeESError(w, http.StatusBadRequest, "verification_exception",
							fmt.Sprintf("Found 1 problem\nline 1:1: Unknown column [%s]", argClean))
						return
					}
					aggSpecs = append(aggSpecs, esqlAggSpec{outCol: outCol, fn: fn, arg: arg, whereCond: whereCond})
				}
			}
			var grpSpecs []esqlGroupSpec
			if byPart != "" {
				for _, rawG := range splitESQLTopLevel(byPart, ',') {
					rawG = strings.TrimSpace(rawG)
					if rawG == "" {
						continue
					}
					outCol, exprStr, hasEq := splitESQLAssignment(rawG)
					if !hasEq || outCol == "" {
						outCol = unquoteESQLIdent(rawG)
						exprStr = rawG
					}
					exprStr = rewriteESQLDoubleColonCastsRound63(exprStr)
					exprClean := unquoteESQLIdent(exprStr)
					if ambMsg := esqlCheckAmbiguousExprR64(exprStr, fromSummary); ambMsg != "" {
						writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+ambMsg)
						return
					}
					if cntMsg := esqlFindBareCounterColumnR64(exprStr, colTypes); cntMsg != "" {
						writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+cntMsg)
						return
					}
					if exprClean != "" && !strings.ContainsAny(exprStr, "()+-*/'\"0123456789") && fromSummary.hasMappings && colTypes[exprClean] == "" {
						writeESError(w, http.StatusBadRequest, "verification_exception",
							fmt.Sprintf("Found 1 problem\nline 1:1: Unknown column [%s]", exprClean))
						return
					}
					grpSpecs = append(grpSpecs, esqlGroupSpec{outCol: outCol, expr: exprStr})
				}
			}

			type grpBucket struct {
				gVals []any
				rows  []map[string]any
			}
			var bucketOrder []string
			buckets := make(map[string]*grpBucket)
			if len(rows) == 0 && len(grpSpecs) == 0 {
				bucketOrder = []string{""}
				buckets[""] = &grpBucket{rows: nil}
			} else {
				gExprs := make([]string, len(grpSpecs))
				for gi, gs := range grpSpecs {
					gExprs[gi] = gs.expr
				}
				for _, row := range rows {
					tuples := expandESQLGroupTuplesR64(row, gExprs, fromSummary.ambiguousError)
					for _, gVals := range tuples {
						key := buildCompositeGroupKeyR95(gVals)
						b, exists := buckets[key]
						if !exists {
							b = &grpBucket{gVals: gVals}
							buckets[key] = b
							bucketOrder = append(bucketOrder, key)
						}
						b.rows = append(b.rows, row)
					}
				}
			}

			newColOrder := make([]string, 0, len(aggSpecs)+len(grpSpecs))
			newColTypes := make(map[string]string)
			for _, as := range aggSpecs {
				newColOrder = append(newColOrder, as.outCol)
				_, stT := computeESQLAggregateWithSummaryR64(as.fn, as.arg, nil, colTypes, fromSummary)
				if stT != "" {
					newColTypes[as.outCol] = stT
				}
			}
			for _, gs := range grpSpecs {
				newColOrder = append(newColOrder, gs.outCol)
				if stT := inferESQLExprStaticTypeRound63(gs.expr, colTypes); stT != "" {
					newColTypes[gs.outCol] = stT
				} else if colTypes[gs.outCol] != "" {
					newColTypes[gs.outCol] = colTypes[gs.outCol]
				}
			}

			nextRows := make([]map[string]any, 0, len(bucketOrder))
			for _, bk := range bucketOrder {
				b := buckets[bk]
				outRow := make(map[string]any, len(aggSpecs)+len(grpSpecs))
				for _, as := range aggSpecs {
					aggRows := b.rows
					if as.whereCond != "" {
						filteredRows := make([]map[string]any, 0, len(b.rows))
						for _, rRow := range b.rows {
							evalRow := esqlRowWithRawAmbiguousForExprR64(as.whereCond, rRow, fromSummary.ambiguousError)
							if evalESQLCond(as.whereCond, evalRow) {
								filteredRows = append(filteredRows, rRow)
							}
						}
						aggRows = filteredRows
					}
					val, tName := computeESQLAggregateWithSummaryR64(as.fn, as.arg, aggRows, colTypes, fromSummary)
					outRow[as.outCol] = val
					if newColTypes[as.outCol] == "" || (val != nil && tName != "") {
						newColTypes[as.outCol] = tName
					}
				}
				for gi, gs := range grpSpecs {
					gv := b.gVals[gi]
					outRow[gs.outCol] = gv
					if stT := inferESQLExprStaticTypeRound63(gs.expr, colTypes); stT != "" {
						newColTypes[gs.outCol] = stT
					} else if colTypes[gs.outCol] != "" {
						newColTypes[gs.outCol] = colTypes[gs.outCol]
					} else if gv != nil {
						newColTypes[gs.outCol] = inferESQLValueType(gv)
					}
				}
				nextRows = append(nextRows, outRow)
			}
			rows = nextRows
			colOrder = newColOrder
			colTypes = newColTypes
			fromSummary.ambiguousError = make(map[string]string)

		case esqlStageHasKeyword(upper, "KEEP") && len(st) > 4:
			if pushedStatsStageIdx > 0 && idx < pushedStatsStageIdx {
				continue
			}
			var nextCols []string
			seenKeep := make(map[string]bool)
			for _, kc := range splitESQLTopLevel(strings.TrimSpace(st[4:]), ',') {
				pat := unquoteESQLIdent(kc)
				if pat == "" {
					continue
				}
				if strings.ContainsAny(pat, "*?") {
					for _, existing := range colOrder {
						if matchWildcardPattern(pat, existing) && !seenKeep[existing] {
							seenKeep[existing] = true
							nextCols = append(nextCols, existing)
						}
					}
				} else if !seenKeep[pat] {
					seenKeep[pat] = true
					nextCols = append(nextCols, pat)
					if colTypes[pat] == "" {
						colTypes[pat] = "keyword"
					}
				}
			}
			if len(nextCols) > 0 {
				colOrder = nextCols
				for ri, rRow := range rows {
					if rRow == nil {
						continue
					}
					kept := make(map[string]any, len(seenKeep))
					for k := range seenKeep {
						if v, ok := rRow[k]; ok {
							kept[k] = v
						}
					}
					rows[ri] = kept
				}
			}

		case esqlStageHasKeyword(upper, "DROP") && len(st) > 4:
			if pushedStatsStageIdx > 0 && idx < pushedStatsStageIdx {
				continue
			}
			var patterns []string
			for _, dc := range splitESQLTopLevel(strings.TrimSpace(st[4:]), ',') {
				p := unquoteESQLIdent(dc)
				if p != "" {
					patterns = append(patterns, p)
				}
			}
			shouldDrop := func(c string) bool {
				for _, pat := range patterns {
					if matchWildcardPattern(pat, c) {
						return true
					}
				}
				return false
			}
			var nextCols []string
			for _, c := range colOrder {
				if !shouldDrop(c) {
					nextCols = append(nextCols, c)
				} else {
					delete(fromSummary.ambiguousError, c)
				}
			}
			for _, row := range rows {
				for k := range row {
					if shouldDrop(k) {
						delete(row, k)
					}
				}
			}
			colOrder = nextCols

		case esqlStageHasKeyword(upper, "RENAME") && len(st) > 6:
			for _, spec := range splitESQLTopLevel(strings.TrimSpace(st[6:]), ',') {
				spec = strings.TrimSpace(spec)
				upSpec := asciiUpperSQLR89(spec)
				asIdx := strings.Index(upSpec, " AS ")
				if asIdx <= 0 {
					continue
				}
				oldCol := unquoteESQLIdent(spec[:asIdx])
				newCol := unquoteESQLIdent(spec[asIdx+4:])
				if oldCol == "" || newCol == "" {
					continue
				}
				if oldCol != newCol {
					filtered := make([]string, 0, len(colOrder))
					for _, c := range colOrder {
						if c == newCol {
							continue
						}
						if c == oldCol {
							filtered = append(filtered, newCol)
						} else {
							filtered = append(filtered, c)
						}
					}
					colOrder = filtered
				}
				if colTypes[oldCol] != "" {
					colTypes[newCol] = colTypes[oldCol]
				}
				if ambMsg := fromSummary.ambiguousError[oldCol]; ambMsg != "" {
					fromSummary.ambiguousError[newCol] = ambMsg
					if oldCol != newCol {
						delete(fromSummary.ambiguousError, oldCol)
					}
				}
				for _, row := range rows {
					if val, exists := row[oldCol]; exists {
						row[newCol] = val
						if oldCol != newCol {
							delete(row, oldCol)
						}
					} else if oldCol != newCol {
						delete(row, newCol)
					}
				}
			}

		case esqlStageHasKeyword(upper, "DEDUP") && len(st) > 5:
			argStr := strings.TrimSpace(st[5:])
			keepN := 1
			consecutive := false
			keepEmpty := false
			toks := strings.Fields(argStr)
			if len(toks) > 0 {
				if n, err := strconv.Atoi(toks[0]); err == nil {
					if n <= 0 {
						writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: [DEDUP] count must be > 0")
						return
					}
					keepN = n
					argStr = strings.TrimSpace(argStr[len(toks[0]):])
				}
			}
			var keyFields []string
			for _, part := range splitESQLTopLevel(argStr, ',') {
				for _, tok := range strings.Fields(strings.TrimSpace(part)) {
					upperTok := strings.ToUpper(tok)
					if strings.HasPrefix(upperTok, "CONSECUTIVE=") {
						consecutive = strings.EqualFold(strings.TrimPrefix(upperTok, "CONSECUTIVE="), "true")
						continue
					}
					if strings.HasPrefix(upperTok, "KEEPEMPTY=") {
						keepEmpty = strings.EqualFold(strings.TrimPrefix(upperTok, "KEEPEMPTY="), "true")
						continue
					}
					if clean := unquoteESQLIdent(strings.TrimSpace(tok)); clean != "" {
						keyFields = append(keyFields, clean)
					}
				}
			}
			if len(keyFields) == 0 {
				writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: [DEDUP] requires at least one field")
				return
			}
			seenCounts := make(map[string]int, len(rows))
			deduped := make([]map[string]any, 0, len(rows))
			var prevKey string
			hasPrev := false
			prevCount := 0
			for _, row := range rows {
				anyEmpty := false
				allEmpty := true
				vals := make([]any, len(keyFields))
				for i, kf := range keyFields {
					val := getESQLFieldVal(row, kf)
					vals[i] = val
					if val == nil || val == "" {
						anyEmpty = true
					} else {
						allEmpty = false
					}
				}
				if anyEmpty {
					if keepEmpty && (allEmpty || anyEmpty) {
						deduped = append(deduped, row)
						hasPrev = false
						prevCount = 0
					}
					continue
				}
				k := buildCompositeGroupKeyR95(vals)
				if consecutive {
					if hasPrev && k == prevKey {
						if prevCount < keepN {
							prevCount++
							deduped = append(deduped, row)
						}
					} else {
						prevKey = k
						hasPrev = true
						prevCount = 1
						deduped = append(deduped, row)
					}
				} else if seenCounts[k] < keepN {
					seenCounts[k]++
					deduped = append(deduped, row)
				}
			}
			rows = deduped

		case esqlStageHasKeyword(upper, "SORT") && len(st) > 4:
			type sortClause struct {
				col        string
				desc       bool
				nullsFirst bool
			}
			var clauses []sortClause
			for _, rawS := range splitESQLTopLevel(strings.TrimSpace(st[4:]), ',') {
				toks := strings.Fields(strings.TrimSpace(rawS))
				if len(toks) == 0 {
					continue
				}
				sc := sortClause{col: unquoteESQLIdent(toks[0])}
				if strings.HasPrefix(sc.col, "@") && colTypes[sc.col] == "" {
					writeESError(w, http.StatusBadRequest, "verification_exception",
						fmt.Sprintf("Found 1 problem\nline 1:1: Unknown column [%s]", sc.col))
					return
				}
				if ambMsg := fromSummary.ambiguousError[sc.col]; ambMsg != "" {
					writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: "+ambMsg)
					return
				}
				if esqlIsCounterTypeR64(colTypes[sc.col]) {
					writeESError(w, http.StatusBadRequest, "verification_exception",
						fmt.Sprintf("Found 1 problem\nline 1:1: cannot sort on %s column [%s]", colTypes[sc.col], sc.col))
					return
				}
				switch colTypes[sc.col] {
				case "geo_point", "cartesian_point", "geo_shape", "cartesian_shape":
					writeESError(w, http.StatusBadRequest, "verification_exception",
						fmt.Sprintf("Found 1 problem\nline 1:1: cannot sort on %s column [%s]", colTypes[sc.col], sc.col))
					return
				}
				hasNulls := false
				for i := 1; i < len(toks); i++ {
					switch strings.ToUpper(toks[i]) {
					case "DESC":
						sc.desc = true
					case "ASC":
						sc.desc = false
					case "NULLS":
						if i+1 >= len(toks) {
							writeESError(w, http.StatusBadRequest, "verification_exception",
								"Found 1 problem\nline 1:1: expected FIRST or LAST after NULLS")
							return
						}
						i++
						if strings.EqualFold(toks[i], "FIRST") {
							sc.nullsFirst = true
						} else if strings.EqualFold(toks[i], "LAST") {
							sc.nullsFirst = false
						} else {
							writeESError(w, http.StatusBadRequest, "verification_exception",
								fmt.Sprintf("Found 1 problem\nline 1:1: expected FIRST or LAST after NULLS, got [%s]", toks[i]))
							return
						}
						hasNulls = true
					}
				}
				if !hasNulls {
					sc.nullsFirst = sc.desc
				}
				clauses = append(clauses, sc)
			}
			if len(clauses) > 0 {
				sort.SliceStable(rows, func(i, j int) bool {
					for _, cl := range clauses {
						vi := getESQLFieldVal(rows[i], cl.col)
						vj := getESQLFieldVal(rows[j], cl.col)
						if vi == nil && vj == nil {
							continue
						}
						if vi == nil {
							return cl.nullsFirst
						}
						if vj == nil {
							return !cl.nullsFirst
						}
						cmp := compareESQLValues(vi, vj)
						if cmp == 0 {
							continue
						}
						if cl.desc {
							return cmp > 0
						}
						return cmp < 0
					}
					return false
				})
			}

		default:
			var handled, okStage bool
			rows, colOrder, colTypes, handled, okStage = s.executeESQLExtraStageWithBody(w, r, body, st, upper, rows, colOrder, colTypes)
			if handled {
				if !okStage {
					return
				}
				continue
			}
			cmd := st
			if fields := strings.Fields(st); len(fields) > 0 {
				cmd = fields[0]
			}
			writeESError(w, http.StatusBadRequest, "verification_exception", fmt.Sprintf("Found 1 problem\nline 1:1: Unknown command [%s]", cmd))
			return
		}
	}

	if !hasExplicitLimit && len(rows) > limit {
		rows = rows[:limit]
	}

	allColumns := make([]any, 0, len(colOrder))
	for _, c := range colOrder {
		t := colTypes[c]
		if t == "" {
			t = "keyword"
		}
		allColumns = append(allColumns, map[string]any{
			"name": c,
			"type": t,
		})
	}

	dropNullCols, _ := body["drop_null_columns"].(bool)
	if !dropNullCols && r.URL != nil && r.URL.Query().Has("drop_null_columns") {
		dropNullCols = isTruthyBoolQueryParam(r, "drop_null_columns")
	}
	activeColOrder := colOrder
	columns := allColumns
	if dropNullCols {
		filteredOrder := make([]string, 0, len(colOrder))
		filteredCols := make([]any, 0, len(colOrder))
		for idxC, c := range colOrder {
			hasNonNull := false
			for _, row := range rows {
				if row[c] != nil {
					hasNonNull = true
					break
				}
			}
			if hasNonNull {
				filteredOrder = append(filteredOrder, c)
				filteredCols = append(filteredCols, allColumns[idxC])
			}
		}
		activeColOrder = filteredOrder
		columns = filteredCols
	}

	columnar, _ := body["columnar"].(bool)
	if !columnar && r.URL.Query().Has("columnar") {
		columnar = isTruthyBoolQueryParam(r, "columnar")
	}
	var values []any
	if columnar {
		values = make([]any, len(activeColOrder))
		for ci, c := range activeColOrder {
			colSlice := make([]any, len(rows))
			for ri, row := range rows {
				colSlice[ri] = row[c]
			}
			values[ci] = colSlice
		}
	} else {
		values = make([]any, 0, len(rows))
		for _, row := range rows {
			vals := make([]any, 0, len(activeColOrder))
			for _, c := range activeColOrder {
				vals = append(vals, row[c])
			}
			values = append(values, vals)
		}
	}

	keepOnComp := true
	if rawKeep, hasK := body["keep_on_completion"].(bool); hasK {
		keepOnComp = rawKeep
	} else if r.URL.Query().Has("keep_on_completion") {
		keepOnComp = isTruthyBoolQueryParam(r, "keep_on_completion")
	}

	keepAliveTTL := defaultESQLAsyncKeepAliveR74
	var rawKA string
	if kaStr, okKA := body["keep_alive"].(string); okKA && strings.TrimSpace(kaStr) != "" {
		rawKA = strings.TrimSpace(kaStr)
	} else if r != nil && r.URL != nil && strings.TrimSpace(r.URL.Query().Get("keep_alive")) != "" {
		rawKA = strings.TrimSpace(r.URL.Query().Get("keep_alive"))
	}
	if rawKA != "" {
		parsedKA, kaErr := parseESPositiveDuration(rawKA)
		if kaErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid keep_alive duration ["+rawKA+"]: "+kaErr.Error())
			return
		}
		if parsedKA > maxESQLAsyncKeepAliveR74 {
			parsedKA = maxESQLAsyncKeepAliveR74
		}
		keepAliveTTL = parsedKA
	}

	nowMS := time.Now().UnixMilli()
	ownerIdent, ownerIsAdmin := s.requestPrincipalIdentityR67(r)
	s.mu.Lock()
	if s.esqlAsyncQueries == nil {
		s.esqlAsyncQueries = make(map[string]map[string]any)
	}
	pruneExpiredAsyncSearchesLockedR72(s.esqlAsyncQueries, nowMS)
	if ownerIdent != "" && !ownerIsAdmin {
		ownedCount := 0
		for _, existing := range s.esqlAsyncQueries {
			if existing != nil && strVal(existing["__owner_username"]) == ownerIdent {
				ownedCount++
			}
		}
		if ownedCount >= maxESQLAsyncPerPrincipalR74 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception",
				fmt.Sprintf("principal [%s] exceeded maximum active esql async queries (%d)", ownerIdent, maxESQLAsyncPerPrincipalR74))
			return
		}
	}
	evictBoundedAsyncRegistryLockedR62Admin(s.esqlAsyncQueries)
	queryID := nextESQLAsyncQueryIDR62Admin()
	respObj := map[string]any{
		"id":                        queryID,
		"is_running":                false,
		"is_partial":                false,
		"start_time_in_millis":      nowMS,
		"expiration_time_in_millis": nowMS + keepAliveTTL.Milliseconds(),
		"columns":                   columns,
		"values":                    values,
	}
	if dropNullCols {
		respObj["all_columns"] = allColumns
	}
	wantProfile, _ := body["profile"].(bool)
	if !wantProfile && r.URL != nil && r.URL.Query().Has("profile") {
		wantProfile = isTruthyBoolQueryParam(r, "profile")
	}
	if wantProfile {
		opName := "ValuesSourceReaderOperator"
		if len(stages) > 0 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(stages[0])), "FROM") {
			opName = "LuceneSourceOperator[shards = [0]]"
		}
		respObj["profile"] = map[string]any{
			"drivers": []any{
				map[string]any{
					"took_nanos": 1000,
					"cpu_nanos":  500,
					"operators": []any{
						map[string]any{
							"operator":    opName,
							"status":      map[string]any{"rows_processed": len(rows)},
							"pages_added": 1,
						},
					},
				},
				map[string]any{
					"took_nanos": 500,
					"cpu_nanos":  250,
					"operators": []any{
						map[string]any{
							"operator":    "ExchangeSinkOperator",
							"status":      map[string]any{"rows_processed": len(rows)},
							"pages_added": 1,
						},
					},
				},
			},
		}
	}
	storedObj := deepCloneDocMap(respObj)
	if ownerIdent != "" {
		storedObj["__owner_username"] = ownerIdent
	}
	if !keepOnComp {
		storedObj["__delete_on_get"] = true
	}
	s.esqlAsyncQueries[queryID] = storedObj
	s.mu.Unlock()

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		if fStr, ok := body["format"].(string); ok {
			format = strings.ToLower(strings.TrimSpace(fStr))
		}
	}
	if format == "csv" || format == "tsv" {
		contentType := "text/csv; charset=utf-8"
		var b strings.Builder
		cw := csv.NewWriter(&b)
		if format == "tsv" {
			contentType = "text/tab-separated-values; charset=utf-8"
			cw.Comma = '\t'
		} else if delim, okD := body["delimiter"].(string); okD && delim != "" {
			if runes := []rune(delim); len(runes) == 1 {
				cw.Comma = runes[0]
			}
		}
		_ = cw.Write(activeColOrder)
		for _, row := range rows {
			parts := make([]string, 0, len(activeColOrder))
			for _, c := range activeColOrder {
				if row[c] == nil {
					parts = append(parts, "")
				} else {
					parts = append(parts, fmt.Sprintf("%v", row[c]))
				}
			}
			_ = cw.Write(parts)
		}
		cw.Flush()
		ensureESCompatHeaders(w, r)
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(b.String()))
		return
	}
	if format == "txt" {
		sep := " | "
		contentType := "text/plain; charset=utf-8"
		var b strings.Builder
		b.WriteString(strings.Join(activeColOrder, sep) + "\n")
		for _, row := range rows {
			parts := make([]string, 0, len(activeColOrder))
			for _, c := range activeColOrder {
				if row[c] == nil {
					parts = append(parts, "")
				} else {
					parts = append(parts, fmt.Sprintf("%v", row[c]))
				}
			}
			b.WriteString(strings.Join(parts, sep) + "\n")
		}
		ensureESCompatHeaders(w, r)
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(b.String()))
		return
	}

	writeJSONWithRequest(w, r, http.StatusOK, respObj)
}

func extractSearchResponseHitItems(resp map[string]any) []map[string]any {
	if resp == nil {
		return nil
	}
	hitsOuter, ok := resp["hits"].(map[string]any)
	if !ok || hitsOuter == nil {
		return nil
	}
	switch arr := hitsOuter["hits"].(type) {
	case []map[string]any:
		return arr
	case []any:
		out := make([]map[string]any, 0, len(arr))
		for _, it := range arr {
			if m, okM := it.(map[string]any); okM && m != nil {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func extractHitSourceMap(hitItem map[string]any) map[string]any {
	if hitItem == nil {
		return nil
	}
	switch src := hitItem["_source"].(type) {
	case map[string]any:
		return deepCloneDocMap(src)
	case json.RawMessage:
		var m map[string]any
		if json.Unmarshal(src, &m) == nil && m != nil {
			return m
		}
	case []byte:
		var m map[string]any
		if json.Unmarshal(src, &m) == nil && m != nil {
			return m
		}
	}
	return nil
}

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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleTransform(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "_upgrade" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.RLock()
		noActionCnt := len(s.transforms)
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"acknowledged":       true,
			"needs_update":       0,
			"no_action":          noActionCnt,
			"updated":            0,
			"pending_transforms": []any{},
		})
		return
	}
	if id == "_node_stats" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
			"cluster_name": "apache-doris-search-cluster",
			"nodes": map[string]any{
				taskLocalNodeID: map[string]any{
					"transforms": map[string]any{},
				},
			},
		})
		return
	}
	if id == "_preview" {
		s.handleTransformPreview(w, r)
		return
	}
	if id == "_stats" {
		r.SetPathValue("id", "")
		s.handleTransformStats(w, r)
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: transform_id is missing;")
			return
		}
		if len(id) > 64 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Transform id [%s] is invalid: The id cannot contain more than 64 characters", id))
			return
		}
		if !validateTransformIDR65(id) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Transform id [%s] is invalid: id can contain lowercase alphanumeric (a-z and 0-9), hyphens or underscores; must start and end with alphanumeric", id))
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var body map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		if body == nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", "transform configuration body is required")
			return
		}
		if s.hasAuthConfiguredR68() {
			if rbacSt, rbacET, rbacER := s.checkTransformConfigRBACR81(r, body); rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}
		}
		if _, okVal := s.validateTransformConfigBodyR65(w, r, body, true, false); !okVal {
			return
		}
		s.mu.Lock()
		if s.transforms == nil {
			s.transforms = make(map[string]map[string]any)
		}
		if _, exists := s.transforms[id]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception",
				fmt.Sprintf("transform [%s] already exists", id))
			return
		}
		if len(s.transforms) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "transform store limit reached")
			return
		}
		nowMs := time.Now().UTC().UnixMilli()
		entry := normalizeTransformConfigR65(deepCloneDocMap(body))
		entry["id"] = id
		entry["version"] = "8.12.0"
		entry["create_time"] = nowMs
		entry["state"] = "stopped"
		entry["authorization"] = map[string]any{"roles": []string{"superuser"}}
		s.transforms[id] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		fromVal := 0
		if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
			if f, errF := strconv.Atoi(rawFrom); errF != nil || f < 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Param [from] must be a non-negative integer")
				return
			} else {
				fromVal = f
			}
		}
		hasSize := false
		sizeVal := 100
		if rawSize := strings.TrimSpace(r.URL.Query().Get("size")); rawSize != "" {
			sz, errS := strconv.Atoi(rawSize)
			if errS != nil || sz < 0 || sz > 1000 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Param [size] has a max acceptable value of [1000]")
				return
			}
			hasSize = true
			sizeVal = sz
		}
		allowNoMatch := true
		if r.URL.Query().Has("allow_no_match") {
			allowNoMatch = isTruthyBoolQueryParam(r, "allow_no_match")
		}
		s.mu.RLock()
		if id != "" && id != "*" && id != "_all" {
			for _, part := range strings.Split(id, ",") {
				part = strings.TrimSpace(part)
				if part == "" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") || part == "_all" {
					continue
				}
				if _, exists := s.transforms[part]; !exists && !allowNoMatch {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception",
						fmt.Sprintf("Transform with id [%s] could not be found", part))
					return
				}
				if _, exists := s.transforms[part]; !exists && !r.URL.Query().Has("allow_no_match") {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception",
						fmt.Sprintf("Transform with id [%s] could not be found", part))
					return
				}
			}
		}
		var names []string
		for k := range s.transforms {
			if id == "" || id == "*" || id == "_all" || matchMultiWildcardWithExclusions(id, k) {
				names = append(names, k)
			}
		}
		forExport := isTruthyBoolQueryParam(r, "for_export")
		excludeGenerated := isTruthyBoolQueryParam(r, "exclude_generated")
		sort.Strings(names)
		totalCount := len(names)
		startIdx := fromVal
		if startIdx > len(names) {
			startIdx = len(names)
		}
		endIdx := len(names)
		if hasSize && startIdx+sizeVal < endIdx {
			endIdx = startIdx + sizeVal
		}
		pagedNames := names[startIdx:endIdx]
		list := make([]any, 0, len(pagedNames))
		for _, k := range pagedNames {
			cp := normalizeTransformConfigR65(deepCloneDocMap(s.transforms[k]))
			delete(cp, "state")
			if cp["authorization"] == nil {
				cp["authorization"] = map[string]any{"roles": []string{"superuser"}}
			}
			if forExport || excludeGenerated {
				delete(cp, "create_time")
				delete(cp, "version")
				delete(cp, "authorization")
			}
			list = append(list, cp)
		}
		s.mu.RUnlock()
		if totalCount == 0 && id != "" && !allowNoMatch {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("No transform matched [%s]", id))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":      totalCount,
			"transforms": list,
		})

	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: transform_id is missing;")
			return
		}
		force := isTruthyBoolQueryParam(r, "force")
		s.mu.Lock()
		entry, exists := s.transforms[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if st, _ := entry["state"].(string); st == "started" && !force {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "status_exception",
				fmt.Sprintf("Cannot delete transform [%s] as the task is running; stop the transform first or use force=true", id))
			return
		}
		delete(s.transforms, id)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleTransformAction implements `_start`, `_stop`, `_stats`, `_preview` on transforms (F7).
func (s *Server) handleTransformAction(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(r.PathValue("action"))
	switch action {
	case "_stats", "stats":
		s.handleTransformStats(w, r)
	case "_preview", "preview":
		s.handleTransformPreview(w, r)
	case "_start", "start":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if r.URL != nil && r.URL.Query().Has("from") {
			rawFrom := strings.TrimSpace(r.URL.Query().Get("from"))
			if rawFrom == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Failed to parse date for [from]: []")
				return
			}
			if _, okTS := parseAnyTimestampMillis(rawFrom); !okTS {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse date for [from]: [%s]", rawFrom))
				return
			}
		}
		s.mu.RLock()
		var entryCopy map[string]any
		if entry := s.transforms[id]; entry != nil {
			entryCopy = deepCloneDocMap(entry)
		}
		var isStarted, hasSync bool
		var destPipeline string
		if entryCopy != nil {
			isStarted = entryCopy["state"] == "started"
			hasSync = entryCopy["sync"] != nil
			if dstM, okD := entryCopy["dest"].(map[string]any); okD && dstM != nil {
				destPipeline, _ = dstM["pipeline"].(string)
				destPipeline = strings.TrimSpace(destPipeline)
			}
		}
		_, pipelineExists := s.pipelines[destPipeline]
		s.mu.RUnlock()
		if entryCopy == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if s.hasAuthConfiguredR68() {
			if rbacSt, rbacET, rbacER := s.checkTransformConfigRBACR81(r, entryCopy); rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}
		}
		if r.URL != nil && r.URL.Query().Has("from") && !hasSync {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"[from] parameter is currently not supported for batch (non-continuous) transforms")
			return
		}
		if isStarted {
			writeESError(w, http.StatusConflict, "status_exception",
				fmt.Sprintf("Cannot start transform [%s] as it is already started", id))
			return
		}
		if destPipeline != "" && !pipelineExists {
			writeESError(w, http.StatusBadRequest, "validation_exception",
				fmt.Sprintf("Validation Failed: 1: Pipeline with id [%s] could not be found;", destPipeline))
			return
		}
		startCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
			httpReq: r,
			isES8:   s.isES8Mode(r),
		})
		if err := s.executeTransformStartRound58(startCtx, id); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})

	case "_stop", "stop":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if isTruthyBoolQueryParam(r, "force") && isTruthyBoolQueryParam(r, "wait_for_checkpoint") {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"cannot set both [force] and [wait_for_checkpoint] to true")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		allowNoMatch := isTruthyBoolQueryParam(r, "allow_no_match")
		s.mu.Lock()
		var matched int
		for k, entry := range s.transforms {
			if id == "" || id == "*" || id == "_all" || matchMultiWildcardWithExclusions(id, k) {
				entry["state"] = "stopped"
				matched++
			}
		}
		s.mu.Unlock()
		if matched == 0 && !allowNoMatch {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "_update", "update":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var body map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		if body == nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", "request body is required")
			return
		}
		s.mu.RLock()
		entrySnapshot, exists := s.transforms[id]
		var merged map[string]any
		var hadSyncNil bool
		if exists && entrySnapshot != nil {
			merged = deepCloneDocMap(entrySnapshot)
			hadSyncNil = entrySnapshot["sync"] == nil
		}
		s.mu.RUnlock()
		if !exists || entrySnapshot == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if _, hasPivot := body["pivot"]; hasPivot {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "transform [pivot] is immutable and cannot be updated")
			return
		}
		if newSync, hasSync := body["sync"]; hasSync && hadSyncNil && newSync != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Cannot change the current sync configuration of transform [%s] from [null] to [time]", id))
			return
		}
		for _, k := range []string{"description", "source", "dest", "frequency", "sync", "settings", "retention_policy", "_meta"} {
			if v, has := body[k]; has {
				merged[k] = v
			}
		}
		if _, okVal := s.validateTransformConfigBodyR65(w, r, merged, false, false); !okVal {
			return
		}
		if s.hasAuthConfiguredR68() {
			if rbacSt, rbacET, rbacER := s.checkTransformConfigRBACR81(r, merged); rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}
		}
		s.mu.Lock()
		entry, exists := s.transforms[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		for _, k := range []string{"description", "source", "dest", "frequency", "sync", "settings", "retention_policy", "_meta"} {
			if v, has := body[k]; has {
				entry[k] = v
			}
		}
		normalizeTransformConfigR65(entry)
		if entry["authorization"] == nil {
			entry["authorization"] = map[string]any{"roles": []string{"superuser"}}
		}
		resp := deepCloneDocMap(entry)
		delete(resp, "state")
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, resp)

	case "_reset", "reset":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		force := isTruthyBoolQueryParam(r, "force")
		s.mu.Lock()
		entry, exists := s.transforms[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if st, _ := entry["state"].(string); st == "started" && !force {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "status_exception",
				fmt.Sprintf("Cannot reset transform [%s] as the task is running; stop the transform first or use force=true", id))
			return
		}
		entryCopy := deepCloneDocMap(entry)
		destIdx := ""
		if dstM, okD := entry["dest"].(map[string]any); okD && dstM != nil {
			destIdx, _ = dstM["index"].(string)
		}
		s.mu.Unlock()
		if s.hasAuthConfiguredR68() {
			if rbacSt, rbacET, rbacER := s.checkTransformConfigRBACR81(r, entryCopy); rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}
			if destIdx != "" && !s.checkItemRBACR68(r, destIdx, []string{"delete_index", "manage"}) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/delete] is unauthorized for index [%s]", destIdx))
				return
			}
		}
		s.mu.Lock()
		entry, exists = s.transforms[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if st, _ := entry["state"].(string); st == "started" && !force {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "status_exception",
				fmt.Sprintf("Cannot reset transform [%s] as the task is running; stop the transform first or use force=true", id))
			return
		}
		entry["state"] = "stopped"
		delete(entry, "checkpoint")
		delete(entry, "pages_processed")
		delete(entry, "documents_processed")
		delete(entry, "documents_indexed")
		delete(entry, "trigger_count")
		s.mu.Unlock()
		if destIdx != "" {
			s.dropSingleIndexIfExistsR65(r.Context(), destIdx)
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "_schedule_now", "schedule_now":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if id == "_all" || id == "*" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"_schedule_now API does not support _all wildcard")
			return
		}
		s.mu.RLock()
		entry, exists := s.transforms[id]
		s.mu.RUnlock()
		if !exists || entry == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown transform action ["+action+"]")
	}
}

func (s *Server) handleTransformStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	allowNoMatch := s.isES8Mode(r)
	if r.URL != nil && r.URL.Query().Has("allow_no_match") {
		allowNoMatch = isTruthyBoolQueryParam(r, "allow_no_match")
	}
	fromVal := 0
	if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
		if f, errF := strconv.Atoi(rawFrom); errF != nil || f < 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Param [from] must be a non-negative integer")
			return
		} else {
			fromVal = f
		}
	}
	hasSize := false
	sizeVal := 100
	if rawSize := strings.TrimSpace(r.URL.Query().Get("size")); rawSize != "" {
		if sz, errS := strconv.Atoi(rawSize); errS != nil || sz < 0 || sz > 10000 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Param [size] has a max acceptable value of [10000]")
			return
		} else {
			hasSize = true
			sizeVal = sz
		}
	}
	s.mu.RLock()
	if id != "" && id != "*" && id != "_all" && !strings.ContainsAny(id, "*?,") && !strings.HasPrefix(id, "-") {
		if _, exists := s.transforms[id]; !exists && !allowNoMatch {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
	}
	var names []string
	for k := range s.transforms {
		if id == "" || id == "*" || id == "_all" || matchMultiWildcardWithExclusions(id, k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	totalCount := len(names)
	startIdx := fromVal
	if startIdx > len(names) {
		startIdx = len(names)
	}
	endIdx := len(names)
	if hasSize && startIdx+sizeVal < endIdx {
		endIdx = startIdx + sizeVal
	}
	pagedNames := names[startIdx:endIdx]
	nowMs := time.Now().UTC().UnixMilli()
	list := make([]any, 0, len(pagedNames))
	for _, k := range pagedNames {
		entry := s.transforms[k]
		state, _ := entry["state"].(string)
		if state == "" {
			state = "stopped"
		}
		pagesProc := int64(0)
		if v, ok := toFloat64(entry["pages_processed"]); ok {
			pagesProc = int64(v)
		}
		docsProc := int64(0)
		if v, ok := toFloat64(entry["documents_processed"]); ok {
			docsProc = int64(v)
		}
		docsIdx := int64(0)
		if v, ok := toFloat64(entry["documents_indexed"]); ok {
			docsIdx = int64(v)
		}
		trigCnt := int64(0)
		if v, ok := toFloat64(entry["trigger_count"]); ok && int64(v) > 0 {
			trigCnt = int64(v)
		}
		cpNum := int64(0)
		if trigCnt > 0 || pagesProc > 0 {
			cpNum = 1
		}
		expAvgDur := 0.0
		if trigCnt > 0 || pagesProc > 0 {
			expAvgDur = 1.0
		}
		list = append(list, map[string]any{
			"id":    k,
			"state": state,
			"health": map[string]any{
				"status": "green",
			},
			"node": map[string]any{
				"id":                "doris-fe-1",
				"name":              "doris-fe-1",
				"ephemeral_id":      "doris-ephemeral-1",
				"transport_address": "127.0.0.1:9300",
				"attributes":        map[string]any{},
			},
			"stats": map[string]any{
				"pages_processed":                        pagesProc,
				"documents_processed":                    docsProc,
				"documents_indexed":                      docsIdx,
				"documents_deleted":                      0,
				"trigger_count":                          trigCnt,
				"index_time_in_ms":                       0,
				"index_total":                            docsIdx,
				"index_failures":                         0,
				"search_time_in_ms":                      0,
				"search_total":                           trigCnt,
				"search_failures":                        0,
				"processing_time_in_ms":                  0,
				"processing_total":                       trigCnt,
				"delete_time_in_ms":                      0,
				"exponential_avg_checkpoint_duration_ms": expAvgDur,
				"exponential_avg_documents_indexed":      float64(docsIdx),
				"exponential_avg_documents_processed":    float64(docsProc),
			},
			"checkpointing": map[string]any{
				"last": map[string]any{
					"checkpoint":              cpNum,
					"timestamp_millis":        nowMs,
					"time_upper_bound_millis": nowMs,
				},
			},
		})
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":      totalCount,
		"transforms": list,
	})
}

func (s *Server) handleTransformPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	trimmed := bytes.TrimSpace(bodyBytes)
	var cfg map[string]any
	if len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, &cfg); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if id != "" && id != "_preview" {
		if len(cfg) > 0 {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
				"Please provide either a transform [id] or the config object but not both")
			return
		}
		s.mu.RLock()
		entry, exists := s.transforms[id]
		if exists && entry != nil {
			cfg = deepCloneDocMap(entry)
		}
		s.mu.RUnlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
	} else if len(cfg) == 0 {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
			"Please provide a transform [id] or the config object")
		return
	}
	if cfg == nil || cfg["source"] == nil || (cfg["pivot"] == nil && cfg["latest"] == nil) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			"transform preview requires [source] and either [pivot] or [latest]")
		return
	}
	if s.hasAuthConfiguredR68() {
		if srcMap, okSrc := cfg["source"].(map[string]any); okSrc && srcMap != nil {
			srcIdxs := extractTransformSourceIndices(srcMap)
			rawPat := strings.Join(srcIdxs, ",")
			resolvedSrc := s.resolveTargetIndices(rawPat)
			for _, si := range srcIdxs {
				if si != "" && !strings.ContainsAny(si, "*?") && si != "_all" && !strings.HasPrefix(si, "-") {
					if !s.checkItemRBACR68(r, s.resolveIndexName(si), []string{"read"}) {
						caller, _ := s.requestPrincipalIdentityR67(r)
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [indices:data/read/search] is unauthorized for user [%s] on indices [%s]", caller, si))
						return
					}
				}
			}
			if len(resolvedSrc) > 0 {
				if _, okAuth := s.filterAuthorizedTargetsForRequestR68(w, r, rawPat, resolvedSrc, []string{"read"}); !okAuth {
					return
				}
			}
		}
	}
	if _, okVal := s.validateTransformConfigBodyR65(w, r, cfg, false, true); !okVal {
		return
	}
	scriptRuntimeFields := make(map[string]bool)
	if srcMap, okSrc := cfg["source"].(map[string]any); okSrc && srcMap != nil {
		if rtMap, okRT := srcMap["runtime_mappings"].(map[string]any); okRT {
			for fn, rawF := range rtMap {
				if fm, okFM := rawF.(map[string]any); okFM && fm != nil && fm["script"] != nil {
					scriptRuntimeFields[fn] = true
				}
			}
		}
	}
	if len(scriptRuntimeFields) > 0 {
		if pivotCfg, okP := cfg["pivot"].(map[string]any); okP && pivotCfg != nil {
			if gbMap, okGB := pivotCfg["group_by"].(map[string]any); okGB && len(gbMap) > 0 {
				allRT := true
				for _, rawG := range gbMap {
					gm, _ := rawG.(map[string]any)
					foundField := false
					for _, rawSub := range gm {
						if sm, okS := rawSub.(map[string]any); okS && sm != nil {
							if fName, okF := sm["field"].(string); okF && fName != "" {
								foundField = true
								if !scriptRuntimeFields[fName] {
									allRT = false
								}
								break
							}
						}
					}
					if !foundField {
						allRT = false
					}
				}
				if allRT {
					emitESDeprecationWarningRound61(w, s, r, "all the group-by fields are script-based runtime fields, this transform might run slowly, please check your configuration.")
				}
			}
		}
		if syncCfg, okSy := cfg["sync"].(map[string]any); okSy && syncCfg != nil {
			if tm, okTM := syncCfg["time"].(map[string]any); okTM && tm != nil {
				if sf, okSF := tm["field"].(string); okSF && scriptRuntimeFields[sf] {
					emitESDeprecationWarningRound61(w, s, r, "sync time field is a script-based runtime field, this transform might run slowly, please check your configuration.")
				}
			}
		}
	}
	if srcMap, okSrc := cfg["source"].(map[string]any); okSrc && srcMap != nil {
		srcIdxs := extractTransformSourceIndices(srcMap)
		rawPat := strings.Join(srcIdxs, ",")
		resolvedSrc := s.resolveTargetIndices(rawPat)
		if len(resolvedSrc) == 0 && len(srcIdxs) > 0 && !hasExclusionOrWildcard(rawPat) {
			for _, si := range srcIdxs {
				resolvedSrc = append(resolvedSrc, s.resolveIndexName(si))
			}
		}
		if len(resolvedSrc) > 0 {
			if _, okAuth := s.filterAuthorizedTargetsForRequestR68(w, r, rawPat, resolvedSrc, []string{"read"}); !okAuth {
				return
			}
		}
	}
	previewCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{httpReq: r, isES8: s.isES8Mode(r)})
	matDocs, inferredProps, _, err := s.materializeTransformConfig(previewCtx, cfg)
	if err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	destPipeline := ""
	if dstMap, okD := cfg["dest"].(map[string]any); okD && dstMap != nil {
		if dp, okP := dstMap["pipeline"].(string); okP {
			destPipeline = strings.TrimSpace(dp)
		}
	}
	previewList := make([]any, 0, len(matDocs))
	for _, md := range matDocs {
		docMap := md.Source
		if destPipeline != "" && docMap != nil {
			if rawDoc, mErr := json.Marshal(docMap); mErr == nil {
				curRaw, _, _, _, dropped, _, _, pErr := s.applyEffectiveAndFinalPipelinesWithPrincipalR70("_preview", "", md.ID, destPipeline, "", "", rawDoc, securityPrincipalFromRequestR67(r))
				if pErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pErr.Error())
					return
				}
				if dropped {
					continue
				}
				var updated map[string]any
				dec := json.NewDecoder(bytes.NewReader(curRaw))
				dec.UseNumber()
				if dec.Decode(&updated) == nil && updated != nil {
					docMap = updated
				}
			}
		}
		previewList = append(previewList, docMap)
	}
	if inferredProps == nil {
		inferredProps = map[string]any{}
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"preview": previewList,
		"generated_dest_index": map[string]any{
			"mappings": map[string]any{"properties": inferredProps},
			"settings": map[string]any{"index": map[string]any{"number_of_shards": "1", "number_of_replicas": "0"}},
			"aliases":  map[string]any{},
		},
	})
}

// handleDanglingIndices implements `GET /_dangling`, `POST /_dangling/{index_uuid}`, `DELETE /_dangling/{index_uuid}` (F7).
func (s *Server) handleDanglingIndices(w http.ResponseWriter, r *http.Request) {
	uuid := strings.TrimSpace(r.PathValue("index_uuid"))
	if uuid == "" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.RLock()
		list := make([]any, 0, len(s.danglingIndices))
		for _, v := range s.danglingIndices {
			list = append(list, deepCloneDocMap(v))
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":           map[string]any{"total": 1, "successful": 1, "failed": 0},
			"cluster_name":     "apache-doris-search-cluster",
			"dangling_indices": list,
		})
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if !isTruthyBoolQueryParam(r, "accept_data_loss") {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			"Must set accept_data_loss to [true] in order to import or delete a dangling index")
		return
	}
	s.mu.Lock()
	entry, exists := s.danglingIndices[uuid]
	if !exists {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "index_not_found_exception",
			fmt.Sprintf("no such dangling index [%s]", uuid))
		return
	}
	idxName, _ := entry["index_name"].(string)
	delete(s.danglingIndices, uuid)
	s.mu.Unlock()
	if r.Method == http.MethodPost && idxName != "" {
		_ = s.ensureIndexSchema(r.Context(), idxName)
	}
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
}

var validAutoscalingRolesR65 = map[string]bool{
	"master":                true,
	"data":                  true,
	"data_content":          true,
	"data_hot":              true,
	"data_warm":             true,
	"data_cold":             true,
	"data_frozen":           true,
	"ingest":                true,
	"ml":                    true,
	"transform":             true,
	"remote_cluster_client": true,
	"voting_only":           true,
	"coordinating_only":     true,
}

var localNodeAutoscalingRolesR65 = map[string]bool{
	"master":                true,
	"data":                  true,
	"data_content":          true,
	"data_hot":              true,
	"data_warm":             true,
	"data_cold":             true,
	"data_frozen":           true,
	"ingest":                true,
	"ml":                    true,
	"transform":             true,
	"remote_cluster_client": true,
}

const maxFloatInt64ExclusiveR66 = 9223372036854775808.0

func saturatingMulInt64R66(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}

func parseNormalizedByteSizeFiniteR79(v any, allowMinusOne, roundResult, rejectBareFraction, allowSingleAndIEC bool) (int64, error) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) || tv < 0 || tv >= maxFloatInt64ExclusiveR66 {
			return 0, fmt.Errorf("byte size must be a finite non-negative int64")
		}
		return int64(tv), nil
	case int64:
		if tv < 0 {
			return 0, fmt.Errorf("byte size must be non-negative")
		}
		return tv, nil
	case int:
		if tv < 0 {
			return 0, fmt.Errorf("byte size must be non-negative")
		}
		return int64(tv), nil
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			if iv < 0 {
				return 0, fmt.Errorf("byte size must be non-negative")
			}
			return iv, nil
		}
		f, err := tv.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f >= maxFloatInt64ExclusiveR66 {
			return 0, fmt.Errorf("invalid byte size [%v]", v)
		}
		return int64(f), nil
	case string:
		s := strings.ToLower(strings.TrimSpace(tv))
		if s == "" {
			return 0, fmt.Errorf("empty byte size")
		}
		if allowMinusOne && s == "-1" {
			return -1, nil
		}
		type unitSpec struct {
			suffix string
			scale  int64
		}
		units := []unitSpec{
			{"pb", 1024 * 1024 * 1024 * 1024 * 1024},
			{"tb", 1024 * 1024 * 1024 * 1024},
			{"gb", 1024 * 1024 * 1024},
			{"mb", 1024 * 1024},
			{"kb", 1024},
			{"b", 1},
		}
		if allowSingleAndIEC {
			units = []unitSpec{
				{"pib", 1 << 50},
				{"pb", 1 << 50},
				{"tib", 1 << 40},
				{"gib", 1 << 30},
				{"mib", 1 << 20},
				{"kib", 1 << 10},
				{"tb", 1 << 40},
				{"gb", 1 << 30},
				{"mb", 1 << 20},
				{"kb", 1 << 10},
				{"b", 1},
				{"p", 1 << 50},
				{"t", 1 << 40},
				{"g", 1 << 30},
				{"m", 1 << 20},
				{"k", 1 << 10},
			}
		}
		mult := int64(1)
		numStr := s
		matchedUnit := false
		for _, suf := range units {
			if strings.HasSuffix(s, suf.suffix) {
				numStr = strings.TrimSpace(strings.TrimSuffix(s, suf.suffix))
				mult = suf.scale
				matchedUnit = true
				break
			}
		}
		f, err := strconv.ParseFloat(numStr, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
			return 0, fmt.Errorf("failed to parse byte size [%s]", tv)
		}
		if rejectBareFraction && (!matchedUnit || mult == 1) && math.Trunc(f) != f {
			return 0, fmt.Errorf("illegal_argument_exception: fractional bytes cannot be represented: [%s]", s)
		}
		prod := f * float64(mult)
		if roundResult {
			prod = math.Round(prod)
		}
		if math.IsNaN(prod) || math.IsInf(prod, 0) || prod < 0 || prod >= maxFloatInt64ExclusiveR66 || (rejectBareFraction && f > 0 && prod < 1) {
			return 0, fmt.Errorf("byte size [%s] exceeds int64 range", tv)
		}
		return int64(prod), nil
	default:
		return 0, fmt.Errorf("invalid byte size [%v]", v)
	}
}

func parseAutoscalingByteSizeR65(v any) (int64, error) {
	return parseNormalizedByteSizeFiniteR79(v, false, false, false, false)
}

func formatAutoscalingBytesR65(b int64) string {
	if b >= 1024 {
		tenths := (b * 10) / 1024
		return fmt.Sprintf("%.1fkb", float64(tenths)/10.0)
	}
	return fmt.Sprintf("%db", b)
}

func validateAutoscalingDecidersR65(deciders map[string]any) error {
	for decName, rawCfg := range deciders {
		switch decName {
		case "fixed":
			cfgMap, ok := rawCfg.(map[string]any)
			if !ok {
				return fmt.Errorf("decider [fixed] must be an object")
			}
			for settingKey, settingVal := range cfgMap {
				switch settingKey {
				case "storage", "memory":
					if _, err := parseAutoscalingByteSizeR65(settingVal); err != nil {
						return err
					}
				case "processors", "nodes":
					if fv, okF := toFloat64(settingVal); !okF || math.IsNaN(fv) || math.IsInf(fv, 0) || fv < 0 {
						return fmt.Errorf("decider setting [%s] must be a non-negative number", settingKey)
					}
				default:
					return fmt.Errorf("unknown decider setting [%s] on decider [fixed]", settingKey)
				}
			}
		case "reactive_frozen_search", "proactive_storage", "frozen_cache":
			if _, ok := rawCfg.(map[string]any); !ok {
				return fmt.Errorf("decider [%s] must be an object", decName)
			}
		default:
			return fmt.Errorf("unknown autoscaling decider [%s]", decName)
		}
	}
	return nil
}

// handleAutoscaling implements `PUT/GET/DELETE /_autoscaling/policy/{name}`, `GET /_autoscaling/policy`, `GET /_autoscaling/capacity` (F7).
func (s *Server) handleAutoscaling(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(r.PathValue("action"))
	name := strings.TrimSpace(r.PathValue("name"))
	if action == "capacity" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.RLock()
		policiesCap := make(map[string]any, len(s.autoscalingPolicies))
		for k, pol := range s.autoscalingPolicies {
			rolesMatchNode := false
			if rolesList, okR := pol["roles"].([]any); okR {
				for _, rr := range rolesList {
					if localNodeAutoscalingRolesR65[strings.TrimSpace(fmt.Sprintf("%v", rr))] {
						rolesMatchNode = true
						break
					}
				}
			}
			nodeStorage := int64(1073741824)
			nodeMemory := int64(1073741824)
			curNodes := []any{}
			curNodeRes := map[string]any{"storage": int64(0), "memory": int64(0)}
			curTotalRes := map[string]any{"storage": int64(0), "memory": int64(0)}
			if rolesMatchNode {
				curNodes = []any{map[string]any{"name": "doris-fe-1"}}
				curNodeRes = map[string]any{"storage": nodeStorage, "memory": nodeMemory}
				curTotalRes = map[string]any{"storage": nodeStorage, "memory": nodeMemory}
			}
			reqNodeRes := map[string]any{"storage": int64(0), "memory": int64(0)}
			reqTotalRes := map[string]any{"storage": int64(0), "memory": int64(0)}
			decidersCap := map[string]any{}

			if decs, okD := pol["deciders"].(map[string]any); okD && decs != nil {
				if fixedCfg, okF := decs["fixed"].(map[string]any); okF && fixedCfg != nil {
					var fStorage, fMemory int64
					if sv, hasS := fixedCfg["storage"]; hasS && sv != nil {
						fStorage, _ = parseAutoscalingByteSizeR65(sv)
					}
					if mv, hasM := fixedCfg["memory"]; hasM && mv != nil {
						fMemory, _ = parseAutoscalingByteSizeR65(mv)
					}
					fNodes := int64(1)
					if nv, hasN := fixedCfg["nodes"]; hasN && nv != nil {
						if nParsed, okN := toInt64(nv); okN && nParsed >= 0 {
							fNodes = nParsed
						}
					}
					fNodeMap := map[string]any{"storage": fStorage, "memory": fMemory}
					totalStorage := saturatingMulInt64R66(fStorage, fNodes)
					totalMemory := saturatingMulInt64R66(fMemory, fNodes)
					fTotalMap := map[string]any{"storage": totalStorage, "memory": totalMemory}
					reqNodeMap := map[string]any{"storage": fStorage, "memory": fMemory}
					reqTotalMap := map[string]any{"storage": totalStorage, "memory": totalMemory}
					procSummary := "null"
					if pv, hasP := fixedCfg["processors"]; hasP && pv != nil {
						if pFloat, okP := toFloat64(pv); okP && !math.IsNaN(pFloat) && !math.IsInf(pFloat, 0) && pFloat >= 0 {
							pVal := pv
							if pFloat < maxFloatInt64ExclusiveR66 && pFloat == float64(int64(pFloat)) {
								pVal = int64(pFloat)
							}
							fNodeMap["processors"] = pVal
							pTot := pFloat * float64(fNodes)
							if !math.IsNaN(pTot) && !math.IsInf(pTot, 0) {
								fTotalMap["processors"] = pTot
								if pTot >= 0 && pTot < maxFloatInt64ExclusiveR66 && pTot == float64(int64(pTot)) {
									fTotalMap["processors"] = int64(pTot)
								}
							}
							reqNodeMap["processors"] = pVal
							reqTotalMap["processors"] = fTotalMap["processors"]
							curNodeRes["processors"] = int64(0)
							curTotalRes["processors"] = int64(0)
							if rolesMatchNode {
								curNodeRes["processors"] = int64(1)
								curTotalRes["processors"] = int64(1)
							}
							procSummary = fmt.Sprintf("%.1f", pFloat)
						}
					}
					reqNodeRes = reqNodeMap
					reqTotalRes = reqTotalMap
					decidersCap["fixed"] = map[string]any{
						"required_capacity": map[string]any{
							"node":  fNodeMap,
							"total": fTotalMap,
						},
						"reason_summary": fmt.Sprintf("fixed storage [%s] memory [%s] processors [%s] nodes [%d]",
							formatAutoscalingBytesR65(fStorage), formatAutoscalingBytesR65(fMemory), procSummary, fNodes),
					}
				}
			}

			policiesCap[k] = map[string]any{
				"required_capacity": map[string]any{
					"node":  reqNodeRes,
					"total": reqTotalRes,
				},
				"current_capacity": map[string]any{
					"node":  curNodeRes,
					"total": curTotalRes,
				},
				"current_nodes": curNodes,
				"deciders":      decidersCap,
			}
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"policies": policiesCap,
		})
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if name == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var body map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		if len(body) == 0 {
			writeESError(w, http.StatusBadRequest, "parse_exception", "autoscaling policy body is required")
			return
		}
		decRaw := body["deciders"]
		if decRaw == nil && body["policy"] != nil {
			decRaw = body["policy"]
		}
		var hasRolesField bool
		var roles []any
		if rawR, present := body["roles"]; present {
			hasRolesField = true
			rl, okR := rawR.([]any)
			if !okR {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[roles] must be an array")
				return
			}
			for _, rr := range rl {
				roleStr := strings.TrimSpace(fmt.Sprintf("%v", rr))
				if !validAutoscalingRolesR65[roleStr] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("unknown node role [%s] in autoscaling policy", roleStr))
					return
				}
			}
			roles = rl
		}
		var hasDecidersField bool
		var deciders map[string]any
		if decRaw != nil {
			hasDecidersField = true
			dm, okD := decRaw.(map[string]any)
			if !okD || dm == nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[deciders] must be an object")
				return
			}
			if err := validateAutoscalingDecidersR65(dm); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			deciders = dm
		}
		if !hasRolesField && !hasDecidersField {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "autoscaling policy must specify [roles] or [deciders]")
			return
		}
		s.mu.Lock()
		if s.autoscalingPolicies == nil {
			s.autoscalingPolicies = make(map[string]map[string]any)
		}
		existing := s.autoscalingPolicies[name]
		if existing == nil && hasRolesField && len(roles) == 0 && (!hasDecidersField || len(deciders) == 0) {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "autoscaling policy must specify non-empty [roles] or [deciders]")
			return
		}
		if existing == nil && len(s.autoscalingPolicies) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "autoscaling policy store limit reached")
			return
		}
		if existing == nil {
			existing = map[string]any{"roles": []any{}, "deciders": map[string]any{}}
		} else {
			existing = deepCloneDocMap(existing)
		}
		if hasRolesField {
			existing["roles"] = roles
		}
		if hasDecidersField {
			existing["deciders"] = deciders
		}
		s.autoscalingPolicies[name] = existing
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		if name != "" && name != "*" && name != "_all" {
			entry, exists := s.autoscalingPolicies[name]
			if !exists {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception",
					fmt.Sprintf("autoscaling policy with name [%s] does not exist", name))
				return
			}
			cp := deepCloneDocMap(entry)
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, cp)
			return
		}
		out := make(map[string]any, len(s.autoscalingPolicies))
		for k, v := range s.autoscalingPolicies {
			out[k] = deepCloneDocMap(v)
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policies": out})

	case http.MethodDelete:
		if name == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
			return
		}
		s.mu.Lock()
		if strings.ContainsAny(name, "*?") {
			for k := range s.autoscalingPolicies {
				if matchMultiWildcardWithExclusions(name, k) {
					delete(s.autoscalingPolicies, k)
				}
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			return
		}
		if _, exists := s.autoscalingPolicies[name]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("autoscaling policy with name [%s] does not exist", name))
			return
		}
		delete(s.autoscalingPolicies, name)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func parseFromSizePagination(r *http.Request, defaultSize int) (int, int) {
	from := 0
	size := defaultSize
	if r != nil && r.URL != nil {
		if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
			if v, err := strconv.Atoi(rawFrom); err == nil && v >= 0 {
				from = v
			}
		}
		if rawSize := strings.TrimSpace(r.URL.Query().Get("size")); rawSize != "" {
			if v, err := strconv.Atoi(rawSize); err == nil && v >= 0 {
				size = v
			}
		}
	}
	return from, size
}

func parseStrictSynonymsPaginationRound61(r *http.Request, defaultSize int) (int, int, error) {
	from := 0
	size := defaultSize
	if r != nil && r.URL != nil {
		q := r.URL.Query()
		if q.Has("from") {
			rawFrom := strings.TrimSpace(q.Get("from"))
			v, err := strconv.Atoi(rawFrom)
			if err != nil || v < 0 || v > 10000 {
				return 0, 0, fmt.Errorf("[from] must be an integer between [0] and [10000], got [%s]", rawFrom)
			}
			from = v
		}
		if q.Has("size") {
			rawSize := strings.TrimSpace(q.Get("size"))
			v, err := strconv.Atoi(rawSize)
			if err != nil || v < 0 || v > 10000 {
				return 0, 0, fmt.Errorf("[size] must be an integer between [0] and [10000], got [%s]", rawSize)
			}
			size = v
		}
	}
	return from, size, nil
}

// handleSynonyms implements the Elasticsearch 8.x Synonyms Management API (`/_synonyms` and `/_synonyms/{id}/*`) (F2).
func (s *Server) handleSynonyms(w http.ResponseWriter, r *http.Request, segs []string) {
	switch len(segs) {
	case 1:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		from, size, pErr := parseStrictSynonymsPaginationRound61(r, 10000)
		if pErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pErr.Error())
			return
		}
		s.mu.RLock()
		setIDs := make([]string, 0, len(s.synonymSets))
		for id := range s.synonymSets {
			setIDs = append(setIDs, id)
		}
		sort.Strings(setIDs)
		total := len(setIDs)
		results := make([]any, 0)
		for i := from; i < total && len(results) < size; i++ {
			id := setIDs[i]
			results = append(results, map[string]any{
				"synonyms_set": id,
				"count":        len(s.synonymSets[id]),
			})
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"count":   total,
			"results": results,
		})

	case 2:
		setID := strings.TrimSpace(segs[1])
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
			rawVal, hasProp := body["synonyms_set"]
			if !hasProp || rawVal == nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[synonyms_set] required property is missing")
				return
			}
			rawRules, ok := rawVal.([]any)
			if !ok {
				writeESError(w, http.StatusBadRequest, "parse_exception", "[synonyms_set] must be an array")
				return
			}
			seenIDs := make(map[string]bool, len(rawRules))
			rules := make([]map[string]any, 0, len(rawRules))
			if len(rawRules) > maxAdminStoreEntriesR67 {
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "maximum number of synonym rules in set exceeded")
				return
			}
			for idx, item := range rawRules {
				rm, ok := item.(map[string]any)
				if !ok || rm == nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", "synonym rule must be an object")
					return
				}
				for rk := range rm {
					if rk != "id" && rk != "synonyms" {
						writeESError(w, http.StatusBadRequest, "parse_exception", fmt.Sprintf("unknown field [%s] in synonym rule", rk))
						return
					}
				}
				synStr, okSyn := rm["synonyms"].(string)
				if !okSyn || strings.TrimSpace(synStr) == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[synonyms] field can't be empty")
					return
				}
				if vErr := validateSynonymRuleString(synStr); vErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", vErr.Error())
					return
				}
				ruleID, _ := rm["id"].(string)
				ruleID = strings.TrimSpace(ruleID)
				if ruleID == "" {
					ruleID = fmt.Sprintf("rule-%d", idx)
				}
				if seenIDs[ruleID] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("duplicate synonym rule id [%s]", ruleID))
					return
				}
				seenIDs[ruleID] = true
				rules = append(rules, map[string]any{
					"id":       ruleID,
					"synonyms": synStr,
				})
			}
			s.mu.Lock()
			if s.synonymSets == nil {
				s.synonymSets = make(map[string][]map[string]any)
			}
			_, existed := s.synonymSets[setID]
			s.synonymSets[setID] = rules
			evictFIFOSliceEntriesLockedR69(s.synonymSets, maxAdminStoreEntriesR67)
			reloadDetails := s.buildSynonymReloadPayloadRound61Locked(setID)
			s.adjustSynonymReloadShardsLockedRound63(setID, reloadDetails)
			rulesSnap := make([]map[string]any, 0, len(s.synonymSets[setID]))
			for _, rm := range s.synonymSets[setID] {
				rulesSnap = append(rulesSnap, deepCloneDocMap(rm))
			}
			s.mu.Unlock()
			s.persistSynonymSetCatalogR73(r.Context(), setID, rulesSnap)
			resStr := "created"
			if existed {
				resStr = "updated"
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"result":                   resStr,
				"reload_analyzers_details": reloadDetails,
			})

		case http.MethodGet, http.MethodHead:
			from, size, pErr := parseStrictSynonymsPaginationRound61(r, 10000)
			if pErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pErr.Error())
				return
			}
			s.mu.RLock()
			rules, exists := s.synonymSets[setID]
			if !exists {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			sortedRules := sortSynonymRulesByIDRound63(rules)
			total := len(sortedRules)
			page := make([]any, 0)
			for i := from; i < total && len(page) < size; i++ {
				page = append(page, deepCloneDocMap(sortedRules[i]))
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"count":        total,
				"synonyms_set": page,
			})

		case http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.synonymSets[setID]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			if inUse := s.findIndicesUsingSynonymSetLocked(setID); len(inUse) > 0 {
				usedIdxNames := make([]string, 0, len(inUse))
				for _, m := range inUse {
					if idxStr, ok := m["index"].(string); ok && idxStr != "" {
						usedIdxNames = append(usedIdxNames, idxStr)
					}
				}
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("synonyms set [%s] cannot be deleted as it is used in the following indices: %s", setID, strings.Join(usedIdxNames, ", ")))
				return
			}
			delete(s.synonymSets, setID)
			s.mu.Unlock()
			s.deleteSynonymSetCatalogR73(r.Context(), setID)
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case 3:
		setID := strings.TrimSpace(segs[1])
		sub := strings.TrimSpace(segs[2])
		if sub == "_reload" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.RLock()
			_, exists := s.synonymSets[setID]
			var reloadDetails map[string]any
			if exists {
				reloadDetails = s.buildSynonymReloadPayloadRound61Locked(setID)
				s.adjustSynonymReloadShardsLockedRound63(setID, reloadDetails)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"_shards":                  reloadDetails["_shards"],
				"reload_details":           reloadDetails["reload_details"],
				"reload_analyzers_details": reloadDetails,
			})
			return
		}
		ruleID := sub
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
			for rk := range body {
				if rk != "id" && rk != "synonyms" {
					writeESError(w, http.StatusBadRequest, "parse_exception", fmt.Sprintf("unknown field [%s] in synonym rule", rk))
					return
				}
			}
			if bodyID, hasID := body["id"].(string); hasID && strings.TrimSpace(bodyID) != "" && strings.TrimSpace(bodyID) != ruleID {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("synonym rule id [%s] in body does not match url rule id [%s]", bodyID, ruleID))
				return
			}
			synStr, okSyn := body["synonyms"].(string)
			if !okSyn || strings.TrimSpace(synStr) == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[synonyms] field can't be empty")
				return
			}
			if vErr := validateSynonymRuleString(synStr); vErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", vErr.Error())
				return
			}
			s.mu.Lock()
			rules, exists := s.synonymSets[setID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			resStr := "created"
			foundIdx := -1
			for idx, rm := range rules {
				if rm["id"] == ruleID {
					foundIdx = idx
					break
				}
			}
			newRule := map[string]any{"id": ruleID, "synonyms": synStr}
			if foundIdx >= 0 {
				rules[foundIdx] = newRule
				resStr = "updated"
			} else {
				if len(rules) >= maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "maximum number of synonym rules in set exceeded")
					return
				}
				rules = append(rules, newRule)
			}
			s.synonymSets[setID] = rules
			reloadDetails := s.buildSynonymReloadPayloadRound61Locked(setID)
			s.adjustSynonymReloadShardsLockedRound63(setID, reloadDetails)
			rulesSnap := make([]map[string]any, 0, len(rules))
			for _, rm := range rules {
				rulesSnap = append(rulesSnap, deepCloneDocMap(rm))
			}
			s.mu.Unlock()
			s.persistSynonymSetCatalogR73(r.Context(), setID, rulesSnap)
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"result":                   resStr,
				"reload_analyzers_details": reloadDetails,
			})

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			rules, exists := s.synonymSets[setID]
			var found map[string]any
			if exists {
				for _, rm := range rules {
					if rm["id"] == ruleID {
						found = deepCloneDocMap(rm)
						break
					}
				}
			}
			s.mu.RUnlock()
			if !exists {
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			if found == nil {
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonym rule [%s] not found in synonyms set [%s]", ruleID, setID))
				return
			}
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, found)

		case http.MethodDelete:
			s.mu.Lock()
			rules, exists := s.synonymSets[setID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			foundIdx := -1
			for idx, rm := range rules {
				if rm["id"] == ruleID {
					foundIdx = idx
					break
				}
			}
			if foundIdx < 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonym rule [%s] not found in synonyms set [%s]", ruleID, setID))
				return
			}
			updatedRules := append(rules[:foundIdx], rules[foundIdx+1:]...)
			s.synonymSets[setID] = updatedRules
			reloadDetails := s.buildSynonymReloadPayloadRound61Locked(setID)
			s.adjustSynonymReloadShardsLockedRound63(setID, reloadDetails)
			rulesSnap := append([]map[string]any(nil), updatedRules...)
			s.mu.Unlock()
			s.persistSynonymSetCatalogR73(r.Context(), setID, rulesSnap)
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"result":                   "deleted",
				"reload_analyzers_details": reloadDetails,
			})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func validateSingleQueryRule(rm map[string]any) error {
	if rm == nil {
		return fmt.Errorf("rule must be an object")
	}
	ruleID, _ := rm["rule_id"].(string)
	if strings.TrimSpace(ruleID) == "" {
		return fmt.Errorf("[rule_id] required property is missing")
	}
	ruleType, _ := rm["type"].(string)
	switch ruleType {
	case "pinned", "exclude":
	default:
		return fmt.Errorf("unsupported query rule type [%s], must be [pinned] or [exclude]", ruleType)
	}
	criteria, ok := normalizeSingleOrSliceObjectsR68(rm["criteria"])
	if !ok || len(criteria) == 0 {
		return fmt.Errorf("[criteria] must be a non-empty array")
	}
	rm["criteria"] = criteria
	for _, cAny := range criteria {
		cm, ok := cAny.(map[string]any)
		if !ok || cm == nil {
			return fmt.Errorf("criterion must be an object")
		}
		cType, _ := cm["type"].(string)
		switch cType {
		case "always":
		case "exact", "contains", "prefix", "suffix", "fuzzy", "lt", "lte", "gt", "gte":
			meta, _ := cm["metadata"].(string)
			if strings.TrimSpace(meta) == "" {
				return fmt.Errorf("criterion [metadata] is required for type [%s]", cType)
			}
			vals, ok := cm["values"].([]any)
			if !ok || len(vals) == 0 {
				return fmt.Errorf("criterion [values] must be a non-empty array for type [%s]", cType)
			}
		default:
			return fmt.Errorf("unsupported criterion type [%s]", cType)
		}
	}
	actions, ok := rm["actions"].(map[string]any)
	if !ok || actions == nil {
		return fmt.Errorf("[actions] required property is missing")
	}
	ids, hasIDs := actions["ids"].([]any)
	docs, hasDocs := actions["docs"].([]any)
	if (!hasIDs || len(ids) == 0) && (!hasDocs || len(docs) == 0) {
		return fmt.Errorf("actions must specify non-empty [ids] or [docs]")
	}
	return nil
}

func queryRuleLevenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			del := prev[j] + 1
			ins := cur[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			cur[j] = m
		}
		copy(prev, cur)
	}
	return prev[lb]
}

func ruleMatchesCriteria(rm map[string]any, matchCriteria map[string]any) bool {
	criteria, _ := rm["criteria"].([]any)
	if len(criteria) == 0 {
		return false
	}
	for _, cAny := range criteria {
		cm, ok := cAny.(map[string]any)
		if !ok || cm == nil {
			return false
		}
		cType, _ := cm["type"].(string)
		if cType == "always" {
			continue
		}
		meta, _ := cm["metadata"].(string)
		candVal, exists := matchCriteria[meta]
		if !exists || candVal == nil {
			return false
		}
		candStr := fmt.Sprintf("%v", candVal)
		candLower := strings.ToLower(candStr)
		candNum, candIsNum := ingestNumericFloat64(candVal)
		vals, _ := cm["values"].([]any)
		matchedAnyVal := false
		for _, v := range vals {
			vStr := fmt.Sprintf("%v", v)
			vLower := strings.ToLower(vStr)
			switch cType {
			case "exact":
				if candStr == vStr || (candIsNum && ingestValuesEqual(candVal, v)) {
					matchedAnyVal = true
				}
			case "contains":
				if strings.Contains(candLower, vLower) {
					matchedAnyVal = true
				}
			case "prefix":
				if strings.HasPrefix(candLower, vLower) {
					matchedAnyVal = true
				}
			case "suffix":
				if strings.HasSuffix(candLower, vLower) {
					matchedAnyVal = true
				}
			case "fuzzy":
				maxDist := 2
				if len(vLower) <= 2 {
					maxDist = 0
				} else if len(vLower) <= 5 {
					maxDist = 1
				}
				if queryRuleLevenshtein(candLower, vLower) <= maxDist {
					matchedAnyVal = true
				} else {
					for _, tok := range strings.Fields(candLower) {
						if queryRuleLevenshtein(tok, vLower) <= maxDist {
							matchedAnyVal = true
							break
						}
					}
				}
			case "lt", "lte", "gt", "gte":
				if vNum, vIsNum := ingestNumericFloat64(v); candIsNum && vIsNum {
					switch cType {
					case "lt":
						matchedAnyVal = candNum < vNum
					case "lte":
						matchedAnyVal = candNum <= vNum
					case "gt":
						matchedAnyVal = candNum > vNum
					case "gte":
						matchedAnyVal = candNum >= vNum
					}
				} else {
					switch cType {
					case "lt":
						matchedAnyVal = candStr < vStr
					case "lte":
						matchedAnyVal = candStr <= vStr
					case "gt":
						matchedAnyVal = candStr > vStr
					case "gte":
						matchedAnyVal = candStr >= vStr
					}
				}
			}
			if matchedAnyVal {
				break
			}
		}
		if !matchedAnyVal {
			return false
		}
	}
	return true
}

// handleQueryRules implements the Elasticsearch 8.x Query Rules Management API (`/_query_rules` and `/_query_rules/{ruleset_id}/*`) (F3).
func (s *Server) handleQueryRules(w http.ResponseWriter, r *http.Request, segs []string) {
	switch len(segs) {
	case 1:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		from, size := parseFromSizePagination(r, 1000)
		s.mu.RLock()
		ids := make([]string, 0, len(s.queryRulesets))
		for id := range s.queryRulesets {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		total := len(ids)
		results := make([]any, 0)
		for i := from; i < total && len(results) < size; i++ {
			id := ids[i]
			rules := s.queryRulesets[id]
			criteriaCounts := make(map[string]int)
			for _, rm := range rules {
				if crits, ok := rm["criteria"].([]any); ok {
					for _, ci := range crits {
						if cm, ok := ci.(map[string]any); ok {
							if ct, _ := cm["type"].(string); ct != "" {
								criteriaCounts[ct]++
							}
						}
					}
				}
			}
			results = append(results, map[string]any{
				"ruleset_id":                 id,
				"rule_total_count":           len(rules),
				"rule_criteria_types_counts": criteriaCounts,
			})
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   total,
			"results": results,
		})

	case 2:
		rulesetID := strings.TrimSpace(segs[1])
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
			rawRules, ok := normalizeSingleOrSliceObjectsR68(body["rules"])
			if !ok || len(rawRules) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[rules] required property is missing or empty")
				return
			}
			if len(rawRules) > maxAdminStoreEntriesR67 {
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "maximum number of query rules in ruleset exceeded")
				return
			}
			seenIDs := make(map[string]bool, len(rawRules))
			rules := make([]map[string]any, 0, len(rawRules))
			for _, item := range rawRules {
				rm, _ := item.(map[string]any)
				if err := validateSingleQueryRule(rm); err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				rid, _ := rm["rule_id"].(string)
				if seenIDs[rid] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("duplicate rule_id [%s]", rid))
					return
				}
				seenIDs[rid] = true
				rules = append(rules, deepCloneDocMap(rm))
			}
			sortQueryRulesByPriorityR68(rules)
			s.mu.Lock()
			if s.queryRulesets == nil {
				s.queryRulesets = make(map[string][]map[string]any)
			}
			_, existed := s.queryRulesets[rulesetID]
			s.queryRulesets[rulesetID] = rules
			evictFIFOSliceEntriesLockedR69(s.queryRulesets, maxAdminStoreEntriesR67)
			rulesSnap := make([]map[string]any, 0, len(s.queryRulesets[rulesetID]))
			for _, rm := range s.queryRulesets[rulesetID] {
				rulesSnap = append(rulesSnap, deepCloneDocMap(rm))
			}
			s.mu.Unlock()
			s.persistQueryRulesetCatalogR73(r.Context(), rulesetID, rulesSnap)
			if existed {
				writeJSON(w, http.StatusOK, map[string]any{"result": "updated"})
			} else {
				writeJSON(w, http.StatusCreated, map[string]any{"result": "created"})
			}

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			rules, exists := s.queryRulesets[rulesetID]
			if !exists {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", rulesetID))
				return
			}
			cloned := make([]any, 0, len(rules))
			for _, rm := range rules {
				cloned = append(cloned, deepCloneDocMap(rm))
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ruleset_id": rulesetID,
				"rules":      cloned,
			})

		case http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.queryRulesets[rulesetID]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", rulesetID))
				return
			}
			delete(s.queryRulesets, rulesetID)
			s.mu.Unlock()
			s.deleteQueryRulesetCatalogR73(r.Context(), rulesetID)
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case 3:
		rulesetID := strings.TrimSpace(segs[1])
		action := strings.TrimSpace(segs[2])
		if action != "_test" {
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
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
		matchCriteria, _ := body["match_criteria"].(map[string]any)
		if matchCriteria == nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[match_criteria] is required")
			return
		}
		s.mu.RLock()
		rules, exists := s.queryRulesets[rulesetID]
		if !exists {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", rulesetID))
			return
		}
		matched := make([]any, 0)
		for _, rm := range rules {
			if ruleMatchesCriteria(rm, matchCriteria) {
				matched = append(matched, map[string]any{
					"rule_id": rm["rule_id"],
					"type":    rm["type"],
					"actions": deepCloneIngestValue(rm["actions"]),
				})
			}
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"matched_rules": matched,
		})

	case 4:
		rulesetID := strings.TrimSpace(segs[1])
		if segs[2] != "_rule" {
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
		ruleID := strings.TrimSpace(segs[3])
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
			if body == nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "rule body is required")
				return
			}
			if bodyRuleID, _ := body["rule_id"].(string); strings.TrimSpace(bodyRuleID) != "" && bodyRuleID != ruleID {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "rule_id in body does not match URL")
				return
			}
			body["rule_id"] = ruleID
			if err := validateSingleQueryRule(body); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			s.mu.Lock()
			if s.queryRulesets == nil {
				s.queryRulesets = make(map[string][]map[string]any)
			}
			rules := s.queryRulesets[rulesetID]
			foundIdx := -1
			for idx, rm := range rules {
				if rm["rule_id"] == ruleID {
					foundIdx = idx
					break
				}
			}
			cloned := deepCloneDocMap(body)
			if foundIdx >= 0 {
				rules[foundIdx] = cloned
				sortQueryRulesByPriorityR68(rules)
				s.queryRulesets[rulesetID] = rules
				rulesSnap := append([]map[string]any(nil), rules...)
				s.mu.Unlock()
				s.persistQueryRulesetCatalogR73(r.Context(), rulesetID, rulesSnap)
				writeJSON(w, http.StatusOK, map[string]any{"result": "updated"})
			} else {
				if _, existsRS := s.queryRulesets[rulesetID]; !existsRS && len(s.queryRulesets) >= maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "query ruleset store limit reached")
					return
				}
				if len(rules) >= maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "query ruleset rule limit reached")
					return
				}
				rules = append(rules, cloned)
				sortQueryRulesByPriorityR68(rules)
				s.queryRulesets[rulesetID] = rules
				rulesSnap := append([]map[string]any(nil), rules...)
				s.mu.Unlock()
				s.persistQueryRulesetCatalogR73(r.Context(), rulesetID, rulesSnap)
				writeJSON(w, http.StatusCreated, map[string]any{"result": "created"})
			}

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			rules, exists := s.queryRulesets[rulesetID]
			var found map[string]any
			if exists {
				for _, rm := range rules {
					if rm["rule_id"] == ruleID {
						found = deepCloneDocMap(rm)
						break
					}
				}
			}
			s.mu.RUnlock()
			if found == nil {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("rule [%s] not found in ruleset [%s]", ruleID, rulesetID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, found)

		case http.MethodDelete:
			s.mu.Lock()
			rules, exists := s.queryRulesets[rulesetID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", rulesetID))
				return
			}
			foundIdx := -1
			for idx, rm := range rules {
				if rm["rule_id"] == ruleID {
					foundIdx = idx
					break
				}
			}
			if foundIdx < 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("rule [%s] not found in ruleset [%s]", ruleID, rulesetID))
				return
			}
			remaining := append(rules[:foundIdx], rules[foundIdx+1:]...)
			var rulesSnap []map[string]any
			deletedRuleset := len(remaining) == 0
			if deletedRuleset {
				delete(s.queryRulesets, rulesetID)
			} else {
				s.queryRulesets[rulesetID] = remaining
				rulesSnap = append([]map[string]any(nil), remaining...)
			}
			s.mu.Unlock()
			if deletedRuleset {
				s.deleteQueryRulesetCatalogR73(r.Context(), rulesetID)
			} else {
				s.persistQueryRulesetCatalogR73(r.Context(), rulesetID, rulesSnap)
			}
			writeJSON(w, http.StatusOK, map[string]any{"result": "deleted", "acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func (s *Server) collectMatchedQueryRuleIDsR74(rulesetIDs []string, matchCriteria map[string]any) ([]string, []string) {
	if s == nil || len(rulesetIDs) == 0 {
		return nil, nil
	}
	var pinnedIDs []string
	var excludedIDs []string
	seenPinned := make(map[string]bool)
	seenExcluded := make(map[string]bool)
	extractActionIDs := func(actions map[string]any) []string {
		var out []string
		if ids, ok := actions["ids"].([]any); ok {
			for _, idAny := range ids {
				if str := strings.TrimSpace(fmt.Sprintf("%v", idAny)); str != "" {
					out = append(out, str)
				}
			}
		}
		if docs, ok := actions["docs"].([]any); ok {
			for _, dAny := range docs {
				if dm, ok := dAny.(map[string]any); ok {
					if str := strings.TrimSpace(fmt.Sprintf("%v", dm["_id"])); str != "" && str != "<nil>" {
						out = append(out, str)
					}
				}
			}
		}
		return out
	}
	s.mu.RLock()
	for _, rsid := range rulesetIDs {
		for _, rm := range s.queryRulesets[rsid] {
			if ruleMatchesCriteria(rm, matchCriteria) {
				rType, _ := rm["type"].(string)
				actions, _ := rm["actions"].(map[string]any)
				for _, docID := range extractActionIDs(actions) {
					switch rType {
					case "pinned":
						if !seenPinned[docID] && !seenExcluded[docID] {
							seenPinned[docID] = true
							pinnedIDs = append(pinnedIDs, docID)
						}
					case "exclude":
						if !seenExcluded[docID] {
							seenExcluded[docID] = true
							excludedIDs = append(excludedIDs, docID)
						}
					}
				}
			}
		}
	}
	s.mu.RUnlock()
	return pinnedIDs, excludedIDs
}

func (s *Server) expandRuleQuerySpec(ruleSpec map[string]any) map[string]any {
	organic, _ := ruleSpec["organic"].(map[string]any)
	if organic == nil {
		organic = map[string]any{"match_all": map[string]any{}}
	}
	matchCriteria, _ := ruleSpec["match_criteria"].(map[string]any)
	var rulesetIDs []string
	if rids, ok := ruleSpec["ruleset_ids"].([]any); ok {
		for _, item := range rids {
			if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
				rulesetIDs = append(rulesetIDs, strings.TrimSpace(str))
			}
		}
	} else if ridStr, ok := ruleSpec["ruleset_ids"].(string); ok && strings.TrimSpace(ridStr) != "" {
		rulesetIDs = []string{strings.TrimSpace(ridStr)}
	} else if rid, ok := ruleSpec["ruleset_id"].(string); ok && strings.TrimSpace(rid) != "" {
		rulesetIDs = []string{strings.TrimSpace(rid)}
	}
	pinnedStrs, excludedStrs := s.collectMatchedQueryRuleIDsR74(rulesetIDs, matchCriteria)
	pinnedIDs := make([]any, 0, len(pinnedStrs))
	for _, id := range pinnedStrs {
		pinnedIDs = append(pinnedIDs, id)
	}
	excludedIDs := make([]any, 0, len(excludedStrs))
	for _, id := range excludedStrs {
		excludedIDs = append(excludedIDs, id)
	}

	curQuery := organic
	if len(excludedIDs) > 0 {
		curQuery = map[string]any{
			"bool": map[string]any{
				"must": []any{curQuery},
				"must_not": []any{
					map[string]any{
						"ids": map[string]any{"values": excludedIDs},
					},
				},
			},
		}
	}
	if len(pinnedIDs) > 0 {
		curQuery = map[string]any{
			"pinned": map[string]any{
				"ids":     pinnedIDs,
				"organic": curQuery,
			},
		}
	}
	return curQuery
}

func isValidRuleQuerySpecMap(ruleSpec map[string]any) bool {
	b, _ := json.Marshal(ruleSpec)
	var rq esast.RuleQuerySpec
	return json.Unmarshal(b, &rq) == nil
}

func (s *Server) rewriteQueryRulesInTree(node any) (any, bool) {
	switch v := node.(type) {
	case map[string]any:
		if len(v) == 1 {
			if ruleSpec, ok := v["rule"].(map[string]any); ok && isValidRuleQuerySpecMap(ruleSpec) {
				return s.expandRuleQuerySpec(ruleSpec), true
			}
			if ruleSpec, ok := v["rule_query"].(map[string]any); ok && isValidRuleQuerySpecMap(ruleSpec) {
				return s.expandRuleQuerySpec(ruleSpec), true
			}
		}
		changed := false
		for k, child := range v {
			if next, ch := s.rewriteQueryRulesInTree(child); ch {
				v[k] = next
				changed = true
			}
		}
		return v, changed
	case []any:
		changed := false
		for i, elem := range v {
			if next, ch := s.rewriteQueryRulesInTree(elem); ch {
				v[i] = next
				changed = true
			}
		}
		return v, changed
	default:
		return node, false
	}
}

func (s *Server) rewriteSearchBodyQueryRules(bodyBytes []byte) []byte {
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		return bodyBytes
	}
	if bytes.Contains(bodyBytes, []byte(`"retriever"`)) {
		if rewritten, errSt, _, _ := s.validateAndRewriteStandardRetrieverRound61(bodyBytes); errSt == 0 {
			bodyBytes = rewritten
		}
	}
	if !bytes.Contains(bodyBytes, []byte(`"rule"`)) && !bytes.Contains(bodyBytes, []byte(`"rule_query"`)) {
		return bodyBytes
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(bodyBytes))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return bodyBytes
	}
	changed := false
	if retr, ok := root["retriever"].(map[string]any); ok {
		if ruleSpec, okR := retr["rule"].(map[string]any); okR {
			innerRetr, hasInnerRetr := ruleSpec["retriever"].(map[string]any)
			if !hasInnerRetr || innerRetr == nil {
				root["query"] = s.expandRuleQuerySpec(ruleSpec)
				delete(root, "retriever")
				changed = true
			} else if stdSpec, isStd := innerRetr["standard"].(map[string]any); isStd && len(innerRetr) == 1 {
				ruleCopy := deepCloneDocMap(ruleSpec)
				if orgQ, hasQ := stdSpec["query"].(map[string]any); hasQ && orgQ != nil {
					ruleCopy["organic"] = orgQ
				}
				root["query"] = s.expandRuleQuerySpec(ruleCopy)
				delete(root, "retriever")
				changed = true
			}
		}
	}
	if q, hasQ := root["query"]; hasQ {
		if nextQ, ch := s.rewriteQueryRulesInTree(q); ch {
			root["query"] = nextQ
			changed = true
		}
	}
	if !changed {
		return bodyBytes
	}
	out, _ := json.Marshal(root)
	return out
}

// handleFeatures implements `GET /_features` and `POST /_features/_reset` (F4).
func (s *Server) handleFeatures(w http.ResponseWriter, r *http.Request, segs []string) {
	featureNames := []struct {
		name string
		desc string
	}{
		{"ingest", "Manages ingest pipelines"},
		{"ilm", "Manages index lifecycle policies"},
		{"slm", "Manages snapshot lifecycle policies"},
		{"synonyms", "Manages synonym sets"},
		{"query_rules", "Manages query rules"},
		{"transform", "Manages transforms"},
		{"rollup", "Manages rollup jobs"},
		{"enrich", "Manages enrich policies"},
		{"tasks", "Manages task results"},
	}
	if len(segs) == 1 {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		features := make([]any, 0, len(featureNames))
		for _, f := range featureNames {
			features = append(features, map[string]any{
				"name":        f.name,
				"description": f.desc,
			})
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"features": features})
		return
	}
	if len(segs) == 2 && segs[1] == "_reset" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		s.pipelines = make(map[string]map[string]any)
		s.ilmPolicies = make(map[string]map[string]any)
		s.slmPolicies = make(map[string]map[string]any)
		s.enrichPolicies = make(map[string]map[string]any)
		s.transforms = make(map[string]map[string]any)
		s.rollupJobs = make(map[string]map[string]any)
		s.synonymSets = make(map[string][]map[string]any)
		s.queryRulesets = make(map[string][]map[string]any)
		s.scripts = make(map[string]map[string]any)
		s.watches = make(map[string]map[string]any)
		s.autoscalingPolicies = make(map[string]map[string]any)
		s.inferenceEndpoints = make(map[string]map[string]any)
		s.connectors = make(map[string]map[string]any)
		s.connectorSyncJobs = make(map[string]map[string]any)
		s.searchApplications = make(map[string]map[string]any)
		s.analyticsCollections = make(map[string]map[string]any)
		s.asyncSearches = make(map[string]map[string]any)
		s.esqlAsyncQueries = make(map[string]map[string]any)
		s.watcherSettings = make(map[string]any)
		s.licenseState = nil
		s.sqlAsyncSearches = make(map[string]map[string]any)
		s.eqlSearches = make(map[string]map[string]any)
		s.mlJobs = make(map[string]map[string]any)
		s.mlDatafeeds = make(map[string]map[string]any)
		s.mlTrainedModels = make(map[string]map[string]any)
		s.mlCalendars = make(map[string]map[string]any)
		s.mlFilters = make(map[string]map[string]any)
		s.mlDataFrameAnalytics = make(map[string]map[string]any)
		s.mlModelDeployments = make(map[string]map[string]any)
		s.mlModelAliases = make(map[string]string)
		s.mlUpgradeMode = false
		s.securityRoleMappings = make(map[string]map[string]any)
		s.securityProfiles = make(map[string]map[string]any)
		s.securitySettings = make(map[string]any)
		s.geoipDatabases = make(map[string]map[string]any)
		s.templateLifecycles = make(map[string]map[string]any)
		s.remoteClusters = make(map[string]map[string]any)
		s.mu.Unlock()
		resetRound61AdminState(s)
		statuses := make([]any, 0, len(featureNames))
		for _, f := range featureNames {
			statuses = append(statuses, map[string]any{
				"name":         f.name,
				"description":  f.desc,
				"feature_name": f.name,
				"status":       "SUCCESS",
			})
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"features": statuses})
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

// handleVotingConfigExclusions implements `POST /_cluster/voting_config_exclusions` and `DELETE /_cluster/voting_config_exclusions` (F4).
func (s *Server) handleVotingConfigExclusions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost, http.MethodPut:
		var segs []string
		for _, p := range strings.Split(strings.Trim(r.URL.Path, "/"), "/") {
			if p != "" {
				segs = append(segs, p)
			}
		}
		if len(segs) >= 3 && strings.TrimSpace(segs[2]) != "" {
			emitESDeprecationWarningRound61(w, s, r, "POST /_cluster/voting_config_exclusions/{node_name} has been removed. Use POST /_cluster/voting_config_exclusions?node_names=... instead.")
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"[node_name] has been removed, you must set [node_names] or [node_ids]")
			return
		}
		nodeIDs := strings.TrimSpace(r.URL.Query().Get("node_ids"))
		nodeNames := strings.TrimSpace(r.URL.Query().Get("node_names"))
		nodeNameSingle := strings.TrimSpace(r.URL.Query().Get("node_name"))
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			var body map[string]any
			if err := json.Unmarshal(bodyBytes, &body); err == nil {
				if v, ok := body["node_ids"].(string); ok && nodeIDs == "" {
					nodeIDs = strings.TrimSpace(v)
				}
				if v, ok := body["node_names"].(string); ok && nodeNames == "" {
					nodeNames = strings.TrimSpace(v)
				}
				if v, ok := body["node_name"].(string); ok && nodeNameSingle == "" {
					nodeNameSingle = strings.TrimSpace(v)
				}
			}
		}
		setCount := 0
		if nodeIDs != "" {
			setCount++
		}
		if nodeNames != "" {
			setCount++
		}
		if nodeNameSingle != "" {
			setCount++
		}
		if setCount != 1 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"Please set node identifiers correctly. One and only one of [node_name], [node_names] and [node_ids] has to be set")
			return
		}
		s.mu.Lock()
		if nodeIDs != "" {
			for _, id := range strings.Split(nodeIDs, ",") {
				if id = strings.TrimSpace(id); id != "" {
					if len(s.votingExclusions) >= maxAdminStoreEntriesR67 {
						break
					}
					resolvedName := "_absent_"
					if id == "doris-fe-1" || id == "doris-node-1" {
						resolvedName = "doris-fe-1"
					}
					dup := false
					for _, ex := range s.votingExclusions {
						if ex["node_id"] == id && ex["node_name"] == resolvedName {
							dup = true
							break
						}
					}
					if !dup {
						s.votingExclusions = append(s.votingExclusions, map[string]any{
							"node_id":   id,
							"node_name": resolvedName,
						})
					}
				}
			}
		}
		namesCombined := nodeNames
		if namesCombined == "" {
			namesCombined = nodeNameSingle
		}
		if namesCombined != "" {
			for _, name := range strings.Split(namesCombined, ",") {
				if name = strings.TrimSpace(name); name != "" {
					if len(s.votingExclusions) >= maxAdminStoreEntriesR67 {
						break
					}
					resolvedID := "_absent_"
					if name == "doris-fe-1" || name == "doris-es-proxy-node-1" || name == "doris-node-1" {
						resolvedID = "doris-fe-1"
					}
					dup := false
					for _, ex := range s.votingExclusions {
						if ex["node_id"] == resolvedID && ex["node_name"] == name {
							dup = true
							break
						}
					}
					if !dup {
						s.votingExclusions = append(s.votingExclusions, map[string]any{
							"node_id":   resolvedID,
							"node_name": name,
						})
					}
				}
			}
		}
		s.mu.Unlock()
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		s.mu.Lock()
		s.votingExclusions = nil
		s.mu.Unlock()
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleMigrationDeprecations implements `GET /_migration/deprecations` and `GET /{index}/_migration/deprecations` (F5).
func (s *Server) handleMigrationDeprecations(w http.ResponseWriter, r *http.Request, indexName string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if indexName != "" {
		targets, _, ok := s.resolveValidatedReadTargets(w, r, indexName)
		if !ok {
			return
		}
		if _, ok = s.filterAuthorizedTargetsForRequestR68(w, r, indexName, targets, []string{"read", "view_index_metadata", "monitor", "manage"}); !ok {
			return
		}
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"cluster_settings": []any{},
		"node_settings":    []any{},
		"index_settings":   map[string]any{},
		"ml_settings":      []any{},
		"templates":        map[string]any{},
		"migration_status": "NO_MIGRATION_NEEDED",
	})
}

// handleNodesShutdown implements `PUT/GET/DELETE /_nodes/{node_id}/shutdown` and `GET /_nodes/shutdown` (F5).
func (s *Server) handleNodesShutdown(w http.ResponseWriter, r *http.Request, nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if nodeID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: node_id is missing;")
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
		sType, _ := body["type"].(string)
		switch strings.ToLower(strings.TrimSpace(sType)) {
		case "remove", "replace", "restart":
		default:
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("invalid shutdown type [%s], must be one of [remove, replace, restart]", sType))
			return
		}
		reason, _ := body["reason"].(string)
		entry := map[string]any{
			"node_id":                nodeID,
			"type":                   strings.ToLower(strings.TrimSpace(sType)),
			"reason":                 reason,
			"status":                 "complete",
			"shard_migration":        map[string]any{"status": "complete"},
			"persistent_tasks":       map[string]any{"status": "complete"},
			"plugins":                map[string]any{"status": "complete"},
			"shutdown_startedmillis": time.Now().UTC().UnixMilli(),
		}
		s.mu.Lock()
		if s.nodeShutdowns == nil {
			s.nodeShutdowns = make(map[string]map[string]any)
		}
		if _, exists := s.nodeShutdowns[nodeID]; !exists && len(s.nodeShutdowns) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "node shutdown store limit reached")
			return
		}
		s.nodeShutdowns[nodeID] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		nodes := make([]any, 0)
		if nodeID != "" && nodeID != "_all" && nodeID != "*" {
			entry, exists := s.nodeShutdowns[nodeID]
			if !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("node [%s] shutdown status not found", nodeID))
				return
			}
			nodes = append(nodes, deepCloneDocMap(entry))
		} else {
			ids := make([]string, 0, len(s.nodeShutdowns))
			for id := range s.nodeShutdowns {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				nodes = append(nodes, deepCloneDocMap(s.nodeShutdowns[id]))
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})

	case http.MethodDelete:
		if nodeID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: node_id is missing;")
			return
		}
		s.mu.Lock()
		if _, exists := s.nodeShutdowns[nodeID]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("node [%s] shutdown status not found", nodeID))
			return
		}
		delete(s.nodeShutdowns, nodeID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleRollup implements `/_rollup/job/*`, `/_rollup/data/*`, and `/{index}/_rollup/data` (F6).
func (s *Server) handleRollup(w http.ResponseWriter, r *http.Request, segs []string, indexName string) {
	if indexName != "" || (len(segs) >= 2 && segs[1] == "data") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		target := indexName
		if target == "" && len(segs) >= 3 {
			target = strings.TrimSpace(segs[2])
		}
		s.mu.RLock()
		out := make(map[string]any)
		for jobID, job := range s.rollupJobs {
			cfg, _ := job["config"].(map[string]any)
			rIdx, _ := cfg["rollup_index"].(string)
			iPat, _ := cfg["index_pattern"].(string)
			matches := false
			if indexName != "" {
				matches = target == "_all" || target == "*" || target == rIdx || target == iPat ||
					matchMultiWildcardWithExclusions(target, rIdx) ||
					matchMultiWildcardWithExclusions(target, iPat) ||
					matchMultiWildcardWithExclusions(iPat, target)
			} else {
				matches = target == "" || target == "_all" || target == "*" || target == iPat || target == jobID || target == rIdx ||
					matchMultiWildcardWithExclusions(target, iPat) || matchMultiWildcardWithExclusions(target, jobID) || matchMultiWildcardWithExclusions(target, rIdx) || matchMultiWildcardWithExclusions(iPat, target)
			}
			if matches {
				authTarget := rIdx
				if authTarget == "" {
					authTarget = iPat
				}
				if authTarget != "" && !s.checkItemRBACLockedR70(r, authTarget, []string{"read", "view_index_metadata", "manage"}) {
					continue
				}
				key := target
				if indexName != "" {
					if rIdx != "" {
						key = rIdx
					} else if iPat != "" {
						key = iPat
					}
				} else if key == "" || key == "_all" || key == "*" || strings.ContainsAny(key, "*?,") {
					if iPat != "" {
						key = iPat
					} else if rIdx != "" {
						key = rIdx
					} else {
						key = jobID
					}
				}
				capFields := buildRollupCapabilitiesFields(cfg)
				if authTarget != "" && len(capFields) > 0 {
					if flsMap := s.effectiveFLSRulesLockedR82(r, []string{authTarget}, authTarget); len(flsMap) > 0 {
						if flsRule, hasRule := flsMap[authTarget]; hasRule && flsRuleIsActiveR78(flsRule) {
							for fname := range capFields {
								if !flsRuleAllowsFieldR74(fname, flsRule) {
									delete(capFields, fname)
								}
							}
						}
					}
				}
				entry, _ := out[key].(map[string]any)
				if entry == nil {
					entry = map[string]any{"rollup_jobs": []any{}}
				}
				jobsList, _ := entry["rollup_jobs"].([]any)
				jobsList = append(jobsList, map[string]any{
					"job_id":        jobID,
					"rollup_index":  rIdx,
					"index_pattern": iPat,
					"fields":        capFields,
				})
				entry["rollup_jobs"] = jobsList
				out[key] = entry
			}
		}
		for _, rawEntry := range out {
			if entry, okE := rawEntry.(map[string]any); okE {
				if jList, okJ := entry["rollup_jobs"].([]any); okJ && len(jList) > 1 {
					sort.Slice(jList, func(i, j int) bool {
						mi, _ := jList[i].(map[string]any)
						mj, _ := jList[j].(map[string]any)
						si, _ := mi["job_id"].(string)
						sj, _ := mj["job_id"].(string)
						return si < sj
					})
					entry["rollup_jobs"] = jList
				}
			}
		}
		if len(out) == 0 && target != "" && target != "_all" && target != "*" {
			rbacRead := []string{"read", "view_index_metadata", "manage"}
			if !strings.ContainsAny(target, "*?") && !s.checkItemRBACLockedR70(r, target, rbacRead) {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:data/read/search] is unauthorized for index [%s]", target))
				return
			}
			if _, idxExists := s.indices[target]; idxExists {
				if s.checkItemRBACLockedR70(r, target, rbacRead) {
					out[target] = map[string]any{"rollup_jobs": []any{}}
				}
			} else if ds, isDS := s.dataStreams[target]; isDS && ds != nil {
				for _, bi := range extractDataStreamBackingIndexNames(ds) {
					if s.checkItemRBACLockedR70(r, bi, rbacRead) {
						out[bi] = map[string]any{"rollup_jobs": []any{}}
					}
				}
				if len(out) == 0 && s.checkItemRBACLockedR70(r, target, rbacRead) {
					out[target] = map[string]any{"rollup_jobs": []any{}}
				}
			} else if aliasTargets := s.aliases[target]; len(aliasTargets) > 0 {
				for _, at := range aliasTargets {
					if s.checkItemRBACLockedR70(r, at, rbacRead) {
						out[at] = map[string]any{"rollup_jobs": []any{}}
					}
				}
			} else {
				for idxN := range s.indices {
					if matchMultiWildcardWithExclusions(target, idxN) && s.checkItemRBACLockedR70(r, idxN, rbacRead) {
						out[idxN] = map[string]any{"rollup_jobs": []any{}}
					}
				}
				for dsName, ds := range s.dataStreams {
					if ds != nil && matchMultiWildcardWithExclusions(target, dsName) {
						bIndices := extractDataStreamBackingIndexNames(ds)
						if len(bIndices) == 0 {
							if s.checkItemRBACLockedR70(r, dsName, rbacRead) {
								out[dsName] = map[string]any{"rollup_jobs": []any{}}
							}
						} else {
							for _, bi := range bIndices {
								if s.checkItemRBACLockedR70(r, bi, rbacRead) {
									out[bi] = map[string]any{"rollup_jobs": []any{}}
								}
							}
						}
					}
				}
				for alName, aliasTargets := range s.aliases {
					if matchMultiWildcardWithExclusions(target, alName) {
						for _, at := range aliasTargets {
							if s.checkItemRBACLockedR70(r, at, rbacRead) {
								out[at] = map[string]any{"rollup_jobs": []any{}}
							}
						}
					}
				}
				if len(out) == 0 {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("rollup data [%s] not found", target))
					return
				}
			}
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, out)
		return
	}

	if len(segs) < 2 || segs[1] != "job" {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	var jobID, action string
	if len(segs) >= 3 {
		jobID = strings.TrimSpace(segs[2])
	}
	if len(segs) >= 4 {
		action = strings.TrimSpace(segs[3])
	}

	if action != "" {
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		job, exists := s.rollupJobs[jobID]
		if !exists || job == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Task for Rollup Job [%s] not found", jobID))
			return
		}
		jobCfgCopy := deepCloneDocMap(job)
		switch action {
		case "_start", "start":
			s.mu.Unlock()
			if s.hasAuthConfiguredR68() {
				cfgMap, _ := jobCfgCopy["config"].(map[string]any)
				idxPat, _ := cfgMap["index_pattern"].(string)
				rIdx, _ := cfgMap["rollup_index"].(string)
				if rbacSt, rbacET, rbacER := s.checkSourceAndDestRBACR81(r, idxPat, rIdx, "indices:admin/xpack/rollup/job/start"); rbacSt != 0 {
					writeESError(w, rbacSt, rbacET, rbacER)
					return
				}
			}
			s.mu.Lock()
			if curJob := s.rollupJobs[jobID]; curJob != nil {
				curJob["state"] = "started"
			}
			s.mu.Unlock()
			startCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
				httpReq: r,
				isES8:   s.isES8Mode(r),
			})
			if err := s.executeRollupStartRound58(startCtx, jobID); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"started": true})
		case "_stop", "stop":
			job["state"] = "stopped"
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
		default:
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown rollup action ["+action+"]")
		}
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if jobID == "" {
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
		for k := range body {
			switch k {
			case "id", "index_pattern", "rollup_index", "cron", "page_size", "groups", "metrics", "timeout":
			default:
				writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown field [%s]", k))
				return
			}
		}
		idxPat, _ := body["index_pattern"].(string)
		rollupIdx, _ := body["rollup_index"].(string)
		cronStr, _ := body["cron"].(string)
		groups, _ := body["groups"].(map[string]any)
		pageSize, okPS := toInt64(body["page_size"])
		if strings.TrimSpace(idxPat) == "" || strings.TrimSpace(rollupIdx) == "" || strings.TrimSpace(cronStr) == "" || groups == nil || !okPS || pageSize <= 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"rollup job requires [index_pattern], [rollup_index], [cron], positive [page_size], and [groups]")
			return
		}
		var referencedFields []string
		if dhMap, okDH := groups["date_histogram"].(map[string]any); okDH && dhMap != nil {
			if f, _ := dhMap["field"].(string); strings.TrimSpace(f) != "" {
				referencedFields = append(referencedFields, strings.TrimSpace(f))
			}
			if tz, _ := dhMap["time_zone"].(string); strings.TrimSpace(tz) == "Canada/Mountain" {
				emitESDeprecationWarningRound61(w, s, r, fmt.Sprintf("Creating Rollup job [%s] with timezone [Canada/Mountain], but [Canada/Mountain] has been deprecated by the IANA.  Use [America/Edmonton] instead.", jobID))
			}
		}
		if hMap, okH := groups["histogram"].(map[string]any); okH && hMap != nil {
			if fs, okF := hMap["fields"].([]any); okF {
				for _, rf := range fs {
					if f := strings.TrimSpace(fmt.Sprintf("%v", rf)); f != "" {
						referencedFields = append(referencedFields, f)
					}
				}
			}
		}
		if rawMetrics, okM := body["metrics"].([]any); okM {
			for _, rm := range rawMetrics {
				mm, okMM := rm.(map[string]any)
				if !okMM {
					continue
				}
				if f, _ := mm["field"].(string); strings.TrimSpace(f) != "" {
					referencedFields = append(referencedFields, strings.TrimSpace(f))
				}
				if ml, okL := mm["metrics"].([]any); okL {
					for _, mt := range ml {
						mStr := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", mt)))
						switch mStr {
						case "min", "max", "sum", "avg", "value_count":
						default:
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unsupported metric [%s]", fmt.Sprintf("%v", mt)))
							return
						}
					}
				}
			}
		}
		if s.hasAuthConfiguredR68() {
			if rbacSt, rbacET, rbacER := s.checkSourceAndDestRBACR81(r, idxPat, rollupIdx, "indices:admin/xpack/rollup/job/put"); rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}
		}
		isES8 := s.isES8Mode(r)
		s.mu.Lock()
		if s.rollupJobs == nil {
			s.rollupJobs = make(map[string]map[string]any)
		}
		if isES8 && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			hasRollupUsage := len(s.rollupJobs) > 0
			if !hasRollupUsage {
				for _, idxSc := range s.indices {
					if idxSc != nil && idxSc.RawMapping != nil && idxSc.RawMapping.Meta != nil {
						if _, okR := idxSc.RawMapping.Meta["_rollup"]; okR {
							hasRollupUsage = true
							break
						}
					}
				}
			}
			if !hasRollupUsage {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "validation_exception",
					"Validation Failed: 1: new rollup jobs are not allowed in clusters that don't have any rollup usage, since rollup has been deprecated;")
				return
			}
		}
		if _, exists := s.rollupJobs[jobID]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception",
				fmt.Sprintf("Cannot create rollup job [%s] because job was previously created (existing metadata)", jobID))
			return
		}
		if len(s.rollupJobs) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "rollup job store limit reached")
			return
		}
		if existingRSchema := s.indices[rollupIdx]; existingRSchema != nil {
			hasRollupMeta := false
			if existingRSchema.RawMapping != nil && existingRSchema.RawMapping.Meta != nil {
				if _, okR := existingRSchema.RawMapping.Meta["_rollup"]; okR {
					hasRollupMeta = true
				}
			}
			for _, existingJob := range s.rollupJobs {
				if cfgE, okCE := existingJob["config"].(map[string]any); okCE && cfgE["rollup_index"] == rollupIdx {
					hasRollupMeta = true
					break
				}
			}
			if !hasRollupMeta {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Rollup data cannot be added to existing indices that contain non-rollup data")
				return
			}
		}
		// Validate referenced numeric/date fields when matching authorized source indices have explicit mappings.
		var matchedExplicitSchemas []*schema.IndexSchema
		var matchedExplicitFLS []flsRuleR68
		authRequired := s.hasAuthConfiguredLockedR69()
		for idxN, sc := range s.indices {
			if matchMultiWildcardWithExclusions(idxPat, idxN) && sc != nil && len(sc.Fields) > 0 {
				if authRequired && !s.checkItemRBACLockedR70(r, idxN, []string{"read", "manage", "all"}) {
					continue
				}
				matchedExplicitSchemas = append(matchedExplicitSchemas, sc)
				flsMap := s.effectiveFLSRulesLockedR82(r, []string{idxN}, idxPat)
				matchedExplicitFLS = append(matchedExplicitFLS, flsMap[idxN])
			}
		}
		if len(matchedExplicitSchemas) > 0 {
			for _, rf := range referencedFields {
				foundField := false
				for i, sc := range matchedExplicitSchemas {
					if sc != nil && sc.Fields != nil {
						if _, okRF := sc.Fields[rf]; okRF && flsRuleAllowsFieldR74(rf, matchedExplicitFLS[i]) {
							foundField = true
							break
						}
					}
				}
				if !foundField {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("Could not find a [numeric] or [date,date_nanos] field with name [%s] in any of the indices matching the index pattern", rf))
					return
				}
			}
		}
		cfg := deepCloneDocMap(body)
		cfg["id"] = jobID
		if to, hasTO := cfg["timeout"].(string); !hasTO || strings.TrimSpace(to) == "" {
			cfg["timeout"] = "20s"
		}
		if grpMap, okG := cfg["groups"].(map[string]any); okG && grpMap != nil {
			if dhMap, okDH := grpMap["date_histogram"].(map[string]any); okDH && dhMap != nil {
				if tz, hasTZ := dhMap["time_zone"].(string); !hasTZ || strings.TrimSpace(tz) == "" {
					dhMap["time_zone"] = "UTC"
				}
			}
		}
		s.rollupJobs[jobID] = map[string]any{
			"config": cfg,
			"state":  "stopped",
		}
		s.mu.Unlock()
		rollupSchema := s.ensureIndexSchema(r.Context(), rollupIdx)
		if rollupSchema != nil {
			s.mu.Lock()
			baseSchema := s.indices[rollupIdx]
			if baseSchema == nil {
				baseSchema = rollupSchema
			}
			cloned := baseSchema.CloneIndexSchema()
			if cloned.RawMapping == nil {
				cloned.RawMapping = &esast.MappingSpec{}
			}
			if cloned.RawMapping.Meta == nil {
				cloned.RawMapping.Meta = make(map[string]any)
			}
			rollupMetaMap, _ := cloned.RawMapping.Meta["_rollup"].(map[string]any)
			if rollupMetaMap == nil {
				rollupMetaMap = make(map[string]any)
			}
			rollupMetaMap[jobID] = deepCloneDocMap(cfg)
			cloned.RawMapping.Meta["_rollup"] = rollupMetaMap
			cloned.RawMapping.Meta["rollup-version"] = "2"
			hasStringsDT, hasDateHistDT := false, false
			for _, dt := range cloned.RawMapping.DynamicTemplates {
				if _, ok := dt["strings"]; ok {
					hasStringsDT = true
				}
				if _, ok := dt["date_histograms"]; ok {
					hasDateHistDT = true
				}
			}
			if !hasStringsDT {
				cloned.RawMapping.DynamicTemplates = append(cloned.RawMapping.DynamicTemplates, map[string]any{
					"strings": map[string]any{
						"match_mapping_type": "string",
						"mapping":            map[string]any{"type": "keyword"},
					},
				})
			}
			if !hasDateHistDT {
				cloned.RawMapping.DynamicTemplates = append(cloned.RawMapping.DynamicTemplates, map[string]any{
					"date_histograms": map[string]any{
						"path_match": "*.date_histogram.timestamp",
						"mapping":    map[string]any{"type": "date"},
					},
				})
			}
			s.indices[rollupIdx] = cloned
			s.mu.Unlock()
			s.persistIndex(r.Context(), rollupIdx, cloned)
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		ids := make([]string, 0, len(s.rollupJobs))
		for k := range s.rollupJobs {
			if jobID == "" || jobID == "_all" || jobID == "*" || matchMultiWildcardWithExclusions(jobID, k) {
				ids = append(ids, k)
			}
		}
		sort.Strings(ids)
		if r.Method == http.MethodHead {
			allowNoMatch := isTruthyBoolQueryParam(r, "allow_no_match")
			s.mu.RUnlock()
			if len(ids) == 0 && !allowNoMatch {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		jobs := make([]any, 0, len(ids))
		for _, k := range ids {
			entry := s.rollupJobs[k]
			state, _ := entry["state"].(string)
			state = strings.ToLower(strings.TrimSpace(state))
			if state == "" {
				state = "stopped"
			}
			cfg, _ := entry["config"].(map[string]any)
			var pagesProc, docsProc, rollupsIdx, trigCnt int64
			if stMap, okSt := entry["stats"].(map[string]any); okSt {
				pagesProc, _ = toInt64(stMap["pages_processed"])
				docsProc, _ = toInt64(stMap["documents_processed"])
				rollupsIdx, _ = toInt64(stMap["rollups_indexed"])
				trigCnt, _ = toInt64(stMap["trigger_count"])
			}
			jobs = append(jobs, map[string]any{
				"config": deepCloneDocMap(cfg),
				"status": map[string]any{
					"job_state": state,
				},
				"stats": map[string]any{
					"pages_processed":       pagesProc,
					"documents_processed":   docsProc,
					"rollups_indexed":       rollupsIdx,
					"trigger_count":         trigCnt,
					"search_failures":       0,
					"index_failures":        0,
					"index_time_in_ms":      0,
					"index_total":           rollupsIdx,
					"search_time_in_ms":     0,
					"search_total":          trigCnt,
					"processing_time_in_ms": 0,
					"processing_total":      trigCnt,
				},
			})
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})

	case http.MethodDelete:
		if jobID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		s.mu.Lock()
		jobEntry, exists := s.rollupJobs[jobID]
		if !exists || jobEntry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("the task with id [%s] doesn't exist", jobID))
			return
		}
		st, _ := jobEntry["state"].(string)
		if strings.EqualFold(strings.TrimSpace(st), "started") {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"acknowledged": false,
				"task_failures": []any{map[string]any{
					"reason": map[string]any{
						"type":   "illegal_state_exception",
						"reason": fmt.Sprintf("Could not delete job [%s] because indexer state is [STARTED].  Job must be [STOPPED] before deletion.", jobID),
					},
				}},
			})
			return
		}
		delete(s.rollupJobs, jobID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleRollupSearch implements `GET/POST /{index}/_rollup_search` and `GET/POST /_rollup_search` (F6).
func (s *Server) handleRollupSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	if rawIndex == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Must specify at least one concrete index")
		return
	}
	if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
		if fv, err := strconv.Atoi(rawFrom); err == nil && fv > 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "From is not supported in RollupSearch")
			return
		}
	}
	if rawSize := strings.TrimSpace(r.URL.Query().Get("size")); rawSize != "" {
		sv, err := strconv.Atoi(rawSize)
		if err != nil || sv != 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Size is not supported in RollupSearch, must be 0")
			return
		}
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var body map[string]any
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		if fv, okF := toInt64(body["from"]); okF && fv > 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "From is not supported in RollupSearch")
			return
		}
		if rawBodySize, hasSize := body["size"]; hasSize && rawBodySize != nil {
			sv, okS := toInt64(rawBodySize)
			if !okS || sv != 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Size is not supported in RollupSearch, must be 0")
				return
			}
		}
	} else {
		body = make(map[string]any)
	}
	targets := s.resolveTargetIndices(rawIndex)
	if len(targets) > 0 {
		var okAuthRollup bool
		targets, okAuthRollup = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"read"})
		if !okAuthRollup {
			return
		}
	} else if !s.checkItemRBACR68(r, rawIndex, []string{"read"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:data/read/search] is unauthorized for [%s]", rawIndex))
		return
	}
	if len(targets) == 0 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Must specify at least one concrete index")
		return
	}
	if len(targets) > 1 {
		s.mu.RLock()
		rollupHitCount := 0
		for _, t := range targets {
			isR := false
			if sc := s.indices[t]; sc != nil && sc.RawMapping != nil && sc.RawMapping.Meta != nil {
				if _, hasRM := sc.RawMapping.Meta["_rollup"]; hasRM {
					isR = true
				}
			}
			for _, job := range s.rollupJobs {
				if cfg, okC := job["config"].(map[string]any); okC && cfg["rollup_index"] == t {
					isR = true
					break
				}
			}
			if isR {
				rollupHitCount++
			}
		}
		s.mu.RUnlock()
		if rollupHitCount > 1 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"RollupSearch currently only supports searching one rollup index at a time.")
			return
		}
	}
	body["size"] = 0
	mutatedBytes, _ := json.Marshal(body)
	var sReq esast.SearchRequest
	if err := json.Unmarshal(mutatedBytes, &sReq); err == nil {
		rollupCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{httpReq: r, isES8: s.isES8Mode(r)})
		if rollupResp, evaluated := s.tryEvaluateRollupSearchAggs(rollupCtx, rawIndex, &sReq); evaluated {
			if isTruthyBoolQueryParam(r, "rest_total_hits_as_int") {
				if hitsMap, okH := rollupResp["hits"].(map[string]any); okH && hitsMap != nil {
					hitsMap["total"] = 0
				}
			}
			if isTruthyBoolQueryParam(r, "typed_keys") {
				if aggsOut, okA := rollupResp["aggregations"].(map[string]any); okA && len(aggsOut) > 0 {
					rollupResp["aggregations"] = applyTypedKeysToRollupAggsR65(aggsOut, sReq.EffectiveAggs())
				}
			}
			writeJSONWithRequest(w, r, http.StatusOK, rollupResp)
			return
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(mutatedBytes))
	s.handleSearch(w, r)
}

func typedKeyPrefixForAggSpecR65(sp esast.AggSpec) string {
	switch {
	case sp.DateHistogram != nil:
		return "date_histogram#"
	case sp.Histogram != nil:
		return "histogram#"
	case sp.Terms != nil:
		return "terms#"
	case sp.Range != nil:
		return "range#"
	case sp.DateRange != nil:
		return "date_range#"
	case sp.Filter != nil:
		return "filter#"
	case sp.Filters != nil:
		return "filters#"
	case sp.Sum != nil:
		return "sum#"
	case sp.Avg != nil:
		return "avg#"
	case sp.Min != nil:
		return "min#"
	case sp.Max != nil:
		return "max#"
	case sp.ValueCount != nil:
		return "value_count#"
	case sp.Cardinality != nil:
		return "cardinality#"
	case sp.Stats != nil:
		return "stats#"
	case sp.ExtendedStats != nil:
		return "extended_stats#"
	}
	return ""
}

func applyTypedKeysToRollupAggsR65(outMap map[string]any, specs map[string]esast.AggSpec) map[string]any {
	if len(outMap) == 0 || len(specs) == 0 {
		return outMap
	}
	typed := make(map[string]any, len(outMap))
	for k, v := range outMap {
		sp, exists := specs[k]
		if !exists {
			typed[k] = v
			continue
		}
		pref := typedKeyPrefixForAggSpecR65(sp)
		if subSpecs := sp.SubAggs(); len(subSpecs) > 0 {
			if vm, okV := v.(map[string]any); okV && vm != nil {
				switch rawB := vm["buckets"].(type) {
				case []any:
					for i, item := range rawB {
						if bMap, okB := item.(map[string]any); okB && bMap != nil {
							rawB[i] = applyTypedKeysToRollupAggsR65(bMap, subSpecs)
						}
					}
				case map[string]any:
					for bk, item := range rawB {
						if bMap, okB := item.(map[string]any); okB && bMap != nil {
							rawB[bk] = applyTypedKeysToRollupAggsR65(bMap, subSpecs)
						}
					}
				default:
					vm = applyTypedKeysToRollupAggsR65(vm, subSpecs)
				}
				v = vm
			}
		}
		typed[pref+k] = v
	}
	return typed
}

// handleSearchableSnapshots implements `/_searchable_snapshots/*` and `/{index}/_searchable_snapshots/stats` (F7).
func (s *Server) handleSearchableSnapshots(w http.ResponseWriter, r *http.Request, segs []string, indexName string) {
	filterSnapshotTargets := func(targets []string) []string {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var kept []string
		for _, t := range targets {
			if cs := s.indexCustomSettings[t]; cs != nil && cs["store.type"] == "snapshot" {
				kept = append(kept, t)
			}
		}
		return kept
	}
	if (len(segs) == 3 && segs[0] == "_searchable_snapshots" && segs[1] == "cache" && segs[2] == "clear") ||
		(indexName != "" && len(segs) == 4 && segs[1] == "_searchable_snapshots" && segs[2] == "cache" && segs[3] == "clear") {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		var targets []string
		if indexName != "" && indexName != "_all" && indexName != "*" {
			var ok bool
			targets, _, ok = s.resolveValidatedReadTargets(w, r, indexName)
			if !ok {
				return
			}
		} else {
			targets = s.resolveTargetIndices("")
		}
		if s.hasAuthConfiguredR68() {
			var rbacSt int
			var rbacET, rbacER string
			targets, rbacSt, rbacET, rbacER = s.filterAuthorizedTargetsStatusR68(r, indexName, targets, []string{"manage"})
			if rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}
		}
		if len(filterSnapshotTargets(targets)) == 0 {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No searchable snapshots indices found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_shards": map[string]any{"total": 1, "successful": 1, "failed": 0},
		})
		return
	}
	if (len(segs) == 3 && segs[0] == "_searchable_snapshots" && segs[1] == "cache" && segs[2] == "stats") ||
		(len(segs) == 4 && segs[0] == "_searchable_snapshots" && segs[2] == "cache" && segs[3] == "stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		sharedCache := map[string]any{
			"reads":                  0,
			"bytes_read_in_bytes":    0,
			"writes":                 0,
			"bytes_written_in_bytes": 0,
			"hits":                   0,
			"misses":                 0,
			"evictions":              0,
			"num_regions":            64,
			"size_in_bytes":          16777216,
			"region_size_in_bytes":   262144,
		}
		if isTruthyBoolQueryParam(r, "human") {
			sharedCache["bytes_read"] = "0b"
			sharedCache["bytes_written"] = "0b"
			sharedCache["size"] = "16mb"
			sharedCache["region_size"] = "256kb"
		}
		nodesOut := map[string]any{
			"doris-fe-1": map[string]any{
				"shared_cache": sharedCache,
			},
		}
		if len(segs) == 4 {
			nodeFilter := strings.TrimSpace(segs[1])
			if nodeFilter != "" && nodeFilter != "_all" && nodeFilter != "*" && nodeFilter != "_local" && !matchWildcardPattern(nodeFilter, "doris-fe-1") {
				nodesOut = map[string]any{}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"nodes": nodesOut,
		})
		return
	}
	if (len(segs) == 2 && segs[0] == "_searchable_snapshots" && segs[1] == "stats") || (indexName != "" && len(segs) == 3 && segs[2] == "stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		var targets []string
		if indexName != "" && indexName != "_all" && indexName != "*" {
			var ok bool
			targets, _, ok = s.resolveValidatedReadTargets(w, r, indexName)
			if !ok {
				return
			}
			targets, ok = s.filterAuthorizedTargetsForRequestR68(w, r, indexName, targets, []string{"read", "view_index_metadata", "monitor", "manage"})
			if !ok {
				return
			}
			targets = filterSnapshotTargets(targets)
		} else {
			allSnap := filterSnapshotTargets(s.resolveTargetIndices(""))
			for _, t := range allSnap {
				if s.checkItemRBACR68(r, t, []string{"read", "view_index_metadata", "monitor", "manage"}) {
					targets = append(targets, t)
				}
			}
		}
		if len(targets) == 0 {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No searchable snapshots indices found")
			return
		}
		sort.Strings(targets)
		human := isTruthyBoolQueryParam(r, "human")
		level := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("level")))
		if level == "" {
			level = "indices"
		}
		makeStatMetric := func(cnt, sum, min, max int64, withTime bool) map[string]any {
			m := map[string]any{
				"count": cnt,
				"sum":   sum,
				"min":   min,
				"max":   max,
			}
			if withTime {
				m["time_in_nanos"] = int64(0)
				if human {
					m["time"] = "0s"
				}
			}
			return m
		}
		makeFileExtEntry := func() map[string]any {
			sizeObj := map[string]any{
				"total_in_bytes":   int64(256),
				"min_in_bytes":     int64(256),
				"max_in_bytes":     int64(256),
				"average_in_bytes": int64(256),
			}
			if human {
				sizeObj["total"] = "256b"
				sizeObj["min"] = "256b"
				sizeObj["max"] = "256b"
				sizeObj["average"] = "256b"
			}
			return map[string]any{
				"file_ext":                  "cfs",
				"num_files":                 int64(1),
				"open_count":                int64(1),
				"close_count":               int64(1),
				"size":                      sizeObj,
				"contiguous_bytes_read":     makeStatMetric(0, 0, 0, 0, false),
				"non_contiguous_bytes_read": makeStatMetric(0, 0, 0, 0, false),
				"cached_bytes_read":         makeStatMetric(0, 0, 0, 0, false),
				"index_cache_bytes_read":    makeStatMetric(0, 0, 0, 0, false),
				"cached_bytes_written":      makeStatMetric(0, 0, 0, 0, true),
				"direct_bytes_read":         makeStatMetric(0, 0, 0, 0, true),
				"optimized_bytes_read":      makeStatMetric(0, 0, 0, 0, true),
				"forward_seeks": map[string]any{
					"small": makeStatMetric(0, 0, 0, 0, false),
					"large": makeStatMetric(0, 0, 0, 0, false),
				},
				"backward_seeks": map[string]any{
					"small": makeStatMetric(0, 0, 0, 0, false),
					"large": makeStatMetric(0, 0, 0, 0, false),
				},
				"blob_store_bytes_requested": makeStatMetric(0, 0, 0, 0, false),
				"lucene_bytes_read":          makeStatMetric(0, 0, 0, 0, false),
				"current_index_cache_fills":  int64(0),
			}
		}
		indicesMap := make(map[string]any, len(targets))
		for _, idx := range targets {
			s.mu.RLock()
			snapName := ""
			if cs := s.indexCustomSettings[idx]; cs != nil {
				snapName, _ = cs["store.snapshot.snapshot"].(string)
			}
			s.mu.RUnlock()
			if snapName == "" {
				snapName = "snapshot-uuid"
			}
			idxObj := map[string]any{
				"primaries": map[string]any{"http": map[string]any{"Requests": 0}},
			}
			if level == "indices" || level == "shards" {
				idxObj["total"] = []any{makeFileExtEntry()}
			}
			if level == "shards" {
				idxObj["shards"] = map[string]any{
					"0": []any{
						map[string]any{
							"snapshot_uuid": snapName,
							"index_uuid":    idx,
							"shard": map[string]any{
								"routing": map[string]any{"state": "STARTED", "primary": true, "node": "doris-fe-1"},
								"state":   "STARTED",
								"primary": true,
								"node":    "doris-fe-1",
							},
							"files": []any{makeFileExtEntry()},
						},
					},
				}
			}
			indicesMap[idx] = idxObj
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_shards": map[string]any{"total": len(targets), "successful": len(targets), "failed": 0},
			"indices": indicesMap,
			"stats":   indicesMap,
			"total":   []any{makeFileExtEntry()},
		})
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

func defaultCCRFollowerParameters() map[string]any {
	return map[string]any{
		"max_outstanding_read_requests":     int64(12),
		"max_outstanding_write_requests":    int64(9),
		"max_read_request_operation_count":  int64(5120),
		"max_read_request_size":             "32mb",
		"max_retry_delay":                   "500ms",
		"max_write_buffer_count":            int64(2147483647),
		"max_write_buffer_size":             "512mb",
		"max_write_request_operation_count": int64(5120),
		"max_write_request_size":            "9223372036854775807b",
		"read_poll_timeout":                 "1m",
	}
}

func buildCCRIndexStatsEntry(indexName string, info map[string]any) map[string]any {
	rc, _ := info["remote_cluster"].(string)
	li, _ := info["leader_index"].(string)
	return map[string]any{
		"index":                       indexName,
		"total_global_checkpoint_lag": 0,
		"shards": []any{
			map[string]any{
				"remote_cluster":                     rc,
				"leader_index":                       li,
				"follower_index":                     indexName,
				"shard_id":                           0,
				"leader_global_checkpoint":           0,
				"leader_max_seq_no":                  0,
				"follower_global_checkpoint":         0,
				"follower_max_seq_no":                0,
				"last_requested_seq_no":              0,
				"outstanding_read_requests":          0,
				"outstanding_write_requests":         0,
				"write_buffer_operation_count":       0,
				"write_buffer_size_in_bytes":         "0b",
				"follower_mapping_version":           1,
				"follower_settings_version":          1,
				"follower_aliases_version":           1,
				"total_read_time_millis":             0,
				"total_read_remote_exec_time_millis": 0,
				"successful_read_requests":           0,
				"failed_read_requests":               0,
				"operations_read":                    0,
				"bytes_read":                         0,
				"total_write_time_millis":            0,
				"successful_write_requests":          0,
				"failed_write_requests":              0,
				"operations_written":                 0,
				"time_since_last_read_millis":        0,
				"read_exceptions":                    []any{},
			},
		},
	}
}

// handleCCR implements `/_ccr/*` and `/{index}/_ccr/*` (F7).
func (s *Server) handleCCR(w http.ResponseWriter, r *http.Request, segs []string, indexName string) {
	if indexName != "" {
		action := ""
		if len(segs) >= 3 {
			action = strings.TrimSpace(segs[2])
		}
		switch action {
		case "follow":
			if r.Method != http.MethodPut && r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if reason, ok := validateESIndexName(indexName); !ok {
				writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
				return
			}
			if s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, indexName, []string{"create_index", "manage"}) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/ccr/follow] is unauthorized for index [%s]", indexName))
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
			remoteCluster, _ := body["remote_cluster"].(string)
			leaderIndex, _ := body["leader_index"].(string)
			if strings.TrimSpace(remoteCluster) == "" || strings.TrimSpace(leaderIndex) == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"ccr follow requires [remote_cluster] and [leader_index]")
				return
			}
			_ = s.ensureIndexSchema(r.Context(), indexName)
			s.mu.Lock()
			if s.ccrFollowers == nil {
				s.ccrFollowers = make(map[string]map[string]any)
			}
			if _, exists := s.ccrFollowers[indexName]; !exists && len(s.ccrFollowers) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ccr follower store limit reached")
				return
			}
			s.ccrFollowers[indexName] = map[string]any{
				"follower_index": indexName,
				"remote_cluster": remoteCluster,
				"leader_index":   leaderIndex,
				"status":         "active",
				"parameters":     defaultCCRFollowerParameters(),
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"follow_index_created":      true,
				"follow_index_shards_acked": true,
				"index_following_started":   true,
			})

		case "info":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if s.hasAuthConfiguredR68() {
				if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, indexName, []string{indexName}, []string{"read", "monitor", "view_index_metadata", "manage", "all"}); rbacSt != 0 {
					writeESError(w, rbacSt, rbacET, rbacER)
					return
				}
			}
			s.mu.RLock()
			info, exists := s.ccrFollowers[indexName]
			if !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
				return
			}
			cp := deepCloneDocMap(info)
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"follower_indices": []any{cp},
			})

		case "stats":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			isAllPattern := indexName == "_all" || strings.ContainsAny(indexName, "*?,")
			s.mu.RLock()
			var entries []any
			if isAllPattern {
				keys := make([]string, 0, len(s.ccrFollowers))
				for k := range s.ccrFollowers {
					if indexName == "_all" || indexName == "*" || matchMultiWildcardWithExclusions(indexName, k) {
						keys = append(keys, k)
					}
				}
				sort.Strings(keys)
				s.mu.RUnlock()
				if s.hasAuthConfiguredR68() && len(keys) > 0 {
					if authKeys, rbacSt, _, _ := s.filterAuthorizedTargetsStatusR68(r, indexName, keys, []string{"read", "monitor", "view_index_metadata", "manage", "all"}); rbacSt == 0 {
						keys = authKeys
					} else {
						keys = nil
					}
				}
				s.mu.RLock()
				entries = make([]any, 0, len(keys))
				for _, k := range keys {
					if info, ok := s.ccrFollowers[k]; ok {
						entries = append(entries, buildCCRIndexStatsEntry(k, info))
					}
				}
			} else {
				s.mu.RUnlock()
				if s.hasAuthConfiguredR68() {
					if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, indexName, []string{indexName}, []string{"read", "monitor", "view_index_metadata", "manage", "all"}); rbacSt != 0 {
						writeESError(w, rbacSt, rbacET, rbacER)
						return
					}
				}
				s.mu.RLock()
				info, exists := s.ccrFollowers[indexName]
				if !exists {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
					return
				}
				entries = []any{buildCCRIndexStatsEntry(indexName, info)}
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"indices": entries,
			})

		case "pause_follow":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, indexName, []string{"manage"}) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/ccr/pause_follow] is unauthorized for index [%s]", indexName))
				return
			}
			s.mu.Lock()
			info, exists := s.ccrFollowers[indexName]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
				return
			}
			info["status"] = "paused"
			delete(info, "parameters")
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case "resume_follow":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, indexName, []string{"manage"}) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/ccr/resume_follow] is unauthorized for index [%s]", indexName))
				return
			}
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var resumeBody map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &resumeBody); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			s.mu.Lock()
			info, exists := s.ccrFollowers[indexName]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
				return
			}
			info["status"] = "active"
			params := defaultCCRFollowerParameters()
			for k, v := range resumeBody {
				if v != nil {
					params[k] = v
				}
			}
			info["parameters"] = params
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case "unfollow":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, indexName, []string{"manage"}) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/ccr/unfollow] is unauthorized for index [%s]", indexName))
				return
			}
			s.mu.Lock()
			if _, exists := s.ccrFollowers[indexName]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
				return
			}
			delete(s.ccrFollowers, indexName)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case "forget_follower":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"_shards": map[string]any{"total": 1, "successful": 1, "failed": 0},
			})

		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		}
		return
	}

	if len(segs) == 2 && segs[1] == "stats" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"auto_follow_stats": map[string]any{
				"number_of_failed_follow_indices":                0,
				"number_of_failed_remote_cluster_state_requests": 0,
				"number_of_successful_follow_indices":            0,
				"total_read_time_millis":                         0,
				"auto_followed_clusters":                         []any{},
				"recent_auto_follow_errors":                      []any{},
			},
			"follow_stats": map[string]any{
				"indices": []any{},
			},
		})
		return
	}

	if len(segs) >= 2 && segs[1] == "auto_follow" {
		var name, action string
		if len(segs) >= 3 {
			name = strings.TrimSpace(segs[2])
		}
		if len(segs) >= 4 {
			action = strings.TrimSpace(segs[3])
		}
		if action != "" {
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.Lock()
			entry, exists := s.ccrAutoFollow[name]
			if !exists || entry == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("auto_follow pattern [%s] not found", name))
				return
			}
			switch action {
			case "_pause", "pause":
				entry["active"] = false
			case "_resume", "resume":
				entry["active"] = true
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown action ["+action+"]")
				return
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			return
		}

		switch r.Method {
		case http.MethodPut, http.MethodPost:
			if name == "" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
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
			rc, _ := body["remote_cluster"].(string)
			pats, _ := body["leader_index_patterns"].([]any)
			if strings.TrimSpace(rc) == "" || len(pats) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"auto_follow pattern requires [remote_cluster] and non-empty [leader_index_patterns]")
				return
			}
			s.mu.Lock()
			if s.ccrAutoFollow == nil {
				s.ccrAutoFollow = make(map[string]map[string]any)
			}
			if _, exists := s.ccrAutoFollow[name]; !exists && len(s.ccrAutoFollow) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ccr auto_follow store limit reached")
				return
			}
			cp := deepCloneDocMap(body)
			cp["active"] = true
			if cp["leader_index_exclusion_patterns"] == nil {
				cp["leader_index_exclusion_patterns"] = []any{}
			}
			if cp["max_outstanding_read_requests"] == nil {
				cp["max_outstanding_read_requests"] = int64(12)
			}
			s.ccrAutoFollow[name] = cp
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			if name != "" && name != "_all" && name != "*" {
				entry, exists := s.ccrAutoFollow[name]
				if !exists {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("auto_follow pattern [%s] not found", name))
					return
				}
				cp := deepCloneDocMap(entry)
				active, _ := cp["active"].(bool)
				cp["active"] = active
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"patterns": []any{
						map[string]any{
							"name":    name,
							"active":  active,
							"pattern": cp,
						},
					},
				})
				return
			}
			names := make([]string, 0, len(s.ccrAutoFollow))
			for k := range s.ccrAutoFollow {
				names = append(names, k)
			}
			sort.Strings(names)
			patterns := make([]any, 0, len(names))
			for _, k := range names {
				cp := deepCloneDocMap(s.ccrAutoFollow[k])
				active, _ := cp["active"].(bool)
				cp["active"] = active
				patterns = append(patterns, map[string]any{
					"name":    k,
					"active":  active,
					"pattern": cp,
				})
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{"patterns": patterns})

		case http.MethodDelete:
			if name == "" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
				return
			}
			s.mu.Lock()
			if _, exists := s.ccrAutoFollow[name]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("auto_follow pattern [%s] not found", name))
				return
			}
			delete(s.ccrAutoFollow, name)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

const maxAdminStoreEntriesR67 = 4096

func randomCryptoTokenB64R67(numBytes int) string {
	if numBytes <= 0 {
		numBytes = 24
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("crypto/rand failure: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func sha256HexStrR67(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hashSecuritySecretPBKDF2R67(secret string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(fmt.Sprintf("crypto/rand failure: %v", err))
	}
	dk := pbkdf2HMACSHA256R67([]byte(secret), salt, 4096, 32)
	return "$pbkdf2-sha256$4096$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(dk)
}

func sliceContainsStrR67(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func evictFIFOEntriesLockedR67(m map[string]map[string]any, limit int) {
	if len(m) < limit || limit <= 0 {
		return
	}
	type fifoEntry struct {
		key       string
		createdAt string
	}
	all := make([]fifoEntry, 0, len(m))
	for k, v := range m {
		ca, _ := v["created_at"].(string)
		all = append(all, fifoEntry{key: k, createdAt: ca})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].createdAt != all[j].createdAt {
			return all[i].createdAt < all[j].createdAt
		}
		return all[i].key < all[j].key
	})
	excess := len(m) - (limit - 1)
	for i := 0; i < excess && i < len(all); i++ {
		delete(m, all[i].key)
	}
}

func (s *Server) requestPrincipalAndConfiguredR67(r *http.Request) (*securityPrincipalR67, bool, int, string) {
	if s == nil {
		return nil, false, 0, ""
	}
	s.authMu.RLock()
	basicUser := strings.TrimSpace(s.basicAuthUser)
	basicPass := s.basicAuthPass
	proxyAPIKey := strings.TrimSpace(s.apiKey)
	s.authMu.RUnlock()

	s.mu.RLock()
	configured := basicUser != "" || proxyAPIKey != "" || s.hasDynamicSecurityLockedR67()
	s.mu.RUnlock()

	p := securityPrincipalFromRequestR67(r)
	if p != nil {
		return p, configured, 0, ""
	}
	if r == nil || strings.TrimSpace(r.Header.Get("Authorization")) == "" {
		if configured {
			path := ""
			if r != nil && r.URL != nil {
				path = r.URL.Path
			}
			return nil, true, http.StatusUnauthorized, "missing authentication credentials for REST request [" + path + "]"
		}
		return nil, false, 0, ""
	}
	dp, ok, st, reason := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, proxyAPIKey)
	if !ok {
		if st == 0 {
			st = http.StatusUnauthorized
		}
		return nil, configured, st, reason
	}
	return dp, configured, 0, ""
}

func principalIdentityKeyR96(p *securityPrincipalR67) string {
	if p == nil {
		return ""
	}
	if p.apiKeyID != "" {
		return "api_key:" + p.apiKeyID
	}
	if p.isServiceToken {
		return "svc:" + p.username
	}
	return "user:" + p.username
}

func (s *Server) requestPrincipalIdentityR67(r *http.Request) (string, bool) {
	p, _, _, _ := s.requestPrincipalAndConfiguredR67(r)
	if p == nil {
		return "", false
	}
	s.mu.RLock()
	isSuper := s.principalIsSuperuserLockedR67(p)
	s.mu.RUnlock()
	return principalIdentityKeyR96(p), isSuper
}

func (s *Server) principalHasClusterPrivLockedR67(p *securityPrincipalR67, needed ...string) bool {
	if p == nil {
		return false
	}
	if s.principalIsSuperuserLockedR67(p) {
		return true
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return true
	}
	for _, rm := range roleMaps {
		if roleHasClusterPrivilegeR67(rm, needed) {
			return true
		}
	}
	return false
}

func (s *Server) principalRunAsAllowedLockedR67(p *securityPrincipalR67, targetUser string) bool {
	if p == nil || targetUser == "" {
		return false
	}
	if strings.EqualFold(p.authType, "api_key") && (len(p.roleDescriptors) > 0 || p.hasRoleDescriptors) {
		return false
	}
	if p.username == targetUser {
		return true
	}
	if s.principalIsSuperuserLockedR67(p) {
		return true
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return true
	}
	for _, rm := range roleMaps {
		for _, pat := range extractRolesListFromAnyR67(rm["run_as"]) {
			if matchWildcardPattern(pat, targetUser) {
				return true
			}
		}
	}
	return false
}

func (s *Server) isRoleGrantedIndexPrivLockedR67(rm map[string]any, targetPat, priv string) bool {
	if rm == nil {
		return false
	}
	rawEntries := extractIndexEntriesSliceR68(rm)
	targets := resolveRBACTargetsLockedR67(s.indices, s.aliases, targetPat)
	for _, ent := range rawEntries {
		if ent == nil {
			continue
		}
		privs := extractRolesListFromAnyR67(ent["privileges"])
		privOK := false
		for _, p := range privs {
			if p == "all" || p == priv {
				privOK = true
				break
			}
		}
		if !privOK {
			continue
		}
		names := extractRolesListFromAnyR67(ent["names"])
		for _, pat := range names {
			if pat == "*" || pat == "_all" || pat == targetPat || matchWildcardPattern(pat, targetPat) {
				return true
			}
			for _, tgt := range targets {
				if matchWildcardPattern(pat, tgt) {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) isRoleGrantedAppPrivLockedR67(rm map[string]any, appName, resName, priv string) bool {
	if rm == nil {
		return false
	}
	rawApps, _ := rm["applications"].([]any)
	for _, item := range rawApps {
		am, ok := item.(map[string]any)
		if !ok || am == nil {
			continue
		}
		appPat, _ := am["application"].(string)
		if !matchWildcardPattern(appPat, appName) {
			continue
		}
		resources := extractRolesListFromAnyR67(am["resources"])
		resOK := len(resources) == 0 && resName == "*"
		for _, rp := range resources {
			if rp == "*" || matchWildcardPattern(rp, resName) {
				resOK = true
				break
			}
		}
		if !resOK {
			continue
		}
		privs := extractRolesListFromAnyR67(am["privileges"])
		for _, p := range privs {
			if p == "all" || p == "*" || p == priv {
				return true
			}
			if appDefs := s.securityPrivileges[appName]; appDefs != nil {
				if spec := appDefs[p]; spec != nil {
					for _, act := range extractRolesListFromAnyR67(spec["actions"]) {
						if act == priv || act == "*" || matchWildcardPattern(act, priv) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func (s *Server) evaluatePrincipalPrivilegesLockedR67(p *securityPrincipalR67, allowOpenDefault bool, body map[string]any) (bool, map[string]any, map[string]any, map[string]any) {
	var roleMaps []map[string]any
	isSuper := false
	if allowOpenDefault {
		isSuper = true
	} else if p != nil {
		if s.principalIsSuperuserLockedR67(p) {
			isSuper = true
		} else {
			roleMaps, isSuper = s.collectEffectiveRoleMapsLockedR67(p)
		}
	}

	hasAll := true
	clusterOut := make(map[string]any)
	if cList, ok := body["cluster"].([]any); ok {
		for _, item := range cList {
			cPriv := fmt.Sprintf("%v", item)
			allowed := isSuper
			if !allowed {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{cPriv}) {
						allowed = true
						break
					}
				}
			}
			clusterOut[cPriv] = allowed
			if !allowed {
				hasAll = false
			}
		}
	}
	indexOut := make(map[string]any)
	if iList, ok := body["index"].([]any); ok {
		for _, item := range iList {
			if im, okM := item.(map[string]any); okM {
				names, _ := im["names"].([]any)
				privs, _ := im["privileges"].([]any)
				for _, n := range names {
					nStr := fmt.Sprintf("%v", n)
					pm, _ := indexOut[nStr].(map[string]any)
					if pm == nil {
						pm = make(map[string]any, len(privs))
					}
					for _, pv := range privs {
						pStr := fmt.Sprintf("%v", pv)
						allowed := isSuper
						if !allowed {
							for _, rm := range roleMaps {
								if s.isRoleGrantedIndexPrivLockedR67(rm, nStr, pStr) {
									allowed = true
									break
								}
							}
						}
						pm[pStr] = allowed
						if !allowed {
							hasAll = false
						}
					}
					indexOut[nStr] = pm
				}
			}
		}
	}
	appOut := make(map[string]any)
	if aList, ok := body["application"].([]any); ok {
		for _, item := range aList {
			if am, okM := item.(map[string]any); okM {
				appName := fmt.Sprintf("%v", am["application"])
				privs, _ := am["privileges"].([]any)
				resList, _ := am["resources"].([]any)
				if len(resList) == 0 {
					resList = []any{"*"}
				}
				rmOut, _ := appOut[appName].(map[string]any)
				if rmOut == nil {
					rmOut = make(map[string]any, len(resList))
				}
				for _, rn := range resList {
					resStr := fmt.Sprintf("%v", rn)
					pm, _ := rmOut[resStr].(map[string]any)
					if pm == nil {
						pm = make(map[string]any, len(privs))
					}
					for _, pv := range privs {
						pStr := fmt.Sprintf("%v", pv)
						allowed := isSuper
						if !allowed {
							for _, rm := range roleMaps {
								if s.isRoleGrantedAppPrivLockedR67(rm, appName, resStr, pStr) {
									allowed = true
									break
								}
							}
						}
						pm[pStr] = allowed
						if !allowed {
							hasAll = false
						}
					}
					rmOut[resStr] = pm
				}
				appOut[appName] = rmOut
			}
		}
	}
	return hasAll, clusterOut, indexOut, appOut
}

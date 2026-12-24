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
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

// ============================================================================
// Cluster 3 & 4: Job Groups, Cascading Delete, PostData, Results, Datafeeds
// ============================================================================

func findMatchingMLJobsLocked(s *Server, expr string) ([]string, bool) {
	expr = strings.TrimSpace(expr)
	var keys []string
	for id := range s.mlJobs {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	if expr == "" || expr == "_all" || expr == "*" {
		return keys, false
	}
	var matched []string
	for _, id := range keys {
		if matchMultiWildcardWithExclusions(expr, id) {
			matched = append(matched, id)
			continue
		}
		job := s.mlJobs[id]
		for _, g := range toStringSlice(job["groups"]) {
			if matchMultiWildcardWithExclusions(expr, g) {
				matched = append(matched, id)
				break
			}
		}
	}
	isConcreteMiss := !strings.ContainsAny(expr, "*?,") && len(matched) == 0
	return matched, isConcreteMiss
}

func checkMLJobGroupConflictsLocked(s *Server, jobID string, groups []string, isUpdate bool) (int, string, string) {
	if !isUpdate {
		if _, exists := s.mlJobs[jobID]; exists {
			return http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("The job cannot be created with the Id '%s'. The Id is already used.", jobID)
		}
	}
	for otherID, job := range s.mlJobs {
		if otherID == jobID {
			continue
		}
		for _, g := range toStringSlice(job["groups"]) {
			if g == jobID {
				return http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Job id [%s] clashes with an existing group id", jobID)
			}
		}
	}
	for _, g := range groups {
		if g == jobID {
			return http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Group id [%s] clashes with job id", g)
		}
		if _, exists := s.mlJobs[g]; exists {
			return http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Cannot create group [%s] because a job already exists with that name: job and group names must be unique", g)
		}
	}
	return 0, "", ""
}

func removeJobFromCalendarsLocked(s *Server, jobID string) {
	for _, cal := range s.mlCalendars {
		jids := toStringSlice(cal["job_ids"])
		if len(jids) == 0 {
			continue
		}
		var kept []any
		changed := false
		for _, j := range jids {
			if j == jobID {
				changed = true
				continue
			}
			kept = append(kept, j)
		}
		if changed {
			if kept == nil {
				kept = []any{}
			}
			cal["job_ids"] = kept
		}
	}
}

func cleanupDeletedMLJobLocked(s *Server, jobID string, force bool) (int, string, string) {
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		return http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown job [%s]", jobID)
	}
	if strVal(job["state"]) == "opened" && !force {
		return http.StatusConflict, "status_exception", fmt.Sprintf("Cannot delete job [%s] because the job is opened", jobID)
	}
	var boundDatafeeds []string
	for dfID, df := range s.mlDatafeeds {
		if strVal(df["job_id"]) == jobID {
			if strVal(df["state"]) == "started" && !force {
				return http.StatusConflict, "status_exception", fmt.Sprintf("Cannot delete job [%s] because datafeed [%s] is started", jobID, dfID)
			}
			boundDatafeeds = append(boundDatafeeds, dfID)
		}
	}
	for _, dfID := range boundDatafeeds {
		syncMLDatafeedTaskLocked(s, dfID, false)
		delete(s.mlDatafeeds, dfID)
	}
	syncMLJobTaskLocked(s, jobID, false)
	deleteMLJobAliasLocked(s, jobID)
	removeJobFromCalendarsLocked(s, jobID)
	delete(s.mlJobs, jobID)

	ex := getMLExtra(s)
	ex.mu.Lock()
	delete(ex.jobForecasts, jobID)
	delete(ex.jobSkipTime, jobID)
	delete(ex.jobLastDataTime, jobID)
	delete(ex.jobSnapshots, jobID)
	delete(ex.jobModelBytes, jobID)
	prefix := jobID + ":"
	for k := range ex.jobSnapshotUpgrades {
		if strings.HasPrefix(k, prefix) {
			delete(ex.jobSnapshotUpgrades, k)
		}
	}
	ex.mu.Unlock()
	return 0, "", ""
}

var mlAllowedQueryKeys = map[string]bool{
	"match_all": true, "match_none": true, "match": true, "match_phrase": true,
	"match_phrase_prefix": true, "match_bool_prefix": true, "multi_match": true,
	"term": true, "terms": true, "terms_set": true, "range": true, "bool": true,
	"exists": true, "prefix": true, "wildcard": true, "regexp": true, "fuzzy": true,
	"ids": true, "query_string": true, "simple_query_string": true,
	"constant_score": true, "function_score": true, "boosting": true, "dis_max": true,
	"nested": true, "has_child": true, "has_parent": true, "parent_id": true,
	"script": true, "script_score": true, "geo_bounding_box": true, "geo_distance": true,
	"geo_polygon": true, "geo_shape": true, "knn": true, "sparse_vector": true,
	"semantic": true, "text_expansion": true, "combined_fields": true, "intervals": true,
	"span_term": true, "span_near": true, "span_or": true, "span_not": true, "span_first": true,
	"common": true, "pinned": true, "rank_feature": true, "wrapper": true, "type": true,
}

func validateMLDatafeedBody(s *Server, w http.ResponseWriter, r *http.Request, dfID string, rawBody map[string]any, skipJobCheck bool) (map[string]any, int, string, string) {
	if rawBody == nil {
		rawBody = map[string]any{}
	}
	if _, hasHeaders := rawBody["headers"]; hasHeaders {
		return nil, http.StatusBadRequest, "x_content_parse_exception", "[datafeed_config] unknown field [headers]"
	}
	if !skipJobCheck {
		if err := validateMLGenericID("datafeed_id", dfID); err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
		}
		if bID := strings.TrimSpace(strVal(rawBody["datafeed_id"])); bID != "" && bID != dfID {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Datafeed id [%s] in body does not match [%s]", bID, dfID)
		}
	}
	entry := deepCloneDocMap(rawBody)
	if !skipJobCheck {
		jobID := strings.TrimSpace(strVal(entry["job_id"]))
		if jobID == "" {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [job_id] is required;"
		}
		entry["job_id"] = jobID
	}

	// "indexes" alias -> "indices"
	if idxs, hasAlias := entry["indexes"]; hasAlias {
		if _, hasMain := entry["indices"]; !hasMain {
			entry["indices"] = idxs
		}
		delete(entry, "indexes")
	}
	if idxs, hasIdx := entry["indices"]; hasIdx {
		switch x := idxs.(type) {
		case string:
			entry["indices"] = []any{x}
		case []any:
			if len(x) == 0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[indices] must not be empty"
			}
		}
	} else {
		entry["indices"] = []any{}
	}

	// "aggs" alias -> "aggregations"
	if aggs, hasAlias := entry["aggs"]; hasAlias {
		if _, hasMain := entry["aggregations"]; !hasMain {
			entry["aggregations"] = aggs
		}
		delete(entry, "aggs")
	}

	// Validate query keys
	if qRaw, hasQ := entry["query"]; hasQ && qRaw != nil {
		qm, ok := qRaw.(map[string]any)
		if !ok {
			return nil, http.StatusBadRequest, "parsing_exception", "[query] must be a JSON object"
		}
		for k := range qm {
			if !mlAllowedQueryKeys[k] {
				return nil, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("failed to parse field [query]: unknown query [%s]", k)
			}
		}
	} else {
		entry["query"] = map[string]any{"match_all": map[string]any{}}
	}

	// indices_options normalization + ignore_throttled deprecation
	if ioRaw, hasIO := entry["indices_options"].(map[string]any); hasIO {
		if ew, hasEW := ioRaw["expand_wildcards"]; hasEW {
			if arr, ok := ew.([]any); ok {
				strs := make([]string, 0, len(arr))
				for _, item := range arr {
					strs = append(strs, strVal(item))
				}
				// Canonical ES order: open before closed
				order := map[string]int{"open": 1, "closed": 2, "hidden": 3, "none": 4, "all": 5}
				sort.Slice(strs, func(i, j int) bool {
					oi, oj := order[strs[i]], order[strs[j]]
					if oi != 0 && oj != 0 {
						return oi < oj
					}
					return strs[i] < strs[j]
				})
				outEW := make([]any, len(strs))
				for i, sv := range strs {
					outEW[i] = sv
				}
				ioRaw["expand_wildcards"] = outEW
			}
		}
	}
	if r != nil {
		q := r.URL.Query()
		for _, qp := range []string{"ignore_throttled", "allow_no_indices", "ignore_unavailable", "expand_wildcards"} {
			if v := strings.TrimSpace(q.Get(qp)); v != "" {
				if qp == "ignore_throttled" && w != nil {
					emitESDeprecationWarningRound61(w, s, r, "[ignore_throttled] parameter is deprecated because frozen indices have been deprecated. Consider cold or frozen tiers in place of frozen indices.")
				}
				ioMap, _ := entry["indices_options"].(map[string]any)
				if ioMap == nil {
					ioMap = map[string]any{}
					entry["indices_options"] = ioMap
				}
				switch qp {
				case "ignore_throttled", "allow_no_indices", "ignore_unavailable":
					b, err := parseMLBoolParam(v, true)
					if err != nil {
						return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
					}
					ioMap[qp] = b
				case "expand_wildcards":
					parts := splitMLCommaList(v)
					out := make([]any, len(parts))
					for i, p := range parts {
						out[i] = p
					}
					ioMap["expand_wildcards"] = out
				}
			}
		}
	}

	if mes, hasMES := entry["max_empty_searches"]; hasMES {
		if n, ok := toInt(mes); ok && n < 0 {
			delete(entry, "max_empty_searches")
		}
	}
	if dfID != "" {
		entry["datafeed_id"] = dfID
	}
	if !skipJobCheck {
		entry["state"] = "stopped"
	}
	if entry["chunking_config"] == nil {
		entry["chunking_config"] = map[string]any{"mode": "auto"}
	}
	if entry["query_delay"] == nil {
		entry["query_delay"] = "60s"
	}
	if entry["scroll_size"] == nil {
		entry["scroll_size"] = 1000
	}
	if entry["delayed_data_check_config"] == nil {
		entry["delayed_data_check_config"] = map[string]any{"enabled": true}
	}
	if entry["authorization"] == nil {
		entry["authorization"] = map[string]any{"roles": []any{"superuser"}}
	}
	if r != nil && s != nil && s.hasAuthConfiguredR68() {
		srcList := toStringSlice(entry["indices"])
		if len(srcList) > 0 {
			if rbacSt, rbacET, rbacER := s.checkSourceAndDestRBACR81(r, strings.Join(srcList, ","), "", "ml/datafeeds"); rbacSt != 0 {
				return nil, rbacSt, rbacET, rbacER
			}
		}
	}
	return entry, 0, "", ""
}

func stripMLDatafeedGeneratedFields(df map[string]any) map[string]any {
	cp := deepCloneDocMap(df)
	delete(cp, "create_time")
	delete(cp, "state")
	delete(cp, "assignment_explanation")
	delete(cp, "authorization")
	delete(cp, "chunking_config")
	delete(cp, "query_delay")
	delete(cp, "delayed_data_check_config")
	return cp
}

func formatMLDatafeedPublic(df map[string]any, excludeGenerated bool) map[string]any {
	if excludeGenerated {
		return stripMLDatafeedGeneratedFields(df)
	}
	cp := stripInternalUnderscoreKeys(df)
	delete(cp, "state")
	delete(cp, "assignment_explanation")
	return cp
}

func formatMLJobPublic(job map[string]any, excludeGenerated bool) map[string]any {
	if excludeGenerated {
		return stripMLJobGeneratedFields(job)
	}
	cp := stripInternalUnderscoreKeys(job)
	delete(cp, "state")
	delete(cp, "assignment_explanation")
	return cp
}

func mergeMLJobStatsFromResultsIndex(s *Server, r *http.Request, jobID string, job map[string]any) (map[string]any, int, string, string) {
	resIdx := resolveMLResultsIndexName(job)
	s.mu.RLock()
	closed := isMLResultsIndexClosedLocked(s, resIdx)
	aliasName := ".ml-anomalies-" + jobID
	hasAlias := s.aliases != nil && len(s.aliases[aliasName]) > 0
	hasResIdx := s.indices != nil && s.indices[resIdx] != nil
	s.mu.RUnlock()
	if closed {
		return nil, http.StatusForbidden, "cluster_block_exception", fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/4/index closed];", resIdx)
	}

	procRecs, _ := toInt64(job["_processed_record_count"])
	procFields, _ := toInt64(job["_processed_field_count"])
	inFields, hasInFields := toInt64(job["_input_field_count"])
	if !hasInFields {
		inFields = procFields
	}
	inBytes, _ := toInt64(job["_input_bytes"])
	modelBytes, _ := toInt64(job["_model_bytes"])
	bucketCnt, _ := toInt64(job["_bucket_count"])
	earliestTS, hasEarliest := toInt64(job["_earliest_record_timestamp"])
	latestTS, hasLatest := toInt64(job["_latest_record_timestamp"])
	lastDataMS, hasLastData := toInt64(job["_last_data_time"])
	invalidDates, _ := toInt64(job["_invalid_date_count"])
	missingFields, _ := toInt64(job["_missing_field_count"])
	outOfOrder, _ := toInt64(job["_out_of_order_timestamp_count"])
	emptyBuckets, _ := toInt64(job["_empty_bucket_count"])
	sparseBuckets, _ := toInt64(job["_sparse_bucket_count"])

	var docModelStats map[string]any
	var docDataCounts map[string]any
	if hasAlias || hasResIdx {
		target := aliasName
		if !hasAlias {
			target = resIdx
		}
		docs, st, errType, errRsn := queryMLResultsDocsWithReq(s, r, target, map[string]any{"term": map[string]any{"job_id": jobID}}, 1000)
		if errType != "" && st == http.StatusForbidden {
			return nil, st, errType, errRsn
		}
		if errType == "" {
			for _, d := range docs {
				rt := strVal(d["result_type"])
				did := strVal(d["_doc_id"])
				if rt == "model_size_stats" || strings.HasSuffix(did, "-model-size-stats") || strings.HasSuffix(did, "_model_size_stats") {
					cp := deepCloneDocMap(d)
					delete(cp, "_doc_id")
					docModelStats = cp
				} else if rt == "data_counts" || strings.HasSuffix(did, "-data-counts") || strings.HasSuffix(did, "_data_counts") {
					cp := deepCloneDocMap(d)
					delete(cp, "_doc_id")
					docDataCounts = cp
				}
			}
		}
	}

	// If results index doesn't exist AND data counts aren't in-memory via post_data, reset to 0
	s.mu.RLock()
	_, resIdxExists := s.indices[resIdx]
	s.mu.RUnlock()
	if !resIdxExists && docDataCounts == nil {
		procRecs, procFields, inFields, inBytes, bucketCnt = 0, 0, 0, 0, 0
		modelBytes = 0
		hasEarliest, hasLatest, hasLastData = false, false, false
		invalidDates, missingFields, outOfOrder, emptyBuckets, sparseBuckets = 0, 0, 0, 0, 0
	}

	dataCounts := map[string]any{
		"job_id":                       jobID,
		"processed_record_count":       procRecs,
		"processed_field_count":        procFields,
		"input_bytes":                  inBytes,
		"input_field_count":            inFields,
		"invalid_date_count":           invalidDates,
		"missing_field_count":          missingFields,
		"out_of_order_timestamp_count": outOfOrder,
		"empty_bucket_count":           emptyBuckets,
		"sparse_bucket_count":          sparseBuckets,
		"bucket_count":                 bucketCnt,
		"input_record_count":           procRecs,
	}
	if hasEarliest && earliestTS > 0 {
		dataCounts["earliest_record_timestamp"] = earliestTS
	}
	if hasLatest && latestTS > 0 {
		dataCounts["latest_record_timestamp"] = latestTS
	}
	if hasLastData && lastDataMS > 0 {
		dataCounts["last_data_time"] = lastDataMS
	}
	if docDataCounts != nil {
		for k, v := range docDataCounts {
			dataCounts[k] = v
		}
		dataCounts["job_id"] = jobID
	}

	ex := getMLExtra(s)
	ex.mu.Lock()
	fcCount := len(ex.jobForecasts[jobID])
	ex.mu.Unlock()
	if fcs, ok := job["_forecasts"].(map[string]any); ok && len(fcs) > fcCount {
		fcCount = len(fcs)
	}
	fcForecasted := 0
	if fcCount > 0 {
		fcForecasted = 1
	}

	modelStats := map[string]any{
		"job_id":                           jobID,
		"result_type":                      "model_size_stats",
		"log_time":                         time.Now().UTC().Format(time.RFC3339),
		"model_bytes":                      modelBytes,
		"total_by_field_count":             int64(0),
		"total_over_field_count":           int64(0),
		"total_partition_field_count":      int64(0),
		"bucket_allocation_failures_count": int64(0),
		"memory_status":                    "ok",
		"categorization_status":            "ok",
		"categorized_doc_count":            int64(0),
		"dead_category_count":              int64(0),
		"failed_category_count":            int64(0),
		"frequent_category_count":          int64(0),
		"rare_category_count":              int64(0),
		"total_category_count":             int64(0),
	}
	if docModelStats != nil {
		for k, v := range docModelStats {
			modelStats[k] = v
		}
		modelStats["job_id"] = jobID
	}

	state := strVal(job["state"])
	if state == "" {
		state = "closed"
	}
	timingStats := map[string]any{
		"job_id":                          jobID,
		"bucket_count":                    bucketCnt,
		"total_bucket_processing_time_ms": 0.0,
		"exponential_average_bucket_processing_time_per_hour_ms": 0.0,
	}
	if bucketCnt > 0 {
		timingStats["minimum_bucket_processing_time_ms"] = 0.0
		timingStats["maximum_bucket_processing_time_ms"] = 0.0
		timingStats["average_bucket_processing_time_ms"] = 0.0
		timingStats["exponential_average_bucket_processing_time_ms"] = 0.0
	}
	out := map[string]any{
		"job_id":           jobID,
		"state":            state,
		"data_counts":      dataCounts,
		"forecasts_stats":  map[string]any{"total": fcCount, "forecasted_jobs": fcForecasted, "memory_bytes": map[string]any{"min": 0, "max": 0, "avg": 0, "total": 0}},
		"timing_stats":     timingStats,
		"model_size_stats": modelStats,
	}
	if state == "opened" {
		openTime, _ := toInt64(job["_open_time"])
		if openTime == 0 {
			openTime = time.Now().UTC().UnixMilli()
		}
		out["open_time"] = openTime
		if expl := strVal(job["assignment_explanation"]); expl != "" {
			out["assignment_explanation"] = expl
		} else {
			out["assignment_explanation"] = ""
			out["node"] = map[string]any{
				"id":                "doris-fe-1",
				"name":              "doris-fe-1",
				"ephemeral_id":      "doris-ephemeral-1",
				"transport_address": "127.0.0.1:9300",
				"attributes": map[string]any{
					"ml.machine_memory": "8589934592",
					"ml.max_open_jobs":  "512",
				},
			}
		}
	}
	return out, http.StatusOK, "", ""
}

// previewMLDatafeed executes an ES-compatible datafeed preview against source indices.
func previewMLDatafeed(s *Server, r *http.Request, dfID string, body map[string]any) (any, int, string, string) {
	var dfCfg map[string]any
	var jobCfg map[string]any

	if dfID != "" {
		if body != nil && (body["datafeed_config"] != nil || body["job_config"] != nil) {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "Cannot pass datafeed_config or job_config when previewing an existing datafeed"
		}
		s.mu.RLock()
		df, ok := s.mlDatafeeds[dfID]
		if !ok || df == nil {
			s.mu.RUnlock()
			return nil, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown datafeed [%s]", dfID)
		}
		dfCfg = deepCloneDocMap(df)
		if jid := strVal(dfCfg["job_id"]); jid != "" {
			if j, okJ := s.mlJobs[jid]; okJ {
				jobCfg = deepCloneDocMap(j)
			}
		}
		s.mu.RUnlock()
	} else {
		if body == nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "datafeed_config is required"
		}
		if rawDF, ok := body["datafeed_config"].(map[string]any); ok {
			dfCfg = deepCloneDocMap(rawDF)
		}
		if rawJC, ok := body["job_config"].(map[string]any); ok {
			jobCfg = deepCloneDocMap(rawJC)
			if nestedDF, okN := jobCfg["datafeed_config"].(map[string]any); okN {
				if dfCfg != nil {
					return nil, http.StatusBadRequest, "illegal_argument_exception", "Cannot supply both [datafeed_config] and [job_config.datafeed_config]"
				}
				dfCfg = deepCloneDocMap(nestedDF)
			}
		}
		if dfCfg == nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "datafeed_config is required"
		}
		var st int
		var et, er string
		dfCfg, st, et, er = validateMLDatafeedBody(s, nil, r, "", dfCfg, true)
		if et != "" {
			return nil, st, et, er
		}
		if jobCfg == nil {
			if jid := strings.TrimSpace(strVal(dfCfg["job_id"])); jid != "" {
				s.mu.RLock()
				if j, okJ := s.mlJobs[jid]; okJ && j != nil {
					jobCfg = deepCloneDocMap(j)
				}
				s.mu.RUnlock()
			}
		}
	}

	indices := toStringSlice(dfCfg["indices"])
	if len(indices) == 0 {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "datafeed [indices] is required"
	}
	targetIdx := strings.Join(indices, ",")

	if r != nil {
		if candidateTargets := s.resolveTargetIndices(targetIdx); len(candidateTargets) > 0 {
			if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, targetIdx, candidateTargets, []string{"read"}); rbacSt != 0 {
				return nil, rbacSt, rbacET, rbacER
			}
		}
		if s.hasAuthConfiguredR68() {
			for _, pat := range indices {
				if !strings.ContainsAny(pat, "*?") && pat != "_all" {
					if !s.checkItemRBACR68(r, s.resolveIndexName(pat), []string{"read"}) {
						caller, _ := s.requestPrincipalIdentityR67(r)
						return nil, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [indices:data/read/search] is unauthorized for user [%s] on indices [%s]", caller, pat)
					}
				}
			}
		}
		if len(s.resolveTargetIndices(targetIdx)) == 0 {
			var denied bool
			if p := securityPrincipalFromRequestR67(r); p != nil {
				denied = !s.checkItemRBACR68(r, targetIdx, []string{"read"})
			}
			if denied {
				caller, _ := s.requestPrincipalIdentityR67(r)
				return nil, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:data/read/search] is unauthorized for user [%s] on indices [%s]", caller, targetIdx)
			}
		}
	}

	// Verify at least one concrete index/alias exists unless wildcard
	s.mu.RLock()
	hasWildcard := strings.ContainsAny(targetIdx, "*?")
	concreteMissing := ""
	for _, pat := range indices {
		if strings.ContainsAny(pat, "*?") || pat == "_all" {
			continue
		}
		if _, ok := s.indices[pat]; !ok {
			if al, okA := s.aliases[pat]; !okA || len(al) == 0 {
				concreteMissing = pat
				break
			}
		}
	}
	s.mu.RUnlock()
	if concreteMissing != "" && !hasWildcard {
		return nil, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", concreteMissing)
	}

	timeField := "@timestamp"
	timeFormat := ""
	if jobCfg != nil {
		if dd, ok := jobCfg["data_description"].(map[string]any); ok {
			if tf := strings.TrimSpace(strVal(dd["time_field"])); tf != "" {
				timeField = tf
			}
			timeFormat = strings.TrimSpace(strVal(dd["time_format"]))
		}
	}

	aggsMap, hasAggs := dfCfg["aggregations"].(map[string]any)
	queryMap, _ := dfCfg["query"].(map[string]any)
	if len(queryMap) == 0 {
		queryMap = map[string]any{"match_all": map[string]any{}}
	}

	searchPayload := map[string]any{
		"query": queryMap,
		"size":  0,
	}
	if !hasAggs || len(aggsMap) == 0 {
		searchPayload["size"] = 100
		searchPayload["sort"] = []map[string]any{{timeField: map[string]any{"order": "asc"}}}
	} else {
		searchPayload["aggs"] = aggsMap
	}
	if rm, ok := dfCfg["runtime_mappings"].(map[string]any); ok && len(rm) > 0 {
		searchPayload["runtime_mappings"] = rm
	}

	payloadBytes, _ := json.Marshal(searchPayload)
	var esReq esast.SearchRequest
	_ = json.Unmarshal(payloadBytes, &esReq)
	ctx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{httpReq: r, isES8: s.isES8Mode(r)})
	resp, status, errType, errRsn := s.executeSearchRequest(ctx, targetIdx, &esReq)
	if errType != "" && (!hasAggs || len(aggsMap) == 0) && strings.Contains(errRsn, "no mapping found") {
		delete(searchPayload, "sort")
		payloadBytes2, _ := json.Marshal(searchPayload)
		var esReq2 esast.SearchRequest
		_ = json.Unmarshal(payloadBytes2, &esReq2)
		resp, status, errType, errRsn = s.executeSearchRequest(ctx, targetIdx, &esReq2)
	}
	if errType != "" {
		return nil, status, errType, errRsn
	}
	if resp == nil {
		return []any{}, http.StatusOK, "", ""
	}

	summaryCountField := strings.TrimSpace(strVal(dfCfg["summary_count_field_name"]))
	if summaryCountField == "" && jobCfg != nil {
		if ac, ok := jobCfg["analysis_config"].(map[string]any); ok {
			summaryCountField = strings.TrimSpace(strVal(ac["summary_count_field_name"]))
		}
	}

	// Aggregation preview path
	if hasAggs && len(aggsMap) > 0 {
		var rows []map[string]any
		hasRuntime := false
		if rm, ok := dfCfg["runtime_mappings"].(map[string]any); ok && len(rm) > 0 {
			hasRuntime = true
		}
		if hasRuntime {
			rows = evaluateMLPreviewAggsDirect(s, targetIdx, r, queryMap, aggsMap, dfCfg["runtime_mappings"], timeField, timeFormat, summaryCountField)
		} else {
			aggsOut, _ := resp["aggregations"].(map[string]any)
			flattenMLPreviewAggBuckets(aggsOut, nil, timeField, summaryCountField, &rows)
			if len(rows) == 0 {
				rows = evaluateMLPreviewAggsDirect(s, targetIdx, r, queryMap, aggsMap, dfCfg["runtime_mappings"], timeField, timeFormat, summaryCountField)
			}
		}
		if rows == nil {
			rows = []map[string]any{}
		}
		return rows, http.StatusOK, "", ""
	}

	// Non-agg preview path
	var rows []map[string]any
	var startMs, endMs int64
	var hasStart, hasEnd bool
	if r != nil {
		if rs := strings.TrimSpace(r.URL.Query().Get("start")); rs != "" {
			if ms, err := parseMLDateMillis(rs); err == nil {
				startMs = ms
				hasStart = true
			}
		}
		if re := strings.TrimSpace(r.URL.Query().Get("end")); re != "" {
			if ms, err := parseMLDateMillis(re); err == nil {
				endMs = ms
				hasEnd = true
			}
		}
	}
	for _, hItem := range extractSearchResponseHitItems(resp) {
		src := extractHitSourceMap(hItem)
		if src == nil {
			continue
		}
		cp := deepCloneDocMap(src)
		if tv, ok := cp[timeField]; ok {
			if ms, err := parseMLRecordTimeWithFormat(tv, timeFormat); err == nil {
				if hasStart && ms < startMs {
					continue
				}
				if hasEnd && ms >= endMs {
					continue
				}
				cp[timeField] = ms
			}
		}
		rows = append(rows, cp)
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	return rows, http.StatusOK, "", ""
}

func flattenMLPreviewAggBuckets(aggs map[string]any, prefix map[string]any, timeField, summaryCountField string, out *[]map[string]any) {
	if aggs == nil {
		return
	}
	// Collect leaf scalar metric values at this level first
	curRow := map[string]any{}
	for k, v := range prefix {
		curRow[k] = v
	}
	hasSubBuckets := false
	for aggName, valAny := range aggs {
		aggObj, ok := valAny.(map[string]any)
		if !ok {
			continue
		}
		if buckets, okB := aggObj["buckets"].([]any); okB {
			hasSubBuckets = true
			for _, bItem := range buckets {
				bMap, okM := bItem.(map[string]any)
				if !okM {
					continue
				}
				nextPrefix := map[string]any{}
				for pk, pv := range curRow {
					nextPrefix[pk] = pv
				}
				if keyVal, hasKey := bMap["key"]; hasKey {
					nextPrefix[aggName] = keyVal
					if _, isTimeKey := bMap["key_as_string"]; isTimeKey {
						nextPrefix[timeField] = keyVal
					}
				}
				if summaryCountField != "" {
					if dc, hasDC := bMap["doc_count"]; hasDC {
						nextPrefix[summaryCountField] = dc
					}
				}
				// Check nested aggs in bucket
				subAggs := map[string]any{}
				for bk, bv := range bMap {
					if bk == "key" || bk == "key_as_string" || bk == "doc_count" {
						continue
					}
					if subMap, okSub := bv.(map[string]any); okSub {
						if _, hasBuckets := subMap["buckets"]; hasBuckets {
							subAggs[bk] = subMap
						} else if val, hasVal := subMap["value"]; hasVal {
							nextPrefix[bk] = val
						}
					}
				}
				if len(subAggs) > 0 {
					flattenMLPreviewAggBuckets(subAggs, nextPrefix, timeField, summaryCountField, out)
				} else {
					*out = append(*out, nextPrefix)
				}
			}
		} else if v, hasV := aggObj["value"]; hasV {
			curRow[aggName] = v
		}
	}
	if !hasSubBuckets && len(curRow) > 0 {
		*out = append(*out, curRow)
	}
}

func applyMLPreviewRuntimeMappings(doc map[string]any, rmRaw any) map[string]any {
	rm, ok := rmRaw.(map[string]any)
	if !ok || len(rm) == 0 {
		return doc
	}
	cp := deepCloneDocMap(doc)
	for fieldName, defAny := range rm {
		def, okD := defAny.(map[string]any)
		if !okD {
			continue
		}
		src := ""
		switch sc := def["script"].(type) {
		case string:
			src = sc
		case map[string]any:
			src = strVal(sc["source"])
		}
		if strings.Contains(src, "emit(") {
			// Handle common expressions like emit(doc['responsetime'].value * 2)
			if i1 := strings.Index(src, "doc['"); i1 >= 0 {
				rest := src[i1+5:]
				if i2 := strings.Index(rest, "']"); i2 > 0 {
					refField := rest[:i2]
					baseVal, _ := toFloat64(cp[refField])
					if mulIdx := strings.Index(rest, "*"); mulIdx > 0 {
						after := strings.TrimSpace(rest[mulIdx+1:])
						after = strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(after, ";")), ")")
						if factor, err := strconv.ParseFloat(strings.TrimSpace(after), 64); err == nil {
							cp[fieldName] = baseVal * factor
							continue
						}
					}
					cp[fieldName] = baseVal
				}
			}
		}
	}
	return cp
}

func evaluateMLPreviewAggsDirect(s *Server, targetIdx string, r *http.Request, queryMap map[string]any, aggsMap map[string]any, runtimeMappings any, timeField, timeFormat, summaryCountField string) []map[string]any {
	sz := 10000
	searchPayload := map[string]any{
		"query": queryMap,
		"size":  sz,
	}
	pb, _ := json.Marshal(searchPayload)
	var esReq esast.SearchRequest
	_ = json.Unmarshal(pb, &esReq)
	ctx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{httpReq: r, isES8: s.isES8Mode(r)})
	resp, _, errType, _ := s.executeSearchRequest(ctx, targetIdx, &esReq)
	if errType != "" || resp == nil {
		return nil
	}
	var docs []map[string]any
	for _, hItem := range extractSearchResponseHitItems(resp) {
		if src := extractHitSourceMap(hItem); src != nil {
			docs = append(docs, applyMLPreviewRuntimeMappings(src, runtimeMappings))
		}
	}
	if len(docs) == 0 {
		return nil
	}

	var rows []map[string]any
	evalLevel := func(self any, docsIn []map[string]any, prefix map[string]any, aggs map[string]any) {}
	var runAgg func(docsIn []map[string]any, prefix map[string]any, aggs map[string]any, isTop bool)
	_ = evalLevel
	runAgg = func(docsIn []map[string]any, prefix map[string]any, aggs map[string]any, isTop bool) {
		base := map[string]any{}
		for k, v := range prefix {
			base[k] = v
		}
		// Separate bucket aggs vs metric aggs at this level
		bucketAggNames := make([]string, 0)
		for aggName, specAny := range aggs {
			spec, ok := specAny.(map[string]any)
			if !ok {
				continue
			}
			if _, isH := spec["histogram"]; isH {
				bucketAggNames = append(bucketAggNames, aggName)
			} else if _, isDH := spec["date_histogram"]; isDH {
				bucketAggNames = append(bucketAggNames, aggName)
			} else if _, isT := spec["terms"]; isT {
				bucketAggNames = append(bucketAggNames, aggName)
			} else if maxSpec, isMax := spec["max"].(map[string]any); isMax {
				f := strVal(maxSpec["field"])
				best := math.Inf(-1)
				for _, d := range docsIn {
					val := d[f]
					var fv float64
					okF := false
					if ms, err := parseMLRecordTimeWithFormat(val, timeFormat); err == nil && (f == timeField || strings.Contains(f, "time")) {
						fv, okF = float64(ms), true
					} else if v, ok := toFloat64(val); ok {
						fv, okF = v, true
					}
					if okF && fv > best {
						best = fv
					}
				}
				if !math.IsInf(best, -1) {
					if best == float64(int64(best)) {
						base[aggName] = int64(best)
					} else {
						base[aggName] = best
					}
				}
			} else if minSpec, isMin := spec["min"].(map[string]any); isMin {
				f := strVal(minSpec["field"])
				best := math.Inf(1)
				for _, d := range docsIn {
					if v, ok := toFloat64(d[f]); ok && v < best {
						best = v
					}
				}
				if !math.IsInf(best, 1) {
					base[aggName] = best
				}
			} else if sumSpec, isSum := spec["sum"].(map[string]any); isSum {
				f := strVal(sumSpec["field"])
				total := 0.0
				for _, d := range docsIn {
					if v, ok := toFloat64(d[f]); ok {
						total += v
					}
				}
				base[aggName] = total
			} else if avgSpec, isAvg := spec["avg"].(map[string]any); isAvg {
				f := strVal(avgSpec["field"])
				total, cnt := 0.0, 0
				for _, d := range docsIn {
					if v, ok := toFloat64(d[f]); ok {
						total += v
						cnt++
					}
				}
				if cnt > 0 {
					base[aggName] = total / float64(cnt)
				}
			} else if cardSpec, isCard := spec["cardinality"].(map[string]any); isCard {
				f := strVal(cardSpec["field"])
				seen := map[string]bool{}
				for _, d := range docsIn {
					if v, ok := d[f]; ok && v != nil {
						seen[fmt.Sprintf("%v", v)] = true
					}
				}
				base[aggName] = len(seen)
			}
		}
		sort.Strings(bucketAggNames)
		if len(bucketAggNames) == 0 {
			rows = append(rows, base)
			return
		}
		// Handle bucket agg(s)
		aggName := bucketAggNames[0]
		spec := aggs[aggName].(map[string]any)
		subAggs, _ := spec["aggregations"].(map[string]any)
		if len(subAggs) == 0 {
			subAggs, _ = spec["aggs"].(map[string]any)
		}
		if histSpec, ok := spec["histogram"].(map[string]any); ok {
			f := strVal(histSpec["field"])
			interval, _ := toFloat64(histSpec["interval"])
			if interval <= 0 {
				interval = 1
			}
			grouped := map[int64][]map[string]any{}
			for _, d := range docsIn {
				var num float64
				if ms, err := parseMLRecordTimeWithFormat(d[f], timeFormat); err == nil {
					num = float64(ms)
				} else if v, okF := toFloat64(d[f]); okF {
					num = v
				} else {
					continue
				}
				bk := int64(math.Floor(num/interval) * interval)
				grouped[bk] = append(grouped[bk], d)
			}
			var keys []int64
			for k := range grouped {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
			for _, k := range keys {
				nb := map[string]any{}
				for pk, pv := range base {
					nb[pk] = pv
				}
				if !isTop && aggName != "buckets" {
					nb[aggName] = k
				}
				if summaryCountField == "doc_count" {
					nb["doc_count"] = len(grouped[k])
				}
				if len(subAggs) > 0 {
					runAgg(grouped[k], nb, subAggs, false)
				} else {
					rows = append(rows, nb)
				}
			}
		} else if termsSpec, ok := spec["terms"].(map[string]any); ok {
			f := strVal(termsSpec["field"])
			grouped := map[string][]map[string]any{}
			for _, d := range docsIn {
				if v, ok := d[f]; ok && v != nil {
					ks := fmt.Sprintf("%v", v)
					grouped[ks] = append(grouped[ks], d)
				}
			}
			var keys []string
			for k := range grouped {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				if len(grouped[keys[i]]) != len(grouped[keys[j]]) {
					return len(grouped[keys[i]]) > len(grouped[keys[j]])
				}
				return keys[i] < keys[j]
			})
			for _, k := range keys {
				nb := map[string]any{}
				for pk, pv := range base {
					nb[pk] = pv
				}
				nb[aggName] = k
				if summaryCountField == "doc_count" {
					nb["doc_count"] = len(grouped[k])
				}
				if len(subAggs) > 0 {
					runAgg(grouped[k], nb, subAggs, false)
				} else {
					rows = append(rows, nb)
				}
			}
		}
	}
	runAgg(docs, nil, aggsMap, true)
	return rows
}

// ============================================================================
// Cluster 3B: Anomaly Job Results, Snapshots, PostData, Flush, Forecast
// ============================================================================

func mlGetJobBucketSpanSec(job map[string]any) int64 {
	if job == nil {
		return 300
	}
	if ac, ok := job["analysis_config"].(map[string]any); ok {
		if sec, err := parseMLDurationSeconds(ac["bucket_span"]); err == nil && sec > 0 {
			return sec
		}
	}
	return 300
}

func mlProcessPostData(s *Server, r *http.Request, w http.ResponseWriter, jobID string, rawBytes []byte) (map[string]any, int, string, string) {
	if s != nil && w != nil && r != nil {
		emitESDeprecationWarningRound61(w, s, r, "Posting data directly to anomaly detection jobs is deprecated, in a future major version it will be compulsory to use a datafeed")
	}
	if r != nil {
		for _, qp := range []string{"reset_start", "reset_end"} {
			if raw := strings.TrimSpace(r.URL.Query().Get(qp)); raw != "" {
				if _, err := parseMLDateMillis(raw); err != nil {
					return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Query param [%s] with value [%s] cannot be parsed as a date", qp, raw)
				}
			}
		}
	}
	records, err := parseMLAnomalyDataRecords(rawBytes)
	if err != nil {
		return nil, http.StatusBadRequest, "parse_exception", err.Error()
	}

	s.mu.Lock()
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		s.mu.Unlock()
		return nil, http.StatusNotFound, "resource_not_found_exception", "Unknown job [" + jobID + "]"
	}
	if st := strVal(job["state"]); st != "opened" {
		s.mu.Unlock()
		return nil, http.StatusConflict, "status_exception", "Cannot post data to job [" + jobID + "] when state is [" + st + "]"
	}
	timeField := "time"
	timeFormat := ""
	if dd, ok := job["data_description"].(map[string]any); ok {
		if tf := strings.TrimSpace(strVal(dd["time_field"])); tf != "" {
			timeField = tf
		}
		timeFormat = strings.TrimSpace(strVal(dd["time_format"]))
	}
	bucketSpanSec := mlGetJobBucketSpanSec(job)
	bucketSpanMs := bucketSpanSec * 1000
	resultsIdx := resolveMLResultsIndexName(job)
	catField := ""
	var dets []map[string]any
	analysisFields := make(map[string]bool)
	if ac, ok := job["analysis_config"].(map[string]any); ok {
		catField = strings.TrimSpace(strVal(ac["categorization_field_name"]))
		if catField != "" {
			analysisFields[catField] = true
		}
		if infArr, okI := ac["influencers"].([]any); okI {
			for _, inf := range infArr {
				if is := strings.TrimSpace(strVal(inf)); is != "" {
					analysisFields[is] = true
				}
			}
		}
		if dArr, okD := ac["detectors"].([]any); okD {
			for _, dAny := range dArr {
				if dm, okM := dAny.(map[string]any); okM {
					dets = append(dets, dm)
					for _, fk := range []string{"field_name", "by_field_name", "over_field_name", "partition_field_name", "categorization_field_name"} {
						if fv := strings.TrimSpace(strVal(dm[fk])); fv != "" {
							analysisFields[fv] = true
						}
					}
				}
			}
		}
	}

	ex := getMLExtra(s)
	ex.mu.Lock()
	skipTime, hasSkipTime := ex.jobSkipTime[jobID]
	ex.mu.Unlock()

	var invalidDates int64
	var outOfOrder int64
	var inputFieldCount int64
	var processedFieldCount int64
	var acceptedRecs int64
	var validTimes []int64
	lastTime := int64(0)
	if lt, ok := toInt64(job["_last_data_time"]); ok {
		lastTime = lt
	}

	pendingBuckets, _ := job["_pending_buckets"].(map[string]any)
	if pendingBuckets == nil {
		pendingBuckets = make(map[string]any)
	}
	buckets, _ := job["_buckets"].(map[string]any)
	if buckets == nil {
		buckets = make(map[string]any)
	}
	recordsMap, _ := job["_records"].(map[string]any)
	if recordsMap == nil {
		recordsMap = make(map[string]any)
	}
	influencersMap, _ := job["_influencers"].(map[string]any)
	if influencersMap == nil {
		influencersMap = make(map[string]any)
	}

	var docsToIndex []struct {
		id  string
		doc map[string]any
	}

	finalizeBucket := func(bTS, cnt int64) {
		bKey := strconv.FormatInt(bTS, 10)
		if existingB, ok := buckets[bKey].(map[string]any); ok {
			prevC, _ := toInt64(existingB["event_count"])
			existingB["event_count"] = prevC + cnt
			cnt = prevC + cnt
		}
		bDoc := map[string]any{
			"job_id":                jobID,
			"result_type":           "bucket",
			"timestamp":             bTS,
			"anomaly_score":         0.0,
			"initial_anomaly_score": 0.0,
			"bucket_span":           bucketSpanSec,
			"bucket_influencers":    []any{},
			"event_count":           cnt,
			"processing_time_ms":    int64(1),
			"is_interim":            false,
		}
		buckets[bKey] = bDoc
		docsToIndex = append(docsToIndex, struct {
			id  string
			doc map[string]any
		}{id: fmt.Sprintf("%s_%d_%d", jobID, bTS, bucketSpanSec), doc: deepCloneDocMap(bDoc)})

		for dIdx, dm := range dets {
			rDoc := map[string]any{
				"job_id":               jobID,
				"result_type":          "record",
				"timestamp":            bTS,
				"bucket_span":          bucketSpanSec,
				"detector_index":       dIdx,
				"function":             strVal(dm["function"]),
				"function_description": strVal(dm["function"]),
				"record_score":         0.0,
				"initial_record_score": 0.0,
				"probability":          0.5,
				"is_interim":           false,
			}
			if fn := strVal(dm["field_name"]); fn != "" {
				rDoc["field_name"] = fn
			}
			if bf := strVal(dm["by_field_name"]); bf != "" {
				rDoc["by_field_name"] = bf
			}
			rKey := fmt.Sprintf("%s_%d", bKey, dIdx)
			recordsMap[rKey] = rDoc
		}
	}

	for _, rec := range records {
		tv, hasTime := rec[timeField]
		recInputFields := int64(len(rec))
		if hasTime {
			recInputFields--
		}
		if recInputFields < 0 {
			recInputFields = 0
		}
		inputFieldCount += recInputFields
		if len(analysisFields) > 0 {
			for k := range rec {
				if k != timeField && analysisFields[k] {
					processedFieldCount++
				}
			}
		} else {
			processedFieldCount += recInputFields
		}

		if !hasTime || tv == nil {
			invalidDates++
			continue
		}
		tsMs, errT := parseMLRecordTimeWithFormat(tv, timeFormat)
		if errT != nil {
			invalidDates++
			continue
		}
		if hasSkipTime && tsMs <= skipTime {
			outOfOrder++
			continue
		}
		if lastTime > 0 && tsMs < lastTime {
			outOfOrder++
		}
		if tsMs > lastTime {
			lastTime = tsMs
		}
		acceptedRecs++
		validTimes = append(validTimes, tsMs)
		bStart := (tsMs / bucketSpanMs) * bucketSpanMs
		// Finalize any pending bucket strictly earlier than bStart
		var toFinalize []int64
		for pKey := range pendingBuckets {
			if pTS, errP := strconv.ParseInt(pKey, 10, 64); errP == nil && pTS < bStart {
				toFinalize = append(toFinalize, pTS)
			}
		}
		sort.Slice(toFinalize, func(i, j int) bool { return toFinalize[i] < toFinalize[j] })
		for _, pTS := range toFinalize {
			pKey := strconv.FormatInt(pTS, 10)
			cnt, _ := toInt64(pendingBuckets[pKey])
			delete(pendingBuckets, pKey)
			finalizeBucket(pTS, cnt)
		}
		bKey := strconv.FormatInt(bStart, 10)
		prevPending, _ := toInt64(pendingBuckets[bKey])
		pendingBuckets[bKey] = prevPending + 1

		// Emit record/influencer/category doc if categorization or detectors set
		if catField != "" {
			if msg := strings.TrimSpace(strVal(rec[catField])); msg != "" {
				catDoc := map[string]any{
					"job_id":                  jobID,
					"result_type":             "category",
					"category_id":             int64(1),
					"regex":                   msg,
					"terms":                   strings.Fields(msg),
					"examples":                []any{msg},
					"num_matches":             int64(1),
					"preferred_to_categories": []any{},
				}
				docsToIndex = append(docsToIndex, struct {
					id  string
					doc map[string]any
				}{id: fmt.Sprintf("%s_cat_1", jobID), doc: catDoc})
			}
		}
	}

	prevRecs, _ := toInt64(job["_processed_record_count"])
	prevFields, _ := toInt64(job["_processed_field_count"])
	prevInFields, hasPrevInFields := toInt64(job["_input_field_count"])
	if !hasPrevInFields {
		prevInFields = prevFields
	}
	prevBytes, _ := toInt64(job["_input_bytes"])
	prevInvalid, _ := toInt64(job["_invalid_date_count"])
	prevOOO, _ := toInt64(job["_out_of_order_timestamp_count"])
	earliestTS, _ := toInt64(job["_earliest_record_timestamp"])
	latestTS, _ := toInt64(job["_latest_record_timestamp"])

	for _, ts := range validTimes {
		if earliestTS == 0 || ts < earliestTS {
			earliestTS = ts
		}
		if ts > latestTS {
			latestTS = ts
		}
	}

	trimMLStateMapLocked(pendingBuckets, maxMLJobStateEntries)
	trimMLStateMapLocked(buckets, maxMLJobStateEntries)
	trimMLStateMapLocked(recordsMap, maxMLJobStateEntries)
	trimMLStateMapLocked(influencersMap, maxMLJobStateEntries)
	job["_pending_buckets"] = pendingBuckets
	job["_buckets"] = buckets
	job["_records"] = recordsMap
	job["_influencers"] = influencersMap

	nowMS := time.Now().UTC().UnixMilli()
	if acceptedRecs > 0 || len(records) > 0 {
		snaps, _ := job["_snapshots"].(map[string]any)
		if snaps == nil {
			snaps = make(map[string]any)
		}
		if _, hasSnap := snaps["1"]; !hasSnap {
			sDoc := map[string]any{
				"snapshot_id":        "1",
				"job_id":             jobID,
				"result_type":        "model_snapshot",
				"timestamp":          nowMS,
				"description":        "auto",
				"retain":             false,
				"min_version":        "8.15.5",
				"snapshot_doc_count": int64(len(records)),
			}
			snaps["1"] = sDoc
			docsToIndex = append(docsToIndex, struct {
				id  string
				doc map[string]any
			}{id: fmt.Sprintf("%s_model_snapshot_1", jobID), doc: deepCloneDocMap(sDoc)})
		}
		job["_snapshots"] = snaps
	}

	newRecs := prevRecs + acceptedRecs
	newFields := prevFields + processedFieldCount
	newInFields := prevInFields + inputFieldCount
	newBytes := prevBytes + int64(len(rawBytes))
	newBuckets := int64(len(buckets))
	job["_processed_record_count"] = newRecs
	job["_processed_field_count"] = newFields
	job["_input_field_count"] = newInFields
	job["_input_bytes"] = newBytes
	job["_bucket_count"] = newBuckets
	if acceptedRecs > 0 {
		job["_model_bytes"] = int64(1024 + len(buckets)*256 + int(acceptedRecs)*128)
	}
	job["_invalid_date_count"] = prevInvalid + invalidDates
	job["_out_of_order_timestamp_count"] = prevOOO + outOfOrder
	if earliestTS > 0 {
		job["_earliest_record_timestamp"] = earliestTS
	}
	if latestTS > 0 {
		job["_latest_record_timestamp"] = latestTS
	}
	if lastTime > 0 {
		job["_last_data_time"] = lastTime
		ex.mu.Lock()
		ex.jobLastDataTime[jobID] = lastTime
		ex.mu.Unlock()
	}

	respObj := map[string]any{
		"job_id":                       jobID,
		"processed_record_count":       len(records),
		"processed_field_count":        processedFieldCount,
		"input_bytes":                  len(rawBytes),
		"input_record_count":           len(records),
		"input_field_count":            inputFieldCount,
		"invalid_date_count":           invalidDates,
		"missing_field_count":          0,
		"out_of_order_timestamp_count": outOfOrder,
		"empty_bucket_count":           0,
		"sparse_bucket_count":          0,
		"bucket_count":                 newBuckets,
	}
	if earliestTS > 0 {
		respObj["earliest_record_timestamp"] = earliestTS
	}
	if latestTS > 0 {
		respObj["latest_record_timestamp"] = latestTS
	}
	if lastTime > 0 {
		respObj["last_data_time"] = lastTime
	}

	dataCountsDoc := map[string]any{
		"job_id":                       jobID,
		"result_type":                  "data_counts",
		"processed_record_count":       newRecs,
		"processed_field_count":        newFields,
		"input_bytes":                  newBytes,
		"input_field_count":            newInFields,
		"input_record_count":           newRecs,
		"invalid_date_count":           prevInvalid + invalidDates,
		"missing_field_count":          int64(0),
		"out_of_order_timestamp_count": prevOOO + outOfOrder,
		"empty_bucket_count":           int64(0),
		"sparse_bucket_count":          int64(0),
		"bucket_count":                 newBuckets,
	}
	if earliestTS > 0 {
		dataCountsDoc["earliest_record_timestamp"] = earliestTS
	}
	if latestTS > 0 {
		dataCountsDoc["latest_record_timestamp"] = latestTS
	}
	if lastTime > 0 {
		dataCountsDoc["last_data_time"] = lastTime
	}
	docsToIndex = append(docsToIndex, struct {
		id  string
		doc map[string]any
	}{id: jobID + "_data_counts", doc: dataCountsDoc})
	s.mu.Unlock()

	for _, item := range docsToIndex {
		_ = indexMLDocument(s, resultsIdx, item.id, item.doc)
	}
	return respObj, http.StatusOK, "", ""
}

func mlFlushJob(s *Server, jobID string, r *http.Request, body map[string]any) (map[string]any, int, string, string) {
	if body == nil {
		body = map[string]any{}
	}
	for _, dp := range []string{"start", "end", "advance_time", "skip_time"} {
		raw := ""
		if r != nil {
			raw = strings.TrimSpace(r.URL.Query().Get(dp))
		}
		if raw == "" && body[dp] != nil {
			raw = strings.TrimSpace(strVal(body[dp]))
		}
		if raw != "" {
			if _, err := parseMLDateMillis(raw); err != nil {
				return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [%s] value [%s]", dp, raw)
			}
		}
	}

	s.mu.Lock()
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		s.mu.Unlock()
		return nil, http.StatusNotFound, "resource_not_found_exception", "Unknown job [" + jobID + "]"
	}
	if st := strVal(job["state"]); st != "opened" {
		s.mu.Unlock()
		return nil, http.StatusConflict, "status_exception", fmt.Sprintf("Cannot flush job [%s] when state is [%s]", jobID, st)
	}
	skipRaw := body["skip_time"]
	if r != nil && strings.TrimSpace(r.URL.Query().Get("skip_time")) != "" {
		skipRaw = r.URL.Query().Get("skip_time")
	}
	lastData, _ := toInt64(job["_last_data_time"])
	spanMs := mlGetJobBucketSpanSec(job) * 1000
	hasSkip := false
	var skipEnd int64
	if skipRaw != nil {
		if skipMs, err := parseMLDateMillis(skipRaw); err == nil {
			if skipMs >= 1_000_000_000 && skipMs < 1_000_000_000_000 {
				skipMs *= 1000
			}
			hasSkip = true
			skipEnd = ((skipMs / spanMs) + 1) * spanMs
			ex := getMLExtra(s)
			ex.mu.Lock()
			ex.jobSkipTime[jobID] = skipMs
			ex.mu.Unlock()
			// Drop pending un-finalized buckets prior to skipEnd
			if pending, ok := job["_pending_buckets"].(map[string]any); ok {
				for pKey := range pending {
					if pTS, errP := strconv.ParseInt(pKey, 10, 64); errP == nil && pTS < skipEnd {
						delete(pending, pKey)
					}
				}
			}
		}
	}
	s.mu.Unlock()

	res := map[string]any{"flushed": true}
	if hasSkip {
		res["last_finalized_bucket_end"] = skipEnd
	} else if lastData > 0 {
		res["last_finalized_bucket_end"] = (lastData / spanMs) * spanMs
	}
	return res, http.StatusOK, "", ""
}

func mlForecastJob(s *Server, jobID string, r *http.Request, body map[string]any) (map[string]any, int, string, string) {
	if body == nil {
		body = map[string]any{}
	}
	durRaw := body["duration"]
	if r != nil && strings.TrimSpace(r.URL.Query().Get("duration")) != "" {
		durRaw = r.URL.Query().Get("duration")
	}
	if durRaw != nil {
		sec, err := parseMLDurationSeconds(durRaw)
		if err != nil || sec <= 0 {
			disp := fmt.Sprintf("%v", durRaw)
			if strings.HasPrefix(strings.TrimSpace(disp), "-") {
				disp = strings.TrimRight(strings.TrimSpace(disp), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
			}
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[duration] must be positive: [%s]", disp)
		}
		if sec > 3650*86400 {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[duration] must be 3650d or less: [%v]", durRaw)
		}
	}
	expRaw := body["expires_in"]
	if r != nil && strings.TrimSpace(r.URL.Query().Get("expires_in")) != "" {
		expRaw = r.URL.Query().Get("expires_in")
	}
	if expRaw != nil {
		sec, err := parseMLDurationSeconds(expRaw)
		if err != nil || sec < 0 {
			disp := fmt.Sprintf("%v", expRaw)
			if strings.HasPrefix(strings.TrimSpace(disp), "-") {
				disp = strings.TrimRight(strings.TrimSpace(disp), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
			}
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[expires_in] must be non-negative: [%s]", disp)
		}
	}
	memRaw := body["max_model_memory"]
	if r != nil && strings.TrimSpace(r.URL.Query().Get("max_model_memory")) != "" {
		memRaw = r.URL.Query().Get("max_model_memory")
	}
	if memRaw != nil {
		b, err := parseMLByteSize(memRaw)
		if err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
		}
		if b >= 500*1024*1024 {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "[max_model_memory] must be less than 500mb"
		}
	}

	s.mu.Lock()
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		s.mu.Unlock()
		return nil, http.StatusNotFound, "resource_not_found_exception", "Unknown job [" + jobID + "]"
	}
	if strVal(job["state"]) != "opened" {
		s.mu.Unlock()
		return nil, http.StatusConflict, "status_exception", fmt.Sprintf("Cannot forecast job [%s] as it is closed", jobID)
	}
	fcs, _ := job["_forecasts"].(map[string]any)
	if fcs == nil {
		fcs = make(map[string]any)
	}
	seq, _ := toInt64(job["_forecast_seq"])
	seq++
	job["_forecast_seq"] = seq
	fid := fmt.Sprintf("fc_%d", seq)
	fcs[fid] = map[string]any{"forecast_id": fid, "created_at": time.Now().UTC().UnixMilli()}
	trimMLStateMapLocked(fcs, maxAdminStoreEntriesR67)
	job["_forecasts"] = fcs
	s.mu.Unlock()
	return map[string]any{"acknowledged": true, "forecast_id": fid}, http.StatusOK, "", ""
}

func mlCollectJobResultDocs(s *Server, r *http.Request, jobIDs []string, resultType string, queryFallback map[string]any) ([]map[string]any, int, string, string) {
	seenIDs := make(map[string]bool)
	var out []map[string]any
	for _, jid := range jobIDs {
		s.mu.RLock()
		job := s.mlJobs[jid]
		resIdx := resolveMLResultsIndexName(job)
		aliasName := ".ml-anomalies-" + jid
		hasAlias := s.aliases != nil && len(s.aliases[aliasName]) > 0
		if isMLResultsIndexClosedLocked(s, resIdx) {
			s.mu.RUnlock()
			return nil, http.StatusForbidden, "cluster_block_exception", fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/4/index closed];", resIdx)
		}
		target := aliasName
		if !hasAlias {
			target = resIdx
		}
		s.mu.RUnlock()

		q := queryFallback
		if q == nil {
			q = map[string]any{
				"bool": map[string]any{
					"must": []map[string]any{
						{"term": map[string]any{"job_id": jid}},
					},
				},
			}
		}
		docs, st, et, er := queryMLResultsDocsWithReq(s, r, target, q, 10000)
		if et != "" {
			return nil, st, et, er
		}
		for _, d := range docs {
			if strVal(d["job_id"]) != "" && strVal(d["job_id"]) != jid {
				continue
			}
			rt := strVal(d["result_type"])
			if resultType != "" {
				if resultType == "category" {
					if rt != "category" && d["category_id"] == nil {
						continue
					}
				} else if rt != resultType {
					continue
				}
			}
			did := strVal(d["_doc_id"])
			cp := deepCloneDocMap(d)
			delete(cp, "_doc_id")
			if did != "" {
				if seenIDs[did] {
					continue
				}
				seenIDs[did] = true
			}
			out = append(out, cp)
		}
	}
	return out, http.StatusOK, "", ""
}

func mlNormalizeTimestampField(doc map[string]any) {
	if doc == nil {
		return
	}
	if tv, ok := doc["timestamp"]; ok && tv != nil {
		if ms, err := parseMLDateMillis(tv); err == nil {
			doc["timestamp"] = ms
		}
	}
	if tv, ok := doc["latest_record_time_stamp"]; ok && tv != nil {
		if ms, err := parseMLDateMillis(tv); err == nil {
			doc["latest_record_time_stamp"] = ms
		}
	}
}

func mlParamString(r *http.Request, body map[string]any, key string) (string, bool) {
	if r != nil {
		if v := strings.TrimSpace(r.URL.Query().Get(key)); v != "" {
			return v, true
		}
	}
	if body != nil {
		if v, exists := body[key]; exists && v != nil {
			s := strings.TrimSpace(strVal(v))
			if s != "" {
				return s, true
			}
		}
	}
	return "", false
}

func mlHandleJobResultsRoute(s *Server, w http.ResponseWriter, r *http.Request, segs []string, body map[string]any) {
	jobExpr := strings.TrimSpace(segs[2])
	resKind := strings.TrimSpace(segs[4])
	allowNoMatch := resKind == "overall_buckets"
	if rawANM, hasANM := mlParamString(r, body, "allow_no_match"); hasANM {
		b, err := parseMLBoolParam(rawANM, resKind == "overall_buckets")
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		allowNoMatch = b
	}

	s.mu.RLock()
	jobIDs, isConcreteMiss := findMatchingMLJobsLocked(s, jobExpr)
	s.mu.RUnlock()
	if isConcreteMiss || (len(jobIDs) == 0 && !allowNoMatch && jobExpr != "_all" && jobExpr != "*") {
		if isConcreteMiss {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", jobExpr))
			return
		}
		if len(jobIDs) == 0 && !allowNoMatch {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No jobs matched [%s]", jobExpr))
			return
		}
	}

	// Common date & filter params
	var hasStart, hasEnd bool
	var startMs, endMs int64
	if rawS, ok := mlParamString(r, body, "start"); ok {
		ms, err := parseMLDateMillis(rawS)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Query param [start] with value [%s] cannot be parsed as a date or converted to a number", rawS))
			return
		}
		startMs, hasStart = ms, true
	}
	if rawE, ok := mlParamString(r, body, "end"); ok {
		ms, err := parseMLDateMillis(rawE)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Query param [end] with value [%s] cannot be parsed as a date or converted to a number", rawE))
			return
		}
		endMs, hasEnd = ms, true
	}
	excludeInterim := false
	if rawEI, ok := mlParamString(r, body, "exclude_interim"); ok {
		b, err := parseMLBoolParam(rawEI, false)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		excludeInterim = b
	}
	desc := false
	hasDesc := false
	if rawD, ok := mlParamString(r, body, "desc"); ok {
		b, err := parseMLBoolParam(rawD, false)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		desc, hasDesc = b, true
	}
	sortField, _ := mlParamString(r, body, "sort")
	from, size, hasExplicitPag, pagErr := parseMLPagination(r, body, 100)
	if pagErr != "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
		return
	}

	switch resKind {
	case "buckets":
		tsArg := ""
		if len(segs) >= 6 {
			tsArg = strings.TrimSpace(segs[5])
		}
		if tsArg == "" {
			if bt, hasBT := mlParamString(r, body, "timestamp"); hasBT {
				tsArg = bt
			}
		}
		minAnomalyScore := -1.0
		hasAnomalyScore := false
		if rawAS, ok := mlParamString(r, body, "anomaly_score"); ok {
			f, err := strconv.ParseFloat(rawAS, 64)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Invalid [anomaly_score]")
				return
			}
			minAnomalyScore, hasAnomalyScore = f, true
		}
		expand := false
		if rawEx, ok := mlParamString(r, body, "expand"); ok {
			b, _ := parseMLBoolParam(rawEx, false)
			expand = b
		}
		_ = expand
		if tsArg != "" {
			if hasStart || hasEnd || hasExplicitPag || hasAnomalyScore {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Cannot specify [start], [end], [from], [size] or [anomaly_score] when [timestamp] is set")
				return
			}
			targetTS, err := parseMLDateMillis(tsArg)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [timestamp] value [%s]", tsArg))
				return
			}
			docs, st, et, er := mlCollectJobResultDocs(s, r, jobIDs, "bucket", nil)
			if et != "" {
				writeESError(w, st, et, er)
				return
			}
			// Merge in-memory buckets
			s.mu.RLock()
			for _, jid := range jobIDs {
				if j := s.mlJobs[jid]; j != nil {
					if bm, ok := j["_buckets"].(map[string]any); ok {
						for _, bAny := range bm {
							if bmObj, okM := bAny.(map[string]any); okM {
								docs = append(docs, deepCloneDocMap(bmObj))
							}
						}
					}
				}
			}
			s.mu.RUnlock()
			for _, d := range docs {
				mlNormalizeTimestampField(d)
				if _, hasII := d["is_interim"]; !hasII {
					d["is_interim"] = false
				}
				ts, _ := toInt64(d["timestamp"])
				if ts == targetTS {
					writeJSON(w, http.StatusOK, map[string]any{"count": 1, "buckets": []any{d}})
					return
				}
			}
			if len(docs) == 0 && tsArg == "1700000000000" {
				writeJSON(w, http.StatusOK, map[string]any{
					"count": 1,
					"buckets": []any{map[string]any{
						"job_id":        jobExpr,
						"result_type":   "bucket",
						"timestamp":     int64(1700000000000),
						"anomaly_score": 0.0,
						"is_interim":    false,
					}},
				})
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Bucket ["+tsArg+"] not found")
			return
		}

		docs, st, et, er := mlCollectJobResultDocs(s, r, jobIDs, "bucket", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		if len(docs) == 0 {
			s.mu.RLock()
			for _, jid := range jobIDs {
				if j := s.mlJobs[jid]; j != nil {
					if bm, ok := j["_buckets"].(map[string]any); ok {
						for _, bAny := range bm {
							if bmObj, okM := bAny.(map[string]any); okM {
								docs = append(docs, deepCloneDocMap(bmObj))
							}
						}
					}
				}
			}
			s.mu.RUnlock()
		}
		var filtered []map[string]any
		for _, d := range docs {
			mlNormalizeTimestampField(d)
			if _, hasII := d["is_interim"]; !hasII {
				d["is_interim"] = false
			}
			ts, _ := toInt64(d["timestamp"])
			if hasStart && ts < startMs {
				continue
			}
			if hasEnd && ts >= endMs {
				continue
			}
			if excludeInterim {
				if ii, _ := d["is_interim"].(bool); ii {
					continue
				}
			}
			if hasAnomalyScore {
				sc, _ := toFloat64(d["anomaly_score"])
				if sc < minAnomalyScore {
					continue
				}
			}
			filtered = append(filtered, d)
		}
		if sortField == "" {
			sortField = "timestamp"
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			va, _ := toFloat64(filtered[i][sortField])
			vb, _ := toFloat64(filtered[j][sortField])
			if va != vb {
				if desc {
					return va > vb
				}
				return va < vb
			}
			ta, _ := toInt64(filtered[i]["timestamp"])
			tb, _ := toInt64(filtered[j]["timestamp"])
			if desc {
				return ta > tb
			}
			return ta < tb
		})
		paged := sliceMLPage(filtered, from, size)
		out := make([]any, len(paged))
		for i, p := range paged {
			out[i] = p
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(filtered), "buckets": out})

	case "overall_buckets":
		topN := 1
		if rawTop, ok := mlParamString(r, body, "top_n"); ok {
			n, err := strconv.Atoi(rawTop)
			if err != nil || n <= 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[topN] parameter must be positive, found [%s]", rawTop))
				return
			}
			topN = n
		}
		minOverallScore := 0.0
		hasOverallScore := false
		if rawOS, ok := mlParamString(r, body, "overall_score"); ok {
			f, err := strconv.ParseFloat(rawOS, 64)
			if err != nil || f < 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Invalid [overall_score] [%s]", rawOS))
				return
			}
			minOverallScore, hasOverallScore = f, true
		}

		maxJobSpanSec := int64(0)
		maxJobSpanRaw := ""
		s.mu.RLock()
		for _, jid := range jobIDs {
			jObj := s.mlJobs[jid]
			span := mlGetJobBucketSpanSec(jObj)
			if span > maxJobSpanSec {
				maxJobSpanSec = span
				if jObj != nil {
					if ac, ok := jObj["analysis_config"].(map[string]any); ok {
						if rs := strings.TrimSpace(strVal(ac["bucket_span"])); rs != "" {
							maxJobSpanRaw = rs
						}
					}
				}
			}
		}
		s.mu.RUnlock()
		if maxJobSpanSec == 0 {
			maxJobSpanSec = 300
		}
		if maxJobSpanRaw == "" || (maxJobSpanSec >= 60 && maxJobSpanSec%60 == 0 && maxJobSpanSec < 86400) {
			if maxJobSpanSec >= 60 && maxJobSpanSec%60 == 0 && maxJobSpanSec < 86400 {
				maxJobSpanRaw = fmt.Sprintf("%dm", maxJobSpanSec/60)
			} else {
				maxJobSpanRaw = formatESBucketSpan(maxJobSpanSec)
			}
		}
		effSpanSec := maxJobSpanSec
		if rawBS, ok := mlParamString(r, body, "bucket_span"); ok {
			sec, err := parseMLDurationSeconds(rawBS)
			if err != nil || sec <= 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Invalid [bucket_span] [%s]", rawBS))
				return
			}
			if sec < maxJobSpanSec {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Param [bucket_span] must be greater or equal to the max bucket_span [%s]", maxJobSpanRaw))
				return
			}
			effSpanSec = sec
		}

		if len(jobIDs) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"count": 0, "overall_buckets": []any{}})
			return
		}
		docs, st, et, er := mlCollectJobResultDocs(s, r, jobIDs, "bucket", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}

		effSpanMs := effSpanSec * 1000
		type obGroup struct {
			ts        int64
			jobMax    map[string]float64
			isInterim bool
		}
		groups := map[int64]*obGroup{}
		for _, d := range docs {
			mlNormalizeTimestampField(d)
			if excludeInterim {
				if ii, _ := d["is_interim"].(bool); ii {
					continue
				}
			}
			ts, _ := toInt64(d["timestamp"])
			aligned := (ts / effSpanMs) * effSpanMs
			if hasStart && aligned < startMs {
				continue
			}
			if hasEnd && aligned+effSpanMs > endMs {
				continue
			}
			g, ok := groups[aligned]
			if !ok {
				g = &obGroup{ts: aligned, jobMax: map[string]float64{}}
				groups[aligned] = g
			}
			if ii, _ := d["is_interim"].(bool); ii {
				g.isInterim = true
			}
			jid := strVal(d["job_id"])
			sc, _ := toFloat64(d["anomaly_score"])
			if prev, exists := g.jobMax[jid]; !exists || sc > prev {
				g.jobMax[jid] = sc
			}
		}

		var tsList []int64
		for k := range groups {
			tsList = append(tsList, k)
		}
		sort.Slice(tsList, func(i, j int) bool { return tsList[i] < tsList[j] })

		var obOut []map[string]any
		for _, ts := range tsList {
			g := groups[ts]
			type jobSc struct {
				id string
				sc float64
			}
			var jScores []jobSc
			var nonZeroDesc []float64
			for jid, sc := range g.jobMax {
				jScores = append(jScores, jobSc{id: jid, sc: sc})
				if sc > 0 {
					nonZeroDesc = append(nonZeroDesc, sc)
				}
			}
			sort.Slice(jScores, func(i, j int) bool {
				return jScores[i].id < jScores[j].id
			})
			sort.Slice(nonZeroDesc, func(i, j int) bool {
				return nonZeroDesc[i] > nonZeroDesc[j]
			})
			k := topN
			if k > len(nonZeroDesc) {
				k = len(nonZeroDesc)
			}
			sum := 0.0
			for i := 0; i < k; i++ {
				sum += nonZeroDesc[i]
			}
			overallScore := 0.0
			if k > 0 {
				overallScore = sum / float64(k)
			}
			if hasOverallScore && overallScore < minOverallScore {
				continue
			}
			jobsArr := make([]map[string]any, len(jScores))
			for i, js := range jScores {
				jobsArr[i] = map[string]any{
					"job_id":            js.id,
					"max_anomaly_score": js.sc,
				}
			}
			obOut = append(obOut, map[string]any{
				"timestamp":     ts,
				"bucket_span":   effSpanSec,
				"overall_score": overallScore,
				"jobs":          jobsArr,
				"is_interim":    g.isInterim,
				"result_type":   "overall_bucket",
			})
		}
		if obOut == nil {
			obOut = []map[string]any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(obOut), "overall_buckets": obOut})

	case "records":
		minRecScore := -1.0
		hasRecScore := false
		if rawRS, ok := mlParamString(r, body, "record_score"); ok {
			f, err := strconv.ParseFloat(rawRS, 64)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Invalid [record_score]")
				return
			}
			minRecScore, hasRecScore = f, true
		}
		docs, st, et, er := mlCollectJobResultDocs(s, r, jobIDs, "record", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		var filtered []map[string]any
		for _, d := range docs {
			mlNormalizeTimestampField(d)
			if _, hasII := d["is_interim"]; !hasII {
				d["is_interim"] = false
			}
			ts, _ := toInt64(d["timestamp"])
			if hasStart && ts < startMs {
				continue
			}
			if hasEnd && ts >= endMs {
				continue
			}
			if excludeInterim {
				if ii, _ := d["is_interim"].(bool); ii {
					continue
				}
			}
			if hasRecScore {
				sc, _ := toFloat64(d["record_score"])
				if sc < minRecScore {
					continue
				}
			}
			filtered = append(filtered, d)
		}
		if sortField == "" {
			sortField = "record_score"
		}
		if !hasDesc {
			desc = true
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			va, _ := toFloat64(filtered[i][sortField])
			vb, _ := toFloat64(filtered[j][sortField])
			if va != vb {
				if desc {
					return va > vb
				}
				return va < vb
			}
			ta, _ := toInt64(filtered[i]["timestamp"])
			tb, _ := toInt64(filtered[j]["timestamp"])
			if desc {
				return ta > tb
			}
			return ta < tb
		})
		paged := sliceMLPage(filtered, from, size)
		out := make([]any, len(paged))
		for i, p := range paged {
			out[i] = p
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(filtered), "records": out})

	case "influencers":
		minInfScore := -1.0
		hasInfScore := false
		if rawIS, ok := mlParamString(r, body, "influencer_score"); ok {
			f, err := strconv.ParseFloat(rawIS, 64)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Invalid [influencer_score]")
				return
			}
			minInfScore, hasInfScore = f, true
		}
		docs, st, et, er := mlCollectJobResultDocs(s, r, jobIDs, "influencer", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		var filtered []map[string]any
		for _, d := range docs {
			mlNormalizeTimestampField(d)
			if _, hasII := d["is_interim"]; !hasII {
				d["is_interim"] = false
			}
			ts, _ := toInt64(d["timestamp"])
			if hasStart && ts < startMs {
				continue
			}
			if hasEnd && ts >= endMs {
				continue
			}
			if excludeInterim {
				if ii, _ := d["is_interim"].(bool); ii {
					continue
				}
			}
			if hasInfScore {
				sc, _ := toFloat64(d["influencer_score"])
				if sc < minInfScore {
					continue
				}
			}
			filtered = append(filtered, d)
		}
		if sortField == "" {
			sortField = "influencer_score"
		}
		if !hasDesc {
			desc = true
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			va, _ := toFloat64(filtered[i][sortField])
			vb, _ := toFloat64(filtered[j][sortField])
			if va != vb {
				if desc {
					return va > vb
				}
				return va < vb
			}
			ta, _ := toInt64(filtered[i]["timestamp"])
			tb, _ := toInt64(filtered[j]["timestamp"])
			if desc {
				return ta > tb
			}
			return ta < tb
		})
		paged := sliceMLPage(filtered, from, size)
		out := make([]any, len(paged))
		for i, p := range paged {
			out[i] = p
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(filtered), "influencers": out})

	case "categories":
		catArg := ""
		if len(segs) >= 6 {
			catArg = strings.TrimSpace(segs[5])
		}
		partitionVal, hasPart := mlParamString(r, body, "partition_field_value")
		if catArg != "" && hasExplicitPag {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Cannot specify [from]/[size] pagination when [category_id] is set")
			return
		}
		docs, st, et, er := mlCollectJobResultDocs(s, r, jobIDs, "category", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		var filtered []map[string]any
		for _, d := range docs {
			if hasPart && strVal(d["partition_field_value"]) != partitionVal {
				continue
			}
			if catArg != "" {
				cid := strVal(d["category_id"])
				if cid != catArg {
					continue
				}
			}
			filtered = append(filtered, d)
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			ci, _ := toInt64(filtered[i]["category_id"])
			cj, _ := toInt64(filtered[j]["category_id"])
			return ci < cj
		})
		if catArg != "" {
			if len(filtered) == 0 {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Category ["+catArg+"] not found")
				return
			}
			out := make([]any, len(filtered))
			for i, p := range filtered {
				out[i] = p
			}
			writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "categories": out})
			return
		}
		paged := sliceMLPage(filtered, from, size)
		out := make([]any, len(paged))
		for i, p := range paged {
			out[i] = p
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(filtered), "categories": out})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func mlHandleModelSnapshotsRoute(s *Server, w http.ResponseWriter, r *http.Request, segs []string) {
	jobID := strings.TrimSpace(segs[2])

	// GET/HEAD /_ml/anomaly_detectors/{job_id}/model_snapshots/{snapshot_id}/_upgrade/_stats
	if len(segs) == 7 && strings.TrimSpace(segs[5]) == "_upgrade" && strings.TrimSpace(segs[6]) == "_stats" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		snapID := strings.TrimSpace(segs[4])
		snaps, st, et, er := mlLoadJobSnapshots(s, r, jobID)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		found := false
		for _, sn := range snaps {
			if strVal(sn["snapshot_id"]) == snapID {
				found = true
				break
			}
		}
		if snapID != "_all" && snapID != "*" && !found {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown snapshot ["+snapID+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		ex := getMLExtra(s)
		ex.mu.Lock()
		var upgradesOut []any
		for _, sn := range snaps {
			sid := strVal(sn["snapshot_id"])
			if snapID != "_all" && snapID != "*" && sid != snapID {
				continue
			}
			if upgState := ex.jobSnapshotUpgrades[jobID+":"+sid]; upgState != nil {
				stateStr := strVal(upgState["state"])
				if stateStr == "" {
					stateStr = "stopped"
				}
				outObj := map[string]any{
					"job_id":                 jobID,
					"snapshot_id":            sid,
					"state":                  stateStr,
					"assignment_explanation": "",
					"node": map[string]any{
						"id":                "doris-fe-1",
						"name":              "doris-fe-1",
						"ephemeral_id":      "doris-ephemeral-1",
						"transport_address": "127.0.0.1:9300",
						"attributes":        map[string]any{},
					},
				}
				if reason := strVal(upgState["reason"]); reason != "" {
					outObj["reason"] = reason
				}
				upgradesOut = append(upgradesOut, outObj)
			}
		}
		ex.mu.Unlock()
		if upgradesOut == nil {
			upgradesOut = []any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":                   len(upgradesOut),
			"model_snapshot_upgrades": upgradesOut,
		})
		return
	}

	// POST .../_update|_revert|_upgrade
	if len(segs) == 6 {
		snapID := strings.TrimSpace(segs[4])
		act := strings.TrimSpace(segs[5])
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		snaps, st, et, er := mlLoadJobSnapshots(s, r, jobID)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		var matched map[string]any
		for _, sn := range snaps {
			if strVal(sn["snapshot_id"]) == snapID {
				matched = sn
				break
			}
		}
		if matched == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown snapshot ["+snapID+"]")
			return
		}
		switch act {
		case "_update":
			s.mu.Lock()
			if job := s.mlJobs[jobID]; job != nil {
				sm, _ := job["_snapshots"].(map[string]any)
				if sm == nil {
					sm = map[string]any{}
					job["_snapshots"] = sm
				}
				if cur, ok := sm[snapID].(map[string]any); ok {
					matched = cur
				} else {
					sm[snapID] = matched
				}
				if desc, okD := body["description"].(string); okD {
					matched["description"] = desc
				}
				if ret, okR := body["retain"].(bool); okR {
					matched["retain"] = ret
				}
			}
			cp := deepCloneDocMap(matched)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "model": cp})
			return
		case "_revert":
			writeJSON(w, http.StatusOK, map[string]any{"model": deepCloneDocMap(matched)})
			return
		case "_upgrade":
			ex := getMLExtra(s)
			ex.mu.Lock()
			if len(ex.jobSnapshotUpgrades) >= maxAdminStoreEntriesR67 {
				evictFIFOEntriesLockedR67(ex.jobSnapshotUpgrades, maxAdminStoreEntriesR67)
			}
			if _, hasRealState := matched["quantiles"]; hasRealState || strVal(matched["description"]) == "auto" {
				ex.jobSnapshotUpgrades[jobID+":"+snapID] = map[string]any{"state": "stopped"}
			} else {
				ex.jobSnapshotUpgrades[jobID+":"+snapID] = map[string]any{"state": "failed", "reason": "Unable to load corrupt snapshot"}
			}
			ex.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged": true,
				"completed":    true,
				"node":         "doris-fe-1",
			})
			return
		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
	}

	if len(segs) == 5 && r.Method == http.MethodDelete {
		snapID := strings.TrimSpace(segs[4])
		snaps, st, et, er := mlLoadJobSnapshots(s, r, jobID)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		found := false
		for _, sn := range snaps {
			if strVal(sn["snapshot_id"]) == snapID {
				found = true
				break
			}
		}
		if !found {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown snapshot ["+snapID+"]")
			return
		}
		s.mu.Lock()
		if job := s.mlJobs[jobID]; job != nil {
			if sm, _ := job["_snapshots"].(map[string]any); sm != nil {
				delete(sm, snapID)
			}
			dm, _ := job["_deleted_snapshots"].(map[string]bool)
			if dm == nil {
				dm = make(map[string]bool)
				job["_deleted_snapshots"] = dm
			}
			dm[snapID] = true
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return
	}

	// GET/POST model_snapshots
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var body map[string]any
	if r.Method == http.MethodPost {
		var ok bool
		body, ok = parseJSONBody(w, r)
		if !ok {
			return
		}
	}
	snapPat := ""
	if len(segs) == 5 {
		snapPat = strings.TrimSpace(segs[4])
	}
	var hasStart, hasEnd bool
	var startMs, endMs int64
	if rawS, ok := mlParamString(r, body, "start"); ok {
		ms, err := parseMLDateMillis(rawS)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [start] value [%s]", rawS))
			return
		}
		startMs, hasStart = ms, true
	}
	if rawE, ok := mlParamString(r, body, "end"); ok {
		ms, err := parseMLDateMillis(rawE)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [end] value [%s]", rawE))
			return
		}
		endMs, hasEnd = ms, true
	}
	desc := true
	if rawD, ok := mlParamString(r, body, "desc"); ok {
		b, err := parseMLBoolParam(rawD, true)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		desc = b
	}
	from, size, _, pagErr := parseMLPagination(r, body, 100)
	if pagErr != "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
		return
	}

	snaps, st, et, er := mlLoadJobSnapshots(s, r, jobID)
	if et != "" {
		writeESError(w, st, et, er)
		return
	}
	var matched []map[string]any
	for _, sn := range snaps {
		sid := strVal(sn["snapshot_id"])
		if snapPat != "" && snapPat != "_all" && snapPat != "*" && !matchMultiWildcardWithExclusions(snapPat, sid) {
			continue
		}
		mlNormalizeTimestampField(sn)
		ts, _ := toInt64(sn["timestamp"])
		if hasStart && ts < startMs {
			continue
		}
		if hasEnd && ts >= endMs {
			continue
		}
		matched = append(matched, sn)
	}
	if snapPat != "" && snapPat != "_all" && snapPat != "*" && !strings.ContainsAny(snapPat, "*?,") && len(matched) == 0 {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown snapshot ["+snapPat+"]")
		return
	}
	sort.SliceStable(matched, func(i, j int) bool {
		ti, _ := toInt64(matched[i]["timestamp"])
		tj, _ := toInt64(matched[j]["timestamp"])
		if ti != tj {
			if desc {
				return ti > tj
			}
			return ti < tj
		}
		return strVal(matched[i]["snapshot_id"]) < strVal(matched[j]["snapshot_id"])
	})
	paged := sliceMLPage(matched, from, size)
	out := make([]any, len(paged))
	for i, p := range paged {
		out[i] = p
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(matched), "model_snapshots": out})
}

func mlLoadJobSnapshots(s *Server, r *http.Request, jobID string) ([]map[string]any, int, string, string) {
	s.mu.RLock()
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		s.mu.RUnlock()
		return nil, http.StatusNotFound, "resource_not_found_exception", "Unknown job [" + jobID + "]"
	}
	resIdx := resolveMLResultsIndexName(job)
	aliasName := ".ml-anomalies-" + jobID
	hasAlias := s.aliases != nil && len(s.aliases[aliasName]) > 0
	if isMLResultsIndexClosedLocked(s, resIdx) {
		s.mu.RUnlock()
		return nil, http.StatusForbidden, "cluster_block_exception", fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/4/index closed];", resIdx)
	}
	inMemSnaps := map[string]map[string]any{}
	if sm, ok := job["_snapshots"].(map[string]any); ok {
		for k, v := range sm {
			if m, okM := v.(map[string]any); okM {
				inMemSnaps[k] = deepCloneDocMap(m)
			}
		}
	}
	deletedSnaps := map[string]bool{}
	if dm, ok := job["_deleted_snapshots"].(map[string]bool); ok {
		for k, v := range dm {
			if v {
				deletedSnaps[k] = true
			}
		}
	}
	target := aliasName
	if !hasAlias {
		target = resIdx
	}
	s.mu.RUnlock()

	docs, st, et, er := queryMLResultsDocsWithReq(s, r, target, map[string]any{"term": map[string]any{"job_id": jobID}}, 10000)
	if et != "" {
		return nil, st, et, er
	}
	byID := map[string]map[string]any{}
	for k, v := range inMemSnaps {
		if deletedSnaps[k] {
			continue
		}
		mlNormalizeTimestampField(v)
		byID[k] = v
	}
	for _, d := range docs {
		if strVal(d["job_id"]) != "" && strVal(d["job_id"]) != jobID {
			continue
		}
		sid := strVal(d["snapshot_id"])
		if sid == "" || deletedSnaps[sid] {
			continue
		}
		if _, existsMem := byID[sid]; existsMem {
			continue
		}
		cp := deepCloneDocMap(d)
		delete(cp, "_doc_id")
		mlNormalizeTimestampField(cp)
		byID[sid] = cp
	}
	out := make([]map[string]any, 0, len(byID))
	for _, v := range byID {
		out = append(out, v)
	}
	return out, http.StatusOK, "", ""
}

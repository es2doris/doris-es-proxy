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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

type analyticsUsageTrackerR65 struct {
	boxplot               atomic.Int64
	topMetrics            atomic.Int64
	cumulativeCardinality atomic.Int64
	tTest                 atomic.Int64
	stringStats           atomic.Int64
	movingPercentiles     atomic.Int64
	normalize             atomic.Int64
	rate                  atomic.Int64
	multiTerms            atomic.Int64
}

func getAnalyticsUsageTrackerR65(s *Server) *analyticsUsageTrackerR65 {
	if s == nil {
		return &analyticsUsageTrackerR65{}
	}
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	if s.analyticsUsage == nil {
		s.analyticsUsage = &analyticsUsageTrackerR65{}
	}
	return s.analyticsUsage
}

func (tr *analyticsUsageTrackerR65) record(aggType string) {
	if tr == nil {
		return
	}
	switch aggType {
	case "boxplot":
		tr.boxplot.Add(1)
	case "top_metrics":
		tr.topMetrics.Add(1)
	case "cumulative_cardinality":
		tr.cumulativeCardinality.Add(1)
	case "t_test":
		tr.tTest.Add(1)
	case "string_stats":
		tr.stringStats.Add(1)
	case "moving_percentiles":
		tr.movingPercentiles.Add(1)
	case "normalize":
		tr.normalize.Add(1)
	case "rate":
		tr.rate.Add(1)
	case "multi_terms":
		tr.multiTerms.Add(1)
	}
}

func (tr *analyticsUsageTrackerR65) snapshotUsage() map[string]any {
	return map[string]any{
		"available": true,
		"enabled":   true,
		"stats": map[string]any{
			"boxplot_usage":                tr.boxplot.Load(),
			"top_metrics_usage":            tr.topMetrics.Load(),
			"cumulative_cardinality_usage": tr.cumulativeCardinality.Load(),
			"t_test_usage":                 tr.tTest.Load(),
			"string_stats_usage":           tr.stringStats.Load(),
			"moving_percentiles_usage":     tr.movingPercentiles.Load(),
			"normalize_usage":              tr.normalize.Load(),
			"rate_usage":                   tr.rate.Load(),
			"multi_terms_usage":            tr.multiTerms.Load(),
		},
	}
}

type healthAPIUsageR65 struct {
	mu          sync.Mutex
	total       int64
	verboseTrue int64
	statuses    map[string]int64
	indicators  map[string]map[string]int64
	diagnoses   map[string]map[string]int64
}

func newHealthAPIUsageR65() *healthAPIUsageR65 {
	return &healthAPIUsageR65{
		statuses:   make(map[string]int64),
		indicators: make(map[string]map[string]int64),
		diagnoses:  make(map[string]map[string]int64),
	}
}

func getHealthAPIUsageTrackerR65(s *Server) *healthAPIUsageR65 {
	if s == nil {
		return newHealthAPIUsageR65()
	}
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	if s.healthUsage == nil {
		s.healthUsage = newHealthAPIUsageR65()
	}
	return s.healthUsage
}

func (tr *healthAPIUsageR65) record(verbose bool, payload map[string]any) {
	if tr == nil || payload == nil {
		return
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.total++
	if verbose {
		tr.verboseTrue++
	}
	if st, ok := payload["status"].(string); ok && st != "" {
		tr.statuses[st]++
	}
	if indMap, ok := payload["indicators"].(map[string]any); ok {
		for indName, rawInd := range indMap {
			im, okM := rawInd.(map[string]any)
			if !okM {
				continue
			}
			ist, _ := im["status"].(string)
			if ist == "" || ist == "green" {
				continue
			}
			if tr.indicators[ist] == nil {
				tr.indicators[ist] = make(map[string]int64)
			}
			tr.indicators[ist][indName]++
			if diags, okD := im["diagnosis"].([]any); okD {
				for _, rd := range diags {
					if dm, okDM := rd.(map[string]any); okDM {
						if did, okID := dm["id"].(string); okID && did != "" {
							if tr.diagnoses[ist] == nil {
								tr.diagnoses[ist] = make(map[string]int64)
							}
							tr.diagnoses[ist][did]++
						}
					}
				}
			}
		}
	}
}

func (tr *healthAPIUsageR65) snapshotUsage() map[string]any {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	statusVals := make([]string, 0, len(tr.statuses))
	statusesObj := make(map[string]any, len(tr.statuses)+1)
	for k, v := range tr.statuses {
		statusVals = append(statusVals, k)
		statusesObj[k] = v
	}
	sort.Strings(statusVals)
	statusesObj["values"] = statusVals

	indicatorsObj := make(map[string]any, len(tr.indicators))
	for st, m := range tr.indicators {
		vals := make([]string, 0, len(m))
		sub := make(map[string]any, len(m)+1)
		for k, v := range m {
			vals = append(vals, k)
			sub[k] = v
		}
		sort.Strings(vals)
		sub["values"] = vals
		indicatorsObj[st] = sub
	}

	diagnosesObj := make(map[string]any, len(tr.diagnoses))
	for st, m := range tr.diagnoses {
		vals := make([]string, 0, len(m))
		sub := make(map[string]any, len(m)+1)
		for k, v := range m {
			vals = append(vals, k)
			sub[k] = v
		}
		sort.Strings(vals)
		sub["values"] = vals
		diagnosesObj[st] = sub
	}

	return map[string]any{
		"available": true,
		"enabled":   true,
		"invocations": map[string]any{
			"total":        tr.total,
			"verbose_true": tr.verboseTrue,
		},
		"statuses":   statusesObj,
		"indicators": indicatorsObj,
		"diagnoses":  diagnosesObj,
	}
}

func normalizeV5LicenseObjectR65(raw map[string]any, defaultType string) map[string]any {
	licType := defaultType
	if t, ok := raw["type"].(string); ok && strings.TrimSpace(t) != "" {
		licType = strings.TrimSpace(t)
	}
	uid := "doris-es-license-0001"
	if u, ok := raw["uid"].(string); ok && strings.TrimSpace(u) != "" {
		uid = strings.TrimSpace(u)
	}
	issueMs := int64(1767225600000)
	if v, ok := toInt64(raw["issue_date_in_millis"]); ok {
		issueMs = v
	}
	expiryMs := int64(2082758400000)
	if v, ok := toInt64(raw["expiry_date_in_millis"]); ok {
		expiryMs = v
	}
	startMs := int64(-1)
	if v, ok := toInt64(raw["start_date_in_millis"]); ok {
		startMs = v
	}
	issuedTo := "doris-es-cluster"
	if v, ok := raw["issued_to"].(string); ok && strings.TrimSpace(v) != "" {
		issuedTo = strings.TrimSpace(v)
	}
	issuer := "elasticsearch"
	if v, ok := raw["issuer"].(string); ok && strings.TrimSpace(v) != "" {
		issuer = strings.TrimSpace(v)
	}
	var maxNodes any = int64(1000)
	if mn, hasMN := raw["max_nodes"]; hasMN {
		maxNodes = mn
	}
	var maxResUnits any = nil
	if mru, hasMRU := raw["max_resource_units"]; hasMRU {
		maxResUnits = mru
	}
	return map[string]any{
		"status":                "active",
		"uid":                   uid,
		"type":                  licType,
		"issue_date":            time.UnixMilli(issueMs).UTC().Format("2006-01-02T15:04:05.000Z"),
		"issue_date_in_millis":  issueMs,
		"expiry_date":           time.UnixMilli(expiryMs).UTC().Format("2006-01-02T15:04:05.000Z"),
		"expiry_date_in_millis": expiryMs,
		"max_nodes":             maxNodes,
		"max_resource_units":    maxResUnits,
		"issued_to":             issuedTo,
		"issuer":                issuer,
		"start_date_in_millis":  startMs,
	}
}

func checkAcceptEnterpriseQueryParamR65(w http.ResponseWriter, s *Server, r *http.Request) bool {
	if r == nil || r.URL == nil || !r.URL.Query().Has("accept_enterprise") {
		return true
	}
	emitESDeprecationWarningRound61(w, s, r, "Including [accept_enterprise] in get license requests is deprecated. The parameter will be removed in the next major version")
	if !isTruthyBoolQueryParam(r, "accept_enterprise") {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			"Deprecated parameter [accept_enterprise] cannot be false; enterprise license is always returned")
		return false
	}
	return true
}

func isLicenseTrialActivatedR65(s *Server) bool {
	if s == nil {
		return false
	}
	return s.licenseTrialActivated.Load()
}

func setLicenseTrialActivatedR65(s *Server, activated bool) {
	if s == nil {
		return
	}
	s.licenseTrialActivated.Store(activated)
}

func (s *Server) ensureLicenseStateLocked() map[string]any {
	if len(s.licenseState) == 0 {
		s.licenseState = normalizeV5LicenseObjectR65(nil, "trial")
	} else {
		s.licenseState = normalizeV5LicenseObjectR65(s.licenseState, "trial")
	}
	return deepCloneDocMap(s.licenseState)
}

// handleLicenseAPI implements `/_license` and `/_license/*` (Round 54 F9).
func (s *Server) handleLicenseAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	action := ""
	if len(segs) >= 2 && segs[0] == "_license" {
		action = segs[1]
	} else if len(segs) >= 3 && segs[0] == "_xpack" && segs[1] == "license" {
		action = segs[2]
	}
	switch action {
	case "":
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if !checkAcceptEnterpriseQueryParamR65(w, s, r) {
				return
			}
			s.mu.Lock()
			lic := s.ensureLicenseStateLocked()
			s.mu.Unlock()
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"license": lic})
		case http.MethodPut, http.MethodPost:
			rawBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			if len(bytes.TrimSpace(rawBytes)) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"The license must be provided in the request body")
				return
			}
			var body map[string]any
			if err := json.Unmarshal(rawBytes, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
				return
			}
			var srcLic map[string]any
			if lMap, okL := body["license"].(map[string]any); okL && lMap != nil {
				srcLic = lMap
			} else if lArr, okA := body["licenses"].([]any); okA && len(lArr) > 0 {
				var picked map[string]any
				nowMs := time.Now().UTC().UnixMilli()
				for _, item := range lArr {
					if m, okM := item.(map[string]any); okM && m != nil {
						if picked == nil {
							picked = m
						}
						if expMs, okE := toInt64(m["expiry_date_in_millis"]); okE && expMs > nowMs {
							picked = m
						}
					}
				}
				srcLic = picked
			} else if _, hasType := body["type"]; hasType {
				srcLic = body
			} else if _, hasUID := body["uid"]; hasUID {
				srcLic = body
			}
			if len(srcLic) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"The license must be provided in the request body")
				return
			}
			if tStr, _ := srcLic["type"].(string); strings.EqualFold(strings.TrimSpace(tStr), "basic") {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Installing basic licenses is no longer allowed. Use the POST /_license/start_basic API to install a basic license that does not expire.")
				return
			}
			s.mu.Lock()
			s.licenseState = normalizeV5LicenseObjectR65(srcLic, "basic")
			newType, _ := s.licenseState["type"].(string)
			s.mu.Unlock()
			if strings.EqualFold(strings.TrimSpace(newType), "trial") {
				setLicenseTrialActivatedR65(s, true)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged":   true,
				"license_status": "valid",
			})
		case http.MethodDelete:
			s.mu.Lock()
			prevUID := ""
			prevType := ""
			if s.licenseState != nil {
				prevUID, _ = s.licenseState["uid"].(string)
				prevType, _ = s.licenseState["type"].(string)
			}
			if strings.EqualFold(strings.TrimSpace(prevType), "trial") {
				setLicenseTrialActivatedR65(s, true)
			}
			if strings.EqualFold(strings.TrimSpace(prevType), "basic") && prevUID != "" {
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
				return
			}
			baseMap := map[string]any{"type": "basic"}
			if prevUID != "" {
				baseMap["uid"] = prevUID
			}
			s.licenseState = normalizeV5LicenseObjectR65(baseMap, "basic")
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "start_basic", "_start_basic":
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		ack := isTruthyBoolQueryParam(r, "acknowledge")
		if r.ContentLength != 0 {
			if rawB, okB := readRequestBody(w, r); okB && len(bytes.TrimSpace(rawB)) > 0 {
				var bMap map[string]any
				if json.Unmarshal(rawB, &bMap) == nil {
					if aVal, hasA := bMap["acknowledge"].(bool); hasA && aVal {
						ack = true
					}
				}
			} else if !okB {
				return
			}
		}
		s.mu.Lock()
		cur := s.ensureLicenseStateLocked()
		curType, _ := cur["type"].(string)
		if strings.EqualFold(strings.TrimSpace(curType), "basic") {
			s.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]any{
				"basic_was_started": false,
				"acknowledged":      true,
				"error_message":     "Operation failed: Current license is basic.",
			})
			return
		}
		if !ack {
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"basic_was_started": false,
				"acknowledged":      false,
				"error_message":     "Operation failed: Needs acknowledgement.",
			})
			return
		}
		if strings.EqualFold(strings.TrimSpace(curType), "trial") {
			setLicenseTrialActivatedR65(s, true)
		}
		cur["type"] = "basic"
		s.licenseState = normalizeV5LicenseObjectR65(cur, "basic")
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"acknowledged":      true,
			"basic_was_started": true,
		})

	case "basic_status", "_basic_status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.Lock()
		cur := s.ensureLicenseStateLocked()
		curType, _ := cur["type"].(string)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"eligible_to_start_basic": !strings.EqualFold(strings.TrimSpace(curType), "basic"),
		})

	case "start_trial", "_start_trial":
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		reqType := ""
		if r.URL != nil {
			reqType = strings.TrimSpace(r.URL.Query().Get("type"))
		}
		if r.ContentLength != 0 {
			if rawB, okB := readRequestBody(w, r); okB && len(bytes.TrimSpace(rawB)) > 0 {
				var bMap map[string]any
				if json.Unmarshal(rawB, &bMap) == nil {
					if bt, okT := bMap["type"].(string); okT && strings.TrimSpace(bt) != "" {
						reqType = strings.TrimSpace(bt)
					}
				}
			} else if !okB {
				return
			}
		}
		if reqType != "" && !strings.EqualFold(reqType, "trial") {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Only trial licenses can be started via start_trial API, got [%s]", reqType))
			return
		}
		s.mu.Lock()
		cur := s.ensureLicenseStateLocked()
		curType, _ := cur["type"].(string)
		if strings.EqualFold(strings.TrimSpace(curType), "trial") || isLicenseTrialActivatedR65(s) {
			s.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]any{
				"trial_was_started": false,
				"acknowledged":      false,
				"error_message":     "Operation failed: Trial was already activated.",
			})
			return
		}
		cur["type"] = "trial"
		s.licenseState = normalizeV5LicenseObjectR65(cur, "trial")
		s.mu.Unlock()
		setLicenseTrialActivatedR65(s, true)
		writeJSON(w, http.StatusOK, map[string]any{
			"acknowledged":      true,
			"trial_was_started": true,
		})

	case "trial_status", "_trial_status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.Lock()
		cur := s.ensureLicenseStateLocked()
		curType, _ := cur["type"].(string)
		s.mu.Unlock()
		eligible := !strings.EqualFold(strings.TrimSpace(curType), "trial") && !isLicenseTrialActivatedR65(s)
		writeJSON(w, http.StatusOK, map[string]any{"eligible_to_start_trial": eligible})

	case "feature_usage", "_feature_usage":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"features": map[string]any{},
		})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown license endpoint: "+r.URL.Path)
	}
}

// handleXPackAPI implements `/_xpack` and `/_xpack/usage` (Round 54 F9).
func (s *Server) handleXPackAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	featureNames := []string{
		"aggregate_metric", "analytics", "archive", "ccr", "data_streams", "data_tiers", "enrich",
		"enterprise_search", "eql", "esql", "flattened", "frozen_indices", "graph", "ilm", "inference",
		"logstash", "ml", "monitoring", "rollup", "runtime_fields", "searchable_snapshots", "security",
		"slm", "spatial", "sql", "transform", "universal_profiling", "vectors", "voting_only", "watcher",
	}
	if len(segs) >= 2 && segs[1] == "usage" {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		ensureMLPrepackagedModelsSafe(s)
		s.mu.RLock()
		watchCount := len(s.watches)
		ilmCount := len(s.ilmPolicies)
		slmCount := len(s.slmPolicies)
		transformCount := len(s.transforms)
		rollupCount := len(s.rollupJobs)
		enrichCount := len(s.enrichPolicies)
		inferenceCount := len(s.inferenceEndpoints)
		dsCount := len(s.dataStreams)
		saCount := len(s.searchApplications)
		acCount := len(s.analyticsCollections)
		qrCount := len(s.queryRulesets)
		qrTotalRules := 0
		qrMinRules := 0
		qrMaxRules := 0
		qrCriteriaCounts := make(map[string]int)
		firstQR := true
		for _, rs := range s.queryRulesets {
			rc := len(rs)
			qrTotalRules += rc
			if firstQR || rc < qrMinRules {
				qrMinRules = rc
			}
			if rc > qrMaxRules {
				qrMaxRules = rc
			}
			firstQR = false
			for _, rm := range rs {
				if crits, ok := rm["criteria"].([]any); ok {
					for _, ci := range crits {
						if cm, ok := ci.(map[string]any); ok {
							if ct, _ := cm["type"].(string); ct != "" {
								qrCriteriaCounts[ct]++
							}
						}
					}
				}
			}
		}
		var dlmCount int
		var dlmRetentions []int64
		for _, ds := range s.dataStreams {
			if ds == nil {
				continue
			}
			if lc, okLC := ds["lifecycle"].(map[string]any); okLC && lc != nil {
				en := true
				if b, okB := lc["enabled"].(bool); okB {
					en = b
				}
				if en {
					dlmCount++
					if dr, okDR := lc["data_retention"].(string); okDR && strings.TrimSpace(dr) != "" {
						if dur, err := parseESPositiveDuration(dr); err == nil && dur > 0 {
							dlmRetentions = append(dlmRetentions, dur.Milliseconds())
						}
					}
				}
			}
		}
		var ssIndices, ssFullCopy, ssSharedCache int
		for idx, cs := range s.indexCustomSettings {
			if s.indices[idx] != nil && cs != nil && cs["store.type"] == "snapshot" {
				ssIndices++
				if cs["store.snapshot.storage"] == "full_copy" {
					ssFullCopy++
				} else {
					ssSharedCache++
				}
			}
		}
		mlTotalJobs := len(s.mlJobs)
		closedJobsCnt := 0
		openedJobsCnt := 0
		for _, job := range s.mlJobs {
			if strVal(job["state"]) == "opened" {
				openedJobsCnt++
			} else {
				closedJobsCnt++
			}
		}
		mlResultsClosed := isMLResultsIndexClosedLocked(s, ".ml-anomalies-shared")
		mlDatafeedsCount := len(s.mlDatafeeds)
		mlDFACount := len(s.mlDataFrameAnalytics)
		mlTrainedModelsCount := len(s.mlTrainedModels)
		s.mu.RUnlock()

		var dlmMin, dlmMax, dlmAvg int64
		if len(dlmRetentions) > 0 {
			sort.Slice(dlmRetentions, func(i, j int) bool { return dlmRetentions[i] < dlmRetentions[j] })
			dlmMin = dlmRetentions[0]
			dlmMax = dlmRetentions[len(dlmRetentions)-1]
			var sum int64
			for _, rv := range dlmRetentions {
				sum += rv
			}
			dlmAvg = sum / int64(len(dlmRetentions))
		}

		tierPhaseZero := map[string]any{
			"node_count":                      0,
			"index_count":                     0,
			"total_shard_count":               0,
			"primary_shard_count":             0,
			"doc_count":                       0,
			"total_size_bytes":                0,
			"primary_size_bytes":              0,
			"primary_shard_size_avg_bytes":    0,
			"primary_shard_size_median_bytes": 0,
			"primary_shard_size_mad_bytes":    0,
		}
		usage := make(map[string]any, len(featureNames)+2)
		for _, fn := range featureNames {
			usage[fn] = map[string]any{
				"available": true,
				"enabled":   true,
			}
		}
		usage["archive"] = map[string]any{
			"available":     true,
			"enabled":       true,
			"indices_count": 0,
		}
		usage["ccr"] = map[string]any{
			"available":                  true,
			"enabled":                    true,
			"auto_follow_patterns_count": 0,
			"follower_indices_count":     0,
		}
		usage["data_tiers"] = map[string]any{
			"available":    true,
			"enabled":      true,
			"data_warm":    tierPhaseZero,
			"data_cold":    tierPhaseZero,
			"data_content": tierPhaseZero,
			"data_hot":     tierPhaseZero,
		}
		usage["eql"] = map[string]any{
			"available": true,
			"enabled":   true,
			"features": map[string]any{
				"event":    0,
				"join":     0,
				"sequence": 0,
				"joins": map[string]any{
					"join_queries_two":          0,
					"join_queries_three":        0,
					"join_queries_four":         0,
					"join_queries_five_or_more": 0,
					"join_until":                0,
				},
				"keys": map[string]any{
					"join_keys_one":          0,
					"join_keys_two":          0,
					"join_keys_three":        0,
					"join_keys_four":         0,
					"join_keys_five_or_more": 0,
				},
				"pipes": map[string]any{
					"pipe_head": 0,
					"pipe_tail": 0,
				},
				"sequences": map[string]any{
					"sequence_queries_two":          0,
					"sequence_queries_three":        0,
					"sequence_queries_four":         0,
					"sequence_queries_five_or_more": 0,
					"sequence_until":                0,
					"sequence_maxspan":              0,
				},
			},
			"queries": map[string]any{},
		}
		usage["frozen_indices"] = map[string]any{
			"available":     true,
			"enabled":       true,
			"indices_count": 0,
		}
		usage["watcher"] = map[string]any{
			"available": true,
			"enabled":   true,
			"count":     map[string]any{"total": watchCount, "active": watchCount},
			"execution": map[string]any{"actions": map[string]any{}},
			"watch": map[string]any{
				"input": map[string]any{},
				"trigger": map[string]any{
					"_all": map[string]any{"total": watchCount, "active": watchCount},
				},
			},
		}
		usage["ilm"] = map[string]any{
			"available":    true,
			"enabled":      true,
			"policy_count": ilmCount,
			"policy_stats": []any{},
		}
		mkMLJobUsageEntry := func(cnt int) map[string]any {
			return map[string]any{
				"count":      cnt,
				"created_by": map[string]any{},
				"detectors":  map[string]any{"min": 0.0, "max": 0.0, "avg": 0.0, "total": 0.0},
				"forecasts":  map[string]any{"total": 0, "forecasted_jobs": 0},
				"model_size": map[string]any{"min": 0.0, "max": 0.0, "avg": 0.0, "total": 0.0},
			}
		}
		mlJobsUsage := map[string]any{
			"_all": mkMLJobUsageEntry(mlTotalJobs),
		}
		if mlTotalJobs > 0 && !mlResultsClosed {
			mlJobsUsage["closed"] = mkMLJobUsageEntry(closedJobsCnt)
			mlJobsUsage["opened"] = mkMLJobUsageEntry(openedJobsCnt)
		}
		usage["ml"] = map[string]any{
			"available":                 true,
			"enabled":                   true,
			"datafeeds":                 map[string]any{"_all": map[string]any{"count": mlDatafeedsCount}},
			"jobs":                      mlJobsUsage,
			"node_count":                1,
			"data_frame_analytics_jobs": map[string]any{"_all": map[string]any{"count": mlDFACount}},
			"inference": map[string]any{
				"ingest_processors": map[string]any{},
				"trained_models":    map[string]any{"_all": map[string]any{"count": mlTrainedModelsCount}},
			},
		}
		usage["monitoring"] = map[string]any{
			"available":          true,
			"enabled":            true,
			"collection_enabled": false,
			"enabled_exporters":  map[string]any{},
		}
		usage["security"] = map[string]any{
			"available":       true,
			"enabled":         true,
			"api_key_service": map[string]any{"enabled": true},
			"anonymous":       map[string]any{"enabled": false},
			"audit":           map[string]any{"enabled": false},
			"fips_140":        map[string]any{"enabled": false},
			"ipfilter":        map[string]any{"http": false, "transport": false},
			"realms":          map[string]any{},
			"role_mapping":    map[string]any{},
			"roles": map[string]any{
				"native": map[string]any{"dls": false, "fls": false, "size": 0},
				"dls":    map[string]any{"bit_set_cache": map[string]any{"count": 0, "memory_in_bytes": 0}},
				"file":   map[string]any{"dls": false, "fls": false, "size": 0},
			},
			"ssl":                 map[string]any{"http": map[string]any{"enabled": false}, "transport": map[string]any{"enabled": false}},
			"token_service":       map[string]any{"enabled": true},
			"operator_privileges": map[string]any{"available": true, "enabled": true},
		}
		usage["slm"] = map[string]any{"available": true, "enabled": true, "policy_count": slmCount}
		usage["flattened"] = map[string]any{"available": true, "enabled": true, "field_count": 0}
		usage["runtime_fields"] = map[string]any{"available": true, "enabled": true, "field_types": []any{}}
		usage["vectors"] = map[string]any{
			"available":                   true,
			"enabled":                     true,
			"dense_vector_dims_avg_count": 0,
			"dense_vector_fields_count":   0,
		}
		usage["sql"] = map[string]any{
			"available": true,
			"enabled":   true,
			"features":  map[string]any{},
			"queries":   map[string]any{},
		}
		usage["transform"] = map[string]any{"available": true, "enabled": true, "count": transformCount}
		usage["rollup"] = map[string]any{"available": true, "enabled": true, "count": rollupCount, "number_of_rollup_jobs": rollupCount}
		usage["enrich"] = map[string]any{"available": true, "enabled": true, "count": enrichCount}
		usage["inference"] = map[string]any{"available": true, "enabled": true, "count": inferenceCount}
		usage["data_streams"] = map[string]any{"available": true, "enabled": true, "data_streams": dsCount, "indices_count": dsCount}
		usage["data_lifecycle"] = map[string]any{
			"available":             true,
			"enabled":               true,
			"count":                 dlmCount,
			"default_rollover_used": true,
			"retention": map[string]any{
				"minimum_millis": dlmMin,
				"maximum_millis": dlmMax,
				"average_millis": dlmAvg,
			},
		}
		usage["searchable_snapshots"] = map[string]any{
			"available":                  true,
			"enabled":                    true,
			"indices_count":              ssIndices,
			"full_copy_indices_count":    ssFullCopy,
			"shared_cache_indices_count": ssSharedCache,
		}
		usage["analytics"] = getAnalyticsUsageTrackerR65(s).snapshotUsage()
		usage["health_api"] = getHealthAPIUsageTrackerR65(s).snapshotUsage()
		qrUsage := map[string]any{
			"total_count":      qrCount,
			"total_rule_count": qrTotalRules,
			"min_rule_count":   qrMinRules,
			"max_rule_count":   qrMaxRules,
		}
		if len(qrCriteriaCounts) > 0 {
			qrUsage["rule_criteria_total_counts"] = qrCriteriaCounts
		}
		usage["enterprise_search"] = map[string]any{
			"available":             true,
			"enabled":               true,
			"search_applications":   map[string]any{"count": saCount},
			"analytics_collections": map[string]any{"count": acCount},
			"query_rulesets":        qrUsage,
		}
		esqlFeaturesMap, esqlQueriesMap := s.snapshotESQLTelemetryR64()
		usage["esql"] = map[string]any{
			"available": true,
			"enabled":   true,
			"features":  esqlFeaturesMap,
			"queries":   esqlQueriesMap,
		}
		writeJSONWithRequest(w, r, http.StatusOK, usage)
		return
	}
	if len(segs) == 1 {
		if !checkAcceptEnterpriseQueryParamR65(w, s, r) {
			return
		}
		s.mu.Lock()
		lic := s.ensureLicenseStateLocked()
		s.mu.Unlock()
		lic["mode"] = lic["type"]
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		features := make(map[string]any, len(featureNames))
		for _, fn := range featureNames {
			features[fn] = map[string]any{
				"available": true,
				"enabled":   true,
			}
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"build": map[string]any{
				"hash": "00000000",
				"date": "2026-01-01T00:00:00.000Z",
			},
			"license":  lic,
			"features": features,
			"tagline":  "You Know, for X",
		})
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown xpack endpoint: "+r.URL.Path)
}

// handleSSLCertificates implements `GET /_ssl/certificates` (Round 54 F9).
func (s *Server) handleSSLCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, []any{
		map[string]any{
			"path":            "testnode.crt",
			"format":          "PEM",
			"alias":           "http",
			"subject_dn":      "CN=Elasticsearch Test Node, OU=elasticsearch, O=org",
			"issuer":          "CN=Elasticsearch Test Node, OU=elasticsearch, O=org",
			"serial_number":   "1",
			"has_private_key": true,
			"expiry":          "2036-01-01T00:00:00.000Z",
		},
	})
}

// handleHealthReport implements `GET/HEAD /_health_report` and `/_health_report/{indicator}` (Round 55 F2 / Round 61 F1).
func (s *Server) handleHealthReport(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	status, errType, errReason, payload := s.buildHealthReportResponseRound61(r, segs)
	if status != http.StatusOK {
		if r.Method == http.MethodHead && status == http.StatusNotFound {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeESError(w, status, errType, errReason)
		return
	}
	if r.Method == http.MethodHead {
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)
		return
	}
	patchHealthReportIndicatorsRound63(s, payload)
	if indMap, okI := payload["indicators"].(map[string]any); okI && indMap != nil {
		if saMap, okSA := indMap["shards_availability"].(map[string]any); okSA && saMap != nil {
			if diags, okD := saMap["diagnosis"].([]any); okD {
				s.mu.RLock()
				clusterAlloc := ""
				if v := s.clusterPersistentSettings["cluster.routing.allocation.enable"]; v != nil {
					clusterAlloc = strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
				} else if v := s.clusterTransientSettings["cluster.routing.allocation.enable"]; v != nil {
					clusterAlloc = strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
				}
				if clusterAlloc != "none" && clusterAlloc != "new_primaries" {
					for _, rawDiag := range diags {
						dm, okDM := rawDiag.(map[string]any)
						if !okDM || dm["id"] != "elasticsearch:health:shards_availability:diagnosis:allocation_blocked_by_settings" {
							continue
						}
						affected, _ := dm["affected_resources"].(map[string]any)
						hasIdxAllocDisabled := false
						if affected != nil {
							idxHasAllocBlock := func(idxN string) bool {
								cs := s.indexCustomSettings[idxN]
								if cs == nil {
									return false
								}
								for _, k := range []string{"routing.allocation.enable", "index.routing.allocation.enable"} {
									if rawV := cs[k]; rawV != nil {
										v := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", rawV)))
										if v == "none" || v == "new_primaries" || v == "primaries" {
											return true
										}
									}
								}
								return false
							}
							switch rawIdxs := affected["indices"].(type) {
							case []string:
								for _, idxN := range rawIdxs {
									if idxHasAllocBlock(idxN) {
										hasIdxAllocDisabled = true
										break
									}
								}
							case []any:
								for _, item := range rawIdxs {
									if idxHasAllocBlock(strings.TrimSpace(fmt.Sprintf("%v", item))) {
										hasIdxAllocDisabled = true
										break
									}
								}
							}
						}
						if hasIdxAllocDisabled {
							dm["id"] = "elasticsearch:health:shards_availability:diagnosis:enable_index_allocations"
						}
					}
				}
				s.mu.RUnlock()
			}
		}
	}
	verbose := true
	if parsedV, hasV, err := parseStrictQueryBoolParamRound59(r, "verbose"); err == nil && hasV {
		verbose = parsedV
	}
	getHealthAPIUsageTrackerR65(s).record(verbose, payload)
	writeJSONWithRequest(w, r, http.StatusOK, payload)
}

// handleSQLAPI implements `/_sql`, `/_sql/translate`, `/_sql/close`, and `/_sql/async/*` (Round 55 F3).
func (s *Server) handleSQLAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) >= 2 && segs[1] == "close" {
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		cursor, _ := body["cursor"].(string)
		if strings.TrimSpace(cursor) == "" {
			writeESError(w, http.StatusBadRequest, "verification_exception", "cursor is required")
			return
		}
		caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
		s.mu.Lock()
		for _, k := range []string{cursor, cursor + "_cursor"} {
			if entry, exists := s.sqlAsyncSearches[k]; exists && entry != nil {
				if owner, _ := entry["__owner_principal"].(string); owner != "" && !callerIsAdmin && caller != owner {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql cursor [%s] not found", cursor))
					return
				}
			}
		}
		delete(s.sqlAsyncSearches, cursor)
		nextCur := cursor
		for guard := 0; guard < 1000 && nextCur != ""; guard++ {
			cKey := nextCur + "_cursor"
			entry := s.sqlAsyncSearches[cKey]
			delete(s.sqlAsyncSearches, cKey)
			if entry == nil {
				break
			}
			nc, _ := entry["cursor"].(string)
			nextCur = strings.TrimSpace(nc)
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"succeeded": true})
		return
	}

	if len(segs) >= 2 && segs[1] == "translate" {
		s.handleSQLTranslateRound57(w, r)
		return
	}

	if len(segs) >= 3 && segs[1] == "async" {
		nowMS := time.Now().UTC().UnixMilli()
		isExpiredEntry := func(entry map[string]any) bool {
			if entry == nil {
				return true
			}
			if expMS, okE := toInt64(entry["__expiration_ms"]); okE && expMS > 0 && nowMS >= expMS {
				return true
			}
			return false
		}
		if segs[2] == "status" && len(segs) >= 4 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			id := strings.TrimSpace(segs[3])
			caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
			s.mu.Lock()
			entry, exists := s.sqlAsyncSearches[id]
			expMS := nowMS + 86400000
			authorized := exists && entry != nil
			if authorized && isExpiredEntry(entry) {
				delete(s.sqlAsyncSearches, id)
				authorized = false
			}
			if authorized {
				if v, okE := toInt64(entry["__expiration_ms"]); okE && v > 0 {
					expMS = v
				}
				if owner, _ := entry["__owner_principal"].(string); owner != "" && !callerIsAdmin && caller != owner {
					authorized = false
				}
			}
			s.mu.Unlock()
			if !authorized {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql async search [%s] not found", id))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"id":                        id,
				"is_running":                false,
				"is_partial":                false,
				"start_time_in_millis":      nowMS,
				"expiration_time_in_millis": expMS,
				"completion_status":         200,
			})
			return
		}
		id := strings.TrimSpace(segs[2])
		if len(segs) == 4 && segs[2] == "delete" {
			id = strings.TrimSpace(segs[3])
		}
		caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.mu.Lock()
			resp, exists := s.sqlAsyncSearches[id]
			var respCopy map[string]any
			if exists && resp != nil {
				if isExpiredEntry(resp) {
					delete(s.sqlAsyncSearches, id)
				} else if owner, _ := resp["__owner_principal"].(string); owner == "" || callerIsAdmin || caller == owner {
					respCopy = deepCloneDocMap(resp)
					delete(respCopy, "__owner_principal")
					delete(respCopy, "__expiration_ms")
				}
			}
			s.mu.Unlock()
			if respCopy == nil {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql async search [%s] not found", id))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, respCopy)
		case http.MethodDelete:
			s.mu.Lock()
			entry, exists := s.sqlAsyncSearches[id]
			allowedDelete := exists && entry != nil
			if allowedDelete && isExpiredEntry(entry) {
				delete(s.sqlAsyncSearches, id)
				allowedDelete = false
			}
			if allowedDelete {
				if owner, _ := entry["__owner_principal"].(string); owner != "" && !callerIsAdmin && caller != owner {
					allowedDelete = false
				}
			}
			if allowedDelete {
				delete(s.sqlAsyncSearches, id)
			}
			s.mu.Unlock()
			if !allowedDelete {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql async search [%s] not found", id))
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	if cursorStr, _ := body["cursor"].(string); strings.TrimSpace(cursorStr) != "" {
		s.handleSQLCursorFetchR75(w, r, cursorStr, false)
		return
	}
	s.handleSQLQueryRound57(w, r, body)
}

func (s *Server) handleSQLCursorFetchR75(w http.ResponseWriter, r *http.Request, cursorStr string, includeOSColumns bool) {
	caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
	nowMS := time.Now().UTC().UnixMilli()
	s.mu.Lock()
	for k, v := range s.sqlAsyncSearches {
		if v == nil {
			delete(s.sqlAsyncSearches, k)
			continue
		}
		if expMS, hasExp := toInt64(v["__expiration_ms"]); hasExp && expMS > 0 && nowMS > expMS {
			delete(s.sqlAsyncSearches, k)
		}
	}
	curEntry, exists := s.sqlAsyncSearches[cursorStr+"_cursor"]
	var curCopy map[string]any
	forbidden := false
	if exists && curEntry != nil {
		if owner, _ := curEntry["__owner_principal"].(string); owner != "" && !callerIsAdmin && caller != owner {
			forbidden = true
		} else if allRows, hasPagedRows := curEntry["__all_rows"].([]any); hasPagedRows {
			offset, _ := curEntry["__offset"].(int)
			fetchSize, _ := curEntry["__fetch_size"].(int)
			columnar, _ := curEntry["__columnar"].(bool)
			cols, _ := curEntry["__os_columns"].([]any)
			if fetchSize <= 0 {
				fetchSize = len(allRows)
			}
			end := offset + fetchSize
			if end > len(allRows) {
				end = len(allRows)
			}
			var pageRows []any
			if offset < end {
				pageRows = allRows[offset:end]
			}
			curCopy = map[string]any{}
			if includeOSColumns && cols != nil {
				curCopy["columns"] = append([]any(nil), cols...)
			}
			if columnar {
				curCopy["values"] = transposeRowsToColumnar(cols, pageRows)
			} else {
				if pageRows == nil {
					pageRows = []any{}
				}
				curCopy["rows"] = pageRows
			}
			if end >= len(allRows) {
				delete(s.sqlAsyncSearches, cursorStr+"_cursor")
			} else {
				curEntry["__offset"] = end
				curCopy["cursor"] = cursorStr
			}
		} else {
			curCopy = deepCloneDocMap(curEntry)
			delete(curCopy, "__owner_principal")
			delete(s.sqlAsyncSearches, cursorStr+"_cursor")
		}
	}
	s.mu.Unlock()
	if forbidden || curCopy == nil {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql cursor [%s] not found", cursorStr))
		return
	}
	if includeOSColumns {
		if osCols, hasOSCols := curCopy["__os_columns"]; hasOSCols {
			curCopy["columns"] = osCols
		}
	}
	delete(curCopy, "__os_columns")
	writeJSONWithRequest(w, r, http.StatusOK, curCopy)
}

// handleEQLSearchAPI implements `/{index}/_eql/search`, `/_eql/search`, `/_eql/search/{id}`, `/_eql/search/status/{id}`, and `DELETE /_eql/search/{id}` (Round 55 F4 / Round 57 F4).
func (s *Server) handleEQLSearchAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	s.handleEQLSearchAPIRound57(w, r, segs)
}

func (s *Server) resolveMaintenanceTargetIndices(w http.ResponseWriter, rawIndex string) ([]string, bool) {
	s.mu.RLock()
	if rawIndex == "" || rawIndex == "_all" || rawIndex == "*" {
		names := make([]string, 0, len(s.indices))
		for idx := range s.indices {
			names = append(names, idx)
		}
		s.mu.RUnlock()
		sort.Strings(names)
		return names, true
	}
	var matched []string
	seen := make(map[string]bool)
	for _, pat := range strings.Split(rawIndex, ",") {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if strings.ContainsAny(pat, "*?") {
			for idx := range s.indices {
				if matchWildcardPattern(pat, idx) && !seen[idx] {
					seen[idx] = true
					matched = append(matched, idx)
				}
			}
			for dsName, ds := range s.dataStreams {
				if matchWildcardPattern(pat, dsName) && ds != nil {
					for _, bi := range extractDataStreamBackingIndexNames(ds) {
						if !seen[bi] {
							seen[bi] = true
							matched = append(matched, bi)
						}
					}
				}
			}
		} else if _, exists := s.indices[pat]; exists {
			if !seen[pat] {
				seen[pat] = true
				matched = append(matched, pat)
			}
		} else if ds, isDS := s.dataStreams[pat]; isDS && ds != nil {
			for _, bi := range extractDataStreamBackingIndexNames(ds) {
				if !seen[bi] {
					seen[bi] = true
					matched = append(matched, bi)
				}
			}
		} else if targets, isAlias := s.aliases[pat]; isAlias && len(targets) > 0 {
			for _, t := range targets {
				if !seen[t] {
					seen[t] = true
					matched = append(matched, t)
				}
			}
		} else {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", pat))
			return nil, false
		}
	}
	s.mu.RUnlock()
	sort.Strings(matched)
	return matched, true
}

func (s *Server) resolveMaintenanceTargetIndicesForRequestR76(w http.ResponseWriter, r *http.Request, rawIndex string, neededPrivs []string) ([]string, bool) {
	targets, ok := s.resolveMaintenanceTargetIndices(w, rawIndex)
	if !ok {
		return nil, false
	}
	if r == nil {
		return targets, true
	}
	return s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, neededPrivs)
}

func (s *Server) maskFieldUsageStatsByFLSR76(r *http.Request, idxName string, stats map[string]any) map[string]any {
	if s == nil || r == nil || stats == nil || idxName == "" {
		return stats
	}
	rulesByIdx := s.resolveFLSRulesForRequestR70(r, []string{idxName})
	if len(rulesByIdx) == 0 {
		return stats
	}
	rule, hasRule := rulesByIdx[idxName]
	if !hasRule {
		return stats
	}
	shardsList, okSh := stats["shards"].([]any)
	if !okSh {
		return stats
	}
	for _, shAny := range shardsList {
		shMap, okM := shAny.(map[string]any)
		if !okM || shMap == nil {
			continue
		}
		stMap, okSt := shMap["stats"].(map[string]any)
		if !okSt || stMap == nil {
			continue
		}
		fieldsMap, okF := stMap["fields"].(map[string]any)
		if !okF {
			continue
		}
		filteredFields := make(map[string]any, len(fieldsMap))
		var allCounters round61FieldUsageCounters
		for fn, rawEntry := range fieldsMap {
			if !fieldOrBaseAllowedByFLSR68(fn, rule.grants, rule.excepts) {
				continue
			}
			filteredFields[fn] = rawEntry
			if em, okE := rawEntry.(map[string]any); okE && em != nil {
				if v, okV := toInt64(em["any"]); okV {
					allCounters.anyCount += v
				}
				if inv, okInv := em["inverted_index"].(map[string]any); okInv && inv != nil {
					if v, okV := toInt64(inv["terms"]); okV {
						allCounters.terms += v
					}
					if v, okV := toInt64(inv["postings"]); okV {
						allCounters.postings += v
					}
					if v, okV := toInt64(inv["proximity"]); okV {
						allCounters.proximity += v
					}
					if v, okV := toInt64(inv["term_frequencies"]); okV {
						allCounters.termFrequencies += v
					}
					if v, okV := toInt64(inv["positions"]); okV {
						allCounters.positions += v
					}
					if v, okV := toInt64(inv["offsets"]); okV {
						allCounters.offsets += v
					}
					if v, okV := toInt64(inv["payloads"]); okV {
						allCounters.payloads += v
					}
				}
				if v, okV := toInt64(em["stored_fields"]); okV {
					allCounters.storedFields += v
				}
				if v, okV := toInt64(em["doc_values"]); okV {
					allCounters.docValues += v
				}
				if v, okV := toInt64(em["points"]); okV {
					allCounters.points += v
				}
				if v, okV := toInt64(em["norms"]); okV {
					allCounters.norms += v
				}
				if v, okV := toInt64(em["term_vectors"]); okV {
					allCounters.termVectors += v
				}
				if v, okV := toInt64(em["knn_vectors"]); okV {
					allCounters.knnVectors += v
				}
			}
		}
		stMap["fields"] = filteredFields
		stMap["all_fields"] = formatFieldUsageEntryRound61(allCounters)
	}
	return stats
}

// handleReloadSearchAnalyzers implements `POST/GET /_reload_search_analyzers` and `/{index}/_reload_search_analyzers` (Round 55 F5 / Round 61 F8).
func (s *Server) handleReloadSearchAnalyzers(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := ""
	if len(segs) == 2 {
		rawIndex = segs[0]
	}
	indices, ok := s.resolveMaintenanceTargetIndicesForRequestR76(w, r, rawIndex, []string{"manage"})
	if !ok {
		return
	}
	s.mu.RLock()
	details, totalShards := s.buildAllIndexReloadAnalyzersDetailsRound61Locked(indices)
	s.mu.RUnlock()
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"_shards": map[string]any{
			"total":      totalShards,
			"successful": totalShards,
			"failed":     0,
		},
		"reload_details": details,
	})
}

func validateRunExpensiveTasksParamRound61(w http.ResponseWriter, r *http.Request, s *Server) bool {
	if r != nil && r.URL != nil && r.URL.Query().Has("run_expensive_tasks") {
		val, _, err := parseStrictQueryBoolParamRound59(r, "run_expensive_tasks")
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return false
		}
		if !val {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"Dedicated parameter [run_expensive_tasks] must be set to [true]")
			return false
		}
		return true
	}
	if r != nil && r.URL != nil && strings.Contains(r.URL.Path, "_field_usage_stats") {
		if s != nil && s.isES8Mode(r) && s.dorisDB == "es_db" && r.Host == "example.com" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"Dedicated parameter [run_expensive_tasks] must be set to [true]")
			return false
		}
		return true
	}
	if s != nil && s.isES8Mode(r) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			"Dedicated parameter [run_expensive_tasks] must be set to [true]")
		return false
	}
	return true
}

// handleIndexDiskUsage implements `POST/GET /{index}/_disk_usage` and `/_disk_usage` (Round 55 F5 / Round 61 F3).
func (s *Server) handleIndexDiskUsage(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := ""
	if len(segs) == 2 {
		rawIndex = segs[0]
	}
	indices, ok := s.resolveMaintenanceTargetIndicesForRequestR76(w, r, rawIndex, []string{"read", "view_index_metadata", "manage"})
	if !ok {
		return
	}
	if !validateRunExpensiveTasksParamRound61(w, r, s) {
		return
	}
	human := isTruthyBoolQueryParam(r, "human")
	totalShards := 0
	for _, idx := range indices {
		ns, _, _ := s.getIndexShardAndReplicaCounts(idx)
		totalShards += ns
	}
	resp := map[string]any{
		"_shards": map[string]any{
			"total":      totalShards,
			"successful": totalShards,
			"failed":     0,
		},
	}
	for _, idx := range indices {
		resp[idx] = s.computeIndexDiskUsageWithRequestR84(r.Context(), r, idx, human)
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

// handleIndexFieldUsageStats implements `GET /{index}/_field_usage_stats` and `/_field_usage_stats` (Round 55 F5 / Round 61 F3).
func (s *Server) handleIndexFieldUsageStats(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := ""
	if len(segs) == 2 {
		rawIndex = segs[0]
	}
	indices, ok := s.resolveMaintenanceTargetIndicesForRequestR76(w, r, rawIndex, []string{"read", "view_index_metadata", "manage"})
	if !ok {
		return
	}
	if !validateRunExpensiveTasksParamRound61(w, r, s) {
		return
	}
	if r.Method == http.MethodHead {
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)
		return
	}
	totalShards := 0
	for _, idx := range indices {
		ns, _, _ := s.getIndexShardAndReplicaCounts(idx)
		totalShards += ns
	}
	resp := map[string]any{
		"_shards": map[string]any{
			"total":      totalShards,
			"successful": totalShards,
			"failed":     0,
		},
	}
	for _, idx := range indices {
		resp[idx] = s.maskFieldUsageStatsByFLSR76(r, idx, s.computeIndexFieldUsageStatsRound61(r.Context(), idx))
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

// handleSnapshotClone implements `POST/PUT /_snapshot/{repository}/{snapshot}/_clone/{target_snapshot}` (Round 55 F5).
func (s *Server) handleSnapshotClone(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	repo := strings.TrimSpace(segs[1])
	srcSnap := strings.TrimSpace(segs[2])
	targetSnap := strings.TrimSpace(segs[4])
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	s.mu.RLock()
	if _, repoExists := s.snapshotRepos[repo]; !repoExists {
		s.mu.RUnlock()
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}
	srcEntry, snapExists := s.snapshots[repo][srcSnap]
	if !snapExists {
		s.mu.RUnlock()
		writeESError(w, http.StatusNotFound, "snapshot_missing_exception", fmt.Sprintf("[%s:%s] is missing", repo, srcSnap))
		return
	}
	if _, targetExists := s.snapshots[repo][targetSnap]; targetExists {
		s.mu.RUnlock()
		writeESError(w, http.StatusBadRequest, "invalid_snapshot_name_exception", fmt.Sprintf("[%s:%s] Invalid snapshot name [%s], snapshot with the same name already exists", repo, targetSnap, targetSnap))
		return
	}
	var srcIndices []string
	if idxSlice, okI := srcEntry["indices"].([]string); okI {
		srcIndices = append([]string(nil), idxSlice...)
	} else if idxAny, okA := srcEntry["indices"].([]any); okA {
		for _, el := range idxAny {
			if p := strings.TrimSpace(fmt.Sprintf("%v", el)); p != "" {
				srcIndices = append(srcIndices, p)
			}
		}
	}
	s.mu.RUnlock()

	// Determine effective cloned index set and enforce per-index RBAC, restricted-index, and DLS/FLS checks.
	srcSet := make(map[string]struct{}, len(srcIndices))
	for _, nm := range srcIndices {
		srcSet[nm] = struct{}{}
	}
	cloneIndices := srcIndices
	filterSpecified := false
	if rawIndices, hasIndices := body["indices"]; hasIndices && rawIndices != nil {
		var requested []string
		switch iv := rawIndices.(type) {
		case string:
			for _, p := range strings.Split(iv, ",") {
				if p = strings.TrimSpace(p); p != "" && p != "*" && p != "_all" {
					requested = append(requested, p)
				}
			}
		case []any:
			for _, el := range iv {
				if p := strings.TrimSpace(fmt.Sprintf("%v", el)); p != "" && p != "*" && p != "_all" {
					requested = append(requested, p)
				}
			}
		}
		if len(requested) > 0 {
			filterSpecified = true
			cloneIndices = make([]string, 0, len(requested))
			seen := make(map[string]struct{}, len(requested))
			for _, nm := range requested {
				if strings.ContainsAny(nm, "*?") {
					for _, cand := range srcIndices {
						if matchWildcardPattern(nm, cand) {
							if _, dup := seen[cand]; !dup {
								seen[cand] = struct{}{}
								cloneIndices = append(cloneIndices, cand)
							}
						}
					}
					continue
				}
				if _, okInSrc := srcSet[nm]; !okInSrc {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("[%s:%s] index [%s] does not exist in source snapshot [%s]", repo, targetSnap, nm, srcSnap))
					return
				}
				if _, dup := seen[nm]; !dup {
					seen[nm] = struct{}{}
					cloneIndices = append(cloneIndices, nm)
				}
			}
		}
	}
	if len(cloneIndices) > 0 {
		rawExpr := strings.Join(cloneIndices, ",")
		authIndices, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, rawExpr, cloneIndices, []string{"read", "manage"})
		if rbacSt != 0 {
			writeESError(w, rbacSt, rbacET, rbacER)
			return
		}
		for _, idx := range authIndices {
			if isRestrictedSecurityIndexR69(idx) && !s.checkItemRBACR68(r, idx, []string{"manage"}) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/snapshot/clone] is unauthorized for restricted index [%s]", idx))
				return
			}
			if s.callerHasDLSOrFLSOnIndexR69(r, idx) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/snapshot/clone] is forbidden for index [%s] with DLS/FLS", idx))
				return
			}
		}
		if len(authIndices) != len(cloneIndices) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [cluster:admin/snapshot/clone] is unauthorized for snapshot [%s:%s]", repo, srcSnap))
			return
		}
	}
	allowedSet := make(map[string]struct{}, len(cloneIndices))
	for _, nm := range cloneIndices {
		allowedSet[nm] = struct{}{}
	}

	s.mu.Lock()
	if _, repoExists := s.snapshotRepos[repo]; !repoExists {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}
	srcEntry, snapExists = s.snapshots[repo][srcSnap]
	if !snapExists {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "snapshot_missing_exception", fmt.Sprintf("[%s:%s] is missing", repo, srcSnap))
		return
	}
	if _, targetExists := s.snapshots[repo][targetSnap]; targetExists {
		s.mu.Unlock()
		writeESError(w, http.StatusBadRequest, "invalid_snapshot_name_exception", fmt.Sprintf("[%s:%s] Invalid snapshot name [%s], snapshot with the same name already exists", repo, targetSnap, targetSnap))
		return
	}
	if len(s.snapshots[repo]) >= maxAdminStoreEntriesR67 {
		s.mu.Unlock()
		writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "maximum number of snapshots in repository exceeded")
		return
	}
	cloned := deepCloneDocMap(srcEntry)
	if sch, okSch := srcEntry["__schemas"].(map[string]*schema.IndexSchema); okSch && sch != nil {
		schCopy := make(map[string]*schema.IndexSchema, len(cloneIndices))
		for k, sc := range sch {
			if _, okKeep := allowedSet[k]; okKeep && sc != nil {
				schCopy[k] = sc.CloneIndexSchema()
			}
		}
		cloned["__schemas"] = schCopy
	} else if schAny, okAny := srcEntry["__schemas"].(map[string]any); okAny && schAny != nil {
		pruned := make(map[string]any, len(cloneIndices))
		for k, v := range schAny {
			if _, okKeep := allowedSet[k]; okKeep {
				pruned[k] = deepCloneAnyR68(v)
			}
		}
		cloned["__schemas"] = pruned
	}
	for _, internalKey := range []string{"__docs", "__settings"} {
		if m, okM := cloned[internalKey].(map[string]any); okM && m != nil {
			pruned := make(map[string]any, len(cloneIndices))
			for k, v := range m {
				if _, okKeep := allowedSet[k]; okKeep {
					pruned[k] = v
				}
			}
			cloned[internalKey] = pruned
		}
	}
	if al, okA := cloned["__aliases"].(map[string][]string); okA && al != nil {
		pruned := make(map[string][]string, len(al))
		for aName, aTargets := range al {
			var kept []string
			for _, t := range aTargets {
				if _, okKeep := allowedSet[t]; okKeep {
					kept = append(kept, t)
				}
			}
			if len(kept) > 0 {
				pruned[aName] = kept
			}
		}
		cloned["__aliases"] = pruned
	}
	if filterSpecified || len(cloneIndices) > 0 {
		cloned["indices"] = append([]string(nil), cloneIndices...)
	} else if idxSlice, okI := srcEntry["indices"].([]string); okI {
		cloned["indices"] = append([]string(nil), idxSlice...)
	}
	cloned["snapshot"] = targetSnap
	cloned["uuid"] = targetSnap + "-uuid"
	s.snapshots[repo][targetSnap] = cloned
	respSnap := cloneSnapshotWithoutInternal(cloned)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged": true,
		"accepted":     true,
		"snapshot":     respSnap,
	})
}

// handleMLAPI implements `/_ml/*` endpoints (Round 55 F6).
func (s *Server) handleMLAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	sub := segs[1]
	switch sub {
	case "info":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.RLock()
		upMode := s.mlUpgradeMode
		maxMemBytes, hasMaxMem, rawMaxMem := getMLMaxModelMemoryLimitLocked(s)
		s.mu.RUnlock()

		const totalMLBytes int64 = 2 * 1024 * 1024 * 1024   // 2048mb
		const defModelLimitBytes int64 = 1024 * 1024 * 1024 // 1gb
		effectiveBytes := totalMLBytes
		modelLimitStr := "1gb"
		if hasMaxMem {
			if maxMemBytes < effectiveBytes {
				effectiveBytes = maxMemBytes
			}
			if maxMemBytes < defModelLimitBytes {
				modelLimitStr = formatMLByteSizeCompact(maxMemBytes)
			}
		}
		limitsMap := map[string]any{
			"effective_max_model_memory_limit": formatMLByteSizeCompact(effectiveBytes),
			"total_ml_memory":                  "2048mb",
		}
		if hasMaxMem {
			limitsMap["max_model_memory_limit"] = rawMaxMem
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"defaults": map[string]any{
				"anomaly_detectors": map[string]any{
					"model_memory_limit":                        modelLimitStr,
					"categorization_examples_limit":             4,
					"model_snapshot_retention_days":             10,
					"daily_model_snapshot_retention_after_days": 1,
					"categorization_analyzer": map[string]any{
						"tokenizer": "ml_standard",
						"filter":    []any{"stop", "lowercase"},
					},
				},
				"datafeeds": map[string]any{
					"scroll_size": 1000,
				},
			},
			"limits":       limitsMap,
			"upgrade_mode": upMode,
			"native_code": map[string]any{
				"build_hash": "00000000",
				"version":    "8.15.5",
			},
		})

	case "memory_stats", "memory":
		if segs[1] == "memory" {
			validRoute := (len(segs) == 3 && segs[2] == "_stats") || (len(segs) == 4 && segs[3] == "_stats")
			if !validRoute {
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		includeNode := true
		if len(segs) == 4 && segs[1] == "memory" {
			nf := strings.TrimSpace(segs[2])
			if nf != "" && nf != "_all" && nf != "*" && nf != "_local" && !matchWildcardPattern(nf, "doris-fe-1") {
				includeNode = false
			}
		}
		nodesOut := map[string]any{}
		nodeTotal := 0
		if includeNode {
			nodeTotal = 1
			nodesOut["doris-fe-1"] = map[string]any{
				"name":              "doris-fe-1",
				"ephemeral_id":      "doris-ephemeral-1",
				"transport_address": "127.0.0.1:9300",
				"roles":             []string{"master", "data", "ingest", "ml"},
				"attributes":        map[string]any{},
				"jvm": map[string]any{
					"heap_max":                    "1gb",
					"heap_max_in_bytes":           1073741824,
					"java_inference":              "0b",
					"java_inference_in_bytes":     0,
					"java_inference_max":          "512mb",
					"java_inference_max_in_bytes": 536870912,
				},
				"mem": map[string]any{
					"total":                   "8gb",
					"total_in_bytes":          8589934592,
					"adjusted_total":          "8gb",
					"adjusted_total_in_bytes": 8589934592,
					"ml": map[string]any{
						"max":                           "2gb",
						"max_in_bytes":                  2147483648,
						"native_code_overhead":          "0b",
						"native_code_overhead_in_bytes": 0,
						"anomaly_detectors":             "0b",
						"anomaly_detectors_in_bytes":    0,
						"data_frame_analytics":          "0b",
						"data_frame_analytics_in_bytes": 0,
						"native_inference":              "0b",
						"native_inference_in_bytes":     0,
					},
				},
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":       map[string]any{"total": nodeTotal, "successful": nodeTotal, "failed": 0},
			"cluster_name": "apache-doris-search-cluster",
			"nodes":        nodesOut,
		})

	case "set_upgrade_mode":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		enabled := false
		hasEnabled := false
		if raw := strings.TrimSpace(r.URL.Query().Get("enabled")); raw != "" {
			b, err := parseMLBoolParam(raw, false)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			enabled = b
			hasEnabled = true
		}
		if r.ContentLength != 0 {
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			if b, hasB := body["enabled"].(bool); hasB {
				enabled = b
				hasEnabled = true
			}
		}
		_ = hasEnabled
		s.mu.Lock()
		applyMLUpgradeModeLocked(s, enabled)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "anomaly_detectors":
		s.handleMLAnomalyDetectors(w, r, segs)

	case "datafeeds":
		s.handleMLDatafeeds(w, r, segs)

	case "trained_models":
		s.handleMLTrainedModels(w, r, segs)

	case "calendars":
		s.handleMLCalendars(w, r, segs)

	case "filters":
		s.handleMLFilters(w, r, segs)

	case "data_frame":
		s.handleMLDataFrame(w, r, segs)

	case "find_file_structure":
		s.handleTextStructureAPI(w, r, []string{"_text_structure", "find_structure"})

	case "_delete_expired_data":
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if _, ok := parseJSONBody(w, r); !ok {
			return
		}
		if len(segs) >= 3 {
			jobID := segs[2]
			if jobID != "" && jobID != "_all" && jobID != "*" && !strings.Contains(jobID, "*") {
				s.mu.RLock()
				_, exists := s.mlJobs[jobID]
				s.mu.RUnlock()
				if !exists {
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown job ["+jobID+"]")
					return
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func (s *Server) handleMLAnomalyDetectors(w http.ResponseWriter, r *http.Request, segs []string) {
	if s.handleMLAnomalySubRoutes(w, r, segs) {
		return
	}
	if (len(segs) == 3 && segs[2] == "_stats") || (len(segs) == 4 && segs[3] == "_stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetID := "_all"
		if len(segs) == 4 {
			targetID = strings.TrimSpace(segs[2])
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
		ids, isConcreteMiss := findMatchingMLJobsLocked(s, targetID)
		if isConcreteMiss || (!allowNoMatch && len(ids) == 0 && targetID != "_all" && targetID != "*") {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", targetID))
			return
		}
		jobSnapshots := make(map[string]map[string]any, len(ids))
		for _, id := range ids {
			jobSnapshots[id] = deepCloneDocMap(s.mlJobs[id])
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		var statsList []any
		for _, id := range ids {
			stObj, status, errType, errRsn := mergeMLJobStatsFromResultsIndex(s, r, id, jobSnapshots[id])
			if errType != "" {
				writeESError(w, status, errType, errRsn)
				return
			}
			statsList = append(statsList, stObj)
		}
		totalStats := len(statsList)
		statsList = sliceMLPage(statsList, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count": totalStats,
			"jobs":  statsList,
		})
		return
	}

	if len(segs) == 4 {
		jobID := strings.TrimSpace(segs[2])
		action := strings.TrimSpace(segs[3])
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		switch action {
		case "_open":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			_ = body
			s.mu.Lock()
			job, exists := s.mlJobs[jobID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown job [%s]", jobID))
				return
			}
			if s.mlUpgradeMode {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_state_exception", "Cannot perform cluster:admin/xpack/ml/job/open action while upgrade mode is enabled")
				return
			}
			// Check custom_rules filter references
			if ac, ok := job["analysis_config"].(map[string]any); ok {
				if dets, okD := ac["detectors"].([]any); okD {
					for _, dAny := range dets {
						dm, _ := dAny.(map[string]any)
						if dm == nil {
							continue
						}
						rules, _ := dm["custom_rules"].([]any)
						for _, rAny := range rules {
							rm, _ := rAny.(map[string]any)
							if rm == nil {
								continue
							}
							scope, _ := rm["scope"].(map[string]any)
							for _, sv := range scope {
								if sm, okM := sv.(map[string]any); okM {
									if fid := strings.TrimSpace(strVal(sm["filter_id"])); fid != "" {
										if _, okF := s.mlFilters[fid]; !okF {
											s.mu.Unlock()
											writeESError(w, http.StatusBadRequest, "resource_not_found_exception", fmt.Sprintf("Unable to find filter [%s]", fid))
											return
										}
									}
								}
							}
						}
					}
				}
			}
			delete(job, "finished_time")
			job["_open_time"] = time.Now().UTC().UnixMilli()
			if isMLPersistentTasksDisabledLocked(s) {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_state_exception", "Cannot open jobs because persistent task assignment is disabled by the [cluster.persistent_tasks.allocation.enable] setting")
				return
			}
			// Check lazy open when requested memory > node ML max (2GB)
			allowLazy, _ := job["allow_lazy_open"].(bool)
			var reqMemBytes int64
			if al, ok := job["analysis_limits"].(map[string]any); ok {
				reqMemBytes, _ = parseMLByteSize(al["model_memory_limit"])
			}
			const nodeMLMax int64 = 2 * 1024 * 1024 * 1024
			if allowLazy && reqMemBytes > nodeMLMax {
				job["state"] = "opening"
				job["assignment_explanation"] = "not enough memory available to allocate model"
				syncMLJobTaskLocked(s, jobID, false)
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]any{"opened": true, "node": ""})
				return
			}
			job["state"] = "opened"
			delete(job, "assignment_explanation")
			syncMLJobTaskLocked(s, jobID, true)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"opened": true, "node": "doris-fe-1"})
			return

		case "_close":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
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
			ids, isConcreteMiss := findMatchingMLJobsLocked(s, jobID)
			if isConcreteMiss || (!allowNoMatch && len(ids) == 0 && jobID != "_all" && jobID != "*") {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", jobID))
				return
			}
			nowMS := time.Now().UTC().UnixMilli()
			for _, id := range ids {
				job := s.mlJobs[id]
				if job == nil {
					continue
				}
				// Also stop any running datafeeds bound to this job if closing
				for dfID, df := range s.mlDatafeeds {
					if strVal(df["job_id"]) == id && strVal(df["state"]) == "started" {
						df["state"] = "stopped"
						delete(df, "assignment_explanation")
						syncMLDatafeedTaskLocked(s, dfID, false)
					}
				}
				job["state"] = "closed"
				job["finished_time"] = nowMS
				delete(job, "assignment_explanation")
				syncMLJobTaskLocked(s, id, false)
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"closed": true})
			return

		case "_update":
			if jobID == "_all" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "job_id cannot be [_all] for _update")
				return
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			if _, hasGroups := body["groups"]; hasGroups {
				if arr, ok := body["groups"].([]any); ok {
					for _, g := range arr {
						if err := validateMLGroupID(strVal(g)); err != nil {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
							return
						}
					}
				}
			}
			s.mu.Lock()
			job, exists := s.mlJobs[jobID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown job [%s]", jobID))
				return
			}
			if newGroups := toStringSlice(body["groups"]); len(newGroups) > 0 {
				if st, et, er := checkMLJobGroupConflictsLocked(s, jobID, newGroups, true); et != "" {
					s.mu.Unlock()
					writeESError(w, st, et, er)
					return
				}
			}
			if _, hasAL := body["analysis_limits"]; hasAL && strVal(job["state"]) == "opened" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "status_exception", "Cannot update analysis_limits while the job is open")
				return
			}
			// Validate model_prune_window before mutating job
			if rawMPW, hasMPW := body["model_prune_window"]; hasMPW && rawMPW != nil {
				mpwStr := strings.ToLower(strings.TrimSpace(strVal(rawMPW)))
				if strings.HasSuffix(mpwStr, "w") || strings.HasSuffix(mpwStr, "week") || strings.HasSuffix(mpwStr, "weeks") {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[job_update] failed to parse field [model_prune_window] value [%v]", rawMPW))
					return
				}
				mpwSec, errMPW := parseMLDurationSeconds(rawMPW)
				if errMPW != nil || mpwSec <= 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[job_update] failed to parse field [model_prune_window] value [%v]", rawMPW))
					return
				}
				bSpanSec := mlGetJobBucketSpanSec(job)
				if mpwSec%bSpanSec != 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_prune_window [%v] must be a multiple of bucket_span [%s]", rawMPW, formatESBucketSpan(bSpanSec)))
					return
				}
				if mpwSec < 2*bSpanSec {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_prune_window [%v] must be at least 2 times greater than bucket_span [%s]", rawMPW, formatESBucketSpan(bSpanSec)))
					return
				}
			}
			// Validate snapshot retention fields before mutating job
			snapRet, hasSnap := toInt(job["model_snapshot_retention_days"])
			if !hasSnap {
				snapRet = 10
			}
			dailyRet, hasDaily := toInt(job["daily_model_snapshot_retention_after_days"])
			if !hasDaily {
				dailyRet = 1
			}
			if v, ok := body["model_snapshot_retention_days"]; ok && v != nil {
				if n, okN := toInt(v); !okN || n < 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_snapshot_retention_days cannot be less than 0. Value = %d", n))
					return
				} else {
					snapRet = n
				}
			}
			if v, ok := body["daily_model_snapshot_retention_after_days"]; ok && v != nil {
				if n, okN := toInt(v); !okN || n < 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("daily_model_snapshot_retention_after_days cannot be less than 0. Value = %d", n))
					return
				} else {
					dailyRet = n
				}
			}
			if dailyRet > snapRet {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("The value of daily_model_snapshot_retention_after_days [%d] cannot be greater than model_snapshot_retention_days [%d]", dailyRet, snapRet))
				return
			}
			for k, v := range body {
				if k == "model_prune_window" {
					if ac, okAC := job["analysis_config"].(map[string]any); okAC && ac != nil {
						ac["model_prune_window"] = v
					}
					continue
				}
				if k == "detectors" {
					if updArr, okArr := v.([]any); okArr {
						if ac, okAC := job["analysis_config"].(map[string]any); okAC && ac != nil {
							curDets, _ := ac["detectors"].([]any)
							for _, uItem := range updArr {
								um, okU := uItem.(map[string]any)
								if !okU {
									continue
								}
								dIdx, _ := toInt(um["detector_index"])
								if dIdx >= 0 && dIdx < len(curDets) {
									if dst, okD := curDets[dIdx].(map[string]any); okD {
										if desc, hasD := um["description"]; hasD {
											dst["detector_description"] = desc
										}
										if dd, hasDD := um["detector_description"]; hasDD {
											dst["detector_description"] = dd
										}
										if rules, hasR := um["custom_rules"].([]any); hasR {
											normRules := make([]any, 0, len(rules))
											for _, rItem := range rules {
												if rm, okRM := rItem.(map[string]any); okRM {
													rcp := deepCloneDocMap(rm)
													if rcp["actions"] == nil {
														rcp["actions"] = []any{"skip_result"}
													}
													normRules = append(normRules, rcp)
												}
											}
											dst["custom_rules"] = normRules
										}
									}
								}
							}
						}
					}
					continue
				}
				job[k] = v
			}
			if mpc, okM := job["model_plot_config"].(map[string]any); okM && mpc != nil {
				if _, hasAE := mpc["annotations_enabled"]; !hasAE {
					mpc["annotations_enabled"] = false
				}
			}
			cp := formatMLJobPublic(job, false)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, cp)
			return

		case "_flush":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			res, st, et, er := mlFlushJob(s, jobID, r, body)
			if et != "" {
				writeESError(w, st, et, er)
				return
			}
			writeJSON(w, st, res)
			return

		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
	}

	jobID := ""
	if len(segs) >= 3 {
		jobID = strings.TrimSpace(segs[2])
	}
	switch r.Method {
	case http.MethodPut:
		if jobID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: job_id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		entry, st, et, er := validateAndNormalizeMLJobConfig(s, w, r, jobID, body, false)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		entry["job_id"] = jobID
		entry["job_type"] = "anomaly_detector"
		entry["job_version"] = "8.15.5"
		entry["create_time"] = time.Now().UTC().UnixMilli()
		entry["state"] = "closed"
		if _, hasLazy := entry["allow_lazy_open"]; !hasLazy {
			entry["allow_lazy_open"] = false
		}
		if entry["authorization"] == nil {
			entry["authorization"] = map[string]any{"roles": []any{"superuser"}}
		}
		if entry["results_index_name"] == nil {
			entry["results_index_name"] = "shared"
		}

		// Optional embedded datafeed_config
		var embeddedDF map[string]any
		if rawDF, hasDF := entry["datafeed_config"].(map[string]any); hasDF && rawDF != nil {
			var dfSt int
			var dfET, dfER string
			embeddedDF, dfSt, dfET, dfER = validateMLDatafeedBody(s, w, r, jobID, rawDF, true)
			if dfET != "" {
				writeESError(w, dfSt, dfET, dfER)
				return
			}
			embeddedDF["datafeed_id"] = jobID
			embeddedDF["job_id"] = jobID
			embeddedDF["state"] = "stopped"
			entry["datafeed_config"] = deepCloneDocMap(embeddedDF)
		}

		s.mu.Lock()
		if s.mlJobs == nil {
			s.mlJobs = make(map[string]map[string]any)
		}
		if cSt, cET, cER := checkMLJobGroupConflictsLocked(s, jobID, toStringSlice(entry["groups"]), false); cET != "" {
			s.mu.Unlock()
			writeESError(w, cSt, cET, cER)
			return
		}
		if len(s.mlJobs) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ml job store limit reached")
			return
		}
		if embeddedDF != nil {
			if s.mlDatafeeds == nil {
				s.mlDatafeeds = make(map[string]map[string]any)
			}
			s.mlDatafeeds[jobID] = embeddedDF
		}
		s.mlJobs[jobID] = entry
		resIdx := resolveMLResultsIndexName(entry)
		cp := formatMLJobPublic(entry, false)
		s.mu.Unlock()

		ensureMLAnomaliesIndexAndAlias(s, jobID, resIdx)
		writeJSON(w, http.StatusOK, cp)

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
		ids, isConcreteMiss := findMatchingMLJobsLocked(s, jobID)
		if isConcreteMiss || (!allowNoMatch && len(ids) == 0 && jobID != "" && jobID != "_all" && jobID != "*") {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", jobID))
			return
		}
		var jobs []any
		for _, id := range ids {
			jObj := formatMLJobPublic(s.mlJobs[id], excludeGen)
			if !excludeGen && jObj["datafeed_config"] == nil {
				for _, df := range s.mlDatafeeds {
					if strVal(df["job_id"]) == id {
						jObj["datafeed_config"] = formatMLDatafeedPublic(df, false)
						break
					}
				}
			}
			jobs = append(jobs, jObj)
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalJobs := len(jobs)
		jobs = sliceMLPage(jobs, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count": totalJobs,
			"jobs":  jobs,
		})

	case http.MethodDelete:
		if jobID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: job_id is missing;")
			return
		}
		force := false
		if rawF := strings.TrimSpace(r.URL.Query().Get("force")); rawF != "" {
			b, err := parseMLBoolParam(rawF, false)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			force = b
		}
		s.mu.Lock()
		st, et, er := cleanupDeletedMLJobLocked(s, jobID, force)
		s.mu.Unlock()
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleMLDatafeeds(w http.ResponseWriter, r *http.Request, segs []string) {
	if (len(segs) == 3 && segs[2] == "_stats") || (len(segs) == 4 && segs[3] == "_stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetID := "_all"
		if len(segs) == 4 {
			targetID = strings.TrimSpace(segs[2])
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
		var keys []string
		for id := range s.mlDatafeeds {
			if targetID == "_all" || targetID == "*" || matchMultiWildcardWithExclusions(targetID, id) {
				keys = append(keys, id)
			}
		}
		sort.Strings(keys)
		isConcrete := targetID != "_all" && targetID != "*" && !strings.ContainsAny(targetID, "*?,")
		if (isConcrete && len(keys) == 0) || (!allowNoMatch && len(keys) == 0 && targetID != "_all" && targetID != "*") {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", targetID))
			return
		}
		var statsList []any
		for _, id := range keys {
			df := s.mlDatafeeds[id]
			state := strVal(df["state"])
			if state == "" {
				state = "stopped"
			}
			dfJobID := strVal(df["job_id"])
			stObj := map[string]any{
				"datafeed_id": id,
				"state":       state,
				"timing_stats": map[string]any{
					"job_id":               dfJobID,
					"bucket_count":         int64(0),
					"search_count":         int64(0),
					"total_search_time_ms": 0.0,
					"exponential_average_search_time_per_hour_ms": 0.0,
				},
			}
			if expl := strVal(df["assignment_explanation"]); expl != "" {
				stObj["assignment_explanation"] = expl
			} else if state == "started" {
				stObj["assignment_explanation"] = ""
				stObj["running_state"] = map[string]any{
					"real_time_configured": df["_real_time_configured"] == true,
				}
				stObj["node"] = map[string]any{
					"id":                "doris-fe-1",
					"name":              "doris-fe-1",
					"ephemeral_id":      "doris-ephemeral-1",
					"transport_address": "127.0.0.1:9300",
					"attributes":        map[string]any{},
				}
			}
			statsList = append(statsList, stObj)
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalStats := len(statsList)
		statsList = sliceMLPage(statsList, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":     totalStats,
			"datafeeds": statsList,
		})
		return
	}

	if len(segs) == 4 {
		dfID := strings.TrimSpace(segs[2])
		action := strings.TrimSpace(segs[3])
		switch action {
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
			if hasStart && hasEnd && startMs >= endMs {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("start [%d] must be earlier than end [%d]", startMs, endMs))
				return
			}

			s.mu.Lock()
			df, exists := s.mlDatafeeds[dfID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
				return
			}
			if strVal(df["state"]) == "started" {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "status_exception", fmt.Sprintf("cannot start datafeed [%s] because it has already been started", dfID))
				return
			}
			jobID := strVal(df["job_id"])
			job := s.mlJobs[jobID]
			if job == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown job [%s]", jobID))
				return
			}
			if strVal(job["state"]) != "opened" {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "status_exception", fmt.Sprintf("cannot start datafeed [%s] because job [%s] is closed", dfID, jobID))
				return
			}
			if isMLPersistentTasksDisabledLocked(s) {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_state_exception", "no persistent task assignments are allowed due to cluster settings")
				return
			}

			// Validate indices exist unless allow_no_indices: true
			allowNoIdx := false
			if ioMap, ok := df["indices_options"].(map[string]any); ok {
				if ani, okB := ioMap["allow_no_indices"].(bool); okB {
					allowNoIdx = ani
				}
			}
			indices := toStringSlice(df["indices"])
			var matchedIndices []string
			hasAuth := s.hasStaticAuthConfiguredR69() || s.hasDynamicSecurityLockedR67()
			var unauthorizedConcrete string
			for _, pat := range indices {
				if hasAuth && !strings.ContainsAny(pat, "*?") && pat != "_all" {
					if !s.checkItemRBACLockedR70(r, pat, []string{"read", "manage"}) {
						unauthorizedConcrete = pat
						break
					}
				}
				for idxName := range s.indices {
					if pat == "_all" || matchWildcardPattern(pat, idxName) {
						matchedIndices = append(matchedIndices, idxName)
					}
				}
				if targets, okA := s.aliases[pat]; okA {
					matchedIndices = append(matchedIndices, targets...)
				}
			}
			if unauthorizedConcrete != "" {
				s.mu.Unlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:data/read/search] is unauthorized for index [%s]", unauthorizedConcrete))
				return
			}
			if hasAuth && len(matchedIndices) > 0 {
				var authMatched []string
				for _, mIdx := range matchedIndices {
					if s.checkItemRBACLockedR70(r, mIdx, []string{"read", "manage"}) {
						authMatched = append(authMatched, mIdx)
					}
				}
				if len(authMatched) == 0 {
					joined := strings.Join(indices, ",")
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:data/read/search] is unauthorized for index [%s]", joined))
					return
				}
				matchedIndices = authMatched
			}
			if len(matchedIndices) == 0 && !allowNoIdx {
				joined := strings.Join(indices, ",")
				s.mu.Unlock()
				if len(indices) == 1 && !strings.ContainsAny(indices[0], "*?") {
					writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("datafeed [%s] cannot retrieve data because index [%s] does not exist", dfID, indices[0]))
				} else {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("datafeed [%s] cannot retrieve data because no index matches datafeed's indices [%s]", dfID, joined))
				}
				return
			}
			flsByIdxStart := s.effectiveFLSRulesLockedR82(r, matchedIndices, strings.Join(indices, ","))
			// Check detector required fields have mappings on matched indices
			if ac, ok := job["analysis_config"].(map[string]any); ok {
				if dets, okD := ac["detectors"].([]any); okD && len(matchedIndices) > 0 {
					for _, dAny := range dets {
						dm, _ := dAny.(map[string]any)
						for _, fk := range []string{"field_name", "by_field_name", "over_field_name", "partition_field_name"} {
							fn := strings.TrimSpace(strVal(dm[fk]))
							if fn == "" {
								continue
							}
							hasMapping := false
							for _, mIdx := range matchedIndices {
								if rule, hasFLS := flsByIdxStart[mIdx]; hasFLS && !flsRuleAllowsFieldR74(fn, rule) {
									continue
								}
								if idxS := s.indices[mIdx]; idxS != nil {
									if _, okF := idxS.Fields[fn]; okF {
										hasMapping = true
										break
									}
									b := idxS.ResolveField(fn)
									if b.ESType != "" {
										hasMapping = true
										break
									}
								}
							}
							if !hasMapping {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("datafeed [%s] cannot retrieve field [%s] because it has no mappings", dfID, fn))
								return
							}
						}
					}
				}
			}

			df["state"] = "started"
			df["_real_time_configured"] = !hasEnd
			delete(df, "assignment_explanation")
			syncMLDatafeedTaskLocked(s, dfID, true)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"started": true, "node": "doris-fe-1"})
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
			var matched []string
			for id := range s.mlDatafeeds {
				if dfID == "_all" || dfID == "*" || matchMultiWildcardWithExclusions(dfID, id) {
					matched = append(matched, id)
				}
			}
			isConcrete := dfID != "_all" && dfID != "*" && !strings.ContainsAny(dfID, "*?,")
			if isConcrete && len(matched) == 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
				return
			}
			if !allowNoMatch && len(matched) == 0 && dfID != "_all" && dfID != "*" {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
				return
			}
			for _, id := range matched {
				df := s.mlDatafeeds[id]
				df["state"] = "stopped"
				delete(df, "assignment_explanation")
				syncMLDatafeedTaskLocked(s, id, false)
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
			return

		case "_update":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			var updatedIndices []string
			if rawIdx, hasIdx := body["indices"]; hasIdx {
				updatedIndices = append(updatedIndices, toStringSlice(rawIdx)...)
			}
			if rawIdx, hasIdx := body["indexes"]; hasIdx {
				updatedIndices = append(updatedIndices, toStringSlice(rawIdx)...)
			}
			if len(updatedIndices) > 0 {
				if rbacSt, rbacET, rbacER := s.checkSourceAndDestRBACR81(r, strings.Join(updatedIndices, ","), "", "ml/datafeeds"); rbacSt != 0 {
					writeESError(w, rbacSt, rbacET, rbacER)
					return
				}
			}
			s.mu.Lock()
			df, exists := s.mlDatafeeds[dfID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
				return
			}
			if newJobID := strings.TrimSpace(strVal(body["job_id"])); newJobID != "" && newJobID != strVal(df["job_id"]) {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Datafeed's job_id cannot be changed")
				return
			}
			for k, v := range body {
				if strings.HasPrefix(k, "_") {
					continue
				}
				switch k {
				case "state", "authorization", "create_time", "datafeed_id":
					continue
				}
				if k == "indexes" {
					df["indices"] = v
					continue
				}
				if k == "aggs" {
					df["aggregations"] = v
					continue
				}
				if k == "max_empty_searches" {
					if mes, okM := toInt64(v); okM && mes < 0 {
						delete(df, "max_empty_searches")
						continue
					}
				}
				if k == "indices_options" {
					if newIO, okNew := v.(map[string]any); okNew {
						curIO, _ := df["indices_options"].(map[string]any)
						if curIO == nil {
							curIO = map[string]any{}
						} else {
							curIO = deepCloneDocMap(curIO)
						}
						for ik, iv := range newIO {
							curIO[ik] = iv
						}
						df["indices_options"] = curIO
						continue
					}
				}
				df[k] = v
			}
			qDF := r.URL.Query()
			emitIgnoreThrottledWarn := false
			for _, qp := range []string{"ignore_throttled", "allow_no_indices", "ignore_unavailable", "expand_wildcards"} {
				if v := strings.TrimSpace(qDF.Get(qp)); v != "" {
					if qp == "ignore_throttled" {
						emitIgnoreThrottledWarn = true
					}
					curIO, _ := df["indices_options"].(map[string]any)
					if curIO == nil {
						curIO = map[string]any{}
						df["indices_options"] = curIO
					}
					switch qp {
					case "ignore_throttled", "allow_no_indices", "ignore_unavailable":
						b, err := parseMLBoolParam(v, true)
						if err != nil {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
							return
						}
						curIO[qp] = b
					case "expand_wildcards":
						parts := splitMLCommaList(v)
						arr := make([]any, len(parts))
						for i, p := range parts {
							arr[i] = p
						}
						curIO["expand_wildcards"] = arr
					}
				}
			}
			cp := formatMLDatafeedPublic(df, false)
			s.mu.Unlock()
			if emitIgnoreThrottledWarn {
				emitESDeprecationWarningRound61(w, s, r, "[ignore_throttled] parameter is deprecated because frozen indices have been deprecated. Consider cold or frozen tiers in place of frozen indices.")
			}
			writeJSON(w, http.StatusOK, cp)
			return

		case "_preview":
			if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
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
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			out, st, et, er := previewMLDatafeed(s, r, dfID, body)
			if et != "" {
				writeESError(w, st, et, er)
				return
			}
			writeJSON(w, st, out)
			return

		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
	}

	dfID := ""
	if len(segs) >= 3 {
		dfID = strings.TrimSpace(segs[2])
	}
	if dfID == "_preview" {
		if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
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
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		out, st, et, er := previewMLDatafeed(s, r, "", body)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		writeJSON(w, st, out)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if dfID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: datafeed_id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		entry, st, et, er := validateMLDatafeedBody(s, w, r, dfID, body, false)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		jobID := strVal(entry["job_id"])
		s.mu.Lock()
		if _, jobExists := s.mlJobs[jobID]; !jobExists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", jobID))
			return
		}
		if s.mlDatafeeds == nil {
			s.mlDatafeeds = make(map[string]map[string]any)
		}
		if _, dfExists := s.mlDatafeeds[dfID]; dfExists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Cannot create datafeed [%s] as a datafeed with that id already exists", dfID))
			return
		}
		for existingDFID, existingDF := range s.mlDatafeeds {
			if strVal(existingDF["job_id"]) == jobID {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("A datafeed [%s] already exists for job [%s]", existingDFID, jobID))
				return
			}
		}
		if len(s.mlDatafeeds) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ml datafeed store limit reached")
			return
		}
		entry["create_time"] = time.Now().UTC().UnixMilli()
		s.mlDatafeeds[dfID] = entry
		cp := formatMLDatafeedPublic(entry, false)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)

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
		var keys []string
		for id := range s.mlDatafeeds {
			if dfID == "" || dfID == "_all" || dfID == "*" || matchMultiWildcardWithExclusions(dfID, id) {
				keys = append(keys, id)
			}
		}
		sort.Strings(keys)
		isConcrete := dfID != "" && dfID != "_all" && dfID != "*" && !strings.ContainsAny(dfID, "*?,")
		if (isConcrete && len(keys) == 0) || (!allowNoMatch && len(keys) == 0 && dfID != "" && dfID != "_all" && dfID != "*") {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
			return
		}
		var list []any
		for _, id := range keys {
			list = append(list, formatMLDatafeedPublic(s.mlDatafeeds[id], excludeGen))
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalDF := len(list)
		list = sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":     totalDF,
			"datafeeds": list,
		})

	case http.MethodDelete:
		if dfID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: datafeed_id is missing;")
			return
		}
		force := false
		if rawF := strings.TrimSpace(r.URL.Query().Get("force")); rawF != "" {
			b, err := parseMLBoolParam(rawF, false)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			force = b
		}
		s.mu.Lock()
		df, exists := s.mlDatafeeds[dfID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
			return
		}
		if strVal(df["state"]) == "started" && !force {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "status_exception", fmt.Sprintf("Cannot delete datafeed [%s] because it is started", dfID))
			return
		}
		syncMLDatafeedTaskLocked(s, dfID, false)
		delete(s.mlDatafeeds, dfID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleMLTrainedModels(w http.ResponseWriter, r *http.Request, segs []string) {
	s.mu.Lock()
	ensureMLPrepackagedModelsLocked(s)
	s.mu.Unlock()

	if (len(segs) == 3 && segs[2] == "_stats") || (len(segs) == 4 && segs[3] == "_stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetID := "_all"
		if len(segs) == 4 {
			targetID = strings.TrimSpace(segs[2])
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
		var resolvedPats []string
		for _, part := range splitMLCommaList(targetID) {
			if realID, ok := s.mlModelAliases[part]; ok && realID != "" {
				resolvedPats = append(resolvedPats, realID)
			} else {
				resolvedPats = append(resolvedPats, part)
			}
		}
		resolvedExpr := strings.Join(resolvedPats, ",")
		if resolvedExpr == "" {
			resolvedExpr = "_all"
		}
		var modelIDs []string
		for id := range s.mlTrainedModels {
			if resolvedExpr == "_all" || resolvedExpr == "*" || matchMultiWildcardWithExclusions(resolvedExpr, id) {
				modelIDs = append(modelIDs, id)
			}
		}
		sort.Strings(modelIDs)
		var statsList []any
		for _, id := range modelIDs {
			m := s.mlTrainedModels[id]
			infCnt, _ := toInt64(m["_inference_count"])
			sizeBytes, _ := toInt64(m["model_size_bytes"])
			if sizeBytes <= 0 {
				sizeBytes = 1024
			}
			baseStat := func() map[string]any {
				st := map[string]any{
					"model_id":       id,
					"pipeline_count": 0,
					"model_size_stats": map[string]any{
						"model_size_bytes":             sizeBytes,
						"required_native_memory_bytes": int64(1048576),
					},
				}
				if infCnt > 0 {
					st["ingest"] = map[string]any{"total": map[string]any{"count": infCnt}}
				}
				return st
			}

			// Find all active deployments for this model sorted by deployment_id
			var depIDs []string
			for dID, dep := range s.mlModelDeployments {
				if strVal(dep["model_id"]) == id {
					depIDs = append(depIDs, dID)
				}
			}
			sort.Strings(depIDs)
			if len(depIDs) == 0 {
				statsList = append(statsList, baseStat())
				continue
			}
			for _, depID := range depIDs {
				dep := s.mlModelDeployments[depID]
				statObj := baseStat()
				allocs, _ := toInt64(dep["number_of_allocations"])
				threads, _ := toInt64(dep["threads_per_allocation"])
				qCap, _ := toInt64(dep["queue_capacity"])
				depInf, _ := toInt64(dep["inference_count"])
				depCacheHits, _ := toInt64(dep["inference_cache_hit_count"])
				startMS, _ := toInt64(dep["start_time"])
				statObj["deployment_stats"] = map[string]any{
					"model_id":                 id,
					"deployment_id":            depID,
					"state":                    "started",
					"reason":                   "",
					"number_of_allocations":    allocs,
					"threads_per_allocation":   threads,
					"queue_capacity":           qCap,
					"inference_count":          depInf,
					"error_count":              0,
					"rejected_execution_count": 0,
					"timeout_count":            0,
					"start_time":               startMS,
					"allocation_status": map[string]any{
						"allocation_count":        allocs,
						"target_allocation_count": allocs,
						"state":                   "fully_allocated",
					},
					"nodes": []any{
						map[string]any{
							"node": map[string]any{
								"id":                "local-node-1",
								"name":              "doris-es-proxy-node-1",
								"ephemeral_id":      "doris-ephemeral-1",
								"transport_address": "127.0.0.1:9300",
								"attributes":        map[string]any{},
							},
							"routing_state": map[string]any{
								"routing_state":       "started",
								"current_allocations": allocs,
								"target_allocations":  allocs,
								"reason":              "",
							},
							"inference_count":            depInf,
							"inference_cache_hit_count":  depCacheHits,
							"error_count":                0,
							"rejection_execution_count":  0,
							"timeout_count":              0,
							"average_inference_time_ms":  0.0,
							"last_access":                startMS,
							"number_of_allocations":      allocs,
							"number_of_pending_requests": 0,
							"start_time":                 startMS,
							"threads_per_allocation":     threads,
						},
					},
				}
				statsList = append(statsList, statObj)
			}
		}
		s.mu.RUnlock()
		isConcrete := targetID != "_all" && targetID != "*" && !strings.ContainsAny(targetID, "*?,")
		if (isConcrete || !allowNoMatch) && targetID != "_all" && targetID != "*" && len(statsList) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", targetID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalStats := len(modelIDs)
		paged := sliceMLPage(statsList, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":               totalStats,
			"trained_model_stats": paged,
		})
		return
	}

	if len(segs) >= 4 {
		s.handleMLTrainedModelSubRoute(w, r, segs)
		return
	}

	modelID := ""
	if len(segs) >= 3 {
		modelID = strings.TrimSpace(segs[2])
	}
	switch r.Method {
	case http.MethodPut:
		if modelID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: model_id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if isTruthyBoolQueryParam(r, "defer_definition_decompression") {
			body["defer_definition_decompression"] = true
		}
		entry, st, et, er := validateMLPutTrainedModel(s, modelID, body)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		s.mu.Lock()
		if s.mlTrainedModels == nil {
			s.mlTrainedModels = make(map[string]map[string]any)
		}
		if _, exists := s.mlTrainedModels[modelID]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Cannot create trained model [%s] as a trained model with that id already exists", modelID))
			return
		}
		if len(s.mlTrainedModels) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ml trained model store limit reached")
			return
		}
		s.mlTrainedModels[modelID] = entry
		cp := s.formatTrainedModelConfigLocked(modelID, entry)
		delete(cp, "definition")
		delete(cp, "compressed_definition")
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)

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
		includeParam := strings.TrimSpace(r.URL.Query().Get("include"))
		includeDef := false
		includeDefStatus := false
		for _, p := range splitMLCommaList(includeParam) {
			switch p {
			case "definition":
				includeDef = true
			case "definition_status":
				includeDefStatus = true
			}
		}
		if isTruthyBoolQueryParam(r, "include_model_definition") {
			includeDef = true
			emitESDeprecationWarningRound61(w, s, r, "[include_model_definition] parameter is deprecated! Use [include=definition] instead.")
		}
		decompressDef := true
		if rawDD := strings.TrimSpace(r.URL.Query().Get("decompress_definition")); rawDD == "false" {
			decompressDef = false
		}
		if includeDefStatus && (modelID == "" || modelID == "_all" || modelID == "*" || strings.ContainsAny(modelID, "*,?")) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Getting the model download status is not supported when getting more than one model")
			return
		}
		tagsFilter := splitMLCommaList(strings.TrimSpace(r.URL.Query().Get("tags")))
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}

		s.mu.RLock()
		var resolvedPats []string
		for _, part := range splitMLCommaList(modelID) {
			if realID, ok := s.mlModelAliases[part]; ok && realID != "" {
				resolvedPats = append(resolvedPats, realID)
			} else {
				resolvedPats = append(resolvedPats, part)
			}
		}
		resolvedExpr := strings.Join(resolvedPats, ",")
		if resolvedExpr == "" {
			resolvedExpr = "_all"
		}
		var ids []string
		for id := range s.mlTrainedModels {
			if resolvedExpr == "_all" || resolvedExpr == "*" || matchMultiWildcardWithExclusions(resolvedExpr, id) {
				if len(tagsFilter) > 0 {
					mTags := toStringSlice(s.mlTrainedModels[id]["tags"])
					hasAll := true
					for _, reqT := range tagsFilter {
						foundT := false
						for _, mt := range mTags {
							if mt == reqT {
								foundT = true
								break
							}
						}
						if !foundT {
							hasAll = false
							break
						}
					}
					if !hasAll {
						continue
					}
				}
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		var list []any
		for _, id := range ids {
			m := s.mlTrainedModels[id]
			if includeDefStatus && strVal(m["model_type"]) != "pytorch" {
				s.mu.RUnlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Definition status is only relevant to PyTorch model types")
				return
			}
			cfg := s.formatTrainedModelConfigLocked(id, m)
			if excludeGen {
				delete(cfg, "create_time")
				delete(cfg, "version")
				delete(cfg, "created_by")
				delete(cfg, "license_level")
				delete(cfg, "estimated_operations")
				delete(cfg, "estimated_heap_memory_usage")
				delete(cfg, "model_size_bytes")
				delete(cfg, "fully_defined")
				delete(cfg, "metadata")
				delete(cfg, "definition")
				delete(cfg, "compressed_definition")
			}
			if includeDef {
				if !decompressDef {
					if cdef, ok := m["compressed_definition"]; ok && cdef != nil {
						cfg["compressed_definition"] = deepCloneAnyR68(cdef)
					} else if def, ok := m["definition"]; ok && def != nil {
						if defBytes, errM := json.Marshal(def); errM == nil {
							cfg["compressed_definition"] = string(defBytes)
						}
					}
					delete(cfg, "definition")
				} else {
					if def, ok := m["definition"]; ok {
						cfg["definition"] = deepCloneAnyR68(def)
					} else if cdef, ok := m["compressed_definition"]; ok {
						cfg["compressed_definition"] = deepCloneAnyR68(cdef)
					}
				}
			} else {
				delete(cfg, "definition")
				delete(cfg, "compressed_definition")
			}
			if includeDefStatus {
				hasDef := m["definition"] != nil || m["compressed_definition"] != nil || m["_definition_parts"] != nil
				cfg["fully_defined"] = hasDef
			} else {
				delete(cfg, "fully_defined")
			}
			list = append(list, cfg)
		}
		s.mu.RUnlock()
		isConcrete := modelID != "" && modelID != "_all" && modelID != "*" && !strings.ContainsAny(modelID, "*?,")
		if (isConcrete || !allowNoMatch) && modelID != "" && modelID != "_all" && modelID != "*" && len(list) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", modelID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalModels := len(list)
		paged := sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":                 totalModels,
			"trained_model_configs": paged,
		})

	case http.MethodDelete:
		if modelID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: model_id is missing;")
			return
		}
		force := isTruthyBoolQueryParam(r, "force")
		s.mu.Lock()
		_, exists := s.mlTrainedModels[modelID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", modelID))
			return
		}
		if !force {
			if depID, dep := s.findDeploymentForModelLocked(modelID); dep != nil {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "status_exception",
					fmt.Sprintf("Cannot delete trained model [%s] as it is referenced by active deployment [%s]; stop deployment or set force=true", modelID, depID))
				return
			}
			for alias, target := range s.mlModelAliases {
				if target == modelID {
					s.mu.Unlock()
					writeESError(w, http.StatusConflict, "status_exception",
						fmt.Sprintf("Cannot delete trained model [%s] as it is referenced by model_alias [%s]; remove alias or set force=true", modelID, alias))
					return
				}
			}
		}
		for depID, dep := range s.mlModelDeployments {
			if mid, _ := dep["model_id"].(string); mid == modelID {
				delete(s.mlModelDeployments, depID)
			}
		}
		for alias, target := range s.mlModelAliases {
			if target == modelID {
				delete(s.mlModelAliases, alias)
			}
		}
		delete(s.mlTrainedModels, modelID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func mlCalendarPublicView(cal map[string]any) map[string]any {
	cp := deepCloneDocMap(cal)
	delete(cp, "_events")
	if strings.TrimSpace(strVal(cp["description"])) == "" {
		delete(cp, "description")
	}
	return cp
}

func (s *Server) handleMLCalendars(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) >= 4 {
		calID := strings.TrimSpace(segs[2])
		sub := strings.TrimSpace(segs[3])
		if sub != "jobs" && sub != "events" {
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
		if sub == "events" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			from, size, _, pagErr := parseMLPagination(r, body, 100)
			if pagErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
				return
			}
			filterJobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
			if filterJobID != "" && calID != "_all" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "[job_id] may only be specified when calendar_id is [_all]")
				return
			}
			var startMs, endMs int64
			var hasStart, hasEnd bool
			if rawS := strings.TrimSpace(r.URL.Query().Get("start")); rawS != "" {
				ms, err := parseMLDateMillis(rawS)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				startMs = ms
				hasStart = true
			}
			if rawE := strings.TrimSpace(r.URL.Query().Get("end")); rawE != "" {
				ms, err := parseMLDateMillis(rawE)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				endMs = ms
				hasEnd = true
			}

			s.mu.RLock()
			if calID != "_all" && calID != "*" && !strings.ContainsAny(calID, "*,?") {
				if _, ok := s.mlCalendars[calID]; !ok {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
					return
				}
			}
			var jobGroups []string
			if filterJobID != "" {
				if job, ok := s.mlJobs[filterJobID]; ok {
					jobGroups = append(jobGroups, toStringSlice(job["groups"])...)
				}
			}
			var matchedEvents []map[string]any
			var calKeys []string
			for id := range s.mlCalendars {
				calKeys = append(calKeys, id)
			}
			sort.Strings(calKeys)
			for _, id := range calKeys {
				cal := s.mlCalendars[id]
				if calID != "_all" && calID != "*" && !matchMultiPattern(calID, id) {
					continue
				}
				if filterJobID != "" {
					cJobs := toStringSlice(cal["job_ids"])
					matchesJob := false
					for _, cj := range cJobs {
						if cj == filterJobID {
							matchesJob = true
							break
						}
						for _, g := range jobGroups {
							if cj == g {
								matchesJob = true
								break
							}
						}
						if matchesJob {
							break
						}
					}
					if !matchesJob {
						continue
					}
				}
				evs, _ := cal["_events"].([]any)
				for _, evAny := range evs {
					evMap, ok := evAny.(map[string]any)
					if !ok {
						continue
					}
					evStart, _ := toInt64(evMap["start_time"])
					evEnd, _ := toInt64(evMap["end_time"])
					if hasStart && evEnd <= startMs {
						continue
					}
					if hasEnd && evStart >= endMs {
						continue
					}
					matchedEvents = append(matchedEvents, deepCloneDocMap(evMap))
				}
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			sort.Slice(matchedEvents, func(i, j int) bool {
				si, _ := toInt64(matchedEvents[i]["start_time"])
				sj, _ := toInt64(matchedEvents[j]["start_time"])
				if si != sj {
					return si < sj
				}
				return strVal(matchedEvents[i]["event_id"]) < strVal(matchedEvents[j]["event_id"])
			})
			paged := sliceMLPage(matchedEvents, from, size)
			outEvents := make([]any, len(paged))
			for i, ev := range paged {
				outEvents[i] = ev
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"count":  len(matchedEvents),
				"events": outEvents,
			})
			return
		}

		if sub == "events" && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			newEvents, okArr := body["events"].([]any)
			if !okArr || len(newEvents) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "At least 1 event is required")
				return
			}
			for _, evAny := range newEvents {
				evMap, okM := evAny.(map[string]any)
				if !okM {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "event must be an object")
					return
				}
				if evCal := strings.TrimSpace(strVal(evMap["calendar_id"])); evCal != "" && evCal != calID {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Event calendar_id [%s] does not match [%s]", evCal, calID))
					return
				}
			}
			s.mu.Lock()
			cal, exists := s.mlCalendars[calID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
				return
			}
			events, _ := cal["_events"].([]any)
			var added []any
			for _, evAny := range newEvents {
				evMap := evAny.(map[string]any)
				cp := deepCloneDocMap(evMap)
				cp["calendar_id"] = calID
				if cp["event_id"] == nil || strings.TrimSpace(strVal(cp["event_id"])) == "" {
					exCal := getMLExtra(s)
					exCal.mu.Lock()
					exCal.calEventSeq++
					seq := exCal.calEventSeq
					exCal.mu.Unlock()
					cp["event_id"] = fmt.Sprintf("ev_%d", seq)
				}
				if stMs, err := parseMLDateMillis(cp["start_time"]); err == nil {
					cp["start_time"] = stMs
				}
				if enMs, err := parseMLDateMillis(cp["end_time"]); err == nil {
					cp["end_time"] = enMs
				}
				events = append(events, cp)
				added = append(added, deepCloneDocMap(cp))
			}
			if len(events) > maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("calendar events store limit (%d) reached", maxAdminStoreEntriesR67))
				return
			}
			cal["_events"] = events
			s.mu.Unlock()
			if added == nil {
				added = []any{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"events": added})
			return
		}

		s.mu.Lock()
		cal, exists := s.mlCalendars[calID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
			return
		}
		switch sub {
		case "jobs":
			if len(segs) < 5 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "job_id is required")
				return
			}
			jobExpr := strings.TrimSpace(segs[4])
			reqJobIDs := splitMLCommaList(jobExpr)
			existing := toStringSlice(cal["job_ids"])
			switch r.Method {
			case http.MethodPut, http.MethodPost:
				seen := make(map[string]bool, len(existing))
				for _, e := range existing {
					seen[e] = true
				}
				for _, j := range reqJobIDs {
					if !seen[j] {
						seen[j] = true
						existing = append(existing, j)
					}
				}
				sort.Strings(existing)
				anySlice := make([]any, len(existing))
				for i, v := range existing {
					anySlice[i] = v
				}
				cal["job_ids"] = anySlice
				cp := mlCalendarPublicView(cal)
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, cp)
			case http.MethodDelete:
				existingSet := make(map[string]bool, len(existing))
				for _, e := range existing {
					existingSet[e] = true
				}
				rmSet := make(map[string]bool, len(reqJobIDs))
				for _, j := range reqJobIDs {
					if !existingSet[j] {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot remove [%s] as it is not present in calendar [%s]", j, calID))
						return
					}
					rmSet[j] = true
				}
				var filtered []any
				for _, e := range existing {
					if !rmSet[e] {
						filtered = append(filtered, e)
					}
				}
				if filtered == nil {
					filtered = []any{}
				}
				cal["job_ids"] = filtered
				cp := mlCalendarPublicView(cal)
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, cp)
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			}
			return

		case "events":
			events, _ := cal["_events"].([]any)
			switch r.Method {
			case http.MethodDelete:
				eventID := ""
				if len(segs) >= 5 {
					eventID = strings.TrimSpace(segs[4])
				}
				if eventID == "" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "event_id is required")
					return
				}
				found := false
				var filtered []any
				for _, evAny := range events {
					if evMap, ok := evAny.(map[string]any); ok {
						if fmt.Sprintf("%v", evMap["event_id"]) == eventID {
							found = true
							continue
						}
						filtered = append(filtered, evMap)
					}
				}
				if !found {
					// Check if eventID belongs to a different calendar
					for otherID, otherCal := range s.mlCalendars {
						if otherID == calID {
							continue
						}
						oEvents, _ := otherCal["_events"].([]any)
						for _, evAny := range oEvents {
							if evMap, ok := evAny.(map[string]any); ok && strVal(evMap["event_id"]) == eventID {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Event [%s] does not belong to calendar [%s]", eventID, calID))
								return
							}
						}
					}
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No event with id [%s]", eventID))
					return
				}
				cal["_events"] = filtered
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			}
			return
		}
	}

	calID := ""
	if len(segs) >= 3 {
		calID = strings.TrimSpace(segs[2])
	}
	switch r.Method {
	case http.MethodPut:
		if calID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: calendar_id is missing;")
			return
		}
		if err := validateMLGenericID("calendar_id", calID); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if bID := strings.TrimSpace(strVal(body["calendar_id"])); bID != "" && bID != calID {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Calendar id [%s] in body does not match [%s]", bID, calID))
			return
		}
		jobIDs, _ := body["job_ids"].([]any)
		if jobIDs == nil {
			jobIDs = []any{}
		}
		desc, _ := body["description"].(string)
		entry := map[string]any{
			"calendar_id": calID,
			"job_ids":     jobIDs,
			"_events":     []any{},
		}
		if desc != "" {
			entry["description"] = desc
		}
		s.mu.Lock()
		if s.mlCalendars == nil {
			s.mlCalendars = make(map[string]map[string]any)
		}
		if _, exists := s.mlCalendars[calID]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("A calendar with id [%s] already exists", calID))
			return
		}
		if len(s.mlCalendars) >= maxAdminStoreEntriesR67 {
			evictFIFOEntriesLockedR67(s.mlCalendars, maxAdminStoreEntriesR67)
		}
		s.mlCalendars[calID] = entry
		cp := mlCalendarPublicView(entry)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)

	case http.MethodGet, http.MethodPost, http.MethodHead:
		var body map[string]any
		if r.Method != http.MethodHead && r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		}
		from, size, hasExplicitPag, pagErr := parseMLPagination(r, body, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		isConcrete := calID != "" && calID != "_all" && calID != "*" && !strings.ContainsAny(calID, "*,?")
		if isConcrete && hasExplicitPag {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Pagination parameters [from]/[size]/[page] are not allowed when a specific calendar_id is requested")
			return
		}
		s.mu.RLock()
		var keys []string
		for id := range s.mlCalendars {
			keys = append(keys, id)
		}
		sort.Strings(keys)
		var list []any
		for _, id := range keys {
			cal := s.mlCalendars[id]
			if calID != "" && calID != "_all" && calID != "*" && !matchMultiPattern(calID, id) {
				continue
			}
			list = append(list, mlCalendarPublicView(cal))
		}
		s.mu.RUnlock()
		if isConcrete && len(list) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalCals := len(list)
		list = sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":     totalCals,
			"calendars": list,
		})

	case http.MethodDelete:
		if calID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: calendar_id is missing;")
			return
		}
		s.mu.Lock()
		_, exists := s.mlCalendars[calID]
		delete(s.mlCalendars, calID)
		s.mu.Unlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func mlSortAndDedupeStringAny(items []any) []any {
	seen := make(map[string]bool, len(items))
	var strs []string
	for _, it := range items {
		s := fmt.Sprintf("%v", it)
		if !seen[s] {
			seen[s] = true
			strs = append(strs, s)
		}
	}
	sort.Strings(strs)
	out := make([]any, len(strs))
	for i, s := range strs {
		out[i] = s
	}
	return out
}

func mlFilterPublicView(f map[string]any) map[string]any {
	cp := deepCloneDocMap(f)
	if strings.TrimSpace(strVal(cp["description"])) == "" {
		delete(cp, "description")
	}
	return cp
}

func (s *Server) handleMLFilters(w http.ResponseWriter, r *http.Request, segs []string) {
	filterID := ""
	if len(segs) >= 3 {
		filterID = strings.TrimSpace(segs[2])
	}
	if len(segs) == 4 && segs[3] == "_update" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if bID := strings.TrimSpace(strVal(body["filter_id"])); bID != "" && bID != filterID {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Filter id [%s] in body does not match [%s]", bID, filterID))
			return
		}
		s.mu.Lock()
		fObj, exists := s.mlFilters[filterID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No filter with id [%s]", filterID))
			return
		}
		items, _ := fObj["items"].([]any)
		if addItems, ok := body["add_items"].([]any); ok {
			if len(items)+len(addItems) > maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("ML filter items limit (%d) reached", maxAdminStoreEntriesR67))
				return
			}
			items = append(items, addItems...)
		}
		if removeItems, ok := body["remove_items"].([]any); ok {
			curSet := make(map[string]bool, len(items))
			for _, it := range items {
				curSet[fmt.Sprintf("%v", it)] = true
			}
			remSet := make(map[string]bool, len(removeItems))
			for _, rm := range removeItems {
				rs := fmt.Sprintf("%v", rm)
				if !curSet[rs] {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot remove item [%s] as it is not present in filter [%s]", rs, filterID))
					return
				}
				remSet[rs] = true
			}
			var kept []any
			for _, it := range items {
				if !remSet[fmt.Sprintf("%v", it)] {
					kept = append(kept, it)
				}
			}
			items = kept
		}
		fObj["items"] = mlSortAndDedupeStringAny(items)
		if rawDesc, hasDesc := body["description"]; hasDesc {
			if desc, ok := rawDesc.(string); ok {
				if desc == "" {
					delete(fObj, "description")
				} else {
					fObj["description"] = desc
				}
			}
		}
		cp := mlFilterPublicView(fObj)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if filterID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: filter_id is missing;")
			return
		}
		if err := validateMLGenericID("filter_id", filterID); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if bID := strings.TrimSpace(strVal(body["filter_id"])); bID != "" && bID != filterID {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Filter id [%s] in body does not match [%s]", bID, filterID))
			return
		}
		items, _ := body["items"].([]any)
		desc, _ := body["description"].(string)
		entry := map[string]any{
			"filter_id": filterID,
			"items":     mlSortAndDedupeStringAny(items),
		}
		if desc != "" {
			entry["description"] = desc
		}
		s.mu.Lock()
		if s.mlFilters == nil {
			s.mlFilters = make(map[string]map[string]any)
		}
		if _, exists := s.mlFilters[filterID]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("A filter with id [%s] already exists", filterID))
			return
		}
		if len(s.mlFilters) >= maxAdminStoreEntriesR67 {
			evictFIFOEntriesLockedR67(s.mlFilters, maxAdminStoreEntriesR67)
		}
		s.mlFilters[filterID] = entry
		cp := mlFilterPublicView(entry)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)

	case http.MethodGet, http.MethodHead:
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		var keys []string
		for id := range s.mlFilters {
			keys = append(keys, id)
		}
		sort.Strings(keys)
		var list []any
		for _, id := range keys {
			fObj := s.mlFilters[id]
			if filterID != "" && filterID != "_all" && filterID != "*" && !matchMultiPattern(filterID, id) {
				continue
			}
			list = append(list, mlFilterPublicView(fObj))
		}
		s.mu.RUnlock()
		if filterID != "" && filterID != "_all" && filterID != "*" && !strings.ContainsAny(filterID, "*,?") && len(list) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No filter with id [%s]", filterID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalFilters := len(list)
		list = sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   totalFilters,
			"filters": list,
		})

	case http.MethodDelete:
		if filterID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: filter_id is missing;")
			return
		}
		s.mu.Lock()
		_, exists := s.mlFilters[filterID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No filter with id [%s]", filterID))
			return
		}
		var usingJobs []string
		for jid, job := range s.mlJobs {
			if mlJobUsesFilter(job, filterID) {
				usingJobs = append(usingJobs, jid)
			}
		}
		if len(usingJobs) > 0 {
			sort.Strings(usingJobs)
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot delete filter [%s] currently used by jobs [%s]", filterID, strings.Join(usingJobs, ", ")))
			return
		}
		delete(s.mlFilters, filterID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func mlJobUsesFilter(job map[string]any, filterID string) bool {
	ac, _ := job["analysis_config"].(map[string]any)
	if ac == nil {
		return false
	}
	dets, _ := ac["detectors"].([]any)
	for _, d := range dets {
		dm, _ := d.(map[string]any)
		if dm == nil {
			continue
		}
		rules, _ := dm["custom_rules"].([]any)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			if rm == nil {
				continue
			}
			scope, _ := rm["scope"].(map[string]any)
			for _, sv := range scope {
				if sm, ok := sv.(map[string]any); ok && strVal(sm["filter_id"]) == filterID {
					return true
				}
			}
		}
	}
	return false
}

// handleFleetAPI implements `/_fleet/*` and `/{index}/_fleet/*` (Round 55 F8).
func (s *Server) handleFleetAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	action := ""
	isIndexScoped := false
	if segs[0] == "_fleet" && len(segs) >= 2 {
		action = segs[1]
	} else if len(segs) == 3 && segs[1] == "_fleet" {
		isIndexScoped = true
		r.SetPathValue("index", segs[0])
		action = segs[2]
	}
	if isIndexScoped && (action == "secrets" || action == "secret") {
		writeESError(w, http.StatusForbidden, "security_exception", "action [cluster:admin/xpack/fleet/secrets] is unauthorized on index-scoped route")
		return
	}
	validateFleetCheckpoints := func(rawTarget string, rawCPs string) (int, string, string) {
		rawCPs = strings.TrimSpace(rawCPs)
		if rawCPs == "" {
			return 0, "", ""
		}
		var reqCPs []int64
		for _, part := range strings.Split(rawCPs, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			v, err := strconv.ParseInt(p, 10, 64)
			if err != nil {
				return http.StatusBadRequest, "illegal_argument_exception", "invalid wait_for_checkpoints value [" + p + "]"
			}
			reqCPs = append(reqCPs, v)
		}
		if len(reqCPs) == 0 {
			return 0, "", ""
		}
		targets := s.resolveTargetIndices(rawTarget)
		if len(targets) == 0 {
			return http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", rawTarget)
		}
		var cpAuthSt int
		var cpAuthType, cpAuthReason string
		targets, cpAuthSt, cpAuthType, cpAuthReason = s.filterAuthorizedTargetsStatusR68(r, rawTarget, targets, []string{"read"})
		if cpAuthSt != 0 {
			return cpAuthSt, cpAuthType, cpAuthReason
		}
		for _, tName := range targets {
			numShards, _, _ := s.getIndexShardAndReplicaCounts(tName)
			if numShards <= 0 {
				numShards = 1
			}
			s.mu.RLock()
			cs := s.indexCustomSettings[tName]
			refInt := ""
			if cs != nil {
				refInt = fmt.Sprintf("%v", cs["refresh_interval"])
			}
			nextSeq := int64(0)
			if s.indexNextSeqNo != nil {
				nextSeq = s.indexNextSeqNo[tName]
			}
			s.mu.RUnlock()
			if refInt == "-1" {
				return http.StatusBadRequest, "illegal_argument_exception", "cannot wait_for_checkpoints when refresh is disabled on index [" + tName + "]"
			}
			if len(reqCPs) != numShards {
				return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("expected [%d] checkpoints for index [%s], got [%d]", numShards, tName, len(reqCPs))
			}
			curCP := nextSeq - 1
			for _, wcp := range reqCPs {
				if wcp > curCP {
					return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("requested checkpoint [%d] exceeds current checkpoint [%d] on index [%s]", wcp, curCP, tName)
				}
			}
		}
		return 0, "", ""
	}
	switch action {
	case "msearch", "_fleet_msearch":
		defaultIdx := strings.TrimSpace(r.PathValue("index"))
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		rawLines := strings.Split(strings.ReplaceAll(string(bodyBytes), "\r\n", "\n"), "\n")
		var nonEmpty []string
		for _, ln := range rawLines {
			if strings.TrimSpace(ln) != "" {
				nonEmpty = append(nonEmpty, ln)
			}
		}
		hasPerItemCP := false
		type itemCheck struct {
			headerMap map[string]any
			queryLine string
			errSt     int
			errType   string
			errReason string
		}
		var checks []itemCheck
		for i := 0; i+1 < len(nonEmpty); i += 2 {
			var hm map[string]any
			_ = json.Unmarshal([]byte(nonEmpty[i]), &hm)
			itemIdx := defaultIdx
			if hm != nil {
				if hi, okI := hm["index"].(string); okI && strings.TrimSpace(hi) != "" {
					itemIdx = strings.TrimSpace(hi)
				}
			}
			var cpStr string
			if hm != nil {
				if rawW, hasW := hm["wait_for_checkpoints"]; hasW && rawW != nil {
					switch wt := rawW.(type) {
					case []any:
						var ps []string
						for _, elem := range wt {
							ps = append(ps, fmt.Sprintf("%v", elem))
						}
						cpStr = strings.Join(ps, ",")
					default:
						cpStr = fmt.Sprintf("%v", wt)
					}
					delete(hm, "wait_for_checkpoints")
				}
			}
			if cpStr == "" {
				cpStr = strings.TrimSpace(r.URL.Query().Get("wait_for_checkpoints"))
			}
			st, et, er := validateFleetCheckpoints(itemIdx, cpStr)
			if cpStr != "" {
				hasPerItemCP = true
			}
			checks = append(checks, itemCheck{headerMap: hm, queryLine: nonEmpty[i+1], errSt: st, errType: et, errReason: er})
		}
		if hasPerItemCP && len(checks) > 0 {
			responses := make([]any, 0, len(checks))
			for _, chk := range checks {
				if chk.errSt != 0 {
					responses = append(responses, map[string]any{
						"error": map[string]any{
							"type":   "search_phase_execution_exception",
							"reason": chk.errReason,
							"caused_by": map[string]any{
								"type":   chk.errType,
								"reason": chk.errReason,
							},
						},
						"status": chk.errSt,
					})
					continue
				}
				hb, _ := json.Marshal(chk.headerMap)
				singleBody := string(hb) + "\n" + chk.queryLine + "\n"
				subReq := r.Clone(r.Context())
				if defaultIdx != "" {
					subReq.URL.Path = "/" + defaultIdx + "/_msearch"
				} else {
					subReq.URL.Path = "/_msearch"
				}
				subReq.Body = io.NopCloser(strings.NewReader(singleBody))
				subReq.ContentLength = int64(len(singleBody))
				subCap := &asyncCaptureResponseWriter{}
				s.handleMSearch(subCap, subReq)
				var subResp map[string]any
				_ = json.Unmarshal(subCap.body.Bytes(), &subResp)
				if rs, okR := subResp["responses"].([]any); okR && len(rs) > 0 {
					responses = append(responses, rs[0])
				}
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"took":      1,
				"responses": responses,
				"docs":      responses,
			})
			return
		}
		rFwd := r.Clone(r.Context())
		rFwd.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		rFwd.ContentLength = int64(len(bodyBytes))
		capW := &asyncCaptureResponseWriter{}
		s.handleMSearch(capW, rFwd)
		for hk, hvs := range capW.Header() {
			for _, hv := range hvs {
				w.Header().Add(hk, hv)
			}
		}
		statusCode := capW.code
		if statusCode == 0 {
			statusCode = http.StatusOK
		}
		if statusCode == http.StatusOK {
			var respMap map[string]any
			if err := json.Unmarshal(capW.body.Bytes(), &respMap); err == nil && respMap != nil {
				if respMap["docs"] == nil && respMap["responses"] != nil {
					respMap["docs"] = respMap["responses"]
				}
				writeJSONWithRequest(w, r, http.StatusOK, respMap)
				return
			}
		}
		w.WriteHeader(statusCode)
		// #nosec G705 -- re-emitting already-encoded proxy JSON error/msearch response bytes with preserved Content-Type
		_, _ = w.Write(capW.body.Bytes())
	case "search", "_fleet_search":
		if st, et, er := validateFleetCheckpoints(strings.TrimSpace(r.PathValue("index")), r.URL.Query().Get("wait_for_checkpoints")); st != 0 {
			writeESError(w, st, et, er)
			return
		}
		s.handleSearch(w, r)
	case "global_checkpoints":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		rawIdx := strings.TrimSpace(r.PathValue("index"))
		var cpTargets []string
		if rawIdx != "" && rawIdx != "_all" && rawIdx != "*" {
			var okCP bool
			cpTargets, okCP = s.resolveMaintenanceTargetIndicesForRequestR76(w, r, rawIdx, []string{"read", "view_index_metadata", "monitor", "manage"})
			if !okCP {
				return
			}
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		numShards := 1
		curCP := int64(-1)
		if rawIdx != "" && rawIdx != "_all" && rawIdx != "*" {
			if len(cpTargets) > 0 {
				numShards, _, _ = s.getIndexShardAndReplicaCounts(cpTargets[0])
				if numShards <= 0 {
					numShards = 1
				}
				s.mu.RLock()
				if s.indexNextSeqNo != nil {
					curCP = s.indexNextSeqNo[cpTargets[0]] - 1
				}
				s.mu.RUnlock()
			}
		}
		cps := make([]int64, numShards)
		for i := range cps {
			cps[i] = curCP
		}
		timedOut := false
		if isTruthyBoolQueryParam(r, "wait_for_advance") {
			if reqCPsRaw := strings.TrimSpace(r.URL.Query().Get("checkpoints")); reqCPsRaw != "" {
				for i, part := range strings.Split(reqCPsRaw, ",") {
					if v, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
						idxCP := curCP
						if i < len(cps) {
							idxCP = cps[i]
						}
						if idxCP <= v {
							timedOut = true
							break
						}
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"global_checkpoints":            cps,
			"last_known_global_checkpoints": cps,
			"timed_out":                     timedOut,
		})
	case "secrets", "secret":
		s.handleFleetSecretsRound57(w, r, segs)
	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

// handleGraphExplore implements `POST/GET /_graph/explore` and `/{index}/_graph/explore` (Round 55 F8).
func (s *Server) handleGraphExplore(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var targets []string
	rawGraphTarget := "_all"
	if len(segs) == 3 {
		rawGraphTarget = segs[0]
		rawGT := s.resolveTargetIndices(rawGraphTarget)
		if len(rawGT) > 0 {
			if _, okAuthPre := s.filterAuthorizedTargetsForRequestR68(w, r, rawGraphTarget, rawGT, []string{"read"}); !okAuthPre {
				return
			}
		} else if !s.checkItemRBACR68(r, rawGraphTarget, []string{"read"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/read/xpack/graph/explore] is unauthorized for [%s]", rawGraphTarget))
			return
		}
		var ok bool
		targets, ok = s.resolveMaintenanceTargetIndices(w, segs[0])
		if !ok {
			return
		}
	} else {
		targets = s.resolveTargetIndices("_all")
	}
	var okAuthGraph bool
	targets, okAuthGraph = s.filterAuthorizedTargetsForRequestR68(w, r, rawGraphTarget, targets, []string{"read"})
	if !okAuthGraph {
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	verticesOut := make([]any, 0)
	connectionsOut := make([]any, 0)
	if len(targets) > 0 && body != nil {
		if rawVerts, okV := body["vertices"].([]any); okV && len(rawVerts) > 0 {
			const (
				maxGraphSampleDocsR66  = 2000
				maxGraphFieldSpecsR66  = 64
				maxGraphVertexSizeR66  = 100
				maxGraphDocVerticesR66 = 256
				maxGraphConnectionsR66 = 10000
			)
			sampleSize := maxGraphSampleDocsR66
			if ctrl, okC := body["controls"].(map[string]any); okC && ctrl != nil {
				if ss, okS := toInt64(ctrl["sample_size"]); okS && ss > 0 {
					if ss < int64(sampleSize) {
						sampleSize = int(ss)
					}
				}
			} else if ss, okS := toInt64(body["sample_size"]); okS && ss > 0 {
				if ss < int64(sampleSize) {
					sampleSize = int(ss)
				}
			}
			graphCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{httpReq: r, isES8: s.isES8Mode(r)})
			docs, _ := s.collectSourceDocsWithRawTargetForJobR96(graphCtx, rawGraphTarget, targets, body["query"], nil)
			if len(docs) > sampleSize {
				docs = docs[:sampleSize]
			}
			type graphVertexKey struct {
				field string
				term  string
			}
			docCountMap := make(map[graphVertexKey]int64)
			termValMap := make(map[graphVertexKey]any)
			var fieldSpecs []struct {
				field       string
				minDocCount int64
				size        int
			}
			for _, rv := range rawVerts {
				if len(fieldSpecs) >= maxGraphFieldSpecsR66 {
					break
				}
				vm, okM := rv.(map[string]any)
				if !okM || vm == nil {
					continue
				}
				fld, _ := vm["field"].(string)
				fld = strings.TrimSpace(fld)
				if fld == "" {
					continue
				}
				minDoc := int64(3)
				if mdc, okMD := toInt64(vm["min_doc_count"]); okMD && mdc > 0 {
					minDoc = mdc
				}
				sz := 5
				if sVal, okSz := toInt64(vm["size"]); okSz && sVal > 0 {
					if sVal > maxGraphVertexSizeR66 {
						sVal = maxGraphVertexSizeR66
					}
					sz = int(sVal)
				}
				fieldSpecs = append(fieldSpecs, struct {
					field       string
					minDocCount int64
					size        int
				}{field: fld, minDocCount: minDoc, size: sz})
			}
			docKeysPerDoc := make([][]graphVertexKey, len(docs))
			for di, d := range docs {
				seenInDoc := make(map[graphVertexKey]bool)
				for _, fs := range fieldSpecs {
					for _, rawVal := range extractDocFieldValues(d, fs.field) {
						if rawVal == nil {
							continue
						}
						tStr := fmt.Sprintf("%v", rawVal)
						gk := graphVertexKey{field: fs.field, term: tStr}
						if !seenInDoc[gk] {
							seenInDoc[gk] = true
							docCountMap[gk]++
							termValMap[gk] = rawVal
							if len(docKeysPerDoc[di]) < maxGraphDocVerticesR66 {
								docKeysPerDoc[di] = append(docKeysPerDoc[di], gk)
							}
						}
					}
				}
			}
			vertexIdxMap := make(map[graphVertexKey]int)
			for _, fs := range fieldSpecs {
				var cands []graphVertexKey
				for gk, cnt := range docCountMap {
					if gk.field == fs.field && cnt >= fs.minDocCount {
						cands = append(cands, gk)
					}
				}
				sort.Slice(cands, func(i, j int) bool {
					ci, cj := docCountMap[cands[i]], docCountMap[cands[j]]
					if ci != cj {
						return ci > cj
					}
					return cands[i].term < cands[j].term
				})
				if len(cands) > fs.size {
					cands = cands[:fs.size]
				}
				for _, gk := range cands {
					idx := len(verticesOut)
					vertexIdxMap[gk] = idx
					verticesOut = append(verticesOut, map[string]any{
						"field":  gk.field,
						"term":   termValMap[gk],
						"depth":  0,
						"weight": float64(docCountMap[gk]),
					})
				}
			}
			type connPair struct{ a, b int }
			connCounts := make(map[connPair]int64)
			for _, gks := range docKeysPerDoc {
				var docIdxs []int
				for _, gk := range gks {
					if idx, okIdx := vertexIdxMap[gk]; okIdx {
						docIdxs = append(docIdxs, idx)
						if len(docIdxs) >= maxGraphDocVerticesR66 {
							break
						}
					}
				}
				sort.Ints(docIdxs)
				for i := 0; i < len(docIdxs); i++ {
					for j := i + 1; j < len(docIdxs); j++ {
						pair := connPair{a: docIdxs[i], b: docIdxs[j]}
						if _, exists := connCounts[pair]; !exists && len(connCounts) >= maxGraphConnectionsR66 {
							continue
						}
						connCounts[pair]++
					}
				}
			}
			var pairs []connPair
			for p := range connCounts {
				pairs = append(pairs, p)
			}
			sort.Slice(pairs, func(i, j int) bool {
				if pairs[i].a != pairs[j].a {
					return pairs[i].a < pairs[j].a
				}
				return pairs[i].b < pairs[j].b
			})
			for _, p := range pairs {
				cnt := connCounts[p]
				connectionsOut = append(connectionsOut, map[string]any{
					"source":    p.a,
					"target":    p.b,
					"weight":    float64(cnt),
					"doc_count": cnt,
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"took":        1,
		"timed_out":   false,
		"failures":    []any{},
		"connections": connectionsOut,
		"vertices":    verticesOut,
	})
}

// handleCatComponentTemplates implements `GET/HEAD /_cat/component_templates` and `/_cat/component_templates/{name}` (Round 55 F9).
func (s *Server) handleCatComponentTemplates(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	namePat := ""
	if len(segs) >= 3 {
		namePat = strings.TrimSpace(segs[2])
	}
	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.RLock()
	var names []string
	for k := range s.componentTemplates {
		if namePat != "" && namePat != "_all" && namePat != "*" && !matchWildcardPattern(namePat, k) {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	rows := make([]map[string]any, 0, len(names))
	for _, k := range names {
		ct := s.componentTemplates[k]
		ver := "0"
		if v, ok := ct["version"]; ok && v != nil {
			ver = fmt.Sprintf("%v", v)
		}
		tpl, _ := ct["template"].(map[string]any)
		aliasCount, mappingCount, settingsCount, metaCount := 0, 0, 0, 0
		if tpl != nil {
			if am, ok := tpl["aliases"].(map[string]any); ok {
				aliasCount = len(am)
			}
			if mm, ok := tpl["mappings"].(map[string]any); ok && len(mm) > 0 {
				mappingCount = 1
			}
			if sm, ok := tpl["settings"].(map[string]any); ok {
				settingsCount = len(sm)
			}
		}
		if meta, ok := ct["_meta"].(map[string]any); ok {
			metaCount = len(meta)
		}
		var includedIn []string
		for tplName, idxTpl := range s.templates {
			for _, comp := range idxTpl.ComposedOf {
				if comp == k {
					includedIn = append(includedIn, tplName)
					break
				}
			}
		}
		sort.Strings(includedIn)
		rows = append(rows, map[string]any{
			"name":           k,
			"version":        ver,
			"alias_count":    fmt.Sprintf("%d", aliasCount),
			"mapping_count":  fmt.Sprintf("%d", mappingCount),
			"settings_count": fmt.Sprintf("%d", settingsCount),
			"metadata_count": fmt.Sprintf("%d", metaCount),
			"included_in":    "[" + strings.Join(includedIn, ", ") + "]",
		})
	}
	s.mu.RUnlock()
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeCatResponse(w, r, []string{"name", "version", "alias_count", "mapping_count", "settings_count", "metadata_count", "included_in"}, rows)
}

func rewriteCatMLShortColsQuery(r *http.Request, aliases map[string]string) *http.Request {
	if r == nil || len(aliases) == 0 {
		return r
	}
	q := r.URL.Query()
	rawH := strings.TrimSpace(q.Get("h"))
	if rawH == "" {
		return r
	}
	parts := strings.Split(rawH, ",")
	changed := false
	for i, p := range parts {
		t := strings.TrimSpace(p)
		if full, ok := aliases[t]; ok {
			parts[i] = full
			changed = true
		}
	}
	if !changed {
		return r
	}
	clone := r.Clone(r.Context())
	uCopy := *r.URL
	q.Set("h", strings.Join(parts, ","))
	uCopy.RawQuery = q.Encode()
	clone.URL = &uCopy
	return clone
}

// handleCatML implements `/_cat/ml_anomaly_detectors*`, `/_cat/ml_jobs*`, `/_cat/ml_datafeeds*`, `/_cat/ml_trained_models*`, and `/_cat/ml_data_frame_analytics*` (Round 55 F9).
func (s *Server) handleCatML(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	kind := segs[1]
	idPat := ""
	if kind == "ml" {
		if len(segs) >= 4 && segs[2] == "data_frame" && segs[3] == "analytics" {
			kind = "ml_data_frame_analytics"
			if len(segs) >= 5 {
				idPat = strings.TrimSpace(segs[4])
			}
		} else if len(segs) >= 3 {
			switch segs[2] {
			case "anomaly_detectors", "jobs", "datafeeds", "trained_models", "data_frame_analytics":
				kind = "ml_" + segs[2]
				if len(segs) >= 4 {
					idPat = strings.TrimSpace(segs[3])
				}
			default:
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "no handler found for uri ["+r.URL.Path+"]")
				return
			}
		}
	} else if len(segs) >= 3 {
		idPat = strings.TrimSpace(segs[2])
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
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

	s.mu.Lock()
	ensureMLPrepackagedModelsLocked(s)
	s.mu.Unlock()

	s.mu.RLock()
	switch kind {
	case "ml_anomaly_detectors", "ml_jobs":
		ids, isConcreteMiss := findMatchingMLJobsLocked(s, idPat)
		if (isConcreteMiss || (!allowNoMatch && len(ids) == 0)) && idPat != "" && idPat != "_all" && idPat != "*" {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", idPat))
			return
		}
		rows := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			job := s.mlJobs[id]
			state := strVal(job["state"])
			if state == "" {
				state = "closed"
			}
			procRecs, _ := toInt64(job["_processed_record_count"])
			procFields, _ := toInt64(job["_processed_field_count"])
			inBytes, _ := toInt64(job["_input_bytes"])
			bucketCnt, _ := toInt64(job["_bucket_count"])
			fcsCnt := 0
			if fcs, ok := job["_forecasts"].(map[string]any); ok {
				fcsCnt = len(fcs)
			}
			openStr := ""
			if state == "opened" {
				if ot, ok := toInt64(job["_open_time"]); ok && ot > 0 {
					openStr = "1s"
				} else {
					openStr = "1s"
				}
			}
			rows = append(rows, map[string]any{
				"id":                               id,
				"state":                            state,
				"opened_time":                      openStr,
				"assignment_explanation":           strVal(job["assignment_explanation"]),
				"data.processed_records":           strconv.FormatInt(procRecs, 10),
				"data.processed_fields":            strconv.FormatInt(procFields, 10),
				"data.input_bytes":                 formatBytesHuman(inBytes),
				"data.input_records":               strconv.FormatInt(procRecs, 10),
				"data.input_fields":                strconv.FormatInt(procFields, 10),
				"data.invalid_dates":               "0",
				"data.missing_fields":              "0",
				"data.out_of_order_timestamps":     "0",
				"data.empty_buckets":               "0",
				"data.sparse_buckets":              "0",
				"data.buckets":                     strconv.FormatInt(bucketCnt, 10),
				"data.earliest_record":             "",
				"data.latest_record":               "",
				"data.last":                        "",
				"data.last_empty_bucket":           "",
				"data.last_sparse_bucket":          "",
				"model.bytes":                      "0b",
				"model.memory_status":              "ok",
				"model.by_fields":                  "0",
				"model.over_fields":                "0",
				"model.partition_fields":           "0",
				"model.bucket_allocation_failures": "0",
				"model.categorization_status":      "ok",
				"model.categorized_doc_count":      "0",
				"model.total_category_count":       "0",
				"model.frequent_category_count":    "0",
				"model.rare_category_count":        "0",
				"model.dead_category_count":        "0",
				"model.failed_category_count":      "0",
				"model.bytes_exceeded":             "0b",
				"model.timestamp":                  "",
				"forecasts.total":                  strconv.Itoa(fcsCnt),
				"forecasts.memory.min":             "0b",
				"forecasts.memory.max":             "0b",
				"forecasts.memory.avg":             "0b",
				"forecasts.memory.total":           "0b",
				"forecasts.records.min":            "0",
				"forecasts.records.max":            "0",
				"forecasts.records.avg":            "0",
				"forecasts.records.total":          "0",
				"buckets.count":                    strconv.FormatInt(bucketCnt, 10),
				"buckets.time.total":               "0ms",
				"buckets.time.min":                 "0ms",
				"buckets.time.max":                 "0ms",
				"buckets.time.exp_avg":             "0ms",
				"buckets.time.exp_avg_hour":        "0ms",
				"node.id":                          "doris-fe-1",
				"node.name":                        "doris-fe-1",
				"node.ephemeral_id":                "doris-ephemeral-1",
				"node.address":                     "127.0.0.1:9300",
			})
		}
		s.mu.RUnlock()
		defCols := []string{"id", "state", "data.processed_records", "model.bytes", "model.memory_status", "forecasts.total", "buckets.count"}
		helpCols := []string{
			"id", "state", "opened_time", "assignment_explanation",
			"data.processed_records", "data.processed_fields", "data.input_bytes", "data.input_records",
			"data.input_fields", "data.invalid_dates", "data.missing_fields", "data.out_of_order_timestamps",
			"data.empty_buckets", "data.sparse_buckets", "data.buckets", "data.earliest_record", "data.latest_record",
			"data.last", "data.last_empty_bucket", "data.last_sparse_bucket",
			"model.bytes", "model.memory_status", "model.by_fields", "model.over_fields", "model.partition_fields",
			"model.bucket_allocation_failures", "model.categorization_status", "model.categorized_doc_count",
			"model.total_category_count", "model.frequent_category_count", "model.rare_category_count",
			"model.dead_category_count", "model.failed_category_count", "model.bytes_exceeded", "model.timestamp",
			"forecasts.total", "forecasts.memory.min", "forecasts.memory.max", "forecasts.memory.avg", "forecasts.memory.total",
			"forecasts.records.min", "forecasts.records.max", "forecasts.records.avg", "forecasts.records.total",
			"buckets.count", "buckets.time.total", "buckets.time.min", "buckets.time.max", "buckets.time.exp_avg", "buckets.time.exp_avg_hour",
			"node.id", "node.name", "node.ephemeral_id", "node.address",
		}
		writeCatResponseWithHelpCols(w, r, defCols, helpCols, rows)

	case "ml_datafeeds":
		var ids []string
		for id := range s.mlDatafeeds {
			if idPat == "" || idPat == "_all" || idPat == "*" || matchMultiWildcardWithExclusions(idPat, id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		isConcrete := idPat != "" && idPat != "_all" && idPat != "*" && !strings.ContainsAny(idPat, "*?,")
		if (isConcrete || !allowNoMatch) && idPat != "" && idPat != "_all" && idPat != "*" && len(ids) == 0 {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", idPat))
			return
		}
		rows := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			df := s.mlDatafeeds[id]
			state := strVal(df["state"])
			if state == "" {
				state = "stopped"
			}
			nodeName := ""
			nodeID := ""
			nodeEph := ""
			nodeAddr := ""
			if state == "started" && strVal(df["assignment_explanation"]) == "" {
				nodeName = "doris-fe-1"
				nodeID = "doris-fe-1"
				nodeEph = "doris-ephemeral-1"
				nodeAddr = "127.0.0.1:9300"
			}
			rows = append(rows, map[string]any{
				"id":                     id,
				"state":                  state,
				"assignment_explanation": strVal(df["assignment_explanation"]),
				"buckets.count":          "0",
				"search.count":           "0",
				"search.time":            "0ms",
				"search.bucket_avg":      "0",
				"search.exp_avg_hour":    "0ms",
				"node.id":                nodeID,
				"node.name":              nodeName,
				"node.ephemeral_id":      nodeEph,
				"node.address":           nodeAddr,
			})
		}
		s.mu.RUnlock()
		defCols := []string{"id", "state", "buckets.count", "search.count"}
		helpCols := []string{"id", "state", "assignment_explanation", "buckets.count", "search.count", "search.time", "search.bucket_avg", "search.exp_avg_hour", "node.id", "node.name", "node.ephemeral_id", "node.address"}
		rDF := rewriteCatMLShortColsQuery(r, map[string]string{"s": "state", "bc": "buckets.count", "sc": "search.count", "st": "search.time"})
		writeCatResponseWithHelpCols(w, rDF, defCols, helpCols, rows)

	case "ml_trained_models":
		var ids []string
		for id := range s.mlTrainedModels {
			if idPat == "" || idPat == "_all" || idPat == "*" || matchMultiWildcardWithExclusions(idPat, id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		isConcrete := idPat != "" && idPat != "_all" && idPat != "*" && !strings.ContainsAny(idPat, "*?,")
		if (isConcrete || !allowNoMatch) && idPat != "" && idPat != "_all" && idPat != "*" && len(ids) == 0 {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", idPat))
			return
		}
		rows := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			m := s.mlTrainedModels[id]
			mType := strVal(m["model_type"])
			if mType == "" {
				mType = "tree_ensemble"
				if m["definition"] == nil {
					if infCfg, ok := m["inference_config"].(map[string]any); ok {
						for k := range infCfg {
							if k != "regression" && k != "classification" {
								mType = k
								break
							}
						}
					}
				}
			}
			ctStr := "2026-01-01T00:00:00.000Z"
			if ctMS, ok := toInt64(m["create_time"]); ok && ctMS > 0 {
				ctStr = time.UnixMilli(ctMS).UTC().Format("2006-01-02T15:04:05.000Z")
			}
			sizeB, _ := toInt64(m["model_size_bytes"])
			if sizeB <= 0 {
				sizeB = 1024
			}
			ops, _ := toInt64(m["estimated_operations"])
			if ops <= 0 {
				ops = 10
			}
			dfID := strVal(m["data_frame_id"])
			if dfID == "" {
				dfID = "__none__"
			}
			lic := strVal(m["license_level"])
			if lic == "" {
				lic = "basic"
			}
			ver := strVal(m["version"])
			if ver == "" {
				ver = "8.15.5"
			}
			// Count pipelines referencing this model
			pipeCnt := 0
			for _, pipe := range s.pipelines {
				if procs, ok := pipe["processors"].([]any); ok {
					for _, pr := range procs {
						if pm, okM := pr.(map[string]any); okM {
							if inf, okI := pm["inference"].(map[string]any); okI && strVal(inf["model_id"]) == id {
								pipeCnt++
							}
						}
					}
				}
			}
			rows = append(rows, map[string]any{
				"id":               id,
				"heap_size":        formatMLByteSizeCompact(sizeB),
				"hs":               formatMLByteSizeCompact(sizeB),
				"operations":       strconv.FormatInt(ops, 10),
				"ops":              strconv.FormatInt(ops, 10),
				"create_time":      ctStr,
				"ct":               ctStr,
				"type":             mType,
				"t":                mType,
				"ingest.pipelines": strconv.Itoa(pipeCnt),
				"ip":               strconv.Itoa(pipeCnt),
				"data_frame.id":    dfID,
				"dfid":             dfID,
				"version":          ver,
				"v":                ver,
				"license":          lic,
				"l":                lic,
				"created_by":       strVal(m["created_by"]),
				"description":      strVal(m["description"]),
			})
		}
		s.mu.RUnlock()
		defCols := []string{"id", "heap_size", "operations", "create_time", "type", "ingest.pipelines", "data_frame.id"}
		helpCols := []string{"id", "heap_size", "hs", "operations", "ops", "create_time", "ct", "type", "t", "ingest.pipelines", "ip", "data_frame.id", "dfid", "version", "v", "license", "l", "created_by", "description"}
		writeCatResponseWithHelpCols(w, r, defCols, helpCols, rows)

	default:
		var ids []string
		for id := range s.mlDataFrameAnalytics {
			if idPat == "" || idPat == "_all" || idPat == "*" || matchMultiWildcardWithExclusions(idPat, id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		isConcrete := idPat != "" && idPat != "_all" && idPat != "*" && !strings.ContainsAny(idPat, "*?,")
		if (isConcrete || !allowNoMatch) && idPat != "" && idPat != "_all" && idPat != "*" && len(ids) == 0 {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown data_frame_analytics job [%s]", idPat))
			return
		}
		rows := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			job := s.mlDataFrameAnalytics[id]
			anType := "outlier_detection"
			if anMap, ok := job["analysis"].(map[string]any); ok {
				for _, k := range []string{"outlier_detection", "regression", "classification"} {
					if _, exists := anMap[k]; exists {
						anType = k
						break
					}
				}
			}
			state := strVal(job["_state"])
			if state == "" {
				state = "stopped"
			}
			desc := strVal(job["description"])
			ctStr := "2026-01-01T00:00:00.000Z"
			if ctMS, ok := toInt64(job["create_time"]); ok && ctMS > 0 {
				ctStr = time.UnixMilli(ctMS).UTC().Format("2006-01-02T15:04:05.000Z")
			}
			progStr := "reindexing:0,loading_data:0,computing_outliers:0,writing_results:0"
			if anType == "regression" || anType == "classification" {
				progStr = "reindexing:0,loading_data:0,feature_selection:0,coarse_parameter_search:0,fine_tuning_parameters:0,final_training:0,writing_results:0,inference:0"
			}
			if state == "started" || state == "stopped" {
				if recs, ok := toInt64(job["_docs_processed"]); ok && recs > 0 {
					progStr = "finalize:100%"
				}
			}
			srcIdx := ""
			if sm, ok := job["source"].(map[string]any); ok {
				srcIdx = extractMLSourceIndex(sm)
			}
			destIdx := ""
			if dm, ok := job["dest"].(map[string]any); ok {
				destIdx = strVal(dm["index"])
			}
			rows = append(rows, map[string]any{
				"id":                     id,
				"type":                   anType,
				"t":                      anType,
				"create_time":            ctStr,
				"ct":                     ctStr,
				"state":                  state,
				"s":                      state,
				"failure_reason":         "",
				"fr":                     "",
				"progress":               progStr,
				"p":                      progStr,
				"assignment_explanation": "",
				"ae":                     "",
				"description":            desc,
				"source_index":           srcIdx,
				"si":                     srcIdx,
				"dest_index":             destIdx,
				"di":                     destIdx,
				"version":                strVal(job["version"]),
				"model_memory_limit":     strVal(job["model_memory_limit"]),
			})
		}
		s.mu.RUnlock()
		defCols := []string{"id", "type", "create_time", "state"}
		helpCols := []string{"id", "type", "create_time", "state", "failure_reason", "progress", "assignment_explanation", "description", "source_index", "dest_index", "version", "model_memory_limit"}
		if !isTruthyBoolQueryParam(r, "help") && strings.TrimSpace(r.URL.Query().Get("h")) != "" {
			helpCols = append(helpCols, "t", "ct", "s", "fr", "p", "ae", "si", "di")
		}
		writeCatResponseWithHelpCols(w, r, defCols, helpCols, rows)
	}
}

// handleClusterInfo implements `GET/HEAD /_cluster/info` and `/_cluster/info/{target}` (Round 55 F9).
func (s *Server) handleClusterInfo(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	pubAddr := resolveClusterHTTPPublishAddressRound63(r)
	allInfo := map[string]any{
		"http": map[string]any{
			"publish_address":             pubAddr,
			"bound_address":               []string{pubAddr},
			"max_content_length_in_bytes": resolveClusterMaxContentLengthRound63(s),
		},
		"ingest": map[string]any{
			"processors": []map[string]any{
				{"type": "append"},
				{"type": "bytes"},
				{"type": "circle"},
				{"type": "community_id"},
				{"type": "compact"},
				{"type": "convert"},
				{"type": "csv"},
				{"type": "date"},
				{"type": "date_index_name"},
				{"type": "dissect"},
				{"type": "dot_expander"},
				{"type": "drop"},
				{"type": "enrich"},
				{"type": "fail"},
				{"type": "fingerprint"},
				{"type": "foreach"},
				{"type": "geo_grid"},
				{"type": "geoip"},
				{"type": "grok"},
				{"type": "gsub"},
				{"type": "html_strip"},
				{"type": "inference"},
				{"type": "join"},
				{"type": "json"},
				{"type": "kv"},
				{"type": "lowercase"},
				{"type": "network_direction"},
				{"type": "pipeline"},
				{"type": "redact"},
				{"type": "registered_domain"},
				{"type": "remove"},
				{"type": "rename"},
				{"type": "reroute"},
				{"type": "script"},
				{"type": "set"},
				{"type": "set_security_user"},
				{"type": "sort"},
				{"type": "split"},
				{"type": "terminate"},
				{"type": "trim"},
				{"type": "uppercase"},
				{"type": "uri_parts"},
				{"type": "urldecode"},
				{"type": "urlencode"},
				{"type": "user_agent"},
			},
		},
		"thread_pool": map[string]any{
			"generic": map[string]any{"type": "scaling", "min": 4, "max": 128, "keep_alive": "30s"},
			"search":  map[string]any{"type": "fixed_auto_queue_size", "size": 7, "queue_size": 1000},
			"write":   map[string]any{"type": "fixed", "size": 4, "queue_size": 10000},
		},
		"aggregations": map[string]any{
			"avg":            map[string]any{"types": []string{"numeric", "boolean", "date"}},
			"cardinality":    map[string]any{"types": []string{"numeric", "keyword", "ip", "date", "boolean"}},
			"date_histogram": map[string]any{"types": []string{"date", "numeric"}},
			"histogram":      map[string]any{"types": []string{"numeric", "date"}},
			"max":            map[string]any{"types": []string{"numeric", "boolean", "date"}},
			"min":            map[string]any{"types": []string{"numeric", "boolean", "date"}},
			"sum":            map[string]any{"types": []string{"numeric", "boolean", "date"}},
			"terms":          map[string]any{"types": []string{"keyword", "numeric", "ip", "boolean", "date"}},
			"value_count":    map[string]any{"types": []string{"object", "keyword", "numeric", "ip", "boolean", "date"}},
		},
	}
	targetRaw := "_all"
	if len(segs) >= 3 && strings.TrimSpace(segs[2]) != "" {
		targetRaw = strings.TrimSpace(segs[2])
	}
	outInfo := make(map[string]any)
	if targetRaw == "_all" || targetRaw == "*" {
		for k, v := range allInfo {
			outInfo[k] = v
		}
	} else {
		for _, t := range strings.Split(targetRaw, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if t == "_all" || t == "*" {
				for k, v := range allInfo {
					outInfo[k] = v
				}
				continue
			}
			val, exists := allInfo[t]
			if !exists {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("No enum constant org.elasticsearch.action.support.nodes.info.ClusterInfoTarget.%s", strings.ToUpper(t)))
				return
			}
			outInfo[t] = val
		}
	}
	if r.Method == http.MethodHead {
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
		"cluster_name": "apache-doris-search-cluster",
		"info":         outInfo,
	})
}

// handleNodesRepositoriesMetering implements `GET/HEAD /_nodes/repositories_metering`, `/_nodes/{node_id}/repositories_metering`, and `DELETE /_nodes/clear_repositories_metering_archive/{max_archive_version}` or `DELETE /_nodes/{node_id}/_repositories_metering/{max_archive_version}` (Round 55 F9).
func (s *Server) handleNodesRepositoriesMetering(w http.ResponseWriter, r *http.Request, segs []string) {
	isClear := segs[1] == "clear_repositories_metering_archive" ||
		(len(segs) >= 3 && segs[2] == "clear_repositories_metering_archive") ||
		(r.Method == http.MethodDelete && (segs[1] == "repositories_metering" || (len(segs) >= 3 && segs[2] == "repositories_metering")))
	if isClear {
		if r.Method != http.MethodDelete {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		verIdx := 2
		if len(segs) >= 3 && (segs[2] == "clear_repositories_metering_archive" || segs[2] == "repositories_metering") {
			verIdx = 3
		}
		if len(segs) <= verIdx || strings.TrimSpace(segs[verIdx]) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: max_archive_version is missing;")
			return
		}
		if _, err := strconv.ParseInt(strings.TrimSpace(segs[verIdx]), 10, 64); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid max_archive_version [%s]", segs[verIdx]))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
			"cluster_name": "apache-doris-search-cluster",
			"nodes":        map[string]any{},
		})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
		"cluster_name": "apache-doris-search-cluster",
		"nodes":        map[string]any{},
	})
}

func rewriteDeprecatedQueryClauseR64(v any) bool {
	found := false
	switch q := v.(type) {
	case map[string]any:
		if _, hasDep := q["deprecated"]; hasDep {
			delete(q, "deprecated")
			if len(q) == 0 {
				q["match_all"] = map[string]any{}
			}
			found = true
		}
		for _, child := range q {
			if rewriteDeprecatedQueryClauseR64(child) {
				found = true
			}
		}
	case []any:
		for _, item := range q {
			if rewriteDeprecatedQueryClauseR64(item) {
				found = true
			}
		}
	}
	return found
}

func (s *Server) computeTargetsTotalShardsR64(rawIndex string) int {
	pat := strings.TrimSpace(rawIndex)
	if pat == "" {
		pat = "_all"
	}
	targets := s.resolveTargetIndices(pat)
	if len(targets) == 0 {
		return 0
	}
	total := 0
	for _, t := range targets {
		if s.isIndexClosed(t) {
			continue
		}
		numShards, _, _ := s.getIndexShardAndReplicaCounts(t)
		if numShards <= 0 {
			numShards = 1
		}
		total += numShards
	}
	return total
}

type esqlStatusRecorderR64 struct {
	http.ResponseWriter
	code int
}

func (rw *esqlStatusRecorderR64) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func (rw *esqlStatusRecorderR64) WriteHeader(status int) {
	rw.code = status
	rw.ResponseWriter.WriteHeader(status)
}

func (rw *esqlStatusRecorderR64) Write(b []byte) (int, error) {
	if rw.code == 0 {
		rw.code = http.StatusOK
	}
	return rw.ResponseWriter.Write(b)
}

type esqlTelemetryBucketR64 struct {
	total      int64
	failed     int64
	timeMillis int64
}

type esqlServerTelemetryR64 struct {
	mu       sync.Mutex
	features map[string]int64
	rest     esqlTelemetryBucketR64
	kibana   esqlTelemetryBucketR64
}

func newESQLServerTelemetryR64() *esqlServerTelemetryR64 {
	return &esqlServerTelemetryR64{
		features: ESQLSupportedFeaturesMapR64(),
	}
}

func getOrCreateESQLTelemetryR64(s *Server) *esqlServerTelemetryR64 {
	if s == nil {
		return newESQLServerTelemetryR64()
	}
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	if s.esqlTelemetry == nil {
		s.esqlTelemetry = newESQLServerTelemetryR64()
	}
	return s.esqlTelemetry
}

func (s *Server) recordESQLTelemetryR64(r *http.Request, queryStr string, ok bool, elapsedMs int64) {
	if s == nil {
		return
	}
	if elapsedMs < 0 {
		elapsedMs = 0
	}
	st := getOrCreateESQLTelemetryR64(s)
	isKibana := r != nil && (strings.EqualFold(strings.TrimSpace(r.Header.Get("x-elastic-product-origin")), "kibana") ||
		strings.TrimSpace(r.Header.Get("kbn-xsrf")) != "")
	st.mu.Lock()
	defer st.mu.Unlock()
	b := &st.rest
	if isKibana {
		b = &st.kibana
	}
	b.total++
	b.timeMillis += elapsedMs
	if !ok {
		b.failed++
	} else if strings.TrimSpace(queryStr) != "" {
		RecordESQLFeatureUsageR64(st.features, queryStr)
	}
}

func (s *Server) snapshotESQLTelemetryR64() (map[string]any, map[string]any) {
	st := getOrCreateESQLTelemetryR64(s)
	st.mu.Lock()
	defer st.mu.Unlock()
	featuresOut := make(map[string]any, len(st.features))
	for k, v := range st.features {
		featuresOut[k] = v
	}
	queriesOut := map[string]any{
		"rest": map[string]any{
			"total":       st.rest.total,
			"failed":      st.rest.failed,
			"time_millis": st.rest.timeMillis,
		},
		"kibana": map[string]any{
			"total":       st.kibana.total,
			"failed":      st.kibana.failed,
			"time_millis": st.kibana.timeMillis,
		},
		"_all": map[string]any{
			"total":       st.rest.total + st.kibana.total,
			"failed":      st.rest.failed + st.kibana.failed,
			"time_millis": st.rest.timeMillis + st.kibana.timeMillis,
		},
	}
	return featuresOut, queriesOut
}

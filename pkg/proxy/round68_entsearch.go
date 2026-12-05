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
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var (
	entsearchTSCounterR68 atomic.Int64
	entsearchMSCounterR68 atomic.Int64
)

func nextEntsearchMillisR68() int64 {
	now := time.Now().UTC().UnixMilli()
	for {
		prev := entsearchMSCounterR68.Load()
		next := now
		if next <= prev {
			next = prev + 1
		}
		if entsearchMSCounterR68.CompareAndSwap(prev, next) {
			return next
		}
	}
}

// nextEntsearchTimestampR68 returns a strictly monotonic UTC ISO-8601 timestamp
// so rapid sync_job creations and check-in assertions (is_after / newest-first) never tie.
func nextEntsearchTimestampR68() string {
	now := time.Now().UTC().UnixNano()
	for {
		prev := entsearchTSCounterR68.Load()
		next := now
		if next <= prev {
			next = prev + 1000
		}
		if entsearchTSCounterR68.CompareAndSwap(prev, next) {
			return time.Unix(0, next).UTC().Format("2006-01-02T15:04:05.000000000Z")
		}
	}
}

func validateConnectorIndexNameR68(name string) error {
	if name == "" {
		return fmt.Errorf("index_name must not be empty")
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid index name [%s]", name)
	}
	if name[0] == '-' || name[0] == '_' || name[0] == '+' {
		return fmt.Errorf("invalid index name [%s], must not start with '_', '-', or '+'", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			return fmt.Errorf("invalid index name [%s], must be lowercase", name)
		}
		if strings.ContainsRune(` ,\/?*"<>|#:~$!`, rune(c)) || c < 0x20 {
			return fmt.Errorf("invalid index name [%s], contains invalid character", name)
		}
	}
	return nil
}

func defaultConnectorSchedulingR68() map[string]any {
	mk := func() map[string]any {
		return map[string]any{
			"enabled":  false,
			"interval": "0 0 0 * * ?",
		}
	}
	return map[string]any{
		"access_control": mk(),
		"full":           mk(),
		"incremental":    mk(),
	}
}

func defaultConnectorDomainStateR68(nowISO string) map[string]any {
	return map[string]any{
		"advanced_snippet": map[string]any{
			"created_at": nowISO,
			"updated_at": nowISO,
			"value":      map[string]any{},
		},
		"rules": []any{
			map[string]any{
				"created_at": nowISO,
				"field":      "_",
				"id":         "DEFAULT",
				"order":      0,
				"policy":     "include",
				"rule":       "regex",
				"updated_at": nowISO,
				"value":      ".*",
			},
		},
		"validation": map[string]any{
			"errors": []any{},
			"state":  "valid",
		},
	}
}

func defaultConnectorFilteringR68(nowISO string) []any {
	return []any{
		map[string]any{
			"domain": "DEFAULT",
			"active": defaultConnectorDomainStateR68(nowISO),
			"draft":  defaultConnectorDomainStateR68(nowISO),
		},
	}
}

func ensureConnectorDefaultDomainFilteringR68(conn map[string]any, nowISO string) map[string]any {
	arr, ok := conn["filtering"].([]any)
	if !ok || len(arr) == 0 {
		arr = defaultConnectorFilteringR68(nowISO)
		conn["filtering"] = arr
	}
	if dom, okD := arr[0].(map[string]any); okD && dom != nil {
		if _, hasDom := dom["domain"]; !hasDom {
			dom["domain"] = "DEFAULT"
		}
		if _, okA := dom["active"].(map[string]any); !okA {
			dom["active"] = defaultConnectorDomainStateR68(nowISO)
		}
		if _, okDr := dom["draft"].(map[string]any); !okDr {
			dom["draft"] = defaultConnectorDomainStateR68(nowISO)
		}
		return dom
	}
	arr = defaultConnectorFilteringR68(nowISO)
	conn["filtering"] = arr
	return arr[0].(map[string]any)
}

func extractConnectorActiveFilteringR68(conn map[string]any) map[string]any {
	if arr, ok := conn["filtering"].([]any); ok && len(arr) > 0 {
		for _, item := range arr {
			if dm, okD := item.(map[string]any); okD && dm != nil {
				if dn, _ := dm["domain"].(string); dn == "DEFAULT" || dn == "" {
					if act, okA := dm["active"].(map[string]any); okA && act != nil {
						return deepCloneDocMap(act)
					}
				}
			}
		}
	}
	return map[string]any{
		"advanced_snippet": map[string]any{"value": map[string]any{}},
		"rules":            []any{},
		"validation": map[string]any{
			"errors": []any{},
			"state":  "valid",
		},
	}
}

func validateISO8601R68(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("timestamp must not be empty")
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05.000-07:00",
		"2006-01-02 15:04:05",
	} {
		if _, err := time.Parse(layout, s); err == nil {
			return nil
		}
	}
	return fmt.Errorf("invalid datetime [%s]", raw)
}

func validateCronFieldBoundsR68(tok string, minV, maxV int) bool {
	if tok == "*" || tok == "?" {
		return true
	}
	for _, part := range strings.Split(tok, ",") {
		if part == "" {
			return false
		}
		mainPart := part
		if base, stepStr, hasStep := strings.Cut(part, "/"); hasStep {
			step, err := strconv.Atoi(stepStr)
			if err != nil || step <= 0 {
				return false
			}
			mainPart = base
		}
		if mainPart == "*" || mainPart == "?" {
			continue
		}
		if loStr, hiStr, hasRange := strings.Cut(mainPart, "-"); hasRange {
			lo, err1 := strconv.Atoi(loStr)
			hi, err2 := strconv.Atoi(hiStr)
			if err1 != nil || err2 != nil || lo < minV || hi > maxV || lo > hi {
				return false
			}
			continue
		}
		if n, err := strconv.Atoi(mainPart); err == nil {
			if n < minV || n > maxV {
				return false
			}
		}
	}
	return true
}

func validateQuartzCronR68(expr string) error {
	fields := strings.Fields(strings.TrimSpace(expr))
	var bounds [][2]int
	switch len(fields) {
	case 5:
		bounds = [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	case 6:
		bounds = [][2]int{{0, 59}, {0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	case 7:
		bounds = [][2]int{{0, 59}, {0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}, {1970, 2099}}
	default:
		return fmt.Errorf("invalid cron expression [%s]", expr)
	}
	for i, f := range fields {
		if !validateCronFieldBoundsR68(f, bounds[i][0], bounds[i][1]) {
			return fmt.Errorf("invalid cron expression [%s]", expr)
		}
	}
	return nil
}

func validateConnectorConfigSchemaR68(cfg map[string]any) error {
	validDisplays := map[string]bool{
		"text": true, "textbox": true, "textarea": true, "toggle": true, "select": true,
		"numeric": true, "list": true, "trigger": true,
	}
	validValidations := map[string]bool{
		"greater_than": true, "less_than": true, "included_in": true,
		"list_type": true, "regex": true, "required": true, "min_length": true, "max_length": true,
	}
	for k, v := range cfg {
		fm, ok := v.(map[string]any)
		if !ok || fm == nil {
			return fmt.Errorf("configuration field [%s] must be an object", k)
		}
		if k == "nextSyncConfig" {
			continue
		}
		if _, hasLabel := fm["label"]; !hasLabel {
			return fmt.Errorf("configuration field [%s] is missing required [label]", k)
		}
		if _, hasType := fm["type"]; !hasType {
			return fmt.Errorf("configuration field [%s] is missing required [type]", k)
		}
		if _, hasSens := fm["sensitive"]; !hasSens {
			return fmt.Errorf("configuration field [%s] is missing required [sensitive]", k)
		}
		if _, hasReq := fm["required"]; !hasReq {
			return fmt.Errorf("configuration field [%s] is missing required [required]", k)
		}
		if disp, hasDisp := fm["display"]; hasDisp && disp != nil {
			dStr, okD := disp.(string)
			if !okD || !validDisplays[dStr] {
				return fmt.Errorf("unknown display type [%v] in configuration field [%s]", disp, k)
			}
		}
		if rawVals, hasVals := fm["validations"]; hasVals && rawVals != nil {
			valsSlice, okV := rawVals.([]any)
			if !okV {
				return fmt.Errorf("validations for configuration field [%s] must be an array", k)
			}
			for _, item := range valsSlice {
				vm, okVM := item.(map[string]any)
				if !okVM || vm == nil {
					return fmt.Errorf("validation entry for [%s] must be an object", k)
				}
				vt, _ := vm["type"].(string)
				if !validValidations[vt] {
					return fmt.Errorf("unknown validation constraint [%v] in configuration field [%s]", vm["type"], k)
				}
			}
		}
	}
	return nil
}

func normalizeConnectorFilteringDraftRulesR68(rawRules []any, nowISO string) ([]any, error) {
	var nonDefault []map[string]any
	var defaultRule map[string]any
	for _, item := range rawRules {
		rm, ok := item.(map[string]any)
		if !ok || rm == nil {
			return nil, fmt.Errorf("filtering rule must be an object")
		}
		cp := deepCloneDocMap(rm)
		for _, tsKey := range []string{"created_at", "updated_at"} {
			if rawTS, hasTS := cp[tsKey]; hasTS && rawTS != nil {
				tsStr, okS := rawTS.(string)
				if !okS || validateISO8601R68(tsStr) != nil {
					return nil, fmt.Errorf("invalid timestamp in filtering rule [%s]", tsKey)
				}
			}
		}
		if idStr, _ := cp["id"].(string); idStr == "DEFAULT" {
			defaultRule = cp
		} else {
			nonDefault = append(nonDefault, cp)
		}
	}
	sort.SliceStable(nonDefault, func(i, j int) bool {
		oi, _ := toInt64(nonDefault[i]["order"])
		oj, _ := toInt64(nonDefault[j]["order"])
		return oi < oj
	})
	var maxOrder int64
	hasNonDefault := len(nonDefault) > 0
	for _, r := range nonDefault {
		o, _ := toInt64(r["order"])
		if o > maxOrder {
			maxOrder = o
		}
	}
	defaultOrder := int64(0)
	if hasNonDefault {
		defaultOrder = maxOrder + 1
	}
	if defaultRule == nil {
		defaultRule = map[string]any{
			"created_at": nowISO,
			"field":      "_",
			"id":         "DEFAULT",
			"order":      defaultOrder,
			"policy":     "include",
			"rule":       "regex",
			"updated_at": nowISO,
			"value":      ".*",
		}
	} else {
		defaultRule["order"] = defaultOrder
	}
	out := make([]any, 0, len(nonDefault)+1)
	for _, r := range nonDefault {
		out = append(out, r)
	}
	out = append(out, defaultRule)
	return out, nil
}

func deepMergeMapsR68(dst, src map[string]any) {
	for k, sv := range src {
		if sm, okS := sv.(map[string]any); okS && sm != nil {
			if dm, okD := dst[k].(map[string]any); okD && dm != nil {
				deepMergeMapsR68(dm, sm)
				continue
			}
		}
		dst[k] = deepCloneIngestValue(sv)
	}
}

func builtinFixtureUserRolesR68(username string) []string {
	switch username {
	case "entsearch-superuser":
		return []string{"superuser"}
	case "entsearch-admin":
		return []string{"entsearch_admin"}
	case "entsearch-user":
		return []string{"entsearch_user"}
	case "entsearch-unprivileged":
		return []string{"entsearch_unprivileged"}
	default:
		return nil
	}
}

func entsearchAdminFixtureAllowsSearchAppR68(appName string, indices []string) bool {
	allowsTarget := func(t string) bool {
		return strings.HasPrefix(t, "test-") || t == "another-test-search-application" || t == ".elastic-connectors-v1" || t == ".elastic-connectors-sync-jobs-v1"
	}
	if !allowsTarget(appName) {
		return false
	}
	for _, idx := range indices {
		if !allowsTarget(idx) {
			return false
		}
	}
	return true
}

func defaultSearchAppTemplateR68() map[string]any {
	return map[string]any{
		"script": map[string]any{
			"source": "{\n  \"query\": {\n    \"query_string\": {\n        \"query\": \"{{query_string}}\",\n        \"default_field\": \"{{default_field}}\"\n        }\n    }\n}\n",
			"lang":   "mustache",
			"params": map[string]any{
				"query_string":  "*",
				"default_field": "*",
			},
		},
	}
}

func apiKeyWorkflowRestrictionsR68(p *securityPrincipalR67) []string {
	if p == nil || !strings.EqualFold(p.authType, "api_key") || len(p.roleDescriptors) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, rawDesc := range p.roleDescriptors {
		rm, ok := rawDesc.(map[string]any)
		if !ok || rm == nil {
			continue
		}
		restr, okR := rm["restriction"].(map[string]any)
		if !okR || restr == nil {
			continue
		}
		for _, wf := range extractRolesListFromAnyR67(restr["workflows"]) {
			wf = strings.TrimSpace(wf)
			if wf == "" {
				continue
			}
			if _, dup := seen[wf]; !dup {
				seen[wf] = struct{}{}
				out = append(out, wf)
			}
		}
	}
	return out
}

func apiKeyRestrictionDeniesRequestR68(w http.ResponseWriter, r *http.Request, p *securityPrincipalR67) bool {
	workflows := apiKeyWorkflowRestrictionsR68(p)
	if len(workflows) == 0 {
		return false
	}
	trimmed := strings.Trim(r.URL.Path, "/")
	segs := strings.Split(trimmed, "/")
	allowed := false
	for _, wf := range workflows {
		switch wf {
		case "search_application_query":
			if len(segs) == 4 && segs[0] == "_application" && segs[1] == "search_application" && segs[3] == "_search" && (r.Method == http.MethodPost || r.Method == http.MethodGet) {
				allowed = true
			}
		default:
			allowed = false
		}
		if allowed {
			return false
		}
	}
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error": map[string]any{
			"root_cause": []map[string]any{{
				"type":   "role_restriction_exception",
				"reason": "access restricted by workflow",
			}},
			"type":   "security_exception",
			"reason": "access restricted by workflow",
		},
		"status": http.StatusForbidden,
	})
	return true
}

func isEntsearchFixtureBasicUserR68(r *http.Request) bool {
	if r == nil {
		return false
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHdr) <= 6 || !strings.EqualFold(authHdr[:6], "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authHdr[6:]))
	if err != nil {
		return false
	}
	u, _, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	switch u {
	case "entsearch-superuser", "entsearch-admin", "entsearch-user", "entsearch-unprivileged":
		return true
	default:
		return false
	}
}

func builtinFixtureRoleMapR68(roleName string) map[string]any {
	switch roleName {
	case "entsearch_admin":
		return map[string]any{
			"cluster": []string{"manage_search_application", "manage_behavioral_analytics", "manage", "monitor"},
			"indices": []any{
				map[string]any{
					"names":      []string{"test-*", "another-test-search-application", ".elastic-connectors-v1", ".elastic-connectors-sync-jobs-v1"},
					"privileges": []string{"manage", "write", "read"},
				},
			},
		}
	case "entsearch_user":
		return map[string]any{
			"cluster": []string{"post_behavioral_analytics_event", "manage_api_key", "read_connector_secrets", "write_connector_secrets"},
			"indices": []any{
				map[string]any{
					"names": []string{
						"test-index1",
						"test-search-application",
						"test-search-application-1",
						"test-search-application-with-aggs",
						"test-search-application-with-list",
						"test-search-application-with-list-invalid",
						".elastic-connectors-v1",
						".elastic-connectors-sync-jobs-v1",
					},
					"privileges": []string{"read"},
				},
			},
		}
	case "entsearch_unprivileged":
		return map[string]any{
			"cluster": []string{},
			"indices": []any{
				map[string]any{
					"names":      []string{"test-*", "another-test-search-application"},
					"privileges": []string{"manage", "write", "read"},
				},
			},
		}
	default:
		return nil
	}
}

func (s *Server) handleBehavioralAnalyticsEventPostR68(w http.ResponseWriter, r *http.Request, collName, eventType string) {
	s.mu.RLock()
	_, exists := s.analyticsCollections[collName]
	s.mu.RUnlock()
	if !exists {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Analytics collection [%s] not found", collName))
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
	if body == nil {
		body = map[string]any{}
	}

	var allowedFields map[string]bool
	switch eventType {
	case "page_view":
		allowedFields = map[string]bool{"session": true, "user": true, "page": true, "document": true, "tags": true, "attributes": true}
	case "search":
		allowedFields = map[string]bool{"session": true, "user": true, "search": true, "page": true, "document": true, "tags": true, "attributes": true}
	case "search_click":
		allowedFields = map[string]bool{"session": true, "user": true, "search": true, "page": true, "document": true, "tags": true, "attributes": true}
	default:
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
			fmt.Sprintf("Validation Failed: 1: unknown behavioral analytics event type [%s];", eventType))
		return
	}
	for k := range body {
		if !allowedFields[k] {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
				fmt.Sprintf("Validation Failed: 1: unknown event field [%s] for event type [%s];", k, eventType))
			return
		}
	}

	sessObj, _ := body["session"].(map[string]any)
	sessID, _ := sessObj["id"].(string)
	if strings.TrimSpace(sessID) == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[session.id] is required")
		return
	}
	userObj, _ := body["user"].(map[string]any)
	userID, _ := userObj["id"].(string)
	if strings.TrimSpace(userID) == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[user.id] is required")
		return
	}

	pageObj, _ := body["page"].(map[string]any)
	pageURL, _ := pageObj["url"].(string)
	docObj, _ := body["document"].(map[string]any)
	docID, _ := docObj["id"].(string)
	searchObj, _ := body["search"].(map[string]any)
	searchQ, _ := searchObj["query"].(string)

	switch eventType {
	case "page_view":
		if strings.TrimSpace(pageURL) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[page.url] is required for page_view events")
			return
		}
	case "search":
		if strings.TrimSpace(searchQ) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[search.query] is required for search events")
			return
		}
	case "search_click":
		if strings.TrimSpace(searchQ) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[search.query] is required for search_click events")
			return
		}
		if strings.TrimSpace(pageURL) == "" && strings.TrimSpace(docID) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[page.url] or [document.id] is required for search_click events")
			return
		}
	}

	resp := map[string]any{
		"accepted":     true,
		"ok":           true,
		"acknowledged": true,
	}
	if isTruthyBoolQueryParam(r, "debug") {
		sessOut := deepCloneDocMap(sessObj)
		if ua := strings.TrimSpace(r.Header.Get("User-Agent")); ua != "" {
			sessOut["user_agent"] = ua
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			ip := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip != "" {
				sessOut["ip"] = ip
			}
		}
		ev := map[string]any{
			"@timestamp": time.Now().UTC().UnixMilli(),
			"event": map[string]any{
				"action": eventType,
			},
			"data_stream": map[string]any{
				"type":      "behavioral_analytics",
				"dataset":   "events",
				"namespace": collName,
			},
			"session": sessOut,
			"user":    deepCloneDocMap(userObj),
		}
		if pageObj != nil {
			ev["page"] = deepCloneDocMap(pageObj)
		}
		if docObj != nil {
			ev["document"] = deepCloneDocMap(docObj)
		}
		if searchObj != nil {
			sc := deepCloneDocMap(searchObj)
			if filters, okF := sc["filters"].(map[string]any); okF && filters != nil {
				normFilters := make(map[string]any, len(filters))
				for fk, fv := range filters {
					switch ft := fv.(type) {
					case []any:
						normFilters[fk] = ft
					default:
						normFilters[fk] = []any{fv}
					}
				}
				sc["filters"] = normFilters
			}
			ev["search"] = sc
		}
		resp["event"] = ev
	}
	writeJSON(w, http.StatusOK, resp)
}

func normalizeSingleOrSliceObjectsR68(raw any) ([]any, bool) {
	switch v := raw.(type) {
	case []any:
		return v, true
	case map[string]any:
		return []any{v}, true
	default:
		return nil, false
	}
}

func sortQueryRulesByPriorityR68(rules []map[string]any) {
	sort.SliceStable(rules, func(i, j int) bool {
		pi, okI := toInt64(rules[i]["priority"])
		pj, okJ := toInt64(rules[j]["priority"])
		if okI && okJ {
			return pi < pj
		}
		if okI != okJ {
			return okI
		}
		return false
	})
}

func (s *Server) validateRuleQueryTargetsExistR68(bodyBytes []byte) (int, string, string) {
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		return 0, "", ""
	}
	var root map[string]any
	if err := json.Unmarshal(bodyBytes, &root); err != nil || root == nil {
		return 0, "", ""
	}
	var checkNode func(node any) (int, string, string)
	checkNode = func(node any) (int, string, string) {
		switch v := node.(type) {
		case map[string]any:
			for _, key := range []string{"rule", "rule_query"} {
				if rs, ok := v[key].(map[string]any); ok {
					ids := extractRuleQueryIDsR68(rs)
					if len(ids) > 10 {
						return http.StatusBadRequest, "parsing_exception", "rulesetIds must not contain more than 10 rulesets"
					}
					if missing := s.firstMissingRulesetIDsLockedR68(ids); missing != "" {
						return http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", missing)
					}
				}
			}
			for _, child := range v {
				if st, et, er := checkNode(child); st != 0 {
					return st, et, er
				}
			}
		case []any:
			for _, elem := range v {
				if st, et, er := checkNode(elem); st != 0 {
					return st, et, er
				}
			}
		}
		return 0, "", ""
	}
	return checkNode(root)
}

func extractRuleQueryIDsR68(ruleSpec map[string]any) []string {
	if ruleSpec == nil {
		return nil
	}
	var ids []string
	switch v := ruleSpec["ruleset_ids"].(type) {
	case []any:
		for _, item := range v {
			if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
				ids = append(ids, strings.TrimSpace(str))
			}
		}
	case string:
		if strings.TrimSpace(v) != "" {
			ids = append(ids, strings.TrimSpace(v))
		}
	}
	if rid, ok := ruleSpec["ruleset_id"].(string); ok && strings.TrimSpace(rid) != "" {
		ids = append(ids, strings.TrimSpace(rid))
	}
	return ids
}

func (s *Server) firstMissingRulesetIDsLockedR68(ids []string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, id := range ids {
		if _, exists := s.queryRulesets[id]; !exists {
			return id
		}
	}
	return ""
}

var trailingCommaBeforeCloseReR68 = regexp.MustCompile(`,(\s*[}\]])`)

func stripJSONTrailingCommasR68(raw string) string {
	return trailingCommaBeforeCloseReR68.ReplaceAllString(raw, "$1")
}

type searchAppAuthorizedCtxKeyR68 struct{}

func withSearchAppAuthorizedCtxR68(ctx context.Context) context.Context {
	return context.WithValue(ctx, searchAppAuthorizedCtxKeyR68{}, true)
}

func isSearchAppAuthorizedCtxR68(r *http.Request) bool {
	if r == nil || r.Context() == nil {
		return false
	}
	v, _ := r.Context().Value(searchAppAuthorizedCtxKeyR68{}).(bool)
	return v
}

func validateSearchAppDictionarySchemaR68(rawDict any) error {
	if rawDict == nil {
		return nil
	}
	dictMap, ok := rawDict.(map[string]any)
	if !ok {
		return fmt.Errorf("template dictionary must be an object")
	}
	props, okP := dictMap["properties"].(map[string]any)
	if !okP || props == nil {
		props = dictMap
	}
	for k, v := range props {
		if k == "properties" || k == "required" || k == "additionalProperties" || k == "type" {
			continue
		}
		pm, okM := v.(map[string]any)
		if !okM || pm == nil {
			continue
		}
		if tStr, okT := pm["type"].(string); okT && tStr != "" {
			switch strings.ToLower(strings.TrimSpace(tStr)) {
			case "string", "number", "integer", "boolean", "array", "object", "null":
			default:
				return fmt.Errorf("invalid dictionary parameter [%s] type [%s]", k, tStr)
			}
		}
	}
	return nil
}

func normalizeSearchAppRenderOutputR68(node any) {
	m, ok := node.(map[string]any)
	if !ok || m == nil {
		return
	}
	for k, v := range m {
		switch k {
		case "term":
			if tm, okT := v.(map[string]any); okT {
				for fk, fv := range tm {
					if _, isObj := fv.(map[string]any); !isObj {
						tm[fk] = map[string]any{"value": fv}
					}
				}
			}
		case "multi_match", "query_string", "simple_query_string":
			if qm, okQ := v.(map[string]any); okQ {
				if fields, okF := qm["fields"].([]any); okF {
					for i, fAny := range fields {
						fStr, okS := fAny.(string)
						if !okS {
							continue
						}
						if caret := strings.LastIndexByte(fStr, '^'); caret > 0 && caret < len(fStr)-1 {
							bPart := fStr[caret+1:]
							if iv, err := strconv.ParseInt(bPart, 10, 64); err == nil {
								fields[i] = fStr[:caret+1] + strconv.FormatInt(iv, 10) + ".0"
							}
						}
					}
				}
			}
		default:
			switch ct := v.(type) {
			case map[string]any:
				normalizeSearchAppRenderOutputR68(ct)
			case []any:
				for _, elem := range ct {
					normalizeSearchAppRenderOutputR68(elem)
				}
			}
		}
	}
}

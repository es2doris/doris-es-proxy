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
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
)

// handleIngestPipeline provides compatibility for Beats, OTel, and Logstash `/_ingest/pipeline` checks.
func (s *Server) handleIngestPipeline(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	switch r.Method {
	case http.MethodPut:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: pipeline id is missing;")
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
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[processors] required property is missing",
				propName: "processors",
			})
			return
		}
		if err := validateIngestPipelineSpecWithIDRound60(id, body); err != nil {
			writeIngestConfigErrorRound60(w, r, err)
			return
		}
		hasIfVersion := false
		var reqIfVersion int64
		if r != nil && r.URL != nil && r.URL.Query().Has("if_version") {
			rawIV := strings.TrimSpace(r.URL.Query().Get("if_version"))
			parsedIV, ivErr := strconv.ParseInt(rawIV, 10, 64)
			if ivErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Failed to parse int parameter [if_version] with value [%s]", rawIV))
				return
			}
			hasIfVersion = true
			reqIfVersion = parsedIV
		}
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.Lock()
		if s.pipelines == nil {
			s.pipelines = make(map[string]map[string]any)
		}
		if hasIfVersion {
			existingPipe, exists := s.pipelines[id]
			if !exists || existingPipe == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("cannot conditionally update non-existent pipeline [%s]", id))
				return
			}
			existingVer, hasExistingVer := toInt64(existingPipe["version"])
			if !hasExistingVer {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("cannot conditionally update pipeline [%s] because it has no version", id))
				return
			}
			if existingVer != reqIfVersion {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("required version [%d] does not match current version [%d]", reqIfVersion, existingVer))
				return
			}
			if newVer, hasNewVer := toInt64(body["version"]); hasNewVer {
				if newVer == existingVer {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("version [%d] cannot be the same as the existing version", newVer))
					return
				}
			} else {
				body["version"] = existingVer + 1
			}
		}
		if cycErr := validateNoIngestPipelineCycleLocked(id, body, s.pipelines); cycErr != nil {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", cycErr.Error())
			return
		}
		bodyCopy := deepCloneDocMap(body)
		s.pipelines[id] = body
		evictFIFOEntriesLockedR67(s.pipelines, maxAdminStoreEntriesR67)
		s.mu.Unlock()
		s.resetIngestPipelineStatsRound61(id, bodyCopy)
		s.persistIngestPipeline(r.Context(), id, bodyCopy)
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: pipeline id is missing;")
			return
		}
		_ = s.syncCatalogFromBackend(r.Context())
		parts := strings.Split(id, ",")
		s.mu.Lock()
		var toDelete []string
		deletedSet := make(map[string]bool)
		for _, rawPart := range parts {
			pat := strings.TrimSpace(rawPart)
			if pat == "" {
				continue
			}
			if pat == "*" || pat == "_all" {
				for k := range s.pipelines {
					if !deletedSet[k] {
						deletedSet[k] = true
						toDelete = append(toDelete, k)
					}
				}
				continue
			}
			if strings.ContainsAny(pat, "*?") {
				matchedAny := false
				for k := range s.pipelines {
					if matchWildcardPattern(pat, k) {
						matchedAny = true
						if !deletedSet[k] {
							deletedSet[k] = true
							toDelete = append(toDelete, k)
						}
					}
				}
				if !matchedAny {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+pat+"] is missing")
					return
				}
				continue
			}
			if _, ok := s.pipelines[pat]; !ok {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+pat+"] is missing")
				return
			}
			if !deletedSet[pat] {
				deletedSet[pat] = true
				toDelete = append(toDelete, pat)
			}
		}
		for _, k := range toDelete {
			delete(s.pipelines, k)
		}
		s.mu.Unlock()
		for _, k := range toDelete {
			s.resetIngestPipelineStatsRound61(k, nil)
			s.deleteIngestPipelineCatalog(r.Context(), k)
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
	case http.MethodGet, http.MethodHead:
		summaryOnly := false
		if r != nil && r.URL != nil && r.URL.Query().Has("summary") {
			bv, _, bErr := parseStrictQueryBoolParamRound59(r, "summary")
			if bErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", bErr.Error())
				return
			}
			summaryOnly = bv
		}
		projectPipe := func(v map[string]any) any {
			if summaryOnly {
				return summarizeIngestPipelineMapRound61(v)
			}
			return v
		}
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.RLock()
		defer s.mu.RUnlock()
		if id == "" || id == "*" || id == "_all" {
			if r.Method == http.MethodHead {
				if len(s.pipelines) == 0 {
					w.WriteHeader(http.StatusNotFound)
				} else {
					w.WriteHeader(http.StatusOK)
				}
				return
			}
			out := make(map[string]any, len(s.pipelines))
			for k, v := range s.pipelines {
				out[k] = projectPipe(v)
			}
			writeJSONWithRequest(w, r, http.StatusOK, out)
			return
		}
		parts := strings.Split(id, ",")
		out := make(map[string]any)
		for _, rawPart := range parts {
			pat := strings.TrimSpace(rawPart)
			if pat == "" {
				continue
			}
			if pat == "*" || pat == "_all" {
				for k, v := range s.pipelines {
					out[k] = projectPipe(v)
				}
				continue
			}
			if strings.Contains(pat, "*") {
				for k, v := range s.pipelines {
					if matchWildcardPattern(pat, k) {
						out[k] = projectPipe(v)
					}
				}
				continue
			}
			p, ok := s.pipelines[pat]
			if !ok {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+pat+"] is missing")
				return
			}
			out[pat] = projectPipe(p)
		}
		if len(out) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+id+"] is missing")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, out)
	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
	}
}

func isSupportedIngestProcessorType(procType string) bool {
	switch procType {
	case "drop", "fail", "pipeline", "dissect", "set", "default", "rename", "copy",
		"remove", "lowercase", "uppercase", "trim", "split", "join", "append",
		"convert", "gsub", "json", "kv", "dot_expander", "urlencode", "url_encode", "URLEncode",
		"urldecode", "url_decode", "URLDecode",
		"bytes", "html_strip", "date", "date_index_name", "grok", "sort", "compact",
		"dedup", "dedupe", "fingerprint", "redact", "attachment", "csv", "user_agent",
		"uri_parts", "registered_domain", "network_direction", "community_id",
		"geoip", "enrich", "foreach", "script", "inference", "set_security_user",
		"circle", "geo_grid", "reroute", "terminate":
		return true
	}
	return false
}

func isEmptyIngestSetValue(v any) bool {
	if v == nil {
		return true
	}
	switch tv := v.(type) {
	case string:
		return tv == ""
	case []any:
		return len(tv) == 0
	case map[string]any:
		return len(tv) == 0
	}
	return false
}

type ingestConfigErrorRound60 struct {
	errType  string
	reason   string
	procType string
	procTag  string
	propName string
	status   int
}

func (e *ingestConfigErrorRound60) Error() string {
	return e.reason
}

func cleanIngestErrorReasonRound60(raw string) string {
	for _, pfx := range []string{"illegal_argument_exception: ", "parse_exception: ", "illegal_state_exception: "} {
		if strings.HasPrefix(raw, pfx) {
			return strings.TrimPrefix(raw, pfx)
		}
	}
	return raw
}

func wrapIngestProcErrRound60(procType, procTag, propName string, err error) error {
	if err == nil {
		return nil
	}
	if ce, ok := err.(*ingestConfigErrorRound60); ok {
		if ce.procType == "" {
			ce.procType = procType
		}
		if ce.procTag == "" {
			ce.procTag = procTag
		}
		if ce.propName == "" {
			ce.propName = propName
		}
		return ce
	}
	raw := err.Error()
	errType := ingestSpecValidationErrorType(err)
	if propName == "" {
		if strings.HasPrefix(raw, "[") {
			if closeIdx := strings.IndexByte(raw, ']'); closeIdx > 1 {
				cand := raw[1:closeIdx]
				if cand != procType {
					propName = cand
				}
			}
		}
	}
	return &ingestConfigErrorRound60{
		errType:  errType,
		reason:   cleanIngestErrorReasonRound60(raw),
		procType: procType,
		procTag:  procTag,
		propName: propName,
	}
}

func writeIngestConfigErrorRound60(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusBadRequest
	errType := ingestSpecValidationErrorType(err)
	reason := ""
	var procType, procTag, propName string
	if err != nil {
		reason = cleanIngestErrorReasonRound60(err.Error())
		if ce, ok := err.(*ingestConfigErrorRound60); ok {
			if ce.status != 0 {
				status = ce.status
			}
			if ce.errType != "" {
				errType = ce.errType
			}
			if ce.reason != "" {
				reason = cleanIngestErrorReasonRound60(ce.reason)
			}
			procType = ce.procType
			procTag = ce.procTag
			propName = ce.propName
		}
	}
	rcItem := map[string]any{
		"type":   errType,
		"reason": reason,
	}
	errObj := map[string]any{
		"type":   errType,
		"reason": reason,
	}
	hdr := map[string]any{}
	if procType != "" {
		rcItem["processor_type"] = procType
		errObj["processor_type"] = procType
		hdr["processor_type"] = procType
	}
	if procTag != "" {
		rcItem["processor_tag"] = procTag
		errObj["processor_tag"] = procTag
		hdr["processor_tag"] = procTag
	}
	if propName != "" {
		rcItem["property_name"] = propName
		errObj["property_name"] = propName
		hdr["property_name"] = propName
	}
	if len(hdr) > 0 {
		errObj["header"] = hdr
	}
	errObj["root_cause"] = []map[string]any{rcItem}
	writeJSONWithRequest(w, r, status, map[string]any{
		"error":  errObj,
		"status": status,
	})
}

func isAllowedIngestProcessorPropertyRound60(procType, prop string) bool {
	switch prop {
	case "if", "tag", "description", "ignore_failure", "on_failure":
		return true
	}
	switch procType {
	case "drop", "terminate":
		return false
	case "fail":
		return prop == "message"
	case "pipeline":
		return prop == "name" || prop == "ignore_missing_pipeline"
	case "set", "default":
		switch prop {
		case "field", "value", "copy_from", "override", "ignore_empty_value", "ignore_missing", "media_type":
			return true
		}
	case "append":
		switch prop {
		case "field", "value", "allow_duplicates", "media_type":
			return true
		}
	case "remove":
		switch prop {
		case "field", "keep", "ignore_missing":
			return true
		}
	case "rename", "copy":
		switch prop {
		case "field", "target_field", "ignore_missing", "override":
			return true
		}
	case "lowercase", "uppercase", "trim", "bytes",
		"urlencode", "url_encode", "URLEncode",
		"urldecode", "url_decode", "URLDecode",
		"compact":
		switch prop {
		case "field", "target_field", "ignore_missing":
			return true
		}
	case "dedup", "dedupe":
		switch prop {
		case "field", "target_field", "ignore_missing", "ignore_empty":
			return true
		}
	case "html_strip":
		switch prop {
		case "field", "target_field", "escaped_tags", "ignore_missing":
			return true
		}
	case "dot_expander":
		switch prop {
		case "field", "path", "override", "ignore_missing":
			return true
		}
	case "sort":
		switch prop {
		case "field", "target_field", "order", "ignore_missing":
			return true
		}
	case "split":
		switch prop {
		case "field", "target_field", "separator", "preserve_trailing", "ignore_missing":
			return true
		}
	case "join":
		switch prop {
		case "field", "target_field", "separator", "ignore_missing":
			return true
		}
	case "convert":
		switch prop {
		case "field", "target_field", "type", "ignore_missing":
			return true
		}
	case "gsub":
		switch prop {
		case "field", "target_field", "pattern", "replacement", "ignore_missing":
			return true
		}
	case "json":
		switch prop {
		case "field", "target_field", "add_to_root", "add_to_root_conflict_strategy",
			"allow_duplicate_keys", "strict_json_parsing", "ignore_missing":
			return true
		}
	case "kv":
		switch prop {
		case "field", "field_split", "value_split", "target_field", "include_keys",
			"exclude_keys", "ignore_missing", "strip_brackets", "prefix", "trim_key",
			"trim_value", "transform_key":
			return true
		}
	case "csv":
		switch prop {
		case "field", "target_fields", "separator", "quote", "trim", "ignore_missing", "empty_value":
			return true
		}
	case "date":
		switch prop {
		case "field", "target_field", "formats", "timezone", "locale", "output_format", "ignore_missing":
			return true
		}
	case "date_index_name":
		switch prop {
		case "field", "index_name_prefix", "date_rounding", "date_formats", "formats",
			"timezone", "locale", "index_name_format", "target_field", "ignore_missing":
			return true
		}
	case "dissect":
		switch prop {
		case "field", "pattern", "append_separator", "target_field", "ignore_missing":
			return true
		}
	case "grok":
		switch prop {
		case "field", "target_field", "patterns", "pattern_definitions", "ignore_missing",
			"ecs_compatibility", "keep_empty_captures", "trace_match", "warn_on_match":
			return true
		}
	case "redact":
		switch prop {
		case "field", "target_field", "patterns", "pattern_definitions", "prefix", "suffix",
			"ignore_missing", "ecs_compatibility", "warn_on_match", "keep_empty_captures", "trace_match":
			return true
		}
	case "fingerprint":
		switch prop {
		case "fields", "exclude_fields", "target_field", "salt", "method", "ignore_missing":
			return true
		}
	case "attachment":
		switch prop {
		case "field", "target_field", "properties", "ignore_missing", "indexed_chars",
			"indexed_chars_field", "remove_binary", "resource_name":
			return true
		}
	case "user_agent":
		switch prop {
		case "field", "target_field", "regex_file", "properties", "extract_device_type", "ignore_missing", "ecs":
			return true
		}
	case "uri_parts":
		switch prop {
		case "field", "target_field", "keep_original", "remove_if_successful", "ignore_missing":
			return true
		}
	case "registered_domain":
		switch prop {
		case "field", "target_field", "ignore_missing", "ignore_unsupported":
			return true
		}
	case "geoip":
		switch prop {
		case "field", "target_field", "database_file", "properties", "ignore_missing",
			"first_only", "download_database_on_node":
			return true
		}
	case "enrich":
		switch prop {
		case "policy_name", "policy_type", "match_field", "enrich_fields", "field", "target_field", "max_matches", "ignore_missing", "override", "shape_relation", "entries":
			return true
		}
	case "foreach":
		switch prop {
		case "field", "processor", "processors", "ignore_missing":
			return true
		}
	case "script":
		switch prop {
		case "lang", "id", "source", "inline", "params", "options":
			return true
		}
	case "inference":
		switch prop {
		case "model_id", "target_field", "field_map", "inference_config", "ignore_missing":
			return true
		}
	case "set_security_user":
		switch prop {
		case "field", "properties", "ignore_missing":
			return true
		}
	case "circle":
		switch prop {
		case "field", "target_field", "error_distance", "shape_type", "ignore_missing":
			return true
		}
	case "geo_grid":
		switch prop {
		case "field", "tile_type", "target_format", "target_field", "parent_field",
			"children_field", "non_children_field", "precision_field", "ignore_missing":
			return true
		}
	case "reroute":
		switch prop {
		case "destination", "dataset", "namespace", "ignore_missing", "remove_fields":
			return true
		}
	case "community_id":
		switch prop {
		case "source_ip", "source_port", "destination_ip", "destination_port",
			"iana_number", "icmp_type", "icmp_code", "transport", "target_field",
			"seed", "use_base64", "ignore_missing":
			return true
		}
	case "network_direction":
		switch prop {
		case "source_ip", "destination_ip", "target_field", "internal_networks",
			"internal_networks_field", "ignore_missing":
			return true
		}
	}
	return false
}

func validateCommonIngestProcessorOptionsRound60(procType, effTag string, m map[string]any) error {
	for _, sKey := range []string{"tag", "description", "if"} {
		if rawV, exists := m[sKey]; exists && rawV != nil {
			if _, ok := rawV.(string); !ok {
				return &ingestConfigErrorRound60{
					errType:  "parse_exception",
					reason:   fmt.Sprintf("[%s] property isn't a string, but of type [%T]", sKey, rawV),
					procType: procType,
					procTag:  effTag,
					propName: sKey,
				}
			}
		}
	}
	if rawIF, exists := m["ignore_failure"]; exists && rawIF != nil {
		if _, ok := rawIF.(bool); !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[ignore_failure] property isn't a boolean, but of type [%T]", rawIF),
				procType: procType,
				procTag:  effTag,
				propName: "ignore_failure",
			}
		}
	}
	return nil
}

func validateIngestPipelineProcessors(procs []any) error {
	for _, p := range procs {
		pm, ok := p.(map[string]any)
		if !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "processor must be a map",
				propName: "processors",
			}
		}
		outerTag, _ := pm["tag"].(string)
		var detectedProcType string
		procCount := 0
		for k := range pm {
			switch k {
			case "tag", "ignore_failure", "on_failure", "if", "description":
				continue
			default:
				procCount++
				detectedProcType = k
			}
		}
		if procCount == 0 {
			return &ingestConfigErrorRound60{
				errType: "parse_exception",
				reason:  "processor doesn't specify type",
				procTag: outerTag,
			}
		}
		if procCount > 1 {
			return &ingestConfigErrorRound60{
				errType: "parse_exception",
				reason:  "processor cannot specify more than one type",
				procTag: outerTag,
			}
		}
		if !isSupportedIngestProcessorType(detectedProcType) {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("No processor type exists with name [%s]", detectedProcType),
				procType: detectedProcType,
				procTag:  outerTag,
			}
		}
		specMap, ok := pm[detectedProcType].(map[string]any)
		if !ok || specMap == nil {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[%s] property isn't a map", detectedProcType),
				procType: detectedProcType,
				procTag:  outerTag,
			}
		}
		effTag := outerTag
		if innerTag, okT := specMap["tag"].(string); okT && innerTag != "" {
			effTag = innerTag
		}
		if err := validateCommonIngestProcessorOptionsRound60(detectedProcType, effTag, pm); err != nil {
			return err
		}
		if err := validateCommonIngestProcessorOptionsRound60(detectedProcType, effTag, specMap); err != nil {
			return err
		}
		if rawTopOnFail, hasTopOnFail := pm["on_failure"]; hasTopOnFail {
			topOnFail, ok := rawTopOnFail.([]any)
			if !ok {
				return &ingestConfigErrorRound60{
					errType:  "parse_exception",
					reason:   "[on_failure] property isn't a list",
					procType: detectedProcType,
					procTag:  effTag,
					propName: "on_failure",
				}
			}
			if len(topOnFail) == 0 {
				return &ingestConfigErrorRound60{
					errType:  "parse_exception",
					reason:   "[on_failure] processors list cannot be empty",
					procType: detectedProcType,
					procTag:  effTag,
					propName: "on_failure",
				}
			}
			if err := validateIngestPipelineProcessors(topOnFail); err != nil {
				return err
			}
		}
		var unknownProps []string
		for k := range specMap {
			if !isAllowedIngestProcessorPropertyRound60(detectedProcType, k) {
				unknownProps = append(unknownProps, k)
			}
		}
		if len(unknownProps) > 0 {
			sort.Strings(unknownProps)
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[%s] property [%s] isn't a configuration property", detectedProcType, unknownProps[0]),
				procType: detectedProcType,
				procTag:  effTag,
				propName: unknownProps[0],
			}
		}

		for procType, rawSpec := range pm {
			switch procType {
			case "tag", "ignore_failure", "on_failure", "if", "description":
				continue
			}
			specMap, _ := rawSpec.(map[string]any)
			reqStr := func(prop string) (string, error) {
				val, ok := specMap[prop].(string)
				if !ok || strings.TrimSpace(val) == "" {
					if rawVal, exists := specMap[prop]; exists && rawVal != nil {
						if _, isStr := rawVal.(string); !isStr {
							return "", &ingestConfigErrorRound60{
								errType:  "parse_exception",
								reason:   fmt.Sprintf("[%s] property isn't a string, but of type [%T]", prop, rawVal),
								procType: procType,
								procTag:  effTag,
								propName: prop,
							}
						}
					}
					return "", &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   fmt.Sprintf("[%s] required property is missing", prop),
						procType: procType,
						procTag:  effTag,
						propName: prop,
					}
				}
				return val, nil
			}
			for _, tplProp := range []string{"value", "field", "target_field", "index"} {
				if rawTplVal, hasTplVal := specMap[tplProp]; hasTplVal && rawTplVal != nil {
					if err := validateIngestMustacheValueR65(rawTplVal); err != nil {
						return &ingestConfigErrorRound60{
							errType:  "script_exception",
							reason:   err.Error(),
							procType: procType,
							procTag:  effTag,
							propName: tplProp,
						}
					}
				}
			}
			var procValidationErr error
			switch procType {
			case "set":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				_, hasSetVal := specMap["value"]
				_, hasSetCopy := specMap["copy_from"]
				if !hasSetVal && !hasSetCopy {
					return &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   "[value] required property is missing",
						procType: procType,
						procTag:  effTag,
						propName: "value",
					}
				}
				procValidationErr = validateIngestSetSpecRound59(specMap)
			case "default", "append":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if _, hasVal := specMap["value"]; !hasVal {
					return &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   "[value] required property is missing",
						procType: procType,
						procTag:  effTag,
						propName: "value",
					}
				}
			case "remove":
				isValidFieldOrSlice := func(raw any) bool {
					switch fv := raw.(type) {
					case string:
						return strings.TrimSpace(fv) != ""
					case []any:
						if len(fv) == 0 {
							return false
						}
						for _, el := range fv {
							if s, ok := el.(string); !ok || strings.TrimSpace(s) == "" {
								return false
							}
						}
						return true
					default:
						return false
					}
				}
				rawField, hasField := specMap["field"]
				rawKeep, hasKeep := specMap["keep"]
				if (!hasField || rawField == nil) && (!hasKeep || rawKeep == nil) {
					return wrapIngestProcErrRound60(procType, effTag, "field", fmt.Errorf("[field] required property is missing"))
				}
				if hasField && rawField != nil && !isValidFieldOrSlice(rawField) {
					return wrapIngestProcErrRound60(procType, effTag, "field", fmt.Errorf("[field] required property is missing"))
				}
				if hasKeep && rawKeep != nil && !isValidFieldOrSlice(rawKeep) {
					return wrapIngestProcErrRound60(procType, effTag, "keep", fmt.Errorf("[keep] required property is invalid"))
				}
			case "rename", "copy":
				f, err := reqStr("field")
				if err != nil {
					return err
				}
				tf, err := reqStr("target_field")
				if err != nil {
					return err
				}
				if err := validateIngestRenameOrCopySpecRound59(procType, specMap); err != nil {
					return wrapIngestProcErrRound60(procType, effTag, "", err)
				}
				if f == tf && pm["on_failure"] == nil && specMap["on_failure"] == nil {
					return wrapIngestProcErrRound60(procType, effTag, "target_field", fmt.Errorf("illegal_argument_exception: source and target_field are the same: [%s]", f))
				}
			case "lowercase", "uppercase", "trim", "bytes", "html_strip", "dot_expander",
				"urlencode", "url_encode", "URLEncode", "urldecode", "url_decode", "URLDecode",
				"compact", "dedup", "dedupe", "attachment", "user_agent", "uri_parts",
				"registered_domain", "geoip", "set_security_user":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if rawIM, hasIM := specMap["ignore_missing"]; hasIM && rawIM != nil {
					if _, ok := rawIM.(bool); !ok {
						return wrapIngestProcErrRound60(procType, effTag, "ignore_missing", fmt.Errorf("[ignore_missing] property isn't a boolean"))
					}
				}
			case "sort":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if rawOrd, hasOrd := specMap["order"]; hasOrd && rawOrd != nil {
					ordStr, ok := rawOrd.(string)
					if !ok || (!strings.EqualFold(ordStr, "asc") && !strings.EqualFold(ordStr, "desc")) {
						return wrapIngestProcErrRound60(procType, effTag, "order", fmt.Errorf("illegal_argument_exception: sort order [%v] is invalid, must be [asc] or [desc]", rawOrd))
					}
				}
			case "split":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				sep, ok := specMap["separator"].(string)
				if !ok || sep == "" {
					return wrapIngestProcErrRound60(procType, effTag, "separator", fmt.Errorf("[separator] required property is missing"))
				}
				if sep != "|" && sep != "." && !strings.Contains(sep, "{{") {
					if _, err := compileIngestJavaRegex(sep); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "separator", fmt.Errorf("illegal_argument_exception: invalid separator [%s]: %v", sep, err))
					}
				}
				if rawPT, hasPT := specMap["preserve_trailing"]; hasPT && rawPT != nil {
					if _, ok := rawPT.(bool); !ok {
						return wrapIngestProcErrRound60(procType, effTag, "preserve_trailing", fmt.Errorf("[preserve_trailing] property isn't a boolean"))
					}
				}
			case "join":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if _, ok := specMap["separator"].(string); !ok {
					return wrapIngestProcErrRound60(procType, effTag, "separator", fmt.Errorf("[separator] required property is missing"))
				}
			case "convert":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				convType, err := reqStr("type")
				if err != nil {
					return err
				}
				switch strings.ToLower(strings.TrimSpace(convType)) {
				case "integer", "int", "long", "short", "byte", "unsigned_long",
					"float", "double", "half_float", "scaled_float", "string",
					"boolean", "bool", "ip", "auto":
				default:
					return wrapIngestProcErrRound60(procType, effTag, "type", fmt.Errorf("illegal_argument_exception: type [%s] not supported", convType))
				}
			case "gsub":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				pat, err := reqStr("pattern")
				if err != nil {
					return err
				}
				if _, ok := specMap["replacement"].(string); !ok {
					return wrapIngestProcErrRound60(procType, effTag, "replacement", fmt.Errorf("[replacement] required property is missing"))
				}
				if !strings.Contains(pat, "{{") {
					if _, err := compileIngestJavaRegex(pat); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "pattern", fmt.Errorf("illegal_argument_exception: invalid pattern [%s]: %v", pat, err))
					}
				}
			case "json":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				for _, bKey := range []string{"add_to_root", "allow_duplicate_keys", "strict_json_parsing", "ignore_missing"} {
					if rawB, hasB := specMap[bKey]; hasB && rawB != nil {
						if _, ok := rawB.(bool); !ok {
							return wrapIngestProcErrRound60(procType, effTag, bKey, fmt.Errorf("[%s] property isn't a boolean", bKey))
						}
					}
				}
				addToRoot, _ := specMap["add_to_root"].(bool)
				tf, _ := specMap["target_field"].(string)
				if addToRoot && strings.TrimSpace(tf) != "" {
					return wrapIngestProcErrRound60(procType, effTag, "target_field", fmt.Errorf("cannot specify both [target_field] and [add_to_root]"))
				}
				if rawStrat, hasStrat := specMap["add_to_root_conflict_strategy"]; hasStrat && rawStrat != nil {
					if !addToRoot {
						return wrapIngestProcErrRound60(procType, effTag, "add_to_root_conflict_strategy", fmt.Errorf("illegal_argument_exception: cannot specify [add_to_root_conflict_strategy] when [add_to_root] is false"))
					}
					stratStr, ok := rawStrat.(string)
					if !ok || (stratStr != "replace" && stratStr != "merge") {
						return wrapIngestProcErrRound60(procType, effTag, "add_to_root_conflict_strategy", fmt.Errorf("illegal_argument_exception: [add_to_root_conflict_strategy] must be [replace] or [merge], got [%v]", rawStrat))
					}
				}
			case "kv":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				fs, okFS := specMap["field_split"].(string)
				if !okFS || fs == "" {
					return wrapIngestProcErrRound60(procType, effTag, "field_split", fmt.Errorf("[field_split] required property is missing"))
				}
				vs, okVS := specMap["value_split"].(string)
				if !okVS || vs == "" {
					return wrapIngestProcErrRound60(procType, effTag, "value_split", fmt.Errorf("[value_split] required property is missing"))
				}
				if fs != "|" && fs != "." && fs != " " && fs != "," && fs != ";" && fs != "&" && !strings.Contains(fs, "{{") {
					if _, err := compileIngestJavaRegex(fs); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "field_split", fmt.Errorf("illegal_argument_exception: invalid field_split [%s]: %v", fs, err))
					}
				}
				if vs != "=" && vs != ":" && vs != "|" && vs != "." && !strings.Contains(vs, "{{") {
					if _, err := compileIngestJavaRegex(vs); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "value_split", fmt.Errorf("illegal_argument_exception: invalid value_split [%s]: %v", vs, err))
					}
				}
				rawInc, hasInc := specMap["include_keys"]
				rawExc, hasExc := specMap["exclude_keys"]
				if hasInc && rawInc != nil && hasExc && rawExc != nil {
					return wrapIngestProcErrRound60(procType, effTag, "exclude_keys", fmt.Errorf("illegal_argument_exception: cannot specify both [include_keys] and [exclude_keys]"))
				}
				if hasInc && rawInc != nil {
					incArr, ok := rawInc.([]any)
					if !ok {
						return wrapIngestProcErrRound60(procType, effTag, "include_keys", fmt.Errorf("illegal_argument_exception: [include_keys] must be a list of strings"))
					}
					for _, el := range incArr {
						if s, ok := el.(string); !ok || s == "" {
							return wrapIngestProcErrRound60(procType, effTag, "include_keys", fmt.Errorf("illegal_argument_exception: [include_keys] must contain only non-empty strings"))
						}
					}
				}
				if hasExc && rawExc != nil {
					excArr, ok := rawExc.([]any)
					if !ok {
						return wrapIngestProcErrRound60(procType, effTag, "exclude_keys", fmt.Errorf("illegal_argument_exception: [exclude_keys] must be a list of strings"))
					}
					for _, el := range excArr {
						if s, ok := el.(string); !ok || s == "" {
							return wrapIngestProcErrRound60(procType, effTag, "exclude_keys", fmt.Errorf("illegal_argument_exception: [exclude_keys] must contain only non-empty strings"))
						}
					}
				}
				if rawTK, hasTK := specMap["transform_key"]; hasTK && rawTK != nil {
					tkStr, ok := rawTK.(string)
					if !ok || (tkStr != "lowercase" && tkStr != "uppercase") {
						return wrapIngestProcErrRound60(procType, effTag, "transform_key", fmt.Errorf("illegal_argument_exception: [transform_key] must be [lowercase] or [uppercase], got [%v]", rawTK))
					}
				}
			case "csv":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				tfs, ok := specMap["target_fields"].([]any)
				if !ok || len(tfs) == 0 {
					return wrapIngestProcErrRound60(procType, effTag, "target_fields", fmt.Errorf("[target_fields] required property is missing"))
				}
				seenTF := make(map[string]bool, len(tfs))
				for _, tfAny := range tfs {
					tfStr, ok := tfAny.(string)
					if !ok || strings.TrimSpace(tfStr) == "" {
						return wrapIngestProcErrRound60(procType, effTag, "target_fields", fmt.Errorf("illegal_argument_exception: [target_fields] must contain only non-empty strings"))
					}
					if seenTF[tfStr] {
						return wrapIngestProcErrRound60(procType, effTag, "target_fields", fmt.Errorf("illegal_argument_exception: duplicate target_field [%s] in csv processor", tfStr))
					}
					seenTF[tfStr] = true
				}
				effSep := ","
				if rawSep, hasSep := specMap["separator"]; hasSep && rawSep != nil {
					sep, ok := rawSep.(string)
					if !ok || utf8.RuneCountInString(sep) != 1 {
						return wrapIngestProcErrRound60(procType, effTag, "separator", fmt.Errorf("illegal_argument_exception: separator must be a single character"))
					}
					effSep = sep
				}
				effQuote := `"`
				if rawQ, hasQ := specMap["quote"]; hasQ && rawQ != nil {
					q, ok := rawQ.(string)
					if !ok || utf8.RuneCountInString(q) != 1 {
						return wrapIngestProcErrRound60(procType, effTag, "quote", fmt.Errorf("illegal_argument_exception: quote must be a single character"))
					}
					effQuote = q
				}
				if effSep == effQuote {
					return wrapIngestProcErrRound60(procType, effTag, "quote", fmt.Errorf("illegal_argument_exception: separator and quote character cannot be the same [%s]", effSep))
				}
			case "date":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				fmts, ok := specMap["formats"].([]any)
				if !ok || len(fmts) == 0 {
					return wrapIngestProcErrRound60(procType, effTag, "formats", fmt.Errorf("[formats] required property is missing"))
				}
				for _, fAny := range fmts {
					fStr, ok := fAny.(string)
					if !ok || strings.TrimSpace(fStr) == "" {
						return wrapIngestProcErrRound60(procType, effTag, "formats", fmt.Errorf("illegal_argument_exception: [formats] must contain only non-empty strings"))
					}
					if !strings.Contains(fStr, "{{") {
						if err := validateESDateFormatPatternRound59(fStr); err != nil {
							return wrapIngestProcErrRound60(procType, effTag, "formats", err)
						}
					}
				}
				if tz, ok := specMap["timezone"].(string); ok && tz != "" && !strings.Contains(tz, "{{") {
					if _, err := parseIngestTimezone(tz); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "timezone", err)
					}
				}
				procValidationErr = validateIngestDateCommonOptionsRound59(specMap, "output_format")
			case "date_index_name":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				rounding, err := reqStr("date_rounding")
				if err != nil {
					return err
				}
				switch rounding {
				case "y", "M", "w", "d", "h", "m", "s":
				default:
					return wrapIngestProcErrRound60(procType, effTag, "date_rounding", fmt.Errorf("invalid date rounding [%s], valid values are [y, M, w, d, h, m, s]", rounding))
				}
				for _, fmtKey := range []string{"date_formats", "formats"} {
					if rawDF, hasDF := specMap[fmtKey]; hasDF && rawDF != nil {
						dfArr, ok := rawDF.([]any)
						if !ok || len(dfArr) == 0 {
							return wrapIngestProcErrRound60(procType, effTag, fmtKey, fmt.Errorf("illegal_argument_exception: [%s] must be a non-empty list of strings", fmtKey))
						}
						for _, fAny := range dfArr {
							fStr, ok := fAny.(string)
							if !ok || strings.TrimSpace(fStr) == "" {
								return wrapIngestProcErrRound60(procType, effTag, fmtKey, fmt.Errorf("illegal_argument_exception: [%s] must contain only non-empty strings", fmtKey))
							}
							if !strings.Contains(fStr, "{{") {
								if err := validateESDateFormatPatternRound59(fStr); err != nil {
									return wrapIngestProcErrRound60(procType, effTag, fmtKey, err)
								}
							}
						}
					}
				}
				if tz, ok := specMap["timezone"].(string); ok && tz != "" && !strings.Contains(tz, "{{") {
					if _, err := parseIngestTimezone(tz); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "timezone", err)
					}
				}
				procValidationErr = validateIngestDateCommonOptionsRound59(specMap, "index_name_format")
			case "dissect":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				pat, err := reqStr("pattern")
				if err != nil {
					return err
				}
				if err := validateDissectPatternGrammar(pat); err != nil {
					return wrapIngestProcErrRound60(procType, effTag, "pattern", err)
				}
				if rawSep, hasSep := specMap["append_separator"]; hasSep && rawSep != nil {
					if _, ok := rawSep.(string); !ok {
						return wrapIngestProcErrRound60(procType, effTag, "append_separator", fmt.Errorf("illegal_argument_exception: [append_separator] must be a string"))
					}
				}
			case "grok", "redact":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				pats, ok := specMap["patterns"].([]any)
				if !ok || len(pats) == 0 {
					return wrapIngestProcErrRound60(procType, effTag, "patterns", fmt.Errorf("[patterns] required property is missing"))
				}
				effectiveDefs, defsErr := buildEffectiveGrokDefs(procType, specMap)
				if defsErr != nil {
					return wrapIngestProcErrRound60(procType, effTag, "", defsErr)
				}
				for _, patAny := range pats {
					patStr, ok := patAny.(string)
					if !ok || patStr == "" {
						return wrapIngestProcErrRound60(procType, effTag, "patterns", fmt.Errorf("illegal_argument_exception: pattern must be a non-empty string"))
					}
					if _, _, _, err := compileGrokRegex(patStr, effectiveDefs); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "patterns", fmt.Errorf("illegal_argument_exception: %v", err))
					}
				}
			case "fingerprint":
				rawFields, hasFields := specMap["fields"]
				rawExcl, hasExcl := specMap["exclude_fields"]
				var fieldsAny, exclAny []any
				if hasFields && rawFields != nil {
					var ok bool
					fieldsAny, ok = rawFields.([]any)
					if !ok || len(fieldsAny) == 0 {
						return wrapIngestProcErrRound60(procType, effTag, "fields", fmt.Errorf("illegal_argument_exception: [fields] must not be empty"))
					}
					for _, el := range fieldsAny {
						if s, ok := el.(string); !ok || strings.TrimSpace(s) == "" {
							return wrapIngestProcErrRound60(procType, effTag, "fields", fmt.Errorf("illegal_argument_exception: [fields] must contain only non-empty strings"))
						}
					}
				}
				if hasExcl && rawExcl != nil {
					var ok bool
					exclAny, ok = rawExcl.([]any)
					if !ok {
						return wrapIngestProcErrRound60(procType, effTag, "exclude_fields", fmt.Errorf("illegal_argument_exception: [exclude_fields] must be a list of strings"))
					}
					for _, el := range exclAny {
						if s, ok := el.(string); !ok || strings.TrimSpace(s) == "" {
							return wrapIngestProcErrRound60(procType, effTag, "exclude_fields", fmt.Errorf("illegal_argument_exception: [exclude_fields] must contain only non-empty strings"))
						}
					}
				}
				if (hasFields && rawFields != nil && hasExcl && rawExcl != nil) && (len(fieldsAny) > 0 || len(exclAny) > 0) {
					return wrapIngestProcErrRound60(procType, effTag, "exclude_fields", fmt.Errorf("cannot specify both [fields] and [exclude_fields]"))
				}
				if rawMethod, ok := specMap["method"].(string); ok && strings.TrimSpace(rawMethod) != "" {
					normMethod := normalizeFingerprintMethod(rawMethod)
					switch normMethod {
					case "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "MURMUR3":
					default:
						return wrapIngestProcErrRound60(procType, effTag, "method", fmt.Errorf("illegal_argument_exception: unsupported fingerprint method [%s]", rawMethod))
					}
				}
			case "fail":
				if _, ok := specMap["message"].(string); !ok {
					return wrapIngestProcErrRound60(procType, effTag, "message", fmt.Errorf("[message] required property is missing"))
				}
			case "pipeline":
				if _, err := reqStr("name"); err != nil {
					return err
				}
			case "script":
				src, _ := specMap["source"].(string)
				inl, _ := specMap["inline"].(string)
				id, _ := specMap["id"].(string)
				if strings.TrimSpace(src) == "" && strings.TrimSpace(inl) == "" && strings.TrimSpace(id) == "" {
					return wrapIngestProcErrRound60(procType, effTag, "source", fmt.Errorf("must specify either [source] or [id]"))
				}
				langStr, _ := specMap["lang"].(string)
				langStr = strings.ToLower(strings.TrimSpace(langStr))
				effSrc := src
				if strings.TrimSpace(effSrc) == "" {
					effSrc = inl
				}
				if strings.TrimSpace(effSrc) != "" && (langStr == "" || langStr == "painless") {
					if err := painless.CompileValidate(rewriteIngestCtxReferencesWithOp(effSrc, true)); err != nil {
						return &ingestConfigErrorRound60{
							errType:  "script_exception",
							reason:   "compile error",
							procType: procType,
							procTag:  effTag,
							propName: "source",
						}
					}
				}
			case "enrich":
				if _, err := reqStr("policy_name"); err != nil {
					return err
				}
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if _, err := reqStr("target_field"); err != nil {
					return err
				}
				if rawMM, hasMM := specMap["max_matches"]; hasMM && rawMM != nil {
					mm, ok := toInt64(rawMM)
					if !ok || mm < 1 || mm > 128 {
						return wrapIngestProcErrRound60(procType, effTag, "max_matches", fmt.Errorf("[max_matches] must be between 1 and 128"))
					}
				}
				if rawSR, hasSR := specMap["shape_relation"]; hasSR && rawSR != nil {
					srStr, ok := rawSR.(string)
					if !ok {
						return wrapIngestProcErrRound60(procType, effTag, "shape_relation", fmt.Errorf("illegal_argument_exception: [shape_relation] must be a string"))
					}
					if err := validateEnrichShapeRelationRound59(srStr); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "shape_relation", err)
					}
				}
			case "foreach":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				subProc, hasSubProc := specMap["processor"].(map[string]any)
				subProcs, hasSubProcs := specMap["processors"].([]any)
				if (!hasSubProc || subProc == nil) && (!hasSubProcs || len(subProcs) == 0) {
					return wrapIngestProcErrRound60(procType, effTag, "processor", fmt.Errorf("[processor] required property is missing"))
				}
				if hasSubProc && subProc != nil {
					if err := validateIngestPipelineProcessors([]any{subProc}); err != nil {
						return err
					}
				}
				if hasSubProcs {
					if err := validateIngestPipelineProcessors(subProcs); err != nil {
						return err
					}
				}
			case "inference":
				if _, err := reqStr("model_id"); err != nil {
					return err
				}
			case "circle":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				rawED, hasED := specMap["error_distance"]
				if !hasED || rawED == nil {
					return wrapIngestProcErrRound60(procType, effTag, "error_distance", fmt.Errorf("[error_distance] required property is missing"))
				}
				edVal, ok := toFloat64(rawED)
				if !ok || edVal <= 0 {
					return wrapIngestProcErrRound60(procType, effTag, "error_distance", fmt.Errorf("illegal_argument_exception: [error_distance] must be a positive number"))
				}
				st, err := reqStr("shape_type")
				if err != nil {
					return err
				}
				if st != "geo_shape" && st != "shape" {
					return wrapIngestProcErrRound60(procType, effTag, "shape_type", fmt.Errorf("illegal_argument_exception: invalid shape_type [%s], must be [geo_shape] or [shape]", st))
				}
			case "geo_grid":
				if err := ValidateGeoGridProcessorR64(specMap); err != nil {
					return wrapIngestProcErrRound60(procType, effTag, "", err)
				}
			case "terminate":
				// Optional if/tag/description/ignore_failure/on_failure
			case "reroute":
				rawDest, hasDest := specMap["destination"]
				rawDS, hasDS := specMap["dataset"]
				rawNS, hasNS := specMap["namespace"]
				if hasDest && rawDest != nil {
					destStr, ok := rawDest.(string)
					if !ok || strings.TrimSpace(destStr) == "" {
						return wrapIngestProcErrRound60(procType, effTag, "destination", fmt.Errorf("illegal_argument_exception: [destination] must be a non-empty string"))
					}
					if (hasDS && rawDS != nil) || (hasNS && rawNS != nil) {
						return wrapIngestProcErrRound60(procType, effTag, "destination", fmt.Errorf("illegal_argument_exception: cannot specify both [destination] and [dataset]/[namespace]"))
					}
				}
				validateReroutePartSpec := func(propName string, raw any) error {
					switch v := raw.(type) {
					case string:
						if !strings.Contains(v, "{{") && strings.Contains(v, "-") {
							return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] cannot contain '-'", propName))
						}
					case []any:
						if len(v) == 0 {
							return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] cannot be an empty list", propName))
						}
						for _, item := range v {
							sItem, ok := item.(string)
							if !ok || strings.TrimSpace(sItem) == "" {
								return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] entries must be non-empty strings", propName))
							}
							if !strings.Contains(sItem, "{{") && strings.Contains(sItem, "-") {
								return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] cannot contain '-'", propName))
							}
						}
					default:
						return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] must be a string or list of strings", propName))
					}
					return nil
				}
				if hasDS && rawDS != nil {
					if err := validateReroutePartSpec("dataset", rawDS); err != nil {
						return err
					}
				}
				if hasNS && rawNS != nil {
					if err := validateReroutePartSpec("namespace", rawNS); err != nil {
						return err
					}
				}
				for _, bKey := range []string{"ignore_missing", "remove_fields"} {
					if rawB, hasB := specMap[bKey]; hasB && rawB != nil {
						if _, ok := rawB.(bool); !ok {
							return wrapIngestProcErrRound60(procType, effTag, bKey, fmt.Errorf("illegal_argument_exception: [%s] must be a boolean", bKey))
						}
					}
				}
			case "community_id":
				if rawSeed, hasSeed := specMap["seed"]; hasSeed && rawSeed != nil {
					var seedInt int64
					validSeed := false
					switch sv := rawSeed.(type) {
					case int:
						seedInt = int64(sv)
						validSeed = true
					case int64:
						seedInt = sv
						validSeed = true
					case float64:
						if sv == math.Trunc(sv) {
							seedInt = int64(sv)
							validSeed = true
						}
					case json.Number:
						if iv, err := sv.Int64(); err == nil {
							seedInt = iv
							validSeed = true
						}
					}
					if !validSeed || seedInt < 0 || seedInt > 65535 {
						return wrapIngestProcErrRound60(procType, effTag, "seed", fmt.Errorf("illegal_argument_exception: [seed] must be an integer between 0 and 65535, got [%v]", rawSeed))
					}
				}
			case "network_direction":
				if rawNets, hasNets := specMap["internal_networks"]; hasNets && rawNets != nil {
					netsArr, ok := rawNets.([]any)
					if !ok || len(netsArr) == 0 {
						return wrapIngestProcErrRound60(procType, effTag, "internal_networks", fmt.Errorf("illegal_argument_exception: [internal_networks] must be a non-empty list of network ranges or CIDRs"))
					}
					for _, el := range netsArr {
						ns, ok := el.(string)
						if !ok || strings.TrimSpace(ns) == "" {
							return wrapIngestProcErrRound60(procType, effTag, "internal_networks", fmt.Errorf("illegal_argument_exception: [internal_networks] entries must be non-empty strings"))
						}
						norm := strings.ToLower(strings.TrimSpace(ns))
						switch norm {
						case "private", "loopback", "link_local", "multicast", "unspecified",
							"iana_private", "rfc1918", "rfc6598", "carrier_grade_nat":
						default:
							if strings.Contains(norm, "{{") {
								continue
							}
							if _, cidr, err := net.ParseCIDR(norm); err == nil && cidr != nil {
								continue
							}
							if ip := net.ParseIP(norm); ip != nil {
								continue
							}
							return wrapIngestProcErrRound60(procType, effTag, "internal_networks", fmt.Errorf("illegal_argument_exception: invalid network range or CIDR [%s] in [internal_networks]", ns))
						}
					}
				}
			}
			if procValidationErr != nil {
				return wrapIngestProcErrRound60(procType, effTag, "", procValidationErr)
			}
			if rawOnFail, hasOnFail := specMap["on_failure"]; hasOnFail {
				onFail, ok := rawOnFail.([]any)
				if !ok {
					return &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   "[on_failure] property isn't a list",
						procType: procType,
						procTag:  effTag,
						propName: "on_failure",
					}
				}
				if len(onFail) == 0 {
					return &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   "[on_failure] processors list cannot be empty",
						procType: procType,
						procTag:  effTag,
						propName: "on_failure",
					}
				}
				if err := validateIngestPipelineProcessors(onFail); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateIngestPipelineSpecWithIDRound60(id string, body map[string]any) error {
	dispID := strings.TrimSpace(id)
	if dispID == "" {
		dispID = "_simulate_pipeline"
	}
	var unknownKeys []string
	for k := range body {
		switch k {
		case "description", "processors", "on_failure", "version", "_meta", "deprecated":
		default:
			unknownKeys = append(unknownKeys, k)
		}
	}
	if len(unknownKeys) > 0 {
		sort.Strings(unknownKeys)
		return &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   fmt.Sprintf("pipeline [%s] doesn't support one or more provided configuration parameters [%s]", dispID, strings.Join(unknownKeys, ", ")),
			propName: unknownKeys[0],
		}
	}
	if rawDesc, hasDesc := body["description"]; hasDesc && rawDesc != nil {
		if _, ok := rawDesc.(string); !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[description] property isn't a string, but of type [%T]", rawDesc),
				propName: "description",
			}
		}
	}
	if rawVer, hasVer := body["version"]; hasVer && rawVer != nil {
		if _, ok := toInt64(rawVer); !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[version] property isn't an integer, but of type [%T]", rawVer),
				propName: "version",
			}
		}
	}
	rawProcs, hasProcs := body["processors"]
	if !hasProcs {
		return &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[processors] required property is missing",
			propName: "processors",
		}
	}
	procs, ok := rawProcs.([]any)
	if !ok {
		return &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[processors] property isn't a list",
			propName: "processors",
		}
	}
	if err := validateIngestPipelineProcessors(procs); err != nil {
		return err
	}
	if rawOnFail, hasOnFail := body["on_failure"]; hasOnFail {
		onFail, ok := rawOnFail.([]any)
		if !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[on_failure] property isn't a list",
				propName: "on_failure",
			}
		}
		if len(onFail) == 0 {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("pipeline [%s] cannot have an empty on_failure option defined", dispID),
				propName: "on_failure",
			}
		}
		if err := validateIngestPipelineProcessors(onFail); err != nil {
			return err
		}
	}
	return nil
}

func ingestSpecValidationErrorType(err error) string {
	if err != nil {
		if ce, ok := err.(*ingestConfigErrorRound60); ok && ce.errType != "" {
			return ce.errType
		}
		msg := err.Error()
		if strings.Contains(msg, "illegal_state_exception") || strings.Contains(msg, "Cycle detected for pipeline:") {
			return "illegal_state_exception"
		}
		if strings.Contains(msg, "must be between") || strings.Contains(msg, "invalid date rounding") || strings.Contains(msg, "illegal_argument_exception") {
			return "illegal_argument_exception"
		}
	}
	return "parse_exception"
}

func ingestErrorType(err error) string {
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "illegal_state_exception") || strings.Contains(msg, "Cycle detected for pipeline:") || strings.Contains(msg, "Pipeline processor configured for non-existent pipeline") {
			return "illegal_state_exception"
		}
		if strings.Contains(msg, "does not exist") || strings.Contains(msg, "doesn't exist") || strings.Contains(msg, "not present as part of path") || strings.Contains(msg, "must be between") || strings.Contains(msg, "illegal_argument_exception") {
			return "illegal_argument_exception"
		}
	}
	return "ingest_processor_exception"
}

func appendUniqueExecutedPipeline(ingestMeta map[string]any, pipelineID string) map[string]any {
	if pipelineID == "" || pipelineID == "_none" {
		return ingestMeta
	}
	if ingestMeta == nil {
		ingestMeta = make(map[string]any)
	}
	list, _ := ingestMeta["__executed_pipelines"].([]string)
	list = append(list, pipelineID)
	ingestMeta["__executed_pipelines"] = list
	return ingestMeta
}

func extractExecutedPipelines(ingestMeta map[string]any) []string {
	if ingestMeta == nil {
		return nil
	}
	list, _ := ingestMeta["__executed_pipelines"].([]string)
	if len(list) == 0 {
		return nil
	}
	return append([]string(nil), list...)
}

func (s *Server) applyIngestPipelineForWriteWithRoutingAndIngestMeta(pipelineID, indexName, docID, initialRouting string, raw json.RawMessage, initialIngestMeta map[string]any) (json.RawMessage, string, string, string, bool, map[string]any, error) {
	if pipelineID == "" || pipelineID == "_none" {
		return raw, indexName, docID, initialRouting, false, initialIngestMeta, nil
	}
	s.mu.RLock()
	pipe, ok := s.pipelines[pipelineID]
	s.mu.RUnlock()
	if !ok {
		_ = s.syncCatalogFromBackend(context.Background())
		s.mu.RLock()
		pipe, ok = s.pipelines[pipelineID]
		s.mu.RUnlock()
	}
	if !ok || pipe == nil {
		if bp, okBP := builtinAPMIngestPipelineR69(pipelineID); okBP {
			pipe, ok = bp, true
		}
	}
	if !ok || pipe == nil {
		return raw, indexName, docID, initialRouting, false, initialIngestMeta, fmt.Errorf("pipeline with id [%s] does not exist", pipelineID)
	}
	initialIngestMeta = appendUniqueExecutedPipeline(initialIngestMeta, pipelineID)
	out, outIdx, outID, _, outRouting, dropped, _, outIngestMeta, err := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(s, pipe, pipelineID, indexName, docID, initialRouting, raw, false, initialIngestMeta)
	return out, outIdx, outID, outRouting, dropped, outIngestMeta, err
}

func (s *Server) applyEffectiveAndFinalPipelinesWithRouting(indexName, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage) (json.RawMessage, string, string, string, bool, error) {
	cur, curIndex, curID, curRouting, dropped, _, err := s.applyEffectiveAndFinalPipelinesWithRoutingAndExecuted(indexName, docID, reqPipeline, defaultPipeline, initialRouting, raw)
	return cur, curIndex, curID, curRouting, dropped, err
}

func (s *Server) applyEffectiveAndFinalPipelinesWithRoutingAndExecuted(indexName, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage) (json.RawMessage, string, string, string, bool, []string, error) {
	cur, curIndex, curID, curRouting, dropped, execPipes, _, err := s.applyEffectiveAndFinalPipelinesWithMetaRound61(indexName, docID, reqPipeline, defaultPipeline, initialRouting, raw)
	return cur, curIndex, curID, curRouting, dropped, execPipes, err
}

func (s *Server) applyEffectiveAndFinalPipelinesWithMetaRound61(indexName, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage) (json.RawMessage, string, string, string, bool, []string, map[string]any, error) {
	return s.applyEffectiveAndFinalPipelinesWithMetaAndTypeR67(indexName, "", docID, reqPipeline, defaultPipeline, initialRouting, raw)
}

func (s *Server) applyEffectiveAndFinalPipelinesWithMetaAndTypeR67(indexName, docType, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage) (json.RawMessage, string, string, string, bool, []string, map[string]any, error) {
	return s.applyEffectiveAndFinalPipelinesWithPrincipalR70(indexName, docType, docID, reqPipeline, defaultPipeline, initialRouting, raw, nil)
}

func (s *Server) applyEffectiveAndFinalPipelinesWithPrincipalR70(indexName, docType, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage, principal *securityPrincipalR67) (json.RawMessage, string, string, string, bool, []string, map[string]any, error) {
	resolveSettingDef := func(target string) (val string, explicitNone bool) {
		if s == nil || target == "" {
			return "", false
		}
		checkSettings := func(idx string) (string, bool) {
			if cs := s.indexCustomSettings[idx]; cs != nil {
				for _, k := range []string{"default_pipeline", "index.default_pipeline"} {
					if raw, ok := cs[k].(string); ok {
						raw = strings.TrimSpace(raw)
						if raw == "_none" || raw == "none" {
							return "", true
						}
						if raw != "" {
							return raw, false
						}
					}
				}
			}
			return "", false
		}
		s.mu.RLock()
		if dp, ok := s.indexDefaultPipelines[target]; ok {
			dp = strings.TrimSpace(dp)
			s.mu.RUnlock()
			if dp == "_none" || dp == "none" {
				return "", true
			}
			if dp != "" {
				return dp, false
			}
		} else {
			if sv, expNone := checkSettings(target); sv != "" || expNone {
				s.mu.RUnlock()
				return sv, expNone
			}
			s.mu.RUnlock()
		}
		resolvedTarget := ""
		if resolved, _, wErr := s.resolveWriteIndexWithFilter(target); wErr == nil && resolved != "" && resolved != target {
			resolvedTarget = resolved
			s.mu.RLock()
			if dp, ok := s.indexDefaultPipelines[resolved]; ok {
				dp = strings.TrimSpace(dp)
				s.mu.RUnlock()
				if dp == "_none" || dp == "none" {
					return "", true
				}
				if dp != "" {
					return dp, false
				}
			} else {
				if sv, expNone := checkSettings(resolved); sv != "" || expNone {
					s.mu.RUnlock()
					return sv, expNone
				}
				s.mu.RUnlock()
			}
		}
		s.mu.RLock()
		if s.indices[target] != nil || (resolvedTarget != "" && s.indices[resolvedTarget] != nil) {
			s.mu.RUnlock()
			return "", false
		}
		_, tplDef, hasTplDef, _, _, _ := s.matchingTemplateConfigLocked(target)
		if !hasTplDef {
			if _, stTpl, _, okStack := matchingBuiltinAPMOrStackTemplateLockedR69(s, target); okStack {
				if ts := stTpl.EffectiveSettings(); len(ts) > 0 {
					if p, found := extractDefaultPipelineFromSettings(ts); found {
						tplDef = p
						hasTplDef = true
					}
				}
			}
		}
		s.mu.RUnlock()
		if hasTplDef {
			tplDef = strings.TrimSpace(tplDef)
			if tplDef == "_none" || tplDef == "none" {
				return "", true
			}
			if tplDef != "" {
				return tplDef, false
			}
		}
		return "", false
	}
	resolveDef := func(target, reqP, defP string) string {
		if s == nil {
			if reqP != "" && reqP != "_none" {
				return reqP
			}
			if defP != "" && defP != "_none" {
				return defP
			}
			return ""
		}
		eff := s.resolveEffectivePipeline(target, reqP, defP)
		if eff == "" {
			if resolved, _, wErr := s.resolveWriteIndexWithFilter(target); wErr == nil && resolved != "" && resolved != target {
				eff = s.resolveEffectivePipeline(resolved, reqP, defP)
			}
			if eff == "" {
				if resolved := s.resolveIndexName(target); resolved != "" && resolved != target {
					eff = s.resolveEffectivePipeline(resolved, reqP, defP)
				}
			}
		}
		if eff == "" && strings.TrimSpace(reqP) == "" && strings.TrimSpace(defP) == "" {
			if sv, expNone := resolveSettingDef(target); !expNone && sv != "" {
				eff = sv
			}
		}
		return eff
	}
	resolveFin := func(target string) string {
		if s == nil {
			return ""
		}
		fin := s.resolveFinalPipeline(target)
		if fin == "" {
			if resolved, _, wErr := s.resolveWriteIndexWithFilter(target); wErr == nil && resolved != "" && resolved != target {
				fin = s.resolveFinalPipeline(resolved)
			}
			if fin == "" {
				if resolved := s.resolveIndexName(target); resolved != "" && resolved != target {
					fin = s.resolveFinalPipeline(resolved)
				}
			}
		}
		return fin
	}

	var tr *serverIngestStatsTrackerRound61
	if s != nil {
		tr = s.getOrCreateIngestStatsTrackerRound61()
	}
	chainStart := time.Now()
	ranAny := false
	var firstStepEntry *ingestPipelineStatEntryRound61
	var lastFinalEntry *ingestPipelineStatEntryRound61

	runStep := func(pipeID string, isFinal bool, inRaw json.RawMessage, inIdx, inID, inRouting string, inMeta map[string]any) (json.RawMessage, string, string, string, bool, map[string]any, error) {
		var pEntry *ingestPipelineStatEntryRound61
		inBytes := int64(len(inRaw))
		if s != nil && pipeID != "" && pipeID != "_none" {
			if !ranAny {
				ranAny = true
				tr.totalCount.Add(1)
				tr.totalCurrent.Add(1)
			}
			pEntry = s.getOrInitPipelineStatEntryRound61(pipeID, nil)
			pEntry.count.Add(1)
			pEntry.current.Add(1)
			pEntry.ingestedInBytes.Add(inBytes)
			tr.totalIngestedInBytes.Add(inBytes)
			if firstStepEntry == nil {
				firstStepEntry = pEntry
				pEntry.ingestedAsFirstPipelineBytes.Add(inBytes)
				tr.totalIngestedAsFirstBytes.Add(inBytes)
			}
		}
		stepStart := time.Now()
		if docType != "" || principal != nil {
			nextMeta := make(map[string]any, len(inMeta)+2)
			for mk, mv := range inMeta {
				nextMeta[mk] = mv
			}
			if docType != "" {
				nextMeta["_doc_type"] = docType
			}
			if principal != nil {
				nextMeta["_security_principal"] = principal
			}
			inMeta = nextMeta
		}
		out, outIdx, outID, outRouting, dropped, outMeta, err := s.applyIngestPipelineForWriteWithRoutingAndIngestMeta(pipeID, inIdx, inID, inRouting, inRaw, inMeta)
		if pEntry != nil {
			pEntry.current.Add(-1)
			pEntry.timeInMillis.Add(time.Since(stepStart).Milliseconds())
			if err != nil {
				pEntry.failed.Add(1)
			} else if !dropped {
				outBytes := int64(len(out))
				pEntry.producedInBytes.Add(outBytes)
				tr.totalProducedInBytes.Add(outBytes)
				if isFinal {
					lastFinalEntry = pEntry
				}
			}
		}
		return out, outIdx, outID, outRouting, dropped, outMeta, err
	}

	finalizeChainStats := func(finalRaw json.RawMessage, dropped bool, err error) {
		if !ranAny || tr == nil {
			return
		}
		tr.totalCurrent.Add(-1)
		tr.totalTimeInMillis.Add(time.Since(chainStart).Milliseconds())
		if err != nil {
			tr.totalFailed.Add(1)
			return
		}
		if !dropped {
			finalBytes := int64(len(finalRaw))
			if firstStepEntry != nil {
				firstStepEntry.producedAsFirstPipelineBytes.Add(finalBytes)
				tr.totalProducedAsFirstBytes.Add(finalBytes)
			}
			if lastFinalEntry != nil {
				lastFinalEntry.producedAsFinalPipelineBytes.Add(finalBytes)
				tr.totalProducedAsFinalBytes.Add(finalBytes)
			}
		}
	}

	cur := raw
	curIndex := indexName
	curID := docID
	curRouting := initialRouting
	var curIngestMeta map[string]any

	effPipeline := resolveDef(curIndex, reqPipeline, defaultPipeline)
	evaledDefForIndex := curIndex
	visitedDefTargets := make(map[string]bool, 4)
	if effPipeline != "" {
		visitedDefTargets[curIndex+"\x00"+effPipeline] = true
		next, nextIdx, nextID, nextRouting, dropped, nextIngestMeta, err := runStep(effPipeline, false, cur, curIndex, curID, curRouting, nil)
		if err != nil || dropped {
			finalizeChainStats(next, dropped, err)
			return next, nextIdx, nextID, nextRouting, dropped, extractExecutedPipelines(nextIngestMeta), nextIngestMeta, err
		}
		cur = next
		if nextIdx != "" {
			curIndex = nextIdx
		}
		if nextID != "" {
			curID = nextID
		}
		curRouting = nextRouting
		curIngestMeta = nextIngestMeta
	}

	skipDefaultForExplicitNone := strings.EqualFold(strings.TrimSpace(reqPipeline), "_none") ||
		strings.EqualFold(strings.TrimSpace(reqPipeline), "none") ||
		(strings.TrimSpace(reqPipeline) == "" && (strings.EqualFold(strings.TrimSpace(defaultPipeline), "_none") || strings.EqualFold(strings.TrimSpace(defaultPipeline), "none")))
	evaledFinalForIndex := ""
	for hop := 0; hop < 16; hop++ {
		progressed := false
		for defHop := 0; defHop < 16 && curIndex != evaledDefForIndex && !skipDefaultForExplicitNone; defHop++ {
			evaledDefForIndex = curIndex
			if s != nil && curIndex != "" && s.isDataStream(curIndex) {
				_, _, _ = s.maybePerformLazyRolloverR66(context.Background(), nil, curIndex)
			}
			destDef := resolveDef(curIndex, "", "")
			visitKey := curIndex + "\x00" + destDef
			if destDef != "" && !visitedDefTargets[visitKey] {
				visitedDefTargets[visitKey] = true
				progressed = true
				next, nextIdx, nextID, nextRouting, dropped, nextIngestMeta, err := runStep(destDef, false, cur, curIndex, curID, curRouting, curIngestMeta)
				if err != nil || dropped {
					finalizeChainStats(next, dropped, err)
					return next, nextIdx, nextID, nextRouting, dropped, extractExecutedPipelines(nextIngestMeta), nextIngestMeta, err
				}
				cur = next
				if nextIdx != "" {
					curIndex = nextIdx
				}
				if nextID != "" {
					curID = nextID
				}
				curRouting = nextRouting
				curIngestMeta = nextIngestMeta
			}
		}
		if evaledFinalForIndex != curIndex {
			evaledFinalForIndex = curIndex
			if s != nil && curIndex != "" && s.isDataStream(curIndex) {
				_, _, _ = s.maybePerformLazyRolloverR66(context.Background(), nil, curIndex)
			}
			finalPipeline := resolveFin(curIndex)
			if finalPipeline != "" {
				progressed = true
				next, nextIdx, nextID, nextRouting, dropped, nextIngestMeta, err := runStep(finalPipeline, true, cur, curIndex, curID, curRouting, curIngestMeta)
				if err != nil || dropped {
					finalizeChainStats(next, dropped, err)
					return next, nextIdx, nextID, nextRouting, dropped, extractExecutedPipelines(nextIngestMeta), nextIngestMeta, err
				}
				cur = next
				if nextIdx != "" {
					curIndex = nextIdx
				}
				if nextID != "" {
					curID = nextID
				}
				curRouting = nextRouting
				curIngestMeta = nextIngestMeta
			}
		}
		if !progressed || (curIndex == evaledDefForIndex && curIndex == evaledFinalForIndex) {
			break
		}
	}

	finalizeChainStats(cur, false, nil)
	return cur, curIndex, curID, curRouting, false, extractExecutedPipelines(curIngestMeta), curIngestMeta, nil
}

func compactIngestMap(v map[string]any) map[string]any {
	out := make(map[string]any, len(v))
	for k, el := range v {
		if cEl, keep := compactIngestElement(el); keep {
			out[k] = cEl
		}
	}
	return out
}

func compactIngestSlice(v []any) []any {
	out := make([]any, 0, len(v))
	for _, el := range v {
		if cEl, keep := compactIngestElement(el); keep {
			out = append(out, cEl)
		}
	}
	return out
}

func compactIngestElement(el any) (any, bool) {
	if el == nil || el == "" {
		return nil, false
	}
	switch sub := el.(type) {
	case map[string]any:
		cm := compactIngestMap(sub)
		if len(cm) == 0 {
			return nil, false
		}
		return cm, true
	case []any:
		cs := compactIngestSlice(sub)
		if len(cs) == 0 {
			return nil, false
		}
		return cs, true
	default:
		return el, true
	}
}

func shredErrorType(err error) string {
	if err != nil && strings.HasPrefix(err.Error(), "strict_dynamic_mapping_exception:") {
		return "strict_dynamic_mapping_exception"
	}
	return "mapper_parsing_exception"
}

func validateJSONNoDuplicateKeys(input string, strict bool) error {
	dec := json.NewDecoder(strings.NewReader(input))
	dec.UseNumber()
	var checkValue func() error
	checkValue = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				seen := make(map[string]bool)
				for dec.More() {
					kt, kErr := dec.Token()
					if kErr != nil {
						return kErr
					}
					keyStr, isStr := kt.(string)
					if !isStr {
						return fmt.Errorf("expected string key in json object")
					}
					if seen[keyStr] {
						return fmt.Errorf("duplicate field '%s'", keyStr)
					}
					seen[keyStr] = true
					if vErr := checkValue(); vErr != nil {
						return vErr
					}
				}
				endTok, endErr := dec.Token()
				if endErr != nil || endTok != json.Delim('}') {
					return fmt.Errorf("malformed json object")
				}
			case '[':
				for dec.More() {
					if vErr := checkValue(); vErr != nil {
						return vErr
					}
				}
				endTok, endErr := dec.Token()
				if endErr != nil || endTok != json.Delim(']') {
					return fmt.Errorf("malformed json array")
				}
			}
		}
		return nil
	}
	if err := checkValue(); err != nil {
		return err
	}
	if strict {
		if _, err := dec.Token(); err != io.EOF {
			return fmt.Errorf("unexpected trailing token in json")
		}
	}
	return nil
}

func snapshotIngestDoc(doc map[string]any) map[string]any {
	raw, err := json.Marshal(doc)
	if err != nil {
		return map[string]any{}
	}
	var cp map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&cp)
	if im, ok := doc["__internal_ingest_orig"].(map[string]any); ok {
		if b, ok := im["_had_orig_index"].(bool); ok {
			if b {
				cp["_index"] = im["_orig_index_val"]
			} else {
				delete(cp, "_index")
			}
		}
		if b, ok := im["_had_orig_type"].(bool); ok {
			if b {
				cp["_type"] = im["_orig_type_val"]
			} else {
				delete(cp, "_type")
			}
		}
		if b, ok := im["_had_orig_id"].(bool); ok {
			if b {
				cp["_id"] = im["_orig_id_val"]
			} else {
				delete(cp, "_id")
			}
		}
		if b, ok := im["_had_orig_routing"].(bool); ok {
			if b {
				cp["_routing"] = im["_orig_routing_val"]
			} else {
				delete(cp, "_routing")
			}
		}
		if b, ok := im["_had_orig_version"].(bool); ok {
			if b {
				cp["_version"] = im["_orig_version_val"]
			} else {
				delete(cp, "_version")
			}
		}
	}
	delete(cp, "__internal_ingest_orig")
	delete(cp, "__internal_ingest_terminated")
	delete(cp, "__internal_ingest_rerouted")
	delete(cp, "_ingest")
	if cp == nil {
		cp = map[string]any{}
	}
	return cp
}

func ingestProcessorStepErrorTypeRound60(s *Server, procType string, procErr error, doc map[string]any, depth int) string {
	if procErr == nil {
		return ""
	}
	msg := procErr.Error()
	if strings.Contains(msg, "Cycle detected for pipeline:") {
		if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
			if isES8, okB := om["_is_es8_mode"].(bool); okB {
				if isES8 {
					return "graph_structure_exception"
				}
				return "illegal_state_exception"
			}
		}
		if s != nil && s.isES8Mode(nil) {
			return "graph_structure_exception"
		}
		return "illegal_state_exception"
	}
	if strings.HasPrefix(msg, "Pipeline processor configured for non-existent pipeline [") {
		if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
			if inlineSim, _ := om["_inline_sim_pipeline"].(bool); inlineSim && depth == 0 {
				return "illegal_argument_exception"
			}
		}
		return "illegal_state_exception"
	}
	if procType == "fail" {
		return "fail_processor_exception"
	}
	if strings.Contains(msg, "illegal_state_exception") {
		return "illegal_state_exception"
	}
	return "illegal_argument_exception"
}

const (
	maxIngestProcessorDepthR81 = 16
	maxIngestProcessorStepsR81 = 10000
)

func runIngestProcessorList(s *Server, doc map[string]any, procs []any, depth int, trace *[]map[string]any) (bool, bool, error) {
	steps := 0
	return runIngestProcessorListBudgetedR81(s, doc, procs, depth, trace, &steps)
}

func runIngestProcessorListBudgetedR81(s *Server, doc map[string]any, procs []any, depth int, trace *[]map[string]any, steps *int) (bool, bool, error) {
	if depth > maxIngestProcessorDepthR81 {
		return false, false, fmt.Errorf("ingest processor nesting depth exceeds max [%d]", maxIngestProcessorDepthR81)
	}
	if steps == nil {
		localSteps := 0
		steps = &localSteps
	}
	mutated := false
	for procIdx, p := range procs {
		*steps++
		if *steps > maxIngestProcessorStepsR81 {
			return mutated, false, fmt.Errorf("ingest processor execution count exceeds max [%d]", maxIngestProcessorStepsR81)
		}
		pMap, ok := p.(map[string]any)
		if !ok {
			continue
		}
		procType, procTag, procDesc, ifCond, hasIf, specMap := extractIngestProcessorSpecRound60(pMap)
		if procType == "" || specMap == nil {
			continue
		}
		if hasIf {
			condRes := evalIngestIfCondition(ifCond, doc)
			if !condRes {
				if trace != nil {
					skipEntry := map[string]any{
						"processor_type": procType,
						"status":         "skipped",
						"if": map[string]any{
							"condition": ifCond,
							"result":    false,
						},
					}
					if procTag != "" {
						skipEntry["tag"] = procTag
					}
					if procDesc != "" {
						skipEntry["description"] = procDesc
					}
					*trace = append(*trace, skipEntry)
				}
				continue
			}
		}
		var prevMsg, prevType, prevTag, prevPipe any
		var hadPrevMsg, hadPrevType, hadPrevTag, hadPrevPipe bool
		var prevForeachVal, prevForeachKey any
		var hadPrevForeachVal, hadPrevForeachKey bool
		if preIngest, ok := doc["_ingest"].(map[string]any); ok && preIngest != nil {
			prevMsg, hadPrevMsg = preIngest["on_failure_message"]
			prevType, hadPrevType = preIngest["on_failure_processor_type"]
			prevTag, hadPrevTag = preIngest["on_failure_processor_tag"]
			prevPipe, hadPrevPipe = preIngest["on_failure_pipeline"]
			prevForeachVal, hadPrevForeachVal = preIngest["_value"]
			prevForeachKey, hadPrevForeachKey = preIngest["_key"]
		}
		restoreOuterForeachBindings := func(curIngest map[string]any) {
			if curIngest == nil {
				return
			}
			if hadPrevForeachVal {
				curIngest["_value"] = prevForeachVal
			} else {
				delete(curIngest, "_value")
			}
			if hadPrevForeachKey {
				curIngest["_key"] = prevForeachKey
			} else {
				delete(curIngest, "_key")
			}
		}
		ignoreFail, _ := specMap["ignore_failure"].(bool)
		if !ignoreFail {
			ignoreFail, _ = pMap["ignore_failure"].(bool)
		}
		traceLenBefore := 0
		if trace != nil {
			traceLenBefore = len(*trace)
		}
		procStart := time.Now()
		m, dropped, _, _, _, procErr := executeSingleIngestProcessorBudgetedR81(s, doc, pMap, depth, trace, steps)
		if depth == 0 && trace == nil && s != nil {
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				if inlineSim, _ := om["_inline_sim_pipeline"].(bool); !inlineSim {
					if activePipe, _ := om["_active_pipeline"].(string); activePipe != "" {
						s.recordIngestProcessorExecutionStatRound61(activePipe, procIdx, time.Since(procStart).Milliseconds(), procErr != nil)
					}
				}
			}
		}
		if m {
			mutated = true
		}
		if trace != nil && procType != "" && (procType != "pipeline" || len(*trace) == traceLenBefore) {
			entry := map[string]any{
				"processor_type": procType,
			}
			if procTag != "" {
				entry["tag"] = procTag
			}
			if procDesc != "" {
				entry["description"] = procDesc
			}
			if hasIf {
				entry["if"] = map[string]any{
					"condition": ifCond,
					"result":    true,
				}
			}
			if procErr != nil {
				stepErrType := ingestProcessorStepErrorTypeRound60(s, procType, procErr, doc, depth)
				errReason := cleanIngestErrorReasonRound60(procErr.Error())
				errObj := map[string]any{
					"root_cause": []map[string]any{
						{
							"type":   stepErrType,
							"reason": errReason,
						},
					},
					"type":   stepErrType,
					"reason": errReason,
				}
				if ignoreFail {
					entry["status"] = "error_ignored"
					entry["doc"] = buildVerboseTraceEntryDocRound60(doc)
					entry["ignored_error"] = map[string]any{
						"error": errObj,
					}
				} else {
					entry["status"] = "error"
					entry["error"] = errObj
				}
			} else if dropped {
				entry["status"] = "dropped"
			} else {
				entry["status"] = "success"
				entry["doc"] = buildVerboseTraceEntryDocRound60(doc)
			}
			*trace = append(*trace, entry)
		}
		if dropped {
			return mutated, true, nil
		}
		if terminated, _ := doc["__internal_ingest_terminated"].(bool); terminated {
			if depth == 0 {
				delete(doc, "__internal_ingest_terminated")
			}
			return mutated, false, nil
		}
		if rerouted, _ := doc["__internal_ingest_rerouted"].(bool); rerouted {
			if depth == 0 {
				delete(doc, "__internal_ingest_rerouted")
			}
			return mutated, false, nil
		}
		if procErr != nil {
			isCyclicErr := errors.Is(procErr, errIngestCyclicSourceRound61) || errors.Is(procErr, painless.ErrSelfReferencingIterable)
			activePipeName := ""
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				activePipeName, _ = om["_active_pipeline"].(string)
			}
			if ignoreFail && !isCyclicErr {
				if curIngest, ok := doc["_ingest"].(map[string]any); ok {
					if procType == "foreach" {
						restoreOuterForeachBindings(curIngest)
					}
					if hadPrevMsg {
						curIngest["on_failure_message"] = prevMsg
					} else {
						delete(curIngest, "on_failure_message")
					}
					if hadPrevType {
						curIngest["on_failure_processor_type"] = prevType
					} else {
						delete(curIngest, "on_failure_processor_type")
					}
					if hadPrevTag {
						curIngest["on_failure_processor_tag"] = prevTag
					} else {
						delete(curIngest, "on_failure_processor_tag")
					}
					if hadPrevPipe {
						curIngest["on_failure_pipeline"] = prevPipe
					} else {
						delete(curIngest, "on_failure_pipeline")
					}
				}
				continue
			}
			onFail, _ := specMap["on_failure"].([]any)
			if len(onFail) == 0 {
				onFail, _ = pMap["on_failure"].([]any)
			}
			if len(onFail) > 0 {
				ingestMeta, _ := doc["_ingest"].(map[string]any)
				if ingestMeta == nil {
					ingestMeta = make(map[string]any)
				}
				curType, hasCurType := ingestMeta["on_failure_processor_type"]
				curTag := ingestMeta["on_failure_processor_tag"]
				innerUpdated := hasCurType && (!hadPrevType || curType != prevType || curTag != prevTag)
				ingestMeta["on_failure_message"] = cleanIngestErrorReasonRound60(procErr.Error())
				if (procType != "pipeline" && procType != "foreach") || !innerUpdated {
					ingestMeta["on_failure_processor_type"] = procType
					ingestMeta["on_failure_processor_tag"] = procTag
					if activePipeName != "" {
						ingestMeta["on_failure_pipeline"] = activePipeName
					}
				}
				doc["_ingest"] = ingestMeta
				mutated = true
				subMut, subDropped, subErr := runIngestProcessorListBudgetedR81(s, doc, onFail, depth+1, trace, steps)
				if subMut {
					mutated = true
				}
				if procType == "foreach" {
					if curIngest, ok := doc["_ingest"].(map[string]any); ok {
						restoreOuterForeachBindings(curIngest)
					}
				}
				if subDropped {
					return mutated, true, nil
				}
				if subErr != nil {
					return mutated, false, subErr
				}
				if curIngest, ok := doc["_ingest"].(map[string]any); ok {
					if hadPrevMsg {
						curIngest["on_failure_message"] = prevMsg
					} else {
						delete(curIngest, "on_failure_message")
					}
					if hadPrevType {
						curIngest["on_failure_processor_type"] = prevType
					} else {
						delete(curIngest, "on_failure_processor_type")
					}
					if hadPrevTag {
						curIngest["on_failure_processor_tag"] = prevTag
					} else {
						delete(curIngest, "on_failure_processor_tag")
					}
					if hadPrevPipe {
						curIngest["on_failure_pipeline"] = prevPipe
					} else {
						delete(curIngest, "on_failure_pipeline")
					}
				}
				if terminated, _ := doc["__internal_ingest_terminated"].(bool); terminated {
					if depth == 0 {
						delete(doc, "__internal_ingest_terminated")
					}
					return mutated, false, nil
				}
				if rerouted, _ := doc["__internal_ingest_rerouted"].(bool); rerouted {
					if depth == 0 {
						delete(doc, "__internal_ingest_rerouted")
					}
					return mutated, false, nil
				}
				continue
			}
			if procType == "foreach" {
				if curIngest, ok := doc["_ingest"].(map[string]any); ok {
					restoreOuterForeachBindings(curIngest)
				}
			}
			ingestMeta, _ := doc["_ingest"].(map[string]any)
			if ingestMeta == nil {
				ingestMeta = make(map[string]any)
			}
			curType, hasCurType := ingestMeta["on_failure_processor_type"]
			curTag := ingestMeta["on_failure_processor_tag"]
			innerUpdated := hasCurType && (!hadPrevType || curType != prevType || curTag != prevTag)
			ingestMeta["on_failure_message"] = cleanIngestErrorReasonRound60(procErr.Error())
			if (procType != "pipeline" && procType != "foreach") || !innerUpdated {
				if procType != "" {
					ingestMeta["on_failure_processor_type"] = procType
				}
				ingestMeta["on_failure_processor_tag"] = procTag
				if activePipeName != "" {
					ingestMeta["on_failure_pipeline"] = activePipeName
				}
			}
			doc["_ingest"] = ingestMeta
			return mutated, false, procErr
		}
	}
	return mutated, false, nil
}

func applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(s *Server, pipe map[string]any, pipelineName, indexName, docID, initialRouting string, raw json.RawMessage, verbose bool, initialIngestMeta map[string]any) (json.RawMessage, string, string, string, string, bool, []map[string]any, map[string]any, error) {
	cloneInitialMeta := func() map[string]any {
		if len(initialIngestMeta) == 0 {
			return nil
		}
		out := make(map[string]any, len(initialIngestMeta))
		for k, v := range initialIngestMeta {
			if k == "_subst_pipes" || k == "_inline_sim_pipeline" || k == "_is_es8_mode" || k == "pipeline" || k == "_doc_type" || k == "_security_principal" {
				continue
			}
			out[k] = v
		}
		return out
	}
	if pipe == nil || len(bytes.TrimSpace(raw)) == 0 {
		return raw, indexName, docID, "", initialRouting, false, nil, cloneInitialMeta(), nil
	}
	procs, _ := pipe["processors"].([]any)
	if len(procs) == 0 {
		outMeta := cloneInitialMeta()
		if outMeta == nil {
			outMeta = map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano)}
		} else if _, hasTS := outMeta["timestamp"]; !hasTS {
			outMeta["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
		}
		tsStr, _ := outMeta["timestamp"].(string)
		if verbose {
			return raw, indexName, docID, tsStr, initialRouting, false, []map[string]any{}, outMeta, nil
		}
		return raw, indexName, docID, tsStr, initialRouting, false, nil, outMeta, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return raw, indexName, docID, "", initialRouting, false, nil, cloneInitialMeta(), err
	}
	origIndexVal, hadOrigIndex := doc["_index"]
	origTypeVal, hadOrigType := doc["_type"]
	origIDVal, hadOrigID := doc["_id"]
	origRoutingVal, hadOrigRouting := doc["_routing"]
	origVersionVal, hadOrigVersion := doc["_version"]
	origVerTypeVal, hadOrigVerType := doc["_version_type"]
	origIfSeqVal, hadOrigIfSeq := doc["_if_seq_no"]
	origIfPTVal, hadOrigIfPT := doc["_if_primary_term"]
	origDTVal, hadOrigDT := doc["_dynamic_templates"]
	if !hadOrigDT && initialIngestMeta != nil {
		if prevDT, ok := initialIngestMeta["__mutated_dynamic_templates"].(map[string]string); ok && len(prevDT) > 0 {
			seedDT := make(map[string]any, len(prevDT))
			for k, v := range prevDT {
				seedDT[k] = v
			}
			doc["_dynamic_templates"] = seedDT
		}
	}
	if indexName != "" {
		doc["_index"] = indexName
	} else {
		delete(doc, "_index")
	}
	if docID != "" {
		doc["_id"] = docID
	} else {
		delete(doc, "_id")
	}
	if initialRouting != "" {
		doc["_routing"] = initialRouting
	} else {
		delete(doc, "_routing")
	}
	if seedDocType, _ := initialIngestMeta["_doc_type"].(string); seedDocType != "" {
		doc["_type"] = seedDocType
	} else if !hadOrigType {
		doc["_type"] = "_doc"
	}
	ingestMeta, _ := doc["_ingest"].(map[string]any)
	if ingestMeta == nil {
		ingestMeta = make(map[string]any)
	}
	var seedExecPipes []string
	var seedSubstPipes map[string]map[string]any
	var seedInlineSim bool
	var seedHasES8 bool
	var seedES8Mode bool
	var seedPrincipal *securityPrincipalR67
	for k, v := range initialIngestMeta {
		switch k {
		case "__executed_pipelines":
			if sp, ok := v.([]string); ok {
				seedExecPipes = append([]string(nil), sp...)
			}
		case "__mutated_dynamic_templates":
			continue
		case "_subst_pipes":
			seedSubstPipes, _ = v.(map[string]map[string]any)
		case "_inline_sim_pipeline":
			seedInlineSim, _ = v.(bool)
		case "_is_es8_mode":
			seedES8Mode, seedHasES8 = v.(bool)
		case "_doc_type":
			continue
		case "_security_principal":
			seedPrincipal, _ = v.(*securityPrincipalR67)
		default:
			if _, exists := ingestMeta[k]; !exists {
				ingestMeta[k] = v
			}
		}
	}
	delete(ingestMeta, "__executed_pipelines")
	delete(ingestMeta, "_subst_pipes")
	delete(ingestMeta, "_inline_sim_pipeline")
	delete(ingestMeta, "_is_es8_mode")
	delete(ingestMeta, "_doc_type")
	delete(ingestMeta, "_security_principal")
	if _, hasTS := ingestMeta["timestamp"]; !hasTS {
		ingestMeta["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if pipelineName != "" {
		ingestMeta["pipeline"] = pipelineName
	}
	doc["_ingest"] = ingestMeta
	var initStack []string
	if pipelineName != "" {
		initStack = []string{pipelineName}
	}
	origMeta := map[string]any{
		"_had_orig_index":      hadOrigIndex,
		"_orig_index_val":      origIndexVal,
		"_had_orig_type":       hadOrigType,
		"_orig_type_val":       origTypeVal,
		"_had_orig_id":         hadOrigID,
		"_orig_id_val":         origIDVal,
		"_had_orig_routing":    hadOrigRouting,
		"_orig_routing_val":    origRoutingVal,
		"_had_orig_version":    hadOrigVersion,
		"_orig_version_val":    origVersionVal,
		"_active_pipeline":     pipelineName,
		"_pipeline_stack":      initStack,
		"_executed_pipelines":  seedExecPipes,
		"_subst_pipes":         seedSubstPipes,
		"_inline_sim_pipeline": seedInlineSim,
		"_security_principal":  seedPrincipal,
	}
	if seedHasES8 {
		origMeta["_is_es8_mode"] = seedES8Mode
	}
	doc["__internal_ingest_orig"] = origMeta

	buildOutMeta := func() (map[string]any, string) {
		outIngestMeta := make(map[string]any)
		outIngestTS := ""
		if curIngest, ok := doc["_ingest"].(map[string]any); ok {
			for k, v := range curIngest {
				if k == "pipeline" || k == "_subst_pipes" || k == "_inline_sim_pipeline" || k == "_is_es8_mode" || k == "_doc_type" {
					continue
				}
				outIngestMeta[k] = v
			}
			if ts, ok := curIngest["timestamp"].(string); ok {
				outIngestTS = ts
			} else if tsAny, ok := curIngest["timestamp"]; ok && tsAny != nil {
				outIngestTS = fmt.Sprintf("%v", tsAny)
			}
		}
		if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
			if ep, okE := om["_executed_pipelines"].([]string); okE && len(ep) > 0 {
				outIngestMeta["__executed_pipelines"] = append([]string(nil), ep...)
			}
			for _, mk := range []string{"__mutated_version", "__mutated_version_type", "__mutated_if_seq_no", "__mutated_if_primary_term", "__mutated_dynamic_templates"} {
				if mv, hasMV := om[mk]; hasMV {
					outIngestMeta[mk] = mv
				}
			}
		}
		return outIngestMeta, outIngestTS
	}

	var trace []map[string]any
	var tracePtr *[]map[string]any
	if verbose {
		trace = make([]map[string]any, 0)
		tracePtr = &trace
	}
	ingestSteps := 0
	mutated, dropped, procErr := runIngestProcessorListBudgetedR81(s, doc, procs, 0, tracePtr, &ingestSteps)
	delete(doc, "__internal_ingest_rerouted")
	if dropped {
		outMeta, outTS := buildOutMeta()
		delete(doc, "__internal_ingest_orig")
		return json.RawMessage(`{}`), indexName, docID, outTS, initialRouting, true, trace, outMeta, nil
	}
	if procErr != nil {
		if pipeOnFail, ok := pipe["on_failure"].([]any); ok && len(pipeOnFail) > 0 {
			ingestMeta, _ := doc["_ingest"].(map[string]any)
			if ingestMeta == nil {
				ingestMeta = make(map[string]any)
			}
			ingestMeta["on_failure_message"] = cleanIngestErrorReasonRound60(procErr.Error())
			if _, hasFP := ingestMeta["on_failure_pipeline"]; !hasFP && pipelineName != "" {
				ingestMeta["on_failure_pipeline"] = pipelineName
			}
			if pipelineName != "" {
				ingestMeta["pipeline"] = pipelineName
			}
			doc["_ingest"] = ingestMeta
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				om["_active_pipeline"] = pipelineName
				om["_pipeline_stack"] = initStack
			}
			mutated = true
			subMut, subDropped, subErr := runIngestProcessorListBudgetedR81(s, doc, pipeOnFail, 1, tracePtr, &ingestSteps)
			delete(doc, "__internal_ingest_rerouted")
			delete(doc, "__internal_ingest_terminated")
			if subMut {
				mutated = true
			}
			if subDropped {
				outMeta, outTS := buildOutMeta()
				delete(doc, "__internal_ingest_orig")
				return json.RawMessage(`{}`), indexName, docID, outTS, initialRouting, true, trace, outMeta, nil
			}
			if subErr == nil {
				if curIngest, ok := doc["_ingest"].(map[string]any); ok {
					delete(curIngest, "on_failure_message")
					delete(curIngest, "on_failure_processor_type")
					delete(curIngest, "on_failure_processor_tag")
					delete(curIngest, "on_failure_pipeline")
				}
			}
			procErr = subErr
		}
		if procErr != nil {
			outMeta, outTS := buildOutMeta()
			delete(doc, "__internal_ingest_orig")
			return raw, indexName, docID, outTS, initialRouting, false, trace, outMeta, procErr
		}
	}
	outIndex := indexName
	if v, ok := doc["_index"].(string); ok && v != "" {
		outIndex = v
	}
	outID := docID
	if v, ok := doc["_id"]; ok && v != nil {
		if sv := fmt.Sprintf("%v", v); sv != "" {
			outID = sv
		} else if docID != "" {
			outID = esast.NextAutoID()
		}
	} else if docID != "" {
		outID = esast.NextAutoID()
	}
	outRouting := ""
	if v, ok := doc["_routing"]; ok && v != nil {
		outRouting = fmt.Sprintf("%v", v)
	}
	if !hadOrigVersion {
		if mv, okMV := toInt64(doc["_version"]); okMV {
			origMeta["__mutated_version"] = mv
		}
	} else if curV, okCV := toInt64(doc["_version"]); okCV {
		if origV, okOV := toInt64(origVersionVal); !okOV || curV != origV {
			origMeta["__mutated_version"] = curV
		}
	}
	if !hadOrigVerType {
		if vt, okVT := doc["_version_type"]; okVT && vt != nil {
			origMeta["__mutated_version_type"] = fmt.Sprintf("%v", vt)
		}
	}
	if !hadOrigIfSeq {
		if sn, okSN := toInt64(doc["_if_seq_no"]); okSN {
			origMeta["__mutated_if_seq_no"] = sn
		}
	}
	if !hadOrigIfPT {
		if pt, okPT := toInt64(doc["_if_primary_term"]); okPT {
			origMeta["__mutated_if_primary_term"] = pt
		}
	}
	if rawDT, okDT := doc["_dynamic_templates"].(map[string]any); okDT && len(rawDT) > 0 {
		dtStrMap := make(map[string]string, len(rawDT))
		for fk, fv := range rawDT {
			if fv != nil {
				dtStrMap[fk] = fmt.Sprintf("%v", fv)
			}
		}
		if len(dtStrMap) > 0 {
			origMeta["__mutated_dynamic_templates"] = dtStrMap
		}
	}
	outIngestMeta, outIngestTS := buildOutMeta()
	if hadOrigIndex {
		doc["_index"] = origIndexVal
	} else {
		delete(doc, "_index")
	}
	if hadOrigType {
		doc["_type"] = origTypeVal
	} else {
		delete(doc, "_type")
	}
	if hadOrigID {
		doc["_id"] = origIDVal
	} else {
		delete(doc, "_id")
	}
	if hadOrigRouting {
		doc["_routing"] = origRoutingVal
	} else {
		delete(doc, "_routing")
	}
	if hadOrigVersion {
		doc["_version"] = origVersionVal
	} else {
		delete(doc, "_version")
	}
	if hadOrigVerType {
		doc["_version_type"] = origVerTypeVal
	} else {
		delete(doc, "_version_type")
	}
	if hadOrigIfSeq {
		doc["_if_seq_no"] = origIfSeqVal
	} else {
		delete(doc, "_if_seq_no")
	}
	if hadOrigIfPT {
		doc["_if_primary_term"] = origIfPTVal
	} else {
		delete(doc, "_if_primary_term")
	}
	if hadOrigDT {
		doc["_dynamic_templates"] = origDTVal
	} else {
		delete(doc, "_dynamic_templates")
	}
	delete(doc, "__internal_ingest_orig")
	delete(doc, "_ingest")
	if err := painless.ValidateAcyclicValue(doc); err != nil {
		return raw, outIndex, outID, outIngestTS, outRouting, false, trace, outIngestMeta, fmt.Errorf("illegal_argument_exception: %s", err.Error())
	}
	if !mutated {
		return raw, outIndex, outID, outIngestTS, outRouting, false, trace, outIngestMeta, nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return raw, outIndex, outID, outIngestTS, outRouting, false, trace, outIngestMeta, err
	}
	return json.RawMessage(out), outIndex, outID, outIngestTS, outRouting, false, trace, outIngestMeta, nil
}

func findMissingStaticSubPipelineForES7SimulateRound60(s *Server, pipe map[string]any, substPipes map[string]map[string]any) string {
	var checkProcs func(procs []any) string
	checkProcs = func(procs []any) string {
		for _, p := range procs {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			for k, v := range pm {
				switch k {
				case "on_failure":
					if sub, ok := v.([]any); ok {
						if m := checkProcs(sub); m != "" {
							return m
						}
					}
				case "if", "ignore_failure", "tag", "description":
					continue
				case "pipeline":
					if sm, ok := v.(map[string]any); ok {
						ignoreMissing, _ := sm["ignore_missing_pipeline"].(bool)
						nm, _ := sm["name"].(string)
						nm = strings.TrimSpace(nm)
						if !ignoreMissing && nm != "" && !strings.Contains(nm, "{{") {
							if lookupRuntimeIngestPipelineRound60(s, nm, substPipes) == nil {
								return nm
							}
						}
						if sub, ok := sm["on_failure"].([]any); ok {
							if m := checkProcs(sub); m != "" {
								return m
							}
						}
					}
				case "foreach":
					if sm, ok := v.(map[string]any); ok {
						if sp, ok := sm["processor"].(map[string]any); ok {
							if m := checkProcs([]any{sp}); m != "" {
								return m
							}
						}
						if sps, ok := sm["processors"].([]any); ok {
							if m := checkProcs(sps); m != "" {
								return m
							}
						}
						if sub, ok := sm["on_failure"].([]any); ok {
							if m := checkProcs(sub); m != "" {
								return m
							}
						}
					}
				default:
					if sm, ok := v.(map[string]any); ok {
						if sub, ok := sm["on_failure"].([]any); ok {
							if m := checkProcs(sub); m != "" {
								return m
							}
						}
					}
				}
			}
		}
		return ""
	}
	if pipe == nil {
		return ""
	}
	if ps, ok := pipe["processors"].([]any); ok {
		if m := checkProcs(ps); m != "" {
			return m
		}
	}
	if of, ok := pipe["on_failure"].([]any); ok {
		if m := checkProcs(of); m != "" {
			return m
		}
	}
	return ""
}

// handleSimulateIngestPipeline implements `POST /_ingest/pipeline/_simulate` and `POST /_ingest/pipeline/{id}/_simulate`.
func (s *Server) handleSimulateIngestPipeline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var rawTop map[string]any
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(bodyBytes))
		dec.UseNumber()
		if err := dec.Decode(&rawTop); err != nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
			return
		}
	}
	if rawTop == nil {
		writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[docs] required property is missing",
			propName: "docs",
		})
		return
	}
	var unknownTop []string
	for k := range rawTop {
		switch k {
		case "pipeline", "docs", "pipeline_substitutions":
		default:
			unknownTop = append(unknownTop, k)
		}
	}
	if len(unknownTop) > 0 {
		sort.Strings(unknownTop)
		writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   fmt.Sprintf("[%s] property isn't a configuration property", unknownTop[0]),
			propName: unknownTop[0],
		})
		return
	}
	rawDocsVal, hasDocs := rawTop["docs"]
	if !hasDocs || rawDocsVal == nil {
		writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[docs] required property is missing",
			propName: "docs",
		})
		return
	}
	rawDocsArr, okDocs := rawDocsVal.([]any)
	if !okDocs {
		writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[docs] property isn't a list",
			propName: "docs",
		})
		return
	}
	docsInput := make([]map[string]any, 0, len(rawDocsArr))
	for _, el := range rawDocsArr {
		dm, okM := el.(map[string]any)
		if !okM || dm == nil {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "doc must be a map",
				propName: "docs",
			})
			return
		}
		docsInput = append(docsInput, dm)
	}

	var substPipes map[string]map[string]any
	if rawSubst, hasSubst := rawTop["pipeline_substitutions"]; hasSubst && rawSubst != nil {
		sm, okS := rawSubst.(map[string]any)
		if !okS {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[pipeline_substitutions] property isn't a map",
				propName: "pipeline_substitutions",
			})
			return
		}
		substPipes = make(map[string]map[string]any, len(sm))
		for spID, spRaw := range sm {
			spMap, okP := spRaw.(map[string]any)
			if !okP || spMap == nil {
				writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
					errType:  "parse_exception",
					reason:   fmt.Sprintf("[%s] property isn't a map", spID),
					propName: spID,
				})
				return
			}
			if err := validateIngestPipelineSpecWithIDRound60(spID, spMap); err != nil {
				writeIngestConfigErrorRound60(w, r, err)
				return
			}
			substPipes[spID] = spMap
		}
	}

	var inlinePipe map[string]any
	hasInlinePipe := false
	if rawPipe, exists := rawTop["pipeline"]; exists && rawPipe != nil {
		pm, okP := rawPipe.(map[string]any)
		if !okP {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[pipeline] property isn't a map",
				propName: "pipeline",
			})
			return
		}
		if err := validateIngestPipelineSpecWithIDRound60("_simulate_pipeline", pm); err != nil {
			writeIngestConfigErrorRound60(w, r, err)
			return
		}
		inlinePipe = pm
		hasInlinePipe = true
	}

	pathID := strings.TrimSpace(r.PathValue("id"))
	pipe := inlinePipe
	if pipe == nil && pathID != "" {
		if substPipes != nil {
			pipe = substPipes[pathID]
		}
		if pipe == nil {
			_ = s.syncCatalogFromBackend(r.Context())
			s.mu.RLock()
			pipe = s.pipelines[pathID]
			s.mu.RUnlock()
		}
		if pipe == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+pathID+"] is missing")
			return
		}
	}
	if pipe == nil {
		// Allow per-doc _pipeline if every doc specifies _pipeline; otherwise require pipeline.
		allDocsHavePipeline := len(docsInput) > 0
		for _, item := range docsInput {
			docObj := item
			if nested, ok := item["doc"].(map[string]any); ok {
				docObj = nested
			}
			dp, _ := docObj["_pipeline"].(string)
			if dp == "" {
				dp, _ = item["_pipeline"].(string)
			}
			if strings.TrimSpace(dp) == "" {
				allDocsHavePipeline = false
				break
			}
		}
		if !allDocsHavePipeline {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[pipeline] required property is missing",
				propName: "pipeline",
			})
			return
		}
	}

	vParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("verbose")))
	verbose := vParam == "true" || vParam == "1"

	if hasInlinePipe && !s.isES8Mode(r) && s.hasExplicitTargetESVersion() {
		if missingSub := findMissingStaticSubPipelineForES7SimulateRound60(s, inlinePipe, substPipes); missingSub != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Pipeline processor configured for non-existent pipeline [%s]", missingSub))
			return
		}
	}

	isES8 := s.isES8Mode(r)
	docsOut := make([]map[string]any, 0, len(docsInput))
	nowISO := time.Now().UTC().Format(time.RFC3339Nano)
	for i, item := range docsInput {
		docObj := item
		if nested, ok := item["doc"].(map[string]any); ok {
			docObj = nested
		}
		idx, _ := docObj["_index"].(string)
		if idx == "" {
			idx = "_index"
		}
		var id string
		if rawID, hasID := docObj["_id"]; hasID && rawID != nil {
			id = fmt.Sprintf("%v", rawID)
		}
		if id == "" {
			id = fmt.Sprintf("%d", i)
		}
		inType, _ := docObj["_type"].(string)
		inRouting := ""
		if rawR, hasR := docObj["_routing"]; hasR && rawR != nil {
			inRouting = fmt.Sprintf("%v", rawR)
		}

		effPipe := pipe
		effPipeName := pathID
		effIsInline := hasInlinePipe
		if effPipeName == "" || hasInlinePipe {
			effPipeName = "_simulate_pipeline"
		}
		docPipeOverride, _ := docObj["_pipeline"].(string)
		if docPipeOverride == "" {
			docPipeOverride, _ = item["_pipeline"].(string)
		}
		if strings.TrimSpace(docPipeOverride) != "" {
			effPipeName = strings.TrimSpace(docPipeOverride)
			effIsInline = false
			effPipe = lookupRuntimeIngestPipelineRound60(s, effPipeName, substPipes)
			if effPipe == nil {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+effPipeName+"] is missing")
				return
			}
		}

		srcAny, hasSrc := docObj["_source"]
		var srcMap map[string]any
		if !hasSrc {
			srcMap = make(map[string]any, len(docObj))
			for k, v := range docObj {
				if k == "_index" || k == "_id" || k == "_type" || k == "_routing" || k == "_pipeline" || k == "_version" {
					continue
				}
				srcMap[k] = v
			}
		} else if sm, ok := srcAny.(map[string]any); ok {
			srcMap = make(map[string]any, len(sm)+1)
			for k, v := range sm {
				srcMap[k] = v
			}
		} else {
			srcMap = make(map[string]any, 1)
		}
		docIngestTS := nowISO
		inIngest, _ := docObj["_ingest"].(map[string]any)
		if inIngest == nil {
			inIngest, _ = item["_ingest"].(map[string]any)
		}
		if len(inIngest) > 0 {
			ingClone := make(map[string]any, len(inIngest)+1)
			for k, v := range inIngest {
				ingClone[k] = v
			}
			if ts, ok := ingClone["timestamp"].(string); ok && ts != "" {
				docIngestTS = ts
			} else if tsAny, ok := ingClone["timestamp"]; ok && tsAny != nil {
				docIngestTS = fmt.Sprintf("%v", tsAny)
			} else {
				ingClone["timestamp"] = docIngestTS
			}
			srcMap["_ingest"] = ingClone
		} else if existingIng, ok := srcMap["_ingest"].(map[string]any); ok && len(existingIng) > 0 {
			if ts, ok := existingIng["timestamp"].(string); ok && ts != "" {
				docIngestTS = ts
			}
		} else {
			srcMap["_ingest"] = map[string]any{"timestamp": docIngestTS}
		}
		rawSrc, err := json.Marshal(srcMap)
		if err != nil {
			rawSrc = []byte(`{}`)
		}
		initMeta := map[string]any{
			"_subst_pipes":         substPipes,
			"_inline_sim_pipeline": effIsInline,
			"_is_es8_mode":         isES8,
			"_doc_type":            inType,
			"_security_principal":  securityPrincipalFromRequestR67(r),
		}
		outBytes, outIdx, outID, outIngestTS, outRouting, dropped, trace, outIngestMeta, procErr := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(s, effPipe, effPipeName, idx, id, inRouting, rawSrc, verbose, initMeta)
		if outIngestTS != "" {
			docIngestTS = outIngestTS
		}
		if verbose {
			for _, te := range trace {
				if dMap, ok := te["doc"].(map[string]any); ok {
					if curIdx, _ := dMap["_index"].(string); curIdx == "" || curIdx == "_index" {
						dMap["_index"] = idx
					}
					if curID, _ := dMap["_id"].(string); curID == "" {
						dMap["_id"] = id
					}
					if dMap["_ingest"] == nil {
						dMap["_ingest"] = map[string]any{
							"timestamp": docIngestTS,
							"pipeline":  effPipeName,
						}
					}
					s.applyDocTypeFieldRound60(dMap, r, inType)
				}
			}
			docsOut = append(docsOut, map[string]any{"processor_results": trace})
			continue
		}
		if procErr != nil {
			errType := ingestProcessorStepErrorTypeRound60(s, "", procErr, map[string]any{
				"__internal_ingest_orig": map[string]any{
					"_inline_sim_pipeline": effIsInline,
					"_is_es8_mode":         isES8,
				},
			}, 0)
			errReason := cleanIngestErrorReasonRound60(procErr.Error())
			docsOut = append(docsOut, map[string]any{
				"error": map[string]any{
					"root_cause": []map[string]any{
						{
							"type":   errType,
							"reason": errReason,
						},
					},
					"type":   errType,
					"reason": errReason,
				},
			})
			continue
		}
		if dropped {
			docsOut = append(docsOut, map[string]any{"doc": nil})
			continue
		}
		var outSrc map[string]any
		dec := json.NewDecoder(bytes.NewReader(outBytes))
		dec.UseNumber()
		_ = dec.Decode(&outSrc)
		if outSrc == nil {
			outSrc = map[string]any{}
		}
		delete(outSrc, "_ingest")
		simIngest := map[string]any{
			"timestamp": docIngestTS,
		}
		for k, v := range outIngestMeta {
			if k == "pipeline" || k == "__executed_pipelines" || k == "_subst_pipes" || k == "_inline_sim_pipeline" || k == "_is_es8_mode" {
				continue
			}
			simIngest[k] = v
		}
		simIngest["timestamp"] = docIngestTS
		simDoc := map[string]any{
			"_index":   outIdx,
			"_version": "-3",
			"_id":      outID,
			"_source":  outSrc,
			"_ingest":  simIngest,
		}
		s.applyDocTypeFieldRound60(simDoc, r, inType)
		if outRouting != "" {
			simDoc["_routing"] = outRouting
		}
		docsOut = append(docsOut, map[string]any{
			"doc": simDoc,
		})
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"docs": docsOut})
}

func convertSingleIngestValue(val any, convType string) (any, error) {
	if val == nil {
		return nil, nil
	}
	switch val.(type) {
	case map[string]any, []any:
		return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
	}
	lowerType := strings.ToLower(strings.TrimSpace(convType))
	switch lowerType {
	case "integer", "int", "long", "short", "byte":
		checkBounds := func(iv int64) bool {
			switch lowerType {
			case "integer", "int":
				return iv >= math.MinInt32 && iv <= math.MaxInt32
			case "short":
				return iv >= math.MinInt16 && iv <= math.MaxInt16
			case "byte":
				return iv >= math.MinInt8 && iv <= math.MaxInt8
			default:
				return true
			}
		}
		switch v := val.(type) {
		case string:
			iv, err := strconv.ParseInt(v, 10, 64)
			if err != nil || !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case int:
			iv := int64(v)
			if !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case int64:
			if !checkBounds(v) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return v, nil
		case int32:
			iv := int64(v)
			if !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case int16:
			iv := int64(v)
			if !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case int8:
			iv := int64(v)
			if !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case uint:
			uv := uint64(v)
			if uv > math.MaxInt64 || !checkBounds(int64(uv)) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return int64(uv), nil
		case uint64:
			if v > math.MaxInt64 || !checkBounds(int64(v)) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return int64(v), nil
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) && v == math.Trunc(v) && v >= float64(math.MinInt64) && v < float64(math.MaxInt64) {
				iv := int64(v)
				if checkBounds(iv) {
					return iv, nil
				}
			}
		case float32:
			fv := float64(v)
			if !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= float64(math.MinInt64) && fv < float64(math.MaxInt64) {
				iv := int64(fv)
				if checkBounds(iv) {
					return iv, nil
				}
			}
		case json.Number:
			if iv, err := v.Int64(); err == nil {
				if checkBounds(iv) {
					return iv, nil
				}
			} else if fv, err := v.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= float64(math.MinInt64) && fv < float64(math.MaxInt64) {
				iv := int64(fv)
				if checkBounds(iv) {
					return iv, nil
				}
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
	case "unsigned_long":
		switch v := val.(type) {
		case string:
			uv, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return uv, nil
		case uint64:
			return v, nil
		case uint:
			return uint64(v), nil
		case int:
			if v >= 0 {
				return uint64(v), nil
			}
		case int64:
			if v >= 0 {
				return uint64(v), nil
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v == math.Trunc(v) && v < 18446744073709551616.0 {
				return uint64(v), nil
			}
		case float32:
			fv := float64(v)
			if !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv == math.Trunc(fv) && fv < 18446744073709551616.0 {
				return uint64(fv), nil
			}
		case json.Number:
			if uv, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
				return uv, nil
			}
			if fv, err := v.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv == math.Trunc(fv) && fv < 18446744073709551616.0 {
				return uint64(fv), nil
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
	case "float", "double", "half_float", "scaled_float":
		switch v := val.(type) {
		case string:
			if v != "" && v == strings.TrimSpace(v) {
				if fv, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
					return fv, nil
				}
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				return v, nil
			}
		case float32:
			fv := float64(v)
			if !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return fv, nil
			}
		case int:
			return float64(v), nil
		case int64:
			return float64(v), nil
		case int32:
			return float64(v), nil
		case uint:
			return float64(v), nil
		case uint64:
			return float64(v), nil
		case json.Number:
			if fv, err := v.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return fv, nil
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
	case "string":
		if s, ok := val.(string); ok {
			return s, nil
		}
		return fmt.Sprintf("%v", val), nil
	case "boolean", "bool":
		switch v := val.(type) {
		case bool:
			return v, nil
		case string:
			if v == strings.TrimSpace(v) {
				switch strings.ToLower(v) {
				case "true", "1", "yes", "on":
					return true, nil
				case "false", "0", "no", "off":
					return false, nil
				}
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to boolean", val)
	case "ip":
		if s, ok := val.(string); ok && s != "" && s == strings.TrimSpace(s) {
			if ip := net.ParseIP(s); ip != nil {
				return ip.String(), nil
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to ip", val)
	case "auto":
		s, isStr := val.(string)
		if !isStr {
			return val, nil
		}
		if s == "" || s != strings.TrimSpace(s) {
			return s, nil
		}
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, nil
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return fv, nil
		}
		switch strings.ToLower(s) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return s, nil
	default:
		return val, nil
	}
}

func parseIngestSliceIndex(seg string, length int) (int, bool) {
	if seg == "" || length <= 0 {
		return 0, false
	}
	idx, err := strconv.Atoi(seg)
	if err != nil {
		return 0, false
	}
	if idx < 0 {
		idx = length + idx
	}
	if idx < 0 || idx >= length {
		return 0, false
	}
	return idx, true
}

func getIngestPath(doc map[string]any, path string) (any, bool) {
	if val, ok := doc[path]; ok {
		return val, true
	}
	segs := strings.Split(path, ".")
	if len(segs) <= 1 {
		return nil, false
	}
	var curr any = doc
	for i := 0; i < len(segs)-1; i++ {
		switch node := curr.(type) {
		case map[string]any:
			if flatVal, flatOk := node[strings.Join(segs[i:], ".")]; flatOk {
				return flatVal, true
			}
			next, exists := node[segs[i]]
			if !exists {
				return nil, false
			}
			curr = next
		case []any:
			idx, ok := parseIngestSliceIndex(segs[i], len(node))
			if !ok {
				return nil, false
			}
			curr = node[idx]
		default:
			return nil, false
		}
	}
	lastSeg := segs[len(segs)-1]
	switch node := curr.(type) {
	case map[string]any:
		val, ok := node[lastSeg]
		return val, ok
	case []any:
		idx, ok := parseIngestSliceIndex(lastSeg, len(node))
		if !ok {
			return nil, false
		}
		return node[idx], true
	default:
		return nil, false
	}
}

func expandDottedIngestValueWithOverride(val any, override bool) any {
	if arr, ok := val.([]any); ok {
		outArr := make([]any, len(arr))
		for i, elem := range arr {
			outArr[i] = expandDottedIngestValueWithOverride(elem, override)
		}
		return outArr
	}
	m, ok := val.(map[string]any)
	if !ok {
		return val
	}
	out := make(map[string]any, len(m))
	var plainKeys, dottedKeys []string
	for k := range m {
		if strings.Contains(k, ".") {
			dottedKeys = append(dottedKeys, k)
		} else {
			plainKeys = append(plainKeys, k)
		}
	}
	sort.Strings(plainKeys)
	sort.Strings(dottedKeys)
	for _, k := range plainKeys {
		expandedV := expandDottedIngestValueWithOverride(m[k], override)
		if existing, ok := out[k].(map[string]any); ok {
			if subM, ok2 := expandedV.(map[string]any); ok2 {
				deepMergeIngestMapWithOverride(existing, subM, override)
				continue
			}
			if override {
				out[k] = expandedV
			}
		} else {
			out[k] = expandedV
		}
	}
	for _, k := range dottedKeys {
		expandedV := expandDottedIngestValueWithOverride(m[k], override)
		if !override {
			firstSeg := k[:strings.IndexByte(k, '.')]
			if existing, hasEx := out[firstSeg]; hasEx {
				if _, isMap := existing.(map[string]any); !isMap {
					out[k] = expandedV
					continue
				}
			}
		}
		setIngestPathMergeWithOverride(out, k, expandedV, override)
	}
	return out
}

func deepMergeIngestMap(dst, src map[string]any) {
	deepMergeIngestMapWithOverride(dst, src, true)
}

func deepMergeIngestMapWithOverride(dst, src map[string]any, override bool) {
	for k, v := range src {
		if vMap, ok := v.(map[string]any); ok {
			if existing, ok := dst[k].(map[string]any); ok {
				deepMergeIngestMapWithOverride(existing, vMap, override)
				continue
			}
		}
		if !override {
			if _, exists := dst[k]; exists {
				continue
			}
		}
		dst[k] = v
	}
}

func setIngestPathMergeWithOverride(doc map[string]any, path string, val any, override bool) {
	segs := strings.Split(path, ".")
	if len(segs) <= 1 {
		if valMap, ok := val.(map[string]any); ok {
			if existing, ok := doc[path].(map[string]any); ok {
				deepMergeIngestMapWithOverride(existing, valMap, override)
				return
			}
		}
		if !override {
			if _, exists := doc[path]; exists {
				return
			}
		}
		doc[path] = val
		return
	}
	delete(doc, path)
	var curr any = doc
	for i := 0; i < len(segs)-1; i++ {
		seg := segs[i]
		switch node := curr.(type) {
		case map[string]any:
			delete(node, strings.Join(segs[i:], "."))
			next, exists := node[seg]
			if !exists || next == nil {
				nextMap := make(map[string]any)
				node[seg] = nextMap
				curr = nextMap
				continue
			}
			if _, isMap := next.(map[string]any); isMap {
				curr = next
				continue
			}
			if _, isSlice := next.([]any); isSlice {
				curr = next
				continue
			}
			if !override {
				return
			}
			nextMap := make(map[string]any)
			node[seg] = nextMap
			curr = nextMap
		case []any:
			idx, ok := parseIngestSliceIndex(seg, len(node))
			if !ok {
				return
			}
			if node[idx] == nil {
				node[idx] = make(map[string]any)
			}
			curr = node[idx]
		default:
			return
		}
	}
	lastSeg := segs[len(segs)-1]
	switch node := curr.(type) {
	case map[string]any:
		if valMap, ok := val.(map[string]any); ok {
			if existing, ok := node[lastSeg].(map[string]any); ok {
				deepMergeIngestMapWithOverride(existing, valMap, override)
				return
			}
		}
		if !override {
			if _, exists := node[lastSeg]; exists {
				return
			}
		}
		node[lastSeg] = val
	case []any:
		if idx, ok := parseIngestSliceIndex(lastSeg, len(node)); ok {
			if !override && node[idx] != nil {
				return
			}
			node[idx] = val
		}
	}
}

func setIngestPath(doc map[string]any, path string, val any) {
	segs := strings.Split(path, ".")
	if len(segs) <= 1 {
		doc[path] = val
		return
	}
	delete(doc, path)
	var curr any = doc
	for i := 0; i < len(segs)-1; i++ {
		seg := segs[i]
		switch node := curr.(type) {
		case map[string]any:
			delete(node, strings.Join(segs[i:], "."))
			next, exists := node[seg]
			if !exists || next == nil {
				nextMap := make(map[string]any)
				node[seg] = nextMap
				curr = nextMap
				continue
			}
			if _, isMap := next.(map[string]any); isMap {
				curr = next
				continue
			}
			if _, isSlice := next.([]any); isSlice {
				curr = next
				continue
			}
			nextMap := make(map[string]any)
			node[seg] = nextMap
			curr = nextMap
		case []any:
			idx, ok := parseIngestSliceIndex(seg, len(node))
			if !ok {
				return
			}
			if node[idx] == nil {
				node[idx] = make(map[string]any)
			}
			curr = node[idx]
		default:
			return
		}
	}
	lastSeg := segs[len(segs)-1]
	switch node := curr.(type) {
	case map[string]any:
		node[lastSeg] = val
	case []any:
		if idx, ok := parseIngestSliceIndex(lastSeg, len(node)); ok {
			node[idx] = val
		}
	}
}

func keepMatchingIngestPaths(src, dst map[string]any, patternSegs []string, isInternal func(string) bool) bool {
	if len(patternSegs) == 0 || src == nil || dst == nil {
		return false
	}
	seg := patternSegs[0]
	matchedAny := false
	for k, v := range src {
		if isInternal != nil && isInternal(k) {
			continue
		}
		if len(patternSegs) > 1 {
			joinedKey := strings.Join(patternSegs, ".")
			if matchWildcardPattern(joinedKey, k) {
				dst[k] = deepCloneIngestValue(v)
				matchedAny = true
				continue
			}
		}
		if !matchWildcardPattern(seg, k) {
			continue
		}
		if len(patternSegs) == 1 {
			dst[k] = deepCloneIngestValue(v)
			matchedAny = true
			continue
		}
		if subSrc, ok := v.(map[string]any); ok {
			subDst, _ := dst[k].(map[string]any)
			created := false
			if subDst == nil {
				subDst = make(map[string]any)
				created = true
			}
			if keepMatchingIngestPaths(subSrc, subDst, patternSegs[1:], nil) {
				if created {
					dst[k] = subDst
				}
				matchedAny = true
			}
		}
	}
	return matchedAny
}

func deleteIngestPath(doc map[string]any, path string) {
	delete(doc, path)
	segs := strings.Split(path, ".")
	if len(segs) <= 1 {
		return
	}
	var parent any
	var parentKey string
	var parentIdx int
	var curr any = doc
	for i := 0; i < len(segs)-1; i++ {
		switch node := curr.(type) {
		case map[string]any:
			if _, flatOk := node[strings.Join(segs[i:], ".")]; flatOk {
				delete(node, strings.Join(segs[i:], "."))
				return
			}
			next, exists := node[segs[i]]
			if !exists {
				return
			}
			parent = node
			parentKey = segs[i]
			curr = next
		case []any:
			idx, ok := parseIngestSliceIndex(segs[i], len(node))
			if !ok {
				return
			}
			parent = node
			parentIdx = idx
			curr = node[idx]
		default:
			return
		}
	}
	lastSeg := segs[len(segs)-1]
	switch node := curr.(type) {
	case map[string]any:
		delete(node, lastSeg)
	case []any:
		if idx, ok := parseIngestSliceIndex(lastSeg, len(node)); ok {
			updated := append([]any{}, node[:idx]...)
			updated = append(updated, node[idx+1:]...)
			switch p := parent.(type) {
			case map[string]any:
				p[parentKey] = updated
			case []any:
				p[parentIdx] = updated
			}
		}
	}
}
